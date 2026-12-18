import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { readFileSync } from 'node:fs';
import {
  createOstrakol,
  OstrakonVetoError,
  OstrakonTimeoutError,
  handleOpenAIToolCalls,
  handleAnthropicToolUse,
  handleGeminiFunctionCalls,
  createMcpToolGuard,
} from '../dist/index.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '../../..');

test('OstrakolClient enforces allow, pause->approve, pause->veto, veto, and fail-closed timeout', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ostrakol-sdk-'));
  try {
    const defaultYaml = readFileSync(resolve(rootDir, 'policies/default.yaml'), 'utf8');
    const strictYaml = readFileSync(resolve(rootDir, 'policies/strict.yaml'), 'utf8');

    let nextVerdict = 'approved';
    const client = await createOstrakol({
      ostrakolDir: dir,
      policyYaml: defaultYaml,
      agentId: 'sre-agent-1',
      gateHandler: async () => ({
        verdict: nextVerdict,
        reviewer: 'shabbir@ostrakol',
        reason: nextVerdict === 'approved' ? 'Verified maintenance window' : 'Denied dangerous change',
      }),
    });

    const runId = await client.startRun('run-sdk-test');

    // 1. Allowed call executes cleanly
    const readRes = await client.executeToolCall({
      runId,
      tool: 'metrics.read',
      args: { service: 'payments-api' },
      execute: () => ({ cpu: 0.42 }),
    });
    assert.deepEqual(readRes.result, { cpu: 0.42 });

    // 2. Hard veto halts before execution
    let executedCatastrophic = false;
    await assert.rejects(
      () =>
        client.executeToolCall({
          runId,
          tool: 'bash.exec',
          args: { command: 'rm -rf /' },
          execute: () => {
            executedCatastrophic = true;
            return 'bad';
          },
        }),
      OstrakonVetoError,
    );
    assert.equal(executedCatastrophic, false);

    // 3. Pause -> human approves
    nextVerdict = 'approved';
    const refundOk = await client.executeToolCall({
      runId,
      tool: 'stripe.refund',
      args: { amount: 900, invoice: 'inv_1' },
      execute: ({ amount }) => ({ refunded: amount }),
    });
    assert.equal(refundOk.verdict, 'approved');
    assert.deepEqual(refundOk.result, { refunded: 900 });

    // 4. Pause -> human vetoes
    nextVerdict = 'vetoed';
    let executedSql = false;
    await assert.rejects(
      () =>
        client.executeToolCall({
          runId,
          tool: 'sql.query',
          args: { query: 'DELETE FROM orders WHERE id = 99;' },
          execute: () => {
            executedSql = true;
            return 'deleted';
          },
        }),
      OstrakonVetoError,
    );
    assert.equal(executedSql, false);

    // 5. Seal + Verify + Replay
    const seal = await client.finishRun(runId, { seal: true });
    assert.ok(seal && seal.merkleRoot.length === 64);
    assert.equal((await client.verifyLedger()).valid, true);

    const replay = await client.replay(strictYaml, runId);
    assert.equal(replay.totalToolCalls, 4);
    assert.ok(replay.driftedCount >= 1);

    client.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('OstrakolClient fails closed on gate timeout', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ostrakol-timeout-'));
  try {
    const client = await createOstrakol({
      ostrakolDir: dir,
      policyYaml: `
version: "1"
name: quick-timeout
default_action: pause
timeout_ms: 40
timeout_action: veto
rules: []
`,
      gateHandler: async () => new Promise(() => {}),
    });

    await assert.rejects(
      () =>
        client.executeToolCall({
          tool: 'deploy.prod',
          args: { version: '2.0.0' },
          execute: () => 'deployed',
        }),
      OstrakonTimeoutError,
    );
    client.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('OpenAI, Anthropic, Gemini, and MCP adapters enforce Ostrakon gates consistently', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ostrakol-adapters-'));
  try {
    const defaultYaml = readFileSync(resolve(rootDir, 'policies/default.yaml'), 'utf8');
    const client = await createOstrakol({
      ostrakolDir: dir,
      policyYaml: defaultYaml,
      failClosedWhenUnattended: true,
    });

    const handlers = {
      'metrics.read': ({ service }) => ({ service, healthy: true }),
      'fs.readFile': ({ path }) => ({ path, content: 'secret' }),
    };

    const openaiMsgs = await handleOpenAIToolCalls(
      client,
      [
        { id: 't1', type: 'function', function: { name: 'metrics.read', arguments: '{"service":"auth"}' } },
        { id: 't2', type: 'function', function: { name: 'fs.readFile', arguments: '{"path":".env"}' } },
      ],
      handlers,
    );
    assert.equal(openaiMsgs.length, 2);
    assert.equal(JSON.parse(openaiMsgs[0].content).ok, true);
    assert.equal(JSON.parse(openaiMsgs[1].content).vetoed, true);

    const anthropicRes = await handleAnthropicToolUse(
      client,
      [{ type: 'tool_use', id: 'a1', name: 'fs.readFile', input: { path: '.env' } }],
      handlers,
    );
    assert.equal(anthropicRes[0].is_error, true);

    const geminiRes = await handleGeminiFunctionCalls(
      client,
      [{ name: 'metrics.read', args: { service: 'billing' } }],
      handlers,
    );
    assert.equal(geminiRes[0].functionResponse.response.ok, true);

    const mcpGuard = createMcpToolGuard(client, handlers);
    const mcpOk = await mcpGuard({ name: 'metrics.read', arguments: { service: 'edge' } });
    assert.equal(mcpOk.isError, undefined);
    const mcpBlocked = await mcpGuard({ name: 'fs.readFile', arguments: { path: '.env' } });
    assert.equal(mcpBlocked.isError, true);

    assert.equal((await client.verifyLedger()).valid, true);
    client.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
