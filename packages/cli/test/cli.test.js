import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { createOstrakol, OstrakonVetoError } from '@ostrakol/sdk';

const __dirname = dirname(fileURLToPath(import.meta.url));
const binPath = resolve(__dirname, '../dist/bin.js');

function runCli(args, cwd) {
  return execFileSync(process.execPath, [binPath, ...args], {
    cwd,
    encoding: 'utf8',
  });
}

test('CLI init, verify, seal, replay --policy ./strict.yaml, and tamper detection work end-to-end', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ostrakol-cli-e2e-'));
  try {
    const initOut = runCli(['init', '--dir', dir], dir);
    assert.match(initOut, /OSTRAKOL/);
    assert.ok(existsSync(join(dir, 'ostrakol.yaml')));
    assert.ok(existsSync(join(dir, 'strict.yaml')));
    assert.ok(existsSync(join(dir, '.ostrakol/colophon.jsonl')));
    assert.ok(existsSync(join(dir, '.ostrakol/keys/colophon.pub.pem')));

    // Record a sample run using the initialized directory
    const client = await createOstrakol({
      ostrakolDir: join(dir, '.ostrakol'),
      policyPath: join(dir, 'ostrakol.yaml'),
      agentId: 'cli-test-agent',
      gateHandler: async () => ({ verdict: 'approved', reviewer: 'tester', reason: 'ok' }),
    });
    const runId = await client.startRun('run-cli-1');
    await client.executeToolCall({
      runId,
      tool: 'metrics.read',
      args: { service: 'api' },
      execute: () => ({ ok: true }),
    });
    await client.executeToolCall({
      runId,
      tool: 'stripe.refund',
      args: { amount: 40 },
      execute: () => ({ refunded: 40 }),
    });
    try {
      await client.executeToolCall({
        runId,
        tool: 'fs.readFile',
        args: { path: '.env' },
        execute: () => 'secret',
      });
    } catch (err) {
      assert.ok(err instanceof OstrakonVetoError);
    }
    await client.finishRun(runId, { seal: false });
    client.close();

    const sealOut = runCli(['seal', '--dir', join(dir, '.ostrakol'), '--run', runId], dir);
    assert.match(sealOut, /ARCHIVAL COLOPHON SEAL/);

    const verifyOut = runCli(['verify', '--dir', join(dir, '.ostrakol'), '--json'], dir);
    const verifyReport = JSON.parse(verifyOut);
    assert.equal(verifyReport.valid, true);
    assert.equal(verifyReport.sealsVerified, 1);

    const replayOut = runCli(
      ['replay', '--dir', join(dir, '.ostrakol'), '--policy', './strict.yaml', '--format', 'json'],
      dir,
    );
    const replayBody = JSON.parse(replayOut);
    assert.equal(replayBody.report.totalToolCalls, 3);
    assert.equal(replayBody.report.newlyPaused, 1);

    // Tamper 1 line in colophon.jsonl and verify CLI fails with non-zero exit code
    const jsonlPath = join(dir, '.ostrakol/colophon.jsonl');
    const lines = readFileSync(jsonlPath, 'utf8').trim().split('\n');
    lines[1] = lines[1].replace('cli-test-agent', 'forged-agent');
    writeFileSync(jsonlPath, `${lines.join('\n')}\n`, 'utf8');

    assert.throws(() => runCli(['verify', '--dir', join(dir, '.ostrakol')], dir));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI demo runs cleanly end-to-end', () => {
  const out = runCli(['demo'], process.cwd());
  assert.match(out, /ARCHIVAL COLOPHON SEAL/);
  assert.match(out, /Replay against strict\.yaml/);
  assert.match(out, /HASH_MISMATCH/);
});
