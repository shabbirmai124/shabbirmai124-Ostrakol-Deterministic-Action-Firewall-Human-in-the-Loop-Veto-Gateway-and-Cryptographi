import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { OstrakonGateServer, STRICT_POLICY_YAML } from '../dist/index.js';
import { createOstrakol, generateColophonKeyPair, OstrakonVetoError } from '@ostrakol/sdk';
import { mkdirSync, writeFileSync } from 'node:fs';

test('OstrakonGateServer enforces remote Ostrakon pause/approve/veto, replay, and seal over HTTP', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ostrakol-server-'));
  const keysDir = join(dir, 'keys');
  mkdirSync(keysDir, { recursive: true });
  const keys = generateColophonKeyPair();
  writeFileSync(join(keysDir, 'colophon.key.pem'), keys.privateKeyPem, 'utf8');
  writeFileSync(join(keysDir, 'colophon.pub.pem'), keys.publicKeyPem, 'utf8');

  const server = new OstrakonGateServer({
    port: 0,
    ostrakolDir: dir,
  });

  try {
    const { url } = await server.start();

    const client = await createOstrakol({
      serverUrl: url,
      agentId: 'remote-finops-agent',
    });

    const runId = await client.startRun('run-remote-1');

    // Allowed read
    const readOut = await client.executeToolCall({
      runId,
      tool: 'metrics.read',
      args: { service: 'ledger' },
      execute: () => ({ ok: true }),
    });
    assert.deepEqual(readOut.result, { ok: true });

    // Paused refund > $250 — approve concurrently via HTTP verdict API
    const refundPromise = client.executeToolCall({
      runId,
      tool: 'stripe.refund',
      args: { amount: 750, invoice: 'inv_750' },
      execute: ({ amount }) => ({ refunded: amount }),
    });

    // Poll briefly until pending shard appears
    let pendingShard = null;
    for (let i = 0; i < 40; i++) {
      const listRes = await fetch(`${url}/api/shards?status=pending`);
      const body = await listRes.json();
      if (body.shards.length > 0) {
        pendingShard = body.shards[0];
        break;
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.ok(pendingShard, 'Expected pending Ostrakon shard on server');
    assert.equal(pendingShard.tool, 'stripe.refund');

    const verdictRes = await fetch(`${url}/api/shards/${pendingShard.id}/verdict`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ verdict: 'approved', reviewer: 'qa@ostrakol', reason: 'Confirmed ticket #42' }),
    });
    assert.equal(verdictRes.status, 200);

    const refundOut = await refundPromise;
    assert.equal(refundOut.verdict, 'approved');
    assert.deepEqual(refundOut.result, { refunded: 750 });

    // Paused SQL drop — veto via HTTP verdict API
    const sqlPromise = client.executeToolCall({
      runId,
      tool: 'sql.query',
      args: { query: 'DROP TABLE users;' },
      execute: () => ({ dropped: true }),
    });

    let sqlShard = null;
    for (let i = 0; i < 40; i++) {
      const listRes = await fetch(`${url}/api/shards?status=pending`);
      const body = await listRes.json();
      if (body.shards.length > 0) {
        sqlShard = body.shards[0];
        break;
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.ok(sqlShard);

    await fetch(`${url}/api/shards/${sqlShard.id}/verdict`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ verdict: 'vetoed', reviewer: 'qa@ostrakol', reason: 'Never drop users!' }),
    });

    await assert.rejects(() => sqlPromise, OstrakonVetoError);

    await client.finishRun(runId, { seal: true });

    // Verify & Replay against strict.yaml
    const verifyRes = await fetch(`${url}/api/colophon/verify`);
    const verifyBody = await verifyRes.json();
    assert.equal(verifyBody.valid, true);
    assert.ok(verifyBody.sealsVerified >= 1);

    const replayRes = await fetch(`${url}/api/replay`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ policyYaml: STRICT_POLICY_YAML, runId }),
    });
    const replayBody = await replayRes.json();
    assert.equal(replayBody.report.totalToolCalls, 3);
    assert.equal(replayBody.report.newlyVetoed, 1);

    const tamperRes = await fetch(`${url}/api/colophon/simulate-tamper`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({}),
    });
    const tamperBody = await tamperRes.json();
    assert.equal(tamperBody.report.valid, false);

    // Real ledger remains intact after non-destructive simulation
    const verifyAfterRes = await fetch(`${url}/api/colophon/verify`);
    assert.equal((await verifyAfterRes.json()).valid, true);

    // Verify HTTP security response headers are enforced
    assert.equal(verifyAfterRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(verifyAfterRes.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
    assert.equal(verifyAfterRes.headers.get('cross-origin-resource-policy'), 'same-origin');
    assert.ok(verifyAfterRes.headers.get('content-security-policy')?.includes("object-src 'none'"));

    // Verify atomic terminal transition returns 409 Conflict instead of overwriting history
    const conflictRes = await fetch(`${url}/api/shards/${pendingShard.id}/verdict`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ verdict: 'vetoed', reviewer: 'attacker@example', reason: 'Rewrite attempt' }),
    });
    assert.equal(conflictRes.status, 409);

    // Verify oversized JSON payloads are rejected with 413 Payload Too Large
    const oversizedRes = await fetch(`${url}/api/gate/propose`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ tool: 'metrics.read', args: { pad: 'x'.repeat(1_100_000) } }),
    });
    assert.equal(oversizedRes.status, 413);

    client.close();
  } finally {
    await server.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});
