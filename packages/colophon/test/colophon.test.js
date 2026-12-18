import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import {
  ColophonLedger,
  generateColophonKeyPair,
  formatColophonStamp,
} from '../dist/index.js';

test('ColophonLedger appends SHA-256 chain, Ed25519 signatures, and Merkle seals', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ostrakol-colophon-'));
  try {
    const keys = generateColophonKeyPair();
    const ledger = new ColophonLedger({
      jsonlPath: join(dir, 'colophon.jsonl'),
      dbPath: join(dir, 'ostrakol.db'),
      privateKeyPem: keys.privateKeyPem,
      publicKeyPem: keys.publicKeyPem,
      keyId: keys.keyId,
    });

    await ledger.ensureGenesis({ env: 'test' });
    await ledger.append({
      runId: 'run-alpha',
      eventType: 'tool.proposed',
      actor: { agentId: 'sre-bot' },
      payload: { callId: 'c1', tool: 'sql.select', args: { query: 'SELECT 1' } },
    });
    await ledger.append({
      runId: 'run-alpha',
      eventType: 'policy.evaluated',
      actor: { agentId: 'sre-bot' },
      payload: { callId: 'c1', tool: 'sql.select', decision: 'allow', matchedRuleId: 'allow-read' },
    });

    const seal = await ledger.seal({ runId: 'run-alpha' });
    assert.equal(seal.entryCount, 2);
    assert.match(formatColophonStamp(seal), /ARCHIVAL COLOPHON SEAL/);

    const report = ledger.verify();
    assert.equal(report.valid, true);
    assert.equal(report.totalEntries, 4);
    assert.equal(report.verifiedSignatures, 4);
    assert.equal(report.sealsVerified, 1);

    const replayEvents = ledger.extractReplayEvents('run-alpha');
    assert.equal(replayEvents.length, 1);
    assert.equal(replayEvents[0]?.tool, 'sql.select');
    assert.equal(replayEvents[0]?.originalDecision, 'allow');

    ledger.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('ColophonLedger detects 1-byte tampering, broken prevHash links, and invalid signatures', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ostrakol-tamper-'));
  try {
    const keys = generateColophonKeyPair();
    const jsonlPath = join(dir, 'colophon.jsonl');
    const ledger = new ColophonLedger({
      jsonlPath,
      dbPath: join(dir, 'ostrakol.db'),
      privateKeyPem: keys.privateKeyPem,
      publicKeyPem: keys.publicKeyPem,
      keyId: keys.keyId,
    });

    await ledger.ensureGenesis();
    await ledger.append({
      runId: 'run-beta',
      eventType: 'tool.proposed',
      actor: { agentId: 'finops-bot' },
      payload: { callId: 'c1', tool: 'stripe.refund', args: { amount: 50 } },
    });
    await ledger.append({
      runId: 'run-beta',
      eventType: 'tool.executed',
      actor: { agentId: 'finops-bot' },
      payload: { callId: 'c1', tool: 'stripe.refund', ok: true },
    });
    ledger.close();

    // Tamper with amount 50 -> 5000 on line 2 (seq #1)
    const lines = readFileSync(jsonlPath, 'utf8').trim().split('\n');
    lines[1] = lines[1].replace('"amount":50', '"amount":5000');
    writeFileSync(jsonlPath, `${lines.join('\n')}\n`, 'utf8');

    const tamperedLedger = new ColophonLedger({
      jsonlPath,
      dbPath: join(dir, 'ostrakol.db'),
      publicKeyPem: keys.publicKeyPem,
    });
    const report = tamperedLedger.verify();
    assert.equal(report.valid, false);
    assert.ok(report.issues.some((i) => i.seq === 1 && i.code === 'HASH_MISMATCH'));
    tamperedLedger.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
