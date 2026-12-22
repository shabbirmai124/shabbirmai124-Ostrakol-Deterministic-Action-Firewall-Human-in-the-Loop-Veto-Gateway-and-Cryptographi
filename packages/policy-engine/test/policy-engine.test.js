import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  canonicalJson,
  parsePolicyYaml,
  evaluatePolicy,
  createEvaluationState,
  replayAuditChain,
  redactSecrets,
  passesLuhn,
  compileRegex,
  PolicyValidationError,
} from '../dist/index.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '../../..');

test('canonicalJson produces identical output regardless of key insertion order', () => {
  const a = { z: 1, a: { d: 4, b: [true, null, -0, { y: 2, x: 1 }] } };
  const b = { a: { b: [true, null, 0, { x: 1, y: 2 }], d: 4 }, z: 1 };
  assert.equal(canonicalJson(a), canonicalJson(b));
});

test('JavaScript regex validation rejects PCRE inline flags instead of translating them', () => {
  assert.throws(() => compileRegex('(?i)DROP'), /PCRE inline flags are unsupported/);
  assert.equal(compileRegex('[Dd][Rr][Oo][Pp]').test('dRoP'), true);
});

test('default.yaml and strict.yaml parse cleanly with distinct policyHashes', async () => {
  const defaultYaml = await readFile(resolve(rootDir, 'policies/default.yaml'), 'utf8');
  const strictYaml = await readFile(resolve(rootDir, 'policies/strict.yaml'), 'utf8');
  const defaultPol = parsePolicyYaml(defaultYaml);
  const strictPol = parsePolicyYaml(strictYaml);

  assert.equal(defaultPol.name, 'ostrakol-default');
  assert.equal(strictPol.name, 'ostrakol-strict');
  assert.equal(defaultPol.policyHash.length, 64);
  assert.notEqual(defaultPol.policyHash, strictPol.policyHash);
});

test('highest severity/action precedence always wins: veto > pause > allow regardless of rule order', () => {
  const pol = parsePolicyYaml(`
version: "1"
name: precedence-test
default_action: allow
rules:
  - id: permissive-first
    severity: low
    action: allow
    reason: Broad allow rule placed first
    match:
      tool: "sql.*"
  - id: pause-middle
    severity: medium
    action: pause
    reason: Pause SQL writes
    match:
      tool: "sql.*"
      args:
        regex_any:
          - '[Uu][Pp][Dd][Aa][Tt][Ee]'
  - id: veto-last
    severity: critical
    action: veto
    reason: Never drop tables
    match:
      tool: "sql.*"
      args:
        regex_any:
          - '[Dd][Rr][Oo][Pp]'
`);

  const res = evaluatePolicy(pol, {
    tool: 'sql.query',
    args: { query: 'SELECT 1; dRoP tAbLe users;--' },
  });
  assert.equal(res.decision, 'veto');
  assert.equal(res.matchedRuleId, 'veto-last');
  assert.deepEqual(res.matchedRuleIds, ['veto-last', 'permissive-first']);
});

test('exact integer micro-units prevent floating-point budget bypasses (0.10 + 0.20 = 0.30)', () => {
  const pol = parsePolicyYaml(`
version: "1"
name: micro-budget-test
default_action: allow
max_session_micros: 300000
rules: []
`);
  const state = createEvaluationState();
  const r1 = evaluatePolicy(pol, { runId: 's1', tool: 'stripe.refund', args: { amount: 0.1 } }, state);
  const r2 = evaluatePolicy(pol, { runId: 's1', tool: 'stripe.refund', args: { amount: 0.2 } }, state);
  assert.equal(r1.decision, 'allow');
  assert.equal(r2.decision, 'allow');
  assert.equal(r2.sessionSpendMicros, 300_000);

  const r3 = evaluatePolicy(pol, { runId: 's1', tool: 'stripe.refund', args: { amount_micros: 1 } }, state);
  assert.equal(r3.decision, 'veto');
  assert.equal(r3.matchedRuleId, 'ostrakon-session-budget-cap');
});

test('Luhn checksum redacts valid payment cards without breaking order IDs', () => {
  assert.equal(passesLuhn('4111-1111-1111-1111'), true);
  assert.equal(passesLuhn('4111111111111112'), false);

  const pol = parsePolicyYaml(`
version: "1"
name: redact-test
default_action: allow
redaction:
  patterns:
    - 'sk-[A-Za-z0-9]{16,}'
  luhn_cards: true
  emails: true
rules: []
`);
  const clean = redactSecrets(
    {
      apiKey: ['sk', 'supersecret1234567890'].join('-'),
      card: '4111-1111-1111-1111',
      orderId: '4111111111111112',
      userEmail: 'alice@example.com',
    },
    pol,
  );
  assert.match(String(clean.apiKey), /^\[REDACTED:[a-f0-9]{8}\]$/);
  assert.match(String(clean.card), /^\[REDACTED_PAN:[a-f0-9]{8}\]$/);
  assert.equal(clean.orderId, '4111111111111112');
  assert.match(String(clean.userEmail), /^\[REDACTED_EMAIL:[a-f0-9]{8}\]$/);
});

test('adversarial bypass attempts: prototype keys, deep JSON nesting, and ReDoS patterns fail safely', () => {
  const pol = parsePolicyYaml(`
version: "1"
name: adversarial-test
default_action: allow
rules:
  - id: check-constructor
    action: allow
    match:
      tool: "test.tool"
      args:
        where:
          __proto__.polluted: true
`);
  const safeRes = evaluatePolicy(pol, { tool: 'test.tool', args: { normal: 1 } });
  assert.equal(safeRes.decision, 'allow');

  // Deep nesting fails closed with veto
  let deep = { leaf: 'x' };
  for (let i = 0; i < 40; i++) deep = { nested: deep };
  const deepRes = evaluatePolicy(pol, { tool: 'test.tool', args: deep });
  assert.equal(deepRes.decision, 'veto');
  assert.equal(deepRes.matchedRuleId, 'ostrakon-depth-guard');

  // Catastrophic backtracking regex rejected at load time
  assert.throws(
    () =>
      parsePolicyYaml(`
version: "1"
default_action: allow
rules:
  - id: redos
    action: veto
    match:
      tool: "sql.*"
      args:
        regex_any:
          - '(a+)+$'
`),
    PolicyValidationError,
  );
});

test('evaluatePolicy enforces Windows & POSIX path globs, SQL regexes, and financial thresholds', async () => {
  const defaultPol = parsePolicyYaml(await readFile(resolve(rootDir, 'policies/default.yaml'), 'utf8'));
  const strictPol = parsePolicyYaml(await readFile(resolve(rootDir, 'policies/strict.yaml'), 'utf8'));

  const envRead = evaluatePolicy(defaultPol, {
    tool: 'fs.readFile',
    args: { path: 'apps\\api\\.env.production' },
  });
  assert.equal(envRead.decision, 'veto');
  assert.equal(envRead.matchedRuleId, 'veto-secret-exfiltration');

  const sqlDrop = evaluatePolicy(defaultPol, {
    tool: 'sql.query',
    args: { query: 'drop table users;' },
  });
  assert.equal(sqlDrop.decision, 'pause');

  const sqlDropStrict = evaluatePolicy(strictPol, {
    tool: 'sql.query',
    args: { query: 'drop table users;' },
  });
  assert.equal(sqlDropStrict.decision, 'veto');

  const smallRefundDefault = evaluatePolicy(defaultPol, {
    tool: 'stripe.refund',
    args: { amount: 45, currency: 'USD' },
  });
  assert.equal(smallRefundDefault.decision, 'allow');

  const smallRefundStrict = evaluatePolicy(strictPol, {
    tool: 'stripe.refund',
    args: { amount: 45, currency: 'USD' },
  });
  assert.equal(smallRefundStrict.decision, 'pause');

  const untrustedFetch = evaluatePolicy(strictPol, {
    tool: 'http.post',
    args: { url: 'https://evil-exfil.example.com/dump' },
  });
  assert.equal(untrustedFetch.decision, 'veto');
  assert.equal(untrustedFetch.matchedRuleId, 'strict-veto-untrusted-egress');
});

test('replayAuditChain detects policy drift across default -> strict', async () => {
  const strictPol = parsePolicyYaml(await readFile(resolve(rootDir, 'policies/strict.yaml'), 'utf8'));
  const report = replayAuditChain(
    [
      {
        seq: 1,
        runId: 'run-1',
        timestamp: '2026-12-18T00:00:00.000Z',
        tool: 'metrics.read',
        args: { metric: 'cpu' },
        originalDecision: 'allow',
      },
      {
        seq: 2,
        runId: 'run-1',
        timestamp: '2026-12-18T00:00:01.000Z',
        tool: 'stripe.refund',
        args: { amount: 50 },
        originalDecision: 'allow',
      },
      {
        seq: 3,
        runId: 'run-1',
        timestamp: '2026-12-18T00:00:02.000Z',
        tool: 'sql.query',
        args: { query: 'DROP TABLE invoices;' },
        originalDecision: 'pause',
        originalHumanVerdict: 'vetoed',
      },
    ],
    strictPol,
  );

  assert.equal(report.totalToolCalls, 3);
  assert.equal(report.unchangedCount, 1);
  assert.equal(report.driftedCount, 2);
  assert.equal(report.newlyPaused, 1);
  assert.equal(report.newlyVetoed, 1);
  assert.equal(report.transitions['allow -> pause'], 1);
  assert.equal(report.transitions['pause -> veto'], 1);
});
