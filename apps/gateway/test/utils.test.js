import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  canonical,
  changedPaths,
  deriveCostMicros,
  equalSecret,
  jsonDepth,
  luhn,
  parseKeyMap,
  resolveCostMicros,
  safeString,
  scrub,
  sign,
} from '../dist/utils.js';

test('canonical keys are locale-independent and arrays preserve order', () => {
  assert.equal(
    canonical({ z: 1, a: { d: 4, c: 3 }, values: [2, 1] }),
    '{"a":{"c":3,"d":4},"values":[2,1],"z":1}',
  );
});

test('signed requests are deterministic and secret-safe', () => {
  const body = { b: 2, a: 1 };
  assert.equal(sign('secret', '1700000000000', body), sign('secret', '1700000000000', { a: 1, b: 2 }));
  assert.notEqual(sign('other', '1700000000000', body), sign('secret', '1700000000000', body));
  assert.equal(equalSecret('a'.repeat(64), 'a'.repeat(64)), true);
  assert.equal(equalSecret('a'.repeat(64), 'b'.repeat(64)), false);
});

test('json depth and string limits fail safely', () => {
  let nested = { value: true };
  for (let index = 0; index < 40; index += 1) nested = { nested };
  assert.ok(jsonDepth(nested) > 32);
  assert.equal(safeString('valid', 5), 'valid');
  assert.equal(safeString('too long', 5), null);
  assert.equal(safeString(123), null);
});

test('prototype-sensitive keys and secrets are excluded during scrubbing', () => {
  const scrubbed = scrub({
    email: 'owner@example.com',
    card: '4111 1111 1111 1111',
    key: ['sk', 'abcdefghijklmnop'].join('-'),
    constructor: { hidden: 'value' },
  });
  assert.equal(scrubbed.email, '[REDACTED_EMAIL]');
  assert.equal(scrubbed.card, '[REDACTED_CARD]');
  assert.equal(scrubbed.key, '[REDACTED_SECRET]');
  assert.equal(Object.hasOwn(scrubbed, 'constructor'), false);
});

test('Luhn accepts valid cards and rejects invalid or short candidates', () => {
  assert.equal(luhn('4111111111111111'), true);
  assert.equal(luhn('4111111111111112'), false);
  assert.equal(luhn('123'), false);
});

test('changed paths report only redacted fields', () => {
  assert.deepEqual(
    changedPaths(
      { email: 'owner@example.com', invoice: 'INV-1' },
      { email: '[REDACTED_EMAIL]', invoice: 'INV-1' },
    ),
    ['$.email'],
  );
});

test('exact integer micro-unit conversion avoids float rounding', () => {
  assert.equal(deriveCostMicros({ amount_micros: 250000 }), 250000);
  assert.equal(deriveCostMicros({ amount: 0.1 }), 100000);
  assert.equal(deriveCostMicros({ amount: 0.29 }), 290000);
  assert.throws(() => deriveCostMicros({ amount_micros: -1 }), /safe integer/);
  assert.throws(() => deriveCostMicros({ amount_micros: 1.5 }), /safe integer/);
  assert.throws(() => deriveCostMicros({ amount: 0.0000001 }), /six decimal places/);
});

test('budget reservation never falls below argument-derived cost', () => {
  assert.equal(
    resolveCostMicros(
      { estimatedCostMicros: 10 },
      { amount_micros: 100 },
    ),
    100,
  );
  assert.equal(
    resolveCostMicros(
      { estimatedCostMicros: 250000 },
      {},
    ),
    250000,
  );
  assert.throws(
    () => resolveCostMicros({ estimatedCostMicros: -1 }, {}),
    /estimatedCostMicros must be a non-negative safe integer/,
  );
});

test('credential maps reject non-object JSON', () => {
  assert.deepEqual([...parseKeyMap('{"agent":"secret"}')], [['agent', 'secret']]);
  assert.throws(() => parseKeyMap('["secret"]'), /JSON object/);
  assert.equal(parseKeyMap(undefined).size, 0);
});

test('scrub redacts GitHub tokens, Bearer headers, and PEM private keys', () => {
  const samplePem = ['-----BEGIN', ' PRIVATE KEY-----', '\nabc\n', '-----END', ' PRIVATE KEY-----'].join('');
  const scrubbed = scrub({
    gh: ['ghp_', 'a'.repeat(24)].join(''),
    auth: `Bearer ${'b'.repeat(24)}`,
    pem: samplePem,
    protoCheck: { ['__proto__']: { polluted: true }, safe: 'ok' },
  });
  assert.equal(scrubbed.gh, '[REDACTED_SECRET]');
  assert.equal(scrubbed.auth, 'Bearer [REDACTED_TOKEN]');
  assert.equal(scrubbed.pem, '[REDACTED_PRIVATE_KEY]');
  assert.equal(canonical({ a: 1, constructor: { bad: true } }), '{"a":1}');
});
