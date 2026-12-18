import { readFile } from 'node:fs/promises';
import os from 'node:os';
import { createEvaluationState, evaluatePolicy, parsePolicyYaml } from '../packages/policy-engine/dist/index.js';

const policy = parsePolicyYaml(await readFile(new URL('../policies/default.yaml', import.meta.url), 'utf8'));
const scenarios = [
  { name: 'allow', tool: 'metrics.read', args: { service: 'checkout-api' } },
  { name: 'pause', tool: 'payments.refund', args: { amount: 500, invoice: 'SIMULATED' } },
  { name: 'veto', tool: 'shell.exec', args: { command: 'rm -rf /' } },
];
const iterations = Number(process.env.OSTRAKOL_BENCH_ITERATIONS ?? 20_000);
if (!Number.isSafeInteger(iterations) || iterations < 1) throw new Error('OSTRAKOL_BENCH_ITERATIONS must be a positive integer');

const results = scenarios.map((scenario) => {
  const context = { ...scenario, agentId: 'benchmark', runId: `bench-${scenario.name}`, timestampMs: 1_800_000_000_000 };
  const state = createEvaluationState();
  for (let i = 0; i < Math.min(iterations, 2_000); i += 1) evaluatePolicy(policy, context, state);
  const start = process.hrtime.bigint();
  for (let i = 0; i < iterations; i += 1) evaluatePolicy(policy, context, state);
  const elapsedMs = Number(process.hrtime.bigint() - start) / 1e6;
  return { scenario: scenario.name, iterations, elapsedMs: Number(elapsedMs.toFixed(2)), opsPerSecond: Math.round(iterations / (elapsedMs / 1_000)) };
});

console.log(JSON.stringify({
  benchmark: 'policy-evaluation-only',
  node: process.version,
  platform: `${os.platform()} ${os.release()} ${os.arch()}`,
  cpu: os.cpus()[0]?.model ?? 'unknown',
  logicalCpuCount: os.cpus().length,
  policy: policy.name,
  warmupIterationsPerScenario: Math.min(iterations, 2_000),
  results,
  limitations: 'Single process; excludes HTTP, PostgreSQL, inspector, network, and human approval latency.',
}, null, 2));
