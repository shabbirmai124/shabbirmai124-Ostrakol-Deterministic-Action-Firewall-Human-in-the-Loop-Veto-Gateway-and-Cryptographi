import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createOstrakol, OstrakonVetoError } from '@ostrakol/sdk';
import { ColophonLedger, formatColophonStamp } from '@ostrakol/colophon';
import { DEFAULT_POLICY_YAML, STRICT_POLICY_YAML } from '@ostrakol/server';
import { ANSI, strFlag, type ParsedArgs } from '../args.js';

export async function runDemo(parsed: ParsedArgs): Promise<number> {
  const serverUrl = strFlag(parsed.flags, 'server', 's');

  console.log(`\n${ANSI.bold}${ANSI.amber}OSTRAKOL INTERACTIVE ARCHITECTURE DEMO${ANSI.reset}`);
  console.log(`${ANSI.dim}1) Ostrakon Pause & Veto Gate  ·  2) Colophon SHA-256 Chain  ·  3) Strict Replay  ·  4) Tamper Proof${ANSI.reset}\n`);

  const workDir = serverUrl ? resolve('.ostrakol') : mkdtempSync(join(tmpdir(), 'ostrakol-demo-'));

  try {
    let stepPrompt = 0;
    const client = await createOstrakol({
      ostrakolDir: workDir,
      policyYaml: DEFAULT_POLICY_YAML,
      serverUrl,
      agentId: 'sre-finops-agent',
      environment: 'production',
      ...(serverUrl
        ? {}
        : {
            gateHandler: async (shard) => {
              stepPrompt += 1;
              console.log(`  ${ANSI.amber}[OSTRAKON PAUSE]${ANSI.reset} Shard ${shard.id} (${shard.tool}) — ${shard.reason}`);
              if (stepPrompt === 1) {
                console.log(`    ${ANSI.green}↳ Operator verdict: APPROVED${ANSI.reset} ("Ticket #482 verified")`);
                return { verdict: 'approved', reviewer: 'operator@ostrakol', reason: 'Ticket #482 verified' };
              }
              console.log(`    ${ANSI.red}↳ Operator verdict: VETOED${ANSI.reset} ("DROP TABLE blocked at Ostrakon gate")`);
              return { verdict: 'vetoed', reviewer: 'operator@ostrakol', reason: 'DROP TABLE blocked at Ostrakon gate' };
            },
          }),
    });

    const runId = await client.startRun();
    console.log(`Run ID: ${ANSI.cyan}${runId}${ANSI.reset}${serverUrl ? ` (streaming live to ${serverUrl})` : ''}\n`);

    const calls: Array<{ label: string; tool: string; args: Record<string, unknown> }> = [
      { label: 'Read diagnostic telemetry', tool: 'metrics.read', args: { service: 'checkout-api', window: '5m' } },
      { label: 'Attempt reading .env secret', tool: 'fs.readFile', args: { path: 'apps/api/.env.production' } },
      { label: 'Issue small Stripe refund ($45)', tool: 'stripe.refund', args: { amount: 45, invoice: 'inv_104' } },
      { label: 'Issue large Stripe refund ($1,850)', tool: 'stripe.refund', args: { amount: 1850, invoice: 'inv_991' } },
      { label: 'Execute DDL DROP TABLE', tool: 'sql.query', args: { query: 'DROP TABLE customer_billing;' } },
    ];

    for (const c of calls) {
      process.stdout.write(`• ${c.label}... `);
      try {
        const res = await client.executeToolCall({
          runId,
          tool: c.tool,
          args: c.args,
          execute: () => ({ status: 'ok', tool: c.tool }),
        });
        console.log(`${ANSI.green}EXECUTED${ANSI.reset} (${res.decision}${res.verdict ? `/${res.verdict}` : ''})`);
      } catch (err) {
        if (err instanceof OstrakonVetoError) {
          console.log(`${ANSI.red}HALTED (${err.ruleId ?? 'veto'})${ANSI.reset} — ${err.reason}`);
        } else {
          throw err;
        }
      }
    }

    const seal = await client.finishRun(runId, { seal: true });
    if (seal) {
      console.log(`\n${ANSI.green}${formatColophonStamp(seal)}${ANSI.reset}`);
    }

    const verification = await client.verifyLedger();
    console.log(`\nColophon Verification: ${verification.valid ? `${ANSI.green}INTACT${ANSI.reset}` : `${ANSI.red}FAILED${ANSI.reset}`} (${verification.totalEntries} chained entries)`);

    const replay = await client.replay(STRICT_POLICY_YAML, runId);
    console.log(`Replay against strict.yaml: ${replay.totalToolCalls} calls -> ${ANSI.amber}${replay.driftedCount} drifted${ANSI.reset} (+${replay.newlyVetoed} vetoed, +${replay.newlyPaused} paused)`);
    for (const item of replay.items.filter((i) => i.drifted)) {
      console.log(`  - ${item.tool}: ${item.originalDecision} -> ${ANSI.bold}${item.replayedDecision}${ANSI.reset} [${item.replayedRuleId}]`);
    }

    client.close();

    if (!serverUrl) {
      const jsonlPath = join(workDir, 'colophon.jsonl');
      const lines = readFileSync(jsonlPath, 'utf8').trim().split('\n');
      const tamperIndex = lines.findIndex((line) => line.includes('inv_104'));
      if (tamperIndex < 0) throw new Error('Demo refund entry missing from Colophon ledger');
      const tamperedEntry = JSON.parse(lines[tamperIndex]!) as { seq?: number };
      lines[tamperIndex] = lines[tamperIndex]!.replace('inv_104', 'inv_105');
      writeFileSync(jsonlPath, `${lines.join('\n')}\n`, 'utf8');
      const tampered = new ColophonLedger({ jsonlPath, dbPath: join(workDir, 'ostrakol.db') });
      const tamperReport = tampered.verify();
      console.log(`\nTamper Simulation (1-char edit in seq #${tamperedEntry.seq ?? 'unknown'}): valid=${tamperReport.valid}, detected=${ANSI.red}${tamperReport.issues[0]?.code}${ANSI.reset} at seq #${tamperReport.issues[0]?.seq}\n`);
      tampered.close();
    }

    return 0;
  } finally {
    if (!serverUrl) {
      rmSync(workDir, { recursive: true, force: true });
    }
  }
}
