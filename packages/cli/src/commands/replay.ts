import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { loadPolicyFile, replayAuditChain } from '@ostrakol/policy-engine';
import { ColophonLedger } from '@ostrakol/colophon';
import { ANSI, boolFlag, strFlag, type ParsedArgs } from '../args.js';

function badgeForDecision(decision: string): string {
  if (decision === 'veto') return `${ANSI.red}VETO ${ANSI.reset}`;
  if (decision === 'pause') return `${ANSI.amber}PAUSE${ANSI.reset}`;
  return `${ANSI.green}ALLOW${ANSI.reset}`;
}

export async function runReplay(parsed: ParsedArgs): Promise<number> {
  const policyPath = strFlag(parsed.flags, 'policy', 'p') ?? parsed.positionals[0] ?? './strict.yaml';
  const resolvedPolicyPath = resolve(policyPath);
  if (!existsSync(resolvedPolicyPath)) {
    console.error(`${ANSI.red}Error:${ANSI.reset} Policy file not found: ${resolvedPolicyPath}`);
    return 1;
  }

  const dir = resolve(strFlag(parsed.flags, 'dir', 'd') ?? '.ostrakol');
  const ledgerPath = resolve(strFlag(parsed.flags, 'ledger', 'l') ?? resolve(dir, 'colophon.jsonl'));
  if (!existsSync(ledgerPath)) {
    console.error(`${ANSI.red}Error:${ANSI.reset} Colophon ledger not found at ${ledgerPath}. Run "ostrakol init" or "ostrakol demo" first.`);
    return 1;
  }

  const pubKeyPath = resolve(strFlag(parsed.flags, 'pub-key', 'k') ?? resolve(dir, 'keys/colophon.pub.pem'));
  const publicKeyPem = existsSync(pubKeyPath) ? readFileSync(pubKeyPath, 'utf8') : undefined;
  const runId = strFlag(parsed.flags, 'run', 'r');
  const format = strFlag(parsed.flags, 'format', 'f') ?? 'table';
  const allowTampered = boolFlag(parsed.flags, 'allow-tampered');
  const failOnDrift = boolFlag(parsed.flags, 'fail-on-drift');

  const ledger = new ColophonLedger({
    jsonlPath: ledgerPath,
    dbPath: resolve(dir, 'ostrakol.db'),
    publicKeyPem,
  });

  try {
    const verification = ledger.verify();
    if (!verification.valid && !allowTampered) {
      console.error(`${ANSI.red}${ANSI.bold}ABORTED:${ANSI.reset} Colophon ledger failed cryptographic verification!`);
      for (const issue of verification.issues) {
        console.error(`  - seq #${issue.seq}: [${issue.code}] ${issue.message}`);
      }
      console.error(`Pass --allow-tampered to inspect anyway.`);
      return 1;
    }

    const { policy } = await loadPolicyFile(resolvedPolicyPath);
    const events = ledger.extractReplayEvents(runId);
    const report = replayAuditChain(events, policy, runId ? { runId } : undefined);

    if (format === 'json') {
      console.log(JSON.stringify({ verification, report }, null, 2));
      return failOnDrift && report.driftedCount > 0 ? 2 : 0;
    }

    if (format === 'markdown') {
      console.log(`### Ostrakol Deterministic Policy Replay — \`${report.policyName}\``);
      console.log(`- **Policy Hash:** \`${report.policyHash.slice(0, 16)}…\``);
      console.log(`- **Calls Evaluated:** ${report.totalToolCalls} | **Drifted:** ${report.driftedCount} | **Newly Vetoed:** ${report.newlyVetoed} | **Newly Paused:** ${report.newlyPaused}\n`);
      console.log(`| Seq | Tool | Original | Replayed | Rule | Reason |`);
      console.log(`| ---: | :--- | :--- | :--- | :--- | :--- |`);
      for (const item of report.items) {
        console.log(
          `| ${item.seq} | \`${item.tool}\` | ${item.originalDecision} | **${item.replayedDecision}** | \`${item.replayedRuleId ?? 'default'}\` | ${item.replayedReason} |`,
        );
      }
      return failOnDrift && report.driftedCount > 0 ? 2 : 0;
    }

    console.log(`\n${ANSI.bold}OSTRAKOL DETERMINISTIC REPLAY${ANSI.reset}`);
    console.log(`Policy      : ${ANSI.cyan}${report.policyName}${ANSI.reset} (${ANSI.dim}${report.policyHash.slice(0, 16)}…${ANSI.reset})`);
    console.log(`Ledger      : ${ledgerPath} (${verification.valid ? `${ANSI.green}SHA-256 Verified${ANSI.reset}` : `${ANSI.red}TAMPERED${ANSI.reset}`})`);
    console.log(`Evaluated   : ${report.totalToolCalls} tool calls  |  Unchanged: ${report.unchangedCount}  |  Drifted: ${report.driftedCount > 0 ? `${ANSI.amber}${report.driftedCount}${ANSI.reset}` : '0'}`);
    console.log(`Drift Delta : +${report.newlyVetoed} vetoed, +${report.newlyPaused} paused, +${report.newlyAllowed} allowed\n`);

    if (report.items.length === 0) {
      console.log(`${ANSI.dim}No tool.proposed events found in ledger.${ANSI.reset}\n`);
    } else {
      for (const item of report.items) {
        const marker = item.drifted ? `${ANSI.amber}DRIFT${ANSI.reset}` : `${ANSI.dim}SAME ${ANSI.reset}`;
        const ruleTag = item.replayedRuleId ?? 'default_action';
        console.log(
          `  #${String(item.seq).padStart(3, '0')}  ${marker}  ${badgeForDecision(item.originalDecision)} -> ${badgeForDecision(item.replayedDecision)}  ${ANSI.bold}${item.tool}${ANSI.reset}  ${ANSI.dim}[${ruleTag}]${ANSI.reset}`,
        );
        if (item.drifted) {
          console.log(`         ${ANSI.dim}↳ ${item.replayedReason}${ANSI.reset}`);
        }
      }
      console.log('');
    }

    return failOnDrift && report.driftedCount > 0 ? 2 : 0;
  } finally {
    ledger.close();
  }
}
