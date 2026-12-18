import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { ColophonLedger } from '@ostrakol/colophon';
import { ANSI, boolFlag, strFlag, type ParsedArgs } from '../args.js';

export async function runVerify(parsed: ParsedArgs): Promise<number> {
  const dir = resolve(strFlag(parsed.flags, 'dir', 'd') ?? '.ostrakol');
  const ledgerPath = resolve(strFlag(parsed.flags, 'ledger', 'l') ?? resolve(dir, 'colophon.jsonl'));
  const pubKeyPath = resolve(strFlag(parsed.flags, 'pub-key', 'k') ?? resolve(dir, 'keys/colophon.pub.pem'));
  const jsonMode = boolFlag(parsed.flags, 'json');

  if (!existsSync(ledgerPath)) {
    console.error(`${ANSI.red}Error:${ANSI.reset} Colophon ledger not found: ${ledgerPath}`);
    return 1;
  }

  const publicKeyPem = existsSync(pubKeyPath) ? readFileSync(pubKeyPath, 'utf8') : undefined;
  const ledger = new ColophonLedger({
    jsonlPath: ledgerPath,
    dbPath: resolve(dir, 'ostrakol.db'),
    publicKeyPem,
  });

  try {
    const report = ledger.verify();
    if (jsonMode) {
      console.log(JSON.stringify(report, null, 2));
      return report.valid ? 0 : 1;
    }

    console.log(`\n${ANSI.bold}OSTRAKOL COLOPHON VERIFICATION${ANSI.reset}`);
    console.log(`Ledger     : ${ledgerPath}`);
    console.log(`Entries    : ${report.totalEntries}  |  Ed25519 Sigs: ${report.verifiedSignatures}  |  Seals: ${report.sealsVerified}`);
    console.log(`Tail Hash  : ${ANSI.dim}${report.tailHash ?? 'none'}${ANSI.reset}`);

    if (report.valid) {
      console.log(`Status     : ${ANSI.green}${ANSI.bold}VERIFIED INTACT${ANSI.reset} (0 cryptographic anomalies)\n`);
      return 0;
    }

    console.log(`Status     : ${ANSI.red}${ANSI.bold}TAMPERING DETECTED${ANSI.reset} (${report.issues.length} issue(s))\n`);
    for (const issue of report.issues) {
      console.error(`  ${ANSI.red}✗${ANSI.reset} seq #${issue.seq} [${issue.code}] ${issue.message}`);
      if (issue.expected && issue.actual) {
        console.error(`      expected: ${issue.expected}`);
        console.error(`      actual  : ${issue.actual}`);
      }
    }
    console.log('');
    return 1;
  } finally {
    ledger.close();
  }
}
