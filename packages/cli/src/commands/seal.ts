import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { hashCanonical } from '@ostrakol/policy-engine';
import { ColophonLedger, formatColophonStamp } from '@ostrakol/colophon';
import { ANSI, boolFlag, strFlag, type ParsedArgs } from '../args.js';

export async function runSeal(parsed: ParsedArgs): Promise<number> {
  const dir = resolve(strFlag(parsed.flags, 'dir', 'd') ?? '.ostrakol');
  const ledgerPath = resolve(strFlag(parsed.flags, 'ledger', 'l') ?? resolve(dir, 'colophon.jsonl'));
  const privKeyPath = resolve(strFlag(parsed.flags, 'priv-key') ?? resolve(dir, 'keys/colophon.key.pem'));
  const pubKeyPath = resolve(strFlag(parsed.flags, 'pub-key', 'k') ?? resolve(dir, 'keys/colophon.pub.pem'));
  const runId = strFlag(parsed.flags, 'run', 'r');
  const jsonMode = boolFlag(parsed.flags, 'json');

  if (!existsSync(ledgerPath)) {
    console.error(`${ANSI.red}Error:${ANSI.reset} Colophon ledger not found: ${ledgerPath}`);
    return 1;
  }

  const privateKeyPem = existsSync(privKeyPath) ? readFileSync(privKeyPath, 'utf8') : undefined;
  const publicKeyPem = existsSync(pubKeyPath) ? readFileSync(pubKeyPath, 'utf8') : undefined;
  const keyId = publicKeyPem ? hashCanonical('ostrakol:key', publicKeyPem).slice(0, 16) : undefined;

  const ledger = new ColophonLedger({
    jsonlPath: ledgerPath,
    dbPath: resolve(dir, 'ostrakol.db'),
    privateKeyPem,
    publicKeyPem,
    keyId,
  });

  try {
    const seal = await ledger.seal({ runId });
    if (jsonMode) {
      console.log(JSON.stringify(seal, null, 2));
    } else {
      console.log(`\n${ANSI.green}${formatColophonStamp(seal)}${ANSI.reset}\n`);
    }
    return 0;
  } finally {
    ledger.close();
  }
}
