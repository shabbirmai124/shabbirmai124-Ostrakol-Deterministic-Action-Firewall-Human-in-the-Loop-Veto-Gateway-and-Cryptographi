import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { parsePolicyYaml } from '@ostrakol/policy-engine';
import { ColophonLedger, generateColophonKeyPair } from '@ostrakol/colophon';
import { DEFAULT_POLICY_YAML, STRICT_POLICY_YAML } from '@ostrakol/server';
import { ANSI, boolFlag, strFlag, type ParsedArgs } from '../args.js';

export async function runInit(parsed: ParsedArgs): Promise<number> {
  const targetDir = resolve(strFlag(parsed.flags, 'dir', 'd') ?? process.cwd());
  const force = boolFlag(parsed.flags, 'force', 'f');
  const ostrakolDir = join(targetDir, '.ostrakol');
  const keysDir = join(ostrakolDir, 'keys');

  mkdirSync(keysDir, { recursive: true, mode: 0o700 });

  const defaultPolicyPath = join(targetDir, 'ostrakol.yaml');
  const strictPolicyPath = join(targetDir, 'strict.yaml');
  const privKeyPath = join(keysDir, 'colophon.key.pem');
  const pubKeyPath = join(keysDir, 'colophon.pub.pem');
  const jsonlPath = join(ostrakolDir, 'colophon.jsonl');
  const dbPath = join(ostrakolDir, 'ostrakol.db');

  const created: string[] = [];

  if (force || !existsSync(defaultPolicyPath)) {
    writeFileSync(defaultPolicyPath, DEFAULT_POLICY_YAML, 'utf8');
    created.push('ostrakol.yaml');
  }
  if (force || !existsSync(strictPolicyPath)) {
    writeFileSync(strictPolicyPath, STRICT_POLICY_YAML, 'utf8');
    created.push('strict.yaml');
  }

  let keys = {
    keyId: '',
    privateKeyPem: '',
    publicKeyPem: '',
  };

  if (force || !existsSync(privKeyPath) || !existsSync(pubKeyPath)) {
    keys = generateColophonKeyPair();
    writeFileSync(privKeyPath, keys.privateKeyPem, { encoding: 'utf8', mode: 0o600 });
    writeFileSync(pubKeyPath, keys.publicKeyPem, 'utf8');
    created.push('.ostrakol/keys/colophon.key.pem', '.ostrakol/keys/colophon.pub.pem');
  } else {
    keys.privateKeyPem = readFileSync(privKeyPath, 'utf8');
    keys.publicKeyPem = readFileSync(pubKeyPath, 'utf8');
  }

  const defaultPolicy = parsePolicyYaml(readFileSync(defaultPolicyPath, 'utf8'));
  const ledger = new ColophonLedger({
    jsonlPath,
    dbPath,
    privateKeyPem: keys.privateKeyPem,
    publicKeyPem: keys.publicKeyPem,
    keyId: keys.keyId || undefined,
  });
  const genesis = await ledger.ensureGenesis({
    initializedIn: targetDir,
    policyName: defaultPolicy.name,
    policyHash: defaultPolicy.policyHash,
  });
  if (genesis) {
    created.push('.ostrakol/colophon.jsonl', '.ostrakol/ostrakol.db');
  }
  ledger.close();

  const gitignorePath = join(targetDir, '.gitignore');
  const ignoreRules = ['.ostrakol/keys/*.key.pem', '.ostrakol/ostrakol.db*'];
  const existingIgnore = existsSync(gitignorePath) ? readFileSync(gitignorePath, 'utf8') : '';
  const missingIgnore = ignoreRules.filter((r) => !existingIgnore.includes(r));
  if (missingIgnore.length > 0) {
    const prefix = existingIgnore && !existingIgnore.endsWith('\n') ? '\n' : '';
    writeFileSync(gitignorePath, `${existingIgnore}${prefix}${missingIgnore.join('\n')}\n`, 'utf8');
    created.push('.gitignore');
  }

  console.log(`\n${ANSI.bold}${ANSI.amber}OSTRAKOL${ANSI.reset} ${ANSI.dim}(OSS-truh-kawl)${ANSI.reset}`);
  console.log(`${ANSI.dim}Deterministic veto and cryptographic proof for autonomous AI.${ANSI.reset}\n`);
  console.log(`Initialized workspace in ${ANSI.cyan}${targetDir}${ANSI.reset}`);
  if (created.length > 0) {
    console.log(`Created / updated:`);
    for (const item of created) {
      console.log(`  ${ANSI.green}✓${ANSI.reset} ${item}`);
    }
  } else {
    console.log(`${ANSI.dim}Workspace already initialized (pass --force to regenerate configs/keys).${ANSI.reset}`);
  }
  console.log(`\nNext commands:`);
  console.log(`  ${ANSI.cyan}ostrakol serve${ANSI.reset}                       Launch Ostrakon Gate Server & Web UI`);
  console.log(`  ${ANSI.cyan}ostrakol demo${ANSI.reset}                        Run interactive agent veto & Colophon demo`);
  console.log(`  ${ANSI.cyan}ostrakol verify${ANSI.reset}                      Verify SHA-256 chain & Ed25519 seals`);
  console.log(`  ${ANSI.cyan}ostrakol replay --policy ./strict.yaml${ANSI.reset} Replay historical runs against strict policy\n`);
  return 0;
}
