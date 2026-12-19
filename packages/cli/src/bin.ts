#!/usr/bin/env node
import { existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { OstrakonGateServer } from '@ostrakol/server';
import { ANSI, boolFlag, parseCliArgs, strFlag } from './args.js';
import { runInit } from './commands/init.js';
import { runReplay } from './commands/replay.js';
import { runVerify } from './commands/verify.js';
import { runSeal } from './commands/seal.js';
import { runGate } from './commands/gate.js';
import { runMcpProxy } from './commands/mcp-proxy.js';
import { runDemo } from './commands/demo.js';

const __dirname = dirname(fileURLToPath(import.meta.url));

function resolveDashboardStaticDir(): string | undefined {
  const candidates = [
    resolve(__dirname, '../../../apps/dashboard/dist'),
    resolve(process.cwd(), 'apps/dashboard/dist'),
  ];
  return candidates.find((p) => existsSync(resolve(p, 'index.html')));
}

function printHelp(): void {
  console.log(`
${ANSI.bold}${ANSI.amber}OSTRAKOL${ANSI.reset} ${ANSI.dim}v0.1.0 — Deterministic veto and cryptographic proof for autonomous AI.${ANSI.reset}

${ANSI.bold}USAGE${ANSI.reset}
  ostrakol <command> [options]

${ANSI.bold}COMMANDS${ANSI.reset}
  ${ANSI.cyan}init${ANSI.reset} [--dir <path>] [--force]       Initialize .ostrakol/, Ed25519 keys, ostrakol.yaml & strict.yaml
  ${ANSI.cyan}serve${ANSI.reset} | ${ANSI.cyan}ui${ANSI.reset} [--port 4310]            Start Ostrakon Gate HTTP/WebSocket Server & Web Dashboard
  ${ANSI.cyan}replay${ANSI.reset} --policy ./strict.yaml       Deterministically replay Colophon audit history against a policy
  ${ANSI.cyan}verify${ANSI.reset} [--ledger <path>] [--json]   Cryptographically verify SHA-256 chain, Ed25519 sigs & Merkle seals
  ${ANSI.cyan}seal${ANSI.reset} [--run <runId>]                Append & print an archival Merkle Colophon Seal emblem
  ${ANSI.cyan}gate${ANSI.reset} <list|approve|veto|watch>      Inspect or adjudicate paused Ostrakon shards from CLI
  ${ANSI.cyan}mcp-proxy${ANSI.reset} -- <cmd> [args...]        Wrap any stdio MCP server with Ostrakon veto gates & Colophon
  ${ANSI.cyan}demo${ANSI.reset} [--server <url>]               Run an end-to-end Ostrakon + Colophon + Replay demonstration
`);
}

async function runServe(flags: Record<string, string | boolean>): Promise<number> {
  const port = Number(strFlag(flags, 'port', 'p') ?? process.env.PORT ?? '4310');
  const host = strFlag(flags, 'host') ?? process.env.HOST ?? '127.0.0.1';
  const ostrakolDir = strFlag(flags, 'dir', 'd');
  const policyPath = strFlag(flags, 'policy');
  const staticDir = resolveDashboardStaticDir();

  const server = new OstrakonGateServer({
    port,
    host,
    ostrakolDir,
    policyPath,
    staticDir,
  });

  const info = await server.start();
  console.log(`\n${ANSI.bold}${ANSI.amber}OSTRAKOL GATE SERVER${ANSI.reset}`);
  console.log(`  Control Plane : ${ANSI.cyan}${info.url}${ANSI.reset}`);
  console.log(`  WebSocket     : ws://${host}:${info.port}/ws`);
  console.log(`  Dashboard UI  : ${staticDir ? `${ANSI.green}Loaded${ANSI.reset} (${staticDir})` : `${ANSI.dim}API-only (run "npm run build" to bundle dashboard)${ANSI.reset}`}`);
  console.log(`  Ledger        : ${server.ledger.jsonlPath}`);
  console.log(`\nPress Ctrl+C to shut down gracefully.\n`);

  await new Promise<void>((resolveStop) => {
    let stopping = false;
    const shutdown = () => {
      if (stopping) return;
      stopping = true;
      void server.stop().finally(() => resolveStop());
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
  });

  return 0;
}

async function main(): Promise<void> {
  const parsed = parseCliArgs(process.argv.slice(2));
  const command = parsed.positionals[0];

  if (boolFlag(parsed.flags, 'version', 'v') && !command) {
    console.log('ostrakol/0.1.0');
    return;
  }

  if (!command || command === 'help' || boolFlag(parsed.flags, 'help', 'h')) {
    printHelp();
    return;
  }

  const subParsed = {
    ...parsed,
    positionals: parsed.positionals.slice(1),
  };

  let code = 0;
  switch (command) {
    case 'init':
      code = await runInit(subParsed);
      break;
    case 'replay':
      code = await runReplay(subParsed);
      break;
    case 'verify':
      code = await runVerify(subParsed);
      break;
    case 'seal':
      code = await runSeal(subParsed);
      break;
    case 'serve':
    case 'ui':
      code = await runServe(parsed.flags);
      break;
    case 'gate':
      code = await runGate(subParsed);
      break;
    case 'mcp-proxy':
      code = await runMcpProxy(subParsed);
      break;
    case 'demo':
      code = await runDemo(subParsed);
      break;
    default:
      console.error(`${ANSI.red}Unknown command:${ANSI.reset} ${command}`);
      printHelp();
      code = 1;
  }

  process.exitCode = code;
}

main().catch((err) => {
  console.error(`${ANSI.red}Fatal:${ANSI.reset} ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
});
