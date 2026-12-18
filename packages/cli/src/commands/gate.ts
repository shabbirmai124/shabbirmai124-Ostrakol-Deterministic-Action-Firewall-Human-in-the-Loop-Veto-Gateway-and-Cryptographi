import { createInterface } from 'node:readline';
import type { OstrakonShard } from '@ostrakol/sdk';
import { ANSI, strFlag, type ParsedArgs } from '../args.js';

async function resolveGateServerUrl(explicit?: string): Promise<string> {
  if (explicit) return explicit.replace(/\/+$/, '');
  if (process.env.OSTRAKOL_SERVER_URL) return process.env.OSTRAKOL_SERVER_URL.replace(/\/+$/, '');
  const candidates = [
    ...(process.env.PORT ? [`http://127.0.0.1:${process.env.PORT}`] : []),
    'http://127.0.0.1:3000',
    'http://127.0.0.1:4310',
  ];
  for (const candidate of candidates) {
    try {
      const probe = await fetch(`${candidate}/api/health`);
      if (probe.ok) return candidate;
    } catch {
      // Try next candidate
    }
  }
  return 'http://127.0.0.1:4310';
}

export async function runGate(parsed: ParsedArgs): Promise<number> {
  const sub = parsed.positionals[0] ?? 'list';
  const serverUrl = await resolveGateServerUrl(strFlag(parsed.flags, 'server', 's'));
  const reviewer = strFlag(parsed.flags, 'reviewer') ?? process.env.USER ?? process.env.USERNAME ?? 'cli-operator';
  const reason = strFlag(parsed.flags, 'reason') ?? '';

  if (sub === 'list') {
    const res = await fetch(`${serverUrl}/api/shards?status=pending`);
    if (!res.ok) throw new Error(`Server returned ${res.status}`);
    const body = (await res.json()) as { shards: OstrakonShard[] };
    if (body.shards.length === 0) {
      console.log(`${ANSI.dim}No pending Ostrakon shards.${ANSI.reset}`);
      return 0;
    }
    for (const shard of body.shards) {
      console.log(`${ANSI.amber}PAUSE${ANSI.reset} ${ANSI.bold}${shard.id}${ANSI.reset}  tool=${ANSI.cyan}${shard.tool}${ANSI.reset}  rule=${shard.ruleId ?? 'default'}  expires=${shard.expiresAt}`);
      console.log(`       args=${JSON.stringify(shard.args)}`);
    }
    return 0;
  }

  if (sub === 'approve' || sub === 'veto') {
    const shardId = parsed.positionals[1];
    if (!shardId) {
      console.error(`Usage: ostrakol gate ${sub} <shardId> [--reason "..."]`);
      return 1;
    }
    const verdict = sub === 'approve' ? 'approved' : 'vetoed';
    const res = await fetch(`${serverUrl}/api/shards/${encodeURIComponent(shardId)}/verdict`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ verdict, reviewer, reason }),
    });
    if (!res.ok) {
      console.error(`${ANSI.red}Failed (${res.status}):${ANSI.reset} ${await res.text()}`);
      return 1;
    }
    const updated = (await res.json()) as OstrakonShard;
    console.log(`${verdict === 'approved' ? ANSI.green : ANSI.red}${verdict.toUpperCase()}${ANSI.reset} ${updated.id} (${updated.tool})`);
    return 0;
  }

  if (sub === 'watch') {
    console.log(`${ANSI.bold}Ostrakon Terminal Gate Watcher${ANSI.reset} (${serverUrl})`);
    console.log(`Commands: ${ANSI.green}a <shardId> [reason]${ANSI.reset} | ${ANSI.red}v <shardId> [reason]${ANSI.reset} | ${ANSI.dim}q to quit${ANSI.reset}\n`);
    const seen = new Set<string>();

    const poll = setInterval(async () => {
      try {
        const res = await fetch(`${serverUrl}/api/shards?status=pending`);
        if (!res.ok) return;
        const { shards } = (await res.json()) as { shards: OstrakonShard[] };
        for (const s of shards) {
          if (!seen.has(s.id)) {
            seen.add(s.id);
            console.log(`\n${ANSI.amber}[NEW OSTRAKON SHARD]${ANSI.reset} ${ANSI.bold}${s.id}${ANSI.reset}`);
            console.log(`  Agent : ${s.agentId} | Tool: ${ANSI.cyan}${s.tool}${ANSI.reset} | Severity: ${s.severity}`);
            console.log(`  Reason: ${s.reason}`);
            console.log(`  Args  : ${JSON.stringify(s.args)}`);
          }
        }
      } catch {
        // Ignore transient polling hiccup
      }
    }, 800);

    const rl = createInterface({ input: process.stdin, output: process.stdout });
    for await (const line of rl) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      if (trimmed === 'q' || trimmed === 'quit') break;
      const [cmd, shardId, ...rest] = trimmed.split(/\s+/);
      if ((cmd === 'a' || cmd === 'v') && shardId) {
        const verdict = cmd === 'a' ? 'approved' : 'vetoed';
        const res = await fetch(`${serverUrl}/api/shards/${encodeURIComponent(shardId)}/verdict`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ verdict, reviewer, reason: rest.join(' ') }),
        });
        console.log(res.ok ? `-> ${verdict} ${shardId}` : `-> error ${res.status}`);
      } else {
        console.log(`Unknown input. Use "a <shardId>", "v <shardId>", or "q".`);
      }
    }
    clearInterval(poll);
    rl.close();
    return 0;
  }

  console.error(`Unknown gate subcommand "${sub}". Use list | approve | veto | watch.`);
  return 1;
}
