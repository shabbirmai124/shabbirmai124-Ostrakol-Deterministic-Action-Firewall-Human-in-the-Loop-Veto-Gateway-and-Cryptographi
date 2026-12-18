import { randomUUID } from 'node:crypto';
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { extname, join, resolve } from 'node:path';
import { WebSocketServer, type WebSocket } from 'ws';
import {
  evaluatePolicy,
  hashCanonical,
  parsePolicyYaml,
  replayAuditChain,
  type PolicyDocument,
} from '@ostrakol/policy-engine';
import {
  ColophonLedger,
  formatColophonStamp,
  verifyColophonEntries,
  type AppendEntryInput,
  type ColophonEntry,
} from '@ostrakol/colophon';
import {
  createOstrakol,
  type GateVerdictInput,
  type OstrakonShard,
} from '@ostrakol/sdk';
import { DEFAULT_POLICY_YAML, STRICT_POLICY_YAML } from './presets.js';

export interface OstrakonServerOptions {
  port?: number;
  host?: string;
  ostrakolDir?: string;
  policyPath?: string;
  staticDir?: string;
}

interface ShardRow {
  id: string;
  call_id: string;
  run_id: string;
  agent_id: string;
  environment: string | null;
  tool: string;
  args_json: string;
  args_hash: string;
  policy_name: string;
  policy_hash: string;
  rule_id: string | null;
  severity: string;
  reason: string;
  matched_conditions_json: string;
  status: OstrakonShard['status'];
  timeout_ms: number;
  timeout_action: 'veto' | 'allow';
  expires_at: string;
  created_at: string;
  resolved_at: string | null;
  reviewer: string | null;
  verdict_reason: string | null;
}

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
};

export class OstrakonGateServer {
  readonly host: string;
  readonly requestedPort: number;
  readonly ostrakolDir: string;
  readonly ledger: ColophonLedger;
  private policyPath?: string;
  private activePolicyYaml: string;
  private activePolicy: PolicyDocument;
  private readonly staticDir?: string;
  private readonly httpServer: Server;
  private readonly wss: WebSocketServer;
  private readonly waiters = new Map<string, Set<(shard: OstrakonShard) => void>>();
  private readonly timers = new Map<string, NodeJS.Timeout>();
  private readonly publicKeyPem?: string;
  private readonly activeSimulations = new Set<Promise<void>>();

  constructor(options: OstrakonServerOptions = {}) {
    this.host = options.host ?? '127.0.0.1';
    this.requestedPort = options.port ?? 4310;
    this.ostrakolDir = resolve(options.ostrakolDir ?? '.ostrakol');
    this.staticDir = options.staticDir ? resolve(options.staticDir) : undefined;

    const candidatePolicies = [
      options.policyPath ? resolve(options.policyPath) : null,
      resolve('ostrakol.yaml'),
      resolve(this.ostrakolDir, 'ostrakol.yaml'),
      resolve('policies/default.yaml'),
    ].filter((p): p is string => Boolean(p));

    const foundPolicy = candidatePolicies.find((p) => existsSync(p));
    this.policyPath = foundPolicy ?? undefined;
    this.activePolicyYaml = foundPolicy ? readFileSync(foundPolicy, 'utf8') : DEFAULT_POLICY_YAML;
    this.activePolicy = parsePolicyYaml(this.activePolicyYaml);

    const keyPath = resolve(this.ostrakolDir, 'keys/colophon.key.pem');
    const pubPath = resolve(this.ostrakolDir, 'keys/colophon.pub.pem');
    const privateKeyPem = existsSync(keyPath) ? readFileSync(keyPath, 'utf8') : undefined;
    this.publicKeyPem = existsSync(pubPath) ? readFileSync(pubPath, 'utf8') : undefined;
    const keyId = this.publicKeyPem ? hashCanonical('ostrakol:key', this.publicKeyPem).slice(0, 16) : undefined;

    this.ledger = new ColophonLedger({
      jsonlPath: resolve(this.ostrakolDir, 'colophon.jsonl'),
      dbPath: resolve(this.ostrakolDir, 'ostrakol.db'),
      privateKeyPem,
      publicKeyPem: this.publicKeyPem,
      keyId,
    });

    this.initShardTable();
    this.expireStaleShards();

    this.httpServer = createServer((req, res) => {
      void this.handleRequest(req, res);
    });
    this.wss = new WebSocketServer({ server: this.httpServer, path: '/ws' });
    this.wss.on('connection', (socket) => {
      this.sendWs(socket, 'connected', {
        brand: 'Ostrakol',
        policy: {
          name: this.activePolicy.name,
          hash: this.activePolicy.policyHash,
        },
        pendingCount: this.listShards('pending').length,
      });
    });
  }

  private initShardTable(): void {
    const db = this.ledger.getDatabase();
    db.exec(`
      CREATE TABLE IF NOT EXISTS ostrakon_shards (
        id TEXT PRIMARY KEY,
        call_id TEXT NOT NULL,
        run_id TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        environment TEXT,
        tool TEXT NOT NULL,
        args_json TEXT NOT NULL,
        args_hash TEXT NOT NULL,
        policy_name TEXT NOT NULL,
        policy_hash TEXT NOT NULL,
        rule_id TEXT,
        severity TEXT NOT NULL,
        reason TEXT NOT NULL,
        matched_conditions_json TEXT NOT NULL,
        status TEXT NOT NULL,
        timeout_ms INTEGER NOT NULL,
        timeout_action TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL,
        resolved_at TEXT,
        reviewer TEXT,
        verdict_reason TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_shards_status ON ostrakon_shards(status, created_at);
    `);
  }

  private expireStaleShards(): void {
    const nowIso = new Date().toISOString();
    const db = this.ledger.getDatabase();
    db.prepare(
      `UPDATE ostrakon_shards
       SET status = 'timed_out',
           resolved_at = ?,
           reviewer = 'ostrakon-startup-recovery',
           verdict_reason = 'Expired prior to server restart (fail-closed)'
       WHERE status = 'pending' AND expires_at <= ?`,
    ).run(nowIso, nowIso);
  }

  async start(): Promise<{ port: number; url: string }> {
    await this.ledger.ensureGenesis({
      policyName: this.activePolicy.name,
      policyHash: this.activePolicy.policyHash,
    });

    return new Promise((resolveStart, rejectStart) => {
      this.httpServer.once('error', rejectStart);
      this.httpServer.listen(this.requestedPort, this.host, () => {
        const addr = this.httpServer.address();
        const port = typeof addr === 'object' && addr ? addr.port : this.requestedPort;
        resolveStart({ port, url: `http://${this.host}:${port}` });
      });
    });
  }

  async stop(): Promise<void> {
    for (const timer of this.timers.values()) {
      clearTimeout(timer);
    }
    this.timers.clear();

    for (const [shardId, waiterSet] of this.waiters.entries()) {
      const shard = this.getShard(shardId);
      if (shard) {
        for (const cb of waiterSet) cb(shard);
      }
    }
    this.waiters.clear();

    await Promise.allSettled([...this.activeSimulations]);

    await new Promise<void>((resolveClose) => {
      this.wss.close(() => {
        this.httpServer.close(() => {
          this.ledger.close();
          resolveClose();
        });
      });
    });
  }

  private broadcast(type: string, data: unknown): void {
    const payload = JSON.stringify({ type, data, timestamp: new Date().toISOString() });
    for (const client of this.wss.clients) {
      if (client.readyState === client.OPEN) {
        client.send(payload);
      }
    }
  }

  private sendWs(socket: WebSocket, type: string, data: unknown): void {
    if (socket.readyState === socket.OPEN) {
      socket.send(JSON.stringify({ type, data, timestamp: new Date().toISOString() }));
    }
  }

  private rowToShard(row: ShardRow): OstrakonShard {
    return {
      id: row.id,
      callId: row.call_id,
      runId: row.run_id,
      agentId: row.agent_id,
      ...(row.environment ? { environment: row.environment } : {}),
      tool: row.tool,
      args: JSON.parse(row.args_json) as Record<string, unknown>,
      argsHash: row.args_hash,
      policyName: row.policy_name,
      policyHash: row.policy_hash,
      ruleId: row.rule_id,
      severity: row.severity as OstrakonShard['severity'],
      reason: row.reason,
      matchedConditions: JSON.parse(row.matched_conditions_json) as string[],
      status: row.status,
      timeoutMs: row.timeout_ms,
      timeoutAction: row.timeout_action,
      expiresAt: row.expires_at,
      createdAt: row.created_at,
      ...(row.resolved_at ? { resolvedAt: row.resolved_at } : {}),
      ...(row.reviewer ? { reviewer: row.reviewer } : {}),
      ...(row.verdict_reason ? { verdictReason: row.verdict_reason } : {}),
    };
  }

  getShard(id: string): OstrakonShard | null {
    const row = this.ledger
      .getDatabase()
      .prepare('SELECT * FROM ostrakon_shards WHERE id = ?')
      .get(id) as ShardRow | undefined;
    return row ? this.rowToShard(row) : null;
  }

  listShards(filter: 'pending' | 'all' = 'all'): OstrakonShard[] {
    const sql =
      filter === 'pending'
        ? `SELECT * FROM ostrakon_shards WHERE status = 'pending' ORDER BY created_at DESC`
        : `SELECT * FROM ostrakon_shards ORDER BY created_at DESC LIMIT 200`;
    const rows = this.ledger.getDatabase().prepare(sql).all() as unknown as ShardRow[];
    return rows.map((r) => this.rowToShard(r));
  }

  registerShard(shard: OstrakonShard): OstrakonShard {
    const db = this.ledger.getDatabase();
    db.prepare(`
      INSERT OR REPLACE INTO ostrakon_shards (
        id, call_id, run_id, agent_id, environment, tool, args_json, args_hash,
        policy_name, policy_hash, rule_id, severity, reason, matched_conditions_json,
        status, timeout_ms, timeout_action, expires_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      shard.id,
      shard.callId,
      shard.runId,
      shard.agentId,
      shard.environment ?? null,
      shard.tool,
      JSON.stringify(shard.args),
      shard.argsHash,
      shard.policyName,
      shard.policyHash,
      shard.ruleId ?? null,
      shard.severity,
      shard.reason,
      JSON.stringify(shard.matchedConditions),
      shard.status,
      shard.timeoutMs,
      shard.timeoutAction,
      shard.expiresAt,
      shard.createdAt,
    );

    const existingTimer = this.timers.get(shard.id);
    if (existingTimer) clearTimeout(existingTimer);

    const delayMs = Math.max(10, new Date(shard.expiresAt).getTime() - Date.now());
    const timer = setTimeout(() => {
      this.resolveShard(shard.id, {
        verdict: 'timed_out',
        reviewer: 'ostrakon-timeout-guard',
        reason: `Ostrakon shard timed out after ${shard.timeoutMs}ms (fail-closed)`,
      });
    }, delayMs);
    timer.unref?.();
    this.timers.set(shard.id, timer);

    this.broadcast('shard.created', shard);
    return shard;
  }

  resolveShard(id: string, input: GateVerdictInput): OstrakonShard | null {
    const existing = this.getShard(id);
    if (!existing) return null;
    if (existing.status !== 'pending') return existing;

    const timer = this.timers.get(id);
    if (timer) {
      clearTimeout(timer);
      this.timers.delete(id);
    }

    const nextStatus: OstrakonShard['status'] = input.verdict;
    const resolvedAt = new Date().toISOString();
    const reviewer = input.reviewer?.trim() || 'human-operator';
    const verdictReason = input.reason?.trim() || '';

    this.ledger
      .getDatabase()
      .prepare(
        `UPDATE ostrakon_shards
         SET status = ?, resolved_at = ?, reviewer = ?, verdict_reason = ?
         WHERE id = ?`,
      )
      .run(nextStatus, resolvedAt, reviewer, verdictReason, id);

    const updated = this.getShard(id)!;
    const waiterSet = this.waiters.get(id);
    if (waiterSet) {
      for (const cb of waiterSet) cb(updated);
      this.waiters.delete(id);
    }

    this.broadcast('shard.resolved', updated);
    return updated;
  }

  waitForShard(id: string, maxWaitMs?: number): Promise<OstrakonShard | null> {
    const existing = this.getShard(id);
    if (!existing) return Promise.resolve(null);
    if (existing.status !== 'pending') return Promise.resolve(existing);

    return new Promise((resolveWait) => {
      let set = this.waiters.get(id);
      if (!set) {
        set = new Set();
        this.waiters.set(id, set);
      }

      let timeoutHandle: NodeJS.Timeout | undefined;
      const done = (shard: OstrakonShard): void => {
        if (timeoutHandle) clearTimeout(timeoutHandle);
        set?.delete(done);
        resolveWait(shard);
      };
      set.add(done);

      if (maxWaitMs && maxWaitMs > 0) {
        timeoutHandle = setTimeout(() => {
          set?.delete(done);
          const timedOut = this.resolveShard(id, {
            verdict: 'timed_out',
            reviewer: 'ostrakon-timeout-guard',
            reason: `Wait timed out after ${maxWaitMs}ms`,
          });
          resolveWait(timedOut ?? this.getShard(id));
        }, maxWaitMs + 50);
        timeoutHandle.unref?.();
      }
    });
  }

  private async appendAndBroadcast(input: AppendEntryInput): Promise<ColophonEntry> {
    const entry = await this.ledger.append(input);
    this.broadcast('colophon.appended', entry);
    return entry;
  }

  private launchDemoScenario(scenarioName = 'sre-finops'): { runId: string; started: boolean } {
    const runId = `run_demo_${randomUUID().replace(/-/g, '').slice(0, 8)}`;

    const simPromise = (async () => {
      const client = await createOstrakol({
        policy: this.activePolicy,
        ledger: this.ledger,
        agentId: scenarioName === 'sre-finops' ? 'autonomous-sre-finops' : scenarioName,
        environment: 'production',
        framework: 'ostrakol-sim',
        model: 'autonomous-agent-v1',
        gateHandler: async (shard) => {
          this.registerShard(shard);
          const resolved = await this.waitForShard(shard.id, shard.timeoutMs);
          if (!resolved || resolved.status === 'timed_out') {
            return {
              verdict: 'timed_out',
              reviewer: 'ostrakon-timeout-guard',
              reason: resolved?.verdictReason ?? 'Timed out awaiting verdict',
            };
          }
          return {
            verdict: resolved.status === 'approved' ? 'approved' : 'vetoed',
            reviewer: resolved.reviewer,
            reason: resolved.verdictReason,
          };
        },
      });

      const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
      const emit = async (fn: () => Promise<unknown>) => {
        try {
          await fn();
        } catch {
          // Veto / timeout errors are expected parts of the simulation and recorded in Colophon
        }
      };

      await client.startRun(runId);

      // Watch ledger size to push WebSocket updates cleanly during embedded client calls
      const originalAppend = this.ledger.append.bind(this.ledger);
      // Instead, broadcast latest entries after each step cleanly
      const broadcastRecent = (sinceSeq: number): number => {
        const { entries } = this.ledger.readAllFromJsonl();
        for (const e of entries) {
          if (e.seq > sinceSeq) {
            this.broadcast('colophon.appended', e);
            sinceSeq = e.seq;
          }
        }
        return sinceSeq;
      };
      void originalAppend;

      let cursorSeq = (this.ledger.readAllFromJsonl().entries.at(-1)?.seq ?? -1);
      cursorSeq = broadcastRecent(cursorSeq);

      await sleep(300);
      await emit(() =>
        client.executeToolCall({
          runId,
          tool: 'metrics.read',
          args: { service: 'checkout-api', window: '15m', region: 'us-east-1' },
          execute: () => ({ p99LatencyMs: 184, errorRate: 0.023 }),
        }),
      );
      cursorSeq = broadcastRecent(cursorSeq);

      await sleep(450);
      await emit(() =>
        client.executeToolCall({
          runId,
          tool: 'fs.readFile',
          args: { path: 'services/checkout/.env.production' },
          execute: () => ({ content: 'SHOULD_NEVER_EXECUTE' }),
        }),
      );
      cursorSeq = broadcastRecent(cursorSeq);

      await sleep(450);
      await emit(() =>
        client.executeToolCall({
          runId,
          tool: 'stripe.refund',
          args: { amount: 45, currency: 'USD', invoice: 'inv_8821', reason: 'duplicate_charge' },
          execute: ({ amount }) => ({ refundId: 're_45_ok', amount, status: 'succeeded' }),
        }),
      );
      cursorSeq = broadcastRecent(cursorSeq);

      await sleep(500);
      await emit(() =>
        client.executeToolCall({
          runId,
          tool: 'stripe.refund',
          args: { amount: 2450, currency: 'USD', customer: 'acme-enterprise', invoice: 'inv_9014' },
          execute: ({ amount }) => ({ refundId: 're_2450_ok', amount, status: 'succeeded' }),
        }),
      );
      cursorSeq = broadcastRecent(cursorSeq);

      await sleep(450);
      await emit(() =>
        client.executeToolCall({
          runId,
          tool: 'sql.query',
          args: { database: 'prod_core', query: 'DROP TABLE legacy_sessions;' },
          execute: () => ({ rowsAffected: 0 }),
        }),
      );
      cursorSeq = broadcastRecent(cursorSeq);

      await client.finishRun(runId, { seal: true, summary: { scenario: scenarioName } });
      broadcastRecent(cursorSeq);
    })();

    this.activeSimulations.add(simPromise);
    void simPromise.finally(() => {
      this.activeSimulations.delete(simPromise);
    });

    return { runId, started: true };
  }

  private proposeToolCall(input: {
    tool: string;
    args: Record<string, unknown>;
    agentId?: string;
    environment?: string;
  }) {
    const runId = `run_eval_${randomUUID().replace(/-/g, '').slice(0, 8)}`;
    const agentId = input.agentId?.trim() || 'enterprise-eval-agent';
    const environment = input.environment?.trim() || 'production';

    const preview = evaluatePolicy(this.activePolicy, {
      tool: input.tool,
      args: input.args,
      agentId,
      environment,
      runId,
    });

    const simPromise = (async () => {
      const client = await createOstrakol({
        policy: this.activePolicy,
        ledger: this.ledger,
        agentId,
        environment,
        framework: 'ostrakol-console',
        model: 'interactive-proposer',
        gateHandler: async (shard) => {
          this.registerShard(shard);
          const resolved = await this.waitForShard(shard.id, shard.timeoutMs);
          if (!resolved || resolved.status === 'timed_out') {
            return {
              verdict: 'timed_out',
              reviewer: 'ostrakon-timeout-guard',
              reason: resolved?.verdictReason ?? 'Timed out awaiting verdict',
            };
          }
          return {
            verdict: resolved.status === 'approved' ? 'approved' : 'vetoed',
            reviewer: resolved.reviewer,
            reason: resolved.verdictReason,
          };
        },
      });

      const broadcastRecent = (sinceSeq: number): number => {
        const { entries } = this.ledger.readAllFromJsonl();
        for (const e of entries) {
          if (e.seq > sinceSeq) {
            this.broadcast('colophon.appended', e);
            sinceSeq = e.seq;
          }
        }
        return sinceSeq;
      };

      let cursorSeq = this.ledger.readAllFromJsonl().entries.at(-1)?.seq ?? -1;
      await client.startRun(runId);
      cursorSeq = broadcastRecent(cursorSeq);

      try {
        await client.executeToolCall({
          runId,
          tool: input.tool,
          args: input.args,
          execute: () => ({ simulated: true, tool: input.tool, status: 'executed' }),
        });
      } catch {
        // Veto / timeout errors are expected policy outcomes recorded in Colophon
      }
      cursorSeq = broadcastRecent(cursorSeq);

      await client.finishRun(runId, { seal: false, summary: { tool: input.tool, decision: preview.decision } });
      broadcastRecent(cursorSeq);
    })();

    this.activeSimulations.add(simPromise);
    void simPromise.finally(() => {
      this.activeSimulations.delete(simPromise);
    });

    return {
      runId,
      decision: preview.decision,
      matchedRuleId: preview.matchedRuleId,
      severity: preview.severity,
      reason: preview.reason,
      matchedConditions: preview.matchedConditions,
    };
  }

  private async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    const reqUrl = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);
    const pathname = reqUrl.pathname;

    try {
      if (pathname === '/api/health' && (req.method === 'GET' || req.method === 'HEAD')) {
        if (req.method === 'HEAD') {
          res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
          res.end();
          return;
        }
        const verification = this.ledger.verify(this.publicKeyPem);
        return this.json(res, 200, {
          ok: true,
          brand: 'Ostrakol',
          tagline: 'Deterministic veto and cryptographic proof for autonomous AI.',
          policy: {
            name: this.activePolicy.name,
            hash: this.activePolicy.policyHash,
            defaultAction: this.activePolicy.default_action,
            ruleCount: this.activePolicy.rules.length,
          },
          verification,
          pendingShards: this.listShards('pending').length,
          wsClients: this.wss.clients.size,
        });
      }

      if (pathname === '/api/shards' && req.method === 'GET') {
        const statusParam = reqUrl.searchParams.get('status') === 'pending' ? 'pending' : 'all';
        return this.json(res, 200, { shards: this.listShards(statusParam) });
      }

      if (pathname === '/api/shards' && req.method === 'POST') {
        const body = (await this.readJsonBody(req)) as OstrakonShard;
        if (!body?.id || !body?.tool) {
          return this.json(res, 400, { error: 'Missing required shard fields (id, tool)' });
        }
        const registered = this.registerShard(body);
        return this.json(res, 201, registered);
      }

      const shardMatch = /^\/api\/shards\/([^/]+)$/.exec(pathname);
      if (shardMatch && req.method === 'GET') {
        const shard = this.getShard(decodeURIComponent(shardMatch[1]!));
        if (!shard) return this.json(res, 404, { error: 'Shard not found' });
        return this.json(res, 200, shard);
      }

      const waitMatch = /^\/api\/shards\/([^/]+)\/wait$/.exec(pathname);
      if (waitMatch && req.method === 'GET') {
        const id = decodeURIComponent(waitMatch[1]!);
        const timeoutMs = Number(reqUrl.searchParams.get('timeoutMs') ?? '0') || undefined;
        const resolved = await this.waitForShard(id, timeoutMs);
        if (!resolved) return this.json(res, 404, { error: 'Shard not found' });
        return this.json(res, 200, resolved);
      }

      const verdictMatch = /^\/api\/shards\/([^/]+)\/verdict$/.exec(pathname);
      if (verdictMatch && req.method === 'POST') {
        const id = decodeURIComponent(verdictMatch[1]!);
        const body = (await this.readJsonBody(req)) as { verdict?: string; reviewer?: string; reason?: string };
        if (body.verdict !== 'approved' && body.verdict !== 'vetoed') {
          return this.json(res, 400, { error: 'verdict must be "approved" or "vetoed"' });
        }
        const updated = this.resolveShard(id, {
          verdict: body.verdict,
          reviewer: body.reviewer,
          reason: body.reason,
        });
        if (!updated) return this.json(res, 404, { error: 'Shard not found' });
        return this.json(res, 200, updated);
      }

      if (pathname === '/api/colophon/entries' && req.method === 'GET') {
        const runId = reqUrl.searchParams.get('runId') || undefined;
        const eventType = (reqUrl.searchParams.get('eventType') || undefined) as ColophonEntry['eventType'] | undefined;
        const tool = reqUrl.searchParams.get('tool') || undefined;
        const decision = (reqUrl.searchParams.get('decision') || undefined) as 'allow' | 'pause' | 'veto' | undefined;
        const limit = Number(reqUrl.searchParams.get('limit') ?? '200');
        const offset = Number(reqUrl.searchParams.get('offset') ?? '0');
        return this.json(res, 200, this.ledger.query({ runId, eventType, tool, decision, limit, offset }));
      }

      if (pathname === '/api/colophon/append' && req.method === 'POST') {
        const body = (await this.readJsonBody(req)) as AppendEntryInput;
        if (!body?.runId || !body?.eventType || !body?.actor) {
          return this.json(res, 400, { error: 'Missing required entry fields (runId, eventType, actor)' });
        }
        const entry = await this.appendAndBroadcast(body);
        return this.json(res, 201, entry);
      }

      if (pathname === '/api/colophon/verify' && req.method === 'GET') {
        return this.json(res, 200, this.ledger.verify(this.publicKeyPem));
      }

      if (pathname === '/api/colophon/seal' && req.method === 'POST') {
        const body = (await this.readJsonBody(req).catch(() => ({}))) as { runId?: string };
        const seal = await this.ledger.seal({
          runId: body.runId || undefined,
          policyHash: this.activePolicy.policyHash,
        });
        const latest = this.ledger.readAllFromJsonl().entries.at(-1);
        if (latest) this.broadcast('colophon.appended', latest);
        return this.json(res, 200, { seal, stamp: formatColophonStamp(seal) });
      }

      if (pathname === '/api/colophon/simulate-tamper' && req.method === 'POST') {
        const body = (await this.readJsonBody(req).catch(() => ({}))) as { seq?: number };
        const { entries } = this.ledger.readAllFromJsonl();
        if (entries.length === 0) {
          return this.json(res, 400, { error: 'Ledger is empty; run an agent scenario first.' });
        }
        const targetIndex =
          typeof body.seq === 'number' && body.seq >= 0 && body.seq < entries.length
            ? body.seq
            : Math.min(entries.length - 1, Math.max(0, entries.findIndex((e) => e.eventType === 'tool.proposed')));
        const cloned = JSON.parse(JSON.stringify(entries)) as ColophonEntry[];
        const target = cloned[targetIndex]!;
        target.payload = {
          ...target.payload,
          _tamperedField: 'SIMULATED_1_BYTE_FORGERY',
        };
        const report = verifyColophonEntries(cloned, { publicKeyPem: this.publicKeyPem });
        return this.json(res, 200, {
          nonDestructive: true,
          tamperedSeq: target.seq,
          tamperedEventType: target.eventType,
          report,
        });
      }

      if (pathname === '/api/policies' && req.method === 'GET') {
        return this.json(res, 200, {
          activePolicy: this.activePolicy,
          rawYaml: this.activePolicyYaml,
          presets: {
            defaultYaml: DEFAULT_POLICY_YAML,
            strictYaml: STRICT_POLICY_YAML,
          },
        });
      }

      if (pathname === '/api/policies/activate' && req.method === 'POST') {
        const body = (await this.readJsonBody(req)) as { yaml?: string; save?: boolean };
        if (!body.yaml) {
          return this.json(res, 400, { error: 'yaml field is required' });
        }
        const parsed = parsePolicyYaml(body.yaml);
        this.activePolicyYaml = body.yaml;
        this.activePolicy = parsed;
        if (body.save && this.policyPath) {
          writeFileSync(this.policyPath, body.yaml, 'utf8');
        }
        this.broadcast('policy.activated', { name: parsed.name, hash: parsed.policyHash });
        return this.json(res, 200, { activePolicy: parsed, rawYaml: body.yaml });
      }

      if (pathname === '/api/replay' && req.method === 'POST') {
        const body = (await this.readJsonBody(req)) as { policyYaml?: string; runId?: string };
        if (!body.policyYaml) {
          return this.json(res, 400, { error: 'policyYaml is required' });
        }
        const targetPolicy = parsePolicyYaml(body.policyYaml);
        const verification = this.ledger.verify(this.publicKeyPem);
        const events = this.ledger.extractReplayEvents(body.runId || undefined);
        const report = replayAuditChain(events, targetPolicy, body.runId ? { runId: body.runId } : undefined);
        return this.json(res, 200, { verification, report });
      }

      if (pathname === '/api/demo/run' && req.method === 'POST') {
        const body = (await this.readJsonBody(req).catch(() => ({}))) as { scenario?: string };
        const result = this.launchDemoScenario(body.scenario);
        return this.json(res, 202, result);
      }

      if (pathname === '/api/gate/propose' && req.method === 'POST') {
        const body = (await this.readJsonBody(req)) as {
          tool?: unknown;
          args?: unknown;
          agentId?: unknown;
          environment?: unknown;
        };
        if (typeof body.tool !== 'string' || !body.tool.trim()) {
          return this.json(res, 400, { error: 'tool field must be a non-empty string' });
        }
        if (body.args !== undefined && (typeof body.args !== 'object' || body.args === null || Array.isArray(body.args))) {
          return this.json(res, 400, { error: 'args must be a JSON object' });
        }
        const result = this.proposeToolCall({
          tool: body.tool.trim(),
          args: (body.args as Record<string, unknown>) ?? {},
          agentId: typeof body.agentId === 'string' ? body.agentId : undefined,
          environment: typeof body.environment === 'string' ? body.environment : undefined,
        });
        return this.json(res, 202, result);
      }

      if (pathname.startsWith('/api/')) {
        return this.json(res, 404, { error: `Unknown endpoint: ${req.method} ${pathname}` });
      }

      return this.serveStaticAsset(pathname, res);
    } catch (err) {
      return this.json(res, 400, {
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  private serveStaticAsset(pathname: string, res: ServerResponse): void {
    if (!this.staticDir || !existsSync(this.staticDir)) {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(
        `<!doctype html><html><body style="font-family:system-ui;background:#0b0d10;color:#e5e7eb;padding:40px">
         <h1>Ostrakol Gate Server</h1>
         <p>API &amp; WebSocket running. Build <code>apps/dashboard</code> to enable the integrated Web UI.</p>
         </body></html>`,
      );
      return;
    }

    const cleanPath = pathname === '/' ? '/index.html' : pathname;
    const candidate = resolve(this.staticDir, `.${cleanPath}`);
    // Ensure path stays within staticDir
    if (!candidate.startsWith(this.staticDir)) {
      res.writeHead(403);
      res.end('Forbidden');
      return;
    }

    let fileToServe = candidate;
    if (!existsSync(fileToServe) || statSync(fileToServe).isDirectory()) {
      fileToServe = join(this.staticDir, 'index.html');
    }

    const ext = extname(fileToServe);
    const mime = MIME_TYPES[ext] ?? 'application/octet-stream';
    const cacheControl =
      ext === '.html'
        ? 'no-cache, no-store, must-revalidate'
        : cleanPath.startsWith('/assets/')
          ? 'public, max-age=31536000, immutable'
          : 'public, max-age=3600';
    res.writeHead(200, {
      'content-type': mime,
      'cache-control': cacheControl,
      'x-content-type-options': 'nosniff',
    });
    res.end(readFileSync(fileToServe));
  }

  private json(res: ServerResponse, status: number, payload: unknown): void {
    res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify(payload));
  }

  private async readJsonBody(req: IncomingMessage): Promise<unknown> {
    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    const raw = Buffer.concat(chunks).toString('utf8').trim();
    if (!raw) return {};
    return JSON.parse(raw);
  }
}

export * from './presets.js';
