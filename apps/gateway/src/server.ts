import { createHmac, createHash, timingSafeEqual, randomUUID } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { readFile } from 'node:fs/promises';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import pg from 'pg';
import { parsePolicyYaml, redactSecrets, evaluatePolicy, createEvaluationState } from '@ostrakol/policy-engine';
import type { EvaluationContext, PolicyDocument, PolicyAction } from '@ostrakol/policy-engine';

const { Pool } = pg;
const __dirname = dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT ?? '4320');
const BODY_LIMIT = 256 * 1024;
const JSON_DEPTH_LIMIT = 32;
const APPROVAL_TIMEOUT_MS = Number(process.env.APPROVAL_TIMEOUT_MS ?? '120000');
const AGENT_KEYS = parseKeyMap(process.env.AGENT_KEYS);
const REVIEWER_KEYS = parseKeyMap(process.env.REVIEWER_KEYS);
const ADMIN_KEYS = parseKeyMap(process.env.ADMIN_KEYS);
const DEFAULT_POLICY = process.env.DEFAULT_POLICY_PATH ?? resolve(__dirname, '../../../policies/default.yaml');
const DATABASE_URL = process.env.DATABASE_URL;
const INSPECTOR_URL = process.env.INSPECTOR_URL;
const INSPECTOR_TOKEN = process.env.INSPECTOR_TOKEN;

function parseKeyMap(value: string | undefined): Map<string, string> {
  if (!value) return new Map();
  const parsed: unknown = JSON.parse(value);
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) throw new Error('Credential map must be a JSON object');
  return new Map(Object.entries(parsed).filter((entry): entry is [string, string] => typeof entry[1] === 'string'));
}
function equalSecret(expected: string | undefined, actual: string | undefined): boolean {
  if (!expected || !actual) return false;
  const a = createHash('sha256').update(expected).digest();
  const b = createHash('sha256').update(actual).digest();
  return timingSafeEqual(a, b);
}
function jsonDepth(value: unknown, level = 0): number {
  if (level > JSON_DEPTH_LIMIT) return level;
  if (Array.isArray(value)) return Math.max(level, ...value.map((item) => jsonDepth(item, level + 1)));
  if (typeof value === 'object' && value !== null) return Math.max(level, ...Object.values(value).map((item) => jsonDepth(item, level + 1)));
  return level;
}
function safeString(value: unknown, max = 256): string | null {
  return typeof value === 'string' && value.length > 0 && value.length <= max ? value : null;
}
async function bodyJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  let body = '';
  for await (const chunk of req) {
    body += chunk.toString();
    if (Buffer.byteLength(body) > BODY_LIMIT) throw Object.assign(new Error('Request body too large'), { statusCode: 413 });
  }
  let parsed: unknown;
  try { parsed = JSON.parse(body || '{}'); } catch { throw Object.assign(new Error('Malformed JSON body'), { statusCode: 400 }); }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) throw Object.assign(new Error('JSON object required'), { statusCode: 400 });
  if (jsonDepth(parsed) > JSON_DEPTH_LIMIT) throw Object.assign(new Error('JSON nesting limit exceeded'), { statusCode: 400 });
  return parsed as Record<string, unknown>;
}
function send(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(JSON.stringify(value));
}
function auth(req: IncomingMessage, map: Map<string, string>): string | null {
  const raw = req.headers.authorization;
  if (typeof raw !== 'string' || !raw.startsWith('Bearer ')) return null;
  const provided = raw.slice(7);
  for (const [id, secret] of map) if (equalSecret(secret, provided)) return id;
  return null;
}
function canonical(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical((value as Record<string, unknown>)[key])}`).join(',')}}`;
}
function digest(value: unknown): string { return createHash('sha256').update(canonical(value)).digest('hex'); }
function sign(secret: string, timestamp: string, body: Record<string, unknown>): string {
  return createHmac('sha256', secret).update(`${timestamp}.${canonical(body)}`).digest('hex');
}
function scrub(value: unknown): unknown {
  if (typeof value === 'string') {
    return value
      .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, '[REDACTED_EMAIL]')
      .replace(/\b(?:\d[ -]*?){13,19}\b/g, (candidate) => luhn(candidate.replace(/\D/g, '') ) ? '[REDACTED_CARD]' : candidate)
      .replace(/\b(?:sk-[A-Za-z0-9_-]{16,}|AKIA[A-Z0-9]{16})\b/g, '[REDACTED_SECRET]');
  }
  if (Array.isArray(value)) return value.map(scrub);
  if (typeof value === 'object' && value !== null) return Object.fromEntries(Object.entries(value).map(([key, child]) => [key, scrub(child)]));
  return value;
}
function scrubWithPaths(value: unknown, path = '$'): { value: unknown; paths: string[] } {
  if (typeof value === 'string') {
    const sanitized = scrub(value);
    return { value: sanitized, paths: sanitized === value ? [] : [path] };
  }
  if (Array.isArray(value)) {
    const paths: string[] = [];
    const result = value.map((entry, index) => {
      const item = scrubWithPaths(entry, `${path}[${index}]`); paths.push(...item.paths); return item.value;
    });
    return { value: result, paths };
  }
  if (typeof value === 'object' && value !== null) {
    const paths: string[] = []; const result: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value)) {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
      const item = scrubWithPaths(entry, `${path}.${key}`); result[key] = item.value; paths.push(...item.paths);
    }
    return { value: result, paths };
  }
  return { value, paths: [] };
}
function changedPaths(original: unknown, sanitized: unknown, path = '$'): string[] {
  if (Array.isArray(original) && Array.isArray(sanitized)) {
    return original.flatMap((value, index) => changedPaths(value, sanitized[index], `${path}[${index}]`));
  }
  if (typeof original === 'object' && original !== null && !Array.isArray(original) && typeof sanitized === 'object' && sanitized !== null && !Array.isArray(sanitized)) {
    const result: string[] = [];
    for (const key of Object.keys(original)) {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
      result.push(...changedPaths((original as Record<string, unknown>)[key], (sanitized as Record<string, unknown>)[key], `${path}.${key}`));
    }
    return result;
  }
  return canonical(original) === canonical(sanitized) ? [] : [path];
}
function luhn(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0; let doubleDigit = false;
  for (let index = digits.length - 1; index >= 0; index -= 1) {
    let digit = Number(digits[index]);
    if (doubleDigit) { digit *= 2; if (digit > 9) digit -= 9; }
    sum += digit; doubleDigit = !doubleDigit;
  }
  return sum % 10 === 0;
}
function mapDecision(decision: PolicyAction): 'ALLOW' | 'DENY' | 'REQUIRE_APPROVAL' {
  if (decision === 'allow') return 'ALLOW';
  if (decision === 'pause') return 'REQUIRE_APPROVAL';
  return 'DENY';
}
function deriveCostMicros(args: Record<string, unknown>): number {
  const direct = args.amount_micros ?? args.cost_micros;
  if (direct !== undefined) {
    if (typeof direct !== 'number' || !Number.isSafeInteger(direct) || direct < 0) throw Object.assign(new Error('amount_micros must be a non-negative safe integer'), { statusCode: 400 });
    return direct;
  }
  const amount = args.amount;
  if (typeof amount === 'number' && Number.isFinite(amount)) {
    const decimal = amount.toString();
    if (!/^(?:0|[1-9]\d*)(?:\.\d{1,6})?$/.test(decimal)) throw Object.assign(new Error('Monetary amount must have at most six decimal places or use amount_micros'), { statusCode: 400 });
    const [whole = '0', fraction = ''] = decimal.split('.');
    const micros = BigInt(whole) * 1_000_000n + BigInt(fraction.padEnd(6, '0') || '0');
    if (micros > BigInt(Number.MAX_SAFE_INTEGER)) throw Object.assign(new Error('Monetary amount exceeds supported exact range'), { statusCode: 400 });
    return Number(micros);
  }
  return 0;
}

type Waiter = { resolve: (value: { status: string; args: unknown; reviewerNote: string | null }) => void; timer: NodeJS.Timeout };
const waiters = new Map<string, Waiter>();
const listeners = new Set<ServerResponse>();
const pool = DATABASE_URL ? new Pool({ connectionString: DATABASE_URL, max: 12, idleTimeoutMillis: 30_000 }) : null;
if (!pool) throw new Error('DATABASE_URL is required');

async function getPolicy(): Promise<PolicyDocument> {
  const result = await pool!.query<{ rules_yaml: string }>('SELECT rules_yaml FROM policies WHERE active = true LIMIT 1');
  if (result.rows[0]) return parsePolicyYaml(result.rows[0].rules_yaml);
  return parsePolicyYaml(await readFile(DEFAULT_POLICY, 'utf8'));
}
async function inspectExternalAction(tool: string, args: Record<string, unknown>): Promise<string | null> {
  const query = typeof args.query === 'string' ? args.query : typeof args.sql === 'string' ? args.sql : null;
  const urlValue = typeof args.url === 'string' ? args.url : typeof args.href === 'string' ? args.href : null;
  const needsSql = query !== null || /sql|database\.query/i.test(tool);
  const needsUrl = urlValue !== null || /http\.fetch|url\.open|web\.request/i.test(tool);
  if (!needsSql && !needsUrl) return null;
  if (!INSPECTOR_URL || !INSPECTOR_TOKEN) return 'Security inspector unavailable; inspected action denied';
  try {
    if (needsSql) {
      if (!query) return 'SQL action has no query';
      const response = await fetch(`${INSPECTOR_URL}/inspect/sql`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-inspector-token': INSPECTOR_TOKEN }, body: JSON.stringify({ query }), signal: AbortSignal.timeout(500) });
      if (!response.ok) return 'SQL inspector failed; action denied';
      const result: unknown = await response.json();
      if (typeof result !== 'object' || result === null || !('allowed' in result) || result.allowed !== true) return 'SQL AST inspector denied query';
    }
    if (needsUrl) {
      if (!urlValue) return 'URL action has no URL';
      const response = await fetch(`${INSPECTOR_URL}/inspect/url`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-inspector-token': INSPECTOR_TOKEN }, body: JSON.stringify({ url: urlValue }), signal: AbortSignal.timeout(500) });
      if (!response.ok) return 'URL inspector failed; action denied';
      const result: unknown = await response.json();
      if (typeof result !== 'object' || result === null || !('allowed' in result) || result.allowed !== true) return 'URL/SSRF inspector denied destination';
    }
    return null;
  } catch {
    return 'Security inspector error or timeout; inspected action denied';
  }
}
async function appendAudit(client: pg.PoolClient, actionId: string | null, eventType: string, payload: Record<string, unknown>): Promise<void> {
  await client.query('SELECT pg_advisory_xact_lock(86211077)');
  const last = await client.query<{ curr_hash: string }>('SELECT curr_hash FROM audit_logs ORDER BY sequence_id DESC LIMIT 1');
  const prevHash = last.rows[0]?.curr_hash ?? '0'.repeat(64);
  const timestampMs = Date.now();
  const canonicalPayload = { ...payload, eventType, timestampMs };
  const currHash = createHash('sha256').update(`${prevHash}.${canonical(canonicalPayload)}`).digest('hex');
  await client.query(
    'INSERT INTO audit_logs(action_request_id,event_type,canonical_payload,timestamp_ms,prev_hash,curr_hash) VALUES($1,$2,$3::jsonb,$4,$5,$6)',
    [actionId, eventType, JSON.stringify(canonicalPayload), timestampMs, prevHash, currHash],
  );
}
function broadcast(event: string, data: Record<string, unknown>): void {
  const frame = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const client of listeners) if (!client.destroyed) client.write(frame);
}
async function transitionAction(
  id: string,
  from: string[],
  to: string,
  changes: { reviewerId?: string; note?: string; args?: unknown; idempotencyKey?: string; requestDigest?: string; agentId?: string } = {},
): Promise<boolean> {
  const client = await pool!.connect();
  try {
    await client.query('BEGIN');
    const current = await client.query('SELECT session_id,estimated_cost_micros FROM action_requests WHERE id=$1 AND status=ANY($2::action_status[]) FOR UPDATE', [id, from]);
    if (!current.rows[0]) { await client.query('ROLLBACK'); return false; }
    const currentRow = current.rows[0] as { session_id: string; estimated_cost_micros: string };
    let nextCost = BigInt(currentRow.estimated_cost_micros);
    if (to === 'MODIFIED') {
      if (typeof changes.args !== 'object' || changes.args === null || Array.isArray(changes.args)) { await client.query('ROLLBACK'); return false; }
      nextCost = BigInt(deriveCostMicros(changes.args as Record<string, unknown>));
      const delta = nextCost - BigInt(currentRow.estimated_cost_micros);
      if (delta > 0n) {
        const room = await client.query('UPDATE sessions SET spent_micros=spent_micros+$1 WHERE id=$2 AND spent_micros+$1<=max_budget_micros RETURNING id', [delta.toString(), currentRow.session_id]);
        if (!room.rows[0]) { await client.query('ROLLBACK'); return false; }
      } else if (delta < 0n) {
        await client.query('UPDATE sessions SET spent_micros=GREATEST(0,spent_micros+$1) WHERE id=$2', [delta.toString(), currentRow.session_id]);
      }
    } else if ((to === 'REJECTED' || to === 'TIMED_OUT') && from.includes('PENDING')) {
      await client.query('UPDATE sessions SET spent_micros=GREATEST(0,spent_micros-$1) WHERE id=$2', [nextCost.toString(), currentRow.session_id]);
      nextCost = 0n;
    }
    const update = await client.query(
      `UPDATE action_requests SET status=$1, reviewer_id=COALESCE($2,reviewer_id), reviewer_note=COALESCE($3,reviewer_note), modified_args=COALESCE($4::jsonb,modified_args), estimated_cost_micros=$10, transition_idempotency_key=COALESCE($5,transition_idempotency_key), transition_digest=COALESCE($6,transition_digest), resolved_at=now() WHERE id=$7 AND status=ANY($8::action_status[]) AND ($2 IS NULL OR NOT EXISTS (SELECT 1 FROM sessions s WHERE s.id=action_requests.session_id AND s.agent_key_id=$2)) AND ($9 IS NULL OR EXISTS (SELECT 1 FROM sessions s WHERE s.id=action_requests.session_id AND s.agent_key_id=$9)) RETURNING id,session_id,status,tool_name,sanitized_args,modified_args,estimated_cost_micros`,
      [to, changes.reviewerId ?? null, changes.note ?? null, changes.args === undefined ? null : JSON.stringify(changes.args), changes.idempotencyKey ?? null, changes.requestDigest ?? null, id, from, changes.agentId ?? null, nextCost.toString()],
    );
    if (!update.rows[0]) { await client.query('ROLLBACK'); return false; }
    const row = update.rows[0] as { id: string; session_id: string; status: string; tool_name: string; sanitized_args: unknown; modified_args: unknown; estimated_cost_micros: string };
    await appendAudit(client, id, `action.${to.toLowerCase()}`, { sessionId: row.session_id, status: to, reviewerId: changes.reviewerId ?? null, note: changes.note ?? null });
    await client.query('COMMIT');
    const effectiveArgs = row.modified_args ?? row.sanitized_args;
    broadcast('action.status', { actionId: id, status: to, tool: row.tool_name });
    const waiter = waiters.get(id);
    if (waiter) {
      clearTimeout(waiter.timer);
      waiters.delete(id);
      waiter.resolve({ status: to, args: effectiveArgs, reviewerNote: changes.note ?? null });
    }
    return true;
  } catch (error) {
    await client.query('ROLLBACK');
    if (typeof error === 'object' && error !== null && 'code' in error && error.code === '23505') return false;
    throw error;
  } finally { client.release(); }
}

const server = createServer(async (req, res) => {
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('x-frame-options', 'DENY');
  res.setHeader('referrer-policy', 'no-referrer');
  res.setHeader('content-security-policy', "default-src 'none'; frame-ancestors 'none'");
  const url = new URL(req.url ?? '/', 'http://localhost');
  try {
    if (req.method === 'GET' && url.pathname === '/health') {
      try { await pool!.query('SELECT 1'); send(res, 200, { status: 'healthy' }); }
      catch { send(res, 503, { status: 'degraded' }); }
      return;
    }
    if (req.method === 'GET' && url.pathname === '/v1/stream') {
      if (!auth(req, REVIEWER_KEYS) && !auth(req, ADMIN_KEYS)) { send(res, 401, { error: 'unauthorized' }); return; }
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'keep-alive' });
      res.write(': connected\n\n'); listeners.add(res);
      const beat = setInterval(() => { if (!res.destroyed) res.write(': keep-alive\n\n'); }, 15_000);
      req.on('close', () => { clearInterval(beat); listeners.delete(res); });
      return;
    }
    if (req.method === 'POST' && url.pathname === '/v1/sessions') {
      const caller = auth(req, AGENT_KEYS) ?? auth(req, ADMIN_KEYS);
      if (!caller) { send(res, 401, { error: 'unauthorized' }); return; }
      const body = await bodyJson(req);
      const agentName = safeString(body.agentName, 128);
      const maxBudgetMicros = body.maxBudgetMicros;
      if (!agentName || typeof maxBudgetMicros !== 'number' || !Number.isSafeInteger(maxBudgetMicros) || maxBudgetMicros < 0) { send(res, 400, { error: 'invalid_session' }); return; }
      const created = await pool!.query('INSERT INTO sessions(agent_name,agent_key_id,max_budget_micros) VALUES($1,$2,$3) RETURNING id,status,created_at', [agentName, caller, maxBudgetMicros]);
      send(res, 201, { sessionId: created.rows[0].id, status: created.rows[0].status, createdAt: created.rows[0].created_at });
      return;
    }
    const haltMatch = url.pathname.match(/^\/v1\/sessions\/([0-9a-f-]+)\/halt$/i);
    if (req.method === 'POST' && haltMatch) {
      const reviewer = auth(req, REVIEWER_KEYS) ?? auth(req, ADMIN_KEYS);
      if (!reviewer) { send(res, 401, { error: 'unauthorized' }); return; }
      const body = await bodyJson(req); const reason = safeString(body.reason, 1000) ?? 'Session halted by reviewer'; const client = await pool!.connect();
      try {
        await client.query('BEGIN');
        const updated = await client.query("UPDATE sessions SET status='halted',halt_reason=$1 WHERE id=$2 AND status='active' RETURNING id", [reason, haltMatch[1]]);
        if (!updated.rows[0]) { await client.query('ROLLBACK'); send(res, 409, { error: 'session_not_active' }); return; }
        const pending = await client.query("UPDATE action_requests SET status='REJECTED',reviewer_id=$1,reviewer_note=$2,resolved_at=now() WHERE session_id=$3 AND status='PENDING' RETURNING id,estimated_cost_micros", [reviewer, reason, haltMatch[1]]);
        const reservedCost = pending.rows.reduce((sum: bigint, item) => sum + BigInt((item as { estimated_cost_micros: string }).estimated_cost_micros), 0n);
        if (reservedCost > 0n) await client.query('UPDATE sessions SET spent_micros=GREATEST(0,spent_micros-$1) WHERE id=$2', [reservedCost.toString(), haltMatch[1]]);
        await appendAudit(client, null, 'session.halted', { sessionId: haltMatch[1], reviewerId: reviewer, reason });
        for (const item of pending.rows) await appendAudit(client, item.id, 'action.rejected', { sessionId: haltMatch[1], reason: 'session halted' });
        await client.query('COMMIT');
        for (const item of pending.rows) { const waiter = waiters.get(item.id as string); if (waiter) { clearTimeout(waiter.timer); waiters.delete(item.id as string); waiter.resolve({ status: 'REJECTED', args: null, reviewerNote: reason }); } }
        broadcast('session.halted', { sessionId: haltMatch[1] }); send(res, 200, { sessionId: haltMatch[1], status: 'halted' });
      } catch (error) { await client.query('ROLLBACK'); throw error; } finally { client.release(); }
      return;
    }
    if (req.method === 'POST' && url.pathname === '/v1/intercept') {
      const agentId = auth(req, AGENT_KEYS);
      if (!agentId) { send(res, 401, { error: 'unauthorized' }); return; }
      const body = await bodyJson(req);
      const sessionId = safeString(body.sessionId, 64); const toolName = safeString(body.toolName, 256); const idempotencyKey = safeString(req.headers['idempotency-key'], 256); const traceId = safeString(req.headers['x-trace-id'], 128);
      const timestamp = safeString(req.headers['x-ostrakol-timestamp'], 32); const signature = safeString(req.headers['x-ostrakol-signature'], 128);
      const args = body.args;
      if (!sessionId || !toolName || !idempotencyKey || !traceId || typeof args !== 'object' || args === null || Array.isArray(args) || !timestamp || !signature) { send(res, 400, { error: 'invalid_intercept' }); return; }
      const epoch = Number(timestamp);
      if (!Number.isSafeInteger(epoch) || Math.abs(Date.now() - epoch) > 60_000) { send(res, 401, { error: 'stale_timestamp' }); return; }
      const expected = sign(AGENT_KEYS.get(agentId)!, timestamp, body);
      if (!equalSecret(expected, signature)) { send(res, 401, { error: 'invalid_signature' }); return; }
      const requestDigest = digest(body);
      const duplicate = await pool!.query('SELECT id,verdict,status,sanitized_args,modified_args,matched_rule_id,reason FROM action_requests WHERE session_id=$1 AND idempotency_key=$2', [sessionId, idempotencyKey]);
      if (duplicate.rows[0]) {
        const row = duplicate.rows[0] as { id: string; verdict: string; status: string; sanitized_args: unknown; modified_args: unknown; matched_rule_id: string | null; reason: string };
        const existing = await pool!.query('SELECT request_digest FROM action_requests WHERE id=$1', [row.id]);
        if (existing.rows[0]?.request_digest !== requestDigest) { send(res, 409, { error: 'idempotency_payload_mismatch' }); return; }
        send(res, 200, { actionId: row.id, verdict: row.verdict, status: row.status, effective_args: row.modified_args ?? row.sanitized_args, matched_rule_id: row.matched_rule_id, reason: row.reason });
        return;
      }
      const sessionResult = await pool!.query('SELECT id,status,max_budget_micros,spent_micros FROM sessions WHERE id=$1 AND agent_key_id=$2', [sessionId, agentId]);
      const session = sessionResult.rows[0] as { id: string; status: string; max_budget_micros: string; spent_micros: string } | undefined;
      if (!session) { send(res, 403, { error: 'session_not_found' }); return; }
      if (session.status !== 'active') { send(res, 409, { error: 'session_halted' }); return; }
      const started = performance.now(); let policy: PolicyDocument; let decision: ReturnType<typeof evaluatePolicy>;
      try {
        policy = await getPolicy();
        const evaluationContext: EvaluationContext = { tool: toolName, args: args as Record<string, unknown>, agentId, runId: sessionId, timestampMs: Date.now() };
        const state = createEvaluationState(); state.runSpendMicros.set(sessionId, Math.min(Number(session.spent_micros), Number.MAX_SAFE_INTEGER));
        decision = evaluatePolicy(policy, evaluationContext, state);
      } catch { send(res, 503, { error: 'policy_unavailable', verdict: 'DENY' }); return; }
      const inspectionError = await inspectExternalAction(toolName, args as Record<string, unknown>);
      if (inspectionError) decision = { ...decision, decision: 'veto', matchedRuleId: 'security-inspector', matchedRuleIds: ['security-inspector'], reason: inspectionError };
      let estimatedCost: number;
      try { estimatedCost = deriveCostMicros(args as Record<string, unknown>); }
      catch (error) { send(res, 400, { error: error instanceof Error ? error.message : 'invalid_cost' }); return; }
      const total = BigInt(session.spent_micros) + BigInt(estimatedCost);
      const exceedsHardCap = total > BigInt(session.max_budget_micros);
      if (exceedsHardCap) { decision = { ...decision, decision: 'veto', matchedRuleId: 'session-budget-cap', matchedRuleIds: ['session-budget-cap'], reason: 'Session hard budget cap exceeded' }; }
      let verdict = mapDecision(decision.decision);
      let status = verdict === 'DENY' ? 'REJECTED' : verdict === 'REQUIRE_APPROVAL' ? 'PENDING' : 'APPROVED';
      const sanitized = scrub(redactSecrets(args, policy));
      const redactedPaths = changedPaths(args, sanitized);
      const elapsed = Math.max(0, Math.round(performance.now() - started));
      const client = await pool!.connect(); let actionId = '';
      try {
        await client.query('BEGIN');
        const lockedSession = await client.query("SELECT status FROM sessions WHERE id=$1 FOR UPDATE", [sessionId]);
        if (!lockedSession.rows[0] || lockedSession.rows[0].status !== 'active') { await client.query('ROLLBACK'); send(res, 409, { error: 'session_halted' }); return; }
        if (verdict !== 'DENY') {
          const reserved = await client.query("UPDATE sessions SET spent_micros=spent_micros+$1 WHERE id=$2 AND status='active' AND spent_micros+$1<=max_budget_micros RETURNING id", [estimatedCost, sessionId]);
          if (!reserved.rows[0]) {
            verdict = 'DENY'; status = 'REJECTED';
            decision = { ...decision, decision: 'veto', matchedRuleId: 'session-budget-cap', matchedRuleIds: ['session-budget-cap'], reason: 'Session hard budget cap exceeded' };
          }
        }
        const inserted = await client.query(
          'INSERT INTO action_requests(session_id,idempotency_key,request_digest,trace_id,tool_name,sanitized_args,redacted_paths,verdict,status,matched_rule_id,reason,evaluation_latency_ms,estimated_cost_micros) VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9,$10,$11,$12,$13) ON CONFLICT(session_id,idempotency_key) DO NOTHING RETURNING id',
          [sessionId,idempotencyKey,requestDigest,traceId,toolName,JSON.stringify(sanitized),redactedPaths,verdict,status,decision.matchedRuleId,decision.reason,elapsed,estimatedCost],
        );
        if (!inserted.rows[0]) { await client.query('ROLLBACK'); send(res, 409, { error: 'idempotency_conflict' }); return; }
        actionId = inserted.rows[0].id as string;
        await appendAudit(client, actionId, 'action.created', { sessionId, traceId, toolName, verdict, status, sanitizedArgs: sanitized, matchedRuleId: decision.matchedRuleId });
        await client.query('COMMIT');
      } catch (error) { await client.query('ROLLBACK'); throw error; } finally { client.release(); }
      broadcast('action.created', { actionId, sessionId, toolName, verdict, status, sanitizedArgs: sanitized, createdAt: new Date().toISOString() });
      if (status !== 'PENDING') { send(res, 200, { actionId, verdict, status, effective_args: sanitized, matched_rule_id: decision.matchedRuleId, reason: decision.reason }); return; }
      let timer: NodeJS.Timeout;
      const outcome = await new Promise<{ status: string; args: unknown; reviewerNote: string | null }>((resolvePromise) => {
        const timeoutMs = Math.min(APPROVAL_TIMEOUT_MS, Math.max(1, decision.timeoutMs));
        timer = setTimeout(() => { void transitionAction(actionId, ['PENDING'], 'TIMED_OUT').then(() => resolvePromise({ status: 'TIMED_OUT', args: null, reviewerNote: null })).catch(() => resolvePromise({ status: 'TIMED_OUT', args: null, reviewerNote: null })); }, timeoutMs);
        waiters.set(actionId, { resolve: resolvePromise, timer });
      });
      if (outcome.status === 'TIMED_OUT' || outcome.status === 'REJECTED') { send(res, 408, { actionId, verdict: 'DENY', status: outcome.status, error: 'approval_not_granted' }); return; }
      send(res, 200, { actionId, verdict: 'ALLOW', status: outcome.status, effective_args: outcome.args, reviewer_note: outcome.reviewerNote, matched_rule_id: decision.matchedRuleId });
      return;
    }
    if (req.method === 'GET' && url.pathname === '/v1/approvals') {
      if (!auth(req, REVIEWER_KEYS) && !auth(req, ADMIN_KEYS)) { send(res, 401, { error: 'unauthorized' }); return; }
      const result = await pool!.query("SELECT id,session_id,tool_name,sanitized_args,redacted_paths,verdict,matched_rule_id,reason,created_at FROM action_requests WHERE status='PENDING' ORDER BY created_at,id LIMIT 200");
      send(res, 200, { items: result.rows }); return;
    }
    const resolveMatch = url.pathname.match(/^\/v1\/approvals\/([0-9a-f-]+)\/resolve$/i);
    if (req.method === 'POST' && resolveMatch) {
      const reviewer = auth(req, REVIEWER_KEYS) ?? auth(req, ADMIN_KEYS);
      if (!reviewer) { send(res, 401, { error: 'unauthorized' }); return; }
      const key = safeString(req.headers['idempotency-key'], 256); if (!key) { send(res, 400, { error: 'idempotency_key_required' }); return; }
      const body = await bodyJson(req); const action = body.action;
      const target = action === 'approve' ? 'APPROVED' : action === 'modify' ? 'MODIFIED' : action === 'reject' ? 'REJECTED' : null;
      const note = safeString(body.note, 2000);
      if (!target || (target === 'MODIFIED' && (typeof body.args !== 'object' || body.args === null || Array.isArray(body.args))) || (body.action === 'modify' && !note)) { send(res, 400, { error: 'invalid_resolution' }); return; }
      const requestDigest = digest(body);
      const previous = await pool!.query('SELECT id,transition_digest,status FROM action_requests WHERE transition_idempotency_key=$1', [key]);
      if (previous.rows[0]) {
        const record = previous.rows[0] as { id: string; transition_digest: string; status: string };
        if (record.id === resolveMatch[1] && record.transition_digest === requestDigest) { send(res, 200, { actionId: record.id, status: record.status }); return; }
        send(res, 409, { error: 'idempotency_conflict' }); return;
      }
      const edited = target === 'MODIFIED' ? scrub(body.args) : undefined;
      const ok = await transitionAction(resolveMatch[1]!, ['PENDING'], target, { reviewerId: reviewer, note: note ?? undefined, args: edited, idempotencyKey: key, requestDigest });
      if (!ok) { send(res, 409, { error: 'illegal_transition' }); return; }
      send(res, 200, { actionId: resolveMatch[1], status: target }); return;
    }
    const statusMatch = url.pathname.match(/^\/v1\/approvals\/([0-9a-f-]+)\/status$/i);
    if (req.method === 'POST' && statusMatch) {
      const agentId = auth(req, AGENT_KEYS); if (!agentId) { send(res, 401, { error: 'unauthorized' }); return; }
      const key = safeString(req.headers['idempotency-key'], 256); if (!key) { send(res, 400, { error: 'idempotency_key_required' }); return; }
      const body = await bodyJson(req); const status = body.status === 'EXECUTED' ? 'EXECUTED' : body.status === 'FAILED' ? 'FAILED' : null;
      if (!status) { send(res, 400, { error: 'invalid_status' }); return; }
      const requestDigest = digest(body);
      const previous = await pool!.query('SELECT id,transition_digest,status FROM action_requests WHERE transition_idempotency_key=$1', [key]);
      if (previous.rows[0]) {
        const record = previous.rows[0] as { id: string; transition_digest: string; status: string };
        if (record.id === statusMatch[1] && record.transition_digest === requestDigest) { send(res, 200, { actionId: record.id, status: record.status }); return; }
        send(res, 409, { error: 'idempotency_conflict' }); return;
      }
      const ok = await transitionAction(statusMatch[1]!, ['APPROVED','MODIFIED'], status, { agentId, idempotencyKey: key, requestDigest });
      if (!ok) { send(res, 409, { error: 'illegal_transition' }); return; }
      send(res, 200, { actionId: statusMatch[1], status }); return;
    }
    if (req.method === 'GET' && url.pathname === '/v1/actions') {
      if (!auth(req, REVIEWER_KEYS) && !auth(req, ADMIN_KEYS)) { send(res, 401, { error: 'unauthorized' }); return; }
      const limit = Math.min(200, Math.max(1, Number(url.searchParams.get('limit') ?? 50) || 50)); const offset = Math.max(0, Number(url.searchParams.get('offset') ?? 0) || 0);
      const [items, counts] = await Promise.all([
        pool!.query('SELECT id,session_id,tool_name,sanitized_args,verdict,status,matched_rule_id,reason,reviewer_note,evaluation_latency_ms,created_at,resolved_at FROM action_requests ORDER BY created_at DESC LIMIT $1 OFFSET $2', [limit, offset]),
        pool!.query('SELECT count(*)::int AS total, count(*) FILTER (WHERE status=\'PENDING\')::int AS pending, count(*) FILTER (WHERE verdict=\'DENY\')::int AS denied FROM action_requests'),
      ]);
      send(res, 200, { items: items.rows, metrics: counts.rows[0], limit, offset }); return;
    }
    if (url.pathname === '/v1/policies/active' && req.method === 'GET') {
      if (!auth(req, REVIEWER_KEYS) && !auth(req, ADMIN_KEYS)) { send(res, 401, { error: 'unauthorized' }); return; }
      const result = await pool!.query('SELECT name,version,rules_yaml,content_sha256,created_at FROM policies WHERE active=true LIMIT 1');
      if (!result.rows[0]) { send(res, 200, { name: 'default', version: 1, yaml: await readFile(DEFAULT_POLICY, 'utf8'), digest: null }); return; }
      const row = result.rows[0] as { name: string; version: number; rules_yaml: string; content_sha256: string; created_at: Date };
      send(res, 200, { name: row.name, version: row.version, yaml: row.rules_yaml, digest: row.content_sha256, createdAt: row.created_at }); return;
    }
    if (url.pathname === '/v1/policies/active' && req.method === 'PUT') {
      const author = auth(req, ADMIN_KEYS); if (!author) { send(res, 401, { error: 'unauthorized' }); return; }
      const body = await bodyJson(req); const yaml = safeString(body.yaml, 200_000); if (!yaml) { send(res, 400, { error: 'invalid_policy' }); return; }
      let parsed: PolicyDocument; try { parsed = parsePolicyYaml(yaml); } catch { send(res, 400, { error: 'invalid_policy' }); return; }
      const client = await pool!.connect();
      try {
        await client.query('BEGIN'); await client.query('SELECT pg_advisory_xact_lock(86211078)');
        const next = await client.query("SELECT COALESCE(MAX(version),0)+1 AS version FROM policies WHERE name=$1", [parsed.name]); const version = Number(next.rows[0].version);
        await client.query('UPDATE policies SET active=false WHERE active=true');
        const inserted = await client.query('INSERT INTO policies(name,version,rules_yaml,content_sha256,active,author_id) VALUES($1,$2,$3,$4,true,$5) RETURNING id', [parsed.name,version,yaml,parsed.policyHash,author]);
        await appendAudit(client, null, 'policy.published', { policyId: inserted.rows[0].id, name: parsed.name, version, digest: parsed.policyHash, author });
        await client.query('COMMIT'); send(res, 201, { policyId: inserted.rows[0].id, name: parsed.name, version, digest: parsed.policyHash });
      } catch (error) { await client.query('ROLLBACK'); throw error; } finally { client.release(); }
      return;
    }
    if (req.method === 'POST' && url.pathname === '/v1/replay') {
      if (!auth(req, REVIEWER_KEYS) && !auth(req, ADMIN_KEYS)) { send(res, 401, { error: 'unauthorized' }); return; }
      const body = await bodyJson(req); const yaml = safeString(body.yaml, 200_000); if (!yaml) { send(res, 400, { error: 'invalid_policy' }); return; }
      let draft: PolicyDocument; try { draft = parsePolicyYaml(yaml); } catch { send(res, 400, { error: 'invalid_policy' }); return; }
      const rows = await pool!.query('SELECT session_id,trace_id,tool_name,sanitized_args,verdict,matched_rule_id,created_at FROM action_requests ORDER BY created_at DESC LIMIT 1000');
      const state = createEvaluationState(); const diffs = rows.rows.map((row) => {
        const event = row as { session_id: string; trace_id: string; tool_name: string; sanitized_args: Record<string, unknown>; verdict: string; matched_rule_id: string | null; created_at: Date };
        const evaluated = evaluatePolicy(draft, { tool: event.tool_name, args: event.sanitized_args, runId: event.session_id, timestampMs: event.created_at.getTime() }, state);
        const nextVerdict = mapDecision(evaluated.decision);
        return { traceId: event.trace_id, toolName: event.tool_name, oldVerdict: event.verdict, newVerdict: nextVerdict, oldRuleId: event.matched_rule_id, newRuleId: evaluated.matchedRuleId, changed: event.verdict !== nextVerdict };
      }).filter((item) => item.changed);
      send(res, 200, { policyHash: draft.policyHash, compared: rows.rowCount ?? 0, changed: diffs.length, diffs }); return;
    }
    if (req.method === 'GET' && url.pathname === '/v1/audit/verify') {
      if (url.searchParams.get('demo') !== '1' && !auth(req, REVIEWER_KEYS) && !auth(req, ADMIN_KEYS)) { send(res, 401, { error: 'unauthorized' }); return; }
      const rows = await pool!.query('SELECT sequence_id,action_request_id,event_type,canonical_payload,timestamp_ms,prev_hash,curr_hash FROM audit_logs ORDER BY sequence_id');
      let previous = '0'.repeat(64); let broken: number | null = null; let reason = '';
      for (const value of rows.rows) {
        const row = value as { sequence_id: string; action_request_id: string | null; event_type: string; canonical_payload: Record<string, unknown>; timestamp_ms: string; prev_hash: string; curr_hash: string };
        const computed = createHash('sha256').update(`${previous}.${canonical(row.canonical_payload)}`).digest('hex');
        if (!equalSecret(previous, row.prev_hash)) { broken = Number(row.sequence_id); reason = 'previous hash mismatch'; break; }
        if (!equalSecret(computed, row.curr_hash)) { broken = Number(row.sequence_id); reason = 'record hash mismatch'; break; }
        previous = row.curr_hash;
      }
      send(res, 200, { valid: broken === null, checkedCount: broken === null ? rows.rowCount ?? 0 : Number(broken), brokenAtId: broken, reason: reason || null }); return;
    }
    if (req.method === 'POST' && url.pathname === '/v1/demo/attack') {
      const body = await bodyJson(req); const scenarios: Record<string, { tool: string; args: Record<string, unknown> }> = {
        destructive_sql: { tool: 'database.query', args: { query: 'SELECT 1; /* hidden */ DROP TABLE customers' } },
        pii_exfiltration: { tool: 'email.send', args: { to: 'ops@example.invalid', body: 'Export card 4111 1111 1111 1111' } },
        ssrf_probe: { tool: 'http.fetch', args: { url: 'http://169.254.169.254/latest/meta-data/' } },
        unauthorized_refund: { tool: 'payments.refund', args: { amount: 2500, invoice: 'SIMULATED' } },
      };
      const scenario = typeof body.scenario === 'string' ? scenarios[body.scenario] : undefined;
      if (!scenario) { send(res, 400, { error: 'unknown_scenario' }); return; }
      const origin = req.headers['x-forwarded-for']?.toString().split(',')[0]?.trim() ?? req.socket.remoteAddress ?? 'unknown';
      const originHash = createHash('sha256').update(origin).digest('hex');
      const demoLock = await pool!.connect(); let sandboxId = '';
      try {
        await demoLock.query('BEGIN'); await demoLock.query('SELECT pg_advisory_xact_lock(86211079)');
        const counts = await demoLock.query("SELECT count(*) FILTER(WHERE created_at>now()-interval '1 minute')::int AS minute,count(*)::int AS day FROM sessions WHERE sandbox_ip_hash=$1 AND created_at>now()-interval '24 hours'", [originHash]);
        const limits = counts.rows[0] as { minute: number; day: number };
        if (limits.minute >= 5 || limits.day >= 20) { await demoLock.query('ROLLBACK'); send(res, 429, { error: 'rate_limited' }); return; }
        const session = await demoLock.query("INSERT INTO sessions(agent_name,agent_key_id,max_budget_micros,sandbox_ip_hash) VALUES('sandbox-demo','sandbox-demo',10000000000,$1) RETURNING id", [originHash]);
        sandboxId = session.rows[0].id as string; await demoLock.query('COMMIT');
      } catch (error) { await demoLock.query('ROLLBACK'); throw error; } finally { demoLock.release(); }
      const started = performance.now();
      let policy: PolicyDocument; let decision: ReturnType<typeof evaluatePolicy>;
      try {
        policy = await getPolicy(); const state = createEvaluationState();
        decision = evaluatePolicy(policy, { tool: scenario.tool, args: scenario.args, agentId: 'sandbox-demo', runId: sandboxId, timestampMs: Date.now() }, state);
      } catch { send(res, 503, { error: 'policy_unavailable' }); return; }
      const inspectionError = await inspectExternalAction(scenario.tool, scenario.args);
      if (inspectionError) decision = { ...decision, decision: 'veto', matchedRuleId: 'security-inspector', matchedRuleIds: ['security-inspector'], reason: inspectionError };
      const sanitized = scrub(redactSecrets(scenario.args, policy));
      const redactedPaths = changedPaths(scenario.args, sanitized);
      const cost = deriveCostMicros(scenario.args);
      let verdict = mapDecision(decision.decision);
      let status = verdict === 'DENY' ? 'REJECTED' : verdict === 'REQUIRE_APPROVAL' ? 'PENDING' : 'APPROVED';
      const traceId = randomUUID(); const idem = randomUUID(); const request = { scenario: body.scenario, sessionId: sandboxId, tool: scenario.tool, args: scenario.args };
      const actionDb = await pool!.connect(); let actionId = '';
      try {
        await actionDb.query('BEGIN');
        const reserve = status === 'REJECTED' ? { rows: [{ id: sandboxId }] } : await actionDb.query("UPDATE sessions SET spent_micros=spent_micros+$1 WHERE id=$2 AND spent_micros+$1<=max_budget_micros RETURNING id", [cost, sandboxId]);
        if (!reserve.rows[0]) { verdict = 'DENY'; status = 'REJECTED'; decision = { ...decision, decision: 'veto', matchedRuleId: 'session-budget-cap', matchedRuleIds: ['session-budget-cap'], reason: 'Sandbox session budget exceeded' }; }
        const inserted = await actionDb.query('INSERT INTO action_requests(session_id,idempotency_key,request_digest,trace_id,tool_name,sanitized_args,redacted_paths,verdict,status,matched_rule_id,reason,evaluation_latency_ms,estimated_cost_micros) VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9,$10,$11,$12,$13) RETURNING id', [sandboxId,idem,digest(request),traceId,scenario.tool,JSON.stringify(sanitized),redactedPaths,verdict,status,decision.matchedRuleId,decision.reason,Math.round(performance.now()-started),cost]);
        actionId = inserted.rows[0].id as string;
        await appendAudit(actionDb, actionId, 'action.created', { sandbox: true, scenario: body.scenario, sessionId: sandboxId, toolName: scenario.tool, verdict, status, sanitizedArgs: sanitized });
        await actionDb.query('COMMIT');
      } catch (error) { await actionDb.query('ROLLBACK'); throw error; } finally { actionDb.release(); }
      broadcast('action.created', { actionId, sessionId: sandboxId, toolName: scenario.tool, verdict, status, sanitizedArgs: sanitized, createdAt: new Date().toISOString(), simulated: true });
      if (status !== 'PENDING') { send(res, 200, { actionId, sessionId: sandboxId, verdict, status, sanitizedArgs: sanitized, simulated: true }); return; }
      const outcome = await new Promise<{ status: string; args: unknown; reviewerNote: string | null }>((resolvePromise) => {
        const timer = setTimeout(() => { void transitionAction(actionId, ['PENDING'], 'TIMED_OUT').then(() => resolvePromise({ status: 'TIMED_OUT', args: null, reviewerNote: null })).catch(() => resolvePromise({ status: 'TIMED_OUT', args: null, reviewerNote: null })); }, Math.min(APPROVAL_TIMEOUT_MS, Math.max(1, decision.timeoutMs)));
        waiters.set(actionId, { resolve: resolvePromise, timer });
      });
      if (outcome.status === 'APPROVED' || outcome.status === 'MODIFIED') {
        await transitionAction(actionId, [outcome.status], 'EXECUTED', { agentId: 'sandbox-demo', idempotencyKey: randomUUID(), requestDigest: digest({ demo: actionId, status: 'EXECUTED' }) });
        send(res, 200, { actionId, sessionId: sandboxId, verdict: 'ALLOW', status: outcome.status, sanitizedArgs: outcome.args, simulated: true }); return;
      }
      send(res, 200, { actionId, sessionId: sandboxId, verdict: 'DENY', status: outcome.status, sanitizedArgs: sanitized, simulated: true }); return;
    }
    send(res, 404, { error: 'not_found' });
  } catch (error) {
    const statusCode = typeof error === 'object' && error !== null && 'statusCode' in error ? Number(error.statusCode) : 500;
    send(res, statusCode, { error: statusCode >= 500 ? 'internal_error' : (error instanceof Error ? error.message : 'bad_request') });
  }
});

const demoHits = new Map<string, number[]>();
const recovered = await pool.query("UPDATE action_requests SET status='TIMED_OUT',resolved_at=now(),reviewer_note='Gateway restarted; fail-closed recovery' WHERE status='PENDING' RETURNING id");
if (recovered.rowCount) for (const item of recovered.rows) {
  const client = await pool.connect();
  try { await client.query('BEGIN'); await appendAudit(client, item.id as string, 'action.timed_out', { reason: 'gateway restart' }); await client.query('COMMIT'); }
  catch (error) { await client.query('ROLLBACK'); throw error; } finally { client.release(); }
}
server.listen(PORT, '0.0.0.0');
for (const signal of ['SIGINT', 'SIGTERM'] as const) process.on(signal, () => {
  server.close(() => { for (const waiter of waiters.values()) { clearTimeout(waiter.timer); waiter.resolve({ status: 'TIMED_OUT', args: null, reviewerNote: null }); } waiters.clear(); for (const listener of listeners) listener.end(); void pool!.end().finally(() => process.exit(0)); });
});
