import { randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync, appendFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { HumanVerdict, PolicyAction, ReplayInputEvent } from '@ostrakol/policy-engine';
import {
  GENESIS_PREV_HASH,
  computeEntryHash,
  computeMerkleRoot,
  computeSealDigest,
  constantTimeEqual,
  signDigest,
  verifyDigest,
} from './crypto.js';
import type {
  ColophonActor,
  ColophonEntry,
  ColophonEventType,
  ColophonSeal,
  LedgerQueryOptions,
  VerificationIssue,
  VerificationReport,
  WormAnchorCheckpoint,
} from './types.js';

export interface ColophonLedgerOptions {
  jsonlPath: string;
  dbPath?: string;
  privateKeyPem?: string;
  publicKeyPem?: string;
  keyId?: string;
}

export interface AppendEntryInput {
  runId: string;
  eventType: ColophonEventType;
  actor: ColophonActor;
  payload: Record<string, unknown>;
  timestamp?: string;
  timestampMs?: number;
  id?: string;
}

/**
 * Append-only SHA-256 hash-chained Colophon audit ledger backed by JSONL + SQLite index.
 * Uses serialized async append queue + atomic SQLite transactions so concurrent agents never fork prevHash.
 */
export class ColophonLedger {
  readonly jsonlPath: string;
  readonly dbPath: string;
  private readonly privateKeyPem?: string;
  private readonly publicKeyPem?: string;
  private readonly keyId?: string;
  private readonly db: DatabaseSync;
  private appendChain: Promise<unknown> = Promise.resolve();

  constructor(options: ColophonLedgerOptions) {
    this.jsonlPath = resolve(options.jsonlPath);
    this.dbPath = resolve(options.dbPath ?? resolve(dirname(this.jsonlPath), 'ostrakol.db'));
    this.privateKeyPem = options.privateKeyPem;
    this.publicKeyPem = options.publicKeyPem;
    this.keyId = options.keyId;

    mkdirSync(dirname(this.jsonlPath), { recursive: true });
    mkdirSync(dirname(this.dbPath), { recursive: true });

    if (!existsSync(this.jsonlPath)) {
      writeFileSync(this.jsonlPath, '', 'utf8');
    }

    this.db = new DatabaseSync(this.dbPath);
    this.initSchema();
    this.syncSqliteFromJsonl();
  }

  private initSchema(): void {
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS colophon_entries (
        seq INTEGER PRIMARY KEY,
        id TEXT NOT NULL UNIQUE,
        timestamp TEXT NOT NULL,
        timestamp_ms INTEGER NOT NULL,
        run_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        tool TEXT,
        decision TEXT,
        actor_json TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL,
        key_id TEXT,
        signature TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_colophon_run ON colophon_entries(run_id, seq);
      CREATE INDEX IF NOT EXISTS idx_colophon_event ON colophon_entries(event_type, seq);
      CREATE INDEX IF NOT EXISTS idx_colophon_tool ON colophon_entries(tool, seq);

      CREATE TABLE IF NOT EXISTS anchor_checkpoints (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        anchored_at_ms INTEGER NOT NULL,
        ledger_tail_seq INTEGER NOT NULL,
        ledger_tail_hash TEXT NOT NULL,
        merkle_root TEXT NOT NULL,
        entry_count INTEGER NOT NULL,
        checkpoint_json TEXT NOT NULL
      );
    `);
  }

  private syncSqliteFromJsonl(): void {
    const raw = readFileSync(this.jsonlPath, 'utf8');
    const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
    const countRow = this.db.prepare('SELECT COUNT(*) as cnt FROM colophon_entries').get() as { cnt: number };

    if (countRow.cnt === lines.length && lines.length > 0) {
      return;
    }

    this.db.exec('DELETE FROM colophon_entries');
    const insert = this.db.prepare(`
      INSERT INTO colophon_entries (
        seq, id, timestamp, timestamp_ms, run_id, event_type, tool, decision,
        actor_json, payload_json, prev_hash, entry_hash, key_id, signature
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    this.db.exec('BEGIN');
    try {
      for (const line of lines) {
        let entry: ColophonEntry;
        try {
          entry = JSON.parse(line) as ColophonEntry;
        } catch {
          continue;
        }
        const tool = typeof entry.payload?.tool === 'string' ? entry.payload.tool : null;
        const decision = typeof entry.payload?.decision === 'string' ? entry.payload.decision : null;
        const tsMs = typeof entry.timestampMs === 'number' ? entry.timestampMs : Date.parse(entry.timestamp) || 0;
        insert.run(
          entry.seq,
          entry.id,
          entry.timestamp,
          tsMs,
          entry.runId,
          entry.eventType,
          tool,
          decision,
          JSON.stringify(entry.actor),
          JSON.stringify(entry.payload),
          entry.prevHash,
          entry.entryHash,
          entry.keyId ?? null,
          entry.signature ?? null,
        );
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  getDatabase(): DatabaseSync {
    return this.db;
  }

  close(): void {
    this.db.close();
  }

  readAllFromJsonl(): { entries: ColophonEntry[]; parseErrors: VerificationIssue[] } {
    const raw = readFileSync(this.jsonlPath, 'utf8');
    const lines = raw.split(/\r?\n/);
    const entries: ColophonEntry[] = [];
    const parseErrors: VerificationIssue[] = [];

    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx]!;
      if (!line.trim()) continue;
      try {
        const parsed = JSON.parse(line) as ColophonEntry;
        entries.push(parsed);
      } catch (err) {
        parseErrors.push({
          seq: idx,
          id: `line-${idx + 1}`,
          code: 'PARSE_ERROR',
          message: `Corrupted JSONL at line ${idx + 1}: ${(err as Error).message}`,
        });
      }
    }
    return { entries, parseErrors };
  }

  private getLatestHeader(): { seq: number; entryHash: string } | null {
    const { entries } = this.readAllFromJsonl();
    if (entries.length === 0) return null;
    const last = entries[entries.length - 1]!;
    return { seq: last.seq, entryHash: last.entryHash };
  }

  /**
   * Appends a new hash-chained event to the Colophon ledger under a serialized mutex.
   */
  append(input: AppendEntryInput): Promise<ColophonEntry> {
    const task = this.appendChain.then(() => this.appendSync(input));
    this.appendChain = task.catch(() => undefined);
    return task;
  }

  private appendSync(input: AppendEntryInput): ColophonEntry {
    const latest = this.getLatestHeader();
    const seq = latest ? latest.seq + 1 : 0;
    const prevHash = latest ? latest.entryHash : GENESIS_PREV_HASH;
    const nowMs = input.timestampMs ?? (input.timestamp ? Date.parse(input.timestamp) : Date.now());
    const timestamp = input.timestamp ?? new Date(nowMs).toISOString();

    const unsigned = {
      version: '1' as const,
      seq,
      id: input.id ?? `col_${randomUUID().replace(/-/g, '').slice(0, 16)}`,
      timestamp,
      timestampMs: nowMs,
      runId: input.runId,
      eventType: input.eventType,
      actor: input.actor,
      payload: input.payload,
      prevHash,
    };

    const entryHash = computeEntryHash(unsigned);
    let signature: string | undefined;
    let keyId: string | undefined;

    if (this.privateKeyPem) {
      signature = signDigest(entryHash, this.privateKeyPem);
      keyId = this.keyId;
    }

    const entry: ColophonEntry = {
      ...unsigned,
      entryHash,
      ...(keyId ? { keyId } : {}),
      ...(signature ? { signature } : {}),
    };

    const tool = typeof entry.payload?.tool === 'string' ? entry.payload.tool : null;
    const decision = typeof entry.payload?.decision === 'string' ? entry.payload.decision : null;

    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db
        .prepare(`
          INSERT INTO colophon_entries (
            seq, id, timestamp, timestamp_ms, run_id, event_type, tool, decision,
            actor_json, payload_json, prev_hash, entry_hash, key_id, signature
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `)
        .run(
          entry.seq,
          entry.id,
          entry.timestamp,
          entry.timestampMs,
          entry.runId,
          entry.eventType,
          tool,
          decision,
          JSON.stringify(entry.actor),
          JSON.stringify(entry.payload),
          entry.prevHash,
          entry.entryHash,
          entry.keyId ?? null,
          entry.signature ?? null,
        );
      appendFileSync(this.jsonlPath, `${JSON.stringify(entry)}\n`, 'utf8');
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    return entry;
  }

  async ensureGenesis(metadata: Record<string, unknown> = {}): Promise<ColophonEntry | null> {
    const { entries } = this.readAllFromJsonl();
    if (entries.length > 0) return null;
    return this.append({
      runId: 'genesis',
      eventType: 'colophon.genesis',
      actor: { agentId: 'ostrakol-system' },
      payload: {
        message: 'Ostrakol Colophon SHA-256 chain initialized',
        ...metadata,
      },
    });
  }

  query(options: LedgerQueryOptions = {}): { entries: ColophonEntry[]; total: number } {
    const clauses: string[] = [];
    const params: (string | number)[] = [];

    if (options.runId) {
      clauses.push('run_id = ?');
      params.push(options.runId);
    }
    if (options.eventType) {
      clauses.push('event_type = ?');
      params.push(options.eventType);
    }
    if (options.tool) {
      clauses.push('tool LIKE ?');
      params.push(`%${options.tool}%`);
    }
    if (options.decision) {
      clauses.push('decision = ?');
      params.push(options.decision);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const countRow = this.db
      .prepare(`SELECT COUNT(*) as total FROM colophon_entries ${where}`)
      .get(...params) as { total: number };

    const limit = Math.min(Math.max(options.limit ?? 200, 1), 1000);
    const offset = Math.max(options.offset ?? 0, 0);

    const rows = this.db
      .prepare(
        `SELECT seq, id, timestamp, timestamp_ms, run_id, event_type, actor_json, payload_json, prev_hash, entry_hash, key_id, signature
         FROM colophon_entries ${where}
         ORDER BY seq ASC
         LIMIT ? OFFSET ?`,
      )
      .all(...params, limit, offset) as Array<{
      seq: number;
      id: string;
      timestamp: string;
      timestamp_ms: number;
      run_id: string;
      event_type: ColophonEventType;
      actor_json: string;
      payload_json: string;
      prev_hash: string;
      entry_hash: string;
      key_id: string | null;
      signature: string | null;
    }>;

    const entries: ColophonEntry[] = rows.map((r) => ({
      version: '1',
      seq: r.seq,
      id: r.id,
      timestamp: r.timestamp,
      timestampMs: r.timestamp_ms,
      runId: r.run_id,
      eventType: r.event_type,
      actor: JSON.parse(r.actor_json) as ColophonActor,
      payload: JSON.parse(r.payload_json) as Record<string, unknown>,
      prevHash: r.prev_hash,
      entryHash: r.entry_hash,
      ...(r.key_id ? { keyId: r.key_id } : {}),
      ...(r.signature ? { signature: r.signature } : {}),
    }));

    return { entries, total: countRow.total };
  }

  async seal(options?: { runId?: string; policyHash?: string }): Promise<ColophonSeal> {
    const { entries } = this.readAllFromJsonl();
    const targetEntries = options?.runId ? entries.filter((e) => e.runId === options.runId) : entries;

    if (targetEntries.length === 0) {
      throw new Error(
        options?.runId
          ? `Cannot seal Colophon: no entries found for run "${options.runId}"`
          : 'Cannot seal an empty Colophon ledger',
      );
    }

    const fromSeq = targetEntries[0]!.seq;
    const toSeq = targetEntries[targetEntries.length - 1]!.seq;
    const headHash = targetEntries[0]!.entryHash;
    const tailHash = targetEntries[targetEntries.length - 1]!.entryHash;
    const merkleRoot = computeMerkleRoot(targetEntries.map((e) => e.entryHash));
    const sealedAtMs = Date.now();

    const unsignedSeal: Omit<ColophonSeal, 'signature' | 'keyId'> = {
      version: '1',
      sealedAt: new Date(sealedAtMs).toISOString(),
      sealedAtMs,
      runId: options?.runId ?? 'ALL',
      fromSeq,
      toSeq,
      entryCount: targetEntries.length,
      headHash,
      tailHash,
      merkleRoot,
      ...(options?.policyHash ? { policyHash: options.policyHash } : {}),
    };

    const sealDigest = computeSealDigest(unsignedSeal);
    const signature = this.privateKeyPem ? signDigest(sealDigest, this.privateKeyPem) : undefined;
    const seal: ColophonSeal = {
      ...unsignedSeal,
      ...(signature && this.keyId ? { keyId: this.keyId, signature } : {}),
    };

    await this.append({
      runId: options?.runId ?? 'global',
      eventType: 'colophon.sealed',
      actor: { agentId: 'ostrakol-colophon' },
      payload: { seal },
    });

    return seal;
  }

  /**
   * Produces an external WORM-ready checkpoint (e.g. for S3 Object Lock) and records it in `anchor_checkpoints`.
   */
  exportWormAnchor(): WormAnchorCheckpoint {
    const { entries } = this.readAllFromJsonl();
    if (entries.length === 0) {
      throw new Error('Cannot export WORM anchor checkpoint for empty ledger');
    }
    const tail = entries[entries.length - 1]!;
    const merkleRoot = computeMerkleRoot(entries.map((e) => e.entryHash));
    const anchoredAtMs = Date.now();
    const signature = this.privateKeyPem ? signDigest(merkleRoot, this.privateKeyPem) : undefined;

    const checkpoint: WormAnchorCheckpoint = {
      schema: 'ostrakol.worm.anchor.v1',
      anchoredAtMs,
      anchoredAt: new Date(anchoredAtMs).toISOString(),
      ledgerTailSeq: tail.seq,
      ledgerTailHash: tail.entryHash,
      merkleRoot,
      entryCount: entries.length,
      ...(signature && this.keyId ? { keyId: this.keyId, signature } : {}),
      retentionHint: 'WORM_OBJECT_LOCK_COMPLIANCE',
    };

    this.db
      .prepare(
        `INSERT INTO anchor_checkpoints (
          anchored_at_ms, ledger_tail_seq, ledger_tail_hash, merkle_root, entry_count, checkpoint_json
        ) VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(
        checkpoint.anchoredAtMs,
        checkpoint.ledgerTailSeq,
        checkpoint.ledgerTailHash,
        checkpoint.merkleRoot,
        checkpoint.entryCount,
        JSON.stringify(checkpoint),
      );

    return checkpoint;
  }

  verify(overridePublicKeyPem?: string): VerificationReport {
    const pubKey = overridePublicKeyPem ?? this.publicKeyPem;
    const { entries, parseErrors } = this.readAllFromJsonl();
    return verifyColophonEntries(entries, { publicKeyPem: pubKey, initialIssues: parseErrors });
  }

  extractReplayEvents(runId?: string): ReplayInputEvent[] {
    const { entries } = this.readAllFromJsonl();
    return extractReplayEventsFromEntries(entries, runId);
  }
}

/**
 * Pure constant-time verification routine over an array of Colophon entries.
 */
export function verifyColophonEntries(
  entries: ColophonEntry[],
  options?: { publicKeyPem?: string; initialIssues?: VerificationIssue[] },
): VerificationReport {
  const issues: VerificationIssue[] = [...(options?.initialIssues ?? [])];
  let verifiedSignatures = 0;
  let sealsVerified = 0;
  let expectedPrevHash = GENESIS_PREV_HASH;

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i]!;

    if (entry.seq !== i) {
      issues.push({
        seq: entry.seq,
        id: entry.id,
        code: 'SEQUENCE_GAP',
        message: `Expected sequence #${i}, found #${entry.seq}`,
        expected: String(i),
        actual: String(entry.seq),
      });
    }

    if (!constantTimeEqual(entry.prevHash, expectedPrevHash)) {
      issues.push({
        seq: entry.seq,
        id: entry.id,
        code: 'PREV_HASH_BROKEN',
        message: `Broken hash link at seq #${entry.seq}: prevHash does not match predecessor`,
        expected: expectedPrevHash,
        actual: entry.prevHash,
      });
    }

    const recomputed = computeEntryHash({
      version: entry.version,
      seq: entry.seq,
      id: entry.id,
      timestamp: entry.timestamp,
      timestampMs: entry.timestampMs,
      runId: entry.runId,
      eventType: entry.eventType,
      actor: entry.actor,
      payload: entry.payload,
      prevHash: entry.prevHash,
    });

    if (!constantTimeEqual(recomputed, entry.entryHash)) {
      issues.push({
        seq: entry.seq,
        id: entry.id,
        code: 'HASH_MISMATCH',
        message: `Entry content tampered at seq #${entry.seq} (${entry.eventType}): SHA-256 mismatch`,
        expected: recomputed,
        actual: entry.entryHash,
      });
    }

    if (entry.signature && options?.publicKeyPem) {
      if (!verifyDigest(entry.entryHash, entry.signature, options.publicKeyPem)) {
        issues.push({
          seq: entry.seq,
          id: entry.id,
          code: 'SIGNATURE_INVALID',
          message: `Ed25519 signature invalid at seq #${entry.seq}`,
        });
      } else {
        verifiedSignatures += 1;
      }
    }

    if (entry.eventType === 'colophon.sealed' && typeof entry.payload?.seal === 'object' && entry.payload.seal !== null) {
      const seal = entry.payload.seal as ColophonSeal;
      const slice = entries.filter((e) => {
        if (e.seq < seal.fromSeq || e.seq > seal.toSeq) return false;
        return seal.runId === 'ALL' ? true : e.runId === seal.runId;
      });
      const expectedMerkle = computeMerkleRoot(slice.map((e) => e.entryHash));
      if (!constantTimeEqual(expectedMerkle, seal.merkleRoot)) {
        issues.push({
          seq: entry.seq,
          id: entry.id,
          code: 'MERKLE_MISMATCH',
          message: `Archival Colophon Seal Merkle root mismatch at seq #${entry.seq}`,
          expected: expectedMerkle,
          actual: seal.merkleRoot,
        });
      } else {
        if (seal.signature && options?.publicKeyPem) {
          const digest = computeSealDigest({
            version: seal.version,
            sealedAt: seal.sealedAt,
            sealedAtMs: seal.sealedAtMs,
            runId: seal.runId,
            fromSeq: seal.fromSeq,
            toSeq: seal.toSeq,
            entryCount: seal.entryCount,
            headHash: seal.headHash,
            tailHash: seal.tailHash,
            merkleRoot: seal.merkleRoot,
            ...(seal.policyHash ? { policyHash: seal.policyHash } : {}),
          });
          if (!verifyDigest(digest, seal.signature, options.publicKeyPem)) {
            issues.push({
              seq: entry.seq,
              id: entry.id,
              code: 'SIGNATURE_INVALID',
              message: `Archival Colophon Seal Ed25519 signature invalid at seq #${entry.seq}`,
            });
          } else {
            sealsVerified += 1;
          }
        } else {
          sealsVerified += 1;
        }
      }
    }

    expectedPrevHash = entry.entryHash;
  }

  return {
    valid: issues.length === 0,
    totalEntries: entries.length,
    verifiedSignatures,
    sealsVerified,
    headHash: entries[0]?.entryHash ?? null,
    tailHash: entries[entries.length - 1]?.entryHash ?? null,
    issues,
    checkedAt: new Date().toISOString(),
  };
}

export function extractReplayEventsFromEntries(entries: ColophonEntry[], runId?: string): ReplayInputEvent[] {
  const byCallId = new Map<string, ReplayInputEvent>();

  for (const entry of entries) {
    if (runId && entry.runId !== runId) continue;
    const callId = typeof entry.payload?.callId === 'string' ? entry.payload.callId : undefined;
    if (!callId) continue;

    if (entry.eventType === 'tool.proposed') {
      byCallId.set(callId, {
        seq: entry.seq,
        runId: entry.runId,
        timestamp: entry.timestamp,
        agentId: entry.actor.agentId,
        environment: entry.actor.environment,
        tool: String(entry.payload.tool ?? 'unknown'),
        args: (entry.payload.args as Record<string, unknown>) ?? {},
        originalDecision: 'allow',
        originalRuleId: null,
        originalHumanVerdict: null,
      });
    } else if (entry.eventType === 'policy.evaluated') {
      const existing = byCallId.get(callId);
      if (existing) {
        existing.originalDecision = (entry.payload.decision as PolicyAction) ?? existing.originalDecision;
        existing.originalRuleId = (entry.payload.matchedRuleId as string | null) ?? null;
      }
    } else if (entry.eventType === 'ostrakon.verdict') {
      const existing = byCallId.get(callId);
      if (existing) {
        existing.originalHumanVerdict = (entry.payload.verdict as HumanVerdict) ?? null;
      }
    }
  }

  return [...byCallId.values()].sort((a, b) => a.seq - b.seq);
}
