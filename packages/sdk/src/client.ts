import { randomUUID } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  createEvaluationState,
  evaluatePolicy,
  hashCanonical,
  parsePolicyYaml,
  redactSecrets,
  replayAuditChain,
  type EvaluationState,
  type PolicyDocument,
  type ReplayReport,
} from '@ostrakol/policy-engine';
import {
  ColophonLedger,
  extractReplayEventsFromEntries,
  type AppendEntryInput,
  type ColophonActor,
  type ColophonEntry,
  type ColophonSeal,
  type VerificationReport,
} from '@ostrakol/colophon';
import { OstrakonTimeoutError, OstrakonVetoError } from './errors.js';
import type {
  ExecuteToolCallOptions,
  GateVerdictInput,
  GuardedExecutionResult,
  OstrakolClientOptions,
  OstrakonGateHandler,
  OstrakonShard,
} from './types.js';

const DEFAULT_FALLBACK_POLICY_YAML = `version: "1"
name: ostrakol-embedded-default
default_action: allow
timeout_ms: 120000
timeout_action: veto
rules: []
`;

export class OstrakolClient {
  private policy: PolicyDocument;
  private readonly ledger: ColophonLedger | null;
  private readonly ownsLedger: boolean;
  private readonly useRemoteLedger: boolean;
  private readonly defaultAgentId: string;
  private readonly defaultEnvironment?: string;
  private readonly defaultFramework?: string;
  private readonly defaultModel?: string;
  private readonly serverUrl?: string;
  private readonly gateHandler?: OstrakonGateHandler;
  private readonly failClosedWhenUnattended: boolean;
  private readonly evalState: EvaluationState = createEvaluationState();

  private constructor(params: {
    policy: PolicyDocument;
    ledger: ColophonLedger | null;
    ownsLedger: boolean;
    useRemoteLedger: boolean;
    options: OstrakolClientOptions;
  }) {
    this.policy = params.policy;
    this.ledger = params.ledger;
    this.ownsLedger = params.ownsLedger;
    this.useRemoteLedger = params.useRemoteLedger;
    this.defaultAgentId = params.options.agentId ?? 'autonomous-agent';
    this.defaultEnvironment = params.options.environment;
    this.defaultFramework = params.options.framework;
    this.defaultModel = params.options.model;
    this.serverUrl = params.options.serverUrl?.replace(/\/+$/, '');
    this.gateHandler = params.options.gateHandler;
    this.failClosedWhenUnattended = params.options.failClosedWhenUnattended ?? true;
  }

  /**
   * Creates and initializes an OstrakolClient from explicit options, remote Gate Server, or local `.ostrakol` files.
   */
  static async create(options: OstrakolClientOptions = {}): Promise<OstrakolClient> {
    const ostrakolDir = resolve(options.ostrakolDir ?? '.ostrakol');
    const serverUrl = options.serverUrl?.replace(/\/+$/, '');
    const useRemoteLedger = Boolean(serverUrl && !options.ledger && !options.useLocalLedger);

    let policy: PolicyDocument;
    if (options.policy) {
      policy = options.policy;
    } else if (options.policyYaml) {
      policy = parsePolicyYaml(options.policyYaml);
    } else if (options.policyPath) {
      policy = parsePolicyYaml(readFileSync(resolve(options.policyPath), 'utf8'));
    } else if (useRemoteLedger && serverUrl) {
      const res = await fetch(`${serverUrl}/api/policies`);
      if (res.ok) {
        const data = (await res.json()) as { activePolicy: PolicyDocument };
        policy = data.activePolicy;
      } else {
        policy = parsePolicyYaml(DEFAULT_FALLBACK_POLICY_YAML);
      }
    } else {
      const candidatePolicies = [
        resolve('ostrakol.yaml'),
        resolve(ostrakolDir, 'ostrakol.yaml'),
        resolve('policies/default.yaml'),
      ];
      const found = candidatePolicies.find((p) => existsSync(p));
      policy = parsePolicyYaml(found ? readFileSync(found, 'utf8') : DEFAULT_FALLBACK_POLICY_YAML);
    }

    let ledger: ColophonLedger | null = options.ledger ?? null;
    let ownsLedger = false;

    if (!ledger && !useRemoteLedger) {
      const keyPath = resolve(ostrakolDir, 'keys/colophon.key.pem');
      const pubPath = resolve(ostrakolDir, 'keys/colophon.pub.pem');
      const privateKeyPem = existsSync(keyPath) ? readFileSync(keyPath, 'utf8') : undefined;
      const publicKeyPem = existsSync(pubPath) ? readFileSync(pubPath, 'utf8') : undefined;
      const keyId = publicKeyPem ? hashCanonical('ostrakol:key', publicKeyPem).slice(0, 16) : undefined;

      ledger = new ColophonLedger({
        jsonlPath: resolve(ostrakolDir, 'colophon.jsonl'),
        dbPath: resolve(ostrakolDir, 'ostrakol.db'),
        privateKeyPem,
        publicKeyPem,
        keyId,
      });
      await ledger.ensureGenesis({ policyName: policy.name, policyHash: policy.policyHash });
      ownsLedger = true;
    }

    return new OstrakolClient({
      policy,
      ledger,
      ownsLedger,
      useRemoteLedger,
      options,
    });
  }

  getPolicy(): PolicyDocument {
    return this.policy;
  }

  setPolicy(policy: PolicyDocument): void {
    this.policy = policy;
  }

  getLedger(): ColophonLedger | null {
    return this.ledger;
  }

  close(): void {
    if (this.ownsLedger && this.ledger) {
      this.ledger.close();
    }
  }

  async startRun(runId = `run_${randomUUID().replace(/-/g, '').slice(0, 12)}`, actor?: Partial<ColophonActor>): Promise<string> {
    await this.appendLedgerEntry({
      runId,
      eventType: 'run.started',
      actor: this.buildActor(actor),
      payload: {
        policyName: this.policy.name,
        policyHash: this.policy.policyHash,
      },
    });
    return runId;
  }

  async finishRun(runId: string, options?: { seal?: boolean; summary?: Record<string, unknown> }): Promise<ColophonSeal | null> {
    await this.appendLedgerEntry({
      runId,
      eventType: 'run.finished',
      actor: this.buildActor(),
      payload: options?.summary ?? {},
    });
    if (options?.seal) {
      return this.sealRun(runId);
    }
    return null;
  }

  /**
   * Wraps any autonomous tool execution with:
   * 1. Colophon proposal logging (`tool.proposed`)
   * 2. Deterministic policy evaluation (`policy.evaluated`)
   * 3. Ostrakon Human-in-the-Loop Pause & Veto Gate (`ostrakon.paused` -> `ostrakon.verdict`)
   * 4. Tool execution & cryptographic result digest (`tool.executed` / `tool.blocked`)
   */
  async executeToolCall<TArgs extends Record<string, unknown>, TResult>(
    opts: ExecuteToolCallOptions<TArgs, TResult>,
  ): Promise<GuardedExecutionResult<TResult>> {
    const runId = opts.runId ?? 'default-run';
    const callId = `call_${randomUUID().replace(/-/g, '').slice(0, 12)}`;
    const actor = this.buildActor({
      ...(opts.agentId ? { agentId: opts.agentId } : {}),
      ...(opts.environment ? { environment: opts.environment } : {}),
      ...opts.actor,
    });

    const sanitizedArgs = redactSecrets(opts.args, this.policy);
    const argsHash = hashCanonical('ostrakol:args:v1', opts.args);

    await this.appendLedgerEntry({
      runId,
      eventType: 'tool.proposed',
      actor,
      payload: {
        callId,
        tool: opts.tool,
        args: sanitizedArgs,
        argsHash,
      },
    });

    const evalResult = evaluatePolicy(
      this.policy,
      {
        tool: opts.tool,
        args: opts.args,
        agentId: actor.agentId,
        environment: actor.environment,
        runId,
      },
      this.evalState,
    );

    const evalEntry = await this.appendLedgerEntry({
      runId,
      eventType: 'policy.evaluated',
      actor,
      payload: {
        callId,
        tool: opts.tool,
        decision: evalResult.decision,
        matchedRuleId: evalResult.matchedRuleId,
        severity: evalResult.severity,
        reason: evalResult.reason,
        policyName: evalResult.policyName,
        policyHash: evalResult.policyHash,
        matchedConditions: evalResult.matchedConditions,
      },
    });

    if (evalResult.decision === 'veto') {
      await this.appendLedgerEntry({
        runId,
        eventType: 'tool.blocked',
        actor,
        payload: {
          callId,
          tool: opts.tool,
          decision: 'veto',
          ruleId: evalResult.matchedRuleId,
          reason: evalResult.reason,
        },
      });
      throw new OstrakonVetoError({
        callId,
        tool: opts.tool,
        ruleId: evalResult.matchedRuleId,
        reason: evalResult.reason,
      });
    }

    let humanVerdict: GateVerdictInput['verdict'] | undefined;
    if (evalResult.decision === 'pause') {
      const now = Date.now();
      const shard: OstrakonShard = {
        id: `shard_${randomUUID().replace(/-/g, '').slice(0, 12)}`,
        callId,
        runId,
        agentId: actor.agentId,
        environment: actor.environment,
        tool: opts.tool,
        args: sanitizedArgs,
        argsHash,
        policyName: evalResult.policyName,
        policyHash: evalResult.policyHash,
        ruleId: evalResult.matchedRuleId,
        severity: evalResult.severity,
        reason: evalResult.reason,
        matchedConditions: evalResult.matchedConditions,
        status: 'pending',
        timeoutMs: evalResult.timeoutMs,
        timeoutAction: evalResult.timeoutAction,
        createdAt: new Date(now).toISOString(),
        expiresAt: new Date(now + evalResult.timeoutMs).toISOString(),
      };

      await this.appendLedgerEntry({
        runId,
        eventType: 'ostrakon.paused',
        actor,
        payload: {
          callId,
          shardId: shard.id,
          tool: opts.tool,
          ruleId: shard.ruleId,
          severity: shard.severity,
          reason: shard.reason,
          timeoutMs: shard.timeoutMs,
          timeoutAction: shard.timeoutAction,
        },
      });

      const verdictResult = await this.awaitGateVerdict(shard);
      humanVerdict = verdictResult.verdict;

      await this.appendLedgerEntry({
        runId,
        eventType: 'ostrakon.verdict',
        actor,
        payload: {
          callId,
          shardId: shard.id,
          tool: opts.tool,
          verdict: verdictResult.verdict,
          reviewer: verdictResult.reviewer ?? 'human-operator',
          reason: verdictResult.reason ?? '',
        },
      });

      if (verdictResult.verdict === 'timed_out') {
        if (evalResult.timeoutAction === 'veto') {
          await this.appendLedgerEntry({
            runId,
            eventType: 'tool.blocked',
            actor,
            payload: {
              callId,
              shardId: shard.id,
              tool: opts.tool,
              decision: 'veto',
              reason: verdictResult.reason ?? 'Ostrakon gate timed out (fail-closed)',
            },
          });
          throw new OstrakonTimeoutError({
            callId,
            shardId: shard.id,
            tool: opts.tool,
            ruleId: shard.ruleId,
            reason: verdictResult.reason ?? shard.reason,
            timeoutMs: shard.timeoutMs,
          });
        }
      } else if (verdictResult.verdict === 'vetoed') {
        await this.appendLedgerEntry({
          runId,
          eventType: 'tool.blocked',
          actor,
          payload: {
            callId,
            shardId: shard.id,
            tool: opts.tool,
            decision: 'veto',
            reviewer: verdictResult.reviewer,
            reason: verdictResult.reason ?? 'Vetoed by human operator',
          },
        });
        throw new OstrakonVetoError({
          callId,
          shardId: shard.id,
          tool: opts.tool,
          ruleId: shard.ruleId,
          reviewer: verdictResult.reviewer,
          reason: verdictResult.reason ?? 'Vetoed by human operator at Ostrakon gate',
        });
      }
    }

    const startedAt = Date.now();
    try {
      const result = await opts.execute(opts.args);
      const durationMs = Date.now() - startedAt;
      const sanitizedResult = redactSecrets(result, this.policy);
      const resultHash = hashCanonical('ostrakol:result:v1', sanitizedResult);

      const execEntry = await this.appendLedgerEntry({
        runId,
        eventType: 'tool.executed',
        actor,
        payload: {
          callId,
          tool: opts.tool,
          ok: true,
          durationMs,
          resultHash,
        },
      });

      return {
        callId,
        runId,
        tool: opts.tool,
        decision: evalResult.decision,
        ...(humanVerdict ? { verdict: humanVerdict } : {}),
        result,
        durationMs,
        entryHash: execEntry.entryHash ?? evalEntry.entryHash,
      };
    } catch (err) {
      const durationMs = Date.now() - startedAt;
      const sanitizedError = redactSecrets(err instanceof Error ? err.message : String(err), this.policy);
      await this.appendLedgerEntry({
        runId,
        eventType: 'tool.executed',
        actor,
        payload: {
          callId,
          tool: opts.tool,
          ok: false,
          durationMs,
          error: sanitizedError,
        },
      });
      throw err;
    }
  }

  /**
   * Returns a typed, Ostrakon-guarded wrapper around any tool handler function.
   */
  guardTool<TArgs extends Record<string, unknown>, TResult>(
    toolName: string,
    handler: (args: TArgs) => Promise<TResult> | TResult,
    defaults?: { runId?: string; agentId?: string; environment?: string },
  ): (args: TArgs, override?: { runId?: string; agentId?: string }) => Promise<TResult> {
    return async (args: TArgs, override?: { runId?: string; agentId?: string }) => {
      const outcome = await this.executeToolCall({
        runId: override?.runId ?? defaults?.runId,
        agentId: override?.agentId ?? defaults?.agentId,
        environment: defaults?.environment,
        tool: toolName,
        args,
        execute: handler,
      });
      return outcome.result;
    };
  }

  async verifyLedger(): Promise<VerificationReport> {
    if (this.ledger) {
      return this.ledger.verify();
    }
    const res = await fetch(`${this.serverUrl}/api/colophon/verify`);
    if (!res.ok) throw new Error(`Remote verification failed (${res.status})`);
    return (await res.json()) as VerificationReport;
  }

  async sealRun(runId?: string): Promise<ColophonSeal> {
    if (this.ledger) {
      return this.ledger.seal({ runId, policyHash: this.policy.policyHash });
    }
    const res = await fetch(`${this.serverUrl}/api/colophon/seal`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ runId }),
    });
    if (!res.ok) throw new Error(`Remote seal failed (${res.status})`);
    const body = (await res.json()) as { seal: ColophonSeal };
    return body.seal;
  }

  async replay(policyOrYaml: PolicyDocument | string, runId?: string): Promise<ReplayReport> {
    const targetPolicy = typeof policyOrYaml === 'string' ? parsePolicyYaml(policyOrYaml) : policyOrYaml;
    if (this.ledger) {
      const events = this.ledger.extractReplayEvents(runId);
      return replayAuditChain(events, targetPolicy, runId ? { runId } : undefined);
    }
    const res = await fetch(`${this.serverUrl}/api/colophon/entries?limit=1000${runId ? `&runId=${encodeURIComponent(runId)}` : ''}`);
    if (!res.ok) throw new Error(`Remote entries fetch failed (${res.status})`);
    const body = (await res.json()) as { entries: ColophonEntry[] };
    const events = extractReplayEventsFromEntries(body.entries, runId);
    return replayAuditChain(events, targetPolicy, runId ? { runId } : undefined);
  }

  private async appendLedgerEntry(input: AppendEntryInput): Promise<ColophonEntry> {
    if (this.ledger) {
      return this.ledger.append(input);
    }
    const res = await fetch(`${this.serverUrl}/api/colophon/append`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(input),
    });
    if (!res.ok) {
      throw new Error(`Ostrakon remote Colophon append failed (${res.status})`);
    }
    return (await res.json()) as ColophonEntry;
  }

  private buildActor(override?: Partial<ColophonActor>): ColophonActor {
    return {
      agentId: override?.agentId ?? this.defaultAgentId,
      ...(override?.environment ?? this.defaultEnvironment
        ? { environment: override?.environment ?? this.defaultEnvironment }
        : {}),
      ...(override?.framework ?? this.defaultFramework
        ? { framework: override?.framework ?? this.defaultFramework }
        : {}),
      ...(override?.model ?? this.defaultModel ? { model: override?.model ?? this.defaultModel } : {}),
      ...(override?.sessionId ? { sessionId: override.sessionId } : {}),
    };
  }

  private async awaitGateVerdict(shard: OstrakonShard): Promise<GateVerdictInput> {
    if (this.gateHandler) {
      return this.raceTimeout(this.gateHandler(shard), shard.timeoutMs, shard.reason);
    }

    if (this.serverUrl) {
      return this.awaitRemoteServerGate(shard);
    }

    if (this.failClosedWhenUnattended) {
      return {
        verdict: 'vetoed',
        reviewer: 'ostrakon-fail-closed',
        reason: `No Ostrakon gate handler or server configured; fail-closed veto applied (${shard.reason})`,
      };
    }

    return { verdict: 'approved', reviewer: 'ostrakon-unattended' };
  }

  private async awaitRemoteServerGate(shard: OstrakonShard): Promise<GateVerdictInput> {
    const createRes = await fetch(`${this.serverUrl}/api/shards`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(shard),
    });
    if (!createRes.ok) {
      throw new Error(`Ostrakon server rejected shard registration (${createRes.status})`);
    }

    const waitRes = await fetch(
      `${this.serverUrl}/api/shards/${encodeURIComponent(shard.id)}/wait?timeoutMs=${shard.timeoutMs}`,
      { method: 'GET' },
    );
    if (!waitRes.ok) {
      throw new Error(`Ostrakon server wait failed (${waitRes.status})`);
    }
    const resolved = (await waitRes.json()) as OstrakonShard;
    if (resolved.status === 'approved') {
      return { verdict: 'approved', reviewer: resolved.reviewer, reason: resolved.verdictReason };
    }
    if (resolved.status === 'timed_out') {
      return { verdict: 'timed_out', reviewer: resolved.reviewer, reason: resolved.verdictReason };
    }
    return {
      verdict: 'vetoed',
      reviewer: resolved.reviewer,
      reason: resolved.verdictReason ?? 'Vetoed on Ostrakon server',
    };
  }

  private raceTimeout(promise: Promise<GateVerdictInput>, timeoutMs: number, baseReason: string): Promise<GateVerdictInput> {
    return new Promise<GateVerdictInput>((resolvePromise, rejectPromise) => {
      const timer = setTimeout(() => {
        resolvePromise({
          verdict: 'timed_out',
          reviewer: 'ostrakon-timeout-guard',
          reason: `Timed out after ${timeoutMs}ms (${baseReason})`,
        });
      }, timeoutMs);

      promise.then(
        (res) => {
          clearTimeout(timer);
          resolvePromise(res);
        },
        (err) => {
          clearTimeout(timer);
          rejectPromise(err);
        },
      );
    });
  }
}

export async function createOstrakol(options?: OstrakolClientOptions): Promise<OstrakolClient> {
  return OstrakolClient.create(options);
}
