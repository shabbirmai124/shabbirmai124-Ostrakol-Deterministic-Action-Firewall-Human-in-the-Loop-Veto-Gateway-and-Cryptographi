import type { HumanVerdict, PolicyDocument, PolicySeverity } from '@ostrakol/policy-engine';
import type { ColophonActor, ColophonLedger } from '@ostrakol/colophon';

export type ShardStatus = 'pending' | 'approved' | 'modified' | 'vetoed' | 'timed_out';

export interface OstrakonShard {
  id: string;
  callId: string;
  runId: string;
  agentId: string;
  environment?: string;
  tool: string;
  args: Record<string, unknown>;
  argsHash: string;
  policyName: string;
  policyHash: string;
  ruleId: string | null;
  severity: PolicySeverity;
  reason: string;
  matchedConditions: string[];
  status: ShardStatus;
  timeoutMs: number;
  timeoutAction: 'veto' | 'allow';
  expiresAt: string;
  createdAt: string;
  resolvedAt?: string;
  reviewer?: string;
  verdictReason?: string;
}

export interface GateVerdictInput {
  verdict: HumanVerdict;
  reviewer?: string;
  reason?: string;
}

export type OstrakonGateHandler = (shard: OstrakonShard) => Promise<GateVerdictInput>;

export interface OstrakolClientOptions {
  policy?: PolicyDocument;
  policyPath?: string;
  policyYaml?: string;
  ledger?: ColophonLedger;
  ostrakolDir?: string;
  agentId?: string;
  environment?: string;
  framework?: string;
  model?: string;
  serverUrl?: string;
  /**
   * When true and serverUrl is set, writes Colophon entries locally instead of forwarding to server.
   * Defaults to false so connected clients stream directly to the Gate server's single-writer ledger.
   */
  useLocalLedger?: boolean;
  gateHandler?: OstrakonGateHandler;
  /**
   * When true, pauses fail-closed immediately if neither gateHandler nor serverUrl is configured.
   * Defaults to true.
   */
  failClosedWhenUnattended?: boolean;
}

export interface ExecuteToolCallOptions<TArgs extends Record<string, unknown>, TResult> {
  runId?: string;
  agentId?: string;
  environment?: string;
  tool: string;
  args: TArgs;
  actor?: Partial<ColophonActor>;
  execute: (args: TArgs) => Promise<TResult> | TResult;
}

export interface GuardedExecutionResult<TResult> {
  callId: string;
  runId: string;
  tool: string;
  decision: 'allow' | 'pause';
  verdict?: HumanVerdict;
  result: TResult;
  durationMs: number;
  entryHash: string;
}
