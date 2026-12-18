export type PolicyAction = 'allow' | 'pause' | 'veto';
export type PolicySeverity = 'low' | 'medium' | 'high' | 'critical';
export type ShardStatus = 'pending' | 'approved' | 'vetoed' | 'timed_out';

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

export interface ColophonEntry {
  version: '1';
  seq: number;
  id: string;
  timestamp: string;
  runId: string;
  eventType: string;
  actor: {
    agentId: string;
    framework?: string;
    model?: string;
    environment?: string;
  };
  payload: Record<string, unknown>;
  prevHash: string;
  entryHash: string;
  keyId?: string;
  signature?: string;
}

export interface VerificationIssue {
  seq: number;
  id: string;
  code: string;
  message: string;
  expected?: string;
  actual?: string;
}

export interface VerificationReport {
  valid: boolean;
  totalEntries: number;
  verifiedSignatures: number;
  sealsVerified: number;
  headHash: string | null;
  tailHash: string | null;
  issues: VerificationIssue[];
  checkedAt: string;
}

export interface PolicyRule {
  id: string;
  description?: string;
  severity: PolicySeverity;
  action: PolicyAction;
  reason: string;
  timeout_ms?: number;
  timeout_action?: 'veto' | 'allow';
  match: Record<string, unknown>;
}

export interface PolicyDocument {
  version: '1';
  name: string;
  description?: string;
  default_action: PolicyAction;
  timeout_ms: number;
  timeout_action: 'veto' | 'allow';
  max_session_micros?: number;
  rules: PolicyRule[];
  policyHash: string;
}

export interface ProposeEvaluationResult {
  runId: string;
  decision: PolicyAction;
  matchedRuleId: string | null;
  severity: PolicySeverity;
  reason: string;
  matchedConditions: string[];
}

export interface HealthInfo {
  ok: boolean;
  brand: string;
  tagline: string;
  policy: {
    name: string;
    hash: string;
    defaultAction: PolicyAction;
    ruleCount: number;
  };
  verification: VerificationReport;
  pendingShards: number;
  wsClients: number;
}

export interface ReplayDiffItem {
  seq: number;
  runId: string;
  timestamp: string;
  tool: string;
  args: Record<string, unknown>;
  originalDecision: PolicyAction;
  originalHumanVerdict: string | null;
  replayedDecision: PolicyAction;
  replayedRuleId: string | null;
  replayedSeverity: PolicySeverity;
  replayedReason: string;
  matchedConditions: string[];
  drifted: boolean;
  transition: string;
}

export interface ReplayReport {
  policyName: string;
  policyHash: string;
  generatedAt: string;
  totalToolCalls: number;
  unchangedCount: number;
  driftedCount: number;
  newlyVetoed: number;
  newlyPaused: number;
  newlyAllowed: number;
  transitions: Record<string, number>;
  items: ReplayDiffItem[];
}
