export type PolicyAction = 'allow' | 'pause' | 'veto';
export type PolicySeverity = 'low' | 'medium' | 'high' | 'critical';
export type HumanVerdict = 'approved' | 'modified' | 'vetoed' | 'timed_out';

export interface FieldPredicate {
  eq?: unknown;
  neq?: unknown;
  gt?: number;
  gte?: number;
  lt?: number;
  lte?: number;
  in?: unknown[];
  not_in?: unknown[];
  contains?: string;
  regex?: string;
  exists?: boolean;
}

export interface ArgsMatcher {
  contains_any?: string[];
  contains_icase_any?: string[];
  contains_all?: string[];
  regex_any?: string[];
  path_matches?: string[];
  domain_in?: string[];
  domain_not_in?: string[];
  where?: Record<string, FieldPredicate | unknown>;
}

export interface RateLimitConfig {
  max_calls_per_run?: number;
}

export interface BudgetConfig {
  /**
   * Maximum cumulative session spend in integer micro-units (1 USD = 1_000_000 micro-units).
   */
  max_session_micros: number;
  /**
   * Field path containing cost (defaults to checking `amount_micros` first, then `amount` * unit_scale).
   */
  cost_field?: string;
  /**
   * Multiplier to convert `cost_field` into integer micro-units (defaults to 1_000_000 for USD -> micro-USD).
   */
  unit_scale?: number;
}

export interface RuleMatcher {
  tool?: string | string[];
  agent?: string | string[];
  environment?: string | string[];
  args?: ArgsMatcher;
  rate_limit?: RateLimitConfig;
  budget?: BudgetConfig;
}

export interface PolicyRule {
  id: string;
  description?: string;
  severity: PolicySeverity;
  action: PolicyAction;
  reason: string;
  timeout_ms?: number;
  timeout_action?: 'veto' | 'allow';
  require_approvers?: number;
  match: RuleMatcher;
}

export interface RedactionConfig {
  patterns: string[];
  luhn_cards?: boolean;
  emails?: boolean;
}

export interface PolicyDocument {
  version: '1';
  name: string;
  description?: string;
  default_action: PolicyAction;
  timeout_ms: number;
  timeout_action: 'veto' | 'allow';
  max_session_micros?: number;
  redaction?: RedactionConfig;
  rules: PolicyRule[];
  policyHash: string;
}

export interface EvaluationContext {
  tool: string;
  args: Record<string, unknown>;
  agentId?: string;
  environment?: string;
  runId?: string;
  timestamp?: string;
  timestampMs?: number;
}

export interface EvaluationDecision {
  decision: PolicyAction;
  matchedRuleId: string | null;
  matchedRuleIds: string[];
  severity: PolicySeverity;
  reason: string;
  policyName: string;
  policyHash: string;
  timeoutMs: number;
  timeoutAction: 'veto' | 'allow';
  requireApprovers: number;
  matchedConditions: string[];
  sessionSpendMicros: number;
}

export interface EvaluationState {
  runRuleCalls: Map<string, number>;
  runSpendMicros: Map<string, number>;
}

export interface ReplayInputEvent {
  seq: number;
  runId: string;
  timestamp: string;
  agentId?: string;
  environment?: string;
  tool: string;
  args: Record<string, unknown>;
  originalDecision: PolicyAction;
  originalRuleId?: string | null;
  originalHumanVerdict?: HumanVerdict | null;
}

export interface ReplayDiffItem {
  seq: number;
  runId: string;
  timestamp: string;
  tool: string;
  args: Record<string, unknown>;
  originalDecision: PolicyAction;
  originalHumanVerdict: HumanVerdict | null;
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
