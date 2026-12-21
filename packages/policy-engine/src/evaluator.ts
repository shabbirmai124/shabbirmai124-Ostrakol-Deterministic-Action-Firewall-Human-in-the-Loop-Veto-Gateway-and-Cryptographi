import { canonicalJson, compileGlob, compileRegex, measureNestingDepth } from './canonical.js';
import type {
  ArgsMatcher,
  EvaluationContext,
  EvaluationDecision,
  EvaluationState,
  FieldPredicate,
  PolicyAction,
  PolicyDocument,
  PolicyRule,
  PolicySeverity,
  ReplayDiffItem,
  ReplayInputEvent,
  ReplayReport,
} from './types.js';

const FORBIDDEN_PATH_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_NESTING_DEPTH = 32;
const MAX_ARGS_BYTES = 262_144;

const ACTION_RANK: Record<PolicyAction, number> = {
  allow: 1,
  pause: 2,
  veto: 3,
};

const SEVERITY_RANK: Record<PolicySeverity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export function createEvaluationState(): EvaluationState {
  return {
    runRuleCalls: new Map<string, number>(),
    runSpendMicros: new Map<string, number>(),
  };
}

function toArray(value?: string | string[]): string[] {
  if (!value) return [];
  return Array.isArray(value) ? value : [value];
}

function matchesAnyPattern(target: string | undefined, patterns: string[], isPath = false): string | null {
  if (patterns.length === 0) return '';
  if (!target) return null;
  const candidate = isPath ? target.replace(/\\/g, '/') : target;
  for (const pat of patterns) {
    if (compileGlob(pat, isPath).test(candidate)) {
      return pat;
    }
  }
  return null;
}

function collectStrings(value: unknown, out: string[] = []): string[] {
  if (typeof value === 'string') {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out);
  } else if (typeof value === 'object' && value !== null) {
    for (const k of Object.keys(value)) {
      if (FORBIDDEN_PATH_SEGMENTS.has(k)) continue;
      collectStrings((value as Record<string, unknown>)[k], out);
    }
  }
  return out;
}

const PATH_KEYS = new Set(['path', 'file', 'filepath', 'file_path', 'target', 'src', 'dest', 'cwd', 'dir', 'directory']);
const URL_KEYS = new Set(['url', 'uri', 'endpoint', 'href', 'webhook', 'webhook_url', 'base_url']);

function extractCandidatePaths(args: Record<string, unknown>): string[] {
  const paths: string[] = [];
  const visit = (node: unknown, keyHint?: string): void => {
    if (typeof node === 'string') {
      if ((keyHint && PATH_KEYS.has(keyHint.toLowerCase())) || /[/\\]|\.[a-zA-Z0-9]{1,8}$|^\.env/.test(node)) {
        paths.push(node.replace(/\\/g, '/'));
      }
      return;
    }
    if (Array.isArray(node)) {
      for (const item of node) visit(item, keyHint);
      return;
    }
    if (typeof node === 'object' && node !== null) {
      for (const k of Object.keys(node)) {
        if (FORBIDDEN_PATH_SEGMENTS.has(k)) continue;
        visit((node as Record<string, unknown>)[k], k);
      }
    }
  };
  visit(args);
  return paths;
}

function extractDomains(args: Record<string, unknown>): { domains: string[]; invalidUrl: boolean } {
  const domains: string[] = [];
  let invalidUrl = false;
  const visit = (node: unknown, keyHint?: string): void => {
    if (typeof node === 'string') {
      const looksLikeUrl = /^https?:\/\//i.test(node) || (keyHint !== undefined && URL_KEYS.has(keyHint.toLowerCase()));
      if (looksLikeUrl) {
        try {
          const parsed = new URL(node.includes('://') ? node : `https://${node}`);
          if (parsed.hostname) {
            domains.push(parsed.hostname.toLowerCase());
          } else {
            invalidUrl = true;
          }
        } catch {
          invalidUrl = true;
        }
      }
      return;
    }
    if (Array.isArray(node)) {
      for (const item of node) visit(item, keyHint);
      return;
    }
    if (typeof node === 'object' && node !== null) {
      for (const k of Object.keys(node)) {
        if (FORBIDDEN_PATH_SEGMENTS.has(k)) continue;
        visit((node as Record<string, unknown>)[k], k);
      }
    }
  };
  visit(args);
  return { domains, invalidUrl };
}

function getByDotPath(obj: Record<string, unknown>, dotPath: string): { exists: boolean; value: unknown } {
  const parts = dotPath.split('.');
  let current: unknown = obj;
  for (const part of parts) {
    if (FORBIDDEN_PATH_SEGMENTS.has(part)) {
      return { exists: false, value: undefined };
    }
    if (typeof current !== 'object' || current === null || !Object.hasOwn(current, part)) {
      return { exists: false, value: undefined };
    }
    current = (current as Record<string, unknown>)[part];
  }
  return { exists: current !== undefined, value: current };
}

/**
 * Extracts monetary / numeric call cost strictly as integer micro-units (1 unit = 1_000_000 micro-units)
 * to eliminate IEEE-754 floating-point drift on cumulative budget gates.
 */
export function extractCostMicros(
  args: Record<string, unknown>,
  costField?: string,
  unitScale = 1_000_000,
): number {
  if (!costField) {
    const directMicros = getByDotPath(args, 'amount_micros');
    if (directMicros.exists && typeof directMicros.value === 'number' && Number.isSafeInteger(directMicros.value)) {
      return Math.max(0, directMicros.value);
    }
  }
  const targetField = costField ?? 'amount';
  const lookup = getByDotPath(args, targetField);
  if (!lookup.exists) return 0;
  if (typeof lookup.value === 'number' && Number.isFinite(lookup.value) && lookup.value > 0) {
    if (targetField.endsWith('_micros')) {
      return Number.isSafeInteger(lookup.value) ? lookup.value : Number.MAX_SAFE_INTEGER;
    }
    const decimal = lookup.value.toString();
    if (/^(?:0|[1-9]\d*)(?:\.\d+)?$/.test(decimal) && Number.isSafeInteger(unitScale) && unitScale > 0) {
      const [whole = '0', fraction = ''] = decimal.split('.');
      const precision = 10n ** BigInt(fraction.length);
      const scaled = (BigInt(whole) * precision + BigInt(fraction || '0')) * BigInt(unitScale);
      const micros = (scaled + precision / 2n) / precision;
      return micros > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(micros);
    }
    return Number.MAX_SAFE_INTEGER;
  }
  return 0;
}

const FIELD_PREDICATE_KEYS = new Set([
  'eq',
  'neq',
  'gt',
  'gte',
  'lt',
  'lte',
  'in',
  'not_in',
  'contains',
  'regex',
  'exists',
]);

function isFieldPredicate(value: unknown): value is FieldPredicate {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  return Object.keys(value).some((k) => FIELD_PREDICATE_KEYS.has(k));
}

function matchFieldPredicate(dotPath: string, condition: unknown, args: Record<string, unknown>): string | null {
  const { exists, value } = getByDotPath(args, dotPath);

  if (!isFieldPredicate(condition)) {
    return canonicalJson(value) === canonicalJson(condition) ? `args.${dotPath} == ${JSON.stringify(condition)}` : null;
  }

  const reasons: string[] = [];
  if (condition.exists !== undefined) {
    if (exists !== condition.exists) return null;
    reasons.push(`args.${dotPath} exists=${condition.exists}`);
  }
  if (!exists && condition.exists === undefined) {
    return null;
  }

  if (condition.eq !== undefined) {
    if (canonicalJson(value) !== canonicalJson(condition.eq)) return null;
    reasons.push(`args.${dotPath} == ${JSON.stringify(condition.eq)}`);
  }
  if (condition.neq !== undefined) {
    if (canonicalJson(value) === canonicalJson(condition.neq)) return null;
    reasons.push(`args.${dotPath} != ${JSON.stringify(condition.neq)}`);
  }
  if (condition.gt !== undefined) {
    if (typeof value !== 'number' || !(value > condition.gt)) return null;
    reasons.push(`args.${dotPath} (${value}) > ${condition.gt}`);
  }
  if (condition.gte !== undefined) {
    if (typeof value !== 'number' || !(value >= condition.gte)) return null;
    reasons.push(`args.${dotPath} (${value}) >= ${condition.gte}`);
  }
  if (condition.lt !== undefined) {
    if (typeof value !== 'number' || !(value < condition.lt)) return null;
    reasons.push(`args.${dotPath} (${value}) < ${condition.lt}`);
  }
  if (condition.lte !== undefined) {
    if (typeof value !== 'number' || !(value <= condition.lte)) return null;
    reasons.push(`args.${dotPath} (${value}) <= ${condition.lte}`);
  }
  if (condition.in !== undefined) {
    const serialized = canonicalJson(value);
    if (!condition.in.some((item) => canonicalJson(item) === serialized)) return null;
    reasons.push(`args.${dotPath} in allowlist`);
  }
  if (condition.not_in !== undefined) {
    const serialized = canonicalJson(value);
    if (condition.not_in.some((item) => canonicalJson(item) === serialized)) return null;
    reasons.push(`args.${dotPath} not in blocklist`);
  }
  if (condition.contains !== undefined) {
    if (typeof value !== 'string' || !value.includes(condition.contains)) return null;
    reasons.push(`args.${dotPath} contains "${condition.contains}"`);
  }
  if (condition.regex !== undefined) {
    if (typeof value !== 'string' || !compileRegex(condition.regex).test(value)) return null;
    reasons.push(`args.${dotPath} matches /${condition.regex}/`);
  }

  return reasons.length > 0 ? reasons.join(' & ') : null;
}

function matchArgs(matcher: ArgsMatcher, args: Record<string, unknown>): string[] | null {
  const matched: string[] = [];
  const leafStrings = collectStrings(args);
  const haystack = leafStrings.join('\n');
  const haystackLower = haystack.toLowerCase();

  if (matcher.contains_any) {
    const hit = matcher.contains_any.find((needle) => haystack.includes(needle));
    if (!hit) return null;
    matched.push(`args contains "${hit}"`);
  }

  if (matcher.contains_icase_any) {
    const hit = matcher.contains_icase_any.find((needle) => haystackLower.includes(needle.toLowerCase()));
    if (!hit) return null;
    matched.push(`args contains (icase) "${hit}"`);
  }

  if (matcher.contains_all) {
    for (const needle of matcher.contains_all) {
      if (!haystack.includes(needle)) return null;
    }
    matched.push(`args contains all (${matcher.contains_all.length} tokens)`);
  }

  if (matcher.regex_any) {
    let hitPattern: string | null = null;
    for (const pattern of matcher.regex_any) {
      const re = compileRegex(pattern);
      if (leafStrings.some((s) => re.test(s)) || re.test(haystack)) {
        hitPattern = pattern;
        break;
      }
    }
    if (!hitPattern) return null;
    matched.push(`args matches regex /${hitPattern}/`);
  }

  if (matcher.path_matches) {
    const paths = extractCandidatePaths(args);
    let hit: string | null = null;
    for (const candidate of paths) {
      const matchedPat = matchesAnyPattern(candidate, matcher.path_matches, true);
      if (matchedPat) {
        hit = `${candidate} ~ ${matchedPat}`;
        break;
      }
    }
    if (!hit) return null;
    matched.push(`path matched (${hit})`);
  }

  if (matcher.domain_in || matcher.domain_not_in) {
    const { domains, invalidUrl } = extractDomains(args);
    if (matcher.domain_in) {
      const allowedSet = new Set(matcher.domain_in.map((d) => d.toLowerCase()));
      const hit = domains.find((d) => allowedSet.has(d));
      if (!hit) return null;
      matched.push(`domain "${hit}" in allowlist`);
    }
    if (matcher.domain_not_in) {
      if (domains.length === 0 && !invalidUrl) {
        return null;
      }
      const allowedSet = new Set(matcher.domain_not_in.map((d) => d.toLowerCase()));
      const blockedDomain = domains.find((d) => !allowedSet.has(d));
      if (!blockedDomain && !invalidUrl) return null;
      matched.push(invalidUrl ? 'invalid or unparseable URL' : `domain "${blockedDomain}" outside allowlist`);
    }
  }

  if (matcher.where) {
    for (const [dotPath, condition] of Object.entries(matcher.where)) {
      const hit = matchFieldPredicate(dotPath, condition, args);
      if (!hit) return null;
      matched.push(hit);
    }
  }

  return matched;
}

function matchRule(
  rule: PolicyRule,
  context: EvaluationContext,
  state: EvaluationState,
  projectedRunSpendMicros: number,
): string[] | null {
  const conditions: string[] = [];

  const toolPatterns = toArray(rule.match.tool);
  if (toolPatterns.length > 0) {
    const hit = matchesAnyPattern(context.tool, toolPatterns, false);
    if (!hit) return null;
    conditions.push(`tool "${context.tool}" matched "${hit}"`);
  }

  const agentPatterns = toArray(rule.match.agent);
  if (agentPatterns.length > 0) {
    const hit = matchesAnyPattern(context.agentId, agentPatterns, false);
    if (!hit) return null;
    conditions.push(`agent "${context.agentId}" matched "${hit}"`);
  }

  const envPatterns = toArray(rule.match.environment);
  if (envPatterns.length > 0) {
    const hit = matchesAnyPattern(context.environment, envPatterns, false);
    if (!hit) return null;
    conditions.push(`env "${context.environment}" matched "${hit}"`);
  }

  if (rule.match.args) {
    const argHits = matchArgs(rule.match.args, context.args);
    if (!argHits) return null;
    conditions.push(...argHits);
  }

  if (rule.match.rate_limit?.max_calls_per_run !== undefined) {
    const runKey = `${context.runId ?? 'default'}::${rule.id}`;
    const nextCount = (state.runRuleCalls.get(runKey) ?? 0) + 1;
    state.runRuleCalls.set(runKey, nextCount);
    if (nextCount <= rule.match.rate_limit.max_calls_per_run) {
      return null;
    }
    conditions.push(`run calls (${nextCount}) exceeded limit ${rule.match.rate_limit.max_calls_per_run}`);
  }

  if (rule.match.budget) {
    const callCostMicros = extractCostMicros(
      context.args,
      rule.match.budget.cost_field,
      rule.match.budget.unit_scale,
    );
    const currentRunMicros = state.runSpendMicros.get(context.runId ?? 'default') ?? 0;
    const candidateTotal = currentRunMicros + callCostMicros;
    if (candidateTotal <= rule.match.budget.max_session_micros) {
      return null;
    }
    conditions.push(
      `session spend ${candidateTotal} micros > limit ${rule.match.budget.max_session_micros} micros (projected ${projectedRunSpendMicros})`,
    );
  }

  return conditions;
}

/**
 * Deterministically evaluates an agent tool call against an Ostrakol PolicyDocument.
 * Evaluates ALL matching rules and applies strict precedence:
 *   1. Action precedence: veto > pause > allow
 *   2. Severity precedence: critical > high > medium > low
 *   3. Bounded depth/size fails closed (`veto`)
 */
export function evaluatePolicy(
  policy: PolicyDocument,
  context: EvaluationContext,
  state: EvaluationState = createEvaluationState(),
): EvaluationDecision {
  const runId = context.runId ?? 'default';
  const currentSpend = state.runSpendMicros.get(runId) ?? 0;

  if (measureNestingDepth(context.args, MAX_NESTING_DEPTH + 1) > MAX_NESTING_DEPTH) {
    return {
      decision: 'veto',
      matchedRuleId: 'ostrakon-depth-guard',
      matchedRuleIds: ['ostrakon-depth-guard'],
      severity: 'critical',
      reason: `Argument payload exceeded maximum JSON nesting depth (${MAX_NESTING_DEPTH}); failed closed`,
      policyName: policy.name,
      policyHash: policy.policyHash,
      timeoutMs: policy.timeout_ms,
      timeoutAction: 'veto',
      requireApprovers: 1,
      matchedConditions: [`depth > ${MAX_NESTING_DEPTH}`],
      sessionSpendMicros: currentSpend,
    };
  }

  let canonicalSizeBytes = 0;
  try {
    canonicalSizeBytes = Buffer.byteLength(canonicalJson(context.args), 'utf8');
  } catch {
    canonicalSizeBytes = MAX_ARGS_BYTES + 1;
  }

  if (canonicalSizeBytes > MAX_ARGS_BYTES) {
    return {
      decision: 'veto',
      matchedRuleId: 'ostrakon-size-guard',
      matchedRuleIds: ['ostrakon-size-guard'],
      severity: 'critical',
      reason: `Argument payload exceeded maximum allowed size (${MAX_ARGS_BYTES} bytes); failed closed`,
      policyName: policy.name,
      policyHash: policy.policyHash,
      timeoutMs: policy.timeout_ms,
      timeoutAction: 'veto',
      requireApprovers: 1,
      matchedConditions: [`bytes(${canonicalSizeBytes}) > ${MAX_ARGS_BYTES}`],
      sessionSpendMicros: currentSpend,
    };
  }

  const callMicros = extractCostMicros(context.args);
  const projectedSpend = currentSpend + callMicros;
  const spendOverflow = !Number.isSafeInteger(projectedSpend) || projectedSpend < currentSpend;

  if (spendOverflow || (policy.max_session_micros !== undefined && projectedSpend > policy.max_session_micros)) {
    return {
      decision: 'veto',
      matchedRuleId: 'ostrakon-session-budget-cap',
      matchedRuleIds: ['ostrakon-session-budget-cap'],
      severity: 'critical',
      reason: spendOverflow
        ? 'Projected session spend exceeded safe integer range; failed closed'
        : `Cumulative session spend (${projectedSpend} micro-units) exceeds hard cap (${policy.max_session_micros} micro-units)`,
      policyName: policy.name,
      policyHash: policy.policyHash,
      timeoutMs: policy.timeout_ms,
      timeoutAction: 'veto',
      requireApprovers: 1,
      matchedConditions: [`session_micros(${projectedSpend}) > ${policy.max_session_micros}`],
      sessionSpendMicros: currentSpend,
    };
  }

  const hits: Array<{ rule: PolicyRule; conditions: string[] }> = [];
  for (const rule of policy.rules) {
    const matchedConditions = matchRule(rule, context, state, projectedSpend);
    if (matchedConditions !== null) {
      hits.push({ rule, conditions: matchedConditions });
    }
  }

  if (hits.length > 0) {
    hits.sort((a, b) => {
      const actionDiff = ACTION_RANK[b.rule.action] - ACTION_RANK[a.rule.action];
      if (actionDiff !== 0) return actionDiff;
      return SEVERITY_RANK[b.rule.severity] - SEVERITY_RANK[a.rule.severity];
    });

    const winner = hits[0]!;
    if (winner.rule.action !== 'veto' && callMicros > 0) {
      state.runSpendMicros.set(runId, projectedSpend);
    }

    return {
      decision: winner.rule.action,
      matchedRuleId: winner.rule.id,
      matchedRuleIds: hits.map((h) => h.rule.id),
      severity: winner.rule.severity,
      reason: winner.rule.reason,
      policyName: policy.name,
      policyHash: policy.policyHash,
      timeoutMs: winner.rule.timeout_ms ?? policy.timeout_ms,
      timeoutAction: winner.rule.timeout_action ?? policy.timeout_action,
      requireApprovers: winner.rule.require_approvers ?? 1,
      matchedConditions: winner.conditions,
      sessionSpendMicros: state.runSpendMicros.get(runId) ?? currentSpend,
    };
  }

  if (policy.default_action !== 'veto' && callMicros > 0) {
    state.runSpendMicros.set(runId, projectedSpend);
  }

  return {
    decision: policy.default_action,
    matchedRuleId: null,
    matchedRuleIds: [],
    severity: policy.default_action === 'veto' ? 'high' : policy.default_action === 'pause' ? 'medium' : 'low',
    reason: `No explicit rule matched; applied policy default_action="${policy.default_action}"`,
    policyName: policy.name,
    policyHash: policy.policyHash,
    timeoutMs: policy.timeout_ms,
    timeoutAction: policy.timeout_action,
    requireApprovers: 1,
    matchedConditions: [`default_action=${policy.default_action}`],
    sessionSpendMicros: state.runSpendMicros.get(runId) ?? currentSpend,
  };
}

/**
 * Replays historical tool-call intents against a target policy without executing side effects.
 * Preserves deterministic sequence order so stateful rate_limit and budget rules replay identically.
 */
export function replayAuditChain(
  events: ReplayInputEvent[],
  targetPolicy: PolicyDocument,
  options?: { runId?: string },
): ReplayReport {
  const filtered = options?.runId ? events.filter((e) => e.runId === options.runId) : events;
  const ordered = [...filtered].sort((a, b) => a.seq - b.seq);
  const state = createEvaluationState();

  const transitions: Record<string, number> = {};
  const items: ReplayDiffItem[] = [];
  let unchangedCount = 0;
  let driftedCount = 0;
  let newlyVetoed = 0;
  let newlyPaused = 0;
  let newlyAllowed = 0;

  for (const event of ordered) {
    const result = evaluatePolicy(
      targetPolicy,
      {
        tool: event.tool,
        args: event.args,
        agentId: event.agentId,
        environment: event.environment,
        runId: event.runId,
        timestamp: event.timestamp,
      },
      state,
    );

    const drifted = result.decision !== event.originalDecision;
    const transition = `${event.originalDecision} -> ${result.decision}`;
    transitions[transition] = (transitions[transition] ?? 0) + 1;

    if (drifted) {
      driftedCount += 1;
      if (result.decision === 'veto') newlyVetoed += 1;
      else if (result.decision === 'pause') newlyPaused += 1;
      else if (result.decision === 'allow') newlyAllowed += 1;
    } else {
      unchangedCount += 1;
    }

    items.push({
      seq: event.seq,
      runId: event.runId,
      timestamp: event.timestamp,
      tool: event.tool,
      args: event.args,
      originalDecision: event.originalDecision,
      originalHumanVerdict: event.originalHumanVerdict ?? null,
      replayedDecision: result.decision,
      replayedRuleId: result.matchedRuleId,
      replayedSeverity: result.severity,
      replayedReason: result.reason,
      matchedConditions: result.matchedConditions,
      drifted,
      transition,
    });
  }

  return {
    policyName: targetPolicy.name,
    policyHash: targetPolicy.policyHash,
    generatedAt: new Date().toISOString(),
    totalToolCalls: ordered.length,
    unchangedCount,
    driftedCount,
    newlyVetoed,
    newlyPaused,
    newlyAllowed,
    transitions,
    items,
  };
}
