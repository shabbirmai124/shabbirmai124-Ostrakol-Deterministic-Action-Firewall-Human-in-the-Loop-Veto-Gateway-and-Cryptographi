import { readFile } from 'node:fs/promises';
import { parse as parseYaml } from 'yaml';
import { compileGlob, compileRegex, hashCanonical, passesLuhn, sha256Hex } from './canonical.js';
import type {
  ArgsMatcher,
  BudgetConfig,
  FieldPredicate,
  PolicyAction,
  PolicyDocument,
  PolicyRule,
  PolicySeverity,
  RedactionConfig,
  RuleMatcher,
} from './types.js';

const VALID_ACTIONS = new Set<PolicyAction>(['allow', 'pause', 'veto']);
const VALID_SEVERITIES = new Set<PolicySeverity>(['low', 'medium', 'high', 'critical']);
const DEFAULT_TIMEOUT_MS = 120_000;

export class PolicyValidationError extends Error {
  readonly issues: string[];

  constructor(issues: string[]) {
    super(`Invalid Ostrakol policy:\n- ${issues.join('\n- ')}`);
    this.name = 'PolicyValidationError';
    this.issues = issues;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function asStringArray(value: unknown, fieldPath: string, issues: string[]): string[] | undefined {
  if (value === undefined) return undefined;
  if (typeof value === 'string') return [value];
  if (Array.isArray(value) && value.every((item) => typeof item === 'string')) {
    return value;
  }
  issues.push(`${fieldPath} must be a string or string[]`);
  return undefined;
}

function validatePatternList(patterns: string[] | undefined, fieldPath: string, isRegex: boolean, issues: string[]): void {
  if (!patterns) return;
  for (let i = 0; i < patterns.length; i++) {
    const p = patterns[i]!;
    try {
      if (isRegex) {
        compileRegex(p);
      } else {
        compileGlob(p);
      }
    } catch (err) {
      issues.push(`${fieldPath}[${i}] ("${p}") is invalid: ${(err as Error).message}`);
    }
  }
}

function validateArgsMatcher(raw: unknown, ruleId: string, issues: string[]): ArgsMatcher | undefined {
  if (raw === undefined) return undefined;
  if (!isRecord(raw)) {
    issues.push(`rule "${ruleId}".match.args must be an object`);
    return undefined;
  }

  const contains_any = asStringArray(raw.contains_any, `rule "${ruleId}".match.args.contains_any`, issues);
  const contains_icase_any = asStringArray(raw.contains_icase_any, `rule "${ruleId}".match.args.contains_icase_any`, issues);
  const contains_all = asStringArray(raw.contains_all, `rule "${ruleId}".match.args.contains_all`, issues);
  const regex_any = asStringArray(raw.regex_any, `rule "${ruleId}".match.args.regex_any`, issues);
  const path_matches = asStringArray(raw.path_matches, `rule "${ruleId}".match.args.path_matches`, issues);
  const domain_in = asStringArray(raw.domain_in, `rule "${ruleId}".match.args.domain_in`, issues);
  const domain_not_in = asStringArray(raw.domain_not_in, `rule "${ruleId}".match.args.domain_not_in`, issues);

  validatePatternList(regex_any, `rule "${ruleId}".match.args.regex_any`, true, issues);
  validatePatternList(path_matches, `rule "${ruleId}".match.args.path_matches`, false, issues);

  let where: Record<string, FieldPredicate | unknown> | undefined;
  if (raw.where !== undefined) {
    if (!isRecord(raw)) {
      issues.push(`rule "${ruleId}".match.args.where must be an object`);
    } else if (!isRecord(raw.where)) {
      issues.push(`rule "${ruleId}".match.args.where must be an object`);
    } else {
      where = raw.where;
      for (const [k, cond] of Object.entries(raw.where)) {
        if (isRecord(cond) && typeof cond.regex === 'string') {
          try {
            compileRegex(cond.regex);
          } catch (err) {
            issues.push(`rule "${ruleId}".match.args.where.${k}.regex invalid: ${(err as Error).message}`);
          }
        }
      }
    }
  }

  return {
    ...(contains_any ? { contains_any } : {}),
    ...(contains_icase_any ? { contains_icase_any } : {}),
    ...(contains_all ? { contains_all } : {}),
    ...(regex_any ? { regex_any } : {}),
    ...(path_matches ? { path_matches } : {}),
    ...(domain_in ? { domain_in } : {}),
    ...(domain_not_in ? { domain_not_in } : {}),
    ...(where ? { where } : {}),
  };
}

/**
 * Validates and normalizes an untrusted policy object, computing its canonical SHA-256 `policyHash`.
 */
export function validatePolicy(raw: unknown): PolicyDocument {
  const issues: string[] = [];
  if (!isRecord(raw)) {
    throw new PolicyValidationError(['Policy document must be a YAML/JSON object']);
  }

  const version = raw.version === undefined ? '1' : String(raw.version);
  if (version !== '1') {
    issues.push(`Unsupported policy version "${version}". Expected "1".`);
  }

  const name = typeof raw.name === 'string' && raw.name.trim() ? raw.name.trim() : 'ostrakol-policy';
  const description = typeof raw.description === 'string' ? raw.description : undefined;

  const defaultAction = (raw.default_action ?? 'pause') as PolicyAction;
  if (!VALID_ACTIONS.has(defaultAction)) {
    issues.push(`default_action must be one of allow | pause | veto (got "${String(raw.default_action)}")`);
  }

  const timeoutMs =
    typeof raw.timeout_ms === 'number' && Number.isFinite(raw.timeout_ms) && raw.timeout_ms > 0
      ? Math.floor(raw.timeout_ms)
      : DEFAULT_TIMEOUT_MS;

  const timeoutAction = (raw.timeout_action ?? 'veto') as 'veto' | 'allow';
  if (timeoutAction !== 'veto' && timeoutAction !== 'allow') {
    issues.push(`timeout_action must be "veto" or "allow"`);
  }

  let maxSessionMicros: number | undefined;
  if (raw.max_session_micros !== undefined) {
    if (
      typeof raw.max_session_micros !== 'number' ||
      !Number.isSafeInteger(raw.max_session_micros) ||
      raw.max_session_micros < 0
    ) {
      issues.push('max_session_micros must be a non-negative safe integer');
    } else {
      maxSessionMicros = raw.max_session_micros;
    }
  }

  let redaction: RedactionConfig | undefined;
  if (raw.redaction !== undefined) {
    if (!isRecord(raw.redaction)) {
      issues.push('redaction must be an object');
    } else {
      const patterns = asStringArray(raw.redaction.patterns, 'redaction.patterns', issues) ?? [];
      validatePatternList(patterns, 'redaction.patterns', true, issues);
      redaction = {
        patterns,
        luhn_cards: raw.redaction.luhn_cards !== false,
        emails: raw.redaction.emails === true,
      };
    }
  }

  if (raw.rules !== undefined && !Array.isArray(raw.rules)) {
    issues.push('rules must be an array');
  }

  const rawRules = Array.isArray(raw.rules) ? raw.rules : [];
  const seenIds = new Set<string>();
  const rules: PolicyRule[] = [];

  for (let i = 0; i < rawRules.length; i++) {
    const r = rawRules[i];
    if (!isRecord(r)) {
      issues.push(`rules[${i}] must be an object`);
      continue;
    }

    const id = typeof r.id === 'string' && r.id.trim() ? r.id.trim() : `rule-${i + 1}`;
    if (seenIds.has(id)) {
      issues.push(`Duplicate rule id "${id}"`);
    }
    seenIds.add(id);

    const action = r.action as PolicyAction;
    if (!VALID_ACTIONS.has(action)) {
      issues.push(`rule "${id}".action must be one of allow | pause | veto`);
    }

    const severity = (r.severity ?? (action === 'veto' ? 'critical' : action === 'pause' ? 'high' : 'low')) as PolicySeverity;
    if (!VALID_SEVERITIES.has(severity)) {
      issues.push(`rule "${id}".severity must be low | medium | high | critical`);
    }

    const reason =
      typeof r.reason === 'string' && r.reason.trim()
        ? r.reason.trim()
        : typeof r.description === 'string' && r.description.trim()
          ? r.description.trim()
          : `Matched policy rule ${id}`;

    if (!isRecord(r.match)) {
      issues.push(`rule "${id}".match must be an object`);
      continue;
    }

    const tool = asStringArray(r.match.tool, `rule "${id}".match.tool`, issues);
    const agent = asStringArray(r.match.agent, `rule "${id}".match.agent`, issues);
    const environment = asStringArray(r.match.environment, `rule "${id}".match.environment`, issues);
    validatePatternList(tool, `rule "${id}".match.tool`, false, issues);
    validatePatternList(agent, `rule "${id}".match.agent`, false, issues);
    validatePatternList(environment, `rule "${id}".match.environment`, false, issues);

    const args = validateArgsMatcher(r.match.args, id, issues);

    let rateLimit: { max_calls_per_run?: number } | undefined;
    if (r.match.rate_limit !== undefined) {
      if (!isRecord(r.match.rate_limit)) {
        issues.push(`rule "${id}".match.rate_limit must be an object`);
      } else if (
        typeof r.match.rate_limit.max_calls_per_run !== 'number' ||
        !Number.isSafeInteger(r.match.rate_limit.max_calls_per_run) ||
        r.match.rate_limit.max_calls_per_run < 0
      ) {
        issues.push(`rule "${id}".match.rate_limit.max_calls_per_run must be a non-negative integer`);
      } else {
        rateLimit = { max_calls_per_run: r.match.rate_limit.max_calls_per_run };
      }
    }

    let budget: BudgetConfig | undefined;
    if (r.match.budget !== undefined) {
      if (!isRecord(r.match.budget)) {
        issues.push(`rule "${id}".match.budget must be an object`);
      } else if (
        typeof r.match.budget.max_session_micros !== 'number' ||
        !Number.isSafeInteger(r.match.budget.max_session_micros) ||
        r.match.budget.max_session_micros < 0
      ) {
        issues.push(`rule "${id}".match.budget.max_session_micros must be a non-negative integer`);
      } else {
        budget = {
          max_session_micros: r.match.budget.max_session_micros,
          ...(typeof r.match.budget.cost_field === 'string' ? { cost_field: r.match.budget.cost_field } : {}),
          ...(typeof r.match.budget.unit_scale === 'number' && Number.isSafeInteger(r.match.budget.unit_scale)
            ? { unit_scale: r.match.budget.unit_scale }
            : {}),
        };
      }
    }

    const match: RuleMatcher = {
      ...(tool ? { tool: tool.length === 1 ? tool[0] : tool } : {}),
      ...(agent ? { agent: agent.length === 1 ? agent[0] : agent } : {}),
      ...(environment ? { environment: environment.length === 1 ? environment[0] : environment } : {}),
      ...(args ? { args } : {}),
      ...(rateLimit ? { rate_limit: rateLimit } : {}),
      ...(budget ? { budget } : {}),
    };

    const ruleTimeoutMs =
      typeof r.timeout_ms === 'number' && Number.isFinite(r.timeout_ms) && r.timeout_ms > 0
        ? Math.floor(r.timeout_ms)
        : undefined;
    const ruleTimeoutAction = r.timeout_action as 'veto' | 'allow' | undefined;
    if (ruleTimeoutAction !== undefined && ruleTimeoutAction !== 'veto' && ruleTimeoutAction !== 'allow') {
      issues.push(`rule "${id}".timeout_action must be "veto" or "allow"`);
    }

    const requireApprovers =
      typeof r.require_approvers === 'number' && r.require_approvers >= 1
        ? Math.floor(r.require_approvers)
        : undefined;

    rules.push({
      id,
      ...(typeof r.description === 'string' ? { description: r.description } : {}),
      severity,
      action,
      reason,
      ...(ruleTimeoutMs !== undefined ? { timeout_ms: ruleTimeoutMs } : {}),
      ...(ruleTimeoutAction !== undefined ? { timeout_action: ruleTimeoutAction } : {}),
      ...(requireApprovers !== undefined ? { require_approvers: requireApprovers } : {}),
      match,
    });
  }

  if (issues.length > 0) {
    throw new PolicyValidationError(issues);
  }

  const normalizedForHash = {
    version: '1' as const,
    name,
    ...(description ? { description } : {}),
    default_action: defaultAction,
    timeout_ms: timeoutMs,
    timeout_action: timeoutAction,
    ...(maxSessionMicros !== undefined ? { max_session_micros: maxSessionMicros } : {}),
    ...(redaction ? { redaction } : {}),
    rules,
  };

  return {
    ...normalizedForHash,
    policyHash: hashCanonical('ostrakol:policy:v1', normalizedForHash),
  };
}

/**
 * Parses a YAML string into a validated, normalized PolicyDocument.
 */
export function parsePolicyYaml(yamlSource: string): PolicyDocument {
  const parsed = parseYaml(yamlSource);
  return validatePolicy(parsed);
}

/**
 * Loads and validates a YAML policy file from disk.
 */
export async function loadPolicyFile(filePath: string): Promise<{ policy: PolicyDocument; rawYaml: string }> {
  const rawYaml = await readFile(filePath, 'utf8');
  return { policy: parsePolicyYaml(rawYaml), rawYaml };
}

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const CARD_CANDIDATE_RE = /\b(?:\d[ -]?){13,19}\b/g;

/**
 * Redacts matching secret patterns, Luhn-verified payment cards, and optional emails from structures.
 * Replaces matches with deterministic short SHA-256 fingerprint tokens for correlation without leaking raw secrets.
 */
export function redactSecrets<T>(value: T, policy?: Pick<PolicyDocument, 'redaction'>): T {
  const patterns = policy?.redaction?.patterns ?? [];
  const checkLuhn = policy?.redaction?.luhn_cards ?? true;
  const checkEmails = policy?.redaction?.emails ?? false;

  const compiled = patterns.map((p) => {
    const r = compileRegex(p);
    const flags = r.flags.includes('g') ? r.flags : `${r.flags}g`;
    return new RegExp(r.source, flags);
  });

  const walk = (node: unknown): unknown => {
    if (typeof node === 'string') {
      let result = node;
      for (const regex of compiled) {
        result = result.replace(regex, (match) => `[REDACTED:${sha256Hex(match).slice(0, 8)}]`);
      }
      if (checkLuhn) {
        result = result.replace(CARD_CANDIDATE_RE, (candidate) =>
          passesLuhn(candidate) ? `[REDACTED_PAN:${sha256Hex(candidate.replace(/[\s-]/g, '')).slice(0, 8)}]` : candidate,
        );
      }
      if (checkEmails) {
        result = result.replace(EMAIL_RE, (email) => `[REDACTED_EMAIL:${sha256Hex(email.toLowerCase()).slice(0, 8)}]`);
      }
      return result;
    }
    if (Array.isArray(node)) {
      return node.map(walk);
    }
    if (isRecord(node)) {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(node)) {
        if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
        out[k] = walk(v);
      }
      return out;
    }
    return node;
  };

  return walk(value) as T;
}
