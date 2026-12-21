import { createHash, createHmac, timingSafeEqual } from 'node:crypto';

export const JSON_DEPTH_LIMIT = 32;

export function parseKeyMap(value: string | undefined): Map<string, string> {
  if (!value) return new Map();
  const parsed: unknown = JSON.parse(value);
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('Credential map must be a JSON object');
  }
  return new Map(
    Object.entries(parsed).filter(
      (entry): entry is [string, string] => typeof entry[1] === 'string',
    ),
  );
}

export function equalSecret(expected: string | undefined, actual: string | undefined): boolean {
  if (!expected || !actual) return false;
  const a = createHash('sha256').update(expected).digest();
  const b = createHash('sha256').update(actual).digest();
  return timingSafeEqual(a, b);
}

export function jsonDepth(value: unknown, level = 0): number {
  if (level > JSON_DEPTH_LIMIT) return level;
  let maxDepth = level;
  if (Array.isArray(value)) {
    for (const item of value) {
      const depth = jsonDepth(item, level + 1);
      if (depth > maxDepth) maxDepth = depth;
      if (maxDepth > JSON_DEPTH_LIMIT) return maxDepth;
    }
    return maxDepth;
  }
  if (typeof value === 'object' && value !== null) {
    for (const item of Object.values(value)) {
      const depth = jsonDepth(item, level + 1);
      if (depth > maxDepth) maxDepth = depth;
      if (maxDepth > JSON_DEPTH_LIMIT) return maxDepth;
    }
  }
  return maxDepth;
}

export function safeString(value: unknown, max = 256): string | null {
  return typeof value === 'string' && value.length > 0 && value.length <= max
    ? value
    : null;
}

export function canonical(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  return `{${Object.keys(value)
    .filter((key) => key !== '__proto__' && key !== 'constructor' && key !== 'prototype')
    .sort()
    .map(
      (key) =>
        `${JSON.stringify(key)}:${canonical((value as Record<string, unknown>)[key])}`,
    )
    .join(',')}}`;
}

export function digest(value: unknown): string {
  return createHash('sha256').update(canonical(value)).digest('hex');
}

export function sign(secret: string, timestamp: string, body: Record<string, unknown>): string {
  return createHmac('sha256', secret)
    .update(`${timestamp}.${canonical(body)}`)
    .digest('hex');
}

export function luhn(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let doubleDigit = false;
  for (let index = digits.length - 1; index >= 0; index -= 1) {
    let digit = Number(digits[index]);
    if (doubleDigit) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    doubleDigit = !doubleDigit;
  }
  return sum % 10 === 0;
}

export function scrub(value: unknown): unknown {
  if (typeof value === 'string') {
    return value
      .replace(
        /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
        '[REDACTED_PRIVATE_KEY]',
      )
      .replace(
        /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi,
        '[REDACTED_EMAIL]',
      )
      .replace(/\b(?:\d[ -]*?){13,19}\b/g, (candidate) =>
        luhn(candidate.replace(/\D/g, '')) ? '[REDACTED_CARD]' : candidate,
      )
      .replace(
        /\b(?:sk-[A-Za-z0-9_-]{16,}|(?:sk|rk)_live_[0-9A-Za-z]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[0-9A-Za-z-]{10,})\b/g,
        '[REDACTED_SECRET]',
      )
      .replace(/\bBearer\s+[A-Za-z0-9._\-]{16,}\b/gi, 'Bearer [REDACTED_TOKEN]');
  }
  if (Array.isArray(value)) return value.map(scrub);
  if (typeof value === 'object' && value !== null) {
    return Object.fromEntries(
      Object.entries(value)
        .filter(([key]) => key !== '__proto__' && key !== 'constructor' && key !== 'prototype')
        .map(([key, child]) => [key, scrub(child)]),
    );
  }
  return value;
}

export function scrubWithPaths(
  value: unknown,
  path = '$',
): { value: unknown; paths: string[] } {
  if (typeof value === 'string') {
    const sanitized = scrub(value);
    return { value: sanitized, paths: sanitized === value ? [] : [path] };
  }
  if (Array.isArray(value)) {
    const paths: string[] = [];
    const result = value.map((entry, index) => {
      const item = scrubWithPaths(entry, `${path}[${index}]`);
      paths.push(...item.paths);
      return item.value;
    });
    return { value: result, paths };
  }
  if (typeof value === 'object' && value !== null) {
    const paths: string[] = [];
    const result: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value)) {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
      const item = scrubWithPaths(entry, `${path}.${key}`);
      result[key] = item.value;
      paths.push(...item.paths);
    }
    return { value: result, paths };
  }
  return { value, paths: [] };
}

export function changedPaths(
  original: unknown,
  sanitized: unknown,
  path = '$',
): string[] {
  if (Array.isArray(original) && Array.isArray(sanitized)) {
    return original.flatMap((value, index) =>
      changedPaths(value, sanitized[index], `${path}[${index}]`),
    );
  }
  if (
    typeof original === 'object'
    && original !== null
    && !Array.isArray(original)
    && typeof sanitized === 'object'
    && sanitized !== null
    && !Array.isArray(sanitized)
  ) {
    const result: string[] = [];
    for (const key of Object.keys(original)) {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
      result.push(
        ...changedPaths(
          (original as Record<string, unknown>)[key],
          (sanitized as Record<string, unknown>)[key],
          `${path}.${key}`,
        ),
      );
    }
    return result;
  }
  return canonical(original) === canonical(sanitized) ? [] : [path];
}

export function deriveCostMicros(args: Record<string, unknown>): number {
  const direct = args.amount_micros ?? args.cost_micros;
  if (direct !== undefined) {
    if (
      typeof direct !== 'number'
      || !Number.isSafeInteger(direct)
      || direct < 0
    ) {
      throw Object.assign(
        new Error('amount_micros must be a non-negative safe integer'),
        { statusCode: 400 },
      );
    }
    return direct;
  }
  const amount = args.amount;
  if (typeof amount === 'number' && Number.isFinite(amount)) {
    const decimal = amount.toString();
    if (!/^(?:0|[1-9]\d*)(?:\.\d{1,6})?$/.test(decimal)) {
      throw Object.assign(
        new Error('Monetary amount must have at most six decimal places or use amount_micros'),
        { statusCode: 400 },
      );
    }
    const [whole = '0', fraction = ''] = decimal.split('.');
    const micros =
      BigInt(whole) * 1_000_000n
      + BigInt(fraction.padEnd(6, '0') || '0');
    if (micros > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw Object.assign(
        new Error('Monetary amount exceeds supported exact range'),
        { statusCode: 400 },
      );
    }
    return Number(micros);
  }
  return 0;
}

export function resolveCostMicros(
  body: Record<string, unknown>,
  args: Record<string, unknown>,
): number {
  const argumentCost = deriveCostMicros(args);
  if (!Object.hasOwn(body, 'estimatedCostMicros')) return argumentCost;

  const estimate = body.estimatedCostMicros;
  if (typeof estimate !== 'number' || !Number.isSafeInteger(estimate) || estimate < 0) {
    throw Object.assign(
      new Error('estimatedCostMicros must be a non-negative safe integer'),
      { statusCode: 400 },
    );
  }
  return Math.max(argumentCost, estimate);
}

