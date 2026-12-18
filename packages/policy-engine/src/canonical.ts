import { createHash } from 'node:crypto';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Normalizes a value into deterministic canonical JSON following RFC 8785 (JCS) key ordering
 * (UTF-16 code unit order, no locale dependency, finite numbers, -0 normalized to 0).
 */
export function canonicalJson(value: unknown): string {
  return serializeValue(value, 0);
}

function serializeValue(value: unknown, depth: number): string {
  if (depth > 64) {
    throw new Error('Maximum canonicalization nesting depth exceeded');
  }
  if (value === null || value === undefined) {
    return 'null';
  }
  if (typeof value === 'boolean') {
    return value ? 'true' : 'false';
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      return 'null';
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'bigint') {
    return JSON.stringify(value.toString());
  }
  if (value instanceof Date) {
    return JSON.stringify(value.getTime());
  }
  if (Array.isArray(value)) {
    const items = value.map((item) => (item === undefined ? 'null' : serializeValue(item, depth + 1)));
    return `[${items.join(',')}]`;
  }
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter(
        (k) =>
          !FORBIDDEN_KEYS.has(k) &&
          Object.hasOwn(obj, k) &&
          obj[k] !== undefined &&
          typeof obj[k] !== 'function' &&
          typeof obj[k] !== 'symbol',
      )
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const entries = keys.map((k) => `${JSON.stringify(k)}:${serializeValue(obj[k], depth + 1)}`);
    return `{${entries.join(',')}}`;
  }
  return 'null';
}

/**
 * Computes lowercase hexadecimal SHA-256 digest of a UTF-8 string or buffer.
 */
export function sha256Hex(input: string | Uint8Array): string {
  return createHash('sha256').update(input).digest('hex');
}

/**
 * Computes a domain-separated SHA-256 digest of any value using canonical JSON.
 */
export function hashCanonical(domain: string, value: unknown): string {
  return sha256Hex(`${domain}:${canonicalJson(value)}`);
}

/**
 * Detects common catastrophic-backtracking (ReDoS) nested quantifier shapes at load time.
 */
export function assertSafeRegexPattern(pattern: string): void {
  if (pattern.length > 512) {
    throw new Error('Regex pattern exceeds maximum allowed length (512 chars)');
  }
  // Reject nested quantifiers such as (a+)+, (\w*)+, (.*)*
  if (/\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]/.test(pattern)) {
    throw new Error(`Potentially catastrophic nested-quantifier regex rejected: "${pattern}"`);
  }
}

/**
 * Compiles JavaScript regular expressions after rejecting unsupported PCRE inline flags.
 */
export function compileRegex(pattern: string): RegExp {
  assertSafeRegexPattern(pattern);
  if (/^\(\?[ims-]+\)/.test(pattern)) throw new Error('PCRE inline flags are unsupported; use JavaScript-safe expressions');
  return new RegExp(pattern);
}

/**
 * Validates payment card numbers using the Luhn mod-10 checksum algorithm so order IDs are not misredacted.
 */
export function passesLuhn(rawDigits: string): boolean {
  const digits = rawDigits.replace(/[\s-]/g, '');
  if (!/^\d{13,19}$/.test(digits)) return false;
  if (/^(\d)\1+$/.test(digits)) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = Number(digits[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/**
 * Computes the maximum object/array nesting depth of a JSON value.
 */
export function measureNestingDepth(value: unknown, limit = 64): number {
  let maxDepth = 0;
  const walk = (node: unknown, depth: number): void => {
    if (depth > maxDepth) maxDepth = depth;
    if (maxDepth > limit) return;
    if (Array.isArray(node)) {
      for (const item of node) {
        walk(item, depth + 1);
        if (maxDepth > limit) return;
      }
    } else if (typeof node === 'object' && node !== null) {
      for (const k of Object.keys(node)) {
        walk((node as Record<string, unknown>)[k], depth + 1);
        if (maxDepth > limit) return;
      }
    }
  };
  walk(value, 1);
  return maxDepth;
}

/**
 * Converts a glob pattern (`*`, `**`, `?`) or `/regex/` string to a RegExp.
 * Normalizes path separators when matching file paths.
 */
export function compileGlob(pattern: string, isPath = false): RegExp {
  if (pattern.startsWith('/') && pattern.lastIndexOf('/') > 0) {
    const lastSlash = pattern.lastIndexOf('/');
    const body = pattern.slice(1, lastSlash);
    const flags = pattern.slice(lastSlash + 1);
    if (/^[dgimsuvy]*$/.test(flags)) {
      assertSafeRegexPattern(body);
      return new RegExp(body, flags);
    }
  }

  const normalized = isPath ? pattern.replace(/\\/g, '/') : pattern;
  let regexStr = '^';
  let i = 0;
  while (i < normalized.length) {
    const ch = normalized[i]!;
    if (ch === '*') {
      if (normalized[i + 1] === '*') {
        if (normalized[i + 2] === '/') {
          regexStr += '(?:.+/)?';
          i += 3;
          continue;
        }
        regexStr += '.*';
        i += 2;
        continue;
      }
      regexStr += isPath ? '[^/]*' : '.*';
    } else if (ch === '?') {
      regexStr += isPath ? '[^/]' : '.';
    } else if ('\\^$.|+()[]{}'.includes(ch)) {
      regexStr += `\\${ch}`;
    } else {
      regexStr += ch;
    }
    i += 1;
  }
  regexStr += '$';
  return new RegExp(regexStr, isPath ? 'i' : undefined);
}
