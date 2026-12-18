export interface ParsedArgs {
  positionals: string[];
  flags: Record<string, string | boolean>;
  passthrough: string[];
}

/**
 * Lightweight zero-dependency CLI argument parser supporting `--key value`, `--key=value`, `--flag`, and `-- passthrough`.
 */
export function parseCliArgs(argv: string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};
  let passthrough: string[] = [];

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i]!;
    if (token === '--') {
      passthrough = argv.slice(i + 1);
      break;
    }
    if (token.startsWith('--')) {
      const eqIdx = token.indexOf('=');
      if (eqIdx !== -1) {
        const key = token.slice(2, eqIdx);
        flags[key] = token.slice(eqIdx + 1);
      } else {
        const key = token.slice(2);
        const next = argv[i + 1];
        if (next && !next.startsWith('-')) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else if (token.startsWith('-') && token.length === 2) {
      const short = token.slice(1);
      const next = argv[i + 1];
      if (next && !next.startsWith('-')) {
        flags[short] = next;
        i += 1;
      } else {
        flags[short] = true;
      }
    } else {
      positionals.push(token);
    }
  }

  return { positionals, flags, passthrough };
}

export function strFlag(flags: Record<string, string | boolean>, ...names: string[]): string | undefined {
  for (const n of names) {
    const val = flags[n];
    if (typeof val === 'string') return val;
  }
  return undefined;
}

export function boolFlag(flags: Record<string, string | boolean>, ...names: string[]): boolean {
  return names.some((n) => flags[n] === true || flags[n] === 'true');
}

export const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
  amber: '\x1b[38;5;208m',
};
