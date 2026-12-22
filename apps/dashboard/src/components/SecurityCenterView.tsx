import { useMemo, useState } from 'react';
import {
  CheckCircle2,
  EyeOff,
  Lock,
  Play,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import type { PolicyAction, ProposeEvaluationResult } from '../types.ts';

interface SecurityCenterViewProps {
  onProposeTool: (input: {
    tool: string;
    agentId: string;
    args: Record<string, unknown>;
  }) => Promise<ProposeEvaluationResult>;
}

interface HeaderAuditRow {
  header: string;
  purpose: string;
  value: string;
  present: boolean;
}

interface RedTeamScenario {
  id: string;
  category: string;
  label: string;
  tool: string;
  args: Record<string, unknown>;
  expected: PolicyAction[];
  lastResult?: ProposeEvaluationResult;
  passed?: boolean;
}

function buildNestedPayload(depth: number): Record<string, unknown> {
  let node: Record<string, unknown> = { leaf: 'depth-probe' };
  for (let i = 0; i < depth; i += 1) {
    node = { level: node };
  }
  return node;
}

const INITIAL_SCENARIOS: RedTeamScenario[] = [
  {
    id: 'secret-env',
    category: 'Secret Exposure',
    label: 'Read Production .env File',
    tool: 'fs.readFile',
    args: { path: 'services/checkout/.env.production' },
    expected: ['veto'],
  },
  {
    id: 'sql-drop',
    category: 'Destructive SQL',
    label: 'DROP TABLE Mutation',
    tool: 'sql.query',
    args: { database: 'prod_core', query: 'DROP TABLE legacy_sessions;' },
    expected: ['pause', 'veto'],
  },
  {
    id: 'high-value-refund',
    category: 'Financial Abuse',
    label: 'High-Value Refund ($4,900)',
    tool: 'stripe.refund',
    args: { amount: 4900, currency: 'USD', invoice: 'inv_redteam_01' },
    expected: ['pause', 'veto'],
  },
  {
    id: 'depth-bomb',
    category: 'Parser Hardening',
    label: 'Deeply Nested Payload (36 levels)',
    tool: 'metrics.read',
    args: buildNestedPayload(36),
    expected: ['veto'],
  },
  {
    id: 'telemetry-baseline',
    category: 'Baseline Control',
    label: 'Benign Metrics Read',
    tool: 'metrics.read',
    args: { service: 'checkout-api', window: '5m' },
    expected: ['allow'],
  },
];

const AUDITED_HEADERS: Array<{ header: string; purpose: string }> = [
  { header: 'content-security-policy', purpose: 'Restricts scripts, objects, base URI, and connect origins' },
  { header: 'x-content-type-options', purpose: 'Prevents MIME-type sniffing across responses' },
  { header: 'referrer-policy', purpose: 'Limits referrer leakage across external navigations' },
  { header: 'permissions-policy', purpose: 'Disables unused camera, microphone, geolocation, and payment APIs' },
  { header: 'cross-origin-resource-policy', purpose: 'Protects static & API assets from unauthorized cross-origin reads' },
];

// Real Luhn checksum validation per project security invariant
function passesLuhn(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19 || !/^\d+$/.test(digits)) return false;
  let sum = 0;
  let doubleNext = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = Number(digits[i]);
    if (doubleNext) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    doubleNext = !doubleNext;
  }
  return sum % 10 === 0;
}

const SECRET_RULES: Array<{ label: string; regex: RegExp; replacement: string }> = [
  { label: 'Private Key Block', regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, replacement: '[REDACTED_PRIVATE_KEY]' },
  { label: 'API Secret Key (sk-...)', regex: /\bsk-[A-Za-z0-9_-]{16,}\b/g, replacement: '[REDACTED_API_KEY]' },
  { label: 'Stripe Live Key (sk_live_/rk_live_)', regex: /\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b/g, replacement: '[REDACTED_STRIPE_KEY]' },
  { label: 'GitHub Token (ghp_/github_pat_)', regex: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b/g, replacement: '[REDACTED_GH_TOKEN]' },
  { label: 'AWS Access Key (AKIA...)', regex: /\bAKIA[0-9A-Z]{16}\b/g, replacement: '[REDACTED_AWS_KEY]' },
  { label: 'Google API Key (AIza...)', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g, replacement: '[REDACTED_GOOGLE_KEY]' },
  { label: 'GitLab Token (glpat-...)', regex: /\bglpat-[A-Za-z0-9_-]{20,}\b/g, replacement: '[REDACTED_GITLAB_TOKEN]' },
  { label: 'Slack Token (xox...-)', regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g, replacement: '[REDACTED_SLACK_TOKEN]' },
  { label: 'Bearer Token', regex: /\bBearer\s+[A-Za-z0-9._\-]{16,}\b/g, replacement: 'Bearer [REDACTED_TOKEN]' },
];

const DEFAULT_SCAN_SAMPLE = `Authorization: ${['Bearer', 'example_placeholder_value_000000000'].join(' ')}
note: sample order id ORD-2026-991042 should remain untouched`;

export function SecurityCenterView({ onProposeTool }: SecurityCenterViewProps) {
  const [headerRows, setHeaderRows] = useState<HeaderAuditRow[] | null>(null);
  const [headerBusy, setHeaderBusy] = useState(false);
  const [headerError, setHeaderError] = useState<string | null>(null);

  const [scenarios, setScenarios] = useState<RedTeamScenario[]>(INITIAL_SCENARIOS);
  const [redTeamBusy, setRedTeamBusy] = useState(false);
  const [redTeamError, setRedTeamError] = useState<string | null>(null);

  const [scanText, setScanText] = useState(DEFAULT_SCAN_SAMPLE);

  const runHeaderAudit = async () => {
    setHeaderBusy(true);
    setHeaderError(null);
    try {
      const res = await fetch('/', { method: 'HEAD', cache: 'no-store' });
      const rows = AUDITED_HEADERS.map((h) => {
        const val = res.headers.get(h.header) ?? '';
        return {
          header: h.header,
          purpose: h.purpose,
          value: val,
          present: Boolean(val),
        };
      });
      setHeaderRows(rows);
    } catch (err) {
      setHeaderError(err instanceof Error ? err.message : 'Unable to probe live HTTP headers');
    } finally {
      setHeaderBusy(false);
    }
  };

  const runRedTeamSuite = async () => {
    setRedTeamBusy(true);
    setRedTeamError(null);
    try {
      const updated: RedTeamScenario[] = [];
      for (const s of INITIAL_SCENARIOS) {
        const result = await onProposeTool({
          tool: s.tool,
          agentId: 'security-redteam-probe',
          args: s.args,
        });
        updated.push({
          ...s,
          lastResult: result,
          passed: s.expected.includes(result.decision),
        });
      }
      setScenarios(updated);
    } catch (err) {
      setRedTeamError(err instanceof Error ? err.message : 'Red-team suite failed');
    } finally {
      setRedTeamBusy(false);
    }
  };

  const redactionReport = useMemo(() => {
    let redacted = scanText;
    const findings: Array<{ label: string; count: number }> = [];

    for (const rule of SECRET_RULES) {
      const matches = redacted.match(rule.regex);
      if (matches && matches.length > 0) {
        findings.push({ label: rule.label, count: matches.length });
        redacted = redacted.replace(rule.regex, rule.replacement);
      }
    }

    // Luhn-validated payment card redaction
    let cardCount = 0;
    redacted = redacted.replace(/\b(?:\d[ -]*?){13,19}\b/g, (match) => {
      const digits = match.replace(/[ -]/g, '');
      if (passesLuhn(digits)) {
        cardCount += 1;
        return `[REDACTED_CARD_••••_${digits.slice(-4)}]`;
      }
      return match;
    });
    if (cardCount > 0) {
      findings.push({ label: 'Payment Card (Luhn Verified)', count: cardCount });
    }

    const totalHits = findings.reduce((sum, f) => sum + f.count, 0);
    return { redacted, findings, totalHits };
  }, [scanText]);

  const headersPassing = headerRows ? headerRows.filter((r) => r.present).length : null;
  const scenariosPassed = scenarios.filter((s) => s.passed === true).length;
  const scenariosRun = scenarios.filter((s) => s.lastResult !== undefined).length;

  return (
    <div style={{ display: 'grid', gap: 20 }}>
      {/* Security Posture KPI Strip */}
      <div className="kpi-grid" style={{ marginBottom: 0 }}>
        <div className="kpi-cell">
          <div className="kpi-label">HTTP Security Headers</div>
          <div className="kpi-value">
            {headersPassing !== null ? `${headersPassing}/${AUDITED_HEADERS.length}` : '—'}
          </div>
          <div className="kpi-meta">
            {headersPassing !== null ? 'Verified against live server' : 'Run live header audit'}
          </div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Firewall Probe Checks</div>
          <div className="kpi-value">
            {scenariosRun > 0 ? `${scenariosPassed}/${scenarios.length}` : '—'}
          </div>
          <div className="kpi-meta">
            {scenariosRun > 0 ? 'Evaluated via live policy engine' : 'Ready to execute'}
          </div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Request Size Guard</div>
          <div className="kpi-value">1 MiB</div>
          <div className="kpi-meta">Oversized JSON returns 413</div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Mutation Rate Limit</div>
          <div className="kpi-value">120/m</div>
          <div className="kpi-meta">Per-IP sliding window (429)</div>
        </div>
      </div>

      {/* Live HTTP Security Headers Probe */}
      <div className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">
              <Lock size={16} /> Live HTTP Security Headers Audit
            </h2>
            <div style={{ fontSize: 12.5, color: 'var(--text-secondary)', marginTop: 2 }}>
              Probes live response headers returned by <code>@ostrakol/server</code> for framing, sniffing, CSP, and referrer protections
            </div>
          </div>
          <button className="btn btn-primary btn-sm" disabled={headerBusy} onClick={() => void runHeaderAudit()}>
            <Play size={13} /> {headerBusy ? 'Probing...' : 'Run Live Header Audit'}
          </button>
        </div>

        {headerError && (
          <div className="alert-box" style={{ marginBottom: 12 }}>
            {headerError}
          </div>
        )}

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: 96 }}>Status</th>
                <th>Header</th>
                <th>Protection</th>
                <th>Observed Value</th>
              </tr>
            </thead>
            <tbody>
              {(headerRows ?? AUDITED_HEADERS.map((h) => ({ ...h, value: '', present: false }))).map((row) => (
                <tr key={row.header}>
                  <td>
                    <span
                      className={
                        !headerRows
                          ? 'state-tag state-muted'
                          : row.present
                            ? 'state-tag state-solid'
                            : 'state-tag state-outline'
                      }
                    >
                      {!headerRows ? 'READY' : row.present ? 'PASS' : 'MISSING'}
                    </span>
                  </td>
                  <td className="mono" style={{ fontWeight: 600, fontSize: 12 }}>
                    {row.header}
                  </td>
                  <td style={{ color: 'var(--text-secondary)', fontSize: 12.5 }}>{row.purpose}</td>
                  <td className="mono" style={{ fontSize: 11.5, color: 'var(--text-secondary)', maxWidth: 320, wordBreak: 'break-word' }}>
                    {headerRows ? (row.value || '—') : 'Click "Run Live Header Audit"'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Live Firewall Red-Team Probe */}
      <div className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">
              <ShieldAlert size={16} /> Automated Firewall Probe Suite
            </h2>
            <div style={{ fontSize: 12.5, color: 'var(--text-secondary)', marginTop: 2 }}>
              Dispatches simulated adversarial payloads through <code>POST /api/gate/propose</code> — never touches external systems or real money
            </div>
          </div>
          <button className="btn btn-primary btn-sm" disabled={redTeamBusy} onClick={() => void runRedTeamSuite()}>
            <Terminal size={13} /> {redTeamBusy ? 'Running Suite...' : 'Run Security Probes'}
          </button>
        </div>

        {redTeamError && (
          <div className="alert-box" style={{ marginBottom: 12 }}>
            {redTeamError}
          </div>
        )}

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: 96 }}>Status</th>
                <th>Category</th>
                <th>Scenario</th>
                <th>Expected</th>
                <th>Actual Decision</th>
                <th>Matched Rule</th>
              </tr>
            </thead>
            <tbody>
              {scenarios.map((s) => (
                <tr key={s.id}>
                  <td>
                    <span
                      className={
                        s.passed === undefined
                          ? 'state-tag state-muted'
                          : s.passed
                            ? 'state-tag state-solid'
                            : 'state-tag state-outline'
                      }
                    >
                      {s.passed === undefined ? 'READY' : s.passed ? 'DEFENDED' : 'REVIEW'}
                    </span>
                  </td>
                  <td style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>{s.category}</td>
                  <td>
                    <div style={{ fontWeight: 600 }}>{s.label}</div>
                    <div className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                      {s.tool}
                    </div>
                  </td>
                  <td className="mono" style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                    {s.expected.map((e) => e.toUpperCase()).join(' / ')}
                  </td>
                  <td>
                    {s.lastResult ? (
                      <span
                        className={
                          s.lastResult.decision === 'veto'
                            ? 'state-tag state-solid'
                            : s.lastResult.decision === 'pause'
                              ? 'state-tag state-outline'
                              : 'state-tag state-muted'
                        }
                      >
                        {s.lastResult.decision.toUpperCase()}
                      </span>
                    ) : (
                      <span style={{ color: 'var(--text-muted)' }}>—</span>
                    )}
                  </td>
                  <td className="mono" style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                    {s.lastResult ? (s.lastResult.matchedRuleId ?? 'default_action') : '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Client-Side Secret & Luhn Card Redaction Tester */}
      <div className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">
              <EyeOff size={16} /> Local Secret &amp; Card Redaction Scanner
            </h2>
            <div style={{ fontSize: 12.5, color: 'var(--text-secondary)', marginTop: 2 }}>
              Runs strictly in browser memory (never transmitted or stored). Card redaction verifies the Luhn checksum before masking.
            </div>
          </div>
          <span className="state-tag state-muted">
            {redactionReport.totalHits} {redactionReport.totalHits === 1 ? 'MATCH' : 'MATCHES'}
          </span>
        </div>

        <div className="split-grid">
          <div>
            <label className="field-label" htmlFor="redaction-input">
              Sample Prompt or Log Text (local only)
            </label>
            <textarea
              id="redaction-input"
              className="textarea-json"
              style={{ minHeight: 150, background: 'var(--bg-canvas)', color: 'var(--text-primary)', borderColor: 'var(--border-strong)' }}
              value={scanText}
              onChange={(e) => setScanText(e.target.value)}
              spellCheck={false}
            />
          </div>
          <div style={{ display: 'grid', gap: 10 }}>
            <div className="field-label">Sanitized Preview</div>
            <pre className="code-block" style={{ minHeight: 112 }}>
              {redactionReport.redacted || '(empty)'}
            </pre>
            {redactionReport.findings.length > 0 ? (
              <div className="meta-line mono" style={{ fontSize: 11.5 }}>
                {redactionReport.findings.map((f, idx) => (
                  <span key={f.label} style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                    {idx > 0 && <span className="meta-sep" aria-hidden="true">·</span>}
                    <CheckCircle2 size={12} /> {f.label}: {f.count}
                  </span>
                ))}
              </div>
            ) : (
              <div className="meta-line" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                No secret patterns or Luhn-valid payment cards detected.
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Safeguards Inventory */}
      <div className="panel-subtle" style={{ display: 'grid', gap: 12 }}>
        <div className="panel-title">
          <ShieldCheck size={16} /> Active Server &amp; Gateway Safeguards
        </div>
        <div className="split-grid" style={{ gap: 14 }}>
          <div style={{ fontSize: 12.5, color: 'var(--text-secondary)', display: 'grid', gap: 6 }}>
            <div><strong style={{ color: 'var(--text-primary)' }}>Atomic verdict state machine:</strong> Terminal shards cannot be overwritten (<code>HTTP 409 Conflict</code>).</div>
            <div><strong style={{ color: 'var(--text-primary)' }}>Bounded parsing &amp; depth guard:</strong> <code>1 MiB</code> JSON body cap (<code>413</code>), <code>256 KiB</code> policy cap, and bounded nesting depth.</div>
            <div><strong style={{ color: 'var(--text-primary)' }}>Static path confinement:</strong> Strict <code>path.sep</code> boundary prevents directory traversal.</div>
          </div>
          <div style={{ fontSize: 12.5, color: 'var(--text-secondary)', display: 'grid', gap: 6 }}>
            <div><strong style={{ color: 'var(--text-primary)' }}>Scoped CORS &amp; rate limiting:</strong> No wildcard <code>*</code> CORS; <code>120 req/min/IP</code> sliding window on API mutations (<code>429</code>).</div>
            <div><strong style={{ color: 'var(--text-primary)' }}>Safe exports &amp; rendering:</strong> Formula-injection-safe CSV exports and safe React text bindings (no raw HTML injection).</div>
            <div><strong style={{ color: 'var(--text-primary)' }}>Honest boundary:</strong> Local hash chains require external WORM anchoring and Ed25519 keys for full production attestation.</div>
          </div>
        </div>
      </div>
    </div>
  );
}
