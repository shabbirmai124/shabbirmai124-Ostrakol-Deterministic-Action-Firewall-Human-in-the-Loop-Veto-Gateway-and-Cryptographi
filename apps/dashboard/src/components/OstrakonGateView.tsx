import { Fragment, useEffect, useState } from 'react';
import {
  Check,
  ChevronDown,
  ChevronRight,
  Clock,
  Play,
  Search,
  Send,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import type { TabId } from '../App.tsx';
import type { HealthInfo, OstrakonShard, ProposeEvaluationResult, ShardStatus } from '../types.ts';

interface OstrakonGateViewProps {
  shards: OstrakonShard[];
  health: HealthInfo | null;
  onVerdict: (shardId: string, verdict: 'approved' | 'vetoed', reviewer: string, reason: string) => Promise<void>;
  onLaunchDemo: () => Promise<void>;
  onProposeTool: (input: {
    tool: string;
    agentId: string;
    args: Record<string, unknown>;
  }) => Promise<ProposeEvaluationResult>;
  onNavigateTab: (tab: TabId) => void;
  demoRunning: boolean;
}

const TOOL_PRESETS: Array<{
  id: string;
  label: string;
  tool: string;
  agentId: string;
  args: Record<string, unknown>;
}> = [
  {
    id: 'refund-pause',
    label: 'High-Value Refund (Pause)',
    tool: 'stripe.refund',
    agentId: 'billing-ops-agent',
    args: { amount: 2450, currency: 'USD', customer: 'acme-enterprise', invoice: 'inv_9014' },
  },
  {
    id: 'sql-veto',
    label: 'SQL DROP TABLE (Pause)',
    tool: 'sql.query',
    agentId: 'autonomous-dba-agent',
    args: { database: 'prod_core', query: 'DROP TABLE legacy_sessions;' },
  },
  {
    id: 'secret-veto',
    label: 'Read .env Secret (Veto)',
    tool: 'fs.readFile',
    agentId: 'ci-triage-agent',
    args: { path: 'services/checkout/.env.production' },
  },
  {
    id: 'metrics-allow',
    label: 'Read Metrics (Allow)',
    tool: 'metrics.read',
    agentId: 'sre-observer',
    args: { service: 'checkout-api', window: '15m', region: 'us-east-1' },
  },
];

function ShardCountdown({ expiresAt, timeoutMs }: { expiresAt: string; timeoutMs: number }) {
  const [remainingMs, setRemainingMs] = useState(() => Math.max(0, new Date(expiresAt).getTime() - Date.now()));

  useEffect(() => {
    const timer = setInterval(() => {
      setRemainingMs(Math.max(0, new Date(expiresAt).getTime() - Date.now()));
    }, 250);
    return () => clearInterval(timer);
  }, [expiresAt]);

  const pct = Math.max(0, Math.min(100, (remainingMs / Math.max(1, timeoutMs)) * 100));
  const seconds = Math.ceil(remainingMs / 1000);

  return (
    <div style={{ display: 'grid', gap: 6 }}>
      <div className="meta-line" style={{ justifyContent: 'space-between', fontSize: 12 }}>
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
          <Clock size={12} /> Fail-closed timeout
        </span>
        <span className="mono">{seconds}s until auto-veto</span>
      </div>
      <div className="progress-track">
        <div className="progress-fill" style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

function PendingShardCard({
  shard,
  onVerdict,
}: {
  shard: OstrakonShard;
  onVerdict: (shardId: string, verdict: 'approved' | 'vetoed', reviewer: string, reason: string) => Promise<void>;
}) {
  const [reviewer, setReviewer] = useState('security-lead@ostrakol');
  const [reason, setReason] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [verdictError, setVerdictError] = useState<string | null>(null);

  const submit = async (verdict: 'approved' | 'vetoed') => {
    setSubmitting(true);
    setVerdictError(null);
    try {
      await onVerdict(
        shard.id,
        verdict,
        reviewer.trim() || 'security-lead@ostrakol',
        reason.trim() || (verdict === 'approved' ? 'Approved via Ostrakon Gate UI' : 'Vetoed via Ostrakon Gate UI'),
      );
    } catch (err) {
      setVerdictError(err instanceof Error ? err.message : 'Unable to submit verdict');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="shard-card">
      <div className="shard-header">
        <div style={{ display: 'grid', gap: 6 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <span className="shard-tool">{shard.tool}</span>
            <span className="state-tag state-solid">PAUSED · {shard.severity.toUpperCase()}</span>
          </div>
          <div className="meta-line">
            <span>Agent {shard.agentId}</span>
            <span className="meta-sep" aria-hidden="true">·</span>
            <span className="mono">Run {shard.runId}</span>
            <span className="meta-sep" aria-hidden="true">·</span>
            <span className="mono">Rule {shard.ruleId ?? 'default_action'}</span>
          </div>
        </div>
        <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
          {shard.id}
        </div>
      </div>

      <p className="shard-reason">{shard.reason}</p>

      <div style={{ display: 'grid', gap: 10, marginBottom: 16 }}>
        <pre className="code-block">{JSON.stringify(shard.args, null, 2)}</pre>
        <div className="meta-line" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
          <span>Args SHA-256:</span>
          <code style={{ color: 'var(--text-primary)' }}>{shard.argsHash.slice(0, 24)}…</code>
          {shard.matchedConditions.map((c, idx) => (
            <span key={idx} className="mono">
              · {c}
            </span>
          ))}
        </div>
      </div>

      <ShardCountdown expiresAt={shard.expiresAt} timeoutMs={shard.timeoutMs} />

      <div className="shard-actions">
        <input
          className="input"
          value={reviewer}
          onChange={(e) => setReviewer(e.target.value)}
          placeholder="Reviewer identity"
          aria-label="Reviewer identity"
        />
        <input
          className="input"
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          placeholder="Veto or approval rationale (recorded in SHA-256 Colophon)"
          aria-label="Verdict rationale"
        />
        <div style={{ display: 'flex', gap: 8 }}>
          <button className="btn btn-outline-strong" disabled={submitting} onClick={() => void submit('vetoed')}>
            <X size={14} /> Veto &amp; Halt
          </button>
          <button className="btn btn-primary" disabled={submitting} onClick={() => void submit('approved')}>
            <Check size={14} /> Approve &amp; Execute
          </button>
        </div>
      </div>

      {verdictError && (
        <div className="alert-box" style={{ marginTop: 12, fontSize: 13 }}>
          <strong>Verdict rejected:</strong> {verdictError}
        </div>
      )}
    </div>
  );
}

function statusTagClass(status: ShardStatus): string {
  if (status === 'approved') return 'state-tag state-solid';
  if (status === 'vetoed' || status === 'timed_out') return 'state-tag state-outline';
  return 'state-tag state-muted';
}

function decisionTagClass(decision: string): string {
  if (decision === 'veto') return 'state-tag state-solid';
  if (decision === 'pause') return 'state-tag state-outline';
  return 'state-tag state-muted';
}

export function OstrakonGateView({
  shards,
  health,
  onVerdict,
  onLaunchDemo,
  onProposeTool,
  onNavigateTab,
  demoRunning,
}: OstrakonGateViewProps) {
  const [historyFilter, setHistoryFilter] = useState<'all' | 'approved' | 'vetoed' | 'timed_out'>('all');
  const [historySearch, setHistorySearch] = useState('');
  const [expandedShardId, setExpandedShardId] = useState<string | null>(null);
  const [confirmVetoAll, setConfirmVetoAll] = useState(false);
  const [vetoAllBusy, setVetoAllBusy] = useState(false);
  const [vetoAllError, setVetoAllError] = useState<string | null>(null);

  // Interactive Policy Firewall Sandbox state
  const [toolName, setToolName] = useState('stripe.refund');
  const [agentId, setAgentId] = useState('billing-ops-agent');
  const [argsJson, setArgsJson] = useState(
    JSON.stringify({ amount: 2450, currency: 'USD', customer: 'acme-enterprise', invoice: 'inv_9014' }, null, 2),
  );
  const [sandboxBusy, setSandboxBusy] = useState(false);
  const [sandboxError, setSandboxError] = useState<string | null>(null);
  const [lastEval, setLastEval] = useState<ProposeEvaluationResult | null>(null);

  const pending = shards.filter((s) => s.status === 'pending');
  const history = shards.filter((s) => s.status !== 'pending');
  const filteredHistory = history.filter((s) => {
    if (historyFilter !== 'all' && s.status !== historyFilter) return false;
    const q = historySearch.trim().toLowerCase();
    if (!q) return true;
    return (
      s.tool.toLowerCase().includes(q) ||
      s.agentId.toLowerCase().includes(q) ||
      s.runId.toLowerCase().includes(q) ||
      (s.ruleId ?? '').toLowerCase().includes(q) ||
      (s.reviewer ?? '').toLowerCase().includes(q) ||
      (s.verdictReason ?? s.reason).toLowerCase().includes(q)
    );
  });

  const handleVetoAll = async () => {
    setVetoAllBusy(true);
    setVetoAllError(null);
    try {
      for (const s of pending) {
        await onVerdict(s.id, 'vetoed', 'security-lead@ostrakol', 'Batch emergency veto via Ostrakon Gate');
      }
      setConfirmVetoAll(false);
    } catch (err) {
      setVetoAllError(err instanceof Error ? err.message : 'Batch veto failed');
    } finally {
      setVetoAllBusy(false);
    }
  };

  const applyPreset = (presetId: string) => {
    const preset = TOOL_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    setToolName(preset.tool);
    setAgentId(preset.agentId);
    setArgsJson(JSON.stringify(preset.args, null, 2));
    setSandboxError(null);
  };

  const handleSubmitProposal = async () => {
    setSandboxError(null);
    let parsedArgs: Record<string, unknown> = {};
    try {
      const raw = argsJson.trim() ? JSON.parse(argsJson) : {};
      if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
        throw new Error('Arguments must be a valid JSON object');
      }
      parsedArgs = raw as Record<string, unknown>;
    } catch (err) {
      setSandboxError(err instanceof Error ? err.message : 'Invalid JSON arguments');
      return;
    }

    setSandboxBusy(true);
    try {
      const result = await onProposeTool({
        tool: toolName,
        agentId,
        args: parsedArgs,
      });
      setLastEval(result);
    } catch (err) {
      setSandboxError(err instanceof Error ? err.message : 'Proposal evaluation failed');
    } finally {
      setSandboxBusy(false);
    }
  };

  return (
    <div style={{ display: 'grid', gap: 24 }}>
      {/* Executive Front Hero with Architectural Visual */}
      <section className="front-hero" aria-label="Ostrakol Firewall Overview">
        <div className="front-hero-copy">
          <div className="eyebrow">Deterministic Action Firewall &amp; Audit Plane</div>
          <h2 className="front-hero-title">
            Intercept Autonomous Tool Execution Before Side Effects Occur
          </h2>
          <p className="front-hero-desc">
            Every agent tool call is evaluated deterministically against active YAML policies, paused at the Ostrakon
            human veto gate when high-risk conditions trigger, and sealed in an append-only SHA-256 Colophon ledger.
          </p>
          {health && (
            <div className="meta-line mono" style={{ fontSize: 12 }}>
              <span>Policy {health.policy.name}</span>
              <span className="meta-sep" aria-hidden="true">·</span>
              <span>{health.policy.ruleCount} rules</span>
              <span className="meta-sep" aria-hidden="true">·</span>
              <span>Default {health.policy.defaultAction.toUpperCase()}</span>
              <span className="meta-sep" aria-hidden="true">·</span>
              <span>{health.verification.totalEntries} audit entries</span>
            </div>
          )}
          <div className="front-hero-actions">
            <button className="btn btn-primary" disabled={demoRunning} onClick={() => void onLaunchDemo()}>
              <Play size={14} /> {demoRunning ? 'Scenario Running...' : 'Launch Live Agent Scenario'}
            </button>
            <button className="btn" onClick={() => onNavigateTab('analytics')}>
              Governance Analytics
            </button>
            <button className="btn" onClick={() => onNavigateTab('compliance')}>
              Assurance Pack
            </button>
          </div>
        </div>
        <div className="front-hero-media">
          <img
            src="/ostrakol-banner.jpg"
            alt="Ostrakol deterministic gate architectural blueprint"
            referrerPolicy="no-referrer"
          />
        </div>
      </section>

      {/* Live Gate KPI Strip */}
      <div className="kpi-grid" style={{ marginBottom: 0 }}>
        <div className="kpi-cell">
          <div className="kpi-label">Awaiting Verdict</div>
          <div className="kpi-value">{pending.length}</div>
          <div className="kpi-meta">Paused at gate</div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Approved</div>
          <div className="kpi-value">{history.filter((s) => s.status === 'approved').length}</div>
          <div className="kpi-meta">Authorized by reviewer</div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Vetoed</div>
          <div className="kpi-value">{history.filter((s) => s.status === 'vetoed').length}</div>
          <div className="kpi-meta">Halted prior to execution</div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Timed Out</div>
          <div className="kpi-value">{history.filter((s) => s.status === 'timed_out').length}</div>
          <div className="kpi-meta">Fail-closed auto-veto</div>
        </div>
      </div>

      {/* Pending Shards Queue */}
      {pending.length > 0 ? (
        <div style={{ display: 'grid', gap: 14 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
            <h2 className="panel-title">
              <ShieldAlert size={16} /> Active Shards Requiring Human Decision ({pending.length})
            </h2>
            {pending.length > 1 && (
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                {confirmVetoAll ? (
                  <>
                    <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                      Halt all {pending.length} pending actions?
                    </span>
                    <button
                      className="btn btn-sm btn-primary"
                      disabled={vetoAllBusy}
                      onClick={() => void handleVetoAll()}
                    >
                      {vetoAllBusy ? 'Halting...' : 'Confirm Veto All'}
                    </button>
                    <button
                      className="btn btn-sm"
                      disabled={vetoAllBusy}
                      onClick={() => setConfirmVetoAll(false)}
                    >
                      Cancel
                    </button>
                  </>
                ) : (
                  <button className="btn btn-sm btn-outline-strong" onClick={() => setConfirmVetoAll(true)}>
                    <X size={13} /> Emergency Veto All ({pending.length})
                  </button>
                )}
              </div>
            )}
          </div>
          {vetoAllError && <div className="alert-box">{vetoAllError}</div>}
          <div className="shard-grid">
            {pending.map((shard) => (
              <PendingShardCard key={shard.id} shard={shard} onVerdict={onVerdict} />
            ))}
          </div>
        </div>
      ) : (
        <div
          className="panel-subtle"
          style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 16, flexWrap: 'wrap' }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <div className="empty-icon" style={{ marginBottom: 0 }}>
              <ShieldCheck size={18} />
            </div>
            <div>
              <div style={{ fontFamily: 'var(--font-display)', fontWeight: 700, fontSize: 14.5 }}>
                Ostrakon Gate Queue Clear
              </div>
              <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
                All pending approvals are resolved. Submit a custom proposal below or launch the live agent scenario to pause a high-risk call.
              </div>
            </div>
          </div>
          <span className="state-tag state-muted">FAIL-CLOSED GUARD ACTIVE</span>
        </div>
      )}

      {/* Interactive Policy Firewall Sandbox */}
      <div className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">
              <Terminal size={16} /> Live Firewall Proposal Sandbox
            </h2>
          </div>
          <div className="preset-row">
            {TOOL_PRESETS.map((preset) => (
              <button key={preset.id} className="btn btn-sm" onClick={() => applyPreset(preset.id)}>
                {preset.label}
              </button>
            ))}
          </div>
        </div>

        <div className="propose-grid">
          <div style={{ display: 'grid', gap: 12 }}>
            <div>
              <label className="field-label" htmlFor="sandbox-tool">
                Tool Identifier
              </label>
              <input
                id="sandbox-tool"
                className="input mono"
                value={toolName}
                onChange={(e) => setToolName(e.target.value)}
                placeholder="e.g. stripe.refund, sql.query, fs.readFile"
              />
            </div>
            <div>
              <label className="field-label" htmlFor="sandbox-agent">
                Agent Identity
              </label>
              <input
                id="sandbox-agent"
                className="input mono"
                value={agentId}
                onChange={(e) => setAgentId(e.target.value)}
                placeholder="e.g. billing-ops-agent"
              />
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <button
                className="btn btn-primary"
                disabled={sandboxBusy || !toolName.trim()}
                onClick={() => void handleSubmitProposal()}
              >
                <Send size={14} /> {sandboxBusy ? 'Evaluating...' : 'Evaluate Through Firewall'}
              </button>
              <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                Evaluates live policy &amp; logs to Colophon
              </span>
            </div>
          </div>

          <div style={{ display: 'grid', gap: 10 }}>
            <div>
              <label className="field-label" htmlFor="sandbox-args">
                Canonical Arguments (JSON)
              </label>
              <textarea
                id="sandbox-args"
                className="textarea-json"
                value={argsJson}
                onChange={(e) => setArgsJson(e.target.value)}
                spellCheck={false}
              />
            </div>

            {sandboxError && <div className="alert-box">{sandboxError}</div>}

            {lastEval && (
              <div className="panel-subtle" style={{ padding: '14px 16px', display: 'grid', gap: 8 }}>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span className={decisionTagClass(lastEval.decision)}>{lastEval.decision.toUpperCase()}</span>
                    <span className="mono" style={{ fontSize: 12, fontWeight: 600 }}>
                      {lastEval.matchedRuleId ?? 'default_action'}
                    </span>
                  </div>
                  <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                    {lastEval.runId} · {lastEval.severity.toUpperCase()}
                  </span>
                </div>
                <div style={{ fontSize: 13, color: 'var(--text-primary)' }}>{lastEval.reason}</div>
                {lastEval.matchedConditions.length > 0 && (
                  <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                    Matched: {lastEval.matchedConditions.join(' · ')}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Adjudication History */}
      {history.length > 0 && (
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Adjudication History</h2>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <Search size={14} color="var(--text-muted)" />
                <input
                  className="input"
                  style={{ width: 210, minHeight: 34, padding: '6px 10px' }}
                  value={historySearch}
                  onChange={(e) => setHistorySearch(e.target.value)}
                  placeholder="Search tool, agent, rule..."
                  aria-label="Search adjudication history"
                />
              </div>
              <div className="segmented" role="tablist" aria-label="Filter adjudication history">
                {(
                  [
                    ['all', `All (${history.length})`],
                    ['approved', 'Approved'],
                    ['vetoed', 'Vetoed'],
                    ['timed_out', 'Timed Out'],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    className={`segmented-btn ${historyFilter === key ? 'active' : ''}`}
                    onClick={() => setHistoryFilter(key)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {filteredHistory.length === 0 ? (
            <p style={{ margin: 0, color: 'var(--text-muted)', fontSize: 13 }}>
              No adjudicated shards match the selected filter.
            </p>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Status</th>
                    <th>Tool</th>
                    <th>Agent / Run</th>
                    <th>Rule</th>
                    <th>Reviewer</th>
                    <th>Rationale</th>
                    <th style={{ width: 44 }} aria-label="Expand details" />
                  </tr>
                </thead>
                <tbody>
                  {filteredHistory.map((s) => {
                    const isOpen = expandedShardId === s.id;
                    return (
                      <Fragment key={s.id}>
                        <tr
                          className="clickable-row"
                          onClick={() => setExpandedShardId(isOpen ? null : s.id)}
                        >
                          <td>
                            <span className={statusTagClass(s.status)}>{s.status.toUpperCase()}</span>
                          </td>
                          <td className="mono" style={{ fontWeight: 600 }}>
                            {s.tool}
                          </td>
                          <td>
                            <div>{s.agentId}</div>
                            <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                              {s.runId}
                            </div>
                          </td>
                          <td className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                            {s.ruleId ?? 'default'}
                          </td>
                          <td>
                            <div style={{ color: 'var(--text-secondary)' }}>{s.reviewer ?? '—'}</div>
                            {s.resolvedAt && (
                              <div className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                                {new Date(s.resolvedAt).toLocaleTimeString()}
                              </div>
                            )}
                          </td>
                          <td style={{ color: 'var(--text-secondary)' }}>{s.verdictReason || s.reason}</td>
                          <td style={{ color: 'var(--text-muted)' }}>
                            {isOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                          </td>
                        </tr>
                        {isOpen && (
                          <tr className="expanded-row">
                            <td colSpan={7}>
                              <div style={{ display: 'grid', gap: 10 }}>
                                <div className="meta-line mono" style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                                  <span>Shard {s.id}</span>
                                  <span className="meta-sep" aria-hidden="true">·</span>
                                  <span>Args SHA-256: {s.argsHash.slice(0, 24)}…</span>
                                  <span className="meta-sep" aria-hidden="true">·</span>
                                  <span>Created: {s.createdAt}</span>
                                  {s.resolvedAt && (
                                    <>
                                      <span className="meta-sep" aria-hidden="true">·</span>
                                      <span>Resolved: {s.resolvedAt}</span>
                                    </>
                                  )}
                                </div>
                                <pre className="code-block">{JSON.stringify(s.args, null, 2)}</pre>
                              </div>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
