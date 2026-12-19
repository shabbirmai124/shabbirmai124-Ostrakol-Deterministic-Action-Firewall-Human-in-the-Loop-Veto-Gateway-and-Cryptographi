import { useEffect, useMemo, useState } from 'react';
import { Check, Download, GitCompareArrows, Play, RotateCcw, Shield } from 'lucide-react';
import type { ReplayReport } from '../types.ts';
import { exportReplayDiffCsv } from '../utils/export.ts';

interface ReplayViewProps {
  activeYaml: string;
  defaultYaml: string;
  strictYaml: string;
  entriesCount: number;
  onRunReplay: (policyYaml: string) => Promise<{ report: ReplayReport }>;
  onActivatePolicy: (policyYaml: string) => Promise<void>;
  incomingDraftYaml?: string;
  onConsumeIncomingDraft?: () => void;
}

function decisionTagClass(decision: string): string {
  if (decision === 'veto') return 'state-tag state-solid';
  if (decision === 'pause') return 'state-tag state-outline';
  return 'state-tag state-muted';
}

function parseYamlHeaderMeta(yaml: string): { name: string; defaultAction: string; timeoutMs: string; ruleCount: number } {
  const nameMatch = /^\s*name:\s*["']?([^\s"'\n]+)["']?/m.exec(yaml);
  const defaultMatch = /^\s*default_action:\s*["']?([^\s"'\n]+)["']?/m.exec(yaml);
  const timeoutMatch = /^\s*timeout_ms:\s*(\d+)/m.exec(yaml);
  const ruleMatches = yaml.match(/^\s*-\s+id:/gm);
  return {
    name: nameMatch?.[1] ?? 'candidate-policy',
    defaultAction: (defaultMatch?.[1] ?? 'allow').toUpperCase(),
    timeoutMs: timeoutMatch?.[1] ? `${Math.round(Number(timeoutMatch[1]) / 1000)}s` : '—',
    ruleCount: ruleMatches?.length ?? 0,
  };
}

export function ReplayView({
  activeYaml,
  defaultYaml,
  strictYaml,
  entriesCount,
  onRunReplay,
  onActivatePolicy,
  incomingDraftYaml,
  onConsumeIncomingDraft,
}: ReplayViewProps) {
  const [yamlText, setYamlText] = useState(incomingDraftYaml || strictYaml || activeYaml);
  const [lastRunYaml, setLastRunYaml] = useState<string | null>(null);
  const [report, setReport] = useState<ReplayReport | null>(null);
  const [diffFilter, setDiffFilter] = useState<'all' | 'drifted' | 'unchanged'>('all');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [activatedToast, setActivatedToast] = useState(false);

  useEffect(() => {
    if (incomingDraftYaml) {
      setYamlText(incomingDraftYaml);
      setError(null);
      onConsumeIncomingDraft?.();
    }
  }, [incomingDraftYaml, onConsumeIncomingDraft]);

  useEffect(() => {
    if (!yamlText && strictYaml) {
      setYamlText(strictYaml);
    }
  }, [strictYaml, yamlText]);

  const yamlMeta = useMemo(() => parseYamlHeaderMeta(yamlText), [yamlText]);
  const draftDirty = lastRunYaml !== null && lastRunYaml !== yamlText;

  const filteredItems = useMemo(() => {
    if (!report) return [];
    if (diffFilter === 'drifted') return report.items.filter((i) => i.drifted);
    if (diffFilter === 'unchanged') return report.items.filter((i) => !i.drifted);
    return report.items;
  }, [report, diffFilter]);

  const runReplay = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await onRunReplay(yamlText);
      setReport(res.report);
      setLastRunYaml(yamlText);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const activate = async () => {
    setBusy(true);
    setError(null);
    try {
      await onActivatePolicy(yamlText);
      setActivatedToast(true);
      window.setTimeout(() => setActivatedToast(false), 2500);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const loadPreset = (yaml: string) => {
    setYamlText(yaml);
    setError(null);
  };

  return (
    <div style={{ display: 'grid', gap: 20 }}>
      <div className="kpi-grid" style={{ marginBottom: 0 }}>
        <div className="kpi-cell">
          <div className="kpi-label">Candidate Policy</div>
          <div className="kpi-value" style={{ fontSize: 18, paddingTop: 4 }}>
            {yamlMeta.name}
          </div>
          <div className="kpi-meta">Target simulation spec</div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Candidate Rules</div>
          <div className="kpi-value">{yamlMeta.ruleCount}</div>
          <div className="kpi-meta">Deterministic matchers</div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Default Fallback</div>
          <div className="kpi-value" style={{ fontSize: 18, paddingTop: 4 }}>
            {yamlMeta.defaultAction}
          </div>
          <div className="kpi-meta">Timeout: {yamlMeta.timeoutMs}</div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Ledger Scope</div>
          <div className="kpi-value">{entriesCount}</div>
          <div className="kpi-meta">Historical Colophon entries</div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">
            <GitCompareArrows size={17} /> Deterministic Policy Replay Simulator
          </h2>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button className="btn btn-sm" onClick={() => loadPreset(strictYaml)}>
              Load strict.yaml
            </button>
            <button className="btn btn-sm" onClick={() => loadPreset(defaultYaml)}>
              Load default.yaml
            </button>
            {activeYaml && (
              <button className="btn btn-sm" onClick={() => loadPreset(activeYaml)}>
                <RotateCcw size={13} /> Active Policy
              </button>
            )}
            <button className="btn btn-sm btn-outline-strong" disabled={busy || !yamlText.trim()} onClick={() => void activate()}>
              {activatedToast ? <Check size={13} /> : <Shield size={13} />}
              {activatedToast ? 'Policy Activated' : 'Set as Live Gate Policy'}
            </button>
            <button className="btn btn-primary btn-sm" disabled={busy || !yamlText.trim()} onClick={() => void runReplay()}>
              <Play size={13} /> {busy ? 'Simulating...' : 'Run Replay Simulation'}
            </button>
          </div>
        </div>

        <p style={{ margin: '0 0 12px', fontSize: 13, color: 'var(--text-secondary)' }}>
          Equivalent to <code>ostrakol replay --policy ./strict.yaml</code>. Evaluates every historical tool call
          in the SHA-256 Colophon ledger against the candidate policy below without triggering side effects.
          {draftDirty && (
            <span className="mono" style={{ marginLeft: 8, color: 'var(--text-primary)', fontWeight: 600 }}>
              (Draft edited — re-run to refresh diff)
            </span>
          )}
        </p>

        <textarea
          className="textarea-yaml"
          value={yamlText}
          onChange={(e) => setYamlText(e.target.value)}
          spellCheck={false}
          aria-label="Candidate policy YAML"
        />

        {error && (
          <div className="alert-box" style={{ marginTop: 12 }}>
            {error}
          </div>
        )}
      </div>

      {report && (
        <div style={{ display: 'grid', gap: 20 }}>
          <div className="kpi-grid" style={{ marginBottom: 0 }}>
            <div className="kpi-cell">
              <div className="kpi-label">Calls Replayed</div>
              <div className="kpi-value">{report.totalToolCalls}</div>
              <div className="kpi-meta">{report.unchangedCount} unchanged</div>
            </div>
            <div className="kpi-cell">
              <div className="kpi-label">Policy Drift Detected</div>
              <div className="kpi-value">{report.driftedCount}</div>
              <div className="kpi-meta">Decision changed</div>
            </div>
            <div className="kpi-cell">
              <div className="kpi-label">Newly Vetoed</div>
              <div className="kpi-value">+{report.newlyVetoed}</div>
              <div className="kpi-meta">Tighter blocks</div>
            </div>
            <div className="kpi-cell">
              <div className="kpi-label">Newly Paused</div>
              <div className="kpi-value">+{report.newlyPaused}</div>
              <div className="kpi-meta">+{report.newlyAllowed} newly allowed</div>
            </div>
          </div>

          <div className="panel">
            <div className="panel-header">
              <div>
                <h3 className="panel-title">
                  Replay Diff — <span className="mono">{report.policyName}</span>
                </h3>
                <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 2 }}>
                  policyHash: {report.policyHash.slice(0, 20)}…
                </div>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                <button
                  className="btn btn-sm"
                  disabled={report.items.length === 0}
                  onClick={() => exportReplayDiffCsv(report)}
                >
                  <Download size={13} /> Export Diff CSV
                </button>
                <div className="segmented" role="tablist" aria-label="Filter replay diff">
                  {(
                    [
                      ['all', `All (${report.items.length})`],
                      ['drifted', `Drifted (${report.driftedCount})`],
                      ['unchanged', `Unchanged (${report.unchangedCount})`],
                    ] as const
                  ).map(([key, label]) => (
                    <button
                      key={key}
                      className={`segmented-btn ${diffFilter === key ? 'active' : ''}`}
                      onClick={() => setDiffFilter(key)}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {Object.keys(report.transitions).length > 0 && (
              <div className="transition-strip" aria-label="Decision transition summary">
                {Object.entries(report.transitions)
                  .sort((a, b) => b[1] - a[1])
                  .map(([key, count]) => (
                    <div key={key} className="transition-chip">
                      <span className="mono">{key}</span>
                      <strong className="mono">{count}</strong>
                    </div>
                  ))}
              </div>
            )}

            {filteredItems.length === 0 ? (
              <p style={{ color: 'var(--text-muted)', margin: 0, fontSize: 13 }}>
                {report.items.length === 0
                  ? 'No recorded tool calls found in the Colophon ledger yet. Launch the live agent scenario first.'
                  : 'No replay entries match the selected filter.'}
              </p>
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Seq</th>
                      <th>Tool</th>
                      <th>Transition</th>
                      <th>Matched Rule</th>
                      <th>Explanation</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredItems.map((item) => (
                      <tr key={item.seq}>
                        <td className="mono">#{item.seq}</td>
                        <td className="mono" style={{ fontWeight: 600 }}>
                          {item.tool}
                        </td>
                        <td>
                          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6, whiteSpace: 'nowrap' }}>
                            <span className={decisionTagClass(item.originalDecision)}>
                              {item.originalDecision.toUpperCase()}
                            </span>
                            <span style={{ color: 'var(--text-muted)' }}>→</span>
                            <span className={decisionTagClass(item.replayedDecision)}>
                              {item.replayedDecision.toUpperCase()}
                            </span>
                            {item.drifted && (
                              <span className="state-tag state-solid">
                                DRIFT
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="mono" style={{ fontSize: 12 }}>
                          {item.replayedRuleId ?? 'default_action'}
                        </td>
                        <td style={{ color: 'var(--text-secondary)' }}>{item.replayedReason}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
