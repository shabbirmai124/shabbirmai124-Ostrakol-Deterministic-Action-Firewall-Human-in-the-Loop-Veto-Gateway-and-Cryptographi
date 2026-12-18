import { useEffect, useState } from 'react';
import { Check, GitCompareArrows, Play, Shield } from 'lucide-react';
import type { ReplayReport } from '../types.ts';

interface ReplayViewProps {
  activeYaml: string;
  defaultYaml: string;
  strictYaml: string;
  onRunReplay: (policyYaml: string) => Promise<{ report: ReplayReport }>;
  onActivatePolicy: (policyYaml: string) => Promise<void>;
}

export function ReplayView({
  activeYaml,
  defaultYaml,
  strictYaml,
  onRunReplay,
  onActivatePolicy,
}: ReplayViewProps) {
  const [yamlText, setYamlText] = useState(strictYaml || activeYaml);
  const [report, setReport] = useState<ReplayReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [activatedToast, setActivatedToast] = useState(false);

  useEffect(() => {
    if (!yamlText && strictYaml) {
      setYamlText(strictYaml);
    }
  }, [strictYaml, yamlText]);

  const runReplay = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await onRunReplay(yamlText);
      setReport(res.report);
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
      setTimeout(() => setActivatedToast(false), 2500);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div style={{ display: 'grid', gap: 18 }}>
      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">
            <GitCompareArrows size={18} color="var(--ostrakon)" /> Deterministic Policy Replay Simulator
          </h2>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button className="btn btn-sm" onClick={() => setYamlText(strictYaml)}>
              Load strict.yaml
            </button>
            <button className="btn btn-sm" onClick={() => setYamlText(defaultYaml)}>
              Load default.yaml
            </button>
            <button className="btn btn-sm" disabled={busy} onClick={() => void activate()}>
              {activatedToast ? <Check size={13} color="var(--emerald)" /> : <Shield size={13} />}
              {activatedToast ? 'Policy Activated' : 'Set as Live Gate Policy'}
            </button>
            <button className="btn btn-primary btn-sm" disabled={busy} onClick={() => void runReplay()}>
              <Play size={13} /> Run Replay Simulation
            </button>
          </div>
        </div>

        <p style={{ margin: '0 0 12px', fontSize: 12.5, color: 'var(--text-secondary)' }}>
          Equivalent to <code>ostrakol replay --policy ./strict.yaml</code>. Evaluates every historical tool call
          in the SHA-256 Colophon ledger against the candidate policy below without triggering side effects.
        </p>

        <textarea
          className="textarea-yaml"
          value={yamlText}
          onChange={(e) => setYamlText(e.target.value)}
          spellCheck={false}
        />

        {error && (
          <div className="code-block" style={{ marginTop: 12, borderColor: 'rgba(239, 68, 68, 0.5)', color: '#fca5a5' }}>
            {error}
          </div>
        )}
      </div>

      {report && (
        <div style={{ display: 'grid', gap: 16 }}>
          <div className="kpi-grid">
            <div className="kpi-card">
              <div className="kpi-label">Calls Replayed</div>
              <div className="kpi-value">{report.totalToolCalls}</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Policy Drift Detected</div>
              <div className="kpi-value" style={{ color: report.driftedCount > 0 ? 'var(--amber)' : 'var(--emerald)' }}>
                {report.driftedCount}
              </div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Newly Vetoed</div>
              <div className="kpi-value" style={{ color: 'var(--crimson)' }}>
                +{report.newlyVetoed}
              </div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Newly Paused</div>
              <div className="kpi-value" style={{ color: 'var(--ostrakon)' }}>
                +{report.newlyPaused}
              </div>
            </div>
          </div>

          <div className="panel">
            <div className="panel-header">
              <h3 className="panel-title">
                Replay Diff — <span className="mono">{report.policyName}</span>
              </h3>
              <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                policyHash: {report.policyHash.slice(0, 18)}…
              </span>
            </div>

            {report.items.length === 0 ? (
              <p style={{ color: 'var(--text-muted)', margin: 0 }}>
                No recorded tool calls found in the Colophon ledger yet. Launch the live agent scenario first!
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
                    {report.items.map((item) => (
                      <tr key={item.seq}>
                        <td className="mono">#{item.seq}</td>
                        <td className="mono" style={{ fontWeight: 600 }}>
                          {item.tool}
                        </td>
                        <td>
                          <span className={`badge badge-${item.originalDecision}`}>{item.originalDecision}</span>
                          <span style={{ margin: '0 6px', color: 'var(--text-muted)' }}>→</span>
                          <span className={`badge badge-${item.replayedDecision}`}>{item.replayedDecision}</span>
                          {item.drifted && (
                            <span className="badge badge-high" style={{ marginLeft: 8 }}>
                              DRIFT
                            </span>
                          )}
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
