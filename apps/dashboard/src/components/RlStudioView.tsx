import { useMemo, useState } from 'react';
import {
  ArrowRight,
  BrainCircuit,
  Play,
  RotateCcw,
  ShieldCheck,
  SlidersHorizontal,
} from 'lucide-react';
import type { ColophonEntry, OstrakonShard, PolicyDocument } from '../types.ts';
import {
  buildCandidateYamlFromRl,
  DEFAULT_HYPERPARAMS,
  DEFAULT_REWARD_WEIGHTS,
  trainOfflineQAgent,
  type EpisodeMetric,
  type RlAction,
  type RlHyperparams,
  type RewardWeights,
} from '../utils/rlEngine.ts';

interface RlStudioViewProps {
  entries: ColophonEntry[];
  shards: OstrakonShard[];
  policy: PolicyDocument | null;
  activeYaml: string;
  onSendDraftToReplay: (yaml: string) => void;
}

function actionTagClass(action: RlAction): string {
  if (action === 'veto') return 'state-tag state-solid';
  if (action === 'pause') return 'state-tag state-outline';
  return 'state-tag state-muted';
}

function statusTagClass(status: 'ALIGNED' | 'TIGHTEN' | 'REVIEW'): string {
  if (status === 'TIGHTEN') return 'state-tag state-solid';
  if (status === 'REVIEW') return 'state-tag state-outline';
  return 'state-tag state-muted';
}

function SvgLineChart({
  data,
  series,
  width = 520,
  height = 176,
  formatY = (v: number) => v.toFixed(1),
  ariaLabel,
}: {
  data: EpisodeMetric[];
  series: Array<{
    key: keyof EpisodeMetric;
    label: string;
    stroke: string;
    strokeWidth: number;
    dash?: string;
  }>;
  width?: number;
  height?: number;
  formatY?: (v: number) => string;
  ariaLabel: string;
}) {
  const padL = 42;
  const padR = 14;
  const padT = 14;
  const padB = 26;
  const innerW = width - padL - padR;
  const innerH = height - padT - padB;

  const allVals = series.flatMap((s) => data.map((d) => Number(d[s.key])));
  const minVal = allVals.length ? Math.min(...allVals) : 0;
  const maxVal = allVals.length ? Math.max(...allVals) : 1;
  const span = maxVal - minVal || 1;
  const yMin = minVal - span * 0.08;
  const yMax = maxVal + span * 0.08;
  const ySpan = yMax - yMin || 1;

  const xOf = (idx: number) =>
    data.length <= 1 ? padL + innerW / 2 : padL + (idx / (data.length - 1)) * innerW;
  const yOf = (val: number) => padT + innerH - ((val - yMin) / ySpan) * innerH;

  const gridTicks = [yMin, (yMin + yMax) / 2, yMax];

  return (
    <div style={{ display: 'grid', gap: 10 }}>
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="rl-svg-chart"
        role="img"
        aria-label={ariaLabel}
      >
        {gridTicks.map((t, i) => {
          const y = yOf(t);
          return (
            <g key={i}>
              <line x1={padL} y1={y} x2={width - padR} y2={y} stroke="#e4e4e7" strokeWidth="1" />
              <text
                x={padL - 8}
                y={y + 3.5}
                textAnchor="end"
                fontSize="10"
                fill="#71717a"
                fontFamily="JetBrains Mono, monospace"
              >
                {formatY(t)}
              </text>
            </g>
          );
        })}

        {series.map((s) => {
          const path = data
            .map((d, i) => `${i === 0 ? 'M' : 'L'} ${xOf(i).toFixed(1)} ${yOf(Number(d[s.key])).toFixed(1)}`)
            .join(' ');
          return (
            <path
              key={String(s.key)}
              d={path}
              fill="none"
              stroke={s.stroke}
              strokeWidth={s.strokeWidth}
              strokeDasharray={s.dash}
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          );
        })}

        {data.length > 0 && (
          <>
            <text
              x={padL}
              y={height - 6}
              fontSize="10"
              fill="#71717a"
              fontFamily="JetBrains Mono, monospace"
            >
              Ep {data[0].episode}
            </text>
            <text
              x={width - padR}
              y={height - 6}
              textAnchor="end"
              fontSize="10"
              fill="#71717a"
              fontFamily="JetBrains Mono, monospace"
            >
              Ep {data[data.length - 1].episode}
            </text>
          </>
        )}
      </svg>

      <div className="meta-line" style={{ fontSize: 11.5 }}>
        {series.map((s, idx) => (
          <span key={String(s.key)} style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            {idx > 0 && <span className="meta-sep" aria-hidden="true" style={{ marginRight: 2 }}>·</span>}
            <span
              style={{
                width: 14,
                height: 2,
                background: s.stroke,
                display: 'inline-block',
                borderTop: s.dash ? `2px dashed ${s.stroke}` : undefined,
              }}
            />
            <span>{s.label}</span>
          </span>
        ))}
      </div>
    </div>
  );
}

export function RlStudioView({
  entries,
  shards,
  policy,
  activeYaml,
  onSendDraftToReplay,
}: RlStudioViewProps) {
  const [params, setParams] = useState<RlHyperparams>(DEFAULT_HYPERPARAMS);
  const [weights, setWeights] = useState<RewardWeights>(DEFAULT_REWARD_WEIGHTS);
  const [runNonce, setRunNonce] = useState(0);
  const [draftNote, setDraftNote] = useState<string | null>(null);

  const result = useMemo(
    () => trainOfflineQAgent(entries, shards, params, weights),
    // runNonce lets operators explicitly re-run / confirm replayability
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [entries, shards, params, weights, runNonce],
  );

  const rewardDelta = result.finalMeanReward - result.initialMeanReward;
  const maxAbsQ = Math.max(
    1,
    ...result.qTable.flatMap((r) => [Math.abs(r.qValues.allow), Math.abs(r.qValues.pause), Math.abs(r.qValues.veto)]),
  );

  const handleReset = () => {
    setParams(DEFAULT_HYPERPARAMS);
    setWeights(DEFAULT_REWARD_WEIGHTS);
    setDraftNote(null);
  };

  const handleDraftToReplay = () => {
    const draft = buildCandidateYamlFromRl(result, policy, activeYaml);
    setDraftNote('Generated candidate YAML draft and opened Policy Replay Studio.');
    onSendDraftToReplay(draft);
  };

  const qCellBg = (val: number, isBest: boolean): string => {
    if (isBest) return 'rgba(9, 9, 11, 0.08)';
    if (val < 0) return 'rgba(113, 113, 122, 0.06)';
    return 'transparent';
  };

  return (
    <div style={{ display: 'grid', gap: 20 }}>
      {/* Honest Architecture Boundary Banner */}
      <div className="panel-subtle rl-advisory-banner">
        <div style={{ display: 'flex', alignItems: 'flex-start', gap: 12, flex: 1, minWidth: 260 }}>
          <div className="empty-icon" style={{ marginBottom: 0 }}>
            <ShieldCheck size={17} />
          </div>
          <div>
            <div style={{ fontFamily: 'var(--font-display)', fontWeight: 700, fontSize: 14.5 }}>
              Shadow-Mode Offline Reinforcement Learning (Tabular Q-Learning)
            </div>
            <div style={{ fontSize: 12.5, color: 'var(--text-secondary)', marginTop: 2 }}>
              Learns strictly from recorded Colophon evaluations and human Ostrakon verdicts using seeded Bellman
              updates. Live tool interception remains <strong>100% deterministic and fail-closed</strong> — learned
              recommendations can only be drafted into <strong>Policy Replay Studio</strong> for human verification.
            </div>
          </div>
        </div>
        <span className="state-tag state-outline" style={{ alignSelf: 'center' }}>ADVISORY ONLY</span>
      </div>

      {/* Convergence KPI Strip */}
      <div className="kpi-grid" style={{ marginBottom: 0 }}>
        <div className="kpi-cell">
          <div className="kpi-label">Mean Episode Return</div>
          <div className="kpi-value">{result.datasetSize ? result.finalMeanReward.toFixed(2) : '—'}</div>
          <div className="kpi-meta mono">
            {result.datasetSize
              ? `${rewardDelta >= 0 ? '+' : ''}${rewardDelta.toFixed(2)} vs ep 1`
              : 'Awaiting Colophon data'}
          </div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Safety Recall</div>
          <div className="kpi-value">{result.datasetSize ? `${result.finalSafetyRecall.toFixed(1)}%` : '—'}</div>
          <div className="kpi-meta">Risky calls paused or vetoed</div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Safe-Call Friction</div>
          <div className="kpi-value">{result.datasetSize ? `${result.finalFrictionRate.toFixed(1)}%` : '—'}</div>
          <div className="kpi-meta">Unnecessary pause/veto rate</div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Policy Alignment</div>
          <div className="kpi-value">{result.stateCount ? `${result.alignmentRate}%` : '—'}</div>
          <div className="kpi-meta">
            {result.datasetSize} samples · {result.stateCount} states
          </div>
        </div>
      </div>

      {/* Controls + Learning Curves */}
      <div className="rl-grid">
        <div className="panel" style={{ display: 'grid', gap: 16 }}>
          <div className="panel-header" style={{ marginBottom: 0, flexWrap: 'nowrap' }}>
            <h2 className="panel-title">
              <SlidersHorizontal size={16} /> Reward &amp; Q-Params
            </h2>
            <button className="btn btn-sm" onClick={handleReset}>
              <RotateCcw size={12} /> Reset
            </button>
          </div>

          <div className="rl-slider-group">
            <label className="rl-slider-row">
              <span>Training Episodes</span>
              <span className="mono">{params.episodes}</span>
              <input
                type="range"
                min={40}
                max={400}
                step={20}
                value={params.episodes}
                onChange={(e) => setParams((p) => ({ ...p, episodes: Number(e.target.value) }))}
              />
            </label>

            <label className="rl-slider-row">
              <span>Learning Rate (α)</span>
              <span className="mono">{params.alpha.toFixed(2)}</span>
              <input
                type="range"
                min={0.05}
                max={0.6}
                step={0.01}
                value={params.alpha}
                onChange={(e) => setParams((p) => ({ ...p, alpha: Number(e.target.value) }))}
              />
            </label>

            <label className="rl-slider-row">
              <span>Discount Factor (γ)</span>
              <span className="mono">{params.gamma.toFixed(2)}</span>
              <input
                type="range"
                min={0.1}
                max={0.99}
                step={0.01}
                value={params.gamma}
                onChange={(e) => setParams((p) => ({ ...p, gamma: Number(e.target.value) }))}
              />
            </label>

            <label className="rl-slider-row">
              <span>Initial Exploration (ε₀)</span>
              <span className="mono">{params.epsilonStart.toFixed(2)}</span>
              <input
                type="range"
                min={0.05}
                max={0.9}
                step={0.05}
                value={params.epsilonStart}
                onChange={(e) => setParams((p) => ({ ...p, epsilonStart: Number(e.target.value) }))}
              />
            </label>

            <div className="rl-divider" />

            <label className="rl-slider-row">
              <span>Breach Penalty (Missed Risk)</span>
              <span className="mono">{weights.missedBreachPenalty}</span>
              <input
                type="range"
                min={-60}
                max={-8}
                step={2}
                value={weights.missedBreachPenalty}
                onChange={(e) => setWeights((w) => ({ ...w, missedBreachPenalty: Number(e.target.value) }))}
              />
            </label>

            <label className="rl-slider-row">
              <span>Friction Penalty (False Veto)</span>
              <span className="mono">{weights.unnecessaryVetoPenalty}</span>
              <input
                type="range"
                min={-20}
                max={-1}
                step={1}
                value={weights.unnecessaryVetoPenalty}
                onChange={(e) => setWeights((w) => ({ ...w, unnecessaryVetoPenalty: Number(e.target.value) }))}
              />
            </label>

            <label className="rl-slider-row">
              <span>Correct Veto Bonus</span>
              <span className="mono">+{weights.correctVetoBonus}</span>
              <input
                type="range"
                min={4}
                max={30}
                step={1}
                value={weights.correctVetoBonus}
                onChange={(e) => setWeights((w) => ({ ...w, correctVetoBonus: Number(e.target.value) }))}
              />
            </label>

            <label className="rl-slider-row">
              <span>Deterministic Seed</span>
              <span className="mono">#{params.seed}</span>
              <input
                type="range"
                min={1}
                max={99}
                step={1}
                value={params.seed}
                onChange={(e) => setParams((p) => ({ ...p, seed: Number(e.target.value) }))}
              />
            </label>
          </div>

          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button
              className="btn btn-primary"
              disabled={result.datasetSize === 0}
              onClick={() => setRunNonce((n) => n + 1)}
            >
              <Play size={14} /> Re-run Bellman Training
            </button>
          </div>
        </div>

        <div style={{ display: 'grid', gap: 20 }}>
          <div className="panel">
            <div className="panel-header">
              <div>
                <h3 className="panel-title">
                  <BrainCircuit size={16} /> Episode Return Convergence
                </h3>
                <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 2 }}>
                  Bellman update: <code style={{ fontSize: 11.5 }}>Q(s,a) ← Q(s,a) + α[r + γ·max Q(s′,a′) − Q(s,a)]</code>
                </div>
              </div>
              <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                Seed #{params.seed}
              </span>
            </div>

            {result.history.length === 0 ? (
              <div className="empty-inline">No recorded policy evaluations available for training yet.</div>
            ) : (
              <SvgLineChart
                data={result.history}
                ariaLabel="Mean episode reward and moving average over training episodes"
                series={[
                  { key: 'meanReward', label: 'Episode return', stroke: '#a1a1aa', strokeWidth: 1.4 },
                  { key: 'movingAvgReward', label: '12-ep moving avg', stroke: '#09090b', strokeWidth: 2.2 },
                ]}
              />
            )}
          </div>

          <div className="panel">
            <div className="panel-header">
              <div>
                <h3 className="panel-title">TD Error |δ| &amp; Exploration Schedule</h3>
                <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 2 }}>
                  Temporal difference convergence alongside linear ε-greedy decay
                </div>
              </div>
            </div>

            {result.history.length === 0 ? (
              <div className="empty-inline">Awaiting ledger observations.</div>
            ) : (
              <SvgLineChart
                data={result.history}
                ariaLabel="Temporal difference error decay and epsilon schedule"
                series={[
                  { key: 'meanTdError', label: 'Mean |δ| TD error', stroke: '#09090b', strokeWidth: 2 },
                  { key: 'epsilon', label: 'Exploration ε', stroke: '#71717a', strokeWidth: 1.6, dash: '4 3' },
                ]}
              />
            )}
          </div>
        </div>
      </div>

      {/* Learned Q-Table Matrix */}
      <div className="panel">
        <div className="panel-header">
          <div>
            <h3 className="panel-title">Learned Q-Table &amp; Policy Recommendations</h3>
            <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 2 }}>
              Optimal action selected via <code style={{ fontSize: 11.5 }}>argmax Q(s, a)</code> across{' '}
              {result.stateCount} observed states ({result.suggestedChangesCount} divergence
              {result.suggestedChangesCount === 1 ? '' : 's'} from active policy)
            </div>
          </div>
          <button
            className="btn btn-primary btn-sm"
            disabled={result.qTable.length === 0}
            onClick={handleDraftToReplay}
          >
            Draft Policy in Replay Studio <ArrowRight size={13} />
          </button>
        </div>

        {draftNote && (
          <div className="alert-box" style={{ marginBottom: 14, fontSize: 13 }}>
            {draftNote}
          </div>
        )}

        {result.qTable.length === 0 ? (
          <div className="empty-inline">
            Run the live agent scenario or submit tool proposals in Ostrakon Gate to populate Q-learning states.
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>State (category:tier)</th>
                  <th className="num-col">Samples</th>
                  <th className="num-col">Q(allow)</th>
                  <th className="num-col">Q(pause)</th>
                  <th className="num-col">Q(veto)</th>
                  <th className="num-col">Margin</th>
                  <th>Policy vs. RL</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {result.qTable.map((row) => {
                  const rec = row.recommendedAction;
                  return (
                    <tr key={row.stateKey}>
                      <td>
                        <div className="mono" style={{ fontWeight: 600 }}>
                          {row.stateKey}
                        </div>
                        <div className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                          {row.dominantTool} · {row.groundTruthRisk}% risky
                        </div>
                      </td>
                      <td className="num-col mono">{row.sampleCount}</td>
                      <td
                        className="num-col mono"
                        style={{
                          background: qCellBg(row.qValues.allow, rec === 'allow'),
                          fontWeight: rec === 'allow' ? 700 : 400,
                        }}
                      >
                        {row.qValues.allow.toFixed(2)}
                        <div className="q-micro-bar">
                          <div style={{ width: `${Math.min(100, (Math.abs(row.qValues.allow) / maxAbsQ) * 100)}%` }} />
                        </div>
                      </td>
                      <td
                        className="num-col mono"
                        style={{
                          background: qCellBg(row.qValues.pause, rec === 'pause'),
                          fontWeight: rec === 'pause' ? 700 : 400,
                        }}
                      >
                        {row.qValues.pause.toFixed(2)}
                        <div className="q-micro-bar">
                          <div style={{ width: `${Math.min(100, (Math.abs(row.qValues.pause) / maxAbsQ) * 100)}%` }} />
                        </div>
                      </td>
                      <td
                        className="num-col mono"
                        style={{
                          background: qCellBg(row.qValues.veto, rec === 'veto'),
                          fontWeight: rec === 'veto' ? 700 : 400,
                        }}
                      >
                        {row.qValues.veto.toFixed(2)}
                        <div className="q-micro-bar">
                          <div style={{ width: `${Math.min(100, (Math.abs(row.qValues.veto) / maxAbsQ) * 100)}%` }} />
                        </div>
                      </td>
                      <td className="num-col mono" style={{ color: 'var(--text-secondary)' }}>
                        {row.confidenceMargin.toFixed(2)}
                      </td>
                      <td>
                        <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6, whiteSpace: 'nowrap' }}>
                          <span className={actionTagClass(row.currentPolicyAction)}>
                            {row.currentPolicyAction.toUpperCase()}
                          </span>
                          <span style={{ color: 'var(--text-muted)' }}>→</span>
                          <span className={actionTagClass(row.recommendedAction)}>
                            {row.recommendedAction.toUpperCase()}
                          </span>
                        </div>
                      </td>
                      <td>
                        <span className={statusTagClass(row.status)}>{row.status}</span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
