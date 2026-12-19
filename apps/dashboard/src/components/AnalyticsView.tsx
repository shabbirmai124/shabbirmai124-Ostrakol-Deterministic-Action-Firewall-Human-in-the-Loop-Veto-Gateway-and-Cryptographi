import { useMemo, useState } from 'react';
import { ArrowUpRight, BarChart3, Layers, ShieldAlert } from 'lucide-react';
import type { ColophonEntry, OstrakonShard, PolicyDocument } from '../types.ts';

interface AnalyticsViewProps {
  entries: ColophonEntry[];
  shards: OstrakonShard[];
  policy: PolicyDocument | null;
  onInspectInColophon: (filterQuery: string) => void;
}

interface AgentStat {
  agentId: string;
  total: number;
  allow: number;
  pause: number;
  veto: number;
  lastSeen: string;
}

interface ToolStat {
  tool: string;
  total: number;
  allow: number;
  pause: number;
  veto: number;
}

interface RuleStat {
  ruleId: string;
  count: number;
  action: string;
}

export function AnalyticsView({ entries, shards, policy, onInspectInColophon }: AnalyticsViewProps) {
  const [hoveredBucket, setHoveredBucket] = useState<number | null>(null);
  const [matrixTab, setMatrixTab] = useState<'agents' | 'tools'>('agents');

  const analytics = useMemo(() => {
    const evaluated = entries.filter((e) => e.eventType === 'policy.evaluated');
    let allow = 0;
    let pause = 0;
    let veto = 0;

    const agentMap = new Map<string, AgentStat>();
    const toolMap = new Map<string, ToolStat>();
    const ruleMap = new Map<string, RuleStat>();

    for (const e of evaluated) {
      const decision = String(e.payload?.decision ?? 'allow');
      if (decision === 'veto') veto += 1;
      else if (decision === 'pause') pause += 1;
      else allow += 1;

      const aid = e.actor.agentId || 'unknown';
      const existingAgent = agentMap.get(aid) ?? {
        agentId: aid,
        total: 0,
        allow: 0,
        pause: 0,
        veto: 0,
        lastSeen: e.timestamp,
      };
      existingAgent.total += 1;
      if (decision === 'veto') existingAgent.veto += 1;
      else if (decision === 'pause') existingAgent.pause += 1;
      else existingAgent.allow += 1;
      if (e.timestamp > existingAgent.lastSeen) existingAgent.lastSeen = e.timestamp;
      agentMap.set(aid, existingAgent);

      const tool = typeof e.payload?.tool === 'string' ? e.payload.tool : 'unspecified';
      const existingTool = toolMap.get(tool) ?? { tool, total: 0, allow: 0, pause: 0, veto: 0 };
      existingTool.total += 1;
      if (decision === 'veto') existingTool.veto += 1;
      else if (decision === 'pause') existingTool.pause += 1;
      else existingTool.allow += 1;
      toolMap.set(tool, existingTool);

      const rawRule = e.payload?.matchedRuleId ?? e.payload?.ruleId;
      const ruleId = typeof rawRule === 'string' && rawRule ? rawRule : 'default_action';
      const existingRule = ruleMap.get(ruleId) ?? { ruleId, count: 0, action: decision };
      existingRule.count += 1;
      ruleMap.set(ruleId, existingRule);
    }

    // Build real sequence-windowed histogram (12 equal buckets across entries)
    const bucketCount = 12;
    const buckets: Array<{ index: number; label: string; total: number; blockedOrPaused: number }> = [];
    if (entries.length > 0) {
      const size = Math.max(1, Math.ceil(entries.length / bucketCount));
      for (let i = 0; i < bucketCount; i++) {
        const start = i * size;
        const slice = entries.slice(start, start + size);
        if (slice.length === 0) break;
        const blockedOrPaused = slice.filter(
          (e) =>
            e.eventType === 'tool.blocked' ||
            e.eventType === 'ostrakon.paused' ||
            (e.eventType === 'policy.evaluated' &&
              (e.payload?.decision === 'veto' || e.payload?.decision === 'pause')),
        ).length;
        buckets.push({
          index: i,
          label: `#${slice[0].seq}–${slice[slice.length - 1].seq}`,
          total: slice.length,
          blockedOrPaused,
        });
      }
    }

    const totalEvaluated = evaluated.length;
    const resolvedShards = shards.filter((s) => s.status !== 'pending');
    const approvalRate = resolvedShards.length
      ? Math.round((resolvedShards.filter((s) => s.status === 'approved').length / resolvedShards.length) * 100)
      : null;

    // Average human turnaround time across resolved shards with both timestamps
    const durationsMs = resolvedShards
      .map((s) => {
        if (!s.resolvedAt || !s.createdAt) return null;
        const diff = new Date(s.resolvedAt).getTime() - new Date(s.createdAt).getTime();
        return Number.isFinite(diff) && diff >= 0 ? diff : null;
      })
      .filter((v): v is number => v !== null);
    const avgTurnaroundSec = durationsMs.length
      ? (durationsMs.reduce((a, b) => a + b, 0) / durationsMs.length / 1000).toFixed(1)
      : null;

    return {
      totalEvaluated,
      allow,
      pause,
      veto,
      agents: [...agentMap.values()].sort((a, b) => b.total - a.total),
      tools: [...toolMap.values()].sort((a, b) => b.total - a.total),
      rules: [...ruleMap.values()].sort((a, b) => b.count - a.count),
      buckets,
      resolvedCount: resolvedShards.length,
      approvalRate,
      avgTurnaroundSec,
    };
  }, [entries, shards]);

  const maxBucket = Math.max(1, ...analytics.buckets.map((b) => b.total));
  const maxRuleCount = Math.max(1, ...analytics.rules.map((r) => r.count));
  const allowPct = analytics.totalEvaluated ? (analytics.allow / analytics.totalEvaluated) * 100 : 0;
  const pausePct = analytics.totalEvaluated ? (analytics.pause / analytics.totalEvaluated) * 100 : 0;
  const vetoPct = analytics.totalEvaluated ? (analytics.veto / analytics.totalEvaluated) * 100 : 0;
  const activeBucket = hoveredBucket !== null ? analytics.buckets[hoveredBucket] ?? null : null;

  return (
    <div style={{ display: 'grid', gap: 20 }}>
      {/* Executive KPI Strip (strictly computed from live ledger & shards) */}
      <div className="kpi-grid" style={{ marginBottom: 0 }}>
        <div className="kpi-cell">
          <div className="kpi-label">Evaluated Calls</div>
          <div className="kpi-value">{analytics.totalEvaluated}</div>
          <div className="kpi-meta">From live Colophon ledger</div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Intervention Rate</div>
          <div className="kpi-value">
            {analytics.totalEvaluated ? `${Math.round(pausePct + vetoPct)}%` : '—'}
          </div>
          <div className="kpi-meta">
            {analytics.veto} vetoed · {analytics.pause} paused
          </div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Human Approval Rate</div>
          <div className="kpi-value">
            {analytics.approvalRate !== null ? `${analytics.approvalRate}%` : '—'}
          </div>
          <div className="kpi-meta">
            {analytics.resolvedCount > 0
              ? `Across ${analytics.resolvedCount} adjudicated shard${analytics.resolvedCount === 1 ? '' : 's'}`
              : 'No adjudicated shards yet'}
          </div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Mean Gate Latency</div>
          <div className="kpi-value">
            {analytics.avgTurnaroundSec !== null ? `${analytics.avgTurnaroundSec}s` : '—'}
          </div>
          <div className="kpi-meta">
            {analytics.avgTurnaroundSec !== null ? 'Creation to terminal state' : 'Awaiting resolved shards'}
          </div>
        </div>
      </div>

      {/* Decision Posture Bar */}
      <div className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">
              <Layers size={16} /> Deterministic Decision Composition
            </h2>
            <div style={{ fontSize: 12.5, color: 'var(--text-secondary)', marginTop: 2 }}>
              Exact distribution of recorded <code>policy.evaluated</code> outcomes under{' '}
              <span className="mono">{policy?.name ?? 'active policy'}</span>
            </div>
          </div>
          <div className="meta-line mono" style={{ fontSize: 12 }}>
            <span>Allow {allowPct.toFixed(1)}%</span>
            <span className="meta-sep" aria-hidden="true">·</span>
            <span>Pause {pausePct.toFixed(1)}%</span>
            <span className="meta-sep" aria-hidden="true">·</span>
            <span>Veto {vetoPct.toFixed(1)}%</span>
          </div>
        </div>

        <div className="composition-track" role="img" aria-label={`Allow ${allowPct.toFixed(1)}%, Pause ${pausePct.toFixed(1)}%, Veto ${vetoPct.toFixed(1)}%`}>
          {analytics.totalEvaluated === 0 ? (
            <div className="composition-empty">No evaluated tool calls recorded yet</div>
          ) : (
            <>
              {analytics.allow > 0 && (
                <div className="composition-seg seg-allow" style={{ width: `${allowPct}%` }} title={`Allow: ${analytics.allow}`} />
              )}
              {analytics.pause > 0 && (
                <div className="composition-seg seg-pause" style={{ width: `${pausePct}%` }} title={`Pause: ${analytics.pause}`} />
              )}
              {analytics.veto > 0 && (
                <div className="composition-seg seg-veto" style={{ width: `${vetoPct}%` }} title={`Veto: ${analytics.veto}`} />
              )}
            </>
          )}
        </div>

        <div className="composition-legend">
          <div className="legend-item">
            <span className="legend-swatch seg-allow" />
            <span>Allowed</span>
            <strong className="mono">{analytics.allow}</strong>
          </div>
          <div className="legend-item">
            <span className="legend-swatch seg-pause" />
            <span>Paused for Human Review</span>
            <strong className="mono">{analytics.pause}</strong>
          </div>
          <div className="legend-item">
            <span className="legend-swatch seg-veto" />
            <span>Vetoed Automatically</span>
            <strong className="mono">{analytics.veto}</strong>
          </div>
        </div>
      </div>

      {/* Activity Histogram & Rule Trigger Frequency */}
      <div className="split-grid">
        <div className="panel">
          <div className="panel-header">
            <div>
              <h3 className="panel-title">
                <BarChart3 size={16} /> Colophon Event Cadence
              </h3>
              <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 2 }}>
                Sequence-bucketed ledger volume vs. interventions
              </div>
            </div>
            <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-secondary)', minHeight: 18 }}>
              {activeBucket
                ? `Seq ${activeBucket.label} · ${activeBucket.total} events (${activeBucket.blockedOrPaused} gated)`
                : `${entries.length} total entries`}
            </div>
          </div>

          {analytics.buckets.length === 0 ? (
            <div className="empty-inline">No ledger events recorded yet.</div>
          ) : (
            <div className="chart-frame">
              <div className="bar-chart" role="list" aria-label="Colophon event sequence histogram">
                {analytics.buckets.map((b, idx) => {
                  const totalH = Math.max(6, Math.round((b.total / maxBucket) * 140));
                  const gatedH = b.blockedOrPaused > 0 ? Math.max(4, Math.round((b.blockedOrPaused / maxBucket) * 140)) : 0;
                  return (
                    <button
                      key={b.index}
                      type="button"
                      className={`bar-col ${hoveredBucket === idx ? 'hovered' : ''}`}
                      onMouseEnter={() => setHoveredBucket(idx)}
                      onMouseLeave={() => setHoveredBucket(null)}
                      onFocus={() => setHoveredBucket(idx)}
                      onBlur={() => setHoveredBucket(null)}
                      aria-label={`Sequence ${b.label}: ${b.total} events, ${b.blockedOrPaused} gated`}
                    >
                      <div className="bar-stack" style={{ height: totalH }}>
                        <div className="bar-base" />
                        {gatedH > 0 && <div className="bar-gated" style={{ height: gatedH }} />}
                      </div>
                      <span className="bar-label mono">{idx === 0 || idx === analytics.buckets.length - 1 ? b.label : ''}</span>
                    </button>
                  );
                })}
              </div>
              <div className="meta-line" style={{ fontSize: 11.5, marginTop: 10 }}>
                <span className="legend-inline"><span className="legend-swatch seg-allow" /> Total events</span>
                <span className="meta-sep" aria-hidden="true">·</span>
                <span className="legend-inline"><span className="legend-swatch seg-veto" /> Paused / blocked</span>
              </div>
            </div>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <div>
              <h3 className="panel-title">
                <ShieldAlert size={16} /> Rule Trigger Frequency
              </h3>
              <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 2 }}>
                Live hit count across policy rules &amp; fallback
              </div>
            </div>
          </div>

          {analytics.rules.length === 0 ? (
            <div className="empty-inline">No policy evaluations recorded yet.</div>
          ) : (
            <div className="rule-bars">
              {analytics.rules.slice(0, 7).map((r) => {
                const pct = Math.max(4, Math.round((r.count / maxRuleCount) * 100));
                return (
                  <div key={r.ruleId} className="rule-bar-row">
                    <div className="rule-bar-head">
                      <span className="mono" style={{ fontSize: 12.5, fontWeight: 600 }}>
                        {r.ruleId}
                      </span>
                      <span className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                        {r.action.toUpperCase()} · {r.count}
                      </span>
                    </div>
                    <div className="progress-track">
                      <div
                        className="progress-fill"
                        style={{
                          width: `${pct}%`,
                          background: r.action === 'veto' ? 'var(--bg-ink)' : r.action === 'pause' ? '#52525b' : '#a1a1aa',
                        }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* Agent & Tool Risk Posture Matrix */}
      <div className="panel">
        <div className="panel-header">
          <div>
            <h3 className="panel-title">Observed Risk Posture Matrix</h3>
            <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 2 }}>
              Select any agent or tool row to filter its full cryptographic history in the Colophon chain
            </div>
          </div>
          <div className="segmented" role="tablist" aria-label="Posture grouping">
            <button
              className={`segmented-btn ${matrixTab === 'agents' ? 'active' : ''}`}
              onClick={() => setMatrixTab('agents')}
            >
              By Agent ({analytics.agents.length})
            </button>
            <button
              className={`segmented-btn ${matrixTab === 'tools' ? 'active' : ''}`}
              onClick={() => setMatrixTab('tools')}
            >
              By Tool ({analytics.tools.length})
            </button>
          </div>
        </div>

        {matrixTab === 'agents' ? (
          analytics.agents.length === 0 ? (
            <div className="empty-inline">No agent evaluations recorded yet.</div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Agent Identity</th>
                    <th className="num-col">Evaluated</th>
                    <th className="num-col">Allow</th>
                    <th className="num-col">Pause</th>
                    <th className="num-col">Veto</th>
                    <th>Block / Pause Ratio</th>
                    <th>Last Seen</th>
                    <th style={{ width: 42 }} aria-label="Inspect" />
                  </tr>
                </thead>
                <tbody>
                  {analytics.agents.map((a) => {
                    const riskPct = a.total ? Math.round(((a.pause + a.veto) / a.total) * 100) : 0;
                    return (
                      <tr
                        key={a.agentId}
                        className="clickable-row"
                        onClick={() => onInspectInColophon(a.agentId)}
                      >
                        <td className="mono" style={{ fontWeight: 600 }}>{a.agentId}</td>
                        <td className="num-col mono">{a.total}</td>
                        <td className="num-col mono" style={{ color: 'var(--text-secondary)' }}>{a.allow}</td>
                        <td className="num-col mono">{a.pause}</td>
                        <td className="num-col mono" style={{ fontWeight: a.veto > 0 ? 700 : 400 }}>{a.veto}</td>
                        <td style={{ minWidth: 140 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                            <div className="progress-track" style={{ flex: 1 }}>
                              <div className="progress-fill" style={{ width: `${riskPct}%` }} />
                            </div>
                            <span className="mono" style={{ fontSize: 11.5, width: 34, textAlign: 'right' }}>{riskPct}%</span>
                          </div>
                        </td>
                        <td className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                          {new Date(a.lastSeen).toLocaleTimeString()}
                        </td>
                        <td style={{ color: 'var(--text-muted)' }}>
                          <ArrowUpRight size={14} />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )
        ) : analytics.tools.length === 0 ? (
          <div className="empty-inline">No tool evaluations recorded yet.</div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Tool Identifier</th>
                  <th className="num-col">Evaluated</th>
                  <th className="num-col">Allow</th>
                  <th className="num-col">Pause</th>
                  <th className="num-col">Veto</th>
                  <th>Block / Pause Ratio</th>
                  <th style={{ width: 42 }} aria-label="Inspect" />
                </tr>
              </thead>
              <tbody>
                {analytics.tools.map((t) => {
                  const riskPct = t.total ? Math.round(((t.pause + t.veto) / t.total) * 100) : 0;
                  return (
                    <tr
                      key={t.tool}
                      className="clickable-row"
                      onClick={() => onInspectInColophon(t.tool)}
                    >
                      <td className="mono" style={{ fontWeight: 600 }}>{t.tool}</td>
                      <td className="num-col mono">{t.total}</td>
                      <td className="num-col mono" style={{ color: 'var(--text-secondary)' }}>{t.allow}</td>
                      <td className="num-col mono">{t.pause}</td>
                      <td className="num-col mono" style={{ fontWeight: t.veto > 0 ? 700 : 400 }}>{t.veto}</td>
                      <td style={{ minWidth: 160 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                          <div className="progress-track" style={{ flex: 1 }}>
                            <div className="progress-fill" style={{ width: `${riskPct}%` }} />
                          </div>
                          <span className="mono" style={{ fontSize: 11.5, width: 34, textAlign: 'right' }}>{riskPct}%</span>
                        </div>
                      </td>
                      <td style={{ color: 'var(--text-muted)' }}>
                        <ArrowUpRight size={14} />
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
