import { useEffect, useState } from 'react';
import { Check, Clock, Play, ShieldAlert, ShieldCheck, X } from 'lucide-react';
import type { OstrakonShard } from '../types.ts';

interface OstrakonGateViewProps {
  shards: OstrakonShard[];
  onVerdict: (shardId: string, verdict: 'approved' | 'vetoed', reviewer: string, reason: string) => Promise<void>;
  onLaunchDemo: () => Promise<void>;
  demoRunning: boolean;
}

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
    <div style={{ display: 'grid', gap: 5 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, color: 'var(--text-secondary)' }}>
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
          <Clock size={12} /> Fail-closed countdown
        </span>
        <span className="mono">{seconds}s {'->'} auto-veto</span>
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

  const submit = async (verdict: 'approved' | 'vetoed') => {
    setSubmitting(true);
    try {
      await onVerdict(
        shard.id,
        verdict,
        reviewer,
        reason || (verdict === 'approved' ? 'Approved via Ostrakon Gate UI' : 'Vetoed via Ostrakon Gate UI'),
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="shard-card">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12, flexWrap: 'wrap', marginBottom: 12 }}>
        <div style={{ display: 'grid', gap: 4 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <span className={`badge badge-${shard.severity}`}>{shard.severity}</span>
            <span className="badge badge-pending">PAUSED AT OSTRAKON GATE</span>
            <span className="mono" style={{ fontSize: 16, fontWeight: 700, color: '#fff' }}>
              {shard.tool}
            </span>
          </div>
          <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
            Agent <code style={{ color: 'var(--sky)' }}>{shard.agentId}</code> · Run <code>{shard.runId}</code> · Rule{' '}
            <code>{shard.ruleId ?? 'default_action'}</code>
          </div>
        </div>
        <div className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
          {shard.id}
        </div>
      </div>

      <p style={{ margin: '0 0 12px', color: '#fde68a', fontSize: 13 }}>{shard.reason}</p>

      <div style={{ display: 'grid', gap: 10, marginBottom: 14 }}>
        <pre className="code-block">{JSON.stringify(shard.args, null, 2)}</pre>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center', fontSize: 11, color: 'var(--text-muted)' }}>
          <span>Args SHA-256:</span>
          <code style={{ color: 'var(--text-secondary)' }}>{shard.argsHash.slice(0, 24)}…</code>
          {shard.matchedConditions.map((c, idx) => (
            <span key={idx} className="badge badge-neutral">
              {c}
            </span>
          ))}
        </div>
      </div>

      <ShardCountdown expiresAt={shard.expiresAt} timeoutMs={shard.timeoutMs} />

      <div style={{ display: 'grid', gridTemplateColumns: 'minmax(180px, 1fr) minmax(240px, 2fr) auto', gap: 10, marginTop: 14, alignItems: 'center' }}>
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
          <button className="btn btn-veto" disabled={submitting} onClick={() => void submit('vetoed')}>
            <X size={15} /> Veto &amp; Halt
          </button>
          <button className="btn btn-approve" disabled={submitting} onClick={() => void submit('approved')}>
            <Check size={15} /> Approve &amp; Execute
          </button>
        </div>
      </div>
    </div>
  );
}

export function OstrakonGateView({ shards, onVerdict, onLaunchDemo, demoRunning }: OstrakonGateViewProps) {
  const pending = shards.filter((s) => s.status === 'pending');
  const history = shards.filter((s) => s.status !== 'pending');

  return (
    <div style={{ display: 'grid', gap: 22 }}>
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Awaiting Ostrakon Verdict</div>
          <div className="kpi-value" style={{ color: pending.length > 0 ? 'var(--amber)' : 'var(--text-primary)' }}>
            {pending.length}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Human Approved</div>
          <div className="kpi-value" style={{ color: 'var(--emerald)' }}>
            {history.filter((s) => s.status === 'approved').length}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Human Vetoed</div>
          <div className="kpi-value" style={{ color: 'var(--crimson)' }}>
            {history.filter((s) => s.status === 'vetoed').length}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Timed Out (Fail-Closed)</div>
          <div className="kpi-value" style={{ color: 'var(--ostrakon)' }}>
            {history.filter((s) => s.status === 'timed_out').length}
          </div>
        </div>
      </div>

      {pending.length === 0 ? (
        <div className="empty-state">
          <div style={{ display: 'inline-flex', padding: 12, borderRadius: 12, background: 'var(--ostrakon-soft)', color: 'var(--ostrakon)', marginBottom: 12 }}>
            <ShieldCheck size={28} />
          </div>
          <h3 style={{ margin: '0 0 6px', fontSize: 16 }}>No Autonomous Tool Calls Paused</h3>
          <p style={{ margin: '0 auto 18px', maxWidth: 540, color: 'var(--text-secondary)', fontSize: 13 }}>
            Named after the Ancient Greek <em>Ostrakon</em> clay shard used by citizens to halt an unchecked actor,
            this gate freezes high-risk AI tool calls mid-flight until you cast an Approve or Veto verdict.
          </p>
          <button className="btn btn-primary" disabled={demoRunning} onClick={() => void onLaunchDemo()}>
            <Play size={15} /> {demoRunning ? 'Agent Running...' : 'Launch Live Agent Scenario'}
          </button>
        </div>
      ) : (
        <div style={{ display: 'grid', gap: 14 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <h2 className="panel-title" style={{ color: 'var(--amber)' }}>
              <ShieldAlert size={18} /> Active Ostrakon Shards Requiring Human Decision
            </h2>
          </div>
          <div className="shard-grid">
            {pending.map((shard) => (
              <PendingShardCard key={shard.id} shard={shard} onVerdict={onVerdict} />
            ))}
          </div>
        </div>
      )}

      {history.length > 0 && (
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">Adjudication History</h3>
            <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>Most recent 200 shards</span>
          </div>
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
                </tr>
              </thead>
              <tbody>
                {history.map((s) => (
                  <tr key={s.id}>
                    <td>
                      <span className={`badge badge-${s.status}`}>{s.status}</span>
                    </td>
                    <td className="mono" style={{ fontWeight: 600 }}>
                      {s.tool}
                    </td>
                    <td>
                      <div>{s.agentId}</div>
                      <div className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                        {s.runId}
                      </div>
                    </td>
                    <td className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                      {s.ruleId ?? 'default'}
                    </td>
                    <td style={{ color: 'var(--text-secondary)' }}>{s.reviewer ?? '—'}</td>
                    <td style={{ color: 'var(--text-secondary)' }}>{s.verdictReason || s.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
