import { Fragment, useState } from 'react';
import { AlertTriangle, CheckCircle2, ChevronDown, ChevronRight, Lock, Search, Stamp, X } from 'lucide-react';
import type { ColophonEntry, VerificationReport } from '../types.ts';

interface ColophonChainViewProps {
  entries: ColophonEntry[];
  verification: VerificationReport | null;
  onVerify: () => Promise<void>;
  onSeal: () => Promise<{ stamp: string }>;
  onSimulateTamper: () => Promise<{ tamperedSeq: number; tamperedEventType: string; report: VerificationReport }>;
}

function badgeTone(entry: ColophonEntry): string {
  if (entry.eventType === 'tool.blocked') return 'badge-veto';
  if (entry.eventType === 'ostrakon.paused') return 'badge-pause';
  if (entry.eventType === 'colophon.sealed') return 'badge-approved';
  if (entry.eventType === 'ostrakon.verdict') {
    return entry.payload?.verdict === 'approved' ? 'badge-approved' : 'badge-veto';
  }
  if (entry.eventType === 'policy.evaluated') {
    const d = String(entry.payload?.decision ?? '');
    if (d === 'veto') return 'badge-veto';
    if (d === 'pause') return 'badge-pause';
    if (d === 'allow') return 'badge-allow';
  }
  return 'badge-info';
}

export function ColophonChainView({
  entries,
  verification,
  onVerify,
  onSeal,
  onSimulateTamper,
}: ColophonChainViewProps) {
  const [search, setSearch] = useState('');
  const [eventFilter, setEventFilter] = useState('');
  const [expandedSeq, setExpandedSeq] = useState<number | null>(null);
  const [sealModalStamp, setSealModalStamp] = useState<string | null>(null);
  const [tamperSimulation, setTamperSimulation] = useState<{
    tamperedSeq: number;
    tamperedEventType: string;
    report: VerificationReport;
  } | null>(null);
  const [busy, setBusy] = useState(false);

  const filtered = entries.filter((e) => {
    if (eventFilter && e.eventType !== eventFilter) return false;
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      e.runId.toLowerCase().includes(q) ||
      e.eventType.toLowerCase().includes(q) ||
      e.entryHash.toLowerCase().includes(q) ||
      String(e.payload?.tool ?? '').toLowerCase().includes(q) ||
      e.actor.agentId.toLowerCase().includes(q)
    );
  });

  const handleSeal = async () => {
    setBusy(true);
    try {
      const res = await onSeal();
      setSealModalStamp(res.stamp);
    } finally {
      setBusy(false);
    }
  };

  const handleTamper = async () => {
    setBusy(true);
    try {
      const res = await onSimulateTamper();
      setTamperSimulation(res);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div style={{ display: 'grid', gap: 18 }}>
      <div className="panel" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 14, flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          {verification?.valid ? (
            <CheckCircle2 size={24} color="var(--emerald)" />
          ) : (
            <AlertTriangle size={24} color="var(--crimson)" />
          )}
          <div>
            <div style={{ fontWeight: 700, fontSize: 15 }}>
              {verification?.valid
                ? 'Colophon Cryptographic Chain Verified Intact'
                : 'Cryptographic Integrity Violation Detected'}
            </div>
            <div className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
              {verification
                ? `${verification.totalEntries} entries · ${verification.verifiedSignatures} Ed25519 sigs · ${verification.sealsVerified} Merkle seals · Tail ${verification.tailHash?.slice(0, 16) ?? 'none'}…`
                : 'Checking ledger...'}
            </div>
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <button className="btn btn-sm" onClick={() => void onVerify()}>
            <Lock size={13} /> Verify SHA-256 Chain
          </button>
          <button className="btn btn-sm btn-approve" disabled={busy || entries.length === 0} onClick={() => void handleSeal()}>
            <Stamp size={13} /> Seal Colophon Emblem
          </button>
          <button className="btn btn-sm btn-veto" disabled={busy || entries.length === 0} onClick={() => void handleTamper()}>
            <AlertTriangle size={13} /> Test 1-Byte Tamper Proof
          </button>
        </div>
      </div>

      {tamperSimulation && (
        <div className="panel" style={{ borderColor: 'rgba(239, 68, 68, 0.5)', background: 'rgba(239, 68, 68, 0.08)' }}>
          <div className="panel-header" style={{ marginBottom: 8 }}>
            <div style={{ fontWeight: 700, color: '#fca5a5', display: 'flex', alignItems: 'center', gap: 8 }}>
              <AlertTriangle size={16} /> Non-Destructive Tamper Simulation Caught Forgery at seq #{tamperSimulation.tamperedSeq} ({tamperSimulation.tamperedEventType})
            </div>
            <button className="btn btn-sm" onClick={() => setTamperSimulation(null)}>
              <X size={13} /> Dismiss
            </button>
          </div>
          <p style={{ margin: '0 0 8px', fontSize: 12.5, color: 'var(--text-secondary)' }}>
            Simulated a 1-field mutation in an in-memory clone of the ledger (your live <code>colophon.jsonl</code> remains untouched and verified):
          </p>
          {tamperSimulation.report.issues.map((issue, idx) => (
            <pre key={idx} className="code-block" style={{ marginTop: 6 }}>
              {`[${issue.code}] seq #${issue.seq}: ${issue.message}\nexpected: ${issue.expected ?? 'n/a'}\nactual  : ${issue.actual ?? 'n/a'}`}
            </pre>
          ))}
        </div>
      )}

      <div className="panel">
        <div className="panel-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flex: 1, minWidth: 240 }}>
            <Search size={15} color="var(--text-muted)" />
            <input
              className="input"
              style={{ maxWidth: 340 }}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter by tool, runId, agent, or SHA-256 hash..."
            />
            <select
              className="input"
              style={{ maxWidth: 200 }}
              value={eventFilter}
              onChange={(e) => setEventFilter(e.target.value)}
            >
              <option value="">All event types</option>
              <option value="colophon.genesis">colophon.genesis</option>
              <option value="run.started">run.started</option>
              <option value="tool.proposed">tool.proposed</option>
              <option value="policy.evaluated">policy.evaluated</option>
              <option value="ostrakon.paused">ostrakon.paused</option>
              <option value="ostrakon.verdict">ostrakon.verdict</option>
              <option value="tool.executed">tool.executed</option>
              <option value="tool.blocked">tool.blocked</option>
              <option value="colophon.sealed">colophon.sealed</option>
            </select>
          </div>
          <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            Showing {filtered.length} / {entries.length} entries
          </span>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: 64 }}>Seq</th>
                <th>Event</th>
                <th>Tool / Subject</th>
                <th>Run &amp; Agent</th>
                <th>SHA-256 Chain Link</th>
                <th style={{ width: 90 }}>Proof</th>
              </tr>
            </thead>
            <tbody>
              {[...filtered].reverse().map((entry) => {
                const isOpen = expandedSeq === entry.seq;
                const tool = typeof entry.payload?.tool === 'string' ? entry.payload.tool : '—';
                return (
                  <Fragment key={entry.id}>
                    <tr
                      style={{ cursor: 'pointer' }}
                      onClick={() => setExpandedSeq(isOpen ? null : entry.seq)}
                    >
                      <td className="mono" style={{ fontWeight: 700 }}>
                        #{entry.seq}
                      </td>
                      <td>
                        <span className={`badge ${badgeTone(entry)}`}>{entry.eventType}</span>
                      </td>
                      <td className="mono" style={{ color: '#fff' }}>
                        {tool}
                        {entry.payload?.decision ? (
                          <span style={{ marginLeft: 8, fontSize: 11, color: 'var(--text-muted)' }}>
                            [{String(entry.payload.decision)}]
                          </span>
                        ) : null}
                      </td>
                      <td>
                        <div style={{ fontSize: 12 }}>{entry.actor.agentId}</div>
                        <div className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                          {entry.runId}
                        </div>
                      </td>
                      <td className="mono" style={{ fontSize: 11 }}>
                        <div style={{ color: 'var(--emerald)' }}>hash: {entry.entryHash.slice(0, 14)}…</div>
                        <div style={{ color: 'var(--text-muted)' }}>prev: {entry.prevHash.slice(0, 14)}…</div>
                      </td>
                      <td>
                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4, fontSize: 12, color: 'var(--text-secondary)' }}>
                          {isOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                          {entry.signature ? 'Ed25519' : 'SHA-256'}
                        </span>
                      </td>
                    </tr>
                    {isOpen && (
                      <tr>
                        <td colSpan={6} style={{ background: 'var(--bg-code)', padding: 14 }}>
                          <div style={{ display: 'grid', gap: 8 }}>
                            <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                              <div>id: {entry.id} · timestamp: {entry.timestamp}</div>
                              <div>entryHash: {entry.entryHash}</div>
                              <div>prevHash : {entry.prevHash}</div>
                              {entry.signature && <div>signature ({entry.keyId}): {entry.signature}</div>}
                            </div>
                            <pre className="code-block">{JSON.stringify(entry.payload, null, 2)}</pre>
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
      </div>

      {sealModalStamp && (
        <div className="modal-backdrop" onClick={() => setSealModalStamp(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header">
              <h3 className="panel-title" style={{ color: 'var(--emerald)' }}>
                <Stamp size={18} /> Archival Colophon Seal Appended
              </h3>
              <button className="btn btn-sm" onClick={() => setSealModalStamp(null)}>
                <X size={14} />
              </button>
            </div>
            <pre className="code-block" style={{ color: '#6ee7b7', fontSize: 12 }}>
              {sealModalStamp}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}
