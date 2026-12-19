import { useMemo, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  FileCheck2,
  Printer,
  ShieldAlert,
  ShieldCheck,
  Stamp,
} from 'lucide-react';
import type { ColophonEntry, OstrakonShard, PolicyDocument, VerificationReport } from '../types.ts';
import {
  copyTextSafe,
  exportColophonCsv,
  exportComplianceMarkdown,
  exportJsonBundle,
} from '../utils/export.ts';

interface ComplianceViewProps {
  entries: ColophonEntry[];
  shards: OstrakonShard[];
  policy: PolicyDocument | null;
  verification: VerificationReport | null;
  onSeal: () => Promise<{ stamp: string }>;
}

interface ControlItem {
  id: string;
  control: string;
  category: string;
  state: 'PASS' | 'REVIEW' | 'NOTE';
  evidence: string;
}

export function ComplianceView({
  entries,
  shards,
  policy,
  verification,
  onSeal,
}: ComplianceViewProps) {
  const [sealing, setSealing] = useState(false);
  const [sealError, setSealError] = useState<string | null>(null);
  const [copiedSeq, setCopiedSeq] = useState<number | null>(null);

  const seals = useMemo(
    () => [...entries].filter((e) => e.eventType === 'colophon.sealed').reverse(),
    [entries],
  );

  const pendingCount = shards.filter((s) => s.status === 'pending').length;

  const controls = useMemo<ControlItem[]>(() => {
    const chainValid = verification?.valid === true;
    const hasSeals = (verification?.sealsVerified ?? seals.length) > 0;
    const hasSigs = (verification?.verifiedSignatures ?? 0) > 0;
    const failClosedTimeout = policy?.timeout_action === 'veto';

    return [
      {
        id: 'chain-integrity',
        control: 'SHA-256 Hash-Chain Continuity',
        category: 'Integrity',
        state: chainValid ? 'PASS' : 'REVIEW',
        evidence: chainValid
          ? `${verification?.totalEntries ?? entries.length} entries verified · 0 anomalies`
          : 'Integrity check pending or reported anomalies',
      },
      {
        id: 'merkle-seals',
        control: 'Merkle Checkpoint Seals',
        category: 'Attestation',
        state: hasSeals ? 'PASS' : 'REVIEW',
        evidence: hasSeals
          ? `${verification?.sealsVerified ?? seals.length} verified seal checkpoints`
          : 'No Merkle checkpoint sealed yet',
      },
      {
        id: 'ed25519',
        control: 'Ed25519 Entry Signatures',
        category: 'Cryptography',
        state: hasSigs ? 'PASS' : 'NOTE',
        evidence: hasSigs
          ? `${verification?.verifiedSignatures} entries carry verified Ed25519 signatures`
          : 'Not configured — running in SHA-256 hash-chain mode',
      },
      {
        id: 'timeout-fail-closed',
        control: 'Fail-Closed Gate Timeout',
        category: 'Enforcement',
        state: failClosedTimeout ? 'PASS' : 'REVIEW',
        evidence: policy
          ? `${Math.round(policy.timeout_ms / 1000)}s expiry executes ${policy.timeout_action.toUpperCase()}`
          : 'Active policy not loaded',
      },
      {
        id: 'policy-hash',
        control: 'Immutable Policy Hash Pinning',
        category: 'Governance',
        state: policy?.policyHash ? 'PASS' : 'REVIEW',
        evidence: policy ? `${policy.name} · ${policy.policyHash.slice(0, 18)}…` : 'Awaiting policy load',
      },
      {
        id: 'human-queue',
        control: 'Pending Ostrakon Approvals',
        category: 'Operations',
        state: pendingCount === 0 ? 'PASS' : 'REVIEW',
        evidence:
          pendingCount === 0
            ? 'All intercepted actions have terminal verdicts'
            : `${pendingCount} intercepted action${pendingCount === 1 ? '' : 's'} awaiting human verdict`,
      },
      {
        id: 'worm-anchor',
        control: 'External Immutable WORM Anchoring',
        category: 'Architecture',
        state: 'NOTE',
        evidence: 'Local ledger only — external WORM anchor recommended against superuser rewrite',
      },
    ];
  }, [entries.length, pendingCount, policy, seals.length, verification]);

  const passedCount = controls.filter((c) => c.state === 'PASS').length;

  const handleSealNow = async () => {
    setSealing(true);
    setSealError(null);
    try {
      await onSeal();
    } catch (err) {
      setSealError(err instanceof Error ? err.message : 'Unable to append Merkle seal');
    } finally {
      setSealing(false);
    }
  };

  const handleCopySeal = async (entry: ColophonEntry) => {
    const ok = await copyTextSafe(JSON.stringify(entry, null, 2));
    if (ok) {
      setCopiedSeq(entry.seq);
      window.setTimeout(() => setCopiedSeq(null), 1800);
    }
  };

  return (
    <div style={{ display: 'grid', gap: 20 }}>
      {/* Executive Assurance Strip */}
      <div className="kpi-grid" style={{ marginBottom: 0 }}>
        <div className="kpi-cell">
          <div className="kpi-label">Controls Passing</div>
          <div className="kpi-value">
            {passedCount}/{controls.length}
          </div>
          <div className="kpi-meta">Live posture verification</div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Merkle Checkpoints</div>
          <div className="kpi-value">{seals.length}</div>
          <div className="kpi-meta">Sealed in Colophon ledger</div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Policy Pin</div>
          <div className="kpi-value" style={{ fontSize: 18, paddingTop: 4 }}>
            {policy ? policy.policyHash.slice(0, 10) : '—'}
          </div>
          <div className="kpi-meta">{policy?.name ?? 'Loading policy'}</div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Chain Head → Tail</div>
          <div className="kpi-value" style={{ fontSize: 16, paddingTop: 6 }}>
            {verification?.valid ? 'INTACT' : 'CHECK'}
          </div>
          <div className="kpi-meta mono">
            {verification?.tailHash ? `${verification.tailHash.slice(0, 12)}…` : 'Genesis pending'}
          </div>
        </div>
      </div>

      {/* Audit Export Suite */}
      <div className="panel export-banner">
        <div style={{ display: 'grid', gap: 4 }}>
          <h2 className="panel-title">
            <FileCheck2 size={17} /> Board-Ready Audit &amp; Assurance Pack
          </h2>
          <p style={{ margin: 0, fontSize: 13, color: 'var(--text-secondary)' }}>
            Generate clean, deterministic evidence bundles directly from the live Colophon ledger for security reviews,
            SOC 2 readiness walkthroughs, and change-advisory records.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <button
            className="btn btn-primary btn-sm"
            disabled={entries.length === 0}
            onClick={() => exportComplianceMarkdown({ policy, verification, entries, shards })}
          >
            <Download size={13} /> Export Executive Brief (.md)
          </button>
          <button
            className="btn btn-sm"
            disabled={entries.length === 0}
            onClick={() => exportColophonCsv(entries)}
          >
            <Download size={13} /> Export Ledger CSV
          </button>
          <button
            className="btn btn-sm"
            disabled={entries.length === 0}
            onClick={() =>
              exportJsonBundle(
                { exportedAt: new Date().toISOString(), policyHash: policy?.policyHash, verification, entries },
                `ostrakol-proof-bundle-${new Date().toISOString().slice(0, 10)}.json`,
              )
            }
          >
            <Download size={13} /> Proof JSON
          </button>
          <button className="btn btn-sm" onClick={() => window.print()}>
            <Printer size={13} /> Print / PDF
          </button>
        </div>
      </div>

      {/* Control Posture Matrix */}
      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">
            {verification?.valid ? <ShieldCheck size={16} /> : <ShieldAlert size={16} />} Cryptographic &amp; Policy Control Matrix
          </h3>
          <span className="meta-line mono" style={{ fontSize: 11.5 }}>
            Evaluated live against active policy &amp; ledger state
          </span>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Status</th>
                <th>Control</th>
                <th>Domain</th>
                <th>Observed Evidence</th>
              </tr>
            </thead>
            <tbody>
              {controls.map((c) => (
                <tr key={c.id}>
                  <td style={{ width: 96 }}>
                    <span
                      className={
                        c.state === 'PASS'
                          ? 'state-tag state-solid'
                          : c.state === 'REVIEW'
                            ? 'state-tag state-outline'
                            : 'state-tag state-muted'
                      }
                    >
                      {c.state}
                    </span>
                  </td>
                  <td style={{ fontWeight: 600 }}>{c.control}</td>
                  <td style={{ color: 'var(--text-secondary)', fontSize: 12.5 }}>{c.category}</td>
                  <td className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                    {c.evidence}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Merkle Seal Checkpoint Registry */}
      <div className="panel">
        <div className="panel-header">
          <div>
            <h3 className="panel-title">
              <Stamp size={16} /> Merkle Seal Checkpoint Registry
            </h3>
            <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 2 }}>
              Cryptographic snapshots committed directly into the Colophon chain
            </div>
          </div>
          <button
            className="btn btn-sm btn-primary"
            disabled={sealing || entries.length === 0}
            onClick={() => void handleSealNow()}
          >
            <Stamp size={13} /> {sealing ? 'Sealing...' : 'Append New Seal'}
          </button>
        </div>

        {sealError && (
          <div className="alert-box" style={{ marginBottom: 12 }}>
            {sealError}
          </div>
        )}

        {seals.length === 0 ? (
          <div className="empty-inline">
            No Merkle seals recorded yet. Append a checkpoint to create an immutable verification anchor.
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th style={{ width: 68 }}>Seq</th>
                  <th>Timestamp</th>
                  <th>Merkle / Entry Hash</th>
                  <th>Entries Covered</th>
                  <th style={{ width: 120 }} aria-label="Copy seal" />
                </tr>
              </thead>
              <tbody>
                {seals.map((seal) => (
                  <tr key={seal.id}>
                    <td className="mono" style={{ fontWeight: 700 }}>#{seal.seq}</td>
                    <td className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                      {new Date(seal.timestamp).toLocaleString()}
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {seal.entryHash.slice(0, 28)}…
                    </td>
                    <td className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                      {typeof seal.payload?.entryCount === 'number'
                        ? seal.payload.entryCount
                        : typeof seal.payload?.count === 'number'
                          ? seal.payload.count
                          : seal.seq}
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <button className="btn btn-sm" onClick={() => void handleCopySeal(seal)}>
                        {copiedSeq === seal.seq ? <Check size={12} /> : <Copy size={12} />}
                        {copiedSeq === seal.seq ? 'Copied' : 'Copy Seal'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
