import { useCallback, useEffect, useState } from 'react';
import {
  BarChart3,
  BrainCircuit,
  FileCheck2,
  GitCompareArrows,
  Link2,
  Play,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import type {
  ColophonEntry,
  HealthInfo,
  OstrakonShard,
  PolicyDocument,
  ProposeEvaluationResult,
  ReplayReport,
  VerificationReport,
} from './types.ts';
import { OstrakonGateView } from './components/OstrakonGateView.tsx';
import { AnalyticsView } from './components/AnalyticsView.tsx';
import { ColophonChainView } from './components/ColophonChainView.tsx';
import { ReplayView } from './components/ReplayView.tsx';
import { RlStudioView } from './components/RlStudioView.tsx';
import { ComplianceView } from './components/ComplianceView.tsx';
import { RulesSdkView } from './components/RulesSdkView.tsx';
import { SecurityCenterView } from './components/SecurityCenterView.tsx';
import { CommandPalette } from './components/CommandPalette.tsx';
import { exportColophonCsv, exportComplianceMarkdown } from './utils/export.ts';

export type TabId = 'gate' | 'analytics' | 'colophon' | 'replay' | 'rl' | 'compliance' | 'security' | 'rules';

const TAB_META: Record<TabId, { label: string; title: string; subtitle: string }> = {
  gate: {
    label: 'Ostrakon Gate',
    title: 'Ostrakon Veto Gate',
    subtitle: 'Human-in-the-loop pause queue, deterministic policy sandbox, and fail-closed verdict adjudication.',
  },
  analytics: {
    label: 'Analytics',
    title: 'Governance Analytics',
    subtitle: 'Live decision distribution, Colophon sequence cadence, rule hit frequency, and observed risk posture.',
  },
  colophon: {
    label: 'Colophon Chain',
    title: 'Colophon Audit Chain',
    subtitle: 'Append-only SHA-256 hash chain, Ed25519 attestation, Merkle seals, and integrity verification.',
  },
  replay: {
    label: 'Policy Replay',
    title: 'Policy Replay Studio',
    subtitle: 'Evaluate candidate YAML policies against historical Colophon records without side effects.',
  },
  rl: {
    label: 'RL Studio',
    title: 'RL Policy Studio',
    subtitle: 'Shadow-mode offline Q-learning advisor trained on Colophon history. Live enforcement stays deterministic.',
  },
  compliance: {
    label: 'Assurance',
    title: 'Assurance & Compliance',
    subtitle: 'Live cryptographic control matrix, Merkle checkpoint registry, and board-ready audit exports.',
  },
  security: {
    label: 'Security',
    title: 'Security Center',
    subtitle: 'Live HTTP header audit, automated firewall probes, local secret & card scanner, and server safeguards.',
  },
  rules: {
    label: 'Rules & SDK',
    title: 'Active Rules & SDK',
    subtitle: 'Live deterministic policy ruleset and TypeScript, Python, MCP, and CLI integration reference.',
  },
};

export function App() {
  const [tab, setTab] = useState<TabId>('gate');
  const [health, setHealth] = useState<HealthInfo | null>(null);
  const [shards, setShards] = useState<OstrakonShard[]>([]);
  const [entries, setEntries] = useState<ColophonEntry[]>([]);
  const [verification, setVerification] = useState<VerificationReport | null>(null);
  const [activePolicy, setActivePolicy] = useState<PolicyDocument | null>(null);
  const [rawYaml, setRawYaml] = useState('');
  const [defaultYaml, setDefaultYaml] = useState('');
  const [strictYaml, setStrictYaml] = useState('');
  const [wsLive, setWsLive] = useState(false);
  const [demoRunning, setDemoRunning] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [colophonJumpFilter, setColophonJumpFilter] = useState<string | undefined>(undefined);
  const [replayDraftYaml, setReplayDraftYaml] = useState<string | undefined>(undefined);

  const refreshAll = useCallback(async () => {
    try {
      const [healthRes, shardsRes, entriesRes, policiesRes] = await Promise.all([
        fetch('/api/health'),
        fetch('/api/shards?status=all'),
        fetch('/api/colophon/entries?limit=500'),
        fetch('/api/policies'),
      ]);

      if (healthRes.ok) {
        const h = (await healthRes.json()) as HealthInfo;
        setHealth(h);
        setVerification(h.verification);
      }
      if (shardsRes.ok) {
        const s = (await shardsRes.json()) as { shards: OstrakonShard[] };
        setShards(s.shards);
      }
      if (entriesRes.ok) {
        const c = (await entriesRes.json()) as { entries: ColophonEntry[] };
        setEntries(c.entries);
      }
      if (policiesRes.ok) {
        const p = (await policiesRes.json()) as {
          activePolicy: PolicyDocument;
          rawYaml: string;
          presets: { defaultYaml: string; strictYaml: string };
        };
        setActivePolicy(p.activePolicy);
        setRawYaml(p.rawYaml);
        setDefaultYaml(p.presets.defaultYaml);
        setStrictYaml(p.presets.strictYaml);
      }
      setLoadError(null);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Unable to reach gate server');
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  // Global Cmd/Ctrl+K shortcut for Command Palette
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  // Resilient WebSocket connection with automatic exponential-backoff reconnect
  useEffect(() => {
    let disposed = false;
    let activeSocket: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let attempt = 0;

    const connect = () => {
      if (disposed) return;
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const ws = new WebSocket(`${proto}//${window.location.host}/ws`);
      activeSocket = ws;

      ws.onopen = () => {
        attempt = 0;
        setWsLive(true);
      };

      ws.onclose = () => {
        setWsLive(false);
        if (disposed) return;
        const delayMs = Math.min(5000, 1500 * Math.pow(1.5, attempt));
        attempt += 1;
        reconnectTimer = window.setTimeout(connect, delayMs);
      };

      ws.onerror = () => {
        ws.close();
      };

      ws.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data as string) as { type: string; data: unknown };
          if (msg.type === 'shard.created' || msg.type === 'shard.resolved') {
            const shard = msg.data as OstrakonShard;
            setShards((prev) => {
              const exists = prev.some((s) => s.id === shard.id);
              if (!exists) return [shard, ...prev];
              return prev.map((s) => (s.id === shard.id ? shard : s));
            });
          } else if (msg.type === 'colophon.appended') {
            const entry = msg.data as ColophonEntry;
            setEntries((prev) => (prev.some((e) => e.seq === entry.seq) ? prev : [...prev, entry]));
            void fetch('/api/colophon/verify')
              .then((r) => r.json())
              .then((v) => setVerification(v as VerificationReport));
          } else if (msg.type === 'policy.activated') {
            void refreshAll();
          }
        } catch {
          // Ignore malformed frame
        }
      };
    };

    connect();
    return () => {
      disposed = true;
      if (reconnectTimer !== null) window.clearTimeout(reconnectTimer);
      activeSocket?.close();
    };
  }, [refreshAll]);

  // Fallback synchronization polling when WS is unavailable or as a low-frequency consistency check
  useEffect(() => {
    const intervalMs = wsLive ? 15000 : 4000;
    const id = window.setInterval(() => {
      void refreshAll();
    }, intervalMs);
    return () => window.clearInterval(id);
  }, [wsLive, refreshAll]);

  const navigateWithFilter = useCallback((nextTab: TabId, options?: { colophonFilter?: string }) => {
    if (options?.colophonFilter) {
      setColophonJumpFilter(options.colophonFilter);
    }
    setTab(nextTab);
  }, []);

  const consumeColophonJumpFilter = useCallback(() => {
    setColophonJumpFilter(undefined);
  }, []);

  const handleSendDraftToReplay = useCallback((yaml: string) => {
    setReplayDraftYaml(yaml);
    setTab('replay');
  }, []);

  const consumeReplayDraft = useCallback(() => {
    setReplayDraftYaml(undefined);
  }, []);

  const handleVerdict = async (
    shardId: string,
    verdict: 'approved' | 'vetoed',
    reviewer: string,
    reason: string,
  ) => {
    const res = await fetch(`/api/shards/${encodeURIComponent(shardId)}/verdict`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ verdict, reviewer, reason }),
    });
    if (!res.ok) {
      let message = `Verdict submission failed (${res.status})`;
      try {
        const errBody = (await res.json()) as { error?: string };
        if (errBody.error) message = errBody.error;
      } catch {
        // Keep fallback HTTP error message
      }
      throw new Error(message);
    }
    const updated = (await res.json()) as OstrakonShard;
    setShards((prev) => prev.map((s) => (s.id === updated.id ? updated : s)));
    void refreshAll();
  };

  const handleLaunchDemo = async () => {
    setDemoRunning(true);
    try {
      await fetch('/api/demo/run', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ scenario: 'sre-finops' }),
      });
      setTab('gate');
      window.setTimeout(() => void refreshAll(), 600);
      window.setTimeout(() => void refreshAll(), 2400);
    } finally {
      window.setTimeout(() => setDemoRunning(false), 1200);
    }
  };

  const handleProposeTool = async (input: {
    tool: string;
    agentId: string;
    args: Record<string, unknown>;
  }): Promise<ProposeEvaluationResult> => {
    const res = await fetch('/api/gate/propose', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(input),
    });
    const data = (await res.json()) as ProposeEvaluationResult & { error?: string };
    if (!res.ok) {
      throw new Error(data.error ?? 'Tool proposal evaluation failed');
    }
    window.setTimeout(() => void refreshAll(), 350);
    return data;
  };

  const handleVerify = async () => {
    const res = await fetch('/api/colophon/verify');
    if (res.ok) setVerification((await res.json()) as VerificationReport);
  };

  const handleSeal = async () => {
    const res = await fetch('/api/colophon/seal', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({}),
    });
    if (!res.ok) throw new Error('Seal failed');
    const data = (await res.json()) as { stamp: string };
    await refreshAll();
    return data;
  };

  const handleSimulateTamper = async () => {
    const res = await fetch('/api/colophon/simulate-tamper', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({}),
    });
    if (!res.ok) throw new Error('Tamper simulation failed');
    return (await res.json()) as {
      tamperedSeq: number;
      tamperedEventType: string;
      report: VerificationReport;
    };
  };

  const handleRunReplay = async (policyYaml: string) => {
    const res = await fetch('/api/replay', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ policyYaml }),
    });
    const data = (await res.json()) as { report?: ReplayReport; error?: string };
    if (!res.ok || !data.report) {
      throw new Error(data.error ?? 'Replay failed');
    }
    return { report: data.report };
  };

  const handleActivatePolicy = async (yaml: string) => {
    const res = await fetch('/api/policies/activate', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ yaml }),
    });
    if (!res.ok) {
      const err = (await res.json()) as { error?: string };
      throw new Error(err.error ?? 'Policy activation failed');
    }
    await refreshAll();
  };

  const pendingCount = shards.filter((s) => s.status === 'pending').length;
  const activeMeta = TAB_META[tab];

  const streamLabel = loadError
    ? 'Offline'
    : wsLive
      ? 'Live · WebSocket'
      : 'Synced · HTTP';

  return (
    <div className="workspace-shell">
      <aside className="sidebar">
        <div className="sidebar-brand">
          <div className="brand-mark" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none">
              <path
                d="M12 2.5L20 6.5V13.5C20 17.8 16.6 20.8 12 22C7.4 20.8 4 17.8 4 13.5V6.5L12 2.5Z"
                stroke="#FFFFFF"
                strokeWidth="2"
              />
              <path
                d="M9 12L11.2 14.2L15.5 9.8"
                stroke="#FFFFFF"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          </div>
          <span className="brand-wordmark">Ostrakol</span>
        </div>

        <nav className="sidebar-nav" aria-label="Primary navigation">
          <div className="nav-section-label">Operations</div>
          <button className={`nav-item ${tab === 'gate' ? 'active' : ''}`} onClick={() => setTab('gate')}>
            <span className="nav-item-label">
              <ShieldAlert size={15} /> Ostrakon Gate
            </span>
            {pendingCount > 0 && <span className="nav-count">{pendingCount}</span>}
          </button>

          <button className={`nav-item ${tab === 'analytics' ? 'active' : ''}`} onClick={() => setTab('analytics')}>
            <span className="nav-item-label">
              <BarChart3 size={15} /> Analytics
            </span>
          </button>

          <div className="nav-section-label" style={{ marginTop: 10 }}>Governance</div>
          <button className={`nav-item ${tab === 'colophon' ? 'active' : ''}`} onClick={() => setTab('colophon')}>
            <span className="nav-item-label">
              <Link2 size={15} /> Colophon Chain
            </span>
          </button>

          <button className={`nav-item ${tab === 'replay' ? 'active' : ''}`} onClick={() => setTab('replay')}>
            <span className="nav-item-label">
              <GitCompareArrows size={15} /> Policy Replay
            </span>
          </button>

          <button className={`nav-item ${tab === 'rl' ? 'active' : ''}`} onClick={() => setTab('rl')}>
            <span className="nav-item-label">
              <BrainCircuit size={15} /> RL Studio
            </span>
          </button>

          <button className={`nav-item ${tab === 'compliance' ? 'active' : ''}`} onClick={() => setTab('compliance')}>
            <span className="nav-item-label">
              <FileCheck2 size={15} /> Assurance
            </span>
          </button>

          <button className={`nav-item ${tab === 'security' ? 'active' : ''}`} onClick={() => setTab('security')}>
            <span className="nav-item-label">
              <ShieldCheck size={15} /> Security Center
            </span>
          </button>

          <button className={`nav-item ${tab === 'rules' ? 'active' : ''}`} onClick={() => setTab('rules')}>
            <span className="nav-item-label">
              <Terminal size={15} /> Rules &amp; SDK
            </span>
          </button>
        </nav>

        <div className="sidebar-footer">
          <div className="telemetry-row">
            <span className="telemetry-key">Stream</span>
            <span className="telemetry-val">
              <span className={`live-dot ${!loadError ? 'connected' : ''}`} />
              {streamLabel}
            </span>
          </div>
          <div className="telemetry-row">
            <span className="telemetry-key">Audit chain</span>
            <span className="telemetry-val">
              {verification?.valid === false
                ? 'Tamper detected'
                : `Intact (${verification?.totalEntries ?? entries.length})`}
            </span>
          </div>
          {health && (
            <div className="telemetry-row">
              <span className="telemetry-key">Policy</span>
              <span className="telemetry-val" title={`${health.policy.name} (${health.policy.hash})`}>
                <span className="telemetry-text">
                  {health.policy.name} · {health.policy.hash.slice(0, 7)}
                </span>
              </span>
            </div>
          )}
          <div className="telemetry-row" style={{ marginTop: 2 }}>
            <span className="telemetry-key">Maintainer</span>
            <a
              href="mailto:shabbirmia520@gmail.com"
              className="telemetry-val"
              title="Md Shabbir Mia — shabbirmia520@gmail.com"
              style={{ color: 'var(--text-primary)', textDecoration: 'none' }}
            >
              Md Shabbir Mia
            </a>
          </div>
        </div>
      </aside>

      <div className="workspace-main">
        <header className="topbar">
          <div className="topbar-breadcrumb">
            <span>Control Plane</span>
            <span aria-hidden="true">/</span>
            <strong>{activeMeta.label}</strong>
          </div>
          <div className="topbar-actions">
            <button
              className="cmd-trigger"
              onClick={() => setPaletteOpen(true)}
              aria-label="Open command palette"
            >
              <Search size={13} />
              <span className="cmd-trigger-text">Quick jump…</span>
              <kbd className="kbd-hint">⌘K</kbd>
            </button>
            <button className="btn btn-primary" disabled={demoRunning} onClick={() => void handleLaunchDemo()}>
              <Play size={14} /> {demoRunning ? 'Running...' : 'Simulate Agent'}
            </button>
          </div>
        </header>

        <main className="main-content">
          <div className="page-header">
            <div>
              <h1 className="page-title">{activeMeta.title}</h1>
              <p className="page-subtitle">{activeMeta.subtitle}</p>
            </div>
          </div>

          {loadError && (
            <div className="alert-box" style={{ marginBottom: 20 }}>
              <strong>Connection error:</strong> {loadError}
            </div>
          )}

          <div key={tab} className="view-stage">
            {tab === 'gate' && (
              <OstrakonGateView
                shards={shards}
                health={health}
                onVerdict={handleVerdict}
                onLaunchDemo={handleLaunchDemo}
                onProposeTool={handleProposeTool}
                onNavigateTab={setTab}
                demoRunning={demoRunning}
              />
            )}
            {tab === 'analytics' && (
              <AnalyticsView
                entries={entries}
                shards={shards}
                policy={activePolicy}
                onInspectInColophon={(filterQuery) => navigateWithFilter('colophon', { colophonFilter: filterQuery })}
              />
            )}
            {tab === 'colophon' && (
              <ColophonChainView
                entries={entries}
                verification={verification}
                onVerify={handleVerify}
                onSeal={handleSeal}
                onSimulateTamper={handleSimulateTamper}
                initialSearch={colophonJumpFilter}
                onConsumeInitialSearch={consumeColophonJumpFilter}
              />
            )}
            {tab === 'replay' && (
              <ReplayView
                activeYaml={rawYaml}
                defaultYaml={defaultYaml}
                strictYaml={strictYaml}
                entriesCount={entries.length}
                onRunReplay={handleRunReplay}
                onActivatePolicy={handleActivatePolicy}
                incomingDraftYaml={replayDraftYaml}
                onConsumeIncomingDraft={consumeReplayDraft}
              />
            )}
            {tab === 'rl' && (
              <RlStudioView
                entries={entries}
                shards={shards}
                policy={activePolicy}
                activeYaml={rawYaml}
                onSendDraftToReplay={handleSendDraftToReplay}
              />
            )}
            {tab === 'compliance' && (
              <ComplianceView
                entries={entries}
                shards={shards}
                policy={activePolicy}
                verification={verification}
                onSeal={handleSeal}
              />
            )}
            {tab === 'security' && <SecurityCenterView onProposeTool={handleProposeTool} />}
            {tab === 'rules' && <RulesSdkView policy={activePolicy} rawYaml={rawYaml} />}
          </div>
        </main>
      </div>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        entries={entries}
        policy={activePolicy}
        onNavigate={navigateWithFilter}
        onLaunchDemo={handleLaunchDemo}
        onVerify={handleVerify}
        onSeal={handleSeal}
        onExportCsv={() => exportColophonCsv(entries)}
        onExportReport={() =>
          exportComplianceMarkdown({ policy: activePolicy, verification, entries, shards })
        }
      />
    </div>
  );
}
