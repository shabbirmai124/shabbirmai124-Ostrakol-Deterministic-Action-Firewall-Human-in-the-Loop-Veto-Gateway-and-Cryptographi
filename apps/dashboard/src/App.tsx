import { useCallback, useEffect, useState } from 'react';
import { GitCompareArrows, Link2, Play, ShieldAlert, ShieldCheck, Terminal } from 'lucide-react';
import type {
  ColophonEntry,
  HealthInfo,
  OstrakonShard,
  PolicyDocument,
  ReplayReport,
  VerificationReport,
} from './types.ts';
import { OstrakonGateView } from './components/OstrakonGateView.tsx';
import { ColophonChainView } from './components/ColophonChainView.tsx';
import { ReplayView } from './components/ReplayView.tsx';
import { RulesSdkView } from './components/RulesSdkView.tsx';

type TabId = 'gate' | 'colophon' | 'replay' | 'rules';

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

  const refreshAll = useCallback(async () => {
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
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${window.location.host}/ws`);
    ws.onopen = () => setWsLive(true);
    ws.onclose = () => setWsLive(false);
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
    return () => ws.close();
  }, [refreshAll]);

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
    if (res.ok) {
      const updated = (await res.json()) as OstrakonShard;
      setShards((prev) => prev.map((s) => (s.id === updated.id ? updated : s)));
    }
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
    } finally {
      setTimeout(() => setDemoRunning(false), 1200);
    }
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

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand-group">
          <div className="brand-mark" aria-hidden="true">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none">
              <path
                d="M12 2.5L20 6.5V13.5C20 17.8 16.6 20.8 12 22C7.4 20.8 4 17.8 4 13.5V6.5L12 2.5Z"
                stroke="#E06D3B"
                strokeWidth="1.8"
              />
              <path d="M9 12L11.2 14.2L15.5 9.8" stroke="#10B981" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </div>
          <div>
            <div className="brand-title">
              <h1>OSTRAKOL</h1>
              <span className="brand-pronounce">OSS-truh-kawl</span>
            </div>
            <p className="brand-tagline">Deterministic veto and cryptographic proof for autonomous AI.</p>
          </div>
        </div>

        <div className="topbar-meta">
          <span className="status-pill">
            <span className={`status-dot ${wsLive ? 'live' : ''}`} />
            {wsLive ? 'LIVE GATE WS' : 'RECONNECTING'}
          </span>

          <span className={`status-pill ${verification?.valid === false ? 'tampered' : 'verified'}`}>
            {verification?.valid === false ? <ShieldAlert size={14} /> : <ShieldCheck size={14} />}
            {verification?.valid === false ? 'CHAIN TAMPERED' : `SHA-256 INTACT (${verification?.totalEntries ?? 0})`}
          </span>

          {health && (
            <span className="status-pill mono" style={{ fontSize: 11.5 }}>
              policy: {health.policy.name} ({health.policy.hash.slice(0, 8)})
            </span>
          )}

          <button className="btn btn-primary btn-sm" disabled={demoRunning} onClick={() => void handleLaunchDemo()}>
            <Play size={13} /> {demoRunning ? 'Agent Running...' : 'Simulate Agent'}
          </button>
        </div>
      </header>

      <nav className="nav-bar">
        <div className="nav-tabs">
          <button className={`nav-tab ${tab === 'gate' ? 'active' : ''}`} onClick={() => setTab('gate')}>
            <ShieldAlert size={15} /> Ostrakon Gate
            {pendingCount > 0 && <span className="count-badge">{pendingCount}</span>}
          </button>
          <button className={`nav-tab ${tab === 'colophon' ? 'active' : ''}`} onClick={() => setTab('colophon')}>
            <Link2 size={15} /> Colophon Audit Chain
          </button>
          <button className={`nav-tab ${tab === 'replay' ? 'active' : ''}`} onClick={() => setTab('replay')}>
            <GitCompareArrows size={15} /> Policy Replay
          </button>
          <button className={`nav-tab ${tab === 'rules' ? 'active' : ''}`} onClick={() => setTab('rules')}>
            <Terminal size={15} /> Rules &amp; SDK
          </button>
        </div>
      </nav>

      <main className="main-content">
        {tab === 'gate' && (
          <OstrakonGateView
            shards={shards}
            onVerdict={handleVerdict}
            onLaunchDemo={handleLaunchDemo}
            demoRunning={demoRunning}
          />
        )}
        {tab === 'colophon' && (
          <ColophonChainView
            entries={entries}
            verification={verification}
            onVerify={handleVerify}
            onSeal={handleSeal}
            onSimulateTamper={handleSimulateTamper}
          />
        )}
        {tab === 'replay' && (
          <ReplayView
            activeYaml={rawYaml}
            defaultYaml={defaultYaml}
            strictYaml={strictYaml}
            onRunReplay={handleRunReplay}
            onActivatePolicy={handleActivatePolicy}
          />
        )}
        {tab === 'rules' && <RulesSdkView policy={activePolicy} />}
      </main>
    </div>
  );
}
