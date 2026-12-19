import { useEffect, useMemo, useRef, useState } from 'react';
import {
  BarChart3,
  BrainCircuit,
  Download,
  FileCheck2,
  GitCompareArrows,
  Link2,
  Lock,
  Play,
  Search,
  ShieldAlert,
  Stamp,
  Terminal,
} from 'lucide-react';
import type { TabId } from '../App.tsx';
import type { ColophonEntry, PolicyDocument } from '../types.ts';

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  entries: ColophonEntry[];
  policy: PolicyDocument | null;
  onNavigate: (tab: TabId, options?: { colophonFilter?: string }) => void;
  onLaunchDemo: () => Promise<void>;
  onVerify: () => Promise<void>;
  onSeal: () => Promise<{ stamp: string }>;
  onExportCsv: () => void;
  onExportReport: () => void;
}

interface PaletteAction {
  id: string;
  group: string;
  label: string;
  meta: string;
  icon: typeof Search;
  keywords: string;
  run: () => void;
}

export function CommandPalette({
  open,
  onClose,
  entries,
  policy,
  onNavigate,
  onLaunchDemo,
  onVerify,
  onSeal,
  onExportCsv,
  onExportReport,
}: CommandPaletteProps) {
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!open) {
      setQuery('');
      setActiveIndex(0);
      return;
    }
    const timer = window.setTimeout(() => inputRef.current?.focus(), 20);
    return () => window.clearTimeout(timer);
  }, [open]);

  const actions = useMemo<PaletteAction[]>(() => {
    const base: PaletteAction[] = [
      {
        id: 'nav-gate',
        group: 'Navigation',
        label: 'Ostrakon Gate',
        meta: 'Veto queue & sandbox',
        icon: ShieldAlert,
        keywords: 'gate queue veto pause sandbox shards',
        run: () => onNavigate('gate'),
      },
      {
        id: 'nav-analytics',
        group: 'Navigation',
        label: 'Governance Analytics',
        meta: 'Telemetry & risk posture',
        icon: BarChart3,
        keywords: 'analytics chart metrics posture agents tools rules',
        run: () => onNavigate('analytics'),
      },
      {
        id: 'nav-colophon',
        group: 'Navigation',
        label: 'Colophon Chain',
        meta: 'SHA-256 ledger inspector',
        icon: Link2,
        keywords: 'audit chain colophon ledger hash sha256 merkle',
        run: () => onNavigate('colophon'),
      },
      {
        id: 'nav-replay',
        group: 'Navigation',
        label: 'Policy Replay',
        meta: 'Dry-run YAML simulator',
        icon: GitCompareArrows,
        keywords: 'replay simulator yaml strict diff drift',
        run: () => onNavigate('replay'),
      },
      {
        id: 'nav-rl',
        group: 'Navigation',
        label: 'RL Policy Studio',
        meta: 'Offline Q-learning advisor',
        icon: BrainCircuit,
        keywords: 'rl reinforcement learning q-learning bandit bellman advisor',
        run: () => onNavigate('rl'),
      },
      {
        id: 'nav-compliance',
        group: 'Navigation',
        label: 'Assurance & Compliance',
        meta: 'Controls & audit exports',
        icon: FileCheck2,
        keywords: 'compliance assurance report pdf csv seal audit',
        run: () => onNavigate('compliance'),
      },
      {
        id: 'nav-security',
        group: 'Navigation',
        label: 'Security Center',
        meta: 'Headers, probes & scanner',
        icon: Lock,
        keywords: 'security headers csp probe redteam secret luhn scanner firewall rate limit',
        run: () => onNavigate('security'),
      },
      {
        id: 'nav-rules',
        group: 'Navigation',
        label: 'Rules & SDK',
        meta: 'Active policy & integration',
        icon: Terminal,
        keywords: 'rules sdk typescript python mcp cli yaml',
        run: () => onNavigate('rules'),
      },
      {
        id: 'act-demo',
        group: 'Actions',
        label: 'Launch Live Agent Scenario',
        meta: 'Trigger paused shard & audit flow',
        icon: Play,
        keywords: 'simulate demo agent run scenario',
        run: () => {
          void onLaunchDemo();
        },
      },
      {
        id: 'act-verify',
        group: 'Actions',
        label: 'Verify SHA-256 Audit Chain',
        meta: 'Check every link & Merkle seal',
        icon: Lock,
        keywords: 'verify integrity tamper check chain',
        run: () => {
          onNavigate('colophon');
          void onVerify();
        },
      },
      {
        id: 'act-seal',
        group: 'Actions',
        label: 'Seal Colophon Emblem',
        meta: 'Append new Merkle checkpoint',
        icon: Stamp,
        keywords: 'seal merkle checkpoint emblem stamp',
        run: () => {
          onNavigate('colophon');
          void onSeal();
        },
      },
      {
        id: 'act-csv',
        group: 'Exports',
        label: 'Export Colophon Ledger (CSV)',
        meta: `${entries.length} entries`,
        icon: Download,
        keywords: 'export download csv spreadsheet ledger',
        run: () => onExportCsv(),
      },
      {
        id: 'act-md',
        group: 'Exports',
        label: 'Export Executive Assurance Report (Markdown)',
        meta: 'Board-ready brief',
        icon: FileCheck2,
        keywords: 'export download markdown report executive brief',
        run: () => onExportReport(),
      },
    ];

    const q = query.trim().toLowerCase();
    if (!q) return base;

    const matchedRules: PaletteAction[] = (policy?.rules ?? [])
      .filter((r) => r.id.toLowerCase().includes(q) || r.reason.toLowerCase().includes(q) || r.action.toLowerCase().includes(q))
      .slice(0, 4)
      .map((r) => ({
        id: `rule-${r.id}`,
        group: 'Policy Rules',
        label: r.id,
        meta: `${r.action.toUpperCase()} · ${r.severity.toUpperCase()}`,
        icon: Terminal,
        keywords: `${r.id} ${r.reason}`,
        run: () => onNavigate('rules'),
      }));

    const seenAgents = new Set<string>();
    const matchedAgents: PaletteAction[] = [];
    for (const e of entries) {
      const aid = e.actor.agentId;
      if (!seenAgents.has(aid) && aid.toLowerCase().includes(q)) {
        seenAgents.add(aid);
        matchedAgents.push({
          id: `agent-${aid}`,
          group: 'Observed Agents',
          label: aid,
          meta: 'Filter Colophon chain',
          icon: Link2,
          keywords: aid,
          run: () => onNavigate('colophon', { colophonFilter: aid }),
        });
      }
      if (matchedAgents.length >= 4) break;
    }

    const matchedBase = base.filter(
      (a) =>
        a.label.toLowerCase().includes(q) ||
        a.meta.toLowerCase().includes(q) ||
        a.keywords.includes(q),
    );

    return [...matchedBase, ...matchedRules, ...matchedAgents];
  }, [query, entries, policy, onNavigate, onLaunchDemo, onVerify, onSeal, onExportCsv, onExportReport]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        setActiveIndex((prev) => (actions.length ? (prev + 1) % actions.length : 0));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setActiveIndex((prev) => (actions.length ? (prev - 1 + actions.length) % actions.length : 0));
      } else if (e.key === 'Enter' && actions[activeIndex]) {
        e.preventDefault();
        actions[activeIndex].run();
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, actions, activeIndex, onClose]);

  if (!open) return null;

  return (
    <div className="modal-backdrop palette-backdrop" onClick={onClose}>
      <div
        className="palette-card"
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
      >
        <div className="palette-input-row">
          <Search size={16} color="var(--text-muted)" />
          <input
            ref={inputRef}
            className="palette-input"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search views, actions, policy rules, or agents..."
            aria-label="Command search"
          />
          <kbd className="kbd-hint">ESC</kbd>
        </div>

        <div className="palette-list">
          {actions.length === 0 ? (
            <div className="palette-empty">No matching commands, rules, or agents.</div>
          ) : (
            actions.map((action, idx) => {
              const Icon = action.icon;
              const showGroup = idx === 0 || actions[idx - 1].group !== action.group;
              return (
                <div key={action.id}>
                  {showGroup && <div className="palette-group">{action.group}</div>}
                  <button
                    className={`palette-item ${idx === activeIndex ? 'active' : ''}`}
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => {
                      action.run();
                      onClose();
                    }}
                  >
                    <span className="palette-item-left">
                      <Icon size={14} />
                      <span className="palette-item-label">{action.label}</span>
                    </span>
                    <span className="palette-item-meta mono">{action.meta}</span>
                  </button>
                </div>
              );
            })
          )}
        </div>

        <div className="palette-footer">
          <span>
            <kbd className="kbd-hint">↑↓</kbd> Navigate
          </span>
          <span>
            <kbd className="kbd-hint">↵</kbd> Execute
          </span>
          <span>
            <kbd className="kbd-hint">ESC</kbd> Close
          </span>
        </div>
      </div>
    </div>
  );
}
