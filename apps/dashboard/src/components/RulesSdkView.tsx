import { Fragment, useMemo, useState } from 'react';
import { Check, ChevronDown, ChevronRight, Copy, Download, FileCode2, Search, Shield } from 'lucide-react';
import type { PolicyAction, PolicyDocument } from '../types.ts';
import { copyTextSafe, exportPolicyYaml } from '../utils/export.ts';

interface RulesSdkViewProps {
  policy: PolicyDocument | null;
  rawYaml?: string;
}

const TS_SDK_SNIPPET = `import { createOstrakol, handleOpenAIToolCalls } from '@ostrakol/sdk';

const ostrakol = await createOstrakol({
  policyPath: './ostrakol.yaml',
  serverUrl: 'http://127.0.0.1:4310',
  agentId: 'billing-ops-agent',
});

// 1. Direct tool call guard
const result = await ostrakol.executeToolCall({
  tool: 'stripe.refund',
  args: { amount: 2450, invoice: 'inv_9014' },
  execute: async (args) => stripe.refunds.create(args),
});

// 2. Or drop-in OpenAI / Anthropic / Gemini / MCP adapter
const toolMessages = await handleOpenAIToolCalls(ostrakol, response.tool_calls, handlers);`;

const PY_SDK_SNIPPET = `from ostrakol_sdk import OstrakolClient, OstrakolVetoError

client = OstrakolClient()
session = client.create_session(
    "demo-agent",
    max_budget_micros=5_000_000_000,
)

try:
    result = client.execute_tool_call(
        session,
        "payments.refund",
        {"amount": 2_500, "invoice": "SIMULATED"},
        lambda approved_args: {
            "refunded": approved_args["amount"],
            "simulated": True,
        },
        estimated_cost_micros=2_500_000_000,
    )
except OstrakolVetoError as error:
    print(f"Blocked action {error.action_id or 'unknown'}: {error.reason}")
    raise`;

const MCP_CONFIG_SNIPPET = `{
  "mcpServers": {
    "postgres-guarded": {
      "command": "ostrakol",
      "args": [
        "mcp-proxy",
        "--server",
        "http://127.0.0.1:4310",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-postgres"
      ]
    }
  }
}`;

const CLI_SNIPPET = `# Initialize workspace, Ed25519 keys, ostrakol.yaml & strict.yaml
npx ostrakol init

# Launch Ostrakon Gate Server & Web Control Plane
ostrakol serve --port 4310

# Wrap any MCP stdio server behind Ostrakon Pause & Veto Gate
ostrakol mcp-proxy --server http://127.0.0.1:4310 -- npx -y @modelcontextprotocol/server-postgres

# Replay Colophon history against strict policy & verify SHA-256 integrity
ostrakol replay --policy ./strict.yaml
ostrakol verify`;

function actionTagClass(action: string): string {
  if (action === 'veto') return 'state-tag state-solid';
  if (action === 'pause') return 'state-tag state-outline';
  return 'state-tag state-muted';
}

export function RulesSdkView({ policy, rawYaml }: RulesSdkViewProps) {
  const [sdkLang, setSdkLang] = useState<'ts' | 'py' | 'mcp'>('ts');
  const [ruleSearch, setRuleSearch] = useState('');
  const [actionFilter, setActionFilter] = useState<'all' | PolicyAction>('all');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [expandedRuleId, setExpandedRuleId] = useState<string | null>(null);

  const copy = async (key: string, text: string) => {
    const ok = await copyTextSafe(text);
    if (ok) {
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(null), 1800);
    }
  };

  const filteredRules = useMemo(() => {
    const list = policy?.rules ?? [];
    const q = ruleSearch.trim().toLowerCase();
    return list.filter((r) => {
      if (actionFilter !== 'all' && r.action !== actionFilter) return false;
      if (!q) return true;
      return (
        r.id.toLowerCase().includes(q) ||
        r.reason.toLowerCase().includes(q) ||
        JSON.stringify(r.match).toLowerCase().includes(q)
      );
    });
  }, [policy, ruleSearch, actionFilter]);

  const vetoRules = policy?.rules.filter((r) => r.action === 'veto').length ?? 0;
  const pauseRules = policy?.rules.filter((r) => r.action === 'pause').length ?? 0;
  const allowRules = policy?.rules.filter((r) => r.action === 'allow').length ?? 0;
  const activeSdkSnippet =
    sdkLang === 'ts' ? TS_SDK_SNIPPET : sdkLang === 'py' ? PY_SDK_SNIPPET : MCP_CONFIG_SNIPPET;

  return (
    <div style={{ display: 'grid', gap: 20 }}>
      {policy && (
        <div className="kpi-grid" style={{ marginBottom: 0 }}>
          <div className="kpi-cell">
            <div className="kpi-label">Active Policy</div>
            <div className="kpi-value" style={{ fontSize: 18, paddingTop: 4 }}>
              {policy.name}
            </div>
            <div className="kpi-meta mono">{policy.policyHash.slice(0, 14)}…</div>
          </div>
          <div className="kpi-cell">
            <div className="kpi-label">Compiled Rules</div>
            <div className="kpi-value">{policy.rules.length}</div>
            <div className="kpi-meta">
              {vetoRules} veto · {pauseRules} pause · {allowRules} allow
            </div>
          </div>
          <div className="kpi-cell">
            <div className="kpi-label">Default Fallback</div>
            <div className="kpi-value" style={{ fontSize: 18, paddingTop: 4 }}>
              {policy.default_action.toUpperCase()}
            </div>
            <div className="kpi-meta">On unmatched tool calls</div>
          </div>
          <div className="kpi-cell">
            <div className="kpi-label">Gate Timeout</div>
            <div className="kpi-value">{Math.round(policy.timeout_ms / 1000)}s</div>
            <div className="kpi-meta">On expiry: {policy.timeout_action.toUpperCase()}</div>
          </div>
        </div>
      )}

      <div className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">
              <Shield size={17} /> Active Policy Ruleset —{' '}
              <span className="mono">{policy?.name ?? 'loading'}</span>
            </h2>
            {policy && (
              <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 2 }}>
                default_action={policy.default_action} · hash={policy.policyHash.slice(0, 20)}…
              </div>
            )}
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            {rawYaml && policy && (
              <button
                className="btn btn-sm"
                onClick={() => exportPolicyYaml(rawYaml, policy.name)}
              >
                <Download size={13} /> Download YAML
              </button>
            )}
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap', marginBottom: 14 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flex: 1, minWidth: 220 }}>
            <Search size={14} color="var(--text-muted)" />
            <input
              className="input"
              style={{ maxWidth: 320, minHeight: 34, padding: '6px 10px' }}
              value={ruleSearch}
              onChange={(e) => setRuleSearch(e.target.value)}
              placeholder="Filter rules by ID, tool, or rationale..."
              aria-label="Filter policy rules"
            />
          </div>
          <div className="segmented" role="tablist" aria-label="Filter rules by action">
            {(
              [
                ['all', `All (${policy?.rules.length ?? 0})`],
                ['veto', `Veto (${vetoRules})`],
                ['pause', `Pause (${pauseRules})`],
                ['allow', `Allow (${allowRules})`],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                className={`segmented-btn ${actionFilter === key ? 'active' : ''}`}
                onClick={() => setActionFilter(key)}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {policy && (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Rule ID</th>
                  <th>Action</th>
                  <th>Severity</th>
                  <th>Tool Matchers</th>
                  <th>Rationale</th>
                  <th style={{ width: 44 }} aria-label="Expand matcher details" />
                </tr>
              </thead>
              <tbody>
                {filteredRules.length === 0 ? (
                  <tr>
                    <td colSpan={6} style={{ color: 'var(--text-muted)', textAlign: 'center', padding: 24 }}>
                      No policy rules match the current filter.
                    </td>
                  </tr>
                ) : (
                  filteredRules.map((r) => {
                    const isOpen = expandedRuleId === r.id;
                    return (
                      <Fragment key={r.id}>
                        <tr className="clickable-row" onClick={() => setExpandedRuleId(isOpen ? null : r.id)}>
                          <td className="mono" style={{ fontWeight: 600 }}>
                            {r.id}
                          </td>
                          <td>
                            <span className={actionTagClass(r.action)}>{r.action.toUpperCase()}</span>
                          </td>
                          <td className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                            {r.severity.toUpperCase()}
                          </td>
                          <td className="mono" style={{ fontSize: 12 }}>
                            {JSON.stringify(r.match.tool ?? '*')}
                          </td>
                          <td style={{ color: 'var(--text-secondary)' }}>{r.reason}</td>
                          <td style={{ color: 'var(--text-muted)' }}>
                            {isOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                          </td>
                        </tr>
                        {isOpen && (
                          <tr className="expanded-row">
                            <td colSpan={6}>
                              <div style={{ display: 'grid', gap: 10 }}>
                                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                                  <button
                                    className="btn btn-sm"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      void copy(`rule-${r.id}`, JSON.stringify(r, null, 2));
                                    }}
                                  >
                                    {copiedKey === `rule-${r.id}` ? <Check size={13} /> : <Copy size={13} />}
                                    {copiedKey === `rule-${r.id}` ? 'Copied Rule' : 'Copy Rule JSON'}
                                  </button>
                                </div>
                                <pre className="code-block">{JSON.stringify(r, null, 2)}</pre>
                              </div>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="split-grid">
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">
              <FileCode2 size={16} /> SDK &amp; MCP Quickstart
            </h3>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <div className="segmented" role="tablist" aria-label="SDK language">
                <button
                  className={`segmented-btn ${sdkLang === 'ts' ? 'active' : ''}`}
                  onClick={() => setSdkLang('ts')}
                >
                  TypeScript
                </button>
                <button
                  className={`segmented-btn ${sdkLang === 'py' ? 'active' : ''}`}
                  onClick={() => setSdkLang('py')}
                >
                  Python
                </button>
                <button
                  className={`segmented-btn ${sdkLang === 'mcp' ? 'active' : ''}`}
                  onClick={() => setSdkLang('mcp')}
                >
                  MCP JSON
                </button>
              </div>
              <button className="btn btn-sm" onClick={() => void copy('sdk', activeSdkSnippet)}>
                {copiedKey === 'sdk' ? <Check size={13} /> : <Copy size={13} />}
                {copiedKey === 'sdk' ? 'Copied' : 'Copy'}
              </button>
            </div>
          </div>
          <pre className="code-block">{activeSdkSnippet}</pre>
        </div>

        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">
              <FileCode2 size={16} /> CLI &amp; MCP Proxy Commands
            </h3>
            <button className="btn btn-sm" onClick={() => void copy('cli', CLI_SNIPPET)}>
              {copiedKey === 'cli' ? <Check size={13} /> : <Copy size={13} />}
              {copiedKey === 'cli' ? 'Copied' : 'Copy'}
            </button>
          </div>
          <pre className="code-block">{CLI_SNIPPET}</pre>
        </div>
      </div>
    </div>
  );
}
