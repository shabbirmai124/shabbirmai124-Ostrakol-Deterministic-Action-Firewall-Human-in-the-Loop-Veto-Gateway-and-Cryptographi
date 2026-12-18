import { Fragment, useState } from 'react';
import { Check, ChevronDown, ChevronRight, Copy, FileCode2, Shield } from 'lucide-react';
import type { PolicyDocument } from '../types.ts';

interface RulesSdkViewProps {
  policy: PolicyDocument | null;
}

const SDK_SNIPPET = `import { createOstrakol, handleOpenAIToolCalls } from '@ostrakol/sdk';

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

export function RulesSdkView({ policy }: RulesSdkViewProps) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [expandedRuleId, setExpandedRuleId] = useState<string | null>(null);

  const copy = (key: string, text: string) => {
    void navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
  };

  const vetoRules = policy?.rules.filter((r) => r.action === 'veto').length ?? 0;
  const pauseRules = policy?.rules.filter((r) => r.action === 'pause').length ?? 0;
  const allowRules = policy?.rules.filter((r) => r.action === 'allow').length ?? 0;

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
          <h2 className="panel-title">
            <Shield size={17} /> Active Policy Ruleset —{' '}
            <span className="mono">{policy?.name ?? 'loading'}</span>
          </h2>
          {policy && (
            <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
              default_action={policy.default_action} · hash={policy.policyHash.slice(0, 16)}…
            </span>
          )}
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
                {policy.rules.map((r) => {
                  const isOpen = expandedRuleId === r.id;
                  return (
                    <Fragment key={r.id}>
                      <tr style={{ cursor: 'pointer' }} onClick={() => setExpandedRuleId(isOpen ? null : r.id)}>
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
                        <tr>
                          <td colSpan={6} style={{ background: 'var(--bg-subtle)', padding: 16 }}>
                            <pre className="code-block">{JSON.stringify(r, null, 2)}</pre>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="split-grid">
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">
              <FileCode2 size={16} /> @ostrakol/sdk TypeScript Quickstart
            </h3>
            <button className="btn btn-sm" onClick={() => copy('sdk', SDK_SNIPPET)}>
              {copiedKey === 'sdk' ? <Check size={13} /> : <Copy size={13} />}
              {copiedKey === 'sdk' ? 'Copied' : 'Copy'}
            </button>
          </div>
          <pre className="code-block">{SDK_SNIPPET}</pre>
        </div>

        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">
              <FileCode2 size={16} /> CLI &amp; MCP Proxy Commands
            </h3>
            <button className="btn btn-sm" onClick={() => copy('cli', CLI_SNIPPET)}>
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
