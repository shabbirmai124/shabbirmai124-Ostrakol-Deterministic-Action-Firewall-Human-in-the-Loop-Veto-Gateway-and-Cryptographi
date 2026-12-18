import { useState } from 'react';
import { Check, Copy, FileCode2, Shield } from 'lucide-react';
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

export function RulesSdkView({ policy }: RulesSdkViewProps) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const copy = (key: string, text: string) => {
    void navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
  };

  return (
    <div style={{ display: 'grid', gap: 18 }}>
      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">
            <Shield size={18} color="var(--emerald)" /> Active Policy Ruleset —{' '}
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
                </tr>
              </thead>
              <tbody>
                {policy.rules.map((r) => (
                  <tr key={r.id}>
                    <td className="mono" style={{ fontWeight: 600 }}>
                      {r.id}
                    </td>
                    <td>
                      <span className={`badge badge-${r.action}`}>{r.action}</span>
                    </td>
                    <td>
                      <span className={`badge badge-${r.severity}`}>{r.severity}</span>
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {JSON.stringify(r.match.tool ?? '*')}
                    </td>
                    <td style={{ color: 'var(--text-secondary)' }}>{r.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(380px, 1fr))', gap: 16 }}>
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">
              <FileCode2 size={16} /> @ostrakol/sdk TypeScript Quickstart
            </h3>
            <button className="btn btn-sm" onClick={() => copy('sdk', SDK_SNIPPET)}>
              {copiedKey === 'sdk' ? <Check size={13} color="var(--emerald)" /> : <Copy size={13} />}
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
              {copiedKey === 'cli' ? <Check size={13} color="var(--emerald)" /> : <Copy size={13} />}
              {copiedKey === 'cli' ? 'Copied' : 'Copy'}
            </button>
          </div>
          <pre className="code-block">{CLI_SNIPPET}</pre>
        </div>
      </div>
    </div>
  );
}
