import type { ColophonEntry, OstrakonShard, PolicyDocument, ReplayReport, VerificationReport } from '../types.ts';

export async function copyTextSafe(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback below for restricted iframe clipboard contexts
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

function escapeCsvCell(raw: unknown): string {
  const str = raw === null || raw === undefined ? '' : typeof raw === 'string' ? raw : JSON.stringify(raw);
  // Neutralize spreadsheet formula injection characters
  const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  return `"${safe.replace(/"/g, '""')}"`;
}

function downloadBlob(content: string, mimeType: string, filename: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function exportColophonCsv(entries: ColophonEntry[]): void {
  const headers = ['seq', 'timestamp', 'eventType', 'runId', 'agentId', 'tool', 'decision', 'ruleId', 'entryHash', 'prevHash', 'keyId'];
  const rows = entries.map((e) => [
    e.seq,
    e.timestamp,
    e.eventType,
    e.runId,
    e.actor.agentId,
    typeof e.payload?.tool === 'string' ? e.payload.tool : '',
    typeof e.payload?.decision === 'string' ? e.payload.decision : '',
    typeof e.payload?.matchedRuleId === 'string'
      ? e.payload.matchedRuleId
      : typeof e.payload?.ruleId === 'string'
        ? e.payload.ruleId
        : '',
    e.entryHash,
    e.prevHash,
    e.keyId ?? '',
  ]);
  const csv = [headers.map(escapeCsvCell).join(','), ...rows.map((r) => r.map(escapeCsvCell).join(','))].join('\n');
  downloadBlob(csv, 'text/csv;charset=utf-8', `ostrakol-colophon-${new Date().toISOString().slice(0, 10)}.csv`);
}

export function exportReplayDiffCsv(report: ReplayReport): void {
  const headers = ['seq', 'timestamp', 'runId', 'tool', 'originalDecision', 'replayedDecision', 'drifted', 'replayedRuleId', 'replayedSeverity', 'replayedReason'];
  const rows = report.items.map((item) => [
    item.seq,
    item.timestamp,
    item.runId,
    item.tool,
    item.originalDecision,
    item.replayedDecision,
    item.drifted ? 'true' : 'false',
    item.replayedRuleId ?? 'default_action',
    item.replayedSeverity,
    item.replayedReason,
  ]);
  const csv = [headers.map(escapeCsvCell).join(','), ...rows.map((r) => r.map(escapeCsvCell).join(','))].join('\n');
  downloadBlob(csv, 'text/csv;charset=utf-8', `ostrakol-replay-${report.policyName}-${new Date().toISOString().slice(0, 10)}.csv`);
}

export function exportPolicyYaml(yaml: string, policyName: string): void {
  const safeName = policyName.replace(/[^a-zA-Z0-9._-]/g, '-');
  downloadBlob(yaml, 'text/yaml;charset=utf-8', `${safeName || 'ostrakol-policy'}.yaml`);
}

export function exportJsonBundle(data: unknown, filename: string): void {
  downloadBlob(JSON.stringify(data, null, 2), 'application/json;charset=utf-8', filename);
}

export function exportComplianceMarkdown(params: {
  policy: PolicyDocument | null;
  verification: VerificationReport | null;
  entries: ColophonEntry[];
  shards: OstrakonShard[];
}): void {
  const { policy, verification, entries, shards } = params;
  const evaluated = entries.filter((e) => e.eventType === 'policy.evaluated');
  const allows = evaluated.filter((e) => e.payload?.decision === 'allow').length;
  const pauses = evaluated.filter((e) => e.payload?.decision === 'pause').length;
  const vetoes = evaluated.filter((e) => e.payload?.decision === 'veto').length;
  const seals = entries.filter((e) => e.eventType === 'colophon.sealed');
  const pendingCount = shards.filter((s) => s.status === 'pending').length;

  const lines = [
    '# Ostrakol Executive Governance & Assurance Report',
    '',
    `Generated: ${new Date().toISOString()}`,
    `Author & Contact: Md Shabbir Mia <shabbirmia520@gmail.com>`,
    '',
    '## 1. Executive Summary',
    '',
    `- **Active Policy**: ${policy ? `${policy.name} (\`${policy.policyHash}\`)` : 'Unavailable'}`,
    `- **Default Fallback**: ${policy ? policy.default_action.toUpperCase() : '—'}`,
    `- **Fail-Closed Gate Timeout**: ${policy ? `${Math.round(policy.timeout_ms / 1000)}s → ${policy.timeout_action.toUpperCase()}` : '—'}`,
    `- **Colophon Chain Status**: ${verification?.valid ? 'VERIFIED INTACT' : verification ? 'INTEGRITY VIOLATION' : 'UNCHECKED'}`,
    `- **Total Audit Entries**: ${verification?.totalEntries ?? entries.length}`,
    `- **Merkle Seal Checkpoints**: ${verification?.sealsVerified ?? seals.length}`,
    `- **Ed25519 Attested Entries**: ${verification?.verifiedSignatures ?? 0}${(verification?.verifiedSignatures ?? 0) === 0 ? ' (SHA-256 hash-chain mode)' : ''}`,
    `- **Pending Human Verdicts**: ${pendingCount}`,
    '',
    '## 2. Deterministic Policy Evaluation Totals',
    '',
    '| Decision | Count |',
    '| :--- | ---: |',
    `| ALLOW | ${allows} |`,
    `| PAUSE | ${pauses} |`,
    `| VETO | ${vetoes} |`,
    `| **Total Evaluated** | **${evaluated.length}** |`,
    '',
    '## 3. Chain Anchors',
    '',
    `- **Head Hash**: \`${verification?.headHash ?? 'none'}\``,
    `- **Tail Hash**: \`${verification?.tailHash ?? 'none'}\``,
    '',
    '## 4. Documented Limitations',
    '',
    '- A local append-only hash chain cannot detect a full rewrite by a host/database superuser without external immutable WORM anchoring.',
    '- When Ed25519 signing keys are not configured, entries are verified via SHA-256 hash chaining only.',
    '- This report reflects only the entries present in the active control plane ledger at generation time.',
  ];

  downloadBlob(
    lines.join('\n'),
    'text/markdown;charset=utf-8',
    `ostrakol-assurance-report-${new Date().toISOString().slice(0, 10)}.md`,
  );
}
