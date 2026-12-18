type Action = { id: string; session_id: string; tool_name: string; sanitized_args: unknown; verdict: string; status: string; matched_rule_id: string | null; reason: string; reviewer_note: string | null; created_at: string };
type Approval = { id: string; session_id: string; tool_name: string; sanitized_args: unknown; redacted_paths: string[]; verdict: string; matched_rule_id: string | null; reason: string; created_at: string };
type PendingResolution = { id: string; button: HTMLButtonElement };

const byId = <T extends HTMLElement>(id: string): T => {
  const element = document.getElementById(id);
  if (!element) throw new Error(`Missing page element: ${id}`);
  return element as T;
};
const api = async <T>(path: string, options: RequestInit = {}): Promise<T> => {
  const response = await fetch(path, { ...options, headers: { 'content-type': 'application/json', ...options.headers } });
  const value: unknown = await response.json();
  if (!response.ok) {
    const message = typeof value === 'object' && value !== null && 'error' in value ? String(value.error) : `Request failed (${response.status})`;
    throw new Error(message);
  }
  return value as T;
};
const toast = (message: string, failed = false): void => {
  const target = byId<HTMLDivElement>('toast');
  target.textContent = message;
  target.dataset.failed = String(failed);
  target.classList.add('visible');
  window.setTimeout(() => target.classList.remove('visible'), 3500);
};
const pretty = (value: unknown): string => JSON.stringify(value, null, 2);
let currentApproval: Approval | null = null;

function renderAction(action: Action): HTMLElement {
  const row = document.createElement('article');
  row.className = 'action-row';
  const badgeClass = action.verdict === 'ALLOW' ? 'pill-allow' : action.verdict === 'DENY' ? 'pill-deny' : 'pill-pending';
  row.innerHTML = `<div class="action-main"><div><b class="tool-name"></b><span class="pill ${badgeClass}"></span></div><small class="action-id"></small></div><div class="action-detail"><code class="action-args"></code><span class="action-time"></span></div>`;
  row.querySelector('.tool-name')!.textContent = action.tool_name;
  row.querySelector('.pill')!.textContent = action.status;
  row.querySelector('.action-id')!.textContent = `${action.id} · ${action.session_id}`;
  row.querySelector('.action-args')!.textContent = pretty(action.sanitized_args);
  row.querySelector('.action-time')!.textContent = new Date(action.created_at).toLocaleString();
  return row;
}
function renderApproval(item: Approval): HTMLElement {
  const card = document.createElement('article');
  card.className = 'approval-card';
  const head = document.createElement('div'); head.className = 'approval-head';
  const title = document.createElement('div'); title.innerHTML = '<p class="eyebrow">PAUSED AGENT ACTION</p><h3></h3><small></small>';
  title.querySelector('h3')!.textContent = item.tool_name;
  title.querySelector('small')!.textContent = `${item.id} · ${new Date(item.created_at).toLocaleString()}`;
  const pill = document.createElement('span'); pill.className = 'pill pill-pending'; pill.textContent = 'PENDING'; head.append(title, pill);
  const reason = document.createElement('p'); reason.className = 'review-reason'; reason.textContent = item.reason;
  const warning = document.createElement('p'); warning.className = 'redaction-note'; warning.textContent = item.redacted_paths.length ? `Sensitive data redacted in: ${item.redacted_paths.join(', ')}` : 'Arguments shown are sanitized before storage.';
  const pre = document.createElement('pre'); pre.textContent = pretty(item.sanitized_args);
  const edit = document.createElement('button'); edit.className = 'button button-primary'; edit.textContent = 'Inspect and resolve'; edit.addEventListener('click', () => openReview(item));
  card.append(head, reason, warning, pre, edit);
  return card;
}
async function refresh(): Promise<void> {
  const [actions, approvals] = await Promise.all([
    api<{ items: Action[]; metrics: { total: number; pending: number; denied: number } }>('/v1/actions?limit=30'),
    api<{ items: Approval[] }>('/v1/approvals'),
  ]);
  byId('metric-total').textContent = String(actions.metrics.total);
  byId('metric-pending').textContent = String(actions.metrics.pending);
  byId('metric-denied').textContent = String(actions.metrics.denied);
  const actionList = byId('actions'); actionList.replaceChildren(...actions.items.map(renderAction));
  if (!actions.items.length) actionList.innerHTML = '<div class="empty">No actions recorded yet.</div>';
  const approvalList = byId('approval-list'); approvalList.replaceChildren(...approvals.items.map(renderApproval));
  if (!approvals.items.length) approvalList.innerHTML = '<div class="empty">No pending approvals. New requests appear here automatically.</div>';
  byId('event-count').textContent = `${actions.items.length} recent events`;
  byId('connection-label').textContent = 'Gateway connected';
}
async function loadPolicy(): Promise<void> {
  const result = await api<{ name: string; version: number; yaml: string; digest: string | null }>('/v1/policies/active');
  byId<HTMLTextAreaElement>('policy-yaml').value = result.yaml;
  byId('policy-meta').textContent = `${result.name} · version ${result.version}${result.digest ? ` · ${result.digest.slice(0, 12)}` : ''}`;
}
async function openReview(item: Approval): Promise<void> {
  currentApproval = item;
  byId('review-title').textContent = item.tool_name;
  byId<HTMLTextAreaElement>('review-args').value = pretty(item.sanitized_args);
  byId<HTMLTextAreaElement>('review-note').value = '';
  byId<HTMLDialogElement>('review-dialog').showModal();
}
async function resolve(action: 'approve' | 'reject' | 'modify'): Promise<void> {
  if (!currentApproval) return;
  let edited: unknown;
  const note = byId<HTMLTextAreaElement>('review-note').value.trim();
  if (action === 'modify') {
    try { edited = JSON.parse(byId<HTMLTextAreaElement>('review-args').value); } catch { toast('Edited arguments must be valid JSON.', true); return; }
    if (!edited || typeof edited !== 'object' || Array.isArray(edited) || !note) { toast('Enter a JSON object and reviewer note before editing.', true); return; }
  }
  const payload = action === 'modify' ? { action, args: edited, note } : action === 'approve' ? { action, note } : { action, note: note || 'Rejected by reviewer' };
  try {
    await api(`/v1/approvals/${encodeURIComponent(currentApproval.id)}/resolve`, { method: 'POST', headers: { 'idempotency-key': crypto.randomUUID() }, body: JSON.stringify(payload) });
    byId<HTMLDialogElement>('review-dialog').close(); currentApproval = null; toast(`Action ${action === 'reject' ? 'rejected' : 'released'} successfully.`); await refresh();
  } catch (error) { toast(error instanceof Error ? error.message : 'Could not resolve action.', true); }
}
async function compareReplay(): Promise<void> {
  try {
    const report = await api<{ compared: number; diffs: Array<{ traceId: string; toolName: string; oldVerdict: string; newVerdict: string; oldRuleId: string | null; newRuleId: string | null }> }>('/v1/replay', { method: 'POST', body: JSON.stringify({ yaml: byId<HTMLTextAreaElement>('policy-yaml').value }) });
    const container = byId('replay-results'); container.className = 'result-box';
    if (!report.diffs.length) { container.textContent = `No decisions would change across ${report.compared} recorded actions.`; return; }
    const table = document.createElement('table'); table.innerHTML = '<thead><tr><th>Trace</th><th>Tool</th><th>Old verdict</th><th>Draft verdict</th><th>Rule change</th></tr></thead>';
    const body = document.createElement('tbody');
    for (const diff of report.diffs) {
      const tr = document.createElement('tr');
      for (const value of [diff.traceId, diff.toolName, diff.oldVerdict, diff.newVerdict, `${diff.oldRuleId ?? '—'} → ${diff.newRuleId ?? '—'}`]) { const td = document.createElement('td'); td.textContent = value; tr.append(td); }
      body.append(tr);
    }
    table.append(body); container.replaceChildren(table); toast(`${report.diffs.length} decision changes found.`);
  } catch (error) { toast(error instanceof Error ? error.message : 'Replay failed.', true); }
}
async function publishPolicy(): Promise<void> {
  try {
    const result = await api<{ version: number; digest: string }>('/v1/policies/active', { method: 'PUT', body: JSON.stringify({ yaml: byId<HTMLTextAreaElement>('policy-yaml').value }) });
    toast(`Published policy version ${result.version}.`); await loadPolicy();
  } catch (error) { toast(error instanceof Error ? error.message : 'Policy publication failed.', true); }
}
async function verifyAudit(): Promise<void> {
  try {
    const result = await api<{ valid: boolean; checkedCount: number; brokenAtId: number | null; reason: string | null }>('/v1/audit/verify?demo=1');
    byId('metric-audit').textContent = result.valid ? 'Verified' : 'Broken';
    byId('metric-audit').className = result.valid ? 'audit-good' : 'audit-bad';
    byId('metric-audit-caption').textContent = `${result.checkedCount} records checked`;
    byId('audit-result').textContent = result.valid ? `${result.checkedCount} records verified from genesis to the latest entry.` : `Broken at record ${result.brokenAtId}: ${result.reason}`;
    byId('audit-result').className = result.valid ? 'audit-good' : 'audit-bad';
  } catch (error) { toast(error instanceof Error ? error.message : 'Audit verification failed.', true); }
}
async function fireScenario(button: HTMLButtonElement): Promise<void> {
  button.disabled = true;
  const output = byId('sandbox-result'); output.textContent = 'Sending simulated scenario to isolated sandbox…';
  try {
    const result = await api<{ actionId: string; sessionId: string; verdict: string; status: string; sanitizedArgs: unknown; simulated: boolean }>('/v1/demo/attack', { method: 'POST', body: JSON.stringify({ scenario: button.dataset.scenario }) });
    output.className = 'result-box'; output.textContent = `${result.verdict} · ${result.status} · action ${result.actionId}\n${pretty(result.sanitizedArgs)}`;
    await refresh();
  } catch (error) { output.textContent = error instanceof Error ? error.message : 'Scenario failed'; toast(output.textContent, true); }
  finally { button.disabled = false; }
}
byId('refresh').addEventListener('click', () => { void refresh().catch((error: unknown) => toast(String(error), true)); });
byId('run-replay').addEventListener('click', () => { void compareReplay(); });
byId('publish-policy').addEventListener('click', () => { void publishPolicy(); });
byId('verify-audit').addEventListener('click', () => { void verifyAudit(); });
byId('approve-action').addEventListener('click', () => { void resolve('approve'); });
byId('reject-action').addEventListener('click', () => { void resolve('reject'); });
byId('modify-action').addEventListener('click', () => { void resolve('modify'); });
for (const button of document.querySelectorAll<HTMLButtonElement>('[data-scenario]')) button.addEventListener('click', () => { void fireScenario(button); });
byId<HTMLFormElement>('halt-form').addEventListener('submit', async (event) => {
  event.preventDefault(); const sessionId = byId<HTMLInputElement>('halt-session').value.trim();
  try { await api(`/v1/sessions/${encodeURIComponent(sessionId)}/halt`, { method: 'POST', body: JSON.stringify({ reason: byId<HTMLInputElement>('halt-reason').value || 'Emergency reviewer halt' }) }); toast('Session halted and pending actions rejected.'); await refresh(); }
  catch (error) { toast(error instanceof Error ? error.message : 'Kill switch failed.', true); }
});
const stream = new EventSource('/v1/stream');
stream.addEventListener('action.created', () => { void refresh().catch(() => undefined); });
stream.addEventListener('action.status', () => { void refresh().catch(() => undefined); });
stream.addEventListener('session.halted', () => { void refresh().catch(() => undefined); });
stream.onerror = () => { byId('connection-label').textContent = 'Reconnecting to gateway'; };
void Promise.all([refresh(), loadPolicy()]).catch((error: unknown) => toast(String(error), true));
