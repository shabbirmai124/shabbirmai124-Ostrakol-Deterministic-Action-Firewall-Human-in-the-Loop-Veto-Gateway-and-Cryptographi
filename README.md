# Ostrakol

**Deterministic action firewall, human-in-the-loop veto gateway, and cryptographic audit trail for autonomous AI agents.**

*Author & Maintainer: **Md Shabbir Mia** ([shabbirmia520@gmail.com](mailto:shabbirmia520@gmail.com))*

![Ostrakol Deterministic Action Firewall and Cryptographic Audit Architecture](docs/assets/ostrakol-banner.jpg)

Ostrakol is a security boundary between an AI agent and a tool it proposes to execute. The agent proposes an action and receives only a verified decision; the gateway validates identity and signatures, evaluates the deterministic policy engine, inspects sensitive SQL/URL operations, atomically records evidence, and permits execution only after approval when required.

> Ostrakol does not certify regulatory compliance. It is a local-first engineering system and a deployment foundation. Production use requires organization-specific identity, networking, anchoring, and incident controls.

## System at a glance

| Zone | Component | Responsibility |
| --- | --- | --- |
| 0 | Prompts, documents, MCP metadata | Untrusted input |
| 1 | TypeScript/Python SDK and demo agents | Propose actions; hold no production tool secrets |
| 2 | Gateway, policy engine, private inspector | Authenticate, validate, scrub, inspect, decide, and record |
| 3 | Browser console and server-side proxy | Review, halt, edit, replay, and inspect simulated activity |
| 4 | PostgreSQL, audit ledger, downstream tools | Persist evidence and execute only approved effective arguments |

Core capabilities:

- Pure deterministic policy evaluation with `DENY > REQUIRE_APPROVAL > ALLOW` precedence.
- Exact integer micro-unit budget checks; `1 USD = 1,000,000 micro-units`.
- Canonical JSON audit chaining, SHA-256 links, and Ed25519 sealing in the local toolkit.
- HMAC-signed agent interception with 60-second replay protection.
- Atomic approval state transitions and conflict-safe idempotency.
- Session kill switch, FIFO approval queue, replay studio, and SSE event stream.
- Private Python SQL/URL inspector with fail-closed gateway timeout behavior.
- Simulated red-team scenarios that never execute real payments or customer systems.
- PostgreSQL append-only audit trigger/role restrictions and external anchoring documentation.

## Console walkthrough & verified screenshots

The integrated monochrome Operations Console (`apps/dashboard` served by `@ostrakol/server`) provides real-time WebSocket and HTTP-polled governance across **eight workspaces** — **Ostrakon Gate**, **Analytics**, **Colophon Chain**, **Policy Replay**, **RL Studio**, **Assurance**, **Security Center**, and **Rules & SDK** — unified by a keyboard-first **`⌘K` Command Palette**. Every screenshot below was captured directly against the live running server during automated Chromium end-to-end verification.

### 1. Ostrakon Gate Overview & Architectural Blueprint
The front workspace opens with the Ostrakon Gate hero, live policy signature metadata, real-time adjudication counters (`Awaiting Verdict`, `Approved`, `Vetoed`, `Timed Out`), and WebSocket telemetry.

![Ostrakon Gate Hero and Overview](docs/screenshots/01-gate-hero-overview.png)

### 2. Live Firewall Proposal Sandbox (`POST /api/gate/propose`)
Operators and evaluators can submit custom or preset tool calls (`stripe.refund`, `sql.query`, `fs.readFile`, `metrics.read`) directly through the deterministic policy engine. In this view, attempting to read `services/checkout/.env.production` immediately triggers `VETO` under `veto-secret-exfiltration` (`CRITICAL`) and appends the blocked proposal to the audit ledger.

![Live Firewall Proposal Sandbox Veto](docs/screenshots/02-firewall-sandbox-veto.png)

### 3. Human-in-the-Loop Pause Gate & Fail-Closed Countdown
High-risk actions exceeding autonomous thresholds (such as a `$2,450` `stripe.refund`) pause execution mid-flight and materialize as a live Ostrakon shard with canonical JSON arguments, a SHA-256 argument digest, matched rule conditions, and a fail-closed countdown timer that auto-vetoes on expiry.

![Ostrakon Paused Shard Awaiting Decision](docs/screenshots/03-ostrakon-paused-shard.png)

### 4. Adjudication History, Status Filters & Payload Inspector
Every human verdict (`APPROVED`, `VETOED`) and fail-closed timeout (`TIMED_OUT`) is persisted with reviewer identity, rationale, timestamps, and expandable canonical arguments. Operators can filter history via segmented controls (`All`, `Approved`, `Vetoed`, `Timed Out`) and expand any row to inspect the hashed arguments.

![Adjudication History and Expanded Shard Details](docs/screenshots/04-adjudication-history.png)

### 5. Colophon Append-Only SHA-256 Audit Chain
The **Colophon Chain** view exposes live chain integrity metrics (`Chain Entries`, `Ed25519 Signatures`, `Merkle Seals`, `INTACT` status), event-type filtering, hash/tool search, and expandable entries displaying `entryHash`, `prevHash`, and full structured payloads, plus one-click **Export Proof JSON**.

![Colophon Append-Only SHA-256 Audit Chain](docs/screenshots/05-colophon-audit-chain.png)

### 6. Archival Merkle Colophon Seal (`colophon.sealed`)
Operators can seal the ledger at any checkpoint via **Seal Colophon Emblem**, generating a deterministic Merkle root across sequence ranges and displaying the signed/hashed archival Colophon Seal modal.

![Archival Colophon Merkle Seal Modal](docs/screenshots/06-colophon-merkle-seal.png)

### 7. Non-Destructive 1-Byte Tamper Detection Proof
Clicking **Test 1-Byte Tamper Proof** clones the live ledger in memory, mutates one field, and runs `verifyColophonEntries` to prove that `HASH_MISMATCH` forgery detection immediately pinpoints the corrupted sequence number (`expected` vs `actual` SHA-256) without modifying the live `colophon.jsonl`.

![Non-Destructive 1-Byte Tamper Detection](docs/screenshots/07-colophon-tamper-proof.png)

### 8. Deterministic Policy Replay Studio (`strict.yaml` vs `default.yaml`)
Before promoting stricter policies, teams can load `strict.yaml` (or edit YAML directly) and run a side-effect-free replay across historical Colophon calls, surfacing exact decision transitions (`ALLOW → PAUSE`, `DRIFT` badges), matched rules, and drift totals.

![Policy Replay Studio Diff Report](docs/screenshots/08-policy-replay-studio.png)

### 9. Active Policy Ruleset & SDK / MCP / CLI Reference
The **Rules & SDK** workspace summarizes the active policy (`ostrakol-default`, rule breakdown, fallback action, timeout guard), allows expanding any compiled rule's full JSON matcher definition, and provides copy-ready TypeScript `@ostrakol/sdk` and `ostrakol mcp-proxy` CLI snippets.

![Active Policy Ruleset and SDK Quickstart](docs/screenshots/09-rules-sdk-reference.png)

### 10. Responsive Mobile Adjudication Console (`430×932` & `390×844`)
All console workspaces adapt cleanly to narrow mobile viewports with horizontal tab navigation, stacked KPI cells, responsive hero framing, and zero horizontal overflow (`scrollWidth === innerWidth`).

![Responsive Mobile View of Ostrakon Gate](docs/screenshots/10-mobile-responsive-gate.png)

### Additional Console Workspaces & Productivity Features

Beyond the core 10 captured screens above, the console includes the following live, data-backed capabilities:

- **Governance Analytics (`Analytics`)**: Computes real-time metrics strictly from the live Colophon ledger and shard history — **Evaluated Calls**, **Intervention Rate**, **Human Approval Rate**, **Mean Gate Latency**, a segmented **Deterministic Decision Composition** bar (`ALLOW` / `PAUSE` / `VETO`), an interactive 12-bucket **Colophon Event Cadence** histogram, **Rule Trigger Frequency** read directly from `matchedRuleId` payloads, and a toggleable **Observed Risk Posture Matrix** (`By Agent` / `By Tool`) where clicking any row drills straight into a pre-filtered **Colophon Chain** view.
- **Assurance & Compliance (`Assurance`)**: Displays a 7-control **Cryptographic & Policy Control Matrix** evaluated live (explicitly noting when Ed25519 keys are unconfigured or external WORM anchoring is absent), a **Merkle Seal Checkpoint Registry** with one-click copy and **Append New Seal**, and a **Board-Ready Audit & Assurance Pack** offering **Export Executive Brief (`.md`)**, **Export Ledger CSV**, **Proof JSON**, and **Print / PDF** (`@media print` layout).
- **Global Command Palette (`⌘K` / `Ctrl+K`)**: Instant keyboard navigation (`↑↓`, `↵`, `ESC`) across all 8 workspaces, operational actions (simulate agent, verify chain, append seal, export CSV/report), live policy rules, and observed agent identities.
- **Batch Emergency Halt & History Search (`Ostrakon Gate`)**: When multiple shards are pending, operators can invoke **Emergency Veto All** with a two-step inline confirmation (never auto-approve). Adjudication History supports live search across tool, agent, run ID, rule, reviewer, and rationale alongside status filters and expandable payload rows.
- **RL Policy Studio (`RL Studio` — Shadow-Mode Offline RL)**: Implements a pure, seeded, deterministic Tabular Q-Learning trainer (`apps/dashboard/src/utils/rlEngine.ts`, Mulberry32 PRNG) that learns strictly from recorded Colophon evaluations and human Ostrakon verdicts — **never replacing deterministic live enforcement**. Includes interactive reward-shaping and Bellman hyperparameter sliders (`episodes`, `α`, `γ`, `ε₀`, breach penalty, false-veto friction, correct-veto bonus, seed), SVG **Episode Return Convergence** and **TD Error `|δ|` / `ε` Decay** charts, a **Learned Q-Table** (`Q(s, allow)`, `Q(s, pause)`, `Q(s, veto)`, confidence margin, `ALIGNED` / `TIGHTEN` / `REVIEW` tags), and a one-click **Draft Policy in Replay Studio** bridge that synthesizes valid candidate YAML for human review through the deterministic replay engine.
- **Security Center (`Security`)**: Live self-audit workspace combining (1) a **Live HTTP Security Headers Audit** (`HEAD /`) probing all five protective response headers returned by `@ostrakol/server`, (2) an **Automated Firewall Probe Suite** running 5 simulated adversarial scenarios (`fs.readFile` `.env`, `sql.query` `DROP TABLE`, `stripe.refund` `$4,900`, a 36-level deeply nested payload hitting `ostrakon-depth-guard`, and benign `metrics.read`) through `POST /api/gate/propose`, (3) a **Local Secret & Card Redaction Scanner** that executes purely in browser memory for PEM keys, `sk-...`, `ghp_...`, `AKIA...`, `Bearer` tokens, and **Luhn-validated** payment cards without masking ordinary order IDs, and (4) an **Active Server & Gateway Safeguards** inventory.
- **Interactive Chain Lineage & Exports (`Colophon Chain`, `Policy Replay`, `Rules & SDK`)**: Displays the latest 6 linked SHA-256 blocks for single-click inspection, **Export CSV** on both the ledger and replay diff reports, a **Transition Summary Strip** (`allow → veto`, `allow → pause`, etc.), **Policy Rule Search & Action Filter**, **Download YAML**, and a **TypeScript / Python / MCP JSON** quickstart switcher.

### Architecture diagram

The diagram distinguishes the independently runnable local toolkit from the Compose deployment. Both paths use the deterministic policy engine, but their persistence and integration boundaries differ.

```mermaid
flowchart LR
  subgraph Untrusted["Untrusted input and agent runtime"]
    Prompt["Prompts, retrieved content,<br/>tool results, MCP metadata"]
    Agent["Agent application"]
    SDK["TypeScript or Python SDK"]
    Prompt --> Agent --> SDK
  end

  subgraph Enforcement["Ostrakol enforcement boundary"]
    Gateway["HTTP gateway<br/>auth, replay guard, session cap"]
    Policy["Deterministic policy engine"]
    Inspector["Private Python inspector<br/>SQL AST and URL checks"]
    Review["Reviewer / admin console"]
    WebProxy["Web server-side proxy"]
    SDK -->|"signed proposal"| Gateway
    Gateway --> Policy
    Gateway -->|"SQL / URL actions"| Inspector
    Review --> WebProxy --> Gateway
  end

  subgraph Evidence["State and evidence"]
    DB[("PostgreSQL<br/>sessions, policies, actions")]
    Audit[("Append-only SHA-256<br/>audit chain")]
    Gateway -->|"transactional writes"| DB
    Gateway -->|"transactional append"| Audit
  end

  SDK -->|"only after verified allow:<br/>effective_args"| Tool["Agent-owned downstream tool"]
  Tool -->|"execution status"| SDK

  subgraph Local["Offline/local toolkit"]
    CLI["CLI and in-process gate"]
    Ledger[("Local Colophon ledger<br/>JSONL / SQLite")]
    CLI --> Policy
    CLI --> Ledger
  end

  classDef untrusted fill:#fff3cd,stroke:#9a6700,color:#24292f;
  classDef boundary fill:#ddf4ff,stroke:#0969da,color:#24292f;
  classDef evidence fill:#dafbe1,stroke:#1a7f37,color:#24292f;
  class Prompt,Agent,SDK,Tool untrusted;
  class Gateway,Policy,Inspector,Review,WebProxy,CLI boundary;
  class DB,Audit,Ledger evidence;
```

**Trust-boundary rule:** Ostrakol authorizes and records; it does not make an agent's downstream credentials safe, execute arbitrary tools on the agent's behalf, or make an untrusted client estimate authoritative.

## Repository map

| Path | Purpose |
| --- | --- |
| `apps/gateway/` | PostgreSQL-backed HTTP gateway, migrations, authentication, HITL routes, replay, audit verification, and SSE |
| `apps/web/` | Browser console and server-side gateway proxy |
| `apps/dashboard/` | Existing local React dashboard |
| `packages/policy-engine/` | Pure YAML parser, rule evaluator, redaction, canonical helpers |
| `packages/colophon/` | SHA-256 ledger, Ed25519 signatures, Merkle seals, verification |
| `packages/sdk/` | TypeScript SDK and framework adapters |
| `packages/server/` | Local in-process Ostrakol gate server |
| `packages/cli/` | `ostrakol` commands for init, serve, replay, seal, verify, and demo |
| `python/ostrakol_sdk/` | Python sync/async SDK and fail-closed tool execution |
| `python/ostrakol_inspector/` | Private SQL AST and SSRF/URL inspection service |
| `python/demo_agent/` | Simulated agent and adversarial demo |
| `policies/` | Default and strict policy definitions |
| `docs/` | Architecture, benchmark, threat model, OpenAPI, runbook, and ADRs |

The authoritative contracts are [SPEC.md](SPEC.md) and [docs/openapi.yaml](docs/openapi.yaml). Delivery status and verified commands are in [PROGRESS.md](PROGRESS.md).

### Source-file guide

The top-level repository map points to major subsystems; this index identifies the primary files to open when tracing a behavior or making a focused change.

| File | Responsibility |
| --- | --- |
| `apps/gateway/src/server.ts` | HTTP routes, role checks, policy/inspector orchestration, PostgreSQL transactions, approval waiters, SSE, audit appends, restart recovery |
| `apps/gateway/src/utils.ts` | Canonical JSON, HMAC, constant-time secret comparison, bounded JSON depth, redaction, Luhn, and exact micro-unit helpers |
| `apps/gateway/migrations/001_init.sql` | V1 PostgreSQL tables, enums, indexes, gateway role grants, and append-only audit trigger |
| `apps/gateway/migrations/run.mjs` | Migration bookkeeping and restricted gateway-role setup |
| `apps/gateway/migrations/seed.mjs` | Inserts the default policy when no active policy exists |
| `apps/gateway/test/utils.test.js` | Focused adversarial tests for gateway security and cost helpers |
| `apps/web/server.mjs` | Static asset server, server-side gateway credential proxy, and response security headers |
| `apps/web/src/main.ts` | Browser console interactions with web proxy endpoints |
| `apps/web/index.html` / `apps/web/src/style.css` | Console structure and visual styling |
| `apps/web/e2e/critical.spec.ts` | Critical browser end-to-end scenarios |
| `apps/dashboard/src/App.tsx` | React control plane shell, 8-view sidebar navigation, WebSocket stream, `⌘K` Command Palette wiring, and cross-view filter drill-through |
| `apps/dashboard/src/components/OstrakonGateView.tsx` | Architectural hero, live KPI strip, paused-shard review cards, emergency batch veto-all, firewall proposal sandbox, and searchable adjudication history |
| `apps/dashboard/src/components/AnalyticsView.tsx` | Live governance analytics: decision composition bar, 12-bucket sequence histogram, `matchedRuleId` rule frequency, and clickable agent/tool risk matrix |
| `apps/dashboard/src/components/ColophonChainView.tsx` | Local SHA-256 ledger inspector, 6-block interactive lineage strip, Merkle seal modal, non-destructive 1-byte tamper proof, CSV and JSON exports |
| `apps/dashboard/src/components/ReplayView.tsx` | Side-effect-free YAML policy replay studio, dirty-draft detection, transition summary strip, segmented diff filter, and replay diff CSV export |
| `apps/dashboard/src/components/RlStudioView.tsx` | Shadow-mode offline Q-learning advisor UI: reward shaping sliders, SVG convergence curves, Q-table heatmap, and Replay YAML draft bridge |
| `apps/dashboard/src/utils/rlEngine.ts` | Pure, seeded, deterministic Tabular Q-Learning engine over live Colophon ledger entries and Ostrakon shards, plus candidate YAML synthesis |
| `apps/dashboard/src/components/ComplianceView.tsx` | Live 7-control assurance matrix, Merkle seal checkpoint registry, and board-ready Markdown / CSV / JSON / Print export pack |
| `apps/dashboard/src/components/SecurityCenterView.tsx` | Live HTTP security headers audit (`HEAD /`), 5-scenario automated firewall probe suite, in-browser secret & Luhn-validated card scanner, and safeguards inventory |
| `apps/dashboard/src/components/RulesSdkView.tsx` | Filterable active policy ruleset, downloadable YAML, expandable rule JSON matcher, and TypeScript / Python / MCP JSON / CLI reference |
| `apps/dashboard/src/components/CommandPalette.tsx` | Keyboard-first `⌘K` / `Ctrl+K` command palette searching views, actions, policy rules, and observed agents |
| `apps/dashboard/src/utils/export.ts` | Shared iframe-safe clipboard helper, formula-injection-safe RFC 4180 CSV exporters, YAML/JSON downloaders, and Markdown executive report generator |
| `packages/policy-engine/src/parser.ts` | Policy YAML parsing and validation |
| `packages/policy-engine/src/evaluator.ts` | Pure policy matching, precedence, budgets, and replay logic |
| `packages/policy-engine/src/canonical.ts` | Canonicalization, pattern compilation, and bounded nesting helpers |
| `packages/policy-engine/src/types.ts` | Policy, evaluation, and replay contracts |
| `packages/colophon/src/ledger.ts` | Local JSONL/SQLite evidence ledger and chain verification |
| `packages/colophon/src/crypto.ts` | Local key/signature and sealing primitives |
| `packages/colophon/src/types.ts` | Local ledger entry, actor, and verification types |
| `packages/audit-chain/src/index.ts` | Shared database-oriented audit-chain primitives |
| `packages/sdk/src/client.ts` | TypeScript policy gate, tool-call lifecycle, and local/remote ledger integration |
| `packages/sdk/src/adapters.ts` | Framework/tool-call adapters |
| `packages/sdk/src/errors.ts` / `packages/sdk/src/types.ts` | SDK errors and public TypeScript contracts |
| `packages/server/src/server.ts` | Local in-process/HTTP gate server with security response headers, scoped CORS, request/YAML caps, rate limiting, `path.sep` traversal boundary, and atomic `409` shard verdicts |
| `packages/server/test/server.test.js` | HTTP gate server integration and security tests (headers, `409` terminal overwrite protection, `413` oversized payload rejection, pause/approve/veto, replay, seal) |
| `packages/server/src/presets.ts` | Local server presets |
| `packages/cli/src/bin.ts` | CLI command entry point |
| `packages/cli/src/commands/` | CLI implementations for init, gate, proxy, replay, seal, verify, and demo |
| `python/ostrakol_sdk/ostrakol_sdk/client.py` | Synchronous/asynchronous Python client, HMAC, fail-closed requests, callback gating |
| `python/ostrakol_inspector/ostrakol_inspector/service.py` | Private inspector HTTP service |
| `python/ostrakol_inspector/ostrakol_inspector/mcp_guard.py` | MCP-facing SQL/URL guard helpers |
| `python/demo_agent/demo_agent/__main__.py` | Simulated Python agent entry point |
| `policies/default.yaml` / `policies/strict.yaml` | Balanced and strict example policies |
| `docs/openapi.yaml` | Machine-readable HTTP route contract |
| `docs/ADRs/` | Accepted architecture decisions and explicitly deferred upgrades |
| `docs/THREAT_MODEL.md` | Threat boundaries, attacker capabilities, and residual risks |
| `docs/INCIDENT_RUNBOOK.md` / `docs/runbooks/incident-response.md` | Incident response procedures |
| `docs/BENCHMARKS.md` / `benchmarks/policy-eval.mjs` | Benchmark method and runnable policy benchmark |
| `.github/workflows/ci.yml` | Automated repository checks |

## Requirements

- Node.js 22.5+ (Node 26 LTS recommended)
- Python 3.14+ and `uv`
- PostgreSQL 18 for the container deployment
- Docker Engine plus Docker Compose v2 for the container stack and E2E suite
- A POSIX shell or PowerShell 7 for the verification commands below

## Quick start: local TypeScript toolkit

```bash
npm ci
npm run build
npm test
npm run demo
```

`npm run typecheck` builds internal packages first, so it is safe to run immediately after `npm ci`.

Useful CLI commands:

```bash
npx ostrakol --help
npx ostrakol init
npx ostrakol replay --policy ./policies/strict.yaml
npx ostrakol verify
npx ostrakol seal
npx ostrakol gate
npx ostrakol demo
```

## Quick start: gateway and console

1. Copy the environment template:

   ```bash
   cp .env.example .env
   ```

2. Replace every `replace-me-*` value with an independent random secret.
3. Keep `.env` private and never place secrets in browser variables or source control.
4. Build and start the stack:

   ```bash
   docker compose up --build
   ```

5. Open the console at `http://127.0.0.1:8080`.
6. Check the gateway at `http://127.0.0.1:4320/health`.

Stop the stack with `docker compose down`. Preserving the `ostrakol_pgdata` volume preserves state; removing the volume performs a data reset.

The inspector is attached only to the internal backend network and has no public port.

## Environment variables

| Variable | Scope | Purpose |
| --- | --- | --- |
| `POSTGRES_USER` / `POSTGRES_PASSWORD` | PostgreSQL | Database owner credentials |
| `MIGRATION_DATABASE_URL` | Migration container | Owner connection used to migrate and seed |
| `GATEWAY_DATABASE_PASSWORD` | Migration container | Password assigned to the least-privilege gateway role |
| `GATEWAY_DATABASE_URL` | Gateway | Gateway connection using only the restricted role |
| `AGENT_KEYS` | Gateway | JSON map of agent IDs to secrets |
| `REVIEWER_KEYS` | Gateway/web proxy | JSON map of reviewer IDs to secrets |
| `ADMIN_KEYS` | Gateway/web proxy | JSON map of administrator IDs to secrets |
| `INSPECTOR_TOKEN` | Gateway/inspector | Internal shared inspector credential |
| `WEB_REVIEWER_KEY` / `WEB_ADMIN_KEY` | Web proxy | Server-only credentials forwarded upstream |
| `APPROVAL_TIMEOUT_MS` | Gateway | Maximum HITL wait, bounded against policy timeout |
| `SQL_TABLE_ALLOWLIST` | Inspector | Comma-separated tables permitted for demo/inspection |
| `URL_DOMAIN_ALLOWLIST` | Inspector | Optional allowlist for inspected HTTPS domains |

Generate independent values locally with `openssl rand -hex 32`. Rotate credentials after exposure.

## HTTP contract

| Method | Path | Access | Result |
| --- | --- | --- | --- |
| `GET` | `/health` | Public | Database-aware health |
| `POST` | `/v1/sessions` | Agent/admin | Create budgeted session |
| `POST` | `/v1/sessions/:id/halt` | Reviewer/admin | Halt and reject pending work |
| `POST` | `/v1/intercept` | Signed agent | Evaluate, persist, or wait for approval |
| `GET` | `/v1/approvals` | Reviewer/admin | FIFO pending actions |
| `POST` | `/v1/approvals/:id/resolve` | Reviewer/admin | Approve, modify, or reject |
| `POST` | `/v1/approvals/:id/status` | Agent | Record executed or failed |
| `GET` | `/v1/actions` | Reviewer/auditor | History and database metrics |
| `GET/PUT` | `/v1/policies/active` | Reviewer/admin | Read or publish policy |
| `POST` | `/v1/replay` | Reviewer/admin | Compare a draft without mutation |
| `GET` | `/v1/audit/verify` | Auditor/demo | Recompute and verify hash links |
| `GET` | `/v1/stream` | Reviewer/admin | SSE event stream |
| `POST` | `/v1/demo/attack` | Public rate-limited | Run simulated sandbox scenarios |

Agent interception requires `Idempotency-Key`, `X-Trace-Id`, `X-Ostrakol-Timestamp`, and `X-Ostrakol-Signature`. The signature is an HMAC-SHA256 over the timestamp and canonical request body. Requests outside the 60-second window or with mismatched signatures are rejected fail closed.

## Python SDK

```python
from ostrakol_sdk import OstrakolClient, OstrakolVetoError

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
    print(f"Action {error.action_id or 'unknown'} was not authorized: {error.reason}")
    raise
```

This is a simulated example: the callback returns a value and makes no payment. The policy's `payments.*` rule pauses a refund over $250 for review. The callback executes only after an approved or modified response and receives only Ostrakol's `effective_args`; the SDK reports `EXECUTED` or `FAILED` afterward. Network errors, invalid responses, timeouts, 5xx responses, non-approved decisions, and malformed replies raise `OstrakolVetoError` before the callback runs. The estimate is included in the signed request and helps session accounting, but is agent-supplied and must not be used as trusted pricing.

To create a session directly, the gateway accepts an agent bearer credential and an integer budget in micro-units:

```bash
curl --fail-with-body \
  -H "Authorization: Bearer ${AGENT_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"agentName":"demo-agent","maxBudgetMicros":5000000000}' \
  http://127.0.0.1:4320/v1/sessions
```

The response contains a `sessionId` to pass to the SDK. Do not put an actual key literal in shell history or documentation; load it from a protected environment or secret manager. For interception, prefer the SDK because it constructs the canonical body, HMAC, timestamp, and unique idempotency/trace headers consistently.

## TypeScript SDK

```ts
import { createOstrakol, OstrakonVetoError } from '@ostrakol/sdk';

const client = await createOstrakol({
  policyPath: './ostrakol.yaml',
  serverUrl: 'http://127.0.0.1:4310',
  agentId: 'local-demo',
  environment: 'development',
});
```

The SDK and local CLI remain available offline. The containerized gateway is the deployment enforcement path.

## Verification

Node:

```bash
npm ci
npm run typecheck
npm run build
npm test
npm run benchmark:policy
npm audit --omit=dev --audit-level=high
```

Python:

```bash
uv sync --project python --all-packages --locked
uv run --project python ruff check \
  python/ostrakol_sdk/ostrakol_sdk \
  python/ostrakol_sdk/tests \
  python/ostrakol_inspector/ostrakol_inspector \
  python/ostrakol_inspector/tests \
  python/demo_agent
uv run --project python mypy --strict \
  python/ostrakol_sdk/ostrakol_sdk \
  python/ostrakol_inspector/ostrakol_inspector
uv run --project python bandit -r \
  python/ostrakol_sdk/ostrakol_sdk \
  python/ostrakol_inspector/ostrakol_inspector \
  python/demo_agent
uv run --project python pip-audit
uv run --project python pytest -q
```

Container/E2E:

```bash
docker compose up --build -d
npx playwright install --with-deps chromium
npm run e2e --workspace=@ostrakol/web
docker compose down
```

Docker is environment-dependent. Always use real configuration and secrets for deployment tests; do not report container or E2E checks as passed unless they were actually run.

## Security and operations

- [SECURITY.md](SECURITY.md) — reporting and operational requirements
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — trust boundaries and residual risk
- [docs/INCIDENT_RUNBOOK.md](docs/INCIDENT_RUNBOOK.md) — incident response
- [docs/openapi.yaml](docs/openapi.yaml) — machine-readable gateway contract
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md) — benchmark methodology and measured results
- [docs/ADRs](docs/ADRs) — architecture decision records

### Local HTTP server & console hardening safeguards

| Safeguard | Implementation | Verification |
| --- | --- | --- |
| Browser security headers | `content-security-policy` (`default-src 'self'`, `script-src 'self'`, `object-src 'none'`, `base-uri 'self'`, `connect-src 'self' ws: wss:`, Google Fonts/inline style allowance), `x-content-type-options: nosniff`, `referrer-policy: strict-origin-when-cross-origin`, `permissions-policy`, and `cross-origin-resource-policy: same-origin` | Verified live via `curl -sSI http://127.0.0.1:8080/`, `server.test.js`, and **5/5** in Security Center |
| Frame-safe preview header design | Intentionally omits `X-Frame-Options: DENY` so iframe-hosted consoles remain functional while enforcing upstream `frame-ancestors` policy | Verified live on `http://127.0.0.1:8080/` |
| Scoped CORS | Replaces wildcard `*` with `applyScopedCors()` matching only the same host or loopback origins | Enforced in `packages/server/src/server.ts` |
| Request & policy payload bounds | `1 MiB` JSON body limit (`HTTP 413`) and `256 KiB` policy YAML cap (`HTTP 413`) on `/api/policies/activate` and `/api/replay` | Verified in `packages/server/test/server.test.js` (`1.1 MB` payload returns `413`) |
| Mutation rate limiting | Sliding-window `120 req/min/IP` cap on `POST /api/*` returning `HTTP 429` with `Retry-After` and bounded map eviction | Enforced in `packages/server/src/server.ts` |
| Static asset path confinement | Canonicalizes resolved paths and requires exact directory match or trailing `path.sep` boundary | Enforced in `serveStaticAsset()` |
| Atomic shard verdict transitions | Conditional SQL `UPDATE ... WHERE id = ? AND status = 'pending'`; terminal overwrites return `HTTP 409 Conflict` | Verified in `packages/server/test/server.test.js` |
| Parser nesting depth guard | Policy evaluator enforces `MAX_NESTING_DEPTH = 32` and fails closed with `VETO` (`ostrakon-depth-guard`) | Verified live via 36-level probe in Security Center (**5/5 DEFENDED**) |
| Luhn-verified card & secret redaction | Browser-local scanner masks private keys, `sk-...`, `ghp_...`, `AKIA...`, `Bearer` tokens, and Luhn-valid cards while leaving order IDs intact | Verified in Playwright Chromium against `4111 1111 1111 1111`, `4111 1111 1111 1112`, and `ORD-2026-991042` |
| Spreadsheet formula-injection defense | Neutralizes leading `=`, `+`, `-`, `@`, `\t`, and `\r` characters across all RFC 4180 CSV exports | Implemented in `apps/dashboard/src/utils/export.ts` |

Production limitations:

- The gateway reserves the greater of the SDK's `estimatedCostMicros` and cost derived from recognized amount fields in `args`. The SDK estimate is client-controlled, not an independent price oracle; for strong enforcement, configure policies around authoritative action arguments or add a trusted server-side pricing source.
- One gateway replica is supported for approval waiters and SSE in the current V1.
- Database-only hash chains detect partial corruption but not a fully rewritten database.
- DNS rebinding resistance requires a controlled resolver or network egress proxy outside the application.
- Browser identity and CSRF controls require deployment-specific authentication.
- External signed audit anchoring, mTLS, multi-person approval, SBOM signing, and third-party penetration testing are later work.

## Documentation and release status

The repository includes a working local toolkit, PostgreSQL gateway, Python SDK/inspector, browser console, migrations, CI, tests, and benchmark tooling. Container and Playwright gates require Docker Compose and real services. No public release, deployment, tag, or external anchoring should be claimed until the corresponding verification is run.

### What is implemented

| Area | Delivered implementation |
| --- | --- |
| Policy enforcement | Pure deterministic YAML parsing, complete rule evaluation, `DENY > REQUIRE_APPROVAL > ALLOW` precedence, integer micro-unit budgets, PII redaction, card redaction, prototype-key protection, and JavaScript regex validation |
| Audit evidence | Canonical JSON serialization, SHA-256 hash chains, Ed25519 sealing, Merkle seals, replay drift checks, and audit tampering detection |
| Gateway | PostgreSQL-backed sessions, signed agent interception, replay protection, approval queue, atomic state transitions, SSE events, policy publication, replay, action history, and database-aware health |
| Security utilities | Isolated canonicalization, constant-time verification, HMAC signing, exact micro-unit costs, card/Luhn redaction, secret scrubbing, JSON depth limits, and prototype-key protection |
| Human controls | Reviewer/admin server-side proxy routes, action review, pause/approve/modify/reject, session halt, FIFO queue, and execution status reporting |
| Inspector | Python SQL-AST inspection and fail-closed HTTPS/SSRF URL checks with gateway timeout handling |
| SDKs | TypeScript and Python SDKs, OpenAI/Anthropic/Gemini/MCP adapters, W3C trace headers, HMAC signing, idempotency, async Python support, and structured veto errors |
| Console | Vite browser console for policies, replay, approvals, kill switch, audit verification, and operational views |
| Operations | PostgreSQL migrations and least-privilege roles, Dockerfiles and Compose, CI workflow, runbooks, threat model, ADRs, OpenAPI contract, and benchmark tooling |

### Request lifecycle

1. An SDK or agent creates a budgeted session.
2. The agent submits a tool proposal with an idempotency key, timestamp, trace ID, canonical body, and HMAC signature.
3. The gateway validates authentication, replay window, payload shape, policy, budget, and private inspector results.
4. The gateway appends the action and audit evidence atomically, or vetoes/halts the action fail closed.
5. `REQUIRE_APPROVAL` actions enter the FIFO review queue until a reviewer approves, modifies, rejects, or the request times out.
6. Approved actions execute outside Ostrakol only with the gateway-returned `effective_args`; the agent reports `EXECUTED` or `FAILED`.
7. Auditors can recompute the local hash chain and inspect history without changing terminal state.

### Current verification snapshot

Verified on `2026-12-19`:

- `compile_applet` / `npm run build` — passed for all TypeScript packages (`@ostrakol/policy-engine`, `@ostrakol/colophon`, `@ostrakol/audit-chain`, `@ostrakol/contracts`, `@ostrakol/sdk`, `@ostrakol/server`, `ostrakol`) and applications (`@ostrakol/gateway`, `@ostrakol/web`, `@ostrakol/dashboard`).
- `npm run typecheck` — passed across all monorepo workspaces.
- `npm test` — **26/26** Node tests passed across packages and `@ostrakol/gateway`, including canonicalization, Luhn card redaction, integer micro-unit budget math, ReDoS/prototype-key hardening, replay drift, SDK adapters, CLI end-to-end flows, and HTTP gate server security tests (response headers, `409 Conflict` on duplicate terminal shard verdicts, and `413` on oversized `1.1 MB` JSON payloads).
- `node packages/cli/dist/bin.js verify` — **VERIFIED INTACT** (`283` chained entries, `0` Ed25519 signatures in SHA-256 hash-chain mode, `8` Merkle seals, `0` cryptographic anomalies, tail hash `4346bf5e3292061366dc677931665d3d1649b314da0e72ff264cb80fc3594fe2`).
- Live server & proxy checks — HTTP `200` on `http://127.0.0.1:3000/`, `http://127.0.0.1:8080/`, `http://127.0.0.1:8080/ostrakol-banner.jpg`, and `/api/health`; live `curl -sSI http://127.0.0.1:8080/` confirmed all 5 browser security headers present; live WebSocket handshake `ws://127.0.0.1:8080/ws` open; pending queue ended clear (`{"shards":[]}`).
- `npm run benchmark:policy` (previously measured on Node.js `v22.24.0`, `linux x64`) — `allow` **100,545 eval/s**, `pause` **76,345 eval/s**, `veto` **98,966 eval/s**.
- Automated Playwright Chromium verification against live `http://127.0.0.1:8080` — verified architectural hero image (`1376×768`), single-line sidebar footer (`ostrakol-default · 9511ab3`), `⌘K` Command Palette search (including **Security Center**), Governance Analytics, Colophon Chain, Policy Replay, **RL Policy Studio** (`52` samples / `6` states, Mean Episode Return `5.57` (`+4.98` vs ep 1), Safety Recall `96.6%`, Safe-Call Friction `13.0%`, Policy Alignment `83%`), **Security Center** (**5/5** live HTTP header audit, **5/5** automated firewall probes including `ostrakon-depth-guard` vetoing a 36-level nested payload, Luhn-verified card & secret redaction scanner leaving `ORD-2026-991042` and non-Luhn numbers untouched, and clean post-probe shard cleanup), Assurance & Compliance, Rules & SDK, desktop (`1440×900`) and mobile (`390×844` / `430×932`) overflow checks (`scrollWidth <= innerWidth`), **0 console errors**, **0 page errors**, and **0 unexpected HTTP `>= 400` responses**.

Environment-gated limitations:

- Docker Compose / PostgreSQL stack tests and Python `uv` tooling (`pytest`, `ruff`, `mypy`, `bandit`, `pip-audit`) were not available to run in this Node-first runtime.
- Root `package.json` defines `typecheck` rather than a `lint` script, so `lint_applet` exits with `Script not found "lint"`.
- The local Colophon ledger currently runs without generated Ed25519 keys (`SHA-256 hash-chain mode`) and without external immutable WORM anchoring; as documented in `AGENTS.md`, a local/database-only hash chain cannot detect a full rewrite by a host or database superuser.

### Detailed changelog of what was built & fixed

| Area | Changes completed |
| --- | --- |
| **Runtime & Cold-Start Reliability** | Updated root `package.json` `dev` and `start` scripts to check for `packages/cli/dist/bin.js` and `apps/dashboard/dist/index.html`, automatically running `npm run build` on cold container startup before executing `node packages/cli/dist/bin.js serve --port 3000 --host 0.0.0.0` via `exec`. |
| **Monorepo & Server Fixes** | Removed conflicting `bun.lock` and `pnpm-workspace.yaml`; added `"types": []` to `packages/contracts/tsconfig.json` (fixing `TS2688`); bound Vite configs to `0.0.0.0:3000` with `allowedHosts: true`; added `createMockPool()` fallback in `apps/gateway/src/server.ts` when `DATABASE_URL` is absent; added `resolveGateServerUrl()` probing in `packages/cli/src/commands/gate.ts`; added `HEAD /api/health`, JPEG/WEBP MIME types, cache headers (`no-cache` for HTML, `immutable` for `/assets/*`), and `POST /api/gate/propose` in `packages/server/src/server.ts`; updated `benchmarks/policy-eval.mjs` to import `@ostrakol/policy-engine` from `dist/`. |
| **Error Handling & Security Hardening** | Hardened `@ostrakol/server` with iframe-safe browser security headers (`CSP`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, `CORP`), scoped CORS (no wildcard `*`), `1 MiB` JSON body cap (`413`), `256 KiB` policy YAML cap (`413`), `120 req/min/IP` sliding-window mutation rate limiter (`429`), strict `path.sep` static traversal boundary, and atomic SQL shard verdict updates returning `HTTP 409 Conflict` on terminal overwrites. Added **Security Center** (`SecurityCenterView.tsx`) with live header audit, 5-scenario firewall probe suite (including 36-level depth-guard verification), and in-browser secret & Luhn-validated card scanner. Also preserved formula-injection-safe CSV exports, iframe-safe clipboard fallback, two-step **Emergency Veto All**, modal `Escape` close handling, and honest Ed25519/WORM disclosures. |
| **Enterprise Console Features** | Built **Governance Analytics** (`AnalyticsView.tsx`) reading `matchedRuleId` accurately from `policy.evaluated` entries, **Assurance & Compliance** (`ComplianceView.tsx`) with 7 live controls + Merkle registry + Markdown/CSV/JSON/Print pack, **RL Policy Studio** (`RlStudioView.tsx` + `utils/rlEngine.ts`), **Security Center** (`SecurityCenterView.tsx`), global **`⌘K` Command Palette** (`CommandPalette.tsx`), shared export utilities (`utils/export.ts`), adjudication history search, 6-block interactive chain lineage strip, replay transition summary chips & diff CSV export, dirty-draft replay warning & `Active Policy` reset, rule search/action filters, downloadable policy YAML, and `TypeScript` / `Python` / `MCP JSON` / `CLI` quickstarts. |
| **Visual Design & Layout Polish** | Refined the monochrome architectural design (`#FFFFFF` / `#FAFAFA` / `#09090B`, hairline `#E4E4E7` borders, subtle primary button inner highlight, `Plus Jakarta Sans` + `DM Sans` + `JetBrains Mono` with tabular numerals), added grouped sidebar navigation (`Operations` / `Governance`), widened sidebar to `266px` so `ostrakol-default · 9511ab3` displays without truncation, enforced right-aligned specificity on numeric table headers (`th.num-col` / `td.num-col`), added `@media print` report rules, added the monochrome architectural hero visual (`docs/assets/ostrakol-banner.jpg` & `apps/dashboard/public/ostrakol-banner.jpg`), and resolved mobile horizontal overflow across all 8 views (`390×844` and `430×932`). |
| **Documentation & Evidence** | Captured 10 live Playwright screenshots into `docs/screenshots/` (`01-gate-hero-overview.png` through `10-mobile-responsive-gate.png`) and documented architecture, API contracts, security invariants, HTTP server hardening safeguards, exact verification results, and honest limitations in `README.md`. |

### Repository guide

| Path | Start here for |
| --- | --- |
| `SPEC.md` | Normative V1 data, route, state-machine, and security contracts |
| `PROGRESS.md` | Actual delivery status and verification history |
| `apps/gateway/` | Gateway implementation, migrations, authentication, and state transitions |
| `apps/web/` | Browser console and server-side credential proxy |
| `apps/dashboard/` | React operations dashboard |
| `packages/policy-engine/` | Deterministic policy parsing and evaluation |
| `packages/colophon/` | Local cryptographic ledger and verification |
| `packages/audit-chain/` | Audit chain primitives |
| `packages/sdk/` / `python/ostrakol_sdk/` | TypeScript/Python action clients |
| `python/ostrakol_inspector/` | SQL and URL inspection service |
| `docs/openapi.yaml` | HTTP API contract |
| `docs/THREAT_MODEL.md` | Attack surfaces and mitigations |
| `docs/INCIDENT_RUNBOOK.md` | Operational incident procedures |

## Detailed operator and developer guide

This section explains how the pieces fit together and how to operate the repository. It describes the implementation currently checked in, not a guarantee of production readiness. Read [SPEC.md](SPEC.md) for normative V1 contracts and [PROGRESS.md](PROGRESS.md) for checks actually run and environment-specific gaps.

### Choose the right execution mode

| Mode | Entry point | Persistence | Best for | Important distinction |
| --- | --- | --- | --- | --- |
| Local TypeScript toolkit | `packages/cli/`, `packages/sdk/`, `packages/server/` | Local Colophon JSONL/SQLite ledger | Offline development, deterministic evaluation, local demonstrations | Does not use PostgreSQL gateway sessions or its private inspector. |
| Database-backed gateway | `apps/gateway/` through Docker Compose | PostgreSQL sessions, policies, action requests, audit rows | Integrations requiring shared review UI and central session state | Single replica only while approval waiters and SSE are process-local. |
| Python client and inspector | `python/ostrakol_sdk/`, `python/ostrakol_inspector/` | Client has no ledger; inspector is a private service | Python agent integration and SQL/URL inspection | The SDK blocks its callback on veto/unavailable responses; it does not execute the tool itself. |

Use the local toolkit for a fast policy and cryptographic-ledger demo. Use the gateway when a request must be reviewed centrally, persisted in PostgreSQL, or inspected by the Python service. These are related product paths, not interchangeable configurations.

### Request flow and trust boundaries

An agent integration should treat Ostrakol as a decision and evidence service, not as the executor of arbitrary tools:

1. **Create a session.** The client authenticates as an agent and requests a session with an integer `maxBudgetMicros`. The gateway binds the session to that agent key identity.
2. **Propose one action.** The client sends `sessionId`, `toolName`, and JSON-object `args`. Interception also requires `Idempotency-Key`, `X-Trace-Id`, `X-Ostrakol-Timestamp`, and `X-Ostrakol-Signature`.
3. **Authenticate and deduplicate.** The gateway verifies the bearer credential, checks the timestamp against a 60-second window, verifies the HMAC over the timestamp and canonical JSON body, and checks whether the idempotency key was already used with the same request digest.
4. **Evaluate and inspect.** The gateway loads the active policy, evaluates it using the deterministic TypeScript policy engine, and sends SQL/URL-shaped actions to the private Python inspector. An unavailable or rejecting inspector denies actions that require inspection.
5. **Reserve budget and persist evidence.** The gateway checks the session hard cap, reserves cost for non-vetoed requests, stores sanitized action data, and appends the audit event in a transaction. The database audit role is restricted from updating or deleting audit rows.
6. **Resolve human review.** Allowed actions are returned immediately. A pause becomes `PENDING`; the request waits for a reviewer decision until the policy/gateway timeout. Approval returns `effective_args`; modification returns the sanitized modified arguments; rejection and timeout do not authorize execution.
7. **Execute outside the gateway.** The caller is responsible for invoking its downstream tool only after approval and only with the returned `effective_args`. The client then reports `EXECUTED` or `FAILED`. The gateway does not provide general-purpose downstream tool execution.

The browser console is in a separate trust zone. It calls server-side proxy routes so gateway credentials are not embedded into the browser bundle. Prompts, agent-provided arguments, tool metadata, and tool outputs should all be treated as untrusted input.

#### Interception sequence

```mermaid
sequenceDiagram
  autonumber
  participant A as Agent / SDK
  participant G as Gateway
  participant P as Policy engine
  participant I as Private inspector
  participant D as PostgreSQL
  participant R as Reviewer
  participant T as Agent-owned tool

  A->>G: Signed proposal + idempotency key
  G->>G: Authenticate, timestamp and payload checks
  G->>D: Look up session and duplicate request
  G->>P: Evaluate deterministic policy
  opt SQL or URL action
    G->>I: Inspect AST or URL candidate (short timeout)
    I-->>G: Allow or deny; errors fail closed
  end
  G->>D: Reserve budget + store sanitized action + append audit
  alt Policy permits without review
    G-->>A: ALLOW + effective_args
  else Human approval is required
    G-->>A: Wait for decision
    R->>G: Approve, modify, or reject
    G->>D: Conditional transition + audit append
    alt Approved or modified
      G-->>A: ALLOW + effective_args
    else Rejected or timed out
      G-->>A: DENY; no execution authorization
    end
  end
  opt A received an allow response
    A->>T: Execute only effective_args
    T-->>A: Tool result
    A->>G: Report EXECUTED or FAILED
  end
```

The diagram omits routine response codes and retries. In particular, a network timeout after submitting a request does not prove that the gateway did not persist it: retry with the **same** idempotency key and identical body. A new body requires a new key.

### Action state machine

| Current state | Allowed result | Meaning |
| --- | --- | --- |
| `PENDING` | `APPROVED` | Reviewer approves the proposal as presented. |
| `PENDING` | `MODIFIED` | Reviewer approves edited effective arguments; the client must execute those returned arguments, not the original proposal. |
| `PENDING` | `REJECTED` | Reviewer or session halt denies the proposal. |
| `PENDING` | `TIMED_OUT` | No approval was obtained in time; execution is denied. |
| `APPROVED` or `MODIFIED` | `EXECUTED` or `FAILED` | Agent reports the downstream execution result. |
| `REJECTED`, `TIMED_OUT`, `EXECUTED`, `FAILED` | None | Terminal states cannot be rewritten by later resolution attempts. |

State-changing requests use idempotency keys where specified. A repeated request with the same key and payload is treated as a retry; reuse with a conflicting payload or an illegal transition returns a conflict. The gateway's approval waiters and SSE subscribers are in-memory, so the supported deployment is a single gateway replica.

```mermaid
stateDiagram-v2
  [*] --> PENDING: policy requires review
  [*] --> APPROVED: policy allows immediately
  [*] --> REJECTED: policy vetoes immediately
  PENDING --> APPROVED: reviewer approves
  PENDING --> MODIFIED: reviewer edits and approves
  PENDING --> REJECTED: reviewer rejects / session halted
  PENDING --> TIMED_OUT: approval deadline / restart recovery
  APPROVED --> EXECUTED: agent reports success
  APPROVED --> FAILED: agent reports failure
  MODIFIED --> EXECUTED: agent reports success
  MODIFIED --> FAILED: agent reports failure
  REJECTED --> [*]
  TIMED_OUT --> [*]
  EXECUTED --> [*]
  FAILED --> [*]
```

### Persistence and audit model

The gateway migration defines the operational records below. The local TypeScript ledger is separate and is not stored in these PostgreSQL tables.

```mermaid
erDiagram
  SESSIONS ||--o{ ACTION_REQUESTS : contains
  ACTION_REQUESTS ||--o{ AUDIT_LOGS : records
  POLICIES {
    uuid id PK
    text name
    integer version
    text rules_yaml
    char content_sha256
    boolean active
    text author_id
  }
  SESSIONS {
    uuid id PK
    text agent_name
    text agent_key_id
    bigint max_budget_micros
    bigint spent_micros
    enum status
    timestamptz created_at
  }
  ACTION_REQUESTS {
    uuid id PK
    uuid session_id FK
    text idempotency_key
    char request_digest
    text tool_name
    jsonb sanitized_args
    jsonb modified_args
    enum verdict
    enum status
    bigint estimated_cost_micros
    timestamptz created_at
  }
  AUDIT_LOGS {
    bigint sequence_id PK
    uuid action_request_id FK
    text event_type
    jsonb canonical_payload
    bigint timestamp_ms
    char prev_hash
    char curr_hash
  }
  AUDIT_ANCHORS {
    uuid id PK
    bigint max_sequence_id
    char root_hash
    text destination_uri
    timestamptz anchored_at
  }
```

`POLICIES` versions are immutable after publication; a partial unique index permits at most one active row. `ACTION_REQUESTS` stores sanitized arguments, not the original raw payload. The audit chain is ordered by `sequence_id`; each record includes a previous hash and a hash of the previous link plus canonical event payload. The gateway role can insert and select audit rows but cannot update or delete them. The trigger and role restrictions protect against application-role mutation; they do not prevent a database owner from rewriting all records. `AUDIT_ANCHORS` is a schema provision, not an implemented external anchoring service.

The local Colophon path instead keeps its own JSONL/SQLite ledger and supports Ed25519 signatures and Merkle seals when configured. Do not assume PostgreSQL gateway audit rows receive those local-ledger signatures or external WORM protection.

#### Audit-chain verification in plain terms

Each persisted audit event carries an integer Unix-millisecond timestamp and canonical JSON payload. The first event starts from a 64-character zero hash. Every next record refers to the previous record's hash, so editing or removing one event without rebuilding the subsequent links causes verification to fail.

```text
genesis = 0000...0000
event_1_hash = SHA256(genesis + "." + canonical(event_1))
event_2_hash = SHA256(event_1_hash + "." + canonical(event_2))
event_3_hash = SHA256(event_2_hash + "." + canonical(event_3))
```

`GET /v1/audit/verify` recomputes these links from stored events. This detects partial corruption, not an attacker who can rewrite the whole database and recompute every hash. The gateway's PostgreSQL audit role is append-only, but external signed/WORM anchoring is not implemented here.

### Gateway API details

The complete machine-readable schema lives in [docs/openapi.yaml](docs/openapi.yaml). Every endpoint returns JSON except `/v1/stream`, which is Server-Sent Events.

| Endpoint | Authentication | Request and result details |
| --- | --- | --- |
| `GET /health` | None | Executes a database health check. `200` means the gateway can reach PostgreSQL; `503` means degraded. |
| `POST /v1/sessions` | Agent or admin bearer key | JSON body: `agentName` and non-negative integer `maxBudgetMicros`. Returns `201` with `sessionId`, status, and creation time. |
| `POST /v1/sessions/{id}/halt` | Reviewer or admin key | Optional `reason`; atomically halts an active session and rejects its pending approvals. An already inactive or unknown session returns `409`. |
| `POST /v1/intercept` | Agent bearer key plus HMAC headers | JSON body: `sessionId`, `toolName`, object `args`; optional `estimatedCostMicros`. Returns a decision immediately or waits while the request is pending. Rejected/timed-out approvals return `408`; stale/invalid signatures return `401`; missing/foreign sessions return `403`; halted sessions and conflicting idempotency return `409`. |
| `GET /v1/approvals` | Reviewer or admin key | Lists up to 200 pending requests in FIFO order, including sanitized arguments and redaction paths. |
| `POST /v1/approvals/{id}/resolve` | Reviewer or admin key and `Idempotency-Key` | Body `action` is `approve`, `modify`, or `reject`. `modify` also requires an object `args` and a reviewer `note`. |
| `POST /v1/approvals/{id}/status` | Agent key and `Idempotency-Key` | Body `status` is `EXECUTED` or `FAILED`. The gateway checks that the reporting agent owns the originating session. |
| `GET /v1/actions` | Reviewer or admin key | Returns action history and real database counts. `limit` is capped at 200; `offset` selects the page. |
| `GET /v1/policies/active` | Reviewer or admin key | Returns active policy YAML, version, digest, and creation time. |
| `PUT /v1/policies/active` | Admin key | Body `yaml` must parse as a valid policy. Publishes a new immutable version and audit event; returns `201`. |
| `POST /v1/replay` | Reviewer or admin key | Body `yaml` is evaluated against up to 1,000 recent recorded actions. Returns changed verdicts without mutating actions or audit history. |
| `GET /v1/audit/verify` | Reviewer/admin key; demo query is public | Recomputes the stored chain and returns `valid`, `checkedCount`, `brokenAtId`, and `reason`. `?demo=1` enables the documented unauthenticated demo path. |
| `GET /v1/stream` | Reviewer or admin key | Streams action/session events and periodic keep-alives. Connections are process-local. |
| `POST /v1/demo/attack` | Public, database-rate-limited | Accepts a named simulated scenario; persists a sandbox session/action and never calls a real downstream tool. Per-source limits are five requests per minute and twenty per day. |

For signed interception, the HMAC-SHA256 input is the timestamp string, a period, and the canonical JSON body. Canonicalization recursively sorts object keys and preserves array order. The signature is lowercase hexadecimal. Never reuse an idempotency key for a distinct proposal.

#### Example decision and reviewer resolution

When a policy allows a request immediately, the gateway returns an `APPROVED` action and the sanitized effective arguments. A review-required request waits inside `/v1/intercept` while it appears in the review queue; a successful reviewer decision wakes that request.

```json
{
  "actionId": "4ee2e2f5-540a-44d0-a6ef-9ca4b785e97a",
  "verdict": "ALLOW",
  "status": "MODIFIED",
  "effective_args": {
    "amount": 100,
    "invoice": "SIMULATED"
  },
  "reviewer_note": "Reduced amount for the demo",
  "matched_rule_id": "pause-high-value-financial"
}
```

In this example, the caller must execute the returned `effective_args`, not the original amount. The gateway authorizes a decision; the downstream tool call remains the caller's responsibility.

Reviewers resolve an action using the reviewer/admin credential and a unique resolution idempotency key. For approval without changing arguments:

```bash
curl --fail-with-body \
  -X POST \
  -H "Authorization: Bearer ${REVIEWER_KEY}" \
  -H "Idempotency-Key: ${RESOLUTION_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"action":"approve"}' \
  "http://127.0.0.1:4320/v1/approvals/${ACTION_ID}/resolve"
```

For modification, send the complete replacement argument object and a required reviewer note:

```json
{
  "action": "modify",
  "args": {
    "amount": 100,
    "invoice": "SIMULATED"
  },
  "note": "Reduced amount for the demo"
}
```

A repeated resolution using the same key and payload is an idempotent retry. Use a new key for a separate reviewer decision. Never approve a request based only on the tool name: inspect its sanitized arguments, matched rule, session context, and redaction paths.

### Policy authoring and budget semantics

Policies are YAML files. Start with [`policies/default.yaml`](policies/default.yaml) for a balanced policy or [`policies/strict.yaml`](policies/strict.yaml) for a fail-closed default. The policy engine validates the document, evaluates all applicable rules, and applies the strongest action (`veto` over `pause` over `allow`); severity breaks ties. Supported matchers include tool/path patterns, argument predicates, regexes, domains, rate limits, and budget conditions. JavaScript-compatible regular expressions are required; do not rely on PCRE-only constructs.

Before publishing a policy, replay it against recorded actions using the console or `POST /v1/replay`. Replay is a comparison tool, not a proof of future behavior: it uses the stored sanitized arguments and only the recent history window returned by the endpoint. Publish via the admin-only active-policy route, then verify the active version and digest.

Money is stored and compared in integer micro-units (`1 USD = 1,000,000 micro-units`). A session's `maxBudgetMicros` is the hard session cap. For intercepted calls, the gateway reserves the greater of a valid client `estimatedCostMicros` and a recognized monetary cost derived from `args` (`amount_micros`, `cost_micros`, or `amount`). Pending actions reserve budget while waiting; reject, timeout, and restart recovery release that reservation; a modified action adjusts it to the modified argument cost. A client estimate is not a trusted pricing oracle: agents can choose an underestimate, so use policy conditions against authoritative action arguments and deploy a trusted server-side pricing source when arbitrary tools need price enforcement. Do not send monetary values as floating-point cents.

The active policy's `max_session_micros` and rule budget fields are policy-engine checks; the gateway additionally enforces the database session cap. Keep these limits aligned intentionally, and test any changed policy with replay and adversarial unit cases.

### Local development workflows

**TypeScript packages and local CLI**

```bash
npm ci
npm run typecheck
npm run build
npm test
npm run demo
```

The monorepo's `npm test` builds the TypeScript packages and gateway before executing the package and gateway Node tests. `npm run demo` runs the CLI demo and does not require the database-backed container stack.

**Python workspace**

```bash
uv sync --project python --all-packages --locked
uv run --project python pytest -q
uv run --project python ruff check \
  python/ostrakol_sdk/ostrakol_sdk \
  python/ostrakol_sdk/tests \
  python/ostrakol_inspector/ostrakol_inspector \
  python/ostrakol_inspector/tests \
  python/demo_agent
```

The workspace includes three local projects: `python/ostrakol_sdk`, `python/ostrakol_inspector`, and `python/demo_agent`. The SDK uses the standard library for HTTP and signing; the inspector has its own dependencies declared in its project file.

**Database-backed stack**

Use the Compose workflow below only with local/test data and generated development credentials. Compose starts PostgreSQL, runs the migration and policy seed job, starts the private inspector and gateway, and exposes the web console. Database migrations use the owner URL; the running gateway uses the restricted database role.

```bash
cp .env.example .env
# Replace every placeholder with independent random values before starting.
docker compose config
docker compose up --build -d
docker compose ps
curl --fail http://127.0.0.1:4320/health
```

Open `http://127.0.0.1:8080` for the console. Stop services with `docker compose down`; this keeps the named database volume. `docker compose down -v` deletes the local database contents and should only be used when intentionally resetting development data. The inspector has no published host port and is placed on the internal backend network.

The sample environment file intentionally contains placeholders, including role URLs and JSON credential maps. Generate independent random credentials, and keep the JSON maps valid when editing them. Do not commit `.env`, copy secrets into `Vite`/browser variables, or share real agent credentials across roles. The Compose ports bind to loopback by default; changing that for remote use requires TLS termination, identity, CSRF, network-egress, and operational controls not supplied by the demo setup.

### Container services and persistence

| Compose service | Purpose | Network / persistence notes |
| --- | --- | --- |
| `db` | PostgreSQL 18 database | Internal backend network; stores state in `ostrakol_pgdata`; health-gated on `pg_isready`. |
| `migrate` | Applies SQL migration and seeds the default policy | One-shot service using the owner migration credential; exits after success. |
| `inspector` | Private Python SQL/URL inspection service | Backend-only, health-checked, no published host port. |
| `gateway` | TypeScript API and enforcement boundary | Bound to `127.0.0.1:4320`; depends on migration completion and inspector health. |
| `web` | Browser console and server-side proxy | Bound to `127.0.0.1:8080`; holds reviewer/admin keys server-side. |

The migration provisions a least-privilege gateway role and append-only audit restrictions. Do not run the gateway with migration-owner credentials. Back up PostgreSQL through your standard secured backup process; the append-only application role does not prevent a database owner from rewriting the complete database.

### Security and operational checklist

Before connecting any non-demo agent:

- Establish organization-owned authentication and authorization for agents, reviewers, and admins; the supplied bearer-key maps are a simple V1 credential model.
- Use TLS for any traffic that leaves loopback, and protect credential storage, rotation, and delivery with your secret manager.
- Restrict downstream tool credentials to the execution service, not the agent prompt/context or browser.
- Define tool-specific policies and authoritative cost inputs. Treat client-supplied estimates as untrusted.
- Keep the inspector private and add controlled DNS resolution/egress enforcement to address DNS rebinding and redirect behavior in the deployment network.
- Configure backups, alerting, retention, access review, incident ownership, and an external immutable audit anchor.
- Load-test timeouts and database behavior. Use one gateway replica until approval coordination and event delivery move to shared durable infrastructure.
- Review the [threat model](docs/THREAT_MODEL.md), [incident runbook](docs/INCIDENT_RUNBOOK.md), [security policy](SECURITY.md), and relevant [architecture decisions](docs/ADRs/) before launch.

Do not treat a successful `/health` response as proof that the inspector, policy, human-review workflow, external tools, or audit anchor are all functioning. Health is a database-aware gateway probe. Check service health individually and exercise the approval and veto paths in an isolated environment.

### Troubleshooting

| Symptom | Likely cause | What to check |
| --- | --- | --- |
| `docker compose config` reports missing values | `.env` is absent or still has malformed/missing required variables | Copy `.env.example`, replace all placeholders, ensure credential-map values are valid JSON, and retry config validation. |
| Gateway fails to start with `DATABASE_URL is required` | Gateway environment is not configured | Check Compose variable interpolation and confirm `GATEWAY_DATABASE_URL` points to the gateway role, not the migration owner. |
| Gateway health returns `503` | PostgreSQL is unavailable or connection settings are wrong | Inspect `db` health, gateway logs, database URL credentials, and whether migration completed. |
| SQL/URL calls are denied as inspector unavailable | Inspector URL/token is absent, service is unhealthy, or network access failed | Check inspector health and that gateway/inspector use the same `INSPECTOR_TOKEN`; do not expose the inspector publicly as a workaround. |
| Interception returns `401` | Bearer key, timestamp window, canonical body, or HMAC is invalid | Ensure the exact request body is signed, clocks are synchronized, the correct agent secret is used, and the timestamp is within 60 seconds. |
| Interception returns `409` | Session is halted or an idempotency key was reused with a different payload | Use a new key for a new proposal; inspect the session and action history. |
| Interception returns `408` | Approval was rejected or timed out | Review the pending queue, reviewer connectivity, policy timeout, and gateway timeout configuration. |
| Container changes do not appear after rebuild | An old image or database volume is still in use | Rebuild the relevant service; preserve the volume unless a deliberate development-data reset is intended. |

Avoid posting logs or request captures containing credentials, tokens, raw arguments, or customer data in public issue trackers.

### Maintainer change checklist

For a code change, first read `AGENTS.md`, `SPEC.md`, and `PROGRESS.md`. Keep API/database contracts consistent with [docs/openapi.yaml](docs/openapi.yaml). Add focused adversarial tests for changed security behavior, run the smallest relevant test set, and then run workspace typecheck/build/tests when touching shared packages or gateway code. For Python changes, run the corresponding Ruff, mypy, Bandit, and pytest checks. Refresh the progress ledger only with commands actually run, update this README when setup or behavior changes, and never describe unavailable container/E2E checks as passing.

The CI workflow is in [`.github/workflows/ci.yml`](.github/workflows/ci.yml). Architecture rationale is recorded in [docs/ADRs](docs/ADRs). Benchmarks in [docs/BENCHMARKS.md](docs/BENCHMARKS.md) are measured for their documented environment and scope; they are not end-to-end service performance claims.

## Author & Contact

- **Name**: Md Shabbir Mia
- **Email**: [shabbirmia520@gmail.com](mailto:shabbirmia520@gmail.com)
- **License**: [MIT](LICENSE)
- **Security Disclosures**: See [SECURITY.md](SECURITY.md) — report vulnerabilities privately to `shabbirmia520@gmail.com`.

