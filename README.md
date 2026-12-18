# Ostrakol

**Deterministic action firewall, human-in-the-loop veto gateway, and cryptographic audit trail for autonomous AI agents.**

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
from ostrakol_sdk import OstrakolClient

client = OstrakolClient()
session = client.create_session(
    "demo-agent",
    max_budget_micros=5_000_000,
)

result = client.execute_tool_call(
    session,
    "payments.refund",
    {"amount": 2_500, "invoice": "SIMULATED"},
    lambda approved_args: {
        "refunded": approved_args["amount"],
        "simulated": True,
    },
)
```

The callback executes only after an approved or modified response and receives only Ostrakol's `effective_args`. Network errors, invalid responses, timeouts, 5xx responses, non-approved decisions, and malformed replies raise `OstrakolVetoError` before the callback runs.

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

Verified on 2026-12-18:

- `npm ci` — passed with 69 packages installed and 0 reported npm vulnerabilities.
- `npm run typecheck` — passed across the workspace.
- `npm run build` — passed for all TypeScript packages and both web applications.
- `npm test` — 26 Node tests passed, including adversarial gateway utility and budget-estimate tests.
- `npm audit --omit=dev --audit-level=high` — 0 vulnerabilities found.
- Python `uv sync --locked` — passed.
- Python Ruff — passed.
- Python mypy strict — passed for 5 source files.
- Python Bandit — passed.
- Python pytest — 22 tests passed.
- Python `pip-audit` — no known vulnerabilities in published dependencies; all three in-workspace packages were correctly excluded because they are not published on PyPI.
- `npm run benchmark:policy` — allow 165,230 eval/s, pause 135,266 eval/s, and veto 215,061 eval/s on Node.js 26.13.1.

Docker daemon/Compose and Playwright verification were not completed in this environment. They remain an explicit deployment prerequisite and must not be inferred from source-level checks.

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
