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
- [docs/ADR](docs/ADRs) — architecture decision records

Production limitations:

- One gateway replica is supported for approval waiters and SSE in the current V1.
- Database-only hash chains detect partial corruption but not a fully rewritten database.
- DNS rebinding resistance requires a controlled resolver or network egress proxy outside the application.
- Browser identity and CSRF controls require deployment-specific authentication.
- External signed audit anchoring, mTLS, multi-person approval, SBOM signing, and third-party penetration testing are later work.

## Documentation and release status

The repository includes a working local toolkit, PostgreSQL gateway, Python SDK/inspector, browser console, migrations, CI, tests, and benchmark tooling. Container and Playwright gates require Docker Compose and real services. No public release, deployment, tag, or external anchoring should be claimed until the corresponding verification is run.
