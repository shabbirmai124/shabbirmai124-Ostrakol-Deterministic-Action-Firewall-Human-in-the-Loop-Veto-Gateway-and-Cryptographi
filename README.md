# Ostrakol

**Deterministic policy checks, human approval, and a tamper-evident audit trail for AI agent actions.**

Ostrakol combines a local-first TypeScript toolkit with a PostgreSQL-backed gateway and Python integration packages. The local CLI and dashboard remain available for offline development; the gateway, console, and inspector form the containerized deployment path.

## What is included

- Deterministic YAML policy parser, evaluator, redaction, and replay tools.
- Append-only SHA-256 audit ledger, Ed25519 seals, and verification CLI.
- Existing TypeScript SDK, framework adapters, CLI, local server, and dashboard.
- HTTP gateway with HMAC-authenticated agent calls, budget checks, policy decisions, reviewer approvals, replay, audit verification, and SSE updates.
- Python sync/async SDK and private SQL/URL inspector service.
- Browser console with simulated attack scenarios and approval workflows.
- PostgreSQL migrations, seed, Docker Compose deployment, CI checks, and browser E2E scenarios.

The architecture, routes, trust boundaries, and known scaling limits are in [SPEC.md](SPEC.md). Implementation progress and tested commands are in [PROGRESS.md](PROGRESS.md). Operations and security notes are in `docs/`.

## Requirements

- Node.js 26 LTS (Node 22.5+ is required by the existing package metadata).
- Python 3.14+ and `uv` for Python packages.
- Docker Compose v2 for the container stack and browser E2E tests.

## Local development

```powershell
npm ci
npm run typecheck
npm run build
$env:TEMP = (Get-Location).Path
$env:TMP = $env:TEMP
npm test
```

Python checks:

```powershell
$env:UV_CACHE_DIR = (Join-Path (Get-Location) '.uv-cache')
uv sync --project python --all-packages --locked
uv run --project python ruff check python/ostrakol_sdk/ostrakol_sdk python/ostrakol_inspector/ostrakol_inspector python/demo_agent
uv run --project python mypy --strict python/ostrakol_sdk/ostrakol_sdk python/ostrakol_inspector/ostrakol_inspector
uv run --project python bandit -r python/ostrakol_sdk/ostrakol_sdk python/ostrakol_inspector/ostrakol_inspector python/demo_agent
uv run --project python pytest -q
```

Run the existing offline toolkit demo with `npm run demo` after `npm run build`.

## Run the gateway and web console

Copy `.env.example` to `.env` and replace every placeholder with independent, randomly generated secrets. Keep `.env` private. Start the stack:

```powershell
docker compose up --build
```

Open <http://127.0.0.1:8080>. The gateway health endpoint is <http://127.0.0.1:4320/health>. The inspector is reachable only on the private Compose network. Stop the stack with `docker compose down`; preserve the named database volume unless you intentionally want to reset local data.

For the full browser test, start the stack first, then run:

```powershell
npx playwright install chromium
npm run e2e --workspace=@ostrakol/web
```

The E2E scenarios use simulated actions only. They do not connect to payment, cloud, or production services.

## Python SDK example

```python
from ostrakol_sdk import OstrakolClient

client = OstrakolClient()  # reads OSTRAKOL_URL and OSTRAKOL_AGENT_KEY
session = client.create_session("demo-agent", max_budget_micros=5_000_000)
result = client.execute_tool_call(
    session,
    "payments.refund",
    {"amount": 2_500, "invoice": "SIMULATED"},
    lambda approved_args: {"refunded": approved_args["amount"]},
)
```

The handler runs only after an approval response and receives Ostrakol's effective arguments. Network errors, invalid responses, and non-approved decisions raise `OstrakolVetoError` before the handler is called. Never place production tool credentials in an agent process that can bypass this gateway.

## Existing TypeScript toolkit

The original packages are still built and tested:

```ts
import { createOstrakol, OstrakonVetoError } from '@ostrakol/sdk';

const client = await createOstrakol({
  policyPath: './ostrakol.yaml',
  serverUrl: 'http://127.0.0.1:4310',
  agentId: 'local-demo',
  environment: 'development',
});
```

Use the local CLI commands `init`, `serve`, `replay`, `verify`, `seal`, `gate`, `mcp-proxy`, and `demo`; run `npx ostrakol --help` for command syntax.

## Security reporting

Review [SECURITY.md](SECURITY.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). Do not report vulnerabilities in public issues. Database-only hash chains cannot detect a complete rewrite of the database without an external signed checkpoint; production deployments should periodically export and externally anchor audit roots.
