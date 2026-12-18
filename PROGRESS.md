# Ostrakol Progress Ledger

## Delivery status

The repository contains the working TypeScript toolkit and the containerized gateway implementation with a Python SDK/inspector, PostgreSQL schema, browser console, CI workflow, and E2E scenarios. The list below distinguishes checks actually run from environment-dependent container validation.

This ledger was refreshed on 2026-12-18 after a clean dependency install and full source-level validation.

## Verification performed

- `npm ci` — passed; 69 packages are currently installed and audited with 0 vulnerabilities.
- `npm run typecheck` — passed; package prebuild scripts ensure internal workspace declarations exist.
- `npm run build` — passed for TypeScript packages and both web applications.
- `npm test` — 26 tests passed, including gateway canonicalization, HMAC, scrubbing, JSON depth, money, prototype-key, and estimated-cost coverage.
- `npm audit --omit=dev --audit-level=high` — 0 vulnerabilities reported.
- `uv sync --project python --all-packages --locked` — passed with Python 3.15.2.
- Python Ruff (source and tests) — passed.
- Python mypy strict — passed (5 source files).
- Python Bandit — passed (no findings in 502 scanned lines).
- Python pytest — 22 passed.
- `uv run --project python pip-audit` — no published-package vulnerabilities found; the three in-workspace packages cannot be looked up on PyPI.
- `npm run benchmark:policy` — measured 20,000 evaluations per scenario on Linux/Node 26.13.1: 165,230 allow/s, 135,266 pause/s, and 215,061 veto/s.
- Docker daemon/Compose inspection and container validation remain blocked by the current environment permissions.
- Container builds, PostgreSQL migrations, seed execution, health checks, and Playwright E2E are not verified.
- `docs/openapi.yaml` — parsed successfully as OpenAPI 3.1 YAML.

## Remaining validation

1. Copy `.env.example` to `.env`, replace every placeholder, and validate Compose configuration.
2. Install Docker Compose v2 with system authorization, build and start the services, verify migrations and health checks, then run the Playwright scenarios.
3. Review endpoint behavior against `docs/openapi.yaml` and address any drift before calling the API contract stable.

## Known V1 limits

- The gateway reserves the greater of the Python SDK's client-supplied `estimatedCostMicros` and cost derived from recognized monetary fields in `args`. The estimate is not an independent price oracle; robust enforcement for arbitrary tools needs authoritative server-side pricing or tool-specific policy inputs.
- The gateway uses in-memory SSE listeners and approval waiters, so run one replica until shared durable coordination is implemented.
- The audit chain is tamper-evident for partial alteration; complete database rewrite detection needs an external immutable checkpoint.
- Human approval and attack scenarios are simulated and are not a compliance certification.
- The private inspector checks SQL ASTs and outbound URL candidates. DNS rebinding resistance requires a controlled resolver/egress proxy at deployment time; do not use the inspector as a substitute for network egress controls.
