# Ostrakol Progress Ledger

## Delivery status

The repository now contains the working TypeScript toolkit and an initial containerized gateway stack with a Python SDK/inspector, PostgreSQL schema, browser console, CI workflow, and E2E scenarios. The checked-in code is an initial V1 implementation; the list below distinguishes code that was run from stack checks blocked by the local Docker daemon.

## Verification performed

- `npm run typecheck` — passed.
- `npm run build` — passed.
- `npm test` — 17 tests passed. On this Windows host set `TEMP` and `TMP` to the workspace first because the default temporary directory is denied by the managed environment.
- Python Ruff (source and tests) — passed.
- Python mypy strict — passed (4 source files).
- Python Bandit — passed (no findings in 460 scanned lines).
- Python pytest — 18 passed.
- `npm audit --audit-level=high` — 0 vulnerabilities reported.
- `uv run --project python pip-audit` — no known vulnerabilities reported for published dependencies; the three in-workspace packages are intentionally not looked up on PyPI.
- `docker compose --env-file .env.example config -q` — passed; placeholders are sufficient for config parsing only and are not runnable secrets.
- `docs/openapi.yaml` — parses as YAML.
- `npm run benchmark:policy` — measured the local policy evaluator; methodology and output are in `docs/BENCHMARKS.md`.
- The Docker engine is unavailable in this environment, so container builds, migrations against PostgreSQL, and Playwright E2E remain unverified here.

## Remaining validation

1. Copy `.env.example` to `.env`, replace every placeholder, and validate Compose configuration.
2. With Docker Desktop running, build and start the services, verify migrations and health checks, then run the Playwright scenarios.
3. Review endpoint behavior against `docs/openapi.yaml` and address any drift before calling the API contract stable.

## Known V1 limits

- The gateway uses in-memory SSE listeners and approval waiters, so run one replica until shared durable coordination is implemented.
- The audit chain is tamper-evident for partial alteration; complete database rewrite detection needs an external immutable checkpoint.
- Human approval and attack scenarios are simulated and are not a compliance certification.
- The private inspector checks SQL ASTs and outbound URL candidates. DNS rebinding resistance requires a controlled resolver/egress proxy at deployment time; do not use the inspector as a substitute for network egress controls.
