# Ostrakol — Technical Specification

**Product statement:** Deterministic veto and cryptographic proof for autonomous AI.

This file records the V1 architecture and intended contracts for the implementation in this repository. See `PROGRESS.md` for the checks that have run and the remaining environment-dependent validation. The route contract is also documented in `docs/openapi.yaml`.

The implementation keeps the original local-first TypeScript toolkit and adds a PostgreSQL-backed Node HTTP gateway, Python SDK/inspector, and browser console. It does not replace the old packages. Some design requirements remain future hardening work and are called out explicitly below; in particular, multi-replica coordination, external audit anchoring, and DNS rebinding resistant egress enforcement are not implemented.

## 1. Trust boundaries

| Zone | Components | Boundary |
| --- | --- | --- |
| 0 — Untrusted input | Prompts, retrieved content, tool outputs, external metadata | Treat all input as adversarial. |
| 1 — Agent runtime | Python/TypeScript agents and SDKs | May propose actions; holds no admin keys, DB credentials, or direct production tool secrets. |
| 2 — Enforcement | Gateway, deterministic policy engine, optional private inspector | Authenticates, validates, evaluates, scrubs, blocks, or pauses. |
| 3 — Human control | Web console, policy editor, replay, kill switch | Uses server-side credential proxies and separate reviewer/admin credentials. |
| 4 — Evidence and execution | Database, audit chain, external anchors, downstream tools | Downstream commands execute only after a verified gateway decision. |

## 2. Data model

PostgreSQL V1 has five tables: four operational concepts plus the anchor checkpoint table.

| Table | Required fields and constraints |
| --- | --- |
| `sessions` | UUID primary key; agent name and key/role identifier; exact integer micro-unit budget and spend; status `active`, `halted`, or `completed`; nullable halt reason; creation time. |
| `policies` | UUID primary key; name; monotonically increasing version; YAML text; SHA-256 content digest; active flag with a unique partial constraint allowing at most one active policy; author; creation time. Historical versions are immutable. |
| `action_requests` | UUID primary key; session FK; idempotency key unique per session; trace ID; tool; sanitized arguments; nullable modified arguments; redacted paths; verdict `ALLOW`, `DENY`, or `REQUIRE_APPROVAL`; lifecycle status; nullable matched rule, reviewer, note, resolution time; reason, evaluation latency, estimated cost, creation time. Never store raw secrets in plaintext. |
| `audit_logs` | Monotonic big-integer sequence primary key; action FK where applicable; event type; canonical payload with integer Unix milliseconds; 64-character lowercase hex previous/current hashes. Genesis previous hash is 64 zeroes. Gateway role has `INSERT` and `SELECT`, never `UPDATE` or `DELETE`. |
| `audit_anchors` | UUID primary key; anchored audit sequence and root hash; destination URI; anchor time. Schema may be prepared in V1; external anchor worker is a documented later upgrade unless separately scoped. |

All state-changing calls use idempotency keys. Validate schemas, payload size, and JSON nesting before policy evaluation.

## 3. Policy and audit behavior

- Policy evaluation is pure, deterministic, and shared by live interception and offline replay.
- Validate policy schemas and compile supported JavaScript regex patterns at load time. Invalid policies fail closed.
- Evaluate all rules; severity order is `DENY` > `REQUIRE_APPROVAL` > `ALLOW`.
- Use exact integer micro-units for budget decisions. Block prototype-sensitive path segments. Recursively scrub PII; validate payment-card candidates with Luhn.
- Canonical audit serialization follows RFC 8785 principles: recursive key ordering independent of locale, array order preserved, stable integer-millisecond timestamps. Hash each record with its previous hash using SHA-256.
- Serialize appends under a PostgreSQL transaction advisory lock and write the action change plus audit event in one transaction.
- Verification reports `valid`, `checkedCount`, `brokenAtId`, and `reason`. An internal hash chain detects partial tampering; a full database rewrite requires an external immutable checkpoint to detect.

## 4. Approval state machine

| Current | Allowed next state | Actor/condition |
| --- | --- | --- |
| `PENDING` | `APPROVED`, `MODIFIED`, `REJECTED`, `TIMED_OUT` | Reviewer resolution or fail-closed timeout |
| `APPROVED` | `EXECUTED`, `FAILED` | Agent reports execution result |
| `MODIFIED` | `EXECUTED`, `FAILED` | Agent reports result using reviewer-edited arguments |
| `REJECTED`, `TIMED_OUT`, `EXECUTED`, `FAILED` | None | Terminal |

Transitions are atomic conditional updates. A competing or illegal transition returns `409 Conflict`. A reviewer cannot be the triggering agent. Timeouts deny execution. Modified arguments are validated and the SDK must execute the returned `effective_args`.

## 5. HTTP and event contract

Authentication uses role-separated credentials. Agent interception additionally carries an idempotency key, timestamp, HMAC signature, and trace ID; the gateway rejects stale timestamps (60-second window) and invalid signatures. Session and status calls use their role credential, while reviewer transitions require idempotency keys. Secrets and hashes are compared in constant time in the gateway.

| Method and path | Role | Contract |
| --- | --- | --- |
| `GET /health` | Internal/public health probe | DB-aware `200` healthy or `503` degraded. |
| `POST /v1/sessions` | Agent or admin | Create active budgeted session; `201`. |
| `POST /v1/sessions/:id/halt` | Admin/reviewer | Halt session, reject its pending actions, append audit event; `200`. |
| `POST /v1/intercept` | Agent | Evaluate, atomically persist action/audit, optionally wait for approval. `200` resolved decision; `408` timeout; `409` halted session or idempotency mismatch; `400` invalid body; `401`/`403` auth failure. |
| `GET /v1/approvals` | Reviewer/admin | Oldest pending items first; `200`. |
| `POST /v1/approvals/:id/resolve` | Reviewer/admin | Idempotently approve, modify with validated args, or reject; append audit event; wake waiter; `200` or `409`. |
| `POST /v1/approvals/:id/status` | Agent | Record `EXECUTED` or `FAILED` after approval; `200` or `409`. |
| `GET /v1/actions` | Reviewer/auditor | Paginated history and metrics from real database queries; `200`. |
| `GET /v1/policies/active` | Reviewer/admin | Active version, YAML, digest; `200`. |
| `PUT /v1/policies/active` | Policy admin | Strictly validate and atomically publish immutable new version; `201` or `400`. |
| `POST /v1/replay` | Policy admin/reviewer | Replay draft offline through the same engine; return old/new verdict and rule diffs; do not mutate actions or audit rows; `200` or `400`. |
| `GET /v1/audit/verify` | Auditor or rate-limited demo | Verify genesis, links, and recomputed hashes; return verification fields; `200`. |
| `GET /v1/stream` | Reviewer/admin | SSE events for creation, resolution, halt, and status, with keep-alives. |
| `POST /v1/demo/attack` | Public rate-limited sandbox | Run simulated scenarios only in isolated sandbox session; `200` or `429`. |

The console talks to the gateway through server-side routes. Never expose gateway keys in browser bundles, URLs, or browser storage. Single-instance in-memory waiters are a V1 scaling limit; multi-replica use requires shared pub/sub or durable coordination.

## 6. Python contracts

`python/ostrakol_sdk` provides synchronous and asynchronous clients, HMAC/timestamp signing, unique idempotency keys, W3C trace headers, and a structured `OstrakolVetoError` with action ID, status, matched rule, reason, and reviewer note. Network errors, 5xx responses, malformed replies, and timeouts fail closed and never call the tool. On success, the handler receives only `effective_args` from Ostrakol.

The private `python/ostrakol_inspector` has no public port, database write access, or internet egress. Its SQL AST endpoint rejects parse errors, multiple statements, DDL/DML, system catalog reads, dangerous functions, and disallowed tables. Its URL inspector rejects non-HTTPS schemes, embedded credentials, private/loopback/link-local/metadata addresses, and non-allowlisted domains. The gateway applies a tight timeout (target 500 ms); inspector errors/timeouts deny the inspected action.

## 7. Milestones and verification expectations

Build one milestone at a time. The ten-day order is: (1) governance/workspace/schema; (2) policy engine; (3) audit chain; (4) gateway and approval state machine; (5) Python SDK and simulated agent; (6) control console; (7) replay studio; (8) inspector and isolated sandbox; (9) container/CI/E2E hardening; (10) benchmarks, threat model, ADRs, runbook, and launch materials.

Each milestone's acceptance checks are its specified adversarial behavior, plus relevant build/typecheck/lint/security checks. Run commands before claiming they pass. Benchmarks must be measured on the actual machine; deployment, public release, and release tagging require a separate explicit request.

## 8. Explicit V1 limitations / later upgrades

- Database-only audit hashes do not detect an attacker who can rewrite the complete database; periodically anchor signed roots in external WORM storage.
- Single-instance approval waiters do not scale across replicas; add shared durable coordination before horizontal scaling.
- The demo is simulated and does not certify legal compliance or replace organization-specific governance and review.
- Advanced mTLS, external secret rotation, multi-person approvals, SBOM signing, and third-party penetration testing are later hardening work unless specifically scheduled.
