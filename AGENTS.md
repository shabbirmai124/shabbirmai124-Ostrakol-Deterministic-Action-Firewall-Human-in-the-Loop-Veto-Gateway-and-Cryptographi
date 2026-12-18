# AGENTS.md — Ostrakol Engineering Directive

## Mission

Ostrakol is a deterministic action firewall and tamper-evident audit system for autonomous agents. The project goal, technical contracts, current milestone, and known gaps live in `SPEC.md` and `PROGRESS.md`. Read all three files before implementation work.

## Security invariants

1. The policy engine is pure and deterministic: no model calls, network access, database I/O, or random decisions.
2. Evaluate every matching rule. `DENY` overrides `REQUIRE_APPROVAL`, which overrides `ALLOW`.
3. Fail closed on unavailable dependencies, invalid policy, invalid signatures, inspector failures, timeouts, and unexpected errors.
4. Represent budgets and monetary amounts as integer micro-units (1 USD = 1,000,000 micro-units); do not compare floating-point money.
5. Canonicalize audit payloads deterministically using RFC 8785-aligned rules and integer Unix-millisecond timestamps. Serialize audit appends transactionally. Compare secrets and hashes in constant time.
6. Enforce approval transitions atomically; illegal or concurrent transitions return HTTP 409 and cannot rewrite terminal history.
7. Agents never receive admin keys, database credentials, or downstream tool secrets. Browser code never receives gateway secrets; use server-side proxy routes.
8. The gateway's audit database role may insert and select audit rows, but may not update or delete them.
9. Replay uses the same policy engine as live interception.
10. Persist sanitized data only. Never log credentials, tokens, or raw secrets.
11. Public demos use isolated simulated sessions and simulated tools; they never contact real customer systems or move real money.
12. Document limits honestly. A database-only hash chain cannot detect a full rewrite by a database superuser; external immutable anchoring is the upgrade path.

## Prohibited shortcuts

- Weak or suppressed typing, unvalidated inputs, fake dashboard metrics, invented benchmark results, or empty error handlers.
- PCRE-only regex features in JavaScript patterns; card redaction without Luhn validation; unsafe object-path traversal through `__proto__`, `constructor`, or `prototype`.
- `pickle`, `marshal`, unsafe YAML loading, `eval`, `exec`, shell-interpolated subprocesses, or string-built SQL.
- Regex-only SQL defenses after the AST inspector is introduced.
- Browser-visible secrets, floating-point budget comparisons, or reporting a command as passed without actually running it.

## Task workflow

For each task:

1. State the exact files in scope and verify they match the current milestone in `PROGRESS.md`.
2. Check fields, types, routes, statuses, and errors against `SPEC.md`.
3. Implement only that slice; avoid unrelated refactors.
4. Add adversarial checks for the changed behavior when the milestone calls for implementation and testing.
5. Run only the verification commands required by the task, and report the exact commands and results. Never claim unrun checks passed.
6. Report whether these rules were met and one real limitation or trade-off.

Do not advance to another milestone without updating `PROGRESS.md`. Stop before changing a database column, API route, or status code already specified in `SPEC.md`; describe the proposed contract change for review. Also stop and report conflicts or verification that would require mocking core security behavior.

## Scope and safety

- Do not deploy, publish, tag a release, contact external services, or use real customer data without an explicit request.
- Do not add dependencies or install packages unless necessary for the active milestone.
- Keep generated secrets and local state out of version control.
- Prefer reversible, reviewable changes and preserve existing user work.
