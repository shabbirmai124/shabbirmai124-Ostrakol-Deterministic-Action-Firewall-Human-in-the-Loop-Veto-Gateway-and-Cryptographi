# ADR 0003: Private Python inspector with fail-closed gateway enforcement

- **Status:** Accepted for V1 implementation
- **Date:** 2026-12-18

## Context

SQL and URL tools require semantic inspection beyond string matching. The inspector must remain unavailable to agents and must not become an availability bypass.

## Decision

Run the SQL/URL inspector as a private service. Require a shared internal credential, apply a 500 ms gateway timeout target, deny inspected operations on timeout or 5xx, and use AST parsing plus network-address validation.

## Consequences

- A missing or unhealthy inspector blocks SQL/URL actions.
- URL validation is not a complete DNS or egress enforcement system.
- Production networks require controlled DNS and egress policy.
