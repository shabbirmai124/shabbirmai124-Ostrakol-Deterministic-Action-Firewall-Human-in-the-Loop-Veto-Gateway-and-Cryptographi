# ADR 0001: Keep the local toolkit and add a hosted-style gateway

- **Status:** Accepted for V1 implementation
- **Date:** 2026-12-18

## Context

The repository already contained a local-first TypeScript policy engine, ledger, SDK, CLI, server, and dashboard. The supplied target described a PostgreSQL gateway, Python SDK/inspector, and browser console. Replacing the existing interfaces would break current users and test coverage.

## Decision

Keep the existing TypeScript packages and add the PostgreSQL gateway, Python workspaces, and web console alongside them. Use the existing policy engine where practical and document the gateway as the container deployment path. Preserve the original CLI and dashboard rather than silently changing their persistence contracts.

## Consequences

- Local and container deployment paths coexist and have separate storage/runtime expectations.
- The new gateway has its own SQL migrations and API surface.
- API compatibility must be checked before future consolidation.
- The current V1 gateway is a single-instance design because approval waiters and SSE listeners are in memory.
