# ADR 0004: Single-replica HITL coordination for V1

- **Status:** Accepted for V1 implementation
- **Date:** 2026-12-18

## Context

Approval waiters and SSE listeners are latency-sensitive and must be reliable. Shared coordination was not implemented for the initial V1.

## Decision

Support one gateway replica in V1. Use PostgreSQL as the durable state authority and keep in-memory waiters/listeners explicitly process-local. Require shared durable coordination before horizontal scaling.

## Consequences

- A gateway restart times out pending actions fail closed.
- Multi-replica waiter delivery cannot be guaranteed.
- The next design is shared pub/sub or durable outbox coordination plus a timeout scheduler.
