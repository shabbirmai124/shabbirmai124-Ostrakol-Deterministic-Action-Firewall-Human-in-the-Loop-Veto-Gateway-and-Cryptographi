# ADR 0002: RFC 8785-aligned audit chaining and external anchoring

- **Status:** Accepted for V1 implementation
- **Date:** 2026-12-18

## Context

The audit record must remain reproducible across applications and detect partial database tampering. Hash-chain integrity cannot prove authenticity if the entire database and chain are rewritten.

## Decision

Serialize audit payload object keys in lexicographic order, preserve array order, encode timestamps as integer Unix milliseconds, chain SHA-256 hashes through a 64-zero genesis, and append records transactionally. Store immutable anchor metadata and require external signed/WORM export for V2.

## Consequences

- Gateway and verification code must use the same canonicalization rules.
- A partial database rewrite is detectable.
- A complete database rewrite with rebuilt hashes requires an external anchor to detect.
- Signed external checkpoints are a documented production upgrade, not simulated in V1.
