# Threat model

## Assets

Agent tool calls and arguments, policy versions, session budgets, reviewer credentials, downstream execution authority, and audit history are the primary assets.

## Trust boundaries

| Boundary | Data crossing it | Required control |
| --- | --- | --- |
| Agent to gateway | Proposed tool, arguments, session, signature | HMAC, timestamp window, request validation, idempotency, fail-closed SDK |
| Browser to web proxy | Reviewer/admin actions | Server-side credentials, same-origin routes, authorization, no secrets in browser storage |
| Gateway to inspector | SQL or URL candidates | Private network, shared token, bounded timeout, deny on errors |
| Gateway to PostgreSQL | State and audit writes | Separate migration owner and restricted gateway role, transactions, append-only trigger |
| Gateway to downstream tool | Approved effective arguments | SDK handler runs only after approval; agent still controls its own runtime |

## Adversaries and abuse cases

- Prompt injection or a compromised agent attempts a prohibited action, oversized payload, duplicate request, or budget overrun.
- A caller replays or forges a signed request, steals a role credential, or attempts to impersonate a reviewer.
- Malformed SQL and URLs attempt data access or SSRF, including private and metadata destinations.
- A reviewer makes an incorrect decision or a concurrent reviewer races another state transition.
- A database writer alters history or deletes audit evidence.
- A malicious dependency or container attempts to read secrets or reach unintended networks.

## Existing defenses

The implementation validates JSON size and depth, signs agent requests, checks timestamp freshness, uses role-specific credentials, reserves exact integer micro-unit budgets, validates transition state, records audit events, runs SQL parsing/URL inspection behind a private service, and configures containers with read-only filesystems, dropped capabilities, and `no-new-privileges`.

## Residual risks

- Compromise of an authorized agent key permits signed requests under that identity until rotation.
- Approval waiters and SSE listeners are process-local; multiple gateway replicas can disagree about pending requests.
- A complete database rewrite can rebuild the internal hash chain. External anchoring is required to detect it.
- URL validation followed by a separate network fetch can be vulnerable to DNS rebinding. Egress firewall/proxy enforcement is required.
- The browser proxy and role model need deployment-specific CSRF, session, and identity review before exposing the console beyond a trusted local environment.
- The demo environment has no live downstream payment execution and does not establish regulatory compliance.

## Release gates

Before production use: run container and E2E checks in a Docker-enabled environment, review the API and browser authentication design, pin and scan images, test backup/restore and credential rotation, add external signed audit anchoring, and obtain an independent security review.
