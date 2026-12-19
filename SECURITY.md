# Security policy

Ostrakol is an initial V1 implementation, not a certified security product. Run it on a trusted host, keep all credentials server-side, restrict database and network access, and do not give agents direct production tool credentials that bypass the gateway.

## Reporting a vulnerability

Do not publish secrets, exploit details, or unpatched vulnerabilities in public issues. Contact the maintainer privately — **Md Shabbir Mia** ([shabbirmia520@gmail.com](mailto:shabbirmia520@gmail.com)) — with the affected version, impact, and a minimal reproduction. Rotate any credentials that may have been exposed. No public disclosure SLA is currently promised.

## Operational requirements

- Generate separate random secrets for the database owner, gateway database role, agent, reviewer, administrator, and inspector.
- Keep `.env` out of source control and rotate credentials after suspected exposure.
- Expose only the web console and gateway ports needed by local users. Keep the inspector private.
- Use a network egress policy to block private, loopback, link-local, and metadata destinations; application checks alone cannot prevent DNS rebinding.
- Back up PostgreSQL and periodically store signed audit checkpoints outside the database.
- Keep containers patched and run dependency audit commands before deployment.
