# Incident response runbook

## Immediate containment

1. Use the kill-switch endpoint or stop the affected agent credential.
2. Reject or timeout pending actions; do not approve work solely to restore availability.
3. Preserve gateway logs, PostgreSQL evidence, the inspector's service state, and downstream execution logs.
4. Use separate credentials for evidence collection so the gateway role cannot rewrite audit rows.

## Credential compromise

- Revoke the affected agent/reviewer/admin key.
- Rotate database, gateway, inspector, and web-proxy secrets independently.
- Review sessions, approval transitions, and audit verification from the suspected start time.
- Resume only with a fresh session and reduced budget.

## Audit integrity failure

- Preserve the database volume and independent backup.
- Record `valid`, `checkedCount`, `brokenAtId`, and `reason`.
- Compare against the last external anchor or WORM checkpoint.
- Do not repair or rewrite audit rows as part of active incident response.

## Inspector outage

- Fail SQL and URL actions closed.
- Confirm that no downstream tool credential is exposed to the agent runtime.
- Restore the private inspector and run safe SQL/URL negatives before resuming.
