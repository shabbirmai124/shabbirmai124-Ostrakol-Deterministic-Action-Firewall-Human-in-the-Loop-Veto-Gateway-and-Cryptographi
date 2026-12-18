# Incident runbook

## Suspected agent credential leak

1. Disable the affected agent key in the deployment secret store and rotate it.
2. Halt the affected sessions using the reviewer/admin console or the session halt endpoint.
3. Review recent actions, decisions, and audit verification results; preserve database and container logs.
4. Reissue only the necessary agent key and resume with a reduced budget after review.

## Suspected unsafe or unauthorized action

1. Stop the affected agent and revoke its key.
2. Halt its sessions. Do not approve pending work until the action and arguments are reviewed.
3. Preserve the original request, effective arguments, policy version, audit rows, and relevant downstream logs.
4. Determine whether the gateway approved the action, whether the SDK reported execution, and whether the downstream system acted.
5. Notify the system owner and follow the organization's incident and data breach process.

## Audit verification failure

1. Preserve the database volume and logs; do not run cleanup, migrations, or repair scripts against the evidence copy.
2. Record the verification response, last known external checkpoint, timestamps, and deployment version.
3. Compare the database to independent backups and externally stored signed roots.
4. Restore only through the organization's reviewed recovery procedure. The internal chain alone cannot prove authenticity after a complete database rewrite.

## Service outage

The Python SDK fails closed and will not call its handler when Ostrakol is unavailable. Keep the agent paused; do not bypass the gateway with production credentials. Inspect health checks and logs, restore PostgreSQL/gateway/inspector, then run a harmless simulated action before resuming.
