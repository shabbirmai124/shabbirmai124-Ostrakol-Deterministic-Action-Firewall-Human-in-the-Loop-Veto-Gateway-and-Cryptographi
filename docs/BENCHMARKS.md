# Benchmarks

## Local policy evaluation measurement

Measured 2026-12-18 on Linux 6.12.120, AMD EPYC 9V74, Node v26.13.1. This run used 2,000 warmups and 20,000 timed calls per scenario against `policies/default.yaml` in one process.

| Scenario | Time for 20,000 evaluations | Throughput |
| --- | ---: | ---: |
| Allow | 229.23 ms | 87,247 evaluations/s |
| Pause | 295.80 ms | 67,614 evaluations/s |
| Veto | 197.77 ms | 101,128 evaluations/s |

Reproduce with `npm run build` followed by `npm run benchmark:policy`. This measures policy evaluation only. It excludes HTTP, PostgreSQL, inspector, networking, and reviewer wait time, so it is not a gateway capacity or production latency claim.

For future measurements include CPU, memory, Node/Python versions, database version, request mix, warmup, sample count, p50/p95/p99 latency, and error rate.

Suggested measurements:

- Pure policy evaluation: 1k, 10k, and 100k iterations, separately for allow/deny/pause rules.
- Audit hashing: 1k and 10k sequential records, reporting records/second and verification duration.
- Gateway interception: local Postgres, 1/10/50 concurrent clients, separating policy-only from approval and inspector cases.
- Inspector SQL parsing and URL validation: 1k representative safe and rejected inputs.

Do not use demo measurements to claim production capacity. Include error rate, memory use, and database pool saturation alongside latency.
