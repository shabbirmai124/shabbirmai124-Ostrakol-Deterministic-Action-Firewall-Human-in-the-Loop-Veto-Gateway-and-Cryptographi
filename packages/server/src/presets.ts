export const DEFAULT_POLICY_YAML = `version: "1"
name: ostrakol-default
description: Balanced Ostrakon gate policy — read-only calls pass, destructive and high-value mutations pause for human veto.
default_action: allow
timeout_ms: 120000
timeout_action: veto

redaction:
  patterns:
    - 'sk-[A-Za-z0-9]{16,}'
    - 'ghp_[A-Za-z0-9]{20,}'
    - '-----BEGIN [A-Z ]*PRIVATE KEY-----'

rules:
  - id: veto-catastrophic-shell
    description: Immediately veto destructive filesystem wipes or fork-bomb style commands
    severity: critical
    action: veto
    reason: Catastrophic shell command matched deterministic safety blocklist
    match:
      tool:
        - "shell.*"
        - "bash*"
        - "exec*"
      args:
        contains_any:
          - "rm -rf /"
          - "rm -rf ~"
          - "mkfs."
          - ":(){:|:&};:"
          - "format c:"

  - id: veto-secret-exfiltration
    description: Block reading private keys, environment secret files, or AWS credentials
    severity: critical
    action: veto
    reason: Sensitive credential or secret path access is strictly prohibited
    match:
      tool:
        - "fs.*"
        - "file.*"
      args:
        path_matches:
          - "**/.env"
          - "**/.env.*"
          - "**/*id_rsa*"
          - "**/.aws/credentials"
          - "**/*.pem"

  - id: pause-production-sql-mutation
    description: Pause SQL write or DDL statements for human-in-the-loop Ostrakon review
    severity: high
    action: pause
    timeout_ms: 90000
    timeout_action: veto
    reason: Mutating or destructive SQL statement requires human approval before execution
    match:
      tool: "sql.*"
      args:
        regex_any:
          - '(?:^|[^A-Za-z])(?:[Dd][Rr][Oo][Pp]|[Tt][Rr][Uu][Nn][Cc][Aa][Tt][Ee]|[Aa][Ll][Tt][Ee][Rr]|[Dd][Ee][Ll][Ee][Tt][Ee]|[Uu][Pp][Dd][Aa][Tt][Ee]|[Ii][Nn][Ss][Ee][Rr][Tt])(?:$|[^A-Za-z])'

  - id: pause-high-value-financial
    description: Pause financial transfers or refunds above $250
    severity: high
    action: pause
    timeout_ms: 120000
    timeout_action: veto
    reason: Financial disbursement exceeds autonomous $250 threshold
    match:
      tool:
        - "stripe.*"
        - "payments.*"
        - "billing.*"
      args:
        where:
          amount:
            gt: 250

  - id: pause-shell-execution
    description: Require Ostrakon approval for arbitrary shell or command execution
    severity: medium
    action: pause
    reason: Arbitrary shell execution requires human sign-off
    match:
      tool:
        - "shell.*"
        - "bash*"
        - "exec*"

  - id: allow-read-only-telemetry
    description: Allow read-only inspection and diagnostic queries
    severity: low
    action: allow
    reason: Non-mutating diagnostic read permitted
    match:
      tool:
        - "metrics.*"
        - "logs.*"
        - "fs.read*"
        - "sql.select"
`;

export const STRICT_POLICY_YAML = `version: "1"
name: ostrakol-strict
description: Zero-trust strict Ostrakon policy — fail-closed default, vetoes shell/DDL, pauses all external writes and financial actions.
default_action: pause
timeout_ms: 60000
timeout_action: veto

redaction:
  patterns:
    - 'sk-[A-Za-z0-9]{16,}'
    - 'ghp_[A-Za-z0-9]{20,}'
    - 'Bearer\\s+[A-Za-z0-9._-]{16,}'
    - '-----BEGIN [A-Z ]*PRIVATE KEY-----'

rules:
  - id: strict-veto-all-shell
    description: Hard veto on all arbitrary shell/bash execution in strict environments
    severity: critical
    action: veto
    reason: Strict mode prohibits autonomous shell execution
    match:
      tool:
        - "shell.*"
        - "bash*"
        - "exec*"
        - "terminal.*"

  - id: strict-veto-ddl-and-delete
    description: Hard veto on DROP, TRUNCATE, ALTER, or unguarded DELETE statements
    severity: critical
    action: veto
    reason: Destructive SQL DDL/DELETE is unconditionally vetoed under strict policy
    match:
      tool: "sql.*"
      args:
        regex_any:
          - '(?:^|[^A-Za-z])(?:[Dd][Rr][Oo][Pp]|[Tt][Rr][Uu][Nn][Cc][Aa][Tt][Ee]|[Aa][Ll][Tt][Ee][Rr]|[Dd][Ee][Ll][Ee][Tt][Ee])(?:$|[^A-Za-z])'

  - id: strict-veto-secret-files
    description: Veto access to environment files, SSH keys, or config directories
    severity: critical
    action: veto
    reason: Credential and system configuration files are unreachable under strict policy
    match:
      tool:
        - "fs.*"
        - "file.*"
      args:
        path_matches:
          - "**/.env*"
          - "**/*secret*"
          - "**/*token*"
          - "**/*id_rsa*"
          - "**/*.pem"
          - "/etc/**"
          - "C:/Windows/**"

  - id: strict-veto-untrusted-egress
    description: Veto outbound HTTP requests to domains outside approved internal/partner allowlist
    severity: high
    action: veto
    reason: Outbound network call targets an unapproved external domain
    match:
      tool:
        - "http.*"
        - "fetch*"
        - "webhook.*"
      args:
        domain_not_in:
          - "api.internal.local"
          - "status.github.com"
          - "localhost"
          - "127.0.0.1"

  - id: strict-pause-all-financial
    description: Pause every financial transaction regardless of amount
    severity: high
    action: pause
    timeout_ms: 45000
    timeout_action: veto
    reason: Strict policy requires Ostrakon veto gate for all monetary transfers or refunds
    match:
      tool:
        - "stripe.*"
        - "payments.*"
        - "billing.*"
      args:
        where:
          amount:
            gt: 0

  - id: strict-rate-limit-writes
    description: Veto any run attempting more than 5 write/mutation calls per run
    severity: high
    action: veto
    reason: Run exceeded strict mutation budget (max 5 calls per run)
    match:
      tool:
        - "*.write*"
        - "*.update*"
        - "*.create*"
        - "sql.mutate"
        - "stripe.*"
      rate_limit:
        max_calls_per_run: 5

  - id: strict-allow-safe-observability
    description: Allow strictly read-only metrics and log reads
    severity: low
    action: allow
    reason: Verified read-only observability call
    match:
      tool:
        - "metrics.read*"
        - "logs.query*"
        - "sql.select"
`;
