CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TYPE session_status AS ENUM ('active', 'halted', 'completed');
CREATE TYPE action_verdict AS ENUM ('ALLOW', 'DENY', 'REQUIRE_APPROVAL');
CREATE TYPE action_status AS ENUM ('PENDING', 'APPROVED', 'MODIFIED', 'REJECTED', 'TIMED_OUT', 'EXECUTED', 'FAILED');

CREATE TABLE sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  agent_name text NOT NULL,
  agent_key_id text NOT NULL,
  max_budget_micros bigint NOT NULL CHECK (max_budget_micros >= 0),
  spent_micros bigint NOT NULL DEFAULT 0 CHECK (spent_micros >= 0),
  status session_status NOT NULL DEFAULT 'active',
  halt_reason text,
  sandbox_ip_hash char(64),
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX sessions_sandbox_day_idx ON sessions(sandbox_ip_hash, created_at) WHERE sandbox_ip_hash IS NOT NULL;

CREATE TABLE policies (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  version integer NOT NULL CHECK (version > 0),
  rules_yaml text NOT NULL,
  content_sha256 char(64) NOT NULL,
  active boolean NOT NULL DEFAULT false,
  author_id text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (name, version)
);
CREATE UNIQUE INDEX policies_one_active_idx ON policies ((active)) WHERE active;

CREATE TABLE action_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  session_id uuid NOT NULL REFERENCES sessions(id),
  idempotency_key text NOT NULL,
  request_digest char(64) NOT NULL,
  trace_id text NOT NULL,
  tool_name text NOT NULL,
  sanitized_args jsonb NOT NULL,
  modified_args jsonb,
  redacted_paths text[] NOT NULL DEFAULT '{}',
  verdict action_verdict NOT NULL,
  status action_status NOT NULL,
  matched_rule_id text,
  reason text NOT NULL,
  reviewer_id text,
  reviewer_note text,
  transition_idempotency_key text,
  transition_digest char(64),
  evaluation_latency_ms integer NOT NULL CHECK (evaluation_latency_ms >= 0),
  estimated_cost_micros bigint NOT NULL DEFAULT 0 CHECK (estimated_cost_micros >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  resolved_at timestamptz,
  UNIQUE (session_id, idempotency_key)
);
CREATE INDEX action_pending_fifo_idx ON action_requests(created_at, id) WHERE status = 'PENDING';
CREATE INDEX action_session_idx ON action_requests(session_id, created_at DESC);
CREATE UNIQUE INDEX action_transition_idempotency_idx ON action_requests(transition_idempotency_key) WHERE transition_idempotency_key IS NOT NULL;

CREATE TABLE audit_logs (
  sequence_id bigserial PRIMARY KEY,
  action_request_id uuid REFERENCES action_requests(id),
  event_type text NOT NULL,
  canonical_payload jsonb NOT NULL,
  timestamp_ms bigint NOT NULL CHECK (timestamp_ms >= 0),
  prev_hash char(64) NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
  curr_hash char(64) NOT NULL CHECK (curr_hash ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_action_idx ON audit_logs(action_request_id, sequence_id);

CREATE TABLE audit_anchors (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  max_sequence_id bigint NOT NULL,
  root_hash char(64) NOT NULL CHECK (root_hash ~ '^[0-9a-f]{64}$'),
  destination_uri text NOT NULL,
  anchored_at timestamptz NOT NULL DEFAULT now()
);

DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'ostrakol_gateway') THEN
    CREATE ROLE ostrakol_gateway NOLOGIN;
  END IF;
END $$;
GRANT CONNECT ON DATABASE ostrakol TO ostrakol_gateway;
GRANT USAGE ON SCHEMA public TO ostrakol_gateway;
GRANT SELECT, INSERT, UPDATE ON sessions, action_requests, policies TO ostrakol_gateway;
GRANT SELECT, INSERT ON audit_logs TO ostrakol_gateway;
GRANT USAGE, SELECT ON SEQUENCE audit_logs_sequence_id_seq TO ostrakol_gateway;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM ostrakol_gateway;
REVOKE ALL ON audit_anchors FROM ostrakol_gateway;

CREATE OR REPLACE FUNCTION deny_audit_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'audit_logs is append-only'; END $$;
CREATE TRIGGER audit_logs_no_mutation BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_logs
FOR EACH STATEMENT EXECUTE FUNCTION deny_audit_mutation();
