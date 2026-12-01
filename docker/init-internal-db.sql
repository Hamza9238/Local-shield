-- ============================================================================
-- LocalShield Internal PostgreSQL Schema
-- Holds:
--   1. Immutable hash-chained append-only audit_logs (UPDATE/DELETE blocked)
--   2. Thread ownership & TTL registry (LangGraph checkpoint governance)
--   3. Human-in-the-Loop (HITL) approval queue
--   4. pgvector extension (optional vector backend)
-- NOTE: Company databases are NEVER modified; this DB belongs solely to LocalShield.
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS vector;

-- 1. Immutable hash-chained append-only audit log
CREATE TABLE IF NOT EXISTS audit_logs (
    id                   BIGSERIAL PRIMARY KEY,
    timestamp            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    request_id           TEXT NOT NULL,
    tenant_id            TEXT NOT NULL DEFAULT 'default',
    thread_id            TEXT,
    user_id              TEXT NOT NULL,
    roles                JSONB NOT NULL,
    model_id             TEXT NOT NULL,
    model_sha256         TEXT NOT NULL,
    sanitized_query_hash TEXT NOT NULL,
    route                TEXT NOT NULL,
    retrieved_doc_ids    JSONB NOT NULL DEFAULT '[]'::jsonb,
    validated_sql        TEXT,
    policy_violations    JSONB NOT NULL DEFAULT '[]'::jsonb,
    latency_ms           INTEGER NOT NULL,
    tokens_used          INTEGER NOT NULL DEFAULT 0,
    status               TEXT NOT NULL,
    reasoning_excerpt    TEXT,
    prev_hash            TEXT NOT NULL DEFAULT '',
    entry_hash           TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_audit_tenant_user_ts ON audit_logs (tenant_id, user_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_req            ON audit_logs (request_id);
CREATE INDEX IF NOT EXISTS idx_audit_status         ON audit_logs (status, timestamp DESC);

CREATE OR REPLACE FUNCTION prevent_audit_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION USING MESSAGE = 'audit_logs is immutable and append-only (' || TG_OP || ' is forbidden)';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_no_update ON audit_logs;
CREATE TRIGGER trg_audit_no_update
    BEFORE UPDATE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION prevent_audit_mutation();

DROP TRIGGER IF EXISTS trg_audit_no_delete ON audit_logs;
CREATE TRIGGER trg_audit_no_delete
    BEFORE DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION prevent_audit_mutation();

-- 2. Thread ownership & nightly TTL cleanup registry
CREATE TABLE IF NOT EXISTS thread_registry (
    thread_id      TEXT PRIMARY KEY,
    user_id        TEXT NOT NULL,
    tenant_id      TEXT NOT NULL DEFAULT 'default',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_active_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at     TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_thread_expires ON thread_registry (expires_at);

-- 3. HITL approval queue
CREATE TABLE IF NOT EXISTS hitl_approvals (
    thread_id           TEXT PRIMARY KEY,
    request_id          TEXT NOT NULL,
    tenant_id           TEXT NOT NULL DEFAULT 'default',
    requester_user_id   TEXT NOT NULL,
    approver_roles      JSONB NOT NULL,
    allow_self_approval BOOLEAN NOT NULL DEFAULT FALSE,
    reason              TEXT NOT NULL,
    action_summary      JSONB NOT NULL,
    status              TEXT NOT NULL DEFAULT 'pending',
    decided_by          TEXT,
    decision_note       TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    decided_at          TIMESTAMPTZ,
    expires_at          TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_hitl_status ON hitl_approvals (tenant_id, status, created_at DESC);

-- 4. Production Hardening: Separate least-privilege runtime role (cannot disable triggers or DELETE audit_logs)
-- In production, run LocalShield gateway as `localshield_app` instead of the table-owner superuser:
--   CREATE ROLE localshield_app LOGIN PASSWORD '<STRONG_APP_PASSWORD>';
--   GRANT CONNECT ON DATABASE localshield TO localshield_app;
--   GRANT USAGE ON SCHEMA public TO localshield_app;
--   GRANT INSERT, SELECT ON audit_logs TO localshield_app;
--   GRANT USAGE, SELECT ON SEQUENCE audit_logs_id_seq TO localshield_app;
--   GRANT SELECT, INSERT, UPDATE, DELETE ON thread_registry, hitl_approvals TO localshield_app;
