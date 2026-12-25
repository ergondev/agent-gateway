-- Class B OAuth login custody, leases, and official CLI runner sessions (idempotent).

-- One encrypted vendor login per engine and account. No column holds plaintext credentials.
-- lease_id and leased_until live on this row so a row lock alone decides who may lease the login.
CREATE TABLE IF NOT EXISTS encrypted_credentials (
    engine TEXT NOT NULL CHECK (engine IN ('agy', 'claude', 'codex', 'grok')),
    account_id TEXT NOT NULL,
    master_key_id TEXT NOT NULL,
    wrap_nonce BYTEA NOT NULL CHECK (octet_length(wrap_nonce) = 12),
    wrapped_key BYTEA NOT NULL CHECK (octet_length(wrapped_key) = 48),
    payload_nonce BYTEA NOT NULL CHECK (octet_length(payload_nonce) = 12),
    ciphertext BYTEA NOT NULL CHECK (octet_length(ciphertext) > 16),
    lease_id TEXT UNIQUE,
    leased_until TIMESTAMPTZ,
    last_leased_at TIMESTAMPTZ,
    cooldown_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (engine, account_id),
    CHECK ((lease_id IS NULL) = (leased_until IS NULL))
);

CREATE INDEX IF NOT EXISTS idx_encrypted_credentials_master_key
    ON encrypted_credentials (master_key_id);

CREATE TABLE IF NOT EXISTS class_b_leases (
    lease_id TEXT PRIMARY KEY,
    engine TEXT NOT NULL,
    account_id TEXT NOT NULL,
    holder TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('active', 'revoked', 'expired')),
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    ended_at TIMESTAMPTZ,
    ended_by TEXT CHECK (ended_by IN ('holder', 'operator', 'expiry')),
    FOREIGN KEY (engine, account_id) REFERENCES encrypted_credentials (engine, account_id),
    CHECK (expires_at > issued_at),
    CHECK ((state = 'active') = (ended_at IS NULL)),
    CHECK ((ended_at IS NULL) = (ended_by IS NULL))
);

-- The database itself refuses a second active lease on one login.
CREATE UNIQUE INDEX IF NOT EXISTS idx_class_b_leases_one_active
    ON class_b_leases (engine, account_id)
    WHERE state = 'active';

CREATE INDEX IF NOT EXISTS idx_class_b_leases_holder_issued
    ON class_b_leases (holder, issued_at DESC);

CREATE TABLE IF NOT EXISTS runner_sessions (
    session_id TEXT PRIMARY KEY,
    lease_id TEXT NOT NULL REFERENCES class_b_leases (lease_id),
    engine TEXT NOT NULL,
    account_id TEXT NOT NULL,
    model TEXT NOT NULL,
    app_name TEXT NOT NULL,
    project_id TEXT,
    issue_id TEXT,
    agent_id TEXT,
    client_session_id TEXT,
    state TEXT NOT NULL CHECK (state IN ('running', 'completed', 'failed', 'cancelled')),
    error_code TEXT,
    input_tokens BIGINT NOT NULL DEFAULT 0 CHECK (input_tokens >= 0),
    output_tokens BIGINT NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
    reasoning_tokens BIGINT NOT NULL DEFAULT 0 CHECK (reasoning_tokens >= 0),
    cache_read_tokens BIGINT NOT NULL DEFAULT 0 CHECK (cache_read_tokens >= 0),
    cache_write_tokens BIGINT NOT NULL DEFAULT 0 CHECK (cache_write_tokens >= 0),
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ended_at TIMESTAMPTZ,
    CHECK ((state = 'running') = (ended_at IS NULL))
);

CREATE INDEX IF NOT EXISTS idx_runner_sessions_app_started
    ON runner_sessions (app_name, started_at DESC);

CREATE INDEX IF NOT EXISTS idx_runner_sessions_lease
    ON runner_sessions (lease_id);
