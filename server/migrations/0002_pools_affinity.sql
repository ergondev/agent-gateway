-- Account pools, cooldowns, quota windows, session affinity, and OAuth refresh state (idempotent).
-- The `pools` table comes from 0001_initial_schema.sql.

-- Order of turns in round-robin pools. A sequence needs no clock that all replicas agree on.
CREATE SEQUENCE IF NOT EXISTS account_turns;

CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    pool_name TEXT NOT NULL REFERENCES pools (name),
    provider TEXT NOT NULL,
    -- Runtime that serves the account, such as an official SDK or CLI. NULL: any.
    engine TEXT,
    auth_class TEXT NOT NULL
        CHECK (auth_class IN ('api_key', 'ai_cloud_sso', 'oauth', 'local', 'none')),
    -- The lowest number is used first.
    priority INTEGER NOT NULL DEFAULT 0,
    weight INTEGER NOT NULL DEFAULT 1 CHECK (weight BETWEEN 1 AND 65535),
    -- Percent of quota that must REMAIN. NULL: the pool decides with `reserve_threshold_pct`,
    -- which is the percent USED.
    min_remaining_pct INTEGER CHECK (min_remaining_pct BETWEEN 0 AND 99),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    tags TEXT[] NOT NULL DEFAULT '{}'::TEXT[],
    -- Sealed by the gateway before it is written. Never plaintext.
    credentials BYTEA,
    -- Grows with every write of `credentials`.
    credentials_version BIGINT NOT NULL DEFAULT 0,
    credentials_stored_at TIMESTAMPTZ,
    credentials_expires_at TIMESTAMPTZ,
    -- SHA-256 of the refresh token in `credentials`.
    refresh_fingerprint TEXT,
    -- Last turn of the account in a round-robin pool, from the sequence `account_turns`.
    last_turn BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT accounts_credentials_whole CHECK (
        num_nulls(credentials, credentials_stored_at) IN (0, 2)
        AND (credentials IS NOT NULL
            OR num_nonnulls(credentials_expires_at, refresh_fingerprint) = 0)
    )
);

CREATE INDEX IF NOT EXISTS idx_accounts_pool
    ON accounts (pool_name);

-- Two accounts with the same refresh token would use it twice. That can end the login.
CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_refresh_fingerprint
    ON accounts (refresh_fingerprint)
    WHERE refresh_fingerprint IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_accounts_credentials_expiry
    ON accounts (credentials_expires_at)
    WHERE refresh_fingerprint IS NOT NULL;

CREATE TABLE IF NOT EXISTS account_cooldowns (
    account_id TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    -- Empty: the whole account. Otherwise only this model.
    model TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL
        CHECK (reason IN ('rate_limited', 'quota_exhausted', 'server_error', 'unauthorized')),
    cooldown_until TIMESTAMPTZ NOT NULL,
    failures INTEGER NOT NULL CHECK (failures >= 1),
    last_failure_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (account_id, model)
);

CREATE TABLE IF NOT EXISTS account_quota_windows (
    account_id TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    window_kind TEXT NOT NULL
        CHECK (window_kind IN ('five_hour', 'daily', 'weekly', 'monthly')),
    -- Empty: every model. Otherwise only this model.
    model TEXT NOT NULL DEFAULT '',
    -- 'reported': the provider says how much is used (`used_pct`, `read_at`).
    -- 'counted': the gateway counts tokens against a limit of the operator.
    source TEXT NOT NULL,
    resets_at TIMESTAMPTZ,
    used_pct DOUBLE PRECISION CHECK (used_pct >= 0),
    read_at TIMESTAMPTZ,
    used_tokens BIGINT CHECK (used_tokens >= 0),
    limit_tokens BIGINT CHECK (limit_tokens >= 1),
    PRIMARY KEY (account_id, window_kind, model, source),
    CONSTRAINT account_quota_windows_source CHECK (
        (source = 'reported'
            AND num_nulls(used_pct, read_at) = 0
            AND num_nulls(used_tokens, limit_tokens) = 2)
        OR (source = 'counted'
            AND num_nulls(used_tokens, limit_tokens) = 0
            AND num_nulls(used_pct, read_at) = 2)
    )
);

CREATE TABLE IF NOT EXISTS session_affinity (
    -- SHA-256 of the pool, the app, and the session id. The session id itself is never stored.
    session_key TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_session_affinity_account
    ON session_affinity (account_id);

CREATE INDEX IF NOT EXISTS idx_session_affinity_expires
    ON session_affinity (expires_at);

-- One row per account. It holds the lock of a running refresh, and the token that must not be sent
-- again. Fingerprints are SHA-256 digests. No token is stored here.
CREATE TABLE IF NOT EXISTS oauth_refresh_locks (
    account_id TEXT PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    -- The refresh that runs, or that ended without a result.
    attempt_id TEXT,
    holder TEXT,
    lease_expires_at TIMESTAMPTZ,
    -- The token that the refresh sends. NULL when the provider lets a token be sent again.
    sent_fingerprint TEXT,
    -- The refresh token that must never be sent again, and why.
    blocked_fingerprint TEXT,
    blocked_reason TEXT
        CHECK (blocked_reason IN ('rejected', 'unknown_outcome', 'rotated_out')),
    failures INTEGER NOT NULL DEFAULT 0 CHECK (failures >= 0),
    retry_at TIMESTAMPTZ,
    -- When the stored credentials came from a refresh. NULL after a new login.
    refreshed_at TIMESTAMPTZ,
    last_error TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT oauth_refresh_locks_attempt_whole CHECK (
        num_nulls(attempt_id, holder, lease_expires_at) IN (0, 3)
        AND (sent_fingerprint IS NULL OR attempt_id IS NOT NULL)
    ),
    CONSTRAINT oauth_refresh_locks_block_whole CHECK (
        num_nulls(blocked_fingerprint, blocked_reason) IN (0, 2)
    )
);
