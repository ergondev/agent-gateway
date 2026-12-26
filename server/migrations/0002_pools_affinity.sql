-- Account pools, cooldowns, quota windows, session affinity, and OAuth refresh state.
-- The `pools` table comes from 0001_initial_schema.sql. Needs PostgreSQL 13 or later.
--
-- It can run again at any time, also while the gateway serves requests. When everything exists, it
-- takes no lock that a request waits for.

-- Order of turns in round-robin pools. A sequence needs no clock that all replicas agree on.
CREATE SEQUENCE IF NOT EXISTS account_turns;

-- Safe additive column for pool enable/disable state. Checking `pg_attribute` first avoids taking
-- an exclusive lock on `pools` when the column already exists.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_attribute
        WHERE attrelid = 'pools'::regclass
          AND attname = 'enabled'
          AND NOT attisdropped
    ) THEN
        ALTER TABLE pools ADD COLUMN enabled BOOLEAN NOT NULL DEFAULT TRUE;
    END IF;
END
$$;

CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    -- An account that is deleted and created again has the same id, but another uid.
    uid TEXT NOT NULL DEFAULT gen_random_uuid()::text,
    pool_name TEXT NOT NULL REFERENCES pools (name),
    provider TEXT NOT NULL,
    -- Runtime that serves the account, such as an official SDK or CLI. NULL: any.
    engine TEXT,
    auth_class TEXT NOT NULL
        CHECK (auth_class IN ('api_key', 'ai_cloud_sso', 'oauth', 'local', 'none')),
    -- Explicit routing track configured for the account. NULL: inferred from auth_class.
    track TEXT
        CHECK (track IN ('direct_http', 'oauth_official_sdk_cli')),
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
    -- SHA-256 of the refresh token in `credentials`. See `refresh_token_uses`.
    refresh_fingerprint TEXT,
    -- How the refreshes of `credentials` went. A new login starts from the beginning.
    refresh_failures INTEGER NOT NULL DEFAULT 0 CHECK (refresh_failures >= 0),
    refresh_retry_at TIMESTAMPTZ,
    refresh_error TEXT,
    -- When `credentials` came from a refresh, and from which one. NULL after a new login.
    refreshed_at TIMESTAMPTZ,
    refreshed_by TEXT,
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

-- Safe additive column for explicit account routing track (e.g. credential_kind = 'none' on
-- either track). Checking `pg_attribute` first avoids taking an exclusive lock when present.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_attribute
        WHERE attrelid = 'accounts'::regclass
          AND attname = 'track'
          AND NOT attisdropped
    ) THEN
        ALTER TABLE accounts ADD COLUMN track TEXT
            CHECK (track IN ('direct_http', 'oauth_official_sdk_cli'));
    END IF;
END
$$;

CREATE TABLE IF NOT EXISTS account_cooldowns (
    account_id TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    -- Empty: the whole account. Otherwise only this model.
    model TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL
        CHECK (reason IN ('rate_limited', 'quota_exhausted', 'server_error', 'unauthorized')),
    cooldown_until TIMESTAMPTZ NOT NULL,
    failures INTEGER NOT NULL CHECK (failures >= 1),
    last_failure_at TIMESTAMPTZ NOT NULL,
    -- Every reason has a rest of its own, so a server error never ends a rest that the provider
    -- asked for.
    PRIMARY KEY (account_id, model, reason)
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

-- Every refresh token that was ever sent to a provider. It is the lock of a running refresh, and the
-- memory that keeps a used token from being sent again.
--
-- It has no reference to `accounts`, and its rows are never deleted. A token can come back with an
-- import or a backup long after its account got another login or was deleted. One refresh adds at most
-- one row.
CREATE TABLE IF NOT EXISTS refresh_token_uses (
    -- SHA-256 of the token. The token itself is never stored here.
    fingerprint TEXT PRIMARY KEY,
    -- The refresh that sent the token last, and the replica that ran it.
    attempt_id TEXT NOT NULL,
    holder TEXT NOT NULL,
    lease_expires_at TIMESTAMPTZ NOT NULL,
    -- True when the provider lets the token be sent again after a lost answer.
    reusable BOOLEAN NOT NULL,
    -- 'sending': the refresh has no result yet. 'free': the token can be sent again.
    -- All others: the token must never be sent again.
    state TEXT NOT NULL
        CHECK (state IN ('sending', 'free', 'rejected', 'unknown_outcome', 'rotated_out')),
    -- True when the refresh has stored its result. It can do so only once.
    reported BOOLEAN NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT refresh_token_uses_reported CHECK (NOT (reported AND state = 'sending'))
);

-- `CREATE INDEX IF NOT EXISTS` stops all writes to the table, and waits for all that run, also when
-- the index exists. So this looks first.
DO $$
BEGIN
    IF to_regclass('idx_accounts_pool') IS NULL THEN
        CREATE INDEX idx_accounts_pool ON accounts (pool_name);
    END IF;

    -- Two accounts with the same refresh token would use it twice. That can end the login.
    IF to_regclass('idx_accounts_refresh_fingerprint') IS NULL THEN
        CREATE UNIQUE INDEX idx_accounts_refresh_fingerprint ON accounts (refresh_fingerprint)
            WHERE refresh_fingerprint IS NOT NULL;
    END IF;

    IF to_regclass('idx_accounts_credentials_expiry') IS NULL THEN
        CREATE INDEX idx_accounts_credentials_expiry ON accounts (credentials_expires_at)
            WHERE refresh_fingerprint IS NOT NULL;
    END IF;

    IF to_regclass('idx_session_affinity_account') IS NULL THEN
        CREATE INDEX idx_session_affinity_account ON session_affinity (account_id);
    END IF;

    IF to_regclass('idx_session_affinity_expires') IS NULL THEN
        CREATE INDEX idx_session_affinity_expires ON session_affinity (expires_at);
    END IF;
END
$$;
