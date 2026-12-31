-- Initial Postgres schema for agent-gateway (idempotent).

CREATE TABLE IF NOT EXISTS app_tokens (
    app_name TEXT PRIMARY KEY,
    current_token_hash TEXT NOT NULL,
    previous_token_hash TEXT,
    previous_expires_at TIMESTAMPTZ,
    model_policy_mode TEXT NOT NULL DEFAULT 'allowlist'
        CHECK (model_policy_mode IN ('allowlist', 'denylist')),
    allowed_models TEXT[] NOT NULL DEFAULT '{}'::TEXT[],
    daily_token_cap BIGINT CHECK (daily_token_cap IS NULL OR daily_token_cap >= 0),
    daily_usd_micros_cap BIGINT CHECK (daily_usd_micros_cap IS NULL OR daily_usd_micros_cap >= 0),
    default_project TEXT CHECK (
        default_project IS NULL
        OR (
            char_length(btrim(default_project)) BETWEEN 1 AND 128
            AND default_project !~ '[[:cntrl:]]'
            AND btrim(default_project) ~ '^[A-Za-z0-9._:/-]+$'
        )
    ),
    require_explicit_project BOOLEAN NOT NULL DEFAULT FALSE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_app_tokens_current_hash
    ON app_tokens (current_token_hash);

CREATE INDEX IF NOT EXISTS idx_app_tokens_previous_hash
    ON app_tokens (previous_token_hash)
    WHERE previous_token_hash IS NOT NULL;

CREATE TABLE IF NOT EXISTS pools (
    name TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    strategy TEXT NOT NULL,
    reserve_threshold_pct INT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS provider_accounts (
    id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    track TEXT NOT NULL,
    credential_kind TEXT NOT NULL,
    encrypted_credentials BYTEA NOT NULL,
    pool_name TEXT NOT NULL DEFAULT 'default',
    priority INTEGER NOT NULL DEFAULT 0,
    cooldown_until TIMESTAMPTZ,
    disabled BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_provider_accounts_pool
    ON provider_accounts (provider, pool_name, priority)
    WHERE disabled = FALSE;

CREATE TABLE IF NOT EXISTS usage_ledger (
    id BIGSERIAL PRIMARY KEY,
    app_name TEXT NOT NULL,
    project_id TEXT,
    issue_id TEXT,
    agent_id TEXT,
    session_id TEXT,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    track TEXT NOT NULL,
    input_tokens BIGINT NOT NULL DEFAULT 0 CHECK (input_tokens >= 0),
    output_tokens BIGINT NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
    cached_tokens BIGINT NOT NULL DEFAULT 0 CHECK (cached_tokens >= 0),
    voice_usd_micros BIGINT NOT NULL DEFAULT 0 CHECK (voice_usd_micros >= 0),
    status_code INTEGER NOT NULL,
    latency_ms BIGINT NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_usage_ledger_app_created
    ON usage_ledger (app_name, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_usage_ledger_project_issue_created
    ON usage_ledger (project_id, issue_id, created_at DESC);

CREATE TABLE IF NOT EXISTS runaway_state (
    scope_key TEXT PRIMARY KEY,
    window_start TIMESTAMPTZ NOT NULL,
    request_count BIGINT NOT NULL DEFAULT 0 CHECK (request_count >= 0),
    token_count BIGINT NOT NULL DEFAULT 0 CHECK (token_count >= 0),
    error_streak BIGINT NOT NULL DEFAULT 0 CHECK (error_streak >= 0),
    tripped_until TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
