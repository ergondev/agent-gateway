-- Text and voice metering, ICT daily caps, and the runaway circuit breaker (idempotent).

-- One row for each turn: a text request, a voice request, a realtime session, or a lease for an official SDK or CLI.
CREATE TABLE IF NOT EXISTS usage_ledger_v2 (
    id BIGSERIAL PRIMARY KEY,
    admitted_at TIMESTAMPTZ NOT NULL,
    -- The ICT (UTC+07:00) calendar day of admitted_at. The turn counts toward the caps of this day.
    ict_day DATE NOT NULL,
    -- NULL while the turn runs. Its reservation then counts toward the caps.
    settled_at TIMESTAMPTZ,

    app_id TEXT NOT NULL,
    project TEXT,
    issue_id TEXT,
    agent_id TEXT,
    session_id TEXT,
    provider TEXT NOT NULL,
    account_id TEXT,
    model TEXT NOT NULL,
    modality TEXT NOT NULL
        CHECK (modality IN ('text', 'tts', 'stt', 'realtime', 'voice_design')),
    track TEXT NOT NULL,

    -- No token is in two columns.
    input_tokens BIGINT NOT NULL DEFAULT 0 CHECK (input_tokens >= 0),
    output_tokens BIGINT NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
    cache_read_tokens BIGINT NOT NULL DEFAULT 0 CHECK (cache_read_tokens >= 0),
    cache_write_tokens BIGINT NOT NULL DEFAULT 0 CHECK (cache_write_tokens >= 0),
    reasoning_tokens BIGINT NOT NULL DEFAULT 0 CHECK (reasoning_tokens >= 0),
    tts_characters BIGINT NOT NULL DEFAULT 0 CHECK (tts_characters >= 0),
    audio_input_ms BIGINT NOT NULL DEFAULT 0 CHECK (audio_input_ms >= 0),
    audio_output_ms BIGINT NOT NULL DEFAULT 0 CHECK (audio_output_ms >= 0),
    audio_input_tokens BIGINT NOT NULL DEFAULT 0 CHECK (audio_input_tokens >= 0),
    audio_output_tokens BIGINT NOT NULL DEFAULT 0 CHECK (audio_output_tokens >= 0),

    -- NULL when the turn has not settled, or when its cost is not known.
    cost_usd_micros BIGINT CHECK (cost_usd_micros >= 0),
    -- The use or the price is not known, so the turn paid its reservation, or its known cost when that is more.
    estimated BOOLEAN NOT NULL DEFAULT FALSE,
    reserved_usd_micros BIGINT NOT NULL DEFAULT 0 CHECK (reserved_usd_micros >= 0),
    reserved_tokens BIGINT NOT NULL DEFAULT 0 CHECK (reserved_tokens >= 0),
    status_code INTEGER
);

CREATE INDEX IF NOT EXISTS idx_usage_ledger_v2_admitted
    ON usage_ledger_v2 (admitted_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_usage_ledger_v2_app_admitted
    ON usage_ledger_v2 (app_id, admitted_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_usage_ledger_v2_project_issue_admitted
    ON usage_ledger_v2 (project, issue_id, admitted_at DESC)
    WHERE project IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_usage_ledger_v2_session_admitted
    ON usage_ledger_v2 (session_id, admitted_at DESC)
    WHERE session_id IS NOT NULL;

-- The totals that the daily caps check. The row lock makes concurrent turns of one app take turns.
CREATE TABLE IF NOT EXISTS app_daily_usage_ict (
    app_id TEXT NOT NULL,
    ict_day DATE NOT NULL,
    settled_usd_micros BIGINT NOT NULL DEFAULT 0 CHECK (settled_usd_micros >= 0),
    settled_tokens BIGINT NOT NULL DEFAULT 0 CHECK (settled_tokens >= 0),
    -- The sum of the reservations of the turns of this day that have not settled.
    reserved_usd_micros BIGINT NOT NULL DEFAULT 0 CHECK (reserved_usd_micros >= 0),
    reserved_tokens BIGINT NOT NULL DEFAULT 0 CHECK (reserved_tokens >= 0),
    PRIMARY KEY (app_id, ict_day)
);

-- The runaway state that all replicas share, for each app, session and agent.
CREATE TABLE IF NOT EXISTS runaway_circuit_states (
    -- app, app~session, app~~agent or app~session~agent.
    scope_key TEXT PRIMARY KEY,
    -- The sliding window, the running turns and the circuit.
    state JSONB NOT NULL,
    -- Set while the circuit is open. New turns in the scope are refused until this time.
    open_until TIMESTAMPTZ,
    -- The row holds nothing that counts after this time.
    expires_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    -- Each change gets a new number, so that two replicas cannot overwrite each other.
    version BIGSERIAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runaway_circuit_states_open
    ON runaway_circuit_states (open_until)
    WHERE open_until IS NOT NULL;
