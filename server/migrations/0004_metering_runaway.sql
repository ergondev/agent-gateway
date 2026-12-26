-- Text and voice metering, ICT daily caps, and the runaway circuit breaker (idempotent).

-- One row for each turn that the meter admits: a text request, a voice request, a realtime session, or an agent run.
-- Nothing deletes old rows. The daily caps do not need the rows that have settled, so you can delete those by admitted_at.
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
    cache_read_audio_tokens BIGINT NOT NULL DEFAULT 0 CHECK (cache_read_audio_tokens >= 0),
    cache_write_tokens BIGINT NOT NULL DEFAULT 0 CHECK (cache_write_tokens >= 0),
    cache_write_long_tokens BIGINT NOT NULL DEFAULT 0 CHECK (cache_write_long_tokens >= 0),
    reasoning_tokens BIGINT NOT NULL DEFAULT 0 CHECK (reasoning_tokens >= 0),
    tts_characters BIGINT NOT NULL DEFAULT 0 CHECK (tts_characters >= 0),
    audio_input_ms BIGINT NOT NULL DEFAULT 0 CHECK (audio_input_ms >= 0),
    audio_output_ms BIGINT NOT NULL DEFAULT 0 CHECK (audio_output_ms >= 0),
    audio_input_tokens BIGINT NOT NULL DEFAULT 0 CHECK (audio_input_tokens >= 0),
    audio_output_tokens BIGINT NOT NULL DEFAULT 0 CHECK (audio_output_tokens >= 0),
    -- Fees that no price covers. They are part of cost_usd_micros.
    extra_usd_micros BIGINT NOT NULL DEFAULT 0 CHECK (extra_usd_micros >= 0),

    -- The part of the cost that is known. NULL when the turn has not settled, or when nothing is known.
    cost_usd_micros BIGINT CHECK (cost_usd_micros >= 0),
    -- The tokens that counted toward the daily cap: the reservation when the use is not known.
    charged_tokens BIGINT NOT NULL DEFAULT 0 CHECK (charged_tokens >= 0),
    -- A part of the cost is not known, so cost_usd_micros can be too low.
    unpriced BOOLEAN NOT NULL DEFAULT FALSE,
    -- The turn paid its reservation, or its known use when that is more, because its use or a price is not known.
    estimated BOOLEAN NOT NULL DEFAULT FALSE,
    reserved_usd_micros BIGINT NOT NULL DEFAULT 0 CHECK (reserved_usd_micros >= 0),
    reserved_tokens BIGINT NOT NULL DEFAULT 0 CHECK (reserved_tokens >= 0),
    status_code INTEGER
);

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
    scope_key TEXT COLLATE "C" PRIMARY KEY,
    app_id TEXT NOT NULL,
    session_id TEXT,
    agent_id TEXT,
    -- The sliding window, the running turns and the circuit.
    state JSONB NOT NULL,
    -- The circuit is open until this time. A time in the past, or NULL, means that it is closed.
    open_until TIMESTAMPTZ,
    -- An administrator told the detector to ignore the scope until this time.
    exempt_until TIMESTAMPTZ,
    -- The row holds nothing that counts after this time.
    expires_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    -- Each change gets a new number, so that two replicas cannot overwrite each other.
    version BIGSERIAL NOT NULL
);

-- CREATE INDEX locks its table, also when IF NOT EXISTS then finds the index. The lock waits for each long write, and all
-- later writes wait behind it. Each replica runs this file when it starts, so it looks for each index first.
DO $$
DECLARE
    known TEXT[] := ARRAY(SELECT indexname FROM pg_indexes WHERE schemaname = current_schema());
BEGIN
    IF 'idx_usage_ledger_v2_admitted' <> ALL (known) THEN
        CREATE INDEX IF NOT EXISTS idx_usage_ledger_v2_admitted
            ON usage_ledger_v2 (admitted_at DESC, id DESC);
    END IF;
    IF 'idx_usage_ledger_v2_app_admitted' <> ALL (known) THEN
        CREATE INDEX IF NOT EXISTS idx_usage_ledger_v2_app_admitted
            ON usage_ledger_v2 (app_id, admitted_at DESC, id DESC);
    END IF;
    IF 'idx_usage_ledger_v2_project_issue_admitted' <> ALL (known) THEN
        CREATE INDEX IF NOT EXISTS idx_usage_ledger_v2_project_issue_admitted
            ON usage_ledger_v2 (project, issue_id, admitted_at DESC)
            WHERE project IS NOT NULL;
    END IF;
    IF 'idx_usage_ledger_v2_session_admitted' <> ALL (known) THEN
        CREATE INDEX IF NOT EXISTS idx_usage_ledger_v2_session_admitted
            ON usage_ledger_v2 (session_id, admitted_at DESC)
            WHERE session_id IS NOT NULL;
    END IF;
    IF 'idx_usage_ledger_v2_unsettled_admitted' <> ALL (known) THEN
        CREATE INDEX IF NOT EXISTS idx_usage_ledger_v2_unsettled_admitted
            ON usage_ledger_v2 (admitted_at ASC)
            WHERE settled_at IS NULL;
    END IF;
    IF 'idx_runaway_circuit_states_session' <> ALL (known) THEN
        CREATE INDEX IF NOT EXISTS idx_runaway_circuit_states_session
            ON runaway_circuit_states (app_id, session_id);
    END IF;
    IF 'idx_runaway_circuit_states_expires' <> ALL (known) THEN
        CREATE INDEX IF NOT EXISTS idx_runaway_circuit_states_expires
            ON runaway_circuit_states (expires_at);
    END IF;
END
$$;
