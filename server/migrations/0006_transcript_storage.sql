-- Forever raw + unified normalised transcript storage with content-addressed deduplication (idempotent).
--
-- Retention policy: FOREVER. No destructive TTL or reaper deletes rows from these tables.
-- Space efficiency:
--   1. `transcript_blobs` stores compressed (gzip / zstd / none) content-defined chunks addressed by
--      the SHA-256 of their uncompressed bytes. Repeated system prompts, tool schemas, and multi-turn
--      conversation prefixes deduplicate globally across apps and sessions.
--   2. `transcript_payloads` maps a complete raw payload SHA-256 to its ordered `chunk_hashes`,
--      enabling 100% bit-for-bit lossless reconstruction and optional cold-archive tiering.
--   3. `transcript_records` stores one row per gateway turn (text, voice, runner, or dual-track
--      legacy import) keyed by `(source_gateway, source_record_id)` so partial side-by-side cutover
--      with legacy `ergon-gateway` captures every turn with zero double-counting.

CREATE TABLE IF NOT EXISTS transcript_blobs (
    sha256 TEXT PRIMARY KEY,
    codec TEXT NOT NULL DEFAULT 'gzip'
        CHECK (codec IN ('none', 'gzip', 'zstd')),
    raw_bytes BIGINT NOT NULL CHECK (raw_bytes >= 0),
    compressed_bytes BIGINT NOT NULL CHECK (compressed_bytes >= 0),
    payload BYTEA NOT NULL,
    storage_tier TEXT NOT NULL DEFAULT 'hot_pg'
        CHECK (storage_tier IN ('hot_pg', 'cold_archive')),
    archive_ref TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS transcript_payloads (
    sha256 TEXT PRIMARY KEY,
    raw_bytes BIGINT NOT NULL CHECK (raw_bytes >= 0),
    stored_bytes BIGINT NOT NULL CHECK (stored_bytes >= 0),
    chunk_hashes TEXT[] NOT NULL,
    content_type TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS transcript_records (
    id TEXT PRIMARY KEY,
    source_gateway TEXT NOT NULL DEFAULT 'agent-gateway',
    source_record_id TEXT NOT NULL,
    usage_ledger_v2_id BIGINT,
    recorded_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ,

    app_id TEXT NOT NULL,
    project TEXT,
    issue_id TEXT,
    agent_id TEXT,
    session_id TEXT,
    provider TEXT NOT NULL,
    account_id TEXT,
    model TEXT NOT NULL,
    requested_model TEXT,
    modality TEXT NOT NULL
        CHECK (modality IN ('text', 'tts', 'stt', 'realtime', 'voice_design', 'runner')),
    track TEXT NOT NULL,
    api_dialect TEXT NOT NULL,

    http_method TEXT,
    request_path TEXT,
    status_code INTEGER,
    latency_ms BIGINT CHECK (latency_ms IS NULL OR latency_ms >= 0),
    streaming BOOLEAN NOT NULL DEFAULT FALSE,
    finish_reason TEXT,

    input_tokens BIGINT NOT NULL DEFAULT 0 CHECK (input_tokens >= 0),
    output_tokens BIGINT NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
    cache_read_tokens BIGINT NOT NULL DEFAULT 0 CHECK (cache_read_tokens >= 0),
    cache_write_tokens BIGINT NOT NULL DEFAULT 0 CHECK (cache_write_tokens >= 0),
    reasoning_tokens BIGINT NOT NULL DEFAULT 0 CHECK (reasoning_tokens >= 0),
    tts_characters BIGINT NOT NULL DEFAULT 0 CHECK (tts_characters >= 0),
    audio_input_ms BIGINT NOT NULL DEFAULT 0 CHECK (audio_input_ms >= 0),
    audio_output_ms BIGINT NOT NULL DEFAULT 0 CHECK (audio_output_ms >= 0),
    cost_usd_micros BIGINT CHECK (cost_usd_micros IS NULL OR cost_usd_micros >= 0),

    raw_request_headers JSONB NOT NULL DEFAULT '{}'::JSONB,
    raw_response_headers JSONB NOT NULL DEFAULT '{}'::JSONB,
    raw_request_sha256 TEXT REFERENCES transcript_payloads (sha256),
    raw_request_bytes BIGINT NOT NULL DEFAULT 0 CHECK (raw_request_bytes >= 0),
    raw_response_sha256 TEXT REFERENCES transcript_payloads (sha256),
    raw_response_bytes BIGINT NOT NULL DEFAULT 0 CHECK (raw_response_bytes >= 0),
    raw_request_content_type TEXT,
    raw_response_content_type TEXT,

    normalised_schema_version INTEGER NOT NULL DEFAULT 1 CHECK (normalised_schema_version >= 1),
    system_prompt_sha256 TEXT REFERENCES transcript_payloads (sha256),
    tools_sha256 TEXT REFERENCES transcript_payloads (sha256),
    normalised_record JSONB NOT NULL,

    redaction_applied BOOLEAN NOT NULL DEFAULT TRUE,
    storage_tier TEXT NOT NULL DEFAULT 'hot_pg'
        CHECK (storage_tier IN ('hot_pg', 'cold_archive')),
    archive_ref TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE (source_gateway, source_record_id)
);

-- Guard every CREATE INDEX against pg_indexes so rolling replica startups never acquire
-- unnecessary table locks when the index already exists.
DO $$
DECLARE
    known TEXT[] := ARRAY(SELECT indexname FROM pg_indexes WHERE schemaname = current_schema());
BEGIN
    IF 'idx_transcript_records_recorded' <> ALL (known) THEN
        CREATE INDEX IF NOT EXISTS idx_transcript_records_recorded
            ON transcript_records (recorded_at DESC, id DESC);
    END IF;
    IF 'idx_transcript_records_app_recorded' <> ALL (known) THEN
        CREATE INDEX IF NOT EXISTS idx_transcript_records_app_recorded
            ON transcript_records (app_id, recorded_at DESC, id DESC);
    END IF;
    IF 'idx_transcript_records_session_recorded' <> ALL (known) THEN
        CREATE INDEX IF NOT EXISTS idx_transcript_records_session_recorded
            ON transcript_records (session_id, recorded_at ASC, id ASC)
            WHERE session_id IS NOT NULL;
    END IF;
    IF 'idx_transcript_records_project_issue_recorded' <> ALL (known) THEN
        CREATE INDEX IF NOT EXISTS idx_transcript_records_project_issue_recorded
            ON transcript_records (project, issue_id, recorded_at DESC)
            WHERE project IS NOT NULL;
    END IF;
    IF 'idx_transcript_records_source_recorded' <> ALL (known) THEN
        CREATE INDEX IF NOT EXISTS idx_transcript_records_source_recorded
            ON transcript_records (source_gateway, recorded_at DESC);
    END IF;
    IF 'idx_transcript_records_system_prompt_sha256' <> ALL (known) THEN
        CREATE INDEX IF NOT EXISTS idx_transcript_records_system_prompt_sha256
            ON transcript_records (system_prompt_sha256)
            WHERE system_prompt_sha256 IS NOT NULL;
    END IF;
    IF 'idx_transcript_blobs_tier' <> ALL (known) THEN
        CREATE INDEX IF NOT EXISTS idx_transcript_blobs_tier
            ON transcript_blobs (storage_tier, created_at ASC);
    END IF;
END
$$;
