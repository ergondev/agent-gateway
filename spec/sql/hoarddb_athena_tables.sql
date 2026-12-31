-- Athena / Trino / DuckDB / HoardDB SQL DDL for agent-gateway Hive-partitioned Parquet tables.
--
-- Replace `s3://example-agent-gateway-bucket/agent-gateway` with your S3-compatible bucket and
-- configured `GATEWAY_S3_PREFIX`.
--
-- Object layout written by `gateway-transcripts`:
--   Chunks:      <prefix>/chunks/<sha256[0..2]>/<sha256>.gz
--   Manifests:   <prefix>/manifests/<sha256[0..2]>/<sha256>.json
--   Transcripts: <prefix>/transcripts/dt=YYYY-MM-DD/app=<sanitized_app_id>/part-<epoch_ms>-<hex>.parquet
--   Usage:       <prefix>/usage/dt=YYYY-MM-DD/app=<sanitized_app_id>/part-<epoch_ms>-<hex>.parquet
--
-- Partition columns (`dt`, `app`) are encoded in the Hive directory path and intentionally omitted
-- from the Parquet file body. After adding new partitions, run:
--   MSCK REPAIR TABLE transcript_records;
--   MSCK REPAIR TABLE usage_ledger;

CREATE EXTERNAL TABLE IF NOT EXISTS transcript_records (
    id                          STRING,
    source_gateway              STRING,
    source_record_id            STRING,
    usage_ledger_v2_id          BIGINT,
    recorded_at                 STRING,
    completed_at                STRING,
    app_id                      STRING,
    project                     STRING,
    issue_id                    STRING,
    agent_id                    STRING,
    session_id                  STRING,
    provider                    STRING,
    account_id                  STRING,
    model                       STRING,
    requested_model             STRING,
    modality                    STRING,
    track                       STRING,
    api_dialect                 STRING,
    http_method                 STRING,
    request_path                STRING,
    status_code                 INT,
    latency_ms                  BIGINT,
    streaming                   BOOLEAN,
    finish_reason               STRING,
    input_tokens                BIGINT,
    output_tokens               BIGINT,
    cache_read_tokens           BIGINT,
    cache_write_tokens          BIGINT,
    reasoning_tokens            BIGINT,
    tts_characters              BIGINT,
    audio_input_ms              BIGINT,
    audio_output_ms             BIGINT,
    cost_usd_micros             BIGINT,
    raw_request_sha256          STRING,
    raw_request_bytes           BIGINT,
    raw_request_stored_bytes    BIGINT,
    raw_request_content_type    STRING,
    raw_request_manifest_json   STRING,
    raw_response_sha256         STRING,
    raw_response_bytes          BIGINT,
    raw_response_stored_bytes   BIGINT,
    raw_response_content_type   STRING,
    raw_response_manifest_json  STRING,
    system_prompt_sha256        STRING,
    tools_sha256                STRING,
    raw_request_headers_json    STRING,
    raw_response_headers_json   STRING,
    normalised_json             STRING,
    redaction_applied           BOOLEAN
)
PARTITIONED BY (
    dt  STRING,
    app STRING
)
STORED AS PARQUET
LOCATION 's3://example-agent-gateway-bucket/agent-gateway/transcripts/'
TBLPROPERTIES (
    'parquet.compression' = 'SNAPPY'
);

CREATE EXTERNAL TABLE IF NOT EXISTS usage_ledger (
    recorded_at         STRING,
    admitted_at         STRING,
    ledger_id           BIGINT,
    app_id              STRING,
    project             STRING,
    issue_id            STRING,
    agent_id            STRING,
    session_id          STRING,
    provider            STRING,
    account_id          STRING,
    model               STRING,
    modality            STRING,
    track               STRING,
    status_code         INT,
    input_tokens        BIGINT,
    output_tokens       BIGINT,
    cache_read_tokens   BIGINT,
    cache_write_tokens  BIGINT,
    reasoning_tokens    BIGINT,
    tts_characters      BIGINT,
    audio_input_ms      BIGINT,
    audio_output_ms     BIGINT,
    cost_usd_micros     BIGINT,
    charged_tokens      BIGINT,
    unpriced            BOOLEAN,
    estimated           BOOLEAN
)
PARTITIONED BY (
    dt  STRING,
    app STRING
)
STORED AS PARQUET
LOCATION 's3://example-agent-gateway-bucket/agent-gateway/usage/'
TBLPROPERTIES (
    'parquet.compression' = 'SNAPPY'
);

-- Deduplicated view over `transcript_records` so at-least-once Parquet replays and concurrent
-- replica ingests for the same transcript `id` only count once.
CREATE OR REPLACE VIEW transcript_records_deduped AS
SELECT
    id,
    source_gateway,
    source_record_id,
    usage_ledger_v2_id,
    recorded_at,
    completed_at,
    app_id,
    project,
    issue_id,
    agent_id,
    session_id,
    provider,
    account_id,
    model,
    requested_model,
    modality,
    track,
    api_dialect,
    http_method,
    request_path,
    status_code,
    latency_ms,
    streaming,
    finish_reason,
    input_tokens,
    output_tokens,
    cache_read_tokens,
    cache_write_tokens,
    reasoning_tokens,
    tts_characters,
    audio_input_ms,
    audio_output_ms,
    cost_usd_micros,
    raw_request_sha256,
    raw_request_bytes,
    raw_request_stored_bytes,
    raw_request_content_type,
    raw_request_manifest_json,
    raw_response_sha256,
    raw_response_bytes,
    raw_response_stored_bytes,
    raw_response_content_type,
    raw_response_manifest_json,
    system_prompt_sha256,
    tools_sha256,
    raw_request_headers_json,
    raw_response_headers_json,
    normalised_json,
    redaction_applied,
    dt,
    app
FROM (
    SELECT
        *,
        ROW_NUMBER() OVER (PARTITION BY id ORDER BY recorded_at DESC) AS rn
    FROM transcript_records
)
WHERE rn = 1;

-- Deduplicated view over `usage_ledger` so late settles that race with `reap_abandoned` across
-- replicas only count once (authoritative settled rows beat reaped `estimated = true` placeholders,
-- then the latest `recorded_at`, which stores `settled_at`).
CREATE OR REPLACE VIEW usage_ledger_deduped AS
SELECT
    recorded_at,
    admitted_at,
    ledger_id,
    app_id,
    project,
    issue_id,
    agent_id,
    session_id,
    provider,
    account_id,
    model,
    modality,
    track,
    status_code,
    input_tokens,
    output_tokens,
    cache_read_tokens,
    cache_write_tokens,
    reasoning_tokens,
    tts_characters,
    audio_input_ms,
    audio_output_ms,
    cost_usd_micros,
    charged_tokens,
    unpriced,
    estimated,
    dt,
    app
FROM (
    SELECT
        *,
        ROW_NUMBER() OVER (PARTITION BY ledger_id ORDER BY estimated ASC, recorded_at DESC) AS rn
    FROM usage_ledger
)
WHERE rn = 1;

-- ============================================================================
-- Usage console reporting parity views (all read from `usage_ledger_deduped`)
-- ============================================================================

-- Daily rollups by project, app, provider, and model (retires legacy Postgres daily rollup loops).
-- Groups by ICT day (`UTC+07:00`) derived from `recorded_at` to match Postgres rollups and
-- `verify-usage-parity`. Because an ICT day spans two adjacent UTC `dt` partitions, these daily
-- views intentionally omit `dt` (adding `dt` to `GROUP BY` would split each ICT day into two
-- rows). For partition-pruned queries on large datasets, filter raw `usage_ledger` on both
-- adjacent UTC `dt` partitions before deduplicating and grouping (e.g.
-- `WHERE dt IN ('2026-06-01', '2026-06-02')` inside the deduplication CTE).
-- Note: `from_iso8601_timestamp` is standard Athena/Trino syntax; in DuckDB substitute
-- `strftime(CAST(recorded_at AS TIMESTAMPTZ) AT TIME ZONE 'Asia/Bangkok', '%Y-%m-%d')`.
CREATE OR REPLACE VIEW usage_daily_by_project AS
SELECT
    SUBSTR(CAST(from_iso8601_timestamp(recorded_at) + INTERVAL '7' HOUR AS VARCHAR), 1, 10) AS ict_day,
    COALESCE(project, 'unassigned')              AS project,
    app_id,
    provider,
    model,
    COUNT(*)                                     AS request_count,
    SUM(input_tokens)                            AS input_tokens,
    SUM(output_tokens)                           AS output_tokens,
    SUM(cache_read_tokens)                       AS cache_read_tokens,
    SUM(cache_write_tokens)                      AS cache_write_tokens,
    SUM(reasoning_tokens)                        AS reasoning_tokens,
    SUM(charged_tokens)                          AS charged_tokens,
    SUM(COALESCE(cost_usd_micros, 0))            AS cost_usd_micros,
    SUM(CASE WHEN unpriced THEN 1 ELSE 0 END)    AS unpriced_count,
    SUM(CASE WHEN estimated THEN 1 ELSE 0 END)   AS estimated_count
FROM usage_ledger_deduped
GROUP BY
    SUBSTR(CAST(from_iso8601_timestamp(recorded_at) + INTERVAL '7' HOUR AS VARCHAR), 1, 10),
    COALESCE(project, 'unassigned'),
    app_id,
    provider,
    model;

-- Daily rollups by app and provider (grouped by ICT day; filter raw `usage_ledger` on adjacent
-- UTC `dt` partitions before deduplicating if partition pruning is required).
CREATE OR REPLACE VIEW usage_daily_by_app AS
SELECT
    SUBSTR(CAST(from_iso8601_timestamp(recorded_at) + INTERVAL '7' HOUR AS VARCHAR), 1, 10) AS ict_day,
    app_id,
    provider,
    COUNT(*)                                     AS request_count,
    SUM(input_tokens)                            AS input_tokens,
    SUM(output_tokens)                           AS output_tokens,
    SUM(cache_read_tokens)                       AS cache_read_tokens,
    SUM(cache_write_tokens)                      AS cache_write_tokens,
    SUM(reasoning_tokens)                        AS reasoning_tokens,
    SUM(charged_tokens)                          AS charged_tokens,
    SUM(COALESCE(cost_usd_micros, 0))            AS cost_usd_micros,
    SUM(CASE WHEN unpriced THEN 1 ELSE 0 END)    AS unpriced_count,
    SUM(CASE WHEN estimated THEN 1 ELSE 0 END)   AS estimated_count
FROM usage_ledger_deduped
GROUP BY
    SUBSTR(CAST(from_iso8601_timestamp(recorded_at) + INTERVAL '7' HOUR AS VARCHAR), 1, 10),
    app_id,
    provider;

-- Session-level summary for drill-down views.
CREATE OR REPLACE VIEW usage_by_session AS
SELECT
    session_id,
    project,
    issue_id,
    agent_id,
    app_id,
    COUNT(*)                                     AS turn_count,
    MIN(recorded_at)                             AS first_recorded_at,
    MAX(recorded_at)                             AS last_recorded_at,
    SUM(input_tokens)                            AS input_tokens,
    SUM(output_tokens)                           AS output_tokens,
    SUM(cache_read_tokens)                       AS cache_read_tokens,
    SUM(cache_write_tokens)                      AS cache_write_tokens,
    SUM(reasoning_tokens)                        AS reasoning_tokens,
    SUM(charged_tokens)                          AS charged_tokens,
    SUM(COALESCE(cost_usd_micros, 0))            AS cost_usd_micros,
    SUM(CASE WHEN unpriced THEN 1 ELSE 0 END)    AS unpriced_count,
    SUM(CASE WHEN estimated THEN 1 ELSE 0 END)   AS estimated_count
FROM usage_ledger_deduped
WHERE session_id IS NOT NULL
GROUP BY session_id, project, issue_id, agent_id, app_id;

-- Daily unattributed spend breakdown (`project IS NULL`) for attribution hygiene monitoring.
-- Groups by ICT day (`UTC+07:00`); filter raw `usage_ledger` on adjacent UTC `dt` partitions
-- before deduplicating if partition pruning is required.
CREATE OR REPLACE VIEW usage_unattributed_summary AS
SELECT
    SUBSTR(CAST(from_iso8601_timestamp(recorded_at) + INTERVAL '7' HOUR AS VARCHAR), 1, 10) AS ict_day,
    app_id,
    provider,
    model,
    COUNT(*)                                     AS request_count,
    SUM(input_tokens)                            AS input_tokens,
    SUM(output_tokens)                           AS output_tokens,
    SUM(cache_read_tokens)                       AS cache_read_tokens,
    SUM(cache_write_tokens)                      AS cache_write_tokens,
    SUM(reasoning_tokens)                        AS reasoning_tokens,
    SUM(charged_tokens)                          AS charged_tokens,
    SUM(COALESCE(cost_usd_micros, 0))            AS cost_usd_micros,
    SUM(CASE WHEN unpriced THEN 1 ELSE 0 END)    AS unpriced_count,
    SUM(CASE WHEN estimated THEN 1 ELSE 0 END)   AS estimated_count
FROM usage_ledger_deduped
WHERE project IS NULL
GROUP BY
    SUBSTR(CAST(from_iso8601_timestamp(recorded_at) + INTERVAL '7' HOUR AS VARCHAR), 1, 10),
    app_id,
    provider,
    model;

-- ============================================================================
-- Sample analytical queries
-- ============================================================================

-- 1. Daily spend (USD) and token volume by project, model, and app.
SELECT
    dt,
    app,
    COALESCE(project, 'unassigned')                         AS project,
    provider,
    model,
    COUNT(*)                                                AS turns,
    SUM(input_tokens)                                       AS input_tokens,
    SUM(output_tokens)                                      AS output_tokens,
    SUM(cache_read_tokens)                                  AS cache_read_tokens,
    SUM(charged_tokens)                                     AS charged_tokens,
    ROUND(SUM(COALESCE(cost_usd_micros, 0)) / 1000000.0, 4) AS spend_usd
FROM usage_ledger_deduped
WHERE dt >= '2026-12-01'
GROUP BY dt, app, COALESCE(project, 'unassigned'), provider, model
ORDER BY dt DESC, spend_usd DESC;

-- 2. Full chronological session transcript lookup.
SELECT
    recorded_at,
    id,
    app_id,
    provider,
    model,
    modality,
    status_code,
    latency_ms,
    input_tokens,
    output_tokens,
    raw_request_sha256,
    raw_response_sha256,
    normalised_json
FROM transcript_records_deduped
WHERE dt = '2026-12-31'
  AND app = 'demo-app'
  AND session_id = 'session-123'
ORDER BY recorded_at ASC;

-- 3. Content-addressed chunk compression and logical-vs-stored byte ratio by day.
SELECT
    dt,
    COUNT(*)                                            AS transcript_count,
    SUM(raw_request_bytes + raw_response_bytes)         AS logical_raw_bytes,
    SUM(raw_request_stored_bytes + raw_response_stored_bytes) AS stored_bytes
FROM transcript_records_deduped
WHERE dt >= '2026-12-01'
GROUP BY dt
ORDER BY dt DESC;
