-- Verification and quality outcomes for weighted efficiency scoring (idempotent).
-- Links optionally to usage_ledger_v2 rows by ledger_id; stores bounded quality signals
-- so agent-router can combine cost, latency, and quality into a unified routing metric.

CREATE TABLE IF NOT EXISTS efficiency_outcomes (
    id BIGSERIAL PRIMARY KEY,
    ledger_id BIGINT REFERENCES usage_ledger_v2(id) ON DELETE SET NULL,
    app_id TEXT NOT NULL,
    project TEXT,
    issue_id TEXT,
    session_id TEXT,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    task_type TEXT,
    outcome TEXT NOT NULL
        CHECK (outcome IN ('passed', 'failed', 'partial', 'aborted')),
    verification_score DOUBLE PRECISION
        CHECK (verification_score IS NULL OR (verification_score >= 0.0 AND verification_score <= 1.0)),
    rework_count INTEGER NOT NULL DEFAULT 0 CHECK (rework_count >= 0),
    recorded_at TIMESTAMPTZ NOT NULL
);

DO $$
DECLARE
    known TEXT[] := ARRAY(SELECT indexname FROM pg_indexes WHERE schemaname = current_schema());
BEGIN
    IF 'idx_efficiency_outcomes_recorded' <> ALL (known) THEN
        CREATE INDEX IF NOT EXISTS idx_efficiency_outcomes_recorded
            ON efficiency_outcomes (recorded_at DESC, id DESC);
    END IF;
    IF 'idx_efficiency_outcomes_app_recorded' <> ALL (known) THEN
        CREATE INDEX IF NOT EXISTS idx_efficiency_outcomes_app_recorded
            ON efficiency_outcomes (app_id, recorded_at DESC);
    END IF;
    IF 'idx_efficiency_outcomes_provider_model_recorded' <> ALL (known) THEN
        CREATE INDEX IF NOT EXISTS idx_efficiency_outcomes_provider_model_recorded
            ON efficiency_outcomes (provider, model, recorded_at DESC);
    END IF;
    IF 'idx_efficiency_outcomes_ledger_id_unique' <> ALL (known) THEN
        CREATE UNIQUE INDEX IF NOT EXISTS idx_efficiency_outcomes_ledger_id_unique
            ON efficiency_outcomes (ledger_id)
            WHERE ledger_id IS NOT NULL;
    END IF;
END
$$;
