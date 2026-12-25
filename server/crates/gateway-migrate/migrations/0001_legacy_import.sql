-- Provenance tables owned by `agent-gateway-migrate import` (idempotent).
-- They hold what the gateway tables have no column for, and what a later run needs to change nothing.

-- One row per imported ledger row. `ledger_id` has no foreign key on purpose: adding one would lock the
-- live `usage_ledger`, and retention may prune ledger rows without touching this table.
CREATE TABLE IF NOT EXISTS legacy_import_usage (
    ledger_id BIGINT PRIMARY KEY,
    source_ts TIMESTAMPTZ NOT NULL,
    -- SHA-256 of the whole imported row, across both tables.
    fingerprint BYTEA NOT NULL,
    legacy_provider TEXT NOT NULL,
    account TEXT,
    requested_model TEXT,
    client TEXT,
    status TEXT NOT NULL,
    -- Already a part of `usage_ledger.input_tokens`.
    cache_write_tokens BIGINT NOT NULL CHECK (cache_write_tokens >= 0),
    cache_write_1h_tokens BIGINT NOT NULL CHECK (cache_write_1h_tokens >= 0),
    -- Already a part of `usage_ledger.output_tokens`.
    reasoning_tokens BIGINT CHECK (reasoning_tokens >= 0),
    -- NULL means the legacy gateway had no price for the row. It never means zero.
    cost_usd_micros BIGINT CHECK (cost_usd_micros >= 0),
    imported_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_legacy_import_usage_source_ts
    ON legacy_import_usage (source_ts);

-- The content each pool, account and app had when the importer last wrote it. A row that no longer
-- matches was changed by an operator or by the gateway, so the importer leaves it alone.
CREATE TABLE IF NOT EXISTS legacy_import_entities (
    kind TEXT NOT NULL CHECK (kind IN ('pool', 'account', 'app')),
    key TEXT NOT NULL,
    fingerprint BYTEA NOT NULL,
    imported_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (kind, key)
);
