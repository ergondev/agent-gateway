-- Add per-app project attribution columns to app_tokens (idempotent).
DO $$
BEGIN
    SET LOCAL lock_timeout = '5s';
    ALTER TABLE app_tokens
        ADD COLUMN IF NOT EXISTS default_project TEXT;
    ALTER TABLE app_tokens
        ADD COLUMN IF NOT EXISTS require_explicit_project BOOLEAN NOT NULL DEFAULT FALSE;
END $$;
