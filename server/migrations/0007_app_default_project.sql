-- Add per-app project attribution columns to app_tokens (idempotent).
DO $$
BEGIN
    SET LOCAL lock_timeout = '5s';
    ALTER TABLE app_tokens
        ADD COLUMN IF NOT EXISTS default_project TEXT;
    ALTER TABLE app_tokens
        ADD COLUMN IF NOT EXISTS require_explicit_project BOOLEAN NOT NULL DEFAULT FALSE;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'app_tokens_default_project_check'
          AND conrelid = 'app_tokens'::regclass
    ) THEN
        ALTER TABLE app_tokens
            ADD CONSTRAINT app_tokens_default_project_check
            CHECK (
                default_project IS NULL
                OR (
                    char_length(btrim(default_project)) BETWEEN 1 AND 128
                    AND default_project !~ '[[:cntrl:]]'
                    AND btrim(default_project) ~ '^[A-Za-z0-9._:/-]+$'
                )
            );
    END IF;
END $$;
