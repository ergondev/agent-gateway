-- Add per-app model_policy_mode column to app_tokens once (idempotent, no lock when already present).
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'app_tokens'
          AND column_name = 'model_policy_mode'
    ) THEN
        SET LOCAL lock_timeout = '5s';
        ALTER TABLE app_tokens
            ADD COLUMN model_policy_mode TEXT NOT NULL DEFAULT 'allowlist'
            CHECK (model_policy_mode IN ('allowlist', 'denylist'));
        -- Preserve existing allow-all apps on upgrade (empty list previously meant allow-all),
        -- unless the migrating process explicitly opted into legacy deny-by-default semantics.
        -- Only runs when the column is first added, so newly created default-deny apps are never flipped.
        IF COALESCE(current_setting('agent_gateway.deny_by_default_models', true), '') <> 'true' THEN
            UPDATE app_tokens
                SET model_policy_mode = 'denylist'
                WHERE COALESCE(array_length(allowed_models, 1), 0) = 0;
        END IF;
    END IF;
END $$;
