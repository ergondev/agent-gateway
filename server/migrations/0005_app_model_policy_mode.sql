-- Add per-app model_policy_mode column to app_tokens (idempotent).
ALTER TABLE app_tokens
    ADD COLUMN IF NOT EXISTS model_policy_mode TEXT NOT NULL DEFAULT 'allowlist'
    CHECK (model_policy_mode IN ('allowlist', 'denylist'));
