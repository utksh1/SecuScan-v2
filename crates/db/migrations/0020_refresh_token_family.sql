-- Atomic refresh-token rotation & reuse detection (token families).
ALTER TABLE refresh_tokens ADD COLUMN family_id TEXT;
ALTER TABLE refresh_tokens ADD COLUMN consumed_at TEXT;

-- Backfill existing tokens so each pre-migration row forms its own family.
UPDATE refresh_tokens SET family_id = id WHERE family_id IS NULL;

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family ON refresh_tokens(family_id);
