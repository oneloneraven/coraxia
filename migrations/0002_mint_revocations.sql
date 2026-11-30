-- When the token behind a mint was deleted, by the job that used it or by the daily sweep.
ALTER TABLE mints ADD COLUMN revoked_at TEXT;
CREATE INDEX mints_unrevoked ON mints (expires_at) WHERE revoked_at IS NULL;
