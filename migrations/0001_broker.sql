CREATE TABLE passkeys (
  credential_id TEXT PRIMARY KEY,
  public_key TEXT NOT NULL,
  algorithm INTEGER NOT NULL CHECK (algorithm IN (-7, -8)),
  label TEXT NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  last_used_at TEXT
);

CREATE TABLE challenges (
  id TEXT PRIMARY KEY,
  purpose TEXT NOT NULL CHECK (purpose IN ('register', 'approve', 'add-passkey', 'remove-passkey')),
  repo TEXT,
  environment TEXT,
  sha TEXT,
  run_id INTEGER,
  run_attempt INTEGER,
  subject TEXT,
  expires_at TEXT NOT NULL,
  used_at TEXT
);

CREATE TABLE approvals (
  id TEXT PRIMARY KEY,
  repo TEXT NOT NULL,
  environment TEXT NOT NULL,
  sha TEXT NOT NULL,
  run_id INTEGER NOT NULL,
  run_attempt INTEGER NOT NULL,
  credential_id TEXT NOT NULL,
  approved_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  expires_at TEXT NOT NULL,
  spent_at TEXT
);

CREATE UNIQUE INDEX approvals_run ON approvals (repo, environment, run_id, run_attempt);

CREATE TABLE mints (
  sequence INTEGER PRIMARY KEY AUTOINCREMENT,
  approval_id TEXT REFERENCES approvals (id),
  repo TEXT NOT NULL,
  environment TEXT NOT NULL,
  run_id INTEGER NOT NULL,
  run_attempt INTEGER NOT NULL,
  token_id TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  expires_at TEXT NOT NULL
);

CREATE TABLE audit (
  id INTEGER PRIMARY KEY,
  action TEXT NOT NULL,
  detail TEXT,
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
