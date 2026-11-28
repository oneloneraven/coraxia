CREATE TABLE approvals (
  id TEXT PRIMARY KEY,
  repo TEXT NOT NULL,
  environment TEXT NOT NULL,
  sha TEXT NOT NULL,
  run_id INTEGER NOT NULL,
  run_attempt INTEGER NOT NULL,
  access_iat INTEGER NOT NULL,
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
