-- Fabric pull requests and inbox (fabric.ts). The Worker also creates these on first use,
-- so a deploy needs no manual migration.
CREATE TABLE IF NOT EXISTS fabric_pull_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code TEXT NOT NULL UNIQUE,
  base TEXT NOT NULL,
  note TEXT NOT NULL,
  changes_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  is_public INTEGER NOT NULL DEFAULT 0,
  answer TEXT,
  version TEXT,
  ip_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_fabric_prs_ip ON fabric_pull_requests (ip_hash, created_at);

CREATE INDEX IF NOT EXISTS idx_fabric_prs_updated ON fabric_pull_requests (updated_at);

CREATE TABLE IF NOT EXISTS fabric_messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  conversation TEXT NOT NULL,
  role TEXT NOT NULL,
  body TEXT NOT NULL,
  ip_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_fabric_messages_conversation ON fabric_messages (conversation, id);

CREATE INDEX IF NOT EXISTS idx_fabric_messages_created ON fabric_messages (created_at);
