-- Private labelled test links (test-links.ts). The Worker also creates these on first use,
-- so a deploy needs no manual migration.
CREATE TABLE IF NOT EXISTS test_links (
  id TEXT PRIMARY KEY,
  view_token TEXT NOT NULL UNIQUE,
  label TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  ip_hash TEXT
);

CREATE INDEX IF NOT EXISTS idx_test_links_ip_created ON test_links (ip_hash, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_test_links_expires ON test_links (expires_at);

CREATE TABLE IF NOT EXISTS test_link_traces (
  link_id TEXT NOT NULL,
  trace_id TEXT NOT NULL,
  ts INTEGER NOT NULL,
  PRIMARY KEY (link_id, trace_id)
);

CREATE INDEX IF NOT EXISTS idx_test_link_traces_link_ts ON test_link_traces (link_id, ts DESC);
