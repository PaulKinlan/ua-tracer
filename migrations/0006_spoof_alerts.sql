-- Bot spoofing alerts (spoof-alerts.ts). The Worker also runs this DDL itself on first use,
-- so a deploy needs no manual migration.
CREATE TABLE IF NOT EXISTS spoof_alerts (
  id TEXT PRIMARY KEY,
  detected_at INTEGER NOT NULL,
  bot_name TEXT NOT NULL,
  family_slug TEXT NOT NULL,
  asn INTEGER,
  as_org TEXT,
  top_country TEXT,
  traces INTEGER NOT NULL,
  distinct_ips INTEGER NOT NULL,
  trap_traces INTEGER NOT NULL DEFAULT 0,
  js_traces INTEGER NOT NULL DEFAULT 0,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  sample_trace_ids_json TEXT NOT NULL DEFAULT '[]',
  summary TEXT NOT NULL,
  pair_key TEXT NOT NULL,
  notified_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_spoof_alerts_detected ON spoof_alerts (detected_at DESC, id);
CREATE INDEX IF NOT EXISTS idx_spoof_alerts_pair ON spoof_alerts (pair_key, detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_spoof_alerts_unnotified ON spoof_alerts (notified_at, detected_at);

-- Alert topics per subscription ("changes", "spoofing"). No row means capability changes only.
-- A separate table (not a new column) so this file stays safe to run after the Worker created it.
CREATE TABLE IF NOT EXISTS subscription_topics (
  subscription_id TEXT PRIMARY KEY,
  topics TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
