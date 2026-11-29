CREATE INDEX IF NOT EXISTS idx_traces_wba_ts
  ON traces (ts DESC)
  WHERE web_bot_auth_json IS NOT NULL;

CREATE TABLE IF NOT EXISTS capability_changes (
  id TEXT PRIMARY KEY,
  detected_at INTEGER NOT NULL,
  family_slug TEXT NOT NULL,
  bot_name TEXT NOT NULL,
  kind TEXT NOT NULL,
  change_type TEXT NOT NULL,
  severity TEXT NOT NULL,
  baseline_rate REAL NOT NULL,
  recent_rate REAL NOT NULL,
  baseline_count INTEGER NOT NULL,
  baseline_total INTEGER NOT NULL,
  recent_count INTEGER NOT NULL,
  recent_total INTEGER NOT NULL,
  delta_pp INTEGER NOT NULL,
  window_days INTEGER NOT NULL DEFAULT 14,
  baseline_days INTEGER NOT NULL DEFAULT 30,
  sample_trace_ids_json TEXT NOT NULL DEFAULT '[]',
  summary TEXT NOT NULL,
  dedup_key TEXT NOT NULL UNIQUE,
  notified_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_cap_changes_detected
  ON capability_changes (detected_at DESC, id);
CREATE INDEX IF NOT EXISTS idx_cap_changes_family
  ON capability_changes (family_slug, detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_cap_changes_unnotified
  ON capability_changes (notified_at, detected_at DESC);

CREATE TABLE IF NOT EXISTS change_subscriptions (
  id TEXT PRIMARY KEY,
  channel TEXT NOT NULL,
  target TEXT NOT NULL,
  bot_filter TEXT,
  status TEXT NOT NULL,
  confirm_token TEXT UNIQUE,
  unsubscribe_token TEXT NOT NULL UNIQUE,
  signing_secret TEXT,
  ip_hash TEXT,
  created_at INTEGER NOT NULL,
  confirmed_at INTEGER,
  last_notified_at INTEGER,
  failure_count INTEGER NOT NULL DEFAULT 0,
  last_error TEXT
);

CREATE INDEX IF NOT EXISTS idx_change_subs_status
  ON change_subscriptions (status, channel);
CREATE INDEX IF NOT EXISTS idx_change_subs_target
  ON change_subscriptions (channel, target);
CREATE INDEX IF NOT EXISTS idx_change_subs_ip_created
  ON change_subscriptions (ip_hash, created_at DESC);

CREATE TABLE IF NOT EXISTS change_deliveries (
  change_id TEXT NOT NULL,
  subscription_id TEXT NOT NULL,
  sent_at INTEGER NOT NULL,
  status TEXT NOT NULL,
  error TEXT,
  PRIMARY KEY (change_id, subscription_id)
);

CREATE INDEX IF NOT EXISTS idx_change_deliveries_sub
  ON change_deliveries (subscription_id, sent_at DESC);
