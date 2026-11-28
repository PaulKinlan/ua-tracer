ALTER TABLE traces ADD COLUMN web_bot_auth_json TEXT;
ALTER TABLE traces ADD COLUMN anomaly_flags_json TEXT;

CREATE TABLE IF NOT EXISTS daily_trace_rollups (
  day TEXT NOT NULL,
  family TEXT NOT NULL,
  verified_bucket TEXT NOT NULL,
  traces INTEGER NOT NULL DEFAULT 0,
  js_ran INTEGER NOT NULL DEFAULT 0,
  total_assets INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, family, verified_bucket)
);

CREATE INDEX IF NOT EXISTS idx_daily_trace_rollups_day ON daily_trace_rollups (day DESC);

CREATE TABLE IF NOT EXISTS daily_security_rollups (
  day TEXT NOT NULL,
  category TEXT NOT NULL,
  hits INTEGER NOT NULL DEFAULT 0,
  unique_events INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, category)
);

CREATE INDEX IF NOT EXISTS idx_daily_security_rollups_day ON daily_security_rollups (day DESC);
CREATE INDEX IF NOT EXISTS idx_sec_probes_ip_bucket ON security_probes (ip, hour_bucket DESC);
