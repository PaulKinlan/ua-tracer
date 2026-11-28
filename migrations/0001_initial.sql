CREATE TABLE IF NOT EXISTS traces (
  id TEXT PRIMARY KEY,
  ts INTEGER NOT NULL,
  ua TEXT NOT NULL,
  norm_ua TEXT NOT NULL,
  ip TEXT NOT NULL,
  ip_source TEXT,
  method TEXT NOT NULL,
  headers_json TEXT NOT NULL,
  secret TEXT,
  verified_json TEXT,
  bot_name TEXT,
  verified_status TEXT,
  asset_count INTEGER NOT NULL DEFAULT 0,
  js_ran INTEGER NOT NULL DEFAULT 0,
  kinds_json TEXT NOT NULL DEFAULT '[]',
  asn INTEGER,
  as_org TEXT,
  country TEXT,
  colo TEXT,
  http_protocol TEXT,
  tls_version TEXT,
  tls_cipher TEXT,
  rtt_ms INTEGER
);

CREATE INDEX IF NOT EXISTS idx_traces_ts_id ON traces (ts DESC, id);
CREATE INDEX IF NOT EXISTS idx_traces_norm_ua_ts_id ON traces (norm_ua, ts DESC, id);
CREATE INDEX IF NOT EXISTS idx_traces_verified_ts ON traces (verified_status, ts DESC);
CREATE INDEX IF NOT EXISTS idx_traces_bot_ts ON traces (bot_name, ts DESC);
CREATE INDEX IF NOT EXISTS idx_traces_asn_ts ON traces (asn, ts DESC);
CREATE INDEX IF NOT EXISTS idx_traces_country_ts ON traces (country, ts DESC);

CREATE TABLE IF NOT EXISTS hits (
  hit_id TEXT PRIMARY KEY,
  trace_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  ts INTEGER NOT NULL,
  ua TEXT NOT NULL,
  ip TEXT NOT NULL,
  method TEXT NOT NULL,
  headers_json TEXT NOT NULL,
  timing_json TEXT,
  cookie_sent INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_hits_trace_ts ON hits (trace_id, ts ASC, hit_id ASC);

CREATE TABLE IF NOT EXISTS ua_aggregates (
  norm_ua TEXT PRIMARY KEY,
  ua TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  js_ran INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_ua_aggregates_count ON ua_aggregates (count DESC);

CREATE TABLE IF NOT EXISTS probes (
  id TEXT PRIMARY KEY,
  path TEXT NOT NULL,
  ts INTEGER NOT NULL,
  ua TEXT NOT NULL,
  ip TEXT NOT NULL,
  method TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  asn INTEGER,
  as_org TEXT,
  country TEXT,
  http_protocol TEXT
);

CREATE INDEX IF NOT EXISTS idx_probes_ts ON probes (ts DESC, id);
CREATE INDEX IF NOT EXISTS idx_probes_expires_at ON probes (expires_at);

CREATE TABLE IF NOT EXISTS security_probes (
  id TEXT PRIMARY KEY,
  hour_bucket INTEGER NOT NULL,
  category TEXT NOT NULL,
  rule TEXT NOT NULL,
  path TEXT NOT NULL,
  query_sample TEXT,
  method TEXT NOT NULL,
  ip TEXT NOT NULL,
  ua TEXT NOT NULL,
  asn INTEGER,
  as_org TEXT,
  country TEXT,
  http_protocol TEXT,
  tls_version TEXT,
  hit_count INTEGER NOT NULL DEFAULT 1,
  first_ts INTEGER NOT NULL,
  last_ts INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  UNIQUE (hour_bucket, ip, category, path)
);

CREATE INDEX IF NOT EXISTS idx_sec_probes_last_ts ON security_probes (last_ts DESC, id);
CREATE INDEX IF NOT EXISTS idx_sec_probes_cat_ts ON security_probes (category, last_ts DESC);
CREATE INDEX IF NOT EXISTS idx_sec_probes_expires ON security_probes (expires_at);
CREATE INDEX IF NOT EXISTS idx_sec_probes_ip ON security_probes (ip, last_ts DESC);

CREATE TABLE IF NOT EXISTS bot_ranges (
  name TEXT PRIMARY KEY,
  fetched_at INTEGER NOT NULL,
  prefixes_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS repair_status (
  id TEXT PRIMARY KEY,
  status_json TEXT NOT NULL
);
