-- What clients fetch after a Markdown homepage (markdown-probes.ts). The Worker also creates this on
-- first use, so a deploy needs no manual migration.
CREATE TABLE IF NOT EXISTS markdown_hits (
  trace_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  ts INTEGER NOT NULL,
  same_ip INTEGER,
  same_ua INTEGER,
  sent_referrer INTEGER,
  wants_markdown INTEGER,
  PRIMARY KEY (trace_id, kind)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_markdown_hits_kind_ts ON markdown_hits (kind, ts DESC);
