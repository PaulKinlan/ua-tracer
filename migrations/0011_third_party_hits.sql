-- Third-party fetch probes (third-party.ts). The Worker also creates this on first use,
-- so a deploy needs no manual migration.
CREATE TABLE IF NOT EXISTS third_party_hits (
  trace_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  ts INTEGER NOT NULL,
  same_ip INTEGER,
  same_ua INTEGER,
  referrer TEXT,
  sec_fetch_site TEXT,
  sec_fetch_dest TEXT,
  PRIMARY KEY (trace_id, kind)
) WITHOUT ROWID;
