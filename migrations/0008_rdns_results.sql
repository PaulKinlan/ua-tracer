-- Forward-confirmed reverse-DNS verdicts (rdns.ts). The Worker also creates this table on first use,
-- so a deploy needs no manual migration.
CREATE TABLE IF NOT EXISTS rdns_results (
  ip TEXT NOT NULL,
  bot TEXT NOT NULL,
  status TEXT NOT NULL,
  hostname TEXT,
  note TEXT NOT NULL,
  checked_at INTEGER NOT NULL,
  PRIMARY KEY (ip, bot)
);
