-- robots.txt compliance scorecard (robots-scorecard.ts) counts robots.txt requests per user agent.
-- The Worker also creates this index itself on first use, so a deploy needs no manual migration.
CREATE INDEX IF NOT EXISTS idx_probes_path_ts ON probes (path, ts DESC);
