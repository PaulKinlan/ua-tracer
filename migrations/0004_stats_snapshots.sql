-- Precomputed aggregate snapshots (UA leaderboard, trace total, security summaries).
-- Each read is one row instead of a full scan; the hourly cron warms them and readers refresh
-- a snapshot in place once it is older than its max age.
CREATE TABLE IF NOT EXISTS stats_snapshots (
  key TEXT PRIMARY KEY,
  json TEXT NOT NULL,
  computed_at INTEGER NOT NULL
);
