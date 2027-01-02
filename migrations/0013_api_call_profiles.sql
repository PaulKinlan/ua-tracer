-- Page APIs that visitors' scripts call, counted per day and agent (api-calls.ts).
-- The Worker also creates this table on first use, so a deploy needs no manual migration.
CREATE TABLE IF NOT EXISTS api_call_profiles (
  day TEXT NOT NULL,
  agent TEXT NOT NULL,
  verified TEXT NOT NULL,
  calls TEXT NOT NULL,
  visits INTEGER NOT NULL,
  example_trace TEXT,
  PRIMARY KEY (day, agent, verified, calls)
) WITHOUT ROWID;
