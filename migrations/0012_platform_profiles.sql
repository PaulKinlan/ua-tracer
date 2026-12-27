-- Platform API availability and automation signs, counted per day and agent (platform-apis.ts).
-- The Worker also creates this table on first use, so a deploy needs no manual migration.
CREATE TABLE IF NOT EXISTS platform_profiles (
  day TEXT NOT NULL,
  agent TEXT NOT NULL,
  verified TEXT NOT NULL,
  apis TEXT NOT NULL,
  signals TEXT NOT NULL,
  visits INTEGER NOT NULL,
  example_trace TEXT,
  PRIMARY KEY (day, agent, verified, apis, signals)
) WITHOUT ROWID;
