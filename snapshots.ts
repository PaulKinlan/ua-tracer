// Precomputed aggregate snapshots stored in D1 (`stats_snapshots`).
//
// Aggregates shared by every visitor (the UA leaderboard, the total trace count, security
// probe summaries) used to be recomputed with full-table scans on every page view. They are now
// read as a single row and recomputed at most once per `SNAPSHOT_MAX_AGE_MS`, either by the
// hourly cron (`refreshStatsSnapshots`) or by the first reader that finds the snapshot stale.
// The table is created on first write if the D1 migration has not been applied.

import {
  computeFamilyBaselines,
  type FamilyBaselines,
  type TimeWindow,
  windowToSinceMs,
} from "./reports.ts";
import { type SecurityProbeSummary, securityProbeSummary } from "./security-probes.ts";
import { uaAggregate } from "./storage.ts";

/** How stale a snapshot may be before a reader recomputes it. */
export const SNAPSHOT_MAX_AGE_MS = 5 * 60 * 1000;

/** The UA leaderboard snapshot keeps only the busiest user agents, so the row stays small. */
export const UA_LEADERBOARD_LIMIT = 1000;

/**
 * Return the snapshot stored under `key` if it is younger than `maxAgeMs`; otherwise compute it,
 * store it, and return the fresh value. A failed snapshot read or write never fails the caller.
 */
export async function readThroughSnapshot<T>(
  db: D1Database,
  key: string,
  compute: () => Promise<T>,
  opts: { maxAgeMs?: number; now?: number } = {},
): Promise<T> {
  const now = opts.now ?? Date.now();
  const maxAgeMs = opts.maxAgeMs ?? SNAPSHOT_MAX_AGE_MS;
  try {
    const row = await db
      .prepare("SELECT json, computed_at FROM stats_snapshots WHERE key = ?")
      .bind(key)
      .first<{ json: string; computed_at: number }>();
    if (row) {
      const previous = JSON.parse(row.json) as T;
      if (now - Number(row.computed_at) < maxAgeMs) return previous;
      // Stale: claim the refresh by moving computed_at forward only if no other reader has.
      // Readers that lose the claim (or arrive while it runs) keep serving the previous value,
      // so a stale snapshot triggers one recomputation rather than a burst of full scans.
      const claim = await db
        .prepare("UPDATE stats_snapshots SET computed_at = ? WHERE key = ? AND computed_at = ?")
        .bind(now, key, row.computed_at)
        .run();
      if (Number(claim.meta?.changes ?? 0) !== 1) return previous;
    }
  } catch {
    // Missing table or bad JSON: fall through to a live computation.
  }
  return await writeSnapshot(db, key, compute, now);
}

/**
 * Same DDL as `migrations/0004_stats_snapshots.sql`. The Worker creates the table itself the first
 * time a write finds it missing, so a deploy needs no manual `wrangler d1 migrations apply`.
 */
const CREATE_STATS_SNAPSHOTS_SQL = `CREATE TABLE IF NOT EXISTS stats_snapshots (
  key TEXT PRIMARY KEY,
  json TEXT NOT NULL,
  computed_at INTEGER NOT NULL
)`;

async function upsertSnapshot(db: D1Database, key: string, json: string, now: number) {
  await db
    .prepare(
      `INSERT INTO stats_snapshots (key, json, computed_at) VALUES (?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET json = excluded.json, computed_at = excluded.computed_at`,
    )
    .bind(key, json, now)
    .run();
}

async function writeSnapshot<T>(
  db: D1Database,
  key: string,
  compute: () => Promise<T>,
  now: number,
): Promise<T> {
  const value = await compute();
  const json = JSON.stringify(value);
  try {
    await upsertSnapshot(db, key, json, now);
  } catch (err) {
    if (!/no such table/i.test(String(err))) return value; // Snapshot writes are best-effort.
    try {
      await db.prepare(CREATE_STATS_SNAPSHOTS_SQL).run();
      await upsertSnapshot(db, key, json, now);
    } catch {
      // Still best-effort: readers fall back to live queries.
    }
  }
  return value;
}

export interface UaLeaderboard {
  /** The busiest user agents, by trace count, at most `UA_LEADERBOARD_LIMIT`. */
  entries: [string, { count: number; jsRan: number }][];
  /** Total traces across every user agent, not just the listed ones. */
  total: number;
  /** Number of distinct user agents, not just the listed ones. */
  distinct: number;
  /** Traces that ran JS across every user agent, not just the listed ones. */
  jsRanTotal: number;
}

async function computeUaLeaderboard(db: D1Database): Promise<UaLeaderboard> {
  const { entries, total } = await uaAggregate(db);
  let jsRanTotal = 0;
  for (const [, g] of entries) jsRanTotal += g.jsRan;
  return {
    entries: entries.slice(0, UA_LEADERBOARD_LIMIT),
    total,
    distinct: entries.length,
    jsRanTotal,
  };
}

/** The unfiltered UA leaderboard, from the snapshot. */
export function uaLeaderboard(db: D1Database, opts: { now?: number } = {}): Promise<UaLeaderboard> {
  return readThroughSnapshot(db, "ua-leaderboard", () => computeUaLeaderboard(db), opts);
}

async function computeTracesTotal(db: D1Database): Promise<number> {
  const row = await db.prepare("SELECT COUNT(*) AS c FROM traces").first<{ c: number }>();
  return Number(row?.c ?? 0);
}

/** `SELECT COUNT(*) FROM traces`, from the snapshot. */
export function tracesTotal(db: D1Database, opts: { now?: number } = {}): Promise<number> {
  return readThroughSnapshot(db, "traces-total", () => computeTracesTotal(db), opts);
}

/**
 * `securityProbeSummary` for a named window, from the snapshot. `"all"` means no `sinceMs`
 * (every unexpired probe), as `/traces` shows.
 */
export function securityProbeSummarySnapshot(
  db: D1Database,
  win: TimeWindow,
  opts: { now?: number } = {},
): Promise<SecurityProbeSummary> {
  const now = opts.now ?? Date.now();
  return readThroughSnapshot(
    db,
    `security-summary:${win}`,
    () => securityProbeSummary(db, { sinceMs: windowToSinceMs(win, now), now }),
    { now },
  );
}

/**
 * Per-family "compared with typical" totals for `/trace/{id}`, from the snapshot, so a trace view
 * no longer scans the latest 3,000 traces.
 */
export function familyBaselinesSnapshot(
  db: D1Database,
  opts: { now?: number } = {},
): Promise<FamilyBaselines> {
  return readThroughSnapshot(db, "family-baselines", () => computeFamilyBaselines(db), opts);
}

const SUMMARY_WINDOWS: TimeWindow[] = ["24h", "7d", "30d", "all"];

/** Recompute every snapshot; run by the hourly cron so readers usually find a warm row. */
export async function refreshStatsSnapshots(db: D1Database, now = Date.now()): Promise<number> {
  const jobs: Promise<unknown>[] = [
    writeSnapshot(db, "ua-leaderboard", () => computeUaLeaderboard(db), now),
    writeSnapshot(db, "traces-total", () => computeTracesTotal(db), now),
    writeSnapshot(db, "family-baselines", () => computeFamilyBaselines(db), now),
    ...SUMMARY_WINDOWS.map((win) =>
      writeSnapshot(
        db,
        `security-summary:${win}`,
        () => securityProbeSummary(db, { sinceMs: windowToSinceMs(win, now), now }),
        now,
      ),
    ),
  ];
  await Promise.all(jobs);
  return jobs.length;
}
