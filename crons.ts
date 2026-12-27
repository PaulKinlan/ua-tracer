// Hourly scheduled maintenance pass on Cloudflare Workers Cron Triggers:
// repairs settled trace stats, prunes expired unsolicited & security probes,
// records run evidence in D1, and drives /api/health's `repair` status.

import {
  type BackfillResult,
  DEFAULT_SETTLE_MS,
  maxHitRowid,
  runBackfill,
  runSweepStep,
  type SweepCursor,
} from "./backfill.ts";
import { runVerifiedBackfillStep } from "./backfill-verified.ts";
import { refreshBotRanges } from "./bot-verification.ts";
import {
  detectCapabilityChanges,
  dispatchChangeNotifications,
  type EmailSenderBinding,
  scanHistoricalChangesIfNeeded,
} from "./changes.ts";
import { runDatasetExport } from "./dataset.ts";
import { runRdnsVerification } from "./rdns.ts";
import { refreshDailyRollups } from "./reports.ts";
import { pruneExpiredSecurityProbes } from "./security-probes.ts";
import { refreshStatsSnapshots } from "./snapshots.ts";
import { runSpoofAlerts } from "./spoof-alerts.ts";
import { getRepairStatus, pruneExpiredProbes, setRepairStatus } from "./storage.ts";

export const REPAIR_CRON_NAME = "ua-tracer-snapshot-repair";
export const REPAIR_ENV_VAR = "UA_TRACER_CRON";
export const REPAIR_CRON_SCHEDULE = "0 * * * *";
/** Older than two missed hourly runs (150m) reports as stale. */
export const REPAIR_STALE_AFTER_MS = 150 * 60 * 1000;

/**
 * How long to wait before writing a run's status again when the first write fails. D1 refuses
 * every query for a while once it has used too much in a 10-second window, and without this the
 * run's own error could not be recorded.
 */
export const STATUS_RETRY_MS = 15_000;
const INCREMENTAL_STATE_ID = "incremental";

/** A completed run's start time and the hits rowid watermark read when it began. */
export interface RepairMark {
  at: number;
  hitRowid: number;
}

/** Stored in `repair_status` under id "incremental"; no migration needed. */
export interface IncrementalState {
  /** The last two successful runs, newest last. */
  marks: RepairMark[];
  /** When every trace had last been checked, by a full pass or a completed sweep round. */
  lastFullAt: number;
  /** Progress of the rolling full check; absent until the first sweep step. */
  sweep?: SweepCursor;
}

export async function getIncrementalState(db: D1Database): Promise<IncrementalState | null> {
  const row = await db
    .prepare("SELECT status_json FROM repair_status WHERE id = ?")
    .bind(INCREMENTAL_STATE_ID)
    .first<{ status_json: string }>();
  if (!row) return null;
  try {
    const parsed = JSON.parse(row.status_json) as IncrementalState;
    return Array.isArray(parsed.marks) && typeof parsed.lastFullAt === "number" ? parsed : null;
  } catch {
    return null;
  }
}

async function setIncrementalState(db: D1Database, state: IncrementalState): Promise<void> {
  await db
    .prepare(
      `INSERT INTO repair_status (id, status_json) VALUES (?, ?)
       ON CONFLICT(id) DO UPDATE SET status_json = excluded.status_json`,
    )
    .bind(INCREMENTAL_STATE_ID, JSON.stringify(state))
    .run();
}

/**
 * The window an incremental pass must cover, or null when this run must be full.
 *
 * It starts from the run BEFORE the previous one. A trace the previous run deferred (activity
 * inside its settle window) may have had its last hit just before that run began, so starting
 * at the previous run's watermark could miss it; the run before that is an hour older, well
 * past the 5-minute settle window. A failed run stores nothing, so the next window just widens.
 *
 * Only a database without that history gets a full pass. Older traces are rechecked by
 * `runSweepStep`, a slice an hour, because a full pass over a grown table overloads D1.
 */
export function incrementalWindow(
  state: IncrementalState | null,
  settleMs = DEFAULT_SETTLE_MS,
): { traceTs: number; hitRowid: number } | null {
  if (!state || state.marks.length < 2) return null;
  const [older, newer] = state.marks.slice(-2);
  // Two runs closer together than the settle window (a manual re-run) cannot guarantee cover.
  if (newer.at - older.at < 2 * settleMs) return null;
  return { traceTs: older.at - settleMs, hitRowid: older.hitRowid };
}

/**
 * The two marks to keep after a run. A run that starts within two settle windows of the previous
 * one replaces its mark, so the kept pair always spans enough time for an incremental window.
 */
export function nextMarks(
  marks: readonly RepairMark[],
  mark: RepairMark,
  settleMs = DEFAULT_SETTLE_MS,
): RepairMark[] {
  const last = marks.at(-1);
  const kept = last && mark.at - last.at < 2 * settleMs ? marks.slice(0, -1) : marks;
  return [...kept, mark].slice(-2);
}

export interface RepairStatus {
  ts: number;
  mode?: "full" | "incremental";
  durationMs: number;
  scanned: number;
  written: number;
  rebuilt: number;
  upgraded: number;
  aggregates: number;
  deferred: number;
  unsettled: number;
  prunedProbes?: number;
  prunedSecurityProbes?: number;
  rollupRows?: number;
  historicalChanges?: number;
  detectedChanges?: number;
  notifiedDeliveries?: number;
  spoofAlerts?: number;
  spoofDeliveries?: number;
  rdnsChecked?: number;
  rdnsRetagged?: number;
  datasetDaysExported?: number;
  /** Bot range feeds refreshed this run, and the ones whose fetch failed. */
  rangesRefreshed?: number;
  rangesFailed?: string[];
  verifiedBackfillScanned?: number;
  verifiedBackfillUpdated?: number;
  verifiedBackfillCompleted?: boolean;
  /** This run's step of the rolling full check. */
  sweepScanned?: number;
  sweepRebuilt?: number;
  sweepAggregates?: number;
  sweepError?: string;
  error?: string;
}

export interface RepairHealth {
  expected: boolean;
  stale: boolean;
  status: string;
  schedule: string;
  lastRun: number | null;
  ageMs: number | null;
  unsettled: number;
  error: string | null;
}

function bounded(value: unknown): string {
  return String((value as Error)?.message ?? value).slice(0, 200);
}

/** Run one step of the rolling full check, refresh the rollups it may have moved, save progress. */
async function runSweep(
  db: D1Database,
  state: IncrementalState,
  now: number,
  log: (line: string) => void,
): Promise<Partial<RepairStatus>> {
  try {
    const cursor = state.sweep ?? { beforeTs: null, afterUa: null };
    const { result, next } = await runSweepStep(db, cursor, { now: () => now, log });
    await refreshDailyRollups(db, now, {
      traceDays: result.touchedDays ?? [],
      securitySinceMs: now,
    });
    await setIncrementalState(db, {
      ...state,
      lastFullAt: next.beforeTs === null ? now : state.lastFullAt,
      sweep: next,
    });
    return {
      sweepScanned: result.scanned,
      sweepRebuilt: result.rebuilt,
      sweepAggregates: result.aggregates,
    };
  } catch (err) {
    log(`[cron] sweep step failed: ${bounded(err)}`);
    return { sweepError: bounded(err) };
  }
}

export async function runRepairPass(
  db: D1Database,
  opts: {
    backfill?: (db: D1Database) => Promise<BackfillResult>;
    now?: () => number;
    log?: (line: string) => void;
    email?: EmailSenderBinding;
    fetchImpl?: typeof fetch;
    dataBucket?: R2Bucket;
    /** Fetch for bot IP-range feeds; defaults to the global fetch. */
    rangeFetch?: typeof fetch;
    sleep?: (ms: number) => Promise<void>;
  } = {},
): Promise<RepairStatus> {
  const now = opts.now ?? (() => Date.now());
  const log = opts.log ?? ((line: string) => console.log(line));
  const started = performance.now();
  const runStart = now();
  let status: RepairStatus;
  try {
    const [state, hitRowid] = await Promise.all([getIncrementalState(db), maxHitRowid(db)]);
    // An injected backfill (tests, tools) always runs as a full pass.
    const since = opts.backfill ? null : incrementalWindow(state);
    const result = opts.backfill
      ? await opts.backfill(db)
      : await runBackfill(db, { now, log, ...(since ? { since } : {}) });
    const tsNow = now();
    // Refresh bot CIDRs first so cron-time backfill & rDNS steps see up-to-date ranges in D1.
    const ranges = await refreshBotRanges(db, { fetch: opts.rangeFetch, now: () => tsNow });
    const verifiedBackfill = await runVerifiedBackfillStep(db, { now: tsNow, log });
    // Before rollups and snapshots, so reverse-DNS verdicts land in this run's aggregates.
    const rdns = await runRdnsVerification(db, { now: tsNow, fetchImpl: opts.fetchImpl, log });
    // Re-tagged traces can be up to two days old: refresh those days' rollups too.
    const rdnsDays =
      rdns.retagged > 0
        ? [0, 1, 2].map((d) => new Date(tsNow - d * 86_400_000).toISOString().slice(0, 10))
        : [];
    const rollups = since
      ? await refreshDailyRollups(db, tsNow, {
          traceDays: [
            ...new Set([
              ...(result.touchedDays ?? []),
              ...verifiedBackfill.touchedDays,
              ...rdnsDays,
            ]),
          ].sort(),
          securitySinceMs: since.traceTs,
        })
      : await refreshDailyRollups(db, tsNow);
    if (verifiedBackfill.updated > 0 || rdns.retagged > 0) {
      try {
        await db
          .prepare(
            "DELETE FROM stats_snapshots WHERE key IN ('capability-matrix:v2', 'robots-scorecard')",
          )
          .run();
      } catch {
        // Best-effort cache invalidation; snapshots also expire after 1 hour.
      }
    }
    try {
      await refreshStatsSnapshots(db, tsNow);
    } catch (err) {
      log(`[cron] stats snapshot refresh failed: ${bounded(err)}`);
    }
    const prunedProbes = await pruneExpiredProbes(db, tsNow);
    const prunedSecurityProbes = await pruneExpiredSecurityProbes(db, tsNow);
    const historical = await scanHistoricalChangesIfNeeded(db, tsNow);
    const detected = await detectCapabilityChanges(db, { now: tsNow });
    const dispatched = await dispatchChangeNotifications(db, {
      now: tsNow,
      email: opts.email,
      fetchImpl: opts.fetchImpl,
    });
    const spoof = await runSpoofAlerts(db, {
      now: tsNow,
      email: opts.email,
      fetchImpl: opts.fetchImpl,
      log,
    });
    const dataset = await runDatasetExport(db, opts.dataBucket, { now: tsNow, log });
    const mark = { at: runStart, hitRowid };
    const nextState: IncrementalState = {
      marks: nextMarks(state?.marks ?? [], mark),
      lastFullAt: since ? (state?.lastFullAt ?? runStart) : runStart,
      ...(since && state?.sweep ? { sweep: state.sweep } : {}),
    };
    await setIncrementalState(db, nextState);
    // Last, and after this run's progress is saved: a failed step is retried next hour and
    // cannot hold up the hourly work.
    const sweep = since ? await runSweep(db, nextState, runStart, log) : {};
    status = {
      ts: tsNow,
      mode: since ? "incremental" : "full",
      durationMs: Math.round(performance.now() - started),
      scanned: result.scanned,
      written: result.written,
      rebuilt: result.rebuilt,
      upgraded: result.upgraded,
      aggregates: result.aggregates,
      deferred: result.deferred,
      unsettled: result.unsettled,
      prunedProbes,
      prunedSecurityProbes,
      rollupRows: rollups.traceRollupRows + rollups.securityRollupRows,
      historicalChanges: historical.inserted,
      detectedChanges: detected.inserted,
      notifiedDeliveries: dispatched.emailsSent + dispatched.webhooksSent,
      spoofAlerts: spoof.detected,
      spoofDeliveries: spoof.delivered,
      rdnsChecked: rdns.checked,
      rdnsRetagged: rdns.retagged,
      datasetDaysExported: dataset.exported.length,
      rangesRefreshed: ranges.refreshed,
      rangesFailed: ranges.failed,
      verifiedBackfillScanned: verifiedBackfill.scanned,
      verifiedBackfillUpdated: verifiedBackfill.updated,
      verifiedBackfillCompleted: verifiedBackfill.completed,
      ...sweep,
    };
  } catch (err) {
    status = {
      ts: now(),
      durationMs: Math.round(performance.now() - started),
      scanned: 0,
      written: 0,
      rebuilt: 0,
      upgraded: 0,
      aggregates: 0,
      deferred: 0,
      unsettled: 0,
      error: bounded(err),
    };
  }
  log(
    `[cron] ${status.mode ?? "full"} snapshot repair ${status.error ? "failed" : "finished"}: ` +
      `${status.scanned} scanned, ${status.written} written, ${status.rebuilt} rebuilt, ` +
      `${status.unsettled} unsettled, ${status.durationMs}ms` +
      (status.rangesFailed?.length
        ? `, bot range refresh failed: ${status.rangesFailed.join(", ")}`
        : "") +
      (status.error ? `, error: ${status.error}` : ""),
  );
  try {
    await setRepairStatus(db, status);
  } catch (err) {
    log(`[cron] status write failed, retrying: ${bounded(err)}`);
    await (opts.sleep ?? ((ms: number) => new Promise<void>((done) => setTimeout(done, ms))))(
      STATUS_RETRY_MS,
    );
    await setRepairStatus(db, status);
  }
  return status;
}

export async function repairHealth(
  db: D1Database,
  opts: { now?: () => number; env?: { UA_TRACER_CRON?: string } } = {},
): Promise<RepairHealth> {
  const now = (opts.now ?? (() => Date.now()))();
  const expected = opts.env?.UA_TRACER_CRON === "1";
  const base = {
    expected,
    schedule: REPAIR_CRON_SCHEDULE,
    lastRun: null as number | null,
    ageMs: null as number | null,
    unsettled: 0,
    error: null as string | null,
  };
  let status: RepairStatus | null = null;
  try {
    status = await getRepairStatus<RepairStatus>(db);
  } catch (err) {
    return { ...base, stale: expected, status: "unreadable", error: bounded(err) };
  }
  if (!status) {
    return { ...base, stale: expected, status: "never-ran" };
  }
  const ageMs = Math.max(0, now - status.ts);
  const stale = expected && ageMs > REPAIR_STALE_AFTER_MS;
  return {
    expected,
    stale,
    status: status.error ? "error" : stale ? "stale" : "ok",
    schedule: REPAIR_CRON_SCHEDULE,
    lastRun: status.ts,
    ageMs,
    unsettled: status.unsettled,
    error: status.error ? bounded(status.error) : null,
  };
}

export interface CronRunOutcome {
  ran: boolean;
  reason: string;
  status?: RepairStatus;
}

/**
 * Entrypoint invoked by Cloudflare Workers `scheduled()` handler.
 * Gated on `UA_TRACER_CRON === "1"` so non-production workers skip scheduled runs.
 */
export async function handleScheduledRepair(
  env: { DB: D1Database; UA_TRACER_CRON?: string; EMAIL?: EmailSenderBinding; DATA?: R2Bucket },
  opts: {
    backfill?: (db: D1Database) => Promise<BackfillResult>;
    now?: () => number;
    log?: (line: string) => void;
    email?: EmailSenderBinding;
    fetchImpl?: typeof fetch;
    sleep?: (ms: number) => Promise<void>;
  } = {},
): Promise<CronRunOutcome> {
  if (env.UA_TRACER_CRON !== "1") {
    return {
      ran: false,
      reason: `${REPAIR_ENV_VAR} is not 1 in this context (Production only)`,
    };
  }
  const status = await runRepairPass(env.DB, {
    ...opts,
    email: opts.email ?? env.EMAIL,
    dataBucket: env.DATA,
  });
  if (status.error || status.unsettled > 0) {
    throw new Error(
      `snapshot repair left ${status.unsettled} unsettled trace(s)${
        status.error ? `: ${status.error}` : ""
      }`,
    );
  }
  return { ran: true, reason: "ok", status };
}
