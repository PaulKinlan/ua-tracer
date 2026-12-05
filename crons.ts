// Hourly scheduled maintenance pass on Cloudflare Workers Cron Triggers:
// repairs settled trace stats, prunes expired unsolicited & security probes,
// records run evidence in D1, and drives /api/health's `repair` status.
import { refreshBotRanges } from "./bot-verification.ts";
import { refreshStatsSnapshots } from "./snapshots.ts";
import { type BackfillResult, runBackfill } from "./backfill.ts";
import {
  detectCapabilityChanges,
  dispatchChangeNotifications,
  type EmailSenderBinding,
  scanHistoricalChangesIfNeeded,
} from "./changes.ts";
import { refreshDailyRollups } from "./reports.ts";
import { pruneExpiredSecurityProbes } from "./security-probes.ts";
import { getRepairStatus, pruneExpiredProbes, setRepairStatus } from "./storage.ts";

export const REPAIR_CRON_NAME = "ua-tracer-snapshot-repair";
export const REPAIR_ENV_VAR = "UA_TRACER_CRON";
export const REPAIR_CRON_SCHEDULE = "0 * * * *";
/** Older than two missed hourly runs (150m) reports as stale. */
export const REPAIR_STALE_AFTER_MS = 150 * 60 * 1000;

export interface RepairStatus {
  ts: number;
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
  /** Bot range feeds refreshed this run, and the ones whose fetch failed. */
  rangesRefreshed?: number;
  rangesFailed?: string[];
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

export async function runRepairPass(
  db: D1Database,
  opts: {
    backfill?: (db: D1Database) => Promise<BackfillResult>;
    now?: () => number;
    log?: (line: string) => void;
    email?: EmailSenderBinding;
    fetchImpl?: typeof fetch;
    /** Fetch for bot IP-range feeds; defaults to the global fetch. */
    rangeFetch?: typeof fetch;
  } = {},
): Promise<RepairStatus> {
  const now = opts.now ?? (() => Date.now());
  const log = opts.log ?? ((line: string) => console.log(line));
  const started = performance.now();
  let status: RepairStatus;
  try {
    const result = await (opts.backfill ?? ((d: D1Database) => runBackfill(d)))(db);
    const tsNow = now();
    const rollups = await refreshDailyRollups(db, tsNow);
    try {
      await refreshStatsSnapshots(db, tsNow);
    } catch (err) {
      log(`[cron] stats snapshot refresh failed: ${bounded(err)}`);
    }
    // Kept off the request path: a failed feed only leaves the stored ranges to age out.
    const ranges = await refreshBotRanges(db, { fetch: opts.rangeFetch, now: () => tsNow });
    const prunedProbes = await pruneExpiredProbes(db, tsNow);
    const prunedSecurityProbes = await pruneExpiredSecurityProbes(db, tsNow);
    const historical = await scanHistoricalChangesIfNeeded(db, tsNow);
    const detected = await detectCapabilityChanges(db, { now: tsNow });
    const dispatched = await dispatchChangeNotifications(db, {
      now: tsNow,
      email: opts.email,
      fetchImpl: opts.fetchImpl,
    });
    status = {
      ts: tsNow,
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
      rangesRefreshed: ranges.refreshed,
      rangesFailed: ranges.failed,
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
  await setRepairStatus(db, status);
  log(
    `[cron] snapshot repair ${status.error ? "failed" : "finished"}: ` +
      `${status.scanned} scanned, ${status.written} written, ${status.rebuilt} rebuilt, ` +
      `${status.unsettled} unsettled, ${status.durationMs}ms` +
      (status.rangesFailed?.length
        ? `, bot range refresh failed: ${status.rangesFailed.join(", ")}`
        : "") +
      (status.error ? `, error: ${status.error}` : ""),
  );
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
  env: { DB: D1Database; UA_TRACER_CRON?: string; EMAIL?: EmailSenderBinding },
  opts: {
    backfill?: (db: D1Database) => Promise<BackfillResult>;
    now?: () => number;
    log?: (line: string) => void;
    email?: EmailSenderBinding;
    fetchImpl?: typeof fetch;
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
