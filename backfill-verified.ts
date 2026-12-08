// One-off backfill: recompute the IP-range `verified` classification for every
// existing trace and write it back onto `traces`. Idempotent — safe to re-run.
//
// The stored `ip` may only decide a verdict when the client could not have written
// it (see `storedIpSource`):
//  - traces written on Cloudflare Workers record `ipSource` explicitly ("peer" | "claimed" | "unknown");
//  - legacy Deno-migrated traces have `ipSource === undefined`, so provenance is inferred from
//    the stored forwarding headers (`x-forwarded-for` / `x-real-ip`) and re-tagged `unverifiable`
//    when claimed or unknown (ua-tracer-4c9).
import { type BotVerification, botPublishesRanges, classifyBot } from "./bot-verification.ts";
import { isRdnsBotName } from "./rdns.ts";
import { type IpSource, type TraceRecord, traceRecordFromRow } from "./storage.ts";

export interface BackfillVerifiedResult {
  scanned: number;
  updated: number;
  unsettled: number;
  unprovenanced: number;
  withheldVerified: number;
  tally: Record<string, number>;
}

function sameAddress(a: string, b: string): boolean {
  const norm = (v: string) => v.trim().replace(/^::ffff:/i, "");
  return norm(a) === norm(b);
}

/**
 * Determine the provenance of a stored trace's IP address.
 * Explicit `ipSource` (set by Cloudflare Workers where Cloudflare also populates proxy headers)
 * takes precedence; legacy traces without `ipSource` fall back to header comparison.
 */
export function storedIpSource(
  t: Pick<TraceRecord, "ip" | "ipSource"> & { headers?: Record<string, string> },
): IpSource {
  if (t.ipSource === "peer" || t.ipSource === "claimed" || t.ipSource === "unknown") {
    return t.ipSource;
  }
  const ip = (t.ip ?? "").trim();
  if (!ip || ip === "unknown") return "unknown";
  const headers = t.headers ?? {};
  if (Object.keys(headers).length === 0) return "unknown";
  const claims = [(headers["x-forwarded-for"] ?? "").split(",")[0], headers["x-real-ip"] ?? ""]
    .map((v) => v.trim())
    .filter((v) => v.length > 0);
  return claims.some((claim) => sameAddress(claim, ip)) ? "claimed" : "peer";
}

export interface BackfillVerifiedOptions {
  warn?: (message: string) => void;
  log?: (message: string) => void;
}

const PAGE_SIZE = 250;

export async function runBackfillVerified(
  db: D1Database,
  options: BackfillVerifiedOptions = {},
): Promise<BackfillVerifiedResult> {
  const log = options.log ?? ((line: string) => console.log(line));
  let scanned = 0;
  let updated = 0;
  let unprovenanced = 0;
  let withheldVerified = 0;
  const tally = new Map<string, number>();

  log("backfill-verified: scanning traces…");
  let cursorTs: number | null = null;
  let cursorId = "";

  for (;;) {
    const page: D1Result<Parameters<typeof traceRecordFromRow>[0]> =
      cursorTs === null
        ? await db
            .prepare(
              `SELECT id, ts, ua, ip, ip_source, method, headers_json, secret, verified_json,
                asn, as_org, country, colo, http_protocol, tls_version, tls_cipher, rtt_ms
         FROM traces ORDER BY ts DESC, id ASC LIMIT ?`,
            )
            .bind(PAGE_SIZE)
            .all<Parameters<typeof traceRecordFromRow>[0]>()
        : await db
            .prepare(
              `SELECT id, ts, ua, ip, ip_source, method, headers_json, secret, verified_json,
                asn, as_org, country, colo, http_protocol, tls_version, tls_cipher, rtt_ms
         FROM traces
         WHERE (ts < ?) OR (ts = ? AND id > ?)
         ORDER BY ts DESC, id ASC LIMIT ?`,
            )
            .bind(cursorTs, cursorTs, cursorId, PAGE_SIZE)
            .all<Parameters<typeof traceRecordFromRow>[0]>();

    if (page.results.length === 0) break;

    const updates: D1PreparedStatement[] = [];
    for (const row of page.results) {
      scanned++;
      const t = traceRecordFromRow(row);
      if (!t.id || typeof t.ts !== "number") continue;

      const source = storedIpSource(t);
      const classified: BotVerification | null = await classifyBot(t.ip ?? "", t.ua ?? "", { db });
      let result = classified;
      if (classified && source !== "peer") {
        unprovenanced++;
        if (classified.status === "verified") withheldVerified++;
        // Range and reverse-DNS checks both judge the address, so an untrusted one gets neither.
        if (botPublishesRanges(classified.bot) || isRdnsBotName(classified.bot)) {
          result = {
            bot: classified.bot,
            status: "unverifiable",
            note:
              source === "unknown"
                ? `no client address was recorded for this trace, so ${classified.bot} could not be checked against it`
                : `the recorded client address came from a forwarding header, which the client writes, so ${classified.bot} was not checked against it`,
          };
        }
      }
      const label = result ? `${result.status} ${result.bot}` : "(not a bot)";
      tally.set(label, (tally.get(label) ?? 0) + 1);

      updates.push(
        db
          .prepare(
            "UPDATE traces SET verified_json = ?, bot_name = ?, verified_status = ? WHERE id = ?",
          )
          .bind(
            result ? JSON.stringify(result) : null,
            result?.bot ?? null,
            result?.status ?? null,
            t.id,
          ),
      );
      updated++;
      if (scanned % 250 === 0) {
        log(`  …${scanned} scanned, ${updated} updated`);
      }
    }

    if (updates.length > 0) {
      await db.batch(updates);
    }

    const last = page.results[page.results.length - 1];
    cursorTs = Number(last.ts);
    cursorId = last.id;
    if (page.results.length < PAGE_SIZE) break;
  }

  log(`backfill-verified: done. ${scanned} traces scanned, ${updated} updated.`);
  log("classification breakdown:");
  for (const [k, n] of [...tally.entries()].sort((a, b) => b[1] - a[1])) {
    log(`  ${n.toString().padStart(5)}  ${k}`);
  }
  if (unprovenanced > 0) {
    log(
      `backfill-verified: ${unprovenanced} claimed-bot trace(s) had no trusted peer address; ` +
        `${withheldVerified} would have been classified "verified" and were withheld.`,
    );
  }

  return {
    scanned,
    updated,
    unsettled: 0,
    unprovenanced,
    withheldVerified,
    tally: Object.fromEntries(tally),
  };
}

export const VERIFICATION_BACKFILL_VERSION = "v2-2026-12-anthropic-seznam-rdns";
export const VERIFIED_BACKFILL_STATE_ID = "verified_backfill";
export const VERIFIED_BACKFILL_BATCH_LIMIT = 10_000;
const VERIFIED_BACKFILL_MAX_RETRIES = 24;

export interface VerifiedBackfillState {
  version: string;
  completed: boolean;
  cursorTs: number | null;
  cursorId: string;
  scanned: number;
  updated: number;
  attempts: number;
  hadUnavailable?: boolean;
  startedAt: number;
  completedAt?: number;
}

export interface VerifiedBackfillStepResult {
  active: boolean;
  completed: boolean;
  scanned: number;
  updated: number;
  skippedUnavailable: number;
  touchedDays: string[];
  state: VerifiedBackfillState;
}

export async function getVerifiedBackfillState(
  db: D1Database,
): Promise<VerifiedBackfillState | null> {
  const row = await db
    .prepare("SELECT status_json FROM repair_status WHERE id = ?")
    .bind(VERIFIED_BACKFILL_STATE_ID)
    .first<{ status_json: string }>();
  if (!row) return null;
  try {
    const parsed = JSON.parse(row.status_json) as VerifiedBackfillState;
    if (
      typeof parsed.version !== "string" ||
      typeof parsed.completed !== "boolean" ||
      typeof parsed.cursorId !== "string" ||
      typeof parsed.scanned !== "number" ||
      typeof parsed.updated !== "number"
    ) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

async function setVerifiedBackfillState(
  db: D1Database,
  state: VerifiedBackfillState,
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO repair_status (id, status_json) VALUES (?, ?)
       ON CONFLICT(id) DO UPDATE SET status_json = excluded.status_json`,
    )
    .bind(VERIFIED_BACKFILL_STATE_ID, JSON.stringify(state))
    .run();
}

type VerifiedStepRow = Parameters<typeof traceRecordFromRow>[0] & {
  bot_name: string | null;
  verified_status: string | null;
};

/**
 * Resumable cron step: re-verifies up to `batchLimit` historical traces whenever
 * `VERIFICATION_BACKFILL_VERSION` advances (e.g. new CIDR feeds or supplemental ranges).
 * Reads only cached D1 `bot_ranges` so a cron pass never blocks per row or overwrites valid
 * historical verdicts when a feed or rDNS cache entry is temporarily absent.
 */
export async function runVerifiedBackfillStep(
  db: D1Database,
  opts: {
    version?: string;
    now?: number;
    batchLimit?: number;
    pageSize?: number;
    fetch?: typeof fetch;
    log?: (line: string) => void;
  } = {},
): Promise<VerifiedBackfillStepResult> {
  const version = opts.version ?? VERIFICATION_BACKFILL_VERSION;
  const now = opts.now ?? Date.now();
  const batchLimit = Math.max(1, opts.batchLimit ?? VERIFIED_BACKFILL_BATCH_LIMIT);
  const pageSize = Math.max(1, Math.min(PAGE_SIZE, opts.pageSize ?? PAGE_SIZE));
  const log = opts.log ?? ((line: string) => console.log(line));

  const existing = await getVerifiedBackfillState(db);
  if (existing && existing.version === version && existing.completed) {
    return {
      active: false,
      completed: true,
      scanned: 0,
      updated: 0,
      skippedUnavailable: 0,
      touchedDays: [],
      state: existing,
    };
  }

  const baseState: VerifiedBackfillState =
    existing && existing.version === version
      ? existing
      : {
          version,
          completed: false,
          cursorTs: null,
          cursorId: "",
          scanned: 0,
          updated: 0,
          attempts: 0,
          hadUnavailable: false,
          startedAt: now,
        };

  const noInlineFetch: typeof fetch = () =>
    Promise.reject(new Error("cron backfill uses D1 cached bot_ranges only"));
  const rangeFetch = opts.fetch ?? noInlineFetch;

  let cursorTs = baseState.cursorTs;
  let cursorId = baseState.cursorId;
  let hadUnavailable = Boolean(baseState.hadUnavailable);
  let scannedInRun = 0;
  let updatedInRun = 0;
  let skippedUnavailable = 0;
  let reachedEnd = false;
  const touchedDays = new Set<string>();

  const cols =
    "id, ts, ua, ip, ip_source, method, headers_json, secret, verified_json, bot_name, verified_status, asn, as_org, country, colo, http_protocol, tls_version, rtt_ms";

  while (scannedInRun < batchLimit) {
    const take = Math.min(pageSize, batchLimit - scannedInRun);
    const page =
      cursorTs === null
        ? await db
            .prepare(`SELECT ${cols} FROM traces ORDER BY ts DESC, id ASC LIMIT ?`)
            .bind(take)
            .all<VerifiedStepRow>()
        : await db
            .prepare(
              `SELECT ${cols} FROM traces
               WHERE (ts < ?) OR (ts = ? AND id > ?)
               ORDER BY ts DESC, id ASC LIMIT ?`,
            )
            .bind(cursorTs, cursorTs, cursorId, take)
            .all<VerifiedStepRow>();

    const rows = page.results ?? [];
    if (rows.length === 0) {
      reachedEnd = true;
      break;
    }

    const updates: D1PreparedStatement[] = [];
    for (const row of rows) {
      scannedInRun++;
      const t = traceRecordFromRow(row);
      if (!t.id || typeof t.ts !== "number") continue;

      const source = storedIpSource(t);
      const classified = await classifyBot(t.ip ?? "", t.ua ?? "", {
        db,
        now: () => now,
        fetch: rangeFetch,
      });

      let result: BotVerification | null = classified;
      if (classified && source !== "peer") {
        if (botPublishesRanges(classified.bot) || isRdnsBotName(classified.bot)) {
          result = {
            bot: classified.bot,
            status: "unverifiable",
            note:
              source === "unknown"
                ? `no client address was recorded for this trace, so ${classified.bot} could not be checked against it`
                : `the recorded client address came from a forwarding header, which the client writes, so ${classified.bot} was not checked against it`,
          };
        }
      } else if (classified && source === "peer") {
        // Guard 1: never downgrade existing verdicts when a CIDR feed was absent/unfetched.
        if (
          botPublishesRanges(classified.bot) &&
          classified.status === "unverifiable" &&
          classified.note.includes("temporarily unavailable")
        ) {
          skippedUnavailable++;
          hadUnavailable = true;
          continue;
        }
        // Guard 2: preserve already-decided FCrDNS verdicts even if rdns_results expired.
        if (
          isRdnsBotName(classified.bot) &&
          classified.status === "unverifiable" &&
          row.bot_name === classified.bot &&
          (row.verified_status === "verified" || row.verified_status === "unverified")
        ) {
          continue;
        }
      }

      const nextJson = result ? JSON.stringify(result) : null;
      const nextBot = result?.bot ?? null;
      const nextStatus = result?.status ?? null;
      const prevJson = row.verified_json ?? null;
      const prevBot = row.bot_name ?? null;
      const prevStatus = row.verified_status ?? null;

      if (nextJson !== prevJson || nextBot !== prevBot || nextStatus !== prevStatus) {
        updates.push(
          db
            .prepare(
              "UPDATE traces SET verified_json = ?, bot_name = ?, verified_status = ? WHERE id = ?",
            )
            .bind(nextJson, nextBot, nextStatus, t.id),
        );
        updatedInRun++;
        touchedDays.add(new Date(t.ts).toISOString().slice(0, 10));
      }
    }

    if (updates.length > 0) {
      await db.batch(updates);
    }

    const last = rows[rows.length - 1];
    cursorTs = Number(last.ts);
    cursorId = last.id;
    if (rows.length < take) {
      reachedEnd = true;
      break;
    }
  }

  let nextState: VerifiedBackfillState;
  if (reachedEnd) {
    if (!hadUnavailable || baseState.attempts + 1 >= VERIFIED_BACKFILL_MAX_RETRIES) {
      nextState = {
        ...baseState,
        completed: true,
        cursorTs: null,
        cursorId: "",
        scanned: baseState.scanned + scannedInRun,
        updated: baseState.updated + updatedInRun,
        hadUnavailable: false,
        completedAt: now,
      };
    } else {
      nextState = {
        ...baseState,
        completed: false,
        cursorTs: null,
        cursorId: "",
        scanned: baseState.scanned + scannedInRun,
        updated: baseState.updated + updatedInRun,
        attempts: baseState.attempts + 1,
        hadUnavailable: false,
      };
    }
  } else {
    nextState = {
      ...baseState,
      completed: false,
      cursorTs,
      cursorId,
      scanned: baseState.scanned + scannedInRun,
      updated: baseState.updated + updatedInRun,
      hadUnavailable,
    };
  }

  await setVerifiedBackfillState(db, nextState);
  if (scannedInRun > 0) {
    log(
      `[cron] verified backfill (${version}): scanned ${scannedInRun}, updated ${updatedInRun}, ` +
        `skippedUnavailable=${skippedUnavailable}, completed=${nextState.completed}`,
    );
  }

  return {
    active: true,
    completed: nextState.completed,
    scanned: scannedInRun,
    updated: updatedInRun,
    skippedUnavailable,
    touchedDays: [...touchedDays].sort(),
    state: nextState,
  };
}
