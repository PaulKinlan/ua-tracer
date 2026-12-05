// Backfill / REPAIR pass over the denormalised trace stats and UA aggregates in D1.
// Pure D1 module (no node:* imports) so it can run inside Cloudflare Cron Triggers
// as well as from the Node CLI runner (`tools/run-backfill.ts`).
import {
  type HitRecord,
  listHits,
  normUa,
  type TraceRecord,
  type TraceStats,
  traceRecordFromRow,
} from "./storage.ts";

/** Traces hit more recently than this are deferred to a later pass. */
export const DEFAULT_SETTLE_MS = 300_000;

export interface BackfillOptions {
  settleMs?: number;
  now?: () => number;
  log?: (line: string) => void;
  /**
   * Incremental mode. Only traces created at or after `traceTs`, or that received a hit whose
   * `hits.rowid` is above `hitRowid`, are checked, and the per-UA aggregate reconciliation (a
   * full GROUP BY over `traces`) is skipped. Without it the pass scans every trace, as before.
   */
  since?: { traceTs: number; hitRowid: number };
}

export interface BackfillResult {
  scanned: number;
  written: number;
  rebuilt: number;
  upgraded: number;
  aggregates: number;
  deferred: number;
  unsettled: number;
  /** "incremental" when `since` was given, otherwise "full". */
  mode?: "full" | "incremental";
  /** UTC days (YYYY-MM-DD) of the traces an incremental pass checked; their rollups may have moved. */
  touchedDays?: string[];
}

/** Highest `hits.rowid` so far: the watermark an incremental pass starts after. */
export async function maxHitRowid(db: D1Database): Promise<number> {
  const row = await db.prepare("SELECT MAX(rowid) AS r FROM hits").first<{ r: number | null }>();
  return Number(row?.r ?? 0);
}

function buildStats(t: TraceRecord, hits: HitRecord[]): TraceStats {
  const stats: TraceStats = {
    id: t.id,
    ts: t.ts,
    ua: t.ua,
    ip: t.ip,
    assetCount: 0,
    jsRan: false,
    kinds: [],
    verified: t.verified ?? null,
    ...(t.cf ? { cf: t.cf } : {}),
  };
  for (const hit of hits) {
    if (!hit?.kind || hit.kind === "homepage") continue;
    stats.assetCount += 1;
    if (hit.kind === "js-ran") stats.jsRan = true;
    if (!stats.kinds.includes(hit.kind)) stats.kinds.push(hit.kind);
  }
  return stats;
}

/** Rebuild a TraceStats from the source-of-truth trace + hits rows. */
export async function rebuildStats(db: D1Database, id: string): Promise<TraceStats | null> {
  const row = await db
    .prepare(
      `SELECT id, ts, ua, ip, ip_source, method, headers_json, secret, verified_json,
            asn, as_org, country, colo, http_protocol, tls_version, tls_cipher, rtt_ms
     FROM traces WHERE id = ?`,
    )
    .bind(id)
    .first<Parameters<typeof traceRecordFromRow>[0]>();
  if (!row) return null;
  const trace = traceRecordFromRow(row);
  const hits = await listHits(db, id);
  return buildStats(trace, hits);
}

/** Non-zero when the pass could not show that every trace settled. */
export function backfillExitCode(result: BackfillResult): number {
  return result.unsettled > 0 ? 1 : 0;
}

export async function runBackfill(
  db: D1Database,
  options: BackfillOptions = {},
): Promise<BackfillResult> {
  const now = options.now ?? (() => Date.now());
  const settleMs = options.settleMs ?? DEFAULT_SETTLE_MS;
  const log = options.log ?? ((line: string) => console.log(line));
  const cutoff = now() - settleMs;
  const since = options.since;

  // Incremental mode narrows every scan to a candidate set found through two cheap range reads:
  // idx_traces_ts_id for new traces and the hits rowid b-tree for new hits. The per-trace hit
  // aggregation then goes through idx_hits_trace_ts for those ids only.
  const cand = since
    ? `cand AS (
         SELECT id FROM traces WHERE ts >= ?1
         UNION ALL
         SELECT trace_id AS id FROM hits WHERE rowid > ?2
       ),`
    : "";
  const candFilter = (col: string) => (since ? `${col} IN (SELECT id FROM cand)` : "1");
  const candParams: number[] = since ? [since.traceTs, since.hitRowid] : [];
  const cutoffParam = since ? "?3" : "?1";

  log(since ? "backfill: scanning recently active traces…" : "backfill: scanning traces…");
  const summary = await db
    .prepare(
      `WITH ${cand} hit_max AS (
         SELECT trace_id, MAX(ts) AS max_hit_ts
         FROM hits
         WHERE ${candFilter("trace_id")}
         GROUP BY trace_id
       )
       SELECT
         COUNT(*) AS scanned,
         COALESCE(SUM(CASE WHEN MAX(t.ts, COALESCE(hm.max_hit_ts, t.ts)) > ${cutoffParam} THEN 1 ELSE 0 END), 0) AS deferred
       FROM traces t
       LEFT JOIN hit_max hm ON hm.trace_id = t.id
       WHERE ${candFilter("t.id")}`,
    )
    .bind(...candParams, cutoff)
    .first<{ scanned: number; deferred: number }>();

  const scanned = Number(summary?.scanned ?? 0);
  const deferred = Number(summary?.deferred ?? 0);

  const driftedRes = await db
    .prepare(
      `WITH ${cand} first_kind AS (
         SELECT trace_id, kind, MIN(ts) AS first_ts, MIN(hit_id) AS first_hit_id
         FROM hits
         WHERE kind != '' AND kind != 'homepage' AND ${candFilter("trace_id")}
         GROUP BY trace_id, kind
       ),
       hit_agg AS (
         SELECT
           trace_id,
           MAX(ts) AS max_hit_ts,
           SUM(CASE WHEN kind != '' AND kind != 'homepage' THEN 1 ELSE 0 END) AS calc_assets,
           MAX(CASE WHEN kind = 'js-ran' THEN 1 ELSE 0 END) AS calc_js
         FROM hits
         WHERE ${candFilter("trace_id")}
         GROUP BY trace_id
       ),
       ordered_kinds AS (
         SELECT
           trace_id,
           json_group_array(kind ORDER BY first_ts ASC, first_hit_id ASC) AS calc_kinds_json
         FROM first_kind
         GROUP BY trace_id
       )
       SELECT
         t.id,
         COALESCE(ha.calc_assets, 0) AS calc_assets,
         COALESCE(ha.calc_js, 0) AS calc_js,
         COALESCE(ok.calc_kinds_json, '[]') AS calc_kinds_json
       FROM traces t
       LEFT JOIN hit_agg ha ON ha.trace_id = t.id
       LEFT JOIN ordered_kinds ok ON ok.trace_id = t.id
       WHERE MAX(t.ts, COALESCE(ha.max_hit_ts, t.ts)) <= ${cutoffParam}
         AND ${candFilter("t.id")}
         AND (
           t.asset_count != COALESCE(ha.calc_assets, 0)
           OR t.js_ran != COALESCE(ha.calc_js, 0)
           OR t.kinds_json != COALESCE(ok.calc_kinds_json, '[]')
         )`,
    )
    .bind(...candParams, cutoff)
    .all<{
      id: string;
      calc_assets: number;
      calc_js: number;
      calc_kinds_json: string;
    }>();

  // Each repair is a pair, run in one batch: first move the trace's UA aggregate js_ran by the
  // change in the trace's flag (read before the update), then repair the trace. commitHit only
  // bumps the aggregate while the trace flag is 0, so a flag repaired here would otherwise
  // leave the aggregate short until the next full reconciliation.
  const updates: D1PreparedStatement[] = driftedRes.results.flatMap((r) => {
    const js = Number(r.calc_js) ? 1 : 0;
    return [
      db
        .prepare(
          `UPDATE ua_aggregates
           SET js_ran = MAX(0, js_ran + ?1 - (SELECT js_ran FROM traces WHERE id = ?2))
           WHERE norm_ua = (SELECT norm_ua FROM traces WHERE id = ?2)`,
        )
        .bind(js, r.id),
      db
        .prepare("UPDATE traces SET asset_count = ?, js_ran = ?, kinds_json = ? WHERE id = ?")
        .bind(Number(r.calc_assets), js, r.calc_kinds_json || "[]", r.id),
    ];
  });

  for (let i = 0; i < updates.length; i += 100) {
    await db.batch(updates.slice(i, i + 100));
  }
  const rebuilt = driftedRes.results.length;
  const written = rebuilt;

  if (since) {
    const daysRes = await db
      .prepare(
        `WITH ${cand.replace(/,$/, "")}
         SELECT DISTINCT strftime('%Y-%m-%d', ts / 1000, 'unixepoch') AS day
         FROM traces WHERE id IN (SELECT id FROM cand)`,
      )
      .bind(...candParams)
      .all<{ day: string }>();
    const touchedDays = daysRes.results.map((r) => r.day).sort();
    log(
      `backfill: incremental done. ${scanned} recent trace(s) scanned, ${written} rebuilt, ${deferred} deferred, ${touchedDays.length} day(s) touched.`,
    );
    return {
      scanned,
      written,
      rebuilt,
      upgraded: 0,
      aggregates: 0,
      deferred,
      unsettled: 0,
      mode: "incremental",
      touchedDays,
    };
  }

  log("backfill: reconciling per-UA aggregates…");
  const expectedAggs = await db
    .prepare(
      `SELECT norm_ua, MIN(CASE WHEN ua = '' THEN '(no user-agent)' ELSE ua END) AS sample_ua,
            COUNT(*) AS count, SUM(js_ran) AS js_ran
     FROM traces
     GROUP BY norm_ua`,
    )
    .all<{ norm_ua: string; sample_ua: string; count: number; js_ran: number }>();

  const currentAggs = await db
    .prepare("SELECT norm_ua, ua, count, js_ran FROM ua_aggregates")
    .all<{ norm_ua: string; ua: string; count: number; js_ran: number }>();

  const currentByKey = new Map(
    currentAggs.results.map((r) => [
      r.norm_ua,
      { ua: r.ua, count: Number(r.count), jsRan: Number(r.js_ran) },
    ]),
  );
  const expectedKeys = new Set<string>();
  const aggStmts: D1PreparedStatement[] = [];

  for (const row of expectedAggs.results) {
    const key = normUa(row.norm_ua);
    expectedKeys.add(key);
    const count = Number(row.count);
    const jsRan = Number(row.js_ran ?? 0);
    const cur = currentByKey.get(key);
    if (!cur) {
      aggStmts.push(
        db
          .prepare("INSERT INTO ua_aggregates (norm_ua, ua, count, js_ran) VALUES (?, ?, ?, ?)")
          .bind(key, row.sample_ua || "(no user-agent)", count, jsRan),
      );
    } else if (cur.count !== count || cur.jsRan !== jsRan) {
      aggStmts.push(
        db
          .prepare("UPDATE ua_aggregates SET count = ?, js_ran = ? WHERE norm_ua = ?")
          .bind(count, jsRan, key),
      );
    }
  }

  for (const existingKey of currentByKey.keys()) {
    if (!expectedKeys.has(existingKey)) {
      aggStmts.push(db.prepare("DELETE FROM ua_aggregates WHERE norm_ua = ?").bind(existingKey));
    }
  }

  const aggregates = aggStmts.length;
  for (let i = 0; i < aggStmts.length; i += 100) {
    await db.batch(aggStmts.slice(i, i + 100));
  }

  log(
    `backfill: done. ${scanned} traces scanned, ${written} rebuilt, ${deferred} deferred, ${aggregates} per-UA aggregate(s) reconciled.`,
  );

  return {
    scanned,
    written,
    rebuilt,
    upgraded: 0,
    aggregates,
    deferred,
    unsettled: 0,
    mode: "full",
  };
}
