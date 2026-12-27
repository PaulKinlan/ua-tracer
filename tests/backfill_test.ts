// Backfill / repair contract: recompute trace stats from `traces` + `hits`,
// preserve bot verification verdicts, reconcile `ua_aggregates`, stay idempotent,
// and defer traces still inside the settle window.

import { beforeEach, describe, expect, test } from "vitest";
import {
  backfillExitCode,
  DEFAULT_SETTLE_MS,
  maxHitRowid,
  rebuildStats,
  runBackfill,
  runSweepStep,
  type SweepCursor,
} from "../backfill.ts";
import { type AssetKind, getTraceStats, type HitRecord, uaAggregate } from "../storage.ts";
import { clearDb, testDb } from "./testenv.ts";

const UA = "LegacyBot/1.0";
const ID = "legacy001";
const NOW = 1_800_000_000_000;
const OLD = NOW - 3_600_000;
const NO_WAIT = { now: () => NOW };
const VERIFIED = {
  bot: "Googlebot",
  status: "verified" as const,
  note: "IP in Googlebot published range",
};

async function insertTraceRow(
  db: D1Database,
  opts: {
    id: string;
    ts: number;
    ua?: string;
    ip?: string;
    verified?: typeof VERIFIED | null;
    assetCount?: number;
    jsRan?: boolean;
    kinds?: AssetKind[];
  },
) {
  const ua = opts.ua ?? UA;
  const nUa = ua.trim().toLowerCase() || "(no user-agent)";
  const vJson = opts.verified ? JSON.stringify(opts.verified) : null;
  await db
    .prepare(
      `INSERT INTO traces (
      id, ts, ua, norm_ua, ip, ip_source, method, headers_json,
      verified_json, bot_name, verified_status, asset_count, js_ran, kinds_json
    ) VALUES (?, ?, ?, ?, ?, 'peer', 'GET', '{}', ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      opts.id,
      opts.ts,
      ua,
      nUa,
      opts.ip ?? "203.0.113.9",
      vJson,
      opts.verified?.bot ?? null,
      opts.verified?.status ?? null,
      opts.assetCount ?? 0,
      opts.jsRan ? 1 : 0,
      JSON.stringify(opts.kinds ?? []),
    )
    .run();
}

async function seedHits(db: D1Database, id: string, kinds: [HitRecord["kind"], number][], ua = UA) {
  for (let i = 0; i < kinds.length; i++) {
    const [kind, ts] = kinds[i];
    await db
      .prepare(
        `INSERT INTO hits (hit_id, trace_id, kind, ts, ua, ip, method, headers_json)
       VALUES (?, ?, ?, ?, ?, '203.0.113.9', 'GET', '{}')`,
      )
      .bind(`${id}:${ts}:${i}`, id, kind, ts, ua)
      .run();
  }
}

describe("backfill", () => {
  beforeEach(async () => {
    await clearDb();
  });

  test("rebuildStats folds the stored hits into a stats snapshot, verdict included", async () => {
    const db = testDb();
    await insertTraceRow(db, { id: ID, ts: OLD, ua: UA, verified: VERIFIED });
    await seedHits(db, ID, [
      ["homepage", OLD],
      ["css", OLD + 1],
      ["js-ran", OLD + 2],
      ["css", OLD + 3],
    ]);

    const s = await rebuildStats(db, ID);
    expect(s).not.toBeNull();
    expect(s!.assetCount).toBe(3);
    expect(s!.jsRan).toBe(true);
    expect(s!.kinds).toEqual(["css", "js-ran"]);
    expect(s!.ua).toBe(UA);
    expect(s!.ts).toBe(OLD);
    expect(s!.verified).toEqual(VERIFIED);
  });

  test("rebuildStats returns null when the trace row is gone", async () => {
    expect(await rebuildStats(testDb(), "missing")).toBeNull();
  });

  test("runBackfill repairs drifted trace counts, preserves verdict, and is idempotent", async () => {
    const db = testDb();
    await insertTraceRow(db, {
      id: "current001",
      ts: OLD,
      ua: "ModernBot/2.0",
      verified: VERIFIED,
      assetCount: 99,
      jsRan: false,
      kinds: [],
    });
    await seedHits(
      db,
      "current001",
      [
        ["homepage", OLD],
        ["css", OLD + 1],
        ["js-ran", OLD + 2],
      ],
      "ModernBot/2.0",
    );

    const first = await runBackfill(db, NO_WAIT);
    expect(first.scanned).toBe(1);
    expect(first.rebuilt).toBe(1);
    expect(first.written).toBe(1);
    expect(first.aggregates).toBe(1);
    expect(first.unsettled).toBe(0);

    const stored = await getTraceStats(db, "current001");
    expect(stored?.assetCount).toBe(2);
    expect(stored?.jsRan).toBe(true);
    expect(stored?.kinds).toEqual(["css", "js-ran"]);
    expect(stored?.verified).toEqual(VERIFIED);

    const agg = await uaAggregate(db, "ModernBot/2.0");
    expect(agg.entries[0]?.[1]).toEqual({ count: 1, jsRan: 1 });

    // Second run is a complete no-op.
    const second = await runBackfill(db, NO_WAIT);
    expect(second.rebuilt).toBe(0);
    expect(second.written).toBe(0);
    expect(second.aggregates).toBe(0);
    expect(second.unsettled).toBe(0);
  });

  test("runBackfill defers a trace hit inside the settle window unless settleMs=0", async () => {
    const db = testDb();
    const id = "fresh001";
    await insertTraceRow(db, {
      id,
      ts: NOW - 1_000,
      ua: UA,
      assetCount: 50,
      jsRan: false,
      kinds: [],
    });
    await seedHits(db, id, [["css", NOW - 900]]);

    expect(DEFAULT_SETTLE_MS).toBeGreaterThanOrEqual(60_000);

    const deferred = await runBackfill(db, NO_WAIT);
    expect(deferred.deferred).toBe(1);
    expect(deferred.rebuilt).toBe(0);
    expect((await getTraceStats(db, id))?.assetCount).toBe(50);

    const forced = await runBackfill(db, { ...NO_WAIT, settleMs: 0 });
    expect(forced.rebuilt).toBe(1);
    expect(forced.deferred).toBe(0);
    expect((await getTraceStats(db, id))?.assetCount).toBe(1);
  });

  test("runBackfill reconciles stale and orphan per-UA aggregates from traces", async () => {
    const db = testDb();
    await insertTraceRow(db, {
      id: "foldA",
      ts: OLD,
      ua: UA,
      assetCount: 1,
      jsRan: true,
      kinds: ["js-ran"],
    });
    await insertTraceRow(db, {
      id: "foldB",
      ts: OLD,
      ua: UA,
      assetCount: 1,
      jsRan: false,
      kinds: ["css"],
    });
    await seedHits(db, "foldA", [["js-ran", OLD + 1]]);
    await seedHits(db, "foldB", [["css", OLD + 1]]);

    // Deliberately skewed counts plus a phantom UA row.
    await db
      .prepare("INSERT INTO ua_aggregates (norm_ua, ua, count, js_ran) VALUES (?, ?, 99, 0)")
      .bind(UA.toLowerCase(), UA)
      .run();
    await db
      .prepare(
        "INSERT INTO ua_aggregates (norm_ua, ua, count, js_ran) VALUES ('ghost/1', 'Ghost/1', 5, 1)",
      )
      .run();

    const result = await runBackfill(db, NO_WAIT);
    expect(result.aggregates).toBe(2);
    const agg = await uaAggregate(db);
    expect(agg.entries.length).toBe(1);
    expect(agg.entries[0]?.[1]).toEqual({ count: 2, jsRan: 1 });
  });

  test("runBackfill repairs kinds_json drift when counts match and uses O(1) D1 queries", async () => {
    const db = testDb();
    await insertTraceRow(db, {
      id: "drift000",
      ts: OLD,
      ua: UA,
      assetCount: 1,
      jsRan: false,
      kinds: ["img"],
    });
    await seedHits(db, "drift000", [["css", OLD + 1]]);

    for (let i = 1; i < 40; i++) {
      const tid = `clean${String(i).padStart(3, "0")}`;
      await insertTraceRow(db, {
        id: tid,
        ts: OLD + i,
        ua: UA,
        assetCount: 1,
        jsRan: false,
        kinds: ["css"],
      });
      await seedHits(db, tid, [["css", OLD + i + 1]]);
    }

    const first = await runBackfill(db, NO_WAIT);
    expect(first.scanned).toBe(40);
    expect(first.rebuilt).toBe(1);
    expect((await getTraceStats(db, "drift000"))?.kinds).toEqual(["css"]);

    let prepareCalls = 0;
    const countedDb = {
      prepare(sql: string) {
        prepareCalls++;
        return db.prepare(sql);
      },
      batch: db.batch.bind(db),
      exec: db.exec.bind(db),
      withSession: db.withSession.bind(db),
      dump: db.dump.bind(db),
    } as D1Database;

    const clean = await runBackfill(countedDb, NO_WAIT);
    expect(clean.scanned).toBe(40);
    expect(clean.rebuilt).toBe(0);
    expect(prepareCalls).toBeLessThan(15);
  });

  test("incremental runBackfill checks only new traces and traces with new hits", async () => {
    const db = testDb();
    const DAY = 86_400_000;
    const oldTs = NOW - 10 * DAY;
    // Two old traces, both drifted. Only one gets a late hit after the watermark.
    await insertTraceRow(db, { id: "old-late", ts: oldTs, assetCount: 0, kinds: [] });
    await insertTraceRow(db, { id: "old-quiet", ts: oldTs + 1, assetCount: 7, kinds: [] });
    await seedHits(db, "old-quiet", [["css", oldTs + 2]]);
    const watermark = await maxHitRowid(db);
    expect(watermark).toBeGreaterThan(0);

    await seedHits(db, "old-late", [["img", OLD]]);
    await insertTraceRow(db, { id: "new-one", ts: OLD, assetCount: 3, kinds: [] });
    // A stale aggregate the full pass would fix; the incremental pass leaves aggregates alone.
    await db.prepare("DELETE FROM ua_aggregates").run();

    const inc = await runBackfill(db, {
      ...NO_WAIT,
      log: () => {},
      since: { traceTs: OLD - 1_000, hitRowid: watermark },
    });
    expect(inc.mode).toBe("incremental");
    expect(inc.scanned).toBe(2);
    expect(inc.rebuilt).toBe(2);
    expect(inc.aggregates).toBe(0);
    expect(inc.touchedDays).toEqual(
      [oldTs, OLD].map((t) => new Date(t).toISOString().slice(0, 10)).sort(),
    );
    expect((await getTraceStats(db, "old-late"))?.kinds).toEqual(["img"]);
    expect((await getTraceStats(db, "new-one"))?.assetCount).toBe(0);
    // Outside the window: untouched until the next full pass.
    expect((await getTraceStats(db, "old-quiet"))?.assetCount).toBe(7);
    expect((await uaAggregate(db)).entries.length).toBe(0);

    const full = await runBackfill(db, { ...NO_WAIT, log: () => {} });
    expect(full.mode).toBe("full");
    expect(full.scanned).toBe(3);
    expect((await getTraceStats(db, "old-quiet"))?.assetCount).toBe(1);
    expect((await uaAggregate(db)).entries[0]?.[1].count).toBe(3);
  });

  test("incremental runBackfill moves the UA aggregate's js_ran with a repaired trace flag", async () => {
    const db = testDb();
    await insertTraceRow(db, { id: "js-miss", ts: OLD, assetCount: 0, jsRan: false, kinds: [] });
    await db
      .prepare("INSERT INTO ua_aggregates (norm_ua, ua, count, js_ran) VALUES (?, ?, 1, 0)")
      .bind(UA.toLowerCase(), UA)
      .run();
    await seedHits(db, "js-miss", [["js-ran", OLD + 1]]);
    const res = await runBackfill(db, {
      ...NO_WAIT,
      log: () => {},
      since: { traceTs: OLD - 1_000, hitRowid: 0 },
    });
    expect(res.rebuilt).toBe(1);
    expect((await getTraceStats(db, "js-miss"))?.jsRan).toBe(true);
    expect((await uaAggregate(db, UA)).entries[0]?.[1]).toEqual({ count: 1, jsRan: 1 });
    // A second pass finds nothing to repair and leaves the aggregate alone.
    await runBackfill(db, {
      ...NO_WAIT,
      log: () => {},
      since: { traceTs: OLD - 1_000, hitRowid: 0 },
    });
    expect((await uaAggregate(db, UA)).entries[0]?.[1]).toEqual({ count: 1, jsRan: 1 });
  });

  test("incremental runBackfill defers recent activity like the full pass", async () => {
    const db = testDb();
    await insertTraceRow(db, { id: "fresh", ts: NOW - 1_000, assetCount: 5 });
    const res = await runBackfill(db, {
      ...NO_WAIT,
      log: () => {},
      since: { traceTs: NOW - 60_000, hitRowid: 0 },
    });
    expect(res.scanned).toBe(1);
    expect(res.deferred).toBe(1);
    expect(res.rebuilt).toBe(0);
  });

  test("sweep steps stay bounded, together repair everything a full pass would, then restart", async () => {
    const db = testDb();
    // Seven drifted traces, two sharing a timestamp across a step boundary, one UA each.
    const at = [0, 1, 2, 2, 3, 4, 5].map((n) => OLD + n * 1000);
    for (const [i, ts] of at.entries()) {
      await insertTraceRow(db, { id: `sw${i}`, ts, ua: `Bot/${i}`, assetCount: 9 });
      await seedHits(db, `sw${i}`, [["css", ts + 1]], `Bot/${i}`);
    }
    // Aggregates: one wrong, one orphan, the others missing.
    for (const [ua, count] of [
      ["bot/3", 50],
      ["ghost/1", 5],
    ] as const) {
      await db
        .prepare("INSERT INTO ua_aggregates (norm_ua, ua, count, js_ran) VALUES (?, ?, ?, 0)")
        .bind(ua, ua, count)
        .run();
    }
    let cursor: SweepCursor = { beforeTs: null, afterUa: null };
    const seen: number[] = [];
    let rebuilt = 0;
    do {
      const step = await runSweepStep(db, cursor, { ...NO_WAIT, log: () => {}, traces: 2, uas: 1 });
      expect(step.result.mode).toBe("slice");
      seen.push(step.result.scanned);
      rebuilt += step.result.rebuilt;
      cursor = step.next;
    } while (cursor.beforeTs !== null && seen.length < 10);
    // The step that lands on the shared timestamp takes both traces.
    expect(seen).toEqual([2, 3, 2, 0]);
    expect(rebuilt).toBe(7);
    expect(cursor.beforeTs).toBeNull();
    while (cursor.afterUa !== null) {
      cursor = (await runSweepStep(db, cursor, { ...NO_WAIT, log: () => {}, uas: 1 })).next;
    }
    const agg = await uaAggregate(db);
    expect(agg.entries.map(([, v]) => v.count)).toEqual([1, 1, 1, 1, 1, 1, 1]);

    const full = await runBackfill(db, { ...NO_WAIT, log: () => {} });
    expect([full.rebuilt, full.aggregates]).toEqual([0, 0]);
  });

  test("backfillExitCode returns non-zero when unsettled > 0 and 0 when settled", () => {
    const clean = {
      scanned: 1,
      written: 0,
      rebuilt: 0,
      upgraded: 0,
      aggregates: 0,
      deferred: 0,
      unsettled: 0,
    };
    expect(backfillExitCode(clean)).toBe(0);
    expect(backfillExitCode({ ...clean, unsettled: 1 })).toBe(1);
  });
});
