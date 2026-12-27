// Scheduled snapshot repair + probe pruning pass on Cloudflare Workers Cron Triggers.

import { beforeEach, describe, expect, test } from "vitest";
import type { BackfillResult } from "../backfill.ts";
import { createSubscription, DAY_MS, V2_PROBE_INTRODUCED_AT_MS } from "../changes.ts";
import {
  getIncrementalState,
  handleScheduledRepair,
  incrementalWindow,
  nextMarks,
  REPAIR_STALE_AFTER_MS,
  type RepairStatus,
  repairHealth,
  runRepairPass,
  STATUS_RETRY_MS,
} from "../crons.ts";
import {
  type DatasetIndex,
  type DatasetManifest,
  dataPathToKey,
  ipPrefix,
  isDayArchived,
  runDatasetExport,
} from "../dataset.ts";
import { classifySecurityProbe, logSecurityProbe } from "../security-probes.ts";
import { handler } from "../server.ts";
import { getRepairStatus, seedTrace, setRepairStatus } from "../storage.ts";
import { clearDb, countTable, req, testDb, testEnv } from "./testenv.ts";

const EMPTY_RESULT: BackfillResult = {
  scanned: 0,
  written: 0,
  rebuilt: 0,
  upgraded: 0,
  aggregates: 0,
  deferred: 0,
  unsettled: 0,
};

describe("cron", () => {
  beforeEach(async () => {
    await clearDb();
  });

  test("handleScheduledRepair skips outside production and runs when UA_TRACER_CRON=1", async () => {
    const db = testDb();
    const skipped = await handleScheduledRepair({ DB: db });
    expect(skipped.ran).toBe(false);
    expect(skipped.reason).toContain("Production");

    // Seed expired unsolicited probe + expired security probe + fresh probe
    const now = 1_800_000_000_000;
    await db
      .prepare(
        `INSERT INTO probes (id, path, ts, ua, ip, method, expires_at)
       VALUES ('p-old', '/robots.txt', ?, 'Bot', '1.2.3.4', 'GET', ?)`,
      )
      .bind(now - 10_000, now - 1)
      .run();
    await db
      .prepare(
        `INSERT INTO probes (id, path, ts, ua, ip, method, expires_at)
       VALUES ('p-new', '/robots.txt', ?, 'Bot', '1.2.3.4', 'GET', ?)`,
      )
      .bind(now - 100, now + 10_000)
      .run();
    await db
      .prepare(
        `INSERT INTO security_probes (id, hour_bucket, category, rule, path, method, ip, ua, hit_count, first_ts, last_ts, expires_at)
       VALUES ('s-old', 1, 'secrets', 'dotenv', '/.env', 'GET', '1.2.3.4', 'z', 1, ?, ?, ?)`,
      )
      .bind(now - 10_000, now - 10_000, now - 1)
      .run();

    const ran = await handleScheduledRepair(
      { DB: db, UA_TRACER_CRON: "1" },
      { now: () => now, log: () => {} },
    );
    expect(ran.ran).toBe(true);
    expect(ran.status?.prunedProbes).toBe(1);
    expect(ran.status?.prunedSecurityProbes).toBe(1);
    expect(ran.status?.rollupRows).toBe(1);
    expect(await countTable("probes")).toBe(1);
    expect(await countTable("security_probes")).toBe(0);
    expect(await countTable("daily_security_rollups")).toBe(1);
  });

  test("runRepairPass refreshes daily trace & security rollups and stores rollupRows", async () => {
    const db = testDb();
    const now = Date.UTC(2026, 10, 27, 15, 0, 0);

    await seedTrace(
      db,
      {
        id: "cron-t1",
        ts: now - 5_000,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
        ip: "66.249.66.1",
        method: "GET",
        headers: {},
        verified: { bot: "Googlebot", status: "verified", note: "ok" },
      },
      {
        id: "cron-t1",
        ts: now - 5_000,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
        ip: "66.249.66.1",
        assetCount: 2,
        jsRan: true,
        kinds: ["css", "js-ran"],
      },
    );
    await logSecurityProbe(
      db,
      req("/.env", { headers: { "user-agent": "curl/8.0" } }),
      "203.0.113.5",
      undefined,
      classifySecurityProbe("/.env", "")!,
      now - 2_000,
    );

    const status = await runRepairPass(db, {
      backfill: () => Promise.resolve(EMPTY_RESULT),
      now: () => now,
      log: () => {},
    });
    expect(status.rollupRows).toBe(2);
    expect(await countTable("daily_trace_rollups")).toBe(1);
    expect(await countTable("daily_security_rollups")).toBe(1);
    expect((await getRepairStatus<RepairStatus>(db))?.rollupRows).toBe(2);
  });

  test("incrementalWindow needs two marks, an hour apart, however old the last full pass is", () => {
    const now = Date.UTC(2026, 11, 5, 12, 0, 0);
    const H = 3_600_000;
    expect(incrementalWindow(null)).toBeNull();
    expect(
      incrementalWindow({ marks: [{ at: now - H, hitRowid: 5 }], lastFullAt: now - H }),
    ).toBeNull();
    const state = {
      marks: [
        { at: now - 2 * H, hitRowid: 5 },
        { at: now - H, hitRowid: 9 },
      ],
      lastFullAt: now - 2 * H,
    };
    expect(incrementalWindow(state)).toEqual({ traceTs: now - 2 * H - 300_000, hitRowid: 5 });
    expect(incrementalWindow({ ...state, lastFullAt: 0 })).not.toBeNull();
    const tooClose = {
      marks: [
        { at: now - H, hitRowid: 5 },
        { at: now - H + 60_000, hitRowid: 9 },
      ],
      lastFullAt: now - H,
    };
    expect(incrementalWindow(tooClose)).toBeNull();
    // Two runs in quick succession never leave such a pair behind.
    expect(nextMarks(state.marks, { at: now - H + 60_000, hitRowid: 11 })).toEqual([
      { at: now - 2 * H, hitRowid: 5 },
      { at: now - H + 60_000, hitRowid: 11 },
    ]);
    expect(nextMarks(state.marks, { at: now, hitRowid: 12 })).toEqual([
      { at: now - H, hitRowid: 9 },
      { at: now, hitRowid: 12 },
    ]);
  });

  test("hourly runs go incremental after two full runs, rebuild only touched rollup days, and sweep the rest", async () => {
    const db = testDb();
    const H = 3_600_000;
    const t0 = Date.UTC(2026, 11, 5, 1, 0, 0);
    const oldDayTs = t0 - 5 * 86_400_000;
    const oldDay = new Date(oldDayTs).toISOString().slice(0, 10);
    const ua = "Mozilla/5.0 (compatible; ExampleBot/1.0)";
    const base = { ua, ip: "203.0.113.7", method: "GET", headers: {} };
    await seedTrace(
      db,
      { id: "inc-old", ts: oldDayTs, ...base },
      { id: "inc-old", ts: oldDayTs, ua, ip: base.ip, assetCount: 0, jsRan: false, kinds: [] },
    );
    const run = (at: number) => runRepairPass(db, { now: () => at, log: () => {} });

    expect((await run(t0)).mode).toBe("full");
    expect((await run(t0 + H)).mode).toBe("full");

    // A sweep that has already passed the old day leaves it to the incremental window.
    const st = await getIncrementalState(db);
    await db
      .prepare("UPDATE repair_status SET status_json = ? WHERE id = 'incremental'")
      .bind(JSON.stringify({ ...st, sweep: { beforeTs: oldDayTs, afterUa: null } }))
      .run();
    // Tamper with the old day's rollup: an incremental run must not touch that day.
    await db.prepare("UPDATE daily_trace_rollups SET traces = 99 WHERE day = ?").bind(oldDay).run();
    await seedTrace(
      db,
      { id: "inc-new", ts: t0 + H + 60_000, ...base },
      {
        id: "inc-new",
        ts: t0 + H + 60_000,
        ua,
        ip: base.ip,
        assetCount: 0,
        jsRan: false,
        kinds: [],
      },
    );
    const inc = await run(t0 + 2 * H);
    expect(inc.mode).toBe("incremental");
    expect(inc.scanned).toBe(1);
    expect(inc.error).toBeUndefined();
    const rollup = async (day: string) =>
      Number(
        (
          await db
            .prepare("SELECT SUM(traces) AS n FROM daily_trace_rollups WHERE day = ?")
            .bind(day)
            .first<{ n: number }>()
        )?.n ?? 0,
      );
    expect(await rollup(oldDay)).toBe(99);
    expect(await rollup(new Date(t0).toISOString().slice(0, 10))).toBe(1);
    expect((await getIncrementalState(db))?.marks.length).toBe(2);

    // That sweep round is finished, so the next run starts a new one and repairs the old day.
    expect((await getIncrementalState(db))?.lastFullAt).toBe(t0 + 2 * H);
    const swept = await run(t0 + 3 * H);
    expect(swept.mode).toBe("incremental");
    expect(swept.sweepScanned).toBe(2);
    expect(await rollup(oldDay)).toBe(1);

    // A day (or a long outage) later the run is still incremental: a full pass overloads D1.
    const later = await run(t0 + 60 * H);
    expect(later.mode).toBe("incremental");
    expect(later.error).toBeUndefined();
  });

  test("a failing sweep step does not fail the hourly run or lose its place", async () => {
    const db = testDb();
    const H = 3_600_000;
    const t0 = Date.UTC(2026, 11, 5, 1, 0, 0);
    for (const at of [t0, t0 + H]) await runRepairPass(db, { now: () => at, log: () => {} });
    const broken = {
      prepare(sql: string) {
        if (sql.includes("ts <= ? ORDER BY ts DESC LIMIT 1 OFFSET")) {
          throw new Error("D1 DB is overloaded");
        }
        return db.prepare(sql);
      },
      batch: db.batch.bind(db),
    } as unknown as D1Database;
    const status = await runRepairPass(broken, { now: () => t0 + 2 * H, log: () => {} });
    expect(status.error).toBeUndefined();
    expect(status.sweepError).toContain("overloaded");
    expect((await getIncrementalState(db))?.marks.at(-1)?.at).toBe(t0 + 2 * H);
    const next = await runRepairPass(db, { now: () => t0 + 3 * H, log: () => {} });
    expect(next.sweepError).toBeUndefined();
  });

  test("a run that overloads D1 still records its error once D1 accepts writes again", async () => {
    const db = testDb();
    let overloaded = true;
    const waits: number[] = [];
    const flaky = {
      prepare(sql: string) {
        if (overloaded) throw new Error("D1 DB is overloaded");
        return db.prepare(sql);
      },
    } as unknown as D1Database;
    const status = await runRepairPass(flaky, {
      log: () => {},
      sleep: (ms) => {
        waits.push(ms);
        overloaded = false;
        return Promise.resolve();
      },
    });
    expect(waits).toEqual([STATUS_RETRY_MS]);
    expect(status.error).toContain("overloaded");
    expect((await getRepairStatus<RepairStatus>(db))?.error).toContain("overloaded");
  });

  test("a run is recorded, and failing/unsettled runs record evidence and reject", async () => {
    const db = testDb();
    const logged: string[] = [];

    const status = await runRepairPass(db, {
      backfill: () => Promise.resolve({ ...EMPTY_RESULT, scanned: 7, written: 3, unsettled: 0 }),
      log: (line) => logged.push(line),
    });
    expect(status.scanned).toBe(7);
    expect(status.written).toBe(3);
    expect((await getRepairStatus<RepairStatus>(db))?.scanned).toBe(7);
    expect(logged.length).toBe(1);

    const failed = await runRepairPass(db, {
      backfill: () => Promise.reject(new Error("d1 exploded")),
      log: (line) => logged.push(line),
    });
    expect(failed.error).toBe("d1 exploded");

    await expect(
      handleScheduledRepair(
        { DB: db, UA_TRACER_CRON: "1" },
        {
          backfill: () => Promise.resolve({ ...EMPTY_RESULT, unsettled: 2 }),
          log: () => {},
        },
      ),
    ).rejects.toThrow("unsettled");
  });

  test("health reports never-ran/stale/error states accurately and stays secret-free", async () => {
    const db = testDb();
    const now = 1_000_000_000_000;
    const prodEnv = { UA_TRACER_CRON: "1" };

    const neverRan = await repairHealth(db, { now: () => now, env: prodEnv });
    expect(neverRan.stale).toBe(true);
    expect(neverRan.status).toBe("never-ran");

    await setRepairStatus(db, { ...EMPTY_RESULT, ts: now - 1000, durationMs: 5 } as RepairStatus);
    const fresh = await repairHealth(db, { now: () => now, env: prodEnv });
    expect(fresh.stale).toBe(false);
    expect(fresh.status).toBe("ok");

    await setRepairStatus(db, {
      ...EMPTY_RESULT,
      ts: now - REPAIR_STALE_AFTER_MS - 1,
      durationMs: 5,
    } as RepairStatus);
    const old = await repairHealth(db, { now: () => now, env: prodEnv });
    expect(old.stale).toBe(true);
    expect(old.status).toBe("stale");

    const notExpected = await repairHealth(db, { now: () => now, env: {} });
    expect(notExpected.stale).toBe(false);

    await setRepairStatus(db, {
      ...EMPTY_RESULT,
      ts: now,
      durationMs: 5,
      error: "x".repeat(500),
    } as RepairStatus);
    const errored = await repairHealth(db, { now: () => now, env: prodEnv });
    expect(errored.status).toBe("error");
    expect(errored.error?.length).toBeLessThanOrEqual(200);

    const allowed = new Set([
      "expected",
      "stale",
      "status",
      "schedule",
      "lastRun",
      "ageMs",
      "unsettled",
      "error",
    ]);
    for (const key of Object.keys(errored)) {
      expect(allowed.has(key)).toBe(true);
    }
  });

  test("/api/health, /health, and /healthz report build/commit metadata and repair status", async () => {
    const offPlatformRes = await handler(req("/api/health"), testEnv());
    expect(offPlatformRes.headers.get("cache-control")).toContain("no-store");
    const offPlatform = (await offPlatformRes.json()) as {
      ok: boolean;
      ts: number;
      build: string | null;
      commit: string | null;
      shortCommit: string | null;
      commitUrl: string | null;
      buildTimestamp: string | null;
      repair: { expected: boolean; status: string };
    };
    expect(offPlatform.ok).toBe(true);
    expect(offPlatform.build).toBeNull();
    expect(offPlatform.commit).toBeNull();
    expect(offPlatform.shortCommit).toBeNull();
    expect(offPlatform.commitUrl).toBeNull();
    expect(offPlatform.buildTimestamp).toBeNull();
    expect(offPlatform.repair.expected).toBe(false);

    const sha = "0123456789abcdef0123456789abcdef01234567";
    const prod = (await (
      await handler(
        req("/api/health"),
        testEnv({
          UA_TRACER_CRON: "1",
          GIT_COMMIT: sha.toUpperCase(),
          CF_VERSION_METADATA: {
            id: "cf-ver-42",
            tag: "abcdef1",
            timestamp: "2026-11-28T22:00:00.000Z",
          },
        }),
      )
    ).json()) as typeof offPlatform;
    expect(prod.ok).toBe(false);
    expect(prod.build).toBe("cf-ver-42");
    expect(prod.commit).toBe(sha);
    expect(prod.shortCommit).toBe("0123456");
    expect(prod.commitUrl).toBe(`https://github.com/PaulKinlan/ua-tracer/commit/${sha}`);
    expect(prod.buildTimestamp).toBe("2026-11-28T22:00:00.000Z");
    expect(prod.repair.expected).toBe(true);
    expect(prod.repair.status).toBe("never-ran");

    const invalidCommitFallback = (await (
      await handler(
        req("/health"),
        testEnv({
          GIT_COMMIT: "not-a-sha!",
          WORKERS_CI_COMMIT_SHA: "fedcba9876543210",
          CF_VERSION_METADATA: { id: "cf-ver-43" },
        }),
      )
    ).json()) as typeof offPlatform;
    expect(invalidCommitFallback.commit).toBe("fedcba9876543210");
    expect(invalidCommitFallback.shortCommit).toBe("fedcba9");
    expect(invalidCommitFallback.commitUrl).toBe(
      "https://github.com/PaulKinlan/ua-tracer/commit/fedcba9876543210",
    );

    const healthzRes = await handler(
      req("/healthz"),
      testEnv({ CF_VERSION_METADATA: { id: "cf-ver-44", tag: "1234abc" } }),
    );
    expect(healthzRes.status).toBe(200);
    expect(healthzRes.headers.get("content-type")).toBe("application/json");
    expect(healthzRes.headers.get("cache-control")).toContain("no-store");
    const healthz = (await healthzRes.json()) as typeof offPlatform;
    expect(healthz.commit).toBe("1234abc");
    expect(healthz.shortCommit).toBe("1234abc");
  });

  test("runRepairPass detects capability changes and dispatches email alerts while preserving RepairHealth shape", async () => {
    const db = testDb();
    const now = V2_PROBE_INTRODUCED_AT_MS + 40 * DAY_MS;

    // Seed verified OAI-SearchBot baseline without js-ran and recent with js-ran
    for (let i = 0; i < 4; i++) {
      await seedTrace(
        db,
        {
          id: `c-b-${i}`,
          ts: now - (20 + i) * DAY_MS,
          ua: "OAI-SearchBot/1.0",
          ip: "20.15.133.1",
          ipSource: "peer",
          method: "GET",
          headers: {},
          verified: { bot: "OAI-SearchBot", status: "verified", note: "ok" },
        },
        {
          id: `c-b-${i}`,
          ts: now - (20 + i) * DAY_MS,
          ua: "OAI-SearchBot/1.0",
          ip: "20.15.133.1",
          assetCount: 1,
          jsRan: false,
          kinds: ["css"],
          verified: { bot: "OAI-SearchBot", status: "verified", note: "ok" },
        },
      );
      await seedTrace(
        db,
        {
          id: `c-r-${i}`,
          ts: now - (1 + i) * DAY_MS,
          ua: "OAI-SearchBot/1.0",
          ip: "20.15.133.1",
          ipSource: "peer",
          method: "GET",
          headers: {},
          verified: { bot: "OAI-SearchBot", status: "verified", note: "ok" },
        },
        {
          id: `c-r-${i}`,
          ts: now - (1 + i) * DAY_MS,
          ua: "OAI-SearchBot/1.0",
          ip: "20.15.133.1",
          assetCount: 2,
          jsRan: true,
          kinds: ["css", "js-ran"],
          verified: { bot: "OAI-SearchBot", status: "verified", note: "ok" },
        },
      );
    }

    const sent: string[] = [];
    const mockEmail = {
      async send(msg: { subject: string; text?: string }) {
        sent.push(msg.subject);
      },
    };
    await createSubscription(
      db,
      { channel: "email", target: "ops@example.com" },
      { email: mockEmail, now: now - 1000 },
    );
    await db.prepare("UPDATE change_subscriptions SET status = 'active'").run();
    // Skip historical backfill so live cron detects the fresh capability change cleanly
    await db
      .prepare(
        "INSERT INTO repair_status (id, status_json) VALUES ('changes_seeded', '{\"ts\":1}')",
      )
      .run();

    const status = await runRepairPass(db, {
      backfill: () => Promise.resolve(EMPTY_RESULT),
      now: () => now,
      log: () => {},
      email: mockEmail,
    });
    expect(status.detectedChanges).toBeGreaterThanOrEqual(1);
    expect(status.notifiedDeliveries).toBe(1);
    expect(sent.length).toBe(2); // confirm + alert digest

    const health = await repairHealth(db, { now: () => now, env: { UA_TRACER_CRON: "1" } });
    expect(Object.keys(health).sort()).toEqual([
      "ageMs",
      "error",
      "expected",
      "lastRun",
      "schedule",
      "stale",
      "status",
      "unsettled",
    ]);
  });

  test("runRepairPass refreshes bot ranges, backfills legacy bot verdicts once, and invalidates snapshots", async () => {
    const db = testDb();
    const now = Date.UTC(2026, 11, 7, 12, 0, 0);
    const oldTs = now - 3 * DAY_MS;

    // Seed an old Claude-User trace previously marked unverified, and an old SeznamBot trace with no bot_name.
    await seedTrace(
      db,
      {
        id: "claudeOld1",
        ts: oldTs,
        ua: "Claude-User/1.0",
        ip: "160.79.106.247",
        ipSource: "peer",
        method: "GET",
        headers: {},
        verified: {
          bot: "ClaudeBot",
          status: "unverified",
          note: "UA claims ClaudeBot but IP not in published range",
        },
      },
      {
        id: "claudeOld1",
        ts: oldTs,
        ua: "Claude-User/1.0",
        ip: "160.79.106.247",
        assetCount: 1,
        jsRan: false,
        kinds: ["css"],
        verified: {
          bot: "ClaudeBot",
          status: "unverified",
          note: "UA claims ClaudeBot but IP not in published range",
        },
      },
    );
    await seedTrace(
      db,
      {
        id: "seznamOld1",
        ts: oldTs + 1000,
        ua: "Mozilla/5.0 (compatible; SeznamBot/4.0)",
        ip: "77.75.77.15",
        ipSource: "peer",
        method: "GET",
        headers: {},
      },
      {
        id: "seznamOld1",
        ts: oldTs + 1000,
        ua: "Mozilla/5.0 (compatible; SeznamBot/4.0)",
        ip: "77.75.77.15",
        assetCount: 1,
        jsRan: false,
        kinds: ["css"],
      },
    );

    // Pre-populate stale snapshots so cron pass verifies invalidation when traces change.
    await db
      .prepare("INSERT INTO stats_snapshots (key, computed_at, json) VALUES (?, ?, ?)")
      .bind(
        "capability-matrix:v2",
        now - 1000,
        JSON.stringify({
          generatedAt: new Date(now - 1000).toISOString(),
          windowDays: 30,
          minSamples: 3,
          yesPct: 50,
          bots: [],
          features: [],
        }),
      )
      .run();

    // Prevent historical changes scan from adding noise.
    await db
      .prepare(
        "INSERT INTO repair_status (id, status_json) VALUES ('changes_seeded', '{\"ts\":1}')",
      )
      .run();

    const rangeFetch: typeof fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("seznambot")) {
        return new Response(JSON.stringify({ prefixes: [{ ipv4Prefix: "77.75.77.0/24" }] }));
      }
      if (url.includes("claude.com")) {
        return new Response(JSON.stringify({ prefixes: [{ ipv4Prefix: "160.79.104.0/23" }] }));
      }
      return new Response(JSON.stringify({ prefixes: [{ ipv4Prefix: "192.0.2.0/24" }] }));
    }) as typeof fetch;

    const first = await runRepairPass(db, {
      backfill: () => Promise.resolve(EMPTY_RESULT),
      now: () => now,
      log: () => {},
      rangeFetch,
    });
    expect(first.rangesFailed).toEqual([]);
    expect(first.verifiedBackfillUpdated).toBe(2);
    expect(first.verifiedBackfillCompleted).toBe(true);

    const claudeRow = await db
      .prepare("SELECT bot_name, verified_status FROM traces WHERE id = 'claudeOld1'")
      .first<{ bot_name: string; verified_status: string }>();
    expect(claudeRow).toEqual({ bot_name: "ClaudeBot", verified_status: "verified" });

    const seznamRow = await db
      .prepare("SELECT bot_name, verified_status FROM traces WHERE id = 'seznamOld1'")
      .first<{ bot_name: string; verified_status: string }>();
    expect(seznamRow).toEqual({ bot_name: "SeznamBot", verified_status: "verified" });

    const staleSnap = await db
      .prepare("SELECT json FROM stats_snapshots WHERE key = 'capability-matrix:v2'")
      .first<{ json: string }>();
    expect(staleSnap).toBeNull();

    // Rollup row for `oldTs` was refreshed with the newly verified counts.
    const oldDay = new Date(oldTs).toISOString().slice(0, 10);
    const rollup = await db
      .prepare(
        "SELECT COALESCE(SUM(traces), 0) AS verified_traces FROM daily_trace_rollups WHERE day = ? AND verified_bucket = 'verified'",
      )
      .bind(oldDay)
      .first<{ verified_traces: number }>();
    expect(rollup?.verified_traces).toBe(2);

    // Second run with same version is a no-op.
    const second = await runRepairPass(db, {
      backfill: () => Promise.resolve(EMPTY_RESULT),
      now: () => now + 3_600_000,
      log: () => {},
      rangeFetch,
    });
    expect(second.verifiedBackfillScanned).toBe(0);
    expect(second.verifiedBackfillUpdated).toBe(0);
    expect(second.verifiedBackfillCompleted).toBe(true);
  });
});

/** In-memory stand-in for the parts of an R2 bucket the dataset uses. */
function fakeBucket() {
  const store = new Map<
    string,
    { bytes: Uint8Array; contentType?: string; contentEncoding?: string }
  >();
  const toBytes = (v: unknown) =>
    typeof v === "string" ? new TextEncoder().encode(v) : new Uint8Array(v as ArrayBuffer);
  const bucket = {
    store,
    async put(
      key: string,
      value: unknown,
      opts?: { httpMetadata?: { contentType?: string; contentEncoding?: string } },
    ) {
      store.set(key, { bytes: toBytes(value), ...opts?.httpMetadata });
      return {};
    },
    async head(key: string) {
      return store.has(key) ? { key } : null;
    },
    async get(key: string) {
      const o = store.get(key);
      if (!o) return null;
      return {
        body: new Blob([o.bytes as Uint8Array<ArrayBuffer>]).stream(),
        httpEtag: '"etag"',
        json: async () => JSON.parse(new TextDecoder().decode(o.bytes)),
        writeHttpMetadata(h: Headers) {
          if (o.contentType) h.set("content-type", o.contentType);
          if (o.contentEncoding) h.set("content-encoding", o.contentEncoding);
        },
      };
    },
  };
  return bucket;
}

async function gunzipText(bytes: Uint8Array): Promise<string> {
  const stream = new Blob([bytes as Uint8Array<ArrayBuffer>])
    .stream()
    .pipeThrough(new DecompressionStream("gzip"));
  return await new Response(stream).text();
}

describe("daily open dataset", () => {
  beforeEach(async () => {
    await clearDb();
  });

  test("ipPrefix and dataPathToKey", () => {
    expect(ipPrefix("203.0.113.77")).toBe("203.0.113.0/24");
    expect(ipPrefix("::ffff:203.0.113.77")).toBe("203.0.113.0/24");
    expect(ipPrefix("2001:db8:abcd:12::1")).toBe("2001:db8:abcd::/48");
    expect(ipPrefix("2001:db8::1")).toBe("2001:db8:0::/48");
    // Compression after the first group must be expanded before taking three groups.
    expect(ipPrefix("2001::abcd:12:34:56:78:9")).toBe("2001:0:abcd::/48");
    expect(ipPrefix("::1")).toBe("0:0:0::/48");
    expect(ipPrefix("1:2:3:4:5:6:7")).toBeNull();
    expect(ipPrefix("unknown")).toBeNull();
    expect(dataPathToKey("/data/v1/index.json")).toBe("dataset/v1/index.json");
    expect(dataPathToKey("/data/v1/daily/2026-12-01/traces-0001.ndjson.gz")).toBe(
      "dataset/v1/daily/2026-12-01/traces-0001.ndjson.gz",
    );
    expect(dataPathToKey("/data/v1/../secret")).toBeNull();
    expect(dataPathToKey("/data/v1/daily/2026-12-01/other.json")).toBeNull();
  });

  test("exports one completed day per run, anonymised, manifest last, and serves it", async () => {
    const DAY = 24 * 60 * 60 * 1000;
    const now = Date.UTC(2026, 11, 3, 7);
    const seed = async (id: string, ts: number, ip: string) => {
      await seedTrace(
        testDb(),
        {
          id,
          ts,
          ua: "TestBot/1.0",
          ip,
          ipSource: "peer",
          method: "GET",
          headers: { cookie: "secret=1", "user-agent": "TestBot/1.0" },
          secret: "probe-secret",
          cf: { asn: 64500, country: "NL" },
        },
        {
          id,
          ts,
          ua: "TestBot/1.0",
          ip,
          assetCount: 2,
          jsRan: true,
          kinds: ["css", "js-ran"] as never,
          cf: { asn: 64500, country: "NL" },
        },
      );
    };
    await seed("d1-a", Date.UTC(2026, 11, 1, 1), "203.0.113.77");
    await seed("d1-b", Date.UTC(2026, 11, 1, 23), "2001:db8:abcd:12::1");
    await seed("d2-a", Date.UTC(2026, 11, 2, 12), "198.51.100.9");
    await seed("today", now - 1000, "198.51.100.10");

    const bucket = fakeBucket();
    const r2 = bucket as unknown as R2Bucket;
    expect(await isDayArchived(r2, "2026-12-01")).toBe(false);
    expect((await runDatasetExport(testDb(), r2, { now })).exported).toEqual(["2026-12-01"]);
    expect(await isDayArchived(r2, "2026-12-01")).toBe(true);
    expect((await runDatasetExport(testDb(), r2, { now })).exported).toEqual(["2026-12-02"]);
    // Today is never exported.
    expect((await runDatasetExport(testDb(), r2, { now })).exported).toEqual([]);
    expect((await runDatasetExport(testDb(), r2, { now: now + DAY })).exported).toEqual([
      "2026-12-03",
    ]);

    const manifest = JSON.parse(
      new TextDecoder().decode(
        bucket.store.get("dataset/v1/daily/2026-12-01/manifest.json")?.bytes,
      ),
    ) as DatasetManifest;
    expect(manifest.rows).toBe(2);
    expect(manifest.parts).toHaveLength(1);
    const text = await gunzipText(bucket.store.get(manifest.parts[0].key)?.bytes as Uint8Array);
    const records = text
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l));
    expect(records.map((r) => r.ts)).toEqual([
      "2026-12-01T01:00:00.000Z",
      "2026-12-01T23:00:00.000Z",
    ]);
    // No trace ids: they would map rows back to the full public trace.
    expect(text).not.toContain("d1-a");
    expect(records[0]).toMatchObject({
      ip_prefix: "203.0.113.0/24",
      asn: 64500,
      js_ran: true,
      kinds: ["css", "js-ran"],
    });
    expect(records[1].ip_prefix).toBe("2001:db8:abcd::/48");
    expect(text).not.toContain("203.0.113.77");
    expect(text).not.toContain("probe-secret");
    expect(text).not.toContain("secret=1");

    const index = JSON.parse(
      new TextDecoder().decode(bucket.store.get("dataset/v1/index.json")?.bytes),
    ) as DatasetIndex;
    expect(index.days).toEqual([
      { day: "2026-12-01", rows: 2 },
      { day: "2026-12-02", rows: 1 },
      { day: "2026-12-03", rows: 1 },
    ]);

    const env = testEnv({ DATA: r2 });
    const page = await (await handler(req("/dataset"), env)).text();
    expect(page).toContain("2026-12-01");
    const file = await handler(req(`/data/v1/daily/2026-12-01/traces-0001.ndjson.gz`), env);
    expect(file.status).toBe(200);
    expect(file.headers.get("content-type")).toBe("application/gzip");
    expect(await gunzipText(new Uint8Array(await file.arrayBuffer()))).toBe(text);
    expect((await handler(req("/data/v1/daily/2026-12-09/manifest.json"), env)).status).toBe(404);
    expect((await handler(req("/data/v1/nope"), env)).status).toBe(404);
  });

  test("waits for a day to settle, and repairs the index from an existing manifest", async () => {
    const day1 = Date.UTC(2026, 11, 1, 12);
    await seedTrace(
      testDb(),
      {
        id: "s1",
        ts: day1,
        ua: "A/1",
        ip: "203.0.113.1",
        ipSource: "peer",
        method: "GET",
        headers: {},
      },
      { id: "s1", ts: day1, ua: "A/1", ip: "203.0.113.1", assetCount: 0, jsRan: false, kinds: [] },
    );
    const bucket = fakeBucket();
    const r2 = bucket as unknown as R2Bucket;
    // Just after midnight the day is still settling.
    expect(
      (await runDatasetExport(testDb(), r2, { now: Date.UTC(2026, 11, 2, 0, 30) })).exported,
    ).toEqual([]);
    const at = Date.UTC(2026, 11, 2, 7);
    expect((await runDatasetExport(testDb(), r2, { now: at })).exported).toEqual(["2026-12-01"]);
    const partKey = "dataset/v1/daily/2026-12-01/traces-0001.ndjson.gz";
    const before = bucket.store.get(partKey)?.bytes;

    // Lose the index (as if its write failed); the next run rebuilds it from the manifest
    // without rewriting the published part.
    bucket.store.delete("dataset/v1/index.json");
    await seedTrace(
      testDb(),
      {
        id: "s2",
        ts: day1 + 1,
        ua: "B/1",
        ip: "203.0.113.2",
        ipSource: "peer",
        method: "GET",
        headers: {},
      },
      {
        id: "s2",
        ts: day1 + 1,
        ua: "B/1",
        ip: "203.0.113.2",
        assetCount: 0,
        jsRan: false,
        kinds: [],
      },
    );
    expect((await runDatasetExport(testDb(), r2, { now: at + 3_600_000 })).exported).toEqual([
      "2026-12-01",
    ]);
    expect(bucket.store.get(partKey)?.bytes).toBe(before);
    const index = JSON.parse(
      new TextDecoder().decode(bucket.store.get("dataset/v1/index.json")?.bytes),
    ) as DatasetIndex;
    expect(index.days).toEqual([{ day: "2026-12-01", rows: 1 }]);
  });

  test("without a DATA binding the export is a no-op and the page still renders", async () => {
    expect((await runDatasetExport(testDb(), undefined)).exported).toEqual([]);
    const res = await handler(req("/dataset"), testEnv());
    expect(res.status).toBe(200);
    expect(await res.text()).toContain("has not run yet");
  });
});
