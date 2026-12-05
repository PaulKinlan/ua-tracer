// Scheduled snapshot repair + probe pruning pass on Cloudflare Workers Cron Triggers.

import { beforeEach, describe, expect, test } from "vitest";
import type { BackfillResult } from "../backfill.ts";
import { createSubscription, DAY_MS, V2_PROBE_INTRODUCED_AT_MS } from "../changes.ts";
import {
  FULL_REPAIR_EVERY_MS,
  getIncrementalState,
  handleScheduledRepair,
  incrementalWindow,
  REPAIR_STALE_AFTER_MS,
  type RepairStatus,
  repairHealth,
  runRepairPass,
} from "../crons.ts";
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

  test("incrementalWindow needs two marks, an hour apart, and a full pass in the last day", () => {
    const now = Date.UTC(2026, 11, 5, 12, 0, 0);
    const H = 3_600_000;
    expect(incrementalWindow(null, now)).toBeNull();
    expect(
      incrementalWindow({ marks: [{ at: now - H, hitRowid: 5 }], lastFullAt: now - H }, now),
    ).toBeNull();
    const state = {
      marks: [
        { at: now - 2 * H, hitRowid: 5 },
        { at: now - H, hitRowid: 9 },
      ],
      lastFullAt: now - 2 * H,
    };
    expect(incrementalWindow(state, now)).toEqual({ traceTs: now - 2 * H - 300_000, hitRowid: 5 });
    expect(incrementalWindow({ ...state, lastFullAt: now - FULL_REPAIR_EVERY_MS }, now)).toBeNull();
    const tooClose = {
      marks: [
        { at: now - H, hitRowid: 5 },
        { at: now - H + 60_000, hitRowid: 9 },
      ],
      lastFullAt: now - H,
    };
    expect(incrementalWindow(tooClose, now)).toBeNull();
  });

  test("hourly runs go incremental after two full runs, rebuild only touched rollup days, and go full daily", async () => {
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

    // A day after the last full pass the run is full again and repairs the old day.
    const daily = await run(t0 + H + FULL_REPAIR_EVERY_MS);
    expect(daily.mode).toBe("full");
    expect(await rollup(oldDay)).toBe(1);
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
});
