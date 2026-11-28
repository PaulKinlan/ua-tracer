// Scheduled snapshot repair + probe pruning pass on Cloudflare Workers Cron Triggers.

import { beforeEach, describe, expect, test } from "vitest";
import type { BackfillResult } from "../backfill.ts";
import {
  handleScheduledRepair,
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

  test("/api/health reports CF_VERSION_METADATA.id and repair status", async () => {
    const offPlatform = (await (await handler(req("/api/health"), testEnv())).json()) as {
      ok: boolean;
      ts: number;
      build: string | null;
      repair: { expected: boolean; status: string };
    };
    expect(offPlatform.ok).toBe(true);
    expect(offPlatform.build).toBeNull();
    expect(offPlatform.repair.expected).toBe(false);

    const prod = (await (
      await handler(
        req("/api/health"),
        testEnv({
          UA_TRACER_CRON: "1",
          CF_VERSION_METADATA: { id: "cf-ver-42" },
        }),
      )
    ).json()) as {
      ok: boolean;
      ts: number;
      build: string | null;
      repair: { expected: boolean; status: string };
    };
    expect(prod.ok).toBe(false);
    expect(prod.build).toBe("cf-ver-42");
    expect(prod.repair.expected).toBe(true);
    expect(prod.repair.status).toBe("never-ran");
  });
});
