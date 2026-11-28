// Deno KV NDJSON -> Cloudflare D1 SQL migration & remote D1 REST adapter tests.

import { clearDb, countTable, testDb } from "./testenv.ts";
import { beforeEach, describe, expect, test } from "vitest";
import { storedIpSource } from "../backfill-verified.ts";
import { createRemoteD1 } from "../d1-client.ts";
import { EVIDENCE_KEYS, getTrace, seedTrace } from "../storage.ts";
import {
  buildMigrationSql,
  type ExportDataset,
  verifyMigrationAgainstDb,
} from "../tools/migration-lib.ts";

describe("migration", () => {
  beforeEach(async () => {
    await clearDb();
  });

  function sampleDataset(now = 1_800_000_000_000): ExportDataset {
    const oldTs = now - 10_000_000;
    return {
      traces: [
        {
          key: ["trace", "mig1"],
          value: {
            id: "mig1",
            ts: oldTs,
            ua: "Googlebot/2.1",
            ip: "66.249.66.1",
            method: "GET",
            headers: { "user-agent": "Googlebot/2.1", "x-api-key": "secret-token" },
            secret: "sec-mig1",
            verified: {
              bot: "Googlebot",
              status: "verified",
              note: "IP in Googlebot published range",
            },
          },
        },
        {
          key: ["trace", "mig-forged"],
          value: {
            id: "mig-forged",
            ts: oldTs + 100,
            ua: "Googlebot/2.1",
            ip: "66.249.66.9",
            method: "GET",
            headers: { "user-agent": "Googlebot/2.1", "x-forwarded-for": "66.249.66.9" },
            verified: null,
          },
        },
      ],
      hits: [
        {
          key: ["hit", "mig1", "00001"],
          value: {
            id: "mig1",
            kind: "homepage",
            ts: oldTs,
            ua: "Googlebot/2.1",
            ip: "66.249.66.1",
            method: "GET",
            headers: { authorization: "Bearer raw" },
          },
        },
        {
          key: ["hit", "mig1", "00002"],
          value: {
            id: "mig1",
            kind: "css",
            ts: oldTs + 20,
            ua: "Googlebot/2.1",
            ip: "66.249.66.1",
            method: "GET",
            headers: {},
          },
        },
        {
          key: ["hit", "mig1", "00003"],
          value: {
            id: "mig1",
            kind: "js-ran",
            ts: oldTs + 40,
            ua: "Googlebot/2.1",
            ip: "66.249.66.1",
            method: "GET",
            headers: {},
          },
        },
        {
          key: ["hit", "mig1", "00004"],
          value: {
            id: "mig1",
            kind: "timing",
            ts: oldTs + 60,
            ua: "Googlebot/2.1",
            ip: "66.249.66.1",
            method: "POST",
            headers: {},
            timing: [
              {
                name: "https://uatracer.com/r/mig1/sec-mig1/style.css",
                entryType: "resource",
                startTime: 1,
                duration: 4,
              },
            ],
          },
        },
        {
          key: ["hit", "mig1", "00005"],
          value: {
            id: "mig1",
            kind: "report",
            ts: oldTs + 80,
            ua: "Googlebot/2.1",
            ip: "66.249.66.1",
            method: "POST",
            headers: { [EVIDENCE_KEYS.reportBody]: '{"source":"ReportingObserver"}' },
          },
        },
      ],
      recent: [],
      uaAgg: [
        { key: ["ua-agg", "googlebot/2.1"], value: { ua: "Googlebot/2.1", count: 2, jsRan: 1 } },
      ],
      probes: [
        {
          key: ["probe", "r1"],
          value: { path: "/robots.txt", ts: now - 1000, ua: "Bot", ip: "1.2.3.4", method: "GET" },
        },
        {
          key: ["probe", "r-expired"],
          value: {
            path: "/old",
            ts: now - 30 * 86_400_000,
            ua: "Bot",
            ip: "1.2.3.4",
            method: "GET",
          },
        },
      ],
      botRanges: [
        {
          key: ["botranges", "Googlebot"],
          value: { fetchedAt: now - 1000, prefixes: ["66.249.64.0/19"] },
        },
      ],
      repair: [
        {
          key: ["repair", "last"],
          value: {
            ts: now - 5000,
            durationMs: 12,
            scanned: 2,
            written: 0,
            rebuilt: 0,
            upgraded: 0,
            aggregates: 0,
            deferred: 0,
            unsettled: 0,
          },
        },
      ],
    };
  }

  test("builds bounded SQL chunks without BEGIN/COMMIT, imports into D1, and passes verify", async () => {
    const now = 1_800_000_000_000;
    const dataset = sampleDataset(now);
    const built = buildMigrationSql(dataset, { now, maxStmtBytes: 90_000 });

    expect(built.stats.traces).toBe(2);
    expect(built.stats.hits).toBe(5);
    expect(built.stats.probes).toBe(1);
    expect(built.stats.expiredProbes).toBe(1);
    expect(built.stats.botRanges).toBe(1);
    expect(built.stats.repairRecords).toBe(1);
    expect(built.stats.maxStatementBytes).toBeLessThanOrEqual(90_000);

    for (const chunk of built.chunks) {
      expect(/\bBEGIN\b|\bCOMMIT\b|\bTRANSACTION\b/i.test(chunk)).toBe(false);
    }

    const db = testDb();
    for (const chunk of built.chunks) {
      await db.exec(chunk);
    }

    const verified = await verifyMigrationAgainstDb(dataset, db, { now });
    expect(verified.ok).toBe(true);
    expect(verified.errors).toEqual([]);
    expect(verified.summary.dbTraces).toBe(2);
    expect(verified.summary.dbHits).toBe(5);
    expect(verified.summary.dbProbes).toBe(1);

    // Credentials were redacted on import
    const importedMig1 = (await getTrace(db, "mig1"))!;
    expect(importedMig1.headers["x-api-key"]).toBe("[redacted]");

    // Legacy migrated traces preserve ipSource === undefined (SQL NULL) so storedIpSource inspects headers (ua-tracer-4c9)
    const importedForged = (await getTrace(db, "mig-forged"))!;
    expect(importedForged.ipSource).toBeUndefined();
    expect(storedIpSource(importedForged)).toBe("claimed");

    // Re-importing the exact same chunks is idempotent
    for (const chunk of built.chunks) {
      await db.exec(chunk);
    }
    const reVerified = await verifyMigrationAgainstDb(dataset, db, { now });
    expect(reVerified.ok).toBe(true);
    expect(await countTable("traces")).toBe(2);
  });

  test("supports post-cutover delta merge alongside live Cloudflare traces without overwriting them", async () => {
    const now = 1_800_000_000_000;
    const db = testDb();

    // Live Cloudflare trace minted post-cutover (explicit ipSource = "peer" + CF XFF echo)
    await seedTrace(
      db,
      {
        id: "cf-live-1",
        ts: now,
        ua: "Googlebot/2.1",
        ip: "66.249.66.5",
        ipSource: "peer",
        method: "GET",
        headers: { "x-forwarded-for": "66.249.66.5" },
      },
      {
        id: "cf-live-1",
        ts: now,
        ua: "Googlebot/2.1",
        ip: "66.249.66.5",
        assetCount: 0,
        jsRan: false,
        kinds: [],
      },
    );

    const dataset = sampleDataset(now - 5_000);
    const built = buildMigrationSql(dataset, { now });
    for (const chunk of built.chunks) {
      await db.exec(chunk);
    }

    const strictFail = await verifyMigrationAgainstDb(dataset, db, { now, allowExtra: false });
    expect(strictFail.ok).toBe(false);

    const deltaVerify = await verifyMigrationAgainstDb(dataset, db, { now, allowExtra: true });
    expect(deltaVerify.ok).toBe(true);
    expect(await countTable("traces")).toBe(3);

    const liveCf = (await getTrace(db, "cf-live-1"))!;
    expect(liveCf.ipSource).toBe("peer");
    expect(storedIpSource(liveCf)).toBe("peer");
  });

  test("createRemoteD1 handles query, batch, HTTP failures, and statement failures cleanly", async () => {
    const requests: Array<{ url: string; sql: string }> = [];
    const okDb = createRemoteD1({
      accountId: "acc1",
      databaseId: "db1",
      apiToken: "tok1",
      fetchImpl: async (input, init) => {
        const body = JSON.parse(String(init?.body ?? "{}")) as { sql: string };
        requests.push({ url: String(input), sql: body.sql });
        return new Response(
          JSON.stringify({
            success: true,
            result: [{ results: [{ id: "1" }], success: true, meta: { changes: 1 } }],
          }),
          { status: 200 },
        );
      },
    });

    const row = await okDb.prepare("SELECT ? AS id").bind("1").first<{ id: string }>();
    expect(row).toEqual({ id: "1" });
    expect(requests[0].url).toContain("/accounts/acc1/d1/database/db1/query");

    const batchRes = await okDb.batch([okDb.prepare("SELECT 1"), okDb.prepare("SELECT 2")]);
    expect(batchRes.length).toBe(2);

    const errDb = createRemoteD1({
      accountId: "acc1",
      databaseId: "db1",
      apiToken: "tok1",
      fetchImpl: async () =>
        new Response(JSON.stringify({ success: true, result: [{ results: [], success: false }] }), {
          status: 200,
        }),
    });
    await expect(errDb.prepare("SELECT 1").all()).rejects.toThrow("statement failed");

    const badJsonDb = createRemoteD1({
      accountId: "acc1",
      databaseId: "db1",
      apiToken: "tok1",
      fetchImpl: async () => new Response("<html>502</html>", { status: 502 }),
    });
    await expect(badJsonDb.prepare("SELECT 1").all()).rejects.toThrow("HTTP 502");
  });
});
