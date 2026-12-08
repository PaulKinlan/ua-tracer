// `backfill-verified` contract: re-tags stored traces with published IP-range verdicts
// while honoring explicit Cloudflare `ip_source` provenance and falling back to header inspection
// on migrated legacy Deno traces (`ip_source IS NULL`, ua-tracer-4c9).

import { beforeEach, describe, expect, test } from "vitest";
import {
  getVerifiedBackfillState,
  runBackfillVerified,
  runVerifiedBackfillStep,
  storedIpSource,
} from "../backfill-verified.ts";
import { getTrace, getTraceStats, type IpSource, type TraceRecord } from "../storage.ts";
import { clearDb, seedBotRanges, testDb } from "./testenv.ts";

const TS = 1_700_000_000_000;
const GOOGLEBOT_UA = "Mozilla/5.0 (compatible; Googlebot/2.1)";

async function seedRow(
  db: D1Database,
  t: {
    id: string;
    ua: string;
    ip: string;
    ipSource?: IpSource;
    headers?: Record<string, string>;
    ts?: number;
    assetCount?: number;
    jsRan?: boolean;
  },
) {
  const ts = t.ts ?? TS;
  const nUa = t.ua.trim().toLowerCase() || "(no user-agent)";
  await db
    .prepare(
      `INSERT INTO traces (
      id, ts, ua, norm_ua, ip, ip_source, method, headers_json, asset_count, js_ran, kinds_json
    ) VALUES (?, ?, ?, ?, ?, ?, 'GET', ?, ?, ?, '["css"]')`,
    )
    .bind(
      t.id,
      ts,
      t.ua,
      nUa,
      t.ip,
      t.ipSource ?? null,
      JSON.stringify(t.headers ?? {}),
      t.assetCount ?? 0,
      t.jsRan ? 1 : 0,
    )
    .run();
}

describe("backfill_verified", () => {
  beforeEach(async () => {
    await clearDb();
    await seedBotRanges({ Googlebot: ["66.249.64.0/19", "2001:4860:4801::/48"] });
  });

  test("re-tags traces cleanly and preserves denormalised hit counters", async () => {
    const db = testDb();
    await seedRow(db, {
      id: "real",
      ua: GOOGLEBOT_UA,
      ip: "66.249.66.9",
      ipSource: "peer",
      assetCount: 4,
      jsRan: true,
    });
    await seedRow(db, {
      id: "spoof",
      ua: "Googlebot/2.1",
      ip: "203.0.113.9",
      ipSource: "peer",
      ts: TS + 1,
    });
    await seedRow(db, {
      id: "human",
      ua: "Mozilla/5.0 Chrome/120",
      ip: "203.0.113.9",
      ipSource: "peer",
      ts: TS + 2,
    });
    await seedRow(db, {
      id: "unfals",
      ua: "ChatGPT-User/1.0",
      ip: "203.0.113.9",
      ipSource: "peer",
      ts: TS + 3,
    });

    const res = await runBackfillVerified(db);
    expect(res.scanned).toBe(4);
    expect(res.updated).toBe(4);
    expect(res.tally["verified Googlebot"]).toBe(1);
    expect(res.tally["unverified Googlebot"]).toBe(1);
    expect(res.tally["unverifiable ChatGPT-User"]).toBe(1);
    expect(res.tally["(not a bot)"]).toBe(1);

    const realStats = await getTraceStats(db, "real");
    expect(realStats?.verified?.status).toBe("verified");
    expect(realStats?.assetCount).toBe(4);
    expect(realStats?.jsRan).toBe(true);

    // Idempotent
    const second = await runBackfillVerified(db);
    expect(second.scanned).toBe(4);
    expect(second.tally["verified Googlebot"]).toBe(1);
  });

  test("storedIpSource respects explicit Cloudflare ipSource and legacy header inference", () => {
    // Explicit Cloudflare Workers provenance wins even when CF proxy headers repeat the client IP.
    expect(
      storedIpSource({
        ip: "66.249.66.9",
        ipSource: "peer",
        headers: { "x-forwarded-for": "66.249.66.9", "cf-connecting-ip": "66.249.66.9" },
      }),
    ).toBe("peer");
    expect(storedIpSource({ ip: "66.249.66.9", ipSource: "claimed", headers: {} })).toBe("claimed");
    expect(
      storedIpSource({ ip: "unknown", ipSource: "unknown", headers: { "user-agent": "x" } }),
    ).toBe("unknown");

    // Legacy Deno-migrated records (ipSource === undefined) infer provenance from recorded headers.
    expect(
      storedIpSource({ ip: "66.249.66.9", headers: { "x-forwarded-for": "66.249.66.9" } }),
    ).toBe("claimed");
    expect(
      storedIpSource({
        ip: "66.249.66.9",
        headers: { "x-forwarded-for": "66.249.66.9, 10.0.0.1" },
      }),
    ).toBe("claimed");
    expect(storedIpSource({ ip: "66.249.66.9", headers: { "x-real-ip": "66.249.66.9" } })).toBe(
      "claimed",
    );
    expect(
      storedIpSource({ ip: "203.0.113.7", headers: { "x-forwarded-for": "66.249.66.1" } }),
    ).toBe("peer");
    expect(storedIpSource({ ip: "203.0.113.7", headers: {} })).toBe("unknown");
    expect(storedIpSource({ ip: "203.0.113.7", headers: undefined })).toBe("unknown");
    expect(storedIpSource({ ip: "unknown", headers: { "user-agent": "x" } })).toBe("unknown");
    expect(storedIpSource({ ip: "", headers: { "user-agent": "x" } })).toBe("unknown");
    expect(
      storedIpSource({ ip: "::ffff:66.249.66.9", headers: { "x-forwarded-for": "66.249.66.9" } }),
    ).toBe("claimed");
    expect(
      storedIpSource({ ip: "66.249.66.9", headers: { "x-forwarded-for": "::FFFF:66.249.66.9" } }),
    ).toBe("claimed");
    expect(storedIpSource({ ip: "203.0.113.7", headers: { "x-forwarded-for": "" } })).toBe("peer");
  });

  test("withholds verified verdicts for unprovenanced legacy records while verifying Cloudflare peer traces", async () => {
    const db = testDb();
    // Genuine legacy peer (no forwarding header match)
    await seedRow(db, {
      id: "genuineLegacy",
      ua: GOOGLEBOT_UA,
      ip: "66.249.66.12",
      headers: { "user-agent": GOOGLEBOT_UA },
    });
    // Cloudflare peer where proxy also sent x-forwarded-for matching client IP -> still "peer"!
    await seedRow(db, {
      id: "genuineCf",
      ua: GOOGLEBOT_UA,
      ip: "66.249.66.13",
      ipSource: "peer",
      headers: { "user-agent": GOOGLEBOT_UA, "x-forwarded-for": "66.249.66.13" },
      ts: TS + 1,
    });
    // Forged legacy records
    await seedRow(db, {
      id: "forgedXff",
      ua: GOOGLEBOT_UA,
      ip: "66.249.66.9",
      headers: { "user-agent": GOOGLEBOT_UA, "x-forwarded-for": "66.249.66.9" },
      ts: TS + 2,
    });
    await seedRow(db, {
      id: "forgedReal",
      ua: GOOGLEBOT_UA,
      ip: "66.249.66.10",
      headers: { "user-agent": GOOGLEBOT_UA, "x-real-ip": "66.249.66.10" },
      ts: TS + 3,
    });
    await seedRow(db, {
      id: "noHeaders",
      ua: GOOGLEBOT_UA,
      ip: "66.249.66.11",
      headers: {},
      ts: TS + 4,
    });
    await seedRow(db, {
      id: "spoofClaimed",
      ua: GOOGLEBOT_UA,
      ip: "203.0.113.9",
      headers: { "user-agent": GOOGLEBOT_UA, "x-forwarded-for": "203.0.113.9" },
      ts: TS + 5,
    });

    const res = await runBackfillVerified(db);
    expect(res.unprovenanced).toBe(4);
    expect(res.withheldVerified).toBe(3);
    expect(res.tally["verified Googlebot"]).toBe(2);
    expect(res.tally["unverifiable Googlebot"]).toBe(4);

    expect((await getTrace(db, "genuineLegacy"))?.verified?.status).toBe("verified");
    expect((await getTrace(db, "genuineCf"))?.verified?.status).toBe("verified");
    for (const id of ["forgedXff", "forgedReal", "noHeaders", "spoofClaimed"]) {
      const v = (await getTrace(db, id))?.verified;
      expect(v?.status, id).toBe("unverifiable");
      expect(v?.note, id).not.toContain("not in published range");
    }
  });

  test("persists truthful notes for unknown address, claimed IPv6, and unfalsifiable bots (505/94u/7si)", async () => {
    const db = testDb();
    await seedRow(db, {
      id: "noAddr",
      ua: GOOGLEBOT_UA,
      ip: "unknown",
      headers: { "user-agent": GOOGLEBOT_UA },
    });
    await seedRow(db, {
      id: "fwd6",
      ua: GOOGLEBOT_UA,
      ip: "2001:db8::5",
      headers: { "user-agent": GOOGLEBOT_UA, "x-forwarded-for": "2001:db8::5" },
      ts: TS + 1,
    });
    await seedRow(db, {
      id: "peer6",
      ua: GOOGLEBOT_UA,
      ip: "2001:4860:4801:1100::1",
      ipSource: "peer",
      headers: { "user-agent": GOOGLEBOT_UA },
      ts: TS + 2,
    });
    await seedRow(db, {
      id: "slackClaimed",
      ua: "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
      ip: "203.0.113.9",
      headers: {
        "user-agent": "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
        "x-forwarded-for": "203.0.113.9",
      },
      ts: TS + 3,
    });
    await seedRow(db, {
      id: "upper7si",
      ua: GOOGLEBOT_UA,
      ip: "66.249.66.7",
      headers: { "user-agent": GOOGLEBOT_UA, "x-forwarded-for": "::FFFF:66.249.66.7" },
      ts: TS + 4,
    });

    const res = await runBackfillVerified(db);
    expect(res.unprovenanced).toBe(4); // noAddr, fwd6, slackClaimed, upper7si

    expect((await getTrace(db, "noAddr"))?.verified?.note).toContain(
      "no client address was recorded",
    );
    expect((await getTrace(db, "fwd6"))?.verified?.note).toContain("forwarding header");
    expect((await getTrace(db, "fwd6"))?.verified?.note).not.toContain("IPv6");
    expect((await getTrace(db, "peer6"))?.verified?.status).toBe("verified");
    expect((await getTrace(db, "slackClaimed"))?.verified?.note).toContain(
      "does not publish IP ranges",
    );
    expect((await getTrace(db, "upper7si"))?.verified?.status).toBe("unverifiable");

    // Ensure non-id check in traceRecordFromRow safely skips empty id if ever queried.
    const t = (await getTrace(db, "peer6")) as TraceRecord;
    expect(t.id).toBe("peer6");
  });

  test("runVerifiedBackfillStep upgrades Claude-User/SeznamBot/Twitterbot, skips unchanged, and keeps provenance", async () => {
    const db = testDb();
    await seedBotRanges({
      ClaudeBot: ["160.79.104.0/23"],
      SeznamBot: ["77.75.77.0/24"],
    });

    await seedRow(db, {
      id: "claudePeer",
      ua: "Claude-User/1.0",
      ip: "160.79.106.247",
      ipSource: "peer",
      ts: TS,
    });
    await seedRow(db, {
      id: "claudeClaimed",
      ua: "Claude-User/1.0",
      ip: "160.79.106.247",
      ipSource: "claimed",
      ts: TS + 1,
    });
    await seedRow(db, {
      id: "seznam",
      ua: "Mozilla/5.0 (compatible; SeznamBot/4.0)",
      ip: "77.75.77.15",
      ipSource: "peer",
      ts: TS + 2,
    });
    await seedRow(db, {
      id: "twt",
      ua: "Twitterbot/1.0",
      ip: "199.16.156.10",
      ipSource: "peer",
      ts: TS + 3,
    });
    await seedRow(db, {
      id: "human",
      ua: "curl/8.0",
      ip: "198.51.100.1",
      ipSource: "peer",
      ts: TS + 4,
    });

    // Pre-mark `claudePeer` as the old buggy `unverified` verdict.
    await db
      .prepare(
        "UPDATE traces SET bot_name = 'ClaudeBot', verified_status = 'unverified', verified_json = ? WHERE id = 'claudePeer'",
      )
      .bind(JSON.stringify({ bot: "ClaudeBot", status: "unverified", note: "old" }))
      .run();

    const step = await runVerifiedBackfillStep(db, {
      version: "v-test-1",
      now: TS + 10_000,
      log: () => {},
    });
    expect(step.active).toBe(true);
    expect(step.completed).toBe(true);
    expect(step.scanned).toBe(5);
    expect(step.updated).toBe(4); // human stayed null -> unchanged

    expect((await getTrace(db, "claudePeer"))?.verified?.status).toBe("verified");
    expect((await getTrace(db, "claudeClaimed"))?.verified?.status).toBe("unverifiable");
    expect((await getTrace(db, "seznam"))?.verified).toMatchObject({
      bot: "SeznamBot",
      status: "verified",
    });
    expect((await getTrace(db, "twt"))?.verified).toMatchObject({
      bot: "Twitterbot",
      status: "unverifiable",
    });

    // Repeat with same version is a no-op.
    const noop = await runVerifiedBackfillStep(db, {
      version: "v-test-1",
      now: TS + 20_000,
      log: () => {},
    });
    expect(noop.active).toBe(false);
    expect(noop.scanned).toBe(0);
    expect(noop.updated).toBe(0);
  });

  test("runVerifiedBackfillStep guards against missing CIDR feeds and expired FCrDNS caches", async () => {
    const db = testDb();
    // Googlebot range is NOT seeded (clearDb below), while ClaudeBot is seeded.
    await clearDb();
    await seedBotRanges({ ClaudeBot: ["160.79.104.0/23"] });

    await seedRow(db, {
      id: "gVerified",
      ua: GOOGLEBOT_UA,
      ip: "66.249.66.1",
      ipSource: "peer",
      ts: TS,
    });
    await db
      .prepare(
        "UPDATE traces SET bot_name = 'Googlebot', verified_status = 'verified', verified_json = ? WHERE id = 'gVerified'",
      )
      .bind(JSON.stringify({ bot: "Googlebot", status: "verified", note: "cached" }))
      .run();

    await seedRow(db, {
      id: "yVerified",
      ua: "YandexBot/3.0",
      ip: "5.255.253.1",
      ipSource: "peer",
      ts: TS + 1,
    });
    await db
      .prepare(
        "UPDATE traces SET bot_name = 'YandexBot', verified_status = 'verified', verified_json = ? WHERE id = 'yVerified'",
      )
      .bind(JSON.stringify({ bot: "YandexBot", status: "verified", note: "fcrdns ok" }))
      .run();

    const step = await runVerifiedBackfillStep(db, {
      version: "v-guard-1",
      now: TS + 10_000,
      log: () => {},
    });
    expect(step.skippedUnavailable).toBe(1);
    expect(step.completed).toBe(false);
    // Both historical verified verdicts remain intact!
    expect((await getTrace(db, "gVerified"))?.verified?.status).toBe("verified");
    expect((await getTrace(db, "yVerified"))?.verified?.status).toBe("verified");
  });

  test("runVerifiedBackfillStep paginates across chunks cleanly and resets on version bump", async () => {
    const db = testDb();
    for (let i = 0; i < 5; i++) {
      await seedRow(db, {
        id: `p-${i}`,
        ua: "Twitterbot/1.0",
        ip: "199.16.156.10",
        ipSource: "peer",
        ts: TS + i * 1000,
      });
    }

    const s1 = await runVerifiedBackfillStep(db, {
      version: "v-chunk-1",
      now: TS + 10_000,
      batchLimit: 2,
      pageSize: 2,
      log: () => {},
    });
    expect(s1.completed).toBe(false);
    expect(s1.scanned).toBe(2);
    expect(s1.updated).toBe(2);

    const s2 = await runVerifiedBackfillStep(db, {
      version: "v-chunk-1",
      now: TS + 20_000,
      batchLimit: 2,
      pageSize: 2,
      log: () => {},
    });
    expect(s2.completed).toBe(false);
    expect(s2.scanned).toBe(2);
    expect(s2.updated).toBe(2);

    const s3 = await runVerifiedBackfillStep(db, {
      version: "v-chunk-1",
      now: TS + 30_000,
      batchLimit: 2,
      pageSize: 2,
      log: () => {},
    });
    expect(s3.completed).toBe(true);
    expect(s3.scanned).toBe(1);
    expect(s3.updated).toBe(1);
    expect((await getVerifiedBackfillState(db))?.updated).toBe(5);

    const s4 = await runVerifiedBackfillStep(db, {
      version: "v-chunk-2",
      now: TS + 40_000,
      batchLimit: 10,
      log: () => {},
    });
    expect(s4.active).toBe(true);
    expect(s4.completed).toBe(true);
    expect(s4.scanned).toBe(5);
    expect(s4.updated).toBe(0);
  });
});
