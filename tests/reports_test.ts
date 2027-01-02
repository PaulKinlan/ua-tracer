// Reports, analytics queries, CSV export & formula neutralization, and read-only /api/* routes.

import { beforeEach, describe, expect, test } from "vitest";
import {
  CAPABILITY_FEATURES,
  capabilityMatrix,
  capabilityMatrixHtml,
  computeCapabilityMatrix,
  supportLevel,
} from "../capabilities.ts";
import {
  agentProfileReport,
  asnSpoofingBreakdown,
  botSpoofingReport,
  cohortDailySeries,
  compareAgentsReport,
  computeBotDriftWatchlist,
  computeFamilyBaselines,
  crawlerCapabilityMatrix,
  dailyActivitySeries,
  driftAtomXml,
  MATRIX_STAGES,
  MATRIX_TIER_DEFS,
  mediaEnvironmentBreakdown,
  protocolAndNetworkBreakdown,
  queryTraces,
  refreshDailyRollups,
  TRACE_OFFSET_CAP,
  traceBaselineComparison,
  tracesToCsv,
} from "../reports.ts";
import {
  computeRobotsScorecard,
  robotsScorecard,
  robotsScorecardHtml,
} from "../robots-scorecard.ts";
import { classifySecurityProbe, logSecurityProbe } from "../security-probes.ts";
import { handler } from "../server.ts";
import {
  familyBaselinesSnapshot,
  readThroughSnapshot,
  refreshStatsSnapshots,
  SNAPSHOT_MAX_AGE_MS,
  securityProbeSummarySnapshot,
  tracesTotal,
  UA_LEADERBOARD_LIMIT,
  uaLeaderboard,
} from "../snapshots.ts";
import { logHit, logProbe, seedTrace } from "../storage.ts";
import {
  clearDb,
  connInfo,
  req,
  seedBotRanges,
  testDb,
  testEnv,
  traceBaseFromHtml,
} from "./testenv.ts";

describe("reports", () => {
  beforeEach(async () => {
    await clearDb();
    await seedBotRanges({ Googlebot: ["66.249.64.0/19"] });
  });

  async function seedCorpus() {
    const db = testDb();
    const baseTs = Date.now() - 2 * 3_600_000;

    // 1. Verified Googlebot that ran JS + fetch
    await seedTrace(
      db,
      {
        id: "t-gbot",
        ts: baseTs,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
        ip: "66.249.66.1",
        ipSource: "peer",
        method: "GET",
        headers: { authorization: "Bearer should-redact", "x-safe": "ok" },
        secret: "top-secret-never-leak",
        verified: { bot: "Googlebot", status: "verified", note: "IP in Googlebot published range" },
        cf: {
          asn: 15169,
          asOrg: "Google LLC",
          country: "US",
          colo: "IAD",
          httpProtocol: "HTTP/2",
          tlsVersion: "TLSv1.3",
          rttMs: 4,
        },
      },
      {
        id: "t-gbot",
        ts: baseTs,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
        ip: "66.249.66.1",
        assetCount: 0,
        jsRan: false,
        kinds: [],
        verified: { bot: "Googlebot", status: "verified", note: "IP in Googlebot published range" },
        cf: {
          asn: 15169,
          asOrg: "Google LLC",
          country: "US",
          colo: "IAD",
          httpProtocol: "HTTP/2",
          tlsVersion: "TLSv1.3",
          rttMs: 4,
        },
      },
    );
    await logHit(db, {
      id: "t-gbot",
      kind: "css",
      ts: baseTs + 10,
      ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
      ip: "66.249.66.1",
      method: "GET",
      headers: { cookie: "ua-tracer-trace=t-gbot" },
      cookieSent: true,
    });
    await logHit(db, {
      id: "t-gbot",
      kind: "js-ran",
      ts: baseTs + 20,
      ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
      ip: "66.249.66.1",
      method: "GET",
      headers: {},
    });
    await logHit(db, {
      id: "t-gbot",
      kind: "fetch-ran",
      ts: baseTs + 30,
      ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
      ip: "66.249.66.1",
      method: "GET",
      headers: {},
    });

    // 2. Spoofed Googlebot from another ASN & country, no JS
    await seedTrace(
      db,
      {
        id: "t-spoof",
        ts: baseTs + 1000,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
        ip: "203.0.113.99",
        ipSource: "peer",
        method: "GET",
        headers: {},
        verified: {
          bot: "Googlebot",
          status: "unverified",
          note: "UA claims Googlebot but IP not in published range",
        },
        cf: {
          asn: 14061,
          asOrg: "DigitalOcean",
          country: "DE",
          colo: "FRA",
          httpProtocol: "HTTP/1.1",
          tlsVersion: "TLSv1.2",
        },
      },
      {
        id: "t-spoof",
        ts: baseTs + 1000,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
        ip: "203.0.113.99",
        assetCount: 0,
        jsRan: false,
        kinds: [],
        verified: {
          bot: "Googlebot",
          status: "unverified",
          note: "UA claims Googlebot but IP not in published range",
        },
        cf: {
          asn: 14061,
          asOrg: "DigitalOcean",
          country: "DE",
          colo: "FRA",
          httpProtocol: "HTTP/1.1",
          tlsVersion: "TLSv1.2",
        },
      },
    );

    // 3. Formula-injection UA for CSV test
    await seedTrace(
      db,
      {
        id: "t-formula",
        ts: baseTs + 2000,
        ua: '=CMD("calc")',
        ip: "198.51.100.10",
        ipSource: "peer",
        method: "GET",
        headers: {},
        cf: { asn: 64512, asOrg: "+EvilOrg", country: "GB", httpProtocol: "HTTP/3" },
      },
      {
        id: "t-formula",
        ts: baseTs + 2000,
        ua: '=CMD("calc")',
        ip: "198.51.100.10",
        assetCount: 0,
        jsRan: false,
        kinds: [],
        cf: { asn: 64512, asOrg: "+EvilOrg", country: "GB", httpProtocol: "HTTP/3" },
      },
    );

    await logProbe(db, "/robots.txt", req("/robots.txt"), "66.249.66.1");
    await logSecurityProbe(
      db,
      req("/.env", { headers: { "user-agent": "curl/8.0" } }),
      "203.0.113.99",
      { asn: 14061, asOrg: "DigitalOcean", country: "DE", httpProtocol: "HTTP/1.1" },
      classifySecurityProbe("/.env", "")!,
      baseTs + 3000,
    );
  }

  test("queryTraces pages with keyset cursors, never counts filtered matches, and takes the unfiltered total from a cheap source", async () => {
    const db = testDb();
    await seedCorpus();
    const everything = await queryTraces(db, { limit: 200 });
    const n = everything.traces.length;
    expect(n).toBeGreaterThan(2);
    expect(everything.hasMore).toBe(false);
    expect(everything.total).toBeUndefined();

    // Walk the whole list one row at a time through nextBefore: same rows, same order, no repeats.
    const walked: string[] = [];
    let before: string | undefined;
    for (let i = 0; i < n + 2; i++) {
      const page = await queryTraces(db, { limit: 1, before });
      walked.push(...page.traces.map((t) => t.id));
      if (!page.hasMore) break;
      expect(page.nextBefore).toBeTruthy();
      before = page.nextBefore;
    }
    expect(walked).toEqual(everything.traces.map((t) => t.id));

    // Cursors survive a tie on ts (ordered by id within the same millisecond).
    const tieTs = Date.now() - 1000;
    for (const id of ["tie-b", "tie-a", "tie-c"]) {
      await seedTrace(
        db,
        { id, ts: tieTs, ua: "TieBot/1.0", ip: "198.51.100.1", method: "GET", headers: {} },
        {
          id,
          ts: tieTs,
          ua: "TieBot/1.0",
          ip: "198.51.100.1",
          assetCount: 0,
          jsRan: false,
          kinds: [],
        },
      );
    }
    const tieIds: string[] = [];
    before = undefined;
    for (let i = 0; i < 5; i++) {
      const page = await queryTraces(db, { ua: "TieBot/1.0", limit: 1, before });
      tieIds.push(...page.traces.map((t) => t.id));
      if (!page.hasMore) break;
      before = page.nextBefore;
    }
    expect(tieIds).toEqual(["tie-a", "tie-b", "tie-c"]);

    // Malformed cursors fall back to the first page; legacy offsets past the cap return nothing.
    expect((await queryTraces(db, { limit: 1, before: "nope" })).traces).toHaveLength(1);
    expect((await queryTraces(db, { limit: 1, offset: TRACE_OFFSET_CAP })).traces).toEqual([]);

    let calls = 0;
    const hinted = await queryTraces(
      db,
      {},
      {
        unfilteredTotal: async () => {
          calls++;
          return 7;
        },
      },
    );
    expect(calls).toBe(1);
    expect(hinted.total).toBe(7);
    // A filtered query never uses the unfiltered source and reports no total.
    const filtered = await queryTraces(
      db,
      { jsOnly: true },
      { unfilteredTotal: async () => ++calls },
    );
    expect(calls).toBe(1);
    expect(filtered.total).toBeUndefined();

    // Country filters match regardless of the case the caller typed.
    const de = await queryTraces(db, { country: "de" });
    const DE = await queryTraces(db, { country: "DE" });
    expect(de.traces.map((t) => t.id)).toEqual(DE.traces.map((t) => t.id));
  });

  test("filtered trace queries use an index instead of scanning traces", async () => {
    const db = testDb();
    const plan = async (sql: string) =>
      (await db.prepare(`EXPLAIN QUERY PLAN ${sql}`).all<{ detail: string }>()).results
        .map((r) => r.detail)
        .join(" | ");
    const order = "ORDER BY ts DESC, id ASC LIMIT 51";
    for (const where of ["http_protocol = 'HTTP/2'", "js_ran = 1", "country = 'DE'"]) {
      const detail = await plan(`SELECT id FROM traces WHERE ${where} ${order}`);
      expect(detail, where).toMatch(/USING (COVERING )?INDEX/);
      expect(detail, where).not.toMatch(/USE TEMP B-TREE/);
    }
  });

  test("family baselines are totalled once and reused for named-family trace pages", async () => {
    const db = testDb();
    await seedCorpus();
    const live = await traceBaselineComparison(db, {
      ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
      botName: "Googlebot",
      assetCount: 3,
      jsRan: true,
    });
    let loads = 0;
    const cached = await traceBaselineComparison(
      db,
      {
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
        botName: "Googlebot",
        assetCount: 3,
        jsRan: true,
      },
      {
        familyBaselines: async () => {
          loads++;
          return computeFamilyBaselines(db);
        },
      },
    );
    expect(loads).toBe(1);
    expect(cached).toEqual(live);
    expect(await familyBaselinesSnapshot(db)).toEqual(await computeFamilyBaselines(db));
  });

  test("stats snapshots create their own table when the migration was never applied", async () => {
    const db = testDb();
    await db.prepare("DROP TABLE stats_snapshots").run();
    try {
      let computed = 0;
      const compute = async () => ++computed;
      expect(await readThroughSnapshot(db, "k", compute)).toBe(1);
      expect(await readThroughSnapshot(db, "k", compute)).toBe(1);
      expect(computed).toBe(1);
    } finally {
      await db
        .prepare(
          "CREATE TABLE IF NOT EXISTS stats_snapshots (key TEXT PRIMARY KEY, json TEXT NOT NULL, computed_at INTEGER NOT NULL)",
        )
        .run();
    }
  });

  test("stats snapshots are read as one row until stale, then recomputed", async () => {
    const db = testDb();
    let computed = 0;
    const compute = async () => ({ n: ++computed });
    const t0 = 1_700_000_000_000;
    expect(await readThroughSnapshot(db, "k", compute, { now: t0 })).toEqual({ n: 1 });
    expect(await readThroughSnapshot(db, "k", compute, { now: t0 + 1000 })).toEqual({ n: 1 });
    expect(
      await readThroughSnapshot(db, "k", compute, { now: t0 + SNAPSHOT_MAX_AGE_MS + 1 }),
    ).toEqual({ n: 2 });
    expect(computed).toBe(2);

    // Once stale, only the reader that claims the refresh recomputes; one that arrives while
    // the claim stands keeps the previous value instead of scanning again.
    const t1 = t0 + 2 * SNAPSHOT_MAX_AGE_MS + 2;
    const [a, b] = await Promise.all([
      readThroughSnapshot(db, "k", compute, { now: t1 }),
      readThroughSnapshot(db, "k", async () => ({ n: -1 }), { now: t1 }),
    ]);
    expect([a, b]).toContainEqual({ n: 3 });
    expect([a, b]).toContainEqual({ n: 2 });
    expect([a, b]).not.toContainEqual({ n: -1 });
    expect(computed).toBe(3);
  });

  test("uaLeaderboard keeps only the busiest UAs but exact totals; cron refresh warms every snapshot", async () => {
    const db = testDb();
    const n = UA_LEADERBOARD_LIMIT + 5;
    const stmts = [];
    for (let i = 0; i < n; i++) {
      stmts.push(
        db
          .prepare("INSERT INTO ua_aggregates (norm_ua, ua, count, js_ran) VALUES (?, ?, ?, ?)")
          .bind(`ua-${i}`, `Agent-${i}`, i + 1, i % 2),
      );
    }
    await db.batch(stmts);
    const board = await uaLeaderboard(db);
    expect(board.entries).toHaveLength(UA_LEADERBOARD_LIMIT);
    expect(board.entries[0][0]).toBe(`Agent-${n - 1}`);
    expect(board.distinct).toBe(n);
    expect(board.total).toBe((n * (n + 1)) / 2);
    expect(board.jsRanTotal).toBe(Math.floor(n / 2));

    await seedCorpus();
    const written = await refreshStatsSnapshots(db);
    expect(written).toBeGreaterThanOrEqual(7);
    const rows = await db
      .prepare("SELECT key FROM stats_snapshots ORDER BY key")
      .all<{ key: string }>();
    expect(rows.results.map((r) => r.key)).toEqual([
      "family-baselines",
      "security-summary:24h",
      "security-summary:30d",
      "security-summary:7d",
      "security-summary:all",
      "traces-total",
      "ua-leaderboard",
    ]);
    const live = await db.prepare("SELECT COUNT(*) AS c FROM traces").first<{ c: number }>();
    expect(await tracesTotal(db)).toBe(Number(live?.c));
    const summary = await securityProbeSummarySnapshot(db, "all");
    expect(summary).toHaveProperty("totalHits");
  });

  test("queryTraces supports multi-dimensional SQL filters and pagination", async () => {
    await seedCorpus();
    const db = testDb();

    const byVerified = await queryTraces(db, { verified: "verified" });
    expect(byVerified.traces.map((t) => t.id)).toEqual(["t-gbot"]);

    const bySpoofAndCountry = await queryTraces(db, { verified: "unverified", country: "de" });
    expect(bySpoofAndCountry.traces.map((t) => t.id)).toEqual(["t-spoof"]);

    const byAsn = await queryTraces(db, { asn: 15169 });
    expect(byAsn.traces.map((t) => t.id)).toEqual(["t-gbot"]);

    const byKind = await queryTraces(db, { kind: "fetch-ran" });
    expect(byKind.traces.map((t) => t.id)).toEqual(["t-gbot"]);

    const byProto = await queryTraces(db, { proto: "HTTP/3" });
    expect(byProto.traces.map((t) => t.id)).toEqual(["t-formula"]);

    const paged = await queryTraces(
      db,
      { limit: 1, offset: 1 },
      { unfilteredTotal: async () => 3 },
    );
    expect(paged.total).toBe(3);
    expect(paged.hasMore).toBe(true);
    expect(paged.traces.length).toBe(1);
    expect(paged.traces[0].id).toBe("t-spoof");

    // A filtered list never counts: it only says whether another page exists.
    const filtered = await queryTraces(db, { proto: "HTTP/3" }, { unfilteredTotal: async () => 3 });
    expect(filtered.total).toBeUndefined();
    expect(filtered.hasMore).toBe(false);
  });

  test("analytics aggregations summarize matrix, spoofing, daily series, and network telemetry", async () => {
    await seedCorpus();
    const db = testDb();

    const matrix = await crawlerCapabilityMatrix(db);
    const gRow = matrix.find((r) => r.normUa?.includes("googlebot/2.1"));
    expect(gRow?.total).toBe(2);
    expect(gRow?.counts["js-ran"]).toBe(1);
    expect(gRow?.counts["fetch-ran"]).toBe(1);

    const spoofing = await botSpoofingReport(db);
    expect(spoofing.bots[0]).toEqual({
      bot: "Googlebot",
      verified: 1,
      unverified: 1,
      unverifiable: 0,
      total: 2,
    });
    expect(spoofing.topSpoofingAsns[0]?.asn).toBe(14061);

    const series = await dailyActivitySeries(db, { days: 7 });
    expect(series.length).toBeGreaterThanOrEqual(1);
    const tot = series.reduce((a, b) => a + b.traces, 0);
    expect(tot).toBe(3);

    const net = await protocolAndNetworkBreakdown(db);
    expect(net.byProtocol.some((p) => p.protocol === "HTTP/2" && p.count === 1)).toBe(true);
    expect(net.topCountries.some((c) => c.country === "DE")).toBe(true);
  });

  test("tracesToCsv neutralizes spreadsheet formula-injection prefixes and escapes quotes", () => {
    const csv = tracesToCsv([
      {
        id: "c1",
        ts: 1_700_000_000_000,
        ua: '=CMD("calc")',
        ip: "198.51.100.1",
        assetCount: 2,
        jsRan: true,
        kinds: ["css", "js-ran"],
        cf: { asn: 64512, asOrg: "@Org, Inc.", country: "US" },
      },
      {
        id: "c2",
        ts: 1_700_000_001_000,
        ua: "+1+2",
        ip: "-20",
        assetCount: 0,
        jsRan: false,
        kinds: [],
        cf: { asOrg: "-10" },
      },
    ]);
    const lines = csv.trim().split("\n");
    expect(lines[0]).toContain("id,ts,iso,ua,ip");
    expect(lines[1]).toContain(`"'=CMD(""calc"")"`);
    expect(lines[1]).toContain(`"'@Org, Inc."`);
    expect(lines[2]).toContain("'+1+2");
    expect(lines[2]).toContain("'-10");
    // Neither trace is a verified bot, so neither address reaches the export.
    expect(lines[1]).toContain(",[ip hidden],");
    expect(csv).not.toContain("-20");
  });

  test("HTTP /reports and /api/* endpoints serve complete read-only telemetry without secrets", async () => {
    await seedCorpus();

    const reportsRes = await handler(req("/reports?window=30d"), testEnv());
    expect(reportsRes.status).toBe(200);
    const reportsHtml = await reportsRes.text();
    expect(reportsHtml).toContain("Crawler capability matrix");
    expect(reportsHtml).toContain("DigitalOcean");

    const apiTracesJson = await handler(req("/api/traces?verified=verified"), testEnv());
    expect(apiTracesJson.status).toBe(200);
    const tracesData = (await apiTracesJson.json()) as {
      total?: number;
      hasMore: boolean;
      traces: Array<{ id: string; secret?: string }>;
    };
    // Filtered lists are not counted (that COUNT was the main D1 read cost).
    expect(tracesData.total).toBeUndefined();
    expect(tracesData.hasMore).toBe(false);
    expect(tracesData.traces[0].id).toBe("t-gbot");
    expect("secret" in tracesData.traces[0]).toBe(false);

    const apiTracesCsv = await handler(req("/api/traces?format=csv"), testEnv());
    expect(apiTracesCsv.status).toBe(200);
    expect(apiTracesCsv.headers.get("content-type")).toBe("text/csv; charset=utf-8");
    expect(apiTracesCsv.headers.get("content-disposition")).toContain("ua-tracer-traces.csv");
    const csvText = await apiTracesCsv.text();
    expect(csvText).toContain(`"'=CMD(""calc"")"`);

    // /api/trace/{id} omits secret and redacts headers.
    const apiTrace = await handler(req("/api/trace/t-gbot"), testEnv());
    expect(apiTrace.status).toBe(200);
    const rawJson = await apiTrace.text();
    expect(rawJson).not.toContain("top-secret-never-leak");
    const parsedTrace = JSON.parse(rawJson) as {
      trace: { id: string; secret?: string; headers: Record<string, string> };
      hits: Array<{ cookieSent?: boolean; headers: Record<string, string> }>;
    };
    expect(parsedTrace.trace.secret).toBeUndefined();
    expect(parsedTrace.trace.headers.authorization).toBe("[redacted]");
    expect(parsedTrace.hits[0].cookieSent).toBe(true);
    expect(parsedTrace.hits[0].headers.cookie).toBe("[redacted]");

    // Minted trace via homepage also hides secret in /api/trace/{id}.
    const home = await handler(
      req("/", { headers: { "user-agent": "ApiTestBot/1" } }),
      testEnv(),
      connInfo("203.0.113.5"),
    );
    const { id: mintedId, secret: mintedSecret } = traceBaseFromHtml(await home.text());
    const mintedApi = await (await handler(req(`/api/trace/${mintedId}`), testEnv())).text();
    expect(mintedApi).not.toContain(mintedSecret);

    expect((await handler(req("/api/trace/doesnotexist"), testEnv())).status).toBe(404);
    expect((await handler(req(`/api/trace/${"a".repeat(200)}`), testEnv())).status).toBe(404);

    const statsRes = await handler(req("/api/stats?window=7d"), testEnv());
    expect(statsRes.status).toBe(200);
    const statsJson = (await statsRes.json()) as {
      totalTraces: number;
      matrix: unknown[];
      security: { totalHits: number };
    };
    expect(statsJson.totalTraces).toBe(4);
    expect(statsJson.security.totalHits).toBe(1);

    const secApi = await handler(req("/api/security-probes?category=secrets"), testEnv());
    expect(secApi.status).toBe(200);
    const secJson = (await secApi.json()) as {
      summary: { totalHits: number };
      probes: Array<{ path: string }>;
    };
    expect(secJson.summary.totalHits).toBe(1);
    expect(secJson.probes[0].path).toBe("/.env");
  });

  test("MATRIX_STAGES and MATRIX_TIER_DEFS cover all stages across the 4 capability tiers", () => {
    expect(MATRIX_TIER_DEFS.map((t) => t.tier)).toEqual([
      "HTML / Meta",
      "Subresources",
      "JS & Execution",
      "Advanced & Trap",
    ]);
    const flattened = MATRIX_TIER_DEFS.flatMap((t) => t.stages);
    expect(flattened).toEqual(MATRIX_STAGES);

    const kinds = MATRIX_STAGES.map((s) => s.kind);
    expect(new Set(kinds).size).toBe(kinds.length);
    for (const required of [
      "css",
      "css-bg",
      "css-font",
      "css-import",
      "css-print",
      "css-has",
      "css-anchor",
      "pic-avif",
      "video-poster",
      "video-src",
      "redirect-target",
      "manifest",
      "iframe",
      "iframe-img",
      "js",
      "js-ran",
      "module",
      "module-ran",
      "fetch-ran",
      "wasm-ran",
      "worker-ran",
      "ws",
      "sse",
      "fetch-later",
      "pagehide",
      "csp-report",
      "ping",
      "harness",
      "webmcp-api",
      "webmcp-tool",
      "agent-form",
      "css-print-bg",
      "css-never",
      "timing",
      "noscript-img",
      "markdown-alt",
      "shadow-img",
      "speculation-prefetch",
      "js-delayed",
      "robots-disallowed",
    ]) {
      expect(kinds).toContain(required);
    }
  });

  test("crawlerCapabilityMatrix supports groupBy=family, cohort filters, and hideEmpty", async () => {
    const db = testDb();
    const now = Date.now();

    await seedTrace(
      db,
      {
        id: "m-g1",
        ts: now - 5000,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        ip: "66.249.66.1",
        ipSource: "peer",
        method: "GET",
        headers: {},
        verified: { bot: "Googlebot", status: "verified", note: "ok" },
        cf: { asn: 15169, asOrg: "Google LLC" },
      },
      {
        id: "m-g1",
        ts: now - 5000,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        ip: "66.249.66.1",
        assetCount: 3,
        jsRan: true,
        kinds: ["css", "js-ran", "js-delayed"],
      },
    );

    await seedTrace(
      db,
      {
        id: "m-g2",
        ts: now - 4000,
        ua: "Googlebot-Image/1.0",
        ip: "198.51.100.7",
        ipSource: "peer",
        method: "GET",
        headers: {},
        verified: { bot: "Googlebot", status: "unverified", note: "spoofed" },
        cf: { asn: 14061, asOrg: "DigitalOcean" },
      },
      {
        id: "m-g2",
        ts: now - 4000,
        ua: "Googlebot-Image/1.0",
        ip: "198.51.100.7",
        assetCount: 1,
        jsRan: false,
        kinds: ["robots-disallowed"],
      },
    );

    await seedTrace(
      db,
      {
        id: "m-gpt",
        ts: now - 3000,
        ua: "GPTBot/1.0",
        ip: "203.0.113.20",
        ipSource: "peer",
        method: "GET",
        headers: {},
      },
      {
        id: "m-gpt",
        ts: now - 3000,
        ua: "GPTBot/1.0",
        ip: "203.0.113.20",
        assetCount: 2,
        jsRan: false,
        kinds: ["noscript-img", "markdown-alt"],
      },
    );

    await seedTrace(
      db,
      {
        id: "m-dc",
        ts: now - 2000,
        ua: "Mozilla/5.0 Chrome/120.0.0.0 Safari/537.36",
        ip: "203.0.113.30",
        ipSource: "peer",
        method: "GET",
        headers: {},
        anomalyFlags: ["datacenter-browser"],
        cf: { asn: 14061, asOrg: "DigitalOcean" },
      },
      {
        id: "m-dc",
        ts: now - 2000,
        ua: "Mozilla/5.0 Chrome/120.0.0.0 Safari/537.36",
        ip: "203.0.113.30",
        assetCount: 4,
        jsRan: true,
        kinds: ["css", "js-ran", "shadow-img", "speculation-prefetch"],
      },
    );

    await seedTrace(
      db,
      {
        id: "m-curl",
        ts: now - 1000,
        ua: "curl/8.4.0",
        ip: "203.0.113.40",
        ipSource: "peer",
        method: "GET",
        headers: {},
      },
      {
        id: "m-curl",
        ts: now - 1000,
        ua: "curl/8.4.0",
        ip: "203.0.113.40",
        assetCount: 0,
        jsRan: false,
        kinds: [],
      },
    );

    const familyAll = await crawlerCapabilityMatrix(db, { groupBy: "family" });
    const gFam = familyAll.find((r) => r.slug === "googlebot");
    expect(gFam).toMatchObject({
      label: "Googlebot",
      normUa: null,
      slug: "googlebot",
      category: "verified-crawler",
      total: 2,
      jsRanCount: 1,
      verifiedCount: 1,
      unverifiedCount: 1,
      rawUaCount: 2,
    });
    expect(gFam?.counts["js-delayed"]).toBe(1);
    expect(gFam?.counts["robots-disallowed"]).toBe(1);

    const botsOnly = await crawlerCapabilityMatrix(db, { groupBy: "family", filter: "bots" });
    expect(botsOnly.map((r) => r.slug).sort()).toEqual(["googlebot", "gptbot"]);

    const jsOnly = await crawlerCapabilityMatrix(db, { groupBy: "family", filter: "js" });
    expect(jsOnly.map((r) => r.slug).sort()).toEqual(["chrome", "googlebot"]);
    expect(jsOnly.find((r) => r.slug === "googlebot")?.total).toBe(1);

    const spoofedOnly = await crawlerCapabilityMatrix(db, { groupBy: "family", filter: "spoofed" });
    expect(spoofedOnly.map((r) => r.slug)).toEqual(["googlebot"]);
    expect(spoofedOnly[0].total).toBe(1);
    expect(spoofedOnly[0].counts["robots-disallowed"]).toBe(1);

    const dcOnly = await crawlerCapabilityMatrix(db, { groupBy: "family", filter: "datacenter" });
    expect(dcOnly.map((r) => r.slug)).toEqual(["chrome"]);

    const nonEmptyRaw = await crawlerCapabilityMatrix(db, { groupBy: "raw", hideEmpty: true });
    expect(nonEmptyRaw.some((r) => r.label === "curl/8.4.0")).toBe(false);
    expect(nonEmptyRaw.some((r) => r.label === "GPTBot/1.0")).toBe(true);

    const nonEmptyFam = await crawlerCapabilityMatrix(db, { groupBy: "family", hideEmpty: true });
    expect(nonEmptyFam.some((r) => r.slug === "cli-fetchers")).toBe(false);
  });

  test("agentProfileReport and compareAgentsReport compute family metrics, anomalies, and deltas", async () => {
    const db = testDb();
    const now = Date.now();

    expect(await agentProfileReport(db, "does-not-exist")).toBeNull();

    const emptyBing = await agentProfileReport(db, "bingbot");
    expect(emptyBing).not.toBeNull();
    expect(emptyBing?.total).toBe(0);
    expect(emptyBing?.avgAssets).toBe(0);
    expect(emptyBing?.recentTraces).toEqual([]);

    // Old trace outside sinceMs window
    await seedTrace(
      db,
      {
        id: "p-old",
        ts: now - 10 * 86_400_000,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
        ip: "66.249.66.1",
        method: "GET",
        headers: {},
        verified: { bot: "Googlebot", status: "verified", note: "ok" },
      },
      {
        id: "p-old",
        ts: now - 10 * 86_400_000,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
        ip: "66.249.66.1",
        assetCount: 10,
        jsRan: true,
        kinds: ["css", "js-ran"],
      },
    );

    await seedTrace(
      db,
      {
        id: "p-g1",
        ts: now - 2000,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
        ip: "66.249.66.1",
        method: "GET",
        headers: {},
        verified: { bot: "Googlebot", status: "verified", note: "ok" },
        cf: { asn: 15169, asOrg: "Google LLC", httpProtocol: "HTTP/2" },
        webBotAuth: {
          present: true,
          label: "sig1",
          agent: "googlebot",
          keyId: "k1",
          tag: null,
          coveredComponents: ["@authority"],
          created: null,
          expires: null,
          verified: true,
          verifyNote: "verified",
        },
        anomalyFlags: ["fast-burst"],
      },
      {
        id: "p-g1",
        ts: now - 2000,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
        ip: "66.249.66.1",
        assetCount: 5,
        jsRan: true,
        kinds: ["css", "js-ran", "module-ran", "wasm-ran", "worker-ran"],
      },
    );

    await seedTrace(
      db,
      {
        id: "p-g2",
        ts: now - 1000,
        ua: "Googlebot-News",
        ip: "203.0.113.88",
        method: "GET",
        headers: {},
        verified: { bot: "Googlebot", status: "unverified", note: "spoofed" },
        cf: { asn: 14061, asOrg: "DigitalOcean", httpProtocol: "HTTP/1.1" },
        anomalyFlags: ["robots-violation"],
      },
      {
        id: "p-g2",
        ts: now - 1000,
        ua: "Googlebot-News",
        ip: "203.0.113.88",
        assetCount: 1,
        jsRan: false,
        kinds: ["robots-disallowed"],
      },
    );

    await seedTrace(
      db,
      {
        id: "p-gpt",
        ts: now - 500,
        ua: "GPTBot/1.0",
        ip: "203.0.113.99",
        method: "GET",
        headers: {},
        verified: { bot: "GPTBot", status: "unverifiable", note: "no range" },
        cf: { asn: 8075, asOrg: "Microsoft", httpProtocol: "HTTP/2" },
      },
      {
        id: "p-gpt",
        ts: now - 500,
        ua: "GPTBot/1.0",
        ip: "203.0.113.99",
        assetCount: 1,
        jsRan: false,
        kinds: ["css"],
      },
    );

    const sinceMs = now - 86_400_000;
    const gProfile = await agentProfileReport(db, "googlebot", { sinceMs });
    expect(gProfile).not.toBeNull();
    expect(gProfile?.total).toBe(2);
    expect(gProfile?.jsRan).toBe(1);
    expect(gProfile?.avgAssets).toBe(3);
    expect(gProfile?.verified).toBe(1);
    expect(gProfile?.unverified).toBe(1);
    expect(gProfile?.unverifiable).toBe(0);
    expect(gProfile?.webBotAuthCount).toBe(1);
    expect(gProfile?.robotsViolations).toBe(1);
    expect(gProfile?.kindCounts.css).toBe(1);
    expect(gProfile?.kindCounts["wasm-ran"]).toBe(1);
    expect(gProfile?.topAsns).toHaveLength(2);
    expect(gProfile?.protocols.map((p) => p.protocol).sort()).toEqual(["HTTP/1.1", "HTTP/2"]);
    expect(gProfile?.anomalyCounts).toEqual([
      { flag: "fast-burst", count: 1 },
      { flag: "robots-violation", count: 1 },
    ]);
    expect(gProfile?.rawUas).toHaveLength(2);
    expect(gProfile?.recentTraces.map((t) => t.id)).toEqual(["p-g2", "p-g1"]);

    expect(await compareAgentsReport(db, "googlebot", "missing")).toBeNull();
    const cmp = await compareAgentsReport(db, "googlebot", "gptbot", { sinceMs });
    expect(cmp).not.toBeNull();
    const byMetric = new Map(cmp!.deltas.map((d) => [d.metric, d]));
    expect(byMetric.get("jsRatePct")).toMatchObject({ aValue: 50, bValue: 0, unit: "pct" });
    expect(byMetric.get("avgAssets")).toMatchObject({ aValue: 3, bValue: 1, unit: "num" });
    expect(byMetric.get("verifiedPct")).toMatchObject({ aValue: 50, bValue: 0, unit: "pct" });
    expect(byMetric.get("cssPct")).toMatchObject({ aValue: 50, bValue: 100, unit: "pct" });
    expect(byMetric.get("modulePct")).toMatchObject({ aValue: 50, bValue: 0, unit: "pct" });
    expect(byMetric.get("wasmPct")).toMatchObject({ aValue: 50, bValue: 0, unit: "pct" });
    expect(byMetric.get("workerPct")).toMatchObject({ aValue: 50, bValue: 0, unit: "pct" });
    expect(byMetric.get("webBotAuthPct")).toMatchObject({ aValue: 50, bValue: 0, unit: "pct" });
    expect(byMetric.get("robotsViolationPct")).toMatchObject({
      aValue: 50,
      bValue: 0,
      unit: "pct",
    });
  });

  test("traceBaselineComparison handles known families, norm_ua generic fallback, and empty baselines", async () => {
    const db = testDb();
    const now = Date.now();

    const empty = await traceBaselineComparison(db, {
      ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
      botName: "Googlebot",
      assetCount: 2,
      jsRan: false,
    });
    expect(empty).toBeNull();

    await seedTrace(
      db,
      {
        id: "b-1",
        ts: now - 3000,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
        ip: "66.249.66.1",
        method: "GET",
        headers: {},
        verified: { bot: "Googlebot", status: "verified", note: "ok" },
      },
      {
        id: "b-1",
        ts: now - 3000,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
        ip: "66.249.66.1",
        assetCount: 4,
        jsRan: true,
        kinds: ["css", "js-ran"],
      },
    );
    await seedTrace(
      db,
      {
        id: "b-2",
        ts: now - 2000,
        ua: "Googlebot-Image/1.0",
        ip: "66.249.66.2",
        method: "GET",
        headers: {},
        verified: { bot: "Googlebot", status: "verified", note: "ok" },
      },
      {
        id: "b-2",
        ts: now - 2000,
        ua: "Googlebot-Image/1.0",
        ip: "66.249.66.2",
        assetCount: 2,
        jsRan: false,
        kinds: [],
      },
    );
    await seedTrace(
      db,
      {
        id: "b-other-1",
        ts: now - 1500,
        ua: "CustomScraper/1.0",
        ip: "198.51.100.1",
        method: "GET",
        headers: {},
      },
      {
        id: "b-other-1",
        ts: now - 1500,
        ua: "CustomScraper/1.0",
        ip: "198.51.100.1",
        assetCount: 1,
        jsRan: false,
        kinds: [],
      },
    );
    await seedTrace(
      db,
      {
        id: "b-other-2",
        ts: now - 1000,
        ua: "DifferentTool/2.0",
        ip: "198.51.100.2",
        method: "GET",
        headers: {},
      },
      {
        id: "b-other-2",
        ts: now - 1000,
        ua: "DifferentTool/2.0",
        ip: "198.51.100.2",
        assetCount: 9,
        jsRan: true,
        kinds: ["js-ran"],
      },
    );

    const gBaseline = await traceBaselineComparison(db, {
      ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
      botName: "Googlebot",
      assetCount: 1,
      jsRan: false,
    });
    expect(gBaseline).not.toBeNull();
    expect(gBaseline?.family.slug).toBe("googlebot");
    expect(gBaseline?.sampleSize).toBe(2);
    expect(gBaseline?.avgAssets).toBe(3);
    expect(gBaseline?.jsRatePct).toBe(50);
    expect(gBaseline?.summary).toContain("Googlebot");
    expect(gBaseline?.summary).toContain("below avg");

    // Generic bucket uses norm_ua so CustomScraper/1.0 does not blend with DifferentTool/2.0
    const customBaseline = await traceBaselineComparison(db, {
      ua: "CustomScraper/1.0",
      assetCount: 1,
      jsRan: false,
    });
    expect(customBaseline?.family.slug).toBe("other");
    expect(customBaseline?.sampleSize).toBe(1);
    expect(customBaseline?.avgAssets).toBe(1);
    expect(customBaseline?.jsRatePct).toBe(0);
    expect(customBaseline?.summary).toContain("at avg");
  });

  test("cohortDailySeries, asnSpoofingBreakdown, and refreshDailyRollups accurately aggregate cohorts & rollups", async () => {
    const db = testDb();
    const day1 = Date.UTC(2026, 10, 26, 12, 0, 0);
    const day2 = Date.UTC(2026, 10, 27, 12, 0, 0);

    // Day 1: 1 verified bot, 1 spoofed bot, 1 real browser
    await seedTrace(
      db,
      {
        id: "c-v1",
        ts: day1,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
        ip: "66.249.66.1",
        method: "GET",
        headers: {},
        verified: { bot: "Googlebot", status: "verified", note: "ok" },
        cf: { asn: 15169, asOrg: "Google LLC" },
      },
      {
        id: "c-v1",
        ts: day1,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
        ip: "66.249.66.1",
        assetCount: 3,
        jsRan: true,
        kinds: ["css", "js-ran"],
      },
    );
    await seedTrace(
      db,
      {
        id: "c-s1",
        ts: day1 + 1000,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
        ip: "203.0.113.10",
        method: "GET",
        headers: {},
        verified: { bot: "Googlebot", status: "unverified", note: "spoof" },
        cf: { asn: 14061, asOrg: "DigitalOcean" },
      },
      {
        id: "c-s1",
        ts: day1 + 1000,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
        ip: "203.0.113.10",
        assetCount: 0,
        jsRan: false,
        kinds: [],
      },
    );
    await seedTrace(
      db,
      {
        id: "c-b1",
        ts: day1 + 2000,
        ua: "Mozilla/5.0 Chrome/124.0.0.0 Safari/537.36",
        ip: "198.51.100.5",
        method: "GET",
        headers: {},
        cf: { asn: 7922, asOrg: "Comcast" },
      },
      {
        id: "c-b1",
        ts: day1 + 2000,
        ua: "Mozilla/5.0 Chrome/124.0.0.0 Safari/537.36",
        ip: "198.51.100.5",
        assetCount: 6,
        jsRan: true,
        kinds: ["css", "js-ran"],
      },
    );

    // Day 2: 1 datacenter browser (counted as cliAndScrapers) + 1 curl CLI
    await seedTrace(
      db,
      {
        id: "c-dc",
        ts: day2,
        ua: "Mozilla/5.0 Chrome/124.0.0.0 Safari/537.36",
        ip: "203.0.113.11",
        method: "GET",
        headers: {},
        anomalyFlags: ["datacenter-browser"],
        cf: { asn: 14061, asOrg: "DigitalOcean" },
      },
      {
        id: "c-dc",
        ts: day2,
        ua: "Mozilla/5.0 Chrome/124.0.0.0 Safari/537.36",
        ip: "203.0.113.11",
        assetCount: 2,
        jsRan: true,
        kinds: ["js-ran"],
      },
    );
    await seedTrace(
      db,
      {
        id: "c-cli",
        ts: day2 + 1000,
        ua: "curl/8.5.0",
        ip: "203.0.113.12",
        method: "GET",
        headers: {},
        cf: { asn: 14061, asOrg: "DigitalOcean" },
      },
      {
        id: "c-cli",
        ts: day2 + 1000,
        ua: "curl/8.5.0",
        ip: "203.0.113.12",
        assetCount: 0,
        jsRan: false,
        kinds: [],
      },
    );

    await logSecurityProbe(
      db,
      req("/.env", { headers: { "user-agent": "zgrab/0.x" } }),
      "203.0.113.10",
      { asn: 14061, asOrg: "DigitalOcean" },
      classifySecurityProbe("/.env", "")!,
      day2 + 2000,
    );

    const cohorts = await cohortDailySeries(db, { days: 7, now: day2 + 3600_000 });
    expect(cohorts).toEqual([
      {
        day: "2026-11-26",
        verifiedBots: 1,
        spoofedBots: 1,
        realBrowsers: 1,
        cliAndScrapers: 0,
        total: 3,
      },
      {
        day: "2026-11-27",
        verifiedBots: 0,
        spoofedBots: 0,
        realBrowsers: 0,
        cliAndScrapers: 2,
        total: 2,
      },
    ]);

    const asns = await asnSpoofingBreakdown(db);
    expect(asns[0]).toEqual({
      asn: 14061,
      asOrg: "DigitalOcean",
      total: 3,
      verifiedBots: 0,
      spoofedBots: 1,
      datacenterBrowsers: 1,
      jsRan: 1,
    });
    expect(asns.find((a) => a.asn === 15169)).toMatchObject({
      verifiedBots: 1,
      spoofedBots: 0,
      jsRan: 1,
    });

    // Seed an older historical security rollup day to verify refresh preserves old days
    await db
      .prepare(
        `INSERT INTO daily_security_rollups (day, category, hits, unique_events)
         VALUES ('2025-01-01', 'secrets', 9, 4)`,
      )
      .run();

    const rollups = await refreshDailyRollups(db, day2 + 3600_000);
    expect(rollups).toEqual({ traceRollupRows: 5, securityRollupRows: 1 });

    // Re-running is idempotent and clears stale buckets if verified_status changes
    await db.prepare("UPDATE traces SET verified_status = 'verified' WHERE id = 'c-s1'").run();
    const rollupsAfter = await refreshDailyRollups(db, day2 + 3600_000);
    expect(rollupsAfter).toEqual({ traceRollupRows: 4, securityRollupRows: 1 });

    const gDay1 = await db
      .prepare(
        `SELECT verified_bucket, traces, js_ran, total_assets
         FROM daily_trace_rollups
         WHERE day = '2026-11-26' AND family = 'googlebot'`,
      )
      .all<{ verified_bucket: string; traces: number; js_ran: number; total_assets: number }>();
    expect(gDay1.results).toEqual([
      { verified_bucket: "verified", traces: 2, js_ran: 1, total_assets: 3 },
    ]);

    const oldSec = await db
      .prepare(
        "SELECT hits, unique_events FROM daily_security_rollups WHERE day = '2025-01-01' AND category = 'secrets'",
      )
      .first<{ hits: number; unique_events: number }>();
    expect(oldSec).toEqual({ hits: 9, unique_events: 4 });
  });

  test("mediaEnvironmentBreakdown summarizes CSS media queries, codecs, actuation, and Client Hints", async () => {
    const db = testDb();
    const now = 1_800_000_000_000;

    await seedTrace(
      db,
      {
        id: "me-chrome",
        ts: now - 10_000,
        ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/135.0.0.0 Safari/537.36",
        ip: "198.51.100.1",
        ipSource: "peer",
        method: "GET",
        headers: {
          "sec-ch-ua": '"Chromium";v="135"',
          "sec-ch-ua-platform": '"macOS"',
        },
      },
      {
        id: "me-chrome",
        ts: now - 10_000,
        ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/135.0.0.0 Safari/537.36",
        ip: "198.51.100.1",
        assetCount: 16,
        jsRan: true,
        kinds: [
          "css",
          "css-dark",
          "css-vp-wide",
          "css-landscape",
          "css-fine",
          "css-hover",
          "css-gamut-p3",
          "css-hdr",
          "css-scripting-enabled",
          "css-has",
          "css-anchor",
          "css-scroll-timeline",
          "pic-avif",
          "dpr-2x",
          "video-poster",
          "video-src",
          "ws",
          "sse",
          "fetch-later",
          "pagehide",
          "harness",
          "webmcp-api",
          "webmcp-tool",
          "agent-form",
        ],
      },
    );
    await db
      .prepare(
        `INSERT INTO hits (hit_id, trace_id, kind, ts, ua, ip, method, headers_json)
         VALUES ('h-me-css', 'me-chrome', 'css', ?, 'UA', '198.51.100.1', 'GET', ?)`,
      )
      .bind(
        now - 9_900,
        JSON.stringify({
          "sec-ch-ua-arch": '"arm"',
          "sec-ch-prefers-color-scheme": "dark",
          "sec-ch-dpr": "2",
          ect: "4g",
        }),
      )
      .run();

    await seedTrace(
      db,
      {
        id: "me-bot",
        ts: now - 5_000,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        ip: "66.249.66.1",
        ipSource: "peer",
        method: "GET",
        headers: {},
        verified: { bot: "Googlebot", status: "verified", note: "ok" },
      },
      {
        id: "me-bot",
        ts: now - 5_000,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        ip: "66.249.66.1",
        assetCount: 5,
        jsRan: false,
        kinds: ["css", "css-light", "css-vp-narrow", "css-print-bg", "css-never", "pic-webp"],
      },
    );

    const summary = await mediaEnvironmentBreakdown(db, { sinceMs: now - 60_000 });
    expect(summary.totalTraces).toBe(2);
    expect(summary.cssTraces).toBe(2);
    expect(summary.colorScheme).toEqual({ dark: 1, light: 1 });
    expect(summary.viewport).toEqual({ narrow: 1, wide: 1, portrait: 0, landscape: 1 });
    expect(summary.pointer).toEqual({ coarse: 0, fine: 1, hover: 1 });
    expect(summary.display).toEqual({
      gamutP3: 1,
      hdr: 1,
      scriptingEnabled: 1,
      scriptingNone: 0,
      standalone: 0,
    });
    expect(summary.cssEngine).toMatchObject({
      printBg: 1,
      cssHas: 1,
      cssAnchor: 1,
      cssScrollTimeline: 1,
      mqTrap: 1,
    });
    expect(summary.imageFormats).toEqual({ avif: 1, webp: 1, fallback: 0 });
    expect(summary.mediaAndProto).toMatchObject({
      videoPoster: 1,
      videoSrc: 1,
      ws: 1,
      sse: 1,
      fetchLater: 1,
      pagehide: 1,
    });
    expect(summary.agentActuation).toEqual({
      harness: 1,
      webmcpApi: 1,
      webmcpTool: 1,
      agentForm: 1,
    });
    expect(summary.clientHints.sampledTraces).toBe(2);
    expect(summary.clientHints.tracesWithAnyHint).toBe(1);
    expect(summary.clientHints.topPlatforms).toEqual([{ value: '"macOS"', count: 1 }]);
    expect(summary.clientHints.topArchs).toEqual([{ value: '"arm"', count: 1 }]);
    expect(summary.clientHints.topColorSchemes).toEqual([{ value: "dark", count: 1 }]);
    expect(summary.clientHints.topDprs).toEqual([{ value: "2", count: 1 }]);
    expect(summary.clientHints.topEcts).toEqual([{ value: "4g", count: 1 }]);
    expect(summary.byFamily.map((f) => f.slug)).toEqual(["chrome", "googlebot"]);
  });

  test("/reports and /api/stats scope totalTraces to the selected time window while exposing allTimeTraces", async () => {
    const db = testDb();
    const now = Date.now();
    await seedTrace(
      db,
      {
        id: "old-45d",
        ts: now - 45 * 86_400_000,
        ua: "OldBot/1.0",
        ip: "198.51.100.1",
        method: "GET",
        headers: {},
      },
      {
        id: "old-45d",
        ts: now - 45 * 86_400_000,
        ua: "OldBot/1.0",
        ip: "198.51.100.1",
        assetCount: 0,
        jsRan: false,
        kinds: [],
        verified: null,
      },
    );
    await seedTrace(
      db,
      {
        id: "recent-1h",
        ts: now - 3_600_000,
        ua: "RecentBot/1.0",
        ip: "198.51.100.2",
        method: "GET",
        headers: {},
      },
      {
        id: "recent-1h",
        ts: now - 3_600_000,
        ua: "RecentBot/1.0",
        ip: "198.51.100.2",
        assetCount: 0,
        jsRan: false,
        kinds: [],
        verified: null,
      },
    );

    const stats24h = (await (await handler(req("/api/stats?window=24h"), testEnv())).json()) as {
      window: string;
      totalTraces: number;
      allTimeTraces: number;
    };
    expect(stats24h.window).toBe("24h");
    expect(stats24h.totalTraces).toBe(1);
    expect(stats24h.allTimeTraces).toBe(2);

    const statsAll = (await (await handler(req("/api/stats?window=all"), testEnv())).json()) as {
      window: string;
      totalTraces: number;
      allTimeTraces: number;
    };
    expect(statsAll.window).toBe("all");
    expect(statsAll.totalTraces).toBe(2);
    expect(statsAll.allTimeTraces).toBe(2);

    const html24h = await (await handler(req("/reports?window=24h"), testEnv())).text();
    expect(html24h).toContain("<strong>1</strong> recorded trace(s) in the last 24h (2 all-time)");

    const htmlAll = await (await handler(req("/reports?window=all"), testEnv())).text();
    expect(htmlAll).toContain("<strong>2</strong> recorded trace(s) in all time");
    expect(htmlAll).not.toContain("all-time)");
  });

  test("computeBotDriftWatchlist and driftAtomXml handle empty D1 state cleanly", async () => {
    const now = Date.UTC(2026, 10, 29, 12, 0, 0);
    const report = await computeBotDriftWatchlist(testDb(), { now });
    expect(report.totalOperators).toBe(0);
    expect(report.notableOperators).toBe(0);
    expect(report.operators).toEqual([]);
    expect(report.watchlist).toEqual([]);
    expect(report.windows.recentDays).toBe(7);
    expect(report.windows.baselineDays).toBe(30);

    const xml = driftAtomXml(report, "https://uatracer.com");
    expect(xml).toContain('<?xml version="1.0" encoding="utf-8"?>');
    expect(xml).toContain('<feed xmlns="http://www.w3.org/2005/Atom">');
    expect(xml).toContain("<id>https://uatracer.com/drift.xml</id>");
    expect(xml).not.toContain("<entry>");
  });

  test("computeBotDriftWatchlist compares 7d vs prior 30d baseline, filters unverified bots, and flags notable shifts", async () => {
    const DAY = 24 * 60 * 60 * 1000;
    const now = Date.UTC(2026, 10, 29, 12, 0, 0);

    // 1. Verified Googlebot: 4 baseline traces (day -37..-7) with CSS only (0% JS/module/fetch/wasm/worker),
    //    plus 4 recent traces (last 7d) with JS, ES module, Fetch, WASM, Worker, CSS -> +100 pp shift.
    for (let i = 0; i < 4; i++) {
      await seedTrace(
        testDb(),
        {
          id: `g-base-${i}`,
          ts: now - (10 + i * 5) * DAY,
          ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
          ip: "66.249.66.1",
          ipSource: "peer",
          method: "GET",
          headers: {},
          verified: { bot: "Googlebot", status: "verified", note: "CIDR match" },
        },
        {
          id: `g-base-${i}`,
          ts: now - (10 + i * 5) * DAY,
          ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
          ip: "66.249.66.1",
          assetCount: 1,
          jsRan: false,
          kinds: ["css"],
          verified: { bot: "Googlebot", status: "verified", note: "CIDR match" },
        },
      );
      await seedTrace(
        testDb(),
        {
          id: `g-rec-${i}`,
          ts: now - (1 + i) * DAY,
          ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
          ip: "66.249.66.1",
          ipSource: "peer",
          method: "GET",
          headers: {},
          verified: { bot: "Googlebot", status: "verified", note: "CIDR match" },
        },
        {
          id: `g-rec-${i}`,
          ts: now - (1 + i) * DAY,
          ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
          ip: "66.249.66.1",
          assetCount: 6,
          jsRan: true,
          kinds: ["css", "js-ran", "module-ran", "fetch-ran", "wasm-ran", "worker-ran"],
          verified: { bot: "Googlebot", status: "verified", note: "CIDR match" },
        },
      );
    }

    // Trace older than day -37 should be excluded from baseline.
    await seedTrace(
      testDb(),
      {
        id: "g-too-old",
        ts: now - 40 * DAY,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
        ip: "66.249.66.1",
        ipSource: "peer",
        method: "GET",
        headers: {},
        verified: { bot: "Googlebot", status: "verified", note: "CIDR match" },
      },
      {
        id: "g-too-old",
        ts: now - 40 * DAY,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
        ip: "66.249.66.1",
        assetCount: 2,
        jsRan: true,
        kinds: ["css", "js-ran"],
        verified: { bot: "Googlebot", status: "verified", note: "CIDR match" },
      },
    );

    // 2. Spoofed / unverified GPTBot traces MUST be excluded completely.
    for (let i = 0; i < 4; i++) {
      await seedTrace(
        testDb(),
        {
          id: `spoof-gpt-${i}`,
          ts: now - (1 + i) * DAY,
          ua: "GPTBot/1.0",
          ip: "198.51.100.99",
          ipSource: "peer",
          method: "GET",
          headers: {},
          verified: { bot: "GPTBot", status: "unverified", note: "Outside CIDR" },
        },
        {
          id: `spoof-gpt-${i}`,
          ts: now - (1 + i) * DAY,
          ua: "GPTBot/1.0",
          ip: "198.51.100.99",
          assetCount: 1,
          jsRan: true,
          kinds: ["js-ran"],
          verified: { bot: "GPTBot", status: "unverified", note: "Outside CIDR" },
        },
      );
    }

    // 3. Steady verified Bingbot (100% CSS in both windows, 0% JS) -> included, NOT notable.
    for (let i = 0; i < 3; i++) {
      await seedTrace(
        testDb(),
        {
          id: `bing-base-${i}`,
          ts: now - (12 + i * 3) * DAY,
          ua: "Mozilla/5.0 (compatible; bingbot/2.0)",
          ip: "40.77.167.1",
          ipSource: "peer",
          method: "GET",
          headers: {},
          verified: { bot: "Bingbot", status: "verified", note: "CIDR match" },
        },
        {
          id: `bing-base-${i}`,
          ts: now - (12 + i * 3) * DAY,
          ua: "Mozilla/5.0 (compatible; bingbot/2.0)",
          ip: "40.77.167.1",
          assetCount: 1,
          jsRan: false,
          kinds: ["css"],
          verified: { bot: "Bingbot", status: "verified", note: "CIDR match" },
        },
      );
      await seedTrace(
        testDb(),
        {
          id: `bing-rec-${i}`,
          ts: now - (1 + i) * DAY,
          ua: "Mozilla/5.0 (compatible; bingbot/2.0)",
          ip: "40.77.167.1",
          ipSource: "peer",
          method: "GET",
          headers: {},
          verified: { bot: "Bingbot", status: "verified", note: "CIDR match" },
        },
        {
          id: `bing-rec-${i}`,
          ts: now - (1 + i) * DAY,
          ua: "Mozilla/5.0 (compatible; bingbot/2.0)",
          ip: "40.77.167.1",
          assetCount: 1,
          jsRan: false,
          kinds: ["css"],
          verified: { bot: "Bingbot", status: "verified", note: "CIDR match" },
        },
      );
    }

    // 4. Web Bot Auth verified custom bot with XML-special chars in bot_name
    for (let i = 0; i < 3; i++) {
      await seedTrace(
        testDb(),
        {
          id: `wba-base-${i}`,
          ts: now - (14 + i) * DAY,
          ua: "CustomCrawler/1.0",
          ip: "203.0.113.55",
          ipSource: "peer",
          method: "GET",
          headers: {},
          verified: null,
          webBotAuth: {
            present: true,
            label: "sig1",
            agent: 'Bot <Alpha & "Beta">',
            keyId: "k1",
            tag: "web-bot-auth",
            coveredComponents: ["@authority"],
            created: 1,
            expires: 2,
            verified: true,
            verifyNote: "ok",
          },
        },
        {
          id: `wba-base-${i}`,
          ts: now - (14 + i) * DAY,
          ua: "CustomCrawler/1.0",
          ip: "203.0.113.55",
          assetCount: 0,
          jsRan: false,
          kinds: [],
          verified: null,
        },
      );
      await seedTrace(
        testDb(),
        {
          id: `wba-rec-${i}`,
          ts: now - (1 + i) * DAY,
          ua: "CustomCrawler/1.0",
          ip: "203.0.113.55",
          ipSource: "peer",
          method: "GET",
          headers: {},
          verified: { bot: 'Bot <Alpha & "Beta">', status: "verified", note: "WBA" },
          webBotAuth: {
            present: true,
            label: "sig1",
            agent: 'Bot <Alpha & "Beta">',
            keyId: "k1",
            tag: "web-bot-auth",
            coveredComponents: ["@authority"],
            created: 1,
            expires: 2,
            verified: true,
            verifyNote: "ok",
          },
        },
        {
          id: `wba-rec-${i}`,
          ts: now - (1 + i) * DAY,
          ua: "CustomCrawler/1.0",
          ip: "203.0.113.55",
          assetCount: 1,
          jsRan: true,
          kinds: ["js-ran"],
          verified: { bot: 'Bot <Alpha & "Beta">', status: "verified", note: "WBA" },
        },
      );
    }

    const report = await computeBotDriftWatchlist(testDb(), { now });
    expect(report.operators.map((o) => o.familySlug)).not.toContain("gptbot");
    expect(report.totalOperators).toBe(3);
    expect(report.notableOperators).toBe(2);

    const google = report.operators.find((o) => o.familySlug === "googlebot")!;
    expect(google.recentSamples).toBe(4);
    expect(google.baselineSamples).toBe(4); // excluded g-too-old
    expect(google.hasNotableShift).toBe(true);
    expect(google.metrics.js.baselineRatePct).toBe(0);
    expect(google.metrics.js.recentRatePct).toBe(100);
    expect(google.metrics.js.deltaPp).toBe(100);
    expect(google.metrics.js.notable).toBe(true);
    expect(google.metrics.module.deltaPp).toBe(100);
    expect(google.metrics.fetch.deltaPp).toBe(100);
    expect(google.metrics.wasm.deltaPp).toBe(100);
    expect(google.metrics.worker.deltaPp).toBe(100);
    expect(google.metrics.css.baselineRatePct).toBe(100);
    expect(google.metrics.css.recentRatePct).toBe(100);
    expect(google.metrics.css.deltaPp).toBe(0);
    expect(google.metrics.css.notable).toBe(false);

    const bing = report.operators.find((o) => o.familySlug === "bingbot")!;
    expect(bing.hasNotableShift).toBe(false);
    expect(bing.maxAbsDeltaPp).toBe(0);

    const xml = driftAtomXml(report, "https://uatracer.com");
    expect(xml).toContain(
      '<link href="https://uatracer.com/drift.xml" rel="self" type="application/atom+xml"/>',
    );
    expect(xml).toContain("Googlebot: JS execution (+100 pp)");
    expect(xml).not.toContain("Bingbot");
    expect(xml).not.toContain("<Alpha");
    expect(xml).toContain("Bot &lt;Alpha &amp; &quot;Beta&quot;&gt;");
  });

  describe("robots.txt compliance scorecard", () => {
    const DAY = 24 * 60 * 60 * 1000;
    const now = Date.UTC(2026, 11, 1, 12, 0, 0);

    async function seedBot(
      id: string,
      ua: string,
      bot: string,
      status: "verified" | "unverified" | "unverifiable",
      kinds: string[],
      ts = now - DAY,
    ) {
      const verified = { bot, status, note: "test" } as const;
      await seedTrace(
        testDb(),
        { id, ts, ua, ip: "66.249.66.1", ipSource: "peer", method: "GET", headers: {}, verified },
        {
          id,
          ts,
          ua,
          ip: "66.249.66.1",
          assetCount: kinds.length,
          jsRan: false,
          kinds: kinds as never,
          verified,
        },
      );
    }

    test("grades bots on honest traces and keeps spoofed trap fetches apart", async () => {
      const gUa = "Mozilla/5.0 (compatible; Googlebot/2.1)";
      for (let i = 0; i < 3; i++) await seedBot(`g-${i}`, gUa, "Googlebot", "verified", ["css"]);
      // A spoofer claiming Googlebot fetched the trap: must not count against Googlebot.
      await seedBot("g-spoof", gUa, "Googlebot", "unverified", ["css", "robots-disallowed"]);
      const ccUa = "CCBot/2.0 (https://commoncrawl.org/faq/)";
      await seedBot("cc-1", ccUa, "CCBot", "unverifiable", ["css", "robots-disallowed"]);
      await seedBot("cc-2", ccUa, "CCBot", "unverifiable", ["css"]);
      // Out of the 30-day window.
      await seedBot("cc-old", ccUa, "CCBot", "unverifiable", ["robots-disallowed"], now - 40 * DAY);
      // Only HTML: not enough to grade.
      await seedBot("gpt-1", "GPTBot/1.1", "GPTBot", "verified", []);
      // Browsers are never in the scorecard.
      await seedTrace(
        testDb(),
        {
          id: "b-1",
          ts: now - DAY,
          ua: "Mozilla/5.0 Chrome/140",
          ip: "1.2.3.4",
          method: "GET",
          headers: {},
        },
        {
          id: "b-1",
          ts: now - DAY,
          ua: "Mozilla/5.0 Chrome/140",
          ip: "1.2.3.4",
          assetCount: 1,
          jsRan: false,
          kinds: ["robots-disallowed"] as never,
        },
      );
      await logProbe(
        testDb(),
        "/robots.txt",
        req("/robots.txt", { headers: { "user-agent": gUa } }),
        "66.249.66.1",
        undefined,
        now - DAY,
      );
      await logProbe(
        testDb(),
        "/robots.txt",
        req("/robots.txt", { headers: { "user-agent": gUa } }),
        "66.249.66.2",
        undefined,
        now - DAY,
      );
      await logProbe(
        testDb(),
        "/robots.txt",
        req("/robots.txt", { headers: { "user-agent": gUa } }),
        "66.249.66.3",
        undefined,
        now - 9 * DAY,
      );

      // A Googlebot claim whose IP could not be checked (Googlebot publishes ranges) is not graded.
      await seedBot("g-unchecked", gUa, "Googlebot", "unverifiable", ["css", "robots-disallowed"]);
      // The trap itself was requested two hours after cc-1 began.
      await logHit(testDb(), {
        id: "cc-1",
        kind: "robots-disallowed",
        ts: now - DAY + 2 * 3_600_000,
        ua: ccUa,
        ip: "66.249.66.1",
        method: "GET",
        headers: {},
      });
      // WhatsApp is not a scorecard bot: its robots.txt request is ignored.
      await logProbe(
        testDb(),
        "/robots.txt",
        req("/robots.txt", { headers: { "user-agent": "WhatsApp/2.23" } }),
        "1.2.3.4",
        undefined,
        now - DAY,
      );
      const card = await computeRobotsScorecard(testDb(), { now });
      const by = new Map(card.rows.map((r) => [r.familySlug, r]));
      expect([...by.keys()].sort()).toEqual(["ccbot", "googlebot", "gptbot"]);

      const g = by.get("googlebot");
      expect(g).toMatchObject({
        traces: 3,
        verifiedTraces: 3,
        eligibleTraces: 3,
        trapTraces: 0,
        spoofedTraces: 1,
        spoofedTrapTraces: 1,
        uncheckedTraces: 1,
        robotsTxtFetches: 2,
        grade: "respects",
      });
      expect(g?.sampleTrapTraceIds).toEqual([]);
      const cc = by.get("ccbot");
      expect(cc).toMatchObject({ traces: 2, trapTraces: 1, trapRatePct: 50, grade: "violates" });
      expect(cc?.sampleTrapTraceIds).toEqual(["cc-1"]);
      expect(cc?.lastTrapAt).toBe(now - DAY + 2 * 3_600_000);
      expect(by.get("gptbot")).toMatchObject({ eligibleTraces: 0, grade: "insufficient-data" });
      // Violators sort first.
      expect(card.rows[0].familySlug).toBe("ccbot");
    });

    test("reverse-DNS bots count only once the check has verified them", async () => {
      const yUa = "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)";
      for (let i = 0; i < 3; i++) await seedBot(`y-${i}`, yUa, "YandexBot", "verified", ["css"]);
      await seedBot("y-pending", yUa, "YandexBot", "unverifiable", ["robots-disallowed"]);
      await seedBot("y-spoof", yUa, "YandexBot", "unverified", ["robots-disallowed"]);
      const card = await computeRobotsScorecard(testDb(), { now });
      expect(card.rows).toHaveLength(1);
      expect(card.rows[0]).toMatchObject({
        label: "YandexBot",
        traces: 3,
        uncheckedTraces: 1,
        spoofedTrapTraces: 1,
        grade: "respects",
      });
      // No agent profile exists for this bot, so the row is not a dead /agent/ link.
      const html = robotsScorecardHtml(card);
      expect(html).toContain("YandexBot");
      expect(html).not.toContain("/agent/yandexbot");
    });

    test("the snapshot serves a stored scorecard until it is an hour old", async () => {
      await seedBot("cc-1", "CCBot/2.0", "CCBot", "unverifiable", ["robots-disallowed"]);
      const first = await robotsScorecard(testDb(), { now });
      expect(first.rows).toHaveLength(1);
      await seedBot("cc-2", "CCBot/2.0", "CCBot", "unverifiable", ["robots-disallowed"]);
      const cached = await robotsScorecard(testDb(), { now: now + 30 * 60 * 1000 });
      expect(cached.rows[0].trapTraces).toBe(1);
      const fresh = await robotsScorecard(testDb(), { now: now + 61 * 60 * 1000 });
      expect(fresh.rows[0].trapTraces).toBe(2);
    });

    test("GET /robots-scorecard and /api/robots-scorecard render the scorecard", async () => {
      await seedBot(
        "cc-1",
        "CCBot/2.0",
        "CCBot",
        "unverifiable",
        ["robots-disallowed"],
        Date.now() - DAY,
      );
      const html = await (await handler(req("/robots-scorecard"), testEnv())).text();
      expect(html).toContain("robots.txt compliance scorecard");
      expect(html).toContain("Fetched the trap");
      expect(html).toContain('href="/trace/cc-1"');
      const json = (await (await handler(req("/api/robots-scorecard"), testEnv())).json()) as {
        rows: Array<Record<string, unknown>>;
      };
      expect(json.rows[0]).toMatchObject({ familySlug: "ccbot", grade: "violates" });
    });
  });

  describe("can bots use it? capability table", () => {
    const DAY = 24 * 60 * 60 * 1000;
    // The routes use the real clock and count 30 days back, so a fixed date would expire.
    const now = Date.now();

    async function seed(
      id: string,
      ua: string,
      bot: string,
      status: "verified" | "unverified",
      kinds: string[],
      headers: Record<string, string> = {},
    ) {
      const verified = { bot, status, note: "test" } as const;
      const ts = now - DAY;
      await seedTrace(
        testDb(),
        { id, ts, ua, ip: "66.249.66.1", ipSource: "peer", method: "GET", headers, verified },
        {
          id,
          ts,
          ua,
          ip: "66.249.66.1",
          assetCount: kinds.length,
          jsRan: kinds.includes("js-ran"),
          kinds: kinds as never,
          verified,
        },
      );
    }

    test("supportLevel thresholds", () => {
      expect(supportLevel(5, 2)).toEqual({ level: "unknown", pct: 0, count: 5 });
      // Inverted counts are supporting traces even below the sample minimum.
      expect(supportLevel(0, 2, true)).toEqual({ level: "unknown", pct: 0, count: 2 });
      expect(supportLevel(2, 2, true)).toEqual({ level: "unknown", pct: 0, count: 0 });
      // Classification uses the exact share: 49.95% rounds to 50 but is still "partial".
      expect(supportLevel(999, 2000)).toMatchObject({ level: "partial", pct: 50 });
      expect(supportLevel(0, 4).level).toBe("no");
      expect(supportLevel(1, 4)).toMatchObject({ level: "partial", pct: 25 });
      expect(supportLevel(2, 4)).toMatchObject({ level: "yes", pct: 50 });
      // Inverted (politeness): nobody hit the trap is "yes"; some did is "partial".
      expect(supportLevel(0, 4, true)).toMatchObject({ level: "yes", pct: 100 });
      expect(supportLevel(1, 4, true)).toMatchObject({ level: "partial", pct: 75 });
      expect(supportLevel(4, 4, true).level).toBe("no");
    });

    test("builds cells from verified traces only", async () => {
      const g = "Mozilla/5.0 (compatible; Googlebot/2.1) Chrome/140";
      await seed("g1", g, "Googlebot", "verified", ["css", "js", "js-ran", "module-ran"], {
        "Sec-CH-UA": '"Chromium";v="140"',
      });
      await seed("g2", g, "Googlebot", "verified", ["css", "js", "js-ran"], {
        "sec-ch-ua": '"Chromium";v="140"',
      });
      await seed("g3", g, "Googlebot", "verified", ["css", "robots-disallowed"]);
      // Spoofers ran Wasm: must not show up.
      for (let i = 0; i < 3; i++) await seed(`s${i}`, g, "Googlebot", "unverified", ["wasm-ran"]);
      await seed("gpt1", "GPTBot/1.1", "GPTBot", "verified", []);

      const m = await computeCapabilityMatrix(testDb(), { now });
      expect(m.bots).toEqual([
        { familySlug: "googlebot", label: "Googlebot", samples: 3 },
        { familySlug: "gptbot", label: "GPTBot", samples: 1 },
      ]);
      const cell = (key: string, bot = "googlebot") =>
        m.features.find((f) => f.key === key)?.cells[bot];
      expect(cell("css")).toMatchObject({ level: "yes", pct: 100 });
      expect(cell("js-ran")).toMatchObject({ level: "yes", pct: 66.7 });
      expect(cell("module-ran")).toMatchObject({ level: "partial", pct: 33.3 });
      expect(cell("wasm-ran")?.level).toBe("no");
      expect(cell("client-hints")).toMatchObject({ level: "yes", count: 2 });
      expect(cell("web-bot-auth")?.level).toBe("no");
      expect(cell("robots")).toMatchObject({ level: "partial", pct: 66.7 });
      expect(cell("css", "gptbot")?.level).toBe("unknown");
      expect(m.features).toHaveLength(CAPABILITY_FEATURES.length);
    });

    test("signature-only traces are credited to the signer, not the claimed bot", async () => {
      const g = "Mozilla/5.0 (compatible; Googlebot/2.1)";
      const wba = (id: string, verified: boolean, agent: string) =>
        seedTrace(
          testDb(),
          {
            id,
            ts: now - DAY,
            ua: g,
            ip: "198.51.100.7",
            ipSource: "peer",
            method: "GET",
            headers: {},
            verified: { bot: "Googlebot", status: "unverified", note: "test" },
            webBotAuth: {
              present: true,
              label: "sig1",
              agent,
              keyId: "k1",
              tag: "web-bot-auth",
              coveredComponents: ["@authority"],
              created: 1,
              expires: 2,
              verified,
              verifyNote: verified ? "ok" : "bad signature",
            },
          },
          {
            id,
            ts: now - DAY,
            ua: g,
            ip: "198.51.100.7",
            assetCount: 1,
            jsRan: true,
            kinds: ["js-ran"] as never,
            verified: { bot: "Googlebot", status: "unverified", note: "test" },
          },
        );
      for (let i = 0; i < 3; i++) await wba(`ok${i}`, true, '"https://signer.example"');
      // Failed signatures are filtered out in SQL, so they can't crowd out real ones.
      for (let i = 0; i < 3; i++) await wba(`bad${i}`, false, '"https://signer.example"');

      const m = await computeCapabilityMatrix(testDb(), { now });
      expect(m.bots).toEqual([
        { familySlug: "signed:signer.example", label: "Signed by signer.example", samples: 3 },
      ]);
      const html = capabilityMatrixHtml(m);
      expect(html).not.toContain("/agent/signed");
      // Hosts that differ only in punctuation stay in separate columns.
      for (let i = 0; i < 3; i++) await wba(`dash${i}`, true, '"https://signer-example"');
      const m2 = await computeCapabilityMatrix(testDb(), { now });
      expect(m2.bots.map((b) => b.familySlug).sort()).toEqual([
        "signed:signer-example",
        "signed:signer.example",
      ]);
    });

    test("bots without a registered family get one column each, without profile links", async () => {
      await seed("y1", "Mozilla/5.0 (compatible; YandexBot/3.0)", "YandexBot", "verified", ["css"]);
      await seed("b1", "Mozilla/5.0 (compatible; Baiduspider/2.0)", "Baiduspider", "verified", []);
      await seed("s1", "Mozilla/5.0 (compatible; Yahoo! Slurp)", "Yahoo! Slurp", "verified", []);
      const m = await computeCapabilityMatrix(testDb(), { now });
      expect(m.bots.map((b) => b.label).sort()).toEqual([
        "Baiduspider",
        "Yahoo! Slurp",
        "YandexBot",
      ]);
      expect(m.features.find((f) => f.key === "css")?.cells["bot:yandexbot"]?.count).toBe(1);
      expect(capabilityMatrixHtml(m)).not.toContain('href="/agent/bot');
    });

    test("routes serve the cached table", async () => {
      await seed("g1", "Googlebot/2.1", "Googlebot", "verified", ["css"]);
      const cached = await capabilityMatrix(testDb());
      expect(cached.bots).toHaveLength(1);
      const html = await (await handler(req("/capabilities"), testEnv())).text();
      expect(html).toContain("Can bots use it?");
      expect(html).toContain('href="/agent/googlebot"');
      const json = (await (await handler(req("/api/capabilities"), testEnv())).json()) as {
        bots: unknown[];
      };
      expect(json.bots).toHaveLength(1);
    });

    test("expands to 61 features, uses horizontal sticky headers, supports ?add= without mutating cache", async () => {
      expect(CAPABILITY_FEATURES.length).toBe(61);
      for (const originalKey of [
        "css",
        "css-bg",
        "css-import",
        "font",
        "img",
        "lazy-img",
        "noscript-img",
        "shadow-img",
        "iframe-img",
        "js-ran",
        "module-ran",
        "fetch-ran",
        "wasm-ran",
        "worker-ran",
        "web-bot-auth",
        "robots",
        "media-trap",
      ]) {
        expect(
          CAPABILITY_FEATURES.some((f) => f.key === originalKey),
          originalKey,
        ).toBe(true);
      }

      await seed("g1", "Googlebot/2.1", "Googlebot", "verified", ["css"]);
      for (let i = 0; i < 3; i++) {
        await seedTrace(
          testDb(),
          {
            id: `chr-${i}`,
            secret: "s",
            ts: now - i * 1000,
            ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/131.0.0.0 Safari/537.36",
            ip: "198.51.100.1",
            method: "GET",
            headers: {},
          },
          {
            id: `chr-${i}`,
            ts: now - i * 1000,
            ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/131.0.0.0 Safari/537.36",
            ip: "198.51.100.1",
            assetCount: 2,
            jsRan: true,
            kinds: ["css", "js-ran"],
            verified: null,
          },
        );
      }
      for (let i = 0; i < 3; i++) {
        await seedTrace(
          testDb(),
          {
            id: `cc-${i}`,
            secret: "s",
            ts: now - i * 1000,
            ua: "CustomCrawler/2.0",
            ip: "198.51.100.2",
            method: "GET",
            headers: {},
          },
          {
            id: `cc-${i}`,
            ts: now - i * 1000,
            ua: "CustomCrawler/2.0",
            ip: "198.51.100.2",
            assetCount: 1,
            jsRan: false,
            kinds: ["css"],
            verified: null,
          },
        );
      }

      const defaultRes = await handler(req("/capabilities"), testEnv());
      const defaultHtml = await defaultRes.text();
      expect(defaultHtml).not.toContain("writing-mode: vertical-rl");
      expect(defaultHtml).not.toContain("rotate(180deg)");
      expect(defaultHtml).toContain('id="add-your-bot"');
      expect(defaultHtml).toContain('name="add_ua"');

      const addUrl =
        "/capabilities?add=chrome&add=twitterbot&add=ua:CustomCrawler&add=ua:<script>alert(1)</script>&add=gptbot&add=claude&add=bingbot&add=perplexity";
      const addRes = await handler(req(addUrl), testEnv());
      const addHtml = await addRes.text();
      expect(addHtml).toContain("Chrome");
      expect(addHtml).toContain("CustomCrawler");
      expect(addHtml).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
      expect(addHtml).not.toContain("<script>alert(1)</script>");

      const addJson = (await (
        await handler(
          req(
            "/api/capabilities?add=chrome&add=ua:CustomCrawler&add=twitterbot&add=firefox&add=safari&add=edge&add=curl",
          ),
          testEnv(),
        )
      ).json()) as { bots: Array<{ familySlug: string; added?: boolean }> };
      const addedCols = addJson.bots.filter((b) => b.added);
      expect(addedCols).toHaveLength(6);

      // Base cached snapshot was NOT mutated by ?add= queries.
      const baseJson = (await (await handler(req("/api/capabilities"), testEnv())).json()) as {
        bots: Array<{ familySlug: string; added?: boolean }>;
      };
      expect(baseJson.bots.every((b) => !b.added)).toBe(true);
    });
  });

  test("agentProfileReport finds older Applebot traces beyond the latest 3,000 rows without pulling Chrome into Safari", async () => {
    const db = testDb();
    const baseTs = Date.now() - 10 * 86_400_000;
    const stmts: D1PreparedStatement[] = [];
    for (let i = 0; i < 3; i++) {
      stmts.push(
        db
          .prepare(
            `INSERT INTO traces (id, secret, ts, ua, norm_ua, ip, method, verified_json, verified_status, bot_name, asset_count, js_ran, kinds_json, headers_json)
             VALUES (?, 's', ?, 'Applebot/0.1', 'applebot/0.1', '17.241.208.1', 'GET', ?, 'verified', 'Applebot', 1, 0, '["css"]', '{}')`,
          )
          .bind(
            `app-${i}`,
            baseTs + i * 1000,
            JSON.stringify({ bot: "Applebot", status: "verified", note: "ok" }),
          ),
      );
    }
    const fillerTs = Date.now() - 10_000;
    for (let i = 0; i < 3050; i++) {
      stmts.push(
        db
          .prepare(
            `INSERT INTO traces (id, secret, ts, ua, norm_ua, ip, method, asset_count, js_ran, kinds_json, headers_json)
             VALUES (?, 's', ?, 'Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36', 'mozilla/5.0 chrome/131.0.0.0 safari/537.36', '198.51.100.1', 'GET', 0, 0, '[]', '{}')`,
          )
          .bind(`fill-${i}`, fillerTs + i),
      );
    }
    await db.batch(stmts);

    const apple = await agentProfileReport(db, "applebot");
    expect(apple?.total).toBe(3);

    const applePage = await (await handler(req("/agent/applebot?window=all"), testEnv())).text();
    expect(applePage).toContain(">3<");

    const safari = await agentProfileReport(db, "safari");
    expect(safari?.total).toBe(0);
  });
});
