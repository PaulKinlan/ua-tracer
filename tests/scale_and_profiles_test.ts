// Multi-profile crawler tier verification and 5,000-row SQLite D1 scale / EXPLAIN QUERY PLAN checks.

import { beforeEach, describe, expect, test } from "vitest";
import {
  agentProfileReport,
  asnSpoofingBreakdown,
  cohortDailySeries,
  compareAgentsReport,
  crawlerCapabilityMatrix,
  queryTraces,
  refreshDailyRollups,
} from "../reports.ts";
import { securityProbeCampaigns } from "../security-probes.ts";
import { handler } from "../server.ts";
import { getTrace, listHits } from "../storage.ts";
import {
  clearDb,
  connInfo,
  req,
  seedBotRanges,
  testDb,
  testEnv,
  traceBaseFromHtml,
  traceIdFromSetCookie,
} from "./testenv.ts";

describe("scale_and_profiles", () => {
  beforeEach(async () => {
    await clearDb();
  });

  test("multi-profile crawler tiers distinguish CLI, social unfurler, JS-off, JS-on, and robots-ignoring scrapers", async () => {
    await seedBotRanges({ Googlebot: ["66.249.64.0/19"] });

    // 1. CLI fetcher (curl) — HTML only
    const cliRes = await handler(req("/", { headers: { "user-agent": "curl/8.6.0" } }), testEnv(), {
      ...connInfo("198.51.100.10"),
      cf: { asn: 15169, asOrg: "Google LLC", country: "US", httpProtocol: "HTTP/2" },
    });
    const cliId = traceIdFromSetCookie(cliRes)!;

    // 2. Social unfurler (Meta/Facebook) — HTML + og-image
    const socRes = await handler(
      req("/", {
        headers: {
          "user-agent": "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
        },
      }),
      testEnv(),
      connInfo("198.51.100.11"),
    );
    const socId = traceIdFromSetCookie(socRes)!;
    const socParts = traceBaseFromHtml(await socRes.text());
    await handler(
      req(`/r/${socParts.id}/${socParts.secret}/og-image.png`),
      testEnv(),
      connInfo("198.51.100.11"),
    );

    // 3. JS-off browser (Firefox) — HTML + CSS + img + noscript + markdown alt
    const jsOffRes = await handler(
      req("/", {
        headers: {
          "user-agent": "Mozilla/5.0 (X11; Linux x86_64; rv:135.0) Gecko/20100101 Firefox/135.0",
        },
      }),
      testEnv(),
      {
        ...connInfo("203.0.113.20"),
        cf: { asn: 2856, asOrg: "BT", country: "GB", httpProtocol: "HTTP/2" },
      },
    );
    const jsOffId = traceIdFromSetCookie(jsOffRes)!;
    const jsOffParts = traceBaseFromHtml(await jsOffRes.text());
    for (const p of ["style.css", "photo.png", "noscript.png", "alt.md"]) {
      await handler(
        req(`/r/${jsOffParts.id}/${jsOffParts.secret}/${p}`),
        testEnv(),
        connInfo("203.0.113.20"),
      );
    }

    // 4. Full JS-on browser (Chrome) — CSS + JS + Wasm + Worker + Shadow DOM + Speculation prefetch
    const jsOnRes = await handler(
      req("/", {
        headers: {
          "user-agent":
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
          "sec-ch-ua": '"Chromium";v="135", "Not.A/Brand";v="8"',
          "sec-ch-ua-platform": '"Windows"',
        },
      }),
      testEnv(),
      {
        ...connInfo("203.0.113.21"),
        cf: { asn: 2856, asOrg: "BT", country: "GB", httpProtocol: "HTTP/2" },
      },
    );
    const jsOnId = traceIdFromSetCookie(jsOnRes)!;
    const jsOnParts = traceBaseFromHtml(await jsOnRes.text());
    for (const p of [
      "style.css",
      "main.js",
      "js-ran.gif",
      "js-delayed.gif",
      "wasm-ran.gif",
      "worker.js",
      "worker-ran.gif",
      "shadow.png",
      "speculation.json",
      "speculation.png",
    ]) {
      await handler(
        req(`/r/${jsOnParts.id}/${jsOnParts.secret}/${p}`),
        testEnv(),
        connInfo("203.0.113.21"),
      );
    }

    // 5. Robots-ignoring scraper — reads /robots.txt, then still fetches /r-disallowed/{id}/{secret}/trap.png
    const robots = await (await handler(req("/robots.txt"), testEnv())).text();
    expect(robots).toContain("Disallow: /r-disallowed/");
    const botRes = await handler(
      req("/", { headers: { "user-agent": "AggressiveScraperBot/2.0" } }),
      testEnv(),
      connInfo("198.51.100.30"),
    );
    const botId = traceIdFromSetCookie(botRes)!;
    const botHtml = await botRes.text();
    const trapMatch = botHtml.match(/\/r-disallowed\/[^"' ]+\/trap\.png/);
    expect(trapMatch).not.toBeNull();
    await handler(req(trapMatch![0]), testEnv(), connInfo("198.51.100.30"));

    expect((await listHits(testDb(), cliId)).map((h) => h.kind)).toEqual(["homepage"]);
    expect((await listHits(testDb(), socId)).map((h) => h.kind)).toContain("og-image");
    expect((await listHits(testDb(), jsOffId)).map((h) => h.kind)).toEqual(
      expect.arrayContaining(["noscript-img", "markdown-alt"]),
    );
    expect((await listHits(testDb(), jsOnId)).map((h) => h.kind)).toEqual(
      expect.arrayContaining([
        "js-ran",
        "js-delayed",
        "wasm-ran",
        "worker-ran",
        "shadow-img",
        "speculation-prefetch",
      ]),
    );
    expect((await getTrace(testDb(), botId))?.anomalyFlags).toContain("robots-disallowed-fetched");

    const matrix = await crawlerCapabilityMatrix(testDb(), { groupBy: "family" });
    expect(matrix.some((r) => r.slug === "chrome" && r.counts["wasm-ran"] === 1)).toBe(true);
    expect(matrix.some((r) => r.slug === "meta-facebook" && r.counts["og-image"] === 1)).toBe(true);

    const fbProfile = await agentProfileReport(testDb(), "meta-facebook");
    expect(fbProfile?.total).toBe(1);

    const cmp = await compareAgentsReport(testDb(), "chrome", "cli-fetchers");
    expect(cmp).not.toBeNull();
    expect(cmp!.deltas.find((d) => d.metric === "jsRatePct")?.aValue).toBe(100);
    expect(cmp!.deltas.find((d) => d.metric === "jsRatePct")?.bValue).toBe(0);
  });

  test("5,000-row scale queries, rollups, and EXPLAIN QUERY PLAN index verification", async () => {
    const db = testDb();
    const now = Date.now();
    const hourBucket = Math.floor(now / 3_600_000) * 3_600_000;

    // Bulk-seed 5,000 traces + 500 security_probes inside a fast native SQLite transaction.
    const traceValues: string[] = [];
    for (let i = 0; i < 5000; i++) {
      const id = `sc${i.toString(36).padStart(6, "0")}`;
      const ts = now - (i % 10) * 86_400_000 - i;
      const isBot = i % 5 === 0;
      const ua = isBot
        ? "Mozilla/5.0 (compatible; Googlebot/2.1)"
        : "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36";
      const normUa = ua.toLowerCase();
      const botName = isBot ? "'Googlebot'" : "NULL";
      const verifiedStatus = isBot ? (i % 2 === 0 ? "'verified'" : "'unverified'") : "NULL";
      const jsRan = i % 4 === 0 ? 1 : 0;
      const asn = i % 3 === 0 ? 14061 : 15169;
      const dcFlag = !isBot && asn === 14061 ? `'["datacenter-browser"]'` : "NULL";
      traceValues.push(
        `('${id}', ${ts}, '${ua}', '${normUa}', '198.51.100.1', 'peer', 'GET', '{}', NULL, NULL, ${botName}, ${verifiedStatus}, ${jsRan ? 5 : 1}, ${jsRan}, '${jsRan ? '["css","js","js-ran"]' : '["css"]'}', ${asn}, 'Org', 'US', 'AMS', 'HTTP/2', 'TLSv1.3', 'AEAD', 12, NULL, ${dcFlag})`,
      );
    }

    const secValues: string[] = [];
    for (let i = 0; i < 500; i++) {
      const ip = `203.0.113.${i % 50}`;
      const path = `/path-${i % 20}/.env`;
      secValues.push(
        `('sp${i}', ${hourBucket - (i % 6) * 3_600_000}, 'secrets', 'env', '${path}', NULL, 'GET', '${ip}', 'Scanner/1.0', 14061, 'DigitalOcean', 'DE', 'HTTP/1.1', 'TLSv1.2', 2, ${now - 1000}, ${now}, ${now + 86_400_000})`,
      );
    }

    await db.exec("BEGIN;");
    for (let i = 0; i < traceValues.length; i += 500) {
      await db.exec(
        `INSERT INTO traces (id, ts, ua, norm_ua, ip, ip_source, method, headers_json, secret, verified_json, bot_name, verified_status, asset_count, js_ran, kinds_json, asn, as_org, country, colo, http_protocol, tls_version, tls_cipher, rtt_ms, web_bot_auth_json, anomaly_flags_json) VALUES ${traceValues.slice(i, i + 500).join(",")};`,
      );
    }
    await db.exec(
      `INSERT OR IGNORE INTO security_probes (id, hour_bucket, category, rule, path, query_sample, method, ip, ua, asn, as_org, country, http_protocol, tls_version, hit_count, first_ts, last_ts, expires_at) VALUES ${secValues.join(",")};`,
    );
    await db.exec("COMMIT;");

    // Verify key index usage with EXPLAIN QUERY PLAN.
    const planChecks: Array<[string, RegExp]> = [
      [
        "EXPLAIN QUERY PLAN SELECT id FROM traces ORDER BY ts DESC, id ASC LIMIT 50",
        /USING (?:COVERING )?INDEX idx_traces_ts_id/,
      ],
      [
        "EXPLAIN QUERY PLAN SELECT id FROM traces WHERE norm_ua = 'mozilla/5.0 (compatible; googlebot/2.1)' ORDER BY ts DESC, id ASC LIMIT 50",
        /USING (?:COVERING )?INDEX idx_traces_norm_ua_ts_id/,
      ],
      [
        "EXPLAIN QUERY PLAN SELECT path FROM security_probes WHERE ip = '203.0.113.5' ORDER BY hour_bucket DESC",
        /USING (?:COVERING )?INDEX idx_sec_probes_ip/,
      ],
      [
        "EXPLAIN QUERY PLAN SELECT day FROM daily_trace_rollups ORDER BY day DESC LIMIT 30",
        /USING (?:COVERING )?INDEX idx_daily_trace_rollups_day/,
      ],
    ];
    for (const [sql, pattern] of planChecks) {
      const res = await db.prepare(sql).all<{ detail: string }>();
      const detail = res.results.map((r) => r.detail).join(" | ");
      expect(detail, sql).toMatch(pattern);
    }

    // Time analytics & rollup pass over 5,000 traces + 500 security probes.
    const t0 = performance.now();
    const [paged, matrix, cohorts, asnRows, rollups, campaigns] = await Promise.all([
      queryTraces(db, { limit: 50 }),
      crawlerCapabilityMatrix(db, { groupBy: "family", limit: 20 }),
      cohortDailySeries(db, { days: 14, now }),
      asnSpoofingBreakdown(db, { limit: 10 }),
      refreshDailyRollups(db, now),
      securityProbeCampaigns(db, { now, limit: 20 }),
    ]);
    const elapsedMs = performance.now() - t0;

    expect(paged.hasMore).toBe(true);
    expect(paged.traces.length).toBe(50);
    expect(matrix.length).toBeGreaterThanOrEqual(2);
    expect(cohorts.reduce((s, c) => s + c.total, 0)).toBe(5000);
    expect(asnRows.length).toBe(2);
    expect(rollups.traceRollupRows).toBeGreaterThan(0);
    expect(rollups.securityRollupRows).toBeGreaterThan(0);
    expect(campaigns.length).toBeGreaterThan(0);
    expect(elapsedMs).toBeLessThan(2000);
  });
});
