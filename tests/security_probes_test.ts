// Security & vulnerability-scanner recon probe classifier, dedup, retention & HTTP integration.

import { beforeEach, describe, expect, test } from "vitest";
import {
  classifySecurityProbe,
  logSecurityProbe,
  MAX_SEC_PROBE_PATH_CHARS,
  MAX_SEC_PROBE_QUERY_CHARS,
  pruneExpiredSecurityProbes,
  recentSecurityProbes,
  SECURITY_PROBE_TTL_MS,
  securityProbeCampaigns,
  securityProbeHourlySeries,
  securityProbeSummary,
  securityProbesToCsv,
} from "../security-probes.ts";
import { handler } from "../server.ts";
import { MAX_TRACE_UA_CHARS } from "../storage.ts";
import { clearDb, connInfo, countTable, req, testDb, testEnv, withClosedDb } from "./testenv.ts";

const SCANNER_IP = "198.51.100.77";

describe("security_probes", () => {
  beforeEach(async () => {
    await clearDb();
  });

  test("classifies all 6 recon categories including URL-encoded payloads and ignores benign 404s", () => {
    const positives: Array<[string, string, string]> = [
      ["/.env", "", "secrets"],
      ["/.env.production", "", "secrets"],
      ["/.git/config", "", "secrets"],
      ["/wp-login.php", "", "cms-exploit"],
      ["/xmlrpc.php", "", "cms-exploit"],
      ["/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "", "cms-exploit"],
      ["/actuator/env", "", "cms-exploit"],
      ["/phpmyadmin/index.php", "", "admin-debug"],
      ["/debug/pprof/", "", "admin-debug"],
      ["/%2e%2e/%2e%2e/etc/passwd", "", "injection-traversal"],
      ["/search", "?q=1+UNION+ALL+SELECT+1", "injection-traversal"],
      ["/backup.sql", "", "backup-archive"],
      ["/site.tar.gz", "", "backup-archive"],
      ["/latest/meta-data/iam/security-credentials/", "", "cloud-metadata"],
      ["/.kube/config", "", "cloud-metadata"],
    ];
    for (const [path, search, category] of positives) {
      const m = classifySecurityProbe(path, search);
      expect(m, `${path}${search}`).not.toBeNull();
      expect(m!.category, `${path}${search}`).toBe(category);
    }

    for (const benign of ["/about", "/blog/hello-world", "/styles/main.css", "/favicon.png"]) {
      expect(classifySecurityProbe(benign, "")).toBeNull();
    }
  });

  test("burst-deduplicates repeated probes within the same hour/ip/category/path", async () => {
    const db = testDb();
    const match = classifySecurityProbe("/.env", "")!;
    const t0 = 1_700_000_000_000;
    const cf = { asn: 14061, asOrg: "DigitalOcean", country: "NL", httpProtocol: "HTTP/1.1" };

    await logSecurityProbe(
      db,
      req("/.env?a=1", { headers: { "user-agent": "zgrab/0.x" } }),
      SCANNER_IP,
      cf,
      match,
      t0,
    );
    await logSecurityProbe(
      db,
      req("/.env?a=2", { headers: { "user-agent": "zgrab/0.x" } }),
      SCANNER_IP,
      cf,
      match,
      t0 + 5_000,
    );
    await logSecurityProbe(
      db,
      req("/.env?a=3", { headers: { "user-agent": "zgrab/0.x" } }),
      SCANNER_IP,
      cf,
      match,
      t0 + 10_000,
    );

    // Different hour bucket creates a new row.
    await logSecurityProbe(
      db,
      req("/.env", { headers: { "user-agent": "zgrab/0.x" } }),
      SCANNER_IP,
      cf,
      match,
      t0 + 3_600_000,
    );

    const rows = await recentSecurityProbes(db, { now: t0 + 3_600_001 });
    expect(rows.length).toBe(2);
    expect(rows[0].hitCount).toBe(1);
    expect(rows[1].hitCount).toBe(3);
    expect(rows[1].firstTs).toBe(t0);
    expect(rows[1].lastTs).toBe(t0 + 10_000);

    const summary = await securityProbeSummary(db, { now: t0 + 3_600_001 });
    expect(summary.totalHits).toBe(4);
    expect(summary.uniqueEvents).toBe(2);
    expect(summary.topAsns[0]?.asn).toBe(14061);
  });

  test("truncates oversized paths, queries, and UAs and prunes after 30 days", async () => {
    const db = testDb();
    const longPath = `/.env/${"a".repeat(MAX_SEC_PROBE_PATH_CHARS * 2)}`;
    const longQuery = `?k=${"q".repeat(MAX_SEC_PROBE_QUERY_CHARS * 2)}`;
    const longUa = "U".repeat(MAX_TRACE_UA_CHARS * 2);
    const match = { category: "secrets" as const, rule: "dotenv" };
    const t0 = 1_700_000_000_000;

    await logSecurityProbe(
      db,
      req(`/.git/config${longQuery}`, { headers: { "user-agent": longUa } }),
      SCANNER_IP,
      undefined,
      match,
      t0,
    );
    await logSecurityProbe(
      db,
      req(longPath, { headers: { "user-agent": longUa } }),
      SCANNER_IP,
      undefined,
      match,
      t0 + 100,
    );

    const rows = await recentSecurityProbes(db, { now: t0 + 100 });
    const withLongPath = rows.find((r) => r.path.startsWith("/.env/"))!;
    const withLongQuery = rows.find((r) => r.path === "/.git/config")!;
    expect(withLongPath.path.length).toBe(MAX_SEC_PROBE_PATH_CHARS);
    expect(withLongQuery.querySample!.length).toBe(MAX_SEC_PROBE_QUERY_CHARS);
    expect(withLongQuery.ua.length).toBe(MAX_TRACE_UA_CHARS);

    const prunedEarly = await pruneExpiredSecurityProbes(db, t0 + SECURITY_PROBE_TTL_MS - 10);
    expect(prunedEarly).toBe(0);
    const prunedAfter = await pruneExpiredSecurityProbes(db, t0 + SECURITY_PROBE_TTL_MS + 1000);
    expect(prunedAfter).toBe(2);
    expect(await countTable("security_probes")).toBe(0);
  });

  test("unknown 404 recon triggers DB capture and keeps security headers; probe/trace/OPTIONS paths do not", async () => {
    const reconRes = await handler(
      req("/wp-login.php?action=lostpassword", { headers: { "user-agent": "WPScan" } }),
      testEnv(),
      connInfo(SCANNER_IP, { asn: 64512, country: "US", httpProtocol: "HTTP/1.1" }),
    );
    expect(reconRes.status).toBe(404);
    expect(reconRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect(await countTable("security_probes")).toBe(1);

    // These routes must never feed the unknown-404 security sensor.
    await handler(req("/r/someid/somesecret/.env"), testEnv(), connInfo(SCANNER_IP));
    await handler(req("/trace/.env"), testEnv(), connInfo(SCANNER_IP));
    await handler(req("/.env", { method: "OPTIONS" }), testEnv(), connInfo(SCANNER_IP));
    await handler(req("/nonexistent-benign-page"), testEnv(), connInfo(SCANNER_IP));

    expect(await countTable("security_probes")).toBe(1);

    // /traces renders the #security table and escapes attacker payloads.
    await handler(req("/?q=<script>alert(1)</script>"), testEnv(), connInfo("203.0.113.5"));
    await handler(
      req("/search?q=%3Cscript%3Ealert(9)%3C/script%3E", {
        headers: { "user-agent": "<img src=x onerror=alert(9)>" },
      }),
      testEnv(),
      connInfo(SCANNER_IP),
    );
    const tracesHtml = await (
      await handler(req("/traces?sec_cat=injection-traversal"), testEnv())
    ).text();
    expect(tracesHtml).toContain("injection-traversal");
    expect(tracesHtml).not.toContain("<img src=x onerror=alert(9)>");
    expect(tracesHtml).toContain("&lt;img src=x onerror=alert(9)&gt;");
  });

  test("logSecurityProbe swallows storage errors without throwing or breaking 404", async () => {
    const originalWarn = console.warn;
    const warnings: string[] = [];
    try {
      console.warn = (m: string) => warnings.push(m);
      await withClosedDb(async (closedDb) => {
        await logSecurityProbe(closedDb, req("/.env"), SCANNER_IP, undefined, {
          category: "secrets",
          rule: "dotenv",
        });
      });
    } finally {
      console.warn = originalWarn;
    }
    expect(warnings.length).toBe(1);
  });

  test("classifies high-signal CMS, router/Exchange admin, and CGI recon paths", () => {
    const cases: Array<[string, string]> = [
      ["/vendor/phpunit/eval-stdin.php", "cms-exploit"],
      ["/xmlrpc.php", "cms-exploit"],
      ["/_ignition/execute-solution", "cms-exploit"],
      ["/boaform/admin/formLogin", "admin-debug"],
      ["/cgi-bin/luci", "injection-traversal"],
      ["/owa/auth/logon.aspx", "admin-debug"],
      ["/autodiscover/autodiscover.xml", "admin-debug"],
      ["/Autodiscover/Autodiscover.xml", "admin-debug"],
    ];
    for (const [path, expectedCategory] of cases) {
      const m = classifySecurityProbe(path, "");
      expect(m, path).not.toBeNull();
      expect(m!.category, path).toBe(expectedCategory);
    }
    expect(classifySecurityProbe("/owa-info", "")).toBeNull();
  });

  test("securityProbeHourlySeries aggregates hits and events across hour buckets and categories", async () => {
    const db = testDb();
    const hourMs = 3_600_000;
    const h0 = 500_000 * hourMs;
    const cf = { asn: 14061, asOrg: "DigitalOcean", country: "US" };

    // Hour h0: 3 burst hits to /.env (secrets), 1 hit to /.git/config (secrets), 2 hits to /xmlrpc.php (cms-exploit)
    for (let i = 0; i < 3; i++) {
      await logSecurityProbe(
        db,
        req("/.env"),
        SCANNER_IP,
        cf,
        classifySecurityProbe("/.env")!,
        h0 + i * 1000,
      );
    }
    await logSecurityProbe(
      db,
      req("/.git/config"),
      SCANNER_IP,
      cf,
      classifySecurityProbe("/.git/config")!,
      h0 + 5000,
    );
    await logSecurityProbe(
      db,
      req("/xmlrpc.php"),
      "203.0.113.10",
      cf,
      classifySecurityProbe("/xmlrpc.php")!,
      h0 + 6000,
    );
    await logSecurityProbe(
      db,
      req("/xmlrpc.php"),
      "203.0.113.10",
      cf,
      classifySecurityProbe("/xmlrpc.php")!,
      h0 + 7000,
    );

    // Hour h0 + 2h: 1 hit to /owa/auth/logon.aspx (admin-debug)
    await logSecurityProbe(
      db,
      req("/owa/auth/logon.aspx"),
      "203.0.113.11",
      cf,
      classifySecurityProbe("/owa/auth/logon.aspx")!,
      h0 + 2 * hourMs + 1000,
    );

    // Older bucket 60h earlier (outside default 48h window, inside clamped 168h window)
    await logSecurityProbe(
      db,
      req("/boaform/admin/formLogin"),
      "203.0.113.12",
      cf,
      classifySecurityProbe("/boaform/admin/formLogin")!,
      h0 - 60 * hourMs,
    );

    const now = h0 + 2 * hourMs + 2000;
    const series48 = await securityProbeHourlySeries(db, { now });
    expect(series48).toEqual([
      {
        hourBucket: Math.floor(h0 / hourMs),
        hits: 6,
        events: 3,
        byCategory: {
          "cms-exploit": 2,
          secrets: 4,
        },
      },
      {
        hourBucket: Math.floor((h0 + 2 * hourMs) / hourMs),
        hits: 1,
        events: 1,
        byCategory: {
          "admin-debug": 1,
        },
      },
    ]);

    // Clamps hours > 168 to 168, which includes the -60h bucket.
    const seriesMax = await securityProbeHourlySeries(db, { now, hours: 999 });
    expect(seriesMax.length).toBe(3);
    expect(seriesMax[0].hourBucket).toBe(Math.floor((h0 - 60 * hourMs) / hourMs));

    // Explicit sinceMs filters down to the latest hour only.
    const seriesSince = await securityProbeHourlySeries(db, {
      now,
      sinceMs: h0 + 2 * hourMs,
    });
    expect(seriesSince.length).toBe(1);
    expect(seriesSince[0].byCategory).toEqual({ "admin-debug": 1 });
  });

  test("securityProbeCampaigns groups multi-path and bursty scanners per (ip, hour_bucket)", async () => {
    const db = testDb();
    const hourMs = 3_600_000;
    const h0 = 500_000 * hourMs;
    const cf = { asn: 24940, asOrg: "Hetzner", country: "DE" };

    // Noise: 1 path with 1 hit and 1 path with 2 hits -> excluded from campaigns.
    await logSecurityProbe(
      db,
      req("/.env"),
      "203.0.113.20",
      cf,
      classifySecurityProbe("/.env")!,
      h0 + 100,
    );
    await logSecurityProbe(
      db,
      req("/.env"),
      "203.0.113.21",
      cf,
      classifySecurityProbe("/.env")!,
      h0 + 200,
    );
    await logSecurityProbe(
      db,
      req("/.env"),
      "203.0.113.21",
      cf,
      classifySecurityProbe("/.env")!,
      h0 + 300,
    );

    // Burst single-path scanner: 1 path with 3 hits -> included.
    for (let i = 0; i < 3; i++) {
      await logSecurityProbe(
        db,
        req("/xmlrpc.php", { headers: { "user-agent": "Go-http-client/1.1" } }),
        "203.0.113.30",
        cf,
        classifySecurityProbe("/xmlrpc.php")!,
        h0 + 1000 + i * 500,
      );
    }

    // Multi-path scanner hitting 10 distinct paths across 3 categories in h0 (capped at 8 samplePaths).
    const multiPaths = [
      "/.env",
      "/.git/config",
      "/wp-login.php",
      "/xmlrpc.php",
      "/vendor/phpunit/eval-stdin.php",
      "/_ignition/execute-solution",
      "/boaform/admin/formLogin",
      "/owa/auth/logon.aspx",
      "/autodiscover/autodiscover.xml",
      "/phpmyadmin/index.php",
    ];
    for (let i = 0; i < multiPaths.length; i++) {
      const p = multiPaths[i];
      await logSecurityProbe(
        db,
        req(p, i === 0 ? {} : { headers: { "user-agent": "Nuclei - Open-source project" } }),
        SCANNER_IP,
        cf,
        classifySecurityProbe(p)!,
        h0 + 10_000 + i * 1000,
      );
    }
    // Extra hits on /.env so it ranks highest in samplePaths.
    await logSecurityProbe(
      db,
      req("/.env"),
      SCANNER_IP,
      cf,
      classifySecurityProbe("/.env")!,
      h0 + 30_000,
    );
    await logSecurityProbe(
      db,
      req("/.env"),
      SCANNER_IP,
      cf,
      classifySecurityProbe("/.env")!,
      h0 + 31_000,
    );

    // Same SCANNER_IP in next hour bucket forms a distinct campaign.
    const h1 = h0 + hourMs;
    await logSecurityProbe(
      db,
      req("/cgi-bin/luci", { headers: { "user-agent": "zgrab/0.x" } }),
      SCANNER_IP,
      cf,
      classifySecurityProbe("/cgi-bin/luci")!,
      h1 + 1000,
    );
    await logSecurityProbe(
      db,
      req("/.env", { headers: { "user-agent": "zgrab/0.x" } }),
      SCANNER_IP,
      cf,
      classifySecurityProbe("/.env")!,
      h1 + 2000,
    );

    const campaigns = await securityProbeCampaigns(db, { now: h1 + 5000 });
    expect(campaigns.length).toBe(3);

    // Ordered by last_ts DESC, total_hits DESC
    expect(campaigns[0]).toMatchObject({
      ip: SCANNER_IP,
      hourBucket: Math.floor(h1 / hourMs),
      ua: "zgrab/0.x",
      totalHits: 2,
      distinctPaths: 2,
      categories: ["injection-traversal", "secrets"],
    });
    expect(campaigns[0].samplePaths).toEqual(["/.env", "/cgi-bin/luci"]);

    const multi = campaigns[1];
    expect(multi.ip).toBe(SCANNER_IP);
    expect(multi.hourBucket).toBe(Math.floor(h0 / hourMs));
    expect(multi.asn).toBe(24940);
    expect(multi.asOrg).toBe("Hetzner");
    expect(multi.country).toBe("DE");
    expect(multi.ua).toBe("Nuclei - Open-source project");
    expect(multi.totalHits).toBe(12);
    expect(multi.distinctPaths).toBe(10);
    expect(multi.categories).toEqual(["admin-debug", "cms-exploit", "secrets"]);
    expect(multi.samplePaths.length).toBe(8);
    expect(multi.samplePaths[0]).toBe("/.env");

    expect(campaigns[2]).toMatchObject({
      ip: "203.0.113.30",
      totalHits: 3,
      distinctPaths: 1,
      categories: ["cms-exploit"],
      samplePaths: ["/xmlrpc.php"],
    });

    const limited = await securityProbeCampaigns(db, { now: h1 + 5000, limit: 1 });
    expect(limited.length).toBe(1);
    expect(limited[0].hourBucket).toBe(Math.floor(h1 / hourMs));
  });

  test("securityProbesToCsv exports expected header and neutralizes formula injection prefixes", () => {
    const emptyCsv = securityProbesToCsv([]);
    expect(emptyCsv).toBe(
      "id,category,rule,method,path,query,ip,asn,as_org,country,http_protocol,tls_version,ua,hit_count,first_ts,last_ts\n",
    );

    const csv = securityProbesToCsv([
      {
        id: "p-1",
        hourBucket: 500_000,
        category: "injection-traversal",
        rule: "xss-probe",
        method: "GET",
        path: '=cmd|"/C calc"!A0',
        querySample: "+SUM(1,1)",
        ip: "198.51.100.77",
        ua: '@HYPERLINK("http://evil.invalid","click")',
        cf: {
          asn: 64512,
          asOrg: "-Evil, Org",
          country: "US",
          httpProtocol: "HTTP/1.1",
          tlsVersion: "TLSv1.3",
        },
        hitCount: 4,
        firstTs: 1_700_000_000_000,
        lastTs: 1_700_000_005_000,
      },
      {
        id: "p-2",
        hourBucket: 500_000,
        category: "admin-debug",
        rule: "boaform-admin",
        method: "POST",
        path: "-1+1",
        querySample: "\tcmd",
        ip: "203.0.113.9",
        ua: "\r=1+1",
        hitCount: 1,
        firstTs: 1_700_000_010_000,
        lastTs: 1_700_000_010_000,
      },
    ]);

    const lines = csv.trimEnd().split("\n");
    expect(lines[0]).toBe(
      "id,category,rule,method,path,query,ip,asn,as_org,country,http_protocol,tls_version,ua,hit_count,first_ts,last_ts",
    );
    expect(lines[1]).toContain(`"'=cmd|""/C calc""!A0"`);
    expect(lines[1]).toContain(`"'+SUM(1,1)"`);
    expect(lines[1]).toContain(`"'-Evil, Org"`);
    expect(lines[1]).toContain(`"'@HYPERLINK(""http://evil.invalid"",""click"")"`);
    expect(lines[2]).toContain("'-1+1");
    expect(lines[2]).toContain("'\tcmd");
    expect(csv).toContain(`"'\r=1+1"`);
  });
});
