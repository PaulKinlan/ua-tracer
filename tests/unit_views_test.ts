// Pure view contract: rendering must not open D1 or start an HTTP server.
import "./testenv.ts";
import { describe, expect, test } from "vitest";
import { PROBE_KINDS } from "../probes.ts";
import type { BotSpoofingRow, DailyActivityPoint } from "../reports.ts";
import type { SecurityProbeRecord, SecurityProbeSummary } from "../security-probes.ts";
import {
  type AgentFamilyInfo,
  type AgentProfileReport,
  type AssetKind,
  type CapabilityMatrixRow,
  type HitRecord,
  MAX_PROBE_PATH_CHARS,
  MAX_PROBE_UA_CHARS,
  type TraceRecord,
  type TraceStats,
} from "../storage.ts";
import {
  agentOgSvg,
  agentPageHtml,
  comparePageHtml,
  homepageHtml,
  KIND_ORDER,
  NON_BADGE_KINDS,
  pageShell,
  reportsPageHtml,
  securityPageHtml,
  traceDetailHtml,
  traceOgSvg,
  tracesPageHtml,
} from "../views.ts";

function renderedBadges(kinds: AssetKind[]): string[] {
  const trace: TraceStats = {
    id: "t",
    ts: 1,
    ua: "UA",
    ip: "1.2.3.4",
    assetCount: kinds.length,
    jsRan: true,
    kinds,
    verified: null,
  };
  const html = tracesPageHtml({
    traces: [trace],
    allTraces: [trace],
    uaEntries: [],
    uaFilter: "",
    pathFilter: "",
    jsOnly: false,
    totalTraces: 1,
    uaPage: 0,
    reqPage: 0,
    probes: [],
    pathEntries: [],
  });
  const cell = /class="kinds-cell">([\s\S]*?)<\/div>/.exec(html)?.[1] ?? "";
  return [...cell.matchAll(/<span class="badge kind">([^<]*)<\/span>/g)].map((m) => m[1]);
}

describe("unit_views", () => {
  test("oversized probe records have bounded /traces row and path-summary output", () => {
    const path = `/.well-known/${"p".repeat(80_000)}`;
    const ua = "u".repeat(80_000);
    const html = tracesPageHtml({
      traces: [],
      allTraces: [],
      uaEntries: [],
      uaFilter: "",
      pathFilter: "",
      jsOnly: false,
      totalTraces: 0,
      uaPage: 0,
      reqPage: 0,
      probes: [{ path, ua, ts: 1_000, ip: "192.0.2.1", method: "GET" }],
      pathEntries: [[path, { count: 1, uas: 1 }]],
    });
    expect(html).not.toContain("p".repeat(MAX_PROBE_PATH_CHARS + 1));
    expect(html).not.toContain("u".repeat(MAX_PROBE_UA_CHARS + 1));
    expect(html.length).toBeLessThanOrEqual(40_000);
    expect(html).toContain(path.slice(0, MAX_PROBE_PATH_CHARS));
  });

  test("homepage HTML keeps the per-trace secret in nested probe URLs and lazy-img", () => {
    const html = homepageHtml({
      id: "trace-id",
      secret: "private-secret",
      traces: [],
      uaGroups: new Map(),
      uaFilter: "",
      totalTraces: 0,
      origin: "https://uatracer.com",
    });
    expect(html).toContain("/r/trace-id/private-secret/style.css");
    expect(html).toContain("/r/trace-id/private-secret/lazy.png");
    expect(html).toContain('rel="canonical"');
  });

  test("trace detail escapes request data, cf metadata, and renders waterfalls and badges", () => {
    const trace: TraceRecord = {
      id: "safe",
      ts: 1000,
      ip: "192.0.2.1",
      ua: "<img src=x>",
      method: "GET",
      headers: {},
      cf: {
        asn: 15169,
        asOrg: "Google<script>alert(1)</script>",
        country: "US",
        colo: "LHR",
        httpProtocol: "HTTP/3",
        tlsVersion: "TLSv1.3",
        rttMs: 12,
      },
    };
    const hits: HitRecord[] = [
      {
        id: "safe",
        kind: "css",
        ts: 1050,
        ip: "192.0.2.1",
        ua: "test",
        method: "GET",
        headers: {},
        cookieSent: true,
      },
      {
        id: "safe",
        kind: "timing",
        ts: 1100,
        ip: "192.0.2.1",
        ua: "test",
        method: "POST",
        headers: {},
        timing: [
          {
            name: "https://example.test/style.css",
            entryType: "resource",
            startTime: 1,
            duration: 2,
          },
        ],
      },
    ];
    const html = traceDetailHtml(trace, hits);
    expect(html).not.toContain("<img src=x>");
    expect(html).toContain("&lt;img src=x&gt;");
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).toContain("Google&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).toContain("AS15169");
    expect(html).toContain("LHR");
    expect(html).toContain("HTTP/3");
    expect(html).toContain("Client-side resource waterfall");
    expect(html).toContain("Server-side request waterfall");
    expect(html).toContain("style.css");
    expect(html).toContain("sent trace cookie on sub-requests");
    expect(html).toContain("/static/trace-live.js");
  });

  test("security probes and cf.asOrg on /traces are HTML-escaped", () => {
    const secProbe: SecurityProbeRecord = {
      id: "sp1",
      hourBucket: 1,
      category: "secrets",
      rule: "dotenv",
      path: "/.env",
      querySample: "?x=<svg/onload=alert(9)>",
      method: "GET",
      ip: "203.0.113.99",
      ua: "<script>evil()</script>",
      cf: { asn: 64512, asOrg: "<img src=x>", country: "ZZ", httpProtocol: "HTTP/1.1" },
      hitCount: 3,
      firstTs: 1000,
      lastTs: 2000,
    };
    const secSummary: SecurityProbeSummary = {
      totalHits: 3,
      uniqueEvents: 1,
      byCategory: [{ category: "secrets", hits: 3, events: 1 }],
      topPaths: [{ path: "/.env", category: "secrets", hits: 3, uniqueIps: 1 }],
      topAsns: [{ asn: 64512, asOrg: "<img src=x>", hits: 3, events: 1 }],
    };
    const html = tracesPageHtml({
      traces: [
        {
          id: "t1",
          ts: 1500,
          ua: "Bot",
          ip: "203.0.113.99",
          assetCount: 1,
          jsRan: false,
          kinds: ["css"],
          cf: { asn: 64512, asOrg: "<img src=y>", country: "DE", httpProtocol: "HTTP/2" },
        },
      ],
      allTraces: [],
      uaEntries: [],
      uaFilter: "",
      pathFilter: "",
      jsOnly: false,
      totalTraces: 1,
      uaPage: 0,
      reqPage: 0,
      probes: [],
      pathEntries: [],
      securityProbes: [secProbe],
      securitySummary: secSummary,
    });
    expect(html).not.toContain("<svg/onload=alert(9)>");
    expect(html).not.toContain("<script>evil()</script>");
    expect(html).not.toContain("<img src=y>");
    expect(html).toContain("&lt;svg/onload=alert(9)&gt;");
    expect(html).toContain("AS64512");
    expect(html).toContain("3×");
  });

  test("reportsPageHtml renders SVG trend chart, capability matrix heatmap, and spoofing tables", () => {
    const matrix: CapabilityMatrixRow[] = [
      {
        label: "Googlebot/2.1",
        normUa: "googlebot/2.1",
        total: 10,
        counts: { css: 10, "js-ran": 8, "fetch-ran": 8 },
      },
    ];
    const spoofing: {
      bots: BotSpoofingRow[];
      topSpoofingAsns: { bot: string; asn: number; asOrg: string | null; count: number }[];
    } = {
      bots: [{ bot: "Googlebot", verified: 7, unverified: 3, unverifiable: 0, total: 10 }],
      topSpoofingAsns: [{ bot: "Googlebot", asn: 14061, asOrg: "DigitalOcean<test>", count: 3 }],
    };
    const series: DailyActivityPoint[] = [
      { day: "2026-11-26", traces: 12, jsRan: 6, verifiedBots: 4, spoofedBots: 2, securityHits: 5 },
      { day: "2026-11-27", traces: 18, jsRan: 9, verifiedBots: 7, spoofedBots: 1, securityHits: 2 },
    ];
    const html = reportsPageHtml({
      window: "7d",
      totalTraces: 30,
      matrix,
      spoofing,
      series,
      network: {
        byProtocol: [{ protocol: "HTTP/2", count: 20 }],
        byTls: [{ tls: "TLSv1.3", count: 20 }],
        topAsns: [{ asn: 15169, asOrg: "Google LLC", count: 7, jsRan: 5 }],
        topCountries: [{ country: "US", count: 15 }],
      },
      securitySummary: {
        totalHits: 7,
        uniqueEvents: 3,
        byCategory: [{ category: "secrets", hits: 7, events: 3 }],
        topPaths: [],
        topAsns: [],
      },
    });
    expect(html).toContain("<svg");
    expect(html).toContain("Crawler capability matrix");
    expect(html).toContain("100%");
    expect(html).toContain("80%");
    expect(html).toContain("DigitalOcean&lt;test&gt;");
    expect(html).toContain("/api/stats?window=7d");
  });

  test("every kind the recorder can record reaches the Fetched badges, unless explicitly excluded", () => {
    expect(PROBE_KINDS.length).toBeGreaterThanOrEqual(25);
    for (const k of ["fetch-ran", "wasm-ran", "worker", "worker-ran", "lazy-img"] as const) {
      expect(PROBE_KINDS).toContain(k);
    }
    const badgeable = PROBE_KINDS.filter(
      (k) => !(NON_BADGE_KINDS as readonly string[]).includes(k),
    );
    const badges = renderedBadges([...PROBE_KINDS]);
    expect(badges.length).toBe(badgeable.length);
  });

  test("the badge list and the recorder cannot disagree", () => {
    const badgeKinds = new Set<string>(KIND_ORDER);
    const excluded = NON_BADGE_KINDS as readonly string[];
    const unbadged = PROBE_KINDS.filter((k) => !badgeKinds.has(k) && !excluded.includes(k));
    expect(unbadged).toEqual([]);
    const unknown = KIND_ORDER.filter((k) => !PROBE_KINDS.includes(k));
    expect(unknown).toEqual([]);
  });

  test("pageShell renders updated primary navigation and extraHead cleanly", () => {
    const html = pageShell("title", "<p>body</p>", "/security", '<meta name="x-test" content="1">');
    expect(html).toContain('href="/"');
    expect(html).toContain(">Live<");
    expect(html).toContain('href="/traces"');
    expect(html).toContain('href="/reports"');
    expect(html).toContain('href="/compare"');
    expect(html).toContain('href="/security"');
    expect(html).toContain('<meta name="x-test" content="1">');
  });

  test("homepageHtml includes markdown-alt, noscript, shadow-dom, and robots-disallowed trap probes", () => {
    const html = homepageHtml({
      id: "trace-id",
      secret: "private-secret",
      traces: [],
      uaGroups: new Map(),
      uaFilter: "",
      totalTraces: 0,
      origin: "https://uatracer.com",
    });
    expect(html).toContain(
      '<link rel="alternate" type="text/markdown" href="/r/trace-id/private-secret/alt.md">',
    );
    expect(html).toContain(
      '<noscript><img src="/r/trace-id/private-secret/noscript.png" width="1" height="1" alt=""></noscript>',
    );
    expect(html).toContain(
      '<template shadowrootmode="open"><img src="/r/trace-id/private-secret/shadow.png" width="1" height="1" alt=""></template>',
    );
    expect(html).toContain('href="/r-disallowed/trace-id/private-secret/trap.png"');
  });

  test("traceDetailHtml renders pill bar, Web Bot Auth states, anomalies, baseline banner, and OG meta", () => {
    const baseTrace: TraceRecord = {
      id: "tr-1",
      ts: 1000,
      ip: "66.249.66.1",
      ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
      method: "GET",
      headers: {},
      verified: { bot: "Googlebot", status: "verified", note: "Published Googlebot CIDR" },
      cf: {
        asn: 15169,
        asOrg: "Google LLC",
        country: "US",
        httpProtocol: "HTTP/2",
        tlsVersion: "TLSv1.3",
      },
      webBotAuth: {
        present: true,
        label: "sig1",
        agent: "Bot<img src=x>",
        keyId: 'k1"<script>',
        tag: "web-bot-auth",
        coveredComponents: ["@authority"],
        created: 900,
        expires: 1900,
        verified: true,
        verifyNote: 'Verified Ed25519 "note"<ok>',
      },
      anomalyFlags: [
        "datacenter-browser",
        "http1-modern-browser",
        "missing-sec-ch-ua",
        "sec-ch-ua-mismatch",
        "spoofed-bot",
        "robots-disallowed-fetched",
        "<script>badflag()</script>",
      ],
    };
    const hits: HitRecord[] = [
      {
        id: "tr-1",
        kind: "js-ran",
        ts: 1010,
        ip: "66.249.66.1",
        ua: "Googlebot",
        method: "GET",
        headers: {},
      },
      {
        id: "tr-1",
        kind: "wasm-ran",
        ts: 1020,
        ip: "66.249.66.1",
        ua: "Googlebot",
        method: "GET",
        headers: {},
      },
      {
        id: "tr-1",
        kind: "worker-ran",
        ts: 1030,
        ip: "66.249.66.1",
        ua: "Googlebot",
        method: "GET",
        headers: {},
      },
      {
        id: "tr-1",
        kind: "robots-disallowed",
        ts: 1040,
        ip: "66.249.66.1",
        ua: "Googlebot",
        method: "GET",
        headers: {},
        cookieSent: true,
      },
    ];

    const html = traceDetailHtml(baseTrace, hits, {
      baseline: {
        family: { slug: "googlebot", label: "Googlebot", category: "verified-crawler" },
        sampleSize: 12,
        avgAssets: 9.5,
        jsRatePct: 75,
        summary: "Below <typical> JS rate",
      },
    });
    expect(html).toContain(
      '<meta property="og:image" content="https://uatracer.com/og/trace/tr-1.svg">',
    );
    expect(html).toContain(
      '<meta name="twitter:image" content="https://uatracer.com/og/trace/tr-1.svg">',
    );
    expect(html).toContain('href="/agent/googlebot"');
    expect(html).toContain("Verified Web Bot Auth");
    expect(html).not.toContain("<img src=x>");
    expect(html).not.toContain("<script>badflag()</script>");
    expect(html).toContain("&lt;img src=x&gt;");
    expect(html).toContain("k1&quot;&lt;script&gt;");
    expect(html).toContain("Verified Ed25519 &quot;note&quot;&lt;ok&gt;");
    expect(html).toContain("JS Ran");
    expect(html).toContain("Wasm");
    expect(html).toContain("Worker");
    expect(html).toContain("Cookies Sent");
    expect(html).toContain("Robots Violation");
    for (const flag of [
      "datacenter-browser",
      "http1-modern-browser",
      "missing-sec-ch-ua",
      "sec-ch-ua-mismatch",
      "spoofed-bot",
      "robots-disallowed-fetched",
    ]) {
      expect(html).toContain(flag);
    }
    expect(html).toContain("Below &lt;typical&gt; JS rate");

    // Failed & unverified Web Bot Auth variants + small baseline (<3) omitted
    const failedHtml = traceDetailHtml(
      {
        ...baseTrace,
        webBotAuth: { ...baseTrace.webBotAuth!, verified: false },
      },
      hits,
      {
        baseline: {
          family: { slug: "googlebot", label: "Googlebot", category: "verified-crawler" },
          sampleSize: 2,
          avgAssets: 5,
          jsRatePct: 50,
          summary: "Too small",
        },
      },
    );
    expect(failedHtml).toContain("Web Bot Auth Failed");
    expect(failedHtml).not.toContain("Too small");

    const unverifiedWbaHtml = traceDetailHtml(
      {
        ...baseTrace,
        webBotAuth: { ...baseTrace.webBotAuth!, verified: null },
      },
      hits,
    );
    expect(unverifiedWbaHtml).toContain("Unverified Web Bot Auth");
  });

  test("reportsPageHtml renders cohort stacked SVG, matrix filter links, family compare links, and ASN breakdown", () => {
    const matrix: CapabilityMatrixRow[] = [
      {
        label: "GPTBot",
        normUa: null,
        slug: "gptbot",
        category: "ai-bot",
        rawUaCount: 3,
        total: 10,
        counts: { css: 10, "js-ran": 4 },
      },
    ];
    const html = reportsPageHtml({
      window: "30d",
      totalTraces: 25,
      matrix,
      spoofing: { bots: [], topSpoofingAsns: [] },
      series: [
        {
          day: "2026-11-27",
          traces: 25,
          jsRan: 10,
          verifiedBots: 8,
          spoofedBots: 2,
          securityHits: 1,
        },
      ],
      network: {
        byProtocol: [],
        byTls: [],
        topAsns: [{ asn: 14061, asOrg: "DigitalOcean", count: 10, jsRan: 2 }],
        topCountries: [],
      },
      securitySummary: { totalHits: 1, uniqueEvents: 1, byCategory: [], topPaths: [], topAsns: [] },
      cohorts: [
        {
          day: "2026-11-27",
          verifiedBots: 8,
          spoofedBots: 2,
          realBrowsers: 12,
          cliAndScrapers: 3,
          total: 25,
        },
      ],
      asnBreakdown: [
        {
          asn: 14061,
          asOrg: "Cloud<Org>",
          total: 10,
          verifiedBots: 0,
          spoofedBots: 4,
          datacenterBrowsers: 3,
          jsRan: 3,
        },
      ],
      groupBy: "family",
      filter: "bots",
      hideEmpty: true,
    });
    expect(html).toContain("Daily cohort breakdown");
    expect(html).toContain("Verified Bots");
    expect(html).toContain("Spoofed Bots");
    expect(html).toContain("Real Browsers");
    expect(html).toContain("CLI &amp; Scrapers");
    expect(html).toContain('href="/reports?window=30d&amp;filter=js&amp;hideEmpty=1"');
    expect(html).toContain(
      'href="/reports?window=30d&amp;groupBy=raw&amp;filter=bots&amp;hideEmpty=1"',
    );
    expect(html).toContain('href="/agent/gptbot"');
    expect(html).toContain('href="/compare?a=gptbot&amp;b=googlebot"');
    expect(html).toContain("n=10");
    expect(html).toContain("Cloud&lt;Org&gt;");
    expect(html).toContain(
      ".heavy-section-deferred { content-visibility: auto; contain-intrinsic-size: auto none auto 320px; }",
    );
    expect(html).toContain('id="matrix" class="heavy-section-deferred"');
    expect(html).toContain('id="asn-breakdown" class="heavy-section-deferred"');
    expect(html).not.toContain("<script>");
  });

  test("securityPageHtml renders KPIs, hourly SVG, campaigns, exports, and escapes XSS", () => {
    const html = securityPageHtml({
      window: "7d",
      activeCategory: 'secrets"><xss>',
      summary: {
        totalHits: 14,
        uniqueEvents: 4,
        byCategory: [{ category: "secrets", hits: 14, events: 4 }],
        topPaths: [{ path: "/.env<bad>", category: "secrets", hits: 10, uniqueIps: 2 }],
        topAsns: [{ asn: 14061, asOrg: "Host<XSS>", hits: 14, events: 4 }],
      },
      hourly: [
        { hourBucket: 498800, hits: 9, events: 2, byCategory: { secrets: 9 } },
        { hourBucket: 498801, hits: 5, events: 2, byCategory: { "cms-exploit": 5 } },
      ],
      campaigns: [
        {
          ip: "198.51.100.4",
          hourBucket: 498800,
          asn: 14061,
          asOrg: "Scanner<Org>",
          country: "NL",
          ua: "<script>scan()</script>",
          firstTs: 1000,
          lastTs: 2000,
          totalHits: 9,
          distinctPaths: 3,
          categories: ["secrets"],
          samplePaths: ["/.env", "/.git/config<x>"],
        },
      ],
      probes: [
        {
          id: "sp1",
          hourBucket: 498800,
          category: "secrets",
          rule: "dotenv",
          path: "/.env",
          querySample: "?a=<svg/onload=alert(1)>",
          method: "GET",
          ip: "198.51.100.4",
          ua: "<img src=x>",
          cf: { asn: 14061, asOrg: "Scanner<Org>", country: "NL", httpProtocol: "HTTP/1.1" },
          hitCount: 9,
          firstTs: 1000,
          lastTs: 2000,
        },
      ],
    });
    expect(html).toContain("Hourly recon spikes");
    expect(html).toContain("<svg");
    expect(html).toContain("Scanner campaigns");
    expect(html).toContain("/api/security-probes?format=csv");
    expect(html).toContain("/api/security-probes?window=7d");
    expect(html).not.toContain("<script>scan()</script>");
    expect(html).not.toContain("<svg/onload=alert(1)>");
    expect(html).toContain("Scanner&lt;Org&gt;");
    expect(html).toContain("Host&lt;XSS&gt;");
    expect(html).toContain("/.git/config&lt;x&gt;");
    expect(html).toContain("&lt;img src=x&gt;");
  });

  test("agentPageHtml and comparePageHtml render scorecards, comparisons, and escape untrusted data", () => {
    const families: AgentFamilyInfo[] = [
      { slug: "googlebot", label: "Googlebot", category: "verified-crawler" },
      { slug: "gptbot", label: "GPTBot", category: "ai-bot" },
    ];
    const gProfile: AgentProfileReport = {
      family: { slug: "googlebot", label: "Googlebot<XSS>", category: "verified-crawler" },
      total: 10,
      jsRan: 8,
      avgAssets: 12.4,
      verified: 9,
      unverified: 1,
      unverifiable: 0,
      webBotAuthCount: 2,
      robotsViolations: 0,
      kindCounts: { css: 10, "js-ran": 8, "wasm-ran": 4 },
      topAsns: [{ asn: 15169, asOrg: "Google<LLC>", count: 9 }],
      protocols: [{ protocol: "HTTP/2", count: 10 }],
      anomalyCounts: [{ flag: "spoofed-bot", count: 1 }],
      rawUas: [{ ua: "Googlebot/2.1<test>", count: 10 }],
      recentTraces: [],
    };
    const gptProfile: AgentProfileReport = {
      family: families[1],
      total: 5,
      jsRan: 0,
      avgAssets: 1.2,
      verified: 5,
      unverified: 0,
      unverifiable: 0,
      webBotAuthCount: 5,
      robotsViolations: 2,
      kindCounts: { css: 2 },
      topAsns: [],
      protocols: [],
      anomalyCounts: [],
      rawUas: [],
      recentTraces: [],
    };

    const agentHtml = agentPageHtml({
      profile: gProfile,
      window: "7d",
      otherFamilies: families,
    });
    expect(agentHtml).toContain("Googlebot&lt;XSS&gt;");
    expect(agentHtml).toContain("Google&lt;LLC&gt;");
    expect(agentHtml).toContain("Googlebot/2.1&lt;test&gt;");
    expect(agentHtml).toContain("Compliant (0)");
    expect(agentHtml).toContain("https://uatracer.com/og/agent/googlebot.svg");
    expect(agentHtml).toContain("/compare?a=googlebot&amp;b=gptbot");

    const gptAgentHtml = agentPageHtml({
      profile: gptProfile,
      window: "7d",
      otherFamilies: families,
    });
    expect(gptAgentHtml).toContain("2 violation(s)");

    const emptyCompare = comparePageHtml({
      comparison: null,
      slugA: "googlebot",
      slugB: "gptbot",
      window: "7d",
      availableFamilies: families,
    });
    expect(emptyCompare).toContain('<form method="get" action="/compare"');
    expect(emptyCompare).toContain("Select two agent families");

    const cmpHtml = comparePageHtml({
      comparison: {
        a: gProfile,
        b: gptProfile,
        deltas: [{ metric: "jsRate", label: "JS Execution", aValue: 80, bValue: 0, unit: "pct" }],
      },
      slugA: "googlebot",
      slugB: "gptbot",
      window: "7d",
      availableFamilies: families,
    });
    expect(cmpHtml).toContain("Summary deltas");
    expect(cmpHtml).toContain("Capability matrix comparison");
    expect(cmpHtml).toContain("+80 pp");
    expect(cmpHtml).toContain("Googlebot&lt;XSS&gt;");
  });

  test("traceOgSvg and agentOgSvg render 1200x630 XML-safe SVGs with escaped XSS payloads", () => {
    const trace: TraceRecord = {
      id: 't"<bad>',
      ts: 1_700_000_000_000,
      ip: "66.249.66.1",
      ua: 'Mozilla/5.0 </text><script>alert("xss")</script> & "test"',
      method: "GET",
      headers: {},
      verified: { bot: "Googlebot", status: "verified", note: "OK" },
      cf: { asn: 15169 },
      webBotAuth: {
        present: true,
        label: "sig1",
        agent: "Google",
        keyId: "k1",
        tag: null,
        coveredComponents: [],
        created: null,
        expires: null,
        verified: true,
        verifyNote: "OK",
      },
    };
    const tSvg = traceOgSvg(trace, [
      {
        id: trace.id,
        kind: "js-ran",
        ts: 1_700_000_000_010,
        ip: trace.ip,
        ua: trace.ua,
        method: "GET",
        headers: {},
      },
    ]);
    expect(tSvg).toContain('xmlns="http://www.w3.org/2000/svg"');
    expect(tSvg).toContain('width="1200" height="630"');
    expect(tSvg).toContain('viewBox="0 0 1200 630"');
    expect(tSvg.startsWith("<svg ")).toBe(true);
    expect(tSvg.endsWith("</svg>")).toBe(true);
    expect(tSvg).not.toContain("<script>");
    expect(tSvg).not.toContain("</text><script>");
    expect(tSvg).toContain("&lt;/text&gt;&lt;script&gt;");

    const profile: AgentProfileReport = {
      family: {
        slug: "googlebot",
        label: "Googlebot</text><script>alert(1)</script>",
        category: "verified-crawler",
      },
      total: 42,
      jsRan: 21,
      avgAssets: 8.5,
      verified: 40,
      unverified: 2,
      unverifiable: 0,
      webBotAuthCount: 10,
      robotsViolations: 0,
      kindCounts: { css: 40, "js-ran": 21 },
      topAsns: [],
      protocols: [],
      anomalyCounts: [],
      rawUas: [],
      recentTraces: [],
    };
    const aSvg = agentOgSvg(profile);
    expect(aSvg).toContain('xmlns="http://www.w3.org/2000/svg"');
    expect(aSvg).toContain('width="1200" height="630"');
    expect(aSvg).toContain('viewBox="0 0 1200 630"');
    expect(aSvg.startsWith("<svg ")).toBe(true);
    expect(aSvg.endsWith("</svg>")).toBe(true);
    expect(aSvg).not.toContain("<script>");
    expect(aSvg).toContain("&lt;/text&gt;&lt;script&gt;");
  });
});
