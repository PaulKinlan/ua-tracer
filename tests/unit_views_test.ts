// Pure view contract: rendering must not open D1 or start an HTTP server.
import "./testenv.ts";
import { describe, expect, test } from "vitest";
import { PROBE_KINDS } from "../probes.ts";
import {
  classifyRealtimeGroup,
  classifyRealtimeTier,
  REALTIME_CLIENT_JS,
  type RealtimeSnapshot,
  realtimePageHtml,
  summarizeRealtime,
} from "../realtime.ts";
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
  aboutPageHtml,
  agentOgSvg,
  agentPageHtml,
  changesPageHtml,
  comparePageHtml,
  createBuildInfo,
  homepageHtml,
  KIND_ORDER,
  NON_BADGE_KINDS,
  PENDING_SETTLE_MS,
  pageShell,
  parseGitCommit,
  reportsPageHtml,
  securityPageHtml,
  subscriptionResultPageHtml,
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
  test("an empty cursor page past the end keeps the newest link instead of claiming no traces", () => {
    const html = tracesPageHtml({
      traces: [],
      allTraces: [],
      uaEntries: [],
      uaFilter: "",
      pathFilter: "",
      jsOnly: false,
      totalTraces: 3,
      uaPage: 0,
      reqPage: 1,
      hasMoreTraces: false,
      probes: [],
      pathEntries: [],
    });
    expect(html).not.toContain("No traces recorded yet");
    expect(html).toContain("No more traces on this page");
    expect(html).toMatch(/<a href="[^"]*">← newest<\/a>/);
  });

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
    expect(html.length).toBeLessThanOrEqual(50_000);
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
      allTimeTraces: 120,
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
    expect(html).toContain("<strong>30</strong> recorded trace(s) in the last 7d (120 all-time)");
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

  test("homepage, trace detail, reports mediaEnv, and /about render and escape cleanly", () => {
    const html = homepageHtml({
      id: "tr42",
      secret: "sec42",
      traces: [],
      uaGroups: new Map(),
      uaFilter: "",
      totalTraces: 0,
      origin: "https://uatracer.com",
    });
    for (const expected of [
      'media="print" href="/r/tr42/sec42/print.css"',
      'ping="/r/tr42/sec42/ping"',
      "ua-tracer-mq-scheme",
      "ua-tracer-mq-contrast",
      "ua-tracer-mq-p3",
      "ua-tracer-supports-has",
      "ua-tracer-supports-anchor",
      "ua-tracer-supports-scroll",
      "ua-tracer-mq-never",
      "/r/tr42/sec42/pic.avif",
      "/r/tr42/sec42/pic.webp",
      "/r/tr42/sec42/dpr-2x.png 2x",
      'poster="/r/tr42/sec42/video-poster.png"',
      "/r/tr42/sec42/clip.mp4",
      "/r/tr42/sec42/captions.vtt",
      "/r/tr42/sec42/svg-img.png",
      "/r/tr42/sec42/redirect.png",
      'id="ua-agent-probe-form"',
      'toolname="submit_agent_probe"',
      'toolautosubmit="true"',
      "AGENT-ACK-tr42",
    ]) {
      expect(html).toContain(expected);
    }

    const detail = traceDetailHtml(
      {
        id: "tr42",
        ts: 1_700_000_000_000,
        ip: "198.51.100.1",
        ua: "Mozilla/5.0 Chrome/135.0.0.0",
        method: "GET",
        headers: { "sec-ch-ua-platform": '"<script>macOS</script>"' },
      },
      [
        {
          id: "tr42",
          kind: "css-dark",
          ts: 1_700_000_000_010,
          ip: "198.51.100.1",
          ua: "UA",
          method: "GET",
          headers: { "sec-ch-prefers-color-scheme": "dark" },
        },
        {
          id: "tr42",
          kind: "video-src",
          ts: 1_700_000_000_020,
          ip: "198.51.100.1",
          ua: "UA",
          method: "GET",
          headers: { range: "bytes=0-" },
        },
        {
          id: "tr42",
          kind: "agent-form",
          ts: 1_700_000_000_030,
          ip: "198.51.100.1",
          ua: "UA",
          method: "POST",
          headers: {
            "x-report-body": JSON.stringify({
              agent_name: "<img src=x>",
              agent_invoked: true,
              token_matched: true,
            }),
          },
        },
      ],
    );
    expect(detail).toContain("Client Hints (<code>Sec-CH-*</code>) received");
    expect(detail).toContain("&lt;script&gt;macOS&lt;/script&gt;");
    expect(detail).toContain("sec-ch-prefers-color-scheme");
    expect(detail).toContain("used Range header on video");
    expect(detail).toContain("SubmitEvent.agentInvoked");
    expect(detail).toContain("matched embedded AGENT-ACK token");
    expect(detail).not.toContain("<img src=x>");
    expect(detail).toContain("&lt;img src=x&gt;");

    const reportsWithMedia = reportsPageHtml({
      window: "7d",
      totalTraces: 5,
      matrix: [],
      spoofing: { bots: [], topSpoofingAsns: [] },
      series: [],
      network: { byProtocol: [], byTls: [], topAsns: [], topCountries: [] },
      securitySummary: { totalHits: 0, uniqueEvents: 0, byCategory: [], topPaths: [], topAsns: [] },
      mediaEnv: {
        totalTraces: 5,
        cssTraces: 4,
        colorScheme: { dark: 2, light: 2 },
        preferences: {
          reducedMotion: 1,
          contrastMore: 0,
          reducedTransparency: 0,
          forcedColors: 0,
          invertedColors: 0,
          reducedData: 0,
        },
        viewport: { narrow: 1, wide: 3, portrait: 1, landscape: 3 },
        pointer: { coarse: 1, fine: 3, hover: 3 },
        display: {
          gamutP3: 2,
          hdr: 1,
          scriptingEnabled: 4,
          scriptingNone: 0,
          standalone: 0,
        },
        cssEngine: {
          printCss: 4,
          importPrint: 0,
          printBg: 0,
          cssHas: 4,
          cssAnchor: 3,
          cssScrollTimeline: 3,
          mqTrap: 0,
        },
        imageFormats: { avif: 4, webp: 0, fallback: 0 },
        dpr: { dpr1x: 3, dpr2x: 1 },
        mediaAndProto: {
          videoPoster: 4,
          videoSrc: 4,
          videoTrack: 4,
          svgImg: 4,
          redirectFollow: 4,
          ws: 3,
          sse: 3,
          fetchLater: 2,
          pagehide: 3,
          ping: 1,
        },
        agentActuation: { harness: 2, webmcpApi: 1, webmcpTool: 1, agentForm: 1 },
        clientHints: {
          sampledTraces: 5,
          tracesWithAnyHint: 3,
          headerCounts: [{ header: "sec-ch-ua", count: 3 }],
          topPlatforms: [{ value: '"<evil>"', count: 3 }],
          topArchs: [],
          topFormFactors: [],
          topColorSchemes: [],
          topDprs: [],
          topMemories: [],
          topEcts: [],
        },
        byFamily: [
          {
            slug: "googlebot",
            label: "Googlebot",
            traces: 10,
            dark: 0,
            light: 0,
            narrow: 0,
            wide: 0,
            portrait: 0,
            landscape: 0,
            touch: 0,
            fine: 0,
            hover: 0,
            reducedMotion: 0,
            gamutP3: 0,
            hdr: 0,
            scriptingOn: 0,
            scriptingOff: 0,
            avif: 0,
            webp: 0,
            fallbackImg: 0,
            dpr1x: 0,
            dpr2x: 0,
            printCss: 0,
            printBg: 0,
            cssHas: 0,
            cssAnchor: 0,
            cssScrollTimeline: 0,
            mqTrap: 0,
            videoPoster: 0,
            videoSrc: 0,
            ws: 0,
            sse: 0,
            fetchLater: 0,
            pagehide: 0,
            ping: 0,
            harness: 0,
            webmcpApi: 0,
            webmcpTool: 0,
            agentForm: 0,
          },
          {
            slug: "chrome-desktop",
            label: "Chrome<XSS>",
            traces: 4,
            dark: 2,
            light: 2,
            narrow: 0,
            wide: 4,
            portrait: 0,
            landscape: 4,
            touch: 0,
            fine: 4,
            hover: 4,
            reducedMotion: 1,
            gamutP3: 2,
            hdr: 1,
            scriptingOn: 4,
            scriptingOff: 0,
            avif: 4,
            webp: 0,
            fallbackImg: 0,
            dpr1x: 3,
            dpr2x: 1,
            printCss: 4,
            printBg: 0,
            cssHas: 4,
            cssAnchor: 3,
            cssScrollTimeline: 3,
            mqTrap: 0,
            videoPoster: 4,
            videoSrc: 4,
            ws: 3,
            sse: 3,
            fetchLater: 2,
            pagehide: 3,
            ping: 1,
            harness: 2,
            webmcpApi: 1,
            webmcpTool: 1,
            agentForm: 1,
          },
        ],
      },
    });
    expect(reportsWithMedia).toContain(
      "CSS media queries, viewport, Client Hints &amp; agent actuation",
    );
    expect(reportsWithMedia).toContain("Chrome&lt;XSS&gt;");
    expect(reportsWithMedia).toContain("&quot;&lt;evil&gt;&quot;");
    expect(reportsWithMedia).not.toContain("<evil>");
    expect(reportsWithMedia).toContain('id="media-env" class="heavy-section-deferred me-section"');
    expect(reportsWithMedia).toContain('class="me-grid"');
    expect(reportsWithMedia).toContain('class="me-split-bar"');
    expect(reportsWithMedia).toContain('class="me-hints-body"');
    expect(reportsWithMedia).toContain('class="me-bar-list"');
    expect(reportsWithMedia).toContain('class="me-chip"');
    expect(reportsWithMedia).toContain("Breakdown by agent family");
    expect(reportsWithMedia).toContain('class="me-table"');
    expect(reportsWithMedia).toContain('class="me-quiet-row"');
    expect(reportsWithMedia).toContain('class="mono me-zero"');
    // Active rows sort before quiet all-zero rows
    expect(reportsWithMedia.indexOf("Chrome&lt;XSS&gt;")).toBeLessThan(
      reportsWithMedia.indexOf('class="me-quiet-row"'),
    );

    const about = aboutPageHtml();
    expect(about).toContain("Paul Kinlan");
    expect(about).toContain("chromestatus.com");
    expect(about).toContain("AI agents actually do");
    expect(about).toContain("How it works");
    expect(about).toContain('href="https://paul.kinlan.me"');
    expect(about).toContain('href="https://aifoc.us"');
    expect(about).toContain('href="https://github.com/PaulKinlan/ua-tracer"');
    expect(about).toContain('href="/about" class="is-active" aria-current="page"');
  });

  test("traceDetailHtml handles negative deltas/timings, outlier zoom, and capped SVG rows", () => {
    const trace: TraceRecord = {
      id: "wf-test",
      ts: 1_000_000,
      ip: "192.0.2.10",
      ua: "Mozilla/5.0 Chrome/157.0.0.0",
      method: "GET",
      headers: {},
    };
    const hits: HitRecord[] = [
      {
        id: "wf-test",
        kind: "homepage",
        ts: 1_000_000,
        ip: "192.0.2.10",
        ua: "UA",
        method: "GET",
        headers: {},
      },
      {
        id: "wf-test",
        kind: "css",
        ts: 999_995,
        ip: "192.0.2.10",
        ua: "UA",
        method: "GET",
        headers: {},
      },
      {
        id: "wf-test",
        kind: "js",
        ts: 1_000_200,
        ip: "192.0.2.10",
        ua: "UA",
        method: "GET",
        headers: {},
      },
      {
        id: "wf-test",
        kind: "js-delayed",
        ts: 1_001_500,
        ip: "192.0.2.10",
        ua: "UA",
        method: "GET",
        headers: {},
      },
      {
        id: "wf-test",
        kind: "pagehide",
        ts: 1_180_000,
        ip: "192.0.2.10",
        ua: "UA",
        method: "POST",
        headers: {},
      },
      {
        id: "wf-test",
        kind: "timing",
        ts: 1_000_800,
        ip: "192.0.2.10",
        ua: "UA",
        method: "POST",
        headers: {},
        timing: [
          {
            name: "https://example.test/worker.js",
            entryType: "resource",
            startTime: -4,
            duration: -2,
            initiatorType: "other",
          },
          {
            name: "https://example.test/style.css",
            entryType: "resource",
            startTime: 100,
            duration: 50,
            initiatorType: "link",
          },
        ],
      },
    ];
    const html = traceDetailHtml(trace, hits);
    expect(html).toContain("-5 ms");
    expect(html).not.toContain("+-");
    expect(html).not.toContain("-2ms");
    expect(html).toContain("margin-left:0px");
    expect(html).toContain(">0ms<");
    expect(html).toContain("+3m »");
    expect(html).toContain("Timeline scaled to initial load");
    expect(html).toContain("1 later hit(s) pinned to right edge");

    const manyHits: HitRecord[] = Array.from({ length: 165 }, (_, i) => ({
      id: "wf-test",
      kind: i === 0 ? ("homepage" as const) : ("css" as const),
      ts: 1_000_000 + i * 10,
      ip: "192.0.2.10",
      ua: "UA",
      method: "GET",
      headers: {},
    }));
    const cappedHtml = traceDetailHtml(trace, manyHits);
    expect(cappedHtml).toContain("Showing first 150 of 165 hits in chart.");
    const svgMatch = cappedHtml.match(/<svg[^>]*height="(\d+)"/);
    expect(Number(svgMatch?.[1] ?? 0)).toBe(26 + 150 * 20 + 10);
  });

  test("traceDetailHtml renders arrival-marker server timeline and TTFB/download navigation waterfall", () => {
    const trace: TraceRecord = {
      id: "wf-accurate",
      ts: 1_000_000,
      ip: "192.0.2.12",
      ua: "Mozilla/5.0 Chrome/160.0.0.0",
      method: "GET",
      headers: {},
    };
    const hits: HitRecord[] = [
      {
        id: "wf-accurate",
        kind: "homepage",
        ts: 1_000_000,
        ip: "192.0.2.12",
        ua: "UA",
        method: "GET",
        headers: {},
      },
      {
        id: "wf-accurate",
        kind: "css",
        ts: 1_000_268,
        ip: "192.0.2.12",
        ua: "UA",
        method: "GET",
        headers: {},
      },
      {
        id: "wf-accurate",
        kind: "timing",
        ts: 1_001_000,
        ip: "192.0.2.12",
        ua: "UA",
        method: "POST",
        headers: {},
        timing: [
          {
            name: "https://uatracer.com/",
            entryType: "navigation",
            startTime: 0,
            responseStart: 220,
            duration: 300,
            initiatorType: "document",
          },
          {
            name: "https://uatracer.com/r/wf-accurate/sec/style.css",
            entryType: "resource",
            startTime: 305,
            responseStart: 405,
            duration: 150,
            initiatorType: "link",
          },
        ],
      },
    ];
    const html = traceDetailHtml(trace, hits);
    // Server timeline renders axis ticks + arrival markers rather than full-width duration bars
    expect(html).toContain('width="8" height="12" rx="4"');
    expect(html).toContain("(server arrival)</title>");
    expect(html).toContain('stroke-dasharray="2 3"');
    // Client waterfall renders navigation document row, axis/track classes, and TTFB/download split
    expect(html).toContain("/ (HTML document)");
    expect(html).toContain('class="wf-axis"');
    expect(html).toContain('class="wf-track"');
    expect(html).toContain("linear-gradient(90deg,var(--bar-doc-wait) 73%,var(--bar-doc-dl) 73%)");
    expect(html).toContain("linear-gradient(90deg,var(--bar-wait) 67%,var(--bar-dl) 67%)");
    expect(html).toContain("waiting=220ms, download=80ms, total=300ms");
  });

  test("traceDetailHtml escapes tag-like badge/table labels and prevents waterfall truncation", () => {
    const trace: TraceRecord = {
      id: "esc-test",
      ts: 1_000_000,
      ip: "192.0.2.11",
      ua: "Mozilla/5.0 Chrome/157.0.0.0",
      method: "GET",
      headers: {},
    };
    const hits: HitRecord[] = [
      {
        id: "esc-test",
        kind: "pic-avif",
        ts: 1_000_050,
        ip: "192.0.2.11",
        ua: "UA",
        method: "GET",
        headers: {},
      },
      {
        id: "esc-test",
        kind: "video-poster",
        ts: 1_000_100,
        ip: "192.0.2.11",
        ua: "UA",
        method: "GET",
        headers: {},
      },
      {
        id: "esc-test",
        kind: "video-src",
        ts: 1_000_120,
        ip: "192.0.2.11",
        ua: "UA",
        method: "GET",
        headers: {},
      },
      {
        id: "esc-test",
        kind: "video-track",
        ts: 1_000_140,
        ip: "192.0.2.11",
        ua: "UA",
        method: "GET",
        headers: {},
      },
      {
        id: "esc-test",
        kind: "svg-img",
        ts: 1_000_160,
        ip: "192.0.2.11",
        ua: "UA",
        method: "GET",
        headers: {},
      },
      {
        id: "esc-test",
        kind: "ping",
        ts: 1_006_335,
        ip: "192.0.2.11",
        ua: "UA",
        method: "POST",
        headers: {},
      },
      {
        id: "esc-test",
        kind: "css-vp-narrow",
        ts: 1_000_180,
        ip: "192.0.2.11",
        ua: "UA",
        method: "GET",
        headers: {},
      },
    ];
    const html = traceDetailHtml(trace, hits);
    expect(html).toContain("&lt;picture&gt; AVIF");
    expect(html).toContain("&lt;video&gt; poster");
    expect(html).toContain("&lt;svg&gt; &lt;image&gt;");
    expect(html).toContain("sent &lt;a ping&gt; POST beacon");
    expect(html).toContain("&lt;video&gt; poster image");
    expect(html).toContain("&lt;a ping&gt; navigation beacon");
    expect(html).toContain("Viewport &le;600px");

    expect(html).not.toContain("<picture>");
    expect(html).not.toContain("<video>");
    expect(html).not.toContain("<svg> ");
    expect(html).not.toContain("<image>");
    expect(html).not.toContain("<a ping>");
    expect(html).not.toContain("beac</text>");

    expect(html).toContain('class="mono ts-cell"');
    expect(html).toContain(
      ".delta { color: var(--muted); font-variant-numeric: tabular-nums; white-space: nowrap; }",
    );
  });

  test("server timeline infers parent -> child delays for no-JS parsers and tolerates orphan hits", () => {
    const trace: TraceRecord = {
      id: "nojs-tree",
      ts: 2_000_000,
      ip: "198.51.100.77",
      ua: "SimpleParserBot/1.0",
      method: "GET",
      headers: {},
    };
    const hits: HitRecord[] = [
      {
        id: "nojs-tree",
        kind: "homepage",
        ts: 2_000_000,
        ip: "198.51.100.77",
        ua: "UA",
        method: "GET",
        headers: {},
      },
      {
        id: "nojs-tree",
        kind: "css",
        ts: 2_000_268,
        ip: "198.51.100.77",
        ua: "UA",
        method: "GET",
        headers: {},
      },
      {
        id: "nojs-tree",
        kind: "iframe",
        ts: 2_000_286,
        ip: "198.51.100.77",
        ua: "UA",
        method: "GET",
        headers: {},
      },
      {
        id: "nojs-tree",
        kind: "redirect",
        ts: 2_000_291,
        ip: "198.51.100.77",
        ua: "UA",
        method: "GET",
        headers: {},
      },
      {
        id: "nojs-tree",
        kind: "manifest",
        ts: 2_000_355,
        ip: "198.51.100.77",
        ua: "UA",
        method: "GET",
        headers: {},
      },
      {
        id: "nojs-tree",
        kind: "css-import",
        ts: 2_000_488,
        ip: "198.51.100.77",
        ua: "UA",
        method: "GET",
        headers: {},
      },
      {
        id: "nojs-tree",
        kind: "iframe-img",
        ts: 2_000_487,
        ip: "198.51.100.77",
        ua: "UA",
        method: "GET",
        headers: {},
      },
      {
        id: "nojs-tree",
        kind: "redirect-target",
        ts: 2_000_491,
        ip: "198.51.100.77",
        ua: "UA",
        method: "GET",
        headers: {},
      },
      {
        id: "nojs-tree",
        kind: "manifest-icon",
        ts: 2_000_505,
        ip: "198.51.100.77",
        ua: "UA",
        method: "GET",
        headers: {},
      },
      {
        id: "nojs-tree",
        kind: "css-bg",
        ts: 2_001_002,
        ip: "198.51.100.77",
        ua: "UA",
        method: "GET",
        headers: {},
      },
      // Orphan child whose parent ("worker") was never fetched
      {
        id: "nojs-tree",
        kind: "worker-ran",
        ts: 2_001_100,
        ip: "198.51.100.77",
        ua: "UA",
        method: "GET",
        headers: {},
      },
    ];
    const html = traceDetailHtml(trace, hits);

    // SVG dependency delta labels + anchor circles + tooltip parent notes
    expect(html).toContain("(+220ms ← CSS)");
    expect(html).toContain("(+201ms ← iframe)");
    expect(html).toContain("(+200ms ← 302)");
    expect(html).toContain("(+150ms ← manifest)");
    expect(html).toContain("(+734ms ← CSS)");
    expect(html).toContain("<circle ");
    expect(html).toContain("(server arrival; +220ms after CSS)</title>");

    // Table delta cells also include muted parent-relative deltas
    expect(html).toContain("+220ms ← CSS");
    expect(html).toContain("+201ms ← iframe");
    expect(html).toContain("+200ms ← 302");
    expect(html).toContain("+150ms ← manifest");

    // Orphan child renders safely without a parent link
    expect(html).not.toContain("← worker");
    expect(html).not.toContain("NaN");
  });

  test("parseGitCommit, createBuildInfo, pageShell, and homepageHtml render GitHub commit metadata and IA", () => {
    const sha = "A1B2C3D4e5f60718293a4b5c6d7e8f9012345678";
    expect(parseGitCommit(`  ${sha}  `)).toBe(sha.toLowerCase());
    expect(parseGitCommit("abc1234")).toBe("abc1234");
    expect(parseGitCommit("")).toBeNull();
    expect(parseGitCommit("short")).toBeNull();
    expect(parseGitCommit("xyz1234")).toBeNull();
    expect(parseGitCommit("https://evil.example/commit/abc1234")).toBeNull();
    expect(parseGitCommit("<script>")).toBeNull();

    const build = createBuildInfo({
      commit: sha,
      versionId: "11b0f7c3-8794-42ec-afbb-8aa908a7764e",
      timestamp: "2026-11-28T22:40:12.000Z",
    });
    expect(build.commit).toBe(sha.toLowerCase());
    expect(build.shortCommit).toBe("a1b2c3d");
    expect(build.commitUrl).toBe(
      `https://github.com/PaulKinlan/ua-tracer/commit/${sha.toLowerCase()}`,
    );

    const withBuild = pageShell("t", "<p>x</p>", "/", "", build);
    expect(withBuild).toContain('<a href="/api/health">health</a>');
    expect(withBuild).toContain('<p class="build-meta">');
    expect(withBuild).toContain(
      `<a href="https://github.com/PaulKinlan/ua-tracer/commit/${sha.toLowerCase()}" title="Git commit ${sha.toLowerCase()}"><code>a1b2c3d</code></a>`,
    );
    expect(withBuild).toContain("cf 11b0f7c3");
    expect(withBuild).toContain("2026-11-28 22:40 UTC");

    const noCommitBuild = createBuildInfo({ commit: "bad!<script>", versionId: "cf-12345678" });
    const withoutCommit = pageShell("t", "<p>x</p>", "/", "", noCommitBuild);
    expect(withoutCommit).not.toContain("/commit/");
    expect(withoutCommit).toContain("cf cf-12345");

    const bare = pageShell("t", "<p>x</p>", "/");
    expect(bare).toContain('<a href="/api/health">health</a>');
    expect(bare).not.toContain('<p class="build-meta">');

    const uaGroups = new Map<string, { count: number; jsRan: number }>([
      ["Mozilla/5.0 Chrome/135.0.0.0", { count: 10, jsRan: 8 }],
      ["GPTBot/1.0", { count: 4, jsRan: 0 }],
    ]);
    const home = homepageHtml({
      id: "home-ia-1",
      secret: "sec-1",
      origin: "https://uatracer.com",
      traces: [
        {
          id: "home-ia-1",
          ts: 1_700_000_000_000,
          ua: "GPTBot/1.0",
          ip: "20.15.133.1",
          assetCount: 1,
          jsRan: false,
          kinds: ["homepage"],
          verified: { bot: "GPTBot", status: "verified", note: "OpenAI CIDR" },
        },
      ],
      uaGroups,
      uaFilter: "",
      totalTraces: 14,
      build,
    });
    expect(home).toContain('class="hero-grid"');
    expect(home).toContain('class="kpi-grid"');
    expect(home).toContain('class="explore-grid"');
    expect(home).toContain("Recent homepage requests");
    expect(home).toContain("Top user agents");
    expect(home).toContain("Active probe instrumentation");
    expect(home).toContain(`https://github.com/PaulKinlan/ua-tracer/commit/${sha.toLowerCase()}`);
    expect(home).toContain("57%");
    expect(home).toContain("8 (80%)");
  });

  test("changesPageHtml and subscriptionResultPageHtml escape untrusted inputs and include Atom & subscription forms without inline JS", () => {
    const html = changesPageHtml({
      total: 1,
      filters: { family: "oai-searchbot" },
      warmingUpKinds: [
        {
          kind: "wasm-ran",
          label: "WebAssembly execution",
          category: "execution",
          major: true,
          breakthroughEligible: true,
          rareProbe: false,
          introducedAtMs: 1_700_000_000_000,
        },
      ],
      changes: [
        {
          id: "chg-1",
          detectedAt: 1_700_100_000_000,
          familySlug: "oai-searchbot",
          botName: "OAI<script>alert(1)</script>",
          kind: "js-ran",
          changeType: "breakthrough",
          severity: "major",
          baselineRate: 0,
          recentRate: 1,
          baselineCount: 0,
          baselineTotal: 10,
          recentCount: 4,
          recentTotal: 4,
          deltaPp: 100,
          windowDays: 14,
          baselineDays: 30,
          sampleTraceIds: ["tr-1"],
          summary: "Summary <img src=x>",
          dedupKey: "oai:js:1",
          notifiedAt: null,
        },
      ],
    });
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img src=x>");
    expect(html).toContain("OAI&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).toContain("Summary &lt;img src=x&gt;");
    expect(html).toContain('href="/changes.xml"');
    expect(html).toContain('action="/api/subscriptions"');
    expect(html).toContain("wasm-ran");
    expect(html).toContain("/trace/tr-1");

    const subHtml = subscriptionResultPageHtml({
      heading: "Webhook activated",
      message: "Saved",
      ok: true,
      subscriptionResult: {
        ok: true,
        statusCode: 201,
        signingSecret: "whsec_<escaped>",
        unsubscribeUrl: "https://uatracer.com/changes/unsubscribe/tok123",
        message: "Saved",
      },
    });
    expect(subHtml).toContain("whsec_&lt;escaped&gt;");
    expect(subHtml).toContain("/changes/unsubscribe/tok123");
  });

  test("footer includes Web Platform Observatory Spine links and /reports links to drift watchlist", () => {
    const html = aboutPageHtml();
    expect(html).toContain('href="/drift.xml"');
    for (const [label, href] of [
      ["ChromeStatusLite", "https://chromestatuslite.com"],
      ["Time to Stable", "https://timetostable.com"],
      ["iwanttouse.com", "https://iwanttouse.com"],
      ["gendn", "https://gendn.dev"],
      ["Chrome Platform Showcase", "https://chrome-platform-showcase.com"],
    ]) {
      expect(html).toContain(`href="${href}"`);
      expect(html).toContain(label);
    }

    const repHtml = reportsPageHtml({
      matrix: [],
      spoofing: { bots: [], topSpoofingAsns: [] },
      series: [],
      network: { byProtocol: [], byTls: [], topCountries: [], topAsns: [] },
      securitySummary: { totalHits: 0, uniqueEvents: 0, byCategory: [], topPaths: [], topAsns: [] },
      cohorts: [],
      asnBreakdown: [],
      totalTraces: 0,
      window: "30d",
      groupBy: "family",
      filter: "all",
      hideEmpty: false,
    });
    expect(repHtml).toContain('href="/api/drift"');
    expect(repHtml).toContain('href="/drift.xml"');
  });

  test("pending settle state renders collecting/this-visit vs no-JS and emits 600x315 social meta tags", () => {
    const now = Date.now();
    const baseRec = {
      ua: "Mozilla/5.0 Test",
      ip: "198.51.100.1",
      assetCount: 2,
      jsRan: false,
      kinds: ["css", "img"] as AssetKind[],
      verified: null,
    };
    const traces: TraceStats[] = [
      { ...baseRec, id: "cur-1", ts: now - 1000 },
      { ...baseRec, id: "fresh-2", ts: now - Math.floor(PENDING_SETTLE_MS / 2) },
      { ...baseRec, id: "old-3", ts: now - PENDING_SETTLE_MS - 5_000 },
    ];
    const home = homepageHtml({
      id: "cur-1",
      origin: "https://uatracer.com",
      secret: "sec-1",
      traces,
      uaGroups: new Map(),
      uaFilter: "",
      totalTraces: 3,
    });
    expect(home).toContain("this visit");
    expect(home).toContain("collecting…");
    expect(home).toContain("no JS");
    expect(home).toContain('<meta property="og:image:type" content="image/png">');
    expect(home).toContain('<meta property="og:image:width" content="600">');
    expect(home).toContain('<meta property="og:image:height" content="315">');
    expect(home).toContain('<meta name="twitter:image:alt"');
    expect(home).toContain('href="/realtime"');

    const pageTraces: TraceStats[] = [
      { ...baseRec, id: "fresh-only", ts: now - 2_000 },
      { ...baseRec, id: "settled-only", ts: now - PENDING_SETTLE_MS - 1_000 },
    ];
    const tracesHtml = tracesPageHtml({
      traces: pageTraces,
      allTraces: pageTraces,
      uaEntries: [],
      uaFilter: "",
      pathFilter: "",
      jsOnly: false,
      totalTraces: 2,
      uaPage: 0,
      reqPage: 0,
      probes: [],
      pathEntries: [],
    });
    expect(tracesHtml).toContain("collecting…");
    expect(tracesHtml).toContain("no JS");

    const freshDetail = traceDetailHtml(
      {
        id: "fresh-d",
        secret: "sec",
        ts: now - 1_000,
        ua: baseRec.ua,
        ip: baseRec.ip,
        method: "GET",
        headers: {},
      },
      [],
    );
    expect(freshDetail).toContain("⏳ JS pending…");
    expect(freshDetail).toContain("Probes may still be arriving");

    const settledDetail = traceDetailHtml(
      {
        id: "old-d",
        secret: "sec",
        ts: now - PENDING_SETTLE_MS - 5_000,
        ua: baseRec.ua,
        ip: baseRec.ip,
        method: "GET",
        headers: {},
      },
      [],
    );
    expect(settledDetail).toContain('<span class="badge no pill">No JS</span>');
  });

  test("realtime helpers, XSS escaping, zero inline script, and REALTIME_CLIENT_JS syntax", () => {
    expect(classifyRealtimeTier(1, false, ["css"])).toBe("assets");
    expect(classifyRealtimeTier(2, true, ["css", "js-ran"])).toBe("js");
    expect(classifyRealtimeTier(3, true, ["css", "js-ran", "wasm-ran"])).toBe("deep");
    expect(classifyRealtimeTier(0, false, [])).toBe("html");

    expect(
      classifyRealtimeGroup(
        { slug: "googlebot", label: "Googlebot", category: "verified-crawler" },
        "verified",
        false,
      ),
    ).toBe("verified-bot");
    expect(
      classifyRealtimeGroup(
        { slug: "gptbot", label: "GPTBot", category: "ai-bot" },
        "verified",
        false,
      ),
    ).toBe("ai-bot");
    expect(
      classifyRealtimeGroup(
        { slug: "googlebot", label: "Googlebot", category: "verified-crawler" },
        "unverified",
        false,
      ),
    ).toBe("spoofed");
    expect(
      classifyRealtimeGroup({ slug: "chrome", label: "Chrome", category: "browser" }, null, false),
    ).toBe("browser");

    const now = 1_700_000_000_000;
    const emptySnap: RealtimeSnapshot = {
      serverTs: now,
      windowLimit: 60,
      summary: summarizeRealtime([], now),
      traces: [],
      probes: [],
      securityProbes: [],
    };
    const emptyHtml = realtimePageHtml(emptySnap);
    expect(emptyHtml).toContain("Realtime Crawl Observatory");
    expect(emptyHtml).not.toContain("<script>");

    const xssTraces: RealtimeSnapshot["traces"] = [
      {
        id: "t-xss",
        ts: now - 500,
        ua: "BadBot<script>alert(1)</script>/1.0",
        headline: "BadBot<script>alert(1)</script>/1.0",
        familySlug: "other",
        familyLabel: "Other",
        category: "other",
        group: "other",
        tier: "deep",
        assetCount: 4,
        jsRan: true,
        kinds: ["css", "js-ran", "wasm-ran"],
        verifiedStatus: "unverified",
        botName: "Googlebot",
        wbaVerified: false,
        wbaAgent: null,
        anomalyFlags: [],
        country: "US",
        colo: "LHR",
        asn: 12345,
        asOrg: "<img src=x onerror=alert(1)>Org",
        httpProtocol: "HTTP/2",
        tlsVersion: "TLSv1.3",
        rttMs: 24,
      },
    ];
    const richHtml = realtimePageHtml({
      serverTs: now,
      windowLimit: 60,
      summary: summarizeRealtime(xssTraces, now),
      traces: xssTraces,
      probes: [],
      securityProbes: [],
    });
    expect(richHtml).not.toContain("<script>alert(1)</script>");
    expect(richHtml).not.toContain("<img src=x onerror=alert(1)>");
    expect(richHtml).toContain('src="/static/realtime.js');
    // Must compile with zero JS syntax errors.
    expect(() => new Function(REALTIME_CLIENT_JS)).not.toThrow();
  });
});
