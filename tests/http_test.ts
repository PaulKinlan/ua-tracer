// HTTP contract tests against the Worker entrypoint (`handler` + `default.fetch`)
// backed by hermetic in-memory SQLite D1.

import { beforeEach, describe, expect, test } from "vitest";
import worker, {
  boundTiming,
  edgeCacheKeyUrl,
  type HitRecord,
  handler,
  MAX_PROBE_BODY_BYTES,
  MAX_TIMING_ENTRIES,
  readBoundedBody,
  TRACE_MINT_LIMIT,
  type TraceRecord,
} from "../server.ts";
import {
  EVIDENCE_KEYS,
  getTrace,
  getTraceStats,
  listHits,
  recentProbes,
  redactTestLinkParam,
  seedTrace,
} from "../storage.ts";
import { disallowedAssetBase, PROBE_KIND_BY_ASSET, PROBE_KINDS } from "../probes.ts";
import {
  clearDb,
  connInfo,
  countTable,
  req,
  seedBotRanges,
  testDb,
  testEnv,
  traceBaseFromHtml,
  traceIdFromSetCookie,
  withClosedDb,
} from "./testenv.ts";

const UA = "TestAgent/1.0";
const IP = "203.0.113.7";
const GOOGLE_IP = "66.249.66.1";
const SPOOFED_IP = "198.51.100.99";
const SPOOF_CHAIN = `${GOOGLE_IP}, ${SPOOFED_IP}, 10.0.0.1`;
const GOOGLEBOT_UA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
const GOOGLE_RANGES = { Googlebot: ["66.249.64.0/19", "2001:4860:4801::/48"] };

async function mint(ua = UA, ip = IP, claimedIps: string | null = SPOOFED_IP) {
  const headers: Record<string, string> = { "user-agent": ua };
  if (claimedIps !== null) headers["x-forwarded-for"] = claimedIps;
  const res = await handler(req("/", { headers }), testEnv(), connInfo(ip));
  const html = await res.text();
  return { res, html, ...traceBaseFromHtml(html) };
}

describe("http", () => {
  beforeEach(async () => {
    await clearDb();
  });

  test("trace minting on / is rate limited per address and fails open", async () => {
    const seen: string[] = [];
    let allow = 2;
    const limiter = {
      limit: ({ key }: { key: string }) => {
        seen.push(key);
        return Promise.resolve({ success: allow-- > 0 });
      },
    } as unknown as RateLimit;
    const env = testEnv({ TRACE_RATE_LIMITER: limiter });
    const visit = () => handler(req("/", { headers: { "user-agent": UA } }), env, connInfo(IP));
    expect((await visit()).status).toBe(200);
    expect((await visit()).status).toBe(200);
    const limited = await visit();
    expect(limited.status).toBe(429);
    expect(limited.headers.get("retry-after")).toBe(String(TRACE_MINT_LIMIT.periodSec));
    expect(limited.headers.get("cache-control")).toContain("no-store");
    expect(await countTable("traces")).toBe(2);
    expect(seen).toEqual([`mint:${IP}`, `mint:${IP}`, `mint:${IP}`]);

    const broken = {
      limit: () => Promise.reject(new Error("limiter down")),
    } as unknown as RateLimit;
    const open = await handler(
      req("/", { headers: { "user-agent": UA } }),
      testEnv({ TRACE_RATE_LIMITER: broken }),
      connInfo(IP),
    );
    expect(open.status).toBe(200);
    expect(await countTable("traces")).toBe(3);
  });

  test("GET / mints a trace, gates the probe base with a secret, sets cookie & Accept-CH", async () => {
    const { res, html, id, secret } = await mint();
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("text/html; charset=utf-8");
    expect(html).toContain(`/r/${id}/${secret}/style.css`);
    expect(traceIdFromSetCookie(res)).toBe(id);
    expect(res.headers.get("accept-ch")).toContain("Sec-CH-UA");
    expect(res.headers.get("content-security-policy")).toContain("'wasm-unsafe-eval'");
    expect(res.headers.get("content-security-policy-report-only")).toContain(
      `/r/${id}/${secret}/csp-report`,
    );
    expect(res.headers.get("reporting-endpoints")).toContain(`/r/${id}/${secret}/report`);

    const trace = (await getTrace(testDb(), id))!;
    expect(trace.secret).toBe(secret);
    expect(trace.ua).toBe(UA);
    expect(trace.ip).toBe(IP);
    expect(trace.ipSource).toBe("peer");
    const root = await listHits(testDb(), id);
    expect(root.length).toBe(1);
    expect(root[0].kind).toBe("homepage");
  });

  test("default Worker fetch reads CF-Connecting-IP and request.cf metadata", async () => {
    await seedBotRanges(GOOGLE_RANGES);
    const cfReq = req("/", {
      headers: {
        "user-agent": GOOGLEBOT_UA,
        "cf-connecting-ip": GOOGLE_IP,
        "x-forwarded-for": SPOOFED_IP,
      },
    });
    (cfReq as Request & { cf?: Record<string, unknown> }).cf = {
      asn: 15169,
      asOrganization: "Google LLC",
      country: "US",
      colo: "IAD",
      httpProtocol: "HTTP/2",
      tlsVersion: "TLSv1.3",
      tlsCipher: "AEAD-AES128-GCM-SHA256",
      clientTcpRtt: 8,
    };
    const pending: Promise<unknown>[] = [];
    const execCtx = {
      waitUntil: (p: Promise<unknown>) => pending.push(p),
      passThroughOnException() {},
    } as unknown as ExecutionContext;
    const res = await worker.fetch(cfReq, testEnv(), execCtx);
    expect(res.status).toBe(200);
    const { id } = traceBaseFromHtml(await res.text());
    // The homepage hit is written after the response, through waitUntil; the trace is not.
    expect(pending.length).toBe(1);
    await Promise.all(pending);
    expect(
      (
        await testDb()
          .prepare("SELECT COUNT(*) AS n FROM hits WHERE trace_id = ?")
          .bind(id)
          .first<{ n: number }>()
      )?.n,
    ).toBe(1);
    const stored = (await getTrace(testDb(), id))!;
    expect(stored.ip).toBe(GOOGLE_IP);
    expect(stored.ipSource).toBe("peer");
    expect(stored.verified?.status).toBe("verified");
    expect(stored.cf?.asn).toBe(15169);
    expect(stored.cf?.colo).toBe("IAD");
    expect(stored.cf?.rttMs).toBe(8);
  });

  test("a spoofed x-forwarded-for cannot turn a claimed bot into a verified one", async () => {
    await seedBotRanges(GOOGLE_RANGES);
    const { html, id } = await mint(GOOGLEBOT_UA, IP);
    const trace = (await getTrace(testDb(), id))!;
    expect(trace.ip).toBe(IP);
    expect(trace.verified?.status).toBe("unverified");
    expect(html).not.toContain("✓ Googlebot");
    expect(html).toContain("fake Googlebot");

    const detail = await (await handler(req(`/trace/${id}`), testEnv(), connInfo(IP))).text();
    expect(detail).not.toContain("✓ verified");
  });

  test("a fabricated leftmost hop in an x-forwarded-for chain is not evidence either", async () => {
    await seedBotRanges(GOOGLE_RANGES);
    const { html, id } = await mint(GOOGLEBOT_UA, IP, SPOOF_CHAIN);
    const trace = (await getTrace(testDb(), id))!;
    expect(trace.ip).toBe(IP);
    expect(trace.verified?.status).toBe("unverified");
    expect(html).not.toContain("✓ Googlebot");
  });

  test("with no connection metadata a claimed bot is unverifiable, not a spoof", async () => {
    await seedBotRanges(GOOGLE_RANGES);
    const res = await handler(
      req("/", { headers: { "user-agent": GOOGLEBOT_UA, "x-forwarded-for": SPOOF_CHAIN } }),
      testEnv(),
    );
    const html = await res.text();
    const id = traceIdFromSetCookie(res)!;
    const trace = (await getTrace(testDb(), id))!;
    expect(trace.ipSource).toBe("claimed");
    expect(trace.verified?.bot).toBe("Googlebot");
    expect(trace.verified?.status).toBe("unverifiable");
    expect(html).not.toContain("✓ Googlebot");
    expect(html).not.toContain("fake Googlebot");
  });

  test("a peer inside the published range verifies with no header at all", async () => {
    await seedBotRanges(GOOGLE_RANGES);
    const { html, id } = await mint(GOOGLEBOT_UA, GOOGLE_IP, null);
    const trace = (await getTrace(testDb(), id))!;
    expect(trace.ip).toBe(GOOGLE_IP);
    expect(trace.verified?.status).toBe("verified");
    expect(html).toContain("✓ Googlebot");
  });

  test("the homepage links direct assets (including lazy.png) and no nested-only probe", async () => {
    const { html, id, secret } = await mint();
    const base = `/r/${id}/${secret}`;
    for (const direct of [
      "style.css",
      "main.js",
      "module.js",
      "photo.png",
      "lazy.png",
      "font.woff2",
      "favicon.ico",
      "apple-touch-icon.png",
      "manifest.json",
      "preload.png",
      "prefetch.png",
      "og-image.png",
      "twitter-image.png",
      "iframe",
    ]) {
      expect(html).toContain(`${base}/${direct}`);
    }
    for (const layered of [
      "css-bg.png",
      "css-font.woff2",
      "import.css",
      "js-ran.gif",
      "fetch-ran.json",
      "wasm-ran.gif",
      "worker.js",
      "worker-ran.gif",
      "manifest-icon.png",
      "iframe-img.png",
      "js-link.html",
      "wasm-link.html",
    ]) {
      expect(html).not.toContain(`${base}/${layered}`);
    }
  });

  test("the stylesheet, scripts, worker, and manifest carry the nested secret probes", async () => {
    const { id, secret } = await mint();
    const base = `/r/${id}/${secret}`;

    const css = await handler(req(`${base}/style.css`), testEnv());
    expect(css.status).toBe(200);
    const cssText = await css.text();
    for (const ref of ["css-bg.png", "css-font.woff2", "import.css"]) {
      expect(cssText).toContain(`${base}/${ref}`);
    }

    const js = await handler(req(`${base}/main.js`), testEnv());
    const jsText = await js.text();
    for (const ref of [
      "js-ran.gif",
      "fetch-ran.json",
      "wasm-ran.gif",
      "worker.js",
      "js-link.html",
      "wasm-link.html",
    ]) {
      expect(jsText).toContain(`${base}/${ref}`);
    }

    const w = await handler(req(`${base}/worker.js`), testEnv());
    expect(w.status).toBe(200);
    expect(await w.text()).toContain(`${base}/worker-ran.gif`);

    const f = await handler(req(`${base}/fetch-ran.json`), testEnv());
    expect(f.status).toBe(200);
    expect(await f.json()).toEqual({ ok: true, id });

    const manifest = await handler(req(`${base}/manifest.json`), testEnv());
    const manifestBody = await manifest.text();
    expect(manifestBody).toContain(`${base}/manifest-icon.png`);
    JSON.parse(manifestBody);
  });

  test("sub-request cookie persistence sets cookieSent without exposing raw cookie value", async () => {
    const { id, secret } = await mint();
    await handler(
      req(`/r/${id}/${secret}/style.css`, {
        headers: { cookie: `ua-tracer-trace=${id}; other=super-secret-value` },
      }),
      testEnv(),
      connInfo(IP),
    );
    await handler(req(`/r/${id}/${secret}/photo.png`), testEnv(), connInfo(IP));

    const hits = await listHits(testDb(), id);
    const cssHit = hits.find((h) => h.kind === "css")!;
    const imgHit = hits.find((h) => h.kind === "img")!;
    expect(cssHit.cookieSent).toBe(true);
    expect(cssHit.headers.cookie).toBe("[redacted]");
    expect(JSON.stringify(cssHit)).not.toContain("super-secret-value");
    expect(imgHit.cookieSent).toBeUndefined();
  });

  test("repeating GET / with an existing trace cookie mints a fresh isolated trace", async () => {
    const first = await mint();
    const second = await handler(
      req("/", { headers: { "user-agent": UA, cookie: `ua-tracer-trace=${first.id}` } }),
      testEnv(),
      connInfo(IP),
    );
    const secondHtml = await second.text();
    const secondTrace = traceBaseFromHtml(secondHtml);
    expect(secondTrace.id).not.toBe(first.id);
    expect(secondTrace.secret).not.toBe(first.secret);
    expect(traceIdFromSetCookie(second)).toBe(secondTrace.id);
    expect(await countTable("traces")).toBe(2);

    const firstHits = await listHits(testDb(), first.id);
    const secondHitsBeforeAsset = await listHits(testDb(), secondTrace.id);
    expect(firstHits.filter((h) => h.kind === "homepage").length).toBe(1);
    expect(secondHitsBeforeAsset.filter((h) => h.kind === "homepage").length).toBe(1);

    const assetRes = await handler(
      req(`/r/${secondTrace.id}/${secondTrace.secret}/style.css`, {
        headers: { cookie: `ua-tracer-trace=${secondTrace.id}` },
      }),
      testEnv(),
      connInfo(IP),
    );
    expect(assetRes.status).toBe(200);
    await assetRes.text();

    expect((await listHits(testDb(), first.id)).length).toBe(1);
    const secondHits = await listHits(testDb(), secondTrace.id);
    expect(secondHits.length).toBe(2);
    expect(secondHits.find((h) => h.kind === "css")?.cookieSent).toBe(true);
  });

  test("GET /traces is read-only and lists what exists", async () => {
    const { id } = await mint();
    const before = await countTable("traces");
    const res = await handler(req("/traces"), testEnv());
    expect(res.status).toBe(200);
    expect(await res.text()).toContain(id);
    expect(await countTable("traces")).toBe(before);
    const slash = await handler(req("/traces/"), testEnv());
    expect(slash.status).toBe(200);
    await slash.text();
    expect(await countTable("traces")).toBe(before);
  });

  test("an asset hit is logged with its kind and folded into trace stats", async () => {
    const { id, secret } = await mint();
    const res = await handler(req(`/r/${id}/${secret}/js-ran.gif`), testEnv());
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("image/gif");
    expect((await res.arrayBuffer()).byteLength).toBeGreaterThan(0);

    expect((await listHits(testDb(), id)).length).toBe(2);
    const s = await getTraceStats(testDb(), id);
    expect(s?.assetCount).toBe(1);
    expect(s?.jsRan).toBe(true);
    expect(s?.kinds).toContain("js-ran");
  });

  test("wrong or absent secrets and crafted segments 404 without logging", async () => {
    const { id } = await mint();
    const before = (await listHits(testDb(), id)).length;

    for (const path of [`/r/${id}/deadbeef/style.css`, `/r/${id}/style.css`]) {
      const res = await handler(req(path), testEnv());
      expect(res.status).toBe(404);
    }
    const crafted = await handler(req("/r/test%22)%7Dbody%7Bcolor:red%7D/style.css"), testEnv());
    expect(crafted.status).toBe(404);
    expect(await crafted.text()).not.toContain("body{color:red}");

    for (const path of [`/r/${"a".repeat(65)}/style.css`, `/r/${id}/deadbeef*/style.css`]) {
      expect((await handler(req(path), testEnv())).status).toBe(404);
    }

    // Legacy secretless trace accepts /r/{id}/asset but rejects crafted secret segment.
    await seedTrace(
      testDb(),
      { id: "legacyid", ts: Date.now(), ua: UA, ip: IP, method: "GET", headers: {} },
      { id: "legacyid", ts: Date.now(), ua: UA, ip: IP, assetCount: 0, jsRan: false, kinds: [] },
    );
    const legacyCrafted = await handler(req("/r/legacyid/%22%3B/style.css"), testEnv());
    expect(legacyCrafted.status).toBe(404);
    expect((await listHits(testDb(), id)).length).toBe(before);

    const legacyOk = await handler(req("/r/legacyid/style.css"), testEnv());
    expect(legacyOk.status).toBe(200);
    expect(await legacyOk.text()).toContain("/r/legacyid/import.css");
    expect((await listHits(testDb(), "legacyid")).length).toBe(1);

    const maxId = "a".repeat(64);
    const maxOk = await handler(req(`/r/${maxId}/style.css`), testEnv());
    expect(maxOk.status).toBe(200);
    expect(await maxOk.text()).toContain(`/r/${maxId}/import.css`);
  });

  test("unknown trace probes serve assets without persisting orphan hits", async () => {
    const id = "missingtrace";
    for (const path of [
      `/r/${id}/style.css`,
      `/r/${id}/fake-secret/style.css`,
      `/r/${id}/fake-secret/timing`,
    ]) {
      const isTiming = path.endsWith("/timing");
      const res = await handler(
        req(
          path,
          isTiming
            ? {
                method: "POST",
                body: JSON.stringify({
                  entries: [{ name: "orphan.css", startTime: 1, duration: 2 }],
                }),
              }
            : {},
        ),
        testEnv(),
      );
      expect(res.status).toBe(200);
      await res.text();
    }
    expect(await countTable("hits")).toBe(0);
  });

  test("unknown asset 404s even with a valid secret", async () => {
    const { id, secret } = await mint();
    expect((await handler(req(`/r/${id}/${secret}/not-an-asset`), testEnv())).status).toBe(404);
  });

  test("every response applies security headers without altering route caching; HEAD has no body", async () => {
    const { id, secret } = await mint();
    const paths = [
      ["/trace/missing-security-test", 404, "text/html; charset=utf-8"],
      [`/r/${id}/${secret}/not-an-asset`, 404, "text/plain;charset=UTF-8"],
      ["/missing-security-test", 404, "text/plain;charset=UTF-8"],
      ["/api/health", 200, "application/json"],
      ["/health", 200, "application/json"],
      ["/healthz", 200, "application/json"],
      ["/favicon.ico", 200, "image/x-icon"],
      ["/static/trace-live.js", 200, "text/javascript; charset=utf-8"],
    ] as const;

    for (const [path, status, ct] of paths) {
      const g = await handler(req(path), testEnv());
      const h = await handler(req(path, { method: "HEAD" }), testEnv());
      expect(g.status).toBe(status);
      expect(h.status).toBe(status);
      expect(g.headers.get("content-type")).toBe(ct);
      expect(g.headers.get("x-content-type-options")).toBe("nosniff");
      expect(h.headers.get("content-security-policy")).toBe(
        g.headers.get("content-security-policy"),
      );
      expect(await h.text()).toBe("");
      await g.body?.cancel();
    }

    const fav = await handler(req("/favicon.ico"), testEnv());
    expect(fav.headers.get("cache-control")).toBe("max-age=86400");
    await fav.body?.cancel();
  });

  test("a route-level throw returns 500 carrying the full security baseline", async () => {
    await withClosedDb(async (closedDb) => {
      for (const method of ["GET", "HEAD"] as const) {
        const res = await handler(req("/", { method }), testEnv({ DB: closedDb }), connInfo(IP));
        expect(res.status).toBe(500);
        expect(res.headers.get("x-content-type-options")).toBe("nosniff");
        expect(res.headers.get("content-security-policy")).toContain("default-src 'self'");
        if (method === "HEAD") expect(await res.text()).toBe("");
        else await res.body?.cancel();
      }
    });
  });

  test("*.workers.dev and legacy *.deno.net deploy hosts 301 to uatracer.com, /api/health exempt", async () => {
    for (const deployHost of ["ua-tracer.workers.dev", "ua-tracer.deno.net"]) {
      const res = await handler(req("/traces?ua=x", { host: deployHost }), testEnv());
      expect(res.status).toBe(301);
      expect(res.headers.get("location")).toBe("https://uatracer.com/traces?ua=x");
      await res.text();

      for (const healthPath of ["/api/health", "/health", "/healthz"]) {
        const health = await handler(req(healthPath, { host: deployHost }), testEnv());
        expect(health.status, healthPath).toBe(200);
        const body = (await health.json()) as { ok: boolean; ts: number };
        expect(body.ok).toBe(true);
      }
    }
  });

  test("unsolicited well-known paths and sitemap.xml are served and logged as probes", async () => {
    const robots = await handler(req("/robots.txt"), testEnv());
    expect(robots.status).toBe(200);
    expect(await robots.text()).toContain("Sitemap: https://uatracer.com/sitemap.xml");
    await (await handler(req("/.well-known/ai.txt"), testEnv())).text();
    await (await handler(req("/favicon.ico"), testEnv())).arrayBuffer();

    const probes = await recentProbes(testDb(), 20);
    const paths = probes.map((p) => p.path);
    expect(paths).toContain("/robots.txt");
    expect(paths).toContain("/.well-known/ai.txt");
    expect(paths).toContain("/favicon.ico");
    expect(await countTable("traces")).toBe(0);

    const xml = await (await handler(req("/sitemap.xml"), testEnv())).text();
    expect(xml).toContain("<loc>https://uatracer.com/</loc>");
    expect(xml).toContain("<loc>https://uatracer.com/traces</loc>");
    expect(xml).toContain("<loc>https://uatracer.com/reports</loc>");
  });

  test("oversized /trace/{id} and ?ua= stay safe (404 / empty 200)", async () => {
    await mint("MismatchBot/3.3");
    const bigTrace = await handler(req(`/trace/${"A".repeat(3000)}`), testEnv());
    expect(bigTrace.status).toBe(404);
    expect(await bigTrace.text()).toContain("Trace not found");

    const oversized = encodeURIComponent("A".repeat(3000));
    const tracesHtml = await (await handler(req(`/traces?ua=${oversized}`), testEnv())).text();
    expect(tracesHtml).toContain("No homepage requests match");
    expect(tracesHtml).not.toContain("MismatchBot/3.3");

    const homeHtml = await (await handler(req(`/?ua=${oversized}`), testEnv())).text();
    expect(homeHtml).toContain("No homepage requests match user-agent filter");
  });

  test("method contract: 405 & OPTIONS 204 with Allow across all routes without minting hits", async () => {
    const { id, secret } = await mint();
    const tracesBefore = await countTable("traces");
    const hitsBefore = (await listHits(testDb(), id)).length;
    const read = "GET, HEAD, OPTIONS";
    const probe = "GET, HEAD, POST, OPTIONS";

    const disallowed: Array<[string, string, string]> = [
      ["/", "POST", read],
      [`/trace/${id}`, "POST", read],
      ["/reports", "POST", read],
      ["/changes", "POST", read],
      ["/changes.xml", "POST", read],
      ["/drift.xml", "POST", read],
      ["/api/drift", "DELETE", read],
      ["/robots-scorecard", "POST", read],
      ["/api/robots-scorecard", "DELETE", read],
      ["/capabilities", "POST", read],
      ["/api/capabilities", "DELETE", read],
      ["/realtime", "POST", read],
      ["/realtime/", "POST", read],
      ["/api/realtime", "DELETE", read],
      ["/static/realtime.js", "DELETE", read],
      ["/links", "POST", read],
      ["/api/test-links", "GET", "POST, OPTIONS"],
      ["/links/abcdefghijklmnopqrstuvwx", "POST", read],
      ["/api/changes", "DELETE", read],
      ["/api/subscriptions", "GET", "POST, OPTIONS"],
      ["/changes/confirm/token1234567890123", "POST", read],
      ["/changes/unsubscribe/token1234567890123", "PUT", probe],
      ["/static/trace-live.js", "DELETE", read],
      ["/api/traces", "POST", read],
      [`/api/trace/${id}`, "PUT", read],
      ["/api/stats", "DELETE", read],
      ["/api/security-probes", "POST", read],
      ["/robots.txt", "DELETE", read],
      [`/r/${id}/${secret}/main.js`, "PUT", probe],
    ];
    for (const [path, method, allow] of disallowed) {
      const res = await handler(req(path, { method }), testEnv());
      expect(res.status, `${method} ${path}`).toBe(405);
      expect(res.headers.get("allow")).toBe(allow);
      expect(await res.text()).toBe("");
    }

    const optRoutes: Array<[string, string]> = [
      ["/", read],
      ["/traces", read],
      ["/traces/", read],
      ["/reports", read],
      ["/changes", read],
      ["/changes.xml", read],
      ["/drift.xml", read],
      ["/api/drift", read],
      ["/api/changes", read],
      ["/api/subscriptions", "POST, OPTIONS"],
      ["/changes/unsubscribe/token1234567890123", probe],
      ["/static/trace-live.js", read],
      ["/static/realtime.js", read],
      ["/realtime", read],
      ["/realtime/", read],
      ["/api/realtime", read],
      ["/api/traces", read],
      [`/api/trace/${id}`, read],
      ["/api/stats", read],
      ["/api/security-probes", read],
      [`/trace/${id}`, read],
      ["/sitemap.xml", read],
      ["/robots.txt", read],
      ["/.well-known/security.txt", read],
      [`/r/${id}/${secret}/main.js`, probe],
      [`/r/${id}/main.js`, probe],
    ];
    for (const [path, allow] of optRoutes) {
      const res = await handler(req(path, { method: "OPTIONS" }), testEnv());
      expect(res.status, `OPTIONS ${path}`).toBe(204);
      expect(res.headers.get("allow")).toBe(allow);
      expect(await res.text()).toBe("");
    }

    const unknownOpt = await handler(req("/no-such-route", { method: "OPTIONS" }), testEnv());
    expect(unknownOpt.status).toBe(404);
    expect(unknownOpt.headers.get("allow")).toBeNull();

    expect(await countTable("traces")).toBe(tracesBefore);
    expect((await listHits(testDb(), id)).length).toBe(hitsBefore);
  });

  test("CSP/Reporting reports, credential redaction, hostile headers, and timing bounds", async () => {
    const { id, secret } = await mint();
    for (const [asset, payload] of [
      ["csp-report", "securitypolicyviolation"],
      ["report", "ReportingObserver"],
    ] as const) {
      const res = await handler(
        req(`/r/${id}/${secret}/${asset}`, {
          method: "POST",
          body: JSON.stringify({ source: payload }),
        }),
        testEnv(),
      );
      expect(res.status).toBe(204);
    }

    // Forged synthetic headers are ignored on POST.
    await handler(
      req(`/r/${id}/${secret}/csp-report`, {
        method: "POST",
        headers: {
          "x-report-body": '{"source":"forged"}',
          "x-timing-truncated": "forged",
          "x-safe-diagnostic": "preserved",
        },
      }),
      testEnv(),
    );
    const hits = await listHits(testDb(), id);
    const emptyReport = hits.filter((h) => h.kind === "csp-report")[1];
    expect(emptyReport.headers["x-safe-diagnostic"]).toBe("preserved");
    expect(emptyReport.headers[EVIDENCE_KEYS.timingTruncated]).toBeUndefined();

    // Credentials redacted in DB + HTML
    const creds = {
      authorization: "Bearer secret-home-token",
      cookie: "session=secret-cookie-value",
      "x-api-key": "secret-api-key-value",
      "x-csrf-token": "secret-csrf-value",
      "proxy-authorization": "Basic secret-proxy-value",
      "x-session-id": "secret-session-value",
    };
    const hRes = await handler(req("/", { headers: creds }), testEnv(), connInfo(IP));
    const hId = traceIdFromSetCookie(hRes)!;
    const storedTrace = (await getTrace(testDb(), hId))!;
    for (const k of Object.keys(creds)) {
      expect(storedTrace.headers[k]).toBe("[redacted]");
    }

    // Even if a pre-redaction historical row exists in D1, traceDetailHtml & /api/trace redact at read time.
    await testDb()
      .prepare(
        `INSERT INTO hits (hit_id, trace_id, kind, ts, ua, ip, method, headers_json)
       VALUES (?, ?, 'css', ?, ?, ?, 'GET', ?)`,
      )
      .bind(
        `${id}:legacy-cred`,
        id,
        Date.now(),
        UA,
        IP,
        JSON.stringify({
          Authorization: "historical-secret-value",
          COOKIE: "historical-secret-value",
        }),
      )
      .run();
    const detailHtml = await (await handler(req(`/trace/${id}`), testEnv())).text();
    expect(detailHtml).not.toContain("historical-secret-value");
    expect(detailHtml).toContain("[redacted]");

    // Hostile forwarded origin cannot poison metadata
    const host = 'safe.test"><img src=x onerror=alert(3)>';
    const hostile = await (
      await handler(req("/", { headers: { "x-forwarded-host": host } }), testEnv())
    ).text();
    expect(hostile).toContain('<meta property="og:url" content="https://uatracer.com/">');
    expect(hostile).not.toContain(host);

    // Timing bounds & 413 body refusal
    const bound = boundTiming([
      {
        name: "a.css",
        entryType: "resource",
        startTime: Number.POSITIVE_INFINITY,
        duration: Number.NaN,
      },
    ]);
    expect(bound.timing[0].startTime).toBe(0);
    expect(bound.timing[0].duration).toBe(0);

    const bigReq = new Request("http://x/timing", {
      method: "POST",
      body: "x".repeat(MAX_PROBE_BODY_BYTES * 2),
    });
    expect(await readBoundedBody(bigReq)).toBeNull();

    const sent = 240;
    const resTooMany = await handler(
      req(`/r/${id}/${secret}/timing`, {
        method: "POST",
        body: JSON.stringify({
          entries: Array.from({ length: sent }, (_, i) => ({
            name: `r${i}.css`,
            entryType: "resource",
            startTime: i,
            duration: 2,
          })),
        }),
      }),
      testEnv(),
    );
    expect(resTooMany.status).toBe(200);
    expect(((await resTooMany.json()) as { recorded: number }).recorded).toBe(MAX_TIMING_ENTRIES);

    const res413 = await handler(
      req(`/r/${id}/${secret}/timing`, {
        method: "POST",
        body: JSON.stringify({ entries: [{ name: "x".repeat(MAX_PROBE_BODY_BYTES * 2) }] }),
      }),
      testEnv(),
    );
    expect(res413.status).toBe(413);
    const tHit = (await listHits(testDb(), id)).find(
      (h) => h.kind === "timing" && h.headers[EVIDENCE_KEYS.timingRejected],
    ) as HitRecord | undefined;
    expect(tHit?.headers[EVIDENCE_KEYS.timingRejected]).toContain(String(MAX_PROBE_BODY_BYTES));

    // Normal TraceRecord assertion
    const loaded = (await getTrace(testDb(), id)) as TraceRecord;
    expect(loaded.id).toBe(id);
  });

  test("v2 probes: /robots.txt Disallow, /r-disallowed/ trap & anomaly flag, Speculation-Rules, alt.md, noscript/shadow/js-delayed", async () => {
    const robots = await handler(req("/robots.txt"), testEnv());
    expect(robots.status).toBe(200);
    expect(await robots.text()).toContain("Disallow: /r-disallowed/");

    const root = await handler(
      req("/", { headers: { "user-agent": "SpecBrowser/1.0" } }),
      testEnv(),
    );
    expect(root.status).toBe(200);
    const html = await root.text();
    const { id, secret } = traceBaseFromHtml(html);
    const base = `/r/${id}/${secret}`;
    expect(traceIdFromSetCookie(root)).toBe(id);

    expect(root.headers.get("speculation-rules")).toBe(`"${base}/speculation.json"`);
    expect(html).toContain(`href="${base}/alt.md"`);
    expect(html).toContain(`<noscript><img src="${base}/noscript.png"`);
    expect(html).toContain(`<img src="${base}/shadow.png"`);
    expect(html).toContain(`href="/r-disallowed/${id}/${secret}/trap.png"`);

    // Wrong secret on speculation.json or /r-disallowed/ trap returns indistinguishable 404.
    expect((await handler(req(`/r/${id}/wrongsec/speculation.json`), testEnv())).status).toBe(404);
    expect((await handler(req(`/r-disallowed/${id}/wrongsec/trap.png`), testEnv())).status).toBe(
      404,
    );
    expect((await handler(req(`/r-disallowed/${id}/trap.png`), testEnv())).status).toBe(404);

    // Valid speculation.json returns rules without logging a hit; prefetching speculation.png logs.
    const specJsonRes = await handler(req(`${base}/speculation.json`), testEnv());
    expect(specJsonRes.status).toBe(200);
    expect(specJsonRes.headers.get("content-type")).toContain("application/speculationrules+json");
    const specBody = (await specJsonRes.json()) as { prefetch: Array<{ urls: string[] }> };
    expect(specBody.prefetch[0].urls).toContain(`${base}/speculation.png`);
    expect((await listHits(testDb(), id)).some((h) => h.kind === "speculation-prefetch")).toBe(
      false,
    );

    const mdRes = await handler(req(`${base}/alt.md`), testEnv());
    expect(mdRes.status).toBe(200);
    expect(mdRes.headers.get("content-type")).toContain("text/markdown");
    expect(await mdRes.text()).toContain(id);

    for (const asset of ["noscript.png", "shadow.png", "js-delayed.gif", "speculation.png"]) {
      const res = await handler(req(`${base}/${asset}`), testEnv());
      expect(res.status, asset).toBe(200);
    }

    // Fetching /r-disallowed/{id}/{secret}/trap.png logs robots-disallowed & tags trace anomalyFlags.
    const trapRes = await handler(req(`/r-disallowed/${id}/${secret}/trap.png`), testEnv());
    expect(trapRes.status).toBe(200);
    expect(trapRes.headers.get("content-type")).toBe("image/png");

    const hits = await listHits(testDb(), id);
    expect(hits.map((h) => h.kind)).toEqual(
      expect.arrayContaining([
        "markdown-alt",
        "noscript-img",
        "shadow-img",
        "js-delayed",
        "speculation-prefetch",
        "robots-disallowed",
      ]),
    );
    const updatedTrace = await getTrace(testDb(), id);
    expect(updatedTrace?.anomalyFlags).toContain("robots-disallowed-fetched");
  });

  test("captures anomaly flags & fails closed on Web Bot Auth over HTTP without 500s", async () => {
    const dcRes = await handler(
      req("/", {
        headers: {
          "user-agent":
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36",
          "signature-agent": '"https://bot.example.com"',
          "signature-input":
            'sig1=("@authority" "signature-agent");created=1700000000;expires=1700003600;keyid="k1";tag="web-bot-auth"',
          signature: "sig1=:AQID:",
        },
      }),
      testEnv(),
      {
        peerIp: "198.51.100.12",
        cf: {
          asn: 14061,
          asOrg: "DigitalOcean, LLC",
          country: "US",
          httpProtocol: "HTTP/1.1",
        },
      },
    );
    expect(dcRes.status).toBe(200);
    const id = traceIdFromSetCookie(dcRes)!;
    const stored = await getTrace(testDb(), id);
    expect(stored?.anomalyFlags).toEqual(
      expect.arrayContaining(["datacenter-browser", "http1-modern-browser", "missing-sec-ch-ua"]),
    );
    expect(stored?.webBotAuth?.present).toBe(true);
    expect(stored?.webBotAuth?.verified).toBe(false);
    expect(stored?.webBotAuth?.agent).toBe("https://bot.example.com");

    const detailHtml = await (await handler(req(`/trace/${id}`), testEnv())).text();
    expect(detailHtml).toContain(`content="https://uatracer.com/og/trace/${id}.svg"`);
    expect(detailHtml).toContain("Web Bot Auth Failed");
  });

  test("new HTML, JSON, CSV, and SVG OG endpoints honor data contracts and method gates", async () => {
    await seedBotRanges(GOOGLE_RANGES);
    const { id } = await mint(GOOGLEBOT_UA, GOOGLE_IP, null);

    // Seed one security probe so /security and CSV export have rich rows
    await handler(req("/.env?secret=x"), testEnv(), {
      peerIp: "203.0.113.55",
      cf: { asn: 14061, asOrg: "DigitalOcean, LLC", country: "DE", httpProtocol: "HTTP/1.1" },
    });

    const secPage = await handler(req("/security"), testEnv());
    expect(secPage.status).toBe(200);
    expect(await secPage.text()).toContain("Scanner Campaigns");

    const secCsv = await handler(req("/api/security-probes?format=csv"), testEnv());
    expect(secCsv.status).toBe(200);
    expect(secCsv.headers.get("content-type")).toContain("text/csv");
    expect(await secCsv.text()).toContain("/.env");

    const secJson = (await (await handler(req("/api/security-probes"), testEnv())).json()) as {
      hourly: unknown[];
      campaigns: unknown[];
    };
    expect(Array.isArray(secJson.hourly)).toBe(true);
    expect(Array.isArray(secJson.campaigns)).toBe(true);

    const reportsRes = await handler(
      req("/reports?groupBy=family&filter=bots&hideEmpty=1"),
      testEnv(),
    );
    expect(reportsRes.status).toBe(200);
    expect(await reportsRes.text()).toContain("Crawler capability matrix");

    const statsJson = (await (
      await handler(req("/api/stats?groupBy=family"), testEnv())
    ).json()) as {
      groupBy: string;
      cohorts: unknown[];
      asnBreakdown: unknown[];
    };
    expect(statsJson.groupBy).toBe("family");
    expect(Array.isArray(statsJson.cohorts)).toBe(true);
    expect(Array.isArray(statsJson.asnBreakdown)).toBe(true);

    const agentHtml = await handler(req("/agent/googlebot"), testEnv());
    expect(agentHtml.status).toBe(200);
    expect(await agentHtml.text()).toContain("Googlebot");
    expect((await handler(req("/agent/no-such-agent"), testEnv())).status).toBe(404);

    const agentApi = await handler(req("/api/agent/googlebot"), testEnv());
    expect(agentApi.status).toBe(200);
    expect(((await agentApi.json()) as { family: { slug: string } }).family.slug).toBe("googlebot");

    const compareHtml = await handler(req("/compare?a=googlebot&b=claudebot"), testEnv());
    expect(compareHtml.status).toBe(200);
    expect(await compareHtml.text()).toContain("Capability matrix comparison");

    const ogTrace = await handler(req(`/og/trace/${id}.svg`), testEnv());
    expect(ogTrace.status).toBe(200);
    expect(ogTrace.headers.get("content-type")).toContain("image/svg+xml");
    const traceSvg = await ogTrace.text();
    expect(traceSvg).toContain('width="1200"');
    expect(traceSvg).toContain('height="630"');

    const ogAgent = await handler(req("/og/agent/googlebot.svg"), testEnv());
    expect(ogAgent.status).toBe(200);
    expect(await ogAgent.text()).toContain("Googlebot");

    // Invalid OG ids/slugs 404 without logging security_probes
    const beforeSec = await countTable("security_probes");
    expect((await handler(req("/og/trace/bad!id.svg"), testEnv())).status).toBe(404);
    expect((await handler(req("/og/agent/unknown.svg"), testEnv())).status).toBe(404);
    expect(await countTable("security_probes")).toBe(beforeSec);

    // Method gates on new routes
    for (const p of [
      "/security",
      "/compare",
      "/agent/googlebot",
      "/api/agent/googlebot",
      "/og/agent/googlebot.svg",
    ]) {
      const opt = await handler(req(p, { method: "OPTIONS" }), testEnv());
      expect(opt.status, p).toBe(204);
      expect(opt.headers.get("allow")).toBe("GET, HEAD, OPTIONS");
      const post = await handler(req(p, { method: "POST" }), testEnv());
      expect(post.status, p).toBe(405);
    }
    const disOpt = await handler(
      req("/r-disallowed/abc/def/trap.png", { method: "OPTIONS" }),
      testEnv(),
    );
    expect(disOpt.status).toBe(204);
    expect(disOpt.headers.get("allow")).toBe("GET, HEAD, POST, OPTIONS");
  });

  test("/about, full Accept-CH, modern CSS MQ, Range MP4, WebSocket/SSE, 302 redirect, and WebMCP/agent probes work cleanly", async () => {
    const tracesBefore = await countTable("traces");
    const aboutRes = await handler(req("/about"), testEnv());
    expect(aboutRes.status).toBe(200);
    const aboutHtml = await aboutRes.text();
    expect(aboutHtml).toContain("Paul Kinlan");
    expect(aboutHtml).toContain("How it works");
    expect(aboutHtml).toContain("https://paul.kinlan.me");
    expect(aboutHtml).toContain("https://aifoc.us");
    expect(await countTable("traces")).toBe(tracesBefore);

    expect((await handler(req("/about", { method: "POST" }), testEnv())).status).toBe(405);
    expect(
      (await handler(req("/about", { method: "OPTIONS" }), testEnv())).headers.get("allow"),
    ).toBe("GET, HEAD, OPTIONS");
    const sitemap = await (await handler(req("/sitemap.xml"), testEnv())).text();
    expect(sitemap).toContain("https://uatracer.com/about");
    expect(sitemap).toContain("https://uatracer.com/changes");
    expect(sitemap).toContain("https://uatracer.com/changes.xml");

    // GET / returns expanded Accept-CH hints without Critical-CH, plus WebMCP & agent form markup
    const {
      res: homeRes,
      html: homeHtml,
      id,
      secret,
    } = await mint("Mozilla/5.0 Chrome/135.0.0.0", IP, null);
    const acceptCh = homeRes.headers.get("accept-ch") ?? "";
    for (const hint of [
      "Sec-CH-UA-Arch",
      "Sec-CH-UA-Full-Version-List",
      "Sec-CH-UA-Form-Factors",
      "Sec-CH-Prefers-Color-Scheme",
      "Sec-CH-Prefers-Reduced-Motion",
      "Sec-CH-Prefers-Reduced-Transparency",
      "Sec-CH-Viewport-Width",
      "Sec-CH-Viewport-Height",
      "Sec-CH-DPR",
      "Sec-CH-Device-Memory",
      "Save-Data",
      "ECT",
    ]) {
      expect(acceptCh).toContain(hint);
    }
    expect(homeRes.headers.has("critical-ch")).toBe(false);
    expect(homeRes.headers.get("content-security-policy")).toContain("connect-src 'self' ws: wss:");
    expect(homeHtml).toContain(`toolname="submit_agent_probe"`);
    expect(homeHtml).toContain(`AGENT-ACK-${id}`);

    // Print CSS, MQ assets, AVIF/WebP, VTT, SVG
    const printCss = await handler(req(`/r/${id}/${secret}/print.css`), testEnv());
    expect(printCss.status).toBe(200);
    expect(await printCss.text()).toContain(`/r/${id}/${secret}/print-bg.png`);

    const importPrint = await handler(req(`/r/${id}/${secret}/import-print.css`), testEnv());
    expect(importPrint.status).toBe(200);
    expect(importPrint.headers.get("content-type")).toContain("text/css");

    const avif = await handler(req(`/r/${id}/${secret}/pic.avif`), testEnv());
    expect(avif.status).toBe(200);
    expect(avif.headers.get("content-type")).toBe("image/avif");

    const webp = await handler(req(`/r/${id}/${secret}/pic.webp`), testEnv());
    expect(webp.status).toBe(200);
    expect(webp.headers.get("content-type")).toBe("image/webp");

    const vtt = await handler(req(`/r/${id}/${secret}/captions.vtt`), testEnv());
    expect(vtt.status).toBe(200);
    expect(vtt.headers.get("content-type")).toContain("text/vtt");
    expect(await vtt.text()).toContain("WEBVTT");

    for (const mqAsset of [
      "css-dark.png",
      "css-contrast-more.png",
      "css-gamut-p3.png",
      "css-scripting-none.png",
      "css-anchor.png",
      "css-scroll-timeline.png",
      "svg-img.png",
    ]) {
      const r = await handler(req(`/r/${id}/${secret}/${mqAsset}`), testEnv());
      expect(r.status, mqAsset).toBe(200);
      expect(r.headers.get("content-type")).toBe("image/png");
    }

    // CSS @media not all trap flags anomaly on trace
    const trapRes = await handler(req(`/r/${id}/${secret}/css-never.png`), testEnv());
    expect(trapRes.status).toBe(200);
    expect((await getTrace(testDb(), id))?.anomalyFlags).toContain("css-media-trap-fetched");

    // Range-capable MP4 video (200, 206 byte slice, 206 suffix, 416 out-of-range)
    const fullVid = await handler(req(`/r/${id}/${secret}/clip.mp4`), testEnv());
    expect(fullVid.status).toBe(200);
    expect(fullVid.headers.get("accept-ranges")).toBe("bytes");
    const vidLen = Number(fullVid.headers.get("content-length"));
    expect(vidLen).toBeGreaterThan(100);

    const partVid = await handler(
      req(`/r/${id}/${secret}/clip.mp4`, { headers: { range: "bytes=0-15" } }),
      testEnv(),
    );
    expect(partVid.status).toBe(206);
    expect(partVid.headers.get("content-range")).toBe(`bytes 0-15/${vidLen}`);
    expect((await partVid.arrayBuffer()).byteLength).toBe(16);

    const suffixVid = await handler(
      req(`/r/${id}/${secret}/clip.mp4`, { headers: { range: "bytes=-16" } }),
      testEnv(),
    );
    expect(suffixVid.status).toBe(206);
    expect((await suffixVid.arrayBuffer()).byteLength).toBe(16);

    const badRange = await handler(
      req(`/r/${id}/${secret}/clip.mp4`, { headers: { range: "bytes=999999-" } }),
      testEnv(),
    );
    expect(badRange.status).toBe(416);

    // Ping POST, fetchLater, pagehide, SSE, 302 redirect chain
    const pingRes = await handler(
      req(`/r/${id}/${secret}/ping`, {
        method: "POST",
        headers: {
          "content-type": "text/ping",
          "ping-from": "https://uatracer.com/",
          "ping-to": `https://uatracer.com/trace/${id}`,
          "user-agent": UA,
        },
        body: "PING",
      }),
      testEnv(),
    );
    expect(pingRes.status).toBe(204);
    expect(await pingRes.text()).toBe("");
    // The hyperlink-auditing POST is recorded as a `ping` hit with its method and the
    // Ping-From / Ping-To headers kept, which is what the trace page's
    // "sent <a ping> POST beacon" check reads.
    const pingHit = (await listHits(testDb(), id)).find((h) => h.kind === "ping");
    expect(pingHit).toBeDefined();
    expect(pingHit!.method).toBe("POST");
    expect(pingHit!.ua).toBe(UA);
    expect(pingHit!.headers["content-type"]).toBe("text/ping");
    expect(pingHit!.headers["ping-from"]).toBe("https://uatracer.com/");
    expect(pingHit!.headers["ping-to"]).toBe(`https://uatracer.com/trace/${id}`);
    expect((await getTraceStats(testDb(), id))?.kinds).toContain("ping");

    expect((await handler(req(`/r/${id}/${secret}/fetch-later`), testEnv())).status).toBe(204);
    expect(
      (await handler(req(`/r/${id}/${secret}/pagehide`, { method: "POST", body: "{}" }), testEnv()))
        .status,
    ).toBe(204);

    const sseRes = await handler(
      req(`/r/${id}/${secret}/sse`, { headers: { accept: "text/event-stream" } }),
      testEnv(),
    );
    expect(sseRes.status).toBe(200);
    expect(sseRes.headers.get("content-type")).toContain("text/event-stream");
    expect(sseRes.headers.get("cache-control")).toContain("no-store");
    // A well-formed single SSE message: one `data:` line, terminated by a blank line,
    // carrying JSON an EventSource `onmessage` handler can parse.
    const sseBody = await sseRes.text();
    expect(sseBody).toMatch(/^data: .+\n\n$/);
    expect(JSON.parse(sseBody.slice("data: ".length).trim())).toEqual({ ok: true, id });
    const sseHit = (await listHits(testDb(), id)).find((h) => h.kind === "sse");
    expect(sseHit?.method).toBe("GET");
    expect(sseHit?.headers.accept).toBe("text/event-stream");

    const redirRes = await handler(req(`/r/${id}/${secret}/redirect.png`), testEnv());
    expect(redirRes.status).toBe(302);
    expect(redirRes.headers.get("location")).toBe(`/r/${id}/${secret}/redirect-target.png`);
    expect((await handler(req(`/r/${id}/${secret}/redirect-target.png`), testEnv())).status).toBe(
      200,
    );

    // WebSocket: 426 without Upgrade, and 101 with immutable-header stub when WebSocketPair exists
    const wsPlain = await handler(req(`/r/${id}/${secret}/ws`), testEnv());
    expect(wsPlain.status).toBe(426);

    const origWsPair = (globalThis as Record<string, unknown>).WebSocketPair;
    const origResp = globalThis.Response;
    try {
      class FakeSocket {
        accepted = false;
        sent: string[] = [];
        closed: Array<[number, string]> = [];
        accept() {
          this.accepted = true;
        }
        send(data: string) {
          this.sent.push(data);
        }
        close(code: number, reason: string) {
          this.closed.push([code, reason]);
        }
      }
      const fakeServer = new FakeSocket();
      const fakeClient = {};
      class FakeWebSocketPair {
        0 = fakeClient;
        1 = fakeServer;
      }
      (globalThis as Record<string, unknown>).WebSocketPair = FakeWebSocketPair;
      // Workers 101 WebSocket responses have immutable headers
      const PatchedResponse = class extends origResp {
        constructor(body?: BodyInit | null, init?: ResponseInit & { webSocket?: unknown }) {
          if (init?.status === 101) {
            super(null, { status: 200 });
            Object.defineProperty(this, "status", { value: 101 });
            Object.defineProperty(this, "headers", {
              value: {
                has: () => false,
                set() {
                  throw new TypeError("immutable headers on 101 response");
                },
              },
            });
            return;
          }
          super(body, init);
        }
      };
      globalThis.Response = PatchedResponse as typeof Response;
      const wsUpgrade = await handler(
        req(`/r/${id}/${secret}/ws`, { headers: { upgrade: "websocket" } }),
        testEnv(),
      );
      expect(wsUpgrade.status).toBe(101);
      expect(fakeServer.accepted).toBe(true);
      expect(fakeServer.sent[0]).toContain(id);
      expect(fakeServer.closed[0]).toEqual([1000, "done"]);
    } finally {
      if (origWsPair === undefined) {
        delete (globalThis as Record<string, unknown>).WebSocketPair;
      } else {
        (globalThis as Record<string, unknown>).WebSocketPair = origWsPair;
      }
      globalThis.Response = origResp;
    }

    // Harness, WebMCP API, WebMCP Tool, and Agent Instruction Form
    const harnessRes = await handler(
      req(`/r/${id}/${secret}/harness`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ playwright: true, webdriver: true }),
      }),
      testEnv(),
    );
    expect(harnessRes.status).toBe(204);

    expect((await handler(req(`/r/${id}/${secret}/webmcp-api`), testEnv())).status).toBe(204);

    const mcpToolRes = await handler(
      req(`/r/${id}/${secret}/webmcp-tool`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ source: "webmcp-imperative", args: { agent_name: "TestAgent" } }),
      }),
      testEnv(),
    );
    expect(mcpToolRes.status).toBe(200);
    expect(((await mcpToolRes.json()) as { traceId: string }).traceId).toBe(id);

    const oversized = "a".repeat(MAX_PROBE_BODY_BYTES + 16);
    expect(
      (
        await handler(
          req(`/r/${id}/${secret}/agent-form`, { method: "POST", body: oversized }),
          testEnv(),
        )
      ).status,
    ).toBe(413);

    const formJsonRes = await handler(
      req(`/r/${id}/${secret}/agent-form`, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          accept: "application/json",
          "sec-ch-prefers-color-scheme": "dark",
        },
        body: new URLSearchParams({
          agent_name: "WebMcpRunner",
          instruction_token: `AGENT-ACK-${id}`,
          actuation_mode: "webmcp",
          agent_invoked: "1",
          trusted_event: "1",
          fill_ms: "120",
        }).toString(),
      }),
      testEnv(),
    );
    expect(formJsonRes.status).toBe(200);
    const formJson = (await formJsonRes.json()) as {
      token_matched: boolean;
      agent_invoked: boolean;
    };
    expect(formJson.token_matched).toBe(true);
    expect(formJson.agent_invoked).toBe(true);

    const formRedirect = await handler(
      req(`/r/${id}/${secret}/agent-form`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: "agent_name=DomBot",
      }),
      testEnv(),
    );
    expect(formRedirect.status).toBe(303);
    expect(formRedirect.headers.get("location")).toBe(`/trace/${id}`);

    // Wrong secret returns 404 across new routes without recording hits or anomalies
    const wrongBefore = (await listHits(testDb(), id)).length;
    for (const p of [
      "clip.mp4",
      "ws",
      "sse",
      "ping",
      "css-never.png",
      "harness",
      "webmcp-tool",
      "agent-form",
    ]) {
      expect(
        (await handler(req(`/r/${id}/wrongsec/${p}`, { method: "POST" }), testEnv())).status,
      ).toBe(404);
    }
    expect((await listHits(testDb(), id)).length).toBe(wrongBefore);

    // /api/stats and /reports surface mediaEnv + clientHints + agentActuation
    const apiStats = (await (await handler(req("/api/stats"), testEnv())).json()) as {
      mediaEnv: {
        cssEngine: { cssAnchor: number; mqTrap: number };
        agentActuation: { agentForm: number; webmcpTool: number };
        clientHints: { tracesWithAnyHint: number };
      };
    };
    expect(apiStats.mediaEnv.cssEngine.cssAnchor).toBeGreaterThanOrEqual(1);
    expect(apiStats.mediaEnv.cssEngine.mqTrap).toBeGreaterThanOrEqual(1);
    expect(apiStats.mediaEnv.agentActuation.agentForm).toBeGreaterThanOrEqual(1);
    expect(apiStats.mediaEnv.agentActuation.webmcpTool).toBeGreaterThanOrEqual(1);
    expect(apiStats.mediaEnv.clientHints.tracesWithAnyHint).toBeGreaterThanOrEqual(0);
    const reportsHtml = await (await handler(req("/reports"), testEnv())).text();
    expect(reportsHtml).toContain(
      "CSS media queries, viewport, Client Hints &amp; agent actuation",
    );
  });

  test("boundTiming clamps negative values and bounds optional responseStart", () => {
    const bounded = boundTiming([
      {
        name: "https://uatracer.com/r/abc/def/worker.js",
        entryType: "resource",
        startTime: -12,
        responseStart: -5,
        duration: -1.7,
        initiatorType: "other",
        transferSize: -50,
      },
      {
        name: "https://uatracer.com/r/abc/def/style.css",
        entryType: "resource",
        startTime: 160.2,
        responseStart: 195.5,
        duration: 42.4,
        transferSize: 787,
      },
      {
        name: "https://uatracer.com/r/abc/def/photo.png",
        entryType: "resource",
        startTime: 100,
        responseStart: 180,
        duration: 40,
        transferSize: 568,
      },
    ]);
    expect(bounded.timing).toEqual([
      {
        name: "https://uatracer.com/r/abc/def/worker.js",
        entryType: "resource",
        startTime: 0,
        responseStart: 0,
        duration: 0,
        initiatorType: "other",
        transferSize: 0,
      },
      {
        name: "https://uatracer.com/r/abc/def/style.css",
        entryType: "resource",
        startTime: 160.2,
        responseStart: 195.5,
        duration: 42.4,
        transferSize: 787,
      },
      {
        name: "https://uatracer.com/r/abc/def/photo.png",
        entryType: "resource",
        startTime: 100,
        duration: 40,
        transferSize: 568,
      },
    ]);
  });

  test("edgeCached routes survive Cloudflare Workers immutable-header cache hits without throwing", async () => {
    const origCaches = (globalThis as Record<string, unknown>).caches;
    const store = new Map<
      string,
      { status: number; statusText: string; headers: Headers; body: Uint8Array }
    >();
    let cacheHits = 0;
    try {
      (globalThis as Record<string, unknown>).caches = {
        default: {
          async match(key: Request) {
            const entry = store.get(key.url);
            if (!entry) return undefined;
            cacheHits++;
            const immutableHeaders = new Headers(entry.headers);
            const fail = () => {
              throw new TypeError("Can't modify immutable headers");
            };
            Object.defineProperties(immutableHeaders, {
              set: { value: fail },
              append: { value: fail },
              delete: { value: fail },
            });
            const res = new Response(entry.body.slice(), {
              status: entry.status,
              statusText: entry.statusText,
            });
            Object.defineProperty(res, "headers", { value: immutableHeaders });
            return res;
          },
          async put(key: Request, value: Response) {
            const buf = new Uint8Array(await value.arrayBuffer());
            store.set(key.url, {
              status: value.status,
              statusText: value.statusText,
              headers: new Headers(value.headers),
              body: buf,
            });
          },
        },
      };

      const aboutMiss = await handler(req("/about"), testEnv());
      expect(aboutMiss.status).toBe(200);
      expect(aboutMiss.headers.get("cache-control")).toContain("public, max-age=3600");
      expect(aboutMiss.headers.get("x-content-type-options")).toBe("nosniff");
      expect(await aboutMiss.text()).toContain("Paul Kinlan");

      const aboutHit = await handler(req("/about"), testEnv());
      expect(aboutHit.status).toBe(200);
      expect(aboutHit.headers.get("cache-control")).toContain("public, max-age=3600");
      expect(aboutHit.headers.get("x-content-type-options")).toBe("nosniff");
      expect(aboutHit.headers.get("content-security-policy")).toContain("default-src 'self'");
      expect(await aboutHit.text()).toContain("Paul Kinlan");

      const reportsMiss = await handler(req("/reports"), testEnv());
      expect(reportsMiss.status).toBe(200);
      expect(await reportsMiss.text()).toContain("Crawler capability matrix");

      const reportsHit = await handler(req("/reports"), testEnv());
      expect(reportsHit.status).toBe(200);
      expect(reportsHit.headers.get("cache-control")).toContain("public, max-age=60");
      expect(reportsHit.headers.get("x-content-type-options")).toBe("nosniff");
      expect(await reportsHit.text()).toContain("Crawler capability matrix");

      expect(cacheHits).toBe(2);

      // Deploying a new GIT_COMMIT busts edgeCached HTML keys so UI pages reflect the new commit immediately.
      const commitA = "1111111111111111111111111111111111111111";
      const commitB = "2222222222222222222222222222222222222222";
      const aboutA = await handler(req("/about"), testEnv({ GIT_COMMIT: commitA }));
      expect(await aboutA.text()).toContain(
        `https://github.com/PaulKinlan/ua-tracer/commit/${commitA}`,
      );
      const aboutB = await handler(req("/about"), testEnv({ GIT_COMMIT: commitB }));
      const aboutBText = await aboutB.text();
      expect(aboutBText).toContain(`https://github.com/PaulKinlan/ua-tracer/commit/${commitB}`);
      expect(aboutBText).not.toContain(commitA);

      const homeRes = await handler(req("/"), testEnv({ GIT_COMMIT: commitB }));
      const homeText = await homeRes.text();
      expect(homeText).toContain(`https://github.com/PaulKinlan/ua-tracer/commit/${commitB}`);
      const reportsRes = await handler(req("/reports"), testEnv({ GIT_COMMIT: commitB }));
      expect(await reportsRes.text()).toContain(
        `https://github.com/PaulKinlan/ua-tracer/commit/${commitB}`,
      );

      const changesRes = await handler(req("/changes"), testEnv({ GIT_COMMIT: commitB }));
      expect(changesRes.status).toBe(200);
      expect(await changesRes.text()).toContain("/changes.xml");

      const xmlRes = await handler(req("/changes.xml"), testEnv());
      expect(xmlRes.status).toBe(200);
      expect(xmlRes.headers.get("content-type")).toBe("application/atom+xml; charset=utf-8");

      const oversizedSub = await handler(
        req("/api/subscriptions", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: "x".repeat(9000),
        }),
        testEnv(),
      );
      expect(oversizedSub.status).toBe(413);
    } finally {
      if (origCaches === undefined) {
        delete (globalThis as Record<string, unknown>).caches;
      } else {
        (globalThis as Record<string, unknown>).caches = origCaches;
      }
    }
  });

  test("edgeCacheKeyUrl keeps only listed, non-empty params in sorted order plus the build tag", () => {
    const keys = ["ua", "p", "country"] as const;
    const a = edgeCacheKeyUrl(
      "https://uatracer.com/traces?p=2&junk=1&ua=Bot&country=&utm_source=x#frag",
      "v1",
      keys,
    );
    const b = edgeCacheKeyUrl("https://uatracer.com/traces?ua=Bot&p=2", "v1", keys);
    expect(a).toBe("https://uatracer.com/traces?p=2&ua=Bot&__v=v1");
    expect(b).toBe(a);
    expect(edgeCacheKeyUrl("https://uatracer.com/traces?ua=Other&p=2", "v1", keys)).not.toBe(a);
    // Values are not trimmed: handlers read `js=%201` and `format=%20csv` differently from `js=1`.
    expect(edgeCacheKeyUrl("https://uatracer.com/traces?ua=%20Bot&p=2", "v1", keys)).not.toBe(a);
    expect(edgeCacheKeyUrl("https://uatracer.com/api/traces?js=%201", "v1", ["js"])).not.toBe(
      edgeCacheKeyUrl("https://uatracer.com/api/traces?js=1", "v1", ["js"]),
    );
    // Repeated query params (like `/capabilities?add=chrome&add=twitterbot`) stay distinct too.
    expect(
      edgeCacheKeyUrl("https://uatracer.com/capabilities?add=chrome&add=twitterbot&junk=1", "v1", [
        "add",
        "add_family",
        "add_ua",
      ]),
    ).toBe("https://uatracer.com/capabilities?add=chrome&add=twitterbot&__v=v1");
    // Without keyParams the full query string still forms the key, as before.
    expect(edgeCacheKeyUrl("https://uatracer.com/reports?window=7d", "v2")).toBe(
      "https://uatracer.com/reports?window=7d&__v=v2",
    );
  });

  test("/traces, list APIs and homepage stats are served from the edge cache instead of D1", async () => {
    const origCaches = (globalThis as Record<string, unknown>).caches;
    const store = new Map<string, Response>();
    const hits: string[] = [];
    try {
      (globalThis as Record<string, unknown>).caches = {
        default: {
          async match(key: Request) {
            const entry = store.get(key.url);
            if (!entry) return undefined;
            hits.push(new URL(key.url).pathname);
            return entry.clone();
          },
          async put(key: Request, value: Response) {
            store.set(key.url, value.clone());
          },
        },
      };

      await mint("FirstBot/1.0");
      const first = await handler(req("/traces"), testEnv());
      expect(first.status).toBe(200);
      expect(first.headers.get("cache-control")).toContain("public, max-age=120");
      expect(first.headers.get("pragma")).toBeNull();
      expect(await first.text()).toContain("FirstBot/1.0");

      // A new trace lands in D1, but a cache hit (even with junk params) serves the cached page.
      await seedTrace(
        testDb(),
        {
          id: "laterTrace01",
          ts: Date.now(),
          ua: "LaterBot/2.0",
          ip: IP,
          method: "GET",
          headers: {},
        },
        {
          id: "laterTrace01",
          ts: Date.now(),
          ua: "LaterBot/2.0",
          ip: IP,
          assetCount: 0,
          jsRan: false,
          kinds: [],
        },
      );
      const cached = await handler(req("/traces?utm_source=crawler"), testEnv());
      expect(cached.status).toBe(200);
      expect(await cached.text()).not.toContain("LaterBot/2.0");
      expect(hits).toContain("/traces");

      // A crawler walking filter and page links misses the page cache on every URL. Only the
      // filtered list is read again; the reads every variant shares come from the edge.
      const sqls: string[] = [];
      const db = testDb();
      const counted = {
        prepare(sql: string) {
          sqls.push(sql);
          return db.prepare(sql);
        },
        batch: db.batch.bind(db),
      } as unknown as D1Database;
      const variant = await handler(
        req("/traces?path=%2F.env&uap=3&ua=LaterBot"),
        testEnv({ DB: counted }),
      );
      expect(await variant.text()).toContain("LaterBot/2.0");
      expect(sqls.length).toBeGreaterThan(0);
      expect(sqls.filter((q) => /FROM (probes|security_probes|stats_snapshots)/.test(q))).toEqual(
        [],
      );
      expect(sqls.filter((q) => /FROM traces ORDER BY/.test(q))).toEqual([]);

      const api = await handler(req("/api/traces?ua=FirstBot"), testEnv());
      expect(api.headers.get("cache-control")).toContain("public, max-age=60");
      await handler(req("/api/traces?ua=FirstBot&junk=1"), testEnv());
      expect(hits).toContain("/api/traces");

      const sec = await handler(req("/api/security-probes"), testEnv());
      expect(sec.status).toBe(200);
      await handler(req("/api/security-probes"), testEnv());
      expect(hits).toContain("/api/security-probes");

      // The homepage is never cached itself: each visit mints a distinct trace, but the shared
      // recent list and UA leaderboard come from cached data on the second visit.
      const home1 = await mint("HomeBot/1.0");
      const home2 = await mint("HomeBot/1.0");
      expect(home1.id).not.toBe(home2.id);
      expect(home2.res.headers.get("cache-control")).toContain("no-store");
      expect(hits).toContain("/__edge-data/home-recent");
      expect(hits).toContain("/__edge-data/home-ua-leaderboard");
      expect(await getTrace(testDb(), home2.id)).not.toBeNull();
    } finally {
      if (origCaches === undefined) {
        delete (globalThis as Record<string, unknown>).caches;
      } else {
        (globalThis as Record<string, unknown>).caches = origCaches;
      }
    }
  });

  test("GET /llms.txt, /api/drift, and /drift.xml serve observatory links and bot drift watchlist", async () => {
    const llmsRes = await handler(req("/llms.txt"), testEnv());
    expect(llmsRes.status).toBe(200);
    expect(llmsRes.headers.get("content-type")).toBe("text/plain; charset=utf-8");
    const llmsTxt = await llmsRes.text();
    expect(llmsTxt).toContain("/api/drift");
    expect(llmsTxt).toContain("/drift.xml");
    expect(llmsTxt).toContain("https://chromestatuslite.com");
    expect(llmsTxt).toContain("https://timetostable.com");
    expect(llmsTxt).toContain("https://iwanttouse.com");
    expect(llmsTxt).toContain("https://gendn.dev");
    expect(llmsTxt).toContain("https://chrome-platform-showcase.com");

    const driftJsonRes = await handler(req("/api/drift"), testEnv());
    expect(driftJsonRes.status).toBe(200);
    expect(driftJsonRes.headers.get("content-type")).toBe("application/json");
    const driftJson = (await driftJsonRes.json()) as {
      totalOperators: number;
      notableOperators: number;
      operators: unknown[];
      windows: { recentDays: number; baselineDays: number };
    };
    expect(driftJson.totalOperators).toBe(0);
    expect(driftJson.notableOperators).toBe(0);
    expect(driftJson.operators).toEqual([]);
    expect(driftJson.windows.recentDays).toBe(7);
    expect(driftJson.windows.baselineDays).toBe(30);

    const driftXmlRes = await handler(req("/drift.xml"), testEnv());
    expect(driftXmlRes.status).toBe(200);
    expect(driftXmlRes.headers.get("content-type")).toBe("application/atom+xml; charset=utf-8");
    const driftXml = await driftXmlRes.text();
    expect(driftXml).toContain('<feed xmlns="http://www.w3.org/2005/Atom">');
    expect(driftXml).toContain("<id>https://uatracer.com/drift.xml</id>");

    const sitemap = await (await handler(req("/sitemap.xml"), testEnv())).text();
    expect(sitemap).toContain("https://uatracer.com/drift.xml");
  });

  test("private labelled test links group only the traces minted through the link", async () => {
    const create = await handler(
      req("/api/test-links", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ label: "my <agent> v1" }),
      }),
      testEnv(),
      connInfo("198.51.100.20"),
    );
    expect(create.status).toBe(201);
    expect(create.headers.get("cache-control")).toContain("no-store");
    const link = (await create.json()) as {
      label: string;
      visitUrl: string;
      resultsUrl: string;
      apiUrl: string;
    };
    expect(link.label).toBe("my <agent> v1");
    const visitPath = new URL(link.visitUrl).pathname + new URL(link.visitUrl).search;
    const resultsPath = new URL(link.resultsUrl).pathname;
    const apiPath = new URL(link.apiUrl).pathname;

    const agentUa = "MyAgent/1.0 (+https://example.com/agent)";
    const visit = await handler(
      req(visitPath, { headers: { "user-agent": agentUa } }),
      testEnv(),
      connInfo("198.51.100.21"),
    );
    expect(visit.status).toBe(200);
    const { id: linkedTrace, secret: linkedSecret } = traceBaseFromHtml(await visit.text());
    // A plain homepage visit and a visit with a made-up link id are not grouped.
    await handler(
      req("/", { headers: { "user-agent": "Other/1.0" } }),
      testEnv(),
      connInfo("198.51.100.22"),
    );
    await handler(
      req("/?l=AAAAAAAAAAAAAAAAAAAAAA", { headers: { "user-agent": "Other/1.0" } }),
      testEnv(),
      connInfo("198.51.100.22"),
    );

    const api = (await (await handler(req(apiPath), testEnv())).json()) as {
      traces: Array<{ id: string; ua: string }>;
    };
    expect(api.traces.map((t) => t.id)).toEqual([linkedTrace]);
    expect(api.traces[0].ua).toBe(agentUa);

    const page = await handler(req(resultsPath), testEnv());
    expect(page.headers.get("cache-control")).toContain("no-store");
    const html = await page.text();
    expect(html).toContain("my &lt;agent&gt; v1");
    expect(html).toContain(`href="/trace/${linkedTrace}"`);
    expect(html).toContain("noindex");
    expect(html).toContain('<meta name="referrer" content="no-referrer">');

    // A probe sub-request whose Referer is the linked homepage keeps the link id out of the trace.
    const linkId = new URL(link.visitUrl).searchParams.get("l") as string;
    await handler(
      req(`/r/${linkedTrace}/${linkedSecret}/style.css`, {
        headers: { "user-agent": agentUa, referer: `https://uatracer.com/?l=${linkId}` },
      }),
      testEnv(),
      connInfo("198.51.100.21"),
    );
    const traceApi = await (await handler(req(`/api/trace/${linkedTrace}`), testEnv())).text();
    expect(traceApi).toContain("?l=[redacted]");
    expect(traceApi).not.toContain(linkId);
    // Percent-encoded names and values are masked too.
    expect(redactTestLinkParam(`https://uatracer.com/?%6C=${linkId}`)).toBe(
      "https://uatracer.com/?%6C=[redacted]",
    );
    expect(redactTestLinkParam("https://uatracer.com/?x=1&l=%61%62c")).toBe(
      "https://uatracer.com/?x=1&l=[redacted]",
    );

    expect((await handler(req("/links/%"), testEnv())).status).toBe(404);
    expect((await handler(req("/api/links/%E0%A4"), testEnv())).status).toBe(404);
    expect((await handler(req("/links/not-a-real-token-123456"), testEnv())).status).toBe(404);
    expect((await handler(req("/api/links/not-a-real-token-123456"), testEnv())).status).toBe(404);
    expect((await handler(req("/links"), testEnv())).status).toBe(200);
  });

  test("test link creation needs a label and is rate-limited per address", async () => {
    const post = (label: string) =>
      handler(
        req("/api/test-links", {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ label }).toString(),
        }),
        testEnv(),
        connInfo("198.51.100.30"),
      );
    expect((await post("   ")).status).toBe(400);
    for (let i = 0; i < 10; i++) expect((await post(`run ${i}`)).status).toBe(201);
    // Concurrent requests can't overshoot the cap: the check is part of the INSERT.
    const burst = await Promise.all([post("race a"), post("race b"), post("race c")]);
    expect(burst.map((r) => r.status)).toEqual([429, 429, 429]);
    const limited = await post("one too many");
    expect(limited.status).toBe(429);
    expect(await limited.text()).toContain("Too many test links");
  });

  test("og-image.png and twitter-image.png serve 600x315 PNG social cards", async () => {
    const { id, secret } = await mint("Twitterbot/1.0");
    for (const asset of ["og-image.png", "twitter-image.png"]) {
      const res = await handler(req(`/r/${id}/${secret}/${asset}`), testEnv(), connInfo(IP));
      expect(res.status, asset).toBe(200);
      expect(res.headers.get("content-type")).toBe("image/png");
      const bytes = new Uint8Array(await res.arrayBuffer());
      expect([...bytes.subarray(0, 4)]).toEqual([137, 80, 78, 71]);
      const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      expect(view.getUint32(16)).toBe(600);
      expect(view.getUint32(20)).toBe(315);
    }
  });

  test("/realtime, /api/realtime, /static/realtime.js, sitemap, and llms.txt enforce CSP, privacy, and edge caching", async () => {
    await seedTrace(
      testDb(),
      {
        id: "rtSecret01",
        secret: "topsecret123",
        ts: Date.now() - 1000,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
        ip: "66.249.66.9",
        method: "GET",
        headers: {
          authorization: "Bearer should-never-leak",
          cookie: "session=hidden-cookie",
          "x-custom-secret": "nope",
        },
        cf: {
          country: "US",
          colo: "IAD",
          asn: 15169,
          asOrg: "Google LLC",
          httpProtocol: "HTTP/2",
          tlsVersion: "TLSv1.3",
          rttMs: 18,
        },
      },
      {
        id: "rtSecret01",
        ts: Date.now() - 1000,
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1)",
        ip: "66.249.66.9",
        assetCount: 3,
        jsRan: true,
        kinds: ["css", "js-ran", "wasm-ran"],
        verified: { bot: "Googlebot", status: "verified", note: "ok" },
      },
    );

    const htmlRes = await handler(req("/realtime"), testEnv());
    expect(htmlRes.status).toBe(200);
    expect(htmlRes.headers.get("content-type")).toContain("text/html");
    expect(htmlRes.headers.get("content-security-policy")).toContain("script-src 'self'");
    const html = await htmlRes.text();
    expect(html).toContain("Realtime Crawl Observatory");
    expect(html).toContain('src="/static/realtime.js');
    expect(html).not.toContain("<script>");

    const jsRes = await handler(req("/static/realtime.js"), testEnv());
    expect(jsRes.status).toBe(200);
    expect(jsRes.headers.get("content-type")).toContain("text/javascript");
    expect(jsRes.headers.get("cache-control")).toContain("max-age=3600");
    const jsBody = await jsRes.text();
    expect(() => new Function(jsBody)).not.toThrow();

    const apiRes = await handler(req("/api/realtime"), testEnv());
    expect(apiRes.status).toBe(200);
    expect(apiRes.headers.get("content-type")).toBe("application/json");
    const apiRaw = await apiRes.text();
    expect(apiRaw).not.toContain("66.249.66.9");
    expect(apiRaw).not.toContain("topsecret123");
    expect(apiRaw).not.toContain("should-never-leak");
    expect(apiRaw).not.toContain("hidden-cookie");
    expect(apiRaw).not.toContain("headers_json");
    const payload = JSON.parse(apiRaw) as {
      traces: Array<{ id: string; tier: string; group: string }>;
      probes: unknown[];
      securityProbes: unknown[];
      summary: { sampleSize: number };
    };
    expect(payload.summary.sampleSize).toBeGreaterThanOrEqual(1);
    const rtRow = payload.traces.find((t) => t.id === "rtSecret01");
    expect(rtRow?.tier).toBe("deep");
    expect(rtRow?.group).toBe("verified-bot");

    const sitemap = await (await handler(req("/sitemap.xml"), testEnv())).text();
    expect(sitemap).toContain("https://uatracer.com/realtime");
    const llms = await (await handler(req("/llms.txt"), testEnv())).text();
    expect(llms).toContain("https://uatracer.com/realtime");
    expect(llms).toContain("https://uatracer.com/api/realtime");

    // Verify edge caching isolates `/capabilities?add=...` variants while sharing `/realtime` and `/api/realtime` across junk params.
    const origCaches = (globalThis as Record<string, unknown>).caches;
    const store = new Map<string, Response>();
    const cacheHits: string[] = [];
    try {
      (globalThis as Record<string, unknown>).caches = {
        default: {
          async match(key: Request) {
            const entry = store.get(key.url);
            if (!entry) return undefined;
            cacheHits.push(key.url);
            return entry.clone();
          },
          async put(key: Request, value: Response) {
            store.set(key.url, value.clone());
          },
        },
      };
      await handler(req("/realtime?utm=1"), testEnv());
      await handler(req("/realtime?utm=2"), testEnv());
      expect(cacheHits.some((u) => u.includes("/realtime"))).toBe(true);

      await handler(req("/api/realtime?foo=a"), testEnv());
      await handler(req("/api/realtime?foo=b"), testEnv());
      expect(cacheHits.some((u) => u.includes("/api/realtime"))).toBe(true);

      await handler(req("/api/capabilities?add=chrome&add=twitterbot&utm=1"), testEnv());
      await handler(req("/api/capabilities?add=chrome&add=twitterbot&utm=2"), testEnv());
      expect(cacheHits.some((u) => u.includes("add=chrome&add=twitterbot"))).toBe(true);
      const single = await handler(req("/api/capabilities?add=chrome"), testEnv());
      expect(single.status).toBe(200);
      expect(
        [...store.keys()].some((k) => k.endsWith("add=chrome") || k.includes("add=chrome&__v")),
      ).toBe(true);
    } finally {
      (globalThis as Record<string, unknown>).caches = origCaches;
    }
  });
  // Every probe asset in the URL contract must be recorded as a hit of its declared kind, with
  // the method it arrived with. This catches a probe whose route answers but never logs, or
  // logs under the wrong kind, which per-asset spot checks above don't cover for every kind.
  test("every probe asset records a hit of its declared kind", async () => {
    const { id, secret } = await mint();
    const postAssets = new Set([
      "ping",
      "pagehide",
      "timing",
      "csp-report",
      "report",
      "harness",
      "webmcp-tool",
      "agent-form",
    ]);
    const entries = Object.entries(PROBE_KIND_BY_ASSET);
    expect(entries.length).toBeGreaterThan(0);
    const seenKinds = new Set<string>();
    for (const [asset, kind] of entries) {
      const method = postAssets.has(asset) ? "POST" : "GET";
      const base = asset === "trap.png" ? disallowedAssetBase(id, secret) : `/r/${id}/${secret}`;
      const before = (await listHits(testDb(), id)).length;
      const res = await handler(
        req(`${base}/${asset}`, {
          method,
          headers: { "user-agent": UA, "content-type": "application/json" },
          ...(method === "POST" ? { body: "{}" } : {}),
        }),
        testEnv(),
        connInfo(IP),
      );
      await res.arrayBuffer();
      expect(res.status, `${asset} status`).not.toBe(404);
      expect(res.status, `${asset} status`).toBeLessThan(500);
      const hits = await listHits(testDb(), id);
      expect(hits.length, `${asset} recorded one hit`).toBe(before + 1);
      const hit = hits.find((h) => h.kind === kind && h.method === method);
      expect(hit, `${asset} recorded as ${kind}`).toBeDefined();
      expect(hit!.ua).toBe(UA);
      seenKinds.add(kind);
    }
    expect([...seenKinds].sort()).toEqual([...PROBE_KINDS].sort());
    const stats = await getTraceStats(testDb(), id);
    for (const kind of PROBE_KINDS) expect(stats?.kinds, kind).toContain(kind);
  });

  test("link probes: only the HTML link is in the source, and a late follow shows on the trace", async () => {
    const { html, id, secret } = await mint();
    const base = `/r/${id}/${secret}`;
    expect(html).toContain(`href="${base}/html-link.html"`);
    expect(html).toContain('id="ua-tracer-link-probes"');

    const follower = "Mozilla/5.0 (compatible; ExampleRenderBot/1.0)";
    for (const asset of ["html-link.html", "js-link.html", "wasm-link.html"]) {
      const res = await handler(
        req(`${base}/${asset}`, {
          headers: { "user-agent": asset === "js-link.html" ? follower : UA },
        }),
        testEnv(),
        connInfo(IP),
      );
      expect(res.status).toBe(200);
      expect(res.headers.get("content-type")).toContain("text/html");
      expect(res.headers.get("cache-control")).toContain("no-store");
      const body = await res.text();
      expect(body).toContain('<meta name="robots" content="noindex">');
      expect(body).not.toContain("<a ");
    }
    const wrongSecret = await handler(req(`/r/${id}/nope/js-link.html`), testEnv(), connInfo(IP));
    expect(wrongSecret.status).toBe(404);

    const detail = await (await handler(req(`/trace/${id}`), testEnv(), connInfo(IP))).text();
    expect(detail).toContain("Link following");
    expect(detail).toMatch(/✓ followed HTML-source link \(\+\d+ ?ms\)/);
    expect(detail).toMatch(/✓ followed JS-inserted link \([^)]*different user agent\)/);
    expect(detail).toMatch(/✓ followed Wasm-gated link \(\+\d+ ?ms\)/);
  });
});

describe("client IP privacy on public surfaces", () => {
  const YANDEX_UA = "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)";
  const YANDEX_IP = "5.255.253.1";

  beforeEach(async () => {
    await clearDb();
    await seedBotRanges(GOOGLE_RANGES);
  });

  async function body(path: string): Promise<string> {
    const res = await handler(req(path), testEnv(), connInfo("192.0.2.200"));
    expect(res.status).toBe(200);
    return await res.text();
  }

  async function mintWithHeaders(ua: string, ip: string, extra: Record<string, string> = {}) {
    const res = await handler(
      req("/", {
        headers: {
          "user-agent": ua,
          "cf-connecting-ip": ip,
          "x-forwarded-for": ip,
          "x-real-ip": ip,
          "x-debug-note": `seen from ${ip} today`,
          ...extra,
        },
      }),
      testEnv(),
      connInfo(ip),
    );
    return traceBaseFromHtml(await res.text());
  }

  for (const [name, ua, ip] of [
    ["an ordinary browser", UA, IP],
    ["an IPv6 visitor", UA, "2001:db8:1:2::77"],
    ["a UA that only claims to be Googlebot", GOOGLEBOT_UA, IP],
  ] as const) {
    test(`no public page or API returns the address of ${name}`, async () => {
      const { id } = await mintWithHeaders(ua, ip);
      expect((await getTrace(testDb(), id))!.ip).toBe(ip); // still stored for verification
      for (const path of [
        "/",
        "/traces",
        `/trace/${id}`,
        `/api/trace/${id}`,
        "/api/traces",
        "/api/traces?format=csv",
        "/api/agent/other",
        "/api/agent/googlebot",
        "/agent/googlebot",
        "/realtime",
        "/api/realtime",
        `/og/trace/${id}.svg`,
      ]) {
        expect(await body(path), path).not.toContain(ip);
      }
      const json = JSON.parse(await body(`/api/trace/${id}`));
      expect(json.trace.ip).toBe("[ip hidden]");
      expect(json.hits[0].ip).toBe("[ip hidden]");
      expect(json.trace.headers["cf-connecting-ip"]).toBe("[ip hidden]");
      expect(json.trace.headers["user-agent"]).toBe(ua);
      expect(json.trace.headers["x-debug-note"]).toBe("seen from [ip hidden] today");
      expect(JSON.parse(await body("/api/traces")).traces[0].ip).toBe("[ip hidden]");
    });
  }

  test("a bot verified against its published ranges keeps its address", async () => {
    const { id } = await mintWithHeaders(GOOGLEBOT_UA, GOOGLE_IP);
    const json = JSON.parse(await body(`/api/trace/${id}`));
    expect(json.trace.ip).toBe(GOOGLE_IP);
    expect(json.hits[0].ip).toBe(GOOGLE_IP);
    expect(json.trace.headers["cf-connecting-ip"]).toBe(GOOGLE_IP);
    expect(JSON.parse(await body("/api/traces")).traces[0].ip).toBe(GOOGLE_IP);
    expect(await body("/api/traces?format=csv")).toContain(GOOGLE_IP);
    expect(await body(`/trace/${id}`)).toContain(GOOGLE_IP);
  });

  test("someone else's request on a verified bot's trace does not expose their address", async () => {
    const { id, secret } = await mintWithHeaders(GOOGLEBOT_UA, GOOGLE_IP);
    await handler(
      req(`/r/${id}/${secret}/photo.png`, {
        headers: { "user-agent": UA, "x-forwarded-for": `${GOOGLE_IP}, ${IP}` },
      }),
      testEnv(),
      connInfo(IP),
    );
    const raw = await body(`/api/trace/${id}`);
    expect(raw).not.toContain(IP);
    expect(raw).toContain(GOOGLE_IP);
    expect(JSON.parse(raw).hits.find((h: { kind: string }) => h.kind === "img").ip).toBe(
      "[ip hidden]",
    );
    expect(await body(`/trace/${id}`)).not.toContain(IP);
  });

  test("a bot verified only by reverse DNS has its address and hostname hidden", async () => {
    const host = "5-255-253-1.spider.yandex.com";
    const { id } = await mintWithHeaders(YANDEX_UA, YANDEX_IP);
    await testDb()
      .prepare(
        "UPDATE traces SET verified_json = ?, bot_name = 'YandexBot', verified_status = 'verified' WHERE id = ?",
      )
      .bind(
        JSON.stringify({
          bot: "YandexBot",
          status: "verified",
          note: `forward-confirmed reverse DNS: ${host}`,
        }),
        id,
      )
      .run();
    for (const path of ["/", "/traces", `/trace/${id}`, `/api/trace/${id}`, "/api/traces"]) {
      const text = await body(path);
      expect(text, path).not.toContain(YANDEX_IP);
      expect(text, path).not.toContain(host);
    }
    expect(JSON.parse(await body(`/api/trace/${id}`)).trace.verified.status).toBe("verified");
  });

  test("security probe pages and exports never return scanner addresses", async () => {
    for (const p of ["/.env", "/.git/config", "/wp-login.php"]) {
      await handler(req(p, { headers: { "user-agent": UA } }), testEnv(), connInfo(IP));
    }
    expect(await countTable("security_probes")).toBe(3);
    for (const path of [
      "/security",
      "/traces",
      "/realtime",
      "/api/security-probes",
      "/api/security-probes?format=csv",
    ]) {
      expect(await body(path), path).not.toContain(IP);
    }
    const json = JSON.parse(await body("/api/security-probes"));
    expect(json.probes).toHaveLength(3);
    expect(json.probes[0].ip).toBe("[ip hidden]");
    expect(json.campaigns).toHaveLength(1);
    expect(json.campaigns[0].ip).toBe("[ip hidden]");
  });
});
