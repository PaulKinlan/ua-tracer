// D1 write-path contracts: atomic transaction commits, aggregate accounting,
// bounded fallback degradation, and reserved evidence namespace enforcement.

import {
  clearDb,
  connInfo,
  countTable,
  req,
  testDb,
  testEnv,
  traceBaseFromHtml,
  withClosedDb,
} from "./testenv.ts";
import { beforeEach, describe, expect, test } from "vitest";
import { runBackfill } from "../backfill.ts";
import { handler, type HitRecord, type TraceRecord } from "../server.ts";
import {
  appendTraceAnomalyFlag,
  type AssetKind,
  commitHit,
  EVIDENCE_KEYS,
  getTrace,
  getTraceStats,
  type HitEvidence,
  hitIdFor,
  isSyntheticHeaderName,
  listHits,
  logHit,
  logProbe,
  MAX_HEADER_VALUE_CHARS,
  MAX_PROBE_PATH_CHARS,
  MAX_PROBE_UA_CHARS,
  MAX_RECORD_BYTES,
  MAX_TRACE_IP_CHARS,
  MAX_TRACE_METHOD_CHARS,
  MAX_TRACE_UA_CHARS,
  recentProbes,
  seedTrace,
  uaAggregate,
} from "../storage.ts";

const UA = "ConcurrentBot/9.9";
const IP = "198.51.100.4";
const TRACE_TS = 1_700_000_500_000;

async function mintOnce(ua = UA) {
  const res = await handler(
    req("/", { headers: { "user-agent": ua, "x-forwarded-for": "198.51.100.200" } }),
    testEnv(),
    connInfo(IP),
  );
  const html = await res.text();
  return traceBaseFromHtml(html);
}

function traceRow(id: string, ts: number, ua = UA): TraceRecord {
  return { id, ts, ua, ip: IP, ipSource: "peer", method: "GET", headers: {} };
}

function hitRec(id: string, kind: HitRecord["kind"], ts: number): HitRecord {
  return { id, kind, ts, ua: UA, ip: IP, method: "GET", headers: {} };
}

async function seedStats(id: string, ts: number, ua = UA): Promise<D1Database> {
  const db = testDb();
  const displayUa = ua || "(no user-agent)";
  const norm = (ua || "").trim().toLowerCase().slice(0, MAX_TRACE_UA_CHARS) || "(no user-agent)";
  await db.batch([
    db
      .prepare(
        `INSERT INTO traces (id, ts, ua, norm_ua, ip, ip_source, method, headers_json, asset_count, js_ran, kinds_json)
       VALUES (?, ?, ?, ?, ?, 'peer', 'GET', '{}', 0, 0, '[]')`,
      )
      .bind(id, ts, ua, norm, IP),
    db
      .prepare(
        `INSERT INTO ua_aggregates (norm_ua, ua, count, js_ran) VALUES (?, ?, 1, 0)
       ON CONFLICT(norm_ua) DO UPDATE SET count = ua_aggregates.count + 1`,
      )
      .bind(norm, displayUa),
  ]);
  return db;
}

function encoded(value: unknown): number {
  return new TextEncoder().encode(JSON.stringify(value)).length;
}

describe("storage_behaviour", () => {
  beforeEach(async () => {
    await clearDb();
  });

  test("unsolicited probe storage bounds oversized path and UA at ingest", async () => {
    const path = `/.well-known/${"p".repeat(MAX_PROBE_PATH_CHARS * 2)}`;
    const ua = "u".repeat(MAX_PROBE_UA_CHARS * 2);
    const response = await handler(
      req(path, { headers: { "user-agent": ua } }),
      testEnv(),
      connInfo(IP),
    );
    expect(response.status).toBe(200);
    const records = await recentProbes(testDb(), 10);
    expect(records.length).toBe(1);
    expect(records[0].path).toBe(path.slice(0, MAX_PROBE_PATH_CHARS));
    expect(records[0].ua).toBe(ua.slice(0, MAX_PROBE_UA_CHARS));
  });

  test("an unavailable probe DB write is dropped without throwing", async () => {
    const originalWarn = console.warn;
    const warnings: string[] = [];
    try {
      console.warn = (message: string) => warnings.push(message);
      await withClosedDb(async (closedDb) => {
        await logProbe(closedDb, "/robots.txt", req("/robots.txt"), IP);
      });
    } finally {
      console.warn = originalWarn;
    }
    expect(warnings.length).toBe(1);
    expect(warnings[0].length).toBeLessThanOrEqual(100);
  });

  test("an over-limit probe write is dropped without throwing", async () => {
    const originalWarn = console.warn;
    const originalLog = console.log;
    const warnings: string[] = [];
    console.warn = (message: string) => warnings.push(message);
    console.log = () => {};
    let response: Response;
    try {
      response = await handler(req("/robots.txt"), testEnv(), connInfo("i".repeat(70_000)));
    } finally {
      console.warn = originalWarn;
      console.log = originalLog;
    }
    expect(response.status).toBe(200);
    expect(await countTable("probes")).toBe(0);
    expect(warnings.length).toBe(1);
    expect(warnings[0].length).toBeLessThanOrEqual(100);
    expect(warnings[0]).not.toContain("iiii");
  });

  test("concurrent sub-requests all land atomically in one trace stats row", async () => {
    const { id, secret } = await mintOnce();
    const base = `/r/${id}/${secret}`;
    const paths = [
      "style.css",
      "main.js",
      "photo.png",
      "font.woff2",
      "js-ran.gif",
      "js-ran.gif",
      "js-ran.gif",
      "css-bg.png",
      "css-font.woff2",
      "iframe",
      "module.js",
      "module-ran.gif",
    ];
    const responses = await Promise.all(
      paths.map((p) => handler(req(`${base}/${p}`), testEnv(), connInfo(IP))),
    );
    for (const res of responses) {
      expect(res.status).toBe(200);
      await res.arrayBuffer();
    }

    const s = await getTraceStats(testDb(), id);
    expect(s).not.toBeNull();
    expect(s!.assetCount).toBe(paths.length);
    expect(s!.jsRan).toBe(true);
    for (const kind of [
      "css",
      "js",
      "img",
      "font",
      "js-ran",
      "css-bg",
      "css-font",
      "iframe",
      "module",
      "module-ran",
    ] as AssetKind[]) {
      expect(s!.kinds).toContain(kind);
    }
    const agg = await uaAggregate(testDb(), UA);
    expect(agg.entries[0]?.[1]).toEqual({ count: 1, jsRan: 1 });
  });

  test("the per-UA aggregate counts traces and flips jsRan once even under concurrent js-ran hits", async () => {
    const minted: Array<{ id: string; secret: string }> = [];
    for (let i = 0; i < 3; i++) minted.push(await mintOnce(UA));

    let agg = (await uaAggregate(testDb(), UA)).entries[0]?.[1];
    expect(agg?.count).toBe(3);
    expect(agg?.jsRan).toBe(0);

    // Three concurrent js-ran beacons on the same trace must flip ua_aggregates.js_ran by +1 once.
    const hits = await Promise.all(
      [1, 2, 3].map(() =>
        handler(req(`/r/${minted[1].id}/${minted[1].secret}/js-ran.gif`), testEnv(), connInfo(IP)),
      ),
    );
    for (const h of hits) {
      expect(h.status).toBe(200);
      await h.arrayBuffer();
    }

    agg = (await uaAggregate(testDb(), UA)).entries[0]?.[1];
    expect(agg?.count).toBe(3);
    expect(agg?.jsRan).toBe(1);
  });

  test("the UA display name keeps the original casing", async () => {
    await mintOnce("CasingBot/1.0");
    const agg = await uaAggregate(testDb(), "CasingBot/1.0");
    expect(agg.entries[0]?.[0]).toBe("CasingBot/1.0");
  });

  test("an unknown-trace secret probe is served without persisting an orphan hit", async () => {
    const res = await handler(req("/r/unknowntrace/somesecret/style.css"), testEnv());
    expect(res.status).toBe(200);
    await res.text();
    expect(await countTable("hits")).toBe(0);
    expect(await countTable("traces")).toBe(0);
  });

  test("a hit's record and its count are committed by one D1 batch transaction", async () => {
    const id = "t3re1";
    const db = await seedStats(id, TRACE_TS);
    const outcome = await commitHit(
      db,
      hitRec(id, "css", TRACE_TS + 1),
      "t3re1:k1",
      traceRow(id, TRACE_TS),
    );
    expect(outcome).toBe("committed");
    expect((await listHits(db, id)).length).toBe(1);
    expect((await getTraceStats(db, id))?.assetCount).toBe(1);
  });

  test("a hit whose batch fails keeps its record alone, warns loudly, and is repaired by backfill", async () => {
    const id = "t3re2";
    const realDb = await seedStats(id, TRACE_TS);
    const batchRejectingDb = new Proxy(realDb, {
      get(target, prop, receiver) {
        if (prop === "batch") {
          return () => Promise.reject(new Error("simulated D1 batch contention"));
        }
        const value = Reflect.get(target, prop, receiver);
        return typeof value === "function" ? value.bind(target) : value;
      },
    }) as D1Database;

    const warnings: string[] = [];
    const outcome = await commitHit(
      batchRejectingDb,
      hitRec(id, "css", TRACE_TS + 1),
      "t3re2:k2",
      traceRow(id, TRACE_TS),
      { warn: (line) => warnings.push(line) },
    );
    expect(outcome).toBe("recorded-alone");
    expect((await listHits(realDb, id)).length).toBe(1);
    expect((await getTraceStats(realDb, id))?.assetCount).toBe(0);

    const said = warnings.join(" | ");
    expect(said).toContain(id);
    expect(said).toContain("npm run backfill");

    const repaired = await runBackfill(realDb, {
      settleMs: 0,
      now: () => TRACE_TS + 1_000_000,
    });
    expect(repaired.unsettled).toBe(0);
    expect((await getTraceStats(realDb, id))?.assetCount).toBe(1);
  });

  test("a hit whose trace row vanished before commit lands its record without claiming commit", async () => {
    const db = testDb();
    const trace = traceRow("missingtrace", TRACE_TS);
    const warnings: string[] = [];
    const outcome = await commitHit(
      db,
      hitRec("missingtrace", "css", TRACE_TS + 1),
      "missingtrace:k1",
      trace,
      { warn: (line) => warnings.push(line) },
    );
    expect(outcome).toBe("recorded-alone");
    expect((await listHits(db, "missingtrace")).length).toBe(1);
    expect(warnings.join("\n")).toContain("npm run backfill");
  });

  test("never throws out of commitHit even if both batches and standalone insert reject", async () => {
    const { id } = await mintOnce();
    const trace = (await getTrace(testDb(), id))!;
    const brokenDb = {
      prepare() {
        return {
          bind() {
            return {
              run: () => Promise.reject(new TypeError("value too large")),
              all: () => Promise.reject(new TypeError("value too large")),
            };
          },
        };
      },
      batch: () => Promise.reject(new TypeError("value too large")),
    } as unknown as D1Database;

    const warnings: string[] = [];
    const outcome = await commitHit(
      brokenDb,
      { ...hitRec(id, "css", Date.now()), headers: { "x-huge": "h".repeat(70_000) } },
      `${id}:emp1`,
      trace,
      { warn: (line) => warnings.push(line) },
    );
    expect(outcome).toBe("recorded-alone");
    expect(warnings.some((w) => w.includes("probe is lost"))).toBe(true);
  });

  test("an over-limit payload is dropped so the probe is counted, not lost", async () => {
    const id = "t3re3";
    const db = await seedStats(id, TRACE_TS);
    const fat: HitRecord = {
      ...hitRec(id, "timing", TRACE_TS + 1),
      timing: Array.from({ length: 400 }, (_, i) => ({
        name: `https://uatracer.com/r/t/${"p".repeat(120)}-${i}.css`,
        entryType: "resource",
        startTime: i,
        duration: 1.5,
        initiatorType: "link",
        transferSize: 1024,
      })),
    };
    expect(encoded(fat)).toBeGreaterThan(MAX_RECORD_BYTES);

    const warnings: string[] = [];
    const outcome = await commitHit(db, fat, "t3re3:k3", traceRow(id, TRACE_TS), {
      warn: (line) => warnings.push(line),
    });
    expect(outcome).toBe("committed");
    const stored = (await listHits(db, id))[0];
    expect(stored).toBeDefined();
    expect(encoded(stored)).toBeLessThanOrEqual(MAX_RECORD_BYTES);
    expect(stored.headers[EVIDENCE_KEYS.payloadTruncated]).toBeDefined();
    expect(warnings.join(" ")).toContain("exceeded the storage value limit");
    expect((await getTraceStats(db, id))?.assetCount).toBe(1);
  });

  test("a header over the value cap is trimmed before the write, not rejected", async () => {
    const { id } = await mintOnce();
    const trace = (await getTrace(testDb(), id))!;
    const warnings: string[] = [];
    const outcome = await commitHit(
      testDb(),
      { ...hitRec(id, "css", Date.now()), headers: { "x-huge": "h".repeat(70_000) } },
      `${id}:hdr1`,
      trace,
      { warn: (line) => warnings.push(line) },
    );
    expect(outcome).toBe("committed");
    const stored = (await listHits(testDb(), id)).find((h) => h.hitId === `${id}:hdr1`);
    expect(stored).toBeDefined();
    expect(encoded(stored)).toBeLessThanOrEqual(MAX_RECORD_BYTES);
    expect(stored!.headers[EVIDENCE_KEYS.payloadTruncated]).toBeDefined();
  });

  test("an oversized identity is bounded before the hit's cheap early-out", async () => {
    const id = "t6zl1";
    const db = await seedStats(id, TRACE_TS);
    const warnings: string[] = [];
    const outcome = await commitHit(
      db,
      {
        ...hitRec(id, "css", TRACE_TS + 1),
        ip: "f".repeat(2000),
        method: "M".repeat(2000),
      },
      `${id}:bounded1`,
      traceRow(id, TRACE_TS),
      { warn: (line) => warnings.push(line) },
    );
    expect(outcome).toBe("committed");
    const stored = (await listHits(db, id))[0];
    expect(stored.ip).toBe("f".repeat(MAX_TRACE_IP_CHARS));
    expect(stored.method).toBe("M".repeat(MAX_TRACE_METHOD_CHARS));
    expect((await getTraceStats(db, id))?.assetCount).toBe(1);
    expect(warnings.some((line) => line.includes("identity truncated"))).toBe(true);
  });

  test("a homepage hit and a hit with no trace row record alone without moving counters", async () => {
    const id = "t3re6";
    const db = await seedStats(id, TRACE_TS);
    await logHit(db, hitRec(id, "homepage", TRACE_TS));
    await logHit(db, hitRec("ghost3re", "css", TRACE_TS + 1));

    expect((await getTraceStats(db, id))?.assetCount).toBe(0);
    expect((await listHits(db, id)).length).toBe(1);
    expect((await listHits(db, "ghost3re")).length).toBe(1);
    expect(await countTable("traces")).toBe(1);
  });

  test("two hits in the same microsecond bucket both survive", async () => {
    const db = testDb();
    const { id } = await mintOnce();
    const trace = (await getTrace(db, id))!;
    const bucket = BigInt(trace.ts) * 1_000_000n + 4242n;
    const first = hitIdFor(id, bucket);
    const second = hitIdFor(id, bucket);
    expect(first).not.toBe(second);

    await commitHit(db, hitRec(id, "css", trace.ts), first, trace, { warn: () => {} });
    await commitHit(db, hitRec(id, "js-ran", trace.ts), second, trace, { warn: () => {} });

    const hits = await listHits(db, id);
    expect(hits.length).toBe(3); // homepage + two concurrent sub-hits
    expect((await getTraceStats(db, id))?.assetCount).toBe(2);
  });

  test("cookieSent and CfEdgeMeta round-trip through storage", async () => {
    const db = testDb();
    const cf = {
      asn: 13335,
      asOrg: "Cloudflare",
      country: "GB",
      colo: "LHR",
      httpProtocol: "HTTP/3",
      tlsVersion: "TLSv1.3",
      tlsCipher: "AEAD-AES128-GCM-SHA256",
      rttMs: 9,
    };
    await seedTrace(
      db,
      { id: "cf1", ts: TRACE_TS, ua: UA, ip: IP, ipSource: "peer", method: "GET", headers: {}, cf },
      { id: "cf1", ts: TRACE_TS, ua: UA, ip: IP, assetCount: 0, jsRan: false, kinds: [], cf },
    );
    await logHit(db, { ...hitRec("cf1", "css", TRACE_TS + 1), cookieSent: true });

    const loaded = await getTrace(db, "cf1");
    expect(loaded?.ipSource).toBe("peer");
    expect(loaded?.cf).toEqual(cf);
    const hits = await listHits(db, "cf1");
    expect(hits[0].cookieSent).toBe(true);
  });

  test("appendTraceAnomalyFlag is atomic: concurrent appends keep every flag, once each", async () => {
    const db = testDb();
    await seedTrace(
      db,
      {
        id: "af1",
        ts: TRACE_TS,
        ua: UA,
        ip: IP,
        method: "GET",
        headers: {},
        anomalyFlags: ["seed"],
      },
      { id: "af1", ts: TRACE_TS, ua: UA, ip: IP, assetCount: 0, jsRan: false, kinds: [] },
    );
    await Promise.all([
      appendTraceAnomalyFlag(db, "af1", "robots-disallowed-fetched"),
      appendTraceAnomalyFlag(db, "af1", "css-media-trap-fetched"),
      appendTraceAnomalyFlag(db, "af1", "css-media-trap-fetched"),
    ]);
    expect((await getTrace(db, "af1"))?.anomalyFlags).toEqual([
      "seed",
      "robots-disallowed-fetched",
      "css-media-trap-fetched",
    ]);

    await db.prepare("UPDATE traces SET anomaly_flags_json = 'not json' WHERE id = 'af1'").run();
    await appendTraceAnomalyFlag(db, "af1", "x");
    expect((await getTrace(db, "af1"))?.anomalyFlags).toEqual(["x"]);

    for (let i = 0; i < 20; i++) await appendTraceAnomalyFlag(db, "af1", `f${i}`);
    expect((await getTrace(db, "af1"))?.anomalyFlags?.length).toBe(16);
    await appendTraceAnomalyFlag(db, "missing", "x");
  });

  test("reserved evidence header names match regardless of case", () => {
    for (const name of [
      "x-report-body",
      "x-timing-truncated",
      "X-Report-Body",
      "x-report-BODY",
      "x-payload-truncated",
      "X-Payload-Truncated",
      "x-PAYLOAD-truncated",
    ]) {
      expect(isSyntheticHeaderName(name)).toBe(true);
    }
    expect(isSyntheticHeaderName("X-Custom-Header")).toBe(false);
    expect(EVIDENCE_KEYS.payloadTruncated).toBe("x-payload-truncated");
  });

  test("a direct writer cannot forge evidence headers past the hit write boundary", async () => {
    const db = testDb();
    const { id } = await mintOnce();
    const ts = Date.now();

    await logHit(db, {
      ...hitRec(id, "csp-report", ts),
      headers: {
        "x-report-body": '{"source":"securitypolicyviolation"}',
        "x-report-rejected": "forged refusal",
        "x-timing-truncated": "forged truncation",
        "x-payload-truncated": "forged payload truncation",
        "x-report-future-marker": "future",
        "X-Report-Body": "forged mixed case",
        "x-report-BODY": "forged mixed suffix",
        "X-Custom-Header": "ordinary header",
        "content-type": "application/csp-report",
      },
    });

    await logHit(
      db,
      { ...hitRec(id, "report", ts + 1), headers: { "x-report-body": "forged again" } },
      {
        [EVIDENCE_KEYS.reportBody]: '{"source":"ReportingObserver"}',
        "x-not-reserved": "caller bug",
        "X-Report-Rejected": "mixed case caller",
      } as HitEvidence,
    );

    const hits = await listHits(db, id);
    const forged = hits.find((h) => h.kind === "csp-report")!;
    for (const name of Object.keys(forged.headers)) {
      expect(isSyntheticHeaderName(name)).toBe(false);
    }
    expect(forged.headers["content-type"]).toBe("application/csp-report");
    expect(forged.headers["X-Custom-Header"]).toBe("ordinary header");

    const annotated = hits.find((h) => h.kind === "report")!;
    expect(annotated.headers[EVIDENCE_KEYS.reportBody]).toBe('{"source":"ReportingObserver"}');
    expect("x-not-reserved" in annotated.headers).toBe(false);
    expect(annotated.headers[EVIDENCE_KEYS.reportRejected]).toBe("mixed case caller");
    expect("X-Report-Rejected" in annotated.headers).toBe(false);

    const detail = await (await handler(req(`/trace/${id}`), testEnv())).text();
    expect(detail).toContain('class="badge yes">✓ delivered via in-page beacon');
  });

  test("a mixed-case evidence body is stripped from an over-budget record too", async () => {
    const db = testDb();
    const { id } = await mintOnce();
    const fat: HitRecord = {
      ...hitRec(id, "report", Date.now()),
      timing: Array.from({ length: 400 }, (_, i) => ({
        name: `https://uatracer.com/r/t/${"p".repeat(120)}-${i}.css`,
        entryType: "resource",
        startTime: i,
        duration: 1.5,
      })),
    };
    await logHit(db, fat, { "X-Report-Body": '{"source":"ReportingObserver"}' } as HitEvidence);

    const stored = (await listHits(db, id)).find((h) => h.kind === "report")!;
    expect(stored.headers[EVIDENCE_KEYS.payloadTruncated]).toBeDefined();
    expect(EVIDENCE_KEYS.reportBody in stored.headers).toBe(false);
    expect("X-Report-Body" in stored.headers).toBe(false);
  });

  test("an oversized homepage header/UA, 20 max headers, claimed XFF, and huge cookie all stay bounded", async () => {
    const db = testDb();
    const hugeUa = "u".repeat(70_000);
    const res1 = await handler(
      req("/", { headers: { "user-agent": hugeUa, "x-huge": "h".repeat(70_000) } }),
      testEnv(),
      connInfo(IP),
    );
    expect(res1.status).toBe(200);
    const { id: id1 } = traceBaseFromHtml(await res1.text());
    const rec1 = (await getTrace(db, id1))!;
    expect(rec1.ua).toBe(hugeUa.slice(0, MAX_TRACE_UA_CHARS));
    expect(rec1.headers["x-huge"].length).toBeLessThanOrEqual(MAX_HEADER_VALUE_CHARS + 20);
    expect(rec1.headers["x-huge"].endsWith("[truncated]")).toBe(true);

    // Metadata-only fallback when 20 headers exceed MAX_RECORD_BYTES
    await clearDb();
    const manyHeaders: Record<string, string> = { "user-agent": UA };
    for (let i = 0; i < 20; i++) manyHeaders[`x-big-${i}`] = "h".repeat(MAX_HEADER_VALUE_CHARS);
    const originalWarn = console.warn;
    const warnings: string[] = [];
    let res2: Response;
    try {
      console.warn = (m: string) => warnings.push(m);
      res2 = await handler(req("/", { headers: manyHeaders }), testEnv(), connInfo(IP));
    } finally {
      console.warn = originalWarn;
    }
    expect(res2.status).toBe(200);
    const { id: id2 } = traceBaseFromHtml(await res2.text());
    const rec2 = (await getTrace(db, id2))!;
    expect(Object.keys(rec2.headers).length).toBe(0);
    expect(rec2.ua).toBe(UA);
    expect(warnings.some((w) => w.startsWith("[seed]") && !w.includes("hhh"))).toBe(true);

    // Oversized claimed XFF + huge cookie
    await clearDb();
    const res3 = await handler(
      req("/", { headers: { "user-agent": UA, "x-forwarded-for": "f".repeat(70_000) } }),
      testEnv(),
    );
    expect(res3.status).toBe(200);
    const { id: id3 } = traceBaseFromHtml(await res3.text());
    expect((await getTrace(db, id3))?.ip).toBe("f".repeat(MAX_TRACE_IP_CHARS));

    const res4 = await handler(
      req("/", { headers: { "user-agent": UA, cookie: `ua-tracer-trace=${"a".repeat(100_000)}` } }),
      testEnv(),
      connInfo(IP),
    );
    expect(res4.status).toBe(200);
    expect(await countTable("traces")).toBe(2);
  });
});
