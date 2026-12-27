// platform-apis.ts: what the page script sends, what is stored, and what must never be.

import { runInNewContext } from "node:vm";
import { beforeEach, describe, expect, test } from "vitest";
import {
  AUTOMATION_SIGNALS,
  allSignals,
  PLATFORM_APIS,
  PLATFORM_REPORT_DAYS,
  PLATFORM_REPORT_MAX_AGE_MS,
  parsePlatformAnswers,
  platformAgent,
  platformReport,
  platformReportHtml,
  platformScript,
  recordPlatformAnswers,
} from "../platform-apis.ts";
import { PROBE_KIND_BY_ASSET } from "../probes.ts";
import { handler, MAX_PROBE_BODY_BYTES } from "../server.ts";
import { getTrace, listHits, type TraceRecord } from "../storage.ts";
import { clearDb, connInfo, countTable, req, testDb, testEnv } from "./testenv.ts";

const CHROME =
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
const ALL = "1".repeat(PLATFORM_APIS.length);
const without = (...names: string[]) =>
  PLATFORM_APIS.map((api) => (names.includes(api) ? "0" : "1")).join("");
const answers = (signals: string[] = [], apis = ALL) => JSON.stringify({ apis, signals });
const trace = (over: Partial<TraceRecord> = {}): TraceRecord => ({
  id: "t1",
  ts: Date.now(),
  ua: CHROME,
  ip: "203.0.113.9",
  method: "GET",
  headers: {},
  ...over,
});
const rows = async () =>
  (await testDb().prepare("SELECT * FROM platform_profiles").all<Record<string, unknown>>())
    .results;

beforeEach(() => clearDb());

describe("the page script", () => {
  /** Runs the script in a fake page with these globals and returns what it sent. */
  function run(globals: Record<string, unknown> = {}, nav: Record<string, unknown> = {}) {
    const sent: { url: string; body: string }[] = [];
    const page: Record<string, unknown> = {
      navigator: { userAgent: CHROME, webdriver: false, pdfViewerEnabled: true, ...nav },
      document: {
        documentElement: { appendChild() {}, removeChild() {} },
        createElement: undefined,
      },
      innerWidth: 1000,
      innerHeight: 700,
      outerWidth: 1010,
      outerHeight: 800,
      beacon: (url: string, body: string) => sent.push({ url, body }),
      ...globals,
    };
    page.window = page;
    runInNewContext(platformScript("/r/a/b/platform"), page);
    expect(sent).toHaveLength(1);
    expect(sent[0].url).toBe("/r/a/b/platform");
    const parsed = parsePlatformAnswers(sent[0].body);
    expect(parsed, sent[0].body).not.toBeNull();
    return {
      signals: parsed!.signals.filter((s) => s !== "create-element-overridden"),
      found: PLATFORM_APIS.filter((_, i) => parsed!.apis[i] === "1"),
      keys: Object.keys(JSON.parse(sent[0].body)),
    };
  }

  test("sends only one yes or no per API and the names of the signals", () => {
    const { keys, signals, found } = run();
    expect(keys).toEqual(["apis", "signals"]);
    expect(signals).toEqual(["webdriver-overridden"]); // The fake navigator has its own property.
    expect(found).not.toContain("Notification");
  });

  test("finds APIs by name without reading them", () => {
    const unreadable = {
      get: () => {
        throw new Error("read");
      },
    };
    const Navigator = { prototype: Object.defineProperty({}, "usb", unreadable) };
    const sent: string[] = [];
    const window: Record<string, unknown> = {
      Navigator,
      navigator: { userAgent: CHROME },
      document: {},
      beacon: (_url: string, body: string) => sent.push(body),
    };
    Object.defineProperty(window, "localStorage", unreadable);
    window.window = window;
    runInNewContext(platformScript("/x"), window);
    const { apis } = JSON.parse(sent[0]);
    expect(apis[PLATFORM_APIS.indexOf("localStorage")]).toBe("1");
    expect(apis[PLATFORM_APIS.indexOf("Navigator.prototype.usb")]).toBe("1");
    expect(apis[PLATFORM_APIS.indexOf("Navigator.prototype.hid")]).toBe("0");
  });

  test.each([
    ["webdriver", {}, { webdriver: true }],
    ["headless-ua", {}, { userAgent: CHROME.replace("Chrome/", "HeadlessChrome/") }],
    ["headless-brand", {}, { userAgentData: { brands: [{ brand: "HeadlessChrome" }] } }],
    ["puppeteer-binding", { puppeteer_foo: 1 }, {}],
    ["playwright-binding", { __playwright__binding__: 1 }, {}],
    ["chromedriver-globals", { cdc_adoQpoasnfa76pfcZLmcfl_Array: 1 }, {}],
    ["other-tool-globals", { Cypress: 1 }, {}],
    ["simulated-dom", { happyDOM: {} }, {}],
    ["puppeteer-viewport", { innerWidth: 800, innerHeight: 600 }, {}],
    ["playwright-viewport", { innerWidth: 1280, innerHeight: 720, outerWidth: 1290 }, {}],
    ["viewport-exceeds-window", { innerWidth: 1020 }, {}],
    ["no-window-frame", { outerWidth: 1000, outerHeight: 700 }, {}],
    ["no-pdf-viewer", {}, { pdfViewerEnabled: false }],
  ])("reports %s", (id, globals, nav) => {
    expect(run(globals, nav).signals).toContain(id);
  });

  test("window size and PDF hints are not asked of phones", () => {
    const phone = { userAgent: "Mozilla/5.0 (iPhone) Mobile Safari", pdfViewerEnabled: false };
    expect(run({ outerWidth: 1000, outerHeight: 700 }, phone).signals).toEqual([
      "webdriver-overridden",
    ]);
  });
});

describe("answers", () => {
  test("only the exact shape is accepted", () => {
    expect(parsePlatformAnswers(answers(["webdriver"]))).toEqual({
      apis: ALL,
      signals: ["webdriver"],
    });
    for (const bad of [
      "",
      "null",
      "[]",
      "{}",
      answers([], `${ALL}1`),
      answers([], ALL.slice(1)),
      answers([], ALL.replace("1", "2")),
      answers(["<script>"]),
      answers(["chrome-object-missing"]), // Worked out by the server, never sent by a page.
      JSON.stringify({ apis: ALL, signals: [1] }),
    ]) {
      expect(parsePlatformAnswers(bad), bad).toBeNull();
    }
  });

  test("a Chrome user agent without Chrome's own objects is a hint", () => {
    const apis = without("chrome", "Navigator.prototype.webdriver");
    const both = ["chrome-object-missing", "webdriver-removed"];
    expect(allSignals({ apis, signals: [] }, CHROME)).toEqual(both);
    expect(allSignals({ apis, signals: ["webdriver"] }, CHROME)).toEqual(["webdriver", ...both]);
    expect(allSignals({ apis, signals: [] }, "Mozilla/5.0 Firefox/150.0")).toEqual([]);
    expect(allSignals({ apis: ALL, signals: [] }, CHROME)).toEqual([]);
  });

  test("agents are named by family and major version, never by the full user agent", () => {
    expect(platformAgent(CHROME)).toBe("Chrome / Chromium 159");
    expect(platformAgent(`${CHROME} Edg/158.0.1.2`)).toBe("Edge 158");
    expect(platformAgent("Mozilla/5.0 (Android 16; Mobile) Firefox/150.0")).toBe(
      "Firefox 150 mobile",
    );
    expect(platformAgent("Mozilla/5.0 (compatible; Googlebot/2.1) Chrome/150.0.0.0")).toBe(
      "Googlebot",
    );
    expect(platformAgent("AcmeBot/1.2 (+https://acme.example/someone@example.com)")).toBe(
      "AcmeBot",
    );
    expect(platformAgent("something odd")).toBe("Other / Unclassified");
  });
});

describe("storage", () => {
  test("equal answers are one counted row that names no visitor", async () => {
    await recordPlatformAnswers(testDb(), trace({ id: "a" }), answers());
    await recordPlatformAnswers(testDb(), trace({ id: "b" }), answers(["no-window-frame"]));
    await recordPlatformAnswers(testDb(), trace({ id: "c" }), answers());
    const stored = await rows();
    expect(stored.map((r) => r.visits).sort()).toEqual([1, 2]);
    expect(stored.map((r) => r.example_trace)).toEqual([null, null]);
    expect(Object.keys(stored[0]).sort()).toEqual(
      ["day", "agent", "verified", "apis", "signals", "visits", "example_trace"].sort(),
    );
    expect(JSON.stringify(stored)).not.toMatch(/203\.0\.113\.9|Mozilla/);
  });

  test("a definite automation mark keeps an example trace", async () => {
    await recordPlatformAnswers(testDb(), trace({ id: "a" }), answers(["webdriver"]));
    expect((await rows())[0]).toMatchObject({ example_trace: "a", signals: "webdriver" });
  });

  test("late or malformed answers are not stored", async () => {
    const old = trace({ ts: Date.now() - PLATFORM_REPORT_MAX_AGE_MS - 1 });
    expect(await recordPlatformAnswers(testDb(), old, answers())).toBe(false);
    expect(await recordPlatformAnswers(testDb(), trace(), "{}")).toBe(false);
    expect(await countTable("platform_profiles")).toBe(0);
  });
});

describe("the probe route", () => {
  const mint = async () => {
    const res = await handler(
      req("/", { headers: { "user-agent": CHROME } }),
      testEnv(),
      connInfo("203.0.113.9"),
    );
    const [, id, secret] = /\/r\/([^/]+)\/([^/]+)\/main\.js/.exec(await res.text()) ?? [];
    return { id, secret };
  };
  const send = (path: string, body: string) =>
    handler(req(path, { method: "POST", body }), testEnv(), connInfo("203.0.113.9"));

  test("main.js asks, and an answer is counted without adding a hit to the public trace", async () => {
    const { id, secret } = await mint();
    const base = `/r/${id}/${secret}`;
    const js = await (
      await handler(req(`${base}/main.js`), testEnv(), connInfo("203.0.113.9"))
    ).text();
    expect(js).toContain(`beacon("${base}/platform"`);
    const before = (await listHits(testDb(), id)).length;
    const res = await send(`${base}/platform`, answers(["webdriver"]));
    expect(res.status).toBe(204);
    expect(await rows()).toMatchObject([{ agent: "Chrome / Chromium 159", visits: 1 }]);
    expect(await listHits(testDb(), id)).toHaveLength(before);
    expect(PROBE_KIND_BY_ASSET).not.toHaveProperty("platform");
    expect((await getTrace(testDb(), id))?.anomalyFlags ?? []).not.toContain("webdriver");
  });

  test("a wrong secret, an unknown trace, a GET and an oversized body store nothing", async () => {
    const { id, secret } = await mint();
    expect((await send(`/r/${id}/wrong/platform`, answers())).status).toBe(404);
    expect((await send(`/r/${id}/platform`, answers())).status).toBe(404);
    expect((await send(`/r-disallowed/${id}/${secret}/platform`, answers())).status).toBe(404);
    expect((await send("/r/nosuch/x/platform", answers())).status).toBe(204);
    const big = "x".repeat(MAX_PROBE_BODY_BYTES + 1);
    expect((await send(`/r/${id}/${secret}/platform`, big)).status).toBe(413);
    const get = await handler(
      req(`/r/${id}/${secret}/platform`),
      testEnv(),
      connInfo("203.0.113.9"),
    );
    expect(get.status).toBe(404);
    expect(await countTable("platform_profiles")).toBe(0);
  });
});

describe("the report", () => {
  test("automated and ordinary visits of the same browser are separate columns", async () => {
    const db = testDb();
    const noPush = without("PushManager");
    await recordPlatformAnswers(db, trace(), answers());
    await recordPlatformAnswers(db, trace(), answers());
    await recordPlatformAnswers(db, trace(), answers([], noPush));
    await recordPlatformAnswers(db, trace({ id: "auto" }), answers(["webdriver"], noPush));
    const { columns } = await platformReport(db);
    const push = PLATFORM_APIS.indexOf("PushManager");
    expect(columns.map((c) => [c.automated, c.visits, c.apis[push], c.exampleTrace])).toEqual([
      [false, 3, 2, null],
      [true, 1, 0, "auto"],
    ]);
    const html = platformReportHtml({ columns, truncated: false });
    expect(html).toContain("67%");
    expect(html).toContain('href="/trace/auto"');
    expect(html).toContain("Chrome / Chromium 159 (automated)");
  });

  test("old days are left out", async () => {
    const db = testDb();
    await recordPlatformAnswers(db, trace(), answers());
    const later = Date.now() + (PLATFORM_REPORT_DAYS + 2) * 86_400_000;
    expect((await platformReport(db, later)).columns).toEqual([]);
    expect(platformReportHtml({ columns: [], truncated: false })).toContain("No answers yet");
  });

  test("answers stored before an API was listed read as not asked", async () => {
    const db = testDb();
    await recordPlatformAnswers(db, trace(), answers());
    await db.prepare("UPDATE platform_profiles SET apis = substr(apis, 1, 5)").run();
    const report = await platformReport(db);
    expect(report.columns[0].asked.filter((n) => n > 0)).toHaveLength(5);
    expect(platformReportHtml(report)).toContain("not asked");
  });

  test("agent names from user agents are escaped", () => {
    const column = {
      agent: "<img src=x>",
      verified: "none",
      automated: false,
      visits: 1,
      apis: PLATFORM_APIS.map(() => 1),
      asked: PLATFORM_APIS.map(() => 1),
      signals: {},
      exampleTrace: null,
    };
    expect(platformReportHtml({ columns: [column], truncated: false })).not.toContain("<img");
  });
});

test("API names and signal ids are unique, and ids are safe to store as a list", () => {
  expect(new Set(PLATFORM_APIS).size).toBe(PLATFORM_APIS.length);
  const ids = AUTOMATION_SIGNALS.map((s) => s.id);
  expect(new Set(ids).size).toBe(ids.length);
  for (const id of ids) expect(id).toMatch(/^[a-z-]+$/);
});
