// api-calls.ts: what the shims note and send, what is stored, and what must never be.

import { runInNewContext } from "node:vm";
import { beforeEach, describe, expect, test } from "vitest";
import {
  API_CALL_FIRST_DAY,
  API_CALL_GROUPS,
  API_CALL_HOOKS,
  API_CALL_MAX_AGE_MS,
  API_CALL_REPORT_DAYS,
  apiCallReport,
  apiCallReportHtml,
  apiCallScript,
  COUNT_STEPS,
  DECOY_TOOL,
  parseApiCalls,
  recordApiCalls,
} from "../api-calls.ts";
import { PLATFORM_APIS, recordPlatformAnswers } from "../platform-apis.ts";
import { PROBE_KIND_BY_ASSET } from "../probes.ts";
import { handler, MAX_PROBE_BODY_BYTES } from "../server.ts";
import { listHits, type TraceRecord } from "../storage.ts";
import { clearDb, connInfo, countTable, req, testDb, testEnv } from "./testenv.ts";

const CHROME =
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
const answers = (...calls: [string, number][]) => JSON.stringify({ calls });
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
  (await testDb().prepare("SELECT * FROM api_call_profiles").all<Record<string, unknown>>())
    .results;

beforeEach(() => clearDb());

describe("the page script", () => {
  /** A fake page with a few of the wrapped APIs. `act` is a visitor's script. */
  function run(act: string, { fetchLater = false } = {}) {
    const sent: string[] = [];
    const queued: { body: string; signal: AbortSignal }[] = [];
    const timers: (() => void)[] = [];
    const page: Record<string, unknown> = {
      beacon: (url: string, body: string) => {
        expect(url).toBe("/r/a/b/api-calls");
        sent.push(body);
      },
      setTimeout: (fn: () => void) => timers.push(fn),
      AbortController,
    };
    if (fetchLater) {
      page.fetchLater = (_url: string, init: { body: string; signal: AbortSignal }) => {
        queued.push(init);
        return { activated: false };
      };
    }
    page.window = page;
    runInNewContext(
      `var handlers = {};
       var addEventListener = function (type, fn) { (handlers[type] = handlers[type] || []).push(fn); };
       var fire = function (type, e) { (handlers[type] || []).forEach(function (fn) { fn(e || {}); }); };
       var navigator = {};
       class EventTarget { dispatchEvent(e) { fire(e.type, e); return true; } }
       class Node extends EventTarget {}
       class Element extends Node {
         getBoundingClientRect() { return { width: 7 }; }
         querySelectorAll(s) { return [s]; }
       }
       class HTMLElement extends Element {
         get innerText() { return "private text"; }
         click() { this.dispatchEvent({ type: "click", isTrusted: false }); }
       }
       class HTMLInputElement extends HTMLElement {
         get value() { return this.v; }
         set value(v) { this.v = v; }
       }
       class IntersectionObserver { constructor(cb) { this.cb = cb; } }
       var document = { addEventListener() {}, visibilityState: "visible" };
       // Class declarations are not properties of the global object in a fresh context.
       Object.assign(window, { EventTarget, Node, Element, HTMLElement, HTMLInputElement, IntersectionObserver });
       var el = new HTMLInputElement();
       el.getBoundingClientRect();
       ${API_CALL_HOOKS}
       ${apiCallScript("/r/a/b/api-calls")}
       ${act}`,
      page,
    );
    return { sent, queued, timers };
  }
  const calls = (body: string) => {
    const parsed = parseApiCalls(body);
    expect(parsed, body).not.toBeNull();
    return Object.fromEntries(parsed!);
  };

  test("notes names in order with rounded counts, and nothing else", () => {
    const { sent } = run(`
      if (el.innerText !== "private text") throw new Error("broken getter");
      for (var i = 0; i < 150; i++) if (el.getBoundingClientRect().width !== 7) throw new Error("broken call");
      el.querySelectorAll("a.secret"); el.querySelectorAll("*");
      el.value = "secret"; if (el.v !== "secret") throw new Error("broken setter");
      var io = new window.IntersectionObserver(1);
      if (io.cb !== 1 || !(io instanceof IntersectionObserver)) throw new Error("broken constructor");
      fire("pagehide");`);
    expect(sent).toEqual([
      answers(
        ["innerText", 1],
        ["getBoundingClientRect", 100],
        ["querySelectorAll-star", 1],
        ["set-value", 1],
        ["IntersectionObserver", 1],
      ),
    ]);
    expect(parseApiCalls(sent[0])).not.toBeNull();
  });

  test("a visit without calls sends nothing, and neither do this page's own calls", () => {
    expect(
      run(
        `withoutNoting(function () { el.value = "1"; }); fire("click", { isTrusted: true }); fire("pagehide");`,
      ),
    ).toEqual({ sent: [], queued: [], timers: [] });
  });

  test("a script's event counts only when the call that made it could not be seen", () => {
    const seen = run(`el.click(); fire("pagehide");`).sent;
    expect(calls(seen[0])).toEqual({ click: 1 });
    const unseen = run(`fire("click", { isTrusted: false }); fire("pagehide");`).sent;
    expect(calls(unseen[0])).toEqual({ "untrusted-click": 1 });
  });

  test("sends one batch, at the time limit or when the page goes", () => {
    const { sent, timers } = run(`el.innerText; fire("pagehide"); el.click(); fire("pagehide");`);
    expect(timers).toHaveLength(1);
    timers[0]();
    expect(sent).toEqual([answers(["innerText", 1])]);
    const late = run("el.innerText;");
    late.timers[0]();
    expect(late.sent).toHaveLength(1);
  });

  test("with fetchLater, only the newest batch stays queued and no beacon is sent", () => {
    const { sent, queued } = run(`el.innerText; el.click(); fire("pagehide");`, {
      fetchLater: true,
    });
    expect(sent).toEqual([]);
    expect(queued.map((q) => q.signal.aborted)).toEqual([true, false]);
    expect(calls(queued[1].body)).toEqual({ innerText: 1, click: 1 });
  });
});

describe("answers", () => {
  test("only distinct known names with known counts are accepted", () => {
    expect(parseApiCalls(answers(["click", 10], ["focus", 1]))).toEqual([
      ["click", 10],
      ["focus", 1],
    ]);
    for (const bad of [
      "",
      "null",
      "[]",
      "{}",
      answers(),
      answers(["click", 3]),
      answers(["<script>", 1]),
      answers(["click", 1], ["click", 1]),
      JSON.stringify({ calls: [["click"]] }),
      JSON.stringify({ calls: [["click", 1, "text"]] }),
      JSON.stringify({ calls: [["click", "1"]] }),
    ]) {
      expect(parseApiCalls(bad), bad).toBeNull();
    }
  });
});

describe("storage", () => {
  test("equal answers are one counted row that names no visitor", async () => {
    await recordApiCalls(testDb(), trace({ id: "a" }), answers(["click", 1]));
    await recordApiCalls(testDb(), trace({ id: "b" }), answers(["click", 1]));
    const stored = await rows();
    expect(stored).toEqual([
      {
        day: new Date().toISOString().slice(0, 10),
        agent: "Chrome / Chromium 159",
        verified: "none",
        calls: "click:1",
        visits: 2,
        example_trace: null,
      },
    ]);
  });

  test("running one of our tools keeps an example trace", async () => {
    await recordApiCalls(testDb(), trace({ id: "a" }), answers([DECOY_TOOL, 1]));
    expect((await rows())[0]).toMatchObject({ example_trace: "a", calls: `${DECOY_TOOL}:1` });
  });

  test("late or malformed answers are not stored", async () => {
    const old = trace({ ts: Date.now() - API_CALL_MAX_AGE_MS - 1 });
    expect(await recordApiCalls(testDb(), old, answers(["click", 1]))).toBe(false);
    expect(await recordApiCalls(testDb(), trace(), "{}")).toBe(false);
    expect(await countTable("api_call_profiles")).toBe(0);
  });
});

describe("the probe route", () => {
  const PEER = "203.0.113.9";
  const mint = async () => {
    const res = await handler(
      req("/", { headers: { "user-agent": CHROME } }),
      testEnv(),
      connInfo(PEER),
    );
    const [, id, secret] = /\/r\/([^/]+)\/([^/]+)\/main\.js/.exec(await res.text()) ?? [];
    return { id, secret };
  };
  const send = (path: string, body: string) =>
    handler(req(path, { method: "POST", body }), testEnv(), connInfo(PEER));

  test("main.js installs the shims last, and a batch adds no hit to the public trace", async () => {
    const { id, secret } = await mint();
    const base = `/r/${id}/${secret}`;
    const js = await (await handler(req(`${base}/main.js`), testEnv(), connInfo(PEER))).text();
    expect(js.indexOf("installShim")).toBeGreaterThan(js.indexOf(`"${base}/timing"`));
    expect(js).toContain(`noteApiCall("${DECOY_TOOL}")`);
    const before = (await listHits(testDb(), id)).length;
    expect((await send(`${base}/api-calls`, answers(["innerText", 1]))).status).toBe(204);
    expect(await rows()).toMatchObject([{ agent: "Chrome / Chromium 159", visits: 1 }]);
    expect(await listHits(testDb(), id)).toHaveLength(before);
    expect(PROBE_KIND_BY_ASSET).not.toHaveProperty("api-calls");
  });

  test("a wrong secret, a GET and an oversized body store nothing", async () => {
    const { id, secret } = await mint();
    const body = answers(["click", 1]);
    expect((await send(`/r/${id}/wrong/api-calls`, body)).status).toBe(404);
    expect((await send(`/r-disallowed/${id}/${secret}/api-calls`, body)).status).toBe(404);
    const big = "x".repeat(MAX_PROBE_BODY_BYTES + 1);
    expect((await send(`/r/${id}/${secret}/api-calls`, big)).status).toBe(413);
    const get = await handler(req(`/r/${id}/${secret}/api-calls`), testEnv(), connInfo(PEER));
    expect(get.status).toBe(404);
    expect(await countTable("api_call_profiles")).toBe(0);
  });
});

describe("the report", () => {
  test("adds up visits, the highest count and the common orders, out of all that ran the script", async () => {
    const db = testDb();
    const all = JSON.stringify({ apis: "1".repeat(PLATFORM_APIS.length), signals: [] });
    for (let i = 0; i < 5; i++) await recordPlatformAnswers(db, trace(), all);
    await recordApiCalls(db, trace(), answers(["innerText", 1], ["click", 1]));
    await recordApiCalls(db, trace(), answers(["innerText", 100], ["click", 2]));
    await recordApiCalls(db, trace({ id: "tool" }), answers([DECOY_TOOL, 1]));
    const { agents } = await apiCallReport(db);
    expect(agents).toEqual([
      {
        agent: "Chrome / Chromium 159",
        verified: "none",
        visits: 3,
        scripted: 5,
        calls: {
          innerText: { visits: 2, most: 100 },
          click: { visits: 2, most: 2 },
          [DECOY_TOOL]: { visits: 1, most: 1 },
        },
        orders: [
          { calls: ["innerText", "click"], visits: 2 },
          { calls: [DECOY_TOOL], visits: 1 },
        ],
        exampleTrace: "tool",
      },
    ]);
    const html = apiCallReportHtml({ agents, truncated: false });
    expect(html).toContain("Visits with calls: 3 of 5 that ran JavaScript");
    expect(html).toContain("100 to 999 times");
    expect(html).toContain("innerText read, then click(). Visits: 2");
    expect(html).toContain('href="/trace/tool"');
  });

  test("visits on days without calls count in the total, and visits before the shims do not", async () => {
    const db = testDb();
    const day = (n: number) => Date.parse(API_CALL_FIRST_DAY) + n * 86_400_000;
    const all = JSON.stringify({ apis: "1".repeat(PLATFORM_APIS.length), signals: [] });
    for (const n of [-1, 0, 1, 2]) {
      await recordPlatformAnswers(db, trace({ ts: day(n) }), all, day(n));
    }
    await recordApiCalls(db, trace({ ts: day(2) }), answers(["click", 1]), day(2));
    expect((await apiCallReport(db, day(2))).agents).toMatchObject([{ visits: 1, scripted: 3 }]);
  });

  test("old days are left out", async () => {
    await recordApiCalls(testDb(), trace(), answers(["click", 1]));
    const later = Date.now() + (API_CALL_REPORT_DAYS + 2) * 86_400_000;
    const report = await apiCallReport(testDb(), later);
    expect(report.agents).toEqual([]);
    expect(apiCallReportHtml(report)).toContain("No calls yet");
  });

  test("agent names from user agents are escaped", () => {
    const agent = {
      agent: "<img src=x>",
      verified: "none",
      visits: 1,
      scripted: 1,
      calls: { click: { visits: 1, most: 1 } },
      orders: [{ calls: ["click"], visits: 1 }],
      exampleTrace: null,
    };
    expect(apiCallReportHtml({ agents: [agent], truncated: false })).not.toContain("<img");
  });
});

test("names are unique and safe to store as a list", () => {
  const ids = API_CALL_GROUPS.flatMap((g) => g.calls.map((c) => c.id));
  expect(new Set(ids).size).toBe(ids.length);
  for (const id of ids) expect(id).toMatch(/^[a-zA-Z-]+$/);
  expect(COUNT_STEPS).toEqual([...COUNT_STEPS].sort((a, b) => a - b));
});
