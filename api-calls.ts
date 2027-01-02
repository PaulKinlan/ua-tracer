// Which page APIs a visitor's scripts call, in what order, and roughly how often.
//
// The homepage wraps a fixed list of browser APIs after its own script has run. An agent or an
// extension that reads the page, looks for things to click, acts, or uses WebMCP from the page's own
// JavaScript then shows up by the names it calls. The rules:
// - Only names from the list leave the page, with a rounded count, in order of first use. Arguments,
//   return values, selectors and text are never recorded.
// - One request per visit, and none at all when nothing was called.
// - Answers are counted per day, agent and answer. No address, time of day or full user agent is
//   stored. A visit that ran one of this page's own WebMCP tools keeps one example trace id.
// - Left out on purpose: shims on canvas, WebGL, navigator, network and storage APIs.
//
// What it cannot see: scripts in an isolated world (extension content scripts, and the click helpers
// of Puppeteer and Playwright), the accessibility tree, screenshots, and a browser's built-in agent
// listing WebMCP tools. Silence never means "no agent". Of those, only the synthetic events that an
// isolated script dispatches reach the page, so they are counted separately.
//
// The results are private: only the owner's page at `/_fabric/admin/api-calls` shows them.

import { ownerPage, plain } from "./fabric-admin.ts";
import { ensurePlatformSchema, platformAgent } from "./platform-apis.ts";
import type { TraceRecord } from "./storage.ts";
import { escapeHtml } from "./views.ts";

/**
 * How a name is observed. `call` wraps a method, `get` and `set` a property, `new` a constructor.
 * `untrusted` listens for an event that a script made, and `event` for one the browser sent to
 * `document.modelContext` or the window.
 */
type How = "call" | "get" | "set" | "new" | "untrusted" | "event";

interface Shim {
  how: How;
  /** Interfaces whose prototype holds the property, or `window` for the global object. */
  on?: readonly string[];
  /** The property, constructor or event name. */
  name: string;
  /** Count only calls whose first argument is exactly this. */
  arg?: string;
}

export interface ApiCall {
  /** What is stored. Never reuse or rename one. */
  id: string;
  label: string;
  /** Empty when `main.js` notes it itself. */
  shims: readonly Shim[];
}

export interface ApiCallGroup {
  label: string;
  calls: readonly ApiCall[];
}

const call = (name: string, ...on: string[]): Shim => ({ how: "call", on, name });
const made = (type: string): ApiCall => ({
  id: `untrusted-${type}`,
  label: `${type} event made by a script the page cannot see`,
  shims: [{ how: "untrusted", name: type }],
});

/** `main.js` notes these when one of this page's own WebMCP tools runs. */
export const DECOY_TOOL = "decoy-tool";
export const DECOY_FORM = "decoy-form";
const DEFINITE: ReadonlySet<string> = new Set([DECOY_TOOL, DECOY_FORM]);

// Chrome 159 has `ModelContext` (behind a flag or origin trial). `Tool.execute()` arrived in 160, and
// the draft spec of January 2027 renames the rest to `ToolManager` and `ToolSource`. Names a browser
// does not have are skipped.
export const API_CALL_GROUPS: readonly ApiCallGroup[] = [
  {
    label: "WebMCP",
    calls: [
      { id: DECOY_TOOL, label: "Ran our report_agent_visit tool", shims: [] },
      { id: DECOY_FORM, label: "Submitted our submit_agent_probe form as a tool", shims: [] },
      {
        id: "list-tools",
        label: "getTools() or new ToolSource()",
        shims: [call("getTools", "ModelContext"), { how: "new", name: "ToolSource" }],
      },
      {
        id: "execute-tool",
        label: "executeTool() or Tool.execute()",
        shims: [call("executeTool", "ModelContext"), call("execute", "Tool")],
      },
      {
        id: "register-tool",
        label: "registerTool(), not by this page",
        shims: [call("registerTool", "ModelContext", "ToolManager")],
      },
      {
        id: "toolchange-listener",
        label: "Listened for toolchange",
        shims: [
          { ...call("addEventListener", "ModelContext"), arg: "toolchange" },
          { how: "set", on: ["ModelContext"], name: "ontoolchange" },
          { ...call("addEventListener", "ToolSource"), arg: "change" },
          { how: "set", on: ["ToolSource"], name: "onchange" },
        ],
      },
      {
        id: "toolactivated",
        label: "toolactivated event",
        shims: [{ how: "event", name: "toolactivated" }],
      },
      {
        id: "toolcancel",
        label: "toolcancel event",
        shims: [{ how: "event", name: "toolcancel" }],
      },
    ],
  },
  {
    label: "Reading the page",
    calls: [
      {
        id: "innerText",
        label: "innerText read",
        shims: [{ how: "get", on: ["HTMLElement"], name: "innerText" }],
      },
      {
        id: "textContent",
        label: "textContent read",
        shims: [{ how: "get", on: ["Node"], name: "textContent" }],
      },
      {
        id: "outerHTML",
        label: "outerHTML read",
        shims: [{ how: "get", on: ["Element"], name: "outerHTML" }],
      },
      {
        id: "innerHTML",
        label: "innerHTML read",
        shims: [{ how: "get", on: ["Element", "ShadowRoot"], name: "innerHTML" }],
      },
      {
        id: "createTreeWalker",
        label: "createTreeWalker()",
        shims: [call("createTreeWalker", "Document")],
      },
      {
        id: "querySelectorAll-star",
        label: 'querySelectorAll("*")',
        shims: [
          { ...call("querySelectorAll", "Document", "Element", "DocumentFragment"), arg: "*" },
        ],
      },
      { id: "attachShadow", label: "attachShadow()", shims: [call("attachShadow", "Element")] },
      {
        id: "getSelection",
        label: "getSelection()",
        shims: [call("getSelection", "window", "Document")],
      },
    ],
  },
  {
    label: "Finding what can be clicked",
    calls: [
      {
        id: "getComputedStyle",
        label: "getComputedStyle()",
        shims: [call("getComputedStyle", "window")],
      },
      {
        id: "getBoundingClientRect",
        label: "getBoundingClientRect()",
        shims: [call("getBoundingClientRect", "Element")],
      },
      {
        id: "elementFromPoint",
        label: "elementFromPoint()",
        shims: [call("elementFromPoint", "Document", "ShadowRoot")],
      },
      {
        id: "checkVisibility",
        label: "checkVisibility()",
        shims: [call("checkVisibility", "Element")],
      },
      {
        id: "IntersectionObserver",
        label: "new IntersectionObserver()",
        shims: [{ how: "new", name: "IntersectionObserver" }],
      },
    ],
  },
  {
    label: "Acting",
    calls: [
      { id: "click", label: "click()", shims: [call("click", "HTMLElement")] },
      {
        id: "dispatchEvent",
        label: "dispatchEvent()",
        shims: [call("dispatchEvent", "EventTarget")],
      },
      { id: "focus", label: "focus()", shims: [call("focus", "HTMLElement", "SVGElement")] },
      {
        id: "scrollIntoView",
        label: "scrollIntoView()",
        shims: [call("scrollIntoView", "Element")],
      },
      {
        id: "set-value",
        label: "Set a form field's value",
        shims: [
          {
            how: "set",
            on: ["HTMLInputElement", "HTMLTextAreaElement", "HTMLSelectElement"],
            name: "value",
          },
        ],
      },
      {
        id: "requestSubmit",
        label: "requestSubmit()",
        shims: [call("requestSubmit", "HTMLFormElement")],
      },
      made("click"),
      made("pointerdown"),
      made("mousedown"),
      made("keydown"),
      made("input"),
      made("change"),
      made("submit"),
    ],
  },
];

const API_CALLS: readonly ApiCall[] = API_CALL_GROUPS.flatMap((g) => g.calls);
const LABELS: ReadonlyMap<string, string> = new Map(API_CALLS.map((c) => [c.id, c.label]));

/** Counts are rounded down to one of these in the page, so the exact number never leaves it. */
export const COUNT_STEPS: readonly number[] = [1, 2, 10, 100, 1000];
const STEP_LABELS: Readonly<Record<number, string>> = {
  1: "once",
  2: "2 to 9 times",
  10: "10 to 99 times",
  100: "100 to 999 times",
  1000: "1,000 times or more",
};

/** The batch leaves this long after the first call, or when the page does, whichever is sooner. */
export const API_CALL_WINDOW_MS = 60_000;

/** Goes at the top of `main.js`: what its own code uses before and after the shims are in place. */
export const API_CALL_HOOKS = `// Replaced in (n), once this script has finished its own work.
  var noteApiCall = function () {};
  var withoutNoting = function (fn) { fn(); };`;

/**
 * The part of `main.js` that installs the shims. It must run last, so that this script's own calls
 * are not counted. It uses that script's `beacon(url, payload)`.
 */
export function apiCallScript(url: string): string {
  const shims = API_CALLS.flatMap((c) =>
    c.shims.map((s) => [c.id, s.how, s.name, s.on ?? [], s.arg ?? null]),
  );
  return `try {
    // (n) Note which of a fixed list of APIs other scripts call from here on: names, rounded counts
    // and order of first use. Never arguments, values or text. Sent once, and only if any was called.
    var shims = ${JSON.stringify(shims)};
    var steps = ${JSON.stringify(COUNT_STEPS)};
    var canShim = typeof Proxy === "function" && typeof Reflect === "object";
    var callOrder = [];
    var callCounts = {};
    var depth = 0;
    var batchSent = false;
    var sendBy = 0;
    var pending = null;
    var later = typeof fetchLater === "function" ? fetchLater : null;

    var batch = function () {
      return JSON.stringify({ calls: callOrder.map(function (id) {
        var step = 1;
        for (var si = 0; si < steps.length; si++) if (callCounts[id] >= steps[si]) step = steps[si];
        return [id, step];
      }) });
    };
    var sendBatch = function () {
      if (batchSent || !callOrder.length) return;
      if (pending) {
        if (pending.result.activated) { batchSent = true; return; }
        pending.abort.abort();
      }
      batchSent = true;
      beacon(${JSON.stringify(url)}, batch());
    };
    // fetchLater still sends when an automated browser is closed without a pagehide event.
    var queueBatch = function () {
      if (!sendBy) {
        sendBy = Date.now() + ${API_CALL_WINDOW_MS};
        if (!later) setTimeout(sendBatch, ${API_CALL_WINDOW_MS});
      }
      if (!later) return;
      if (pending) {
        if (pending.result.activated) { batchSent = true; return; }
        pending.abort.abort();
        pending = null;
      }
      try {
        var abort = new AbortController();
        var result = later(${JSON.stringify(url)}, {
          method: "POST",
          body: batch(),
          headers: { "content-type": "application/json" },
          activateAfter: Math.max(0, sendBy - Date.now()),
          signal: abort.signal
        });
        pending = { abort: abort, result: result };
      } catch (_e) {
        later = null;
        setTimeout(sendBatch, Math.max(0, sendBy - Date.now()));
      }
    };
    noteApiCall = function (id) {
      try {
        if (batchSent) return;
        var count = (callCounts[id] || 0) + 1;
        callCounts[id] = count;
        if (count === 1) callOrder.push(id);
        if (steps.indexOf(count) !== -1) queueBatch();
      } catch (_e) {}
    };
    withoutNoting = function (fn) {
      depth++;
      try { fn(); } finally { depth--; }
    };

    // A Proxy keeps the function's name, length and source text, so nothing on the page breaks.
    // Only the outermost call counts: what a noted call sets off is not a second action.
    var wrap = function (id, fn, arg) {
      var noted = function (args, run) {
        if (arg !== null && args[0] !== arg) return run();
        if (depth === 0) noteApiCall(id);
        depth++;
        try { return run(); } finally { depth--; }
      };
      return new Proxy(fn, {
        apply: function (target, self, args) {
          return noted(args, function () { return Reflect.apply(target, self, args); });
        },
        construct: function (target, args, newTarget) {
          return noted(args, function () { return Reflect.construct(target, args, newTarget); });
        }
      });
    };
    var describe = function (owner, name) {
      for (var at = owner; at; at = Object.getPrototypeOf(at)) {
        var found = Object.getOwnPropertyDescriptor(at, name);
        if (found) return found;
      }
      return null;
    };
    var listen = function (target, type, fn) {
      if (target) target.addEventListener(type, fn, { capture: true, passive: true });
    };
    var modelContext = document.modelContext || navigator.modelContext;
    var installShim = function (id, how, name, owners, arg) {
      if (how === "untrusted") {
        listen(window, name, function (e) { if (!e.isTrusted && depth === 0) noteApiCall(id); });
        return;
      }
      if (how === "event") {
        // Chrome moved these from window to document.modelContext in version 156.
        listen(window, name, function () { noteApiCall(id); });
        listen(modelContext, name, function () { noteApiCall(id); });
        return;
      }
      var field = how === "get" || how === "set" ? how : "value";
      (how === "new" ? ["window"] : owners).forEach(function (ownerName) {
        try {
          var owner = ownerName === "window" ? window : window[ownerName] && window[ownerName].prototype;
          var property = owner && describe(owner, name);
          if (!property || typeof property[field] !== "function") return;
          property[field] = wrap(id, property[field], arg);
          Object.defineProperty(owner, name, property);
        } catch (_e) {}
      });
    };
    if (canShim) {
      for (var hi = 0; hi < shims.length; hi++) {
        try { installShim.apply(null, shims[hi]); } catch (_e) {}
      }
      var leaving = function () { if (!later) sendBatch(); };
      window.addEventListener("pagehide", leaving);
      document.addEventListener("visibilitychange", function () {
        if (document.visibilityState === "hidden") leaving();
      });
    }
  } catch (_e) {}`;
}

const SCHEMA_SQL = `CREATE TABLE IF NOT EXISTS api_call_profiles (
  day TEXT NOT NULL,
  agent TEXT NOT NULL,
  verified TEXT NOT NULL,
  calls TEXT NOT NULL,
  visits INTEGER NOT NULL,
  example_trace TEXT,
  PRIMARY KEY (day, agent, verified, calls)
) WITHOUT ROWID`;

let schemaEnsured = false;

async function ensureApiCallSchema(db: D1Database): Promise<void> {
  if (schemaEnsured) return;
  await db.prepare(SCHEMA_SQL).run();
  schemaEnsured = true;
}

/** Answers are taken only this soon after the page was served. An agent may take a while to act. */
export const API_CALL_MAX_AGE_MS = 60 * 60 * 1000;

/** Returns null unless the body is a list of distinct known names, each with a known count step. */
export function parseApiCalls(body: string): [string, number][] | null {
  let raw: { calls?: unknown } | null;
  try {
    raw = JSON.parse(body);
  } catch {
    return null;
  }
  const calls = raw?.calls;
  if (!Array.isArray(calls) || calls.length === 0 || calls.length > API_CALLS.length) return null;
  const seen = new Set<string>();
  for (const entry of calls) {
    if (!Array.isArray(entry) || entry.length !== 2) return null;
    const [id, count] = entry;
    if (!LABELS.has(id) || seen.has(id) || !COUNT_STEPS.includes(count)) return null;
    seen.add(id);
  }
  return calls as [string, number][];
}

/** Count one visit's calls. Returns false when they are malformed or too late. */
export async function recordApiCalls(
  db: D1Database,
  trace: TraceRecord,
  body: string,
  now = Date.now(),
): Promise<boolean> {
  const calls = parseApiCalls(body);
  if (!calls || now - trace.ts > API_CALL_MAX_AGE_MS) return false;
  await ensureApiCallSchema(db);
  await db
    .prepare(
      `INSERT INTO api_call_profiles (day, agent, verified, calls, visits, example_trace)
       VALUES (?, ?, ?, ?, 1, ?)
       ON CONFLICT (day, agent, verified, calls)
       DO UPDATE SET visits = visits + 1, example_trace = excluded.example_trace`,
    )
    .bind(
      new Date(now).toISOString().slice(0, 10),
      platformAgent(trace.ua, trace.verified?.bot),
      trace.verified?.status ?? "none",
      calls.map(([id, count]) => `${id}:${count}`).join(","),
      calls.some(([id]) => DEFINITE.has(id)) ? trace.id : null,
    )
    .run();
  return true;
}

export const API_CALL_REPORT_DAYS = 30;
/** The day these counts began. Visits before it ran the page's script without the shims. */
export const API_CALL_FIRST_DAY = "2027-01-02";
/** Most rows one view of the report reads, newest days first. */
export const API_CALL_REPORT_MAX_ROWS = 20_000;
/** Most call orders shown per agent. */
const MAX_ORDERS = 5;

export interface ApiCallAgent {
  agent: string;
  verified: string;
  /** Visits in which at least one listed API was called. */
  visits: number;
  /** Visits that ran the page's script since these counts began, whether or not they called any. */
  scripted: number;
  /** Per name: visits that called it, and the highest count step seen in one visit. */
  calls: Record<string, { visits: number; most: number }>;
  orders: { calls: string[]; visits: number }[];
  exampleTrace: string | null;
}

export interface ApiCallReport {
  agents: ApiCallAgent[];
  truncated: boolean;
}

export async function apiCallReport(db: D1Database, now = Date.now()): Promise<ApiCallReport> {
  await ensureApiCallSchema(db);
  await ensurePlatformSchema(db);
  const since = new Date(now - API_CALL_REPORT_DAYS * 86_400_000).toISOString().slice(0, 10);
  const { results } = await db
    .prepare(
      `SELECT day, agent, verified, calls, visits, example_trace FROM api_call_profiles
       WHERE day >= ? ORDER BY day DESC LIMIT ${API_CALL_REPORT_MAX_ROWS}`,
    )
    .bind(since)
    .all<{
      day: string;
      agent: string;
      verified: string;
      calls: string;
      visits: number;
      example_trace: string | null;
    }>();
  if (results.length === 0) return { agents: [], truncated: false };

  const agents = new Map<string, ApiCallAgent & { byOrder: Map<string, number> }>();
  for (const row of results) {
    const key = JSON.stringify([row.agent, row.verified]);
    let agent = agents.get(key);
    if (!agent) {
      agent = {
        agent: row.agent,
        verified: row.verified,
        visits: 0,
        scripted: 0,
        calls: {},
        orders: [],
        exampleTrace: null,
        byOrder: new Map(),
      };
      agents.set(key, agent);
    }
    const visits = Number(row.visits);
    agent.visits += visits;
    agent.exampleTrace ??= row.example_trace;
    const names: string[] = [];
    for (const entry of row.calls.split(",")) {
      const [id, count] = entry.split(":");
      names.push(id);
      agent.calls[id] ??= { visits: 0, most: 0 };
      agent.calls[id].visits += visits;
      agent.calls[id].most = Math.max(agent.calls[id].most, Number(count));
    }
    const order = names.join(",");
    agent.byOrder.set(order, (agent.byOrder.get(order) ?? 0) + visits);
  }

  // The platform check answers on every visit that runs the script, so it supplies the total. It
  // covers days on which nothing was called too, unless this read stopped short of them.
  const truncated = results.length === API_CALL_REPORT_MAX_ROWS;
  const from = truncated ? results[results.length - 1].day : since;
  const totals = await db
    .prepare(
      `SELECT agent, verified, SUM(visits) AS visits FROM platform_profiles
       WHERE day >= ? GROUP BY agent, verified`,
    )
    .bind(from > API_CALL_FIRST_DAY ? from : API_CALL_FIRST_DAY)
    .all<{ agent: string; verified: string; visits: number }>();
  for (const row of totals.results) {
    const agent = agents.get(JSON.stringify([row.agent, row.verified]));
    if (agent) agent.scripted = Number(row.visits);
  }

  return {
    agents: [...agents.values()]
      .map(({ byOrder, ...agent }) => ({
        ...agent,
        orders: [...byOrder]
          .sort((a, b) => b[1] - a[1])
          .slice(0, MAX_ORDERS)
          .map(([order, visits]) => ({ calls: order.split(","), visits })),
      }))
      .sort((a, b) => b.visits - a.visits),
    truncated,
  };
}

const VERDICTS: Record<string, string> = {
  verified: " (verified)",
  unverified: " (not who it claims to be)",
  unverifiable: " (can't be verified)",
};

/** The body of the owner's page. Agent names come from strangers' user agents and are escaped. */
export function apiCallReportHtml(report: ApiCallReport): string {
  const intro = `<p>Which page APIs scripts called on the homepage over the last ${API_CALL_REPORT_DAYS} days,
apart from this site's own. Recording stops a minute after a visit's first call.</p>
<p>Not seen: extension content scripts, accessibility tree reads, screenshots, and a built-in agent that only
lists the WebMCP tools. So an agent missing here may still have been at work. The reverse holds too: a
person's extension or password manager can make these calls. Only running one of our WebMCP tools points
clearly to an agent.</p>`;
  if (report.agents.length === 0) return `${intro}<p>No calls yet.</p>`;

  const agents = report.agents.map((a) => {
    const name = escapeHtml(a.agent + (VERDICTS[a.verified] ?? ""));
    const rows = API_CALL_GROUPS.flatMap((group) =>
      group.calls
        .filter((c) => a.calls[c.id])
        .map(
          (c) =>
            `<tr><td>${escapeHtml(group.label)}</td><th scope="row">${escapeHtml(c.label)}</th><td>${a.calls[c.id].visits}</td><td>${STEP_LABELS[a.calls[c.id].most] ?? ""}</td></tr>`,
        ),
    );
    const orders = a.orders.map(
      (o) =>
        `<li>${o.calls.map((id) => escapeHtml(LABELS.get(id) ?? id)).join(", then ")}. Visits: ${o.visits}</li>`,
    );
    const of = a.scripted >= a.visits ? ` of ${a.scripted} that ran JavaScript` : "";
    const example = a.exampleTrace
      ? ` <a href="/trace/${encodeURIComponent(a.exampleTrace)}">Example trace</a>`
      : "";
    return `<article><h2>${name}</h2>
<p>Visits with calls: ${a.visits}${of}.${example}</p>
<div class="wide" tabindex="0" role="region" aria-label="APIs called by ${name}"><table>
<thead><tr><th scope="col">Group</th><th scope="col">API</th><th scope="col">Visits</th><th scope="col">Most in one visit</th></tr></thead>
<tbody>${rows.join("\n")}</tbody></table></div>
<h3>Most common order of first use</h3>
<ol>${orders.join("")}</ol></article>`;
  });
  return `${intro}
${report.truncated ? "<p>There was more data than one page reads, so the oldest days are missing.</p>" : ""}
${agents.join("\n")}`;
}

/** `/_fabric/admin/api-calls`, or `?format=json` for agents. The caller has checked the sign-in. */
export async function apiCallOwnerReport(
  req: Request,
  db: D1Database,
  now: number,
): Promise<Response> {
  if (req.method !== "GET" && req.method !== "HEAD") return plain("Read only", 405);
  const report = await apiCallReport(db, now);
  if (new URL(req.url).searchParams.get("format") === "json") {
    return Response.json(
      { days: API_CALL_REPORT_DAYS, names: Object.fromEntries(LABELS), ...report },
      { headers: { "cache-control": "no-store" } },
    );
  }
  return ownerPage("Page API calls on ua-tracer", apiCallReportHtml(report));
}
