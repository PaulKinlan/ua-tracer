// Which platform APIs a user agent has, and which marks browser automation left behind.
//
// This is not a fingerprint, and these rules keep it that way:
// - The page asks only "does this name exist?" for a fixed list, and evaluates a fixed list of
//   yes/no automation checks. It never reads a feature's value, calls an API, draws, or prompts.
// - The answers are counted per day, agent and answer set. No address, trace id, time of day or
//   full user agent is stored with them. The one exception: a visit that carries a definite
//   automation mark keeps one example trace id, so its evidence can be opened.
// - Left out on purpose: canvas, WebGL and audio output, fonts, screen size, languages, hardware
//   counts, permission states, and traps for an attached debugger.
//
// The results are private: only the owner's page at `/_fabric/admin/platform` shows them.

import { ownerPage, plain } from "./fabric-admin.ts";
import { classifyAgentFamily, type TraceRecord } from "./storage.ts";
import { escapeHtml } from "./views.ts";

export interface ApiGroup {
  label: string;
  /** Dotted names from `window`. Each is checked with `in`, so no getter runs. */
  apis: readonly string[];
}

/**
 * Answers are stored as one character per name, in this order. Add a new group at the end, or a
 * new name at the end of the last group: any other change gives stored answers the wrong names.
 */
export const API_GROUPS: readonly ApiGroup[] = [
  {
    label: "DOM and components",
    apis: [
      "customElements",
      "Element.prototype.attachShadow",
      "MutationObserver",
      "IntersectionObserver",
      "ResizeObserver",
      "HTMLDialogElement",
      "HTMLElement.prototype.showPopover",
      "Element.prototype.setHTML",
      "Element.prototype.moveBefore",
      "Document.prototype.adoptedStyleSheets",
      "Document.prototype.startViewTransition",
      "Highlight",
      "Element.prototype.animate",
      "Element.prototype.requestFullscreen",
    ],
  },
  {
    label: "Navigation and scheduling",
    apis: [
      "navigation",
      "URLPattern",
      "requestIdleCallback",
      "scheduler",
      "IdleDetector",
      "PerformanceObserver",
      "ReportingObserver",
      "Temporal",
    ],
  },
  {
    label: "Storage",
    apis: [
      "localStorage",
      "indexedDB",
      "caches",
      "cookieStore",
      "StorageManager.prototype.getDirectory",
      "showOpenFilePicker",
      "Document.prototype.requestStorageAccess",
    ],
  },
  {
    label: "Workers and network",
    apis: [
      "Worker",
      "SharedWorker",
      "Navigator.prototype.serviceWorker",
      "OffscreenCanvas",
      "WebAssembly",
      "fetch",
      "fetchLater",
      "WebSocket",
      "WebTransport",
      "EventSource",
      "RTCPeerConnection",
      "BroadcastChannel",
      "CompressionStream",
      "Navigator.prototype.connection",
    ],
  },
  {
    label: "Graphics and media",
    apis: [
      "WebGL2RenderingContext",
      "Navigator.prototype.gpu",
      "AudioContext",
      "MediaRecorder",
      "MediaSource",
      "VideoDecoder",
      "Navigator.prototype.mediaDevices",
      "Navigator.prototype.mediaSession",
      "documentPictureInPicture",
      "RemotePlayback",
      "speechSynthesis",
      "SpeechRecognition",
      "webkitSpeechRecognition",
    ],
  },
  {
    label: "Device",
    apis: [
      "Navigator.prototype.geolocation",
      "Navigator.prototype.clipboard",
      "Navigator.prototype.share",
      "Navigator.prototype.wakeLock",
      "Navigator.prototype.vibrate",
      "Navigator.prototype.getGamepads",
      "Navigator.prototype.getBattery",
      "Navigator.prototype.bluetooth",
      "Navigator.prototype.usb",
      "Navigator.prototype.hid",
      "Navigator.prototype.serial",
      "Navigator.prototype.xr",
      "NDEFReader",
      "BarcodeDetector",
      "EyeDropper",
    ],
  },
  {
    label: "Notifications, identity and payments",
    apis: [
      "Notification",
      "PushManager",
      "Navigator.prototype.credentials",
      "PublicKeyCredential",
      "IdentityCredential",
      "DigitalCredential",
      "PaymentRequest",
    ],
  },
  {
    label: "Built-in AI and agents",
    apis: [
      "LanguageModel",
      "Summarizer",
      "Translator",
      "LanguageDetector",
      "Writer",
      "Rewriter",
      "Document.prototype.modelContext",
      "Navigator.prototype.modelContext",
    ],
  },
  {
    label: "Browser identity",
    apis: ["chrome", "Navigator.prototype.userAgentData", "Navigator.prototype.webdriver"],
  },
];

export const PLATFORM_APIS: readonly string[] = API_GROUPS.flatMap((g) => g.apis);

export interface AutomationSignal {
  id: string;
  label: string;
  /**
   * `definite`: the browser or tool says so itself, and an ordinary browser does not.
   * `hint`: a default of an automated browser that some people's browsers share.
   */
  strength: "definite" | "hint";
  /**
   * ES5 expression evaluated in the page, with `w` window, `n` navigator, `d` document, `g` a
   * function that tests every global name, and `desktop` a boolean. Left out when the server works
   * the signal out from the other answers and the claimed user agent.
   */
  js?: string;
}

// Checked on 2026-12-27 against Chrome 159 driven by Puppeteer 26 (plain, stealth plugin, headed),
// Playwright 1.63 (headless shell, new headless, headed) and ChromeDriver 159.
export const AUTOMATION_SIGNALS: readonly AutomationSignal[] = [
  {
    id: "webdriver",
    label: "navigator.webdriver is true (WebDriver, or Chrome's --enable-automation)",
    strength: "definite",
    js: "n.webdriver === true",
  },
  {
    id: "headless-ua",
    label: "HeadlessChrome in the page's user agent",
    strength: "definite",
    js: '/HeadlessChrome/.test(n.userAgent || "")',
  },
  {
    id: "headless-brand",
    label: "HeadlessChrome among the client hint brands",
    strength: "definite",
    js: "n.userAgentData && /HeadlessChrome/.test(JSON.stringify(n.userAgentData.brands))",
  },
  {
    id: "puppeteer-binding",
    label: "Puppeteer exposed a function to the page",
    strength: "definite",
    js: "g(/^puppeteer_/)",
  },
  {
    id: "playwright-binding",
    label: "Playwright exposed a function or script to the page",
    strength: "definite",
    js: "g(/^__(playwright|pw[A-Z_])/)",
  },
  {
    id: "chromedriver-globals",
    label: "ChromeDriver globals (Selenium)",
    strength: "definite",
    js: "g(/^\\$?cdc_[a-zA-Z0-9]+_/)",
  },
  {
    id: "other-tool-globals",
    label: "Globals of Cypress, PhantomJS, Nightmare or Chrome's own test harness",
    strength: "definite",
    js: "g(/^(Cypress|callPhantom|_phantom|__nightmare|domAutomation|domAutomationController)$/)",
  },
  {
    id: "simulated-dom",
    label: "jsdom or Happy DOM instead of a browser",
    strength: "definite",
    js: '"happyDOM" in w || /jsdom|HappyDOM/i.test(n.userAgent || "")',
  },
  {
    id: "webdriver-overridden",
    label: "navigator.webdriver replaced by a script",
    strength: "hint",
    js: 'Object.prototype.hasOwnProperty.call(n, "webdriver")',
  },
  {
    id: "create-element-overridden",
    label: "document.createElement replaced (Puppeteer's stealth plugin does this)",
    strength: "hint",
    js: 'Object.prototype.hasOwnProperty.call(d, "createElement")',
  },
  {
    id: "puppeteer-viewport",
    label: "Puppeteer's default 800x600 viewport",
    strength: "hint",
    js: "w.innerWidth === 800 && w.innerHeight === 600",
  },
  {
    id: "playwright-viewport",
    label: "Playwright's default 1280x720 viewport",
    strength: "hint",
    js: "w.innerWidth === 1280 && w.innerHeight === 720",
  },
  {
    id: "viewport-exceeds-window",
    label: "Page area larger than its own window (emulated viewport, or zoomed out)",
    strength: "hint",
    js: "desktop && w.outerWidth > 0 && (w.innerWidth > w.outerWidth || w.innerHeight > w.outerHeight)",
  },
  {
    id: "no-window-frame",
    label: "Window without tabs or toolbar (headless, or full screen)",
    strength: "hint",
    js: "desktop && w.innerWidth === w.outerWidth && w.innerHeight === w.outerHeight",
  },
  {
    id: "no-scrollbar-width",
    label: "Scrollbars take no space (--hide-scrollbars, or a Mac's default)",
    strength: "hint",
    js: "desktop && scrollbarsTakeNoSpace()",
  },
  {
    id: "no-pdf-viewer",
    label: "Desktop browser without a PDF viewer (Chrome's headless shell)",
    strength: "hint",
    js: "desktop && n.pdfViewerEnabled === false",
  },
  {
    id: "chrome-object-missing",
    label: "Claims desktop Chrome but has no window.chrome (Chrome's headless shell)",
    strength: "hint",
  },
  {
    id: "webdriver-removed",
    label: "Claims a recent Chrome but navigator.webdriver does not exist",
    strength: "hint",
  },
];

const PAGE_SIGNALS = new Set(AUTOMATION_SIGNALS.filter((s) => s.js).map((s) => s.id));
const DEFINITE = new Set(
  AUTOMATION_SIGNALS.filter((s) => s.strength === "definite").map((s) => s.id),
);

/**
 * The part of `main.js` that answers both lists. It runs inside that script's closure and uses its
 * `beacon(url, payload)`.
 */
export function platformScript(url: string): string {
  const checks = AUTOMATION_SIGNALS.filter((s) => s.js)
    .map((s) => `      ${JSON.stringify(s.id)}: function () { return ${s.js}; }`)
    .join(",\n");
  return `try {
    // (m) Which of a fixed list of APIs exist (names only, nothing is called), and whether the
    // browser shows signs of automation. Counted per agent, not per visitor.
    var platformApis = ${JSON.stringify(PLATFORM_APIS)};
    var apiExists = function (name) {
      try {
        var at = window;
        var parts = name.split(".");
        for (var pi = 0; pi < parts.length - 1; pi++) at = at[parts[pi]];
        return parts[parts.length - 1] in at;
      } catch (_e) { return false; }
    };
    var apiBits = "";
    for (var ai = 0; ai < platformApis.length; ai++) apiBits += apiExists(platformApis[ai]) ? "1" : "0";
    var w = window;
    var n = navigator;
    var d = document;
    var desktop = !/Mobi|Android|iPhone|iPad/i.test(n.userAgent || "") && !(n.maxTouchPoints > 1);
    var globalNames = Object.getOwnPropertyNames(w);
    var g = function (re) {
      for (var gi = 0; gi < globalNames.length; gi++) if (re.test(globalNames[gi])) return true;
      return false;
    };
    var scrollbarsTakeNoSpace = function () {
      var box = d.createElement("div");
      box.style.cssText = "position:absolute;left:-9999px;width:50px;height:50px;overflow:scroll";
      (d.body || d.documentElement).appendChild(box);
      var none = box.offsetWidth > 0 && box.offsetWidth === box.clientWidth;
      box.parentNode.removeChild(box);
      return none;
    };
    var signalChecks = {
${checks}
    };
    var found = [];
    for (var id in signalChecks) {
      try { if (signalChecks[id]()) found.push(id); } catch (_e) {}
    }
    beacon(${JSON.stringify(url)}, JSON.stringify({ apis: apiBits, signals: found }));
  } catch (_e) {}`;
}

const SCHEMA_SQL = `CREATE TABLE IF NOT EXISTS platform_profiles (
  day TEXT NOT NULL,
  agent TEXT NOT NULL,
  verified TEXT NOT NULL,
  apis TEXT NOT NULL,
  signals TEXT NOT NULL,
  visits INTEGER NOT NULL,
  example_trace TEXT,
  PRIMARY KEY (day, agent, verified, apis, signals)
) WITHOUT ROWID`;

let schemaEnsured = false;

export async function ensurePlatformSchema(db: D1Database): Promise<void> {
  if (schemaEnsured) return;
  await db.prepare(SCHEMA_SQL).run();
  schemaEnsured = true;
}

/** Test hook: forget that the schema was ensured in this isolate. */
export function resetPlatformSchemaFlag(): void {
  schemaEnsured = false;
}

/** Answers are taken only this soon after the page was served. */
export const PLATFORM_REPORT_MAX_AGE_MS = 10 * 60 * 1000;

/**
 * The name an answer is counted under: a browser with its major version, a known agent, or the
 * bot's own name. Never the full user agent, which can single a person out.
 */
export function platformAgent(ua: string, botName?: string | null): string {
  const family = classifyAgentFamily(ua, botName);
  if (family.category === "browser") {
    const version = {
      chrome: /(?:Chrome|CriOS)\/(\d{1,4})/,
      edge: /Edg\/(\d{1,4})/,
      firefox: /Firefox\/(\d{1,4})/,
      safari: /Version\/(\d{1,4})/,
    }[family.slug]?.exec(ua)?.[1];
    const mobile = /Mobi|Android|iPhone|iPad/i.test(ua) ? " mobile" : "";
    return `${family.label}${version ? ` ${version}` : ""}${mobile}`;
  }
  if (family.slug === "other-bots") {
    return /[a-z0-9_-]*(?:bot|crawler|spider)\b/i.exec(ua)?.[0].slice(0, 40) || family.label;
  }
  return family.label;
}

export interface PlatformAnswers {
  apis: string;
  signals: string[];
}

/** Returns null unless the body is exactly one answer per listed API and known signal names. */
export function parsePlatformAnswers(body: string): PlatformAnswers | null {
  let raw: { apis?: unknown; signals?: unknown } | null;
  try {
    raw = JSON.parse(body);
  } catch {
    return null;
  }
  if (!raw || typeof raw.apis !== "string" || !Array.isArray(raw.signals)) return null;
  if (raw.apis.length !== PLATFORM_APIS.length || !/^[01]+$/.test(raw.apis)) return null;
  if (!raw.signals.every((s) => typeof s === "string" && PAGE_SIGNALS.has(s))) return null;
  return { apis: raw.apis, signals: raw.signals };
}

/** The page's signals plus those that follow from the claimed user agent, in list order. */
export function allSignals(answers: PlatformAnswers, ua: string): string[] {
  const has = (api: string) => answers.apis[PLATFORM_APIS.indexOf(api)] === "1";
  const found = new Set(answers.signals);
  const chrome = Number(/Chrome\/(\d+)/.exec(ua)?.[1] ?? 0);
  if (chrome && !/Mobi|Android/i.test(ua) && !has("chrome")) found.add("chrome-object-missing");
  if (chrome >= 89 && !has("Navigator.prototype.webdriver")) found.add("webdriver-removed");
  return AUTOMATION_SIGNALS.map((s) => s.id).filter((id) => found.has(id));
}

/** Count one visit's answers. Returns false when they are malformed or too late. */
export async function recordPlatformAnswers(
  db: D1Database,
  trace: TraceRecord,
  body: string,
  now = Date.now(),
): Promise<boolean> {
  const answers = parsePlatformAnswers(body);
  if (!answers || now - trace.ts > PLATFORM_REPORT_MAX_AGE_MS) return false;
  const signals = allSignals(answers, trace.ua);
  await ensurePlatformSchema(db);
  await db
    .prepare(
      `INSERT INTO platform_profiles (day, agent, verified, apis, signals, visits, example_trace)
       VALUES (?, ?, ?, ?, ?, 1, ?)
       ON CONFLICT (day, agent, verified, apis, signals)
       DO UPDATE SET visits = visits + 1, example_trace = excluded.example_trace`,
    )
    .bind(
      new Date(now).toISOString().slice(0, 10),
      platformAgent(trace.ua, trace.verified?.bot),
      trace.verified?.status ?? "none",
      answers.apis,
      signals.join(","),
      signals.some((s) => DEFINITE.has(s)) ? trace.id : null,
    )
    .run();
  return true;
}

export const PLATFORM_REPORT_DAYS = 30;
/** Most rows one view of the report reads, newest days first. */
export const PLATFORM_REPORT_MAX_ROWS = 20_000;
/** Most agents shown side by side in the API table. */
const MAX_COLUMNS = 12;

export interface PlatformColumn {
  agent: string;
  verified: string;
  automated: boolean;
  visits: number;
  /** Visits that had each API, in `PLATFORM_APIS` order. */
  apis: number[];
  /** Visits that answered for each API: fewer than `visits` for one added to the list later. */
  asked: number[];
  signals: Record<string, number>;
  exampleTrace: string | null;
}

export interface PlatformReport {
  columns: PlatformColumn[];
  truncated: boolean;
}

/**
 * One column per agent, verdict, and whether a definite automation mark was seen. An automated
 * Chrome therefore sits beside an ordinary one of the same version, and what differs is visible.
 */
export async function platformReport(db: D1Database, now = Date.now()): Promise<PlatformReport> {
  await ensurePlatformSchema(db);
  const since = new Date(now - PLATFORM_REPORT_DAYS * 86_400_000).toISOString().slice(0, 10);
  const { results } = await db
    .prepare(
      `SELECT agent, verified, apis, signals, visits, example_trace FROM platform_profiles
       WHERE day >= ? ORDER BY day DESC LIMIT ${PLATFORM_REPORT_MAX_ROWS}`,
    )
    .bind(since)
    .all<{
      agent: string;
      verified: string;
      apis: string;
      signals: string;
      visits: number;
      example_trace: string | null;
    }>();
  const columns = new Map<string, PlatformColumn>();
  for (const row of results) {
    const signals = row.signals ? row.signals.split(",") : [];
    const automated = signals.some((s) => DEFINITE.has(s));
    const key = JSON.stringify([row.agent, row.verified, automated]);
    let column = columns.get(key);
    if (!column) {
      column = {
        agent: row.agent,
        verified: row.verified,
        automated,
        visits: 0,
        apis: PLATFORM_APIS.map(() => 0),
        asked: PLATFORM_APIS.map(() => 0),
        signals: {},
        exampleTrace: null,
      };
      columns.set(key, column);
    }
    const visits = Number(row.visits);
    column.visits += visits;
    column.exampleTrace ??= row.example_trace;
    for (let i = 0; i < row.apis.length && i < PLATFORM_APIS.length; i++) {
      column.asked[i] += visits;
      if (row.apis[i] === "1") column.apis[i] += visits;
    }
    for (const s of signals) column.signals[s] = (column.signals[s] ?? 0) + visits;
  }
  return {
    columns: [...columns.values()].sort((a, b) => b.visits - a.visits),
    truncated: results.length === PLATFORM_REPORT_MAX_ROWS,
  };
}

const VERDICTS: Record<string, string> = {
  verified: "verified",
  unverified: "not who it claims to be",
  unverifiable: "can't be verified",
};

function columnName(c: PlatformColumn): string {
  const notes = [VERDICTS[c.verified], c.automated ? "automated" : ""].filter(Boolean);
  return escapeHtml(c.agent + (notes.length ? ` (${notes.join(", ")})` : ""));
}

function share(count: number, of: number): string {
  if (of === 0) return "not asked";
  if (count === 0) return "no";
  if (count === of) return "yes";
  // Rounding must not turn "some" into none or all.
  return `${Math.min(99, Math.max(1, Math.round((100 * count) / of)))}%`;
}

/** The body of the owner's page. Agent names come from strangers' user agents and are escaped. */
export function platformReportHtml(report: PlatformReport): string {
  const intro = `<p>Which platform APIs each agent has, and signs that a browser is automated, over the
last ${PLATFORM_REPORT_DAYS} days. Only agents that run JavaScript can answer. The answers come from the
visitor's own browser, so a determined one can lie.</p>`;
  if (report.columns.length === 0) return `${intro}<p>No answers yet.</p>`;

  const agents = report.columns.map((c) => {
    const had = c.apis.filter((n) => n > 0).length;
    const seen = AUTOMATION_SIGNALS.filter((s) => c.signals[s.id]).map(
      (s) =>
        `<li>${escapeHtml(s.label)}: ${share(c.signals[s.id], c.visits)}${s.strength === "hint" ? " (hint)" : ""}</li>`,
    );
    const example = c.exampleTrace
      ? ` <a href="/trace/${encodeURIComponent(c.exampleTrace)}">Example trace</a>`
      : "";
    return `<article><h3>${columnName(c)}</h3>
<p>Visits: ${c.visits}. APIs seen: ${had} of ${PLATFORM_APIS.length}.${example}</p>
${seen.length ? `<ul>${seen.join("")}</ul>` : "<p>No signs of automation.</p>"}</article>`;
  });

  const shown = report.columns.slice(0, MAX_COLUMNS);
  let index = 0;
  const apiTables = API_GROUPS.map((group) => {
    const rows = group.apis.map((api) => {
      const i = index++;
      const cells = shown.map((c) => `<td>${share(c.apis[i], c.asked[i])}</td>`);
      return `<tr><th scope="row"><code>${escapeHtml(api.replace(".prototype", ""))}</code></th>${cells.join("")}</tr>`;
    });
    const head = ["API", ...shown.map(columnName)].map((h) => `<th scope="col">${h}</th>`);
    return `<h3>${group.label}</h3>
<div class="wide" tabindex="0" role="region" aria-label="${group.label}"><table>
<thead><tr>${head.join("")}</tr></thead>
<tbody>${rows.join("\n")}</tbody></table></div>`;
  });

  return `${intro}
<p>A hint alone proves nothing: people's browsers can show it too.</p>
${report.truncated ? "<p>There was more data than one page reads, so the oldest days are missing.</p>" : ""}
<h2>Agents</h2>
${agents.join("\n")}
<h2>APIs</h2>
<p>A name that exists may still not work. A percentage means visits differed.${
    report.columns.length > shown.length ? ` The ${shown.length} busiest agents are shown.` : ""
  }</p>
${apiTables.join("\n")}`;
}

/** `/_fabric/admin/platform`, or `?format=json` for agents. The caller has checked the sign-in. */
export async function platformOwnerReport(
  req: Request,
  db: D1Database,
  now: number,
): Promise<Response> {
  if (req.method !== "GET" && req.method !== "HEAD") return plain("Read only", 405);
  const report = await platformReport(db, now);
  if (new URL(req.url).searchParams.get("format") === "json") {
    return Response.json(
      { days: PLATFORM_REPORT_DAYS, names: PLATFORM_APIS, ...report },
      { headers: { "cache-control": "no-store" } },
    );
  }
  return ownerPage("Platform APIs and automation signs on ua-tracer", platformReportHtml(report));
}
