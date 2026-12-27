// Third-party fetch probes: does an agent fetch resources from another site, and which kinds?
//
// The homepage references a second origin that serves nothing but these probes. In production that is
// the Worker's own `*.workers.dev` address (`THIRD_PARTY_ORIGIN` in wrangler.jsonc). `workers.dev` is
// on the Public Suffix List, so browsers treat it as a different site from uatracer.com, not just a
// different origin. Unset the variable and the homepage has no third-party probes.
//
// Results have their own table instead of new `hits` kinds. The public pages, the change detector and
// the open dataset are all built from `hits` and `traces`, so none of them shows these results. The
// owner reads them at `/_fabric/admin/third-party`.
//
// A visit costs one row for the page that offered the probes and at most one per kind, however often
// a probe is fetched. The peer address is compared with the trace's and never stored.

import { ownerPage, plain } from "./fabric-admin.ts";
import { assetBase, GIF_1x1, makePng, WOFF2_FONT } from "./probes.ts";
import { classifyAgentFamily } from "./storage.ts";
import { escapeHtml } from "./views.ts";

export interface ThirdPartyEnv {
  DB: D1Database;
  /** Origin that serves the third-party probes, e.g. "https://name.account.workers.dev". */
  THIRD_PARTY_ORIGIN?: string;
}

interface ProbeSpec {
  kind: string;
  label: string;
  /** The first-party hit kind that tests the same ability, for a side-by-side reading. */
  firstParty: string;
}

/** Each asset on the third-party origin, and the kind its fetch records. */
export const THIRD_PARTY_PROBES: Readonly<Record<string, ProbeSpec>> = {
  "tp-image.png": { kind: "image", label: "Image", firstParty: "img" },
  "tp-style.css": { kind: "stylesheet", label: "Stylesheet", firstParty: "css" },
  "tp-css-image.png": { kind: "css-image", label: "Image from CSS", firstParty: "css-bg" },
  "tp-font.woff2": { kind: "font", label: "Font", firstParty: "css-font" },
  "tp-script.js": { kind: "script", label: "Script", firstParty: "js" },
  "tp-script-ran.gif": { kind: "script-ran", label: "Script ran", firstParty: "js-ran" },
  "tp-data.json": { kind: "fetch", label: "fetch() data", firstParty: "fetch-ran" },
  "tp-beacon": { kind: "beacon", label: "sendBeacon", firstParty: "timing" },
  "tp-frame.html": { kind: "frame", label: "Iframe", firstParty: "iframe" },
  "tp-frame-image.png": { kind: "frame-image", label: "Image in iframe", firstParty: "iframe-img" },
};
const PROBES = Object.values(THIRD_PARTY_PROBES);

/** Row written for every page that carried the probes, so a rate has a true denominator. */
const OFFERED = "offered";
const PATH = /^\/tp\/([0-9a-zA-Z_-]{1,64})\/([0-9a-zA-Z_-]{1,64})\/([a-z0-9.-]{1,32})$/;

const SCHEMA_SQL = `CREATE TABLE IF NOT EXISTS third_party_hits (
  trace_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  ts INTEGER NOT NULL,
  same_ip INTEGER,
  same_ua INTEGER,
  referrer TEXT,
  sec_fetch_site TEXT,
  sec_fetch_dest TEXT,
  PRIMARY KEY (trace_id, kind)
) WITHOUT ROWID`;

let schemaEnsured = false;

async function ensureSchema(db: D1Database): Promise<void> {
  if (schemaEnsured) return;
  await db.prepare(SCHEMA_SQL).run();
  schemaEnsured = true;
}

/** The configured origin in canonical form, safe to place in a header or in HTML; null when unset. */
export function thirdPartyOrigin(env: ThirdPartyEnv): string | null {
  if (!env.THIRD_PARTY_ORIGIN) return null;
  try {
    const url = new URL(env.THIRD_PARTY_ORIGIN);
    return url.protocol === "https:" || url.protocol === "http:" ? url.origin : null;
  } catch {
    return null;
  }
}

/** What the homepage's CSP must allow: the probe paths on that origin and nothing else there. */
export function thirdPartyCspSource(origin: string): string {
  return `${origin}/tp/`;
}

function probeBase(origin: string, id: string, secret: string): string {
  return `${origin}${assetBase(id, secret).replace(/^\/r\//, "/tp/")}`;
}

/**
 * The probes as they sit on the homepage. They come last, so a slow or blocked third party cannot
 * hold up the first-party probes. No `integrity`: this Worker serves the script, and its body differs
 * per trace.
 */
export function thirdPartyProbeHtml(origin: string, id: string, secret: string): string {
  const base = probeBase(origin, id, secret);
  return `<div aria-hidden="true" style="height:16px;overflow:hidden">
  <link rel="stylesheet" href="${base}/tp-style.css">
  <span class="ua-tracer-tp">&#xe000;</span>
  <img src="${base}/tp-image.png" width="8" height="8" alt="">
  <iframe src="${base}/tp-frame.html" width="16" height="16" tabindex="-1" title="ua-tracer third-party iframe probe" style="border:0"></iframe>
</div>
<script async src="${base}/tp-script.js"></script>
<script async src="/static/third-party.js" data-base="${base}"></script>
`;
}

/** Served first-party: a page's own code that calls another site, as an app calls its API. */
export const THIRD_PARTY_JS = `// ua-tracer: first-party script that calls a third-party origin
(function () {
  var base = document.currentScript && document.currentScript.getAttribute("data-base");
  if (!base) return;
  try {
    fetch(base + "/tp-data.json", { credentials: "omit" })
      .then(function (r) { return r.text(); })
      .catch(function () {});
  } catch (_e) {}
  try {
    navigator.sendBeacon(base + "/tp-beacon", "1");
  } catch (_e) {}
})();
`;

function assetBody(
  asset: string,
  base: string,
): { type: string; body: string | Uint8Array<ArrayBuffer> } {
  switch (asset) {
    case "tp-style.css":
      return {
        type: "text/css; charset=utf-8",
        body: `@font-face { font-family: "uatracertp"; src: url("${base}/tp-font.woff2") format("woff2"); }
.ua-tracer-tp { display: inline-block; width: 8px; height: 8px; font-family: "uatracertp", serif; background-image: url("${base}/tp-css-image.png"); }
`,
      };
    case "tp-font.woff2":
      return { type: "font/woff2", body: WOFF2_FONT };
    case "tp-script.js":
      return {
        type: "text/javascript; charset=utf-8",
        body: `// ua-tracer third-party script probe\nnew Image().src = ${JSON.stringify(`${base}/tp-script-ran.gif`)};\n`,
      };
    case "tp-script-ran.gif":
      return { type: "image/gif", body: GIF_1x1 };
    case "tp-data.json":
      return { type: "application/json", body: '{"ok":true}' };
    case "tp-frame.html":
      return {
        type: "text/html; charset=utf-8",
        body: `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>ua-tracer third-party iframe probe</title></head><body><img src="${base}/tp-frame-image.png" width="8" height="8" alt=""></body></html>`,
      };
    default:
      return { type: "image/png", body: makePng(8, 8, 124, 58, 237) };
  }
}

/** How much of the embedding page's address the agent sent along. */
function referrerDetail(raw: string | null): "none" | "origin" | "full" {
  if (!raw) return "none";
  // The homepage is `/`, so only a query shows that more than the origin was sent.
  return /^https?:\/\/[^/?#]+\/?$/i.test(raw) ? "origin" : "full";
}

const FETCH_METADATA = /^[a-z-]{1,24}$/;
const fetchMetadata = (value: string | null) =>
  value === null ? null : FETCH_METADATA.test(value) ? value : "invalid";

/** Note that the page for `traceId` carried the probes. */
export async function recordThirdPartyOffer(
  db: D1Database,
  traceId: string,
  ts: number,
): Promise<void> {
  await ensureSchema(db);
  await db
    .prepare("INSERT OR IGNORE INTO third_party_hits (trace_id, kind, ts) VALUES (?, ?, ?)")
    .bind(traceId, OFFERED, ts)
    .run();
}

export interface ThirdPartyContext {
  ip: string;
  /** Runs a write that the response does not depend on. */
  background(task: () => Promise<unknown>): Promise<void>;
  now?: number;
}

const notFound = () =>
  new Response("Not found", { status: 404, headers: { "cache-control": "no-store" } });

/**
 * Answer a request to the third-party origin, or return null when it is not one of ours: another
 * host, or any other path on this host, which keeps its redirect to the canonical domain.
 */
export async function handleThirdParty(
  req: Request,
  env: ThirdPartyEnv,
  ctx: ThirdPartyContext,
): Promise<Response | null> {
  const origin = thirdPartyOrigin(env);
  const url = new URL(req.url);
  if (origin === null || url.origin !== origin) return null;

  // Crawlers check robots.txt per host before they fetch a subresource. Answering here, instead of
  // through the redirect, keeps a crawler that ignores cross-host redirects from skipping the probes.
  if (url.pathname === "/robots.txt" && (req.method === "GET" || req.method === "HEAD")) {
    return new Response(req.method === "HEAD" ? null : "User-agent: *\nAllow: /\n", {
      headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
    });
  }
  if (!url.pathname.startsWith("/tp/")) return null;

  const match = url.pathname.match(PATH);
  const asset = match?.[3] ?? "";
  if (!match || !Object.hasOwn(THIRD_PARTY_PROBES, asset)) return notFound();
  const { kind } = THIRD_PARTY_PROBES[asset];
  const isBeacon = kind === "beacon";
  const allowed = isBeacon ? ["POST", "OPTIONS"] : ["GET", "HEAD", "OPTIONS"];
  if (req.method === "OPTIONS" || !allowed.includes(req.method)) {
    return new Response(null, {
      status: req.method === "OPTIONS" ? 204 : 405,
      headers: { allow: allowed.join(", "), "cache-control": "no-store" },
    });
  }

  const [, id, secret] = match;
  const trace = await env.DB.prepare("SELECT secret, ip, ua FROM traces WHERE id = ?")
    .bind(id)
    .first<{ secret: string | null; ip: string; ua: string }>();
  if (!trace?.secret || trace.secret !== secret) return notFound();

  // A HEAD asks about the resource without fetching it.
  if (req.method !== "HEAD") {
    const now = ctx.now ?? Date.now();
    await ctx.background(async () => {
      await ensureSchema(env.DB);
      await env.DB.prepare(
        `INSERT OR IGNORE INTO third_party_hits
           (trace_id, kind, ts, same_ip, same_ua, referrer, sec_fetch_site, sec_fetch_dest)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
        .bind(
          id,
          kind,
          now,
          ctx.ip === trace.ip ? 1 : 0,
          (req.headers.get("user-agent") ?? "") === trace.ua ? 1 : 0,
          referrerDetail(req.headers.get("referer")),
          fetchMetadata(req.headers.get("sec-fetch-site")),
          fetchMetadata(req.headers.get("sec-fetch-dest")),
        )
        .run();
    });
  }

  const headers = new Headers({
    "cache-control": "no-store",
    // Fonts and fetch() need CORS. Every body here is a fixed probe with nothing private in it.
    "access-control-allow-origin": "*",
    "cross-origin-resource-policy": "cross-origin",
    "x-content-type-options": "nosniff",
    "x-robots-tag": "noindex",
    "content-security-policy": `default-src 'none'; img-src ${thirdPartyCspSource(origin)}`,
  });
  if (isBeacon) return new Response(null, { status: 204, headers });
  const { type, body } = assetBody(asset, probeBase(origin, id, secret));
  headers.set("content-type", type);
  return new Response(req.method === "HEAD" ? null : body, { headers });
}

// ---------------------------------------------------------------------------
// The owner's report
// ---------------------------------------------------------------------------

export const THIRD_PARTY_REPORT_MAX_TRACES = 5000;
const DAY_MS = 24 * 60 * 60 * 1000;
const DAY_CHOICES = [1, 7, 30];

export interface ThirdPartyAgentRow {
  agent: string;
  /** Bot verification verdict, or "none" for an agent that claims no known bot. */
  status: string;
  traces: number;
  /** Visits that fetched at least one third-party probe. */
  anyThirdParty: number;
  /** Visits with a third-party fetch from an address other than the page's. */
  otherAddress: number;
  /** Visits that fetched each kind, from the third party and from this site. */
  kinds: Record<string, { thirdParty: number; firstParty: number }>;
}

export interface ThirdPartyReport {
  days: number;
  traces: number;
  /** True when the window holds more visits than one report reads. */
  truncated: boolean;
  agents: ThirdPartyAgentRow[];
}

/**
 * Per agent, how many recent visits fetched each kind from the third party and from this site. Reads
 * the newest visits through `idx_traces_ts_id` and then only their own rows by primary key.
 */
export async function thirdPartyReport(
  db: D1Database,
  days: number,
  now = Date.now(),
): Promise<ThirdPartyReport> {
  await ensureSchema(db);
  const { results } = await db
    .prepare(
      `SELECT t.ua, t.bot_name, t.verified_status, t.kinds_json,
              GROUP_CONCAT(h.kind) AS third_party, MIN(h.same_ip) AS same_ip
       FROM (SELECT id, ts, ua, bot_name, verified_status, kinds_json FROM traces
             WHERE ts >= ? ORDER BY ts DESC LIMIT ?) t
       JOIN third_party_hits h ON h.trace_id = t.id
       GROUP BY t.id`,
    )
    .bind(now - days * DAY_MS, THIRD_PARTY_REPORT_MAX_TRACES)
    .all<{
      ua: string;
      bot_name: string | null;
      verified_status: string | null;
      kinds_json: string;
      third_party: string;
      same_ip: number | null;
    }>();

  const agents = new Map<string, ThirdPartyAgentRow>();
  for (const row of results) {
    const agent = row.bot_name ?? classifyAgentFamily(row.ua).label;
    const status = row.verified_status ?? "none";
    const key = `${agent}\n${status}`;
    let entry = agents.get(key);
    if (!entry) {
      entry = {
        agent,
        status,
        traces: 0,
        anyThirdParty: 0,
        otherAddress: 0,
        kinds: Object.fromEntries(PROBES.map((p) => [p.kind, { thirdParty: 0, firstParty: 0 }])),
      };
      agents.set(key, entry);
    }
    const third = new Set(row.third_party.split(","));
    const first = new Set(JSON.parse(row.kinds_json) as string[]);
    entry.traces++;
    if (PROBES.some((p) => third.has(p.kind))) entry.anyThirdParty++;
    if (row.same_ip === 0) entry.otherAddress++;
    for (const p of PROBES) {
      if (third.has(p.kind)) entry.kinds[p.kind].thirdParty++;
      if (first.has(p.firstParty)) entry.kinds[p.kind].firstParty++;
    }
  }
  return {
    days,
    traces: results.length,
    truncated: results.length >= THIRD_PARTY_REPORT_MAX_TRACES,
    agents: [...agents.values()].sort(
      (a, b) => b.traces - a.traces || a.agent.localeCompare(b.agent),
    ),
  };
}

function reportHtml(report: ThirdPartyReport): string {
  const head = PROBES.map((p) => `<th scope="col">${p.label}</th>`).join("");
  const rows = report.agents.map((a) => {
    const cells = PROBES.map((p) => {
      const { thirdParty, firstParty } = a.kinds[p.kind];
      return `<td>${thirdParty} / ${firstParty}</td>`;
    });
    return `<tr><th scope="row">${escapeHtml(a.agent)}</th><td>${escapeHtml(a.status)}</td><td>${a.traces}</td><td>${a.anyThirdParty}</td>${cells.join("")}<td>${a.otherAddress}</td></tr>`;
  });
  const choices = DAY_CHOICES.map((d) =>
    d === report.days
      ? `<strong>${d} ${d === 1 ? "day" : "days"}</strong>`
      : `<a href="?days=${d}">${d} ${d === 1 ? "day" : "days"}</a>`,
  );
  return `<p><a href="/_fabric/admin">Owner page</a>. Period: ${choices.join(", ")}. <a href="?days=${report.days}&amp;format=json">JSON</a></p>
<p>${report.traces.toLocaleString("en")} visits carried the probes${report.truncated ? ", the most this page reads, so older ones are left out" : ""}. Each cell is the number of visits that fetched that kind from the third party / from this site.</p>
<div class="wide" tabindex="0" role="region" aria-label="Third-party fetches by agent"><table>
<thead><tr><th scope="col">Agent</th><th scope="col">IP check</th><th scope="col">Visits</th><th scope="col">Any third party</th>${head}<th scope="col">From another IP</th></tr></thead>
<tbody>${rows.join("") || `<tr><td colspan="${PROBES.length + 5}">No visits yet.</td></tr>`}</tbody>
</table></div>
<p>The "Script ran" and "Image from CSS" checks load an image, so an agent that skips images shows 0 there even if it ran the script or read the CSS. An agent can also fetch later than its visit, which adds to the visit's row.</p>`;
}

/** `/_fabric/admin/third-party`. `fabric.ts` has already checked who is asking. */
export async function thirdPartyOwnerReport(
  req: Request,
  db: D1Database,
  now: number,
): Promise<Response> {
  if (req.method !== "GET" && req.method !== "HEAD") return plain("Read only", 405);
  const params = new URL(req.url).searchParams;
  const asked = Number(params.get("days"));
  const report = await thirdPartyReport(db, DAY_CHOICES.includes(asked) ? asked : 7, now);
  if (params.get("format") === "json") {
    return Response.json(report, { headers: { "cache-control": "no-store" } });
  }
  return ownerPage("Third-party fetches on ua-tracer", reportHtml(report));
}
