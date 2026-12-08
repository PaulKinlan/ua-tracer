// Private labelled test links: someone testing their own agent creates a link with a label, points
// the agent at `/?l={linkId}`, and reads only the traces that link produced at a private results
// URL `/links/{viewToken}`. Both ids are random and unguessable. The traces themselves are normal
// public traces; only the grouping and the label are private.
//
// Storage is two small tables the Worker creates on first use (`migrations/0007_test_links.sql`
// mirrors them). A visit through a link costs one extra insert; a results page reads at most
// `TEST_LINK_RESULTS_LIMIT` traces by primary key.

import { hashPeerIp } from "./changes.ts";
import { type BuildInfo, escapeHtml, fmtTs, pageShell } from "./views.ts";

export const TEST_LINK_TTL_MS = 30 * 24 * 60 * 60 * 1000;
export const TEST_LINK_MAX_PER_IP_HOUR = 10;
export const TEST_LINK_LABEL_MAX = 80;
export const TEST_LINK_RESULTS_LIMIT = 200;
const LINK_ID_RE = /^[A-Za-z0-9_-]{16,64}$/;

const TEST_LINK_SCHEMA_SQL = [
  `CREATE TABLE IF NOT EXISTS test_links (
  id TEXT PRIMARY KEY,
  view_token TEXT NOT NULL UNIQUE,
  label TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  ip_hash TEXT
)`,
  "CREATE INDEX IF NOT EXISTS idx_test_links_ip_created ON test_links (ip_hash, created_at DESC)",
  "CREATE INDEX IF NOT EXISTS idx_test_links_expires ON test_links (expires_at)",
  `CREATE TABLE IF NOT EXISTS test_link_traces (
  link_id TEXT NOT NULL,
  trace_id TEXT NOT NULL,
  ts INTEGER NOT NULL,
  PRIMARY KEY (link_id, trace_id)
)`,
  "CREATE INDEX IF NOT EXISTS idx_test_link_traces_link_ts ON test_link_traces (link_id, ts DESC)",
];

let schemaEnsured = false;

export async function ensureTestLinkSchema(db: D1Database): Promise<void> {
  if (schemaEnsured) return;
  for (const sql of TEST_LINK_SCHEMA_SQL) await db.prepare(sql).run();
  schemaEnsured = true;
}

/** Test hook: forget that the schema was ensured in this isolate. */
export function resetTestLinkSchemaFlag(): void {
  schemaEnsured = false;
}

function randomToken(bytes: number): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return btoa(String.fromCharCode(...buf))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

export function isTestLinkId(raw: string | null | undefined): raw is string {
  return typeof raw === "string" && LINK_ID_RE.test(raw);
}

export function cleanLabel(raw: string | null | undefined): string | null {
  const label = [...(raw ?? "")]
    .map((ch) => (ch.charCodeAt(0) < 0x20 || ch.charCodeAt(0) === 0x7f ? " " : ch))
    .join("")
    .trim()
    .slice(0, TEST_LINK_LABEL_MAX);
  return label.length > 0 ? label : null;
}

export interface TestLink {
  id: string;
  viewToken: string;
  label: string;
  createdAt: number;
  expiresAt: number;
}

export type CreateTestLinkResult =
  | { ok: true; link: TestLink }
  | { ok: false; status: number; message: string };

export async function createTestLink(
  db: D1Database,
  input: { label: string | null | undefined; peerIp?: string | null },
  now = Date.now(),
): Promise<CreateTestLinkResult> {
  const label = cleanLabel(input.label);
  if (!label) return { ok: false, status: 400, message: "Give the link a label." };
  await ensureTestLinkSchema(db);
  const ipHash = await hashPeerIp(input.peerIp);
  // Expired links (and their trace mapping) are removed a few at a time as new ones are created.
  const expired = await db
    .prepare("SELECT id FROM test_links WHERE expires_at < ? LIMIT 20")
    .bind(now)
    .all<{ id: string }>();
  for (const { id } of expired.results ?? []) {
    await db.batch([
      db.prepare("DELETE FROM test_link_traces WHERE link_id = ?").bind(id),
      db.prepare("DELETE FROM test_links WHERE id = ?").bind(id),
    ]);
  }
  const link: TestLink = {
    id: randomToken(12),
    viewToken: randomToken(24),
    label,
    createdAt: now,
    expiresAt: now + TEST_LINK_TTL_MS,
  };
  // The per-address cap is checked inside the INSERT, so concurrent requests can't all pass a
  // separate count and overshoot it.
  const res = await db
    .prepare(
      `INSERT INTO test_links (id, view_token, label, created_at, expires_at, ip_hash)
       SELECT ?, ?, ?, ?, ?, ?
       WHERE ? IS NULL
          OR (SELECT COUNT(*) FROM test_links WHERE ip_hash = ? AND created_at >= ?) < ?`,
    )
    .bind(
      link.id,
      link.viewToken,
      link.label,
      link.createdAt,
      link.expiresAt,
      ipHash,
      ipHash,
      ipHash,
      now - 60 * 60 * 1000,
      TEST_LINK_MAX_PER_IP_HOUR,
    )
    .run();
  if (!res.meta?.changes) {
    return {
      ok: false,
      status: 429,
      message: "Too many test links from this address. Try again in an hour.",
    };
  }
  return { ok: true, link };
}

/** Tie a freshly minted trace to a live test link. Unknown or expired ids are ignored. */
export async function recordTestLinkVisit(
  db: D1Database,
  linkId: string,
  traceId: string,
  ts: number,
): Promise<boolean> {
  if (!isTestLinkId(linkId)) return false;
  try {
    const res = await db
      .prepare(
        `INSERT OR IGNORE INTO test_link_traces (link_id, trace_id, ts)
         SELECT id, ?, ? FROM test_links WHERE id = ? AND expires_at >= ?`,
      )
      .bind(traceId, ts, linkId, ts)
      .run();
    return Number(res.meta?.changes ?? 0) > 0;
  } catch {
    return false; // No table yet means no link can exist.
  }
}

export interface TestLinkTrace {
  id: string;
  ts: number;
  ua: string;
  botName: string | null;
  verifiedStatus: string | null;
  assetCount: number;
  jsRan: boolean;
  kinds: string[];
}

export interface TestLinkResults {
  link: TestLink;
  traces: TestLinkTrace[];
}

export async function testLinkResults(
  db: D1Database,
  viewToken: string,
  now = Date.now(),
): Promise<TestLinkResults | null> {
  if (!isTestLinkId(viewToken)) return null;
  let row: {
    id: string;
    view_token: string;
    label: string;
    created_at: number;
    expires_at: number;
  } | null;
  try {
    row = await db
      .prepare(
        "SELECT id, view_token, label, created_at, expires_at FROM test_links WHERE view_token = ?",
      )
      .bind(viewToken)
      .first();
  } catch {
    return null;
  }
  if (!row || Number(row.expires_at) < now) return null;
  const traces = await db
    .prepare(
      `SELECT t.id, t.ts, t.ua, t.bot_name, t.verified_status, t.asset_count, t.js_ran, t.kinds_json
       FROM test_link_traces l JOIN traces t ON t.id = l.trace_id
       WHERE l.link_id = ?
       ORDER BY l.ts DESC
       LIMIT ${TEST_LINK_RESULTS_LIMIT}`,
    )
    .bind(row.id)
    .all<{
      id: string;
      ts: number;
      ua: string;
      bot_name: string | null;
      verified_status: string | null;
      asset_count: number;
      js_ran: number;
      kinds_json: string;
    }>();
  return {
    link: {
      id: row.id,
      viewToken: row.view_token,
      label: row.label,
      createdAt: Number(row.created_at),
      expiresAt: Number(row.expires_at),
    },
    traces: (traces.results ?? []).map((t) => {
      let kinds: string[] = [];
      try {
        const v = JSON.parse(t.kinds_json);
        if (Array.isArray(v)) kinds = v.map(String);
      } catch {
        // keep empty
      }
      return {
        id: t.id,
        ts: Number(t.ts),
        ua: t.ua,
        botName: t.bot_name,
        verifiedStatus: t.verified_status,
        assetCount: Number(t.asset_count),
        jsRan: Number(t.js_ran) === 1,
        kinds,
      };
    }),
  };
}

const FORM_STYLE = `
.tl-form { display: flex; flex-wrap: wrap; gap: 0.6em; align-items: flex-end; margin: 1em 0; }
.tl-form label { display: flex; flex-direction: column; gap: 0.3em; font-weight: 600; font-size: 0.88em; flex: 1 1 260px; }
.tl-form input { padding: 0.5em 0.7em; border: 1px solid var(--border); border-radius: 6px; background: var(--background); color: var(--color); }
.tl-form button { padding: 0.5em 1.05em; border-radius: 999px; border: 1px solid #1a56b0; background: #1a56b0; color: #fff; font-weight: 600; cursor: pointer; }
.tl-url { display: block; padding: 0.6em 0.8em; background: var(--bg-secondary); border: 1px solid var(--border); border-radius: 6px; word-break: break-all; }`;

export function testLinksFormHtml(build?: BuildInfo, error?: string): string {
  const body = `
<section class="explainer">
  <h2 style="margin-top:0">Private test links</h2>
  <p>Testing your own crawler or agent? Make a labelled link, point the agent at it, and see only the traces it produced
  on a private results page. Links last 30 days.</p>
  <p style="margin-bottom:0">The traces are ordinary ua-tracer traces and also appear in the public lists and stats.
  Only the label and the grouping are private: anyone with the results link can see them, so share it with care.
  Each link also gets a fresh unique URL, which makes it ideal for testing <strong>social media preview bots</strong> (X / Twitterbot, Bluesky, LinkedIn, Slack, Discord, Facebook) past multi-day card caches.</p>
</section>
${error ? `<p class="badge unverified">${escapeHtml(error)}</p>` : ""}
<form class="tl-form" method="post" action="/api/test-links">
  <label>Label
    <input type="text" name="label" required maxlength="${TEST_LINK_LABEL_MAX}" placeholder="my-agent v0.3, staging run">
  </label>
  <button type="submit">Create link</button>
</form>
<p class="muted" style="font-size:0.86em">API: <code>POST /api/test-links</code> with JSON <code>{"label":"..."}</code> returns
<code>visitUrl</code>, <code>resultsUrl</code> and <code>apiUrl</code>.</p>`;
  return pageShell(
    "Private test links · ua-tracer",
    body,
    "/links",
    `<style>${FORM_STYLE}</style>`,
    build,
  );
}

export function testLinkUrls(link: TestLink, origin: string) {
  return {
    visitUrl: `${origin}/?l=${link.id}`,
    resultsUrl: `${origin}/links/${link.viewToken}`,
    apiUrl: `${origin}/api/links/${link.viewToken}`,
  };
}

export function testLinkCreatedHtml(link: TestLink, origin: string, build?: BuildInfo): string {
  const urls = testLinkUrls(link, origin);
  const body = `
<section class="explainer">
  <h2 style="margin-top:0">Test link created: ${escapeHtml(link.label)}</h2>
  <p>Point your agent at this URL. Every visit mints a trace tied to this link:</p>
  <code class="tl-url">${escapeHtml(urls.visitUrl)}</code>
  <p>Your private results page. Keep it; it is not shown again:</p>
  <code class="tl-url"><a href="${escapeHtml(urls.resultsUrl)}">${escapeHtml(urls.resultsUrl)}</a></code>
  <p style="margin-bottom:0" class="muted">Expires ${fmtTs(link.expiresAt)}. JSON: <code>${escapeHtml(urls.apiUrl)}</code></p>
</section>`;
  return pageShell(
    "Test link created · ua-tracer",
    body,
    "/links",
    `<style>${FORM_STYLE}</style>`,
    build,
  );
}

function verdict(t: TestLinkTrace): string {
  if (!t.verifiedStatus) return '<span class="muted">not a named bot</span>';
  const cls =
    t.verifiedStatus === "verified"
      ? "verified"
      : t.verifiedStatus === "unverified"
        ? "unverified"
        : "unverifiable";
  return `<span class="badge ${cls}">${escapeHtml(t.botName ?? "")} ${escapeHtml(t.verifiedStatus)}</span>`;
}

export function testLinkResultsHtml(r: TestLinkResults, origin: string, build?: BuildInfo): string {
  const urls = testLinkUrls(r.link, origin);
  const rows = r.traces
    .map(
      (t) => `<tr>
  <td><a href="/trace/${encodeURIComponent(t.id)}">${fmtTs(t.ts)}</a></td>
  <td class="mono" style="word-break:break-all">${escapeHtml(t.ua.slice(0, 200))}</td>
  <td>${verdict(t)}</td>
  <td class="num">${t.assetCount}</td>
  <td>${t.jsRan ? '<span class="badge yes">ran</span>' : '<span class="badge no">no</span>'}</td>
</tr>`,
    )
    .join("\n");
  const table = r.traces.length
    ? `<div class="table-wrap"><table><thead><tr><th>Time</th><th>User agent</th><th>Bot check</th><th>Assets</th><th>JS</th></tr></thead><tbody>
${rows}
</tbody></table></div>`
    : '<div class="explainer"><p style="margin:0">No visits yet. Point your agent at the link above, then reload.</p></div>';
  const body = `
<section class="explainer">
  <h2 style="margin-top:0">${escapeHtml(r.link.label)}</h2>
  <p>Visit URL: <code>${escapeHtml(urls.visitUrl)}</code></p>
  <p style="margin-bottom:0" class="muted">${r.traces.length} trace${r.traces.length === 1 ? "" : "s"}
  (newest ${TEST_LINK_RESULTS_LIMIT} shown) &middot; expires ${fmtTs(r.link.expiresAt)} &middot;
  <a href="${escapeHtml(urls.apiUrl)}">JSON</a></p>
</section>
${table}`;
  return pageShell(
    `${r.link.label} · test link · ua-tracer`,
    body,
    "/links",
    // The page URL holds the view token: never send it on as a Referer.
    '<meta name="robots" content="noindex, nofollow"><meta name="referrer" content="no-referrer">',
    build,
  );
}
