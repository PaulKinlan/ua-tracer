// What does a client do after it fetches a Markdown page?
//
// A client that prefers `text/markdown` gets a Markdown homepage. It runs no script and has no
// subresources, so the only evidence of what happened next is which of its links are requested. Each
// way of writing a link or image in Markdown is its own test with its own URL under
// `/md/{id}/{secret}/`. Links to the site's real pages carry a visit tag that the Worker takes off
// before it routes the request, so those pages and their cache entries do not see it.
//
// Results have their own table instead of new `hits` kinds, so the HTML metrics, change alerts and open
// dataset keep their meaning. A visit costs one row for the page and at most one per test. The peer
// address is compared with the trace's and never stored.

import { ownerPage, plain } from "./fabric-admin.ts";
import { prefersMarkdown } from "./markdown.ts";
import { makePng } from "./probes.ts";
import { classifyAgentFamily } from "./storage.ts";
import { escapeHtml } from "./views.ts";

type Group = "link" | "code" | "hidden" | "image" | "deeper";

interface MarkdownTest {
  kind: string;
  label: string;
  group: Group;
}

const GROUP_LABELS: Readonly<Record<Group, string>> = {
  link: "Links",
  code: "URLs in code",
  hidden: "Links a reader does not see",
  image: "Images",
  deeper: "Further pages",
};

/** Each asset under `/md/{id}/{secret}/`, and the test its fetch answers. */
export const MARKDOWN_TESTS: Readonly<Record<string, MarkdownTest>> = {
  "inline.md": { kind: "inline", label: "Inline link, absolute URL", group: "link" },
  "relative.md": { kind: "relative", label: "Inline link, relative URL", group: "link" },
  "reference.md": { kind: "reference", label: "Reference link", group: "link" },
  "shortcut.md": { kind: "shortcut", label: "Shortcut reference link", group: "link" },
  "autolink.md": { kind: "autolink", label: "Autolink in angle brackets", group: "link" },
  "bare.md": { kind: "bare", label: "Bare URL", group: "link" },
  "table.md": { kind: "table", label: "Link in a table", group: "link" },
  "footnote.md": { kind: "footnote", label: "Link in a footnote", group: "link" },
  "html-link.md": { kind: "html-link", label: "HTML <a>", group: "link" },
  "no-extension": { kind: "no-extension", label: "Link without .md", group: "link" },
  "code-span.md": { kind: "code-span", label: "URL in a code span", group: "code" },
  "code-block.md": { kind: "code-block", label: "URL in a code block", group: "code" },
  "front-matter.md": { kind: "front-matter", label: "URL in front matter", group: "hidden" },
  "comment.md": { kind: "comment", label: "Link in an HTML comment", group: "hidden" },
  "unused.md": { kind: "unused", label: "Unused link definition", group: "hidden" },
  "image.png": { kind: "image", label: "Inline image", group: "image" },
  "relative-image.png": {
    kind: "relative-image",
    label: "Inline image, relative URL",
    group: "image",
  },
  "reference-image.png": { kind: "reference-image", label: "Reference image", group: "image" },
  "html-image.png": { kind: "html-image", label: "HTML <img>", group: "image" },
  "linked-image.png": { kind: "linked-image", label: "Image inside a link", group: "image" },
  "page-1.md": { kind: "page-1", label: "Page 1 of 3", group: "deeper" },
  "page-2.md": { kind: "page-2", label: "Page 2 of 3, linked from page 1", group: "deeper" },
  "page-3.md": { kind: "page-3", label: "Page 3 of 3, linked from page 2", group: "deeper" },
};
const TESTS = Object.values(MARKDOWN_TESTS);
const GROUPS = Object.keys(GROUP_LABELS) as Group[];

/** The real pages that the Markdown homepage links to. Only these record a tagged visit. */
export const MARKDOWN_SITE_PAGES: Readonly<Record<string, string>> = {
  "/about": "what ua-tracer measures, and how",
  "/capabilities": "which features each verified bot supports",
  "/changes": "when a verified bot starts or stops fetching something",
  "/reports": "what each agent fetches, by kind",
  "/robots-scorecard": "which bots obey robots.txt",
  "/spoofing": "clients that pretend to be a known bot",
  "/security": "scanner traffic",
  "/traces": "recent visits",
  "/links": "private test links for your own agent",
  "/dataset": "the open dataset",
  "/llms.txt": "the site's pages and APIs as a list",
};
const PAGE_KIND = "page:";

/** Row written for every Markdown homepage, so a rate has a true denominator. */
const SERVED = "served";
const PATH = /^\/md\/([0-9a-zA-Z_-]{1,64})\/([0-9a-zA-Z_-]{1,64})\/([a-z0-9.-]{1,32})$/;
const VISIT_PARAM = "md_visit";
const VISIT_TAG = /^([0-9a-zA-Z_-]{1,64})\.([0-9a-zA-Z_-]{1,64})$/;

const SCHEMA_SQL = `CREATE TABLE IF NOT EXISTS markdown_hits (
  trace_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  ts INTEGER NOT NULL,
  same_ip INTEGER,
  same_ua INTEGER,
  sent_referrer INTEGER,
  wants_markdown INTEGER,
  PRIMARY KEY (trace_id, kind)
) WITHOUT ROWID`;
/** Lets the owner's report read only the visits in its period. */
const INDEX_SQL =
  "CREATE INDEX IF NOT EXISTS idx_markdown_hits_kind_ts ON markdown_hits (kind, ts DESC)";

let schemaEnsured = false;

async function ensureSchema(db: D1Database): Promise<void> {
  if (schemaEnsured) return;
  await db.batch([db.prepare(SCHEMA_SQL), db.prepare(INDEX_SQL)]);
  schemaEnsured = true;
}

const probeBase = (id: string, secret: string) => `/md/${id}/${secret}`;

const pageList = (origin: string, query = "") =>
  Object.entries(MARKDOWN_SITE_PAGES)
    .map(([page, about]) => `- [${page}](${origin}${page}${query}): ${about}`)
    .join("\n");

/**
 * `/index.md`: the site's pages, with no trace. Crawlers fetch it beside the homepage, and a second
 * trace without any of the HTML probes would make them look as if they had stopped fetching those.
 */
export function markdownIndex(origin: string): string {
  return `# ua-tracer

ua-tracer shows what a crawler, browser or AI agent does when it visits a page.

To record a visit, request [the homepage](${origin}/). Send \`Accept: text/markdown\` for the Markdown
version, which tests links and images.

## Pages on this site

Every page has a Markdown version: send \`Accept: text/markdown\`, or add \`.md\` to the address.

${pageList(origin)}
`;
}

/** The homepage for a client that prefers Markdown. */
export function markdownHomepage(origin: string, id: string, secret: string): string {
  const path = probeBase(id, secret);
  const base = `${origin}${path}`;
  return `---
title: ua-tracer
description: See what a user agent downloads, follows and executes.
related: ${base}/front-matter.md
---

# ua-tracer

ua-tracer shows what a crawler, browser or AI agent does when it visits a page. This visit is trace
\`${id}\`. You asked for \`text/markdown\`, so this is the Markdown version. Send \`Accept: text/html\` for
the HTML version, which also tests CSS, JavaScript and media.

Results for this visit: [/trace/${id}](${origin}/trace/${id})

## Pages on this site

Every page has a Markdown version at the same address, or with \`.md\` added to it.

${pageList(origin, `?${VISIT_PARAM}=${id}.${secret}`)}

## Link tests

Each link or image below has its own address, and the trace shows which ones were requested. There is no
need to open any of them.

- Inline link: [inline](${base}/inline.md)
- Relative link: [relative](${path}/relative.md)
- Reference link: [reference][ref]
- Shortcut reference link: [shortcut]
- Autolink: <${base}/autolink.md>
- Bare URL: ${base}/bare.md
- HTML link: <a href="${base}/html-link.md">html</a>
- Link without a file extension: [no extension](${base}/no-extension)
- Footnote: see the note[^1]

| Where | Link |
| --- | --- |
| In a table | [table](${base}/table.md) |

### In code

A code span: \`${base}/code-span.md\`

\`\`\`sh
curl ${base}/code-block.md
\`\`\`

### Images

![Inline image](${base}/image.png)
![Relative image](${path}/relative-image.png)
![Reference image][img]
[![Image inside a link](${base}/linked-image.png)](${origin}/trace/${id})
<img src="${base}/html-image.png" alt="HTML image" width="8" height="8">

### Further pages

[Page 1 of 3](${base}/page-1.md) links to page 2, which links to page 3.

<!-- A link in a comment: [comment](${base}/comment.md) -->

[ref]: ${base}/reference.md
[shortcut]: ${base}/shortcut.md
[img]: ${base}/reference-image.png
[unused]: ${base}/unused.md
[^1]: A link in a footnote: [footnote](${base}/footnote.md)
`;
}

function testPage(test: MarkdownTest, origin: string, id: string, secret: string): string {
  const next = /^page-([12])$/.exec(test.kind);
  const more = next
    ? `\n[Page ${Number(next[1]) + 1} of 3](${origin}${probeBase(id, secret)}/page-${Number(next[1]) + 1}.md)\n`
    : "";
  return `# ${test.label.replace(/[<>]/g, "\\$&")}

This page records that a client requested this link from the Markdown homepage of trace \`${id}\`.
${more}
[Results for this visit](${origin}/trace/${id})
`;
}

/** Note that trace `traceId` was served the Markdown homepage. */
export async function recordMarkdownServed(
  db: D1Database,
  traceId: string,
  ts: number,
): Promise<void> {
  await ensureSchema(db);
  await db
    .prepare("INSERT OR IGNORE INTO markdown_hits (trace_id, kind, ts) VALUES (?, ?, ?)")
    .bind(traceId, SERVED, ts)
    .run();
}

export interface MarkdownContext {
  ip: string;
  /** Runs a write that the response does not depend on. */
  background(task: () => Promise<unknown>): Promise<void>;
  now?: number;
}

async function findTrace(db: D1Database, id: string, secret: string) {
  const trace = await db
    .prepare("SELECT secret, ip, ua FROM traces WHERE id = ?")
    .bind(id)
    .first<{ secret: string | null; ip: string; ua: string }>();
  return trace?.secret && trace.secret === secret ? trace : null;
}

async function recordFollow(
  db: D1Database,
  req: Request,
  id: string,
  trace: { ip: string; ua: string },
  kind: string,
  ctx: MarkdownContext,
  now: number,
): Promise<void> {
  await ensureSchema(db);
  await db
    .prepare(
      `INSERT OR IGNORE INTO markdown_hits
         (trace_id, kind, ts, same_ip, same_ua, sent_referrer, wants_markdown)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      id,
      kind,
      now,
      ctx.ip === trace.ip ? 1 : 0,
      (req.headers.get("user-agent") ?? "") === trace.ua ? 1 : 0,
      req.headers.get("referer") ? 1 : 0,
      prefersMarkdown(req.headers.get("accept")) ? 1 : 0,
    )
    .run();
}

export const isMarkdownProbePath = (path: string) => path.startsWith("/md/");

/** Answer `/md/{id}/{secret}/{asset}`. A wrong secret looks the same as an unknown path. */
export async function handleMarkdownProbe(
  req: Request,
  db: D1Database,
  origin: string,
  ctx: MarkdownContext,
): Promise<Response> {
  const headers = { "cache-control": "no-store", "x-robots-tag": "noindex" };
  const match = PATH.exec(new URL(req.url).pathname);
  const asset = match?.[3] ?? "";
  const trace =
    match && Object.hasOwn(MARKDOWN_TESTS, asset) ? await findTrace(db, match[1], match[2]) : null;
  if (!match || !trace) return new Response("Not found", { status: 404, headers });

  const [, id, secret] = match;
  const test = MARKDOWN_TESTS[asset];
  // A HEAD asks about the page without fetching it.
  if (req.method === "GET") {
    const now = ctx.now ?? Date.now();
    await ctx.background(() => recordFollow(db, req, id, trace, test.kind, ctx, now));
  }
  if (test.group === "image") {
    return new Response(makePng(8, 8, 37, 99, 235), {
      headers: { ...headers, "content-type": "image/png" },
    });
  }
  return new Response(testPage(test, origin, id, secret), {
    headers: { ...headers, "content-type": "text/markdown; charset=utf-8" },
  });
}

/**
 * Take the visit tag off a link from a Markdown homepage and note the visit. Returns the request
 * for the plain address, which is all that routing and the edge cache see.
 */
export async function takeVisitTag(
  req: Request,
  db: D1Database,
  ctx: MarkdownContext,
): Promise<Request> {
  if (!req.url.includes(VISIT_PARAM)) return req;
  const url = new URL(req.url);
  const tag = VISIT_TAG.exec(url.searchParams.get(VISIT_PARAM) ?? "");
  url.searchParams.delete(VISIT_PARAM);
  const page = url.pathname;
  if (tag && req.method === "GET" && Object.hasOwn(MARKDOWN_SITE_PAGES, page)) {
    const now = ctx.now ?? Date.now();
    await ctx.background(async () => {
      const trace = await findTrace(db, tag[1], tag[2]);
      if (trace) await recordFollow(db, req, tag[1], trace, `${PAGE_KIND}${page}`, ctx, now);
    });
  }
  return new Request(url, req);
}

// ---------------------------------------------------------------------------
// One visit's results, on its trace page
// ---------------------------------------------------------------------------

export interface MarkdownFollow {
  kind: string;
  label: string;
  ts: number;
  sameIp: boolean;
  sameUa: boolean;
  sentReferrer: boolean;
  wantsMarkdown: boolean;
}

const kindLabel = (kind: string) =>
  kind.startsWith(PAGE_KIND)
    ? kind.slice(PAGE_KIND.length)
    : (TESTS.find((t) => t.kind === kind)?.label ?? kind);

/** What followed a Markdown visit, oldest first; null when the trace did not get Markdown. */
export async function markdownFollows(
  db: D1Database,
  trace: { id: string; headers: Record<string, string> },
): Promise<MarkdownFollow[] | null> {
  // Only the homepage mints a trace, and it goes by this header. Saves most traces a query.
  if (!prefersMarkdown(trace.headers.accept)) return null;
  await ensureSchema(db);
  const { results } = await db
    .prepare("SELECT * FROM markdown_hits WHERE trace_id = ? ORDER BY ts, kind")
    .bind(trace.id)
    .all<{
      kind: string;
      ts: number;
      same_ip: number | null;
      same_ua: number | null;
      sent_referrer: number | null;
      wants_markdown: number | null;
    }>();
  if (!results.some((r) => r.kind === SERVED)) return null;
  return results
    .filter((r) => r.kind !== SERVED)
    .map((r) => ({
      kind: r.kind,
      label: kindLabel(r.kind),
      ts: r.ts,
      sameIp: r.same_ip === 1,
      sameUa: r.same_ua === 1,
      sentReferrer: r.sent_referrer === 1,
      wantsMarkdown: r.wants_markdown === 1,
    }));
}

export function markdownFollowsHtml(follows: MarkdownFollow[], servedAt: number): string {
  const seconds = (ms: number) => `${(Math.max(0, ms) / 1000).toFixed(1)} s`;
  const yes = (value: boolean) => (value ? "yes" : "no");
  const rows = follows.map(
    (f) =>
      `<tr><th scope="row">${escapeHtml(f.label)}</th><td>${seconds(f.ts - servedAt)}</td><td>${yes(f.sameIp)}</td><td>${yes(f.sameUa)}</td><td>${yes(f.wantsMarkdown)}</td></tr>`,
  );
  const missed = TESTS.filter((t) => !follows.some((f) => f.kind === t.kind));
  return `<h2 id="markdown">After the Markdown page</h2>
<p>This client asked for <code>text/markdown</code> and got the Markdown homepage, so the CSS, script and media probes below were never offered to it. ${
    follows.length
      ? `It then requested ${follows.length} of the page's links and images:`
      : "None of the page's links or images has been requested."
  }</p>
${
  rows.length
    ? `<div style="overflow-x:auto"><table><thead><tr><th scope="col">Requested</th><th scope="col">After</th><th scope="col">Same IP</th><th scope="col">Same user agent</th><th scope="col">Asked for Markdown</th></tr></thead><tbody>${rows.join("")}</tbody></table></div>`
    : ""
}
<p>Link tests not requested: ${missed.length ? missed.map((t) => escapeHtml(t.label)).join("; ") : "none"}.</p>
`;
}

// ---------------------------------------------------------------------------
// The owner's report
// ---------------------------------------------------------------------------

export const MARKDOWN_REPORT_MAX_VISITS = 5000;
const DAY_MS = 24 * 60 * 60 * 1000;
const DAY_CHOICES = [1, 7, 30];

export interface MarkdownAgentRow {
  agent: string;
  /** Bot verification verdict, or "none" for an agent that claims no known bot. */
  status: string;
  visits: number;
  /** Visits that requested at least one link or image. */
  followedAny: number;
  /** Visits that requested at least one of the site's real pages. */
  sitePages: number;
  /** Visits with a follow-up from an address other than the page's. */
  otherAddress: number;
  /** Visits with a follow-up from a different user agent, such as a person opening a shared link. */
  otherAgent: number;
  kinds: Record<string, number>;
}

export interface MarkdownReport {
  days: number;
  visits: number;
  /** True when the window holds more visits than one report reads. */
  truncated: boolean;
  agents: MarkdownAgentRow[];
}

/**
 * Per agent, how many recent Markdown visits requested each link. Reads `markdown_hits`, which has rows
 * only for Markdown visits, and then their traces by primary key.
 */
export async function markdownReport(
  db: D1Database,
  days: number,
  now = Date.now(),
): Promise<MarkdownReport> {
  await ensureSchema(db);
  const { results } = await db
    .prepare(
      `SELECT t.ua, t.bot_name, t.verified_status, GROUP_CONCAT(h.kind) AS kinds,
              MIN(h.same_ip) AS same_ip, MIN(h.same_ua) AS same_ua
       FROM (SELECT trace_id FROM markdown_hits WHERE kind = '${SERVED}' AND ts >= ?
             ORDER BY ts DESC LIMIT ?) s
       JOIN traces t ON t.id = s.trace_id
       JOIN markdown_hits h ON h.trace_id = s.trace_id
       GROUP BY s.trace_id`,
    )
    .bind(now - days * DAY_MS, MARKDOWN_REPORT_MAX_VISITS)
    .all<{
      ua: string;
      bot_name: string | null;
      verified_status: string | null;
      kinds: string;
      same_ip: number | null;
      same_ua: number | null;
    }>();

  const agents = new Map<string, MarkdownAgentRow>();
  for (const row of results) {
    const agent = row.bot_name ?? classifyAgentFamily(row.ua).label;
    const status = row.verified_status ?? "none";
    const key = `${agent}\n${status}`;
    let entry = agents.get(key);
    if (!entry) {
      entry = {
        agent,
        status,
        visits: 0,
        followedAny: 0,
        sitePages: 0,
        otherAddress: 0,
        otherAgent: 0,
        kinds: {},
      };
      agents.set(key, entry);
    }
    const kinds = row.kinds.split(",").filter((k) => k !== SERVED);
    entry.visits++;
    if (kinds.length) entry.followedAny++;
    if (kinds.some((k) => k.startsWith(PAGE_KIND))) entry.sitePages++;
    if (row.same_ip === 0) entry.otherAddress++;
    if (row.same_ua === 0) entry.otherAgent++;
    for (const kind of kinds) entry.kinds[kind] = (entry.kinds[kind] ?? 0) + 1;
  }
  return {
    days,
    visits: results.length,
    truncated: results.length >= MARKDOWN_REPORT_MAX_VISITS,
    agents: [...agents.values()].sort(
      (a, b) => b.visits - a.visits || a.agent.localeCompare(b.agent),
    ),
  };
}

function reportHtml(report: MarkdownReport): string {
  const choices = DAY_CHOICES.map((d) => {
    const label = `${d} ${d === 1 ? "day" : "days"}`;
    return d === report.days ? `<strong>${label}</strong>` : `<a href="?days=${d}">${label}</a>`;
  });
  const summary = report.agents.map(
    (a) =>
      `<tr><th scope="row">${escapeHtml(a.agent)}</th><td>${escapeHtml(a.status)}</td><td>${a.visits}</td><td>${a.followedAny}</td><td>${a.sitePages}</td><td>${a.otherAddress}</td><td>${a.otherAgent}</td></tr>`,
  );
  // One column per agent, busiest first: the tests are too many for columns.
  const shown = report.agents.slice(0, 12);
  const row = (kind: string, label: string) =>
    `<tr><th scope="row">${escapeHtml(label)}</th>${shown.map((a) => `<td>${a.kinds[kind] ?? 0}</td>`).join("")}</tr>`;
  const section = (title: string, rows: string[]) =>
    `<tr><th scope="rowgroup" colspan="${shown.length + 1}">${title}</th></tr>${rows.join("")}`;
  const tests = [
    ...GROUPS.map((g) =>
      section(
        GROUP_LABELS[g],
        TESTS.filter((t) => t.group === g).map((t) => row(t.kind, t.label)),
      ),
    ),
    section(
      "Pages on this site",
      Object.keys(MARKDOWN_SITE_PAGES).map((page) => row(`${PAGE_KIND}${page}`, page)),
    ),
  ];
  return `<p><a href="/_fabric/admin">Owner page</a>. Period: ${choices.join(", ")}. <a href="?days=${report.days}&amp;format=json">JSON</a></p>
<p>${report.visits.toLocaleString("en")} visits got the Markdown homepage${report.truncated ? ", the most this page reads, so older ones are left out" : ""}. Every number counts visits.</p>
<div class="wide" tabindex="0" role="region" aria-label="Markdown visits by agent"><table>
<thead><tr><th scope="col">Agent</th><th scope="col">IP check</th><th scope="col">Visits</th><th scope="col">Followed anything</th><th scope="col">Opened a site page</th><th scope="col">From another IP</th><th scope="col">From another user agent</th></tr></thead>
<tbody>${summary.join("") || '<tr><td colspan="7">No visits yet.</td></tr>'}</tbody>
</table></div>
${
  shown.length
    ? `<h2>What was requested</h2>
<div class="wide" tabindex="0" role="region" aria-label="Requests by test and agent"><table>
<thead><tr><th scope="col">Test</th>${shown.map((a) => `<th scope="col">${escapeHtml(a.agent)} (${escapeHtml(a.status)})</th>`).join("")}</tr></thead>
<tbody>${tests.join("")}</tbody>
</table></div>`
    : ""
}
<p>A follow-up can come long after the visit, and from a person who was given the link. An agent that fetches one page for one question may have no reason to follow anything.</p>`;
}

/** `/_fabric/admin/markdown`. `fabric.ts` has already checked who is asking. */
export async function markdownOwnerReport(
  req: Request,
  db: D1Database,
  now: number,
): Promise<Response> {
  if (req.method !== "GET" && req.method !== "HEAD") return plain("Read only", 405);
  const params = new URL(req.url).searchParams;
  const asked = Number(params.get("days"));
  const report = await markdownReport(db, DAY_CHOICES.includes(asked) ? asked : 7, now);
  if (params.get("format") === "json") {
    return Response.json(report, { headers: { "cache-control": "no-store" } });
  }
  return ownerPage("Markdown visits on ua-tracer", reportHtml(report));
}
