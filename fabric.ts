// The Fabric protocol (https://fabric.stevekrouse.com/protocol): how another site, editor or agent
// reads this Worker's source, copies it, proposes a change and asks a question.
//
// Everything here answers in JSON or plain text, never HTML, so text sent by strangers is never
// rendered as markup. Source comes from the deploy-time snapshot in the `ASSETS` binding
// (`tools/fabric-build.mjs`); it is only reachable through this module. The only data offered is a
// pointer to the anonymised open dataset (`dataset.ts`): traces carry full IP addresses and are
// never exposed here. The owner's signed-in reports (`OWNER_REPORTS`) read counts from them.
//
// A proposed change is stored for the owner and nothing in it runs. It stays unlisted until the
// owner marks it public. Cloudflare Access signs in the owner and their agents, and without its settings
// the owner routes are 404.

import { ALERT_FROM_ADDRESS, type EmailSenderBinding, hashPeerIp } from "./changes.ts";
import { type AccessConfig, identify, isAccessConfigured, type Role } from "./fabric-access.ts";
import { AUTHORS, fabricOwner } from "./fabric-admin.ts";
import { apiCallOwnerReport } from "./api-calls.ts";
import { markdownOwnerReport } from "./markdown-probes.ts";
import { platformOwnerReport } from "./platform-apis.ts";
import { thirdPartyOwnerReport } from "./third-party.ts";
import { CANONICAL_ORIGIN } from "./views.ts";

export const FABRIC_PROTOCOL_URL = "https://fabric.stevekrouse.com/protocol";
export const FABRIC_MAX_PR_BYTES = 128 * 1024;
export const FABRIC_MAX_MESSAGE_BYTES = 8 * 1024;
export const FABRIC_MAX_CHANGES = 50;
export const FABRIC_PRS_PER_IP_DAY = 10;
export const FABRIC_MESSAGES_PER_IP_DAY = 30;
/** Caps across every sender, so many addresses together still cannot grow the tables without end. */
export const FABRIC_MAX_OPEN_PRS = 200;
export const FABRIC_MAX_MESSAGES_DAY = 500;
export const FABRIC_MAX_EMAILS_DAY = 10;
/** Pull requests and conversations are deleted this long after their last activity. */
export const FABRIC_RETENTION_MS = 180 * 24 * 60 * 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;
const BASE = "/_fabric";
const CODE_RE = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const PATH_SEGMENT_RE = /^(?!\.{1,2}$)[A-Za-z0-9._@+-]+$/;

export interface FabricManifest {
  version: string;
  commit: string | null;
  files: Record<string, string>;
}

/** The Access settings name the application on `/_fabric/admin`. Unset means there are no owner routes. */
export interface FabricEnv extends AccessConfig {
  DB: D1Database;
  EMAIL?: EmailSenderBinding;
  /** Source snapshot written by `tools/fabric-build.mjs`; absent in tests and local runs without it. */
  ASSETS?: { fetch(req: Request): Promise<Response> };
  /** Address told about new pull requests and messages. Unset means no mail. */
  FABRIC_NOTIFY_TO?: string;
}

export interface FabricContext {
  peerIp: string | null;
  readBody(req: Request, limit: number): Promise<string | null>;
  /** Runs work the response does not depend on. */
  background(task: () => Promise<unknown>): Promise<void>;
  now?: number;
}

const FABRIC_SCHEMA_SQL = [
  `CREATE TABLE IF NOT EXISTS fabric_pull_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code TEXT NOT NULL UNIQUE,
  base TEXT NOT NULL,
  note TEXT NOT NULL,
  changes_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  is_public INTEGER NOT NULL DEFAULT 0,
  answer TEXT,
  version TEXT,
  ip_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
)`,
  "CREATE INDEX IF NOT EXISTS idx_fabric_prs_ip ON fabric_pull_requests (ip_hash, created_at)",
  "CREATE INDEX IF NOT EXISTS idx_fabric_prs_updated ON fabric_pull_requests (updated_at)",
  `CREATE TABLE IF NOT EXISTS fabric_messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  conversation TEXT NOT NULL,
  role TEXT NOT NULL,
  body TEXT NOT NULL,
  ip_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL
)`,
  "CREATE INDEX IF NOT EXISTS idx_fabric_messages_conversation ON fabric_messages (conversation, id)",
  "CREATE INDEX IF NOT EXISTS idx_fabric_messages_created ON fabric_messages (created_at)",
];

let schemaEnsured = false;

async function ensureFabricSchema(db: D1Database): Promise<void> {
  if (schemaEnsured) return;
  for (const sql of FABRIC_SCHEMA_SQL) await db.prepare(sql).run();
  // Added after the first release, so a table made before it lacks the column.
  const column = await db
    .prepare(
      "SELECT 1 AS found FROM pragma_table_info('fabric_pull_requests') WHERE name = 'answered_by'",
    )
    .first();
  if (!column) {
    await db.prepare("ALTER TABLE fabric_pull_requests ADD COLUMN answered_by TEXT").run();
  }
  schemaEnsured = true;
}

export function isFabricPath(path: string): boolean {
  return path === BASE || path.startsWith(`${BASE}/`);
}

/** Methods each Fabric route answers, or null when the path is not one of them. */
export function fabricMethodsFor(path: string): string[] | null {
  if (!isFabricPath(path)) return null;
  const sub = path.slice(BASE.length).replace(/^\/|\/$/g, "");
  const read = ["GET", "HEAD", "OPTIONS"];
  if (sub === "" || sub === "fork" || /^(source|data)\/./.test(sub)) return read;
  if (sub === "pull-requests") return ["GET", "HEAD", "POST", "OPTIONS"];
  if (/^pull-requests\/(status\/)?[^/]+$/.test(sub)) return read;
  if (sub === "inbox") return ["POST", "OPTIONS"];
  if (/^inbox\/[^/]+$/.test(sub)) return ["GET", "HEAD", "POST", "OPTIONS"];
  return null;
}

/** Show invisible, bidirectional-override and tag characters as escapes, so text can't hide them. */
export function visibleText(text: string): string {
  return text.replace(
    /[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u{e0000}-\u{e007f}]/gu,
    (ch) => `\\u{${(ch.codePointAt(0) ?? 0).toString(16)}}`,
  );
}

function respond(body: string, status: number, type: string, extra: HeadersInit = {}): Response {
  const headers = new Headers({
    "content-type": `${type}; charset=utf-8`,
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    vary: "Accept",
  });
  new Headers(extra).forEach((value, name) => {
    headers.set(name, value);
  });
  return new Response(body, { status, headers });
}

const PUBLIC_READ = { "access-control-allow-origin": "*" };
/** For addresses that only their holder should have. */
const PRIVATE_READ = {
  ...PUBLIC_READ,
  "x-robots-tag": "noindex, nofollow",
};

function json(value: unknown, status = 200, extra: HeadersInit = {}): Response {
  return respond(JSON.stringify(value, null, 2), status, "application/json", extra);
}

function text(body: string, status = 200, extra: HeadersInit = {}): Response {
  return respond(body.endsWith("\n") ? body : `${body}\n`, status, "text/plain", extra);
}

function fail(status: number, error: string): Response {
  return json({ error }, status, PUBLIC_READ);
}

const notFound = () => fail(404, "Not found");

async function readAsset(env: FabricEnv, name: string): Promise<Response | null> {
  if (!env.ASSETS) return null;
  const res = await env.ASSETS.fetch(new Request(`${CANONICAL_ORIGIN}/${name}`));
  return res.ok ? res : null;
}

async function loadManifest(env: FabricEnv): Promise<FabricManifest | null> {
  const res = await readAsset(env, "manifest.json");
  return res ? ((await res.json()) as FabricManifest) : null;
}

async function loadFile(
  env: FabricEnv,
  manifest: FabricManifest,
  path: string,
): Promise<string | null> {
  if (!Object.hasOwn(manifest.files, path)) return null;
  const res = await readAsset(env, `src/${manifest.files[path]}.txt`);
  return res ? await res.text() : null;
}

function helpText(version: string | null): string {
  const o = CANONICAL_ORIGIN;
  return [
    "ua-tracer records what a user agent fetches and runs when it opens a page.",
    `Protocol: ${FABRIC_PROTOCOL_URL}`,
    "",
    "Read the code",
    `  GET ${o}/_fabric/source/live lists every file with its SHA-256.`,
    `  GET ${o}/_fabric/source/live/server.ts returns one file as text.`,
    `  Live version: ${version ?? "not available in this build"}`,
    "",
    "Use the data",
    `  GET ${o}/_fabric/data/live describes the open dataset. Its addresses are cut to a network prefix.`,
    "",
    "Run a copy",
    `  GET ${o}/_fabric/fork`,
    "",
    "Suggest a change (no account needed)",
    `  POST plain words or JSON to ${o}/_fabric/pull-requests`,
    `  {"note": "what and why", "base": "${version ?? "live"}", "changes": [{"path": "views.ts", "old": "text that is in the file exactly once", "new": "what replaces it"}]}`,
    '  Leave out "old" to write the whole file. Set "new" to null to delete it.',
    "  Nothing you send runs. The owner reads it first, and it is not listed publicly until then.",
    "  Keep the statusUrl in the answer. Only you have it.",
    "",
    "Ask a question, or report a security problem privately",
    `  POST plain text to ${o}/_fabric/inbox, then GET the address in the Location header.`,
    "  A person answers, so it can take days.",
    "",
    "Reply-To addresses are not supported yet, so poll the address you were given.",
    `Pull requests and conversations are deleted ${FABRIC_RETENTION_MS / DAY_MS} days after their last activity.`,
    "Your IP address is stored only as a hash, to limit how much one address can send.",
  ].join("\n");
}

const FORK_TEXT = [
  "Run your own copy of ua-tracer (MIT licence)",
  "",
  "  git clone https://github.com/PaulKinlan/ua-tracer",
  "  cd ua-tracer",
  "  npm install",
  "  npm run db:migrate:local",
  "  npm run dev",
  "",
  "To deploy it to your own Cloudflare account, first change these in wrangler.jsonc:",
  "  - name and routes: your Worker name and domain",
  "  - d1_databases: the id from `npx wrangler d1 create <name>`",
  "  - r2_buckets: your bucket, or remove it to switch the dataset export off",
  "Then set CANONICAL_ORIGIN in views.ts, run npm run db:migrate:remote and npm run deploy.",
  "",
  `Without git, every file is listed at ${CANONICAL_ORIGIN}/_fabric/source/live.`,
].join("\n");

export interface FabricChange {
  path: string;
  old?: string;
  new: string | null;
}

/**
 * Check proposed edits against the deployed source, applying them in memory in order.
 * Returns the cleaned edits, or a message saying which one can't be applied.
 */
export async function checkChanges(
  raw: unknown,
  manifest: FabricManifest,
  read: (path: string) => Promise<string | null>,
): Promise<{ ok: true; changes: FabricChange[] } | { ok: false; status: number; error: string }> {
  const bad = (error: string, status = 422) => ({ ok: false as const, status, error });
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > FABRIC_MAX_CHANGES) {
    return bad(`"changes" must be a list of 1 to ${FABRIC_MAX_CHANGES} edits`, 400);
  }
  const current = new Map<string, string | null>();
  const changes: FabricChange[] = [];
  for (const item of raw as Array<Record<string, unknown> | null>) {
    const path = item?.path;
    const old = item?.old ?? undefined;
    const next = item?.new;
    if (
      typeof path !== "string" ||
      path.length > 200 ||
      !path.split("/").every((s) => PATH_SEGMENT_RE.test(s))
    ) {
      return bad("Each change needs a plain relative path", 400);
    }
    if (
      (old !== undefined && typeof old !== "string") ||
      (next !== null && typeof next !== "string")
    ) {
      return bad(`${path}: "old" must be text, and "new" must be text or null`, 400);
    }
    if (!current.has(path)) {
      const exists = Object.hasOwn(manifest.files, path);
      const body = exists ? await read(path) : null;
      if (exists && body === null) return bad(`${path}: could not be read just now`, 503);
      current.set(path, body);
    }
    const before = current.get(path) ?? null;
    if (next === null) {
      if (before === null) return bad(`${path}: there is no such file to delete`);
      current.set(path, null);
      changes.push({ path, new: null });
    } else if (old === undefined) {
      current.set(path, next);
      changes.push({ path, new: next });
    } else {
      const parts = old === "" || before === null ? [] : before.split(old);
      if (parts.length !== 2) {
        return bad(
          `${path}: "old" must be in the file exactly once, found ${Math.max(0, parts.length - 1)}`,
        );
      }
      current.set(path, parts.join(next));
      changes.push({ path, old, new: next });
    }
  }
  return { ok: true, changes };
}

export interface PullRequestRow {
  id: number;
  code: string;
  base: string;
  note: string;
  changes_json: string;
  status: string;
  is_public: number;
  answer: string | null;
  answered_by: Role | null;
  version: string | null;
  created_at: number;
}

const prUrl = (id: number) => `${CANONICAL_ORIGIN}${BASE}/pull-requests/${id}`;
const title = (note: string) => visibleText(note.trim().split(/\r?\n/)[0].slice(0, 120));

export function prDetail(row: PullRequestRow) {
  const changes = (JSON.parse(row.changes_json) as FabricChange[]).map((c) => ({
    path: c.path,
    ...(c.old === undefined ? {} : { old: visibleText(c.old) }),
    new: c.new === null ? null : visibleText(c.new),
  }));
  return {
    id: row.id,
    title: title(row.note),
    note: visibleText(row.note),
    status: row.status,
    base: row.base,
    version: row.version,
    answer: row.answer,
    answeredBy: row.answered_by,
    createdAt: new Date(row.created_at).toISOString(),
    changes,
  };
}

async function pruneExpired(db: D1Database, now: number): Promise<void> {
  const cutoff = now - FABRIC_RETENTION_MS;
  await db.batch([
    db.prepare("DELETE FROM fabric_pull_requests WHERE updated_at < ?").bind(cutoff),
    db
      .prepare(
        `DELETE FROM fabric_messages WHERE created_at < ?1 AND conversation NOT IN
           (SELECT conversation FROM fabric_messages WHERE created_at >= ?1)`,
      )
      .bind(cutoff),
  ]);
}

async function notifyOwner(env: FabricEnv, subject: string, lines: string[], now: number) {
  if (!env.EMAIL || !env.FABRIC_NOTIFY_TO) return;
  const row = await env.DB.prepare(
    `SELECT (SELECT COUNT(*) FROM fabric_pull_requests WHERE created_at > ?1)
          + (SELECT COUNT(*) FROM fabric_messages WHERE role = 'visitor' AND created_at > ?1) AS n`,
  )
    .bind(now - DAY_MS)
    .first<{ n: number }>();
  if (Number(row?.n ?? 0) > FABRIC_MAX_EMAILS_DAY) return;
  await env.EMAIL.send({
    from: ALERT_FROM_ADDRESS,
    to: env.FABRIC_NOTIFY_TO,
    subject,
    text: lines.join("\n"),
  });
}

async function createPullRequest(
  req: Request,
  env: FabricEnv,
  ctx: FabricContext,
  now: number,
): Promise<Response> {
  const body = await ctx.readBody(req, FABRIC_MAX_PR_BYTES);
  if (body === null) return fail(413, `Send at most ${FABRIC_MAX_PR_BYTES / 1024} KB`);

  let offer: Record<string, unknown> = { note: body };
  const isJson = (req.headers.get("content-type") ?? "").toLowerCase().includes("json");
  if (isJson || body.trimStart().startsWith("{")) {
    try {
      const parsed = JSON.parse(body);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) offer = parsed;
      else if (isJson) return fail(400, "Send a JSON object");
    } catch {
      if (isJson) return fail(400, "That is not valid JSON");
    }
  }
  const note = typeof offer.note === "string" ? offer.note.trim() : "";
  if (!note) return fail(400, 'Say what should change and why in "note"');

  const manifest = await loadManifest(env);
  let changes: FabricChange[] = [];
  if (offer.changes !== undefined) {
    if (!manifest)
      return fail(503, "The source is not available in this build; describe the change instead");
    const base = String(offer.base ?? "live");
    if (base !== "live" && base !== manifest.version) {
      return fail(
        409,
        `The live version is ${manifest.version}, not ${base}. Read it again and redo the change.`,
      );
    }
    const checked = await checkChanges(offer.changes, manifest, (p) => loadFile(env, manifest, p));
    if (!checked.ok) return fail(checked.status, checked.error);
    changes = checked.changes;
  }

  await ensureFabricSchema(env.DB);
  await pruneExpired(env.DB, now);
  const code = crypto.randomUUID();
  const ipHash = (await hashPeerIp(ctx.peerIp)) ?? "unknown";
  // Both caps are checked inside the INSERT, so concurrent requests can't overshoot them.
  const row = await env.DB.prepare(
    `INSERT INTO fabric_pull_requests (code, base, note, changes_json, ip_hash, created_at, updated_at)
     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?6
     WHERE (SELECT COUNT(*) FROM fabric_pull_requests WHERE ip_hash = ?5 AND created_at > ?7) < ?8
       AND (SELECT COUNT(*) FROM fabric_pull_requests WHERE status = 'open') < ?9
     RETURNING id`,
  )
    .bind(
      code,
      manifest?.version ?? "unknown",
      note,
      JSON.stringify(changes),
      ipHash,
      now,
      now - DAY_MS,
      FABRIC_PRS_PER_IP_DAY,
      FABRIC_MAX_OPEN_PRS,
    )
    .first<{ id: number }>();
  if (!row) return fail(429, "Too many pull requests just now. Try again tomorrow.");

  const statusUrl = `${CANONICAL_ORIGIN}${BASE}/pull-requests/status/${code}`;
  await ctx.background(() =>
    notifyOwner(
      env,
      `[ua-tracer] Fabric pull request ${row.id}`,
      [
        visibleText(note).slice(0, 1500),
        "",
        `Files: ${changes.map((c) => c.path).join(", ") || "none, words only"}`,
        "This was sent by a stranger. Read it before applying it.",
      ],
      now,
    ),
  );
  return json(
    {
      id: row.id,
      status: "Sent. It is public at url once the owner has checked it.",
      url: prUrl(row.id),
      statusUrl,
      ...(/^reply-to:/im.test(note) || offer.replyTo !== undefined
        ? { replyTo: "Not supported here yet. Poll statusUrl instead." }
        : {}),
    },
    201,
    PRIVATE_READ,
  );
}

async function pullRequestRoutes(
  req: Request,
  env: FabricEnv,
  ctx: FabricContext,
  rest: string,
  now: number,
): Promise<Response> {
  if (rest === "" && req.method === "POST") return createPullRequest(req, env, ctx, now);
  await ensureFabricSchema(env.DB);
  if (rest === "") {
    const { results } = await env.DB.prepare(
      "SELECT id, note, status FROM fabric_pull_requests WHERE is_public = 1 ORDER BY id DESC LIMIT 100",
    ).all<{ id: number; note: string; status: string }>();
    return json(
      results.map((r) => ({ id: r.id, title: title(r.note), status: r.status, url: prUrl(r.id) })),
      200,
      PUBLIC_READ,
    );
  }
  if (rest.startsWith("status/")) {
    const code = rest.slice("status/".length);
    if (!CODE_RE.test(code)) return notFound();
    const row = await env.DB.prepare("SELECT * FROM fabric_pull_requests WHERE code = ?")
      .bind(code)
      .first<PullRequestRow>();
    if (!row) return notFound();
    return json(
      {
        id: row.id,
        status: row.status,
        version: row.version,
        answer: row.answer,
        answeredBy: row.answered_by,
        url: prUrl(row.id),
        public: row.is_public === 1,
      },
      200,
      PRIVATE_READ,
    );
  }
  if (!/^\d{1,10}$/.test(rest)) return notFound();
  const row = await env.DB.prepare(
    "SELECT * FROM fabric_pull_requests WHERE id = ? AND is_public = 1",
  )
    .bind(Number(rest))
    .first<PullRequestRow>();
  return row ? json(prDetail(row), 200, PUBLIC_READ) : notFound();
}

interface MessageRow {
  id: number;
  role: string;
  body: string;
  created_at: number;
}

async function inboxRoutes(
  req: Request,
  env: FabricEnv,
  ctx: FabricContext,
  code: string,
  now: number,
): Promise<Response> {
  if (code !== "" && !CODE_RE.test(code)) return notFound();
  await ensureFabricSchema(env.DB);
  const history = code
    ? (
        await env.DB.prepare(
          "SELECT id, role, body, created_at FROM fabric_messages WHERE conversation = ? ORDER BY id LIMIT 200",
        )
          .bind(code)
          .all<MessageRow>()
      ).results
    : [];
  if (code && history.length === 0) return notFound();

  if (req.method === "POST") {
    const body = (await ctx.readBody(req, FABRIC_MAX_MESSAGE_BYTES))?.trim();
    if (body === undefined) return fail(413, `Send at most ${FABRIC_MAX_MESSAGE_BYTES / 1024} KB`);
    if (!body) return fail(400, "Write your message as plain text");
    await pruneExpired(env.DB, now);
    const conversation = code || crypto.randomUUID();
    const ipHash = (await hashPeerIp(ctx.peerIp)) ?? "unknown";
    const res = await env.DB.prepare(
      `INSERT INTO fabric_messages (conversation, role, body, ip_hash, created_at)
       SELECT ?1, 'visitor', ?2, ?3, ?4
       WHERE (SELECT COUNT(*) FROM fabric_messages WHERE ip_hash = ?3 AND created_at > ?5) < ?6
         AND (SELECT COUNT(*) FROM fabric_messages WHERE created_at > ?5) < ?7`,
    )
      .bind(
        conversation,
        body,
        ipHash,
        now,
        now - DAY_MS,
        FABRIC_MESSAGES_PER_IP_DAY,
        FABRIC_MAX_MESSAGES_DAY,
      )
      .run();
    if (!res.meta?.changes) return fail(429, "Too many messages just now. Try again tomorrow.");
    await ctx.background(() =>
      notifyOwner(env, "[ua-tracer] Fabric message", [visibleText(body).slice(0, 1500)], now),
    );
    const address = `${BASE}/inbox/${conversation}`;
    return text(
      `Received. A person will answer, which can take days.\nRead the answer at ${CANONICAL_ORIGIN}${address}\nKeep that address. Only you have it.`,
      202,
      { ...PRIVATE_READ, location: address },
    );
  }

  const last = history[history.length - 1];
  const headers = { ...PRIVATE_READ, etag: `"${last.id}"` };
  if (req.headers.get("if-none-match") === headers.etag) {
    return new Response(null, { status: 304, headers });
  }
  const transcript = history
    .map((m) => `${AUTHORS[m.role] ?? "You"}, ${new Date(m.created_at).toISOString()}\n${m.body}`)
    .join("\n\n");
  return text(transcript, last.role === "visitor" ? 202 : 200, headers);
}

/** Private reports at `/_fabric/admin/{name}`, for the owner and the owner's agents. */
const OWNER_REPORTS: Readonly<
  Record<string, (req: Request, db: D1Database, now: number) => Promise<Response>>
> = {
  "third-party": thirdPartyOwnerReport,
  platform: platformOwnerReport,
  "api-calls": apiCallOwnerReport,
  markdown: markdownOwnerReport,
};

/** The owner's page, the private reports and the agents' tools. No CORS header on any of it. */
async function ownerRoutes(
  req: Request,
  env: FabricEnv,
  ctx: FabricContext,
  rest: string,
  now: number,
): Promise<Response> {
  const report = Object.hasOwn(OWNER_REPORTS, rest) ? OWNER_REPORTS[rest] : undefined;
  if (!isAccessConfigured(env) || (rest !== "" && rest !== "mcp" && !report)) return notFound();
  const who = await identify(req, env);
  if (!who) return text("This needs the owner's Cloudflare Access sign-in", 403);
  if (report) return report(req, env.DB, now);
  await ensureFabricSchema(env.DB);
  return fabricOwner(req, env.DB, ctx.readBody, now, who, rest === "mcp");
}

async function sourceRoute(env: FabricEnv, rest: string): Promise<Response> {
  const [version, ...parts] = rest.split("/");
  const manifest = await loadManifest(env);
  if (!manifest) return fail(503, "The source is not available in this build");
  if (version !== "live" && version !== manifest.version) {
    return fail(404, `Only the live version, ${manifest.version}, is kept`);
  }
  if (parts.length === 0) return json(manifest.files, 200, PUBLIC_READ);
  let path = "";
  try {
    path = decodeURIComponent(parts.join("/"));
  } catch {
    // A malformed escape names no file.
  }
  const body = await loadFile(env, manifest, path);
  if (body === null) return notFound();
  return respond(body, 200, "text/plain", PUBLIC_READ);
}

/** Answer any `/_fabric` request. HEAD is treated as GET; `handler` drops the body. */
export async function handleFabric(
  req: Request,
  env: FabricEnv,
  ctx: FabricContext,
): Promise<Response> {
  const now = ctx.now ?? Date.now();
  const sub = new URL(req.url).pathname.slice(BASE.length).replace(/^\/|\/$/g, "");
  const [area, ...more] = sub.split("/");
  const rest = more.join("/");

  if (area === "admin") return ownerRoutes(req, env, ctx, rest, now);
  if (area === "pull-requests") return pullRequestRoutes(req, env, ctx, rest, now);
  if (area === "inbox") return inboxRoutes(req, env, ctx, rest, now);
  if (area === "source" && rest) return sourceRoute(env, rest);
  if (sub === "fork") return text(FORK_TEXT, 200, PUBLIC_READ);

  const manifest = await loadManifest(env);
  const version = manifest?.version ?? null;
  if (area === "data" && (rest === "live" || (version !== null && rest === version))) {
    return json(
      {
        description:
          "Every trace, one file set per UTC day, as gzipped NDJSON. Addresses are cut to /24 or /48, with no headers and no trace ids.",
        index: `${CANONICAL_ORIGIN}/data/v1/index.json`,
        about: `${CANONICAL_ORIGIN}/dataset`,
      },
      200,
      PUBLIC_READ,
    );
  }
  if (sub !== "") return notFound();

  const help = helpText(version);
  // Links to itself, for a tool that was given this address instead of a page.
  const found = { ...PUBLIC_READ, link: `<${BASE}>; rel="fabric"` };
  if (!(req.headers.get("accept") ?? "").includes("application/json")) {
    return text(help, 200, found);
  }
  return json(
    {
      app: `${CANONICAL_ORIGIN}/`,
      version,
      protocol: FABRIC_PROTOCOL_URL,
      source: version ? `${BASE}/source/${version}` : null,
      data: `${BASE}/data/${version ?? "live"}`,
      pullRequests: `${BASE}/pull-requests`,
      inbox: `${BASE}/inbox`,
      fork: `${BASE}/fork`,
      help,
    },
    200,
    found,
  );
}
