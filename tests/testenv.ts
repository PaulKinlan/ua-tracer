// Shared Vitest harness for hermetic D1-backed tests.
//
// HERMETICITY CONTRACT:
//   * Uses an in-memory SQLite D1 adapter (`createSqliteD1(":memory:")`) so no test
//     can touch production Cloudflare D1.
//   * Replaces `globalThis.fetch` with a fail-closed stub so any accidental outbound
//     network call (e.g. an unseeded bot-range lookup) fails loudly instead of hitting
//     the live internet. Tests inject `fetch` / `fetchImpl` or seed `bot_ranges`.

import { resetBotRangeCache } from "../bot-verification.ts";
import { applySchema, createSqliteD1, type SqliteD1Database } from "../d1-client.ts";
import type { CfEdgeMeta, Env, HandlerContext } from "../server.ts";

const blockedFetch: typeof fetch = (input) => {
  const url =
    typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
  return Promise.reject(
    new Error(`Network fetch blocked in hermetic tests (${url}); inject fetchImpl or seed D1`),
  );
};
globalThis.fetch = blockedFetch;

const sharedDb: SqliteD1Database = createSqliteD1(":memory:");
await applySchema(sharedDb);

/** The process-local in-memory SQLite D1 database for this suite file. */
export function testDb(): SqliteD1Database {
  return sharedDb;
}

/** Build a Worker `Env` backed by the shared in-memory D1 database. */
export function testEnv(overrides: Partial<Env> = {}): Env {
  return {
    DB: sharedDb,
    ...overrides,
  };
}

/** Run `fn` with a closed D1 database handle to simulate D1 unavailability. */
export async function withClosedDb<T>(fn: (closedDb: D1Database) => Promise<T>): Promise<T> {
  const ephemeral = createSqliteD1(":memory:");
  await applySchema(ephemeral);
  ephemeral.close();
  return await fn(ephemeral);
}

/** Temporarily swap `globalThis.fetch` inside `fn` and restore the hermetic blocker afterwards. */
export async function withMockFetch<T>(mock: typeof fetch, fn: () => Promise<T>): Promise<T> {
  const prev = globalThis.fetch;
  globalThis.fetch = mock;
  try {
    return await fn();
  } finally {
    globalThis.fetch = prev;
  }
}

const TABLES = [
  "hits",
  "traces",
  "ua_aggregates",
  "probes",
  "security_probes",
  "bot_ranges",
  "repair_status",
  "daily_trace_rollups",
  "daily_security_rollups",
  "stats_snapshots",
  "change_deliveries",
  "change_subscriptions",
  "capability_changes",
  "spoof_alerts",
  "subscription_topics",
  "test_links",
  "test_link_traces",
  "rdns_results",
  "fabric_pull_requests",
  "fabric_messages",
  "third_party_hits",
  "platform_profiles",
  "api_call_profiles",
  "markdown_hits",
] as const;

export type KnownTable = (typeof TABLES)[number];

/** Delete every row from all D1 tables and clear the bot classifier's isolate cache. */
export async function clearDb(db: D1Database = sharedDb): Promise<void> {
  await db.batch(TABLES.map((t) => db.prepare(`DELETE FROM ${t}`)));
  resetBotRangeCache();
}

/** Count rows in a known D1 table. */
export async function countTable(table: KnownTable, db: D1Database = sharedDb): Promise<number> {
  const row = await db.prepare(`SELECT COUNT(*) AS c FROM ${table}`).first<{ c: number }>();
  return Number(row?.c ?? 0);
}

/** Seed cached CIDR ranges in `bot_ranges` so `classifyBot` never fetches over the network. */
export async function seedBotRanges(
  nameOrMap: string | Record<string, string[]>,
  cidrsOrDb?: string[] | D1Database,
  maybeDb: D1Database = sharedDb,
): Promise<void> {
  const now = Date.now();
  const db =
    typeof nameOrMap === "string"
      ? Array.isArray(cidrsOrDb)
        ? maybeDb
        : sharedDb
      : cidrsOrDb && !Array.isArray(cidrsOrDb)
        ? cidrsOrDb
        : maybeDb;
  const entries =
    typeof nameOrMap === "string"
      ? [[nameOrMap, Array.isArray(cidrsOrDb) ? cidrsOrDb : []] as const]
      : Object.entries(nameOrMap);

  for (const [name, prefixes] of entries) {
    await db
      .prepare(
        `INSERT INTO bot_ranges (name, fetched_at, prefixes_json)
       VALUES (?, ?, ?)
       ON CONFLICT(name) DO UPDATE SET fetched_at = excluded.fetched_at, prefixes_json = excluded.prefixes_json`,
      )
      .bind(name, now, JSON.stringify(prefixes))
      .run();
  }
}

/** Connection metadata supplied to `handler` (simulating Cloudflare `CF-Connecting-IP` + `request.cf`). */
export function connInfo(peerIp: string, cf?: CfEdgeMeta): HandlerContext {
  return cf ? { peerIp, cf } : { peerIp };
}

/** Build a Request whose URL host/proto can trigger canonical redirects (`*.workers.dev`, etc.). */
export function req(
  path: string,
  init: RequestInit & { host?: string; proto?: string } = {},
): Request {
  const { host = "uatracer.com", proto = "https", headers, ...rest } = init;
  return new Request(`${proto}://${host}${path}`, { ...rest, headers });
}

/** Pull `/r/{id}/{secret}/` out of a rendered homepage HTML response. */
export function traceBaseFromHtml(html: string): { id: string; secret: string } {
  const m = html.match(/\/r\/([A-Za-z0-9_-]+)\/([A-Za-z0-9_-]+)\//);
  if (!m) throw new Error("no /r/{id}/{secret}/ probe base found in homepage HTML");
  return { id: m[1], secret: m[2] };
}

/** Extract the trace id from the `ua-tracer-trace` Set-Cookie header. */
export function traceIdFromSetCookie(res: Response): string | null {
  const cookie = res.headers.get("set-cookie") ?? "";
  const m = cookie.match(/ua-tracer-trace=([A-Za-z0-9_-]+)/);
  return m ? m[1] : null;
}
