// SQL-backed analytical queries, multi-filter trace search, and CSV export for /traces, /reports, and /api/*.
import { prefersMarkdown } from "./markdown.ts";
import { publicTraceStats } from "./public-ip.ts";
import {
  type AgentCategory,
  type AgentFamilyInfo,
  type AgentProfileReport,
  type AsnSpoofingRow,
  type AssetKind,
  type CapabilityMatrixRow,
  type ClientHintSummary,
  type CohortDailyPoint,
  type CompareAgentsReport,
  classifyAgentFamily,
  familyQueryHints,
  MAX_TRACE_UA_CHARS,
  type MediaEnvironmentBreakdown,
  type MediaEnvironmentFamilyRow,
  normUa,
  resolveAgentFamilyBySlug,
  type TraceBaselineComparison,
  type TraceStats,
  traceStatsFromRow,
  type WebBotAuthInfo,
} from "./storage.ts";

export type {
  AgentCategory,
  AgentFamilyInfo,
  AgentProfileReport,
  AsnSpoofingRow,
  CapabilityMatrixRow,
  ClientHintSummary,
  CohortDailyPoint,
  CompareAgentsReport,
  MediaEnvironmentBreakdown,
  MediaEnvironmentFamilyRow,
  TraceBaselineComparison,
};

export type TimeWindow = "24h" | "7d" | "30d" | "all";

export function parseTimeWindow(raw: string | null | undefined): TimeWindow {
  if (raw === "24h" || raw === "7d" || raw === "30d" || raw === "all") return raw;
  return "7d";
}

export function windowToSinceMs(win: TimeWindow, now = Date.now()): number | undefined {
  switch (win) {
    case "24h":
      return now - 24 * 60 * 60 * 1000;
    case "7d":
      return now - 7 * 24 * 60 * 60 * 1000;
    case "30d":
      return now - 30 * 24 * 60 * 60 * 1000;
    case "all":
      return undefined;
  }
}

export interface TraceQueryFilters {
  ua?: string;
  jsOnly?: boolean;
  verified?: string; // "verified" | "unverified" | "unverifiable"
  bot?: string;
  kind?: string;
  asn?: number;
  country?: string;
  proto?: string;
  sinceMs?: number;
  limit?: number;
  offset?: number;
  /**
   * Keyset cursor from a previous page's `nextBefore`: return traces strictly older than it in
   * `ts DESC, id ASC` order. Takes precedence over `offset`.
   */
  before?: string;
}

/**
 * Legacy `offset` paging (old `?p=` / `?offset=` links) reads every skipped row, so it stops here.
 * New links page with `before` cursors, which read only the rows they return.
 */
export const TRACE_OFFSET_CAP = 10_000;

export interface TraceCursor {
  ts: number;
  id: string;
}

/** Encode a keyset cursor (`<ts>.<id>`) for the row after which the next page starts. */
export function encodeTraceCursor(c: TraceCursor): string {
  return `${c.ts}.${c.id}`;
}

/** Parse a `before` cursor; anything malformed is ignored (first page). */
export function parseTraceCursor(raw: string | null | undefined): TraceCursor | null {
  const m = /^(\d{1,16})\.([A-Za-z0-9_-]{1,64})$/.exec((raw ?? "").trim());
  if (!m) return null;
  const ts = Number(m[1]);
  return Number.isSafeInteger(ts) ? { ts, id: m[2] } : null;
}

export interface TraceQueryResult {
  traces: TraceStats[];
  /**
   * Total traces, only for the unfiltered list (from a cheap snapshot). Filtered lists report no
   * total: counting their matches meant scanning the whole table on every page view.
   */
  total?: number;
  /** More traces match beyond this page. */
  hasMore: boolean;
  /** Cursor for the next (older) page, when `hasMore`. */
  nextBefore?: string;
}

export async function queryTraces(
  db: D1Database,
  filters: TraceQueryFilters,
  opts: {
    /** Cheap source for the unfiltered total (e.g. a snapshot); never `COUNT(*)`. */
    unfilteredTotal?: () => Promise<number>;
  } = {},
): Promise<TraceQueryResult> {
  const limit = Math.min(Math.max(1, filters.limit ?? 50), 200);
  const offset = Math.max(0, filters.offset ?? 0);
  const where: string[] = [];
  const params: unknown[] = [];

  const uaTrimmed = (filters.ua ?? "").trim();
  if (uaTrimmed.length > MAX_TRACE_UA_CHARS) {
    return { traces: [], hasMore: false };
  }
  if (uaTrimmed) {
    const exactKey = normUa(uaTrimmed);
    const exactAgg = await db
      .prepare("SELECT 1 AS hit FROM ua_aggregates WHERE norm_ua = ?")
      .bind(exactKey)
      .first<{ hit: number }>();
    if (exactAgg) {
      where.push("norm_ua = ?");
      params.push(exactKey);
    } else {
      where.push("instr(LOWER(ua), ?) > 0");
      params.push(uaTrimmed.toLowerCase());
    }
  }
  if (filters.jsOnly) {
    where.push("js_ran = 1");
  }
  if (
    filters.verified === "verified" ||
    filters.verified === "unverified" ||
    filters.verified === "unverifiable"
  ) {
    where.push("verified_status = ?");
    params.push(filters.verified);
  }
  if (filters.bot) {
    where.push("bot_name = ?");
    params.push(filters.bot);
  }
  if (filters.kind) {
    where.push("EXISTS (SELECT 1 FROM json_each(kinds_json) WHERE value = ?)");
    params.push(filters.kind);
  }
  if (filters.asn !== undefined && Number.isFinite(filters.asn) && filters.asn > 0) {
    where.push("asn = ?");
    params.push(filters.asn);
  }
  if (filters.country) {
    // Countries are stored upper-case (Cloudflare ISO codes), so `country = ?` uses its index.
    where.push("country = ?");
    params.push(filters.country.trim().slice(0, 16).toUpperCase());
  }
  if (filters.proto) {
    where.push("http_protocol = ?");
    params.push(filters.proto.trim().slice(0, 32));
  }
  if (filters.sinceMs !== undefined && Number.isFinite(filters.sinceMs)) {
    where.push("ts >= ?");
    params.push(filters.sinceMs);
  }

  const unfiltered = where.length === 0;
  const cursor = parseTraceCursor(filters.before);
  if (cursor) {
    // `ts <= ?` gives SQLite an index range; the OR breaks ties within the same millisecond.
    where.push("ts <= ? AND (ts < ? OR id > ?)");
    params.push(cursor.ts, cursor.ts, cursor.id);
  }
  const useOffset = cursor ? 0 : offset;
  const whereSql = where.length > 0 ? `WHERE ${where.join(" AND ")}` : "";
  const total = unfiltered && opts.unfilteredTotal ? await opts.unfilteredTotal() : undefined;
  const withTotal = total !== undefined ? { total } : {};
  if (useOffset >= TRACE_OFFSET_CAP) return { traces: [], hasMore: false, ...withTotal };

  // One extra row says whether an older page exists, without counting every match.
  const rows = await db
    .prepare(
      `SELECT id, ts, ua, ip, verified_json, asset_count, js_ran, kinds_json,
            asn, as_org, country, colo, http_protocol, tls_version, tls_cipher, rtt_ms
     FROM traces ${whereSql}
     ORDER BY ts DESC, id ASC
     LIMIT ? OFFSET ?`,
    )
    .bind(...params, limit + 1, useOffset)
    .all<Parameters<typeof traceStatsFromRow>[0]>();

  const hasMore = rows.results.length > limit;
  const traces = rows.results.slice(0, limit).map(traceStatsFromRow);
  const last = traces[traces.length - 1];
  return {
    traces,
    hasMore,
    ...(hasMore && last ? { nextBefore: encodeTraceCursor({ ts: last.ts, id: last.id }) } : {}),
    ...withTotal,
  };
}

export type MatrixTier = "HTML / Meta" | "Subresources" | "JS & Execution" | "Advanced & Trap";

export interface MatrixStage {
  kind: AssetKind;
  label: string;
  tier: MatrixTier;
}

export interface MatrixTierDef {
  tier: MatrixTier;
  label: MatrixTier;
  kinds: readonly AssetKind[];
  stages: readonly MatrixStage[];
}

export const MATRIX_STAGES: readonly MatrixStage[] = [
  { kind: "noscript-img", label: "Noscript", tier: "HTML / Meta" },
  { kind: "markdown-alt", label: "Markdown", tier: "HTML / Meta" },
  { kind: "manifest", label: "Manifest", tier: "HTML / Meta" },
  { kind: "iframe", label: "Iframe", tier: "HTML / Meta" },
  { kind: "iframe-img", label: "Iframe img", tier: "HTML / Meta" },
  { kind: "css", label: "CSS", tier: "Subresources" },
  { kind: "css-bg", label: "CSS bg", tier: "Subresources" },
  { kind: "css-font", label: "Font", tier: "Subresources" },
  { kind: "css-import", label: "@import", tier: "Subresources" },
  { kind: "css-print", label: "Print CSS", tier: "Subresources" },
  { kind: "css-has", label: "CSS :has", tier: "Subresources" },
  { kind: "css-anchor", label: "Anchor", tier: "Subresources" },
  { kind: "pic-avif", label: "AVIF", tier: "Subresources" },
  { kind: "video-poster", label: "Poster", tier: "Subresources" },
  { kind: "video-src", label: "Video", tier: "Subresources" },
  { kind: "redirect-target", label: "302 follow", tier: "Subresources" },
  { kind: "js", label: "JS dl", tier: "Subresources" },
  { kind: "module", label: "Module", tier: "Subresources" },
  { kind: "js-ran", label: "JS ran", tier: "JS & Execution" },
  { kind: "js-delayed", label: "JS delayed", tier: "JS & Execution" },
  { kind: "module-ran", label: "Mod ran", tier: "JS & Execution" },
  { kind: "fetch-ran", label: "Fetch", tier: "JS & Execution" },
  { kind: "wasm-ran", label: "Wasm", tier: "JS & Execution" },
  { kind: "worker-ran", label: "Worker", tier: "JS & Execution" },
  { kind: "ws", label: "WS", tier: "JS & Execution" },
  { kind: "sse", label: "SSE", tier: "JS & Execution" },
  { kind: "fetch-later", label: "fetchLater", tier: "JS & Execution" },
  { kind: "pagehide", label: "Pagehide", tier: "JS & Execution" },
  { kind: "timing", label: "Timing", tier: "JS & Execution" },
  { kind: "shadow-img", label: "Shadow img", tier: "Advanced & Trap" },
  { kind: "speculation-prefetch", label: "Speculation", tier: "Advanced & Trap" },
  { kind: "csp-report", label: "CSP", tier: "Advanced & Trap" },
  { kind: "ping", label: "Ping", tier: "Advanced & Trap" },
  { kind: "harness", label: "Harness", tier: "Advanced & Trap" },
  { kind: "webmcp-api", label: "WebMCP", tier: "Advanced & Trap" },
  { kind: "webmcp-tool", label: "MCP Tool", tier: "Advanced & Trap" },
  { kind: "agent-form", label: "Agent Form", tier: "Advanced & Trap" },
  { kind: "css-print-bg", label: "Print bg", tier: "Advanced & Trap" },
  { kind: "css-never", label: "MQ trap", tier: "Advanced & Trap" },
  { kind: "robots-disallowed", label: "Robots trap", tier: "Advanced & Trap" },
];

const MATRIX_TIER_ORDER: readonly MatrixTier[] = [
  "HTML / Meta",
  "Subresources",
  "JS & Execution",
  "Advanced & Trap",
];

export const MATRIX_TIER_DEFS: readonly MatrixTierDef[] = MATRIX_TIER_ORDER.map((tier) => {
  const stages = MATRIX_STAGES.filter((s) => s.tier === tier);
  return {
    tier,
    label: tier,
    kinds: stages.map((s) => s.kind),
    stages,
  };
});

export type MatrixGroupBy = "raw" | "family";
export type MatrixFilter = "all" | "bots" | "js" | "spoofed" | "datacenter";

export interface CapabilityMatrixOptions {
  sinceMs?: number;
  limit?: number;
  groupBy?: MatrixGroupBy;
  filter?: MatrixFilter;
  hideEmpty?: boolean;
}

const BOT_CATEGORIES = new Set<AgentCategory>(["verified-crawler", "ai-bot", "social"]);
const DATACENTER_BROWSER_FLAG = "datacenter-browser";
const PROFILE_SCAN_LIMIT = 3000;
const BASELINE_SAMPLE_LIMIT = 300;
const BASELINE_SCAN_LIMIT = 3000;
const FAMILY_BUCKET_LIMIT = 5000;

function parseJsonArray(raw: string | null | undefined): string[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

function pct(part: number, total: number): number {
  return total > 0 ? Math.round((part / total) * 100) : 0;
}

function isBotTrace(ua: string, botName: string | null): boolean {
  if (botName !== null) return true;
  return BOT_CATEGORIES.has(classifyAgentFamily(ua, botName).category);
}

function hasMatrixSubresources(counts: Record<string, number>): boolean {
  return MATRIX_STAGES.some((stage) => (counts[stage.kind] ?? 0) > 0);
}

function buildTraceFilterWhere(
  opts: { sinceMs?: number; filter?: MatrixFilter },
  alias = "",
): { clauses: string[]; params: unknown[] } {
  const prefix = alias ? `${alias}.` : "";
  const clauses: string[] = [];
  const params: unknown[] = [];
  if (opts.sinceMs !== undefined && Number.isFinite(opts.sinceMs)) {
    clauses.push(`${prefix}ts >= ?`);
    params.push(opts.sinceMs);
  }
  switch (opts.filter) {
    case "js":
      clauses.push(`${prefix}js_ran = 1`);
      break;
    case "spoofed":
      clauses.push(`${prefix}verified_status = 'unverified'`);
      break;
    case "datacenter":
      clauses.push(`${prefix}anomaly_flags_json LIKE '%${DATACENTER_BROWSER_FLAG}%'`);
      break;
    default:
      break;
  }
  return { clauses, params };
}

async function matrixByRawUa(
  db: D1Database,
  opts: { sinceMs?: number; filter: MatrixFilter; hideEmpty: boolean; limit: number },
): Promise<CapabilityMatrixRow[]> {
  const { clauses, params } = buildTraceFilterWhere(opts);
  const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  const needsPostFilter = opts.filter === "bots" || opts.hideEmpty;
  const candidateLimit = needsPostFilter ? Math.max(opts.limit * 5, 250) : opts.limit;

  const topUas = await db
    .prepare(
      `SELECT norm_ua,
              MIN(CASE WHEN ua = '' THEN '(no user-agent)' ELSE ua END) AS display_ua,
              MAX(bot_name) AS bot_name,
              COUNT(*) AS total
       FROM traces ${whereSql}
       GROUP BY norm_ua
       ORDER BY total DESC
       LIMIT ?`,
    )
    .bind(...params, candidateLimit)
    .all<{ norm_ua: string; display_ua: string; bot_name: string | null; total: number }>();

  const innerFilter = buildTraceFilterWhere(opts, "t");
  const innerWhereSql = ["t.norm_ua = ?", ...innerFilter.clauses].join(" AND ");

  const out: CapabilityMatrixRow[] = [];
  for (const group of topUas.results) {
    if (opts.filter === "bots" && !isBotTrace(group.display_ua, group.bot_name)) {
      continue;
    }
    const kindRes = await db
      .prepare(
        `SELECT j.value AS kind, COUNT(DISTINCT t.id) AS cnt
         FROM traces t, json_each(t.kinds_json) j
         WHERE ${innerWhereSql}
         GROUP BY j.value`,
      )
      .bind(group.norm_ua, ...innerFilter.params)
      .all<{ kind: string; cnt: number }>();
    const counts: Record<string, number> = {};
    for (const r of kindRes.results) counts[r.kind] = Number(r.cnt);
    if (opts.hideEmpty && !hasMatrixSubresources(counts)) {
      continue;
    }
    out.push({
      label: group.display_ua,
      normUa: group.norm_ua,
      total: Number(group.total),
      counts,
    });
    if (out.length >= opts.limit) break;
  }
  return out;
}

interface FamilyBucketRow {
  ua: string;
  norm_ua: string;
  bot_name: string | null;
  verified_status: string | null;
  js_ran: number;
  kinds_json: string;
  row_count: number;
}

async function matrixByFamily(
  db: D1Database,
  opts: { sinceMs?: number; filter: MatrixFilter; hideEmpty: boolean; limit: number },
): Promise<CapabilityMatrixRow[]> {
  const { clauses, params } = buildTraceFilterWhere(opts);
  const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  const buckets = await db
    .prepare(
      `SELECT MIN(CASE WHEN ua = '' THEN '(no user-agent)' ELSE ua END) AS ua,
              norm_ua,
              bot_name,
              verified_status,
              js_ran,
              kinds_json,
              COUNT(*) AS row_count
       FROM traces ${whereSql}
       GROUP BY norm_ua, bot_name, verified_status, js_ran, kinds_json
       ORDER BY row_count DESC
       LIMIT ?`,
    )
    .bind(...params, FAMILY_BUCKET_LIMIT)
    .all<FamilyBucketRow>();

  const bySlug = new Map<
    string,
    {
      family: AgentFamilyInfo;
      total: number;
      jsRanCount: number;
      verifiedCount: number;
      unverifiedCount: number;
      normUas: Set<string>;
      counts: Record<string, number>;
    }
  >();

  for (const bucket of buckets.results) {
    if (opts.filter === "bots" && !isBotTrace(bucket.ua, bucket.bot_name)) {
      continue;
    }
    const family = classifyAgentFamily(bucket.ua, bucket.bot_name);
    let acc = bySlug.get(family.slug);
    if (!acc) {
      acc = {
        family,
        total: 0,
        jsRanCount: 0,
        verifiedCount: 0,
        unverifiedCount: 0,
        normUas: new Set<string>(),
        counts: {},
      };
      bySlug.set(family.slug, acc);
    }
    const n = Number(bucket.row_count);
    acc.total += n;
    if (bucket.js_ran) acc.jsRanCount += n;
    if (bucket.verified_status === "verified") acc.verifiedCount += n;
    else if (bucket.verified_status === "unverified") acc.unverifiedCount += n;
    acc.normUas.add(bucket.norm_ua);
    for (const kind of new Set(parseJsonArray(bucket.kinds_json))) {
      acc.counts[kind] = (acc.counts[kind] ?? 0) + n;
    }
  }

  let rows: CapabilityMatrixRow[] = [...bySlug.values()].map((acc) => ({
    label: acc.family.label,
    normUa: null,
    slug: acc.family.slug,
    category: acc.family.category,
    total: acc.total,
    jsRanCount: acc.jsRanCount,
    verifiedCount: acc.verifiedCount,
    unverifiedCount: acc.unverifiedCount,
    rawUaCount: acc.normUas.size,
    counts: acc.counts,
  }));

  if (opts.hideEmpty) {
    rows = rows.filter((row) => hasMatrixSubresources(row.counts));
  }

  rows.sort((a, b) => b.total - a.total || a.label.localeCompare(b.label));
  return rows.slice(0, opts.limit);
}

/**
 * Compute the crawler capability matrix grouped by normalized UA (`"raw"`, default)
 * or canonical agent family (`"family"`), with optional cohort filtering and empty-row suppression.
 */
export async function crawlerCapabilityMatrix(
  db: D1Database,
  opts: CapabilityMatrixOptions = {},
): Promise<CapabilityMatrixRow[]> {
  const limit = Math.min(Math.max(1, opts.limit ?? 20), 50);
  const groupBy = opts.groupBy ?? "raw";
  const filter = opts.filter ?? "all";
  const hideEmpty = opts.hideEmpty ?? false;

  if (groupBy === "family") {
    return await matrixByFamily(db, { sinceMs: opts.sinceMs, filter, hideEmpty, limit });
  }
  return await matrixByRawUa(db, { sinceMs: opts.sinceMs, filter, hideEmpty, limit });
}

export interface BotSpoofingRow {
  bot: string;
  verified: number;
  unverified: number;
  unverifiable: number;
  total: number;
}

export interface SpoofingAsnRow {
  bot: string;
  asn: number;
  asOrg: string | null;
  count: number;
}

export async function botSpoofingReport(
  db: D1Database,
  opts: { sinceMs?: number } = {},
): Promise<{ bots: BotSpoofingRow[]; topSpoofingAsns: SpoofingAsnRow[] }> {
  const sinceClause = opts.sinceMs !== undefined ? "AND ts >= ?" : "";
  const params = opts.sinceMs !== undefined ? [opts.sinceMs] : [];

  const [botRes, asnRes] = await Promise.all([
    db
      .prepare(
        `SELECT bot_name AS bot,
              SUM(CASE WHEN verified_status = 'verified' THEN 1 ELSE 0 END) AS verified,
              SUM(CASE WHEN verified_status = 'unverified' THEN 1 ELSE 0 END) AS unverified,
              SUM(CASE WHEN verified_status = 'unverifiable' THEN 1 ELSE 0 END) AS unverifiable,
              COUNT(*) AS total
       FROM traces
       WHERE bot_name IS NOT NULL ${sinceClause}
       GROUP BY bot_name
       ORDER BY total DESC`,
      )
      .bind(...params)
      .all<{
        bot: string;
        verified: number;
        unverified: number;
        unverifiable: number;
        total: number;
      }>(),
    db
      .prepare(
        `SELECT bot_name AS bot, asn, MAX(as_org) AS as_org, COUNT(*) AS count
       FROM traces
       WHERE verified_status = 'unverified' AND asn IS NOT NULL ${sinceClause}
       GROUP BY bot_name, asn
       ORDER BY count DESC
       LIMIT 15`,
      )
      .bind(...params)
      .all<{ bot: string; asn: number; as_org: string | null; count: number }>(),
  ]);

  return {
    bots: botRes.results.map((r) => ({
      bot: r.bot,
      verified: Number(r.verified),
      unverified: Number(r.unverified),
      unverifiable: Number(r.unverifiable),
      total: Number(r.total),
    })),
    topSpoofingAsns: asnRes.results.map((r) => ({
      bot: r.bot,
      asn: Number(r.asn),
      asOrg: r.as_org,
      count: Number(r.count),
    })),
  };
}

export interface DailyActivityPoint {
  day: string;
  traces: number;
  jsRan: number;
  verifiedBots: number;
  spoofedBots: number;
  securityHits: number;
}

export async function dailyActivitySeries(
  db: D1Database,
  opts: { days?: number; now?: number } = {},
): Promise<DailyActivityPoint[]> {
  const days = Math.min(Math.max(1, opts.days ?? 14), 90);
  const now = opts.now ?? Date.now();
  const sinceMs = now - days * 86_400_000;

  const [traceRes, secRes] = await Promise.all([
    db
      .prepare(
        `SELECT strftime('%Y-%m-%d', ts / 1000, 'unixepoch') AS day,
              COUNT(*) AS traces,
              SUM(js_ran) AS js_ran,
              SUM(CASE WHEN verified_status = 'verified' THEN 1 ELSE 0 END) AS verified_bots,
              SUM(CASE WHEN verified_status = 'unverified' THEN 1 ELSE 0 END) AS spoofed_bots
       FROM traces
       WHERE ts >= ?
       GROUP BY day
       ORDER BY day ASC`,
      )
      .bind(sinceMs)
      .all<{
        day: string;
        traces: number;
        js_ran: number;
        verified_bots: number;
        spoofed_bots: number;
      }>(),
    db
      .prepare(
        `SELECT strftime('%Y-%m-%d', last_ts / 1000, 'unixepoch') AS day,
              COALESCE(SUM(hit_count), 0) AS hits
       FROM security_probes
       WHERE last_ts >= ?
       GROUP BY day
       ORDER BY day ASC`,
      )
      .bind(sinceMs)
      .all<{ day: string; hits: number }>(),
  ]);

  const byDay = new Map<string, DailyActivityPoint>();
  for (const r of traceRes.results) {
    byDay.set(r.day, {
      day: r.day,
      traces: Number(r.traces),
      jsRan: Number(r.js_ran ?? 0),
      verifiedBots: Number(r.verified_bots ?? 0),
      spoofedBots: Number(r.spoofed_bots ?? 0),
      securityHits: 0,
    });
  }
  for (const r of secRes.results) {
    const cur = byDay.get(r.day) ?? {
      day: r.day,
      traces: 0,
      jsRan: 0,
      verifiedBots: 0,
      spoofedBots: 0,
      securityHits: 0,
    };
    cur.securityHits = Number(r.hits);
    byDay.set(r.day, cur);
  }
  return [...byDay.values()].sort((a, b) => a.day.localeCompare(b.day));
}

export interface NetworkBreakdown {
  byProtocol: Array<{ protocol: string; count: number }>;
  byTls: Array<{ tls: string; count: number }>;
  topAsns: Array<{ asn: number; asOrg: string | null; count: number; jsRan: number }>;
  topCountries: Array<{ country: string; count: number }>;
}

export async function protocolAndNetworkBreakdown(
  db: D1Database,
  opts: { sinceMs?: number } = {},
): Promise<NetworkBreakdown> {
  const where = opts.sinceMs !== undefined ? "AND ts >= ?" : "";
  const params = opts.sinceMs !== undefined ? [opts.sinceMs] : [];

  const [protoRes, tlsRes, asnRes, countryRes] = await Promise.all([
    db
      .prepare(
        `SELECT http_protocol AS protocol, COUNT(*) AS count
       FROM traces WHERE http_protocol IS NOT NULL ${where}
       GROUP BY http_protocol ORDER BY count DESC LIMIT 10`,
      )
      .bind(...params)
      .all<{ protocol: string; count: number }>(),
    db
      .prepare(
        `SELECT tls_version AS tls, COUNT(*) AS count
       FROM traces WHERE tls_version IS NOT NULL ${where}
       GROUP BY tls_version ORDER BY count DESC LIMIT 10`,
      )
      .bind(...params)
      .all<{ tls: string; count: number }>(),
    db
      .prepare(
        `SELECT asn, MAX(as_org) AS as_org, COUNT(*) AS count, SUM(js_ran) AS js_ran
       FROM traces WHERE asn IS NOT NULL ${where}
       GROUP BY asn ORDER BY count DESC LIMIT 15`,
      )
      .bind(...params)
      .all<{ asn: number; as_org: string | null; count: number; js_ran: number }>(),
    db
      .prepare(
        `SELECT country, COUNT(*) AS count
       FROM traces WHERE country IS NOT NULL ${where}
       GROUP BY country ORDER BY count DESC LIMIT 15`,
      )
      .bind(...params)
      .all<{ country: string; count: number }>(),
  ]);

  return {
    byProtocol: protoRes.results.map((r) => ({ protocol: r.protocol, count: Number(r.count) })),
    byTls: tlsRes.results.map((r) => ({ tls: r.tls, count: Number(r.count) })),
    topAsns: asnRes.results.map((r) => ({
      asn: Number(r.asn),
      asOrg: r.as_org,
      count: Number(r.count),
      jsRan: Number(r.js_ran ?? 0),
    })),
    topCountries: countryRes.results.map((r) => ({ country: r.country, count: Number(r.count) })),
  };
}

function csvCell(raw: string | number | boolean | null | undefined): string {
  const str = raw === null || raw === undefined ? "" : String(raw);
  // Neutralize spreadsheet formula-injection prefixes on untrusted values.
  const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  if (/[",\n\r]/.test(safe)) {
    return `"${safe.replaceAll('"', '""')}"`;
  }
  return safe;
}

export function tracesToCsv(traces: TraceStats[]): string {
  const header = [
    "id",
    "ts",
    "iso",
    "ua",
    "ip",
    "bot",
    "verified_status",
    "asset_count",
    "js_ran",
    "kinds",
    "asn",
    "as_org",
    "country",
    "colo",
    "http_protocol",
    "tls_version",
  ].join(",");
  const rows = traces.map((t) =>
    [
      csvCell(t.id),
      csvCell(t.ts),
      csvCell(new Date(t.ts).toISOString()),
      csvCell(t.ua),
      csvCell(publicTraceStats(t).ip),
      csvCell(t.verified?.bot ?? ""),
      csvCell(t.verified?.status ?? ""),
      csvCell(t.assetCount),
      csvCell(t.jsRan),
      csvCell(t.kinds.join(" ")),
      csvCell(t.cf?.asn ?? ""),
      csvCell(t.cf?.asOrg ?? ""),
      csvCell(t.cf?.country ?? ""),
      csvCell(t.cf?.colo ?? ""),
      csvCell(t.cf?.httpProtocol ?? ""),
      csvCell(t.cf?.tlsVersion ?? ""),
    ].join(","),
  );
  return `${[header, ...rows].join("\n")}\n`;
}

type ProfileTraceRow = Parameters<typeof traceStatsFromRow>[0] & {
  bot_name: string | null;
  verified_status: string | null;
};

const PROFILE_COLS = `id, ts, ua, ip, verified_json, bot_name, verified_status,
              asset_count, js_ran, kinds_json,
              asn, as_org, country, colo, http_protocol, tls_version, tls_cipher, rtt_ms,
              web_bot_auth_json, anomaly_flags_json`;

async function loadFamilyProfileRows(
  db: D1Database,
  slug: string,
  hasSince: boolean,
  sinceMs: number | undefined,
  limit: number,
): Promise<ProfileTraceRow[]> {
  const hints = familyQueryHints(slug);
  if (hints.botNames.length === 0 && hints.uaTokens.length === 0) {
    const whereSql = hasSince ? "WHERE ts >= ?" : "";
    const params = hasSince ? [sinceMs] : [];
    const res = await db
      .prepare(
        `SELECT ${PROFILE_COLS}
       FROM traces ${whereSql}
       ORDER BY ts DESC, id ASC
       LIMIT ?`,
      )
      .bind(...params, limit)
      .all<ProfileTraceRow>();
    return res.results;
  }

  // Query tiny ua_aggregates first to resolve exact indexed norm_ua keys for this family.
  const normUas: string[] = [];
  if (hints.uaTokens.length > 0) {
    const tokenCond = hints.uaTokens.map(() => "instr(norm_ua, ?) > 0").join(" OR ");
    const aggRes = await db
      .prepare(
        `SELECT norm_ua, ua FROM ua_aggregates WHERE ${tokenCond} ORDER BY count DESC LIMIT 400`,
      )
      .bind(...hints.uaTokens)
      .all<{ norm_ua: string; ua: string }>();
    for (const r of aggRes.results) {
      if (classifyAgentFamily(r.ua, null).slug === slug) {
        normUas.push(r.norm_ua);
        if (normUas.length >= 80) break;
      }
    }
  }

  const sinceClause = hasSince ? " AND ts >= ?" : "";
  const sinceParams = hasSince ? [sinceMs] : [];
  const stmts: D1PreparedStatement[] = hints.botNames.map((botName) =>
    db
      .prepare(
        `SELECT ${PROFILE_COLS} FROM traces WHERE bot_name = ?${sinceClause} ORDER BY ts DESC LIMIT ?`,
      )
      .bind(botName, ...sinceParams, limit),
  );

  if (normUas.length > 0) {
    const placeholders = normUas.map(() => "?").join(", ");
    stmts.push(
      db
        .prepare(
          `SELECT ${PROFILE_COLS} FROM traces WHERE norm_ua IN (${placeholders})${sinceClause} ORDER BY ts DESC, id ASC LIMIT ?`,
        )
        .bind(...normUas, ...sinceParams, limit),
    );
  } else if (hints.uaTokens.length > 0) {
    // Fallback when traces were seeded directly without ua_aggregates rows.
    const tokenCond = hints.uaTokens.map(() => "instr(LOWER(ua), ?) > 0").join(" OR ");
    stmts.push(
      db
        .prepare(
          `SELECT ${PROFILE_COLS} FROM traces WHERE (${tokenCond})${sinceClause} ORDER BY ts DESC, id ASC LIMIT ?`,
        )
        .bind(...hints.uaTokens, ...sinceParams, limit),
    );
  }

  const batchResults = await db.batch<ProfileTraceRow>(stmts);
  const byId = new Map<string, ProfileTraceRow>();
  for (const res of batchResults) {
    for (const row of res.results ?? []) {
      if (!byId.has(row.id)) byId.set(row.id, row);
    }
  }
  return [...byId.values()]
    .sort((a, b) => Number(b.ts) - Number(a.ts) || a.id.localeCompare(b.id))
    .slice(0, limit);
}

/**
 * Build a detailed profile report for an agent family slug over up to 3,000 matching traces.
 * Returns `null` when `slug` is not a known family; returns a zeroed report when no traces match.
 */
export async function agentProfileReport(
  db: D1Database,
  slug: string,
  opts: { sinceMs?: number } = {},
): Promise<AgentProfileReport | null> {
  const family = resolveAgentFamilyBySlug(slug);
  if (!family) return null;

  const hasSince = opts.sinceMs !== undefined && Number.isFinite(opts.sinceMs);
  const rows = await loadFamilyProfileRows(
    db,
    family.slug,
    hasSince,
    opts.sinceMs,
    PROFILE_SCAN_LIMIT,
  );

  let total = 0;
  let jsRan = 0;
  let sumAssets = 0;
  let verified = 0;
  let unverified = 0;
  let unverifiable = 0;
  let webBotAuthCount = 0;
  let robotsViolations = 0;

  const kindCounts: Record<string, number> = {};
  const asnMap = new Map<number, { asn: number; asOrg: string | null; count: number }>();
  const protoMap = new Map<string, number>();
  const anomalyMap = new Map<string, number>();
  const uaMap = new Map<string, number>();
  const recentTraces: TraceStats[] = [];

  for (const row of rows) {
    if (classifyAgentFamily(row.ua, row.bot_name).slug !== family.slug) continue;

    const stats = traceStatsFromRow(row);
    total += 1;
    if (stats.jsRan) jsRan += 1;
    sumAssets += stats.assetCount;

    const vStatus = row.verified_status ?? stats.verified?.status ?? null;
    if (vStatus === "verified") verified += 1;
    else if (vStatus === "unverified") unverified += 1;
    else if (vStatus === "unverifiable") unverifiable += 1;

    if (stats.webBotAuth?.present) webBotAuthCount += 1;

    const distinctKinds = new Set(stats.kinds);
    for (const kind of distinctKinds) {
      kindCounts[kind] = (kindCounts[kind] ?? 0) + 1;
    }

    const flags = new Set(stats.anomalyFlags ?? []);
    if (
      distinctKinds.has("robots-disallowed") ||
      flags.has("robots-disallowed-fetched") ||
      flags.has("robots-violation") ||
      flags.has("robots-disallowed")
    ) {
      robotsViolations += 1;
    }

    if (stats.cf?.asn !== undefined) {
      const existing = asnMap.get(stats.cf.asn);
      if (existing) {
        existing.count += 1;
        if (!existing.asOrg && stats.cf.asOrg) existing.asOrg = stats.cf.asOrg;
      } else {
        asnMap.set(stats.cf.asn, {
          asn: stats.cf.asn,
          asOrg: stats.cf.asOrg ?? null,
          count: 1,
        });
      }
    }

    if (stats.cf?.httpProtocol) {
      protoMap.set(stats.cf.httpProtocol, (protoMap.get(stats.cf.httpProtocol) ?? 0) + 1);
    }

    for (const flag of flags) {
      anomalyMap.set(flag, (anomalyMap.get(flag) ?? 0) + 1);
    }

    const displayUa = row.ua || "(no user-agent)";
    uaMap.set(displayUa, (uaMap.get(displayUa) ?? 0) + 1);

    if (recentTraces.length < 20) {
      recentTraces.push(stats);
    }
  }

  return {
    family,
    total,
    jsRan,
    avgAssets: total > 0 ? round2(sumAssets / total) : 0,
    verified,
    unverified,
    unverifiable,
    webBotAuthCount,
    robotsViolations,
    kindCounts,
    topAsns: [...asnMap.values()].sort((a, b) => b.count - a.count || a.asn - b.asn).slice(0, 10),
    protocols: [...protoMap.entries()]
      .map(([protocol, count]) => ({ protocol, count }))
      .sort((a, b) => b.count - a.count || a.protocol.localeCompare(b.protocol)),
    anomalyCounts: [...anomalyMap.entries()]
      .map(([flag, count]) => ({ flag, count }))
      .sort((a, b) => b.count - a.count || a.flag.localeCompare(b.flag)),
    rawUas: [...uaMap.entries()]
      .map(([ua, count]) => ({ ua, count }))
      .sort((a, b) => b.count - a.count || a.ua.localeCompare(b.ua))
      .slice(0, 15),
    recentTraces,
  };
}

/**
 * Compare two agent families side-by-side over the same time window.
 * Returns `null` if either slug does not resolve to a known agent family.
 */
export async function compareAgentsReport(
  db: D1Database,
  slugA: string,
  slugB: string,
  opts: { sinceMs?: number } = {},
): Promise<CompareAgentsReport | null> {
  const [a, b] = await Promise.all([
    agentProfileReport(db, slugA, opts),
    agentProfileReport(db, slugB, opts),
  ]);
  if (!a || !b) return null;

  const deltas: CompareAgentsReport["deltas"] = [
    {
      metric: "jsRatePct",
      label: "JS execution",
      aValue: pct(a.jsRan, a.total),
      bValue: pct(b.jsRan, b.total),
      unit: "pct",
    },
    {
      metric: "avgAssets",
      label: "Avg assets / trace",
      aValue: a.avgAssets,
      bValue: b.avgAssets,
      unit: "num",
    },
    {
      metric: "verifiedPct",
      label: "Verified IP",
      aValue: pct(a.verified, a.total),
      bValue: pct(b.verified, b.total),
      unit: "pct",
    },
    {
      metric: "cssPct",
      label: "CSS fetched",
      aValue: pct(a.kindCounts.css ?? 0, a.total),
      bValue: pct(b.kindCounts.css ?? 0, b.total),
      unit: "pct",
    },
    {
      metric: "modulePct",
      label: "Module executed",
      aValue: pct(a.kindCounts["module-ran"] ?? 0, a.total),
      bValue: pct(b.kindCounts["module-ran"] ?? 0, b.total),
      unit: "pct",
    },
    {
      metric: "wasmPct",
      label: "Wasm executed",
      aValue: pct(a.kindCounts["wasm-ran"] ?? 0, a.total),
      bValue: pct(b.kindCounts["wasm-ran"] ?? 0, b.total),
      unit: "pct",
    },
    {
      metric: "workerPct",
      label: "Worker executed",
      aValue: pct(a.kindCounts["worker-ran"] ?? 0, a.total),
      bValue: pct(b.kindCounts["worker-ran"] ?? 0, b.total),
      unit: "pct",
    },
    {
      metric: "webBotAuthPct",
      label: "Web Bot Auth",
      aValue: pct(a.webBotAuthCount, a.total),
      bValue: pct(b.webBotAuthCount, b.total),
      unit: "pct",
    },
    {
      metric: "robotsViolationPct",
      label: "Robots violations",
      aValue: pct(a.robotsViolations, a.total),
      bValue: pct(b.robotsViolations, b.total),
      unit: "pct",
    },
  ];

  return { a, b, deltas };
}

/**
 * Compare a single trace's sub-resource count and JS execution against recent traces
 * from the same agent family (or exact normalized UA for generic buckets).
 */
/** Per-family baseline totals over the most recent traces (at most `BASELINE_SAMPLE_LIMIT` each). */
export type FamilyBaselines = Record<string, { n: number; totalAssets: number; jsCount: number }>;

/**
 * Scan the latest `BASELINE_SCAN_LIMIT` traces once and total them per agent family. Shared by every
 * trace page, so callers should serve it from a snapshot rather than rescan per view.
 */
export async function computeFamilyBaselines(db: D1Database): Promise<FamilyBaselines> {
  const res = await db
    .prepare(
      `SELECT ua, bot_name, asset_count, js_ran FROM traces
       ORDER BY ts DESC, id ASC
       LIMIT ?`,
    )
    .bind(BASELINE_SCAN_LIMIT)
    .all<{ ua: string; bot_name: string | null; asset_count: number; js_ran: number }>();
  const out: FamilyBaselines = {};
  for (const r of res.results) {
    const slug = classifyAgentFamily(r.ua, r.bot_name).slug;
    const b = out[slug] ?? { n: 0, totalAssets: 0, jsCount: 0 };
    if (b.n >= BASELINE_SAMPLE_LIMIT) continue;
    b.n += 1;
    b.totalAssets += Number(r.asset_count ?? 0);
    if (r.js_ran) b.jsCount += 1;
    out[slug] = b;
  }
  return out;
}

export async function traceBaselineComparison(
  db: D1Database,
  trace: {
    ua: string;
    botName?: string | null;
    assetCount: number;
    jsRan: boolean;
    sinceMs?: number;
  },
  opts: {
    /** Cached `computeFamilyBaselines`, used for named families when there is no `sinceMs`. */
    familyBaselines?: () => Promise<FamilyBaselines>;
  } = {},
): Promise<TraceBaselineComparison | null> {
  const family = classifyAgentFamily(trace.ua, trace.botName);
  const isGenericFamily = family.slug === "other" || family.slug === "other-bots";
  const hasSince = trace.sinceMs !== undefined && Number.isFinite(trace.sinceMs);

  const samples: Array<{ assetCount: number; jsRan: boolean }> = [];
  let totals: { n: number; totalAssets: number; jsCount: number } | null = null;
  if (!isGenericFamily && !hasSince && opts.familyBaselines) {
    totals = (await opts.familyBaselines())[family.slug] ?? { n: 0, totalAssets: 0, jsCount: 0 };
  } else if (isGenericFamily) {
    const clauses = ["norm_ua = ?"];
    const params: unknown[] = [normUa(trace.ua)];
    if (hasSince) {
      clauses.push("ts >= ?");
      params.push(trace.sinceMs);
    }
    const res = await db
      .prepare(
        `SELECT asset_count, js_ran FROM traces
         WHERE ${clauses.join(" AND ")}
         ORDER BY ts DESC, id ASC
         LIMIT ?`,
      )
      .bind(...params, BASELINE_SAMPLE_LIMIT)
      .all<{ asset_count: number; js_ran: number }>();
    for (const r of res.results) {
      samples.push({ assetCount: Number(r.asset_count ?? 0), jsRan: Boolean(r.js_ran) });
    }
  } else {
    const whereSql = hasSince ? "WHERE ts >= ?" : "";
    const params = hasSince ? [trace.sinceMs] : [];
    const res = await db
      .prepare(
        `SELECT ua, bot_name, asset_count, js_ran FROM traces ${whereSql}
         ORDER BY ts DESC, id ASC
         LIMIT ?`,
      )
      .bind(...params, BASELINE_SCAN_LIMIT)
      .all<{ ua: string; bot_name: string | null; asset_count: number; js_ran: number }>();
    for (const r of res.results) {
      if (classifyAgentFamily(r.ua, r.bot_name).slug !== family.slug) continue;
      samples.push({ assetCount: Number(r.asset_count ?? 0), jsRan: Boolean(r.js_ran) });
      if (samples.length >= BASELINE_SAMPLE_LIMIT) break;
    }
  }

  if (!totals) {
    totals = { n: samples.length, totalAssets: 0, jsCount: 0 };
    for (const s of samples) {
      totals.totalAssets += s.assetCount;
      if (s.jsRan) totals.jsCount += 1;
    }
  }
  if (totals.n === 0) return null;

  const sampleSize = totals.n;
  const totalAssets = totals.totalAssets;
  const jsCount = totals.jsCount;

  const avgAssets = round2(totalAssets / sampleSize);
  const jsRatePct = pct(jsCount, sampleSize);
  const assetCmp =
    trace.assetCount > avgAssets
      ? "above avg"
      : trace.assetCount < avgAssets
        ? "below avg"
        : "at avg";
  const jsDesc = trace.jsRan ? "ran JS" : "did not run JS";
  const scope = isGenericFamily ? "Same-UA" : family.label;
  const summary =
    `${scope} baseline (${sampleSize} trace${sampleSize === 1 ? "" : "s"}): ` +
    `avg ${avgAssets} assets, ${jsRatePct}% ran JS; ` +
    `this trace fetched ${trace.assetCount} (${assetCmp}) and ${jsDesc}.`;

  return {
    family,
    sampleSize,
    avgAssets,
    jsRatePct,
    summary,
  };
}

/**
 * Daily UTC series partitioning live traces into verified bots, spoofed bots,
 * real browsers (excluding datacenter-browser anomalies), and CLI/scrapers.
 */
export async function cohortDailySeries(
  db: D1Database,
  opts: { days?: number; now?: number } = {},
): Promise<CohortDailyPoint[]> {
  const days = Math.min(Math.max(1, opts.days ?? 14), 90);
  const now = opts.now ?? Date.now();
  const sinceMs = now - days * 86_400_000;

  const res = await db
    .prepare(
      `SELECT strftime('%Y-%m-%d', ts / 1000, 'unixepoch') AS day,
              MIN(ua) AS ua,
              norm_ua,
              bot_name,
              verified_status,
              CASE WHEN anomaly_flags_json LIKE '%${DATACENTER_BROWSER_FLAG}%' THEN 1 ELSE 0 END AS is_dc,
              COUNT(*) AS cnt
       FROM traces
       WHERE ts >= ?
       GROUP BY day, norm_ua, bot_name, verified_status, is_dc
       ORDER BY day ASC`,
    )
    .bind(sinceMs)
    .all<{
      day: string;
      ua: string;
      norm_ua: string;
      bot_name: string | null;
      verified_status: string | null;
      is_dc: number;
      cnt: number;
    }>();

  const byDay = new Map<string, CohortDailyPoint>();
  for (const r of res.results) {
    let point = byDay.get(r.day);
    if (!point) {
      point = {
        day: r.day,
        verifiedBots: 0,
        spoofedBots: 0,
        realBrowsers: 0,
        cliAndScrapers: 0,
        total: 0,
      };
      byDay.set(r.day, point);
    }
    const n = Number(r.cnt);
    point.total += n;
    if (r.verified_status === "verified") {
      point.verifiedBots += n;
    } else if (r.verified_status === "unverified") {
      point.spoofedBots += n;
    } else {
      const fam = classifyAgentFamily(r.ua, r.bot_name);
      if (fam.category === "browser" && !r.is_dc) {
        point.realBrowsers += n;
      } else {
        point.cliAndScrapers += n;
      }
    }
  }

  return [...byDay.values()].sort((a, b) => a.day.localeCompare(b.day));
}

/**
 * Bounded SQL aggregation of spoofing, verified bots, datacenter browsers, and JS execution by ASN.
 */
export async function asnSpoofingBreakdown(
  db: D1Database,
  opts: { sinceMs?: number; limit?: number } = {},
): Promise<AsnSpoofingRow[]> {
  const limit = Math.min(Math.max(1, opts.limit ?? 20), 100);
  const hasSince = opts.sinceMs !== undefined && Number.isFinite(opts.sinceMs);
  const sinceClause = hasSince ? "AND ts >= ?" : "";
  const params = hasSince ? [opts.sinceMs, limit] : [limit];

  const res = await db
    .prepare(
      `SELECT asn,
              MAX(as_org) AS as_org,
              COUNT(*) AS total,
              SUM(CASE WHEN verified_status = 'verified' THEN 1 ELSE 0 END) AS verified_bots,
              SUM(CASE WHEN verified_status = 'unverified' THEN 1 ELSE 0 END) AS spoofed_bots,
              SUM(CASE WHEN anomaly_flags_json LIKE '%${DATACENTER_BROWSER_FLAG}%' THEN 1 ELSE 0 END) AS datacenter_browsers,
              SUM(js_ran) AS js_ran
       FROM traces
       WHERE asn IS NOT NULL ${sinceClause}
       GROUP BY asn
       ORDER BY (spoofed_bots + datacenter_browsers) DESC, total DESC, asn ASC
       LIMIT ?`,
    )
    .bind(...params)
    .all<{
      asn: number;
      as_org: string | null;
      total: number;
      verified_bots: number;
      spoofed_bots: number;
      datacenter_browsers: number;
      js_ran: number;
    }>();

  return res.results.map((r) => ({
    asn: Number(r.asn),
    asOrg: r.as_org,
    total: Number(r.total),
    verifiedBots: Number(r.verified_bots ?? 0),
    spoofedBots: Number(r.spoofed_bots ?? 0),
    datacenterBrowsers: Number(r.datacenter_browsers ?? 0),
    jsRan: Number(r.js_ran ?? 0),
  }));
}

async function runStatementChunks(
  db: D1Database,
  statements: D1PreparedStatement[],
  chunkSize = 100,
): Promise<void> {
  for (let i = 0; i < statements.length; i += chunkSize) {
    await db.batch(statements.slice(i, i + chunkSize));
  }
}

/** `YYYY-MM-DD` (UTC) to `[startMs, endMs)` for range reads on `ts` indexes. */
function utcDayRange(day: string): [number, number] {
  const start = Date.parse(`${day}T00:00:00Z`);
  return [start, start + 86_400_000];
}

function isUtcDay(day: string): boolean {
  return /^\d{4}-\d{2}-\d{2}$/.test(day) && Number.isFinite(Date.parse(`${day}T00:00:00Z`));
}

type TraceRollupRow = {
  day: string;
  ua: string;
  norm_ua: string;
  bot_name: string | null;
  verified_bucket: string;
  traces: number;
  js_ran: number;
  total_assets: number;
};

/**
 * Recompute daily trace and security-probe rollups in D1.
 * Clears and rewrites recomputed days in `daily_trace_rollups` so verification
 * re-tagging never leaves stale buckets, while upserting `daily_security_rollups`
 * so expired historical security-probe summaries remain intact.
 *
 * With no `opts` every day is rebuilt from a full scan of `traces` and `security_probes`.
 * Incremental callers pass `traceDays` (UTC days whose traces may have changed) and
 * `securitySinceMs` (probes whose `last_ts` moved since then); only those days are rebuilt,
 * each read through a `ts` index range instead of a table scan.
 */
export async function refreshDailyRollups(
  db: D1Database,
  _now?: number,
  opts: { traceDays?: readonly string[]; securitySinceMs?: number } = {},
): Promise<{ traceRollupRows: number; securityRollupRows: number }> {
  const traceDays = opts.traceDays ? [...new Set(opts.traceDays)].filter(isUtcDay) : undefined;
  const secSince =
    opts.securitySinceMs !== undefined
      ? utcDayRange(new Date(opts.securitySinceMs).toISOString().slice(0, 10))[0]
      : undefined;
  const traceRollupQuery = (range?: [number, number]) =>
    db
      .prepare(
        `SELECT strftime('%Y-%m-%d', ts / 1000, 'unixepoch') AS day,
                MIN(ua) AS ua,
                norm_ua,
                bot_name,
                COALESCE(verified_status, 'none') AS verified_bucket,
                COUNT(*) AS traces,
                COALESCE(SUM(js_ran), 0) AS js_ran,
                COALESCE(SUM(asset_count), 0) AS total_assets
         FROM traces
         ${range ? "WHERE ts >= ? AND ts < ?" : ""}
         GROUP BY day, norm_ua, bot_name, verified_bucket`,
      )
      .bind(...(range ?? []))
      .all<TraceRollupRow>()
      .then((r) => r.results);
  const [traceRows, secRes] = await Promise.all([
    traceDays
      ? Promise.all(traceDays.map((day) => traceRollupQuery(utcDayRange(day)))).then((parts) =>
          parts.flat(),
        )
      : traceRollupQuery(),
    db
      .prepare(
        `SELECT strftime('%Y-%m-%d', last_ts / 1000, 'unixepoch') AS day,
                category,
                COALESCE(SUM(hit_count), 0) AS hits,
                COUNT(*) AS unique_events
         FROM security_probes
         ${secSince !== undefined ? "WHERE last_ts >= ?" : ""}
         GROUP BY day, category`,
      )
      .bind(...(secSince !== undefined ? [secSince] : []))
      .all<{
        day: string;
        category: string;
        hits: number;
        unique_events: number;
      }>(),
  ]);

  const traceBuckets = new Map<
    string,
    {
      day: string;
      family: string;
      verifiedBucket: string;
      traces: number;
      jsRan: number;
      totalAssets: number;
    }
  >();

  for (const r of traceRows) {
    const family = classifyAgentFamily(r.ua, r.bot_name).slug;
    const key = `${r.day}\0${family}\0${r.verified_bucket}`;
    const existing = traceBuckets.get(key);
    if (existing) {
      existing.traces += Number(r.traces);
      existing.jsRan += Number(r.js_ran ?? 0);
      existing.totalAssets += Number(r.total_assets ?? 0);
    } else {
      traceBuckets.set(key, {
        day: r.day,
        family,
        verifiedBucket: r.verified_bucket,
        traces: Number(r.traces),
        jsRan: Number(r.js_ran ?? 0),
        totalAssets: Number(r.total_assets ?? 0),
      });
    }
  }

  const traceStmts: D1PreparedStatement[] = traceDays
    ? traceDays.map((day) => db.prepare("DELETE FROM daily_trace_rollups WHERE day = ?").bind(day))
    : [db.prepare("DELETE FROM daily_trace_rollups")];
  for (const row of traceBuckets.values()) {
    traceStmts.push(
      db
        .prepare(
          `INSERT INTO daily_trace_rollups (day, family, verified_bucket, traces, js_ran, total_assets)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(day, family, verified_bucket) DO UPDATE SET
             traces = excluded.traces,
             js_ran = excluded.js_ran,
             total_assets = excluded.total_assets`,
        )
        .bind(row.day, row.family, row.verifiedBucket, row.traces, row.jsRan, row.totalAssets),
    );
  }
  await runStatementChunks(db, traceStmts, 200);

  const secStmts: D1PreparedStatement[] = secRes.results.map((r) =>
    db
      .prepare(
        `INSERT INTO daily_security_rollups (day, category, hits, unique_events)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(day, category) DO UPDATE SET
           hits = excluded.hits,
           unique_events = excluded.unique_events`,
      )
      .bind(r.day, r.category, Number(r.hits ?? 0), Number(r.unique_events ?? 0)),
  );
  if (secStmts.length > 0) {
    await runStatementChunks(db, secStmts);
  }

  return {
    traceRollupRows: traceBuckets.size,
    securityRollupRows: secRes.results.length,
  };
}

export const CLIENT_HINT_HEADERS: readonly string[] = [
  "sec-ch-ua",
  "sec-ch-ua-mobile",
  "sec-ch-ua-platform",
  "sec-ch-ua-platform-version",
  "sec-ch-ua-arch",
  "sec-ch-ua-bitness",
  "sec-ch-ua-model",
  "sec-ch-ua-full-version-list",
  "sec-ch-ua-wow64",
  "sec-ch-ua-form-factors",
  "sec-ch-prefers-color-scheme",
  "sec-ch-prefers-reduced-motion",
  "sec-ch-prefers-reduced-transparency",
  "sec-ch-dpr",
  "sec-ch-width",
  "sec-ch-viewport-width",
  "sec-ch-viewport-height",
  "sec-ch-device-memory",
  "save-data",
  "downlink",
  "ect",
  "rtt",
];

const MEDIA_ENV_KIND_SUMS: ReadonlyArray<readonly [string, AssetKind]> = [
  ["cssTraces", "css"],
  ["dark", "css-dark"],
  ["light", "css-light"],
  ["reducedMotion", "css-reduced-motion"],
  ["contrastMore", "css-contrast-more"],
  ["reducedTransparency", "css-reduced-transparency"],
  ["forcedColors", "css-forced-colors"],
  ["invertedColors", "css-inverted-colors"],
  ["reducedData", "css-reduced-data"],
  ["narrow", "css-vp-narrow"],
  ["wide", "css-vp-wide"],
  ["portrait", "css-portrait"],
  ["landscape", "css-landscape"],
  ["coarse", "css-coarse"],
  ["fine", "css-fine"],
  ["hover", "css-hover"],
  ["gamutP3", "css-gamut-p3"],
  ["hdr", "css-hdr"],
  ["scriptingEnabled", "css-scripting-enabled"],
  ["scriptingNone", "css-scripting-none"],
  ["standalone", "css-standalone"],
  ["printCss", "css-print"],
  ["importPrint", "css-import-print"],
  ["printBg", "css-print-bg"],
  ["cssHas", "css-has"],
  ["cssAnchor", "css-anchor"],
  ["cssScrollTimeline", "css-scroll-timeline"],
  ["mqTrap", "css-never"],
  ["avif", "pic-avif"],
  ["webp", "pic-webp"],
  ["fallback", "pic-fallback"],
  ["dpr1x", "dpr-1x"],
  ["dpr2x", "dpr-2x"],
  ["videoPoster", "video-poster"],
  ["videoSrc", "video-src"],
  ["videoTrack", "video-track"],
  ["svgImg", "svg-img"],
  ["redirectFollow", "redirect-target"],
  ["ws", "ws"],
  ["sse", "sse"],
  ["fetchLater", "fetch-later"],
  ["pagehide", "pagehide"],
  ["ping", "ping"],
  ["harness", "harness"],
  ["webmcpApi", "webmcp-api"],
  ["webmcpTool", "webmcp-tool"],
  ["agentForm", "agent-form"],
];

const MEDIA_ENV_KIND_TO_ROW_FIELD: ReadonlyArray<
  readonly [AssetKind, keyof Omit<MediaEnvironmentFamilyRow, "slug" | "label" | "traces">]
> = [
  ["css-dark", "dark"],
  ["css-light", "light"],
  ["css-vp-narrow", "narrow"],
  ["css-vp-wide", "wide"],
  ["css-portrait", "portrait"],
  ["css-landscape", "landscape"],
  ["css-coarse", "touch"],
  ["css-fine", "fine"],
  ["css-hover", "hover"],
  ["css-reduced-motion", "reducedMotion"],
  ["css-gamut-p3", "gamutP3"],
  ["css-hdr", "hdr"],
  ["css-scripting-enabled", "scriptingOn"],
  ["css-scripting-none", "scriptingOff"],
  ["pic-avif", "avif"],
  ["pic-webp", "webp"],
  ["pic-fallback", "fallbackImg"],
  ["dpr-1x", "dpr1x"],
  ["dpr-2x", "dpr2x"],
  ["css-print", "printCss"],
  ["css-print-bg", "printBg"],
  ["css-has", "cssHas"],
  ["css-anchor", "cssAnchor"],
  ["css-scroll-timeline", "cssScrollTimeline"],
  ["css-never", "mqTrap"],
  ["video-poster", "videoPoster"],
  ["video-src", "videoSrc"],
  ["ws", "ws"],
  ["sse", "sse"],
  ["fetch-later", "fetchLater"],
  ["pagehide", "pagehide"],
  ["ping", "ping"],
  ["harness", "harness"],
  ["webmcp-api", "webmcpApi"],
  ["webmcp-tool", "webmcpTool"],
  ["agent-form", "agentForm"],
];

const MEDIA_ENV_TRACKED_KINDS = new Set<string>(MEDIA_ENV_KIND_SUMS.map(([, kind]) => kind));
const CLIENT_HINT_TRACE_SAMPLE_LIMIT = 300;

function parseHeaderRecord(raw: string | null | undefined): Record<string, string> {
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof v === "string" && v.trim()) {
        out[k.toLowerCase()] = v.trim();
      }
    }
    return out;
  } catch {
    return {};
  }
}

function emptyMediaFamilyRow(family: AgentFamilyInfo): MediaEnvironmentFamilyRow {
  return {
    slug: family.slug,
    label: family.label,
    traces: 0,
    dark: 0,
    light: 0,
    narrow: 0,
    wide: 0,
    portrait: 0,
    landscape: 0,
    touch: 0,
    fine: 0,
    hover: 0,
    reducedMotion: 0,
    gamutP3: 0,
    hdr: 0,
    scriptingOn: 0,
    scriptingOff: 0,
    avif: 0,
    webp: 0,
    fallbackImg: 0,
    dpr1x: 0,
    dpr2x: 0,
    printCss: 0,
    printBg: 0,
    cssHas: 0,
    cssAnchor: 0,
    cssScrollTimeline: 0,
    mqTrap: 0,
    videoPoster: 0,
    videoSrc: 0,
    ws: 0,
    sse: 0,
    fetchLater: 0,
    pagehide: 0,
    ping: 0,
    harness: 0,
    webmcpApi: 0,
    webmcpTool: 0,
    agentForm: 0,
  };
}

function topHintValues(
  map: Map<string, number>,
  limit = 6,
): Array<{ value: string; count: number }> {
  return [...map.entries()]
    .map(([value, count]) => ({ value, count }))
    .sort((a, b) => b.count - a.count || a.value.localeCompare(b.value))
    .slice(0, limit);
}

/**
 * Summarize CSS media queries (L4/L5), @supports ladder, image codecs/DPR,
 * video/protocol probes, Sec-CH-* Client Hints, and agent actuation telemetry.
 */
export async function mediaEnvironmentBreakdown(
  db: D1Database,
  opts: { sinceMs?: number; familyLimit?: number } = {},
): Promise<MediaEnvironmentBreakdown> {
  const hasSince = opts.sinceMs !== undefined && Number.isFinite(opts.sinceMs);
  const whereSql = hasSince ? "WHERE ts >= ?" : "";
  const assetWhereSql = hasSince ? "WHERE ts >= ? AND asset_count > 0" : "WHERE asset_count > 0";
  const sinceParams = hasSince ? [opts.sinceMs] : [];
  const familyLimit = Math.min(Math.max(1, opts.familyLimit ?? 15), 50);

  const kindSelects = MEDIA_ENV_KIND_SUMS.map(
    ([alias, kind]) =>
      `COALESCE(SUM(CASE WHEN instr(kinds_json, '"${kind}"') > 0 THEN 1 ELSE 0 END), 0) AS ${alias}`,
  ).join(",\n         ");

  const [aggRow, famRows, hintRows] = await Promise.all([
    db
      .prepare(
        `SELECT COUNT(*) AS totalTraces,\n         ${kindSelects}\n       FROM traces ${whereSql}`,
      )
      .bind(...sinceParams)
      .first<Record<string, number>>(),
    db
      .prepare(
        `SELECT ua, bot_name, kinds_json
         FROM traces ${assetWhereSql}
         ORDER BY ts DESC, id ASC
         LIMIT ?`,
      )
      .bind(...sinceParams, FAMILY_BUCKET_LIMIT)
      .all<{ ua: string; bot_name: string | null; kinds_json: string }>(),
    db
      .prepare(
        `SELECT t.id AS trace_id, t.headers_json AS trace_headers, h.headers_json AS hit_headers
         FROM (SELECT id, headers_json FROM traces ${whereSql} ORDER BY ts DESC, id ASC LIMIT ?) t
         LEFT JOIN hits h ON h.trace_id = t.id AND h.kind IN ('css', 'img', 'js')`,
      )
      .bind(...sinceParams, CLIENT_HINT_TRACE_SAMPLE_LIMIT)
      .all<{ trace_id: string; trace_headers: string; hit_headers: string | null }>(),
  ]);

  const num = (key: string) => Number(aggRow?.[key] ?? 0);

  const familyBuckets = new Map<string, MediaEnvironmentFamilyRow>();
  for (const row of famRows.results) {
    const kinds = new Set(parseJsonArray(row.kinds_json));
    if (![...kinds].some((k) => MEDIA_ENV_TRACKED_KINDS.has(k))) continue;
    const fam = classifyAgentFamily(row.ua, row.bot_name);
    let bucket = familyBuckets.get(fam.slug);
    if (!bucket) {
      bucket = emptyMediaFamilyRow(fam);
      familyBuckets.set(fam.slug, bucket);
    }
    bucket.traces += 1;
    for (const [kind, field] of MEDIA_ENV_KIND_TO_ROW_FIELD) {
      if (kinds.has(kind)) bucket[field] += 1;
    }
  }
  const byFamily = [...familyBuckets.values()]
    .sort((a, b) => b.traces - a.traces || a.label.localeCompare(b.label))
    .slice(0, familyLimit);

  const mergedHintsByTrace = new Map<string, Map<string, string>>();
  for (const row of hintRows.results) {
    let map = mergedHintsByTrace.get(row.trace_id);
    if (!map) {
      map = new Map<string, string>();
      mergedHintsByTrace.set(row.trace_id, map);
      const tHdrs = parseHeaderRecord(row.trace_headers);
      for (const [k, v] of Object.entries(tHdrs)) {
        if (k.startsWith("sec-ch-") || CLIENT_HINT_HEADERS.includes(k)) {
          map.set(k, v);
        }
      }
    }
    if (row.hit_headers) {
      const hHdrs = parseHeaderRecord(row.hit_headers);
      for (const [k, v] of Object.entries(hHdrs)) {
        if ((k.startsWith("sec-ch-") || CLIENT_HINT_HEADERS.includes(k)) && !map.has(k)) {
          map.set(k, v);
        }
      }
    }
  }

  let tracesWithAnyHint = 0;
  const headerCountsMap = new Map<string, number>();
  const platformCounts = new Map<string, number>();
  const archCounts = new Map<string, number>();
  const formFactorCounts = new Map<string, number>();
  const schemeCounts = new Map<string, number>();
  const dprCounts = new Map<string, number>();
  const memCounts = new Map<string, number>();
  const ectCounts = new Map<string, number>();

  for (const map of mergedHintsByTrace.values()) {
    if (map.size > 0) tracesWithAnyHint += 1;
    for (const [k, v] of map.entries()) {
      headerCountsMap.set(k, (headerCountsMap.get(k) ?? 0) + 1);
      if (k === "sec-ch-ua-platform") platformCounts.set(v, (platformCounts.get(v) ?? 0) + 1);
      else if (k === "sec-ch-ua-arch") archCounts.set(v, (archCounts.get(v) ?? 0) + 1);
      else if (k === "sec-ch-ua-form-factors") {
        formFactorCounts.set(v, (formFactorCounts.get(v) ?? 0) + 1);
      } else if (k === "sec-ch-prefers-color-scheme") {
        schemeCounts.set(v, (schemeCounts.get(v) ?? 0) + 1);
      } else if (k === "sec-ch-dpr") dprCounts.set(v, (dprCounts.get(v) ?? 0) + 1);
      else if (k === "sec-ch-device-memory") memCounts.set(v, (memCounts.get(v) ?? 0) + 1);
      else if (k === "ect") ectCounts.set(v, (ectCounts.get(v) ?? 0) + 1);
    }
  }

  const clientHints: ClientHintSummary = {
    sampledTraces: mergedHintsByTrace.size,
    tracesWithAnyHint,
    headerCounts: [...headerCountsMap.entries()]
      .map(([header, count]) => ({ header, count }))
      .sort((a, b) => b.count - a.count || a.header.localeCompare(b.header))
      .slice(0, 24),
    topPlatforms: topHintValues(platformCounts),
    topArchs: topHintValues(archCounts),
    topFormFactors: topHintValues(formFactorCounts),
    topColorSchemes: topHintValues(schemeCounts),
    topDprs: topHintValues(dprCounts),
    topMemories: topHintValues(memCounts),
    topEcts: topHintValues(ectCounts),
  };

  return {
    totalTraces: num("totalTraces"),
    cssTraces: num("cssTraces"),
    colorScheme: { dark: num("dark"), light: num("light") },
    preferences: {
      reducedMotion: num("reducedMotion"),
      contrastMore: num("contrastMore"),
      reducedTransparency: num("reducedTransparency"),
      forcedColors: num("forcedColors"),
      invertedColors: num("invertedColors"),
      reducedData: num("reducedData"),
    },
    viewport: {
      narrow: num("narrow"),
      wide: num("wide"),
      portrait: num("portrait"),
      landscape: num("landscape"),
    },
    pointer: { coarse: num("coarse"), fine: num("fine"), hover: num("hover") },
    display: {
      gamutP3: num("gamutP3"),
      hdr: num("hdr"),
      scriptingEnabled: num("scriptingEnabled"),
      scriptingNone: num("scriptingNone"),
      standalone: num("standalone"),
    },
    cssEngine: {
      printCss: num("printCss"),
      importPrint: num("importPrint"),
      printBg: num("printBg"),
      cssHas: num("cssHas"),
      cssAnchor: num("cssAnchor"),
      cssScrollTimeline: num("cssScrollTimeline"),
      mqTrap: num("mqTrap"),
    },
    imageFormats: { avif: num("avif"), webp: num("webp"), fallback: num("fallback") },
    dpr: { dpr1x: num("dpr1x"), dpr2x: num("dpr2x") },
    mediaAndProto: {
      videoPoster: num("videoPoster"),
      videoSrc: num("videoSrc"),
      videoTrack: num("videoTrack"),
      svgImg: num("svgImg"),
      redirectFollow: num("redirectFollow"),
      ws: num("ws"),
      sse: num("sse"),
      fetchLater: num("fetchLater"),
      pagehide: num("pagehide"),
      ping: num("ping"),
    },
    agentActuation: {
      harness: num("harness"),
      webmcpApi: num("webmcpApi"),
      webmcpTool: num("webmcpTool"),
      agentForm: num("agentForm"),
    },
    clientHints,
    byFamily,
  };
}

// ---------------------------------------------------------------------------
// Bot Drift Watchlist (7-day recent vs prior 30-day baseline, day -37..-7)
// ---------------------------------------------------------------------------

export const DRIFT_RECENT_DAYS = 7;
export const DRIFT_BASELINE_DAYS = 30;
export const DRIFT_MIN_SAMPLES = 3;
export const DRIFT_NOTABLE_DELTA_PP = 15;
const DRIFT_DAY_MS = 24 * 60 * 60 * 1000;

export type DriftMetricKey = "js" | "module" | "fetch" | "wasm" | "worker" | "css";
export type DriftKind = "js-ran" | "module-ran" | "fetch-ran" | "wasm-ran" | "worker-ran" | "css";

export interface DriftMetric {
  key: DriftMetricKey;
  kind: DriftKind;
  label: string;
  recentRatePct: number;
  baselineRatePct: number;
  recentCount: number;
  baselineCount: number;
  deltaPp: number;
  notable: boolean;
  direction: "up" | "down" | "flat";
}

export interface BotDriftOperator {
  familySlug: string;
  botName: string;
  recentSamples: number;
  baselineSamples: number;
  hasNotableShift: boolean;
  maxAbsDeltaPp: number;
  notableShifts: DriftKind[];
  metrics: Record<DriftMetricKey, DriftMetric>;
  sampleTraceIds: string[];
}

export interface BotDriftWatchlistReport {
  generatedAt: string;
  windows: {
    recentDays: number;
    baselineDays: number;
    recentStart: string;
    recentEnd: string;
    baselineStart: string;
    baselineEnd: string;
  };
  thresholds: {
    minSamples: number;
    notableDeltaPp: number;
  };
  totalOperators: number;
  notableOperators: number;
  operators: BotDriftOperator[];
  watchlist: BotDriftOperator[];
}

const DRIFT_METRIC_SPECS: ReadonlyArray<{
  key: DriftMetricKey;
  kind: DriftKind;
  label: string;
}> = [
  { key: "js", kind: "js-ran", label: "JS execution" },
  { key: "module", kind: "module-ran", label: "ES module execution" },
  { key: "fetch", kind: "fetch-ran", label: "Fetch execution" },
  { key: "wasm", kind: "wasm-ran", label: "WASM execution" },
  { key: "worker", kind: "worker-ran", label: "Worker execution" },
  { key: "css", kind: "css", label: "CSS asset fetch" },
];

interface RawDriftTraceRow {
  id: string;
  ts: number;
  ua: string;
  bot_name: string | null;
  verified_status: string | null;
  js_ran: number;
  kinds_json: string;
  web_bot_auth_json: string | null;
  accept: string | null;
}

function round1(value: number): number {
  return Math.round(value * 10) / 10;
}

function parseDriftWebBotAuth(raw: string | null | undefined): WebBotAuthInfo | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as WebBotAuthInfo;
  } catch {
    return null;
  }
}

export async function computeBotDriftWatchlist(
  db: D1Database,
  opts: { now?: number; bot?: string } = {},
): Promise<BotDriftWatchlistReport> {
  const now = opts.now ?? Date.now();
  const recentStart = now - DRIFT_RECENT_DAYS * DRIFT_DAY_MS;
  const baselineStart = recentStart - DRIFT_BASELINE_DAYS * DRIFT_DAY_MS;
  const filterSlug = opts.bot?.trim().toLowerCase() || undefined;

  const [cidrRes, wbaRes] = await Promise.all([
    db
      .prepare(
        `SELECT id, ts, ua, bot_name, verified_status, js_ran, kinds_json, web_bot_auth_json,
                json_extract(headers_json, '$.accept') AS accept
         FROM traces
         WHERE verified_status = 'verified' AND ts >= ? AND ts <= ?
         ORDER BY ts DESC, id ASC
         LIMIT 5000`,
      )
      .bind(baselineStart, now)
      .all<RawDriftTraceRow>(),
    db
      .prepare(
        `SELECT id, ts, ua, bot_name, verified_status, js_ran, kinds_json, web_bot_auth_json,
                json_extract(headers_json, '$.accept') AS accept
         FROM traces
         WHERE web_bot_auth_json IS NOT NULL AND ts >= ? AND ts <= ?
         ORDER BY ts DESC, id ASC
         LIMIT 5000`,
      )
      .bind(baselineStart, now)
      .all<RawDriftTraceRow>(),
  ]);

  const seenIds = new Set<string>();
  const byOperator = new Map<
    string,
    {
      familySlug: string;
      botName: string;
      recent: Array<{ id: string; ts: number; kinds: Set<string> }>;
      baseline: Array<{ id: string; ts: number; kinds: Set<string> }>;
    }
  >();

  for (const row of [...cidrRes.results, ...wbaRes.results]) {
    if (seenIds.has(row.id)) continue;
    seenIds.add(row.id);

    const wba = parseDriftWebBotAuth(row.web_bot_auth_json);
    const isVerified = row.verified_status === "verified" || wba?.verified === true;
    if (!isVerified) continue;
    // The Markdown page has none of these probes, so such a visit says nothing about drift.
    if (prefersMarkdown(row.accept)) continue;

    const ts = Number(row.ts);
    if (!Number.isFinite(ts) || ts < baselineStart || ts > now) continue;

    const family = classifyAgentFamily(row.ua, row.bot_name ?? wba?.agent ?? null);
    if (family.slug === "other" && !row.bot_name) continue;
    if (filterSlug && family.slug !== filterSlug) continue;

    const botName =
      family.slug === "other-bots" || family.slug === "other"
        ? (row.bot_name ?? family.label)
        : family.label;

    const kinds = new Set<string>(parseJsonArray(row.kinds_json));
    if (Number(row.js_ran) === 1) kinds.add("js-ran");

    let group = byOperator.get(family.slug);
    if (!group) {
      group = { familySlug: family.slug, botName, recent: [], baseline: [] };
      byOperator.set(family.slug, group);
    }
    const sample = { id: row.id, ts, kinds };
    if (ts >= recentStart) {
      group.recent.push(sample);
    } else {
      group.baseline.push(sample);
    }
  }

  const operators: BotDriftOperator[] = [];
  for (const group of byOperator.values()) {
    group.recent.sort((a, b) => b.ts - a.ts);
    group.baseline.sort((a, b) => b.ts - a.ts);

    const recentSamples = group.recent.length;
    const baselineSamples = group.baseline.length;
    const notableShifts: DriftKind[] = [];
    let maxAbsDeltaPp = 0;

    const metrics = {} as Record<DriftMetricKey, DriftMetric>;
    for (const spec of DRIFT_METRIC_SPECS) {
      let recentCount = 0;
      for (const s of group.recent) {
        if (s.kinds.has(spec.kind)) recentCount += 1;
      }
      let baselineCount = 0;
      for (const s of group.baseline) {
        if (s.kinds.has(spec.kind)) baselineCount += 1;
      }

      const recentRatePct = recentSamples > 0 ? round1((recentCount / recentSamples) * 100) : 0;
      const baselineRatePct =
        baselineSamples > 0 ? round1((baselineCount / baselineSamples) * 100) : 0;
      const deltaPp = round1(recentRatePct - baselineRatePct);
      const absDelta = Math.abs(deltaPp);
      if (absDelta > maxAbsDeltaPp) maxAbsDeltaPp = absDelta;

      const isShift =
        recentSamples >= DRIFT_MIN_SAMPLES &&
        baselineSamples >= DRIFT_MIN_SAMPLES &&
        absDelta >= DRIFT_NOTABLE_DELTA_PP;
      const isBreakthrough =
        baselineSamples >= DRIFT_MIN_SAMPLES &&
        baselineCount === 0 &&
        recentSamples >= 2 &&
        recentCount >= 2;
      const notable = isShift || isBreakthrough;
      if (notable) notableShifts.push(spec.kind);

      metrics[spec.key] = {
        key: spec.key,
        kind: spec.kind,
        label: spec.label,
        recentRatePct,
        baselineRatePct,
        recentCount,
        baselineCount,
        deltaPp,
        notable,
        direction: deltaPp > 0 ? "up" : deltaPp < 0 ? "down" : "flat",
      };
    }

    const sampleTraceIds = (group.recent.length > 0 ? group.recent : group.baseline)
      .slice(0, 5)
      .map((s) => s.id);

    operators.push({
      familySlug: group.familySlug,
      botName: group.botName,
      recentSamples,
      baselineSamples,
      hasNotableShift: notableShifts.length > 0,
      maxAbsDeltaPp: round1(maxAbsDeltaPp),
      notableShifts,
      metrics,
      sampleTraceIds,
    });
  }

  operators.sort(
    (a, b) =>
      Number(b.hasNotableShift) - Number(a.hasNotableShift) ||
      b.maxAbsDeltaPp - a.maxAbsDeltaPp ||
      b.recentSamples - a.recentSamples ||
      a.botName.localeCompare(b.botName),
  );

  const watchlist = operators.filter((op) => op.hasNotableShift);
  return {
    generatedAt: new Date(now).toISOString(),
    windows: {
      recentDays: DRIFT_RECENT_DAYS,
      baselineDays: DRIFT_BASELINE_DAYS,
      recentStart: new Date(recentStart).toISOString(),
      recentEnd: new Date(now).toISOString(),
      baselineStart: new Date(baselineStart).toISOString(),
      baselineEnd: new Date(recentStart).toISOString(),
    },
    thresholds: {
      minSamples: DRIFT_MIN_SAMPLES,
      notableDeltaPp: DRIFT_NOTABLE_DELTA_PP,
    },
    totalOperators: operators.length,
    notableOperators: watchlist.length,
    operators,
    watchlist,
  };
}

function escapeDriftXml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function formatSignedPp(deltaPp: number): string {
  return deltaPp > 0 ? `+${deltaPp} pp` : `${deltaPp} pp`;
}

export function driftAtomXml(
  report: BotDriftWatchlistReport,
  origin = "https://uatracer.com",
): string {
  const updatedIso = report.generatedAt;
  const entries = report.watchlist
    .map((op) => {
      const notableMetrics = DRIFT_METRIC_SPECS.map((spec) => op.metrics[spec.key]).filter(
        (m) => m.notable,
      );
      const topMetric = [...notableMetrics].sort(
        (a, b) => Math.abs(b.deltaPp) - Math.abs(a.deltaPp),
      )[0];
      const title = topMetric
        ? `${op.botName}: ${topMetric.label} (${formatSignedPp(topMetric.deltaPp)})`
        : `${op.botName}: Bot capability drift`;
      const summaryParts = notableMetrics.map(
        (m) =>
          `${m.label} ${m.baselineRatePct}% -> ${m.recentRatePct}% (${formatSignedPp(m.deltaPp)})`,
      );
      const summary = `${op.botName} (${op.recentSamples} recent vs ${op.baselineSamples} baseline verified traces): ${summaryParts.join("; ")}.`;
      const agentUrl = `${origin}/agent/${encodeURIComponent(op.familySlug)}`;
      const metricListHtml = DRIFT_METRIC_SPECS.map((spec) => {
        const m = op.metrics[spec.key];
        const flag = m.notable ? " [notable]" : "";
        return `<li><strong>${escapeDriftXml(m.label)}</strong>: ${m.baselineRatePct}% (${m.baselineCount}/${op.baselineSamples}) &rarr; ${m.recentRatePct}% (${m.recentCount}/${op.recentSamples}) (${escapeDriftXml(formatSignedPp(m.deltaPp))})${flag}</li>`;
      }).join("");
      const traceLinksHtml = op.sampleTraceIds
        .map((tid) => {
          const traceUrl = `${origin}/trace/${encodeURIComponent(tid)}`;
          return `<li><a href="${escapeDriftXml(traceUrl)}">${escapeDriftXml(traceUrl)}</a></li>`;
        })
        .join("");
      const contentHtml = `<p>${escapeDriftXml(summary)}</p><ul>${metricListHtml}</ul><p>Bot profile: <a href="${escapeDriftXml(agentUrl)}">${escapeDriftXml(op.botName)}</a></p>${traceLinksHtml ? `<p>Recent evidence traces:</p><ul>${traceLinksHtml}</ul>` : ""}`;
      const entryId = `urn:uatracer:drift:${op.familySlug}:${report.windows.recentStart.slice(0, 10)}`;

      return `  <entry>
    <id>${escapeDriftXml(entryId)}</id>
    <title>${escapeDriftXml(title)}</title>
    <link href="${escapeDriftXml(agentUrl)}" rel="alternate" type="text/html"/>
    <updated>${escapeDriftXml(updatedIso)}</updated>
    <category term="${escapeDriftXml(op.familySlug)}" label="${escapeDriftXml(op.botName)}"/>
    <summary>${escapeDriftXml(summary)}</summary>
    <content type="html">${escapeDriftXml(contentHtml)}</content>
  </entry>`;
    })
    .join("\n");

  return `<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <id>${escapeDriftXml(`${origin}/drift.xml`)}</id>
  <title>ua-tracer — Bot Drift Watchlist</title>
  <subtitle>7-day vs prior 30-day verified bot execution and CSS fetch drift watchlist.</subtitle>
  <link href="${escapeDriftXml(`${origin}/drift.xml`)}" rel="self" type="application/atom+xml"/>
  <link href="${escapeDriftXml(`${origin}/reports`)}" rel="alternate" type="text/html"/>
  <updated>${escapeDriftXml(updatedIso)}</updated>
  <author><name>ua-tracer</name></author>
${entries}
</feed>
`;
}
