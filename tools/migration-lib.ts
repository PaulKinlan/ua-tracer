// Pure Deno KV NDJSON -> Cloudflare D1 SQL conversion and verification library.
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { BotVerification } from "../bot-verification.ts";
import {
  type AssetKind,
  getTrace,
  getTraceStats,
  type HitRecord,
  listHits,
  MAX_HEADER_VALUE_CHARS,
  MAX_PROBE_PATH_CHARS,
  MAX_PROBE_UA_CHARS,
  MAX_RECORD_BYTES,
  MAX_TRACE_IP_CHARS,
  MAX_TRACE_METHOD_CHARS,
  MAX_TRACE_UA_CHARS,
  normUa,
  PROBE_TTL_MS,
  type ProbeRecord,
  redactHeaders,
  type ResourceTiming,
  type TraceRecord,
  type TraceStats,
  type UaAggregate,
} from "../storage.ts";

export interface ExportEntry {
  key: unknown[];
  value: unknown;
  versionstamp?: string;
}

export interface ExportDataset {
  traces: ExportEntry[];
  hits: ExportEntry[];
  recent: ExportEntry[];
  uaAgg: ExportEntry[];
  probes: ExportEntry[];
  botRanges: ExportEntry[];
  repair: ExportEntry[];
}

export interface MigrationBuildOptions {
  maxStmtBytes?: number;
  maxChunkBytes?: number;
  now?: number;
}

export interface MigrationBuildStats {
  traces: number;
  skippedTraces: number;
  hits: number;
  skippedHits: number;
  probes: number;
  expiredProbes: number;
  botRanges: number;
  repairRecords: number;
  uaAggregates: number;
  statements: number;
  chunks: number;
  maxStatementBytes: number;
}

export interface MigrationBuildResult {
  chunks: string[];
  stats: MigrationBuildStats;
}

function sqlStr(raw: string): string {
  const clean = raw.replaceAll("\0", "");
  return `'${clean.replaceAll("'", "''")}'`;
}

function sqlNullableStr(raw: string | null | undefined): string {
  if (raw === null || raw === undefined) return "NULL";
  return sqlStr(raw);
}

function sqlInt(n: number | null | undefined): string {
  if (typeof n !== "number" || !Number.isFinite(n)) return "NULL";
  return String(Math.trunc(n));
}

function utf8Bytes(s: string): number {
  return Buffer.byteLength(s, "utf8");
}

function cleanHeaders(raw: unknown): Record<string, string> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return {};
  const obj: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    const val = String(v ?? "");
    obj[k] =
      val.length > MAX_HEADER_VALUE_CHARS
        ? `${val.slice(0, MAX_HEADER_VALUE_CHARS)}…[truncated]`
        : val;
  }
  return redactHeaders(obj);
}

function parseNdjsonFile(path: string): ExportEntry[] {
  if (!existsSync(path)) return [];
  const raw = readFileSync(path, "utf8");
  const out: ExportEntry[] = [];
  for (const line of raw.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    out.push(JSON.parse(trimmed) as ExportEntry);
  }
  return out;
}

export function loadExportDir(dir: string): ExportDataset {
  return {
    traces: parseNdjsonFile(join(dir, "trace.ndjson")),
    hits: parseNdjsonFile(join(dir, "hit.ndjson")),
    recent: parseNdjsonFile(join(dir, "recent.ndjson")),
    uaAgg: parseNdjsonFile(join(dir, "ua-agg.ndjson")),
    probes: parseNdjsonFile(join(dir, "probe.ndjson")),
    botRanges: parseNdjsonFile(join(dir, "botranges.ndjson")),
    repair: parseNdjsonFile(join(dir, "repair.ndjson")),
  };
}

function isValidTrace(v: unknown): v is TraceRecord {
  if (!v || typeof v !== "object" || Array.isArray(v)) return false;
  const t = v as Partial<TraceRecord>;
  return (
    typeof t.id === "string" && t.id.length > 0 && typeof t.ts === "number" && Number.isFinite(t.ts)
  );
}

function isValidHit(v: unknown): v is HitRecord {
  if (!v || typeof v !== "object" || Array.isArray(v)) return false;
  const h = v as Partial<HitRecord>;
  return (
    typeof h.id === "string" &&
    h.id.length > 0 &&
    typeof h.kind === "string" &&
    typeof h.ts === "number" &&
    Number.isFinite(h.ts)
  );
}

function makeTraceInsertSql(
  t: TraceRecord,
  stats: { assetCount: number; jsRan: boolean; kinds: AssetKind[] },
  maxStmtBytes: number,
): string {
  const id = t.id.slice(0, 64);
  const ts = Math.trunc(t.ts);
  const ua = String(t.ua ?? "").slice(0, MAX_TRACE_UA_CHARS);
  const nUa = normUa(ua);
  const ip = String(t.ip ?? "unknown").slice(0, MAX_TRACE_IP_CHARS);
  const method = String(t.method ?? "GET").slice(0, MAX_TRACE_METHOD_CHARS);
  let headers = cleanHeaders(t.headers);
  const secret = typeof t.secret === "string" ? t.secret : null;
  const verified = t.verified ?? null;
  const verifiedJson = verified ? JSON.stringify(verified) : null;
  const botName = verified?.bot ?? null;
  const verifiedStatus = verified?.status ?? null;
  const kindsJson = JSON.stringify(stats.kinds);

  const build = (hdrsJson: string) =>
    `INSERT OR REPLACE INTO traces (id, ts, ua, norm_ua, ip, ip_source, method, headers_json, secret, verified_json, bot_name, verified_status, asset_count, js_ran, kinds_json) VALUES (${sqlStr(
      id,
    )}, ${sqlInt(ts)}, ${sqlStr(ua)}, ${sqlStr(nUa)}, ${sqlStr(ip)}, NULL, ${sqlStr(method)}, ${sqlStr(
      hdrsJson,
    )}, ${sqlNullableStr(secret)}, ${sqlNullableStr(verifiedJson)}, ${sqlNullableStr(botName)}, ${sqlNullableStr(
      verifiedStatus,
    )}, ${sqlInt(stats.assetCount)}, ${stats.jsRan ? 1 : 0}, ${sqlStr(kindsJson)});`;

  let hdrsJson = JSON.stringify(headers);
  if (utf8Bytes(hdrsJson) > MAX_RECORD_BYTES) {
    headers = {};
    hdrsJson = "{}";
  }
  let sql = build(hdrsJson);
  if (utf8Bytes(sql) > maxStmtBytes) {
    sql = build("{}");
  }
  return sql;
}

function makeHitInsertSql(hitId: string, h: HitRecord, maxStmtBytes: number): string {
  const traceId = h.id.slice(0, 64);
  const ts = Math.trunc(h.ts);
  const ua = String(h.ua ?? "").slice(0, MAX_TRACE_UA_CHARS);
  const ip = String(h.ip ?? "unknown").slice(0, MAX_TRACE_IP_CHARS);
  const method = String(h.method ?? "GET").slice(0, MAX_TRACE_METHOD_CHARS);
  const headers = cleanHeaders(h.headers);
  let timing: ResourceTiming[] | null = Array.isArray(h.timing) ? h.timing : null;

  const build = (hdrsJson: string, timingJson: string | null) =>
    `INSERT OR REPLACE INTO hits (hit_id, trace_id, kind, ts, ua, ip, method, headers_json, timing_json, cookie_sent) VALUES (${sqlStr(
      hitId,
    )}, ${sqlStr(traceId)}, ${sqlStr(h.kind)}, ${sqlInt(ts)}, ${sqlStr(ua)}, ${sqlStr(ip)}, ${sqlStr(
      method,
    )}, ${sqlStr(hdrsJson)}, ${sqlNullableStr(timingJson)}, ${h.cookieSent ? 1 : 0});`;

  let hdrsJson = JSON.stringify(headers);
  let timingJson = timing ? JSON.stringify(timing) : null;
  let sql = build(hdrsJson, timingJson);
  if (utf8Bytes(sql) > maxStmtBytes) {
    // Drop oversized timing array first so the hit record itself still imports cleanly.
    timing = null;
    timingJson = null;
    sql = build(hdrsJson, null);
  }
  if (utf8Bytes(sql) > maxStmtBytes) {
    hdrsJson = "{}";
    sql = build(hdrsJson, null);
  }
  return sql;
}

export function buildMigrationSql(
  dataset: ExportDataset,
  opts: MigrationBuildOptions = {},
): MigrationBuildResult {
  const maxStmtBytes = opts.maxStmtBytes ?? 90_000;
  const maxChunkBytes = opts.maxChunkBytes ?? 4 * 1024 * 1024;
  const now = opts.now ?? Date.now();

  const statements: string[] = [];
  const uaDisplayByNorm = new Map<string, string>();

  for (const entry of dataset.uaAgg) {
    const val = entry.value as Partial<UaAggregate> | null;
    const keySeg = typeof entry.key[1] === "string" ? normUa(entry.key[1]) : null;
    if (!val || typeof val.ua !== "string" || !keySeg) continue;
    if (!uaDisplayByNorm.has(keySeg)) {
      uaDisplayByNorm.set(keySeg, val.ua.slice(0, MAX_TRACE_UA_CHARS) || "(no user-agent)");
    }
  }

  const hitsByTrace = new Map<string, { assetCount: number; jsRan: boolean; kinds: AssetKind[] }>();
  let hitCount = 0;
  let skippedHits = 0;

  for (const entry of dataset.hits) {
    if (entry.key[0] !== "hit" || entry.key.length < 3 || !isValidHit(entry.value)) {
      skippedHits++;
      continue;
    }
    const h = entry.value;
    const hitId = entry.key
      .slice(1)
      .map((p) => String(p))
      .join(":");
    const sql = makeHitInsertSql(hitId, h, maxStmtBytes);
    statements.push(sql);
    hitCount++;

    if (h.kind !== "homepage") {
      const agg = hitsByTrace.get(h.id) ?? { assetCount: 0, jsRan: false, kinds: [] };
      agg.assetCount += 1;
      if (h.kind === "js-ran") agg.jsRan = true;
      if (!agg.kinds.includes(h.kind)) agg.kinds.push(h.kind);
      hitsByTrace.set(h.id, agg);
    }
  }

  const recentById = new Map<string, { assetCount: number; jsRan: boolean; kinds: AssetKind[] }>();
  for (const entry of dataset.recent) {
    const val = entry.value;
    if (val && typeof val === "object" && typeof (val as TraceStats).id === "string") {
      const s = val as TraceStats;
      recentById.set(s.id, {
        assetCount: Number(s.assetCount ?? 0),
        jsRan: Boolean(s.jsRan),
        kinds: Array.isArray(s.kinds) ? s.kinds : [],
      });
    }
  }

  let traceCount = 0;
  let skippedTraces = 0;
  for (const entry of dataset.traces) {
    if (entry.key[0] !== "trace" || !isValidTrace(entry.value)) {
      skippedTraces++;
      continue;
    }
    const t = entry.value;
    const derived = hitsByTrace.get(t.id) ??
      recentById.get(t.id) ?? {
        assetCount: 0,
        jsRan: false,
        kinds: [],
      };
    const sql = makeTraceInsertSql(t, derived, maxStmtBytes);
    statements.push(sql);
    traceCount++;
  }

  let probeCount = 0;
  let expiredProbes = 0;
  for (const entry of dataset.probes) {
    if (entry.key[0] !== "probe" || !entry.value || typeof entry.value !== "object") continue;
    const p = entry.value as Partial<ProbeRecord>;
    if (typeof p.path !== "string" || typeof p.ts !== "number" || !Number.isFinite(p.ts)) continue;
    const expiresAt = Math.trunc(p.ts) + PROBE_TTL_MS;
    if (expiresAt <= now) {
      expiredProbes++;
      continue;
    }
    const id = entry.key
      .slice(1)
      .map((k) => String(k))
      .join(":");
    const path = p.path.slice(0, MAX_PROBE_PATH_CHARS);
    const ua = String(p.ua ?? "").slice(0, MAX_PROBE_UA_CHARS);
    const ip = String(p.ip ?? "unknown").slice(0, MAX_TRACE_IP_CHARS);
    const method = String(p.method ?? "GET").slice(0, 16);
    statements.push(
      `INSERT OR REPLACE INTO probes (id, path, ts, ua, ip, method, expires_at) VALUES (${sqlStr(
        id,
      )}, ${sqlStr(path)}, ${sqlInt(p.ts)}, ${sqlStr(ua)}, ${sqlStr(ip)}, ${sqlStr(method)}, ${sqlInt(
        expiresAt,
      )});`,
    );
    probeCount++;
  }

  let botRangesCount = 0;
  for (const entry of dataset.botRanges) {
    if (entry.key[0] !== "botranges" || typeof entry.key[1] !== "string") continue;
    const val = entry.value as { fetchedAt?: unknown; prefixes?: unknown } | null;
    if (!val || typeof val.fetchedAt !== "number" || !Array.isArray(val.prefixes)) continue;
    statements.push(
      `INSERT OR REPLACE INTO bot_ranges (name, fetched_at, prefixes_json) VALUES (${sqlStr(
        entry.key[1],
      )}, ${sqlInt(val.fetchedAt)}, ${sqlStr(JSON.stringify(val.prefixes))});`,
    );
    botRangesCount++;
  }

  let repairCount = 0;
  for (const entry of dataset.repair) {
    if (entry.key[0] !== "repair" || !entry.value || typeof entry.value !== "object") continue;
    statements.push(
      `INSERT OR REPLACE INTO repair_status (id, status_json) VALUES ('last', ${sqlStr(
        JSON.stringify(entry.value),
      )});`,
    );
    repairCount++;
  }

  // Seed original UA display casing without overwriting existing rows or counts.
  for (const [nUa, displayUa] of uaDisplayByNorm) {
    statements.push(
      `INSERT INTO ua_aggregates (norm_ua, ua, count, js_ran) VALUES (${sqlStr(nUa)}, ${sqlStr(
        displayUa,
      )}, 0, 0) ON CONFLICT(norm_ua) DO NOTHING;`,
    );
  }

  // Non-destructive reconciliation over the entire `traces` table (safe for post-cutover delta imports).
  if (traceCount > 0 || uaDisplayByNorm.size > 0) {
    statements.push(
      `INSERT INTO ua_aggregates (norm_ua, ua, count, js_ran)
SELECT norm_ua, MIN(CASE WHEN ua = '' THEN '(no user-agent)' ELSE ua END), COUNT(*), SUM(js_ran)
FROM traces
GROUP BY norm_ua
ON CONFLICT(norm_ua) DO UPDATE SET
  count = excluded.count,
  js_ran = excluded.js_ran;`,
    );
  }

  // Chunk into bounded SQL strings without BEGIN/COMMIT wrappers (wrangler D1 requirement).
  const chunks: string[] = [];
  let current: string[] = [];
  let currentBytes = 0;
  let maxObservedStmtBytes = 0;

  for (const stmt of statements) {
    const b = utf8Bytes(stmt) + 1;
    if (b > maxObservedStmtBytes) maxObservedStmtBytes = b;
    if (b > maxStmtBytes) {
      throw new Error(`migration statement exceeded ${maxStmtBytes}-byte ceiling (${b} bytes)`);
    }
    if (current.length > 0 && currentBytes + b > maxChunkBytes) {
      chunks.push(`${current.join("\n")}\n`);
      current = [];
      currentBytes = 0;
    }
    current.push(stmt);
    currentBytes += b;
  }
  if (current.length > 0) {
    chunks.push(`${current.join("\n")}\n`);
  }

  return {
    chunks,
    stats: {
      traces: traceCount,
      skippedTraces,
      hits: hitCount,
      skippedHits,
      probes: probeCount,
      expiredProbes,
      botRanges: botRangesCount,
      repairRecords: repairCount,
      uaAggregates: uaDisplayByNorm.size,
      statements: statements.length,
      chunks: chunks.length,
      maxStatementBytes: maxObservedStmtBytes,
    },
  };
}

export interface MigrationVerifyResult {
  ok: boolean;
  errors: string[];
  summary: {
    exportedTraces: number;
    dbTraces: number;
    exportedHits: number;
    dbHits: number;
    exportedActiveProbes: number;
    dbProbes: number;
    exportedBotRanges: number;
    dbBotRanges: number;
    aggTotalCount: number;
    aggTotalJsRan: number;
    dbTracesJsRan: number;
    sampledChecked: number;
  };
}

export async function verifyMigrationAgainstDb(
  dataset: ExportDataset,
  db: D1Database,
  opts: { allowExtra?: boolean; sampleSize?: number; now?: number } = {},
): Promise<MigrationVerifyResult> {
  const allowExtra = opts.allowExtra ?? false;
  const sampleSize = opts.sampleSize ?? 25;
  const now = opts.now ?? Date.now();
  const errors: string[] = [];

  const validTraces = dataset.traces
    .filter((e) => e.key[0] === "trace" && isValidTrace(e.value))
    .map((e) => e.value as TraceRecord);
  const hitsByTraceId = new Map<string, HitRecord[]>();
  let validHitCount = 0;
  for (const e of dataset.hits) {
    if (e.key[0] !== "hit" || e.key.length < 3 || !isValidHit(e.value)) continue;
    validHitCount++;
    const list = hitsByTraceId.get(e.value.id) ?? [];
    list.push(e.value);
    hitsByTraceId.set(e.value.id, list);
  }
  const activeProbes = dataset.probes.filter((e) => {
    if (e.key[0] !== "probe" || !e.value || typeof e.value !== "object") return false;
    const p = e.value as Partial<ProbeRecord>;
    return typeof p.path === "string" && typeof p.ts === "number" && p.ts + PROBE_TTL_MS > now;
  }).length;
  const validBotRanges = dataset.botRanges.filter((e) => {
    if (e.key[0] !== "botranges" || typeof e.key[1] !== "string") return false;
    const v = e.value as { fetchedAt?: unknown; prefixes?: unknown } | null;
    return Boolean(v && typeof v.fetchedAt === "number" && Array.isArray(v.prefixes));
  }).length;

  const [trRow, hitRow, probeRow, brRow, aggRow, traceJsRow] = await Promise.all([
    db.prepare("SELECT COUNT(*) AS c FROM traces").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) AS c FROM hits").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) AS c FROM probes").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) AS c FROM bot_ranges").first<{ c: number }>(),
    db
      .prepare(
        "SELECT COALESCE(SUM(count), 0) AS c, COALESCE(SUM(js_ran), 0) AS j FROM ua_aggregates",
      )
      .first<{ c: number; j: number }>(),
    db.prepare("SELECT COALESCE(SUM(js_ran), 0) AS j FROM traces").first<{ j: number }>(),
  ]);

  const dbTraces = Number(trRow?.c ?? 0);
  const dbHits = Number(hitRow?.c ?? 0);
  const dbProbes = Number(probeRow?.c ?? 0);
  const dbBotRanges = Number(brRow?.c ?? 0);
  const aggTotalCount = Number(aggRow?.c ?? 0);
  const aggTotalJsRan = Number(aggRow?.j ?? 0);
  const dbTracesJsRan = Number(traceJsRow?.j ?? 0);

  const checkCount = (label: string, expected: number, actual: number) => {
    if (allowExtra ? actual < expected : actual !== expected) {
      errors.push(
        `${label} mismatch: db=${actual}, expected=${expected} (allowExtra=${allowExtra})`,
      );
    }
  };

  checkCount("traces", validTraces.length, dbTraces);
  checkCount("hits", validHitCount, dbHits);
  checkCount("probes", activeProbes, dbProbes);
  checkCount("bot_ranges", validBotRanges, dbBotRanges);

  if (aggTotalCount !== dbTraces) {
    errors.push(`ua_aggregates count sum (${aggTotalCount}) != traces count (${dbTraces})`);
  }
  if (aggTotalJsRan !== dbTracesJsRan) {
    errors.push(
      `ua_aggregates js_ran sum (${aggTotalJsRan}) != traces js_ran sum (${dbTracesJsRan})`,
    );
  }

  // Build deterministic sample of traces covering extremes and spread.
  const sorted = [...validTraces].sort((a, b) => a.ts - b.ts);
  const picked = new Map<string, TraceRecord>();
  const addSample = (t: TraceRecord | undefined) => {
    if (t && !picked.has(t.id)) picked.set(t.id, t);
  };
  addSample(sorted[0]); // oldest
  addSample(sorted[sorted.length - 1]); // newest
  addSample(sorted.find((t) => !t.secret)); // legacy secretless
  addSample(sorted.find((t) => t.verified?.status === "verified"));
  addSample(sorted.find((t) => t.verified?.status === "unverified"));
  // Trace with most hits
  let maxHitsTrace: TraceRecord | undefined;
  let maxHitsLen = -1;
  for (const t of sorted) {
    const len = hitsByTraceId.get(t.id)?.length ?? 0;
    if (len > maxHitsLen) {
      maxHitsLen = len;
      maxHitsTrace = t;
    }
  }
  addSample(maxHitsTrace);
  if (sorted.length > 0 && picked.size < sampleSize) {
    const step = Math.max(1, Math.floor(sorted.length / sampleSize));
    for (let i = 0; i < sorted.length && picked.size < sampleSize; i += step) {
      addSample(sorted[i]);
    }
  }

  let sampledChecked = 0;
  for (const expected of picked.values()) {
    sampledChecked++;
    const gotTrace = await getTrace(db, expected.id);
    const gotStats = await getTraceStats(db, expected.id);
    if (!gotTrace || !gotStats) {
      errors.push(`sampled trace ${expected.id} missing in D1`);
      continue;
    }
    if (gotTrace.ts !== Math.trunc(expected.ts)) {
      errors.push(`trace ${expected.id} ts mismatch: ${gotTrace.ts} != ${expected.ts}`);
    }
    if (gotTrace.ua !== String(expected.ua ?? "").slice(0, MAX_TRACE_UA_CHARS)) {
      errors.push(`trace ${expected.id} ua mismatch`);
    }
    if (gotTrace.ip !== String(expected.ip ?? "unknown").slice(0, MAX_TRACE_IP_CHARS)) {
      errors.push(`trace ${expected.id} ip mismatch`);
    }
    if ((gotTrace.secret ?? undefined) !== (expected.secret ?? undefined)) {
      errors.push(`trace ${expected.id} secret mismatch`);
    }
    const expVerified: BotVerification | null = expected.verified ?? null;
    if (JSON.stringify(gotTrace.verified ?? null) !== JSON.stringify(expVerified)) {
      errors.push(`trace ${expected.id} verified mismatch`);
    }
    const expHits = (hitsByTraceId.get(expected.id) ?? []).slice().sort((a, b) => a.ts - b.ts);
    const gotHits = await listHits(db, expected.id);
    if (allowExtra ? gotHits.length < expHits.length : gotHits.length !== expHits.length) {
      errors.push(
        `trace ${expected.id} hits count mismatch: db=${gotHits.length}, export=${expHits.length}`,
      );
      continue;
    }
    const expNonRoot = expHits.filter((h) => h.kind !== "homepage").length;
    if (!allowExtra && expHits.length > 0 && gotStats.assetCount !== expNonRoot) {
      errors.push(
        `trace ${expected.id} assetCount mismatch: db=${gotStats.assetCount}, export=${expNonRoot}`,
      );
    }
    for (const eh of expHits) {
      const matched = gotHits.some((gh) => gh.kind === eh.kind && gh.ts === Math.trunc(eh.ts));
      if (!matched) {
        errors.push(`trace ${expected.id} missing hit kind=${eh.kind} ts=${eh.ts}`);
        break;
      }
    }
  }

  return {
    ok: errors.length === 0,
    errors,
    summary: {
      exportedTraces: validTraces.length,
      dbTraces,
      exportedHits: validHitCount,
      dbHits,
      exportedActiveProbes: activeProbes,
      dbProbes,
      exportedBotRanges: validBotRanges,
      dbBotRanges,
      aggTotalCount,
      aggTotalJsRan,
      dbTracesJsRan,
      sampledChecked,
    },
  };
}
