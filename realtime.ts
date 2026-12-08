// Live Realtime Crawl Observatory (`/realtime`, `/api/realtime`, `/static/realtime.js`).
// Pure Cloudflare Worker code: zero `node:*` imports, batched indexed D1 reads, strict CSP
// (no inline scripts), and strictly public-safe telemetry (never queries or serves raw `ip`,
// `secret`, or `headers_json` in the realtime stream).

import {
  type AgentCategory,
  type AgentFamilyInfo,
  classifyAgentFamily,
  EVIDENCE_KEYS,
} from "./storage.ts";
import { type BuildInfo, escapeHtml, fmtDelta, uaHeadline } from "./views.ts";

export const REALTIME_TRACE_LIMIT = 60;
export const REALTIME_PROBE_LIMIT = 25;
export const REALTIME_SECURITY_LIMIT = 20;
export const REALTIME_API_TTL_SEC = 2;
export const REALTIME_PAGE_TTL_SEC = 5;

export const DEEP_RUNTIME_KINDS = new Set<string>([
  "wasm-ran",
  "worker-ran",
  "ws",
  "sse",
  "webmcp-api",
  "webmcp-tool",
  "agent-form",
  "iframe-img",
  "speculation-prefetch",
  "fetch-later",
]);

export type RealtimeTier = "html" | "assets" | "js" | "deep";
export type RealtimeGroup = "verified-bot" | "ai-bot" | "spoofed" | "browser" | "cli" | "other";

export interface RealtimeTraceItem {
  id: string;
  ts: number;
  ua: string;
  headline: string;
  familySlug: string;
  familyLabel: string;
  category: AgentCategory;
  group: RealtimeGroup;
  tier: RealtimeTier;
  assetCount: number;
  jsRan: boolean;
  kinds: string[];
  verifiedStatus: "verified" | "unverified" | "unverifiable" | null;
  botName: string | null;
  wbaVerified: boolean;
  wbaAgent: string | null;
  anomalyFlags: string[];
  country: string | null;
  colo: string | null;
  asn: number | null;
  asOrg: string | null;
  httpProtocol: string | null;
  tlsVersion: string | null;
  rttMs: number | null;
}

export interface RealtimeProbeItem {
  id: string;
  ts: number;
  path: string;
  method: string;
  ua: string;
  headline: string;
  country: string | null;
  asn: number | null;
  asOrg: string | null;
  httpProtocol: string | null;
}

export interface RealtimeSecurityItem {
  id: string;
  category: string;
  rule: string;
  path: string;
  method: string;
  ua: string;
  headline: string;
  hitCount: number;
  firstTs: number;
  lastTs: number;
  country: string | null;
  asn: number | null;
  asOrg: string | null;
}

export interface RealtimeSummary {
  sampleSize: number;
  crawlsLast1m: number;
  crawlsLast5m: number;
  crawlsPerMin: number;
  jsRanCount: number;
  jsRanPct: number;
  verifiedCount: number;
  spoofedCount: number;
  aiBotCount: number;
  browserCount: number;
  deepRuntimeCount: number;
  wbaVerifiedCount: number;
  trapHitsCount: number;
  medianRttMs: number | null;
  topFamilies: Array<{
    slug: string;
    label: string;
    group: RealtimeGroup;
    count: number;
    jsRan: number;
    avgAssets: number;
    verified: number;
    spoofed: number;
  }>;
  protocols: Array<{ protocol: string; count: number }>;
  topColos: Array<{ colo: string; count: number }>;
  topCountries: Array<{ country: string; count: number }>;
}

export interface RealtimeSnapshot {
  serverTs: number;
  windowLimit: number;
  summary: RealtimeSummary;
  traces: RealtimeTraceItem[];
  probes: RealtimeProbeItem[];
  securityProbes: RealtimeSecurityItem[];
}

interface RawRealtimeTraceRow {
  id: string;
  ts: number;
  ua: string;
  verified_json: string | null;
  asset_count: number;
  js_ran: number;
  kinds_json: string | null;
  asn: number | null;
  as_org: string | null;
  country: string | null;
  colo: string | null;
  http_protocol: string | null;
  tls_version: string | null;
  rtt_ms: number | null;
  web_bot_auth_json: string | null;
  anomaly_flags_json: string | null;
}

interface RawRealtimeProbeRow {
  id: string;
  path: string;
  ts: number;
  ua: string;
  method: string;
  asn: number | null;
  as_org: string | null;
  country: string | null;
  http_protocol: string | null;
}

interface RawRealtimeSecurityRow {
  id: string;
  category: string;
  rule: string;
  path: string;
  method: string;
  ua: string;
  asn: number | null;
  as_org: string | null;
  country: string | null;
  hit_count: number;
  first_ts: number;
  last_ts: number;
}

function parseJsonOr<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function clampLimit(val: number | undefined, fallback: number, max: number): number {
  if (val === undefined || !Number.isFinite(val)) return fallback;
  return Math.min(Math.max(1, Math.floor(val)), max);
}

export function classifyRealtimeTier(
  assetCount: number,
  jsRan: boolean,
  kinds: readonly string[],
): RealtimeTier {
  if (kinds.some((k) => DEEP_RUNTIME_KINDS.has(k))) return "deep";
  if (
    jsRan ||
    kinds.includes("js-ran") ||
    kinds.includes("module-ran") ||
    kinds.includes("fetch-ran")
  ) {
    return "js";
  }
  if (assetCount > 0 || kinds.length > 0) return "assets";
  return "html";
}

export function classifyRealtimeGroup(
  family: AgentFamilyInfo,
  verifiedStatus: string | null,
  wbaVerified: boolean,
): RealtimeGroup {
  if (verifiedStatus === "unverified") return "spoofed";
  if (family.category === "ai-bot") return "ai-bot";
  if (verifiedStatus === "verified" || wbaVerified || family.category === "verified-crawler") {
    return "verified-bot";
  }
  if (family.category === "browser") return "browser";
  if (family.category === "cli") return "cli";
  return "other";
}

export function summarizeRealtime(
  traces: readonly RealtimeTraceItem[],
  now = Date.now(),
): RealtimeSummary {
  const sampleSize = traces.length;
  let crawlsLast1m = 0;
  let crawlsLast5m = 0;
  let jsRanCount = 0;
  let verifiedCount = 0;
  let spoofedCount = 0;
  let aiBotCount = 0;
  let browserCount = 0;
  let deepRuntimeCount = 0;
  let wbaVerifiedCount = 0;
  let trapHitsCount = 0;
  let oldestTs = now;

  const rtts: number[] = [];
  const familyMap = new Map<
    string,
    {
      slug: string;
      label: string;
      group: RealtimeGroup;
      count: number;
      jsRan: number;
      sumAssets: number;
      verified: number;
      spoofed: number;
    }
  >();
  const protoMap = new Map<string, number>();
  const coloMap = new Map<string, number>();
  const countryMap = new Map<string, number>();

  for (const t of traces) {
    const ageMs = now - t.ts;
    if (ageMs >= 0 && ageMs <= 60_000) crawlsLast1m += 1;
    if (ageMs >= 0 && ageMs <= 300_000) crawlsLast5m += 1;
    if (t.ts < oldestTs) oldestTs = t.ts;

    if (t.jsRan) jsRanCount += 1;
    if (t.verifiedStatus === "verified") verifiedCount += 1;
    if (t.verifiedStatus === "unverified") spoofedCount += 1;
    if (t.group === "ai-bot") aiBotCount += 1;
    if (t.group === "browser") browserCount += 1;
    if (t.tier === "deep") deepRuntimeCount += 1;
    if (t.wbaVerified) wbaVerifiedCount += 1;

    if (
      t.kinds.includes("robots-disallowed") ||
      t.kinds.includes("css-never") ||
      t.anomalyFlags.includes("robots-disallowed-fetched") ||
      t.anomalyFlags.includes("css-media-trap-fetched")
    ) {
      trapHitsCount += 1;
    }

    if (t.rttMs !== null && Number.isFinite(t.rttMs) && t.rttMs >= 0) {
      rtts.push(t.rttMs);
    }

    const fam = familyMap.get(t.familySlug) ?? {
      slug: t.familySlug,
      label: t.familyLabel,
      group: t.group,
      count: 0,
      jsRan: 0,
      sumAssets: 0,
      verified: 0,
      spoofed: 0,
    };
    fam.count += 1;
    if (t.jsRan) fam.jsRan += 1;
    fam.sumAssets += t.assetCount;
    if (t.verifiedStatus === "verified") fam.verified += 1;
    if (t.verifiedStatus === "unverified") fam.spoofed += 1;
    familyMap.set(t.familySlug, fam);

    if (t.httpProtocol) {
      protoMap.set(t.httpProtocol, (protoMap.get(t.httpProtocol) ?? 0) + 1);
    }
    if (t.colo) {
      coloMap.set(t.colo, (coloMap.get(t.colo) ?? 0) + 1);
    }
    if (t.country) {
      countryMap.set(t.country, (countryMap.get(t.country) ?? 0) + 1);
    }
  }

  let crawlsPerMin = 0;
  if (crawlsLast5m > 0) {
    crawlsPerMin = Math.round((crawlsLast5m / 5) * 10) / 10;
  } else if (sampleSize >= 2) {
    const spanMins = Math.max(1 / 60, (now - oldestTs) / 60_000);
    crawlsPerMin = Math.round((sampleSize / spanMins) * 10) / 10;
  }

  let medianRttMs: number | null = null;
  if (rtts.length > 0) {
    rtts.sort((a, b) => a - b);
    medianRttMs = rtts[Math.floor(rtts.length / 2)];
  }

  const topFamilies = [...familyMap.values()]
    .map((f) => ({
      slug: f.slug,
      label: f.label,
      group: f.group,
      count: f.count,
      jsRan: f.jsRan,
      avgAssets: f.count > 0 ? Math.round((f.sumAssets / f.count) * 10) / 10 : 0,
      verified: f.verified,
      spoofed: f.spoofed,
    }))
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label))
    .slice(0, 8);

  const protocols = [...protoMap.entries()]
    .map(([protocol, count]) => ({ protocol, count }))
    .sort((a, b) => b.count - a.count || a.protocol.localeCompare(b.protocol))
    .slice(0, 5);

  const topColos = [...coloMap.entries()]
    .map(([colo, count]) => ({ colo, count }))
    .sort((a, b) => b.count - a.count || a.colo.localeCompare(b.colo))
    .slice(0, 8);

  const topCountries = [...countryMap.entries()]
    .map(([country, count]) => ({ country, count }))
    .sort((a, b) => b.count - a.count || a.country.localeCompare(b.country))
    .slice(0, 8);

  return {
    sampleSize,
    crawlsLast1m,
    crawlsLast5m,
    crawlsPerMin,
    jsRanCount,
    jsRanPct: sampleSize > 0 ? Math.round((jsRanCount / sampleSize) * 100) : 0,
    verifiedCount,
    spoofedCount,
    aiBotCount,
    browserCount,
    deepRuntimeCount,
    wbaVerifiedCount,
    trapHitsCount,
    medianRttMs,
    topFamilies,
    protocols,
    topColos,
    topCountries,
  };
}

export async function realtimeSnapshot(
  db: D1Database,
  opts: {
    now?: number;
    traceLimit?: number;
    probeLimit?: number;
    securityLimit?: number;
  } = {},
): Promise<RealtimeSnapshot> {
  const now = opts.now ?? Date.now();
  const traceLimit = clampLimit(opts.traceLimit, REALTIME_TRACE_LIMIT, 100);
  const probeLimit = clampLimit(opts.probeLimit, REALTIME_PROBE_LIMIT, 50);
  const securityLimit = clampLimit(opts.securityLimit, REALTIME_SECURITY_LIMIT, 50);

  const [traceRes, probeRes, secRes] = await db.batch([
    db
      .prepare(
        `SELECT id, ts, ua, verified_json, asset_count, js_ran, kinds_json,
                asn, as_org, country, colo, http_protocol, tls_version, rtt_ms,
                web_bot_auth_json, anomaly_flags_json
         FROM traces ORDER BY ts DESC, id ASC LIMIT ?`,
      )
      .bind(traceLimit),
    db
      .prepare(
        `SELECT id, path, ts, ua, method, asn, as_org, country, http_protocol
         FROM probes WHERE expires_at > ? ORDER BY ts DESC, id ASC LIMIT ?`,
      )
      .bind(now, probeLimit),
    db
      .prepare(
        `SELECT id, category, rule, path, method, ua, asn, as_org, country,
                hit_count, first_ts, last_ts
         FROM security_probes WHERE expires_at > ? ORDER BY last_ts DESC, id ASC LIMIT ?`,
      )
      .bind(now, securityLimit),
  ]);

  const rawTraces = (traceRes?.results ?? []) as RawRealtimeTraceRow[];
  const traces: RealtimeTraceItem[] = rawTraces.map((r) => {
    const verified = parseJsonOr<{ bot?: string; status?: string } | null>(r.verified_json, null);
    const botName = typeof verified?.bot === "string" ? verified.bot : null;
    const rawStatus = verified?.status;
    const verifiedStatus =
      rawStatus === "verified" || rawStatus === "unverified" || rawStatus === "unverifiable"
        ? rawStatus
        : null;
    const wba = parseJsonOr<{ verified?: boolean | null; agent?: string | null } | null>(
      r.web_bot_auth_json,
      null,
    );
    const wbaVerified = wba?.verified === true;
    const wbaAgent = typeof wba?.agent === "string" ? wba.agent : null;
    const rawKinds = parseJsonOr<unknown[]>(r.kinds_json, []);
    const kinds = Array.isArray(rawKinds) ? rawKinds.map(String) : [];
    const rawFlags = parseJsonOr<unknown[]>(r.anomaly_flags_json, []);
    const anomalyFlags = Array.isArray(rawFlags) ? rawFlags.map(String) : [];
    const jsRan = Boolean(r.js_ran) || kinds.includes("js-ran");
    const assetCount = Number(r.asset_count ?? 0);
    const family = classifyAgentFamily(r.ua, botName);
    const group = classifyRealtimeGroup(family, verifiedStatus, wbaVerified);
    const tier = classifyRealtimeTier(assetCount, jsRan, kinds);

    return {
      id: r.id,
      ts: Number(r.ts),
      ua: r.ua,
      headline: uaHeadline(r.ua),
      familySlug: family.slug,
      familyLabel: family.label,
      category: family.category,
      group,
      tier,
      assetCount,
      jsRan,
      kinds,
      verifiedStatus,
      botName,
      wbaVerified,
      wbaAgent,
      anomalyFlags,
      country: r.country ?? null,
      colo: r.colo ?? null,
      asn: r.asn !== null && r.asn !== undefined ? Number(r.asn) : null,
      asOrg: r.as_org ?? null,
      httpProtocol: r.http_protocol ?? null,
      tlsVersion: r.tls_version ?? null,
      rttMs: r.rtt_ms !== null && r.rtt_ms !== undefined ? Number(r.rtt_ms) : null,
    };
  });

  const rawProbes = (probeRes?.results ?? []) as RawRealtimeProbeRow[];
  const probes: RealtimeProbeItem[] = rawProbes.map((r) => ({
    id: r.id,
    ts: Number(r.ts),
    path: r.path,
    method: r.method,
    ua: r.ua,
    headline: uaHeadline(r.ua),
    country: r.country ?? null,
    asn: r.asn !== null && r.asn !== undefined ? Number(r.asn) : null,
    asOrg: r.as_org ?? null,
    httpProtocol: r.http_protocol ?? null,
  }));

  const rawSec = (secRes?.results ?? []) as RawRealtimeSecurityRow[];
  const securityProbes: RealtimeSecurityItem[] = rawSec.map((r) => ({
    id: r.id,
    category: r.category,
    rule: r.rule,
    path: r.path,
    method: r.method,
    ua: r.ua,
    headline: uaHeadline(r.ua),
    hitCount: Number(r.hit_count ?? 1),
    firstTs: Number(r.first_ts),
    lastTs: Number(r.last_ts),
    country: r.country ?? null,
    asn: r.asn !== null && r.asn !== undefined ? Number(r.asn) : null,
    asOrg: r.as_org ?? null,
  }));

  return {
    serverTs: now,
    windowLimit: traceLimit,
    summary: summarizeRealtime(traces, now),
    traces,
    probes,
    securityProbes,
  };
}

function countryFlag(cc: string | null | undefined): string {
  if (!cc || !/^[A-Za-z]{2}$/.test(cc)) return "";
  const upper = cc.toUpperCase();
  return String.fromCodePoint(upper.charCodeAt(0) + 127397, upper.charCodeAt(1) + 127397);
}

function fmtRelAge(ts: number, now: number): string {
  const diff = Math.max(0, now - ts);
  if (diff < 1500) return "just now";
  if (diff < 60_000) return `${Math.floor(diff / 1000)}s ago`;
  return `${fmtDelta(diff)} ago`;
}

const GROUP_LABEL: Record<RealtimeGroup, string> = {
  "verified-bot": "Verified bot",
  "ai-bot": "AI bot",
  spoofed: "Spoofed",
  browser: "Browser",
  cli: "CLI / HTTP",
  other: "Crawler / other",
};

const TIER_LABEL: Record<RealtimeTier, string> = {
  html: "HTML only",
  assets: "Subresources",
  js: "JS executed",
  deep: "Deep runtime",
};

const REALTIME_STYLE = `
:root, :root[data-theme="dark"] {
  color-scheme: dark;
  --rt-bg: #090d14;
  --rt-surface: #101622;
  --rt-surface-2: #151d2d;
  --rt-surface-3: #1b2538;
  --rt-border: #1e293b;
  --rt-border-strong: #2c3b55;
  --rt-text: #eef2f8;
  --rt-muted: #93a1b8;
  --rt-link: #7cc4ff;
  --rt-emerald: #10b981;
  --rt-violet: #a855f7;
  --rt-crimson: #ef4444;
  --rt-sky: #38bdf8;
  --rt-amber: #f59e0b;
  --rt-orange: #f97316;
  --rt-teal: #14b8a6;
  --rt-shadow: 0 10px 30px rgba(0, 0, 0, 0.35);
}
:root[data-theme="light"] {
  color-scheme: light;
  --rt-bg: #f8f6f0;
  --rt-surface: #fdfcf8;
  --rt-surface-2: #f1efe7;
  --rt-surface-3: #e7e3d6;
  --rt-border: #dcd7c8;
  --rt-border-strong: #bfb8a4;
  --rt-text: #141413;
  --rt-muted: #5a574f;
  --rt-link: #1a56b0;
  --rt-emerald: #0f766e;
  --rt-violet: #7e22ce;
  --rt-crimson: #b91c1c;
  --rt-sky: #0369a1;
  --rt-amber: #b45309;
  --rt-orange: #c2410c;
  --rt-teal: #0d9488;
  --rt-shadow: 0 6px 20px rgba(20, 20, 19, 0.07);
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--rt-bg);
  color: var(--rt-text);
  line-height: 1.5;
  min-height: 100dvh;
}
a { color: var(--rt-link); text-decoration: none; }
a:hover { text-decoration: underline; }
code, .mono { font-family: SFMono-Regular, Consolas, Menlo, monospace; font-variant-numeric: tabular-nums; }
.sr-only {
  position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
  overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0;
}
.rt-skip {
  position: fixed; left: -9999px; top: 8px; z-index: 100;
  background: var(--rt-sky); color: #05101c; padding: 0.5rem 0.9rem; border-radius: 6px; font-weight: 700;
}
.rt-skip:focus { left: 12px; }
.rt-header {
  position: sticky; top: 0; z-index: 40;
  background: color-mix(in srgb, var(--rt-bg) 88%, transparent);
  backdrop-filter: blur(10px);
  border-bottom: 1px solid var(--rt-border);
}
.rt-header-inner {
  max-width: 1480px; margin: 0 auto; padding: 0.65rem 1.2rem;
  display: flex; flex-wrap: wrap; gap: 0.75rem; align-items: center; justify-content: space-between;
}
.rt-brand { display: flex; align-items: center; gap: 0.6rem; flex-wrap: wrap; }
.rt-logo { font-family: Georgia, serif; font-size: 1.35rem; color: var(--rt-text); font-weight: 700; letter-spacing: -0.02em; }
.rt-route-pill {
  font-size: 0.75rem; font-weight: 700; padding: 0.14rem 0.55rem; border-radius: 999px;
  background: color-mix(in srgb, var(--rt-emerald) 16%, transparent);
  color: var(--rt-emerald); border: 1px solid color-mix(in srgb, var(--rt-emerald) 45%, transparent);
}
.rt-nav { display: flex; flex-wrap: wrap; gap: 0.35rem; }
.rt-nav a {
  padding: 0.24rem 0.65rem; border-radius: 999px; border: 1px solid var(--rt-border);
  background: var(--rt-surface); color: var(--rt-muted); font-size: 0.8rem; font-weight: 500;
}
.rt-nav a:hover { color: var(--rt-text); border-color: var(--rt-border-strong); text-decoration: none; }
.rt-controls { display: flex; flex-wrap: wrap; align-items: center; gap: 0.45rem; }
.rt-status-pill {
  display: inline-flex; align-items: center; gap: 0.45rem;
  padding: 0.25rem 0.7rem; border-radius: 999px; border: 1px solid var(--rt-border);
  background: var(--rt-surface); font-size: 0.78rem; color: var(--rt-muted);
}
.rt-pulse-dot {
  width: 8px; height: 8px; border-radius: 50%; background: var(--rt-emerald);
  box-shadow: 0 0 0 0 color-mix(in srgb, var(--rt-emerald) 70%, transparent);
  animation: rtPulse 2s infinite;
}
.rt-status-pill.is-paused .rt-pulse-dot { background: var(--rt-amber); animation: none; }
.rt-status-pill.is-error .rt-pulse-dot { background: var(--rt-crimson); animation: none; }
@keyframes rtPulse {
  0% { box-shadow: 0 0 0 0 color-mix(in srgb, var(--rt-emerald) 65%, transparent); }
  70% { box-shadow: 0 0 0 7px transparent; }
  100% { box-shadow: 0 0 0 0 transparent; }
}
.rt-ring { width: 16px; height: 16px; transform: rotate(-90deg); }
.rt-ring-bg { fill: none; stroke: var(--rt-border-strong); stroke-width: 2.5; }
.rt-ring-fg { fill: none; stroke: var(--rt-sky); stroke-width: 2.5; stroke-linecap: round; stroke-dasharray: 44; stroke-dashoffset: 0; transition: stroke-dashoffset 0.25s linear; }
.rt-btn, .rt-select {
  display: inline-flex; align-items: center; gap: 0.3rem;
  padding: 0.28rem 0.68rem; border-radius: 6px; border: 1px solid var(--rt-border);
  background: var(--rt-surface); color: var(--rt-text); font-size: 0.8rem; cursor: pointer; font-weight: 500;
}
.rt-btn:hover, .rt-select:hover { border-color: var(--rt-border-strong); background: var(--rt-surface-2); }
.rt-btn[aria-pressed="true"] {
  border-color: color-mix(in srgb, var(--rt-sky) 65%, transparent);
  background: color-mix(in srgb, var(--rt-sky) 14%, var(--rt-surface));
}
.rt-btn-primary {
  background: var(--rt-sky); border-color: var(--rt-sky); color: #061424; font-weight: 700;
  padding: 0.3rem 0.78rem; border-radius: 999px; font-size: 0.8rem; text-decoration: none;
}
.rt-btn-primary:hover { opacity: 0.9; text-decoration: none; }
.rt-main { max-width: 1480px; margin: 0 auto; padding: 1rem 1.2rem 2.5rem; }
.rt-page-title { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 0.6rem; margin-bottom: 0.85rem; }
.rt-page-title h1 { font-family: Georgia, serif; font-size: 1.55rem; font-weight: 600; }
.rt-page-sub { color: var(--rt-muted); font-size: 0.88rem; }
.rt-kpi-grid {
  display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 0.75rem; margin-bottom: 1rem;
}
@media (max-width: 1120px) { .rt-kpi-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); } }
@media (max-width: 680px) { .rt-kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
.rt-kpi {
  background: var(--rt-surface); border: 1px solid var(--rt-border); border-radius: 10px;
  padding: 0.75rem 0.9rem; display: flex; flex-direction: column; gap: 0.25rem;
}
.rt-kpi-label { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--rt-muted); font-weight: 600; }
.rt-kpi-val { font-size: 1.45rem; font-weight: 700; font-variant-numeric: tabular-nums; line-height: 1.2; }
.rt-kpi-sub { font-size: 0.78rem; color: var(--rt-muted); display: flex; flex-wrap: wrap; gap: 0.45rem; }
.rt-tier-bar { display: flex; height: 6px; border-radius: 999px; overflow: hidden; background: var(--rt-surface-2); margin-top: 0.25rem; }
.rt-tier-bar > span { height: 100%; }
.rt-hero-grid {
  display: grid; grid-template-columns: minmax(0, 1.75fr) minmax(0, 1fr); gap: 0.9rem; margin-bottom: 1rem;
}
@media (max-width: 1040px) { .rt-hero-grid { grid-template-columns: 1fr; } }
.rt-panel {
  background: var(--rt-surface); border: 1px solid var(--rt-border); border-radius: 10px;
  padding: 0.85rem 1rem; box-shadow: var(--rt-shadow); min-width: 0;
}
.rt-panel-head { display: flex; align-items: center; justify-content: space-between; gap: 0.5rem; margin-bottom: 0.6rem; flex-wrap: wrap; }
.rt-panel-head h2 { font-size: 0.95rem; font-weight: 600; }
.rt-legend { display: flex; flex-wrap: wrap; gap: 0.65rem; font-size: 0.75rem; color: var(--rt-muted); }
.rt-legend-item { display: inline-flex; align-items: center; gap: 0.3rem; }
.rt-swatch { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
.rt-map-wrap {
  position: relative; width: 100%; height: 295px; border-radius: 8px; overflow: hidden;
  border: 1px solid var(--rt-border); background: radial-gradient(circle at 50% 45%, var(--rt-surface-2), var(--rt-bg));
}
#rt-map { display: block; width: 100%; height: 100%; cursor: crosshair; }
.rt-map-tip {
  position: absolute; pointer-events: none; z-index: 10;
  background: color-mix(in srgb, var(--rt-surface) 95%, transparent);
  border: 1px solid var(--rt-border-strong); border-radius: 6px; padding: 0.35rem 0.55rem;
  font-size: 0.76rem; box-shadow: var(--rt-shadow); max-width: 240px;
}
.rt-geo-chips { display: flex; flex-wrap: wrap; gap: 0.35rem; margin-top: 0.65rem; align-items: center; }
.rt-chip-btn {
  display: inline-flex; align-items: center; gap: 0.3rem;
  padding: 0.2rem 0.55rem; border-radius: 999px; border: 1px solid var(--rt-border);
  background: var(--rt-surface-2); color: var(--rt-text); font-size: 0.75rem; cursor: pointer;
}
.rt-chip-btn:hover { border-color: var(--rt-border-strong); }
.rt-chip-btn[aria-pressed="true"] { border-color: var(--rt-sky); background: color-mix(in srgb, var(--rt-sky) 18%, var(--rt-surface-2)); }
.rt-side-stack { display: flex; flex-direction: column; gap: 0.85rem; }
.rt-spark-wrap { width: 100%; height: 82px; border-radius: 6px; background: var(--rt-surface-2); border: 1px solid var(--rt-border); overflow: hidden; }
#rt-sparkline { display: block; width: 100%; height: 100%; }
.rt-funnel { display: flex; flex-direction: column; gap: 0.38rem; }
.rt-funnel-row { display: grid; grid-template-columns: 92px 1fr 42px; gap: 0.5rem; align-items: center; font-size: 0.78rem; }
.rt-funnel-track { height: 8px; border-radius: 999px; background: var(--rt-surface-2); overflow: hidden; }
.rt-funnel-fill { height: 100%; border-radius: 999px; transition: width 0.25s ease; }
.rt-fleet-list { list-style: none; display: flex; flex-direction: column; gap: 0.32rem; }
.rt-fleet-btn {
  width: 100%; display: flex; justify-content: space-between; align-items: center; gap: 0.5rem;
  padding: 0.32rem 0.55rem; border-radius: 6px; border: 1px solid transparent;
  background: var(--rt-surface-2); color: var(--rt-text); font-size: 0.78rem; cursor: pointer; text-align: left;
}
.rt-fleet-btn:hover { border-color: var(--rt-border-strong); }
.rt-fleet-btn[aria-pressed="true"] { border-color: var(--rt-sky); background: color-mix(in srgb, var(--rt-sky) 15%, var(--rt-surface-2)); }
.rt-toolbar {
  display: flex; flex-wrap: wrap; gap: 0.55rem; align-items: center; justify-content: space-between;
  margin-bottom: 0.9rem; padding: 0.65rem 0.9rem; background: var(--rt-surface);
  border: 1px solid var(--rt-border); border-radius: 10px;
}
.rt-filter-pills { display: flex; flex-wrap: wrap; gap: 0.35rem; }
.rt-search {
  flex: 1 1 220px; max-width: 340px; padding: 0.38rem 0.68rem; border-radius: 6px;
  border: 1px solid var(--rt-border); background: var(--rt-bg); color: var(--rt-text); font-size: 0.84rem;
}
.rt-op-grid {
  display: grid; grid-template-columns: minmax(0, 1.55fr) minmax(0, 1fr); gap: 0.9rem; align-items: start;
}
@media (max-width: 1040px) { .rt-op-grid { grid-template-columns: 1fr; } }
.rt-stream-wrap {
  content-visibility: auto;
  contain-intrinsic-size: auto 720px;
}
@supports not (content-visibility: auto) {
  .rt-stream-wrap { contain: layout style paint; }
}
.rt-stream-scroll {
  max-height: 74dvh; overflow-y: auto; scrollbar-gutter: stable; overscroll-behavior: contain;
  padding-right: 0.2rem;
}
.rt-stream { list-style: none; display: flex; flex-direction: column; gap: 0.55rem; }
.rt-card {
  position: relative; border: 1px solid var(--rt-border); border-left-width: 4px; border-radius: 8px;
  background: var(--rt-surface-2); padding: 0.68rem 0.8rem; cursor: pointer;
  opacity: 1; transform: translateY(0);
  transition: opacity 0.32s ease-out, transform 0.32s ease-out, border-color 0.15s ease, background-color 0.15s ease;
  transition-behavior: allow-discrete;
}
@starting-style {
  .rt-card.is-entering { opacity: 0; transform: translateY(-10px); }
}
.rt-card:hover { border-color: var(--rt-border-strong); background: var(--rt-surface-3); }
.rt-card.is-selected { border-color: var(--rt-sky); box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--rt-sky) 45%, transparent); }
.rt-card[data-group="verified-bot"] { border-left-color: var(--rt-emerald); }
.rt-card[data-group="ai-bot"] { border-left-color: var(--rt-violet); }
.rt-card[data-group="spoofed"] { border-left-color: var(--rt-crimson); }
.rt-card[data-group="browser"] { border-left-color: var(--rt-sky); }
.rt-card[data-group="cli"], .rt-card[data-group="other"] { border-left-color: var(--rt-amber); }
.rt-card-top { display: flex; justify-content: space-between; align-items: baseline; gap: 0.5rem; flex-wrap: wrap; }
.rt-card-head { display: flex; align-items: center; gap: 0.45rem; flex-wrap: wrap; font-weight: 600; font-size: 0.92rem; }
.rt-card-age { font-size: 0.76rem; color: var(--rt-muted); white-space: nowrap; }
.rt-card-meta { display: flex; flex-wrap: wrap; gap: 0.45rem; margin-top: 0.28rem; font-size: 0.77rem; color: var(--rt-muted); align-items: center; }
.rt-card-pipe { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.5rem; margin-top: 0.42rem; }
.rt-stages { display: inline-flex; align-items: center; gap: 0.25rem; }
.rt-stage {
  font-size: 0.68rem; padding: 0.06rem 0.38rem; border-radius: 4px;
  border: 1px solid var(--rt-border); color: var(--rt-muted); background: var(--rt-surface);
}
.rt-stage.is-on { color: var(--rt-text); border-color: color-mix(in srgb, var(--rt-emerald) 60%, transparent); background: color-mix(in srgb, var(--rt-emerald) 18%, var(--rt-surface)); font-weight: 600; }
.rt-kinds { display: flex; flex-wrap: wrap; gap: 0.26rem; margin-top: 0.42rem; }
.rt-pill {
  display: inline-flex; align-items: center; gap: 0.25rem;
  font-size: 0.71rem; padding: 0.08rem 0.45rem; border-radius: 999px;
  border: 1px solid var(--rt-border); background: var(--rt-surface); color: var(--rt-muted);
}
.rt-pill.verified { color: var(--rt-emerald); border-color: color-mix(in srgb, var(--rt-emerald) 55%, transparent); }
.rt-pill.unverified, .rt-pill.trap { color: var(--rt-crimson); border-color: color-mix(in srgb, var(--rt-crimson) 55%, transparent); }
.rt-pill.ai { color: var(--rt-violet); border-color: color-mix(in srgb, var(--rt-violet) 55%, transparent); }
.rt-pill.js { color: var(--rt-emerald); border-color: color-mix(in srgb, var(--rt-emerald) 50%, transparent); font-weight: 600; }
.rt-pill.delta { color: var(--rt-sky); border-color: var(--rt-sky); font-weight: 700; animation: rtFlash 1.6s ease-out; }
.rt-pill.sec { color: var(--rt-orange); border-color: color-mix(in srgb, var(--rt-orange) 55%, transparent); }
@keyframes rtFlash {
  0% { background: color-mix(in srgb, var(--rt-sky) 35%, var(--rt-surface)); }
  100% { background: var(--rt-surface); }
}
.rt-ua-raw {
  margin-top: 0.35rem; font-size: 0.73rem; color: var(--rt-muted);
  white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
}
.rt-rail { position: sticky; top: 4.1rem; display: flex; flex-direction: column; gap: 0.9rem; }
@media (max-width: 1040px) { .rt-rail { position: static; } }
.rt-inspector-scroll { max-height: 44dvh; overflow-y: auto; scrollbar-gutter: stable; overscroll-behavior: contain; }
.rt-aux-scroll { max-height: 30dvh; overflow-y: auto; scrollbar-gutter: stable; overscroll-behavior: contain; }
.rt-tabs { display: flex; gap: 0.3rem; border-bottom: 1px solid var(--rt-border); padding-bottom: 0.45rem; margin-bottom: 0.6rem; }
.rt-tab {
  padding: 0.25rem 0.65rem; border-radius: 6px; border: 1px solid transparent;
  background: transparent; color: var(--rt-muted); font-size: 0.8rem; cursor: pointer; font-weight: 600;
}
.rt-tab[aria-selected="true"] {
  background: var(--rt-surface-2); border-color: var(--rt-border); color: var(--rt-text);
}
.rt-feed-list { list-style: none; display: flex; flex-direction: column; gap: 0.42rem; font-size: 0.79rem; }
.rt-feed-item {
  padding: 0.42rem 0.55rem; border-radius: 6px; border: 1px solid var(--rt-border); background: var(--rt-surface-2);
}
.rt-hits-list { list-style: none; display: flex; flex-direction: column; gap: 0.32rem; margin-top: 0.55rem; font-size: 0.78rem; }
.rt-hit-row {
  display: grid; grid-template-columns: 58px 1fr auto; gap: 0.45rem; align-items: baseline;
  padding: 0.3rem 0.45rem; border-radius: 5px; background: var(--rt-surface-2); border: 1px solid var(--rt-border);
}
.rt-footer {
  max-width: 1480px; margin: 1.5rem auto 2.5rem; padding: 1rem 1.2rem 0;
  border-top: 1px solid var(--rt-border); color: var(--rt-muted); font-size: 0.82rem;
  display: flex; flex-wrap: wrap; justify-content: space-between; gap: 0.6rem;
}
@media (prefers-reduced-motion: reduce) {
  .rt-pulse-dot { animation: none; }
  .rt-card, .rt-funnel-fill, .rt-ring-fg { transition: none; }
  @starting-style { .rt-card.is-entering { transform: none; opacity: 1; } }
}
`;

function renderInitialCard(t: RealtimeTraceItem, now: number): string {
  const flag = countryFlag(t.country);
  const geo = [
    flag ? `${flag} ${escapeHtml(t.country ?? "")}` : "",
    t.colo ? `→ ${escapeHtml(t.colo)}` : "",
  ]
    .filter(Boolean)
    .join(" ");
  const net = [
    t.asn ? `AS${t.asn}${t.asOrg ? ` ${escapeHtml(t.asOrg.slice(0, 28))}` : ""}` : "",
    t.httpProtocol ? escapeHtml(t.httpProtocol) : "",
    t.rttMs !== null ? `${t.rttMs}ms` : "",
  ]
    .filter(Boolean)
    .join(" · ");

  let verifyPill = "";
  if (t.verifiedStatus === "verified") {
    verifyPill = `<span class="rt-pill verified">✓ ${escapeHtml(t.botName ?? "verified")}</span>`;
  } else if (t.verifiedStatus === "unverified") {
    verifyPill = `<span class="rt-pill unverified">⚠ fake ${escapeHtml(t.botName ?? "bot")}?</span>`;
  } else if (t.verifiedStatus === "unverifiable") {
    verifyPill = `<span class="rt-pill">? ${escapeHtml(t.botName ?? "unverifiable")}</span>`;
  }
  const wbaPill = t.wbaVerified ? '<span class="rt-pill verified">WBA ✓</span>' : "";
  const aiPill = t.group === "ai-bot" ? '<span class="rt-pill ai">AI</span>' : "";
  const trapPill =
    t.kinds.includes("robots-disallowed") || t.anomalyFlags.includes("robots-disallowed-fetched")
      ? '<span class="rt-pill trap">robots trap</span>'
      : "";

  const stageHtml = [
    { label: "HTML", on: true },
    { label: "Assets", on: t.tier === "assets" || t.tier === "js" || t.tier === "deep" },
    { label: "JS", on: t.tier === "js" || t.tier === "deep" },
    { label: "Deep", on: t.tier === "deep" },
  ]
    .map((s) => `<span class="rt-stage${s.on ? " is-on" : ""}">${s.label}</span>`)
    .join("");

  const kindChips = t.kinds
    .filter((k) => k !== "homepage")
    .slice(0, 6)
    .map((k) => `<span class="rt-pill${k === "js-ran" ? " js" : ""}">${escapeHtml(k)}</span>`)
    .join("");
  const extraKinds = t.kinds.filter((k) => k !== "homepage").length - 6;

  return `<li class="rt-card" tabindex="0" data-trace-id="${escapeHtml(t.id)}" data-group="${escapeHtml(
    t.group,
  )}" data-tier="${escapeHtml(t.tier)}" data-family="${escapeHtml(
    t.familySlug,
  )}" data-country="${escapeHtml(t.country ?? "")}" data-colo="${escapeHtml(t.colo ?? "")}">
  <div class="rt-card-top">
    <div class="rt-card-head">
      <span>${escapeHtml(t.headline)}</span>
      ${verifyPill}${wbaPill}${aiPill}${trapPill}
    </div>
    <span class="rt-card-age mono"><time class="rt-age" datetime="${new Date(t.ts).toISOString()}" data-ts="${t.ts}">${escapeHtml(fmtRelAge(t.ts, now))}</time></span>
  </div>
  <div class="rt-card-meta">
    ${geo ? `<span>${geo}</span>` : ""}
    ${net ? `<span>${net}</span>` : ""}
    <span class="mono">${escapeHtml(GROUP_LABEL[t.group])}</span>
  </div>
  <div class="rt-card-pipe">
    <div class="rt-stages" aria-label="Capability depth: ${escapeHtml(TIER_LABEL[t.tier])}">${stageHtml}</div>
    <div class="mono" style="font-size:0.78rem"><strong>${t.assetCount}</strong> assets &middot; <a href="/trace/${encodeURIComponent(
      t.id,
    )}" class="rt-trace-link">trace ↗</a></div>
  </div>
  ${kindChips ? `<div class="rt-kinds">${kindChips}${extraKinds > 0 ? `<span class="rt-pill">+${extraKinds} more</span>` : ""}</div>` : ""}
  <div class="rt-ua-raw mono" title="${escapeHtml(t.ua)}">${escapeHtml(t.ua || "(no user-agent)")}</div>
</li>`;
}

export function realtimePageHtml(initial: RealtimeSnapshot, build?: BuildInfo): string {
  const s = initial.summary;
  const n = Math.max(s.sampleSize, 1);
  const tierCounts = {
    html: initial.traces.filter((t) => t.tier === "html").length,
    assets: initial.traces.filter((t) => t.tier === "assets").length,
    js: initial.traces.filter((t) => t.tier === "js").length,
    deep: initial.traces.filter((t) => t.tier === "deep").length,
  };
  const pctOf = (c: number) => Math.round((c / n) * 100);
  const vParam = encodeURIComponent(build?.shortCommit ?? build?.versionId ?? "1");

  const streamHtml = initial.traces.length
    ? initial.traces.map((t) => renderInitialCard(t, initial.serverTs)).join("\n")
    : '<li class="rt-feed-item">No recent traces recorded yet. Visit <a href="/">/</a> to mint the first trace.</li>';

  const probeHtml = initial.probes.length
    ? initial.probes
        .slice(0, 20)
        .map(
          (p) => `<li class="rt-feed-item">
  <div class="rt-card-top"><strong>${escapeHtml(p.method)} <code>${escapeHtml(p.path)}</code></strong><time class="rt-age mono" data-ts="${p.ts}">${escapeHtml(fmtRelAge(p.ts, initial.serverTs))}</time></div>
  <div class="rt-card-meta">${escapeHtml(p.headline)}${p.country ? ` · ${escapeHtml(p.country)}` : ""}${p.asn ? ` · AS${p.asn}` : ""}</div>
</li>`,
        )
        .join("\n")
    : '<li class="rt-feed-item">No unsolicited well-known probes in window.</li>';

  const secHtml = initial.securityProbes.length
    ? initial.securityProbes
        .slice(0, 20)
        .map(
          (sp) => `<li class="rt-feed-item">
  <div class="rt-card-top"><span><span class="rt-pill sec">${escapeHtml(sp.category)}</span> <code>${escapeHtml(sp.path)}</code></span><span class="mono">${sp.hitCount}×</span></div>
  <div class="rt-card-meta">${escapeHtml(sp.rule)} · ${escapeHtml(sp.headline)}${sp.country ? ` · ${escapeHtml(sp.country)}` : ""}</div>
</li>`,
        )
        .join("\n")
    : '<li class="rt-feed-item">No recon probe spikes in window.</li>';

  const countryChips = s.topCountries
    .map(
      (c) =>
        `<button type="button" class="rt-chip-btn" data-filter-country="${escapeHtml(c.country)}" aria-pressed="false">${countryFlag(
          c.country,
        )} ${escapeHtml(c.country)} <span class="mono">${c.count}</span></button>`,
    )
    .join("");
  const coloChips = s.topColos
    .map(
      (c) =>
        `<button type="button" class="rt-chip-btn" data-filter-colo="${escapeHtml(c.colo)}" aria-pressed="false">${escapeHtml(
          c.colo,
        )} <span class="mono">${c.count}</span></button>`,
    )
    .join("");

  const fleetHtml = s.topFamilies
    .map(
      (f) =>
        `<li><button type="button" class="rt-fleet-btn" data-filter-family="${escapeHtml(
          f.slug,
        )}" aria-pressed="false"><span>${escapeHtml(f.label)}</span><span class="mono">${f.count} · ${
          f.count > 0 ? Math.round((f.jsRan / f.count) * 100) : 0
        }% JS</span></button></li>`,
    )
    .join("");

  const buildParts: string[] = [];
  if (build?.commitUrl && build?.shortCommit) {
    buildParts.push(
      `build <a href="${escapeHtml(build.commitUrl)}"><code>${escapeHtml(build.shortCommit)}</code></a>`,
    );
  } else if (build?.versionId) {
    buildParts.push(`build <code>cf ${escapeHtml(build.versionId.slice(0, 8))}</code>`);
  }

  return `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Realtime Crawl Observatory · ua-tracer</title>
<meta name="description" content="Live realtime crawl observatory showing verified bots, AI fetchers, spoofers, JS execution depth, and edge telemetry on ua-tracer.">
<link rel="canonical" href="https://uatracer.com/realtime">
<link rel="alternate" type="application/atom+xml" title="ua-tracer Verified Bot Capability Changes" href="/changes.xml">
<link rel="alternate" type="application/atom+xml" title="ua-tracer Bot Drift Watchlist" href="/drift.xml">
<link rel="alternate" type="application/atom+xml" title="ua-tracer Bot Spoofing Alerts" href="/spoofing.xml">
<style>${REALTIME_STYLE}</style>
<script src="/static/realtime.js?v=${vParam}" defer></script>
</head>
<body>
<a class="rt-skip" href="#rt-main">Skip to live dashboard</a>
<header class="rt-header">
  <div class="rt-header-inner">
    <div class="rt-brand">
      <a class="rt-logo" href="/">ua-tracer</a>
      <span class="rt-route-pill">/realtime</span>
      <nav class="rt-nav" aria-label="Primary">
        <a href="/">Live /</a>
        <a href="/traces">Traces</a>
        <a href="/reports">Reports</a>
        <a href="/capabilities">Capabilities</a>
        <a href="/security">Security</a>
      </nav>
    </div>
    <div class="rt-controls">
      <div id="rt-status-pill" class="rt-status-pill">
        <span class="rt-pulse-dot" aria-hidden="true"></span>
        <svg class="rt-ring" viewBox="0 0 18 18" aria-hidden="true">
          <circle class="rt-ring-bg" cx="9" cy="9" r="7"></circle>
          <circle id="rt-ring-fg" class="rt-ring-fg" cx="9" cy="9" r="7"></circle>
        </svg>
        <span id="rt-live-text">Live · connecting…</span>
      </div>
      <button type="button" id="rt-pause-btn" class="rt-btn" aria-pressed="false" title="Pause or resume polling (Space)">Pause</button>
      <select id="rt-cadence" class="rt-select" aria-label="Refresh cadence">
        <option value="2000">2s</option>
        <option value="5000" selected>5s</option>
        <option value="10000">10s</option>
      </select>
      <button type="button" id="rt-sound-btn" class="rt-btn" aria-pressed="false" title="Toggle harmonic sonar sound (M)">Sound: Off</button>
      <button type="button" id="rt-theme-btn" class="rt-btn" aria-pressed="false" title="Switch dark/light theme (T)">Light</button>
      <a class="rt-btn" href="/links" title="Create unique link for social preview bots or agents">Test link</a>
      <a class="rt-btn-primary" href="/" target="_blank" rel="noopener">Mint test trace ↗</a>
    </div>
  </div>
</header>

<main id="rt-main" class="rt-main" tabindex="-1">
  <div id="rt-sr-live" class="sr-only" aria-live="polite"></div>
  <div class="rt-page-title">
    <div>
      <h1>Realtime Crawl Observatory</h1>
      <p class="rt-page-sub">Live stream of incoming user agents, IP/Web Bot Auth verification, subresource probe depth, and edge telemetry across the latest ${initial.windowLimit} loads (read-only — viewing this page never mints a trace).</p>
    </div>
    <a class="rt-btn" href="/api/realtime" target="_blank" rel="noopener">JSON API ↗</a>
  </div>

  <section class="rt-kpi-grid" aria-label="Live telemetry summary">
    <div class="rt-kpi">
      <span class="rt-kpi-label">Crawl rate</span>
      <span id="kpi-rate" class="rt-kpi-val">${s.crawlsPerMin} / min</span>
      <span id="kpi-rate-sub" class="rt-kpi-sub"><span>${s.crawlsLast1m} in 1m</span><span>${s.crawlsLast5m} in 5m</span></span>
    </div>
    <div class="rt-kpi">
      <span class="rt-kpi-label">JS execution</span>
      <span id="kpi-js" class="rt-kpi-val">${s.jsRanPct}%</span>
      <span id="kpi-js-sub" class="rt-kpi-sub"><span>${s.jsRanCount}/${s.sampleSize} ran JS</span><span>${s.deepRuntimeCount} deep</span></span>
      <div id="kpi-tier-bar" class="rt-tier-bar" aria-hidden="true">
        <span style="width:${pctOf(tierCounts.html)}%;background:var(--rt-muted)"></span>
        <span style="width:${pctOf(tierCounts.assets)}%;background:var(--rt-sky)"></span>
        <span style="width:${pctOf(tierCounts.js)}%;background:var(--rt-emerald)"></span>
        <span style="width:${pctOf(tierCounts.deep)}%;background:var(--rt-violet)"></span>
      </div>
    </div>
    <div class="rt-kpi">
      <span class="rt-kpi-label">Identity &amp; trust</span>
      <span id="kpi-trust" class="rt-kpi-val">${s.verifiedCount} verified</span>
      <span id="kpi-trust-sub" class="rt-kpi-sub"><span>${s.aiBotCount} AI</span><span>${s.spoofedCount} spoofed</span><span>${s.wbaVerifiedCount} WBA</span></span>
    </div>
    <div class="rt-kpi">
      <span class="rt-kpi-label">Edge &amp; protocol</span>
      <span id="kpi-edge" class="rt-kpi-val">${s.medianRttMs !== null ? `${s.medianRttMs} ms` : "—"}</span>
      <span id="kpi-edge-sub" class="rt-kpi-sub">${
        s.protocols.length
          ? s.protocols.map((p) => `<span>${escapeHtml(p.protocol)}: ${p.count}</span>`).join("")
          : "<span>No edge data</span>"
      }</span>
    </div>
    <div class="rt-kpi">
      <span class="rt-kpi-label">Recon &amp; policy</span>
      <span id="kpi-recon" class="rt-kpi-val">${initial.probes.length} / ${initial.securityProbes.length}</span>
      <span id="kpi-recon-sub" class="rt-kpi-sub"><span>well-known / 404 recon</span><span>${s.trapHitsCount} trap hits</span></span>
    </div>
  </section>

  <section class="rt-hero-grid" aria-label="Global edge radar and capability breakdown">
    <div class="rt-panel">
      <div class="rt-panel-head">
        <h2>Global Edge Radar</h2>
        <div class="rt-legend" aria-hidden="true">
          <span class="rt-legend-item"><span class="rt-swatch" style="background:var(--rt-emerald)"></span>Verified bot</span>
          <span class="rt-legend-item"><span class="rt-swatch" style="background:var(--rt-violet)"></span>AI bot</span>
          <span class="rt-legend-item"><span class="rt-swatch" style="background:var(--rt-crimson)"></span>Spoofed</span>
          <span class="rt-legend-item"><span class="rt-swatch" style="background:var(--rt-sky)"></span>Browser</span>
          <span class="rt-legend-item"><span class="rt-swatch" style="background:var(--rt-orange)"></span>Recon ping</span>
        </div>
      </div>
      <div class="rt-map-wrap">
        <canvas id="rt-map" role="img" aria-label="Global edge crawl radar map" aria-describedby="rt-map-desc"></canvas>
        <div id="rt-map-tip" class="rt-map-tip" hidden></div>
      </div>
      <p id="rt-map-desc" class="sr-only">Visualizes origin countries to Cloudflare edge PoPs for the latest ${s.sampleSize} crawls across ${s.topCountries.length} countries and ${s.topColos.length} edge locations.</p>
      <div id="rt-geo-chips" class="rt-geo-chips">${countryChips}${coloChips}</div>
    </div>

    <div class="rt-panel rt-side-stack">
      <div>
        <div class="rt-panel-head"><h2>Activity Pulse</h2><span id="rt-spark-span" class="mono" style="font-size:0.75rem;color:var(--rt-muted)">24 buckets</span></div>
        <div class="rt-spark-wrap"><canvas id="rt-sparkline" role="img" aria-label="Recent crawl activity sparkline"></canvas></div>
      </div>
      <div>
        <div class="rt-panel-head"><h2>Capability Funnel</h2></div>
        <div id="rt-funnel" class="rt-funnel">
          <div class="rt-funnel-row"><span>HTML only</span><div class="rt-funnel-track"><div class="rt-funnel-fill" style="width:${pctOf(tierCounts.html)}%;background:var(--rt-muted)"></div></div><span class="mono">${tierCounts.html}</span></div>
          <div class="rt-funnel-row"><span>Subresources</span><div class="rt-funnel-track"><div class="rt-funnel-fill" style="width:${pctOf(tierCounts.assets)}%;background:var(--rt-sky)"></div></div><span class="mono">${tierCounts.assets}</span></div>
          <div class="rt-funnel-row"><span>JS executed</span><div class="rt-funnel-track"><div class="rt-funnel-fill" style="width:${pctOf(tierCounts.js)}%;background:var(--rt-emerald)"></div></div><span class="mono">${tierCounts.js}</span></div>
          <div class="rt-funnel-row"><span>Deep runtime</span><div class="rt-funnel-track"><div class="rt-funnel-fill" style="width:${pctOf(tierCounts.deep)}%;background:var(--rt-violet)"></div></div><span class="mono">${tierCounts.deep}</span></div>
        </div>
      </div>
      <div>
        <div class="rt-panel-head"><h2>Active Bot Fleet</h2></div>
        <ul id="rt-fleet" class="rt-fleet-list">${fleetHtml}</ul>
      </div>
    </div>
  </section>

  <section class="rt-toolbar" aria-label="Filter stream">
    <div id="rt-filters" class="rt-filter-pills">
      <button type="button" class="rt-chip-btn" data-filter="all" aria-pressed="true">All</button>
      <button type="button" class="rt-chip-btn" data-filter="verified" aria-pressed="false">Verified</button>
      <button type="button" class="rt-chip-btn" data-filter="ai" aria-pressed="false">AI Bots</button>
      <button type="button" class="rt-chip-btn" data-filter="spoofed" aria-pressed="false">Spoofed</button>
      <button type="button" class="rt-chip-btn" data-filter="js" aria-pressed="false">JS Ran</button>
      <button type="button" class="rt-chip-btn" data-filter="deep" aria-pressed="false">Deep</button>
      <button type="button" class="rt-chip-btn" data-filter="browser" aria-pressed="false">Browsers</button>
      <button type="button" class="rt-chip-btn" data-filter="traps" aria-pressed="false">Traps</button>
      <button type="button" id="rt-clear-chip" class="rt-chip-btn" hidden>Clear filter &times;</button>
    </div>
    <input id="rt-search" class="rt-search" type="search" placeholder="Search UA, bot, ASN, PoP, kind… (/)" aria-label="Search live crawl stream">
  </section>

  <div class="rt-op-grid">
    <section class="rt-panel rt-stream-wrap" aria-label="Live crawl stream">
      <div class="rt-panel-head">
        <h2>Live Crawl Stream</h2>
        <span id="rt-stream-count" class="mono" style="font-size:0.78rem;color:var(--rt-muted)">${initial.traces.length} shown</span>
      </div>
      <div class="rt-stream-scroll">
        <ol id="rt-stream" class="rt-stream">${streamHtml}</ol>
      </div>
    </section>

    <aside class="rt-rail" aria-label="Live inspector and auxiliary feeds">
      <section class="rt-panel" aria-label="Live trace inspector">
        <div class="rt-panel-head">
          <h2>Live Trace Inspector</h2>
          <button type="button" id="rt-insp-close" class="rt-btn" hidden>Clear</button>
        </div>
        <div id="rt-inspector" class="rt-inspector-scroll">
          <p style="font-size:0.84rem;color:var(--rt-muted)">Click any crawl card (or radar arc) to stream its hit waterfall, timing deltas, evidence previews, and redacted headers live.</p>
        </div>
      </section>

      <section class="rt-panel" aria-label="Auxiliary live feeds">
        <div class="rt-tabs" role="tablist" aria-label="Feed tabs">
          <button type="button" class="rt-tab" role="tab" id="tab-events" aria-selected="true" aria-controls="panel-events">Event Log</button>
          <button type="button" class="rt-tab" role="tab" id="tab-probes" aria-selected="false" aria-controls="panel-probes">Well-Known (${initial.probes.length})</button>
          <button type="button" class="rt-tab" role="tab" id="tab-security" aria-selected="false" aria-controls="panel-security">Security Recon (${initial.securityProbes.length})</button>
        </div>
        <div id="panel-events" class="rt-aux-scroll" role="tabpanel" aria-labelledby="tab-events">
          <ul id="rt-event-log" class="rt-feed-list"><li class="rt-feed-item">Watching for incoming crawls and live sub-request updates…</li></ul>
        </div>
        <div id="panel-probes" class="rt-aux-scroll" role="tabpanel" aria-labelledby="tab-probes" hidden>
          <ul id="rt-probe-list" class="rt-feed-list">${probeHtml}</ul>
        </div>
        <div id="panel-security" class="rt-aux-scroll" role="tabpanel" aria-labelledby="tab-security" hidden>
          <ul id="rt-sec-list" class="rt-feed-list">${secHtml}</ul>
        </div>
      </section>
    </aside>
  </div>
</main>

<footer class="rt-footer">
  <div>ua-tracer &middot; <a href="/">live</a> &middot; <a href="/traces">traces</a> &middot; <a href="/reports">reports</a> &middot; <a href="/capabilities">capabilities</a> &middot; <a href="/changes">changes</a> &middot; <a href="/links">test links</a> &middot; <a href="/about">about</a></div>
  <div>Shortcuts: <code>Space</code> pause &middot; <code>/</code> search &middot; <code>M</code> sound &middot; <code>T</code> theme &middot; <code>Esc</code> clear${
    buildParts.length ? ` &middot; ${buildParts.join(" · ")}` : ""
  }</div>
</footer>
</body>
</html>`;
}

// First-party CSP-compliant client script served at `/static/realtime.js`.
// Uses pure DOM construction (textContent/createElement), DPR canvas rendering, and Web Audio sonar.
// NOTE: Reserved header names come strictly via injected `EVIDENCE_KEYS` from `storage.ts`.
export const REALTIME_CLIENT_JS = `// ua-tracer realtime observatory client
(function () {
  var EVIDENCE = ${JSON.stringify(EVIDENCE_KEYS)};

  var COUNTRY_COORDS = {
    US:[-98.5,39.8],CA:[-106.3,56.1],MX:[-102.5,23.6],BR:[-51.9,-14.2],AR:[-63.6,-38.4],
    CL:[-71.5,-35.7],CO:[-74.3,4.6],PE:[-75.0,-9.2],VE:[-66.6,6.4],EC:[-78.2,-1.8],
    GB:[-2.4,54.0],IE:[-8.2,53.4],FR:[2.2,46.2],DE:[10.4,51.2],NL:[5.3,52.1],
    BE:[4.5,50.5],ES:[-3.7,40.5],PT:[-8.2,39.4],IT:[12.6,41.9],CH:[8.2,46.8],
    AT:[14.5,47.5],PL:[19.1,51.9],CZ:[15.5,49.8],SE:[18.6,60.1],NO:[8.5,60.5],
    DK:[9.5,56.3],FI:[25.7,61.9],EE:[25.0,58.6],LV:[24.6,56.9],LT:[23.9,55.2],
    UA:[31.2,48.4],RO:[25.0,45.9],BG:[25.5,42.7],GR:[21.8,39.1],TR:[35.2,39.0],
    RU:[60.0,58.0],IL:[34.8,31.0],AE:[54.0,24.0],SA:[45.1,23.9],QA:[51.2,25.3],
    EG:[30.8,26.8],MA:[-7.1,31.8],NG:[8.7,9.1],KE:[37.9,-0.0],ZA:[22.9,-30.6],
    IN:[78.9,20.6],PK:[69.3,30.4],BD:[90.4,23.7],LK:[80.8,7.9],TH:[100.9,15.9],
    VN:[108.3,14.1],MY:[101.9,4.2],SG:[103.8,1.35],ID:[113.9,-0.8],PH:[121.8,12.9],
    CN:[104.2,35.9],HK:[114.2,22.3],TW:[121.0,23.7],KR:[127.8,35.9],JP:[138.3,36.2],
    AU:[133.8,-25.3],NZ:[174.9,-40.9],LU:[6.1,49.8],IS:[-19.0,65.0],HR:[15.2,45.1],
    HU:[19.5,47.2],SK:[19.7,48.7],RS:[21.0,44.0],SI:[14.9,46.1],KZ:[66.9,48.0]
  };

  var COLO_COORDS = {
    IAD:[-77.45,38.95],EWR:[-74.17,40.69],JFK:[-73.78,40.64],BOS:[-71.0,42.36],
    ORD:[-87.9,41.98],ATL:[-84.42,33.64],MIA:[-80.29,25.79],DFW:[-97.04,32.9],
    IAH:[-95.34,29.99],DEN:[-104.67,39.86],PHX:[-112.01,33.43],LAX:[-118.4,33.94],
    SJC:[-121.92,37.36],SFO:[-122.38,37.62],SEA:[-122.31,47.45],YYZ:[-79.63,43.68],
    YUL:[-73.74,45.47],YVR:[-123.18,49.19],MEX:[-99.07,19.44],GRU:[-46.47,-23.43],
    EZE:[-58.54,-34.82],SCL:[-70.79,-33.39],BOG:[-74.15,4.7],LIM:[-77.11,-12.02],
    LHR:[-0.45,51.47],DUB:[-6.27,53.42],AMS:[4.76,52.31],FRA:[8.57,50.03],
    CDG:[2.55,49.01],MRS:[5.21,43.44],MAD:[-3.57,40.47],LIS:[-9.14,38.77],
    MXP:[8.72,45.63],FCO:[12.24,41.8],ZRH:[8.55,47.46],VIE:[16.57,48.11],
    PRG:[14.26,50.1],WAW:[20.97,52.17],BER:[13.5,52.37],HAM:[9.99,53.63],
    MUC:[11.79,48.35],CPH:[12.65,55.62],ARN:[17.92,59.65],OSL:[11.1,60.19],
    HEL:[24.96,60.32],ATH:[23.94,37.94],IST:[28.75,41.26],OTP:[26.08,44.57],
    SOF:[23.41,42.7],DXB:[55.36,25.25],DOH:[51.61,25.27],TLV:[34.89,32.01],
    JNB:[28.25,-26.14],CPT:[18.6,-33.97],BOM:[72.87,19.09],DEL:[77.1,28.56],
    MAA:[80.18,12.99],BLR:[77.71,13.2],SIN:[103.99,1.36],KUL:[101.71,2.75],
    BKK:[100.75,13.69],CGK:[106.66,-6.13],MNL:[121.02,14.51],HKG:[113.91,22.31],
    TPE:[121.23,25.08],ICN:[126.44,37.46],NRT:[140.39,35.77],HND:[139.78,35.55],
    KIX:[135.23,34.43],SYD:[151.18,-33.95],MEL:[144.84,-37.67],AKL:[174.79,-37.01]
  };

  var LAND_POLYS = [
    [[-168,65],[-162,70],[-140,70],[-125,71],[-100,72],[-82,66],[-78,52],[-64,60],[-56,52],[-67,45],[-74,40],[-81,31],[-81,25],[-83,29],[-90,29],[-97,26],[-96,19],[-88,21],[-84,11],[-79,9],[-85,11],[-93,15],[-105,20],[-112,28],[-117,32],[-124,42],[-125,49],[-137,58],[-152,60],[-164,55],[-168,65]],
    [[-52,78],[-30,82],[-18,76],[-24,70],[-44,60],[-53,68],[-52,78]],
    [[-79,9],[-74,11],[-62,10],[-50,1],[-35,-6],[-39,-18],[-48,-28],[-58,-38],[-66,-44],[-68,-54],[-74,-52],[-73,-40],[-71,-30],[-70,-18],[-78,-12],[-81,-5],[-79,2],[-79,9]],
    [[-6,50],[-5,55],[-2,58],[0,53],[1,51],[-6,50]],
    [[-10,52],[-10,54],[-6,55],[-6,52],[-10,52]],
    [[-9,37],[-9,43],[-2,43],[3,43],[5,45],[9,44],[14,40],[16,38],[18,40],[14,45],[20,40],[23,37],[26,41],[35,36],[35,31],[32,31],[34,37],[29,41],[28,45],[38,46],[42,41],[36,36],[48,30],[57,26],[59,22],[52,16],[44,12],[40,21],[34,28],[36,36],[45,38],[54,42],[67,38],[68,24],[73,19],[78,8],[82,16],[90,22],[97,16],[104,2],[105,10],[109,14],[108,21],[114,22],[121,25],[122,31],[120,38],[125,39],[128,35],[131,43],[141,51],[141,60],[160,60],[175,66],[168,70],[135,71],[104,77],[82,73],[68,70],[45,67],[31,70],[18,69],[5,61],[11,58],[13,55],[19,54],[23,58],[28,60],[21,64],[14,55],[8,57],[7,53],[2,51],[-2,48],[-2,43],[-9,37]],
    [[-17,15],[-13,28],[-6,36],[10,37],[11,33],[25,31],[32,31],[34,27],[41,15],[51,12],[48,4],[41,-3],[40,-15],[35,-24],[28,-33],[18,-34],[14,-22],[12,-12],[9,4],[2,6],[-8,5],[-17,15]],
    [[44,-25],[47,-25],[50,-14],[47,-13],[44,-25]],
    [[130,31],[136,34],[141,38],[145,44],[140,42],[136,37],[131,34],[130,31]],
    [[114,-22],[124,-16],[136,-12],[143,-11],[146,-19],[153,-26],[150,-37],[141,-38],[132,-32],[121,-34],[115,-34],[114,-22]],
    [[167,-46],[172,-44],[178,-37],[174,-35],[172,-41],[167,-46]],
    [[96,5],[105,-6],[114,-7],[108,0],[96,5]],
    [[109,1],[118,6],[116,-3],[110,-3],[109,1]]
  ];

  var GROUP_COLORS = {
    "verified-bot": "#10b981",
    "ai-bot": "#a855f7",
    "spoofed": "#ef4444",
    "browser": "#38bdf8",
    "cli": "#f59e0b",
    "other": "#f59e0b"
  };

  var state = {
    snapshot: null,
    paused: false,
    intervalMs: 5000,
    nextPollAt: 0,
    pollTimer: null,
    sound: false,
    theme: "dark",
    filter: "all",
    search: "",
    countryFilter: "",
    coloFilter: "",
    familyFilter: "",
    selectedId: null,
    inspectTimer: null,
    activeTab: "events",
    seenTraces: new Map(),
    seenProbes: new Set(),
    seenSec: new Map(),
    events: [],
    deltas: new Map(),
    animations: [],
    mapNodes: [],
    hoverNode: null,
    lastChimeAt: 0,
    audioCtx: null,
    reducedMotion: window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches
  };

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function flagOf(cc) {
    if (!cc || !/^[A-Za-z]{2}$/.test(cc)) return "";
    var u = cc.toUpperCase();
    return String.fromCodePoint(u.charCodeAt(0) + 127397, u.charCodeAt(1) + 127397);
  }

  function relAge(ts, now) {
    var diff = Math.max(0, now - ts);
    if (diff < 1500) return "just now";
    if (diff < 60000) return Math.floor(diff / 1000) + "s ago";
    var m = Math.floor(diff / 60000);
    if (m < 60) return m + "m ago";
    return Math.floor(m / 60) + "h " + (m % 60) + "m ago";
  }

  function announce(msg) {
    var sr = document.getElementById("rt-sr-live");
    if (sr) sr.textContent = msg;
  }

  function playSonar(kind) {
    if (!state.sound) return;
    var now = Date.now();
    if (now - state.lastChimeAt < 350) return;
    state.lastChimeAt = now;
    try {
      var AC = window.AudioContext || window.webkitAudioContext;
      if (!AC) return;
      if (!state.audioCtx) state.audioCtx = new AC();
      if (state.audioCtx.state === "suspended") state.audioCtx.resume();
      var ctx = state.audioCtx;
      var t = ctx.currentTime;
      var osc = ctx.createOscillator();
      var gain = ctx.createGain();
      osc.type = kind === "sec" ? "triangle" : "sine";
      var freq = kind === "js" ? 659 : kind === "spoof" ? 294 : kind === "sec" ? 220 : 440;
      osc.frequency.setValueAtTime(freq, t);
      if (kind === "js") osc.frequency.exponentialRampToValueAtTime(880, t + 0.14);
      gain.gain.setValueAtTime(0.0001, t);
      gain.gain.exponentialRampToValueAtTime(0.035, t + 0.015);
      gain.gain.exponentialRampToValueAtTime(0.0001, t + 0.22);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(t);
      osc.stop(t + 0.24);
    } catch (_e) {}
  }

  function hashOffset(id, scale) {
    var h = 2166136261;
    for (var i = 0; i < id.length; i++) {
      h ^= id.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    var a = ((h >>> 0) % 1000) / 1000 - 0.5;
    var b = (((h >>> 10) >>> 0) % 1000) / 1000 - 0.5;
    return [a * scale, b * scale];
  }

  function proj(lon, lat, w, h) {
    var x = ((lon + 168) / 348) * w;
    var y = ((76 - lat) / 132) * h;
    return [x, y];
  }

  function groupColor(group) {
    return GROUP_COLORS[group] || "#93a1b8";
  }

  function spawnArc(trace, isBurst) {
    var hasCountry = trace.country && COUNTRY_COORDS[trace.country];
    var hasColo = trace.colo && COLO_COORDS[trace.colo];
    var start = hasCountry ? COUNTRY_COORDS[trace.country] : [0, 14];
    var end = hasColo ? COLO_COORDS[trace.colo] : hasCountry ? COUNTRY_COORDS[trace.country] : [0, 14];
    var jitter = hashOffset(trace.id, 4.5);
    var p0 = [start[0] + jitter[0], start[1] + jitter[1]];
    state.animations.push({
      kind: isBurst ? "burst" : "arc",
      trace: trace,
      from: p0,
      to: end,
      color: groupColor(trace.group),
      startAt: performance.now(),
      dur: isBurst ? 1300 : 1900
    });
    if (state.animations.length > 60) state.animations.shift();
  }

  function spawnSecPing(sp) {
    var pos = sp.country && COUNTRY_COORDS[sp.country] ? COUNTRY_COORDS[sp.country] : [0, 14];
    var j = hashOffset(sp.id, 5);
    state.animations.push({
      kind: "sec",
      sec: sp,
      from: [pos[0] + j[0], pos[1] + j[1]],
      to: [pos[0] + j[0], pos[1] + j[1]],
      color: "#f97316",
      startAt: performance.now(),
      dur: 2100
    });
  }

  function renderMapFrame() {
    var canvas = document.getElementById("rt-map");
    if (!canvas) return;
    var rect = canvas.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    var cw = Math.round(rect.width * dpr);
    var ch = Math.round(rect.height * dpr);
    if (canvas.width !== cw || canvas.height !== ch) {
      canvas.width = cw;
      canvas.height = ch;
    }
    var ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    var w = rect.width;
    var h = rect.height;
    ctx.clearRect(0, 0, w, h);

    var light = state.theme === "light";
    var gridStroke = light ? "rgba(20,20,19,0.06)" : "rgba(148,163,184,0.08)";
    var landFill = light ? "#e3dfd2" : "#172234";
    var landStroke = light ? "#c8c2b0" : "#263650";

    // Graticule
    ctx.strokeStyle = gridStroke;
    ctx.lineWidth = 1;
    for (var lon = -150; lon <= 150; lon += 30) {
      var gx = proj(lon, 0, w, h)[0];
      ctx.beginPath();
      ctx.moveTo(gx, 0);
      ctx.lineTo(gx, h);
      ctx.stroke();
    }
    for (var lat = -30; lat <= 60; lat += 30) {
      var gy = proj(0, lat, w, h)[1];
      ctx.beginPath();
      ctx.moveTo(0, gy);
      ctx.lineTo(w, gy);
      ctx.stroke();
    }

    // Continents
    ctx.fillStyle = landFill;
    ctx.strokeStyle = landStroke;
    ctx.lineWidth = 1;
    for (var pi = 0; pi < LAND_POLYS.length; pi++) {
      var poly = LAND_POLYS[pi];
      ctx.beginPath();
      for (var pj = 0; pj < poly.length; pj++) {
        var pt = proj(poly[pj][0], poly[pj][1], w, h);
        if (pj === 0) ctx.moveTo(pt[0], pt[1]);
        else ctx.lineTo(pt[0], pt[1]);
      }
      ctx.closePath();
      ctx.fill();
      ctx.stroke();
    }

    var traces = state.snapshot ? state.snapshot.traces : [];
    state.mapNodes = [];
    var nowMs = Date.now();
    var anyGeo = false;

    for (var ti = 0; ti < traces.length; ti++) {
      var t = traces[ti];
      var hasC = t.country && COUNTRY_COORDS[t.country];
      var hasPoP = t.colo && COLO_COORDS[t.colo];
      if (hasC || hasPoP) anyGeo = true;
      var coord = hasPoP ? COLO_COORDS[t.colo] : hasC ? COUNTRY_COORDS[t.country] : [0, 14];
      var j = hashOffset(t.id, hasPoP ? 1.8 : 4.0);
      var xy = proj(coord[0] + j[0], coord[1] + j[1], w, h);
      var color = groupColor(t.group);
      var fade = Math.max(0.28, 1 - ti / Math.max(traces.length, 1) * 0.72);

      if (hasC && hasPoP) {
        var src = COUNTRY_COORDS[t.country];
        var sxy = proj(src[0], src[1], w, h);
        ctx.strokeStyle = color;
        ctx.globalAlpha = 0.18 * fade;
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(sxy[0], sxy[1]);
        var mx = (sxy[0] + xy[0]) / 2;
        var my = (sxy[1] + xy[1]) / 2 - Math.min(36, Math.abs(xy[0] - sxy[0]) * 0.18 + 10);
        ctx.quadraticCurveTo(mx, my, xy[0], xy[1]);
        ctx.stroke();
      }

      ctx.globalAlpha = fade;
      ctx.fillStyle = color;
      ctx.beginPath();
      ctx.arc(xy[0], xy[1], t.jsRan ? 4 : 3, 0, Math.PI * 2);
      ctx.fill();
      state.mapNodes.push({ x: xy[0], y: xy[1], trace: t });
    }
    ctx.globalAlpha = 1;

    if (traces.length > 0 && !anyGeo) {
      var hub = proj(0, 14, w, h);
      ctx.strokeStyle = "#38bdf8";
      ctx.globalAlpha = 0.45;
      ctx.beginPath();
      ctx.arc(hub[0], hub[1], 14, 0, Math.PI * 2);
      ctx.stroke();
      ctx.globalAlpha = 1;
      ctx.fillStyle = light ? "#5a574f" : "#93a1b8";
      ctx.font = "11px sans-serif";
      ctx.fillText("Local edge node (" + traces.length + " traces)", hub[0] + 18, hub[1] + 4);
    }

    var pNow = performance.now();
    var alive = [];
    for (var ai = 0; ai < state.animations.length; ai++) {
      var a = state.animations[ai];
      var p = (pNow - a.startAt) / a.dur;
      if (p >= 1) continue;
      alive.push(a);
      if (state.reducedMotion) continue;

      var fromXy = proj(a.from[0], a.from[1], w, h);
      var toXy = proj(a.to[0], a.to[1], w, h);
      ctx.save();
      if (a.kind === "sec") {
        var r = 4 + p * 18;
        ctx.strokeStyle = a.color;
        ctx.globalAlpha = 1 - p;
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.moveTo(toXy[0], toXy[1] - r * 0.45);
        ctx.lineTo(toXy[0] + r * 0.45, toXy[1]);
        ctx.lineTo(toXy[0], toXy[1] + r * 0.45);
        ctx.lineTo(toXy[0] - r * 0.45, toXy[1]);
        ctx.closePath();
        ctx.stroke();
      } else if (a.kind === "burst") {
        var br = 4 + p * 22;
        ctx.strokeStyle = a.color;
        ctx.globalAlpha = (1 - p) * 0.9;
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.arc(toXy[0], toXy[1], br, 0, Math.PI * 2);
        ctx.stroke();
      } else {
        var cx = (fromXy[0] + toXy[0]) / 2;
        var cy = (fromXy[1] + toXy[1]) / 2 - Math.min(48, Math.abs(toXy[0] - fromXy[0]) * 0.22 + 14);
        var u = Math.min(1, p * 1.4);
        var qx = (1 - u) * (1 - u) * fromXy[0] + 2 * (1 - u) * u * cx + u * u * toXy[0];
        var qy = (1 - u) * (1 - u) * fromXy[1] + 2 * (1 - u) * u * cy + u * u * toXy[1];
        ctx.strokeStyle = a.color;
        ctx.globalAlpha = (1 - p) * 0.75;
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.moveTo(fromXy[0], fromXy[1]);
        ctx.quadraticCurveTo(cx, cy, toXy[0], toXy[1]);
        ctx.stroke();

        ctx.globalAlpha = 1 - p * 0.5;
        ctx.fillStyle = a.color;
        ctx.beginPath();
        ctx.arc(qx, qy, 4.2, 0, Math.PI * 2);
        ctx.fill();

        if (p > 0.35) {
          var rp = (p - 0.35) / 0.65;
          ctx.strokeStyle = a.color;
          ctx.globalAlpha = 1 - rp;
          ctx.lineWidth = 1.6;
          ctx.beginPath();
          ctx.arc(toXy[0], toXy[1], 4 + rp * 18, 0, Math.PI * 2);
          ctx.stroke();
        }
        if (a.trace && p < 0.85) {
          ctx.globalAlpha = 1 - p;
          ctx.fillStyle = light ? "#141413" : "#eef2f8";
          ctx.font = "600 11px sans-serif";
          ctx.fillText(a.trace.headline.slice(0, 22), toXy[0] + 8, toXy[1] - 6);
        }
      }
      ctx.restore();
    }
    state.animations = alive;

    if (!state.reducedMotion && state.animations.length > 0) {
      requestAnimationFrame(renderMapFrame);
    }
    void nowMs;
  }

  function renderSparkline() {
    var canvas = document.getElementById("rt-sparkline");
    if (!canvas || !state.snapshot) return;
    var rect = canvas.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
    var ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    var w = rect.width;
    var h = rect.height;
    ctx.clearRect(0, 0, w, h);

    var traces = state.snapshot.traces;
    if (!traces.length) return;
    var now = state.snapshot.serverTs || Date.now();
    var minTs = traces[traces.length - 1].ts;
    var span = Math.max(60000, now - minTs);
    var buckets = 24;
    var counts = [];
    for (var i = 0; i < buckets; i++) counts.push({ "verified-bot": 0, "ai-bot": 0, spoofed: 0, browser: 0, cli: 0, other: 0, total: 0 });
    for (var j = 0; j < traces.length; j++) {
      var t = traces[j];
      var idx = Math.min(buckets - 1, Math.max(0, Math.floor(((t.ts - minTs) / span) * buckets)));
      counts[idx][t.group] = (counts[idx][t.group] || 0) + 1;
      counts[idx].total += 1;
    }
    var maxBar = 1;
    for (var k = 0; k < buckets; k++) if (counts[k].total > maxBar) maxBar = counts[k].total;
    var gap = 2;
    var bw = Math.max(3, (w - gap * (buckets + 1)) / buckets);
    var order = ["verified-bot", "ai-bot", "browser", "cli", "other", "spoofed"];
    for (var b = 0; b < buckets; b++) {
      var x = gap + b * (bw + gap);
      var y = h - 4;
      for (var oi = 0; oi < order.length; oi++) {
        var g = order[oi];
        var val = counts[b][g] || 0;
        if (!val) continue;
        var bh = Math.max(2, (val / maxBar) * (h - 10));
        y -= bh;
        ctx.fillStyle = groupColor(g);
        ctx.fillRect(x, y, bw, bh);
      }
    }
    var spanEl = document.getElementById("rt-spark-span");
    if (spanEl) {
      var mins = Math.max(1, Math.round(span / 60000));
      spanEl.textContent = mins < 60 ? mins + "m window" : Math.round(mins / 60) + "h window";
    }
  }

  function matchesFilters(t) {
    if (state.filter === "verified" && t.verifiedStatus !== "verified" && !t.wbaVerified) return false;
    if (state.filter === "ai" && t.group !== "ai-bot") return false;
    if (state.filter === "spoofed" && t.verifiedStatus !== "unverified") return false;
    if (state.filter === "js" && !t.jsRan) return false;
    if (state.filter === "deep" && t.tier !== "deep") return false;
    if (state.filter === "browser" && t.group !== "browser") return false;
    if (state.filter === "traps") {
      var hasTrap = t.kinds.indexOf("robots-disallowed") !== -1 || t.kinds.indexOf("css-never") !== -1 ||
        t.anomalyFlags.indexOf("robots-disallowed-fetched") !== -1 || t.anomalyFlags.indexOf("css-media-trap-fetched") !== -1;
      if (!hasTrap) return false;
    }
    if (state.countryFilter && t.country !== state.countryFilter) return false;
    if (state.coloFilter && t.colo !== state.coloFilter) return false;
    if (state.familyFilter && t.familySlug !== state.familyFilter) return false;
    if (state.search) {
      var q = state.search.toLowerCase();
      var hay = [t.ua, t.headline, t.familyLabel, t.botName || "", t.asOrg || "", t.asn ? "as" + t.asn : "", t.country || "", t.colo || "", t.kinds.join(" ")].join(" ").toLowerCase();
      if (hay.indexOf(q) === -1) return false;
    }
    return true;
  }

  function buildCard(t, now, entering) {
    var li = el("li", "rt-card" + (entering ? " is-entering" : "") + (state.selectedId === t.id ? " is-selected" : ""));
    li.setAttribute("tabindex", "0");
    li.setAttribute("data-trace-id", t.id);
    li.setAttribute("data-group", t.group);
    li.setAttribute("data-tier", t.tier);

    var top = el("div", "rt-card-top");
    var head = el("div", "rt-card-head");
    head.appendChild(el("span", "", t.headline));
    if (t.verifiedStatus === "verified") head.appendChild(el("span", "rt-pill verified", "✓ " + (t.botName || "verified")));
    else if (t.verifiedStatus === "unverified") head.appendChild(el("span", "rt-pill unverified", "⚠ fake " + (t.botName || "bot") + "?"));
    else if (t.verifiedStatus === "unverifiable") head.appendChild(el("span", "rt-pill", "? " + (t.botName || "unverifiable")));
    if (t.wbaVerified) head.appendChild(el("span", "rt-pill verified", "WBA ✓"));
    if (t.group === "ai-bot") head.appendChild(el("span", "rt-pill ai", "AI"));
    if (t.kinds.indexOf("robots-disallowed") !== -1 || t.anomalyFlags.indexOf("robots-disallowed-fetched") !== -1) {
      head.appendChild(el("span", "rt-pill trap", "robots trap"));
    }

    var delta = state.deltas.get(t.id);
    if (delta && Date.now() - delta.at < 6000) {
      head.appendChild(el("span", "rt-pill delta", "+" + delta.diff + " hits"));
    }

    var ageWrap = el("span", "rt-card-age mono");
    var tm = el("time", "rt-age", relAge(t.ts, now));
    tm.setAttribute("datetime", new Date(t.ts).toISOString());
    tm.setAttribute("data-ts", String(t.ts));
    ageWrap.appendChild(tm);
    top.appendChild(head);
    top.appendChild(ageWrap);
    li.appendChild(top);

    var meta = el("div", "rt-card-meta");
    var geoParts = [];
    if (t.country) geoParts.push((flagOf(t.country) ? flagOf(t.country) + " " : "") + t.country);
    if (t.colo) geoParts.push("→ " + t.colo);
    if (geoParts.length) meta.appendChild(el("span", "", geoParts.join(" ")));
    var netParts = [];
    if (t.asn) netParts.push("AS" + t.asn + (t.asOrg ? " " + t.asOrg.slice(0, 28) : ""));
    if (t.httpProtocol) netParts.push(t.httpProtocol);
    if (t.rttMs !== null) netParts.push(t.rttMs + "ms");
    if (netParts.length) meta.appendChild(el("span", "", netParts.join(" · ")));
    li.appendChild(meta);

    var pipe = el("div", "rt-card-pipe");
    var stages = el("div", "rt-stages");
    var stageDefs = [
      ["HTML", true],
      ["Assets", t.tier === "assets" || t.tier === "js" || t.tier === "deep"],
      ["JS", t.tier === "js" || t.tier === "deep"],
      ["Deep", t.tier === "deep"]
    ];
    for (var si = 0; si < stageDefs.length; si++) {
      stages.appendChild(el("span", "rt-stage" + (stageDefs[si][1] ? " is-on" : ""), stageDefs[si][0]));
    }
    var rightStat = el("div", "mono");
    rightStat.style.fontSize = "0.78rem";
    var strong = el("strong", "", String(t.assetCount));
    rightStat.appendChild(strong);
    rightStat.appendChild(document.createTextNode(" assets · "));
    var link = el("a", "rt-trace-link", "trace ↗");
    link.setAttribute("href", "/trace/" + encodeURIComponent(t.id));
    rightStat.appendChild(link);
    pipe.appendChild(stages);
    pipe.appendChild(rightStat);
    li.appendChild(pipe);

    var subKinds = t.kinds.filter(function (k) { return k !== "homepage"; });
    if (subKinds.length) {
      var kindsEl = el("div", "rt-kinds");
      var shown = subKinds.slice(0, 6);
      for (var ki = 0; ki < shown.length; ki++) {
        kindsEl.appendChild(el("span", "rt-pill" + (shown[ki] === "js-ran" ? " js" : ""), shown[ki]));
      }
      if (subKinds.length > 6) kindsEl.appendChild(el("span", "rt-pill", "+" + (subKinds.length - 6) + " more"));
      li.appendChild(kindsEl);
    }

    var uaRaw = el("div", "rt-ua-raw mono", t.ua || "(no user-agent)");
    uaRaw.setAttribute("title", t.ua || "");
    li.appendChild(uaRaw);
    return li;
  }

  function renderStream() {
    var list = document.getElementById("rt-stream");
    if (!list || !state.snapshot) return;
    var traces = state.snapshot.traces.filter(matchesFilters);
    var now = Date.now();
    list.textContent = "";
    if (!traces.length) {
      list.appendChild(el("li", "rt-feed-item", "No crawls match the current filters."));
    } else {
      for (var i = 0; i < traces.length; i++) {
        var delta = state.deltas.get(traces[i].id);
        var entering = Boolean(delta && delta.isNew && now - delta.at < 3000);
        list.appendChild(buildCard(traces[i], now, entering));
      }
    }
    var countEl = document.getElementById("rt-stream-count");
    if (countEl) countEl.textContent = traces.length + " of " + state.snapshot.traces.length + " shown";
  }

  function renderKpisAndSide() {
    var snap = state.snapshot;
    if (!snap) return;
    var s = snap.summary;
    var setText = function (id, txt) { var n = document.getElementById(id); if (n) n.textContent = txt; };
    setText("kpi-rate", s.crawlsPerMin + " / min");
    var rateSub = document.getElementById("kpi-rate-sub");
    if (rateSub) {
      rateSub.textContent = "";
      rateSub.appendChild(el("span", "", s.crawlsLast1m + " in 1m"));
      rateSub.appendChild(el("span", "", s.crawlsLast5m + " in 5m"));
    }
    setText("kpi-js", s.jsRanPct + "%");
    var jsSub = document.getElementById("kpi-js-sub");
    if (jsSub) {
      jsSub.textContent = "";
      jsSub.appendChild(el("span", "", s.jsRanCount + "/" + s.sampleSize + " ran JS"));
      jsSub.appendChild(el("span", "", s.deepRuntimeCount + " deep"));
    }

    var tiers = { html: 0, assets: 0, js: 0, deep: 0 };
    for (var i = 0; i < snap.traces.length; i++) tiers[snap.traces[i].tier] += 1;
    var total = Math.max(snap.traces.length, 1);
    var bar = document.getElementById("kpi-tier-bar");
    if (bar && bar.children.length === 4) {
      bar.children[0].style.width = Math.round((tiers.html / total) * 100) + "%";
      bar.children[1].style.width = Math.round((tiers.assets / total) * 100) + "%";
      bar.children[2].style.width = Math.round((tiers.js / total) * 100) + "%";
      bar.children[3].style.width = Math.round((tiers.deep / total) * 100) + "%";
    }

    setText("kpi-trust", s.verifiedCount + " verified");
    var trustSub = document.getElementById("kpi-trust-sub");
    if (trustSub) {
      trustSub.textContent = "";
      trustSub.appendChild(el("span", "", s.aiBotCount + " AI"));
      trustSub.appendChild(el("span", "", s.spoofedCount + " spoofed"));
      trustSub.appendChild(el("span", "", s.wbaVerifiedCount + " WBA"));
    }

    setText("kpi-edge", s.medianRttMs !== null ? s.medianRttMs + " ms" : "—");
    var edgeSub = document.getElementById("kpi-edge-sub");
    if (edgeSub) {
      edgeSub.textContent = "";
      if (s.protocols.length) {
        for (var pi = 0; pi < s.protocols.length; pi++) {
          edgeSub.appendChild(el("span", "", s.protocols[pi].protocol + ": " + s.protocols[pi].count));
        }
      } else {
        edgeSub.appendChild(el("span", "", "No edge data"));
      }
    }

    setText("kpi-recon", snap.probes.length + " / " + snap.securityProbes.length);
    var reconSub = document.getElementById("kpi-recon-sub");
    if (reconSub) {
      reconSub.textContent = "";
      reconSub.appendChild(el("span", "", "well-known / 404 recon"));
      reconSub.appendChild(el("span", "", s.trapHitsCount + " trap hits"));
    }

    // Funnel
    var funnel = document.getElementById("rt-funnel");
    if (funnel) {
      funnel.textContent = "";
      var fDefs = [
        ["HTML only", tiers.html, "var(--rt-muted)"],
        ["Subresources", tiers.assets, "var(--rt-sky)"],
        ["JS executed", tiers.js, "var(--rt-emerald)"],
        ["Deep runtime", tiers.deep, "var(--rt-violet)"]
      ];
      for (var fi = 0; fi < fDefs.length; fi++) {
        var row = el("div", "rt-funnel-row");
        row.appendChild(el("span", "", fDefs[fi][0]));
        var trk = el("div", "rt-funnel-track");
        var fl = el("div", "rt-funnel-fill");
        fl.style.width = Math.round((fDefs[fi][1] / total) * 100) + "%";
        fl.style.background = fDefs[fi][2];
        trk.appendChild(fl);
        row.appendChild(trk);
        row.appendChild(el("span", "mono", String(fDefs[fi][1])));
        funnel.appendChild(row);
      }
    }

    // Geo chips
    var chips = document.getElementById("rt-geo-chips");
    if (chips) {
      chips.textContent = "";
      for (var ci = 0; ci < s.topCountries.length; ci++) {
        var c = s.topCountries[ci];
        var cb = el("button", "rt-chip-btn");
        cb.type = "button";
        cb.setAttribute("data-filter-country", c.country);
        cb.setAttribute("aria-pressed", state.countryFilter === c.country ? "true" : "false");
        cb.appendChild(document.createTextNode((flagOf(c.country) ? flagOf(c.country) + " " : "") + c.country + " "));
        cb.appendChild(el("span", "mono", String(c.count)));
        chips.appendChild(cb);
      }
      for (var li = 0; li < s.topColos.length; li++) {
        var co = s.topColos[li];
        var lb = el("button", "rt-chip-btn");
        lb.type = "button";
        lb.setAttribute("data-filter-colo", co.colo);
        lb.setAttribute("aria-pressed", state.coloFilter === co.colo ? "true" : "false");
        lb.appendChild(document.createTextNode(co.colo + " "));
        lb.appendChild(el("span", "mono", String(co.count)));
        chips.appendChild(lb);
      }
    }

    // Fleet
    var fleet = document.getElementById("rt-fleet");
    if (fleet) {
      fleet.textContent = "";
      for (var fli = 0; fli < s.topFamilies.length; fli++) {
        var fm = s.topFamilies[fli];
        var fLi = el("li");
        var fb = el("button", "rt-fleet-btn");
        fb.type = "button";
        fb.setAttribute("data-filter-family", fm.slug);
        fb.setAttribute("aria-pressed", state.familyFilter === fm.slug ? "true" : "false");
        fb.appendChild(el("span", "", fm.label));
        var rate = fm.count > 0 ? Math.round((fm.jsRan / fm.count) * 100) : 0;
        fb.appendChild(el("span", "mono", fm.count + " · " + rate + "% JS"));
        fLi.appendChild(fb);
        fleet.appendChild(fLi);
      }
    }

    // Aux probes & security lists
    var tabProbes = document.getElementById("tab-probes");
    if (tabProbes) tabProbes.textContent = "Well-Known (" + snap.probes.length + ")";
    var tabSec = document.getElementById("tab-security");
    if (tabSec) tabSec.textContent = "Security Recon (" + snap.securityProbes.length + ")";

    var probeList = document.getElementById("rt-probe-list");
    if (probeList) {
      probeList.textContent = "";
      if (!snap.probes.length) probeList.appendChild(el("li", "rt-feed-item", "No unsolicited well-known probes in window."));
      for (var pri = 0; pri < snap.probes.length; pri++) {
        var pr = snap.probes[pri];
        var pItem = el("li", "rt-feed-item");
        var pTop = el("div", "rt-card-top");
        var pTitle = el("strong");
        pTitle.appendChild(document.createTextNode(pr.method + " "));
        pTitle.appendChild(el("code", "", pr.path));
        var pTime = el("time", "rt-age mono", relAge(pr.ts, Date.now()));
        pTime.setAttribute("data-ts", String(pr.ts));
        pTop.appendChild(pTitle);
        pTop.appendChild(pTime);
        pItem.appendChild(pTop);
        pItem.appendChild(el("div", "rt-card-meta", [pr.headline, pr.country || "", pr.asn ? "AS" + pr.asn : ""].filter(Boolean).join(" · ")));
        probeList.appendChild(pItem);
      }
    }

    var secList = document.getElementById("rt-sec-list");
    if (secList) {
      secList.textContent = "";
      if (!snap.securityProbes.length) secList.appendChild(el("li", "rt-feed-item", "No recon probe spikes in window."));
      for (var sci = 0; sci < snap.securityProbes.length; sci++) {
        var sp = snap.securityProbes[sci];
        var sItem = el("li", "rt-feed-item");
        var sTop = el("div", "rt-card-top");
        var sLeft = el("span");
        sLeft.appendChild(el("span", "rt-pill sec", sp.category));
        sLeft.appendChild(document.createTextNode(" "));
        sLeft.appendChild(el("code", "", sp.path));
        sTop.appendChild(sLeft);
        sTop.appendChild(el("span", "mono", sp.hitCount + "×"));
        sItem.appendChild(sTop);
        sItem.appendChild(el("div", "rt-card-meta", [sp.rule, sp.headline, sp.country || ""].filter(Boolean).join(" · ")));
        secList.appendChild(sItem);
      }
    }

    updateClearChip();
  }

  function pushEvent(kind, msg, ts) {
    state.events.unshift({ kind: kind, msg: msg, ts: ts || Date.now() });
    if (state.events.length > 50) state.events.length = 50;
    var list = document.getElementById("rt-event-log");
    if (!list) return;
    list.textContent = "";
    for (var i = 0; i < state.events.length; i++) {
      var ev = state.events[i];
      var item = el("li", "rt-feed-item");
      var top = el("div", "rt-card-top");
      top.appendChild(el("span", "", ev.msg));
      var tEl = el("time", "rt-age mono", relAge(ev.ts, Date.now()));
      tEl.setAttribute("data-ts", String(ev.ts));
      top.appendChild(tEl);
      item.appendChild(top);
      list.appendChild(item);
    }
  }

  function ingestSnapshot(snap, initial) {
    state.snapshot = snap;
    var newCount = 0;
    var updatedCount = 0;

    for (var i = 0; i < snap.traces.length; i++) {
      var t = snap.traces[i];
      var prev = state.seenTraces.get(t.id);
      if (!prev) {
        state.seenTraces.set(t.id, { assetCount: t.assetCount, kindsLen: t.kinds.length });
        if (!initial) {
          newCount += 1;
          state.deltas.set(t.id, { isNew: true, diff: t.assetCount, at: Date.now() });
          spawnArc(t, false);
          pushEvent("trace", t.headline + " loaded /" + (t.colo ? " via " + t.colo : ""), t.ts);
          playSonar(t.verifiedStatus === "unverified" ? "spoof" : t.jsRan ? "js" : "trace");
        }
      } else if (t.assetCount > prev.assetCount || t.kinds.length > prev.kindsLen) {
        var diff = Math.max(1, t.assetCount - prev.assetCount);
        state.seenTraces.set(t.id, { assetCount: t.assetCount, kindsLen: t.kinds.length });
        updatedCount += 1;
        state.deltas.set(t.id, { isNew: false, diff: diff, at: Date.now() });
        spawnArc(t, true);
        pushEvent("hit", t.headline + " +" + diff + " probe hit(s)", Date.now());
        if (t.jsRan) playSonar("js");
      }
    }

    for (var j = 0; j < snap.probes.length; j++) {
      var pr = snap.probes[j];
      if (!state.seenProbes.has(pr.id)) {
        state.seenProbes.add(pr.id);
        if (!initial) pushEvent("probe", pr.headline + " fetched " + pr.path, pr.ts);
      }
    }

    for (var k = 0; k < snap.securityProbes.length; k++) {
      var sp = snap.securityProbes[k];
      var prevHits = state.seenSec.get(sp.id);
      if (prevHits === undefined || sp.hitCount > prevHits) {
        state.seenSec.set(sp.id, sp.hitCount);
        if (!initial) {
          spawnSecPing(sp);
          pushEvent("sec", "Recon (" + sp.category + "): " + sp.path + " (" + sp.hitCount + "×)", sp.lastTs);
          playSonar("sec");
        }
      }
    }

    renderKpisAndSide();
    renderStream();
    renderSparkline();
    renderMapFrame();

    if (!initial && (newCount > 0 || updatedCount > 0)) {
      announce(newCount + " new crawls and " + updatedCount + " probe updates received.");
    }
  }

  function loadInspector(id) {
    if (!id) return;
    state.selectedId = id;
    renderStream();
    var closeBtn = document.getElementById("rt-insp-close");
    if (closeBtn) closeBtn.hidden = false;

    fetch("/api/trace/" + encodeURIComponent(id), { headers: { accept: "application/json" } })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (data) {
        if (!data || !data.trace || state.selectedId !== id) return;
        var box = document.getElementById("rt-inspector");
        if (!box) return;
        box.textContent = "";

        var tr = data.trace;
        var hits = Array.isArray(data.hits) ? data.hits : [];
        var hdr = el("div", "rt-card-top");
        var title = el("strong", "", tr.ua || "(no user-agent)");
        title.style.fontSize = "0.86rem";
        title.style.wordBreak = "break-word";
        var fullLink = el("a", "", "Full report ↗");
        fullLink.setAttribute("href", "/trace/" + encodeURIComponent(tr.id));
        fullLink.style.whiteSpace = "nowrap";
        fullLink.style.fontSize = "0.8rem";
        hdr.appendChild(title);
        hdr.appendChild(fullLink);
        box.appendChild(hdr);

        var badges = el("div", "rt-kinds");
        badges.style.marginTop = "0.45rem";
        if (tr.verified) {
          var vc = tr.verified.status === "verified" ? "verified" : tr.verified.status === "unverified" ? "unverified" : "";
          badges.appendChild(el("span", "rt-pill " + vc, tr.verified.bot + ": " + tr.verified.status));
        }
        if (tr.webBotAuth && tr.webBotAuth.present) {
          badges.appendChild(el("span", "rt-pill " + (tr.webBotAuth.verified ? "verified" : "unverified"), "WBA: " + tr.webBotAuth.verifyNote));
        }
        if (tr.cf) {
          if (tr.cf.country) badges.appendChild(el("span", "rt-pill", tr.cf.country + (tr.cf.colo ? " → " + tr.cf.colo : "")));
          if (tr.cf.httpProtocol) badges.appendChild(el("span", "rt-pill", tr.cf.httpProtocol));
          if (tr.cf.rttMs !== undefined) badges.appendChild(el("span", "rt-pill", tr.cf.rttMs + "ms RTT"));
        }
        if (Array.isArray(tr.anomalyFlags)) {
          for (var af = 0; af < tr.anomalyFlags.length; af++) {
            badges.appendChild(el("span", "rt-pill sec", "⚠ " + tr.anomalyFlags[af]));
          }
        }
        box.appendChild(badges);

        var hitsEl = el("ul", "rt-hits-list");
        var t0 = Number(tr.ts || 0);
        for (var hi = 0; hi < hits.length; hi++) {
          var h = hits[hi];
          var row = el("li", "rt-hit-row");
          var dt = Math.max(0, Number(h.ts || 0) - t0);
          row.appendChild(el("span", "mono", "+" + dt + "ms"));
          var mid = el("div");
          mid.appendChild(el("strong", "", h.kind));
          var evBody = h.headers && h.headers[EVIDENCE.reportBody];
          var evNote = h.headers && (h.headers[EVIDENCE.reportRejected] || h.headers[EVIDENCE.timingTruncated] || h.headers[EVIDENCE.timingRejected] || h.headers[EVIDENCE.payloadTruncated]);
          if (evBody) {
            var pre = el("div", "mono", String(evBody).slice(0, 140));
            pre.style.fontSize = "0.71rem";
            pre.style.color = "var(--rt-muted)";
            mid.appendChild(pre);
          } else if (evNote) {
            mid.appendChild(el("div", "", String(evNote)));
          }
          row.appendChild(mid);
          row.appendChild(el("span", "mono", h.method || "GET"));
          hitsEl.appendChild(row);
        }
        box.appendChild(hitsEl);

        if (tr.headers && Object.keys(tr.headers).length) {
          var det = el("details");
          det.style.marginTop = "0.55rem";
          var sum = el("summary", "", "Redacted request headers (" + Object.keys(tr.headers).length + ")");
          sum.style.fontSize = "0.78rem";
          sum.style.cursor = "pointer";
          det.appendChild(sum);
          var preH = el("pre", "mono", JSON.stringify(tr.headers, null, 2));
          preH.style.fontSize = "0.72rem";
          preH.style.whiteSpace = "pre-wrap";
          preH.style.wordBreak = "break-all";
          preH.style.marginTop = "0.35rem";
          det.appendChild(preH);
          box.appendChild(det);
        }

        clearTimeout(state.inspectTimer);
        if (Date.now() - t0 < 120000 && !state.paused) {
          state.inspectTimer = setTimeout(function () { loadInspector(id); }, 2500);
        }
      })
      .catch(function () {});
  }

  function updateClearChip() {
    var clearBtn = document.getElementById("rt-clear-chip");
    if (!clearBtn) return;
    var active = Boolean(state.countryFilter || state.coloFilter || state.familyFilter || state.search || state.filter !== "all");
    clearBtn.hidden = !active;
  }

  function setStatus(mode, text) {
    var pill = document.getElementById("rt-status-pill");
    var label = document.getElementById("rt-live-text");
    if (pill) {
      pill.classList.toggle("is-paused", mode === "paused");
      pill.classList.toggle("is-error", mode === "error");
    }
    if (label) label.textContent = text;
  }

  function schedulePoll(delay) {
    clearTimeout(state.pollTimer);
    if (state.paused || document.hidden) return;
    var wait = typeof delay === "number" ? delay : state.intervalMs;
    state.nextPollAt = Date.now() + wait;
    state.pollTimer = setTimeout(pollNow, wait);
  }

  function pollNow() {
    if (state.paused || document.hidden) return;
    fetch("/api/realtime", { cache: "no-store", headers: { accept: "application/json" } })
      .then(function (r) {
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      })
      .then(function (snap) {
        var initial = !state.snapshot || state.seenTraces.size === 0;
        ingestSnapshot(snap, initial);
        setStatus("live", "Live · updated just now");
        schedulePoll(state.intervalMs);
      })
      .catch(function () {
        setStatus("error", "Reconnecting…");
        schedulePoll(Math.min(30000, state.intervalMs * 2));
      });
  }

  function setTheme(theme) {
    state.theme = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", state.theme);
    try { localStorage.setItem("uatracer-rt-theme", state.theme); } catch (_e) {}
    var btn = document.getElementById("rt-theme-btn");
    if (btn) {
      btn.textContent = state.theme === "dark" ? "Light" : "Dark";
      btn.setAttribute("aria-pressed", state.theme === "light" ? "true" : "false");
    }
    renderSparkline();
    renderMapFrame();
  }

  function bindUi() {
    try {
      var savedTheme = localStorage.getItem("uatracer-rt-theme");
      if (savedTheme === "light" || savedTheme === "dark") setTheme(savedTheme);
    } catch (_e) {}

    var pauseBtn = document.getElementById("rt-pause-btn");
    var togglePause = function () {
      state.paused = !state.paused;
      if (pauseBtn) {
        pauseBtn.textContent = state.paused ? "Resume" : "Pause";
        pauseBtn.setAttribute("aria-pressed", state.paused ? "true" : "false");
      }
      if (state.paused) {
        clearTimeout(state.pollTimer);
        setStatus("paused", "Paused");
      } else {
        setStatus("live", "Live · refreshing…");
        pollNow();
      }
    };
    if (pauseBtn) pauseBtn.addEventListener("click", togglePause);

    var cadence = document.getElementById("rt-cadence");
    if (cadence) {
      cadence.addEventListener("change", function () {
        state.intervalMs = Number(cadence.value) || 5000;
        if (!state.paused) schedulePoll(state.intervalMs);
      });
    }

    var soundBtn = document.getElementById("rt-sound-btn");
    var toggleSound = function () {
      state.sound = !state.sound;
      if (soundBtn) {
        soundBtn.textContent = state.sound ? "Sound: On" : "Sound: Off";
        soundBtn.setAttribute("aria-pressed", state.sound ? "true" : "false");
      }
      if (state.sound) playSonar("trace");
    };
    if (soundBtn) soundBtn.addEventListener("click", toggleSound);

    var themeBtn = document.getElementById("rt-theme-btn");
    if (themeBtn) themeBtn.addEventListener("click", function () { setTheme(state.theme === "dark" ? "light" : "dark"); });

    var filtersEl = document.getElementById("rt-filters");
    if (filtersEl) {
      filtersEl.addEventListener("click", function (ev) {
        var btn = ev.target && ev.target.closest ? ev.target.closest("button") : null;
        if (!btn) return;
        if (btn.id === "rt-clear-chip") {
          state.filter = "all";
          state.countryFilter = "";
          state.coloFilter = "";
          state.familyFilter = "";
          state.search = "";
          var searchEl = document.getElementById("rt-search");
          if (searchEl) searchEl.value = "";
        } else if (btn.dataset.filter) {
          state.filter = btn.dataset.filter;
        } else {
          return;
        }
        var btns = filtersEl.querySelectorAll("[data-filter]");
        for (var i = 0; i < btns.length; i++) {
          btns[i].setAttribute("aria-pressed", btns[i].dataset.filter === state.filter ? "true" : "false");
        }
        renderKpisAndSide();
        renderStream();
      });
    }

    var searchEl = document.getElementById("rt-search");
    if (searchEl) {
      searchEl.addEventListener("input", function () {
        state.search = searchEl.value.trim();
        updateClearChip();
        renderStream();
      });
    }

    var chipsEl = document.getElementById("rt-geo-chips");
    if (chipsEl) {
      chipsEl.addEventListener("click", function (ev) {
        var btn = ev.target && ev.target.closest ? ev.target.closest("button") : null;
        if (!btn) return;
        if (btn.dataset.filterCountry) {
          state.countryFilter = state.countryFilter === btn.dataset.filterCountry ? "" : btn.dataset.filterCountry;
        } else if (btn.dataset.filterColo) {
          state.coloFilter = state.coloFilter === btn.dataset.filterColo ? "" : btn.dataset.filterColo;
        }
        renderKpisAndSide();
        renderStream();
      });
    }

    var fleetEl = document.getElementById("rt-fleet");
    if (fleetEl) {
      fleetEl.addEventListener("click", function (ev) {
        var btn = ev.target && ev.target.closest ? ev.target.closest("button") : null;
        if (!btn || !btn.dataset.filterFamily) return;
        state.familyFilter = state.familyFilter === btn.dataset.filterFamily ? "" : btn.dataset.filterFamily;
        renderKpisAndSide();
        renderStream();
      });
    }

    var streamEl = document.getElementById("rt-stream");
    if (streamEl) {
      streamEl.addEventListener("click", function (ev) {
        if (ev.target && ev.target.closest && ev.target.closest("a")) return;
        var card = ev.target && ev.target.closest ? ev.target.closest("[data-trace-id]") : null;
        if (card) loadInspector(card.getAttribute("data-trace-id"));
      });
      streamEl.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter" && ev.target && ev.target.hasAttribute && ev.target.hasAttribute("data-trace-id")) {
          loadInspector(ev.target.getAttribute("data-trace-id"));
        }
      });
    }

    var closeInsp = document.getElementById("rt-insp-close");
    if (closeInsp) {
      closeInsp.addEventListener("click", function () {
        state.selectedId = null;
        clearTimeout(state.inspectTimer);
        closeInsp.hidden = true;
        var box = document.getElementById("rt-inspector");
        if (box) box.textContent = "Click any crawl card (or radar arc) to stream its hit waterfall and headers live.";
        renderStream();
      });
    }

    var tabs = document.querySelectorAll(".rt-tab");
    for (var ti = 0; ti < tabs.length; ti++) {
      tabs[ti].addEventListener("click", function (ev) {
        var btn = ev.currentTarget;
        var targetId = btn.getAttribute("aria-controls");
        for (var j = 0; j < tabs.length; j++) {
          var active = tabs[j] === btn;
          tabs[j].setAttribute("aria-selected", active ? "true" : "false");
          var pid = tabs[j].getAttribute("aria-controls");
          var panel = pid && document.getElementById(pid);
          if (panel) panel.hidden = pid !== targetId;
        }
      });
    }

    var mapCanvas = document.getElementById("rt-map");
    var mapTip = document.getElementById("rt-map-tip");
    if (mapCanvas && mapTip) {
      mapCanvas.addEventListener("mousemove", function (ev) {
        var rect = mapCanvas.getBoundingClientRect();
        var x = ev.clientX - rect.left;
        var y = ev.clientY - rect.top;
        var best = null;
        var bestDist = 144;
        for (var ni = 0; ni < state.mapNodes.length; ni++) {
          var nd = state.mapNodes[ni];
          var d = (nd.x - x) * (nd.x - x) + (nd.y - y) * (nd.y - y);
          if (d < bestDist) { bestDist = d; best = nd; }
        }
        state.hoverNode = best;
        if (best) {
          var t = best.trace;
          mapTip.textContent = t.headline + (t.country ? " (" + t.country + (t.colo ? " → " + t.colo : "") + ")" : "") + " · " + t.assetCount + " assets";
          mapTip.style.left = Math.min(rect.width - 180, Math.max(8, x + 10)) + "px";
          mapTip.style.top = Math.min(rect.height - 40, Math.max(8, y - 28)) + "px";
          mapTip.hidden = false;
        } else {
          mapTip.hidden = true;
        }
      });
      mapCanvas.addEventListener("mouseleave", function () { mapTip.hidden = true; state.hoverNode = null; });
      mapCanvas.addEventListener("click", function () {
        if (state.hoverNode && state.hoverNode.trace) loadInspector(state.hoverNode.trace.id);
      });
    }

    if (typeof ResizeObserver !== "undefined") {
      var ro = new ResizeObserver(function () { renderMapFrame(); renderSparkline(); });
      if (mapCanvas) ro.observe(mapCanvas);
      var spark = document.getElementById("rt-sparkline");
      if (spark) ro.observe(spark);
    }

    document.addEventListener("visibilitychange", function () {
      if (document.hidden) clearTimeout(state.pollTimer);
      else if (!state.paused) pollNow();
    });

    document.addEventListener("keydown", function (ev) {
      var tag = ev.target && ev.target.tagName ? ev.target.tagName.toLowerCase() : "";
      if (tag === "input" || tag === "textarea" || tag === "select") {
        if (ev.key === "Escape") ev.target.blur();
        return;
      }
      if (ev.key === " ") { ev.preventDefault(); togglePause(); }
      else if (ev.key === "/" && searchEl) { ev.preventDefault(); searchEl.focus(); }
      else if (ev.key === "m" || ev.key === "M") { toggleSound(); }
      else if (ev.key === "t" || ev.key === "T") { setTheme(state.theme === "dark" ? "light" : "dark"); }
      else if (ev.key === "Escape") {
        if (state.selectedId && closeInsp) closeInsp.click();
        else if (searchEl && searchEl.value) { searchEl.value = ""; state.search = ""; updateClearChip(); renderStream(); }
      }
    });

    setInterval(function () {
      var now = Date.now();
      var ages = document.querySelectorAll("time.rt-age[data-ts]");
      for (var i = 0; i < ages.length; i++) {
        var ts = Number(ages[i].getAttribute("data-ts"));
        if (ts) ages[i].textContent = relAge(ts, now);
      }
      var fg = document.getElementById("rt-ring-fg");
      if (fg && !state.paused && state.nextPollAt > 0) {
        var rem = Math.max(0, Math.min(1, (state.nextPollAt - now) / state.intervalMs));
        fg.style.strokeDashoffset = String(Math.round(44 * (1 - rem)));
      }
    }, 1000);
  }

  bindUi();
  pollNow();
})();
`;
