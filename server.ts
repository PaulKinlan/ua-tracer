import { classifyBot } from "./bot-verification.ts";
import { capabilityMatrix, capabilityMatrixHtml, parseAddedBotSpecs } from "./capabilities.ts";
import {
  type ChangeSeverity,
  type ChangeType,
  changesAtomXml,
  confirmSubscription,
  createSubscription,
  type EmailSenderBinding,
  listCapabilityChanges,
  TRACKED_CHANGE_KINDS,
  unsubscribeByToken,
} from "./changes.ts";
import { handleScheduledRepair, repairHealth } from "./crons.ts";
import { dataPathToKey, datasetPageHtml, readDatasetIndex, serveDatasetFile } from "./dataset.ts";
import { type FabricEnv, fabricMethodsFor, handleFabric, isFabricPath } from "./fabric.ts";
import { recordApiCalls } from "./api-calls.ts";
import { htmlToMarkdown, markdownPath, pageForMarkdownPath, prefersMarkdown } from "./markdown.ts";
import {
  handleMarkdownProbe,
  isMarkdownProbePath,
  markdownFollows,
  markdownFollowsHtml,
  markdownHomepage,
  markdownIndex,
  recordMarkdownServed,
  takeVisitTag,
} from "./markdown-probes.ts";
import { recordPlatformAnswers } from "./platform-apis.ts";
import {
  AVIF_64x64,
  assetBase,
  assetKind,
  cssBody,
  cssSafeSegment,
  GIF_1x1,
  ICO_FAVICON,
  jsBody,
  type LINK_PROBE_SOURCES,
  linkProbeBody,
  MP4_TINY,
  makeCardPng,
  makePng,
  manifestBody,
  markdownAltBody,
  moduleBody,
  printCssBody,
  speculationRulesBody,
  TRACE_LIVE_JS,
  VTT_CAPTIONS,
  WEBP_1x1,
  WOFF2_FONT,
  workerBody,
} from "./probes.ts";
import { hideIp, publicTrace, publicTraceStats } from "./public-ip.ts";
import {
  REALTIME_API_TTL_SEC,
  REALTIME_CLIENT_JS,
  REALTIME_PAGE_TTL_SEC,
  realtimePageHtml,
  realtimeSnapshot,
} from "./realtime.ts";
import {
  agentProfileReport,
  asnSpoofingBreakdown,
  botSpoofingReport,
  cohortDailySeries,
  compareAgentsReport,
  computeBotDriftWatchlist,
  crawlerCapabilityMatrix,
  dailyActivitySeries,
  driftAtomXml,
  type MatrixFilter,
  type MatrixGroupBy,
  mediaEnvironmentBreakdown,
  parseTimeWindow,
  protocolAndNetworkBreakdown,
  queryTraces,
  traceBaselineComparison,
  tracesToCsv,
  windowToSinceMs,
} from "./reports.ts";
import { robotsScorecard, robotsScorecardHtml } from "./robots-scorecard.ts";
import {
  classifySecurityProbe,
  logSecurityProbe,
  recentSecurityProbes,
  type SecurityProbeCategory,
  securityProbeCampaigns,
  securityProbeHourlySeries,
  securityProbesToCsv,
} from "./security-probes.ts";
import { detectTraceAnomalies, parseWebBotAuth, verifyWebBotAuth } from "./signals.ts";
import {
  familyBaselinesSnapshot,
  securityProbeSummarySnapshot,
  tracesTotal,
  uaLeaderboard,
} from "./snapshots.ts";
import {
  listSpoofAlerts,
  SPOOF_TOPIC,
  spoofAlertsAtomXml,
  spoofAlertsPageHtml,
} from "./spoof-alerts.ts";
import {
  appendTraceAnomalyFlag,
  type CfEdgeMeta,
  clientHeaders,
  EVIDENCE_KEYS,
  getTrace,
  type HitEvidence,
  type IpSource,
  KNOWN_AGENT_FAMILIES,
  listHits,
  logHit,
  logProbe,
  type ResourceTiming,
  recentProbes,
  recentTraces,
  redactHeaders,
  resolveAgentFamilyBySlug,
  seedTrace,
  shortId,
  type TraceRecord,
  type TraceStats,
} from "./storage.ts";
import {
  createTestLink,
  recordTestLinkVisit,
  testLinkCreatedHtml,
  testLinkResults,
  testLinkResultsHtml,
  testLinksFormHtml,
  testLinkUrls,
} from "./test-links.ts";
import {
  handleThirdParty,
  recordThirdPartyOffer,
  THIRD_PARTY_JS,
  type ThirdPartyEnv,
  thirdPartyCspSource,
  thirdPartyOrigin,
  thirdPartyProbeHtml,
} from "./third-party.ts";
import {
  aboutPageHtml,
  agentOgSvg,
  agentPageHtml,
  type BuildInfo,
  CANONICAL_ORIGIN,
  changesPageHtml,
  comparePageHtml,
  createBuildInfo,
  escapeHtml,
  homepageHtml,
  pageShell,
  parseGitCommit,
  reportsPageHtml,
  securityPageHtml,
  subscriptionResultPageHtml,
  traceDetailHtml,
  traceOgSvg,
  tracesPageHtml,
} from "./views.ts";

export type { BotVerification } from "./bot-verification.ts";
export {
  cidrContains4,
  cidrContains6,
  classifyBot,
  ipv4ToInt,
  ipv6ToBigInt,
} from "./bot-verification.ts";
export type {
  CfEdgeMeta,
  HitRecord,
  IpSource,
  TraceRecord,
  TraceStats,
  UaAggregate,
} from "./storage.ts";
export { hitIdFor, normUa } from "./storage.ts";
export { escapeHtml, fmtDelta, fmtTs, uaHeadline } from "./views.ts";

export interface Env extends FabricEnv, ThirdPartyEnv {
  DB: D1Database;
  EMAIL?: EmailSenderBinding;
  CF_VERSION_METADATA?: {
    id: string;
    tag?: string;
    timestamp?: string;
  };
  UA_TRACER_CRON?: string;
  /** R2 bucket for the daily open dataset (`dataset.ts`); optional. */
  DATA?: R2Bucket;
  GIT_COMMIT?: string;
  WORKERS_CI_COMMIT_SHA?: string;
  /** Workers Rate Limiting binding for trace minting on `/` (wrangler.jsonc `ratelimits`). */
  TRACE_RATE_LIMITER?: RateLimit;
}

/** Per-address trace-minting allowance, mirrored in wrangler.jsonc `ratelimits`. */
export const TRACE_MINT_LIMIT = { limit: 30, periodSec: 60 } as const;

/**
 * Every homepage visit mints a trace and writes D1 rows, so one address looping on `/` could
 * grow the database without bound. Over the allowance the visit gets a 429 and writes nothing.
 * The limit is approximate and per Cloudflare location. Without the binding (tests, local dev)
 * nothing is limited, and a limiter failure fails open.
 */
async function traceMintAllowed(env: Env, key: string): Promise<boolean> {
  if (!env.TRACE_RATE_LIMITER) return true;
  try {
    const { success } = await env.TRACE_RATE_LIMITER.limit({ key: `mint:${key}` });
    return success;
  } catch (err) {
    console.warn(`[ratelimit] limiter unavailable, allowing: ${String(err)}`);
    return true;
  }
}

function traceMintLimitedResponse(): Response {
  return new Response(
    `Too many new traces from this address. Each visit to / records a trace; the limit is ${TRACE_MINT_LIMIT.limit} per ${TRACE_MINT_LIMIT.periodSec} seconds. Try again shortly.\n`,
    {
      status: 429,
      headers: noStore({
        "content-type": "text/plain; charset=utf-8",
        "retry-after": String(TRACE_MINT_LIMIT.periodSec),
      }),
    },
  );
}

export interface HandlerContext {
  peerIp?: string | null;
  cf?: CfEdgeMeta;
  /** `ExecutionContext.waitUntil` in production; absent in tests, where writes are awaited. */
  waitUntil?: (promise: Promise<unknown>) => void;
}

/**
 * Run a write that the response does not depend on (hit and probe logging) after the response
 * is sent, through `waitUntil`, so D1 latency stays off the request path. Without `waitUntil`
 * (tests, tools) the write is awaited as before.
 */
async function afterResponse(
  ctx: HandlerContext | undefined,
  label: string,
  task: () => Promise<unknown>,
): Promise<void> {
  if (!ctx?.waitUntil) {
    await task();
    return;
  }
  ctx.waitUntil(
    task().catch((err) => console.warn(`[${label}] background write failed: ${String(err)}`)),
  );
}

function unmapIpv4(ip: string): string {
  return ip.replace(/^::ffff:/i, "");
}

// Trusted connection peer supplied by the platform entrypoint (`CF-Connecting-IP`
// in Cloudflare Workers) or test harness `connInfo(ip)`. Never reads client-written
// forwarding headers (`x-forwarded-for`, `x-real-ip`).
function trustedPeerIp(ctx?: HandlerContext): string | null {
  const peer = ctx?.peerIp?.trim();
  if (!peer) return null;
  return unmapIpv4(peer);
}

export function clientIp(req: Request, ctx?: HandlerContext): string {
  const peer = trustedPeerIp(ctx);
  if (peer) return peer;
  const xff = req.headers.get("x-forwarded-for");
  if (xff) return unmapIpv4(xff.split(",")[0].trim());
  const real = req.headers.get("x-real-ip");
  if (real) return unmapIpv4(real.trim());
  return "unknown";
}

function extractCfMeta(req: Request): CfEdgeMeta | undefined {
  const raw = (req as Request & { cf?: Record<string, unknown> }).cf;
  if (!raw || typeof raw !== "object") return undefined;
  const rtt =
    typeof raw.clientTcpRtt === "number"
      ? raw.clientTcpRtt
      : typeof raw.clientQuicRtt === "number"
        ? raw.clientQuicRtt
        : undefined;
  return {
    asn: typeof raw.asn === "number" ? raw.asn : undefined,
    asOrg: typeof raw.asOrganization === "string" ? raw.asOrganization : undefined,
    country: typeof raw.country === "string" ? raw.country : undefined,
    colo: typeof raw.colo === "string" ? raw.colo : undefined,
    httpProtocol: typeof raw.httpProtocol === "string" ? raw.httpProtocol : undefined,
    tlsVersion: typeof raw.tlsVersion === "string" ? raw.tlsVersion : undefined,
    tlsCipher: typeof raw.tlsCipher === "string" ? raw.tlsCipher : undefined,
    rttMs: rtt,
  };
}

/** The site's CSP. `thirdParty` is the one extra source the homepage's third-party probes need. */
function contentSecurityPolicy(thirdParty = ""): string {
  const also = thirdParty ? ` ${thirdParty}` : "";
  return (
    `default-src 'self'; img-src 'self' data:${also}; style-src 'self' 'unsafe-inline'${also}; ` +
    `font-src 'self'${also}; script-src 'self' 'wasm-unsafe-eval'${also}; frame-src 'self'${also}; ` +
    `connect-src 'self' ws: wss:${also}; object-src 'none'; base-uri 'self'; form-action 'self'`
  );
}

function securityHeaders(h: Headers): Headers {
  if (!h.has("content-security-policy")) {
    h.set("content-security-policy", contentSecurityPolicy());
  }
  h.set("strict-transport-security", "max-age=63072000; includeSubDomains");
  h.set("x-content-type-options", "nosniff");
  h.set("referrer-policy", "strict-origin-when-cross-origin");
  h.set("x-frame-options", "SAMEORIGIN");
  h.set("permissions-policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()");
  return h;
}

function noStore(headers: HeadersInit = {}): Headers {
  const h = new Headers(headers);
  h.set("cache-control", "no-store, no-cache, must-revalidate, max-age=0");
  h.set("pragma", "no-cache");
  return securityHeaders(h);
}

/** Serve byte-range-capable binary media (`200`, `206 Partial Content`, or `416`). */
function rangeMediaResponse(
  req: Request,
  bytes: Uint8Array<ArrayBuffer>,
  contentType: string,
): Response {
  const total = bytes.byteLength;
  const rangeHeader = req.headers.get("range");
  if (rangeHeader) {
    const m = /^bytes=(\d*)-(\d*)$/i.exec(rangeHeader.trim());
    if (m && (m[1] !== "" || m[2] !== "")) {
      let start: number;
      let end: number;
      if (m[1] === "") {
        const suffix = Number(m[2]);
        if (!Number.isInteger(suffix) || suffix <= 0) {
          return new Response(null, {
            status: 416,
            headers: noStore({ "content-range": `bytes */${total}` }),
          });
        }
        start = Math.max(0, total - suffix);
        end = total - 1;
      } else {
        start = Number(m[1]);
        end = m[2] === "" ? total - 1 : Math.min(Number(m[2]), total - 1);
      }
      if (
        !Number.isInteger(start) ||
        !Number.isInteger(end) ||
        start < 0 ||
        start > end ||
        start >= total
      ) {
        return new Response(null, {
          status: 416,
          headers: noStore({ "content-range": `bytes */${total}` }),
        });
      }
      const slice = bytes.subarray(start, end + 1);
      return new Response(slice, {
        status: 206,
        headers: noStore({
          "content-type": contentType,
          "accept-ranges": "bytes",
          "content-range": `bytes ${start}-${end}/${total}`,
          "content-length": String(slice.byteLength),
        }),
      });
    }
  }
  return new Response(bytes, {
    status: 200,
    headers: noStore({
      "content-type": contentType,
      "accept-ranges": "bytes",
      "content-length": String(total),
    }),
  });
}

/**
 * Build the edge-cache key URL for a request.
 *
 * With `keyParams`, only those query parameters (non-empty, raw values, sorted by name) are kept, so a
 * crawler appending junk or reordering the query string still lands on the same cache entry.
 * Every parameter the handler reads must be listed, or distinct responses would share a key.
 */
export function edgeCacheKeyUrl(
  rawUrl: string,
  versionTag?: string,
  keyParams?: readonly string[],
): string {
  const url = new URL(rawUrl);
  url.hash = "";
  if (keyParams) {
    const kept: [string, string][] = [];
    for (const name of [...keyParams].sort()) {
      // Keep raw values (including repeated params like `?add=chrome&add=twitterbot`):
      // handlers compare some params untrimmed (`js === "1"`, `format === "csv"`),
      // so normalising here could merge responses that differ.
      for (const value of url.searchParams.getAll(name)) {
        if (value) kept.push([name, value]);
      }
    }
    url.search = "";
    for (const [name, value] of kept) url.searchParams.append(name, value);
  }
  if (versionTag) url.searchParams.set("__v", versionTag);
  return url.toString();
}

function defaultEdgeCache(): Cache | undefined {
  if (typeof caches === "undefined") return undefined;
  try {
    return (caches as unknown as { default?: Cache })?.default;
  } catch {
    return undefined;
  }
}

/**
 * Memoise a JSON-serialisable D1 read in the Cloudflare edge cache under a synthetic same-origin
 * key, for pages (like `/`) whose HTML cannot be cached but whose shared stats can.
 * Bypasses cleanly when `caches` is unavailable (tests, local dev without a cache).
 */
async function edgeCachedData<T>(
  origin: string,
  name: string,
  ttlSeconds: number,
  load: () => Promise<T>,
  versionTag?: string,
): Promise<T> {
  const cache = defaultEdgeCache();
  if (!cache) return await load();
  const keyUrl = new URL(`/__edge-data/${encodeURIComponent(name)}`, origin);
  if (versionTag) keyUrl.searchParams.set("__v", versionTag);
  const cacheKey = new Request(keyUrl.toString(), { method: "GET" });
  try {
    const hit = await cache.match(cacheKey);
    if (hit) return (await hit.json()) as T;
  } catch {
    // Cache read is best-effort.
  }
  const value = await load();
  try {
    await cache.put(
      cacheKey,
      new Response(JSON.stringify(value), {
        headers: {
          "content-type": "application/json",
          "cache-control": `public, max-age=${ttlSeconds}`,
        },
      }),
    );
  } catch {
    // Cache write is best-effort.
  }
  return value;
}

/** Cache public read-only GET responses via Cloudflare Edge Cache (`caches.default`), bypassing cleanly in tests. */
async function edgeCached(
  req: Request,
  ttlSeconds: number,
  build: () => Promise<Response>,
  versionTag?: string,
  keyParams?: readonly string[],
): Promise<Response> {
  if (req.method !== "GET" || typeof caches === "undefined") {
    return await build();
  }
  const cache = defaultEdgeCache();
  const cacheKey = new Request(edgeCacheKeyUrl(req.url, versionTag, keyParams), {
    method: "GET",
  });
  if (cache) {
    try {
      const hit = await cache.match(cacheKey);
      if (hit) {
        return new Response(hit.body, {
          status: hit.status,
          statusText: hit.statusText,
          headers: new Headers(hit.headers),
        });
      }
    } catch {
      // Cache read is best-effort.
    }
  }
  const built = await build();
  if (built.status === 200) {
    const headers = new Headers(built.headers);
    headers.set(
      "cache-control",
      `public, max-age=${ttlSeconds}, stale-while-revalidate=${ttlSeconds * 4}`,
    );
    headers.delete("pragma");
    securityHeaders(headers);
    const cacheable = new Response(built.body, { status: built.status, headers });
    if (cache) {
      try {
        await cache.put(cacheKey, cacheable.clone());
      } catch {
        // Cache write is best-effort.
      }
    }
    return cacheable;
  }
  return built;
}

export const MAX_PROBE_BODY_BYTES = 32 * 1024;

export async function readBoundedBody(
  req: Request,
  limit = MAX_PROBE_BODY_BYTES,
): Promise<string | null> {
  const declared = Number(req.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > limit) return null;
  if (!req.body) return "";
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > limit) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // already released by cancel()
    }
  }
  const joined = new Uint8Array(total);
  let at = 0;
  for (const chunk of chunks) {
    joined.set(chunk, at);
    at += chunk.byteLength;
  }
  return new TextDecoder().decode(joined);
}

export function payloadTooLarge(limit = MAX_PROBE_BODY_BYTES): Response {
  return new Response(JSON.stringify({ ok: false, error: "payload too large", limit }), {
    status: 413,
    headers: noStore({ "content-type": "application/json" }),
  });
}

export const MAX_TIMING_ENTRIES = 200;
export const MAX_TIMING_BYTES = 24 * 1024;
const MAX_TIMING_NAME_CHARS = 512;
const MAX_TIMING_FIELD_CHARS = 64;

export interface BoundedTiming {
  timing: ResourceTiming[];
  dropped: number;
  total: number;
  namesTruncated: number;
}

function finiteNumber(value: unknown): number {
  const n = Number(value);
  return Number.isFinite(n) ? n : 0;
}

function timingEntry(raw: unknown): { entry: ResourceTiming; truncated: boolean } | null {
  if (!raw || typeof raw !== "object") return null;
  const src = raw as Record<string, unknown>;
  const name = String(src.name ?? "");
  const entry: ResourceTiming = {
    name: name.slice(0, MAX_TIMING_NAME_CHARS),
    entryType: String(src.entryType ?? "").slice(0, MAX_TIMING_FIELD_CHARS),
    startTime: Math.max(0, finiteNumber(src.startTime)),
    duration: Math.max(0, finiteNumber(src.duration)),
  };
  if (src.responseStart != null) {
    const rs = Math.max(0, finiteNumber(src.responseStart));
    if (rs >= entry.startTime && rs <= entry.startTime + entry.duration) {
      entry.responseStart = rs;
    }
  }
  if (src.initiatorType != null) {
    entry.initiatorType = String(src.initiatorType).slice(0, MAX_TIMING_FIELD_CHARS);
  }
  if (src.transferSize != null) entry.transferSize = Math.max(0, finiteNumber(src.transferSize));
  return { entry, truncated: name.length > MAX_TIMING_NAME_CHARS };
}

export function boundTiming(entries: readonly unknown[]): BoundedTiming {
  const timing: ResourceTiming[] = [];
  let namesTruncated = 0;
  let bytes = 0;
  for (const raw of entries) {
    if (timing.length >= MAX_TIMING_ENTRIES) break;
    const parsed = timingEntry(raw);
    if (!parsed) continue;
    const size = JSON.stringify(parsed.entry).length;
    if (bytes + size > MAX_TIMING_BYTES) break;
    bytes += size;
    if (parsed.truncated) namesTruncated++;
    timing.push(parsed.entry);
  }
  return {
    timing,
    dropped: entries.length - timing.length,
    total: entries.length,
    namesTruncated,
  };
}

export function timingNote(bounded: BoundedTiming): string {
  const parts: string[] = [];
  if (bounded.dropped > 0) {
    parts.push(`dropped ${bounded.dropped} of ${bounded.total} resource timings`);
  }
  if (bounded.namesTruncated > 0) {
    parts.push(`shortened ${bounded.namesTruncated} resource name(s)`);
  }
  return `${parts.join(
    "; ",
  )} (kept ${bounded.timing.length}; budget ${MAX_TIMING_BYTES} bytes / ${MAX_TIMING_ENTRIES} entries)`;
}

const PROBE_SEGMENT = /^[0-9a-zA-Z_-]{1,64}$/;

const PNG_8X8_PROBE_RGB: Readonly<Record<string, readonly [number, number, number]>> = {
  "print-bg.png": [190, 24, 93],
  "css-dark.png": [30, 41, 59],
  "css-light.png": [226, 232, 240],
  "css-reduced-motion.png": [100, 116, 139],
  "css-contrast-more.png": [15, 23, 42],
  "css-reduced-transparency.png": [71, 85, 105],
  "css-forced-colors.png": [234, 179, 8],
  "css-inverted-colors.png": [168, 85, 247],
  "css-reduced-data.png": [20, 184, 166],
  "css-coarse.png": [249, 115, 22],
  "css-fine.png": [59, 130, 246],
  "css-hover.png": [16, 185, 129],
  "css-vp-narrow.png": [236, 72, 153],
  "css-vp-wide.png": [37, 99, 235],
  "css-portrait.png": [245, 158, 11],
  "css-landscape.png": [14, 165, 233],
  "css-gamut-p3.png": [239, 68, 68],
  "css-hdr.png": [250, 204, 21],
  "css-scripting-enabled.png": [34, 197, 94],
  "css-scripting-none.png": [220, 38, 38],
  "css-standalone.png": [139, 92, 246],
  "css-never.png": [185, 28, 28],
  "css-has.png": [13, 148, 136],
  "css-anchor.png": [2, 132, 199],
  "css-scroll-timeline.png": [79, 70, 229],
  "pic-fallback.png": [120, 113, 108],
  "dpr-1x.png": [101, 163, 13],
  "dpr-2x.png": [22, 163, 74],
  "video-poster.png": [217, 119, 6],
  "svg-img.png": [147, 51, 234],
  "redirect-target.png": [8, 145, 178],
};

interface AgentFormSummary {
  agent_name: string;
  instruction_token: string;
  actuation_mode: string;
  agent_invoked: boolean;
  trusted_event: boolean | null;
  had_pointer: boolean;
  had_keydown: boolean;
  fill_ms: number;
  token_matched: boolean;
}

function parseAgentFormPayload(
  rawText: string,
  contentType: string,
  traceId: string,
): AgentFormSummary {
  const fields: Record<string, unknown> = {};
  if (contentType.toLowerCase().includes("application/json")) {
    try {
      const parsed = JSON.parse(rawText);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        Object.assign(fields, parsed);
      }
    } catch {
      // keep defaults
    }
  } else {
    const params = new URLSearchParams(rawText);
    for (const [k, v] of params.entries()) {
      fields[k] = v;
    }
  }
  const str = (key: string, max: number) =>
    typeof fields[key] === "string"
      ? fields[key].trim().slice(0, max)
      : fields[key] != null
        ? String(fields[key]).trim().slice(0, max)
        : "";
  const boolish = (key: string) => {
    const v = fields[key];
    return v === true || v === "1" || v === "true";
  };
  const rawTrusted = fields.trusted_event;
  const trustedEvent =
    rawTrusted === true || rawTrusted === "1" || rawTrusted === "true"
      ? true
      : rawTrusted === false || rawTrusted === "0" || rawTrusted === "false"
        ? false
        : null;
  const rawFill = Number(fields.fill_ms);
  const fillMs =
    Number.isFinite(rawFill) && rawFill >= 0 ? Math.min(Math.round(rawFill), 3_600_000) : 0;
  const instructionToken = str("instruction_token", 120);
  return {
    agent_name: str("agent_name", 120),
    instruction_token: instructionToken,
    actuation_mode: str("actuation_mode", 40) || "form",
    agent_invoked: boolish("agent_invoked"),
    trusted_event: trustedEvent,
    had_pointer: boolish("had_pointer"),
    had_keydown: boolish("had_keydown"),
    fill_ms: fillMs,
    token_matched: instructionToken === `AGENT-ACK-${traceId}`,
  };
}

async function handleAsset(
  req: Request,
  db: D1Database,
  id: string,
  asset: string,
  ip: string,
  providedSecret?: string,
  disallowedOnly = false,
  ctx?: HandlerContext,
): Promise<Response> {
  if (
    !PROBE_SEGMENT.test(id) ||
    (providedSecret !== undefined && !PROBE_SEGMENT.test(providedSecret))
  ) {
    return new Response("Not found", { status: 404 });
  }
  const ua = req.headers.get("user-agent") ?? "";
  const ts = Date.now();
  const rawCookie = req.headers.get("cookie") ?? "";
  const cookieSent = new RegExp(`(?:^|;\\s*)ua-tracer-trace=${id}(?:;|$)`).test(rawCookie);
  const headers = clientHeaders(req.headers);
  const evidence: HitEvidence = {};

  const trace = await getTrace(db, id);
  const storedSecret = trace?.secret;
  if (providedSecret !== undefined) {
    if (storedSecret && providedSecret !== storedSecret) {
      return new Response("Not found", { status: 404 });
    }
  } else {
    if (storedSecret) {
      return new Response("Not found", { status: 404 });
    }
  }

  if (disallowedOnly && asset !== "trap.png") {
    return new Response("Not found", { status: 404 });
  }

  if (!disallowedOnly && asset === "speculation.json") {
    return new Response(speculationRulesBody(id, storedSecret), {
      headers: noStore({ "content-type": "application/speculationrules+json; charset=utf-8" }),
    });
  }

  // Counted per agent in their own tables, never recorded as a hit on the trace (platform-apis.ts,
  // api-calls.ts).
  const count =
    asset === "platform"
      ? recordPlatformAnswers
      : asset === "api-calls"
        ? recordApiCalls
        : undefined;
  if (!disallowedOnly && count && req.method === "POST") {
    const body = await readBoundedBody(req);
    if (body === null) return payloadTooLarge();
    if (trace) {
      await afterResponse(ctx, asset, () => count(db, trace, body, ts));
    }
    return new Response(null, { status: 204, headers: noStore() });
  }

  const kind = assetKind(asset);
  if (!kind) {
    return new Response("Not found", { status: 404 });
  }

  let timing: ResourceTiming[] | undefined;
  let timingBodyRefused = false;
  if (asset === "timing" && req.method === "POST") {
    try {
      const text = await readBoundedBody(req);
      if (text === null) {
        timingBodyRefused = true;
        evidence[EVIDENCE_KEYS.timingRejected] =
          `request body over ${MAX_PROBE_BODY_BYTES} bytes - not read, timing payload dropped`;
        console.warn(
          `[timing] trace=${id} refused a request body over ${MAX_PROBE_BODY_BYTES} bytes`,
        );
      } else if (text) {
        const parsed = JSON.parse(text);
        if (Array.isArray(parsed?.entries)) {
          const bounded = boundTiming(parsed.entries);
          timing = bounded.timing;
          if (bounded.dropped > 0 || bounded.namesTruncated > 0) {
            evidence[EVIDENCE_KEYS.timingTruncated] = timingNote(bounded);
            console.warn(`[timing] trace=${id} ${timingNote(bounded)}`);
          }
        }
      }
    } catch (_e) {
      // ignore malformed payloads
    }
  }

  let reportBodyRefused = false;
  let agentFormSummary: AgentFormSummary | null = null;
  const isReportLikePost =
    req.method === "POST" &&
    (asset === "csp-report" ||
      asset === "report" ||
      asset === "harness" ||
      asset === "webmcp-tool" ||
      asset === "agent-form");
  if (isReportLikePost) {
    try {
      const text = await readBoundedBody(req);
      if (text === null) {
        reportBodyRefused = true;
        evidence[EVIDENCE_KEYS.reportRejected] =
          `request body over ${MAX_PROBE_BODY_BYTES} bytes - not read`;
        console.warn(
          `[report] trace=${id} refused a request body over ${MAX_PROBE_BODY_BYTES} bytes`,
        );
      } else if (asset === "agent-form") {
        agentFormSummary = parseAgentFormPayload(text, req.headers.get("content-type") ?? "", id);
        evidence[EVIDENCE_KEYS.reportBody] = JSON.stringify(agentFormSummary).slice(0, 4000);
      } else if (text) {
        evidence[EVIDENCE_KEYS.reportBody] = text.slice(0, 4000);
      }
    } catch (_e) {
      /* ignore */
    }
  }

  if (trace) {
    await afterResponse(ctx, "hit", async () => {
      await logHit(
        db,
        {
          id,
          kind,
          ts,
          ua,
          ip,
          method: req.method,
          headers,
          timing,
          ...(cookieSent ? { cookieSent: true } : {}),
        },
        evidence,
      );
      if (kind === "robots-disallowed") {
        await appendTraceAnomalyFlag(db, id, "robots-disallowed-fetched");
      }
      if (kind === "css-never") {
        await appendTraceAnomalyFlag(db, id, "css-media-trap-fetched");
      }
    });
  }

  const rgb8x8 = PNG_8X8_PROBE_RGB[asset];
  if (rgb8x8) {
    return new Response(makePng(8, 8, rgb8x8[0], rgb8x8[1], rgb8x8[2]), {
      headers: noStore({ "content-type": "image/png" }),
    });
  }

  switch (asset) {
    case "style.css":
      return new Response(cssBody(id, storedSecret), {
        headers: noStore({ "content-type": "text/css; charset=utf-8" }),
      });
    case "print.css":
      return new Response(printCssBody(id, storedSecret), {
        headers: noStore({ "content-type": "text/css; charset=utf-8" }),
      });
    case "import-print.css":
      return new Response(
        `/* ua-tracer @import print target for trace ${cssSafeSegment(id)} */\n.ua-tracer-import-print{color:rgb(2,3,4)}\n`,
        { headers: noStore({ "content-type": "text/css; charset=utf-8" }) },
      );
    case "main.js":
      return new Response(jsBody(id, storedSecret), {
        headers: noStore({
          "content-type": "text/javascript; charset=utf-8",
        }),
      });
    case "worker.js":
      return new Response(workerBody(id, storedSecret), {
        headers: noStore({
          "content-type": "text/javascript; charset=utf-8",
        }),
      });
    case "photo.png":
      return new Response(makePng(8, 8, 130, 156, 192), {
        headers: noStore({ "content-type": "image/png" }),
      });
    case "css-bg.png":
      return new Response(makePng(8, 8, 225, 29, 72), {
        headers: noStore({ "content-type": "image/png" }),
      });
    case "lazy.png":
      return new Response(makePng(8, 8, 20, 184, 166), {
        headers: noStore({ "content-type": "image/png" }),
      });
    case "noscript.png":
      return new Response(makePng(8, 8, 249, 115, 22), {
        headers: noStore({ "content-type": "image/png" }),
      });
    case "shadow.png":
      return new Response(makePng(8, 8, 168, 85, 247), {
        headers: noStore({ "content-type": "image/png" }),
      });
    case "trap.png":
      return new Response(makePng(8, 8, 220, 38, 38), {
        headers: noStore({ "content-type": "image/png" }),
      });
    case "speculation.png":
      return new Response(makePng(8, 8, 34, 197, 94), {
        headers: noStore({ "content-type": "image/png" }),
      });
    case "pic.avif":
      return new Response(AVIF_64x64, {
        headers: noStore({ "content-type": "image/avif" }),
      });
    case "pic.webp":
      return new Response(WEBP_1x1, {
        headers: noStore({ "content-type": "image/webp" }),
      });
    case "clip.mp4":
      return rangeMediaResponse(req, MP4_TINY, "video/mp4");
    case "captions.vtt":
      return new Response(VTT_CAPTIONS, {
        headers: noStore({ "content-type": "text/vtt; charset=utf-8" }),
      });
    case "alt.md":
      return new Response(markdownAltBody(id), {
        headers: noStore({ "content-type": "text/markdown; charset=utf-8" }),
      });
    case "redirect.png":
      return new Response(null, {
        status: 302,
        headers: noStore({ location: `${assetBase(id, storedSecret)}/redirect-target.png` }),
      });
    case "sse":
      return new Response(`data: ${JSON.stringify({ ok: true, id })}\n\n`, {
        status: 200,
        headers: noStore({ "content-type": "text/event-stream; charset=utf-8" }),
      });
    case "ws": {
      const isUpgrade = (req.headers.get("upgrade") ?? "").toLowerCase() === "websocket";
      if (isUpgrade && typeof WebSocketPair !== "undefined") {
        const pair = new WebSocketPair();
        const [client, server] = Object.values(pair);
        server.accept();
        server.send(JSON.stringify({ ok: true, id }));
        server.close(1000, "done");
        return new Response(null, { status: 101, webSocket: client });
      }
      return new Response(JSON.stringify({ ok: true, upgradeRequired: true, id }), {
        status: 426,
        headers: noStore({
          "content-type": "application/json",
          upgrade: "websocket",
        }),
      });
    }
    case "js-ran.gif":
    case "js-delayed.gif":
    case "module-ran.gif":
    case "wasm-ran.gif":
    case "worker-ran.gif":
      return new Response(GIF_1x1, {
        headers: noStore({ "content-type": "image/gif" }),
      });
    case "fetch-ran.json":
      return new Response(JSON.stringify({ ok: true, id }), {
        headers: noStore({ "content-type": "application/json" }),
      });
    case "font.woff2":
    case "css-font.woff2":
      return new Response(WOFF2_FONT, {
        headers: noStore({ "content-type": "font/woff2" }),
      });
    case "favicon.ico":
      return new Response(ICO_FAVICON, {
        headers: noStore({ "content-type": "image/x-icon" }),
      });
    case "apple-touch-icon.png":
      return new Response(makePng(16, 16, 99, 102, 241), {
        headers: noStore({ "content-type": "image/png" }),
      });
    case "preload.png":
      return new Response(makePng(8, 8, 16, 185, 129), {
        headers: noStore({ "content-type": "image/png" }),
      });
    case "prefetch.png":
      return new Response(makePng(8, 8, 245, 158, 11), {
        headers: noStore({ "content-type": "image/png" }),
      });
    case "manifest-icon.png":
      return new Response(makePng(16, 16, 168, 85, 247), {
        headers: noStore({ "content-type": "image/png" }),
      });
    case "og-image.png":
      return new Response(makeCardPng(600, 315, [26, 86, 176], [253, 252, 248]), {
        headers: noStore({ "content-type": "image/png" }),
      });
    case "twitter-image.png":
      return new Response(makeCardPng(600, 315, [15, 23, 42], [29, 161, 242]), {
        headers: noStore({ "content-type": "image/png" }),
      });
    case "manifest.json":
      return new Response(manifestBody(id, storedSecret), {
        headers: noStore({ "content-type": "application/manifest+json" }),
      });
    case "module.js":
      return new Response(moduleBody(id, storedSecret), {
        headers: noStore({ "content-type": "text/javascript; charset=utf-8" }),
      });
    case "timing":
      if (timingBodyRefused) return payloadTooLarge();
      return new Response(JSON.stringify({ ok: true, recorded: timing?.length ?? 0 }), {
        headers: noStore({ "content-type": "application/json" }),
      });
    case "iframe":
      return new Response(
        `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>ua-tracer iframe probe</title></head><body style="font:14px sans-serif;margin:1em"><p>ua-tracer iframe probe for trace <code>${escapeHtml(
          id,
        )}</code>. Fetching the image below proves your UA descended into the iframe.</p><img src="${assetBase(
          id,
          storedSecret,
        )}/iframe-img.png" width="16" height="16" alt="image inside the iframe"></body></html>`,
        { headers: noStore({ "content-type": "text/html; charset=utf-8" }) },
      );
    case "html-link.html":
    case "js-link.html":
    case "wasm-link.html":
      return new Response(linkProbeBody(id, kind as keyof typeof LINK_PROBE_SOURCES), {
        headers: noStore({ "content-type": "text/html; charset=utf-8" }),
      });
    case "iframe-img.png":
      return new Response(makePng(16, 16, 90, 60, 160), {
        headers: noStore({ "content-type": "image/png" }),
      });
    case "import.css":
      return new Response(
        `/* ua-tracer @import target for trace ${cssSafeSegment(
          id,
        )} — fetching this proves the UA followed an @import */\n.ua-tracer-imported{color:rgb(1,2,3)}\n`,
        { headers: noStore({ "content-type": "text/css; charset=utf-8" }) },
      );
    case "csp-report":
    case "report":
    case "harness":
      if (reportBodyRefused) return payloadTooLarge();
      return new Response(null, { status: 204, headers: noStore() });
    case "ping":
    case "fetch-later":
    case "pagehide":
    case "webmcp-api":
      return new Response(null, { status: 204, headers: noStore() });
    case "webmcp-tool":
      if (reportBodyRefused) return payloadTooLarge();
      return new Response(
        JSON.stringify({ ok: true, traceId: id, traceUrl: `${CANONICAL_ORIGIN}/trace/${id}` }),
        { headers: noStore({ "content-type": "application/json" }) },
      );
    case "agent-form":
      if (reportBodyRefused) return payloadTooLarge();
      if ((req.headers.get("accept") ?? "").includes("application/json")) {
        return new Response(
          JSON.stringify({
            ok: true,
            traceId: id,
            traceUrl: `/trace/${id}`,
            ...(agentFormSummary ?? {}),
          }),
          { headers: noStore({ "content-type": "application/json" }) },
        );
      }
      return new Response(null, {
        status: 303,
        headers: noStore({ location: `/trace/${id}` }),
      });
    default:
      return new Response("Not found", { status: 404 });
  }
}

/** How long the homepage's shared recent-traces list and UA leaderboard are served from the edge cache. */
const HOME_DATA_TTL_SEC = 60;

async function handleHomepage(
  req: Request,
  db: D1Database,
  ip: string,
  trustedIp: string | null,
  cf?: CfEdgeMeta,
  build?: BuildInfo,
  cacheVersion?: string,
  ctx?: HandlerContext,
  thirdParty: string | null = null,
): Promise<Response> {
  const ua = req.headers.get("user-agent") ?? "";
  const headers = clientHeaders(req.headers);
  const reqUrl = new URL(req.url);
  const host = req.headers.get("x-forwarded-host") ?? req.headers.get("host") ?? reqUrl.host;
  const proto = req.headers.get("x-forwarded-proto") ?? reqUrl.protocol.replace(":", "");
  const origin = `${proto}://${host}`;
  const markdown = prefersMarkdown(req.headers.get("accept"));

  const COOKIE_NAME = "ua-tracer-trace";
  const COOKIE_TTL_SEC = 60 * 60;
  const id = shortId();
  const secret = shortId();
  const ts = Date.now();
  const ipSource: IpSource = trustedIp
    ? "peer"
    : req.headers.get("x-forwarded-for") || req.headers.get("x-real-ip")
      ? "claimed"
      : "unknown";
  const verified = await classifyBot(trustedIp, ua, { db });
  const parsedWba = parseWebBotAuth(headers);
  const webBotAuth = parsedWba ? await verifyWebBotAuth(req, parsedWba) : null;
  const anomalyFlags = detectTraceAnomalies({ ua, headers, cf, verified });
  const rec: TraceRecord = {
    id,
    ts,
    ua,
    ip,
    ipSource,
    method: req.method,
    headers,
    secret,
    verified,
    cf,
    ...(webBotAuth ? { webBotAuth } : {}),
    ...(anomalyFlags.length > 0 ? { anomalyFlags } : {}),
  };
  const seedStats: TraceStats = {
    id,
    ts,
    ua,
    ip,
    assetCount: 0,
    jsRan: false,
    kinds: [],
    verified,
    cf,
    ...(webBotAuth ? { webBotAuth } : {}),
    ...(anomalyFlags.length > 0 ? { anomalyFlags } : {}),
  };

  try {
    await seedTrace(db, rec, seedStats);
  } catch {
    console.warn(`[homepage] could not complete seed for trace ${id}; storage may be incomplete`);
  }
  try {
    await afterResponse(ctx, "homepage", () =>
      logHit(db, { id, kind: "homepage", ts, ua, ip, method: req.method, headers }),
    );
  } catch {
    console.warn(`[homepage] could not store root hit for trace ${id}; seed may still exist`);
  }
  if (markdown) {
    try {
      await afterResponse(ctx, "markdown", () => recordMarkdownServed(db, id, ts));
    } catch {
      console.warn(`[markdown] could not note the Markdown page on trace ${id}`);
    }
  } else if (thirdParty) {
    try {
      await afterResponse(ctx, "third-party", () => recordThirdPartyOffer(db, id, ts));
    } catch {
      console.warn(`[third-party] could not note the offer on trace ${id}`);
    }
  }
  const testLinkId = reqUrl.searchParams.get("l");
  if (testLinkId) await recordTestLinkVisit(db, testLinkId, id, ts);

  console.log(`[homepage] trace=${id} ip=${ip.slice(0, 80)} ua="${ua.slice(0, 80)}"`);

  const setCookie = `${COOKIE_NAME}=${id}; Path=/; Max-Age=${COOKIE_TTL_SEC}; SameSite=Lax${
    proto === "https" ? "; Secure" : ""
  }`;
  if (markdown) {
    return new Response(markdownHomepage(origin, id, secret), {
      headers: noStore({
        "content-type": "text/markdown; charset=utf-8",
        "set-cookie": setCookie,
      }),
    });
  }

  const uaFilter = reqUrl.searchParams.get("ua")?.trim() ?? "";
  // The page itself is per-visit (it mints a trace), but the recent list and UA leaderboard are
  // shared by every visitor, so they come from the edge cache rather than D1 on each request.
  const dataOrigin = reqUrl.origin;
  const uaFilterKey = uaFilter.toLowerCase();
  const [recent, aggResult, filteredRes] = await Promise.all([
    edgeCachedData(
      dataOrigin,
      "home-recent",
      HOME_DATA_TTL_SEC,
      () => recentTraces(db, 200),
      cacheVersion,
    ),
    edgeCachedData(
      dataOrigin,
      "home-ua-leaderboard",
      HOME_DATA_TTL_SEC,
      () => uaLeaderboard(db),
      cacheVersion,
    ),
    uaFilter
      ? uaFilterKey.length <= 256
        ? edgeCachedData(
            dataOrigin,
            `home-ua-filter:${uaFilterKey}`,
            HOME_DATA_TTL_SEC,
            () => queryTraces(db, { ua: uaFilter, limit: 100 }),
            cacheVersion,
          )
        : queryTraces(db, { ua: uaFilter, limit: 100 })
      : Promise.resolve(null),
  ]);
  const { entries: uaEntriesAll, total: totalTracesAll } = aggResult;
  const uaGroups = new Map<string, { count: number; jsRan: number }>(uaEntriesAll);
  const filtered: TraceStats[] = filteredRes ? filteredRes.traces : recent;

  const ab = assetBase(id, secret);
  const thirdPartySource = thirdParty ? thirdPartyCspSource(thirdParty) : "";
  const reportHeaders: Record<string, string> = {
    "content-security-policy": contentSecurityPolicy(thirdPartySource),
    "content-type": "text/html; charset=utf-8",
    "reporting-endpoints": `ua-tracer="${ab}/report"`,
    "report-to": `{"group":"ua-tracer","max_age":86400,"endpoints":[{"url":"${ab}/report"}]}`,
    "content-security-policy-report-only": `style-src 'self'${thirdPartySource && ` ${thirdPartySource}`}; report-uri ${ab}/csp-report; report-to ua-tracer`,
    "speculation-rules": `"${ab}/speculation.json"`,
    "accept-ch": [
      "Sec-CH-UA",
      "Sec-CH-UA-Mobile",
      "Sec-CH-UA-Platform",
      "Sec-CH-UA-Platform-Version",
      "Sec-CH-UA-Arch",
      "Sec-CH-UA-Bitness",
      "Sec-CH-UA-Model",
      "Sec-CH-UA-Full-Version-List",
      "Sec-CH-UA-WoW64",
      "Sec-CH-UA-Form-Factors",
      "Sec-CH-Prefers-Color-Scheme",
      "Sec-CH-Prefers-Reduced-Motion",
      "Sec-CH-Prefers-Reduced-Transparency",
      "Sec-CH-DPR",
      "Sec-CH-Width",
      "Sec-CH-Viewport-Width",
      "Sec-CH-Viewport-Height",
      "Sec-CH-Device-Memory",
      "Save-Data",
      "Downlink",
      "ECT",
      "RTT",
    ].join(", "),
    "set-cookie": setCookie,
  };
  return new Response(
    homepageHtml({
      id,
      origin,
      secret,
      traces: filtered.slice(0, 100),
      uaGroups,
      uaFilter,
      totalTraces: totalTracesAll,
      distinctUas: aggResult.distinct,
      totalJsRan: aggResult.jsRanTotal,
      thirdPartyProbes: thirdParty ? thirdPartyProbeHtml(thirdParty, id, secret) : undefined,
      build,
    }),
    { headers: noStore(reportHeaders) },
  );
}

/** Query parameters handleTraces reads; the edge-cache key keeps only these. */
const HANDLETRACES_KEY_PARAMS = [
  "ua",
  "path",
  "js",
  "verified",
  "bot",
  "kind",
  "asn",
  "country",
  "proto",
  "window",
  "sec_cat",
  "uap",
  "p",
  "before",
] as const;

/** `/traces` runs ~6 D1 reads (COUNT, OFFSET page, aggregates, probe scans); serve it from the edge cache. */
async function handleTraces(
  req: Request,
  db: D1Database,
  build?: BuildInfo,
  cacheVersion?: string,
): Promise<Response> {
  return edgeCached(
    req,
    120,
    () => renderTraces(req, db, build, cacheVersion),
    cacheVersion,
    HANDLETRACES_KEY_PARAMS,
  );
}

async function renderTraces(
  req: Request,
  db: D1Database,
  build?: BuildInfo,
  cacheVersion?: string,
): Promise<Response> {
  const url = new URL(req.url);
  // Crawlers follow every filter and page link, so most URLs miss the page cache. These reads are
  // the same on all of them: share one copy per edge location instead of repeating them each time.
  const shared = <T>(name: string, load: () => Promise<T>) =>
    edgeCachedData(url.origin, name, HOME_DATA_TTL_SEC, load, cacheVersion);
  const uaFilter = url.searchParams.get("ua")?.trim() ?? "";
  const pathFilter = url.searchParams.get("path")?.trim() ?? "";
  const jsOnly = url.searchParams.get("js") === "1";
  const verified = url.searchParams.get("verified")?.trim() ?? "";
  const bot = url.searchParams.get("bot")?.trim() ?? "";
  const kind = url.searchParams.get("kind")?.trim() ?? "";
  const asnStr = url.searchParams.get("asn")?.trim() ?? "";
  const asnNum = asnStr ? Number(asnStr) : undefined;
  const country = url.searchParams.get("country")?.trim() ?? "";
  const proto = url.searchParams.get("proto")?.trim() ?? "";
  const winRaw = url.searchParams.get("window")?.trim() ?? "";
  const sinceMs = winRaw ? windowToSinceMs(parseTimeWindow(winRaw)) : undefined;
  const secCat = url.searchParams.get("sec_cat")?.trim() ?? "";
  const uaPage = Math.max(0, parseInt(url.searchParams.get("uap") ?? "0", 10) || 0);
  const reqPage = Math.max(0, parseInt(url.searchParams.get("p") ?? "0", 10) || 0);
  const before = url.searchParams.get("before")?.trim() || undefined;

  const [allTraces, aggResult, queried, allProbes, secProbes, secSummary] = await Promise.all([
    shared("home-recent", () => recentTraces(db, 200)),
    shared("home-ua-leaderboard", () => uaLeaderboard(db)),
    queryTraces(
      db,
      {
        ua: uaFilter || undefined,
        jsOnly,
        verified: verified || undefined,
        bot: bot || undefined,
        kind: kind || undefined,
        asn: asnNum,
        country: country || undefined,
        proto: proto || undefined,
        sinceMs,
        limit: 50,
        offset: reqPage * 50,
        before,
      },
      { unfilteredTotal: () => shared("traces-total", () => tracesTotal(db)) },
    ),
    shared("traces-probes", () => recentProbes(db, 400)),
    secCat
      ? recentSecurityProbes(db, { category: secCat, limit: 100 })
      : shared("traces-security-probes", () => recentSecurityProbes(db, { limit: 100 })),
    shared("security-summary:all", () => securityProbeSummarySnapshot(db, "all")),
  ]);

  const { entries: uaEntriesAll, total: totalTracesAll } = aggResult;
  const uaEntries = uaFilter
    ? uaEntriesAll.filter(([ua]) => (ua || "").toLowerCase().includes(uaFilter.toLowerCase()))
    : uaEntriesAll;

  const probes = allProbes.filter((pr) => {
    const uaOk = !uaFilter || (pr.ua || "").toLowerCase().includes(uaFilter.toLowerCase());
    const pathOk = !pathFilter || pr.path.toLowerCase().includes(pathFilter.toLowerCase());
    return uaOk && pathOk;
  });
  const pathGroups = new Map<string, { count: number; uas: Set<string> }>();
  const uaScopedProbes = allProbes.filter(
    (pr) => !uaFilter || (pr.ua || "").toLowerCase().includes(uaFilter.toLowerCase()),
  );
  for (const pr of uaScopedProbes) {
    const g = pathGroups.get(pr.path) ?? { count: 0, uas: new Set<string>() };
    g.count++;
    g.uas.add(pr.ua || "(no user-agent)");
    pathGroups.set(pr.path, g);
  }
  const pathEntries = [...pathGroups.entries()]
    .map(([p, g]) => [p, { count: g.count, uas: g.uas.size }] as const)
    .sort((a, b) => b[1].count - a[1].count);

  console.log(
    `[traces] list: ${allTraces.length} recent, ${queried.traces.length}${queried.hasMore ? "+" : ""} matched, ${uaEntries.length} UAs, ${allProbes.length} probes (${probes.length} shown), uaFilter="${uaFilter}" pathFilter="${pathFilter}" uap=${uaPage} p=${reqPage}`,
  );
  return new Response(
    tracesPageHtml({
      traces: queried.traces,
      totalFiltered: queried.total,
      hasMoreTraces: queried.hasMore,
      nextBefore: queried.nextBefore,
      currentBefore: before,
      distinctUas: uaFilter ? undefined : aggResult.distinct,
      allTraces,
      uaEntries,
      uaFilter,
      pathFilter,
      jsOnly,
      totalTraces: totalTracesAll,
      uaPage,
      reqPage,
      probes,
      pathEntries,
      filters: {
        verified: verified || undefined,
        bot: bot || undefined,
        kind: kind || undefined,
        asn: asnStr || undefined,
        country: country || undefined,
        proto: proto || undefined,
        window: winRaw || undefined,
        secCategory: secCat || undefined,
      },
      securityProbes: secProbes,
      securitySummary: secSummary,
      build,
    }),
    { headers: noStore({ "content-type": "text/html; charset=utf-8" }) },
  );
}

function traceNotFoundHtml(id: string, build?: BuildInfo): Response {
  return new Response(
    pageShell(
      "trace not found",
      `<h2>Trace not found</h2><p>No trace with id <code>${escapeHtml(
        id,
      )}</code>.</p><p><a href="/">← back</a></p>`,
      "/traces",
      "",
      build,
    ),
    { status: 404, headers: { "content-type": "text/html; charset=utf-8" } },
  );
}

async function handleTrace(db: D1Database, id: string, build?: BuildInfo): Promise<Response> {
  if (!PROBE_SEGMENT.test(id)) return traceNotFoundHtml(id, build);
  const trace = await getTrace(db, id);
  if (!trace) return traceNotFoundHtml(id, build);
  const [hits, follows] = await Promise.all([listHits(db, id), markdownFollows(db, trace)]);
  const baseline = await traceBaselineComparison(
    db,
    {
      ua: trace.ua,
      botName: trace.verified?.bot ?? null,
      assetCount: hits.filter((h) => h.kind !== "homepage").length,
      jsRan: hits.some((h) => h.kind === "js-ran"),
    },
    { familyBaselines: () => familyBaselinesSnapshot(db) },
  );
  return new Response(
    traceDetailHtml(trace, hits, {
      baseline,
      build,
      markdownHtml: follows ? markdownFollowsHtml(follows, trace.ts) : "",
    }),
    {
      headers: noStore({ "content-type": "text/html; charset=utf-8" }),
    },
  );
}

async function handleApiTrace(db: D1Database, id: string): Promise<Response> {
  if (!PROBE_SEGMENT.test(id)) {
    return new Response(JSON.stringify({ error: "not found" }), {
      status: 404,
      headers: noStore({ "content-type": "application/json" }),
    });
  }
  const trace = await getTrace(db, id);
  if (!trace) {
    return new Response(JSON.stringify({ error: "not found" }), {
      status: 404,
      headers: noStore({ "content-type": "application/json" }),
    });
  }
  const [hits, follows] = await Promise.all([listHits(db, id), markdownFollows(db, trace)]);
  const shown = publicTrace(trace, hits);
  const { secret: _secret, ...safeTrace } = shown.trace;
  const safeHits = shown.hits.map((h) => ({
    ...h,
    headers: redactHeaders(h.headers),
  }));
  return new Response(
    JSON.stringify({
      trace: { ...safeTrace, headers: redactHeaders(safeTrace.headers) },
      hits: safeHits,
      ...(follows ? { markdown: follows } : {}),
    }),
    { headers: noStore({ "content-type": "application/json" }) },
  );
}

/** Query parameters handleApiTraces reads; the edge-cache key keeps only these. */
const HANDLEAPITRACES_KEY_PARAMS = [
  "ua",
  "js",
  "verified",
  "bot",
  "kind",
  "asn",
  "country",
  "proto",
  "window",
  "limit",
  "offset",
  "before",
  "format",
] as const;

/** `/api/traces` (JSON/CSV) from the edge cache. */
async function handleApiTraces(
  req: Request,
  db: D1Database,
  cacheVersion?: string,
): Promise<Response> {
  return edgeCached(
    req,
    60,
    () => renderApiTraces(req, db),
    cacheVersion,
    HANDLEAPITRACES_KEY_PARAMS,
  );
}

async function renderApiTraces(req: Request, db: D1Database): Promise<Response> {
  const url = new URL(req.url);
  const ua = url.searchParams.get("ua")?.trim() || undefined;
  const jsOnly = url.searchParams.get("js") === "1";
  const verified = url.searchParams.get("verified")?.trim() || undefined;
  const bot = url.searchParams.get("bot")?.trim() || undefined;
  const kind = url.searchParams.get("kind")?.trim() || undefined;
  const asnRaw = url.searchParams.get("asn")?.trim();
  const asn = asnRaw ? Number(asnRaw) : undefined;
  const country = url.searchParams.get("country")?.trim() || undefined;
  const proto = url.searchParams.get("proto")?.trim() || undefined;
  const winRaw = url.searchParams.get("window")?.trim();
  const sinceMs = winRaw ? windowToSinceMs(parseTimeWindow(winRaw)) : undefined;
  const limit = Math.min(
    Math.max(1, parseInt(url.searchParams.get("limit") ?? "100", 10) || 100),
    200,
  );
  const offset = Math.max(0, parseInt(url.searchParams.get("offset") ?? "0", 10) || 0);
  const before = url.searchParams.get("before")?.trim() || undefined;
  const format = url.searchParams.get("format");

  const result = await queryTraces(
    db,
    {
      ua,
      jsOnly,
      verified,
      bot,
      kind,
      asn,
      country,
      proto,
      sinceMs,
      limit,
      offset,
      before,
    },
    { unfilteredTotal: () => tracesTotal(db) },
  );

  if (format === "csv") {
    return new Response(tracesToCsv(result.traces), {
      headers: noStore({
        "content-type": "text/csv; charset=utf-8",
        "content-disposition": 'attachment; filename="ua-tracer-traces.csv"',
      }),
    });
  }

  return new Response(
    JSON.stringify({
      ...(result.total !== undefined ? { total: result.total } : {}),
      limit,
      ...(before ? { before } : { offset }),
      hasMore: result.hasMore,
      ...(result.nextBefore ? { nextBefore: result.nextBefore } : {}),
      traces: result.traces.map(publicTraceStats),
    }),
    { headers: noStore({ "content-type": "application/json" }) },
  );
}

function parseMatrixFilterParam(raw: string | null): MatrixFilter {
  if (raw === "bots" || raw === "js" || raw === "spoofed" || raw === "datacenter") return raw;
  return "all";
}

function parseSecurityCategoryParam(raw: string | null): SecurityProbeCategory | undefined {
  if (
    raw === "secrets" ||
    raw === "cms-exploit" ||
    raw === "admin-debug" ||
    raw === "backup-archive" ||
    raw === "injection-traversal" ||
    raw === "cloud-metadata"
  ) {
    return raw;
  }
  return undefined;
}

async function fetchStatsSnapshot(db: D1Database, url: URL) {
  const win = parseTimeWindow(url.searchParams.get("window"));
  const sinceMs = windowToSinceMs(win);
  const days = win === "24h" ? 2 : win === "7d" ? 7 : win === "30d" ? 30 : 90;
  const groupBy: MatrixGroupBy = url.searchParams.get("groupBy") === "raw" ? "raw" : "family";
  const filter = parseMatrixFilterParam(url.searchParams.get("filter"));
  const hideEmpty = url.searchParams.get("hideEmpty") === "1";

  const [agg, matrix, spoofing, series, network, secSummary, cohorts, asnBreakdown, mediaEnv] =
    await Promise.all([
      uaLeaderboard(db),
      crawlerCapabilityMatrix(db, { sinceMs, groupBy, filter, hideEmpty }),
      botSpoofingReport(db, { sinceMs }),
      dailyActivitySeries(db, { days }),
      protocolAndNetworkBreakdown(db, { sinceMs }),
      securityProbeSummarySnapshot(db, win),
      cohortDailySeries(db, { days }),
      asnSpoofingBreakdown(db, { sinceMs }),
      mediaEnvironmentBreakdown(db, { sinceMs }),
    ]);

  return {
    win,
    groupBy,
    filter,
    hideEmpty,
    agg,
    matrix,
    spoofing,
    series,
    network,
    secSummary,
    cohorts,
    asnBreakdown,
    mediaEnv,
  };
}

async function handleReports(
  req: Request,
  db: D1Database,
  build?: BuildInfo,
  cacheVersion?: string,
): Promise<Response> {
  return edgeCached(
    req,
    60,
    async () => {
      const s = await fetchStatsSnapshot(db, new URL(req.url));
      return new Response(
        reportsPageHtml({
          window: s.win,
          totalTraces: s.mediaEnv.totalTraces,
          allTimeTraces: s.agg.total,
          matrix: s.matrix,
          spoofing: s.spoofing,
          series: s.series,
          network: s.network,
          securitySummary: s.secSummary,
          cohorts: s.cohorts,
          asnBreakdown: s.asnBreakdown,
          mediaEnv: s.mediaEnv,
          groupBy: s.groupBy,
          filter: s.filter,
          hideEmpty: s.hideEmpty,
          build,
        }),
        { headers: { "content-type": "text/html; charset=utf-8" } },
      );
    },
    cacheVersion,
  );
}

async function handleApiStats(
  req: Request,
  db: D1Database,
  cacheVersion?: string,
): Promise<Response> {
  return edgeCached(
    req,
    60,
    async () => {
      const s = await fetchStatsSnapshot(db, new URL(req.url));
      return new Response(
        JSON.stringify({
          window: s.win,
          totalTraces: s.mediaEnv.totalTraces,
          allTimeTraces: s.agg.total,
          distinctUas: s.agg.distinct,
          groupBy: s.groupBy,
          filter: s.filter,
          hideEmpty: s.hideEmpty,
          matrix: s.matrix,
          spoofing: s.spoofing,
          daily: s.series,
          cohorts: s.cohorts,
          asnBreakdown: s.asnBreakdown,
          mediaEnv: s.mediaEnv,
          network: s.network,
          security: s.secSummary,
        }),
        { headers: { "content-type": "application/json" } },
      );
    },
    cacheVersion,
  );
}

/** Query parameters handleApiSecurityProbes reads; the edge-cache key keeps only these. */
const HANDLEAPISECURITYPROBES_KEY_PARAMS = [
  "category",
  "asn",
  "window",
  "limit",
  "format",
] as const;

/** `/api/security-probes` (four security_probes scans) from the edge cache. */
async function handleApiSecurityProbes(
  req: Request,
  db: D1Database,
  cacheVersion?: string,
): Promise<Response> {
  return edgeCached(
    req,
    120,
    () => renderApiSecurityProbes(req, db),
    cacheVersion,
    HANDLEAPISECURITYPROBES_KEY_PARAMS,
  );
}

async function renderApiSecurityProbes(req: Request, db: D1Database): Promise<Response> {
  const url = new URL(req.url);
  const category = parseSecurityCategoryParam(url.searchParams.get("category")?.trim() ?? null);
  const asnRaw = url.searchParams.get("asn")?.trim();
  const asn = asnRaw ? Number(asnRaw) : undefined;
  const winRaw = url.searchParams.get("window")?.trim();
  const win = winRaw ? parseTimeWindow(winRaw) : "7d";
  const sinceMs = winRaw ? windowToSinceMs(win) : undefined;
  const hours = win === "24h" ? 24 : win === "7d" ? 72 : 168;
  const limit = Math.min(
    Math.max(1, parseInt(url.searchParams.get("limit") ?? "100", 10) || 100),
    500,
  );
  const format = url.searchParams.get("format");

  const [summary, probes, hourly, campaigns] = await Promise.all([
    securityProbeSummarySnapshot(db, winRaw ? win : "all"),
    recentSecurityProbes(db, { category, asn, sinceMs, limit }),
    securityProbeHourlySeries(db, { sinceMs, hours }),
    securityProbeCampaigns(db, { sinceMs, limit: 30 }),
  ]);

  if (format === "csv") {
    return new Response(securityProbesToCsv(probes), {
      headers: noStore({
        "content-type": "text/csv; charset=utf-8",
        "content-disposition": 'attachment; filename="ua-tracer-security-probes.csv"',
      }),
    });
  }

  return new Response(
    JSON.stringify({
      summary,
      probes: probes.map(hideIp),
      hourly,
      campaigns: campaigns.map(hideIp),
    }),
    { headers: noStore({ "content-type": "application/json" }) },
  );
}

async function handleSecurity(
  req: Request,
  db: D1Database,
  build?: BuildInfo,
  cacheVersion?: string,
): Promise<Response> {
  return edgeCached(
    req,
    60,
    async () => {
      const url = new URL(req.url);
      const win = parseTimeWindow(url.searchParams.get("window"));
      const sinceMs = windowToSinceMs(win);
      const hours = win === "24h" ? 24 : win === "7d" ? 72 : 168;
      const category = parseSecurityCategoryParam(url.searchParams.get("category")?.trim() ?? null);

      const [summary, probes, hourly, campaigns] = await Promise.all([
        securityProbeSummarySnapshot(db, win),
        recentSecurityProbes(db, { category, sinceMs, limit: 100 }),
        securityProbeHourlySeries(db, { sinceMs, hours }),
        securityProbeCampaigns(db, { sinceMs, limit: 30 }),
      ]);

      return new Response(
        securityPageHtml({
          window: win,
          summary,
          probes,
          hourly,
          campaigns,
          activeCategory: category,
          build,
        }),
        { headers: { "content-type": "text/html; charset=utf-8" } },
      );
    },
    cacheVersion,
  );
}

async function handleAgent(
  req: Request,
  db: D1Database,
  rawSlug: string,
  build?: BuildInfo,
  cacheVersion?: string,
): Promise<Response> {
  const slug = rawSlug.trim().toLowerCase();
  if (!resolveAgentFamilyBySlug(slug)) {
    return new Response("Not found", { status: 404 });
  }
  return edgeCached(
    req,
    120,
    async () => {
      const url = new URL(req.url);
      const win = parseTimeWindow(url.searchParams.get("window") ?? "30d");
      const sinceMs = windowToSinceMs(win);
      const profile = await agentProfileReport(db, slug, { sinceMs });
      if (!profile) {
        return new Response("Not found", { status: 404 });
      }
      return new Response(
        agentPageHtml({
          profile,
          window: win,
          otherFamilies: [...KNOWN_AGENT_FAMILIES],
          build,
        }),
        { headers: { "content-type": "text/html; charset=utf-8" } },
      );
    },
    cacheVersion,
  );
}

async function handleApiAgent(req: Request, db: D1Database, rawSlug: string): Promise<Response> {
  const slug = rawSlug.trim().toLowerCase();
  if (!resolveAgentFamilyBySlug(slug)) {
    return new Response(JSON.stringify({ error: "not found" }), {
      status: 404,
      headers: noStore({ "content-type": "application/json" }),
    });
  }
  return edgeCached(req, 120, async () => {
    const url = new URL(req.url);
    const win = parseTimeWindow(url.searchParams.get("window") ?? "30d");
    const sinceMs = windowToSinceMs(win);
    const profile = await agentProfileReport(db, slug, { sinceMs });
    if (!profile) {
      return new Response(JSON.stringify({ error: "not found" }), {
        status: 404,
        headers: noStore({ "content-type": "application/json" }),
      });
    }
    return new Response(
      JSON.stringify({
        window: win,
        ...profile,
        recentTraces: profile.recentTraces.map(publicTraceStats),
      }),
      { headers: { "content-type": "application/json" } },
    );
  });
}

async function handleCompare(
  req: Request,
  db: D1Database,
  build?: BuildInfo,
  cacheVersion?: string,
): Promise<Response> {
  return edgeCached(
    req,
    120,
    async () => {
      const url = new URL(req.url);
      const slugA = (url.searchParams.get("a")?.trim() || "googlebot").toLowerCase();
      const slugB = (url.searchParams.get("b")?.trim() || "claudebot").toLowerCase();
      const win = parseTimeWindow(url.searchParams.get("window") ?? "30d");
      const sinceMs = windowToSinceMs(win);
      const comparison = await compareAgentsReport(db, slugA, slugB, { sinceMs });
      return new Response(
        comparePageHtml({
          comparison,
          slugA,
          slugB,
          window: win,
          availableFamilies: [...KNOWN_AGENT_FAMILIES],
          build,
        }),
        { headers: { "content-type": "text/html; charset=utf-8" } },
      );
    },
    cacheVersion,
  );
}

async function handleOgTrace(req: Request, db: D1Database, id: string): Promise<Response> {
  if (!PROBE_SEGMENT.test(id)) {
    return new Response("Not found", { status: 404 });
  }
  return edgeCached(req, 120, async () => {
    const trace = await getTrace(db, id);
    if (!trace) return new Response("Not found", { status: 404 });
    const hits = await listHits(db, id);
    return new Response(traceOgSvg(trace, hits), {
      headers: { "content-type": "image/svg+xml; charset=utf-8" },
    });
  });
}

async function handleOgAgent(req: Request, db: D1Database, rawSlug: string): Promise<Response> {
  const slug = rawSlug.trim().toLowerCase();
  if (!resolveAgentFamilyBySlug(slug)) {
    return new Response("Not found", { status: 404 });
  }
  return edgeCached(req, 300, async () => {
    const profile = await agentProfileReport(db, slug, { sinceMs: windowToSinceMs("30d") });
    if (!profile) return new Response("Not found", { status: 404 });
    return new Response(agentOgSvg(profile), {
      headers: { "content-type": "image/svg+xml; charset=utf-8" },
    });
  });
}

async function handleAbout(
  req: Request,
  build?: BuildInfo,
  cacheVersion?: string,
): Promise<Response> {
  return edgeCached(
    req,
    3600,
    async () =>
      new Response(aboutPageHtml(build), {
        headers: { "content-type": "text/html; charset=utf-8" },
      }),
    cacheVersion,
  );
}

function parseChangeSeverityParam(raw: string | null): ChangeSeverity | undefined {
  if (raw === "major" || raw === "notable") return raw;
  return undefined;
}

function parseChangeTypeParam(raw: string | null): ChangeType | undefined {
  if (raw === "breakthrough" || raw === "increase" || raw === "decrease") return raw;
  return undefined;
}

async function handleChanges(
  req: Request,
  env: Env,
  build?: BuildInfo,
  cacheVersion?: string,
): Promise<Response> {
  return edgeCached(
    req,
    60,
    async () => {
      const url = new URL(req.url);
      const rawFamily = url.searchParams.get("bot")?.trim().toLowerCase();
      const family = rawFamily && resolveAgentFamilyBySlug(rawFamily) ? rawFamily : undefined;
      const severity = parseChangeSeverityParam(url.searchParams.get("severity")?.trim() ?? null);
      const changeType = parseChangeTypeParam(url.searchParams.get("type")?.trim() ?? null);
      const data = await listCapabilityChanges(env.DB, {
        family,
        severity,
        changeType,
        limit: 50,
      });
      return new Response(
        changesPageHtml({
          changes: data.changes,
          total: data.total,
          warmingUpKinds: data.warmingUpKinds,
          filters: { family, severity, changeType },
          emailConfigured: Boolean(env.EMAIL),
          build,
        }),
        { headers: { "content-type": "text/html; charset=utf-8" } },
      );
    },
    cacheVersion,
  );
}

async function handleChangesXml(
  req: Request,
  db: D1Database,
  cacheVersion?: string,
): Promise<Response> {
  return edgeCached(
    req,
    60,
    async () => {
      const url = new URL(req.url);
      const rawFamily = url.searchParams.get("bot")?.trim().toLowerCase();
      const family = rawFamily && resolveAgentFamilyBySlug(rawFamily) ? rawFamily : undefined;
      const data = await listCapabilityChanges(db, { family, limit: 50 });
      return new Response(changesAtomXml(data.changes, CANONICAL_ORIGIN), {
        headers: { "content-type": "application/atom+xml; charset=utf-8" },
      });
    },
    cacheVersion,
  );
}

async function handleApiChanges(
  req: Request,
  db: D1Database,
  cacheVersion?: string,
): Promise<Response> {
  return edgeCached(
    req,
    60,
    async () => {
      const url = new URL(req.url);
      const rawFamily = url.searchParams.get("bot")?.trim().toLowerCase();
      const family = rawFamily && resolveAgentFamilyBySlug(rawFamily) ? rawFamily : undefined;
      const severity = parseChangeSeverityParam(url.searchParams.get("severity")?.trim() ?? null);
      const changeType = parseChangeTypeParam(url.searchParams.get("type")?.trim() ?? null);
      const limit = Math.min(
        Math.max(1, parseInt(url.searchParams.get("limit") ?? "50", 10) || 50),
        100,
      );
      const offset = Math.max(0, parseInt(url.searchParams.get("offset") ?? "0", 10) || 0);
      const data = await listCapabilityChanges(db, {
        family,
        severity,
        changeType,
        limit,
        offset,
      });
      return new Response(
        JSON.stringify({
          total: data.total,
          limit,
          offset,
          changes: data.changes,
          warmingUpKinds: data.warmingUpKinds.map((k) => ({
            kind: k.kind,
            label: k.label,
            introducedAt: new Date(k.introducedAtMs).toISOString(),
          })),
          trackedKinds: TRACKED_CHANGE_KINDS.map((k) => k.kind),
        }),
        { headers: { "content-type": "application/json" } },
      );
    },
    cacheVersion,
  );
}

async function handleApiSubscriptions(
  req: Request,
  env: Env,
  ip: string,
  trustedIp: string | null,
  build?: BuildInfo,
): Promise<Response> {
  const ct = (req.headers.get("content-type") ?? "").toLowerCase();
  const accept = (req.headers.get("accept") ?? "").toLowerCase();
  const wantsJson = ct.includes("application/json") || accept.includes("application/json");

  const bodyText = await readBoundedBody(req, 8192);
  if (bodyText === null) {
    if (wantsJson) return payloadTooLarge(8192);
    return new Response(
      subscriptionResultPageHtml({
        heading: "Subscription request too large",
        message: "Request body exceeded the 8 KiB limit.",
        ok: false,
        build,
      }),
      { status: 413, headers: noStore({ "content-type": "text/html; charset=utf-8" }) },
    );
  }

  let channel = "";
  let target = "";
  let botFilter: string | string[] | undefined;
  let spoofTopic = false;

  if (ct.includes("application/json")) {
    try {
      const parsed = JSON.parse(bodyText) as Record<string, unknown>;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        if (typeof parsed.channel === "string") channel = parsed.channel;
        if (typeof parsed.target === "string") target = parsed.target;
        if (typeof parsed.botFilter === "string" || Array.isArray(parsed.botFilter)) {
          botFilter = parsed.botFilter as string | string[];
        }
        const topics = parsed.topics;
        spoofTopic = Array.isArray(topics) && topics.includes(SPOOF_TOPIC);
      }
    } catch {
      return new Response(JSON.stringify({ ok: false, message: "Invalid JSON body." }), {
        status: 400,
        headers: noStore({ "content-type": "application/json" }),
      });
    }
  } else {
    const params = new URLSearchParams(bodyText);
    channel = params.get("channel") ?? "";
    target = params.get("target") ?? "";
    botFilter = params.get("botFilter") ?? undefined;
    spoofTopic = params.getAll("topics").includes(SPOOF_TOPIC);
  }

  const result = await createSubscription(
    env.DB,
    { channel, target, botFilter, topics: spoofTopic ? ["changes", SPOOF_TOPIC] : ["changes"] },
    {
      email: env.EMAIL,
      peerIp: trustedIp ?? ip,
      origin: CANONICAL_ORIGIN,
    },
  );

  if (wantsJson) {
    return new Response(JSON.stringify(result), {
      status: result.statusCode,
      headers: noStore({ "content-type": "application/json" }),
    });
  }

  const heading = result.ok
    ? result.channel === "webhook"
      ? "Webhook activated"
      : "Check your email"
    : "Could not create subscription";
  return new Response(
    subscriptionResultPageHtml({
      heading,
      message: result.message,
      ok: result.ok,
      subscriptionResult: result,
      build,
    }),
    {
      status: result.statusCode,
      headers: noStore({ "content-type": "text/html; charset=utf-8" }),
    },
  );
}

async function handleChangeConfirm(
  db: D1Database,
  token: string,
  build?: BuildInfo,
): Promise<Response> {
  const res = await confirmSubscription(db, token);
  if (!res.ok) {
    return new Response(
      subscriptionResultPageHtml({
        heading: "Confirmation link invalid or already used",
        message:
          "This confirmation token is invalid, expired, or has already been confirmed. You can request a fresh subscription on /changes.",
        ok: false,
        build,
      }),
      { status: 404, headers: noStore({ "content-type": "text/html; charset=utf-8" }) },
    );
  }
  const scopeDesc = res.botFilter ? `filtered to ${res.botFilter}` : "all verified bots";
  return new Response(
    subscriptionResultPageHtml({
      heading: "Email subscription confirmed",
      message: `Your alert subscription (${scopeDesc}) is now active. Every alert email includes a one-click unsubscribe link.`,
      ok: true,
      build,
    }),
    { status: 200, headers: noStore({ "content-type": "text/html; charset=utf-8" }) },
  );
}

async function handleChangeUnsubscribe(
  req: Request,
  db: D1Database,
  token: string,
  build?: BuildInfo,
): Promise<Response> {
  const ok = await unsubscribeByToken(db, token);
  const status = ok ? 200 : 404;
  if (req.method === "POST") {
    return new Response(JSON.stringify({ ok, unsubscribed: ok }), {
      status,
      headers: noStore({ "content-type": "application/json" }),
    });
  }
  return new Response(
    subscriptionResultPageHtml({
      heading: ok ? "Unsubscribed" : "Unsubscribe link not found",
      message: ok
        ? "Your alert subscription has been deactivated. No further alerts will be sent."
        : "This unsubscribe token is invalid or no longer recognized.",
      ok,
      build,
    }),
    { status, headers: noStore({ "content-type": "text/html; charset=utf-8" }) },
  );
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

const READ_METHODS = ["GET", "HEAD", "OPTIONS"];
const PROBE_METHODS = ["GET", "HEAD", "POST", "OPTIONS"];

function allowedMethodsFor(path: string): string[] | null {
  if (
    path === "/" ||
    path === "/about" ||
    path === "/about/" ||
    path === "/changes" ||
    path === "/changes/" ||
    path === "/changes.xml" ||
    path === "/drift.xml" ||
    path === "/favicon.ico" ||
    path === "/reports" ||
    path === "/security" ||
    path === "/compare" ||
    path === "/realtime" ||
    path === "/realtime/" ||
    path === "/static/trace-live.js" ||
    path === "/static/realtime.js" ||
    path === "/static/third-party.js" ||
    path === "/api/traces" ||
    path === "/api/stats" ||
    path === "/api/drift" ||
    path === "/api/realtime" ||
    path === "/robots-scorecard" ||
    path === "/api/robots-scorecard" ||
    path === "/capabilities" ||
    path === "/api/capabilities" ||
    path === "/spoofing" ||
    path === "/spoofing.xml" ||
    path === "/api/spoofing-alerts" ||
    path === "/dataset" ||
    path === "/api/changes" ||
    path === "/api/security-probes"
  ) {
    return READ_METHODS;
  }
  if (path === "/api/subscriptions" || path === "/api/test-links") {
    return ["POST", "OPTIONS"];
  }
  if (path === "/links" || /^\/links\/[^/]+$/.test(path) || /^\/api\/links\/[^/]+$/.test(path)) {
    return READ_METHODS;
  }
  if (path === "/traces" || path === "/traces/") return READ_METHODS;
  if (
    /^\/trace\/[^/]+$/.test(path) ||
    /^\/api\/trace\/[^/]+$/.test(path) ||
    /^\/agent\/[^/]+$/.test(path) ||
    /^\/api\/agent\/[^/]+$/.test(path) ||
    /^\/og\/trace\/[^/]+\.svg$/.test(path) ||
    /^\/og\/agent\/[^/]+\.svg$/.test(path) ||
    /^\/changes\/confirm\/[^/]+$/.test(path)
  ) {
    return READ_METHODS;
  }
  if (/^\/changes\/unsubscribe\/[^/]+$/.test(path)) {
    return ["GET", "HEAD", "POST", "OPTIONS"];
  }
  if (/^\/r\/[^/]+\/.+/.test(path) || /^\/r-disallowed\/[^/]+\/.+/.test(path)) {
    return PROBE_METHODS;
  }
  if (path === "/sitemap.xml" || path === "/sitemap_index.xml") return READ_METHODS;
  if (isMarkdownProbePath(path) || path === markdownPath("/")) return READ_METHODS;
  if (path.startsWith("/data/v1/")) return READ_METHODS;
  if (isFabricPath(path)) return fabricMethodsFor(path);
  if (wellKnownResponse(path, "") !== null) return READ_METHODS;
  return null;
}

function wellKnownResponse(path: string, origin: string): Response | null {
  const p = path.toLowerCase();
  const txt = (body: string) =>
    new Response(body, {
      headers: noStore({ "content-type": "text/plain; charset=utf-8" }),
    });
  if (p === "/robots.txt") {
    return txt(
      `User-agent: *\nAllow: /\nDisallow: /r-disallowed/\nSitemap: ${origin}/sitemap.xml\n`,
    );
  }
  if (p === "/llms.txt" || p === "/llms-full.txt") {
    return txt(llmsTxtBody(origin));
  }
  if (
    p.startsWith("/.well-known/") ||
    p === "/ai.txt" ||
    p === "/humans.txt" ||
    p === "/security.txt" ||
    p === "/apple-app-site-association"
  ) {
    return txt("ua-tracer: this path is tracked but not otherwise served.\n");
  }
  return null;
}

async function buildSitemap(db: D1Database, origin: string): Promise<string> {
  const recent = await recentTraces(db, 200);
  const now = new Date().toISOString();
  const urls: { loc: string; priority: string; lastmod?: string }[] = [];

  urls.push({ loc: `${origin}/`, priority: "1.0", lastmod: now });
  urls.push({ loc: `${origin}/traces`, priority: "0.9", lastmod: now });
  urls.push({ loc: `${origin}/reports`, priority: "0.8", lastmod: now });
  urls.push({ loc: `${origin}/realtime`, priority: "0.7", lastmod: now });
  urls.push({ loc: `${origin}/changes`, priority: "0.8", lastmod: now });
  urls.push({ loc: `${origin}/changes.xml`, priority: "0.6", lastmod: now });
  urls.push({ loc: `${origin}/drift.xml`, priority: "0.6", lastmod: now });
  urls.push({ loc: `${origin}/robots-scorecard`, priority: "0.7", lastmod: now });
  urls.push({ loc: `${origin}/capabilities`, priority: "0.8", lastmod: now });
  urls.push({ loc: `${origin}/spoofing`, priority: "0.7", lastmod: now });
  urls.push({ loc: `${origin}/dataset`, priority: "0.6", lastmod: now });
  urls.push({ loc: `${origin}/compare`, priority: "0.7", lastmod: now });
  urls.push({ loc: `${origin}/security`, priority: "0.7", lastmod: now });
  urls.push({ loc: `${origin}/about`, priority: "0.7", lastmod: now });
  for (const fam of KNOWN_AGENT_FAMILIES.slice(0, 14)) {
    urls.push({ loc: `${origin}/agent/${encodeURIComponent(fam.slug)}`, priority: "0.6" });
  }

  const wellKnownPaths = [
    "/robots.txt",
    "/sitemap.xml",
    "/llms.txt",
    "/.well-known/",
    "/security.txt",
    "/ai-plugin.json",
    "/ai.txt",
    "/humans.txt",
    "/favicon.ico",
  ];
  for (const wk of wellKnownPaths) {
    urls.push({
      loc: `${origin}/traces?path=${encodeURIComponent(wk)}`,
      priority: "0.5",
    });
  }

  const knownBots = [
    "Googlebot",
    "GPTBot",
    "ClaudeBot",
    "Claude-Web",
    "PerplexityBot",
    "Bingbot",
    "Bytespider",
    "Amazonbot",
    "CCBot",
    "Applebot",
    "facebookexternalhit",
  ];
  const seenBots = new Set<string>(knownBots);
  for (const t of recent) {
    const ua = t.ua || "";
    const m = ua.match(/([A-Za-z][A-Za-z0-9-]*[Bb]ot)/);
    if (m) seenBots.add(m[1]);
  }
  for (const bot of seenBots) {
    urls.push({
      loc: `${origin}/traces?ua=${encodeURIComponent(bot)}`,
      priority: "0.4",
    });
  }

  const body = urls
    .map(
      (u) =>
        `  <url><loc>${escapeHtml(u.loc)}</loc>${
          u.lastmod ? `<lastmod>${u.lastmod}</lastmod>` : ""
        }<priority>${u.priority}</priority></url>`,
    )
    .join("\n");
  return `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${body}
</urlset>
`;
}

function buildInfoFromEnv(env: Env): BuildInfo {
  const commit =
    parseGitCommit(env.GIT_COMMIT) ??
    parseGitCommit(env.WORKERS_CI_COMMIT_SHA) ??
    parseGitCommit(env.CF_VERSION_METADATA?.tag);
  return createBuildInfo({
    commit,
    versionId: env.CF_VERSION_METADATA?.id ?? null,
    timestamp: env.CF_VERSION_METADATA?.timestamp ?? null,
  });
}

function cacheVersionFor(build: BuildInfo): string | undefined {
  return build.commit ?? build.versionId ?? undefined;
}

const isRedirectedHost = (hostname: string) =>
  /\.(?:workers\.dev|deno\.net|deno\.dev)$/.test(hostname);

async function routeHandler(req: Request, env: Env, ctx?: HandlerContext): Promise<Response> {
  const url = new URL(req.url);
  const path = url.pathname;
  const ip = clientIp(req, ctx);
  const build = buildInfoFromEnv(env);
  const cacheVersion = cacheVersionFor(build);
  console.log(
    `[req] ${req.method} ${path} ip=${ip.slice(0, 80)} ua="${(
      req.headers.get("user-agent") ?? ""
    ).slice(0, 80)}"`,
  );

  // Health check. Exempt from canonical redirect and method gate.
  if (path === "/api/health" || path === "/health" || path === "/healthz") {
    const repair = await repairHealth(env.DB, { env });
    return new Response(
      JSON.stringify({
        ok: !repair.stale,
        ts: Date.now(),
        build: build.versionId,
        commit: build.commit,
        shortCommit: build.shortCommit,
        commitUrl: build.commitUrl,
        buildTimestamp: build.timestamp,
        repair,
      }),
      { headers: noStore({ "content-type": "application/json" }) },
    );
  }

  // Canonical-domain redirect: workers.dev and legacy deno deploy hosts redirect to uatracer.com.
  if (isRedirectedHost(url.hostname)) {
    return new Response(null, {
      status: 301,
      headers: { location: `${CANONICAL_ORIGIN}${path}${url.search}` },
    });
  }

  // Method contract (ua-tracer-9jp).
  const allowedMethods = allowedMethodsFor(path);
  if (allowedMethods && (req.method === "OPTIONS" || !allowedMethods.includes(req.method))) {
    const isOptions = req.method === "OPTIONS";
    return new Response(null, {
      status: isOptions ? 204 : 405,
      headers: noStore({ allow: allowedMethods.join(", ") }),
    });
  }

  if (path === "/static/trace-live.js") {
    return new Response(TRACE_LIVE_JS, {
      headers: {
        "content-type": "text/javascript; charset=utf-8",
        "cache-control": "public, max-age=3600",
      },
    });
  }
  if (path === "/static/realtime.js") {
    return new Response(REALTIME_CLIENT_JS, {
      headers: {
        "content-type": "text/javascript; charset=utf-8",
        "cache-control": "public, max-age=3600",
      },
    });
  }

  if (path === "/static/third-party.js") {
    return new Response(THIRD_PARTY_JS, {
      headers: {
        "content-type": "text/javascript; charset=utf-8",
        "cache-control": "public, max-age=3600",
      },
    });
  }

  if (path === "/favicon.ico") {
    await afterResponse(ctx, "probe", () => logProbe(env.DB, path, req, ip, ctx?.cf));
    return new Response(ICO_FAVICON, {
      headers: { "content-type": "image/x-icon", "cache-control": "max-age=86400" },
    });
  }

  // Asset probes: /r/{id}/{secret}/{asset} (new), /r/{id}/{asset} (legacy), and robots-disallowed trap
  const assetMatchSecret = path.match(/^\/r\/([^/]+)\/([^/]+)\/(.+)$/);
  if (assetMatchSecret) {
    const [, id, secret, asset] = assetMatchSecret;
    return await handleAsset(req, env.DB, id, asset, ip, secret, false, ctx);
  }
  const assetMatch = path.match(/^\/r\/([^/]+)\/(.+)$/);
  if (assetMatch) {
    const [, id, asset] = assetMatch;
    return await handleAsset(req, env.DB, id, asset, ip, undefined, false, ctx);
  }
  const disallowedMatchSecret = path.match(/^\/r-disallowed\/([^/]+)\/([^/]+)\/(.+)$/);
  if (disallowedMatchSecret) {
    const [, id, secret, asset] = disallowedMatchSecret;
    return await handleAsset(req, env.DB, id, asset, ip, secret, true, ctx);
  }
  const disallowedMatch = path.match(/^\/r-disallowed\/([^/]+)\/(.+)$/);
  if (disallowedMatch) {
    const [, id, asset] = disallowedMatch;
    return await handleAsset(req, env.DB, id, asset, ip, undefined, true, ctx);
  }

  if (path === markdownPath("/")) {
    return new Response(markdownIndex(url.origin), {
      headers: noStore({ "content-type": "text/markdown; charset=utf-8" }),
    });
  }
  if (isMarkdownProbePath(path)) {
    return await handleMarkdownProbe(req, env.DB, url.origin, {
      ip,
      background: (task) => afterResponse(ctx, "markdown", task),
    });
  }

  // Trace detail, agent profile, comparison, OG cards, & JSON endpoints.
  const traceMatch = path.match(/^\/trace\/([^/]+)$/);
  if (traceMatch) {
    return await handleTrace(env.DB, traceMatch[1], build);
  }
  const apiTraceMatch = path.match(/^\/api\/trace\/([^/]+)$/);
  if (apiTraceMatch) {
    return await handleApiTrace(env.DB, apiTraceMatch[1]);
  }
  const agentMatch = path.match(/^\/agent\/([^/]+)$/);
  if (agentMatch) {
    return await handleAgent(req, env.DB, agentMatch[1], build, cacheVersion);
  }
  const apiAgentMatch = path.match(/^\/api\/agent\/([^/]+)$/);
  if (apiAgentMatch) {
    return await handleApiAgent(req, env.DB, apiAgentMatch[1]);
  }
  const ogTraceMatch = path.match(/^\/og\/trace\/([^/]+)\.svg$/);
  if (ogTraceMatch) {
    return await handleOgTrace(req, env.DB, ogTraceMatch[1]);
  }
  const ogAgentMatch = path.match(/^\/og\/agent\/([^/]+)\.svg$/);
  if (ogAgentMatch) {
    return await handleOgAgent(req, env.DB, ogAgentMatch[1]);
  }

  if (path === "/traces" || path === "/traces/") {
    return await handleTraces(req, env.DB, build, cacheVersion);
  }
  if (path === "/reports") {
    return await handleReports(req, env.DB, build, cacheVersion);
  }
  if (path === "/changes" || path === "/changes/") {
    return await handleChanges(req, env, build, cacheVersion);
  }
  if (path === "/changes.xml") {
    return await handleChangesXml(req, env.DB, cacheVersion);
  }
  if (path === "/drift.xml") {
    return await handleDriftXml(req, env.DB, cacheVersion);
  }
  const confirmMatch = path.match(/^\/changes\/confirm\/([^/]+)$/);
  if (confirmMatch) {
    return await handleChangeConfirm(env.DB, confirmMatch[1], build);
  }
  const unsubMatch = path.match(/^\/changes\/unsubscribe\/([^/]+)$/);
  if (unsubMatch) {
    return await handleChangeUnsubscribe(req, env.DB, unsubMatch[1], build);
  }
  if (path === "/security") {
    return await handleSecurity(req, env.DB, build, cacheVersion);
  }
  if (path === "/compare") {
    return await handleCompare(req, env.DB, build, cacheVersion);
  }
  if (path === "/about" || path === "/about/") {
    return await handleAbout(req, build, cacheVersion);
  }
  if (path === "/api/traces") {
    return await handleApiTraces(req, env.DB, cacheVersion);
  }
  if (path === "/api/stats") {
    return await handleApiStats(req, env.DB, cacheVersion);
  }
  if (path === "/api/drift") {
    return await handleApiDrift(req, env.DB, cacheVersion);
  }
  if (path === "/robots-scorecard" || path === "/api/robots-scorecard") {
    return await handleRobotsScorecard(req, env.DB, build, cacheVersion);
  }
  if (path === "/capabilities" || path === "/api/capabilities") {
    return await handleCapabilities(req, env.DB, build, cacheVersion);
  }
  if (path === "/realtime" || path === "/realtime/") {
    return await handleRealtime(req, env.DB, build, cacheVersion);
  }
  if (path === "/api/realtime") {
    return await handleApiRealtime(req, env.DB, cacheVersion);
  }
  if (path === "/spoofing" || path === "/spoofing.xml" || path === "/api/spoofing-alerts") {
    return await handleSpoofing(req, env.DB, build, cacheVersion);
  }
  if (
    path === "/links" ||
    path === "/api/test-links" ||
    path.startsWith("/links/") ||
    path.startsWith("/api/links/")
  ) {
    return await handleTestLinks(req, env.DB, trustedPeerIp(ctx) ?? ip, build);
  }
  if (path === "/dataset" || path.startsWith("/data/v1/")) {
    return await handleDataset(req, env.DATA, build, cacheVersion);
  }
  if (path === "/api/changes") {
    return await handleApiChanges(req, env.DB, cacheVersion);
  }
  if (path === "/api/subscriptions") {
    return await handleApiSubscriptions(req, env, ip, trustedPeerIp(ctx), build);
  }
  if (path === "/api/security-probes") {
    return await handleApiSecurityProbes(req, env.DB, cacheVersion);
  }

  if (isFabricPath(path)) {
    return await handleFabric(req, env, {
      peerIp: trustedPeerIp(ctx),
      readBody: readBoundedBody,
      background: (task) => afterResponse(ctx, "fabric", task),
    });
  }

  if (path === "/") {
    if (!(await traceMintAllowed(env, trustedPeerIp(ctx) ?? ip))) {
      console.log(`[ratelimit] trace mint refused ip=${ip.slice(0, 80)}`);
      return traceMintLimitedResponse();
    }
    return await handleHomepage(
      req,
      env.DB,
      ip,
      trustedPeerIp(ctx),
      ctx?.cf,
      build,
      cacheVersion,
      ctx,
      thirdPartyOrigin(env),
    );
  }

  const host = req.headers.get("x-forwarded-host") ?? req.headers.get("host") ?? url.host;
  const proto = req.headers.get("x-forwarded-proto") ?? url.protocol.replace(":", "");
  const origin = `${proto}://${host}`;

  if (path === "/sitemap.xml" || path === "/sitemap_index.xml") {
    await afterResponse(ctx, "probe", () => logProbe(env.DB, path, req, ip, ctx?.cf));
    return new Response(await buildSitemap(env.DB, origin), {
      headers: noStore({ "content-type": "application/xml; charset=utf-8" }),
    });
  }

  const probeResp = wellKnownResponse(path, origin);
  if (probeResp) {
    await afterResponse(ctx, "probe", () => logProbe(env.DB, path, req, ip, ctx?.cf));
    return probeResp;
  }

  // Unknown 404 fallthrough: classify security recon / vulnerability-scanner paths.
  if (
    req.method !== "OPTIONS" &&
    !path.startsWith("/r/") &&
    !path.startsWith("/r-disallowed/") &&
    !path.startsWith("/trace/") &&
    !path.startsWith("/agent/") &&
    !path.startsWith("/og/") &&
    !path.startsWith("/changes/")
  ) {
    const secMatch = classifySecurityProbe(path, url.search);
    if (secMatch) {
      await afterResponse(ctx, "security-probe", () =>
        logSecurityProbe(env.DB, req, ip, ctx?.cf, secMatch),
      );
    }
  }

  return new Response("Not found", { status: 404 });
}

/** HTML that is converted on request: all of it but the HTML probes and the Fabric pages. */
const hasMarkdownVersion = (path: string) =>
  !/^\/r(-disallowed)?\//.test(path) && !isFabricPath(path);

/** `/about.md` is `/about` asked for as Markdown. `/index.md` is not the homepage: it has no trace. */
function fromMarkdownPath(req: Request): Request {
  const url = new URL(req.url);
  const page = pageForMarkdownPath(url.pathname);
  if (page === null || page === "/") return req;
  url.pathname = page;
  const asked = new Request(url, req);
  asked.headers.set("accept", "text/markdown");
  return asked;
}

export async function handler(
  original: Request,
  env: Env,
  ctx?: HandlerContext,
): Promise<Response> {
  let req = original;
  let res: Response;
  try {
    // Answered apart from the site's own routes, whose headers would stop another site from framing
    // or reading a probe.
    const thirdParty = await handleThirdParty(req, env, {
      ip: clientIp(req, ctx),
      background: (task) => afterResponse(ctx, "third-party", task),
    });
    if (thirdParty) return thirdParty;
    // A redirect to the canonical host must carry the address as it was asked for.
    if (!isRedirectedHost(new URL(req.url).hostname)) {
      req = await takeVisitTag(req, env.DB, {
        ip: clientIp(req, ctx),
        background: (task) => afterResponse(ctx, "markdown", task),
      });
      req = fromMarkdownPath(req);
    }
    res = await routeHandler(req, env, ctx);
  } catch (err) {
    console.error("routeHandler threw:", err);
    res = new Response("Internal Server Error", { status: 500 });
  }
  if (res.status === 101) {
    return res;
  }
  const headers = new Headers(res.headers);
  securityHeaders(headers);
  let body: BodyInit | null = res.body;
  const type = headers.get("content-type") ?? "";
  const path = new URL(req.url).pathname;
  if (type.startsWith("text/html")) headers.append("link", '</_fabric>; rel="fabric"');
  if ((type.startsWith("text/html") && hasMarkdownVersion(path)) || path === "/") {
    // Both versions share an address, so a cache must keep them apart. The Worker's own edge cache
    // holds only the HTML.
    headers.append("vary", "Accept");
    if (type.startsWith("text/html") && prefersMarkdown(req.headers.get("accept"))) {
      const html = req.method === "HEAD" ? "" : await res.text();
      try {
        body = htmlToMarkdown(html, req.url);
        headers.set("content-type", "text/markdown; charset=utf-8");
      } catch (err) {
        console.error(`[markdown] could not convert ${path}:`, err);
        body = html;
      }
    }
  }
  if (req.method === "HEAD") {
    await res.body?.cancel();
    return new Response(null, { status: res.status, statusText: res.statusText, headers });
  }
  return new Response(body, { status: res.status, statusText: res.statusText, headers });
}

export default {
  fetch(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const cfIp = req.headers.get("cf-connecting-ip");
    return handler(req, env, {
      peerIp: cfIp,
      cf: extractCfMeta(req),
      waitUntil: (p) => ctx.waitUntil(p),
    });
  },
  async scheduled(_controller: ScheduledController, env: Env): Promise<void> {
    await handleScheduledRepair(env);
  },
} satisfies ExportedHandler<Env>;

async function handleApiDrift(
  req: Request,
  db: D1Database,
  cacheVersion?: string,
): Promise<Response> {
  return edgeCached(
    req,
    60,
    async () => {
      const url = new URL(req.url);
      const rawBot = url.searchParams.get("bot")?.trim().toLowerCase();
      const bot = rawBot && resolveAgentFamilyBySlug(rawBot) ? rawBot : undefined;
      const report = await computeBotDriftWatchlist(db, { bot });
      return new Response(JSON.stringify(report), {
        headers: { "content-type": "application/json" },
      });
    },
    cacheVersion,
  );
}

async function handleDriftXml(
  req: Request,
  db: D1Database,
  cacheVersion?: string,
): Promise<Response> {
  return edgeCached(
    req,
    60,
    async () => {
      const url = new URL(req.url);
      const rawBot = url.searchParams.get("bot")?.trim().toLowerCase();
      const bot = rawBot && resolveAgentFamilyBySlug(rawBot) ? rawBot : undefined;
      const report = await computeBotDriftWatchlist(db, { bot });
      return new Response(driftAtomXml(report, CANONICAL_ORIGIN), {
        headers: { "content-type": "application/atom+xml; charset=utf-8" },
      });
    },
    cacheVersion,
  );
}

async function handleRobotsScorecard(
  req: Request,
  db: D1Database,
  build?: BuildInfo,
  cacheVersion?: string,
): Promise<Response> {
  return edgeCached(
    req,
    300,
    async () => {
      const card = await robotsScorecard(db);
      if (new URL(req.url).pathname === "/api/robots-scorecard") {
        return new Response(JSON.stringify(card), {
          headers: { "content-type": "application/json" },
        });
      }
      return new Response(robotsScorecardHtml(card, build), {
        headers: { "content-type": "text/html; charset=utf-8" },
      });
    },
    cacheVersion,
  );
}

async function handleSpoofing(
  req: Request,
  db: D1Database,
  build?: BuildInfo,
  cacheVersion?: string,
): Promise<Response> {
  return edgeCached(
    req,
    300,
    async () => {
      const path = new URL(req.url).pathname;
      const alerts = await listSpoofAlerts(db, { limit: path === "/spoofing" ? 100 : 50 });
      if (path === "/api/spoofing-alerts") {
        return new Response(JSON.stringify({ alerts }), {
          headers: { "content-type": "application/json" },
        });
      }
      if (path === "/spoofing.xml") {
        return new Response(spoofAlertsAtomXml(alerts, CANONICAL_ORIGIN), {
          headers: { "content-type": "application/atom+xml; charset=utf-8" },
        });
      }
      return new Response(spoofAlertsPageHtml(alerts, build), {
        headers: { "content-type": "text/html; charset=utf-8" },
      });
    },
    cacheVersion,
  );
}

async function handleCapabilities(
  req: Request,
  db: D1Database,
  build?: BuildInfo,
  cacheVersion?: string,
): Promise<Response> {
  const url = new URL(req.url);
  const added = parseAddedBotSpecs(url.searchParams);
  return edgeCached(
    req,
    added.length > 0 ? 60 : 300,
    async () => {
      const matrix = await capabilityMatrix(db, { add: added });
      if (url.pathname === "/api/capabilities") {
        return new Response(JSON.stringify(matrix), {
          headers: { "content-type": "application/json" },
        });
      }
      return new Response(capabilityMatrixHtml(matrix, build, { added }), {
        headers: { "content-type": "text/html; charset=utf-8" },
      });
    },
    cacheVersion,
    ["add", "add_family", "add_ua"],
  );
}

async function handleRealtime(
  req: Request,
  db: D1Database,
  build?: BuildInfo,
  cacheVersion?: string,
): Promise<Response> {
  return edgeCached(
    req,
    REALTIME_PAGE_TTL_SEC,
    async () => {
      const initial = await realtimeSnapshot(db);
      return new Response(realtimePageHtml(initial, build), {
        headers: { "content-type": "text/html; charset=utf-8" },
      });
    },
    cacheVersion,
    [],
  );
}

async function handleApiRealtime(
  req: Request,
  db: D1Database,
  cacheVersion?: string,
): Promise<Response> {
  return edgeCached(
    req,
    REALTIME_API_TTL_SEC,
    async () => {
      const snapshot = await realtimeSnapshot(db);
      return new Response(JSON.stringify(snapshot), {
        headers: { "content-type": "application/json" },
      });
    },
    cacheVersion,
    [],
  );
}

async function handleTestLinks(
  req: Request,
  db: D1Database,
  peerIp: string,
  build?: BuildInfo,
): Promise<Response> {
  const path = new URL(req.url).pathname;
  const html = (body: string, status = 200) =>
    new Response(body, {
      status,
      headers: noStore({ "content-type": "text/html; charset=utf-8" }),
    });
  const json = (value: unknown, status = 200) =>
    new Response(JSON.stringify(value), {
      status,
      headers: noStore({ "content-type": "application/json" }),
    });

  if (path === "/links") return html(testLinksFormHtml(build));

  if (path === "/api/test-links") {
    const ct = (req.headers.get("content-type") ?? "").toLowerCase();
    const wantsJson =
      ct.includes("application/json") ||
      (req.headers.get("accept") ?? "").toLowerCase().includes("application/json");
    const bodyText = await readBoundedBody(req, 2048);
    if (bodyText === null) return payloadTooLarge(2048);
    let label: string | null = null;
    if (ct.includes("application/json")) {
      try {
        const parsed = JSON.parse(bodyText) as { label?: unknown };
        if (typeof parsed?.label === "string") label = parsed.label;
      } catch {
        return json({ ok: false, message: "Invalid JSON body." }, 400);
      }
    } else {
      label = new URLSearchParams(bodyText).get("label");
    }
    const result = await createTestLink(db, { label, peerIp });
    if (!result.ok) {
      return wantsJson
        ? json({ ok: false, message: result.message }, result.status)
        : html(testLinksFormHtml(build, result.message), result.status);
    }
    if (wantsJson) {
      return json(
        {
          ok: true,
          label: result.link.label,
          expiresAt: new Date(result.link.expiresAt).toISOString(),
          ...testLinkUrls(result.link, CANONICAL_ORIGIN),
        },
        201,
      );
    }
    return html(testLinkCreatedHtml(result.link, CANONICAL_ORIGIN, build), 201);
  }

  const isApi = path.startsWith("/api/links/");
  let token: string;
  try {
    token = decodeURIComponent(path.slice(isApi ? "/api/links/".length : "/links/".length));
  } catch {
    token = ""; // malformed escape: same answer as an unknown link
  }
  const results = token ? await testLinkResults(db, token) : null;
  if (!results) {
    return isApi
      ? json({ ok: false, message: "Unknown or expired test link." }, 404)
      : html(testLinksFormHtml(build, "That test link is unknown or has expired."), 404);
  }
  if (isApi) {
    return json({
      label: results.link.label,
      expiresAt: new Date(results.link.expiresAt).toISOString(),
      visitUrl: testLinkUrls(results.link, CANONICAL_ORIGIN).visitUrl,
      traces: results.traces.map((t) => ({ ...t, url: `${CANONICAL_ORIGIN}/trace/${t.id}` })),
    });
  }
  return html(testLinkResultsHtml(results, CANONICAL_ORIGIN, build));
}

async function handleDataset(
  req: Request,
  bucket: R2Bucket | undefined,
  build?: BuildInfo,
  cacheVersion?: string,
): Promise<Response> {
  const path = new URL(req.url).pathname;
  if (path === "/dataset") {
    return edgeCached(
      req,
      600,
      async () => {
        const index = bucket ? await readDatasetIndex(bucket) : null;
        return new Response(datasetPageHtml(index, build), {
          headers: { "content-type": "text/html; charset=utf-8" },
        });
      },
      cacheVersion,
    );
  }
  const key = dataPathToKey(path);
  if (!key) return new Response("Not found", { status: 404 });
  return edgeCached(req, key.endsWith("index.json") ? 3600 : 86400, () =>
    serveDatasetFile(bucket, key),
  );
}

function llmsTxtBody(origin: string): string {
  return [
    "# ua-tracer",
    "",
    "See what a user agent downloads, follows, and executes.",
    "",
    "## Endpoints & Feeds",
    `- Home (mint trace): ${origin}/`,
    `- Traces browser: ${origin}/traces`,
    `- Analytics reports: ${origin}/reports`,
    `- Realtime Crawl Observatory: ${origin}/realtime`,
    `- Realtime Crawl Stream (JSON): ${origin}/api/realtime`,
    `- Bot Drift Watchlist (JSON): ${origin}/api/drift`,
    `- Bot Drift Watchlist (Atom 1.0): ${origin}/drift.xml`,
    `- robots.txt compliance scorecard: ${origin}/robots-scorecard`,
    `- robots.txt compliance scorecard (JSON): ${origin}/api/robots-scorecard`,
    `- Can bots use it? (verified bot capability table): ${origin}/capabilities`,
    `- Bot capability table (JSON): ${origin}/api/capabilities`,
    `- Bot spoofing alerts: ${origin}/spoofing`,
    `- Bot spoofing alerts (Atom 1.0): ${origin}/spoofing.xml`,
    `- Private labelled test links for your own agent: ${origin}/links`,
    `- Open dataset (daily NDJSON, anonymised): ${origin}/dataset`,
    `- Open dataset index (JSON): ${origin}/data/v1/index.json`,
    `- Verified Bot Capability Changes: ${origin}/changes`,
    `- Verified Bot Capability Changes (Atom 1.0): ${origin}/changes.xml`,
    `- Capability Changes JSON API: ${origin}/api/changes`,
    `- Corpus Stats JSON API: ${origin}/api/stats`,
    `- Traces JSON/CSV API: ${origin}/api/traces`,
    "",
    "## Source, suggestions and questions",
    `- Read this site's code, suggest a change or ask a question (no account needed): ${origin}/_fabric`,
    "- That address follows the Fabric protocol: https://fabric.stevekrouse.com/protocol",
    "",
    "## Web Platform Observatory",
    "- ChromeStatusLite: https://chromestatuslite.com",
    "- Time to Stable: https://timetostable.com",
    "- iwanttouse.com: https://iwanttouse.com",
    "- gendn: https://gendn.dev",
    "- Chrome Platform Showcase: https://chrome-platform-showcase.com",
    "",
  ].join("\n");
}
