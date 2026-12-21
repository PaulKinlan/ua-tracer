// Stable D1 schema and trace/probe persistence; no HTTP entrypoint imports and no node:* imports.
import type { BotVerification } from "./bot-verification.ts";

// Public traces must never retain request credentials. Keep ordinary diagnostic
// headers; mask standard credential names and common custom auth/token/key forms.
const SENSITIVE_HEADER_NAME =
  /(?:^|[-_])(?:authorization|auth|cookie2?|set-cookie|api[-_]?key|apikey|token|secret|credential|password|passwd|jwt|session)(?:$|[-_])/i;

// A private test link visit lands on `/?l={linkId}`, so that id shows up in same-origin Referer
// headers and CSP report document URLs. The id would let a reader of the public trace find the
// private grouping, so it is masked in every stored or served header value.
// The parameter name may be percent-encoded (`%6c`) and so may the value: mask any value.
const TEST_LINK_PARAM = /([?&](?:l|%6c)=)[^&#\s"'<>]+/gi;

export function redactTestLinkParam(value: string): string {
  return value.replace(TEST_LINK_PARAM, "$1[redacted]");
}

export function redactHeaders(headers: Record<string, string>): Record<string, string> {
  return Object.fromEntries(
    Object.entries(headers).map(([name, value]) => [
      name,
      SENSITIVE_HEADER_NAME.test(name) ? "[redacted]" : redactTestLinkParam(String(value)),
    ]),
  );
}

// These prefixes are RESERVED for evidence this module stores itself: after reading a
// probe body (x-report-, x-timing-) or when bounding an over-budget record
// (x-payload-, written by boundRecord — ua-tracer-4dh). A client can put any header
// name it likes on a request, so a hit must never take one of these from the wire:
// they are the difference between "the beacon arrived and its body was captured" and
// "the client says it did" (ua-tracer-0l9).
//
// The predicate lives BESIDE THE RECORD IT PROTECTS rather than at the ingress that
// happens to exist today. A new route, backfill writer, script or fixture that
// assembles a HitRecord's headers itself must not be able to reintroduce the forgery
// silently, so the reservation is enforced at the persistence boundary too
// (withEvidence below), and `evidence` is the one explicit channel that may write a
// reserved name (ua-tracer-egg).
export const SYNTHETIC_HEADER_PREFIXES = ["x-report-", "x-timing-", "x-payload-"] as const;

export function isSyntheticHeaderName(name: string): boolean {
  const normalized = name.toLowerCase();
  return SYNTHETIC_HEADER_PREFIXES.some((prefix) => normalized.startsWith(prefix));
}

// The names inside the reserved namespace, in one place, so the writer (the entrypoint's
// probe path), the reader (the trace view) and the strip above cannot drift apart. A new
// annotation is added HERE - which is what puts it inside the reservation - never as a
// literal at a call site.
export const EVIDENCE_KEYS = {
  reportBody: "x-report-body",
  reportRejected: "x-report-rejected",
  timingTruncated: "x-timing-truncated",
  timingRejected: "x-timing-rejected",
  payloadTruncated: "x-payload-truncated",
} as const;

/** Server-derived evidence about a probe body. Reserved names only; anything else is dropped. */
export type HitEvidence = Partial<
  Record<(typeof EVIDENCE_KEYS)[keyof typeof EVIDENCE_KEYS], string>
>;

/**
 * The single sanitising ingress for request-derived headers: every header a request
 * supplies passes through here before it can reach a record.
 *
 * It is applied AGAIN at the persistence boundary (see `withEvidence`), because the
 * point of the reservation is that a future ingress cannot forget it.
 */
export function clientHeaders(headers: Headers | Record<string, string>): Record<string, string> {
  const obj: Record<string, string> = {};
  if (headers instanceof Headers) {
    headers.forEach((value, name) => {
      if (!isSyntheticHeaderName(name)) obj[name] = value;
    });
  } else {
    for (const [name, value] of Object.entries(headers)) {
      if (isSyntheticHeaderName(name)) continue;
      obj[name] = value;
    }
  }
  return redactHeaders(obj);
}

export type IpSource = "peer" | "claimed" | "unknown";

export interface CfEdgeMeta {
  asn?: number;
  asOrg?: string;
  country?: string;
  colo?: string;
  httpProtocol?: string;
  tlsVersion?: string;
  tlsCipher?: string;
  rttMs?: number;
}

export interface WebBotAuthInfo {
  present: boolean;
  label: string;
  agent: string | null;
  keyId: string | null;
  tag: string | null;
  coveredComponents: string[];
  created: number | null;
  expires: number | null;
  verified: boolean | null;
  verifyNote: string;
}

export type AgentCategory = "verified-crawler" | "ai-bot" | "social" | "browser" | "cli" | "other";

export interface AgentFamilyInfo {
  slug: string;
  label: string;
  category: AgentCategory;
}

export const KNOWN_AGENT_FAMILIES: readonly AgentFamilyInfo[] = [
  { slug: "googlebot", label: "Googlebot", category: "verified-crawler" },
  { slug: "bingbot", label: "Bingbot", category: "verified-crawler" },
  { slug: "applebot", label: "Applebot", category: "verified-crawler" },
  { slug: "duckduckbot", label: "DuckDuckBot", category: "verified-crawler" },
  { slug: "ahrefsbot", label: "AhrefsBot", category: "verified-crawler" },
  { slug: "seznambot", label: "SeznamBot", category: "verified-crawler" },
  { slug: "oai-searchbot", label: "OAI-SearchBot", category: "ai-bot" },
  { slug: "chatgpt-user", label: "ChatGPT-User", category: "ai-bot" },
  { slug: "gptbot", label: "GPTBot", category: "ai-bot" },
  { slug: "claudebot", label: "ClaudeBot / Anthropic", category: "ai-bot" },
  { slug: "perplexitybot", label: "PerplexityBot", category: "ai-bot" },
  { slug: "perplexity-user", label: "Perplexity-User", category: "ai-bot" },
  { slug: "mistralai-user", label: "MistralAI-User", category: "ai-bot" },
  { slug: "duckassistbot", label: "DuckAssistBot", category: "ai-bot" },
  { slug: "amazonbot", label: "Amazonbot", category: "ai-bot" },
  { slug: "bytespider", label: "Bytespider", category: "ai-bot" },
  { slug: "ccbot", label: "CCBot", category: "ai-bot" },
  { slug: "meta-facebook", label: "Meta / Facebook", category: "social" },
  { slug: "twitterbot", label: "X / Twitterbot", category: "social" },
  { slug: "telegrambot", label: "TelegramBot", category: "social" },
  { slug: "bluesky", label: "Bluesky (Cardyb)", category: "social" },
  { slug: "linkedinbot", label: "LinkedInBot", category: "social" },
  { slug: "discordbot", label: "Discordbot", category: "social" },
  { slug: "social-unfurlers", label: "Social / Unfurlers", category: "social" },
  { slug: "cli-fetchers", label: "CLI & HTTP Libraries", category: "cli" },
  { slug: "chrome", label: "Chrome / Chromium", category: "browser" },
  { slug: "safari", label: "Safari", category: "browser" },
  { slug: "firefox", label: "Firefox", category: "browser" },
  { slug: "edge", label: "Edge", category: "browser" },
  { slug: "other-bots", label: "Other Crawlers", category: "other" },
  { slug: "other", label: "Other / Unclassified", category: "other" },
] as const;

const FAMILY_BY_SLUG = new Map<string, AgentFamilyInfo>(
  KNOWN_AGENT_FAMILIES.map((f) => [f.slug, f]),
);

const UA_FAMILY_PATTERNS: readonly { tokens: readonly string[]; slug: string }[] = [
  { tokens: ["oai-searchbot"], slug: "oai-searchbot" },
  { tokens: ["chatgpt-user"], slug: "chatgpt-user" },
  { tokens: ["gptbot"], slug: "gptbot" },
  { tokens: ["claudebot", "claude-user", "claude-searchbot", "claude-web"], slug: "claudebot" },
  { tokens: ["perplexity-user"], slug: "perplexity-user" },
  { tokens: ["perplexitybot"], slug: "perplexitybot" },
  { tokens: ["mistralai-user"], slug: "mistralai-user" },
  { tokens: ["googlebot"], slug: "googlebot" },
  { tokens: ["bingbot"], slug: "bingbot" },
  { tokens: ["applebot"], slug: "applebot" },
  { tokens: ["duckassistbot"], slug: "duckassistbot" },
  { tokens: ["duckduckbot"], slug: "duckduckbot" },
  { tokens: ["ahrefsbot"], slug: "ahrefsbot" },
  { tokens: ["seznambot"], slug: "seznambot" },
  { tokens: ["amazonbot"], slug: "amazonbot" },
  { tokens: ["bytespider"], slug: "bytespider" },
  { tokens: ["ccbot"], slug: "ccbot" },
  {
    tokens: [
      "facebookexternalhit",
      "meta-externalagent",
      "meta-webindexer",
      "meta-externalfetcher",
    ],
    slug: "meta-facebook",
  },
  // TelegramBot's UA contains "(like TwitterBot)", so it must match before twitterbot.
  { tokens: ["telegrambot"], slug: "telegrambot" },
  { tokens: ["twitterbot"], slug: "twitterbot" },
  { tokens: ["bluesky", "cardyb"], slug: "bluesky" },
  { tokens: ["linkedinbot"], slug: "linkedinbot" },
  { tokens: ["discordbot"], slug: "discordbot" },
  {
    tokens: ["slackbot", "whatsapp", "mastodon", "summalybot", "iframely"],
    slug: "social-unfurlers",
  },
  {
    tokens: [
      "curl/",
      "wget/",
      "python-",
      "go-http-client",
      "axios/",
      "undici",
      "node-fetch",
      "libwww-perl",
      "okhttp",
      "httpie",
    ],
    slug: "cli-fetchers",
  },
];

export interface FamilyQueryHints {
  /** Exact `traces.bot_name` values belonging to this family (uses `idx_traces_bot_ts`). */
  botNames: readonly string[];
  /** Lower-case substrings in `norm_ua` / `LOWER(ua)` matching this family. */
  uaTokens: readonly string[];
}

const FAMILY_BOT_NAMES: Readonly<Record<string, readonly string[]>> = {
  googlebot: ["Googlebot"],
  bingbot: ["Bingbot"],
  applebot: ["Applebot"],
  duckduckbot: ["DuckDuckBot"],
  ahrefsbot: ["AhrefsBot"],
  seznambot: ["SeznamBot"],
  "oai-searchbot": ["OAI-SearchBot"],
  "chatgpt-user": ["ChatGPT-User"],
  gptbot: ["GPTBot"],
  claudebot: ["ClaudeBot"],
  perplexitybot: ["PerplexityBot"],
  "perplexity-user": ["Perplexity-User"],
  "mistralai-user": ["MistralAI-User"],
  duckassistbot: ["DuckAssistBot"],
  amazonbot: ["Amazonbot"],
  bytespider: ["Bytespider"],
  ccbot: ["CCBot"],
  "meta-facebook": ["facebookexternalhit"],
  twitterbot: ["Twitterbot"],
  telegrambot: ["TelegramBot"],
  "social-unfurlers": ["Slackbot"],
};

const FAMILY_UA_TOKENS: Readonly<Record<string, readonly string[]>> = {
  ...Object.fromEntries(UA_FAMILY_PATTERNS.map((p) => [p.slug, p.tokens])),
  edge: ["edg/"],
  firefox: ["firefox/"],
  chrome: ["chrome/", "crios/"],
  safari: ["safari/"],
};

/** Indexed `bot_name` and `norm_ua` lookup hints for a registered family slug. */
export function familyQueryHints(slug: string): FamilyQueryHints {
  const key = (slug || "").toLowerCase();
  return {
    botNames: FAMILY_BOT_NAMES[key] ?? [],
    uaTokens: FAMILY_UA_TOKENS[key] ?? [],
  };
}

export function resolveAgentFamilyBySlug(slug: string): AgentFamilyInfo | null {
  return FAMILY_BY_SLUG.get((slug || "").toLowerCase()) ?? null;
}

const DEFAULT_FAMILY: AgentFamilyInfo = {
  slug: "other",
  label: "Other / Unclassified",
  category: "other",
};

function familyBySlug(slug: string): AgentFamilyInfo {
  return FAMILY_BY_SLUG.get(slug) ?? DEFAULT_FAMILY;
}

export function classifyAgentFamily(ua: string, botName?: string | null): AgentFamilyInfo {
  const hay = `${botName ?? ""} ${ua ?? ""}`.toLowerCase();
  for (const entry of UA_FAMILY_PATTERNS) {
    if (entry.tokens.some((tok) => hay.includes(tok))) {
      return familyBySlug(entry.slug);
    }
  }
  const lowerUa = (ua || "").toLowerCase();
  if (lowerUa.includes("edg/")) return familyBySlug("edge");
  if (lowerUa.includes("firefox/")) return familyBySlug("firefox");
  if (lowerUa.includes("chrome/") || lowerUa.includes("crios/")) {
    return familyBySlug("chrome");
  }
  if (lowerUa.includes("safari/") && !lowerUa.includes("chrome")) {
    return familyBySlug("safari");
  }
  if (/[a-z0-9-]+bot\b|crawler|spider/i.test(ua || "")) {
    return familyBySlug("other-bots");
  }
  return DEFAULT_FAMILY;
}

export interface TraceRecord {
  id: string;
  ts: number; // ms since epoch (server-receive)
  ua: string;
  ip: string;
  ipSource?: IpSource;
  method: string;
  headers: Record<string, string>;
  secret?: string; // per-trace secret gating /r/{id}/{secret}/... probe paths
  verified?: BotVerification | null; // IP-range check vs published bot ranges
  cf?: CfEdgeMeta;
  webBotAuth?: WebBotAuthInfo | null;
  anomalyFlags?: string[];
}

// Denormalized per-trace stats, updated atomically in D1 as hits arrive.
export interface TraceStats {
  id: string;
  ts: number;
  ua: string;
  ip: string;
  assetCount: number; // sub-requests, excludes the homepage hit
  jsRan: boolean; // js-ran.gif was hit
  kinds: AssetKind[]; // distinct kinds seen (for quick badges)
  verified?: BotVerification | null; // IP-range check vs published bot ranges
  cf?: CfEdgeMeta;
  webBotAuth?: WebBotAuthInfo | null;
  anomalyFlags?: string[];
}

export interface CapabilityMatrixRow {
  label: string;
  normUa: string | null;
  total: number;
  counts: Record<string, number>;
  slug?: string;
  category?: AgentCategory;
  jsRanCount?: number;
  verifiedCount?: number;
  unverifiedCount?: number;
  rawUaCount?: number;
}

export interface AgentProfileReport {
  family: AgentFamilyInfo;
  total: number;
  jsRan: number;
  avgAssets: number;
  verified: number;
  unverified: number;
  unverifiable: number;
  webBotAuthCount: number;
  robotsViolations: number;
  kindCounts: Record<string, number>;
  topAsns: Array<{ asn: number; asOrg: string | null; count: number }>;
  protocols: Array<{ protocol: string; count: number }>;
  anomalyCounts: Array<{ flag: string; count: number }>;
  rawUas: Array<{ ua: string; count: number }>;
  recentTraces: TraceStats[];
}

export interface CompareAgentsReport {
  a: AgentProfileReport;
  b: AgentProfileReport;
  deltas: Array<{
    metric: string;
    label: string;
    aValue: number;
    bValue: number;
    unit: "pct" | "num";
  }>;
}

export interface TraceBaselineComparison {
  family: AgentFamilyInfo;
  sampleSize: number;
  avgAssets: number;
  jsRatePct: number;
  summary: string;
}

export interface CohortDailyPoint {
  day: string;
  verifiedBots: number;
  spoofedBots: number;
  realBrowsers: number;
  cliAndScrapers: number;
  total: number;
}

export interface AsnSpoofingRow {
  asn: number;
  asOrg: string | null;
  total: number;
  verifiedBots: number;
  spoofedBots: number;
  datacenterBrowsers: number;
  jsRan: number;
}

export interface SecurityProbeCampaign {
  ip: string;
  hourBucket: number;
  asn: number | null;
  asOrg: string | null;
  country: string | null;
  ua: string;
  firstTs: number;
  lastTs: number;
  totalHits: number;
  distinctPaths: number;
  categories: string[];
  samplePaths: string[];
}

export interface SecurityProbeHourlyPoint {
  hourBucket: number;
  hits: number;
  events: number;
  byCategory: Record<string, number>;
}

export interface MediaEnvironmentFamilyRow {
  slug: string;
  label: string;
  traces: number;
  dark: number;
  light: number;
  narrow: number;
  wide: number;
  portrait: number;
  landscape: number;
  touch: number;
  fine: number;
  hover: number;
  reducedMotion: number;
  gamutP3: number;
  hdr: number;
  scriptingOn: number;
  scriptingOff: number;
  avif: number;
  webp: number;
  fallbackImg: number;
  dpr1x: number;
  dpr2x: number;
  printCss: number;
  printBg: number;
  cssHas: number;
  cssAnchor: number;
  cssScrollTimeline: number;
  mqTrap: number;
  videoPoster: number;
  videoSrc: number;
  ws: number;
  sse: number;
  fetchLater: number;
  pagehide: number;
  ping: number;
  harness: number;
  webmcpApi: number;
  webmcpTool: number;
  agentForm: number;
}

export interface ClientHintSummary {
  sampledTraces: number;
  tracesWithAnyHint: number;
  headerCounts: Array<{ header: string; count: number }>;
  topPlatforms: Array<{ value: string; count: number }>;
  topArchs: Array<{ value: string; count: number }>;
  topFormFactors: Array<{ value: string; count: number }>;
  topColorSchemes: Array<{ value: string; count: number }>;
  topDprs: Array<{ value: string; count: number }>;
  topMemories: Array<{ value: string; count: number }>;
  topEcts: Array<{ value: string; count: number }>;
}

export interface MediaEnvironmentBreakdown {
  totalTraces: number;
  cssTraces: number;
  colorScheme: { dark: number; light: number };
  preferences: {
    reducedMotion: number;
    contrastMore: number;
    reducedTransparency: number;
    forcedColors: number;
    invertedColors: number;
    reducedData: number;
  };
  viewport: { narrow: number; wide: number; portrait: number; landscape: number };
  pointer: { coarse: number; fine: number; hover: number };
  display: {
    gamutP3: number;
    hdr: number;
    scriptingEnabled: number;
    scriptingNone: number;
    standalone: number;
  };
  cssEngine: {
    printCss: number;
    importPrint: number;
    printBg: number;
    cssHas: number;
    cssAnchor: number;
    cssScrollTimeline: number;
    mqTrap: number;
  };
  imageFormats: { avif: number; webp: number; fallback: number };
  dpr: { dpr1x: number; dpr2x: number };
  mediaAndProto: {
    videoPoster: number;
    videoSrc: number;
    videoTrack: number;
    svgImg: number;
    redirectFollow: number;
    ws: number;
    sse: number;
    fetchLater: number;
    pagehide: number;
    ping: number;
  };
  agentActuation: {
    harness: number;
    webmcpApi: number;
    webmcpTool: number;
    agentForm: number;
  };
  clientHints: ClientHintSummary;
  byFamily: MediaEnvironmentFamilyRow[];
}

export type AssetKind =
  | "homepage"
  | "css"
  | "js"
  | "img"
  | "font"
  | "css-bg"
  | "css-font"
  | "js-ran"
  | "js-delayed"
  | "timing"
  | "favicon"
  | "apple-icon"
  | "manifest"
  | "manifest-icon"
  | "preload"
  | "prefetch"
  | "module"
  | "module-ran"
  | "og-image"
  | "twitter-image"
  | "iframe"
  | "iframe-img"
  | "css-import"
  | "csp-report"
  | "report"
  | "fetch-ran"
  | "wasm-ran"
  | "worker"
  | "worker-ran"
  | "lazy-img"
  | "noscript-img"
  | "shadow-img"
  | "robots-disallowed"
  | "markdown-alt"
  | "speculation-prefetch"
  | "css-print"
  | "css-print-bg"
  | "css-import-print"
  | "css-dark"
  | "css-light"
  | "css-reduced-motion"
  | "css-contrast-more"
  | "css-reduced-transparency"
  | "css-forced-colors"
  | "css-inverted-colors"
  | "css-reduced-data"
  | "css-coarse"
  | "css-fine"
  | "css-hover"
  | "css-vp-narrow"
  | "css-vp-wide"
  | "css-portrait"
  | "css-landscape"
  | "css-gamut-p3"
  | "css-hdr"
  | "css-scripting-enabled"
  | "css-scripting-none"
  | "css-standalone"
  | "css-never"
  | "css-has"
  | "css-anchor"
  | "css-scroll-timeline"
  | "pic-avif"
  | "pic-webp"
  | "pic-fallback"
  | "dpr-1x"
  | "dpr-2x"
  | "video-poster"
  | "video-src"
  | "video-track"
  | "svg-img"
  | "ping"
  | "fetch-later"
  | "pagehide"
  | "ws"
  | "sse"
  | "redirect"
  | "redirect-target"
  | "harness"
  | "webmcp-api"
  | "webmcp-tool"
  | "agent-form"
  | "html-link"
  | "js-link"
  | "wasm-link";

export interface HitRecord {
  id: string; // trace id
  hitId?: string;
  kind: AssetKind;
  ts: number; // ms since epoch (server-receive)
  ua: string;
  ip: string;
  method: string;
  headers: Record<string, string>;
  // for "timing" hits only: the client-side resource timing payload
  timing?: ResourceTiming[];
  cookieSent?: boolean;
}

export interface ResourceTiming {
  name: string;
  entryType: string;
  startTime: number;
  responseStart?: number;
  duration: number;
  initiatorType?: string;
  transferSize?: number;
}

export function shortId(): string {
  // URL-safe short random id.
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  const alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
  let out = "";
  for (const b of bytes) out += alphabet[b % alphabet.length];
  return out;
}

// Normalised UA used as an indexed column and lookup key. Lowercased so ?ua=
// searches are case-insensitive against the index. Empty UA collapses to a
// sentinel so it still groups into a stable bucket. Length-capped to match the
// stored UA bound (MAX_TRACE_UA_CHARS).
export function normUa(ua: string): string {
  const t = (ua || "").trim().toLowerCase().slice(0, MAX_TRACE_UA_CHARS);
  return t || "(no user-agent)";
}

export interface UaAggregate {
  ua: string; // original-cased UA for display
  count: number;
  jsRan: number;
}

/** Per-value storage budget (kept comfortably below D1's row cap). */
export const MAX_RECORD_BYTES = 48 * 1024;
export const MAX_TRACE_UA_CHARS = 200;
export const MAX_TRACE_IP_CHARS = 64;
export const MAX_TRACE_METHOD_CHARS = 16;
export const MAX_HEADER_VALUE_CHARS = 4096;
export const MAX_PROBE_PATH_CHARS = 2048;
export const MAX_PROBE_UA_CHARS = 200;
const MAX_PROBE_METHOD_CHARS = 16;
export const PROBE_TTL_MS = 7 * 24 * 60 * 60 * 1000;

function encodedSize(value: unknown): number {
  return new TextEncoder().encode(JSON.stringify(value)).length;
}

function cleanStr(v: unknown, max: number): string | undefined {
  if (typeof v !== "string") return undefined;
  const trimmed = v.trim().slice(0, max);
  return trimmed.length > 0 ? trimmed : undefined;
}

function cleanNum(v: unknown): number | undefined {
  if (typeof v !== "number" || !Number.isFinite(v)) return undefined;
  return Math.round(v);
}

export function boundCfMeta(cf?: CfEdgeMeta | null): CfEdgeMeta | undefined {
  if (!cf) return undefined;
  const out: CfEdgeMeta = {};
  const asn = cleanNum(cf.asn);
  if (asn !== undefined && asn > 0) out.asn = asn;
  const asOrg = cleanStr(cf.asOrg, 128);
  if (asOrg) out.asOrg = asOrg;
  const country = cleanStr(cf.country, 16);
  if (country) out.country = country.toUpperCase(); // stored upper-case so `country = ?` uses its index
  const colo = cleanStr(cf.colo, 16);
  if (colo) out.colo = colo;
  const httpProtocol = cleanStr(cf.httpProtocol, 64);
  if (httpProtocol) out.httpProtocol = httpProtocol;
  const tlsVersion = cleanStr(cf.tlsVersion, 64);
  if (tlsVersion) out.tlsVersion = tlsVersion;
  const tlsCipher = cleanStr(cf.tlsCipher, 64);
  if (tlsCipher) out.tlsCipher = tlsCipher;
  const rttMs = cleanNum(cf.rttMs);
  if (rttMs !== undefined && rttMs >= 0) out.rttMs = rttMs;
  return Object.keys(out).length > 0 ? out : undefined;
}

/**
 * Keep the trace seed inside the record size budget BEFORE writing it (ua-tracer-dpb).
 * Caps the client-shaped fields first and falls back to metadata-only if the record
 * is still over budget; the identity, timestamp and bot verdict are all the indexes
 * and the trace view need.
 */
export function boundSeedRecord(rec: TraceRecord, warn: (line: string) => void): TraceRecord {
  const headers = redactHeaders(rec.headers);
  for (const [name, value] of Object.entries(headers)) {
    if (value.length > MAX_HEADER_VALUE_CHARS) {
      headers[name] = `${value.slice(0, MAX_HEADER_VALUE_CHARS)}…[truncated]`;
    }
  }
  const bounded: TraceRecord = {
    ...rec,
    ua: rec.ua.slice(0, MAX_TRACE_UA_CHARS),
    ip: rec.ip.slice(0, MAX_TRACE_IP_CHARS),
    method: rec.method.slice(0, MAX_TRACE_METHOD_CHARS),
    headers,
    cf: boundCfMeta(rec.cf),
  };
  if (encodedSize(bounded) <= MAX_RECORD_BYTES) return bounded;
  warn(
    `[seed] trace ${bounded.id} seed record exceeded the storage value limit; stored without headers`,
  );
  return { ...bounded, headers: {} };
}

export async function seedTrace(
  db: D1Database,
  rec: TraceRecord,
  stats: TraceStats,
): Promise<void> {
  const boundedRec = boundSeedRecord(rec, (line) => console.warn(line));
  const displayUa = boundedRec.ua || "(no user-agent)";
  const nUa = normUa(boundedRec.ua);
  const cf = boundCfMeta(boundedRec.cf ?? stats.cf);
  const verifiedJson = boundedRec.verified ? JSON.stringify(boundedRec.verified) : null;
  const botName = boundedRec.verified?.bot ?? null;
  const verifiedStatus = boundedRec.verified?.status ?? null;
  const kindsJson = JSON.stringify(stats.kinds ?? []);

  const webBotAuthJson = boundedRec.webBotAuth ? JSON.stringify(boundedRec.webBotAuth) : null;
  const anomalyFlagsJson =
    boundedRec.anomalyFlags && boundedRec.anomalyFlags.length > 0
      ? JSON.stringify(boundedRec.anomalyFlags)
      : null;

  await db.batch([
    db
      .prepare(
        `INSERT INTO traces (
        id, ts, ua, norm_ua, ip, ip_source, method, headers_json, secret,
        verified_json, bot_name, verified_status, asset_count, js_ran, kinds_json,
        asn, as_org, country, colo, http_protocol, tls_version, tls_cipher, rtt_ms,
        web_bot_auth_json, anomaly_flags_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        boundedRec.id,
        boundedRec.ts,
        boundedRec.ua,
        nUa,
        boundedRec.ip,
        boundedRec.ipSource ?? null,
        boundedRec.method,
        JSON.stringify(boundedRec.headers),
        boundedRec.secret ?? null,
        verifiedJson,
        botName,
        verifiedStatus,
        stats.assetCount ?? 0,
        stats.jsRan ? 1 : 0,
        kindsJson,
        cf?.asn ?? null,
        cf?.asOrg ?? null,
        cf?.country ?? null,
        cf?.colo ?? null,
        cf?.httpProtocol ?? null,
        cf?.tlsVersion ?? null,
        cf?.tlsCipher ?? null,
        cf?.rttMs ?? null,
        webBotAuthJson,
        anomalyFlagsJson,
      ),
    db
      .prepare(
        `INSERT INTO ua_aggregates (norm_ua, ua, count, js_ran)
       VALUES (?, ?, 1, 0)
       ON CONFLICT(norm_ua) DO UPDATE SET count = ua_aggregates.count + 1`,
      )
      .bind(nUa, displayUa),
  ]);
}

export interface HitCommitOptions {
  /** Warning sink, so tests assert loud degradation instead of scraping stderr. */
  warn?: (line: string) => void;
}

/** How a hit's record and its count were reconciled. */
export type HitCommitOutcome = "committed" | "recorded-alone" | "no-trace";

/** Drop the client-supplied display payload: it is what can push a record over the cap. */
function stripPayload(rec: HitRecord): HitRecord {
  const headers = { ...rec.headers };
  delete headers[EVIDENCE_KEYS.reportBody];
  const { timing: _timing, ...rest } = rec;
  return { ...rest, headers };
}

function hasHugeHeader(rec: HitRecord): boolean {
  for (const value of Object.values(rec.headers)) {
    if (value.length > MAX_HEADER_VALUE_CHARS) return true;
  }
  return false;
}

function boundRecord(rec: HitRecord, warn: (line: string) => void): HitRecord {
  if (
    rec.ua.length > MAX_TRACE_UA_CHARS ||
    rec.ip.length > MAX_TRACE_IP_CHARS ||
    rec.method.length > MAX_TRACE_METHOD_CHARS
  ) {
    warn(`[hit] trace ${rec.id} request identity truncated to fit storage`);
  }
  rec = {
    ...rec,
    ua: rec.ua.slice(0, MAX_TRACE_UA_CHARS),
    ip: rec.ip.slice(0, MAX_TRACE_IP_CHARS),
    method: rec.method.slice(0, MAX_TRACE_METHOD_CHARS),
    headers: redactHeaders(rec.headers),
  };
  if (!rec.timing?.length && !rec.headers[EVIDENCE_KEYS.reportBody] && !hasHugeHeader(rec))
    return rec;
  if (encodedSize(rec) <= MAX_RECORD_BYTES) return rec;

  const marker = `payload dropped: ${encodedSize(
    rec,
  )} bytes over the ${MAX_RECORD_BYTES}-byte budget`;
  const stripped = stripPayload(rec);
  let bounded: HitRecord = {
    ...stripped,
    headers: { ...stripped.headers, [EVIDENCE_KEYS.payloadTruncated]: marker },
  };
  if (encodedSize(bounded) > MAX_RECORD_BYTES) {
    bounded = {
      id: rec.id,
      kind: rec.kind,
      ts: rec.ts,
      ua: rec.ua,
      ip: rec.ip,
      method: rec.method,
      headers: { [EVIDENCE_KEYS.payloadTruncated]: marker },
      ...(rec.cookieSent ? { cookieSent: true } : {}),
    };
  }
  warn(
    `[hit] payload on trace ${rec.id} exceeded the storage value limit; stored without it (counts can be re-derived with: npm run backfill)`,
  );
  return bounded;
}

function insertHitStmt(db: D1Database, hitId: string, record: HitRecord): D1PreparedStatement {
  return db
    .prepare(
      `INSERT OR IGNORE INTO hits (
      hit_id, trace_id, kind, ts, ua, ip, method, headers_json, timing_json, cookie_sent
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      hitId,
      record.id,
      record.kind,
      record.ts,
      record.ua,
      record.ip,
      record.method,
      JSON.stringify(record.headers),
      record.timing ? JSON.stringify(record.timing) : null,
      record.cookieSent ? 1 : 0,
    );
}

/**
 * Reconcile a non-homepage hit's RECORD with its INCREMENT in a single D1 batch transaction.
 *
 * Inside `db.batch([...])` (implicit SQLite ACID transaction):
 *  1. Insert the hit record into `hits`.
 *  2. Atomically flip `ua_aggregates.js_ran` by +1 ONLY when `kind === "js-ran"` and the trace's
 *     `js_ran` column is currently 0 (checked BEFORE statement 3 updates it).
 *  3. Atomically increment `traces.asset_count`, set `traces.js_ran`, and append distinct `kind`
 *     to `traces.kinds_json`.
 *
 * If the trace row is absent at commit time (`meta.changes === 0`) or if the batch fails, the
 * raw hit record is preserved via `storeRecordAlone` and a warning naming `npm run backfill` is
 * emitted.
 */
export async function commitHit(
  db: D1Database,
  rec: HitRecord,
  hitId: string,
  _trace: TraceRecord,
  opts: HitCommitOptions = {},
): Promise<HitCommitOutcome> {
  const warn = opts.warn ?? ((line: string) => console.warn(line));
  const bounded = boundRecord(rec, warn);
  const identityOnly: HitRecord = {
    id: rec.id,
    kind: rec.kind,
    ts: rec.ts,
    ua: rec.ua.slice(0, MAX_TRACE_UA_CHARS),
    ip: rec.ip.slice(0, MAX_TRACE_IP_CHARS),
    method: rec.method.slice(0, MAX_TRACE_METHOD_CHARS),
    headers: {},
    ...(rec.cookieSent ? { cookieSent: true } : {}),
  };

  const runBatch = async (record: HitRecord) => {
    const results = await db.batch([
      insertHitStmt(db, hitId, record),
      db
        .prepare(
          `INSERT INTO ua_aggregates (norm_ua, ua, count, js_ran)
         SELECT norm_ua, CASE WHEN ua = '' THEN '(no user-agent)' ELSE ua END, 0,
                CASE WHEN ? = 'js-ran' AND js_ran = 0 THEN 1 ELSE 0 END
         FROM traces WHERE id = ?
         ON CONFLICT(norm_ua) DO UPDATE SET
           js_ran = ua_aggregates.js_ran + CASE
             WHEN ? = 'js-ran' AND EXISTS (SELECT 1 FROM traces WHERE id = ? AND js_ran = 0) THEN 1
             ELSE 0
           END`,
        )
        .bind(record.kind, record.id, record.kind, record.id),
      db
        .prepare(
          `UPDATE traces
         SET asset_count = asset_count + 1,
             js_ran = CASE WHEN ? = 'js-ran' THEN 1 ELSE js_ran END,
             kinds_json = CASE
               WHEN EXISTS (SELECT 1 FROM json_each(kinds_json) WHERE value = ?) THEN kinds_json
               ELSE json_insert(kinds_json, '$[#]', ?)
             END
         WHERE id = ?`,
        )
        .bind(record.kind, record.kind, record.kind, record.id),
    ]);
    const traceChanges = results[2]?.meta?.changes ?? 0;
    return traceChanges > 0;
  };

  let fallback = bounded;
  try {
    const traceUpdated = await runBatch(bounded);
    if (traceUpdated) return "committed";
    warn(
      `[hit] trace ${rec.id} has no stats row to increment; hit recorded without its count; run: npm run backfill`,
    );
    return "recorded-alone";
  } catch (err) {
    warn(
      `[hit] storage rejected the record batch for trace ${rec.id} (${
        (err as Error).message
      }); retrying with its identity fields only`,
    );
    fallback = identityOnly;
    try {
      const traceUpdated = await runBatch(identityOnly);
      if (traceUpdated) return "committed";
      warn(
        `[hit] trace ${rec.id} has no stats row to increment; hit recorded without its count; run: npm run backfill`,
      );
      return "recorded-alone";
    } catch (err2) {
      warn(
        `[hit] storage rejected even the identity-only batch for trace ${rec.id} (${
          (err2 as Error).message
        }); falling back to record-alone; run: npm run backfill`,
      );
    }
  }

  await storeRecordAlone(db, hitId, fallback, identityOnly, rec, warn);
  return "recorded-alone";
}

async function storeRecordAlone(
  db: D1Database,
  hitId: string,
  preferred: HitRecord,
  identityOnly: HitRecord,
  rec: HitRecord,
  warn: (line: string) => void,
): Promise<void> {
  try {
    await insertHitStmt(db, hitId, preferred).run();
    return;
  } catch (err) {
    warn(
      `[hit] storage rejected the hit record for trace ${rec.id} (${
        (err as Error).message
      }); retrying with its identity fields only`,
    );
  }
  try {
    await insertHitStmt(db, hitId, identityOnly).run();
  } catch (err) {
    warn(
      `[hit] could not store any record for trace ${rec.id} (${
        (err as Error).message
      }); the probe is lost - check storage limits before trusting this trace`,
    );
  }
}

/**
 * Unique sortable hit id: `{traceId}:{tsNanosPadded}:{shortId}`.
 * Generated once per hit before commit so retries remain idempotent.
 */
export function hitIdFor(traceId: string, tsNanos: bigint): string {
  return `${traceId}:${tsNanos.toString().padStart(25, "0")}:${shortId()}`;
}

/**
 * The write boundary for a hit's headers (ua-tracer-egg). Two rules, enforced HERE
 * rather than at the caller:
 *  - request-derived headers go through `clientHeaders`, so a reserved name supplied by
 *    a client cannot reach storage even if a new ingress forgets to strip it;
 *  - server-derived evidence may set a reserved name only through the explicit
 *    `evidence` argument, which makes "where did this annotation come from" greppable.
 *  - an evidence name is STORED under its canonical lowercase spelling.
 */
function withEvidence(rec: HitRecord, evidence: HitEvidence): HitRecord {
  const headers = clientHeaders(rec.headers);
  for (const [name, value] of Object.entries(evidence)) {
    if (value === undefined) continue;
    const key = name.toLowerCase();
    if (!isSyntheticHeaderName(key)) {
      console.warn(`[hit] dropped non-reserved evidence header "${name}" on trace ${rec.id}`);
      continue;
    }
    headers[key] = value;
  }
  return { ...rec, headers };
}

export async function logHit(
  db: D1Database,
  rec: HitRecord,
  evidence: HitEvidence = {},
): Promise<void> {
  rec = withEvidence(rec, evidence);
  const tsNanos =
    BigInt(rec.ts) * 1000000n + BigInt(Math.floor(performance.now() * 1000) % 1000000);
  const hitId = hitIdFor(rec.id, tsNanos);

  if (rec.kind !== "homepage") {
    const trace = await getTrace(db, rec.id);
    if (trace) {
      await commitHit(db, rec, hitId, trace);
    } else {
      const bounded = boundRecord(rec, (line) => console.warn(line));
      await insertHitStmt(db, hitId, bounded).run();
    }
  } else {
    const bounded = boundRecord(rec, (line) => console.warn(line));
    await insertHitStmt(db, hitId, bounded).run();
  }

  console.log(
    `[hit] trace=${rec.id} kind=${rec.kind} ip=${rec.ip.slice(0, 80)} ua="${rec.ua.slice(0, 80)}"`,
  );
}

interface RawTraceRow {
  id: string;
  ts: number;
  ua: string;
  norm_ua?: string;
  ip: string;
  ip_source?: string | null;
  method?: string;
  headers_json?: string;
  secret?: string | null;
  verified_json: string | null;
  asset_count?: number;
  js_ran?: number;
  kinds_json?: string;
  asn: number | null;
  as_org: string | null;
  country: string | null;
  colo: string | null;
  http_protocol: string | null;
  tls_version: string | null;
  tls_cipher: string | null;
  rtt_ms: number | null;
  web_bot_auth_json?: string | null;
  anomaly_flags_json?: string | null;
}

function cfFromRow(row: RawTraceRow): CfEdgeMeta | undefined {
  const cf: CfEdgeMeta = {};
  if (row.asn !== null && row.asn !== undefined) cf.asn = Number(row.asn);
  if (row.as_org) cf.asOrg = row.as_org;
  if (row.country) cf.country = row.country;
  if (row.colo) cf.colo = row.colo;
  if (row.http_protocol) cf.httpProtocol = row.http_protocol;
  if (row.tls_version) cf.tlsVersion = row.tls_version;
  if (row.tls_cipher) cf.tlsCipher = row.tls_cipher;
  if (row.rtt_ms !== null && row.rtt_ms !== undefined) cf.rttMs = Number(row.rtt_ms);
  return Object.keys(cf).length > 0 ? cf : undefined;
}

function parseJsonOr<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function traceRecordFromRow(row: RawTraceRow): TraceRecord {
  const cf = cfFromRow(row);
  const ipSource =
    row.ip_source === "peer" || row.ip_source === "claimed" || row.ip_source === "unknown"
      ? row.ip_source
      : undefined;
  const webBotAuth = row.web_bot_auth_json
    ? parseJsonOr<WebBotAuthInfo | null>(row.web_bot_auth_json, null)
    : null;
  const anomalyFlags = row.anomaly_flags_json
    ? parseJsonOr<string[]>(row.anomaly_flags_json, [])
    : [];
  return {
    id: row.id,
    ts: Number(row.ts),
    ua: row.ua,
    ip: row.ip,
    ...(ipSource ? { ipSource } : {}),
    method: row.method ?? "GET",
    headers: parseJsonOr<Record<string, string>>(row.headers_json, {}),
    ...(row.secret ? { secret: row.secret } : {}),
    verified: parseJsonOr<BotVerification | null>(row.verified_json, null),
    ...(cf ? { cf } : {}),
    ...(webBotAuth ? { webBotAuth } : {}),
    ...(anomalyFlags.length > 0 ? { anomalyFlags } : {}),
  };
}

export function traceStatsFromRow(row: RawTraceRow): TraceStats {
  const cf = cfFromRow(row);
  const webBotAuth = row.web_bot_auth_json
    ? parseJsonOr<WebBotAuthInfo | null>(row.web_bot_auth_json, null)
    : null;
  const anomalyFlags = row.anomaly_flags_json
    ? parseJsonOr<string[]>(row.anomaly_flags_json, [])
    : [];
  return {
    id: row.id,
    ts: Number(row.ts),
    ua: row.ua,
    ip: row.ip,
    assetCount: Number(row.asset_count ?? 0),
    jsRan: Boolean(row.js_ran),
    kinds: parseJsonOr<AssetKind[]>(row.kinds_json, []),
    verified: parseJsonOr<BotVerification | null>(row.verified_json, null),
    ...(cf ? { cf } : {}),
    ...(webBotAuth ? { webBotAuth } : {}),
    ...(anomalyFlags.length > 0 ? { anomalyFlags } : {}),
  };
}

export async function getTrace(db: D1Database, id: string): Promise<TraceRecord | null> {
  const row = await db
    .prepare(
      `SELECT id, ts, ua, ip, ip_source, method, headers_json, secret, verified_json,
            asn, as_org, country, colo, http_protocol, tls_version, tls_cipher, rtt_ms,
            web_bot_auth_json, anomaly_flags_json
     FROM traces WHERE id = ?`,
    )
    .bind(id)
    .first<RawTraceRow>();
  return row ? traceRecordFromRow(row) : null;
}

export async function getTraceStats(db: D1Database, id: string): Promise<TraceStats | null> {
  const row = await db
    .prepare(
      `SELECT id, ts, ua, ip, verified_json, asset_count, js_ran, kinds_json,
            asn, as_org, country, colo, http_protocol, tls_version, tls_cipher, rtt_ms,
            web_bot_auth_json, anomaly_flags_json
     FROM traces WHERE id = ?`,
    )
    .bind(id)
    .first<RawTraceRow>();
  return row ? traceStatsFromRow(row) : null;
}

export async function appendTraceAnomalyFlag(
  db: D1Database,
  traceId: string,
  flag: string,
): Promise<void> {
  if (!traceId || !flag) return;
  // One atomic UPDATE: concurrent appends (hit logging runs in waitUntil) cannot overwrite
  // each other's flags. Malformed JSON counts as an empty list; the list is capped at 16.
  await db
    .prepare(
      `WITH cur AS (
         SELECT COALESCE(CASE WHEN json_valid(anomaly_flags_json) THEN anomaly_flags_json END, '[]') AS j
         FROM traces WHERE id = ?1
       )
       UPDATE traces
       SET anomaly_flags_json = json_insert((SELECT j FROM cur), '$[#]', ?2)
       WHERE id = ?1
         AND json_array_length((SELECT j FROM cur)) < 16
         AND NOT EXISTS (SELECT 1 FROM json_each((SELECT j FROM cur)) WHERE value = ?2)`,
    )
    .bind(traceId, flag)
    .run();
}

interface RawHitRow {
  hit_id: string;
  trace_id: string;
  kind: AssetKind;
  ts: number;
  ua: string;
  ip: string;
  method: string;
  headers_json: string;
  timing_json: string | null;
  cookie_sent: number;
}

export async function listHits(db: D1Database, id: string): Promise<HitRecord[]> {
  const res = await db
    .prepare(
      `SELECT hit_id, trace_id, kind, ts, ua, ip, method, headers_json, timing_json, cookie_sent
     FROM hits WHERE trace_id = ? ORDER BY ts ASC, hit_id ASC`,
    )
    .bind(id)
    .all<RawHitRow>();
  return res.results.map((r) => ({
    id: r.trace_id,
    hitId: r.hit_id,
    kind: r.kind,
    ts: Number(r.ts),
    ua: r.ua,
    ip: r.ip,
    method: r.method,
    headers: parseJsonOr<Record<string, string>>(r.headers_json, {}),
    ...(r.timing_json
      ? { timing: parseJsonOr<ResourceTiming[] | undefined>(r.timing_json, undefined) }
      : {}),
    ...(r.cookie_sent ? { cookieSent: true } : {}),
  }));
}

export async function recentTraces(db: D1Database, limit = 100): Promise<TraceStats[]> {
  const res = await db
    .prepare(
      `SELECT id, ts, ua, ip, verified_json, asset_count, js_ran, kinds_json,
            asn, as_org, country, colo, http_protocol, tls_version, tls_cipher, rtt_ms,
            web_bot_auth_json, anomaly_flags_json
     FROM traces ORDER BY ts DESC, id ASC LIMIT ?`,
    )
    .bind(limit)
    .all<RawTraceRow>();
  return res.results.map(traceStatsFromRow);
}

export async function searchTracesByUa(
  db: D1Database,
  uaFilter: string,
  collectLimit = 2000,
): Promise<{ traces: TraceStats[]; truncated: boolean }> {
  const needle = (uaFilter || "").trim().toLowerCase();
  if (needle.length > MAX_TRACE_UA_CHARS) {
    return { traces: [], truncated: false };
  }
  const selectCols = `SELECT id, ts, ua, ip, verified_json, asset_count, js_ran, kinds_json,
            asn, as_org, country, colo, http_protocol, tls_version, tls_cipher, rtt_ms,
            web_bot_auth_json, anomaly_flags_json
     FROM traces`;

  let rows: RawTraceRow[];
  if (!needle) {
    rows = (
      await db
        .prepare(`${selectCols} ORDER BY ts DESC, id ASC LIMIT ?`)
        .bind(collectLimit + 1)
        .all<RawTraceRow>()
    ).results;
  } else {
    const exactKey = normUa(uaFilter);
    const exactAgg = await db
      .prepare("SELECT 1 AS hit FROM ua_aggregates WHERE norm_ua = ?")
      .bind(exactKey)
      .first<{ hit: number }>();
    if (exactAgg) {
      rows = (
        await db
          .prepare(`${selectCols} WHERE norm_ua = ? ORDER BY ts DESC, id ASC LIMIT ?`)
          .bind(exactKey, collectLimit + 1)
          .all<RawTraceRow>()
      ).results;
    } else {
      rows = (
        await db
          .prepare(`${selectCols} WHERE instr(LOWER(ua), ?) > 0 ORDER BY ts DESC, id ASC LIMIT ?`)
          .bind(needle, collectLimit + 1)
          .all<RawTraceRow>()
      ).results;
    }
  }

  const truncated = rows.length > collectLimit;
  const traces = (truncated ? rows.slice(0, collectLimit) : rows).map(traceStatsFromRow);
  return { traces, truncated };
}

export async function uaAggregate(
  db: D1Database,
  uaFilter = "",
): Promise<{
  entries: [string, { count: number; jsRan: number }][];
  total: number;
}> {
  const needle = uaFilter.trim().toLowerCase();
  const res = needle
    ? await db
        .prepare(
          `SELECT ua, count, js_ran FROM ua_aggregates
       WHERE instr(LOWER(ua), ?) > 0 ORDER BY count DESC`,
        )
        .bind(needle)
        .all<{ ua: string; count: number; js_ran: number }>()
    : await db
        .prepare("SELECT ua, count, js_ran FROM ua_aggregates ORDER BY count DESC")
        .all<{ ua: string; count: number; js_ran: number }>();

  const entries: [string, { count: number; jsRan: number }][] = [];
  let total = 0;
  for (const row of res.results) {
    const count = Number(row.count);
    const jsRan = Number(row.js_ran);
    entries.push([row.ua, { count, jsRan }]);
    total += count;
  }
  return { entries, total };
}

export interface ProbeRecord {
  id?: string;
  path: string;
  ts: number;
  ua: string;
  ip: string;
  method: string;
  cf?: CfEdgeMeta;
}

export async function logProbe(
  db: D1Database,
  path: string,
  req: Request,
  ip: string,
  cf?: CfEdgeMeta,
  now = Date.now(),
): Promise<void> {
  const boundedPath = path.slice(0, MAX_PROBE_PATH_CHARS);
  const ua = (req.headers.get("user-agent") ?? "").slice(0, MAX_PROBE_UA_CHARS);
  const method = req.method.toUpperCase().slice(0, MAX_PROBE_METHOD_CHARS);
  const boundedCf = boundCfMeta(cf);
  const ts = now;
  const expiresAt = ts + PROBE_TTL_MS;
  const record: ProbeRecord = { path: boundedPath, ts, ua, ip, method, cf: boundedCf };
  console.log(
    `[probe] ${method} ${boundedPath.slice(0, 80)} ip=${ip.slice(0, 80)} ua="${ua.slice(0, 80)}"`,
  );
  if (encodedSize(record) > MAX_RECORD_BYTES) {
    console.warn("[probe] storage write failed; dropped unsolicited probe");
    return;
  }
  try {
    await db
      .prepare(
        `INSERT INTO probes (id, path, ts, ua, ip, method, expires_at, asn, as_org, country, http_protocol)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        `${ts.toString().padStart(15, "0")}:${shortId()}`,
        boundedPath,
        ts,
        ua,
        ip,
        method,
        expiresAt,
        boundedCf?.asn ?? null,
        boundedCf?.asOrg ?? null,
        boundedCf?.country ?? null,
        boundedCf?.httpProtocol ?? null,
      )
      .run();
  } catch {
    // Logging a probe is best-effort: an unavailable write must not change response status.
    // Never put untrusted values in the warning.
    console.warn("[probe] storage write failed; dropped unsolicited probe");
  }
}

interface RawProbeRow {
  id: string;
  path: string;
  ts: number;
  ua: string;
  ip: string;
  method: string;
  asn: number | null;
  as_org: string | null;
  country: string | null;
  http_protocol: string | null;
}

export async function recentProbes(
  db: D1Database,
  limit = 200,
  now = Date.now(),
): Promise<ProbeRecord[]> {
  const res = await db
    .prepare(
      `SELECT id, path, ts, ua, ip, method, asn, as_org, country, http_protocol
     FROM probes WHERE expires_at > ? ORDER BY ts DESC, id ASC LIMIT ?`,
    )
    .bind(now, limit)
    .all<RawProbeRow>();
  return res.results.map((r) => {
    const cf: CfEdgeMeta = {};
    if (r.asn !== null && r.asn !== undefined) cf.asn = Number(r.asn);
    if (r.as_org) cf.asOrg = r.as_org;
    if (r.country) cf.country = r.country;
    if (r.http_protocol) cf.httpProtocol = r.http_protocol;
    return {
      id: r.id,
      path: r.path,
      ts: Number(r.ts),
      ua: r.ua,
      ip: r.ip,
      method: r.method,
      ...(Object.keys(cf).length > 0 ? { cf } : {}),
    };
  });
}

export async function pruneExpiredProbes(db: D1Database, now = Date.now()): Promise<number> {
  const res = await db.prepare("DELETE FROM probes WHERE expires_at <= ?").bind(now).run();
  return Number(res.meta?.changes ?? 0);
}

export async function getBotRangeCache(
  db: D1Database,
  name: string,
): Promise<{ fetchedAt: number; prefixes: string[] } | null> {
  const row = await db
    .prepare("SELECT fetched_at, prefixes_json FROM bot_ranges WHERE name = ?")
    .bind(name)
    .first<{ fetched_at: number; prefixes_json: string }>();
  if (!row) return null;
  const prefixes = parseJsonOr<string[]>(row.prefixes_json, []);
  return { fetchedAt: Number(row.fetched_at), prefixes };
}

export async function setBotRangeCache(
  db: D1Database,
  name: string,
  fetchedAt: number,
  prefixes: string[],
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO bot_ranges (name, fetched_at, prefixes_json)
     VALUES (?, ?, ?)
     ON CONFLICT(name) DO UPDATE SET fetched_at = excluded.fetched_at, prefixes_json = excluded.prefixes_json`,
    )
    .bind(name, fetchedAt, JSON.stringify(prefixes))
    .run();
}

export async function getRepairStatus<T>(db: D1Database): Promise<T | null> {
  const row = await db
    .prepare("SELECT status_json FROM repair_status WHERE id = 'last'")
    .first<{ status_json: string }>();
  if (!row) return null;
  return parseJsonOr<T | null>(row.status_json, null);
}

export async function setRepairStatus<T>(db: D1Database, status: T): Promise<void> {
  await db
    .prepare(
      `INSERT INTO repair_status (id, status_json)
     VALUES ('last', ?)
     ON CONFLICT(id) DO UPDATE SET status_json = excluded.status_json`,
    )
    .bind(JSON.stringify(status))
    .run();
}
