// "Can I use" for bots: a feature-by-bot support table (JS execution, ES modules, Wasm, CSS,
// HTTP/TLS, client hints, Web Bot Auth, robots.txt and more) built from verified traffic only, so
// a spoofed UA can't change a verified cell. One `stats_snapshots` row refreshed at most hourly;
// optional `?add=` columns compare unverified crawlers, social unfurlers, or browsers alongside.

import { prefersMarkdown } from "./markdown.ts";
import { SCORECARD_BOT_NAMES } from "./robots-scorecard.ts";
import { readThroughSnapshot } from "./snapshots.ts";
import {
  classifyAgentFamily,
  familyQueryHints,
  KNOWN_AGENT_FAMILIES,
  resolveAgentFamilyBySlug,
  type WebBotAuthInfo,
} from "./storage.ts";
import { type BuildInfo, escapeHtml, pageShell, REPO_URL } from "./views.ts";

export const CAPABILITY_WINDOW_DAYS = 30;
/** Fewer traces than this and a cell shows "unknown" ("?"). */
export const CAPABILITY_MIN_SAMPLES = 3;
/** At or above this share a cell is "yes"; above 0 and below it, "partial". */
export const CAPABILITY_YES_PCT = 50;
export const CAPABILITY_MAX_AGE_MS = 60 * 60 * 1000;
/** Most recent verified traces sampled per bot (and for Web Bot Auth traffic). */
export const CAPABILITY_PER_BOT_LIMIT = 2_000;
/** Maximum ad-hoc comparison columns a user can append via `?add=`. */
export const CAPABILITY_MAX_ADDED_BOTS = 6;
/** Traces sampled per user-added comparison column. */
export const CAPABILITY_ADDED_SAMPLE_LIMIT = 500;
const DAY_MS = 24 * 60 * 60 * 1000;
const SNAPSHOT_KEY = "capability-matrix:v2";

export type SupportLevel = "yes" | "partial" | "no" | "unknown";

export type CapabilityGroup =
  | "Fetching & HTML"
  | "Media & Metadata"
  | "Modern CSS"
  | "JS & Web APIs"
  | "Transport & Identity"
  | "Politeness";

interface FeatureSample {
  kinds: Set<string>;
  headers: Record<string, string>;
  wba: WebBotAuthInfo | null;
  httpProtocol: string | null;
  tlsVersion: string | null;
}

export interface CapabilityFeature {
  key: string;
  group: CapabilityGroup;
  label: string;
  description: string;
  /** For "Politeness" features, a trace counts as supporting when the test returns false. */
  test: (s: FeatureSample) => boolean;
  inverted?: boolean;
}

const has = (k: string) => (s: FeatureSample) => s.kinds.has(k);

export const CAPABILITY_FEATURES: readonly CapabilityFeature[] = [
  // Fetching & HTML
  {
    key: "css",
    group: "Fetching & HTML",
    label: "CSS stylesheets",
    description: "Fetches linked stylesheets",
    test: has("css"),
  },
  {
    key: "css-bg",
    group: "Fetching & HTML",
    label: "CSS background images",
    description: "Fetches background images referenced from CSS",
    test: has("css-bg"),
  },
  {
    key: "css-import",
    group: "Fetching & HTML",
    label: "CSS @import",
    description: "Follows nested @import stylesheet rules",
    test: has("css-import"),
  },
  {
    key: "font",
    group: "Fetching & HTML",
    label: "Web fonts (@font-face)",
    description: "Fetches @font-face font files referenced by CSS",
    test: has("css-font"),
  },
  {
    key: "img",
    group: "Fetching & HTML",
    label: "HTML <img>",
    description: "Fetches inline <img> elements in the document",
    test: has("img"),
  },
  {
    key: "lazy-img",
    group: "Fetching & HTML",
    label: "Lazy-loaded <img>",
    description: 'Fetches below-the-fold <img loading="lazy"> elements',
    test: has("lazy-img"),
  },
  {
    key: "noscript-img",
    group: "Fetching & HTML",
    label: "<noscript> fallback",
    description: "Fetches image elements nested inside <noscript>",
    test: has("noscript-img"),
  },
  {
    key: "shadow-img",
    group: "Fetching & HTML",
    label: "Declarative Shadow DOM",
    description: 'Descends into <template shadowrootmode="open">',
    test: has("shadow-img"),
  },
  {
    key: "html-link",
    group: "Fetching & HTML",
    label: "Follows HTML links",
    description: "Requests a page linked by a plain <a href> in the HTML source",
    test: has("html-link"),
  },
  {
    key: "js-link",
    group: "Fetching & HTML",
    label: "Follows JS-inserted links",
    description: "Requests a link that exists only in the DOM after JavaScript ran (rendered page)",
    test: has("js-link"),
  },
  {
    key: "wasm-link",
    group: "Fetching & HTML",
    label: "Follows Wasm-gated links",
    description: "Requests a link that JavaScript adds only after a WebAssembly export returns",
    test: has("wasm-link"),
  },
  {
    key: "iframe",
    group: "Fetching & HTML",
    label: "<iframe> subdocuments",
    description: "Fetches nested <iframe> HTML documents",
    test: has("iframe"),
  },
  {
    key: "iframe-img",
    group: "Fetching & HTML",
    label: "Assets inside <iframe>",
    description: "Fetches subresources referenced inside a nested iframe",
    test: has("iframe-img"),
  },
  {
    key: "svg-img",
    group: "Fetching & HTML",
    label: "Inline <svg> <image>",
    description: "Fetches <image> links embedded inside inline SVG",
    test: has("svg-img"),
  },
  {
    key: "preload",
    group: "Fetching & HTML",
    label: '<link rel="preload">',
    description: 'Fetches resources declared with rel="preload"',
    test: has("preload"),
  },
  {
    key: "prefetch",
    group: "Fetching & HTML",
    label: '<link rel="prefetch">',
    description: 'Fetches resources declared with rel="prefetch"',
    test: has("prefetch"),
  },
  {
    key: "speculation-prefetch",
    group: "Fetching & HTML",
    label: "Speculation Rules",
    description: "Follows Speculation-Rules header prefetch rules",
    test: has("speculation-prefetch"),
  },
  {
    key: "markdown-alt",
    group: "Fetching & HTML",
    label: "Markdown alternate link",
    description: 'Follows <link rel="alternate" type="text/markdown">',
    test: has("markdown-alt"),
  },
  {
    key: "redirect",
    group: "Fetching & HTML",
    label: "Follows 302 redirects",
    description: "Follows an HTTP 302 subresource redirect",
    test: has("redirect-target"),
  },
  {
    key: "js-dl",
    group: "Fetching & HTML",
    label: "Downloads JS",
    description: "Fetches the classic <script src> file",
    test: has("js"),
  },

  // Media & Metadata
  {
    key: "avif",
    group: "Media & Metadata",
    label: "AVIF via <picture>",
    description: "Picks the AVIF source of a <picture> element",
    test: has("pic-avif"),
  },
  {
    key: "webp",
    group: "Media & Metadata",
    label: "WebP via <picture>",
    description: "Picks the WebP source of a <picture> element",
    test: has("pic-webp"),
  },
  {
    key: "dpr-2x",
    group: "Media & Metadata",
    label: "HiDPI srcset (2x)",
    description: "Picks the 2x candidate from an image srcset",
    test: has("dpr-2x"),
  },
  {
    key: "video-poster",
    group: "Media & Metadata",
    label: "<video> poster",
    description: "Fetches <video poster> preview images",
    test: has("video-poster"),
  },
  {
    key: "video-src",
    group: "Media & Metadata",
    label: "<video> MP4 stream",
    description: "Fetches <video> MP4 media streams",
    test: has("video-src"),
  },
  {
    key: "video-track",
    group: "Media & Metadata",
    label: "WebVTT <track>",
    description: "Fetches <track> WebVTT caption files",
    test: has("video-track"),
  },
  {
    key: "og-image",
    group: "Media & Metadata",
    label: "Open Graph / social cards",
    description: "Fetches og:image or twitter:image social preview images",
    test: (s) => s.kinds.has("og-image") || s.kinds.has("twitter-image"),
  },
  {
    key: "manifest",
    group: "Media & Metadata",
    label: "Web App Manifest",
    description: 'Fetches <link rel="manifest"> metadata',
    test: has("manifest"),
  },

  // Modern CSS
  {
    key: "css-has",
    group: "Modern CSS",
    label: "CSS :has()",
    description: "Matches @supports (selector(:has(*)))",
    test: has("css-has"),
  },
  {
    key: "css-anchor",
    group: "Modern CSS",
    label: "CSS Anchor Positioning",
    description: "Matches @supports (anchor-name: --a)",
    test: has("css-anchor"),
  },
  {
    key: "css-scroll-timeline",
    group: "Modern CSS",
    label: "Scroll-driven animations",
    description: "Matches @supports (animation-timeline: scroll())",
    test: has("css-scroll-timeline"),
  },
  {
    key: "css-print",
    group: "Modern CSS",
    label: "Print stylesheets",
    description: 'Downloads <link rel="stylesheet" media="print">',
    test: has("css-print"),
  },
  {
    key: "css-dark",
    group: "Modern CSS",
    label: "Dark color scheme",
    description: "Matches @media (prefers-color-scheme: dark)",
    test: has("css-dark"),
  },
  {
    key: "css-gamut-p3",
    group: "Modern CSS",
    label: "Display P3 color gamut",
    description: "Matches @media (color-gamut: p3)",
    test: has("css-gamut-p3"),
  },

  // JS & Web APIs
  {
    key: "js-ran",
    group: "JS & Web APIs",
    label: "Runs JS",
    description: "Executes classic <script> code",
    test: has("js-ran"),
  },
  {
    key: "js-delayed",
    group: "JS & Web APIs",
    label: "Delayed JS (1.5s timer)",
    description: "Keeps page open long enough for a 1.5s setTimeout callback",
    test: has("js-delayed"),
  },
  {
    key: "module-ran",
    group: "JS & Web APIs",
    label: "ES modules",
    description: 'Executes <script type="module"> code',
    test: has("module-ran"),
  },
  {
    key: "fetch-ran",
    group: "JS & Web APIs",
    label: "fetch()",
    description: "Executes runtime fetch() + Promise chains",
    test: has("fetch-ran"),
  },
  {
    key: "wasm-ran",
    group: "JS & Web APIs",
    label: "WebAssembly",
    description: "Compiles and instantiates a Wasm module",
    test: has("wasm-ran"),
  },
  {
    key: "worker-ran",
    group: "JS & Web APIs",
    label: "Web Workers",
    description: "Starts and executes a dedicated Worker script",
    test: has("worker-ran"),
  },
  {
    key: "ws",
    group: "JS & Web APIs",
    label: "WebSocket",
    description: "Upgrades and opens a WebSocket connection",
    test: has("ws"),
  },
  {
    key: "sse",
    group: "JS & Web APIs",
    label: "EventSource (SSE)",
    description: "Opens a Server-Sent Events stream",
    test: has("sse"),
  },
  {
    key: "timing",
    group: "JS & Web APIs",
    label: "Resource Timing + beacon",
    description: "Posts PerformanceResourceTiming entries via sendBeacon/fetch",
    test: has("timing"),
  },
  {
    key: "csp-report",
    group: "JS & Web APIs",
    label: "CSP violation reports",
    description: "Dispatches Content-Security-Policy-Report-Only violations",
    test: has("csp-report"),
  },
  {
    key: "reporting-api",
    group: "JS & Web APIs",
    label: "Reporting API",
    description: "Delivers ReportingObserver / Reporting-Endpoints payloads",
    test: has("report"),
  },
  {
    key: "fetch-later",
    group: "JS & Web APIs",
    label: "fetchLater()",
    description: "Supports deferred fetchLater() beacons",
    test: has("fetch-later"),
  },
  {
    key: "pagehide",
    group: "JS & Web APIs",
    label: "Teardown (pagehide)",
    description: "Fires pagehide / visibilitychange leave beacons on navigation",
    test: has("pagehide"),
  },
  {
    key: "webmcp",
    group: "JS & Web APIs",
    label: "WebMCP API",
    description: "Exposes document.modelContext / navigator.modelContext",
    test: has("webmcp-api"),
  },
  {
    key: "webmcp-tool",
    group: "JS & Web APIs",
    label: "WebMCP tool invocation",
    description: "Invokes the registered report_agent_visit WebMCP tool",
    test: has("webmcp-tool"),
  },
  {
    key: "agent-form",
    group: "JS & Web APIs",
    label: "Agent form actuation",
    description: "Submits the diagnostic WebMCP / agent form probe",
    test: has("agent-form"),
  },

  // Transport & Identity
  {
    key: "http2-plus",
    group: "Transport & Identity",
    label: "HTTP/2 or HTTP/3",
    description: "Negotiates HTTP/2 or HTTP/3 at the Cloudflare edge",
    test: (s) => s.httpProtocol === "HTTP/2" || s.httpProtocol === "HTTP/3",
  },
  {
    key: "http3",
    group: "Transport & Identity",
    label: "HTTP/3 (QUIC)",
    description: "Negotiates HTTP/3 over QUIC at the Cloudflare edge",
    test: (s) => s.httpProtocol === "HTTP/3",
  },
  {
    key: "tls13",
    group: "Transport & Identity",
    label: "TLS 1.3",
    description: "Connects with TLSv1.3",
    test: (s) => s.tlsVersion === "TLSv1.3",
  },
  {
    key: "brotli",
    group: "Transport & Identity",
    label: "Brotli (br)",
    description: "Advertises br in Accept-Encoding",
    test: (s) => /\bbr\b/i.test(s.headers["accept-encoding"] ?? ""),
  },
  {
    key: "zstd",
    group: "Transport & Identity",
    label: "Zstd compression",
    description: "Advertises zstd in Accept-Encoding",
    test: (s) => /\bzstd\b/i.test(s.headers["accept-encoding"] ?? ""),
  },
  {
    key: "accept-markdown",
    group: "Transport & Identity",
    label: "Accept: text/markdown",
    description: "Requests Markdown directly via the HTTP Accept header",
    test: (s) => /\btext\/markdown\b/i.test(s.headers.accept ?? ""),
  },
  {
    key: "client-hints",
    group: "Transport & Identity",
    label: "UA Client Hints",
    description: "Sends Sec-CH-UA on the page request",
    test: (s) => typeof s.headers["sec-ch-ua"] === "string" && s.headers["sec-ch-ua"].length > 0,
  },
  {
    key: "web-bot-auth",
    group: "Transport & Identity",
    label: "Web Bot Auth",
    description: "Signs requests with a verifiable RFC 9421 Web Bot Auth signature",
    test: (s) => s.wba?.verified === true,
  },
  {
    key: "harness",
    group: "Transport & Identity",
    label: "Automation harness signal",
    description: "Reports navigator.webdriver, Playwright, Puppeteer, or HeadlessChrome markers",
    test: has("harness"),
  },

  // Politeness
  {
    key: "robots",
    group: "Politeness",
    label: "Obeys robots.txt",
    description: "Does not fetch the robots.txt-disallowed trap",
    test: has("robots-disallowed"),
    inverted: true,
  },
  {
    key: "media-trap",
    group: "Politeness",
    label: "Skips never-matching CSS",
    description: "Does not fetch a stylesheet whose media query can never match",
    test: has("css-never"),
    inverted: true,
  },
];

export interface CapabilityCell {
  level: SupportLevel;
  pct: number;
  count: number;
  /** Visits this cell is based on. Absent in snapshots stored before Markdown visits were left out. */
  samples?: number;
}

export interface CapabilityBotColumn {
  familySlug: string;
  label: string;
  samples: number;
  added?: boolean;
  source?: "verified" | "signed" | "reference" | "unverified";
  addToken?: string;
}

export type AddedBotSpec =
  | { kind: "family"; slug: string; label: string; token: string }
  | { kind: "ua"; query: string; label: string; token: string };

export interface CapabilityMatrix {
  generatedAt: string;
  windowDays: number;
  minSamples: number;
  yesPct: number;
  bots: CapabilityBotColumn[];
  features: Array<{
    key: string;
    group: string;
    label: string;
    description: string;
    cells: Record<string, CapabilityCell>;
  }>;
}

interface RawCapabilityRow {
  id: string;
  ua: string;
  bot_name: string | null;
  verified_status: string | null;
  js_ran: number;
  kinds_json: string;
  headers_json: string;
  web_bot_auth_json: string | null;
  http_protocol: string | null;
  tls_version: string | null;
}

const CAPABILITY_COLS =
  "id, ua, bot_name, verified_status, js_ran, kinds_json, headers_json, web_bot_auth_json, http_protocol, tls_version";

function parseJson<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function rowToFeatureSample(r: RawCapabilityRow): {
  sample: FeatureSample;
  wbaInfo: WebBotAuthInfo | null;
} {
  const wbaInfo = parseJson<WebBotAuthInfo | null>(r.web_bot_auth_json, null);
  const kinds = new Set(parseJson<string[]>(r.kinds_json, []));
  if (Number(r.js_ran) === 1) kinds.add("js-ran");
  const rawHeaders = parseJson<Record<string, string>>(r.headers_json, {});
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(rawHeaders)) headers[k.toLowerCase()] = String(v);
  return {
    wbaInfo,
    sample: {
      kinds,
      headers,
      wba: wbaInfo,
      httpProtocol: r.http_protocol ?? null,
      tlsVersion: r.tls_version ?? null,
    },
  };
}

export function supportLevel(count: number, samples: number, inverted = false): CapabilityCell {
  // `count` is always reported as the number of supporting traces, inverted features included.
  const n = inverted ? Math.max(0, samples - count) : count;
  if (samples < CAPABILITY_MIN_SAMPLES) return { level: "unknown", pct: 0, count: n };
  // Classify on the exact share; round only what is displayed.
  const share = (n / samples) * 100;
  const pct = Math.round(share * 10) / 10;
  const level: SupportLevel =
    n === 0
      ? "no"
      : share >= CAPABILITY_YES_PCT
        ? inverted && count > 0
          ? "partial"
          : "yes"
        : "partial";
  return { level, pct, count: n };
}

/**
 * One feature's cell for one bot. A visit that got the Markdown page was never offered the HTML page's
 * features, so it counts only for what the request itself shows.
 */
function featureCell(
  feature: (typeof CAPABILITY_FEATURES)[number],
  all: readonly FeatureSample[],
): CapabilityCell {
  // `harness` is listed with the request's own traits, but main.js reports it.
  const fromRequest = feature.group === "Transport & Identity" && feature.key !== "harness";
  const samples = fromRequest ? all : all.filter((s) => !prefersMarkdown(s.headers.accept));
  const count = samples.filter((s) => feature.test(s)).length;
  return { ...supportLevel(count, samples.length, feature.inverted), samples: samples.length };
}

/**
 * Column for a trace that only a Web Bot Auth signature vouches for. The signature proves who
 * holds the Signature-Agent key directory, not which bot the UA claims to be, so such traces are
 * grouped by the signer's host and never credited to a named crawler family.
 */
export function signerColumn(
  agent: string | null | undefined,
): { slug: string; label: string } | null {
  if (!agent) return null;
  const raw = agent.trim().replace(/^"|"$/g, "");
  let host: string;
  try {
    host = new URL(raw.includes("://") ? raw : `https://${raw}`).hostname.toLowerCase();
  } catch {
    return null;
  }
  if (!host) return null;
  // The hostname itself is the key, so distinct signers can never share a column.
  return { slug: `signed:${host}`, label: `Signed by ${host}` };
}

function stripControlChars(raw: string): string {
  return [...raw]
    .map((ch) => (ch.charCodeAt(0) < 0x20 || ch.charCodeAt(0) === 0x7f ? " " : ch))
    .join("");
}

/**
 * Parse `?add=`, `?add_family=`, and `?add_ua=` query params into bounded comparison specs.
 * Supports registered family slugs (e.g. `chrome`, `amazonbot`) and custom `ua:<substring>` specs.
 */
export function parseAddedBotSpecs(params: URLSearchParams): AddedBotSpec[] {
  const rawList: string[] = [];
  for (const val of params.getAll("add")) {
    if (val) rawList.push(val);
  }
  const fam = params.get("add_family")?.trim();
  if (fam) rawList.push(fam);
  const customUa = params.get("add_ua")?.trim();
  if (customUa) {
    rawList.push(customUa.toLowerCase().startsWith("ua:") ? customUa : `ua:${customUa}`);
  }

  const out: AddedBotSpec[] = [];
  const seenTokens = new Set<string>();
  for (const item of rawList) {
    if (out.length >= CAPABILITY_MAX_ADDED_BOTS) break;
    const cleaned = stripControlChars(item).trim();
    if (!cleaned) continue;
    if (cleaned.toLowerCase().startsWith("ua:")) {
      const query = cleaned.slice(3).trim().slice(0, 80);
      if (query.length < 2) continue;
      const token = `ua:${query}`;
      const key = token.toLowerCase();
      if (seenTokens.has(key)) continue;
      seenTokens.add(key);
      out.push({ kind: "ua", query, label: query, token });
      continue;
    }
    const family = resolveAgentFamilyBySlug(cleaned.toLowerCase());
    if (!family || family.slug === "other" || family.slug === "other-bots") continue;
    const key = family.slug.toLowerCase();
    if (seenTokens.has(key)) continue;
    seenTokens.add(key);
    out.push({ kind: "family", slug: family.slug, label: family.label, token: family.slug });
  }
  return out;
}

async function loadAddedBotSamples(
  db: D1Database,
  spec: AddedBotSpec,
  since: number,
  now: number,
): Promise<FeatureSample[]> {
  let rows: RawCapabilityRow[] = [];

  if (spec.kind === "family") {
    const hints = familyQueryHints(spec.slug);
    const normUas: string[] = [];
    if (hints.uaTokens.length > 0) {
      const cond = hints.uaTokens.map(() => "instr(norm_ua, ?) > 0").join(" OR ");
      const agg = await db
        .prepare(
          `SELECT norm_ua, ua FROM ua_aggregates WHERE ${cond} ORDER BY count DESC LIMIT 200`,
        )
        .bind(...hints.uaTokens)
        .all<{ norm_ua: string; ua: string }>();
      for (const r of agg.results ?? []) {
        if (classifyAgentFamily(r.ua, null).slug === spec.slug) {
          normUas.push(r.norm_ua);
          if (normUas.length >= 60) break;
        }
      }
    }

    const stmts: D1PreparedStatement[] = hints.botNames.map((name) =>
      db
        .prepare(
          `SELECT ${CAPABILITY_COLS} FROM traces
           WHERE bot_name = ? AND ts >= ? AND ts <= ?
           ORDER BY ts DESC LIMIT ${CAPABILITY_ADDED_SAMPLE_LIMIT}`,
        )
        .bind(name, since, now),
    );
    if (normUas.length > 0) {
      const placeholders = normUas.map(() => "?").join(", ");
      stmts.push(
        db
          .prepare(
            `SELECT ${CAPABILITY_COLS} FROM traces
             WHERE norm_ua IN (${placeholders}) AND ts >= ? AND ts <= ?
             ORDER BY ts DESC, id ASC LIMIT ${CAPABILITY_ADDED_SAMPLE_LIMIT}`,
          )
          .bind(...normUas, since, now),
      );
    } else if (hints.uaTokens.length > 0) {
      const cond = hints.uaTokens.map(() => "instr(LOWER(ua), ?) > 0").join(" OR ");
      stmts.push(
        db
          .prepare(
            `SELECT ${CAPABILITY_COLS} FROM traces
             WHERE (${cond}) AND ts >= ? AND ts <= ?
             ORDER BY ts DESC, id ASC LIMIT ${CAPABILITY_ADDED_SAMPLE_LIMIT}`,
          )
          .bind(...hints.uaTokens, since, now),
      );
    }
    if (stmts.length > 0) {
      const res = await db.batch<RawCapabilityRow>(stmts);
      const seen = new Set<string>();
      for (const r of res.flatMap((x) => x.results ?? [])) {
        if (seen.has(r.id)) continue;
        seen.add(r.id);
        if (classifyAgentFamily(r.ua, r.bot_name).slug !== spec.slug) continue;
        rows.push(r);
        if (rows.length >= CAPABILITY_ADDED_SAMPLE_LIMIT) break;
      }
    }
  } else {
    const needle = spec.query.toLowerCase();
    const agg = await db
      .prepare(
        "SELECT norm_ua FROM ua_aggregates WHERE instr(norm_ua, ?) > 0 ORDER BY count DESC LIMIT 60",
      )
      .bind(needle)
      .all<{ norm_ua: string }>();
    const normUas = (agg.results ?? []).map((r) => r.norm_ua);
    if (normUas.length > 0) {
      const placeholders = normUas.map(() => "?").join(", ");
      const res = await db
        .prepare(
          `SELECT ${CAPABILITY_COLS} FROM traces
           WHERE norm_ua IN (${placeholders}) AND ts >= ? AND ts <= ?
           ORDER BY ts DESC, id ASC LIMIT ${CAPABILITY_ADDED_SAMPLE_LIMIT}`,
        )
        .bind(...normUas, since, now)
        .all<RawCapabilityRow>();
      rows = res.results ?? [];
    } else {
      const res = await db
        .prepare(
          `SELECT ${CAPABILITY_COLS} FROM traces
           WHERE instr(LOWER(ua), ?) > 0 AND ts >= ? AND ts <= ?
           ORDER BY ts DESC, id ASC LIMIT ${CAPABILITY_ADDED_SAMPLE_LIMIT}`,
        )
        .bind(needle, since, now)
        .all<RawCapabilityRow>();
      rows = res.results ?? [];
    }
  }

  return rows.map((r) => rowToFeatureSample(r).sample);
}

export async function computeCapabilityMatrix(
  db: D1Database,
  opts: { now?: number } = {},
): Promise<CapabilityMatrix> {
  const now = opts.now ?? Date.now();
  const since = now - CAPABILITY_WINDOW_DAYS * DAY_MS;
  // One bounded query per bot, so a busy crawler can't push a quieter one out of the sample.
  const results = await db.batch<RawCapabilityRow>([
    ...SCORECARD_BOT_NAMES.map((name) =>
      db
        .prepare(
          `SELECT ${CAPABILITY_COLS} FROM traces WHERE bot_name = ? AND verified_status = 'verified' AND ts >= ? AND ts <= ?
           ORDER BY ts DESC LIMIT ${CAPABILITY_PER_BOT_LIMIT}`,
        )
        .bind(name, since, now),
    ),
    db
      .prepare(
        `SELECT ${CAPABILITY_COLS} FROM traces WHERE web_bot_auth_json IS NOT NULL
           AND json_extract(web_bot_auth_json, '$.verified') = 1 AND ts >= ? AND ts <= ?
         ORDER BY ts DESC LIMIT ${CAPABILITY_PER_BOT_LIMIT}`,
      )
      .bind(since, now),
  ]);

  const seen = new Set<string>();
  const byFamily = new Map<
    string,
    { label: string; source: "verified" | "signed"; samples: FeatureSample[] }
  >();
  for (const r of results.flatMap((res) => res.results ?? [])) {
    if (seen.has(r.id)) continue;
    seen.add(r.id);
    const { sample, wbaInfo } = rowToFeatureSample(r);
    let column: { slug: string; label: string; source: "verified" | "signed" };
    if (r.verified_status === "verified") {
      // IP-verified: the bot identity is trusted, so use its named family.
      const family = classifyAgentFamily(r.ua, r.bot_name);
      if (family.category === "browser") continue;
      if (family.slug === "other" || family.slug === "other-bots") {
        // No registered family (e.g. reverse-DNS bots): one column per verified bot name.
        if (!r.bot_name) continue;
        column = { slug: `bot:${r.bot_name.toLowerCase()}`, label: r.bot_name, source: "verified" };
      } else {
        column = { slug: family.slug, label: family.label, source: "verified" };
      }
    } else if (wbaInfo?.verified === true) {
      // Signature-only: trust the signer, not the claimed UA.
      const signer = signerColumn(wbaInfo.agent);
      if (!signer) continue;
      column = { ...signer, source: "signed" };
    } else {
      continue;
    }
    let entry = byFamily.get(column.slug);
    if (!entry) {
      entry = { label: column.label, source: column.source, samples: [] };
      byFamily.set(column.slug, entry);
    }
    entry.samples.push(sample);
  }

  const order = new Map(KNOWN_AGENT_FAMILIES.map((f, i) => [f.slug, i]));
  const bots: CapabilityBotColumn[] = [...byFamily.entries()]
    .map(([slug, e]) => ({
      familySlug: slug,
      label: e.label,
      samples: e.samples.length,
    }))
    .sort(
      (a, b) =>
        (order.get(a.familySlug) ?? 999) - (order.get(b.familySlug) ?? 999) ||
        a.label.localeCompare(b.label),
    );

  const features = CAPABILITY_FEATURES.map((f) => {
    const cells: Record<string, CapabilityCell> = {};
    for (const bot of bots) {
      cells[bot.familySlug] = featureCell(f, byFamily.get(bot.familySlug)?.samples ?? []);
    }
    return { key: f.key, group: f.group, label: f.label, description: f.description, cells };
  });

  return {
    generatedAt: new Date(now).toISOString(),
    windowDays: CAPABILITY_WINDOW_DAYS,
    minSamples: CAPABILITY_MIN_SAMPLES,
    yesPct: CAPABILITY_YES_PCT,
    bots,
    features,
  };
}

/**
 * The matrix from its `stats_snapshots` row (recomputed at most hourly), optionally augmented
 * with ad-hoc comparison columns for `?add=` / `?add_ua=` specs without mutating the snapshot.
 */
export async function capabilityMatrix(
  db: D1Database,
  opts: { now?: number; add?: readonly AddedBotSpec[] } = {},
): Promise<CapabilityMatrix> {
  const base = await readThroughSnapshot(
    db,
    SNAPSHOT_KEY,
    () => computeCapabilityMatrix(db, opts),
    {
      now: opts.now,
      maxAgeMs: CAPABILITY_MAX_AGE_MS,
    },
  );
  if (!opts.add?.length) return base;

  const now = opts.now ?? Date.now();
  const since = now - CAPABILITY_WINDOW_DAYS * DAY_MS;
  const bots = base.bots.map((b) => ({ ...b }));
  const features = base.features.map((f) => ({ ...f, cells: { ...f.cells } }));
  const existingSlugs = new Set(bots.map((b) => b.familySlug));

  for (const spec of opts.add.slice(0, CAPABILITY_MAX_ADDED_BOTS)) {
    const colSlug =
      spec.kind === "family" ? spec.slug : `added:${encodeURIComponent(spec.query.toLowerCase())}`;
    if (existingSlugs.has(colSlug)) continue;
    existingSlugs.add(colSlug);

    const samples = await loadAddedBotSamples(db, spec, since, now);
    const fam = spec.kind === "family" ? resolveAgentFamilyBySlug(spec.slug) : null;
    const source: CapabilityBotColumn["source"] =
      fam?.category === "browser" ? "reference" : "unverified";

    bots.push({
      familySlug: colSlug,
      label: spec.label,
      samples: samples.length,
      added: true,
      source,
      addToken: spec.token,
    });

    const featureByKey = new Map(CAPABILITY_FEATURES.map((f) => [f.key, f]));
    for (const row of features) {
      const def = featureByKey.get(row.key);
      if (!def) continue;
      row.cells[colSlug] = featureCell(def, samples);
    }
  }

  return {
    ...base,
    bots,
    features,
  };
}

const LEVEL_TEXT: Record<SupportLevel, string> = {
  yes: "Yes",
  partial: "Partial",
  no: "No",
  unknown: "?",
};

function groupSlug(group: string): string {
  return group
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "");
}

function capabilitiesHref(tokens: readonly string[]): string {
  if (!tokens.length) return "/capabilities";
  const params = new URLSearchParams();
  for (const t of tokens) params.append("add", t);
  return `/capabilities?${params.toString()}`;
}

const CIU_STYLE = `
main { max-width: 1360px; }
.ciu-add-bar {
  margin: 0 0 1em; padding: 0.9em 1.1em; border: 1px solid var(--border);
  border-radius: 8px; background: var(--bg-secondary);
}
.ciu-add-form { display: flex; flex-wrap: wrap; gap: 0.55em; align-items: center; }
.ciu-add-form select, .ciu-add-form input[type="search"] {
  padding: 0.45em 0.65em; font-size: 0.9em; border: 1px solid var(--border);
  border-radius: 6px; background: var(--background); color: var(--color);
}
.ciu-add-form input[type="search"] { flex: 1 1 220px; min-width: 180px; }
.ciu-add-form button {
  padding: 0.46em 1em; border-radius: 6px; border: 1px solid #1a56b0;
  background: #1a56b0; color: #fff; font-weight: 600; font-size: 0.9em; cursor: pointer;
}
.ciu-add-form button:hover { opacity: 0.92; }
.ciu-active-adds { display: flex; flex-wrap: wrap; gap: 0.4em; align-items: center; margin-top: 0.65em; font-size: 0.85em; }
.ciu-chip {
  display: inline-flex; align-items: center; gap: 0.4em; padding: 0.2em 0.6em;
  border-radius: 999px; border: 1px solid var(--accent-border); background: var(--accent-bg);
}
.ciu-chip a { text-decoration: none; font-weight: 700; color: inherit; }
.ciu-jump { display: flex; flex-wrap: wrap; gap: 0.4em; margin: 0 0 0.85em; }
.ciu-jump a {
  display: inline-flex; align-items: center; gap: 0.35em; padding: 0.3em 0.72em;
  border-radius: 999px; border: 1px solid var(--border); background: var(--bg-secondary);
  color: var(--color); text-decoration: none; font-size: 0.83em;
}
.ciu-jump a:hover { background: var(--border); }
.ciu-wrap {
  overflow: auto; max-height: 78dvh; scrollbar-gutter: stable; overscroll-behavior: contain;
  border: 1px solid var(--border); border-radius: 8px; background: var(--background);
}
.ciu {
  border-collapse: separate; border-spacing: 0; margin: 0;
  width: max-content; min-width: 100%; font-size: 0.88em;
}
.ciu thead th {
  position: sticky; top: 0; z-index: 3; background: var(--bg-secondary);
  border-bottom: 2px solid var(--border);
}
.ciu thead th.corner {
  left: 0; z-index: 4; min-width: 225px; max-width: 290px;
  text-align: left; vertical-align: bottom; border-right: 2px solid var(--border);
  padding: 0.75em 0.85em;
}
.ciu thead th.bot {
  text-transform: none; letter-spacing: normal; color: var(--color); font-size: 0.92em;
  font-weight: 600; text-align: center; vertical-align: bottom;
  min-width: 112px; max-width: 152px; padding: 0.7em 0.6em;
  white-space: normal; overflow-wrap: anywhere; line-height: 1.25;
  border-left: 1px solid var(--border);
}
.ciu thead th.bot.is-added { background: var(--accent-bg); }
.ciu .bot-name { display: block; }
.ciu .bot-name a { color: inherit; text-decoration: none; }
.ciu .bot-name a:hover { text-decoration: underline; }
.ciu .bot-meta { display: flex; justify-content: center; align-items: center; gap: 0.3em; margin-top: 0.25em; font-size: 0.76em; font-weight: 500; }
.ciu .bot-tag {
  padding: 0.05em 0.42em; border-radius: 999px; border: 1px solid var(--border);
  background: var(--background); color: var(--muted); white-space: nowrap;
}
.ciu .bot-rm { text-decoration: none; font-weight: 700; color: var(--muted); padding: 0 0.2em; }
.ciu .bot-rm:hover { color: var(--color); }
.ciu .bot-n { display: block; margin-top: 0.22em; font-size: 0.78em; font-weight: 400; color: var(--muted); font-variant-numeric: tabular-nums; }
.ciu tbody th.feat {
  position: sticky; left: 0; z-index: 2; background: var(--background);
  min-width: 225px; max-width: 290px; text-transform: none; letter-spacing: normal;
  color: var(--color); font-size: 0.96em; border-right: 2px solid var(--border);
  padding: 0.55em 0.85em; vertical-align: middle;
}
.ciu .feat-name { display: block; font-weight: 600; line-height: 1.3; }
.ciu .feat-desc { display: block; font-size: 0.8em; font-weight: 400; color: var(--muted); line-height: 1.3; margin-top: 0.12em; }
.ciu tr.group th {
  text-align: left; background: var(--bg-secondary); color: var(--muted);
  font-size: 0.76em; text-transform: uppercase; letter-spacing: 0.06em;
  padding: 0.5em 0.85em; border-top: 1px solid var(--border); border-bottom: 1px solid var(--border);
  scroll-margin-top: 3.4em;
}
.ciu tr.group .grp-pin { position: sticky; left: 0.85em; }
.ciu td.cell {
  text-align: center; vertical-align: middle; min-width: 112px;
  padding: 0.48em 0.5em; border-left: 1px solid var(--border);
  font-variant-numeric: tabular-nums; line-height: 1.25;
}
.ciu .cell-pct { display: block; font-size: 0.76em; opacity: 0.88; }
.ciu .yes { background: #cfeccf; color: #14532d; }
.ciu .partial { background: #f5e6c8; color: #663c00; }
.ciu .no { background: #f5dada; color: #7f1d1d; }
.ciu .unknown { color: var(--muted); }
.ciu tbody tr:hover th.feat { background: var(--bg-secondary); }
.ciu tbody tr:hover td.cell { filter: brightness(0.97); }
@media (prefers-color-scheme: dark) {
  .ciu-add-form button { background: #8ab4f8; border-color: #8ab4f8; color: #111; }
  .ciu .yes { background: #1a371d; color: #b6e8bb; }
  .ciu .partial { background: #3a2c12; color: #f0d49a; }
  .ciu .no { background: #3a1717; color: #f0b4b4; }
  .ciu tbody tr:hover td.cell { filter: brightness(1.08); }
}
@media (max-width: 640px) {
  .ciu thead th.corner, .ciu tbody th.feat { min-width: 155px; max-width: 175px; padding: 0.45em 0.55em; }
  .ciu .feat-desc { display: none; }
  .ciu thead th.bot, .ciu td.cell { min-width: 92px; padding: 0.45em 0.4em; }
}`;

export function capabilityMatrixHtml(
  m: CapabilityMatrix,
  build?: BuildInfo,
  opts: { added?: readonly AddedBotSpec[] } = {},
): string {
  const addedSpecs = opts.added ?? [];
  const activeTokens = addedSpecs.map((s) => s.token);
  const existingSlugs = new Set(m.bots.map((b) => b.familySlug));

  const optionGroup = (label: string, categories: readonly string[]) => {
    const items = KNOWN_AGENT_FAMILIES.filter(
      (f) =>
        categories.includes(f.category) &&
        f.slug !== "other" &&
        f.slug !== "other-bots" &&
        !existingSlugs.has(f.slug),
    );
    if (!items.length) return "";
    return `<optgroup label="${escapeHtml(label)}">${items
      .map((f) => `<option value="${escapeHtml(f.slug)}">${escapeHtml(f.label)}</option>`)
      .join("")}</optgroup>`;
  };

  const selectHtml = `<select name="add_family" aria-label="Pick a tracked agent family to add">
    <option value="">Add a browser or tracked bot…</option>
    ${optionGroup("Reference browsers", ["browser"])}
    ${optionGroup("Social preview bots", ["social"])}
    ${optionGroup("Crawlers & AI bots", ["verified-crawler", "ai-bot"])}
    ${optionGroup("CLI & HTTP tools", ["cli"])}
  </select>`;

  const hiddenAdds = activeTokens
    .map((t) => `<input type="hidden" name="add" value="${escapeHtml(t)}">`)
    .join("");

  const activeChips = m.bots
    .flatMap((b) => {
      const addToken = b.addToken;
      if (!b.added || !addToken) return [];
      const remaining = activeTokens.filter((t) => t.toLowerCase() !== addToken.toLowerCase());
      const rmHref = capabilitiesHref(remaining);
      return [
        `<span class="ciu-chip">${escapeHtml(b.label)} <a href="${escapeHtml(
          rmHref,
        )}" title="Remove ${escapeHtml(b.label)}" aria-label="Remove ${escapeHtml(
          b.label,
        )}">&times;</a></span>`,
      ];
    })
    .join("");

  const addBar = `<section class="ciu-add-bar" aria-label="Compare additional bots or browsers">
  <form class="ciu-add-form" method="get" action="/capabilities">
    ${hiddenAdds}
    ${selectHtml}
    <input type="search" name="add_ua" maxlength="80" placeholder="Or any User-Agent (e.g. Firecrawl, KagiBot)…" aria-label="User-Agent substring to compare">
    <button type="submit">Add to table</button>
  </form>
  ${
    activeChips
      ? `<div class="ciu-active-adds"><span class="muted">Added columns (max ${CAPABILITY_MAX_ADDED_BOTS}):</span> ${activeChips} <a href="/capabilities" class="clear-filter">Reset</a></div>`
      : ""
  }
</section>`;

  const groupCounts = new Map<string, number>();
  for (const f of m.features) {
    groupCounts.set(f.group, (groupCounts.get(f.group) ?? 0) + 1);
  }
  const jumpNav = m.bots.length
    ? `<nav class="ciu-jump" aria-label="Capability groups">${[...groupCounts.entries()]
        .map(
          ([g, n]) =>
            `<a href="#cap-${escapeHtml(groupSlug(g))}">${escapeHtml(g)} <span class="muted">(${n})</span></a>`,
        )
        .join("")}</nav>`
    : "";

  const head = `<tr><th class="corner" scope="col">Feature</th>${m.bots
    .map((b) => {
      const nameInner = !KNOWN_AGENT_FAMILIES.some((f) => f.slug === b.familySlug)
        ? escapeHtml(b.label)
        : `<a href="/agent/${encodeURIComponent(b.familySlug)}">${escapeHtml(b.label)}</a>`;
      let metaHtml = "";
      const addToken = b.addToken;
      if (b.added && addToken) {
        const remaining = activeTokens.filter((t) => t.toLowerCase() !== addToken.toLowerCase());
        const tagLabel = b.source === "reference" ? "Reference" : "Added · unverified";
        metaHtml = `<span class="bot-meta"><span class="bot-tag">${tagLabel}</span><a class="bot-rm" href="${escapeHtml(
          capabilitiesHref(remaining),
        )}" title="Remove ${escapeHtml(b.label)}" aria-label="Remove ${escapeHtml(
          b.label,
        )}">&times;</a></span>`;
      }
      return `<th class="bot${b.added ? " is-added" : ""}" scope="col"><span class="bot-name">${nameInner}</span>${metaHtml}<span class="bot-n">${b.samples.toLocaleString("en-US")} ${b.samples === 1 ? "trace" : "traces"}</span></th>`;
    })
    .join("")}</tr>`;

  let lastGroup = "";
  const rows: string[] = [];
  for (const f of m.features) {
    if (f.group !== lastGroup) {
      rows.push(
        `<tr class="group"><th id="cap-${escapeHtml(groupSlug(f.group))}" colspan="${
          m.bots.length + 1
        }" scope="colgroup"><span class="grp-pin">${escapeHtml(f.group)}</span></th></tr>`,
      );
      lastGroup = f.group;
    }
    const cells = m.bots
      .map((b) => {
        const c = f.cells[b.familySlug];
        const seen = c.samples ?? b.samples;
        const title =
          c.level === "unknown"
            ? `fewer than ${m.minSamples} traces (${seen} seen)`
            : `${c.count} of ${seen} traces (${c.pct}%)`;
        const text =
          c.level === "yes" || c.level === "partial"
            ? `<strong>${LEVEL_TEXT[c.level]}</strong><span class="cell-pct">${c.pct}%</span>`
            : LEVEL_TEXT[c.level];
        return `<td class="cell ${c.level}" title="${escapeHtml(`${b.label}: ${title}`)}">${text}</td>`;
      })
      .join("");
    rows.push(
      `<tr><th class="feat" scope="row" title="${escapeHtml(f.description)}"><span class="feat-name">${escapeHtml(
        f.label,
      )}</span><span class="feat-desc">${escapeHtml(f.description)}</span></th>${cells}</tr>`,
    );
  }

  const table = m.bots.length
    ? `${jumpNav}<div class="ciu-wrap"><table class="ciu"><thead>${head}</thead><tbody>${rows.join(
        "\n",
      )}</tbody></table></div>`
    : '<div class="explainer"><p style="margin:0">No verified bot traffic in this window yet — add a browser or custom User-Agent above to inspect matching traces.</p></div>';

  const issueHref = `${REPO_URL}/issues/new?title=${encodeURIComponent(
    "Add bot verification feed to /capabilities",
  )}&body=${encodeURIComponent(
    "Bot name:\nUser-Agent string:\nOfficial CIDR JSON URL or reverse-DNS suffix:\nDocumentation URL:\n",
  )}`;

  const body = `
<section class="explainer">
  <h2 style="margin-top:0">Can bots use it?</h2>
  <p>What verified crawlers, AI agents, and social preview bots actually do with a page — ${m.features.length} web-platform, media, CSS, JS, transport, and politeness signals measured over the last ${m.windowDays} days of traces whose IP matched the operator's published ranges / reverse-DNS domain or carried a valid Web Bot Auth signature (up to ${CAPABILITY_PER_BOT_LIMIT.toLocaleString("en-US")} traces per bot). Spoofed user agents never enter the default columns.</p>
  <p style="margin-bottom:0"><strong>Yes</strong> means at least ${m.yesPct}% of traces did it, <strong>Partial</strong> means some did,
  <strong>No</strong> means none did, and <strong>?</strong> means fewer than ${m.minSamples} traces.
  For the two politeness rows, "Yes" means the bot stayed away.
  Use the bar below to compare any browser or custom User-Agent alongside, see <a href="#add-your-bot">how to list a bot permanently</a>, or fetch <a href="/api/capabilities">JSON</a>.</p>
</section>
${addBar}
${table}
<section id="add-your-bot" class="explainer" style="margin-top:1.4em">
  <h3 style="margin-top:0">List your bot permanently (or test a preview bot)</h3>
  <ul style="margin:0.4em 0 0;padding-left:1.3em">
    <li><strong>Automatic via Web Bot Auth:</strong> sign requests to <a href="/"><code>/</code></a> with RFC 9421 <code>Signature-Agent</code> + Ed25519 keys. Once 3+ verified traces arrive, your signer host gets its own verified column automatically.</li>
    <li><strong>Instant comparison or social unfurlers:</strong> add any User-Agent above right away, or create a unique <a href="/links">private test link</a> (<code>/?l=...</code>) to trigger X / Twitterbot, Bluesky, LinkedIn, Slack, or Facebook past multi-day card caches.</li>
    <li><strong>Permanent verified crawler column:</strong> publish a CIDR JSON feed or forward-confirmed reverse-DNS domain and <a href="${escapeHtml(issueHref)}">open a quick request on GitHub</a> to add it to <code>BOT_RANGE_SOURCES</code> or <code>RDNS_BOTS</code>.</li>
  </ul>
</section>
<p class="muted" style="font-size:0.86em">Computed ${escapeHtml(m.generatedAt)}; base matrix refreshed at most hourly.</p>`;
  return pageShell(
    "Can bots use it? · ua-tracer",
    body,
    "/capabilities",
    `<style>${CIU_STYLE}</style>`,
    build,
  );
}
