// Published bot CIDR verification (IPv4 + IPv6); dependencies can be supplied by callers.
import { classifyRdnsBot } from "./rdns.ts";
import { getBotRangeCache, setBotRangeCache } from "./storage.ts";

export interface BotVerification {
  bot: string; // claimed bot family ("Googlebot", "ClaudeBot", ...)
  status: "verified" | "unverified" | "unverifiable";
  note: string;
}

// Bots whose operators publish CIDR ranges we can match against.
const BOT_RANGE_SOURCES: {
  name: string;
  url: string;
  uaMatches: string[];
  supplementalPrefixes?: readonly string[];
}[] = [
  {
    name: "Googlebot",
    url: "https://developers.google.com/static/crawling/ipranges/common-crawlers.json",
    uaMatches: ["Googlebot"],
  },
  {
    name: "GPTBot",
    url: "https://openai.com/gptbot.json",
    uaMatches: ["GPTBot"],
  },
  {
    name: "OAI-SearchBot",
    url: "https://openai.com/searchbot.json",
    uaMatches: ["OAI-SearchBot"],
  },
  {
    name: "ChatGPT-User",
    url: "https://openai.com/chatgpt-user.json",
    uaMatches: ["ChatGPT-User"],
  },
  {
    name: "Bingbot",
    url: "https://www.bing.com/toolbox/bingbot.json",
    uaMatches: ["bingbot"],
  },
  // Anthropic publishes one list covering all three of its bots (ClaudeBot,
  // Claude-User, Claude-SearchBot). It omits Anthropic's documented AS396982
  // outbound IP blocks (https://platform.claude.com/docs/en/api/ip-addresses)
  // used by live Claude-User / MCP fetches.
  {
    name: "ClaudeBot",
    url: "https://claude.com/crawling/bots.json",
    uaMatches: ["ClaudeBot", "Claude-User", "Claude-SearchBot"],
    supplementalPrefixes: ["160.79.104.0/21", "153.61.208.0/20", "2607:6bc0::/48"],
  },
  {
    name: "Applebot",
    url: "https://search.developer.apple.com/applebot.json",
    uaMatches: ["Applebot"],
  },
  {
    name: "PerplexityBot",
    url: "https://www.perplexity.ai/perplexitybot.json",
    uaMatches: ["PerplexityBot"],
  },
  {
    name: "Perplexity-User",
    url: "https://www.perplexity.ai/perplexity-user.json",
    uaMatches: ["Perplexity-User"],
  },
  {
    name: "MistralAI-User",
    url: "https://mistral.ai/mistralai-user-ips.json",
    uaMatches: ["MistralAI-User"],
  },
  {
    name: "DuckDuckBot",
    url: "https://duckduckgo.com/duckduckbot.json",
    uaMatches: ["DuckDuckBot"],
  },
  {
    name: "DuckAssistBot",
    url: "https://duckduckgo.com/duckassistbot.json",
    uaMatches: ["DuckAssistBot"],
  },
  {
    name: "AhrefsBot",
    url: "https://api.ahrefs.com/v3/public/crawler-ip-ranges",
    uaMatches: ["AhrefsBot"],
  },
  {
    name: "SeznamBot",
    url: "https://search.seznam.cz/ipranges/seznambot.json",
    uaMatches: ["SeznamBot"],
  },
];

// Bots that publish NO ranges — their UA cannot be IP-verified at all.
const UNVERIFIABLE_BOTS: { name: string; uaMatches: string[] }[] = [
  { name: "facebookexternalhit", uaMatches: ["facebookexternalhit"] },
  { name: "Slackbot", uaMatches: ["Slackbot"] },
  { name: "CCBot", uaMatches: ["CCBot"] },
  { name: "Bytespider", uaMatches: ["Bytespider"] },
];

/**
 * Whether a classified bot family has published CIDR ranges an address could be
 * checked against.
 */
export function botPublishesRanges(bot: string): boolean {
  return BOT_RANGE_SOURCES.some((s) => s.name === bot);
}

const BOT_RANGES_TTL_MS = 24 * 60 * 60 * 1000; // refresh cached ranges daily
const BOT_RANGE_FETCH_TIMEOUT_MS = 5_000; // cold/expired lookups run on GET /
/** The hourly cron refreshes a source this long before its cached ranges expire. */
export const BOT_RANGES_REFRESH_AHEAD_MS = 6 * 60 * 60 * 1000;
/**
 * After an inline (request-path) fetch fails, the shared isolate cache skips further inline
 * fetches of that source for this long, so a dead feed does not stall every request by the
 * full timeout. Verdicts in that time are "unverifiable", as for any failed lookup.
 */
export const BOT_RANGE_FAILURE_BACKOFF_MS = 60_000;

export function ipv4ToInt(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const o = parseInt(p, 10);
    if (Number.isNaN(o) || o < 0 || o > 255) return null;
    n = n * 256 + o;
  }
  return n >>> 0;
}

/**
 * IPv4 CIDR containment. Accepted prefix forms:
 *  - slashed CIDR, e.g. "66.249.66.0/24" with /0–/32;
 *  - a bare decimal integer string, e.g. "16909060", meaning a single host.
 * A bare dotted-quad without a slash ("1.2.3.4") deliberately fails closed.
 */
export function cidrContains4(cidr: string, ipInt: number): boolean {
  const slash = cidr.indexOf("/");
  if (slash < 0) return cidr === String(ipInt);
  const base = ipv4ToInt(cidr.slice(0, slash));
  const prefixRaw = cidr.slice(slash + 1);
  if (!/^\d+$/.test(prefixRaw)) return false;
  const bits = parseInt(prefixRaw, 10);
  if (base === null || Number.isNaN(bits) || bits < 0 || bits > 32) return false;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (base & mask) === (ipInt & mask);
}

function parseHexGroups(segment: string): number[] | null {
  if (segment === "") return [];
  const raw = segment.split(":");
  const out: number[] = [];
  for (let i = 0; i < raw.length; i++) {
    const part = raw[i];
    if (part.includes(".")) {
      // Embedded IPv4 tail is only valid in the final position.
      if (i !== raw.length - 1) return null;
      const v4 = ipv4ToInt(part);
      if (v4 === null) return null;
      out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      continue;
    }
    if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return null;
    out.push(parseInt(part, 16));
  }
  return out;
}

/** Parse an IPv6 address into an unsigned 128-bit BigInt, or null if malformed. */
export function ipv6ToBigInt(ip: string): bigint | null {
  if (!ip || ip.includes("%")) return null;
  const halves = ip.split("::");
  if (halves.length > 2) return null;

  let groups: number[];
  if (halves.length === 1) {
    const parsed = parseHexGroups(halves[0]);
    if (!parsed || parsed.length !== 8) return null;
    groups = parsed;
  } else {
    const left = parseHexGroups(halves[0]);
    const right = parseHexGroups(halves[1]);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...new Array<number>(missing).fill(0), ...right];
  }

  let acc = 0n;
  for (const g of groups) {
    acc = (acc << 16n) | BigInt(g);
  }
  return acc;
}

/** IPv6 CIDR containment (/0–/128). Bare addresses without a prefix slash fail closed. */
export function cidrContains6(cidr: string, ipBig: bigint): boolean {
  const slash = cidr.indexOf("/");
  if (slash < 0) return false;
  const base = ipv6ToBigInt(cidr.slice(0, slash));
  const prefixRaw = cidr.slice(slash + 1);
  if (!/^\d+$/.test(prefixRaw)) return false;
  const bits = parseInt(prefixRaw, 10);
  if (base === null || Number.isNaN(bits) || bits < 0 || bits > 128) return false;
  if (bits === 0) return true;
  const shift = BigInt(128 - bits);
  return base >> shift === ipBig >> shift;
}

// Fetch, D1 and clock are injectable so classification can be tested without
// global mocks. Production passes `{ db: env.DB }`, which retains the shared
// isolate cache; passing test overrides (`fetch`, `now`, `rangeFetchTimeoutMs`,
// or `isolateCache`) isolates that call from the shared cache.
export interface BotDependencies {
  db?: D1Database;
  fetch?: typeof fetch;
  now?: () => number;
  rangeFetchTimeoutMs?: number;
  isolateCache?: boolean;
}
let _rangeCache: Map<string, { fetchedAt: number; prefixes: string[] }> | null = null;
let _rangeFailures: Map<string, number> | null = null;

// DB resets must also invalidate the isolate cache, which is consulted first.
export function resetBotRangeCache(): void {
  _rangeCache = null;
  _rangeFailures = null;
}

function mergeSupplemental(
  prefixes: string[],
  source: { supplementalPrefixes?: readonly string[] },
): string[] {
  if (!source.supplementalPrefixes?.length) return prefixes;
  return [...new Set([...prefixes, ...source.supplementalPrefixes])];
}

async function fetchRangePrefixes(
  source: { name: string; url: string; supplementalPrefixes?: readonly string[] },
  fetchImpl: typeof fetch,
  timeoutMs: number,
): Promise<string[]> {
  const signal = AbortSignal.timeout(timeoutMs);
  const res = await fetchImpl(source.url, { signal });
  if (!res.ok) throw new Error(`range fetch HTTP ${res.status}`);
  const json = (await res.json()) as {
    prefixes?: Array<{ ipv4Prefix?: string; ipv6Prefix?: string }>;
  };
  const prefixes = json.prefixes
    ?.map((p) => p.ipv4Prefix ?? p.ipv6Prefix ?? "")
    .filter((p) => p.length > 0);
  if (!prefixes?.length) throw new Error("range source returned no prefixes");
  return mergeSupplemental(prefixes, source);
}

/**
 * Cron-side refresh: fetch every source whose stored ranges are missing or within
 * `BOT_RANGES_REFRESH_AHEAD_MS` of expiry, so request-path lookups normally find fresh
 * ranges in D1 and never fetch a feed inline. A failure keeps the stored ranges; once they
 * expire, the request path still treats them as unavailable rather than as evidence.
 */
export async function refreshBotRanges(
  db: D1Database,
  opts: { fetch?: typeof fetch; now?: () => number; timeoutMs?: number } = {},
): Promise<{ refreshed: number; failed: string[] }> {
  const now = (opts.now ?? Date.now)();
  const fetchImpl = opts.fetch ?? fetch;
  const failed: string[] = [];
  let refreshed = 0;
  await Promise.all(
    BOT_RANGE_SOURCES.map(async (source) => {
      try {
        const entry = await getBotRangeCache(db, source.name);
        const age = now - (entry?.fetchedAt ?? 0);
        if (entry?.prefixes.length && age < BOT_RANGES_TTL_MS - BOT_RANGES_REFRESH_AHEAD_MS) {
          return;
        }
        const prefixes = await fetchRangePrefixes(
          source,
          fetchImpl,
          opts.timeoutMs ?? BOT_RANGE_FETCH_TIMEOUT_MS,
        );
        await setBotRangeCache(db, source.name, now, prefixes);
        refreshed++;
      } catch {
        failed.push(source.name);
      }
    }),
  );
  if (refreshed > 0) resetBotRangeCache();
  return { refreshed, failed: failed.sort() };
}

function usesIsolatedCache(deps: BotDependencies): boolean {
  return Boolean(
    deps.isolateCache || deps.fetch || deps.now || deps.rangeFetchTimeoutMs !== undefined,
  );
}

async function getBotRanges(
  source: { name: string; url: string; supplementalPrefixes?: readonly string[] },
  deps: BotDependencies,
): Promise<string[] | null> {
  const now = (deps.now ?? Date.now)();
  let cache: Map<string, { fetchedAt: number; prefixes: string[] }>;
  let failures: Map<string, number>;
  if (usesIsolatedCache(deps)) {
    cache = new Map();
    failures = new Map();
  } else {
    if (!_rangeCache) _rangeCache = new Map();
    if (!_rangeFailures) _rangeFailures = new Map();
    cache = _rangeCache;
    failures = _rangeFailures;
  }
  const cached = cache.get(source.name);
  if (cached?.prefixes.length && now - cached.fetchedAt < BOT_RANGES_TTL_MS) {
    return mergeSupplemental(cached.prefixes, source);
  }

  const db = deps.db;
  if (!db) return null;

  const dbEntry = await getBotRangeCache(db, source.name);
  let prefixes = dbEntry?.prefixes;
  let fetchedAt = dbEntry?.fetchedAt ?? 0;
  if (!prefixes?.length || now - fetchedAt >= BOT_RANGES_TTL_MS) {
    // Normally the cron keeps D1 fresh and this inline fetch never runs (see refreshBotRanges).
    const backoffUntil = failures.get(source.name);
    if (backoffUntil !== undefined && now < backoffUntil) return null;
    try {
      prefixes = await fetchRangePrefixes(
        source,
        deps.fetch ?? fetch,
        deps.rangeFetchTimeoutMs ?? BOT_RANGE_FETCH_TIMEOUT_MS,
      );
      fetchedAt = now;
      failures.delete(source.name);
      await setBotRangeCache(db, source.name, fetchedAt, prefixes);
    } catch (_e) {
      // A failed lookup (including a stale cache) is not proof of a spoofed bot.
      // Do not cache an empty set, but back off briefly so a dead feed does not
      // stall every request in this isolate by the full timeout.
      failures.set(source.name, now + BOT_RANGE_FAILURE_BACKOFF_MS);
      return null;
    }
  }
  const merged = mergeSupplemental(prefixes, source);
  cache.set(source.name, { fetchedAt, prefixes: merged });
  return merged;
}

// Classify a request by client IP + UA. `ip` must be the trusted client address
// (`CF-Connecting-IP` in Cloudflare Workers). `null` means no trusted peer was
// established: the claimed bot is UNVERIFIABLE, not unverified. Returns null for
// non-bot UAs.
export async function classifyBot(
  ip: string | null,
  ua: string,
  deps: BotDependencies = {},
): Promise<BotVerification | null> {
  const ipNorm = ip === null ? null : ip.replace(/^::ffff:/i, "").trim();
  const uaLower = (ua || "").toLowerCase();

  for (const source of BOT_RANGE_SOURCES) {
    if (source.uaMatches.some((m) => uaLower.includes(m.toLowerCase()))) {
      if (ipNorm === null) {
        return {
          bot: source.name,
          status: "unverifiable",
          note: `no trusted client address was available to check ${source.name} ranges`,
        };
      }
      const ipInt = ipv4ToInt(ipNorm);
      if (ipInt === null && ipNorm.includes(":")) {
        const ipBig = ipv6ToBigInt(ipNorm);
        if (ipBig !== null) {
          const ranges = await getBotRanges(source, deps);
          if (!ranges) {
            return {
              bot: source.name,
              status: "unverifiable",
              note: `${source.name} published ranges temporarily unavailable`,
            };
          }
          const v6Ranges = ranges.filter((r) => r.includes(":"));
          if (v6Ranges.length === 0) {
            return {
              bot: source.name,
              status: "unverifiable",
              note: `client address is IPv6, not checked against ${source.name} published IPv4 ranges`,
            };
          }
          const inRange6 = v6Ranges.some((r) => cidrContains6(r, ipBig));
          return {
            bot: source.name,
            status: inRange6 ? "verified" : "unverified",
            note: inRange6
              ? `IP in ${source.name} published IPv6 range`
              : `UA claims ${source.name} but IP not in published IPv6 range`,
          };
        }
        return {
          bot: source.name,
          status: "unverifiable",
          note: `client address is IPv6, not checked against ${source.name} published IPv4 ranges`,
        };
      }

      const ranges = await getBotRanges(source, deps);
      if (!ranges) {
        return {
          bot: source.name,
          status: "unverifiable",
          note: `${source.name} published ranges temporarily unavailable`,
        };
      }
      const inRange =
        ipInt !== null && ranges.some((r) => r.includes(".") && cidrContains4(r, ipInt));
      return {
        bot: source.name,
        status: inRange ? "verified" : "unverified",
        note: inRange
          ? `IP in ${source.name} published range`
          : `UA claims ${source.name} but IP not in published range`,
      };
    }
  }
  const rdns = await classifyRdnsBot(ipNorm, ua, deps.db, (deps.now ?? Date.now)());
  if (rdns) return rdns;
  for (const u of UNVERIFIABLE_BOTS) {
    if (u.uaMatches.some((m) => uaLower.includes(m.toLowerCase()))) {
      return {
        bot: u.name,
        status: "unverifiable",
        note: `${u.name} does not publish IP ranges (UA is unfalsifiable)`,
      };
    }
  }
  return null;
}
