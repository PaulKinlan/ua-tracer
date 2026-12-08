// Forward-confirmed reverse DNS (FCrDNS) verification for crawlers that document a reverse-DNS
// domain instead of publishing IP ranges (Yandex, Baidu, Yahoo). The IP's PTR name must end in the
// operator's domain AND that name must resolve back to the same IP.
//
// Lookups never run on the request path. A homepage visit only reads a cached verdict (one D1
// primary-key read for these bots). The hourly cron resolves new IPs over DNS-over-HTTPS, caches the
// verdict for `RDNS_CACHE_TTL_MS`, and re-tags the last two days of matching traces.

export interface RdnsBot {
  name: string;
  uaMatches: string[];
  /** Hostname suffixes the operator documents for its crawlers. */
  suffixes: string[];
}

export const RDNS_BOTS: readonly RdnsBot[] = [
  // https://yandex.com/bots
  { name: "YandexBot", uaMatches: ["Yandex"], suffixes: ["yandex.ru", "yandex.net", "yandex.com"] },
  {
    name: "Baiduspider",
    uaMatches: ["Baiduspider"],
    suffixes: ["crawl.baidu.com", "crawl.baidu.jp"],
  },
  { name: "Yahoo! Slurp", uaMatches: ["Yahoo! Slurp"], suffixes: ["crawl.yahoo.net"] },
  { name: "Amazonbot", uaMatches: ["Amazonbot"], suffixes: ["crawl.amazonbot.amazon"] },
  // TelegramBot's UA includes "(like TwitterBot)", so it must match before Twitterbot.
  { name: "TelegramBot", uaMatches: ["TelegramBot"], suffixes: ["telegram.org"] },
  { name: "Twitterbot", uaMatches: ["Twitterbot"], suffixes: ["twttr.com"] },
];

export const RDNS_CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
export const RDNS_MAX_LOOKUPS_PER_RUN = 50;
const RDNS_RETAG_WINDOW_MS = 2 * 24 * 60 * 60 * 1000;
/** After a DNS failure an (ip, bot) pair waits this long before it is tried again. */
export const RDNS_ERROR_BACKOFF_MS = 6 * 60 * 60 * 1000;
const DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query";
const DOH_TIMEOUT_MS = 3000;

export function rdnsBotForUa(ua: string): RdnsBot | null {
  const lower = (ua || "").toLowerCase();
  return RDNS_BOTS.find((b) => b.uaMatches.some((m) => lower.includes(m.toLowerCase()))) ?? null;
}

function rdnsBotByName(name: string): RdnsBot | null {
  return RDNS_BOTS.find((b) => b.name === name) ?? null;
}

/** True for bots verified by reverse DNS rather than published ranges. */
export function isRdnsBotName(name: string): boolean {
  return rdnsBotByName(name) !== null;
}

/** Expand an IPv6 address to 32 lowercase hex digits, or null if it is not one. */
export function expandIpv6(ip: string): string | null {
  const clean = ip.trim().toLowerCase();
  if (!clean.includes(":") || !/^[0-9a-f:.]+$/.test(clean)) return null;
  let head = clean;
  // An embedded IPv4 tail (::ffff:1.2.3.4) becomes two hextets.
  const v4 = clean.match(/(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (v4) {
    const o = v4.slice(1).map(Number);
    if (o.some((n) => n > 255)) return null;
    head = `${clean.slice(0, -v4[0].length)}${((o[0] << 8) | o[1]).toString(16)}:${((o[2] << 8) | o[3]).toString(16)}`;
  }
  const halves = head.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - left.length - right.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const groups = [...left, ...Array(halves.length === 2 ? missing : 0).fill("0"), ...right];
  if (groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.map((g) => g.padStart(4, "0")).join("");
}

function isIpv4(ip: string): boolean {
  const parts = ip.split(".");
  return parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
}

/** The `in-addr.arpa` / `ip6.arpa` name for a PTR query, or null for a malformed address. */
export function reverseName(ip: string): string | null {
  const clean = ip.replace(/^::ffff:(?=\d+\.)/i, "").trim();
  if (isIpv4(clean)) return `${clean.split(".").map(Number).reverse().join(".")}.in-addr.arpa`;
  const hex = expandIpv6(clean);
  return hex ? `${hex.split("").reverse().join(".")}.ip6.arpa` : null;
}

function sameIp(a: string, b: string): boolean {
  const ca = a.replace(/^::ffff:(?=\d+\.)/i, "").trim();
  const cb = b.replace(/^::ffff:(?=\d+\.)/i, "").trim();
  if (isIpv4(ca) || isIpv4(cb)) return ca === cb;
  const ea = expandIpv6(ca);
  return ea !== null && ea === expandIpv6(cb);
}

function hostMatches(host: string, suffixes: readonly string[]): boolean {
  const h = host.toLowerCase().replace(/\.$/, "");
  return suffixes.some((s) => h === s || h.endsWith(`.${s}`));
}

interface DohAnswer {
  name: string;
  type: number;
  data: string;
}

async function dohQuery(
  name: string,
  type: "PTR" | "A" | "AAAA",
  fetchImpl: typeof fetch,
): Promise<string[]> {
  const url = `${DOH_ENDPOINT}?name=${encodeURIComponent(name)}&type=${type}`;
  const res = await fetchImpl(url, {
    headers: { accept: "application/dns-json" },
    signal: AbortSignal.timeout(DOH_TIMEOUT_MS),
  });
  if (!res.ok) throw new Error(`DoH HTTP ${res.status}`);
  const body = (await res.json()) as { Status?: number; Answer?: DohAnswer[] };
  // Status 3 (NXDOMAIN) is an answer: there is no record.
  if (body.Status !== 0 && body.Status !== 3) throw new Error(`DoH status ${body.Status}`);
  const wanted = type === "PTR" ? 12 : type === "A" ? 1 : 28;
  return (body.Answer ?? []).filter((a) => a.type === wanted).map((a) => a.data);
}

export type RdnsStatus = "verified" | "unverified";

export interface RdnsVerdict {
  status: RdnsStatus;
  hostname: string | null;
  note: string;
}

/** Run FCrDNS for `ip` against `bot`'s suffixes. Throws when DNS cannot answer. */
export async function forwardConfirmedRdns(
  ip: string,
  bot: RdnsBot,
  fetchImpl: typeof fetch = fetch,
): Promise<RdnsVerdict> {
  const rev = reverseName(ip);
  if (!rev) return { status: "unverified", hostname: null, note: "malformed client address" };
  const ptrs = (await dohQuery(rev, "PTR", fetchImpl)).map((p) => p.replace(/\.$/, ""));
  const candidates = ptrs.filter((p) => hostMatches(p, bot.suffixes));
  if (candidates.length === 0) {
    return {
      status: "unverified",
      hostname: ptrs[0] ?? null,
      note: ptrs.length
        ? `UA claims ${bot.name} but reverse DNS ${ptrs[0]} is outside ${bot.suffixes.join(", ")}`
        : `UA claims ${bot.name} but the IP has no reverse DNS name`,
    };
  }
  const v6 = !isIpv4(ip.replace(/^::ffff:(?=\d+\.)/i, "").trim());
  for (const host of candidates) {
    const addrs = await dohQuery(host, v6 ? "AAAA" : "A", fetchImpl);
    if (addrs.some((a) => sameIp(a, ip))) {
      return {
        status: "verified",
        hostname: host,
        note: `forward-confirmed reverse DNS: ${host}`,
      };
    }
  }
  return {
    status: "unverified",
    hostname: candidates[0],
    note: `UA claims ${bot.name}; reverse DNS ${candidates[0]} does not resolve back to the IP`,
  };
}

const RDNS_SCHEMA_SQL = `CREATE TABLE IF NOT EXISTS rdns_results (
  ip TEXT NOT NULL,
  bot TEXT NOT NULL,
  status TEXT NOT NULL,
  hostname TEXT,
  note TEXT NOT NULL,
  checked_at INTEGER NOT NULL,
  PRIMARY KEY (ip, bot)
)`;

let schemaEnsured = false;

export async function ensureRdnsSchema(db: D1Database): Promise<void> {
  if (schemaEnsured) return;
  await db.prepare(RDNS_SCHEMA_SQL).run();
  schemaEnsured = true;
}

/** Test hook: forget that the schema was ensured in this isolate. */
export function resetRdnsSchemaFlag(): void {
  schemaEnsured = false;
}

/** A cached, still-fresh FCrDNS verdict for (ip, bot), or null. Never throws. */
export async function cachedRdnsVerdict(
  db: D1Database,
  ip: string,
  botName: string,
  now = Date.now(),
): Promise<RdnsVerdict | null> {
  try {
    const row = await db
      .prepare(
        "SELECT status, hostname, note, checked_at FROM rdns_results WHERE ip = ? AND bot = ?",
      )
      .bind(ip, botName)
      .first<{
        status: RdnsStatus | "error";
        hostname: string | null;
        note: string;
        checked_at: number;
      }>();
    if (!row || row.status === "error" || now - Number(row.checked_at) > RDNS_CACHE_TTL_MS) {
      return null;
    }
    return { status: row.status, hostname: row.hostname, note: row.note };
  } catch {
    return null;
  }
}

/**
 * Classify a request from a bot that is verified by reverse DNS, using only the cached verdict.
 * Returns null when the UA is not one of `RDNS_BOTS`.
 */
export async function classifyRdnsBot(
  ip: string | null,
  ua: string,
  db?: D1Database,
  now = Date.now(),
): Promise<{
  bot: string;
  status: "verified" | "unverified" | "unverifiable";
  note: string;
} | null> {
  const bot = rdnsBotForUa(ua);
  if (!bot) return null;
  if (ip === null) {
    return {
      bot: bot.name,
      status: "unverifiable",
      note: `no trusted client address was available for a ${bot.name} reverse-DNS check`,
    };
  }
  const cached = db
    ? await cachedRdnsVerdict(db, ip.replace(/^::ffff:/i, "").trim(), bot.name, now)
    : null;
  if (cached) return { bot: bot.name, status: cached.status, note: cached.note };
  return {
    bot: bot.name,
    status: "unverifiable",
    note: `${bot.name} is verified by reverse DNS; the check for this IP runs within the hour`,
  };
}

export interface RdnsRunResult {
  checked: number;
  verified: number;
  unverified: number;
  errors: number;
  retagged: number;
}

/**
 * Cron step: resolve IPs of recent unverifiable traces from reverse-DNS bots, cache the verdicts
 * and re-tag those traces. Never throws.
 */
export async function runRdnsVerification(
  db: D1Database,
  opts: { now?: number; fetchImpl?: typeof fetch; log?: (l: string) => void } = {},
): Promise<RdnsRunResult> {
  const now = opts.now ?? Date.now();
  const fetchImpl = opts.fetchImpl ?? fetch;
  const result: RdnsRunResult = { checked: 0, verified: 0, unverified: 0, errors: 0, retagged: 0 };
  try {
    await ensureRdnsSchema(db);
    const since = now - RDNS_RETAG_WINDOW_MS;
    const names = RDNS_BOTS.map((b) => b.name);
    const pending = await db
      .prepare(
        `SELECT DISTINCT ip, bot_name FROM traces
         WHERE verified_status = 'unverifiable' AND ts >= ? AND ip_source = 'peer'
           AND bot_name IN (${names.map(() => "?").join(", ")})
           AND NOT EXISTS (
             SELECT 1 FROM rdns_results r
             WHERE r.ip = traces.ip AND r.bot = traces.bot_name AND r.status = 'error'
               AND r.checked_at > ?
           )
         LIMIT ${RDNS_MAX_LOOKUPS_PER_RUN}`,
      )
      .bind(since, ...names, now - RDNS_ERROR_BACKOFF_MS)
      .all<{ ip: string; bot_name: string }>();
    for (const row of pending.results ?? []) {
      const bot = rdnsBotByName(row.bot_name);
      if (!bot) continue;
      let verdict = await cachedRdnsVerdict(db, row.ip, bot.name, now);
      if (!verdict) {
        try {
          verdict = await forwardConfirmedRdns(row.ip, bot, fetchImpl);
          result.checked += 1;
        } catch {
          // A DNS failure is not evidence either way. Note it so this pair backs off and
          // cannot hold the batch while other pending IPs age out of the window.
          result.errors += 1;
          await db
            .prepare(
              `INSERT INTO rdns_results (ip, bot, status, hostname, note, checked_at)
               VALUES (?, ?, 'error', NULL, 'DNS lookup failed', ?)
               ON CONFLICT(ip, bot) DO UPDATE SET status = 'error', hostname = NULL,
                 note = excluded.note, checked_at = excluded.checked_at
               WHERE rdns_results.status = 'error' OR rdns_results.checked_at < ?`,
            )
            // A fresh verdict is kept; an expired one becomes an error row so it backs off too.
            .bind(row.ip, bot.name, now, now - RDNS_CACHE_TTL_MS)
            .run();
          continue;
        }
        await db
          .prepare(
            `INSERT INTO rdns_results (ip, bot, status, hostname, note, checked_at) VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT(ip, bot) DO UPDATE SET status = excluded.status, hostname = excluded.hostname,
               note = excluded.note, checked_at = excluded.checked_at`,
          )
          .bind(row.ip, bot.name, verdict.status, verdict.hostname, verdict.note, now)
          .run();
      }
      if (verdict.status === "verified") result.verified += 1;
      else result.unverified += 1;
      const res = await db
        .prepare(
          `UPDATE traces SET verified_status = ?, verified_json = ?
           WHERE verified_status = 'unverifiable' AND ip_source = 'peer' AND ts >= ? AND ip = ?
             AND bot_name = ?`,
        )
        .bind(
          verdict.status,
          JSON.stringify({ bot: bot.name, status: verdict.status, note: verdict.note }),
          since,
          row.ip,
          bot.name,
        )
        .run();
      result.retagged += Number(res.meta?.changes ?? 0);
    }
  } catch (err) {
    (opts.log ?? console.log)(
      `[cron] reverse-DNS verification failed: ${String(err).slice(0, 200)}`,
    );
  }
  return result;
}
