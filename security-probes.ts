// Recon & vulnerability-scanner probe classifier and burst-deduplicated D1 logger.
import { HIDDEN_IP } from "./public-ip.ts";
import {
  boundCfMeta,
  type CfEdgeMeta,
  MAX_TRACE_IP_CHARS,
  MAX_TRACE_UA_CHARS,
  type SecurityProbeCampaign,
  type SecurityProbeHourlyPoint,
  shortId,
} from "./storage.ts";

export type { SecurityProbeCampaign, SecurityProbeHourlyPoint };

export type SecurityProbeCategory =
  | "secrets"
  | "cms-exploit"
  | "admin-debug"
  | "injection-traversal"
  | "backup-archive"
  | "cloud-metadata";

export const SECURITY_PROBE_TTL_MS = 30 * 24 * 60 * 60 * 1000;
export const MAX_SEC_PROBE_PATH_CHARS = 512;
export const MAX_SEC_PROBE_QUERY_CHARS = 256;
const MAX_SEC_PROBE_METHOD_CHARS = 16;

export interface SecurityProbeMatch {
  category: SecurityProbeCategory;
  rule: string;
}

export interface SecurityProbeRecord {
  id: string;
  hourBucket: number;
  category: SecurityProbeCategory;
  rule: string;
  path: string;
  querySample: string | null;
  method: string;
  ip: string;
  ua: string;
  cf?: CfEdgeMeta;
  hitCount: number;
  firstTs: number;
  lastTs: number;
}

const RULES: Array<{ category: SecurityProbeCategory; rule: string; re: RegExp }> = [
  // 1. Injection / traversal / RCE attempts (check path+query first)
  {
    category: "injection-traversal",
    rule: "path-traversal",
    re: /(?:^|\/)(?:\.\.|%2e%2e)(?:\/|\\|%2f|%5c)/i,
  },
  {
    category: "injection-traversal",
    rule: "passwd-probe",
    re: /\/etc\/(?:passwd|shadow|hosts)/i,
  },
  {
    category: "injection-traversal",
    rule: "jndi-log4shell",
    re: /\$\{jndi:/i,
  },
  {
    category: "injection-traversal",
    rule: "cgi-shellshock",
    re: /^\/cgi-bin(?:\/|$)/i,
  },
  {
    category: "injection-traversal",
    rule: "sql-injection",
    re: /\bunion\s+(?:all\s+)?select\b|\bsleep\(\d+\)/i,
  },
  {
    category: "injection-traversal",
    rule: "xss-probe",
    re: /<script|%3cscript/i,
  },

  // 2. Cloud / container metadata & orchestrator secrets
  {
    category: "cloud-metadata",
    rule: "imds-metadata",
    re: /\/latest\/meta-data|\/metadata\/v1|169\.254\.169\.254/i,
  },
  {
    category: "cloud-metadata",
    rule: "k8s-container",
    re: /^\/(?:\.kube|\.docker|var\/run\/secrets)/i,
  },

  // 3. Secrets & config hunting
  {
    category: "secrets",
    rule: "dotenv",
    re: /(?:^|\/)\.env(?:\.[a-z0-9_-]+)?$/i,
  },
  {
    category: "secrets",
    rule: "git-repo",
    re: /^\/\.git(?:\/|$)/i,
  },
  {
    category: "secrets",
    rule: "aws-credentials",
    re: /^\/\.aws(?:\/|$)/i,
  },
  {
    category: "secrets",
    rule: "ssh-keys",
    re: /^\/\.ssh(?:\/|$)|\/id_rsa(?:\.pub)?$/i,
  },
  {
    category: "secrets",
    rule: "wp-config",
    re: /\/wp-config(?:\.php)?(?:\.bak|\.old|\.txt|~)?$/i,
  },
  {
    category: "secrets",
    rule: "phpinfo",
    re: /^\/(?:phpinfo|info)\.php$/i,
  },
  {
    category: "secrets",
    rule: "config-file",
    re: /^\/(?:\.ds_store|docker-compose\.ya?ml|\.npmrc|\.pypirc|\.htpasswd|\.htaccess|config\.(?:json|ya?ml|php|inc))$/i,
  },

  // 4. CMS / framework exploits
  {
    category: "cms-exploit",
    rule: "wordpress",
    re: /^\/(?:wp-login\.php|wp-admin(?:\/|$)|wp-content(?:\/|$)|wp-includes(?:\/|$)|xmlrpc\.php)/i,
  },
  {
    category: "cms-exploit",
    rule: "phpunit-rce",
    re: /\/vendor\/phpunit\//i,
  },
  {
    category: "cms-exploit",
    rule: "laravel-ignition",
    re: /^\/_ignition(?:\/|$)/i,
  },
  {
    category: "cms-exploit",
    rule: "spring-actuator",
    re: /^\/actuator(?:\/|$)/i,
  },
  {
    category: "cms-exploit",
    rule: "api-introspection",
    re: /^\/(?:graphql|swagger(?:-ui|\.json|\/|$)|v[123]\/api-docs)/i,
  },
  {
    category: "cms-exploit",
    rule: "thinkphp-drupal",
    re: /^\/(?:index\.php\?s=|user\/login|sites\/default\/)/i,
  },

  // 5. Admin / DB / debug panels
  {
    category: "admin-debug",
    rule: "db-admin",
    re: /^\/(?:phpmyadmin|pma|myadmin|adminer(?:\.php)?)(?:\/|$)/i,
  },
  {
    category: "admin-debug",
    rule: "admin-console",
    re: /^\/(?:admin|administrator|manager\/html|console|solr\/admin|jenkins)(?:\/|$)/i,
  },
  {
    category: "admin-debug",
    rule: "debug-metrics",
    re: /^\/(?:debug\/(?:pprof|vars)|metrics|server-status|server-info|telescope)(?:\/|$)/i,
  },
  {
    category: "admin-debug",
    rule: "boaform-admin",
    re: /^\/boaform\/admin(?:\/|$)/i,
  },
  {
    category: "admin-debug",
    rule: "exchange-owa",
    re: /^\/owa\/auth(?:\/|$)/i,
  },
  {
    category: "admin-debug",
    rule: "exchange-autodiscover",
    re: /^\/autodiscover\/autodiscover\.xml(?:\/|$)/i,
  },

  // 6. Backups & source archives
  {
    category: "backup-archive",
    rule: "archive-ext",
    re: /\.(?:sql|bak|old|orig|swp|tar\.gz|tgz|zip|7z|rar|dump)$/i,
  },
];

export function classifySecurityProbe(pathname: string, search = ""): SecurityProbeMatch | null {
  let decodedPath = pathname;
  let decodedSearch = search;
  try {
    decodedPath = decodeURIComponent(pathname);
  } catch {
    // Keep raw pathname when percent-encoding is malformed.
  }
  try {
    decodedSearch = decodeURIComponent(search.replaceAll("+", " "));
  } catch {
    decodedSearch = search.replaceAll("+", " ");
  }

  const candidates = [
    `${pathname}${search}`,
    `${decodedPath}${decodedSearch}`,
    pathname,
    decodedPath,
  ];

  for (const r of RULES) {
    if (r.category === "injection-traversal") {
      if (candidates.some((c) => r.re.test(c))) {
        return { category: r.category, rule: r.rule };
      }
    } else if (r.re.test(pathname) || r.re.test(decodedPath)) {
      return { category: r.category, rule: r.rule };
    }
  }
  return null;
}

export async function logSecurityProbe(
  db: D1Database,
  req: Request,
  ip: string,
  cf: CfEdgeMeta | undefined,
  match: SecurityProbeMatch,
  now = Date.now(),
): Promise<void> {
  const url = new URL(req.url);
  const path = url.pathname.slice(0, MAX_SEC_PROBE_PATH_CHARS);
  const querySample = url.search ? url.search.slice(0, MAX_SEC_PROBE_QUERY_CHARS) : null;
  const ua = (req.headers.get("user-agent") ?? "").slice(0, MAX_TRACE_UA_CHARS);
  const boundedIp = ip.slice(0, MAX_TRACE_IP_CHARS);
  const method = req.method.toUpperCase().slice(0, MAX_SEC_PROBE_METHOD_CHARS);
  const boundedCf = boundCfMeta(cf);
  const hourBucket = Math.floor(now / 3_600_000);
  const expiresAt = now + SECURITY_PROBE_TTL_MS;

  try {
    await db
      .prepare(
        `INSERT INTO security_probes (
        id, hour_bucket, category, rule, path, query_sample, method, ip, ua,
        asn, as_org, country, http_protocol, tls_version,
        hit_count, first_ts, last_ts, expires_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
      ON CONFLICT(hour_bucket, ip, category, path) DO UPDATE SET
        hit_count = security_probes.hit_count + 1,
        last_ts = excluded.last_ts,
        expires_at = excluded.expires_at,
        query_sample = COALESCE(excluded.query_sample, security_probes.query_sample),
        ua = CASE WHEN security_probes.ua = '' THEN excluded.ua ELSE security_probes.ua END`,
      )
      .bind(
        `${now.toString().padStart(15, "0")}:${shortId()}`,
        hourBucket,
        match.category,
        match.rule,
        path,
        querySample,
        method,
        boundedIp,
        ua,
        boundedCf?.asn ?? null,
        boundedCf?.asOrg ?? null,
        boundedCf?.country ?? null,
        boundedCf?.httpProtocol ?? null,
        boundedCf?.tlsVersion ?? null,
        now,
        now,
        expiresAt,
      )
      .run();
  } catch {
    // Best-effort: never disrupt the 404 response or reflect untrusted input in logs.
    console.warn("[security-probe] storage write failed; dropped recon probe");
  }
}

interface RawSecurityProbeRow {
  id: string;
  hour_bucket: number;
  category: SecurityProbeCategory;
  rule: string;
  path: string;
  query_sample: string | null;
  method: string;
  ip: string;
  ua: string;
  asn: number | null;
  as_org: string | null;
  country: string | null;
  http_protocol: string | null;
  tls_version: string | null;
  hit_count: number;
  first_ts: number;
  last_ts: number;
}

function fromSecRow(r: RawSecurityProbeRow): SecurityProbeRecord {
  const cf: CfEdgeMeta = {};
  if (r.asn !== null && r.asn !== undefined) cf.asn = Number(r.asn);
  if (r.as_org) cf.asOrg = r.as_org;
  if (r.country) cf.country = r.country;
  if (r.http_protocol) cf.httpProtocol = r.http_protocol;
  if (r.tls_version) cf.tlsVersion = r.tls_version;
  return {
    id: r.id,
    hourBucket: Number(r.hour_bucket),
    category: r.category,
    rule: r.rule,
    path: r.path,
    querySample: r.query_sample,
    method: r.method,
    ip: r.ip,
    ua: r.ua,
    ...(Object.keys(cf).length > 0 ? { cf } : {}),
    hitCount: Number(r.hit_count),
    firstTs: Number(r.first_ts),
    lastTs: Number(r.last_ts),
  };
}

export async function recentSecurityProbes(
  db: D1Database,
  opts: {
    category?: string;
    asn?: number;
    sinceMs?: number;
    limit?: number;
    now?: number;
  } = {},
): Promise<SecurityProbeRecord[]> {
  const now = opts.now ?? Date.now();
  const limit = Math.min(Math.max(1, opts.limit ?? 100), 500);
  const where: string[] = ["expires_at > ?"];
  const params: unknown[] = [now];
  if (opts.category) {
    where.push("category = ?");
    params.push(opts.category);
  }
  if (opts.asn !== undefined && Number.isFinite(opts.asn)) {
    where.push("asn = ?");
    params.push(opts.asn);
  }
  if (opts.sinceMs !== undefined && Number.isFinite(opts.sinceMs)) {
    where.push("last_ts >= ?");
    params.push(opts.sinceMs);
  }
  params.push(limit);

  const res = await db
    .prepare(
      `SELECT id, hour_bucket, category, rule, path, query_sample, method, ip, ua,
            asn, as_org, country, http_protocol, tls_version, hit_count, first_ts, last_ts
     FROM security_probes
     WHERE ${where.join(" AND ")}
     ORDER BY last_ts DESC, id ASC
     LIMIT ?`,
    )
    .bind(...params)
    .all<RawSecurityProbeRow>();
  return res.results.map(fromSecRow);
}

export interface SecurityProbeSummary {
  totalHits: number;
  uniqueEvents: number;
  byCategory: Array<{ category: string; hits: number; events: number }>;
  topPaths: Array<{ path: string; category: string; hits: number; uniqueIps: number }>;
  topAsns: Array<{ asn: number; asOrg: string | null; hits: number; events: number }>;
}

export async function securityProbeSummary(
  db: D1Database,
  opts: { sinceMs?: number; now?: number } = {},
): Promise<SecurityProbeSummary> {
  const now = opts.now ?? Date.now();
  const where = ["expires_at > ?"];
  const params: unknown[] = [now];
  if (opts.sinceMs !== undefined && Number.isFinite(opts.sinceMs)) {
    where.push("last_ts >= ?");
    params.push(opts.sinceMs);
  }
  const whereSql = where.join(" AND ");

  const [totalsRow, catRes, pathRes, asnRes] = await Promise.all([
    db
      .prepare(
        `SELECT COALESCE(SUM(hit_count), 0) AS total_hits, COUNT(*) AS unique_events
       FROM security_probes WHERE ${whereSql}`,
      )
      .bind(...params)
      .first<{ total_hits: number; unique_events: number }>(),
    db
      .prepare(
        `SELECT category, COALESCE(SUM(hit_count), 0) AS hits, COUNT(*) AS events
       FROM security_probes WHERE ${whereSql}
       GROUP BY category ORDER BY hits DESC`,
      )
      .bind(...params)
      .all<{ category: string; hits: number; events: number }>(),
    db
      .prepare(
        `SELECT path, MAX(category) AS category, COALESCE(SUM(hit_count), 0) AS hits, COUNT(DISTINCT ip) AS unique_ips
       FROM security_probes WHERE ${whereSql}
       GROUP BY path ORDER BY hits DESC LIMIT 20`,
      )
      .bind(...params)
      .all<{ path: string; category: string; hits: number; unique_ips: number }>(),
    db
      .prepare(
        `SELECT asn, MAX(as_org) AS as_org, COALESCE(SUM(hit_count), 0) AS hits, COUNT(*) AS events
       FROM security_probes WHERE ${whereSql} AND asn IS NOT NULL
       GROUP BY asn ORDER BY hits DESC LIMIT 15`,
      )
      .bind(...params)
      .all<{ asn: number; as_org: string | null; hits: number; events: number }>(),
  ]);

  return {
    totalHits: Number(totalsRow?.total_hits ?? 0),
    uniqueEvents: Number(totalsRow?.unique_events ?? 0),
    byCategory: catRes.results.map((r) => ({
      category: r.category,
      hits: Number(r.hits),
      events: Number(r.events),
    })),
    topPaths: pathRes.results.map((r) => ({
      path: r.path,
      category: r.category,
      hits: Number(r.hits),
      uniqueIps: Number(r.unique_ips),
    })),
    topAsns: asnRes.results.map((r) => ({
      asn: Number(r.asn),
      asOrg: r.as_org,
      hits: Number(r.hits),
      events: Number(r.events),
    })),
  };
}

export async function pruneExpiredSecurityProbes(
  db: D1Database,
  now = Date.now(),
): Promise<number> {
  const res = await db.prepare("DELETE FROM security_probes WHERE expires_at <= ?").bind(now).run();
  return Number(res.meta?.changes ?? 0);
}

/** Hourly hit & unique-event spike series grouped by category (1..168 hours, default 48). */
export async function securityProbeHourlySeries(
  db: D1Database,
  opts: { sinceMs?: number; now?: number; hours?: number } = {},
): Promise<SecurityProbeHourlyPoint[]> {
  const now = opts.now ?? Date.now();
  const rawHours =
    opts.hours !== undefined && Number.isFinite(opts.hours) ? Math.floor(opts.hours) : 48;
  const hours = Math.min(Math.max(1, rawHours), 168);
  const sinceMs =
    opts.sinceMs !== undefined && Number.isFinite(opts.sinceMs)
      ? opts.sinceMs
      : now - hours * 3_600_000;

  const res = await db
    .prepare(
      `SELECT hour_bucket, category, COALESCE(SUM(hit_count), 0) AS hits, COUNT(*) AS events
       FROM security_probes
       WHERE expires_at > ? AND last_ts >= ?
       GROUP BY hour_bucket, category
       ORDER BY hour_bucket ASC, category ASC`,
    )
    .bind(now, sinceMs)
    .all<{ hour_bucket: number; category: string; hits: number; events: number }>();

  const byHour = new Map<number, SecurityProbeHourlyPoint>();
  for (const r of res.results) {
    const hourBucket = Number(r.hour_bucket);
    const hits = Number(r.hits);
    const events = Number(r.events);
    const point = byHour.get(hourBucket) ?? {
      hourBucket,
      hits: 0,
      events: 0,
      byCategory: {},
    };
    point.hits += hits;
    point.events += events;
    point.byCategory[r.category] = (point.byCategory[r.category] ?? 0) + hits;
    byHour.set(hourBucket, point);
  }
  return [...byHour.values()].sort((a, b) => a.hourBucket - b.hourBucket);
}

interface RawCampaignRow {
  ip: string;
  hour_bucket: number;
  asn: number | null;
  as_org: string | null;
  country: string | null;
  ua: string;
  first_ts: number;
  last_ts: number;
  total_hits: number;
  distinct_paths: number;
  categories_csv: string | null;
  sample_path: string;
}

/** Multi-path or bursty recon campaigns grouped by `(ip, hour_bucket)` (limit 1..100, default 30). */
export async function securityProbeCampaigns(
  db: D1Database,
  opts: { sinceMs?: number; now?: number; limit?: number } = {},
): Promise<SecurityProbeCampaign[]> {
  const now = opts.now ?? Date.now();
  const rawLimit =
    opts.limit !== undefined && Number.isFinite(opts.limit) ? Math.floor(opts.limit) : 30;
  const limit = Math.min(Math.max(1, rawLimit), 100);

  const where = ["expires_at > ?"];
  const spWhere = ["sp.expires_at > ?"];
  const filterParams: unknown[] = [now];
  if (opts.sinceMs !== undefined && Number.isFinite(opts.sinceMs)) {
    where.push("last_ts >= ?");
    spWhere.push("sp.last_ts >= ?");
    filterParams.push(opts.sinceMs);
  }

  const res = await db
    .prepare(
      `WITH top_campaigns AS (
         SELECT
           ip,
           hour_bucket,
           MAX(asn) AS asn,
           MAX(as_org) AS as_org,
           MAX(country) AS country,
           COALESCE(MAX(NULLIF(ua, '')), '') AS ua,
           MIN(first_ts) AS first_ts,
           MAX(last_ts) AS last_ts,
           COALESCE(SUM(hit_count), 0) AS total_hits,
           COUNT(DISTINCT path) AS distinct_paths,
           GROUP_CONCAT(DISTINCT category) AS categories_csv
         FROM security_probes
         WHERE ${where.join(" AND ")}
         GROUP BY ip, hour_bucket
         HAVING COUNT(DISTINCT path) >= 2 OR SUM(hit_count) >= 3
         ORDER BY last_ts DESC, total_hits DESC, ip ASC, hour_bucket DESC
         LIMIT ?
       ),
       ranked_paths AS (
         SELECT
           sp.ip,
           sp.hour_bucket,
           sp.path,
           ROW_NUMBER() OVER (
             PARTITION BY sp.ip, sp.hour_bucket
             ORDER BY SUM(sp.hit_count) DESC, MAX(sp.last_ts) DESC, sp.path ASC
           ) AS rn
         FROM security_probes sp
         INNER JOIN top_campaigns tc
           ON sp.ip = tc.ip AND sp.hour_bucket = tc.hour_bucket
         WHERE ${spWhere.join(" AND ")}
         GROUP BY sp.ip, sp.hour_bucket, sp.path
       )
       SELECT
         tc.ip,
         tc.hour_bucket,
         tc.asn,
         tc.as_org,
         tc.country,
         tc.ua,
         tc.first_ts,
         tc.last_ts,
         tc.total_hits,
         tc.distinct_paths,
         tc.categories_csv,
         rp.path AS sample_path
       FROM top_campaigns tc
       INNER JOIN ranked_paths rp
         ON rp.ip = tc.ip AND rp.hour_bucket = tc.hour_bucket
       WHERE rp.rn <= 8
       ORDER BY tc.last_ts DESC, tc.total_hits DESC, tc.ip ASC, tc.hour_bucket DESC, rp.rn ASC`,
    )
    .bind(...filterParams, limit, ...filterParams)
    .all<RawCampaignRow>();

  const byKey = new Map<string, SecurityProbeCampaign>();
  for (const r of res.results) {
    const hourBucket = Number(r.hour_bucket);
    const key = `${r.ip}\0${hourBucket}`;
    let campaign = byKey.get(key);
    if (!campaign) {
      campaign = {
        ip: r.ip,
        hourBucket,
        asn: r.asn !== null && r.asn !== undefined ? Number(r.asn) : null,
        asOrg: r.as_org ?? null,
        country: r.country ?? null,
        ua: r.ua ?? "",
        firstTs: Number(r.first_ts),
        lastTs: Number(r.last_ts),
        totalHits: Number(r.total_hits),
        distinctPaths: Number(r.distinct_paths),
        categories: r.categories_csv
          ? [...new Set(r.categories_csv.split(",").filter(Boolean))].sort()
          : [],
        samplePaths: [],
      };
      byKey.set(key, campaign);
    }
    if (r.sample_path && campaign.samplePaths.length < 8) {
      campaign.samplePaths.push(r.sample_path);
    }
  }
  return [...byKey.values()];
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

/** Export security probe records as formula-safe CSV. */
export function securityProbesToCsv(probes: SecurityProbeRecord[]): string {
  const header = [
    "id",
    "category",
    "rule",
    "method",
    "path",
    "query",
    "ip",
    "asn",
    "as_org",
    "country",
    "http_protocol",
    "tls_version",
    "ua",
    "hit_count",
    "first_ts",
    "last_ts",
  ].join(",");
  const rows = probes.map((p) =>
    [
      csvCell(p.id),
      csvCell(p.category),
      csvCell(p.rule),
      csvCell(p.method),
      csvCell(p.path),
      csvCell(p.querySample ?? ""),
      csvCell(HIDDEN_IP),
      csvCell(p.cf?.asn ?? ""),
      csvCell(p.cf?.asOrg ?? ""),
      csvCell(p.cf?.country ?? ""),
      csvCell(p.cf?.httpProtocol ?? ""),
      csvCell(p.cf?.tlsVersion ?? ""),
      csvCell(p.ua),
      csvCell(p.hitCount),
      csvCell(p.firstTs),
      csvCell(p.lastTs),
    ].join(","),
  );
  return `${[header, ...rows].join("\n")}\n`;
}
