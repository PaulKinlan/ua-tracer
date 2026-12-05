// Daily open dataset on R2. Once per completed UTC day, the hourly cron exports that day's traces
// (anonymised: IPs cut to /24 or /48, no headers, no secrets) as gzipped NDJSON parts under
// `dataset/v1/daily/YYYY-MM-DD/`, then writes the day's `manifest.json` LAST, then updates
// `dataset/v1/index.json`. A day with a manifest is complete (`isDayArchived`), so the files
// also serve as a durable off-D1 copy of the data.
//
// The bucket stays private: `/dataset` and `/data/v1/*` read it through the Worker and are
// edge-cached. Without a `DATA` binding every function here is a no-op.

import { type BuildInfo, escapeHtml, pageShell } from "./views.ts";

export const DATASET_PREFIX = "dataset/v1";
export const DATASET_SCHEMA_VERSION = 1;
/** Rows per gzipped NDJSON part. */
export const DATASET_PART_ROWS = 20_000;
const PAGE_ROWS = 5_000;
const DAY_MS = 24 * 60 * 60 * 1000;

export interface DatasetPart {
  key: string;
  rows: number;
  bytes: number;
  sha256: string;
}

export interface DatasetManifest {
  schemaVersion: number;
  day: string;
  generatedAt: string;
  rows: number;
  parts: DatasetPart[];
}

export interface DatasetIndex {
  schemaVersion: number;
  updatedAt: string;
  firstDay: string | null;
  days: Array<{ day: string; rows: number }>;
}

export function dayString(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10);
}

function dayStart(day: string): number {
  return Date.parse(`${day}T00:00:00Z`);
}

export function manifestKey(day: string): string {
  return `${DATASET_PREFIX}/daily/${day}/manifest.json`;
}

/** Truncate an address to its /24 (IPv4) or /48 (IPv6) network. */
export function ipPrefix(ip: string | null | undefined): string | null {
  const clean = (ip ?? "").replace(/^::ffff:(?=\d+\.)/i, "").trim();
  const v4 = clean.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/);
  if (v4) return `${v4[1]}.${v4[2]}.${v4[3]}.0/24`;
  if (clean.includes(":") && /^[0-9a-f:]+$/i.test(clean)) {
    const [head] = clean.toLowerCase().split("::");
    const groups = head ? head.split(":") : [];
    const first3 = [...groups, "0", "0", "0"].slice(0, 3).map((g) => g || "0");
    return `${first3.join(":")}::/48`;
  }
  return null;
}

interface DatasetTraceRow {
  id: string;
  ts: number;
  ua: string;
  ip: string;
  ip_source: string | null;
  bot_name: string | null;
  verified_status: string | null;
  asset_count: number;
  js_ran: number;
  kinds_json: string;
  asn: number | null;
  as_org: string | null;
  country: string | null;
  colo: string | null;
  http_protocol: string | null;
  tls_version: string | null;
  web_bot_auth_json: string | null;
  anomaly_flags_json: string | null;
}

function parseJson<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

/** One dataset record. Only these fields leave D1. */
export function toDatasetRecord(r: DatasetTraceRow): Record<string, unknown> {
  const wba = parseJson<{
    present?: boolean;
    verified?: boolean | null;
    agent?: string | null;
  } | null>(r.web_bot_auth_json, null);
  return {
    id: r.id,
    ts: new Date(Number(r.ts)).toISOString(),
    ua: r.ua,
    ip_prefix: ipPrefix(r.ip),
    ip_source: r.ip_source,
    bot_name: r.bot_name,
    verified_status: r.verified_status,
    asn: r.asn === null ? null : Number(r.asn),
    as_org: r.as_org,
    country: r.country,
    colo: r.colo,
    http_protocol: r.http_protocol,
    tls_version: r.tls_version,
    asset_count: Number(r.asset_count),
    js_ran: Number(r.js_ran) === 1,
    kinds: parseJson<string[]>(r.kinds_json, []),
    anomaly_flags: parseJson<string[]>(r.anomaly_flags_json, []),
    web_bot_auth: wba
      ? { present: wba.present === true, verified: wba.verified ?? null, agent: wba.agent ?? null }
      : null,
  };
}

async function gzip(text: string): Promise<Uint8Array<ArrayBuffer>> {
  const stream = new Blob([text]).stream().pipeThrough(new CompressionStream("gzip"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

async function sha256Hex(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function readJson<T>(bucket: R2Bucket, key: string): Promise<T | null> {
  const obj = await bucket.get(key);
  if (!obj) return null;
  try {
    return (await obj.json()) as T;
  } catch {
    return null;
  }
}

export async function readDatasetIndex(bucket: R2Bucket): Promise<DatasetIndex> {
  return (
    (await readJson<DatasetIndex>(bucket, `${DATASET_PREFIX}/index.json`)) ?? {
      schemaVersion: DATASET_SCHEMA_VERSION,
      updatedAt: new Date(0).toISOString(),
      firstDay: null,
      days: [],
    }
  );
}

/** True once a day's export is complete (its manifest exists). For D1 retention to check. */
export async function isDayArchived(bucket: R2Bucket | undefined, day: string): Promise<boolean> {
  if (!bucket) return false;
  return (await bucket.head(manifestKey(day))) !== null;
}

/** Export one UTC day of traces to R2 and record it in the index. */
export async function exportDatasetDay(
  db: D1Database,
  bucket: R2Bucket,
  day: string,
  now = Date.now(),
): Promise<DatasetManifest> {
  const start = dayStart(day);
  const end = start + DAY_MS;
  const parts: DatasetPart[] = [];
  let lines: string[] = [];
  let total = 0;
  let cursor: { ts: number; id: string } | null = null;

  const flush = async () => {
    if (lines.length === 0) return;
    const key = `${DATASET_PREFIX}/daily/${day}/traces-${String(parts.length + 1).padStart(4, "0")}.ndjson.gz`;
    const bytes = await gzip(`${lines.join("\n")}\n`);
    await bucket.put(key, bytes, {
      httpMetadata: { contentType: "application/x-ndjson", contentEncoding: "gzip" },
    });
    parts.push({
      key,
      rows: lines.length,
      bytes: bytes.byteLength,
      sha256: await sha256Hex(bytes),
    });
    lines = [];
  };

  for (;;) {
    const page: { results?: DatasetTraceRow[] } = await (cursor
      ? db
          .prepare(
            `SELECT id, ts, ua, ip, ip_source, bot_name, verified_status, asset_count, js_ran, kinds_json,
               asn, as_org, country, colo, http_protocol, tls_version, web_bot_auth_json, anomaly_flags_json
             FROM traces WHERE ts >= ? AND ts < ? AND (ts > ? OR (ts = ? AND id > ?))
             ORDER BY ts ASC, id ASC LIMIT ${PAGE_ROWS}`,
          )
          .bind(start, end, cursor.ts, cursor.ts, cursor.id)
      : db
          .prepare(
            `SELECT id, ts, ua, ip, ip_source, bot_name, verified_status, asset_count, js_ran, kinds_json,
               asn, as_org, country, colo, http_protocol, tls_version, web_bot_auth_json, anomaly_flags_json
             FROM traces WHERE ts >= ? AND ts < ?
             ORDER BY ts ASC, id ASC LIMIT ${PAGE_ROWS}`,
          )
          .bind(start, end)
    ).all<DatasetTraceRow>();
    const rows = page.results ?? [];
    for (const r of rows) {
      lines.push(JSON.stringify(toDatasetRecord(r)));
      total += 1;
      if (lines.length >= DATASET_PART_ROWS) await flush();
    }
    if (rows.length < PAGE_ROWS) break;
    const last = rows[rows.length - 1];
    cursor = { ts: Number(last.ts), id: last.id };
  }
  await flush();

  const manifest: DatasetManifest = {
    schemaVersion: DATASET_SCHEMA_VERSION,
    day,
    generatedAt: new Date(now).toISOString(),
    rows: total,
    parts,
  };
  // The manifest goes last: its presence means every part above is in place.
  await bucket.put(manifestKey(day), JSON.stringify(manifest, null, 2), {
    httpMetadata: { contentType: "application/json" },
  });
  return manifest;
}

/**
 * Cron step: export the oldest completed day that has no manifest yet, at most `maxDays` per run,
 * and update the index. Never throws.
 */
export async function runDatasetExport(
  db: D1Database,
  bucket: R2Bucket | undefined,
  opts: { now?: number; maxDays?: number; log?: (l: string) => void } = {},
): Promise<{ exported: string[] }> {
  const exported: string[] = [];
  if (!bucket) return { exported };
  const now = opts.now ?? Date.now();
  const log = opts.log ?? console.log;
  try {
    const index = await readDatasetIndex(bucket);
    if (!index.firstDay) {
      const row = await db.prepare("SELECT MIN(ts) AS t FROM traces").first<{ t: number | null }>();
      if (row?.t === null || row?.t === undefined) return { exported };
      index.firstDay = dayString(Number(row.t));
    }
    const done = new Set(index.days.map((d) => d.day));
    const yesterday = dayString(now - DAY_MS);
    const maxDays = opts.maxDays ?? 1;
    for (
      let t = dayStart(index.firstDay);
      dayString(t) <= yesterday && exported.length < maxDays;
      t += DAY_MS
    ) {
      const day = dayString(t);
      if (done.has(day)) continue;
      const manifest = await exportDatasetDay(db, bucket, day, now);
      index.days.push({ day, rows: manifest.rows });
      exported.push(day);
    }
    if (exported.length > 0 || index.updatedAt === new Date(0).toISOString()) {
      index.days.sort((a, b) => a.day.localeCompare(b.day));
      index.updatedAt = new Date(now).toISOString();
      index.schemaVersion = DATASET_SCHEMA_VERSION;
      await bucket.put(`${DATASET_PREFIX}/index.json`, JSON.stringify(index, null, 2), {
        httpMetadata: { contentType: "application/json" },
      });
    }
  } catch (err) {
    log(`[cron] dataset export failed: ${String(err).slice(0, 200)}`);
  }
  return { exported };
}

const DATA_KEY_RE =
  /^dataset\/v1\/(?:index\.json|daily\/\d{4}-\d{2}-\d{2}\/(?:manifest\.json|traces-\d{4}\.ndjson\.gz))$/;

/** Map `/data/v1/...` to an R2 key, or null when the path is not a dataset file. */
export function dataPathToKey(path: string): string | null {
  if (!path.startsWith("/data/v1/")) return null;
  const key = `dataset/${path.slice("/data/".length)}`;
  return DATA_KEY_RE.test(key) ? key : null;
}

/** Serve one dataset file from R2. Daily files never change, so they cache for a day. */
export async function serveDatasetFile(
  bucket: R2Bucket | undefined,
  key: string,
): Promise<Response> {
  if (!bucket) return new Response("Dataset not available", { status: 404 });
  const obj = await bucket.get(key);
  if (!obj) return new Response("Not found", { status: 404 });
  const headers = new Headers();
  obj.writeHttpMetadata(headers);
  // Serve gzip parts as files to download, not as a transparently decoded body.
  if (key.endsWith(".gz")) {
    headers.delete("content-encoding");
    headers.set("content-type", "application/gzip");
    headers.set(
      "content-disposition",
      `attachment; filename="${key.split("/").slice(-2).join("-")}"`,
    );
  }
  headers.set(
    "cache-control",
    key.endsWith("index.json") ? "public, max-age=3600" : "public, max-age=86400",
  );
  headers.set("access-control-allow-origin", "*");
  if (obj.httpEtag) headers.set("etag", obj.httpEtag);
  return new Response(obj.body, { headers });
}

const FIELDS: Array<[string, string]> = [
  ["id", "Trace id; the trace is at /trace/{id}"],
  ["ts", "When the page request arrived (ISO 8601, UTC)"],
  ["ua", "User-Agent header as sent"],
  ["ip_prefix", "Client network: the IPv4 /24 or IPv6 /48, never the full address"],
  ["ip_source", "peer (Cloudflare edge address), claimed (forwarding header) or unknown"],
  ["bot_name", "Bot the UA claims to be, when ua-tracer recognises it"],
  ["verified_status", "verified, unverified (spoofed) or unverifiable"],
  ["asn, as_org, country, colo", "Cloudflare edge network metadata"],
  ["http_protocol, tls_version", "Connection details"],
  ["asset_count", "Probe assets fetched"],
  ["js_ran", "Whether JavaScript executed"],
  ["kinds", "Every probe kind fetched or executed (css, js-ran, wasm-ran, robots-disallowed, ...)"],
  ["anomaly_flags", "Datacenter, header and trap anomalies"],
  ["web_bot_auth", "Web Bot Auth signature: present, verified and agent"],
];

export function datasetPageHtml(index: DatasetIndex | null, build?: BuildInfo): string {
  const rows = (index?.days ?? [])
    .slice()
    .reverse()
    .map(
      (d) =>
        `<tr><td><code>${escapeHtml(d.day)}</code></td><td class="num">${d.rows.toLocaleString()}</td><td><a href="/data/v1/daily/${escapeHtml(d.day)}/manifest.json">manifest.json</a></td></tr>`,
    )
    .join("\n");
  const table = rows
    ? `<div class="table-wrap"><table><thead><tr><th>Day (UTC)</th><th>Traces</th><th>Files</th></tr></thead><tbody>${rows}</tbody></table></div>`
    : '<div class="explainer"><p style="margin:0">The first daily export has not run yet.</p></div>';
  const fields = FIELDS.map(
    ([k, v]) => `<tr><td><code>${escapeHtml(k)}</code></td><td>${escapeHtml(v)}</td></tr>`,
  ).join("");
  const body = `
<section class="explainer">
  <h2 style="margin-top:0">Open dataset</h2>
  <p>Every trace ua-tracer records, one file set per UTC day, published the day after. Each day has a
  <code>manifest.json</code> listing gzipped NDJSON parts (one JSON object per line) with row counts and SHA-256 hashes.
  The index of days is at <a href="/data/v1/index.json"><code>/data/v1/index.json</code></a>.</p>
  <p style="margin-bottom:0">Client addresses are cut to their /24 or /48 network, and request headers are left out.
  Free to use with attribution to ua-tracer.</p>
</section>
<h2>Fields</h2>
<div class="table-wrap"><table><tbody>${fields}</tbody></table></div>
<h2>Days</h2>
${table}`;
  return pageShell("Open dataset · ua-tracer", body, "/dataset", "", build);
}
