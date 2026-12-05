// Spoofing alerts: when a network starts sending traffic that claims to be a bot whose published IP
// ranges it is not in, record one alert per (claimed bot, ASN) and deliver it through the Atom feed
// `/spoofing.xml`, `/api/spoofing-alerts`, and to change-alert subscribers who opted into the
// `spoofing` topic (email digest or signed webhook, same channels as `/changes`).
//
// Detection runs in the hourly cron over the last 24 hours of `verified_status = 'unverified'`
// traces only (through `idx_traces_verified_ts`). Pages read at most 100 `spoof_alerts` rows.
// The Worker creates `spoof_alerts` and `subscription_topics` on first use (CREATE ... IF NOT
// EXISTS only, so running migration 0006 afterwards is harmless); a deploy needs no manual step.

import {
  ALERT_FROM_ADDRESS,
  DEFAULT_ORIGIN,
  type EmailSenderBinding,
  MAX_ACTIVE_SUBSCRIPTIONS,
  MAX_EMAILS_PER_RUN,
  MAX_WEBHOOK_FAILURES,
  MAX_WEBHOOKS_PER_RUN,
  SUBSCRIPTION_TOPICS_SQL,
  setSubscriptionTopics,
  signWebhookPayload,
  validateWebhookUrl,
} from "./changes.ts";

export { setSubscriptionTopics };
import { classifyAgentFamily, shortId } from "./storage.ts";
import { type BuildInfo, escapeHtml, fmtTs, pageShell } from "./views.ts";

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;
export const SPOOF_WINDOW_MS = DAY_MS;
/** Spoofed traces from one network for one claimed bot within the window before it alerts. */
export const SPOOF_MIN_TRACES = 5;
/** The same (bot, ASN) pair alerts again only after this long. */
export const SPOOF_COOLDOWN_MS = 7 * DAY_MS;
const SPOOF_SCAN_LIMIT = 20_000;
const MAX_ALERTS_PER_RUN = 25;
/** A failed delivery is retried on later runs until the alert is this old. */
export const SPOOF_DELIVERY_RETRY_MS = DAY_MS;
export const SPOOF_TOPIC = "spoofing";

export interface SpoofAlert {
  id: string;
  detectedAt: number;
  botName: string;
  familySlug: string;
  asn: number | null;
  asOrg: string | null;
  topCountry: string | null;
  traces: number;
  distinctIps: number;
  trapTraces: number;
  jsTraces: number;
  firstSeen: number;
  lastSeen: number;
  sampleTraceIds: string[];
  summary: string;
}

const SPOOF_SCHEMA_SQL = [
  `CREATE TABLE IF NOT EXISTS spoof_alerts (
  id TEXT PRIMARY KEY,
  detected_at INTEGER NOT NULL,
  bot_name TEXT NOT NULL,
  family_slug TEXT NOT NULL,
  asn INTEGER,
  as_org TEXT,
  top_country TEXT,
  traces INTEGER NOT NULL,
  distinct_ips INTEGER NOT NULL,
  trap_traces INTEGER NOT NULL DEFAULT 0,
  js_traces INTEGER NOT NULL DEFAULT 0,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  sample_trace_ids_json TEXT NOT NULL DEFAULT '[]',
  summary TEXT NOT NULL,
  pair_key TEXT NOT NULL,
  notified_at INTEGER
)`,
  "CREATE INDEX IF NOT EXISTS idx_spoof_alerts_detected ON spoof_alerts (detected_at DESC, id)",
  "CREATE INDEX IF NOT EXISTS idx_spoof_alerts_pair ON spoof_alerts (pair_key, detected_at DESC)",
  "CREATE INDEX IF NOT EXISTS idx_spoof_alerts_unnotified ON spoof_alerts (notified_at, detected_at)",
];

let schemaEnsured = false;

/** Same DDL as `migrations/0006_spoof_alerts.sql`; safe to run repeatedly. */
export async function ensureSpoofSchema(db: D1Database): Promise<void> {
  if (schemaEnsured) return;
  for (const sql of SPOOF_SCHEMA_SQL) await db.prepare(sql).run();
  await db.prepare(SUBSCRIPTION_TOPICS_SQL).run();
  schemaEnsured = true;
}

/** Test hook: forget that the schema was ensured in this isolate. */
export function resetSpoofSchemaFlag(): void {
  schemaEnsured = false;
}

interface SpoofTraceRow {
  id: string;
  ts: number;
  ua: string;
  ip: string;
  bot_name: string | null;
  asn: number | null;
  as_org: string | null;
  country: string | null;
  js_ran: number;
  kinds_json: string;
}

function pairKey(botName: string, asn: number | null): string {
  return `${botName.toLowerCase()}|${asn ?? "unknown"}`;
}

function describe(a: Omit<SpoofAlert, "summary" | "id" | "detectedAt">): string {
  const net = a.asn ? `AS${a.asn}${a.asOrg ? ` (${a.asOrg})` : ""}` : "an unknown network";
  const extras = [
    a.trapTraces > 0 ? `${a.trapTraces} fetched the robots.txt trap` : "",
    a.jsTraces > 0 ? `${a.jsTraces} ran JS` : "",
  ].filter(Boolean);
  return `${a.traces} requests from ${net} claimed to be ${a.botName} in 24 hours but came from ${a.distinctIps} IP${
    a.distinctIps === 1 ? "" : "s"
  } outside ${a.botName}'s published ranges${extras.length ? `; ${extras.join(", ")}` : ""}.`;
}

/** Scan the last 24 hours of spoofed traces and record new (bot, ASN) alerts. */
export async function detectSpoofAlerts(
  db: D1Database,
  opts: { now?: number } = {},
): Promise<{ inserted: number }> {
  const now = opts.now ?? Date.now();
  await ensureSpoofSchema(db);
  const rows = await db
    .prepare(
      `SELECT id, ts, ua, ip, bot_name, asn, as_org, country, js_ran, kinds_json
       FROM traces
       WHERE verified_status = 'unverified' AND ts >= ? AND ts <= ?
       ORDER BY ts DESC
       LIMIT ${SPOOF_SCAN_LIMIT}`,
    )
    .bind(now - SPOOF_WINDOW_MS, now)
    .all<SpoofTraceRow>();

  const groups = new Map<
    string,
    {
      botName: string;
      asn: number | null;
      asOrg: string | null;
      ips: Set<string>;
      countries: Map<string, number>;
      traces: number;
      trap: number;
      js: number;
      first: number;
      last: number;
      samples: string[];
    }
  >();
  for (const r of rows.results ?? []) {
    if (!r.bot_name) continue;
    const asn = r.asn === null || r.asn === undefined ? null : Number(r.asn);
    const key = pairKey(r.bot_name, asn);
    let g = groups.get(key);
    if (!g) {
      g = {
        botName: r.bot_name,
        asn,
        asOrg: r.as_org,
        ips: new Set(),
        countries: new Map(),
        traces: 0,
        trap: 0,
        js: 0,
        first: Number(r.ts),
        last: Number(r.ts),
        samples: [],
      };
      groups.set(key, g);
    }
    const ts = Number(r.ts);
    g.traces += 1;
    g.ips.add(r.ip);
    if (r.country) g.countries.set(r.country, (g.countries.get(r.country) ?? 0) + 1);
    if (!g.asOrg && r.as_org) g.asOrg = r.as_org;
    if (Number(r.js_ran) === 1) g.js += 1;
    if ((r.kinds_json ?? "").includes('"robots-disallowed"')) g.trap += 1;
    if (ts < g.first) g.first = ts;
    if (ts > g.last) g.last = ts;
    if (g.samples.length < 5) g.samples.push(r.id);
  }

  // Pairs still in cooldown are dropped BEFORE taking the busiest few, so a busy pair that already
  // alerted can't hide a newly qualifying one.
  const cooling = new Set(
    (
      await db
        .prepare("SELECT DISTINCT pair_key FROM spoof_alerts WHERE detected_at > ?")
        .bind(now - SPOOF_COOLDOWN_MS)
        .all<{ pair_key: string }>()
    ).results?.map((r) => r.pair_key) ?? [],
  );
  const candidates = [...groups.entries()]
    .filter(([key, g]) => g.traces >= SPOOF_MIN_TRACES && !cooling.has(key))
    .sort((a, b) => b[1].traces - a[1].traces)
    .slice(0, MAX_ALERTS_PER_RUN);

  let inserted = 0;
  for (const [key, g] of candidates) {
    let topCountry: string | null = null;
    let topCount = 0;
    for (const [c, n] of g.countries) {
      if (n > topCount) {
        topCountry = c;
        topCount = n;
      }
    }
    const base = {
      botName: g.botName,
      familySlug: classifyAgentFamily("", g.botName).slug,
      asn: g.asn,
      asOrg: g.asOrg,
      topCountry,
      traces: g.traces,
      distinctIps: g.ips.size,
      trapTraces: g.trap,
      jsTraces: g.js,
      firstSeen: g.first,
      lastSeen: g.last,
      sampleTraceIds: g.samples,
    };
    await db
      .prepare(
        `INSERT INTO spoof_alerts (id, detected_at, bot_name, family_slug, asn, as_org, top_country,
           traces, distinct_ips, trap_traces, js_traces, first_seen, last_seen,
           sample_trace_ids_json, summary, pair_key)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        `spoof-${shortId()}`,
        now,
        base.botName,
        base.familySlug,
        base.asn,
        base.asOrg,
        base.topCountry,
        base.traces,
        base.distinctIps,
        base.trapTraces,
        base.jsTraces,
        base.firstSeen,
        base.lastSeen,
        JSON.stringify(base.sampleTraceIds),
        describe(base),
        key,
      )
      .run();
    inserted += 1;
  }
  return { inserted };
}

interface RawSpoofAlertRow {
  id: string;
  detected_at: number;
  bot_name: string;
  family_slug: string;
  asn: number | null;
  as_org: string | null;
  top_country: string | null;
  traces: number;
  distinct_ips: number;
  trap_traces: number;
  js_traces: number;
  first_seen: number;
  last_seen: number;
  sample_trace_ids_json: string;
  summary: string;
}

const ALERT_COLUMNS = `id, detected_at, bot_name, family_slug, asn, as_org, top_country, traces,
  distinct_ips, trap_traces, js_traces, first_seen, last_seen, sample_trace_ids_json, summary`;

function rowToAlert(r: RawSpoofAlertRow): SpoofAlert {
  let samples: string[] = [];
  try {
    const v = JSON.parse(r.sample_trace_ids_json);
    if (Array.isArray(v)) samples = v.map(String);
  } catch {
    // keep empty
  }
  return {
    id: r.id,
    detectedAt: Number(r.detected_at),
    botName: r.bot_name,
    familySlug: r.family_slug,
    asn: r.asn === null ? null : Number(r.asn),
    asOrg: r.as_org,
    topCountry: r.top_country,
    traces: Number(r.traces),
    distinctIps: Number(r.distinct_ips),
    trapTraces: Number(r.trap_traces),
    jsTraces: Number(r.js_traces),
    firstSeen: Number(r.first_seen),
    lastSeen: Number(r.last_seen),
    sampleTraceIds: samples,
    summary: r.summary,
  };
}

/** The most recent alerts, newest first. Returns [] before the table exists. */
export async function listSpoofAlerts(
  db: D1Database,
  opts: { limit?: number } = {},
): Promise<SpoofAlert[]> {
  const limit = Math.max(1, Math.min(100, opts.limit ?? 50));
  try {
    const res = await db
      .prepare(
        `SELECT ${ALERT_COLUMNS} FROM spoof_alerts ORDER BY detected_at DESC, id ASC LIMIT ?`,
      )
      .bind(limit)
      .all<RawSpoofAlertRow>();
    return (res.results ?? []).map(rowToAlert);
  } catch (err) {
    if (/no such table/i.test(String(err))) return [];
    throw err;
  }
}

function escapeXml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function netLabel(a: SpoofAlert): string {
  return a.asn ? `AS${a.asn}${a.asOrg ? ` ${a.asOrg}` : ""}` : "unknown network";
}

export function spoofAlertsAtomXml(
  alerts: readonly SpoofAlert[],
  origin = DEFAULT_ORIGIN,
  now = Date.now(),
): string {
  const updated = new Date(
    alerts.length > 0 ? Math.max(...alerts.map((a) => a.detectedAt)) : now,
  ).toISOString();
  const entries = alerts
    .map((a) => {
      const url = `${origin}/spoofing#${encodeURIComponent(a.id)}`;
      const published = new Date(a.detectedAt).toISOString();
      const traces = a.sampleTraceIds
        .map(
          (t) => `<li><a href="${origin}/trace/${encodeURIComponent(t)}">${escapeXml(t)}</a></li>`,
        )
        .join("");
      const content = `<p>${escapeXml(a.summary)}</p>${traces ? `<ul>${traces}</ul>` : ""}`;
      return `  <entry>
    <id>urn:uatracer:spoof:${escapeXml(a.id)}</id>
    <title>${escapeXml(`${a.botName} spoofed from ${netLabel(a)}`)}</title>
    <link href="${escapeXml(url)}" rel="alternate" type="text/html"/>
    <published>${published}</published>
    <updated>${published}</updated>
    <category term="${escapeXml(a.familySlug)}" label="${escapeXml(a.botName)}"/>
    <summary>${escapeXml(a.summary)}</summary>
    <content type="html">${escapeXml(content)}</content>
  </entry>`;
    })
    .join("\n");
  return `<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <id>${escapeXml(`${origin}/spoofing.xml`)}</id>
  <title>ua-tracer — Bot Spoofing Alerts</title>
  <subtitle>Networks sending traffic that claims to be a bot whose published IP ranges it is not in.</subtitle>
  <link href="${escapeXml(`${origin}/spoofing.xml`)}" rel="self" type="application/atom+xml"/>
  <link href="${escapeXml(`${origin}/spoofing`)}" rel="alternate" type="text/html"/>
  <updated>${updated}</updated>
  <author><name>ua-tracer</name></author>
${entries}
</feed>
`;
}

export function spoofAlertsPageHtml(alerts: readonly SpoofAlert[], build?: BuildInfo): string {
  const cards = alerts.length
    ? alerts
        .map((a) => {
          const samples = a.sampleTraceIds
            .map(
              (t) =>
                `<a href="/trace/${encodeURIComponent(t)}"><code>${escapeHtml(t.slice(0, 8))}</code></a>`,
            )
            .join(" &middot; ");
          return `<tr id="${escapeHtml(a.id)}">
  <td>${fmtTs(a.detectedAt)}</td>
  <td><a href="/agent/${encodeURIComponent(a.familySlug)}">${escapeHtml(a.botName)}</a></td>
  <td>${a.asn ? `<a href="/traces?asn=${a.asn}&amp;verified=unverified">AS${a.asn}</a> ${escapeHtml(a.asOrg ?? "")}` : '<span class="muted">unknown</span>'}${a.topCountry ? ` <span class="muted">(${escapeHtml(a.topCountry)})</span>` : ""}</td>
  <td class="num">${a.traces}</td>
  <td class="num">${a.distinctIps}</td>
  <td class="num">${a.trapTraces}</td>
  <td>${samples}</td>
</tr>`;
        })
        .join("\n")
    : "";
  const table = alerts.length
    ? `<div class="table-wrap"><table>
<thead><tr><th>Detected</th><th>Claimed bot</th><th>Network</th><th>Requests (24h)</th><th>IPs</th><th>robots.txt trap</th><th>Sample traces</th></tr></thead>
<tbody>
${cards}
</tbody></table></div>`
    : '<div class="explainer"><p style="margin:0">No spoofing alerts yet.</p></div>';
  const body = `
<section class="explainer">
  <h2 style="margin-top:0">Bot spoofing alerts</h2>
  <p>An alert fires when one network sends ${SPOOF_MIN_TRACES} or more requests in 24 hours whose User-Agent claims a bot
  that publishes its IP ranges, from IPs outside those ranges. Each network and bot pair alerts at most once a week.
  Detection runs hourly.</p>
  <p style="margin-bottom:0">Follow it with the <a href="/spoofing.xml">Atom feed (<code>/spoofing.xml</code>)</a> or
  <a href="/api/spoofing-alerts">JSON</a>, or tick "spoofing alerts" when you <a href="/changes#subscribe">subscribe by email or webhook</a>.</p>
</section>
${table}`;
  return pageShell("bot spoofing alerts · ua-tracer", body, "/spoofing", "", build);
}

interface SpoofSubscriptionRow {
  id: string;
  channel: "email" | "webhook";
  target: string;
  bot_filter: string | null;
  status: string;
  unsubscribe_token: string;
  signing_secret: string | null;
  failure_count: number;
}

export function buildSpoofWebhookPayload(
  alerts: readonly SpoofAlert[],
  origin: string,
  unsubscribeUrl: string,
  now: number,
): Record<string, unknown> {
  const text = [
    `ua-tracer detected ${alerts.length} bot spoofing alert${alerts.length === 1 ? "" : "s"}:`,
    ...alerts.slice(0, 6).map((a) => `• ${a.summary} (${origin}/spoofing#${a.id})`),
    alerts.length > 6 ? `…and ${alerts.length - 6} more at ${origin}/spoofing` : "",
  ]
    .filter(Boolean)
    .join("\n")
    .slice(0, 1500);
  return {
    event: "spoofing.alerts",
    site: origin,
    detected_at: new Date(now).toISOString(),
    text,
    content: text,
    alerts: alerts.map((a) => ({
      id: a.id,
      detected_at: new Date(a.detectedAt).toISOString(),
      bot_name: a.botName,
      family_slug: a.familySlug,
      asn: a.asn,
      as_org: a.asOrg,
      top_country: a.topCountry,
      traces: a.traces,
      distinct_ips: a.distinctIps,
      trap_traces: a.trapTraces,
      js_traces: a.jsTraces,
      summary: a.summary,
      url: `${origin}/spoofing#${a.id}`,
      evidence_traces: a.sampleTraceIds.map((t) => `${origin}/trace/${t}`),
    })),
    unsubscribe_url: unsubscribeUrl,
  };
}

export interface SpoofDispatchResult {
  alertsProcessed: number;
  emailsSent: number;
  webhooksSent: number;
  failures: number;
}

/** Deliver unsent alerts to active subscriptions whose topics include `spoofing`. */
export async function dispatchSpoofAlerts(
  db: D1Database,
  opts: {
    email?: EmailSenderBinding;
    fetchImpl?: typeof fetch;
    origin?: string;
    now?: number;
  } = {},
): Promise<SpoofDispatchResult> {
  const now = opts.now ?? Date.now();
  const origin = (opts.origin ?? DEFAULT_ORIGIN).replace(/\/+$/, "");
  await ensureSpoofSchema(db);
  const pending = (
    await db
      .prepare(
        `SELECT ${ALERT_COLUMNS} FROM spoof_alerts WHERE notified_at IS NULL
         ORDER BY detected_at ASC, id ASC LIMIT 20`,
      )
      .all<RawSpoofAlertRow>()
  ).results.map(rowToAlert);
  const result = { alertsProcessed: pending.length, emailsSent: 0, webhooksSent: 0, failures: 0 };
  if (pending.length === 0) return result;

  const subs = await db
    .prepare(
      `SELECT s.id, s.channel, s.target, s.bot_filter, s.status, s.unsubscribe_token, s.signing_secret,
              s.failure_count
       FROM change_subscriptions s
       JOIN subscription_topics t ON t.subscription_id = s.id
       WHERE s.status = 'active' AND (',' || t.topics || ',') LIKE '%,${SPOOF_TOPIC},%'
       ORDER BY s.created_at ASC LIMIT ?`,
    )
    .bind(MAX_ACTIVE_SUBSCRIPTIONS)
    .all<SpoofSubscriptionRow>();

  const fetchFn = opts.fetchImpl ?? fetch;
  let throttled = false;
  // Alerts with at least one eligible subscriber not yet reached stay pending for a retry.
  const incomplete = new Set<string>();
  for (const sub of subs.results ?? []) {
    const slugs = sub.bot_filter ? sub.bot_filter.split(",").filter(Boolean) : null;
    const matching = pending.filter((a) => !slugs || slugs.includes(a.familySlug));
    if (matching.length === 0) continue;
    const already = await db
      .prepare(
        `SELECT change_id FROM change_deliveries WHERE subscription_id = ? AND status = 'sent'
         AND change_id IN (${matching.map(() => "?").join(", ")})`,
      )
      .bind(sub.id, ...matching.map((a) => a.id))
      .all<{ change_id: string }>();
    const sentIds = new Set((already.results ?? []).map((r) => r.change_id));
    const relevant = matching.filter((a) => !sentIds.has(a.id));
    if (relevant.length === 0) continue;
    const unsubUrl = `${origin}/changes/unsubscribe/${sub.unsubscribe_token}`;
    let delivered = false;
    let errorNote: string | null = null;

    if (sub.channel === "email") {
      if (!opts.email) {
        for (const a of relevant) incomplete.add(a.id);
        continue;
      }
      if (result.emailsSent >= MAX_EMAILS_PER_RUN) {
        throttled = true;
        continue;
      }
      const lines = relevant.map((a) => `• ${a.summary}\n  ${origin}/spoofing#${a.id}`);
      const htmlItems = relevant
        .map(
          (a) =>
            `<li><a href="${escapeHtml(`${origin}/spoofing#${a.id}`)}">${escapeHtml(a.botName)}</a>: ${escapeHtml(a.summary)}</li>`,
        )
        .join("");
      try {
        await opts.email.send({
          from: ALERT_FROM_ADDRESS,
          to: sub.target,
          subject:
            relevant.length === 1
              ? `[ua-tracer] ${relevant[0].botName} spoofed from ${netLabel(relevant[0])}`
              : `[ua-tracer] ${relevant.length} bot spoofing alerts`,
          text: [
            "ua-tracer detected bot spoofing:",
            "",
            ...lines,
            "",
            `Unsubscribe (one click): ${unsubUrl}`,
          ].join("\n"),
          html: `<div style="font-family:system-ui,sans-serif;max-width:600px;line-height:1.5"><h2>Bot spoofing alerts</h2><ul>${htmlItems}</ul><p style="font-size:12px;color:#666"><a href="${escapeHtml(unsubUrl)}">Unsubscribe in one click</a>.</p></div>`,
          headers: {
            "List-Unsubscribe": `<${unsubUrl}>`,
            "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
          },
        });
        delivered = true;
        result.emailsSent += 1;
      } catch (err) {
        errorNote = String((err as Error)?.message ?? "email send failed").slice(0, 120);
      }
    } else if (sub.channel === "webhook") {
      if (result.webhooksSent >= MAX_WEBHOOKS_PER_RUN) {
        throttled = true;
        continue;
      }
      const safeUrl = validateWebhookUrl(sub.target);
      if (!safeUrl || !sub.signing_secret) {
        errorNote = "invalid webhook configuration";
      } else {
        const body = JSON.stringify(buildSpoofWebhookPayload(relevant, origin, unsubUrl, now));
        const tsSec = Math.floor(now / 1000);
        const signature = await signWebhookPayload(sub.signing_secret, tsSec, body);
        try {
          const res = await fetchFn(safeUrl, {
            method: "POST",
            redirect: "error",
            signal: AbortSignal.timeout(5000),
            headers: {
              "content-type": "application/json",
              "user-agent": "ua-tracer-alerts/1.0 (+https://uatracer.com/spoofing)",
              "x-uatracer-event": "spoofing.alerts",
              "x-uatracer-timestamp": String(tsSec),
              "x-uatracer-signature": signature,
            },
            body,
          });
          delivered = res.ok;
          if (!res.ok) errorNote = `HTTP ${res.status}`;
          await res.body?.cancel();
          if (delivered) result.webhooksSent += 1;
        } catch {
          errorNote = "request error";
        }
      }
    }

    for (const a of relevant) {
      await db
        .prepare(
          `INSERT INTO change_deliveries (change_id, subscription_id, sent_at, status, error)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(change_id, subscription_id)
           DO UPDATE SET sent_at = excluded.sent_at, status = excluded.status, error = excluded.error`,
        )
        .bind(a.id, sub.id, now, delivered ? "sent" : "failed", errorNote)
        .run();
    }
    if (delivered) {
      await db
        .prepare(
          "UPDATE change_subscriptions SET last_notified_at = ?, failure_count = 0, last_error = NULL WHERE id = ?",
        )
        .bind(now, sub.id)
        .run();
    } else {
      for (const a of relevant) incomplete.add(a.id);
      result.failures += 1;
      const failures = Number(sub.failure_count ?? 0) + 1;
      const status =
        sub.channel === "webhook" && failures >= MAX_WEBHOOK_FAILURES ? "disabled" : sub.status;
      await db
        .prepare(
          "UPDATE change_subscriptions SET failure_count = ?, status = ?, last_error = ? WHERE id = ?",
        )
        .bind(failures, status, errorNote, sub.id)
        .run();
    }
  }

  if (!throttled) {
    for (const a of pending) {
      // Retry failed deliveries on later runs (successful ones are skipped through
      // change_deliveries), but give up once the alert is a day old.
      if (incomplete.has(a.id) && now - a.detectedAt < SPOOF_DELIVERY_RETRY_MS) continue;
      await db
        .prepare("UPDATE spoof_alerts SET notified_at = ? WHERE id = ? AND notified_at IS NULL")
        .bind(now, a.id)
        .run();
    }
  }
  return result;
}

/** Hourly cron step: detect, then deliver. Never throws, so it cannot fail the repair pass. */
export async function runSpoofAlerts(
  db: D1Database,
  opts: {
    email?: EmailSenderBinding;
    fetchImpl?: typeof fetch;
    now?: number;
    log?: (l: string) => void;
  } = {},
): Promise<{ detected: number; delivered: number }> {
  try {
    const { inserted } = await detectSpoofAlerts(db, { now: opts.now });
    const sent = await dispatchSpoofAlerts(db, opts);
    return { detected: inserted, delivered: sent.emailsSent + sent.webhooksSent };
  } catch (err) {
    (opts.log ?? console.log)(`[cron] spoofing alerts failed: ${String(err).slice(0, 200)}`);
    return { detected: 0, delivered: 0 };
  }
}
