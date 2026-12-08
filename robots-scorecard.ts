// robots.txt compliance scorecard: for each bot that ua-tracer classifies by name, how often it
// fetched the `/r-disallowed/` trap that robots.txt forbids, and how often it asked for robots.txt.
//
// The scorecard reads only bot-named traces (through `idx_traces_bot_ts`) and robots.txt probe rows
// (through `idx_probes_path_ts`), and is stored as one `stats_snapshots` row refreshed at most once
// per `ROBOTS_SCORECARD_MAX_AGE_MS`, so a page view costs one row read.

import { botPublishesRanges } from "./bot-verification.ts";
import { RDNS_BOTS } from "./rdns.ts";
import { readThroughSnapshot } from "./snapshots.ts";
import { type AgentCategory, classifyAgentFamily, KNOWN_AGENT_FAMILIES } from "./storage.ts";
import { type BuildInfo, escapeHtml, fmtTs, pageShell } from "./views.ts";

export const ROBOTS_WINDOW_DAYS = 30;
/** robots.txt probe rows expire after 7 days, so that count covers 7 days. */
export const ROBOTS_TXT_WINDOW_DAYS = 7;
/** A grade needs at least this many traces where the bot followed something past the HTML. */
export const ROBOTS_MIN_ELIGIBLE = 3;
export const ROBOTS_SCORECARD_MAX_AGE_MS = 60 * 60 * 1000;
/** Recent trap traces fetched for sample links (at most 5 kept per bot). */
const SAMPLE_TRAP_LIMIT = 200;
const DAY_MS = 24 * 60 * 60 * 1000;

/** Every `bot_name` the verifier assigns (bot-verification.ts), so the query can use the index. */
export const SCORECARD_BOT_NAMES: readonly string[] = [
  "Googlebot",
  "GPTBot",
  "OAI-SearchBot",
  "ChatGPT-User",
  "Bingbot",
  "ClaudeBot",
  "Applebot",
  "PerplexityBot",
  "Perplexity-User",
  "MistralAI-User",
  "DuckDuckBot",
  "DuckAssistBot",
  "AhrefsBot",
  "SeznamBot",
  "facebookexternalhit",
  "Slackbot",
  "CCBot",
  "Bytespider",
  // Verified by forward-confirmed reverse DNS (rdns.ts).
  ...RDNS_BOTS.map((b) => b.name),
];

export type RobotsGrade = "respects" | "violates" | "insufficient-data";

export interface RobotsScorecardRow {
  familySlug: string;
  label: string;
  category: AgentCategory;
  /** Traces whose IP matched the operator's ranges, or of a bot that publishes no ranges. */
  traces: number;
  verifiedTraces: number;
  /** Of `traces`, those that fetched anything past the HTML, so could have reached the trap. */
  eligibleTraces: number;
  trapTraces: number;
  /** eligible traces that fetched the trap, as a percentage. */
  trapRatePct: number;
  /** Traces of a bot that publishes ranges whose IP could not be checked. Not graded. */
  uncheckedTraces: number;
  /** Traces whose IP did NOT match the claimed bot's ranges (spoofed UA). Not graded. */
  spoofedTraces: number;
  spoofedTrapTraces: number;
  /** robots.txt requests whose User-Agent names this bot, last `ROBOTS_TXT_WINDOW_DAYS` days. */
  robotsTxtFetches: number;
  grade: RobotsGrade;
  /** When the trap was last requested, from the hits of the sampled trap traces. */
  lastTrapAt: number | null;
  sampleTrapTraceIds: string[];
}

export interface RobotsScorecard {
  generatedAt: string;
  windowDays: number;
  robotsTxtWindowDays: number;
  minEligible: number;
  rows: RobotsScorecardRow[];
}

const PROBES_PATH_INDEX_SQL =
  "CREATE INDEX IF NOT EXISTS idx_probes_path_ts ON probes (path, ts DESC)";
let probesIndexEnsured = false;

/** The robots.txt count needs `idx_probes_path_ts` (migration 0005); create it if missing. */
async function ensureProbesPathIndex(db: D1Database): Promise<void> {
  if (probesIndexEnsured) return;
  try {
    await db.prepare(PROBES_PATH_INDEX_SQL).run();
    probesIndexEnsured = true;
  } catch {
    // Best-effort: the query still works without the index, only slower.
  }
}

/** UA substrings that identify each scorecard bot in a robots.txt request (as bot-verification.ts matches them). */
const BOT_UA_TOKENS: Record<string, readonly string[]> = {
  ClaudeBot: ["claudebot", "claude-user", "claude-searchbot"],
  ...Object.fromEntries(RDNS_BOTS.map((b) => [b.name, b.uaMatches.map((m) => m.toLowerCase())])),
};

/** The scorecard bot a User-Agent names, or null. Longer names win (Perplexity-User vs PerplexityBot). */
export function scorecardBotForUa(ua: string): string | null {
  const lower = (ua || "").toLowerCase();
  let best: string | null = null;
  let bestLen = 0;
  for (const name of SCORECARD_BOT_NAMES) {
    for (const tok of BOT_UA_TOKENS[name] ?? [name.toLowerCase()]) {
      if (tok.length > bestLen && lower.includes(tok)) {
        best = name;
        bestLen = tok.length;
      }
    }
  }
  return best;
}

/**
 * Whether a trace's verdict can count toward the bot's grade: its IP matched the published ranges,
 * or the bot publishes no ranges at all. "unverifiable" for a bot that DOES publish ranges means the
 * check could not run (no trusted IP, feed down, IPv6 not covered), so it is left out.
 */
function isGradeable(botName: string, status: string | null): boolean {
  if (status === "verified") return true;
  // Reverse-DNS bots are "unverifiable" only until the hourly check runs, so wait for it.
  if (RDNS_BOTS.some((b) => b.name === botName)) return false;
  return status === "unverifiable" && !botPublishesRanges(botName);
}

const TRAP_SQL = `(kinds_json LIKE '%"robots-disallowed"%' OR anomaly_flags_json LIKE '%"robots-disallowed-fetched"%')`;

interface AggregateRow {
  bot_name: string;
  verified_status: string | null;
  traces: number;
  eligible: number;
  trap: number;
}

export async function computeRobotsScorecard(
  db: D1Database,
  opts: { now?: number } = {},
): Promise<RobotsScorecard> {
  const now = opts.now ?? Date.now();
  const since = now - ROBOTS_WINDOW_DAYS * DAY_MS;
  const robotsSince = now - ROBOTS_TXT_WINDOW_DAYS * DAY_MS;
  const placeholders = SCORECARD_BOT_NAMES.map(() => "?").join(", ");

  await ensureProbesPathIndex(db);
  // Counts are aggregated over the whole window in SQL, so no trace is dropped from a verdict.
  // Only the sample trap traces are limited.
  const [aggRes, trapRes, robotsRes] = await Promise.all([
    db
      .prepare(
        `SELECT bot_name, verified_status, COUNT(*) AS traces,
           SUM(CASE WHEN asset_count > 0 OR ${TRAP_SQL} THEN 1 ELSE 0 END) AS eligible,
           SUM(CASE WHEN ${TRAP_SQL} THEN 1 ELSE 0 END) AS trap
         FROM traces
         WHERE bot_name IN (${placeholders}) AND ts >= ? AND ts <= ?
         GROUP BY bot_name, verified_status`,
      )
      .bind(...SCORECARD_BOT_NAMES, since, now)
      .all<AggregateRow>(),
    db
      .prepare(
        `SELECT id, bot_name, verified_status FROM traces
         WHERE bot_name IN (${placeholders}) AND ts >= ? AND ts <= ? AND ${TRAP_SQL}
         ORDER BY ts DESC
         LIMIT ${SAMPLE_TRAP_LIMIT}`,
      )
      .bind(...SCORECARD_BOT_NAMES, since, now)
      .all<{ id: string; bot_name: string; verified_status: string | null }>(),
    db
      .prepare(
        `SELECT ua, COUNT(*) AS c FROM probes
         WHERE path = '/robots.txt' AND ts >= ? AND ts <= ?
         GROUP BY ua`,
      )
      .bind(robotsSince, now)
      .all<{ ua: string; c: number }>(),
  ]);

  const rows = new Map<string, RobotsScorecardRow>();
  const rowFor = (botName: string): RobotsScorecardRow => {
    const family = classifyAgentFamily("", botName);
    // Bots without their own family (e.g. reverse-DNS bots) fall into a
    // generic bucket: give each its own row keyed by name instead.
    const generic = family.slug === "other" || family.slug === "other-bots";
    const slug = generic
      ? botName
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, "-")
          .replace(/^-|-$/g, "")
      : family.slug;
    let row = rows.get(slug);
    if (!row) {
      row = {
        familySlug: slug,
        label: generic ? botName : family.label,
        category: family.category,
        traces: 0,
        verifiedTraces: 0,
        eligibleTraces: 0,
        trapTraces: 0,
        trapRatePct: 0,
        uncheckedTraces: 0,
        spoofedTraces: 0,
        spoofedTrapTraces: 0,
        robotsTxtFetches: 0,
        grade: "insufficient-data",
        lastTrapAt: null,
        sampleTrapTraceIds: [],
      };
      rows.set(slug, row);
    }
    return row;
  };

  for (const a of aggRes.results ?? []) {
    const row = rowFor(a.bot_name);
    const traces = Number(a.traces);
    if (a.verified_status === "unverified") {
      row.spoofedTraces += traces;
      row.spoofedTrapTraces += Number(a.trap);
    } else if (isGradeable(a.bot_name, a.verified_status)) {
      row.traces += traces;
      if (a.verified_status === "verified") row.verifiedTraces += traces;
      row.eligibleTraces += Number(a.eligible);
      row.trapTraces += Number(a.trap);
    } else {
      row.uncheckedTraces += traces;
    }
  }

  const sampleOwner = new Map<string, RobotsScorecardRow>();
  for (const t of trapRes.results ?? []) {
    if (!isGradeable(t.bot_name, t.verified_status)) continue;
    const row = rowFor(t.bot_name);
    if (row.sampleTrapTraceIds.length >= 5) continue;
    row.sampleTrapTraceIds.push(t.id);
    sampleOwner.set(t.id, row);
  }
  // "Last trap fetch" is when the trap itself was requested, which can be well after the trace began.
  if (sampleOwner.size > 0) {
    const ids = [...sampleOwner.keys()];
    const hitRes = await db
      .prepare(
        `SELECT trace_id, MAX(ts) AS ts FROM hits
         WHERE trace_id IN (${ids.map(() => "?").join(", ")}) AND kind = 'robots-disallowed'
         GROUP BY trace_id`,
      )
      .bind(...ids)
      .all<{ trace_id: string; ts: number }>();
    for (const h of hitRes.results ?? []) {
      const row = sampleOwner.get(h.trace_id);
      const ts = Number(h.ts);
      if (row && (row.lastTrapAt === null || ts > row.lastTrapAt)) row.lastTrapAt = ts;
    }
  }

  for (const p of robotsRes.results ?? []) {
    const bot = scorecardBotForUa(p.ua ?? "");
    if (bot) rowFor(bot).robotsTxtFetches += Number(p.c);
  }

  for (const row of rows.values()) {
    row.trapRatePct =
      row.eligibleTraces > 0 ? Math.round((row.trapTraces / row.eligibleTraces) * 1000) / 10 : 0;
    row.grade =
      row.trapTraces > 0
        ? "violates"
        : row.eligibleTraces >= ROBOTS_MIN_ELIGIBLE
          ? "respects"
          : "insufficient-data";
  }

  const gradeOrder: Record<RobotsGrade, number> = {
    violates: 0,
    respects: 1,
    "insufficient-data": 2,
  };
  const sorted = [...rows.values()].sort(
    (a, b) =>
      gradeOrder[a.grade] - gradeOrder[b.grade] ||
      b.trapRatePct - a.trapRatePct ||
      b.traces - a.traces ||
      a.label.localeCompare(b.label),
  );

  return {
    generatedAt: new Date(now).toISOString(),
    windowDays: ROBOTS_WINDOW_DAYS,
    robotsTxtWindowDays: ROBOTS_TXT_WINDOW_DAYS,
    minEligible: ROBOTS_MIN_ELIGIBLE,
    rows: sorted,
  };
}

/** The scorecard from its `stats_snapshots` row, recomputed at most hourly. */
export function robotsScorecard(
  db: D1Database,
  opts: { now?: number } = {},
): Promise<RobotsScorecard> {
  return readThroughSnapshot(db, "robots-scorecard", () => computeRobotsScorecard(db, opts), {
    now: opts.now,
    maxAgeMs: ROBOTS_SCORECARD_MAX_AGE_MS,
  });
}

function gradeBadge(grade: RobotsGrade): string {
  if (grade === "violates") return '<span class="badge unverified">Fetched the trap</span>';
  if (grade === "respects") return '<span class="badge verified">Respects robots.txt</span>';
  return '<span class="badge unverifiable">Not enough data</span>';
}

export function robotsScorecardHtml(card: RobotsScorecard, build?: BuildInfo): string {
  const rowsHtml = card.rows
    .map((r) => {
      const samples = r.sampleTrapTraceIds
        .map(
          (id) =>
            `<a href="/trace/${encodeURIComponent(id)}"><code>${escapeHtml(id.slice(0, 8))}</code></a>`,
        )
        .join(" ");
      return `<tr>
  <td>${
    KNOWN_AGENT_FAMILIES.some((f) => f.slug === r.familySlug)
      ? `<a href="/agent/${encodeURIComponent(r.familySlug)}">${escapeHtml(r.label)}</a>`
      : escapeHtml(r.label)
  }</td>
  <td>${gradeBadge(r.grade)}</td>
  <td class="num">${r.trapTraces} / ${r.eligibleTraces}${r.eligibleTraces > 0 ? ` <span class="muted">(${r.trapRatePct}%)</span>` : ""}</td>
  <td class="num">${r.traces} <span class="muted">(${r.verifiedTraces} IP-verified)</span></td>
  <td class="num">${r.robotsTxtFetches}</td>
  <td class="num">${r.spoofedTrapTraces} / ${r.spoofedTraces}${r.uncheckedTraces > 0 ? `<br><span class="muted">${r.uncheckedTraces} unchecked</span>` : ""}</td>
  <td>${
    r.sampleTrapTraceIds.length > 0
      ? `${r.lastTrapAt ? `${fmtTs(r.lastTrapAt)}<br>` : ""}${samples}`
      : '<span class="muted">never</span>'
  }</td>
</tr>`;
    })
    .join("\n");
  const table =
    card.rows.length > 0
      ? `<div class="table-wrap"><table>
<thead><tr><th>Bot</th><th>Verdict</th><th>Trap fetches / eligible traces</th><th>Traces</th><th>robots.txt requests (${card.robotsTxtWindowDays}d)</th><th>Spoofed UA: trap / traces</th><th>Last trap request</th></tr></thead>
<tbody>
${rowsHtml}
</tbody></table></div>`
      : '<div class="explainer"><p style="margin:0">No named bot has loaded a trace in this window yet.</p></div>';
  const body = `
<section class="explainer">
  <h2 style="margin-top:0">robots.txt compliance scorecard</h2>
  <p>Every trace page links to a hidden image under <code>/r-disallowed/</code>, a path that
  <a href="/robots.txt"><code>/robots.txt</code></a> disallows for every user agent. A bot that fetches it
  ignored robots.txt. This table covers the last ${card.windowDays} days.</p>
  <p style="margin-bottom:0">Only traces whose IP matched the operator's published ranges, or bots that publish none, count
  toward the verdict. Traces whose IP couldn't be checked against a bot's published ranges are shown as unchecked and also left out. Traces from IPs that claim a bot's name but don't match its ranges are listed as spoofed and don't count against the real bot.
  A bot needs ${card.minEligible} traces that fetched something past the HTML before it gets a "respects" verdict.
  Also available as <a href="/api/robots-scorecard">JSON</a>.</p>
</section>
${table}
<p class="muted" style="font-size:0.86em">Computed ${escapeHtml(card.generatedAt)}; refreshed at most hourly.</p>`;
  return pageShell(
    "robots.txt compliance scorecard · ua-tracer",
    body,
    "/robots-scorecard",
    "",
    build,
  );
}
