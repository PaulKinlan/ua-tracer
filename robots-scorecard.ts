// robots.txt compliance scorecard: for each bot that ua-tracer classifies by name, how often it
// fetched the `/r-disallowed/` trap that robots.txt forbids, and how often it asked for robots.txt.
//
// The scorecard reads only bot-named traces (through `idx_traces_bot_ts`) and robots.txt probe rows
// (through `idx_probes_path_ts`), and is stored as one `stats_snapshots` row refreshed at most once
// per `ROBOTS_SCORECARD_MAX_AGE_MS`, so a page view costs one row read.

import { readThroughSnapshot } from "./snapshots.ts";
import { type AgentCategory, classifyAgentFamily } from "./storage.ts";
import { escapeHtml, fmtTs, pageShell, type BuildInfo } from "./views.ts";

export const ROBOTS_WINDOW_DAYS = 30;
/** robots.txt probe rows expire after 7 days, so that count covers 7 days. */
export const ROBOTS_TXT_WINDOW_DAYS = 7;
/** A grade needs at least this many traces where the bot followed something past the HTML. */
export const ROBOTS_MIN_ELIGIBLE = 3;
export const ROBOTS_SCORECARD_MAX_AGE_MS = 60 * 60 * 1000;
const ROBOTS_ROW_LIMIT = 50_000;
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
  "facebookexternalhit",
  "Slackbot",
  "CCBot",
  "Bytespider",
];

export type RobotsGrade = "respects" | "violates" | "insufficient-data";

export interface RobotsScorecardRow {
  familySlug: string;
  label: string;
  category: AgentCategory;
  /** Traces whose IP matched the operator's ranges, or that cannot be checked (no ranges). */
  traces: number;
  verifiedTraces: number;
  /** Of `traces`, those that fetched anything past the HTML, so could have reached the trap. */
  eligibleTraces: number;
  trapTraces: number;
  /** eligible traces that fetched the trap, as a percentage. */
  trapRatePct: number;
  /** Traces whose IP did NOT match the claimed bot's ranges (spoofed UA). Not graded. */
  spoofedTraces: number;
  spoofedTrapTraces: number;
  /** robots.txt requests whose User-Agent names this bot, last `ROBOTS_TXT_WINDOW_DAYS` days. */
  robotsTxtFetches: number;
  grade: RobotsGrade;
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

interface ScorecardTraceRow {
  id: string;
  ts: number;
  ua: string;
  bot_name: string | null;
  verified_status: string | null;
  asset_count: number;
  kinds_json: string;
  anomaly_flags_json: string | null;
}

function parseList(raw: string | null | undefined): string[] {
  if (!raw) return [];
  try {
    const v = JSON.parse(raw);
    return Array.isArray(v) ? v.map(String) : [];
  } catch {
    return [];
  }
}

function fetchedTrap(row: ScorecardTraceRow): boolean {
  return (
    parseList(row.kinds_json).includes("robots-disallowed") ||
    parseList(row.anomaly_flags_json).includes("robots-disallowed-fetched")
  );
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
    // Best-effort: the query below still works without the index, only slower.
  }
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
  const [traceRes, robotsRes] = await Promise.all([
    db
      .prepare(
        `SELECT id, ts, ua, bot_name, verified_status, asset_count, kinds_json, anomaly_flags_json
         FROM traces
         WHERE bot_name IN (${placeholders}) AND ts >= ? AND ts <= ?
         ORDER BY ts DESC
         LIMIT ${ROBOTS_ROW_LIMIT}`,
      )
      .bind(...SCORECARD_BOT_NAMES, since, now)
      .all<ScorecardTraceRow>(),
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
  const rowFor = (ua: string, botName: string | null): RobotsScorecardRow | null => {
    const family = classifyAgentFamily(ua, botName);
    if (family.category === "browser" || family.slug === "other") return null;
    let row = rows.get(family.slug);
    if (!row) {
      row = {
        familySlug: family.slug,
        label: family.slug === "other-bots" && botName ? botName : family.label,
        category: family.category,
        traces: 0,
        verifiedTraces: 0,
        eligibleTraces: 0,
        trapTraces: 0,
        trapRatePct: 0,
        spoofedTraces: 0,
        spoofedTrapTraces: 0,
        robotsTxtFetches: 0,
        grade: "insufficient-data",
        lastTrapAt: null,
        sampleTrapTraceIds: [],
      };
      rows.set(family.slug, row);
    }
    return row;
  };

  for (const t of traceRes.results ?? []) {
    const row = rowFor(t.ua, t.bot_name);
    if (!row) continue;
    const trap = fetchedTrap(t);
    if (t.verified_status === "unverified") {
      row.spoofedTraces += 1;
      if (trap) row.spoofedTrapTraces += 1;
      continue;
    }
    row.traces += 1;
    if (t.verified_status === "verified") row.verifiedTraces += 1;
    if (Number(t.asset_count) > 0 || trap) row.eligibleTraces += 1;
    if (trap) {
      row.trapTraces += 1;
      const ts = Number(t.ts);
      if (row.lastTrapAt === null || ts > row.lastTrapAt) row.lastTrapAt = ts;
      if (row.sampleTrapTraceIds.length < 5) row.sampleTrapTraceIds.push(t.id);
    }
  }

  for (const p of robotsRes.results ?? []) {
    const family = classifyAgentFamily(p.ua ?? "", null);
    const row = rows.get(family.slug);
    if (row) row.robotsTxtFetches += Number(p.c);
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
  <td><a href="/agent/${encodeURIComponent(r.familySlug)}">${escapeHtml(r.label)}</a></td>
  <td>${gradeBadge(r.grade)}</td>
  <td class="num">${r.trapTraces} / ${r.eligibleTraces}${r.eligibleTraces > 0 ? ` <span class="muted">(${r.trapRatePct}%)</span>` : ""}</td>
  <td class="num">${r.traces} <span class="muted">(${r.verifiedTraces} IP-verified)</span></td>
  <td class="num">${r.robotsTxtFetches}</td>
  <td class="num">${r.spoofedTrapTraces} / ${r.spoofedTraces}</td>
  <td>${r.lastTrapAt ? `${fmtTs(r.lastTrapAt)}<br>${samples}` : '<span class="muted">never</span>'}</td>
</tr>`;
    })
    .join("\n");
  const table =
    card.rows.length > 0
      ? `<div class="table-wrap"><table>
<thead><tr><th>Bot</th><th>Verdict</th><th>Trap fetches / eligible traces</th><th>Traces</th><th>robots.txt requests (${card.robotsTxtWindowDays}d)</th><th>Spoofed UA: trap / traces</th><th>Last trap fetch</th></tr></thead>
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
  toward the verdict. Traces from IPs that claim a bot's name but don't match its ranges are listed as spoofed and don't count against the real bot.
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
