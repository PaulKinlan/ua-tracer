// "Can I use" for bots: a feature-by-bot support table (JS execution, ES modules, Wasm, client
// hints, Web Bot Auth, robots.txt and more) built from verified traffic only, so a spoofed UA can't
// change a cell. One `stats_snapshots` row refreshed at most hourly; pages are edge-cached.

import { SCORECARD_BOT_NAMES } from "./robots-scorecard.ts";
import { readThroughSnapshot } from "./snapshots.ts";
import { classifyAgentFamily, KNOWN_AGENT_FAMILIES, type WebBotAuthInfo } from "./storage.ts";
import { type BuildInfo, escapeHtml, pageShell } from "./views.ts";

export const CAPABILITY_WINDOW_DAYS = 30;
/** Fewer verified traces than this and a cell shows "unknown". */
export const CAPABILITY_MIN_SAMPLES = 3;
/** At or above this share a cell is "yes"; above 0 and below it, "partial". */
export const CAPABILITY_YES_PCT = 50;
export const CAPABILITY_MAX_AGE_MS = 60 * 60 * 1000;
/** Most recent verified traces sampled per bot (and for Web Bot Auth traffic). */
export const CAPABILITY_PER_BOT_LIMIT = 2_000;
const DAY_MS = 24 * 60 * 60 * 1000;

export type SupportLevel = "yes" | "partial" | "no" | "unknown";

interface FeatureSample {
  kinds: Set<string>;
  headers: Record<string, string>;
  wba: WebBotAuthInfo | null;
}

export interface CapabilityFeature {
  key: string;
  group: "Fetching" | "Execution" | "Identity" | "Politeness";
  label: string;
  description: string;
  /** For "Politeness" features, a trace counts as supporting when the test returns false. */
  test: (s: FeatureSample) => boolean;
  inverted?: boolean;
}

const has = (k: string) => (s: FeatureSample) => s.kinds.has(k);

export const CAPABILITY_FEATURES: readonly CapabilityFeature[] = [
  {
    key: "css",
    group: "Fetching",
    label: "CSS",
    description: "Fetches linked stylesheets",
    test: has("css"),
  },
  {
    key: "css-bg",
    group: "Fetching",
    label: "CSS images",
    description: "Fetches background images referenced from CSS",
    test: has("css-bg"),
  },
  {
    key: "font",
    group: "Fetching",
    label: "Web fonts",
    description: "Fetches @font-face fonts",
    test: has("css-font"),
  },
  {
    key: "avif",
    group: "Fetching",
    label: "AVIF via <picture>",
    description: "Picks the AVIF source of a <picture>",
    test: has("pic-avif"),
  },
  {
    key: "redirect",
    group: "Fetching",
    label: "Follows 302",
    description: "Follows a redirected subresource",
    test: has("redirect-target"),
  },
  {
    key: "js-dl",
    group: "Fetching",
    label: "Downloads JS",
    description: "Fetches the classic script file",
    test: has("js"),
  },
  {
    key: "js-ran",
    group: "Execution",
    label: "Runs JS",
    description: "Executes a classic script",
    test: has("js-ran"),
  },
  {
    key: "module-ran",
    group: "Execution",
    label: "ES modules",
    description: "Executes a type=module script",
    test: has("module-ran"),
  },
  {
    key: "fetch-ran",
    group: "Execution",
    label: "fetch()",
    description: "Calls fetch() from script",
    test: has("fetch-ran"),
  },
  {
    key: "wasm-ran",
    group: "Execution",
    label: "WebAssembly",
    description: "Compiles and runs a Wasm module",
    test: has("wasm-ran"),
  },
  {
    key: "worker-ran",
    group: "Execution",
    label: "Web Workers",
    description: "Starts a dedicated worker",
    test: has("worker-ran"),
  },
  {
    key: "ws",
    group: "Execution",
    label: "WebSocket",
    description: "Opens a WebSocket",
    test: has("ws"),
  },
  {
    key: "webmcp",
    group: "Execution",
    label: "WebMCP",
    description: "Touches the WebMCP API probe",
    test: has("webmcp-api"),
  },
  {
    key: "client-hints",
    group: "Identity",
    label: "UA client hints",
    description: "Sends Sec-CH-UA on the page request",
    test: (s) => typeof s.headers["sec-ch-ua"] === "string" && s.headers["sec-ch-ua"].length > 0,
  },
  {
    key: "web-bot-auth",
    group: "Identity",
    label: "Web Bot Auth",
    description: "Signs requests with a verifiable RFC 9421 Web Bot Auth signature",
    test: (s) => s.wba?.verified === true,
  },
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
}

export interface CapabilityBotColumn {
  familySlug: string;
  label: string;
  samples: number;
}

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
}

function parseJson<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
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

export async function computeCapabilityMatrix(
  db: D1Database,
  opts: { now?: number } = {},
): Promise<CapabilityMatrix> {
  const now = opts.now ?? Date.now();
  const since = now - CAPABILITY_WINDOW_DAYS * DAY_MS;
  const cols = `id, ua, bot_name, verified_status, js_ran, kinds_json, headers_json, web_bot_auth_json`;
  // One bounded query per bot, so a busy crawler can't push a quieter one out of the sample.
  const results = await db.batch<RawCapabilityRow>([
    ...SCORECARD_BOT_NAMES.map((name) =>
      db
        .prepare(
          `SELECT ${cols} FROM traces WHERE bot_name = ? AND verified_status = 'verified' AND ts >= ? AND ts <= ?
           ORDER BY ts DESC LIMIT ${CAPABILITY_PER_BOT_LIMIT}`,
        )
        .bind(name, since, now),
    ),
    db
      .prepare(
        `SELECT ${cols} FROM traces WHERE web_bot_auth_json IS NOT NULL
           AND json_extract(web_bot_auth_json, '$.verified') = 1 AND ts >= ? AND ts <= ?
         ORDER BY ts DESC LIMIT ${CAPABILITY_PER_BOT_LIMIT}`,
      )
      .bind(since, now),
  ]);

  const seen = new Set<string>();
  const byFamily = new Map<string, { label: string; samples: FeatureSample[] }>();
  for (const r of results.flatMap((res) => res.results ?? [])) {
    if (seen.has(r.id)) continue;
    seen.add(r.id);
    const wbaInfo = parseJson<WebBotAuthInfo | null>(r.web_bot_auth_json, null);
    let column: { slug: string; label: string };
    if (r.verified_status === "verified") {
      // IP-verified: the bot identity is trusted, so use its named family.
      const family = classifyAgentFamily(r.ua, r.bot_name);
      if (family.category === "browser") continue;
      if (family.slug === "other" || family.slug === "other-bots") {
        // No registered family (e.g. reverse-DNS bots): one column per verified bot name.
        if (!r.bot_name) continue;
        column = { slug: `bot:${r.bot_name.toLowerCase()}`, label: r.bot_name };
      } else {
        column = { slug: family.slug, label: family.label };
      }
    } else if (wbaInfo?.verified === true) {
      // Signature-only: trust the signer, not the claimed UA.
      const signer = signerColumn(wbaInfo.agent);
      if (!signer) continue;
      column = signer;
    } else {
      continue;
    }
    const kinds = new Set(parseJson<string[]>(r.kinds_json, []));
    if (Number(r.js_ran) === 1) kinds.add("js-ran");
    const rawHeaders = parseJson<Record<string, string>>(r.headers_json, {});
    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(rawHeaders)) headers[k.toLowerCase()] = String(v);
    let entry = byFamily.get(column.slug);
    if (!entry) {
      entry = { label: column.label, samples: [] };
      byFamily.set(column.slug, entry);
    }
    entry.samples.push({ kinds, headers, wba: wbaInfo });
  }

  const order = new Map(KNOWN_AGENT_FAMILIES.map((f, i) => [f.slug, i]));
  const bots = [...byFamily.entries()]
    .map(([slug, e]) => ({ familySlug: slug, label: e.label, samples: e.samples.length }))
    .sort(
      (a, b) =>
        (order.get(a.familySlug) ?? 999) - (order.get(b.familySlug) ?? 999) ||
        a.label.localeCompare(b.label),
    );

  const features = CAPABILITY_FEATURES.map((f) => {
    const cells: Record<string, CapabilityCell> = {};
    for (const bot of bots) {
      const samples = byFamily.get(bot.familySlug)?.samples ?? [];
      let count = 0;
      for (const s of samples) if (f.test(s)) count += 1;
      cells[bot.familySlug] = supportLevel(count, samples.length, f.inverted);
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

/** The matrix from its `stats_snapshots` row, recomputed at most hourly. */
export function capabilityMatrix(
  db: D1Database,
  opts: { now?: number } = {},
): Promise<CapabilityMatrix> {
  return readThroughSnapshot(db, "capability-matrix", () => computeCapabilityMatrix(db, opts), {
    now: opts.now,
    maxAgeMs: CAPABILITY_MAX_AGE_MS,
  });
}

const LEVEL_TEXT: Record<SupportLevel, string> = {
  yes: "Yes",
  partial: "Partial",
  no: "No",
  unknown: "?",
};

const CIU_STYLE = `
.ciu { font-size: 0.86em; }
.ciu th.bot { writing-mode: vertical-rl; transform: rotate(180deg); white-space: nowrap; font-weight: 600; padding: 6px 2px; }
.ciu td.cell { text-align: center; min-width: 3.2em; }
.ciu .yes { background: #cfeccf; color: #14532d; }
.ciu .partial { background: #f5e6c8; color: #663c00; }
.ciu .no { background: #f5dada; color: #7f1d1d; }
.ciu .unknown { color: var(--muted); }
.ciu tr.group th { text-align: left; background: var(--bg-secondary); }
@media (prefers-color-scheme: dark) {
  .ciu .yes { background: #1a371d; color: #b6e8bb; }
  .ciu .partial { background: #3a2c12; color: #f0d49a; }
  .ciu .no { background: #3a1717; color: #f0b4b4; }
}`;

export function capabilityMatrixHtml(m: CapabilityMatrix, build?: BuildInfo): string {
  const head = `<tr><th>Feature</th>${m.bots
    .map(
      (b) =>
        `<th class="bot" scope="col">${
          !KNOWN_AGENT_FAMILIES.some((f) => f.slug === b.familySlug)
            ? escapeHtml(b.label)
            : `<a href="/agent/${encodeURIComponent(b.familySlug)}">${escapeHtml(b.label)}</a>`
        } <span class="muted">(${b.samples})</span></th>`,
    )
    .join("")}</tr>`;
  let lastGroup = "";
  const rows: string[] = [];
  for (const f of m.features) {
    if (f.group !== lastGroup) {
      rows.push(
        `<tr class="group"><th colspan="${m.bots.length + 1}">${escapeHtml(f.group)}</th></tr>`,
      );
      lastGroup = f.group;
    }
    const cells = m.bots
      .map((b) => {
        const c = f.cells[b.familySlug];
        const title =
          c.level === "unknown"
            ? `fewer than ${m.minSamples} verified traces`
            : `${c.count} of ${b.samples} verified traces (${c.pct}%)`;
        return `<td class="cell ${c.level}" title="${escapeHtml(`${b.label}: ${title}`)}">${LEVEL_TEXT[c.level]}${
          c.level === "partial" ? `<br><span class="mono">${c.pct}%</span>` : ""
        }</td>`;
      })
      .join("");
    rows.push(
      `<tr><th scope="row" title="${escapeHtml(f.description)}">${escapeHtml(f.label)}</th>${cells}</tr>`,
    );
  }
  const table = m.bots.length
    ? `<div class="table-wrap"><table class="ciu"><thead>${head}</thead><tbody>${rows.join("\n")}</tbody></table></div>`
    : '<div class="explainer"><p style="margin:0">No verified bot traffic in this window yet.</p></div>';
  const body = `
<section class="explainer">
  <h2 style="margin-top:0">Can bots use it?</h2>
  <p>What verified crawlers and AI agents actually do with a page, from the last ${m.windowDays} days of traces
  whose IP matched the operator's published ranges or that carried a valid Web Bot Auth signature
  (the most recent ${CAPABILITY_PER_BOT_LIMIT.toLocaleString("en-US")} per bot). Spoofed user agents never count.</p>
  <p style="margin-bottom:0"><strong>Yes</strong> means at least ${m.yesPct}% of the bot's traces did it, <strong>Partial</strong> means some did,
  <strong>No</strong> means none did, and <strong>?</strong> means fewer than ${m.minSamples} verified traces.
  For the two politeness rows, "Yes" means the bot stayed away. The number under each bot is its trace count.
  Also available as <a href="/api/capabilities">JSON</a>.</p>
</section>
${table}
<p class="muted" style="font-size:0.86em">Computed ${escapeHtml(m.generatedAt)}; refreshed at most hourly.</p>`;
  return pageShell(
    "Can bots use it? · ua-tracer",
    body,
    "/capabilities",
    `<style>${CIU_STYLE}</style>`,
    build,
  );
}
