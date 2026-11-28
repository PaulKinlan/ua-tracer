// Pure HTML rendering; storage and network access belong to the entrypoint.
import type { BotVerification } from "./bot-verification.ts";
import { assetBase } from "./probes.ts";
import {
  type BotSpoofingRow,
  type DailyActivityPoint,
  MATRIX_STAGES,
  type NetworkBreakdown,
  type SpoofingAsnRow,
  type TimeWindow,
} from "./reports.ts";
import type { SecurityProbeRecord, SecurityProbeSummary } from "./security-probes.ts";
import {
  type AgentFamilyInfo,
  type AgentProfileReport,
  type AsnSpoofingRow,
  type AssetKind,
  type CapabilityMatrixRow,
  type CohortDailyPoint,
  type CompareAgentsReport,
  classifyAgentFamily,
  EVIDENCE_KEYS,
  type HitRecord,
  MAX_PROBE_PATH_CHARS,
  MAX_PROBE_UA_CHARS,
  type ProbeRecord,
  redactHeaders,
  type SecurityProbeCampaign,
  type SecurityProbeHourlyPoint,
  type TraceBaselineComparison,
  type TraceRecord,
  type TraceStats,
} from "./storage.ts";

export function randomBotName(): string {
  const adjectives = [
    "Mossy",
    "Curious",
    "Quiet",
    "Restless",
    "Velvet",
    "Copper",
    "Wandering",
    "Nimble",
    "Drowsy",
    "Hollow",
    "Amber",
    "Frosted",
    "Crimson",
    "Gentle",
    "Rogue",
  ];
  const nouns = [
    "Harvester",
    "Forager",
    "Lantern",
    "Pebble",
    "Magpie",
    "Otter",
    "Compass",
    "Beacon",
    "Thistle",
    "Falcon",
    "Comet",
    "Willow",
    "Sprocket",
    "Heron",
    "Cipher",
  ];
  const pick = (arr: string[]) => arr[Math.floor(Math.random() * arr.length)];
  const major = Math.floor(Math.random() * 9) + 1;
  const minor = Math.floor(Math.random() * 10);
  return `${pick(adjectives)}${pick(nouns)}Bot/${major}.${minor}`;
}

export function escapeHtml(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function fmtTs(ms: number): string {
  return new Date(ms).toISOString().replace("T", " ").replace("Z", " UTC");
}

// Human-friendly elapsed duration, e.g. "830ms", "4.2s", "3m", "1h 5m".
export function fmtDelta(ms: number): string {
  if (ms < 1000) return `${ms}ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(1)}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

export function uaHeadline(ua: string): string {
  if (!ua) return "(no user-agent)";
  const compat = ua.match(/compatible;\s*([^;,)]+)/i);
  if (compat) return compat[1].trim();
  const generic = new Set(["Mozilla", "AppleWebKit", "KHTML", "Gecko"]);
  const tokens = (ua.match(/[A-Za-z][\w.-]*\/[\d.]+/g) ?? []).filter(
    (t) => !generic.has(t.split("/")[0]),
  );
  if (tokens.length) {
    const pref = tokens.find((t) => /(Chrome|Edg|OPR|Firefox|Safari|Version)/.test(t));
    return pref ?? tokens[tokens.length - 1];
  }
  return ua.split(/\s+/)[0];
}

const CORRELATE_WINDOW_MS = 30 * 60 * 1000; // 30 minutes

// Canonical custom domain. The app is also reachable on *.workers.dev (and
// legacy *.deno.net / *.deno.dev during cutover), which 301-redirect here.
export const CANONICAL_HOST = "uatracer.com";
export const CANONICAL_ORIGIN = `https://${CANONICAL_HOST}`;

function correlateProbe(
  probe: ProbeRecord,
  traces: TraceStats[],
): { trace: TraceStats; deltaMs: number } | null {
  let best: { trace: TraceStats; deltaMs: number } | null = null;
  for (const t of traces) {
    if (t.ip !== probe.ip) continue;
    if ((t.ua || "") !== (probe.ua || "")) continue;
    const deltaMs = Math.abs(t.ts - probe.ts);
    if (deltaMs > CORRELATE_WINDOW_MS) continue;
    if (!best || deltaMs < best.deltaMs) best = { trace: t, deltaMs };
  }
  return best;
}

function correlateIpToTrace(ip: string, traces: TraceStats[]): TraceStats | null {
  if (!ip || ip === "unknown") return null;
  for (const t of traces) {
    if (t.ip === ip) return t;
  }
  return null;
}

const INLINE_STYLE = `
:root {
  color-scheme: light dark;
  --color: #000000;
  --background: #fdfcf8;
  --bg-secondary: #f0eee6;
  --border: #e3e0d6;
  --muted: #555;
  --accent-bg: #e7eefb;
  --accent-border: #b9cdf2;
}
@media (prefers-color-scheme: dark) {
  :root {
    --color: #e8e4dc;
    --background: #1c1a17;
    --bg-secondary: #2a2723;
    --border: #3a362f;
    --muted: #aaa;
    --accent-bg: #1f2c44;
    --accent-border: #2f4570;
  }
}
* { margin: 0; padding: 0; box-sizing: border-box; }
.sr-only {
  position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
  overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0;
}
body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto,
    Oxygen-Sans, Ubuntu, Cantarell, "Helvetica Neue", sans-serif;
  line-height: 1.7;
  color: var(--color);
  background-color: var(--background);
  display: flex;
  flex-direction: column;
}
main { max-width: 960px; width: 100%; margin: auto; padding: 1.5em 1em 4em; }
.site-branding-header { width: 100%; margin-bottom: 2em; padding-top: 1em; }
.site-branding-line {
  display: flex; justify-content: space-between; align-items: center;
  border-bottom: 1px solid var(--color); padding-bottom: 10px; margin-bottom: 18px;
}
.site-branding-line .tag {
  font-size: 0.8em; text-transform: uppercase; letter-spacing: 1px; color: var(--muted);
}
.site-branding-title {
  font-family: Georgia, "Times New Roman", Times, serif;
  font-size: 3.2em; line-height: 1; font-weight: normal; text-align: center;
  color: var(--color); margin: 0;
}
.site-branding-title a { color: inherit; text-decoration: none; }
.subtitle {
  font-family: Georgia, "Times New Roman", Times, serif;
  text-align: center; color: var(--muted); font-size: 1.15em; margin-top: 0.4em;
}
.current-trace-link { text-align: center; margin: 0 0 1em; }
.current-trace-link a {
  display: inline-block; padding: 0.5em 1.1em; border: 1px solid var(--border);
  border-radius: 999px; background: var(--bg-secondary); text-decoration: none;
  font-weight: 600; font-size: 0.95em;
}
.current-trace-link a:hover { background: var(--border); }
.current-trace-link code { background: transparent; padding: 0; }
.quick-nav { margin: 0 0 2em; }
.quick-nav .qn-group { margin-bottom: 0.7em; }
.quick-nav .qn-group:last-child { margin-bottom: 0; }
.quick-nav .qn-label {
  display: block; font-size: 0.72em; text-transform: uppercase; letter-spacing: 0.08em;
  color: var(--muted); margin-bottom: 0.4em; font-weight: 600;
}
.quick-nav .qn-pills { display: flex; flex-wrap: wrap; gap: 0.45em; }
.quick-nav a.qn-pill {
  display: inline-flex; align-items: center; gap: 0.4em; padding: 0.4em 0.85em;
  border: 1px solid var(--border); border-radius: 999px; background: var(--bg-secondary);
  color: var(--color); text-decoration: none; font-size: 0.86em; line-height: 1.2;
  white-space: nowrap;
}
.quick-nav a.qn-pill:hover { background: var(--border); }
.quick-nav a.qn-pill.qn-primary { background: var(--accent-bg); border-color: var(--accent-border); }
.quick-nav a.qn-pill svg { width: 14px; height: 14px; flex: 0 0 auto; opacity: 0.75; }
.quick-nav a.qn-pill code { background: transparent; padding: 0; font-size: 0.92em; }
h1, h2, h3 { font-family: Georgia, "Times New Roman", Times, serif; font-weight: normal; }
h2 { font-size: 1.8em; margin: 1.4em 0 0.5em; }
h3 { font-size: 1.3em; margin: 1.2em 0 0.4em; }
p { margin-bottom: 1em; }
a { color: #1a56b0; }
@media (prefers-color-scheme: dark) { a { color: #8ab4f8; } }
.explainer {
  font-family: Georgia, "Times New Roman", Times, serif;
  font-size: 1.1em; background: var(--bg-secondary);
  border: 1px solid var(--border); border-radius: 6px; padding: 1.2em 1.4em; margin: 1.2em 0;
}
table { width: 100%; border-collapse: collapse; margin: 1em 0; font-size: 0.92em; }
th, td { text-align: left; padding: 0.55em 0.6em; border-bottom: 1px solid var(--border); vertical-align: top; }
th { font-family: -apple-system, sans-serif; text-transform: uppercase; font-size: 0.75em;
  letter-spacing: 0.05em; color: var(--muted); }
tr:hover td { background: var(--bg-secondary); }
.ua { font-family: SFMono-Regular, Consolas, Menlo, monospace; font-size: 0.85em;
  max-width: 360px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; display: inline-block; }
.ua-cell { min-width: 0; }
.ua-headline { font-weight: 600; font-size: 0.95em; }
.ua-headline a { color: inherit; text-decoration: none; }
.ua-headline a:hover { text-decoration: underline; }
.ua-full { font-family: SFMono-Regular, Consolas, Menlo, monospace; font-size: 0.75em;
  color: var(--muted); word-break: break-all; line-height: 1.35; margin-top: 0.1em; }
.mono { font-family: SFMono-Regular, Consolas, Menlo, monospace; font-size: 0.85em; }
.badge { display: inline-block; padding: 0.1em 0.55em; border-radius: 999px; font-size: 0.78em;
  font-family: -apple-system, sans-serif; font-weight: 600; border: 1px solid var(--border); }
.badge.yes { background: #d8f5d8; color: #14532d; border-color: #9fd9a0; }
.badge.no { background: #f5dada; color: #7f1d1d; border-color: #e0a3a3; }
.badge.kind { background: #d8f5d8; color: #14532d; border-color: #9fd9a0; }
.badge.verified { background: #d8f5d8; color: #14532d; border-color: #9fd9a0; }
.badge.unverified { background: #f5dada; color: #7f1d1d; border-color: #e0a3a3; }
.badge.unverifiable { background: #f0eee6; color: #555; border-color: #ccc8be; }
.badge.meta { background: var(--bg-secondary); color: var(--muted); border-color: var(--border); font-weight: 500; }
.badge.sec { background: #f5e6c8; color: #663c00; border-color: #dfbe78; }
@media (prefers-color-scheme: dark) {
  .badge.yes { background: #16351a; color: #b6e8bb; border-color: #2f6b35; }
  .badge.no { background: #3a1717; color: #f0b4b4; border-color: #6b2f2f; }
  .badge.kind { background: #16351a; color: #b6e8bb; border-color: #2f6b35; }
  .badge.verified { background: #16351a; color: #b6e8bb; border-color: #2f6b35; }
  .badge.unverified { background: #3a1717; color: #f0b4b4; border-color: #6b2f2f; }
  .badge.unverifiable { background: #2a2723; color: #aaa; border-color: #3a362f; }
  .badge.sec { background: #3a2b10; color: #f0d090; border-color: #6b4e1b; }
}
.kinds { display: flex; gap: 0.4em; flex-wrap: wrap; }
.delta { color: var(--muted); font-variant-numeric: tabular-nums; }
.waterfall { font-family: SFMono-Regular, Consolas, Menlo, monospace; font-size: 0.8em; }
.bar { display: inline-block; height: 0.85em; background: #1a56b0; border-radius: 2px; vertical-align: middle; min-width: 2px; }
@media (prefers-color-scheme: dark) { .bar { background: #8ab4f8; } }
footer { max-width: 960px; margin: 2em auto 3em; padding-top: 1em; border-top: 1px solid var(--border);
  text-align: center; font-size: 0.9em; color: var(--muted); }
code { font-family: SFMono-Regular, Consolas, Menlo, monospace; background: var(--bg-secondary);
  padding: 0.1em 0.35em; border-radius: 3px; font-size: 0.9em; }
.empty { color: var(--muted); font-style: italic; }
.probe-panel { margin: 2em 0 0.5em; padding: 1em 1.2em; border: 1px dashed var(--border);
  border-radius: 8px; background: var(--background); }
.probe-panel h3 { margin: 0 0 0.5em; font-size: 1.1em; }
.probe-panel p { margin-bottom: 0.7em; }
.probe-panel code { font-size: 0.85em; }
.probe-img-row { display: flex; align-items: center; gap: 0.7em; color: var(--muted); font-size: 0.9em; }
.probe-img { border-radius: 6px; display: block; flex: 0 0 auto; }
.filter-bar { display: flex; gap: 0.5em; align-items: center; margin: 0.6em 0 1em; flex-wrap: wrap; }
.filter-bar input[type="search"], .filter-bar input[type="text"], .filter-bar select {
  padding: 0.45em 0.65em; font-size: 0.9em; border: 1px solid var(--border); border-radius: 6px;
  background: var(--background); color: var(--color);
}
.filter-bar input[type="search"] { flex: 1; min-width: 220px; }
.filter-bar button { padding: 0.45em 1.0em; border: 1px solid var(--border); border-radius: 6px;
  background: var(--bg-secondary); color: var(--color); cursor: pointer; font-size: 0.9em; }
.filter-bar button:hover { background: var(--border); }
.filter-bar .clear-filter { font-size: 0.9em; color: var(--muted); }
.filter-toggle {
  display: inline-flex; align-items: center; gap: 0.35em; font-size: 0.9em;
  padding: 0.42em 0.65em; border: 1px solid var(--border); border-radius: 6px;
  background: var(--bg-secondary); cursor: pointer; user-select: none;
}
.filter-toggle:hover { background: var(--border); }
.filter-toggle input[type="checkbox"] { margin: 0; cursor: pointer; }
details summary { cursor: pointer; color: var(--muted); font-size: 0.85em; }
tr.headers-row td { border-top: none; padding-top: 0; padding-bottom: 0.4em; }
tr.headers-row:hover td { background: transparent; }
tr.headers-row pre.headers { margin-top: 0.5em; max-width: 100%; }
pre.headers { font-family: SFMono-Regular, Consolas, Menlo, monospace; font-size: 0.78em;
  background: var(--bg-secondary); padding: 0.8em; border-radius: 4px; overflow-x: auto; margin-top: 0.4em;
  white-space: pre-wrap; word-break: break-all; }
.pager { display: flex; gap: 1em; align-items: center; margin: 0.6em 0; font-size: 0.9em; flex-wrap: wrap; }
.pager .muted { color: var(--muted); }
.scrollx { overflow-x: auto; -webkit-overflow-scrolling: touch; max-width: 100%; }
.kinds-cell { display: flex; gap: 0.3em; flex-wrap: wrap; align-items: center; }
.kinds-cell .badge { font-weight: 500; font-size: 0.72em; }
tr.req-row td { border-bottom: none; padding-bottom: 0.25em; }
tr.pills-row td { border-top: none; padding-top: 0; padding-bottom: 0.7em; }
tr.pills-row:hover td { background: transparent; }
.see-all { font-size: 0.9em; }
.active-filter { font-size: 0.92em; background: var(--accent-bg); border: 1px solid var(--accent-border);
  border-radius: 6px; padding: 0.5em 0.8em; display: inline-block; }
.edge-strip { display: flex; gap: 0.4em; flex-wrap: wrap; margin: 0.4em 0 0.8em; }
.live-watch { display: flex; gap: 0.6em; align-items: center; flex-wrap: wrap; font-size: 0.88em; margin: 0.4em 0 1em; }
.live-watch button { padding: 0.25em 0.65em; border: 1px solid var(--border); border-radius: 4px;
  background: var(--bg-secondary); color: var(--color); cursor: pointer; font-size: 0.85em; }
.chart-box { margin: 1em 0; padding: 0.8em; border: 1px solid var(--border); border-radius: 6px; background: var(--bg-secondary); overflow-x: auto; }
.chart-box svg { display: block; max-width: 100%; height: auto; }
.heat-0 { color: var(--muted); }
.heat-1 { background: #eef6ee; color: #14532d; }
.heat-2 { background: #cfeccf; color: #14532d; }
.heat-3 { background: #a8dea9; color: #14532d; font-weight: 600; }
.heat-4 { background: #7acb7e; color: #0b331a; font-weight: 700; }
@media (prefers-color-scheme: dark) {
  .heat-1 { background: #152617; color: #9cd4a1; }
  .heat-2 { background: #1a371d; color: #b6e8bb; }
  .heat-3 { background: #214e26; color: #d0f4d4; font-weight: 600; }
  .heat-4 { background: #2a6a30; color: #e6fae8; font-weight: 700; }
}
.grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 1em; margin: 1em 0; }
.stat-card { border: 1px solid var(--border); border-radius: 6px; padding: 0.8em 1em; background: var(--bg-secondary); }
.stat-card h3 { margin-top: 0; font-size: 1.05em; }
.site-nav { display: flex; justify-content: center; flex-wrap: wrap; gap: 0.45em; margin-top: 0.9em; }
.site-nav a {
  display: inline-block; padding: 0.25em 0.8em; border: 1px solid var(--border);
  border-radius: 999px; background: var(--bg-secondary); color: var(--color);
  text-decoration: none; font-size: 0.86em; font-weight: 500;
}
.site-nav a:hover { background: var(--border); }
.site-nav a.is-active { background: var(--accent-bg); border-color: var(--accent-border); font-weight: 600; }
.cap-pill-bar { display: flex; flex-wrap: wrap; gap: 0.4em; margin: 0.7em 0 1em; align-items: center; }
.badge.anomaly { background: #fef3c7; color: #78350f; border-color: #f59e0b; }
.baseline-banner {
  margin: 0.7em 0 1em; padding: 0.65em 0.9em; border: 1px solid var(--accent-border);
  border-radius: 6px; background: var(--accent-bg); font-size: 0.9em;
}
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(155px, 1fr)); gap: 0.75em; margin: 1em 0; }
.kpi-card { border: 1px solid var(--border); border-radius: 6px; padding: 0.75em 0.9em; background: var(--bg-secondary); }
.kpi-label { font-size: 0.76em; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); display: block; }
.kpi-val { font-size: 1.45em; font-weight: 700; font-family: Georgia, serif; line-height: 1.25; }
.progress-list { display: flex; flex-direction: column; gap: 0.55em; margin: 0.8em 0; }
.progress-row { display: grid; grid-template-columns: 170px 1fr 78px; gap: 0.6em; align-items: center; font-size: 0.88em; }
.progress-track { height: 0.75em; border-radius: 999px; background: var(--bg-secondary); border: 1px solid var(--border); overflow: hidden; }
.progress-fill { height: 100%; background: #1a56b0; }
.compare-link { font-size: 0.76em; color: var(--muted); text-decoration: none; margin-left: 0.35em; }
.compare-link:hover { text-decoration: underline; }
.delta-pos { color: #14532d; font-weight: 600; }
.delta-neg { color: #7f1d1d; font-weight: 600; }
.delta-even { color: var(--muted); }
.heavy-section-deferred { content-visibility: auto; contain-intrinsic-size: auto none auto 320px; }
@media (prefers-color-scheme: dark) {
  .badge.anomaly { background: #3b2a08; color: #fcd34d; border-color: #92600a; }
  .progress-fill { background: #8ab4f8; }
  .delta-pos { color: #9cd4a1; }
  .delta-neg { color: #f0b4b4; }
}
@media (max-width: 640px) {
  main { padding: 1.2em 0.7em 3em; }
  table { font-size: 0.8em; }
  th, td { padding: 0.4em 0.4em; }
  .ua { max-width: 150px; }
  .site-branding-title { font-size: 1.6em; }
  .filter-bar input[type="search"] { min-width: 0; }
  .progress-row { grid-template-columns: 120px 1fr 64px; }
}
`;

const ICON: Record<string, string> = {
  trace:
    '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true"><circle cx="8" cy="8" r="2.2"/><path d="M8 1v2.5M8 12.5V15M1 8h2.5M12.5 8H15"/></svg>',
  list: '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true"><path d="M5 4h9M5 8h9M5 12h9M2 4h.01M2 8h.01M2 12h.01"/></svg>',
  filter:
    '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true"><path d="M2 3h12l-4.5 5.5V13L6.5 14V8.5L2 3z"/></svg>',
  bot: '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true"><rect x="3" y="5" width="10" height="8" rx="2"/><path d="M8 5V2.5M5.5 9h.01M10.5 9h.01"/></svg>',
  globe:
    '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true"><circle cx="8" cy="8" r="6"/><path d="M2 8h12M8 2c2 2 2 10 0 12M8 2c-2 2-2 10 0 12"/></svg>',
  doc: '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true"><path d="M4 2h5l3 3v9H4z"/><path d="M9 2v3h3M6 8h4M6 11h4"/></svg>',
  chart:
    '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true"><path d="M2 13V9M6 13V5M10 13V7M14 13V3"/></svg>',
  shield:
    '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true"><path d="M8 1.5l5 2v4c0 3.3-2.1 6.1-5 7-2.9-.9-5-3.7-5-7v-4l5-2z"/></svg>',
  health:
    '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true"><path d="M1 8h3l1.5-4 3 8L12 8h3"/></svg>',
  github:
    '<svg viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="M8 0a8 8 0 00-2.5 15.6c.4.07.55-.17.55-.38v-1.3c-2.2.48-2.67-1.07-2.67-1.07-.36-.92-.88-1.16-.88-1.16-.72-.5.05-.48.05-.48.8.05 1.22.82 1.22.82.71 1.2 1.87.86 2.33.66.07-.52.28-.86.5-1.06-1.76-.2-3.6-.88-3.6-3.9 0-.86.3-1.57.82-2.12-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.81a7.6 7.6 0 014 0c1.53-1.02 2.2-.8 2.2-.8.44 1.1.16 1.9.08 2.1.5.56.82 1.27.82 2.13 0 3.03-1.85 3.7-3.6 3.9.28.24.54.72.54 1.46v2.16c0 .21.15.46.55.38A8 8 0 008 0z"/></svg>',
};

function quickLinks(opts: { currentId?: string; origin?: string }): string {
  const { currentId } = opts;
  const pill = (href: string, icon: string, label: string, primary = false) =>
    `<a class="qn-pill${primary ? " qn-primary" : ""}" href="${href}">${
      ICON[icon] ?? ""
    }<span>${label}</span></a>`;

  const traceGroup = `
  <div class="qn-group">
    <span class="qn-label">This request</span>
    <div class="qn-pills">
      ${
        currentId
          ? pill(`/trace/${encodeURIComponent(currentId)}`, "trace", "View this trace", true)
          : pill("/", "trace", "New trace (load /)", true)
      }
      ${pill("/", "trace", "Re-roll a new trace")}
    </div>
  </div>`;

  const browseGroup = `
  <div class="qn-group">
    <span class="qn-label">Browse, reports &amp; filter</span>
    <div class="qn-pills">
      ${pill("/traces", "list", "All recent requests")}
      ${pill("/reports", "chart", "Reports & matrix")}
      ${pill("/compare", "chart", "Compare agents")}
      ${pill("/security", "shield", "Security dashboard")}
      ${pill("/traces#by-user-agent", "bot", "By user agent")}
      ${pill("/traces?ua=bot", "filter", "Filter: bot")}
      ${pill("/traces?ua=Googlebot", "filter", "Googlebot")}
      ${pill("/traces?ua=GPTBot", "filter", "GPTBot")}
      ${pill("/traces?ua=ClaudeBot", "filter", "ClaudeBot")}
    </div>
  </div>`;

  const pathPill = (path: string, label: string) =>
    pill(`/traces?path=${encodeURIComponent(path)}#unsolicited`, "doc", label);
  const wellKnownGroup = `
  <div class="qn-group">
    <span class="qn-label">Well-known &amp; agent files — see every request that asked for each path</span>
    <div class="qn-pills">
      ${pill("/traces#unsolicited", "globe", "All unsolicited requests")}
      ${pathPill("/robots.txt", "robots.txt")}
      ${pathPill("/sitemap.xml", "sitemap.xml")}
      ${pathPill("/llms.txt", "llms.txt")}
      ${pathPill("/.well-known/", ".well-known/*")}
      ${pathPill("/security.txt", "security.txt")}
      ${pathPill("/ai-plugin.json", "ai-plugin.json")}
      ${pathPill("/ai.txt", "ai.txt")}
      ${pathPill("/humans.txt", "humans.txt")}
      ${pathPill("/favicon.ico", "favicon.ico")}
    </div>
  </div>`;

  const metaGroup = `
  <div class="qn-group">
    <span class="qn-label">Meta</span>
    <div class="qn-pills">
      ${pill("/api/health", "health", "Health")}
      ${pill("/api/stats", "chart", "API stats")}
      ${pill("https://github.com/PaulKinlan/ua-tracer", "github", "Source")}
    </div>
  </div>`;

  return `<nav class="quick-nav" aria-label="Quick links">
${traceGroup}
${browseGroup}
${wellKnownGroup}
${metaGroup}
</nav>`;
}

export function pageShell(
  title: string,
  body: string,
  canonicalPath = "/",
  extraHead = "",
): string {
  const navLink = (href: string, label: string, active: boolean) =>
    `<a href="${href}"${active ? ' class="is-active" aria-current="page"' : ""}>${label}</a>`;
  const siteNav = `<nav class="site-nav" aria-label="Primary">
    ${navLink("/", "Live", canonicalPath === "/")}
    ${navLink("/traces", "Traces", canonicalPath === "/traces" || canonicalPath.startsWith("/trace/"))}
    ${navLink("/reports", "Reports", canonicalPath === "/reports" || canonicalPath.startsWith("/agent/"))}
    ${navLink("/compare", "Compare", canonicalPath.startsWith("/compare"))}
    ${navLink("/security", "Security", canonicalPath.startsWith("/security"))}
  </nav>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
<meta name="description" content="ua-tracer — see what a user agent downloads, follows, and executes.">
<link rel="canonical" href="${CANONICAL_ORIGIN}${escapeHtml(canonicalPath)}">
<style>${INLINE_STYLE}</style>
${extraHead}
</head>
<body>
<main>
<header class="site-branding-header">
  <div class="site-branding-line">
    <span class="tag">ua-tracer</span>
    <span class="tag">by Paul Kinlan</span>
  </div>
  <h1 class="sr-only">${escapeHtml(title)}</h1>
  <p class="site-branding-title"><a href="/">ua-tracer</a></p>
  <p class="subtitle">what does a user agent actually fetch, follow &amp; run?</p>
  ${siteNav}
</header>
${body}
<footer>
  <p>ua-tracer &middot; <a href="/reports">reports</a> &middot; <a href="/traces">traces</a> &middot; <a href="/compare">compare</a> &middot; <a href="/security">security</a> &middot; <a href="https://github.com/PaulKinlan/ua-tracer">source on GitHub</a> &middot; styled after <a href="https://aifoc.us">aifoc.us</a></p>
</footer>
</main>
</body>
</html>`;
}

const NON_BADGE_KINDS = ["homepage", "timing", "js-ran", "module-ran"] as const;
export { NON_BADGE_KINDS };
type BadgeKind = Exclude<AssetKind, (typeof NON_BADGE_KINDS)[number]>;

const SHORT_KIND: Record<BadgeKind, string> = {
  css: "CSS",
  js: "JS",
  module: "module",
  img: "img",
  font: "font",
  "css-bg": "css-bg",
  "css-font": "css-font",
  "js-delayed": "js-delayed",
  favicon: "favicon",
  "apple-icon": "apple-icon",
  manifest: "manifest",
  "manifest-icon": "mf-icon",
  preload: "preload",
  prefetch: "prefetch",
  "og-image": "og-img",
  "twitter-image": "twitter-img",
  iframe: "iframe",
  "iframe-img": "iframe-img",
  "css-import": "@import",
  "csp-report": "CSP report",
  report: "report-api",
  "fetch-ran": "fetch",
  "wasm-ran": "wasm",
  worker: "worker",
  "worker-ran": "worker-ran",
  "lazy-img": "lazy-img",
  "noscript-img": "noscript-img",
  "shadow-img": "shadow-img",
  "robots-disallowed": "robots-trap",
  "markdown-alt": "markdown-alt",
  "speculation-prefetch": "speculation",
};

export const KIND_ORDER: readonly BadgeKind[] = Object.keys(SHORT_KIND) as BadgeKind[];
function kindBadges(kinds: AssetKind[]): string {
  const present = KIND_ORDER.filter((k) => kinds.includes(k));
  if (!present.length) return '<span class="muted">—</span>';
  return present.map((k) => `<span class="badge kind">${SHORT_KIND[k] ?? k}</span>`).join("");
}

function verifiedBadge(v?: BotVerification | null): string {
  if (!v) return "";
  const title = escapeHtml(v.note);
  if (v.status === "verified") {
    return `<span class="badge verified" title="${title}">✓ ${escapeHtml(v.bot)}</span>`;
  }
  if (v.status === "unverified") {
    return `<span class="badge unverified" title="${title}">⚠ fake ${escapeHtml(v.bot)}?</span>`;
  }
  return `<span class="badge unverifiable" title="${title}">? ${escapeHtml(
    v.bot,
  )} unverifiable</span>`;
}

function edgeBadges(cf?: TraceStats["cf"]): string {
  if (!cf) return "";
  const parts: string[] = [];
  if (cf.asn) {
    const label = cf.asOrg ? `AS${cf.asn} ${cf.asOrg}` : `AS${cf.asn}`;
    parts.push(`<span class="badge meta">${escapeHtml(label)}</span>`);
  }
  if (cf.country) {
    parts.push(`<span class="badge meta">${escapeHtml(cf.country)}</span>`);
  }
  if (cf.httpProtocol) {
    parts.push(`<span class="badge meta">${escapeHtml(cf.httpProtocol)}</span>`);
  }
  return parts.join("");
}

function traceRows(traces: TraceStats[]): string {
  return traces
    .map((t) => {
      const js = t.jsRan
        ? '<span class="badge yes">JS ran</span>'
        : '<span class="badge no">no JS</span>';
      const full = t.ua || "";
      const fullSafe = escapeHtml(full);
      const uaCell = full
        ? `<div class="ua-headline"><a href="/traces?ua=${encodeURIComponent(
            full,
          )}" class="ua-link" title="${fullSafe}">${escapeHtml(uaHeadline(full))}</a></div>` +
          `<div class="ua-full" title="${fullSafe}">${fullSafe}</div>`
        : `<div class="ua-headline"><span class="muted">(no user-agent)</span></div>`;
      return `<tr class="req-row">
  <td class="mono"><a href="/trace/${escapeHtml(t.id)}">${fmtTs(t.ts)}</a></td>
  <td class="ua-cell">${uaCell}</td>
  <td class="mono">${t.assetCount}</td>
</tr>
<tr class="pills-row"><td colspan="3"><div class="kinds-cell">${js}${verifiedBadge(t.verified)}${edgeBadges(
        t.cf,
      )}${kindBadges(t.kinds)}</div></td></tr>`;
    })
    .join("\n");
}

const REQ_TABLE_HEAD =
  "<thead><tr><th scope='col'>Timestamp</th><th scope='col'>User Agent</th><th scope='col'>Assets</th></tr></thead>";

function pager(page: number, total: number, size: number, href: (p: number) => string): string {
  const pages = Math.max(1, Math.ceil(total / size));
  if (pages <= 1) return "";
  const prev =
    page > 0 ? `<a href="${href(page - 1)}">← prev</a>` : `<span class="muted">← prev</span>`;
  const next =
    page < pages - 1
      ? `<a href="${href(page + 1)}">next →</a>`
      : `<span class="muted">next →</span>`;
  const start = total === 0 ? 0 : page * size + 1;
  const end = Math.min(total, (page + 1) * size);
  return `<div class="pager">${prev}<span class="muted">${start}–${end} of ${total}</span>${next}</div>`;
}

const UA_PAGE_SIZE = 25;
const REQ_PAGE_SIZE = 50;

interface HomepageOpts {
  id: string;
  origin: string;
  secret?: string;
  traces: TraceStats[];
  uaGroups: Map<string, { count: number; jsRan: number }>;
  uaFilter: string;
  totalTraces: number;
}

export function homepageHtml(opts: HomepageOpts): string {
  const { id, origin, secret, traces, uaGroups, uaFilter, totalTraces } = opts;
  const base = assetBase(id, secret);
  const disallowedBase = base.replace(/^\/r\//, "/r-disallowed/");
  const probeHead = `
<link rel="stylesheet" href="${base}/style.css">
<link rel="preload" as="font" type="font/woff2" href="${base}/font.woff2" crossorigin>
<link rel="icon" type="image/x-icon" href="${base}/favicon.ico">
<link rel="apple-touch-icon" href="${base}/apple-touch-icon.png">
<link rel="manifest" href="${base}/manifest.json">
<link rel="preload" as="image" href="${base}/preload.png">
<link rel="prefetch" href="${base}/prefetch.png">
<link rel="alternate" type="text/markdown" href="${base}/alt.md">
<meta property="og:title" content="ua-tracer">
<meta property="og:description" content="See what a user agent downloads, follows, and executes.">
<meta property="og:type" content="website">
<meta property="og:image" content="${CANONICAL_ORIGIN}${base}/og-image.png">
<meta property="og:url" content="${CANONICAL_ORIGIN}/">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="ua-tracer">
<meta name="twitter:description" content="See what a user agent downloads, follows, and executes.">
<meta name="twitter:image" content="${CANONICAL_ORIGIN}${base}/twitter-image.png">
`;
  const shownTraces = traces.slice(0, REQ_PAGE_SIZE);
  const rows = traceRows(shownTraces);

  const tracesHref = uaFilter ? `/traces?ua=${encodeURIComponent(uaFilter)}` : "/traces";
  const table = traces.length
    ? `<div class="scrollx"><table>
${REQ_TABLE_HEAD}
<tbody>${rows}</tbody>
</table></div>${
        traces.length > REQ_PAGE_SIZE
          ? `<p class="see-all"><a href="${tracesHref}">View all recent requests (paged) →</a></p>`
          : ""
      }`
    : `<p class="empty">${
        uaFilter
          ? `No homepage requests match user-agent filter <code>${escapeHtml(uaFilter)}</code>.`
          : `No traces recorded yet. This very page load just created one (<code>${escapeHtml(
              id,
            )}</code>) — reload to see it.`
      }</p>`;

  const uaEntries = [...uaGroups.entries()].sort((a, b) => b[1].count - a[1].count);
  const uaRows = uaEntries
    .slice(0, UA_PAGE_SIZE)
    .map(([ua, g]) => {
      const isNoUa = !ua || ua === "(no user-agent)";
      const fullSafe = escapeHtml(ua);
      const uaCell = isNoUa
        ? `<div class="ua-headline"><span class="muted">(no user-agent)</span></div>`
        : `<div class="ua-headline"><a href="/traces?ua=${encodeURIComponent(
            ua,
          )}" class="ua-link" title="${fullSafe}">${escapeHtml(
            uaHeadline(ua),
          )}</a></div><div class="ua-full" title="${fullSafe}">${fullSafe}</div>`;
      return `<tr>
  <td class="ua-cell">${uaCell}</td>
  <td class="mono">${g.count}</td>
  <td class="mono">${g.jsRan}</td>
</tr>`;
    })
    .join("\n");

  const uaSummary = uaGroups.size
    ? `<div class="scrollx"><table>
<thead><tr><th scope="col">User Agent</th><th scope="col">Requests</th><th scope="col">JS ran</th></tr></thead>
<tbody>${uaRows}</tbody>
</table></div>${
        uaEntries.length > UA_PAGE_SIZE
          ? `<p class="see-all"><a href="/traces">View all ${uaEntries.length} user agents (paged) →</a></p>`
          : ""
      }`
    : `<p class="empty">No user agents seen yet.</p>`;

  const filterBar = `
<form method="get" action="/traces" class="filter-bar">
  <input type="search" name="ua" value="${escapeHtml(
    uaFilter,
  )}" placeholder="filter by user-agent substring, e.g. ClaudeBot" aria-label="Filter by user agent">
  <button type="submit">Filter</button>
  ${uaFilter ? `<a href="/" class="clear-filter">clear</a>` : ""}
</form>`;

  const body = `
<section class="explainer">
<p>This page just minted a fresh trace id <code>${escapeHtml(id)}</code>. Every asset it references
lives under <code>${escapeHtml(
    base,
  )}/…</code>, so each fetch is tied back to <em>this</em> request and
your User-Agent. Layered probes inside the CSS, JS, WebAssembly, and Web Worker reveal whether your UA
parses CSS, follows nested assets, and executes runtime code.</p>
<p class="current-trace-link" style="text-align:left"><a href="/trace/${escapeHtml(
    id,
  )}">See what your user agent just did →</a></p>
<p><strong>Try it:</strong> point a crawler at this URL, or run a fresh trace with curl —
each load is its own trace:</p>
<pre class="headers">curl -A "${escapeHtml(randomBotName())}" ${escapeHtml(origin)}/</pre>
<p style="margin-bottom:0">…then open the matching row below. A plain <code>curl</code> only records the homepage
hit (it parses no CSS and runs no JS) — that contrast is the whole point.</p>
</section>
${quickLinks({ currentId: id, origin })}

<h2>By user agent</h2>
<p>Running counts across all ${totalTraces} homepage requests, grouped by user agent.
Click one to filter the list below.</p>
${uaSummary}

<h2>Recent homepage requests</h2>
<p>Newest first. Each row is a single load of <code>/</code> by some user agent.${
    uaFilter ? ` Filtered to user agents containing <code>${escapeHtml(uaFilter)}</code>.` : ""
  }</p>
${filterBar}
${table}

<!-- ua-tracer probe assets below: real CSS, JS, image, font, all carrying the trace id -->
<section class="probe-panel" aria-hidden="true">
  <h3>Live probe assets</h3>
  <p class="ua-tracer-probe">This line is set in the probe @font-face and shows the CSS background-image swatch on the left. If your user agent fetched <code>css-bg.png</code> and <code>css-font.woff2</code>, it parsed the stylesheet and followed resources linked from inside it.</p>
  <p class="probe-img-row"><img src="${base}/photo.png" width="40" height="40" alt="probe image (PNG referenced from the HTML)" class="probe-img"> <span>A real PNG referenced directly from the HTML.</span></p>
  <p>An iframe is embedded below; loading it (and the image inside it) shows whether the UA descends into frames.</p>
  <iframe src="${base}/iframe" width="220" height="60" title="ua-tracer iframe probe" style="border:1px solid var(--border);border-radius:4px"></iframe>
  <div style="height:24px;overflow:hidden"><div style="height:2400px"></div><img src="${base}/lazy.png" loading="lazy" width="8" height="8" alt=""></div>
  <noscript><img src="${base}/noscript.png" width="1" height="1" alt=""></noscript>
  <div aria-hidden="true"><template shadowrootmode="open"><img src="${base}/shadow.png" width="1" height="1" alt=""></template></div>
  <a href="${disallowedBase}/trap.png" rel="nofollow" class="sr-only" tabindex="-1" aria-hidden="true">robots trap</a>
</section>
<script src="${base}/main.js"></script>
<script type="module" src="${base}/module.js"></script>
`;

  return pageShell("ua-tracer", body, "/", probeHead);
}

export interface TracesFilterState {
  verified?: string;
  bot?: string;
  kind?: string;
  asn?: string;
  country?: string;
  proto?: string;
  window?: string;
  secCategory?: string;
}

function tracesUrl(
  uaFilter: string,
  jsOnly: boolean,
  uap: number,
  p: number,
  extra: TracesFilterState = {},
  pathFilter = "",
): string {
  const params = new URLSearchParams();
  if (uaFilter) params.set("ua", uaFilter);
  if (jsOnly) params.set("js", "1");
  if (extra.verified) params.set("verified", extra.verified);
  if (extra.bot) params.set("bot", extra.bot);
  if (extra.kind) params.set("kind", extra.kind);
  if (extra.asn) params.set("asn", extra.asn);
  if (extra.country) params.set("country", extra.country);
  if (extra.proto) params.set("proto", extra.proto);
  if (extra.window) params.set("window", extra.window);
  if (pathFilter) params.set("path", pathFilter);
  if (extra.secCategory) params.set("sec_cat", extra.secCategory);
  if (uap) params.set("uap", String(uap));
  if (p) params.set("p", String(p));
  const qs = params.toString();
  return qs ? `/traces?${qs}` : "/traces";
}

function apiTracesHref(
  uaFilter: string,
  jsOnly: boolean,
  extra: TracesFilterState = {},
  format?: "csv",
): string {
  const params = new URLSearchParams();
  if (uaFilter) params.set("ua", uaFilter);
  if (jsOnly) params.set("js", "1");
  if (extra.verified) params.set("verified", extra.verified);
  if (extra.bot) params.set("bot", extra.bot);
  if (extra.kind) params.set("kind", extra.kind);
  if (extra.asn) params.set("asn", extra.asn);
  if (extra.country) params.set("country", extra.country);
  if (extra.proto) params.set("proto", extra.proto);
  if (extra.window) params.set("window", extra.window);
  if (format) params.set("format", format);
  const qs = params.toString();
  return qs ? `/api/traces?${qs}` : "/api/traces";
}

interface TracesOpts {
  traces: TraceStats[]; // matching traces (either full slice or already paged slice)
  allTraces: TraceStats[]; // unfiltered recent, for probe→trace correlation
  uaEntries: [string, { count: number; jsRan: number }][];
  uaFilter: string;
  pathFilter: string;
  jsOnly: boolean;
  totalTraces: number;
  uaPage: number;
  reqPage: number;
  probes: ProbeRecord[];
  pathEntries: readonly (readonly [string, { count: number; uas: number }])[];
  totalFiltered?: number;
  filters?: TracesFilterState;
  securityProbes?: SecurityProbeRecord[];
  securitySummary?: SecurityProbeSummary;
}

export function tracesPageHtml(opts: TracesOpts): string {
  const {
    traces,
    allTraces,
    uaEntries,
    uaFilter,
    pathFilter,
    jsOnly,
    totalTraces,
    uaPage,
    reqPage,
    probes,
    pathEntries,
    totalFiltered,
    filters = {},
    securityProbes = [],
    securitySummary,
  } = opts;

  const probeFilterUrl = (ua: string, path: string) => {
    const params = new URLSearchParams();
    if (ua) params.set("ua", ua.slice(0, MAX_PROBE_UA_CHARS));
    if (path) params.set("path", path.slice(0, MAX_PROBE_PATH_CHARS));
    const qs = params.toString();
    return `${qs ? `/traces?${qs}` : "/traces"}#unsolicited`;
  };

  const hasTraceFilters = Boolean(
    uaFilter ||
      jsOnly ||
      filters.verified ||
      filters.bot ||
      filters.kind ||
      filters.asn ||
      filters.country ||
      filters.proto ||
      filters.window,
  );
  const totalCount = totalFiltered ?? traces.length;
  // Support both in-memory slicing (unit tests passing full list) and pre-paged SQL results.
  const reqSlice =
    totalFiltered !== undefined
      ? traces
      : traces.slice(reqPage * REQ_PAGE_SIZE, (reqPage + 1) * REQ_PAGE_SIZE);
  const rows = traceRows(reqSlice);
  const table =
    totalCount > 0
      ? `<div class="scrollx"><table>
${REQ_TABLE_HEAD}
<tbody>${rows}</tbody>
</table></div>
${pager(reqPage, totalCount, REQ_PAGE_SIZE, (p) =>
  tracesUrl(uaFilter, jsOnly, uaPage, p, filters, pathFilter),
)}`
      : `<p class="empty">${
          hasTraceFilters
            ? `No homepage requests match${uaFilter ? ` <code>${escapeHtml(uaFilter)}</code>` : " the current filters"}.`
            : "No traces recorded yet."
        }</p>`;

  const uaSlice = uaEntries.slice(uaPage * UA_PAGE_SIZE, (uaPage + 1) * UA_PAGE_SIZE);
  const uaRows = uaSlice
    .map(([ua, g]) => {
      const isNoUa = !ua || ua === "(no user-agent)";
      const fullSafe = escapeHtml(ua);
      const uaCell = isNoUa
        ? `<div class="ua-headline"><span class="muted">(no user-agent)</span></div>`
        : `<div class="ua-headline"><a href="/traces?ua=${encodeURIComponent(
            ua,
          )}" class="ua-link" title="${fullSafe}">${escapeHtml(
            uaHeadline(ua),
          )}</a></div><div class="ua-full" title="${fullSafe}">${fullSafe}</div>`;
      return `<tr>
  <td class="ua-cell">${uaCell}</td>
  <td class="mono">${g.count}</td>
  <td class="mono">${g.jsRan}</td>
</tr>`;
    })
    .join("\n");
  const uaSummary = uaEntries.length
    ? `<div class="scrollx"><table>
<thead><tr><th scope="col">User Agent</th><th scope="col">Requests</th><th scope="col">JS ran</th></tr></thead>
<tbody>${uaRows}</tbody>
</table></div>
${pager(uaPage, uaEntries.length, UA_PAGE_SIZE, (p) =>
  tracesUrl(uaFilter, jsOnly, p, reqPage, filters, pathFilter),
)}`
    : `<p class="empty">No user agents seen yet.</p>`;

  const kindOptions = ["", ...KIND_ORDER, "js-ran", "module-ran", "timing"];
  const filterBar = `
<form method="get" action="/traces" class="filter-bar">
  <input type="search" name="ua" value="${escapeHtml(
    uaFilter,
  )}" placeholder="filter by user-agent substring, e.g. ClaudeBot" aria-label="Filter by user agent">
  <select name="verified" aria-label="Bot verification filter">
    <option value="">All verdicts</option>
    <option value="verified" ${filters.verified === "verified" ? "selected" : ""}>Verified bot</option>
    <option value="unverified" ${filters.verified === "unverified" ? "selected" : ""}>Spoofed / unverified</option>
    <option value="unverifiable" ${filters.verified === "unverifiable" ? "selected" : ""}>Unverifiable</option>
  </select>
  <select name="kind" aria-label="Probe kind filter">
    <option value="">Any probe kind</option>
    ${kindOptions
      .filter((k) => k !== "")
      .map(
        (k) =>
          `<option value="${escapeHtml(k)}" ${filters.kind === k ? "selected" : ""}>${escapeHtml(
            k,
          )}</option>`,
      )
      .join("")}
  </select>
  <input type="text" name="asn" value="${escapeHtml(
    filters.asn ?? "",
  )}" placeholder="ASN (e.g. 15169)" size="11" aria-label="ASN filter">
  <input type="text" name="country" value="${escapeHtml(
    filters.country ?? "",
  )}" placeholder="Country (US)" size="9" aria-label="Country filter">
  <label class="filter-toggle" title="Only show traces whose user agent executed JavaScript">
    <input type="checkbox" name="js" value="1" ${jsOnly ? "checked" : ""}>
    JS ran
  </label>
  <button type="submit">Filter</button>
  ${hasTraceFilters ? `<a href="/traces" class="clear-filter">clear</a>` : ""}
</form>
<p class="see-all">Export matching traces: <a href="${escapeHtml(
    apiTracesHref(uaFilter, jsOnly, filters),
  )}">JSON</a> &middot; <a href="${escapeHtml(
    apiTracesHref(uaFilter, jsOnly, filters, "csv"),
  )}">CSV</a></p>`;

  const probeRows = probes
    .slice(0, 200)
    .map((pr) => {
      const path = pr.path.slice(0, MAX_PROBE_PATH_CHARS);
      const shownUa = (pr.ua || "").slice(0, MAX_PROBE_UA_CHARS);
      const ua = shownUa || "(no user-agent)";
      const rel = correlateProbe(pr, allTraces);
      const relCell = rel
        ? `<a href="/trace/${escapeHtml(rel.trace.id)}" title="Same UA+IP loaded / ${
            rel.deltaMs === 0
              ? "at the same moment"
              : `${fmtDelta(rel.deltaMs)} ${rel.trace.ts >= pr.ts ? "after" : "before"} this probe`
          }"><code>${escapeHtml(rel.trace.id)}</code> <span class="muted">(${
            rel.trace.ts >= pr.ts ? "+" : "−"
          }${fmtDelta(rel.deltaMs)})</span></a>`
        : `<span class="muted">—</span>`;
      return `<tr>
  <td class="mono">${fmtTs(pr.ts)}</td>
  <td class="mono"><a href="${probeFilterUrl(uaFilter, path)}" title="Filter to this path">${escapeHtml(
    path,
  )}</a></td>
  <td><a class="ua" href="${probeFilterUrl(
    ua,
    pathFilter,
  )}" title="Reverse lookup: all requests from ${escapeHtml(ua)}">${escapeHtml(
    shownUa || "—",
  )}</a></td>
  <td class="mono">${relCell}</td>
</tr>`;
    })
    .join("\n");
  const probesSection = probes.length
    ? `<div class="scrollx"><table>
<thead><tr><th scope="col">Timestamp</th><th scope="col">Path</th><th scope="col">User Agent (click for reverse lookup)</th><th scope="col">Related trace</th></tr></thead>
<tbody>${probeRows}</tbody>
</table></div>`
    : `<p class="empty">No unsolicited probe requests${
        uaFilter || pathFilter ? " match the current filter" : " recorded yet"
      }.</p>`;

  const pathRows = pathEntries
    .slice(0, 60)
    .map(([p, g]) => {
      const path = p.slice(0, MAX_PROBE_PATH_CHARS);
      return `<tr>
  <td class="mono"><a href="${probeFilterUrl(uaFilter, path)}" title="Show requests to ${escapeHtml(
    path,
  )}">${escapeHtml(path)}</a></td>
  <td class="mono">${g.count}</td>
  <td class="mono">${g.uas}</td>
</tr>`;
    })
    .join("\n");
  const pathSummary = pathEntries.length
    ? `<div class="scrollx"><table>
<thead><tr><th scope="col">Path</th><th scope="col">Requests</th><th scope="col">Distinct UAs</th></tr></thead>
<tbody>${pathRows}</tbody>
</table></div>`
    : `<p class="empty">No unsolicited paths fetched yet.</p>`;

  const secCatPills = (securitySummary?.byCategory ?? [])
    .map((c) => {
      const active = filters.secCategory === c.category ? " qn-primary" : "";
      return `<a class="qn-pill${active}" href="/traces?sec_cat=${encodeURIComponent(
        c.category,
      )}#security"><span class="badge sec">${escapeHtml(c.category)}</span> ${c.hits} hits (${c.events} buckets)</a>`;
    })
    .join(" ");

  const secRows = securityProbes
    .slice(0, 100)
    .map((sp) => {
      const pathFull = sp.querySample ? `${sp.path}${sp.querySample}` : sp.path;
      const rel = correlateIpToTrace(sp.ip, allTraces);
      const network = [
        sp.cf?.asn ? `AS${sp.cf.asn}` : "",
        sp.cf?.country ?? "",
        sp.cf?.httpProtocol ?? "",
      ]
        .filter(Boolean)
        .join(" ");
      return `<tr>
  <td class="mono">${fmtTs(sp.lastTs)}</td>
  <td><span class="badge sec">${escapeHtml(sp.category)}</span> <span class="muted mono">${escapeHtml(sp.rule)}</span></td>
  <td class="mono" style="word-break:break-all">${escapeHtml(pathFull)}</td>
  <td class="mono">${sp.hitCount}×</td>
  <td><span class="ua" title="${escapeHtml(sp.ua)}">${escapeHtml(sp.ua || "—")}</span>${
    network ? `<div class="muted mono">${escapeHtml(network)}</div>` : ""
  }</td>
  <td class="mono">${
    rel
      ? `<a href="/trace/${escapeHtml(rel.id)}"><code>${escapeHtml(rel.id)}</code></a>`
      : '<span class="muted">—</span>'
  }</td>
</tr>`;
    })
    .join("\n");

  const securitySection = `
<h2 id="security">Security &amp; recon probes (404 sensor)</h2>
<p>Unknown paths matching scanner, secret-hunting, traversal, or exploit patterns are answered with a
plain <code>404</code> and logged here, burst-deduplicated per hour/IP/category/path (30-day retention).
${
  securitySummary
    ? `Observed <strong>${securitySummary.totalHits}</strong> recon hit(s) across <strong>${securitySummary.uniqueEvents}</strong> hourly bucket(s).`
    : ""
} <a href="/api/security-probes">JSON API</a></p>
${
  secCatPills
    ? `<nav class="quick-nav" aria-label="Security probe categories"><div class="qn-pills">${
        filters.secCategory ? '<a class="qn-pill" href="/traces#security">All categories</a>' : ""
      }${secCatPills}</div></nav>`
    : ""
}
${
  securityProbes.length
    ? `<div class="scrollx heavy-section-deferred"><table>
<thead><tr><th scope="col">Last seen</th><th scope="col">Category / rule</th><th scope="col">Target path</th><th scope="col">Hits</th><th scope="col">UA &amp; network</th><th scope="col">Same-IP trace</th></tr></thead>
<tbody>${secRows}</tbody>
</table></div>`
    : `<p class="empty">No security recon probes${
        filters.secCategory ? " match this category" : " recorded yet"
      }.</p>`
}`;

  const body = `
${quickLinks({})}
<section class="explainer">
<p>All recent homepage requests, newest first. This page does <strong>not</strong> mint a new
trace (unlike <a href="/">/</a>), so you can browse the log without adding noise.</p>
</section>

<h2 id="recent-requests">Recent homepage requests</h2>
<p>Filter by user agent, verdict, probe kind, ASN, or country.${
    uaFilter
      ? ` Showing requests whose user agent contains <code>${escapeHtml(uaFilter)}</code>.`
      : ""
  }${jsOnly ? " Only showing traces where JavaScript executed." : ""}</p>
${filterBar}
${table}

<h2 id="by-user-agent">By user agent</h2>
<p>Running counts across all ${totalTraces} homepage requests (${uaEntries.length} distinct
agents). Click one to set the filter above.</p>
${uaSummary}

<h2 id="unsolicited">Unsolicited / well-known requests</h2>
<p>Paths a user agent fetched on its own that ua-tracer never links to: robots.txt, sitemap.xml,
<code>/.well-known/*</code>, llms.txt, the root favicon, and similar. Reveals what an agent probes
on its own initiative.</p>
${
  uaFilter || pathFilter
    ? `<p class="active-filter">Filtered${
        pathFilter ? ` to path <code>${escapeHtml(pathFilter)}</code>` : ""
      }${uaFilter ? ` to user agent <code>${escapeHtml(uaFilter)}</code>` : ""}.
  <a href="/traces#unsolicited">clear filters</a></p>`
    : ""
}

<h3>By path</h3>
<p>Each unsolicited path with its request count and how many distinct user agents hit it.
Click a path to see the individual requests; click a user agent below to reverse-look-up everything
that UA did.</p>
${pathSummary}

<h3>Requests (${probes.length} shown)</h3>
<p>The <strong>Related trace</strong> column links a probe to a homepage trace from the same
user agent and IP within 30 minutes.</p>
${probesSection}
${securitySection}
<p style="margin-top:1.5em"><a href="/">← back to the live tracer (mints a new trace)</a></p>`;
  return pageShell("recent traces · ua-tracer", body, "/traces");
}

const KIND_LABEL: Record<AssetKind, string> = {
  homepage: "homepage",
  css: "CSS",
  js: "JS",
  img: "image",
  font: "font (HTML)",
  "css-bg": "CSS background-image",
  "css-font": "CSS @font-face",
  "js-ran": "JS executed beacon",
  "js-delayed": "delayed JS timer (1.5s)",
  timing: "client timing POST",
  favicon: "favicon",
  "apple-icon": "apple-touch-icon",
  manifest: "web app manifest",
  "manifest-icon": "manifest icon",
  preload: "preload (image)",
  prefetch: "prefetch",
  module: "ES module",
  "module-ran": "ES module executed",
  "og-image": "Open Graph image",
  "twitter-image": "Twitter card image",
  iframe: "iframe document",
  "iframe-img": "image inside iframe",
  "css-import": "CSS @import (nested stylesheet)",
  "csp-report": "CSP violation report (POST)",
  report: "Reporting API report (POST)",
  "fetch-ran": "runtime fetch() probe",
  "wasm-ran": "WebAssembly executed beacon",
  worker: "Web Worker script",
  "worker-ran": "Web Worker executed beacon",
  "lazy-img": "loading=lazy image",
  "noscript-img": "noscript image",
  "shadow-img": "declarative Shadow DOM image",
  "robots-disallowed": "robots.txt disallowed path",
  "markdown-alt": "alternate text/markdown link",
  "speculation-prefetch": "speculation rules prefetch",
};

function serverWaterfallSvg(hits: HitRecord[], t0: number): string {
  if (hits.length === 0) return "";
  const rowH = 20;
  const labelW = 175;
  const barAreaW = 440;
  const width = 700;
  const padTop = 10;
  const height = padTop + hits.length * rowH + 14;
  const maxDelta = Math.max(...hits.map((h) => Math.max(0, h.ts - t0)), 1);

  const bars = hits
    .map((h, idx) => {
      const y = padTop + idx * rowH;
      const delta = Math.max(0, h.ts - t0);
      const barW = Math.max(4, Math.round((delta / maxDelta) * barAreaW));
      const fill =
        h.kind === "js-ran" ||
        h.kind === "module-ran" ||
        h.kind === "wasm-ran" ||
        h.kind === "worker-ran"
          ? "#2f855a"
          : "#1a56b0";
      const label = escapeHtml((KIND_LABEL[h.kind] ?? h.kind).slice(0, 24));
      return `<g>
  <text x="4" y="${y + 13}" font-size="11" font-family="monospace" fill="currentColor">${label}</text>
  <rect x="${labelW}" y="${y + 3}" width="${barW}" height="12" rx="2" fill="${fill}" opacity="0.85"/>
  <text x="${labelW + barW + 6}" y="${y + 13}" font-size="10" font-family="monospace" fill="currentColor">+${delta}ms</text>
</g>`;
    })
    .join("\n");

  return `<div class="chart-box" aria-label="Server-side request timeline">
<svg viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img">
${bars}
</svg>
</div>`;
}

const ANOMALY_LABEL: Record<string, string> = {
  "datacenter-browser": "Datacenter browser",
  "http1-modern-browser": "HTTP/1.1 modern browser",
  "missing-sec-ch-ua": "Missing Sec-CH-UA",
  "sec-ch-ua-mismatch": "Sec-CH-UA mismatch",
  "spoofed-bot": "Spoofed bot",
  "robots-disallowed-fetched": "Robots-disallowed fetched",
};

export function traceDetailHtml(
  trace: TraceRecord,
  hits: HitRecord[],
  opts?: { baseline?: TraceBaselineComparison | null },
): string {
  const id = trace.id;
  const t0 = trace.ts;

  const kinds = new Set(hits.map((h) => h.kind));
  const followedCssBg = kinds.has("css-bg");
  const followedCssFont = kinds.has("css-font");
  const jsRan = kinds.has("js-ran");
  const moduleRan = kinds.has("module-ran");
  const timingHit = hits.find((h) => h.kind === "timing" && h.timing);
  const subHits = hits.filter((h) => h.kind !== "homepage");
  const anySubCookieSent = subHits.some((h) => h.cookieSent);
  const acceptHeader = (trace.headers.accept ?? "").toLowerCase();
  const wantsMarkdown = acceptHeader.includes("text/markdown");
  const hasClientHints = Object.keys(trace.headers).some((k) =>
    k.toLowerCase().startsWith("sec-ch-ua"),
  );
  const family = classifyAgentFamily(trace.ua, trace.verified?.bot);
  const anomalyFlags = trace.anomalyFlags ?? [];
  const robotsViolation =
    kinds.has("robots-disallowed") || anomalyFlags.includes("robots-disallowed-fetched");

  const reportHits = hits.filter((h) => h.kind === "csp-report" || h.kind === "report");
  const reportBodies = reportHits.map((h) => h.headers[EVIDENCE_KEYS.reportBody] ?? "");
  const reportViaJs = reportBodies.some(
    (b) => b.includes("securitypolicyviolation") || b.includes("ReportingObserver"),
  );
  const reportViaHeader = reportHits.some((h) => {
    const b = h.headers[EVIDENCE_KEYS.reportBody] ?? "";
    const ct = (h.headers["content-type"] ?? "").toLowerCase();
    return (
      (ct.includes("csp-report") || ct.includes("reports+json")) &&
      !b.includes("securitypolicyviolation") &&
      !b.includes("ReportingObserver")
    );
  });

  function chk(b: boolean, label: string): string {
    return `<span class="badge ${b ? "yes" : "no"}">${b ? "✓" : "✗"} ${label}</span>`;
  }

  const cf = trace.cf;
  const edgeStrip = cf
    ? `<div class="edge-strip">
  ${cf.asn ? `<span class="badge meta">AS${cf.asn}${cf.asOrg ? ` · ${escapeHtml(cf.asOrg)}` : ""}</span>` : ""}
  ${cf.country ? `<span class="badge meta">Country: ${escapeHtml(cf.country)}</span>` : ""}
  ${cf.colo ? `<span class="badge meta">PoP: ${escapeHtml(cf.colo)}</span>` : ""}
  ${cf.httpProtocol ? `<span class="badge meta">${escapeHtml(cf.httpProtocol)}</span>` : ""}
  ${cf.tlsVersion ? `<span class="badge meta">${escapeHtml(cf.tlsVersion)}</span>` : ""}
  ${cf.tlsCipher ? `<span class="badge meta">${escapeHtml(cf.tlsCipher)}</span>` : ""}
  ${cf.rttMs !== undefined ? `<span class="badge meta">RTT: ${cf.rttMs} ms</span>` : ""}
</div>`
    : "";

  let wbaPill = "";
  const wba = trace.webBotAuth;
  if (wba?.present) {
    const tipParts = [
      wba.agent ? `agent=${wba.agent}` : "",
      wba.keyId ? `keyId=${wba.keyId}` : "",
      wba.tag ? `tag=${wba.tag}` : "",
      wba.verifyNote || "",
    ].filter(Boolean);
    const tip = escapeHtml(tipParts.join(" · "));
    const wbaClass =
      wba.verified === true ? "verified" : wba.verified === false ? "unverified" : "unverifiable";
    const wbaLabel =
      wba.verified === true
        ? "✓ Verified Web Bot Auth"
        : wba.verified === false
          ? "⚠ Web Bot Auth Failed"
          : "? Unverified Web Bot Auth";
    wbaPill = `<span class="badge ${wbaClass} pill" title="${tip}">${wbaLabel}${
      wba.agent ? ` (${escapeHtml(wba.agent)})` : ""
    }</span>`;
  }

  const capPills = [
    `<a class="badge meta pill" href="/agent/${escapeHtml(encodeURIComponent(family.slug))}" title="Agent family: ${escapeHtml(family.label)}">${escapeHtml(family.label)}</a>`,
    verifiedBadge(trace.verified),
    wbaPill,
    cf?.asn
      ? `<span class="badge meta pill">${escapeHtml(cf.asOrg ? `AS${cf.asn} ${cf.asOrg}` : `AS${cf.asn}`)}</span>`
      : "",
    cf?.country ? `<span class="badge meta pill">${escapeHtml(cf.country)}</span>` : "",
    cf?.httpProtocol ? `<span class="badge meta pill">${escapeHtml(cf.httpProtocol)}</span>` : "",
    cf?.tlsVersion ? `<span class="badge meta pill">${escapeHtml(cf.tlsVersion)}</span>` : "",
    `<span class="badge ${jsRan ? "yes" : "no"} pill">${jsRan ? "JS Ran" : "No JS"}</span>`,
    kinds.has("wasm-ran") ? '<span class="badge kind pill">Wasm</span>' : "",
    kinds.has("worker-ran") || kinds.has("worker")
      ? '<span class="badge kind pill">Worker</span>'
      : "",
    anySubCookieSent ? '<span class="badge meta pill">Cookies Sent</span>' : "",
    robotsViolation ? '<span class="badge unverified pill">Robots Violation</span>' : "",
    ...anomalyFlags.map((flag) => {
      const desc = ANOMALY_LABEL[flag] ?? flag;
      return `<span class="badge anomaly pill" title="${escapeHtml(desc)}">⚠ ${escapeHtml(flag)}</span>`;
    }),
  ]
    .filter(Boolean)
    .join("");

  const capabilityBar = `<div class="cap-pill-bar" aria-label="Capability summary">${capPills}</div>`;

  const baseline = opts?.baseline;
  const baselineBanner =
    baseline && baseline.sampleSize >= 3
      ? `<div class="baseline-banner">
  <strong>Family baseline (<a href="/agent/${escapeHtml(encodeURIComponent(baseline.family.slug))}">${escapeHtml(baseline.family.label)}</a>, n=${baseline.sampleSize}):</strong>
  avg ${baseline.avgAssets.toFixed(1)} asset(s) (this trace: ${subHits.length}) &middot; ${baseline.jsRatePct}% JS rate &middot; ${escapeHtml(baseline.summary)}
</div>`
      : "";

  const summary = `
<section id="summary" class="explainer">
<h3 style="margin-top:0">What this user agent did</h3>
<p style="font-size:0.95em;margin-bottom:0.6em">Directly-referenced &amp; DOM assets:</p>
<div class="kinds" style="margin-bottom:0.6em">
  ${chk(kinds.has("css"), "fetched CSS")}
  ${chk(kinds.has("js"), "fetched JS")}
  ${chk(kinds.has("img"), "fetched image")}
  ${chk(kinds.has("font"), "fetched font (HTML)")}
  ${chk(kinds.has("lazy-img"), "fetched loading=lazy image")}
  ${chk(kinds.has("noscript-img"), "fetched noscript image")}
  ${chk(kinds.has("shadow-img"), "fetched Shadow DOM image")}
</div>
<p style="font-size:0.95em;margin-bottom:0.6em">Document-level link hints:</p>
<div class="kinds" style="margin-bottom:0.6em">
  ${chk(kinds.has("favicon"), "fetched favicon")}
  ${chk(kinds.has("apple-icon"), "fetched apple-touch-icon")}
  ${chk(kinds.has("manifest"), "fetched web manifest")}
  ${chk(kinds.has("preload"), "fetched preload")}
  ${chk(kinds.has("prefetch"), "fetched prefetch")}
  ${chk(kinds.has("markdown-alt"), "fetched alternate markdown")}
  ${chk(kinds.has("speculation-prefetch"), "fetched speculation prefetch")}
</div>
<p style="font-size:0.95em;margin-bottom:0.6em">Second-level follows (proves it parsed the linking file):</p>
<div class="kinds" style="margin-bottom:0.6em">
  ${chk(followedCssBg, "followed CSS background-image")}
  ${chk(followedCssFont, "followed CSS @font-face")}
  ${chk(kinds.has("manifest-icon"), "followed manifest icon")}
  ${chk(kinds.has("css-import"), "followed CSS @import")}
</div>
<p style="font-size:0.95em;margin-bottom:0.6em">Frames (does it descend into iframes?):</p>
<div class="kinds" style="margin-bottom:0.6em">
  ${chk(kinds.has("iframe"), "fetched iframe document")}
  ${chk(kinds.has("iframe-img"), "descended into iframe (loaded inner image)")}
</div>
<p style="font-size:0.95em;margin-bottom:0.6em">Reporting (a report-only CSP is violated by inline styles; reports can arrive via HTTP headers with no JS, or via in-page beacons):</p>
<div class="kinds" style="margin-bottom:0.6em">
  ${chk(kinds.has("csp-report") || kinds.has("report"), "sent a CSP/Reporting report (any path)")}
  ${chk(reportViaHeader, "delivered via report-uri/Report-To header (no JS)")}
  ${chk(reportViaJs, "delivered via in-page beacon (securitypolicyviolation / ReportingObserver)")}
</div>
<p style="font-size:0.95em;margin-bottom:0.6em">Social embed (Open Graph / Twitter card images):</p>
<div class="kinds" style="margin-bottom:0.6em">
  ${chk(kinds.has("og-image"), "fetched og:image")}
  ${chk(kinds.has("twitter-image"), "fetched twitter:image")}
</div>
<p style="font-size:0.95em;margin-bottom:0.6em">JavaScript &amp; runtime execution:</p>
<div class="kinds" style="margin-bottom:0.6em">
  ${chk(jsRan, "EXECUTED classic JS")}
  ${chk(kinds.has("js-delayed"), "executed delayed JS (1.5s)")}
  ${chk(moduleRan, "EXECUTED ES module")}
  ${chk(kinds.has("fetch-ran"), "executed fetch()")}
  ${chk(kinds.has("wasm-ran"), "executed WebAssembly")}
  ${chk(kinds.has("worker-ran"), "executed Web Worker")}
  ${chk(!!timingHit, "posted client timing")}
</div>
<p style="font-size:0.95em;margin-bottom:0.6em">State, negotiation &amp; compliance signals:</p>
<div class="kinds">
  ${chk(anySubCookieSent, "sent trace cookie on sub-requests")}
  ${chk(hasClientHints, "sent Sec-CH-UA client hints")}
  ${chk(wantsMarkdown, "requested text/markdown in Accept")}
  ${chk(kinds.has("robots-disallowed"), "fetched robots-disallowed path")}
</div>
</section>`;

  const rows = hits
    .map((h) => {
      const delta = h.ts - t0;
      const cookiePill =
        h.kind !== "homepage" && h.cookieSent
          ? ' <span class="badge meta" title="Sent ua-tracer-trace cookie">cookie</span>'
          : "";
      return `<tr>
  <td class="mono">${fmtTs(h.ts)}</td>
  <td class="delta mono">+${delta} ms</td>
  <td><span class="badge kind">${KIND_LABEL[h.kind]}</span>${cookiePill}</td>
  <td class="mono">${escapeHtml(h.method)}</td>
  <td><span class="ua" title="${escapeHtml(h.ua)}">${escapeHtml(h.ua || "—")}</span></td>
</tr>
<tr class="headers-row">
  <td colspan="5">
    <details>
      <summary>request headers (${Object.keys(h.headers).length})</summary>
      <pre class="headers">${escapeHtml(JSON.stringify(redactHeaders(h.headers), null, 2))}</pre>
    </details>
  </td>
</tr>`;
    })
    .join("\n");

  let waterfall = "";
  if (timingHit?.timing?.length) {
    const entries = timingHit.timing.slice().sort((a, b) => a.startTime - b.startTime);
    const maxEnd = Math.max(...entries.map((e) => e.startTime + e.duration), 1);
    const scale = 600 / maxEnd;
    const bars = entries
      .map((e) => {
        const left = Math.round(e.startTime * scale);
        const width = Math.max(2, Math.round(e.duration * scale));
        const name = e.name.split("/").slice(-1)[0] || e.name;
        return `<tr class="waterfall">
  <td style="max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escapeHtml(
    e.name,
  )}">${escapeHtml(name)}</td>
  <td class="mono">${escapeHtml(e.initiatorType ?? "")}</td>
  <td class="mono">${e.startTime.toFixed(0)}ms</td>
  <td class="mono">${e.duration.toFixed(0)}ms</td>
  <td style="width:620px"><span class="bar" style="margin-left:${left}px;width:${width}px"></span></td>
</tr>`;
      })
      .join("\n");
    waterfall = `
<h2>Client-side resource waterfall</h2>
<p>Reported by <code>performance.getEntriesByType('resource')</code> after JS ran in the UA. This proves a real
browser-grade engine, not just a downloader.</p>
<div class="scrollx"><table>
<thead><tr><th scope="col">Resource</th><th scope="col">Initiator</th><th scope="col">Start</th><th scope="col">Duration</th><th scope="col">Timeline</th></tr></thead>
<tbody>${bars}</tbody>
</table></div>`;
  } else if (jsRan) {
    waterfall = `<h2>Client-side resource waterfall</h2><p class="empty">JS executed (beacon hit) but no resource-timing payload was posted (UA may block sendBeacon/fetch or strip the body).</p>`;
  }

  const encodedId = encodeURIComponent(id);
  const ogImageUrl = escapeHtml(`${CANONICAL_ORIGIN}/og/trace/${encodedId}.svg`);
  const ogPageUrl = escapeHtml(`${CANONICAL_ORIGIN}/trace/${encodedId}`);
  const extraHead = `
<meta property="og:title" content="${escapeHtml(`Trace ${id} · ua-tracer`)}">
<meta property="og:description" content="${escapeHtml(`${uaHeadline(trace.ua)} — ${subHits.length} asset(s), ${jsRan ? "JS executed" : "no JS"}`)}">
<meta property="og:type" content="website">
<meta property="og:url" content="${ogPageUrl}">
<meta property="og:image" content="${ogImageUrl}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="${escapeHtml(`Trace ${id} · ua-tracer`)}">
<meta name="twitter:image" content="${ogImageUrl}">
`;

  const body = `
<p><a href="/">← all traces</a> &middot; <a href="/traces">browse traces</a> &middot; <a href="/reports">reports</a> &middot; <a href="/agent/${escapeHtml(encodeURIComponent(family.slug))}">${escapeHtml(family.label)} profile</a></p>
<h2>Trace <code>${escapeHtml(id)}</code></h2>
<div class="live-watch" data-trace-live data-trace-id="${escapeHtml(id)}" data-hit-count="${hits.length}" data-trace-ts="${t0}">
  <span class="muted" data-live-status></span>
  <button type="button" data-live-toggle hidden>Pause</button>
  <a href="/api/trace/${encodeURIComponent(id)}">View JSON</a>
</div>
<p><strong>First seen:</strong> ${fmtTs(t0)}<br>
<strong>User-Agent:</strong> <span class="mono">${escapeHtml(trace.ua || "—")}</span><br>
<strong>Bot verification:</strong> ${
    trace.verified
      ? `<span class="badge ${trace.verified.status}" title="${escapeHtml(trace.verified.note)}">${
          trace.verified.status === "verified"
            ? `✓ verified ${escapeHtml(trace.verified.bot)}`
            : trace.verified.status === "unverified"
              ? `⚠ NOT in ${escapeHtml(trace.verified.bot)} range (spoofed?)`
              : `? ${escapeHtml(trace.verified.bot)} unverifiable`
        }</span> <span class="muted">${escapeHtml(trace.verified.note)}.</span>`
      : `<span class="muted">Not a known bot (no IP-range check applies).</span>`
  }</p>
${capabilityBar}
${baselineBanner}
${edgeStrip}
${summary}
<h2>Server-side request waterfall</h2>
<p>Every request the server received for this trace, in receive order. <code>+ms</code> is the delta from the
homepage request.</p>
${serverWaterfallSvg(hits, t0)}
<div id="hits" class="scrollx"><table>
<thead><tr><th scope="col">Received</th><th scope="col">Δ</th><th scope="col">Kind</th><th scope="col">Method</th><th scope="col">User-Agent</th></tr></thead>
<tbody>${rows}</tbody>
</table></div>
${waterfall}
<script src="/static/trace-live.js" defer></script>
`;
  return pageShell(`trace ${id}`, body, `/trace/${encodedId}`, extraHead);
}

function heatClass(pct: number): string {
  if (pct <= 0) return "heat-0";
  if (pct < 25) return "heat-1";
  if (pct < 60) return "heat-2";
  if (pct < 90) return "heat-3";
  return "heat-4";
}

function dailyActivitySvg(series: DailyActivityPoint[]): string {
  if (series.length === 0) return '<p class="empty">No activity in this window.</p>';
  const width = 720;
  const height = 160;
  const padLeft = 36;
  const padBottom = 26;
  const plotW = width - padLeft - 16;
  const plotH = height - padBottom - 16;
  const maxVal = Math.max(...series.map((d) => Math.max(d.traces, d.securityHits)), 1);
  const step = plotW / Math.max(series.length, 1);
  const barW = Math.max(4, Math.min(24, Math.floor(step * 0.42)));

  const items = series
    .map((d, i) => {
      const x = padLeft + i * step;
      const totalH = Math.round((d.traces / maxVal) * plotH);
      const jsH = Math.round((d.jsRan / maxVal) * plotH);
      const secH = Math.round((d.securityHits / maxVal) * plotH);
      const label =
        i === 0 || i === series.length - 1 || i % Math.ceil(series.length / 6) === 0
          ? `<text x="${x + barW}" y="${height - 8}" font-size="10" text-anchor="middle" fill="currentColor">${escapeHtml(d.day.slice(5))}</text>`
          : "";
      return `<g>
  <title>${escapeHtml(d.day)}: ${d.traces} traces (${d.jsRan} JS ran), ${d.securityHits} security hits</title>
  <rect x="${x}" y="${16 + plotH - totalH}" width="${barW}" height="${totalH}" fill="#9bb8e8" rx="1"/>
  <rect x="${x}" y="${16 + plotH - jsH}" width="${barW}" height="${jsH}" fill="#2f855a" rx="1"/>
  <rect x="${x + barW + 2}" y="${16 + plotH - secH}" width="${Math.max(3, Math.floor(barW * 0.6))}" height="${secH}" fill="#c97a16" rx="1"/>
  ${label}
</g>`;
    })
    .join("\n");

  return `<div class="chart-box">
<svg viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="Daily trace and security probe trend">
  <line x1="${padLeft}" y1="16" x2="${padLeft}" y2="${16 + plotH}" stroke="currentColor" opacity="0.25"/>
  <line x1="${padLeft}" y1="${16 + plotH}" x2="${width - 12}" y2="${16 + plotH}" stroke="currentColor" opacity="0.25"/>
  <text x="${padLeft - 4}" y="22" font-size="10" text-anchor="end" fill="currentColor">${maxVal}</text>
  <text x="${padLeft - 4}" y="${16 + plotH}" font-size="10" text-anchor="end" fill="currentColor">0</text>
  ${items}
</svg>
<p class="muted" style="font-size:0.82em;margin:0.4em 0 0">Blue: total traces &middot; Green: JS executed &middot; Amber: security recon hits</p>
</div>`;
}

function cohortDailyStackedSvg(cohorts: CohortDailyPoint[]): string {
  if (cohorts.length === 0) return "";
  const width = 720;
  const height = 175;
  const padLeft = 36;
  const padBottom = 26;
  const padTop = 16;
  const plotW = width - padLeft - 16;
  const plotH = height - padBottom - padTop;
  const maxVal = Math.max(
    ...cohorts.map((c) =>
      Math.max(c.total, c.verifiedBots + c.spoofedBots + c.realBrowsers + c.cliAndScrapers),
    ),
    1,
  );
  const step = plotW / Math.max(cohorts.length, 1);
  const barW = Math.max(6, Math.min(28, Math.floor(step * 0.65)));

  const bars = cohorts
    .map((c, i) => {
      const x = padLeft + i * step;
      const segments: Array<{ val: number; fill: string }> = [
        { val: c.verifiedBots, fill: "#2f855a" },
        { val: c.realBrowsers, fill: "#1a56b0" },
        { val: c.cliAndScrapers, fill: "#c97a16" },
        { val: c.spoofedBots, fill: "#c53030" },
      ];
      let curY = padTop + plotH;
      const rects = segments
        .filter((s) => s.val > 0)
        .map((s) => {
          const h = Math.max(1, Math.round((s.val / maxVal) * plotH));
          curY -= h;
          return `<rect x="${x}" y="${curY}" width="${barW}" height="${h}" fill="${s.fill}" rx="1"/>`;
        })
        .join("");
      const label =
        i === 0 || i === cohorts.length - 1 || i % Math.ceil(cohorts.length / 6) === 0
          ? `<text x="${x + barW / 2}" y="${height - 8}" font-size="10" text-anchor="middle" fill="currentColor">${escapeHtml(c.day.slice(5))}</text>`
          : "";
      return `<g>
  <title>${escapeHtml(c.day)}: ${c.verifiedBots} Verified Bots, ${c.spoofedBots} Spoofed Bots, ${c.realBrowsers} Real Browsers, ${c.cliAndScrapers} CLI &amp; Scrapers (${c.total} total)</title>
  ${rects}
  ${label}
</g>`;
    })
    .join("\n");

  return `<div class="chart-box">
<svg viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="Daily cohort breakdown">
  <line x1="${padLeft}" y1="${padTop}" x2="${padLeft}" y2="${padTop + plotH}" stroke="currentColor" opacity="0.25"/>
  <line x1="${padLeft}" y1="${padTop + plotH}" x2="${width - 12}" y2="${padTop + plotH}" stroke="currentColor" opacity="0.25"/>
  <text x="${padLeft - 4}" y="${padTop + 6}" font-size="10" text-anchor="end" fill="currentColor">${maxVal}</text>
  <text x="${padLeft - 4}" y="${padTop + plotH}" font-size="10" text-anchor="end" fill="currentColor">0</text>
  ${bars}
</svg>
<p class="muted" style="font-size:0.82em;margin:0.4em 0 0">Green: Verified Bots &middot; Blue: Real Browsers &middot; Amber: CLI &amp; Scrapers &middot; Red: Spoofed Bots</p>
</div>`;
}

export interface ReportsPageOpts {
  window: TimeWindow;
  totalTraces: number;
  matrix: CapabilityMatrixRow[];
  spoofing: { bots: BotSpoofingRow[]; topSpoofingAsns: SpoofingAsnRow[] };
  series: DailyActivityPoint[];
  network: NetworkBreakdown;
  securitySummary: SecurityProbeSummary;
  cohorts?: CohortDailyPoint[];
  asnBreakdown?: AsnSpoofingRow[];
  groupBy?: "family" | "raw";
  filter?: string;
  hideEmpty?: boolean;
}

function reportsHref(opts: {
  window: TimeWindow;
  groupBy: "family" | "raw";
  filter: string;
  hideEmpty: boolean;
}): string {
  const params = new URLSearchParams();
  params.set("window", opts.window);
  if (opts.groupBy !== "family") params.set("groupBy", opts.groupBy);
  if (opts.filter && opts.filter !== "all") params.set("filter", opts.filter);
  if (opts.hideEmpty) params.set("hideEmpty", "1");
  return `/reports?${params.toString()}`;
}

export function reportsPageHtml(opts: ReportsPageOpts): string {
  const {
    window: win,
    totalTraces,
    matrix,
    spoofing,
    series,
    network,
    securitySummary,
    cohorts = [],
    asnBreakdown = [],
    groupBy = "family",
    filter = "all",
    hideEmpty = false,
  } = opts;

  const activeFilter = (filter || "all").toLowerCase();
  const winPills = (["24h", "7d", "30d", "all"] as const)
    .map(
      (w) =>
        `<a class="qn-pill${win === w ? " qn-primary" : ""}" href="${escapeHtml(
          reportsHref({ window: w, groupBy, filter: activeFilter, hideEmpty }),
        )}">${w === "all" ? "All time" : `Last ${w}`}</a>`,
    )
    .join(" ");

  const filterPills = (
    [
      ["all", "All"],
      ["bots", "Bots"],
      ["js", "JS-Capable"],
      ["spoofed", "Spoofed"],
      ["datacenter", "Datacenter"],
    ] as const
  )
    .map(([val, label]) => {
      const isSelected = activeFilter === val || (val === "js" && activeFilter === "js-capable");
      return `<a class="qn-pill${isSelected ? " qn-primary" : ""}" href="${escapeHtml(
        reportsHref({ window: win, groupBy, filter: val, hideEmpty }),
      )}">${label}</a>`;
    })
    .join(" ");

  const groupPills = (
    [
      ["family", "Family"],
      ["raw", "Raw UA"],
    ] as const
  )
    .map(
      ([val, label]) =>
        `<a class="qn-pill${groupBy === val ? " qn-primary" : ""}" href="${escapeHtml(
          reportsHref({ window: win, groupBy: val, filter: activeFilter, hideEmpty }),
        )}">${label}</a>`,
    )
    .join(" ");

  const hideEmptyToggle = `<a class="qn-pill${hideEmpty ? " qn-primary" : ""}" href="${escapeHtml(
    reportsHref({ window: win, groupBy, filter: activeFilter, hideEmpty: !hideEmpty }),
  )}">${hideEmpty ? "Hide 0-asset ✓" : "Hide 0-asset"}</a>`;

  const matrixHeaders = MATRIX_STAGES.map(
    (s) => `<th scope="col">${escapeHtml(s.label)}</th>`,
  ).join("");
  const matrixRows = matrix
    .map((row) => {
      const derivedSlug = row.slug ?? classifyAgentFamily(row.label).slug;
      const compareTarget = derivedSlug === "googlebot" ? "gptbot" : "googlebot";
      const cells = MATRIX_STAGES.map((stage) => {
        const cnt = row.counts[stage.kind] ?? 0;
        const pct = row.total > 0 ? Math.round((cnt / row.total) * 100) : 0;
        return `<td class="mono ${heatClass(pct)}" title="${cnt}/${row.total} traces (${pct}%)">${pct}%</td>`;
      }).join("");
      const agentHref = `/agent/${escapeHtml(encodeURIComponent(derivedSlug))}`;
      const compareHref = `/compare?a=${escapeHtml(encodeURIComponent(derivedSlug))}&amp;b=${escapeHtml(compareTarget)}`;
      const headlineHtml =
        groupBy === "raw"
          ? `<a href="/traces?ua=${encodeURIComponent(row.label)}">${escapeHtml(
              uaHeadline(row.label),
            )}</a> <a class="compare-link" href="${agentHref}">Profile</a>`
          : `<a href="${agentHref}">${escapeHtml(
              row.slug ? row.label : uaHeadline(row.label),
            )}</a>`;
      const subLine =
        groupBy === "raw"
          ? escapeHtml(row.label)
          : row.rawUaCount
            ? `${row.rawUaCount} UA variant(s)`
            : escapeHtml(row.label);
      return `<tr>
  <td class="ua-cell"><div class="ua-headline">${headlineHtml} <a class="compare-link" href="${compareHref}">Compare</a></div><div class="ua-full">${subLine}</div></td>
  <td class="mono" title="${row.total} traces">n=${row.total}</td>
  ${cells}
</tr>`;
    })
    .join("\n");

  const botRows = spoofing.bots
    .map((b) => {
      const spoofPct = b.total > 0 ? Math.round((b.unverified / b.total) * 100) : 0;
      return `<tr>
  <td><a href="/traces?bot=${encodeURIComponent(b.bot)}"><strong>${escapeHtml(b.bot)}</strong></a></td>
  <td class="mono">${b.total}</td>
  <td class="mono"><span class="badge verified">${b.verified}</span></td>
  <td class="mono"><span class="badge unverified">${b.unverified} (${spoofPct}%)</span></td>
  <td class="mono"><span class="badge unverifiable">${b.unverifiable}</span></td>
</tr>`;
    })
    .join("\n");

  const spoofAsnRows = spoofing.topSpoofingAsns
    .map(
      (a) =>
        `<tr>
  <td class="mono"><a href="/traces?verified=unverified&amp;asn=${a.asn}">AS${a.asn}</a></td>
  <td>${escapeHtml(a.asOrg ?? "—")}</td>
  <td>${escapeHtml(a.bot)}</td>
  <td class="mono">${a.count}</td>
</tr>`,
    )
    .join("\n");

  const asnBreakdownRows = asnBreakdown
    .map(
      (a) =>
        `<tr>
  <td class="mono"><a href="/traces?asn=${a.asn}">AS${a.asn}</a></td>
  <td>${escapeHtml(a.asOrg ?? "—")}</td>
  <td class="mono">${a.total}</td>
  <td class="mono"><span class="badge verified">${a.verifiedBots}</span></td>
  <td class="mono"><span class="badge unverified">${a.spoofedBots}</span></td>
  <td class="mono">${a.datacenterBrowsers}</td>
  <td class="mono">${a.jsRan}</td>
</tr>`,
    )
    .join("\n");

  const protoList = network.byProtocol
    .map(
      (p) =>
        `<li><a href="/traces?proto=${encodeURIComponent(p.protocol)}">${escapeHtml(p.protocol)}</a>: <span class="mono">${p.count}</span></li>`,
    )
    .join("");
  const tlsList = network.byTls
    .map((t) => `<li>${escapeHtml(t.tls)}: <span class="mono">${t.count}</span></li>`)
    .join("");
  const countryList = network.topCountries
    .map(
      (c) =>
        `<li><a href="/traces?country=${encodeURIComponent(c.country)}">${escapeHtml(c.country)}</a>: <span class="mono">${c.count}</span></li>`,
    )
    .join("");
  const asnRows = network.topAsns
    .map(
      (a) =>
        `<tr>
  <td class="mono"><a href="/traces?asn=${a.asn}">AS${a.asn}</a></td>
  <td>${escapeHtml(a.asOrg ?? "—")}</td>
  <td class="mono">${a.count}</td>
  <td class="mono">${a.jsRan}</td>
</tr>`,
    )
    .join("\n");

  const secCatRows = securitySummary.byCategory
    .map(
      (c) =>
        `<li><a href="/security?category=${encodeURIComponent(c.category)}"><span class="badge sec">${escapeHtml(c.category)}</span></a>: <span class="mono">${c.hits} hits</span></li>`,
    )
    .join("");

  const cohortSection = cohorts.length
    ? `<h2>Daily cohort breakdown</h2>
${cohortDailyStackedSvg(cohorts)}`
    : "";

  const body = `
${quickLinks({})}
<section class="explainer">
<p>Analytics across <strong>${totalTraces}</strong> recorded trace(s) and <strong>${securitySummary.totalHits}</strong> security recon hit(s).
JSON API: <a href="/api/stats?window=${win}">/api/stats?window=${win}</a></p>
<nav class="quick-nav" aria-label="Report window"><div class="qn-pills">${winPills}</div></nav>
</section>

<h2>Daily activity trend</h2>
${dailyActivitySvg(series)}
${cohortSection}

<section id="matrix" class="heavy-section-deferred">
<h2>Crawler capability matrix</h2>
<p>Percentage of homepage traces per ${groupBy === "raw" ? "user agent" : "agent family"} that reached each probe stage.</p>
<nav class="quick-nav" aria-label="Matrix filters">
  <div class="qn-group">
    <span class="qn-label">Filter &amp; grouping</span>
    <div class="qn-pills">${filterPills} &middot; ${groupPills} &middot; ${hideEmptyToggle}</div>
  </div>
</nav>
${
  matrix.length
    ? `<div class="scrollx"><table>
<thead><tr><th scope="col">${groupBy === "raw" ? "User Agent" : "Agent Family"}</th><th scope="col">Traces</th>${matrixHeaders}</tr></thead>
<tbody>${matrixRows}</tbody>
</table></div>`
    : '<p class="empty">No traces match this matrix filter in this window.</p>'
}
</section>

<h2>Bot verification &amp; spoofing</h2>
${
  spoofing.bots.length
    ? `<div class="scrollx"><table>
<thead><tr><th scope="col">Bot family</th><th scope="col">Total</th><th scope="col">Verified</th><th scope="col">Spoofed</th><th scope="col">Unverifiable</th></tr></thead>
<tbody>${botRows}</tbody>
</table></div>`
    : '<p class="empty">No claimed bot traffic in this window.</p>'
}
${
  spoofing.topSpoofingAsns.length
    ? `<section id="spoof-asns" class="heavy-section-deferred">
<h3>Top ASNs spoofing bot user-agents</h3>
<div class="scrollx"><table>
<thead><tr><th scope="col">ASN</th><th scope="col">Organization</th><th scope="col">Claimed bot</th><th scope="col">Spoofs</th></tr></thead>
<tbody>${spoofAsnRows}</tbody>
</table></div>
</section>`
    : ""
}
${
  asnBreakdown.length
    ? `<section id="asn-breakdown" class="heavy-section-deferred">
<h3>ASN &times; spoofing &amp; datacenter breakdown</h3>
<div class="scrollx"><table>
<thead><tr><th scope="col">ASN</th><th scope="col">Organization</th><th scope="col">Traces</th><th scope="col">Verified bots</th><th scope="col">Spoofed bots</th><th scope="col">Datacenter browsers</th><th scope="col">JS ran</th></tr></thead>
<tbody>${asnBreakdownRows}</tbody>
</table></div>
</section>`
    : ""
}

<h2>Network, protocol &amp; recon summary</h2>
<div class="grid-2">
  <div class="stat-card">
    <h3>HTTP &amp; TLS protocols</h3>
    ${protoList ? `<ul>${protoList}</ul>` : '<p class="empty">No Cloudflare edge protocol telemetry yet.</p>'}
    ${tlsList ? `<p style="margin-top:0.6em"><strong>TLS:</strong></p><ul>${tlsList}</ul>` : ""}
  </div>
  <div class="stat-card">
    <h3>Top countries &amp; security recon</h3>
    ${countryList ? `<ul>${countryList}</ul>` : '<p class="empty">No country telemetry yet.</p>'}
    <p style="margin-top:0.6em"><a href="/security"><strong>Security recon (${securitySummary.totalHits} hits):</strong></a></p>
    ${secCatRows ? `<ul>${secCatRows}</ul>` : '<p class="empty">No security probes in this window.</p>'}
  </div>
</div>

${
  network.topAsns.length
    ? `<section id="top-asns" class="heavy-section-deferred">
<h3>Top ASNs</h3>
<div class="scrollx"><table>
<thead><tr><th scope="col">ASN</th><th scope="col">Organization</th><th scope="col">Traces</th><th scope="col">JS ran</th></tr></thead>
<tbody>${asnRows}</tbody>
</table></div>
</section>`
    : ""
}
`;
  return pageShell("reports · ua-tracer", body, "/reports");
}

const SEC_CATEGORY_COLORS: Record<string, string> = {
  secrets: "#c53030",
  "cms-exploit": "#c97a16",
  "admin-debug": "#1a56b0",
  "injection-traversal": "#7e22ce",
  "backup-archive": "#0f766e",
  "cloud-metadata": "#be185d",
};

function securityHourlySvg(hourly: SecurityProbeHourlyPoint[]): string {
  if (hourly.length === 0)
    return '<p class="empty">No hourly security recon activity in this window.</p>';
  const width = 720;
  const height = 170;
  const padLeft = 38;
  const padBottom = 26;
  const padTop = 16;
  const plotW = width - padLeft - 16;
  const plotH = height - padBottom - padTop;
  const maxVal = Math.max(...hourly.map((h) => h.hits), 1);
  const step = plotW / Math.max(hourly.length, 1);
  const barW = Math.max(4, Math.min(26, Math.floor(step * 0.7)));

  const bars = hourly
    .map((pt, i) => {
      const x = padLeft + i * step;
      const entries = Object.entries(pt.byCategory).filter(([, v]) => v > 0);
      let curY = padTop + plotH;
      let rects = "";
      if (entries.length > 0) {
        let accounted = 0;
        for (const [cat, val] of entries) {
          accounted += val;
          const h = Math.max(1, Math.round((val / maxVal) * plotH));
          curY -= h;
          const fill = SEC_CATEGORY_COLORS[cat] ?? "#6b7280";
          rects += `<rect x="${x}" y="${curY}" width="${barW}" height="${h}" fill="${fill}" rx="1"/>`;
        }
        if (pt.hits > accounted) {
          const rem = Math.max(1, Math.round(((pt.hits - accounted) / maxVal) * plotH));
          curY -= rem;
          rects += `<rect x="${x}" y="${curY}" width="${barW}" height="${rem}" fill="#6b7280" rx="1"/>`;
        }
      } else if (pt.hits > 0) {
        const h = Math.max(2, Math.round((pt.hits / maxVal) * plotH));
        rects = `<rect x="${x}" y="${padTop + plotH - h}" width="${barW}" height="${h}" fill="#c97a16" rx="1"/>`;
      }
      const hourLabel = new Date(pt.hourBucket * 3_600_000).toISOString().slice(5, 13);
      const label =
        i === 0 || i === hourly.length - 1 || i % Math.ceil(hourly.length / 6) === 0
          ? `<text x="${x + barW / 2}" y="${height - 8}" font-size="10" text-anchor="middle" fill="currentColor">${escapeHtml(hourLabel)}h</text>`
          : "";
      const catSummary = entries.map(([cat, v]) => `${cat}: ${v}`).join(", ");
      return `<g>
  <title>${escapeHtml(`${hourLabel}:00 UTC — ${pt.hits} hits, ${pt.events} bucket(s)${catSummary ? ` (${catSummary})` : ""}`)}</title>
  ${rects}
  ${label}
</g>`;
    })
    .join("\n");

  return `<div class="chart-box">
<svg viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="Hourly security probe spikes">
  <line x1="${padLeft}" y1="${padTop}" x2="${padLeft}" y2="${padTop + plotH}" stroke="currentColor" opacity="0.25"/>
  <line x1="${padLeft}" y1="${padTop + plotH}" x2="${width - 12}" y2="${padTop + plotH}" stroke="currentColor" opacity="0.25"/>
  <text x="${padLeft - 4}" y="${padTop + 6}" font-size="10" text-anchor="end" fill="currentColor">${maxVal}</text>
  <text x="${padLeft - 4}" y="${padTop + plotH}" font-size="10" text-anchor="end" fill="currentColor">0</text>
  ${bars}
</svg>
<p class="muted" style="font-size:0.82em;margin:0.4em 0 0">Hourly 404 recon spikes stacked by category (UTC)</p>
</div>`;
}

export function securityPageHtml(opts: {
  window: TimeWindow;
  summary: SecurityProbeSummary;
  probes: SecurityProbeRecord[];
  hourly: SecurityProbeHourlyPoint[];
  campaigns: SecurityProbeCampaign[];
  activeCategory?: string;
}): string {
  const { window: win, summary, probes, hourly, campaigns, activeCategory } = opts;

  const secHref = (w: TimeWindow, cat?: string) => {
    const params = new URLSearchParams();
    params.set("window", w);
    if (cat) params.set("category", cat);
    return `/security?${params.toString()}`;
  };

  const winPills = (["24h", "7d", "30d", "all"] as const)
    .map(
      (w) =>
        `<a class="qn-pill${win === w ? " qn-primary" : ""}" href="${escapeHtml(
          secHref(w, activeCategory),
        )}">${w === "all" ? "All time" : `Last ${w}`}</a>`,
    )
    .join(" ");

  const csvParams = new URLSearchParams();
  csvParams.set("format", "csv");
  csvParams.set("window", win);
  if (activeCategory) csvParams.set("category", activeCategory);
  const csvHref = `/api/security-probes?${csvParams.toString()}`;

  const jsonParams = new URLSearchParams();
  jsonParams.set("window", win);
  if (activeCategory) jsonParams.set("category", activeCategory);
  const jsonHref = `/api/security-probes?${jsonParams.toString()}`;

  const topCat = summary.byCategory[0]?.category ?? "—";
  const kpiCards = `
<div class="kpi-grid">
  <div class="kpi-card"><span class="kpi-label">Recon Hits</span><span class="kpi-val">${summary.totalHits}</span></div>
  <div class="kpi-card"><span class="kpi-label">Hourly Events</span><span class="kpi-val">${summary.uniqueEvents}</span></div>
  <div class="kpi-card"><span class="kpi-label">Scanner Campaigns</span><span class="kpi-val">${campaigns.length}</span></div>
  <div class="kpi-card"><span class="kpi-label">Top Category</span><span class="kpi-val" style="font-size:1.1em">${escapeHtml(topCat)}</span></div>
</div>`;

  const catPills = [
    `<a class="qn-pill${!activeCategory ? " qn-primary" : ""}" href="${escapeHtml(
      secHref(win),
    )}">All categories</a>`,
    ...summary.byCategory.map(
      (c) =>
        `<a class="qn-pill${activeCategory === c.category ? " qn-primary" : ""}" href="${escapeHtml(
          secHref(win, c.category),
        )}"><span class="badge sec">${escapeHtml(c.category)}</span> ${c.hits} hits (${c.events})</a>`,
    ),
  ].join(" ");

  const campaignRows = campaigns
    .slice(0, 60)
    .map((c) => {
      const asnHtml =
        c.asn !== null
          ? `<a href="/traces?asn=${c.asn}">AS${c.asn}</a>${c.asOrg ? ` ${escapeHtml(c.asOrg)}` : ""}`
          : '<span class="muted">unknown ASN</span>';
      const cats = c.categories
        .map((cat) => `<span class="badge sec">${escapeHtml(cat)}</span>`)
        .join(" ");
      const samples = c.samplePaths
        .slice(0, 5)
        .map((p) => `<code>${escapeHtml(p.slice(0, MAX_PROBE_PATH_CHARS))}</code>`)
        .join(" ");
      return `<tr>
  <td class="mono">${fmtTs(c.lastTs)}</td>
  <td><div class="mono">${escapeHtml(c.ip)}</div><div class="muted mono">${asnHtml}${
    c.country ? ` &middot; ${escapeHtml(c.country)}` : ""
  }</div></td>
  <td><span class="ua" title="${escapeHtml(c.ua)}">${escapeHtml(
    c.ua.slice(0, MAX_PROBE_UA_CHARS) || "—",
  )}</span></td>
  <td class="mono">${c.totalHits} hits / ${c.distinctPaths} path(s)</td>
  <td><div class="kinds-cell">${cats}</div></td>
  <td class="mono" style="word-break:break-all">${samples || '<span class="muted">—</span>'}</td>
</tr>`;
    })
    .join("\n");

  const topPathRows = summary.topPaths
    .map(
      (tp) => `<tr>
  <td class="mono" style="word-break:break-all">${escapeHtml(tp.path.slice(0, MAX_PROBE_PATH_CHARS))}</td>
  <td><span class="badge sec">${escapeHtml(tp.category)}</span></td>
  <td class="mono">${tp.hits}</td>
  <td class="mono">${tp.uniqueIps}</td>
</tr>`,
    )
    .join("\n");

  const topAsnRows = summary.topAsns
    .map(
      (a) => `<tr>
  <td class="mono"><a href="/traces?asn=${a.asn}">AS${a.asn}</a></td>
  <td>${escapeHtml(a.asOrg ?? "—")}</td>
  <td class="mono">${a.hits}</td>
  <td class="mono">${a.events}</td>
</tr>`,
    )
    .join("\n");

  const eventRows = probes
    .slice(0, 150)
    .map((sp) => {
      const pathFull = (sp.querySample ? `${sp.path}${sp.querySample}` : sp.path).slice(
        0,
        MAX_PROBE_PATH_CHARS,
      );
      const net = [
        sp.cf?.asn ? `AS${sp.cf.asn}` : "",
        sp.cf?.asOrg ?? "",
        sp.cf?.country ?? "",
        sp.cf?.httpProtocol ?? "",
      ]
        .filter(Boolean)
        .join(" · ");
      return `<tr>
  <td class="mono">${fmtTs(sp.lastTs)}</td>
  <td><span class="badge sec">${escapeHtml(sp.category)}</span> <span class="muted mono">${escapeHtml(sp.rule)}</span></td>
  <td class="mono" style="word-break:break-all"><span class="muted">${escapeHtml(sp.method)}</span> ${escapeHtml(pathFull)}</td>
  <td class="mono">${sp.hitCount}×</td>
  <td class="mono">${escapeHtml(sp.ip)}</td>
  <td><span class="ua" title="${escapeHtml(sp.ua)}">${escapeHtml(
    sp.ua.slice(0, MAX_PROBE_UA_CHARS) || "—",
  )}</span>${net ? `<div class="muted mono">${escapeHtml(net)}</div>` : ""}</td>
</tr>`;
    })
    .join("\n");

  const body = `
${quickLinks({})}
<section class="explainer">
<p>404 vulnerability-scanner &amp; recon sensor across <strong>${summary.totalHits}</strong> hit(s).
Export: <a href="${escapeHtml(csvHref)}">CSV</a> &middot; <a href="${escapeHtml(jsonHref)}">JSON</a></p>
<nav class="quick-nav" aria-label="Security window"><div class="qn-pills">${winPills}</div></nav>
</section>

${kpiCards}

<h2>Hourly recon spikes</h2>
${securityHourlySvg(hourly)}

<h2>Category breakdown</h2>
<nav class="quick-nav" aria-label="Security probe category filter"><div class="qn-pills">${catPills}</div></nav>

<section id="sec-campaigns" class="heavy-section-deferred">
<h2>Scanner campaigns</h2>
${
  campaigns.length
    ? `<div class="scrollx"><table>
<thead><tr><th scope="col">Last seen</th><th scope="col">Source IP &amp; ASN</th><th scope="col">User-Agent</th><th scope="col">Volume</th><th scope="col">Categories</th><th scope="col">Sample paths</th></tr></thead>
<tbody>${campaignRows}</tbody>
</table></div>`
    : '<p class="empty">No multi-path scanner campaigns detected in this window.</p>'
}
</section>

<div class="grid-2">
  <section id="sec-top-paths" class="stat-card heavy-section-deferred">
    <h3>Top probed paths</h3>
    ${
      summary.topPaths.length
        ? `<div class="scrollx"><table>
<thead><tr><th scope="col">Path</th><th scope="col">Category</th><th scope="col">Hits</th><th scope="col">IPs</th></tr></thead>
<tbody>${topPathRows}</tbody>
</table></div>`
        : '<p class="empty">No paths recorded.</p>'
    }
  </section>
  <section id="sec-top-asns" class="stat-card heavy-section-deferred">
    <h3>Top scanner ASNs</h3>
    ${
      summary.topAsns.length
        ? `<div class="scrollx"><table>
<thead><tr><th scope="col">ASN</th><th scope="col">Organization</th><th scope="col">Hits</th><th scope="col">Events</th></tr></thead>
<tbody>${topAsnRows}</tbody>
</table></div>`
        : '<p class="empty">No ASN telemetry recorded.</p>'
    }
  </section>
</div>

<section id="sec-events" class="heavy-section-deferred">
<h2>Recent recon events</h2>
${
  probes.length
    ? `<div class="scrollx"><table>
<thead><tr><th scope="col">Last seen</th><th scope="col">Category / rule</th><th scope="col">Request</th><th scope="col">Hits</th><th scope="col">IP</th><th scope="col">UA &amp; network</th></tr></thead>
<tbody>${eventRows}</tbody>
</table></div>`
    : `<p class="empty">No security recon events${
        activeCategory ? ` for category <code>${escapeHtml(activeCategory)}</code>` : ""
      }.</p>`
}
</section>
`;
  return pageShell("security · ua-tracer", body, "/security");
}

const EXTRA_CAPABILITY_STAGES: readonly { kind: AssetKind; label: string }[] = [
  { kind: "js-delayed", label: "Delayed JS" },
  { kind: "noscript-img", label: "Noscript img" },
  { kind: "shadow-img", label: "Shadow DOM" },
  { kind: "markdown-alt", label: "Markdown alt" },
  { kind: "speculation-prefetch", label: "Speculation" },
  { kind: "robots-disallowed", label: "Robots trap" },
];

function allCapabilityStages(): readonly { kind: AssetKind; label: string }[] {
  const seen = new Set<AssetKind>(MATRIX_STAGES.map((s) => s.kind));
  return [...MATRIX_STAGES, ...EXTRA_CAPABILITY_STAGES.filter((s) => !seen.has(s.kind))];
}

export function agentPageHtml(opts: {
  profile: AgentProfileReport;
  window: TimeWindow;
  otherFamilies: AgentFamilyInfo[];
}): string {
  const { profile, window: win, otherFamilies } = opts;
  const slug = profile.family.slug;
  const encodedSlug = encodeURIComponent(slug);
  const jsPct = profile.total > 0 ? Math.round((profile.jsRan / profile.total) * 100) : 0;

  const winPills = (["24h", "7d", "30d", "all"] as const)
    .map(
      (w) =>
        `<a class="qn-pill${win === w ? " qn-primary" : ""}" href="/agent/${escapeHtml(
          encodedSlug,
        )}?window=${w}">${w === "all" ? "All time" : `Last ${w}`}</a>`,
    )
    .join(" ");

  const compareLinks = otherFamilies
    .filter((f) => f.slug !== slug)
    .slice(0, 8)
    .map(
      (f) =>
        `<a class="qn-pill" href="/compare?a=${escapeHtml(encodedSlug)}&amp;b=${escapeHtml(
          encodeURIComponent(f.slug),
        )}&amp;window=${win}">vs ${escapeHtml(f.label)}</a>`,
    )
    .join(" ");

  const stages = allCapabilityStages();
  const progressBars = stages
    .map((stage) => {
      const cnt = profile.kindCounts[stage.kind] ?? 0;
      const pct = profile.total > 0 ? Math.round((cnt / profile.total) * 100) : 0;
      return `<div class="progress-row">
  <span>${escapeHtml(stage.label)}</span>
  <div class="progress-track" title="${cnt}/${profile.total} traces (${pct}%)"><div class="progress-fill" style="width:${pct}%"></div></div>
  <span class="mono">${pct}% (${cnt})</span>
</div>`;
    })
    .join("\n");

  const asnItems = profile.topAsns
    .map(
      (a) =>
        `<li><a href="/traces?asn=${a.asn}">AS${a.asn}</a> ${escapeHtml(a.asOrg ?? "—")}: <span class="mono">${a.count}</span></li>`,
    )
    .join("");
  const protoItems = profile.protocols
    .map((p) => `<li>${escapeHtml(p.protocol)}: <span class="mono">${p.count}</span></li>`)
    .join("");
  const anomalyItems = profile.anomalyCounts
    .map(
      (a) =>
        `<li><span class="badge anomaly">${escapeHtml(a.flag)}</span> <span class="mono">${a.count}</span></li>`,
    )
    .join("");

  const rawUaRows = profile.rawUas
    .map(
      (r) => `<tr>
  <td class="ua-cell"><a href="/traces?ua=${encodeURIComponent(r.ua)}"><code>${escapeHtml(
    r.ua || "(no user-agent)",
  )}</code></a></td>
  <td class="mono">${r.count}</td>
</tr>`,
    )
    .join("\n");

  const ogImageUrl = escapeHtml(`${CANONICAL_ORIGIN}/og/agent/${encodedSlug}.svg`);
  const extraHead = `
<meta property="og:title" content="${escapeHtml(`${profile.family.label} · ua-tracer`)}">
<meta property="og:description" content="${escapeHtml(`${profile.total} trace(s), ${jsPct}% JS execution, ${profile.avgAssets.toFixed(1)} avg assets`)}">
<meta property="og:type" content="website">
<meta property="og:url" content="${escapeHtml(`${CANONICAL_ORIGIN}/agent/${encodedSlug}`)}">
<meta property="og:image" content="${ogImageUrl}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="${escapeHtml(`${profile.family.label} · ua-tracer`)}">
<meta name="twitter:image" content="${ogImageUrl}">
`;

  const body = `
<p><a href="/reports">← reports</a> &middot; <a href="/compare?a=${escapeHtml(encodedSlug)}">compare this family</a></p>
<h2>${escapeHtml(profile.family.label)} <span class="badge meta">${escapeHtml(
    profile.family.category,
  )}</span></h2>
<nav class="quick-nav" aria-label="Agent profile controls">
  <div class="qn-group">
    <span class="qn-label">Window</span>
    <div class="qn-pills">${winPills}</div>
  </div>
  ${
    compareLinks
      ? `<div class="qn-group"><span class="qn-label">Compare ${escapeHtml(
          profile.family.label,
        )} with</span><div class="qn-pills">${compareLinks}</div></div>`
      : ""
  }
</nav>

<div class="kpi-grid">
  <div class="kpi-card"><span class="kpi-label">Total Traces</span><span class="kpi-val">${profile.total}</span></div>
  <div class="kpi-card"><span class="kpi-label">JS Execution</span><span class="kpi-val">${jsPct}%</span><span class="muted mono">${profile.jsRan}/${profile.total}</span></div>
  <div class="kpi-card"><span class="kpi-label">Avg Assets</span><span class="kpi-val">${profile.avgAssets.toFixed(1)}</span></div>
  <div class="kpi-card"><span class="kpi-label">IP Verification</span><div><span class="badge verified">${profile.verified}</span> <span class="badge unverified">${profile.unverified}</span> <span class="badge unverifiable">${profile.unverifiable}</span></div></div>
  <div class="kpi-card"><span class="kpi-label">Web Bot Auth</span><span class="kpi-val">${profile.webBotAuthCount}</span></div>
  <div class="kpi-card"><span class="kpi-label">Robots Compliance</span><div>${
    profile.robotsViolations === 0
      ? '<span class="badge yes">Compliant (0)</span>'
      : `<span class="badge unverified">⚠ ${profile.robotsViolations} violation(s)</span>`
  }</div></div>
</div>

<h2>Capability scorecard</h2>
<div class="progress-list">
${progressBars}
</div>

<div class="grid-2">
  <div class="stat-card">
    <h3>Top ASNs &amp; protocols</h3>
    ${asnItems ? `<ul>${asnItems}</ul>` : '<p class="empty">No ASN telemetry yet.</p>'}
    ${protoItems ? `<p style="margin-top:0.6em"><strong>HTTP protocols:</strong></p><ul>${protoItems}</ul>` : ""}
  </div>
  <div class="stat-card">
    <h3>Anomaly flags</h3>
    ${anomalyItems ? `<ul>${anomalyItems}</ul>` : '<p class="empty">No anomalies recorded.</p>'}
  </div>
</div>

<section id="raw-uas" class="heavy-section-deferred">
<h2>Raw User-Agent variants</h2>
${
  profile.rawUas.length
    ? `<div class="scrollx"><table>
<thead><tr><th scope="col">User-Agent</th><th scope="col">Traces</th></tr></thead>
<tbody>${rawUaRows}</tbody>
</table></div>`
    : '<p class="empty">No user-agent strings recorded in this window.</p>'
}
</section>

<section id="recent-traces" class="heavy-section-deferred">
<h2>Recent traces</h2>
${
  profile.recentTraces.length
    ? `<div class="scrollx"><table>
${REQ_TABLE_HEAD}
<tbody>${traceRows(profile.recentTraces)}</tbody>
</table></div>`
    : '<p class="empty">No recent traces for this agent family.</p>'
}
</section>
`;
  return pageShell(
    `${profile.family.label} · agent profile · ua-tracer`,
    body,
    `/agent/${encodedSlug}`,
    extraHead,
  );
}

function fmtMetricVal(val: number, unit: "pct" | "num"): string {
  if (unit === "pct") return `${Math.round(val)}%`;
  return Number.isInteger(val) ? String(val) : val.toFixed(1);
}

function fmtMetricDelta(a: number, b: number, unit: "pct" | "num"): { text: string; cls: string } {
  const diff = a - b;
  const abs = Math.abs(diff);
  if (abs < 0.05) return { text: "0", cls: "delta-even" };
  const sign = diff > 0 ? "+" : "−";
  const formatted =
    unit === "pct" ? `${Math.round(abs)} pp` : Number.isInteger(abs) ? String(abs) : abs.toFixed(1);
  return {
    text: `${sign}${formatted}`,
    cls: diff > 0 ? "delta-pos" : "delta-neg",
  };
}

export function comparePageHtml(opts: {
  comparison: CompareAgentsReport | null;
  slugA: string;
  slugB: string;
  window: TimeWindow;
  availableFamilies: AgentFamilyInfo[];
}): string {
  const { comparison, slugA, slugB, window: win, availableFamilies } = opts;

  const optionsFor = (selected: string) =>
    availableFamilies
      .map(
        (f) =>
          `<option value="${escapeHtml(f.slug)}"${f.slug === selected ? " selected" : ""}>${escapeHtml(
            f.label,
          )} (${escapeHtml(f.category)})</option>`,
      )
      .join("");

  const selectorForm = `
<form method="get" action="/compare" class="filter-bar">
  <select name="a" aria-label="Agent A">${optionsFor(slugA)}</select>
  <span class="muted">vs</span>
  <select name="b" aria-label="Agent B">${optionsFor(slugB)}</select>
  <select name="window" aria-label="Time window">
    ${(["24h", "7d", "30d", "all"] as const)
      .map(
        (w) =>
          `<option value="${w}"${win === w ? " selected" : ""}>${
            w === "all" ? "All time" : `Last ${w}`
          }</option>`,
      )
      .join("")}
  </select>
  <button type="submit">Compare</button>
  ${
    slugA && slugB
      ? `<a class="clear-filter" href="/compare?a=${escapeHtml(encodeURIComponent(slugB))}&amp;b=${escapeHtml(
          encodeURIComponent(slugA),
        )}&amp;window=${win}">Swap A ↔ B</a>`
      : ""
  }
</form>`;

  let content = "";
  if (!comparison) {
    content = `<section class="explainer">
<p>Select two agent families above to compare their asset fetching, JavaScript execution, verification rates, Web Bot Auth adoption, and robots compliance side by side.</p>
</section>`;
  } else {
    const { a, b, deltas } = comparison;
    const jsA = a.total > 0 ? Math.round((a.jsRan / a.total) * 100) : 0;
    const jsB = b.total > 0 ? Math.round((b.jsRan / b.total) * 100) : 0;

    const deltaRows = deltas
      .map((d) => {
        const delta = fmtMetricDelta(d.aValue, d.bValue, d.unit);
        return `<tr>
  <td><strong>${escapeHtml(d.label)}</strong></td>
  <td class="mono">${fmtMetricVal(d.aValue, d.unit)}</td>
  <td class="mono">${fmtMetricVal(d.bValue, d.unit)}</td>
  <td class="mono ${delta.cls}">${delta.text}</td>
</tr>`;
      })
      .join("\n");

    const stageRows = allCapabilityStages()
      .map((stage) => {
        const cntA = a.kindCounts[stage.kind] ?? 0;
        const cntB = b.kindCounts[stage.kind] ?? 0;
        const pctA = a.total > 0 ? Math.round((cntA / a.total) * 100) : 0;
        const pctB = b.total > 0 ? Math.round((cntB / b.total) * 100) : 0;
        const delta = fmtMetricDelta(pctA, pctB, "pct");
        return `<tr>
  <td>${escapeHtml(stage.label)}</td>
  <td class="mono ${heatClass(pctA)}" title="${cntA}/${a.total}">${pctA}% (${cntA})</td>
  <td class="mono ${heatClass(pctB)}" title="${cntB}/${b.total}">${pctB}% (${cntB})</td>
  <td class="mono ${delta.cls}">${delta.text}</td>
</tr>`;
      })
      .join("\n");

    content = `
<div class="grid-2">
  <div class="stat-card">
    <h3><a href="/agent/${escapeHtml(encodeURIComponent(a.family.slug))}?window=${win}">${escapeHtml(
      a.family.label,
    )}</a> <span class="badge meta">${escapeHtml(a.family.category)}</span></h3>
    <p class="mono" style="margin-bottom:0.3em">${a.total} traces &middot; ${jsA}% JS &middot; ${a.avgAssets.toFixed(1)} avg assets</p>
    <div><span class="badge verified">${a.verified} verified</span> <span class="badge unverified">${a.unverified} spoofed</span> <span class="badge meta">${a.webBotAuthCount} WBA</span></div>
  </div>
  <div class="stat-card">
    <h3><a href="/agent/${escapeHtml(encodeURIComponent(b.family.slug))}?window=${win}">${escapeHtml(
      b.family.label,
    )}</a> <span class="badge meta">${escapeHtml(b.family.category)}</span></h3>
    <p class="mono" style="margin-bottom:0.3em">${b.total} traces &middot; ${jsB}% JS &middot; ${b.avgAssets.toFixed(1)} avg assets</p>
    <div><span class="badge verified">${b.verified} verified</span> <span class="badge unverified">${b.unverified} spoofed</span> <span class="badge meta">${b.webBotAuthCount} WBA</span></div>
  </div>
</div>

<h2>Summary deltas</h2>
<div class="scrollx"><table>
<thead><tr><th scope="col">Metric</th><th scope="col">${escapeHtml(a.family.label)}</th><th scope="col">${escapeHtml(b.family.label)}</th><th scope="col">Delta (A − B)</th></tr></thead>
<tbody>${deltaRows}</tbody>
</table></div>

<h2>Capability matrix comparison</h2>
<div class="scrollx"><table>
<thead><tr><th scope="col">Stage</th><th scope="col">${escapeHtml(a.family.label)}</th><th scope="col">${escapeHtml(b.family.label)}</th><th scope="col">Delta (A − B)</th></tr></thead>
<tbody>${stageRows}</tbody>
</table></div>
`;
  }

  const body = `
${quickLinks({})}
<h2>Compare agent families</h2>
${selectorForm}
${content}
`;
  return pageShell("compare agents · ua-tracer", body, "/compare");
}

function svgText(raw: string, maxLen: number): string {
  // Strip ASCII control characters so XML 1.0 stays strictly valid on untrusted input.
  let clean = "";
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code >= 0x20 && code !== 0x7f) clean += raw[i];
  }
  const clipped = clean.length > maxLen ? `${clean.slice(0, maxLen - 1)}…` : clean;
  return escapeHtml(clipped);
}

export function traceOgSvg(trace: TraceRecord, hits: HitRecord[]): string {
  const family = classifyAgentFamily(trace.ua, trace.verified?.bot);
  const kinds = new Set(hits.map((h) => h.kind));
  const subCount = hits.filter((h) => h.kind !== "homepage").length;
  const jsRan = kinds.has("js-ran");
  const verLabel = trace.verified
    ? trace.verified.status === "verified"
      ? `Verified ${trace.verified.bot}`
      : trace.verified.status === "unverified"
        ? `Spoofed ${trace.verified.bot}?`
        : `${trace.verified.bot} unverifiable`
    : "Unclassified IP";

  const pills: Array<{ text: string; bg: string; fg: string }> = [
    { text: family.label, bg: "#e7eefb", fg: "#1a56b0" },
    {
      text: verLabel,
      bg:
        trace.verified?.status === "verified"
          ? "#d8f5d8"
          : trace.verified?.status === "unverified"
            ? "#f5dada"
            : "#f0eee6",
      fg:
        trace.verified?.status === "verified"
          ? "#14532d"
          : trace.verified?.status === "unverified"
            ? "#7f1d1d"
            : "#555555",
    },
    {
      text: jsRan ? "JS Executed" : "No JS",
      bg: jsRan ? "#d8f5d8" : "#f5dada",
      fg: jsRan ? "#14532d" : "#7f1d1d",
    },
    { text: `${subCount} assets`, bg: "#f0eee6", fg: "#1c1a17" },
  ];
  if (trace.cf?.asn) {
    pills.push({ text: `AS${trace.cf.asn}`, bg: "#f0eee6", fg: "#1c1a17" });
  }
  if (trace.webBotAuth?.present) {
    pills.push({
      text: trace.webBotAuth.verified === true ? "Web Bot Auth ✓" : "Web Bot Auth",
      bg: trace.webBotAuth.verified === true ? "#d8f5d8" : "#fef3c7",
      fg: trace.webBotAuth.verified === true ? "#14532d" : "#78350f",
    });
  }

  let pillX = 64;
  const pillSvg = pills
    .slice(0, 6)
    .map((p) => {
      const w = Math.max(104, Math.min(240, p.text.length * 10 + 28));
      if (pillX + w > 1136) return "";
      const x = pillX;
      pillX += w + 12;
      return `<rect x="${x}" y="290" width="${w}" height="40" rx="20" fill="${p.bg}" stroke="#d5d0c3" stroke-width="1"/>
  <text x="${x + w / 2}" y="316" font-family="-apple-system, BlinkMacSystemFont, sans-serif" font-size="16" font-weight="600" text-anchor="middle" fill="${p.fg}">${svgText(p.text, 24)}</text>`;
    })
    .join("\n  ");

  const stages: Array<{ kind: AssetKind; label: string }> = [
    { kind: "css", label: "CSS" },
    { kind: "css-bg", label: "CSS bg" },
    { kind: "iframe", label: "Iframe" },
    { kind: "js-ran", label: "JS ran" },
    { kind: "module-ran", label: "Module" },
    { kind: "fetch-ran", label: "Fetch" },
    { kind: "wasm-ran", label: "Wasm" },
    { kind: "worker-ran", label: "Worker" },
    { kind: "timing", label: "Timing" },
  ];
  const stageCards = stages
    .map((s, idx) => {
      const ok = kinds.has(s.kind);
      const x = 64 + idx * 119;
      return `<rect x="${x}" y="385" width="108" height="72" rx="8" fill="${ok ? "#d8f5d8" : "#f0eee6"}" stroke="${ok ? "#9fd9a0" : "#e3e0d6"}"/>
  <text x="${x + 54}" y="416" font-family="-apple-system, BlinkMacSystemFont, sans-serif" font-size="15" font-weight="700" text-anchor="middle" fill="${ok ? "#14532d" : "#777777"}">${ok ? "✓" : "—"}</text>
  <text x="${x + 54}" y="442" font-family="-apple-system, BlinkMacSystemFont, sans-serif" font-size="14" font-weight="600" text-anchor="middle" fill="${ok ? "#14532d" : "#666666"}">${svgText(s.label, 12)}</text>`;
    })
    .join("\n  ");

  return `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">
  <rect width="1200" height="630" fill="#fdfcf8"/>
  <rect x="28" y="28" width="1144" height="574" rx="16" fill="#ffffff" stroke="#e3e0d6" stroke-width="2"/>
  <text x="64" y="82" font-family="Georgia, serif" font-size="24" fill="#555555">ua-tracer &middot; Trace Report</text>
  <text x="1136" y="82" font-family="monospace" font-size="18" text-anchor="end" fill="#555555">${svgText(fmtTs(trace.ts), 32)}</text>
  <line x1="64" y1="104" x2="1136" y2="104" stroke="#e3e0d6" stroke-width="2"/>
  <text x="64" y="176" font-family="Georgia, serif" font-size="52" fill="#1c1a17">${svgText(uaHeadline(trace.ua), 34)}</text>
  <text x="64" y="230" font-family="monospace" font-size="20" fill="#555555">${svgText(trace.ua || "(no user-agent)", 84)}</text>
  ${pillSvg}
  ${stageCards}
  <line x1="64" y1="518" x2="1136" y2="518" stroke="#e3e0d6" stroke-width="2"/>
  <text x="64" y="562" font-family="monospace" font-size="20" fill="#1a56b0">${svgText(`${CANONICAL_HOST}/trace/${trace.id}`, 64)}</text>
  <text x="1136" y="562" font-family="-apple-system, BlinkMacSystemFont, sans-serif" font-size="18" text-anchor="end" fill="#555555">what does a user agent fetch, follow &amp; run?</text>
</svg>`;
}

export function agentOgSvg(profile: AgentProfileReport): string {
  const jsPct = profile.total > 0 ? Math.round((profile.jsRan / profile.total) * 100) : 0;
  const verPct = profile.total > 0 ? Math.round((profile.verified / profile.total) * 100) : 0;
  const kpis = [
    { label: "TRACES", value: String(profile.total) },
    { label: "JS EXEC", value: `${jsPct}%` },
    { label: "AVG ASSETS", value: profile.avgAssets.toFixed(1) },
    { label: "VERIFIED", value: `${verPct}%` },
  ];
  const kpiSvg = kpis
    .map((k, idx) => {
      const x = 64 + idx * 272;
      return `<rect x="${x}" y="205" width="252" height="104" rx="10" fill="#f0eee6" stroke="#e3e0d6"/>
  <text x="${x + 20}" y="238" font-family="-apple-system, BlinkMacSystemFont, sans-serif" font-size="15" font-weight="600" fill="#555555">${svgText(k.label, 16)}</text>
  <text x="${x + 20}" y="286" font-family="Georgia, serif" font-size="38" font-weight="700" fill="#1c1a17">${svgText(k.value, 16)}</text>`;
    })
    .join("\n  ");

  const barStages: Array<{ kind: AssetKind; label: string }> = [
    { kind: "css", label: "CSS" },
    { kind: "js-ran", label: "JS ran" },
    { kind: "module-ran", label: "Module" },
    { kind: "fetch-ran", label: "Fetch" },
    { kind: "wasm-ran", label: "Wasm" },
    { kind: "worker-ran", label: "Worker" },
  ];
  const barSvg = barStages
    .map((s, idx) => {
      const cnt = profile.kindCounts[s.kind] ?? 0;
      const pct = profile.total > 0 ? Math.round((cnt / profile.total) * 100) : 0;
      const col = idx % 2;
      const row = Math.floor(idx / 2);
      const x = 64 + col * 548;
      const y = 345 + row * 52;
      const fillW = Math.round((pct / 100) * 310);
      return `<text x="${x}" y="${y + 20}" font-family="-apple-system, BlinkMacSystemFont, sans-serif" font-size="18" font-weight="600" fill="#1c1a17">${svgText(s.label, 14)}</text>
  <rect x="${x + 115}" y="${y + 4}" width="310" height="22" rx="11" fill="#f0eee6" stroke="#e3e0d6"/>
  <rect x="${x + 115}" y="${y + 4}" width="${fillW}" height="22" rx="11" fill="#1a56b0"/>
  <text x="${x + 440}" y="${y + 21}" font-family="monospace" font-size="17" fill="#1c1a17">${pct}%</text>`;
    })
    .join("\n  ");

  return `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">
  <rect width="1200" height="630" fill="#fdfcf8"/>
  <rect x="28" y="28" width="1144" height="574" rx="16" fill="#ffffff" stroke="#e3e0d6" stroke-width="2"/>
  <text x="64" y="82" font-family="Georgia, serif" font-size="24" fill="#555555">ua-tracer &middot; Agent Profile</text>
  <rect x="946" y="54" width="190" height="36" rx="18" fill="#e7eefb" stroke="#b9cdf2"/>
  <text x="1041" y="78" font-family="-apple-system, BlinkMacSystemFont, sans-serif" font-size="16" font-weight="600" text-anchor="middle" fill="#1a56b0">${svgText(profile.family.category, 20)}</text>
  <line x1="64" y1="104" x2="1136" y2="104" stroke="#e3e0d6" stroke-width="2"/>
  <text x="64" y="172" font-family="Georgia, serif" font-size="52" fill="#1c1a17">${svgText(profile.family.label, 34)}</text>
  ${kpiSvg}
  ${barSvg}
  <line x1="64" y1="518" x2="1136" y2="518" stroke="#e3e0d6" stroke-width="2"/>
  <text x="64" y="562" font-family="monospace" font-size="20" fill="#1a56b0">${svgText(`${CANONICAL_HOST}/agent/${profile.family.slug}`, 64)}</text>
  <text x="1136" y="562" font-family="-apple-system, BlinkMacSystemFont, sans-serif" font-size="18" text-anchor="end" fill="#555555">capability scorecard</text>
</svg>`;
}
