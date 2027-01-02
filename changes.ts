// Verified-bot capability change detector, Atom XML feed builder, email (Cloudflare Email Sending)
// and SSRF-safe HMAC-SHA256 webhook subscriptions. Pure Cloudflare Worker code (no node:* imports).

import { prefersMarkdown } from "./markdown.ts";
import { isSafePublicHttpsUrl } from "./signals.ts";
import {
  type AssetKind,
  classifyAgentFamily,
  resolveAgentFamilyBySlug,
  shortId,
  type WebBotAuthInfo,
} from "./storage.ts";

export const ALERT_FROM_ADDRESS = "alerts@uatracer.com";
export const ALERT_FROM_NAME = "ua-tracer alerts";
export const DEFAULT_ORIGIN = "https://uatracer.com";

/** Timestamp when v2 probes launched in production (commit 8586d87, 2026-11-28T00:00:00Z). */
export const V2_PROBE_INTRODUCED_AT_MS = Date.UTC(2026, 10, 28);

export const DAY_MS = 24 * 60 * 60 * 1000;
export const RECENT_WINDOW_DAYS = 14;
export const BASELINE_WINDOW_DAYS = 30;
export const MIN_PROBE_AGE_DAYS = 14;
export const COOLDOWN_DAYS = 30;
export const MIN_RECENT_TRACES = 3;
export const MIN_BASELINE_TRACES = 3;
export const MIN_RATE_SHIFT_PP = 30;
export const MIN_BREAKTHROUGH_HITS = 2;

export const MAX_SUBS_PER_IP_HOUR = 5;
export const MAX_ACTIVE_SUBSCRIPTIONS = 500;
export const PENDING_RESEND_COOLDOWN_MS = 15 * 60 * 1000;
export const MAX_WEBHOOK_FAILURES = 5;
export const MAX_EMAILS_PER_RUN = 50;
export const MAX_WEBHOOKS_PER_RUN = 50;

export interface EmailSendPayload {
  to: string | string[];
  from: string;
  subject: string;
  html?: string;
  text?: string;
  headers?: Record<string, string>;
}

export interface EmailSenderBinding {
  send(message: EmailSendPayload): Promise<unknown>;
}

export interface TrackedKindSpec {
  kind: AssetKind;
  label: string;
  category: "execution" | "agent" | "rendering";
  major: boolean;
  breakthroughEligible: boolean;
  rareProbe: boolean;
  introducedAtMs: number;
}

export const TRACKED_CHANGE_KINDS: readonly TrackedKindSpec[] = [
  {
    kind: "js-ran",
    label: "JavaScript execution",
    category: "execution",
    major: true,
    breakthroughEligible: true,
    rareProbe: false,
    introducedAtMs: 0,
  },
  {
    kind: "module-ran",
    label: "ES module execution",
    category: "execution",
    major: true,
    breakthroughEligible: true,
    rareProbe: false,
    introducedAtMs: 0,
  },
  {
    kind: "js-delayed",
    label: "Delayed JS timers (1.5s)",
    category: "execution",
    major: true,
    breakthroughEligible: false,
    rareProbe: false,
    introducedAtMs: V2_PROBE_INTRODUCED_AT_MS,
  },
  {
    kind: "wasm-ran",
    label: "WebAssembly execution",
    category: "execution",
    major: true,
    breakthroughEligible: true,
    rareProbe: false,
    introducedAtMs: V2_PROBE_INTRODUCED_AT_MS,
  },
  {
    kind: "worker-ran",
    label: "Web Worker execution",
    category: "execution",
    major: true,
    breakthroughEligible: true,
    rareProbe: false,
    introducedAtMs: V2_PROBE_INTRODUCED_AT_MS,
  },
  {
    kind: "fetch-ran",
    label: "fetch() API execution",
    category: "execution",
    major: true,
    breakthroughEligible: true,
    rareProbe: false,
    introducedAtMs: V2_PROBE_INTRODUCED_AT_MS,
  },
  {
    kind: "webmcp-api",
    label: "WebMCP (navigator.modelContext)",
    category: "agent",
    major: true,
    breakthroughEligible: true,
    rareProbe: true,
    introducedAtMs: V2_PROBE_INTRODUCED_AT_MS,
  },
  {
    kind: "webmcp-tool",
    label: "WebMCP tool invocation",
    category: "agent",
    major: true,
    breakthroughEligible: true,
    rareProbe: true,
    introducedAtMs: V2_PROBE_INTRODUCED_AT_MS,
  },
  {
    kind: "agent-form",
    label: "Agent form actuation",
    category: "agent",
    major: true,
    breakthroughEligible: true,
    rareProbe: true,
    introducedAtMs: V2_PROBE_INTRODUCED_AT_MS,
  },
  {
    kind: "markdown-alt",
    label: "Markdown alternate link",
    category: "agent",
    major: true,
    breakthroughEligible: true,
    rareProbe: true,
    introducedAtMs: V2_PROBE_INTRODUCED_AT_MS,
  },
  {
    kind: "robots-disallowed",
    label: "robots.txt Disallow bypass",
    category: "agent",
    major: true,
    breakthroughEligible: true,
    rareProbe: true,
    introducedAtMs: V2_PROBE_INTRODUCED_AT_MS,
  },
  {
    kind: "css",
    label: "Stylesheets (CSS)",
    category: "rendering",
    major: false,
    breakthroughEligible: false,
    rareProbe: false,
    introducedAtMs: 0,
  },
  {
    kind: "css-font",
    label: "Webfonts (@font-face)",
    category: "rendering",
    major: false,
    breakthroughEligible: false,
    rareProbe: false,
    introducedAtMs: 0,
  },
  {
    kind: "iframe",
    label: "Nested <iframe> documents",
    category: "rendering",
    major: false,
    breakthroughEligible: false,
    rareProbe: false,
    introducedAtMs: 0,
  },
  {
    kind: "speculation-prefetch",
    label: "Speculation Rules prefetch",
    category: "rendering",
    major: false,
    breakthroughEligible: true,
    rareProbe: false,
    introducedAtMs: V2_PROBE_INTRODUCED_AT_MS,
  },
  {
    kind: "ws",
    label: "WebSocket connections",
    category: "rendering",
    major: false,
    breakthroughEligible: true,
    rareProbe: true,
    introducedAtMs: V2_PROBE_INTRODUCED_AT_MS,
  },
] as const;

const TRACKED_KIND_MAP = new Map<string, TrackedKindSpec>(
  TRACKED_CHANGE_KINDS.map((spec) => [spec.kind, spec]),
);

export function trackedKindSpec(kind: string): TrackedKindSpec | undefined {
  return TRACKED_KIND_MAP.get(kind);
}

export function warmingUpKinds(
  now = Date.now(),
  minProbeAgeMs = MIN_PROBE_AGE_DAYS * DAY_MS,
): TrackedKindSpec[] {
  return TRACKED_CHANGE_KINDS.filter(
    (spec) => spec.introducedAtMs > 0 && now - spec.introducedAtMs < minProbeAgeMs,
  );
}

export type ChangeType = "breakthrough" | "increase" | "decrease";
export type ChangeSeverity = "major" | "notable";

export interface CapabilityChangeRecord {
  id: string;
  detectedAt: number;
  familySlug: string;
  botName: string;
  kind: AssetKind;
  changeType: ChangeType;
  severity: ChangeSeverity;
  baselineRate: number;
  recentRate: number;
  baselineCount: number;
  baselineTotal: number;
  recentCount: number;
  recentTotal: number;
  deltaPp: number;
  windowDays: number;
  baselineDays: number;
  sampleTraceIds: string[];
  summary: string;
  dedupKey: string;
  notifiedAt: number | null;
}

interface VerifiedTraceSample {
  id: string;
  ts: number;
  familySlug: string;
  botName: string;
  kinds: Set<string>;
}

interface RawVerifiedTraceRow {
  id: string;
  ts: number;
  ua: string;
  bot_name: string | null;
  verified_status: string | null;
  js_ran: number;
  kinds_json: string;
  web_bot_auth_json: string | null;
  accept: string | null;
}

function parseJsonSafe<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function parseSample(row: RawVerifiedTraceRow): VerifiedTraceSample | null {
  const wba = row.web_bot_auth_json
    ? parseJsonSafe<WebBotAuthInfo | null>(row.web_bot_auth_json, null)
    : null;
  const isVerified = row.verified_status === "verified" || wba?.verified === true;
  if (!isVerified) return null;
  // The Markdown page has none of the tracked probes, so such a visit shows no change in behaviour.
  if (prefersMarkdown(row.accept)) return null;

  const family = classifyAgentFamily(row.ua, row.bot_name ?? wba?.agent ?? null);
  if (family.slug === "other" && !row.bot_name) return null;

  const botName =
    family.slug === "other-bots" || family.slug === "other"
      ? (row.bot_name ?? family.label)
      : family.label;

  const kindsList = parseJsonSafe<string[]>(row.kinds_json, []);
  const kinds = new Set<string>(Array.isArray(kindsList) ? kindsList : []);
  if (Number(row.js_ran) === 1) kinds.add("js-ran");

  return {
    id: row.id,
    ts: Number(row.ts),
    familySlug: family.slug,
    botName,
    kinds,
  };
}

async function loadVerifiedTraceSamples(
  db: D1Database,
  sinceMs: number,
  untilMs: number,
  limit = 5000,
): Promise<VerifiedTraceSample[]> {
  const [cidrRes, wbaRes] = await Promise.all([
    db
      .prepare(
        `SELECT id, ts, ua, bot_name, verified_status, js_ran, kinds_json, web_bot_auth_json,
                json_extract(headers_json, '$.accept') AS accept
         FROM traces
         WHERE verified_status = 'verified' AND ts >= ? AND ts <= ?
         ORDER BY ts DESC LIMIT ?`,
      )
      .bind(sinceMs, untilMs, limit)
      .all<RawVerifiedTraceRow>(),
    db
      .prepare(
        `SELECT id, ts, ua, bot_name, verified_status, js_ran, kinds_json, web_bot_auth_json,
                json_extract(headers_json, '$.accept') AS accept
         FROM traces
         WHERE web_bot_auth_json IS NOT NULL AND ts >= ? AND ts <= ?
         ORDER BY ts DESC LIMIT ?`,
      )
      .bind(sinceMs, untilMs, limit)
      .all<RawVerifiedTraceRow>(),
  ]);

  const seen = new Set<string>();
  const out: VerifiedTraceSample[] = [];
  for (const row of [...cidrRes.results, ...wbaRes.results]) {
    if (seen.has(row.id)) continue;
    seen.add(row.id);
    const sample = parseSample(row);
    if (sample) out.push(sample);
  }
  out.sort((a, b) => b.ts - a.ts);
  return out;
}

async function loadCorpusKindFirstSeen(
  db: D1Database,
  untilMs: number,
): Promise<Map<string, number>> {
  const gatedSpecs = TRACKED_CHANGE_KINDS.filter((s) => s.introducedAtMs > 0 && !s.rareProbe);
  const firstSeen = new Map<string, number>();

  await Promise.all(
    gatedSpecs.map(async (spec) => {
      if (untilMs < spec.introducedAtMs) return;
      const row = await db
        .prepare(
          `SELECT ts
           FROM traces
           WHERE ts >= ? AND ts <= ? AND instr(kinds_json, ?) > 0
           ORDER BY ts ASC
           LIMIT 1`,
        )
        .bind(spec.introducedAtMs, untilMs, JSON.stringify(spec.kind))
        .first<{ ts: number }>();
      if (row && row.ts !== null && row.ts !== undefined) {
        firstSeen.set(spec.kind, Number(row.ts));
      }
    }),
  );
  return firstSeen;
}

function isKindEligible(
  spec: TrackedKindSpec,
  now: number,
  firstSeenByKind: Map<string, number>,
  minProbeAgeMs: number,
): boolean {
  if (spec.introducedAtMs > 0) {
    if (now - spec.introducedAtMs < minProbeAgeMs) return false;
    if (!spec.rareProbe) {
      const firstSeen = firstSeenByKind.get(spec.kind);
      if (firstSeen === undefined || now - firstSeen < minProbeAgeMs) return false;
    }
  }
  return true;
}

export interface DetectChangesOptions {
  now?: number;
  recentDays?: number;
  baselineDays?: number;
  minProbeAgeDays?: number;
  cooldownDays?: number;
  minRecentTraces?: number;
  minBaselineTraces?: number;
  minDeltaPp?: number;
  minBreakthroughHits?: number;
  markNotified?: boolean;
}

interface CandidateChange {
  detectedAt: number;
  familySlug: string;
  botName: string;
  kind: AssetKind;
  changeType: ChangeType;
  severity: ChangeSeverity;
  baselineRate: number;
  recentRate: number;
  baselineCount: number;
  baselineTotal: number;
  recentCount: number;
  recentTotal: number;
  deltaPp: number;
  windowDays: number;
  baselineDays: number;
  sampleTraceIds: string[];
  summary: string;
  dedupKey: string;
}

function evaluateWindowChanges(
  samples: readonly VerifiedTraceSample[],
  firstSeenByKind: Map<string, number>,
  params: {
    now: number;
    recentDays: number;
    baselineDays: number;
    minProbeAgeMs: number;
    cooldownMs: number;
    minRecentTraces: number;
    minBaselineTraces: number;
    minDeltaPp: number;
    minBreakthroughHits: number;
  },
): CandidateChange[] {
  const recentStart = params.now - params.recentDays * DAY_MS;
  const baselineStart = recentStart - params.baselineDays * DAY_MS;

  const byFamily = new Map<
    string,
    { botName: string; recent: VerifiedTraceSample[]; baseline: VerifiedTraceSample[] }
  >();

  for (const s of samples) {
    if (s.ts > params.now || s.ts < baselineStart) continue;
    let bucket = byFamily.get(s.familySlug);
    if (!bucket) {
      bucket = { botName: s.botName, recent: [], baseline: [] };
      byFamily.set(s.familySlug, bucket);
    }
    if (s.ts >= recentStart) {
      bucket.recent.push(s);
    } else {
      bucket.baseline.push(s);
    }
  }

  const bucketIndex = Math.floor(params.now / params.cooldownMs);
  const candidates: CandidateChange[] = [];

  for (const [familySlug, group] of byFamily) {
    if (group.recent.length < params.minBreakthroughHits) continue;
    if (group.baseline.length < params.minBaselineTraces) continue;

    for (const spec of TRACKED_CHANGE_KINDS) {
      if (!isKindEligible(spec, params.now, firstSeenByKind, params.minProbeAgeMs)) {
        continue;
      }

      const baselineSlice =
        spec.introducedAtMs > 0
          ? group.baseline.filter((s) => s.ts >= spec.introducedAtMs)
          : group.baseline;
      const baselineTotal = baselineSlice.length;
      if (baselineTotal < params.minBaselineTraces) continue;

      const recentSlice = group.recent;
      const recentTotal = recentSlice.length;
      const baselineCount = baselineSlice.filter((s) => s.kinds.has(spec.kind)).length;
      const recentCount = recentSlice.filter((s) => s.kinds.has(spec.kind)).length;

      const baselineRate = baselineCount / baselineTotal;
      const recentRate = recentCount / recentTotal;
      const deltaPp = Math.round((recentRate - baselineRate) * 100);
      const basePct = Math.round(baselineRate * 100);
      const recPct = Math.round(recentRate * 100);

      let changeType: ChangeType | null = null;
      let severity: ChangeSeverity = "notable";
      let summary = "";

      if (
        spec.breakthroughEligible &&
        baselineCount === 0 &&
        recentCount >= params.minBreakthroughHits
      ) {
        changeType = "breakthrough";
        severity = "major";
        summary = `${group.botName} executed ${spec.label} for the first time in verified traces (${recentCount}/${recentTotal} recent vs 0/${baselineTotal} prior).`;
      } else if (recentTotal >= params.minRecentTraces && Math.abs(deltaPp) >= params.minDeltaPp) {
        changeType = deltaPp > 0 ? "increase" : "decrease";
        severity = spec.major || Math.abs(deltaPp) >= 50 ? "major" : "notable";
        const verb = deltaPp > 0 ? "jumped" : "dropped";
        const signed = deltaPp > 0 ? `+${deltaPp}` : `${deltaPp}`;
        summary = `${group.botName} ${spec.label} ${verb} from ${basePct}% (${baselineCount}/${baselineTotal}) to ${recPct}% (${recentCount}/${recentTotal}) (${signed} pp).`;
      }

      if (!changeType) continue;

      const wantPresent = changeType !== "decrease";
      const evidenceTraces = recentSlice
        .filter((s) => s.kinds.has(spec.kind) === wantPresent)
        .slice(0, 5)
        .map((s) => s.id);

      candidates.push({
        detectedAt: params.now,
        familySlug,
        botName: group.botName,
        kind: spec.kind,
        changeType,
        severity,
        baselineRate,
        recentRate,
        baselineCount,
        baselineTotal,
        recentCount,
        recentTotal,
        deltaPp,
        windowDays: params.recentDays,
        baselineDays: params.baselineDays,
        sampleTraceIds: evidenceTraces,
        summary,
        dedupKey: `${familySlug}:${spec.kind}:${changeType}:${bucketIndex}`,
      });
    }
  }

  candidates.sort((a, b) => Math.abs(b.deltaPp) - Math.abs(a.deltaPp));
  return candidates;
}

async function insertChangeCandidates(
  db: D1Database,
  candidates: CandidateChange[],
  opts: { now: number; cooldownMs: number; notifiedAt: number | null },
): Promise<CapabilityChangeRecord[]> {
  if (candidates.length === 0) return [];

  const cooldownStart = opts.now - opts.cooldownMs;
  const recentRows = await db
    .prepare(
      `SELECT family_slug, kind, change_type, MAX(detected_at) AS last_at
       FROM capability_changes
       WHERE detected_at >= ?
       GROUP BY family_slug, kind, change_type`,
    )
    .bind(cooldownStart)
    .all<{ family_slug: string; kind: string; change_type: string; last_at: number }>();

  const cooledKeys = new Set<string>(
    recentRows.results.map((r) => `${r.family_slug}:${r.kind}:${r.change_type}`),
  );

  const inserted: CapabilityChangeRecord[] = [];
  for (const c of candidates) {
    const cooldownKey = `${c.familySlug}:${c.kind}:${c.changeType}`;
    if (cooledKeys.has(cooldownKey)) continue;

    const id = shortId();
    const res = await db
      .prepare(
        `INSERT OR IGNORE INTO capability_changes (
           id, detected_at, family_slug, bot_name, kind, change_type, severity,
           baseline_rate, recent_rate, baseline_count, baseline_total,
           recent_count, recent_total, delta_pp, window_days, baseline_days,
           sample_trace_ids_json, summary, dedup_key, notified_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        c.detectedAt,
        c.familySlug,
        c.botName,
        c.kind,
        c.changeType,
        c.severity,
        c.baselineRate,
        c.recentRate,
        c.baselineCount,
        c.baselineTotal,
        c.recentCount,
        c.recentTotal,
        c.deltaPp,
        c.windowDays,
        c.baselineDays,
        JSON.stringify(c.sampleTraceIds),
        c.summary,
        c.dedupKey,
        opts.notifiedAt,
      )
      .run();

    if (Number(res.meta?.changes ?? 0) > 0) {
      cooledKeys.add(cooldownKey);
      inserted.push({
        id,
        ...c,
        notifiedAt: opts.notifiedAt,
      });
    }
  }
  return inserted;
}

export async function detectCapabilityChanges(
  db: D1Database,
  opts: DetectChangesOptions = {},
): Promise<{ detected: CapabilityChangeRecord[]; inserted: number }> {
  const now = opts.now ?? Date.now();
  const recentDays = opts.recentDays ?? RECENT_WINDOW_DAYS;
  const baselineDays = opts.baselineDays ?? BASELINE_WINDOW_DAYS;
  const minProbeAgeMs = (opts.minProbeAgeDays ?? MIN_PROBE_AGE_DAYS) * DAY_MS;
  const cooldownMs = (opts.cooldownDays ?? COOLDOWN_DAYS) * DAY_MS;
  const minRecentTraces = opts.minRecentTraces ?? MIN_RECENT_TRACES;
  const minBaselineTraces = opts.minBaselineTraces ?? MIN_BASELINE_TRACES;
  const minDeltaPp = opts.minDeltaPp ?? MIN_RATE_SHIFT_PP;
  const minBreakthroughHits = opts.minBreakthroughHits ?? MIN_BREAKTHROUGH_HITS;

  const sinceMs = now - (recentDays + baselineDays) * DAY_MS;
  const [samples, firstSeenByKind] = await Promise.all([
    loadVerifiedTraceSamples(db, sinceMs, now),
    loadCorpusKindFirstSeen(db, now),
  ]);

  const candidates = evaluateWindowChanges(samples, firstSeenByKind, {
    now,
    recentDays,
    baselineDays,
    minProbeAgeMs,
    cooldownMs,
    minRecentTraces,
    minBaselineTraces,
    minDeltaPp,
    minBreakthroughHits,
  });

  const detected = await insertChangeCandidates(db, candidates, {
    now,
    cooldownMs,
    notifiedAt: opts.markNotified ? now : null,
  });
  return { detected, inserted: detected.length };
}

export async function scanHistoricalChanges(
  db: D1Database,
  opts: DetectChangesOptions = {},
): Promise<{ inserted: number; scannedWindows: number }> {
  const now = opts.now ?? Date.now();
  const recentDays = opts.recentDays ?? RECENT_WINDOW_DAYS;
  const baselineDays = opts.baselineDays ?? BASELINE_WINDOW_DAYS;
  const minProbeAgeMs = (opts.minProbeAgeDays ?? MIN_PROBE_AGE_DAYS) * DAY_MS;
  const cooldownMs = (opts.cooldownDays ?? COOLDOWN_DAYS) * DAY_MS;
  const minRecentTraces = opts.minRecentTraces ?? MIN_RECENT_TRACES;
  const minBaselineTraces = opts.minBaselineTraces ?? MIN_BASELINE_TRACES;
  const minDeltaPp = opts.minDeltaPp ?? MIN_RATE_SHIFT_PP;
  const minBreakthroughHits = opts.minBreakthroughHits ?? MIN_BREAKTHROUGH_HITS;

  const [samples, firstSeenByKind] = await Promise.all([
    loadVerifiedTraceSamples(db, 0, now, 10000),
    loadCorpusKindFirstSeen(db, now),
  ]);

  if (samples.length < minRecentTraces + minBaselineTraces) {
    return { inserted: 0, scannedWindows: 0 };
  }

  let minTs = Infinity;
  for (const s of samples) {
    if (s.ts < minTs) minTs = s.ts;
  }
  const fullWindowMs = (recentDays + baselineDays) * DAY_MS;
  const startStep = minTs + fullWindowMs;
  const endStep = now;
  if (startStep > endStep) {
    return { inserted: 0, scannedWindows: 0 };
  }

  const lastByKey = new Map<string, number>();
  let totalInserted = 0;
  let scannedWindows = 0;
  const stepMs = 7 * DAY_MS;

  for (let stepTs = startStep; stepTs <= endStep; stepTs += stepMs) {
    scannedWindows++;
    const candidates = evaluateWindowChanges(samples, firstSeenByKind, {
      now: stepTs,
      recentDays,
      baselineDays,
      minProbeAgeMs,
      cooldownMs,
      minRecentTraces,
      minBaselineTraces,
      minDeltaPp,
      minBreakthroughHits,
    });

    const filtered: CandidateChange[] = [];
    for (const c of candidates) {
      const k = `${c.familySlug}:${c.kind}:${c.changeType}`;
      const prev = lastByKey.get(k);
      if (prev !== undefined && stepTs - prev < cooldownMs) continue;
      lastByKey.set(k, stepTs);
      filtered.push(c);
    }
    if (filtered.length > 0) {
      const added = await insertChangeCandidates(db, filtered, {
        now: stepTs,
        cooldownMs,
        notifiedAt: stepTs,
      });
      totalInserted += added.length;
    }
  }

  return { inserted: totalInserted, scannedWindows };
}

export async function scanHistoricalChangesIfNeeded(
  db: D1Database,
  now = Date.now(),
): Promise<{ ran: boolean; inserted: number }> {
  const marker = await db
    .prepare("SELECT status_json FROM repair_status WHERE id = 'changes_seeded'")
    .first<{ status_json: string }>();
  if (marker) return { ran: false, inserted: 0 };

  const existing = await db
    .prepare("SELECT COUNT(*) AS c FROM capability_changes")
    .first<{ c: number }>();
  let inserted = 0;
  if (Number(existing?.c ?? 0) === 0) {
    const res = await scanHistoricalChanges(db, { now });
    inserted = res.inserted;
  }

  await db
    .prepare(
      `INSERT INTO repair_status (id, status_json)
       VALUES ('changes_seeded', ?)
       ON CONFLICT(id) DO UPDATE SET status_json = excluded.status_json`,
    )
    .bind(JSON.stringify({ ts: now, inserted }))
    .run();

  return { ran: true, inserted };
}

interface RawChangeRow {
  id: string;
  detected_at: number;
  family_slug: string;
  bot_name: string;
  kind: string;
  change_type: string;
  severity: string;
  baseline_rate: number;
  recent_rate: number;
  baseline_count: number;
  baseline_total: number;
  recent_count: number;
  recent_total: number;
  delta_pp: number;
  window_days: number;
  baseline_days: number;
  sample_trace_ids_json: string;
  summary: string;
  dedup_key: string;
  notified_at: number | null;
}

function rowToChangeRecord(r: RawChangeRow): CapabilityChangeRecord {
  return {
    id: r.id,
    detectedAt: Number(r.detected_at),
    familySlug: r.family_slug,
    botName: r.bot_name,
    kind: r.kind as AssetKind,
    changeType: (r.change_type === "breakthrough" || r.change_type === "decrease"
      ? r.change_type
      : "increase") as ChangeType,
    severity: r.severity === "major" ? "major" : "notable",
    baselineRate: Number(r.baseline_rate),
    recentRate: Number(r.recent_rate),
    baselineCount: Number(r.baseline_count),
    baselineTotal: Number(r.baseline_total),
    recentCount: Number(r.recent_count),
    recentTotal: Number(r.recent_total),
    deltaPp: Number(r.delta_pp),
    windowDays: Number(r.window_days),
    baselineDays: Number(r.baseline_days),
    sampleTraceIds: parseJsonSafe<string[]>(r.sample_trace_ids_json, []),
    summary: r.summary,
    dedupKey: r.dedup_key,
    notifiedAt:
      r.notified_at !== null && r.notified_at !== undefined ? Number(r.notified_at) : null,
  };
}

export interface ListChangesFilters {
  family?: string;
  severity?: ChangeSeverity;
  changeType?: ChangeType;
  limit?: number;
  offset?: number;
  now?: number;
}

export async function listCapabilityChanges(
  db: D1Database,
  filters: ListChangesFilters = {},
): Promise<{
  total: number;
  changes: CapabilityChangeRecord[];
  warmingUpKinds: TrackedKindSpec[];
}> {
  const now = filters.now ?? Date.now();
  const limit = Math.min(Math.max(1, filters.limit ?? 50), 100);
  const offset = Math.max(0, filters.offset ?? 0);
  const where: string[] = [];
  const params: unknown[] = [];

  if (filters.family && resolveAgentFamilyBySlug(filters.family)) {
    where.push("family_slug = ?");
    params.push(filters.family.toLowerCase());
  }
  if (filters.severity === "major" || filters.severity === "notable") {
    where.push("severity = ?");
    params.push(filters.severity);
  }
  if (
    filters.changeType === "breakthrough" ||
    filters.changeType === "increase" ||
    filters.changeType === "decrease"
  ) {
    where.push("change_type = ?");
    params.push(filters.changeType);
  }

  const clause = where.length > 0 ? `WHERE ${where.join(" AND ")}` : "";
  const countRow = await db
    .prepare(`SELECT COUNT(*) AS c FROM capability_changes ${clause}`)
    .bind(...params)
    .first<{ c: number }>();
  const rows = await db
    .prepare(
      `SELECT id, detected_at, family_slug, bot_name, kind, change_type, severity,
              baseline_rate, recent_rate, baseline_count, baseline_total,
              recent_count, recent_total, delta_pp, window_days, baseline_days,
              sample_trace_ids_json, summary, dedup_key, notified_at
       FROM capability_changes ${clause}
       ORDER BY detected_at DESC, ABS(delta_pp) DESC, id ASC
       LIMIT ? OFFSET ?`,
    )
    .bind(...params, limit, offset)
    .all<RawChangeRow>();

  return {
    total: Number(countRow?.c ?? 0),
    changes: rows.results.map(rowToChangeRecord),
    warmingUpKinds: warmingUpKinds(now),
  };
}

function escapeXml(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

function escapeEmailHtml(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function changesAtomXml(
  changes: readonly CapabilityChangeRecord[],
  origin = DEFAULT_ORIGIN,
  now = Date.now(),
): string {
  const updatedMs = changes.length > 0 ? Math.max(...changes.map((c) => c.detectedAt)) : now;
  const updatedIso = new Date(updatedMs).toISOString();
  const entries = changes
    .map((c) => {
      const spec = trackedKindSpec(c.kind);
      const kindLabel = spec?.label ?? c.kind;
      const signed = c.deltaPp > 0 ? `+${c.deltaPp}` : `${c.deltaPp}`;
      const title =
        c.changeType === "breakthrough"
          ? `${c.botName}: breakthrough in ${kindLabel}`
          : `${c.botName}: ${kindLabel} (${signed} pp)`;
      const entryUrl = `${origin}/changes#change-${encodeURIComponent(c.id)}`;
      const published = new Date(c.detectedAt).toISOString();
      const traceLinks = c.sampleTraceIds
        .map(
          (tid) =>
            `<li><a href="${escapeXml(`${origin}/trace/${tid}`)}">${escapeXml(
              `${origin}/trace/${tid}`,
            )}</a></li>`,
        )
        .join("");
      const contentHtml = `<p>${escapeEmailHtml(c.summary)}</p><p>Bot profile: <a href="${escapeXml(
        `${origin}/agent/${c.familySlug}`,
      )}">${escapeEmailHtml(c.botName)}</a></p>${
        traceLinks ? `<p>Recent evidence traces:</p><ul>${traceLinks}</ul>` : ""
      }`;

      return `  <entry>
    <id>urn:uatracer:change:${escapeXml(c.id)}</id>
    <title>${escapeXml(title)}</title>
    <link href="${escapeXml(entryUrl)}" rel="alternate" type="text/html"/>
    <published>${published}</published>
    <updated>${published}</updated>
    <category term="${escapeXml(c.familySlug)}" label="${escapeXml(c.botName)}"/>
    <category term="${escapeXml(c.severity)}"/>
    <category term="${escapeXml(c.changeType)}"/>
    <summary>${escapeXml(c.summary)}</summary>
    <content type="html">${escapeXml(contentHtml)}</content>
  </entry>`;
    })
    .join("\n");

  return `<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <id>${escapeXml(`${origin}/changes.xml`)}</id>
  <title>ua-tracer — Verified Bot Capability Changes</title>
  <subtitle>Automated detector tracking capability shifts and execution breakthroughs among CIDR and Web Bot Auth verified crawlers.</subtitle>
  <link href="${escapeXml(`${origin}/changes.xml`)}" rel="self" type="application/atom+xml"/>
  <link href="${escapeXml(`${origin}/changes`)}" rel="alternate" type="text/html"/>
  <updated>${updatedIso}</updated>
  <author><name>ua-tracer</name></author>
${entries}
</feed>
`;
}

// ---------------------------------------------------------------------------
// Subscriptions & Notifications (Email + HMAC Webhooks)
// ---------------------------------------------------------------------------

const EMAIL_RE =
  /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const TOKEN_RE = /^[A-Za-z0-9_-]{16,128}$/;

export function validateEmailAddress(raw: string): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed || trimmed.length > 254) return null;
  if (/[\s<>,;"'\\\r\n\0]/.test(trimmed)) return null;
  const atIdx = trimmed.indexOf("@");
  if (atIdx <= 0 || atIdx > 64) return null;
  return EMAIL_RE.test(trimmed) ? trimmed : null;
}

export function validateWebhookUrl(raw: string): string | null {
  if (typeof raw !== "string" || raw.trim().length > 512) return null;
  const safe = isSafePublicHttpsUrl(raw);
  if (!safe) return null;
  const host = safe.hostname.toLowerCase();
  if (host === "uatracer.com" || host.endsWith(".uatracer.com") || host.endsWith(".workers.dev")) {
    return null;
  }
  return safe.toString();
}

export function parseBotFilter(raw: string | string[] | null | undefined): {
  ok: boolean;
  value: string | null;
  invalid?: string;
} {
  if (raw === undefined || raw === null) return { ok: true, value: null };
  const tokens = (Array.isArray(raw) ? raw.join(",") : String(raw))
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s.length > 0 && s !== "all");
  if (tokens.length === 0) return { ok: true, value: null };

  const unique: string[] = [];
  for (const tok of tokens) {
    if (tok === "other" || !resolveAgentFamilyBySlug(tok)) {
      return { ok: false, value: null, invalid: tok };
    }
    if (!unique.includes(tok)) unique.push(tok);
  }
  unique.sort();
  return { ok: true, value: unique.slice(0, 10).join(",") };
}

export async function hashPeerIp(ip: string | null | undefined): Promise<string | null> {
  const clean = ip?.trim();
  if (!clean || clean === "unknown") return null;
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(clean));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function randomSecretToken(byteLen = 24): string {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

function randomHexSecret(byteLen = 24): string {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function signWebhookPayload(
  secret: string,
  timestampSec: number,
  bodyText: string,
): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(`${timestampSec}.${bodyText}`),
  );
  const hex = [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `sha256=${hex}`;
}

export function buildWebhookPayload(
  event: "subscription.verify" | "capability.changes",
  changes: readonly CapabilityChangeRecord[],
  origin: string,
  unsubscribeUrl: string,
  detectedAt = Date.now(),
): Record<string, unknown> {
  const summaryText =
    event === "subscription.verify"
      ? `ua-tracer webhook verification succeeded. Manage/unsubscribe: ${unsubscribeUrl}`
      : [
          `ua-tracer detected ${changes.length} verified bot capability change${changes.length === 1 ? "" : "s"}:`,
          ...changes.slice(0, 6).map((c) => `• ${c.summary} (${origin}/changes#change-${c.id})`),
          changes.length > 6 ? `…and ${changes.length - 6} more at ${origin}/changes` : "",
        ]
          .filter(Boolean)
          .join("\n")
          .slice(0, 1500);

  return {
    event,
    site: origin,
    detected_at: new Date(detectedAt).toISOString(),
    text: summaryText,
    content: summaryText,
    changes: changes.map((c) => ({
      id: c.id,
      detected_at: new Date(c.detectedAt).toISOString(),
      bot_name: c.botName,
      family_slug: c.familySlug,
      kind: c.kind,
      change_type: c.changeType,
      severity: c.severity,
      baseline_rate: c.baselineRate,
      recent_rate: c.recentRate,
      baseline_count: c.baselineCount,
      baseline_total: c.baselineTotal,
      recent_count: c.recentCount,
      recent_total: c.recentTotal,
      delta_pp: c.deltaPp,
      summary: c.summary,
      url: `${origin}/changes#change-${c.id}`,
      evidence_traces: c.sampleTraceIds.map((tid) => `${origin}/trace/${tid}`),
    })),
    unsubscribe_url: unsubscribeUrl,
  };
}

export interface CreateSubscriptionInput {
  channel: string;
  target: string;
  botFilter?: string | string[] | null;
  /**
   * Alert topics, e.g. `["changes", "spoofing"]`. When given, they are saved every time this call
   * creates or re-arms a subscription (unchecked topics are cleared). An already-active email
   * subscription is left as it is, so the response cannot reveal whether an address is subscribed.
   */
  topics?: readonly string[];
}

export const SUBSCRIPTION_TOPICS = ["changes", "spoofing"] as const;

// Topics live in their own table, not a column on change_subscriptions, so the Worker can create
// it on first use and the migration (CREATE TABLE IF NOT EXISTS) stays safe to run afterwards.
export const SUBSCRIPTION_TOPICS_SQL = `CREATE TABLE IF NOT EXISTS subscription_topics (
  subscription_id TEXT PRIMARY KEY,
  topics TEXT NOT NULL,
  updated_at INTEGER NOT NULL
)`;

/** Save the alert topics for a subscription. Unknown topics are dropped. */
export async function setSubscriptionTopics(
  db: D1Database,
  subscriptionId: string,
  topics: readonly string[],
  now = Date.now(),
): Promise<void> {
  await db.prepare(SUBSCRIPTION_TOPICS_SQL).run();
  const known: readonly string[] = SUBSCRIPTION_TOPICS;
  const clean = [...new Set(topics.filter((t) => known.includes(t)))].sort();
  await db
    .prepare(
      `INSERT INTO subscription_topics (subscription_id, topics, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(subscription_id) DO UPDATE SET topics = excluded.topics, updated_at = excluded.updated_at`,
    )
    .bind(subscriptionId, clean.join(","), now)
    .run();
}

export interface CreateSubscriptionResult {
  ok: boolean;
  statusCode: number;
  channel?: "email" | "webhook";
  status?: "pending" | "active";
  subscriptionId?: string;
  signingSecret?: string;
  unsubscribeUrl?: string;
  message: string;
}

interface RawSubscriptionRow {
  id: string;
  channel: "email" | "webhook";
  target: string;
  bot_filter: string | null;
  status: string;
  confirm_token: string | null;
  unsubscribe_token: string;
  signing_secret: string | null;
  created_at: number;
  failure_count: number;
}

export async function createSubscription(
  db: D1Database,
  input: CreateSubscriptionInput,
  deps: {
    email?: EmailSenderBinding;
    fetchImpl?: typeof fetch;
    peerIp?: string | null;
    origin?: string;
    now?: number;
  } = {},
): Promise<CreateSubscriptionResult> {
  const now = deps.now ?? Date.now();
  const origin = (deps.origin ?? DEFAULT_ORIGIN).replace(/\/+$/, "");
  const channel = input.channel?.trim().toLowerCase();
  if (channel !== "email" && channel !== "webhook") {
    return {
      ok: false,
      statusCode: 400,
      message: 'Channel must be either "email" or "webhook".',
    };
  }

  const parsedFilter = parseBotFilter(input.botFilter);
  if (!parsedFilter.ok) {
    return {
      ok: false,
      statusCode: 400,
      message: `Unknown bot family "${parsedFilter.invalid ?? ""}". Choose a known verified bot family or leave blank for all.`,
    };
  }
  const botFilter = parsedFilter.value;

  const ipHash = await hashPeerIp(deps.peerIp);
  if (ipHash) {
    const recentCountRow = await db
      .prepare(
        "SELECT COUNT(*) AS c FROM change_subscriptions WHERE ip_hash = ? AND created_at >= ?",
      )
      .bind(ipHash, now - 60 * 60 * 1000)
      .first<{ c: number }>();
    if (Number(recentCountRow?.c ?? 0) >= MAX_SUBS_PER_IP_HOUR) {
      return {
        ok: false,
        statusCode: 429,
        message: "Too many subscription requests from this address. Please try again later.",
      };
    }
  }

  const totalRow = await db
    .prepare("SELECT COUNT(*) AS c FROM change_subscriptions WHERE status IN ('active', 'pending')")
    .first<{ c: number }>();
  if (Number(totalRow?.c ?? 0) >= MAX_ACTIVE_SUBSCRIPTIONS) {
    return {
      ok: false,
      statusCode: 503,
      message: "Alert subscription capacity reached. Use the Atom feed (/changes.xml) instead.",
    };
  }

  if (channel === "email") {
    const email = validateEmailAddress(input.target);
    if (!email) {
      return {
        ok: false,
        statusCode: 400,
        message: "Enter a valid email address.",
      };
    }
    if (!deps.email) {
      return {
        ok: false,
        statusCode: 503,
        message:
          "Email delivery is not configured on this instance. Use Atom RSS (/changes.xml) or webhooks instead.",
      };
    }

    const neutralMsg =
      "If that email address is not already confirmed, we sent a confirmation link. Check your inbox to activate alerts.";

    const existing = await db
      .prepare(
        `SELECT id, channel, target, bot_filter, status, confirm_token, unsubscribe_token, signing_secret, created_at, failure_count
         FROM change_subscriptions
         WHERE channel = 'email' AND target = ?
         ORDER BY created_at DESC LIMIT 1`,
      )
      .bind(email)
      .first<RawSubscriptionRow>();

    if (existing?.status === "active") {
      return {
        ok: true,
        statusCode: 202,
        channel: "email",
        status: "pending",
        message: neutralMsg,
      };
    }
    if (
      existing?.status === "pending" &&
      now - Number(existing.created_at) < PENDING_RESEND_COOLDOWN_MS
    ) {
      return {
        ok: true,
        statusCode: 202,
        channel: "email",
        status: "pending",
        message: neutralMsg,
      };
    }

    const subId = existing?.id ?? shortId();
    const confirmToken = randomSecretToken(24);
    const unsubToken = randomSecretToken(24);
    const filterLabel = botFilter ? botFilter : "all verified bots";
    const confirmUrl = `${origin}/changes/confirm/${confirmToken}`;
    const unsubUrl = `${origin}/changes/unsubscribe/${unsubToken}`;

    if (existing) {
      await db
        .prepare(
          `UPDATE change_subscriptions
           SET bot_filter = ?, status = 'pending', confirm_token = ?, unsubscribe_token = ?,
               ip_hash = ?, created_at = ?, confirmed_at = NULL, failure_count = 0, last_error = NULL
           WHERE id = ?`,
        )
        .bind(botFilter, confirmToken, unsubToken, ipHash, now, subId)
        .run();
    } else {
      await db
        .prepare(
          `INSERT INTO change_subscriptions (
             id, channel, target, bot_filter, status, confirm_token, unsubscribe_token,
             ip_hash, created_at, failure_count
           ) VALUES (?, 'email', ?, ?, 'pending', ?, ?, ?, ?, 0)`,
        )
        .bind(subId, email, botFilter, confirmToken, unsubToken, ipHash, now)
        .run();
    }
    if (input.topics) await setSubscriptionTopics(db, subId, input.topics, now);
    const topicNote = input.topics?.includes("spoofing")
      ? " This includes bot spoofing alerts."
      : "";

    try {
      await deps.email.send({
        from: ALERT_FROM_ADDRESS,
        to: email,
        subject: "Confirm your ua-tracer bot capability alert subscription",
        text: [
          `Confirm your subscription to ua-tracer alerts (${filterLabel}).${topicNote}`,
          "",
          confirmUrl,
          "",
          `If you did not request this, ignore this email or cancel: ${unsubUrl}`,
        ].join("\n"),
        html: `<p>Confirm your subscription to <strong>ua-tracer</strong> verified bot capability alerts (<code>${escapeEmailHtml(
          filterLabel,
        )}</code>):</p><p><a href="${escapeEmailHtml(
          confirmUrl,
        )}">Confirm email subscription</a></p><p>If you did not request this, ignore this message or <a href="${escapeEmailHtml(
          unsubUrl,
        )}">cancel immediately</a>.</p>`,
        headers: {
          "List-Unsubscribe": `<${unsubUrl}>`,
          "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
        },
      });
    } catch {
      await db
        .prepare("DELETE FROM change_subscriptions WHERE id = ? AND status = 'pending'")
        .bind(subId)
        .run();
      return {
        ok: false,
        statusCode: 502,
        message: "Could not send confirmation email right now. Please try again later.",
      };
    }

    return { ok: true, statusCode: 202, channel: "email", status: "pending", message: neutralMsg };
  }

  // Webhook channel: SSRF validation + duplicate active guard + live 2xx verification ping.
  const webhookUrl = validateWebhookUrl(input.target);
  if (!webhookUrl) {
    return {
      ok: false,
      statusCode: 400,
      message:
        "Webhook URL must be a public HTTPS URL (port 443, no localhost, private/literal IPs, credentials, or uatracer.com hosts).",
    };
  }

  const existing = await db
    .prepare(
      `SELECT id, status FROM change_subscriptions
       WHERE channel = 'webhook' AND target = ?
       ORDER BY created_at DESC LIMIT 1`,
    )
    .bind(webhookUrl)
    .first<{ id: string; status: string }>();

  if (existing?.status === "active") {
    return {
      ok: false,
      statusCode: 409,
      message:
        "A webhook subscription for this URL is already active. Use its unsubscribe link to remove or rotate it.",
    };
  }

  const subId = existing?.id ?? shortId();
  const signingSecret = `whsec_${randomHexSecret(24)}`;
  const unsubToken = randomSecretToken(24);
  const unsubscribeUrl = `${origin}/changes/unsubscribe/${unsubToken}`;
  const verifyPayload = JSON.stringify(
    buildWebhookPayload("subscription.verify", [], origin, unsubscribeUrl, now),
  );
  const tsSec = Math.floor(now / 1000);
  const signature = await signWebhookPayload(signingSecret, tsSec, verifyPayload);
  const fetchFn = deps.fetchImpl ?? fetch;

  let pingOk = false;
  try {
    const res = await fetchFn(webhookUrl, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(4000),
      headers: {
        "content-type": "application/json",
        "user-agent": "ua-tracer-alerts/1.0 (+https://uatracer.com/changes)",
        "x-uatracer-event": "subscription.verify",
        "x-uatracer-timestamp": String(tsSec),
        "x-uatracer-signature": signature,
      },
      body: verifyPayload,
    });
    pingOk = res.ok;
    await res.body?.cancel();
  } catch {
    pingOk = false;
  }

  if (!pingOk) {
    return {
      ok: false,
      statusCode: 400,
      message: "Webhook verification failed: endpoint must respond with HTTP 2xx within 4 seconds.",
    };
  }

  if (existing) {
    await db
      .prepare(
        `UPDATE change_subscriptions
         SET bot_filter = ?, status = 'active', confirm_token = NULL, unsubscribe_token = ?,
             signing_secret = ?, ip_hash = ?, created_at = ?, confirmed_at = ?,
             failure_count = 0, last_error = NULL
         WHERE id = ?`,
      )
      .bind(botFilter, unsubToken, signingSecret, ipHash, now, now, subId)
      .run();
  } else {
    await db
      .prepare(
        `INSERT INTO change_subscriptions (
           id, channel, target, bot_filter, status, confirm_token, unsubscribe_token,
           signing_secret, ip_hash, created_at, confirmed_at, failure_count
         ) VALUES (?, 'webhook', ?, ?, 'active', NULL, ?, ?, ?, ?, ?, 0)`,
      )
      .bind(subId, webhookUrl, botFilter, unsubToken, signingSecret, ipHash, now, now)
      .run();
  }
  if (input.topics) await setSubscriptionTopics(db, subId, input.topics, now);

  return {
    ok: true,
    statusCode: 201,
    channel: "webhook",
    status: "active",
    subscriptionId: subId,
    signingSecret,
    unsubscribeUrl,
    message:
      "Webhook verified and activated. Save your signing secret and unsubscribe link now — they will not be shown again.",
  };
}

export async function confirmSubscription(
  db: D1Database,
  token: string,
  now = Date.now(),
): Promise<{ ok: boolean; botFilter: string | null }> {
  if (!TOKEN_RE.test(token)) return { ok: false, botFilter: null };
  const row = await db
    .prepare(
      "SELECT id, bot_filter FROM change_subscriptions WHERE confirm_token = ? AND status = 'pending'",
    )
    .bind(token)
    .first<{ id: string; bot_filter: string | null }>();
  if (!row) return { ok: false, botFilter: null };

  const res = await db
    .prepare(
      `UPDATE change_subscriptions
       SET status = 'active', confirmed_at = ?, confirm_token = NULL
       WHERE id = ? AND status = 'pending'`,
    )
    .bind(now, row.id)
    .run();
  return {
    ok: Number(res.meta?.changes ?? 0) > 0,
    botFilter: row.bot_filter,
  };
}

export async function unsubscribeByToken(db: D1Database, token: string): Promise<boolean> {
  if (!TOKEN_RE.test(token)) return false;
  const res = await db
    .prepare(
      `UPDATE change_subscriptions
       SET status = 'unsubscribed', confirm_token = NULL
       WHERE unsubscribe_token = ?`,
    )
    .bind(token)
    .run();
  return Number(res.meta?.changes ?? 0) > 0;
}

function subscriptionMatchesChange(
  botFilter: string | null,
  change: CapabilityChangeRecord,
): boolean {
  if (!botFilter) return true;
  const slugs = botFilter.split(",").filter(Boolean);
  return slugs.includes(change.familySlug);
}

function buildDigestEmail(
  changes: readonly CapabilityChangeRecord[],
  origin: string,
  unsubUrl: string,
): { subject: string; text: string; html: string } {
  const lead = changes[0];
  const leadSpec = trackedKindSpec(lead.kind);
  const subject =
    changes.length === 1
      ? `[ua-tracer] ${lead.botName}: ${leadSpec?.label ?? lead.kind} (${
          lead.changeType === "breakthrough"
            ? "breakthrough"
            : `${lead.deltaPp > 0 ? "+" : ""}${lead.deltaPp} pp`
        })`
      : `[ua-tracer] ${changes.length} verified bot capability changes detected`;

  const textLines = [
    `ua-tracer detected ${changes.length} verified bot capability change${changes.length === 1 ? "" : "s"}:`,
    "",
    ...changes.flatMap((c) => [
      `• ${c.summary}`,
      `  View change: ${origin}/changes#change-${c.id}`,
      ...c.sampleTraceIds.slice(0, 3).map((tid) => `  Evidence trace: ${origin}/trace/${tid}`),
      "",
    ]),
    `Browse all changes: ${origin}/changes`,
    `Unsubscribe (one click): ${unsubUrl}`,
  ];

  const itemsHtml = changes
    .map((c) => {
      const traceLinks = c.sampleTraceIds
        .slice(0, 3)
        .map(
          (tid) =>
            `<a href="${escapeEmailHtml(`${origin}/trace/${tid}`)}"><code>${escapeEmailHtml(
              tid,
            )}</code></a>`,
        )
        .join(" &middot; ");
      return `<li style="margin-bottom:12px"><strong><a href="${escapeEmailHtml(
        `${origin}/changes#change-${c.id}`,
      )}">${escapeEmailHtml(c.botName)}</a></strong>: ${escapeEmailHtml(c.summary)}${
        traceLinks ? `<br><small>Evidence: ${traceLinks}</small>` : ""
      }</li>`;
    })
    .join("");

  const html = `<div style="font-family:system-ui,sans-serif;max-width:600px;line-height:1.5">
<h2 style="margin:0 0 12px">Verified Bot Capability Changes</h2>
<p>ua-tracer detected ${changes.length} capability change${changes.length === 1 ? "" : "s"} among verified bots:</p>
<ul>${itemsHtml}</ul>
<p><a href="${escapeEmailHtml(`${origin}/changes`)}">View all changes on ua-tracer.com</a></p>
<hr style="border:none;border-top:1px solid #ddd;margin:20px 0">
<p style="font-size:12px;color:#666">You subscribed to verified crawler change alerts. <a href="${escapeEmailHtml(
    unsubUrl,
  )}">Unsubscribe in one click</a>.</p>
</div>`;

  return { subject, text: textLines.join("\n"), html };
}

export interface DispatchResult {
  changesProcessed: number;
  emailsSent: number;
  webhooksSent: number;
  failures: number;
}

export async function dispatchChangeNotifications(
  db: D1Database,
  opts: {
    email?: EmailSenderBinding;
    fetchImpl?: typeof fetch;
    origin?: string;
    now?: number;
  } = {},
): Promise<DispatchResult> {
  const now = opts.now ?? Date.now();
  const origin = (opts.origin ?? DEFAULT_ORIGIN).replace(/\/+$/, "");

  const pendingRows = await db
    .prepare(
      `SELECT id, detected_at, family_slug, bot_name, kind, change_type, severity,
              baseline_rate, recent_rate, baseline_count, baseline_total,
              recent_count, recent_total, delta_pp, window_days, baseline_days,
              sample_trace_ids_json, summary, dedup_key, notified_at
       FROM capability_changes
       WHERE notified_at IS NULL
       ORDER BY detected_at ASC, id ASC
       LIMIT 20`,
    )
    .all<RawChangeRow>();

  if (pendingRows.results.length === 0) {
    return { changesProcessed: 0, emailsSent: 0, webhooksSent: 0, failures: 0 };
  }
  const pendingChanges = pendingRows.results.map(rowToChangeRecord);

  const subRows = await db
    .prepare(
      `SELECT id, channel, target, bot_filter, status, confirm_token, unsubscribe_token, signing_secret, created_at, failure_count
       FROM change_subscriptions
       WHERE status = 'active'
       ORDER BY created_at ASC
       LIMIT ?`,
    )
    .bind(MAX_ACTIVE_SUBSCRIPTIONS)
    .all<RawSubscriptionRow>();

  let emailsSent = 0;
  let webhooksSent = 0;
  let failures = 0;
  let throttled = false;
  const fetchFn = opts.fetchImpl ?? fetch;

  for (const sub of subRows.results) {
    const relevant = pendingChanges.filter((c) => subscriptionMatchesChange(sub.bot_filter, c));
    if (relevant.length === 0) continue;

    // Filter out any change already recorded as sent to this subscriber.
    const placeholders = relevant.map(() => "?").join(", ");
    const alreadyRows = await db
      .prepare(
        `SELECT change_id FROM change_deliveries
         WHERE subscription_id = ? AND status = 'sent' AND change_id IN (${placeholders})`,
      )
      .bind(sub.id, ...relevant.map((c) => c.id))
      .all<{ change_id: string }>();
    const alreadySent = new Set(alreadyRows.results.map((r) => r.change_id));
    const unsent = relevant.filter((c) => !alreadySent.has(c.id));
    if (unsent.length === 0) continue;

    const unsubUrl = `${origin}/changes/unsubscribe/${sub.unsubscribe_token}`;
    let delivered = false;
    let errorNote: string | null = null;

    if (sub.channel === "email") {
      if (!opts.email) continue;
      if (emailsSent >= MAX_EMAILS_PER_RUN) {
        throttled = true;
        continue;
      }
      const digest = buildDigestEmail(unsent, origin, unsubUrl);
      try {
        await opts.email.send({
          from: ALERT_FROM_ADDRESS,
          to: sub.target,
          subject: digest.subject,
          text: digest.text,
          html: digest.html,
          headers: {
            "List-Unsubscribe": `<${unsubUrl}>`,
            "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
          },
        });
        delivered = true;
        emailsSent++;
      } catch (err) {
        errorNote = String((err as Error)?.message ?? "email send failed").slice(0, 120);
      }
    } else if (sub.channel === "webhook") {
      if (webhooksSent >= MAX_WEBHOOKS_PER_RUN) {
        throttled = true;
        continue;
      }
      const safeUrl = validateWebhookUrl(sub.target);
      if (!safeUrl || !sub.signing_secret) {
        errorNote = "invalid webhook configuration";
      } else {
        const body = JSON.stringify(
          buildWebhookPayload("capability.changes", unsent, origin, unsubUrl, now),
        );
        const tsSec = Math.floor(now / 1000);
        const signature = await signWebhookPayload(sub.signing_secret, tsSec, body);
        try {
          const res = await fetchFn(safeUrl, {
            method: "POST",
            redirect: "error",
            signal: AbortSignal.timeout(5000),
            headers: {
              "content-type": "application/json",
              "user-agent": "ua-tracer-alerts/1.0 (+https://uatracer.com/changes)",
              "x-uatracer-event": "capability.changes",
              "x-uatracer-timestamp": String(tsSec),
              "x-uatracer-signature": signature,
            },
            body,
          });
          delivered = res.ok;
          if (!res.ok) errorNote = `HTTP ${res.status}`;
          await res.body?.cancel();
          if (delivered) webhooksSent++;
        } catch {
          errorNote = "request error";
        }
      }
    }

    const deliveryStatus = delivered ? "sent" : "failed";
    if (!delivered) failures++;

    for (const c of unsent) {
      await db
        .prepare(
          `INSERT INTO change_deliveries (change_id, subscription_id, sent_at, status, error)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(change_id, subscription_id)
           DO UPDATE SET sent_at = excluded.sent_at, status = excluded.status, error = excluded.error`,
        )
        .bind(c.id, sub.id, now, deliveryStatus, errorNote)
        .run();
    }

    if (delivered) {
      await db
        .prepare(
          `UPDATE change_subscriptions
           SET last_notified_at = ?, failure_count = 0, last_error = NULL
           WHERE id = ?`,
        )
        .bind(now, sub.id)
        .run();
    } else {
      const nextFailures = Number(sub.failure_count ?? 0) + 1;
      const nextStatus =
        sub.channel === "webhook" && nextFailures >= MAX_WEBHOOK_FAILURES ? "disabled" : sub.status;
      await db
        .prepare(
          `UPDATE change_subscriptions
           SET failure_count = ?, status = ?, last_error = ?
           WHERE id = ?`,
        )
        .bind(nextFailures, nextStatus, errorNote, sub.id)
        .run();
    }
  }

  if (!throttled) {
    for (const c of pendingChanges) {
      await db
        .prepare(
          "UPDATE capability_changes SET notified_at = ? WHERE id = ? AND notified_at IS NULL",
        )
        .bind(now, c.id)
        .run();
    }
  }

  return {
    changesProcessed: pendingChanges.length,
    emailsSent,
    webhooksSent,
    failures,
  };
}
