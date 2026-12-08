// D1 key/normalization contracts and EXPLAIN QUERY PLAN index regression guards.

import { beforeEach, describe, expect, test } from "vitest";
import { handler } from "../server.ts";
import {
  hitIdFor,
  MAX_TRACE_UA_CHARS,
  normUa,
  recentTraces,
  searchTracesByUa,
  seedTrace,
} from "../storage.ts";
import { clearDb, connInfo, req, testDb, testEnv } from "./testenv.ts";

async function queryPlanDetails(sql: string, params: unknown[] = []): Promise<string[]> {
  const res = await testDb()
    .prepare(`EXPLAIN QUERY PLAN ${sql}`)
    .bind(...params)
    .all<{
      detail: string;
    }>();
  return res.results.map((r) => r.detail);
}

describe("unit_keys", () => {
  beforeEach(async () => {
    await clearDb();
  });

  test("normUa lowercases, trims, buckets an empty UA, and caps at MAX_TRACE_UA_CHARS", () => {
    expect(normUa("  Mozilla/5.0  ")).toBe("mozilla/5.0");
    expect(normUa("")).toBe("(no user-agent)");
    expect(normUa("   ")).toBe("(no user-agent)");
    const capped = normUa("A".repeat(5000));
    expect(capped).toBe("a".repeat(MAX_TRACE_UA_CHARS));
    const normal = "x".repeat(MAX_TRACE_UA_CHARS);
    expect(normUa(normal)).toBe(normal);
  });

  test("hitIdFor pads nanosecond timestamps to fixed width and adds uniqueness suffix", () => {
    const older = hitIdFor("trace1", 1_700_000_000_000n * 1_000_000n);
    const newer = hitIdFor("trace1", 1_700_000_001_000n * 1_000_000n);
    const dup = hitIdFor("trace1", 1_700_000_001_000n * 1_000_000n);
    expect(older.startsWith("trace1:0000001700000000000000000:")).toBe(true);
    expect(older < newer).toBe(true);
    expect(newer).not.toBe(dup);
  });

  test("recentTraces yields traces newest-first regardless of insert order", async () => {
    const db = testDb();
    for (const [id, ts] of [
      ["old", 1000],
      ["new", 3000],
      ["mid", 2000],
    ] as const) {
      await seedTrace(
        db,
        { id, ts, ua: "OrderBot/1", ip: "1.1.1.1", method: "GET", headers: {} },
        { id, ts, ua: "OrderBot/1", ip: "1.1.1.1", assetCount: 0, jsRan: false, kinds: [] },
      );
    }
    const recent = await recentTraces(db, 10);
    expect(recent.map((r) => r.id)).toEqual(["new", "mid", "old"]);
  });

  test("searchTracesByUa matches UA buckets case-insensitively", async () => {
    const env = testEnv();
    for (const ua of ["CaseBot/1", "casebot/1", "CASEBOT/1"]) {
      await handler(req("/", { headers: { "user-agent": ua } }), env, connInfo("198.51.100.5"));
    }
    const res = await searchTracesByUa(env.DB, "CaseBot/1");
    expect(res.traces.length).toBe(3);
  });

  test("EXPLAIN QUERY PLAN confirms primary read/prune paths use explicit D1 indexes", async () => {
    const cases: Array<{ name: string; sql: string; params: unknown[]; expectedIndex: string }> = [
      {
        name: "recentTraces",
        sql: "SELECT id, ts, ua, ip, verified_json, asset_count, js_ran, kinds_json FROM traces ORDER BY ts DESC, id ASC LIMIT ?",
        params: [100],
        expectedIndex: "idx_traces_ts_id",
      },
      {
        name: "queryTraces exact norm_ua",
        sql: "SELECT id, ts FROM traces WHERE norm_ua = ? ORDER BY ts DESC, id ASC LIMIT ?",
        params: ["googlebot/2.1", 50],
        expectedIndex: "idx_traces_norm_ua_ts_id",
      },
      {
        name: "listHits",
        sql: "SELECT hit_id, trace_id, kind, ts, ua, ip, method, headers_json, timing_json, cookie_sent FROM hits WHERE trace_id = ? ORDER BY ts ASC, hit_id ASC",
        params: ["trace1"],
        expectedIndex: "idx_hits_trace_ts",
      },
      {
        name: "recentProbes",
        sql: "SELECT id, path, ts, ua, ip, method FROM probes WHERE expires_at > ? ORDER BY ts DESC, id ASC LIMIT ?",
        params: [1000, 200],
        expectedIndex: "idx_probes_ts",
      },
      {
        name: "pruneExpiredProbes",
        sql: "DELETE FROM probes WHERE expires_at <= ?",
        params: [1000],
        expectedIndex: "idx_probes_expires_at",
      },
      {
        name: "recentSecurityProbes",
        sql: "SELECT id, path, last_ts FROM security_probes WHERE expires_at > ? ORDER BY last_ts DESC, id ASC LIMIT ?",
        params: [1000, 100],
        expectedIndex: "idx_sec_probes_last_ts",
      },
      {
        name: "pruneExpiredSecurityProbes",
        sql: "DELETE FROM security_probes WHERE expires_at <= ?",
        params: [1000],
        expectedIndex: "idx_sec_probes_expires",
      },
      {
        name: "realtimeSnapshot traces",
        sql: "SELECT id, ts, ua, verified_json, asset_count, js_ran, kinds_json, asn, as_org, country, colo, http_protocol, tls_version, rtt_ms, web_bot_auth_json, anomaly_flags_json FROM traces ORDER BY ts DESC, id ASC LIMIT ?",
        params: [60],
        expectedIndex: "idx_traces_ts_id",
      },
      {
        name: "realtimeSnapshot probes",
        sql: "SELECT id, path, ts, ua, method, asn, as_org, country, http_protocol FROM probes WHERE expires_at > ? ORDER BY ts DESC, id ASC LIMIT ?",
        params: [1000, 25],
        expectedIndex: "idx_probes_ts",
      },
      {
        name: "realtimeSnapshot security_probes",
        sql: "SELECT id, category, rule, path, method, ua, asn, as_org, country, hit_count, first_ts, last_ts FROM security_probes WHERE expires_at > ? ORDER BY last_ts DESC, id ASC LIMIT ?",
        params: [1000, 20],
        expectedIndex: "idx_sec_probes_last_ts",
      },
      {
        name: "agentProfileReport bot_name",
        sql: "SELECT id, ts, ua FROM traces WHERE bot_name = ? ORDER BY ts DESC LIMIT ?",
        params: ["Applebot", 3000],
        expectedIndex: "idx_traces_bot_ts",
      },
      {
        name: "agentProfileReport norm_ua",
        sql: "SELECT id, ts, ua FROM traces WHERE norm_ua IN (?, ?) ORDER BY ts DESC, id ASC LIMIT ?",
        params: ["applebot/0.1", "applebot/0.2", 3000],
        expectedIndex: "idx_traces_norm_ua_ts_id",
      },
    ];

    for (const c of cases) {
      const details = await queryPlanDetails(c.sql, c.params);
      expect(details.length, c.name).toBeGreaterThan(0);
      expect(
        details.some((d) => d.includes(c.expectedIndex) && /USING (?:COVERING )?INDEX/.test(d)),
        `${c.name} plan was ${JSON.stringify(details)}`,
      ).toBe(true);
      expect(
        details.some((d) => /^SCAN (?:traces|hits|probes|security_probes)$/.test(d.trim())),
        `${c.name} performed an unindexed full table scan: ${JSON.stringify(details)}`,
      ).toBe(false);
    }
  });
});
