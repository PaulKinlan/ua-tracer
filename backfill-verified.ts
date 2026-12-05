// One-off backfill: recompute the IP-range `verified` classification for every
// existing trace and write it back onto `traces`. Idempotent — safe to re-run.
//
// The stored `ip` may only decide a verdict when the client could not have written
// it (see `storedIpSource`):
//  - traces written on Cloudflare Workers record `ipSource` explicitly ("peer" | "claimed" | "unknown");
//  - legacy Deno-migrated traces have `ipSource === undefined`, so provenance is inferred from
//    the stored forwarding headers (`x-forwarded-for` / `x-real-ip`) and re-tagged `unverifiable`
//    when claimed or unknown (ua-tracer-4c9).
import { type BotVerification, botPublishesRanges, classifyBot } from "./bot-verification.ts";
import { isRdnsBotName } from "./rdns.ts";
import { type IpSource, type TraceRecord, traceRecordFromRow } from "./storage.ts";

export interface BackfillVerifiedResult {
  scanned: number;
  updated: number;
  unsettled: number;
  unprovenanced: number;
  withheldVerified: number;
  tally: Record<string, number>;
}

function sameAddress(a: string, b: string): boolean {
  const norm = (v: string) => v.trim().replace(/^::ffff:/i, "");
  return norm(a) === norm(b);
}

/**
 * Determine the provenance of a stored trace's IP address.
 * Explicit `ipSource` (set by Cloudflare Workers where Cloudflare also populates proxy headers)
 * takes precedence; legacy traces without `ipSource` fall back to header comparison.
 */
export function storedIpSource(
  t: Pick<TraceRecord, "ip" | "ipSource"> & { headers?: Record<string, string> },
): IpSource {
  if (t.ipSource === "peer" || t.ipSource === "claimed" || t.ipSource === "unknown") {
    return t.ipSource;
  }
  const ip = (t.ip ?? "").trim();
  if (!ip || ip === "unknown") return "unknown";
  const headers = t.headers ?? {};
  if (Object.keys(headers).length === 0) return "unknown";
  const claims = [(headers["x-forwarded-for"] ?? "").split(",")[0], headers["x-real-ip"] ?? ""]
    .map((v) => v.trim())
    .filter((v) => v.length > 0);
  return claims.some((claim) => sameAddress(claim, ip)) ? "claimed" : "peer";
}

export interface BackfillVerifiedOptions {
  warn?: (message: string) => void;
  log?: (message: string) => void;
}

const PAGE_SIZE = 250;

export async function runBackfillVerified(
  db: D1Database,
  options: BackfillVerifiedOptions = {},
): Promise<BackfillVerifiedResult> {
  const log = options.log ?? ((line: string) => console.log(line));
  let scanned = 0;
  let updated = 0;
  let unprovenanced = 0;
  let withheldVerified = 0;
  const tally = new Map<string, number>();

  log("backfill-verified: scanning traces…");
  let cursorTs: number | null = null;
  let cursorId = "";

  for (;;) {
    const page: D1Result<Parameters<typeof traceRecordFromRow>[0]> =
      cursorTs === null
        ? await db
            .prepare(
              `SELECT id, ts, ua, ip, ip_source, method, headers_json, secret, verified_json,
                asn, as_org, country, colo, http_protocol, tls_version, tls_cipher, rtt_ms
         FROM traces ORDER BY ts DESC, id ASC LIMIT ?`,
            )
            .bind(PAGE_SIZE)
            .all<Parameters<typeof traceRecordFromRow>[0]>()
        : await db
            .prepare(
              `SELECT id, ts, ua, ip, ip_source, method, headers_json, secret, verified_json,
                asn, as_org, country, colo, http_protocol, tls_version, tls_cipher, rtt_ms
         FROM traces
         WHERE (ts < ?) OR (ts = ? AND id > ?)
         ORDER BY ts DESC, id ASC LIMIT ?`,
            )
            .bind(cursorTs, cursorTs, cursorId, PAGE_SIZE)
            .all<Parameters<typeof traceRecordFromRow>[0]>();

    if (page.results.length === 0) break;

    const updates: D1PreparedStatement[] = [];
    for (const row of page.results) {
      scanned++;
      const t = traceRecordFromRow(row);
      if (!t.id || typeof t.ts !== "number") continue;

      const source = storedIpSource(t);
      const classified: BotVerification | null = await classifyBot(t.ip ?? "", t.ua ?? "", { db });
      let result = classified;
      if (classified && source !== "peer") {
        unprovenanced++;
        if (classified.status === "verified") withheldVerified++;
        // Range and reverse-DNS checks both judge the address, so an untrusted one gets neither.
        if (botPublishesRanges(classified.bot) || isRdnsBotName(classified.bot)) {
          result = {
            bot: classified.bot,
            status: "unverifiable",
            note:
              source === "unknown"
                ? `no client address was recorded for this trace, so ${classified.bot} could not be checked against it`
                : `the recorded client address came from a forwarding header, which the client writes, so ${classified.bot} was not checked against it`,
          };
        }
      }
      const label = result ? `${result.status} ${result.bot}` : "(not a bot)";
      tally.set(label, (tally.get(label) ?? 0) + 1);

      updates.push(
        db
          .prepare(
            "UPDATE traces SET verified_json = ?, bot_name = ?, verified_status = ? WHERE id = ?",
          )
          .bind(
            result ? JSON.stringify(result) : null,
            result?.bot ?? null,
            result?.status ?? null,
            t.id,
          ),
      );
      updated++;
      if (scanned % 250 === 0) {
        log(`  …${scanned} scanned, ${updated} updated`);
      }
    }

    if (updates.length > 0) {
      await db.batch(updates);
    }

    const last = page.results[page.results.length - 1];
    cursorTs = Number(last.ts);
    cursorId = last.id;
    if (page.results.length < PAGE_SIZE) break;
  }

  log(`backfill-verified: done. ${scanned} traces scanned, ${updated} updated.`);
  log("classification breakdown:");
  for (const [k, n] of [...tally.entries()].sort((a, b) => b[1] - a[1])) {
    log(`  ${n.toString().padStart(5)}  ${k}`);
  }
  if (unprovenanced > 0) {
    log(
      `backfill-verified: ${unprovenanced} claimed-bot trace(s) had no trusted peer address; ` +
        `${withheldVerified} would have been classified "verified" and were withheld.`,
    );
  }

  return {
    scanned,
    updated,
    unsettled: 0,
    unprovenanced,
    withheldVerified,
    tally: Object.fromEntries(tally),
  };
}
