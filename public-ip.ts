// Which client addresses may leave D1. The one rule: an address is public only when the trace is
// from a bot verified against IP ranges its operator publishes. Everything else (people, agents,
// spoofed bots, scanners, and bots verified only by reverse DNS or a signature) is stored for
// verification but served as `HIDDEN_IP`. Pure Worker code; apply it where data is served.
import { type BotVerification, botPublishesRanges } from "./bot-verification.ts";
import { isRdnsBotName } from "./rdns.ts";
import type { HitRecord, TraceRecord, TraceStats } from "./storage.ts";

export const HIDDEN_IP = "[ip hidden]";

// Headers whose value is a client or proxy address: `CF-Connecting-IP`, `X-Real-IP`,
// `True-Client-IP`, `CF-Pseudo-IPv4`, `X-Forwarded-For`, `Forwarded`, `Remote-Addr`...
const IP_HEADER_NAME =
  /(?:^|[-_])(?:ip|ipv[46]|clientip|realip|addr|address)$|(?:^|[-_])forwarded(?:[-_]for)?$/i;

function normalizeIp(ip: string): string {
  return ip
    .trim()
    .replace(/^::ffff:(?=\d+\.)/i, "")
    .toLowerCase();
}

/** True when the address behind this verdict is one the operator already publishes. */
export function ipIsPublic(verified: BotVerification | null | undefined): boolean {
  return verified?.status === "verified" && botPublishesRanges(verified.bot);
}

/** Reverse-DNS notes quote the PTR hostname, which usually spells out the address. */
export function publicVerification<T extends BotVerification | null | undefined>(v: T): T {
  if (!v || !isRdnsBotName(v.bot) || v.status === "unverifiable") return v;
  const note =
    v.status === "verified"
      ? "forward-confirmed reverse DNS"
      : `UA claims ${v.bot} but reverse DNS does not confirm it`;
  return { ...v, note };
}

export function publicTraceStats(t: TraceStats): TraceStats {
  return {
    ...t,
    ip: ipIsPublic(t.verified) ? t.ip : HIDDEN_IP,
    ...(t.verified ? { verified: publicVerification(t.verified) } : {}),
  };
}

/** Scanner records carry no bot verdict, so their address is never public. */
export function hideIp<T extends { ip: string }>(record: T): T {
  return { ...record, ip: HIDDEN_IP };
}

function looksLikeIp(value: string): boolean {
  return /^[0-9a-f:.]{3,}$/i.test(value) && /[:.].*[:.]/.test(value);
}

function publicHeaders(
  headers: Record<string, string>,
  publicIp: string | null,
  hidden: readonly string[],
): Record<string, string> {
  return Object.fromEntries(
    Object.entries(headers).map(([name, raw]) => {
      let value = String(raw);
      if (IP_HEADER_NAME.test(name)) {
        const isPublic = publicIp !== null && normalizeIp(value) === publicIp;
        return [name, isPublic ? value : HIDDEN_IP];
      }
      // The address can also be echoed in any other header or a captured report body.
      for (const ip of hidden) value = value.replaceAll(ip, HIDDEN_IP);
      return [name, value];
    }),
  );
}

/**
 * The public form of one trace and its hits. A hit shows its address only when it is the trace's
 * own verified address: anyone can open a probe URL from a public trace, from any network.
 */
export function publicTrace(
  trace: TraceRecord,
  hits: HitRecord[],
): { trace: TraceRecord; hits: HitRecord[] } {
  const publicIp = ipIsPublic(trace.verified) ? normalizeIp(trace.ip) : null;
  const visible = (ip: string) => publicIp !== null && normalizeIp(ip) === publicIp;
  const hidden = [...new Set([trace.ip, ...hits.map((h) => h.ip)])]
    .filter((ip) => looksLikeIp(ip) && !visible(ip))
    .sort((a, b) => b.length - a.length);
  return {
    trace: {
      ...trace,
      ip: visible(trace.ip) ? trace.ip : HIDDEN_IP,
      headers: publicHeaders(trace.headers, publicIp, hidden),
      ...(trace.verified ? { verified: publicVerification(trace.verified) } : {}),
    },
    hits: hits.map((h) => ({
      ...h,
      ip: visible(h.ip) ? h.ip : HIDDEN_IP,
      headers: publicHeaders(h.headers, visible(h.ip) ? publicIp : null, hidden),
    })),
  };
}
