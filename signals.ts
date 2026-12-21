// Request-side signals: RFC 9421 Web Bot Auth parsing/verification, datacenter ASN heuristics,
// and browser/bot anomaly detection. Pure Cloudflare Worker code (zero node:* or Deno imports).

import type { BotVerification } from "./bot-verification.ts";
import {
  type AssetKind,
  type CfEdgeMeta,
  classifyAgentFamily,
  type WebBotAuthInfo,
} from "./storage.ts";

export const ANOMALY_LABELS: Record<string, string> = {
  "datacenter-browser": "Browser UA from datacenter ASN",
  "http1-modern-browser": "Modern browser UA over HTTP/1.1",
  "missing-sec-ch-ua": "Modern Chromium UA missing Sec-CH-UA",
  "sec-ch-ua-mismatch": "Sec-CH-UA disagrees with User-Agent",
  "missing-sec-fetch": "Modern browser UA missing Sec-Fetch-* headers",
  "sec-fetch-invalid": "Sec-Fetch-* headers no browser would send",
  "client-hints-non-chromium": "Firefox/Safari UA sending Sec-CH-UA",
  "spoofed-bot": "Claimed bot IP outside published ranges",
  "robots-disallowed-fetched": "Fetched robots.txt-disallowed probe",
  "css-media-trap-fetched": "Fetched @media not all CSS trap probe",
};

const MAX_AGENT_CHARS = 256;
const MAX_KEY_ID_CHARS = 256;
const MAX_TAG_CHARS = 128;
const DEFAULT_DIRECTORY_TIMEOUT_MS = 2500;

function getHeaderCaseInsensitive(headers: Record<string, string>, target: string): string | null {
  const lower = target.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === lower) {
      const trimmed = value.trim();
      return trimmed.length > 0 ? trimmed : null;
    }
  }
  return null;
}

function unquoteSfString(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed.slice(1, -1).replace(/\\(.)/g, "$1").trim();
  }
  if (trimmed.length >= 2 && trimmed.startsWith("'") && trimmed.endsWith("'")) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

function unquoteSignatureAgent(raw: string | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith('"')) {
    const match = trimmed.match(/^"((?:[^"\\]|\\.)*)"/);
    if (match) {
      const value = match[1].replace(/\\(.)/g, "$1").trim().slice(0, MAX_AGENT_CHARS);
      return value.length > 0 ? value : null;
    }
  }
  const dictMatch = trimmed.match(/^[a-zA-Z0-9_.*-]+="((?:[^"\\]|\\.)*)"/);
  if (dictMatch) {
    const value = dictMatch[1].replace(/\\(.)/g, "$1").trim().slice(0, MAX_AGENT_CHARS);
    return value.length > 0 ? value : null;
  }
  const unquoted = unquoteSfString(trimmed).slice(0, MAX_AGENT_CHARS);
  return unquoted.length > 0 ? unquoted : null;
}

function splitOutsideStructured(input: string, delimiter: string): string[] {
  const parts: string[] = [];
  let current = "";
  let inQuotes = false;
  let escaped = false;
  let parenDepth = 0;
  let inByteSeq = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (inQuotes) {
      current += ch;
      if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inQuotes = false;
      }
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
      current += ch;
      continue;
    }
    if (ch === ":" && parenDepth === 0) {
      inByteSeq = !inByteSeq;
      current += ch;
      continue;
    }
    if (!inByteSeq) {
      if (ch === "(") parenDepth++;
      else if (ch === ")" && parenDepth > 0) parenDepth--;
    }
    if (ch === delimiter && parenDepth === 0 && !inByteSeq) {
      parts.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }
  if (current.trim().length > 0) {
    parts.push(current.trim());
  }
  return parts;
}

interface ParsedSignatureInputMember {
  label: string;
  coveredComponents: string[];
  rawItems: string[];
  paramsCanonical: string;
  created: number | null;
  expires: number | null;
  keyId: string | null;
  tag: string | null;
}

function splitInnerListItems(inner: string): string[] {
  const items: string[] = [];
  let current = "";
  let inQuotes = false;
  let escaped = false;

  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (inQuotes) {
      current += ch;
      if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inQuotes = false;
      }
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
      current += ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (current.length > 0) {
        items.push(current);
        current = "";
      }
      continue;
    }
    current += ch;
  }
  if (current.length > 0) {
    items.push(current);
  }
  return items;
}

function parseSignatureInputMembers(raw: string): ParsedSignatureInputMember[] {
  const members: ParsedSignatureInputMember[] = [];
  for (const part of splitOutsideStructured(raw, ",")) {
    const eqIdx = part.indexOf("=");
    if (eqIdx <= 0) continue;
    const label = part.slice(0, eqIdx).trim();
    if (!label) continue;
    const value = part.slice(eqIdx + 1).trim();
    if (!value.startsWith("(")) continue;

    // Locate matching closing parenthesis outside quotes.
    let closeIdx = -1;
    let inQuotes = false;
    let escaped = false;
    for (let i = 1; i < value.length; i++) {
      const ch = value[i];
      if (escaped) {
        escaped = false;
        continue;
      }
      if (inQuotes) {
        if (ch === "\\") escaped = true;
        else if (ch === '"') inQuotes = false;
        continue;
      }
      if (ch === '"') {
        inQuotes = true;
        continue;
      }
      if (ch === ")") {
        closeIdx = i;
        break;
      }
    }
    if (closeIdx < 0) continue;

    const innerRaw = value.slice(1, closeIdx);
    const paramsRaw = value.slice(closeIdx + 1);
    const rawItems = splitInnerListItems(innerRaw);
    const coveredComponents: string[] = [];
    for (const item of rawItems) {
      const nameMatch = item.match(/^"((?:[^"\\]|\\.)*)"/);
      if (nameMatch) {
        coveredComponents.push(nameMatch[1].replace(/\\(.)/g, "$1"));
      } else {
        coveredComponents.push(unquoteSfString(item));
      }
    }

    let created: number | null = null;
    let expires: number | null = null;
    let keyId: string | null = null;
    let tag: string | null = null;
    const canonicalParams: string[] = [];

    for (const paramSeg of splitOutsideStructured(paramsRaw, ";")) {
      if (!paramSeg) continue;
      const pEq = paramSeg.indexOf("=");
      if (pEq < 0) {
        const pKey = paramSeg.trim().toLowerCase();
        if (pKey) canonicalParams.push(`;${pKey}`);
        continue;
      }
      const pKey = paramSeg.slice(0, pEq).trim().toLowerCase();
      const pValRaw = paramSeg.slice(pEq + 1).trim();
      if (!pKey) continue;
      canonicalParams.push(`;${pKey}=${pValRaw}`);

      if (pKey === "created" && /^-?\d+$/.test(pValRaw)) {
        const n = Number(pValRaw);
        if (Number.isFinite(n)) created = n;
      } else if (pKey === "expires" && /^-?\d+$/.test(pValRaw)) {
        const n = Number(pValRaw);
        if (Number.isFinite(n)) expires = n;
      } else if (pKey === "keyid") {
        const k = unquoteSfString(pValRaw).slice(0, MAX_KEY_ID_CHARS);
        keyId = k.length > 0 ? k : null;
      } else if (pKey === "tag") {
        const t = unquoteSfString(pValRaw).slice(0, MAX_TAG_CHARS);
        tag = t.length > 0 ? t : null;
      }
    }

    members.push({
      label,
      coveredComponents,
      rawItems,
      paramsCanonical: canonicalParams.join(""),
      created,
      expires,
      keyId,
      tag,
    });
  }
  return members;
}

/**
 * Parse RFC 9421 Web Bot Auth headers (`Signature-Agent`, `Signature-Input`, `Signature`).
 * Returns `null` when none of those headers are present.
 */
export function parseWebBotAuth(headers: Record<string, string>): WebBotAuthInfo | null {
  const sigAgentRaw = getHeaderCaseInsensitive(headers, "signature-agent");
  const sigInputRaw = getHeaderCaseInsensitive(headers, "signature-input");
  const sigRaw = getHeaderCaseInsensitive(headers, "signature");

  if (!sigAgentRaw && !sigInputRaw && !sigRaw) {
    return null;
  }

  const agent = unquoteSignatureAgent(sigAgentRaw);
  const parsedMembers = sigInputRaw ? parseSignatureInputMembers(sigInputRaw) : [];
  const chosen = parsedMembers.find((m) => m.tag === "web-bot-auth") ?? parsedMembers[0] ?? null;

  const completeHeaders = Boolean(chosen && sigRaw);
  return {
    present: true,
    label: chosen?.label ?? "",
    agent,
    keyId: chosen?.keyId ?? null,
    tag: chosen?.tag ?? null,
    coveredComponents: chosen?.coveredComponents ?? [],
    created: chosen?.created ?? null,
    expires: chosen?.expires ?? null,
    verified: null,
    verifyNote: completeHeaders
      ? "Signature parsed (not yet cryptographically verified)"
      : "Signature headers incomplete (not cryptographically verified)",
  };
}

/**
 * Validate that a Signature-Agent URL is safe to fetch publicly (HTTPS, public hostname, no SSRF targets).
 */
export function isSafePublicHttpsUrl(raw: string): URL | null {
  if (!raw || typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;

  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return null;
  }

  if (url.protocol !== "https:") return null;
  if (url.username !== "" || url.password !== "") return null;
  if (url.port !== "" && url.port !== "443") return null;

  const host = url.hostname.toLowerCase().replace(/\.+$/, "");
  if (!host) return null;
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host === "local" ||
    host.endsWith(".local") ||
    host === "internal" ||
    host.endsWith(".internal")
  ) {
    return null;
  }
  if (host.startsWith("[") || host.endsWith("]") || host.includes(":")) {
    return null;
  }
  if (/^\d+(?:\.\d+){0,3}$/.test(host)) {
    return null;
  }
  return url;
}

function parseSignatureBytes(sigHeader: string, label: string): Uint8Array | null {
  for (const part of splitOutsideStructured(sigHeader, ",")) {
    const eqIdx = part.indexOf("=");
    if (eqIdx <= 0) continue;
    const key = part.slice(0, eqIdx).trim();
    if (key !== label) continue;
    const val = part.slice(eqIdx + 1).trim();
    const match = val.match(/^:([A-Za-z0-9+/=]+):$/);
    if (!match) return null;
    try {
      const bin = atob(match[1]);
      if (bin.length === 0) return null;
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) {
        out[i] = bin.charCodeAt(i);
      }
      return out;
    } catch {
      return null;
    }
  }
  return null;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function buildFallbackSigParams(info: WebBotAuthInfo): string {
  const inner = info.coveredComponents.map((c) => `"${c.replace(/["\\]/g, "\\$&")}"`).join(" ");
  let params = "";
  if (info.created !== null) params += `;created=${info.created}`;
  if (info.expires !== null) params += `;expires=${info.expires}`;
  if (info.keyId !== null) params += `;keyid="${info.keyId.replace(/["\\]/g, "\\$&")}"`;
  if (info.tag !== null) params += `;tag="${info.tag.replace(/["\\]/g, "\\$&")}"`;
  return `(${inner})${params}`;
}

function buildSignatureBase(
  req: Request,
  info: WebBotAuthInfo,
): { ok: true; base: string } | { ok: false; note: string } {
  const sigInputRaw = req.headers.get("signature-input");
  let sigParamsValue: string;
  if (sigInputRaw) {
    const member = parseSignatureInputMembers(sigInputRaw).find((m) => m.label === info.label);
    if (!member) {
      return { ok: false, note: `Signature-Input missing label "${info.label}"` };
    }
    sigParamsValue = `(${member.rawItems.join(" ")})${member.paramsCanonical}`;
  } else {
    sigParamsValue = buildFallbackSigParams(info);
  }

  let reqUrl: URL;
  try {
    reqUrl = new URL(req.url);
  } catch {
    return { ok: false, note: "Invalid request URL for signature base" };
  }

  const lines: string[] = [];
  for (const comp of info.coveredComponents) {
    if (comp === "@signature-params") {
      return { ok: false, note: "@signature-params cannot appear in covered components" };
    }
    let value: string;
    if (comp.startsWith("@")) {
      switch (comp) {
        case "@authority": {
          const auth = reqUrl.host || req.headers.get("host")?.toLowerCase() || "";
          if (!auth) return { ok: false, note: "Missing @authority component" };
          value = auth;
          break;
        }
        case "@path":
          value = reqUrl.pathname || "/";
          break;
        case "@method":
          value = req.method.toUpperCase();
          break;
        case "@query":
          value = reqUrl.search || "?";
          break;
        case "@scheme":
          value = reqUrl.protocol.replace(/:$/, "").toLowerCase();
          break;
        case "@target-uri":
          value = reqUrl.toString();
          break;
        case "@request-target":
          value = `${reqUrl.pathname || "/"}${reqUrl.search}`;
          break;
        default:
          return { ok: false, note: `Unsupported derived component "${comp}"` };
      }
    } else {
      const headerName = comp.toLowerCase();
      const rawVal = req.headers.get(headerName);
      if (rawVal === null) {
        return { ok: false, note: `Missing covered header "${headerName}"` };
      }
      value = rawVal.replace(/\s*\r?\n\s*/g, " ").trim();
    }
    lines.push(`"${comp.toLowerCase()}": ${value}`);
  }

  lines.push(`"@signature-params": ${sigParamsValue}`);
  return { ok: true, base: lines.join("\n") };
}

type DirectoryJwk = JsonWebKey & { kid?: string; x?: string; crv?: string; kty?: string };

function isEligibleEd25519Jwk(k: unknown): k is DirectoryJwk & { x: string } {
  if (!k || typeof k !== "object") return false;
  const jwk = k as DirectoryJwk;
  if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || typeof jwk.x !== "string" || !jwk.x) {
    return false;
  }
  if (jwk.use !== undefined && jwk.use !== "sig") return false;
  if (
    jwk.key_ops !== undefined &&
    (!Array.isArray(jwk.key_ops) || !jwk.key_ops.includes("verify"))
  ) {
    return false;
  }
  if (jwk.alg !== undefined && jwk.alg !== "EdDSA" && jwk.alg !== "Ed25519") return false;
  return true;
}

async function jwkThumbprintEd25519(x: string): Promise<string> {
  const canonical = JSON.stringify({ crv: "Ed25519", kty: "OKP", x });
  const digest = await crypto.subtle.digest(
    "SHA-256",
    toArrayBuffer(new TextEncoder().encode(canonical)),
  );
  return bytesToBase64Url(new Uint8Array(digest));
}

async function selectDirectoryKey(
  keys: unknown[],
  keyId: string | null,
): Promise<(DirectoryJwk & { x: string }) | null> {
  const edKeys = keys.filter(isEligibleEd25519Jwk);
  if (edKeys.length === 0) return null;

  if (!keyId) {
    return edKeys.length === 1 ? edKeys[0] : null;
  }

  const exactMatches = edKeys.filter((k) => k.kid === keyId);
  if (exactMatches.length === 1) return exactMatches[0];
  if (exactMatches.length > 1) return null;

  // Reject if directory explicitly defines kids and none match (unless RFC 7638 thumbprint matches a keyless key).
  const keyless = edKeys.filter((k) => k.kid === undefined);
  for (const k of keyless) {
    if ((await jwkThumbprintEd25519(k.x)) === keyId) {
      return k;
    }
  }
  if (edKeys.every((k) => k.kid === undefined) && edKeys.length === 1) {
    return edKeys[0];
  }
  return null;
}

/**
 * Cryptographically verify an RFC 9421 Web Bot Auth request against the agent's
 * `/.well-known/http-message-signatures-directory` Ed25519 JWK set. Never throws.
 */
export async function verifyWebBotAuth(
  req: Request,
  info: WebBotAuthInfo,
  deps?: { fetch?: typeof fetch; now?: () => number; timeoutMs?: number },
): Promise<WebBotAuthInfo> {
  try {
    if (!info.present || !info.label) {
      return {
        ...info,
        verified: null,
        verifyNote: "Missing Signature-Input or Signature header",
      };
    }
    if (info.tag !== "web-bot-auth") {
      return {
        ...info,
        verified: false,
        verifyNote: 'Unsupported signature tag (expected "web-bot-auth")',
      };
    }
    if (!info.coveredComponents.includes("signature-agent")) {
      return {
        ...info,
        verified: false,
        verifyNote: 'Signature does not cover "signature-agent"',
      };
    }
    const agentUrl = info.agent ? isSafePublicHttpsUrl(info.agent) : null;
    if (!agentUrl) {
      return {
        ...info,
        verified: false,
        verifyNote: "Invalid or unsafe Signature-Agent URL",
      };
    }

    const rawNow = (deps?.now ?? Date.now)();
    const nowSec = rawNow > 1e11 ? Math.floor(rawNow / 1000) : rawNow;
    if (info.expires === null || !Number.isFinite(info.expires)) {
      return {
        ...info,
        verified: false,
        verifyNote: "Missing or invalid signature expiration",
      };
    }
    if (info.expires <= nowSec) {
      return {
        ...info,
        verified: false,
        verifyNote: "Web Bot Auth signature expired",
      };
    }

    const sigHeader = req.headers.get("signature");
    if (!sigHeader) {
      return {
        ...info,
        verified: false,
        verifyNote: "Missing Signature header",
      };
    }
    const sigBytes = parseSignatureBytes(sigHeader, info.label);
    if (!sigBytes) {
      return {
        ...info,
        verified: false,
        verifyNote: `Missing or malformed signature for "${info.label}"`,
      };
    }

    const built = buildSignatureBase(req, info);
    if (!built.ok) {
      return {
        ...info,
        verified: false,
        verifyNote: built.note,
      };
    }

    const directoryUrl = `${agentUrl.origin}/.well-known/http-message-signatures-directory`;
    const fetchImpl = deps?.fetch ?? fetch;
    let dirRes: Response;
    try {
      dirRes = await fetchImpl(directoryUrl, {
        signal: AbortSignal.timeout(deps?.timeoutMs ?? DEFAULT_DIRECTORY_TIMEOUT_MS),
        headers: {
          accept: "application/http-message-signatures-directory+json, application/json",
        },
      });
    } catch {
      return {
        ...info,
        verified: null,
        verifyNote: "Key directory fetch failed",
      };
    }

    if (!dirRes.ok) {
      return {
        ...info,
        verified: null,
        verifyNote: `Key directory returned HTTP ${dirRes.status}`,
      };
    }

    let jwks: { keys?: unknown };
    try {
      jwks = (await dirRes.json()) as { keys?: unknown };
    } catch {
      return {
        ...info,
        verified: null,
        verifyNote: "Key directory returned invalid JSON",
      };
    }
    if (!jwks || !Array.isArray(jwks.keys)) {
      return {
        ...info,
        verified: null,
        verifyNote: "Key directory missing keys array",
      };
    }

    const selected = await selectDirectoryKey(jwks.keys, info.keyId);
    if (!selected) {
      return {
        ...info,
        verified: false,
        verifyNote: "No matching Ed25519 key in directory",
      };
    }

    const cryptoKey = await crypto.subtle.importKey(
      "jwk",
      { kty: "OKP", crv: "Ed25519", x: selected.x },
      { name: "Ed25519" },
      false,
      ["verify"],
    );

    const baseBytes = new TextEncoder().encode(built.base);
    const valid = await crypto.subtle.verify(
      "Ed25519",
      cryptoKey,
      toArrayBuffer(sigBytes),
      toArrayBuffer(baseBytes),
    );

    return {
      ...info,
      verified: valid,
      verifyNote: valid
        ? "Verified via Ed25519 directory JWK"
        : "Ed25519 signature verification failed",
    };
  } catch {
    return {
      ...info,
      verified: null,
      verifyNote: "Web Bot Auth verification error",
    };
  }
}

const DATACENTER_ASNS = new Set<number>([
  8068, // Microsoft
  8075, // Microsoft Azure
  8560, // IONOS / 1&1
  8987, // Amazon
  9009, // M247
  12876, // Scaleway / Online SAS
  14061, // DigitalOcean
  14618, // Amazon AWS
  15169, // Google Cloud
  16265, // Leaseweb
  16276, // OVH
  16509, // Amazon AWS
  20473, // Vultr / Choopa
  24940, // Hetzner
  28753, // Leaseweb
  31898, // Oracle Cloud
  36007, // Kamatera
  37963, // Alibaba Cloud
  38895, // Amazon AWS
  40021, // Contabo
  40924, // Fly.io
  45090, // Tencent Cloud
  45102, // Alibaba Cloud
  47583, // Hostinger
  51167, // Contabo
  53667, // FranTech / BuyVM
  59253, // Leaseweb
  60068, // Datacamp / CDN77
  60781, // Leaseweb
  63949, // Linode / Akamai Connected Cloud
  132203, // Tencent Cloud
  202053, // UpCloud
  212238, // Datacamp
  212317, // Hetzner
  213230, // Hetzner
  396982, // Google Cloud
]);

const DATACENTER_ORG_RE =
  /\b(?:amazon|aws|digitalocean|hetzner|ovh|linode|vultr|choopa|oracle\s+cloud|alibaba|aliyun|tencent|scaleway|contabo|leaseweb|upcloud|hostinger|ionos|m247|datacamp|kamatera|frantech|rackspace|softlayer|ibm\s+cloud|google\s+cloud|google\s+llc|microsoft\s+azure|microsoft\s+corporation|akamai\s+connected\s+cloud|clouvider|equinix|hosting|datacenter|data\s*center|colocation|vps)\b/i;

/** Whether an ASN or AS organization string belongs to a major cloud, VPS, or hosting provider. */
export function isDatacenterAsn(asn?: number, asOrg?: string): boolean {
  if (typeof asn === "number" && Number.isFinite(asn) && DATACENTER_ASNS.has(asn)) {
    return true;
  }
  if (typeof asOrg === "string" && asOrg.trim().length > 0 && DATACENTER_ORG_RE.test(asOrg)) {
    return true;
  }
  return false;
}

function detectSecChUaMismatch(ua: string, headers: Record<string, string>): boolean {
  const uaLower = ua.toLowerCase();
  const chromeMatch = ua.match(/\b(?:headless)?chrome\/([1-9]\d*)\b/i);
  const edgMatch = ua.match(/\bedg\/([1-9]\d*)\b/i);
  const oprMatch = ua.match(/\bopr\/([1-9]\d*)\b/i);
  const uaChromeMajor = chromeMatch ? Number(chromeMatch[1]) : null;
  const uaEdgMajor = edgMatch ? Number(edgMatch[1]) : null;

  const secChUa = getHeaderCaseInsensitive(headers, "sec-ch-ua");
  if (secChUa) {
    for (const match of secChUa.matchAll(/"([^"]+)"\s*;\s*v="([^"]+)"/gi)) {
      const brand = match[1].toLowerCase();
      const verMajor = parseInt(match[2], 10);
      if (brand.includes("not")) continue;
      if (brand === "microsoft edge") {
        if (uaEdgMajor === null) return true;
        if (!Number.isNaN(verMajor) && verMajor !== uaEdgMajor) return true;
      } else if (brand === "google chrome") {
        if (uaEdgMajor !== null || oprMatch !== null) return true;
        if (uaChromeMajor !== null && !Number.isNaN(verMajor) && verMajor !== uaChromeMajor) {
          return true;
        }
      } else if (brand === "chromium") {
        if (uaChromeMajor !== null && !Number.isNaN(verMajor) && verMajor !== uaChromeMajor) {
          return true;
        }
      }
    }
  }

  const rawPlatform = getHeaderCaseInsensitive(headers, "sec-ch-ua-platform");
  if (rawPlatform) {
    const platform = unquoteSfString(rawPlatform).toLowerCase();
    const knownPlatforms = new Set(["android", "windows", "macos", "linux", "chrome os", "ios"]);
    if (knownPlatforms.has(platform)) {
      let expected: string | null = null;
      if (uaLower.includes("android")) expected = "android";
      else if (uaLower.includes("cros")) expected = "chrome os";
      else if (uaLower.includes("iphone") || uaLower.includes("ipad")) expected = "ios";
      else if (uaLower.includes("windows")) expected = "windows";
      else if (uaLower.includes("macintosh") || uaLower.includes("mac os x")) expected = "macos";
      else if (uaLower.includes("linux") || uaLower.includes("x11")) expected = "linux";
      if (expected && platform !== expected) return true;
    }
  }

  return false;
}

// Fetch Metadata (https://w3c.github.io/webappsec-fetch-metadata/): the values a browser can put in
// each header. Chrome 76+, Firefox 90+ and Safari 16.4+ send Site, Mode and Dest together on every
// request to a potentially trustworthy URL, so uatracer.com over HTTPS always gets all three.
const SEC_FETCH_SITE_VALUES = new Set(["cross-site", "same-origin", "same-site", "none"]);
const SEC_FETCH_MODE_VALUES = new Set([
  "cors",
  "navigate",
  "no-cors",
  "same-origin",
  "websocket",
  "webtransport",
]);
const SEC_FETCH_DEST_VALUES = new Set([
  "audio",
  "audioworklet",
  "document",
  "embed",
  "empty",
  "fencedframe",
  "font",
  "frame",
  "iframe",
  "image",
  "json",
  "manifest",
  "object",
  "paintworklet",
  "report",
  "script",
  "serviceworker",
  "sharedworker",
  "style",
  "track",
  "video",
  "webidentity",
  "worker",
  "xslt",
]);
const SEC_FETCH_NAVIGATION_DESTS = new Set([
  "document",
  "embed",
  "fencedframe",
  "frame",
  "iframe",
  "object",
]);

/**
 * True when the Sec-Fetch-* headers could not have come from a browser: only some of Site, Mode
 * and Dest present, a value outside the spec's set, a navigation to a non-navigable destination,
 * or Sec-Fetch-User on anything but a navigation (where the only legal value is `?1`).
 */
export function secFetchHeadersInvalid(headers: Record<string, string>): boolean {
  const site = getHeaderCaseInsensitive(headers, "sec-fetch-site")?.toLowerCase() ?? null;
  const mode = getHeaderCaseInsensitive(headers, "sec-fetch-mode")?.toLowerCase() ?? null;
  const dest = getHeaderCaseInsensitive(headers, "sec-fetch-dest")?.toLowerCase() ?? null;
  const user = getHeaderCaseInsensitive(headers, "sec-fetch-user");
  const present = [site, mode, dest].filter((v) => v !== null).length;
  if (present === 0) return user !== null;
  if (present < 3) return true;
  if (!SEC_FETCH_SITE_VALUES.has(site as string)) return true;
  if (!SEC_FETCH_MODE_VALUES.has(mode as string)) return true;
  if (!SEC_FETCH_DEST_VALUES.has(dest as string)) return true;
  if (mode === "navigate" && !SEC_FETCH_NAVIGATION_DESTS.has(dest as string)) return true;
  if (user !== null && (user !== "?1" || mode !== "navigate")) return true;
  return false;
}

function hasAnySecFetch(headers: Record<string, string>): boolean {
  return ["sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user"].some(
    (h) => getHeaderCaseInsensitive(headers, h) !== null,
  );
}

/** Desktop or mobile Safari (WebKit `Version/N ... Safari/`) that is not a Chromium or Firefox build. */
function safariMajor(ua: string): number | null {
  if (/\b(?:chrome|chromium|crios|fxios|edg|edgios|opr|firefox)\//i.test(ua)) return null;
  if (!/\bsafari\//i.test(ua)) return null;
  const m = ua.match(/\bversion\/([1-9]\d*)\b/i);
  return m ? Number(m[1]) : null;
}

/**
 * Compute sorted, deduplicated anomaly flags for a trace based on UA, headers, Cloudflare edge
 * metadata, bot verification status, and fetched probe asset kinds.
 */
export function detectTraceAnomalies(input: {
  ua: string;
  headers: Record<string, string>;
  cf?: CfEdgeMeta;
  verified?: BotVerification | null;
  kinds?: AssetKind[];
}): string[] {
  const flags = new Set<string>();
  const ua = input.ua || "";

  if (input.verified?.status === "unverified") {
    flags.add("spoofed-bot");
  }
  if (input.kinds?.includes("robots-disallowed")) {
    flags.add("robots-disallowed-fetched");
  }

  const family = classifyAgentFamily(ua, input.verified?.bot);
  const looksLikeBot =
    Boolean(input.verified) ||
    family.category !== "browser" ||
    /\b(?:[a-z0-9-]*bot|crawler|spider|slurp|fetcher|archiver)\b|compatible;/i.test(ua);

  const isModernChromium = /\b(?:headless)?(?:chrome|edg)\/(1\d{2,}|[2-9]\d{2,})\b/i.test(ua);
  const isModernFirefox = /\bfirefox\/(1\d{2,}|[2-9]\d{2,})\b/i.test(ua);

  if (!looksLikeBot && (isModernChromium || isModernFirefox)) {
    if (isDatacenterAsn(input.cf?.asn, input.cf?.asOrg)) {
      flags.add("datacenter-browser");
    }
    if (input.cf?.httpProtocol?.toUpperCase() === "HTTP/1.1") {
      flags.add("http1-modern-browser");
    }
  }

  if (!looksLikeBot && isModernChromium) {
    if (input.cf && !getHeaderCaseInsensitive(input.headers, "sec-ch-ua")) {
      flags.add("missing-sec-ch-ua");
    }
    if (detectSecChUaMismatch(ua, input.headers)) {
      flags.add("sec-ch-ua-mismatch");
    }
  }

  if (!looksLikeBot) {
    const safari = safariMajor(ua);
    const isModernSafari = safari !== null && safari >= 17;
    // Gate "missing" on edge metadata, as with Sec-CH-UA: only a real Cloudflare request is HTTPS
    // to a browser-visible origin, which is when browsers attach Fetch Metadata.
    if (
      input.cf &&
      (isModernChromium || isModernFirefox || isModernSafari) &&
      !hasAnySecFetch(input.headers)
    ) {
      flags.add("missing-sec-fetch");
    }
    if (secFetchHeadersInvalid(input.headers)) {
      flags.add("sec-fetch-invalid");
    }
    const isFirefox = /\bfirefox\/\d/i.test(ua) && !/\b(?:chrome|chromium|edg)\//i.test(ua);
    if ((isFirefox || safari !== null) && getHeaderCaseInsensitive(input.headers, "sec-ch-ua")) {
      flags.add("client-hints-non-chromium");
    }
  }

  return [...flags].sort();
}
