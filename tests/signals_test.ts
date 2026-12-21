// Signals unit tests: RFC 9421 Web Bot Auth parsing & Ed25519 verification, SSRF checks,
// datacenter ASN heuristics, anomaly detection, and agent family classification.

import "./testenv.ts";
import { describe, expect, test } from "vitest";
import {
  ANOMALY_LABELS,
  detectTraceAnomalies,
  isDatacenterAsn,
  isSafePublicHttpsUrl,
  parseWebBotAuth,
  secFetchHeadersInvalid,
  verifyWebBotAuth,
} from "../signals.ts";
import { classifyAgentFamily } from "../storage.ts";

// What a browser sends on a top-level navigation typed into the address bar.
const NAV_FETCH_HEADERS: Record<string, string> = {
  "sec-fetch-site": "none",
  "sec-fetch-mode": "navigate",
  "sec-fetch-dest": "document",
  "sec-fetch-user": "?1",
};
const CHROME_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const CHROME_HINTS: Record<string, string> = {
  "sec-ch-ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
  "sec-ch-ua-platform": '"Windows"',
};
const FIREFOX_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0";
const SAFARI_17_UA =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15";
const SAFARI_15_UA =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.6 Safari/605.1.15";
const CRIOS_UA =
  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.6778.73 Mobile/15E148 Safari/604.1";

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function headersToRecord(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((v, k) => {
    out[k] = v;
  });
  return out;
}

async function makeSignedRequest(opts: {
  url?: string;
  method?: string;
  agent?: string;
  created?: number;
  expires?: number;
  keyId?: string;
  tag?: string;
  coveredComponents?: string[];
  omitKidInJwk?: boolean;
  tamperSig?: boolean;
}): Promise<{
  req: Request;
  jwk: JsonWebKey & { kid?: string };
}> {
  const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const rawPub = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey & {
    x: string;
    kid?: string;
  };

  const canonical = JSON.stringify({ crv: "Ed25519", kty: "OKP", x: rawPub.x });
  const thumbprint = bytesToBase64Url(
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", toArrayBuffer(new TextEncoder().encode(canonical))),
    ),
  );
  const keyId = opts.keyId ?? thumbprint;
  const jwk: JsonWebKey & { kid?: string } = opts.omitKidInJwk
    ? { kty: "OKP", crv: "Ed25519", x: rawPub.x }
    : { kty: "OKP", crv: "Ed25519", x: rawPub.x, kid: keyId };

  const targetUrl = opts.url ?? "https://uatracer.com/probe?check=1";
  const method = (opts.method ?? "GET").toUpperCase();
  const agent = opts.agent ?? "https://bot.example.com/about";
  const created = opts.created ?? 1_700_000_000;
  const expires = opts.expires ?? 1_700_011_111;
  const tag = opts.tag ?? "web-bot-auth";
  const covered = opts.coveredComponents ?? [
    "@authority",
    "@path",
    "@method",
    "@query",
    "signature-agent",
  ];

  const sigAgentHeader = `"${agent}"`;
  const innerList = `(${covered.map((c) => `"${c}"`).join(" ")})`;
  const sigParams = `${innerList};created=${created};expires=${expires};keyid="${keyId}";tag="${tag}"`;
  const sigInputHeader = `sig1=${sigParams}`;

  const u = new URL(targetUrl);
  const headers = new Headers({
    "signature-agent": sigAgentHeader,
    "signature-input": sigInputHeader,
  });

  const baseLines: string[] = [];
  for (const comp of covered) {
    if (comp === "@authority") baseLines.push(`"@authority": ${u.host}`);
    else if (comp === "@path") baseLines.push(`"@path": ${u.pathname}`);
    else if (comp === "@method") baseLines.push(`"@method": ${method}`);
    else if (comp === "@query") baseLines.push(`"@query": ${u.search || "?"}`);
    else baseLines.push(`"${comp.toLowerCase()}": ${headers.get(comp) ?? ""}`);
  }
  baseLines.push(`"@signature-params": ${sigParams}`);
  const base = baseLines.join("\n");

  const sigRaw = new Uint8Array(
    await crypto.subtle.sign(
      "Ed25519",
      kp.privateKey,
      toArrayBuffer(new TextEncoder().encode(base)),
    ),
  );
  if (opts.tamperSig) {
    sigRaw[0] ^= 0xff;
  }
  headers.set("signature", `sig1=:${bytesToBase64(sigRaw)}:`);

  return {
    req: new Request(targetUrl, { method, headers }),
    jwk,
  };
}

describe("signals", () => {
  describe("parseWebBotAuth", () => {
    test("returns null when no signature headers are present", () => {
      expect(parseWebBotAuth({ "user-agent": "Mozilla/5.0" })).toBeNull();
      expect(parseWebBotAuth({ "signature-agent": "   " })).toBeNull();
    });

    test("parses case-insensitive RFC 9421 Web Bot Auth headers and bounds agent", () => {
      const longAgent = `https://agent.example.com/${"a".repeat(300)}`;
      const parsed = parseWebBotAuth({
        "Signature-Agent": `"${longAgent}"`,
        "SIGNATURE-INPUT":
          'sig1=("@authority" "@path" "signature-agent");created=1700000000;expires=1700011111;keyid="ba3e64==";tag="web-bot-auth"',
        Signature: "sig1=:AQID:",
      });
      expect(parsed).not.toBeNull();
      expect(parsed!.present).toBe(true);
      expect(parsed!.label).toBe("sig1");
      expect(parsed!.agent).toBe(longAgent.slice(0, 256));
      expect(parsed!.agent!.length).toBe(256);
      expect(parsed!.coveredComponents).toEqual(["@authority", "@path", "signature-agent"]);
      expect(parsed!.created).toBe(1700000000);
      expect(parsed!.expires).toBe(1700011111);
      expect(parsed!.keyId).toBe("ba3e64==");
      expect(parsed!.tag).toBe("web-bot-auth");
      expect(parsed!.verified).toBeNull();
      expect(parsed!.verifyNote.toLowerCase()).toContain("not yet");
    });

    test("prefers the web-bot-auth member when multiple Signature-Input members exist", () => {
      const parsed = parseWebBotAuth({
        "signature-agent": 'bot1="https://bot.example.com"',
        "signature-input":
          'other=("@method");created=100;tag="custom", bot=("@authority" "signature-agent");created=1700000000;expires=1700000300;keyid="k1";tag="web-bot-auth"',
        signature: "bot=:AQID:",
      });
      expect(parsed?.label).toBe("bot");
      expect(parsed?.tag).toBe("web-bot-auth");
      expect(parsed?.keyId).toBe("k1");
      expect(parsed?.agent).toBe("https://bot.example.com");
      expect(parsed?.coveredComponents).toEqual(["@authority", "signature-agent"]);
    });

    test("marks incomplete headers clearly with verified=null", () => {
      const parsed = parseWebBotAuth({
        "signature-agent": '"https://bot.example.com"',
      });
      expect(parsed).not.toBeNull();
      expect(parsed!.present).toBe(true);
      expect(parsed!.label).toBe("");
      expect(parsed!.agent).toBe("https://bot.example.com");
      expect(parsed!.verified).toBeNull();
      expect(parsed!.verifyNote.toLowerCase()).toContain("incomplete");
    });
  });

  describe("isSafePublicHttpsUrl", () => {
    test("blocks SSRF targets, non-HTTPS, credentials, and custom ports", () => {
      const blocked = [
        "",
        "not-a-url",
        "http://example.com",
        "https://127.0.0.1",
        "https://127.0.0.1/agent",
        "https://10.0.0.5",
        "https://169.254.169.254/latest/meta-data",
        "https://2130706433",
        "https://[::1]",
        "https://[fe80::1]",
        "https://localhost",
        "https://localhost.",
        "https://sub.localhost",
        "https://service.local",
        "https://metadata.google.internal",
        "https://user:pass@example.com",
        "https://example.com:8443/agent",
      ];
      for (const raw of blocked) {
        expect(isSafePublicHttpsUrl(raw), raw).toBeNull();
      }
    });

    test("allows public HTTPS URLs with empty port or port 443", () => {
      expect(isSafePublicHttpsUrl("https://bot.example.com/info")?.origin).toBe(
        "https://bot.example.com",
      );
      expect(isSafePublicHttpsUrl("https://bot.example.com:443/info")?.origin).toBe(
        "https://bot.example.com",
      );
    });
  });

  describe("verifyWebBotAuth", () => {
    test("verifies a real Ed25519 RFC 9421 signed request against the agent key directory", async () => {
      const { req, jwk } = await makeSignedRequest({});
      const parsed = parseWebBotAuth(headersToRecord(req.headers))!;

      let fetchedUrl = "";
      const verified = await verifyWebBotAuth(req, parsed, {
        now: () => 1_700_000_500_000, // ms timestamp
        fetch: (input) => {
          fetchedUrl = typeof input === "string" ? input : input.toString();
          return Promise.resolve(
            new Response(JSON.stringify({ keys: [jwk] }), {
              status: 200,
              headers: { "content-type": "application/http-message-signatures-directory+json" },
            }),
          );
        },
      });

      expect(fetchedUrl).toBe(
        "https://bot.example.com/.well-known/http-message-signatures-directory",
      );
      expect(verified.verified).toBe(true);
      expect(verified.verifyNote.toLowerCase()).toContain("verified");
    });

    test("matches keyless Ed25519 JWK by RFC 7638 thumbprint", async () => {
      const { req, jwk } = await makeSignedRequest({ omitKidInJwk: true });
      const parsed = parseWebBotAuth(headersToRecord(req.headers))!;
      const verified = await verifyWebBotAuth(req, parsed, {
        now: () => 1_700_000_500, // seconds timestamp also accepted
        fetch: () => Promise.resolve(new Response(JSON.stringify({ keys: [jwk] }))),
      });
      expect(verified.verified).toBe(true);
    });

    test("rejects bad Ed25519 signature bytes", async () => {
      const { req, jwk } = await makeSignedRequest({ tamperSig: true });
      const parsed = parseWebBotAuth(headersToRecord(req.headers))!;
      const verified = await verifyWebBotAuth(req, parsed, {
        now: () => 1_700_000_500,
        fetch: () => Promise.resolve(new Response(JSON.stringify({ keys: [jwk] }))),
      });
      expect(verified.verified).toBe(false);
    });

    test("rejects expired signatures without fetching directory", async () => {
      const { req } = await makeSignedRequest({ expires: 1_700_001_000 });
      const parsed = parseWebBotAuth(headersToRecord(req.headers))!;
      let fetched = 0;
      const verified = await verifyWebBotAuth(req, parsed, {
        now: () => 1_700_001_000,
        fetch: () => {
          fetched++;
          return Promise.resolve(new Response("{}"));
        },
      });
      expect(verified.verified).toBe(false);
      expect(verified.verifyNote.toLowerCase()).toContain("expired");
      expect(fetched).toBe(0);
    });

    test("rejects signatures that fail to cover signature-agent", async () => {
      const { req } = await makeSignedRequest({
        coveredComponents: ["@authority", "@path"],
      });
      const parsed = parseWebBotAuth(headersToRecord(req.headers))!;
      let fetched = 0;
      const verified = await verifyWebBotAuth(req, parsed, {
        now: () => 1_700_000_500,
        fetch: () => {
          fetched++;
          return Promise.resolve(new Response("{}"));
        },
      });
      expect(verified.verified).toBe(false);
      expect(verified.verifyNote).toContain("signature-agent");
      expect(fetched).toBe(0);
    });

    test("rejects wrong tag and SSRF agent URLs before fetching", async () => {
      const wrongTag = await makeSignedRequest({ tag: "not-web-bot-auth" });
      const p1 = parseWebBotAuth(headersToRecord(wrongTag.req.headers))!;
      const r1 = await verifyWebBotAuth(wrongTag.req, p1, { now: () => 1_700_000_500 });
      expect(r1.verified).toBe(false);

      const ssrf = await makeSignedRequest({ agent: "https://127.0.0.1/agent" });
      const p2 = parseWebBotAuth(headersToRecord(ssrf.req.headers))!;
      const r2 = await verifyWebBotAuth(ssrf.req, p2, { now: () => 1_700_000_500 });
      expect(r2.verified).toBe(false);
    });

    test("degrades gracefully with verified=null when directory fetch fails", async () => {
      const { req } = await makeSignedRequest({});
      const parsed = parseWebBotAuth(headersToRecord(req.headers))!;
      const res503 = await verifyWebBotAuth(req, parsed, {
        now: () => 1_700_000_500,
        fetch: () => Promise.resolve(new Response("down", { status: 503 })),
      });
      expect(res503.verified).toBeNull();

      const resErr = await verifyWebBotAuth(req, parsed, {
        now: () => 1_700_000_500,
        fetch: () => Promise.reject(new Error("network failure")),
      });
      expect(resErr.verified).toBeNull();
    });

    test("rejects when directory contains no matching kid", async () => {
      const { req, jwk } = await makeSignedRequest({ keyId: "expected-kid" });
      const parsed = parseWebBotAuth(headersToRecord(req.headers))!;
      const res = await verifyWebBotAuth(req, parsed, {
        now: () => 1_700_000_500,
        fetch: () =>
          Promise.resolve(new Response(JSON.stringify({ keys: [{ ...jwk, kid: "other-kid" }] }))),
      });
      expect(res.verified).toBe(false);
    });
  });

  describe("isDatacenterAsn & detectTraceAnomalies", () => {
    test("ANOMALY_LABELS documents all ten anomaly keys", () => {
      expect(Object.keys(ANOMALY_LABELS).sort()).toEqual([
        "client-hints-non-chromium",
        "css-media-trap-fetched",
        "datacenter-browser",
        "http1-modern-browser",
        "missing-sec-ch-ua",
        "missing-sec-fetch",
        "robots-disallowed-fetched",
        "sec-ch-ua-mismatch",
        "sec-fetch-invalid",
        "spoofed-bot",
      ]);
    });

    test("isDatacenterAsn detects major cloud/VPS ASNs and hosting org names", () => {
      expect(isDatacenterAsn(16509)).toBe(true);
      expect(isDatacenterAsn(14061)).toBe(true);
      expect(isDatacenterAsn(24940)).toBe(true);
      expect(isDatacenterAsn(undefined, "Hetzner Online GmbH")).toBe(true);
      expect(isDatacenterAsn(undefined, "Acme VPS Hosting LLC")).toBe(true);
      expect(isDatacenterAsn(7922, "Comcast Cable Communications, LLC")).toBe(false);
      expect(isDatacenterAsn(undefined, undefined)).toBe(false);
    });

    test("returns empty flags for a clean desktop Chrome request", () => {
      const flags = detectTraceAnomalies({
        ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        headers: {
          "sec-ch-ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
          "sec-ch-ua-platform": '"macOS"',
          ...NAV_FETCH_HEADERS,
        },
        cf: { asn: 7922, asOrg: "Comcast Cable Communications, LLC", httpProtocol: "HTTP/2" },
        verified: null,
        kinds: ["css", "js", "js-ran"],
      });
      expect(flags).toEqual([]);
    });

    test("detects all browser and bot anomaly flags and sorts/deduplicates them", () => {
      const browserFlags = detectTraceAnomalies({
        ua: "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Mobile Safari/537.36",
        headers: {
          "sec-ch-ua": '"Chromium";v="90", "Not_A Brand";v="99"',
          "sec-ch-ua-platform": '"Linux"',
          ...NAV_FETCH_HEADERS,
        },
        cf: { asn: 16509, asOrg: "Amazon Data Services", httpProtocol: "HTTP/1.1" },
        verified: null,
        kinds: ["robots-disallowed", "robots-disallowed"],
      });
      expect(browserFlags).toEqual([
        "datacenter-browser",
        "http1-modern-browser",
        "robots-disallowed-fetched",
        "sec-ch-ua-mismatch",
      ]);

      const missingHints = detectTraceAnomalies({
        ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
        headers: {},
        cf: { asn: 7922, asOrg: "Comcast", httpProtocol: "HTTP/2" },
      });
      expect(missingHints).toEqual(["missing-sec-ch-ua", "missing-sec-fetch"]);

      const firefoxHttp1 = detectTraceAnomalies({
        ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
        headers: { ...NAV_FETCH_HEADERS },
        cf: { asn: 7922, asOrg: "Comcast", httpProtocol: "HTTP/1.1" },
      });
      expect(firefoxHttp1).toEqual(["http1-modern-browser"]);

      const brandMismatch = detectTraceAnomalies({
        ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
        headers: {
          "sec-ch-ua": '"Google Chrome";v="131", "Chromium";v="131"',
          "sec-ch-ua-platform": '"Windows"',
          ...NAV_FETCH_HEADERS,
        },
        cf: { asn: 7922, asOrg: "Comcast", httpProtocol: "HTTP/2" },
      });
      expect(brandMismatch).toEqual(["sec-ch-ua-mismatch"]);

      const linuxAndroidMismatch = detectTraceAnomalies({
        ua: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        headers: {
          "sec-ch-ua": '"Google Chrome";v="131", "Chromium";v="131"',
          "sec-ch-ua-platform": '"Android"',
          ...NAV_FETCH_HEADERS,
        },
        cf: { asn: 7922, asOrg: "Comcast", httpProtocol: "HTTP/2" },
      });
      expect(linuxAndroidMismatch).toEqual(["sec-ch-ua-mismatch"]);

      const verifiedGooglebot = detectTraceAnomalies({
        ua: "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.69 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        headers: {},
        cf: { asn: 15169, asOrg: "Google LLC", httpProtocol: "HTTP/1.1" },
        verified: {
          bot: "Googlebot",
          status: "verified",
          note: "IP in Googlebot published range",
        },
      });
      expect(verifiedGooglebot).toEqual([]);

      const spoofed = detectTraceAnomalies({
        ua: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html) Chrome/131.0.0.0",
        headers: {},
        cf: { asn: 24940, asOrg: "Hetzner Online GmbH", httpProtocol: "HTTP/1.1" },
        verified: {
          bot: "Googlebot",
          status: "unverified",
          note: "UA claims Googlebot but IP not in published range",
        },
      });
      expect(spoofed).toEqual(["spoofed-bot"]);
    });
    test("flags modern browser UAs that send no Sec-Fetch-* headers on the edge", () => {
      const cf = { asn: 7922, asOrg: "Comcast", httpProtocol: "HTTP/2" };
      const chrome = detectTraceAnomalies({ ua: CHROME_UA, headers: { ...CHROME_HINTS }, cf });
      expect(chrome).toEqual(["missing-sec-fetch"]);
      const safari = detectTraceAnomalies({ ua: SAFARI_17_UA, headers: {}, cf });
      expect(safari).toEqual(["missing-sec-fetch"]);
      const firefox = detectTraceAnomalies({ ua: FIREFOX_UA, headers: {}, cf });
      expect(firefox).toEqual(["missing-sec-fetch"]);
      // Safari before 17 is left alone (Fetch Metadata shipped in 16.4), and without edge
      // metadata the request is not known to be a real HTTPS visit.
      expect(detectTraceAnomalies({ ua: SAFARI_15_UA, headers: {}, cf })).toEqual([]);
      expect(detectTraceAnomalies({ ua: CHROME_UA, headers: { ...CHROME_HINTS } })).toEqual([]);
      // Bots and CLI tools never claim to be browsers, so they are not expected to send them.
      expect(detectTraceAnomalies({ ua: "curl/8.5.0", headers: {}, cf })).toEqual([]);
      expect(
        detectTraceAnomalies({ ua: "Mozilla/5.0 (compatible; GPTBot/1.2)", headers: {}, cf }),
      ).toEqual([]);
      // Any one Sec-Fetch header is enough to clear "missing"; a partial set is "invalid" instead.
      expect(
        detectTraceAnomalies({
          ua: SAFARI_17_UA,
          headers: { "sec-fetch-mode": "navigate" },
          cf,
        }),
      ).toEqual(["sec-fetch-invalid"]);
    });

    test("accepts every shape of Sec-Fetch-* a browser sends", () => {
      expect(secFetchHeadersInvalid({})).toBe(false);
      expect(secFetchHeadersInvalid(NAV_FETCH_HEADERS)).toBe(false);
      expect(
        secFetchHeadersInvalid({
          "Sec-Fetch-Site": "cross-site",
          "Sec-Fetch-Mode": "navigate",
          "Sec-Fetch-Dest": "iframe",
        }),
      ).toBe(false);
      expect(
        secFetchHeadersInvalid({
          "sec-fetch-site": "same-origin",
          "sec-fetch-mode": "cors",
          "sec-fetch-dest": "empty",
        }),
      ).toBe(false);
      expect(
        secFetchHeadersInvalid({
          "sec-fetch-site": "same-origin",
          "sec-fetch-mode": "no-cors",
          "sec-fetch-dest": "image",
        }),
      ).toBe(false);
    });

    test("refuses Sec-Fetch-* combinations no browser sends", () => {
      const invalid: Record<string, string>[] = [
        { "sec-fetch-mode": "navigate", "sec-fetch-dest": "document" },
        { ...NAV_FETCH_HEADERS, "sec-fetch-site": "anywhere" },
        { ...NAV_FETCH_HEADERS, "sec-fetch-mode": "navigation" },
        { ...NAV_FETCH_HEADERS, "sec-fetch-dest": "page" },
        { ...NAV_FETCH_HEADERS, "sec-fetch-dest": "image" },
        { ...NAV_FETCH_HEADERS, "sec-fetch-user": "?0" },
        {
          "sec-fetch-site": "same-origin",
          "sec-fetch-mode": "cors",
          "sec-fetch-dest": "empty",
          "sec-fetch-user": "?1",
        },
        { "sec-fetch-user": "?1" },
      ];
      for (const headers of invalid) {
        expect(secFetchHeadersInvalid(headers), JSON.stringify(headers)).toBe(true);
        expect(
          detectTraceAnomalies({ ua: CHROME_UA, headers: { ...CHROME_HINTS, ...headers } }),
        ).toEqual(["sec-fetch-invalid"]);
      }
    });

    test("flags Sec-CH-UA from a Firefox or Safari user agent", () => {
      const headers = { ...NAV_FETCH_HEADERS, ...CHROME_HINTS };
      expect(detectTraceAnomalies({ ua: FIREFOX_UA, headers })).toEqual([
        "client-hints-non-chromium",
      ]);
      expect(detectTraceAnomalies({ ua: SAFARI_17_UA, headers })).toEqual([
        "client-hints-non-chromium",
      ]);
      // Chromium on iOS (CriOS) and Firefox on iOS (FxiOS) are WebKit but not "Safari" here.
      expect(detectTraceAnomalies({ ua: CRIOS_UA, headers: { ...NAV_FETCH_HEADERS } })).toEqual([]);
      expect(detectTraceAnomalies({ ua: CHROME_UA, headers })).toEqual([]);
    });
  });

  describe("classifyAgentFamily", () => {
    test("classifies crawlers, AI bots, social unfurlers, CLI fetchers, and browsers", () => {
      expect(classifyAgentFamily("Mozilla/5.0 (compatible; Googlebot/2.1)").slug).toBe("googlebot");
      expect(classifyAgentFamily("ChatGPT-User/1.0").slug).toBe("chatgpt-user");
      expect(classifyAgentFamily("MistralAI-User/1.0").slug).toBe("mistralai-user");
      expect(classifyAgentFamily("DuckAssistBot/1.0").slug).toBe("duckassistbot");
      expect(classifyAgentFamily("Mozilla/5.0 (compatible; AhrefsBot/7.0)").slug).toBe("ahrefsbot");
      expect(classifyAgentFamily("Slackbot-LinkExpanding 1.0").slug).toBe("social-unfurlers");
      expect(classifyAgentFamily("facebookexternalhit/1.1").slug).toBe("meta-facebook");
      expect(classifyAgentFamily("curl/8.5.0").slug).toBe("cli-fetchers");
      expect(
        classifyAgentFamily(
          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
        ).slug,
      ).toBe("edge");
      expect(
        classifyAgentFamily("Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0.0.0 Safari/537.36").slug,
      ).toBe("chrome");
      expect(classifyAgentFamily("CustomResearchBot/1.0").slug).toBe("other-bots");
      expect(classifyAgentFamily("").slug).toBe("other");
    });
  });
});
