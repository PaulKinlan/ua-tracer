// Pure-contract unit tests: formatting/parsing helpers that every page render
// and classification depends on.

import "./testenv.ts";
import { describe, expect, test } from "vitest";
import {
  cidrContains4,
  cidrContains6,
  clientIp,
  escapeHtml,
  fmtDelta,
  fmtTs,
  type HandlerContext,
  ipv4ToInt,
  ipv6ToBigInt,
  uaHeadline,
} from "../server.ts";

function peer(hostname: string): HandlerContext {
  return { peerIp: hostname };
}

describe("unit_format", () => {
  test("escapeHtml neutralises the five HTML-significant characters", () => {
    expect(escapeHtml(`<a href="x">&'`)).toBe("&lt;a href=&quot;x&quot;&gt;&amp;&#39;");
    expect(escapeHtml("plain text")).toBe("plain text");
  });

  test("fmtTs renders an ISO instant in the UTC label the pages show", () => {
    expect(fmtTs(0)).toBe("1970-01-01 00:00:00.000 UTC");
  });

  test("fmtDelta picks ms / s / m / h bands at the boundaries", () => {
    const cases: [number, string][] = [
      [0, "0ms"],
      [999, "999ms"],
      [1000, "1.0s"],
      [1500, "1.5s"],
      [59999, "60.0s"],
      [60000, "1m"],
      [3599999, "59m"],
      [3600000, "1h 0m"],
      [3900000, "1h 5m"],
    ];
    for (const [ms, want] of cases) {
      expect(fmtDelta(ms)).toBe(want);
    }
  });

  test("uaHeadline prefers the 'compatible;' bot token", () => {
    const ua = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
    expect(uaHeadline(ua)).toBe("Googlebot/2.1");
    const bing = "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)";
    expect(uaHeadline(bing)).toBe("bingbot/2.0");
  });

  test("uaHeadline prefers the browser token over engine noise", () => {
    const chrome =
      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
    expect(uaHeadline(chrome)).toBe("Chrome/120.0.0.0");
    const firefox = "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0";
    expect(uaHeadline(firefox)).toBe("Firefox/121.0");
  });

  test("uaHeadline falls back to the last token, then the first word", () => {
    expect(uaHeadline("curl/8.0.1")).toBe("curl/8.0.1");
    expect(uaHeadline("Mozilla/5.0")).toBe("Mozilla/5.0");
  });

  test("uaHeadline labels a missing user-agent explicitly", () => {
    expect(uaHeadline("")).toBe("(no user-agent)");
  });

  test("clientIp is the connection peer, not a claim the request makes about itself", () => {
    const spoofed = clientIp(
      new Request("https://uatracer.com/", {
        headers: { "x-forwarded-for": "1.2.3.4, 5.6.7.8", "x-real-ip": "9.9.9.9" },
      }),
      peer("203.0.113.7"),
    );
    expect(spoofed).toBe("203.0.113.7");

    const chain = clientIp(
      new Request("https://uatracer.com/", {
        headers: { "x-forwarded-for": "66.249.66.1, 198.51.100.99, 10.0.0.1" },
      }),
      peer("203.0.113.7"),
    );
    expect(chain).toBe("203.0.113.7");

    const mapped = clientIp(new Request("https://uatracer.com/"), peer("::ffff:203.0.113.7"));
    expect(mapped).toBe("203.0.113.7");

    const mappedUpper = clientIp(new Request("https://uatracer.com/"), peer("::FFFF:203.0.113.7"));
    expect(mappedUpper).toBe("203.0.113.7");

    const claimedMapped = clientIp(
      new Request("https://uatracer.com/", {
        headers: { "x-forwarded-for": "::FFFF:66.249.66.1" },
      }),
    );
    expect(claimedMapped).toBe("66.249.66.1");

    const claimed = clientIp(
      new Request("https://uatracer.com/", {
        headers: { "x-forwarded-for": "1.2.3.4, 5.6.7.8" },
      }),
    );
    expect(claimed).toBe("1.2.3.4");

    const real = clientIp(
      new Request("https://uatracer.com/", { headers: { "x-real-ip": "9.9.9.9" } }),
    );
    expect(real).toBe("9.9.9.9");

    const none = clientIp(new Request("https://uatracer.com/"));
    expect(none).toBe("unknown");
  });

  test("ipv4ToInt rejects anything that is not a dotted quad", () => {
    expect(ipv4ToInt("1.2.3.4")).toBe(0x01020304);
    expect(ipv4ToInt("0.0.0.0")).toBe(0);
    expect(ipv4ToInt("255.255.255.255")).toBe(4294967295);
    for (const bad of ["1.2.3", "1.2.3.4.5", "256.1.1.1", "-1.2.3.4", "a.b.c.d", ""]) {
      expect(ipv4ToInt(bad)).toBeNull();
    }
  });

  test("cidrContains4 matches inside a prefix and misses outside it", () => {
    const in24 = ipv4ToInt("66.249.66.5")!;
    expect(cidrContains4("66.249.66.0/24", in24)).toBe(true);
    expect(cidrContains4("66.249.66.0/24", ipv4ToInt("66.249.67.5")!)).toBe(false);
    expect(cidrContains4("1.2.3.4/32", ipv4ToInt("1.2.3.4")!)).toBe(true);
    expect(cidrContains4("1.2.3.4/32", ipv4ToInt("1.2.3.5")!)).toBe(false);
    expect(cidrContains4("0.0.0.0/0", ipv4ToInt("203.0.113.9")!)).toBe(true);
  });

  test("cidrContains4 fails closed on malformed prefixes", () => {
    const ip = ipv4ToInt("1.2.3.4")!;
    for (const bad of ["1.2.3.0/33", "1.2.3.0/-1", "1.2.3.0/x", "999.2.3.0/24", ""]) {
      expect(cidrContains4(bad, ip)).toBe(false);
    }
    expect(cidrContains4("16909060", 16909060)).toBe(true);
    expect(cidrContains4("1.2.3.4", ip)).toBe(false);
  });

  test("ipv6ToBigInt parses full, compressed, and embedded-IPv4 addresses", () => {
    expect(ipv6ToBigInt("::")).toBe(0n);
    expect(ipv6ToBigInt("::1")).toBe(1n);
    expect(ipv6ToBigInt("2001:4860:4801:1100::1")).toBe(0x20014860480111000000000000000001n);
    expect(ipv6ToBigInt("2001:0db8:0000:0000:0000:0000:0000:0001")).toBe(
      ipv6ToBigInt("2001:db8::1"),
    );
    expect(ipv6ToBigInt("::ffff:192.0.2.1")).toBe(0x00000000000000000000ffffc0000201n);
    for (const bad of [
      "",
      "1.2.3.4",
      "2001:db8::1::2",
      "2001:db8:1:2:3:4:5:6:7",
      "2001:db8::gggg",
      "fe80::1%eth0",
      "1:2:3:4:5:6:7",
    ]) {
      expect(ipv6ToBigInt(bad)).toBeNull();
    }
  });

  test("cidrContains6 handles /0, /32, /48, /64, /128 and fails closed on invalid CIDRs", () => {
    const gBot = ipv6ToBigInt("2001:4860:4801:1100::1")!;
    expect(cidrContains6("2001:4860:4801::/48", gBot)).toBe(true);
    expect(cidrContains6("2001:4860:4801:1100::/64", gBot)).toBe(true);
    expect(cidrContains6("2001:4860:4801:1101::/64", gBot)).toBe(false);
    expect(cidrContains6("2001:4860::/32", gBot)).toBe(true);
    expect(cidrContains6("2001:4860:4801:1100::1/128", gBot)).toBe(true);
    expect(cidrContains6("2001:4860:4801:1100::2/128", gBot)).toBe(false);
    expect(cidrContains6("::/0", gBot)).toBe(true);

    // Bare address without a slash and out-of-range prefix lengths fail closed.
    for (const bad of [
      "2001:4860:4801:1100::1",
      "2001:4860::/129",
      "2001:4860::/-1",
      "2001:4860::/abc",
      "not-an-ip/64",
    ]) {
      expect(cidrContains6(bad, gBot)).toBe(false);
    }
  });
});
