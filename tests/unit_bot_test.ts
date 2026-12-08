// Bot verification contract: UA -> claimed bot family, and IP -> verified /
// unverified / unverifiable (IPv4 + IPv6 CIDR matching).

import { beforeEach, describe, expect, test } from "vitest";
import { runBackfillVerified } from "../backfill-verified.ts";
import {
  BOT_RANGES_REFRESH_AHEAD_MS,
  botPublishesRanges,
  classifyBot,
  refreshBotRanges,
} from "../bot-verification.ts";
import {
  expandIpv6,
  forwardConfirmedRdns,
  RDNS_BOTS,
  RDNS_CACHE_TTL_MS,
  RDNS_ERROR_BACKOFF_MS,
  rdnsBotForUa,
  resetRdnsSchemaFlag,
  reverseName,
  runRdnsVerification,
} from "../rdns.ts";
import { seedTrace } from "../storage.ts";
import { clearDb, seedBotRanges, testDb, withMockFetch } from "./testenv.ts";

const RANGES: Record<string, string[]> = {
  Googlebot: ["66.249.64.0/19", "2001:4860:4801::/48"],
  GPTBot: ["20.171.207.0/24"],
  Bingbot: ["40.77.167.0/24"],
  ClaudeBot: ["160.79.104.0/23"],
  Applebot: ["17.241.208.0/24"],
  PerplexityBot: ["107.20.236.0/24"],
  "Perplexity-User": ["44.208.221.0/24"],
  "ChatGPT-User": ["23.98.142.176/28"],
  "MistralAI-User": ["13.36.0.0/24"],
  DuckDuckBot: ["52.142.26.0/24"],
  DuckAssistBot: ["40.88.21.0/24"],
  AhrefsBot: ["54.36.148.0/24"],
  // "OAI-SearchBot" is deliberately NOT seeded — see fail-closed tests.
};

describe("unit_bot", () => {
  beforeEach(async () => {
    await clearDb();
    await seedBotRanges(RANGES);
  });

  test("a claimed bot from inside its published IPv4 range is verified", async () => {
    const v = await classifyBot("66.249.66.7", "Mozilla/5.0 (compatible; Googlebot/2.1)", {
      db: testDb(),
    });
    expect(v?.bot).toBe("Googlebot");
    expect(v?.status).toBe("verified");
    expect(v?.note).toContain("published range");
  });

  test("a claimed bot from outside its published range is unverified", async () => {
    const v = await classifyBot("203.0.113.5", "Mozilla/5.0 (compatible; Googlebot/2.1)", {
      db: testDb(),
    });
    expect(v?.bot).toBe("Googlebot");
    expect(v?.status).toBe("unverified");
    expect(v?.note).toContain("not in published range");
  });

  test("IPv6 CIDR matching verifies in-range IPv6 addresses and flags out-of-range ones", async () => {
    const ok = await classifyBot("2001:4860:4801:1100::1", "Googlebot/2.1", { db: testDb() });
    expect(ok?.bot).toBe("Googlebot");
    expect(ok?.status).toBe("verified");
    expect(ok?.note).toContain("IPv6");

    const spoof = await classifyBot("2606:4700:4700::1111", "Googlebot/2.1", { db: testDb() });
    expect(spoof?.bot).toBe("Googlebot");
    expect(spoof?.status).toBe("unverified");
    expect(spoof?.note).toContain("not in published IPv6 range");
  });

  test("an IPv6 client for an operator with IPv4-only ranges fails closed as unverifiable", async () => {
    // Bingbot is seeded only with an IPv4 CIDR ("40.77.167.0/24").
    const v = await classifyBot("2001:4860:4801:1100::1", "Mozilla/5.0 (compatible; bingbot/2.0)", {
      db: testDb(),
    });
    expect(v?.bot).toBe("Bingbot");
    expect(v?.status).toBe("unverifiable");
    expect(v?.note).toContain("IPv6");
  });

  test("PerplexityBot and Perplexity-User classify against their published ranges", async () => {
    expect(botPublishesRanges("PerplexityBot")).toBe(true);
    expect(botPublishesRanges("Perplexity-User")).toBe(true);
    expect(botPublishesRanges("ChatGPT-User")).toBe(true);

    const pBot = await classifyBot("107.20.236.5", "PerplexityBot/1.0", { db: testDb() });
    expect(pBot?.bot).toBe("PerplexityBot");
    expect(pBot?.status).toBe("verified");

    const pUser = await classifyBot("44.208.221.12", "Perplexity-User/1.0", { db: testDb() });
    expect(pUser?.bot).toBe("Perplexity-User");
    expect(pUser?.status).toBe("verified");

    const pSpoof = await classifyBot("198.51.100.7", "PerplexityBot/1.0", { db: testDb() });
    expect(pSpoof?.status).toBe("unverified");
  });

  test("ChatGPT-User, MistralAI-User, DuckDuckBot, DuckAssistBot, and AhrefsBot match their published ranges", async () => {
    const cases = [
      { bot: "ChatGPT-User", ua: "ChatGPT-User/1.0", goodIp: "23.98.142.180" },
      { bot: "MistralAI-User", ua: "MistralAI-User/1.0", goodIp: "13.36.0.42" },
      { bot: "DuckDuckBot", ua: "DuckDuckBot/1.1", goodIp: "52.142.26.10" },
      { bot: "DuckAssistBot", ua: "DuckAssistBot/1.0", goodIp: "40.88.21.99" },
      { bot: "AhrefsBot", ua: "Mozilla/5.0 (compatible; AhrefsBot/7.0)", goodIp: "54.36.148.12" },
    ];
    for (const c of cases) {
      expect(botPublishesRanges(c.bot)).toBe(true);
      const ok = await classifyBot(c.goodIp, c.ua, { db: testDb() });
      expect(ok?.bot).toBe(c.bot);
      expect(ok?.status).toBe("verified");

      const spoof = await classifyBot("198.51.100.77", c.ua, { db: testDb() });
      expect(spoof?.bot).toBe(c.bot);
      expect(spoof?.status).toBe("unverified");
    }
  });

  test("IPv4-mapped IPv6 client IPs (lower and upper case) are normalised before matching", async () => {
    const lower = await classifyBot("::ffff:66.249.66.7", "Googlebot/2.1", { db: testDb() });
    expect(lower?.status).toBe("verified");
    const upper = await classifyBot("::FFFF:66.249.66.7", "Googlebot/2.1", { db: testDb() });
    expect(upper?.status).toBe("verified");
  });

  test("a non-address string is not labelled IPv6 (ua-tracer-505)", async () => {
    for (const notAnAddress of ["unknown", ""]) {
      const v = await classifyBot(notAnAddress, "Googlebot/2.1", { db: testDb() });
      expect(v?.status).toBe("unverified");
      expect(v?.note).not.toContain("IPv6");
    }
  });

  test("UA matching is case-insensitive", async () => {
    const a = await classifyBot("40.77.167.9", "Mozilla/5.0 (compatible; Bingbot/2.0)", {
      db: testDb(),
    });
    const b = await classifyBot("40.77.167.9", "Mozilla/5.0 (compatible; bingbot/2.0)", {
      db: testDb(),
    });
    expect(a?.status).toBe("verified");
    expect(b?.status).toBe("verified");
    expect(a?.bot).toBe("Bingbot");
  });

  test("every Anthropic bot UA maps to the shared ClaudeBot range list", async () => {
    for (const ua of ["ClaudeBot/1.0", "Claude-User/1.0", "Claude-SearchBot/1.0"]) {
      const v = await classifyBot("160.79.105.4", ua, { db: testDb() });
      expect(v?.bot).toBe("ClaudeBot");
      expect(v?.status).toBe("verified");
    }
  });

  test("bots that publish no ranges are unverifiable, not unverified", async () => {
    const cases = [
      { bot: "Slackbot", ua: "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)" },
      {
        bot: "facebookexternalhit",
        ua: "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
      },
      { bot: "CCBot", ua: "CCBot/2.0 (https://commoncrawl.org/faq/)" },
      { bot: "Bytespider", ua: "Mozilla/5.0 (Linux; Android 5.0) Bytespider" },
    ];
    for (const c of cases) {
      expect(botPublishesRanges(c.bot)).toBe(false);
      const v = await classifyBot("198.51.100.9", c.ua, { db: testDb() });
      expect(v?.bot).toBe(c.bot);
      expect(v?.status).toBe("unverifiable");
    }
  });

  test("a claimed bot with no trusted address is unverifiable without touching D1 or fetch", async () => {
    let fetches = 0;
    let queries = 0;
    const countingDb = {
      prepare() {
        queries++;
        return testDb().prepare("SELECT 1");
      },
    } as unknown as D1Database;
    const v = await classifyBot(null, "Mozilla/5.0 (compatible; Googlebot/2.1)", {
      db: countingDb,
      fetch: (() => {
        fetches++;
        return Promise.resolve(new Response("{}"));
      }) as typeof fetch,
    });
    expect(v?.bot).toBe("Googlebot");
    expect(v?.status).toBe("unverifiable");
    expect(v?.note).toContain("no trusted client address");
    expect(queries).toBe(0);
    expect(fetches).toBe(0);
  });

  test("Applebot resolves against Apple's published ranges", async () => {
    const v = await classifyBot("17.241.208.20", "Mozilla/5.0 (compatible; Applebot/0.1)", {
      db: testDb(),
    });
    expect(v?.bot).toBe("Applebot");
    expect(v?.status).toBe("verified");
  });

  test("a non-bot user agent classifies as null", async () => {
    for (const ua of [
      "",
      "Mozilla/5.0 (X11; Linux) Chrome/120.0.0.0 Safari/537.36",
      "curl/8.0.1",
    ]) {
      expect(await classifyBot("66.249.66.7", ua, { db: testDb() })).toBeNull();
    }
  });

  test("an unseeded range source fails closed as temporarily unverifiable", async () => {
    const v = await classifyBot("20.171.207.9", "Mozilla/5.0 (compatible; OAI-SearchBot/1.0)", {
      db: testDb(),
    });
    expect(v?.bot).toBe("OAI-SearchBot");
    expect(v?.status).toBe("unverifiable");
  });

  test("a timed-out range fetch writes no cache and recovers on the next request", async () => {
    await clearDb();
    let calls = 0;
    const deps = {
      db: testDb(),
      now: () => 123456789,
      rangeFetchTimeoutMs: 15,
      fetch: (_input: RequestInfo | URL, init?: RequestInit) => {
        calls++;
        if (calls > 1) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                prefixes: [{ ipv4Prefix: "192.0.2.0/24" }, { ipv6Prefix: "2001:db8:1::/48" }],
              }),
            ),
          );
        }
        return new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => reject(init.signal?.reason), {
            once: true,
          });
        });
      },
    };
    const failed = await classifyBot("192.0.2.7", "Googlebot/2.1", deps);
    expect(failed?.status).toBe("unverifiable");
    expect(failed?.note).toContain("unavailable");
    const row = await testDb().prepare("SELECT * FROM bot_ranges WHERE name = 'Googlebot'").first();
    expect(row).toBeNull();

    const recovered4 = await classifyBot("192.0.2.7", "Googlebot/2.1", deps);
    const cached6 = await classifyBot("2001:db8:1::5", "Googlebot/2.1", {
      db: testDb(),
      now: () => 123456790,
    });
    expect(recovered4?.status).toBe("verified");
    expect(cached6?.status).toBe("verified");
    expect(calls).toBe(2);
  });

  test("a stalled range response body also times out without caching", async () => {
    await clearDb();
    const v = await classifyBot("192.0.2.7", "Googlebot/2.1", {
      db: testDb(),
      now: () => 123456789,
      rangeFetchTimeoutMs: 15,
      fetch: (_input, init) => {
        const body = new ReadableStream<Uint8Array>({
          start(controller) {
            init?.signal?.addEventListener("abort", () => controller.error(init.signal?.reason), {
              once: true,
            });
          },
        });
        return Promise.resolve(new Response(body, { status: 200 }));
      },
    });
    expect(v?.status).toBe("unverifiable");
    const row = await testDb().prepare("SELECT * FROM bot_ranges WHERE name = 'Googlebot'").first();
    expect(row).toBeNull();
  });

  test("an expired range cache is not treated as evidence after a failed refresh", async () => {
    await clearDb();
    await testDb()
      .prepare("INSERT INTO bot_ranges (name, fetched_at, prefixes_json) VALUES (?, ?, ?)")
      .bind("Googlebot", 1, JSON.stringify(["198.51.100.0/24"]))
      .run();

    let calls = 0;
    const deps = {
      db: testDb(),
      now: () => 24 * 60 * 60 * 1000 + 2,
      fetch: () => {
        calls++;
        return Promise.resolve(new Response("service down", { status: 503 }));
      },
    };
    const first = await classifyBot("198.51.100.7", "Googlebot/2.1", deps);
    const second = await classifyBot("203.0.113.7", "Googlebot/2.1", deps);
    expect(first?.status).toBe("unverifiable");
    expect(second?.status).toBe("unverifiable");
    expect(calls).toBe(2);

    const row = await testDb()
      .prepare("SELECT fetched_at, prefixes_json FROM bot_ranges WHERE name = 'Googlebot'")
      .first<{ fetched_at: number; prefixes_json: string }>();
    expect(row?.fetched_at).toBe(1);
    expect(JSON.parse(row?.prefixes_json ?? "[]")[0]).toBe("198.51.100.0/24");
  });

  test("clearing the DB also drops the in-memory range cache", async () => {
    const before = await classifyBot("66.249.66.7", "Googlebot/2.1", { db: testDb() });
    expect(before?.status).toBe("verified");

    await clearDb();
    const cleared = await classifyBot("66.249.66.7", "Googlebot/2.1", { db: testDb() });
    expect(cleared?.status).toBe("unverifiable");

    await seedBotRanges(RANGES);
    const reseeded = await classifyBot("66.249.66.7", "Googlebot/2.1", { db: testDb() });
    expect(reseeded?.status).toBe("verified");
  });

  test("after a failed inline fetch the shared cache backs off instead of stalling each request", async () => {
    await clearDb();
    let calls = 0;
    await withMockFetch(
      (() => {
        calls++;
        return Promise.resolve(new Response("down", { status: 503 }));
      }) as typeof fetch,
      async () => {
        const first = await classifyBot("66.249.66.7", "Googlebot/2.1", { db: testDb() });
        const second = await classifyBot("66.249.66.8", "Googlebot/2.1", { db: testDb() });
        expect(first?.status).toBe("unverifiable");
        expect(second?.status).toBe("unverifiable");
      },
    );
    expect(calls).toBe(1);
  });

  test("refreshBotRanges fetches missing or nearly expired feeds and keeps ranges on failure", async () => {
    await clearDb();
    const DAY = 24 * 60 * 60 * 1000;
    const now = 10 * DAY;
    const insert = (name: string, fetchedAt: number) =>
      testDb()
        .prepare("INSERT INTO bot_ranges (name, fetched_at, prefixes_json) VALUES (?, ?, ?)")
        .bind(name, fetchedAt, JSON.stringify(["198.51.100.0/24"]))
        .run();
    await insert("Googlebot", now - 60_000); // fresh: skipped
    await insert("GPTBot", now - DAY + BOT_RANGES_REFRESH_AHEAD_MS - 1); // near expiry: refreshed
    await insert("Bingbot", now - 2 * DAY); // expired, and its feed fails below

    const fetched: string[] = [];
    const res = await refreshBotRanges(testDb(), {
      now: () => now,
      fetch: ((input: RequestInfo | URL) => {
        const url = String(input);
        fetched.push(url);
        if (url.includes("bing.com")) return Promise.resolve(new Response("x", { status: 500 }));
        return Promise.resolve(
          new Response(JSON.stringify({ prefixes: [{ ipv4Prefix: "192.0.2.0/24" }] })),
        );
      }) as typeof fetch,
    });
    expect(fetched.some((u) => u.includes("google"))).toBe(false);
    expect(res.failed).toContain("Bingbot");
    expect(res.refreshed).toBe(fetched.length - 1);
    const row = async (name: string) =>
      testDb()
        .prepare("SELECT fetched_at, prefixes_json FROM bot_ranges WHERE name = ?")
        .bind(name)
        .first<{ fetched_at: number; prefixes_json: string }>();
    expect((await row("GPTBot"))?.fetched_at).toBe(now);
    expect((await row("Bingbot"))?.fetched_at).toBe(now - 2 * DAY);
    // Refreshed ranges are now evidence on the request path, with no inline fetch.
    const v = await classifyBot("192.0.2.9", "Mozilla/5.0 (compatible; GPTBot/1.0)", {
      db: testDb(),
      now: () => now + 1,
      fetch: (() => Promise.reject(new Error("no inline fetch expected"))) as typeof fetch,
    });
    expect(v?.status).toBe("verified");
  });

  test("hermetic fetch stub rejects accidental live range fetches", async () => {
    await clearDb();
    await withMockFetch(globalThis.fetch, async () => {
      // Unseeded Googlebot with no injected fetch falls back to globalThis.fetch, which rejects,
      // so classifyBot fails closed as unverifiable.
      const res = await classifyBot("66.249.66.7", "Googlebot/2.1", { db: testDb() });
      expect(res?.status).toBe("unverifiable");
    });
  });
});

describe("forward-confirmed reverse DNS", () => {
  beforeEach(async () => {
    await clearDb();
  });
  const yandex = RDNS_BOTS.find((b) => b.name === "YandexBot");
  if (!yandex) throw new Error("YandexBot missing from RDNS_BOTS");
  const YANDEX_UA = "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)";

  /** A fake DNS-over-HTTPS server answering from fixed PTR and A/AAAA tables. */
  function fakeDoh(
    ptr: Record<string, string[]>,
    addr: Record<string, string[]>,
    calls: string[] = [],
  ): typeof fetch {
    return async (input) => {
      const url = new URL(String(input));
      calls.push(`${url.searchParams.get("type")} ${url.searchParams.get("name")}`);
      const name = url.searchParams.get("name") ?? "";
      const type = url.searchParams.get("type");
      const data = type === "PTR" ? (ptr[name] ?? []) : (addr[`${type} ${name}`] ?? []);
      const code = type === "PTR" ? 12 : type === "A" ? 1 : 28;
      return new Response(
        JSON.stringify({
          Status: data.length ? 0 : 3,
          Answer: data.map((d) => ({ name, type: code, data: d })),
        }),
        { headers: { "content-type": "application/dns-json" } },
      );
    };
  }

  test("reverse names for IPv4 and IPv6", () => {
    expect(reverseName("5.255.253.1")).toBe("1.253.255.5.in-addr.arpa");
    expect(reverseName("::ffff:5.255.253.1")).toBe("1.253.255.5.in-addr.arpa");
    expect(expandIpv6("2a02:6b8::1")).toBe("2a0206b8000000000000000000000001");
    expect(reverseName("2a02:6b8::1")?.startsWith("1.0.0.0.")).toBe(true);
    expect(reverseName("2a02:6b8::1")?.endsWith(".8.b.6.0.2.0.a.2.ip6.arpa")).toBe(true);
    expect(reverseName("not-an-ip")).toBeNull();
    expect(expandIpv6("1::2::3")).toBeNull();
  });

  test("verifies only when the PTR is in the operator's domain and resolves back", async () => {
    const dns = fakeDoh(
      {
        "1.253.255.5.in-addr.arpa": ["5-255-253-1.spider.yandex.com."],
        "2.113.0.203.in-addr.arpa": ["evil.yandex.com.attacker.example."],
        "3.113.0.203.in-addr.arpa": ["fake.spider.yandex.com."],
      },
      {
        "A 5-255-253-1.spider.yandex.com": ["5.255.253.1"],
        "A fake.spider.yandex.com": ["5.255.253.99"],
      },
    );
    expect(await forwardConfirmedRdns("5.255.253.1", yandex, dns)).toMatchObject({
      status: "verified",
      hostname: "5-255-253-1.spider.yandex.com",
    });
    expect((await forwardConfirmedRdns("203.0.113.2", yandex, dns)).status).toBe("unverified");
    expect((await forwardConfirmedRdns("203.0.113.3", yandex, dns)).note).toContain(
      "does not resolve back",
    );
    expect((await forwardConfirmedRdns("203.0.113.4", yandex, dns)).note).toContain(
      "no reverse DNS name",
    );
    await expect(
      forwardConfirmedRdns("5.255.253.1", yandex, async () => new Response("x", { status: 502 })),
    ).rejects.toThrow("DoH HTTP 502");
  });

  test("classifyBot tags a reverse-DNS bot unverifiable, the cron re-tags it, then the cache answers", async () => {
    resetRdnsSchemaFlag();
    const now = Date.UTC(2026, 11, 5, 12);
    const first = await classifyBot("5.255.253.1", YANDEX_UA, { db: testDb(), now: () => now });
    expect(first).toMatchObject({ bot: "YandexBot", status: "unverifiable" });

    const seed = async (id: string, ip: string) => {
      const verified = await classifyBot(ip, YANDEX_UA, { db: testDb(), now: () => now });
      await seedTrace(
        testDb(),
        {
          id,
          ts: now - 60_000,
          ua: YANDEX_UA,
          ip,
          ipSource: "peer",
          method: "GET",
          headers: {},
          verified,
        },
        {
          id,
          ts: now - 60_000,
          ua: YANDEX_UA,
          ip,
          assetCount: 0,
          jsRan: false,
          kinds: [],
          verified,
        },
      );
    };
    await seed("y-real", "5.255.253.1");
    await seed("y-fake", "203.0.113.9");

    const calls: string[] = [];
    const dns = fakeDoh(
      { "1.253.255.5.in-addr.arpa": ["5-255-253-1.spider.yandex.com."] },
      { "A 5-255-253-1.spider.yandex.com": ["5.255.253.1"] },
      calls,
    );
    const run = await runRdnsVerification(testDb(), { now, fetchImpl: dns });
    expect(run).toMatchObject({ checked: 2, verified: 1, unverified: 1, errors: 0, retagged: 2 });
    const rows = await testDb()
      .prepare("SELECT id, verified_status FROM traces ORDER BY id")
      .all<{ id: string; verified_status: string }>();
    expect(rows.results).toEqual([
      { id: "y-fake", verified_status: "unverified" },
      { id: "y-real", verified_status: "verified" },
    ]);

    // A second run finds nothing left to check.
    calls.length = 0;
    expect((await runRdnsVerification(testDb(), { now, fetchImpl: dns })).checked).toBe(0);
    expect(calls).toEqual([]);

    // New visits use the cached verdict with no DNS traffic.
    expect(
      await classifyBot("5.255.253.1", YANDEX_UA, { db: testDb(), now: () => now }),
    ).toMatchObject({
      status: "verified",
      note: "forward-confirmed reverse DNS: 5-255-253-1.spider.yandex.com",
    });
    expect(
      (await classifyBot("203.0.113.9", YANDEX_UA, { db: testDb(), now: () => now }))?.status,
    ).toBe("unverified");
  });

  test("a DNS outage leaves traces unverifiable and retries next run", async () => {
    resetRdnsSchemaFlag();
    const now = Date.UTC(2026, 11, 5, 12);
    const verified = { bot: "YandexBot", status: "unverifiable" as const, note: "pending" };
    await seedTrace(
      testDb(),
      {
        id: "y1",
        ts: now - 1000,
        ua: YANDEX_UA,
        ip: "5.255.253.1",
        ipSource: "peer",
        method: "GET",
        headers: {},
        verified,
      },
      {
        id: "y1",
        ts: now - 1000,
        ua: YANDEX_UA,
        ip: "5.255.253.1",
        assetCount: 0,
        jsRan: false,
        kinds: [],
        verified,
      },
    );
    const run = await runRdnsVerification(testDb(), {
      now,
      fetchImpl: async () => {
        throw new Error("offline");
      },
    });
    expect(run).toMatchObject({ checked: 0, errors: 1, retagged: 0 });

    // The failed pair backs off so it can't hold the batch, then is retried.
    const dns = fakeDoh(
      { "1.253.255.5.in-addr.arpa": ["5-255-253-1.spider.yandex.com."] },
      { "A 5-255-253-1.spider.yandex.com": ["5.255.253.1"] },
      [],
    );
    const soon = await runRdnsVerification(testDb(), { now: now + 60_000, fetchImpl: dns });
    expect(soon.checked).toBe(0);
    const later = await runRdnsVerification(testDb(), {
      now: now + RDNS_ERROR_BACKOFF_MS + 1,
      fetchImpl: dns,
    });
    expect(later).toMatchObject({ checked: 1, verified: 1, retagged: 1 });
  });

  test("a failed refresh of an expired verdict also backs off", async () => {
    resetRdnsSchemaFlag();
    const now = Date.UTC(2026, 11, 5, 12);
    const pending = { bot: "YandexBot", status: "unverifiable" as const, note: "pending" };
    await seedTrace(
      testDb(),
      {
        id: "e1",
        ts: now - 1000,
        ua: YANDEX_UA,
        ip: "5.255.253.1",
        ipSource: "peer",
        method: "GET",
        headers: {},
        verified: pending,
      },
      {
        id: "e1",
        ts: now - 1000,
        ua: YANDEX_UA,
        ip: "5.255.253.1",
        assetCount: 0,
        jsRan: false,
        kinds: [],
        verified: pending,
      },
    );
    await testDb()
      .prepare(
        "INSERT OR REPLACE INTO rdns_results (ip, bot, status, hostname, note, checked_at) VALUES (?, 'YandexBot', 'verified', 'x', 'old', ?)",
      )
      .bind("5.255.253.1", now - RDNS_CACHE_TTL_MS - 1)
      .run();
    const failing = async () => {
      throw new Error("offline");
    };
    expect((await runRdnsVerification(testDb(), { now, fetchImpl: failing })).errors).toBe(1);
    const row = await testDb()
      .prepare("SELECT status FROM rdns_results WHERE ip = ?")
      .bind("5.255.253.1")
      .first<{ status: string }>();
    expect(row?.status).toBe("error");
    expect(
      (await runRdnsVerification(testDb(), { now: now + 60_000, fetchImpl: failing })).errors,
    ).toBe(0);
  });

  test("only peer-sourced traces take a reverse-DNS verdict, in the cron and in backfill", async () => {
    resetRdnsSchemaFlag();
    const now = Date.now();
    const pending = { bot: "YandexBot", status: "unverifiable" as const, note: "pending" };
    const seed = (id: string, ipSource: "peer" | "claimed") =>
      seedTrace(
        testDb(),
        {
          id,
          ts: now - 1000,
          ua: YANDEX_UA,
          ip: "5.255.253.1",
          ipSource,
          method: "GET",
          headers: {},
          verified: pending,
        },
        {
          id,
          ts: now - 1000,
          ua: YANDEX_UA,
          ip: "5.255.253.1",
          assetCount: 0,
          jsRan: false,
          kinds: [],
          verified: pending,
        },
      );
    await seed("peer", "peer");
    await seed("claimed", "claimed");
    const dns = fakeDoh(
      { "1.253.255.5.in-addr.arpa": ["5-255-253-1.spider.yandex.com."] },
      { "A 5-255-253-1.spider.yandex.com": ["5.255.253.1"] },
      [],
    );
    expect((await runRdnsVerification(testDb(), { now, fetchImpl: dns })).retagged).toBe(1);
    // The cached verdict is positive now; backfill must still not trust the claimed address.
    await runBackfillVerified(testDb(), { log: () => {}, warn: () => {} });
    const rows = await testDb()
      .prepare("SELECT id, verified_status FROM traces ORDER BY id")
      .all<{ id: string; verified_status: string }>();
    expect(rows.results).toEqual([
      { id: "claimed", verified_status: "unverifiable" },
      { id: "peer", verified_status: "verified" },
    ]);
  });

  test("Anthropic supplemental AS396982 ranges verify Claude-User/ClaudeBot/Claude-SearchBot while staying fail-closed unseeded", async () => {
    await seedBotRanges({ ClaudeBot: ["160.79.104.0/23"] });
    // 160.79.106.247 is outside bots.json /23 (160.79.104-105.*), inside Anthropic's documented AS396982 /21 block.
    for (const [ip, ua] of [
      ["160.79.106.247", "Claude-User/1.0"],
      ["153.61.208.5", "ClaudeBot/1.0 (+mailto:claudebot@anthropic.com)"],
      ["2607:6bc0::1", "Claude-SearchBot/1.0"],
    ]) {
      const v = await classifyBot(ip, ua, { db: testDb() });
      expect(v?.bot, `${ua} @ ${ip}`).toBe("ClaudeBot");
      expect(v?.status, `${ua} @ ${ip}`).toBe("verified");
    }

    const spoof = await classifyBot("198.51.100.42", "Claude-User/1.0", { db: testDb() });
    expect(spoof?.bot).toBe("ClaudeBot");
    expect(spoof?.status).toBe("unverified");

    // When bots.json is neither seeded nor reachable, supplemental prefixes must NOT shortcut fail-closed behavior.
    await clearDb();
    await withMockFetch(globalThis.fetch, async () => {
      const unseeded = await classifyBot("160.79.106.247", "Claude-User/1.0", { db: testDb() });
      expect(unseeded?.bot).toBe("ClaudeBot");
      expect(unseeded?.status).toBe("unverifiable");
    });
  });

  test("SeznamBot verifies against published CIDRs", async () => {
    await seedBotRanges({ SeznamBot: ["77.75.77.0/24"] });
    const ok = await classifyBot(
      "77.75.77.15",
      "Mozilla/5.0 (compatible; SeznamBot/4.0; +http://napoveda.seznam.cz/seznambot-intro/)",
      {
        db: testDb(),
      },
    );
    expect(ok?.bot).toBe("SeznamBot");
    expect(ok?.status).toBe("verified");

    const spoof = await classifyBot("198.51.100.9", "Mozilla/5.0 (compatible; SeznamBot/4.0)", {
      db: testDb(),
    });
    expect(spoof?.bot).toBe("SeznamBot");
    expect(spoof?.status).toBe("unverified");
  });

  test("FCrDNS verifies Amazonbot, TelegramBot, and Twitterbot without TelegramBot->Twitterbot collision", async () => {
    const cases: Array<{ ua: string; expectedBot: string; ip: string; rev: string; ptr: string }> =
      [
        {
          ua: "Mozilla/5.0 (compatible; Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot)",
          expectedBot: "Amazonbot",
          ip: "54.239.1.5",
          rev: "5.1.239.54.in-addr.arpa",
          ptr: "crawl-54-239-1-5.crawl.amazonbot.amazon",
        },
        {
          ua: "TelegramBot (like TwitterBot)",
          expectedBot: "TelegramBot",
          ip: "149.154.167.41",
          rev: "41.167.154.149.in-addr.arpa",
          ptr: "tbot.telegram.org",
        },
        {
          ua: "Twitterbot/1.0",
          expectedBot: "Twitterbot",
          ip: "199.16.156.10",
          rev: "10.156.16.199.in-addr.arpa",
          ptr: "crawl.twttr.com",
        },
      ];
    for (const c of cases) {
      const bot = rdnsBotForUa(c.ua);
      expect(bot?.name, c.ua).toBe(c.expectedBot);
      const verdict = await forwardConfirmedRdns(
        c.ip,
        bot!,
        fakeDoh({ [c.rev]: [`${c.ptr}.`] }, { [`A ${c.ptr}`]: [c.ip] }),
      );
      expect(verdict.status, c.expectedBot).toBe("verified");
      expect(verdict.hostname).toBe(c.ptr);
    }
  });
});
