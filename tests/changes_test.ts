// Tests for verified-bot capability change detection, probe-age warm-up guard, Atom feed,
// double-opt-in email alerts, and SSRF-safe HMAC-SHA256 webhook subscriptions.

import { beforeEach, describe, expect, test } from "vitest";
import {
  ALERT_FROM_ADDRESS,
  BASELINE_WINDOW_DAYS,
  changesAtomXml,
  confirmSubscription,
  createSubscription,
  DAY_MS,
  detectCapabilityChanges,
  dispatchChangeNotifications,
  type EmailSendPayload,
  type EmailSenderBinding,
  listCapabilityChanges,
  MAX_SUBS_PER_IP_HOUR,
  MAX_WEBHOOK_FAILURES,
  RECENT_WINDOW_DAYS,
  scanHistoricalChanges,
  signWebhookPayload,
  unsubscribeByToken,
  V2_PROBE_INTRODUCED_AT_MS,
} from "../changes.ts";
import { handler } from "../server.ts";
import {
  detectSpoofAlerts,
  dispatchSpoofAlerts,
  listSpoofAlerts,
  resetSpoofSchemaFlag,
  SPOOF_DELIVERY_RETRY_MS,
  SPOOF_MIN_TRACES,
} from "../spoof-alerts.ts";
import { type AssetKind, seedTrace } from "../storage.ts";
import { clearDb, connInfo, countTable, req, testDb, testEnv, withMockFetch } from "./testenv.ts";

const NOW = V2_PROBE_INTRODUCED_AT_MS + 45 * DAY_MS;

async function seedVerifiedBotTrace(opts: {
  id: string;
  ts: number;
  ua?: string;
  bot?: string;
  status?: "verified" | "unverified" | "unverifiable";
  kinds?: AssetKind[];
  jsRan?: boolean;
  ip?: string;
  wbaVerified?: boolean | null;
  wbaAgent?: string;
}) {
  const kinds = opts.kinds ?? [];
  const jsRan = opts.jsRan ?? kinds.includes("js-ran");
  const ua = opts.ua ?? `Mozilla/5.0 (compatible; ${opts.bot ?? "Googlebot"}/2.1)`;
  const verified = opts.status
    ? {
        bot: opts.bot ?? "Googlebot",
        status: opts.status,
        note: "test fixture",
      }
    : null;

  await seedTrace(
    testDb(),
    {
      id: opts.id,
      ts: opts.ts,
      ua,
      ip: opts.ip ?? "66.249.66.1",
      ipSource: "peer",
      method: "GET",
      headers: {},
      verified,
      ...(opts.wbaVerified !== undefined
        ? {
            webBotAuth: {
              present: true,
              label: "sig1",
              agent: opts.wbaAgent ?? "https://bot.example",
              keyId: "key-1",
              tag: "web-bot-auth",
              coveredComponents: ["@authority", "signature-agent"],
              created: Math.floor(opts.ts / 1000),
              expires: Math.floor(opts.ts / 1000) + 300,
              verified: opts.wbaVerified,
              verifyNote: opts.wbaVerified ? "Verified via Ed25519 directory JWK" : "Failed",
            },
          }
        : {}),
    },
    {
      id: opts.id,
      ts: opts.ts,
      ua,
      ip: opts.ip ?? "66.249.66.1",
      assetCount: kinds.length,
      jsRan,
      kinds,
      verified,
    },
  );
}

describe("changes", () => {
  beforeEach(async () => {
    await clearDb();
  });

  test("detects verified rate increases, decreases, and breakthroughs with trace evidence", async () => {
    // OAI-SearchBot jumps 0% -> 100% JS execution (breakthrough)
    for (let i = 0; i < 4; i++) {
      await seedVerifiedBotTrace({
        id: `oai-b-${i}`,
        ts: NOW - (20 + i) * DAY_MS,
        ua: "Mozilla/5.0 (compatible; OAI-SearchBot/1.0)",
        bot: "OAI-SearchBot",
        status: "verified",
        kinds: ["css"],
      });
      await seedVerifiedBotTrace({
        id: `oai-r-${i}`,
        ts: NOW - (2 + i) * DAY_MS,
        ua: "Mozilla/5.0 (compatible; OAI-SearchBot/1.0)",
        bot: "OAI-SearchBot",
        status: "verified",
        kinds: ["css", "js-ran"],
      });
    }

    // AhrefsBot drops 100% -> 0% JS execution (decrease)
    for (let i = 0; i < 4; i++) {
      await seedVerifiedBotTrace({
        id: `ah-b-${i}`,
        ts: NOW - (19 + i) * DAY_MS,
        ua: "Mozilla/5.0 (compatible; AhrefsBot/7.0)",
        bot: "AhrefsBot",
        status: "verified",
        kinds: ["css", "js-ran"],
      });
      await seedVerifiedBotTrace({
        id: `ah-r-${i}`,
        ts: NOW - (1 + i) * DAY_MS,
        ua: "Mozilla/5.0 (compatible; AhrefsBot/7.0)",
        bot: "AhrefsBot",
        status: "verified",
        kinds: ["css"],
      });
    }

    // Googlebot goes 0/10 -> 2/8 (25% < 30pp) on breakthrough-eligible js-ran -> still breakthrough!
    for (let i = 0; i < 10; i++) {
      await seedVerifiedBotTrace({
        id: `g-b-${i}`,
        ts: NOW - (18 + i) * DAY_MS,
        ua: "Googlebot/2.1",
        bot: "Googlebot",
        status: "verified",
        kinds: ["css"],
      });
    }
    for (let i = 0; i < 8; i++) {
      await seedVerifiedBotTrace({
        id: `g-r-${i}`,
        ts: NOW - (1 + i) * DAY_MS,
        ua: "Googlebot/2.1",
        bot: "Googlebot",
        status: "verified",
        kinds: i < 2 ? ["css", "js-ran"] : ["css"],
      });
    }

    const first = await detectCapabilityChanges(testDb(), { now: NOW });
    expect(first.inserted).toBe(3);

    const oai = first.detected.find((c) => c.familySlug === "oai-searchbot")!;
    expect(oai.changeType).toBe("breakthrough");
    expect(oai.severity).toBe("major");
    expect(oai.deltaPp).toBe(100);
    expect(oai.baselineCount).toBe(0);
    expect(oai.recentCount).toBe(4);
    expect(oai.sampleTraceIds).toContain("oai-r-0");
    expect(oai.notifiedAt).toBeNull();

    const ahrefs = first.detected.find((c) => c.familySlug === "ahrefsbot")!;
    expect(ahrefs.changeType).toBe("decrease");
    expect(ahrefs.severity).toBe("major");
    expect(ahrefs.deltaPp).toBe(-100);
    expect(ahrefs.sampleTraceIds).toContain("ah-r-0");

    const goog = first.detected.find((c) => c.familySlug === "googlebot")!;
    expect(goog.changeType).toBe("breakthrough");
    expect(goog.recentCount).toBe(2);
    expect(goog.recentTotal).toBe(8);

    // Repeating within 30-day cooldown produces 0 duplicates
    const repeat = await detectCapabilityChanges(testDb(), { now: NOW + 5 * DAY_MS });
    expect(repeat.inserted).toBe(0);
    expect(await countTable("capability_changes")).toBe(3);
  });

  test("stacked /changes filters live in the URL, so returning from an evidence trace restores them", async () => {
    const seedChange = (
      id: string,
      family: string,
      severity: string,
      changeType: string,
      traceId = "unused",
    ) =>
      testDb()
        .prepare(
          `INSERT INTO capability_changes
             (id, detected_at, family_slug, bot_name, kind, change_type, severity,
              baseline_rate, recent_rate, baseline_count, baseline_total,
              recent_count, recent_total, delta_pp, sample_trace_ids_json, summary, dedup_key)
           VALUES (?, ?, ?, ?, 'js-ran', ?, ?, 1, 0, 4, 4, 0, 4, -100, ?, ?, ?)`,
        )
        .bind(id, NOW, family, family, changeType, severity, JSON.stringify([traceId]), id, id)
        .run();
    await seedVerifiedBotTrace({
      id: "bing-evidence",
      ts: NOW,
      ua: "bingbot/2.0",
      bot: "Bingbot",
      status: "verified",
    });
    await seedChange("match-1", "bingbot", "major", "decrease", "bing-evidence");
    await seedChange("match-2", "bingbot", "major", "decrease");
    // Each of these misses exactly one of the three filters.
    await seedChange("wrong-bot", "ahrefsbot", "major", "decrease");
    await seedChange("wrong-severity", "bingbot", "notable", "decrease");
    await seedChange("wrong-type", "bingbot", "major", "increase");

    const get = async (path: string) => {
      const r = await handler(req(path), testEnv());
      expect(r.status, path).toBe(200);
      return await r.text();
    };
    const pillHref = (html: string, label: string) => {
      const href = html.match(
        new RegExp(`<a class="qn-pill[^"]*" href="([^"]+)">${label}</a>`),
      )?.[1];
      expect(href, `${label} filter link`).toBeDefined();
      return href!.replaceAll("&amp;", "&");
    };
    const activePills = (html: string) =>
      [...html.matchAll(/<a class="qn-pill qn-primary" href="[^"]+">([^<]+)<\/a>/g)].map(
        (m) => m[1],
      );
    const changeIds = (html: string) =>
      [...html.matchAll(/<article [^>]*id="change-([^"]+)"/g)].map((m) => m[1]);

    // Follow the links a visitor clicks: Major, then Decreases, then Bingbot.
    let url = "/changes";
    let html = await get(url);
    expect(changeIds(html)).toHaveLength(5);
    for (const label of ["Major", "Decreases", "Bingbot"]) {
      url = pillHref(html, label);
      html = await get(url);
    }
    const expectFiltered = (page: string) => {
      expect(activePills(page).sort()).toEqual(["Bingbot", "Decreases", "Major"]);
      expect(changeIds(page)).toEqual(["match-1", "match-2"]);
    };
    expectFiltered(html);

    // Open the evidence trace, then reload the filtered URL as the browser's Back button would.
    const traceHref = html.match(/href="(\/trace\/bing-evidence)"/)?.[1];
    expect(traceHref).toBeDefined();
    expect(await get(traceHref!)).toContain("bing-evidence");
    expectFiltered(await get(url));
  });

  test("ignores spoofed/unverified UAs and accepts RFC 9421 Web Bot Auth verified traces", async () => {
    // Spoofed/unverified Bingbot + unverifiable PerplexityBot must NEVER generate changes
    for (let i = 0; i < 4; i++) {
      await seedVerifiedBotTrace({
        id: `spoof-b-${i}`,
        ts: NOW - (20 + i) * DAY_MS,
        ua: "Bingbot/2.0",
        bot: "Bingbot",
        status: "unverified",
        kinds: ["css"],
      });
      await seedVerifiedBotTrace({
        id: `spoof-r-${i}`,
        ts: NOW - (2 + i) * DAY_MS,
        ua: "Bingbot/2.0",
        bot: "Bingbot",
        status: "unverified",
        kinds: ["css", "js-ran"],
      });
      await seedVerifiedBotTrace({
        id: `unv-b-${i}`,
        ts: NOW - (20 + i) * DAY_MS,
        ua: "PerplexityBot/1.0",
        bot: "PerplexityBot",
        status: "unverifiable",
        kinds: ["css"],
      });
      await seedVerifiedBotTrace({
        id: `unv-r-${i}`,
        ts: NOW - (2 + i) * DAY_MS,
        ua: "PerplexityBot/1.0",
        bot: "PerplexityBot",
        status: "unverifiable",
        kinds: ["css", "js-ran"],
      });
    }

    // ClaudeBot verified only via Web Bot Auth signature (no CIDR match)
    for (let i = 0; i < 3; i++) {
      await seedVerifiedBotTrace({
        id: `wba-b-${i}`,
        ts: NOW - (20 + i) * DAY_MS,
        ua: "ClaudeBot/1.0",
        bot: "ClaudeBot",
        wbaVerified: true,
        kinds: ["css"],
      });
      await seedVerifiedBotTrace({
        id: `wba-r-${i}`,
        ts: NOW - (2 + i) * DAY_MS,
        ua: "ClaudeBot/1.0",
        bot: "ClaudeBot",
        wbaVerified: true,
        kinds: ["css", "js-ran"],
      });
    }

    const res = await detectCapabilityChanges(testDb(), { now: NOW });
    expect(res.inserted).toBe(1);
    expect(res.detected[0].familySlug).toBe("claudebot");
    expect(res.detected[0].kind).toBe("js-ran");
  });

  test("enforces v2 probe-age warm-up guard and post-launch baseline window", async () => {
    const tEarly = V2_PROBE_INTRODUCED_AT_MS + 10 * DAY_MS;

    // Seed verified Applebot with baseline before v2 launch and recent hitting wasm-ran
    for (let i = 0; i < 4; i++) {
      await seedVerifiedBotTrace({
        id: `ap-b-${i}`,
        ts: V2_PROBE_INTRODUCED_AT_MS - (5 + i) * DAY_MS,
        ua: "Applebot/0.1",
        bot: "Applebot",
        status: "verified",
        kinds: ["css"],
      });
      await seedVerifiedBotTrace({
        id: `ap-r-${i}`,
        ts: tEarly - (1 + i) * DAY_MS,
        ua: "Applebot/0.1",
        bot: "Applebot",
        status: "verified",
        kinds: ["css", "wasm-ran"],
      });
    }

    // Only 10 days since v2 launch -> wasm-ran is suppressed
    const earlyRes = await detectCapabilityChanges(testDb(), { now: tEarly });
    expect(earlyRes.inserted).toBe(0);

    // Even at launch + 16 days, all Applebot baseline traces are from BEFORE v2 launch -> still 0!
    const listedEarly = await listCapabilityChanges(testDb(), { now: tEarly });
    expect(listedEarly.warmingUpKinds.some((k) => k.kind === "wasm-ran")).toBe(true);
    const tMid = V2_PROBE_INTRODUCED_AT_MS + 16 * DAY_MS;
    const midRes = await detectCapabilityChanges(testDb(), { now: tMid });
    expect(midRes.inserted).toBe(0);

    // Now seed corpus wasm-ran establishment at launch + 1d, Applebot post-launch baseline (no wasm)
    // at launch + 5..8d, and Applebot recent hitting wasm-ran at launch + 24..26d.
    await clearDb();
    await seedVerifiedBotTrace({
      id: "chrome-establish-wasm",
      ts: V2_PROBE_INTRODUCED_AT_MS + DAY_MS,
      ua: "Mozilla/5.0 Chrome/136.0.0.0",
      status: undefined,
      kinds: ["css", "js-ran", "wasm-ran"],
    });
    const tMature = V2_PROBE_INTRODUCED_AT_MS + 30 * DAY_MS;
    for (let i = 0; i < 4; i++) {
      await seedVerifiedBotTrace({
        id: `ap-m-b-${i}`,
        ts: V2_PROBE_INTRODUCED_AT_MS + (5 + i) * DAY_MS,
        ua: "Applebot/0.1",
        bot: "Applebot",
        status: "verified",
        kinds: ["css", "js-ran"],
      });
      await seedVerifiedBotTrace({
        id: `ap-m-r-${i}`,
        ts: tMature - (2 + i) * DAY_MS,
        ua: "Applebot/0.1",
        bot: "Applebot",
        status: "verified",
        kinds: ["css", "js-ran", "wasm-ran"],
      });
    }

    const matureRes = await detectCapabilityChanges(testDb(), { now: tMature });
    expect(matureRes.inserted).toBe(1);
    expect(matureRes.detected[0].kind).toBe("wasm-ran");
    expect(matureRes.detected[0].changeType).toBe("breakthrough");

    const listedMature = await listCapabilityChanges(testDb(), { now: tMature });
    expect(listedMature.warmingUpKinds).toEqual([]);
  });

  test("scanHistoricalChanges seeds timeline shifts marked notifiedAt so subscribers are not spammed", async () => {
    const startTs = NOW - 56 * DAY_MS;
    for (let i = 0; i < 6; i++) {
      await seedVerifiedBotTrace({
        id: `hist-b-${i}`,
        ts: startTs + i * 5 * DAY_MS,
        ua: "Mozilla/5.0 (compatible; OAI-SearchBot/1.0)",
        bot: "OAI-SearchBot",
        status: "verified",
        kinds: ["css"],
      });
    }
    for (let i = 0; i < 5; i++) {
      await seedVerifiedBotTrace({
        id: `hist-r-${i}`,
        ts: NOW - (10 - i * 2) * DAY_MS,
        ua: "Mozilla/5.0 (compatible; OAI-SearchBot/1.0)",
        bot: "OAI-SearchBot",
        status: "verified",
        kinds: ["css", "js-ran"],
      });
    }

    const hist = await scanHistoricalChanges(testDb(), { now: NOW });
    expect(hist.scannedWindows).toBeGreaterThan(0);
    expect(hist.inserted).toBeGreaterThanOrEqual(1);

    const listed = await listCapabilityChanges(testDb(), { now: NOW });
    expect(listed.changes[0].familySlug).toBe("oai-searchbot");
    expect(listed.changes[0].notifiedAt).not.toBeNull();

    // Dispatching now sends 0 notifications for already-marked historical entries
    const dispatch = await dispatchChangeNotifications(testDb(), { now: NOW });
    expect(dispatch.changesProcessed).toBe(0);
  });

  test("email double opt-in lifecycle, non-enumeration, digest grouping, rate limit, and one-click unsubscribe", async () => {
    // Missing EMAIL binding -> 503
    const noEmail = await createSubscription(
      testDb(),
      { channel: "email", target: "alice@example.com" },
      { peerIp: "198.51.100.1", now: NOW },
    );
    expect(noEmail.ok).toBe(false);
    expect(noEmail.statusCode).toBe(503);

    const sentEmails: EmailSendPayload[] = [];
    const mockEmail: EmailSenderBinding = {
      async send(msg) {
        sentEmails.push(msg);
        return { messageId: `msg-${sentEmails.length}` };
      },
    };

    // Invalid email -> 400
    const bad = await createSubscription(
      testDb(),
      { channel: "email", target: "not-an-email\r\nBcc:evil@x.com" },
      { email: mockEmail, peerIp: "198.51.100.1", now: NOW },
    );
    expect(bad.ok).toBe(false);
    expect(bad.statusCode).toBe(400);

    // Valid subscription sends confirmation email
    const subRes = await createSubscription(
      testDb(),
      { channel: "email", target: "Alice@Example.COM ", botFilter: "oai-searchbot" },
      { email: mockEmail, peerIp: "198.51.100.2", now: NOW },
    );
    expect(subRes.ok).toBe(true);
    expect(subRes.statusCode).toBe(202);
    expect(sentEmails.length).toBe(1);
    expect(sentEmails[0].from).toBe(ALERT_FROM_ADDRESS);
    expect(sentEmails[0].to).toBe("alice@example.com");
    expect(sentEmails[0].headers?.["List-Unsubscribe-Post"]).toBe("List-Unsubscribe=One-Click");
    const confirmMatch = sentEmails[0].text?.match(/\/changes\/confirm\/([A-Za-z0-9_-]+)/);
    const unsubMatch = sentEmails[0].text?.match(/\/changes\/unsubscribe\/([A-Za-z0-9_-]+)/);
    expect(confirmMatch).not.toBeNull();
    expect(unsubMatch).not.toBeNull();

    // Seed two verified changes (one OAI-SearchBot match, one Googlebot non-match)
    for (let i = 0; i < 4; i++) {
      await seedVerifiedBotTrace({
        id: `e-oai-b-${i}`,
        ts: NOW - (20 + i) * DAY_MS,
        ua: "OAI-SearchBot/1.0",
        bot: "OAI-SearchBot",
        status: "verified",
        kinds: ["css"],
      });
      await seedVerifiedBotTrace({
        id: `e-oai-r-${i}`,
        ts: NOW - (1 + i) * DAY_MS,
        ua: "OAI-SearchBot/1.0",
        bot: "OAI-SearchBot",
        status: "verified",
        kinds: ["css", "js-ran", "module-ran"],
      });
    }

    // Pending subscriber receives 0 alerts
    await detectCapabilityChanges(testDb(), { now: NOW });
    const beforeConfirm = await dispatchChangeNotifications(testDb(), {
      email: mockEmail,
      now: NOW,
    });
    expect(beforeConfirm.emailsSent).toBe(0);

    // Confirm via HTTP route
    const confirmHttp = await handler(
      req(`/changes/confirm/${confirmMatch![1]}`),
      testEnv({ EMAIL: mockEmail }),
    );
    expect(confirmHttp.status).toBe(200);
    expect(await confirmHttp.text()).toContain("confirmed");

    // Replaying confirm fails 404
    expect((await confirmSubscription(testDb(), confirmMatch![1], NOW)).ok).toBe(false);

    // Re-submitting active address returns identical neutral response and sends no email / does not downgrade
    const reSub = await createSubscription(
      testDb(),
      { channel: "email", target: "alice@example.com" },
      { email: mockEmail, peerIp: "198.51.100.3", now: NOW },
    );
    expect(reSub.statusCode).toBe(202);
    expect(reSub.message).toBe(subRes.message);
    expect(sentEmails.length).toBe(1);

    // Reset notified_at on OAI-SearchBot changes so confirmed subscriber receives grouped digest
    await testDb().prepare("UPDATE capability_changes SET notified_at = NULL").run();
    const afterConfirm = await dispatchChangeNotifications(testDb(), {
      email: mockEmail,
      now: NOW + 1000,
    });
    expect(afterConfirm.emailsSent).toBe(1);
    expect(sentEmails.length).toBe(2);
    expect(sentEmails[1].subject).toContain("capability changes detected");
    expect(sentEmails[1].html).toContain("OAI-SearchBot");
    expect(sentEmails[1].headers?.["List-Unsubscribe"]).toContain(unsubMatch![1]);

    // Delivery table prevents duplicate sends even if notified_at is cleared
    await testDb().prepare("UPDATE capability_changes SET notified_at = NULL").run();
    const deduped = await dispatchChangeNotifications(testDb(), {
      email: mockEmail,
      now: NOW + 2000,
    });
    expect(deduped.emailsSent).toBe(0);

    // One-click POST unsubscribe works (RFC 8058)
    const unsubPost = await handler(
      req(`/changes/unsubscribe/${unsubMatch![1]}`, { method: "POST" }),
      testEnv(),
    );
    expect(unsubPost.status).toBe(200);
    expect(await unsubPost.json()).toEqual({ ok: true, unsubscribed: true });

    // Per-IP hourly rate limit (6th attempt from same IP -> 429)
    for (let i = 0; i < MAX_SUBS_PER_IP_HOUR; i++) {
      const okSub = await createSubscription(
        testDb(),
        { channel: "email", target: `user${i}@example.com` },
        { email: mockEmail, peerIp: "203.0.113.55", now: NOW },
      );
      expect(okSub.statusCode).toBe(202);
    }
    const rateLimited = await createSubscription(
      testDb(),
      { channel: "email", target: "user-over@example.com" },
      { email: mockEmail, peerIp: "203.0.113.55", now: NOW },
    );
    expect(rateLimited.ok).toBe(false);
    expect(rateLimited.statusCode).toBe(429);
  });

  test("webhook SSRF guard, verification ping, HMAC-SHA256 signing, failure circuit-breaker, and zero PII leaks", async () => {
    const blockedUrls = [
      "http://hooks.example.com/1",
      "https://localhost/hook",
      "https://sub.localhost/hook",
      "https://127.0.0.1/hook",
      "https://169.254.169.254/latest/meta-data",
      "https://[::1]/hook",
      "https://user:pass@hooks.example.com/1",
      "https://hooks.example.com:8443/1",
      "https://uatracer.com/api/stats",
      "https://my-worker.workers.dev/hook",
    ];
    for (const target of blockedUrls) {
      const res = await createSubscription(
        testDb(),
        { channel: "webhook", target },
        {
          fetchImpl: () => Promise.resolve(new Response("ok", { status: 200 })),
          now: NOW,
        },
      );
      expect(res.ok, target).toBe(false);
      expect(res.statusCode, target).toBe(400);
    }
    expect(await countTable("change_subscriptions")).toBe(0);

    // Failed verification ping (HTTP 500) inserts nothing
    const badPing = await createSubscription(
      testDb(),
      { channel: "webhook", target: "https://hooks.slack.com/services/T000/B000/FAIL" },
      {
        fetchImpl: () => Promise.resolve(new Response("err", { status: 500 })),
        now: NOW,
      },
    );
    expect(badPing.ok).toBe(false);
    expect(badPing.statusCode).toBe(400);
    expect(await countTable("change_subscriptions")).toBe(0);

    // Valid Discord/Slack-compatible webhook succeeds on 204
    const deliveredWebhooks: Array<{
      url: string;
      headers: Record<string, string>;
      body: string;
    }> = [];
    const secretUrl = "https://discord.com/api/webhooks/123456/TOP_SECRET_WEBHOOK_TOKEN";
    const goodPing = await withMockFetch(
      async (input, init) => {
        const url =
          typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        const headers: Record<string, string> = {};
        new Headers(init?.headers).forEach((v, k) => {
          headers[k] = v;
        });
        deliveredWebhooks.push({ url, headers, body: String(init?.body ?? "") });
        return new Response(null, { status: 204 });
      },
      async () =>
        await handler(
          req("/api/subscriptions", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ channel: "webhook", target: secretUrl }),
          }),
          testEnv(),
          connInfo("203.0.113.77"),
        ),
    );
    expect(goodPing.status).toBe(201);
    const created = (await goodPing.json()) as {
      ok: boolean;
      signingSecret: string;
      unsubscribeUrl: string;
    };
    expect(created.ok).toBe(true);
    expect(created.signingSecret).toMatch(/^whsec_/);
    expect(deliveredWebhooks.length).toBe(1);
    expect(deliveredWebhooks[0].headers["x-uatracer-event"]).toBe("subscription.verify");
    const verifyPayload = JSON.parse(deliveredWebhooks[0].body) as {
      text: string;
      content: string;
    };
    expect(verifyPayload.text.length).toBeGreaterThan(0);
    expect(verifyPayload.content).toBe(verifyPayload.text);

    // Verify HMAC signature on verification ping
    const verifySigExpected = await signWebhookPayload(
      created.signingSecret,
      Number(deliveredWebhooks[0].headers["x-uatracer-timestamp"]),
      deliveredWebhooks[0].body,
    );
    expect(deliveredWebhooks[0].headers["x-uatracer-signature"]).toBe(verifySigExpected);

    // Seed verified change & dispatch webhook alert
    for (let i = 0; i < 4; i++) {
      await seedVerifiedBotTrace({
        id: `wh-b-${i}`,
        ts: NOW - (20 + i) * DAY_MS,
        ua: "OAI-SearchBot/1.0",
        bot: "OAI-SearchBot",
        status: "verified",
        kinds: ["css"],
      });
      await seedVerifiedBotTrace({
        id: `wh-r-${i}`,
        ts: NOW - (1 + i) * DAY_MS,
        ua: "OAI-SearchBot/1.0",
        bot: "OAI-SearchBot",
        status: "verified",
        kinds: ["css", "js-ran"],
      });
    }
    await detectCapabilityChanges(testDb(), { now: NOW });

    const sentDispatch = await dispatchChangeNotifications(testDb(), {
      now: NOW + 1000,
      fetchImpl: async (input, init) => {
        const url =
          typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        const headers: Record<string, string> = {};
        new Headers(init?.headers).forEach((v, k) => {
          headers[k] = v;
        });
        deliveredWebhooks.push({ url, headers, body: String(init?.body ?? "") });
        return new Response("ok", { status: 200 });
      },
    });
    expect(sentDispatch.webhooksSent).toBe(1);
    const alertCall = deliveredWebhooks[1];
    expect(alertCall.headers["x-uatracer-event"]).toBe("capability.changes");
    const alertSig = await signWebhookPayload(
      created.signingSecret,
      Number(alertCall.headers["x-uatracer-timestamp"]),
      alertCall.body,
    );
    expect(alertCall.headers["x-uatracer-signature"]).toBe(alertSig);
    const alertJson = JSON.parse(alertCall.body) as {
      changes: Array<{ bot_name: string }>;
      text: string;
      content: string;
    };
    expect(alertJson.changes[0].bot_name).toBe("OAI-SearchBot");
    expect(alertJson.text).toContain("OAI-SearchBot");
    expect(alertJson.content).toContain("OAI-SearchBot");

    // Check public endpoints (/changes, /changes.xml, /api/changes, /api/health) leak ZERO subscriber secrets/URLs
    const mockEmail: EmailSenderBinding = { async send() {} };
    await createSubscription(
      testDb(),
      { channel: "email", target: "private-subscriber@secret.invalid" },
      { email: mockEmail, peerIp: "203.0.113.88", now: NOW },
    );

    for (const path of [
      "/changes",
      "/changes?bot=oai-searchbot",
      "/changes.xml",
      "/api/changes",
      "/api/health",
    ]) {
      const r = await handler(req(path), testEnv());
      expect(r.status, path).toBe(200);
      const body = await r.text();
      expect(body, path).not.toContain("private-subscriber@secret.invalid");
      expect(body, path).not.toContain("TOP_SECRET_WEBHOOK_TOKEN");
      expect(body, path).not.toContain(created.signingSecret);
      expect(body, path).not.toContain("confirm_token");
    }

    // Atom feed escapes XML characters safely
    const xml = changesAtomXml([
      {
        id: "chg-xml-1",
        detectedAt: NOW,
        familySlug: "googlebot",
        botName: 'Bot <script> & "quotes"',
        kind: "js-ran",
        changeType: "breakthrough",
        severity: "major",
        baselineRate: 0,
        recentRate: 1,
        baselineCount: 0,
        baselineTotal: 5,
        recentCount: 3,
        recentTotal: 3,
        deltaPp: 100,
        windowDays: RECENT_WINDOW_DAYS,
        baselineDays: BASELINE_WINDOW_DAYS,
        sampleTraceIds: ["tr-1"],
        summary: 'Summary with <tag> & "xml"',
        dedupKey: "d-1",
        notifiedAt: null,
      },
    ]);
    expect(xml).toContain('xmlns="http://www.w3.org/2005/Atom"');
    expect(xml).toContain("Bot &lt;script&gt; &amp; &quot;quotes&quot;");
    expect(xml).not.toContain("<tag>");

    // Re-registering the exact same active webhook returns 409 conflict
    const dupWebhook = await createSubscription(
      testDb(),
      { channel: "webhook", target: secretUrl },
      { fetchImpl: () => Promise.resolve(new Response("ok", { status: 200 })), now: NOW },
    );
    expect(dupWebhook.ok).toBe(false);
    expect(dupWebhook.statusCode).toBe(409);

    // 5 consecutive webhook failures auto-disable subscription
    for (let f = 1; f <= MAX_WEBHOOK_FAILURES; f++) {
      await testDb().prepare("DELETE FROM change_deliveries").run();
      await testDb().prepare("UPDATE capability_changes SET notified_at = NULL").run();
      const failRes = await dispatchChangeNotifications(testDb(), {
        now: NOW + f * 5000,
        fetchImpl: () => Promise.resolve(new Response("down", { status: 500 })),
      });
      expect(failRes.failures).toBe(1);
    }
    const row = await testDb()
      .prepare("SELECT status, failure_count FROM change_subscriptions WHERE target = ?")
      .bind(secretUrl)
      .first<{ status: string; failure_count: number }>();
    expect(row?.status).toBe("disabled");
    expect(Number(row?.failure_count)).toBe(MAX_WEBHOOK_FAILURES);

    // Unsubscribing directly works cleanly too
    const token = created.unsubscribeUrl.split("/").pop()!;
    expect(await unsubscribeByToken(testDb(), token)).toBe(true);
  });

  describe("spoofing alerts", () => {
    async function seedSpoof(
      id: string,
      ts: number,
      asn: number,
      ip: string,
      kinds: AssetKind[] = [],
    ) {
      const verified = { bot: "Googlebot", status: "unverified" as const, note: "no CIDR match" };
      const ua = "Mozilla/5.0 (compatible; Googlebot/2.1)";
      const cf = { asn, asOrg: `Net ${asn}`, country: "NL" };
      await seedTrace(
        testDb(),
        { id, ts, ua, ip, ipSource: "peer", method: "GET", headers: {}, verified, cf },
        { id, ts, ua, ip, assetCount: kinds.length, jsRan: false, kinds, verified, cf },
      );
    }

    test("detects a (bot, ASN) burst once per cooldown and delivers only to spoofing subscribers", async () => {
      for (let i = 0; i < SPOOF_MIN_TRACES; i++) {
        await seedSpoof(
          `s-${i}`,
          NOW - (i + 1) * 60_000,
          64500,
          `203.0.113.${i % 2}`,
          i === 0 ? ["robots-disallowed"] : [],
        );
      }
      // Below threshold on another network, and outside the 24h window.
      await seedSpoof("o-1", NOW - 60_000, 64501, "198.51.100.1");
      await seedSpoof("old-1", NOW - 2 * DAY_MS, 64501, "198.51.100.1");
      // Verified traffic never alerts.
      await seedVerifiedBotTrace({ id: "v-1", ts: NOW - 60_000, status: "verified" });

      expect((await detectSpoofAlerts(testDb(), { now: NOW })).inserted).toBe(1);
      expect((await detectSpoofAlerts(testDb(), { now: NOW + 3_600_000 })).inserted).toBe(0);
      const [alert] = await listSpoofAlerts(testDb());
      expect(alert).toMatchObject({
        botName: "Googlebot",
        familySlug: "googlebot",
        asn: 64500,
        traces: SPOOF_MIN_TRACES,
        distinctIps: 2,
        trapTraces: 1,
        topCountry: "NL",
      });
      expect(alert.summary).toContain("AS64500 (Net 64500)");

      // Two webhook subscribers; only one opts into spoofing alerts.
      const ok = () => Promise.resolve(new Response(null, { status: 204 }));
      const subscribe = (target: string, topics?: string[]) =>
        withMockFetch(ok, () =>
          handler(
            req("/api/subscriptions", {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ channel: "webhook", target, ...(topics ? { topics } : {}) }),
            }),
            testEnv(),
            connInfo("198.51.100.7"),
          ),
        );
      const withTopic = (await (
        await subscribe("https://hooks.slack.com/services/T0/B0/SPOOF", ["spoofing"])
      ).json()) as { signingSecret: string };
      expect((await subscribe("https://hooks.slack.com/services/T0/B0/PLAIN")).status).toBe(201);

      const posts: Array<{ url: string; headers: Headers; body: string }> = [];
      const res = await dispatchSpoofAlerts(testDb(), {
        now: NOW,
        fetchImpl: async (input, init) => {
          posts.push({
            url: String(input),
            headers: new Headers(init?.headers),
            body: String(init?.body),
          });
          return new Response(null, { status: 204 });
        },
      });
      expect(res).toMatchObject({ alertsProcessed: 1, webhooksSent: 1, failures: 0 });
      expect(posts).toHaveLength(1);
      expect(posts[0].url).toContain("/SPOOF");
      expect(posts[0].headers.get("x-uatracer-event")).toBe("spoofing.alerts");
      const ts = Number(posts[0].headers.get("x-uatracer-timestamp"));
      expect(posts[0].headers.get("x-uatracer-signature")).toBe(
        await signWebhookPayload(withTopic.signingSecret, ts, posts[0].body),
      );
      const payload = JSON.parse(posts[0].body);
      expect(payload.alerts[0]).toMatchObject({ asn: 64500, bot_name: "Googlebot" });

      // Delivered alerts are not sent again.
      const again = await dispatchSpoofAlerts(testDb(), { now: NOW + 1, fetchImpl: ok });
      expect(again.alertsProcessed).toBe(0);

      const xml = await (await handler(req("/spoofing.xml"), testEnv())).text();
      expect(xml).toContain("<title>Googlebot spoofed from AS64500 Net 64500</title>");
      const api = (await (await handler(req("/api/spoofing-alerts"), testEnv())).json()) as {
        alerts: unknown[];
      };
      expect(api.alerts).toHaveLength(1);
      const html = await (await handler(req("/spoofing"), testEnv())).text();
      expect(html).toContain("Bot spoofing alerts");
      expect(html).toContain('href="/trace/s-0"');
    });

    async function seedBurst(asn: number, n = SPOOF_MIN_TRACES) {
      for (let i = 0; i < n; i++) {
        await seedSpoof(`b-${asn}-${i}`, NOW - (i + 1) * 60_000, asn, `203.0.113.${i % 200}`);
      }
    }

    test("a busy pair in cooldown does not hide a new qualifying pair", async () => {
      // 25 busy pairs alerted earlier this week; a quieter 26th pair is new.
      for (let asn = 65000; asn < 65025; asn++) await seedBurst(asn, SPOOF_MIN_TRACES + 2);
      expect((await detectSpoofAlerts(testDb(), { now: NOW })).inserted).toBe(25);
      await seedBurst(65100);
      expect((await detectSpoofAlerts(testDb(), { now: NOW + 3_600_000 })).inserted).toBe(1);
      const asns = (await listSpoofAlerts(testDb())).map((a) => a.asn);
      expect(asns).toContain(65100);
    });

    test("email signups keep their topic, and re-subscribing without it clears it", async () => {
      await seedBurst(64600);
      await detectSpoofAlerts(testDb(), { now: NOW });
      const sent: EmailSendPayload[] = [];
      const email: EmailSenderBinding = {
        async send(msg) {
          sent.push(msg);
          return { messageId: `m-${sent.length}` };
        },
      };
      await createSubscription(
        testDb(),
        { channel: "email", target: "bob@example.com", topics: ["changes", "spoofing"] },
        { email, peerIp: "198.51.100.40", now: NOW },
      );
      expect(sent[0].text).toContain("bot spoofing alerts");
      const token = sent[0].text?.match(/\/changes\/confirm\/([A-Za-z0-9_-]+)/)?.[1] as string;
      expect((await confirmSubscription(testDb(), token, NOW)).ok).toBe(true);
      const res = await dispatchSpoofAlerts(testDb(), { now: NOW, email });
      expect(res.emailsSent).toBe(1);
      expect(sent.at(-1)?.subject).toContain("spoofed");

      // A webhook that re-subscribes with the box unchecked stops getting spoofing alerts.
      const ok = () => Promise.resolve(new Response(null, { status: 204 }));
      const hook = "https://hooks.slack.com/services/T0/B0/RESUB";
      const first = await withMockFetch(ok, () =>
        createSubscription(
          testDb(),
          { channel: "webhook", target: hook, topics: ["changes", "spoofing"] },
          { peerIp: "198.51.100.41", now: NOW },
        ),
      );
      const unsub = String(first.unsubscribeUrl).split("/").pop() as string;
      expect(await unsubscribeByToken(testDb(), unsub)).toBe(true);
      await withMockFetch(ok, () =>
        createSubscription(
          testDb(),
          { channel: "webhook", target: hook, topics: ["changes"] },
          { peerIp: "198.51.100.41", now: NOW },
        ),
      );
      await seedBurst(64601);
      await detectSpoofAlerts(testDb(), { now: NOW });
      const posts: string[] = [];
      await dispatchSpoofAlerts(testDb(), {
        now: NOW,
        email,
        fetchImpl: async (input) => {
          posts.push(String(input));
          return new Response(null, { status: 204 });
        },
      });
      expect(posts).toEqual([]);
    });

    test("failed deliveries stay pending and are retried, for up to a day", async () => {
      await seedBurst(64700);
      await detectSpoofAlerts(testDb(), { now: NOW });
      const ok = () => Promise.resolve(new Response(null, { status: 204 }));
      await withMockFetch(ok, () =>
        createSubscription(
          testDb(),
          {
            channel: "webhook",
            target: "https://hooks.slack.com/services/T0/B0/FLAKY",
            topics: ["spoofing"],
          },
          { peerIp: "198.51.100.42", now: NOW },
        ),
      );
      const failing = async () => new Response(null, { status: 500 });
      expect((await dispatchSpoofAlerts(testDb(), { now: NOW, fetchImpl: failing })).failures).toBe(
        1,
      );
      // Still pending: the next run retries and succeeds.
      const retry = await dispatchSpoofAlerts(testDb(), { now: NOW + 3_600_000, fetchImpl: ok });
      expect(retry).toMatchObject({ alertsProcessed: 1, webhooksSent: 1 });
      expect(
        (await dispatchSpoofAlerts(testDb(), { now: NOW + 7_200_000, fetchImpl: ok }))
          .alertsProcessed,
      ).toBe(0);

      // An alert that keeps failing is given up on once it is a day old.
      await seedBurst(64701);
      await detectSpoofAlerts(testDb(), { now: NOW });
      await dispatchSpoofAlerts(testDb(), { now: NOW, fetchImpl: failing });
      await dispatchSpoofAlerts(testDb(), {
        now: NOW + SPOOF_DELIVERY_RETRY_MS,
        fetchImpl: failing,
      });
      expect(
        (
          await dispatchSpoofAlerts(testDb(), {
            now: NOW + SPOOF_DELIVERY_RETRY_MS + 1,
            fetchImpl: ok,
          })
        ).alertsProcessed,
      ).toBe(0);
    });

    test("migration 0006 runs cleanly after the Worker created the schema", async () => {
      resetSpoofSchemaFlag();
      await listSpoofAlerts(testDb());
      const { readFileSync } = await import("node:fs");
      const sql = readFileSync(
        new URL("../migrations/0006_spoof_alerts.sql", import.meta.url),
        "utf8",
      ).replace(/--[^\n]*/g, "");
      for (const stmt of sql
        .split(";")
        .map((x) => x.trim())
        .filter(Boolean)) {
        await testDb().prepare(stmt).run();
      }
    });

    test("pages render before the spoof_alerts table exists", async () => {
      await testDb().prepare("DROP TABLE IF EXISTS spoof_alerts").run();
      resetSpoofSchemaFlag();
      expect(await listSpoofAlerts(testDb())).toEqual([]);
      expect((await handler(req("/spoofing"), testEnv())).status).toBe(200);
      expect((await detectSpoofAlerts(testDb(), { now: NOW })).inserted).toBe(0);
    });
  });
});
