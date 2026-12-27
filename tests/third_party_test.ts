// Third-party fetch probes (third-party.ts): what the second origin serves, what it records, and who
// can read the results.

import { beforeEach, describe, expect, test } from "vitest";
import { type Env, handler } from "../server.ts";
import { getTraceStats, listHits } from "../storage.ts";
import {
  recordThirdPartyOffer,
  THIRD_PARTY_PROBES,
  thirdPartyOrigin,
  thirdPartyOwnerReport,
  thirdPartyReport,
} from "../third-party.ts";
import {
  clearDb,
  connInfo,
  countTable,
  req,
  testDb,
  testEnv,
  traceBaseFromHtml,
} from "./testenv.ts";

const HOST = "ua-tracer.example.workers.dev";
const ORIGIN = `https://${HOST}`;
const UA = "Mozilla/5.0 (compatible; TestBot/1.0)";
const IP = "203.0.113.7";

const send = (
  path: string,
  init: Parameters<typeof req>[1] = {},
  env: Partial<Env> = {},
  ip = IP,
) =>
  handler(
    req(path, { ...init, headers: { "user-agent": UA, ...(init?.headers ?? {}) } }),
    testEnv({ THIRD_PARTY_ORIGIN: ORIGIN, ...env }),
    connInfo(ip),
  );

async function visit() {
  const res = await send("/");
  const html = await res.text();
  const { id, secret } = traceBaseFromHtml(html);
  return { res, html, id, secret, base: `/tp/${id}/${secret}` };
}

const rows = async (id: string) =>
  (
    await testDb()
      .prepare("SELECT * FROM third_party_hits WHERE trace_id = ? ORDER BY kind")
      .bind(id)
      .all<Record<string, unknown>>()
  ).results;

beforeEach(async () => {
  await clearDb();
});

describe("the homepage", () => {
  test("carries the probes, allows only their path in the CSP, and notes the offer", async () => {
    const { res, html, id, base } = await visit();
    for (const asset of ["tp-image.png", "tp-style.css", "tp-frame.html", "tp-script.js"]) {
      expect(html).toContain(`"${ORIGIN}${base}/${asset}"`);
    }
    const csp = res.headers.get("content-security-policy") ?? "";
    for (const name of ["img", "style", "font", "script", "frame", "connect"]) {
      const directive = csp.split("; ").find((d) => d.startsWith(`${name}-src `));
      expect(directive?.split(" ")).toContain(`${ORIGIN}/tp/`);
    }
    expect(res.headers.get("content-security-policy-report-only")).toContain(`${ORIGIN}/tp/`);
    expect((await rows(id)).map((r) => r.kind)).toEqual(["offered"]);
    expect((await send("/about")).headers.get("content-security-policy")).not.toContain(HOST);
  });

  test("has no probes, CSP source or row without a usable THIRD_PARTY_ORIGIN", async () => {
    for (const THIRD_PARTY_ORIGIN of [undefined, "", "not a url", "javascript:alert(1)"]) {
      expect(thirdPartyOrigin({ DB: testDb(), THIRD_PARTY_ORIGIN })).toBeNull();
      const res = await send("/", {}, { THIRD_PARTY_ORIGIN });
      expect(res.headers.get("content-security-policy")).not.toContain("/tp/");
      expect(await res.text()).not.toContain("/tp/");
    }
    expect(await countTable("third_party_hits")).toBe(0);
  });
});

describe("the third-party origin", () => {
  test("serves every probe so that another site can load it, and records its kind", async () => {
    const { id, base } = await visit();
    for (const [asset, { kind }] of Object.entries(THIRD_PARTY_PROBES)) {
      const method = kind === "beacon" ? "POST" : "GET";
      const res = await send(`${base}/${asset}`, { host: HOST, method });
      expect(res.status, asset).toBe(kind === "beacon" ? 204 : 200);
      expect(res.headers.get("x-frame-options"), asset).toBeNull();
      expect(res.headers.get("access-control-allow-origin"), asset).toBe("*");
      expect(res.headers.get("cross-origin-resource-policy"), asset).toBe("cross-origin");
      expect(res.headers.get("set-cookie"), asset).toBeNull();
    }
    const kinds = Object.values(THIRD_PARTY_PROBES).map((p) => p.kind);
    expect((await rows(id)).map((r) => r.kind)).toEqual([...kinds, "offered"].sort());
  });

  test("keeps one row per kind and stores how the request differed, not its address", async () => {
    const { id, base } = await visit();
    const headers = {
      "user-agent": "Other/2.0",
      referer: "https://uatracer.com/",
      "sec-fetch-site": "cross-site",
      "sec-fetch-dest": "<image>",
    };
    await send(`${base}/tp-image.png`, { host: HOST, headers }, {}, "198.51.100.9");
    await send(`${base}/tp-image.png`, { host: HOST });
    const [image] = await rows(id);
    expect(image).toMatchObject({
      kind: "image",
      same_ip: 0,
      same_ua: 0,
      referrer: "origin",
      sec_fetch_site: "cross-site",
      sec_fetch_dest: "invalid",
    });
    expect(JSON.stringify(await rows(id))).not.toContain("198.51.100.9");
    expect(await countTable("third_party_hits")).toBe(2);
  });

  test("leaves the public trace untouched", async () => {
    const { id, base } = await visit();
    await send(`${base}/tp-image.png`, { host: HOST });
    expect((await listHits(testDb(), id)).map((h) => h.kind)).toEqual(["homepage"]);
    expect(await getTraceStats(testDb(), id)).toMatchObject({ assetCount: 0, kinds: [] });
  });

  test("answers a wrong secret, an unknown trace and an unknown asset alike, and records nothing", async () => {
    const { id, secret, base } = await visit();
    for (const path of [
      `/tp/${id}/wrong/tp-image.png`,
      `/tp/nosuch/${secret}/tp-image.png`,
      `${base}/toString`,
      `${base}/tp-other.png`,
      "/tp/",
    ]) {
      const res = await send(path, { host: HOST });
      expect(res.status, path).toBe(404);
      expect(await res.text()).toBe("Not found");
    }
    expect(await countTable("third_party_hits")).toBe(1);
  });

  test("does not count HEAD, OPTIONS or a wrong method as a fetch", async () => {
    const { base } = await visit();
    const head = await send(`${base}/tp-image.png`, { host: HOST, method: "HEAD" });
    expect(head.status).toBe(200);
    expect(await head.text()).toBe("");
    expect((await send(`${base}/tp-image.png`, { host: HOST, method: "OPTIONS" })).status).toBe(
      204,
    );
    const post = await send(`${base}/tp-image.png`, { host: HOST, method: "POST" });
    expect(post.status).toBe(405);
    expect(post.headers.get("allow")).toBe("GET, HEAD, OPTIONS");
    expect((await send(`${base}/tp-beacon`, { host: HOST })).status).toBe(405);
    expect(await countTable("third_party_hits")).toBe(1);
  });

  test("answers robots.txt itself and still redirects everything else", async () => {
    const robots = await send("/robots.txt", { host: HOST });
    expect(robots.status).toBe(200);
    expect(await robots.text()).toContain("Allow: /");
    const other = await send("/traces?p=2", { host: HOST });
    expect(other.status).toBe(301);
    expect(other.headers.get("location")).toBe("https://uatracer.com/traces?p=2");
    // Another deploy host is not the third party, and the site itself serves no probes.
    expect((await send("/robots.txt", { host: "other.workers.dev" })).status).toBe(301);
    const { base } = await visit();
    expect((await send(`${base}/tp-image.png`)).status).toBe(404);
  });
});

describe("the owner's report", () => {
  test("sets third-party fetches beside first-party ones, per agent", async () => {
    const one = await visit();
    await visit();
    await send(`/r/${one.id}/${one.secret}/photo.png`);
    await send(`/r/${one.id}/${one.secret}/main.js`);
    await send(`${one.base}/tp-image.png`, { host: HOST }, {}, "198.51.100.9");
    // A visit from before the probes existed is not part of the rate.
    await send("/", {}, { THIRD_PARTY_ORIGIN: undefined });

    const report = await thirdPartyReport(testDb(), 7);
    expect(report).toMatchObject({ days: 7, traces: 2, truncated: false });
    expect(report.agents).toHaveLength(1);
    const [agent] = report.agents;
    expect(agent).toMatchObject({ traces: 2, anyThirdParty: 1, otherAddress: 1 });
    expect(agent.kinds.image).toEqual({ thirdParty: 1, firstParty: 1 });
    expect(agent.kinds.script).toEqual({ thirdParty: 0, firstParty: 1 });
  });

  test("ignores visits outside the period", async () => {
    await visit();
    const later = Date.now() + 8 * 24 * 60 * 60 * 1000;
    expect((await thirdPartyReport(testDb(), 7, later)).traces).toBe(0);
  });

  test("renders as a page and as JSON, and only reads", async () => {
    await visit();
    const get = (query: string, init: RequestInit = {}) =>
      thirdPartyOwnerReport(
        new Request(`https://uatracer.com/_fabric/admin/third-party${query}`, init),
        testDb(),
        Date.now(),
      );
    const page = await get("?days=999");
    expect(page.headers.get("content-security-policy")).toContain("default-src 'none'");
    expect(await page.text()).toContain("<strong>7 days</strong>");
    expect(await (await get("?days=1&format=json")).json()).toMatchObject({ days: 1, traces: 1 });
    expect((await get("", { method: "POST" })).status).toBe(405);
  });

  test("repeating an offer keeps one row", async () => {
    await recordThirdPartyOffer(testDb(), "t1", 1);
    await recordThirdPartyOffer(testDb(), "t1", 2);
    expect(await countTable("third_party_hits")).toBe(1);
  });
});
