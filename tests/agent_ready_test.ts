// What agents find here: the discovery files (agent-ready.ts) and the public MCP server
// (public-mcp.ts).

import { createHash } from "node:crypto";
import { beforeEach, describe, expect, test } from "vitest";
import { API_OPERATIONS, DISCOVERY_PATHS } from "../agent-ready.ts";
import { MCP_VERSIONS } from "../public-mcp.ts";
import { type Env, handler } from "../server.ts";
import { recentProbes, seedTrace } from "../storage.ts";
import { clearDb, connInfo, countTable, req, testDb, testEnv, withClosedDb } from "./testenv.ts";

const ORIGIN = "https://uatracer.com";
const IP = "203.0.113.9";
const send = (path: string, init: RequestInit = {}, env: Partial<Env> = {}) =>
  handler(req(path, init), testEnv(env), connInfo(IP));
const get = async (path: string) => JSON.parse(await (await send(path)).text());
const probed = async () => (await recentProbes(testDb(), 200)).map((p) => p.path);

beforeEach(() => clearDb());

describe("discovery files", () => {
  test("every file is served, readable from any site, and recorded", async () => {
    for (const path of DISCOVERY_PATHS) {
      const res = await send(path);
      expect(res.status, path).toBe(200);
      expect(res.headers.get("access-control-allow-origin"), path).toBe("*");
      expect((await res.text()).length, path).toBeGreaterThan(50);
    }
    expect((await probed()).sort()).toEqual([...DISCOVERY_PATHS].sort());
  });

  test("a well-known path with no file is a 404, and is still recorded", async () => {
    const missing = ["/.well-known/made-up", "/.well-known/agent-card.json", "/ai.txt"];
    for (const path of missing) expect((await send(path)).status, path).toBe(404);
    expect((await probed()).sort()).toEqual([...missing].sort());
    expect(await countTable("security_probes")).toBe(0);
  });

  test("robots.txt states the content signals inside the group for every agent", async () => {
    const robots = await (await send("/robots.txt")).text();
    expect(robots).toMatch(
      /^User-agent: \*\nContent-Signal: search=yes, ai-input=yes, ai-train=yes\nAllow: \/$/m,
    );
    expect(robots).toContain("Disallow: /r-disallowed/");
  });

  test("pages carry Link headers to files that exist; other answers do not", async () => {
    const link = (await send("/about")).headers.get("link") ?? "";
    expect(link).toContain('</about.md>; rel="alternate"; type="text/markdown"');
    expect(link).toContain('rel="fabric"');
    const targets = [...link.matchAll(/<([^>]+)>; rel="([\w-]+)"/g)].filter(
      ([, , rel]) => rel !== "fabric",
    );
    expect(targets.map(([, , rel]) => rel).sort()).toEqual([
      "ai-catalog",
      "alternate",
      "api-catalog",
      "describedby",
      "service-desc",
    ]);
    for (const [, path] of targets) expect((await send(path)).status, path).toBe(200);
    const asMarkdown = { headers: { accept: "text/markdown" } };
    for (const path of ["/", "/about"]) {
      const page = await send(path, asMarkdown);
      expect(page.headers.get("content-type"), path).toContain("text/markdown");
      expect(page.headers.get("link"), path).toContain('rel="api-catalog"');
    }
    expect((await send("/api/changes")).headers.get("link")).toBeNull();
  });

  test("the API catalogue is an RFC 9727 linkset whose links resolve", async () => {
    const res = await send("/.well-known/api-catalog", { method: "HEAD" });
    expect(res.headers.get("link")).toContain('rel="api-catalog"');
    expect(res.headers.get("content-type")).toBe(
      'application/linkset+json; profile="https://www.rfc-editor.org/info/rfc9727"',
    );
    const { linkset } = await get("/.well-known/api-catalog");
    for (const { anchor, ...relations } of linkset) {
      expect(anchor.startsWith(`${ORIGIN}/`)).toBe(true);
      for (const links of Object.values(relations) as { href: string; type: string }[][]) {
        for (const { href, type } of links) {
          const target = await send(href.slice(ORIGIN.length));
          expect(target.status, href).toBe(200);
          expect(target.headers.get("content-type"), href).toContain(type);
        }
      }
    }
  });

  test("the AI catalogue points at the server card and the skill", async () => {
    const catalog = await get("/.well-known/ai-catalog.json");
    expect(catalog.specVersion).toBe("0.9");
    for (const entry of catalog.entries) {
      expect((await send(entry.url.slice(ORIGIN.length))).status, entry.url).toBe(200);
    }
    const card = await send("/mcp/server-card");
    expect(card.headers.get("content-type")).toBe("application/mcp-server-card+json");
    const body = await card.json();
    expect(body).toMatchObject({
      name: expect.stringMatching(/^[a-zA-Z0-9.-]+\/[a-zA-Z0-9._-]+$/),
      remotes: [{ type: "streamable-http", url: `${ORIGIN}/mcp` }],
    });
    expect((body as { description: string }).description.length).toBeLessThanOrEqual(100);
    const etag = card.headers.get("etag") ?? "";
    const again = await send("/mcp/server-card", { headers: { "if-none-match": etag } });
    expect(again.status).toBe(304);

    // A browser on another site asks before it sends If-None-Match. /mcp stays closed to them.
    const preflight = await send("/mcp/server-card", { method: "OPTIONS" });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get("access-control-allow-origin")).toBe("*");
    expect(preflight.headers.get("access-control-allow-headers")).toContain("If-None-Match");
    const closed = await send("/mcp", { method: "OPTIONS" });
    expect(closed.headers.get("access-control-allow-origin")).toBeNull();
  });

  test("the skill matches its digest and only names addresses and kinds that exist", async () => {
    const { skills } = await get("/.well-known/agent-skills/index.json");
    const [skill] = skills;
    const text = await (await send(skill.url)).text();
    expect(skill.digest).toBe(`sha256:${createHash("sha256").update(text).digest("hex")}`);
    expect(text.startsWith(`---\nname: ${skill.name}\ndescription: `)).toBe(true);
    expect(skill.description.length).toBeLessThanOrEqual(1024);
    const full = await (await send("/llms-full.txt")).text();
    for (const [row] of text.matchAll(/^\| `.*\|$/gm)) {
      for (const [, kind] of row.matchAll(/`([^`]+)`/g)) expect(full).toContain(`- \`${kind}\`:`);
    }
  });

  test("OpenAPI lists every public JSON API, and each one answers", async () => {
    const doc = await get("/openapi.json");
    expect(doc.openapi).toBe("3.1.0");
    const ids = API_OPERATIONS.map((op) => op.id);
    expect(new Set(ids).size).toBe(ids.length);

    const link = (await (
      await send("/api/test-links", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: '{"label":"t"}',
      })
    ).json()) as { visitUrl: string; apiUrl: string };
    await send(link.visitUrl.slice(ORIGIN.length));
    const { traces } = await get(link.apiUrl.slice(ORIGIN.length));
    const values: Record<string, string> = {
      "{slug}": "gptbot",
      "{id}": traces[0].id,
      "{viewToken}": link.apiUrl.split("/").pop() ?? "",
    };
    const posts = API_OPERATIONS.filter((op) => op.method === "post").map((op) => op.path);
    expect(posts.sort()).toEqual(["/api/subscriptions", "/api/test-links"]);
    const subscribe = doc.paths["/api/subscriptions"].post;
    const schema = subscribe.requestBody.content["application/json"].schema;
    expect(schema.required).toEqual(["channel", "target"]);
    const refused = await send("/api/subscriptions", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: '{"channel":"fax","target":"x"}',
    });
    expect(Object.keys(subscribe.responses)).toContain(String(refused.status));

    for (const op of API_OPERATIONS) {
      expect(doc.paths[op.path][op.method].operationId).toBe(op.id);
      for (const name of op.path.match(/\{\w+\}/g) ?? []) {
        expect(op.params?.some((p) => p.in === "path" && `{${p.name}}` === name)).toBe(true);
      }
      if (op.method === "post" || op.path.startsWith("/data/")) continue;
      const path = op.path.replace(/\{\w+\}/g, (name) => values[name]);
      const body = await get(path);
      const optional = ["nextBefore", "markdown"]; // Only in some answers.
      for (const member of Object.keys(op.returns).filter((m) => !optional.includes(m))) {
        expect(body, `${op.path} returns ${member}`).toHaveProperty(member);
      }
    }
  });

  test("llms.txt links resolve, and llms-full.txt holds far more", async () => {
    const short = await (await send("/llms.txt")).text();
    expect(short.startsWith("# ua-tracer\n\n> ")).toBe(true);
    for (const [, url] of short.matchAll(/\]\((https:\/\/uatracer\.com[^)]*)\)/g)) {
      const path = url.slice(ORIGIN.length);
      // MCP takes POST, and the source snapshot needs a binding the tests do not have.
      if (path === "/mcp" || path === "/_fabric") continue;
      expect((await send(path)).status, path).toBe(200);
    }
    const full = await (await send("/llms-full.txt")).text();
    expect(full.length).toBeGreaterThan(short.length * 3);
    for (const op of API_OPERATIONS) expect(full).toContain(op.path);
    expect(full).toContain("`get_agent`");
    expect(full).toContain("`gptbot`");
  });
});

const META = "io.modelcontextprotocol/";
type Rpc = { result?: Record<string, unknown>; error?: { code: number; data?: unknown } };
const post = (body: unknown, headers: Record<string, string> = {}, env: Partial<Env> = {}) =>
  send(
    "/mcp",
    {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: typeof body === "string" ? body : JSON.stringify(body),
    },
    env,
  );
/** A request as clients before 2026-07-28 send it. */
const legacy = (method: string, params: object = {}, headers: Record<string, string> = {}) =>
  post({ jsonrpc: "2.0", id: 1, method, params }, headers);
/** A request as 2026-07-28 clients send it. */
const modern = (method: string, params: object = {}, headers: Record<string, string> = {}) => {
  const version = "2026-07-28";
  const _meta = {
    [`${META}protocolVersion`]: version,
    [`${META}clientInfo`]: { name: "Test Client<b>", version: "1" },
    [`${META}clientCapabilities`]: {},
  };
  const name = (params as { name?: string }).name;
  return post(
    { jsonrpc: "2.0", id: "a", method, params: { ...params, _meta } },
    {
      "mcp-protocol-version": version,
      "mcp-method": method,
      ...(name ? { "mcp-name": name } : {}),
      ...headers,
    },
  );
};
async function call(name: string, args: object = {}) {
  const res = await legacy("tools/call", { name, arguments: args });
  const { result } = (await res.json()) as {
    result: { isError?: boolean; content: { text: string }[] };
  };
  const text = result.content[0].text;
  return result.isError ? { problem: text } : JSON.parse(text);
}

describe("public MCP server", () => {
  test("older clients can initialize, list tools and ping", async () => {
    const init = (await (
      await legacy("initialize", {
        protocolVersion: "2025-06-18",
        clientInfo: { name: "claude-ai", version: "1" },
      })
    ).json()) as Rpc;
    expect(init.result).toMatchObject({
      protocolVersion: "2025-06-18",
      serverInfo: { name: "com.uatracer/ua-tracer" },
    });
    const unknown = (await (
      await legacy("initialize", { protocolVersion: "1999-01-01" })
    ).json()) as Rpc;
    expect(unknown.result?.protocolVersion).toBe("2025-11-25");
    const note = await post({ jsonrpc: "2.0", method: "notifications/initialized" });
    expect(note.status).toBe(202);
    const list = (await (
      await legacy("tools/list", {}, { "mcp-protocol-version": "2025-06-18" })
    ).json()) as { result: { tools: { name: string; annotations: object }[] } };
    for (const tool of list.result.tools) {
      expect(tool.annotations, tool.name).toMatchObject({ readOnlyHint: true });
      expect(tool).not.toHaveProperty("run");
    }
    expect(((await (await legacy("ping")).json()) as Rpc).result).toEqual({});
    expect(await probed()).toContain("/mcp#initialize:claude-ai");
  });

  test("2026-07-28 clients need no handshake", async () => {
    const discover = (await (await modern("server/discover")).json()) as Rpc;
    expect(discover.result).toMatchObject({
      resultType: "complete",
      supportedVersions: MCP_VERSIONS,
      cacheScope: "public",
      _meta: { [`${META}serverInfo`]: { name: "com.uatracer/ua-tracer" } },
    });
    const res = await modern("tools/call", { name: "list_agents", arguments: {} });
    expect(res.status).toBe(200);
    expect(((await res.json()) as Rpc).result).toMatchObject({ resultType: "complete" });
    const encoded = `=?base64?${btoa("list_agents")}?=`;
    const viaBase64 = await modern("tools/call", { name: "list_agents" }, { "mcp-name": encoded });
    expect(viaBase64.status).toBe(200);
    expect(await probed()).toEqual(
      expect.arrayContaining(["/mcp#server/discover:Test Clientb", "/mcp#tools/call:list_agents"]),
    );
  });

  test("2026-07-28 requests are refused the way the specification says", async () => {
    const problem = async (res: Response) => [res.status, ((await res.json()) as Rpc).error?.code];
    expect(await problem(await modern("ping"))).toEqual([404, -32601]);
    expect(await problem(await modern("tools/list", {}, { "mcp-method": "ping" }))).toEqual([
      400, -32020,
    ]);
    expect(
      await problem(await modern("tools/call", { name: "list_agents" }, { "mcp-name": "other" })),
    ).toEqual([400, -32020]);
    expect(
      await problem(await modern("tools/list", {}, { "mcp-protocol-version": "2025-06-18" })),
    ).toEqual([400, -32020]);
    expect(
      await problem(await legacy("tools/list", {}, { "mcp-protocol-version": "2026-07-28" })),
    ).toEqual([400, -32602]);
    const future = await legacy("tools/list", {}, { "mcp-protocol-version": "2099-01-01" });
    expect(future.status).toBe(400);
    expect(((await future.json()) as Rpc).error).toMatchObject({
      code: -32022,
      data: { supported: MCP_VERSIONS, requested: "2099-01-01" },
    });
  });

  test("bad requests, other websites and floods are refused", async () => {
    const ok = { jsonrpc: "2.0", id: 1, method: "tools/list" };
    expect((await post("{")).status).toBe(400);
    expect((await post([ok])).status).toBe(400);
    expect((await post(ok, { "content-type": "text/plain" })).status).toBe(415);
    expect((await post(ok, { origin: "https://evil.example" })).status).toBe(403);
    expect((await post({ ...ok, pad: "x".repeat(20_000) })).status).toBe(413);
    const keys: string[] = [];
    const limiter = {
      limit: async ({ key }: { key: string }) => {
        keys.push(key);
        return { success: false };
      },
    } as unknown as RateLimit;
    const limited = await post(ok, {}, { TRACE_RATE_LIMITER: limiter });
    expect(limited.status).toBe(429);
    expect(keys).toEqual([`mcp:${IP}`]);
    expect(await probed()).toEqual([]);
  });

  test("GET is a 405 that says to POST, and is recorded", async () => {
    const res = await send("/mcp");
    expect(res.status).toBe(405);
    expect(res.headers.get("allow")).toBe("POST, OPTIONS");
    expect(await probed()).toEqual(["/mcp"]);
  });

  test("tools answer from the public APIs, without adding a visit", async () => {
    await send("/", { headers: { "user-agent": "Mozilla/5.0 (compatible; GPTBot/1.3)" } });
    const [{ id }] = (await get("/api/traces")).traces;
    const before = await countTable("traces");

    expect((await call("list_agents")).agents).toContainEqual(
      expect.objectContaining({ slug: "gptbot" }),
    );
    const agent = await call("get_agent", { agent: "GPTBot", window: "7d" });
    expect(agent).toMatchObject({ window: "7d", recentTraces: [{ id }] });
    expect(await call("compare_capabilities", { agents: ["gptbot"] })).toMatchObject({
      notEnoughVerifiedVisits: ["gptbot"],
    });
    expect(await call("get_robots_scorecard")).toHaveProperty("rows");
    expect(await call("list_changes", { agent: "gptbot", limit: 5 })).toMatchObject({ limit: 5 });
    expect(await call("list_spoofing_alerts")).toEqual({ alerts: [] });

    const trace = await call("get_trace", { id });
    expect(trace).toEqual(await get(`/api/trace/${id}`));
    expect(JSON.stringify([trace, agent])).not.toContain(IP);
    expect(trace.trace).not.toHaveProperty("secret");
    expect(await countTable("traces")).toBe(before);
  });

  test("an agent with too few verified visits is reported as such, not compared", async () => {
    for (const [bot, count] of [
      ["Googlebot", 2],
      ["Bingbot", 3],
    ] as const) {
      for (let i = 0; i < count; i++) {
        const visit = {
          id: `${bot}-${i}`,
          ts: Date.now() - i * 1000,
          ua: `Mozilla/5.0 (compatible; ${bot}/2.1)`,
          ip: "66.249.66.1",
        };
        const verified = { bot, status: "verified" as const, note: "ok" };
        await seedTrace(
          testDb(),
          { ...visit, ipSource: "peer", method: "GET", headers: {}, verified },
          { ...visit, assetCount: 1, jsRan: false, kinds: ["css"] },
        );
      }
    }
    expect(await call("compare_capabilities", { agents: ["googlebot", "bingbot"] })).toMatchObject({
      agents: [{ slug: "bingbot", visits: 3 }],
      notEnoughVerifiedVisits: ["googlebot"],
    });
  });

  test("a tool's problem is explained, and a database error is not passed on", async () => {
    expect((await call("get_agent", { agent: "nope" })).problem).toContain("list_agents");
    expect((await call("get_agent", { agent: "gptbot", window: "9y" })).problem).toContain("24h");
    expect((await call("get_trace", { id: "../stats" })).problem).toContain("not a trace id");
    expect((await call("get_trace", { id: "missing" })).problem).toContain("No trace");
    expect((await call("list_changes", { limit: 9999 })).problem).toContain("1 to 50");
    const unknown = (await (await legacy("tools/call", { name: "drop" })).json()) as Rpc;
    expect(unknown.error?.code).toBe(-32602);
    expect(await probed()).toContain("/mcp#tools/call:unknown");
    await withClosedDb(async (DB) => {
      const body = { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "get_trace" } };
      const res = await post(
        { ...body, params: { name: "get_trace", arguments: { id: "abc" } } },
        {},
        { DB },
      );
      expect(await res.text()).toContain("could not read that just now");
    });
  });
});
