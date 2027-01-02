// /_fabric (fabric.ts): discovery, source, change proposals, inbox, owner routes, and what must
// never come out of them.

import { spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import type { EmailSendPayload } from "../changes.ts";
import {
  FABRIC_MAX_EMAILS_DAY,
  FABRIC_MAX_PR_BYTES,
  FABRIC_MESSAGES_PER_IP_DAY,
  FABRIC_PRS_PER_IP_DAY,
  FABRIC_RETENTION_MS,
} from "../fabric.ts";
import { type Env, handler } from "../server.ts";
import { clearDb, connInfo, countTable, req, testDb, testEnv } from "./testenv.ts";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const ACCESS = { ACCESS_TEAM_DOMAIN: "team.cloudflareaccess.com", ACCESS_AUD: "this-site" };
const PAGE = "/_fabric/admin";
const VERSION = "abc123abc123";
const FILES: Record<string, string> = {
  "views.ts": "one\ntwo\ntwo\nthree\n",
  "docs/page.html": "<script>alert(1)</script>\n",
};
const sha = (s: string) => createHash("sha256").update(s).digest("hex");

const ASSETS = {
  async fetch(r: Request): Promise<Response> {
    const path = new URL(r.url).pathname;
    if (path === "/manifest.json") {
      const files = Object.fromEntries(Object.entries(FILES).map(([p, body]) => [p, sha(body)]));
      return Response.json({ version: VERSION, commit: null, files });
    }
    const body = Object.values(FILES).find((b) => path === `/src/${sha(b)}.txt`);
    return body === undefined ? new Response("no", { status: 404 }) : new Response(body);
  },
};

const send = (path: string, init: RequestInit = {}, env: Partial<Env> = {}, ip = "203.0.113.9") =>
  handler(req(path, init), testEnv({ ASSETS, ...ACCESS, ...env }), connInfo(ip));
const post = (path: string, body: unknown, env: Partial<Env> = {}, ip?: string) =>
  send(
    path,
    { method: "POST", body: typeof body === "string" ? body : JSON.stringify(body) },
    env,
    ip,
  );

// Cloudflare Access as the Worker sees it: a signed token on the request, and the keys to check it.
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const KEYS = { keys: [{ ...publicKey.export({ format: "jwk" }), kid: "k1" }] };
const part = (value: string | Buffer) => Buffer.from(value).toString("base64url");
function signIn(claims: Record<string, unknown>): Record<string, string> {
  const iss = `https://${ACCESS.ACCESS_TEAM_DOMAIN}`;
  const all = { iss, aud: [ACCESS.ACCESS_AUD], exp: Date.now() / 1000 + 60, ...claims };
  const body = [{ alg: "RS256", kid: "k1" }, all].map((o) => part(JSON.stringify(o))).join(".");
  const signature = part(sign("RSA-SHA256", Buffer.from(body), privateKey));
  return { "cf-access-jwt-assertion": `${body}.${signature}` };
}
const OWNER = signIn({ email: "owner@example.com" });
const AGENT = signIn({ common_name: "agent.access" });

const rpc = (message: object, headers = AGENT) =>
  send(`${PAGE}/mcp`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, ...message }),
  });
/** Calls one of the agent's tools; its error comes back as `problem`. */
async function tool(name: string, args: Record<string, unknown> = {}) {
  const res = await rpc({ method: "tools/call", params: { name, arguments: args } });
  const { result } = (await res.json()) as {
    result: { isError?: boolean; content: { text: string }[] };
  };
  const [{ text }] = result.content;
  return result.isError ? { problem: text } : JSON.parse(text);
}
const submit = (form: Record<string, string>, headers: Record<string, string> = {}) =>
  send(PAGE, {
    method: "POST",
    headers: { ...OWNER, origin: new URL(req(PAGE).url).origin, ...headers },
    body: new URLSearchParams(form),
  });
const pathOf = (url: string) => new URL(url).pathname;

beforeEach(async () => {
  await clearDb();
  vi.stubGlobal("fetch", async (url: string) => {
    expect(url).toBe(`https://${ACCESS.ACCESS_TEAM_DOMAIN}/cdn-cgi/access/certs`);
    return Response.json(KEYS);
  });
});
afterEach(() => vi.unstubAllGlobals());

describe("owner reports", () => {
  const REPORT = `${PAGE}/third-party`;
  test("need the Cloudflare Access sign-in, and do not exist without its settings", async () => {
    expect((await send(REPORT)).status).toBe(403);
    expect((await send(`${PAGE}/platform`)).status).toBe(403);
    expect((await send(`${PAGE}/api-calls`)).status).toBe(403);
    expect((await send(`${PAGE}/markdown`)).status).toBe(403);
    expect((await send(REPORT, {}, { ACCESS_AUD: undefined })).status).toBe(404);
    const page = await send(`${PAGE}/platform`, { headers: OWNER });
    expect(page.headers.get("cache-control")).toBe("no-store");
    expect(await page.text()).toContain("No answers yet");
    expect((await send(`${PAGE}/toString`, { headers: OWNER })).status).toBe(404);
    for (const headers of [OWNER, AGENT]) {
      const res = await send(`${REPORT}?format=json`, { headers });
      expect(res.status).toBe(200);
      expect(await res.json()).toMatchObject({ traces: 0, agents: [] });
      const platform = await send(`${PAGE}/platform?format=json`, { headers });
      expect(await platform.json()).toMatchObject({ days: 30, columns: [], truncated: false });
      const calls = await send(`${PAGE}/api-calls?format=json`, { headers });
      expect(await calls.json()).toMatchObject({ days: 30, agents: [], truncated: false });
    }
  });
});

describe("discovery and reading", () => {
  test("HTML pages link to /_fabric and other responses do not", async () => {
    expect((await send("/about")).headers.get("link")).toContain('</_fabric>; rel="fabric"');
    expect((await send("/robots.txt")).headers.get("link")).toBeNull();
    expect(await (await send("/llms.txt")).text()).toContain("https://uatracer.com/_fabric");
  });

  test("/_fabric answers in plain words, and in JSON on request", async () => {
    const plain = await send("/_fabric");
    expect(plain.headers.get("link")).toBe('</_fabric>; rel="fabric"');
    expect(plain.headers.get("content-type")).toContain("text/plain");
    const res = await send("/_fabric", { headers: { accept: "application/json" } });
    expect(res.headers.get("access-control-allow-origin")).toBe("*");
    expect(await res.json()).toMatchObject({
      app: "https://uatracer.com/",
      version: VERSION,
      source: `/_fabric/source/${VERSION}`,
      pullRequests: "/_fabric/pull-requests",
      inbox: "/_fabric/inbox",
    });
  });

  test("source files come back byte for byte, always as text", async () => {
    const files = await (await send("/_fabric/source/live")).json();
    expect(files).toEqual({
      "views.ts": sha(FILES["views.ts"]),
      "docs/page.html": sha(FILES["docs/page.html"]),
    });
    const res = await send(`/_fabric/source/${VERSION}/docs/page.html`);
    expect(res.headers.get("content-type")).toBe("text/plain; charset=utf-8");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(await res.text()).toBe(FILES["docs/page.html"]);
  });

  test("unknown versions, files and routes are 404, and the snapshot has no other address", async () => {
    for (const path of [
      "/_fabric/source/old",
      "/_fabric/source/live/nope.ts",
      "/_fabric/source/live/constructor",
      "/_fabric/source/live/%E0%A4%A",
      "/_fabric/unknown",
      "/_fabric/data/old",
      "/manifest.json",
      `/src/${sha(FILES["views.ts"])}.txt`,
    ]) {
      expect((await send(path)).status, path).toBe(404);
    }
  });

  test("without a snapshot the source is absent and words-only proposals still work", async () => {
    const env = { ASSETS: undefined };
    const info = await send("/_fabric", { headers: { accept: "application/json" } }, env);
    expect(await info.json()).toMatchObject({ version: null, source: null });
    expect((await send("/_fabric/source/live", {}, env)).status).toBe(503);
    expect((await post("/_fabric/pull-requests", "Add a dark mode", env)).status).toBe(201);
  });

  test("data points at the anonymised dataset, and no Fabric answer contains a trace address", async () => {
    await send("/", { headers: { "user-agent": "GPTBot/1.0" } }, {}, "198.51.100.77");
    expect(await countTable("traces")).toBe(1);
    const data = await send("/_fabric/data/live");
    expect(await data.clone().json()).toMatchObject({
      index: "https://uatracer.com/data/v1/index.json",
    });
    for (const res of [data, await send("/_fabric"), await send(PAGE, { headers: OWNER })]) {
      expect(await res.text()).not.toContain("198.51.100.77");
    }
  });

  test("wrong methods get 405 with Allow", async () => {
    const res = await post("/_fabric/source/live", "x");
    expect(res.status).toBe(405);
    expect(res.headers.get("allow")).toBe("GET, HEAD, OPTIONS");
    expect((await send("/_fabric/inbox")).status).toBe(405);
  });
});

describe("pull requests", () => {
  const good = {
    note: "Fix a word",
    base: VERSION,
    changes: [{ path: "views.ts", old: "three", new: "3" }],
  };

  test("a proposal stays unlisted until the owner publishes it", async () => {
    const res = await post("/_fabric/pull-requests", good);
    expect(res.status).toBe(201);
    const { id, url, statusUrl } = (await res.json()) as {
      id: number;
      url: string;
      statusUrl: string;
    };
    expect((await send(pathOf(url))).status).toBe(404);
    expect(await (await send("/_fabric/pull-requests")).json()).toEqual([]);
    const status = await send(pathOf(statusUrl));
    expect(status.headers.get("x-robots-tag")).toBe("noindex, nofollow");
    expect(await status.json()).toMatchObject({ id, status: "open", public: false });

    const update = { status: "merged", answer: "Thanks", public: "on" };
    expect((await submit({ pr: String(id), ...update })).status).toBe(303);
    const shown = await (await send(pathOf(url))).json();
    expect(shown).toMatchObject({ status: "merged", answer: "Thanks", changes: good.changes });
    expect(JSON.stringify(shown)).not.toContain(statusUrl.split("/").pop());
    expect(await (await send("/_fabric/pull-requests")).json()).toHaveLength(1);
  });

  test("changes that do not fit the live source are refused and nothing is stored", async () => {
    const change = (c: unknown, base = VERSION) =>
      post("/_fabric/pull-requests", { note: "n", base, changes: [c] });
    expect((await change({ path: "views.ts", old: "two", new: "2" })).status).toBe(422);
    expect((await change({ path: "views.ts", old: "", new: "2" })).status).toBe(422);
    expect((await change({ path: "gone.ts", new: null })).status).toBe(422);
    expect((await change({ path: "../secret", new: "x" })).status).toBe(400);
    expect((await change({ path: "/etc/x", new: "x" })).status).toBe(400);
    expect((await change({ path: "views.ts", new: "x" }, "old")).status).toBe(409);
    expect((await post("/_fabric/pull-requests", { changes: [] })).status).toBe(400);
    expect((await post("/_fabric/pull-requests", "x".repeat(FABRIC_MAX_PR_BYTES + 1))).status).toBe(
      413,
    );
    expect(await countTable("fabric_pull_requests")).toBe(0);
  });

  test("later edits in one proposal see earlier ones", async () => {
    const changes = [
      { path: "new.ts", new: "a b" },
      { path: "new.ts", old: "a", new: "c" },
    ];
    expect((await post("/_fabric/pull-requests", { note: "n", changes })).status).toBe(201);
  });

  test("one address is limited per day without limiting others", async () => {
    for (let i = 0; i < FABRIC_PRS_PER_IP_DAY; i++) {
      expect((await post("/_fabric/pull-requests", `idea ${i}`)).status).toBe(201);
    }
    expect((await post("/_fabric/pull-requests", "one more")).status).toBe(429);
    expect((await post("/_fabric/pull-requests", "hello", {}, "203.0.113.10")).status).toBe(201);
  });

  test("hidden characters are shown to the owner as escapes", async () => {
    await post("/_fabric/pull-requests", "safe\u202egnitirw");
    const queue = JSON.stringify(await tool("read_queue"));
    expect(queue).not.toContain("\u202e");
    expect(queue).toContain("202e");
  });
});

describe("inbox", () => {
  test("a question waits with 202, then the owner's answer is 200 with a new ETag", async () => {
    const sent = await post("/_fabric/inbox", "How do you verify bots?");
    expect(sent.status).toBe(202);
    const address = sent.headers.get("location") ?? "";
    const waiting = await send(address);
    expect(waiting.status).toBe(202);
    const etag = waiting.headers.get("etag") ?? "";
    expect((await send(address, { headers: { "if-none-match": etag } })).status).toBe(304);

    const code = address.split("/").pop();
    expect(await tool("reply", { conversation: code, text: "By range." })).toEqual({ ok: true });
    const answered = await send(address, { headers: { "if-none-match": etag } });
    expect(answered.status).toBe(200);
    expect(await answered.text()).toMatch(/Owner's agent, .*\nBy range\./);
    expect((await post(address, "Thanks")).status).toBe(202);
  });

  test("unknown conversations can be neither read nor written", async () => {
    const unknown = `/_fabric/inbox/${crypto.randomUUID()}`;
    expect((await send(unknown)).status).toBe(404);
    expect((await post(unknown, "hi")).status).toBe(404);
    const conversation = unknown.split("/").pop();
    expect(await tool("reply", { conversation, text: "x" })).toHaveProperty("problem");
    expect(await countTable("fabric_messages")).toBe(0);
  });

  test("one address is limited per day", async () => {
    for (let i = 0; i < FABRIC_MESSAGES_PER_IP_DAY; i++) await post("/_fabric/inbox", `m ${i}`);
    expect((await post("/_fabric/inbox", "one more")).status).toBe(429);
  });

  test("conversations and proposals are deleted after the retention period", async () => {
    await post("/_fabric/inbox", "old");
    await post("/_fabric/pull-requests", "old");
    const past = Date.now() - FABRIC_RETENTION_MS - 1000;
    await testDb().prepare("UPDATE fabric_messages SET created_at = ?").bind(past).run();
    await testDb().prepare("UPDATE fabric_pull_requests SET updated_at = ?").bind(past).run();
    await post("/_fabric/inbox", "new");
    expect(await countTable("fabric_messages")).toBe(1);
    expect(await countTable("fabric_pull_requests")).toBe(0);
  });
});

describe("owner routes and mail", () => {
  test("they need a sign-in for this site, and are 404 when Access is not set up", async () => {
    const none = { ACCESS_AUD: undefined };
    expect((await send(PAGE, { headers: OWNER }, none)).status).toBe(404);
    const [head, , signature] = OWNER["cf-access-jwt-assertion"].split(".");
    const forged = part(JSON.stringify({ email: "owner@example.com" }));
    for (const headers of [
      {},
      { "cf-access-jwt-assertion": `${head}.${forged}.${signature}` },
      signIn({ email: "owner@example.com", aud: ["another-site"] }),
      signIn({ email: "owner@example.com", exp: 1 }),
      signIn({}),
    ] as Record<string, string>[]) {
      expect((await send(PAGE, { headers })).status).toBe(403);
      expect((await rpc({ method: "ping" }, headers)).status).toBe(403);
    }
    const ok = await send(PAGE, { headers: OWNER });
    expect(ok.status).toBe(200);
    expect(ok.headers.get("access-control-allow-origin")).toBeNull();
    expect((await send(PAGE, { headers: AGENT })).status).toBe(403);
    expect((await send(`${PAGE}/queue`, { headers: OWNER })).status).toBe(404);
  });

  test("an agent reads the queue and records what became of a proposal", async () => {
    await post("/_fabric/inbox", "Hello?");
    expect(await tool("read_inbox")).toMatchObject([{ waiting: true }]);
    const sent = await post("/_fabric/pull-requests", {
      note: "n",
      changes: [{ path: "n.ts", new: "x" }],
    });
    const { id, statusUrl } = (await sent.json()) as { id: number; statusUrl: string };
    expect(await tool("read_queue")).toMatchObject([{ id, files: ["n.ts"], public: false }]);
    expect(await tool("read_pull_request", { id })).toMatchObject({ changes: [{ new: "x" }] });
    expect(await tool("read_pull_request", { id: id + 1 })).toHaveProperty("problem");
    await tool("set_pull_request_status", { id, status: "accepted", answer: "Thanks" });
    await tool("set_pull_request_status", { id, status: "merged", version: "def" });
    expect(await (await send(pathOf(statusUrl))).json()).toMatchObject({
      status: "merged",
      answer: "Thanks",
      answeredBy: "owner-agent",
      version: "def",
      public: false,
    });
  });

  test("a sign-in never reaches a trace", async () => {
    const cookie = `CF_Authorization=${OWNER["cf-access-jwt-assertion"]}`;
    await send("/", { headers: { ...OWNER, cookie, "user-agent": "Mozilla/5.0" } });
    await send(PAGE, { headers: { ...OWNER, cookie } });
    const { results } = await testDb().prepare("SELECT * FROM traces").all();
    expect(results).toHaveLength(1);
    expect(JSON.stringify(results)).not.toContain(OWNER["cf-access-jwt-assertion"].slice(0, 20));
  });

  test("the owner reads, replies and answers on the page, and visitor text stays text", async () => {
    const address =
      (await post("/_fabric/inbox", "<img src=x>\u202e")).headers.get("location") ?? "";
    const { url, statusUrl } = (await (await post("/_fabric/pull-requests", "An idea")).json()) as {
      url: string;
      statusUrl: string;
    };
    const page = await send(PAGE, { headers: OWNER });
    expect(page.status).toBe(200);
    expect(page.headers.get("content-security-policy")).toContain("default-src 'none'");
    const html = await page.text();
    expect(html).toContain("&lt;img src=x&gt;\\u{202e}");
    expect(html).toContain("An idea");

    const conversation = address.split("/").pop() ?? "";
    const elsewhere = await submit({ conversation, text: "x" }, { origin: "https://evil.example" });
    expect(elsewhere.status).toBe(403);
    expect((await submit({ conversation, text: "Hello back" })).status).toBe(303);
    expect(await (await send(address)).text()).toContain("Hello back");

    const id = url.split("/").pop() ?? "";
    expect((await submit({ pr: id, status: "nope" })).status).toBe(400);
    const saved = await submit({ pr: id, status: "accepted", answer: "Yes", public: "on" });
    expect(saved.status).toBe(303);
    expect(await (await send(pathOf(statusUrl))).json()).toMatchObject({
      status: "accepted",
      answer: "Yes",
      public: true,
    });
  });

  test("an unknown status is refused", async () => {
    const { id } = (await (await post("/_fabric/pull-requests", "idea")).json()) as { id: number };
    expect(await tool("set_pull_request_status", { id, status: "done" })).toHaveProperty("problem");
  });

  test("the owner is mailed only when an address is set, and at most a few times a day", async () => {
    const mail: EmailSendPayload[] = [];
    const EMAIL = { send: async (m: EmailSendPayload) => mail.push(m) };
    await post("/_fabric/inbox", "quiet", { EMAIL });
    expect(mail).toHaveLength(0);
    for (let i = 0; i < FABRIC_MAX_EMAILS_DAY + 3; i++) {
      await post("/_fabric/inbox", `m ${i}`, { EMAIL, FABRIC_NOTIFY_TO: "owner@example.com" });
    }
    expect(mail).toHaveLength(FABRIC_MAX_EMAILS_DAY - 1);
    expect(mail[0].to).toBe("owner@example.com");
  });

  test("raw addresses are never stored", async () => {
    await post("/_fabric/inbox", "hello");
    await post("/_fabric/pull-requests", "hello");
    const dump = JSON.stringify([
      (await testDb().prepare("SELECT * FROM fabric_messages").all()).results,
      (await testDb().prepare("SELECT * FROM fabric_pull_requests").all()).results,
    ]);
    expect(dump).not.toContain("203.0.113.9");
  });
});

test("the snapshot holds tracked text files only", async () => {
  const dir = await mkdtemp(join(tmpdir(), "fabric-"));
  try {
    const git = (...args: string[]) =>
      spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", ...args], {
        cwd: dir,
      });
    git("init", "-q");
    await writeFile(join(dir, "a.ts"), "code\n");
    await writeFile(join(dir, "b.png"), new Uint8Array([1, 0, 2]));
    git("add", ".");
    git("-c", "commit.gpgsign=false", "commit", "-qm", "x");
    await writeFile(join(dir, ".dev.vars"), "SECRET=1\n");
    const out = join(dir, "out");
    const res = spawnSync(process.execPath, [join(repoRoot, "tools/fabric-build.mjs"), dir, out]);
    expect(res.status, String(res.stderr)).toBe(0);
    const manifest = JSON.parse(await readFile(join(out, "manifest.json"), "utf8"));
    expect(manifest.files).toEqual({ "a.ts": sha("code\n") });
    expect(await readFile(join(out, "src", `${sha("code\n")}.txt`), "utf8")).toBe("code\n");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
