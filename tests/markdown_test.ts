// Markdown pages (markdown.ts, markdown-probes.ts): who gets them, what they contain, and what is recorded
// about the client that fetched one.

import { beforeEach, describe, expect, test } from "vitest";
import { CAPABILITY_MIN_SAMPLES, capabilityMatrix, capabilityMatrixHtml } from "../capabilities.ts";
import { htmlToMarkdown, markdownPath, pageForMarkdownPath, prefersMarkdown } from "../markdown.ts";
import {
  MARKDOWN_SITE_PAGES,
  MARKDOWN_TESTS,
  markdownHomepage,
  markdownOwnerReport,
  markdownReport,
} from "../markdown-probes.ts";
import { handler } from "../server.ts";
import { getTraceStats, listHits } from "../storage.ts";
import { clearDb, connInfo, countTable, req, testDb, testEnv } from "./testenv.ts";

const UA = "Claude-User (claude-code/2.1.354; +https://support.anthropic.com/)";
const IP = "203.0.113.7";
const MARKDOWN = "text/markdown, text/html, */*";

const send = (path: string, headers: Record<string, string> = {}, ip = IP, method = "GET") =>
  handler(
    req(path, { method, headers: { "user-agent": UA, accept: MARKDOWN, ...headers } }),
    testEnv({ THIRD_PARTY_ORIGIN: "https://ua-tracer.example.workers.dev" }),
    connInfo(ip),
  );

async function visit() {
  const res = await send("/");
  const body = await res.text();
  const [, id, secret] = /\/md\/([^/]+)\/([^/]+)\//.exec(body) ?? [];
  return { res, body, id, secret, base: `/md/${id}/${secret}` };
}

const rows = async (id: string) =>
  (
    await testDb()
      .prepare("SELECT * FROM markdown_hits WHERE trace_id = ? ORDER BY kind")
      .bind(id)
      .all<Record<string, unknown>>()
  ).results;

beforeEach(async () => {
  await clearDb();
});

describe("who gets Markdown", () => {
  test.each([
    // Headers seen in production.
    ["text/markdown, text/html, */*", true],
    ["text/markdown", true],
    ["text/markdown, text/html;q=0.9, */*;q=0.8", true],
    ["text/html;q=0.7, text/markdown", true],
    ["text/html, application/xml, text/plain, text/markdown", false],
    ["text/html,application/xml;q=0.9,text/markdown;q=0.7,*/*;q=0.5", false],
    ["text/markdown, */*", true],
    ["text/markdown;q=0.1, */*;q=1", false],
    ["text/markdown;q=0.5, text/*;q=0.4, */*;q=1", true],
    ["text/markdown;q=0", false],
    ["text/markdown;q=abc", false],
    ["*/*", false],
    ["", false],
    [null, false],
  ])("%s", (accept, expected) => {
    expect(prefersMarkdown(accept)).toBe(expected);
  });

  test("page addresses and .md addresses map to each other", () => {
    for (const [page, md] of [
      ["/", "/index.md"],
      ["/about", "/about.md"],
      ["/agent/gptbot", "/agent/gptbot.md"],
      ["/trace/abc", "/trace/abc.md"],
    ]) {
      expect(markdownPath(page)).toBe(md);
      expect(pageForMarkdownPath(md)).toBe(page);
    }
    for (const path of ["/links/token", "/api/stats", "/_fabric", "/r/a/b/alt.md", "/about.md"]) {
      expect(markdownPath(path)).toBeNull();
    }
    expect(pageForMarkdownPath("/r/a/b/alt.md")).toBeNull();
    expect(pageForMarkdownPath("/nope.md")).toBeNull();
  });
});

describe("conversion", () => {
  const md = (html: string) => htmlToMarkdown(`<main>${html}</main>`, "https://x.test/dir/page");

  test("keeps structure and makes links absolute", () => {
    expect(
      md(`<h2>Title</h2><p>One <strong>two </strong><em>three</em> <a href="/a?b=(c)">four</a>.</p>
<ul><li>a<ul><li>b</li></ul></li><li>c</ul><ol><li>x<li>y</ol><pre><code>a &lt; b
  c</code></pre><table><thead><tr><th>H<th>I</tr></thead><tbody><tr><td>1|2</td></tr></tbody></table>`),
    ).toBe(`## Title

One **two** *three* [four](https://x.test/a?b=%28c%29).

- a

  - b
- c

1. x
2. y

\`\`\`
a < b
  c
\`\`\`

| H | I |
| --- | --- |
| 1\\|2 |  |
`);
  });

  test("leaves out scripts, controls and hidden content", () => {
    expect(
      md(
        `<script>if (a < b) "</p>"</script><style>p{}</style><button>Go</button><p hidden>h</p><p aria-hidden="true">i</p><!-- c --><p data-x="a>b">shown</p>`,
      ),
    ).toBe("shown\n");
  });

  test("text a visitor chose stays text", () => {
    expect(md("<p>[x](javascript:1) &lt;img src=y&gt; *b* `c` _d_ a_b</p>")).toBe(
      "\\[x\\](javascript:1) \\<img src=y\\> \\*b\\* \\`c\\` \\_d\\_ a_b\n",
    );
    expect(md("<p># not a heading</p><p>- not a list</p><p>1. nor this</p>")).toBe(
      "\\# not a heading\n\n\\- not a list\n\n1\\. nor this\n",
    );
    expect(md("<p><code>a`` ](b)</code></p>")).toBe("```a`` ](b)```\n");
    expect(md('<p><a href="javascript:alert(1)">x</a></p>')).toBe("x\n");
  });

  test("a hostile user agent cannot add markup to /traces", async () => {
    await send("/", { "user-agent": "Evil](https://evil.test) <b> | `x", accept: "text/html" });
    const body = await (await send("/traces")).text();
    expect(body).toContain("Evil\\](https://evil.test) \\<b\\> \\|");
    expect(body).not.toContain("[Evil](https://evil.test)");
  });
});

describe("pages", () => {
  const PAGES = Object.keys(MARKDOWN_SITE_PAGES).filter((p) => p !== "/llms.txt");

  test.each([...PAGES, "/compare", "/realtime", "/agent/gptbot"])(
    "%s is Markdown by header and by address, and HTML otherwise",
    async (path) => {
      const html = await send(path, { accept: "text/html,*/*;q=0.8" });
      expect(html.headers.get("content-type")).toContain("text/html");
      expect(html.headers.get("vary")).toContain("Accept");
      for (const res of [await send(path), await send(`${path}.md`, { accept: "*/*" })]) {
        expect(res.status).toBe(200);
        expect(res.headers.get("content-type")).toBe("text/markdown; charset=utf-8");
        expect(res.headers.get("vary")).toContain("Accept");
        const body = await res.text();
        expect(body).toMatch(/^# /m);
        // Outside code spans, where pages do name tags.
        expect(body.replace(/`[^`\n]*`/g, "")).not.toMatch(
          /<(div|p|span|a|table|script|style)[ >]/,
        );
      }
    },
  );

  test("HEAD, a missing trace, JSON and HTML probes", async () => {
    const head = await send("/about", {}, IP, "HEAD");
    expect(head.headers.get("content-type")).toContain("text/markdown");
    expect(await head.text()).toBe("");
    const missing = await send("/trace/nope.md");
    expect(missing.status).toBe(404);
    expect(await missing.text()).toContain("Trace not found");
    expect((await send("/api/stats")).headers.get("content-type")).toContain("application/json");
    const home = await (await send("/", { accept: "text/html" })).text();
    const [link] = /\/r\/[^"]+\/html-link\.html/.exec(home) ?? [];
    expect((await send(link ?? "")).headers.get("content-type")).toContain("text/html");
  });

  test("the redirect to the canonical host keeps .md addresses and visit tags", async () => {
    for (const path of ["/about.md", "/about?md_visit=a.b"]) {
      const res = await handler(
        new Request(`https://ua-tracer.example.workers.dev${path}`),
        testEnv(),
        connInfo(IP),
      );
      expect(res.status).toBe(301);
      expect(res.headers.get("location")).toBe(`https://uatracer.com${path}`);
    }
  });

  test("/index.md lists the pages without minting a trace", async () => {
    const res = await send("/index.md");
    expect(res.headers.get("content-type")).toContain("text/markdown");
    expect(await res.text()).toContain("/capabilities)");
    expect(await countTable("traces")).toBe(0);
  });
});

describe("the Markdown homepage", () => {
  test("mints a trace, offers every test that one page can, and no HTML probe", async () => {
    const { res, body, id, base } = await visit();
    expect(res.headers.get("content-type")).toBe("text/markdown; charset=utf-8");
    expect(res.headers.get("vary")).toContain("Accept");
    expect(res.headers.get("set-cookie")).toContain(`ua-tracer-trace=${id}`);
    for (const asset of Object.keys(MARKDOWN_TESTS)) {
      const laterPage = asset === "page-2.md" || asset === "page-3.md";
      expect(body.split(`${base}/${asset}`).length - 1, asset).toBe(laterPage ? 0 : 1);
    }
    expect(body).not.toContain("/r/");
    expect((await listHits(testDb(), id)).map((h) => h.kind)).toEqual(["homepage"]);
    expect((await rows(id)).map((r) => r.kind)).toEqual(["served"]);
    expect(await countTable("third_party_hits")).toBe(0);
  });

  test("records each test once, apart from the public hits", async () => {
    const { id, base } = await visit();
    for (const [asset, { group }] of Object.entries(MARKDOWN_TESTS)) {
      const res = await send(`${base}/${asset}`);
      expect(res.status, asset).toBe(200);
      expect(res.headers.get("content-type")).toContain(
        group === "image" ? "image/png" : "text/markdown",
      );
      expect(res.headers.get("x-robots-tag")).toBe("noindex");
      await send(`${base}/${asset}`);
    }
    expect((await rows(id)).length).toBe(Object.keys(MARKDOWN_TESTS).length + 1);
    expect(await getTraceStats(testDb(), id)).toMatchObject({ assetCount: 0, kinds: [] });
  });

  test("the further pages link to each other in order", async () => {
    const { base } = await visit();
    expect(await (await send(`${base}/page-1.md`)).text()).toContain(`${base}/page-2.md`);
    expect(await (await send(`${base}/page-2.md`)).text()).toContain(`${base}/page-3.md`);
    expect(await (await send(`${base}/page-3.md`)).text()).not.toContain("/md/");
  });

  test("notes how the follow-up differs from the visit, without its address", async () => {
    const { id, base } = await visit();
    await send(
      `${base}/inline.md`,
      { "user-agent": "Mozilla/5.0", accept: "text/html", referer: "https://chat.example/" },
      "198.51.100.9",
    );
    const row = (await rows(id)).find((r) => r.kind === "inline");
    expect(row).toMatchObject({ same_ip: 0, same_ua: 0, sent_referrer: 1, wants_markdown: 0 });
    expect(JSON.stringify(row)).not.toContain("198.51.100.9");
  });

  test("HEAD, wrong secrets and unknown tests record nothing", async () => {
    const { id, secret, base } = await visit();
    expect((await send(`${base}/inline.md`, {}, IP, "HEAD")).status).toBe(200);
    for (const path of [`/md/${id}/wrong/inline.md`, `/md/nope/${secret}/inline.md`, `${base}/x`]) {
      expect((await send(path)).status).toBe(404);
    }
    expect((await send(`${base}/inline.md`, {}, IP, "POST")).status).toBe(405);
    expect((await rows(id)).length).toBe(1);
  });

  test("a tagged link to a real page counts towards the visit and serves the plain page", async () => {
    const { body, id } = await visit();
    const [tagged] = /\/about\?md_visit=[^)]+/.exec(body) ?? [];
    const page = await (await send(tagged ?? "")).text();
    expect(page).toBe(await (await send("/about")).text());
    expect((await rows(id)).map((r) => r.kind)).toEqual(["page:/about", "served"]);
    for (const path of [
      `/about?md_visit=${id}.wrong`,
      "/about?md_visit=x",
      (tagged ?? "").replace("/about", "/compare"),
    ]) {
      expect((await send(path)).status).toBe(200);
    }
    expect((await rows(id)).length).toBe(2);
  });
});

describe("results", () => {
  test("the trace page and API show what followed a Markdown visit", async () => {
    const { id, secret, base } = await visit();
    await send(`${base}/reference.md`);
    const html = await (await send(`/trace/${id}`, { accept: "text/html" })).text();
    expect(html).toContain("After the Markdown page");
    expect(html).toContain('<th scope="row">Reference link</th>');
    expect(html).toContain("HTML &lt;a&gt;");
    const api = await (await send(`/api/trace/${id}`)).text();
    expect(JSON.parse(api).markdown).toMatchObject([{ kind: "reference", sameIp: true }]);
    expect(api).not.toContain(secret);

    await send("/", { accept: "text/html" });
    const other = await testDb()
      .prepare("SELECT id FROM traces WHERE id != ?")
      .bind(id)
      .first<{ id: string }>();
    const plain = await (await send(`/trace/${other?.id}`, { accept: "text/html" })).text();
    expect(plain).not.toContain("After the Markdown page");
  });

  test("the owner's report counts visits per agent", async () => {
    const first = await visit();
    await send(`${first.base}/inline.md`);
    await send(`${first.base}/image.png`, {}, "198.51.100.9");
    await send(`/about?md_visit=${first.id}.${first.secret}`);
    await visit();
    const report = await markdownReport(testDb(), 7);
    expect(report).toMatchObject({ visits: 2, truncated: false });
    expect(report.agents).toHaveLength(1);
    expect(report.agents[0]).toMatchObject({
      visits: 2,
      followedAny: 1,
      sitePages: 1,
      otherAddress: 1,
      otherAgent: 0,
      kinds: { inline: 1, image: 1, "page:/about": 1 },
    });
    const url = "https://uatracer.com/_fabric/admin/markdown";
    const page = await markdownOwnerReport(new Request(url), testDb(), Date.now());
    expect(await page.text()).toContain("2 visits got the Markdown homepage");
    const later = await markdownReport(testDb(), 1, Date.now() + 2 * 86_400_000);
    expect(later.visits).toBe(0);
  });

  test("Markdown visits do not lower a bot's HTML feature rates", async () => {
    for (let i = 0; i < CAPABILITY_MIN_SAMPLES; i++) {
      await send("/", { accept: "text/html" });
      await visit();
    }
    await testDb()
      .prepare(
        `UPDATE traces SET ua = 'GPTBot/1.2', bot_name = 'GPTBot', verified_status = 'verified',
           kinds_json = CASE WHEN headers_json LIKE '%text/markdown%' THEN '[]' ELSE '["css","harness"]' END`,
      )
      .run();
    const matrix = await capabilityMatrix(testDb(), {
      add: [{ kind: "ua", query: "GPTBot", label: "Added", token: "GPTBot" }],
    });
    const cells = (key: string) =>
      Object.values(matrix.features.find((f) => f.key === key)?.cells ?? {});
    const cell = (key: string) => cells(key)[0];
    expect(cells("css")).toHaveLength(2);
    for (const c of [...cells("css"), ...cells("harness")]) {
      expect(c).toMatchObject({ pct: 100, samples: CAPABILITY_MIN_SAMPLES });
    }
    expect(capabilityMatrixHtml(matrix)).toContain("3 of 3 traces (100%)");
    expect(cell("css")).toMatchObject({ count: CAPABILITY_MIN_SAMPLES, pct: 100 });
    expect(cell("accept-markdown")).toMatchObject({ count: CAPABILITY_MIN_SAMPLES, pct: 50 });
  });

  test("the owner's report reads its period through an index", async () => {
    await visit();
    const { results } = await testDb()
      .prepare(
        "EXPLAIN QUERY PLAN SELECT trace_id FROM markdown_hits WHERE kind = 'served' AND ts >= 0 ORDER BY ts DESC LIMIT 5",
      )
      .all<{ detail: string }>();
    const plan = results.map((r) => r.detail).join("\n");
    expect(plan).toContain("idx_markdown_hits_kind_ts");
    expect(plan).not.toContain("TEMP B-TREE");
  });

  test("the homepage text has no address but its own", () => {
    const body = markdownHomepage("https://x.test", "id", "secret");
    for (const [url] of body.matchAll(/https?:\/\/[^\s)>"`]+/g))
      expect(url).toMatch(/^https:\/\/x\.test/);
  });
});
