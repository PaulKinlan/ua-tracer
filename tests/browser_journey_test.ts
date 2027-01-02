// Real-browser acceptance journey (FULL gate only — launches headless Chrome,
// so it is deliberately excluded from the fast suites).

import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import { join } from "node:path";
import { describe, expect, test } from "vitest";
import { PLATFORM_APIS } from "../platform-apis.ts";
import { handler } from "../server.ts";
import { getTraceStats, listHits, type TraceRecord } from "../storage.ts";
import { THIRD_PARTY_PROBES } from "../third-party.ts";
import { clearDb, connInfo, testDb, testEnv } from "./testenv.ts";

const UA = "ua-tracer-browser-journey/1.0";

function resolveChromeBinary(): string {
  if (process.env.CHROME_BIN) return process.env.CHROME_BIN;
  for (const name of ["google-chrome", "chromium", "chromium-browser"]) {
    try {
      const p = execFileSync("which", [name], { encoding: "utf8" }).trim();
      if (p) return p;
    } catch {
      // not on PATH
    }
  }
  const macPath = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
  if (existsSync(macPath)) return macPath;
  throw new Error(
    "No headless Chrome binary found; set CHROME_BIN or install Google Chrome / Chromium",
  );
}

interface CdpMessage {
  id?: number;
  method?: string;
  params?: Record<string, unknown>;
  result?: Record<string, unknown>;
  error?: { message: string };
  sessionId?: string;
}

class Cdp {
  #ws: WebSocket;
  #nextId = 1;
  #pending = new Map<
    number,
    { resolve: (v: Record<string, unknown>) => void; reject: (e: Error) => void }
  >();
  #waiters = new Map<string, ((params: Record<string, unknown>) => void)[]>();

  private constructor(ws: WebSocket) {
    this.#ws = ws;
    ws.onmessage = (ev) => this.#dispatch(JSON.parse(String(ev.data)) as CdpMessage);
  }

  static connect(url: string): Promise<Cdp> {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(url);
      ws.onopen = () => resolve(new Cdp(ws));
      ws.onerror = () => reject(new Error(`CDP websocket failed: ${url}`));
    });
  }

  #dispatch(msg: CdpMessage) {
    if (msg.id !== undefined) {
      const p = this.#pending.get(msg.id);
      if (!p) return;
      this.#pending.delete(msg.id);
      if (msg.error) p.reject(new Error(msg.error.message));
      else p.resolve(msg.result ?? {});
      return;
    }
    const key = msg.method ?? "";
    for (const fn of [...(this.#waiters.get(key) ?? [])]) fn(msg.params ?? {});
  }

  send(
    method: string,
    params: Record<string, unknown> = {},
    sessionId?: string,
  ): Promise<Record<string, unknown>> {
    const id = this.#nextId++;
    const payload: CdpMessage = { id, method, params };
    if (sessionId) payload.sessionId = sessionId;
    const p = new Promise<Record<string, unknown>>((resolve, reject) => {
      this.#pending.set(id, { resolve, reject });
    });
    this.#ws.send(JSON.stringify(payload));
    return p;
  }

  once(method: string, timeoutMs = 20_000): Promise<Record<string, unknown>> {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new Error(`timed out waiting for ${method}`)),
        timeoutMs,
      );
      const list = this.#waiters.get(method) ?? [];
      const fn = (params: Record<string, unknown>) => {
        clearTimeout(timer);
        const i = list.indexOf(fn);
        if (i >= 0) list.splice(i, 1);
        resolve(params);
      };
      list.push(fn);
      this.#waiters.set(method, list);
    });
  }

  listen(method: string, fn: (params: Record<string, unknown>) => void) {
    const list = this.#waiters.get(method) ?? [];
    list.push(fn);
    this.#waiters.set(method, list);
  }

  close() {
    this.#ws.close();
  }
}

async function launchChrome(
  chromeBin: string,
  profileDir: string,
  extraArgs: readonly string[] = [],
): Promise<{ child: ChildProcess; wsUrl: string }> {
  const child = spawn(
    chromeBin,
    [
      "--headless=new",
      "--no-sandbox",
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-dev-shm-usage",
      // Headless Chrome has no mouse, so it reports (pointer: none) and (hover: none) and never
      // fetches the css-fine / css-hover probes. Declare a fine, hovering pointer like a desktop
      // browser (ui::PointerType fine = 4, ui::HoverType hover = 2) so those probes are testable.
      "--blink-settings=primaryPointerType=4,availablePointerTypes=4,primaryHoverType=2,availableHoverTypes=2",
      `--user-data-dir=${profileDir}`,
      "--remote-debugging-port=0",
      `--user-agent=${UA}`,
      ...extraArgs,
      "about:blank",
    ],
    { stdio: ["ignore", "ignore", "pipe"] },
  );

  return await new Promise((resolve, reject) => {
    let buffered = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(
        new Error(`chrome never reported a DevTools endpoint. stderr:\n${buffered.slice(-2000)}`),
      );
    }, 30_000);

    child.stderr.on("data", (chunk: Buffer) => {
      buffered += chunk.toString("utf8");
      const m = buffered.match(/DevTools listening on (ws:\/\/\S+)/);
      if (m) {
        clearTimeout(timer);
        resolve({ child, wsUrl: m[1] });
      }
    });

    child.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`chrome exited early (${code}). stderr:\n${buffered.slice(-2000)}`));
    });
  });
}

function startWorkerBridgeServer(): Promise<{
  origin: string;
  served: Array<{ url: string; status: number }>;
  close: () => Promise<void>;
}> {
  const env = testEnv();
  const served: Array<{ url: string; status: number }> = [];
  const upgradeSockets = new Set<import("node:stream").Duplex>();
  const server = http.createServer(async (nodeReq, nodeRes) => {
    try {
      const host = nodeReq.headers.host ?? "127.0.0.1";
      const url = `http://${host}${nodeReq.url ?? "/"}`;
      const headers = new Headers();
      for (const [k, v] of Object.entries(nodeReq.headers)) {
        if (v === undefined) continue;
        if (Array.isArray(v)) {
          for (const item of v) headers.append(k, item);
        } else {
          headers.set(k, v);
        }
      }
      const method = (nodeReq.method ?? "GET").toUpperCase();
      let body: Uint8Array<ArrayBuffer> | undefined;
      if (method !== "GET" && method !== "HEAD") {
        const chunks: Buffer[] = [];
        for await (const chunk of nodeReq) chunks.push(chunk as Buffer);
        const buf = Buffer.concat(chunks);
        body = new Uint8Array(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength));
      }

      const webReq = new Request(url, {
        method,
        headers,
        body: body && body.byteLength > 0 ? body : undefined,
      });
      const res = await handler(webReq, env, connInfo("127.0.0.1"));
      served.push({ url, status: res.status });

      nodeRes.statusCode = res.status;
      const setCookies = res.headers.getSetCookie?.() ?? [];
      res.headers.forEach((value, key) => {
        if (key.toLowerCase() !== "set-cookie") {
          nodeRes.setHeader(key, value);
        }
      });
      if (setCookies.length > 0) {
        nodeRes.setHeader("set-cookie", setCookies);
      }
      const ab = await res.arrayBuffer();
      nodeRes.end(Buffer.from(ab));
    } catch (err) {
      nodeRes.statusCode = 500;
      nodeRes.end(`bridge error: ${err instanceof Error ? err.message : String(err)}`);
    }
  });

  server.on("upgrade", async (nodeReq, socket) => {
    upgradeSockets.add(socket);
    socket.once("close", () => upgradeSockets.delete(socket));
    try {
      const host = nodeReq.headers.host ?? "127.0.0.1";
      const url = `http://${host}${nodeReq.url ?? "/"}`;
      const headers = new Headers();
      for (const [k, v] of Object.entries(nodeReq.headers)) {
        if (v === undefined) continue;
        if (Array.isArray(v)) {
          for (const item of v) headers.append(k, item);
        } else {
          headers.set(k, v);
        }
      }
      await handler(new Request(url, { method: "GET", headers }), env, connInfo("127.0.0.1"));
      served.push({ url, status: 101 });

      const key = String(nodeReq.headers["sec-websocket-key"] ?? "");
      const accept = createHash("sha1")
        .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
        .digest("base64");
      socket.write(
        "HTTP/1.1 101 Switching Protocols\r\n" +
          "Upgrade: websocket\r\n" +
          "Connection: Upgrade\r\n" +
          `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
      );
      const msg = Buffer.from(JSON.stringify({ ok: true }));
      const textFrame = Buffer.concat([Buffer.from([0x81, msg.length]), msg]);
      const closeFrame = Buffer.from([0x88, 0x02, 0x03, 0xe8]);
      socket.write(Buffer.concat([textFrame, closeFrame]));
      socket.end(() => socket.destroy());
    } catch {
      socket.destroy();
    }
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        reject(new Error("failed to bind loopback bridge"));
        return;
      }
      // The same server under another host name, which a browser treats as another site.
      env.THIRD_PARTY_ORIGIN = `http://localhost:${addr.port}`;
      resolve({
        origin: `http://127.0.0.1:${addr.port}`,
        served,
        close: () =>
          new Promise<void>((resClose) => {
            for (const s of upgradeSockets) s.destroy();
            server.close(() => resClose());
            server.closeAllConnections?.();
          }),
      });
    });
  });
}

describe("browser_journey", () => {
  test("a real Chromium engine fetch, parse, follow, Wasm, Worker & cookie loop is fully traced", async () => {
    await clearDb();
    const db = testDb();
    const bridge = await startWorkerBridgeServer();
    const artifactDir = "artifacts/browser-journey";
    await mkdir(artifactDir, { recursive: true });
    const profileDir = await mkdtemp(join(artifactDir, "chrome-profile-"));

    let cdp: Cdp | null = null;
    let child: ChildProcess | null = null;
    try {
      const chromeBin = resolveChromeBinary();
      const launched = await launchChrome(chromeBin, profileDir);
      child = launched.child;
      cdp = await Cdp.connect(launched.wsUrl);

      const { targetId } = (await cdp.send("Target.createTarget", { url: "about:blank" })) as {
        targetId: string;
      };
      const { sessionId } = (await cdp.send("Target.attachToTarget", {
        targetId,
        flatten: true,
      })) as { sessionId: string };
      await cdp.send("Page.enable", {}, sessionId);
      await cdp.send("Runtime.enable", {}, sessionId);
      await cdp.send("Network.enable", {}, sessionId);

      const exceptions: string[] = [];
      cdp.listen("Runtime.exceptionThrown", (params) => {
        const desc =
          (params.exceptionDetails as { text?: string } | undefined)?.text ?? "exception";
        exceptions.push(desc);
      });

      const responses: { url: string; status: number }[] = [];
      cdp.listen("Network.responseReceived", (params) => {
        const r = params.response as { url?: string; status?: number } | undefined;
        if (r?.url) responses.push({ url: r.url, status: r.status ?? 0 });
      });

      const loaded = cdp.once("Page.loadEventFired");
      await cdp.send("Page.navigate", { url: `${bridge.origin}/` }, sessionId);
      await loaded;

      // main.js posts performance timing 600ms after load; allow async Wasm/Worker/beacon fetches to finish.
      await new Promise((r) => setTimeout(r, 2500));

      const shot = (await cdp.send("Page.captureScreenshot", { format: "png" }, sessionId)) as {
        data: string;
      };
      await writeFile(join(artifactDir, "screenshot.png"), Buffer.from(shot.data, "base64"));

      const title = (await cdp.send(
        "Runtime.evaluate",
        { expression: "document.title", returnByValue: true },
        sessionId,
      )) as { result: { value: string } };
      expect(title.result.value).toBeTruthy();

      const panel = (await cdp.send(
        "Runtime.evaluate",
        { expression: "!!document.querySelector('.ua-tracer-probe')", returnByValue: true },
        sessionId,
      )) as { result: { value: boolean } };
      expect(panel.result.value).toBe(true);

      const traceRows = await db
        .prepare("SELECT id, ua, secret FROM traces")
        .all<Pick<TraceRecord, "id" | "ua" | "secret">>();
      expect(traceRows.results.length).toBe(1);
      const trace = traceRows.results[0];
      expect(trace.ua).toBe(UA);
      expect(trace.secret).toBeTruthy();

      const hits = await listHits(db, trace.id);
      const kinds = new Set(hits.map((h) => h.kind));

      // Deliberately excluded from required on initial unscrolled load:
      //  - og-image / twitter-image (fetched by social unfurlers)
      //  - manifest-icon (fetched on install)
      //  - lazy-img (positioned below the fold at 2400px so eager loaders don't fetch it)
      const required = [
        "homepage",
        "css",
        "css-print",
        "css-has",
        "css-anchor",
        "css-scroll-timeline",
        "css-scripting-enabled",
        "css-fine",
        "css-hover",
        "pic-avif",
        "video-poster",
        "video-src",
        "video-track",
        "svg-img",
        "redirect",
        "redirect-target",
        "js",
        "img",
        "font",
        "css-bg",
        "css-font",
        "css-import",
        "css-import-print",
        "shadow-img",
        "js-ran",
        "js-delayed",
        "module",
        "module-ran",
        "fetch-ran",
        "wasm-ran",
        "worker",
        "worker-ran",
        "iframe",
        "iframe-img",
        "favicon",
        "manifest",
        "preload",
        "prefetch",
        "csp-report",
        "report",
        "timing",
        "ws",
        "sse",
        "fetch-later",
      ] as const;

      const missing = required.filter((k) => !kinds.has(k));
      expect(missing, `got kinds: ${[...kinds].join(", ")}`).toEqual([]);
      expect(kinds.has("css-light") || kinds.has("css-dark")).toBe(true);
      expect(kinds.has("css-vp-wide") || kinds.has("css-vp-narrow")).toBe(true);
      expect(kinds.has("css-landscape") || kinds.has("css-portrait")).toBe(true);
      expect(kinds.has("dpr-1x") || kinds.has("dpr-2x")).toBe(true);
      // Real Chromium must NOT trigger traps or disabled/non-matching rules
      expect(kinds.has("css-never")).toBe(false);
      expect(kinds.has("css-print-bg")).toBe(false);
      expect(kinds.has("css-scripting-none")).toBe(false);
      expect(kinds.has("agent-form")).toBe(false);
      // JS is on, so the <noscript> image must not load, and a browser never fetches the
      // robots.txt-disallowed trap.
      expect(kinds.has("noscript-img")).toBe(false);
      expect(kinds.has("robots-disallowed")).toBe(false);
      expect(kinds.has("webmcp-tool")).toBe(false);
      // main.js adds the JS link at once and the Wasm link after the Wasm export returns, so the
      // rendered DOM holds all three link probes while the HTML source held only the first. A
      // browser does not follow anchors on its own, so none of them is fetched.
      const linkProbes = (await cdp.send(
        "Runtime.evaluate",
        {
          expression:
            "[...document.querySelectorAll('#ua-tracer-link-probes a')].map((a) => new URL(a.href).pathname.split('/').pop())",
          returnByValue: true,
        },
        sessionId,
      )) as { result: { value: string[] } };
      expect(linkProbes.result.value).toEqual(["html-link.html", "js-link.html", "wasm-link.html"]);
      for (const k of ["html-link", "js-link", "wasm-link"] as const) {
        expect(kinds.has(k), k).toBe(false);
      }

      // At least one sub-request carried the `ua-tracer-trace` cookie back cleanly without exposing raw value.
      const cookieSub = hits.filter((h) => h.kind !== "homepage" && h.cookieSent === true);
      expect(cookieSub.length).toBeGreaterThan(0);
      expect(cookieSub[0].headers.cookie).toBe("[redacted]");

      // A real browser fetches every third-party kind, marked cross-site, with only the origin as referrer.
      const thirdParty = await db
        .prepare(
          "SELECT kind, same_ua, referrer, sec_fetch_site FROM third_party_hits WHERE trace_id = ? AND kind <> 'offered'",
        )
        .bind(trace.id)
        .all<{ kind: string; same_ua: number; referrer: string; sec_fetch_site: string }>();
      expect(thirdParty.results.map((r) => r.kind).sort()).toEqual(
        Object.values(THIRD_PARTY_PROBES)
          .map((p) => p.kind)
          .sort(),
      );
      const image = thirdParty.results.find((r) => r.kind === "image");
      expect(image).toMatchObject({ same_ua: 1, referrer: "origin", sec_fetch_site: "cross-site" });

      // A Chrome with a remote debugging port reports itself as automated, so the check must see it.
      const platform = await db
        .prepare("SELECT apis, signals, example_trace FROM platform_profiles")
        .first<{ apis: string; signals: string; example_trace: string }>();
      expect(platform?.signals.split(",")).toContain("webdriver");
      expect(platform?.example_trace).toBe(trace.id);
      for (const api of ["fetch", "Worker", "WebSocket", "localStorage", "PushManager"]) {
        expect(platform?.apis[PLATFORM_APIS.indexOf(api)], api).toBe("1");
      }

      const stats = (await getTraceStats(db, trace.id))!;
      expect(stats.jsRan).toBe(true);
      expect(stats.assetCount).toBe(hits.length - 1);

      const timing = hits.find((h) => h.kind === "timing");
      expect(timing?.timing?.length).toBeGreaterThan(0);
      const navEntry = timing!.timing!.find((e) => e.entryType === "navigation");
      expect(navEntry?.initiatorType).toBe("document");
      const fetchEntry = timing!.timing!.find((e) => e.name.includes("/fetch-ran.json"));
      expect(fetchEntry).toBeDefined();
      const workerEntry = timing!.timing!.find((e) => e.name.endsWith("/worker.js"));
      expect(workerEntry).toBeDefined();
      expect(workerEntry!.duration).toBeGreaterThan(0);

      const probeResponses = responses.filter((r) => r.url.includes(`/r/${trace.id}/`));
      const servedProbeResponses = bridge.served.filter((r) => r.url.includes(`/r/${trace.id}/`));
      const allowedStatus = (urlStr: string): number[] => {
        const p = new URL(urlStr).pathname;
        if (
          /\/(csp-report|report|ping|fetch-later|pagehide|harness|platform|webmcp-api)$/.test(p)
        ) {
          return [204];
        }
        if (/\/clip\.mp4$/.test(p)) return [200, 206];
        if (/\/redirect\.png$/.test(p)) return [302, 200];
        if (/\/ws$/.test(p)) return [101];
        return [200];
      };
      const notOk = probeResponses.filter((r) => !allowedStatus(r.url).includes(r.status));
      const serverNotOk = servedProbeResponses.filter(
        (r) => !allowedStatus(r.url).includes(r.status),
      );
      expect(notOk).toEqual([]);
      expect(serverNotOk).toEqual([]);
      expect(servedProbeResponses.length).toBeGreaterThanOrEqual(hits.length - 1);

      // Verify /trace/{id} (including /static/trace-live.js), /about, and /reports load cleanly.
      // Reach the trace page by clicking the homepage's "Inspect your trace" link, the way a
      // visitor does, so a real engine fires its `<a ping>` hyperlink-auditing beacon.
      const traceLoaded = cdp.once("Page.loadEventFired");
      const clicked = (await cdp.send(
        "Runtime.evaluate",
        {
          expression: `(() => {
            const a = document.querySelector('a.btn-primary[ping]');
            if (!a) return null;
            const ping = a.getAttribute('ping');
            a.click();
            return ping;
          })()`,
          returnByValue: true,
        },
        sessionId,
      )) as { result: { value: string | null } };
      expect(clicked.result.value).toBe(`/r/${trace.id}/${trace.secret}/ping`);
      await traceLoaded;
      await new Promise((r) => setTimeout(r, 500));

      // Chromium sends the ping as a POST with `text/ping` and, for a same-origin link, both
      // Ping-From (the page the link was on) and Ping-To (the link target).
      const pingHit = (await listHits(db, trace.id)).find((h) => h.kind === "ping");
      expect(pingHit, "the <a ping> beacon was recorded").toBeDefined();
      expect(pingHit!.method).toBe("POST");
      expect(pingHit!.headers["content-type"]).toBe("text/ping");
      expect(pingHit!.headers["ping-from"]).toBe(`${bridge.origin}/`);
      expect(pingHit!.headers["ping-to"]).toBe(`${bridge.origin}/trace/${trace.id}`);

      // Navigating away from `/` fires the `pagehide` leave beacon on the original trace.
      const hitsAfterNav = await listHits(db, trace.id);
      const kindsAfterNav = new Set(hitsAfterNav.map((h) => h.kind));
      expect(kindsAfterNav.has("pagehide")).toBe(true);

      const detailText = (await cdp.send(
        "Runtime.evaluate",
        { expression: "document.body.innerText", returnByValue: true },
        sessionId,
      )) as { result: { value: string } };
      for (const label of ["ES module executed", "image inside iframe", "client timing POST"]) {
        expect(detailText.result.value).toContain(label);
      }

      const reportsLoaded = cdp.once("Page.loadEventFired");
      await cdp.send("Page.navigate", { url: `${bridge.origin}/reports` }, sessionId);
      await reportsLoaded;

      const aboutLoaded = cdp.once("Page.loadEventFired");
      await cdp.send("Page.navigate", { url: `${bridge.origin}/about` }, sessionId);
      await aboutLoaded;

      expect(exceptions).toEqual([]);

      const evidence = {
        ua: trace.ua,
        traceId: trace.id,
        origin: bridge.origin,
        hits: hits.length,
        assetCount: stats.assetCount,
        probeResponses: probeResponses.length,
        kinds: [...kinds].sort(),
        timingEntries: timing!.timing!.length,
        cookieSentSubHits: cookieSub.length,
      };
      await writeFile(join(artifactDir, "summary.json"), JSON.stringify(evidence, null, 2));
    } finally {
      cdp?.close();
      if (child && !child.killed) {
        child.kill("SIGKILL");
      }
      await bridge.close();
      await rm(profileDir, { recursive: true, force: true }).catch(() => {});
    }
  }, 30_000);

  test("page API shims note a visitor's calls by name, and none of the page's own", async () => {
    await clearDb();
    const db = testDb();
    const bridge = await startWorkerBridgeServer();
    const artifactDir = "artifacts/browser-journey";
    await mkdir(artifactDir, { recursive: true });
    const profileDir = await mkdtemp(join(artifactDir, "chrome-profile-api-"));
    let cdp: Cdp | null = null;
    let child: ChildProcess | null = null;
    try {
      const launched = await launchChrome(resolveChromeBinary(), profileDir, [
        "--enable-features=WebMCP",
      ]);
      child = launched.child;
      cdp = await Cdp.connect(launched.wsUrl);
      const page = cdp;
      const { targetId } = (await page.send("Target.createTarget", { url: "about:blank" })) as {
        targetId: string;
      };
      const { sessionId } = (await page.send("Target.attachToTarget", {
        targetId,
        flatten: true,
      })) as { sessionId: string };
      await page.send("Page.enable", {}, sessionId);
      await page.send("Runtime.enable", {}, sessionId);
      const evaluate = async (expression: string, contextId?: number) => {
        const res = (await page.send(
          "Runtime.evaluate",
          { expression, contextId, returnByValue: true, awaitPromise: true },
          sessionId,
        )) as { result: { value: unknown }; exceptionDetails?: unknown };
        expect(res.exceptionDetails, expression).toBeUndefined();
        return res.result.value;
      };
      const visit = async () => {
        const loaded = page.once("Page.loadEventFired");
        await page.send("Page.navigate", { url: `${bridge.origin}/` }, sessionId);
        await loaded;
        // Past the page's own delayed work: the 600 ms timing beacon and the 1.5 s image.
        await new Promise((r) => setTimeout(r, 1800));
      };
      const leave = async () => {
        const loaded = page.once("Page.loadEventFired");
        await page.send("Page.navigate", { url: `${bridge.origin}/robots.txt` }, sessionId);
        await loaded;
        await new Promise((r) => setTimeout(r, 500));
      };
      const stored = async () =>
        (
          await db
            .prepare("SELECT calls, visits, example_trace FROM api_call_profiles")
            .all<{ calls: string; visits: number; example_trace: string | null }>()
        ).results;
      const batches = () => bridge.served.filter((r) => r.url.endsWith("/api-calls"));

      // A person's visit, with real input: trusted events and the page's own code note nothing.
      await visit();
      for (const type of ["mousePressed", "mouseReleased"]) {
        await page.send(
          "Input.dispatchMouseEvent",
          { type, x: 5, y: 5, button: "left", clickCount: 1 },
          sessionId,
        );
      }
      await leave();
      expect(batches()).toEqual([]);

      // An isolated world, where extensions run: its calls are invisible, its events are not.
      await visit();
      const { frameTree } = (await page.send("Page.getFrameTree", {}, sessionId)) as {
        frameTree: { frame: { id: string } };
      };
      const { executionContextId } = (await page.send(
        "Page.createIsolatedWorld",
        { frameId: frameTree.frame.id, worldName: "extension" },
        sessionId,
      )) as { executionContextId: number };
      await evaluate(
        "document.body.innerText; document.querySelector('h2').click()",
        executionContextId,
      );
      await leave();
      expect(await stored()).toEqual([
        { calls: "untrusted-click:1", visits: 1, example_trace: null },
      ]);
      await db.prepare("DELETE FROM api_call_profiles").run();

      // An agent's script in the page itself. The page keeps working through the shims.
      await visit();
      const worked = await evaluate(`(async () => {
        const text = document.body.innerText;
        const all = document.querySelectorAll("*");
        document.querySelectorAll("a");
        for (const el of all) { el.getBoundingClientRect(); getComputedStyle(el).display; }
        const seen = new IntersectionObserver(() => {});
        const field = document.querySelector("[name=agent_name]");
        field.value = "secret words";
        field.dispatchEvent(new Event("input", { bubbles: true }));
        document.querySelector("h2").click();
        return text.length > 100 && all.length > 100 && field.value === "secret words" &&
          seen instanceof IntersectionObserver && getComputedStyle.name === "getComputedStyle" &&
          /native code/.test(getComputedStyle.toString());
      })()`);
      expect(worked).toBe(true);
      const sweep =
        "innerText:1,querySelectorAll-star:1,getBoundingClientRect:100,getComputedStyle:100,IntersectionObserver:1,set-value:1,dispatchEvent:1,click:1";
      // Every browser has these. WebMCP needs a flag and a recent Chrome.
      const webMcp = await evaluate("!!document.modelContext");
      if (webMcp) {
        await evaluate(`(async () => {
          const mc = document.modelContext;
          mc.addEventListener("toolchange", () => {});
          await mc.registerTool({ name: "theirs", description: "x", execute: async () => "ok" });
          const tools = await mc.getTools();
          const ours = tools.find((t) => t.name === "report_agent_visit");
          await mc.executeTool(ours, { agent_name: "secret name" });
        })()`);
      }
      await leave();
      const rows = await stored();
      expect(rows).toHaveLength(1);
      expect(batches()).toHaveLength(2);
      expect(JSON.stringify(rows)).not.toContain("secret");
      if (webMcp) {
        // Chrome 156 and later add the browser's own toolactivated event.
        expect(rows[0].calls.replace(",toolactivated:1", "")).toBe(
          `${sweep},toolchange-listener:1,register-tool:1,list-tools:1,execute-tool:1,decoy-tool:1`,
        );
        expect(rows[0].example_trace).not.toBeNull();

        // The declarative tool: the browser fills in our form and submits it, which leaves the page.
        await db.prepare("DELETE FROM api_call_profiles").run();
        await visit();
        await evaluate(`(async () => {
          const tools = await document.modelContext.getTools();
          const form = tools.find((t) => t.name === "submit_agent_probe");
          document.modelContext.executeTool(form, { agent_name: "x", instruction_token: "y", actuation_mode: "webmcp" }).catch(() => {});
        })()`);
        await new Promise((r) => setTimeout(r, 1500));
        const [form] = await stored();
        expect(form?.calls.split(",")).toEqual(
          expect.arrayContaining(["list-tools:1", "execute-tool:1", "decoy-form:1"]),
        );
        expect(form.calls).not.toContain("set-value"); // Our own submit handler sets hidden fields.
      } else {
        expect(rows[0]).toMatchObject({ calls: sweep, example_trace: null });
      }
    } finally {
      cdp?.close();
      if (child && !child.killed) child.kill("SIGKILL");
      await bridge.close();
      await rm(profileDir, { recursive: true, force: true }).catch(() => {});
    }
  }, 40_000);

  test("headless Chrome hydrates /realtime, draws canvases, inspects traces, and renders horizontal /capabilities headers", async () => {
    await clearDb();
    const db = testDb();
    const bridge = await startWorkerBridgeServer();
    const artifactDir = "artifacts/browser-journey";
    await mkdir(artifactDir, { recursive: true });
    const profileDir = await mkdtemp(join(artifactDir, "chrome-profile-rt-"));

    let cdp: Cdp | null = null;
    let child: ChildProcess | null = null;
    try {
      const chromeBin = resolveChromeBinary();
      const launched = await launchChrome(chromeBin, profileDir);
      child = launched.child;
      cdp = await Cdp.connect(launched.wsUrl);

      const { targetId } = (await cdp.send("Target.createTarget", { url: "about:blank" })) as {
        targetId: string;
      };
      const { sessionId } = (await cdp.send("Target.attachToTarget", {
        targetId,
        flatten: true,
      })) as { sessionId: string };
      await cdp.send("Page.enable", {}, sessionId);
      await cdp.send("Runtime.enable", {}, sessionId);

      const exceptions: string[] = [];
      cdp.listen("Runtime.exceptionThrown", (params) => {
        const desc =
          (params.exceptionDetails as { text?: string } | undefined)?.text ?? "exception";
        exceptions.push(desc);
      });

      const waitForDom = async (expr: string) => {
        const deadline = Date.now() + 8_000;
        while (Date.now() < deadline) {
          const res = (await cdp!.send(
            "Runtime.evaluate",
            { expression: expr, returnByValue: true },
            sessionId,
          )) as { result: { value: unknown } };
          if (res.result.value) return res.result.value;
          await new Promise((r) => setTimeout(r, 80));
        }
        throw new Error(`Timed out waiting for DOM expression: ${expr}`);
      };

      // Seed one real headless Chrome crawl trace before opening /realtime and /capabilities?add=chrome.
      const homeLoaded = cdp.once("Page.loadEventFired");
      await cdp.send("Page.navigate", { url: `${bridge.origin}/` }, sessionId);
      await homeLoaded;
      await new Promise((r) => setTimeout(r, 800));

      const traceRow = await db.prepare("SELECT id FROM traces ORDER BY ts DESC LIMIT 1").first<{
        id: string;
      }>();
      expect(traceRow?.id).toBeTruthy();
      const traceId = traceRow!.id;

      // Exercise /realtime dashboard: hydration, canvases, and live trace inspector click.
      const rtLoaded = cdp.once("Page.loadEventFired");
      await cdp.send("Page.navigate", { url: `${bridge.origin}/realtime` }, sessionId);
      await rtLoaded;
      await waitForDom(
        `Boolean(document.querySelector("#rt-stream [data-trace-id]") && document.getElementById("rt-live-text")?.textContent?.includes("Live"))`,
      );
      const canvasBoxes = (await cdp.send(
        "Runtime.evaluate",
        {
          expression: `(() => {
            const m = document.getElementById("rt-map")?.getBoundingClientRect();
            const s = document.getElementById("rt-sparkline")?.getBoundingClientRect();
            return { mw: m?.width ?? 0, mh: m?.height ?? 0, sw: s?.width ?? 0, sh: s?.height ?? 0 };
          })()`,
          returnByValue: true,
        },
        sessionId,
      )) as { result: { value: { mw: number; mh: number; sw: number; sh: number } } };
      expect(canvasBoxes.result.value.mw).toBeGreaterThan(0);
      expect(canvasBoxes.result.value.mh).toBeGreaterThan(0);
      expect(canvasBoxes.result.value.sw).toBeGreaterThan(0);
      expect(canvasBoxes.result.value.sh).toBeGreaterThan(0);

      await cdp.send(
        "Runtime.evaluate",
        {
          expression: `document.querySelector("#rt-stream [data-trace-id]").click()`,
          returnByValue: true,
        },
        sessionId,
      );
      await waitForDom(
        `Boolean(document.querySelector('#rt-inspector a[href="/trace/${traceId}"]') && document.getElementById("rt-inspector")?.textContent?.includes("homepage"))`,
      );

      // Exercise /capabilities?add=chrome: horizontal sticky headers (no vertical-rl).
      const capLoaded = cdp.once("Page.loadEventFired");
      await cdp.send(
        "Page.navigate",
        { url: `${bridge.origin}/capabilities?add=chrome` },
        sessionId,
      );
      await capLoaded;
      const capHeaders = (await cdp.send(
        "Runtime.evaluate",
        {
          expression: `(() => {
            const th = document.querySelector("th.bot");
            return {
              count: document.querySelectorAll("th.bot").length,
              writingMode: th ? getComputedStyle(th).writingMode : "",
            };
          })()`,
          returnByValue: true,
        },
        sessionId,
      )) as { result: { value: { count: number; writingMode: string } } };
      expect(capHeaders.result.value.count).toBeGreaterThanOrEqual(1);
      expect(capHeaders.result.value.writingMode).toBe("horizontal-tb");

      expect(exceptions).toEqual([]);
    } finally {
      cdp?.close();
      if (child && !child.killed) {
        child.kill("SIGKILL");
      }
      await bridge.close();
      await rm(profileDir, { recursive: true, force: true }).catch(() => {});
    }
  }, 30_000);
});
