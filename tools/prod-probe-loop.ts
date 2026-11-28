// ON-DEMAND production end-to-end probe-hit loop (ua-tracer-68d, promoted by ua-tracer-grg).
//
// THIS SCRIPT IS IN NO GATE TIER, DELIBERATELY. It drives one headless Chrome against the
// LIVE site, so it needs the public network and it creates real (ordinary) traffic: a gate
// that ran it would make every landing depend on production being up, and would pollute
// production D1 from CI.
//
//   node tools/prod-probe-loop.ts [--origin <url>]
import { type ChildProcess, spawn, spawnSync } from "node:child_process";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";

const REPO_ROOT = new URL("../", import.meta.url).pathname.replace(/\/$/, "");

function flagValue(name: string): string | undefined {
  const i = process.argv.indexOf(name);
  return i >= 0 ? process.argv[i + 1] : undefined;
}

if (process.argv.includes("--help") || process.argv.includes("-h")) {
  console.log(
    "usage: node tools/prod-probe-loop.ts [--origin <url>]\n" +
      "  On-demand production check; NOT part of any gate tier.",
  );
  process.exit(0);
}

function resolveChrome(): string {
  if (process.env.CHROME_BIN) return process.env.CHROME_BIN;
  const macChrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
  const which = spawnSync("which", ["google-chrome"], { encoding: "utf8" });
  if (which.status === 0 && which.stdout.trim()) return which.stdout.trim();
  return macChrome;
}

const ORIGIN = flagValue("--origin") ?? process.env.PROD_ORIGIN ?? "https://uatracer.com";
const UA = "ua-tracer-prod-probe-loop/1.0 (+https://uatracer.com/traces)";
const ARTIFACT_DIR = `${REPO_ROOT}/artifacts/prod-probe-loop`;
const CHROME = resolveChrome();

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
    ws.onmessage = (ev) => this.#dispatch(JSON.parse(ev.data as string) as CdpMessage);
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

  send(method: string, params: Record<string, unknown> = {}, sessionId?: string) {
    const id = this.#nextId++;
    const payload: CdpMessage = { id, method, params };
    if (sessionId) payload.sessionId = sessionId;
    const p = new Promise<Record<string, unknown>>((resolve, reject) => {
      this.#pending.set(id, { resolve, reject });
    });
    this.#ws.send(JSON.stringify(payload));
    return p;
  }

  once(method: string, timeoutMs = 30_000): Promise<Record<string, unknown>> {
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

async function launchChrome(profileDir: string): Promise<{ child: ChildProcess; wsUrl: string }> {
  const child = spawn(
    CHROME,
    [
      "--headless=new",
      "--no-sandbox",
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-dev-shm-usage",
      `--user-data-dir=${profileDir}`,
      "--remote-debugging-port=0",
      `--user-agent=${UA}`,
      "about:blank",
    ],
    { stdio: ["ignore", "ignore", "pipe"] },
  );

  let buffered = "";
  return await new Promise((resolve, reject) => {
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
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(
        new Error(
          `chrome exited (${code}) before DevTools endpoint. stderr:\n${buffered.slice(-2000)}`,
        ),
      );
    });
  });
}

async function main() {
  await mkdir(ARTIFACT_DIR, { recursive: true });
  const profileDir = join(ARTIFACT_DIR, `chrome-profile-${Date.now()}`);
  await mkdir(profileDir, { recursive: true });

  let cdp: Cdp | null = null;
  let child: ChildProcess | null = null;
  try {
    const launched = await launchChrome(profileDir);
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

    const responses: Array<{ url: string; status: number }> = [];
    cdp.listen("Network.responseReceived", (params) => {
      const r = params.response as { url?: string; status?: number } | undefined;
      if (r?.url) responses.push({ url: r.url, status: r.status ?? 0 });
    });

    const loaded = cdp.once("Page.loadEventFired");
    await cdp.send("Page.navigate", { url: `${ORIGIN}/` }, sessionId);
    await loaded;
    await new Promise((r) => setTimeout(r, 3000));

    const cookiesRes = (await cdp.send("Network.getCookies", {}, sessionId)) as {
      cookies: Array<{ name: string; value: string }>;
    };
    const traceCookie = cookiesRes.cookies.find((c) => c.name === "ua-tracer-trace");
    if (!traceCookie?.value) {
      throw new Error("no ua-tracer-trace cookie found after loading /");
    }
    const traceId = traceCookie.value;

    const shotHome = (await cdp.send("Page.captureScreenshot", { format: "png" }, sessionId)) as {
      data: string;
    };
    await writeFile(`${ARTIFACT_DIR}/home.png`, Buffer.from(shotHome.data, "base64"));

    const probeResponses = responses.filter((r) => r.url.includes(`/r/${traceId}/`));
    if (probeResponses.length < 15) {
      throw new Error(`expected >= 15 probe responses, saw ${probeResponses.length}`);
    }

    // Negative check: bogus / oversized id must 404 and not 5xx
    const badRes = await fetch(`${ORIGIN}/r/${"a".repeat(65)}/style.css`);
    if (badRes.status !== 404) {
      throw new Error(`negative probe expected 404, got ${badRes.status}`);
    }

    const detailLoaded = cdp.once("Page.loadEventFired");
    await cdp.send("Page.navigate", { url: `${ORIGIN}/trace/${traceId}` }, sessionId);
    await detailLoaded;

    const detailHtml = (
      (await cdp.send(
        "Runtime.evaluate",
        { expression: "document.documentElement.outerHTML", returnByValue: true },
        sessionId,
      )) as { result: { value: string } }
    ).result.value;

    for (const label of ["EXECUTED classic JS", "ES module executed", "client timing POST"]) {
      if (!detailHtml.includes(label)) {
        throw new Error(`trace page missing "${label}"`);
      }
    }

    const shotTrace = (await cdp.send("Page.captureScreenshot", { format: "png" }, sessionId)) as {
      data: string;
    };
    await writeFile(`${ARTIFACT_DIR}/trace.png`, Buffer.from(shotTrace.data, "base64"));

    const summary = {
      origin: ORIGIN,
      traceId,
      probeResponses: probeResponses.length,
      ts: new Date().toISOString(),
    };
    await writeFile(`${ARTIFACT_DIR}/summary.json`, `${JSON.stringify(summary, null, 2)}\n`);
    console.log(`[prod-probe-loop] PASS: ${JSON.stringify(summary)}`);
  } finally {
    cdp?.close();
    if (child) {
      try {
        child.kill("SIGKILL");
      } catch {
        // already gone
      }
    }
    await rm(profileDir, { recursive: true, force: true }).catch(() => {});
  }
}

await main();
