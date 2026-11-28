import type { AssetKind } from "./storage.ts";

// Probe URL contract, generated resource bodies, tiny binary assets, and client live-tail script.

// Build the probe-asset base path. New traces carry a per-request secret so
// only the agent that received the one-time HTML can hit /r/{id}/{secret}/...;
// old traces (no secret) keep the legacy /r/{id}/... form.
export function assetBase(id: string, secret?: string): string {
  return formatAssetBase("/r", id, secret);
}

// Invariant I6 (tm-probe-body-reflects-path, ua-tracer-82v): generated CSS
// reflects path segments, so a segment must not be able to break out of a
// url("...") string or close a /* */ comment early.
export function cssSafeSegment(segment: string): string {
  return segment.replace(
    /[^0-9a-zA-Z_-]/g,
    (c) => `\\${c.charCodeAt(0).toString(16).padStart(2, "0")} `,
  );
}

function decodeBase64(b64: string): Uint8Array<ArrayBuffer> {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// 1x1 transparent GIF.
export const GIF_1x1 = decodeBase64("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7");

function crc32(bytes: Uint8Array): number {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc ^= bytes[i];
    for (let j = 0; j < 8; j++) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function adler32(bytes: Uint8Array): number {
  let a = 1;
  let b = 0;
  for (let i = 0; i < bytes.length; i++) {
    a = (a + bytes[i]) % 65521;
    b = (b + a) % 65521;
  }
  return ((b << 16) | a) >>> 0;
}

function u32be(n: number): Uint8Array {
  return new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
}

function pngChunk(type: string, data: Uint8Array): Uint8Array {
  const typeBytes = new TextEncoder().encode(type);
  const body = new Uint8Array(typeBytes.length + data.length);
  body.set(typeBytes, 0);
  body.set(data, typeBytes.length);
  const crc = crc32(body);
  const out = new Uint8Array(4 + body.length + 4);
  out.set(u32be(data.length), 0);
  out.set(body, 4);
  out.set(u32be(crc), 4 + body.length);
  return out;
}

const PNG_CACHE = new Map<string, Uint8Array<ArrayBuffer>>();

// Build a real solid-color PNG of given width/height (RGB), memoized across calls.
export function makePng(
  w: number,
  h: number,
  r: number,
  g: number,
  b: number,
): Uint8Array<ArrayBuffer> {
  const key = `${w}x${h}:${r},${g},${b}`;
  const cached = PNG_CACHE.get(key);
  if (cached) return cached;

  const sig = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = new Uint8Array(13);
  ihdr.set(u32be(w), 0);
  ihdr.set(u32be(h), 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 2; // color type RGB
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;
  const rowLen = 1 + w * 3;
  const raw = new Uint8Array(rowLen * h);
  for (let y = 0; y < h; y++) {
    const off = y * rowLen;
    raw[off] = 0;
    for (let x = 0; x < w; x++) {
      const p = off + 1 + x * 3;
      raw[p] = r;
      raw[p + 1] = g;
      raw[p + 2] = b;
    }
  }
  const zlib = deflateStored(raw);
  const png = concat([
    sig,
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", zlib),
    pngChunk("IEND", new Uint8Array(0)),
  ]);
  PNG_CACHE.set(key, png);
  return png;
}

function deflateStored(data: Uint8Array): Uint8Array {
  const blocks: Uint8Array[] = [];
  blocks.push(new Uint8Array([0x78, 0x01]));
  let offset = 0;
  const MAX = 0xffff;
  while (offset < data.length) {
    const chunk = data.subarray(offset, Math.min(offset + MAX, data.length));
    const isFinal = offset + chunk.length >= data.length;
    const header = new Uint8Array(5);
    header[0] = isFinal ? 1 : 0;
    const len = chunk.length;
    const nlen = ~len & 0xffff;
    header[1] = len & 255;
    header[2] = (len >>> 8) & 255;
    header[3] = nlen & 255;
    header[4] = (nlen >>> 8) & 255;
    blocks.push(header);
    blocks.push(chunk);
    offset += chunk.length;
  }
  blocks.push(u32be(adler32(data)));
  return concat(blocks);
}

function concat(arrs: Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (const a of arrs) total += a.length;
  const out = new Uint8Array(total);
  let o = 0;
  for (const a of arrs) {
    out.set(a, o);
    o += a.length;
  }
  return out;
}

// A real, decodable minimal WOFF2 font with non-empty glyf and U+E000 cmap entry.
export const WOFF2_FONT = decodeBase64(
  "d09GMgABAAAAAAFQAAoAAAAAAvwAAAEIAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAABmAANApESgE2AiQDBgsGAAQgBYE9BywbRgIAHgd2M9eFxTBJM3xRiIevaXt/d3NH7Yo+PpZSmnAIj1UIG4VCImQcjA86dja0LnWhnt9ldvM9gPMFadqZ9ggE9GIUxxxF+lDWP5AhbD7bsJtPfLoLMmSJyEuO+6scXaxSKJkBHh3RauX1Xq75BvC6mpCxYINysY4SB62+x5frIQAkUJAxgWlAAUmUUsaryfI+WU3gpG5u3vZWzlfwPRAIfha6sab3/0fIf/C7NvGJRzXxlRpkCYR3ueg2QH1DAABieiGQjEiQmdSBRw54ch2SyqQAA/PmZFFGhTU7NU3GHCUDu24+cN/I12qaZXnXpizZB0fgIVkyGlXVvLdN7gghSESq7gMA",
);

// A real 16x16 ICO favicon (valid image/x-icon).
export const ICO_FAVICON = decodeBase64(
  "AAABAAEAEBAAAAAAIABWAAAAFgAAAIlQTkcNChoKAAAADUlIRFIAAAAQAAAAEAgGAAAAH/P/YQAAAB1JREFUeJxjTE77+J+BAsBEieZRA0YNGDVgMBkAAE1HAtnWJSmuAAAAAElFTkSuQmCC",
);

export function cssBody(id: string, secret?: string): string {
  const safeId = cssSafeSegment(id);
  const safeSecret = secret === undefined ? undefined : cssSafeSegment(secret);
  const base = safeSecret ? `/r/${safeId}/${safeSecret}` : `/r/${safeId}`;
  return `@import url("${base}/import.css");
/* ua-tracer probe stylesheet for trace ${cssSafeSegment(id)} */
@font-face {
  font-family: "uatracerprobe";
  src: url("${base}/css-font.woff2") format("woff2");
  font-display: block;
}
.ua-tracer-probe {
  display: block;
  min-height: 1.6em;
  padding: 0.7em 0.9em 0.7em 3.4em;
  margin: 1.4em 0;
  color: var(--color);
  font-size: 0.9em;
  line-height: 1.5;
  font-family: "uatracerprobe", Georgia, serif;
  /* css-bg.png shown as a 24px swatch on the left only — proves the fetch
     without bleeding under the text. background-color comes from the page. */
  background-image: url("${base}/css-bg.png");
  background-repeat: no-repeat;
  background-position: 0.9em center;
  background-size: 24px 24px;
  background-color: var(--bg-secondary);
  border: 1px solid var(--border);
  border-radius: 6px;
}
`;
}

export function jsBody(id: string, secret?: string): string {
  const base = assetBase(id, secret);
  return `// ua-tracer probe script for trace ${id}
(function () {
  try {
    // (a) Prove classic JS executed: beacon a unique gif.
    new Image().src = ${JSON.stringify(`${base}/js-ran.gif`)} + "?t=" + Date.now();
  } catch (e) {}

  try {
    // (b) Prove runtime Fetch/Promise execution.
    if (typeof fetch === "function") {
      fetch(${JSON.stringify(`${base}/fetch-ran.json`)} + "?t=" + Date.now(), { keepalive: true }).catch(function () {});
    }
  } catch (e) {}

  try {
    // (c) Prove WebAssembly instantiation works under the runtime & CSP.
    if (typeof WebAssembly !== "undefined" && WebAssembly.instantiate) {
      WebAssembly.instantiate(new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0])).then(function () {
        new Image().src = ${JSON.stringify(`${base}/wasm-ran.gif`)} + "?t=" + Date.now();
      }).catch(function () {});
    }
  } catch (e) {}

  try {
    // (d) Prove dedicated Web Worker execution.
    if (typeof Worker !== "undefined") {
      new Worker(${JSON.stringify(`${base}/worker.js`)});
    }
  } catch (e) {}
  try {
    // (e) Prove delayed JS execution beyond initial load tick.
    setTimeout(function () {
      try { var d = new Image(); d.src = ${JSON.stringify(`${base}/js-delayed.gif`)} + "?t=" + Date.now(); } catch (_e) {}
    }, 1500);
  } catch (e) {}

  function beacon(url, payload) {
    try {
      if (navigator.sendBeacon) {
        navigator.sendBeacon(url, new Blob([payload], { type: "application/json" }));
      } else {
        fetch(url, { method: "POST", body: payload, headers: { "content-type": "application/json" }, keepalive: true });
      }
    } catch (e) {}
  }
  try {
    document.addEventListener("securitypolicyviolation", function (e) {
      beacon(${JSON.stringify(`${base}/csp-report`)}, JSON.stringify({
        source: "securitypolicyviolation",
        violatedDirective: e.violatedDirective,
        effectiveDirective: e.effectiveDirective,
        blockedURI: e.blockedURI,
        documentURI: e.documentURI,
        disposition: e.disposition,
        lineNumber: e.lineNumber,
        sourceFile: e.sourceFile,
        ua: navigator.userAgent
      }));
    });
    var probe = document.createElement("div");
    probe.style.cssText = "position:absolute;left:-9999px";
    probe.setAttribute("style", "position:absolute;left:-9999px;color:rebeccapurple");
    (document.body || document.documentElement).appendChild(probe);
  } catch (e) {}
  try {
    if (typeof ReportingObserver !== "undefined") {
      var ro = new ReportingObserver(function (reports) {
        try {
          beacon(${JSON.stringify(`${base}/report`)}, JSON.stringify({
            source: "ReportingObserver",
            reports: reports.map(function (r) { return { type: r.type, url: r.url, body: r.body }; }),
            ua: navigator.userAgent
          }));
        } catch (e) {}
      }, { buffered: true });
      ro.observe();
    }
  } catch (e) {}

  function send() {
    try {
      var entries = [];
      if (window.performance && performance.getEntriesByType) {
        entries = performance.getEntriesByType("resource").map(function (e) {
          return {
            name: e.name,
            entryType: e.entryType,
            startTime: Math.round(e.startTime * 100) / 100,
            duration: Math.round(e.duration * 100) / 100,
            initiatorType: e.initiatorType,
            transferSize: e.transferSize
          };
        });
      }
      var payload = JSON.stringify({ entries: entries, ua: navigator.userAgent });
      var url = ${JSON.stringify(`${base}/timing`)};
      if (navigator.sendBeacon) {
        navigator.sendBeacon(url, new Blob([payload], { type: "application/json" }));
      } else {
        fetch(url, { method: "POST", body: payload, headers: { "content-type": "application/json" }, keepalive: true });
      }
    } catch (e) {}
  }
  // Give other resources a moment to load before reporting timing.
  if (document.readyState === "complete") {
    setTimeout(send, 600);
  } else {
    window.addEventListener("load", function () { setTimeout(send, 600); });
  }
})();
`;
}

export function workerBody(id: string, secret?: string): string {
  const base = assetBase(id, secret);
  return `// ua-tracer Web Worker probe for trace ${id}
(function () {
  var url = ${JSON.stringify(`${base}/worker-ran.gif`)} + "?t=" + Date.now();
  var done = function () {
    try { self.close(); } catch (_e) {}
  };
  try {
    fetch(url, { method: "GET", keepalive: true }).then(done, done);
  } catch (_e) {
    done();
  }
})();
`;
}

export function manifestBody(id: string, secret?: string): string {
  const base = assetBase(id, secret);
  return JSON.stringify(
    {
      name: "ua-tracer probe",
      short_name: "ua-tracer",
      start_url: "/",
      display: "standalone",
      background_color: "#fdfcf8",
      theme_color: "#1a56b0",
      icons: [
        {
          src: `${base}/manifest-icon.png`,
          sizes: "16x16",
          type: "image/png",
        },
      ],
    },
    null,
    2,
  );
}

export function moduleBody(id: string, secret?: string): string {
  const base = assetBase(id, secret);
  return `// ua-tracer ES module probe for trace ${id}
const beacon = ${JSON.stringify(`${base}/module-ran.gif`)};
try {
  new Image().src = beacon + "?t=" + Date.now();
} catch (e) {
  try {
    fetch(beacon + "?t=" + Date.now(), { method: "GET", keepalive: true });
  } catch (_e) { /* ignore */ }
}
export const ran = true;
`;
}

// First-party script for /trace/{id} live tailing (loaded from /static/trace-live.js,
// avoiding inline scripts under script-src 'self').
export const TRACE_LIVE_JS = `// ua-tracer live trace watcher
(function () {
  var el = document.querySelector("[data-trace-live]");
  if (!el) return;
  var id = el.getAttribute("data-trace-id");
  var knownHits = Number(el.getAttribute("data-hit-count") || "0");
  var traceTs = Number(el.getAttribute("data-trace-ts") || "0");
  if (!id || !traceTs) return;
  if (Date.now() - traceTs > 120000) return;

  var statusEl = el.querySelector("[data-live-status]");
  var toggleEl = el.querySelector("[data-live-toggle]");
  var paused = false;
  var polls = 0;
  var timer = null;

  function setStatus(text) {
    if (statusEl) statusEl.textContent = text;
  }

  if (toggleEl) {
    toggleEl.hidden = false;
    toggleEl.addEventListener("click", function () {
      paused = !paused;
      toggleEl.textContent = paused ? "Resume live updates" : "Pause";
      setStatus(paused ? "Live updates paused" : "Watching for new hits...");
      if (!paused && !timer) schedule();
    });
  }

  setStatus("Watching for new hits...");

  function poll() {
    timer = null;
    if (paused || polls >= 24 || Date.now() - traceTs > 120000) {
      if (!paused) setStatus("Live watch finished");
      return;
    }
    if (document.hidden) {
      schedule();
      return;
    }
    polls++;
    fetch("/api/trace/" + encodeURIComponent(id), { headers: { accept: "application/json" } })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (data) {
        if (data && Array.isArray(data.hits) && data.hits.length > knownHits) {
          window.location.reload();
          return;
        }
        schedule();
      })
      .catch(function () { schedule(); });
  }

  function schedule() {
    if (!paused && polls < 24) {
      timer = setTimeout(poll, 2500);
    }
  }

  schedule();
})();
`;

const PROBE_SEGMENT = /^[0-9a-zA-Z_-]{1,64}$/;

function assertProbeSegment(segment: string, label: string): string {
  if (!PROBE_SEGMENT.test(segment)) {
    throw new Error(`Invalid probe ${label}`);
  }
  return segment;
}

function formatAssetBase(prefix: string, id: string, secret?: string): string {
  const safeId = assertProbeSegment(id, "id");
  if (secret === undefined) return `${prefix}/${safeId}`;
  return `${prefix}/${safeId}/${assertProbeSegment(secret, "secret")}`;
}

/** Build the robots-disallowed trap asset base path (`/r-disallowed/{id}[/{secret}]`). */
export function disallowedAssetBase(id: string, secret?: string): string {
  return formatAssetBase("/r-disallowed", id, secret);
}

/** Generate clean Markdown alternate probe content for trace `id`. */
export function markdownAltBody(id: string): string {
  const safeId = assertProbeSegment(id, "id");
  return `# ua-tracer\n\nMarkdown alternate probe for trace \`${safeId}\`.\n`;
}

/** Generate JSON Speculation Rules prefetch payload targeting `speculation.png`. */
export function speculationRulesBody(id: string, secret?: string): string {
  const base = assetBase(id, secret);
  return JSON.stringify({
    prefetch: [
      {
        source: "list",
        urls: [`${base}/speculation.png`],
        eagerness: "eager",
      },
    ],
  });
}

// Asset paths map to the frozen hit kinds used in storage and detail views.
export const PROBE_KIND_BY_ASSET: Record<string, AssetKind> = {
  "style.css": "css",
  "main.js": "js",
  "photo.png": "img",
  "font.woff2": "font",
  "css-bg.png": "css-bg",
  "css-font.woff2": "css-font",
  "js-ran.gif": "js-ran",
  "js-delayed.gif": "js-delayed",
  timing: "timing",
  "favicon.ico": "favicon",
  "apple-touch-icon.png": "apple-icon",
  "manifest.json": "manifest",
  "manifest-icon.png": "manifest-icon",
  "preload.png": "preload",
  "prefetch.png": "prefetch",
  "module.js": "module",
  "module-ran.gif": "module-ran",
  "og-image.png": "og-image",
  "twitter-image.png": "twitter-image",
  iframe: "iframe",
  "iframe-img.png": "iframe-img",
  "import.css": "css-import",
  "csp-report": "csp-report",
  report: "report",
  "fetch-ran.json": "fetch-ran",
  "wasm-ran.gif": "wasm-ran",
  "worker.js": "worker",
  "worker-ran.gif": "worker-ran",
  "lazy.png": "lazy-img",
  "noscript.png": "noscript-img",
  "shadow.png": "shadow-img",
  "trap.png": "robots-disallowed",
  "alt.md": "markdown-alt",
  "speculation.png": "speculation-prefetch",
};

// Every kind a probe can actually record, in the order the map declares them.
export const PROBE_KINDS: readonly AssetKind[] = [...new Set(Object.values(PROBE_KIND_BY_ASSET))];

export function assetKind(asset: string): AssetKind | undefined {
  return PROBE_KIND_BY_ASSET[asset];
}
