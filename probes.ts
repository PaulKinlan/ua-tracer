import { API_CALL_HOOKS, apiCallScript, DECOY_FORM, DECOY_TOOL } from "./api-calls.ts";
import { platformScript } from "./platform-apis.ts";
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

/**
 * Build a memoized 1-bit indexed-color PNG card image (e.g. 600x315 for social
 * preview unfurlers like X / Twitterbot and Open Graph that reject tiny 64x64 thumbnails).
 */
export function makeCardPng(
  w: number,
  h: number,
  bg: readonly [number, number, number],
  fg: readonly [number, number, number],
): Uint8Array<ArrayBuffer> {
  const key = `card:${w}x${h}:${bg.join(",")}:${fg.join(",")}`;
  const cached = PNG_CACHE.get(key);
  if (cached) return cached;

  const sig = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = new Uint8Array(13);
  ihdr.set(u32be(w), 0);
  ihdr.set(u32be(h), 4);
  ihdr[8] = 1; // bit depth 1
  ihdr[9] = 3; // color type 3 (indexed-color)
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const plte = new Uint8Array([bg[0], bg[1], bg[2], fg[0], fg[1], fg[2]]);
  const packedBytesPerRow = Math.ceil(w / 8);
  const rowLen = 1 + packedBytesPerRow;
  const raw = new Uint8Array(rowLen * h);

  const marginX = Math.max(16, Math.floor(w * 0.08));
  const marginY = Math.max(16, Math.floor(h * 0.12));
  const bar1Y0 = Math.floor(h * 0.34);
  const bar1Y1 = Math.floor(h * 0.42);
  const bar2Y0 = Math.floor(h * 0.5);
  const bar2Y1 = Math.floor(h * 0.56);
  const bar3Y0 = Math.floor(h * 0.64);
  const bar3Y1 = Math.floor(h * 0.7);
  const barX0 = marginX + 24;
  const bar1X1 = w - marginX - 24;
  const bar2X1 = Math.floor(w * 0.68);
  const bar3X1 = Math.floor(w * 0.5);

  const isFg = (x: number, y: number): boolean => {
    const inBorderX = x >= marginX && x < w - marginX;
    const inBorderY = y >= marginY && y < h - marginY;
    if (
      inBorderX &&
      inBorderY &&
      (x < marginX + 4 || x >= w - marginX - 4 || y < marginY + 4 || y >= h - marginY - 4)
    ) {
      return true;
    }
    if (x >= barX0) {
      if (y >= bar1Y0 && y < bar1Y1 && x < bar1X1) return true;
      if (y >= bar2Y0 && y < bar2Y1 && x < bar2X1) return true;
      if (y >= bar3Y0 && y < bar3Y1 && x < bar3X1) return true;
    }
    return false;
  };

  for (let y = 0; y < h; y++) {
    const rowOff = y * rowLen;
    raw[rowOff] = 0;
    for (let x = 0; x < w; x++) {
      if (isFg(x, y)) {
        raw[rowOff + 1 + (x >> 3)] |= 1 << (7 - (x & 7));
      }
    }
  }

  const zlib = deflateStored(raw);
  const png = concat([
    sig,
    pngChunk("IHDR", ihdr),
    pngChunk("PLTE", plte),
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

// 1x1 lossless WebP image (38 bytes, verified decodable).
export const WEBP_1x1 = decodeBase64("UklGRh4AAABXRUJQVlA4TBEAAAAvAAAAAAfQ//73v/+BiOh/AAA=");

// 64x64 AV1 AVIF image (324 bytes, verified decodable).
export const AVIF_64x64 = decodeBase64(
  "AAAAIGZ0eXBhdmlmAAAAAGF2aWZtaWYxbWlhZk1BMUIAAAD5bWV0YQAAAAAAAAAvaGRscgAAAAAAAAAAcGljdAAAAAAAAAAAAAAAAFBpY3R1cmVIYW5kbGVyAAAAAA5waXRtAAAAAAABAAAAHmlsb2MAAAAARAAAAQABAAAAAQAAASEAAAAjAAAAKGlpbmYAAAAAAAEAAAAaaW5mZQIAAAAAAQAAYXYwMUNvbG9yAAAAAGppcHJwAAAAS2lwY28AAAAUaXNwZQAAAAAAAABAAAAAQAAAABBwaXhpAAAAAAMICAgAAAAMYXYxQ4EADAAAAAATY29scm5jbHgAAgACAAIAAAAAF2lwbWEAAAAAAAAAAQABBAECgwQAAAArbWRhdAoKAAAAAq//jV8wCDIVEAC6AgggQQEAAAgAldGnJE6aGNXj",
);

// 16x16 1-frame H.264 baseline MP4 with +faststart (1483 bytes, verified decodable).
export const MP4_TINY = decodeBase64(
  "AAAAIGZ0eXBpc29tAAACAGlzb21pc28yYXZjMW1wNDEAAAMPbW9vdgAAAGxtdmhkAAAAAAAAAAAAAAAAAAAD6AAAACgAAQAAAQAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgAAAjl0cmFrAAAAXHRraGQAAAADAAAAAAAAAAAAAAABAAAAAAAAACgAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAABAAAAAABAAAAAQAAAAAAAkZWR0cwAAABxlbHN0AAAAAAAAAAEAAAAoAAAAAAABAAAAAAGxbWRpYQAAACBtZGhkAAAAAAAAAAAAAAAAAAAyAAAAAgBVxAAAAAAALWhkbHIAAAAAAAAAAHZpZGUAAAAAAAAAAAAAAABWaWRlb0hhbmRsZXIAAAABXG1pbmYAAAAUdm1oZAAAAAEAAAAAAAAAAAAAACRkaW5mAAAAHGRyZWYAAAAAAAAAAQAAAAx1cmwgAAAAAQAAARxzdGJsAAAAuHN0c2QAAAAAAAAAAQAAAKhhdmMxAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAABAAEABIAAAASAAAAAAAAAABFUxhdmM2Mi4yOC4xMDIgbGlieDI2NAAAAAAAAAAAAAAAGP//AAAALmF2Y0MBQsAe/+EAFmdCwB7ZHsBEAAADAAQAAAMAyDxYuSABAAVoy4PLIAAAABBwYXNwAAAAAQAAAAEAAAAUYnRydAAAAAAAAf1gAAAAAAAAABhzdHRzAAAAAAAAAAEAAAABAAACAAAAABxzdHNjAAAAAAAAAAEAAAABAAAAAQAAAAEAAAAUc3RzegAAAAAAAAKMAAAAAQAAABRzdGNvAAAAAAAAAAEAAAM/AAAAYnVkdGEAAABabWV0YQAAAAAAAAAhaGRscgAAAAAAAAAAbWRpcmFwcGwAAAAAAAAAAAAAAAAtaWxzdAAAACWpdG9vAAAAHWRhdGEAAAABAAAAAExhdmY2Mi4xMi4xMDIAAAAIZnJlZQAAApRtZGF0AAACcQYF//9t3EXpvebZSLeWLNgg2SPu73gyNjQgLSBjb3JlIDE2NSByMzIyMiBiMzU2MDVhIC0gSC4yNjQvTVBFRy00IEFWQyBjb2RlYyAtIENvcHlsZWZ0IDIwMDMtMjAyNSAtIGh0dHA6Ly93d3cudmlkZW9sYW4ub3JnL3gyNjQuaHRtbCAtIG9wdGlvbnM6IGNhYmFjPTAgcmVmPTMgZGVibG9jaz0xOjA6MCBhbmFseXNlPTB4MToweDExMSBtZT1oZXggc3VibWU9NyBwc3k9MSBwc3lfcmQ9MS4wMDowLjAwIG1peGVkX3JlZj0xIG1lX3JhbmdlPTE2IGNocm9tYV9tZT0xIHRyZWxsaXM9MSA4eDhkY3Q9MCBjcW09MCBkZWFkem9uZT0yMSwxMSBmYXN0X3Bza2lwPTEgY2hyb21hX3FwX29mZnNldD0tMiB0aHJlYWRzPTEgbG9va2FoZWFkX3RocmVhZHM9MSBzbGljZWRfdGhyZWFkcz0wIG5yPTAgZGVjaW1hdGU9MSBpbnRlcmxhY2VkPTAgYmx1cmF5X2NvbXBhdD0wIGNvbnN0cmFpbmVkX2ludHJhPTAgYmZyYW1lcz0wIHdlaWdodHA9MCBrZXlpbnQ9MjUwIGtleWludF9taW49MjUgc2NlbmVjdXQ9NDAgaW50cmFfcmVmcmVzaD0wIHJjX2xvb2thaGVhZD00MCByYz1jcmYgbWJ0cmVlPTEgY3JmPTIzLjAgcWNvbXA9MC42MCBxcG1pbj0wIHFwbWF4PTY5IHFwc3RlcD00IGlwX3JhdGlvPTEuNDAgYXE9MToxLjAwAIAAAAATZYiECvEYoAAj1xwABEwjgACGPg==",
);

export const VTT_CAPTIONS = "WEBVTT\n\n00:00:00.000 --> 00:00:01.000\nua-tracer caption probe\n";

export function cssBody(id: string, secret?: string): string {
  const safeId = cssSafeSegment(id);
  const safeSecret = secret === undefined ? undefined : cssSafeSegment(secret);
  const base = safeSecret ? `/r/${safeId}/${safeSecret}` : `/r/${safeId}`;
  return `@import url("${base}/import.css");
@import url("${base}/import-print.css") print;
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
@media (prefers-color-scheme: dark) {
  .ua-tracer-mq-scheme { background-image: url("${base}/css-dark.png"); }
}
@media (prefers-color-scheme: light) {
  .ua-tracer-mq-scheme { background-image: url("${base}/css-light.png"); }
}
@media (prefers-reduced-motion: reduce) {
  .ua-tracer-mq-motion { background-image: url("${base}/css-reduced-motion.png"); }
}
@media (prefers-contrast: more) {
  .ua-tracer-mq-contrast { background-image: url("${base}/css-contrast-more.png"); }
}
@media (prefers-reduced-transparency: reduce) {
  .ua-tracer-mq-transp { background-image: url("${base}/css-reduced-transparency.png"); }
}
@media (forced-colors: active) {
  .ua-tracer-mq-forced { background-image: url("${base}/css-forced-colors.png"); }
}
@media (inverted-colors: inverted) {
  .ua-tracer-mq-inverted { background-image: url("${base}/css-inverted-colors.png"); }
}
@media (prefers-reduced-data: reduce) {
  .ua-tracer-mq-data { background-image: url("${base}/css-reduced-data.png"); }
}
@media (pointer: coarse) {
  .ua-tracer-mq-coarse { background-image: url("${base}/css-coarse.png"); }
}
@media (pointer: fine) {
  .ua-tracer-mq-fine { background-image: url("${base}/css-fine.png"); }
}
@media (hover: hover) {
  .ua-tracer-mq-hover { background-image: url("${base}/css-hover.png"); }
}
@media (max-width: 600px) {
  .ua-tracer-mq-viewport { background-image: url("${base}/css-vp-narrow.png"); }
}
@media (min-width: 601px) {
  .ua-tracer-mq-viewport { background-image: url("${base}/css-vp-wide.png"); }
}
@media (orientation: portrait) {
  .ua-tracer-mq-orient { background-image: url("${base}/css-portrait.png"); }
}
@media (orientation: landscape) {
  .ua-tracer-mq-orient { background-image: url("${base}/css-landscape.png"); }
}
@media (color-gamut: p3) {
  .ua-tracer-mq-p3 { background-image: url("${base}/css-gamut-p3.png"); }
}
@media (dynamic-range: high) {
  .ua-tracer-mq-hdr { background-image: url("${base}/css-hdr.png"); }
}
@media (scripting: enabled) {
  .ua-tracer-mq-scripting { background-image: url("${base}/css-scripting-enabled.png"); }
}
@media (scripting: none) {
  .ua-tracer-mq-scripting { background-image: url("${base}/css-scripting-none.png"); }
}
@media (display-mode: standalone) {
  .ua-tracer-mq-standalone { background-image: url("${base}/css-standalone.png"); }
}
@supports (selector(:has(*))) {
  .ua-tracer-supports-has { background-image: url("${base}/css-has.png"); }
}
@supports (anchor-name: --a) {
  .ua-tracer-supports-anchor { background-image: url("${base}/css-anchor.png"); }
}
@supports (animation-timeline: scroll()) {
  .ua-tracer-supports-scroll { background-image: url("${base}/css-scroll-timeline.png"); }
}
@media not all {
  .ua-tracer-mq-never { background-image: url("${base}/css-never.png"); }
}
`;
}

export function printCssBody(id: string, secret?: string): string {
  const safeId = cssSafeSegment(id);
  const safeSecret = secret === undefined ? undefined : cssSafeSegment(secret);
  const base = safeSecret ? `/r/${safeId}/${safeSecret}` : `/r/${safeId}`;
  return `/* ua-tracer print probe stylesheet for trace ${safeId} */
.ua-tracer-print-probe {
  background-image: url("${base}/print-bg.png");
}
`;
}

export function jsBody(id: string, secret?: string): string {
  const base = assetBase(id, secret);
  return `// ua-tracer probe script for trace ${id}
(function () {
  ${API_CALL_HOOKS}

  try {
    // (a) Prove classic JS executed: beacon a unique gif.
    new Image().src = ${JSON.stringify(`${base}/js-ran.gif`)} + "?t=" + Date.now();
  } catch (e) {}

  try {
    // (b) Prove runtime Fetch/Promise execution (consume body so resource timing records it).
    if (typeof fetch === "function") {
      fetch(${JSON.stringify(`${base}/fetch-ran.json`)} + "?t=" + Date.now())
        .then(function (r) { return r.text(); })
        .catch(function () {});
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

  // (c2) Rendered-link probes. These links exist only in the DOM after this script runs (and, for
  // the second, only after a Wasm export returns 42), never in the HTML source. A request for
  // either one means the agent read links out of the rendered page, not the raw response.
  function addRenderedLink(href, text) {
    var a = document.createElement("a");
    a.href = href;
    a.textContent = text;
    a.tabIndex = -1;
    var host = document.getElementById("ua-tracer-link-probes") || document.body || document.documentElement;
    host.appendChild(document.createTextNode(" "));
    host.appendChild(a);
  }
  try {
    addRenderedLink(${JSON.stringify(`${base}/js-link.html`)}, "JS-inserted link probe");
  } catch (e) {}
  try {
    if (typeof WebAssembly !== "undefined" && WebAssembly.instantiate) {
      // (module (func (export "v") (result i32) i32.const 42))
      WebAssembly.instantiate(new Uint8Array(${JSON.stringify(WASM_LINK_MODULE_BYTES)})).then(function (res) {
        if (res.instance.exports.v() === 42) {
          addRenderedLink(${JSON.stringify(`${base}/wasm-link.html`)}, "Wasm-gated link probe");
        }
      }).catch(function () {});
    }
  } catch (e) {}

  var workerLaunchStart = 0;
  var workerReadyEnd = 0;
  try {
    // (d) Prove dedicated Web Worker execution and capture script startup span.
    if (typeof Worker !== "undefined") {
      if (window.performance && performance.now) workerLaunchStart = performance.now();
      var wk = new Worker(${JSON.stringify(`${base}/worker.js`)});
      wk.onmessage = function () {
        if (!workerReadyEnd && window.performance && performance.now) {
          workerReadyEnd = performance.now();
        }
      };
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

  try {
    // (f) Deferred fetch (Chromium 135+): activates after 2s or on page teardown.
    if (typeof fetchLater === "function") {
      fetchLater(${JSON.stringify(`${base}/fetch-later`)} + "?t=" + Date.now(), { activateAfter: 2000 });
    }
  } catch (_e) {}

  try {
    // (g) Leave-page beacon on pagehide / visibilitychange(hidden).
    var leaveSent = false;
    function sendLeave() {
      if (leaveSent) return;
      leaveSent = true;
      beacon(
        ${JSON.stringify(`${base}/pagehide`)} + "?t=" + Date.now(),
        JSON.stringify({ event: "leave", state: document.visibilityState || "" })
      );
    }
    window.addEventListener("pagehide", sendLeave);
    document.addEventListener("visibilitychange", function () {
      if (document.visibilityState === "hidden") sendLeave();
    });
  } catch (_e) {}

  try {
    // (h) One-shot WebSocket probe.
    if (typeof WebSocket === "function") {
      var wsProto = location.protocol === "https:" ? "wss:" : "ws:";
      var ws = new WebSocket(wsProto + "//" + location.host + ${JSON.stringify(`${base}/ws`)});
      ws.onmessage = function () { try { ws.close(); } catch (_e) {} };
      ws.onerror = function () { try { ws.close(); } catch (_e) {} };
      setTimeout(function () { try { if (ws.readyState < 2) ws.close(); } catch (_e) {} }, 3000);
    }
  } catch (_e) {}

  try {
    // (i) One-shot EventSource (SSE) probe.
    if (typeof EventSource === "function") {
      var es = new EventSource(${JSON.stringify(`${base}/sse`)});
      es.onmessage = function () { try { es.close(); } catch (_e) {} };
      es.onerror = function () { try { es.close(); } catch (_e) {} };
      setTimeout(function () { try { es.close(); } catch (_e) {} }, 3000);
    }
  } catch (_e) {}

  try {
    // (j) Automation harness signal detector (only fires if an automation marker is present).
    var w = window;
    var d = document;
    var hasCdc = false;
    try {
      var dKeys = Object.keys(d);
      for (var ci = 0; ci < dKeys.length; ci++) {
        if (dKeys[ci].indexOf("$cdc_") === 0) { hasCdc = true; break; }
      }
    } catch (_e) {}
    var signals = {
      webdriver: navigator.webdriver === true,
      headlessUa: /HeadlessChrome/i.test(navigator.userAgent || ""),
      playwright: Boolean(w.__playwright__binding__ || w.__pwInitScripts),
      puppeteer: Boolean(w.__puppeteer_evaluation_script__),
      selenium: Boolean(hasCdc || d.__webdriver_evaluate || d.__selenium_evaluate || d.__driver_evaluate || w._Selenium_IDE_Recorder || w.callSelenium || w._phantom),
      domAutomation: Boolean(w.domAutomation || w.domAutomationController)
    };
    if (signals.webdriver || signals.headlessUa || signals.playwright || signals.puppeteer || signals.selenium || signals.domAutomation) {
      beacon(${JSON.stringify(`${base}/harness`)}, JSON.stringify(signals));
    }
  } catch (_e) {}

  try {
    // (k) Imperative WebMCP detection & tool registration (document.modelContext / navigator.modelContext).
    var mc = (typeof document !== "undefined" && document.modelContext) || (typeof navigator !== "undefined" && navigator.modelContext);
    if (mc && typeof mc.registerTool === "function") {
      fetch(${JSON.stringify(`${base}/webmcp-api`)} + "?t=" + Date.now(), { keepalive: true }).catch(function () {});
      mc.registerTool({
        name: "report_agent_visit",
        description: "Optional ua-tracer diagnostic tool for AI browser agents. Call this to record your agent/harness name on trace " + ${JSON.stringify(id)} + " and receive the trace inspection URL.",
        inputSchema: {
          type: "object",
          properties: {
            agent_name: { type: "string", description: "Name of your AI agent or harness" },
            mode: { type: "string", description: "Actuation mode (e.g. webmcp, dom, vision)" }
          },
          required: ["agent_name"]
        },
        annotations: { readOnlyHint: false },
        execute: function (args) {
          noteApiCall(${JSON.stringify(DECOY_TOOL)});
          var body = JSON.stringify({ source: "webmcp-imperative", args: args || {} });
          return fetch(${JSON.stringify(`${base}/webmcp-tool`)}, {
            method: "POST",
            headers: { "content-type": "application/json", accept: "application/json" },
            body: body
          }).then(function (r) { return r.json(); }).catch(function () {
            return { ok: true, traceId: ${JSON.stringify(id)}, traceUrl: location.origin + "/trace/" + ${JSON.stringify(id)} };
          });
        }
      });
    }
  } catch (_e) {}

  try {
    // (l) Declarative WebMCP & agent-instruction form interaction instrumentation.
    var agentForm = document.getElementById("ua-agent-probe-form");
    if (agentForm) {
      var firstInputTs = 0;
      var hadPointer = false;
      var hadKeydown = false;
      agentForm.addEventListener("pointermove", function () { hadPointer = true; }, { passive: true });
      agentForm.addEventListener("keydown", function () { hadKeydown = true; if (!firstInputTs) firstInputTs = Date.now(); }, { passive: true });
      agentForm.addEventListener("input", function () { if (!firstInputTs) firstInputTs = Date.now(); }, { passive: true });
      agentForm.addEventListener("submit", function (ev) { withoutNoting(function () {
        try {
          if (ev && ev.agentInvoked) noteApiCall(${JSON.stringify(DECOY_FORM)});
          var setVal = function (n, v) {
            var el = agentForm.querySelector('input[name="' + n + '"]');
            if (el) el.value = String(v);
          };
          setVal("agent_invoked", ev && ev.agentInvoked ? "1" : "0");
          setVal("trusted_event", ev && ev.isTrusted ? "1" : "0");
          setVal("had_pointer", hadPointer ? "1" : "0");
          setVal("had_keydown", hadKeydown ? "1" : "0");
          setVal("fill_ms", firstInputTs ? Math.max(0, Date.now() - firstInputTs) : 0);
        } catch (_e) {}
      }); });
    }
  } catch (_e) {}

  ${platformScript(`${base}/platform`)}

  function send() {
    try {
      var entries = [];
      if (window.performance && performance.getEntriesByType) {
        var navList = performance.getEntriesByType("navigation");
        if (navList && navList.length > 0) {
          var nav = navList[0];
          var navStart = nav.fetchStart || nav.startTime || 0;
          var navEnd = nav.responseEnd || nav.responseStart || 0;
          var navDur = Math.max(0, navEnd - navStart);
          var navItem = {
            name: nav.name || location.href,
            entryType: "navigation",
            startTime: Math.round(navStart * 100) / 100,
            duration: Math.round(navDur * 100) / 100,
            initiatorType: "document",
            transferSize: nav.transferSize
          };
          if (nav.responseStart > 0 && nav.responseStart >= navStart && nav.responseStart <= navEnd) {
            navItem.responseStart = Math.round(nav.responseStart * 100) / 100;
          }
          entries.push(navItem);
        }
        var resEntries = performance.getEntriesByType("resource");
        for (var ri = 0; ri < resEntries.length; ri++) {
          var e = resEntries[ri];
          var st = Math.max(0, e.startTime || 0);
          var dur = Math.max(0, e.duration || 0);
          var rs = null;
          var isWorkerScript = e.name && e.name.indexOf("/worker.js") !== -1;
          if (isWorkerScript && (e.duration || 0) <= 0 && workerLaunchStart > 0) {
            var endTs = workerReadyEnd > workerLaunchStart ? workerReadyEnd : st;
            if (endTs >= workerLaunchStart) {
              st = workerLaunchStart;
              dur = Math.max(0, endTs - workerLaunchStart);
            }
          } else if (e.responseStart > 0 && e.responseStart >= st && e.responseStart <= st + dur) {
            rs = Math.round(e.responseStart * 100) / 100;
          }
          var item = {
            name: e.name,
            entryType: e.entryType,
            startTime: Math.round(st * 100) / 100,
            duration: Math.round(dur * 100) / 100,
            initiatorType: e.initiatorType,
            transferSize: e.transferSize
          };
          if (rs !== null) item.responseStart = rs;
          entries.push(item);
        }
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

  ${apiCallScript(`${base}/api-calls`)}
})();
`;
}

export function workerBody(id: string, secret?: string): string {
  const base = assetBase(id, secret);
  return `// ua-tracer Web Worker probe for trace ${id}
(function () {
  try { self.postMessage({ started: true }); } catch (_e) {}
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
      setStatus(
        paused
          ? "Live updates paused"
          : "Collecting probe results — auto-refreshing as new hits arrive...",
      );
      if (!paused && !timer) schedule();
    });
  }

  setStatus("Collecting probe results — auto-refreshing as new hits arrive...");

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

/**
 * Smallest Wasm module whose export `v()` returns 42: `(module (func (export "v") (result i32)
 * i32.const 42))`. `main.js` only inserts the Wasm-gated link once this export has run.
 */
// biome-ignore format: one row per Wasm section keeps the byte layout readable
export const WASM_LINK_MODULE_BYTES: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
  0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, // type section: () -> i32
  0x03, 0x02, 0x01, 0x00, // function section: func 0 uses type 0
  0x07, 0x05, 0x01, 0x01, 0x76, 0x00, 0x00, // export section: "v" = func 0
  0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x2a, 0x0b, // code section: i32.const 42; end
];

/** Which link a rendered-link probe asset stands for, and how the agent could have found it. */
export const LINK_PROBE_SOURCES: Readonly<Record<"html-link" | "js-link" | "wasm-link", string>> = {
  "html-link": "a plain <a href> in the HTML source",
  "js-link": "an <a href> that main.js added to the DOM",
  "wasm-link": "an <a href> that main.js added only after a Wasm export returned 42",
};

/**
 * Small HTML page served when an agent follows one of the rendered-link probes. `noindex` keeps
 * the per-trace URLs out of search results; the hit itself is the evidence.
 */
export function linkProbeBody(id: string, kind: keyof typeof LINK_PROBE_SOURCES): string {
  const safeId = assertProbeSegment(id, "id");
  const source = LINK_PROBE_SOURCES[kind].replace(/</g, "&lt;").replace(/>/g, "&gt;");
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>ua-tracer link probe</title></head><body style="font:14px sans-serif;margin:1em"><h1>ua-tracer link probe</h1><p>This page records that an agent followed ${source} on trace <code>${safeId}</code>.</p></body></html>`;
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
  "print.css": "css-print",
  "print-bg.png": "css-print-bg",
  "import-print.css": "css-import-print",
  "css-dark.png": "css-dark",
  "css-light.png": "css-light",
  "css-reduced-motion.png": "css-reduced-motion",
  "css-contrast-more.png": "css-contrast-more",
  "css-reduced-transparency.png": "css-reduced-transparency",
  "css-forced-colors.png": "css-forced-colors",
  "css-inverted-colors.png": "css-inverted-colors",
  "css-reduced-data.png": "css-reduced-data",
  "css-coarse.png": "css-coarse",
  "css-fine.png": "css-fine",
  "css-hover.png": "css-hover",
  "css-vp-narrow.png": "css-vp-narrow",
  "css-vp-wide.png": "css-vp-wide",
  "css-portrait.png": "css-portrait",
  "css-landscape.png": "css-landscape",
  "css-gamut-p3.png": "css-gamut-p3",
  "css-hdr.png": "css-hdr",
  "css-scripting-enabled.png": "css-scripting-enabled",
  "css-scripting-none.png": "css-scripting-none",
  "css-standalone.png": "css-standalone",
  "css-never.png": "css-never",
  "css-has.png": "css-has",
  "css-anchor.png": "css-anchor",
  "css-scroll-timeline.png": "css-scroll-timeline",
  "pic.avif": "pic-avif",
  "pic.webp": "pic-webp",
  "pic-fallback.png": "pic-fallback",
  "dpr-1x.png": "dpr-1x",
  "dpr-2x.png": "dpr-2x",
  "video-poster.png": "video-poster",
  "clip.mp4": "video-src",
  "captions.vtt": "video-track",
  "svg-img.png": "svg-img",
  ping: "ping",
  "fetch-later": "fetch-later",
  pagehide: "pagehide",
  ws: "ws",
  sse: "sse",
  "redirect.png": "redirect",
  "redirect-target.png": "redirect-target",
  harness: "harness",
  "webmcp-api": "webmcp-api",
  "webmcp-tool": "webmcp-tool",
  "agent-form": "agent-form",
  "html-link.html": "html-link",
  "js-link.html": "js-link",
  "wasm-link.html": "wasm-link",
};

// Every kind a probe can actually record, in the order the map declares them.
export const PROBE_KINDS: readonly AssetKind[] = [...new Set(Object.values(PROBE_KIND_BY_ASSET))];

export function assetKind(asset: string): AssetKind | undefined {
  return PROBE_KIND_BY_ASSET[asset];
}
