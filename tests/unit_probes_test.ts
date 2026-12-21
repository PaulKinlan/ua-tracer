// Pure probe contract: paths, kinds, memoization, and generated bodies remain stable.

import "./testenv.ts";
import { describe, expect, test } from "vitest";
import {
  AVIF_64x64,
  assetBase,
  assetKind,
  cssBody,
  cssSafeSegment,
  disallowedAssetBase,
  jsBody,
  LINK_PROBE_SOURCES,
  linkProbeBody,
  MP4_TINY,
  makeCardPng,
  makePng,
  manifestBody,
  markdownAltBody,
  moduleBody,
  PROBE_KIND_BY_ASSET,
  PROBE_KINDS,
  printCssBody,
  speculationRulesBody,
  TRACE_LIVE_JS,
  WASM_LINK_MODULE_BYTES,
  VTT_CAPTIONS,
  WEBP_1x1,
  WOFF2_FONT,
  workerBody,
} from "../probes.ts";

const WOFF2_KNOWN_TAGS = [
  "cmap",
  "head",
  "hhea",
  "hmtx",
  "maxp",
  "name",
  "OS/2",
  "post",
  "cvt ",
  "fpgm",
  "glyf",
  "loca",
  "prep",
  "CFF ",
];

function woff2DirectoryBytes(font: Uint8Array): {
  total: number;
  entries: { tag: string; origLength: number }[];
} {
  const view = new DataView(font.buffer, font.byteOffset, font.byteLength);
  const signature = String.fromCharCode(...font.subarray(0, 4));
  if (signature !== "wOF2") throw new Error(`probe font is not a WOFF2 (signature ${signature})`);
  const declared = view.getUint32(8);
  if (declared !== font.byteLength) {
    throw new Error(`WOFF2 declares ${declared} bytes, body is ${font.byteLength}`);
  }
  const numTables = view.getUint16(12);
  let at = 48;
  const readBase128 = () => {
    let value = 0;
    for (let i = 0; i < 5; i++) {
      const byte = font[at++];
      value = (value << 7) | (byte & 0x7f);
      if ((byte & 0x80) === 0) return value;
    }
    throw new Error("malformed base128 length in the WOFF2 table directory");
  };
  const entries: { tag: string; origLength: number }[] = [];
  for (let i = 0; i < numTables; i++) {
    const flags = font[at++];
    const tagIndex = flags & 0x3f;
    const version = (flags >> 6) & 0x3;
    let tag: string;
    if (tagIndex === 63) {
      tag = String.fromCharCode(...font.subarray(at, at + 4));
      at += 4;
    } else {
      tag = WOFF2_KNOWN_TAGS[tagIndex];
      if (tag === undefined) throw new Error(`unknown WOFF2 known-tag index ${tagIndex}`);
    }
    const origLength = readBase128();
    const glyfOrLoca = tag === "glyf" || tag === "loca";
    const transformed = glyfOrLoca ? version === 0 : version !== 0;
    if (transformed) readBase128();
    entries.push({ tag, origLength });
  }
  const totalCompressedSize = view.getUint32(20);
  const dataEnd = at + totalCompressedSize;
  if (dataEnd > font.byteLength || font.byteLength - dataEnd > 3) {
    throw new Error(
      `WOFF2 container inconsistent: directory ends at ${at}, compressed size ${totalCompressedSize}, body ${font.byteLength}`,
    );
  }
  return { total: at, entries };
}

describe("unit_probes", () => {
  test("new and legacy probe URLs retain their distinct base paths and recognise new assets", () => {
    expect(assetBase("id", "secret")).toBe("/r/id/secret");
    expect(assetBase("id")).toBe("/r/id");
    expect(assetKind("style.css")).toBe("css");
    expect(assetKind("module-ran.gif")).toBe("module-ran");
    expect(assetKind("fetch-ran.json")).toBe("fetch-ran");
    expect(assetKind("wasm-ran.gif")).toBe("wasm-ran");
    expect(assetKind("worker.js")).toBe("worker");
    expect(assetKind("worker-ran.gif")).toBe("worker-ran");
    expect(assetKind("lazy.png")).toBe("lazy-img");
    expect(assetKind("unknown")).toBeUndefined();
  });

  test("makePng returns valid memoized PNG bytes across calls", () => {
    const first = makePng(8, 8, 130, 156, 192);
    const second = makePng(8, 8, 130, 156, 192);
    const other = makePng(8, 8, 225, 29, 72);
    expect(first).toBe(second); // reference identity proves memoization
    expect(first).not.toBe(other);
    expect([...first.subarray(0, 4)]).toEqual([137, 80, 78, 71]);
  });

  test("cssBody escapes segments that could break out of CSS strings or comments", () => {
    const css = cssBody(`a"b*/c`, `s"e`);
    expect(css).not.toContain(`a"b*/c`);
    expect(css).toContain("for trace a\\22 b\\2a \\2f c */");
    expect(css).toContain(`url("/r/a\\22 b\\2a \\2f c/s\\22 e/import.css")`);
    expect(cssSafeSegment("Az09_-x")).toBe("Az09_-x");
  });

  test("the probe font is a WOFF2 with a non-empty glyf and loca table", () => {
    const { entries } = woff2DirectoryBytes(WOFF2_FONT);
    const glyf = entries.find((e) => e.tag === "glyf");
    expect(glyf).toBeDefined();
    expect(glyf!.origLength).toBeGreaterThanOrEqual(10);
    const loca = entries.find((e) => e.tag === "loca");
    expect(loca).toBeDefined();
    expect(loca!.origLength).toBeGreaterThanOrEqual(4);
  });

  test("generated CSS/JS/worker/module/manifest keep their nested secret paths", () => {
    const base = "/r/id/secret";
    const js = jsBody("id", "secret");
    expect(cssBody("id", "secret")).toContain(`${base}/css-bg.png`);
    expect(js).toContain(`${base}/js-ran.gif`);
    expect(js).toContain(`${base}/fetch-ran.json`);
    expect(js).toContain(`${base}/wasm-ran.gif`);
    expect(js).toContain(`${base}/worker.js`);
    expect(workerBody("id", "secret")).toContain(`${base}/worker-ran.gif`);
    expect(moduleBody("id", "secret")).toContain(`${base}/module-ran.gif`);
    expect(manifestBody("id", "secret")).toContain(`${base}/manifest-icon.png`);
    expect(TRACE_LIVE_JS).toContain("/api/trace/");
  });

  test("rendered-link probes: kinds, JS insertion, Wasm gate and target page", () => {
    for (const kind of ["html-link", "js-link", "wasm-link"] as const) {
      expect(assetKind(`${kind}.html`)).toBe(kind);
      expect(PROBE_KINDS).toContain(kind);
      expect(LINK_PROBE_SOURCES[kind]).toBeTruthy();
    }
    const js = jsBody("id", "secret");
    expect(js).toContain("/r/id/secret/js-link.html");
    expect(js).toContain("/r/id/secret/wasm-link.html");
    expect(js).toContain(JSON.stringify(WASM_LINK_MODULE_BYTES));
    expect(js).toContain('getElementById("ua-tracer-link-probes")');

    const instance = new WebAssembly.Instance(
      new WebAssembly.Module(new Uint8Array(WASM_LINK_MODULE_BYTES)),
    );
    expect((instance.exports.v as () => number)()).toBe(42);

    const page = linkProbeBody("abc_123", "js-link");
    expect(page).toContain('<meta name="robots" content="noindex">');
    expect(page).toContain("<code>abc_123</code>");
    expect(page).toContain("an &lt;a href&gt; that main.js added to the DOM");
    expect(() => linkProbeBody("bad id", "html-link")).toThrow();
  });

  test("registers all 6 new browser and AI crawler probe kinds", () => {
    const expected = [
      ["js-delayed.gif", "js-delayed"],
      ["noscript.png", "noscript-img"],
      ["shadow.png", "shadow-img"],
      ["trap.png", "robots-disallowed"],
      ["alt.md", "markdown-alt"],
      ["speculation.png", "speculation-prefetch"],
    ] as const;

    for (const [asset, kind] of expected) {
      expect(PROBE_KIND_BY_ASSET[asset]).toBe(kind);
      expect(assetKind(asset)).toBe(kind);
      expect(PROBE_KINDS).toContain(kind);
    }
  });

  test("new probe helpers build disallowed bases, markdown alternates, speculation rules, and delayed JS", () => {
    expect(disallowedAssetBase("tr1", "sec2")).toBe("/r-disallowed/tr1/sec2");
    expect(disallowedAssetBase("tr1")).toBe("/r-disallowed/tr1");

    const md = markdownAltBody("tr1");
    expect(md.startsWith("# ua-tracer\n\n")).toBe(true);
    expect(md).toBe("# ua-tracer\n\nMarkdown alternate probe for trace `tr1`.\n");

    const rulesWithSecret = JSON.parse(speculationRulesBody("tr1", "sec2"));
    expect(rulesWithSecret).toEqual({
      prefetch: [{ source: "list", urls: ["/r/tr1/sec2/speculation.png"], eagerness: "eager" }],
    });
    const rulesSecretless = JSON.parse(speculationRulesBody("tr1"));
    expect(rulesSecretless).toEqual({
      prefetch: [{ source: "list", urls: ["/r/tr1/speculation.png"], eagerness: "eager" }],
    });

    const jsWithSecret = jsBody("tr1", "sec2");
    expect(jsWithSecret).toMatch(/setTimeout\([\s\S]*\/r\/tr1\/sec2\/js-delayed\.gif[\s\S]*1500/);
    const jsSecretless = jsBody("tr1");
    expect(jsSecretless).toMatch(/setTimeout\([\s\S]*\/r\/tr1\/js-delayed\.gif[\s\S]*1500/);
  });

  test("probe helpers fail closed on invalid id or secret segments", () => {
    for (const bad of ["../escape", "..", "a/b", "", "a".repeat(65)]) {
      expect(() => assetBase(bad, "sec2")).toThrow();
      expect(() => assetBase("tr1", bad)).toThrow();
      expect(() => disallowedAssetBase(bad, "sec2")).toThrow();
      expect(() => disallowedAssetBase("tr1", bad)).toThrow();
      expect(() => markdownAltBody(bad)).toThrow();
      expect(() => speculationRulesBody(bad, "sec2")).toThrow();
      expect(() => speculationRulesBody("tr1", bad)).toThrow();
    }
  });

  test("registers all modern CSS media query, @supports, media, lifecycle, protocol, and WebMCP probes", () => {
    const expected = [
      ["print.css", "css-print"],
      ["print-bg.png", "css-print-bg"],
      ["import-print.css", "css-import-print"],
      ["css-dark.png", "css-dark"],
      ["css-light.png", "css-light"],
      ["css-reduced-motion.png", "css-reduced-motion"],
      ["css-contrast-more.png", "css-contrast-more"],
      ["css-reduced-transparency.png", "css-reduced-transparency"],
      ["css-forced-colors.png", "css-forced-colors"],
      ["css-inverted-colors.png", "css-inverted-colors"],
      ["css-reduced-data.png", "css-reduced-data"],
      ["css-coarse.png", "css-coarse"],
      ["css-fine.png", "css-fine"],
      ["css-hover.png", "css-hover"],
      ["css-vp-narrow.png", "css-vp-narrow"],
      ["css-vp-wide.png", "css-vp-wide"],
      ["css-portrait.png", "css-portrait"],
      ["css-landscape.png", "css-landscape"],
      ["css-gamut-p3.png", "css-gamut-p3"],
      ["css-hdr.png", "css-hdr"],
      ["css-scripting-enabled.png", "css-scripting-enabled"],
      ["css-scripting-none.png", "css-scripting-none"],
      ["css-standalone.png", "css-standalone"],
      ["css-never.png", "css-never"],
      ["css-has.png", "css-has"],
      ["css-anchor.png", "css-anchor"],
      ["css-scroll-timeline.png", "css-scroll-timeline"],
      ["pic.avif", "pic-avif"],
      ["pic.webp", "pic-webp"],
      ["pic-fallback.png", "pic-fallback"],
      ["dpr-1x.png", "dpr-1x"],
      ["dpr-2x.png", "dpr-2x"],
      ["video-poster.png", "video-poster"],
      ["clip.mp4", "video-src"],
      ["captions.vtt", "video-track"],
      ["svg-img.png", "svg-img"],
      ["ping", "ping"],
      ["fetch-later", "fetch-later"],
      ["pagehide", "pagehide"],
      ["ws", "ws"],
      ["sse", "sse"],
      ["redirect.png", "redirect"],
      ["redirect-target.png", "redirect-target"],
      ["harness", "harness"],
      ["webmcp-api", "webmcp-api"],
      ["webmcp-tool", "webmcp-tool"],
      ["agent-form", "agent-form"],
    ] as const;

    for (const [asset, kind] of expected) {
      expect(PROBE_KIND_BY_ASSET[asset]).toBe(kind);
      expect(assetKind(asset)).toBe(kind);
      expect(PROBE_KINDS).toContain(kind);
    }
  });

  test("cssBody, printCssBody, jsBody, and binary fixtures uphold format & safety invariants", () => {
    const css = cssBody("tr1", "sec2");
    for (const needle of [
      '@import url("/r/tr1/sec2/import-print.css") print;',
      "@media (prefers-color-scheme: dark)",
      "@media (prefers-color-scheme: light)",
      "@media (prefers-reduced-motion: reduce)",
      "@media (prefers-contrast: more)",
      "@media (prefers-reduced-transparency: reduce)",
      "@media (forced-colors: active)",
      "@media (inverted-colors: inverted)",
      "@media (prefers-reduced-data: reduce)",
      "@media (pointer: coarse)",
      "@media (pointer: fine)",
      "@media (hover: hover)",
      "@media (max-width: 600px)",
      "@media (min-width: 601px)",
      "@media (orientation: portrait)",
      "@media (orientation: landscape)",
      "@media (color-gamut: p3)",
      "@media (dynamic-range: high)",
      "@media (scripting: enabled)",
      "@media (scripting: none)",
      "@media (display-mode: standalone)",
      "@supports (selector(:has(*)))",
      "@supports (anchor-name: --a)",
      "@supports (animation-timeline: scroll())",
      "@media not all",
    ]) {
      expect(css).toContain(needle);
    }

    const escapedPrint = printCssBody(`a"b*/c`, `s"e`);
    expect(escapedPrint).not.toContain(`a"b*/c`);
    expect(escapedPrint).toContain(`url("/r/a\\22 b\\2a \\2f c/s\\22 e/print-bg.png")`);

    const js = jsBody("tr1", "sec2");
    for (const needle of [
      "fetchLater",
      "/r/tr1/sec2/fetch-later",
      "pagehide",
      "/r/tr1/sec2/pagehide",
      "WebSocket",
      "/r/tr1/sec2/ws",
      "EventSource",
      "/r/tr1/sec2/sse",
      "__playwright__binding__",
      "/r/tr1/sec2/harness",
      "modelContext",
      "registerTool",
      "report_agent_visit",
      "/r/tr1/sec2/webmcp-api",
      "/r/tr1/sec2/webmcp-tool",
      "ua-agent-probe-form",
      "agentInvoked",
      'getEntriesByType("navigation")',
      "workerLaunchStart",
      "responseStart",
      "r.text()",
    ]) {
      expect(js).toContain(needle);
    }
    expect(workerBody("tr1", "sec2")).toContain("self.postMessage");

    // Valid binary magic bytes
    expect(String.fromCharCode(...WEBP_1x1.subarray(0, 4))).toBe("RIFF");
    expect(String.fromCharCode(...WEBP_1x1.subarray(8, 12))).toBe("WEBP");
    expect(String.fromCharCode(...AVIF_64x64.subarray(4, 12))).toBe("ftypavif");
    expect(String.fromCharCode(...MP4_TINY.subarray(4, 12))).toBe("ftypisom");
    expect(VTT_CAPTIONS.startsWith("WEBVTT")).toBe(true);
  });

  test("makeCardPng produces valid 600x315 indexed PNGs with PLTE and memoization", () => {
    const a = makeCardPng(600, 315, [26, 86, 176], [253, 252, 248]);
    const b = makeCardPng(600, 315, [26, 86, 176], [253, 252, 248]);
    const c = makeCardPng(600, 315, [15, 23, 42], [29, 161, 242]);
    expect(a).toBe(b);
    expect(a).not.toBe(c);
    // 8-byte PNG signature
    expect([...a.subarray(0, 8)]).toEqual([137, 80, 78, 71, 13, 10, 26, 10]);
    const view = new DataView(a.buffer, a.byteOffset, a.byteLength);
    expect(String.fromCharCode(...a.subarray(12, 16))).toBe("IHDR");
    expect(view.getUint32(16)).toBe(600);
    expect(view.getUint32(20)).toBe(315);
    const ascii = Buffer.from(a).toString("latin1");
    expect(ascii).toContain("PLTE");
    expect(ascii).toContain("IDAT");
    expect(ascii).toContain("IEND");
  });
});
