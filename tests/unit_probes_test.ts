// Pure probe contract: paths, kinds, memoization, and generated bodies remain stable.

import "./testenv.ts";
import { describe, expect, test } from "vitest";
import {
  assetBase,
  assetKind,
  cssBody,
  cssSafeSegment,
  disallowedAssetBase,
  jsBody,
  makePng,
  manifestBody,
  markdownAltBody,
  moduleBody,
  PROBE_KIND_BY_ASSET,
  PROBE_KINDS,
  speculationRulesBody,
  TRACE_LIVE_JS,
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
});
