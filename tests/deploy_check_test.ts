// Hermetic unit tests for deploy-check.ts.

import "./testenv.ts";
import { describe, expect, test } from "vitest";
import { check, formatSample, parseArgs, readHealth, verdict } from "../deploy-check.ts";

const AT = "2026-10-13T00:30:00.000Z";

function fakeFetch(script: Array<{ status?: number; body?: string; fail?: string }>) {
  let call = 0;
  return () => {
    const step = script[Math.min(call++, script.length - 1)];
    if (step.fail !== undefined) return Promise.reject(new Error(step.fail));
    return Promise.resolve(new Response(step.body ?? "", { status: step.status ?? 200 }));
  };
}

function harness(script: Array<{ status?: number; body?: string; fail?: string }>) {
  const lines: string[] = [];
  const slept: number[] = [];
  let ticks = 0;
  const run = (extra: { samples?: number; expected?: string | null; intervalMs?: number } = {}) =>
    check({
      url: "https://example.test/api/health",
      samples: extra.samples ?? 2,
      intervalMs: extra.intervalMs ?? 1000,
      expected: extra.expected ?? null,
      fetchImpl: fakeFetch(script),
      sleep: (ms) => {
        slept.push(ms);
        return Promise.resolve();
      },
      now: () => new Date(Date.parse(AT) + ticks++),
      log: (line) => lines.push(line),
    });
  return { run, lines, slept };
}

describe("deploy_check", () => {
  test("a build key is read as the id, and null / absent / unreadable stay apart", () => {
    const present = readHealth(200, '{"ok":true,"ts":1791850563652,"build":"we36vky3stwt"}', AT);
    expect(present.reading).toBe("present");
    expect(present.build).toBe("we36vky3stwt");

    const nullable = readHealth(200, '{"ok":true,"ts":1,"build":null}', AT);
    expect(nullable.reading).toBe("null");
    expect(nullable.build).toBeNull();

    const absent = readHealth(200, '{"ok":true,"ts":1,"repair":{"status":"never-ran"}}', AT);
    expect(absent.reading).toBe("absent");

    for (const [how, status, body] of [
      ["error status", 500, '{"ok":false}'],
      ["proxy HTML", 502, "<html>bad gateway</html>"],
      ["empty", 200, ""],
      ["non-JSON", 200, "ok"],
      ["JSON array", 200, "[1,2,3]"],
      ["JSON null", 200, "null"],
      ["numeric build", 200, '{"build":42}'],
      ["empty build", 200, '{"build":""}'],
    ] as const) {
      const sample = readHealth(status, body, AT);
      expect(sample.reading, how).toBe("unreadable");
      expect(sample.build, how).toBeNull();
    }
  });

  test("the loop prints one evidence line per sample and sums them up", async () => {
    const { run, lines, slept } = harness([
      { body: '{"ok":true,"ts":1}' },
      { body: '{"ok":true,"ts":2,"build":"we36vky3stwt"}' },
    ]);
    const result = await run();
    expect(result.label).toBe("PRESENT");
    expect(result.code).toBe(0);
    expect(lines.length).toBe(4);
    expect(lines[0]).toMatch(/^\[2026-10-13T00:30:00\.000Z\] sample 1\/2 http 200 build=absent/);
    expect(lines[1]).toContain("build=we36vky3stwt");
    expect(lines[2].startsWith("VERDICT: PRESENT")).toBe(true);
    expect(slept).toEqual([1000]);
  });

  test("the run is not claimed to prove more than a build key can", async () => {
    const { run, lines } = harness([{ body: '{"build":"we36vky3stwt"}' }]);
    await run({ samples: 1 });
    const note = lines[lines.length - 1];
    expect(note).toContain("does NOT name the git commit");
    expect(note).toContain("predates the build field");
  });

  test("--expect turns a present key into CHANGED or UNCHANGED", async () => {
    const unchanged = await harness([{ body: '{"build":"aaa"}' }]).run({
      samples: 1,
      expected: "aaa",
    });
    expect(unchanged.label).toBe("UNCHANGED");
    expect(unchanged.code).toBe(1);

    const changed = await harness([{ body: '{"ts":1}' }, { body: '{"build":"bbb"}' }]).run({
      samples: 2,
      expected: "aaa",
    });
    expect(changed.label).toBe("CHANGED");
    expect(changed.code).toBe(0);
  });

  test("no build key on a readable payload is NOT-ROLLED; nothing readable is UNKNOWN", async () => {
    const stuck = await harness([{ body: '{"ok":true,"build":null}' }]).run({
      samples: 1,
      expected: "aaa",
    });
    expect(stuck.label).toBe("NOT-ROLLED");
    expect(stuck.code).toBe(1);

    const blank = harness([{ body: "" }]);
    const unknown = await blank.run({ samples: 1, expected: "aaa" });
    expect(unknown.label).toBe("UNKNOWN");
    expect(unknown.code).toBe(1);
    expect(blank.lines[0]).toContain("build=unreadable");

    const down = harness([{ fail: "connection refused" }]);
    const unreachable = await down.run({ samples: 1 });
    expect(unreachable.label).toBe("UNKNOWN");
    expect(unreachable.reason).toContain("not evidence");
    expect(down.lines[0]).toContain("connection refused");

    const mixed = await harness([{ fail: "timeout" }, { body: '{"ok":true,"build":null}' }]).run({
      samples: 2,
    });
    expect(mixed.label).toBe("NOT-ROLLED");
  });

  test("the answers a caller can get are exactly these five states", () => {
    const sample = (
      reading: "present" | "null" | "absent" | "unreadable",
      build: string | null,
    ) => ({
      at: AT,
      status: 200,
      build,
      reading,
    });
    for (const [expected, samples, label, code] of [
      [null, [sample("present", "aaa")], "PRESENT", 0],
      ["aaa", [sample("present", "aaa")], "UNCHANGED", 1],
      ["aaa", [sample("present", "bbb")], "CHANGED", 0],
      [null, [sample("absent", null)], "NOT-ROLLED", 1],
      ["aaa", [sample("null", null)], "NOT-ROLLED", 1],
      [null, [sample("unreadable", null)], "UNKNOWN", 1],
      [null, [], "UNKNOWN", 1],
    ] as const) {
      const result = verdict(samples as never, expected);
      expect(result.label).toBe(label);
      expect(result.code).toBe(code);
    }
  });

  test("the loop cannot be asked for an unbounded wait", () => {
    const defaults = parseArgs([]);
    expect("args" in defaults).toBe(true);
    if ("args" in defaults) {
      expect(defaults.args.samples).toBe(5);
      expect(defaults.args.intervalMs).toBe(5000);
      expect(defaults.args.expected).toBeNull();
    }

    const fine = parseArgs(["--samples", "4", "--interval", "0.5", "--expect", "abc"]);
    expect("args" in fine).toBe(true);
    if ("args" in fine) {
      expect(fine.args.samples).toBe(4);
      expect(fine.args.intervalMs).toBe(500);
      expect(fine.args.expected).toBe("abc");
    }

    for (const bad of [
      ["--samples", "0"],
      ["--samples", "31"],
      ["--samples", "3.5"],
      ["--samples", "30", "--interval", "60"],
      ["--interval", "-1"],
      ["--interval", "61"],
      ["--interval", "nope"],
      ["--expect"],
      ["--url"],
      ["--nonsense"],
    ] as const) {
      expect("error" in parseArgs([...bad]), bad.join(" ")).toBe(true);
    }
  });

  test("formatSample renders clean status lines", () => {
    expect(
      formatSample({ at: AT, status: 200, build: "we36vky3stwt", reading: "present" }, 2, 5),
    ).toBe(`[${AT}] sample 2/5 http 200 build=we36vky3stwt`);

    const dead = formatSample(
      {
        at: AT,
        status: 0,
        build: null,
        reading: "unreadable",
        note: "request failed: connection refused",
      },
      1,
      1,
    );
    expect(dead).toContain("no-response");
    expect(dead).toContain("(request failed: connection refused)");
  });
});
