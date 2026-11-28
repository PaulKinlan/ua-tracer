// Guard for the gate's own command configuration (tools/check.conf + tools/check-cmd.sh).

import { spawnSync } from "node:child_process";
import { mkdir, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, test } from "vitest";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");

function runBash(
  args: string[],
  env: Record<string, string | undefined> = {},
): { code: number; stdout: string; stderr: string } {
  const res = spawnSync("bash", ["tools/check-cmd.sh", ...args], {
    cwd: repoRoot,
    env: { ...process.env, ...env },
    encoding: "utf8",
  });
  return {
    code: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

function runNpm(
  args: string[],
  env: Record<string, string | undefined> = {},
): { code: number; stdout: string; stderr: string } {
  const res = spawnSync("npm", args, {
    cwd: repoRoot,
    env: { ...process.env, ...env },
    encoding: "utf8",
  });
  return {
    code: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

function parseConf(text: string): Map<string, string> {
  const values = new Map<string, string>();
  for (const line of text.split("\n")) {
    const m = line.match(/^([A-Z_]+)=(?:"([^"]*)"|([^\s]+))\s*$/);
    if (m) values.set(m[1], m[2] ?? m[3]);
  }
  return values;
}

const isolatedOverride = join(repoRoot, "artifacts/gate-config-test/absent.conf");

async function trackedConf(): Promise<Map<string, string>> {
  return parseConf(await readFile(join(repoRoot, "tools/check.conf"), "utf8"));
}

const NPM_SCRIPT_NAME = /^[a-z][a-z0-9:_-]*$/;

describe("gate_config", () => {
  test("the tracked config names the two gate commands and stays inside the fleet budgets", async () => {
    const conf = await trackedConf();
    for (const key of ["CHECK_CMD", "CHECK_FAST_CMD", "CHECK_TIMEOUT", "CHECK_FAST_TIMEOUT"]) {
      expect(conf.has(key), `missing ${key}`).toBe(true);
    }
    const fullCmd = conf.get("CHECK_CMD") ?? "";
    expect(["", "npm test", "npm run check"].includes(fullCmd)).toBe(true);
    expect(conf.get("CHECK_FAST_CMD")).toBe("npm run check:fast");

    const full = Number(conf.get("CHECK_TIMEOUT"));
    const fast = Number(conf.get("CHECK_FAST_TIMEOUT"));
    expect(full).toBeGreaterThan(0);
    expect(full).toBeLessThanOrEqual(300);
    expect(fast).toBeGreaterThan(0);
    expect(fast).toBeLessThanOrEqual(60);
  });

  test("the scripts the config names exist in package.json and wrap the two gate scripts", async () => {
    const pkg = JSON.parse(await readFile(join(repoRoot, "package.json"), "utf8")) as {
      scripts: Record<string, string>;
    };
    const full = pkg.scripts.check;
    const fast = pkg.scripts["check:fast"];
    expect(full).toBeTruthy();
    expect(fast).toBeTruthy();
    for (const [name, cmd, script] of [
      ["check", full, "tools/full-gate.sh"],
      ["test", pkg.scripts.test, "tools/full-gate.sh"],
      ["check:fast", fast, "tools/fast-gate.sh"],
    ] as const) {
      expect(cmd, `script ${name}`).toContain(script);
      expect((await stat(join(repoRoot, script))).isFile()).toBe(true);
    }
    expect(pkg.scripts["test:fast"]).toBe(fast);
    expect(pkg.scripts["test:full"]).toBe(full);
  });

  test("every npm run <script> a doc tells you to run exists in package.json", async () => {
    const scripts = (
      JSON.parse(await readFile(join(repoRoot, "package.json"), "utf8")) as {
        scripts: Record<string, string>;
      }
    ).scripts;
    const docFiles = ["README.md", "AGENTS.md"];
    for (const name of await readdir(join(repoRoot, "docs"))) {
      if (name.endsWith(".md")) docFiles.push(`docs/${name}`);
    }
    expect(docFiles.length).toBeGreaterThanOrEqual(3);

    const bad: string[] = [];
    let mentions = 0;
    for (const file of docFiles) {
      const text = await readFile(join(repoRoot, file), "utf8");
      text.split("\n").forEach((line, index) => {
        for (const m of line.matchAll(/npm[ \t]+run(?:[ \t]+([^\s`'"]+))?/g)) {
          const name = (m[1] ?? "").replace(/[.,;:)\]]+$/, "");
          if (!NPM_SCRIPT_NAME.test(name)) continue;
          mentions++;
          if (!(name in scripts)) {
            bad.push(
              `${file}:${index + 1} tells the reader to run 'npm run ${name}', which package.json does not declare`,
            );
          }
        }
      });
    }
    expect(mentions).toBeGreaterThanOrEqual(5);
    expect(bad).toEqual([]);
  });

  test("--install writes exactly the tracked values", async () => {
    const dir = join(repoRoot, "artifacts/gate-config-test");
    await mkdir(dir, { recursive: true });
    const target = join(dir, "check.conf");
    try {
      const r = runBash(["--install"], { FLEET_CHECK_CONF: target });
      expect(r.code, r.stderr).toBe(0);
      const raw = await readFile(target, "utf8");
      expect(raw).toContain("Project: ua-tracer");
      const written = parseConf(raw);
      const trackedValues = await trackedConf();
      for (const [key, value] of trackedValues) {
        expect(written.get(key), key).toBe(value);
      }

      const printed = runBash([], { FLEET_CHECK_CONF: target });
      expect(printed.code).toBe(0);
      const resolved = parseConf(printed.stdout);
      expect(resolved.get("CHECK_CMD")).toBe(trackedValues.get("CHECK_CMD"));
      expect(resolved.get("CHECK_FAST_CMD")).toBe(trackedValues.get("CHECK_FAST_CMD"));
      expect(resolved.get("CHECK_FAST_CMD")).not.toBe("");
    } finally {
      await rm(dir, { recursive: true, force: true }).catch(() => {});
    }
  });

  test("--install replaces a corrupt per-VM file instead of failing on it", async () => {
    const dir = join(repoRoot, "artifacts/gate-config-test");
    await mkdir(dir, { recursive: true });
    const target = join(dir, "corrupt.conf");
    try {
      await writeFile(target, 'CHECK_CMD="unterminated\n');
      const r = runBash(["--install"], { FLEET_CHECK_CONF: target });
      expect(r.code, r.stderr).toBe(0);
      const written = await readFile(target, "utf8");
      expect(written).not.toContain("unterminated");
      expect(parseConf(written).get("CHECK_FAST_CMD")).toBe("npm run check:fast");
    } finally {
      await rm(dir, { recursive: true, force: true }).catch(() => {});
    }
  });

  test("the resolver prints a single key, an override wins, and an unknown key is refused", async () => {
    const env = { FLEET_CHECK_CONF: isolatedOverride };
    const trackedOnly = parseConf(runBash([], env).stdout);
    expect(trackedOnly.get("CHECK_CMD")).toBe("");
    expect(trackedOnly.get("CHECK_FAST_CMD")).toBe("npm run check:fast");
    expect(trackedOnly.get("CHECK_TIMEOUT")).toBe("300");
    expect(trackedOnly.get("CHECK_FAST_TIMEOUT")).toBe("60");

    const dir = join(repoRoot, "artifacts/gate-config-test");
    await mkdir(dir, { recursive: true });
    const override = join(dir, "override.conf");
    try {
      await writeFile(override, 'CHECK_FAST_CMD="npm run test:fast"\n');
      const withOverride = parseConf(runBash([], { FLEET_CHECK_CONF: override }).stdout);
      expect(withOverride.get("CHECK_FAST_CMD")).toBe("npm run test:fast");
      expect(runBash(["CHECK_TIMEOUT"], env).stdout.trim()).toBe("300");
      expect(runBash(["NOT_A_KEY"], env).code).toBe(3);
    } finally {
      await rm(dir, { recursive: true, force: true }).catch(() => {});
    }
  });

  test("the gate log stays plain text and carries the fleet parser's markers", async () => {
    for (const script of ["tools/fast-gate.sh", "tools/full-gate.sh"]) {
      const body = await readFile(join(repoRoot, script), "utf8");
      expect(body).toMatch(/^export NO_COLOR=1$/m);
    }
    const gate = await readFile(join(repoRoot, "tools/fast-gate.sh"), "utf8");
    expect(gate).toContain(": unmapped: ");
    expect(gate).toContain(": ran: ");
  });

  test("the fast gate is the command the config names, and it fails closed", () => {
    const mapped = runNpm(["run", "--silent", "check:fast", "--", "--map", "server.ts"]);
    expect(mapped.code).toBe(0);
    expect(mapped.stdout).toContain("tests/http_test.ts");
    expect(mapped.stdout).toContain("tests/storage_behaviour_test.ts");

    const unknown = runNpm([
      "run",
      "--silent",
      "check:fast",
      "--",
      "--map",
      "not/a/mapped/path.ts",
    ]);
    expect(unknown.code).toBe(2);
  });
});
