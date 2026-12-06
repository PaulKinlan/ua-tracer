// Guard for the affected-path dispatcher (`tools/fast-gate.sh`), doc tables,
// Biome formatting/lint coverage, reserved evidence namespace, and THREAT_MODEL.md citations.

import { spawnSync } from "node:child_process";
import { cp, mkdir, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, test } from "vitest";
import { TRACE_MINT_LIMIT } from "../server.ts";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");

const NON_FAST_SUITES = [
  "tests/gate_mapping_test.ts",
  "tests/gate_config_test.ts",
  "tests/browser_journey_test.ts",
];

function runGate(
  args: string[],
  cwd = repoRoot,
  env: Record<string, string | undefined> = {},
): { code: number; stdout: string; stderr: string } {
  const res = spawnSync("bash", ["tools/fast-gate.sh", ...args], {
    cwd,
    env: { ...process.env, ...env },
    encoding: "utf8",
  });
  return {
    code: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

function lines(s: string): string[] {
  return s
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
}

function suites(args: string[]): string[] {
  const r = runGate(args);
  if (r.code !== 0) {
    throw new Error(`fast-gate ${args.join(" ")} exited ${r.code}: ${r.stderr.trim()}`);
  }
  return lines(r.stdout);
}

function gitLines(args: string[], cwd = repoRoot): string[] {
  const res = spawnSync("git", args, { cwd, encoding: "utf8" });
  if (res.status !== 0) {
    throw new Error(`git ${args.join(" ")} failed: ${(res.stderr ?? "").trim()}`);
  }
  return (res.stdout ?? "").split("\n").filter((l) => l.length > 0);
}

/** Tracked non-deleted files UNION untracked non-ignored files in the working tree. */
function repoFiles(cwd = repoRoot): string[] {
  const tracked = gitLines(["ls-files"], cwd);
  const deleted = new Set(gitLines(["ls-files", "-d"], cwd));
  const untracked = gitLines(["ls-files", "--others", "--exclude-standard"], cwd);
  return [...new Set([...tracked.filter((f) => !deleted.has(f)), ...untracked])].sort();
}

const MAPPING_TABLES = [
  { file: "docs/speed.md", heading: "## Affected-path mapping", atLeast: 18 },
  { file: "AGENTS.md", heading: "### The map is the contract", atLeast: 18 },
];

async function resolveSuite(token: string): Promise<string | null> {
  if (!/^[a-z][a-z0-9_]*$/.test(token)) return null;
  for (const name of [`tests/${token}_test.ts`, `tests/${token}.ts`]) {
    try {
      if ((await stat(join(repoRoot, name))).isFile()) return name;
    } catch {
      // try next
    }
  }
  return null;
}

function sectionOf(text: string, heading: string): string {
  const all = text.split("\n");
  const level = (line: string) => (line.match(/^#+/) ?? [""])[0].length;
  const at = all.findIndex((line) => line.trim() === heading);
  if (at < 0) throw new Error(`${heading} is gone`);
  for (let i = at + 1; i < all.length; i++) {
    if (/^#+ /.test(all[i]) && level(all[i]) <= level(all[at])) {
      return all.slice(at, i).join("\n");
    }
  }
  return all.slice(at).join("\n");
}

function tableRows(body: string): string[][] {
  return body
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.startsWith("|"))
    .map((line) =>
      line
        .replace(/^\||\|$/g, "")
        .split("|")
        .map((cell) => cell.trim()),
    )
    .filter((cells) => cells.length >= 2);
}

const backticked = (cell: string) => [...cell.matchAll(/`([^`]+)`/g)].map((m) => m[1]);
const concrete = (cell: string) => backticked(cell).filter((t) => /^[A-Za-z0-9_./-]+$/.test(t));

const BIOME_FMT_EXTENSIONS = [
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".json",
  ".jsonc",
  ".css",
  ".graphql",
  ".gql",
  ".yml",
  ".yaml",
];
const isFmtable = (f: string) =>
  f !== "package-lock.json" && BIOME_FMT_EXTENSIONS.some((e) => f.endsWith(e));

// ---------------------------------------------------------------------------
// THREAT_MODEL.md citation checker
// ---------------------------------------------------------------------------
const PROSE_ACRONYMS = new Set([
  "HTML",
  "CSS",
  "JSON",
  "URL",
  "URLS",
  "HTTP",
  "HTTPS",
  "DOM",
  "API",
  "CSP",
  "HEAD",
  "POST",
  "GET",
  "SQL",
  "CSV",
  "CORS",
  "WASM",
  "CIDR",
]);

const fileExt = /\.(ts|md|json|jsonc|sql|yml|sh|conf)$/;
const hexish = /^[0-9a-f]{5,40}$/;

function symbolsIn(s: string): string[] {
  const found: string[] = [];
  for (const raw of s.match(/[A-Za-z_][A-Za-z0-9_.-]{2,}/g) ?? []) {
    const tok = raw.replace(/^[.-]+|[.-]+$/g, "");
    if (tok.length < 4 || fileExt.test(tok) || hexish.test(tok) || tok.includes("-")) continue;
    if (PROSE_ACRONYMS.has(tok.toUpperCase())) continue;
    const codeish =
      /[A-Z]/.test(tok.slice(1)) ||
      /[a-z][A-Z]/.test(tok) ||
      tok.includes("_") ||
      (tok === tok.toUpperCase() && tok.length > 3) ||
      tok.length >= 12 ||
      /^[A-Za-z_][A-Za-z0-9_]+(\.[A-Za-z_][A-Za-z0-9_]+)+$/.test(tok);
    if (codeish && !found.includes(tok)) found.push(tok);
  }
  return found;
}

function codeOccurrences(symbol: string, source: string[]): number[] {
  const asCode = new RegExp(
    `(?<![A-Za-z0-9_])${symbol.replace(
      /[.*+?^${}()|[\]\\]/g,
      "\\$&",
    )}(?![A-Za-z0-9_])\\s*[(=:?.,\\]}){'"<>/]`,
    "i",
  );
  const occurs: number[] = [];
  source.forEach((line, n) => {
    if (asCode.test(line)) occurs.push(n + 1);
  });
  return occurs;
}

function citationDecision(
  context: string,
  from: number,
  to: number,
  occursIn: (symbol: string) => number[],
  slack = 7,
): { anchored: boolean; anchor: { symbol: string; occurs: number[] } | null } {
  let anchor: { symbol: string; occurs: number[] } | null = null;
  for (const symbol of symbolsIn(context)) {
    const occurs = occursIn(symbol);
    if (occurs.length) anchor = { symbol, occurs };
  }
  if (!anchor) return { anchored: false, anchor: null };
  return { anchored: anchor.occurs.some((n) => n >= from - slack && n <= to + slack), anchor };
}

function paragraphs(linesArr: string[]): { text: string; lineAt: number[] }[] {
  const out: { text: string; lineAt: number[] }[] = [];
  let text: string[] = [];
  let lineAt: number[] = [];
  const flush = () => {
    if (text.length) out.push({ text: text.join(""), lineAt });
    text = [];
    lineAt = [];
  };
  linesArr.forEach((line, n) => {
    if (!line.trim()) {
      flush();
      return;
    }
    if (text.length) {
      text.push(" ");
      lineAt.push(n);
    }
    text.push(line);
    for (let c = 0; c < line.length; c++) lineAt.push(n);
  });
  flush();
  return out;
}

function literalsIn(clause: string): string[] {
  const found: string[] = [];
  const add = (s: string) => {
    const tok = s.trim();
    if (tok.length >= 3 && !found.includes(tok)) found.push(tok);
  };
  for (const m of clause.matchAll(/`([^`]+)`/g)) add(m[1]);
  for (const m of clause.matchAll(/[A-Za-z0-9_./-]+\.(?:ts|md|json|jsonc|sql|yml|sh|conf)/g)) {
    add(m[0]);
  }
  for (const m of clause.matchAll(/\/[A-Za-z0-9_./{}*-]{2,}/g)) add(m[0]);
  return found;
}

interface CitationAudit {
  refs: number;
  symbolAnchored: number;
  literalAnchored: number;
  failures: string[];
}

async function auditCitations(
  text: string,
  readSource: (file: string) => Promise<string[]>,
): Promise<CitationAudit> {
  const marker = "THREAT_MODEL.md";
  const refPattern = /([A-Za-z0-9_./-]+\.(?:ts|md|json|jsonc|sql|yml|sh|conf)):(\d+)(?:-(\d+))?/g;
  const audit: CitationAudit = { refs: 0, symbolAnchored: 0, literalAnchored: 0, failures: [] };

  for (const para of paragraphs(text.split("\n"))) {
    for (const match of para.text.matchAll(refPattern)) {
      const [whole, file, fromRaw, toRaw] = match;
      const from = Number(fromRaw);
      const to = toRaw ? Number(toRaw) : from;
      const at = para.lineAt[match.index!] + 1;
      let source: string[];
      try {
        source = await readSource(file);
      } catch {
        audit.failures.push(`${marker}:${at} cites ${whole}, but ${file} does not exist`);
        continue;
      }
      audit.refs++;
      if (from < 1 || to < from || to > source.length) {
        audit.failures.push(
          `${marker}:${at} cites ${whole}, outside ${file} (${source.length} lines)`,
        );
        continue;
      }
      const sentenceStart = para.text.lastIndexOf(". ", match.index) + 1;
      const sentence = para.text.slice(Math.max(0, sentenceStart - 1), match.index);
      const previous = [...sentence.matchAll(refPattern)].pop();
      const clauseEnd =
        previous && previous.index !== undefined ? previous.index + previous[0].length : 0;
      const decision = citationDecision(
        sentence.slice(clauseEnd),
        from,
        to,
        (symbol) => codeOccurrences(symbol, source),
        from === to ? 7 : 0,
      );
      if (decision.anchored) {
        audit.symbolAnchored++;
        continue;
      }
      if (decision.anchor) {
        const { symbol, occurs } = decision.anchor;
        audit.failures.push(
          `${marker}:${at} cites ${whole} for \`${symbol}\`, which is at ${file
            .split("/")
            .pop()}:${occurs.slice(0, 3).join("/")} — re-derive the number`,
        );
        continue;
      }
      const cited = source.slice(from - 1, to).join("\n");
      const literals = literalsIn(sentence);
      const hit = from === to ? literals.find((literal) => cited.includes(literal)) : undefined;
      if (hit) {
        audit.literalAnchored++;
        continue;
      }
      audit.failures.push(
        `${marker}:${at} cites ${whole}, but nothing it names is ` +
          (from === to
            ? `on that line — none of ${
                literals.map((l) => `\`${l}\``).join(", ") || "(nothing named)"
              } appears in ${file.split("/").pop()}:${from}; name the symbol or literal that is there`
            : `code inside that range — a range must name a symbol (e.g. a function or constant) that is code between ${file
                .split("/")
                .pop()}:${from} and :${to}; named: ${
                literals.map((l) => `\`${l}\``).join(", ") || "(nothing)"
              }`),
      );
    }
  }
  return audit;
}

describe("gate_mapping", () => {
  test("every tracked or new repo file is mapped and points only to existing suites", async () => {
    const files = repoFiles();
    expect(files.length).toBeGreaterThanOrEqual(20);

    const unmapped: string[] = [];
    const missing: string[] = [];
    for (const file of files) {
      const r = runGate(["--map", file]);
      if (r.code === 2) {
        unmapped.push(file);
        continue;
      }
      if (r.code !== 0) {
        throw new Error(`--map ${file} exited ${r.code}: ${r.stderr.trim()}`);
      }
      for (const suite of lines(r.stdout)) {
        try {
          await stat(join(repoRoot, suite));
        } catch {
          missing.push(`${file} -> ${suite}`);
        }
      }
    }
    expect(unmapped, "Add an arm in tools/fast-gate.sh for each unmapped file").toEqual([]);
    expect(missing).toEqual([]);
  });

  test("an unmapped file in the delta fails the gate closed, naming the file", async () => {
    const probe = join(repoRoot, "UNMAPPED-PROBE.tmp");
    await writeFile(probe, "not a mapped path\n");
    try {
      const r = runGate(["--dry-run"]);
      expect(r.code).toBe(2);
      expect(r.stderr).toContain("UNMAPPED-PROBE.tmp");
      const marker = r.stderr.match(/^fast-gate: unmapped: (.*)$/m);
      const named = marker ? marker[1].trim().split(/\s+/) : [];
      expect(named).toContain("UNMAPPED-PROBE.tmp");
    } finally {
      await rm(probe, { force: true });
    }
  });

  test("entrypoint and extracted contracts map to the expected fast suites", () => {
    const serverMapped = suites(["--map", "server.ts"]);
    for (const suite of [
      "tests/http_test.ts",
      "tests/storage_behaviour_test.ts",
      "tests/backfill_test.ts",
      "tests/security_probes_test.ts",
      "tests/reports_test.ts",
      "tests/migration_test.ts",
    ]) {
      expect(serverMapped).toContain(suite);
    }
    expect(serverMapped).not.toContain("tests/browser_journey_test.ts");

    const expected: Record<string, string[]> = {
      "storage.ts": [
        "tests/unit_keys_test.ts",
        "tests/storage_behaviour_test.ts",
        "tests/signals_test.ts",
        "tests/backfill_test.ts",
        "tests/backfill_verified_test.ts",
        "tests/reports_test.ts",
        "tests/http_test.ts",
      ],
      "d1-client.ts": [
        "tests/unit_keys_test.ts",
        "tests/storage_behaviour_test.ts",
        "tests/migration_test.ts",
      ],
      "bot-verification.ts": [
        "tests/unit_bot_test.ts",
        "tests/signals_test.ts",
        "tests/unit_format_test.ts",
        "tests/backfill_verified_test.ts",
        "tests/http_test.ts",
      ],
      "signals.ts": [
        "tests/signals_test.ts",
        "tests/http_test.ts",
        "tests/scale_and_profiles_test.ts",
      ],
      "probes.ts": [
        "tests/unit_probes_test.ts",
        "tests/http_test.ts",
        "tests/storage_behaviour_test.ts",
      ],
      "security-probes.ts": [
        "tests/security_probes_test.ts",
        "tests/reports_test.ts",
        "tests/cron_test.ts",
        "tests/http_test.ts",
      ],
      "reports.ts": [
        "tests/reports_test.ts",
        "tests/http_test.ts",
        "tests/scale_and_profiles_test.ts",
      ],
      "views.ts": [
        "tests/unit_views_test.ts",
        "tests/unit_format_test.ts",
        "tests/reports_test.ts",
        "tests/http_test.ts",
      ],
    };
    for (const [path, selected] of Object.entries(expected)) {
      expect(suites(["--map", path]).sort(), path).toEqual([...selected].sort());
    }
  });

  test("a changed suite runs itself, and shared test code runs everything fast", () => {
    expect(suites(["--map", "tests/http_test.ts"])).toEqual(["tests/http_test.ts"]);
    const shared = suites(["--map", "tests/testenv.ts"]);
    expect(shared.length).toBeGreaterThan(0);
    const all = new Set(suites(["--all-suites", "--dry-run"]));
    for (const suite of shared) {
      expect(all.has(suite)).toBe(true);
      expect(suite.endsWith("_test.ts")).toBe(true);
      expect(suite).not.toContain("browser");
    }
  });

  test("a real delta resolves through git status/diff, not just --map", async () => {
    const probe = join(repoRoot, "tests/delta-probe_test.ts");
    await writeFile(probe, 'import { test } from "vitest";\ntest("delta probe", () => {});\n');
    try {
      const r = runGate(["--dry-run"]);
      expect(r.code, r.stderr).toBe(0);
      expect(lines(r.stdout)).toContain("tests/delta-probe_test.ts");

      const serverMap = suites(["--map", "server.ts"]);
      const fast = suites(["--all-suites", "--dry-run"]).filter(
        (s) => !NON_FAST_SUITES.includes(s),
      );
      expect([...serverMap].sort()).toEqual([...fast].sort());
    } finally {
      await rm(probe, { force: true }).catch(() => {});
    }
  });

  test("config, tooling and docs map to the bounded mapping subset", () => {
    for (const path of [
      "package.json",
      "wrangler.jsonc",
      "tsconfig.json",
      "biome.json",
      "vitest.config.ts",
      "tools/fast-gate.sh",
      "tools/full-gate.sh",
      "README.md",
      "AGENTS.md",
      "docs/speed.md",
    ]) {
      expect(suites(["--map", path]), path).toEqual(["tests/gate_mapping_test.ts"]);
    }
  });

  test("the full tier is a superset of the affected tier", () => {
    const full = new Set(suites(["--all-suites", "--dry-run"]));
    expect(full.size).toBeGreaterThan(0);
    for (const file of repoFiles()) {
      const r = runGate(["--map", file]);
      if (r.code !== 0) continue;
      for (const suite of lines(r.stdout)) {
        expect(full.has(suite), `${file} -> ${suite}`).toBe(true);
      }
    }
  });

  test("the browser journey runs for its own changes and in the full tier only", () => {
    expect(suites(["--map", "tests/browser_journey_test.ts"])).toEqual([
      "tests/browser_journey_test.ts",
    ]);
    expect(suites(["--all-suites", "--dry-run"])).toContain("tests/browser_journey_test.ts");
    expect(suites(["--map", "server.ts"])).not.toContain("tests/browser_journey_test.ts");
  });

  test("an empty delta runs every fast suite but never the browser journey", async () => {
    const scratch = join(repoRoot, "artifacts/empty-delta-clone");
    await mkdir(join(repoRoot, "artifacts"), { recursive: true });
    await rm(scratch, { recursive: true, force: true }).catch(() => {});

    const clone = spawnSync("git", ["clone", "--quiet", "--local", repoRoot, scratch], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    if (clone.status !== 0) {
      throw new Error(`could not clone repo: ${clone.stderr}`);
    }
    try {
      // Sync the working tree's dispatcher so pre-commit runs test the current fast-gate.sh.
      await cp(join(repoRoot, "tools/fast-gate.sh"), join(scratch, "tools/fast-gate.sh"));
      const dirty = gitLines(["status", "--porcelain"], scratch);
      if (dirty.length > 0) {
        spawnSync("git", ["add", "tools/fast-gate.sh"], { cwd: scratch });
        spawnSync(
          "git",
          ["-c", "user.name=Test", "-c", "user.email=t@e.invalid", "commit", "-q", "-m", "sync"],
          { cwd: scratch },
        );
      }
      const empty = runGate(["--dry-run"], scratch, { GIT_BASE: "HEAD" });
      expect(empty.code, empty.stderr).toBe(0);
      expect(empty.stderr).toContain("empty delta");
      const resolved = lines(empty.stdout);
      expect(resolved.length).toBeGreaterThan(0);
      expect(resolved).not.toContain("tests/browser_journey_test.ts");

      const full = lines(runGate(["--all-suites", "--dry-run"], scratch).stdout);
      for (const suite of full) {
        if (NON_FAST_SUITES.includes(suite)) continue;
        expect(resolved).toContain(suite);
      }
      for (const suite of resolved) {
        expect(full).toContain(suite);
      }
    } finally {
      await rm(scratch, { recursive: true, force: true }).catch(() => {});
    }
  });

  test("usage errors exit 3 and a bad base ref exits 4", () => {
    expect(runGate(["--nonsense"]).code).toBe(3);
    expect(runGate(["--map"]).code).toBe(3);
    expect(
      runGate(["--dry-run"], repoRoot, { GIT_BASE: "refs/heads/definitely-not-a-ref" }).code,
    ).toBe(4);
  });

  test("D1 hit commit executes atomically via db.batch and falls back loudly naming npm run backfill", async () => {
    const storage = await readFile(join(repoRoot, "storage.ts"), "utf8");
    const commitIdx = storage.indexOf("export async function commitHit");
    expect(commitIdx).toBeGreaterThanOrEqual(0);
    const commitBlock = storage.slice(
      commitIdx,
      storage.indexOf("async function storeRecordAlone"),
    );
    expect(commitBlock).toContain("db.batch([");
    expect(commitBlock).toContain("npm run backfill");

    const logHit = storage.slice(storage.indexOf("export async function logHit"));
    expect(logHit).toContain("commitHit(");
  });

  test("Worker scheduled cron trigger sits on default export and wrangler.jsonc declares crons", async () => {
    const serverSrc = await readFile(join(repoRoot, "server.ts"), "utf8");
    const defAt = serverSrc.indexOf("export default {");
    expect(defAt).toBeGreaterThanOrEqual(0);
    const defBlock = serverSrc.slice(defAt);
    expect(defBlock).toContain("scheduled(");
    expect(defBlock).toContain("handleScheduledRepair(");

    const cronsSrc = await readFile(join(repoRoot, "crons.ts"), "utf8");
    expect(cronsSrc).not.toMatch(/import\.meta\.main/);

    const wranglerRaw = await readFile(join(repoRoot, "wrangler.jsonc"), "utf8");
    expect(wranglerRaw).toContain('"crons"');
  });

  test("the docs suite table and the suites on disk are the same set", async () => {
    const doc = await readFile(join(repoRoot, "docs/speed.md"), "utf8");
    const from = doc.indexOf("## Suites");
    const to = doc.indexOf("## Affected-path mapping");
    expect(from).toBeGreaterThanOrEqual(0);
    expect(to).toBeGreaterThan(from);
    const section = doc.slice(from, to);

    const tabled = new Set<string>();
    for (const m of section.matchAll(/^\|\s*`(tests\/[A-Za-z0-9_.-]+_test\.ts)`/gm)) {
      tabled.add(m[1]);
    }
    expect(tabled.size).toBeGreaterThan(0);

    const onDisk = new Set<string>();
    for (const name of await readdir(join(repoRoot, "tests"))) {
      if (name.endsWith("_test.ts")) onDisk.add(`tests/${name}`);
    }
    expect([...onDisk].sort()).toEqual([...tabled].sort());
  });

  test("the AGENTS.md tier summary matches the derived suite counts", async () => {
    const agents = await readFile(join(repoRoot, "AGENTS.md"), "utf8");
    const m = agents.match(
      /across\s+(\d+)\s+suite files:\s*(\d+)\s+gate guards,\s*(\d+)\s+code(?:\s+suites)?,\s*(\d+)\s+real-browser journey\s+plus\s+`tests\/testenv\.ts`/,
    );
    expect(m).not.toBeNull();
    const statedTotal = Number(m![1]);
    const statedGuards = Number(m![2]);
    const statedCode = Number(m![3]);
    const statedBrowser = Number(m![4]);

    const onDisk = new Set(
      (await readdir(join(repoRoot, "tests")))
        .filter((f) => f.endsWith("_test.ts"))
        .map((f) => `tests/${f}`),
    );
    const allDispatched = suites(["--all-suites", "--dry-run"]);
    const fast = allDispatched.filter((s) => !NON_FAST_SUITES.includes(s));
    const guards = NON_FAST_SUITES.filter((s) => s.includes("gate_"));
    const browser = NON_FAST_SUITES.filter((s) => s.includes("browser_"));

    expect(statedTotal).toBe(onDisk.size);
    expect(statedGuards).toBe(guards.length);
    expect(statedCode).toBe(fast.length);
    expect(statedBrowser).toBe(browser.length);
    expect(statedGuards + statedCode + statedBrowser).toBe(statedTotal);
  });

  test("both affected-path tables match what the dispatcher maps", async () => {
    const fast = suites(["--all-suites", "--dry-run"]).filter((s) => !NON_FAST_SUITES.includes(s));
    expect(fast.length).toBeGreaterThan(0);

    for (const { file, heading, atLeast } of MAPPING_TABLES) {
      const rows = tableRows(sectionOf(await readFile(join(repoRoot, file), "utf8"), heading));
      let checked = 0;
      for (const [pathCell, suiteCell] of rows) {
        const paths = concrete(pathCell);
        if (paths.length === 0) continue;
        let expected: string[];
        if (/every non-browser suite/.test(suiteCell)) {
          expected = fast;
        } else if (/that suite/.test(suiteCell)) {
          expected = paths;
        } else {
          expected = [];
          for (const token of backticked(suiteCell)) {
            if (!/^[a-z][a-z0-9_]*$/.test(token)) continue;
            const suite = await resolveSuite(token);
            if (suite === null) {
              throw new Error(
                `${file}'s row for ${paths.join(", ")} names '${token}', which is not a suite on disk`,
              );
            }
            expected.push(suite);
          }
          expect(expected.length, `${file}: ${paths.join(", ")}`).toBeGreaterThan(0);
        }
        for (const path of paths) {
          const got = suites(["--map", path]).sort();
          const want = [...expected].sort();
          expect(got, `${file} (${path})`).toEqual(want);
          checked++;
        }
      }
      expect(checked, `${file} ${heading}`).toBeGreaterThanOrEqual(atLeast);
    }
  });

  test("every top-level module is named in AGENTS.md and docs/speed.md tables", async () => {
    const modules = repoFiles().filter((f) => /^[^/]+\.ts$/.test(f));
    expect(modules.length).toBeGreaterThanOrEqual(10);

    const moduleTables = [...MAPPING_TABLES, { file: "AGENTS.md", heading: "## Layout" }];
    for (const { file, heading } of moduleTables) {
      const rows = tableRows(sectionOf(await readFile(join(repoRoot, file), "utf8"), heading));
      const named = new Set(rows.flatMap((cells) => concrete(cells[0])));
      const missing = modules.filter((m) => !named.has(m)).sort();
      expect(missing, `${file} (${heading})`).toEqual([]);
    }
  });

  test("the fmt:check task covers every Biome-formattable file and goes red on unformatted input", async () => {
    const res = spawnSync("npm", ["run", "--silent", "fmt:check"], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    const text = (res.stdout ?? "") + (res.stderr ?? "");
    const m = text.match(/Checked (\d+) files?/);
    expect(m, `unexpected biome output: ${text.slice(-300)}`).not.toBeNull();
    const biomeCount = Number(m![1]);
    const formattable = repoFiles().filter(isFmtable);
    expect(biomeCount).toBe(formattable.length);

    // Ensure biome.json ignores do not mask any repo file other than package-lock.json
    const biomeCfg = JSON.parse(await readFile(join(repoRoot, "biome.json"), "utf8")) as {
      files?: { includes?: string[] };
    };
    const negations = (biomeCfg.files?.includes ?? []).filter((p) => p.startsWith("!**/"));
    for (const pat of negations) {
      const name = pat.slice(4);
      if (name === "package-lock.json") continue;
      const masked = repoFiles().filter(
        (f) => isFmtable(f) && (f === name || f.startsWith(`${name}/`)),
      );
      expect(masked, pat).toEqual([]);
    }

    // No formattable tracked file is hidden by .gitignore
    const trackedIgnored = gitLines(["ls-files", "-ci", "--exclude-standard"]).filter(isFmtable);
    expect(trackedIgnored).toEqual([]);

    // artifacts/ stays gitignored
    const ign = spawnSync("git", ["check-ignore", "-q", "artifacts/"], { cwd: repoRoot });
    expect(ign.status).toBe(0);

    // Prove fmt:check actually goes red on an unformatted file it checks
    const probe = join(repoRoot, "docs/fmt-pin-probe.json");
    try {
      await writeFile(probe, '{"a":1,   "b":   2}\n');
      const failRun = spawnSync("npm", ["run", "fmt:check"], { cwd: repoRoot, encoding: "utf8" });
      const failText = (failRun.stdout ?? "") + (failRun.stderr ?? "");
      expect(failRun.status).not.toBe(0);
      expect(failText).toMatch(/Formatter would have printed|Found \d+ error/i);
    } finally {
      await rm(probe, { force: true }).catch(() => {});
    }
  });

  test("package.json check scripts derive paths from the tree instead of enumerating files", async () => {
    const pkg = JSON.parse(await readFile(join(repoRoot, "package.json"), "utf8")) as {
      scripts: Record<string, string>;
    };
    expect(pkg.scripts["fmt:check"]).toBe("biome format .");
    expect(pkg.scripts["lint:check"]).toBe("biome lint .");
    expect(pkg.scripts.typecheck).toBe("tsc --noEmit");
    const tsCfg = JSON.parse(await readFile(join(repoRoot, "tsconfig.json"), "utf8")) as {
      include?: string[];
    };
    expect(tsCfg.include).toContain("**/*.ts");
  });

  test("the reserved evidence namespace is declared in storage and enforced at the write boundary", async () => {
    const storage = await readFile(join(repoRoot, "storage.ts"), "utf8");
    const prefixesAt = storage.indexOf("SYNTHETIC_HEADER_PREFIXES =");
    const prefixesEnd = storage.indexOf("as const", prefixesAt);
    expect(prefixesAt).toBeGreaterThanOrEqual(0);
    expect(prefixesEnd).toBeGreaterThan(prefixesAt);
    const prefixes = [...storage.slice(prefixesAt, prefixesEnd).matchAll(/"([^"]+)"/g)].map(
      (m) => m[1],
    );
    expect(prefixes.length).toBeGreaterThanOrEqual(2);
    for (const p of prefixes) expect(p).toMatch(/^x-[a-z-]+-$/);

    const offenders: string[] = [];
    for (const file of repoFiles().filter((f) => f.endsWith(".ts"))) {
      if (file === "storage.ts" || file.startsWith("tests/")) continue;
      const src = await readFile(join(repoRoot, file), "utf8");
      for (const prefix of prefixes) {
        if (src.includes(prefix)) offenders.push(`${file} (${prefix})`);
      }
    }
    expect(offenders).toEqual([]);

    const keysAt = storage.indexOf("EVIDENCE_KEYS = {");
    const keysEnd = storage.indexOf("} as const", keysAt);
    expect(keysAt).toBeGreaterThanOrEqual(0);
    const keys = [...storage.slice(keysAt, keysEnd).matchAll(/:\s*"([^"]+)"/g)].map((m) => m[1]);
    expect(keys.length).toBeGreaterThan(0);
    expect(keys.filter((k) => !prefixes.some((p) => k.startsWith(p)))).toEqual([]);

    const logHitAt = storage.indexOf("export async function logHit");
    expect(logHitAt).toBeGreaterThanOrEqual(0);
    expect(storage.slice(logHitAt)).toContain("withEvidence(rec, evidence)");

    const withEvidenceAt = storage.indexOf("function withEvidence");
    const withEvidence = storage.slice(withEvidenceAt, logHitAt);
    expect(withEvidenceAt).toBeGreaterThanOrEqual(0);
    expect(withEvidence).toContain("clientHeaders(rec.headers)");
    expect(withEvidence).toContain("const key = name.toLowerCase();");
    expect(withEvidence).toContain("isSyntheticHeaderName(key)");
    expect(withEvidence).toContain("headers[key] = value");
  });

  test("on-demand production & Deno-export scripts sit in no gate tier and map only to guards", async () => {
    const pkgRaw = await readFile(join(repoRoot, "package.json"), "utf8");
    const pkg = JSON.parse(pkgRaw) as { scripts: Record<string, string> };
    const gate = await readFile(join(repoRoot, "tools/fast-gate.sh"), "utf8");
    const fullGate = await readFile(join(repoRoot, "tools/full-gate.sh"), "utf8");

    for (const harness of ["tools/prod-probe-loop.ts", "tools/export-deno-kv.ts"]) {
      const mapped = suites(["--map", harness]);
      expect(mapped.length, harness).toBeGreaterThan(0);
      for (const s of mapped) expect(NON_FAST_SUITES).toContain(s);
      for (const args of [["--all-suites", "--dry-run"], ["--dry-run"]]) {
        expect(
          suites(args).some((s) => s.includes("prod-probe-loop") || s.includes("export-deno-kv")),
        ).toBe(false);
      }
      expect(fullGate).not.toContain(harness);
      expect(gate).toContain(harness);
      for (const [k, v] of Object.entries(pkg.scripts)) {
        if (k.startsWith("test") || k.startsWith("check")) {
          expect(v, k).not.toContain("prod-probe-loop");
          expect(v, k).not.toContain("export-deno-kv");
        }
      }
    }
  });

  test("THREAT_MODEL.md's refs resolve and a cited symbol is beside its line", async () => {
    const text = await readFile(join(repoRoot, "THREAT_MODEL.md"), "utf8");
    const audit = await auditCitations(text, async (file) =>
      (await readFile(join(repoRoot, file), "utf8")).split("\n"),
    );
    expect(audit.refs).toBeGreaterThanOrEqual(50);
    expect(audit.failures).toEqual([]);
    expect(audit.symbolAnchored).toBeGreaterThanOrEqual(20);
  });

  test("a drifted citation in THREAT_MODEL.md is refused, including both escape patterns", async () => {
    const base = await readFile(join(repoRoot, "THREAT_MODEL.md"), "utf8");
    const readSource = async (file: string) =>
      (await readFile(join(repoRoot, file), "utf8")).split("\n");
    const clean = await auditCitations(base, readSource);
    expect(clean.failures).toEqual([]);

    // Anchor the mutations on the citations as they stand, so a line shift in server.ts only
    // needs THREAT_MODEL.md re-derived, not this test.
    const peerLine = Number(base.match(/\(`trustedPeerIp`, server\.ts:(\d+)\)/)?.[1]);
    const [, rhStart, rhEnd] = base.match(/\(`repairHealth`, server\.ts:(\d+)-(\d+)\)/) ?? [];
    expect(peerLine).toBeGreaterThan(0);
    expect(Number(rhEnd) - Number(rhStart)).toBeGreaterThan(5);
    const peerRef = `(\`trustedPeerIp\`, server.ts:${peerLine})`;
    const repairRef = `(\`repairHealth\`, server.ts:${rhStart}-${rhEnd})`;
    const farLine = peerLine + 100;
    const narrowed = `${Number(rhStart) + 5}-${rhEnd}`;

    const cases: { name: string; from: string; to: string; expect: RegExp }[] = [
      {
        name: "wrong line far from the named symbol",
        from: peerRef,
        to: `(\`trustedPeerIp\`, server.ts:${farLine})`,
        expect: new RegExp(`cites server\\.ts:${farLine} for \`trustedPeerIp\``),
      },
      {
        name: "wrong file that does not exist",
        from: peerRef,
        to: "(`trustedPeerIp`, servre.ts:152)",
        expect: /cites servre\.ts:152, but servre\.ts does not exist/,
      },
      {
        name: "wrong existing file where named symbol is absent",
        from: peerRef,
        to: "(`trustedPeerIp`, bot-verification.ts:153)",
        expect: /cites bot-verification\.ts:153, but nothing it names is on that line/,
      },
      {
        name: "in-range wrong line on literal-anchored config citation",
        from: "`chrome-profile-` (tests/browser_journey_test.ts:291)",
        to: "`chrome-profile-` (tests/browser_journey_test.ts:10)",
        expect: /cites tests\/browser_journey_test\.ts:10, but nothing it names is on that line/,
      },
      {
        name: "range narrowed to single line leaving symbol outside slack",
        from: repairRef,
        to: `(\`repairHealth\`, server.ts:${rhEnd})`,
        expect: new RegExp(`cites server\\.ts:${rhEnd} for \`repairHealth\``),
      },
      {
        name: "range narrowed so symbol sits outside explicit range",
        from: repairRef,
        to: `(\`repairHealth\`, server.ts:${narrowed})`,
        expect: new RegExp(`cites server\\.ts:${narrowed} for \`repairHealth\``),
      },
    ];

    for (const c of cases) {
      const mutated = base.replace(c.from, c.to);
      if (mutated === base) {
        throw new Error(`mutation "${c.name}" did not match ${c.from} in THREAT_MODEL.md`);
      }
      const audit = await auditCitations(mutated, readSource);
      expect(audit.failures.length, c.name).toBeGreaterThan(0);
      expect(audit.failures.join("\n"), c.name).toMatch(c.expect);
    }
  });

  // Here rather than in http_test.ts: the fast gate maps a wrangler.jsonc-only change to this
  // suite alone, so a drifted binding name or allowance must fail here.
  test("wrangler.jsonc's trace rate limit matches TRACE_MINT_LIMIT", async () => {
    const text = await readFile(join(repoRoot, "wrangler.jsonc"), "utf8");
    const json = JSON.parse(text.replace(/^\s*\/\/.*$/gm, ""));
    const rl = json.ratelimits?.find((r: { name: string }) => r.name === "TRACE_RATE_LIMITER");
    expect(rl?.simple).toEqual({
      limit: TRACE_MINT_LIMIT.limit,
      period: TRACE_MINT_LIMIT.periodSec,
    });
  });

  test("symbolsIn reads dotted identifiers as code, prose abbreviations as prose", () => {
    expect(symbolsIn("eer from `Deno.serve` info** (`peerIp`,")).toEqual(["Deno.serve", "peerIp"]);
    expect(symbolsIn("`db.batch` swap")).toEqual(["db.batch"]);
    expect(symbolsIn("drift e.g. i.e. somewhere")).toEqual([]);
    expect(symbolsIn("re-read speed.md first")).toEqual([]);
    expect(symbolsIn("request headers are redacted")).toEqual([]);
    expect(symbolsIn("ab.c and x.yz stay prose")).toEqual([]);
    expect(symbolsIn("the ab.cd.field path")).toEqual(["ab.cd.field"]);
  });

  test("citationDecision anchors on the symbol nearest the ref", () => {
    const clause = "eer from `db.batch` wrapper (`trustedPeerIp`,";
    const linesMap: Record<string, number[]> = { "db.batch": [500], trustedPeerIp: [105] };
    const near = (s: string) => linesMap[s] ?? [];

    expect(citationDecision(clause, 105, 105, near).anchored).toBe(true);
    const drifted = citationDecision(clause, 500, 500, near);
    expect(drifted.anchored).toBe(false);
    expect(drifted.anchor?.symbol).toBe("trustedPeerIp");
  });
});
