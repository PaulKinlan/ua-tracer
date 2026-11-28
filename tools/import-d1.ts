// CLI: import chunked SQL files from `deno-kv-to-d1.ts` into local SQLite, Wrangler local D1, or remote D1.
//   node tools/import-d1.ts --sqlite ./local.sqlite
//   node tools/import-d1.ts --local [--db ua-tracer-db]
//   node tools/import-d1.ts --remote [--db ua-tracer-db] [--from 1]
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { applySchema, createSqliteD1 } from "../d1-client.ts";

const argv = process.argv.slice(2);
function flagValue(name: string): string | undefined {
  const i = argv.indexOf(name);
  return i >= 0 ? argv[i + 1] : undefined;
}

if (argv.includes("--help") || argv.includes("-h")) {
  console.log(
    "usage: node tools/import-d1.ts (--sqlite <path> | --local | --remote) [options]\n" +
      "  --sql-dir <dir>    directory containing manifest.json & chunk-*.sql (default: migration-data/sql)\n" +
      "  --db <name>        D1 database name for wrangler (default: ua-tracer-db)\n" +
      "  --from <n>         1-based chunk number to resume from (default: 1)\n" +
      "  --retries <n>      attempts per chunk for wrangler mode (1-10, default: 4)",
  );
  process.exit(0);
}

const sqlDir = flagValue("--sql-dir") ?? "migration-data/sql";
const dbName = flagValue("--db") ?? "ua-tracer-db";
const sqlitePath = flagValue("--sqlite");
const useLocal = argv.includes("--local");
const useRemote = argv.includes("--remote");
const fromChunk = Math.max(1, parseInt(flagValue("--from") ?? "1", 10) || 1);
const maxAttempts = Math.min(10, Math.max(1, parseInt(flagValue("--retries") ?? "4", 10) || 4));

const modes = [Boolean(sqlitePath), useLocal, useRemote].filter(Boolean).length;
if (modes !== 1) {
  console.error("import-d1: specify exactly one of --sqlite <path>, --local, or --remote");
  process.exit(2);
}

const manifest = JSON.parse(readFileSync(join(sqlDir, "manifest.json"), "utf8")) as {
  chunks: Array<{ file: string; bytes: number }>;
};

if (sqlitePath) {
  const db = createSqliteD1(sqlitePath);
  try {
    await applySchema(db);
    for (let i = fromChunk - 1; i < manifest.chunks.length; i++) {
      const chunk = manifest.chunks[i];
      console.log(
        `[import] (${i + 1}/${manifest.chunks.length}) executing ${chunk.file} (${chunk.bytes} bytes) -> ${sqlitePath}`,
      );
      const sql = readFileSync(join(sqlDir, chunk.file), "utf8");
      await db.exec(sql);
    }
  } finally {
    db.close();
  }
  console.log("[import] complete (sqlite)");
  process.exit(0);
}

const targetFlag = useRemote ? "--remote" : "--local";
const wranglerEnv = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false" };

for (let i = fromChunk - 1; i < manifest.chunks.length; i++) {
  const chunk = manifest.chunks[i];
  const filePath = join(sqlDir, chunk.file);
  let succeeded = false;
  let lastCode = 1;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    console.log(
      `[import] (${i + 1}/${manifest.chunks.length}) wrangler d1 execute ${dbName} ${targetFlag} --file=${filePath}`,
    );
    const res = spawnSync(
      "npx",
      ["wrangler", "d1", "execute", dbName, targetFlag, `--file=${filePath}`, "--yes"],
      { stdio: ["ignore", "inherit", "inherit"], env: wranglerEnv },
    );
    if (res.status === 0) {
      succeeded = true;
      break;
    }
    lastCode = res.status ?? 1;
    if (attempt < maxAttempts) {
      const delayMs = attempt * 3000;
      console.error(
        `[import] chunk ${i + 1} failed (attempt ${attempt}/${maxAttempts}, exit ${lastCode}); retrying in ${delayMs}ms…`,
      );
      await new Promise((r) => setTimeout(r, delayMs));
    }
  }

  if (!succeeded) {
    console.error(`[import] failed at chunk ${i + 1} (${chunk.file}); resume with --from ${i + 1}`);
    process.exit(lastCode);
  }
}

console.log(`[import] complete (${targetFlag})`);
