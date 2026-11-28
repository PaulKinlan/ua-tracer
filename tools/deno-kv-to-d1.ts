// CLI: convert exported Deno KV NDJSON files into chunked D1-safe SQL files.
//   node tools/deno-kv-to-d1.ts [--in migration-data/export] [--out migration-data/sql]
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { buildMigrationSql, loadExportDir } from "./migration-lib.ts";

const argv = process.argv.slice(2);
function flagValue(name: string): string | undefined {
  const i = argv.indexOf(name);
  return i >= 0 ? argv[i + 1] : undefined;
}

if (argv.includes("--help") || argv.includes("-h")) {
  console.log(
    "usage: node tools/deno-kv-to-d1.ts [--in <export-dir>] [--out <sql-dir>] [--max-chunk-bytes <n>]",
  );
  process.exit(0);
}

const inDir = flagValue("--in") ?? "migration-data/export";
const outDir = flagValue("--out") ?? "migration-data/sql";
const maxChunkRaw = flagValue("--max-chunk-bytes");
const maxChunkBytes = maxChunkRaw ? Number(maxChunkRaw) : undefined;

const dataset = loadExportDir(inDir);
const built = buildMigrationSql(dataset, { maxChunkBytes });

rmSync(outDir, { recursive: true, force: true });
mkdirSync(outDir, { recursive: true });

const manifestChunks: Array<{ file: string; bytes: number }> = [];
built.chunks.forEach((sql, idx) => {
  const file = `chunk-${String(idx + 1).padStart(4, "0")}.sql`;
  writeFileSync(join(outDir, file), sql, "utf8");
  manifestChunks.push({ file, bytes: Buffer.byteLength(sql, "utf8") });
});

const manifest = {
  generatedAt: new Date().toISOString(),
  inDir,
  stats: built.stats,
  chunks: manifestChunks,
};
writeFileSync(join(outDir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`, "utf8");

console.log(
  `[build-sql] wrote ${manifestChunks.length} SQL chunk(s) to ${outDir}: ${JSON.stringify(
    built.stats,
  )}`,
);
