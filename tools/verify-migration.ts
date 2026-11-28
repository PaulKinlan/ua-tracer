// CLI: verify migrated D1 database counts, aggregate totals, and sampled trace/hit fidelity.
//   node tools/verify-migration.ts --sqlite ./local.sqlite [--export-dir migration-data/export] [--allow-extra]
//   CLOUDFLARE_ACCOUNT_ID=... CLOUDFLARE_D1_DATABASE_ID=... CLOUDFLARE_API_TOKEN=... node tools/verify-migration.ts
import { openCliD1 } from "../d1-client.ts";
import { loadExportDir, verifyMigrationAgainstDb } from "./migration-lib.ts";

const argv = process.argv.slice(2);
function flagValue(name: string): string | undefined {
  const i = argv.indexOf(name);
  return i >= 0 ? argv[i + 1] : undefined;
}

if (argv.includes("--help") || argv.includes("-h")) {
  console.log(
    "usage: node tools/verify-migration.ts [--export-dir <dir>] [--sqlite <path>] [--allow-extra] [--samples <n>]",
  );
  process.exit(0);
}

const exportDir = flagValue("--export-dir") ?? "migration-data/export";
const allowExtra = argv.includes("--allow-extra");
const sampleRaw = flagValue("--samples");
const sampleSize = sampleRaw ? Number(sampleRaw) : 25;

const dataset = loadExportDir(exportDir);
const handle = await openCliD1(argv);
try {
  const result = await verifyMigrationAgainstDb(dataset, handle.db, { allowExtra, sampleSize });
  console.log(JSON.stringify(result.summary, null, 2));
  if (!result.ok) {
    for (const err of result.errors) console.error(`VERIFY ERROR: ${err}`);
    process.exitCode = 1;
  } else {
    console.log(`[verify] OK against ${handle.target}`);
  }
} finally {
  handle.close();
}
