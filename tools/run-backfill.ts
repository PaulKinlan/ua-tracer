// Node CLI runner for backfill.ts.
//   npm run backfill -- --sqlite ./local.sqlite
//   CLOUDFLARE_ACCOUNT_ID=... CLOUDFLARE_D1_DATABASE_ID=... CLOUDFLARE_API_TOKEN=... npm run backfill
import { backfillExitCode, runBackfill } from "../backfill.ts";
import { openCliD1 } from "../d1-client.ts";

const argv = process.argv.slice(2);
if (argv.includes("--help") || argv.includes("-h")) {
  console.log(
    "usage: node tools/run-backfill.ts [--sqlite <path>] [--settle-ms <ms>]\n" +
      "  Without --sqlite, uses CLOUDFLARE_ACCOUNT_ID, CLOUDFLARE_D1_DATABASE_ID, CLOUDFLARE_API_TOKEN.",
  );
  process.exit(0);
}

const settleIdx = argv.indexOf("--settle-ms");
const settleMs = settleIdx >= 0 ? Number(argv[settleIdx + 1]) : undefined;
if (settleMs !== undefined && (!Number.isFinite(settleMs) || settleMs < 0)) {
  console.error("backfill: --settle-ms must be a non-negative number");
  process.exit(2);
}

const handle = await openCliD1(argv);
try {
  const result = await runBackfill(handle.db, settleMs !== undefined ? { settleMs } : {});
  const code = backfillExitCode(result);
  if (code !== 0) {
    console.error(`backfill: FAILED - ${result.unsettled} trace(s) could not be shown to settle.`);
    process.exitCode = code;
  }
} finally {
  handle.close();
}
