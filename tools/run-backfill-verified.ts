// Node CLI runner for backfill-verified.ts.
//   npm run backfill-verify -- --sqlite ./local.sqlite
//   CLOUDFLARE_ACCOUNT_ID=... CLOUDFLARE_D1_DATABASE_ID=... CLOUDFLARE_API_TOKEN=... npm run backfill-verify
import { runBackfillVerified } from "../backfill-verified.ts";
import { openCliD1 } from "../d1-client.ts";

const argv = process.argv.slice(2);
if (argv.includes("--help") || argv.includes("-h")) {
  console.log(
    "usage: node tools/run-backfill-verified.ts [--sqlite <path>]\n" +
      "  Without --sqlite, uses CLOUDFLARE_ACCOUNT_ID, CLOUDFLARE_D1_DATABASE_ID, CLOUDFLARE_API_TOKEN.",
  );
  process.exit(0);
}

const handle = await openCliD1(argv);
try {
  const result = await runBackfillVerified(handle.db);
  if (result.unsettled > 0) {
    console.error(
      `backfill-verified: FAILED - ${result.unsettled} trace snapshot(s) did not settle.`,
    );
    process.exitCode = 1;
  }
} finally {
  handle.close();
}
