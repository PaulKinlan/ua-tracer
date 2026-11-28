# Migrating ua-tracer from Deno Deploy / Deno KV to Cloudflare Workers & D1

This runbook covers the complete production cutover from Deno Deploy + Deno KV to **Cloudflare Workers + Cloudflare D1 (SQLite)** with full fidelity, resumable exports, local SQLite rehearsal, verification, and post-cutover delta catch-up.

## 1. Prerequisites

- Cloudflare account on the **Workers Paid** plan (supports up to 10 GB D1 databases and scheduled Cron Triggers).
- Wrangler authenticated locally:
  ```sh
  npx wrangler login
  ```
- Existing Deno Deploy project's KV credentials (found in Deno Deploy → Databases):
  - `DENO_KV_URL` (e.g. `https://api.deno.com/v2/databases/<kv-uuid>/connect`)
  - `DENO_KV_ACCESS_TOKEN`
- Cloudflare API credentials (needed by `npm run migrate:verify` and remote CLI maintenance):
  - `CLOUDFLARE_ACCOUNT_ID`
  - `CLOUDFLARE_D1_DATABASE_ID`
  - `CLOUDFLARE_API_TOKEN` (with **D1:Edit** permission)
- Both **Node >= 24** (`node --version`) and **Deno >= 2.x** (`deno --version`) installed locally during migration (`deno` is needed only while running `npm run migrate:export-deno`).

## 2. Provision the Cloudflare D1 database

1. Create the D1 database:
   ```sh
   npx wrangler d1 create ua-tracer-db
   ```
2. Copy the printed `database_id` UUID into [`wrangler.jsonc`](../wrangler.jsonc) replacing `00000000-0000-0000-0000-000000000000`.
3. Apply the schema (`migrations/0001_initial.sql`) to local and remote D1:
   ```sh
   npm run db:migrate:local
   npm run db:migrate:remote
   ```

## 3. Export historical data from Deno KV

Export all KV prefixes (`trace`, `hit`, `recent`, `ua-agg`, `probe`, `botranges`, `repair`) into resumable NDJSON files under `migration-data/export/` (gitignored):

```sh
DENO_KV_ACCESS_TOKEN="<deno-token>" \
DENO_KV_URL="https://api.deno.com/v2/databases/<deno-kv-uuid>/connect" \
npm run migrate:export-deno -- --out migration-data/export --batch-size 500
```

If interrupted by network timeouts or rate limits, resume from `checkpoint.json`:

```sh
DENO_KV_ACCESS_TOKEN="<deno-token>" \
DENO_KV_URL="https://api.deno.com/v2/databases/<deno-kv-uuid>/connect" \
npm run migrate:export-deno -- --out migration-data/export --resume
```

> **Note:** Record the `maxTs` timestamp printed in `migration-data/export/summary.json` — you will use it in Step 7 for the post-cutover delta catch-up.

## 4. Convert NDJSON to D1-safe SQL chunks

Generate chunked SQL statements capped at 90 KB per statement (within D1's 100 KB limit), 4 MB per file, without `BEGIN`/`COMMIT` transactions, with redacted headers and `ip_source = NULL` preserved on historical Deno records so `npm run backfill-verify` continues applying `storedIpSource` provenance checks:

```sh
npm run migrate:build-sql -- --in migration-data/export --out migration-data/sql
```

## 5. Rehearse locally against SQLite

Before writing to production D1, load and verify the generated SQL against a throwaway local SQLite database:

```sh
npm run migrate:import -- --sqlite migration-data/rehearsal.sqlite --sql-dir migration-data/sql
npm run migrate:verify -- --export-dir migration-data/export --sqlite migration-data/rehearsal.sqlite
```

Confirm `"ok": true` (rendered as `[verify] OK against sqlite:...`) and zero errors before proceeding. Remove `migration-data/rehearsal.sqlite` once verified.

## 6. Import into remote Cloudflare D1 and verify

1. Execute all SQL chunks against remote D1:
   ```sh
   npm run migrate:import -- --remote --sql-dir migration-data/sql
   ```
   If a chunk fails midway, resume cleanly from that 1-based chunk index (chunks use `INSERT OR REPLACE` / `ON CONFLICT` and are idempotent):
   ```sh
   npm run migrate:import -- --remote --sql-dir migration-data/sql --from <chunk-number>
   ```
2. Verify row counts, aggregate totals, and sampled trace/hit fidelity against remote D1:
   ```sh
   CLOUDFLARE_ACCOUNT_ID="<account-id>" \
   CLOUDFLARE_D1_DATABASE_ID="<database-id>" \
   CLOUDFLARE_API_TOKEN="<api-token>" \
   npm run migrate:verify -- --export-dir migration-data/export
   ```

## 7. Deploy Worker, verify on `workers.dev`, and cut over DNS

1. Deploy the Worker:
   ```sh
   npm run deploy
   ```
2. Check `/api/health` on the `*.workers.dev` URL (`build` populated from `CF_VERSION_METADATA.id` and `repair.expected === true`), then run the on-demand live browser probe loop:
   ```sh
   curl -fsS https://<worker-subdomain>.workers.dev/api/health
   node tools/prod-probe-loop.ts --origin https://<worker-subdomain>.workers.dev
   ```
3. Cut over the custom domain `uatracer.com` to Cloudflare Workers (or update DNS to Cloudflare Custom Domain configured in `wrangler.jsonc`).

## 8. Post-cutover delta catch-up & verification

Any traces hitting Deno Deploy during DNS propagation can be merged without overwriting new Cloudflare traces:

1. Take `maxTs` from the first export's `summary.json` (subtract e.g. `60000` ms overlap for safety):
   ```sh
   DENO_KV_ACCESS_TOKEN="<deno-token>" \
   DENO_KV_URL="https://api.deno.com/v2/databases/<deno-kv-uuid>/connect" \
   npm run migrate:export-deno -- --out migration-data/delta --since-ts <overlap-ms>
   ```
2. Build delta SQL, import into remote D1, reconcile trace stats, and verify with `--allow-extra`:
   ```sh
   npm run migrate:build-sql -- --in migration-data/delta --out migration-data/delta-sql
   npm run migrate:import -- --remote --sql-dir migration-data/delta-sql
   CLOUDFLARE_ACCOUNT_ID="<account-id>" \
   CLOUDFLARE_D1_DATABASE_ID="<database-id>" \
   CLOUDFLARE_API_TOKEN="<api-token>" \
   npm run backfill
   CLOUDFLARE_ACCOUNT_ID="<account-id>" \
   CLOUDFLARE_D1_DATABASE_ID="<database-id>" \
   CLOUDFLARE_API_TOKEN="<api-token>" \
   npm run migrate:verify -- --export-dir migration-data/delta --allow-extra
   ```
3. Verify production health externally:
   ```sh
   npm run deploy:check
   ```
4. Once traffic and cron repair runs settle on Cloudflare Workers, decommission the old Deno Deploy project.
