# Gate speed budget

ua-tracer runs on **Cloudflare Workers + Cloudflare D1** (`server.ts` entrypoint) and verifies via
**Biome** formatting + linting, **TypeScript** (`tsc --noEmit`), and **Vitest** against an
in-memory SQLite D1 adapter (`tests/testenv.ts`).

## Tiers and budgets

| Tier              | Command                                     | Budget                  | Notes                                                                    |
| ----------------- | ------------------------------------------- | ----------------------- | ------------------------------------------------------------------------ |
| Fast              | `npm run test:fast` (`= npm run check:fast`)| **<= 60 s** (fleet R2)  | `npm run check:all` + 2 gate guards + affected fast suites (~1–2 s warm) |
| Full              | `npm run test:full` (`= npm run check`)     | **<= 300 s** (fleet R1) | `check:all` + guards + all 23 fast suites + headless Chrome (~5 s total) |
| Changed file only | `npm run test:file -- tests/<suite>.ts`     | —                       | Single-suite iteration via Vitest                                        |

Both tiers run `npm run check:all` (`fmt:check` + `lint:check` + `typecheck`). On an empty delta,
`tools/fast-gate.sh` runs all 23 fast suites + guards (skipping headless Chrome).

### On-demand live scripts (never in any gate tier)

- **`tools/prod-probe-loop.ts`** drives headless Chrome against a live deployment and verifies every
  probe type end-to-end (`node tools/prod-probe-loop.ts [--origin <url>]`). Evidence lands in
  gitignored `artifacts/prod-probe-loop/`.
- **`tools/export-deno-kv.ts`** streams historical Deno KV records using Deno's `--unstable-kv` API
  (`npm run migrate:export-deno`). It is excluded from `tsconfig.json` and checked with
  `deno check --unstable-kv tools/export-deno-kv.ts`.

Both scripts map explicitly to `tests/gate_mapping_test.ts` and are asserted absent from all
automated gate runs.

```sh
# Install fast-gate hook for fleet-check
cp -n ~/.fleet/check.conf ~/.fleet/check.conf.bak
bash tools/check-cmd.sh --install
```

## Suites

| Suite                              | Covers                                                                                                                                    |
| ---------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `tests/unit_format_test.ts`        | `escapeHtml`, `fmtTs`, `fmtDelta`, `clientIp`, `ipv4ToInt`, `cidrContains4`, `ipv6ToBigInt`, `cidrContains6`, `uaHeadline`                |
| `tests/unit_keys_test.ts`          | `normUa` bounds, `hitIdFor` ordering, newest-first D1 scans, `EXPLAIN QUERY PLAN` index regression checks                                 |
| `tests/unit_bot_test.ts`           | `classifyBot`: IPv4 + IPv6 CIDRs across 14 feeds + FCrDNS, IPv4-mapped normalization, fail-closed timeouts, DB cache reset              |
| `tests/signals_test.ts`            | RFC 9421 Web Bot Auth parsing & SSRF-safe Ed25519 verification, datacenter/header anomaly detection, agent family grouping                |
| `tests/unit_views_test.ts`         | HTML & SVG renderers (`/`, `/traces`, `/trace/*`, `/reports`, `/security`, `/agent/*`, `/compare`, OG SVGs), XSS escaping, `PROBE_KINDS`  |
| `tests/unit_probes_test.ts`        | Probe URLs (`/r/` & `/r-disallowed/`), CSS escaping, WOFF2, PNGs, `Speculation-Rules`, Markdown alt, Wasm/Worker/`js-delayed`             |
| `tests/storage_behaviour_test.ts`  | Atomic `db.batch` hit folding, `ua_aggregates`, `recorded-alone` fallback + `npm run backfill` repair, payload caps, reserved evidence    |
| `tests/security_probes_test.ts`    | 6-category 404 recon classifier, hourly/IP/path burst dedup, hourly series, campaigns, CSV safety, 30-day pruning, `OPTIONS` exclusion    |
| `tests/reports_test.ts`            | Multi-filter `queryTraces`, family/filtered capability heatmap, agent scorecards, comparisons, cohorts, ASN spoofing, daily rollups         |
| `tests/backfill_test.ts`           | Recomputing trace counts from `hits`, verdict preservation, settle-window deferral, `ua_aggregates` reconciliation, idempotency           |
| `tests/backfill_verified_test.ts`  | `storedIpSource` for Cloudflare `ip_source` vs legacy `NULL`, withholding forged `verified` badges, preserving hit counters               |
| `tests/changes_test.ts`            | Verified-only capability change detector, v2 probe-age guard, historical scan, Atom XML feed, email double opt-in & HMAC webhooks         |
| `tests/cron_test.ts`               | `handleScheduledRepair` `UA_TRACER_CRON` guard, daily rollup refresh, probe TTL pruning, `repair_status`, `repairHealth`, `/api/health`   |
| `tests/http_test.ts`               | Routing, security headers, CSP (`'wasm-unsafe-eval'`), `/robots.txt` trap, `Speculation-Rules`, `/security`, `/agent/*`, `/compare`, OGs  |
| `tests/scale_and_profiles_test.ts` | Multi-profile crawler tier separation (CLI, social, JS-off, JS-on, robots-ignoring) + 5,000-row SQLite scale & `EXPLAIN QUERY PLAN` check |
| `tests/deploy_check_test.ts`       | `deploy-check.ts`: build payload readings, exit codes, loop sampling bounds via injected `fetchImpl`                                      |
| `tests/migration_test.ts`          | Deno KV NDJSON -> chunked D1 SQL (<90KB, no transactions) -> SQLite import & verify parity, delta merge, legacy provenance, `RemoteD1`   |
| `tests/fabric_test.ts`             | `/_fabric`: discovery, source snapshot, change proposals, inbox, owner token, caps, retention, no raw addresses                            |
| `tests/third_party_test.ts`        | Third-party fetch probes on the second origin: secrets, CORS and framing headers, one row per kind, CSP scope, redirect kept, owner-only report |
| `tests/platform_apis_test.ts`      | Platform API and automation check: page script in a fake page, accepted answers, nothing about the visitor stored, report columns, escaping |
| `tests/api_calls_test.ts`          | Page API shims: what is noted and sent in a fake page, accepted answers, nothing about the visitor stored, report, escaping |
| `tests/markdown_test.ts`           | Markdown pages: Accept rules, `.md` addresses, conversion and escaping, link tests, visit tags, trace page and owner report, HTML rates unaffected |
| `tests/agent_ready_test.ts`        | Discovery files: every one served and recorded, links that resolve, OpenAPI against the real APIs, skill digest; public MCP server in both protocol eras, refusals, no addresses |
| `tests/gate_mapping_test.ts`       | Affected-path dispatcher fail-closed checks, doc table parity, Biome fmt coverage, reserved evidence namespace, `THREAT_MODEL.md` audit   |
| `tests/gate_config_test.ts`        | `tools/check.conf` + `tools/check-cmd.sh` + `package.json` scripts + documented `npm run` command verification                            |
| `tests/browser_journey_test.ts`    | **Full tier, CI, or self-change** — headless Chrome over loopback bridge verifies 46 probe kinds (incl. SSE, `<a ping>`, Wasm, Worker, cookies) |

## Affected-path mapping

`tools/fast-gate.sh` maps changed files to suites (`--map <path>` / `--dry-run`):

| Changed path                                                                                                                                                       | Suites                                                                                                          |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------- |
| `server.ts`, `tests/testenv.ts`                                                                                                                                    | every non-browser suite                                                                                         |
| `storage.ts`                                                                                                                                                       | `unit_keys_test`, `storage_behaviour_test`, `signals_test`, `backfill_test`, `backfill_verified_test`, `reports_test`, `http_test` |
| `d1-client.ts`                                                                                                                                                     | `unit_keys_test`, `storage_behaviour_test`, `migration_test`                                                    |
| `bot-verification.ts`                                                                                                                                              | `unit_bot_test`, `signals_test`, `unit_format_test`, `backfill_verified_test`, `http_test`                      |
| `signals.ts`                                                                                                                                                       | `signals_test`, `http_test`, `scale_and_profiles_test`                                                          |
| `probes.ts`                                                                                                                                                        | `unit_probes_test`, `http_test`, `storage_behaviour_test`                                                       |
| `security-probes.ts`                                                                                                                                               | `security_probes_test`, `reports_test`, `cron_test`, `http_test`                                                |
| `snapshots.ts`                                                                                                                                                    | `reports_test`, `cron_test`, `http_test`                                                                         |
| `robots-scorecard.ts`                                                                                                                                             | `reports_test`, `http_test`                                                                                      |
| `capabilities.ts`                                                                                                                                                 | `reports_test`, `http_test`                                                                                      |
| `realtime.ts`                                                                                                                                                     | `unit_views_test`, `http_test`                                                                                   |
| `spoof-alerts.ts`                                                                                                                                                 | `changes_test`, `cron_test`, `http_test`                                                                         |
| `test-links.ts`                                                                                                                                                   | `http_test`                                                                                                      |
| `rdns.ts`                                                                                                                                                         | `unit_bot_test`, `cron_test`, `http_test`                                                                        |
| `public-ip.ts`                                                                                                                                                    | `http_test`, `reports_test`, `security_probes_test`, `unit_views_test`                                           |
| `dataset.ts`                                                                                                                                                      | `cron_test`, `http_test`                                                                                         |
| `third-party.ts`                                                                                                                                                  | `third_party_test`, `fabric_test`, `http_test`                                                                  |
| `platform-apis.ts`                                                                                                                                                | `platform_apis_test`, `fabric_test`, `unit_probes_test`, `http_test`                                            |
| `api-calls.ts`                                                                                                                                                    | `api_calls_test`, `fabric_test`, `unit_probes_test`, `http_test`                                            |
| `markdown.ts`                                                                                                                                                      | `markdown_test`, `reports_test`, `changes_test`, `http_test`                                                    |
| `markdown-probes.ts`                                                                                                                                               | `markdown_test`, `fabric_test`, `http_test`                                                                     |
| `agent-ready.ts`, `public-mcp.ts` | `agent_ready_test`, `fabric_test`, `http_test` |
| `fabric.ts`, `fabric-admin.ts`, `fabric-access.ts`, `fabric-mcp.ts`, `tools/fabric-build.mjs`                                                                                                            | `fabric_test`, `http_test`                                                                                      |
| `reports.ts`                                                                                                                                                       | `reports_test`, `http_test`, `scale_and_profiles_test`                                                          |
| `views.ts`                                                                                                                                                         | `unit_views_test`, `unit_format_test`, `reports_test`, `http_test`                                              |
| `crons.ts`                                                                                                                                                         | `cron_test`, `http_test`, `gate_mapping_test`                                                                   |
| `changes.ts`                                                                                                                                                       | `changes_test`, `cron_test`, `unit_views_test`, `http_test`                                                     |
| `backfill.ts`, `tools/run-backfill.ts`                                                                                                                             | `backfill_test`                                                                                                 |
| `backfill-verified.ts`                                                                                                                                             | `backfill_verified_test`, `unit_bot_test`, `cron_test`                                                          |
| `tools/run-backfill-verified.ts`                                                                                                                                   | `backfill_verified_test`                                                                                        |
| `deploy-check.ts`                                                                                                                                                  | `deploy_check_test`                                                                                             |
| `migrations/*`                                                                                                                                                     | `unit_keys_test`, `storage_behaviour_test`, `security_probes_test`, `reports_test`, `migration_test`, `changes_test` |
| `tools/migration-lib.ts`, `tools/deno-kv-to-d1.ts`, `tools/import-d1.ts`, `tools/verify-migration.ts`                                                              | `migration_test`                                                                                                |
| `tools/prod-probe-loop.ts`, `tools/export-deno-kv.ts`                                                                                                              | `gate_mapping_test`                                                                                             |
| `tests/<suite>.ts`                                                                                                                                                 | that suite                                                                                                      |
| `tests/browser_journey_test.ts`                                                                                                                                    | `browser_journey_test` (run via `npm run test:browser`)                                                         |
| `package.json`, `package-lock.json`, `tsconfig.json`, `biome.json`, `vitest.config.ts`, `wrangler.jsonc`, `deno.json`, `tools/*`, `README.md`, `AGENTS.md`, `THREAT_MODEL.md`, `docs/*`, `LICENSE`, `.gitignore`, `.github/workflows/*` | `gate_mapping_test`                                                                                             |
| anything else                                                                                                                                                      | **fails closed (exit 2)**, naming the file                                                                      |

## Hermeticity

- `tests/testenv.ts` backs D1 with `createSqliteD1(":memory:")` and blocks `globalThis.fetch` so any
  unmocked outbound call fails immediately.
- `tests/browser_journey_test.ts` bridges an ephemeral `127.0.0.1` Node `http.Server` to `handler`,
  stores its temporary Chrome profile under gitignored `artifacts/`, and tears down in `finally`.
- No suite imports another suite file; `clearDb()` resets all tables and the bot CIDR cache.
