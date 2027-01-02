# AGENTS.md — ua-tracer

Read this before changing anything. It describes what this repo **is at this tip** and the gate your
change must pass. Product detail (probe semantics, user-facing behaviour) is in
[README.md](README.md); gate budgets, the mapping table and timings are in
[docs/speed.md](docs/speed.md); historical Deno KV cutover steps are in
[docs/cloudflare-migration.md](docs/cloudflare-migration.md).

ua-tracer answers "when a user agent fetches a page, what does it actually fetch and does it run the
JS?" by minting a trace per homepage load and serving probe assets that only a real engine reaches.
Live at uatracer.com, **Cloudflare Workers + Cloudflare D1** (`wrangler.jsonc`).

## Layout

The **entrypoint is `server.ts`** (exported `handler` + Cloudflare Worker `default` export with
`fetch` and `scheduled`). All runtime Worker modules (`server.ts`, `storage.ts`,
`bot-verification.ts`, `public-ip.ts`, `signals.ts`, `probes.ts`, `security-probes.ts`, `reports.ts`, `snapshots.ts`, `robots-scorecard.ts`, `capabilities.ts`, `realtime.ts`, `views.ts`,
`crons.ts`, `changes.ts`, `spoof-alerts.ts`, `test-links.ts`, `rdns.ts`, `dataset.ts`, `fabric.ts`, `fabric-admin.ts`, `fabric-access.ts`, `fabric-mcp.ts`, `third-party.ts`, `platform-apis.ts`, `api-calls.ts`, `markdown.ts`, `markdown-probes.ts`, `agent-ready.ts`, `public-mcp.ts`, `backfill.ts`, `backfill-verified.ts`) are free of `node:*` imports so they bundle
cleanly for Cloudflare Workers. Node-only SQLite/REST adapters live in `d1-client.ts` and CLI
scripts live under `tools/` and `deploy-check.ts`. Every tracked top-level `.ts` module must appear
in `map_one()` in `tools/fast-gate.sh` and in the table below (`tests/gate_mapping_test.ts`
enforces both):

| Path                                  | What it is                                                                                                                                      |
| ------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `server.ts`                           | Worker entrypoint: routing, request/response semantics, edge caching, `/api/*`, security 404 sensor fallback, `handler`, `default.fetch`, `default.scheduled`. |
| `storage.ts`                          | D1 schema accessors, transactional `commitHit` batch, agent family grouping, header redaction & bounds, reserved evidence namespace. Pure Worker code. |
| `d1-client.ts`                        | Node-only D1 adapters (`createSqliteD1` over `node:sqlite`, `applySchema`, `createRemoteD1` REST client, `openCliD1`). Never imported by Worker.|
| `bot-verification.ts`                 | Published IPv4 + IPv6 CIDR verification (`verified` / `unverified` / `unverifiable`) across 14 feeds + D1-cached daily range refresh.            |
| `rdns.ts`                             | Forward-confirmed reverse-DNS verification (DNS-over-HTTPS) for crawlers that document a domain instead of IP ranges (Yandex, Baidu, Yahoo, Amazon, Telegram, X/Twitter); cached verdicts, hourly cron re-tagging. |
| `signals.ts`                          | RFC 9421 Web Bot Auth parsing & SSRF-safe Ed25519 verification plus datacenter/header anomaly detection. Pure Worker code (no `node:*`).        |
| `probes.ts`                           | Probe URL contract, memoized PNGs, CSS/JS/Wasm/Worker/module/manifest/Markdown/Speculation-Rules generators, `TRACE_LIVE_JS`, `PROBE_KINDS`.    |
| `security-probes.ts`                  | Unknown-404 recon classifier (6 categories), burst-deduplicated D1 writer, hourly spike series, campaigns, CSV export, 30-day pruning.           |
| `snapshots.ts`                        | `stats_snapshots` read-through cache: UA leaderboard, trace total and security summaries as one-row reads, refreshed every 5 min or by the cron. |
| `robots-scorecard.ts`                 | robots.txt compliance scorecard (`/robots-scorecard`, `/api/robots-scorecard`): trap fetches vs robots.txt requests per named bot, one snapshot row. |
| `capabilities.ts`                     | "Can bots use it?" table (`/capabilities`, `/api/capabilities`): feature support per verified bot family (fetching, JS, client hints, Web Bot Auth, politeness) plus optional `?add=` comparison columns, one snapshot row. |
| `realtime.ts`                         | Live realtime crawl observatory (`/realtime`, `/api/realtime`, `/static/realtime.js`): batched public telemetry snapshot, canvas world map, waterfall inspector. |
| `reports.ts`                          | Multi-filter trace queries, crawler capability heatmap, agent scorecards & comparisons, cohorts, ASN spoofing breakdown, daily rollups, CSV export. |
| `views.ts`                            | Pure HTML + inline SVG rendering (`homepageHtml`, `tracesPageHtml`, `traceDetailHtml`, `reportsPageHtml`, `/changes`, `/security`, `/agent/*`, `/compare`, OG SVGs). |
| `crons.ts`                            | Cloudflare Cron Trigger repair handler (`handleScheduledRepair`), rollup refresh, expired probe pruning, change detection dispatch, `/api/health` repair telemetry. |
| `changes.ts`                          | Verified-bot capability change detector, Atom XML feed builder (`/changes.xml`), double-opt-in email (`send_email`) & SSRF-safe HMAC webhook subscriptions. Pure Worker code. |
| `spoof-alerts.ts`                     | Hourly bot spoofing detector (claimed bot + ASN outside published ranges), `/spoofing`, `/spoofing.xml`, `/api/spoofing-alerts`, and delivery to subscribers on the `spoofing` topic. |
| `test-links.ts`                       | Private labelled test links: `/links` form, `POST /api/test-links`, `/?l={linkId}` visits tied to the link, private results at `/links/{viewToken}` and `/api/links/{viewToken}`. |
| `public-ip.ts`                        | Which client addresses may be served: only traces of bots verified against published IP ranges keep theirs; everything else is served as `[ip hidden]` (`publicTrace`, `publicTraceStats`, `hideIp`). |
| `dataset.ts`                          | Daily open dataset on R2 (`DATA` binding): anonymised gzipped NDJSON per UTC day + manifest + index, `/dataset` and `/data/v1/*`; `isDayArchived` gates D1 retention. |
| `fabric.ts`                           | Fabric protocol (`/_fabric`): source snapshot from the `ASSETS` binding (`tools/fabric-build.mjs`), change proposals, inbox, token-gated owner routes. Text and JSON only, never trace data. |
| `fabric-admin.ts`                     | The owner's page at `/_fabric/admin` and the agents' MCP tools at `/_fabric/admin/mcp`. No script; visitor text is escaped. `fabric.ts` checks the sign-in first. |
| `fabric-access.ts`, `fabric-mcp.ts`   | Checks a Cloudflare Access token; answers MCP over HTTP. Both are the same file on Paul's other Fabric sites. |
| `third-party.ts`                      | Third-party fetch probes served from `THIRD_PARTY_ORIGIN` (this Worker's `workers.dev` address) under `/tp/{id}/{secret}/`, their own `third_party_hits` table, and the owner's report at `/_fabric/admin/third-party`. |
| `platform-apis.ts`                    | Which platform APIs exist in each agent and signs of browser automation: the fixed lists, their part of `main.js`, the per-day, per-agent `platform_profiles` counts, and the owner's report at `/_fabric/admin/platform`. Names only, never values. |
| `api-calls.ts`                        | Shims in `main.js` that note which page APIs other scripts call (WebMCP, page reading, finding what can be clicked, acting): names, rounded counts and order only, one batch per visit, the per-day, per-agent `api_call_profiles` counts, and the owner's report at `/_fabric/admin/api-calls`. |
| `markdown.ts`                         | Which clients get Markdown (`prefersMarkdown`), the `.md` address of each page (`markdownPath`), and the HTML-to-Markdown conversion `handler` applies to every page. Pure, no imports. |
| `markdown-probes.ts`                  | The Markdown homepage and its link and image tests under `/md/{id}/{secret}/`, the visit tag on its links to real pages, `markdown_hits`, the trace page's section, and the owner's report at `/_fabric/admin/markdown`. |
| `agent-ready.ts`                      | Files that tell agents what the site offers: robots.txt with Content Signals, llms.txt, llms-full.txt, `/openapi.json`, `/.well-known/` catalogues, the MCP server card, the agent skill, and the pages' `Link` header. `API_OPERATIONS` is the one list of public JSON APIs. |
| `public-mcp.ts`                       | Public read-only MCP server at `/mcp`, for 2026-07-28 and older clients. Each tool reads one of the public JSON APIs, never D1. |
| `backfill.ts`                         | Recomputes trace stats & reconciles `ua_aggregates` in D1; imported by `crons.ts` and `tools/run-backfill.ts`.                                  |
| `backfill-verified.ts`                | Re-tags traces with IPv4/IPv6 CIDR verdicts respecting explicit `ip_source` vs legacy Deno provenance; imported by `crons.ts` and `tools/run-backfill-verified.ts`.|
| `deploy-check.ts`                     | Standalone deploy verification (`node deploy-check.ts`): samples `/api/health` for `CF_VERSION_METADATA.id`.                                      |
| `vitest.config.ts`                    | Vitest runner configuration (Node environment, `tests/*_test.ts`).                                                                               |
| `migrations/`                         | D1 SQL schema migrations (`0001_initial.sql`, `0002_rollups_and_signals.sql`, `0003_change_detector.sql`, `0004_stats_snapshots.sql`, `0005_probes_path_index.sql`, `0006_spoof_alerts.sql`, `0007_test_links.sql`, `0008_rdns_results.sql`, `0009_traces_filter_indexes.sql`, `0010_fabric.sql`, `0011_third_party_hits.sql`, `0012_platform_profiles.sql`, `0013_api_call_profiles.sql`, `0014_markdown_hits.sql`).                                    |
| `tools/`                              | Gate dispatchers (`fast-gate.sh`, `full-gate.sh`, `check.conf`, `check-cmd.sh`), Deno KV export/SQL/verify scripts, CLI backfill runners, and `tools/prod-probe-loop.ts`. |
| `tests/`                              | Vitest suites + `tests/testenv.ts` (hermetic `:memory:` SQLite D1 + fail-closed `globalThis.fetch` blocker).                                    |
| `docs/`                               | Gate budgets & mapping ([docs/speed.md](docs/speed.md)) and Deno KV cutover runbook ([docs/cloudflare-migration.md](docs/cloudflare-migration.md)).|
| `artifacts/`                          | Gitignored browser-journey output (screenshot, `summary.json`, throwaway Chrome profile).                                                       |
| `AGENTS.md`                           | Durable repository rules and module/gate contract.                                                                                              |

## The gate

| Tier        | Command                                   | Budget         | Who runs it                                                    |
| ----------- | ----------------------------------------- | -------------- | -------------------------------------------------------------- |
| Fast        | `npm run check:fast` (`= test:fast`)      | fleet R2, 60 s | Every lane, on every change (`fleet-check --fast`).            |
| Full        | `npm run check` (`= test:full`)           | fleet R1, 300s | **The merger only**, once per landing (`fleet-check --full`).  |
| One suite   | `npm run test:file -- tests/http_test.ts` | —              | While iterating.                                               |
| Guards only | `npm run test:guards`                     | —              | When touching the gate, config, docs, or `THREAT_MODEL.md`.    |

`npm run check:all` (`fmt:check` via Biome + `lint:check` via Biome + `tsc --noEmit`) runs in both
tiers. The tiers run across 26 suite files: 2 gate guards, 23 code suites, 1 real-browser journey
plus `tests/testenv.ts`.

`CHECK_CMD` in `tools/check.conf` is empty so `fleet-check` auto-detects `npm test` from
`package.json` `.scripts.test`. `CHECK_FAST_CMD="npm run check:fast"` is installed globally via
`bash tools/check-cmd.sh --install`.

### The map is the contract

`tools/fast-gate.sh` maps each changed path to affected suites and **fails closed** (exit 2) on any
unmapped path. A new top-level module, config file, or directory must be added to `map_one()` in
`tools/fast-gate.sh`, here, and in `docs/speed.md` in the same commit (`tests/gate_mapping_test.ts`
verifies all three):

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
| `crons.ts`                                                                                                                                                         | `cron_test`, `http_test`, `gate_mapping_test` (`/api/health` and scheduled repair contract)                     |
| `changes.ts`                                                                                                                                                       | `changes_test`, `cron_test`, `unit_views_test`, `http_test`                                                     |
| `backfill.ts`, `tools/run-backfill.ts`                                                                                                                             | `backfill_test`                                                                                                 |
| `backfill-verified.ts`                                                                                                                                             | `backfill_verified_test`, `unit_bot_test`, `cron_test`                                                          |
| `tools/run-backfill-verified.ts`                                                                                                                                   | `backfill_verified_test`                                                                                        |
| `deploy-check.ts`                                                                                                                                                  | `deploy_check_test`                                                                                             |
| `migrations/*`                                                                                                                                                     | `unit_keys_test`, `storage_behaviour_test`, `security_probes_test`, `reports_test`, `migration_test`, `changes_test` |
| `tools/migration-lib.ts`, `tools/deno-kv-to-d1.ts`, `tools/import-d1.ts`, `tools/verify-migration.ts`                                                              | `migration_test`                                                                                                |
| `tools/prod-probe-loop.ts`, `tools/export-deno-kv.ts`                                                                                                              | `gate_mapping_test` (on-demand live scripts; excluded from all automated tiers)                                 |
| `tests/<suite>.ts`                                                                                                                                                 | that suite (a changed browser suite runs the browser journey)                                                   |
| `package.json`, `package-lock.json`, `tsconfig.json`, `biome.json`, `vitest.config.ts`, `wrangler.jsonc`, `deno.json`, `.gitignore`, `LICENSE`, `README.md`, `AGENTS.md`, `THREAT_MODEL.md`, `docs/*`, `tools/*`, `.github/workflows/*` | `gate_mapping_test`                                                                                             |
| anything else                                                                                                                                                      | **exit 2, fail closed**                                                                                         |

## Hermeticity (why a green gate means something)

- `tests/testenv.ts` creates an in-memory SQLite D1 database (`createSqliteD1(":memory:")` +
  `applySchema`) and replaces `globalThis.fetch` with a fail-closed stub so accidental live fetches
  fail immediately. Bot ranges are seeded directly into D1 (`seedBotRanges`).
- `tests/browser_journey_test.ts` bridges an in-process Node `http.Server` on `127.0.0.1` to
  `handler(...)` over `:memory:` D1, uses a throwaway Chrome profile under `artifacts/`, and closes
  Chrome in `finally`.
- Suites never import other suites so each Vitest file retains isolated module state.

## Cloudflare D1 schema

State lives in D1 (`migrations/0001_initial.sql`):

- `traces` — trace record + denormalized stats (`asset_count`, `js_ran`, `kinds_json`, `bot_name`,
  `verified_status`, `ip_source`, and `request.cf` columns). Indexed on `(ts DESC, id)` and
  `(norm_ua, ts DESC, id)`.
- `hits` — per-asset sub-requests (`cookie_sent` boolean, `timing_json`, redacted `headers_json`).
- `ua_aggregates` — per-UA running totals (`count`, `js_ran`), maintained atomically inside
  `commitHit`'s `db.batch([...])` SQLite transaction alongside the hit insert and trace counter update.
- `probes` — unsolicited well-known requests (`7`-day TTL, pruned hourly).
- `security_probes` — unknown-404 recon probes keyed uniquely on `(hour_bucket, ip, category, path)`
  for burst deduplication (`30`-day TTL, pruned hourly).
- `bot_ranges` & `repair_status` — cached CIDR lists and last scheduled repair status.
- `spoof_alerts` — one row per (claimed bot, ASN) spoofing burst, at most weekly per pair, with
  `notified_at` for delivery; `subscription_topics` opts a subscriber into them (`spoof-alerts.ts`).
- `test_links` & `test_link_traces` — labelled test links (random visit id + private view token,
  30-day expiry) and the traces minted through `/?l={linkId}` (`test-links.ts`).
- `rdns_results` — forward-confirmed reverse-DNS verdicts per (IP, bot), reused for 7 days (`rdns.ts`).
- `fabric_pull_requests` & `fabric_messages` — proposals and questions sent through `/_fabric`,
  deleted 180 days after their last activity (`fabric.ts`).
- `third_party_hits` — one row per (trace, kind) fetched from the third-party origin, plus an `offered` row
  per page that carried the probes (`third-party.ts`). Not part of `hits`, so no public page shows it.
- `platform_profiles` — visits counted per (day, agent, verdict, API answers, automation signs), with no
  address, time or user agent; a trace id only beside a definite automation sign (`platform-apis.ts`).
- `markdown_hits` — one row per (trace, link) requested after a Markdown homepage, plus a `served` row per
  Markdown homepage (`markdown-probes.ts`). Not part of `hits`; the trace page shows one visit's rows.
- `stats_snapshots` — precomputed JSON aggregates (UA leaderboard, trace total, security summaries)
  keyed by name, so shared stats cost one row read instead of a full scan (`snapshots.ts`).

## Request invariants

- Probes are `/r/{id}/{secret}/{asset}` (legacy `/r/{id}/{asset}` only for secretless traces). Wrong
  or missing secrets return **404 indistinguishable from not-found**.
- Verdict addresses come strictly from the Worker edge peer (`CF-Connecting-IP` passed as `peerIp`
  by `default.fetch`), never from forwarding headers. Cloudflare sets `x-forwarded-for` too, so new
  Cloudflare traces persist explicit `ip_source = 'peer' | 'claimed' | 'unknown'`; migrated Deno KV
  traces keep `ip_source = NULL` so `storedIpSource()` continues header provenance checks (`ua-tracer-4c9`).
- Client addresses are stored in full but served only through `public-ip.ts`. Any new page, API, feed
  or export that returns a trace, hit or scanner record must use it, never `ip` or raw headers.
- Reserved evidence namespace (`x-report-*`, `x-timing-*`, `x-payload-*`) is enforced solely in
  `storage.ts` via `clientHeaders()` + `withEvidence()` + `EVIDENCE_KEYS`; writing a literal reserved
  prefix in any other non-test `.ts` file fails `tests/gate_mapping_test.ts`.
- Unknown 404 fallthrough runs `classifySecurityProbe` only when `req.method !== "OPTIONS"` and
  never on `/r/...`, `/trace/...`, or well-known routes.
- A `/.well-known/` path, `/ai.txt`, `/humans.txt` or `/security.txt` with no file behind it is a 404,
  recorded in `probes` like the files that exist. A new public JSON API needs an entry in
  `API_OPERATIONS` (`agent-ready.ts`), which writes both `/openapi.json` and `/llms-full.txt`.
- `*.workers.dev` (and legacy `*.deno.net` / `*.deno.dev`) redirect `301` to `https://uatracer.com`,
  with `/api/health` exempt. On the host in `THIRD_PARTY_ORIGIN`, `/tp/*` and `/robots.txt` are answered
  by `handleThirdParty` first, without the site's own security headers.
- Every HTML page has a Markdown version: at its own address when `prefersMarkdown` says so (`Vary: Accept`),
  and at `{page}.md`. `handler` converts after the edge cache, which holds only HTML. The homepage is the
  exception: `handleHomepage` writes its own Markdown, and a Markdown visit is left out of the
  HTML feature rates (`capabilities.ts`, `changes.ts`, drift in `reports.ts`).
- `allowedMethodsFor()` handles `OPTIONS` (`204` + `Allow`) and `405` + `Allow` centrally above
  dispatch, leaving unknown paths as `404` without `Allow` and `/api/health` unrestricted.

## Local development

```sh
npm run dev              # wrangler dev
npm run db:migrate:local # apply D1 schema to local Wrangler state
npm run backfill         # recompute trace stats & ua_aggregates
npm run backfill-verify  # re-tag traces with IPv4/IPv6 CIDR verification
npm run deploy           # deploy to Cloudflare Workers
```
