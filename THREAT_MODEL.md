# THREAT_MODEL.md — ua-tracer

Re-derived for Cloudflare Workers + Cloudflare D1 (`CF_VERSION_METADATA`, wrangler.jsonc:11). Every
claim below is grounded in the current source with `file:line` refs, and the refs are checked: a
guard in `tests/gate_mapping_test.ts` fails if a cited line leaves its file, if a cited range no
longer contains the symbol its sentence names, or if a single-line citation's named symbol is no
longer beside it - so drift surfaces as a red gate rather than as a stale pointer. Update this file
whenever a trust boundary, input surface or mitigation moves. It is the guarded counterpart to
[README.md](README.md); gate mechanics live in [docs/speed.md](docs/speed.md); AGENTS.md states the
request invariants in prose.

## 1. System overview

ua-tracer answers "when a user agent fetches a page, what does it actually fetch and does it run the
JS?". It runs on Cloudflare Workers + Cloudflare D1 (live at uatracer.com):

- `server.ts` is the Worker entrypoint exporting `fetch` and `scheduled` (calling
  `handleScheduledRepair`, server.ts:2627) around `routeHandler` (server.ts:2355; wrapped by
  `handler`, server.ts:2597). It routes every request, mints one trace per homepage GET, serves
  probe assets under `/r/{id}/{secret}/{asset}` and disallowed-trap assets under
  `/r-disallowed/{id}/{secret}/trap.png` (plus range-capable media via `rangeMediaResponse`,
  server.ts:295, and one-shot `WebSocketPair` upgrades, server.ts:935), captures edge metadata via
  `extractCfMeta` (server.ts:249), verifies RFC 9421 headers via `verifyWebBotAuth`
  (signals.ts:522), detects anomalies via `detectTraceAnomalies` (signals.ts:792), records
  unknown-404 recon probes via `logSecurityProbe` (security-probes.ts:235), exposes `/changes`,
  `/changes.xml`, `/api/changes`, `/api/subscriptions` (`handleApiSubscriptions`, server.ts:2013),
  `/changes/confirm/{token}`, and `/changes/unsubscribe/{token}`, and caches only public read-only
  analytics/OG/about/change-feed endpoints via `edgeCached` (server.ts:436).
- `storage.ts` persists traces, hits, aggregates and probe logs in Cloudflare D1 (`TraceRecord`
  schema at storage.ts:228, `TraceStats` at storage.ts:244), committing hits atomically via
  `commitHit` (storage.ts:837).
- `bot-verification.ts` classifies claimed bots against operator-published IPv4 (`cidrContains4`,
  bot-verification.ts:128) and IPv6 (`cidrContains6`, bot-verification.ts:188) CIDR ranges across 13
  feeds (`BOT_RANGE_SOURCES`, bot-verification.ts:12-81).
- `signals.ts` parses & cryptographically verifies RFC 9421 Web Bot Auth signatures (`parseWebBotAuth`,
  signals.ts:273; `isSafePublicHttpsUrl`, signals.ts:306) and computes datacenter/header anomalies.
- `security-probes.ts` classifies (`classifySecurityProbe`, security-probes.ts:202), aggregates into
  campaigns (`securityProbeCampaigns`, security-probes.ts:526), and exports bounded unknown-404
  reconnaissance traffic (`securityProbesToCsv`, security-probes.ts:645).
- `reports.ts` executes bounded read-only analytical SQL queries (`queryTraces`, reports.ts:114),
  family profiles (`agentProfileReport`, reports.ts:804), comparisons (`compareAgentsReport`,
  reports.ts:934), cohorts (`cohortDailySeries`, reports.ts:1148), ASN spoofing (`asnSpoofingBreakdown`,
  reports.ts:1217), media/Client-Hint/actuation summaries (`mediaEnvironmentBreakdown`,
  reports.ts:1624), daily rollups (`refreshDailyRollups`, reports.ts:1310), and CSV exports
  (`tracesToCsv`, reports.ts:753).
- `changes.ts` detects significant verified-bot capability shifts (`detectCapabilityChanges`,
  changes.ts:618; `scanHistoricalChanges`, changes.ts:658), renders `/changes.xml` (`changesAtomXml`,
  changes.ts:895), validates & confirms opt-in email and webhook subscriptions (`createSubscription`,
  changes.ts:1163; `confirmSubscription`, changes.ts:1455; `unsubscribeByToken`, changes.ts:1483),
  and dispatches digests and HMAC-signed webhooks (`dispatchChangeNotifications`, changes.ts:1574).
- `views.ts` renders all HTML and dynamic `1200×630` OpenGraph SVG cards (`homepageHtml`,
  views.ts:870; `aboutPageHtml`, views.ts:3976; `changesPageHtml`, views.ts:4097; `traceOgSvg`,
  views.ts:3820; `agentOgSvg`, views.ts:3918); `probes.ts` generates probe assets and the external
  live-poller script `TRACE_LIVE_JS` (probes.ts:639).
- `crons.ts` runs the hourly D1 snapshot-repair, rollup, change-detection, and notification pass via
  `handleScheduledRepair` (crons.ts:297) when `UA_TRACER_CRON` is enabled (wrangler.jsonc:14).
  `backfill.ts` / `backfill-verified.ts` are operator-run maintenance CLIs wired through `d1-client.ts`
  (`createRemoteD1`, d1-client.ts:289); `tools/export-deno-kv.ts`, `tools/deno-kv-to-d1.ts`,
  `tools/import-d1.ts`, and `tools/verify-migration.ts` migrate historical Deno KV state into D1;
  `deploy-check.ts` probes live deploys; `tools/prod-probe-loop.ts` is an on-demand headless Chrome
  verifier against live.
- No login accounts or admin surface: every trace/report/change endpoint is public by design, while
  alert subscription addresses, webhook URLs, tokens, and HMAC secrets stay private in D1 and
  credential-shaped trace headers are redacted before storage (`SENSITIVE_HEADER_NAME`, storage.ts:6-7).

## 2. Trust boundaries and actors

```
Anonymous internet client (any UA, any headers, any cookie, any URL, any POST body)
        │  HTTPS
        ▼
Cloudflare Edge (`CF-Connecting-IP` / `request.cf`)
        │
        ▼
Worker `routeHandler` / `handler` (server.ts:2355) ──► Cloudflare D1 (`traces`, `hits`, rollups, `capability_changes`, `change_subscriptions`)
        │                                                    ▲
        ├──► `getBotRanges` feeds (HTTPS GET, bot-verification.ts:283)
        ├──► `refreshBotRanges` same feeds, hourly cron, keeps them off the request path (bot-verification.ts:245)
        ├──► `verifyWebBotAuth` JWKS (`isSafePublicHttpsUrl`, signals.ts:306)
        ├──► Cloudflare Email Sending `send_email` (double opt-in alerts, wrangler.jsonc:36)
        ├──► Public HTTPS webhooks (`validateWebhookUrl`, changes.ts:974 + `signWebhookPayload`, changes.ts:1029)
        └──► `views.ts` HTML, `/changes.xml`, `/og/*.svg`, & read-only `/api/*` JSON/CSV (redacted headers, zero subscriber PII)

Operator workstation ──► Wrangler / D1 migration / backfill CLIs (`createRemoteD1`, d1-client.ts:289)
Test harness (local/CI) ──► loopback HTTP bridge ──► `:memory:` SQLite (`applySchema`, d1-client.ts:171)
```

Actors:

| Actor                                                                               | Trust                        | Notes                                                                                                       |
| ----------------------------------------------------------------------------------- | ---------------------------- | ----------------------------------------------------------------------------------------------------------- |
| Anonymous client                                                                    | **Untrusted**                | Chooses UA, headers, `Signature-Agent` claims, cookies, URL path, query filters, POST bodies, subscription targets. |
| Crawling UA's browser                                                               | **Untrusted**                | Executes first-party probe JS and Worker script we serve; beacons/timings are client-authored data.         |
| Bot-range feed operators (Google, OpenAI, Bing, Anthropic, Apple, Perplexity, etc.) | Trusted for verdict _inputs_ | Pinned HTTPS URLs (`BOT_RANGE_SOURCES`, bot-verification.ts:12-81); their feeds decide `verified`.          |
| Web Bot Auth operators (`Signature-Agent` directories)                              | Cryptographically checked    | Directory URL gated by `isSafePublicHttpsUrl` (signals.ts:306) & checked by `verifyWebBotAuth` (signals.ts:522). |
| Webhook endpoints                                                                   | **Untrusted outbound target**| Validated by `validateWebhookUrl` (changes.ts:974), pinged live with `redirect: "error"`, signed via HMAC. |
| Cloudflare Edge runtime                                                             | Trusted infrastructure       | Supplies `CF-Connecting-IP` (`trustedPeerIp`, server.ts:233) and `request.cf` (`extractCfMeta`, server.ts:249). |
| Operator (Paul)                                                                     | Trusted                      | Runs Wrangler deploys, D1 migrations, `backfill*` CLIs, and `tools/prod-probe-loop.ts`.                     |
| Test harness (local/CI)                                                             | Trusted, local only          | Blocks outbound fetch (`blockedFetch`, tests/testenv.ts:14) and binds `:memory:` SQLite (`applySchema`, tests/testenv.ts:24). |

## 3. Explicitly trusted (non-threats — do not flag these)

- **Edge peer address `CF-Connecting-IP`** (`trustedPeerIp`, server.ts:233): set by Cloudflare on
  every edge request (or left absent in unit tests without Cloudflare edge termination). It is the
  sole address `classifyBot` may trust for `verified`.
- **Cloudflare `request.cf` edge telemetry** (`extractCfMeta`, server.ts:249): runtime-supplied
  `asn`, `asOrg`, `country`, `colo`, `httpProtocol`, `tlsVersion`, `tlsCipher`, and `rttMs`. Bounded
  to fixed column sizes before storage.
- **Server-minted identifiers**: `shortId()` (storage.ts:566, `crypto.getRandomValues`, 12 bytes
  mapped onto a 62-char alphabet) and the per-trace secret minted beside it (`shortId`,
  storage.ts:566). Interpolating these into HTML or probe bodies is safe by construction.
- **Server-owned constants in templates**: `KIND_LABEL` (views.ts:1601), badge classes,
  `INLINE_STYLE` (views.ts:195), fixed route templates, build commit SHAs validated via
  `parseGitCommit` (views.ts:143), and static `/static/trace-live.js`
  (`TRACE_LIVE_JS`, probes.ts:639). Only client-derived values need escaping (invariant I3).
- **Inline `<style>` and `'wasm-unsafe-eval'` in the baseline CSP**: `securityHeaders`
  (server.ts:272-287) intentionally enables `style-src 'self' 'unsafe-inline'` for probe instrumentation
  and `'wasm-unsafe-eval'` (server.ts:277) so first-party `jsBody` (probes.ts:294) can compile a
  fixed tiny WebAssembly module as a probe without enabling `unsafe-eval`.
- **Edge caching on public pages & analytics only**: `edgeCached` (server.ts:436) caches only `GET`
  responses on public non-secret aggregate/view routes (`/about`, `/reports`, `/changes`,
  `/changes.xml`, `/security`, `/agent/*`, `/compare`, `/traces`, `/api/stats`, `/api/traces`,
  `/api/security-probes`, `/api/changes`, `/api/agent/*`, `/og/*`) keyed with any active build
  version (and, for `/traces` and the two list APIs, only the query parameters the handler reads),
  never `/`, `/trace/{id}`, `/r/*`, `/api/subscriptions`, `/changes/confirm/*`,
  `/changes/unsubscribe/*`, or `/api/health`. `/` itself is never cached (it mints a per-visit
  trace and secret); only its shared recent-traces list and UA leaderboard are memoised as JSON
  under a same-origin `/__edge-data/*` cache key that no route serves.
- **Operator-local execution**: `npm run backfill*`, `deploy:check`, migration scripts, and tests
  (`applySchema`, tests/testenv.ts:24). Local tests run with outbound HTTP fetch disabled
  (`blockedFetch`, tests/testenv.ts:14).
- **`tools/prod-probe-loop.ts` — on-demand live browser harness** (in no gate tier): spawns a local
  Chrome (`CHROME`, tools/prod-probe-loop.ts:39) via `launchChrome` (tools/prod-probe-loop.ts:125),
  evaluates probe state over loopback CDP (`Runtime.evaluate`, tools/prod-probe-loop.ts:236), and
  writes artifacts under `ARTIFACT_DIR` (tools/prod-probe-loop.ts:38). Creates ordinary public
  traffic on demand only.
- **`tests/browser_journey_test.ts` — in-process browser journey** (full gate only): spawns Chrome
  with a throwaway dir named `chrome-profile-` (tests/browser_journey_test.ts:291), navigates only
  its local loopback bridge via `Page.navigate` (tests/browser_journey_test.ts:326), and inspects
  DOM state via `Runtime.evaluate` (tests/browser_journey_test.ts:338).
- **`/api/health`, `/health`, and `/healthz` status disclosures** (`repairHealth`, server.ts:2365-2380):
  exposes build ID, validated git commit metadata (`parseGitCommit`, views.ts:143), repair
  timestamps, and `REPAIR_ENV_VAR` readiness (`crons.ts`, crons.ts:21) — deliberately
  non-secret deploy-verification signals.
- **Probe assets served for unknown traces** (`handleAsset`, server.ts:709): returning fixed
  recognized probe bodies for an unstored trace id allows zero-state bot probing while writing zero
  rows (`logHit`, storage.ts:985).

## 4. Untrusted attack surfaces

### 4.1 Claimed User-Agent, family slugs, and query/filter parameters

- Recorded on traces, hits, probes, and security probes; indexed/truncated via `normUa`
  (storage.ts:580) and `MAX_TRACE_UA_CHARS` (storage.ts:593) inside `boundSeedRecord` (storage.ts:645).
- Rendered on every public HTML page and SVG card exclusively via `escapeHtml` (views.ts:86).
- `/agent/{slug}` and `/og/agent/{slug}.svg` reject anything outside the curated `KNOWN_AGENT_FAMILIES`
  allowlist (`resolveAgentFamilyBySlug`, storage.ts:192) with 404 before querying D1.
- Report/list endpoints (`/traces`, `/reports`, `/changes`, `/security`, `/compare`, `/api/*`) validate
  enums, coerce positive integer limits, and use parameterized SQL bindings (`queryTraces`, reports.ts:114;
  `listCapabilityChanges`, changes.ts:821; `recentSecurityProbes`, security-probes.ts:338) — never string
  interpolation into SQL.
- CSV downloads (`tracesToCsv`, reports.ts:753; `securityProbesToCsv`, security-probes.ts:645) pass
  every cell through formula neutralization (`csvCell`, reports.ts:743) prefixing `=`, `+`, `-`, `@`,
  `\t`, `\r` with `'`.
- Claimed UAs drive bot classification via `BOT_RANGE_SOURCES` (bot-verification.ts:12-81) and
  `UNVERIFIABLE_BOTS` (bot-verification.ts:83), so spoofing yields `unverified` or `unverifiable`
  via `classifyBot` (bot-verification.ts:339).

### 4.2 Claimed addresses: `x-forwarded-for`, `x-real-ip`

- Cloudflare sets `x-forwarded-for` alongside client forwarding chains. Therefore:
  - `trustedPeerIp` (server.ts:233) accepts only `CF-Connecting-IP` (normalized). `clientIp`
    (server.ts:239) falls back to forwarding headers solely for display context, while `ipSource`
    (server.ts:1092-1096) records `"peer"`, `"claimed"`, or `"unknown"` on the trace.
  - Verdicts pass `trustedPeerIp` directly to `classifyBot` (bot-verification.ts:339); missing
    peer IPs yield `unverifiable`, never `unverified`.
  - Both IPv4 (`ipv4ToInt`, bot-verification.ts:109; `cidrContains4`, bot-verification.ts:128) and
    IPv6 (`ipv6ToBigInt`, bot-verification.ts:161; `cidrContains6`, bot-verification.ts:188) peers are
    normalized identically (including IPv4-mapped `::ffff:` addresses).
  - `runBackfillVerified` (backfill-verified.ts:56) inspects `storedIpSource`
    (backfill-verified.ts:33) and `sameAddress` (backfill-verified.ts:23), refusing to republish
    `verified` when the address came from a forwarding header or cannot be proven peer-sourced.
- Accepted residual: claimed forwarding addresses may be stored up to `MAX_TRACE_IP_CHARS`
  (storage.ts:594) and shown with provenance, never trusted as verdict inputs.

### 4.3 Probe URL segments: `/r/{id}[/{secret}]/{asset}` & `/r-disallowed/` trap

- **Method contract**: `allowedMethodsFor` (server.ts:2170) runs before route handlers, answering
  `OPTIONS` with `204` + `Allow` and unsupported methods with `405` + `Allow` without touching D1 or
  reflecting request details. `/api/health`, `/health`, and `/healthz` are exempt above the gate.
- `handleAsset` (server.ts:709), `handleTrace` (server.ts:1391), and `handleOgTrace` (server.ts:1855)
  validate `id` and `secret` against `PROBE_SEGMENT` (server.ts:606) before any D1 query or body synthesis.
- `storedSecret` (server.ts:733-742) enforces per-trace secrets identically on `/r/`,
  `speculation.json` (`speculationRulesBody`, probes.ts:731), `/ws` (`WebSocketPair`, server.ts:935),
  `clip.mp4` (`rangeMediaResponse`, server.ts:295), and `/r-disallowed/` trap requests, returning
  byte-identical 404s for wrong secrets or secretless URLs on secret-bearing traces.
- Valid `robots-disallowed` and `css-never` hits append `"robots-disallowed-fetched"` /
  `"css-media-trap-fetched"` (server.ts:837) via `appendTraceAnomalyFlag` (storage.ts:1139) only after
  secret verification passes.
- Generated assets (`assetBase`, probes.ts:8; `cssBody`, probes.ts:177; `printCssBody`, probes.ts:283;
  `jsBody`, probes.ts:294; `workerBody`, probes.ts:581; `disallowedAssetBase`, probes.ts:720;
  `markdownAltBody`, probes.ts:725) validate segments and apply `cssSafeSegment` (probes.ts:15) before
  emitting payloads.

### 4.4 Web Bot Auth (RFC 9421 headers) & SSRF surface

- Incoming `Signature-Agent`, `Signature-Input`, and `Signature` headers are untrusted attacker input
  parsed cleanly with size caps by `parseWebBotAuth` (signals.ts:273).
- Before outbound key discovery, `isSafePublicHttpsUrl` (signals.ts:306) rejects non-HTTPS schemes,
  `localhost`, `.local`, `.internal`, IPv4/IPv6 literals, credentials, and non-443 ports.
- `verifyWebBotAuth` (signals.ts:522) fails closed unless `tag="web-bot-auth"`, `signature-agent` is
  signed, `expires` is valid, and Web Crypto `Ed25519` verifies against the fetched JWK within 2.5 s.
- Anomaly classification (`detectTraceAnomalies`, signals.ts:792; `isDatacenterAsn`, signals.ts:729)
  is informational only and never modifies peer IP bot verification verdicts.

### 4.5 Trace cookie & `cookieSent` signal

- `handleHomepage` (server.ts:1067) always mints a fresh trace and sets `COOKIE_NAME` (`ua-tracer-trace`,
  server.ts:1087) with a 1-hour TTL solely to test sub-request cookie persistence; incoming
  `ua-tracer-trace` cookies are never reused to attach new visits to old traces.
- On probe sub-requests, `cookieSent` (server.ts:728) records only a boolean (`cookie` header
  contains `ua-tracer-trace=<id>`) via `logHit` (storage.ts:986) — raw cookie values are never stored,
  and `Cookie` stays redacted (`SENSITIVE_HEADER_NAME`, storage.ts:6-7).

### 4.6 POST bodies & arbitrary request headers / reserved evidence namespace

- POST probe reads (`csp-report`, `report`, `harness`, `webmcp-tool`, `agent-form`, `timing`) go
  through `readBoundedBody` (server.ts:486), rejecting >32 KiB payloads with `413` (`payloadTooLarge`,
  server.ts:524) before parsing. `boundTiming` (server.ts:571) projects timing entries and
  `parseAgentFormPayload` (server.ts:654) projects form fields onto bounded schemas.
- Request headers enter trace/hit records solely through `clientHeaders` (storage.ts:72), redacting
  credentials (`SENSITIVE_HEADER_NAME`, storage.ts:6-7) and stripping reserved prefixes `x-report-*`,
  `x-timing-*`, and `x-payload-*` (`SYNTHETIC_HEADER_PREFIXES`, storage.ts:41; `isSyntheticHeaderName`,
  storage.ts:43). `withEvidence` (storage.ts:971) re-applies `clientHeaders` at persistence inside
  `logHit` (storage.ts:986), admitting annotations only via `EVIDENCE_KEYS` (storage.ts:52).
- Public JSON APIs (`handleApiTrace`, server.ts:1411; `handleApiTraces`, server.ts:1460) strip internal
  `secret` values and re-run `redactHeaders` (storage.ts:19). Header values cap at `MAX_HEADER_VALUE_CHARS`
  (storage.ts:597) and records stay under `MAX_RECORD_BYTES` (storage.ts:593) via `storeRecordAlone`
  (storage.ts:921).

### 4.7 Unknown-404 security recon sensor (`security_probes`)

- Unrecognized non-`OPTIONS` paths outside `/r/`, `/r-disallowed/`, `/trace/`, `/agent/`, `/og/`, and
  `/changes/` reach `secMatch` (server.ts:2586) and `classifySecurityProbe` (security-probes.ts:202).
- `logSecurityProbe` (security-probes.ts:235) bounds paths (`MAX_SEC_PROBE_PATH_CHARS`,
  security-probes.ts:23) and queries (`MAX_SEC_PROBE_QUERY_CHARS`, security-probes.ts:24), redacts headers,
  and deduplicates per `UNIQUE (hour_bucket` (migrations/0001_initial.sql:94).
- Recon rows expire after `SECURITY_PROBE_TTL_MS` (security-probes.ts:22) via
  `pruneExpiredSecurityProbes` (security-probes.ts:458) inside `runRepairPass` (crons.ts:131), alongside
  hourly rollup maintenance (`refreshDailyRollups`, reports.ts:1310).

### 4.8 Stored corpus rendered publicly (XSS & SVG card surface)

- All client strings (UA, headers, Client Hints, probe paths, query filters, report/form bodies,
  security recon paths, Web Bot Auth notes, anomaly flags, baseline comparisons, change summaries) pass
  through `escapeHtml` (views.ts:86) across `traceDetailHtml` (views.ts:1947), `serverWaterfallSvg`
  (views.ts:1798), `reportsPageHtml` (views.ts:2850), `securityPageHtml` (views.ts:3269), `agentPageHtml`
  (views.ts:3491), `comparePageHtml` (views.ts:3685), `changesPageHtml` (views.ts:4097),
  `subscriptionResultPageHtml` (views.ts:4310), `traceOgSvg` (views.ts:3820), and `agentOgSvg`
  (views.ts:3918); Atom XML `/changes.xml` escapes every field via `escapeXml` inside `changesAtomXml`
  (changes.ts:895).
- Client-side live updates load only from static first-party `/static/trace-live.js` (`TRACE_LIVE_JS`,
  probes.ts:639) using DOM node text construction.

### 4.9 External bot-range feeds & write durability

- Bot CIDRs fetch solely from pinned URLs in `BOT_RANGE_SOURCES` (bot-verification.ts:12-81) with
  `BOT_RANGE_FETCH_TIMEOUT_MS` (bot-verification.ts:99), cached for `BOT_RANGES_TTL_MS`
  (bot-verification.ts:98) via `getBotRanges` (bot-verification.ts:283). Failures fail closed.
- Hit counts update atomically in D1 `db.batch` via `commitHit` (storage.ts:837); listing and rollup
  queries are strictly bounded (`recentTraces`, storage.ts:1199; `searchTracesByUa`, storage.ts:1212;
  `crawlerCapabilityMatrix`, reports.ts:516; `botSpoofingReport`, reports.ts:546; `dailyActivitySeries`,
  reports.ts:613; `protocolAndNetworkBreakdown`, reports.ts:688; `mediaEnvironmentBreakdown`,
  reports.ts:1624; `recentSecurityProbes`, security-probes.ts:338; `securityProbeSummary`,
  security-probes.ts:388; `securityProbeHourlySeries`, security-probes.ts:467; `securityProbeCampaigns`,
  security-probes.ts:526).

### 4.10 Capability change detector & alert subscriptions (`changes.ts`)

- **Spoofed-UA alert forgery blocked**: `detectCapabilityChanges` (changes.ts:618) and
  `scanHistoricalChanges` (changes.ts:658) admit strictly verified traces (`verified_status = 'verified'`
  or verified RFC 9421 Web Bot Auth), ignoring `unverified`/`unverifiable` UAs so attackers cannot
  forge alerts or spam subscribers. Newly added probes wait `MIN_PROBE_AGE_DAYS` and check post-launch
  corpus history (`V2_PROBE_INTRODUCED_AT_MS`, changes.ts:18) before emitting shifts.
- **Subscription ingress, bounds & anti-abuse**: `handleApiSubscriptions` (server.ts:2013) bounds POST
  bodies to 8 KiB via `readBoundedBody` (server.ts:486) and delegates to `createSubscription`
  (changes.ts:1163). Signups enforce per-IP SHA-256 hourly caps (`hashPeerIp`, changes.ts:1008;
  `MAX_SUBS_PER_IP_HOUR`, changes.ts:30), a global cap (`MAX_ACTIVE_SUBSCRIPTIONS`, changes.ts:31),
  strict address/filter parsing (`validateEmailAddress`, changes.ts:964; `parseBotFilter`,
  changes.ts:985), and double opt-in confirmation (`confirmSubscription`, changes.ts:1455) without
  revealing or downgrading already-active email subscriptions.
- **Private test links** (`test-links.ts`): `POST /api/test-links` bounds bodies to 2 KiB, caps creation
  per hashed peer IP per hour inside the INSERT itself (so concurrent requests cannot overshoot it),
  strips control characters from labels and escapes them on output. Visit ids and view tokens are
  random (12 and 24 bytes); results pages are `no-store`, `noindex` and `no-referrer`, and an unknown,
  malformed or expired token gets a 404. The grouped traces stay ordinary public traces, but
  `redactHeaders` masks the `?l=` visit id in every stored and served header value (Referer, CSP
  report document URLs), so a public trace cannot reveal its private grouping.
- **Reverse-DNS verification** (`rdns.ts`): only the hourly cron does DNS, over DNS-over-HTTPS to a
  fixed resolver (`cloudflare-dns.com`) with a 3 s timeout and at most 50 IPs a run, so a request can
  never trigger an outbound lookup. A bot is verified only when the PTR name ends in the operator's
  documented domain (suffix match on a label boundary, so `yandex.com.attacker.example` fails) AND
  that name resolves back to the same IP. DNS errors leave a trace unverifiable rather than unverified,
  and that pair backs off for 6 hours. Verdicts are applied only to traces whose address came from
  the edge peer (`ip_source = 'peer'`), and backfill never applies them to claimed addresses.
- **Open dataset publication**: `runDatasetExport` (dataset.ts:260) publishes completed UTC days of
  traces to the private `DATA` R2 bucket. `toDatasetRecord` (dataset.ts:112) writes only an allow-list
  of fields: no trace id (it would link a row to its full public trace), no headers, no per-trace
  secret, and IPs cut to /24 or /48 by `ipPrefix` (dataset.ts:73).
  The bucket is never public; `/data/v1/*` reads it through the Worker, and `dataPathToKey`
  (dataset.ts:312) only admits `index.json`, a day's `manifest.json` or its numbered parts, so no
  other object key can be read.
- **Webhook SSRF & circuit breaking**: `validateWebhookUrl` (changes.ts:974) builds on
  `isSafePublicHttpsUrl` (signals.ts:306) and also refuses `uatracer.com` and `*.workers.dev` to block
  self-recursion. Both verification pings and alert deliveries disable redirects (`redirect: "error"`),
  sign payloads with HMAC-SHA256 (`signWebhookPayload`, changes.ts:1029), enforce delivery idempotency
  via `change_deliveries` inside `dispatchChangeNotifications` (changes.ts:1574), and automatically
  disable webhooks after `MAX_WEBHOOK_FAILURES` (changes.ts:33) consecutive failures.
- **Zero PII on public routes**: `/changes`, `/changes.xml`, and `/api/changes` read only aggregate
  `capability_changes` rows; subscriber addresses, webhook URLs, tokens, and `signing_secret` values
  never appear on public endpoints, logs, or `/api/health`. One-click unsubscribe (`unsubscribeByToken`,
  changes.ts:1483) supports both `GET` links and RFC 8058 `POST`.

## 5. Bug-shape hints from history

The standing audit question for every change remains: **"was the fix applied at the boundary, and
does the same shape recur at the next ingress?"**

| Shape | Past bug shape | Guard today |
| --- | --- | --- |
| Verdict from forwarding header | Spoofed `x-forwarded-for` marked `verified` | Peer-only `trustedPeerIp` (`server.ts`, server.ts:233); `ip_source` (`ipSource`, server.ts:1092-1096); `storedIpSource` (backfill-verified.ts:33) |
| Verdict falsehood on missing/IPv6 peers | IPv6 or unknown peer mislabelled spoofed | IPv4 + IPv6 normalization & fail-closed `unverifiable` (`classifyBot`, bot-verification.ts:339) |
| Web Bot Auth SSRF / forged agent | Unvalidated `Signature-Agent` URL fetching internal hosts | `isSafePublicHttpsUrl` (signals.ts:306) + fail-closed Ed25519 `verifyWebBotAuth` (signals.ts:522) |
| Webhook SSRF / alert spam | Unchecked webhook URLs or spoofed UAs triggering subscriber blasts | `validateWebhookUrl` (changes.ts:974) + live 2xx ping + HMAC `signWebhookPayload` (changes.ts:1029) + verified-only `detectCapabilityChanges` (changes.ts:618) |
| Reserved evidence spoofed from wire | Client sending reserved `x-*` headers | `SYNTHETIC_HEADER_PREFIXES` (storage.ts:41) stripped in `clientHeaders` (storage.ts:72) and `withEvidence` (storage.ts:971) |
| Stored XSS / SVG / CSV / XML injection | Unescaped strings in HTML/SVG/CSV/Atom | `escapeHtml` (views.ts:86); `CANONICAL_ORIGIN` (views.ts:130); `csvCell` (reports.ts:743); `changesAtomXml` (changes.ts:895) |
| Credential disclosure in headers/APIs | `Cookie` / `Authorization` / `secret` exposed | `redactHeaders` (storage.ts:19) on write + read; `handleApiTrace` strips secret (server.ts:1411) |
| Concurrent hit count loss | Async read-modify-write drops | Atomic `commitHit` (storage.ts:838) + hourly `runRepairPass` (crons.ts:131) |
| Security headers missing on throws/404s | Bare 500s or edge-cached responses missing CSP | `securityHeaders` (server.ts:272-287) in `handler` (skipped only on immutable `101` WS upgrade, server.ts:2605) and `edgeCached` (server.ts:436) |

## 6. Security invariants for auditors

- **I1 — Peer-only verdicts.** `classifyBot` (bot-verification.ts:339) uses only `trustedPeerIp`
  (server.ts:233), never `clientIp` forwarding headers. `runBackfillVerified` (backfill-verified.ts:56)
  never promotes claimed provenance (`storedIpSource`, backfill-verified.ts:33).
- **I2 — Reserved evidence namespace.** `x-report-*`, `x-timing-*`, and `x-payload-*` cannot enter
  from wire headers (`clientHeaders`, storage.ts:72; `withEvidence`, storage.ts:971); annotations come
  only from `EVIDENCE_KEYS` (storage.ts:52).
- **I3 — Escape HTML/SVG/XML & neutralize CSV.** All untrusted strings go through `escapeHtml`
  (views.ts:86) in HTML/SVG cards (`traceOgSvg`, views.ts:3820; `agentOgSvg`, views.ts:3918;
  `changesPageHtml`, views.ts:4097), `escapeXml` in `changesAtomXml` (changes.ts:895), and CSV
  formula escaping (`csvCell`, reports.ts:743; `securityProbesToCsv`, security-probes.ts:645).
- **I4 — Unenumerable trace secrets.** Wrong/missing secrets on `/r/`, `speculation.json`, and
  `/r-disallowed/` return indistinguishable 404s via `storedSecret` (server.ts:733-742);
  `handleApiTrace` (server.ts:1411) strips the secret.
- **I5 — Bounded writes & deduped recon.** Record sizes, POST bodies, and unknown-404 paths are
  bounded before D1 insertion (`MAX_RECORD_BYTES`, storage.ts:593; `readBoundedBody`, server.ts:486;
  `logSecurityProbe`, security-probes.ts:235), and recon writes collapse via `UNIQUE (hour_bucket`
  (migrations/0001_initial.sql:94).
- **I6 — Fail-closed verdicts & Web Bot Auth.** Missing peer IPs, network errors, and invalid
  signatures never yield verified status (`getBotRanges`, bot-verification.ts:283; `verifyWebBotAuth`,
  signals.ts:522).
- **I7 — Credential redaction everywhere.** Sensitive headers are redacted on ingest (`clientHeaders`,
  storage.ts:72), recon capture (`logSecurityProbe`, security-probes.ts:235), and output
  (`redactHeaders`, storage.ts:19); `cookieSent` (server.ts:728) never records cookie values.
- **I8 — Probe durability & rollups.** `commitHit` (storage.ts:838) updates hit rows and counters
  atomically, and `runRepairPass` (crons.ts:131) reconciles counts, refreshes `daily_trace_rollups`
  (migrations/0002_rollups_and_signals.sql:4) and `daily_security_rollups`
  (migrations/0002_rollups_and_signals.sql:16), and expires old probes.
- **I9 — Defensive headers & safe edge cache.** `securityHeaders` (server.ts:272-287) wraps every
  non-`101` `routeHandler` exit inside `handler` (server.ts:2597); `edgeCached` (server.ts:436)
  caches only public GET views.
- **I10 — Verified-only alerts & SSRF/PII-safe subscriptions.** Only CIDR-verified or Web Bot Auth
  verified traces feed `detectCapabilityChanges` (changes.ts:618); email subscriptions require double
  opt-in (`confirmSubscription`, changes.ts:1455) and webhook subscriptions require
  `validateWebhookUrl` (changes.ts:974) plus live 2xx verification and HMAC-SHA256 signing
  (`signWebhookPayload`, changes.ts:1029), with zero subscriber PII on public routes.

## 7. Explicit exclusions (accepted risks / wontfix)

- **No login accounts or authenticated admin routes.** Trace/analytics browsing stays completely public
  with bounded record sizes, hourly dedup in `security_probes`, edge caching on read-heavy views, and
  per-IP hourly caps (`MAX_SUBS_PER_IP_HOUR`, changes.ts:30) on single-purpose change subscriptions.
- **UA spoofing without published ranges or signatures is probabilistic.** Range-less bots remain
  `unverifiable` (`UNVERIFIABLE_BOTS`, bot-verification.ts:83); anomaly badges (`ANOMALY_LABELS`,
  signals.ts:12) are informational heuristics.
- **Inline `<style>` (`INLINE_STYLE`, views.ts:195) and `'wasm-unsafe-eval'` (`securityHeaders`,
  server.ts:272-287)** are intentional probe requirements (`jsBody`, probes.ts:294).
- **`/api/health`, `/health`, and `/healthz` (`repairHealth`, server.ts:2365-2380) disclose non-secret build/commit/cron status.**
- **Historical Deno KV traces migrated without `ip_source`** keep `ip_source = NULL` for provenance
  checks (`runBackfillVerified`, backfill-verified.ts:56), and D1 CLI operators (`createSqliteD1`,
  d1-client.ts:109; `createRemoteD1`, d1-client.ts:289) are trusted.
