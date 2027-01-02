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
  `handleScheduledRepair`, server.ts:2878) around `routeHandler` (server.ts:2471; wrapped by
  `handler`, server.ts:2804). It routes every request, mints one trace per homepage GET, serves
  probe assets under `/r/{id}/{secret}/{asset}` and disallowed-trap assets under
  `/r-disallowed/{id}/{secret}/trap.png` (plus range-capable media via `rangeMediaResponse`,
  server.ts:343, and one-shot `WebSocketPair` upgrades, server.ts:1002), captures edge metadata via
  `extractCfMeta` (server.ts:292), verifies RFC 9421 headers via `verifyWebBotAuth`
  (signals.ts:525), detects anomalies via `detectTraceAnomalies` (signals.ts:877), records
  unknown-404 recon probes via `logSecurityProbe` (security-probes.ts:236), exposes `/changes`,
  `/changes.xml`, `/api/changes`, `/api/subscriptions` (`handleApiSubscriptions`, server.ts:2145),
  `/changes/confirm/{token}`, and `/changes/unsubscribe/{token}`, `/realtime`, `/api/realtime`,
  `/static/realtime.js`, `/capabilities`, `/api/capabilities`, and caches only public read-only
  analytics/OG/about/change-feed/realtime endpoints via `edgeCached` (server.ts:484).
- `storage.ts` persists traces, hits, aggregates and probe logs in Cloudflare D1 (`TraceRecord`
  schema at storage.ts:297, `TraceStats` at storage.ts:313), committing hits atomically via
  `commitHit` (storage.ts:910).
- `bot-verification.ts` classifies claimed bots against operator-published IPv4 (`cidrContains4`,
  bot-verification.ts:141) and IPv6 (`cidrContains6`, bot-verification.ts:201) CIDR ranges across 14
  feeds (`BOT_RANGE_SOURCES`, bot-verification.ts:12-93).
- `signals.ts` parses & cryptographically verifies RFC 9421 Web Bot Auth signatures (`parseWebBotAuth`,
  signals.ts:276; `isSafePublicHttpsUrl`, signals.ts:309) and computes datacenter/header anomalies.
- `security-probes.ts` classifies (`classifySecurityProbe`, security-probes.ts:203), aggregates into
  campaigns (`securityProbeCampaigns`, security-probes.ts:527), and exports bounded unknown-404
  reconnaissance traffic (`securityProbesToCsv`, security-probes.ts:646).
- `reports.ts` executes bounded read-only analytical SQL queries (`queryTraces`, reports.ts:116),
  family profiles (`agentProfileReport`, reports.ts:901), comparisons (`compareAgentsReport`,
  reports.ts:1024), cohorts (`cohortDailySeries`, reports.ts:1238), ASN spoofing (`asnSpoofingBreakdown`,
  reports.ts:1307), media/Client-Hint/actuation summaries (`mediaEnvironmentBreakdown`,
  reports.ts:1714), daily rollups (`refreshDailyRollups`, reports.ts:1395), and CSV exports
  (`tracesToCsv`, reports.ts:755).
- `realtime.ts` serves the public Realtime Crawl Observatory (`realtimePageHtml`, realtime.ts:907;
  `realtimeSnapshot`, realtime.ts:379; static external script `REALTIME_CLIENT_JS`, realtime.ts:1195);
  `capabilities.ts` computes the verified capability matrix plus bounded `?add=` columns
  (`capabilityMatrix`, capabilities.ts:894; `parseAddedBotSpecs`, capabilities.ts:653).
- `changes.ts` detects significant verified-bot capability shifts (`detectCapabilityChanges`,
  changes.ts:624; `scanHistoricalChanges`, changes.ts:664), renders `/changes.xml` (`changesAtomXml`,
  changes.ts:901), validates & confirms opt-in email and webhook subscriptions (`createSubscription`,
  changes.ts:1169; `confirmSubscription`, changes.ts:1461; `unsubscribeByToken`, changes.ts:1489),
  and dispatches digests and HMAC-signed webhooks (`dispatchChangeNotifications`, changes.ts:1580).
- `views.ts` renders all HTML and dynamic `1200×630` OpenGraph SVG cards (`homepageHtml`,
  views.ts:896; `aboutPageHtml`, views.ts:4055; `changesPageHtml`, views.ts:4176; `traceOgSvg`,
  views.ts:3899; `agentOgSvg`, views.ts:3997); `probes.ts` generates probe assets and the external
  live-poller script `TRACE_LIVE_JS` (probes.ts:757).
- `crons.ts` runs the hourly D1 snapshot-repair, resumable bot re-verification
  (`runVerifiedBackfillStep`, backfill-verified.ts:249), rollup, change-detection, and notification
  pass via `handleScheduledRepair` (crons.ts:402) when `UA_TRACER_CRON` is enabled (wrangler.jsonc:14).
  `backfill.ts` / `backfill-verified.ts` also provide operator-run maintenance CLIs wired through `d1-client.ts`
  (`createRemoteD1`, d1-client.ts:289); `tools/export-deno-kv.ts`, `tools/deno-kv-to-d1.ts`,
  `tools/import-d1.ts`, and `tools/verify-migration.ts` migrate historical Deno KV state into D1;
  `deploy-check.ts` probes live deploys; `tools/prod-probe-loop.ts` is an on-demand headless Chrome
  verifier against live.
- No login accounts. The only owner surface is `/_fabric/admin/*`, behind Cloudflare Access
  (`identify`, fabric-access.ts) and 404 without the `ACCESS_TEAM_DOMAIN` and `ACCESS_AUD` secrets. Every trace/report/change endpoint is public by design, while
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
Worker `routeHandler` / `handler` (server.ts:2471) ──► Cloudflare D1 (`traces`, `hits`, rollups, `capability_changes`, `change_subscriptions`)
        │                                                    ▲
        ├──► `getBotRanges` feeds (HTTPS GET, bot-verification.ts:304)
        ├──► `refreshBotRanges` same feeds, hourly cron, keeps them off the request path (bot-verification.ts:266)
        ├──► `verifyWebBotAuth` JWKS (`isSafePublicHttpsUrl`, signals.ts:309)
        ├──► Cloudflare Email Sending `send_email` (double opt-in alerts, wrangler.jsonc:46)
        ├──► Public HTTPS webhooks (`validateWebhookUrl`, changes.ts:980 + `signWebhookPayload`, changes.ts:1035)
        └──► `views.ts` HTML, `/changes.xml`, `/og/*.svg`, & read-only `/api/*` JSON/CSV (redacted headers, zero subscriber PII)

Operator workstation ──► Wrangler / D1 migration / backfill CLIs (`createRemoteD1`, d1-client.ts:289)
Test harness (local/CI) ──► loopback HTTP bridge ──► `:memory:` SQLite (`applySchema`, d1-client.ts:171)
```

Actors:

| Actor                                                                               | Trust                        | Notes                                                                                                       |
| ----------------------------------------------------------------------------------- | ---------------------------- | ----------------------------------------------------------------------------------------------------------- |
| Anonymous client                                                                    | **Untrusted**                | Chooses UA, headers, `Signature-Agent` claims, cookies, URL path, query filters, POST bodies, subscription targets. |
| Crawling UA's browser                                                               | **Untrusted**                | Executes first-party probe JS and Worker script we serve; beacons/timings are client-authored data.         |
| Bot-range feed operators (Google, OpenAI, Bing, Anthropic, Apple, Perplexity, etc.) | Trusted for verdict _inputs_ | Pinned HTTPS URLs (`BOT_RANGE_SOURCES`, bot-verification.ts:12-93); their feeds decide `verified`.          |
| Web Bot Auth operators (`Signature-Agent` directories)                              | Cryptographically checked    | Directory URL gated by `isSafePublicHttpsUrl` (signals.ts:309) & checked by `verifyWebBotAuth` (signals.ts:525). |
| Webhook endpoints                                                                   | **Untrusted outbound target**| Validated by `validateWebhookUrl` (changes.ts:980), pinged live with `redirect: "error"`, signed via HMAC. |
| Cloudflare Edge runtime                                                             | Trusted infrastructure       | Supplies `CF-Connecting-IP` (`trustedPeerIp`, server.ts:276) and `request.cf` (`extractCfMeta`, server.ts:292). |
| Operator (Paul)                                                                     | Trusted                      | Runs Wrangler deploys, D1 migrations, `backfill*` CLIs, and `tools/prod-probe-loop.ts`.                     |
| Test harness (local/CI)                                                             | Trusted, local only          | Blocks outbound fetch (`blockedFetch`, tests/testenv.ts:14) and binds `:memory:` SQLite (`applySchema`, tests/testenv.ts:24). |

## 3. Explicitly trusted (non-threats — do not flag these)

- **Edge peer address `CF-Connecting-IP`** (`trustedPeerIp`, server.ts:276): set by Cloudflare on
  every edge request (or left absent in unit tests without Cloudflare edge termination). It is the
  sole address `classifyBot` may trust for `verified`.
- **Cloudflare `request.cf` edge telemetry** (`extractCfMeta`, server.ts:292): runtime-supplied
  `asn`, `asOrg`, `country`, `colo`, `httpProtocol`, `tlsVersion`, `tlsCipher`, and `rttMs`. Bounded
  to fixed column sizes before storage.
- **Server-minted identifiers**: `shortId()` (storage.ts:639, `crypto.getRandomValues`, 12 bytes
  mapped onto a 62-char alphabet) and the per-trace secret minted beside it (`shortId`,
  storage.ts:639). Interpolating these into HTML or probe bodies is safe by construction.
- **Server-owned constants in templates**: `KIND_LABEL` (views.ts:1636), badge classes,
  `INLINE_STYLE` (views.ts:196), fixed route templates, build commit SHAs validated via
  `parseGitCommit` (views.ts:144), static `/static/trace-live.js` (`TRACE_LIVE_JS`, probes.ts:757),
  and static `/static/realtime.js` (`REALTIME_CLIENT_JS`, realtime.ts:1195). Only client-derived
  values need escaping (invariant I3).
- **Inline `<style>` and `'wasm-unsafe-eval'` in the baseline CSP**: `contentSecurityPolicy`
  (server.ts:314-321) intentionally enables `style-src 'self' 'unsafe-inline'` for probe instrumentation
  and `'wasm-unsafe-eval'` (server.ts:318) so first-party `jsBody` (probes.ts:378) can compile a
  fixed tiny WebAssembly module as a probe without enabling `unsafe-eval`.
- **Edge caching on public pages & analytics only**: `edgeCached` (server.ts:484) caches only `GET`
  responses on public non-secret aggregate/view routes (`/about`, `/reports`, `/changes`,
  `/changes.xml`, `/security`, `/agent/*`, `/compare`, `/traces`, `/realtime`, `/capabilities`,
  `/api/stats`, `/api/traces`, `/api/security-probes`, `/api/changes`, `/api/agent/*`,
  `/api/realtime`, `/api/capabilities`, `/og/*`) keyed with any active build version (and, for
  `/traces`, `/capabilities`, `/realtime`, and list APIs, only the query parameters the handler
  reads), never `/`, `/trace/{id}`, `/r/*`, `/api/subscriptions`, `/changes/confirm/*`,
  `/changes/unsubscribe/*`, or `/api/health`. `/` itself is never cached (it mints a per-visit trace
  and secret); only its shared recent-traces list and UA leaderboard are memoised as JSON under a
  same-origin `/__edge-data/*` cache key that no route serves.
- **Operator-local execution**: `npm run backfill*`, `deploy:check`, migration scripts, and tests
  (`applySchema`, tests/testenv.ts:24). Local tests run with outbound HTTP fetch disabled
  (`blockedFetch`, tests/testenv.ts:14).
- **`tools/prod-probe-loop.ts` — on-demand live browser harness** (in no gate tier): spawns a local
  Chrome (`CHROME`, tools/prod-probe-loop.ts:39) via `launchChrome` (tools/prod-probe-loop.ts:125),
  evaluates probe state over loopback CDP (`Runtime.evaluate`, tools/prod-probe-loop.ts:236), and
  writes artifacts under `ARTIFACT_DIR` (tools/prod-probe-loop.ts:38). Creates ordinary public
  traffic on demand only.
- **`tests/browser_journey_test.ts` — in-process browser journey** (full gate and CI): spawns Chrome
  with a throwaway dir named `chrome-profile-` (tests/browser_journey_test.ts:301), navigates only
  its local loopback bridge via `Page.navigate` (tests/browser_journey_test.ts:336), and inspects
  DOM state via `Runtime.evaluate` (tests/browser_journey_test.ts:348).
- **`/api/health`, `/health`, and `/healthz` status disclosures** (`repairHealth`, server.ts:2484-2499):
  exposes build ID, validated git commit metadata (`parseGitCommit`, views.ts:144), repair
  timestamps, and `REPAIR_ENV_VAR` readiness (`crons.ts`, crons.ts:28) — deliberately
  non-secret deploy-verification signals.
- **Probe assets served for unknown traces** (`handleAsset`, server.ts:759): returning fixed
  recognized probe bodies for an unstored trace id allows zero-state bot probing while writing zero
  rows (`logHit`, storage.ts:1058).

## 4. Untrusted attack surfaces

### 4.1 Claimed User-Agent, family slugs, and query/filter parameters

- Recorded on traces, hits, probes, and security probes; indexed/truncated via `normUa`
  (storage.ts:653) and `MAX_TRACE_UA_CHARS` (storage.ts:666) inside `boundSeedRecord` (storage.ts:718).
- Rendered on every public HTML page and SVG card exclusively via `escapeHtml` (views.ts:87).
- `/agent/{slug}` and `/og/agent/{slug}.svg` reject anything outside the curated `KNOWN_AGENT_FAMILIES`
  allowlist (`resolveAgentFamilyBySlug`, storage.ts:261) with 404 before querying D1.
- `/capabilities?add=` comparison columns (`handleCapabilities`, server.ts:2978) parse at most
  `CAPABILITY_MAX_ADDED_BOTS` (capabilities.ts:27) registered family slugs or truncated `ua:`
  substrings via `parseAddedBotSpecs` (capabilities.ts:653), sample at most
  `CAPABILITY_ADDED_SAMPLE_LIMIT` (capabilities.ts:29) rows via parameterized SQL inside
  `capabilityMatrix` (capabilities.ts:894), and never mutate the cached verified snapshot.
- Report/list endpoints (`/traces`, `/reports`, `/changes`, `/security`, `/compare`, `/api/*`) validate
  enums, coerce positive integer limits, and use parameterized SQL bindings (`queryTraces`, reports.ts:116;
  `listCapabilityChanges`, changes.ts:827; `recentSecurityProbes`, security-probes.ts:339) — never string
  interpolation into SQL.
- CSV downloads (`tracesToCsv`, reports.ts:755; `securityProbesToCsv`, security-probes.ts:646) pass
  every cell through formula neutralization (`csvCell`, reports.ts:745) prefixing `=`, `+`, `-`, `@`,
  `\t`, `\r` with `'`.
- Claimed UAs drive bot classification via `BOT_RANGE_SOURCES` (bot-verification.ts:12-93) and
  `UNVERIFIABLE_BOTS` (bot-verification.ts:96), so spoofing yields `unverified` or `unverifiable`
  via `classifyBot` (bot-verification.ts:361).

### 4.2 Claimed addresses: `x-forwarded-for`, `x-real-ip`

- Cloudflare sets `x-forwarded-for` alongside client forwarding chains. Therefore:
  - `trustedPeerIp` (server.ts:276) accepts only `CF-Connecting-IP` (normalized). `clientIp`
    (server.ts:282) falls back to forwarding headers solely for display context, while `ipSource`
    (server.ts:1167-1171) records `"peer"`, `"claimed"`, or `"unknown"` on the trace.
  - Verdicts pass `trustedPeerIp` directly to `classifyBot` (bot-verification.ts:361); missing
    peer IPs yield `unverifiable`, never `unverified`.
  - Both IPv4 (`ipv4ToInt`, bot-verification.ts:122; `cidrContains4`, bot-verification.ts:141) and
    IPv6 (`ipv6ToBigInt`, bot-verification.ts:174; `cidrContains6`, bot-verification.ts:201) peers are
    normalized identically (including IPv4-mapped `::ffff:` addresses).
  - `runBackfillVerified` (backfill-verified.ts:56) inspects `storedIpSource`
    (backfill-verified.ts:33) and `sameAddress` (backfill-verified.ts:23), refusing to republish
    `verified` when the address came from a forwarding header or cannot be proven peer-sourced.
- Accepted residual: claimed forwarding addresses may be stored up to `MAX_TRACE_IP_CHARS`
  (storage.ts:667), never trusted as verdict inputs and never served.
- **Address disclosure**: pages, JSON and CSV serve an address only for a trace verified against
  published ranges (`ipIsPublic`, public-ip.ts:24). `publicTrace` (public-ip.ts:78) and
  `publicTraceStats` (public-ip.ts:38) replace every other address, mask address headers, and hide
  a hit whose address differs from the trace's verified one. `hideIp` (public-ip.ts:47) covers
  scanner records, and `publicVerification` (public-ip.ts:29) drops PTR hostnames, which often
  spell out the address.

### 4.3 Probe URL segments: `/r/{id}[/{secret}]/{asset}` & `/r-disallowed/` trap

- **Method contract**: `allowedMethodsFor` (server.ts:2302) runs before route handlers, answering
  `OPTIONS` with `204` + `Allow` and unsupported methods with `405` + `Allow` without touching D1 or
  reflecting request details. `/api/health`, `/health`, and `/healthz` are exempt above the gate.
- `handleAsset` (server.ts:759), `handleTrace` (server.ts:1503), and `handleOgTrace` (server.ts:1987)
  validate `id` and `secret` against `PROBE_SEGMENT` (server.ts:656) before any D1 query or body synthesis.
- `storedSecret` (server.ts:783-792) enforces per-trace secrets identically on `/r/`,
  `speculation.json` (`speculationRulesBody`, probes.ts:883), `/ws` (`WebSocketPair`, server.ts:1002),
  `clip.mp4` (`rangeMediaResponse`, server.ts:343), and `/r-disallowed/` trap requests, returning
  byte-identical 404s for wrong secrets or secretless URLs on secret-bearing traces.
- Valid `robots-disallowed` hits append `appendTraceAnomalyFlag` (server.ts:902; storage.ts:1211)
  and `css-never` hits append `"css-media-trap-fetched"` (server.ts:905) only after secret
  verification passes.
- Generated assets (`assetBase`, probes.ts:10; `cssBody`, probes.ts:261; `printCssBody`, probes.ts:367;
  `jsBody`, probes.ts:378; `workerBody`, probes.ts:699; `disallowedAssetBase`, probes.ts:842;
  `markdownAltBody`, probes.ts:847) validate segments and apply `cssSafeSegment` (probes.ts:17) before
  emitting payloads. The rendered-link target page (`linkProbeBody`, probes.ts:876) reflects only an
  `assertProbeSegment`-checked id and a fixed per-kind description, carries `noindex`, and holds no
  links, so a follow cannot fan out into further crawling.

### 4.4 Web Bot Auth (RFC 9421 headers) & SSRF surface

- Incoming `Signature-Agent`, `Signature-Input`, and `Signature` headers are untrusted attacker input
  parsed cleanly with size caps by `parseWebBotAuth` (signals.ts:276).
- Before outbound key discovery, `isSafePublicHttpsUrl` (signals.ts:309) rejects non-HTTPS schemes,
  `localhost`, `.local`, `.internal`, IPv4/IPv6 literals, credentials, and non-443 ports.
- `verifyWebBotAuth` (signals.ts:525) fails closed unless `tag="web-bot-auth"`, `signature-agent` is
  signed, `expires` is valid, and Web Crypto `Ed25519` verifies against the fetched JWK within 2.5 s.
- Anomaly classification (`detectTraceAnomalies`, signals.ts:877; `isDatacenterAsn`, signals.ts:732)
  is informational only and never modifies peer IP bot verification verdicts.

### 4.5 Trace cookie & `cookieSent` signal

- `handleHomepage` (server.ts:1143) always mints a fresh trace and sets `COOKIE_NAME` (`ua-tracer-trace`,
  server.ts:1162) with a 1-hour TTL solely to test sub-request cookie persistence; incoming
  `ua-tracer-trace` cookies are never reused to attach new visits to old traces.
- On probe sub-requests, `cookieSent` (server.ts:778) records only a boolean (`cookie` header
  contains `ua-tracer-trace=<id>`) via `logHit` (storage.ts:1058) — raw cookie values are never stored,
  and `Cookie` stays redacted (`SENSITIVE_HEADER_NAME`, storage.ts:6-7).

### 4.6 POST bodies & arbitrary request headers / reserved evidence namespace

- POST probe reads (`csp-report`, `report`, `harness`, `webmcp-tool`, `agent-form`, `timing`) go
  through `readBoundedBody` (server.ts:536), rejecting >32 KiB payloads with `413` (`payloadTooLarge`,
  server.ts:574) before parsing. `boundTiming` (server.ts:621) projects timing entries and
  `parseAgentFormPayload` (server.ts:704) projects form fields onto bounded schemas.
- Request headers enter trace/hit records solely through `clientHeaders` (storage.ts:72), redacting
  credentials (`SENSITIVE_HEADER_NAME`, storage.ts:6-7) and stripping reserved prefixes `x-report-*`,
  `x-timing-*`, and `x-payload-*` (`SYNTHETIC_HEADER_PREFIXES`, storage.ts:41; `isSyntheticHeaderName`,
  storage.ts:43). `withEvidence` (storage.ts:1044) re-applies `clientHeaders` at persistence inside
  `logHit` (storage.ts:1058), admitting annotations only via `EVIDENCE_KEYS` (storage.ts:52).
- Public JSON APIs (`handleApiTrace`, server.ts:1530; `handleApiTraces`, server.ts:1579;
  `handleApiRealtime`, server.ts:3025) strip internal `secret` values, omit raw `ip` from realtime
  snapshots (`realtimeSnapshot`, realtime.ts:379), and re-run `redactHeaders` (storage.ts:19).
  Header values cap at `MAX_HEADER_VALUE_CHARS` (storage.ts:669) and records stay under
  `MAX_RECORD_BYTES` (storage.ts:665) via `storeRecordAlone` (storage.ts:994).

### 4.7 Unknown-404 security recon sensor (`security_probes`)

- Unrecognized non-`OPTIONS` paths outside `/r/`, `/r-disallowed/`, `/trace/`, `/agent/`, `/og/`, and
  `/changes/` reach `secMatch` (server.ts:2750) and `classifySecurityProbe` (security-probes.ts:203).
- `logSecurityProbe` (security-probes.ts:236) bounds paths (`MAX_SEC_PROBE_PATH_CHARS`,
  security-probes.ts:24) and queries (`MAX_SEC_PROBE_QUERY_CHARS`, security-probes.ts:25), redacts headers,
  and deduplicates per `UNIQUE (hour_bucket` (migrations/0001_initial.sql:94).
- Recon rows expire after `SECURITY_PROBE_TTL_MS` (security-probes.ts:23) via
  `pruneExpiredSecurityProbes` (security-probes.ts:459) inside `runRepairPass` (crons.ts:200), alongside
  hourly rollup maintenance (`refreshDailyRollups`, reports.ts:1395).

### 4.8 Stored corpus rendered publicly (XSS & SVG card surface)

- All client strings (UA, headers, Client Hints, probe paths, query filters, report/form bodies,
  security recon paths, Web Bot Auth notes, anomaly flags, baseline comparisons, change summaries) pass
  through `escapeHtml` (views.ts:87) across `traceDetailHtml` (views.ts:1988), `serverWaterfallSvg`
  (views.ts:1836), `reportsPageHtml` (views.ts:2930), `securityPageHtml` (views.ts:3349), `agentPageHtml`
  (views.ts:3570), `comparePageHtml` (views.ts:3764), `changesPageHtml` (views.ts:4176),
  `subscriptionResultPageHtml` (views.ts:4387), `traceOgSvg` (views.ts:3899), `agentOgSvg`
  (views.ts:3997), `realtimePageHtml` (realtime.ts:907), and `capabilityMatrixHtml`
  (capabilities.ts:1077); Atom XML `/changes.xml` escapes every field via `escapeXml` inside
  `changesAtomXml` (changes.ts:901).
- Client-side live updates load only from static first-party `/static/trace-live.js` (`TRACE_LIVE_JS`,
  probes.ts:757) and `/static/realtime.js` (`REALTIME_CLIENT_JS`, realtime.ts:1195) under `script-src
  'self'` with zero inline `<script>` tags, constructing DOM nodes with `textContent`.

### 4.9 External bot-range feeds & write durability

- Bot CIDRs fetch solely from pinned URLs in `BOT_RANGE_SOURCES` (bot-verification.ts:12-93) with
  `BOT_RANGE_FETCH_TIMEOUT_MS` (bot-verification.ts:112), cached for `BOT_RANGES_TTL_MS`
  (bot-verification.ts:111) via `getBotRanges` (bot-verification.ts:304). Any `supplementalPrefixes`
  apply only once the operator's feed is cached/available; missing or unseeded feeds fail closed as
  `unverifiable`.
- Hit counts update atomically in D1 `db.batch` via `commitHit` (storage.ts:910); listing and rollup
  queries are strictly bounded (`recentTraces`, storage.ts:1272; `searchTracesByUa`, storage.ts:1285;
  `realtimeSnapshot`, realtime.ts:379; `crawlerCapabilityMatrix`, reports.ts:518; `botSpoofingReport`,
  reports.ts:548; `dailyActivitySeries`, reports.ts:615; `protocolAndNetworkBreakdown`, reports.ts:690;
  `mediaEnvironmentBreakdown`, reports.ts:1714; `recentSecurityProbes`, security-probes.ts:339;
  `securityProbeSummary`, security-probes.ts:389; `securityProbeHourlySeries`, security-probes.ts:468;
  `securityProbeCampaigns`, security-probes.ts:527).

### 4.10 Capability change detector & alert subscriptions (`changes.ts`)

- **Spoofed-UA alert forgery blocked**: `detectCapabilityChanges` (changes.ts:624) and
  `scanHistoricalChanges` (changes.ts:664) admit strictly verified traces (`verified_status = 'verified'`
  or verified RFC 9421 Web Bot Auth), ignoring `unverified`/`unverifiable` UAs so attackers cannot
  forge alerts or spam subscribers. Newly added probes wait `MIN_PROBE_AGE_DAYS` and check post-launch
  corpus history (`V2_PROBE_INTRODUCED_AT_MS`, changes.ts:19) before emitting shifts.
- **Subscription ingress, bounds & anti-abuse**: `handleApiSubscriptions` (server.ts:2145) bounds POST
  bodies to 8 KiB via `readBoundedBody` (server.ts:536) and delegates to `createSubscription`
  (changes.ts:1169). Signups enforce per-IP SHA-256 hourly caps (`hashPeerIp`, changes.ts:1014;
  `MAX_SUBS_PER_IP_HOUR`, changes.ts:31), a global cap (`MAX_ACTIVE_SUBSCRIPTIONS`, changes.ts:32),
  strict address/filter parsing (`validateEmailAddress`, changes.ts:970; `parseBotFilter`,
  changes.ts:991), and double opt-in confirmation (`confirmSubscription`, changes.ts:1461) without
  revealing or downgrading already-active email subscriptions.
- **Private test links** (`test-links.ts`): `POST /api/test-links` bounds bodies to 2 KiB, caps creation
  per hashed peer IP per hour inside the INSERT itself (so concurrent requests cannot overshoot it),
  strips control characters from labels and escapes them on output. Visit ids and view tokens are
  random (12 and 24 bytes); results pages are `no-store`, `noindex` and `no-referrer`, and an unknown,
  malformed or expired token gets a 404. The grouped traces stay ordinary public traces, but
  `redactHeaders` masks the `?l=` visit id in every stored and served header value (Referer, CSP
  report document URLs), so a public trace cannot reveal its private grouping.
- **Reverse-DNS verification** (`rdns.ts`): only the hourly cron does DNS, over DNS-over-HTTPS to a
  fixed resolver (`cloudflare-dns.com`) with a 3 s timeout and at most 50 IPs a run across `RDNS_BOTS`
  (rdns.ts:16-29), so a request can never trigger an outbound lookup. A bot is verified only when the
  PTR name ends in the operator's documented domain (suffix match on a label boundary, so
  `yandex.com.attacker.example` fails) AND that name resolves back to the same IP. DNS errors leave a
  trace unverifiable rather than unverified, and that pair backs off for 6 hours. Verdicts are
  applied only to traces whose address came from the edge peer (`ip_source = 'peer'`), and backfill
  never applies them to claimed addresses.
- **Open dataset publication**: `runDatasetExport` (dataset.ts:260) publishes completed UTC days of
  traces to the private `DATA` R2 bucket. `toDatasetRecord` (dataset.ts:112) writes only an allow-list
  of fields: no trace id (it would link a row to its full public trace), no headers, no per-trace
  secret, and IPs cut to /24 or /48 by `ipPrefix` (dataset.ts:73).
  The bucket is never public; `/data/v1/*` reads it through the Worker, and `dataPathToKey`
  (dataset.ts:312) only admits `index.json`, a day's `manifest.json` or its numbered parts, so no
  other object key can be read.
- **Fabric proposals and inbox** (`fabric.ts`): strangers can store text through
  `POST /_fabric/pull-requests` and `POST /_fabric/inbox`. Bodies are bounded, per-address and overall
  daily caps are checked inside the INSERT, addresses are stored only as `hashPeerIp` digests, and rows
  are deleted after `FABRIC_RETENTION_MS`. Every answer is `text/plain` or JSON with `nosniff`, so
  stored text is never markup, and `visibleText` escapes invisible and bidirectional characters.
  Proposed edits are checked against the deployed source but never run, written or sent to GitHub.
  A proposal is public only after the owner publishes it; its status address and an inbox
  conversation are reachable only by their random UUID. `/_fabric/source` serves git-tracked text
  files of this public repository. No public Fabric route reads `traces`, `hits` or `probes`.
- **Platform API and automation check** (`platform-apis.ts`): `platformScript` (platform-apis.ts:299) sends
  one yes or no per name in a fixed list and the ids of the automation signs it found. The body goes
  through `readBoundedBody`, and `parsePlatformAnswers` (platform-apis.ts:400) accepts only that exact
  shape and known ids, so no text from a page is stored. `platform_profiles` holds counts per day,
  agent and answer set, with no address, time or full user agent (`platformAgent`,
  platform-apis.ts:376). A trace id is stored only beside a definite automation sign, so an ordinary visitor's
  answers cannot be joined back to their trace. Answers are client-authored: a visitor can lie, or
  repeat an answer until `PLATFORM_REPORT_MAX_AGE_MS` (platform-apis.ts:370) after the page was served, so the
  counts are never a verdict and change no bot verification. Only the owner can read them, through
  `OWNER_REPORTS` (fabric.ts:593).
- **Page API shims** (`api-calls.ts`): `apiCallScript` (api-calls.ts:253) wraps a fixed list of page APIs and sends
  the names called, in order, with a rounded count. Arguments, values and text stay in the page. The body
  goes through `readBoundedBody`, and `parseApiCalls` (api-calls.ts:414) accepts only distinct known names with known
  counts. `api_call_profiles` holds counts per day, agent and answer, with no address, time or full user
  agent, and a trace id only when one of this page's own WebMCP tools ran. Like the platform check, answers
  are client-authored and repeatable until `API_CALL_MAX_AGE_MS` (api-calls.ts:411), so they are never a verdict and
  change no bot verification. Only the owner can read them, through `OWNER_REPORTS` (fabric.ts:593).
- **Public MCP server and discovery files** (`public-mcp.ts`, `agent-ready.ts`): `POST /mcp` needs no
  sign-in, so its tools only read. Each one fetches a public JSON API of this site through
  `handleMcpRequest` (server.ts:2762), never D1, so `public-ip.ts` has already hidden addresses and the edge
  cache is shared. Agent slugs, windows, limits and trace ids are checked before they reach a path.
  Bodies are capped at `MCP_MAX_BODY_BYTES` (public-mcp.ts:20), requests share the trace-minting allowance
  per address under their own key, and another website's `Origin` gets a 403. A database error is logged,
  not returned. `activityLabel` (public-mcp.ts:260) records only known method and tool names and a stripped
  client name. Traces carry text strangers wrote, so the server's instructions, the OpenAPI file and the
  skill tell agents to treat it as data. The discovery files are fixed text and allow any origin.
- **Third-party fetch probes** (`third-party.ts`): `handleThirdParty` (third-party.ts:197) runs before
  the site's routes and answers only on the host in `THIRD_PARTY_ORIGIN`, only for `/robots.txt` and
  `/tp/{id}/{secret}/{asset}`; any other path there keeps the redirect. These responses skip
  `securityHeaders` on purpose, because another site has to frame and read them. They carry fixed
  bodies with `nosniff` and a `default-src 'none'` CSP, set no cookie, and reflect only the id and
  secret that matched a stored trace. Wrong secrets, unknown traces and unknown assets get the same
  404. The homepage CSP adds that origin's `/tp/` path and nothing else (`thirdPartyCspSource`,
  third-party.ts:84), so the script trusted there is one this Worker serves. Writes are bounded by the
  `(trace_id, kind)` primary key. A row holds whether the address and user agent matched the visit,
  never the address itself. The counts are served only to the owner, through `OWNER_REPORTS`
  (fabric.ts:593) behind the Cloudflare Access check. The probe URLs also appear in the browser's own
  timing report on the public trace, as the first-party ones do.
- **Markdown pages** (`markdown.ts`, `markdown-probes.ts`): `htmlToMarkdown` (markdown.ts:340) converts this
  site's own HTML after the edge cache, so the cache never holds Markdown and `Vary: Accept` keeps other
  caches apart. Text from visitors is escaped (`escapeText`, markdown.ts:170) or fenced as code, and only
  `http`, `https` and `mailto` links survive (`linkTarget`, markdown.ts:191). `handleMarkdownProbe`
  (markdown-probes.ts:284) and `takeVisitTag` (markdown-probes.ts:318) record only for a secret that matches the
  trace (`findTrace`, markdown-probes.ts:245) and a fixed list of tests and pages, so the `(trace_id, kind)`
  primary key bounds the writes. A row holds whether the address and user agent matched, never the address.
  One visit's rows are public on its trace page; the totals per agent are served only to the owner.
- **Webhook SSRF & circuit breaking**: `validateWebhookUrl` (changes.ts:980) builds on
  `isSafePublicHttpsUrl` (signals.ts:309) and also refuses `uatracer.com` and `*.workers.dev` to block
  self-recursion. Both verification pings and alert deliveries disable redirects (`redirect: "error"`),
  sign payloads with HMAC-SHA256 (`signWebhookPayload`, changes.ts:1035), enforce delivery idempotency
  via `change_deliveries` inside `dispatchChangeNotifications` (changes.ts:1580), and automatically
  disable webhooks after `MAX_WEBHOOK_FAILURES` (changes.ts:34) consecutive failures.
- **Zero PII on public routes**: `/changes`, `/changes.xml`, and `/api/changes` read only aggregate
  `capability_changes` rows; subscriber addresses, webhook URLs, tokens, and `signing_secret` values
  never appear on public endpoints, logs, or `/api/health`. One-click unsubscribe (`unsubscribeByToken`,
  changes.ts:1489) supports both `GET` links and RFC 8058 `POST`.

## 5. Bug-shape hints from history

The standing audit question for every change remains: **"was the fix applied at the boundary, and
does the same shape recur at the next ingress?"**

| Shape | Past bug shape | Guard today |
| --- | --- | --- |
| Verdict from forwarding header | Spoofed `x-forwarded-for` marked `verified` | Peer-only `trustedPeerIp` (`server.ts`, server.ts:276); `ip_source` (`ipSource`, server.ts:1167-1171); `storedIpSource` (backfill-verified.ts:33) |
| Verdict falsehood on missing/IPv6 peers | IPv6 or unknown peer mislabelled spoofed | IPv4 + IPv6 normalization & fail-closed `unverifiable` (`classifyBot`, bot-verification.ts:361) |
| Web Bot Auth SSRF / forged agent | Unvalidated `Signature-Agent` URL fetching internal hosts | `isSafePublicHttpsUrl` (signals.ts:309) + fail-closed Ed25519 `verifyWebBotAuth` (signals.ts:525) |
| Webhook SSRF / alert spam | Unchecked webhook URLs or spoofed UAs triggering subscriber blasts | `validateWebhookUrl` (changes.ts:980) + live 2xx ping + HMAC `signWebhookPayload` (changes.ts:1035) + verified-only `detectCapabilityChanges` (changes.ts:624) |
| Reserved evidence spoofed from wire | Client sending reserved `x-*` headers | `SYNTHETIC_HEADER_PREFIXES` (storage.ts:41) stripped in `clientHeaders` (storage.ts:72) and `withEvidence` (storage.ts:1044) |
| Stored XSS / SVG / CSV / XML injection | Unescaped strings in HTML/SVG/CSV/Atom | `escapeHtml` (views.ts:87); `CANONICAL_ORIGIN` (views.ts:131); `csvCell` (reports.ts:745); `changesAtomXml` (changes.ts:901) |
| Credential disclosure in headers/APIs | `Cookie` / `Authorization` / `secret` exposed | `redactHeaders` (storage.ts:19) on write + read; `handleApiTrace` strips secret (server.ts:1530) |
| Concurrent hit count loss | Async read-modify-write drops | Atomic `commitHit` (storage.ts:910) + hourly `runRepairPass` (crons.ts:200) |
| Security headers missing on throws/404s | Bare 500s or edge-cached responses missing CSP | `securityHeaders` (server.ts:323-333) in `handler` (skipped only on immutable `101` WS upgrade, server.ts:2832) and `edgeCached` (server.ts:484) |

## 6. Security invariants for auditors

- **I1 — Peer-only verdicts.** `classifyBot` (bot-verification.ts:361) uses only `trustedPeerIp`
  (server.ts:276), never `clientIp` forwarding headers. `runBackfillVerified` (backfill-verified.ts:56)
  and `runVerifiedBackfillStep` (backfill-verified.ts:249) never promote claimed provenance
  (`storedIpSource`, backfill-verified.ts:33), and cron backfill skips rangeless/unavailable feeds
  rather than overwriting valid historical verdicts.
- **I2 — Reserved evidence namespace.** `x-report-*`, `x-timing-*`, and `x-payload-*` cannot enter
  from wire headers (`clientHeaders`, storage.ts:72; `withEvidence`, storage.ts:1044); annotations come
  only from `EVIDENCE_KEYS` (storage.ts:52).
- **I3 — Escape HTML/SVG/XML & neutralize CSV.** All untrusted strings go through `escapeHtml`
  (views.ts:87) in HTML/SVG cards (`traceOgSvg`, views.ts:3899; `agentOgSvg`, views.ts:3997;
  `changesPageHtml`, views.ts:4176), `escapeXml` in `changesAtomXml` (changes.ts:901), and CSV
  formula escaping (`csvCell`, reports.ts:745; `securityProbesToCsv`, security-probes.ts:646).
- **I4 — Unenumerable trace secrets.** Wrong/missing secrets on `/r/`, `speculation.json`, and
  `/r-disallowed/` return indistinguishable 404s via `storedSecret` (server.ts:783-792);
  `handleApiTrace` (server.ts:1530) strips the secret.
- **I5 — Bounded writes & deduped recon.** Record sizes, POST bodies, and unknown-404 paths are
  bounded before D1 insertion (`MAX_RECORD_BYTES`, storage.ts:665; `readBoundedBody`, server.ts:536;
  `logSecurityProbe`, security-probes.ts:236), and recon writes collapse via `UNIQUE (hour_bucket`
  (migrations/0001_initial.sql:94).
- **I6 — Fail-closed verdicts & Web Bot Auth.** Missing peer IPs, network errors, and invalid
  signatures never yield verified status (`getBotRanges`, bot-verification.ts:304; `verifyWebBotAuth`,
  signals.ts:525).
- **I7 — Credential redaction everywhere.** Sensitive headers are redacted on ingest (`clientHeaders`,
  storage.ts:72), recon capture (`logSecurityProbe`, security-probes.ts:236), and output
  (`redactHeaders`, storage.ts:19); `cookieSent` (server.ts:778) never records cookie values.
- **I8 — Probe durability & rollups.** `commitHit` (storage.ts:910) updates hit rows and counters
  atomically, and `runRepairPass` (crons.ts:200) reconciles counts, refreshes `daily_trace_rollups`
  (migrations/0002_rollups_and_signals.sql:4) and `daily_security_rollups`
  (migrations/0002_rollups_and_signals.sql:16), and expires old probes.
- **I9 — Defensive headers & safe edge cache.** `securityHeaders` (server.ts:323-333) wraps every
  non-`101` `routeHandler` (server.ts:2827) exit inside `handler` (server.ts:2804); `edgeCached`
  (server.ts:484) caches only public GET views. The third-party probe host is the one exception (4.10).
- **I10 — Verified-only alerts & SSRF/PII-safe subscriptions.** Only CIDR-verified or Web Bot Auth
  verified traces feed `detectCapabilityChanges` (changes.ts:624); email subscriptions require double
  opt-in (`confirmSubscription`, changes.ts:1461) and webhook subscriptions require
  `validateWebhookUrl` (changes.ts:980) plus live 2xx verification and HMAC-SHA256 signing
  (`signWebhookPayload`, changes.ts:1035), with zero subscriber PII on public routes.

## 7. Explicit exclusions (accepted risks / wontfix)

- **No login accounts.** Owner routes exist only under `/_fabric/admin/*` (`fabric.ts`): `identify`
  (fabric-access.ts) checks the signature, issuer, audience and expiry of the Cloudflare Access token,
  forms must come from this origin, and the routes can only answer and label proposals and questions.
  The sign-in cookie also reaches public pages, and trace storage redacts it (`SENSITIVE_HEADER_NAME`). Trace/analytics browsing stays completely public
  with bounded record sizes, hourly dedup in `security_probes`, edge caching on read-heavy views, and
  per-IP hourly caps (`MAX_SUBS_PER_IP_HOUR`, changes.ts:31) on single-purpose change subscriptions.
- **UA spoofing without published ranges or signatures is probabilistic.** Range-less bots remain
  `unverifiable` (`UNVERIFIABLE_BOTS`, bot-verification.ts:96); anomaly badges (`ANOMALY_LABELS`,
  signals.ts:12) are informational heuristics.
- **Inline `<style>` (`INLINE_STYLE`, views.ts:196) and `'wasm-unsafe-eval'` (`securityHeaders`,
  server.ts:323-333)** are intentional probe requirements (`jsBody`, probes.ts:378).
- **`/api/health`, `/health`, and `/healthz` (`repairHealth`, server.ts:2484-2499) disclose non-secret build/commit/cron status.**
- **Historical Deno KV traces migrated without `ip_source`** keep `ip_source = NULL` for provenance
  checks (`runBackfillVerified`, backfill-verified.ts:56), and D1 CLI operators (`createSqliteD1`,
  d1-client.ts:109; `createRemoteD1`, d1-client.ts:289) are trusted.
