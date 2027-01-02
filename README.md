# ua-tracer

A tiny instrument for answering a deceptively hard question: **when a user agent fetches a web page,
what does it actually do?** Does it download the CSS, JS, images, and fonts? Does it follow
resources that are _linked from_ those assets (a `background-image` or `@font-face` buried inside a
CSS file, an `<img>` inside an `<iframe>`, an `@import`)? Does it actually **execute** the
JavaScript, ES modules, `fetch()`, WebAssembly, or Web Workers — or just download the `.js` file and
stop? And, crucially, **is it really the bot its User-Agent claims to be**?

Live at **[uatracer.com](https://uatracer.com)**. Runs on **Cloudflare Workers + Cloudflare D1**
(SQLite at the edge). Styled after [aifoc.us](https://aifoc.us).

> Migrating historical data from Deno KV? See
> [docs/cloudflare-migration.md](docs/cloudflare-migration.md).

## How it works

Every `GET /` mints a unique **trace id** and a per-request **secret**, then renders an HTML page
whose assets all carry both in their path:

```
/r/{id}/{secret}/style.css     real stylesheet
/r/{id}/{secret}/main.js       real script
/r/{id}/{secret}/photo.png     real PNG (referenced by <img>)
/r/{id}/{secret}/lazy.png      below-the-fold loading="lazy" image
/r/{id}/{secret}/font.woff2    real woff2 (preloaded + used via CSS)
```

The secret prevents bots or scanners guessing `/r/{id}/...` from fabricating hits. (Historical
secretless traces imported from Deno KV still resolve `/r/{id}/...`.)

On top of the direct assets, the page and its assets reference _layered_ runtime probes:

| Probe (`/r/{id}/{secret}/…`)               | Referenced from                                                             | Hitting it proves…                                                   |
| ------------------------------------------ | --------------------------------------------------------------------------- | -------------------------------------------------------------------- |
| `css-bg.png`                               | `background-image:` on a rendered element, inside `style.css`               | the UA parsed the CSS, rendered the box, and followed a URL inside   |
| `css-font.woff2`                           | `@font-face { src: }` used by rendered text, inside `style.css`             | the UA resolved a CSS `@font-face` source                            |
| `import.css`                               | `@import` at the top of `style.css`                                         | the UA followed a CSS `@import`                                      |
| `manifest.json` → `manifest-icon.png`      | `<link rel="manifest">`, then `icons[].src` inside it                       | the UA fetched **and parsed** the web-app manifest                   |
| `favicon.ico` / `apple-touch-icon.png`     | `<link rel="icon">` / `<link rel="apple-touch-icon">`                       | the UA fetched the favicon / iOS home-screen icon                    |
| `preload.png` / `prefetch.png`             | `<link rel="preload" as="image">` / `<link rel="prefetch">`                 | the UA honoured a speculative preload / prefetch hint                |
| `og-image.png` / `twitter-image.png`       | `<meta property="og:image">` / `<meta name="twitter:image">`                | a social unfurler fetched the Open Graph / Twitter card image        |
| the `<iframe>` document → `iframe-img.png` | `<iframe src>`, then an `<img>` inside that document                        | the UA loaded **and parsed** the subframe                            |
| `js-ran.gif`                               | `new Image().src = …` inside `main.js`, at runtime                          | the UA **executed** classic JS (not merely downloaded it)            |
| `module.js` → `module-ran.gif`             | `<script type="module">`, then a runtime beacon inside it                   | the UA **executed an ES module**                                     |
| `fetch-ran.json`                           | `fetch(…)` inside `main.js`                                                 | the UA **executed Fetch + Promises**                                 |
| `wasm-ran.gif`                             | `WebAssembly.instantiate(...)` callback inside `main.js`                    | the UA **executed WebAssembly** (`'wasm-unsafe-eval'` CSP)           |
| `worker.js` → `worker-ran.gif`             | `new Worker(…)` inside `main.js`                                            | the UA **spawned a dedicated Web Worker**                            |
| `html-link.html`                           | a plain `<a href>` in the homepage HTML                                     | the agent follows links it finds in the HTML source                  |
| `js-link.html`                             | an `<a href>` that `main.js` adds to the DOM (never in the HTML)            | the agent **read links from the rendered page**, not the raw HTML    |
| `wasm-link.html`                           | an `<a href>` `main.js` adds only after a Wasm export returns 42            | the agent rendered a page whose content depends on WebAssembly       |
| `csp-report` / `report`                    | `report-uri` / `report-to` CSP directive + `ReportingObserver`              | the UA **enforced CSP** / Reporting API and posted a report          |
| `timing`                                   | a `POST` from `main.js` carrying `performance.getEntriesByType('resource')` | a real engine ran and produced a client-side waterfall               |

The three link probes answer "does this agent read the rendered page, or only the HTML it was
sent?". A crawler that renders often queues links and fetches them later, possibly from another
IP, so a follow is matched to its trace by the per-trace secret in the URL, never by IP, and the
trace page shows how long after the visit it arrived and whether the follower claimed a different
user agent. The target page is `noindex` and contains no links.

**Platform APIs and automation signs.** `main.js` also checks which of about 90 web platform APIs exist
(storage, workers, media, device, identity, built-in AI and others) and whether the browser is
automated: `navigator.webdriver`, HeadlessChrome, what Puppeteer, Playwright and ChromeDriver leave in
the page, and weaker hints such as their default viewport sizes, `--hide-scrollbars` or a missing
`window.chrome`. An automated browser can hide all of these, so no sign does not mean no automation.
It is not a fingerprint. It asks only whether a name exists, never reads a value, and leaves
out canvas, WebGL and audio output, fonts, screen size, languages and hardware. Answers are counted per
day and browser version with no address or time; a trace id is kept only beside a definite automation
sign. These results are not public yet either: the owner reads them at `/_fabric/admin/platform`.

**Page API calls.** Once `main.js` has done its own work, it wraps about 30 page APIs to see which ones
other scripts call: WebMCP (`getTools()`, `executeTool()`, `registerTool()`), reading the page (`innerText`,
`querySelectorAll("*")`), finding what can be clicked (`getComputedStyle()`, `elementFromPoint()`) and acting
(`click()`, `dispatchEvent()`, setting a field). It also counts events made by a script rather than by a
person, and notes when one of the page's two WebMCP tools runs. It keeps names, rounded counts and the order
of first use, never arguments, values or text, and sends one request per visit, or none if nothing was
called. It cannot see extension content scripts, accessibility tree reads, screenshots, or a built-in agent
that only lists the tools. Results are counted per day and browser version with no address or time; a trace
id is kept only when one of our WebMCP tools ran. The owner reads them at `/_fabric/admin/api-calls`.

**Third-party fetches.** The homepage also references a second site: this Worker's own `workers.dev`
address, which browsers treat as cross-site from `uatracer.com`. It serves an image, a stylesheet (with
a font and a background image), a script, a `fetch()` target, a beacon and an iframe with an image.
Many scrapers fetch only from the page's own host, and blockers often drop scripts or beacons but keep
images. These results are not public yet: they are kept apart from the trace, and the owner reads them
at `/_fabric/admin/third-party`, next to the first-party result for the same kind. Set
`THIRD_PARTY_ORIGIN` in `wrangler.jsonc` to another hostname routed to this Worker to change the second
site, or remove it to take the probes off the page.

**Markdown visits.** A client whose `Accept` header prefers `text/markdown` over HTML gets Markdown from every
page, at the same address; adding `.md` to a page's address works without the header. The Markdown
homepage runs nothing, so it tests what the client does next. It writes the same kind of link many ways
(inline, relative, reference, autolink, bare, in a table, footnote, HTML, code, front matter, a comment),
adds images and a chain of three pages, and gives each its own address. Links to the site's real pages are
tagged so that a follow-up counts towards the visit. The trace page lists what was requested, and the owner reads
the totals per agent at `/_fabric/admin/markdown`.

Each trace also records **Edge & State signals**:

- **Cloudflare `request.cf` telemetry**: ASN, AS organization, country, edge PoP (`colo`), HTTP protocol (`HTTP/2`, `HTTP/3`), TLS version/cipher, and TCP/QUIC RTT.
- **Sub-request cookie persistence (`cookieSent`)**: boolean indicating whether the `ua-tracer-trace` cookie came back on asset fetches (without storing the raw cookie value).
- **Content negotiation & Client Hints**: `Accept-CH` (`Sec-CH-UA*`) and `Accept: text/markdown` detection.
- **Header consistency flags**: a modern Chrome, Edge, Firefox or Safari (17+) user agent arriving with no `Sec-Fetch-*` headers (`missing-sec-fetch`), `Sec-Fetch-*` values or combinations no browser sends (`sec-fetch-invalid`, e.g. only some of Site/Mode/Dest, `navigate` to an image, `Sec-Fetch-User` off a navigation), and `Sec-CH-UA` from a Firefox or Safari user agent (`client-hints-non-chromium`). These sit beside the existing `missing-sec-ch-ua` and `sec-ch-ua-mismatch` flags.

## Is it really that bot? (IPv4 & IPv6 IP-range verification)

ua-tracer caches published CIDR lists daily in D1 (`bot_ranges`) and tags every claimed bot trace
using the trusted edge connection IP (`CF-Connecting-IP` in Workers, **never** client-written
`x-forwarded-for`):

- **verified** — UA claims bot X and the trusted IP falls inside X's published IPv4 or IPv6 CIDR.
- **unverified** — UA claims bot X, ranges exist for that IP family, and the IP is outside them.
- **unverifiable** — ua-tracer checks no range feed for that bot (`facebookexternalhit`,
  `Slackbot`, `CCBot`, `Bytespider`), ranges for that address family are not published/unavailable,
  or no trusted peer address was recorded.

Verified operators (14 published range feeds): **Googlebot, GPTBot, OAI-SearchBot, ChatGPT-User,
Bingbot, ClaudeBot / Claude-User / Claude-SearchBot, Applebot, PerplexityBot, Perplexity-User,
MistralAI-User, DuckDuckBot, DuckAssistBot, SeznamBot, and AhrefsBot**.

Crawlers that document a reverse-DNS domain instead of IP ranges (**YandexBot**, **Baiduspider**,
**Yahoo! Slurp**, **Amazonbot**, **TelegramBot**, and **Twitterbot**) are checked by
forward-confirmed reverse DNS: the IP's PTR name must end in the operator's domain and resolve back
to the same IP. Lookups go over DNS-over-HTTPS in the hourly cron, never on the request path; a
visit is first tagged unverifiable, then re-tagged within the hour, and later visits from the same
IP use the cached verdict for 7 days. When published ranges or verification rules are updated, the
hourly cron also sweeps existing traces automatically in resumable 10,000-row batches.

## Unsolicited & security recon probes

- **Well-known / agent files** (`/robots.txt`, `/sitemap.xml`, `/llms.txt`, `/llms-full.txt`,
  `/openapi.json`, `/.well-known/*`, `/ai.txt`, `/security.txt`, `/humans.txt`, `/favicon.ico`) are
  recorded in `probes` (`7`-day TTL, visible at `/traces#unsolicited`), whether the file exists or the
  answer is a 404.
- **Security & recon sensor (`/traces#security`, `/api/security-probes`)**: unknown 404 requests
  matching scanner patterns (`secrets`, `cms-exploit`, `admin-debug`, `injection-traversal`,
  `backup-archive`, `cloud-metadata`) are answered with a plain `404` and logged into
  `security_probes`, burst-deduplicated per `(hour_bucket, ip, category, path)` with a 30-day TTL.

## Who can see an IP address

Addresses are stored so that bots can be verified, but only one kind is shown: a trace **verified**
against IP ranges its operator publishes. For every other trace (people, unlisted agents, spoofed
bots, and bots verified only by reverse DNS or a signature) and for all scanner records, pages, JSON
and CSV return `[ip hidden]`, and address headers such as `CF-Connecting-IP` and `X-Forwarded-For`
are masked. A request from another address on a verified bot's trace is hidden too.

## Pages & JSON/CSV APIs

- **`/`** — mints a fresh trace and shows recent traces & the per-UA leaderboard (`?ua=`).
- **`/traces`** — read-only multi-filter browser (`?ua=`, `?verified=`, `?bot=`, `?kind=`, `?asn=`,
  `?country=`, `?proto=`, `?js=1`, `?sec_cat=`, `#unsolicited`, `#security`).
- **`/reports`** — analytics dashboard with daily SVG activity trend chart, crawler capability
  heatmap matrix, bot spoofing & offending ASN breakdown, HTTP/TLS telemetry, and recon summary
  (`?window=24h|7d|30d|all`).
- **`/robots-scorecard`** — robots.txt compliance scorecard: for each named bot over 30 days, how
  many traces fetched the robots.txt-disallowed `/r-disallowed/` trap, how many robots.txt requests
  named it (7 days), and spoofed-UA trap fetches kept apart from the real bot's verdict.
- **`/realtime`** — Live Realtime Crawl Observatory: dark/light auto-refreshing stream of recent
  crawls, edge PoP map, 60-sample activity pulse, JS depth tiering, live `/api/trace/{id}`
  waterfall inspector, well-known fetches, and security recon events (JSON at `/api/realtime`).
- **`/capabilities`** — "Can bots use it?": a caniuse-style table comparing 58 measured capabilities
  (CSS, fonts, AVIF, redirects, JS, ES modules, fetch, Wasm, workers, WebSocket, WebMCP,
  HTTP/2 & HTTP/3, TLS, UA client hints, Web Bot Auth, robots.txt and media-query traps) over 30
  days of verified bot traffic, with `?add=` columns to compare browsers or unverified crawlers. JSON
  at `/api/capabilities`.
- **`/spoofing`** — bot spoofing alerts: an hourly detector flags any network that sends 5+ requests
  in 24 hours claiming a bot whose published IP ranges it is not in (once a week per bot and
  network). Atom at `/spoofing.xml`, JSON at `/api/spoofing-alerts`, and email/webhook delivery for
  `/changes` subscribers who tick "spoofing alerts" (webhook event `spoofing.alerts`).
- **`/links`** — private labelled test links for your own agent: create a link with a label
  (`POST /api/test-links`), point the agent at `/?l={linkId}`, and read only its traces at a private
  `/links/{viewToken}` (JSON at `/api/links/{viewToken}`). Links expire after 30 days; the traces are
  still ordinary public traces.
- **`/dataset`** — the open dataset: every trace, one file set per UTC day, exported by the hourly
  cron to R2 the day after (gzipped NDJSON parts + `manifest.json` with SHA-256s, index at
  `/data/v1/index.json`). IPs are cut to /24 or /48 and headers are left out. Needs the optional
  `DATA` R2 binding (bucket `ua-tracer-data`); without it the page says the export has not run.
- **`/trace/{id}`** — trace detail page with server-side SVG request waterfall, edge telemetry strip,
  cookie/hint badges, redacted headers, client-side resource waterfall, and auto-refresh via
  `/static/trace-live.js`.
- **Read-only JSON & CSV APIs**:
  - `/api/traces` — paginated filtered trace query (`&format=csv` returns formula-safe CSV).
  - `/api/trace/{id}` — trace record + hits as JSON (with `secret` stripped and headers redacted).
  - `/api/stats` — full analytics snapshot JSON backing `/reports`.
  - `/api/drift` — Bot Drift Watchlist JSON comparing verified bot capability rates in the last 7 days vs the prior 30-day baseline (day -37 to day -7).
  - `/drift.xml` — Atom 1.0 XML feed of notable verified bot capability shifts in the Bot Drift Watchlist.
  - `/api/robots-scorecard` — the robots.txt compliance scorecard as JSON.
  - `/api/security-probes` — recon probe summary + recent deduplicated scanner buckets.
  - `/api/health` — `{ ok, ts, build, repair }` (`CF_VERSION_METADATA.id` + cron health).

## For agents

Each of these is also a test: `/traces#unsolicited` shows who asked for it.

- **`/llms.txt`** and **`/llms-full.txt`**: a short index, and a full reference of every API, tool,
  agent and resource kind.
- **`/openapi.json`**: every public JSON API (OpenAPI 3.1), listed in `/.well-known/api-catalog`
  (RFC 9727).
- **`/mcp`**: a read-only MCP server over those APIs, with no sign-in. Its server card is at
  `/mcp/server-card`, listed in `/.well-known/ai-catalog.json`. Calls are recorded as `/mcp#` and the
  method or tool.
- **`/.well-known/agent-skills/index.json`**: the `test-your-agent` skill, which shows an agent how to
  measure what another agent does here.
- **`robots.txt`** has a Content Signals line that allows search, AI answers and AI training.
- Every page has a `Link` header that points to these files.

## Fabric: read the code, suggest a change, ask a question

`/_fabric` follows the [Fabric protocol](https://fabric.stevekrouse.com/protocol), so a person or an
agent without an account can read this site's source, propose a change to it, or send a question.
Nothing sent there runs. It never returns traces, which carry full IP addresses; its data address
points to the anonymised open dataset.

- The owner reads and answers at `/_fabric/admin`, and publishes a proposal there. The owner's agents
  use the MCP tools at `/_fabric/admin/mcp`: they read the inbox and the queue, reply, and record what
  became of a proposal. The sender sees whether the owner or the owner's agent answered.
- Cloudflare Access signs both in. Add a self-hosted application for the hostname with the path
  `_fabric/admin`, then set the secrets `ACCESS_TEAM_DOMAIN` (such as `example.cloudflareaccess.com`)
  and `ACCESS_AUD` (the application's Audience tag). Without them both addresses are a 404.
- `FABRIC_NOTIFY_TO` (secret) is the address mailed about new ones, at most 10 times a day.

Applying an accepted change is an ordinary commit here; the Worker has no GitHub access.

## Run locally

```sh
npm install
npm run db:migrate:local
npm run dev                  # local Wrangler worker dev server
```

Maintenance & verification CLIs (`CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_D1_DATABASE_ID`,
`CLOUDFLARE_API_TOKEN` for remote D1, or `--sqlite <path>` for local):

```sh
npm run backfill             # recompute trace stats & ua_aggregates
npm run backfill-verify      # re-tag traces with IPv4/IPv6 CIDR verification
npm run deploy:check         # probe /api/health for CF build id
```

## Deploys

- **Production** deploys from `main` through Cloudflare Workers Builds, which runs
  `npm run deploy` (`tools/deploy.mjs` injects the commit as `GIT_COMMIT`). Set the build
  variable `UA_TRACER_MIGRATE=1`, and give the build token D1 Edit, to apply pending D1
  migrations before each deploy; without it migrations stay a manual
  `npm run db:migrate:remote`.
- **CI** (`.github/workflows/ci.yml`) runs the fast gate, every hermetic suite and the
  headless-Chrome browser journey on each pull request and push to `main`.
- **Production health** (`.github/workflows/production-health.yml`) runs on each push, every
  3 hours and on demand. On a push it waits up to 15 minutes for that commit to be live, then
  fails if the hourly repair cron is unregistered, stale or erroring.
- **Rollback**: Cloudflare dashboard, Workers > ua-tracer > Deployments, or
  `npx wrangler rollback <version-id>`.

## Tests & gate

```sh
npm run test:fast    # fmt + lint + typecheck + only affected suites
npm run test:full    # every suite, including real headless Chrome journey
npm run test:file -- tests/http_test.ts   # single suite via Vitest
```

Tests run hermetically against an in-memory SQLite D1 (`tests/testenv.ts`) with `globalThis.fetch`
blocked. Gate budgets and path mappings are documented in [docs/speed.md](docs/speed.md).

## License

MIT © Paul Kinlan
