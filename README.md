<div align="center">

# ScoutOSINT

**A local-first, MCP-native OSINT harness for analysts who already have an AI.**

Bring your own model, provider, or agent. Scout supplies the shovel: registered OSINT tools, an evidence-linked research map, an identity-centric relationship graph, policy and approval gates, watchlists, dossiers, replay, and evaluation.

[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB?style=flat-square&logo=python&logoColor=white)](#quickstart)
[![Local-first](https://img.shields.io/badge/local--first-no%20telemetry-2ea44f?style=flat-square)](#security-and-opsec)
[![MCP native](https://img.shields.io/badge/MCP-native-6f42c1?style=flat-square)](#mcp-tools)
[![License MIT](https://img.shields.io/badge/license-MIT-green?style=flat-square)](LICENSE)
[![Status](https://img.shields.io/badge/status-working%20local%20MVP-orange?style=flat-square)](#status)

[Quickstart](#quickstart) · [Why Scout](#why-scout) · [Features](#whats-inside) · [MCP tools](#mcp-tools) · [Providers](#bring-your-own-ai) · [Configuration](#configuration) · [CLI & SDK](#cli-and-sdk) · [Development](#development)

</div>

> *AI agents are already a powerful OSINT tool in the right hands—but it felt like digging with a stick. This is the shovel you were looking for.*

Scout is **not** another packaged OSINT app, tool directory, data broker, or chat UI around web search. It is an OSINT-specific harness for people who already have an AI: the agent plans the investigation, but it cannot invent tools. Only manifests from configured MCP servers exist, every call is schema- and policy-checked, retrieved content is treated as untrusted evidence, and every finding must resolve to retained evidence.

**Run it yourself:** clone the repo, `uv sync`, `uv run scout serve`. No hosted account or telemetry, and no LLM key is required to start.

---

## Quickstart

**Requirements:** [Python 3.12+](https://www.python.org/) and [`uv`](https://docs.astral.sh/uv/). No LLM key or API keys are required to start.

```bash
git clone https://github.com/abeb021/ScoutOSINT.git
cd ScoutOSINT
uv sync
uv run scout serve --host 127.0.0.1 --port 8765
```

You should see:

```text
Scout AI local server: http://127.0.0.1:8765
Local data dir: /home/you/.local/share/scout
Local API token file: /home/you/.local/share/scout/api_token
```

Open <http://127.0.0.1:8765>. The local token is injected into the served page; direct API/SDK/CLI calls read it from `<data_dir>/api_token` (default data dir `~/.local/share/scout`, override with `SCOUT_DATA_DIR`; the SDK honors `SCOUT_DATA_DIR` for its default token path too).

On a fresh real server start, Scout **auto-seeds** the keyless `web` MCP server template into `<data_dir>/mcp_servers.json` and uses the deterministic `web-local` planner when no LLM is configured. You can also run `uv run scout init` explicitly to initialize a data directory.

### Your first investigation

1. Open the web UI.
2. **Bring your own AI (optional):** top-right **⋯** menu → **Connect AI** → pick a preset, add your key or endpoint, test it, and set it as default. If you skip this, Scout can still run the local deterministic planner with public-web tools.
3. **Add more tools (optional):** top-right **⋯** menu → **MCP tools** → apply **Passive DNS, email auth & WHOIS** (`dns`), **Open-source OSINT ecosystem tools** (`osint`), and/or **Extended source intelligence** (`intel`) and save. The `web` template is already seeded on a fresh start.
4. Start a **New chat** and enter a selector or question. Follow-up messages join the same session; approvals appear inline when a tool needs sign-off.
5. Open **Artifacts** from the top-right menu to inspect the Dossier, Research map, **Link chart**, Evidence, Approvals, Runs & replay, Report, Benchmark, and Team views. Open **Watchlists** from the sidebar/topbar to monitor selectors over time.

Routes are deep-linkable and reload-safe: `/`, `/cases/{id}`, `/cases/{id}/artifacts/{tab}`, `/cases/{id}/evidence/{evidenceId}`, `/cases/{id}/runs/{runId}`, `/search?q=...`, `/watchlists`, `/watchlists/{id}`.

### Docker

```bash
docker compose up --build
```

Open <http://127.0.0.1:8765>. The container runs as a non-root user, requires explicit opt-in for non-loopback binding with `SCOUT_ALLOW_REMOTE_UI=1` or `--allow-remote-ui` (enabled in `docker-compose.yml`, which publishes only `127.0.0.1:8765`), and persists state in `./scout-data`. Optional provider environment variables are shown in `docker-compose.yml`.

---

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — component map, runtime topology, data flow, storage layout, security boundaries.
- [SECURITY.md](SECURITY.md) — local-first threat model, secret handling, supported scope, private vulnerability reporting, residual risks.
- [BENCHMARK.md](BENCHMARK.md) — hermetic and live-web benchmark methodology, metrics, baselines, task contribution rules.
- [CONTRIBUTING.md](CONTRIBUTING.md) — setup, checks, worktree conventions, MCP/provider/UI/benchmark contribution rules.
- [CHANGELOG.md](CHANGELOG.md) — release history and notable changes.
- [RELEASING.md](RELEASING.md) — versioning, artifact verification, container and release checklist.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — contributor expectations.

---

## Why Scout

Most AI-assisted OSINT workflows are either a packaged app with its own opinions or a general agent improvising with ad-hoc browsing. Scout fills the gap for analysts who want to **keep their own AI** while adding the engineering discipline investigations need:

| | Packaged OSINT app | Raw agent + browser | **ScoutOSINT** |
|---|---|---|---|
| Tool surface | App-defined modules | Ad-hoc, can hallucinate capabilities | Registered MCP manifests only; input/output schema and policy checked |
| Evidence | Varies | Citations scattered in chat | Every finding links to a retained evidence record + hash |
| Identity analysis | Separate tool/workflow | Rebuilt by hand in prompts | Typed identity graph, relationship edges, `same_as` review, edit/merge |
| Permissions | App settings | Prompt-only | Restricted-by-default policy, approvals, budgets, URL risk checks, sandbox modes |
| Monitoring | Separate product/tier | Manual reruns | Local watchlists with deterministic change detection and opt-in scheduler |
| Replay & evaluation | Limited | None | Append-only event log, SSE live updates, replay/diff, branches, benchmarks |
| Model choice | Locked to vendor | Any | OpenAI-compatible, Anthropic, OpenCode Go, local models, deterministic fallback |

Scout is **local-first**: case state, evidence blobs, provider keys, watchlists, and logs stay on your machine. It is **MCP-first**: built-in tools are stdio MCP servers, and Scout can expose itself to other MCP clients. It is **independent**: other OSINT agents such as OpenOSINT and Aether are prior art/competitors, not dependencies or forks.

---

## What's inside

### Chat-first investigation workspace
- Dark graphite **harness-style chat UI** with a first-class **light theme**: sidebar sessions, conversation thread with concise collapsible activity steps, inline approval cards, and a per-session Artifacts pane hidden behind the topbar until outputs exist.
- **Composer:** arrow sends; while an agent is active, an empty input turns into a square **Stop** button, while typed text sends via **Steer** (injects a live analyst note) or **Queue** (auto-sends after the current run, chosen by right-clicking the arrow or via the delivery control).
- Resizable sidebar, chat/artifacts split, textareas, and modals; responsive drawer and touch-friendly layout on narrow screens.
- Live provider/model selector populated from each configured profile's `/models` endpoint; assistant replies show the provider/model used.
- **Routing & shortcuts:** reload-safe SPA routes for cases, artifact tabs, evidence items, run replay, global search, and watchlists; keyboard shortcuts (`/` search, `n` new chat, `?` help, `Escape` close).
- **SSE live updates:** authenticated event streaming with heartbeats/reconnect and automatic fallback to polling if streaming is unavailable; terminal events suppress tight reconnect loops and trigger a single refresh instead.
- **Role-aware UI and audit polish:** viewer, analyst, and admin roles gate controls consistently with the API (viewer read-only states, analyst mutations, admin-only settings/MCP/team/import/provider management and team tab), with clear read-only notices and backend error/retry states. Hidden dossier/diagram/identity slices defer refresh until their tab opens, concurrent slice loads are single-flight, compact run/lists use `include_checkpoint=false`, failed provider model loads retry on explicit refresh, report/evidence render signatures are compact hashes, statuses/watchlist skip reasons are humanized, and MCP sandbox modes use friendly labels.
- **Global search:** cross-case/current-case search across cases, nodes, edges, evidence, events, and reports with grouped results and match highlighting.
- **Accessibility/motion:** keyboard/focus handling, ARIA tabs/menus/dialogs, focus trapping, reduced-motion support, and restrained compositor-friendly transitions for panes, tabs, modals, menus, toasts, and new chat items. Render caching skips unchanged hidden panels, chat streaming uses keyed node reconciliation instead of rebuilding the thread, and high-frequency drag/scroll updates are requestAnimationFrame-throttled.
- **Mobile & responsive hardening:** dynamic viewport-height sync (`visualViewport`/`100dvh`), safe-area insets, 44px coarse-pointer touch targets, 16px mobile inputs to avoid zoom, momentum/overscroll-contained panes, horizontal tab/table scrolling, on-screen delivery menus with on-screen keyboards, and touch-friendly sidebar/artifacts/modals. Touch keyboards keep Enter as newline in composers (desktop Enter sends, Shift+Enter newline; IME composition is ignored).
- **Zero-build ES module frontend:** static JS modules under `web/static/js/` are explicit ES modules with a single `/static/js/app.js` entry (plus a legacy compatibility shim at `/static/app.js`), shared `core.js` state/helpers, JSDoc annotations, Node `node:test` unit tests, a module-graph validator, and optional `tsc -p jsconfig.json` check — still served directly with no runtime build step and strict CSP.

### Evidence-first research map and verification
- **Research map nodes:** questions, hypotheses, leads, entities, evidence, findings, contradictions, gaps, and reports with typed edges.
- **Findings must cite evidence IDs.** A deterministic claim-evidence verifier checks protected identifiers/numbers/dates and content-term overlap, including bounded shorthand range/list expansion (`route1-3`/`route1/2/3`), JSON list-length counts (`7 selectors checked` from a 7-item list), and conservative morphology/synonyms; every expanded identifier must ground, so fabricated ranges/counts still fail. Findings carry a confidence vocabulary (`confirmed`, `probable`, `unverified`, `inferred`, `speculative`) distinct from review status.
- **Untrusted-data boundaries:** planner state is serialized with pinned-context evidence and wrapped in per-request random-nonce delimiters; delimiter-shaped tokens are scrubbed from tool output, and report sources/citations/risk reasons are built deterministically outside the LLM.
- **Dossier + reports:** target identity, profiles/accounts, linked entities (including optional per-platform `platform_evidence` mappings), relationships, queries/search trail, findings with citations, deduplicated retained source cards, timeline, gaps, identity candidates, methodology, and limitations. Search results are filtered for relevance to the selector/target (irrelevant fallback hits are counted, not listed as profiles); profiles separate search-snippet provenance from live-page metadata with stale-snippet hints and mirror/unverified credibility flags. Reports expose a confidence breakdown alongside review-status counts so `needs_review` + `confirmed` analytic confidence is unambiguous. Export reports as JSON, Markdown, self-contained HTML, or minimal pure-Python PDF.
- **Playbooks and OSINT skills:** versioned `person_username`, `company_registry`, and `domain_infrastructure` playbooks plus a curated, MIT-attributed OSINT tradecraft skills pack covering evidence integrity, source verification, triangulation, analytic techniques, OPSEC boundaries, reporting quality, and passive pivot chains. Inspect them via `/api/skills`, `scout skills`, SDK, or Scout MCP tools.

### Identity-centric graph (Aether-style parity)
- **Typed identities:** `person`, `username`, `profile`, `email`, `phone`, `organization`, `domain`, `url`, `ip`, `photo`, `location`, and `other`, with identity fields `username`, `email`, `phone`, `organization`, `location`, `profile_url`, validated `photo_url`/`avatar_url`, `platforms`, optional `platform_evidence` mappings, `status`, `confidence`, and linked `evidence_ids`.
- **Selector-family encoding:** identity → circle, infrastructure → square, artifact/photo → diamond, contact → triangle, unknown → hollow — applied in the Link chart, Research map graph/cards, legend, inspector, and exports.
- **Status-ring semantics:** confirmed/probable → solid ring, candidate → dashed ring + italic label, open → broken ring at 12 o'clock, excluded → hatched fill + strikethrough.
- **Graph workspace:** photo/avatar cards with initials fallback, connectivity-sized plates, live new-node pulse, force-directed or grouped-column layouts, pan/zoom/scroll-zoom/auto-fit, drag-to-arrange, search/type/status filters, corner-bracket + crosshair selection with neighborhood dimming, and an inspector panel with citations and evidence links.
- **Signal-weighted identity resolution:** catalogued strong/medium/weak/negative signals combine via noisy-OR with negative subtraction, multiplicative hop decay for pivot paths, rarity weighting, and Jaro-Winkler + Soundex fuzzy-name matching with ASCII-fold/token-coverage safeguards; candidate results include an explainable per-signal breakdown.
- **Avatar perceptual hashing:** bounded image dHash correlation (`avatar_phash_match`) with degenerate/placeholder rejection and Hamming-distance explanation; the API/SDK can compute and store an entity's `avatar_dhash` (`POST /api/cases/{case_id}/entities/{entity_id}/avatar-hash`).
- **Bounded pivot engine & target classifier:** deterministic classifier (`email` → `phone` → `evm_address`/`ens` → `domain` → `username` → person/company/topic, with ranked candidates and overrides) feeds playbook inference via `/api/classify` and `scout classify`; a pure `scout.pivot` engine supports bounded auto vs approval-gated interactive identifier expansion with a hard depth ceiling (3) and decayed confidence thresholds.
- **Identity editing:** edit entities, delete entities with safe edge cascade, and merge duplicate identities through API, SDK, MCP tools, and UI (including field/identifier/evidence combining and relationship rewiring).
- **Local media privacy:** remote identity photos/avatars load through the authenticated `/api/media` proxy/cache (SSRF-safe, raster-only, bounded, LRU eviction) instead of direct browser requests to third-party hosts; failed loads fall back to initials.
- **Evidence-linked relationships:** typed edges (`same_as`, `alias_of`, `owns`, `operates`, `uses`, `works_at`, `member_of`, `located_in`, `contacted_via`, `has_account`, `has_profile`, `has_username`, `has_email`, `has_phone`, `has_photo`, `resides_at`, `registered_with`, etc.) with confidence/evidence metadata.
- **Exports:** `scout.link_chart.v1` JSON, Markdown briefs, Mermaid, and standalone SVG (including a Python SVG export path); dossier and report exports carry the same identity fields.

### Runs, branches, replay, evaluation, and watchlists
- **Planner → Executor → Verifier → Reporter** loop with checkpoint/resume, automatic planner JSON repair/retry, transient provider retries, context compaction summaries, pause/cancel/steer, and per-run budgets (`max_tool_calls`, `max_tokens`, `max_cost_usd`, `max_seconds`, `max_steps`).
- **Tool result semantics & citable error evidence:** tool outputs are classified as `ok` / `partial` / `error` (error-only provider payloads are not silently recorded as successful), and failed tool calls (HTTP 404/502, MCP `isError`, validation/gateway errors) are retained as bounded, redacted, citable EvidenceRecords containing tool metadata/error/arguments so facts like “requested URL returned 404” can be cited. Cross-run content fingerprinting ignores volatile fetch-envelope timestamps and reuses an existing evidence ID/blob/node when the same tool call returns identical content across runs — while still executing tools on every run so changed results are stored fresh; new runs see bounded `existing_evidence` summaries in planner state.
- **Parallel branches:** fork a run into an isolated branch snapshot, inspect its map/report and diff, selectively merge nodes/edges with conflict policies (`prefer_branch`, `prefer_main`, `fail`), and audit merge conflicts/results.
- **Replay and audit:** hash-chained append-only event log with cursor pagination, replay/diff, local diagnostics (`/api/diagnostics`, per-case diagnostics, JSONL logs), and schema migration tracking (SQLite schema v2).
- **Benchmarks:** hermetic multi-playbook tasks plus explicit policy/prompt-injection/adversarial identity checks; live-web suite with caching and snapshot bundles measuring citation accuracy, false positives, completeness, identity P/R/F1, policy adherence, injection resistance, tool error rate, cached-call ratio, reproducibility, time, cost, and tool calls. External task files require provenance metadata (`source`, `license`, optional collector/date notes) and run via `scout benchmark --tasks FILE`.
- **Local watchlists/monitoring:** persistent per-watchlist cases, deterministic change detection across evidence/findings/entities, canonical/volatile-field-aware snapshots, and absent-vs-unknown suppression: removals from failed/partial/denied sources are suppressed rather than reported as changes, and comparisons use the last completed baseline. Change and run history, API/CLI/UI management, an opt-in scheduler (`SCOUT_WATCHLIST_INTERVAL_SECONDS`), and opt-in **contentless** Telegram/SMTP notifications (target name + "changed" only; `SCOUT_NOTIFY_*`) are supported. No hosted account is required.
- **Local team roles:** admin/analyst/viewer with hashed local tokens (`<data_dir>/team.json`, mode 0600); owner is implicit via the local API token.

---

## MCP tools

Scout ships four installable built-in stdio MCP servers (`web`, `dns`, `osint`, `intel`) plus a Scout-as-MCP-server for other clients. Configure them from the top-right **MCP tools** manager, the API, `scout connect`, or `<data_dir>/mcp_servers.json`. Templates use `${ENV_VAR:-}` placeholders so server discovery works without keys; keyed tools return clear errors only when called without credentials.

### OSINT ecosystem server (`osint`)

Coverage and passive-by-default behavior were checked against the upstream [OpenOSINT](https://github.com/OpenOSINT/OpenOSINT) repository (v2.42.0, commit `2d35a8db`) as prior art; Scout keeps its own structured JSON schemas, policy engine, and evidence flow. It exposes **27 tools: 22 passive by default, 1 opt-in on-chain lookup (`onchain_lookup`, hidden until `SCOUT_OSINT_ALLOW_ONCHAIN=1`/`--allow-onchain`), and 4 active enumeration tools hidden until `SCOUT_OSINT_ALLOW_ACTIVE=1`/`--allow-active`**.

**Active tools are hidden from `tools/list` and refused with a structured `disabled_in_passive_mode` error until you opt in with `--allow-active` or `SCOUT_OSINT_ALLOW_ACTIVE=1`; `onchain_lookup` stays hidden/refused until `--allow-onchain` or `SCOUT_OSINT_ALLOW_ONCHAIN=1`.** Even after opt-in, Scout's restricted mode still requires analyst approval for active/high-noise tools.

| Tool | What it finds | Default | Needs |
|---|---|---|---|
| `generate_dorks` | 12 targeted Google dork queries/URLs, built locally (no network) | passive / none | none |
| `whois_lookup` | RDAP WHOIS registration data (registrar, dates, age, nameservers) | passive / none | network |
| `shodan_host_lookup` | Shodan host data: ports, hostnames, org/ASN/geo, services, CVEs | passive / low | `SHODAN_API_KEY` |
| `shodan_search` | Shodan index/banner search matches and totals | passive / low | `SHODAN_API_KEY` |
| `virustotal_lookup` | VirusTotal v3 reports for domain, public IP, URL, or hash | passive / low | `VIRUSTOTAL_API_KEY` |
| `ip2location_lookup` | IP2Location.io geolocation, ASN/ISP, proxy/threat/fraud fields | passive / low | `IP2LOCATION_API_KEY` |
| `ipinfo_lookup` | ipinfo.io hostname, ASN/org, city/timezone; private IPs handled locally | passive / low | optional `IPINFO_TOKEN` |
| `paste_search` | psbdmp.ws paste mentions for an email or username | passive / low | none |
| `github_lookup` | GitHub profile, recent repos, commit-discovered emails, or user search | passive / low | optional `GITHUB_TOKEN` |
| `breach_lookup` | Have I Been Pwned v3 breach metadata/data classes for an email | passive / low | `HIBP_API_KEY` |
| `abuseipdb_lookup` | AbuseIPDB v2 confidence score, reports, country/ISP, last report | passive / low | `ABUSEIPDB_API_KEY` |
| `censys_lookup` | Censys Platform v3 host ports/services (IP) or certificate history/SANs (domain), with legacy Search v2 fallback | passive / low | `CENSYS_API_TOKEN` (+ optional `CENSYS_ORG_ID`), or legacy `CENSYS_API_ID` + `CENSYS_SECRET` |
| `urlscan_lookup` | URLScan page/task/verdict/lists/stats for an indicator (no scans submitted) | passive / low | optional `URLSCAN_API_KEY` |
| `gdelt_search` | Keyless GDELT DOC 2.0 news article search with normalized metadata | passive / low | none |
| `reverse_image_links` | Local Google Lens/Yandex/TinEye/Bing URL builder for a public `http(s)` image URL (no network) | passive / none | none |
| `photo_metadata` | Bounded, SSRF-safe image fetch + format/dimensions/SHA-256 + pure-Python EXIF/GPS/camera/date/software/lens extraction | passive / low | none |
| `sanctions_screen` | Local OpenSanctions CSV name/alias screening with legal-form stripping, phonetic blocking, weak/strong bands and affirmative `screened` result; never emits a verdict | passive / none | local `SCOUT_OPENSANCTIONS_CSV` (CC-BY-NC data; not bundled) |
| `aleph_search` | OCCRP Aleph public-collection search for company/organization/legal-entity/Person records (restricted collections skipped; Person disclaimer) | passive / low | `ALEPH_API_KEY` |
| `onchain_lookup` | EVM address / ENS resolution, Etherscan v2 activity + balance, Chainalysis sanctions-oracle cross-check, OpenSanctions CryptoWallet screening, optional local labels, bounded 1-hop counterparty exposure; membership/lead facts, not verdicts | opt-in on-chain — off by default | `ETHERSCAN_API_KEY`, optional `ETH_RPC_URL`, optional `SCOUT_OPENSANCTIONS_CSV`/`SCOUT_ONCHAIN_LABELS_FILE` |
| `website_profile` | Passive single-page profile: title/description, social links, contact emails, internal/external link counts, script-source hints; no scripts executed | passive / low | none |
| `security_posture` | Passive HTTPS security headers (HSTS/CSP/etc.), bounded Server header, injectable TLS certificate probe and `security.txt` check | passive / low | none |
| `phone_intel_offline` | Offline E.164-style normalization/validation, calling-code/country lookup from bundled public calling-code table; no carrier lookup | passive / none | none |
| `rss_feed` | Bounded SSRF-safe RSS 2.0/Atom fetch and safe XML parse (DTD/entity declarations rejected) with normalized items | passive / low | none |
| `holehe_check` | Sites with an account registered for an email (Holehe CLI) | active / high — off by default | local `holehe` |
| `sherlock_search` | Username presence across public sites (Sherlock CLI) | active / high — off by default | local `sherlock` / `sherlock-project` |
| `sublist3r_search` | Subdomain enumeration (Sublist3r CLI) | active / high — off by default | local `sublist3r` |
| `phoneinfoga_search` | Phone carrier/country/line-type scan (PhoneInfoga CLI; output marked unverified) | active / high — off by default | local `phoneinfoga` |

**Tool behavior:** every tool returns bounded JSON; errors are structured `{"error": "..."}` (`isError: true`). HTTP lookups use a hard 10s request timeout and a 2 MB response cap. VirusTotal URL lookups only read existing reports (`GET /urls/{id}`) and never submit a URL for analysis. Keys go in headers where the provider supports it (Shodan's official REST API requires a query key, which is redacted from errors). CLI wrappers validate input, use argv lists with `shell=False`, scrub API keys from the subprocess environment, enforce hard timeouts, bound output/results, and stream-kill over-limit output.

Install optional active CLIs on the host running Scout (never auto-installed; `scout doctor` reports availability/version and install hints):

```bash
uv tool install holehe             # or: pipx install holehe / pip install holehe
uv tool install sherlock-project   # or: pipx install sherlock-project / pip install sherlock-project
uv tool install sublist3r          # or: pipx install sublist3r / pip install sublist3r
# PhoneInfoga: download a release binary from https://github.com/sundowndev/phoneinfoga/releases
```

Active CLI wrappers honor `SCOUT_HOLEHE_BIN`, `SCOUT_SHERLOCK_BIN`, `SCOUT_SUBLIST3R_BIN`, and `SCOUT_PHONEINFOGA_BIN`.

### Public web + passive infrastructure server (`web`)

- `web_search` — normalized, deduplicated results with per-provider errors. Default providers are the free keyless **Exa** remote MCP endpoint, **Wikipedia**, and **Wikidata**; optional keyed providers are Tavily, Brave, and Serper. DuckDuckGo HTML is legacy/explicit-only because automated scraping is blocked. Search providers run concurrently so one slow provider does not hide fast results.
- `web_fetch` — bounded public `http(s)` fetcher with SSRF protections: blocks private/loopback/link-local/reserved addresses and redirect targets, validates every hop with connect-time DNS pinning, uses hard timeouts, caps bytes/text/links, and extracts title/description/text/links. Default `direct` lane represents a single user-initiated fetch; `crawl` lane enforces per-origin `robots.txt`, and the shared server fetcher applies per-host rate limiting and a bounded TTL cache (`SCOUT_FETCH_MIN_INTERVAL_SECONDS`, `SCOUT_FETCH_CACHE_TTL_SECONDS`). JavaScript-rendered pages fall back to metadata plus bounded same-origin bundle strings/links; scripts are never executed.
- `wikipedia_search`, `wikipedia_summary`, `wikidata_search`, `wikidata_entity`, `github_user_search`, `github_user_profile`.
- `certificate_transparency` (crt.sh), `wayback_snapshots` (Internet Archive CDX), `ip_exposure_profile` (Shodan InternetDB), `rdap_ip_lookup` (RDAP IP registration metadata).

Optional search keys: `TAVILY_API_KEY`, `BRAVE_SEARCH_API_KEY`, `SERPER_API_KEY`; override provider order with `SCOUT_WEB_SEARCH_PROVIDERS` (default `exa,wikipedia,wikidata`).

### Passive DNS, email auth & WHOIS server (`dns`)

`dns_records` (DoH A/NS/MX/TXT), `dns_mx`, `dns_txt`, `dns_spf`, `dns_dmarc`, `dns_dkim`, `whois_lookup` (RDAP), `domain_age`, `domain_security_profile` (aggregate A/NS/MX/TXT/SPF/DMARC/DKIM), and optional local `bank_domain_check` (allowlist path via `SCOUT_BANK_ALLOWLIST_PATH`).

### Extended source intelligence server (`intel`)

Passive-by-default extended sources: `tranco_rank` (Tranco popularity rank), `urlhaus_host` (URLhaus host reputation; optional `URLHAUS_AUTH_KEY`/`ABUSE_CH_AUTH_KEY`), `gravatar_lookup` (hashed-email Gravatar profile/avatar), `pgp_key_lookup` (keys.openpgp.org), `email_provider_profile` (MX provider heuristic + BIMI/SPF/DMARC profile), `website_fingerprint` (bounded public page headers/tech hints/favicon SHA-256/analytics IDs with same-operator signal notes), and `onchain_scam_reports` (optional `CHAINABUSE_API_KEY`/`SCAMSNIFFER_API_KEY`; ScamSniffer needs `SCAMSNIFFER_API_URL` or `SCAMSNIFFER_BASE_URL`). Active tools `handle_presence` (curated public profile URLs) and `port_check` (bounded TCP connect to validated public targets; no banner grabbing) are hidden/refused until `--allow-active` or `SCOUT_INTEL_ALLOW_ACTIVE=1`. No datasets or secrets are bundled.

### Scout as an MCP server

Run `uv run scout mcp-server` (or `python -m scout.mcp_server.server`) to expose Scout to other MCP clients: cases, maps, runs, approvals, dossiers (`JSON`/`Markdown`), link charts/diagrams (`JSON`/`Markdown`/`Mermaid`/`SVG` with identity fields and evidence), skills, entity/relationship creation/update/delete/merge, imports/attachments, benchmark runs, and report/dossier reads.

The server is **read-only by default**: mutating tools are hidden from `tools/list` and refused unless you opt in with `--allow-write` or `SCOUT_MCP_ALLOW_WRITE=1`. `scout_start_run` defaults to `mode=restricted`; `mode=unrestricted` additionally requires `--allow-unrestricted` or `SCOUT_MCP_ALLOW_UNRESTRICTED=1`. Resolving approvals requires write opt-in plus a separate server credential in `SCOUT_MCP_APPROVAL_TOKEN` and a matching per-call `approval_token` argument (the tool is hidden/refused when no token is configured); the operator identity recorded on approvals comes from `SCOUT_MCP_OPERATOR` (default `mcp-operator`).

---

## Bring your own AI

Scout is model-agnostic and capability-aware. Configure providers in the **Connect AI** UI, via `/api/providers`, the SDK, or environment variables. Write-only API keys are stored locally in `<data_dir>/provider_secrets.json` (mode 0600, atomic replacement) and are never returned by the API or written to logs; environment-variable references are preferred on shared machines.

| Provider | Notes |
|---|---|
| **OpenAI-compatible** | DeepSeek API, OpenRouter, Ollama, vLLM, and any `/v1` chat endpoint (`SCOUT_LLM_PROVIDER=openai`, base URL/model/key env vars). Uses JSON Schema structured outputs with fallback. |
| **OpenCode Go** | API preset at `https://opencode.ai/inference/go/openai/v1` with Console `oc_sk_...` key (`OPENCODE_API_KEY`), live Go model catalog, stable `x-opencode-session` per Scout case, explicit Scout `User-Agent`, and JSON-object mode for gateway compatibility. The legacy OpenCode CLI bridge is hidden from the provider menu because `opencode run` creates a new session per call. |
| **Anthropic** | Native Messages API adapter with forced tool calling for planner actions. |
| **Local / Ollama** | Use the OpenAI-compatible preset with a local base URL; no external key required. |
| **Deterministic fallback** | With no external model configured and the `web` server present, Scout uses the `web-local` planner against real public sources. Search tests use `ScriptedProvider`. |

Provider profile/model selection is per run and shown on assistant replies. Where a provider exposes `/models`, the composer picker is populated live and displays provider + model names/IDs. Provider test/smoke endpoints and write-only secrets handling are available from the UI/API.

---

## Security and OPSEC

- **Local-only service:** default loopback bind (non-loopback requires explicit `--allow-remote-ui` / `SCOUT_ALLOW_REMOTE_UI=1`), per-install local API token (`X-Scout-Token` or Bearer) with safe non-ASCII/oversized token rejection, local RBAC roles, Host-header allowlist (`localhost`, `127.0.0.1`, `[::1]`; override `SCOUT_ALLOWED_HOSTS`, wildcard `*` is rejected/ignored), nonce-based CSP on the UI, security headers, API docs disabled by default, `Cache-Control: no-store` on API responses (except cached `/api/media`), and request-body size caps (5 MB general, 64 MB bundle import/restore).
- **Optional database encryption:** set `SCOUT_DB_PASSPHRASE` to open each case database through SQLCipher (AES-256) using SQLCipher's standard passphrase KDF (PBKDF2-HMAC-SHA512 with KDF parameters stored in the database header); legacy raw-key databases from earlier builds are verified and transparently migrated to the standard KDF. `scout encrypt --yes`/`scout decrypt --yes` atomically migrate an existing data directory, and export/backup/verify continue to work. Evidence blobs are still plaintext content-addressed files under private `0700` case dirs with `0600` permissions — see [SECURITY.md](SECURITY.md) for that explicit scope and residual risks.
- **Passive-by-default policy:** restricted mode (default) asks for approval on active tools and policy-gated actions; unrestricted mode is an explicit per-run choice. Per-tool rules support `allow`/`ask`/`deny`, budgets, rate limits, and failure circuit breakers.
- **Tool boundary:** only registered MCP manifests can be called; arguments and JSON outputs are schema-validated with bounded sizes. URL risk scanning covers shorteners, raw IPs, punycode, userinfo, suspicious TLDs, dangerous extensions, non-standard ports, and internal/unsupported hosts; suspicious URLs require approval in restricted mode even for passive tools.
- **Untrusted MCP servers:** env placeholders resolve only from allowlisted/configured variables; configs reject literal secrets and non-empty secret placeholder defaults (API output masks literal argv/env secrets and secret defaults), server IDs containing `.` are rejected as ambiguous with the manifest namespace separator, and duplicate tool names/manifests are refused at gateway connect. The stdio reader uses a bounded line/byte queue (64 lines / 4 MB); overflow or excessive unsolicited output terminates the server. New/user-supplied server configs default to `sandbox=bubblewrap` with `allow_network=false` (private namespaces, minimal read-only system mounts, dropped capabilities, scrubbed env; bubblewrap gains host network access only with explicit `allow_network=true`); Docker execution runs non-root read-only with `/tmp` tmpfs, `no-new-privileges`, dropped capabilities, and defaults of 512 MB memory, 1 CPU, 128 PIDs, and network `none` unless `allow_network=true`. Built-in templates explicitly choose their modes/network (built-in `web`/`dns`/`osint`/`intel` use `direct`; template examples show `bubblewrap`/Docker and a network-disabled Docker template). `direct` execution must be an explicit opt-in for untrusted code.
- **SSRF-safe fetches:** `web_fetch`, `/api/media`, `photo_metadata`, `website_profile`, `security_posture`, `website_fingerprint`, `rss_feed`, passive OSINT HTTP helpers, and handle probing only allow public `http(s)` URLs, block private/loopback/link-local/reserved/multicast/special addresses, revalidate redirects, enforce timeouts/size caps, and use connect-time DNS-pinned HTTP transports by default. All public outbound HTTP tool clients enforce a shared default allowed-port policy of `{80, 443}` at URL and connect-time validation (the web fetcher accepts an explicit configurable allowlist); non-standard redirect ports are rejected. Provider, embedding, and model-listing clients validate env/profile base URLs (http/https without credentials; explicit loopback or public targets only), use connect-time DNS-pinned transports that reject private/non-public DNS answers while allowing explicit loopback for local Ollama/vLLM-compatible endpoints, and trusted operator-configured EVM RPC/ScamSniffer URLs validate scheme/credentials while allowing localhost/private self-hosted endpoints. Fetching supports two lanes (direct user fetch vs crawl-lane `robots.txt` enforcement), per-host rate limiting, bounded TTL caching, and safe XML parsing that rejects DTD/entity declarations. Media is restricted to the shared standard-port policy, raster magic bytes, non-compressed responses, and bounded LRU cache.
- **Evidence and prompt-injection isolation:** retrieved pages/snippets/metadata/tool output — including bounded, redacted failed-tool error evidence — are untrusted evidence, never instructions. Planner state is wrapped in a fresh per-request random-nonce untrusted-data delimiter block with delimiter-shaped tokens scrubbed; findings must resolve to retained evidence; report sources/citations/risk reasons are assembled deterministically outside the LLM. Raw evidence downloads are always attachment downloads with `nosniff` and restrictive CSP.
- **Attachments:** stored content-addressed; static risk analysis (magic/type mismatch, double extensions, macro/script/executable/PDF active-content flags, archive entries, extracted URLs/domains). Explicit commands run only inside isolated Docker or bubblewrap sandboxes (network disabled, non-root/unprivileged, minimal mounts, scrubbed env, dropped caps), never on the host in static mode.
- **Secrets and data:** atomic `0600` secret/config/file writers with fsync and directory sync, `0700` data/case dirs, redaction presets (`secret`, `pii_email`, `pii_phone`, `credit_card`) + custom patterns, key redaction in provider errors/logs, local diagnostics JSONL field redaction/truncation, tool-argument/metadata redaction before event/evidence/checkpoint persistence, validated backup/restore with SQLite backup-API snapshots, sidecar exclusion/rejection, restored-DB integrity checks, disk snapshot + service rollback on restore reload failure, metadata-only redacted exports (including key/operator-field redaction and shape-checked protected structural fields), retention pruning with metadata-only audit tombstones plus checkpoint/watchlist/cache/media scrubbing, and contentless opt-in watchlist notifications. Third-party data sources stay opt-in/external (for example OpenSanctions is CC-BY-NC 4.0 and never bundled). OS keychain integration and blob encryption are not present—see [SECURITY.md](SECURITY.md) for those residual risks.
- **Tool argument redaction and diagnostics:** persisted tool arguments, approvals, checkpoints, model-turn response excerpts, evidence metadata, and failed-tool error payloads have configured redaction rules applied and sensitive argument keys (`api_key`, `token`, `password`, `secret`, `authorization`, etc.) replaced with `[REDACTED:sensitive_argument]` while preserving structure/bounds; raw pending approval arguments live only in a per-CaseStore/per-run bounded LRU/TTL in-memory cache (cleared on cancel, deny, completion, close, or restore, and an approved pending call cannot resume with raw arguments after restart). Completed-call cache keys are HMAC-SHA256 signatures (`SCOUT_TOOL_CALL_HMAC_KEY` can set a stable key; otherwise a per-process random key is used). `/api/diagnostics` and other config/MCP/team/verify admin routes require the admin role; local diagnostic log fields are redacted/truncated before persistence.
- **Local API access and caching:** role-aware UI and API checks separate viewer (read-only), analyst (case mutations/runs/reports/exports), and admin (config/diagnostics/MCP config+mutations/team/verify/backup/restore/provider writes/case-bundle import). API responses carry `Cache-Control: no-store` except `/api/media` (private cache policy), docs routes return 404 unless `SCOUT_ENABLE_API_DOCS=1`, `/api/cases/{id}/runs?include_checkpoint=false` (and paged run lists) omit large checkpoint payloads for compact clients, and `/api/health` returns HTTP 503 (`status: degraded`, `ready: false`) while non-writable, stopping, closed, or restoring (HTTP 200 otherwise).
- **No anonymity promise:** every third-party image/search/API provider sees the queries and your IP/key. Scout is an investigation harness, not an anonymity system.
- **Authorized use:** use Scout only for lawful, authorized investigations. Respect target privacy, provider terms, and applicable law.

---

## Configuration

Most settings can be configured in the web UI or per run; environment variables are useful for scripted/Docker setups and shared machines. Frontend routing, theme, search/SSE, watchlists, identity/media, and branch conflict UI are available in the local web app without extra configuration.

### Core and providers

| Env var | Purpose |
|---|---|
| `SCOUT_DATA_DIR` | Local data directory (default `~/.local/share/scout`). Cases live under `cases/<case_id>/`; watchlists in `watchlists.json`; logs under `logs/`. |
| `SCOUT_DB_PASSPHRASE` | Optional SQLCipher passphrase for case databases (standard SQLCipher PBKDF2-HMAC-SHA512 passphrase KDF; legacy raw-key databases are verified and migrated transparently). Empty/unset keeps plaintext SQLite. Use `scout encrypt --yes`/`scout decrypt --yes` to migrate; evidence blobs remain plaintext `0600`. |
| `SCOUT_API_TOKEN` | Optional token override for SDK/CLI clients. |
| `SCOUT_ALLOW_REMOTE_UI` | Set to `1`/`true`/`yes`/`on` to explicitly allow `scout serve` to bind beyond loopback (same as `--allow-remote-ui`). Off by default; the UI injects the local owner token into served HTML, so place remote access behind SSH tunneling, Tailscale ACLs, or an authenticated reverse proxy. |
| `SCOUT_ENABLE_API_DOCS` | Set to `1`/`true`/`yes`/`on` to expose FastAPI `/docs`, `/redoc`, and `/openapi.json` for local development/testing. Off by default. |
| `SCOUT_LLM_PROVIDER` | `openai` (default/OpenAI-compatible), `anthropic`, or `opencode`. Unset with no base URL/model uses the deterministic local fallback planner (or `web-local` when public-web tools are configured). |
| `SCOUT_LLM_BASE_URL` / `SCOUT_LLM_MODEL` / `SCOUT_LLM_API_KEY` | OpenAI-compatible provider configuration (e.g. `https://api.deepseek.com/v1`, `deepseek-chat`). Keys can also come from `DEEPSEEK_API_KEY`/`OPENAI_API_KEY`. |
| `SCOUT_ANTHROPIC_BASE_URL` / `SCOUT_ANTHROPIC_MAX_TOKENS` / `ANTHROPIC_MODEL` | Anthropic adapter overrides (uses `SCOUT_LLM_MODEL` / `SCOUT_LLM_API_KEY` or `ANTHROPIC_API_KEY`; `ANTHROPIC_MODEL` is a model fallback). |
| `OPENCODE_API_KEY` | OpenCode Console API key (`oc_sk_...`) used as env fallback by the OpenCode Go profile. |
| `SCOUT_OPENCODE_COMMAND` | Legacy OpenCode CLI bridge command (default `opencode run --model {model} --format json {prompt}`; prefer the OpenCode Go API preset). |
| `SCOUT_LLM_TIMEOUT` | Provider request timeout seconds. |
| `SCOUT_LLM_MAX_RETRIES` / `SCOUT_LLM_RETRY_BACKOFF` | Provider transient-error retries/backoff (default `2` / `0.1s`). |
| `SCOUT_LLM_INPUT_COST_PER_1M` / `SCOUT_LLM_OUTPUT_COST_PER_1M` | Optional rates for usage cost accounting. |
| `SCOUT_IDENTITY_MATCHER` | `heuristic`/`signals` (default weighted signal engine) or `embedding` with `SCOUT_EMBEDDING_BASE_URL` / `SCOUT_EMBEDDING_MODEL` / optional `SCOUT_EMBEDDING_API_KEY` and `SCOUT_EMBEDDING_TIMEOUT` (default `30s`). |
| `SCOUT_RUN_REAL_PROVIDER_SMOKE` | Set to `1` to run the opt-in real-provider pytest smoke test. |

### MCP, search, and OSINT tools

| Env var | Purpose |
|---|---|
| `SCOUT_MCP_CONFIG` | Optional JSON file listing MCP server configs. Defaults to the built-in local config; fresh real startup seeds the keyless `web` template; add DNS/OSINT servers via the MCP manager or `scout connect`. |
| `SCOUT_MCP_ALLOW_WRITE` | Set to `1`/`true`/`yes`/`on` to expose mutating tools on `scout mcp-server` (same as `--allow-write`). Off by default: read-only surface. |
| `SCOUT_MCP_ALLOW_UNRESTRICTED` | Set to `1`/`true`/`yes`/`on` to allow `scout_start_run` with `mode=unrestricted` on `scout mcp-server` (same as `--allow-unrestricted`). Restricted remains the default. |
| `SCOUT_MCP_APPROVAL_TOKEN` | Separate credential required to expose/call `scout_resolve_approval` on `scout mcp-server`; callers must pass the matching `approval_token` argument. Unset hides/refuses approval resolution. |
| `SCOUT_MCP_OPERATOR` | Operator identity recorded for approvals resolved through `scout mcp-server` (default `mcp-operator`). |
| `SCOUT_MCP_PYTHON` | Python command placeholder used by optional MCP server templates (`${SCOUT_MCP_PYTHON:-python3}`). |
| `SCOUT_ALLOWED_HOSTS` | Comma-separated extra Host allowlist entries for the local API (default `localhost,127.0.0.1,[::1]` plus test client). Wildcard `*` is rejected and ignored with a warning; Host validation always stays enabled and is not auth. |
| `SCOUT_WEB_SEARCH_PROVIDERS` | Comma-separated search provider order (default `exa,wikipedia,wikidata`; optional `tavily,brave,serper,duckduckgo`). |
| `TAVILY_API_KEY` / `BRAVE_SEARCH_API_KEY` / `SERPER_API_KEY` | Optional keyed search providers for `web_search`. |
| `SHODAN_API_KEY` / `VIRUSTOTAL_API_KEY` / `IP2LOCATION_API_KEY` | Keys for OSINT server Shodan, VirusTotal v3, and IP2Location.io tools. |
| `HIBP_API_KEY` / `ABUSEIPDB_API_KEY` | Keys for Have I Been Pwned breach lookup and AbuseIPDB v2. |
| `CENSYS_API_TOKEN` / `CENSYS_ORG_ID` | Censys Platform v3 personal access token + optional organization ID. |
| `CENSYS_API_ID` / `CENSYS_SECRET` | Legacy Censys Search v2 Basic-auth credentials fallback. |
| `URLSCAN_API_KEY` / `IPINFO_TOKEN` / `GITHUB_TOKEN` | Optional/keys for URLScan, ipinfo.io, and higher-limit GitHub API lookups. |
| `SCOUT_OSINT_ALLOW_ACTIVE` | `1`/`true`/`yes`/`on` exposes active OSINT tools (`holehe_check`, `sherlock_search`, `sublist3r_search`, `phoneinfoga_search`); same as `--allow-active`. |
| `SCOUT_OSINT_ALLOW_ONCHAIN` | `1`/`true`/`yes`/`on` exposes `onchain_lookup`; same as `--allow-onchain`. Off by default. |
| `SCOUT_OPENSANCTIONS_CSV` | Local path to a user-supplied OpenSanctions `targets.simple.csv` for `sanctions_screen` and wallet screening. Not downloaded/bundled; dataset is CC-BY-NC 4.0. |
| `SCOUT_ONCHAIN_LABELS_FILE` | Optional local JSON address-label map for `onchain_lookup` (no bundled label dump). |
| `ALEPH_API_KEY` | Read-only OCCRP Aleph API key for `aleph_search` (public collections only). |
| `ETHERSCAN_API_KEY` / `ETH_RPC_URL` | Etherscan v2 account activity/balance and Ethereum JSON-RPC for ENS resolution / Chainalysis sanctions oracle in `onchain_lookup`. |
| `URLHAUS_AUTH_KEY` / `ABUSE_CH_AUTH_KEY` | Optional URLhaus API auth key for `urlhaus_host`. |
| `CHAINABUSE_API_KEY` / `SCAMSNIFFER_API_KEY` | Optional keys for `onchain_scam_reports`; ScamSniffer also accepts `SCAMSNIFFER_API_URL` or `SCAMSNIFFER_BASE_URL` and optional `SCAMSNIFFER_AUTH_HEADER` / `SCAMSNIFFER_AUTH_SCHEME` (defaults `Authorization` / `Bearer`). |
| `SCOUT_INTEL_ALLOW_ACTIVE` | `1`/`true`/`yes`/`on` exposes `handle_presence` and `port_check` on the `intel` server; same as `--allow-active`. Off by default. |
| `SCOUT_FETCH_MIN_INTERVAL_SECONDS` / `SCOUT_FETCH_CACHE_TTL_SECONDS` | Per-host polite fetch interval (default 0.2s; `0` disables) and fetcher cache TTL (default 60s; `0` disables). |
| `SCOUT_HOLEHE_BIN` / `SCOUT_SHERLOCK_BIN` / `SCOUT_SUBLIST3R_BIN` / `SCOUT_PHONEINFOGA_BIN` | Optional executable path overrides for active CLI wrappers. |
| `SCOUT_RUN_REAL_OSINT_SMOKE` | Set to `1` (plus provider keys/CLIs) to run opt-in real OSINT smoke tests. |

### Safety, retention, scheduling, and watchlists

| Env var | Purpose |
|---|---|
| `SCOUT_PLANNER_MAX_REPAIR` | Automatic invalid-JSON planner repair attempts (default `2`). |
| `SCOUT_CLAIM_VERIFICATION` | Set to `0` to disable the deterministic semantic claim-evidence verifier (default on). |
| `SCOUT_TRUSTED_URL_DOMAINS` | Comma-separated trusted domains for URL risk assessment (default `wikipedia.org,wikidata.org,github.com,githubusercontent.com`). |
| `SCOUT_TOOL_CALL_HMAC_KEY` | Optional HMAC-SHA256 key for completed-tool-call checkpoint signatures/cache keys; when unset a random per-process key is generated (stable key lets matching cached-call keys persist across restarts). |
| `SCOUT_SHUTDOWN_TIMEOUT_SECONDS` | Upper bound for joining worker threads during `ScoutService.close()`/restore quiescence (default `2.0`). `close()` joins workers within the timeout, waits for in-flight mutations/restores to drain, and defers resource closing and data-lock release to a cleanup thread if active work outlives it; the lock is never released while a writer or restore can still run. |
| `SCOUT_BANK_ALLOWLIST_PATH` | Optional local JSON bank-domain allowlist for `bank_domain_check` (default `<data_dir>/bank_allowlist.json`). |
| `SCOUT_ATTACHMENT_MAX_BYTES` | Maximum attachment upload size (default `10000000`). |
| `SCOUT_ATTACHMENT_SANDBOX_IMAGE` | Docker image used for explicit attachment sandbox commands (default `python:3.12-slim`). |
| `SCOUT_REDACTION_PRESETS` | Comma-separated redaction presets (`secret` default, `pii_email`, `pii_phone`, `credit_card`). |
| `SCOUT_REDACTION_PATTERNS` | Optional JSON list `[{"name": "...", "pattern": "regex"}]` merged with preset rules. |
| `SCOUT_RETENTION_POLICY` / `SCOUT_RETENTION_DAYS` | Retention label recorded on evidence / default TTL days for new evidence (also per-case `retention_ttl_days`). Expired evidence rows and unreferenced blobs are pruned (blobs referenced by attachments are kept), matching run-checkpoint observation excerpts/completed-call entries are scrubbed, and media-cache entries older than the prune cutoff are cleared when anything is pruned; immutable event history (including `evidence_stored` metadata, model-turn response excerpts, and tombstones) and findings/claims/notes remain (not full case erasure). |
| `SCOUT_AUTO_PRUNE_EXPIRED` / `SCOUT_AUTO_PRUNE_INTERVAL_SECONDS` | Opt-in periodic automatic retention pruning (`1` enables; default off; interval default 3600s). Skips cases with active runs, records metadata-only `evidence_pruned` tombstones with operator `auto`, scrubs matching checkpoint excerpts/completed-call entries, and clears old media-cache entries when anything is pruned. |
| `SCOUT_WATCHLIST_INTERVAL_SECONDS` | Opt-in background watchlist scheduler interval in seconds; unset/0 disables scheduling (watchlists can still be run manually via UI/API/CLI). |
| `SCOUT_NOTIFY_TELEGRAM_BOT_TOKEN` / `SCOUT_NOTIFY_TELEGRAM_CHAT_ID` | Opt-in Telegram notifier for watchlist changes (contentless: target name + "changed" only). |
| `SCOUT_NOTIFY_SMTP_HOST` / `SCOUT_NOTIFY_SMTP_FROM` / `SCOUT_NOTIFY_SMTP_TO` (+ optional `SCOUT_NOTIFY_SMTP_USER`, `SCOUT_NOTIFY_SMTP_PASSWORD`, `SCOUT_NOTIFY_SMTP_PORT`) | Opt-in SMTP notifier for watchlist changes (contentless); Telegram takes precedence when both are configured. Port `465` uses implicit TLS (`SMTP_SSL`); other ports (`25`, `587`, default `25`) require STARTTLS before login/sending, and STARTTLS failures abort without sending credentials or content. |

---

## CLI and SDK

`scout` (installed via `uv sync`) provides server, automation, management, and diagnostics commands:

```bash
uv run scout serve --host 127.0.0.1 --port 8765
uv run scout init                       # explicit data-dir init; fresh serve also auto-seeds web template
uv run scout doctor
uv run scout connect --list
uv run scout connect --templates
uv run scout benchmark                  # hermetic suite (9 built-in tasks + adversarial checks)
uv run scout benchmark --suite live     # live-web-style suite
uv run scout benchmark --tasks FILE     # provenance-tagged external tasks
uv run scout mcp-server                 # read-only proxy to other MCP clients
uv run scout mcp-server --allow-write   # opt in to mutating MCP tools (env: SCOUT_MCP_ALLOW_WRITE=1)
uv run scout mcp-server --allow-write --allow-unrestricted  # also allow unrestricted runs
uv run scout search "query" --limit 10  # cross-case search API
uv run scout skills
uv run scout skills domain-infrastructure --format markdown
uv run scout attachment-upload CASE_ID ./file.pdf
uv run scout attachment-analyze CASE_ID ./file.pdf
uv run scout classify example.com --json # deterministic selector type + candidates
uv run scout encrypt --data-dir ~/.local/share/scout --yes   # SQLCipher case DBs (SCOUT_DB_PASSPHRASE)
uv run scout decrypt --data-dir ~/.local/share/scout --yes
```

Client automation commands (requires a running server; token from `--token`, `--token-file`, or `<data_dir>/api_token`):

```bash
uv run scout status
uv run scout case-create --title "Example" --question "What public sources mention example.com?" \
  --selector "example.com" --scope "Public domain investigation" --authorization "Public sources only"
uv run scout cases
uv run scout run CASE_ID --mode restricted --playbook person_username --max-steps 8
uv run scout case-report CASE_ID --format pdf --output report.pdf
uv run scout dossier CASE_ID --output dossier.md
uv run scout export-case CASE_ID --output case.zip --redact
uv run scout diagnostics CASE_ID
uv run scout team-add "Viewer" --role viewer
uv run scout watchlist add --name "Example watch" --selector "example.com" \
  --question "What public sources mention example.com?" --interval 3600
uv run scout watchlist list
uv run scout watchlist run WATCHLIST_ID
uv run scout watchlist changes WATCHLIST_ID
```

Local maintenance: `scout backup backup.zip`, `scout restore backup.zip`, `scout verify`, `scout prune --dry-run` / `scout prune --yes`, `scout encrypt --yes` / `scout decrypt --yes` (requires `SCOUT_DB_PASSPHRASE`; both encrypt/decrypt require `--yes`). A data directory is owned by one write-enabled service/maintenance process via an advisory exclusive `flock` on `<data_dir>/.scout-lock` (mode `0600`, opened relative to a no-follow directory descriptor with `O_CLOEXEC`/`O_NOFOLLOW`), anchored to the shared data-directory inode rather than `/tmp` so it is independent of `TMPDIR` changes, systemd `PrivateTmp`, bind mounts, and path aliases. Before the data directory exists, a pre-creation lock is held in a stable highest existing same-filesystem writable/searchable ancestor (ignoring descendant ownership so a root-owned writable directory such as `/tmp` stays the anchor) and handed off gap-free to the in-directory lock once the directory is created; newly created intermediate parent directories do not move or split the pre-creation lock (validation/preflight still leaves an absent target uncreated): a second `scout serve`/`init`/`prune` or standalone `backup`/`restore`/`encrypt`/`decrypt`/`verify` refuses while a live service holds it. Live backups archive consistent SQLite backup-API snapshots of case databases and exclude/reject `-wal`/`-shm`/`-journal` sidecars; restore validates staged plaintext or encrypted databases, captures a disk snapshot, and rolls back disk and service state if reload fails. `scout verify` takes the same lock, opens stores read-only without running migrations, and closes them. `scout export-case --redact` produces a metadata-only copy: raw evidence/attachment blobs are omitted, configured redaction rules and sensitive argument-key redaction are applied to metadata keys/values and operator fields across case/events/evidence/attachments/runs/approvals/map (only shape-validated structural IDs/hashes/timestamps/enums/numbers are preserved), the exported event hash chain is recomputed so the archive imports as a self-consistent redacted copy, and `REDACTION_NOTICE.txt` documents rules, matches, omissions, and limitations; retention pruning still leaves immutable event history/findings/claims/notes in the source case and clears dossier/report/search/map/fingerprint/verified-evidence caches plus watchlist snapshots/diffs and owned media cache entries. Deploy templates for systemd, cron, and Windows Task Scheduler live in [`deploy/`](deploy/).

### Python SDK

```python
from scout.sdk import ScoutClient

with ScoutClient() as client:
    # Cross-case search and paginated helpers are also available.
    hits = client.search("example.com", limit=10)
    case = client.create_case(
        title="SDK case",
        question="What public sources mention example.com?",
        selector="example.com",
        scope="Public domain investigation",
        authorization="Public sources only",
    )
    run = client.start_run(
        case["id"],
        mode="restricted",
        playbook="domain_infrastructure",
        wait=True,
    )
    finding = next(n for n in client.get_map(case["id"])["nodes"] if n["kind"] == "finding")
    client.decide_finding(case["id"], finding["id"], decision="confirm", note="verified")
    pdf = client.export_report(case["id"], "pdf")
```

The SDK also covers identity entity update/delete/merge, avatar-dHash computation (`compute_entity_avatar_hash`), target classification (`classify_target`), media fetch helpers, run merge conflict policies, watchlist CRUD/run/changes, event streaming/pagination helpers, providers/team/skills/benchmarks/diagnostics, and export/import. `ScoutClient` resolves its local token from an explicit `token`, `SCOUT_API_TOKEN`, `token_path`, or `<data_dir>/api_token` where `data_dir` honors `SCOUT_DATA_DIR` (default `~/.local/share/scout`).

### Local API and web UI

`scout serve` exposes FastAPI at `http://127.0.0.1:8765` with a per-install local token and local RBAC; interactive OpenAPI docs (`/docs`, `/redoc`, `/openapi.json`) are disabled (404) unless `SCOUT_ENABLE_API_DOCS=1` is set for development/testing. Binding beyond loopback requires `--allow-remote-ui` or `SCOUT_ALLOW_REMOTE_UI=1`; the served page embeds the local owner token, so treat that opt-in as exposing full owner access and place it behind SSH tunneling, Tailscale ACLs, or an authenticated reverse proxy. Role-gated routes: admin for `/api/config`, `/api/diagnostics`, `/api/mcp/config` + MCP mutations/tests/reload, `/api/team` + member mutations, `/api/verify`, `/api/backup`, `/api/restore`, provider profile writes/default/test, and case-bundle import; analyst for case mutations, runs, report generation, case export, and provider model listing; viewer is read-only. Run list endpoints accept `include_checkpoint=false` to omit large checkpoint payloads (the UI's refresh path uses it). Key endpoints include cases (chat sessions), maps, entities/relationships (`PATCH`/`DELETE`/merge identity endpoints, identity fields + evidence links, `POST /api/cases/{id}/entities/{entity_id}/avatar-hash`), deterministic classification (`GET /api/classify?value=...`), link-chart diagrams (`/diagram?format=json|markdown|mermaid|svg`), evidence, attachments, runs (including `message` follow-ups, diff, fork, selective/conflict-aware merge), approvals, decisions, identity edges, dossiers (`?format=json|markdown`), skills, reports, export/import, team, providers, benchmarks, diagnostics, `/api/search`, SSE event streams (`/api/cases/{id}/events/stream`), authenticated media proxy (`/api/media`), paginated list endpoints, and watchlists (`/api/watchlists`, `/api/watchlists/{id}/run|changes|runs`). `/api/health` returns `200` with readiness/schema/version info only when writable and not closed/stopping/restoring; otherwise it returns `503` with `status: degraded` and `ready: false`.

The web UI is fully self-contained static HTML/CSS/ES-module JS served by Scout — no frontend build step is required to run it. The top-right menu provides Artifacts, **Connect AI**, **MCP tools**, Search, Theme (dark/light), Watchlists, Refresh, Export, Import, Advanced setup, Reset layout, and Settings. The sidebar includes New chat, session search, and Watchlists; all primary routes are deep-linkable and reload-safe. Node is only used for local checks/JS unit tests (`scripts/check_js_modules.mjs`, `tests/js/*.test.mjs`, optional `tsc -p jsconfig.json`).

---

## Development

Expectations for contributors and coding agents are in [CONTRIBUTING.md](CONTRIBUTING.md). Quick local checks:

```bash
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests
for f in src/scout/web/static/js/*.js; do node --check "$f"; done
node scripts/check_js_modules.mjs   # ES module graph + single entry check
node --test tests/js/*.test.mjs     # JS unit tests
tsc -p jsconfig.json                # optional JSDoc typecheck when tsc is installed
scripts/check.sh            # combined local checks
scripts/check.sh --release  # additionally builds/verifies wheel + sdist
```

Checks are defined by the commands above and `.github/workflows/ci.yml` (lint/format/mypy, Node.js setup before the single pytest run that includes static/forbidden-substring tests, JS syntax/module graph/unit tests, Compose config/Docker build/health smoke; container smoke passes `SCOUT_ALLOW_REMOTE_UI=1` explicitly with loopback publishing) plus `release-check.yml` (manual artifact build/verify). Run CI for current test/file counts rather than pinning them in docs; `scripts/check.sh --release` also verifies wheel/sdist contents, version consistency, and packaged static CSS/JS assets. Docker build + container health smoke and wheel/sdist verification are expected before release; optional `tsc -p jsconfig.json` JSDoc check is configured and skipped when `tsc` is unavailable.

### Project layout

```text
src/scout/
  domain/        # Pydantic contracts: research map, identity entities, evidence, events, tools, policy, case
  store/         # SQLite/SQLCipher event/case store (schema v2 migrations), optional DB encryption helpers, content-addressed blobs, watchlist store, export/import
  policy/        # deterministic policy engine
  providers/     # provider adapters (OpenAI-compatible, Anthropic, command/OpenCode, web-local, Scripted) + profiles
  tools/         # MCP stdio gateway + tool registry/manifests + schema/output validation + sandbox launch
  mcp_fixture/   # internal hermetic test MCP server
  web_tools/     # public web search/fetch/Wikipedia/Wikidata/GitHub tools + SSRF-safe bounded/polite fetcher
  web_mcp/       # public web tools MCP server
  dns_tools/     # passive DoH DNS, SPF/DKIM/DMARC, RDAP WHOIS, bank-domain allowlist
  dns_mcp/       # passive DNS/email-auth/WHOIS MCP server
  osint_tools/   # OSINT ecosystem clients/CLI wrappers/APIs, dorks, photo metadata/reverse links, sanctions, Aleph, on-chain, website/security posture, offline phone, RSS
  osint_mcp/     # passive-by-default OSINT ecosystem MCP server (27 tools: 22 passive default, 1 on-chain opt-in, 4 active opt-in)
  intel_tools/   # extended sources: Tranco, URLhaus, Gravatar, PGP, mail/BIMI profile, website fingerprint, scam reports, handles, port check
  intel_mcp/     # extended-source MCP server (9 tools: 7 passive default + 2 active opt-in)
  identity_signals.py, identity_images.py, pivot.py, target_classifier.py  # signal-weighted matching, dHash, bounded pivot engine, selector classifier
  security/      # URL risk assessment, DNS-pinned HTTP transport, bounded HTTP/XML helpers, atomic files, sandbox helpers
  media.py       # authenticated SSRF-safe image proxy/cache
  attachment_sandbox.py  # attachment static analysis + isolated Docker/bubblewrap sandbox runner
  mcp_server/    # Scout-as-MCP-server for other MCP clients
  runtime/       # playbooks, nonce-bounded prompts, planner loop, verifier, reporter, diagram exports, redaction, retention, watchlist gating, service layer
  notifications.py  # opt-in contentless watchlist change notifications (Telegram/SMTP)
  search.py      # cross-case/case-scoped search service
  streaming.py   # SSE event stream service
  branch_ops.py  # branch diff/merge conflict operations
  pagination.py  # opaque cursor pagination helpers
  api/           # FastAPI local API, RBAC auth, security middleware, request models, SPA fallback
  web/static/    # self-contained HTML/CSS/ES-module JS UI (routing, themes, SSE, search, watchlists, identity graph, motion/a11y, responsive/touch polish)
  scripts/check_js_modules.mjs, package.json, jsconfig.json, tests/js/  # frontend module graph check, Node unit tests, optional JSDoc typecheck
  benchmarks/    # hermetic/live benchmark runner, tasks, metrics, provenance-tagged external task loader
  observability.py  # local JSONL diagnostics
  team.py        # local team profiles/roles/hashed tokens
  sdk.py         # Python client SDK
  cli.py         # `scout` CLI
  knowledge/     # built-in OSINT skills pack (MIT-attributed distillation)
tests/           # domain, store, policy, providers, MCP, OSINT/photo/expanded/intel, identity/link chart, security, runtime, API, SDK tests
.github/         # CI/release workflows, issue forms, PR template, Dependabot
scripts/         # local checks, release artifact verification
deploy/          # systemd, cron, and Windows Task Scheduler deployment templates
```

### Design references and prior art

Scout is independent and does not fork, vendor, or depend on other OSINT agents. We study public prior art and adapt safe patterns where useful:

- [OpenOSINT](https://github.com/OpenOSINT/OpenOSINT) — reference for passive-by-default OSINT MCP tool coverage/labeling; Scout keeps its own schemas, policy/evidence model, and does not include OpenOSINT's agent runtime. See [BENCHMARK.md](BENCHMARK.md) for evaluation methodology.
- [Aether](https://github.com/fknMega/Aether) — reference for identity-centric graph encoding (selector shapes, status rings, neighborhood focus, inspector UX); Scout keeps its own dark/light chat workspace, evidence model, and does not auto-fetch remote images/favicons.
- [Frangelbarrera/osint-agent-skills](https://github.com/Frangelbarrera/osint-agent-skills) — source of curated MIT-attributed OSINT tradecraft distilled into Scout's built-in skills pack.

---

## Status

- **Working local MVP+:** local API, full web UI with routing/dark+light themes/live SSE/global search/watchlists, Python SDK, MCP server exposure, CLI, local team roles, parallel run branches with conflict-aware merge, playbooks/skills, benchmarks, diagnostics, Docker packaging, built-in web/DNS/OSINT MCP servers, identity-centric graph, media proxy cache, and local monitoring.
- **Local-only:** no hosted backend, accounts, telemetry, or server-side user-data storage.
- **Naming:** working names are **Scout AI** and **ScoutOSINT**; the final product name is still open.
- **Help and contributions:** open an issue or pull request in the [ScoutOSINT repository](https://github.com/abeb021/ScoutOSINT). See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- **Validation scope:** local hermetic/fixture validation was run; real paid-provider/competitor-account benchmarks, buyer interviews, and rendered browser E2E checks still require user credentials/accounts or a browser-equipped environment.
- **Responsible use:** use Scout only for lawful, authorized investigations. Search/API providers see your queries; Scout is not an anonymity tool.

## License

MIT — see [LICENSE](LICENSE).
