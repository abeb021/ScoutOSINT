<div align="center">

# ScoutOSINT

**A local-first, MCP-native OSINT harness for analysts who already have an AI.**

Bring your own model, provider, or agent. Scout supplies the shovel: registered OSINT tools, an evidence-linked research map, an identity-centric relationship graph, policy and approval gates, dossiers, replay, and evaluation.

[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB?style=flat-square&logo=python&logoColor=white)](#quickstart)
[![Local-first](https://img.shields.io/badge/local--first-no%20telemetry-2ea44f?style=flat-square)](#security-and-opsec)
[![MCP native](https://img.shields.io/badge/MCP-native-6f42c1?style=flat-square)](#mcp-tools)
[![License MIT](https://img.shields.io/badge/license-MIT-green?style=flat-square)](LICENSE)
[![Status](https://img.shields.io/badge/status-working%20local%20MVP-orange?style=flat-square)](#status)

[Quickstart](#quickstart) · [Why Scout](#why-scout) · [Features](#whats-inside) · [MCP tools](#mcp-tools) · [Providers](#bring-your-own-ai) · [Configuration](#configuration) · [CLI & SDK](#cli-and-sdk) · [Development](#development)

</div>

> *AI agents are already a powerful OSINT tool in the right hands—but it felt like digging with a stick. This is the shovel you were looking for.*

Scout is **not** another packaged OSINT app, tool directory, data broker, or chat UI around web search. It is an OSINT-specific harness for people who already have an AI: the agent plans the investigation, but it cannot invent tools. Only manifests from configured MCP servers exist, every call is schema- and policy-checked, retrieved content is treated as untrusted evidence, and every finding must resolve to retained evidence.

**Run it yourself:** clone the repo, `uv sync`, `uv run scout serve`. No hosted account or telemetry.

---

## Quickstart

**Requirements:** [Python 3.12+](https://www.python.org/) and [`uv`](https://docs.astral.sh/uv/). No LLM key is required to start.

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

Open <http://127.0.0.1:8765>. The local token is injected into the served page; direct API/SDK/CLI calls read it from `<data_dir>/api_token` (default data dir `~/.local/share/scout`, override with `SCOUT_DATA_DIR`).

### Your first investigation

1. Open the web UI.
2. **Bring your own AI:** top-right **⋯** menu → **Connect AI** → pick a preset, add your key or endpoint, test it, and set it as default. If you skip this, Scout can use the deterministic local planner with public-web tools.
3. **Add tools:** top-right **⋯** menu → **MCP tools** → apply a built-in template and save. Start with **Public web + passive infrastructure sources** (`web`), then optionally add **Passive DNS, email auth & WHOIS** (`dns`) and **Open-source OSINT ecosystem tools** (`osint`).
4. Start a **New chat** and enter a selector or question. Follow-up messages stream into the same session; approvals appear inline when a tool needs your sign-off.
5. Open **Artifacts** from the top-right menu to inspect the Dossier, Research map, **Link chart**, Evidence, Approvals, Runs & replay, Report, Benchmark, and Team views.

> If you start without any LLM configuration, apply the `web` template and restart `uv run scout serve` once. Scout then activates its deterministic `web-local` planner against the configured public sources and keeps every raw response as evidence.

### Docker

```bash
docker compose up --build
```

Open <http://127.0.0.1:8765>. The container runs as a non-root user, binds only to localhost, and persists state in `./scout-data`. Optional provider environment variables are shown in `docker-compose.yml`.

---

## Why Scout

Most AI-assisted OSINT workflows are either a packaged app with its own opinions or a general agent improvising with ad-hoc browsing. Scout fills the gap for analysts who want to **keep their own AI** while adding the engineering discipline investigations need:

| | Packaged OSINT app | Raw agent + browser | **ScoutOSINT** |
|---|---|---|---|
| Tool surface | App-defined modules | Ad-hoc, can hallucinate capabilities | Registered MCP manifests only; schema/policy checked |
| Evidence | Varies | Citations scattered in chat | Every finding links to a retained evidence record + hash |
| Identity analysis | Separate tool/workflow | Rebuilt by hand in prompts | Typed identity graph, relationship edges, `same_as` review |
| Permissions | App settings | Prompt-only | Restricted-by-default policy, approvals, budgets, URL risk checks |
| Replay & evaluation | Limited | None | Append-only event log, replay/diff, branches, benchmarks |
| Model choice | Locked to vendor | Any | OpenAI-compatible, Anthropic, OpenCode Go, local models, deterministic fallback |

Scout is **local-first**: case state, evidence blobs, provider keys, and logs stay on your machine. It is **MCP-first**: built-in tools are stdio MCP servers, and Scout can expose itself to other MCP clients. It is **independent**: other OSINT agents such as OpenOSINT and Aether are prior art/competitors, not dependencies or forks.

---

## What's inside

### Chat-first investigation workspace
- Dark graphite **harness-style chat UI**: sidebar sessions, conversation thread with concise collapsible activity steps, inline approval cards, and a per-session Artifacts pane hidden behind the topbar until outputs exist.
- **Composer:** arrow sends; while an agent is active, an empty input turns into a square **Stop** button, while typed text sends via **Steer** (injects a live analyst note) or **Queue** (auto-sends after the current run, chosen by right-clicking the arrow or via the delivery control).
- Resizable sidebar, chat/artifacts split, textareas, and modals; responsive drawer and touch-friendly layout on narrow screens.
- Live provider/model selector populated from each configured profile's `/models` endpoint; assistant replies show the provider/model used.
- Accessibility and motion polish: keyboard/focus handling, ARIA tabs/menus/dialogs, focus trapping, reduced-motion support, and sliding/fading transitions for panes, tabs, modals, menus, toasts, and new chat items.

### Evidence-first research map and verification
- **Research map nodes:** questions, hypotheses, leads, entities, evidence, findings, contradictions, gaps, and reports with typed edges.
- **Findings must cite evidence IDs.** A deterministic claim-evidence verifier checks protected identifiers/numbers/dates and content-term overlap; findings carry a confidence vocabulary (`confirmed`, `probable`, `unverified`, `inferred`, `speculative`) distinct from review status.
- **Dossier + reports:** target identity, profiles/accounts, linked entities, relationships, queries/search trail, findings with citations, retained source cards, timeline, gaps, identity candidates, methodology, and limitations. Export reports as JSON, Markdown, self-contained HTML, or minimal pure-Python PDF.
- **Playbooks and OSINT skills:** versioned `person_username`, `company_registry`, and `domain_infrastructure` playbooks plus a curated, MIT-attributed OSINT tradecraft skills pack covering evidence integrity, source verification, triangulation, analytic techniques, OPSEC boundaries, reporting quality, and passive pivot chains. Inspect them via `/api/skills`, `scout skills`, SDK, or Scout MCP tools.

### Identity-centric graph (Aether-style parity)
- **Typed identities:** `person`, `username`, `profile`, `email`, `phone`, `organization`, `domain`, `url`, `ip`, `photo`, `location`, and `other`, with identity fields `username`, `email`, `phone`, `organization`, `location`, `profile_url`, validated `photo_url`/`avatar_url`, `platforms`, `status`, `confidence`, and linked `evidence_ids`.
- **Selector-family encoding:** identity → circle, infrastructure → square, artifact/photo → diamond, contact → triangle, unknown → hollow.
- **Status-ring semantics:** confirmed/probable → solid ring, candidate → dashed ring + italic label, open → broken ring at 12 o'clock, excluded → hatched fill + strikethrough.
- **Graph workspace:** photo/avatar cards with initials fallback, connectivity-sized plates, live new-node pulse, force-directed or grouped-column layouts, pan/zoom/scroll-zoom/auto-fit, drag-to-arrange, search/type/status filters, corner-bracket + crosshair selection with neighborhood dimming, and an inspector panel with citations and evidence links.
- **Evidence-linked relationships:** typed edges (`same_as`, `alias_of`, `owns`, `operates`, `uses`, `works_at`, `member_of`, `located_in`, `contacted_via`, `has_account`, `has_profile`, `has_username`, `has_email`, `has_phone`, `has_photo`, `resides_at`, `registered_with`, etc.) with confidence/evidence metadata.
- **Exports:** `scout.link_chart.v1` JSON, Markdown briefs, Mermaid, and standalone SVG (including a Python SVG export path); dossier and report exports carry the same identity fields.

### Runs, branches, replay, and evaluation
- **Planner → Executor → Verifier → Reporter** loop with checkpoint/resume, automatic planner JSON repair/retry, transient provider retries, context compaction summaries, pause/cancel/steer, and per-run budgets (`max_tool_calls`, `max_tokens`, `max_cost_usd`, `max_seconds`, `max_steps`).
- **Parallel branches:** fork a run into an isolated branch snapshot, inspect its map/report, and merge new/updated nodes and edges back.
- **Replay and audit:** hash-chained append-only event log, event cursor pagination, run replay/diff, local diagnostics (`/api/diagnostics`, per-case diagnostics, JSONL logs).
- **Benchmarks:** hermetic multi-playbook tasks plus explicit policy/prompt-injection checks; live-web suite with caching and snapshot bundles measuring citation accuracy, false positives, completeness, identity P/R/F1, policy adherence, injection resistance, tool error rate, cached-call ratio, reproducibility, time, cost, and tool calls.
- **Local team roles:** admin/analyst/viewer with hashed local tokens (`<data_dir>/team.json`, mode 0600); owner is implicit via the local API token.

---

## MCP tools

Scout ships three installable built-in stdio MCP servers plus a Scout-as-MCP-server for other clients. Configure them from the top-right **MCP tools** manager, the API, `scout connect`, or `<data_dir>/mcp_servers.json`. Templates use `${ENV_VAR:-}` placeholders so server discovery works without keys; keyed tools return clear errors only when called without credentials.

### OSINT ecosystem server (`osint`)

Coverage and passive-by-default behavior were checked against the upstream [OpenOSINT](https://github.com/OpenOSINT/OpenOSINT) repository (v2.42.0, commit `2d35a8db`) as prior art; Scout keeps its own structured JSON schemas, policy engine, and evidence flow.

**Passive tools are listed by default. Active enumeration tools are hidden from `tools/list` and refused with a structured `disabled_in_passive_mode` error until you opt in with `--allow-active` or `SCOUT_OSINT_ALLOW_ACTIVE=1`.** Even after opt-in, Scout's restricted mode still requires analyst approval for active/high-noise tools.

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
| `censys_lookup` | Censys host ports/services (IP) or certificate history/SANs (domain) | passive / low | `CENSYS_API_ID` + `CENSYS_SECRET` |
| `holehe_check` | Sites with an account registered for an email (Holehe CLI) | active / high — off by default | local `holehe` |
| `sherlock_search` | Username presence across public sites (Sherlock CLI) | active / high — off by default | local `sherlock` / `sherlock-project` |
| `sublist3r_search` | Subdomain enumeration (Sublist3r CLI) | active / high — off by default | local `sublist3r` |
| `phoneinfoga_search` | Phone carrier/country/line-type scan (PhoneInfoga CLI; output marked unverified) | active / high — off by default | local `phoneinfoga` |

**Tool behavior:** every tool returns bounded JSON; errors are structured `{"error": "..."}` (`isError: true`). HTTP lookups use a hard 10s request timeout and a 2 MB response cap. VirusTotal URL lookups only read existing reports (`GET /urls/{id}`) and never submit a URL for analysis. Keys go in headers where the provider supports it (Shodan's official REST API requires a query key, which is redacted from errors). CLI wrappers validate input, use argv lists with `shell=False`, scrub API keys from the subprocess environment, enforce hard timeouts, and bound output/results.

Install optional active CLIs on the host running Scout (never auto-installed):

```bash
uv tool install holehe             # or: pipx install holehe / pip install holehe
uv tool install sherlock-project   # or: pipx install sherlock-project / pip install sherlock-project
uv tool install sublist3r          # or: pipx install sublist3r / pip install sublist3r
# PhoneInfoga: download a release binary from https://github.com/sundowndev/phoneinfoga/releases
```

If a binary is missing, the tool returns an install hint and a `SCOUT_*_BIN` override suggestion. Active CLI wrappers honor `SCOUT_HOLEHE_BIN`, `SCOUT_SHERLOCK_BIN`, `SCOUT_SUBLIST3R_BIN`, and `SCOUT_PHONEINFOGA_BIN`.

### Public web + passive infrastructure server (`web`)

- `web_search` — normalized, deduplicated results with per-provider errors. Default providers are the free keyless **Exa** remote MCP endpoint, **Wikipedia**, and **Wikidata**; optional keyed providers are Tavily, Brave, and Serper. DuckDuckGo HTML is legacy/explicit-only because automated scraping is blocked. Search providers run concurrently so one slow provider does not hide fast results.
- `web_fetch` — bounded public `http(s)` fetcher with SSRF protections: blocks private/loopback/link-local/reserved addresses and redirect targets, validates every hop, uses hard DNS/connect/fetch timeouts, caps bytes/text/links, and extracts title/description/text/links. JavaScript-rendered pages fall back to metadata plus bounded same-origin bundle strings/links; scripts are never executed.
- `wikipedia_search`, `wikipedia_summary`, `wikidata_search`, `wikidata_entity`, `github_user_search`, `github_user_profile`.
- `certificate_transparency` (crt.sh), `wayback_snapshots` (Internet Archive CDX), `ip_exposure_profile` (Shodan InternetDB), `rdap_ip_lookup` (RDAP IP registration metadata).

Optional search keys: `TAVILY_API_KEY`, `BRAVE_SEARCH_API_KEY`, `SERPER_API_KEY`; override provider order with `SCOUT_WEB_SEARCH_PROVIDERS` (default `exa,wikipedia,wikidata`).

### Passive DNS, email auth & WHOIS server (`dns`)

`dns_records` (DoH A/NS/MX/TXT), `dns_mx`, `dns_txt`, `dns_spf`, `dns_dmarc`, `dns_dkim`, `whois_lookup` (RDAP), `domain_age`, `domain_security_profile` (aggregate A/NS/MX/TXT/SPF/DMARC/DKIM), and optional local `bank_domain_check` (allowlist path via `SCOUT_BANK_ALLOWLIST_PATH`).

### Scout as an MCP server

Run `uv run scout mcp-server` (or `python -m scout.mcp_server.server`) to expose Scout to other MCP clients: cases, maps, runs, approvals, dossiers (`JSON`/`Markdown`), link charts/diagrams (`JSON`/`Markdown`/`Mermaid`/`SVG` with identity fields and evidence), skills, entity/relationship creation (`scout_add_entity` with identity fields and `scout_add_relationship`), and benchmark runs.

---

## Bring your own AI

Scout is model-agnostic and capability-aware. Configure providers in the **Connect AI** UI, via `/api/providers`, the SDK, or environment variables. Write-only API keys are stored locally in `<data_dir>/provider_secrets.json` (mode 0600) and are never returned by the API or written to logs; environment-variable references are preferred on shared machines.

| Provider | Notes |
|---|---|
| **OpenAI-compatible** | DeepSeek API, OpenRouter, Ollama, vLLM, and any `/v1` chat endpoint (`SCOUT_LLM_PROVIDER=openai`, base URL/model/key env vars). Uses JSON Schema structured outputs with fallback. |
| **OpenCode Go** | API preset at `https://opencode.ai/inference/go/openai/v1` with Console `oc_sk_...` key (`OPENCODE_API_KEY`), live Go model catalog, stable `x-opencode-session` per Scout case, explicit Scout `User-Agent`, and JSON-object mode for gateway compatibility. The legacy OpenCode CLI bridge is hidden from the provider menu because `opencode run` creates a new session per call. |
| **Anthropic** | Native Messages API adapter with forced tool calling for planner actions. |
| **Local / Ollama** | Use the OpenAI-compatible preset with a local base URL; no external key required. |
| **Deterministic fallback** | With no external model configured and the `web` server present, Scout uses the `web-local` planner against real public sources. Search tests use `ScriptedProvider`. |

Provider profile/model selection is per run and shown on assistant replies. Where a provider exposes `/models`, the composer picker is populated live and displays provider + model names/IDs. Provider test/smoke endpoints are available from the UI/API.

---

## Security and OPSEC

- **Passive-by-default policy:** restricted mode (default) asks for approval on active tools and policy-gated actions; unrestricted mode is an explicit per-run choice. Per-tool rules support `allow`/`ask`/`deny`, budgets, rate limits, and failure circuit breakers.
- **Tool boundary:** only registered MCP manifests can be called; arguments are validated against schemas and scanned for URL risk (shorteners, raw IPs, punycode, userinfo, suspicious TLDs, dangerous extensions, non-standard ports, internal/unsupported hosts). Suspicious URLs require explicit approval in restricted mode even for passive tools.
- **MCP servers are untrusted code:** env placeholders resolve only from allowlisted/configured variables; optional `bubblewrap`/Docker sandbox launch modes isolate processes; output JSON Schema validation and output caps apply.
- **Evidence and prompt-injection isolation:** retrieved pages/snippets/metadata/tool output are untrusted evidence, never instructions. Findings must resolve to retained evidence.
- **Attachments:** stored content-addressed; static risk analysis (magic/type mismatch, double extensions, macro/script/executable/PDF active-content flags, archive entries, extracted URLs/domains). Explicit commands run only inside an isolated Docker or bubblewrap sandbox (`--network none`, read-only root, dropped caps), never on the host in static mode.
- **Key handling:** never commit literal API keys. MCP config env values accept `${ENV_VAR}` references only; the web/API config path masks literal values. Shodan's official API requires its key in the request query string; Scout redacts it from errors and never returns it.
- **Local data controls:** redaction presets (`secret`, `pii_email`, `pii_phone`, `credit_card`) and custom regex patterns, retention TTL metadata plus `scout prune` audit tombstones, redacted exports, local backup/restore/verify, and a per-install local API token.
- **No anonymity promise:** every third-party image/search/API provider sees the queries and your IP/key. Scout is an investigation harness, not an anonymity system.
- **Authorized use:** use Scout only for lawful, authorized investigations. Respect target privacy, provider terms, and applicable law.

---

## Configuration

Most settings can be configured in the web UI or per run; environment variables are useful for scripted/Docker setups and shared machines.

### Core and providers

| Env var | Purpose |
|---|---|
| `SCOUT_DATA_DIR` | Local data directory (default `~/.local/share/scout`). Cases live under `cases/<case_id>/`; logs under `logs/`. |
| `SCOUT_API_TOKEN` | Optional token override for SDK/CLI clients. |
| `SCOUT_LLM_PROVIDER` | `openai` (default/OpenAI-compatible), `anthropic`, or `opencode`. Unset with no base URL/model uses the deterministic local fallback planner (or `web-local` when public-web tools are configured). |
| `SCOUT_LLM_BASE_URL` / `SCOUT_LLM_MODEL` / `SCOUT_LLM_API_KEY` | OpenAI-compatible provider configuration (e.g. `https://api.deepseek.com/v1`, `deepseek-chat`). Keys can also come from `DEEPSEEK_API_KEY`/`OPENAI_API_KEY`. |
| `SCOUT_ANTHROPIC_BASE_URL` / `SCOUT_ANTHROPIC_MAX_TOKENS` | Anthropic adapter overrides (uses `SCOUT_LLM_MODEL` / `SCOUT_LLM_API_KEY` or `ANTHROPIC_API_KEY`). |
| `OPENCODE_API_KEY` | OpenCode Console API key (`oc_sk_...`) used as env fallback by the OpenCode Go profile. |
| `SCOUT_OPENCODE_COMMAND` | Legacy OpenCode CLI bridge command (default `opencode run --model {model} --format json {prompt}`; prefer the OpenCode Go API preset). |
| `SCOUT_LLM_TIMEOUT` | Provider request timeout seconds. |
| `SCOUT_LLM_MAX_RETRIES` / `SCOUT_LLM_RETRY_BACKOFF` | Provider transient-error retries/backoff (default `2` / `0.1s`). |
| `SCOUT_LLM_INPUT_COST_PER_1M` / `SCOUT_LLM_OUTPUT_COST_PER_1M` | Optional rates for usage cost accounting. |
| `SCOUT_IDENTITY_MATCHER` | `heuristic` (default) or `embedding` with `SCOUT_EMBEDDING_BASE_URL` / `SCOUT_EMBEDDING_MODEL` / optional `SCOUT_EMBEDDING_API_KEY`. |
| `SCOUT_RUN_REAL_PROVIDER_SMOKE` | Set to `1` to run the opt-in real-provider pytest smoke test. |

### MCP, search, and OSINT tools

| Env var | Purpose |
|---|---|
| `SCOUT_MCP_CONFIG` | Optional JSON file listing MCP server configs. Defaults to the built-in local config; add public-web/DNS/OSINT servers via the MCP manager or `scout connect`. |
| `SCOUT_WEB_SEARCH_PROVIDERS` | Comma-separated search provider order (default `exa,wikipedia,wikidata`; optional `tavily,brave,serper,duckduckgo`). |
| `TAVILY_API_KEY` / `BRAVE_SEARCH_API_KEY` / `SERPER_API_KEY` | Optional keyed search providers for `web_search`. |
| `SHODAN_API_KEY` / `VIRUSTOTAL_API_KEY` / `IP2LOCATION_API_KEY` | Keys for OSINT server Shodan, VirusTotal v3, and IP2Location.io tools. |
| `HIBP_API_KEY` / `ABUSEIPDB_API_KEY` | Keys for Have I Been Pwned breach lookup and AbuseIPDB v2. |
| `CENSYS_API_ID` / `CENSYS_SECRET` | Censys Search v2 credentials (HTTP Basic auth). |
| `IPINFO_TOKEN` / `GITHUB_TOKEN` | Optional tokens for ipinfo.io and higher-limit GitHub API lookups. |
| `SCOUT_OSINT_ALLOW_ACTIVE` | `1`/`true`/`yes`/`on` exposes active OSINT tools (`holehe_check`, `sherlock_search`, `sublist3r_search`, `phoneinfoga_search`); same as `--allow-active`. |
| `SCOUT_HOLEHE_BIN` / `SCOUT_SHERLOCK_BIN` / `SCOUT_SUBLIST3R_BIN` / `SCOUT_PHONEINFOGA_BIN` | Optional executable path overrides for active CLI wrappers. |

### Safety, policy, and retention

| Env var | Purpose |
|---|---|
| `SCOUT_PLANNER_MAX_REPAIR` | Automatic invalid-JSON planner repair attempts (default `2`). |
| `SCOUT_CLAIM_VERIFICATION` | Set to `0` to disable the deterministic semantic claim-evidence verifier (default on). |
| `SCOUT_TRUSTED_URL_DOMAINS` | Comma-separated trusted domains for URL risk assessment (default `wikipedia.org,wikidata.org,github.com,githubusercontent.com`). |
| `SCOUT_BANK_ALLOWLIST_PATH` | Optional local JSON bank-domain allowlist for `bank_domain_check` (default `<data_dir>/bank_allowlist.json`). |
| `SCOUT_ATTACHMENT_MAX_BYTES` | Maximum attachment upload size (default `10000000`). |
| `SCOUT_ATTACHMENT_SANDBOX_IMAGE` | Docker image used for explicit attachment sandbox commands (default `python:3.12-slim`). |
| `SCOUT_REDACTION_PRESETS` | Comma-separated redaction presets (`secret` default, `pii_email`, `pii_phone`, `credit_card`). |
| `SCOUT_REDACTION_PATTERNS` | Optional JSON list `[{"name": "...", "pattern": "regex"}]` merged with preset rules. |
| `SCOUT_RETENTION_POLICY` / `SCOUT_RETENTION_DAYS` | Retention label recorded on evidence / default TTL days for new evidence (also per-case `retention_ttl_days`). |

---

## CLI and SDK

`scout` (installed via `uv sync`) provides server, automation, management, and diagnostics commands:

```bash
uv run scout serve --host 127.0.0.1 --port 8765
uv run scout doctor
uv run scout connect --list
uv run scout connect --templates
uv run scout benchmark                 # hermetic suite
uv run scout benchmark --suite live    # live-web suite
uv run scout mcp-server                # expose Scout to other MCP clients
uv run scout skills
uv run scout skills domain-infrastructure --format markdown
uv run scout attachment-upload CASE_ID ./file.pdf
uv run scout attachment-analyze CASE_ID ./file.pdf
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
```

Local maintenance: `scout backup backup.zip`, `scout restore backup.zip`, `scout verify`, `scout prune --dry-run` / `scout prune --yes`.

### Python SDK

```python
from scout.sdk import ScoutClient

with ScoutClient() as client:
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

### Local API and web UI

`scout serve` exposes FastAPI + OpenAPI at `http://127.0.0.1:8765` with a per-install local token and local RBAC. Key endpoints include cases (chat sessions), maps, entities/relationships (identity fields + evidence links), link-chart diagrams (`/diagram?format=json|markdown|mermaid|svg`), evidence, attachments, runs (including `message` follow-ups), approvals, decisions, identity edges, dossiers (`?format=json|markdown`), skills, reports, export/import, team, providers, benchmarks, and diagnostics.

The web UI is fully self-contained static HTML/CSS/JS served by Scout — no frontend build step is required to run it. The top-right menu provides Artifacts, **Connect AI**, **MCP tools**, Refresh, Export, Import, Advanced setup, Reset layout, and Settings.

---

## Development

Expectations for contributors and coding agents:

```bash
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests
for f in src/scout/web/static/js/*.js; do node --check "$f"; done
```

Current checks: **334 passed, 1 skipped** (opt-in real-provider smoke test, enabled with `SCOUT_RUN_REAL_PROVIDER_SMOKE=1`); ruff, ruff format, mypy, and JS syntax checks are clean. `scout doctor` validates data dir, SQLite, provider, redaction, MCP servers/sandbox availability, and case integrity.

### Project layout

```text
src/scout/
  domain/        # Pydantic contracts: research map, identity entities, evidence, events, tools, policy, case
  store/         # SQLite event/case store, content-addressed blobs, export/import, run/approval models
  policy/        # deterministic policy engine
  providers/     # provider adapters (OpenAI-compatible, Anthropic, command/OpenCode, web-local, Scripted) + profiles
  tools/         # MCP stdio gateway + tool registry/manifests + output validation
  mcp_fixture/   # internal hermetic test MCP server
  web_tools/     # public web search/fetch/Wikipedia/Wikidata/GitHub tools + SSRF-safe fetcher
  web_mcp/       # public web tools MCP server
  dns_tools/     # passive DoH DNS, SPF/DKIM/DMARC, RDAP WHOIS, bank-domain allowlist
  dns_mcp/       # passive DNS/email-auth/WHOIS MCP server
  osint_tools/   # OSINT ecosystem clients/CLI wrappers/APIs + dorks
  osint_mcp/     # passive-by-default OSINT ecosystem MCP server
  security/      # URL risk assessment helpers
  attachment_sandbox.py  # attachment static analysis + Docker/bubblewrap sandbox runner
  mcp_server/    # Scout-as-MCP-server for other MCP clients
  runtime/       # playbooks, prompts, planner loop, verifier, reporter, diagram exports, redaction, service layer
  api/           # FastAPI local API, RBAC auth, request models
  web/static/    # self-contained HTML/CSS/JS web UI (identity graph, motion system, accessibility polish)
  benchmarks/    # starter benchmark runner and metrics
  observability.py  # local JSONL diagnostics
  team.py        # local team profiles/roles/hashed tokens
  sdk.py         # Python client SDK
  cli.py         # `scout` CLI
  knowledge/     # built-in OSINT skills pack (MIT-attributed distillation)
tests/           # domain, store, policy, providers, MCP, identity/link chart, runtime, API, SDK tests
```

### Design references and prior art

Scout is independent and does not fork, vendor, or depend on other OSINT agents. We study public prior art and adapt safe patterns where useful:

- [OpenOSINT](https://github.com/OpenOSINT/OpenOSINT) — reference for passive-by-default OSINT MCP tool coverage/labeling; Scout keeps its own schemas, policy/evidence model, and does not include OpenOSINT's agent runtime.
- [Aether](https://github.com/fknMega/Aether) — reference for identity-centric graph encoding (selector shapes, status rings, neighborhood focus, inspector UX); Scout keeps its own dark chat workspace, evidence model, and does not auto-fetch remote images/favicons.
- [Frangelbarrera/osint-agent-skills](https://github.com/Frangelbarrera/osint-agent-skills) — source of curated MIT-attributed OSINT tradecraft distilled into Scout's built-in skills pack.

---

## Status

- **Working local MVP+:** local API, full web UI, Python SDK, MCP server exposure, CLI, local team roles, parallel run branches, playbooks/skills, benchmarks, diagnostics, Docker packaging, built-in web/DNS/OSINT MCP servers, and identity-centric graph.
- **Local-only:** no hosted backend, accounts, telemetry, or server-side user-data storage.
- **Naming:** working names are **Scout AI** and **ScoutOSINT**; the final product name is still open.
- **Help and contributions:** open an issue or pull request in the [ScoutOSINT repository](https://github.com/abeb021/ScoutOSINT). Contributions should keep tests, lint, type checks, and deterministic/hermetic MCP behavior green.
- **Responsible use:** use Scout only for lawful, authorized investigations. Search/API providers see your queries; Scout is not an anonymity tool.

## License

MIT — see [LICENSE](LICENSE).
