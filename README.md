# Scout AI / ScoutOSINT

> *AI agents are already a powerful OSINT tool in the right hands—but it felt like digging with a stick. This is the shovel you were looking for.*

**Scout is the OSINT harness for people who already have an AI.** Bring your own model/provider (OpenCode, DeepSeek, OpenAI-compatible, Anthropic, etc.) or agent; Scout gives it real registered MCP tools, a navigable research map, evidence provenance, policy/approval gates, a subject dossier workflow, replay and evaluation. The agent plans the investigation, but it cannot invent tools: only manifests from configured MCP servers exist, every call is schema/policy-checked, and every finding must resolve to retained evidence.

> **Status:** Local-first product concept implemented as a working MVP+ scaffold (local API, full web UI, Python SDK, MCP server exposure, CLI, local team roles, parallel branches, playbooks, benchmark, diagnostics). Working names are Scout AI and ScoutOSINT; final product name and license remain OPEN.

## Documentation

- [`.agents/gap-and-goals.md`](.agents/gap-and-goals.md) — canonical product intent, gap, goals, principles, open decisions
- [`.agents/mvp-plan.md`](.agents/mvp-plan.md) — MVP scope, stack, architecture, milestones, acceptance criteria, and next MVP plan (v0.2/v0.3)
- [`.agents/harness-landscape.md`](.agents/harness-landscape.md) — engineering research from other agent harnesses and adopted adjustments
- [`.agents/research.md`](.agents/research.md) — wider market/competitor scan
- [`.agents/deployment.md`](.agents/deployment.md) — local/Docker deployment, providers, MCP config, team roles, OPSEC settings
- [`.agents/benchmark.md`](.agents/benchmark.md) — hermetic and live-web benchmark methodology, metrics, and baselines
- [`.agents/completion-report.md`](.agents/completion-report.md) — actual implementation audit against the product concept (v0.2 MVP A implementation notes in [`mvp-plan.md`](.agents/mvp-plan.md) §11.1)
- [`docs/osint-mcp-tools.md`](docs/osint-mcp-tools.md) — built-in OSINT ecosystem MCP server (passive-by-default gating, 16 tools incl. dorks, ipinfo, paste, GitHub, HIBP, AbuseIPDB, Censys, WHOIS, Shodan, VirusTotal, IP2Location, optional Holehe/Sherlock/Sublist3r/PhoneInfoga CLIs): keys/CLIs, tool metadata, policy/approval behavior, OpenOSINT parity notes
- [`AGENTS.md`](AGENTS.md) — workspace and agent-box context

## Real web agent + Dossier workspace

Out of the box the running instance is configured with the **public web sources** MCP template (`web`: `web_search`, `web_fetch`, `wikipedia_search`, `wikipedia_summary`, `wikidata_search`, `wikidata_entity`, `github_user_search`, `github_user_profile`, plus passive `certificate_transparency`, `wayback_snapshots`, `ip_exposure_profile` and `rdap_ip_lookup`). With no external LLM key, Scout uses the deterministic **`web-local` planner**: it runs real internet searches/fetches against Exa's free keyless search MCP endpoint, Wikipedia, Wikidata and GitHub public APIs (plus optional Tavily/Brave/Serper keys), retains every raw response as evidence, and records an evidence-backed summary finding (or gap) without inventing details.

The web UI is a **harness-style chat workspace**: sessions in the dark left sidebar, a conversation pane with user/assistant bubbles, collapsible investigation steps and inline approval cards in the center, and a per-session **Artifacts** pane on the right. Artifacts include **Dossier** (default), Research map (Board / Entity graph / Timeline / Open questions / Evidence table), **Link chart** (identity-centric relationship graph with photo/avatar identity cards, typed identity fields, status rings, evidence links, search/type/status filters, zoom/pan and an inspector panel), Evidence drawer, Approvals & review, Runs & replay, Report, Benchmark and Team. Artifacts are designed for humans and AI agents alike: structured JSON schemas with stable node/edge/evidence IDs, Markdown briefs for copy-paste or LLM context, downloadable SVG/Mermaid/JSON link charts, and MCP tools to read or extend them. Starting a new chat creates a session and run; follow-up messages POST `message` to `/api/cases/{id}/runs`, emit a `user_message` event and are passed to the planner as `user_message` / `active_request` alongside the persistent case map and prior evidence. The Dossier gives target identity, accounts/profiles/web hits (clickable public URLs), linked entities, queries/search trail, findings with citations, retained source cards, timeline, gaps and identity candidates. `web_fetch` enforces SSRF protection (http/https only, blocks private/loopback/link-local/reserved IPs including redirect targets), hard fetch/DNS/connect timeouts, size caps and text/link extraction. JavaScript-rendered pages with no static body text fall back to title/description metadata plus bounded same-origin bundle strings/links (scripts are never executed). Optional real LLM providers can plan over the same web tools via provider profiles.

Three built-in MCP servers can be installed from the MCP manager templates: **Public web + passive infrastructure sources** (`web`: search, fetch, Wikipedia, Wikidata, GitHub, certificate transparency via crt.sh, Wayback CDX history, Shodan InternetDB IP exposure, RDAP IP registration metadata), **Passive DNS, email auth & WHOIS** (`dns`: DoH A/NS/MX/TXT, SPF/DKIM/DMARC, RDAP WHOIS + domain age, aggregated domain security profile, optional local bank-allowlist domain check), and **Open-source OSINT ecosystem tools** (`osint`, passive by default). The `osint` template exposes 12 passive tools by default (`generate_dorks`, `whois_lookup`, `shodan_host_lookup`, `shodan_search`, `virustotal_lookup`, `ip2location_lookup`, `ipinfo_lookup`, `paste_search`, `github_lookup`, `breach_lookup`, `abuseipdb_lookup`, `censys_lookup`). Four active CLI enumeration tools (`holehe_check`, `sherlock_search`, `sublist3r_search`, `phoneinfoga_search`) are hidden from `tools/list` and refused with a structured `disabled_in_passive_mode` error until `--allow-active` or `SCOUT_OSINT_ALLOW_ACTIVE=1` is enabled; once exposed they are still classified active/high-noise and require approval in restricted mode. Bring your own keys (`SHODAN_API_KEY`, `VIRUSTOTAL_API_KEY`, `IP2LOCATION_API_KEY`, `HIBP_API_KEY`, `ABUSEIPDB_API_KEY`, `CENSYS_API_ID`+`CENSYS_SECRET`, optional `IPINFO_TOKEN`/`GITHUB_TOKEN`) and optional local `holehe`/`sherlock-project`/`sublist3r`/`phoneinfoga` binaries; no data is bundled. Tool descriptions carry `[passive]`/`[active — off by default, needs --allow-active]` labels and honest sending notes; discovery works without keys and keyed tools return clear errors on call if a key is missing. Coverage/gating was checked against upstream OpenOSINT v2.42.0 (commit `2d35a8db4680c04e753eb81a2107e6583323390c`); see [`docs/osint-mcp-tools.md`](docs/osint-mcp-tools.md). Attachments can be uploaded per session (`/api/cases/{id}/attachments`, SDK or `scout attachment-upload`): Scout stores them content-addressed, performs pure-Python static risk inspection (magic/type mismatch, double extensions, macro/script/executable/PDF active-content flags, archive entries, extracted URLs/domains) and can run an explicit command only inside an isolated Docker or bubblewrap sandbox (`--network none`, read-only root, dropped caps) — static mode never executes on the host.

### Core harness and storage
- **Pydantic domain contracts** for the research map (`Question`, `Hypothesis`, `Lead`, `Entity`, `Evidence`, `Finding`, `Contradiction`, `Gap`, `Report`), edges, evidence provenance, tool manifests, policy decisions, events, cases, and runs; JSON Schema export.
- **Per-case SQLite store** with hash-chained append-only event log, projections, run/approval/evidence tables, replay/diff, portable zip case bundles, and content-addressed evidence blobs (`blobs/sha256/...`).
- **Local-only architecture:** no hosted accounts, telemetry, or server-side user storage; server binds loopback by default and uses a per-install local token.
- **OPSEC controls:** passive-by-default tool policy, per-case scope/authorization fields, configurable redaction presets (`secret`, `pii_email`, `pii_phone`, `credit_card`) + `SCOUT_REDACTION_PATTERNS`, retention TTL metadata + `scout prune` audit tombstones, export redaction (`?redact=true` / `--redact`), local backup/restore/verify, secrets as `${ENV_VAR}` references only, prompt-injection isolation (retrieved content is evidence, not instructions).

### Runtime and policy
- **Planner → Executor → Verifier → Reporter** loop with internal case tools separated from external MCP tools, unsupported-finding rejection, hypotheses/gaps/contradictions, analyst review decisions, checkpoint/resume, and configurable run budgets (`max_tool_calls`, `max_tokens`, `max_cost_usd`, `max_seconds`, `max_steps`) selectable per run in the UI/API. Malformed or schema-invalid planner JSON is automatically repaired/retried and audited; transient provider errors retry with backoff. Findings pass both provenance checks and a deterministic **semantic claim-evidence verifier** (protected identifiers/numbers must appear in evidence, content-term overlap threshold, explanations); disable with `SCOUT_CLAIM_VERIFICATION=0` if needed.
- **Policy engine:** restricted (default) and unrestricted modes, per-tool `allow`/`ask`/`deny` rules, passive/active/noise classification, approval interrupts, budget/rate metadata, and MCP server env scrubbing. Tool-call arguments are scanned for URL risk (shorteners, raw IPs, punycode, userinfo, suspicious TLDs, dangerous extensions, non-standard ports, very long URLs, internal/unsupported hosts); in restricted mode suspicious URLs require explicit analyst approval even for passive tools and the risk reasons appear in the approval card/event.
- **Safe attachments:** content-addressed attachment storage with static risk analysis, safe download headers, audit events (`attachment_stored` / `attachment_analyzed`), size cap, and optional isolated sandbox execution (`static` default, `docker`, `bubblewrap`, `auto`). Commands never run on the host in static mode or when no sandbox runtime is available.
- **Run lifecycle:** pause, cancel, resume, steering notes, context-compaction summaries, event cursor pagination, replay, and run diff.
- **Parallel run branches:** fork a run into an isolated branch snapshot, run it independently, inspect branch map/report, and merge new/updated nodes and edges back into the main map.
- **Identity workflow:** entity nodes with typed identity fields (`username`, `email`, `phone`, `organization`, `location`, `profile_url`, validated `photo_url`/`avatar_url`, `platforms`, `status`, `confidence`, linked `evidence_ids`), identity node types (person/username/profile/email/phone/organization/domain/url/ip/photo/location/other), candidate `same_as` edges, analyst confirm/reject decisions, identity candidates in reports, plus candidate **suggestions** with transparent score/confidence/reasons from the built-in heuristic matcher or optional OpenAI-compatible embeddings adapter (`SCOUT_IDENTITY_MATCHER=embedding`); side-by-side entity review in the web UI.
- **Identity link chart / relationship graph:** add identity cards with validated http(s) photo/profile URLs (initials fallback), typed fields, status/confidence and retained evidence provenance, then connect them with typed, evidence-linked relationships (`owns`, `operates`, `uses`, `works_at`, `member_of`, `contacted_via`, `located_in`, `same_as`, `alias_of`, `has_account`, `has_profile`, `has_username`, `has_email`, `has_phone`, `has_photo`, `resides_at`, `registered_with`, etc.); the planner agent uses internal `add_entity` / `add_relationship` actions and external agents can use Scout MCP tools. Drag-to-arrange/pan/zoom SVG board with search/type/status filters, inspector side panel for identity/relationship details and evidence links, plus `scout.link_chart.v1` JSON (all identity fields and evidence) and Markdown, Mermaid and standalone SVG export; dossier/report exports include the same identity fields.
- **MCP gateway:** stdio JSON-RPC client with tool registry/manifests, output JSON Schema validation (`jsonschema`), timeouts, output caps, per-tool rate-limit enforcement, failure circuit breakers, env scrubbing, optional `bubblewrap`/Docker sandbox launch modes, response-caching wrapper, and built-in public-web, passive DNS/email-auth/WHOIS, and passive-by-default OSINT ecosystem servers (local dorks, WHOIS, Shodan host/search, VirusTotal, IP2Location, ipinfo, paste, GitHub, HIBP, AbuseIPDB, Censys, plus `--allow-active` optional Holehe/Sherlock/Sublist3r/PhoneInfoga CLIs). Configurable through the topbar **MCP** manager UI, API, `scout connect`, or `<data_dir>/mcp_servers.json`; the MCP manager also offers installable templates (built-in web/DNS/OSINT plus user-supplied search/DNS/internal examples) without bundling proprietary data.
- **MCP preflight:** `scout doctor` validates data dir, SQLite, provider, redaction, MCP servers/sandbox availability, cases integrity; `scout connect --list/--test/--file/--templates` manages MCP configs.
- **Scout MCP server:** expose Scout itself to other MCP clients (`scout mcp-server` / `python -m scout.mcp_server.server`), including AI-friendly `scout_get_dossier` (JSON/Markdown), `scout_get_diagram` (JSON/Markdown/Mermaid/SVG with identity fields and evidence), `scout_list_skills` / `scout_get_skill`, `scout_add_entity` (identity types and fields incl. photo/avatar URL, username/email/phone/organization/location/profile URL/platforms/status/confidence/evidence) and `scout_add_relationship` tools.
- **LLM providers:** capability-aware adapter interface with:
  - OpenAI-compatible adapter (DeepSeek API, OpenRouter, Ollama, vLLM, etc. via env), including JSON Schema structured outputs with automatic fallback
  - Native Anthropic Messages API adapter with forced tool calling (`emit_planner_action`) for structured planner actions
  - **OpenCode Go** OpenAI-compatible API preset (`https://opencode.ai/inference/go/openai/v1`, Console `oc_sk_...` API key, live Go model catalog), with automatic stable `x-opencode-session` per Scout case and explicit Scout `User-Agent` — the correct way to use OpenCode Go from non-OpenCode harnesses; see [`docs/opencode-go.md`](docs/opencode-go.md). A legacy OpenCode CLI command bridge remains supported in the backend for compatibility/tests but is hidden from the provider menu because invoking `opencode run` per turn creates a new OpenCode session each time.
  - Deterministic `web-local` fallback planner for no-key runs and `ScriptedProvider` for tests
  - **Connect Your AI** UI + `/api/providers` + SDK: add/edit/test/delete provider profiles (OpenAI-compatible, Anthropic, OpenCode, presets for DeepSeek/Ollama), write-only API keys stored locally in `provider_secrets.json` (0600) never returned by API/logs, env-var references, choose and persist default provider profile.

### Playbooks, reports, evaluation, diagnostics
- **Declarative versioned playbooks:** `person_username`, `company_registry`, `domain_infrastructure`.
- **Built-in OSINT skills pack:** curated MIT-attributed methodology and playbook guidance adapted from [`Frangelbarrera/osint-agent-skills`](https://github.com/Frangelbarrera/osint-agent-skills) (see [`docs/osint-agent-skills.md`](docs/osint-agent-skills.md)): evidence integrity/anti-fabrication, source verification (CRAAP/SIFT/lateral reading), independent-source triangulation and confidence vocabulary, structured analytic techniques (ACH/assumptions/devil's advocacy), scope/passive-first/OPSEC boundaries, reporting quality, passive pivot chains and vertical guidance for each playbook. The planner prompt is hardened with these principles and receives active-playbook guidance; findings can persist confidence labels (`confirmed`/`probable`/`unverified`/`inferred`/`speculative`), and report/dossier exports include methodology and limitations derived from runs, tools, gaps and failed calls. The same skills are inspectable via `GET /api/skills` (JSON/Markdown), Scout MCP tools `scout_list_skills` / `scout_get_skill`, SDK `list_skills` / `get_skill`, and `scout skills [id]`.
- **Reports:** JSON, Markdown, self-contained HTML, and minimal pure-Python PDF with source appendix, identity candidates, relationships, confidence labels, methodology/limitations sections, and run/event log; only evidence-backed findings appear as confirmed claims.
- **Benchmark suites:** hermetic synthetic tasks across all three playbooks plus explicit policy-blocking/prompt-injection checks; **live-web suite** over configured tools with response caching, snapshot manifests/case bundles, and metrics for citation accuracy, false positives, completeness, identity P/R/F1, policy adherence, injection resistance, tool error rate, cached-call ratio, reproducibility, time, cost, and tool calls. See [`.agents/benchmark.md`](.agents/benchmark.md).
- **Local diagnostics:** structured JSONL log in `<data_dir>/logs/scout.jsonl` plus `/api/diagnostics` and per-case diagnostics (events, chain validity, model tokens/cost/latency, tool counts/durations, evidence stats, approval states).

### Interfaces
- **FastAPI local API** with OpenAPI, local token, role-based access control, and endpoints for cases (chat sessions), maps, entities/relationships (identity fields and evidence links), link-chart diagrams (`/diagram?format=json|markdown|mermaid|svg`), evidence, attachments, runs (`message` for follow-up chat turns), approvals, decisions, identity edges, dossiers (`?format=json|markdown` with identity fields/evidence), skills (`/api/skills`, `/api/skills/{id}?format=json|markdown`), reports, export/import, team, providers, benchmarks, diagnostics.
- **Full local web UI** (`/` served by `scout serve`):
  - harness-style chat sessions with **New chat**, follow-up messages, collapsible investigation steps, inline approval cards and a minimal composer with permissions, a dynamic **LLM provider/model selector** (populated live from each configured provider profile's `/models` endpoint, showing provider + model names/IDs such as `DeepSeek · DeepSeek-V4.1-Flash (deepseek-flash)`, and honored per run; assistant replies show the provider/model used), plus a single **arrow/square** action button while the agent works: empty input shows a square **Stop** button; typing text turns it back into an arrow that sends via **Steer** by default (injects a live analyst note into the active run) or **Queue** (auto-sends after the current run) chosen by right-clicking the arrow
  - per-session artifact tabs: **Dossier** (default), Research map (Board / Entity graph SVG / Timeline / Open questions / Evidence), **Link chart** (draggable/zoomable identity relationship graph with photo avatars, typed identity fields, status rings, search/type/status filters, evidence inspector, identity/relationship modals and SVG/Mermaid/JSON/Markdown/AI-brief export), Evidence drawer, Approvals & review, Runs & replay, Report, Benchmark, Team
  - AI-friendly artifact actions: copy Markdown dossier/report/link-chart briefs, download chart formats, and inspect stable IDs/evidence links
  - sessions search, local bundle import/export, attachment step rendering
  - identity-match candidates, runs pause/cancel/resume/steer/fork/merge, report downloads (JSON/Markdown/HTML/PDF), team & roles, system diagnostics, MCP manager, Connect AI provider manager
- **Python SDK** (`scout.sdk.ScoutClient`): sync client covering config, skills, team, providers, cases, maps, entities/relationships (including identity fields), link-chart diagram/dossier exports, evidence, attachments, runs (including `message`), approvals, decisions, reports, export/import, benchmarks, diagnostics.
- **CLI** (`scout`): `serve`, `benchmark`, `mcp-server`, `export-schemas`, `skills`, `attachment-upload`, `attachment-analyze`, plus client automation commands `status`, `cases`, `case-create`, `case-map`, `run`, `approve`, `case-report`, `diagnostics`, `team`, `team-add`.
- **Local team roles:** admin/analyst/viewer with hashed local tokens in `<data_dir>/team.json` (mode 0600); owner implicit via local API token; event/audit records include operator IDs.
- **Docker packaging:** `Dockerfile` and `docker-compose.yml` with non-root user and localhost-only port mapping.

## Quick start

Requires Python 3.12+ and `uv`.

```bash
uv sync --dev
uv run scout serve --host 127.0.0.1 --port 8765
```

Open <http://127.0.0.1:8765>. The token is injected into the served local page; for direct API/SDK/CLI calls it is stored at `<data_dir>/api_token` (default data dir `~/.local/share/scout`, override with `SCOUT_DATA_DIR`).

With no external model configured, Scout falls back to the deterministic local planner when public-web tools are configured; use Connect AI to connect your own provider.

Other CLI examples:

```bash
uv run scout doctor
uv run scout connect --list
uv run scout connect --templates
uv run scout benchmark
uv run scout benchmark --suite live
uv run scout mcp-server
uv run scout status
uv run scout case-create --title "Example" --question "What public sources mention example.com?" \
  --selector "example.com" --scope "Public domain investigation" --authorization "Public sources only"
uv run scout cases
uv run scout run CASE_ID --mode restricted --playbook person_username --max-steps 8
uv run scout case-report CASE_ID --format pdf --output report.pdf
uv run scout export-case CASE_ID --output case.zip --redact
uv run scout backup scout-backup.zip
uv run scout restore scout-backup.zip
uv run scout verify
uv run scout prune --dry-run
uv run scout diagnostics CASE_ID
uv run scout skills
uv run scout skills domain-infrastructure --format markdown
uv run scout team-add "Viewer" --role viewer
```

MCP management from the web UI is available through the topbar **MCP** button (add/edit/test/remove servers, apply templates, sandbox/settings, import/export JSON, view health). Per-run provider profile and budget selection, identity suggestions, retention TTL, prune/backup/verify actions, and the live-web benchmark button are available in the case view/system modal.

Python SDK example:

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

## Configuration

| Env var | Purpose |
|---|---|
| `SCOUT_DATA_DIR` | Local data directory (default `~/.local/share/scout`). Cases live under `cases/<case_id>/`; logs under `logs/`. |
| `SCOUT_API_TOKEN` | Optional token override for the SDK/CLI clients. |
| `SCOUT_LLM_PROVIDER` | `openai` (default/OpenAI-compatible), `anthropic`, or `opencode`. Unset with no base URL/model uses the deterministic local fallback planner (or `web-local` when public-web tools are configured). |
| `SCOUT_LLM_BASE_URL` / `SCOUT_LLM_MODEL` / `SCOUT_LLM_API_KEY` | OpenAI-compatible provider configuration (e.g. `https://api.deepseek.com/v1`, `deepseek-chat`). Keys can also come from `DEEPSEEK_API_KEY`/`OPENAI_API_KEY`. |
| `SCOUT_ANTHROPIC_BASE_URL` / `SCOUT_ANTHROPIC_MAX_TOKENS` | Anthropic adapter overrides (uses `SCOUT_LLM_MODEL` / `SCOUT_LLM_API_KEY` or `ANTHROPIC_API_KEY`). |
| `OPENCODE_API_KEY` | OpenCode Console API key (`oc_sk_...`) used as env fallback by the **OpenCode Go** provider profile. |
| `SCOUT_OPENCODE_COMMAND` | Legacy OpenCode CLI bridge command (default `opencode run --model {model} --format json {prompt}`; `{prompt}`/`{model}` substituted as argv elements, else prompt passed on stdin). Prefer OpenCode Go API preset. |
| `SCOUT_LLM_TIMEOUT` | Provider request timeout seconds. |
| `SCOUT_LLM_INPUT_COST_PER_1M` / `SCOUT_LLM_OUTPUT_COST_PER_1M` | Optional rates for usage cost accounting. |
| `SCOUT_MCP_CONFIG` | Optional JSON file listing MCP server configs. Defaults to the built-in local MCP server configuration; add public-web/DNS/OSINT servers via the MCP manager or `scout connect`. |
| `SHODAN_API_KEY` / `VIRUSTOTAL_API_KEY` / `IP2LOCATION_API_KEY` / `HIBP_API_KEY` / `ABUSEIPDB_API_KEY` / `CENSYS_API_ID` / `CENSYS_SECRET` | Optional bring-your-own API keys for the built-in `osint-tools` MCP template (`shodan_host_lookup`, `shodan_search`, `virustotal_lookup`, `ip2location_lookup`, `breach_lookup`, `abuseipdb_lookup`, `censys_lookup`). Passed only through `${ENV_VAR}` config references; passive tool discovery works without them and keyed tools return clear errors on call if unset. |
| `IPINFO_TOKEN` / `GITHUB_TOKEN` | Optional tokens for the `osint-tools` template's `ipinfo_lookup` and `github_lookup` (both work without a token; tokens raise rate limits and are sent as Bearer headers). |
| `SCOUT_OSINT_ALLOW_ACTIVE` | Set to `1`/`true`/`yes`/`on` (or add `--allow-active` to the `osint` server args) to expose the active CLI enumeration tools (`holehe_check`, `sherlock_search`, `sublist3r_search`, `phoneinfoga_search`); off by default so `tools/list` is passive-only. |
| `SCOUT_HOLEHE_BIN` / `SCOUT_SHERLOCK_BIN` / `SCOUT_SUBLIST3R_BIN` / `SCOUT_PHONEINFOGA_BIN` | Optional executable path overrides for the `holehe_check` / `sherlock_search` / `sublist3r_search` / `phoneinfoga_search` CLI wrappers (defaults: `holehe`; `sherlock` then `sherlock-project`; `sublist3r`; `phoneinfoga` on `PATH`, with the current interpreter's `bin/` checked first). |
| `SCOUT_REDACTION_PRESETS` | Comma-separated redaction presets (`secret` default, `pii_email`, `pii_phone`, `credit_card`). |
| `SCOUT_REDACTION_PATTERNS` | Optional JSON list `[{"name": "...", "pattern": "regex"}]` merged with preset rules. |
| `SCOUT_RETENTION_POLICY` / `SCOUT_RETENTION_DAYS` | Retention label recorded on evidence / default TTL days for new evidence (also per-case `retention_ttl_days`). |
| `SCOUT_PLANNER_MAX_REPAIR` | Automatic invalid-JSON planner repair attempts (default `2`). |
| `SCOUT_CLAIM_VERIFICATION` | Set to `0` to disable the deterministic semantic claim-evidence verifier (default on). |
| `SCOUT_TRUSTED_URL_DOMAINS` | Comma-separated trusted domains for URL risk assessment (default `wikipedia.org,wikidata.org,github.com,githubusercontent.com`). |
| `SCOUT_BANK_ALLOWLIST_PATH` | Optional local JSON bank-domain allowlist for `bank_domain_check` (default `<data_dir>/bank_allowlist.json`). |
| `SCOUT_ATTACHMENT_MAX_BYTES` | Maximum attachment upload size (default `10000000`). |
| `SCOUT_ATTACHMENT_SANDBOX_IMAGE` | Docker image used for explicit attachment sandbox commands (default `python:3.12-slim`). |
| `SCOUT_LLM_MAX_RETRIES` / `SCOUT_LLM_RETRY_BACKOFF` | Provider transient-error retries/backoff (default `2` / `0.1s`). |
| `SCOUT_IDENTITY_MATCHER` | `heuristic` (default) or `embedding` with `SCOUT_EMBEDDING_BASE_URL` / `SCOUT_EMBEDDING_MODEL` / optional `SCOUT_EMBEDDING_API_KEY`. |
| `SCOUT_RUN_REAL_PROVIDER_SMOKE` | Set to `1` to run the opt-in real-provider pytest smoke test. |

See [`.agents/deployment.md`](.agents/deployment.md) for Docker, providers, MCP server config, and team/OPSEC setup.

## Project layout

```text
src/scout/
  domain/       # Pydantic contracts: research map, evidence, events, tools, policy, case
  store/        # SQLite event/case store, content-addressed blobs, export/import, run/approval models
  policy/       # deterministic policy engine
  providers/    # provider adapters (OpenAI-compatible, Anthropic, command/OpenCode, web-local, Scripted) + profiles
  tools/        # MCP stdio gateway + tool registry/manifests + output validation
  mcp_fixture/  # internal synthetic fixture MCP server for hermetic tests/benchmarks
  web_tools/    # public web search/fetch/Wikipedia/Wikidata/GitHub tools + SSRF-safe fetcher
  web_mcp/      # public web tools MCP server
  dns_tools/    # passive DoH DNS, SPF/DKIM/DMARC, RDAP WHOIS, bank-domain allowlist
  dns_mcp/      # passive DNS/email-auth/WHOIS MCP server
  osint_tools/  # local dorks, optional Holehe/Sherlock/Sublist3r/PhoneInfoga CLI wrappers, WHOIS delegation, passive Shodan/VirusTotal/IP2Location/ipinfo/paste/GitHub/HIBP/AbuseIPDB/Censys APIs
  osint_mcp/    # passive-by-default OSINT ecosystem MCP server (--allow-active gating, active CLI checks + passive API lookups)
  security/     # URL risk assessment helpers
  attachment_sandbox.py  # attachment static analysis + Docker/bubblewrap sandbox runner
  mcp_server/   # Scout-as-MCP-server for other MCP clients
  runtime/      # playbooks, prompts, planner loop, verifier, reporter, PDF, redaction, service layer
  api/          # FastAPI local API, RBAC auth, request models
  web/static/   # self-contained HTML/CSS/JS web UI
  benchmarks/   # starter benchmark runner and metrics
  observability.py  # local JSONL diagnostics
  team.py       # local team profiles/roles/hashed tokens
  sdk.py        # Python client SDK
  cli.py        # `scout` CLI
  knowledge/    # built-in OSINT skills pack (MIT-attributed distillation)
tests/          # domain, store, policy, providers, MCP, runtime, branch/team, API, SDK tests
```

## Development checks

```bash
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests
node --check src/scout/web/static/app.js
```

Current checks: full test suite passing with 1 skipped opt-in real-provider smoke test (`SCOUT_RUN_REAL_PROVIDER_SMOKE=1`); ruff, ruff format, mypy, and JS syntax clean.

## Core principles

- **Local-first:** no hosted backend, accounts, telemetry, or server-side storage. Case data and evidence stay on the user's machine.
- **Bring-your-own keys:** users configure their own LLM provider and tool credentials.
- **Evidence over assertions:** a `Finding` must link to `Evidence`; unsupported claims are `Hypothesis` or `Lead`.
- **Policy before power:** passive-by-default tools; active/noisy/expensive actions require explicit enablement or approval.
- **Replayable and auditable:** append-only hash-chained event log, content-addressed evidence snapshots, inspectable runs, isolated branches.
- **Model-agnostic and MCP-first.**
- **No anonymity promise:** tool providers still see queries; Scout is an investigation harness, not an anonymity system.
