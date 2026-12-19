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
- [`AGENTS.md`](AGENTS.md) — workspace and agent-box context

## Real web agent + Dossier workspace

Out of the box the running instance is configured with the **public web sources** MCP template (`web`: `web_search`, `fetch_public_page`, `wikipedia_search`, `wikipedia_summary`, `wikidata_search`, `wikidata_entity`, `github_user_search`, `github_user_profile`). With no external LLM key, Scout uses the deterministic **`web-local` planner**: it runs real internet searches/fetches against Wikipedia, Wikidata, DuckDuckGo HTML and GitHub public APIs (plus optional Tavily/Brave/Serper keys), retains every raw response as evidence, and records an evidence-backed summary finding (or gap) without inventing details.

The default web UI view is **Dossier**: a person/subject dossier with target identity, accounts/profiles/web hits (clickable public URLs), linked entities, queries/search trail, findings with citations, retained source cards, timeline, gaps and identity candidates. **Research map** keeps Board / Entity graph / Timeline / Open questions / Evidence table navigation. `fetch_public_page` enforces SSRF protection (http/https only, blocks private/loopback/link-local/reserved IPs including redirect targets), timeouts, size caps and text/link extraction. Optional real LLM providers can plan over the same web tools via provider profiles.

### Core harness and storage
- **Pydantic domain contracts** for the research map (`Question`, `Hypothesis`, `Lead`, `Entity`, `Evidence`, `Finding`, `Contradiction`, `Gap`, `Report`), edges, evidence provenance, tool manifests, policy decisions, events, cases, and runs; JSON Schema export.
- **Per-case SQLite store** with hash-chained append-only event log, projections, run/approval/evidence tables, replay/diff, portable zip case bundles, and content-addressed evidence blobs (`blobs/sha256/...`).
- **Local-only architecture:** no hosted accounts, telemetry, or server-side user storage; server binds loopback by default and uses a per-install local token.
- **OPSEC controls:** passive-by-default tool policy, per-case scope/authorization fields, configurable redaction presets (`secret`, `pii_email`, `pii_phone`, `credit_card`) + `SCOUT_REDACTION_PATTERNS`, retention TTL metadata + `scout prune` audit tombstones, export redaction (`?redact=true` / `--redact`), local backup/restore/verify, secrets as `${ENV_VAR}` references only, prompt-injection isolation (retrieved content is evidence, not instructions).

### Runtime and policy
- **Planner → Executor → Verifier → Reporter** loop with internal case tools separated from external MCP tools, unsupported-finding rejection, hypotheses/gaps/contradictions, analyst review decisions, checkpoint/resume, and configurable run budgets (`max_tool_calls`, `max_tokens`, `max_cost_usd`, `max_seconds`, `max_steps`) selectable per run in the UI/API. Malformed or schema-invalid planner JSON is automatically repaired/retried and audited; transient provider errors retry with backoff. Findings pass both provenance checks and a deterministic **semantic claim-evidence verifier** (protected identifiers/numbers must appear in evidence, content-term overlap threshold, explanations); disable with `SCOUT_CLAIM_VERIFICATION=0` if needed.
- **Policy engine:** restricted (default) and unrestricted modes, per-tool `allow`/`ask`/`deny` rules, passive/active/noise classification, approval interrupts, budget/rate metadata, and MCP server env scrubbing.
- **Run lifecycle:** pause, cancel, resume, steering notes, context-compaction summaries, event cursor pagination, replay, and run diff.
- **Parallel run branches:** fork a run into an isolated branch snapshot, run it independently, inspect branch map/report, and merge new/updated nodes and edges back into the main map.
- **Identity workflow:** entity nodes, candidate `same_as` edges, analyst confirm/reject decisions, identity candidates in reports, plus candidate **suggestions** with transparent score/confidence/reasons from the built-in heuristic matcher or optional OpenAI-compatible embeddings adapter (`SCOUT_IDENTITY_MATCHER=embedding`); side-by-side entity review in the web UI.
- **MCP gateway:** stdio JSON-RPC client with tool registry/manifests, output JSON Schema validation (`jsonschema`), timeouts, output caps, per-tool rate-limit enforcement, failure circuit breakers, env scrubbing, optional `bubblewrap`/Docker sandbox launch modes, response-caching wrapper, and a built-in synthetic fixture server covering person/username, company/registry, and domain/infrastructure playbooks. Configurable through the topbar **MCP** manager UI, API, `scout connect`, or `<data_dir>/mcp_servers.json`; example templates are included without bundling proprietary data.
- **MCP preflight:** `scout doctor` validates data dir, SQLite, provider, redaction, MCP servers/sandbox availability, cases integrity; `scout connect --list/--test/--file/--templates` manages MCP configs.
- **Scout MCP server:** expose Scout itself to other MCP clients (`scout mcp-server` / `python -m scout.mcp_server.server`).
- **LLM providers:** capability-aware adapter interface with:
  - OpenAI-compatible adapter (DeepSeek API, OpenRouter, Ollama, vLLM, etc. via env), including JSON Schema structured outputs with automatic fallback
  - Native Anthropic Messages API adapter with forced tool calling (`emit_planner_action`) for structured planner actions
  - OpenCode / generic command provider bridge (configurable argv, `{prompt}` placeholder or stdin)
  - Deterministic `DemoProvider`/`web-local` fallback for offline/no-key runs and `ScriptedProvider` for tests
  - **Connect Your AI** UI + `/api/providers` + SDK: add/edit/test/delete provider profiles (OpenAI-compatible, Anthropic, OpenCode, presets for DeepSeek/Ollama), write-only API keys stored locally in `provider_secrets.json` (0600) never returned by API/logs, env-var references, choose and persist default provider profile.

### Playbooks, reports, evaluation, diagnostics
- **Declarative versioned playbooks:** `person_username`, `company_registry`, `domain_infrastructure`.
- **Reports:** JSON, Markdown, self-contained HTML, and minimal pure-Python PDF with source appendix, identity candidates, and run/event log; only evidence-backed findings appear as confirmed claims.
- **Benchmark suites:** hermetic synthetic tasks across all three playbooks plus explicit policy-blocking/prompt-injection checks; **live-web suite** over configured tools with response caching, snapshot manifests/case bundles, and metrics for citation accuracy, false positives, completeness, identity P/R/F1, policy adherence, injection resistance, tool error rate, cached-call ratio, reproducibility, time, cost, and tool calls. See [`.agents/benchmark.md`](.agents/benchmark.md).
- **Local diagnostics:** structured JSONL log in `<data_dir>/logs/scout.jsonl` plus `/api/diagnostics` and per-case diagnostics (events, chain validity, model tokens/cost/latency, tool counts/durations, evidence stats, approval states).

### Interfaces
- **FastAPI local API** with OpenAPI, local token, role-based access control, and endpoints for cases, maps, evidence, runs, approvals, decisions, identity edges, reports, export/import, team, benchmarks, diagnostics.
- **Full local web UI** (`/` served by `scout serve`):
  - case creation, local bundle import/export
  - research-map views: Board, Entity graph (SVG), Timeline, Open questions, Evidence table
  - evidence drawer with provenance metadata/raw snapshot
  - approvals & review queue, identity-match candidates
  - runs & replay, pause/cancel/resume, steering, fork/merge branches
  - report viewer/downloads (JSON/Markdown/HTML/PDF)
  - benchmark results tab
  - team & roles tab (create local members, show token once, update/remove roles)
  - system & diagnostics modal
- **Python SDK** (`scout.sdk.ScoutClient`): sync client covering config, team, cases, maps, evidence, runs, approvals, decisions, reports, export/import, benchmarks, diagnostics.
- **CLI** (`scout`): `serve`, `demo`, `benchmark`, `mcp-server`, `export-schemas`, plus client automation commands `status`, `cases`, `case-create`, `case-map`, `run`, `approve`, `case-report`, `diagnostics`, `team`, `team-add`.
- **Local team roles:** admin/analyst/viewer with hashed local tokens in `<data_dir>/team.json` (mode 0600); owner implicit via local API token; event/audit records include operator IDs.
- **Docker packaging:** `Dockerfile` and `docker-compose.yml` with non-root user and localhost-only port mapping.

## Quick start

Requires Python 3.12+ and `uv`.

```bash
uv sync --dev
uv run scout serve --host 127.0.0.1 --port 8765
```

Open <http://127.0.0.1:8765>. The token is injected into the served local page; for direct API/SDK/CLI calls it is stored at `<data_dir>/api_token` (default data dir `~/.local/share/scout`, override with `SCOUT_DATA_DIR`).

Without provider env vars Scout uses the offline `DemoProvider` + fixture MCP server, so the whole app works offline for demos/tests.

Other CLI examples:

```bash
uv run scout doctor
uv run scout connect --list
uv run scout connect --templates
uv run scout demo
uv run scout benchmark
uv run scout benchmark --suite live
uv run scout mcp-server
uv run scout status
uv run scout case-create --title "Demo" --question "Which profiles belong to @demo?" \
  --selector "@demo" --scope "Synthetic fixture only" --authorization "Fixture data"
uv run scout cases
uv run scout run CASE_ID --mode restricted --playbook person_username --max-steps 8
uv run scout case-report CASE_ID --format pdf --output report.pdf
uv run scout export-case CASE_ID --output case.zip --redact
uv run scout backup scout-backup.zip
uv run scout restore scout-backup.zip
uv run scout verify
uv run scout prune --dry-run
uv run scout diagnostics CASE_ID
uv run scout team-add "Viewer" --role viewer
```

MCP management from the web UI is available through the topbar **MCP** button (add/edit/test/remove servers, apply templates, sandbox/settings, import/export JSON, view health). Per-run provider profile and budget selection, identity suggestions, retention TTL, prune/backup/verify actions, and the live-web benchmark button are available in the case view/system modal.

Python SDK example:

```python
from scout.sdk import ScoutClient

with ScoutClient() as client:
    case = client.create_case(
        title="SDK case",
        question="Which profiles belong to @demo?",
        selector="@demo",
        scope="Synthetic fixture only",
        authorization="Synthetic fixture data",
    )
    run = client.start_run(case["id"], mode="restricted", wait=True)
    finding = next(n for n in client.get_map(case["id"])["nodes"] if n["kind"] == "finding")
    client.decide_finding(case["id"], finding["id"], decision="confirm", note="verified")
    pdf = client.export_report(case["id"], "pdf")
```

## Configuration

| Env var | Purpose |
|---|---|
| `SCOUT_DATA_DIR` | Local data directory (default `~/.local/share/scout`). Cases live under `cases/<case_id>/`; logs under `logs/`. |
| `SCOUT_API_TOKEN` | Optional token override for the SDK/CLI clients. |
| `SCOUT_LLM_PROVIDER` | `openai` (default/OpenAI-compatible), `anthropic`, or `opencode`. Unset with no base URL/model falls back to `DemoProvider`. |
| `SCOUT_LLM_BASE_URL` / `SCOUT_LLM_MODEL` / `SCOUT_LLM_API_KEY` | OpenAI-compatible provider configuration (e.g. `https://api.deepseek.com/v1`, `deepseek-chat`). Keys can also come from `DEEPSEEK_API_KEY`/`OPENAI_API_KEY`. |
| `SCOUT_ANTHROPIC_BASE_URL` / `SCOUT_ANTHROPIC_MAX_TOKENS` | Anthropic adapter overrides (uses `SCOUT_LLM_MODEL` / `SCOUT_LLM_API_KEY` or `ANTHROPIC_API_KEY`). |
| `SCOUT_OPENCODE_COMMAND` | Command argv for OpenCode bridge (default `opencode run {prompt}`; `{prompt}` substituted as an argv element, else prompt passed on stdin). |
| `SCOUT_LLM_TIMEOUT` | Provider request timeout seconds. |
| `SCOUT_LLM_INPUT_COST_PER_1M` / `SCOUT_LLM_OUTPUT_COST_PER_1M` | Optional rates for usage cost accounting. |
| `SCOUT_MCP_CONFIG` | Optional JSON file listing MCP server configs. Defaults to the built-in fixture MCP server. |
| `SCOUT_REDACTION_PRESETS` | Comma-separated redaction presets (`secret` default, `pii_email`, `pii_phone`, `credit_card`). |
| `SCOUT_REDACTION_PATTERNS` | Optional JSON list `[{"name": "...", "pattern": "regex"}]` merged with preset rules. |
| `SCOUT_RETENTION_POLICY` / `SCOUT_RETENTION_DAYS` | Retention label recorded on evidence / default TTL days for new evidence (also per-case `retention_ttl_days`). |
| `SCOUT_PLANNER_MAX_REPAIR` | Automatic invalid-JSON planner repair attempts (default `2`). |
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
  providers/    # provider adapters (OpenAI-compatible, Anthropic, command/OpenCode, Demo, Scripted) + factory
  tools/        # MCP stdio gateway + tool registry/manifests + output validation
  mcp_fixture/  # synthetic fixture MCP server (person/company/domain tools + active probe)
  mcp_server/   # Scout-as-MCP-server for other MCP clients
  runtime/      # playbooks, prompts, planner loop, verifier, reporter, PDF, redaction, service layer
  api/          # FastAPI local API, RBAC auth, request models
  web/static/   # self-contained HTML/CSS/JS web UI
  benchmarks/   # starter benchmark runner and metrics
  observability.py  # local JSONL diagnostics
  team.py       # local team profiles/roles/hashed tokens
  sdk.py        # Python client SDK
  cli.py        # `scout` CLI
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

Current checks: 158 passed, 1 skipped (opt-in real-provider smoke test, enabled with `SCOUT_RUN_REAL_PROVIDER_SMOKE=1`); ruff, ruff format, mypy, and JS syntax clean.

## Core principles

- **Local-first:** no hosted backend, accounts, telemetry, or server-side storage. Case data and evidence stay on the user's machine.
- **Bring-your-own keys:** users configure their own LLM provider and tool credentials.
- **Evidence over assertions:** a `Finding` must link to `Evidence`; unsupported claims are `Hypothesis` or `Lead`.
- **Policy before power:** passive-by-default tools; active/noisy/expensive actions require explicit enablement or approval.
- **Replayable and auditable:** append-only hash-chained event log, content-addressed evidence snapshots, inspectable runs, isolated branches.
- **Model-agnostic and MCP-first.**
- **No anonymity promise:** tool providers still see queries; Scout is an investigation harness, not an anonymity system.
