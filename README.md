# Scout AI / ScoutOSINT

Open-source agentic harness for OSINT investigations: an investigation environment where AI agents plan, execute, verify, and document investigations across MCP tools, with every claim mapped to evidence and every action auditable.

> **Status:** Local-first product concept implemented as a working MVP+ scaffold (local API, full web UI, Python SDK, MCP server exposure, CLI, local team roles, parallel branches, playbooks, benchmark, diagnostics). Working names are Scout AI and ScoutOSINT; final product name and license remain OPEN.

## Documentation

- [`docs/gap-and-goals.md`](docs/gap-and-goals.md) — canonical product intent, gap, goals, principles, open decisions
- [`docs/mvp-plan.md`](docs/mvp-plan.md) — MVP scope, stack, architecture, milestones, acceptance criteria, and next MVP plan (v0.2/v0.3)
- [`docs/harness-landscape.md`](docs/harness-landscape.md) — engineering research from other agent harnesses and adopted adjustments
- [`docs/research.md`](docs/research.md) — wider market/competitor scan
- [`docs/deployment.md`](docs/deployment.md) — local/Docker deployment, providers, MCP config, team roles, OPSEC settings
- [`docs/completion-report.md`](docs/completion-report.md) — actual implementation audit against the product concept
- [`AGENTS.md`](AGENTS.md) — workspace and agent-box context

## What is implemented

### Core harness and storage
- **Pydantic domain contracts** for the research map (`Question`, `Hypothesis`, `Lead`, `Entity`, `Evidence`, `Finding`, `Contradiction`, `Gap`, `Report`), edges, evidence provenance, tool manifests, policy decisions, events, cases, and runs; JSON Schema export.
- **Per-case SQLite store** with hash-chained append-only event log, projections, run/approval/evidence tables, replay/diff, portable zip case bundles, and content-addressed evidence blobs (`blobs/sha256/...`).
- **Local-only architecture:** no hosted accounts, telemetry, or server-side user storage; server binds loopback by default and uses a per-install local token.
- **OPSEC controls:** passive-by-default tool policy, per-case scope/authorization fields, configurable redaction rules (default bearer/API-key rules + `SCOUT_REDACTION_PATTERNS`), retention labels on evidence, secrets from environment/config only, prompt-injection isolation (retrieved content is evidence, not instructions).

### Runtime and policy
- **Planner → Executor → Verifier → Reporter** loop with internal case tools separated from external MCP tools, unsupported-finding rejection, hypotheses/gaps, analyst review decisions, checkpoint/resume, and configurable run budgets (`max_tool_calls`, `max_tokens`, `max_cost_usd`, `max_seconds`, `max_steps`).
- **Policy engine:** restricted (default) and unrestricted modes, per-tool `allow`/`ask`/`deny` rules, passive/active/noise classification, approval interrupts, budget/rate metadata, and MCP server env scrubbing.
- **Run lifecycle:** pause, cancel, resume, steering notes, context-compaction summaries, event cursor pagination, replay, and run diff.
- **Parallel run branches:** fork a run into an isolated branch snapshot, run it independently, inspect branch map/report, and merge new/updated nodes and edges back into the main map.
- **Identity workflow:** entity nodes, candidate `same_as` edges, analyst confirm/reject decisions, and identity candidates in reports.
- **MCP gateway:** stdio JSON-RPC client with tool registry/manifests, output JSON Schema validation (`jsonschema`), timeouts, output caps, and a built-in synthetic fixture server covering person/username, company/registry, and domain/infrastructure playbooks.
- **Scout MCP server:** expose Scout itself to other MCP clients (`scout mcp-server` / `python -m scout.mcp_server.server`).
- **LLM providers:** capability-aware adapter interface with:
  - OpenAI-compatible adapter (DeepSeek API, OpenRouter, Ollama, vLLM, etc. via env)
  - Native Anthropic Messages API adapter
  - OpenCode / generic command provider bridge (configurable argv, `{prompt}` placeholder or stdin)
  - Deterministic `DemoProvider` for offline demos/tests/benchmarks and `ScriptedProvider` for tests.

### Playbooks, reports, evaluation, diagnostics
- **Declarative versioned playbooks:** `person_username`, `company_registry`, `domain_infrastructure`.
- **Reports:** JSON, Markdown, self-contained HTML, and minimal pure-Python PDF with source appendix, identity candidates, and run/event log; only evidence-backed findings appear as confirmed claims.
- **Starter benchmark:** synthetic tasks across all three playbooks with citation accuracy, false-positive rate, completeness, identity-resolution accuracy, reproducibility/traceability, mean time/cost, and tool-call metrics.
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
uv run scout demo
uv run scout benchmark
uv run scout mcp-server
uv run scout status
uv run scout case-create --title "Demo" --question "Which profiles belong to @demo?" \
  --selector "@demo" --scope "Synthetic fixture only" --authorization "Fixture data"
uv run scout cases
uv run scout run CASE_ID --mode restricted --playbook person_username --max-steps 8
uv run scout case-report CASE_ID --format pdf --output report.pdf
uv run scout diagnostics CASE_ID
uv run scout team-add "Viewer" --role viewer
```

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
| `SCOUT_REDACTION_PATTERNS` | Optional JSON list `[{"name": "...", "pattern": "regex"}]` merged with built-in secret redaction rules. |
| `SCOUT_RETENTION_POLICY` | Retention label recorded on each evidence item (default `local-case`). |

See [`docs/deployment.md`](docs/deployment.md) for Docker, providers, MCP server config, and team/OPSEC setup.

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

Current checks: 70 tests passing; ruff, ruff format, mypy, and JS syntax clean.

## Core principles

- **Local-first:** no hosted backend, accounts, telemetry, or server-side storage. Case data and evidence stay on the user's machine.
- **Bring-your-own keys:** users configure their own LLM provider and tool credentials.
- **Evidence over assertions:** a `Finding` must link to `Evidence`; unsupported claims are `Hypothesis` or `Lead`.
- **Policy before power:** passive-by-default tools; active/noisy/expensive actions require explicit enablement or approval.
- **Replayable and auditable:** append-only hash-chained event log, content-addressed evidence snapshots, inspectable runs, isolated branches.
- **Model-agnostic and MCP-first.**
- **No anonymity promise:** tool providers still see queries; Scout is an investigation harness, not an anonymity system.
