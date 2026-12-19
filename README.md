# Scout AI / ScoutOSINT

Open-source agentic harness for OSINT investigations: an investigation environment where AI agents plan, execute, verify, and document investigations across MCP tools, with every claim mapped to evidence and every action auditable.

> **Status:** MVP scaffold implemented locally. Working names are Scout AI and ScoutOSINT; final name not decided. Primary ICP: OSINT analysts running the harness themselves with their own LLM provider and tool keys.

## Documentation

- [`docs/gap-and-goals.md`](docs/gap-and-goals.md) — canonical product intent, gap, goals, principles, open decisions
- [`docs/mvp-plan.md`](docs/mvp-plan.md) — MVP scope, stack, architecture, milestones, acceptance criteria
- [`docs/harness-landscape.md`](docs/harness-landscape.md) — engineering research from other agent harnesses and adopted adjustments
- [`docs/research.md`](docs/research.md) — wider market/competitor scan
- [`AGENTS.md`](AGENTS.md) — workspace and agent-box context

## What works now

- **Local API + full web UI** (`scout serve`) with a session token injected into the local page; no accounts, telemetry, or server-side storage.
- **SQLite append-only case/event store** with hash chaining, projections, replay, and diff, plus a **content-addressed blob store** for raw evidence snapshots.
- **Domain contracts** for research-map nodes/edges, evidence provenance, tool manifests, policy decisions, and events, with Pydantic/JSON Schema validation and invariant enforcement.
- **MCP gateway** (stdio JSON-RPC client) with tool manifests/classification, output validation, and a built-in synthetic fixture server (`search_username`, `fetch_profile`, `active_probe`) for hermetic tests/demos.
- **Policy engine** with restricted/unrestricted modes, per-tool allow/ask/deny rules, budget checks, passive-by-default posture, and approval interrupts.
- **Planner → Executor → Verifier → Reporter loop** with internal case tools vs external MCP tools, unsupported-finding rejection, gaps/hypotheses, context budget tracking, run lifecycle controls, and analyst confirm/reject decisions.
- **Provider adapter interface** with an OpenAI-compatible adapter first (base URL/model/key from env) and a deterministic `DemoProvider` for offline demos/benchmarks.
- **Person/username playbook** loaded from a versioned declarative JSON definition.
- **Source-linked report exports** (JSON, Markdown, self-contained HTML) with source appendix and run log, plus case bundle export/import.
- **Starter benchmark** over synthetic person/username tasks with citation accuracy, false positives, completeness, reproducibility, cost, latency, and tool-call metrics.
- **Web UI** tabs for research map, evidence drawer, approval/review queue, runs & replay, report viewer/downloads, benchmark results, and system config.

## Quick start

Requires Python 3.12+ and `uv`.

```bash
uv sync --dev
uv run scout serve --host 127.0.0.1 --port 8765
```

Open <http://127.0.0.1:8765>. The UI reads the local API token from the served page; for direct API calls the token is stored at `<data_dir>/api_token` (default data dir `~/.local/share/scout`). The server binds to loopback only.

Other CLI commands:

```bash
uv run scout demo          # offline fixture investigation end-to-end
uv run scout benchmark     # run the starter benchmark and print JSON results
uv run scout export-schemas schemas
```

## Configuration

| Env var | Purpose |
|---|---|
| `SCOUT_DATA_DIR` | Local data directory (default `~/.local/share/scout`). Cases live under `cases/<case_id>/`. |
| `SCOUT_LLM_BASE_URL` | OpenAI-compatible base URL (e.g. `https://api.deepseek.com/v1`, `http://127.0.0.1:11434/v1`). |
| `SCOUT_LLM_MODEL` | Model name. If base URL/model are unset, Scout uses the deterministic `DemoProvider`. |
| `SCOUT_LLM_API_KEY` (or `DEEPSEEK_API_KEY` / `OPENAI_API_KEY`) | Provider key read from the environment only; never stored in prompts or case data. |
| `SCOUT_LLM_TIMEOUT` | Provider request timeout seconds (default `60`). |
| `SCOUT_LLM_INPUT_COST_PER_1M` / `SCOUT_LLM_OUTPUT_COST_PER_1M` | Optional cost rates for usage accounting. |
| `SCOUT_MCP_CONFIG` | Optional JSON file listing MCP server configs. Defaults to the built-in fixture MCP server. |

Example MCP config:

```json
[
  {
    "id": "fixture",
    "command": "python3",
    "args": ["-m", "scout.mcp_fixture.server"],
    "env": {},
    "tool_overrides": {
      "active_probe": {"tool_class": "active", "noise_level": "high"}
    }
  }
]
```

MCP server processes receive a scrubbed environment (only `PATH`, `HOME`, locale/temp vars, plus explicit config `env`). Treat configured servers as untrusted code and use Docker/bubblewrap where appropriate.

## Project layout

```text
src/scout/
  domain/       # Pydantic contracts: research map, evidence, events, tools, policy, case
  store/        # SQLite event/case store, content-addressed blobs, case export/import
  policy/       # deterministic policy engine
  providers/    # LLMProvider contract, OpenAI-compatible adapter, Demo/Scripted providers
  tools/        # MCP stdio gateway + tool registry/manifests
  mcp_fixture/  # synthetic fixture MCP server
  runtime/      # playbooks, prompts, planner loop, verifier, reporter, service layer
  api/          # FastAPI local API, auth token, request models
  web/static/   # self-contained HTML/CSS/JS web UI
  benchmarks/   # starter benchmark runner and metrics
  cli.py        # `scout` CLI
tests/          # domain, store, policy, providers, MCP, runtime, API tests
```

## Development checks

```bash
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests
```

Current checks: 46 tests passing; ruff, ruff format, and mypy clean.

## Core principles

- **Local-first:** no hosted backend, accounts, telemetry, or server-side storage. Case data and evidence stay on the user's machine.
- **Bring-your-own keys:** users configure their own LLM provider and tool credentials.
- **Evidence over assertions:** a `Finding` must link to `Evidence`; unsupported claims are `Hypothesis` or `Lead`.
- **Policy before power:** passive-by-default tools; active/noisy/expensive actions require explicit enablement or approval.
- **Replayable and auditable:** append-only hash-chained event log, content-addressed evidence snapshots, inspectable runs.
- **Model-agnostic and MCP-first.**
