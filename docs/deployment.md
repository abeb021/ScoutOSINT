# Deployment, Configuration & Security Guide

This guide covers running Scout locally or in Docker, choosing an LLM provider, connecting MCP tools, exposing Scout as an MCP server, managing local team roles, and configuring OPSEC/retention controls.

> **Local-first guarantee:** Scout has no hosted backend, accounts, telemetry, or server-side storage. All case state, evidence blobs, event logs, team hashes, and diagnostics live under `SCOUT_DATA_DIR` (default `~/.local/share/scout`) on the user's machine.

---

## 1. Local run

```bash
uv sync --dev
uv run scout serve --host 127.0.0.1 --port 8765
```

- Web UI: <http://127.0.0.1:8765>
- Local token: `<data_dir>/api_token` (mode 0600); the UI receives the token from the served local page; API/CLI/SDK clients send `X-Scout-Token` or `Authorization: Bearer <token>`.
- The server binds to loopback by default. Do not expose it to untrusted networks; if you reverse-proxy it, protect the token and role boundaries yourself.
- Data layout per case: `<data_dir>/cases/<case_id>/case.sqlite` + `blobs/sha256/...`; diagnostics log at `<data_dir>/logs/scout.jsonl`; team file (if used) at `<data_dir>/team.json`; benchmark latest at `<data_dir>/benchmark_results.json`.

### Verification / demo commands

```bash
uv run scout demo
uv run scout benchmark
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests
node --check src/scout/web/static/app.js
```

---

## 2. Docker deployment

The repository includes a non-root `Dockerfile` and `docker-compose.yml`:

```bash
docker compose up --build
# open http://127.0.0.1:8765
# token: ./scout-data/api_token
```

- Compose maps `127.0.0.1:8765:8765` on the host and persists `/data` in `./scout-data`.
- The container runs as UID 10001 and stores data in `/data` (`SCOUT_DATA_DIR=/data`).
- To use a real LLM provider, set environment variables (e.g. `SCOUT_LLM_BASE_URL`, `SCOUT_LLM_MODEL`, `SCOUT_LLM_API_KEY`) in compose or your deployment environment. Do not bake keys into the image.
- If you configure external MCP servers inside a container, treat them as untrusted code; run them in separate containers/sandboxes and do not mount broad host paths or the Docker socket.

---

## 3. LLM providers

Scout selects a provider via `SCOUT_LLM_PROVIDER` (factory in `src/scout/providers/factory.py`):

| Provider | How to configure | Notes |
|---|---|---|
| `openai` (or unset) | `SCOUT_LLM_BASE_URL`, `SCOUT_LLM_MODEL`, `SCOUT_LLM_API_KEY` (or `DEEPSEEK_API_KEY`/`OPENAI_API_KEY`) | OpenAI-compatible chat completions; works with DeepSeek API, OpenRouter, Ollama, vLLM, etc. Includes retry without `response_format` if endpoint rejects it. |
| `anthropic` | `SCOUT_LLM_MODEL`, `SCOUT_LLM_API_KEY` or `ANTHROPIC_API_KEY`; optional `SCOUT_ANTHROPIC_BASE_URL`, `SCOUT_ANTHROPIC_MAX_TOKENS` | Native Anthropic Messages API adapter (`/v1/messages`, `anthropic-version` header). |
| `opencode` | `SCOUT_OPENCODE_COMMAND` (default `opencode run {prompt}`), `SCOUT_LLM_MODEL` | Generic command bridge; `{prompt}` is substituted as an argv element (no shell), otherwise prompt is passed on stdin. |
| demo (fallback) | none | Deterministic offline provider for demos/tests/benchmarks against the fixture MCP server. |

Common cost/timeout env vars: `SCOUT_LLM_TIMEOUT`, `SCOUT_LLM_INPUT_COST_PER_1M`, `SCOUT_LLM_OUTPUT_COST_PER_1M`.

**Provider safety:**
- Keys come from the environment only and are never written into case data, evidence, or event payloads.
- Raw provider turn logs stored in `model_turn` events pass through redaction; provider raw metadata (`raw_redacted`) excludes keys.
- Treat model output as untrusted until validated against Pydantic schemas/rules; retrieved content is evidence, never instructions.

---

## 4. MCP tools and exposing Scout as an MCP server

### Consuming external MCP servers

Configure stdio MCP servers in JSON and point `SCOUT_MCP_CONFIG` at it:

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

- Each server is launched as a subprocess with a scrubbed environment: only allowlisted vars (`PATH`, `HOME`, `LANG`, `LC_ALL`, `TMPDIR`, `VIRTUAL_ENV`) plus explicit `env` entries from config. Do not pass long-lived secrets unless required.
- Tool metadata (passive/active, noise, input/output schema, cost/rate/auth/retention metadata) is turned into a tool manifest; read-only MCP annotations map to passive/noise none unless overridden.
- Tool JSON outputs are validated against the tool's `outputSchema` when provided (`json-schema@2020-12`); invalid outputs fail the call rather than entering evidence silently.
- Tool calls are governed by the policy engine before execution: restricted mode allows passive low-noise tools by default and requires approval for active/noisy tools unless explicit `allow`/`ask`/`deny` rules are configured. Unrestricted mode is explicit opt-in and still honors explicit deny rules and budgets.

### Exposing Scout to other MCP clients

Run Scout as a stdio MCP server:

```bash
SCOUT_DATA_DIR=/path/to/data uv run scout mcp-server
```

Example client config (e.g. another MCP-capable agent):

```json
{
  "mcpServers": {
    "scout": {
      "command": "uv",
      "args": ["--directory", "/path/to/ScoutOSINT", "run", "scout", "mcp-server"],
      "env": {"SCOUT_DATA_DIR": "/path/to/data"}
    }
  }
}
```

Tools exposed include `scout_list_cases`, `scout_create_case`, `scout_get_case`, `scout_get_map`, `scout_list_evidence`, `scout_list_playbooks`, `scout_start_run`, `scout_get_run`, `scout_list_runs`, `scout_list_approvals`, `scout_resolve_approval`, `scout_get_report`, `scout_run_benchmark`. The server runs the runtime synchronously per call and uses the configured provider env vars.

---

## 5. Team collaboration and local roles

Scout supports local-only collaboration via `<data_dir>/team.json` (mode 0600) with hashed local API tokens:

- **owner** — implicit admin via the local API token.
- **admin** — manage team members, import case bundles, and all analyst actions.
- **analyst** — create cases, start/control runs, approve/deny actions, confirm/reject findings and identity edges, generate/export reports, run benchmarks.
- **viewer** — read-only access to cases, maps, evidence, runs, approvals, reports, diagnostics, team list.

Manage members via the web UI **Team** tab, CLI (`scout team`, `scout team-add "Name" --role viewer`), SDK (`add_team_member`/`update_team_member`/`remove_team_member`), or API:

```bash
curl -X POST http://127.0.0.1:8765/api/team/members \
  -H "X-Scout-Token: $(cat ~/.local/share/scout/api_token)" \
  -H "Content-Type: application/json" \
  -d '{"name":"Dana Analyst","role":"analyst"}'
```

The response includes the member token once; only its SHA-256 hash is stored. Approval and decision events include operator IDs, and mutating API requests are recorded in the local diagnostics log. Roles are enforced at the local API; this is not a hosted account system or SSO/enterprise IAM.

---

## 6. OPSEC, retention, and redaction

- **Scope and authorization:** every case requires question, selector, scope, and authorization fields stored in metadata and shown in reports.
- **Passive-by-default:** active/noisy tools require approval or explicit policy rules; tool manifests carry classification/noise metadata.
- **Prompt-injection isolation:** retrieved tool/web content is stored as evidence and supplied to the planner as data; fixture tests include an injection string to verify it does not become instructions.
- **Redaction:** built-in rules redact bearer tokens and `api_key`/`access_token`/`secret`/`password` assignments before evidence blob storage, observations, and model-turn event logging. Add custom rules with `SCOUT_REDACTION_PATTERNS='[{"name":"email","pattern":"[\\w.+-]+@[\\w.-]+"}]'`. Matched rule names are stored in `EvidenceRecord.redactions`.
- **Retention:** `SCOUT_RETENTION_POLICY` labels each evidence record (default `local-case`). Scout does not silently delete evidence; remove case directories under `<data_dir>/cases/` yourself when local policy allows, or export a bundle and remove the local case.
- **Secrets:** keys stay in environment/config; do not put private keys or long-lived credentials in case data or git. `team.json` stores only token hashes.
- **No anonymity:** tool providers see queries; Scout is an investigation harness, not an anonymity system.
- **Human accountability:** identity matches require analyst confirmation in restricted mode; only confirmed evidence-backed findings appear as confirmed claims in reports.
