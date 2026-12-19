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

Common cost/timeout/retry env vars: `SCOUT_LLM_TIMEOUT`, `SCOUT_LLM_INPUT_COST_PER_1M`, `SCOUT_LLM_OUTPUT_COST_PER_1M`, `SCOUT_LLM_MAX_RETRIES`, `SCOUT_LLM_RETRY_BACKOFF`. Malformed planner JSON is automatically repaired/retried (`SCOUT_PLANNER_MAX_REPAIR`, default 2).

**Connect Your AI (UI/API):** the topbar **Connect AI** button opens a provider manager to add/edit/test/delete OpenAI-compatible, Anthropic, OpenCode, DeepSeek, Ollama/local profiles, choose the default provider profile, and store API keys write-only in `<data_dir>/provider_secrets.json` (mode 0600; never returned by API or written to diagnostics). Environment-variable references (`api_key_env`) remain supported and are preferred for shared machines. Endpoints: `GET/POST /api/providers`, `PUT/DELETE /api/providers/{id}`, `POST /api/providers/{id}/default`, `POST /api/providers/test` (admin for mutations; keys are write-only). When no real provider is connected, the UI shows an amber fallback banner if Scout is using `web-local`/`demo` and the local planner runs with real MCP web tools.

Named provider profiles can also be defined manually in `<data_dir>/providers.json` (object shape `{"default_profile": "default", "profiles": [...]}` or legacy list; no raw secrets in this file) and selected per run in the UI/API/SDK:

```json
[
  {
    "id": "deepseek",
    "label": "DeepSeek chat",
    "kind": "openai",
    "base_url": "https://api.deepseek.com/v1",
    "model": "deepseek-chat",
    "api_key_env": "DEEPSEEK_API_KEY",
    "input_cost_per_million": 0.2,
    "output_cost_per_million": 0.8
  },
  {
    "id": "demo",
    "label": "Offline DemoProvider",
    "kind": "demo"
  }
]
```

Built-in profiles: `default` (environment-configured provider) and `demo` (offline fixture planner). Real-provider smoke test: `SCOUT_RUN_REAL_PROVIDER_SMOKE=1 uv run pytest tests/test_provider_smoke_opt_in.py`.

**Provider safety:**
- Keys come from the environment only and are never written into case data, evidence, or event payloads.
- Raw provider turn logs stored in `model_turn` events pass through redaction; provider raw metadata (`raw_redacted`) excludes keys.
- Treat model output as untrusted until validated against Pydantic schemas/rules; retrieved content is evidence, never instructions.

---

## 4. MCP tools and exposing Scout as an MCP server

### Consuming external MCP servers

Run `uv run scout doctor` for a full preflight check, or manage servers from the web UI **MCP** button (add/edit/test/remove, templates, sandbox settings, health, import/export JSON). CLI `scout connect --list/--test/--file/--templates` manages `<data_dir>/mcp_servers.json`; alternatively point `SCOUT_MCP_CONFIG` at a JSON file.

**Public web sources template (`web-public-sources`):** template id `web` runs the built-in stdio server `python -m scout.web_mcp.server` exposing `web_search`, `fetch_public_page`, `wikipedia_search`, `wikipedia_summary`, `wikidata_search`, `wikidata_entity`, `github_user_search`, `github_user_profile`. Default search providers are DuckDuckGo HTML + Wikipedia + Wikidata (+ optional `TAVILY_API_KEY`, `BRAVE_SEARCH_API_KEY`, `SERPER_API_KEY`); `SCOUT_WEB_SEARCH_PROVIDERS` overrides provider order. `fetch_public_page` enforces http/https only, SSRF/IP validation (no localhost/private/link-local/reserved addresses or redirects to them), redirect/size/time limits, and extracts title/description/text/links. With no real LLM key configured, Scout automatically uses the deterministic `web-local` planner (`WebLocalProvider`) when the `web` server is configured: it runs real search/fetch/GitHub/Wikipedia/Wikidata calls, retains evidence, and records an evidence-backed summary finding (or a gap if no usable results).

```json
[
  {
    "id": "fixture",
    "command": "python3",
    "args": ["-m", "scout.mcp_fixture.server"],
    "env": {"API_TOKEN": "${MY_API_TOKEN}"},
    "timeout_seconds": 20,
    "sandbox": "direct",
    "allow_network": true,
    "sandbox_image": "python:3.12-slim",
    "memory_limit_mb": 256,
    "cpu_limit": 0.5,
    "pids_limit": 64,
    "max_failures": 3,
    "cooldown_seconds": 30,
    "tool_overrides": {
      "active_probe": {
        "tool_class": "active",
        "noise_level": "high",
        "rate_limit": {"max_calls": 5, "per_seconds": 60}
      }
    }
  }
]
```

- Secrets are `${ENV_VAR}` references resolved at process launch (UI/API reject literal env values); placeholders are also supported in command/args and `${VAR:-default}` defaults.
- Each server is launched as a subprocess with a scrubbed environment: only allowlisted vars (`PATH`, `HOME`, `LANG`, `LC_ALL`, `TMPDIR`, `VIRTUAL_ENV`) plus explicit resolved `env` entries from config.
- Sandbox modes: `direct`, `bubblewrap` (`bwrap`, read-only root, isolated PID/UTS, optional `--unshare-net` when `allow_network: false`), or `docker` (`--rm -i --read-only --cap-drop ALL --security-opt no-new-privileges`, network `bridge`/`none`, optional memory/cpu/pids limits, `-e` env references passed without logging values). `scout doctor` reports missing sandbox binaries.
- Tool metadata (passive/active, noise, input/output schema, cost/rate/auth/retention metadata) is turned into a tool manifest; read-only MCP annotations map to passive/noise none unless overridden.
- Tool JSON outputs are validated against the tool's `outputSchema` when provided (`json-schema@2020-12`); invalid outputs fail the call rather than entering evidence silently.
- Per-tool rate limits are enforced as `rate_limited` denials in the runtime in addition to run budgets. Repeated tool failures open a circuit breaker after `max_failures` for `cooldown_seconds` and report via health snapshot/UI; failures/successes are tracked locally.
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
- **Retention:** `SCOUT_RETENTION_POLICY` labels each evidence record (default `local-case`); `SCOUT_RETENTION_DAYS` or per-case `retention_ttl_days` sets `expires_at` on new evidence. `scout prune --dry-run` previews expired items; `scout prune --yes` (or UI System → Prune expired) deletes expired evidence rows/blob files only when no other evidence references the blob and appends `evidence_pruned` audit tombstones. Findings referencing removed evidence are excluded from confirmed claims and listed under excluded findings in reports. Scout never silently deletes unexpired evidence.
- **Backup/restore/verify:** `scout backup FILE.zip` archives cases and safe config (excludes `api_token` and logs); `scout restore FILE.zip [--overwrite]` safely restores with path traversal guards; `scout verify` (or UI System → Verify integrity / `GET /api/verify`) verifies event chains and blob integrity for every case. API: `GET /api/backup` (admin), `POST /api/restore` (admin), `GET /api/verify`.
- **Redaction presets:** `SCOUT_REDACTION_PRESETS` accepts `secret` (default: bearer/API-key patterns), `pii_email`, `pii_phone`, `credit_card`; custom regex rules via `SCOUT_REDACTION_PATTERNS`. Export redaction: `scout export-case CASE --redact` / `GET /api/cases/{id}/export?redact=true` omits raw blobs with `REDACTION_NOTICE.txt` while preserving metadata/hashes/event audit.
- **Identity resolution:** `SCOUT_IDENTITY_MATCHER=heuristic` (default deterministic scoring with explanations) or `embedding` (`SCOUT_EMBEDDING_BASE_URL`, `SCOUT_EMBEDDING_MODEL`, `SCOUT_EMBEDDING_API_KEY`) using an OpenAI-compatible embeddings endpoint; candidates are scored with confidence bands/reasons, proposed as `same_as` candidate edges, and require analyst confirm/reject. Custom matcher factories can be registered via `scout.identity.register_identity_matcher`.
- **Live benchmark:** `scout benchmark --suite live` / `POST /api/benchmarks/live/run` runs configured tasks over configured MCP tools/provider with response caching under `<data_dir>/benchmarks/live_cache`; each task writes a snapshot manifest and case bundle; results report live/cached data modes, policy adherence, injection resistance, tool error rate, identity P/R/F1. See [`benchmark.md`](./benchmark.md).
- **Secrets:** keys stay in environment/config; do not put private keys or long-lived credentials in case data or git. `team.json` stores only token hashes; MCP env references only show `${VAR}` placeholders.
- **No anonymity:** tool providers see queries; Scout is an investigation harness, not an anonymity system.
- **Human accountability:** identity matches require analyst confirmation in restricted mode; only confirmed evidence-backed findings appear as confirmed claims in reports. Every proposed finding must pass provenance checks (evidence exists/blob valid/tool call recorded) and the deterministic semantic claim-evidence verifier (identifiers/numbers/grounding terms must appear in evidence; verbose rejection reasons appear in recorded gaps). Set `SCOUT_CLAIM_VERIFICATION=0` to disable semantic checks if experimenting with alternate claims.
