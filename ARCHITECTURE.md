# Architecture

ScoutOSINT is a local-first, MCP-native OSINT harness. The analyst brings the AI
(model/provider) and Scout supplies the engineering harness: registered tools,
schema/policy checks, approvals, retained evidence, an evidence-linked research
map, an identity graph, dossiers/reports, replay, and evaluation. It runs on the
analyst's machine as one FastAPI process (plus configured MCP server
subprocesses) and has no hosted backend, accounts, or telemetry.

Core invariants:

1. The planner can only invoke tools exposed by configured MCP server manifests.
2. Tool arguments are schema-validated and policy/risk-checked; restricted mode
   asks for approval on active/noisy tools, risky URLs, and budget/rate-limit
   violations.
3. Retrieved content is untrusted evidence, never instructions. Findings must
   cite retained evidence IDs, and a deterministic verifier checks grounding.
4. State is local, event-sourced, hash-chained, and exportable/replayable.
5. Provider keys and local tokens stay local and are redacted from API
   responses, logs, and evidence where configured.

## Component map

| Path | Responsibility |
| --- | --- |
| `src/scout/domain/` | Strict Pydantic contracts: `case`, `events`, `evidence`, `research_map` (nodes/edges/identity entities), `tools` (manifests/classes/noise/rate limits), `policy` (autonomy/rules/decisions), `attachment`, `export`. |
| `src/scout/store/` | `StoreManager` + per-case `CaseStore` (SQLite WAL), append-only hash-chained events, projections/research maps, branches/forks, runs/approvals, content-addressed `BlobStore` (`blobs/sha256/<prefix>/<hash>`), export/import bundles. |
| `src/scout/runtime/` | `ScoutService` orchestration, `RunEngine` planner→executor→verifier→reporter loop, playbooks, prompts/schema validation, claim verifier, dossiers, reports (JSON/Markdown/HTML/PDF), link-chart/diagram exports, redaction, retention/prune, backup/verify. |
| `src/scout/policy/` | Deterministic `PolicyEngine` evaluating tool manifests against autonomy mode, explicit allow/ask/deny rules, budgets, rate limits, and URL risk reasons. |
| `src/scout/tools/` | Stdio JSON-RPC MCP `MCPGateway`, server configs and env placeholders, sandbox launch (`direct`/`bubblewrap`/`docker`), output schema validation/caps, circuit breakers/rate limits, `CachingMCPGateway` for reproducible live benchmarks. |
| `src/scout/providers/` | `LLMProvider` adapters: OpenAI-compatible (DeepSeek/OpenRouter/Ollama/vLLM/etc.), Anthropic Messages, OpenCode API/legacy command, deterministic `web-local`/`DemoProvider`/`ScriptedProvider` test aids, provider profiles and write-only secret storage. |
| `src/scout/mcp_config.py` | Local MCP server config store (`<data_dir>/mcp_servers.json`), templates, validation/testing, placeholder-only secret references. |
| `src/scout/web_tools/` + `web_mcp/` | Public web `web_search` and SSRF-safe `web_fetch`, Wikipedia/Wikidata/GitHub, crt.sh, Wayback, Shodan InternetDB, RDAP IP tools and their stdio MCP server. |
| `src/scout/dns_tools/` + `dns_mcp/` | Passive DoH DNS, SPF/DKIM/DMARC, RDAP WHOIS, domain age/security profile, optional local bank-domain allowlist, and their stdio MCP server. |
| `src/scout/osint_tools/` + `osint_mcp/` | Passive-by-default OSINT ecosystem tools (RDAP, Shodan, VirusTotal, IP2Location, ipinfo, paste, GitHub, HIBP, AbuseIPDB, Censys, dorks) plus gated active CLI wrappers (Holehe, Sherlock, Sublist3r, PhoneInfoga) and their stdio MCP server. |
| `src/scout/mcp_fixture/` | Deterministic synthetic fixture MCP server used by hermetic tests, benchmarks, and offline demos. |
| `src/scout/mcp_server/` | Scout-as-MCP-server exposing cases, maps, runs, approvals, dossiers, diagrams, skills, entities/relationships, and benchmark runs to external MCP clients over stdio. |
| `src/scout/security/` | URL risk assessment (shorteners, raw IPs, punycode, userinfo, suspicious TLDs, dangerous extensions, non-standard ports, internal hosts). |
| `src/scout/attachment_sandbox.py` | Safe attachment filename/type checks, static risk analysis (magic/type mismatch, double extensions, macro/script/executable/PDF flags, archive entries, extracted indicators), and isolated Docker/bubblewrap command execution. |
| `src/scout/identity.py` | Heuristic (and optional embedding) identity candidate matcher with scores/reasons/confidence. |
| `src/scout/benchmarks/` | Hermetic `runner.py`, live-web-style `live.py`, provenance-tagged task loading `tasks.py`. |
| `src/scout/media.py`, `search.py`, `streaming.py`, `branch_ops.py`, `pagination.py` | Authenticated SSRF-safe raster media proxy/cache; cross-case/case-scoped search; SSE event streaming; branch diff/merge conflict operations; opaque cursor pagination helpers. |
| `src/scout/runtime/watchlists.py` + `store/watchlist_store.py` | Local watchlist records, deterministic change detection/history, and opt-in scheduler runner. |
| `src/scout/api/` | FastAPI app, auth/RBAC dependencies, security middleware (Host allowlist/CSP/body caps), request models, static UI serving + SPA deep-link fallback, health/search/media/case/run/evidence/dossier/diagram/attachment/provider/MCP/team/benchmark/watchlist endpoints, mutation audit middleware. |
| `src/scout/web/static/` | Self-contained HTML/CSS/JS UI (no build step): routed chat workspace + watchlists view, dark/light themes, SSE live updates, global search, artifacts tabs (Dossier, Map, Link chart, Evidence, Approvals, Runs, Report, Benchmark, Team), identity edit/merge/media, modals, providers/MCP managers. |
| `src/scout/knowledge/` | Built-in MIT-attributed OSINT methodology skills pack (`skills.json`). |
| `src/scout/team.py` | Local member roles (`admin`/`analyst`/`viewer`) with hashed tokens in `<data_dir>/team.json` (mode 0600); owner implicit via local API token. |
| `src/scout/sdk.py`, `cli.py`, `doctor.py`, `observability.py`, `backup.py` | Local Python client SDK, `scout` CLI (serve/benchmark/mcp-server/connect/cases/runs/exports/team/diagnostics/backup/prune), preflight doctor, JSONL diagnostics, backup/restore/verify. |

## Runtime topology

```text
 Browser UI (static HTML/CSS/JS)          CLI / Python SDK / external MCP clients
            │  HTTP + local token                    │ HTTP / stdio
            ▼                                        ▼
   FastAPI local API (`scout.api.app`)  ◄──►  ScoutService (`runtime.service`)
            │                                        │
            │                                        ├─ Case stores (SQLite + hash-chained events)
            │                                        ├─ BlobStore (content-addressed evidence)
            │                                        ├─ Diagnostics JSONL / backups / exports
            │                                        ├─ Provider config + Provider adapters ──► LLM HTTP APIs
            │                                        ├─ Provider secrets (local 0600)
            │                                        ▼
            │                                 RunEngine (planner/executor/verifier/reporter)
            │                                        │  policy + URL risk + approvals
            │                                        ▼
            │                                 MCPGateway (stdio JSON-RPC)
            │                                   ├─ built-in web / dns / osint / fixture MCP servers
            │                                   └─ user/third-party MCP servers (direct/bwrap/docker)
            └─ `/static` mount; index.html token injection
```

`scout serve` creates one `ScoutService` bound to a data directory (default
`~/.local/share/scout`, override `SCOUT_DATA_DIR`). The service load is protected
by a non-blocking file lock; a second process does not interrupt in-flight runs.
A gateway reload swaps server configs under a lock/ref-counted call proxy so
background run threads do not talk to a closed gateway. `scout mcp-server` runs
Scout as a separate stdio MCP server against the same local data model.

## Data flow: investigation run

1. A client creates a case (`title`, `question`, `selector`, `scope`,
   `authorization`, optional retention TTL) through the API/SDK/CLI/MCP server.
   The service infers a playbook if not supplied and opens a per-case store.
2. A run is started with autonomy mode (`restricted` default or `unrestricted`),
   playbook, optional max steps, and budgets (`max_tool_calls`, `max_tokens`,
   `max_cost_usd`, `max_seconds`, `max_steps`).
3. `RunEngine.execute` loads the declarative playbook, emits `run_started`, and
   loops with checkpoint/resume state:
   - builds planner state from the case, active research map, registered tool
     manifests, recent observations, budgets, playbook, steering notes, and any
     compacted context summary;
   - calls the provider (with JSON Schema structured output when supported),
     parses/validates the action against `PLANNER_ACTIONS`, retries/repairs
     malformed JSON up to `SCOUT_PLANNER_MAX_REPAIR`, and records redacted
     `model_turn` events;
   - for `call_tool`, resolves the manifest, evaluates `PolicyEngine` (explicit
     rules → budget/rate limit → restricted-mode URL risk → autonomy mode →
     passive low-noise default), pauses for analyst approval when required,
     executes through `MCPGateway`, validates output schema, applies redaction,
     stores raw evidence in the blob store + event log, and appends a bounded
     observation;
   - for `propose_finding`, runs the deterministic claim-evidence verifier
     against cited evidence and records provenance/review state; other actions
     update hypotheses, gaps, contradictions, entities, relationships, or
     `same_as` candidates;
   - `finish` or step/budget limits generate a report and completion event.
4. The API projects the event log into research map, dossier, link chart,
   report, evidence views, and diagnostics. Analysts can confirm/reject
   findings, confirm/reject `same_as` edges, resolve approvals, pause/cancel/
   steer/resume runs, fork branches, merge branch deltas, replay, and diff runs.

Runs can be background threads (polled via API) or synchronous for tests/CLI.
Each case event is appended with sequence + previous/event SHA-256 hashes;
`verify_event_chain()` and `scout verify` check integrity and blob hashes.

## Storage and data layout

Under `<data_dir>/`:

- `cases/<case_id>/case.sqlite` — case info, events, evidence index, attachments,
  runs, approvals (WAL mode).
- `cases/<case_id>/blobs/sha256/<prefix>/<hash>` — raw evidence bytes, verified
  by SHA-256 on read.
- `api_token` — per-install local API token (mode 0600, injected into served
  index HTML; excluded from backups).
- `team.json` — local members/roles/hashed tokens (mode 0600).
- `providers.json`, `provider_secrets.json` — provider profiles and write-only
  local API keys (mode 0600; secrets excluded from API responses/logs/backups).
- `mcp_servers.json` — configured MCP servers (env placeholder references and
  metadata; mode 0600).
- `logs/scout.jsonl` — local diagnostic/audit log (no telemetry).
- `benchmark_results.json`, `benchmark_live_results.json`,
  `benchmarks/live_cache/` — latest benchmark results, cache, snapshot
  manifests, and case bundles.
- Export/backup zips contain case data and an integrity manifest;
  `backup.py` restores only allowlisted paths and excludes tokens/logs.

Branches are event-log projections filtered by `branch_id`. Forking copies the
current map state into a new branch; merging applies new/updated nodes and edges
back to the main map with branch/event metadata.

## MCP gateway and runtime boundary

`MCPGateway` launches each configured server (typically `python -m ...` or a
third-party MCP server) over newline-delimited JSON-RPC 2.0 on stdio, sends
`initialize`/`tools/list`, and registers tool manifests with class/noise/rate
limit overrides. Config env placeholders (`${VAR}`, `${VAR:-default}`) resolve
from the environment; literal config values are write-only where exposed via
the API. Sandbox modes translate a server config into direct execution, a
bubblewrap command, or a Docker command with limits/network controls. Tool
results are bounded/validated against output JSON Schema; repeated failures open
a circuit breaker; per-tool rate limits and call/usage budgets are enforced
before execution. `CachingMCPGateway` hashes `(tool_id, arguments)` to cached raw
outputs for reproducible benchmark reruns.

Built-in servers are themselves stdio MCP servers, so the same boundary applies
to Scout's own web/DNS/OSINT tools. Passive-by-default behavior is enforced in
the OSINT server (`--allow-active`/`SCOUT_OSINT_ALLOW_ACTIVE=1` plus Scout's
restricted-mode policy/approvals).

## Evidence, verification, and reporting

- **EvidenceRecord** ties raw content (`blob_ref`/`sha256`/`size_bytes`) to
  `source_url`, `retrieved_at`, `content_type`, `tool_call_id`, `tool_inputs`,
  `parser_version`, retention metadata, and redaction names.
- **Claim verifier** (`runtime/claim_verifier.py`) is a deterministic lexical
  grounding guard: it flags ungrounded emails, URLs/domains, handles,
  numbers/dates, and identifiers, plus low content-term overlap against cited
  evidence. It is intentionally conservative and does not replace analyst
  review.
- **Dossier/report builders** aggregate the typed research map, events,
  evidence cards, queries/search trail, findings, contradictions, gaps,
  timeline, identity candidates, methodology, and limitations into JSON,
  Markdown, self-contained HTML, and pure-Python PDF exports.
- **Redaction** runs configured presets/custom regexes before evidence/log
  retention and supports redacted case export.

## Identity graph and link chart

Identity entities are `EntityNode`s with optional typed fields (`username`,
`email`, `phone`, `organization`, `location`, `profile_url`, `photo_url`,
`platforms`, `status`, `confidence`, `evidence_ids`). Relationships use typed
edges (e.g. `same_as`, `alias_of`, `owns`, `operates`, `works_at`, `member_of`,
`located_in`, `has_account`, etc.) with evidence links/confidence. Selector
families encode shape (identity circle, infrastructure square, artifact/photo
diamond, contact triangle, unknown hollow) and status drives ring/strike/hatch
semantics in the UI.

`identity.py` scores candidate pairs with explainable reasons (`shared
identifier`, normalized name similarity, same entity type, shared attributes);
embedding matching is optional and bring-your-own-endpoint. Suggestions are
analyst-reviewed: `propose_same_as_link` creates a `same_as` candidate edge;
analysts confirm/reject via `decide_edge`; merges/reviews are event-logged. The
link chart exports `scout.link_chart.v1` JSON, Markdown, Mermaid, and standalone
SVG (including evidence IDs and identity fields).

## Policy and security boundaries

- **Policy engine** is outside the model: allow/ask/deny per tool or rule,
  budget/rate-limit denials, URL-risk approval in restricted mode, and passive
  low/noise defaults. Active/noisy tools require approval in restricted mode;
  unrestricted is an explicit per-run choice.
- **SSRF-safe web fetch** permits only public `http(s)`, resolves/validates every
  redirect hop, blocks private/loopback/link-local/reserved/special addresses,
  enforces timeouts and byte/text/link caps, and never executes page scripts.
- **Prompt-injection isolation** treats all tool/page/attachment content as
  evidence; the planner prompt and verifier enforce grounding, and benchmark
  checks test a fixture injection string.
- **Untrusted MCP code** is launched with placeholders only, optional
  bubblewrap/Docker isolation, schema/caps; attachments are statically analyzed
  and only executed in explicit isolated Docker/bubblewrap sandboxes (network
  disabled, read-only root, capabilities dropped) — never in static mode.
- **Local auth/RBAC** uses a per-install token, team roles, and audit logging
  for mutations; default bind is localhost. There is no hosted account/telemetry.
- **No anonymity/authorization promise**: third-party providers see queries and
  IP/keys; operators are responsible for lawful, authorized scope. See
  [SECURITY.md](SECURITY.md) for the full threat model and reporting process.

## UI routing and asset serving

`scout serve` serves `src/scout/web/static/index.html` at `/` with the local API
token injected into a meta tag, and mounts `/static` for CSS/JS/HTML assets.
There is no frontend build or bundler: `index.html` loads classic scripts in
order (`core`, `shell`, `markdown`, `chat`, `map`, `diagram`, `evidence`,
`review`, `runs`, `report`, `benchmark`, `dossier`, `actions`, `team`, `modals`,
`providers`, `resize`, `app`; `static/app.js` is a compatibility shim). The
sidebar lists sessions; the main workspace switches chat and the artifacts pane
(Dossier, Research map, Link chart, Evidence, Approvals, Runs & replay, Report,
Benchmark, Team). `tests/test_ui_static.py` checks asset serving, UI markers, and
forbidden product-facing demo/fixture/synthetic substrings.

## Extension points

- Add source tools as stdio MCP servers with manifests, schemas, passive/active
  and noise metadata, bounded I/O, secret-by-reference config, and hermetic
  tests; configure via MCP manager/API/`scout connect`.
- Add provider adapters behind `LLMProvider` with honest capabilities, retries,
  redaction, and tests.
- Add playbooks as versioned `src/scout/playbooks/*.json` documents and
  benchmark tasks via the provenance-tagged JSON format in [BENCHMARK.md](BENCHMARK.md).
- Add UI modules as static scripts with accessible/responsive behavior and no
  build step.

See [CONTRIBUTING.md](CONTRIBUTING.md), [BENCHMARK.md](BENCHMARK.md),
[SECURITY.md](SECURITY.md), and [RELEASING.md](RELEASING.md) for contributor
workflows, evaluation, security, and release procedures.
