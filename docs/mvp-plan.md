# Scout AI / ScoutOSINT — MVP Plan

> **Status:** MVP scaffold + extended local product features + Next MVP A (v0.2 real-world pilot) implemented (2026-12-19)  
> **Last updated:** 2026-12-19  
> **Companion docs:** [`gap-and-goals.md`](./gap-and-goals.md), [`harness-landscape.md`](./harness-landscape.md), [`research.md`](./research.md)  
> **Working names:** Scout AI, ScoutOSINT — final name not decided (D6)

## Implementation status (2026-12-19)

The current repository implements the MVP local vertical slice:

- **M0:** Python package scaffold, Pydantic domain contracts + JSON Schema export, per-case SQLite store with hash-chained append-only event log/projections, content-addressed blob store, policy engine, OpenAI-compatible + Demo/Scripted provider adapters, synthetic fixture MCP server.
- **M1:** Stdio MCP gateway + tool registry/manifests, planner → executor → verifier → reporter loop, internal case tools vs external MCP split, approval interrupts, restricted/unrestricted modes, budgets/context tracking, replay/diff, source-linked JSON/Markdown/HTML report exports, local FastAPI API with loopback binding + local token, thin CLI.
- **M2:** Versioned declarative person/username playbook, starter benchmark with metrics, prompt-injection/verifier/policy/evidence tests, case bundle export/import.
- **M3:** Self-contained local web UI (`src/scout/web/static/`) consuming the local API: case creation, research map, evidence drawer, approval/review queue, runs/replay, report viewer/downloads, benchmark results, system/config modal.

Extended after the initial M0–M3 slice (all committed to the private repo):

- Additional declarative playbooks (`company_registry`, `domain_infrastructure`) + fixture tools/benchmark tasks for all three verticals.
- Planner actions for `add_entity`, `propose_same_as`, `record_contradiction`; automatic `supports` evidence→finding edges; identity-edge analyst decisions; report identity-contradiction sections.
- Steering notes, real compaction summaries, configurable run budgets, entity nodes, candidate `same_as` identity edges with analyst decisions and report identity section.
- Parallel run branches: fork isolated branch map snapshots, run independently, inspect branch reports/maps, merge new/updated nodes/edges into main.
- Local team RBAC (owner/admin/analyst/viewer) with hashed local tokens, operator IDs in audit events, mutating-API local diagnostics.
- MCP output-schema validation (`jsonschema`), Scout-as-MCP-server, Python SDK (`ScoutClient`), expanded CLI client commands.
- Native Anthropic provider, OpenCode/command provider bridge, provider factory; Dockerfile + docker-compose.
- Configurable redaction/retention metadata, local JSONL diagnostics + diagnostics endpoints, PDF report export.
- Web UI additions: map views (Board, SVG Entity graph, Timeline, Open questions, Evidence table), team tab, steering, fork/merge, import UI, PDF download, diagnostics/system modal.

Checks after Next MVP A (v0.2): `uv run pytest` (93 passed, 1 skipped opt-in real-provider smoke test), `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src tests`, `node --check src/scout/web/static/app.js` all clean.

Still open/deferred: final product name (D6), license choice, real-world MCP server presets/live-web benchmark tasks, executable plugin API, TUI/desktop surfaces, hosted accounts/cloud sync/enterprise SSO (intentionally absent from local-first design), and ML-based identity resolution beyond candidate edges + analyst review.

This document turns the decided product intent into a buildable first MVP. It is a plan, not a locked specification; update it as implementation findings come in.

---

## 0. Locked decisions feeding this plan

| ID | Decision |
|---|---|
| D1 | Primary ICP: **OSINT analysts**, running the open-source harness themselves with their own LLM provider and tool keys |
| D2 | Open-source harness first, with a **web UI**; TUI/full app possible later |
| D3 | First vertical playbook: **person / username** |
| D4 | **Fully local for now**; no server-side user-data storage; open source |
| D5 | Python core (FastAPI, Pydantic, official MCP Python SDK, OpenAI-compatible provider adapter), SQLite event/case store + content-addressed local evidence files |
| D6 | Product name still **OPEN**; positioning must clearly say “agentic harness for OSINT” |
| D7 | Fully free/open |
| D8 | Bring-your-own keys; no proprietary data in v1 |
| D9 | Autonomy is configurable: unrestricted run or restrictions/approvals on specific tools/actions |
| D10 | **Local API first** as the primary contract; CLI and thin web UI consume it. Web UI is the first human-facing surface in the MVP |
| D11 | Provider adapter interface in core + one **OpenAI-compatible** adapter first (base URL/model/key); OpenCode bridge can be added later |

---

## 1. MVP definition

**One OSINT analyst can, fully locally:**

1. Start a person/username case from a question/selector and record scope/authorization.
2. Configure their own LLM provider key and MCP tools.
3. Run one governed agent loop (**Planner → Executor → Verifier → Reporter**) that grows the research map.
4. Watch passive tools run, and approve or deny gated/restricted actions.
5. Inspect every finding back to raw evidence and the tool call that produced it.
6. Export a source-linked report with no unsupported claims.
7. Inspect/replay the run step by step.
8. Run a starter benchmark and get scores.

All case data stays on the user's machine. No accounts, telemetry, hosted backend, bundled proprietary data, or bundled large tool catalog.

**Non-negotiable invariants**

- A `Finding` must link to `Evidence`; an unsupported claim is a `Hypothesis` or `Lead`.
- Every evidence item resolves to raw tool output/a retained snapshot with source URL, timestamp, hash, tool-call ID, inputs, and parser version.
- Every agent action, tool call, result, approval, and analyst decision is appended to an immutable event log.
- Retrieved content is evidence, never instructions (prompt-injection isolation).
- Secrets stay out of prompts and logs.
- Passive-by-default posture; active/noisy/expensive actions require explicit policy enablement and/or approval.
- Policy is evaluated before the model can call a tool.
- No run is presented as finished if it cannot be inspected/replayed.

---

## 2. Recommended stack & rationale

The question was “what is best practice for a harness.” Recommendation: a **Python core with a strict local API**, SQLite for durable local state, content-addressed files for evidence, and a thin TypeScript frontend later.

### Core
- **Python 3.12+** — strongest ecosystem for agent runtimes, MCP, evaluation, parsing, and OSINT-adjacent tooling; easiest for analysts to extend with playbooks/parsers.
- **FastAPI + Pydantic v2** — typed local API with generated OpenAPI; Pydantic models generate versioned JSON Schema for the research map, events, tool manifests, and exports.
- **Official MCP Python SDK** — consume user-configured MCP servers through one gateway; add native adapters only where MCP is insufficient.
- **Provider adapter interface + `OpenAICompatibleProvider` first** — configurable `base_url`, `model`, and API key from env/config; covers DeepSeek API, OpenRouter, Ollama, vLLM, and most hosted APIs without per-vendor code. The adapter contract includes capability flags (tool calling, structured/JSON-schema output, streaming later, usage/cost reporting, context limits), timeouts/retries, normalized errors, and redacted raw request/response logging for audit.
- **SQLite (WAL) + local files** — one portable case directory per case:
  - `case.sqlite` for the append-only event log, projections (nodes/edges/evidence index/runs/approvals), tool manifests, and configuration snapshots.
  - `blobs/sha256/<hash>` for content-addressed raw tool output and retained page snapshots.
  - Relational `nodes`/`edges` tables plus recursive CTEs are sufficient for the research map in the MVP; no graph database needed yet.
  - JSON/zip export bundles events, map state, evidence manifest, and blobs for portability.
- **`uv` + `pyproject.toml`**, `pytest`, `ruff`, and type checking (`mypy` or `pyright`) as baseline tooling.

### Interface
- **Local API first:** FastAPI/Uvicorn bound to loopback (`127.0.0.1`) only, with a per-install local token and no wildcard CORS. OpenAPI is the contract.
- **CLI:** thin client over the local API (or shared client library) for automation/smoke tests.
- **Web UI:** thin TypeScript frontend consuming the local API after the API/schema/policy are stable. Framework choice can be made when UI work starts.

### Explicit non-choices for MVP
- No graph database, message broker, cloud services, or hosted database.
- No heavyweight agent framework lock-in; keep the loop small and replaceable.
- No bundled native tool catalog; tools come through MCP or small test/demo fixtures.
- No database-stored long-lived secrets; keys come from environment or local config outside prompts/logs.

---

## 3. Architecture and repository shape (proposed)

```text
src/scout/
  domain/        # Pydantic models: research map, evidence, events, manifests, reports
  store/         # SQLite event log, projections, blob store, case bundle, migrations
  providers/     # LLMProvider protocol + OpenAI-compatible adapter + config profiles
  tools/         # MCP gateway, tool registry, manifest loading, output validation
  policy/        # policy engine, budgets, autonomy modes, approval requests
  runtime/       # planner, executor, verifier, reporter, run loop, checkpoints, replay
  playbooks/     # declarative playbook definitions; person/username first
  api/           # FastAPI local API, local auth token, OpenAPI schema
  cli/           # thin local-API client
  benchmarks/    # benchmark runner, fixtures, metrics, scoring
tests/
  fixtures/      # synthetic person/username case + fake MCP server/tools
docs/
```

Keep boundaries clean: domain/store/policy/runtime must be usable without the web UI, and the local API should not contain business logic.

### Minimal domain contracts

**Research map nodes:** `Question`, `Hypothesis`, `Lead`, `Entity`, `Evidence`, `Finding`, `Contradiction`, `Gap`, `Report`.

**Edges:** `supports`, `contradicts`, `derived_from`, `investigated_by`, `same_as (candidate)`, `answers`, `raises`.

**Evidence record:** source URL, retrieved-at timestamp, content type, SHA-256 of retained raw content, blob reference, tool-call ID, tool inputs, parser/validator version, retention/redaction flags, run/branch ID.

**Tool manifest fields:** ID, description, input/output schema, passive/active/noise classification, cost model, rate limits, auth requirements, data-retention notes, expected latency, parser/output validator, policy defaults.

**Policy decisions:** `allow`, `needs_approval`, `deny`, `budget_exceeded`.

**Two tool classes:**
- **Internal case tools:** Scout-managed operations exposed to the planner for research-map reads/writes, evidence lookup, recording gaps/contradictions, proposing findings, and requesting approval. They are core runtime capabilities, not external OSINT data collection.
- **External MCP tools:** user-configured servers, fully policy-governed and schema-validated. This preserves the non-goal of bundling an OSINT tool catalog while keeping the loop operable.

**Autonomy configuration (D9):**
- Default posture is restricted/passive-by-default.
- Restricted mode: explicit per-tool rules (`allow` / `ask` / `deny`) combined with passive/active/noise class and approval interrupts for gated actions.
- Unrestricted mode: explicit opt-in for a run; actions are still logged and any explicit denials/budgets still apply.
- Later/optional: plan/passive-only mode.
- Budgets for tool calls, tokens, money, and time; context/token budget guard with compaction summaries recorded as events linked to source events.
- **MCP servers are untrusted code:** env allowlisting/scrubbing, cwd/path restrictions, timeouts, output caps, schema validation; process isolation via Docker/bubblewrap where practical and no broad host paths/Docker socket.

**Minimal event types:** `case_created`, `scope_set`, `run_started`, `run_paused`, `run_resumed`, `run_cancelled`, `plan_updated`, `model_turn`, `context_compacted`, `tool_call_requested`, `tool_call_approved`, `tool_call_denied`, `tool_call_executed`, `evidence_stored`, `finding_proposed`, `finding_confirmed`, `finding_rejected`, `contradiction_recorded`, `gap_recorded`, `report_generated`, `run_completed`, `analyst_decision`.

Events carry case/run/branch IDs, monotonic sequence, actor, timestamp, payload, and integrity hash. A single `run` snapshots provider/model parameters and policy configuration so replay/diff has context.

### Minimal local API surface

- `GET/POST /cases` — list/create case, set question/selector/scope/authorization.
- `POST /cases/{case_id}/runs` — start a run under a policy mode and budget.
- `GET /runs/{run_id}` / `GET /runs/{run_id}/events?after_seq=` — status, cursor-based progress, step inspection; optional SSE later for live updates.
- `POST /runs/{run_id}/cancel` / `pause` / `resume` / `steer` — basic run lifecycle control.
- `GET /cases/{case_id}/map` — current research-map projection (nodes/edges).
- `GET /evidence/{evidence_id}` — metadata + raw snapshot reference/content.
- `POST /approvals/{approval_id}` — approve/deny a pending action.
- `POST /decisions` — analyst confirm/reject/needs-review for findings and identity matches.
- `POST /runs/{run_id}/replay` — replay/inspect from the event log.
- `GET/POST /reports/{report_id}` — generate/export JSON and HTML/Markdown report with source appendix and run log.
- Local diagnostics/run trace inspection (structured local logs separate from the authoritative event log, with `case_id`, `run_id`, `tool_call_id`, latency, tokens, cost, errors; no telemetry).

Streaming can start as polling with `after_seq`; add SSE only if needed.

---

## 4. First playbook: person / username

**MVP scope:** given a seed username or person name and case scope, the planner generates and prioritizes questions such as:
- Which candidate accounts/profiles may belong to this selector?
- Which candidate identities are the same person (`same_as` candidates)?
- Which linked entities/claims are supported by evidence?
- What contradictions and unanswered gaps exist?

**Guardrails:**
- Identity matches remain candidate/same-as links requiring analyst confirmation in restricted mode; they never become confirmed `Finding`s solely from model synthesis.
- Tools are whatever the user configures via MCP; the repo ships a **synthetic fixture MCP server** for hermetic demo/tests and optional smoke examples, not a bundled OSINT tool catalog.
- Playbook is a versioned declarative workflow/skill definition (questions, heuristics, default policy expectations, report template) validated as YAML/JSON, not executable plugin code or hardcoded agent logic.

---

## 5. Benchmark starter

Ship a small starter benchmark anchored on synthetic person/username cases with known gold answers:
- Scoring runner consumes case runs and outputs scores.
- Metrics: citation accuracy, false-positive rate, completeness against gold answers, reproducibility/traceability, time-to-result, and cost per case.
- Include an injection-resistance test case and a policy-blocking test case.
- Document methodology and limitations; live-web tasks can be added later once the harness is stable.

---

## 6. Build milestones

### M0 — Contracts and foundation
- Scaffold open-source repo (`pyproject.toml`, license, README, CI/tests).
- Finalize Pydantic schemas for map/evidence/events/tool manifest/policy/report + JSON Schema export.
- Implement SQLite case store, append-only event log, blob store, migrations, and case export/import.
- Define capability-aware provider adapter interface and implement `OpenAICompatibleProvider` with env/config profiles, timeouts/retries, normalized errors, cost/usage capture, and redacted raw request/response logging.
- Define policy engine basics: permission modes, per-tool allow/ask/deny rules, budgets, and internal case tools vs external MCP tools split.
- Define redacted turn/audit logging and structured local diagnostics format (no telemetry).
- Build synthetic person/username fixture data and fake MCP server with passive/active/noisy test tools.

**Exit:** unit tests prove schema invariants, event append/reconstruct, evidence hashing/provenance, policy decisions, and provider config.

### M1 — Headless harness + local API
- MCP gateway + tool registry/manifest loading + output validation; MCP server isolation/limits basics (env scrubbing/allowlist, cwd/path restrictions, timeouts, output caps; Docker/bubblewrap guidance for untrusted servers).
- Single-agent loop: planner → executor → verifier → reporter; retrieved content isolated as evidence.
- Approval interrupts + restricted/unrestricted modes with per-tool rules; run lifecycle basics (cancel/pause/resume/steer).
- Context/token budget guard and compaction-summary events linked to source events.
- Replay/inspect from events with cursor pagination (`after_seq`); run diff/inspection basics.
- Report export: JSON + self-contained HTML/Markdown with source appendix and run log; verifier blocks unsupported `Finding`s.
- Local FastAPI API with loopback binding + local token; thin CLI client for end-to-end scripted runs; local diagnostics/run trace inspection; trivial JSONL export/streaming of events.

**Exit:** a scripted/CLI case runs end-to-end against the fixture MCP server, produces a source-linked report, and can be inspected/replayed via the local API.

### M2 — Playbook, benchmark, hardening
- Person/username playbook definition wired to the loop.
- Starter benchmark runner consumes exported run traces/events; reports citation accuracy, false positives, completeness, reproducibility, tool calls, latency, and cost; baseline scores.
- Prompt-injection, passive-by-default, secret-redaction, and no-unsupported-findings tests.
- Case bundle export/import round-trip.

**Exit:** benchmark runs and produces scores; all MVP acceptance criteria pass via API tests.

### M3 — Thin local web UI + alpha packaging
- Web UI consuming the local API:
  - create/start a case with question/scope
  - research map grow view
  - evidence drawer
  - approval/review queue
  - run status/step inspection/replay
  - report download/export
- Quickstart for analysts: install, add LLM provider key, configure MCP servers, run demo case.
- Packaging/one-command local launch; docs for adding an MCP server and provider adapter.
- Publish benchmark methodology/results.

**Exit:** analyst can complete the MVP journey through the web UI without touching internals; docs cover local-only guarantees.

---

## 7. MVP acceptance criteria

- A user can start a case from a question/selector and see the research map grow.
- Every finding links to raw evidence and the tool call that produced it.
- Active/noisy tools cannot run unless policy allows it; approval queue works and unrestricted mode is explicit opt-in with audit.
- The same run can be replayed or inspected step by step.
- A report can be exported without unsupported claims (JSON + HTML/Markdown with source appendix and run log).
- The benchmark runs and produces scores.
- LLM provider and MCP tools are user-configured; secrets are not exposed in prompts/logs.
- All case data, events, and evidence stay local; no accounts, telemetry, or server-side storage.

---

## 8. Deferred beyond MVP

- Multi-agent/parallel branches and subagents.
- TUI/full desktop app.
- Team collaboration, roles, sync, cloud/hosted accounts.
- Bundled OSINT tool catalog, proprietary datasets, people-search/breach integrations.
- Polished graph canvas/advanced visual analytics.
- Advanced identity-resolution models; PDF export (can follow HTML/Markdown if not trivial).
- Exposing Scout as an MCP server to other clients (consume MCP first; expose later).
- Enterprise/compliance certifications, procurement, SSO.
- Native non-OpenAI provider integrations and OpenCode bridge (adapter interface exists; add on demand).

---

## 9. Risks and guardrails

- **Schema churn:** lock minimal versioned schemas early; export JSON Schema; migrations from day one.
- **LLM nondeterminism:** replay means event-log reconstruction + recorded model turns; full deterministic re-execution is not promised, diffs between reruns are.
- **Provider differences:** keep adapter contract narrow (messages/tools/structured outputs/usage); record raw provider responses (redacted) for inspection.
- **Overbuilding UI/tooling:** local API + fixture MCP server prove the loop before UI breadth or real tool integrations.
- **Prompt injection:** evidence content never enters instruction channel; add explicit injection tests to the benchmark.
- **SQLite graph limits:** sufficient for single-user local cases; design projections behind store interfaces in case of later storage swap.
- **Benchmark instability:** prefer synthetic/fixture gold tasks for MVP baseline; document any live-web tasks separately.

---

## 10. Open items

- **D6:** final product name (working names: Scout AI, ScoutOSINT).
- **License choice:** MIT vs Apache-2.0 (both compatible with fully free/open; decide before public release).
- **Web UI framework:** choose when M3 starts; not needed for core work.
- **Demo MCP servers for optional real smoke tests:** pick later; fixture server covers hermetic tests.
- **Playbook file format details:** declarative YAML vs JSON (can start simple and version it).
- **Benchmark task count/gold-answer format:** define in M2.

---

## 11. Next MVP plan — from local prototype to real-world pilot

The current implementation is a complete local prototype and hermetic benchmark. The next MVPs turn it into a **real-world usable analyst harness** without losing the local-first, evidence-first, BYO-keys architecture.

**Next MVP objective:** an analyst can connect their own real MCP tools and LLM key, run a real case safely with policy gates/provenance, measure quality on both hermetic and live-web tasks, and trust retention/redaction/sandbox controls.

The next work is split into two shippable slices: **Next MVP A (v0.2 — real-world pilot)** and **Next MVP B (v0.3 — scale, team & polish)**.

### 11.1 Next MVP A (v0.2) — Real-world pilot

> **Status (2026-12-19): implemented.** A1 MCP config UI/doctor/connect/templates/sandbox controls; A2 provider retry/capability repair + named profiles + per-run provider/budget UI + opt-in smoke test; A3 sandbox launch modes/env scrubbing/health circuit breakers/per-tool rate limits/export redaction; A4 retention TTL/prune tombstones/redaction presets/backup-restore-verify; A5 heuristic + embedding identity matcher, suggestions/side-by-side review, precision/recall/F1; A6 hermetic policy/injection checks, live-web suite with response caching/snapshot manifests, methodology/baselines in [`benchmark.md`](./benchmark.md). UI updated for MCP manager, provider/budget selection, identity suggestions, retention/backup actions, and live benchmark controls. Tests cover all slices.

Priority order: real MCP onboarding → reliable planner/provider → sandbox/rate limits → retention/privacy → live-web evaluation → identity review.

**A1. Real MCP onboarding & configuration UI**
- `scout doctor` / `scout connect` preflight: validate MCP config JSON, launch/test server, list tools, show derived passive/active/noise manifests, check auth/schema/health, print actionable errors.
- Admin MCP manager in the web UI (global settings, not per-case): add/edit/remove MCP servers, env var references (never log raw secrets), tool classification/overrides, connection test, enable/disable per server, health/status indicators.
- Import/export MCP configuration; support env-var substitution and optional OS keychain/local secret store.
- Curated, optional **example configs/templates** for common passive MCP categories (DNS/WHOIS, public search, internal HTTP/data adapters) — templates only; no bundled proprietary datasets, no hardcoded tool catalog, no dependency on packaged OSINT agents.
- Tool discovery refresh + manifest diff when a server updates its tools.

**A2. Planner & provider reliability**
- Use native structured outputs / tool calling where provider capabilities advertise it (OpenAI-compatible, Anthropic, OpenCode bridge), with schema validation and automatic repair/retry for malformed planner actions.
- Provider capability-based fallback and clearer model/tool-call errors; record capability selection in run config.
- Opt-in real-provider smoke test suite (requires user keys/network; mock transports stay default for CI).
- Stronger planner loop: playbook-aware guidance, better observation formatting/token budgeting, per-run model/provider/budget selection from the UI, provider comparison runs.
- Add tests for repeated tool-call denial, malformed outputs, timeouts, partial failures, and context limit handling.

**A3. Automatic MCP sandboxing & runtime containment**
- Per-server runtime config: `direct`, `bubblewrap`, or `docker`; read-only root FS where possible, resource/time/memory/PID limits, no broad host mounts, never mount the host Docker socket by default.
- Explicit network/egress posture per server where the runtime allows it; clear warning when a server has network access.
- Per-tool **rate-limit enforcement** (windowed calls) in addition to run budgets; tool health/circuit-breaker with failure counts and backoff.
- Secret boundary: inject configured env vars at process boundary only; scrub from logs/evidence/provider prompts; add tests for env scrubbing and log redaction.
- Export redaction options: optionally omit/redact sensitive evidence from shared bundles/reports while preserving hashes/audit metadata.

**A4. Retention & privacy enforcement**
- Configurable retention policies per case/evidence (TTL/expiry), redaction presets for common PII patterns (email/phone/etc., configurable and disabled by default where appropriate).
- `scout prune` + API/UI action to delete expired/selected evidence blobs and mark audit tombstones; verify findings/citations referencing removed evidence are marked appropriately in reports.
- Backup/restore and integrity verification (`scout verify`) for case bundles and local data dirs.
- Document legal/authorization expectations and no-anonymity reminder in onboarding and exports.

**A5. Identity resolution upgrade**
- Candidate `same_as` generation with deterministic scoring/explanations (shared identifiers, profile fields, source agreement) and confidence bands.
- Optional pluggable embedding/ML matcher adapter (model-agnostic, bring-your-own model/keys); explanations and evidence links always required.
- Analyst review workflow: side-by-side entity comparison, reason display, bulk confirm/reject with notes, audit events.
- Keep identity matches candidate/needs-review in restricted mode; never auto-confirm actionable identities without explicit analyst decision.
- Benchmark identity precision/recall/F1 against gold candidates and add adversarial false-match tasks.

**A6. Live-web benchmark + published methodology**
- Separate benchmark suites: `hermetic` (fixture, deterministic CI) and `live-web` (real public sources via configured MCP tools with snapshot capture/replay for auditability).
- Snapshot/cache live responses for reproducibility and document when results are live vs cached; record tool/provider versions and run timestamps.
- Expand metrics: policy-gate adherence, prompt-injection resistance, per-tool error rates, identity precision/recall/F1, time-to-first-evidence, total case cost, analyst-review acceptance rate.
- Publish methodology, task provenance/licensing, baseline scores, and known failure cases in docs; keep benchmark tasks extensible by contributors.
- Add explicit injection/policy-blocking task cases into the benchmark suite (not only unit tests).

**Next MVP A acceptance criteria**
- A new user can configure their own LLM provider and one real MCP server through UI or `scout doctor`/config in under ~10 minutes, with clear validation/health output.
- A real-MCP smoke case runs end-to-end with policy gates: passive tools execute, active/noisy tools pause for approval, verifier rejects unsupported findings, report exports with source appendix.
- MCP servers can be explicitly sandboxed (bwrap or Docker), env secrets are scrubbed, and tests verify no secrets leak into logs/evidence/events.
- Per-tool rate limits, tool health/backoff, and run budgets are enforced and tested.
- Retention/prune + redaction presets work with audit tombstones and report handling for removed evidence; export redaction options verified by tests.
- Identity candidates show explanations/scores, analyst decisions are audited, and benchmark reports precision/recall/F1.
- Both hermetic and live-web benchmark suites run and produce scores; methodology and baseline results are documented.
- All existing local-first guarantees remain true (no telemetry/hosted storage; BYO keys; loopback default; replayable events).

### 11.2 Next MVP B (v0.3) — Team, scale, polish & distribution

**B1. Analyst search, live UX and branch workflows**
- Full-text search across events, evidence, nodes, and reports with filters and saved views.
- SSE/WebSocket live run streaming (replacing polling) with per-step progress and approval notifications in UI.
- Branch diff/merge visualization and conflict resolution UI (node/edge/status conflicts, selective merge).
- Richer graph/DAG layouts, timeline filters, evidence comparison, keyboard shortcuts, bulk review actions.

**B2. Local/self-hosted team & deployment**
- Shared self-hosted workspace mode as an explicit opt-in (preserving local-only default): workspace config, encrypted case sync/remote backup options, server deployment profile with auth/TLS guidance.
- Team UI polish: member invitations/tokens, role explanations, audit log export, backup/restore UI.
- Enterprise SSO, procurement, and compliance certification remain strategic/out-of-scope unless decided later.

**B3. Extensibility & authoring**
- Executable plugin/hook API (with explicit permissions/risk metadata) in addition to MCP adapters and declarative playbooks.
- Playbook authoring/validation tooling and schema/editor helpers; custom report templates; parser/provider adapter SDK docs.
- Optional TUI or desktop thin client over the local API if analyst demand exists.

**B4. Quality, scale, and release engineering**
- Migration tooling and storage abstraction for larger cases; cursor-based pagination across all list endpoints; performance tests on the 4 GiB reference machine.
- Visual browser E2E tests (Playwright or equivalent) in CI alongside API/unit tests; property/fuzz tests for schemas/parsers/event projection.
- CI pipeline (lint/type/test/mypy/build/compose smoke), release packaging/versioning, backup/restore drills.
- Resolve open product decisions: final name (D6) and license file; publish docs site/quickstart.

**Next MVP B acceptance criteria**
- UI/API scale tests pass on reference hardware with large event/evidence histories; live streaming works end-to-end.
- Merge conflicts are visible and resolvable with audit trail; selective merge tested.
- Opt-in shared workspace/remote backup works without weakening default local-only mode, with documented threat model.
- Plugin/hook API has permission tests and cannot bypass policy engine; playbook authoring validates clearly.
- CI runs full suite including browser E2E; release artifacts and docs are reproducible.
- Final name and license are recorded in `docs/gap-and-goals.md`; no unresolved D6/license blockers remain.

### 11.3 Prioritized backlog mapping from completion report limitations

| Priority | Item | Target slice |
|---|---|---|
| P0 | `scout doctor`/`connect` + UI MCP manager + example configs | Next MVP A |
| P0 | Real provider tool-calling/structured outputs + repair/retry + smoke suite | Next MVP A |
| P0 | Automatic bubblewrap/Docker sandbox config for MCP servers | Next MVP A |
| P0 | Per-tool rate-limit enforcement + health/circuit breaker | Next MVP A |
| P0 | Retention prune/tombstones + redaction presets + export redaction | Next MVP A |
| P0 | Identity candidate scoring/explanations + side-by-side review + benchmark P/R/F1 | Next MVP A |
| P0 | Live-web benchmark suite + published methodology/baselines | Next MVP A |
| P1 | Full-text search, SSE live updates, branch conflict diff/merge UI | Next MVP B |
| P1 | Optional self-hosted/team sync mode, audit export, backup/restore UI | Next MVP B |
| P1 | Plugin/hook API + playbook/report authoring tooling | Next MVP B |
| P1 | Visual browser E2E, CI pipeline, scale/migration tooling | Next MVP B |
| P1 | TUI/desktop client if demand exists | Next MVP B |
| P2 | Enterprise SSO/compliance/procurement, proprietary data partnerships | Strategic / explicitly deferred |

### 11.4 Risks and guardrails for next MVPs

- **Live-web volatility:** snapshot/cache live tool outputs and label live vs cached runs; keep hermetic baseline deterministic for CI.
- **Real tool risk:** sandbox untrusted MCP servers by default where configured; never expose host Docker socket or broad paths; enforce passive-by-default and approval gates.
- **Secrets boundary:** env/keychain references only; redaction tests gate releases; no secret values in config exports/logs/bundles.
- **Benchmark gaming:** fixed gold tasks + holdout/adversarial tasks; publish failure cases; don't let the planner see gold answers.
- **Resource limits on 4 GiB reference box:** bounded concurrency, output caps, stream huge blobs, profile memory before enabling heavy sandbox/ML profiles.
- **Identity safety:** candidate matches require analyst confirmation in restricted mode; explanations/evidence always visible; no guilt/attribution claims.
- **Scope discipline:** do not turn Scout into a bundled OSINT tool catalog or generic agent framework; extension remains MCP/adapters/playbooks and the moat stays research-map/evidence/policy/eval.
- **Product decisions:** resolve D6 name and license before public release; keep local-first default for every new feature.
