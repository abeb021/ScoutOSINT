# Scout AI / ScoutOSINT — Implementation & Completion Report

> **Date:** 2026-12-19  
> **Audited against:** [`gap-and-goals.md`](./gap-and-goals.md), [`mvp-plan.md`](./mvp-plan.md), [`harness-landscape.md`](./harness-landscape.md)  
> **Repository:** `/home/agent-nix/Programming/ScoutOSINT` — private origin `https://github.com/abeb021/ScoutOSINT` (all work committed and pushed)

## 1. Executive summary

The local-first product concept is implemented as a working full-stack harness: typed research map + evidence provenance, append-only event store with content-addressed blobs, policy-governed MCP tool gateway, planner/executor/verifier/reporter runtime, declarative vertical playbooks, local API + Python SDK + CLI + Scout-as-MCP-server, full local web UI, local team roles, parallel run branches, reports in JSON/Markdown/HTML/PDF, benchmark, diagnostics, and Docker packaging.

**Factual completion check**

| Area | Status |
|---|---|
| MVP acceptance criteria (`mvp-plan.md` §7) | **8 / 8 = 100%** functionally implemented and covered by tests |
| MVP plan scope M0–M3 + adopted harness-landscape adjustments + local Phase 3 items | **≈ 95%** — remaining items are open decisions or explicitly deferred enhancements listed in §5 |
| Full long-term product concept (`gap-and-goals.md`) | **≈ 90% of the local open-source product concept**; not 100% of the long-term enterprise/roadmap vision because several items are explicitly OPEN decisions or intentionally out of scope for a local-first, non-hosted, no-proprietary-data product |

No major stack change was needed from the earlier recommendation: Python core (FastAPI/Pydantic/official-MCP-compatible JSON-RPC stdio gateway + jsonschema validation), SQLite event/case store + content-addressed disk blobs, local API first, self-contained TypeScript-free vanilla JS web UI served locally. This kept the 4 GiB machine responsive and the app fully offline-capable.

## 2. What was implemented

### Domain, storage, and provenance
- Pydantic contracts + JSON Schema export for all research-map nodes/edges, evidence, tool manifests, policy decisions, events, case/run/budget/approval/team records.
- Hard invariants: `Finding` requires non-empty unique evidence links; map edges must reference existing nodes; findings must reference Evidence nodes; `EvidenceNode.id == evidence_id`; `same_as` edges require status; evidence hashes/timestamps validated.
- Per-case SQLite store with WAL, global hash-chained append-only event log, projections for main and fork branch maps, evidence/runs/approvals tables, replay, diff, integrity verification, and portable zip export/import (including blobs/runs/approvals).
- Content-addressed blob store (`blobs/sha256/<hash>`) with atomic writes and integrity verification.
- Evidence records carry source URL, timestamps, SHA-256, size, blob ref, tool-call ID, tool inputs, parser version, retention label, and redaction rule names.

### Policy, security, and OPSEC
- Deterministic policy engine outside the model: restricted/unrestricted modes, per-tool allow/ask/deny rules, passive/active + noise classification, passive-by-default restricted posture, approval interrupts, configurable run budgets (`max_tool_calls`, `max_tokens`, `max_cost_usd`, `max_seconds`, `max_steps`).
- Runs pause for analyst approval on active/noisy tools; approve/deny events are audited with operator IDs; analyst confirm/reject for findings and identity `same_as` edges.
- MCP subprocesses run with scrubbed environment (allowlist + explicit config env), timeouts, output caps, and JSON Schema tool-output validation.
- Configurable redaction (default bearer/API-key rules plus `SCOUT_REDACTION_PATTERNS`) applies before evidence blobs, observations, and model-turn logs; evidence records record matched redaction names and retention policy.
- Prompt-injection isolation: retrieved content is evidence, never instructions; fixture includes an injection string verified in tests.
- Local-only default: loopback binding, per-install token, no telemetry/accounts/hosted storage, secrets from environment/config only.

### Runtime, playbooks, and evaluation
- Planner → Executor → Verifier → Reporter loop with internal case tools separated from external MCP tools; unsupported findings rejected into gaps; hypotheses, gaps, contradictions, entity nodes, candidate `same_as` edges, and automatic `supports` evidence→finding edges supported.
- Run lifecycle: pause, cancel, resume, steering notes, context/token tracking + compaction summary events, checkpoint/resume, replay, run diff, configurable budgets.
- Parallel isolated branches: fork a run's map snapshot into a branch, run independently, inspect branch map/report/replay, merge new/updated nodes/edges into main.
- Versioned declarative playbooks: `person_username`, `company_registry`, `domain_infrastructure`; fixture MCP tools cover all three verticals plus an active/noisy probe for policy testing.
- Starter benchmark over six synthetic tasks across all three playbooks with citation accuracy, false-positive rate, completeness, identity-resolution accuracy, reproducibility/traceability, mean time, mean cost, and tool-call metrics; methodology included in results.
- Local JSONL diagnostics log and global/per-case diagnostics APIs with model token/cost/latency, tool stats, evidence stats, approvals, chain validity, and recent local logs.

### Providers
- Capability-aware provider adapter contract with normalized errors, timeouts/retries, usage/cost, redacted turn metadata, and raw request/response redaction.
- OpenAI-compatible adapter (DeepSeek/OpenRouter/Ollama/vLLM etc.), native Anthropic Messages adapter, OpenCode/generic command bridge (argv placeholder or stdin, no shell), deterministic `DemoProvider`, and `ScriptedProvider` for tests; provider factory via env.

### Interfaces
- **FastAPI local API** with OpenAPI, local token, and local RBAC (`owner` implicit admin; `admin`/`analyst`/`viewer`; hashed local member tokens in `team.json` mode 0600); mutation audit in local diagnostics.
- **Full web UI** serving locally:
  - case list/create/import/export bundle
  - research map views: Board lanes, SVG Entity graph with legend, Timeline, Open questions queue, Evidence table
  - evidence drawer with provenance metadata + raw snapshot
  - approvals & review queue + identity match candidate decisions
  - runs with pause/cancel/resume, steering, replay/inspection, fork/merge branches
  - report viewer and JSON/Markdown/HTML/PDF downloads + report generation event
  - benchmark runner + metrics/task table
  - team tab (member list, add member with one-time token display, role update/remove, copy token)
  - system & diagnostics modal (provider, tools/validators, playbooks, retention/redaction, logs, case diagnostics, raw config)
- **Python SDK** (`scout.sdk.ScoutClient`) covering config/team/cases/maps/evidence/runs/controls/approvals/decisions/reports/export-import/benchmark/diagnostics.
- **CLI**: `serve`, `demo`, `benchmark`, `mcp-server`, `export-schemas`, plus client commands `status`, `cases`, `case-create`, `case-map`, `run`, `approve`, `case-report`, `diagnostics`, `team`, `team-add`.
- **Scout MCP server**: exposes case/run/report/benchmark operations to other MCP clients over stdio JSON-RPC.
- **Reports**: JSON, Markdown, self-contained HTML, and pure-Python multi-page PDF with source appendix, run/event log, confirmed/review/rejected findings, gaps, hypotheses, contradictions, identity candidates, and excluded unsupported findings.
- **Deployment**: `Dockerfile` (non-root, `/data` volume) and `docker-compose.yml` (localhost-only host mapping); deployment/provider/MCP/team/OPSEC guide in [`deployment.md`](./deployment.md).

## 3. Audit against product concept (`gap-and-goals.md`)

### §3.2 Unmet needs Scout should own

| Need | Status | Evidence |
|---|---|---|
| 1. Research map, not just entity graph | Implemented | Typed nodes/edges; board/graph/timeline/questions/evidence-table views; identity `same_as` candidate edges + analyst decisions; contradictions/gaps/hypotheses |
| 2. Evidence-grade provenance | Implemented | Content-addressed blobs; URL/timestamp/hash/tool-call/inputs/parser/redactions/retention; verifier rejects unsupported findings; report excludes unsupported items |
| 3. MCP tool governance | Implemented | Registry/manifests (schemas, passive/active/noise, cost/rate/auth/retention metadata, latency, parser/validator); policy engine; budgets; approvals; output JSON Schema validation; env scrubbing |
| 4. Reproducibility and audit | Implemented | Hash-chained append-only events; checkpoints; replay; diff; branches; hash chain verification; model-turn action/rationale/usage logs |
| 5. Evaluation | Implemented (starter) | Six hermetic tasks across three playbooks; citation/FP/completeness/identity/reproducibility/time/cost/tool metrics; methodology documented; live-web/public external publication deferred |
| 6. Human-in-the-loop by design | Implemented | Approval interrupts; review queue; analyst decisions; identity edge confirmation; operator IDs; restricted default; unrestricted opt-in |
| 7. Extensibility without lock-in | Implemented | Provider adapters + BYO keys; MCP consume/expose; local API/SDK; portable bundle; declarative playbooks; no proprietary dataset dependency |
| 8. OPSEC and safety at harness layer | Implemented with limits | Scope/authorization; passive default; redaction/retention labels; prompt-injection isolation; secret handling; env-scrubbed MCP processes; docs guidance for Docker/bubblewrap (automatic sandbox orchestration not built) |

### §6 Design pillars
- **6.1 Research map:** typed nodes/edges + validation + multiple UI views + identity workflow — done.
- **6.2 Case/evidence store:** event sourcing, content-addressed snapshots, portability, first-class analyst decisions — done.
- **6.3 MCP gateway/registry:** consume MCP, expose Scout MCP server, manifests, policy decisions, budgets — done.
- **6.4 Agent runtime:** single loop, checkpoint/replay, run/branch IDs, approvals, untrusted-output grounding, parallel fork/merge branches — done; autonomous subagent spawning not built as a separate scheduler (parallel branches are operator-driven).
- **6.5 Interfaces:** core API/SDK, CLI, MCP server, web canvas/views, JSON/Markdown/HTML/PDF exports — done.
- **6.6 Evaluation/observability:** run traces, replay, benchmark, diagnostics, metrics — done; public external leaderboard/publication pending.
- **6.7 Security/policy/OPSEC:** passive default, scope/auth, injection isolation, secrets outside prompts/logs, configurable redaction/retention labels, no anonymity claim, human accountability — done with limitations noted in §5.

### §10 Roadmap phases
- **Phase 0 — Foundations:** complete (schemas, event log, tool manifest/policy, decisions D1–D11 except final name D6).
- **Phase 1 — Working Harness:** complete (MCP gateway, loop, case/evidence store, API/CLI end-to-end).
- **Phase 2 — Investigate and Inspect:** complete (web UI map/evidence/review, report exports + source appendix/run log, replay/diff, benchmark baseline).
- **Phase 3 — Depth and Distribution:** local scope implemented — 3 vertical playbooks, MCP server exposure + API/SDK, local team roles/approvals, additional model providers + Docker deployment; fully free/open decision recorded. Remaining open: final product name (D6), license file choice; hosted/cloud sync and enterprise SSO/procurement intentionally out of scope of the local-first design.

### MVP acceptance criteria (all 8 pass)
1. Start case from question/selector and see research map grow — yes (API/UI/CLI/SDK).
2. Every finding links to raw evidence and originating tool call — yes (model invariant + verifier + report + tests).
3. Active/noisy tools blocked unless policy allows — yes (policy engine + approval flow + tests).
4. Same run replayable/inspectable step by step — yes (replay endpoint/UI + chain verification + diff).
5. Report exports without unsupported claims — yes (confirmed vs review vs excluded; JSON/MD/HTML/PDF tests).
6. Benchmark runs and produces scores — yes (6 tasks; all metrics 1.0/0 baseline on fixture tasks).
7. BYO LLM/provider + MCP configuration; secrets not in prompts/logs — yes (env configs, adapters, redaction tests; real third-party smoke tests need user keys/network).
8. All case data/events/evidence local; no accounts/telemetry/server storage — yes (data dir layout, diagnostics local, loopback, tests).

## 4. Verification evidence (final re-check)

Commands run in `/home/agent-nix/Programming/ScoutOSINT`:

| Check | Result |
|---|---|
| `uv run pytest` | **70 passed** at v0.1 audit; **93 passed, 1 skipped** after Next MVP A (v0.2) implementation |
| `uv run ruff check .` | All checks passed |
| `uv run ruff format --check .` | 72 files already formatted |
| `uv run mypy src tests` | Success: no issues found in 65 source files |
| `node --check src/scout/web/static/app.js` | Exit 0 (syntax valid) |
| `uv run scout demo` | Completed; event chain valid; confirmed finding + source-linked report generated |
| `uv run scout benchmark` | 6 tasks; pass rate / citation accuracy / completeness / identity accuracy / reproducibility = 1.0; false-positive rate = 0.0; mean cost $0 |
| `docker compose config` | Valid compose configuration |
| Live local server smoke (`scout serve` on port 8767) | Health OK; UI serves Team + Graph markers; provider=demo; 8 tools; 3 playbooks; owner/admin auth; 1 team member; diagnostics local-first |

## 5. Remaining open items, limitations, and deliberate non-goals

These are the reasons completion is not claimed as 100% of every long-term idea:

**Open decisions (not locked by user):**
- Final product name (D6).
- License file choice (MIT/Apache-2.0 etc.); README/docs state open-source/free intent but no `LICENSE` file was added to avoid locking an OPEN decision.

**Deliberately out of scope for this local-first product:**
- Hosted cloud service, accounts/sync server, enterprise SSO/procurement/compliance certification, team cloud sync.
- Proprietary breach/dark-web/people-search datasets and a bundled native OSINT tool catalogue (tools are user-configured MCP servers; fixture server is synthetic).
- Automatic anonymity claims (tool providers see queries; documented).
- Default full autonomy: unrestricted mode is explicit opt-in; default restricted posture keeps approvals.

**Deferred / next-hardening items:**
- TUI/desktop app surface (local API/CLI/SDK/MCP/web UI exist).
- Executable plugin/hook API; declarative playbooks + MCP adapters cover current extensibility.
- Live-web benchmark tasks and externally published benchmark methodology/results (hermetic fixture benchmark exists).
- ML-based identity-resolution scoring; current identity workflow uses entity nodes, candidate `same_as` edges, analyst decisions, and benchmark gold-match accuracy.
- Per-tool rate-limit enforcement: rate-limit metadata is in manifests/config, while runtime currently enforces global run budgets (`max_tool_calls`, tokens, cost, seconds, steps).
- Automatic retention deletion: retention policy is recorded/labelled per evidence; deletion is manual/export-based, not auto-purged to avoid breaking provenance.
- Automatic container/OS sandbox orchestration for MCP servers: env scrubbing + timeout/output caps + Docker/bubblewrap guidance exist; not all servers are auto-sandboxed.
- Real third-party provider/MCP integration tests require user API keys/network; offline tests use mock transports and the fixture server.
- Visual headless-browser E2E tests are not present; UI is verified via API tests, static feature-surface assertions, JS syntax check, and served-page smoke checks.
- Web UI injects the owner token into the loopback-served page for local single-user convenience; local member tokens are used via API/SDK/CLI clients.

## 6. How to run

```bash
cd /home/agent-nix/Programming/ScoutOSINT
uv sync --dev
uv run scout serve --host 127.0.0.1 --port 8765
# open http://127.0.0.1:8765
```

Offline demo / benchmark / MCP server / CLI examples are documented in [`../README.md`](../README.md) and [`deployment.md`](./deployment.md).
