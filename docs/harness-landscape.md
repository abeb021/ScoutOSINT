# Scout AI / ScoutOSINT — Harness Landscape & Engineering Conclusions

> **Status:** Working research note  
> **Last updated:** 2026-12-19  
> **Purpose:** Compare how existing agent harnesses are built and turn those observations into concrete constraints/adjustments for Scout. This is engineering-stack/architecture research, not market/competitor analysis (see [`research.md`](./research.md)).  
> **Companion docs:** [`gap-and-goals.md`](./gap-and-goals.md), [`mvp-plan.md`](./mvp-plan.md)

> **Caveat:** Closed-source harness internals are inferred from shipped packages, public docs, and public rewrites. Specific language claims can drift; verify against upstream repositories/docs before citing externally. The broad architectural pattern is what matters for Scout.

---

## 1. Stack comparison by category

| Category | Examples | Typical stack / approach |
|---|---|---|
| Coding-agent CLIs / TUIs | Claude Code, Gemini CLI, Codex CLI, OpenCode, Goose, Aider | Claude Code and Gemini CLI: TypeScript/Node; Codex CLI: Rust (originally TS); Goose: Rust; OpenCode: TypeScript with some Go/native components; Aider: Python |
| IDE-embedded agents | Cline, Roo Code, Continue | TypeScript VS Code extensions |
| Autonomous software/research agents | OpenHands, SWE-agent | Python backend; OpenHands adds TypeScript/React UI and Docker sandbox runtime |
| Agent frameworks | LangGraph, PydanticAI, CrewAI, AutoGen, OpenAI Agents SDK, Claude Agent SDK | Python primarily; LangGraph and both SDKs also ship TypeScript implementations |
| TypeScript agent frameworks | Mastra, Vercel AI SDK, OpenAI Agents JS, Claude Agent SDK TS | TypeScript/Node |
| MCP ecosystem | Official MCP SDKs | TypeScript and Python are the main SDKs; Go, Rust, Java/Kotlin, C#, Ruby, Swift also exist |
| Provider routing | LiteLLM, OpenRouter-style proxies | Python library/proxy or hosted gateway; OpenAI-compatible HTTP interface is the common denominator |

**Broad split:** TypeScript/Node for CLIs, TUIs, and UIs; Python for orchestration, research, and evaluation; Rust/Go where sandboxing, speed, or single-binary distribution matter. Most harnesses are polyglot even when they present as one language.

---

## 2. Common patterns across harnesses

1. **Local client/server split.** A CLI/TUI or web UI talks to a local backend over HTTP/OpenAPI/JSON-RPC or an event stream.
2. **Provider adapter layer.** Multiple model providers via abstractions or OpenAI-compatible endpoints; keys come from env/config, not prompts.
3. **MCP as a tool bus.** Harnesses consume MCP servers and some expose themselves as MCP servers later. Tools are validated/allowlisted and schemas enforced.
4. **Permission modes + sandboxing.** Approval prompts, allowlists, auto-approve modes, read-only/plan vs write/execute modes, container/OS sandboxing (Docker, OS sandboxes), git worktrees for isolated file edits.
5. **Session/state persistence.** Coding harnesses commonly use append-only JSONL transcripts or local files for session history/resume/compaction; SQLite is used by some for indexes/settings/queues. A linear transcript is enough for chat-like sessions.
6. **Declarative extensibility.** Config files, declarative skills/commands/playbooks, and later plugin hooks — not hardcoded workflows.
7. **Separate eval layer.** Benchmark/eval runners typically live in Python even when the product harness is TypeScript/Rust.
8. **Local observability and run control.** Trace/status/resume/inspect tooling, structured logs, interruption/cancel/steer, context limits and compaction.
9. **Packaging ergonomics.** One-command local launch is expected; single-binary Rust/Go tools optimize distribution, while TS/Python tools rely on package managers/uv/pipx/npm.
10. **Built-in vs pluggable tools.** Coding harnesses ship built-in file/shell tools plus MCP/plugin tools. Scout deliberately avoids a bundled external OSINT tool catalog, but still needs internal case/map/evidence operations exposed to the planner.

---

## 3. Conclusions for Scout

1. **Stack direction is validated; no major change.**
   - Keep **Python core** (FastAPI, Pydantic v2, official MCP Python SDK, OpenAI-compatible adapter), **SQLite (WAL) + content-addressed local evidence files**, **local API first**, and a **thin TypeScript web UI later**.
   - Optional later: small Rust/Go helper binary for sandboxed process isolation if needed; do not rewrite the core for MVP.

2. **SQLite is a deliberate, justified deviation from coding-harness JSONL transcripts.**
   - Coding harnesses optimize for file edits/terminal execution and linear chat session history.
   - Scout’s differentiator is typed research map + evidence provenance + policy/audit/benchmark; that warrants structured relational storage.
   - Still borrow JSONL ergonomics: monotonic event sequence, easy JSONL export/streaming, append-only log, large raw outputs in blob files.

3. **Autonomy needs concrete permission modes and granular tool policy.**
   - Mature harnesses expose modes + per-category rules + sandbox boundaries, not just one approval switch.
   - Scout should define restricted (default), unrestricted (opt-in), and later plan/passive-only, plus per-tool allow/ask/deny rules combined with passive/active/noise class and budgets.

4. **Separate internal case tools from external MCP tools.**
   - Internal case tools: research-map reads/writes, evidence lookup, recording gaps/contradictions, proposing findings, requesting approval.
   - External MCP tools: user-configured, fully policy-governed, schema-validated, isolated. This preserves the non-goal of bundling an OSINT tool catalog while keeping the agent loop operable.

5. **Provider adapters must be capability-aware and auditable.**
   - Contract includes capability flags (tool calling, structured/JSON-schema output, streaming later, usage/cost reporting, context limits), timeouts/retries, normalized errors, and redacted raw request/response logging.
   - Keep MVP to one OpenAI-compatible implementation; OpenCode bridge/native adapters later.

6. **Approval interrupts should coexist with run lifecycle control.**
   - Add pause/cancel/resume/checkpoint and steering (at least cancel + checkpoint-resume basics for MVP), token/context budget guards, and compaction-summary events linked to source events.

7. **MCP servers are untrusted code.**
   - Treat every configured server as potentially hostile: process isolation (Docker/bubblewrap where practical), env allowlisting/scrubbing, cwd/path restrictions, timeouts, output caps, schema validation, and no broad host mounts/Docker socket.

8. **Event API should support cursor/streaming from the start.**
   - Monotonic `seq` + `after_seq` pagination now; optional SSE for live UI later. Avoid WebSocket complexity unless required.

9. **Local observability and diagnostics are table stakes.**
   - Structured local logs separate from the authoritative event log, with `case_id`, `run_id`, `tool_call_id`, model latency, tokens, cost, errors; no telemetry.

10. **Playbooks/config stay declarative and versioned first.**
    - Versioned validated YAML/JSON with questions, policy defaults, and report template. No executable playbook plugins in MVP.

11. **Benchmark consumes exported event traces.**
    - Score citation accuracy, false positives, completeness, reproducibility, plus tool calls/latency/cost from run traces. Keep synthetic/fixture tasks for deterministic MVP baselines.

12. **Do not copy coding-harness behaviors that conflict with Scout.**
    - Avoid JSONL-only case storage, bundled external OSINT tools or file-shell-centric defaults, generic graph/framework abstractions instead of OSINT semantics, auto-approving active/noisy OSINT actions for convenience, and cloud/telemetry defaults.

---

## 4. Changes to fold into the MVP plan

**Before/at implementation (no stack change):**
- Concrete permission modes + per-tool rules + MCP server isolation/limits.
- Internal case tools vs external MCP tools distinction.
- Capability-aware provider adapter contract + redacted turn logging.
- Run lifecycle basics (cancel/pause/resume/steer) + context/token budget + compaction event design.
- Event sequencing/cursor API for replay and live UI; trivial JSONL export.
- Local diagnostics/run trace inspection.
- Versioned declarative playbook format with policy/report metadata.
- Benchmark trace ingestion + cost/latency metrics.

**Post-MVP / optional:**
- SSE/WebSocket live streaming refinement.
- Advanced context compaction.
- Native provider adapters / OpenCode bridge.
- Executable plugin API.
- Sandbox helper binary (Rust/Go) if process isolation needs it.
- Exposing Scout as an MCP server to other clients.
- TUI thin client over the local API.

These adjustments are incorporated into [`mvp-plan.md`](./mvp-plan.md).
