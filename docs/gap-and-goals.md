# Scout AI / ScoutOSINT — Gap, Goals & Product Context

> **Status:** Concept + local product concept implemented across phases (local harness, UI, MCP server, SDK, playbooks, team roles, branches, benchmark, Docker) 2026-12-19; product name/license still open  
> **Last updated:** 2026-12-19  
> **Working directory:** `/home/agent-nix/Programming/ScoutOSINT` (docs only; no code yet)  
> **Working names:** Scout AI, ScoutOSINT — final name not decided  
> **Document purpose:** Canonical context for future sessions so the project is not reduced to “another OSINT app.”

---

## 0. How future agents should use this document

Read this before proposing architecture, features, positioning or implementation.

- Treat this as the current source of project intent until the user supersedes it.
- Items marked **OPEN** are not decided. Ask before locking them in.
- **Scout AI is a harness/runtime for AI-driven OSINT investigations.** It is not a generic OSINT tool directory, people-search site, data broker or another packaged “AI OSINT app.”
- **Scout is independent of any existing packaged OSINT agent.** No third-party OSINT app is a base, dependency, fork target or required integration. Scout operates at the harness layer.
- Prefer decisions that strengthen the OSINT-specific harness: research state, provenance, policy, reproducibility, MCP interoperability and evaluation. Engineering conclusions from other harnesses are recorded in [`docs/harness-landscape.md`](./harness-landscape.md) and reflected in [`docs/mvp-plan.md`](./mvp-plan.md).

---

## 1. One-line vision

**Scout AI is the OSINT harness for people who already have an AI: plug in your own model/agent (OpenCode, DeepSeek, OpenAI-compatible, Anthropic, etc.) and give it real MCP tools, a research map, evidence, policy gates and a dossier workflow — so the agent stops inventing tools and starts doing grounded investigations.**

> **Credo:** *AI agents are already a powerful OSINT tool in the right hands—but it felt like digging with a stick. This is the shovel you were looking for.*

The product is the investigation environment — not the underlying datasets, not the individual OSINT tools, and not another bundled agent. The user brings the AI; Scout provides the shovel: real registered tools, schema/policy governance, research state, evidence provenance, navigation/dossier, replay and evaluation. An agent may only call tools exposed by the registry; it never hallucinates tool capabilities or runs unregistered actions.

---

## 2. Problem

General-purpose AI agents can already call tools through MCP and summarise search results. What they lack for real OSINT work is an environment that:

1. **Models the investigation**, not just the chat.
2. **Keeps evidence and claims connected** so conclusions can be checked.
3. **Governs tool use** according to authorization, scope, noise, cost and risk.
4. **Makes runs reproducible and auditable**.
5. **Measures whether the investigation was any good**.

Without that, AI OSINT degrades into “plausible-sounding research” with links attached: difficult to verify, difficult to hand over, difficult to repeat and risky to act on.

---

## 3. The Gap

### 3.1 What exists today

| Category | Examples | What they solve | What they leave open |
|---|---|---|---|
| Enterprise OSINT / CTI suites | Maltego, Recorded Future, Flashpoint, Babel Street, Fivecast, Penlink, Blackdot, Social Links, Skopenow | Data access, link analysis, monitoring, compliance, enterprise workflows | Expensive, closed, app-centric; AI is an add-on; hard to extend or embed |
| AI-native investigation workspaces | Nexus, Sixtyfour, Intrace, DeepState | Natural-language research, cited findings, case reports | Closed products, limited extensibility; few expose a general harness for arbitrary tools/models |
| Packaged open-source OSINT agents | Aether, SpiderFoot | Ready-made agent + bundled tools, local execution | Applications, not harnesses; fixed tool sets; limited policy/eval/team orchestration layers |
| General agent frameworks | LangGraph, PydanticAI, OpenAI Agents SDK, Claude Agent SDK | Tool calling, graphs, memory, deployment primitives | No OSINT semantics: no evidence model, research map, OSINT tool metadata or domain evaluation |
| Horizontal AI research | ChatGPT, Claude, Gemini, Perplexity Deep Research | Fast open-web synthesis | No persistent case state, provenance discipline, policy gates, replay or domain benchmark |

### 3.2 Unmet needs Scout AI should own

1. **Research map, not just an entity graph.**  
   Existing graphs mostly answer “who/what is connected to whom.” Investigators also need “what question are we answering, what did we test, what supports or contradicts it, and what is still missing.”

2. **Evidence-grade provenance.**  
   Every finding must resolve to raw tool output or a retained source snapshot: URL, timestamp, hash, tool call, inputs and parser version. AI synthesis is a lead to verify, not proof.

3. **MCP tool governance.**  
   A tool registry where each MCP server/tool declares input schema, passive/active/noise level, cost, rate limit, auth, retention implications and output handling — enforced by policy before the model can call it.

4. **Reproducibility and audit.**  
   Event-sourced runs, checkpoints, replay, diffs between runs and a clear record of why an action was taken.

5. **Evaluation.**  
   A benchmark for citation accuracy, false positives, identity resolution, completeness, time-to-result and cost. “Evidence-first” must be measured, not claimed.

6. **Human-in-the-loop by design.**  
   Approval gates for active/noisy/expensive actions, identity matches and actionable conclusions; a review queue for analyst decisions.

7. **Extensibility without lock-in.**  
   Model-agnostic, bring-your-own keys/models, tools added through MCP or adapters, open interfaces, portable case/evidence formats.

8. **OPSEC and safety at the harness layer.**  
   Scope and authorization boundaries, passive-by-default posture, PII/retention controls, prompt-injection isolation, sandboxing and secret handling.

---

## 4. What Scout AI Is — and Is Not

| Scout AI **is** | Scout AI **is not** |
|---|---|
| An OSINT-specific AI harness/runtime | A chat UI around web search |
| A research-map and evidence system | Just an entity/link-analysis graph |
| An MCP client and MCP server | A bundle of hardcoded OSINT tools |
| A policy and orchestration layer for agents | A generic agent framework with OSINT branding |
| A reproducible, auditable investigation workspace | A one-shot report generator |
| A model-agnostic, extensible platform | A reseller of one proprietary data source |
| Analyst augmentation | An autonomous system that declares people guilty, fraudulent or attributable |

---

## 5. Target Users — Primary ICP Decided

**Primary ICP (decided 2026-12-19): OSINT analysts.**

OSINT analysts/investigators run the open-source harness themselves and bring their own LLM provider (for example OpenCode or the DeepSeek API) and their own tool keys.

The earlier “developers building OSINT agents” framing was rejected: a harness is already an agent minus the model, and Scout's users are analysts using that harness with their own LLM provider.

Other segments remain secondary candidates, not the initial focus:

| Segment | Why they might need it | What they care about |
|---|---|---|
| OSINT analysts / investigators in SMB security, risk or legal teams | Enterprise suites are expensive; generic AI lacks evidence discipline | Fast setup, defensible reports, price, audit trail |
| Fraud / due-diligence teams | Repeatable research across people and companies | Source coverage, review workflow, reproducibility |
| Investigative journalists / researchers | Need to verify claims and show their work | Provenance, exports, privacy, low cost |
| Developers building OSINT agents | Need a harness instead of rebuilding orchestration, policy and evidence plumbing | API/SDK, MCP, extensibility, docs |
| Law enforcement / public sector | Need auditability and policy controls | Compliance, deployment, chain of custody, procurement |

**D3 (decided 2026-12-19): First vertical playbook — person/username.** The MVP demo, tests, and benchmark anchor around investigating a person or username from a seed selector.

---

## 6. Core Design Pillars

### 6.1 Research Map

A typed graph of the investigation itself:

- **Nodes:** `Question`, `Hypothesis`, `Lead`, `Entity`, `Evidence`, `Finding`, `Contradiction`, `Gap`, `Report`
- **Edges:** `supports`, `contradicts`, `derived_from`, `investigated_by`, `same_as (candidate)`, `answers`, `raises`
- **Views:** research DAG, entity graph, timeline, evidence table, open-questions queue

Design rule: a `Finding` must link to `Evidence`; an unsupported claim is a `Hypothesis` or `Lead`, never a `Finding`.

### 6.2 Case and Evidence Store

- Event-sourced case log: every agent action, tool call, result, decision and approval is appended, never overwritten.
- Content-addressed evidence snapshots: raw tool output and/or retained page content with timestamp, source URL, hash and tool-call ID.
- Case data is portable and exportable.
- Analyst decisions (confirm/reject/needs-review) are recorded as first-class events.

### 6.3 MCP Gateway and Tool Registry

- **Consume** MCP servers through a single gateway; support native adapters where MCP is insufficient.
- **Expose** Scout itself as an MCP server so other agents/clients can drive it.
- Tool manifest fields: ID, description, input/output schema, passive/active/noise classification, cost model, rate limits, auth requirements, data-retention notes, expected latency, parser/output validator.
- Policy engine decides: allowed, needs approval, denied, or budget-exceeded.
- Budgets for tool calls, tokens, money and time.

### 6.4 Agent Runtime

Start with one clear loop:

**Planner → Executor → Verifier → Reporter**

- The planner maintains the research map and chooses the next question/lead.
- The executor calls governed tools and records evidence.
- The verifier checks claims against evidence, flags unsupported conclusions, contradictions and gaps.
- The reporter produces a source-linked brief/report from confirmed findings only.

Runtime requirements:

- Checkpointing and replay.
- Run and branch IDs.
- Human approval interrupts.
- Parallel branches/subagents only after the single-agent loop is reliable.
- Every model output is treated as untrusted until grounded in tool output or human confirmation.

### 6.5 Interfaces

Product form is decided (D2): an open-source harness with a web UI first; a TUI or fuller app may come later. The web UI is backed by the local harness (local API/backend), with no server-side user-data storage (D4).

Interface build order is decided (D10): **local API first** as the primary contract; the CLI and thin web UI consume that local API. The web UI remains the first human-facing surface in the MVP; a TUI/full app can come later. No canvas UI before the schema, event log, and policy engine are stable.

Interface candidates:

1. Core API/SDK and schemas.
2. CLI for power users and automation.
3. MCP server for use inside other AI clients.
4. Web canvas for the research map, evidence drawer and review queue.
5. Export: JSON plus human-readable PDF/HTML with source appendix and run log.

### 6.6 Evaluation and Observability

- Trace every run: tool calls, latency, cost, model turns, approvals, failures.
- Benchmark suite from day one.
- Metrics: citation accuracy, false-positive rate, identity-resolution precision/recall, completeness, time-to-result, cost per case, reproducibility across runs.
- Publish methodology if Scout is open or developer-facing.

### 6.7 Security, Policy and OPSEC

- Passive-by-default tool posture; active/noisy tools require explicit enablement and/or approval.
- Scope and authorization captured per case.
- Prompt-injection isolation: retrieved content is evidence, never instructions.
- Secrets stored outside prompts; per-case credential boundaries.
- Configurable retention and redaction.
- No claim of anonymity: tool providers see queries.
- Human accountability for conclusions and actions.

---

## 7. Differentiation

| Compared with | Scout’s difference |
|---|---|
| Packaged OSINT agents (e.g. Aether, SpiderFoot) | Scout is the harness others plug tools/models into, not a fixed app with a bundled tool list. It is independent of those projects; no dependency or integration is assumed. |
| General agent frameworks | Scout owns OSINT semantics: research-map schema, evidence model, tool risk metadata, policy gates, evaluation and report formats. |
| AI-native investigation products | Scout is model-agnostic, extensible and portable; it does not force one closed workflow or proprietary dataset. |
| Enterprise OSINT/CTI suites | Scout is modular and accessible, with bring-your-own data/keys, rather than a large data-and-licence bundle. |
| General chat/deep-research tools | Scout provides persistent investigation state, traceable evidence, replay, policy and measurable quality. |

**Moat hypothesis:** the research-map/evidence schema, policy model, evaluation benchmark, integrations and workflow playbooks — not the raw tool wrappers, which are replaceable.

---

## 8. Product Principles

1. **Evidence over assertions.** No claim without a traceable source or explicit “unverified” status.
2. **The map is the product.** Chat is one interface; the persistent research state is the core.
3. **Policy before power.** Capability is gated by scope, noise, cost and risk.
4. **Replayable by default.** If it cannot be inspected or reproduced, it is not a finished run.
5. **Model-agnostic and MCP-first.** Avoid lock-in to one LLM provider or tool vendor.
6. **Human judgment is explicit.** Identity matches and actionable conclusions need confirmation.
7. **Measure quality publicly.** Benchmarks and failure cases beat marketing claims.
8. **Composable, not bloated.** Ship a small number of excellent primitives rather than 100 shallow tools.

---

## 9. Non-Goals for v1

- Building proprietary breach, dark-web or people-search datasets.
- Shipping a large catalogue of native OSINT tools.
- Supporting every OSINT use case or every vertical at once.
- Fully autonomous investigations without human review.
- Enterprise procurement/compliance certification before product-market fit.
- Becoming a generic agent framework for non-OSINT work.
- Building a polished canvas UI before the schema, event log and policy engine are stable.
- Using or forking an existing packaged OSINT agent as the core.

---

## 10. MVP and Staged Roadmap (Hypothesis — OPEN to revision)

### Phase 0 — Foundations

- Finalise the research-map schema and evidence model.
- Define the immutable event/run log.
- Define the tool manifest and policy rules.
- Initial user/ICP, product form, first playbook (person/username), stack/storage, and interface order are decided (D1–D5, D10); only the final product name (D6) remains OPEN among the original decisions. Implementation plan: [`docs/mvp-plan.md`](./mvp-plan.md).

### Phase 1 — Working Harness

- MCP gateway with tool registry, budgets and passive/active policy.
- Single-agent loop: planner → executor → verifier → reporter.
- Case/evidence store with source-linked findings.
- One CLI or API workflow that runs end-to-end.

### Phase 2 — Investigate and Inspect

- Research-map UI with evidence drawer and review queue.
- Report export with source appendix and run log.
- Run replay and diff.
- Benchmark suite with baseline results.

### Phase 3 — Depth and Distribution

- Vertical playbooks/skills (e.g. person/username, company/registry, domain/infrastructure).
- MCP server exposure and public API/SDK.
- Team collaboration, roles and approvals.
- Additional model and deployment options.
- Decide open-source vs commercial/open-core model.

### MVP acceptance criteria

- A user can start a case from a question or selector and see the research map grow.
- Every finding links to raw evidence and the tool call that produced it.
- Active/noisy tools cannot run unless policy allows it.
- The same run can be replayed or inspected step by step.
- A report can be exported without unsupported claims.
- The benchmark runs and produces scores.

---

## 11. Success Metrics

- **Trust:** percentage of report claims backed by verifiable evidence; false-positive rate on benchmark tasks.
- **Quality:** identity-resolution accuracy, completeness against gold answers, contradiction/gap detection.
- **Efficiency:** time and cost per investigation vs manual baseline.
- **Reproducibility:** same case state can be replayed; reruns produce traceable differences.
- **Adoption:** number of cases per user, tool/playbook usage, retention.
- **Extensibility:** time to add a new MCP tool or playbook without core changes.

---

## 12. Competitive Context (Brief)

Scout should track these categories, not copy individual apps:

- **Enterprise suites:** Maltego, Recorded Future, Flashpoint, Babel Street, Fivecast, Penlink, Blackdot, Social Links, Skopenow, ShadowDragon.
- **AI-native workspaces:** Nexus, Sixtyfour, Intrace, DeepState, Y2.
- **Packaged open-source agents:** Aether, SpiderFoot — prior art showing demand for local/agentic OSINT; not dependencies.
- **General agent runtimes:** LangGraph, PydanticAI, OpenAI Agents SDK, Claude Agent SDK — potential implementation substrates; Scout’s value must sit above them.
- **Horizontal AI:** ChatGPT, Claude, Gemini, Perplexity Deep Research — commoditize generic summaries; Scout must win on state, provenance, policy and evaluation.

Market signals to remember:

- Agentic AI and MCP are becoming baseline capabilities in incumbent products.
- Evidence handling, auditability and human review are the main trust differentiators.
- Buyers face both data overload and data scarcity; curation and verification matter.
- Pricing is split between low-cost self-serve tools and expensive enterprise suites, leaving room for a transparent mid-market/developer offering.
- A public, reproducible benchmark is rare and would be a strong signal.

---

## 13. Open Questions / Decision Log

Decisions recorded 2026-12-19.

| ID | Question | Status | Notes |
|---|---|---|---|
| D1 | Who is the primary user/ICP? | DECIDED | OSINT analysts; they run the open-source harness themselves with their own LLM provider (e.g. OpenCode, DeepSeek API) and tool keys. “Agent developers” framing rejected. |
| D2 | Is Scout an open-source harness/SDK, a product with UI, or open-core? | DECIDED | Open-source harness first with a web UI; TUI/full app possible later. Fully free/open (D7). |
| D3 | What is the first vertical playbook? | DECIDED | Person / username; anchors MVP demo, tests, and benchmark |
| D4 | What is the initial deployment model? | DECIDED | Fully local for now; no server-side user-data storage. Open source. |
| D5 | What language/stack and graph/event storage? | DECIDED | Best-practice harness stack: Python core (FastAPI, Pydantic, official MCP Python SDK, OpenAI-compatible adapter), SQLite event log + content-addressed local evidence files, JSON export. TypeScript web UI later. See `mvp-plan.md`. |
| D6 | What is the product name? | OPEN | Scout AI vs ScoutOSINT vs other. Name undecided, but positioning must make clear it is an agentic harness for OSINT. |
| D7 | Business model? | DECIDED | Fully free/open |
| D8 | Data strategy? | DECIDED | Bring-your-own keys; no proprietary data in v1 |
| D9 | Default autonomy level and approval gates? | DECIDED | Configurable as in other harnesses: either fully autonomous or restricted from specific tools/actions |
| D10 | What is the first interface? | DECIDED | Local API first as primary contract; CLI and thin web UI consume it. Web UI is the first human-facing surface in the MVP. |
| D11 | How do LLM providers plug in? | DECIDED | Provider adapter interface in core + one OpenAI-compatible adapter first (base URL/model/key; covers DeepSeek API, OpenRouter, Ollama, etc.). OpenCode can be added via an adapter/bridge later. |

---

## 14. Anti-Patterns / Ways Scout Could Fail

- Becoming another app with 20 bundled tools and no general harness.
- Building a generic agent framework and calling it OSINT-specific.
- Starting with the UI before the schema, evidence model and policy engine exist.
- Treating an entity graph as sufficient; ignoring the research reasoning map.
- Letting the LLM summarise without evidence links or verifier checks.
- Promising “autonomous investigations” before evaluation and policy are mature.
- Building data collection before knowing the user and workflow.
- Copying any competitor’s product surface rather than building the missing layer.
- Locking Scout to one model provider, one MCP client or one proprietary data source.

---

## 15. Glossary

- **Harness:** The runtime/environment around a model: tools, state, policy, memory, orchestration, observability and evaluation.
- **MCP (Model Context Protocol):** Standard interface for exposing tools and data to AI clients. Scout should both consume and expose MCP.
- **Research map:** Typed graph of questions, hypotheses, leads, evidence, findings, contradictions and gaps that records how an investigation was conducted.
- **Evidence:** Raw, retained output from a tool or source, with provenance and timestamp.
- **Finding:** A claim supported by one or more evidence items and accepted by the analyst.
- **Gap:** A question the available evidence could not answer.
- **Playbook / Skill:** A reusable OSINT workflow or investigation procedure.
- **Run / Replay:** One execution of the agent against a case, with an event log that can be inspected and replayed.

---

## 16. Market References (for future research)

These informed the gap analysis; they are competitors/adjacent references, not dependencies:

- Maltego pricing and products — https://www.maltego.com/pricing/
- Nexus agentic OSINT — https://nexus-osint.ai
- Sixtyfour research agents and RECON benchmark — https://sixtyfour.ai/ and https://sixtyfour.ai/research/recon
- Recorded Future MCP — https://www.recordedfuture.com/blog/mcp-intelligence-layer
- Blackdot State of OSINT 2025 coverage — https://securitybrief.co.uk/story/osint-investigators-battle-data-glut-scarcity-with-ai
- DeepState local-first workspace — https://getdeepstate.app
- Aether open-source desktop agent — https://github.com/fknMega/Aether

A wider competitor scan is saved alongside this document in [`docs/research.md`](./research.md).
