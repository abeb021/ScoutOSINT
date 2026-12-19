# Scout AI / ScoutOSINT

Open-source agentic harness for OSINT investigations: an investigation environment where AI agents plan, execute, verify, and document investigations across MCP tools, with every claim mapped to evidence and every action auditable.

> **Status:** concept / pre-build. This repository currently contains planning docs and the initial domain-contract scaffold. The final product name is not decided (Scout AI and ScoutOSINT are working names).

## Documentation

- [`docs/gap-and-goals.md`](docs/gap-and-goals.md) — canonical product intent, gap, goals, principles, open decisions
- [`docs/mvp-plan.md`](docs/mvp-plan.md) — MVP scope, stack, architecture, milestones, acceptance criteria
- [`docs/harness-landscape.md`](docs/harness-landscape.md) — engineering research from other agent harnesses and adopted adjustments
- [`docs/research.md`](docs/research.md) — wider market/competitor scan
- [`AGENTS.md`](AGENTS.md) — workspace and agent-box context

## Core principles

- **Local-first:** no hosted backend, accounts, telemetry, or server-side storage. Case data and evidence stay on the user's machine.
- **Bring-your-own keys:** users configure their own LLM provider and tool credentials.
- **Evidence over assertions:** a `Finding` must link to `Evidence`; unsupported claims are `Hypothesis` or `Lead`.
- **Policy before power:** passive-by-default tools; active/noisy/expensive actions require explicit enablement or approval.
- **Replayable and auditable:** append-only event log, content-addressed evidence snapshots, inspectable runs.
- **Model-agnostic and MCP-first.**

## Development

Requires Python 3.12+ and `uv`.

```bash
uv sync --dev
uv run pytest
uv run ruff check .
uv run mypy src tests
```

Current package layout:

```text
src/scout/
  domain/   # Pydantic contracts for research map, evidence, events, tools, policy
tests/
  domain/   # invariant and schema tests
```
