# Validation Status and Plan

This document separates what has actually been verified locally in the repository
from what still requires real users, credentials, paid accounts, or external
review. Nothing in this file is fabricated interview data or an external score.

## Scope and status

- **Validation date:** 2026-12-20
- **Base commit:** `1a98382` plus the current `feat/ops-ci-release` branch
- **Validation type:** local desk validation, hermetic CI/packaging checks, and
  documented prior-art comparison. **No** buyer interviews, paid competitor
  account trials, live provider-key runs, or external benchmarks were performed
  in this branch.
- **Responsible use:** any future live validation must be lawful, authorized,
  passive/prefer public sources, respect provider terms, and avoid private or
  sensitive personal data.

## Desk validation completed

### Prior art / competitor research

The project previously documented desk comparison against public prior art;
this branch verified those references remain reflected in the code and docs:

| Prior art | What was compared | Evidence in repo | Limits |
| --- | --- | --- | --- |
| [OpenOSINT](https://github.com/OpenOSINT/OpenOSINT) (v2.42.0, commit `2d35a8db` per README) | OSINT tool coverage/labeling and passive-by-default gating; Scout keeps its own schemas, policy/evidence flow, and runtime | `README.md`, `src/scout/osint_mcp/`, `src/scout/osint_tools/`, `tests/test_osint_mcp.py`, `tests/test_osint_ecosystem.py` | Desk/code comparison only; no direct hands-on session against a live OpenOSINT deployment was recorded here |
| [Aether](https://github.com/fknMega/Aether) | Identity-centric graph encoding: selector shapes, status rings, neighborhood focus, inspector UX; Scout does not auto-fetch remote images/favicons | `README.md`, `src/scout/identity.py`, `src/scout/runtime/diagram.py`, `src/scout/web/static/js/diagram.js`, `tests/test_identity.py`, `tests/test_link_chart.py` | Desk/design comparison only; no quantified external score or hands-on Aether benchmark was recorded |
| [Frangelbarrera/osint-agent-skills](https://github.com/Frangelbarrera/osint-agent-skills) (commit `5d4bc7bcc6f611c7361998ed50826727ad422e14` per `skills.json`) | MIT-attributed OSINT tradecraft distilled into the built-in skills pack | `src/scout/knowledge/skills.json`, `src/scout/knowledge/__init__.py`, `tests/test_osint_skills.py` | Methodology pack attribution only; not a competitor feature score |

No external score, market-share claim, user quote, or competitor price was
collected or invented.

### Local capability verification

Verified locally on this branch with code/tests and local builds:

- **Hermetic correctness and quality:** pytest covers domain contracts, case
  store/event hash chains, policy engine and approvals, URL risk/SSRF, MCP
  gateway/cache/sandbox, web/DNS/OSINT tools with mocked HTTP, active-opt-in
  behavior, attachments/static analysis, identity matcher/link chart, claims,
  dossiers/PDF, retention/backup/verify, API/SDK/MCP server, chat sessions,
  UI static assets/forbidden labels, providers, benchmarks, and skills.
- **Benchmark baselines:** hermetic suite has 9 built-in tasks plus policy,
  injection, and adversarial identity checks; fixture-fallback live suite has 3
  tasks with cache/snapshot reuse. Current local hermetic metrics are summarized
  in [BENCHMARK.md](BENCHMARK.md) (all deterministic quality checks `1.0`,
  synthetic fixture only).
- **External task-file workflow:** `load_benchmark_tasks` rejects missing
  provenance, duplicate IDs, unknown playbooks, and positive tasks without gold
  metadata; both suites record provenance in results; CLI `--tasks` is wired.
- **Packaging/build:** `uv build` produces wheel + sdist; `scripts/check_release.py`
  verifies archive contents, version consistency, entry points, static assets,
  and isolated wheel import. `scripts/check.sh` runs the local check suite.
- **Container config:** `docker compose config -q` validates Compose, Dockerfile
  builds with `LICENSE`/`README.md`/`pyproject.toml` + `src`, non-root user and
  health endpoint smoke are covered by CI workflow steps.
- **Operational docs:** `CONTRIBUTING.md`, `SECURITY.md`,
  `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, `ARCHITECTURE.md`, `BENCHMARK.md`,
  `RELEASING.md`, issue forms, PR template, Dependabot, CI, and manual release
  artifact workflow are present and consistent with code paths.
- **Final local check results:** `pytest` 339 passed, 1 skipped (opt-in real
  provider smoke test), 1 dependency deprecation warning; `ruff check`,
  `ruff format --check`, strict `mypy src tests`, `node --check` for all static
  JS, static asset/forbidden-substring test, `docker compose config -q`,
  Docker image build plus `/api/health` container smoke test, and
  `scripts/check_release.py` (`uv build` wheel/sdist verification and isolated
  wheel import) all passed locally. CI workflow YAML was parsed with `yq`.

### Not verified / requires user input

- **No buyer/analyst interviews** were conducted; there is no interview evidence,
  quote, pricing feedback, or demand estimate in this repository.
- **No paid competitor accounts** were purchased or logged into; no hands-on
  competitor feature matrix or pricing/limits comparison was performed here.
- **No real provider keys/LLMs** were used. Hermetic tests use
  `DemoProvider`/`ScriptedProvider`. Real model quality, latency, cost, tool
  calling, JSON repair behavior, and refusal/safety behavior remain unmeasured.
- **No real-world live-web benchmark** was run against live targets. Fixture
  fallback (`tools_source: "fixture-fallback-offline"`) is an offline smoke test,
  not real-world evidence.
- **No independent security audit, accessibility/usability study, or legal/ToS
  review** was performed. Threat-model review and sandbox behavior were verified
  by code/tests, not external audit.
- **Product naming/trademark** (`Scout AI` / `ScoutOSINT` working names) is still
  open per README.

## Validation plan for the user

Run these in order; record raw notes/results in a private file and only commit
redacted, synthetic, or provenance-tagged artifacts.

### Phase 0 — Reproduce local baseline (no keys, safe)

```bash
uv sync --frozen
scripts/check.sh
scripts/check.sh --release
docker compose config -q
docker build --tag scout-osint:local .
```

- Confirm hermetic tests, lint/format/type/JS, static asset check, release
  artifact verification, and container build/health smoke pass.
- Confirm `uv run scout benchmark` reports 9/9 tasks passing with the documented
  baseline in [BENCHMARK.md](BENCHMARK.md). Treat this as plumbing regression, not
  real-world accuracy.
- **Pass signal:** reproducible green checks and artifacts without network/provider
  keys (Docker build may need registry access to pull `python:3.12-slim`).

### Phase 1 — Real provider and authorized live tool validation (user keys)

Use a temporary data directory and authorized public targets only:

```bash
export SCOUT_DATA_DIR=/tmp/scout-validation
export SCOUT_LLM_PROVIDER=openai
export SCOUT_LLM_BASE_URL=...
export SCOUT_LLM_MODEL=...
export SCOUT_LLM_API_KEY=...
uv run scout doctor
uv run scout serve --host 127.0.0.1 --port 8765
```

1. Configure a provider profile (test/smoke endpoint) and apply the `web` and
   `dns` MCP templates (and `osint` only if you have lawful provider keys such as
   Shodan/VirusTotal/HIBP and accept their terms).
2. Run 3–5 small authorized public investigations (e.g. an organization's public
   domain, a public project/profile). Verify evidence retention, citation
   validity, cost/time accounting, tool error handling, approval gates in
   restricted mode, and injected project instructions in fixture/lab only.
3. Run `uv run scout benchmark --suite live` twice with the same cache dir;
   confirm snapshot manifests/bundles and cached/live ratios. Record provider
   model, tool config shape (never keys), target authorization basis, metrics,
   costs, latency, and observed failures.
4. Test failure/negative cases: missing API key, upstream timeout, bad URL/SSRF
   attempt, restricted-mode active tool approval, unreachable/MCP failure, and
   retention/prune + `scout verify` on synthetic data.
5. **Pass signal:** citations valid, no secret leakage in logs/API/exports,
   approvals enforced, errors degradable/clear, and costs/latency within your
   acceptable threshold. Record actual numbers; do not extrapolate from fixture
   baseline.

### Phase 2 — Buyer/analyst interviews (user-led, no fabricated data)

Recruit 5–10 target practitioners (OSINT analysts, security researchers,
investigators/verifiers, due-diligence teams) through the user's network or
communities. Use 30–45 minute semi-structured interviews; record anonymized notes
only with consent.

Suggested questions:

- What investigation workflow do you run today (sources, tools, chat/AI use,
  spreadsheets/notes), and where do you lose time?
- How do you capture sources/provenance and verify claims today? What breaks
  when handing work to a reviewer/client/court?
- What would make an AI-assisted OSINT harness trustworthy enough to use (local
  data, registered tools, approvals, exports, replay, model choice)?
- Which sources/playbooks are must-have vs nice-to-have? What would you refuse
  to use?
- How do you handle authorization/scope, privacy, OPSEC, and provider terms?
- Would you self-host/local-run it, Docker, CLI, MCP into an existing agent?
  What deployment/OS constraints matter?
- What would you pay for (individual, team, support/policy packs) and what
  would trigger a pilot? What is the biggest objection?

Capture a table of role/context, recurring pain, current spend/tools, must-have
gaps, objection, pilot interest, and consent/redaction status. **Do not commit
identifiable quotes without permission or invent missing data.** Decision
criteria: recurring high-severity pain across multiple interviews, clear
must-have gap Scout already or cheaply addresses, and at least a few pilot
candidates willing to trial with synthetic/redacted data.

### Phase 3 — Competitor hands-on validation (only with lawful/paid accounts)

1. List the direct set: Open-source agents (OpenOSINT, Aether) and commercial
   OSINT platforms for which the user has paid/trial accounts and permission.
2. Run the **same** 3–5 authorized public tasks and the same evaluation rubric:
   tool coverage, evidence retention/citation export, identity graph/relationship
   review, policy/approvals/audit/replay, model/provider choice, local deployment
   and data control, setup time, learning curve, pricing, limits, and ToS
   constraints.
3. Record product/version/plan/date and exact observed evidence. Do not publish
   screenshots containing others' PII or account data; keep credentials out of
   the repo and logs. Do not convert desk impressions into numeric scores
   without a documented rubric and session notes.

### Phase 4 — Community/live benchmark expansion

1. Author 5–10 authorized, passive/public live tasks covering domain,
   company/registry, person/username, and negative cases.
2. Fill the `provenance` block (`source`, `license`, collector/date,
   `ground_truth_method`, notes) per [BENCHMARK.md](BENCHMARK.md); include only
   data you can redistribute.
3. Validate with `uv run scout benchmark --tasks <file>` (hermetic/sanity) and
   with your authorized live provider/tools; record results with snapshot
   provenance and caveats. Keep private caches out of git.

### Phase 5 — Security, usability, and legal review

- Re-run `SCOUT_RUN_REAL_PROVIDER_SMOKE=1` (if configured) and review
  [SECURITY.md](SECURITY.md) with a fresh adversarial eye; test backup/restore/
  verify, redacted exports, attachment sandbox if Docker/bubblewrap is available,
  and MCP sandbox/placeholder behavior.
- Test the UI with keyboard-only navigation, screen reader/reduced motion, and
  narrow viewports; note browser/accessibility issues.
- Ask the user/legal reviewer to confirm provider terms, target authorization
  assumptions, data retention/privacy obligations, and whether the working
  product name is acceptable/trademark-clear.

### Phase 6 — Release readiness (user/maintainer actions)

- Confirm product name, version bump, `CHANGELOG.md`, README final rewrite (links
  to root docs), and any license/attribution updates.
- Ensure CI is green on the release commit; run `scripts/check.sh --release`;
  build/tag/publish only through the maintainer process in
  [RELEASING.md](RELEASING.md).
- Record any remaining known limitations honestly in release notes; do not
  represent synthetic fixture benchmark results as real-world validation.
