# Changelog

All notable changes to ScoutOSINT are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project aims to
follow [Semantic Versioning](https://semver.org/) (pre-1.0: minor versions may
include breaking changes).

## [Unreleased]

### Added

- GitHub Actions CI workflow running Ruff lint/format, strict mypy, hermetic
  pytest, static asset/forbidden-substring checks, JavaScript syntax checks, and
  a Docker Compose config/build/health smoke test.
- Manual release artifact workflow and `scripts/check_release.py` to build and
  verify wheel/sdist contents without publishing; `scripts/check.sh` local check
  runner.
- Root community/operations documentation: `CONTRIBUTING.md`, `SECURITY.md`,
  `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, `RELEASING.md`, `BENCHMARK.md`,
  `ARCHITECTURE.md`, and `VALIDATION.md`; GitHub issue forms, PR template, and
  Dependabot configuration.
- External benchmark task files with required provenance metadata (`source`,
  `license`, and optional collector/date/ground-truth notes), accepted by both
  hermetic and live-web suites and the `scout benchmark --tasks FILE` CLI.
- Additional hermetic benchmark tasks for company and domain negative/empty
  cases plus an adversarial identity false-match guard check and
  `adversarial_check_pass_rate` metric.
- Benchmark UI metric label for adversarial check rate.

### Changed

- Docker build now copies `LICENSE` alongside `pyproject.toml` and `README.md`
  for consistent package metadata.

### Security

- No security fixes in this unreleased docs/CI/benchmark batch; see the
  repository security policy for private reporting.

## [0.1.0] - 2026-12-20

Initial working local MVP+ release.

### Added

- Local-first FastAPI + self-contained static web chat workspace with sessions,
  streaming follow-ups, artifacts pane (Dossier, Research map, Link chart,
  Evidence, Approvals, Runs & replay, Report, Benchmark, Team), approvals,
  provider/model selector, MCP tool manager, dark responsive UI, keyboard/ARIA
  accessibility, reduced-motion support, and resizable panes.
- Evidence-first research map and verification: typed nodes/edges, evidence-ID
  citations, deterministic lexical claim-evidence verifier, confidence
  vocabulary, dossier/report exports (JSON, Markdown, HTML, pure-Python PDF),
  playbooks (`person_username`, `company_registry`, `domain_infrastructure`),
  and curated MIT-attributed OSINT skills pack.
- Identity-centric relationship graph and link chart: typed identity fields
  (`username`, `email`, `phone`, `organization`, `location`, `profile_url`,
  `photo_url`/`avatar_url`, `platforms`, status, confidence, evidence IDs),
  selector-family shapes, status rings, photo/initials cards, force/column
  layouts, pan/zoom/filters/inspector, evidence-linked `same_as` review, and
  JSON/Markdown/Mermaid/SVG exports.
- Planner → Executor → Verifier → Reporter runtime with checkpoint/resume,
  bounded planner JSON repair/retry, transient provider retries, context
  compaction, pause/cancel/steer, parallel run branches with fork/inspect/merge,
  per-run budgets, and deterministic local fallback planner.
- Hash-chained append-only event log with cursor pagination, replay/diff,
  content-addressed evidence blobs, local diagnostics JSONL, backup/restore/
  verify, retention pruning with tombstones, and redacted case export/import.
- MCP-native tool boundary: stdio JSON-RPC gateway with manifests/schema/output
  validation, sandbox modes (`direct`, `bubblewrap`, `docker`),
  placeholder-only env resolution, URL risk assessment, per-tool policy
  allow/ask/deny rules, rate limits, circuit breakers, and approval gates.
- Built-in MCP servers: public web + passive infrastructure (`web`), passive
  DNS/email-auth/WHOIS (`dns`), passive-by-default OSINT ecosystem (`osint`)
  with active CLI tools gated behind explicit opt-in, hermetic test fixture
  server, and Scout-as-MCP-server for other MCP clients.
- Provider adapters for OpenAI-compatible endpoints (DeepSeek, OpenRouter,
  Ollama, vLLM, etc.), OpenCode Go API/legacy command bridge, Anthropic
  Messages API, deterministic local planner, and local provider profiles with
  write-only secrets (`provider_secrets.json`, mode `0600`).
- Local team RBAC (`admin`/`analyst`/`viewer`) with hashed tokens in
  `team.json` (mode `0600`), local API token, Python SDK, and `scout` CLI.
- Attachments stored content-addressed with static risk analysis and opt-in
  isolated Docker/bubblewrap sandbox command execution.
- Benchmarks: hermetic rendered fixture suite with policy/injection checks and
  live-web-style suite with snapshot caching, evidence manifests, case bundles,
  and identity/citation/policy/injection/error/traceability/cost/latency
  metrics.
- Dockerfile (non-root user, localhost-bound Compose example, `/data` volume)
  and MIT License.

### Security

- Passive-by-default OSINT tools, restricted-by-default policy with approval
  gates, SSRF-safe public fetcher, prompt-injection isolation for evidence,
  redaction presets, and key redaction in logs/errors.

[Unreleased]: https://github.com/abeb021/ScoutOSINT/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/abeb021/ScoutOSINT/releases/tag/v0.1.0
