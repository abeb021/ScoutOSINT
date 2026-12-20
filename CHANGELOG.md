# Changelog

All notable changes to ScoutOSINT are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project aims to
follow [Semantic Versioning](https://semver.org/) (pre-1.0: minor versions may
include breaking changes).

## [Unreleased]

### Added

- **UI routing, themes, live updates, and analyst UX:** History-API SPA routes
  and server deep-link fallback (`/cases/...`, `/search`, `/watchlists`),
  first-class light theme + persisted theme toggle, authenticated SSE live
  event streaming with polling fallback, cross-case global search overlay with
  grouped results/highlighting, branch diff/merge/conflict panel, timeline
  filters, evidence comparison, bulk review actions, keyboard shortcuts, and
  full ARIA/focus/responsive/contrast polish.
- **Local watchlists/monitoring:** persistent `watchlists.json` store with
  atomic writes, deterministic evidence/findings/entities change detection,
  change/run history, opt-in scheduler (`SCOUT_WATCHLIST_INTERVAL_SECONDS`),
  API/SDK/CLI management, `/watchlists` UI, and backup/restore allowlist.
- **Search, streaming, branches, pagination, migrations:** full-text search
  service/API/SDK/CLI, SSE event-stream endpoint, branch diff/merge conflict
  detection + selective node/edge merge policies, backward-compatible cursor
  pagination across core list endpoints, and SQLite schema v2 migration
  runner/indexes.
- **Identity/media workflow:** entity update/delete/merge APIs, SDK and MCP
  tools, audit events (`NODE_UPDATED`, `NODE_REMOVED`, `EDGE_REMOVED`,
  `ENTITY_MERGED`), UI edit/delete/merge modals, authenticated SSRF-safe
  raster media proxy/cache with LRU eviction and frontend blob loading, and
  selector-family shapes in the research-map entity graph.
- **OSINT/photo extensions:** Censys Platform v3 (`CENSYS_API_TOKEN` /
  `CENSYS_ORG_ID`) with legacy v2 fallback, URLScan lookup, keyless GDELT news
  search, local reverse-image link builder, pure-Python bounded photo
  EXIF/GPS metadata extraction, and `scout doctor` optional CLI availability/
  version/install-hint checks.
- **Runtime/onboarding:** zero-friction first-run auto-seed of the keyless
  `web` template and `web-local` fallback, explicit `scout init`, tool result
  status classification (`ok` / `partial` / `error`), opt-in periodic
  retention pruning with tombstones (`SCOUT_AUTO_PRUNE_EXPIRED`), and
  cancellation/recovery lifecycle hardening.
- **CI, release, and docs:** GitHub Actions CI + manual release-check
  workflows, SHA-pinned actions, `scripts/check.sh --release`,
  `scripts/check_release.py` wheel/sdist verification, `CONTRIBUTING.md`,
  `SECURITY.md`, `CODE_OF_CONDUCT.md`, `RELEASING.md`, `BENCHMARK.md`,
  `ARCHITECTURE.md`, `VALIDATION.md`, root issue/PR templates, Dependabot,
  provenance-tagged external benchmark task files (`scout benchmark --tasks`),
  and focused local validation pilot results in `validation/`.
- **Benchmarks/checks:** expanded hermetic suite (9 tasks) with adversarial
  identity false-match guard and metric, plus live fixture-fallback baseline
  documentation and 430 passing tests / 15 opt-in skips.

### Changed

- Docker build copies `LICENSE`; package metadata declares MIT; README rewritten
  around current features, quickstart, docs, OSINT tools, and security posture.
- Tests/typing fully green: `mypy src tests` zero errors, ruff/format and JS
  syntax checks clean.

### Security

- Host-header allowlist middleware + `no-store` index responses to block
  DNS-rebinding token exposure; nonce-based CSP and security headers across UI/
  reports/SVG/raw downloads; raw evidence always served as sandboxed attachment
  downloads.
- Hardened bubblewrap/Docker sandboxes: minimal read-only system mounts, private
  namespaces, capability drops, scrubbed env, non-root container execution and
  network restrictions.
- MCP tool argument JSON-Schema validation and input/output/protocol size caps;
  connect-time DNS-pinned SSRF-safe HTTP transport for web/media/photo fetches;
  bounded external OSINT HTTP/CLI streams; atomic `0600` secret/state writes and
  `0700` data/case dirs; provider/model/error redaction hardening; case-bundle
  import and backup restore integrity/size/path/symlink protections; API body
  size caps; provider-model RBAC hardening; release wheel zip-slip protection.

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
