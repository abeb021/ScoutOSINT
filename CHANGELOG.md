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
  `ARCHITECTURE.md`, root issue/PR templates, Dependabot,
  provenance-tagged external benchmark task files (`scout benchmark --tasks`),
  and local validation pilot artifacts in `validation/`.
- **Optional encrypted case databases:** `SCOUT_DB_PASSPHRASE` opens case
  databases through SQLCipher (AES-256) with immediate wrong-passphrase errors;
  `scout encrypt --yes` and `scout decrypt --yes` migrate a data directory in place
  with atomic replacement and validation; export/import, backup/restore, and
  `scout verify` remain compatible. Scope is database-only — evidence blobs stay
  plaintext `0600` files and this is documented in `SECURITY.md`.
- **Signal-weighted identity resolution & pivot engine:** catalogued
  strong/medium/weak/negative signals, noisy-OR combination, negative
  subtraction, multiplicative path decay, rarity weighting, Jaro-Winkler +
  Soundex fuzzy matching with ASCII-fold/token-coverage safeguards, and
  per-signal candidate explanations; optional dHash avatar correlation with
  degenerate rejection plus `POST /api/cases/{id}/entities/{entity_id}/avatar-hash`
  / SDK compute-and-store support; pure bounded `PivotEngine` (hard depth
  ceiling 3, decayed threshold, normalized dedupe, bounded permutations,
  interactive approval callback); deterministic target classifier with API,
  SDK, and `scout classify` CLI.
- **Expanded OSINT + intel MCP tools:** OSINT server now exposes 27 tools
  (22 passive default, 1 opt-in on-chain, 4 active opt-in) adding local
  OpenSanctions screening, OCCRP Aleph public search, opt-in EVM/ENS on-chain
  lookup (Etherscan v2, ENS, Chainalysis oracle, OpenSanctions wallet screening,
  local labels, bounded 1-hop exposure), website profile, HTTPS security
  posture, offline phone parsing, and bounded RSS/Atom; new `intel` server
  exposes 9 tools (Tranco rank, URLhaus, Gravatar, PGP, mail/BIMI profile,
  website fingerprint, keyed on-chain scam reports, active-gated handle presence
  and public-target TCP port check) with `intel-sources` template and no bundled
  datasets/secrets.
- **Polite fetching & prompt-injection boundaries:** two-lane fetcher
  (`direct`/crawl-lane `robots.txt`), per-host rate limiting, bounded shared
  per-server TTL cache, safe XML parser rejecting DTD/entity declarations;
  planner state wrapped in per-request random-nonce untrusted-data delimiters
  with delimiter scrubbing and deterministic report source/risk assembly;
  web MCP server reuses one fetcher so cache/rate limits span calls.
- **Harness fixes from case review:** failed/error tool calls (HTTP 404/502,
  MCP `isError`, validation/gateway errors) are persisted as bounded redacted
  citable error evidence with tool metadata/arguments; lexical claim verifier
  expands bounded shorthand ranges/lists, derives grounded counts from
  allowlisted JSON list lengths (e.g. `7 selectors checked`), and adds
  conservative registration/expiration/redaction/find morphology; cross-run
  content fingerprinting ignores volatile fetch timestamps and reuses existing
  evidence IDs/blobs/nodes for identical tool-call results while still executing
  tools fresh (changed results store new evidence), and planner state exposes
  bounded `existing_evidence`; dossier filters irrelevant/errored-provider search
  hits from profiles, tracks snippet/live-page provenance and stale-snippet
  hints, flags mirror/unverified sources, and dedupes sources by sha256; entities
  gain optional `platform_evidence` mappings through API/service/engine/report/
  dossier, and reports expose confidence-vs-review-status breakdowns.
- **Watchlist false-positive gating, notifications & deploy scripts:**
  canonical/volatile-field-aware snapshots, unavailable-source (failed/partial/
  denied tool) suppression of false removals, last-completed baseline gating,
  opt-in contentless Telegram/SMTP change notifications (`SCOUT_NOTIFY_*`,
  target name + "changed" only), and systemd/cron/Windows deployment templates
  under `deploy/`.
- **Benchmarks/checks:** expanded hermetic suite (9 tasks) with adversarial
  identity false-match guard and metric, plus live fixture-fallback baseline
  documentation, Node `node:test` JS unit/module checks, static asset checks, and
  release metadata/version consistency checks in `scripts/check_release.py`
  (including all packaged static CSS/JS assets and MCP `serverInfo` versions).
- **Frontend deslop and re-audit fixes:** removed product-facing synthetic/demo
  labels from the static UI, deduplicated shell/workspace/graph/diagram markup and
  styles, tightened labeled harness controls/modal/shortcut/accessibility
  semantics, normalized dark/light tokens and reduced-motion behavior, and fixed
  frontend state/error/refresh issues (stale selections, modal request-token
  races, provider/report/benchmark loading states, menu/delivery/error states).
- **Role-aware UI and UI audit polish:** viewer/analyst/admin role helpers and
  read-only states/notices, admin-only settings/MCP/team/import/provider controls
  and team tab, backend error-detail surfacing, compact `include_checkpoint=false`
  run refreshes, hidden dossier/diagram/identity dirty-slice gating with
  single-flight refresh and flush-on-open, failed provider model-load retry, SSE
  terminal reconnect suppression, compact report/evidence render signatures,
  humanized status/watchlist labels, and friendly MCP sandbox labels.

### Changed

- **Final audit integrations:** streamed/spooled request bodies (1 MB spill
  threshold with replay reuse and hard size caps) plus streamed/file-backed case
  imports, exports, backups, and raw evidence/attachment blob responses without
  buffering full payloads; bounded LRU/count/character/TTL caches across stores,
  map projections, evidence fingerprints/verified text, search corpora/queries,
  dossiers/reports, embedding/media, and diagnostics; centralized
  `scout.__version__` version sources for API/health, MCP servers/gateway, and
  engine parser fallback; shared per-case loop-agnostic SSE `CaseEventHub`
  (single store subscription, per-loop waiters, threadpool-offloaded callbacks,
  bounded shared terminal-run cache); role-aware UI with compact
  `include_checkpoint=false` runs and hidden-slice gating; and explicit container
  remote-UI opt-in (`SCOUT_ALLOW_REMOTE_UI=1`/`--allow-remote-ui`) with
  loopback-only Compose publishing.
- **UI smoothness, mobile, and frontend foundation:** keyed chat-message
  reconciliation and per-panel render-signature caching reduce polling/SSE DOM
  churn; requestAnimationFrame-throttled drag/scroll/timeline updates; passive
  diagram pointers; standardized motion tokens with hover-jitter/brightness-filter/glow-shadow
  removal and expanded reduced-motion coverage; dynamic visualViewport height
  sync, safe-area insets, 44px coarse-pointer targets, 16px mobile inputs,
  momentum/overscroll-contained panes, on-screen keyboard-safe delivery menu,
  touch-safe resizers, and preserved flat 3-dots/non-selectable mobile Enter
  newline fixes. Converted static JS files to explicit ES modules with one
  `app.js` entry (`package.json`, `jsconfig.json`, `scripts/check_js_modules.mjs`,
  Node `node:test` unit tests, optional `tsc` JSDoc check) with no runtime build
  step; added compositor-friendly refresh/signature optimizations for chat,
  map/graph, diagram, runs, evidence, review, dossier, and CSS rendering.
- **Performance: store, search, dossier/report, media, and watchlists:** per-case
  reused SQLite connection + lock and incrementally maintained research-map
  projection cache; engine step query/revision optimizations; bounded
  process-local search corpus/prefix/query caches validated by case revisions
  with TTL/invalidation; revision-keyed dossier and non-recording report caches;
  bounded `read_prefix` evidence previews/dossier loads and single-scan
  report/event chain assembly with blob-existence memoization; media proxy
  per-URL flight coalescing, lazy DNS validation on cache hits,
  digest-deduplicated disk LRU index, and atomic metadata updates; optimized
  identity candidate matching and deterministic blocking; watchlist store id
  indexes/batched single-write fsync persistence with snapshot/diff computation
  and notifications outside the watchlist lock.
- **Performance: SSE streaming and API async handling:** per-case event
  version/subscriber notifications and asyncio wake-ups replace hot SSE polling
  (with fallback poll for cross-process writes), bounded event batches and cached
  terminal-run checks, threadpool offload for blocking API handlers, and compact
  run-list projection via `include_checkpoint=false`.
- **CI/build/deploy hardening:** digest-pinned multi-arch container base/uv
  images, `uv lock --check`, frozen syncs, full-SHA-pinned GitHub Actions with
  Node.js 24 set up before the single pytest run (including static/
  forbidden-substring tests) and JS checks, Dockerfile without a hardcoded
  `--allow-remote-ui` (Compose and CI opt in explicitly with
  `SCOUT_ALLOW_REMOTE_UI=1` while publishing loopback only), hardened non-root
  read-only Compose container with limits/tmpfs/no-new-privileges/log rotation,
  hardened systemd unit (UMask `0077`, Protect*/capability restrictions), cron
  `umask 077`, Windows ACL guidance, and deployment docs covering env-file
  `0600`/directory `0700`, lock semantics, and container opt-in.
- Docker build copies `LICENSE`; package metadata declares MIT; README rewritten
  around current features, quickstart, docs, OSINT tools, and security posture.
- Tests/typing fully green: `mypy src tests` zero errors, ruff/format and JS
  syntax/module/unit checks clean.

### Fixed

- **Runtime lifecycle and reliability hardening:** single-writer advisory data
  lock shared by the service and CLI maintenance flows; idempotent bounded
  shutdown (`SCOUT_SHUTDOWN_TIMEOUT_SECONDS`) with cancel/join, in-flight
  mutation/restore quiescence, deferred resource/lock release, and late-write
  suppression; gateway reload ref-counting/deferred close and MCP child/container
  cleanup; restore gates (`begin_restore`/`finish_restore`/`abort_restore`) that
  quiesce schedulers/auto-prune/active runs, block all mutating service paths,
  close cached stores, snapshot and swap files, reload state, roll back both
  references and disk snapshot on failure, and restart schedulers only if they
  were running; conditional terminal/approval/cancellation writes removing
  concurrent race overwrite paths; stale WAL/SHM/journal cleanup and staged-DB
  integrity validation on restore; data integrity fixes for
  attachments/evidence blobs/pruning checkpoints; atomic benchmark result/state
  writes; resilient watchlist/team/provider config writes and corrupt-store
  handling; SDK `SCOUT_DATA_DIR` default token path and explicit token-path
  precedence.
- **Restore, lock, MCP reload, and readiness hardening:** data-directory-anchored
  lock file `<data_dir>/.scout-lock` (`0600`, no-follow directory descriptor)
  with gap-free ancestor pre-creation handoff (independent of `TMPDIR`/systemd
  `PrivateTmp`/bind mounts/path aliases; blocks first-time restore/startup races
  without creating absent targets on validation failure); live backups use
  SQLite backup-API snapshots and exclude sidecars while restore rejects sidecar
  entries; `scout verify` runs read-only under the lock without migrations and
  closes stores; legacy raw-key migration requires the lock and invalidates
  cached stores; MCP gateway save/delete/reload atomically roll back both gateway
  and config on post-swap failure; `/api/health` returns 503 while degraded,
  stopping, closed, or restoring.
- **Frontend correctness fixes:** re-audit corrections for stale async state,
  render signature invalidation, modal request tokens, evidence/review actions,
  watchlists, search/diagram/map refresh behavior, provider testing/loading
  states, and accessible error/empty states.

### Security

- Optional SQLCipher at-rest encryption for case databases (`SCOUT_DB_PASSPHRASE`,
  `scout encrypt --yes`/`decrypt --yes`) with wrong-passphrase validation and
  atomic migration; evidence blobs remain plaintext `0600` (documented residual
  scope).
- Per-request random-nonce untrusted-data boundaries around planner state plus
  delimiter scrubbing; deterministic report sources/citations/risk reasons;
  safe XML parsing rejecting DTD/entity declarations; direct/crawl-lane
  `robots.txt` enforcement, per-host rate limits, and bounded fetch caching.
- On-chain lookup, active handle presence, and port checks are hidden/refused by
  default; port checks refuse non-public targets; optional external datasets are
  never bundled/auto-downloaded and licensing notices are returned (OpenSanctions
  CC-BY-NC 4.0).
- Contentless watchlist notification API structurally passes only target name +
  "changed"; failures are swallowed without leaking content or credentials.
- Failed tool-call error evidence is bounded (<=16 KB) and redacted before blob/
  event retention, including sensitive argument-key redaction; cross-run dedup
  fingerprints redacted stored content and ignores only volatile fetch metadata.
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
- **SQLCipher standard KDF and legacy migration:** passphrase databases now use
  SQLCipher's PBKDF2-HMAC-SHA512 passphrase KDF with header-stored parameters;
  legacy raw-key databases are verified and transparently migrated; `scout
  encrypt --yes`/`decrypt --yes` enforce confirmation and integrity-checked
  atomic migration.
- **Access/auth/cache hardening:** constant-time token comparisons safe for
  Unicode/oversized inputs, wildcard `SCOUT_ALLOWED_HOSTS=*` rejected/ignored,
  interactive API docs disabled by default (`SCOUT_ENABLE_API_DOCS=1` opt-in, SPA
  fallback 404s), `/api/*` `Cache-Control: no-store` except media, and admin-only
  config/diagnostics/MCP-config/team/verify routes.
- **MCP server gating and sandbox defaults:** `scout mcp-server` read-only by
  default via `--allow-write`/`SCOUT_MCP_ALLOW_WRITE`, separate
  `--allow-unrestricted`/`SCOUT_MCP_ALLOW_UNRESTRICTED` gate, per-call approval
  credential via `SCOUT_MCP_APPROVAL_TOKEN`, and `SCOUT_MCP_OPERATOR` attribution
  (default `mcp-operator`); new MCP configs default to bubblewrap without
  network, Docker execution is non-root/read-only with resource/PID limits and
  network `none` unless opted in, templates declare modes explicitly, and
  child/container exit cleanup is hardened. MCP stdio reader uses a bounded
  64-line/4 MB queue with overflow termination, dotted/ambiguous server IDs and
  duplicate tool/manifest collisions are rejected, and config validation/API
  masking rejects literal secrets and non-empty secret placeholder defaults.
- **XML/SSRF and outbound HTTP hardening:** safe XML parsing rejects
  DTD/entity declarations and encoding mismatches with size/element bounds;
  URL/SSRF validation and connect-time DNS pinning cover redirects,
  provider/profile endpoints, on-chain/intel helpers, RSS, media, and fetches;
  public outbound HTTP tools share a default `{80,443}` port policy at URL and
  connect-time validation (configurable web-fetch allowlist); provider,
  embedding, and model-listing URLs are validated and use DNS-pinned transports
  rejecting private/non-public DNS while allowing explicit loopback local
  providers; trusted RPC/ScamSniffer URLs validate scheme/credentials while
  allowing localhost/private gateways; provider/embedding clients disable
  redirects/proxy env trust, bound response bodies, and redact API keys from
  errors.
- **Tool argument redaction and diagnostics:** persisted tool-call arguments,
  approvals, evidence metadata, checkpoints, model-turn excerpts, and failed-tool
  error evidence are redacted/bounded; pending raw approval args stay in a
  per-CaseStore/per-run bounded LRU/TTL in-memory cache cleared on cancel, deny,
  completion, close, or restore (never reused across restored stores);
  completed-call cache keys use HMAC-SHA256 (`SCOUT_TOOL_CALL_HMAC_KEY` optional);
  local diagnostics JSONL redacts sensitive fields/strings and truncates
  oversized fields before writing.
- **Retention, redacted export, backup/restore, and SMTP hardening:** redacted
  exports are metadata-only with omitted blobs, redacted metadata keys/values and
  free-form operator fields, shape-validated protected structural fields with
  collision-safe key suffixes, recomputed self-consistent event chain, and
  detailed `REDACTION_NOTICE.txt`; retention pruning preserves immutable event
  history/findings/notes, deletes only unreferenced blobs (attachments retained),
  scrubs checkpoint excerpts/completed-call entries and watchlist
  snapshots/change diffs, clears dossier/report/search/map/fingerprint/verified-
  evidence caches, and purges only owned/referenced media cache entries (legacy
  unassociated entries fall back to cutoff eviction); backup restore validates
  full archive/configs/staged SQLite databases, rejects sidecars, stages/commits
  per-file with rollback and stale sidecar removal; watchlist SMTP requires
  STARTTLS except implicit TLS on port 465 and aborts safely on failure.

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
