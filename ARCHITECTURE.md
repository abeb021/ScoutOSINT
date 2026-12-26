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
| `src/scout/domain/` | Strict Pydantic contracts: `case`, `events`, `evidence`, `research_map` (nodes/edges/identity entities including optional `platform_evidence`), `tools` (manifests/classes/noise/rate limits), `policy` (autonomy/rules/decisions), `attachment`, `export`. |
| `src/scout/store/` | `StoreManager` + per-case `CaseStore` (SQLite WAL with reused RLock-guarded connection and optional SQLCipher via `SCOUT_DB_PASSPHRASE`; read-only verify-only opens avoid migrations), append-only hash-chained events with ordered out-of-lock subscriber notifications, incrementally maintained research-map projections with cache invalidation, branches/forks, runs/approvals, content-addressed `BlobStore` (`blobs/sha256/<prefix>/<hash>`; plaintext `0600` files), schema migrations, export/import bundles (including metadata-only redacted copies with key/value/operator-field redaction), and `encryption.py` standard-KDF SQLCipher migration helpers (`scout encrypt`/`decrypt`, legacy raw-key upgrade under the data lock with cache invalidation). |
| `src/scout/runtime/` | `ScoutService` orchestration (stable single-writer data lock, restore gates/disk snapshot rollback, bounded shutdown/quiescence, revision-keyed dossier/report caches, per-store pending-argument cache), `RunEngine` planner→executor→verifier→reporter loop with citable error-evidence retention, tool-argument redaction and HMAC cache keys, cross-run content-fingerprint dedupe and `existing_evidence` planner context, playbooks, nonce-bounded prompts/schema validation, claim verifier (shorthand ranges/lists, list-length counts, conservative morphology), dossiers, reports (JSON/Markdown/HTML/PDF) with confidence-vs-status clarity, link-chart/diagram exports, redaction, retention/prune with cache/watchlist/owned-media scrubbing, SQLite-snapshot backup/verify, watchlist snapshot/diff gating with batched atomic persistence. |
| `src/scout/policy/` | Deterministic `PolicyEngine` evaluating tool manifests against autonomy mode, explicit allow/ask/deny rules, budgets, rate limits, and URL risk reasons. |
| `src/scout/tools/` | Stdio JSON-RPC MCP `MCPGateway` (serialized requests, bounded 64-line/4 MB reader queue that terminates overflowing servers, ambiguous dotted-ID/duplicate-tool/manifest rejection), server configs and env placeholders, sandbox launch (`direct`/`bubblewrap`/`docker`; new configs default to `bubblewrap` with `allow_network=False`, Docker defaults to read-only/non-root/512 MB/1 CPU/128 PIDs/network `none` unless opted in), output schema validation/caps, circuit breakers/rate limits, `CachingMCPGateway` for reproducible live benchmarks. |
| `src/scout/providers/` | `LLMProvider` adapters: OpenAI-compatible (DeepSeek/OpenRouter/Ollama/vLLM/etc.), Anthropic Messages, OpenCode API/legacy command, deterministic `web-local`/`DemoProvider`/`ScriptedProvider` test aids, provider profiles and write-only secret storage; validated base URLs and DNS-pinned provider/embedding/model-listing HTTP clients (explicit loopback allowed for local providers). |
| `src/scout/mcp_config.py` | Local MCP server config store (`<data_dir>/mcp_servers.json`), templates, validation/testing, placeholder-only secret references; validation rejects literal secrets and non-empty secret placeholder defaults and API output masks secret values/defaults. |
| `src/scout/web_tools/` + `web_mcp/` | Public web `web_search` and SSRF-safe `web_fetch` with direct/crawl lanes, crawl-lane `robots.txt`, per-host rate limiting, bounded shared-server TTL cache, Wikipedia/Wikidata/GitHub, crt.sh, Wayback, Shodan InternetDB, RDAP IP tools and their stdio MCP server. |
| `src/scout/dns_tools/` + `dns_mcp/` | Passive DoH DNS, SPF/DKIM/DMARC, RDAP WHOIS, domain age/security profile, optional local bank-domain allowlist, and their stdio MCP server. |
| `src/scout/osint_tools/` + `osint_mcp/` | Passive-by-default OSINT ecosystem tools (RDAP, Shodan, VirusTotal, IP2Location, ipinfo, paste, GitHub, HIBP, AbuseIPDB, Censys, dorks, photo metadata/reverse links, local OpenSanctions screening, OCCRP Aleph, website profile, HTTPS security posture, offline phone parsing, RSS/Atom) plus opt-in on-chain lookup (ENS/Etherscan/Chainalysis oracle/OpenSanctions wallets/local labels) and gated active CLI wrappers (Holehe, Sherlock, Sublist3r, PhoneInfoga) in their stdio MCP server. |
| `src/scout/intel_tools/` + `intel_mcp/` | Extended source server: Tranco rank, URLhaus host reputation, hashed-email Gravatar, keys.openpgp.org PGP, mail-provider/BIMI/SPF/DMARC profile, website fingerprint (headers/tech/favicon hash/analytics IDs), keyed on-chain scam reports, and active-gated handle presence + TCP port check (public-target bounded). |
| `src/scout/mcp_fixture/` | Deterministic synthetic fixture MCP server used by hermetic tests, benchmarks, and offline demos. |
| `src/scout/mcp_server/` | Scout-as-MCP-server exposing cases, maps, runs, approvals, dossiers, diagrams, skills, entities/relationships, and benchmark runs to external MCP clients over stdio. |
| `src/scout/security/` | URL risk assessment (shorteners, raw IPs, punycode, userinfo, suspicious TLDs, dangerous extensions, non-standard ports, internal hosts), shared outbound port policy (default `{80,443}`), provider/embedding URL + connect-time DNS validation, DNS-pinned HTTP transport, bounded HTTP helpers, safe XML parsing (DTD/entity rejection), fsynced atomic file writes, sandbox env scrubbing, exclusive single-writer data-directory lock (`data_lock.py`, `<data_dir>/.scout-lock` anchored to the data-directory inode with gap-free ancestor pre-creation handoff, independent of `TMPDIR`/`PrivateTmp`/bind mounts/path aliases). |
| `src/scout/attachment_sandbox.py` | Safe attachment filename/type checks, static risk analysis (magic/type mismatch, double extensions, macro/script/executable/PDF flags, archive entries, extracted indicators), and isolated Docker/bubblewrap command execution. |
| `src/scout/identity.py`, `identity_signals.py`, `identity_images.py`, `pivot.py`, `target_classifier.py` | Signal-weighted candidate matcher (strong/medium/weak/negative catalog, noisy-OR/negatives, rarity, Jaro-Winkler+Soundex safeguards, path decay, per-signal breakdown; optional embedding), dHash avatar correlation, bounded auto/approval-gated pivot engine, and deterministic selector classifier. |
| `src/scout/benchmarks/` | Hermetic `runner.py`, live-web-style `live.py`, provenance-tagged task loading `tasks.py`. |
| `src/scout/media.py`, `search.py`, `streaming.py`, `branch_ops.py`, `pagination.py` | Authenticated SSRF-safe raster media proxy/cache; cross-case/case-scoped search; SSE event streaming; branch diff/merge conflict operations; opaque cursor pagination helpers. |
| `src/scout/runtime/watchlists.py` + `store/watchlist_store.py` + `notifications.py` | Local watchlist records, canonical/volatile-aware change detection with unavailable-source suppression and baseline gating, opt-in scheduler runner, and opt-in contentless Telegram/SMTP notifications. |
| `src/scout/api/` | FastAPI app, auth/RBAC dependencies (viewer read-only, analyst mutations, admin config/MCP/team/verify/backup/restore/provider writes/import), security middleware (Host allowlist/CSP/body caps), request models, static UI serving + SPA deep-link fallback, health/search/media/case/run/evidence/dossier/diagram/attachment/provider/MCP/team/benchmark/watchlist endpoints, `/api/health` 200/503 readiness, mutation audit middleware, restore/backup/verify maintenance routes. |
| `src/scout/web/static/` | Self-contained HTML/CSS/ES-module JS UI (no runtime build step): single `js/app.js` module entry with explicit imports, routed chat workspace + watchlists view, dark/light themes, SSE live updates (terminal reconnect suppression), global search, artifacts tabs (Dossier, Map, Link chart, Evidence, Approvals, Runs, Report, Benchmark, Team admin-only), role-aware read-only/write/admin gating with notices, hidden-tab dirty-slice gating/single-flight refresh, compact `include_checkpoint=false` runs and report/evidence render signatures, provider model-load retry, humanized status/skip labels, friendly MCP sandbox labels, identity edit/merge/media, modals, providers/MCP managers, keyed chat reconciliation/render caching, responsive/touch-safe layout and reduced-motion handling. |
| `src/scout/knowledge/` | Built-in MIT-attributed OSINT methodology skills pack (`skills.json`). |
| `src/scout/team.py` | Local member roles (`admin`/`analyst`/`viewer`) with hashed tokens in `<data_dir>/team.json` (mode 0600); owner implicit via local API token. |
| `src/scout/sdk.py`, `cli.py`, `doctor.py`, `observability.py`, `backup.py` | Local Python client SDK (honors `SCOUT_DATA_DIR` for default token path), `scout` CLI (serve/init/benchmark/mcp-server/connect/cases/runs/exports/team/diagnostics/backup/prune/encrypt/decrypt/classify; confirmed `encrypt`/`decrypt` require `--yes`), preflight doctor, field-redacted bounded JSONL diagnostics, validated atomic backup/restore/verify. |

## Runtime topology

```text
 Browser UI (static HTML/CSS/JS)          CLI / Python SDK / external MCP clients
            │  HTTP + local token                    │ HTTP / stdio
            ▼                                        ▼
   FastAPI local API (`scout.api.app`)  ◄──►  ScoutService (`runtime.service`)
            │                                        │
            │                                        ├─ Case stores (SQLite / optional SQLCipher + hash-chained events)
            │                                        ├─ BlobStore (content-addressed plaintext 0600 evidence, sha256 verified)
            │                                        ├─ Diagnostics JSONL / backups / exports
            │                                        ├─ Provider config + Provider adapters ──► LLM HTTP APIs
            │                                        ├─ Provider secrets (local 0600)
            │                                        ▼
            │                                 RunEngine (planner/executor/verifier/reporter)
            │                                        │  policy + URL risk + approvals
            │                                        ▼
            │                                 MCPGateway (stdio JSON-RPC)
            │                                   ├─ built-in web / dns / osint / intel / fixture MCP servers
            │                                   └─ user/third-party MCP servers (direct/bwrap/docker)
            └─ `/static` mount; index.html token injection
```

`scout serve` creates one `ScoutService` bound to a data directory (default
`~/.local/share/scout`, override `SCOUT_DATA_DIR`). The service load is protected
by a non-blocking exclusive advisory `flock` (`DataDirLock`) on
`<data_dir>/.scout-lock` (opened relative to a no-follow directory descriptor
with `O_CLOEXEC`/`O_NOFOLLOW`) so only one write-enabled service or maintenance
process owns the directory at a time across `TMPDIR` changes, systemd
`PrivateTmp`, bind mounts, and path aliases; before the directory exists a
pre-creation ancestor lock is handed off gap-free to the in-directory lock; a
second `serve`/`init`/`prune` or standalone `backup`/`restore`/`encrypt`/`decrypt`/`verify`
process is refused (`DataDirectoryLockedError`) instead of racing recovery or
mutations, and a server's own HTTP backup/restore/verify routes reuse the held lock
via a maintenance context. A gateway reload swaps server configs under a lock with
a ref-counted call proxy so background run threads keep using the old gateway until
in-flight calls finish and closure is deferred; save/delete/reload roll back both
gateway and config file on failure. `scout mcp-server` runs Scout as
a separate stdio MCP server against the same local data model, read-only by
default (write/approval/unrestricted tools require explicit flags or env
opt-ins and an approval credential; `SCOUT_MCP_OPERATOR` defaults to
`mcp-operator`).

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
     compacted context summary; the serialized state is scrubbed of delimiter-shaped
     tokens and wrapped in a fresh random-nonce untrusted-data block before being
     sent to LLM providers;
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
  runs, approvals (WAL mode; SQLCipher-encrypted when `SCOUT_DB_PASSPHRASE` is set).
- `cases/<case_id>/blobs/sha256/<prefix>/<hash>` — raw evidence bytes, verified
  by SHA-256 on read (plaintext `0600` files; not encrypted by SQLCipher mode).
- `scout encrypt --yes`/`scout decrypt --yes` migrate all case databases for a
  data dir between plaintext SQLite and SQLCipher under the data-directory lock
  (standard passphrase KDF with legacy raw-key databases verified/migrated
  transparently; preflight validation, atomic fsynced replacement, and cache
  invalidation); export bundles stay portable plaintext and import re-encrypts
  when a passphrase is configured.
- `api_token` — per-install local API token (mode 0600, injected into served
  index HTML; excluded from backups).
- `team.json` — local members/roles/hashed tokens (mode 0600).
- `providers.json`, `provider_secrets.json` — provider profiles and write-only
  local API keys (mode 0600; secrets excluded from API responses/logs/backups).
- `mcp_servers.json` — configured MCP servers (env placeholder references and
  metadata; mode 0600).
- `logs/scout.jsonl` — local diagnostic/audit log (bounded, field-redacted and
  truncated before persistence; no telemetry).
- `benchmark_results.json`, `benchmark_live_results.json`,
  `benchmarks/live_cache/` — latest benchmark results, cache, snapshot
  manifests, and case bundles.
- Export/backup zips contain case data and an integrity manifest;
  `backup.py` restores only allowlisted paths and excludes tokens/logs.
- The advisory exclusive lock is anchored to the data directory at
  `<data_dir>/.scout-lock` (file `0600`, opened relative to a no-follow directory
  descriptor with `O_CLOEXEC`/`O_NOFOLLOW`, rejecting symlink/non-owner lock
  files). Because it lives on the shared data filesystem it is independent of
  `TMPDIR`, systemd `PrivateTmp`, bind mounts, and path aliases. When the data
  directory does not exist yet, a pre-creation lock is held in a stable highest
  existing same-filesystem writable/searchable ancestor (ignoring descendant
  ownership so a root-owned writable directory such as `/tmp` stays the anchor) and handed off gap-free (acquire in-dir lock, then release
  ancestor) once the directory is created, so newly created intermediate parent
  directories cannot move or split the prelock; existing-directory acquirers
  also probe ancestor prelocks, so validation/preflight never creates the target
  and first-time startup/restore contend for the same lock. It is held by the
  single write-enabled `ScoutService` or maintenance process, with in-process
  ownership
  tracking so two services in one process also conflict. A second service on the
  same data dir is refused (`DataDirectoryLockedError`); CLI
  encrypt/decrypt/backup/restore/verify and secondary serve/init/prune processes
  acquire the same lock and fail cleanly while a server holds it. The HTTP
  backup/restore/verify routes reuse the running service's held lock through
  `data_lock.maintenance()`. Legacy raw-key migration acquires the same lock and
  invalidates cached stores before replacing a database.
- Live backups run under that lock and archive case databases as consistent
  SQLite backup-API snapshots, excluding `-wal`/`-shm`/`-journal` sidecars; `scout verify`
  opens stores read-only under the lock (no migrations) and closes them.
- Restore runs through explicit service hooks: `begin_restore()` sets a restore
  gate that blocks all mutating service paths (including team/report/import/MCP
  reload/backup/verify/media), waits for in-flight ones, stops the
  scheduler/auto-prune, cancels active runs and joins worker threads up to
  `SCOUT_SHUTDOWN_TIMEOUT_SECONDS`, closes cached SQLite stores/media cache, and
  captures a disk `DataDirRestoreSnapshot` of `cases/` plus safe top-level config.
  `restore_backup` separately validates the entire archive (allowlisted paths,
  no symlinks/traversal/duplicates, size caps, canonical config JSON, rejects
  SQLite sidecar entries, validates staged plaintext or encrypted `case.sqlite`
  databases with an integrity check) before staging and committing per-file atomic
  replacements with rollback on failure, deleting stale SQLite WAL/SHM/journal
  sidecars for restored databases, and preserving old service references.
  `finish_restore()` rebuilds and swaps stores, watchlists, team, provider
  config/store, MCP config/gateway, redactor, retention/provider settings and
  restarts schedulers/auto-prune only if they were running; any reload failure
  restores the prior refs (`abort_restore()`) and rolls back the disk snapshot.
- `ScoutService.close()` is idempotent: it sets stopping flags, cancels active
  runs, joins worker threads within `SCOUT_SHUTDOWN_TIMEOUT_SECONDS` (default
  2s) so a blocked provider cannot hang shutdown, waits for in-flight mutations
  and restores, and defers resource closing/lock release to a cleanup thread if
  work outlives the timeout (never releasing the lock while a writer can still
  run). Late worker completions check stopping flags and do not write after close.
  `/api/health` returns `503` with `ready: false` while closed, stopping,
  restoring, or non-writable.

Branches are event-log projections filtered by `branch_id`. Forking copies the
current map state into a new branch; merging applies new/updated nodes and edges
back to the main map with branch/event metadata.

## Performance, caching, and notifications

- **Store connections and map projection:** each `CaseStore` reuses one
  RLock-guarded SQLite/SQLCipher connection and transaction helper instead of
  reopening per call (explicit close/invalidate resets it); read-only listing
  construction avoids creating directories or running migrations. Research-map
  projections are cached incrementally per `(case_id, branch_id)` with node/edge
  adjacency updated on appended events and selective invalidation when relevant
  events arrive or a branch cache is cleared. `StoreManager.invalidate()` /
  service restore/close closes cached stores and clears projection caches.
- **Search caches:** search uses process-local, bounded LRU/character-budget
  caches scoped per store manager: per-case corpus documents, evidence-prefix
  reads keyed by blob path + stat signature, and query results keyed by case
  revisions with a 60s TTL. Entries are validated against per-case revision
  signatures (latest sequence + SQLite/WAL file state) so mutations are visible;
  bounded top-k ranking uses a heap and `clear_search_cache(manager)` drops all
  cached state.
- **Service dossier/report caches and bounded reads:** `build_dossier` and
  non-recording `build_report` cache results on the store keyed by
  `(case_id, branch_id, render_revision)` where the revision includes
  `latest_seq()` plus DB/WAL file mtime/size (max 8 entries, deep-copied on
  return). Evidence previews/dossiers load only bounded `read_prefix` slices
  rather than whole blobs; report generation streams events once while verifying
  the event chain and memoizes blob-existence checks.
- **Media cache and concurrency:** the media proxy keeps an on-disk bounded LRU
  cache (`media_cache/objects` + `meta`) with digest deduplication, atomic writes,
  metadata reload on external changes, and `purge_expired` for retention. Per-URL
  flight coordination coalesces concurrent fetches, cache hits skip DNS
  resolution/connect-time validation, and cache misses use the SSRF-safe
  DNS-pinned client and verification.
- **Watchlist persistence:** `WatchlistStore` maintains id indexes for
  watchlists/runs/changes, applies related record updates with a single batched
  atomic persisted write (compact JSON + fsync), and prunes history per
  watchlist; snapshot/change diff computation and user notifications happen
  outside the watchlist lock so API reads stay responsive.
- **SSE notifications and compact API payloads:** appending an event advances an
  in-process event version, notifies condition waiters, and invokes registered
  subscribers outside the store lock in order. The SSE endpoint shares one
  per-case `CaseEventHub` (keyed by case/store) across concurrent clients: one
  store subscription per case, loop-agnostic per-loop waiters woken via
  `call_soon_threadsafe`, per-client `after_seq` cursors, threadpool-offloaded
  async `fetch_events`/`terminal_check` callbacks, a bounded shared
  `(run_id, event_version)` terminal-run cache backed by indexed queries, and a
  fallback poll interval for cross-process writes; it drains event batches up to
  the batch limit and exits on terminal event/timeout/disconnect. Blocking API store/backup/import/report/export/restore operations
  run in the threadpool so `/api/health` stays responsive; run list endpoints
  accept `include_checkpoint=false` to omit large checkpoint payloads (default
  remains full) while preserving pagination/ordering; the frontend uses it for
  refresh and suppresses SSE reconnects after a terminal event.

## MCP gateway and runtime boundary

`MCPGateway` launches each configured server (typically `python -m ...` or a
third-party MCP server) over newline-delimited JSON-RPC 2.0 on stdio, sends
`initialize`/`tools/list`, and registers tool manifests with class/noise/rate
limit overrides. Server IDs containing `.` are rejected (reserved manifest
namespace separator), and duplicate tool names or duplicate/ambiguous manifests
fail connect. stdio output is read through a bounded 64-line/4 MB byte queue;
overflow or excessive unsolicited output shuts down/terminates the server, and
request/response pairs are serialized so concurrent runs cannot steal replies.
Config env placeholders (`${VAR}`, `${VAR:-default}`) resolve from the
environment; validation rejects literal secrets and non-empty secret placeholder
defaults, API output masks secret values/defaults in env/argv, and literal config
values are write-only where exposed via the API. Sandbox modes translate a server
config into direct execution, a bubblewrap command, or a Docker command with
limits/network controls. Tool results are bounded/validated against output JSON
Schema; repeated failures open a circuit breaker; per-tool rate limits and
call/usage budgets are enforced before execution. `CachingMCPGateway` hashes
`(tool_id, arguments)` to cached raw outputs for reproducible benchmark reruns.

Built-in servers are themselves stdio MCP servers, so the same boundary applies
to Scout's own web/DNS/OSINT/intel tools. Passive-by-default behavior is enforced
in the OSINT server (`--allow-active`/`SCOUT_OSINT_ALLOW_ACTIVE=1` for active
CLIs, `--allow-onchain`/`SCOUT_OSINT_ALLOW_ONCHAIN=1` for `onchain_lookup`, plus
restricted-mode policy/approvals) and the intel server
(`--allow-active`/`SCOUT_INTEL_ALLOW_ACTIVE=1` for `handle_presence` and
`port_check`).

## Evidence, verification, and reporting

- **EvidenceRecord** ties raw content (`blob_ref`/`sha256`/`size_bytes`) to
  `source_url`, `retrieved_at`, `content_type`, `tool_call_id`, `tool_inputs`,
  `parser_version`, retention metadata, and redaction names. Tokens/URLs/
  sensitive argument keys in persisted tool-call requests, approval records,
  evidence metadata, checkpoints, model-turn excerpts, and error payloads are
  redacted/bounded before storage; raw pending-approval arguments stay only in a
  per-CaseStore/per-run bounded LRU/TTL in-memory cache cleared on cancel, deny,
  completion, close, or restore, and completed-call checkpoint keys are
  HMAC-SHA256 signatures (optional `SCOUT_TOOL_CALL_HMAC_KEY`, else random per
  process).
  Failed/error tool calls (`ToolGatewayError`: HTTP 404/502, MCP `isError`,
  validation errors) persist a bounded (<=16 KB) redacted JSON error payload
  with tool metadata, error text, and bounded arguments so those outcomes are
  citable evidence.
  Cross-run dedupe fingerprints stored content after stripping volatile fetch
  envelope timestamps; an identical tool/source + arguments + fingerprint reuses
  the existing EvidenceRecord/node/blob and marks `deduplicated` /
  `reused_evidence_id` while tools still execute fresh each run. Planner state
  includes bounded `existing_evidence` summaries (latest 20 non-expired records).
- **Claim verifier** (`runtime/claim_verifier.py`) is a deterministic lexical
  grounding guard: it flags ungrounded emails, URLs/domains, handles,
  numbers/dates, and identifiers, plus low content-term overlap against cited
  evidence. It expands bounded shorthand ranges/lists (`route1-3`,
  `route1/2/3`) requiring every expanded identifier to ground, derives grounded
  counts from allowlisted JSON list fields (e.g. `selectors_checked` length 7),
  and applies conservative morphology/synonym normalization for
  registration/expiration/redaction/find forms. It is intentionally conservative
  and does not replace analyst review.
- **Dossier/report builders** aggregate the typed research map, events,
  evidence cards, queries/search trail, findings, contradictions, gaps,
  timeline, identity candidates, methodology, and limitations into JSON,
  Markdown, self-contained HTML, and pure-Python PDF exports. Sources/citations
  and risk reasons are assembled deterministically from stored evidence/map data,
  not model output. Search results are filtered by selector/target relevance
  (irrelevant/errored-provider hits are counted in methodology/limitations, not
  listed as profiles); profiles carry separate snippet/live-page provenance,
  recency and stale-snippet hints plus mirror/unverified credibility flags;
  duplicate sources/profiles are merged with all evidence IDs preserved. Reports
  expose `confidence_breakdown`/`findings_with_confirmed_confidence` alongside
  review-status counts and explain the two axes; `platform_evidence` is
  exported in entity JSON/Markdown.
- **Redaction** runs configured presets/custom regexes before evidence/log
  retention and supports redacted case export: raw evidence/attachment blobs are
  omitted, metadata keys, values, and free-form operator fields across case/
  events/evidence/attachments/runs/approvals/map are redacted (sensitive argument
  keys become `[REDACTED:sensitive_argument]`, and only shape-validated structural
  IDs/hashes/timestamps/enums/numbers are preserved with collision-safe key
  suffixes), the exported event chain is recomputed over redacted payloads so the
  archive imports/verifies as a self-consistent metadata-only redacted copy, and
  `REDACTION_NOTICE.txt` documents rules, matches, omissions, protected IDs/
  hashes, and residual limitations. Import accepts this redacted metadata-only
  bundle. Retention pruning skips cases with active runs, deletes expired
  evidence rows and unreferenced blobs (attachment-referenced blobs stay), records
  metadata-only `evidence_pruned` tombstones, scrubs run-checkpoint observation
  excerpts and completed-call cache entries referencing pruned evidence, scrubs
  watchlist run snapshots/change diffs (including derived findings/entities), and
  clears dossier/report/search/map/fingerprint/verified-evidence caches. Media
  purge removes entries explicitly owned by/referenced from pruned cases/evidence/
  URLs; legacy unassociated entries fall back to last-access cutoff eviction while
  excluding active case URLs/owners. Existing hash-chained events (including
  `evidence_stored` metadata, model-turn response excerpts, and tombstones) and
  findings/claims/notes remain as immutable derived case history until case
  deletion, so pruning is evidence erasure rather than full case erasure.
  Diagnostics JSONL entries are field-redacted/truncated before persistence, and
  diagnostics/config/MCP-config/team/verify routes are admin-gated.

## Identity graph and link chart

Identity entities are `EntityNode`s with optional typed fields (`username`,
`email`, `phone`, `organization`, `location`, `profile_url`, `photo_url`,
`platforms`, optional `platform_evidence` mapping platform -> evidence IDs,
`status`, `confidence`, `evidence_ids`). Relationships use typed
edges (e.g. `same_as`, `alias_of`, `owns`, `operates`, `works_at`, `member_of`,
`located_in`, `has_account`, etc.) with evidence links/confidence. Selector
families encode shape (identity circle, infrastructure square, artifact/photo
diamond, contact triangle, unknown hollow) and status drives ring/strike/hatch
semantics in the UI.

`identity.py` scores candidate pairs with a structured signal breakdown:
catalogued strong/medium/weak/negative signals combine via noisy-OR with
weighted negative subtraction, strength scaled by rarity/entropy, and fuzzy
name matching uses Jaro-Winkler + Soundex with ASCII-fold survival and weakest-token
coverage safeguards. Optional stored `avatar_dhash` values contribute a dHash
`avatar_phash_match` signal (degenerate/placeholder hashes rejected; Hamming
distance explained). Embedding matching remains optional and bring-your-own-endpoint.
`identity_images.py` computes dHash; `POST /api/cases/{id}/entities/{entity_id}/avatar-hash`
(or SDK `compute_entity_avatar_hash`) fetches through the SSRF-safe media proxy and
persists the hash via an audited entity update. `pivot.py` provides a bounded
auto/interactive identifier-expansion engine (hard depth ceiling 3, multiplicative
path decay, threshold gating, normalized dedupe, bounded handle permutations)
with an approval callback for interactive/person-conservative expansion.
`target_classifier.py` deterministically classifies selectors and feeds playbook
inference. Suggestions are analyst-reviewed: `propose_same_as_link` creates a
`same_as` candidate edge; analysts confirm/reject via `decide_edge`; merges/reviews
are event-logged. The link chart exports `scout.link_chart.v1` JSON, Markdown,
Mermaid, and standalone SVG (including evidence IDs and identity fields).

## Policy and security boundaries

- **Policy engine** is outside the model: allow/ask/deny per tool or rule,
  budget/rate-limit denials, URL-risk approval in restricted mode, and passive
  low/noise defaults. Active/noisy tools require approval in restricted mode;
  unrestricted is an explicit per-run choice.
- **SSRF-safe web fetch** permits only public `http(s)`, enforces the shared
  default outbound port policy `{80,443}` at URL and connect-time validation
  (web fetcher supports an explicit configurable allowlist), resolves/validates
  every redirect hop, blocks private/loopback/link-local/reserved/special
  addresses, enforces timeouts and byte/text/link caps, and never executes page
  scripts. Provider/embedding/model-listing clients validate env/profile base URLs
  and use DNS-pinned connects that reject private/non-public answers while
  allowing explicit loopback for local model endpoints; trusted operator RPC/
  ScamSniffer URLs accept self-hosted localhost/private endpoints with scheme/
  credential validation.
- **Prompt-injection isolation** treats all tool/page/attachment content as
  evidence; planner state is wrapped in a per-request random-nonce delimiter block
  with delimiter-shaped tokens scrubbed; the planner prompt and verifier enforce
  grounding, report sources/risk reasons are deterministic, and benchmark checks
  test a fixture injection string.
- **Watchlist notification boundary:** change notifications are opt-in and
  structurally contentless — the notifier API receives only the target name and
  sends a fixed "changed" message (no findings/report/evidence content) via
  Telegram or SMTP; SMTP port 465 uses implicit TLS (`SMTP_SSL`), other ports
  require STARTTLS before login/sending, and failures are swallowed without
  blocking change persistence or sending credentials/content.
- **At-rest encryption boundary:** SQLCipher protects case databases when
  `SCOUT_DB_PASSPHRASE` is set using SQLCipher's standard PBKDF2-HMAC-SHA512
  passphrase KDF; legacy raw-key databases are verified and transparently
  migrated. Evidence blobs remain plaintext under `0700` case dirs / `0600`
  files, and the passphrase is not stored by Scout.
- **Untrusted MCP code** is launched with placeholders only; new configs
  default to bubblewrap without network (Docker defaults to non-root/read-only
  root/limits/network `none`), built-in templates explicitly set their modes,
  and schemas/caps apply; bubblewrap `allow_network=true` shares the host network
  namespace (logged warning). Failed/error tool outputs are retained only as
  bounded, redacted evidence (sensitive argument keys redacted); attachments are
  statically analyzed and only executed in explicit isolated Docker/bubblewrap
  sandboxes (network disabled, read-only root, capabilities dropped) — never in
  static mode. Scout's own `mcp-server` surface is read-only until explicit
  write/unrestricted opt-ins and an approval credential are configured.
- **Local auth/RBAC** uses a per-install token, team roles (viewer read-only,
  analyst mutations, admin configuration/maintenance), role-aware UI controls
  and read-only notices, and audit logging for mutations; default bind is
  localhost. There is no hosted account/telemetry.
- **No anonymity/authorization promise**: third-party providers see queries and
  IP/keys; operators are responsible for lawful, authorized scope. See
  [SECURITY.md](SECURITY.md) for the full threat model and reporting process.

## UI routing and asset serving

`scout serve` serves `src/scout/web/static/index.html` at `/` with the local API
token injected into a meta tag and nonce CSP, and mounts `/static` for
CSS/JS/HTML assets. There is no frontend build or bundler at runtime:
`index.html` loads a single ES-module entry (`<script type="module"
src="/static/js/app.js">`), and the static JS modules under `js/` use explicit
imports/exports with shared helpers/state in `core.js` (only documented
`window.scoutLegacyHooks` compatibility remains; top-level `static/app.js` is a
compatibility shim). The sidebar lists sessions;
the main workspace switches chat and the artifacts pane (Dossier, Research map,
Link chart, Evidence, Approvals, Runs & replay, Report, Benchmark, Team).
Smoothness/mobile work includes keyed chat-node reconciliation, per-panel render
signature caching (compact hashed report/evidence signatures), rAF-throttled
drag/scroll/timeline work, passive diagram pointers, compositor-friendly motion
tokens, visualViewport/`100dvh` height sync, safe-area insets, 44px
coarse-pointer targets, 16px mobile inputs, momentum/overscroll-contained panes,
and touch-safe resizers/menus. Role-aware controls gate viewer/analyst/admin
actions (viewer read-only notices, admin-only settings/MCP/team/import/provider
management and team tab); hidden dossier/diagram/identity dirty slices are
deferred until their tab opens, refreshed through single-flight requests, and
flushed on tab open; failed provider model loads retry on explicit refresh;
SSE terminal events stop reconnect loops; backend error details/retry states are
surfaced consistently; statuses/skip reasons are humanized; and MCP sandbox
modes show friendly labels.
Node is only used for local checks: `scripts/check_js_modules.mjs` validates the
module graph/single entry, `tests/js/*.test.mjs` run Node unit tests,
`jsconfig.json` enables optional `tsc -p jsconfig.json` JSDoc checking, and
`tests/test_ui_static.py`/`tests/test_ui_mobile_smooth.py` check asset serving,
UI/mobile markers, and forbidden product-facing demo/fixture/synthetic
substrings.

## Extension points

- Add source tools as stdio MCP servers with manifests, schemas, passive/active
  and noise metadata, bounded I/O, secret-by-reference config, and hermetic
  tests; configure via MCP manager/API/`scout connect`.
- Add provider adapters behind `LLMProvider` with honest capabilities, retries,
  redaction, and tests.
- Add playbooks as versioned `src/scout/playbooks/*.json` documents and
  benchmark tasks via the provenance-tagged JSON format in [BENCHMARK.md](BENCHMARK.md).
- Add UI modules as static ES modules imported through the existing module
  graph with accessible/responsive/touch-friendly behavior and no runtime build
  step; run JS syntax/module/test checks described in [CONTRIBUTING.md](CONTRIBUTING.md).

See [CONTRIBUTING.md](CONTRIBUTING.md), [BENCHMARK.md](BENCHMARK.md),
[SECURITY.md](SECURITY.md), and [RELEASING.md](RELEASING.md) for contributor
workflows, evaluation, security, and release procedures.
