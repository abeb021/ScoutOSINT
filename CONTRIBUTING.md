# Contributing to ScoutOSINT

Thanks for considering a contribution. ScoutOSINT is a local-first, MCP-native OSINT harness: the planner can only call registered MCP tools, every call is schema- and policy-checked, retrieved content is untrusted evidence, and findings must cite retained evidence. Contributions should preserve those invariants.

By participating, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md). Security issues should be reported privately as described in [SECURITY.md](SECURITY.md), not in a public issue.

## Development setup

Requirements:

- Python 3.12+
- [`uv`](https://docs.astral.sh/uv/)
- Node.js (optional, for JavaScript ES-module graph validation, `node --test` UI unit tests, and syntax checks; `scripts/check.sh` skips these if Node is absent)
- Docker / Docker Compose (optional, for container and attachment-sandbox smoke tests)

```bash
git clone https://github.com/abeb021/ScoutOSINT.git
cd ScoutOSINT
uv sync
uv run scout serve --host 127.0.0.1 --port 8765
```

No LLM key is required to start. For manual testing, use a temporary data directory so you do not touch real case data:

```bash
SCOUT_DATA_DIR=/tmp/scout-dev uv run scout serve --host 127.0.0.1 --port 8765
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the system overview and [RELEASING.md](RELEASING.md) for build/release steps.

## Checks

Run these before opening a pull request:

```bash
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests
for f in src/scout/web/static/js/*.js; do node --check "$f"; done
node scripts/check_js_modules.mjs   # ES module graph + single entry check
node --test tests/js/*.test.mjs     # JS unit tests
tsc -p jsconfig.json                # optional JSDoc typecheck when tsc is installed
```

Or use the convenience script (it also runs the static asset/forbidden-substring test inside pytest):

```bash
scripts/check.sh
```

For packaging, version, or dependency changes, also run the release artifact
check (it validates package/MCP `serverInfo` version consistency and that every
static HTML/CSS/JS asset is packaged):

```bash
scripts/check.sh --release
# or directly:
uv build --out-dir dist
uv run python scripts/check_release.py --dist-dir dist
```

The default test suite is hermetic: it must pass offline without real provider keys or live target queries. The opt-in real-provider smoke test is skipped unless `SCOUT_RUN_REAL_PROVIDER_SMOKE=1` is set with a configured provider. Keep the suite fast and 4 GiB-friendly: avoid launching parallel heavy compilers, containers, or browsers. CI sets up Node.js before pytest and runs a single pytest suite that includes the static/forbidden-substring tests, followed by the JS syntax/module/unit checks.

## Worktrees and branches

- Work on a focused topic branch rather than directly on `main`; use a separate git worktree if you are running multiple tasks in parallel.
- Keep one logical change per branch/PR. Do not mix unrelated formatting, docs rewrites, or dependency upgrades into a feature or bugfix.
- Do not commit `.venv/`, `dist/`, local `scout-data/`, `~/.local/share/scout`, SQLite files, logs, or secrets. They are ignored by `.gitignore`/`.dockerignore` and should stay out of git.
- Use a temporary `SCOUT_DATA_DIR` for manual experiments and delete it when finished.
- Keep changes consistent with surrounding naming, types, module boundaries, and UI patterns.
- Write clear commit messages explaining the intent and validation performed.

## Architecture and contribution areas

The repository layout and data flow are documented in [ARCHITECTURE.md](ARCHITECTURE.md). In short:

- `src/scout/domain/` — strict Pydantic contracts for cases, events, evidence, research map, identity entities, tools, and policy.
- `src/scout/store/` — SQLite/SQLCipher case store, hash-chained event log, projections, content-addressed blobs, export/import, optional DB encryption/migration helpers.
- `src/scout/runtime/` — playbooks, nonce-bounded prompts, run engine, claim verifier, reports, dossiers, diagrams, redaction, watchlist gating, notifications, service layer.
- `src/scout/tools/` — stdio JSON-RPC MCP gateway, sandbox launch modes, tool manifests, output validation, benchmark cache.
- `src/scout/web_tools/`, `dns_tools/`, `osint_tools/`, `intel_tools/` and matching `*_mcp/` servers — built-in source tools and stdio MCP servers.
- `src/scout/identity*.py`, `pivot.py`, `target_classifier.py` — signal-weighted identity matching, dHash avatar correlation, bounded pivot engine, deterministic selector classification.
- `src/scout/api/` and `src/scout/web/static/` — local FastAPI API and self-contained static UI (no mandatory frontend build step).
- `src/scout/benchmarks/` — hermetic and live-web-style benchmark suites and provenance-tagged task files.

### MCP and tool contribution rules

New tools should go through the MCP boundary and follow the existing safety conventions:

1. **Register a manifest and schema.** Tools must be listed by an MCP server with an explicit input JSON Schema; arguments are validated against that schema and output schema validation/caps apply.
2. **Declare class and noise.** Mark tools passive vs active and set an honest noise level. Passive, low/none noise tools are allowed in restricted mode; active or noisy tools require approval in restricted mode.
3. **Passive by default.** Active enumeration or high-noise tools must be hidden from `tools/list` and refused with a structured error until explicitly opted in (for example `--allow-active` or an environment flag). Never silently upgrade a passive tool to active behavior.
4. **Bound and structure everything.** Use hard timeouts, bounded response sizes/results, and structured `{"error": "..."}` failures with `isError: true` for tool-level errors. Do not return unbounded raw dumps or silently swallow errors.
5. **No shell injection.** Use argv lists with `shell=False`; validate and normalize user-supplied domains, usernames, IPs, and phone numbers. Never concatenate input into a shell command.
6. **Secrets only by reference.** Do not ship literal keys or commit test secrets. Built-in configs use `${ENV_VAR:-}` placeholders; keys are resolved from the environment at launch and redacted from errors/logs. CLI wrappers should scrub provider keys from child-process environments.
7. **Untrusted MCP code boundary.** MCP servers are untrusted processes. Respect the gateway's placeholder allowlist, sandbox modes (`direct`, `bubblewrap`, `docker`), and output limits. Do not weaken sandbox network/filesystem defaults to make a tool easier to call.
8. **Evidence provenance.** Tool results must be retainable as evidence with a source URL/identifier, retrieval metadata, parser/tool version, and raw content hash. Findings must link to retained evidence IDs.
9. **Tests are hermetic.** Mock outbound HTTP with `httpx.MockTransport` (or injectable clients) and test success, validation errors, missing-key errors, upstream failures, timeout/error redaction, and any CLI argv/timeouts. Do not require network access or real credentials in default pytest.
10. **Document configuration.** Add new environment variables and tool behavior to the relevant docs/configuration tables and tests. Do not edit generated or unrelated files.

### Provider contribution rules

Provider adapters implement the `LLMProvider` contract in `src/scout/providers/`. Keep capabilities honest (tool calling, JSON schema, streaming, usage, context limit), handle transient errors with bounded retries/backoff, redact raw responses before storage/logging, never return write-only API keys, and test with mocked HTTP transports and scripted/deterministic providers.

### UI contribution rules

The UI is self-contained static HTML/CSS/ES-module JS served by FastAPI with no mandatory runtime frontend build step. Keep it accessible (semantics, focus handling, ARIA, reduced motion), responsive/touch-friendly (safe areas, 44px targets, 16px mobile inputs, no hover-only affordances), CSP-safe (no inline scripts/styles), and self-contained. Mirror backend roles: keep viewer read-only states/notices, hide/disable analyst-only mutations and admin-only settings/MCP/team/import/provider controls, and rely on `requireWrite()`/`canWrite()`/`isAdmin()` rather than client-only assumptions. Preserve hidden-tab dirty-slice gating/single-flight refresh, SSE terminal reconnect suppression, consistent error/retry states, humanized status/skip labels, and friendly MCP sandbox labels. Product-facing static UI must not advertise internal demo/fixture/synthetic labels; `tests/test_ui_static.py` and `tests/test_ui_mobile_smooth.py` enforce markers and check that referenced static assets are served. When adding JS modules, export/import explicitly through the module graph (single `app.js` entry), keep `scripts/check_js_modules.mjs` and `node --test tests/js/*.test.mjs` passing, run `node --check`/optional `tsc -p jsconfig.json`, and update JSDoc where useful.

### Benchmark contributions

External benchmark task files must include provenance metadata (`source`, `license`, and optional collector/date/ground-truth notes). Do not contribute private data, credentials, unlawful targets, or unredacted personal information. See [BENCHMARK.md](BENCHMARK.md) for the task format, hermetic vs live suites, and contribution rules.

## Secrets, privacy, and responsible use

- Never commit API keys, tokens, passwords, private keys, `provider_secrets.json`, `api_token`, `team.json`, case databases, evidence blobs, or logs.
- Prefer environment-variable references over stored literal keys, especially on shared machines.
- Use synthetic/redacted data in tests, issues, and screenshots. Do not paste raw third-party personal data or private case evidence into public issues/PRs.
- Use Scout only for lawful, authorized investigations; respect target privacy, provider terms, and applicable law. Scout is not an anonymity tool: third-party providers see queries and your IP/key.
- If you discover a vulnerability or a secret accidentally committed, follow [SECURITY.md](SECURITY.md) and rotate any exposed credential immediately.

## Issues and pull requests

- Use the issue templates. Include a minimal reproducible example, version/commit, environment, affected surface, and expected vs actual behavior with secrets redacted.
- Keep PRs focused and reasonably small. Explain the problem, approach, security/privacy considerations, and tests run.
- Make sure all checks above pass, new behavior has hermetic tests, and docs/changelog are updated when user-facing behavior, configuration, or benchmark tasks change.
- Be constructive in review; maintainers may ask for simplification, policy/safety changes, or additional hermetic coverage before merging.
- Contributions are accepted under the repository's MIT License.
