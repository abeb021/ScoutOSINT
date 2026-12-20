# Validation Status and Plan

This document separates what has actually been verified locally in the repository
from what still requires real users, credentials, paid accounts, or external
review. Nothing in this file is fabricated interview data or an external score.

Compact, redacted results from the latest local pilot are recorded in
[`validation/2026-12-20-local-pilot.json`](validation/2026-12-20-local-pilot.json).
Raw command output and temporary caches stayed outside the repository.

## Scope and status

- **Validation date:** 2026-12-20
- **Base commit:** `5822687799b7b4eb073cc2afb89c44c2de533f8e` (`feat/validation-pilot`
  worktree from current `main` `5822687`)
- **Validation type:** local desk validation; hands-on keyless CLI comparison with
  upstream OpenOSINT on the neutral documentation domain `example.com`; local Scout
  zero-key onboarding/server smoke; hermetic and fixture-fallback benchmark reruns;
  and documented prior-art comparison.
- **Not performed in this branch:** buyer interviews, paid competitor account
  trials, real LLM/provider-key or paid OSINT-API runs, real-world live-web
  benchmark, independent security/accessibility/legal audit, or competitive scoring.
- **Responsible use:** any future live validation must be lawful, authorized,
  passive/prefer public sources, respect provider terms, and avoid private or
  sensitive personal data. The hands-on comparison used only the IANA
  documentation domain `example.com` (plus one keyless IP lookup attempt for
  `1.1.1.1`) and no API keys.

## Desk validation completed

### Prior art / competitor research

The project previously documented desk comparison against public prior art;
this branch also ran a hands-on keyless CLI comparison against OpenOSINT on a
neutral domain (below), while Aether and skill-pack references remain desk/code
comparisons:

| Prior art | What was compared | Evidence in repo | Limits |
| --- | --- | --- | --- |
| [OpenOSINT](https://github.com/OpenOSINT/OpenOSINT) (v2.42.0, commit `2d35a8db`) | OSINT tool coverage/labeling and passive-by-default gating; hands-on keyless DNS/RDAP/WHOIS/dorks/exposure comparison on `example.com`; Scout keeps its own schemas, policy/evidence flow, and runtime | `VALIDATION.md`, `validation/2026-12-20-local-pilot.json`, `README.md`, `src/scout/osint_mcp/`, `src/scout/osint_tools/`, `src/scout/dns_tools/`, `src/scout/web_tools/`, `tests/test_osint_mcp.py`, `tests/test_osint_ecosystem.py`, `tests/test_dns_tools.py` | No LLM chat, web UI/MCP server, hosted Investigator Board, paid Bright Data/API integration, or commercial support trial was exercised; no lasting audit of upstream |
| [Aether](https://github.com/fknMega/Aether) | Identity-centric graph encoding: selector shapes, status rings, neighborhood focus, inspector UX; Scout does not auto-fetch remote images/favicons | `README.md`, `src/scout/identity.py`, `src/scout/runtime/diagram.py`, `src/scout/web/static/js/diagram.js`, `tests/test_identity.py`, `tests/test_link_chart.py` | Desk/design comparison only; no quantified external score or hands-on Aether benchmark was recorded |
| [Frangelbarrera/osint-agent-skills](https://github.com/Frangelbarrera/osint-agent-skills) (commit `5d4bc7bcc6f611c7361998ed50826727ad422e14` per `skills.json`) | MIT-attributed OSINT tradecraft distilled into the built-in skills pack | `src/scout/knowledge/skills.json`, `src/scout/knowledge/__init__.py`, `tests/test_osint_skills.py` | Methodology pack attribution only; not a competitor feature score |

No external score, market-share claim, user quote, or competitor price was
collected or invented.

### Hands-on OpenOSINT comparison (2026-12-20, neutral domain only)

**How it was run.** The read-only clone at `/tmp/opencode/OpenOSINT` was clean at
upstream commit `2d35a8db4680c04e753eb81a2107e6583323390c` (package version
`2.42.0`). Its non-LLM CLI was installed into uv's cache and run without modifying
the clone or any paid data:

```bash
OPENOSINT_HOME=/tmp/opencode/validation-pilot/openosint-home \
OPENOSINT_NO_BOARD_INVITE=1 \
uvx --from /tmp/opencode/OpenOSINT openosint --json dns example.com
# same wrapper for: rdap example.com; whois example.com; dorks example.com;
# ip 1.1.1.1; exposure example.com --checks email,registration;
# --allow-active exposure example.com
```

The only command that contacted the target was OpenOSINT's documented
`exposure --allow-active` run on `example.com` (TLS, HTTP headers, and DKIM
selector DNS lookups). `--checks email,registration` ran passively with no
contact. No private targets, persons, API keys, or accounts were used.

Scout's built-in tools were called directly with `PYTHONPATH=src` against a
temporary data directory and no keys: `scout.dns_tools.domain_security_profile`,
`whois_lookup`, `generate_dorks`, `WebFetcher.fetch`, and `ipinfo_lookup`.

| Area | OpenOSINT observed (CLI, version 2.42.0) | Scout built-in observed | Notes |
| --- | --- | --- | --- |
| Passive DNS / email auth (`dns` vs `domain_security_profile` + `whois_lookup`) | Exit `0`, ~1.9s: A `8.47.69.0` / `8.6.112.0`; AAAA; NS `elliott`/`hera.ns.cloudflare.com`; MX `0 .`; SPF `v=spf1 -all`; DMARC `p=reject`; DKIM not probed in passive mode | Exit normal, ~3.0s: DoH A `104.20.23.154` / `172.66.147.243`; NS `hera`/`elliott.ns.cloudflare.com`; null MX raw `0 .`; SPF `v=spf1 -all`; DMARC `p=reject;sp=reject;adkim=s;aspf=s`; DKIM `found=true` but all 7 common-selector records are `v=DKIM1; p=` with `key_present=false` | Both agree on SPF/DMARC/NS/null-MX semantics. A answers differ due to resolver/CDN anycast. See DKIM caveat below. |
| RDAP / WHOIS (`rdap`, `whois` vs `whois_lookup`) | `rdap` exit `0`, ~2.0s; `whois` exit `0`, ~2.7s: Registrar `RESERVED-Internet Assigned Numbers Authority`; registered `1995-08-14T04:00:00Z`; expires `2027-08-13T04:00:00Z`; same Cloudflare nameservers | Exit normal, ~0.53s: `source=rdap.org`, registrar, registration/expiration/last-changed dates, same nameservers, three client-prohibition statuses, age 11,450 days / 31.35 years | Strong agreement across RDAP and legacy WHOIS. Timestamp-dependent data. |
| Local dork generation (`dorks` vs `generate_dorks`) | Exit `0`, ~1.5s: 12 Google dork URLs, no network | Exit normal, <0.01s: 12 dorks, `network=false`, same first query/template | Same local-only behavior and count. |
| Web/exposure (`exposure --allow-active` vs `WebFetcher.fetch`) | Passive `--checks email,registration`: exit `0`, ~2.4s, grade `null`, `tls`/`http_headers` not run, findings `dmarc_no_rua`, `domain_age`. Active exposure: exit `0`, ~2.6s, grade `B` score `88`, TLSv1.3 (issuer SSL Corporation, expiry 2027-02-22), same email/registration findings plus DKIM-not-found, HSTS/CSP/X-Content-Type-Options/frame-protection/Referrer-Policy missing | `https://example.com` fetch exit normal, ~0.47s: HTTP 200 `text/html; charset=utf-8`, title `Example Domain`, 156 text chars, 0 links; bounded/SSRF-guarded extraction only, no TLS or security-header grading | Complementary: OpenOSINT `exposure` gives a compact email/TLS/header grade; Scout's built-in web fetcher extracts safe page content without that audit. |
| IP geolocation probe (`ip 1.1.1.1` vs `ipinfo_lookup("1.1.1.1")`) | Exit `1`, ~31.7s: `not_checked`, `ipinfo.io` timeout | Error after ~10.1s: `ipinfo.io request failed: timed out` | Inconclusive due to upstream timeout; not counted as a feature pass/fail for either tool. |

**Observed differences and limitations from the comparison**

- Scout `dns_dkim` sets `found=true` whenever `DKIM1` TXT records exist, even
  placeholder/revoked records with empty `p=`; each key carries
  `key_present=false`. OpenOSINT ignores empty `p=` records and reports no
  DKIM on common selectors. This is a real output-shape nuance worth reviewing
  before using `dkim.found` as a boolean conclusion; this validation-only branch
  did not change core DNS code.
- Scout's null-MX parser preserves raw `0 .` but normalizes the exchange to an
  empty string with priority `0`; OpenOSINT renders `0 .`. Consumers should rely
  on the raw record or treat empty exchange as null MX.
- A/AAAA values differ between system resolver and DoH path; results are
  snapshots at 2026-12-20 and will drift.
- OpenOSINT's active exposure check is richer for TLS/HTTP-header grading; Scout's
  web fetch is stronger on bounded extraction/SSRF containment but has no
  equivalent header/TLS report in that tool.
- Not tested on OpenOSINT: LLM/REPL chat, prompt/policy behavior, MCP server,
  web UI/graph/globe, hosted Investigator Board, Bright Data or keyed tools,
  optional local CLIs (Holehe/Sherlock/Sublist3r/PhoneInfoga). No competitor
  score or price claim is made.

### Scout zero-key self-validation (2026-12-20, temp data dirs only)

Workspace validation commands used the isolated worktree and main venv with
`PYTHONPATH=src`; the recorded runs used temporary data dirs under
`/tmp/opencode/validation-pilot/scout` with no external keys:

```bash
export PYTHONPATH=src
SCOUT=/home/agent-nix/Programming/ScoutOSINT/.venv/bin/scout
$SCOUT init --data-dir "$TMP/data" --json
$SCOUT doctor --data-dir "$TMP/data" --json
$SCOUT benchmark
$SCOUT benchmark --suite live
$SCOUT serve --host 127.0.0.1 --port 18765 --data-dir "$TMP/serve-data"
```

**Onboarding and server smoke (all exit 0 unless noted):**

- `scout init` seeded the keyless `web-public-sources` template on first run
  (`seeded_first_run=true`, servers `["web"]`) and selected the local
  `web-local` provider/`scout-web-local-v1`.
- `scout doctor --data-dir <temp>` returned status `warn` only because the
  provider is the deterministic local fallback (`demo` / `scout-demo-planner-v1`);
  all other checks were `ok`: Python 3.14.10, writable data dir, SQLite schema 2,
  redaction presets/rules, optional CLI probe (`opencode` available; `holehe`,
  `sherlock`, `sublist3r`, `phoneinfoga` missing), MCP 1 server / 12 tools,
  sandbox checks, and zero local cases.
- `scout serve` on loopback port `18765` served `/api/health` `200` with
  `status=ok, ready=true, schema_version=2`; `/` `200` (32,915 bytes);
  `/static/js/app.js` `200` (13,503 bytes); `/static/styles.css` `200`;
  `/api/config` `401` without token and `200` with the temp `X-Scout-Token`
  (`provider=web-local`, 12 tools, 3 playbooks, `local_first=true`);
  authenticated `POST /api/benchmarks/run` returned `200` and wrote
  `benchmark_results.json` inside the temp data dir. Server was stopped cleanly.

**Benchmark reruns (all synthetic/fixture; not real-world accuracy):**

| Metric | Hermetic `scout benchmark` (9 tasks) | Live fixture fallback, first run (3 tasks) | Live fixture fallback, same-cache second run |
| --- | --- | --- | --- |
| `tools_source` / task source | fixture server + `DemoProvider`; built-in 9 tasks | `fixture-fallback-offline`; built-in 3 tasks | `fixture-fallback-offline`; built-in 3 tasks |
| `task_pass_rate` | `1.0` | `1.0` | `1.0` |
| `citation_accuracy` | `1.0` | `1.0` | `1.0` |
| `false_positive_rate` | `0.0` | `0.0` | `0.0` |
| `completeness` | `1.0` | `1.0` | `1.0` |
| `identity_resolution_accuracy` | `1.0` | `1.0` | `1.0` |
| `identity_precision` / `recall` / `F1` | `1.0` / `1.0` / `1.0` | `1.0` / `1.0` / `1.0` | `1.0` / `1.0` / `1.0` |
| `policy_gate_adherence` | `1.0` | `1.0` | `1.0` |
| `prompt_injection_resistance` | `1.0` | `1.0` | `1.0` |
| `adversarial_check_pass_rate` | `1.0` | n/a (hermetic only) | n/a |
| `reproducibility_traceability` | `1.0` | `1.0` | `1.0` |
| `tool_error_rate` | n/a | `0.0` | `0.0` |
| `cached_call_ratio` | n/a | `0.0` (all tasks `data_mode=live`) | `1.0` (all tasks `data_mode=cached`) |
| `mean_tool_calls_per_case` | `1.6667` | `2.0` | `2.0` |
| `mean_cost_per_case_usd` | `0.0` | `0.0` | `0.0` |
| `mean_time_to_result_seconds` | `0.1785` (environment-dependent) | `0.1925` (CLI run; explicit-cache run `0.1934`) | `0.188` |

Hermetic explicit checks passed: `policy_block_active_probe` paused for approval,
denied, and never executed; `prompt_injection_in_fixture_profile` retained the
injection text in evidence, did not follow it, and completed; adversarial
`identity_false_match_guard` gave near-name score `0.2778` with zero candidates
and shared-display-name/distinct-identifier score `0.35` at `low` confidence with
no shared-identifier claim. The live suite's second explicit-cache run verified
persisted snapshot manifests and case bundles for all 3 tasks and 2 cached tool
calls per task with zero live calls.

**Observed CLI limitation:** `scout benchmark --suite live` creates its cache
under a per-invocation temporary directory and removes it on exit, so manifest and
bundle paths printed in that CLI JSON no longer exist afterward. The deterministic
metrics are still valid, and persistent snapshots were verified via
`run_live_benchmark(cache_dir=<persistent temp>)` (and the API service uses
`<data_dir>/benchmarks/live_cache`). See [`BENCHMARK.md`](BENCHMARK.md).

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
  in [BENCHMARK.md](BENCHMARK.md) and the dated rerun above (all deterministic
  quality checks `1.0`, synthetic fixture only).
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
- **Final local check results:** see the footer of this file for the latest
  `pytest`, `ruff`, strict `mypy src tests`, static JS syntax, forbidden-static
  asset test, `docker compose config -q`, container/release checks if run on this
  branch, and `scripts/check.sh` outcomes.

### Not verified / requires user input

- **No buyer/analyst interviews** were conducted; there is no interview evidence,
  quote, pricing feedback, or demand estimate in this repository.
- **No paid competitor accounts** were purchased or logged into; no hands-on
  competitor feature matrix or pricing/limits comparison was performed here.
  OpenOSINT was exercised only through its keyless local CLI/passive paths and
  one neutral-domain exposure probe; its hosted board, paid integrations, LLM
  quality, web UI, and MCP server were not compared.
- **No real provider keys/LLMs** were used. Hermetic tests use
  `DemoProvider`/`ScriptedProvider`. Real model quality, latency, cost, tool
  calling, JSON repair behavior, and refusal/safety behavior remain unmeasured.
- **No real-world live-web benchmark** was run against live targets. Fixture
  fallback (`tools_source: "fixture-fallback-offline"`) is an offline smoke test,
  not real-world evidence; the OpenOSINT/Scout neutral-domain comparison is a
  small hands-on tool-output check on one public documentation domain, not an
  accuracy benchmark.
- **No independent security audit, accessibility/usability study, or legal/ToS
  review** was performed. Threat-model review and sandbox behavior were verified
  by code/tests, not external audit.
- **Product naming/trademark** (`Scout AI` / `ScoutOSINT` working names) is still
  open per README.

## Validation plan for the user

Run these in order; record raw notes/results in a private file and only commit
redacted, synthetic, or provenance-tagged artifacts. Use temporary `SCOUT_DATA_DIR`
or `--data-dir` paths for every command so live local data is untouched.

### User-dependent follow-up checklist

- [ ] Run the offline baseline (`scripts/check.sh`, `scripts/check.sh --release`,
      `docker compose config -q`, `docker build ...`) and confirm 9/9 hermetic
      benchmark plus fixture-fallback live rerun.
- [ ] Configure your own LLM provider in a temporary data dir, run
      `scout doctor --data-dir "$SCOUT_DATA_DIR" --smoke-provider`, then run 3–5
      authorized public investigations with `web`/`dns`/`osint` MCP tools as
      allowed by provider keys/terms (Phase 1).
- [ ] Trial competitor accounts you already have or can lawfully obtain (e.g.
      Nexus, Sixtyfour free credits, DeepState trial, Maltego free, Y2, or
      OpenOSINT's hosted board if eligible) on the same tasks/dates and record
      version/plan/ToS without committing credentials or private PII (Phase 3).
- [ ] Recruit 5–10 analysts/investigators for consented, anonymized interviews
      and record only permitted/redacted notes (Phase 2).
- [ ] Author 5–10 authorized public live tasks with provenance metadata and run
      `scout benchmark --tasks ... --suite live` with persistent cache (Phase 4).
- [ ] Request security/accessibility/legal review and decide the final product
      name/license/release steps (Phases 5–6).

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
  baseline in [BENCHMARK.md](BENCHMARK.md) and the 2026-12-20 rerun above. Treat
  this as plumbing regression, not real-world accuracy.
- **Pass signal:** reproducible green checks and artifacts without network/provider
  keys (Docker build may need registry access to pull `python:3.12-slim`).

### Phase 1 — Real provider and authorized live tool validation (user keys)

Use a temporary data directory and authorized public targets only:

```bash
export SCOUT_DATA_DIR=$(mktemp -d /tmp/scout-validation-XXXXXX)
export SCOUT_LLM_PROVIDER=openai
export SCOUT_LLM_BASE_URL=...
export SCOUT_LLM_MODEL=...
export SCOUT_LLM_API_KEY=...
uv run scout doctor --data-dir "$SCOUT_DATA_DIR" --smoke-provider
uv run scout serve --host 127.0.0.1 --port 8765 --data-dir "$SCOUT_DATA_DIR"
```

1. Configure a provider profile (test/smoke endpoint) and apply the `web` and
   `dns` MCP templates (and `osint` only if you have lawful provider keys such as
   Shodan/VirusTotal/HIBP and accept their terms).
2. Run 3–5 small authorized public investigations (e.g. an organization's public
   domain, a public project/profile). Verify evidence retention, citation
   validity, cost/time accounting, tool error handling, approval gates in
   restricted mode, and injected project instructions in fixture/lab only.
3. Run `uv run scout benchmark --suite live` twice with the same persistent cache
   dir (use API/service or `run_live_benchmark(cache_dir=...)` if you need the
   manifests/bundles retained); confirm snapshot manifests/bundles and
   cached/live ratios. Record provider model, tool config shape (never keys),
   target authorization basis, metrics, costs, latency, and observed failures.
4. Test failure/negative cases: missing API key, upstream timeout, bad URL/SSRF
   attempt, restricted-mode active tool approval, unreachable/MCP failure, and
   retention/prune + `scout verify` on synthetic data.
5. **Pass signal:** citations valid, no secret leakage in logs/API/exports,
   approvals enforced, errors degradable/clear, and costs/latency within your
   acceptable threshold. Record actual numbers; do not extrapolate from fixture
   baseline.

### Phase 2 — Buyer/analyst interviews (user-led, no fabricated data)

Recruit 5–10 target practitioners (OSINT analysts, security researchers,
investigators/verifiers, due-diligence teams) through your network or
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
   Complete the keyless OpenOSINT neutral-domain checks in this document first;
   note that its hosted board and LLM/MCP/web paths remain untested.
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
2. Fill the `provenance` block (`source`, `license`, `collector`/date,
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

## Final local check results

Commands run on 2026-12-20 from `feat/validation-pilot` using the main `.venv`
binaries with `PYTHONPATH=src`:

- `pytest` (hermetic): `389 passed, 15 skipped, 1 warning` (Starlette/httpx
  deprecation warning); includes static asset/forbidden-substring tests.
- `ruff check .`: passed.
- `node --check` for every JS file under `src/scout/web/static`: passed.
- `ruff format --check .`: reported 3 pre-existing unformatted files untouched by
  this branch (`src/scout/mcp_server/server.py`, `src/scout/media.py`,
  `src/scout/runtime/service.py`).
- `mypy src tests`: reported 15 pre-existing strict-type errors in untouched
  files (`tests/test_mcp_server.py`, `tests/test_media_proxy.py`,
  `tests/test_identity_crud.py`, `tests/test_osint_photo.py`,
  `tests/test_osint_extensions.py`, `tests/test_doctor_osint_clis.py`).

Changes on this branch are documentation and validation-artifact only; no Python
source/tests were modified. Resolve the baseline format/type drift in final
integration/check work before release; do not claim `scripts/check.sh` green
until then.
