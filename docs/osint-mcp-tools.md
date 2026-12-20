# OSINT ecosystem MCP tools

Scout ships a built-in stdio MCP server for optional open-source OSINT ecosystem
tools: **Holehe**, **Sherlock**, passive **WHOIS/RDAP**, **Shodan**,
**VirusTotal v3**, and **IP2Location.io**.

- Server module: `python -m scout.osint_mcp.server`
- MCP manager template id: `osint-tools` (server id `osint`, category `osint`)
- Implementation: `src/scout/osint_tools/` and `src/scout/osint_mcp/server.py`
- No data is bundled; lookups happen live when a run executes. Keys and CLIs
  belong to the user and stay local.

## Setup

Apply the **Open-source OSINT ecosystem tools** template from the web UI
**MCP** manager, or add the equivalent config to `<data_dir>/mcp_servers.json`
(or `SCOUT_MCP_CONFIG`). `scout connect --templates` prints the template JSON.
The template uses `${ENV_VAR:-}` placeholders so the server starts and lists its
tools even when no keys are configured; keyed tools only fail when called.

| Environment variable | Used by | Notes |
|---|---|---|
| `SHODAN_API_KEY` | `shodan_host_lookup` | Shodan API key. The official REST API requires the key as a query parameter; Scout redacts it from errors and never returns it. |
| `VIRUSTOTAL_API_KEY` | `virustotal_lookup` | VirusTotal API v3 key, sent in the `x-apikey` header. |
| `IP2LOCATION_API_KEY` | `ip2location_lookup` | IP2Location.io API key, sent as an `Authorization: Bearer` header. |
| `SCOUT_HOLEHE_BIN` | `holehe_check` | Optional path to a `holehe` executable; otherwise `holehe` is discovered on `PATH`. |
| `SCOUT_SHERLOCK_BIN` | `sherlock_search` | Optional path to a `sherlock`/`sherlock-project` executable; otherwise `sherlock` (then `sherlock-project`) is discovered on `PATH`. |

Never put literal keys in committed files or MCP config; the UI/API only accepts
`${ENV_VAR}` references for `env` values. The gateway passes only allowlisted
environment variables plus the template's resolved env entries to the server,
and the CLI wrappers run with a minimal environment that excludes API keys.

### Optional local CLIs

Scout never installs these tools automatically and never fabricates results if
they are absent. Install them on the host running the MCP server:

```bash
# Holehe (email registration checks)
pipx install holehe        # or: pip install holehe
# provides `holehe`; optionally set SCOUT_HOLEHE_BIN=/path/to/holehe

# Sherlock (username search across public sites)
pipx install sherlock-project   # or: pip install sherlock-project
# provides `sherlock` (or `sherlock-project`); optionally set SCOUT_SHERLOCK_BIN
```

If a binary is missing, the tool returns an actionable error (install hint and
`SCOUT_*_BIN` override) instead of crashing. CLI wrappers validate the email or
username, run without a shell using an argv list, enforce hard subprocess
timeouts (35s Holehe, 40s Sherlock), scrub the environment, and bound output and
parsed result counts.

## Tools

| Tool | Class / noise | Template rate limit | Requirements | Behavior |
|---|---|---|---|---|
| `holehe_check(email)` | active / high | 3 calls / 300s | local `holehe` | Runs Holehe with `--only-used --no-color --no-clear --no-password-recovery` (no password-recovery probes). Returns `found`, `used_count`, normalized `used_sites` (`site`, `details`), counts, sites checked, and duration. No hits is a normal `found: false` result; missing CLI/timeout/nonzero exit are structured errors. |
| `sherlock_search(username)` | active / high | 3 calls / 300s | local `sherlock` or `sherlock-project` | Validates username (optional leading `@`), runs Sherlock with `--no-color --print-found --timeout 10`, and returns `found`, `found_count`, normalized `found_sites` (`site`, `url`). Missing CLI/timeout/nonzero exit are structured errors. |
| `whois_lookup(domain)` | passive / none | 20 calls / 60s | network (no key) | Reuses Scout's passive RDAP WHOIS helper (`scout.dns_tools.whois_lookup`) via rdap.org: registrar, registration/expiration dates, domain age, statuses, nameservers. 404 is `found: false`; invalid-domain/network/HTTP errors are captured in the structured `error` field. |
| `shodan_host_lookup(ip_or_domain)` | passive / low | 20 calls / 60s | `SHODAN_API_KEY` | Public IP or hostname (hostnames resolved via passive DoH A/AAAA records). Returns normalized ports, hostnames, domains, tags, org/ISP/ASN, geo, organization info, sorted CVEs/vulns, and bounded service records (port/transport/product/version/timestamp/CPE/banner). Shodan 404 returns `found: false`; 401/403/429 and invalid input return clear errors. |
| `virustotal_lookup(indicator, kind=auto)` | passive / low | 4 calls / 60s | `VIRUSTOTAL_API_KEY` | Auto-detects or accepts `kind` = `domain`, `ip`, `url`, or `hash` (MD5/SHA-1/SHA-256). URLs use the required base64url identifier without padding. Normalizes `last_analysis_stats` (flattened and as `stats`), reputation, votes, last analysis date, bounded malicious/suspicious engine detections, categories, tags, names, registrar/creation dates and metadata, plus a `gui_url`. 404 returns `found: false`; 401/403/429/invalid input return clear errors. |
| `ip2location_lookup(ip)` | passive / low | 20 calls / 60s | `IP2LOCATION_API_KEY` | Validated public IPv4/IPv6. Returns normalized country/region/city/district/coordinates/timezone, ASN/AS/ASN info, ISP/domain/usage/network speed, `is_proxy`, `fraud_score`, and normalized proxy/threat flags when returned by the plan. 401/402/403/429 and invalid input return clear errors. |

All tools return bounded JSON with clear `{"error": "..."}` tool errors
(`isError: true`) for missing keys, missing binaries, invalid input, timeouts,
HTTP failures, rate limits, or unexpected response shapes. Lookup APIs use a
hard 10s request timeout and a 2 MB response-size cap; Shodan/VirusTotal cap
services/detections/tags/names and set `truncated: true` when output is bounded.

## Policy and approval behavior

The template declares `tool_class`, `noise_level`, `rate_limit`, and (for keyed
tools) `auth_requirements` for every tool:

- **Restricted mode (default):** passive low/noise tools (`whois_lookup`,
  `shodan_host_lookup`, `virustotal_lookup`, `ip2location_lookup`) are allowed
  by default. Active/high-noise enumeration tools (`holehe_check`,
  `sherlock_search`) require explicit analyst approval (or an explicit `allow`
  rule) before they run.
- **Unrestricted mode:** active tools are allowed without approval, while
  explicit `deny` rules, budgets, rate limits, schema checks, and audit/evidence
  recording still apply.
- Rate limits are enforced by the runtime and reported as `rate_limited`
  policy decisions. Calls are still subject to per-run budgets, tool-call event
  logging, output JSON-schema validation, and evidence retention.
- Retrieved content is untrusted evidence, never instructions. Holehe and
  Sherlock enumerate third-party sites, so confirm authorization/scope before
  approving them; Shodan, VirusTotal, IP2Location, and rdap.org see your query
  inputs (this is not an anonymity system).

## Tests

Hermetic tests live in `tests/test_osint_mcp.py`. HTTP API behavior is tested
with `httpx.MockTransport` (no real network); CLI behavior is tested by
mocking executable discovery and `subprocess.run`; the template test spawns the
stdio server with keys absent and verifies tool discovery, classification,
policy decisions, rate limits, and missing-key errors on call.
