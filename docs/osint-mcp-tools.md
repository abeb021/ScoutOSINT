# OSINT ecosystem MCP tools

Scout ships a built-in stdio MCP server for optional open-source OSINT ecosystem
tools. Tool coverage and passive-by-default gating were checked against the
actual upstream **OpenOSINT** repository (`https://github.com/OpenOSINT/OpenOSINT`,
v2.42.0, commit `2d35a8db4680c04e753eb81a2107e6583323390c`) as prior art; Scout
keeps its own implementation, schemas, policy engine, and evidence flow.

- Server module: `python -m scout.osint_mcp.server`
- MCP manager template id: `osint-tools` (server id `osint`, category `osint`)
- Implementation: `src/scout/osint_tools/` and `src/scout/osint_mcp/server.py`
- No data is bundled; lookups happen live when a run executes. Keys and CLIs
  belong to the user and stay local.

## Passive by default

The MCP server mirrors OpenOSINT's passive default:

- `tools/list` returns **only passive tools** by default. Four active
  enumeration tools (`holehe_check`, `sherlock_search`, `sublist3r_search`,
  `phoneinfoga_search`) are hidden from the client's model entirely.
- Calling an active tool anyway returns a structured error with `isError: true`:
  `{"error": "...", "status": "disabled_in_passive_mode", "tool": "...",
  "noise": "active/high", "reason": "...", "how_to_enable": "..."}`. Nothing runs.
- Opt in with either:
  - `--allow-active` in the MCP server args, or
  - `SCOUT_OSINT_ALLOW_ACTIVE=1` in the MCP server env.
- The template maps `SCOUT_OSINT_ALLOW_ACTIVE` from the host environment with an
  empty default (`${SCOUT_OSINT_ALLOW_ACTIVE:-}`), so passive mode is the
  default without editing the config.
- Scout's run-level policy still applies after a server exposes active tools:
  restricted mode requires analyst approval for active/high-noise tools even
  when the server has `--allow-active`; unrestricted mode allows them subject to
  explicit deny rules, budgets, rate limits, schema validation, and audit log.
- Every tool description starts with `[passive]` or `[active — off by default,
  needs --allow-active]`, followed by an honest note about what it sends and to
  where (same approach as OpenOSINT's noise labels).

## Setup and keys

Apply the **Open-source OSINT ecosystem tools** template from the web UI
**MCP** manager, or add the equivalent config to `<data_dir>/mcp_servers.json`
(or `SCOUT_MCP_CONFIG`). `scout connect --templates` prints the template JSON.
The template uses `${ENV_VAR:-}` placeholders so the server starts and lists
passive tools even when no keys are configured; keyed tools only fail when
called.

| Environment variable | Used by | Notes |
|---|---|---|
| `SHODAN_API_KEY` | `shodan_host_lookup`, `shodan_search` | Shodan API key. The official REST API requires the key as a query parameter; Scout redacts it from errors and never returns it. |
| `VIRUSTOTAL_API_KEY` | `virustotal_lookup` | VirusTotal API v3 key, sent in the `x-apikey` header. |
| `IP2LOCATION_API_KEY` | `ip2location_lookup` | IP2Location.io API key, sent as an `Authorization: Bearer` header. |
| `IPINFO_TOKEN` | `ipinfo_lookup` | Optional; `ipinfo_lookup` works without a token, sent as `Authorization: Bearer` when set. |
| `HIBP_API_KEY` | `breach_lookup` | Have I Been Pwned v3 key, sent in `hibp-api-key`. |
| `ABUSEIPDB_API_KEY` | `abuseipdb_lookup` | AbuseIPDB v2 key, sent in the `Key` header. |
| `CENSYS_API_ID` / `CENSYS_SECRET` | `censys_lookup` | Censys Search v2 credentials, sent via HTTP Basic auth (header, not URL). |
| `GITHUB_TOKEN` | `github_lookup` | Optional; raises unauthenticated GitHub API limits (60 -> 5000 req/h), sent as `Authorization: Bearer`. |
| `SCOUT_OSINT_ALLOW_ACTIVE` | server gating | `1`/`true`/`yes`/`on` exposes active tools; same as `--allow-active`. |
| `SCOUT_HOLEHE_BIN` / `SCOUT_SHERLOCK_BIN` / `SCOUT_SUBLIST3R_BIN` / `SCOUT_PHONEINFOGA_BIN` | active CLI wrappers | Optional executable path overrides. Otherwise discovery searches the running interpreter's `bin/` directory first, then `PATH`. |

Never put literal keys in committed files or MCP config; the UI/API only accepts
`${ENV_VAR}` references for `env` values. The gateway passes only allowlisted
environment variables plus the template's resolved env entries to the server,
and the CLI wrappers run with a minimal environment that excludes API keys.

### Optional local CLIs

Scout never installs these tools automatically and never fabricates results if
they are absent. Install them on the host running the MCP server:

```bash
# Holehe (email registration checks)
uv tool install holehe        # or: pipx install holehe / pip install holehe

# Sherlock (username search across public sites)
uv tool install sherlock-project   # or: pipx install sherlock-project / pip install sherlock-project

# Sublist3r (subdomain enumeration)
uv tool install sublist3r     # or: pipx install sublist3r / pip install sublist3r

# PhoneInfoga (phone carrier/country/line type)
# download from https://github.com/sundowndev/phoneinfoga/releases
```

If a binary is missing, the tool returns an actionable error (install hint and
`SCOUT_*_BIN` override) instead of crashing. CLI wrappers validate inputs, run
without a shell using an argv list, enforce hard subprocess timeouts (Holehe
35s, Sherlock 40s, Sublist3r 45s, PhoneInfoga 40s), scrub the environment, and
bound output and parsed result counts. Holehe runs with
`--no-password-recovery` (Scout safety addition) and no longer uses
`--only-used`, so an all-failed/rate-limited run is reported as an unanswered
check rather than "nothing found". Sherlock runs with `--local --print-all
--timeout 3` and reports found, absent, and unanswered counts; no site answered
is an honest error. Sublist3r runs `-d <domain> -n`; no subdomains is an honest
error because Sublist3r hides failed sources. PhoneInfoga runs
`scan -n <phone>` and is labeled `verification: unverified` because its network
egress has not been traffic-capture verified.

## Tools

| Tool | OpenOSINT equivalent | Class / noise | Template rate limit | Requirements | Behavior |
|---|---|---|---|---|---|
| `generate_dorks(target)` | `generate_dorks` | passive / none | 30 / 60s | none, local | Builds 12 targeted Google dork queries and URLs locally; sends nothing. |
| `holehe_check(email)` | `search_email` | active / high | 3 / 300s | local `holehe` | Normalized `found`, `used_count`, `used_sites`, `not_used_count`, rate-limit/site-error counts, `incomplete`, sites checked, duration. |
| `sherlock_search(username)` | `search_username` | active / high | 3 / 300s | local `sherlock` or `sherlock-project` | Normalized `found`, `found_count`, `found_sites` (`site`, `url`), `absent_count`, `unanswered_count`, `incomplete`. |
| `sublist3r_search(domain)` | `search_domain` | active / high | 3 / 300s | local `sublist3r` | Validated domain (pasted URLs reduced to host), normalized subdomains, blocked sources, incompleteness note, bounded list. |
| `phoneinfoga_search(phone)` | `search_phone` | active / high | 3 / 300s | local `phoneinfoga` | International/E.164-style phone validation; bounded raw CLI output plus unverified-egress note. |
| `whois_lookup(domain)` | `search_whois` | passive / none | 20 / 60s | network | Reuses Scout's passive RDAP WHOIS helper via rdap.org (registrar, dates, age, statuses, nameservers). 404 is `found: false`; invalid/network/HTTP errors are in the structured `error` field. |
| `shodan_host_lookup(ip_or_domain)` | `search_shodan` (IP mode) | passive / low | 20 / 60s | `SHODAN_API_KEY` | Public IP or hostname (passive DoH A/AAAA resolution); normalized ports/hostnames/domains/tags/org/ASN/geo/CVEs and bounded service banners. |
| `shodan_search(query, max_results=5)` | `search_shodan` (search mode) | passive / low | 10 / 60s | `SHODAN_API_KEY` | Shodan index/banner search; normalized matches (bounded 1-10), total count, explicit errors for empty/missing results or totals. |
| `virustotal_lookup(indicator, kind=auto)` | `search_virustotal` | passive / low | 4 / 60s | `VIRUSTOTAL_API_KEY` | Auto-detects/accepts `domain`, `ip`, `url`, `hash` (MD5/SHA-1/SHA-256); existing-report lookup with correct base64url URL id; normalized stats, reputation, votes, engine detections, metadata, GUI URL. |
| `ip2location_lookup(ip)` | `search_ip2location` | passive / low | 20 / 60s | `IP2LOCATION_API_KEY` | Validated public IPv4/IPv6; normalized geo/ASN/ISP/proxy/threat/fraud fields. Missing plan fields stay `null` (not false). |
| `ipinfo_lookup(ip)` | `search_ip` | passive / low | 20 / 60s | optional `IPINFO_TOKEN` | ipinfo.io geolocation/hostname/ASN/org/timezone; private/bogon IPs return a structured not-found result without sending a request. |
| `paste_search(query)` | `search_paste` | passive / low | 20 / 60s | none, network | psbdmp.ws paste mentions; bounded paste IDs/URLs/timestamps and total count; 404 is found false. |
| `github_lookup(query)` | `search_github` | passive / low | 10 / 60s | optional `GITHUB_TOKEN` | Exact username -> profile, recent repos, commit-discovered non-noreply emails with bounded sampling and `not_checked` notes; otherwise top user search matches with `search_complete`. |
| `breach_lookup(email)` | `search_breach` | passive / low | 4 / 60s | `HIBP_API_KEY` | HIBP v3 breach lookup with `truncateResponse=false`; normalized breach metadata/data classes; 404 = no breaches found; empty/unexpected 200 is an error. |
| `abuseipdb_lookup(ip)` | `search_abuseipdb` | passive / low | 20 / 60s | `ABUSEIPDB_API_KEY` | AbuseIPDB v2 confidence score (0-100), reports, distinct users, country/ISP/domain, last reported time, high-confidence flag (>50%), 90-day window. |
| `censys_lookup(target)` | `search_censys` | passive / low | 10 / 60s | `CENSYS_API_ID`, `CENSYS_SECRET` | Public IP -> host ports/services/ASN/location; domain -> certificate history, SANs, issuer, first/last seen; bounded services/certs. |

All tools return bounded JSON with clear `{"error": "..."}` tool errors
(`isError: true`) for missing keys, missing binaries, invalid input, timeouts,
HTTP failures, rate limits, or unexpected/empty response shapes. HTTP lookups
use a hard 10s request timeout and a 2 MB response-size cap. No tool invents
results when an upstream reply is empty or malformed.

## Differences intentionally kept for Scout

- **Structured JSON results/errors instead of plain-text strings**: Scout
  retains JSON outputs as evidence and validates them against output schemas;
  OpenOSINT tools return formatted text with `Scan error:` prefixes.
- **Policy belongs to Scout's run-level policy engine**: OpenOSINT's
  `--allow-active` gate is mirrored at the MCP server boundary, while Scout
  additionally enforces approval/deny/rate/budget rules per run and records
  tool calls in the case event log.
- **VirusTotal URL lookups are passive only**: `virustotal_lookup` reads an
  existing report via `GET /urls/{id}`. It never POSTs a URL for analysis, so
  no URL is submitted to the VirusTotal community; the active URL-submission
  mode from OpenOSINT is intentionally omitted (and URL lookup remains passive).
- **WHOIS via RDAP**: `whois_lookup` delegates to Scout's passive RDAP helper
  (`rdap.org`) rather than the `python-whois` port-43 client; existing DNS
  template tools complement it with domain-age/security-profile helpers.
- **Headers over query strings where supported**: VirusTotal, IP2Location,
  IPinfo, AbuseIPDB, Censys, GitHub, and HIBP keys/tokens go in headers.
  Shodan's official REST API requires a query parameter and is redacted in all
  errors. OpenOSINT sends IP2Location's key in the query string; Scout uses the
  documented Bearer header.
- **No hardcoded Sherlock false-positive denylist**: Scout reports Sherlock's
  raw `--print-all` results with absent/unanswered accounting rather than
  shipping a copied third-party exclusion list; verify claimed profiles at the
  source.
- **Not added (out of scope / paid third-party services)**: Bright Data SERP
  and Web Unlocker tools (`search_dorks_live`, `search_footprint`,
  `scrape_url`), GDELT globe, FollowTheMoney graph tools, `investigate_multi`,
  and OpenOSINT's Claude/agent runtime. Scout already has its own harness,
  web/DNS servers, research map, graph/link chart, and MCP server exposure.

## Tests

Hermetic tests live in `tests/test_osint_mcp.py` and
`tests/test_osint_ecosystem.py`. HTTP behavior is tested with
`httpx.MockTransport` (no real network); CLI behavior mocks executable
discovery and `subprocess.run`; the template test spawns the stdio server with
keys absent and verifies passive-only tool discovery, active opt-in hidden
behavior, `--allow-active`, classification/policy/rate limits, and missing-key
errors on call.
