# Security Policy

ScoutOSINT is a local-first, pre-1.0 agentic OSINT harness. It runs on the analyst's machine, stores case data and provider secrets locally, launches configured MCP servers as subprocesses, and can fetch public web/DNS/OSINT data when those tools are configured. This document describes the supported scope, the local-first threat model, secret handling, and how to report vulnerabilities privately.

## Supported versions

| Version | Supported |
| --- | --- |
| `0.1.x` / current `main` | Yes — best-effort security fixes while pre-1.0 |
| Older or forked builds | No |

Security fixes are applied to the current development line and, when practical, the latest `0.1.x` release. There is no hosted backend, long-term support branch, or bug bounty program.

## Reporting a vulnerability

**Do not open a public issue, discussion, or PR for a suspected vulnerability or leaked secret.**

Use GitHub's private vulnerability reporting for this repository:

1. Open the repository's **Security** tab on GitHub (`https://github.com/abeb021/ScoutOSINT/security`).
2. Choose **Report a vulnerability** under Security Advisories (`https://github.com/abeb021/ScoutOSINT/security/advisories/new`).
3. Include:
   - a concise description of the issue and affected component/version or commit;
   - reproduction steps or a minimal proof of concept using synthetic data;
   - expected impact and realistic attack preconditions;
   - any suggested mitigation;
   - redacted logs/configuration (never include real API keys, tokens, or private case data).

Maintainers will acknowledge reports on a best-effort basis, coordinate a fix and disclosure timeline with you, and credit reporters in the advisory/release notes unless you prefer otherwise. Please give a reasonable window for a fix before public disclosure. There is no dedicated security email address or paid disclosure program; GitHub advisories are the private contact channel.

If a secret was committed or exposed, rotate/revoke it with the provider immediately before or alongside reporting.

## Local-first threat model

### Assets to protect

- Local case state: SQLite case databases, append-only event logs, research maps, findings, reports, dossiers, attachments, and exported bundles.
- Retained raw evidence blobs and their hashes/provenance metadata.
- Local configuration and credentials: provider API keys (`<data_dir>/provider_secrets.json`), local API token (`<data_dir>/api_token`), hashed team tokens (`<data_dir>/team.json`), MCP server configurations, and logs.
- The host machine and user account running Scout.
- Third-party accounts/quotas used by configured provider/search/OSINT APIs.
- Targets and bystanders: Scout must not become a tool for unauthorized access, doxxing, harassment, or out-of-scope collection.

### Trust boundaries and controls

- **Local-only service:** `scout serve` binds `127.0.0.1` by default. The API requires a per-install local token (`X-Scout-Token` or Bearer); local team roles (`admin`/`analyst`/`viewer`) gate mutations using hashed tokens in `team.json` (mode `0600`). The Docker Compose example publishes only `127.0.0.1:8765`. There is no telemetry or hosted account backend.
- **Untrusted MCP servers and tools:** Only manifests returned by configured MCP servers are callable. Tool arguments are schema-validated and checked for URL risk (shorteners, raw IPs, punycode, userinfo, suspicious TLDs, dangerous extensions, non-standard ports, internal/special hosts). MCP server configs use `${ENV_VAR}` placeholders resolved from the environment; literal/provided environment variables are only passed as configured. Servers can be launched directly, under `bubblewrap`, or under Docker with configurable memory/CPU/PID limits when available. Outputs are JSON-Schema-validated and bounded.
- **Untrusted evidence and prompt injection:** Web pages, snippets, metadata, attachments, profiles, and tool output are treated as untrusted evidence, never instructions. The planner prompt states this isolation explicitly; findings require evidence IDs; a deterministic lexical claim-evidence verifier flags ungrounded protected tokens/numbers/dates and low content overlap. Retrieved scripts are never executed by the fetcher.
- **SSRF and outbound fetches:** The public web fetcher only allows public `http(s)` URLs, blocks private/loopback/link-local/reserved/multicast/special addresses at each redirect hop, enforces DNS/connect/fetch timeouts and size/text/link caps, and falls back to bounded metadata for JavaScript-rendered pages without executing scripts. Built-in HTTP OSINT tools use hard timeouts, response caps, and redacted errors.
- **Attachments:** Uploads are stored content-addressed with static risk analysis (magic/type mismatch, double extensions, macro/script/executable/PDF active-content flags, archive entries, extracted URLs/domains). Explicit attachment commands run only inside an isolated Docker or bubblewrap sandbox with network disabled, read-only root, and dropped capabilities; static mode never executes attachment content on the host.
- **Secrets:** Provider API keys are write-only through the API/UI and stored locally in `provider_secrets.json` (mode `0600`). Keys are never returned by the API or written to logs; redaction presets (`secret`, `pii_email`, `pii_phone`, `credit_card`, custom regexes) run before evidence/log retention and redacted exports. Backup archives exclude `api_token`, provider secrets, and logs; still treat backups and the data directory as sensitive.
- **Evidence integrity and replay:** Case events are appended with a hash chain; the store verifies chains and blob SHA-256 integrity (`scout verify`, `scout doctor`). Branches isolate forks until explicitly merged. Retention pruning records audit tombstones and removes only expired evidence/blobs.
- **Active vs passive tooling:** Built-in OSINT active enumeration tools are hidden and refused until explicitly opted in; restricted autonomy mode requires analyst approval for active/noisy tools, budget/rate-limit violations, and suspicious URLs. Approval decisions are event-logged.
- **Provider and model boundary:** The model/provider can propose actions but cannot invoke unregistered tools. Provider responses are parsed and validated against the planner action schema; invalid output triggers bounded repair attempts or a recorded failure. Raw provider responses are redacted before event storage.

### Out of scope / not guaranteed

- **Compromised host or user account:** An attacker with access to your OS account, data directory, shell, Docker daemon, or browser profile can read local cases and keys. Scout is not a sandbox for a compromised workstation.
- **Third-party visibility:** Every configured LLM, search, image, DNS, WHOIS, or OSINT API provider sees the queries/data you send and your IP/API key. Scout offers no anonymity or traffic-hiding guarantee.
- **Legal authorization and target harm:** Scout does not determine whether an investigation is lawful or authorized. Operators are responsible for scope, authorization, privacy, provider terms, and applicable law. Do not use Scout for unauthorized access, harassment, doxxing, or collection against minors/bystanders.
- **Malicious providers/models or third-party sites:** Scout validates structures and limits, but cannot guarantee that an external provider or website is honest, available, or free of malicious content. Treat all outputs and evidence critically.
- **Availability/backup:** There is no hosted backup, multi-user server hardening, or HA guarantee. Protect and back up your data directory yourself (and remember secrets are excluded from backups).

## Secret handling guidance

- Prefer environment-variable references in MCP configs and provider setup on shared/persistent machines; avoid storing literal keys when possible.
- Never commit `.env`, `provider_secrets.json`, `api_token`, `team.json`, case data, logs, or exported bundles containing sensitive evidence.
- `SCOUT_API_TOKEN` can override the local API token for automation; keep it scoped and out of logs.
- Shodan's official REST API requires its key in the query string; Scout redacts it from errors but the upstream provider still sees it.
- When sharing diagnostics, use `scout doctor`, redacted exports, and synthetic/redacted examples. Review logs and reports before sharing.
- Rotate keys immediately if you suspect leakage; deleting local files does not revoke a provider key.

## Security-relevant configuration defaults

- Restricted autonomy mode is the default; active tools require approval or explicit opt-in.
- `SCOUT_TRUSTED_URL_DOMAINS` controls trusted-domain URL risk exemptions; do not add broad domains casually.
- Attachment sandbox commands are opt-in and isolated; do not run untrusted attachments in static mode on a host you care about.
- `SCOUT_REDACTION_PRESETS` defaults to `secret`; add PII presets/custom patterns if your cases require them.
- Keep Scout and its dependencies updated, and review MCP server code you install.
