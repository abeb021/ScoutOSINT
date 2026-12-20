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

- Local case state: SQLite/SQLCipher case databases, append-only event logs, research maps, findings, reports, dossiers, attachments, and exported bundles. Case databases can be encrypted at rest with SQLCipher when `SCOUT_DB_PASSPHRASE` is set; evidence blobs remain plaintext files under private `0700` case dirs with `0600` permissions.
- Retained raw evidence blobs and their hashes/provenance metadata.
- Local configuration and credentials: provider API keys (`<data_dir>/provider_secrets.json`), local API token (`<data_dir>/api_token`), hashed team tokens (`<data_dir>/team.json`), MCP server configurations, and logs.
- The host machine and user account running Scout.
- Third-party accounts/quotas used by configured provider/search/OSINT APIs.
- Targets and bystanders: Scout must not become a tool for unauthorized access, doxxing, harassment, or out-of-scope collection.

### Trust boundaries and controls

- **Local-only service:** `scout serve` binds `127.0.0.1` by default. The API requires a per-install local token (`X-Scout-Token` or Bearer); local team roles (`admin`/`analyst`/`viewer`) gate mutations using hashed tokens in `team.json` (mode `0600`). A Host-header allowlist (`localhost`, `127.0.0.1`, `[::1]`; override with `SCOUT_ALLOWED_HOSTS`) rejects DNS-rebinding requests, the served page carries a nonce-based CSP, responses add nosniff/frame-deny/referrer-policy headers, and request bodies are size-capped. The Docker Compose example publishes only `127.0.0.1:8765`. There is no telemetry or hosted account backend.
- **Optional at-rest database encryption:** When `SCOUT_DB_PASSPHRASE` is set (or passed explicitly to the store), case databases are opened through SQLCipher (AES-256) with immediate key validation; `scout encrypt` migrates plaintext databases and `scout decrypt --yes` converts back. Case export/import, backup/restore, and `scout verify` remain compatible. Evidence blobs are intentionally **not** encrypted by this mode (they stay content-addressed `0600` files inside private `0700` case directories); use OS/home disk encryption if blob confidentiality at rest is required.
- **Untrusted MCP servers and tools:** Only manifests returned by configured MCP servers are callable. Tool arguments are JSON-Schema-validated and checked for URL risk (shorteners, raw IPs, punycode, userinfo, suspicious TLDs, dangerous extensions, non-standard ports, internal/special hosts). MCP server configs use `${ENV_VAR}` placeholders resolved from the environment; literal/provided environment variables are only passed as configured, and the child process gets a scrubbed environment. Servers can be launched directly, under `bubblewrap` (minimal read-only system mounts, private namespaces, dropped capabilities, scrubbed env), or under non-root Docker with configurable memory/CPU/PID limits when available. JSON outputs are schema-validated where declared and protocol/tool output/argument sizes are bounded; plain-text tool output and failed/error tool calls are retained as bounded, redacted untrusted evidence (error payloads <=16 KB with sensitive argument keys redacted). Cross-run evidence deduplication reuses stored content only after redacted-content fingerprinting that ignores volatile fetch timestamps.
- **Untrusted evidence and prompt injection:** Web pages, snippets, metadata, attachments, profiles, and tool output are treated as untrusted evidence, never instructions. Planner state is wrapped in a fresh random-nonce `<<<UNTRUSTED_DATA_…>>>` delimiter block per request, delimiter-shaped tokens are scrubbed from the serialized state, and the system prompt names the exact delimiters and says to ignore commands inside them; findings require evidence IDs; a deterministic lexical claim-evidence verifier flags ungrounded protected tokens/numbers/dates and low content overlap, with conservative shorthand range/list expansion, grounded JSON list-length count hints, and morphology/synonym matching that still requires every expanded identifier/count to ground. Report sources, citations, and risk reasons are assembled deterministically outside the LLM. Retrieved scripts are never executed by the fetcher.
- **SSRF and outbound fetches:** The public web fetcher, media proxy, photo fetcher, website/profile/fingerprint/security-posture tools, RSS fetcher, and port/on-chain helpers only allow public targets, block private/loopback/link-local/reserved/multicast/special addresses (including IPv4-mapped IPv6), enforce DNS/connect/fetch timeouts and size/text/link caps, and revalidate every redirect hop. Default clients use a connect-time DNS-pinned transport (resolving and validating immediately before TCP connect, with proxy environment disabled) to close DNS-rebinding windows. Media is restricted to standard ports, raster magic bytes and non-compressed responses; photo fetching rejects redirects and compressed responses. Web fetching supports a default direct lane and a crawl lane that enforces per-origin `robots.txt`, plus per-host rate limiting and a bounded TTL cache; RSS/XML parsing rejects DTD/entity declarations. Built-in HTTP OSINT tools use hard timeouts, bounded response streams, and redacted errors.
- **Attachments:** Uploads are stored content-addressed with static risk analysis (magic/type mismatch, double extensions, macro/script/executable/PDF active-content flags, archive entries, extracted URLs/domains). Explicit attachment commands run only inside an isolated Docker or bubblewrap sandbox: network disabled, non-root Docker user / unprivileged bubblewrap namespaces, minimal read-only system mounts (not the full host root), read-only root, scrubbed environment, and dropped capabilities; static mode never executes attachment content on the host.
- **Secrets:** Provider API keys are write-only through the API/UI and stored locally in `provider_secrets.json` (mode `0600`) using atomic temp-file replacement; the data directory, case directories, and SQLite/log/team/MCP config files are created with private modes (`0700`/`0600`). Keys are never returned by the API or written to logs, and provider error bodies are redacted for the configured key. SQLCipher passphrases are read from `SCOUT_DB_PASSPHRASE` (or an explicit API argument) and are not persisted in the database/config. Redaction presets (`secret`, `pii_email`, `pii_phone`, `credit_card`, custom regexes) run before evidence/log retention and redacted exports. Backup archives exclude `api_token`, provider secrets, and logs; still treat backups and the data directory as sensitive. Watchlist notifications are opt-in and contentless (target name + "changed" only) and never include findings/report content; Telegram/SMTP credentials come only from environment variables.
- **Evidence integrity and replay:** Case events are appended with a hash chain; the store verifies chains and blob SHA-256 integrity (`scout verify`, `scout doctor`). Case-bundle import verifies the event chain, case/run/approval ownership, blob paths and SHA-256 digests, and caps bundle/member sizes. Backup restore only accepts allowlisted relative paths, refuses symlink escapes, and caps archive entries/sizes. Branches isolate forks until explicitly merged. Retention pruning records audit tombstones and removes only expired evidence/blobs.
- **Active vs passive tooling:** Built-in OSINT active enumeration tools and `handle_presence`/`port_check` are hidden and refused until explicitly opted in (`SCOUT_OSINT_ALLOW_ACTIVE` / `SCOUT_INTEL_ALLOW_ACTIVE`); `onchain_lookup` is separately hidden until `SCOUT_OSINT_ALLOW_ONCHAIN=1`; restricted autonomy mode requires analyst approval for active/noisy tools, budget/rate-limit violations, and suspicious URLs. Approval decisions are event-logged. Optional external datasets are never bundled or auto-downloaded: OpenSanctions screening reads a user-supplied local CSV (CC-BY-NC 4.0 notice in results), local label files are optional, and keyed APIs (Aleph, Etherscan, URLhaus, Chainabuse, ScamSniffer) are called only when configured.
- **Provider and model boundary:** The model/provider can propose actions but cannot invoke unregistered tools. Provider responses are parsed and validated against the planner action schema; invalid output triggers bounded repair attempts or a recorded failure. Raw provider responses are redacted before event storage. Provider profile base URLs must be absolute http(s) URLs without embedded credentials; API keys are stored only in the write-only secrets file.
- **Browser/UI rendering:** Server-injected Markdown/HTML/SVG is escaped; the SPA renders untrusted text through escaping helpers and `safeUrl()` (`http`/`https` only), proxies remote photos through the authenticated media proxy using blob URLs, and sets restrictive CSP/security headers on the index, reports, SVGs, media, and raw downloads. Raw evidence and attachments are always served as attachment downloads with `nosniff` and sandbox CSP.

### Out of scope / not guaranteed

- **Compromised host or user account:** An attacker with access to your OS account, data directory, shell, Docker daemon, or browser profile can read local cases and keys. Scout is not a sandbox for a compromised workstation.
- **OS keychain and at-rest encryption scope:** Scout does not integrate a platform keychain; provider keys live in a `0600` local file (or environment placeholders), and the SQLCipher passphrase is supplied through the environment. Anyone running as the same OS user can read local files/env and open an unlocked database; SQLCipher protects case databases at rest when the passphrase is unavailable, but **evidence blobs remain plaintext `0600` files** and keys/passphrases are not hardware-backed. On shared machines prefer environment-variable references, strict OS file permissions, and OS-level disk/home encryption.
- **Non-loopback serving:** Injected local tokens are delivered to the browser page served on allowed hosts. If you bind beyond loopback or add hosts to `SCOUT_ALLOWED_HOSTS`, protect the port with SSH tunneling, Tailscale ACLs, or an authenticated reverse proxy; anyone who can reach the UI can read the local token. The default loopback bind and Host allowlist are not a substitute for network access control.
- **Direct MCP/attachment execution modes:** Sandbox isolation is only as strong as the chosen mode and installed runtime (`bubblewrap`/Docker). `direct` MCP servers run as your user; Docker relies on a trusted daemon; explicit attachment commands are operator-supplied. Scout's own `mcp_server`/local API trust the local OS user and local stdio client.
- **Untrusted exports and rendered Markdown:** Report/Dossier Markdown/HTML/SVG exports include evidence text; treat exported files as untrusted when opening in other tools/renderers. The built-in UI escapes untrusted content and restricts links to http(s), but third-party Markdown/diagram renderers may interpret more syntax (for example Mermaid links/directives). Review before sharing.
- **Third-party visibility and data terms:** Every configured LLM, search, image, DNS, WHOIS, sanctions, on-chain, reputation, or OSINT API provider sees the queries/data you send and your IP/API key. Scout offers no anonymity or traffic-hiding guarantee. Third-party source terms/licences still apply (for example OpenSanctions data is CC-BY-NC 4.0 non-commercial with attribution, Etherscan label dumps are not bundled, and Aleph/Chainabuse/ScamSniffer/URLhaus usage is subject to each provider's terms); configure only sources you are authorized to use.
- **Legal authorization and target harm:** Scout does not determine whether an investigation is lawful or authorized. Operators are responsible for scope, authorization, privacy, provider terms, and applicable law. Do not use Scout for unauthorized access, harassment, doxxing, or collection against minors/bystanders.
- **Malicious providers/models or third-party sites:** Scout validates structures and limits, but cannot guarantee that an external provider or website is honest, available, or free of malicious content. Treat all outputs and evidence critically.
- **Availability/backup:** There is no hosted backup, multi-user server hardening, or HA guarantee. Protect and back up your data directory yourself (and remember secrets are excluded from backups).

## Secret handling guidance

- Prefer environment-variable references in MCP configs and provider setup on shared/persistent machines; avoid storing literal keys when possible.
- Use a strong, unique `SCOUT_DB_PASSPHRASE` if enabling SQLCipher, inject it from a secret manager/shell env (not committed files or process lists), and remember it is required to open the case databases; without it you cannot recover encrypted cases. Backups of encrypted databases still need the passphrase, and evidence blobs remain plaintext.
- Never commit `.env`, `provider_secrets.json`, `api_token`, `team.json`, case data, logs, or exported bundles containing sensitive evidence.
- `SCOUT_API_TOKEN` supplies the token for SDK/CLI clients (it does not change the server token); keep it scoped and out of logs.
- Shodan's official REST API requires its key in the query string; Scout redacts it from errors but the upstream provider still sees it.
- When sharing diagnostics, use `scout doctor`, redacted exports, and synthetic/redacted examples. Review logs and reports before sharing.
- Rotate keys immediately if you suspect leakage; deleting local files does not revoke a provider key.

## Security-relevant configuration defaults

- Restricted autonomy mode is the default; active tools require approval or explicit opt-in. `onchain_lookup`, `handle_presence`, and `port_check` are off by default until their explicit env/CLI opt-ins; SQLCipher encryption and watchlist notifications are off unless configured.
- `SCOUT_TRUSTED_URL_DOMAINS` controls trusted-domain URL risk exemptions; do not add broad domains casually.
- `SCOUT_ALLOWED_HOSTS` extends the API Host allowlist (default `localhost,127.0.0.1,[::1]` plus the test client host); only add hosts you intentionally expose, behind network access control. `*` disables Host validation and should not be used on shared networks.
- Attachment sandbox commands are opt-in and isolated; do not run untrusted attachments in static mode on a host you care about. Prefer `bubblewrap`/Docker over direct MCP server execution for untrusted code.
- `SCOUT_REDACTION_PRESETS` defaults to `secret`; add PII presets/custom patterns if your cases require them.
- Keep Scout and its dependencies updated, and review MCP server code you install.
