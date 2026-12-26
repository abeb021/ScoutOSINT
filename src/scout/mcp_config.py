"""Local MCP server configuration store, validation, testing, and example templates."""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import threading
from pathlib import Path
from typing import Any

from pydantic import Field

from .domain.base import NonEmptyStr, ScoutModel
from .domain.tools import RateLimit
from .security.files import secure_write_text
from .tools.gateway import (
    MCPGateway,
    MCPServerConfig,
    SandboxMode,
    ToolGatewayError,
    ToolOverride,
    default_mcp_configs,
    resolve_server_config,
)

_PLACEHOLDER_FULL = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*(?::-.*)?\}$")
_PLACEHOLDER_ANY = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
_SECRET_TOKEN_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._-]{10,}"),
    re.compile(
        r"(?i)\b(?:api[_-]?key|token|secret|password|passwd|authorization)"
        r"\s*[=:]\s*(?!:-)(?!\$\{)[^\s'\"]+"
    ),
)
_SECRET_NAME_PATTERN = re.compile(
    r"(?i)(?:^|[_-])(?:"
    r"api[_-]?key|apikey|token|secret|password|passwd|pwd|auth|authorization|"
    r"credential|credentials|access[_-]?key|private[_-]?key|client[_-]?secret"
    r")(?:$|[_-])"
)
_SECRET_FLAGS = {
    "--api-key",
    "--api_key",
    "--apikey",
    "--auth-token",
    "--auth_token",
    "--access-token",
    "--access_token",
    "--password",
    "--passwd",
    "--secret",
    "--token",
}


class MCPTemplate(ScoutModel):
    id: NonEmptyStr
    name: NonEmptyStr
    description: NonEmptyStr
    category: NonEmptyStr
    config: MCPServerConfig
    requires_env: list[NonEmptyStr] = Field(default_factory=list)


def mcp_templates() -> list[MCPTemplate]:
    """Return optional example MCP server templates (no bundled OSINT data)."""

    return [
        MCPTemplate(
            id="web-public-sources",
            name="Public web + passive infrastructure sources",
            description=(
                "Built-in public-web OSINT source server: web search via the free keyless "
                "Exa MCP endpoint plus Wikipedia/Wikidata by default (optional "
                "Tavily/Brave/Serper API keys), safe public page fetcher (web_fetch) with SSRF "
                "guards, Wikipedia/Wikidata lookups, GitHub account/profile search, "
                "certificate transparency (crt.sh), Wayback CDX history, passive "
                "Shodan InternetDB IP exposure and RDAP IP registration data. No "
                "source data is bundled; queries "
                "happen live when a run executes."
            ),
            category="web",
            config=MCPServerConfig(
                id="web",
                command=sys.executable,
                args=["-m", "scout.web_mcp.server"],
                env={},
                sandbox=SandboxMode.DIRECT,
                allow_network=True,
                timeout_seconds=12,
                tool_overrides={
                    "web_search": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=20, per_seconds=60),
                    ),
                    "web_fetch": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=30, per_seconds=60),
                    ),
                    "wikipedia_search": ToolOverride(tool_class="passive", noise_level="none"),
                    "wikipedia_summary": ToolOverride(tool_class="passive", noise_level="none"),
                    "wikidata_search": ToolOverride(tool_class="passive", noise_level="none"),
                    "wikidata_entity": ToolOverride(tool_class="passive", noise_level="none"),
                    "github_user_search": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=10, per_seconds=60),
                    ),
                    "github_user_profile": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=20, per_seconds=60),
                    ),
                    "certificate_transparency": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=10, per_seconds=60),
                    ),
                    "wayback_snapshots": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=20, per_seconds=60),
                    ),
                    "ip_exposure_profile": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=20, per_seconds=60),
                    ),
                    "rdap_ip_lookup": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=20, per_seconds=60),
                    ),
                },
            ),
            requires_env=[],
        ),
        MCPTemplate(
            id="dns-auth-builtin",
            name="Passive DNS, email auth & WHOIS (built-in)",
            description=(
                "Built-in passive DNS/email-authentication/WHOIS server: DoH A/NS/MX/TXT "
                "lookups, SPF/DKIM/DMARC checks, RDAP WHOIS + domain age, and optional "
                "local bank-domain allowlist verification. Read-only network queries, "
                "no active probing of target infrastructure."
            ),
            category="dns",
            config=MCPServerConfig(
                id="dns",
                command=sys.executable,
                args=["-m", "scout.dns_mcp.server"],
                env={},
                sandbox=SandboxMode.DIRECT,
                allow_network=True,
                timeout_seconds=20,
                tool_overrides={
                    "dns_records": ToolOverride(
                        tool_class="passive",
                        noise_level="none",
                        rate_limit=RateLimit(max_calls=30, per_seconds=60),
                    ),
                    "dns_mx": ToolOverride(tool_class="passive", noise_level="none"),
                    "dns_txt": ToolOverride(tool_class="passive", noise_level="none"),
                    "dns_spf": ToolOverride(tool_class="passive", noise_level="none"),
                    "dns_dmarc": ToolOverride(tool_class="passive", noise_level="none"),
                    "dns_dkim": ToolOverride(tool_class="passive", noise_level="none"),
                    "whois_lookup": ToolOverride(tool_class="passive", noise_level="none"),
                    "domain_age": ToolOverride(tool_class="passive", noise_level="none"),
                    "domain_security_profile": ToolOverride(
                        tool_class="passive", noise_level="none"
                    ),
                    "bank_domain_check": ToolOverride(tool_class="passive", noise_level="none"),
                },
            ),
            requires_env=[],
        ),
        MCPTemplate(
            id="osint-tools",
            name="Open-source OSINT ecosystem tools (passive APIs + optional CLIs)",
            description=(
                "Built-in OSINT ecosystem server, passive by default: RDAP WHOIS, Shodan, "
                "VirusTotal, IP2Location, ipinfo, psbdmp, HIBP, AbuseIPDB, Censys, URLScan, "
                "GDELT, GitHub, dorks/reverse-image links, image metadata, local "
                "OpenSanctions screening, OCCRP Aleph public search, website profile, HTTPS "
                "posture, offline phone parsing, and bounded RSS/Atom. Active CLIs use "
                "--allow-active; onchain_lookup uses --allow-onchain (env flags also). "
                "Keys/paths use env placeholders; discovery needs none."
            ),
            category="osint",
            config=MCPServerConfig(
                id="osint",
                command=sys.executable,
                args=["-m", "scout.osint_mcp.server"],
                env={
                    "SHODAN_API_KEY": "${SHODAN_API_KEY:-}",
                    "VIRUSTOTAL_API_KEY": "${VIRUSTOTAL_API_KEY:-}",
                    "IP2LOCATION_API_KEY": "${IP2LOCATION_API_KEY:-}",
                    "HIBP_API_KEY": "${HIBP_API_KEY:-}",
                    "ABUSEIPDB_API_KEY": "${ABUSEIPDB_API_KEY:-}",
                    "CENSYS_API_TOKEN": "${CENSYS_API_TOKEN:-}",
                    "CENSYS_ORG_ID": "${CENSYS_ORG_ID:-}",
                    "CENSYS_API_ID": "${CENSYS_API_ID:-}",
                    "CENSYS_SECRET": "${CENSYS_SECRET:-}",
                    "URLSCAN_API_KEY": "${URLSCAN_API_KEY:-}",
                    "IPINFO_TOKEN": "${IPINFO_TOKEN:-}",
                    "GITHUB_TOKEN": "${GITHUB_TOKEN:-}",
                    "ALEPH_API_KEY": "${ALEPH_API_KEY:-}",
                    "ETHERSCAN_API_KEY": "${ETHERSCAN_API_KEY:-}",
                    "ETH_RPC_URL": "${ETH_RPC_URL:-}",
                    "SCOUT_OPENSANCTIONS_CSV": "${SCOUT_OPENSANCTIONS_CSV:-}",
                    "SCOUT_ONCHAIN_LABELS_FILE": "${SCOUT_ONCHAIN_LABELS_FILE:-}",
                    "SCOUT_OSINT_ALLOW_ONCHAIN": "${SCOUT_OSINT_ALLOW_ONCHAIN:-}",
                    "SCOUT_OSINT_ALLOW_ACTIVE": "${SCOUT_OSINT_ALLOW_ACTIVE:-}",
                    "PYTHONPATH": "${PYTHONPATH:-}",
                    "SCOUT_HOLEHE_BIN": "${SCOUT_HOLEHE_BIN:-}",
                    "SCOUT_SHERLOCK_BIN": "${SCOUT_SHERLOCK_BIN:-}",
                    "SCOUT_SUBLIST3R_BIN": "${SCOUT_SUBLIST3R_BIN:-}",
                    "SCOUT_PHONEINFOGA_BIN": "${SCOUT_PHONEINFOGA_BIN:-}",
                },
                sandbox=SandboxMode.DIRECT,
                allow_network=True,
                timeout_seconds=60,
                tool_overrides={
                    "holehe_check": ToolOverride(
                        tool_class="active",
                        noise_level="high",
                        rate_limit=RateLimit(max_calls=3, per_seconds=300),
                    ),
                    "sherlock_search": ToolOverride(
                        tool_class="active",
                        noise_level="high",
                        rate_limit=RateLimit(max_calls=3, per_seconds=300),
                    ),
                    "sublist3r_search": ToolOverride(
                        tool_class="active",
                        noise_level="high",
                        rate_limit=RateLimit(max_calls=3, per_seconds=300),
                    ),
                    "phoneinfoga_search": ToolOverride(
                        tool_class="active",
                        noise_level="high",
                        rate_limit=RateLimit(max_calls=3, per_seconds=300),
                    ),
                    "generate_dorks": ToolOverride(
                        tool_class="passive",
                        noise_level="none",
                        rate_limit=RateLimit(max_calls=30, per_seconds=60),
                    ),
                    "whois_lookup": ToolOverride(
                        tool_class="passive",
                        noise_level="none",
                        rate_limit=RateLimit(max_calls=20, per_seconds=60),
                    ),
                    "shodan_host_lookup": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=20, per_seconds=60),
                        auth_requirements=["SHODAN_API_KEY"],
                    ),
                    "shodan_search": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=10, per_seconds=60),
                        auth_requirements=["SHODAN_API_KEY"],
                    ),
                    "virustotal_lookup": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=4, per_seconds=60),
                        auth_requirements=["VIRUSTOTAL_API_KEY"],
                    ),
                    "ip2location_lookup": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=20, per_seconds=60),
                        auth_requirements=["IP2LOCATION_API_KEY"],
                    ),
                    "ipinfo_lookup": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=20, per_seconds=60),
                    ),
                    "paste_search": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=20, per_seconds=60),
                    ),
                    "github_lookup": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=10, per_seconds=60),
                    ),
                    "breach_lookup": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=4, per_seconds=60),
                        auth_requirements=["HIBP_API_KEY"],
                    ),
                    "abuseipdb_lookup": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=20, per_seconds=60),
                        auth_requirements=["ABUSEIPDB_API_KEY"],
                    ),
                    "censys_lookup": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=10, per_seconds=60),
                        auth_requirements=["CENSYS_API_TOKEN"],
                    ),
                    "urlscan_lookup": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=10, per_seconds=60),
                    ),
                    "gdelt_search": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=10, per_seconds=60),
                    ),
                    "reverse_image_links": ToolOverride(
                        tool_class="passive",
                        noise_level="none",
                        rate_limit=RateLimit(max_calls=30, per_seconds=60),
                    ),
                    "photo_metadata": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=20, per_seconds=60),
                    ),
                    "sanctions_screen": ToolOverride(
                        tool_class="passive",
                        noise_level="none",
                        rate_limit=RateLimit(max_calls=20, per_seconds=60),
                    ),
                    "aleph_search": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=10, per_seconds=60),
                        auth_requirements=["ALEPH_API_KEY"],
                    ),
                    "onchain_lookup": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=10, per_seconds=60),
                        auth_requirements=["ETHERSCAN_API_KEY", "ETH_RPC_URL"],
                    ),
                    "website_profile": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=20, per_seconds=60),
                    ),
                    "security_posture": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=20, per_seconds=60),
                    ),
                    "phone_intel_offline": ToolOverride(
                        tool_class="passive",
                        noise_level="none",
                        rate_limit=RateLimit(max_calls=60, per_seconds=60),
                    ),
                    "rss_feed": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=20, per_seconds=60),
                    ),
                },
            ),
            requires_env=[
                "SHODAN_API_KEY",
                "VIRUSTOTAL_API_KEY",
                "IP2LOCATION_API_KEY",
                "HIBP_API_KEY",
                "ABUSEIPDB_API_KEY",
                "CENSYS_API_TOKEN",
                "ALEPH_API_KEY",
                "ETHERSCAN_API_KEY",
                "ETH_RPC_URL",
            ],
        ),
        MCPTemplate(
            id="intel-sources",
            name="Extended source intelligence (built-in)",
            description=(
                "Built-in extended source server, passive by default: Tranco rank, URLhaus "
                "host reputation, hashed-email Gravatar, keys.openpgp.org key lookup, "
                "mail-provider/BIMI/SPF/DMARC DNS profile, SSRF-safe website fingerprint "
                "(headers, tech hints, favicon hash, analytics IDs), and optional keyed "
                "on-chain scam reports. Active handle/port checks stay hidden until "
                "SCOUT_INTEL_ALLOW_ACTIVE=1. Env placeholders only; no bundled data."
            ),
            category="osint",
            config=MCPServerConfig(
                id="intel",
                command=sys.executable,
                args=["-m", "scout.intel_mcp.server"],
                env={
                    "URLHAUS_AUTH_KEY": "${URLHAUS_AUTH_KEY:-}",
                    "ABUSE_CH_AUTH_KEY": "${ABUSE_CH_AUTH_KEY:-}",
                    "CHAINABUSE_API_KEY": "${CHAINABUSE_API_KEY:-}",
                    "SCAMSNIFFER_API_KEY": "${SCAMSNIFFER_API_KEY:-}",
                    "SCOUT_INTEL_ALLOW_ACTIVE": "${SCOUT_INTEL_ALLOW_ACTIVE:-}",
                },
                sandbox=SandboxMode.DIRECT,
                allow_network=True,
                timeout_seconds=30,
                tool_overrides={
                    "tranco_rank": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=20, per_seconds=60),
                    ),
                    "urlhaus_host": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=10, per_seconds=60),
                        auth_requirements=["URLHAUS_AUTH_KEY"],
                    ),
                    "gravatar_lookup": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=30, per_seconds=60),
                    ),
                    "pgp_key_lookup": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=20, per_seconds=60),
                    ),
                    "email_provider_profile": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=10, per_seconds=60),
                    ),
                    "website_fingerprint": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=10, per_seconds=60),
                    ),
                    "onchain_scam_reports": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=20, per_seconds=60),
                        auth_requirements=["CHAINABUSE_API_KEY", "SCAMSNIFFER_API_KEY"],
                    ),
                    "handle_presence": ToolOverride(
                        tool_class="active",
                        noise_level="high",
                        rate_limit=RateLimit(max_calls=3, per_seconds=300),
                    ),
                    "port_check": ToolOverride(
                        tool_class="active",
                        noise_level="high",
                        rate_limit=RateLimit(max_calls=2, per_seconds=300),
                    ),
                },
            ),
            requires_env=[],
        ),
        MCPTemplate(
            id="passive-dns-whois",
            name="Passive DNS / WHOIS MCP (template)",
            description=(
                "Example template for a user-supplied passive DNS/WHOIS MCP server. "
                "Replace command/args with your server; network is allowed. "
                "Mark any active tools with tool_overrides when configuring."
            ),
            category="dns",
            config=MCPServerConfig(
                id="dns-whois",
                command="${SCOUT_MCP_PYTHON:-python3}",
                args=["-m", "your_dns_whois_mcp"],
                env={},
                sandbox=SandboxMode.BUBBLEWRAP,
                allow_network=True,
                timeout_seconds=30,
                tool_overrides={
                    "whois": ToolOverride(tool_class="passive", noise_level="none"),
                    "dns_lookup": ToolOverride(tool_class="passive", noise_level="none"),
                },
            ),
            requires_env=["SCOUT_MCP_PYTHON"],
        ),
        MCPTemplate(
            id="public-search",
            name="Public web/search MCP (template)",
            description=(
                "Example template for a user-supplied search/browser MCP server. "
                "Prefer a dedicated API key env reference; mark browser/probe tools active "
                "if they touch target infrastructure."
            ),
            category="search",
            config=MCPServerConfig(
                id="public-search",
                command="${SCOUT_MCP_PYTHON:-python3}",
                args=["-m", "your_search_mcp"],
                env={"SEARCH_API_KEY": "${SEARCH_API_KEY}"},
                sandbox=SandboxMode.DOCKER,
                allow_network=True,
                timeout_seconds=45,
                sandbox_image="python:3.12-slim",
                tool_overrides={
                    "search": ToolOverride(
                        tool_class="passive",
                        noise_level="low",
                        rate_limit=RateLimit(max_calls=10, per_seconds=60),
                    )
                },
            ),
            requires_env=["SEARCH_API_KEY", "SCOUT_MCP_PYTHON"],
        ),
        MCPTemplate(
            id="internal-data",
            name="Internal HTTP/data adapter (template)",
            description=(
                "Example template for an internal data adapter. Network is disabled in "
                "the sandbox by default; add explicit tool overrides for your tools."
            ),
            category="internal",
            config=MCPServerConfig(
                id="internal-data",
                command="${SCOUT_MCP_PYTHON:-python3}",
                args=["-m", "your_internal_mcp"],
                env={"INTERNAL_API_TOKEN": "${INTERNAL_API_TOKEN}"},
                sandbox=SandboxMode.DOCKER,
                allow_network=False,
                memory_limit_mb=256,
                pids_limit=64,
                timeout_seconds=30,
            ),
            requires_env=["INTERNAL_API_TOKEN"],
        ),
    ]


class MCPConfigStore:
    """Persist user-managed MCP server configs in <data_dir>/mcp_servers.json."""

    def __init__(
        self,
        data_dir: Path,
        *,
        env_config_path: Path | None = None,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.path = self.data_dir / "mcp_servers.json"
        self.env_config_path = env_config_path
        self._lock = threading.RLock()

    def load(self) -> list[MCPServerConfig]:
        with self._lock:
            if self.path.exists():
                return self._load_file(self.path)
            if self.env_config_path is not None and self.env_config_path.exists():
                return self._load_file(self.env_config_path)
            return default_mcp_configs()

    @staticmethod
    def _load_file(path: Path) -> list[MCPServerConfig]:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            raw = raw.get("servers", [])
        if not isinstance(raw, list):
            raise ValueError(f"invalid MCP config file {path}: expected list or servers object")
        configs = [MCPServerConfig.model_validate(item) for item in raw]
        validate_unique_server_ids(configs)
        return configs or default_mcp_configs()

    def save(self, configs: list[MCPServerConfig]) -> None:
        validate_unique_server_ids(configs)
        for config in configs:
            validate_config_for_api(config)
        with self._lock:
            payload = [config.model_dump(mode="json") for config in configs]
            secure_write_text(
                self.path,
                json.dumps(payload, indent=2, sort_keys=True) + "\n",
                mode=0o600,
            )

    def upsert(self, config: MCPServerConfig) -> list[MCPServerConfig]:
        validate_config_for_api(config)
        with self._lock:
            configs = self.load()
            updated = False
            for index, existing in enumerate(configs):
                if existing.id == config.id:
                    configs[index] = config
                    updated = True
                    break
            if not updated:
                configs.append(config)
            self.save(configs)
            return configs

    def delete(self, server_id: str) -> list[MCPServerConfig]:
        with self._lock:
            configs = self.load()
            filtered = [config for config in configs if config.id != server_id]
            if len(filtered) == len(configs):
                raise KeyError(f"MCP server not found: {server_id}")
            if not filtered:
                raise ValueError("cannot delete the last MCP server")
            self.save(filtered)
            return filtered

    def public_configs(self) -> list[dict[str, Any]]:
        return [mask_server_config(config) for config in self.load()]

    def seed_first_run_web_defaults(self) -> bool:
        """Persist the built-in keyless public web config on first run.

        Only acts when no persisted ``mcp_servers.json`` and no existing
        ``SCOUT_MCP_CONFIG`` file is present, so existing user configs are never
        overwritten. Returns True when the default file was written.
        """

        with self._lock:
            if self.path.exists():
                return False
            if self.env_config_path is not None and self.env_config_path.exists():
                return False
            template = next(
                (item for item in mcp_templates() if item.id == "web-public-sources"),
                None,
            )
            if template is None:  # pragma: no cover - template set is static
                return False
            self.save([template.config.model_copy(deep=True)])
            return True


def _looks_like_literal_secret(value: str) -> bool:
    return any(pattern.search(value) for pattern in _SECRET_TOKEN_PATTERNS)


def _is_secret_name(name: str) -> bool:
    return bool(_SECRET_NAME_PATTERN.search(name))


def _is_secret_flag(flag: str) -> bool:
    lowered = flag.lower()
    return lowered in _SECRET_FLAGS or _is_secret_name(lowered.lstrip("-"))


def _has_malformed_placeholder(value: str) -> bool:
    stripped = _PLACEHOLDER_ANY.sub("", value)
    if "${" in stripped:
        return True
    for match in _PLACEHOLDER_ANY.finditer(value):
        if match.group(2) is not None and "${" in match.group(2):
            return True
    return False


def _validate_placeholder_defaults(
    value: str, *, context: str, secret_context: bool = False
) -> None:
    for match in _PLACEHOLDER_ANY.finditer(value):
        name = match.group(1)
        default = match.group(2)
        if default is None or default == "":
            continue
        if secret_context or _is_secret_name(name) or _looks_like_literal_secret(default):
            raise ValueError(
                f"{context} must not embed a literal secret default; "
                f"use ${{{name}:-}} with the secret supplied via the environment"
            )


def _mask_placeholder_defaults(value: str, *, secret_context: bool = False) -> str:
    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        default = match.group(2)
        if default is None or default == "":
            return match.group(0)
        if secret_context or _is_secret_name(name) or _looks_like_literal_secret(default):
            return f"${{{name}:-***}}"
        return match.group(0)

    return _PLACEHOLDER_ANY.sub(replace, value)


def _mask_value(value: str, *, secret_context: bool = False) -> str:
    if _looks_like_literal_secret(value):
        return "***"
    return _mask_placeholder_defaults(value, secret_context=secret_context)


def _mask_env_value(value: str, key: str = "") -> str:
    if not _PLACEHOLDER_FULL.match(value):
        return "***"
    if _looks_like_literal_secret(value):
        return "***"
    return _mask_placeholder_defaults(value, secret_context=_is_secret_name(key))


def validate_unique_server_ids(configs: list[MCPServerConfig]) -> None:
    seen: set[str] = set()
    for config in configs:
        if config.id in seen:
            raise ValueError(f"duplicate MCP server id: {config.id}")
        if "." in config.id:
            raise ValueError(
                f"ambiguous MCP server id '{config.id}': '.' is reserved as the manifest "
                "namespace separator"
            )
        seen.add(config.id)


def mask_server_config(config: MCPServerConfig) -> dict[str, Any]:
    """Mask literal env/argv secrets and placeholder defaults in API output."""

    data = config.model_dump(mode="json")
    env = dict(data.get("env") or {})
    data["env"] = {str(key): _mask_env_value(str(value), str(key)) for key, value in env.items()}
    raw_args = [str(arg) for arg in data.get("args") or []]
    masked_args: list[str] = []
    index = 0
    while index < len(raw_args):
        arg = raw_args[index]
        if _looks_like_literal_secret(arg):
            masked_args.append("***")
            index += 1
            continue
        flag, sep, inline_value = arg.partition("=")
        secret_flag = _is_secret_flag(flag)
        if sep:
            masked_args.append(f"{flag}={_mask_value(inline_value, secret_context=secret_flag)}")
            index += 1
            continue
        masked_args.append(_mask_value(arg))
        if (
            secret_flag
            and index + 1 < len(raw_args)
            and raw_args[index + 1]
            and not raw_args[index + 1].startswith("-")
        ):
            masked_args.append(_mask_value(raw_args[index + 1], secret_context=True))
            index += 2
            continue
        index += 1
    data["args"] = masked_args
    data["command"] = _mask_value(str(data.get("command") or ""))
    return data


def validate_config_for_api(config: MCPServerConfig) -> None:
    """Validate user-supplied configs before persistence.

    Env values must be ``${ENV_VAR}`` style references (no raw literals or
    non-empty secret defaults), argv must not embed literal secret-looking
    values, and all referenced env vars must be set or have ``:-`` defaults.
    Prevents storing secrets or configs that cannot resolve at reload time.
    """

    if "." in str(config.id):
        raise ValueError(
            f"ambiguous MCP server id '{config.id}': '.' is reserved as the manifest "
            "namespace separator"
        )
    for key, value in config.env.items():
        text = str(value)
        if not _PLACEHOLDER_FULL.match(text):
            raise ValueError(
                f"env value for '{key}' must be an environment reference like ${{{key}}}"
            )
        if _has_malformed_placeholder(text):
            raise ValueError(f"env value for '{key}' contains a malformed environment reference")
        _validate_placeholder_defaults(
            text, context=f"env value for '{key}'", secret_context=_is_secret_name(str(key))
        )
        if _looks_like_literal_secret(text):
            raise ValueError(
                f"env value for '{key}' must not contain a literal secret; "
                "use an environment reference"
            )
    command = str(config.command)
    if _has_malformed_placeholder(command):
        raise ValueError("command contains a malformed environment reference")
    _validate_placeholder_defaults(command, context="command")
    if _looks_like_literal_secret(command):
        raise ValueError("command must not contain a literal secret; use an environment reference")
    for index, arg in enumerate(config.args):
        if _has_malformed_placeholder(arg):
            raise ValueError("args contain a malformed environment reference")
        flag, sep, inline_value = arg.partition("=")
        secret_flag = _is_secret_flag(flag)
        if sep and secret_flag:
            _validate_placeholder_defaults(
                inline_value, context=f"value for {flag}", secret_context=True
            )
        else:
            _validate_placeholder_defaults(arg, context="args")
        if _looks_like_literal_secret(arg):
            raise ValueError("args must not contain a literal secret; use an environment reference")
        if secret_flag:
            if sep:
                if inline_value and "${" not in inline_value:
                    raise ValueError(
                        f"value for {flag} must be an environment reference like ${{ENV_VAR}}"
                    )
            elif index + 1 < len(config.args):
                next_arg = config.args[index + 1]
                if next_arg and not next_arg.startswith("-"):
                    if "${" not in next_arg:
                        raise ValueError(
                            f"value for {flag} must be an environment reference like ${{ENV_VAR}}"
                        )
                    _validate_placeholder_defaults(
                        next_arg, context=f"value for {flag}", secret_context=True
                    )
    missing = unresolved_env_references(config)
    if missing:
        raise ValueError(
            "unresolved environment reference(s): "
            + ", ".join(missing)
            + "; set the variable(s) or add defaults like ${VAR:-}"
        )


def check_sandbox_available(config: MCPServerConfig) -> tuple[bool, str]:
    if config.sandbox is SandboxMode.DIRECT:
        return True, "direct process execution"
    if config.sandbox is SandboxMode.BUBBLEWRAP:
        if shutil.which("bwrap") is None:
            return False, "bubblewrap requested but bwrap is not installed"
        return True, "bubblewrap available"
    if config.sandbox is SandboxMode.DOCKER:
        if shutil.which("docker") is None:
            return False, "docker requested but docker is not installed"
        return True, "docker available"
    return False, "unknown sandbox mode"


def test_server_config(config: MCPServerConfig) -> dict[str, Any]:
    """Launch one MCP server config, list tools, and report health/errors."""

    result: dict[str, Any] = {
        "id": config.id,
        "ok": False,
        "sandbox": config.sandbox.value,
        "tools": [],
        "error": None,
    }
    sandbox_ok, sandbox_detail = check_sandbox_available(config)
    result["sandbox_detail"] = sandbox_detail
    if not sandbox_ok:
        result["error"] = sandbox_detail
        return result
    try:
        resolved = resolve_server_config(config)
    except (ToolGatewayError, ValueError, OSError) as exc:
        result["error"] = str(exc)
        return result
    gateway = MCPGateway([resolved], timeout=min(config.timeout_seconds, 10.0))
    try:
        manifests = gateway.list_manifests()
        result["ok"] = True
        result["tools"] = [
            {
                "id": manifest.id,
                "name": manifest.name,
                "tool_class": manifest.tool_class.value,
                "noise_level": manifest.noise_level.value,
                "description": manifest.description,
            }
            for manifest in manifests
        ]
    except (ToolGatewayError, ValueError, OSError) as exc:
        result["error"] = str(exc)
    finally:
        gateway.close()
    return result


def test_configs(configs: list[MCPServerConfig]) -> dict[str, Any]:
    servers = [test_server_config(config) for config in configs]
    return {
        "ok": bool(servers) and all(item["ok"] for item in servers),
        "servers": servers,
        "tool_count": sum(len(item["tools"]) for item in servers),
    }


def import_mcp_config_file(data_dir: Path, file_path: Path) -> list[MCPServerConfig]:
    store = MCPConfigStore(data_dir)
    configs = store._load_file(Path(file_path))
    for config in configs:
        validate_config_for_api(config)
    store.save(configs)
    return configs


def env_reference_names(config: MCPServerConfig) -> list[str]:
    names: list[str] = []
    for value in [config.command, *config.args, *config.env.values()]:
        for match in re.findall(r"\$\{([A-Za-z_][A-Za-z0-9_]*)", value):
            names.append(match)
    return sorted(set(names))


def unresolved_env_references(config: MCPServerConfig) -> list[str]:
    missing: list[str] = []
    for name in env_reference_names(config):
        if not os.environ.get(name) and name not in missing:
            # placeholders with defaults are considered satisfied
            pattern = re.compile(r"\$\{" + re.escape(name) + r":-")
            combined = " ".join([config.command, *config.args, *config.env.values()])
            if not pattern.search(combined):
                missing.append(name)
    return missing
