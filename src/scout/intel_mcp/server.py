"""Extended source-intelligence stdio MCP server (newline-delimited JSON-RPC 2.0).

Exposes passive-by-default source helpers: Tranco popularity rank, URLhaus host
reputation, Gravatar profile/avatar presence, keys.openpgp.org key lookup, mail
provider/BIMI DNS profile, bounded SSRF-safe website fingerprinting, and optional
keyed on-chain scam-report database lookups. Two active tools (username presence
across curated public platforms and TCP connect port checks) are hidden from
``tools/list`` and refused unless ``--allow-active`` or
``SCOUT_INTEL_ALLOW_ACTIVE=1`` is set. Keys come from environment variables only;
no datasets are bundled.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from .. import __version__
from ..intel_tools import (
    email_provider_profile,
    gravatar_lookup,
    handle_presence,
    onchain_scam_reports,
    pgp_key_lookup,
    port_check,
    tranco_rank,
    urlhaus_host,
    website_fingerprint,
)

ALLOW_ACTIVE_ENV = "SCOUT_INTEL_ALLOW_ACTIVE"
_TRUE_VALUES = {"1", "true", "yes", "on"}

PASSIVE_NETWORK_ANNOTATIONS: dict[str, Any] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "openWorldHint": True,
}

ACTIVE_NETWORK_ANNOTATIONS: dict[str, Any] = {
    "readOnlyHint": False,
    "destructiveHint": False,
    "openWorldHint": True,
}

_OBJECT_OUTPUT_SCHEMA: dict[str, Any] = {"type": "object"}

ACTIVE_TOOL_NAMES: frozenset[str] = frozenset({"handle_presence", "port_check"})

TOOL_NOTES: dict[str, str] = {
    "tranco_rank": "One request to the public Tranco rank API; no list is downloaded.",
    "urlhaus_host": (
        "One passive host lookup to URLhaus; no URL is submitted for scanning and the "
        "target host is not contacted."
    ),
    "gravatar_lookup": (
        "Requests Gravatar using the locally computed MD5 hash; the raw email is not sent."
    ),
    "pgp_key_lookup": (
        "One request to keys.openpgp.org; parses the published key locally without "
        "verifying ownership."
    ),
    "email_provider_profile": (
        "Passive DoH TXT/MX queries; classifies provider heuristically from DNS only."
    ),
    "website_fingerprint": (
        "One bounded SSRF-safe page fetch plus optional favicon fetch; never executes scripts."
    ),
    "onchain_scam_reports": (
        "Optional keyed Chainabuse/ScamSniffer report lookups; membership is an unverified "
        "allegation, not a verdict."
    ),
    "handle_presence": (
        "Active username enumeration sends public requests to third-party platforms; "
        "expect rate limits/blocks and use only where authorized."
    ),
    "port_check": (
        "Active TCP connect probe of the target's resolved public addresses; only use with "
        "authorization. Unsolicited port scanning may be legally restricted."
    ),
}


def _active_enabled() -> bool:
    return os.environ.get(ALLOW_ACTIVE_ENV, "").strip().lower() in _TRUE_VALUES


def _label(name: str) -> str:
    if name in ACTIVE_TOOL_NAMES:
        return "[active — off by default, needs --allow-active]"
    return "[passive]"


def _describe(name: str, base: str) -> str:
    return f"{base} {_label(name)} {TOOL_NOTES[name]}"


def _schema(properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


def _tool(
    name: str,
    base_description: str,
    schema: dict[str, Any],
    annotations: dict[str, Any],
) -> dict[str, Any]:
    return {
        "name": name,
        "description": _describe(name, base_description),
        "inputSchema": schema,
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": annotations,
    }


TOOLS: list[dict[str, Any]] = [
    _tool(
        "tranco_rank",
        (
            "Look up a domain's passive Tranco popularity rank via the public API. "
            "Returns latest rank/date, bounded historical ranks, and a clear not-found "
            "or rate-limit error; no local list is downloaded."
        ),
        _schema(
            {
                "domain": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 253,
                    "description": "Domain to check in the Tranco popularity ranking.",
                }
            },
            ["domain"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "urlhaus_host",
        (
            "Check a domain or public IP against URLhaus's passive host reputation API. "
            "Returns found state, URL/online counts, bounded listed URLs, blacklists, "
            "reputation and source link. Never submits a URL for scanning; optional "
            "URLHAUS_AUTH_KEY / ABUSE_CH_AUTH_KEY header is supported when the API asks."
        ),
        _schema(
            {
                "host": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 253,
                    "description": "Domain name or public IP address to check.",
                }
            },
            ["host"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "gravatar_lookup",
        (
            "Check Gravatar profile and avatar presence for an email without sending the "
            "raw address: the MD5 of the trimmed lower-cased email is sent instead. "
            "Returns bounded profile fields, accounts, verified accounts, URLs and avatar "
            "status; 404 is handled cleanly as absent."
        ),
        _schema(
            {
                "email": {
                    "type": "string",
                    "minLength": 3,
                    "maxLength": 254,
                    "description": "Email address to hash locally for the Gravatar lookup.",
                }
            },
            ["email"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "pgp_key_lookup",
        (
            "Look up a verified email's published OpenPGP key on keys.openpgp.org. Returns "
            "found state, key byte size, parsed primary-key fingerprint/key id/creation "
            "time/algorithm, bounded user IDs, and 404 handling; keys are not trusted as "
            "ownership proof."
        ),
        _schema(
            {
                "email": {
                    "type": "string",
                    "minLength": 3,
                    "maxLength": 254,
                    "description": "Email address whose published PGP key to look up.",
                }
            },
            ["email"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "email_provider_profile",
        (
            "Build a passive mail-provider/BIMI DNS profile for a domain via DoH: MX "
            "hosts, heuristic provider guess/confidence/evidence, BIMI record/logo/"
            "authority, and SPF/DMARC presence. Heuristic classification only."
        ),
        _schema(
            {
                "domain": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 253,
                    "description": "Domain whose mail DNS profile to inspect.",
                }
            },
            ["domain"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "website_fingerprint",
        (
            "Fetch a public http(s) webpage with SSRF/private-address guards, bounded "
            "bytes/timeouts, manual redirect validation and no script execution. Returns "
            "status/title/headers, generic tech hints with evidence, favicon URL/SHA-256, "
            "normalized analytics IDs, and weak same-operator signals."
        ),
        _schema(
            {
                "url": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 4096,
                    "description": "Public http(s) page URL to fingerprint.",
                }
            },
            ["url"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "handle_presence",
        (
            "ACTIVE username-presence check across curated public platforms (bounded "
            "concurrency, ~4s/host timeout, honest UA, no login/CAPTCHA bypass). HTTP 200 "
            "is found, 404/410 absent, redirects/401/403/429/5xx/challenges/timeouts "
            "unknown. Use only where authorized; noisy enumeration."
        ),
        _schema(
            {
                "username": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 65,
                    "description": "Username/handle to check (optional leading @).",
                }
            },
            ["username"],
        ),
        ACTIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "onchain_scam_reports",
        (
            "Check an EVM address (0x + 40 hex) against optional keyed scam/phishing "
            "report databases (Chainabuse, and ScamSniffer when its endpoint URL is "
            "configured). Returns bounded normalized reports, screened/missing/error source "
            "lists, and a clear missing-key error when no source is configured. Report "
            "membership is an unverified allegation, never a verdict."
        ),
        _schema(
            {
                "address": {
                    "type": "string",
                    "minLength": 42,
                    "maxLength": 42,
                    "pattern": "^0x[0-9a-fA-F]{40}$",
                    "description": "EVM address (0x followed by 40 hexadecimal chars).",
                }
            },
            ["address"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "port_check",
        (
            "ACTIVE TCP connect check on a public host/IP for up to 10 ports (default "
            "80,443). Resolves first and rejects private/loopback/link-local/reserved/"
            "non-global targets; ~1s timeout, max 4 workers, no banners or exploitation. "
            "Authorized use only; scanning may be illegal. Reports "
            "open/closed/filtered/error."
        ),
        _schema(
            {
                "host": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 253,
                    "description": "Public domain name or public IP address to probe.",
                },
                "ports": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 10,
                    "uniqueItems": True,
                    "items": {"type": "integer", "minimum": 1, "maximum": 65535},
                    "description": "Optional list of 1-10 unique TCP ports (default 80,443).",
                },
            },
            ["host"],
        ),
        ACTIVE_NETWORK_ANNOTATIONS,
    ),
]


def _tool_result(payload: object, *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
        "isError": is_error,
    }


def _visible_tools() -> list[dict[str, Any]]:
    if _active_enabled():
        return TOOLS
    return [tool for tool in TOOLS if tool["name"] not in ACTIVE_TOOL_NAMES]


def _disabled_payload(name: str) -> dict[str, Any]:
    how_to_enable = (
        f"Enable with --allow-active in the MCP server args or {ALLOW_ACTIVE_ENV}=1 in the "
        "MCP server env. Active tools send traffic to third-party platforms or target "
        "infrastructure; only use them with authorization."
    )
    reason = TOOL_NOTES.get(name, "non-passive tool")
    return {
        "error": f"tool {name} is disabled in passive mode; {how_to_enable}",
        "status": "disabled_in_passive_mode",
        "tool": name,
        "noise": "active/high",
        "reason": reason,
        "how_to_enable": how_to_enable,
    }


def _required_string(arguments: dict[str, Any], key: str) -> str:
    value = arguments.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"missing or invalid required argument: {key}")
    return value.strip()


def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name in ACTIVE_TOOL_NAMES and not _active_enabled():
        return _tool_result(_disabled_payload(name), is_error=True)
    try:
        if name == "tranco_rank":
            result: Any = tranco_rank(_required_string(arguments, "domain"))
        elif name == "urlhaus_host":
            result = urlhaus_host(_required_string(arguments, "host"))
        elif name == "gravatar_lookup":
            result = gravatar_lookup(_required_string(arguments, "email"))
        elif name == "pgp_key_lookup":
            result = pgp_key_lookup(_required_string(arguments, "email"))
        elif name == "email_provider_profile":
            result = email_provider_profile(_required_string(arguments, "domain"))
        elif name == "website_fingerprint":
            result = website_fingerprint(_required_string(arguments, "url"))
        elif name == "handle_presence":
            result = handle_presence(_required_string(arguments, "username"))
        elif name == "onchain_scam_reports":
            result = onchain_scam_reports(_required_string(arguments, "address"))
        elif name == "port_check":
            host = _required_string(arguments, "host")
            raw_ports = arguments.get("ports")
            ports = raw_ports if isinstance(raw_ports, list) else None
            if raw_ports is not None and not isinstance(raw_ports, list):
                raise ValueError("ports must be an array of integers")
            result = port_check(host, ports)
        else:
            return _tool_result({"error": f"unknown tool: {name}"}, is_error=True)
        is_error = bool(
            isinstance(result, dict)
            and isinstance(result.get("error"), str)
            and result.get("error")
        )
        return _tool_result(result, is_error=is_error)
    except Exception as exc:
        return _tool_result({"error": str(exc) or exc.__class__.__name__}, is_error=True)


def handle_message(message: dict[str, Any]) -> dict[str, Any] | None:
    method = message.get("method")
    request_id = message.get("id")
    if method in {"notifications/initialized", "notifications/cancelled"}:
        return None
    if method == "initialize":
        raw_params = message.get("params")
        params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
        result: Any = {
            "protocolVersion": params.get("protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "scout-intel-mcp", "version": __version__},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": _visible_tools()}
    elif method == "tools/call":
        raw_params = message.get("params")
        params = raw_params if isinstance(raw_params, dict) else {}
        name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            arguments = {}
        result = _call_tool(name, arguments)
    else:
        if request_id is None:
            return None
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32601, "message": f"method not found: {method}"},
        }
    if request_id is None:
        return None
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="scout-intel-mcp",
        description="Scout extended source-intelligence MCP server (stdio).",
    )
    parser.add_argument(
        "--allow-active",
        action="store_true",
        help=(
            "Also list/call active tools that touch third-party platforms or target "
            "infrastructure (handle_presence, port_check). Off by default: the server lists "
            f"passive tools only. Same as {ALLOW_ACTIVE_ENV}=1."
        ),
    )
    args = parser.parse_args(argv)
    if args.allow_active:
        os.environ[ALLOW_ACTIVE_ENV] = "1"
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(message, dict):
            continue
        response = handle_message(message)
        if response is not None:
            sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
