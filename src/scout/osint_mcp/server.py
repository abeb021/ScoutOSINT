"""Open-source OSINT ecosystem stdio MCP server (newline-delimited JSON-RPC 2.0).

Exposes optional local CLI tools (Holehe email enumeration, Sherlock username
search), passive RDAP WHOIS, and keyed passive API lookups (Shodan host,
VirusTotal v3, IP2Location.io). API keys are read from environment variables
only; missing keys or missing CLIs return clear actionable errors on call
without preventing server discovery/initialization.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from ..osint_tools import (
    holehe_check,
    ip2location_lookup,
    sherlock_search,
    shodan_host_lookup,
    virustotal_lookup,
    whois_lookup,
)

PASSIVE_NETWORK_ANNOTATIONS: dict[str, Any] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "openWorldHint": True,
}

ENUMERATION_NETWORK_ANNOTATIONS: dict[str, Any] = {
    "readOnlyHint": False,
    "destructiveHint": False,
    "openWorldHint": True,
}

_STR = {"type": "string", "minLength": 1}
_OBJECT_OUTPUT_SCHEMA: dict[str, Any] = {"type": "object"}


def _schema(properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


TOOLS: list[dict[str, Any]] = [
    {
        "name": "holehe_check",
        "description": (
            "Check which websites have an account registered for an email address using "
            "the optional local Holehe CLI (active enumeration against many third-party "
            "sites; password-recovery probes are disabled). Returns normalized used sites, "
            "counts, or a clear error if Holehe is not installed/times out. Requires "
            "approval in restricted autonomy and a local `holehe` executable "
            "(install with pipx/pip or set SCOUT_HOLEHE_BIN)."
        ),
        "inputSchema": _schema(
            {
                "email": {
                    "type": "string",
                    "minLength": 3,
                    "maxLength": 254,
                    "description": "Target email address to check",
                }
            },
            ["email"],
        ),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": ENUMERATION_NETWORK_ANNOTATIONS,
    },
    {
        "name": "sherlock_search",
        "description": (
            "Search public sites for a username using the optional local Sherlock CLI "
            "(active enumeration across many third-party sites). Returns normalized "
            "found site names and profile URLs, or a clear error if Sherlock is not "
            "installed/times out. Requires approval in restricted autonomy and a local "
            "`sherlock` executable (install with pipx/pip or set SCOUT_SHERLOCK_BIN)."
        ),
        "inputSchema": _schema(
            {
                "username": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 65,
                    "pattern": "^@?[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$",
                    "description": "Username/handle to search (optional leading @)",
                }
            },
            ["username"],
        ),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": ENUMERATION_NETWORK_ANNOTATIONS,
    },
    {
        "name": "whois_lookup",
        "description": (
            "Look up passive domain WHOIS/RDAP registration data via rdap.org: registrar, "
            "registration/expiration dates, age, statuses, and nameservers."
        ),
        "inputSchema": _schema(
            {
                "domain": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 253,
                    "description": "Domain name to look up",
                }
            },
            ["domain"],
        ),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "shodan_host_lookup",
        "description": (
            "Look up passive Shodan host intelligence (open ports, hostnames, org/ISP/ASN, "
            "geo, services/banners, known CVEs) for a public IP or hostname. Requires "
            "SHODAN_API_KEY in the environment; hostnames are resolved via passive DoH."
        ),
        "inputSchema": _schema(
            {
                "ip_or_domain": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 253,
                    "description": "Public IP address or hostname to look up",
                }
            },
            ["ip_or_domain"],
        ),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "virustotal_lookup",
        "description": (
            "Look up threat intelligence for a domain, public IP, file hash (MD5/SHA-1/"
            "SHA-256), or http(s) URL via VirusTotal API v3. Auto-detects the indicator "
            "kind unless specified; returns normalized detection stats, reputation, "
            "votes, engine detections and metadata. Requires VIRUSTOTAL_API_KEY."
        ),
        "inputSchema": _schema(
            {
                "indicator": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 2048,
                    "description": "Domain, public IP, URL, or file hash to look up",
                },
                "kind": {
                    "type": "string",
                    "enum": ["auto", "domain", "ip", "url", "hash"],
                    "description": "Optional explicit indicator kind (default auto)",
                },
            },
            ["indicator"],
        ),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "ip2location_lookup",
        "description": (
            "Look up geolocation, ASN/ISP, proxy/threat and fraud data for a public IP "
            "via IP2Location.io. Requires IP2LOCATION_API_KEY in the environment."
        ),
        "inputSchema": _schema(
            {
                "ip": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 45,
                    "description": "Public IPv4 or IPv6 address to look up",
                }
            },
            ["ip"],
        ),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
]


def _tool_result(payload: object, *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
        "isError": is_error,
    }


def _required_string(arguments: dict[str, Any], key: str) -> str:
    value = arguments.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"missing or invalid required argument: {key}")
    return value.strip()


def _optional_kind(arguments: dict[str, Any]) -> str:
    value = arguments.get("kind")
    if value is None:
        return "auto"
    if not isinstance(value, str) or not value.strip():
        raise ValueError("kind must be a string")
    return value.strip().lower()


def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    try:
        if name == "holehe_check":
            email = _required_string(arguments, "email")
            return _tool_result(holehe_check(email))
        if name == "sherlock_search":
            username = _required_string(arguments, "username")
            return _tool_result(sherlock_search(username))
        if name == "whois_lookup":
            domain = _required_string(arguments, "domain")
            return _tool_result(whois_lookup(domain))
        if name == "shodan_host_lookup":
            target = _required_string(arguments, "ip_or_domain")
            return _tool_result(shodan_host_lookup(target))
        if name == "virustotal_lookup":
            indicator = _required_string(arguments, "indicator")
            kind = _optional_kind(arguments)
            return _tool_result(virustotal_lookup(indicator, kind=kind))
        if name == "ip2location_lookup":
            ip = _required_string(arguments, "ip")
            return _tool_result(ip2location_lookup(ip))
        return _tool_result({"error": f"unknown tool: {name}"}, is_error=True)
    except Exception as exc:
        return _tool_result({"error": str(exc) or exc.__class__.__name__}, is_error=True)


def handle_message(message: dict[str, Any]) -> dict[str, Any] | None:
    method = message.get("method")
    request_id = message.get("id")
    if method in {"notifications/initialized", "notifications/cancelled"}:
        return None
    if method == "initialize":
        params = message.get("params") or {}
        result: Any = {
            "protocolVersion": params.get("protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "scout-osint-mcp", "version": "0.1.0"},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = message.get("params") or {}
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


def main() -> None:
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
