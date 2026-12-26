"""Passive DNS/RDAP stdio MCP server (newline-delimited JSON-RPC 2.0).

Exposes passive DNS record helpers, RDAP WHOIS/age lookups, a domain security
profile, and local bank allowlist checks:
dns_records, dns_mx, dns_txt, dns_spf, dns_dmarc, dns_dkim, whois_lookup,
domain_age, domain_security_profile, bank_domain_check.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from .. import __version__
from ..dns_tools import (
    check_bank_domain,
    dns_dkim,
    dns_dmarc,
    dns_mx,
    dns_records,
    dns_spf,
    dns_txt,
    domain_age,
    domain_security_profile,
    whois_lookup,
)

PASSIVE_NETWORK_ANNOTATIONS: dict[str, Any] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "openWorldHint": True,
}

LOCAL_ANNOTATIONS: dict[str, Any] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "openWorldHint": False,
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
        "name": "dns_records",
        "description": (
            "Resolve passive DNS records for a domain via DoH JSON and return normalized "
            "name/type/ttl/data answers."
        ),
        "inputSchema": _schema(
            {
                "domain": _STR,
                "record_type": {
                    "type": "string",
                    "minLength": 1,
                    "description": "DNS record type such as A, AAAA, MX, NS, TXT",
                },
            },
            ["domain"],
        ),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "dns_mx",
        "description": "Return normalized MX records sorted by priority.",
        "inputSchema": _schema({"domain": _STR}, ["domain"]),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "dns_txt",
        "description": "Return decoded TXT records for a domain.",
        "inputSchema": _schema({"domain": _STR}, ["domain"]),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "dns_spf",
        "description": "Extract SPF records, mechanisms, and the trailing all token.",
        "inputSchema": _schema({"domain": _STR}, ["domain"]),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "dns_dmarc",
        "description": "Query _dmarc.<domain> TXT records and parse DMARC tags and policy.",
        "inputSchema": _schema({"domain": _STR}, ["domain"]),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "dns_dkim",
        "description": (
            "Probe DKIM selectors under <selector>._domainkey.<domain> and parse key tags."
        ),
        "inputSchema": _schema(
            {
                "domain": _STR,
                "selector": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Optional single DKIM selector to check",
                },
            },
            ["domain"],
        ),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "whois_lookup",
        "description": "Look up passive RDAP WHOIS data from rdap.org for a domain.",
        "inputSchema": _schema({"domain": _STR}, ["domain"]),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "domain_age",
        "description": "Return RDAP registration dates, registrar, and domain age in days/years.",
        "inputSchema": _schema({"domain": _STR}, ["domain"]),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "domain_security_profile",
        "description": (
            "Authoritative aggregate for email/domain triage: returns A, NS, MX, TXT, SPF, "
            "DMARC, and DKIM results in one call. Do not re-query these individual record "
            "tools afterward unless this call errors."
        ),
        "inputSchema": _schema(
            {
                "domain": _STR,
                "dkim_selector": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Optional single DKIM selector to check",
                },
            },
            ["domain"],
        ),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "bank_domain_check",
        "description": (
            "Check a domain/email/URL against the optional local bank allowlist and report "
            "exact/subdomain matches or lookalikes. If allowlist_configured is false, no local "
            "bank list is configured; move on to passive WHOIS/domain evidence."
        ),
        "inputSchema": _schema(
            {
                "domain": _STR,
                "bank": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Optional bank name to scope the allowlist check",
                },
            },
            ["domain"],
        ),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": LOCAL_ANNOTATIONS,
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


def _optional_string(arguments: dict[str, Any], key: str) -> str | None:
    value = arguments.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"invalid optional argument: {key}")
    stripped = value.strip()
    return stripped or None


def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    try:
        if name == "dns_records":
            domain = _required_string(arguments, "domain")
            record_type = _optional_string(arguments, "record_type") or "A"
            return _tool_result(dns_records(domain, record_type=record_type))
        if name == "dns_mx":
            domain = _required_string(arguments, "domain")
            return _tool_result(dns_mx(domain))
        if name == "dns_txt":
            domain = _required_string(arguments, "domain")
            return _tool_result(dns_txt(domain))
        if name == "dns_spf":
            domain = _required_string(arguments, "domain")
            return _tool_result(dns_spf(domain))
        if name == "dns_dmarc":
            domain = _required_string(arguments, "domain")
            return _tool_result(dns_dmarc(domain))
        if name == "dns_dkim":
            domain = _required_string(arguments, "domain")
            selector = _optional_string(arguments, "selector")
            return _tool_result(dns_dkim(domain, selector=selector))
        if name == "whois_lookup":
            domain = _required_string(arguments, "domain")
            return _tool_result(whois_lookup(domain))
        if name == "domain_age":
            domain = _required_string(arguments, "domain")
            return _tool_result(domain_age(domain))
        if name == "domain_security_profile":
            domain = _required_string(arguments, "domain")
            dkim_selector = _optional_string(arguments, "dkim_selector")
            return _tool_result(domain_security_profile(domain, dkim_selector=dkim_selector))
        if name == "bank_domain_check":
            domain = _required_string(arguments, "domain")
            bank = _optional_string(arguments, "bank")
            return _tool_result(check_bank_domain(domain, bank=bank))
        return _tool_result({"error": f"unknown tool: {name}"}, is_error=True)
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
            "serverInfo": {"name": "scout-dns-mcp", "version": __version__},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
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
