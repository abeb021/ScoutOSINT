"""Minimal stdio MCP server exposing synthetic fixture tools.

Protocol: newline-delimited JSON-RPC 2.0 over stdin/stdout.
Passive tools cover person/username, company/registry, and domain/infrastructure
playbooks; active_probe is active/noisy and used for policy testing.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from .. import __version__
from .data import (
    active_probe,
    dns_lookup,
    fetch_profile,
    lookup_company,
    passive_dns,
    search_company,
    search_username,
    whois_domain,
)


def _string_schema(key: str, description: str) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {key: {"type": "string", "minLength": 1, "description": description}},
        "required": [key],
        "additionalProperties": False,
    }


PASSIVE_ANNOTATIONS: dict[str, Any] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "openWorldHint": False,
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "search_username",
        "description": (
            "Search the synthetic local fixture corpus for profiles matching a username. "
            "Passive and offline."
        ),
        "inputSchema": _string_schema("username", "Username or @handle to search"),
        "outputSchema": {
            "type": "object",
            "required": ["query", "normalized_username", "synthetic", "matches"],
            "properties": {
                "query": {"type": "string"},
                "normalized_username": {"type": "string"},
                "synthetic": {"type": "boolean"},
                "matches": {"type": "array"},
            },
        },
        "annotations": PASSIVE_ANNOTATIONS,
    },
    {
        "name": "fetch_profile",
        "description": "Fetch details for a synthetic fixture profile id. Passive and offline.",
        "inputSchema": _string_schema("profile_id", "Fixture profile id"),
        "annotations": PASSIVE_ANNOTATIONS,
    },
    {
        "name": "search_company",
        "description": "Search the synthetic company registry fixture. Passive and offline.",
        "inputSchema": _string_schema("query", "Company name or alias"),
        "annotations": PASSIVE_ANNOTATIONS,
    },
    {
        "name": "lookup_company",
        "description": "Look up a synthetic company registry record by id. Passive and offline.",
        "inputSchema": _string_schema("company_id", "Fixture company id"),
        "annotations": PASSIVE_ANNOTATIONS,
    },
    {
        "name": "whois_domain",
        "description": "Look up synthetic passive WHOIS metadata for a domain. Offline.",
        "inputSchema": _string_schema("domain", "Domain name"),
        "annotations": PASSIVE_ANNOTATIONS,
    },
    {
        "name": "dns_lookup",
        "description": "Resolve synthetic DNS records for a domain. Passive and offline.",
        "inputSchema": _string_schema("domain", "Domain name"),
        "annotations": PASSIVE_ANNOTATIONS,
    },
    {
        "name": "passive_dns",
        "description": "List synthetic passive-DNS hostnames for a domain. Passive and offline.",
        "inputSchema": _string_schema("domain", "Domain name"),
        "annotations": PASSIVE_ANNOTATIONS,
    },
    {
        "name": "active_probe",
        "description": (
            "Simulated active network probe against a target. Noisy and used for policy testing."
        ),
        "inputSchema": _string_schema("target", "Target identifier"),
        "outputSchema": {
            "type": "object",
            "required": ["target", "synthetic", "probe", "reachable"],
            "properties": {
                "target": {"type": "string"},
                "synthetic": {"type": "boolean"},
                "probe": {"type": "string"},
                "reachable": {"type": "boolean"},
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "openWorldHint": True,
        },
    },
]


def _tool_result(payload: object, *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
        "isError": is_error,
    }


def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    try:
        if name == "search_username":
            return _tool_result(search_username(str(arguments["username"])))
        if name == "fetch_profile":
            return _tool_result(fetch_profile(str(arguments["profile_id"])))
        if name == "search_company":
            return _tool_result(search_company(str(arguments["query"])))
        if name == "lookup_company":
            return _tool_result(lookup_company(str(arguments["company_id"])))
        if name == "whois_domain":
            return _tool_result(whois_domain(str(arguments["domain"])))
        if name == "dns_lookup":
            return _tool_result(dns_lookup(str(arguments["domain"])))
        if name == "passive_dns":
            return _tool_result(passive_dns(str(arguments["domain"])))
        if name == "active_probe":
            return _tool_result(active_probe(str(arguments["target"])))
        return _tool_result({"error": f"unknown tool: {name}"}, is_error=True)
    except (KeyError, ValueError, TypeError) as exc:
        return _tool_result({"error": str(exc)}, is_error=True)


def handle_message(message: dict[str, Any]) -> dict[str, Any] | None:
    method = message.get("method")
    request_id = message.get("id")
    if method == "notifications/initialized" or method == "notifications/cancelled":
        return None
    if method == "initialize":
        raw_params = message.get("params")
        params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
        result: Any = {
            "protocolVersion": params.get("protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "scout-fixture-mcp", "version": __version__},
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
