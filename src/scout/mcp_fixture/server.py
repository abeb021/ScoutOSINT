"""Minimal stdio MCP server exposing synthetic fixture tools.

Protocol: newline-delimited JSON-RPC 2.0 over stdin/stdout.
Tools: search_username / fetch_profile (passive) and active_probe (active/noisy).
"""

from __future__ import annotations

import json
import sys
from typing import Any

from .data import active_probe, fetch_profile, search_username

TOOLS: list[dict[str, Any]] = [
    {
        "name": "search_username",
        "description": (
            "Search the synthetic local fixture corpus for profiles matching a username. "
            "Passive and offline."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"username": {"type": "string", "minLength": 1}},
            "required": ["username"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "fetch_profile",
        "description": ("Fetch details for a synthetic fixture profile id. Passive and offline."),
        "inputSchema": {
            "type": "object",
            "properties": {"profile_id": {"type": "string", "minLength": 1}},
            "required": ["profile_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "active_probe",
        "description": (
            "Simulated active network probe against a target. Noisy and used for policy testing."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"target": {"type": "string", "minLength": 1}},
            "required": ["target"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": True},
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
        params = message.get("params") or {}
        result: Any = {
            "protocolVersion": params.get("protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "scout-fixture-mcp", "version": "0.1.0"},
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
