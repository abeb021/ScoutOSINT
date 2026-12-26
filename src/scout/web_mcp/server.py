"""Public-web OSINT stdio MCP server (newline-delimited JSON-RPC 2.0).

Exposes bounded public page fetching plus keyless/keyed search providers and
passive infrastructure helpers: web_search, web_fetch, wikipedia_search,
wikipedia_summary, wikidata_search, wikidata_entity, github_user_search,
github_user_profile, certificate_transparency, wayback_snapshots,
ip_exposure_profile and rdap_ip_lookup.
"""

from __future__ import annotations

import atexit
import json
import sys
import threading
from typing import Any

from .. import __version__
from ..web_tools import (
    WebFetcher,
    certificate_transparency,
    github_user_profile,
    github_user_search,
    ip_exposure_profile,
    multi_search,
    rdap_ip_lookup,
    wayback_snapshots,
    wikidata_entity,
    wikidata_search,
    wikipedia_search,
    wikipedia_summary,
)

DEFAULT_MAX_RESULTS = 8
MAX_RESULTS_CAP = 20

_FETCHER_LOCK = threading.Lock()
_SHARED_FETCHER: Any = None
_SHARED_FETCHER_CLASS: type | None = None


def _close_shared_fetcher() -> None:
    global _SHARED_FETCHER, _SHARED_FETCHER_CLASS
    with _FETCHER_LOCK:
        fetcher = _SHARED_FETCHER
        _SHARED_FETCHER = None
        _SHARED_FETCHER_CLASS = None
    close = getattr(fetcher, "close", None)
    if callable(close):
        try:
            close()
        except Exception:
            pass


def _get_shared_fetcher() -> Any:
    """Return one long-lived WebFetcher so caching/rate limits span MCP calls.

    The class identity is checked so tests that monkeypatch ``WebFetcher`` get a
    fresh fake instead of a previously cached real instance.
    """

    global _SHARED_FETCHER, _SHARED_FETCHER_CLASS
    current_cls = WebFetcher
    with _FETCHER_LOCK:
        if _SHARED_FETCHER is None or _SHARED_FETCHER_CLASS is not current_cls:
            previous = _SHARED_FETCHER
            close = getattr(previous, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass
            _SHARED_FETCHER = current_cls()
            _SHARED_FETCHER_CLASS = current_cls
        return _SHARED_FETCHER


atexit.register(_close_shared_fetcher)

PASSIVE_NETWORK_ANNOTATIONS: dict[str, Any] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "openWorldHint": True,
}

_STR = {"type": "string", "minLength": 1}
_MAX_RESULTS = {"type": "integer", "minimum": 1, "maximum": MAX_RESULTS_CAP}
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
        "name": "web_search",
        "description": (
            "Search public web sources (free keyless Exa MCP plus Wikipedia and Wikidata by "
            "default; optional Tavily/Brave/Serper keys) and return normalized, deduplicated "
            "results with provider errors. Pass providers= to select specific providers."
        ),
        "inputSchema": _schema(
            {
                "query": _STR,
                "providers": {
                    "type": "string",
                    "description": "Optional comma-separated provider list",
                },
                "max_results": _MAX_RESULTS,
            },
            ["query"],
        ),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "web_fetch",
        "description": (
            "Fetch a public http(s) page in the default direct lane (crawl-lane callers "
            "can opt into robots.txt enforcement) with hard timeout, private/internal "
            "address blocking, manual redirect validation, size limits, per-host rate "
            "limiting, bounded shared-server caching, and extracted title/description/text/"
            "links. JavaScript-rendered pages fall back to metadata and same-origin bundle "
            "strings/links; never execute page scripts."
        ),
        "inputSchema": _schema({"url": _STR}, ["url"]),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "wikipedia_search",
        "description": "Search Wikipedia articles and return titles, snippets, and page URLs.",
        "inputSchema": _schema({"query": _STR, "max_results": _MAX_RESULTS}, ["query"]),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "wikipedia_summary",
        "description": "Fetch a Wikipedia REST API page summary for a title.",
        "inputSchema": _schema({"title": _STR}, ["title"]),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "wikidata_search",
        "description": "Search Wikidata entities and return ids, labels, descriptions, and URLs.",
        "inputSchema": _schema({"query": _STR, "max_results": _MAX_RESULTS}, ["query"]),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "wikidata_entity",
        "description": "Fetch a Wikidata entity label, description, aliases, and claim count.",
        "inputSchema": _schema({"entity_id": _STR}, ["entity_id"]),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "github_user_search",
        "description": "Search public GitHub user accounts by username or query.",
        "inputSchema": _schema(
            {"username": _STR, "max_results": _MAX_RESULTS},
            ["username"],
        ),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "github_user_profile",
        "description": "Fetch a public GitHub user profile by username.",
        "inputSchema": _schema({"username": _STR}, ["username"]),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "certificate_transparency",
        "description": (
            "Query public Certificate Transparency logs via crt.sh for certificates "
            "and subdomains associated with a domain (passive)."
        ),
        "inputSchema": _schema(
            {
                "domain": _STR,
                "max_results": {"type": "integer", "minimum": 1, "maximum": 100},
            },
            ["domain"],
        ),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "wayback_snapshots",
        "description": (
            "Query the Internet Archive Wayback CDX index for historical snapshots of "
            "a public URL (passive)."
        ),
        "inputSchema": _schema(
            {
                "url": _STR,
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                "from_date": {"type": "string", "pattern": "^[0-9]{8}$"},
                "to_date": {"type": "string", "pattern": "^[0-9]{8}$"},
            },
            ["url"],
        ),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "ip_exposure_profile",
        "description": (
            "Return passive exposure metadata for a public IP via Shodan InternetDB "
            "(open ports, hostnames, CPEs, tags, vulns). Does not scan the host."
        ),
        "inputSchema": _schema({"ip": _STR}, ["ip"]),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
    {
        "name": "rdap_ip_lookup",
        "description": (
            "Look up public IP registration metadata via RDAP (rdap.org): network "
            "handle/name, country, address range, entities and status (passive)."
        ),
        "inputSchema": _schema({"ip": _STR}, ["ip"]),
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": PASSIVE_NETWORK_ANNOTATIONS,
    },
]


def _tool_result(payload: object, *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
        "isError": is_error,
    }


def _error_result(
    message: str,
    *,
    provider_errors: list[Any] | None = None,
) -> dict[str, Any]:
    details: list[str] = []
    for item in provider_errors or []:
        if isinstance(item, dict):
            provider = str(item.get("provider") or item.get("name") or "").strip()
            detail = str(item.get("error") or item.get("message") or "").strip()
            if provider and detail:
                details.append(f"{provider}: {detail}")
            elif provider or detail:
                details.append(provider or detail)
        else:
            value = str(item).strip()
            if value:
                details.append(value)
    text = f"{message} ({'; '.join(details)})" if details else message
    return _tool_result({"error": text}, is_error=True)


def _required_string(arguments: dict[str, Any], key: str) -> str:
    value = arguments.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"missing or invalid required argument: {key}")
    return value.strip()


def _max_results_arg(arguments: dict[str, Any], default: int = DEFAULT_MAX_RESULTS) -> int:
    raw = arguments.get("max_results", default)
    if isinstance(raw, bool):
        raise ValueError("max_results must be an integer")
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("max_results must be an integer") from exc
    if value < 1 or value > MAX_RESULTS_CAP:
        raise ValueError(f"max_results must be between 1 and {MAX_RESULTS_CAP}")
    return value


def _providers_arg(arguments: dict[str, Any]) -> str | list[str] | None:
    raw = arguments.get("providers")
    if raw is None:
        return None
    if isinstance(raw, str):
        stripped = raw.strip()
        return stripped or None
    if isinstance(raw, list):
        return [str(item) for item in raw]
    raise ValueError("providers must be a comma-separated string")


def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    try:
        if name == "web_search":
            query = _required_string(arguments, "query")
            providers = _providers_arg(arguments)
            max_results = _max_results_arg(arguments)
            payload: Any = multi_search(
                query,
                providers=providers,
                max_results=max_results,
            )
            return _tool_result(payload)
        if name == "web_fetch":
            url = _required_string(arguments, "url")
            return _tool_result(_get_shared_fetcher().fetch(url))
        if name == "wikipedia_search":
            query = _required_string(arguments, "query")
            max_results = _max_results_arg(arguments)
            return _tool_result(wikipedia_search(query, max_results=max_results))
        if name == "wikipedia_summary":
            title = _required_string(arguments, "title")
            return _tool_result(wikipedia_summary(title))
        if name == "wikidata_search":
            query = _required_string(arguments, "query")
            max_results = _max_results_arg(arguments)
            return _tool_result(wikidata_search(query, max_results=max_results))
        if name == "wikidata_entity":
            entity_id = _required_string(arguments, "entity_id")
            return _tool_result(wikidata_entity(entity_id))
        if name == "github_user_search":
            username = _required_string(arguments, "username")
            max_results = _max_results_arg(arguments, default=5)
            return _tool_result(github_user_search(username, max_results=max_results))
        if name == "github_user_profile":
            username = _required_string(arguments, "username")
            return _tool_result(github_user_profile(username))
        if name == "certificate_transparency":
            domain = _required_string(arguments, "domain")
            max_results = int(arguments.get("max_results", 50))
            return _tool_result(certificate_transparency(domain, max_results=max_results))
        if name == "wayback_snapshots":
            url = _required_string(arguments, "url")
            limit = int(arguments.get("limit", 20))
            return _tool_result(
                wayback_snapshots(
                    url,
                    limit=limit,
                    from_date=str(arguments["from_date"])
                    if arguments.get("from_date") is not None
                    else None,
                    to_date=str(arguments["to_date"])
                    if arguments.get("to_date") is not None
                    else None,
                )
            )
        if name == "ip_exposure_profile":
            ip = _required_string(arguments, "ip")
            return _tool_result(ip_exposure_profile(ip))
        if name == "rdap_ip_lookup":
            ip = _required_string(arguments, "ip")
            return _tool_result(rdap_ip_lookup(ip))
        return _error_result(f"unknown tool: {name}")
    except Exception as exc:
        provider_errors_raw: Any = getattr(exc, "provider_errors", [])
        provider_errors: list[Any] = (
            provider_errors_raw if isinstance(provider_errors_raw, list) else []
        )
        return _error_result(str(exc) or exc.__class__.__name__, provider_errors=provider_errors)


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
            "serverInfo": {"name": "scout-web-mcp", "version": __version__},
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
