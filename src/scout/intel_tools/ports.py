"""Opt-in active TCP connect port check with strict public-target validation."""

from __future__ import annotations

import errno
import inspect
import socket
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from .errors import IntelToolError
from .validation import (
    MAX_RESOLVED_ADDRESSES,
    Resolver,
    normalize_host,
    resolve_public_addresses,
)

DEFAULT_PORTS: tuple[int, ...] = (80, 443)
MAX_PORTS = 10
MAX_WORKERS = 4
DEFAULT_CONNECT_TIMEOUT = 1.0
MAX_CONNECT_TIMEOUT = 5.0
MIN_CONNECT_TIMEOUT = 0.05

ConnectorResult = Any
Connector = Callable[..., ConnectorResult]

_DISCLAIMER = (
    "ACTIVE PROBE: this performs TCP connect handshakes against the resolved target "
    "address. Only use it when you are authorized to test the target; unsolicited port "
    "scanning may be legally restricted in your jurisdiction. It performs bare connect "
    "checks only (no banner grabbing, service fingerprinting, or exploitation)."
)


def _parse_ports(ports: Any) -> list[int]:
    if ports is None:
        return list(DEFAULT_PORTS)
    if not isinstance(ports, (list, tuple)):
        raise IntelToolError("ports must be a list of 1-10 integers between 1 and 65535")
    if not ports or len(ports) > MAX_PORTS:
        raise IntelToolError("ports must contain 1-10 unique integers between 1 and 65535")
    normalized: list[int] = []
    for raw in ports:
        if isinstance(raw, bool) or not isinstance(raw, int):
            raise IntelToolError("ports must contain only integers between 1 and 65535")
        if not 1 <= raw <= 65535:
            raise IntelToolError(f"invalid port: {raw} (must be between 1 and 65535)")
        if raw in normalized:
            raise IntelToolError("ports must contain 1-10 unique integers between 1 and 65535")
        normalized.append(raw)
    if not normalized:
        raise IntelToolError("ports must contain 1-10 unique integers between 1 and 65535")
    return normalized


def _status_from_connector_value(value: ConnectorResult) -> str:
    if isinstance(value, bool):
        return "open" if value else "closed"
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"open", "closed", "filtered", "error"}:
            return lowered
        if lowered in {"refused", "connection_refused"}:
            return "closed"
        if lowered in {"timeout", "timed_out", "time_out"}:
            return "filtered"
    return "error"


def _default_connector(address: str, port: int, timeout: float) -> str:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((address, port))
        return "open"
    except TimeoutError:
        return "filtered"
    except ConnectionRefusedError:
        return "closed"
    except OSError as exc:
        if exc.errno == errno.ECONNREFUSED:
            return "closed"
        if exc.errno in {errno.ETIMEDOUT, errno.EHOSTUNREACH, errno.ENETUNREACH}:
            return "filtered"
        return "error"
    finally:
        try:
            sock.close()
        except OSError:  # pragma: no cover - close rarely fails
            pass


def _call_connector(
    connector: Connector,
    address: str,
    port: int,
    timeout: float,
) -> ConnectorResult:
    try:
        signature = inspect.signature(connector)
    except (TypeError, ValueError):
        return connector(address, port, timeout)
    positional = [
        parameter
        for parameter in signature.parameters.values()
        if parameter.kind
        in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    has_varargs = any(
        parameter.kind == inspect.Parameter.VAR_POSITIONAL
        for parameter in signature.parameters.values()
    )
    if not has_varargs and len(positional) <= 2:
        return connector(address, port)
    return connector(address, port, timeout)


def _run_connector(
    connector: Connector,
    address: str,
    port: int,
    timeout: float,
) -> str:
    try:
        result = _call_connector(connector, address, port, timeout)
    except TimeoutError:
        return "filtered"
    except ConnectionRefusedError:
        return "closed"
    except OSError as exc:
        if exc.errno == errno.ECONNREFUSED:
            return "closed"
        if exc.errno in {errno.ETIMEDOUT, errno.EHOSTUNREACH, errno.ENETUNREACH}:
            return "filtered"
        return "error"
    except Exception:
        return "error"
    return _status_from_connector_value(result)


def port_check(
    host: str,
    ports: list[int] | None = None,
    *,
    resolver: Resolver | None = None,
    connector: Connector | None = None,
    timeout: float = DEFAULT_CONNECT_TIMEOUT,
    max_workers: int = MAX_WORKERS,
) -> dict[str, Any]:
    """Perform an opt-in active TCP connect check on a public host.

    Private, loopback, link-local, reserved, multicast, unspecified, and localhost
    targets are refused before any connection attempt.
    """

    normalized_host, host_kind = normalize_host(host, field="host")
    selected_ports = _parse_ports(ports)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise IntelToolError("timeout must be a number")
    timeout_value = float(timeout)
    if not MIN_CONNECT_TIMEOUT <= timeout_value <= MAX_CONNECT_TIMEOUT:
        raise IntelToolError(
            f"timeout must be between {MIN_CONNECT_TIMEOUT:g} and {MAX_CONNECT_TIMEOUT:g} seconds"
        )
    if isinstance(max_workers, bool) or not isinstance(max_workers, int) or max_workers < 1:
        raise IntelToolError("max_workers must be a positive integer")
    workers = min(max_workers, MAX_WORKERS)

    resolved = resolve_public_addresses(normalized_host, resolver=resolver)
    if not resolved:
        raise IntelToolError(f"no public addresses resolved for {normalized_host}")
    addresses = [str(address) for address in resolved[:MAX_RESOLVED_ADDRESSES]]
    if not addresses:  # pragma: no cover - resolve_public_addresses guarantees non-empty
        raise IntelToolError(f"no public addresses resolved for {normalized_host}")
    connect = connector or _default_connector

    def check_port(port: int) -> dict[str, Any]:
        deadline = time.monotonic() + timeout_value
        statuses: list[str] = []
        for address in addresses:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                statuses.append("filtered")
                break
            attempt_timeout = max(min(timeout_value, remaining), 0.001)
            status = _run_connector(connect, address, port, attempt_timeout)
            statuses.append(status)
            if status == "open":
                return {"port": port, "status": "open"}
        if statuses and all(status == "closed" for status in statuses):
            final_status = "closed"
        elif "filtered" in statuses:
            final_status = "filtered"
        elif "closed" in statuses:
            final_status = "closed"
        else:
            final_status = "error"
        return {"port": port, "status": final_status}

    if workers == 1 or len(selected_ports) == 1:
        results = [check_port(port) for port in selected_ports]
    else:
        with ThreadPoolExecutor(max_workers=min(workers, len(selected_ports))) as pool:
            results = list(pool.map(check_port, selected_ports))

    open_ports = [item["port"] for item in results if item["status"] == "open"]
    closed_ports = [item["port"] for item in results if item["status"] == "closed"]
    filtered_ports = [item["port"] for item in results if item["status"] == "filtered"]
    error_ports = [item["port"] for item in results if item["status"] == "error"]
    return {
        "source": "port_check",
        "host": normalized_host,
        "host_kind": host_kind,
        "resolved_addresses": addresses,
        "ports_checked": selected_ports,
        "results": results,
        "port_results": results,
        "open_ports": open_ports,
        "closed_ports": closed_ports,
        "filtered_ports": filtered_ports,
        "error_ports": error_ports,
        "counts": {
            "open": len(open_ports),
            "closed": len(closed_ports),
            "filtered": len(filtered_ports),
            "error": len(error_ports),
        },
        "active": True,
        "authorized_use_required": True,
        "disclaimer": _DISCLAIMER,
        "error": None,
        "notes": [
            _DISCLAIMER,
            "open = TCP handshake completed; closed = connection refused; filtered = "
            "timeout or unreachable; error = other socket failure. Results are a "
            "point-in-time observation, not proof of service identity or security.",
        ],
    }


__all__ = ["DEFAULT_PORTS", "port_check"]
