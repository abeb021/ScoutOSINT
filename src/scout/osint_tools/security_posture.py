"""Passive HTTPS posture checks for a public domain.

Fetches ``https://<domain>/`` and ``https://<domain>/.well-known/security.txt``
with bounded, SSRF-safe HTTP (manual redirect validation, PID public-IP checks,
10s timeout, 2MB byte cap), analyzes common security headers, and optionally
runs a single TLS certificate/protocol probe to port 443. It performs no port
scanning, brute forcing, or exploit checks.
"""

from __future__ import annotations

import inspect
import ipaddress
import re
import socket
import ssl
from collections.abc import Callable
from typing import Any

import httpx

from ..security.url_safety import validate_url_port
from .errors import OsintToolError
from .http_apis import _short
from .passive_http import (
    DEFAULT_TIMEOUT,
    MAX_RESPONSE_BYTES,
    collapse_text,
    fetch_public_url,
    normalize_hostname,
    resolve_public_addresses,
)

TLS_TIMEOUT = 5.0
MAX_SECURITY_TXT_BYTES = 100_000
MAX_SECURITY_TXT_VALUES = 10
MAX_HEADER_VALUE_CHARS = 160
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

_HEADER_SPECS: tuple[tuple[str, str], ...] = (
    ("hsts", "strict-transport-security"),
    ("csp", "content-security-policy"),
    ("x_content_type_options", "x-content-type-options"),
    ("x_frame_options", "x-frame-options"),
    ("referrer_policy", "referrer-policy"),
    ("permissions_policy", "permissions-policy"),
    ("coop", "cross-origin-opener-policy"),
)


def _normalize_domain(domain: str) -> str:
    if not isinstance(domain, str):
        raise OsintToolError("domain must be a string")
    raw = domain.strip()
    if not raw or any(ch.isspace() for ch in raw):
        raise OsintToolError(f"invalid domain: {domain!r}")
    if "://" in raw:
        from urllib.parse import urlsplit

        try:
            parsed = urlsplit(raw)
            port = parsed.port
        except ValueError as exc:
            raise OsintToolError(f"invalid domain: {domain!r}") from exc
        try:
            validate_url_port(parsed.scheme or "https", port, field="domain URL")
        except ValueError as exc:
            raise OsintToolError(f"invalid domain: {domain!r} ({exc})") from exc
        host = parsed.hostname or ""
    else:
        host = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if ":" in host:
            raise OsintToolError(f"invalid domain: {domain!r} (use a bare hostname)")
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        pass
    else:
        raise OsintToolError("domain must be a hostname, not an IP address")
    try:
        normalized = normalize_hostname(host)
    except OsintToolError as exc:
        raise OsintToolError(f"invalid domain: {domain!r}") from exc
    labels = normalized.split(".")
    if (
        len(labels) < 2
        or len(normalized) > 253
        or any(_DOMAIN_LABEL_RE.fullmatch(label) is None for label in labels)
        or not labels[-1].isalpha()
        or len(labels[-1]) < 2
    ):
        raise OsintToolError(f"invalid domain: {domain!r}")
    return normalized


def _safe_header_value(value: str) -> str:
    cleaned = collapse_text(
        "".join(ch if ord(ch) >= 32 and ord(ch) != 127 else " " for ch in value)
    )
    cleaned = re.sub(
        r"(?i)\b(token|key|secret|password|authorization)=([^;\s]+)", r"\1=***", cleaned
    )
    if len(cleaned) > MAX_HEADER_VALUE_CHARS:
        return cleaned[:MAX_HEADER_VALUE_CHARS].rstrip() + "..."
    return cleaned


def _analyze_headers(headers: dict[str, str]) -> tuple[dict[str, Any], dict[str, bool]]:
    analysis: dict[str, Any] = {}
    presence: dict[str, bool] = {}
    for short_name, header_name in _HEADER_SPECS:
        raw_value = headers.get(header_name)
        present = isinstance(raw_value, str) and bool(raw_value.strip())
        safe_value = _safe_header_value(raw_value) if present and raw_value is not None else None
        analysis[header_name] = {"present": present, "value": safe_value}
        presence[short_name] = present
    return analysis, presence


def _flatten_cert_name(raw: Any) -> str | dict[str, str] | None:
    if raw is None:
        return None
    if isinstance(raw, str):
        return raw
    if isinstance(raw, (list, tuple)):
        flattened: dict[str, str] = {}
        for rdn in raw:
            if not isinstance(rdn, (list, tuple)):
                continue
            for pair in rdn:
                if (
                    isinstance(pair, (list, tuple))
                    and len(pair) == 2
                    and isinstance(pair[0], str)
                    and isinstance(pair[1], str)
                ):
                    flattened.setdefault(pair[0], pair[1])
        return flattened
    return str(raw)


def _default_tls_probe(host: str, ip: str | None, timeout: float) -> dict[str, Any]:
    if not ip:
        raise OsintToolError("TLS probe requires a resolved public IP address")
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    raw_socket = socket.create_connection((ip, 443), timeout=timeout)
    try:
        with context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
            cert = tls_socket.getpeercert() or {}
            cipher = tls_socket.cipher()
            return {
                "protocol": tls_socket.version(),
                "cipher": cipher[0] if isinstance(cipher, tuple) and cipher else None,
                "not_after": cert.get("notAfter") if isinstance(cert, dict) else None,
                "subject": _flatten_cert_name(
                    cert.get("subject") if isinstance(cert, dict) else None
                ),
                "issuer": _flatten_cert_name(
                    cert.get("issuer") if isinstance(cert, dict) else None
                ),
            }
    finally:
        try:
            raw_socket.close()
        except OSError:
            pass


def _invoke_tls_probe(probe: Callable[..., Any], host: str, ip: str | None, timeout: float) -> Any:
    try:
        signature = inspect.signature(probe)
    except (TypeError, ValueError):
        return probe(host, ip, timeout)
    positional = [
        parameter
        for parameter in signature.parameters.values()
        if parameter.kind
        in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    all_parameters = list(signature.parameters.values())
    has_varargs = any(
        parameter.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
        for parameter in all_parameters
    )
    if has_varargs or len(positional) >= 3:
        return probe(host, ip, timeout)
    if len(positional) == 2:
        return probe(host, ip)
    if len(positional) == 1:
        kwargs: dict[str, Any] = {}
        for parameter in all_parameters:
            if parameter.kind is not inspect.Parameter.KEYWORD_ONLY:
                continue
            if parameter.name in {"ip", "ip_address", "address"}:
                kwargs[parameter.name] = ip
            elif parameter.name in {"timeout", "timeout_seconds"}:
                kwargs[parameter.name] = timeout
        if kwargs:
            return probe(host, **kwargs)
        return probe(host)
    return probe()


def _parse_security_txt(body: bytes) -> dict[str, Any]:
    text = body.decode("utf-8", "replace")
    contacts: list[str] = []
    expires: str | None = None
    policy: str | None = None
    fields: dict[str, list[str]] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key_name = key.strip().lower()
        cleaned = collapse_text(value)
        if len(cleaned) > 500:
            cleaned = cleaned[:500].rstrip() + "..."
        if not key_name or not cleaned:
            continue
        bucket = fields.setdefault(key_name, [])
        if len(bucket) < MAX_SECURITY_TXT_VALUES:
            bucket.append(cleaned)
        if key_name == "contact" and len(contacts) < MAX_SECURITY_TXT_VALUES:
            contacts.append(cleaned)
        elif key_name == "expires" and expires is None:
            expires = cleaned
        elif key_name == "policy" and policy is None:
            policy = cleaned
    return {
        "contact": contacts,
        "expires": expires,
        "policy": policy,
        "fields": {key: values for key, values in fields.items() if values},
    }


def _probe_tls(
    domain: str,
    *,
    client: httpx.Client | None,
    resolver: Callable[[str], list[str]] | None,
    tls_probe: Callable[..., Any] | None,
    timeout: float,
    notes: list[str],
) -> dict[str, Any] | None:
    if tls_probe is None and client is not None:
        notes.append("TLS probe skipped: an injected HTTP client was supplied without tls_probe.")
        return None
    ip_value: str | None = None
    if tls_probe is not None or client is None:
        try:
            addresses = resolve_public_addresses(
                domain,
                resolver=resolver,
                timeout=min(timeout, TLS_TIMEOUT),
            )
            if addresses:
                ip_value = str(addresses[0])
        except OsintToolError as exc:
            notes.append(f"TLS probe skipped: could not resolve public address ({exc}).")
            return {"available": False, "error": str(exc)}
    probe = tls_probe if tls_probe is not None else _default_tls_probe
    try:
        raw_result = _invoke_tls_probe(probe, domain, ip_value, min(timeout, TLS_TIMEOUT))
    except Exception as exc:
        message = _short(str(exc) or exc.__class__.__name__, 240)
        notes.append(f"TLS probe failed: {message}")
        return {"available": False, "error": message}
    if not isinstance(raw_result, dict):
        return {"available": False, "error": "TLS probe returned an unexpected result"}
    result: dict[str, Any] = dict(raw_result)
    result["available"] = bool(result.get("available", True))
    for key in ("protocol", "cipher", "not_after", "subject", "issuer"):
        result.setdefault(key, None)
    return result


def security_posture(
    domain: str,
    *,
    client: httpx.Client | None = None,
    resolver: Callable[[str], list[str]] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = MAX_RESPONSE_BYTES,
    tls_probe: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Run passive HTTPS header, TLS, and security.txt checks for a domain."""

    if timeout <= 0:
        raise OsintToolError("timeout must be positive")
    if max_bytes <= 0:
        raise OsintToolError("max_bytes must be positive")
    normalized_domain = _normalize_domain(domain)
    page_url = f"https://{normalized_domain}/"
    notes: list[str] = [
        "Passive checks only: one HTTPS page GET, one security.txt GET, and an optional "
        "single TLS handshake to port 443; no port scanning, brute forcing, or exploit "
        "checks were performed.",
    ]
    page = fetch_public_url(
        page_url,
        client=client,
        resolver=resolver,
        timeout=min(timeout, DEFAULT_TIMEOUT),
        max_bytes=min(max_bytes, MAX_RESPONSE_BYTES),
        strict_max_bytes=False,
    )
    headers = page["headers"]
    assert isinstance(headers, dict)
    header_analysis, header_presence = _analyze_headers(
        {str(key): str(value) for key, value in headers.items()}
    )
    for short_name, present in header_presence.items():
        header_analysis[short_name] = present
    server_raw = headers.get("server")
    server_header = (
        _safe_header_value(str(server_raw)) if isinstance(server_raw, str) and server_raw else None
    )
    final_url = str(page["final_url"])
    redirects = page.get("redirects")
    redirect_chain = redirects if isinstance(redirects, list) else []
    final_scheme = final_url.split("://", 1)[0].lower() if "://" in final_url else ""
    if final_scheme != "https":
        notes.append(f"Final URL uses {final_scheme or 'unknown'} rather than HTTPS.")
    if redirect_chain:
        notes.append(f"Followed {len(redirect_chain)} redirect(s) with public-IP validation.")

    tls_result = _probe_tls(
        normalized_domain,
        client=client,
        resolver=resolver,
        tls_probe=tls_probe,
        timeout=timeout,
        notes=notes,
    )

    security_txt_url = f"https://{normalized_domain}/.well-known/security.txt"
    security_txt: dict[str, Any] = {
        "present": False,
        "url": security_txt_url,
        "status_code": None,
        "contact": [],
        "expires": None,
        "policy": None,
        "fields": {},
    }
    try:
        sec_response = fetch_public_url(
            security_txt_url,
            client=client,
            resolver=resolver,
            timeout=min(timeout, DEFAULT_TIMEOUT),
            max_bytes=min(max_bytes, MAX_SECURITY_TXT_BYTES),
            strict_max_bytes=False,
            headers={"Accept": "text/plain, text/plain; charset=utf-8;q=0.9, */*;q=0.1"},
        )
    except OsintToolError as exc:
        security_txt["error"] = _short(str(exc), 240)
        notes.append(f"security.txt fetch failed: {security_txt['error']}")
    else:
        sec_status = int(sec_response["status_code"])
        security_txt["status_code"] = sec_status
        security_txt["final_url"] = str(sec_response["final_url"])
        body = sec_response.get("body")
        if sec_status == 200 and isinstance(body, (bytes, bytearray)):
            security_txt["present"] = True
            parsed = _parse_security_txt(bytes(body))
            security_txt.update(parsed)
        elif sec_status == 404:
            notes.append("No /.well-known/security.txt found (HTTP 404).")
        else:
            notes.append(f"security.txt returned HTTP {sec_status}.")

    return {
        "source": "security_posture",
        "domain": normalized_domain,
        "url": page_url,
        "final_url": final_url,
        "status_code": int(page["status_code"]),
        "redirect_chain": redirect_chain,
        "redirects": redirect_chain,
        "redirected": bool(redirect_chain),
        "redirected_to_https": final_scheme == "https",
        "headers": header_analysis,
        "header_presence": header_presence,
        "server": server_header,
        "server_header": server_header,
        "tls": tls_result,
        "security_txt": security_txt,
        "passive_only": True,
        "notes": notes,
    }
