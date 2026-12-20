from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from scout.web_mcp import server as web_server
from scout.web_tools import (
    WebToolError,
    certificate_transparency,
    ip_exposure_profile,
    wayback_snapshots,
)


def _client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_certificate_transparency_returns_certs_and_subdomains() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json=[
                {
                    "id": 1,
                    "common_name": "www.example.com",
                    "name_value": "www.example.com\napi.example.com",
                    "issuer_name": "CN=Example CA",
                    "not_before": "2024-01-01",
                    "not_after": "2024-06-01",
                    "serial_number": "aa",
                },
                {
                    "id": 2,
                    "common_name": "www.example.com",
                    "name_value": "www.example.com\napi.example.com",
                    "issuer_name": "CN=Example CA",
                    "not_before": "2024-01-01",
                    "not_after": "2024-06-01",
                    "serial_number": "aa",
                },
                {
                    "id": 3,
                    "common_name": "*.example.com",
                    "name_value": "*.example.com",
                    "issuer_name": "CN=Other CA",
                    "not_before": "2024-02-01",
                    "not_after": "2024-07-01",
                    "serial_number": "bb",
                },
            ],
        )

    client = _client(handler)
    result = certificate_transparency("https://Example.com/path", client=client)
    client.close()
    assert seen[0].url.copy_with(query=None).__str__() == "https://crt.sh/"
    assert seen[0].url.params["q"] == "%.example.com"
    assert seen[0].url.params["output"] == "json"
    assert result["domain"] == "example.com"
    assert result["found"] is True
    assert result["certificate_count"] == 2
    assert result["subdomains"] == ["api.example.com", "example.com", "www.example.com"]
    assert result["certificates"][0]["serial_number"] == "aa"


def test_certificate_transparency_handles_empty_and_errors() -> None:
    empty = certificate_transparency(
        "example.com",
        client=_client(lambda request: httpx.Response(200, json=[])),
    )
    assert empty["found"] is False
    assert empty["certificates"] == []
    assert empty["subdomains"] == []
    with pytest.raises(WebToolError, match="invalid domain"):
        certificate_transparency("not a domain")
    with pytest.raises(WebToolError, match="HTTP 503"):
        certificate_transparency(
            "example.com",
            client=_client(lambda request: httpx.Response(503, text="busy")),
        )
    with pytest.raises(WebToolError, match="max_results"):
        certificate_transparency(
            "example.com",
            max_results=101,
            client=_client(lambda request: httpx.Response(200, json=[])),
        )


def test_wayback_snapshots_parses_cdx_rows_and_validates_input() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.params["url"] == "https://example.com/"
        assert request.url.params["output"] == "json"
        assert request.url.params["from"] == "20240101"
        return httpx.Response(
            200,
            json=[
                ["timestamp", "original", "statuscode", "mimetype", "digest"],
                ["20240102030405", "https://example.com/", "200", "text/html", "abc"],
                ["20240202030405", "https://example.com/", "200", "text/html", "def"],
            ],
        )

    result = wayback_snapshots(
        "https://example.com/",
        limit=5,
        from_date="20240101",
        client=_client(handler),
    )
    assert result["found"] is True
    assert result["snapshot_count"] == 2
    assert result["snapshots"][0] == {
        "timestamp": "20240102030405",
        "url": "https://example.com/",
        "status_code": 200,
        "mime_type": "text/html",
        "digest": "abc",
    }
    empty = wayback_snapshots(
        "https://example.com/",
        client=_client(lambda request: httpx.Response(200, json=[])),
    )
    assert empty["found"] is False
    assert empty["snapshots"] == []
    with pytest.raises(WebToolError, match="http"):
        wayback_snapshots("ftp://example.com")
    with pytest.raises(WebToolError, match="YYYYMMDD"):
        wayback_snapshots("https://example.com", from_date="2024-01-01")
    with pytest.raises(WebToolError, match="HTTP 500"):
        wayback_snapshots(
            "https://example.com",
            client=_client(lambda request: httpx.Response(500, text="error")),
        )


def test_ip_exposure_profile_normalizes_public_ip_and_404() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if "93.184.216.35" in str(request.url):
            return httpx.Response(404)
        return httpx.Response(
            200,
            json={
                "ip": "93.184.216.34",
                "ports": [443, 80],
                "hostnames": ["example.com"],
                "cpes": ["cpe:/a:nginx:nginx"],
                "tags": ["cloud"],
                "vulns": ["CVE-2024-0001"],
            },
        )

    client = _client(handler)
    result = ip_exposure_profile("93.184.216.34", client=client)
    missing = ip_exposure_profile("93.184.216.35", client=client)
    client.close()
    assert seen[0] == "https://internetdb.shodan.io/93.184.216.34"
    assert result["found"] is True
    assert result["ports"] == [80, 443]
    assert result["hostnames"] == ["example.com"]
    assert result["vulns"] == ["CVE-2024-0001"]
    assert missing["found"] is False
    assert missing["ports"] == []
    with pytest.raises(WebToolError, match="public IP"):
        ip_exposure_profile("127.0.0.1")
    with pytest.raises(WebToolError, match="invalid IP"):
        ip_exposure_profile("not-an-ip")


def test_web_mcp_server_dispatches_passive_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        web_server,
        "certificate_transparency",
        lambda domain, max_results=50: {
            "domain": domain,
            "max_results": max_results,
            "source": "crt.sh",
        },
    )
    monkeypatch.setattr(
        web_server,
        "wayback_snapshots",
        lambda url, limit=20, from_date=None, to_date=None: {
            "url": url,
            "limit": limit,
            "from_date": from_date,
            "to_date": to_date,
        },
    )
    monkeypatch.setattr(
        web_server,
        "ip_exposure_profile",
        lambda ip: {"ip": ip, "source": "internetdb.shodan.io"},
    )
    calls: list[tuple[str, dict[str, Any], dict[str, Any]]] = [
        (
            "certificate_transparency",
            {"domain": "example.com", "max_results": 3},
            {"domain": "example.com", "max_results": 3, "source": "crt.sh"},
        ),
        (
            "wayback_snapshots",
            {"url": "https://example.com", "from_date": "20240101"},
            {
                "url": "https://example.com",
                "limit": 20,
                "from_date": "20240101",
                "to_date": None,
            },
        ),
        (
            "ip_exposure_profile",
            {"ip": "93.184.216.34"},
            {"ip": "93.184.216.34", "source": "internetdb.shodan.io"},
        ),
    ]
    for name, arguments, expected in calls:
        response = web_server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": name,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )
        assert response is not None
        result = response["result"]
        assert result["isError"] is False
        assert json.loads(result["content"][0]["text"]) == expected
