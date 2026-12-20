from __future__ import annotations

import json
from collections.abc import Callable

import httpx
import pytest

from scout.osint_tools import (
    OsintToolError,
    censys_lookup,
    gdelt_search,
    urlscan_lookup,
)


def _client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def _clear_env(monkeypatch: pytest.MonkeyPatch, *names: str) -> None:
    for name in names:
        monkeypatch.delenv(name, raising=False)


def test_censys_platform_v3_host_uses_bearer_pat_and_org_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_env(
        monkeypatch,
        "CENSYS_API_TOKEN",
        "CENSYS_ORG_ID",
        "CENSYS_API_ID",
        "CENSYS_SECRET",
    )
    monkeypatch.setenv("CENSYS_API_TOKEN", "censys_pat_secret")
    monkeypatch.setenv("CENSYS_ORG_ID", "org-123")
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        assert request.url.host == "api.platform.censys.io"
        assert request.url.path == "/v3/global/asset/host/8.8.8.8"
        assert request.url.params["organization_id"] == "org-123"
        assert request.headers["authorization"] == "Bearer censys_pat_secret"
        assert request.headers["accept"] == "application/vnd.censys.api.v3.host.v1+json"
        assert "censys_pat_secret" not in str(request.url)
        return httpx.Response(
            200,
            json={
                "result": {
                    "resource": {
                        "ip": "8.8.8.8",
                        "services": [
                            {
                                "port": 443,
                                "protocol": "HTTP",
                                "transport_protocol": "tcp",
                                "scan_time": "2025-02-01T00:00:00Z",
                                "banner": "b" * 500,
                            },
                            {
                                "port": 53,
                                "protocol": "DNS",
                                "transport_protocol": "udp",
                                "scan_time": "2025-03-01T00:00:00Z",
                            },
                        ],
                        "autonomous_system": {
                            "asn": 15169,
                            "name": "GOOGLE",
                            "organization": "Google LLC",
                            "description": "Google LLC",
                            "country_code": "US",
                            "bgp_prefix": "8.8.8.0/24",
                        },
                        "location": {
                            "country": "United States",
                            "country_code": "US",
                            "province": "California",
                            "city": "Mountain View",
                            "postal_code": "94043",
                            "coordinates": {"latitude": 37.4, "longitude": -122.0},
                        },
                    },
                    "extensions": {},
                }
            },
        )

    result = censys_lookup("8.8.8.8", client=_client(handler))
    assert len(seen) == 1
    assert result["source"] == "censys"
    assert result["api_version"] == "v3"
    assert result["found"] is True
    assert result["ip"] == "8.8.8.8"
    assert result["ports"] == [53, 443]
    assert result["service_names"] == ["DNS", "HTTP"]
    assert len(result["services"]) == 2
    assert result["services"][0]["transport"] == "tcp"
    assert len(result["services"][0]["banner"]) == 400
    assert result["services"][1]["extended_service_name"] is None
    assert result["asn"] == "15169"
    assert result["as_name"] == "GOOGLE"
    assert result["as_description"] == "Google LLC"
    assert result["as_routed_prefix"] == "8.8.8.0/24"
    assert result["as_bgp_prefix"] == "8.8.8.0/24"
    assert result["country"] == "United States"
    assert result["city"] == "Mountain View"
    assert result["coordinates"] == {"latitude": 37.4, "longitude": -122.0}
    assert result["last_updated_at"] == "2025-03-01T00:00:00Z"


def test_censys_platform_v3_domain_search_normalizes_certificates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_env(
        monkeypatch,
        "CENSYS_API_TOKEN",
        "CENSYS_ORG_ID",
        "CENSYS_API_ID",
        "CENSYS_SECRET",
    )
    monkeypatch.setenv("CENSYS_API_TOKEN", "censys_pat_secret")
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        assert request.method == "POST"
        assert request.url.host == "api.platform.censys.io"
        assert request.url.path == "/v3/global/search/query"
        assert request.headers["authorization"] == "Bearer censys_pat_secret"
        body = json.loads(request.content)
        assert body == {"query": 'cert.names: "example.com"', "page_size": 50}
        return httpx.Response(
            200,
            json={
                "result": {
                    "total_hits": 2,
                    "hits": [
                        {
                            "certificate_v1": {
                                "resource": {
                                    "fingerprint_sha256": "aa",
                                    "names": ["www.example.com", "api.example.com"],
                                    "parsed": {
                                        "issuer": {"organization": ["Example CA"]},
                                        "validity_period": {
                                            "not_before": "2025-01-01T00:00:00Z",
                                            "not_after": "2025-06-01T00:00:00Z",
                                        },
                                    },
                                }
                            }
                        },
                        {
                            "certificate_v1": {
                                "resource": {
                                    "fingerprint_sha256": "bb",
                                    "names": ["example.com"],
                                    "parsed": {
                                        "issuer_dn": "CN=Other CA",
                                        "validity_period": {
                                            "not_before": "2025-03-01T00:00:00Z",
                                            "not_after": "2025-09-01T00:00:00Z",
                                        },
                                    },
                                }
                            }
                        },
                    ],
                }
            },
        )

    result = censys_lookup("Example.COM", client=_client(handler))
    assert len(seen) == 1
    assert result["api_version"] == "v3"
    assert result["target_type"] == "domain"
    assert result["domain"] == "example.com"
    assert result["certificate_count"] == 2
    assert result["returned_certificate_count"] == 2
    assert result["issuer"] == "Example CA"
    assert result["sans"] == ["api.example.com", "example.com", "www.example.com"]
    assert result["first_seen"] == "2025-01-01"
    assert result["last_seen"] == "2025-09-01"
    assert result["certificates"][1]["issuer"] == "CN=Other CA"
    assert result["truncated"] is False


def test_censys_v3_error_handling_404_and_redaction(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_env(
        monkeypatch,
        "CENSYS_API_TOKEN",
        "CENSYS_ORG_ID",
        "CENSYS_API_ID",
        "CENSYS_SECRET",
    )
    monkeypatch.setenv("CENSYS_API_TOKEN", "censys_pat_secret")

    not_found = censys_lookup(
        "8.8.8.8",
        client=_client(lambda request: httpx.Response(404, json={"error": {"message": "nope"}})),
    )
    assert not_found["found"] is False
    assert not_found["api_version"] == "v3"
    assert not_found["ports"] == []

    for status, phrase in (
        (401, "authentication failed"),
        (403, "denied access"),
        (429, "rate limit"),
    ):
        with pytest.raises(OsintToolError) as excinfo:
            censys_lookup(
                "8.8.8.8",
                client=_client(
                    lambda request, status=status: httpx.Response(
                        status,
                        json={
                            "error": {
                                "code": status,
                                "message": "bad token censys_pat_secret",
                                "reason": "test",
                            }
                        },
                    )
                ),
            )
        message = str(excinfo.value)
        assert phrase in message
        assert "HTTP" in message
        assert "censys_pat_secret" not in message


def test_censys_token_precedence_and_legacy_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_env(
        monkeypatch,
        "CENSYS_API_TOKEN",
        "CENSYS_ORG_ID",
        "CENSYS_API_ID",
        "CENSYS_SECRET",
    )
    calls: list[str] = []

    def v3_handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.host or "")
        assert request.url.host == "api.platform.censys.io"
        return httpx.Response(200, json={"result": {"resource": {"ip": "8.8.8.8"}}})

    monkeypatch.setenv("CENSYS_API_TOKEN", "pat")
    monkeypatch.setenv("CENSYS_API_ID", "legacy-id")
    monkeypatch.setenv("CENSYS_SECRET", "legacy-secret")
    result = censys_lookup("8.8.8.8", client=_client(v3_handler))
    assert result["api_version"] == "v3"
    assert calls == ["api.platform.censys.io"]

    def v2_handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.host or "")
        assert request.url.host == "search.censys.io"
        assert request.headers["authorization"].startswith("Basic ")
        return httpx.Response(200, json={"result": {"services": []}})

    legacy = censys_lookup(
        "8.8.8.8",
        api_id="explicit-id",
        api_secret="explicit-secret",
        client=_client(v2_handler),
    )
    assert legacy["api_version"] == "v2"
    assert calls[-1] == "search.censys.io"

    monkeypatch.delenv("CENSYS_API_TOKEN", raising=False)
    calls.clear()
    env_legacy = censys_lookup("8.8.8.8", client=_client(v2_handler))
    assert env_legacy["api_version"] == "v2"
    assert calls == ["search.censys.io"]

    _clear_env(monkeypatch, "CENSYS_API_ID", "CENSYS_SECRET")
    with pytest.raises(OsintToolError, match="CENSYS_API_TOKEN is not set"):
        censys_lookup("8.8.8.8", client=_client(lambda request: httpx.Response(200, json={})))


def test_urlscan_lookup_search_without_and_with_key() -> None:
    payload = {
        "total": 2,
        "has_more": False,
        "search_date_limit_days": 30,
        "results": [
            {
                "_id": "11111111-1111-1111-1111-111111111111",
                "task": {
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "url": "https://example.com/",
                    "time": "2025-01-02T03:04:05.000Z",
                    "visibility": "public",
                    "tags": ["phishing", "phishing"],
                },
                "page": {
                    "url": "https://example.com/",
                    "domain": "example.com",
                    "ip": "93.184.216.34",
                    "asn": "AS15169",
                    "country": "US",
                    "server": "nginx",
                    "title": "Example",
                    "status": "200",
                    "mimeType": "text/html",
                },
                "verdicts": {"malicious": False, "score": 0},
            },
            {
                "_id": "22222222-2222-2222-2222-222222222222",
                "task": {"url": "https://www.example.com/login", "uuid": "222"},
                "page": {"domain": "example.com"},
            },
        ],
    }
    seen: list[httpx.Request] = []

    def search_handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        assert request.url.host == "urlscan.io"
        assert request.url.path == "/api/v1/search"
        assert request.url.params["q"] == "page.domain:example.com"
        assert request.url.params["size"] == "10"
        assert "api-key" not in request.headers
        return httpx.Response(200, json=payload)

    result = urlscan_lookup("example.com", client=_client(search_handler))
    assert len(seen) == 1
    assert result["source"] == "urlscan"
    assert result["found"] is True
    assert result["mode"] == "search"
    assert result["query"] == "page.domain:example.com"
    assert result["target_kind"] == "domain"
    assert result["total"] == 2
    assert result["returned"] == 2
    assert result["truncated"] is False
    assert result["has_more"] is False
    assert result["search_date_limit_days"] == 30
    first = result["results"][0]
    assert first["scan_id"] == "11111111-1111-1111-1111-111111111111"
    assert first["url"] == "https://example.com/"
    assert first["domain"] == "example.com"
    assert first["ip"] == "93.184.216.34"
    assert first["title"] == "Example"
    assert first["tags"] == ["phishing"]
    assert first["report_url"].endswith("/result/11111111-1111-1111-1111-111111111111/")
    assert first["screenshot_url"].endswith("/11111111-1111-1111-1111-111111111111.png")
    assert first["verdicts"] == {"malicious": False, "score": 0}
    assert result["results"][1]["url"] == "https://www.example.com/login"

    key_seen: list[httpx.Request] = []

    def key_handler(request: httpx.Request) -> httpx.Response:
        key_seen.append(request)
        assert request.headers["api-key"] == "urlscan-secret"
        assert request.url.params["q"] == "page.ip:8.8.8.8"
        assert request.url.params["size"] == "1"
        return httpx.Response(200, json={"total": 0, "results": []})

    keyed = urlscan_lookup(
        "8.8.8.8",
        max_results=1,
        api_key="urlscan-secret",
        client=_client(key_handler),
    )
    assert len(key_seen) == 1
    assert keyed["found"] is False
    assert keyed["query"] == "page.ip:8.8.8.8"
    assert keyed["target_kind"] == "ip"


def test_urlscan_lookup_scan_result_and_errors() -> None:
    scan_id = "11111111-1111-1111-1111-111111111111"
    seen: list[httpx.Request] = []

    def result_handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        assert request.url.path == f"/api/v1/result/{scan_id}/"
        return httpx.Response(
            200,
            json={
                "task": {
                    "uuid": scan_id,
                    "url": "https://example.com/",
                    "time": "2025-01-02T03:04:05.000Z",
                    "reportURL": "https://urlscan.io/result/custom/",
                },
                "page": {"domain": "example.com", "ip": "93.184.216.34", "title": "Example"},
                "lists": {
                    "domains": ["example.com", "cdn.example.com"],
                    "ips": ["93.184.216.34"],
                    "asns": ["AS15169"],
                    "servers": ["nginx"],
                },
                "stats": {
                    "requests": 7,
                    "uniqIPs": 2,
                    "uniqCountries": 1,
                    "malicious": 0,
                },
                "verdicts": {"malicious": True, "score": 90},
            },
        )

    result = urlscan_lookup(scan_id, client=_client(result_handler))
    assert len(seen) == 1
    assert result["found"] is True
    assert result["mode"] == "scan"
    assert result["scan_id"] == scan_id
    scan = result["result"]
    assert scan["report_url"] == "https://urlscan.io/result/custom/"
    assert scan["lists"]["domains"] == ["cdn.example.com", "example.com"]
    assert scan["stats"]["requests"] == 7
    assert scan["verdicts"] == {"malicious": True, "score": 90}

    missing = urlscan_lookup(
        scan_id,
        client=_client(lambda request: httpx.Response(404, json={"message": "Not found"})),
    )
    assert missing["found"] is False
    assert missing["mode"] == "scan"
    assert missing["result"] is None

    with pytest.raises(OsintToolError) as excinfo:
        urlscan_lookup(
            "example.com",
            api_key="urlscan-secret",
            client=_client(
                lambda request: httpx.Response(
                    429, json={"message": "rate limited for urlscan-secret"}
                )
            ),
        )
    message = str(excinfo.value)
    assert "rate limit" in message
    assert "urlscan-secret" not in message

    with pytest.raises(OsintToolError, match="kind must be one of"):
        urlscan_lookup("example.com", kind="nonsense")
    with pytest.raises(OsintToolError, match="max_results must be"):
        urlscan_lookup("example.com", max_results=51)
    with pytest.raises(OsintToolError, match="scan id must be a URLScan UUID"):
        urlscan_lookup("not-a-uuid", kind="scan")
    with pytest.raises(OsintToolError, match="public IP"):
        urlscan_lookup("10.0.0.1", client=_client(lambda request: httpx.Response(200, json={})))


def test_gdelt_search_normalizes_articles_and_validates_inputs() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        assert request.url.host == "api.gdeltproject.org"
        assert request.url.path == "/api/v2/doc/doc"
        assert request.url.params["query"] == "climate policy"
        assert request.url.params["mode"] == "artlist"
        assert request.url.params["format"] == "json"
        assert request.url.params["maxrecords"] == "10"
        assert request.url.params["sort"] == "hybridrel"
        assert request.url.params["timespan"] == "1week"
        return httpx.Response(
            200,
            json={
                "articles": [
                    {
                        "url": "https://news.example.com/a",
                        "title": "Climate policy update",
                        "seendate": "20250102T030405Z",
                        "domain": "news.example.com",
                        "language": "English",
                        "sourcecountry": "UnitedStates",
                        "socialimage": "https://news.example.com/a.jpg",
                    },
                    {
                        "url": "https://other.example.org/b",
                        "title": "Second story",
                        "seendate": "20250101T000000Z",
                        "domain": "other.example.org",
                        "language": "English",
                        "sourcecountry": "Canada",
                    },
                ]
            },
        )

    result = gdelt_search(
        "  climate policy ",
        timespan="1week",
        client=_client(handler),
    )
    assert len(seen) == 1
    assert result["source"] == "gdelt"
    assert result["query"] == "climate policy"
    assert result["timespan"] == "1week"
    assert result["found"] is True
    assert result["article_count"] == 2
    assert result["truncated"] is False
    assert result["articles"][0] == {
        "url": "https://news.example.com/a",
        "title": "Climate policy update",
        "seendate": "20250102T030405Z",
        "domain": "news.example.com",
        "language": "English",
        "source_country": "UnitedStates",
        "social_image": "https://news.example.com/a.jpg",
    }
    assert result["articles"][1]["social_image"] is None

    empty = gdelt_search(
        "nothing",
        client=_client(lambda request: httpx.Response(200, json={"articles": []})),
    )
    assert empty["found"] is False
    assert empty["article_count"] == 0

    with pytest.raises(OsintToolError, match="timespan must be"):
        gdelt_search("news", timespan="forever")
    with pytest.raises(OsintToolError, match="max_results must be"):
        gdelt_search("news", max_results=26)
    with pytest.raises(OsintToolError, match="non-JSON"):
        gdelt_search(
            "news",
            client=_client(lambda request: httpx.Response(200, text="Invalid query")),
        )
