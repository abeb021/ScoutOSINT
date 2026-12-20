from __future__ import annotations

import base64
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from scout.osint_tools import (
    OsintToolError,
    abuseipdb_lookup,
    breach_lookup,
    censys_lookup,
    cli_tools,
    generate_dorks,
    github_lookup,
    http_apis,
    ipinfo_lookup,
    normalize_domain_target,
    normalize_phone,
    paste_search,
    phoneinfoga_search,
    shodan_search,
    sublist3r_search,
)


def _client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def _json_client(status: int, payload: Any) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json=payload)

    return _client(handler)


def _clear_env(monkeypatch: pytest.MonkeyPatch, *names: str) -> None:
    for name in names:
        monkeypatch.delenv(name, raising=False)


def test_generate_dorks_is_local_and_validates_target() -> None:
    result = generate_dorks("alice@example.com")
    assert result["source"] == "generate_dorks"
    assert result["network"] is False
    assert result["target"] == "alice@example.com"
    assert result["dork_count"] == 12
    assert len(result["dorks"]) == 12
    assert all(
        item["url"].startswith("https://www.google.com/search?q=") for item in result["dorks"]
    )
    assert any("site:linkedin.com" in item["query"] for item in result["dorks"])
    assert any("filetype:pdf" in item["query"] for item in result["dorks"])
    assert any("leaked OR breach OR dump" in item["query"] for item in result["dorks"])
    assert all("alice@example.com" in item["query"] for item in result["dorks"][:-1])

    for invalid in ("", "   ", "line\nbreak", "x" * 201):
        with pytest.raises(OsintToolError, match="invalid dork target"):
            generate_dorks(invalid)


def test_ipinfo_lookup_success_token_bogon_and_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_env(monkeypatch, "IPINFO_TOKEN")
    payload = {
        "ip": "8.8.8.8",
        "hostname": "dns.google",
        "org": "AS15169 Google LLC",
        "city": "Mountain View",
        "region": "California",
        "country": "US",
        "loc": "37.4056,-122.0775",
        "postal": "94043",
        "timezone": "America/Los_Angeles",
        "anycast": True,
    }
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        assert request.url.host == "ipinfo.io"
        assert request.url.path == "/8.8.8.8/json"
        assert request.headers["authorization"] == "Bearer ipinfo-token"
        assert "token" not in request.url.params
        return httpx.Response(200, json=payload)

    result = ipinfo_lookup("8.8.8.8", api_key="ipinfo-token", client=_client(handler))
    assert len(seen) == 1
    assert result == {
        "source": "ipinfo.io",
        "found": True,
        "ip": "8.8.8.8",
        "bogon": False,
        "hostname": "dns.google",
        "org": "AS15169 Google LLC",
        "city": "Mountain View",
        "region": "California",
        "country": "US",
        "loc": "37.4056,-122.0775",
        "postal": "94043",
        "timezone": "America/Los_Angeles",
        "anycast": True,
        "message": None,
    }

    no_token_seen: list[httpx.Request] = []

    def no_token_handler(request: httpx.Request) -> httpx.Response:
        no_token_seen.append(request)
        assert "authorization" not in request.headers
        return httpx.Response(200, json={"ip": "8.8.8.8", "country": "US"})

    no_token = ipinfo_lookup("8.8.8.8", api_key="", client=_client(no_token_handler))
    assert no_token["found"] is True
    assert len(no_token_seen) == 1

    called = False

    def should_not_call(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json=payload)

    bogon = ipinfo_lookup("192.168.1.1", client=_client(should_not_call))
    assert bogon["found"] is False
    assert bogon["bogon"] is True
    assert "private, reserved, or bogon" in bogon["message"]
    assert called is False

    with pytest.raises(OsintToolError, match="invalid IP address"):
        ipinfo_lookup("not-an-ip", client=_client(should_not_call))

    with pytest.raises(OsintToolError, match="empty or unexpected"):
        ipinfo_lookup("8.8.8.8", client=_client(lambda request: httpx.Response(200, json={})))

    with pytest.raises(OsintToolError, match="rate limit"):
        ipinfo_lookup(
            "8.8.8.8",
            api_key="ipinfo-token",
            client=_client(lambda request: httpx.Response(429, json={"error": "limit"})),
        )

    monkeypatch.setenv("IPINFO_TOKEN", "bad token")
    with pytest.raises(OsintToolError, match="IPINFO_TOKEN contains invalid whitespace"):
        ipinfo_lookup("8.8.8.8", client=_client(should_not_call))


def test_paste_search_success_truncation_not_found_and_errors() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        assert request.url.host == "psbdmp.ws"
        assert request.url.path == "/api/search/alice"
        return httpx.Response(
            200,
            json={"data": [{"id": f"abc{i}", "time": f"2024-01-{i + 1:02d}"} for i in range(12)]},
        )

    result = paste_search("alice", client=_client(handler))
    assert len(seen) == 1
    assert result["source"] == "psbdmp.ws"
    assert result["query"] == "alice"
    assert result["found"] is True
    assert result["paste_count"] == 12
    assert len(result["pastes"]) == 10
    assert result["pastes"][0] == {
        "id": "abc0",
        "url": "https://pastebin.com/abc0",
        "time": "2024-01-01",
    }
    assert result["truncated"] is True

    with pytest.raises(OsintToolError, match="must be 1-256"):
        paste_search("")

    with pytest.raises(OsintToolError, match="unexpected response shape"):
        paste_search(
            "alice",
            client=_client(lambda request: httpx.Response(200, json={"data": {}})),
        )

    with pytest.raises(OsintToolError, match="HTTP 503"):
        paste_search("alice", client=_client(lambda request: httpx.Response(503, text="down")))


def test_breach_lookup_success_404_missing_key_and_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_env(monkeypatch, "HIBP_API_KEY")
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        assert request.url.host == "haveibeenpwned.com"
        assert request.url.path == "/api/v3/breachedaccount/user@example.com"
        assert request.headers["hibp-api-key"] == "hibp-secret"
        assert request.headers["user-agent"] == "ScoutOSINT/0.2 (+local-research-harness)"
        assert request.url.params["truncateResponse"] == "false"
        assert "key" not in request.url.params
        return httpx.Response(
            200,
            json=[
                {
                    "Name": "Adobe",
                    "Title": "Adobe",
                    "Domain": "adobe.com",
                    "BreachDate": "2013-10-04",
                    "AddedDate": "2013-12-04",
                    "ModifiedDate": "2022-05-11",
                    "PwnCount": 152445165,
                    "DataClasses": ["Email addresses", "Password hints"],
                    "Description": "  Large   description  ",
                    "IsVerified": True,
                    "IsFabricated": False,
                    "IsSensitive": False,
                    "IsRetired": False,
                    "IsSpamList": False,
                },
                {"Name": "LinkedIn", "BreachDate": "2012-05-05"},
            ],
        )

    result = breach_lookup("user@example.com", api_key="hibp-secret", client=_client(handler))
    assert len(seen) == 1
    assert result["source"] == "haveibeenpwned"
    assert result["found"] is True
    assert result["breach_count"] == 2
    assert result["truncated"] is False
    first = result["breaches"][0]
    assert first["name"] == "Adobe"
    assert first["domain"] == "adobe.com"
    assert first["breach_date"] == "2013-10-04"
    assert first["pwn_count"] == 152445165
    assert first["data_classes"] == ["Email addresses", "Password hints"]
    assert first["description"] == "Large description"
    assert first["is_verified"] is True
    assert result["breaches"][1]["name"] == "LinkedIn"

    not_found = breach_lookup(
        "user@example.com",
        api_key="hibp-secret",
        client=_client(lambda request: httpx.Response(404)),
    )
    assert not_found["found"] is False
    assert not_found["breach_count"] == 0
    assert not_found["breaches"] == []

    for status, phrase in ((401, "authentication failed"), (429, "rate limit")):
        with pytest.raises(OsintToolError) as excinfo:
            breach_lookup(
                "user@example.com",
                api_key="hibp-secret",
                client=_json_client(status, {"message": "bad hibp-secret"}),
            )
        assert phrase in str(excinfo.value)
        assert "hibp-secret" not in str(excinfo.value)

    bodies: list[Any] = [[], {}]
    for body in bodies:
        with pytest.raises(OsintToolError, match="empty or unexpected reply"):
            breach_lookup(
                "user@example.com",
                api_key="hibp-secret",
                client=_json_client(200, body),
            )

    called = False

    def should_not_call(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json=[])

    with pytest.raises(OsintToolError, match="HIBP_API_KEY is not set"):
        breach_lookup("user@example.com", client=_client(should_not_call))
    assert called is False
    with pytest.raises(OsintToolError, match="invalid email"):
        breach_lookup("not-an-email", api_key="hibp-secret")


def test_abuseipdb_lookup_success_zero_score_and_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_env(monkeypatch, "ABUSEIPDB_API_KEY")
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        assert request.url.host == "api.abuseipdb.com"
        assert request.url.path == "/api/v2/check"
        assert request.headers["key"] == "abuse-secret"
        assert request.url.params["ipAddress"] == "8.8.8.8"
        assert request.url.params["maxAgeInDays"] == "90"
        assert "key" not in request.url.params
        return httpx.Response(
            200,
            json={
                "data": {
                    "ipAddress": "8.8.8.8",
                    "isPublic": True,
                    "ipVersion": 4,
                    "isWhitelisted": False,
                    "abuseConfidenceScore": 87,
                    "countryCode": "US",
                    "usageType": "Data Center/Web Hosting/Transit",
                    "isp": "Google LLC",
                    "domain": "google.com",
                    "hostnames": ["dns.google"],
                    "totalReports": 143,
                    "numDistinctUsers": 55,
                    "lastReportedAt": "2024-01-01T00:00:00+00:00",
                }
            },
        )

    result = abuseipdb_lookup("8.8.8.8", api_key="abuse-secret", client=_client(handler))
    assert len(seen) == 1
    assert result["source"] == "abuseipdb"
    assert result["found"] is True
    assert result["abuse_confidence_score"] == 87
    assert result["high_abuse_confidence"] is True
    assert result["total_reports"] == 143
    assert result["num_distinct_users"] == 55
    assert result["country_code"] == "US"
    assert result["isp"] == "Google LLC"
    assert result["domain"] == "google.com"
    assert result["hostnames"] == ["dns.google"]
    assert result["last_reported_at"] == "2024-01-01T00:00:00+00:00"
    assert result["max_age_in_days"] == 90

    zero = abuseipdb_lookup(
        "8.8.8.8",
        api_key="abuse-secret",
        client=_client(
            lambda request: httpx.Response(
                200, json={"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 0}}
            )
        ),
    )
    assert zero["found"] is True
    assert zero["abuse_confidence_score"] == 0
    assert zero["high_abuse_confidence"] is False

    bodies: list[Any] = [{}, {"data": {}}]
    for body in bodies:
        with pytest.raises(OsintToolError, match="empty or unexpected reply"):
            abuseipdb_lookup(
                "8.8.8.8",
                api_key="abuse-secret",
                client=_json_client(200, body),
            )

    for status, phrase in (
        (401, "authentication failed"),
        (422, "rejected the request"),
        (429, "rate limit"),
    ):
        with pytest.raises(OsintToolError) as excinfo:
            abuseipdb_lookup(
                "8.8.8.8",
                api_key="abuse-secret",
                client=_json_client(status, {"errors": [{"detail": "bad abuse-secret"}]}),
            )
        assert phrase in str(excinfo.value)
        assert "abuse-secret" not in str(excinfo.value)

    called = False

    def should_not_call(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={})

    with pytest.raises(OsintToolError, match="ABUSEIPDB_API_KEY is not set"):
        abuseipdb_lookup("8.8.8.8", client=_client(should_not_call))
    assert called is False
    with pytest.raises(OsintToolError, match="invalid IP address"):
        abuseipdb_lookup("not-an-ip", api_key="abuse-secret")
    with pytest.raises(OsintToolError, match="public IP address"):
        abuseipdb_lookup("10.0.0.1", api_key="abuse-secret")


def test_censys_lookup_host_and_domain_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_env(
        monkeypatch,
        "CENSYS_API_TOKEN",
        "CENSYS_ORG_ID",
        "CENSYS_API_ID",
        "CENSYS_SECRET",
    )
    expected_auth = "Basic " + base64.b64encode(b"censys-id:censys-secret").decode()
    host_seen: list[httpx.Request] = []

    def host_handler(request: httpx.Request) -> httpx.Response:
        host_seen.append(request)
        assert request.url.host == "search.censys.io"
        assert request.url.path == "/api/v2/hosts/8.8.8.8"
        assert request.headers["authorization"] == expected_auth
        assert "censys-secret" not in str(request.url)
        return httpx.Response(
            200,
            json={
                "result": {
                    "services": [
                        {
                            "port": 443,
                            "service_name": "HTTP",
                            "transport_protocol": "TCP",
                            "extended_service_name": "HTTPS",
                            "banner": "b" * 500,
                        },
                        {
                            "port": 80,
                            "service_name": "HTTP",
                            "transport_protocol": "TCP",
                        },
                    ],
                    "autonomous_system": {
                        "asn": 15169,
                        "name": "GOOGLE",
                        "description": "Google LLC",
                        "country_code": "US",
                        "routed_prefix": "8.8.8.0/24",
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
                    "last_updated_at": "2024-01-01T00:00:00Z",
                }
            },
        )

    result = censys_lookup(
        "8.8.8.8",
        api_id="censys-id",
        api_secret="censys-secret",
        client=_client(host_handler),
    )
    assert len(host_seen) == 1
    assert result["source"] == "censys"
    assert result["found"] is True
    assert result["target_type"] == "ip"
    assert result["ip"] == "8.8.8.8"
    assert result["ports"] == [80, 443]
    assert result["service_names"] == ["HTTP"]
    assert len(result["services"]) == 2
    assert len(result["services"][0]["banner"]) == 400
    assert result["services"][0]["extended_service_name"] == "HTTPS"
    assert result["asn"] == "15169"
    assert result["as_name"] == "GOOGLE"
    assert result["as_country_code"] == "US"
    assert result["country"] == "United States"
    assert result["city"] == "Mountain View"
    assert result["coordinates"] == {"latitude": 37.4, "longitude": -122.0}
    assert result["last_updated_at"] == "2024-01-01T00:00:00Z"

    not_found = censys_lookup(
        "8.8.8.8",
        api_id="censys-id",
        api_secret="censys-secret",
        client=_client(lambda request: httpx.Response(404, json={"error": "Not found"})),
    )
    assert not_found["found"] is False
    assert not_found["ports"] == []

    domain_seen: list[httpx.Request] = []

    def domain_handler(request: httpx.Request) -> httpx.Response:
        domain_seen.append(request)
        assert request.url.host == "search.censys.io"
        assert request.url.path == "/api/v2/certificates/search"
        assert request.url.params["q"] == "parsed.names: example.com"
        assert request.url.params["per_page"] == "50"
        assert request.headers["authorization"] == expected_auth
        return httpx.Response(
            200,
            json={
                "result": {
                    "total": 2,
                    "hits": [
                        {
                            "fingerprint_sha256": "aa",
                            "parsed": {
                                "issuer": {"organization": ["Example CA"]},
                                "names": ["www.example.com", "api.example.com"],
                                "validity": {
                                    "start": "2024-01-01T00:00:00Z",
                                    "end": "2024-06-01T00:00:00Z",
                                },
                            },
                        },
                        {
                            "fingerprint_sha256": "bb",
                            "parsed": {
                                "issuer": {"organization": ["Other CA"]},
                                "names": ["example.com"],
                                "validity": {
                                    "start": "2024-03-01T00:00:00Z",
                                    "end": "2024-09-01T00:00:00Z",
                                },
                            },
                        },
                    ],
                }
            },
        )

    domain_result = censys_lookup(
        "Example.COM",
        api_id="censys-id",
        api_secret="censys-secret",
        client=_client(domain_handler),
    )
    assert len(domain_seen) == 1
    assert domain_result["found"] is True
    assert domain_result["target_type"] == "domain"
    assert domain_result["domain"] == "example.com"
    assert domain_result["certificate_count"] == 2
    assert domain_result["issuer"] == "Example CA"
    assert domain_result["sans"] == ["api.example.com", "example.com", "www.example.com"]
    assert domain_result["first_seen"] == "2024-01-01"
    assert domain_result["last_seen"] == "2024-09-01"
    assert len(domain_result["certificates"]) == 2
    assert domain_result["truncated"] is False

    empty_domain = censys_lookup(
        "example.com",
        api_id="censys-id",
        api_secret="censys-secret",
        client=_client(
            lambda request: httpx.Response(200, json={"result": {"total": 0, "hits": []}})
        ),
    )
    assert empty_domain["found"] is False
    assert empty_domain["certificate_count"] == 0

    called = False

    def should_not_call(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={})

    with pytest.raises(OsintToolError, match="CENSYS_API_ID is not set"):
        censys_lookup("8.8.8.8", client=_client(should_not_call))
    with pytest.raises(OsintToolError, match="CENSYS_SECRET is not set"):
        censys_lookup("8.8.8.8", api_id="censys-id", client=_client(should_not_call))
    assert called is False

    with pytest.raises(OsintToolError, match="requires a public IP"):
        censys_lookup(
            "10.0.0.1",
            api_id="censys-id",
            api_secret="censys-secret",
            client=_client(should_not_call),
        )
    with pytest.raises(OsintToolError, match="invalid domain"):
        censys_lookup(
            "not a domain",
            api_id="censys-id",
            api_secret="censys-secret",
            client=_client(should_not_call),
        )
    with pytest.raises(OsintToolError, match="unexpected response shape"):
        censys_lookup(
            "8.8.8.8",
            api_id="censys-id",
            api_secret="censys-secret",
            client=_client(lambda request: httpx.Response(200, json={"result": {}})),
        )
    with pytest.raises(OsintToolError, match="authentication failed"):
        censys_lookup(
            "8.8.8.8",
            api_id="censys-id",
            api_secret="censys-secret",
            client=_client(
                lambda request: httpx.Response(401, json={"error": "bad censys-secret"})
            ),
        )


def test_github_lookup_profile_commit_emails_and_user_search(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_env(monkeypatch, "GITHUB_TOKEN")
    profile = {
        "login": "octocat",
        "name": "The Octocat",
        "bio": "Mascot",
        "location": "Internet",
        "company": "@github",
        "email": None,
        "followers": 100,
        "following": 2,
        "public_repos": 8,
        "public_gists": 1,
        "type": "User",
        "created_at": "2011-01-25T18:44:36Z",
        "html_url": "https://github.com/octocat",
    }
    repos = [
        {
            "name": f"repo-{index}",
            "html_url": f"https://github.com/octocat/repo-{index}",
            "description": "desc",
            "language": "Python",
            "stargazers_count": index,
            "forks_count": 1,
            "updated_at": "2024-01-01T00:00:00Z",
        }
        for index in range(12)
    ]
    seen_paths: list[str] = []

    def profile_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == "Bearer github-token"
        assert request.headers["x-github-api-version"] == "2022-11-28"
        seen_paths.append(request.url.path)
        if request.url.path == "/users/octocat":
            return httpx.Response(200, json=profile)
        if request.url.path == "/users/octocat/repos":
            assert request.url.params["per_page"] == "10"
            return httpx.Response(200, json=repos)
        if request.url.path == "/repos/octocat/repo-0/commits":
            assert request.url.params["author"] == "octocat"
            return httpx.Response(
                200,
                json=[
                    {"commit": {"author": {"email": "dev@example.com"}}},
                    {"commit": {"author": {"email": "123+octocat@users.noreply.github.com"}}},
                ],
            )
        if request.url.path == "/repos/octocat/repo-1/commits":
            return httpx.Response(404, json={"message": "Not Found"})
        if request.url.path == "/repos/octocat/repo-2/commits":
            return httpx.Response(
                200, json=[{"commit": {"author": {"email": "second@example.com"}}}]
            )
        raise AssertionError(f"unexpected path {request.url.path}")

    result = github_lookup("octocat", token="github-token", client=_client(profile_handler))
    assert result["source"] == "github"
    assert result["found"] is True
    assert result["kind"] == "profile"
    assert result["query"] == "octocat"
    assert result["profile"]["login"] == "octocat"
    assert result["profile"]["followers"] == 100
    assert result["profile"]["html_url"] == "https://github.com/octocat"
    assert len(result["repos"]) == 10
    assert result["repos"][0]["name"] == "repo-0"
    assert result["commit_emails"] == ["dev@example.com", "second@example.com"]
    assert result["commit_emails_incomplete"] is True
    assert result["not_checked"] == ["commit emails: 1 of 3 repositories could not be read"]
    assert seen_paths[:2] == ["/users/octocat", "/users/octocat/repos"]

    def repos_missing_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/users/octocat":
            return httpx.Response(200, json=profile)
        if request.url.path == "/users/octocat/repos":
            return httpx.Response(404, json={"message": "Not Found"})
        raise AssertionError("commits should not be requested when repositories are missing")

    missing_repos = github_lookup("octocat", client=_client(repos_missing_handler))
    assert missing_repos["repos"] is None
    assert missing_repos["not_checked"] == [
        "repositories and commit emails: GitHub did not send the repository list"
    ]

    search_seen: list[httpx.Request] = []

    def search_handler(request: httpx.Request) -> httpx.Response:
        search_seen.append(request)
        assert "authorization" not in request.headers
        if request.url.path == "/users/someone":
            return httpx.Response(404, json={"message": "Not Found"})
        if request.url.path == "/search/users":
            assert request.url.params["q"] == "someone"
            assert request.url.params["per_page"] == "5"
            return httpx.Response(
                200,
                json={
                    "total_count": 2,
                    "incomplete_results": False,
                    "items": [
                        {
                            "login": "someone1",
                            "html_url": "https://github.com/someone1",
                            "type": "User",
                        },
                        {"login": "someone2", "type": "Organization"},
                    ],
                },
            )
        raise AssertionError(f"unexpected path {request.url.path}")

    search = github_lookup("someone", client=_client(search_handler))
    assert len(search_seen) == 2
    assert search["kind"] == "user_search"
    assert search["found"] is True
    assert search["total_count"] == 2
    assert search["search_complete"] is True
    assert search["not_checked"] == []
    assert search["matches"] == [
        {"login": "someone1", "html_url": "https://github.com/someone1", "type": "User"},
        {"login": "someone2", "html_url": "https://github.com/someone2", "type": "Organization"},
    ]

    def incomplete_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/users/someone":
            return httpx.Response(404, json={"message": "Not Found"})
        return httpx.Response(
            200,
            json={
                "total_count": 10,
                "incomplete_results": True,
                "items": [{"login": "one", "type": "User"}],
            },
        )

    incomplete = github_lookup("someone", client=_client(incomplete_handler))
    assert incomplete["search_complete"] is False
    assert incomplete["not_checked"] == ["other matches: GitHub did not finish the search"]

    def unfinished_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/users/someone":
            return httpx.Response(404, json={"message": "Not Found"})
        return httpx.Response(
            200,
            json={"total_count": 5, "incomplete_results": True, "items": []},
        )

    with pytest.raises(OsintToolError, match="did not finish the search"):
        github_lookup("someone", client=_client(unfinished_handler))

    with pytest.raises(OsintToolError, match="empty or unexpected reply"):
        github_lookup(
            "octocat",
            client=_client(lambda request: httpx.Response(200, json={})),
        )

    def bad_search_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/users/someone":
            return httpx.Response(404, json={"message": "Not Found"})
        return httpx.Response(200, json={"items": None})

    with pytest.raises(OsintToolError, match="empty or unexpected reply"):
        github_lookup("someone", client=_client(bad_search_handler))
    with pytest.raises(OsintToolError, match="denied access"):
        github_lookup(
            "octocat",
            client=_client(lambda request: httpx.Response(403, json={"message": "rate limited"})),
        )
    with pytest.raises(OsintToolError, match="must be 1-256"):
        github_lookup("")
    with pytest.raises(OsintToolError, match="GITHUB_TOKEN contains invalid whitespace"):
        github_lookup("octocat", token="bad token")


def test_shodan_search_success_truncation_and_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_env(monkeypatch, "SHODAN_API_KEY")
    payload = {
        "total": 100,
        "matches": [
            {
                "ip_str": f"8.8.8.{index}",
                "port": 443,
                "org": "Example",
                "product": "nginx",
                "version": "1.2",
                "transport": "tcp",
                "hostnames": ["b.example.com", "a.example.com"],
                "domains": ["example.com"],
                "location": {"country_name": "United States", "country_code": "US", "city": "X"},
                "timestamp": "2024-01-01T00:00:00",
                "cpe": ["cpe:/a:nginx"],
                "banner": "b" * 700,
            }
            for index in range(3)
        ],
    }
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        assert request.url.host == "api.shodan.io"
        assert request.url.path == "/shodan/host/search"
        assert request.url.params["key"] == "shodan-secret"
        assert request.url.params["query"] == "nginx"
        assert request.url.params["page"] == "1"
        return httpx.Response(200, json=payload)

    result = shodan_search(
        "nginx",
        max_results=2,
        api_key="shodan-secret",
        client=_client(handler),
    )
    assert len(seen) == 1
    assert result["source"] == "shodan"
    assert result["query"] == "nginx"
    assert result["found"] is True
    assert result["total"] == 100
    assert len(result["matches"]) == 2
    assert result["truncated"] is True
    first = result["matches"][0]
    assert first["ip"] == "8.8.8.0"
    assert first["port"] == 443
    assert first["hostnames"] == ["a.example.com", "b.example.com"]
    assert first["country_name"] == "United States"
    assert len(first["banner"]) == http_apis.MAX_SHODAN_BANNER_CHARS

    no_matches = shodan_search(
        "nothing",
        api_key="shodan-secret",
        client=_client(lambda request: httpx.Response(200, json={"total": 0, "matches": []})),
    )
    assert no_matches["found"] is False
    assert no_matches["matches"] == []
    assert no_matches["total"] == 0

    for body, phrase in (
        ({"matches": []}, "no results and no total"),
        ({"matches": [], "total": 7}, "counts 7 results"),
        ({"matches": None, "total": 0}, "empty or unexpected reply"),
        ([], "unexpected response shape"),
    ):
        with pytest.raises(OsintToolError, match=phrase):
            shodan_search(
                "nginx",
                api_key="shodan-secret",
                client=_json_client(200, body),
            )

    with pytest.raises(OsintToolError, match="query must be 1-200"):
        shodan_search("", api_key="shodan-secret")
    for invalid_max in (0, 11, True):
        with pytest.raises(OsintToolError, match="max_results"):
            shodan_search("nginx", max_results=invalid_max, api_key="shodan-secret")

    called = False

    def should_not_call(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={})

    with pytest.raises(OsintToolError, match="SHODAN_API_KEY is not set"):
        shodan_search("nginx", client=_client(should_not_call))
    assert called is False

    for status, phrase in ((401, "authentication failed"), (429, "rate limit")):
        with pytest.raises(OsintToolError) as excinfo:
            shodan_search(
                "nginx",
                api_key="shodan-secret",
                client=_json_client(status, {"error": "bad shodan-secret"}),
            )
        assert phrase in str(excinfo.value)
        assert "shodan-secret" not in str(excinfo.value)


def test_cli_domain_and_phone_validation() -> None:
    assert normalize_domain_target("https://Example.COM/path?q=1") == "example.com"
    assert normalize_domain_target(" sub.example.com. ") == "sub.example.com"
    for invalid in ("", "bad domain.com", "-example.com", "single", "bad_domain.com"):
        with pytest.raises(OsintToolError, match="invalid domain"):
            normalize_domain_target(invalid)

    assert normalize_phone(" +14155552671 ") == "+14155552671"
    assert normalize_phone("+39 040 1234567") == "+39 040 1234567"
    for invalid in ("", "not-a-number", "-n", "+1", "12", "+1;rm -rf"):
        with pytest.raises(OsintToolError, match="invalid phone"):
            normalize_phone(invalid)


def test_sublist3r_search_parse_blocked_and_missing_binary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_env(
        monkeypatch,
        "SCOUT_SUBLIST3R_BIN",
        "SCOUT_HOLEHE_BIN",
        "SCOUT_SHERLOCK_BIN",
        "SCOUT_PHONEINFOGA_BIN",
    )
    monkeypatch.setenv("SHODAN_API_KEY", "should-not-leak")
    search_paths: list[str | None] = []

    def fake_which(name: str, path: str | None = None) -> str | None:
        search_paths.append(path)
        return "/usr/bin/sublist3r" if name == "sublist3r" else None

    monkeypatch.setattr("shutil.which", fake_which)
    captured: dict[str, Any] = {}

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(
            argv,
            0,
            "Error: Bing probably now is blocking\n"
            "www.example.com\n"
            "api.example.com<BR>WWW.EXAMPLE.COM\n"
            "evil.com\nexample.com\n",
            "",
        )

    monkeypatch.setattr(subprocess, "run", fake_run)
    result = sublist3r_search("https://Example.COM/path")
    assert captured["argv"] == ["/usr/bin/sublist3r", "-d", "example.com", "-n"]
    assert captured["kwargs"]["shell"] is False
    assert captured["kwargs"]["timeout"] == cli_tools.SUBLIST3R_TIMEOUT_SECONDS
    env = captured["kwargs"]["env"]
    assert isinstance(env, dict)
    assert "SHODAN_API_KEY" not in env
    assert str(Path(sys.executable).parent) in (search_paths[0] or "")
    assert result == {
        "source": "sublist3r",
        "domain": "example.com",
        "found": True,
        "subdomain_count": 2,
        "subdomains": ["api.example.com", "www.example.com"],
        "blocked_sources": ["Bing"],
        "incomplete": True,
        "note": "sublist3r does not report all sources that failed; the list may be incomplete.",
        "truncated": False,
    }

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda argv, **kwargs: subprocess.CompletedProcess(
            argv, 0, "Error: Google probably now is blocking\n", ""
        ),
    )
    with pytest.raises(OsintToolError, match="returned no subdomains") as excinfo:
        sublist3r_search("example.com")
    assert "Google blocked the request" in str(excinfo.value)
    assert "does not show that there are none" in str(excinfo.value)

    def fail_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 1, "", "sublist3r failed")

    monkeypatch.setattr(subprocess, "run", fail_run)
    with pytest.raises(OsintToolError, match="sublist3r exited with code 1"):
        sublist3r_search("example.com")

    def timed_out(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(argv, 1.0)

    monkeypatch.setattr(subprocess, "run", timed_out)
    with pytest.raises(OsintToolError, match="sublist3r timed out"):
        sublist3r_search("example.com")

    called = False

    def should_not_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        nonlocal called
        called = True
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr("shutil.which", lambda name, path=None: None)
    monkeypatch.setattr(subprocess, "run", should_not_run)
    with pytest.raises(OsintToolError) as excinfo:
        sublist3r_search("example.com")
    message = str(excinfo.value)
    assert "sublist3r executable" in message
    assert "uv tool install sublist3r" in message
    assert "SCOUT_SUBLIST3R_BIN" in message
    assert called is False


def test_phoneinfoga_search_success_truncate_and_missing_binary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_env(
        monkeypatch,
        "SCOUT_PHONEINFOGA_BIN",
        "SCOUT_HOLEHE_BIN",
        "SCOUT_SHERLOCK_BIN",
        "SCOUT_SUBLIST3R_BIN",
    )
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "should-not-leak")
    monkeypatch.setattr(
        "shutil.which",
        lambda name, path=None: "/usr/local/bin/phoneinfoga" if name == "phoneinfoga" else None,
    )
    captured: dict[str, Any] = {}

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(
            argv, 0, "\x1b[32m[+] Country: United States\x1b[0m\n[+] Carrier: AT&T\n", ""
        )

    monkeypatch.setattr(subprocess, "run", fake_run)
    result = phoneinfoga_search(" +14155552671 ")
    assert captured["argv"] == [
        "/usr/local/bin/phoneinfoga",
        "scan",
        "-n",
        "+14155552671",
    ]
    assert captured["kwargs"]["shell"] is False
    assert captured["kwargs"]["timeout"] == cli_tools.PHONEINFOGA_TIMEOUT_SECONDS
    env = captured["kwargs"]["env"]
    assert isinstance(env, dict)
    assert "VIRUSTOTAL_API_KEY" not in env
    assert result["source"] == "phoneinfoga"
    assert result["phone"] == "+14155552671"
    assert result["found"] is True
    assert result["truncated"] is False
    assert result["verification"] == "unverified"
    assert result["output"] == "[+] Country: United States\n[+] Carrier: AT&T"
    assert "not been traffic-capture verified" in result["note"]

    long_output = "x" * (cli_tools.MAX_PHONE_OUTPUT_CHARS + 100)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, long_output, ""),
    )
    truncated = phoneinfoga_search("+14155552671")
    assert truncated["truncated"] is True
    assert len(truncated["output"]) == cli_tools.MAX_PHONE_OUTPUT_CHARS

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, "", ""),
    )
    with pytest.raises(OsintToolError, match="returned no output"):
        phoneinfoga_search("+14155552671")

    def fail_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 2, "", "boom")

    monkeypatch.setattr(subprocess, "run", fail_run)
    with pytest.raises(OsintToolError, match="phoneinfoga exited with code 2"):
        phoneinfoga_search("+14155552671")

    called = False

    def should_not_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        nonlocal called
        called = True
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr("shutil.which", lambda name, path=None: None)
    monkeypatch.setattr(subprocess, "run", should_not_run)
    with pytest.raises(OsintToolError) as excinfo:
        phoneinfoga_search("+14155552671")
    message = str(excinfo.value)
    assert "phoneinfoga executable" in message
    assert "github.com/sundowndev/phoneinfoga/releases" in message
    assert "SCOUT_PHONEINFOGA_BIN" in message
    assert called is False
