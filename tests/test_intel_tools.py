from __future__ import annotations

import base64
import hashlib
import json
import socket
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest

from scout.intel_tools import (
    IntelToolError,
    email_provider_profile,
    gravatar_lookup,
    handle_presence,
    onchain_scam_reports,
    pgp_key_lookup,
    port_check,
    tranco_rank,
    urlhaus_host,
    website_fingerprint,
)
from scout.intel_tools.validation import (
    is_public_ip,
    normalize_domain_name,
    normalize_email,
    normalize_evm_address,
    normalize_host,
    normalize_username,
)


def _client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def _public_resolver(hostname: str) -> list[str]:
    return ["93.184.216.34"]


def test_validation_helpers_reject_local_and_invalid_inputs() -> None:
    assert normalize_domain_name(" Example.COM. ") == "example.com"
    assert normalize_email(" Alice@Example.COM ") == "alice@example.com"
    assert normalize_evm_address("0x" + "Ab" * 20) == "0x" + "ab" * 20
    assert normalize_username("@Alice_1") == "Alice_1"
    assert normalize_host("Example.com")[1] == "domain"
    assert normalize_host("8.8.8.8") == ("8.8.8.8", "ip")
    for bad in ("localhost", "foo.localhost", "foo.local", "127.0.0.1", "a/b.com", "http://x.com"):
        with pytest.raises(IntelToolError):
            normalize_host(bad)
    for bad in ("no-at", "a@b", "a@localhost", "a..b@example.com", "a b@example.com"):
        with pytest.raises(IntelToolError):
            normalize_email(bad)
    for bad in ("0x123", "not-an-address", "0x" + "g" * 40):
        with pytest.raises(IntelToolError):
            normalize_evm_address(bad)
    for bad in ("", ".bad", "-bad", "has space"):
        with pytest.raises(IntelToolError):
            normalize_username(bad)
    assert is_public_ip(__import__("ipaddress").ip_address("93.184.216.34")) is True
    assert is_public_ip(__import__("ipaddress").ip_address("10.0.0.5")) is False


def test_tranco_rank_normalizes_latest_and_history() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={
                "domain": "example.com",
                "ranks": [
                    {"date": "2024-01-01", "rank": 5000},
                    {"date": "2024-03-01", "rank": "1500"},
                    {"date": "2024-02-01", "rank": 800},
                ],
            },
        )

    with _client(handler) as client:
        result = tranco_rank("Example.COM", client=client)
    assert len(seen) == 1
    assert seen[0].url.host == "tranco-list.eu"
    assert seen[0].url.path == "/api/ranks/domain/example.com"
    assert result["found"] is True
    assert result["latest_rank"] == 1500
    assert result["latest_date"] == "2024-03-01"
    assert [item["rank"] for item in result["ranks"]] == [1500, 800, 5000]
    assert result["error"] is None


def test_tranco_rank_not_found_and_rate_limit() -> None:
    def not_found(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, text="not found")

    with _client(not_found) as client:
        result = tranco_rank("example.com", client=client)
    assert result["found"] is False
    assert result["latest_rank"] is None
    assert "no Tranco rank" in str(result["error"])

    def limited(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, text="too many")

    with _client(limited) as client:
        with pytest.raises(IntelToolError, match="rate limit"):
            tranco_rank("example.com", client=client)


def test_urlhaus_host_normalizes_and_supports_optional_auth_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "id": "abc",
                "url_count": "2",
                "online_count": "1",
                "urls": [
                    {
                        "id": 1,
                        "url": "https://bad.example/malware.exe",
                        "url_status": "online",
                        "threat": "malware_download",
                        "tags": ["exe"],
                        "date_added": "2024-01-01",
                    },
                    {
                        "id": 2,
                        "url": "http://bad.example/x",
                        "url_status": "offline",
                        "threat": "phishing",
                    },
                ],
                "blacklists": {"spamhaus_dbl": "listed"},
                "reputation": "malicious",
            },
        )

    monkeypatch.setenv("URLHAUS_AUTH_KEY", "secret-value")
    with _client(handler) as client:
        result = urlhaus_host("Bad.Example", client=client)
    assert len(seen) == 1
    request = seen[0]
    assert request.method == "POST"
    assert request.url.path == "/v1/host/"
    assert request.headers.get("auth-key") == "secret-value"
    assert parse_qs(request.content.decode()) == {"host": ["bad.example"]}
    assert result["found"] is True
    assert result["url_count"] == 2
    assert result["online_count"] == 1
    assert len(result["urls"]) == 2
    assert result["urls"][0]["status"] == "online"
    assert result["blacklists"] == {"spamhaus_dbl": "listed"}
    assert result["reputation"] == "malicious"
    assert "secret-value" not in json.dumps(result)


def test_urlhaus_host_no_results_auth_error_and_abuse_ch_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("URLHAUS_AUTH_KEY", raising=False)
    monkeypatch.setenv("ABUSE_CH_AUTH_KEY", "abuse-key")

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("auth-key") == "abuse-key"
        return httpx.Response(200, json={"query_status": "no_results"})

    with _client(handler) as client:
        result = urlhaus_host("1.1.1.1", client=client)
    assert result["found"] is False
    assert result["url_count"] == 0

    def unauthorized(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "unauthorized"})

    with _client(unauthorized) as client:
        with pytest.raises(IntelToolError, match="authentication"):
            urlhaus_host("1.1.1.1", client=client)

    with pytest.raises(IntelToolError):
        urlhaus_host("127.0.0.1")


def test_gravatar_lookup_hashes_email_and_normalizes_profile() -> None:
    seen: list[httpx.Request] = []
    email = "Alice@Example.com"
    digest = hashlib.md5(b"alice@example.com", usedforsecurity=False).hexdigest()

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path.endswith(".json"):
            assert digest in request.url.path
            assert "alice@example.com" not in str(request.url)
            return httpx.Response(
                200,
                json={
                    "entry": [
                        {
                            "displayName": "Alice Example",
                            "aboutMe": "Researcher",
                            "currentLocation": "Paris",
                            "profileUrl": "https://example.com/alice",
                            "urls": [
                                {"title": "Blog", "value": "https://example.com/blog"},
                                "https://example.org/other",
                            ],
                            "accounts": [
                                {
                                    "shortname": "github",
                                    "username": "alice",
                                    "url": "https://github.com/alice",
                                    "verified": "true",
                                },
                                {
                                    "shortname": "x",
                                    "username": "alice_x",
                                    "url": "https://x.com/alice_x",
                                },
                            ],
                            "verifiedAccounts": [{"shortname": "github", "username": "alice"}],
                        }
                    ]
                },
            )
        if "/avatar/" in request.url.path:
            assert request.url.params.get("d") == "404"
            return httpx.Response(
                200,
                content=b"\x89PNG\r\n\x1a\nfake",
                headers={"content-type": "image/png"},
            )
        return httpx.Response(500)

    with _client(handler) as client:
        result = gravatar_lookup(email, client=client)
    assert len(seen) == 2
    assert result["email_md5"] == digest
    assert result["has_profile"] is True
    assert result["has_avatar"] is True
    assert result["display_name"] == "Alice Example"
    assert result["about"] == "Researcher"
    assert result["location"] == "Paris"
    assert result["profile_url"] == "https://example.com/alice"
    assert len(result["urls"]) == 2
    assert result["accounts"][0]["verified"] is True
    assert result["verified_accounts"] == result["verified_accounts"]
    assert any(item["provider"] == "github" for item in result["verified_accounts"])
    assert "plaintext" in " ".join(result["notes"])


def test_gravatar_lookup_404_and_invalid() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, text="not found")

    with _client(handler) as client:
        result = gravatar_lookup("missing@example.com", client=client)
    assert result["has_profile"] is False
    assert result["has_avatar"] is False
    assert result["profile"] is None
    assert result["error"] is None
    with pytest.raises(IntelToolError):
        gravatar_lookup("not-an-email")


def _synthetic_pgp_armor() -> tuple[str, bytes, bytes, str]:
    created = 1700000000
    body = bytes([4]) + created.to_bytes(4, "big") + bytes([1]) + b"\x01\x00\x01"
    key_packet = bytes([0x98, len(body)]) + body
    uid = b"Alice Example <alice@example.com>"
    uid_packet = bytes([0xB4, len(uid)]) + uid
    binary = key_packet + uid_packet
    encoded = base64.b64encode(binary).decode("ascii")
    lines = [encoded[i : i + 64] for i in range(0, len(encoded), 64)]
    armor = (
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n"
        + "\n".join(lines)
        + "\n=AAAA\n-----END PGP PUBLIC KEY BLOCK-----\n"
    )
    return armor, binary, body, "Alice Example"


def test_pgp_key_lookup_parses_primary_key_and_user_id() -> None:
    armor, binary, body, _name = _synthetic_pgp_armor()
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            content=armor.encode(),
            headers={"content-type": "application/pgp-keys"},
        )

    with _client(handler) as client:
        result = pgp_key_lookup("Alice@Example.com", client=client)
    assert len(seen) == 1
    assert seen[0].url.host == "keys.openpgp.org"
    assert "/vks/v1/by-email/" in seen[0].url.path
    assert result["found"] is True
    assert result["key_bytes"] == len(armor.encode())
    assert result["armored_header"] == "-----BEGIN PGP PUBLIC KEY BLOCK-----"
    expected_fp = hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body).hexdigest().upper()
    assert result["key_fingerprint"] == expected_fp
    assert result["key_id"] == expected_fp[-16:]
    assert result["algorithm"] == "RSA (Encrypt or Sign)"
    assert result["created_at"].startswith("2023-11-14")
    assert "Alice Example <alice@example.com>" in result["user_ids"]
    assert result["user_id_emails"] == ["alice@example.com"]
    assert result["user_id_names"] == ["Alice Example"]
    assert result["decoded_key_bytes"] == len(binary)


def test_pgp_key_lookup_404_and_malformed_armor() -> None:
    def not_found(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(404)

    with _client(not_found) as client:
        missing = pgp_key_lookup("none@example.com", client=client)
    assert missing["found"] is False
    assert missing["key_bytes"] == 0
    assert missing["error"] is None

    def malformed(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"not an armored key")

    with _client(malformed) as client:
        result = pgp_key_lookup("x@example.com", client=client)
    assert result["found"] is True
    assert result["key_fingerprint"] is None
    assert any("not a recognized" in note or "No parseable" in note for note in result["notes"])

    with pytest.raises(IntelToolError):
        pgp_key_lookup("bad-email")


def _doh_answer(name: str, record_type: str, data: str) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "Status": 0,
            "Answer": [
                {
                    "name": name + ".",
                    "type": record_type,
                    "TTL": 300,
                    "data": data,
                }
            ],
        },
    )


def test_email_provider_profile_with_mocked_doh() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "cloudflare-dns.com"
        name = request.url.params.get("name", "")
        rtype = request.url.params.get("type", "")
        if (name, rtype) == ("example.com", "MX"):
            return httpx.Response(
                200,
                json={
                    "Status": 0,
                    "Answer": [
                        {
                            "name": "example.com.",
                            "type": "MX",
                            "TTL": 300,
                            "data": "20 mx2.google.com.",
                        },
                        {
                            "name": "example.com.",
                            "type": "MX",
                            "TTL": 300,
                            "data": "10 mx1.google.com.",
                        },
                    ],
                },
            )
        if (name, rtype) == ("default._bimi.example.com", "TXT"):
            return _doh_answer(
                name,
                "TXT",
                '"v=BIMI1; l=https://example.com/logo.svg; a=https://example.com/vmc.pem"',
            )
        if (name, rtype) == ("example.com", "TXT"):
            return _doh_answer(name, "TXT", '"v=spf1 include:_spf.google.com -all"')
        if (name, rtype) == ("_dmarc.example.com", "TXT"):
            return _doh_answer(name, "TXT", '"v=DMARC1; p=reject; rua=mailto:d@example.com"')
        return httpx.Response(200, json={"Status": 3, "Answer": []})

    with _client(handler) as client:
        result = email_provider_profile("Example.com", client=client)
    assert result["domain"] == "example.com"
    assert result["mx_hosts"] == ["mx1.google.com", "mx2.google.com"]
    assert result["provider_guess"] == "Google Workspace"
    assert result["provider_confidence"] >= 0.8
    assert result["bimi"]["present"] is True
    assert result["bimi"]["logo_url"] == "https://example.com/logo.svg"
    assert result["bimi"]["authority_url"] == "https://example.com/vmc.pem"
    assert result["spf_present"] is True
    assert result["dmarc_present"] is True
    assert result["dmarc_policy"] == "reject"
    assert any("Heuristic" in note for note in result["notes"])


def test_email_provider_profile_unknown_provider_and_bad_domain() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        name = request.url.params.get("name", "")
        rtype = request.url.params.get("type", "")
        if (name, rtype) == ("example.com", "MX"):
            return _doh_answer(name, "MX", "10 mail.example.com.")
        return httpx.Response(200, json={"Status": 3, "Answer": []})

    with _client(handler) as client:
        result = email_provider_profile("example.com", client=client)
    assert result["provider_guess"] == "Other / self-hosted or unknown"
    assert result["provider_confidence"] <= 0.3
    assert result["bimi"]["present"] is False
    with pytest.raises(IntelToolError):
        email_provider_profile("localhost")


def test_website_fingerprint_fetches_page_favicon_and_analytics() -> None:
    seen: list[str] = []
    html = (
        "<html><head><title> Example Site </title>"
        '<meta name="generator" content="WordPress 6.5">'
        '<link rel="icon" href="/icon.png">'
        '<link rel="stylesheet" href="/wp-content/themes/x/bootstrap.min.css">'
        "</head><body>"
        "<script>var ua='UA-1234567-1'; var ga='G-AB12CD34'; var gtm='GTM-AB12CD';"
        "fbq('init', '123456789012345'); hjid: 1234567;"
        "mixpanel.init('abcdef123456');</script>"
        '<script data-domain="example.com" src="https://plausible.io/js/script.js"></script>'
        '<script src="https://cdn.segment.com/analytics.js/v1/abc123def456/analytics.min.js"></script>'
        "</body></html>"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if request.url.path == "/start":
            return httpx.Response(302, headers={"Location": "https://www.example.com/home"})
        if request.url.path == "/home":
            return httpx.Response(
                200,
                text=html,
                headers={
                    "content-type": "text/html; charset=utf-8",
                    "server": "nginx/1.25",
                    "x-powered-by": "PHP/8.2",
                    "via": "1.1 google",
                },
            )
        if request.url.path == "/icon.png":
            return httpx.Response(
                200, content=b"\x89PNGiconbytes", headers={"content-type": "image/png"}
            )
        return httpx.Response(404)

    with _client(handler) as client:
        result = website_fingerprint(
            "https://www.example.com/start",
            client=client,
            resolver=_public_resolver,
        )
    assert result["status_code"] == 200
    assert result["final_url"] == "https://www.example.com/home"
    assert result["title"] == "Example Site"
    assert result["server_headers"]["server"] == "nginx/1.25"
    assert result["server_headers"]["x-powered-by"] == "PHP/8.2"
    assert result["server_headers"]["via"] == "1.1 google"
    tech_names = {item["technology"] for item in result["tech_hints"]}
    assert {"WordPress", "Bootstrap", "Nginx", "PHP"} <= tech_names
    assert all(item["evidence"] for item in result["tech_hints"])
    assert result["favicon_url"] == "https://www.example.com/icon.png"
    assert result["favicon_sha256"] == hashlib.sha256(b"\x89PNGiconbytes").hexdigest()
    analytics = {(item["provider"], item["id"]) for item in result["analytics_ids"]}
    assert ("google_analytics", "UA-1234567-1") in analytics
    assert ("google_analytics_4", "G-AB12CD34") in analytics
    assert ("google_tag_manager", "GTM-AB12CD") in analytics
    assert ("facebook_pixel", "123456789012345") in analytics
    assert ("hotjar", "1234567") in analytics
    assert ("mixpanel", "abcdef123456") in analytics
    assert ("plausible", "example.com") in analytics
    assert ("segment", "abc123def456") in analytics
    assert result["same_operator_signals"]
    assert any("never identity proof" in signal for signal in result["same_operator_signals"])
    assert any("/home" in item for item in seen)


def test_website_fingerprint_blocks_private_targets_and_redirects() -> None:
    called = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        called["count"] += 1
        return httpx.Response(200, text="<html><title>ok</title></html>")

    with _client(handler) as client:
        with pytest.raises(IntelToolError, match=r"blocked|local|non-public|public"):
            website_fingerprint("http://127.0.0.1/", client=client)
        with pytest.raises(IntelToolError, match=r"non-public|refusing"):
            website_fingerprint(
                "https://private.example/",
                client=client,
                resolver=lambda _host: ["10.0.0.5"],
            )
    assert called["count"] == 0

    def redirect_private(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://127.0.0.1/admin"})

    with _client(redirect_private) as client:
        with pytest.raises(IntelToolError, match=r"blocked|public|local"):
            website_fingerprint(
                "https://www.example.com/",
                client=client,
                resolver=_public_resolver,
            )


def test_website_fingerprint_with_injected_client_only_is_hermetic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def no_dns(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("socket DNS must not be used with an injected client")

    monkeypatch.setattr(socket, "getaddrinfo", no_dns)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(
                200,
                text="<html><head><title>Hermetic</title></head><body>x</body></html>",
                headers={"content-type": "text/html"},
            )
        return httpx.Response(404)

    with _client(handler) as client:
        result = website_fingerprint("https://www.example.com/", client=client)
    assert result["title"] == "Hermetic"
    assert result["status_code"] == 200
    assert result["favicon_sha256"] is None


def test_handle_presence_classifies_found_absent_and_unknown() -> None:
    platforms = [
        {"name": "Found", "url": "https://found.example/{username}"},
        {"name": "Absent", "url": "https://absent.example/{username}"},
        {"name": "Redirect", "url": "https://redirect.example/{username}"},
        {"name": "Blocked", "url": "https://blocked.example/{username}"},
        {"name": "Challenge", "url": "https://challenge.example/{username}"},
        {"name": "Error", "url": "https://error.example/{username}"},
        {"name": "Timeout", "url": "https://timeout.example/{username}"},
    ]

    def checker(url: str, _timeout: float) -> tuple[int, str] | None:
        if "found.example" in url:
            return 200, "<html>profile</html>"
        if "absent.example" in url:
            return 404, "missing"
        if "redirect.example" in url:
            return 301, ""
        if "blocked.example" in url:
            return 403, ""
        if "challenge.example" in url:
            return 200, "<title>Just a moment...</title>"
        if "error.example" in url:
            raise RuntimeError("boom")
        return None

    result = handle_presence("Alice", checker=checker, platforms=platforms)
    assert result["username"] == "Alice"
    assert result["platforms_checked"] == 7
    assert result["found_platforms"] == ["Found"]
    assert result["not_found_platforms"] == ["Absent"]
    assert set(result["unknown_platforms"]) == {
        "Redirect",
        "Blocked",
        "Challenge",
        "Error",
        "Timeout",
    }
    assert result["counts"] == {"found": 1, "not_found": 1, "unknown": 5}
    assert any("ACTIVE ENUMERATION" in note for note in result["notes"])


def test_handle_presence_with_injected_client_and_default_platforms() -> None:
    statuses = {
        "github.com": 200,
        "gitlab.com": 404,
        "reddit.com": 403,
        "x.com": 302,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        for domain, status in statuses.items():
            if host.endswith(domain):
                if status == 302:
                    return httpx.Response(302, headers={"Location": "https://example.com/"})
                return httpx.Response(status, text="ok" if status == 200 else "nope")
        return httpx.Response(404)

    platforms = [
        {"name": "GitHub", "url": "https://github.com/{username}"},
        {"name": "GitLab", "url": "https://gitlab.com/{username}"},
        {"name": "Reddit", "url": "https://www.reddit.com/user/{username}"},
        {"name": "X", "url": "https://x.com/{username}"},
    ]
    with _client(handler) as client:
        result = handle_presence("@alice", client=client, platforms=platforms)
    assert result["found_platforms"] == ["GitHub"]
    assert result["not_found_platforms"] == ["GitLab"]
    assert set(result["unknown_platforms"]) == {"Reddit", "X"}
    with pytest.raises(IntelToolError):
        handle_presence("bad handle")


def test_handles_and_ports_support_shorter_injected_callables() -> None:
    result = handle_presence(
        "alice",
        checker=lambda url: 200 if "found.example" in url else 404,
        platforms=[
            {"name": "Found", "url": "https://found.example/{username}"},
            {"name": "Absent", "url": "https://absent.example/{username}"},
        ],
    )
    assert result["found_platforms"] == ["Found"]
    assert result["not_found_platforms"] == ["Absent"]
    checked = port_check(
        "93.184.216.34",
        [80],
        connector=lambda _address, _port: True,
    )
    assert checked["open_ports"] == [80]


def test_onchain_scam_reports_missing_keys_and_normalization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("CHAINABUSE_API_KEY", raising=False)
    monkeypatch.delenv("SCAMSNIFFER_API_KEY", raising=False)
    monkeypatch.delenv("SCAMSNIFFER_API_URL", raising=False)
    monkeypatch.delenv("SCAMSNIFFER_BASE_URL", raising=False)
    missing = onchain_scam_reports("0x" + "AB" * 20)
    assert missing["error"]
    assert "CHAINABUSE_API_KEY" in missing["error"]
    assert missing["reports"] == []
    assert missing["screened_sources"] == []
    assert {item["source"] for item in missing["missing_sources"]} == {
        "chainabuse",
        "scamsniffer",
    }

    seen: list[httpx.Request] = []
    key = "chainabuse-secret-key"

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        assert request.headers.get("authorization") == f"Bearer {key}"
        assert request.url.host == "api.chainabuse.com"
        assert request.url.params.get("address") == "0x" + "ab" * 20
        return httpx.Response(
            200,
            json=[
                {
                    "id": "r1",
                    "url": "https://www.chainabuse.com/report/r1",
                    "category": "PHISHING",
                    "description": "  Reported   drainer  ",
                    "createdAt": "2024-05-01T00:00:00Z",
                    "confidence": "0.7",
                    "score": 80,
                    "chain": "ETH",
                }
            ],
        )

    monkeypatch.setenv("CHAINABUSE_API_KEY", key)
    with _client(handler) as client:
        result = onchain_scam_reports("0x" + "AB" * 20, client=client)
    assert len(seen) == 1
    assert result["error"] is None
    assert result["screened_sources"] == ["chainabuse"]
    assert result["report_count"] == 1
    report = result["reports"][0]
    assert report["source"] == "chainabuse"
    assert report["id"] == "r1"
    assert report["category"] == "phishing"
    assert report["description"] == "Reported drainer"
    assert report["confidence"] == 0.7
    assert report["score"] == 80.0
    assert report["chain"] == "eth"
    assert any(item["source"] == "scamsniffer" for item in result["missing_sources"])
    assert key not in json.dumps(result)
    assert any("never a verdict" in note for note in result["notes"])

    with pytest.raises(IntelToolError):
        onchain_scam_reports("0x1234")


def test_onchain_scam_reports_scamsniffer_configurable_endpoint_and_redaction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("CHAINABUSE_API_KEY", raising=False)
    monkeypatch.setenv("SCAMSNIFFER_API_KEY", "sniffer-secret")
    monkeypatch.delenv("SCAMSNIFFER_API_URL", raising=False)
    monkeypatch.delenv("SCAMSNIFFER_BASE_URL", raising=False)
    unconfigured = onchain_scam_reports("0x" + "11" * 20)
    assert "SCAMSNIFFER_API_URL" in str(unconfigured["error"])
    assert unconfigured["screened_sources"] == []

    monkeypatch.setenv(
        "SCAMSNIFFER_API_URL",
        "https://api.scamsniffer.example/v1/address/{address}",
    )
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        assert request.url.path == "/v1/address/0x" + "11" * 20
        assert request.headers.get("authorization") == "Bearer sniffer-secret"
        return httpx.Response(
            200,
            json={
                "data": {
                    "reports": [
                        {
                            "id": 9,
                            "category": "scam",
                            "description": "fake airdrop",
                            "created_at": "2024-06-01",
                        }
                    ]
                }
            },
        )

    with _client(handler) as client:
        result = onchain_scam_reports("0x" + "11" * 20, client=client)
    assert len(seen) == 1
    assert result["screened_sources"] == ["scamsniffer"]
    assert result["reports"][0]["source"] == "scamsniffer"
    assert result["reports"][0]["id"] == "9"
    assert "sniffer-secret" not in json.dumps(result)

    def unauthorized(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("authorization") == "Bearer sniffer-secret"
        return httpx.Response(401, json={"error": "bad key sniffer-secret"})

    with _client(unauthorized) as client:
        failed = onchain_scam_reports("0x" + "11" * 20, client=client)
    assert failed["screened_sources"] == []
    assert failed["source_errors"]
    assert "sniffer-secret" not in json.dumps(failed)


def test_port_check_reports_statuses_and_validates_inputs() -> None:
    calls: list[tuple[str, int, float]] = []

    def resolver(hostname: str) -> list[str]:
        assert hostname == "example.com"
        return ["93.184.216.34"]

    def connector(address: str, port: int, timeout: float) -> str | bool:
        calls.append((address, port, timeout))
        assert address == "93.184.216.34"
        assert timeout > 0
        if port == 80:
            return "open"
        if port == 443:
            return False
        if port == 8080:
            raise TimeoutError
        if port == 8443:
            return "error"
        return "closed"

    result = port_check(
        "Example.com",
        [80, 443, 8080, 8443],
        resolver=resolver,
        connector=connector,
    )
    assert len(calls) == 4
    assert result["host"] == "example.com"
    assert result["resolved_addresses"] == ["93.184.216.34"]
    assert result["open_ports"] == [80]
    assert result["closed_ports"] == [443]
    assert result["filtered_ports"] == [8080]
    assert result["error_ports"] == [8443]
    assert result["authorized_use_required"] is True
    assert "ACTIVE PROBE" in result["disclaimer"]
    assert result["counts"] == {"open": 1, "closed": 1, "filtered": 1, "error": 1}

    default_result = port_check(
        "93.184.216.34",
        resolver=lambda _host: [],
        connector=lambda _a, _p, _t: False,
    )
    assert default_result["ports_checked"] == [80, 443]
    assert default_result["closed_ports"] == [80, 443]

    with pytest.raises(IntelToolError, match="unique"):
        port_check(
            "93.184.216.34",
            [80, 80, 443],
            connector=lambda _a, _p, _t: True,
        )


def test_port_check_refuses_private_targets_and_bad_ports() -> None:
    called = {"count": 0}

    def connector(_address: str, _port: int, _timeout: float) -> bool:
        called["count"] += 1
        return True

    for bad in ("127.0.0.1", "localhost", "foo.local", "10.0.0.1", "::1"):
        with pytest.raises(IntelToolError):
            port_check(bad, connector=connector)
    with pytest.raises(IntelToolError, match="non-public"):
        port_check(
            "example.com",
            resolver=lambda _host: ["192.168.1.2"],
            connector=connector,
        )
    with pytest.raises(IntelToolError, match="non-public"):
        port_check(
            "example.com",
            resolver=lambda _host: ["93.184.216.34", "10.0.0.1"],
            connector=connector,
        )
    bad_port_cases: list[Any] = [[0], [65536], [80, "443"], [True], [], list(range(1, 12))]
    for bad_ports in bad_port_cases:
        with pytest.raises(IntelToolError):
            port_check("93.184.216.34", bad_ports, connector=connector)
    with pytest.raises(IntelToolError):
        port_check("93.184.216.34", timeout=0, connector=connector)
    with pytest.raises(IntelToolError):
        port_check("93.184.216.34", timeout=10, connector=connector)
    assert called["count"] == 0
