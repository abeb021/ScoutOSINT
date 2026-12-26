from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from scout import __version__
from scout.dns_mcp import server as dns_server
from scout.dns_tools import (
    DEFAULT_DKIM_SELECTORS,
    USER_AGENT,
    dns_dkim,
    dns_dmarc,
    dns_mx,
    dns_records,
    dns_spf,
    dns_txt,
    domain_age,
    domain_security_profile,
    normalize_domain,
    query,
    whois_lookup,
)


def _client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def _doh(
    status: int = 0,
    answers: list[dict[str, Any]] | None = None,
    message: str | None = None,
) -> httpx.Response:
    payload: dict[str, Any] = {"Status": status, "Answer": answers or []}
    if message is not None:
        payload["Message"] = message
    return httpx.Response(200, json=payload)


def _doh_router(
    routes: dict[tuple[str, str], dict[str, Any]],
) -> Callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        name = request.url.params.get("name", "")
        record_type = request.url.params.get("type", "")
        payload = routes.get((name, record_type))
        if payload is None:
            return httpx.Response(200, json={"Status": 3, "Answer": []})
        return httpx.Response(200, json=payload)

    return handler


def _rdap_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "objectClassName": "domain",
        "ldhName": "example.com",
        "status": ["client delete prohibited", "client transfer prohibited"],
        "events": [
            {"eventAction": "registration", "eventDate": "2000-01-01T00:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2020-05-05T12:00:00Z"},
        ],
        "entities": [
            {
                "roles": ["registrar"],
                "handle": "TEST-REG",
                "vcardArray": [
                    "vcard",
                    [
                        ["version", {}, "text", "4.0"],
                        ["fn", {}, "text", "Example Registrar, Inc."],
                    ],
                ],
            }
        ],
        "nameservers": [
            {"objectClassName": "nameserver", "ldhName": "A.IANA-SERVERS.NET"},
            {"objectClassName": "nameserver", "ldhName": "B.IANA-SERVERS.NET"},
        ],
    }
    payload.update(overrides)
    return payload


def test_normalize_domain_valid_and_invalid() -> None:
    assert normalize_domain(" Example.COM. ") == "example.com"
    assert normalize_domain("_dmarc.Example.com") == "_dmarc.example.com"
    assert normalize_domain("münchen.de") == "xn--mnchen-3ya.de"

    with pytest.raises(ValueError):
        normalize_domain("")
    with pytest.raises(ValueError):
        normalize_domain("bad domain.com")
    with pytest.raises(ValueError):
        normalize_domain("a" * 64 + ".com")
    with pytest.raises(ValueError):
        normalize_domain("example..com")
    with pytest.raises(ValueError):
        normalize_domain("single")


def test_query_doh_success_parses_answers_and_headers() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={
                "Status": 0,
                "Answer": [
                    {
                        "name": "example.com.",
                        "type": 1,
                        "TTL": 300,
                        "data": "93.184.216.34",
                    }
                ],
            },
        )

    with _client(handler) as client:
        result = query("Example.COM.", client=client)

    assert len(seen) == 1
    request = seen[0]
    assert request.url.host == "cloudflare-dns.com"
    assert request.url.params["name"] == "example.com"
    assert request.url.params["type"] == "A"
    assert request.headers["accept"] == "application/dns-json"
    assert request.headers["user-agent"] == USER_AGENT
    assert result == {
        "name": "example.com",
        "record_type": "A",
        "status": 0,
        "found": True,
        "answers": [
            {
                "name": "example.com.",
                "type": "A",
                "ttl": 300,
                "data": "93.184.216.34",
            }
        ],
        "error": None,
    }


def test_query_nxdomain_and_other_status() -> None:
    with _client(lambda request: _doh(3)) as client:
        nxdomain = query("missing.example", client=client)
    assert nxdomain["found"] is False
    assert nxdomain["status"] == 3
    assert nxdomain["answers"] == []
    assert nxdomain["error"] is None

    with _client(lambda request: _doh(2, message="SERVFAIL")) as client:
        failed = query("example.com", client=client)
    assert failed["found"] is False
    assert failed["status"] == 2
    assert failed["error"] is not None
    assert "SERVFAIL" in failed["error"]


def test_query_falls_back_to_google_on_first_network_error() -> None:
    seen_hosts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_hosts.append(request.url.host)
        if request.url.host == "cloudflare-dns.com":
            raise httpx.ConnectError("cloudflare down", request=request)
        return httpx.Response(
            200,
            json={
                "Status": 0,
                "Answer": [
                    {
                        "name": "example.com.",
                        "type": "A",
                        "TTL": 60,
                        "data": "93.184.216.34",
                    }
                ],
            },
        )

    with _client(handler) as client:
        result = query("example.com", client=client)

    assert seen_hosts == ["cloudflare-dns.com", "dns.google"]
    assert result["found"] is True
    assert result["answers"][0]["data"] == "93.184.216.34"


def test_query_explicit_endpoint_does_not_fallback() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        raise httpx.ConnectError("down", request=request)

    with _client(handler) as client:
        result = query(
            "example.com",
            client=client,
            endpoint="https://doh.example/dns-query",
        )

    assert len(seen) == 1
    assert result["found"] is False
    assert result["error"] is not None
    assert "doh.example" in result["error"]


def test_query_invalid_domain_and_record_type_are_graceful() -> None:
    called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return _doh()

    with _client(handler) as client:
        invalid_domain = query("bad domain!", client=client)
        assert called is False
        invalid_type = query("example.com", record_type="A B", client=client)

    assert invalid_domain["found"] is False
    assert invalid_domain["error"] is not None
    assert invalid_domain["error"].startswith("invalid domain")
    assert invalid_type["found"] is False
    assert invalid_type["error"] is not None
    assert "invalid record type" in invalid_type["error"]


def test_dns_mx_parses_and_sorts_records() -> None:
    routes = {
        ("example.com", "MX"): {
            "Status": 0,
            "Answer": [
                {
                    "name": "example.com.",
                    "type": "MX",
                    "TTL": 300,
                    "data": "20 mx2.example.com.",
                },
                {
                    "name": "example.com.",
                    "type": "MX",
                    "TTL": 300,
                    "data": "10 mail.example.com.",
                },
            ],
        }
    }
    with _client(_doh_router(routes)) as client:
        result = dns_mx("Example.com.", client=client)

    assert result["domain"] == "example.com"
    assert result["found"] is True
    assert result["records"] == [
        {"priority": 10, "exchange": "mail.example.com"},
        {"priority": 20, "exchange": "mx2.example.com"},
    ]
    assert len(result["raw"]) == 2
    assert result["error"] is None


def test_dns_txt_decodes_quoted_records_and_nxdomain() -> None:
    routes = {
        ("example.com", "TXT"): {
            "Status": 0,
            "Answer": [
                {
                    "name": "example.com.",
                    "type": "TXT",
                    "TTL": 120,
                    "data": '"v=spf1 include:_spf.example.com ~all"',
                },
                {
                    "name": "example.com.",
                    "type": "TXT",
                    "TTL": 120,
                    "data": '"hello \\"world\\""',
                },
                {
                    "name": "example.com.",
                    "type": "TXT",
                    "TTL": 120,
                    "data": '"part1" "part2"',
                },
                {
                    "name": "example.com.",
                    "type": "TXT",
                    "TTL": 120,
                    "data": "plain-value",
                },
            ],
        }
    }
    with _client(_doh_router(routes)) as client:
        result = dns_txt("example.com", client=client)
        missing = dns_txt("missing.example", client=client)

    assert result["found"] is True
    assert result["records"] == [
        "v=spf1 include:_spf.example.com ~all",
        'hello "world"',
        "part1part2",
        "plain-value",
    ]
    assert len(result["raw"]) == 4
    assert result["error"] is None
    assert missing["found"] is False
    assert missing["records"] == []
    assert missing["error"] is None


def test_dns_records_a_and_ns_helpers() -> None:
    routes = {
        ("example.com", "A"): {
            "Status": 0,
            "Answer": [
                {
                    "name": "example.com.",
                    "type": "A",
                    "TTL": 60,
                    "data": "93.184.216.34",
                }
            ],
        },
        ("example.com", "NS"): {
            "Status": 0,
            "Answer": [
                {
                    "name": "example.com.",
                    "type": "NS",
                    "TTL": 3600,
                    "data": "a.iana-servers.net.",
                }
            ],
        },
    }
    with _client(_doh_router(routes)) as client:
        a_result = dns_records("example.com", client=client)
        ns_result = dns_records("example.com", "ns", client=client)

    assert a_result["record_type"] == "A"
    assert a_result["found"] is True
    assert a_result["records"][0]["data"] == "93.184.216.34"
    assert ns_result["record_type"] == "NS"
    assert ns_result["records"][0]["data"] == "a.iana-servers.net."


def test_dns_spf_extracts_mechanisms_and_all() -> None:
    routes = {
        ("example.com", "TXT"): {
            "Status": 0,
            "Answer": [
                {
                    "name": "example.com.",
                    "type": "TXT",
                    "TTL": 300,
                    "data": '"v=spf1 include:_spf.example.com ip4:192.0.2.0/24 -all"',
                },
                {
                    "name": "example.com.",
                    "type": "TXT",
                    "TTL": 300,
                    "data": '"google-site-verification=abc"',
                },
            ],
        }
    }
    with _client(_doh_router(routes)) as client:
        result = dns_spf("example.com", client=client)
        missing = dns_spf("missing.example", client=client)

    assert result["found"] is True
    assert result["spf_records"] == ["v=spf1 include:_spf.example.com ip4:192.0.2.0/24 -all"]
    assert result["mechanisms"] == [
        "include:_spf.example.com",
        "ip4:192.0.2.0/24",
        "-all",
    ]
    assert result["all"] == "-all"
    assert result["error"] is None
    assert missing["found"] is False
    assert missing["mechanisms"] == []
    assert missing["all"] is None


def test_dns_dmarc_queries_underscore_record_and_parses_tags() -> None:
    seen_names: list[str] = []
    routes = {
        ("_dmarc.example.com", "TXT"): {
            "Status": 0,
            "Answer": [
                {
                    "name": "_dmarc.example.com.",
                    "type": "TXT",
                    "TTL": 600,
                    "data": '"v=DMARC1; p=reject; rua=mailto:dmarc@example.com; pct=100"',
                }
            ],
        }
    }
    base_handler = _doh_router(routes)

    def handler(request: httpx.Request) -> httpx.Response:
        seen_names.append(request.url.params.get("name", ""))
        return base_handler(request)

    with _client(handler) as client:
        result = dns_dmarc("Example.COM.", client=client)
        missing = dns_dmarc("missing.example", client=client)

    assert seen_names[0] == "_dmarc.example.com"
    assert result["domain"] == "example.com"
    assert result["record_name"] == "_dmarc.example.com"
    assert result["found"] is True
    assert result["records"] == ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com; pct=100"]
    assert result["policy"] == "reject"
    assert result["tags"]["p"] == "reject"
    assert result["tags"]["rua"] == "mailto:dmarc@example.com"
    assert result["tags"]["pct"] == "100"
    assert result["error"] is None
    assert missing["found"] is False
    assert missing["policy"] is None
    assert missing["tags"] == {}


def test_dns_dkim_single_selector_and_key_parsing() -> None:
    seen_names: list[str] = []
    routes = {
        ("google._domainkey.example.com", "TXT"): {
            "Status": 0,
            "Answer": [
                {
                    "name": "google._domainkey.example.com.",
                    "type": "TXT",
                    "TTL": 600,
                    "data": '"v=DKIM1; k=rsa; p=MIIBIjANBg"',
                }
            ],
        }
    }
    base_handler = _doh_router(routes)

    def handler(request: httpx.Request) -> httpx.Response:
        seen_names.append(request.url.params.get("name", ""))
        return base_handler(request)

    with _client(handler) as client:
        result = dns_dkim("example.com", selector="google", client=client)

    assert seen_names == ["google._domainkey.example.com"]
    assert result["domain"] == "example.com"
    assert result["selectors_checked"] == ["google"]
    assert result["found"] is True
    assert result["errors"] == []
    assert len(result["keys"]) == 1
    key = result["keys"][0]
    assert key["selector"] == "google"
    assert key["record_name"] == "google._domainkey.example.com"
    assert key["raw"] == "v=DKIM1; k=rsa; p=MIIBIjANBg"
    assert key["key_present"] is True
    assert key["tags"] == {"v": "DKIM1", "k": "rsa", "p": "MIIBIjANBg"}


def test_dns_dkim_defaults_probe_all_common_selectors() -> None:
    seen_names: list[str] = []
    routes = {
        ("google._domainkey.example.com", "TXT"): {
            "Status": 0,
            "Answer": [
                {
                    "name": "google._domainkey.example.com.",
                    "type": "TXT",
                    "TTL": 600,
                    "data": '"v=DKIM1; k=rsa; p=MIIBIjANBg"',
                }
            ],
        }
    }
    base_handler = _doh_router(routes)

    def handler(request: httpx.Request) -> httpx.Response:
        seen_names.append(request.url.params.get("name", ""))
        return base_handler(request)

    with _client(handler) as client:
        result = dns_dkim("example.com", client=client)

    expected = [f"{selector}._domainkey.example.com" for selector in DEFAULT_DKIM_SELECTORS]
    assert seen_names == expected
    assert result["selectors_checked"] == list(DEFAULT_DKIM_SELECTORS)
    assert result["found"] is True
    assert result["keys"][0]["selector"] == "google"
    assert result["errors"] == []


def test_dns_dkim_empty_key_and_per_selector_errors() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        name = request.url.params.get("name", "")
        if name.startswith("s1."):
            raise httpx.ConnectError("selector error", request=request)
        if name == "s2._domainkey.example.com":
            return _doh(
                0,
                [
                    {
                        "name": "s2._domainkey.example.com.",
                        "type": "TXT",
                        "TTL": 60,
                        "data": '"v=DKIM1; k=rsa; p="',
                    }
                ],
            )
        return _doh(3)

    with _client(handler) as client:
        result = dns_dkim(
            "example.com",
            selectors=["s1", "s2"],
            client=client,
        )

    assert result["selectors_checked"] == ["s1", "s2"]
    assert result["errors"]
    assert result["errors"][0]["selector"] == "s1"
    assert result["found"] is True
    assert len(result["keys"]) == 1
    assert result["keys"][0]["selector"] == "s2"
    assert result["keys"][0]["key_present"] is False
    assert result["keys"][0]["tags"]["p"] == ""


def test_domain_security_profile_aggregates_all_checks() -> None:
    routes = {
        ("example.com", "A"): {
            "Status": 0,
            "Answer": [
                {
                    "name": "example.com.",
                    "type": "A",
                    "TTL": 60,
                    "data": "93.184.216.34",
                }
            ],
        },
        ("example.com", "NS"): {
            "Status": 0,
            "Answer": [
                {
                    "name": "example.com.",
                    "type": "NS",
                    "TTL": 3600,
                    "data": "a.iana-servers.net.",
                }
            ],
        },
        ("example.com", "MX"): {
            "Status": 0,
            "Answer": [
                {
                    "name": "example.com.",
                    "type": "MX",
                    "TTL": 300,
                    "data": "10 mail.example.com.",
                }
            ],
        },
        ("example.com", "TXT"): {
            "Status": 0,
            "Answer": [
                {
                    "name": "example.com.",
                    "type": "TXT",
                    "TTL": 300,
                    "data": '"v=spf1 include:_spf.example.com ~all"',
                }
            ],
        },
        ("_dmarc.example.com", "TXT"): {
            "Status": 0,
            "Answer": [
                {
                    "name": "_dmarc.example.com.",
                    "type": "TXT",
                    "TTL": 600,
                    "data": '"v=DMARC1; p=quarantine"',
                }
            ],
        },
        ("google._domainkey.example.com", "TXT"): {
            "Status": 0,
            "Answer": [
                {
                    "name": "google._domainkey.example.com.",
                    "type": "TXT",
                    "TTL": 600,
                    "data": '"v=DKIM1; k=rsa; p=MIIBIjANBg"',
                }
            ],
        },
    }
    with _client(_doh_router(routes)) as client:
        profile = domain_security_profile(
            "Example.com.",
            dkim_selector="google",
            client=client,
        )

    assert profile["domain"] == "example.com"
    assert profile["mx"]["found"] is True
    assert profile["spf"]["all"] == "~all"
    assert profile["dmarc"]["policy"] == "quarantine"
    assert profile["dkim"]["selectors_checked"] == ["google"]
    assert profile["dkim"]["found"] is True
    assert profile["a"]["records"][0]["data"] == "93.184.216.34"
    assert profile["ns"]["records"][0]["data"] == "a.iana-servers.net."


def test_whois_lookup_parses_rdap_fixture_and_age() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=_rdap_payload())

    now = datetime(2025, 1, 1, tzinfo=UTC)
    with _client(handler) as client:
        result = whois_lookup("Example.COM.", client=client, now=now)

    assert len(seen) == 1
    request = seen[0]
    assert str(request.url) == "https://rdap.org/domain/example.com"
    assert request.headers["user-agent"] == USER_AGENT
    assert "application/rdap+json" in request.headers["accept"]
    assert result["domain"] == "example.com"
    assert result["found"] is True
    assert result["registrar"] == "Example Registrar, Inc."
    assert result["registration_date"] == "2000-01-01T00:00:00Z"
    assert result["expiration_date"] == "2030-01-01T00:00:00Z"
    assert result["last_changed"] == "2020-05-05T12:00:00Z"
    expected_days = (now - datetime(2000, 1, 1, tzinfo=UTC)).days
    assert result["age_days"] == expected_days
    assert result["age_years"] == round(expected_days / 365.25, 2)
    assert result["statuses"] == [
        "client delete prohibited",
        "client transfer prohibited",
    ]
    assert result["nameservers"] == ["A.IANA-SERVERS.NET", "B.IANA-SERVERS.NET"]
    assert result["source"] == "rdap.org"
    assert result["error"] is None


def test_whois_lookup_registrar_handle_fallback() -> None:
    payload = _rdap_payload(entities=[{"roles": ["registrar"], "handle": "REG-1"}])

    with _client(lambda request: httpx.Response(200, json=payload)) as client:
        result = whois_lookup("example.com", client=client)

    assert result["found"] is True
    assert result["registrar"] == "REG-1"


def test_whois_lookup_404_http_error_network_error_and_invalid_domain() -> None:
    with _client(lambda request: httpx.Response(404, json={"errorCode": 404})) as client:
        not_found = whois_lookup("example.com", client=client)
    assert not_found["found"] is False
    assert not_found["error"] is None
    assert not_found["source"] == "rdap.org"

    with _client(lambda request: httpx.Response(500, text="boom")) as client:
        http_error = whois_lookup("example.com", client=client)
    assert http_error["found"] is False
    assert http_error["error"] is not None

    def network_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("network down", request=request)

    with _client(network_handler) as client:
        network_error = whois_lookup("example.com", client=client)
    assert network_error["found"] is False
    assert network_error["error"] is not None
    assert "network down" in network_error["error"]

    called = False

    def should_not_call(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json=_rdap_payload())

    with _client(should_not_call) as client:
        invalid = whois_lookup("bad domain", client=client)
    assert called is False
    assert invalid["found"] is False
    assert invalid["error"] is not None
    assert invalid["error"].startswith("invalid domain")


def test_domain_age_returns_narrow_subset() -> None:
    now = datetime(2025, 1, 1, tzinfo=UTC)

    with _client(lambda request: httpx.Response(200, json=_rdap_payload())) as client:
        full = whois_lookup("example.com", client=client, now=now)
        age = domain_age("example.com", client=client, now=now)

    assert set(age) == {
        "domain",
        "found",
        "registration_date",
        "expiration_date",
        "age_days",
        "age_years",
        "registrar",
        "error",
    }
    for key in age:
        assert age[key] == full[key]


def test_mcp_initialize_ping_list_and_unknown_method() -> None:
    initialize = dns_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05"},
        }
    )
    assert initialize is not None
    result = initialize["result"]
    assert result["protocolVersion"] == "2024-11-05"
    assert result["capabilities"] == {"tools": {}}
    assert result["serverInfo"] == {"name": "scout-dns-mcp", "version": __version__}
    assert (
        dns_server.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    )
    ping = dns_server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
    assert ping is not None
    assert ping["result"] == {}

    listed = dns_server.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    assert listed is not None
    tools: list[dict[str, Any]] = listed["result"]["tools"]
    names = {tool["name"] for tool in tools}
    assert names == {
        "dns_records",
        "dns_mx",
        "dns_txt",
        "dns_spf",
        "dns_dmarc",
        "dns_dkim",
        "whois_lookup",
        "domain_age",
        "domain_security_profile",
        "bank_domain_check",
    }
    for tool in tools:
        assert tool["outputSchema"]["type"] == "object"
        annotations = tool["annotations"]
        assert annotations["readOnlyHint"] is True
        assert annotations["destructiveHint"] is False
        assert annotations["openWorldHint"] is (tool["name"] != "bank_domain_check")
        schema = tool["inputSchema"]
        assert schema["type"] == "object"
        assert schema["additionalProperties"] is False
        assert "domain" in schema["required"]

    unknown = dns_server.handle_message({"jsonrpc": "2.0", "id": 4, "method": "not-a-method"})
    assert unknown is not None
    assert unknown["error"]["code"] == -32601


def _call_mcp_tool(name: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], Any]:
    response = dns_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
    )
    assert response is not None
    payload: dict[str, Any] = response["result"]
    content = payload["content"]
    assert len(content) == 1
    assert content[0]["type"] == "text"
    text = content[0]["text"]
    return payload, json.loads(text)


def test_mcp_tool_calls_dispatch_monkeypatched_functions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_records(domain: str, record_type: str = "A") -> dict[str, Any]:
        return {"domain": domain, "record_type": record_type}

    def fake_dkim(domain: str, selector: str | None = None) -> dict[str, Any]:
        return {"domain": domain, "selector": selector}

    def fake_profile(
        domain: str,
        dkim_selector: str | None = None,
    ) -> dict[str, Any]:
        return {"domain": domain, "dkim_selector": dkim_selector}

    def fake_bank(domain: str, bank: str | None = None) -> dict[str, Any]:
        return {"domain": domain, "bank": bank}

    def fake_domain(domain: str) -> dict[str, Any]:
        return {"domain": domain}

    monkeypatch.setattr(dns_server, "dns_records", fake_records)
    monkeypatch.setattr(dns_server, "dns_mx", fake_domain)
    monkeypatch.setattr(dns_server, "dns_txt", fake_domain)
    monkeypatch.setattr(dns_server, "dns_spf", fake_domain)
    monkeypatch.setattr(dns_server, "dns_dmarc", fake_domain)
    monkeypatch.setattr(dns_server, "dns_dkim", fake_dkim)
    monkeypatch.setattr(dns_server, "whois_lookup", fake_domain)
    monkeypatch.setattr(dns_server, "domain_age", fake_domain)
    monkeypatch.setattr(dns_server, "domain_security_profile", fake_profile)
    monkeypatch.setattr(dns_server, "check_bank_domain", fake_bank)

    cases: list[tuple[str, dict[str, Any], dict[str, Any]]] = [
        (
            "dns_records",
            {"domain": "example.com", "record_type": "MX"},
            {"domain": "example.com", "record_type": "MX"},
        ),
        ("dns_mx", {"domain": "example.com"}, {"domain": "example.com"}),
        ("dns_txt", {"domain": "example.com"}, {"domain": "example.com"}),
        ("dns_spf", {"domain": "example.com"}, {"domain": "example.com"}),
        ("dns_dmarc", {"domain": "example.com"}, {"domain": "example.com"}),
        (
            "dns_dkim",
            {"domain": "example.com", "selector": "s1"},
            {"domain": "example.com", "selector": "s1"},
        ),
        ("whois_lookup", {"domain": "example.com"}, {"domain": "example.com"}),
        ("domain_age", {"domain": "example.com"}, {"domain": "example.com"}),
        (
            "domain_security_profile",
            {"domain": "example.com", "dkim_selector": "google"},
            {"domain": "example.com", "dkim_selector": "google"},
        ),
        (
            "bank_domain_check",
            {"domain": "user@bank.com", "bank": "Acme Bank"},
            {"domain": "user@bank.com", "bank": "Acme Bank"},
        ),
    ]
    for tool_name, arguments, expected in cases:
        payload, parsed = _call_mcp_tool(tool_name, arguments)
        assert payload["isError"] is False
        assert payload["content"][0]["text"] == json.dumps(expected, sort_keys=True)
        assert parsed == expected


def test_mcp_tool_call_errors_are_structured(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(domain: str, record_type: str = "A") -> dict[str, Any]:
        raise RuntimeError("kaboom")

    monkeypatch.setattr(dns_server, "dns_records", boom)

    payload, parsed = _call_mcp_tool("dns_records", {"domain": "example.com"})
    assert payload["isError"] is True
    assert parsed == {"error": "kaboom"}

    payload, parsed = _call_mcp_tool("not_a_tool", {})
    assert payload["isError"] is True
    assert "unknown tool" in parsed["error"]

    payload, parsed = _call_mcp_tool("dns_mx", {})
    assert payload["isError"] is True
    assert "missing or invalid" in parsed["error"]
