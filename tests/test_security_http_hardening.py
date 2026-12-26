from __future__ import annotations

import ipaddress
import socket
import xml.etree.ElementTree as ET
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from scout.identity import EmbeddingIdentityMatcher
from scout.intel_tools.errors import IntelToolError
from scout.intel_tools.handles import _probe_client, _probe_with_client, handle_presence
from scout.intel_tools.http import client_scope as intel_client_scope
from scout.intel_tools.onchain import _scamsniffer_url, onchain_scam_reports
from scout.intel_tools.website import _target_client, website_fingerprint
from scout.osint_tools import OsintToolError
from scout.osint_tools.http_apis import _client_scope as osint_client_scope
from scout.osint_tools.onchain import _rpc_url_from_env, onchain_lookup
from scout.osint_tools.passive_http import fetch_public_url
from scout.osint_tools.passive_http import (
    validate_public_connection as osint_validate_public_connection,
)
from scout.osint_tools.rss import rss_feed
from scout.osint_tools.security_posture import security_posture
from scout.providers.anthropic import AnthropicProvider
from scout.providers.base import ProviderError
from scout.providers.openai_compatible import OpenAICompatibleProvider
from scout.providers.profiles import ProviderProfile, fetch_provider_models
from scout.security.http_bounds import BoundedResponseClient, bounded_client_scope
from scout.security.pinned_http import PinnedHTTPTransport
from scout.security.safe_xml import SafeXMLError, parse_xml_bytes
from scout.security.url_safety import (
    assess_url,
    normalize_allowed_ports,
    provider_connection_validator,
    validate_url_port,
)
from scout.web_tools import WebFetcher, WebToolError, tavily_search, wikipedia_search
from scout.web_tools.passive import _client_scope as passive_client_scope
from scout.web_tools.search import _client_scope as search_client_scope

PUBLIC_IP = "93.184.216.34"
TARGET_ADDRESS = "0x" + "ab" * 20


def _public_resolver(hostname: str) -> list[str]:
    assert hostname
    return [PUBLIC_IP]


def _mock_client(
    handler: Callable[[httpx.Request], httpx.Response], *, follow_redirects: bool = False
) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=follow_redirects)


# --------------------------------------------------------------------- safe XML

_ENCODED_CASES: tuple[tuple[str, str, bytes], ...] = (
    ("UTF-8", "utf-8", b""),
    ("UTF-16", "utf-16-le", b"\xff\xfe"),
    ("UTF-16LE", "utf-16-le", b""),
    ("UTF-16BE", "utf-16-be", b""),
    ("UTF-16BE", "utf-16-be", b"\xfe\xff"),
    ("UTF-32", "utf-32-le", b"\xff\xfe\x00\x00"),
    ("UTF-32LE", "utf-32-le", b""),
    ("UTF-32BE", "utf-32-be", b""),
)


def _encode_xml(xml: str, *, declaration_name: str, codec: str, bom: bytes) -> bytes:
    body = xml.replace("__ENCODING__", declaration_name)
    return bom + body.encode(codec)


@pytest.mark.parametrize(("declaration_name", "codec", "bom"), _ENCODED_CASES)
@pytest.mark.parametrize(
    ("marker", "keyword"),
    [
        ('<!DOCTYPE root [<!ENTITY x "y">]>', "DOCTYPE"),
        ('<!ENTITY x "y">', "ENTITY"),
    ],
)
def test_safe_xml_rejects_encoded_dtd_and_entities(
    declaration_name: str,
    codec: str,
    bom: bytes,
    marker: str,
    keyword: str,
) -> None:
    payload = _encode_xml(
        f'<?xml version="1.0" encoding="__ENCODING__"?>{marker}<root/>',
        declaration_name=declaration_name,
        codec=codec,
        bom=bom,
    )
    with pytest.raises(SafeXMLError, match=keyword):
        parse_xml_bytes(payload)


@pytest.mark.parametrize(("declaration_name", "codec", "bom"), _ENCODED_CASES)
@pytest.mark.parametrize(
    ("marker", "keyword"),
    [
        ('<!DOCTYPE rss [<!ENTITY x "y">]>', "DOCTYPE"),
        ('<!ENTITY x "y">', "ENTITY"),
    ],
)
def test_rss_feed_rejects_encoded_dtd_and_entities(
    declaration_name: str,
    codec: str,
    bom: bytes,
    marker: str,
    keyword: str,
) -> None:
    payload = _encode_xml(
        f'<?xml version="1.0" encoding="__ENCODING__"?>{marker}'
        "<rss version='2.0'><channel><title>x</title></channel></rss>",
        declaration_name=declaration_name,
        codec=codec,
        bom=bom,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=payload, headers={"Content-Type": "application/xml"})

    client = _mock_client(handler)
    try:
        with pytest.raises(OsintToolError, match=keyword):
            rss_feed("https://feeds.example/rss.xml", client=client, resolver=_public_resolver)
    finally:
        client.close()


@pytest.mark.parametrize(
    ("declaration_name", "codec", "bom"),
    [
        ("UTF-16", "utf-16-le", b"\xff\xfe"),
        ("UTF-16LE", "utf-16-le", b""),
        ("UTF-16BE", "utf-16-be", b""),
    ],
)
def test_legitimate_utf16_xml_and_rss_parse_safely(
    declaration_name: str, codec: str, bom: bytes
) -> None:
    xml = (
        '<?xml version="1.0" encoding="__ENCODING__"?>'
        "<rss version='2.0'><channel><title>Feed</title>"
        "<item><title>One</title><link>https://feeds.example/1</link></item>"
        "</channel></rss>"
    )
    payload = _encode_xml(xml, declaration_name=declaration_name, codec=codec, bom=bom)
    root = parse_xml_bytes(payload)
    assert isinstance(root, ET.Element)
    assert root.findtext("./channel/title") == "Feed"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=payload, headers={"Content-Type": "application/rss+xml"})

    client = _mock_client(handler)
    try:
        result = rss_feed("https://feeds.example/rss.xml", client=client, resolver=_public_resolver)
    finally:
        client.close()
    assert result["title"] == "Feed"
    assert result["items"][0]["link"] == "https://feeds.example/1"


# ---------------------------------------------------------------- web fetch ports


def test_web_fetch_restricts_ports_with_configurable_allowlist() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html><body><p>ok</p></body></html>")

    client = _mock_client(handler)
    fetcher = WebFetcher(client=client, resolver=_public_resolver, min_interval=0)
    try:
        for url in (
            "https://public.example:8443/page",
            "http://public.example:8080/page",
            "https://public.example:22/",
        ):
            with pytest.raises(WebToolError, match="port"):
                fetcher.fetch(url)
    finally:
        client.close()

    custom_client = _mock_client(handler)
    custom = WebFetcher(
        client=custom_client,
        resolver=_public_resolver,
        min_interval=0,
        allowed_ports={8443},
    )
    try:
        result = custom.fetch("https://public.example:8443/page")
        assert result["status_code"] == 200
        with pytest.raises(WebToolError, match="port"):
            custom.fetch("https://public.example:443/page")
    finally:
        custom_client.close()

    with pytest.raises(ValueError, match="allowed_ports"):
        WebFetcher(client=_mock_client(handler), resolver=_public_resolver, allowed_ports={0})


# ----------------------------------------------------------------- handles client


def test_handles_probe_uses_pinned_transport_and_validates_fixed_hosts() -> None:
    with _probe_client(None, 1.0) as client:
        assert isinstance(client._transport, PinnedHTTPTransport)
        assert client.trust_env is False
        assert client.follow_redirects is False
        # Non-public literal targets are rejected by the pinned validator before connect.
        assert _probe_with_client(client, "http://127.0.0.1:80/", 0.5) == (None, "")

    result = handle_presence(
        "alice",
        checker=lambda _url: 200,
        platforms=[
            {"name": "Private", "url": "http://127.0.0.1/{username}"},
            {"name": "Public", "url": "https://public.example/{username}"},
        ],
    )
    assert result["found_platforms"] == ["Public"]
    with pytest.raises(IntelToolError):
        handle_presence(
            "alice",
            platforms=[{"name": "Private", "url": "http://169.254.169.254/{username}"}],
        )


# ------------------------------------------------------- search/provider redirects


def test_search_providers_reject_redirects_without_leaking_api_keys() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(302, headers={"Location": "http://127.0.0.1/steal-key"})

    client = _mock_client(handler, follow_redirects=True)
    try:
        with pytest.raises(ValueError, match="HTTP 302"):
            tavily_search("query", api_key="secret-key", client=client)
        with pytest.raises(ValueError, match="HTTP 302"):
            wikipedia_search("query", client=client)
    finally:
        client.close()
    assert len(seen) == 2
    assert seen[0].url.host == "api.tavily.com"
    assert seen[0].headers["authorization"] == "Bearer secret-key"
    assert seen[1].url.host == "en.wikipedia.org"


def test_provider_profile_rejects_private_internal_and_noncanonical_base_urls() -> None:
    for bad_url in (
        "http://10.0.0.1:11434/v1",
        "http://192.168.1.20:11434/v1",
        "http://169.254.169.254/latest",
        "http://[::ffff:10.0.0.1]/v1",
        "http://2130706433/v1",
        "http://ollama.local/v1",
        "http://metadata.internal/v1",
        "ftp://api.example.test/v1",
        "http://user:pass@api.example.test/v1",
    ):
        with pytest.raises(ValueError):
            ProviderProfile(
                id="bad",
                label="Bad",
                kind="openai",
                base_url=bad_url,
                model="m",
            )
    for good_url in (
        "http://localhost:11434/v1",
        "http://127.0.0.1:11434/v1",
        "http://[::1]:8000/v1",
        "https://api.example.test/v1",
    ):
        profile = ProviderProfile(
            id="good",
            label="Good",
            kind="openai",
            base_url=good_url,
            model="m",
        )
        assert profile.base_url == good_url


def test_fetch_provider_models_preserves_local_loopback_and_rejects_private() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, json={"data": [{"id": "llama3"}]})

    client = _mock_client(handler)
    try:
        local = fetch_provider_models(
            profile_id="ollama",
            provider_label="Ollama",
            kind="openai",
            base_url="http://localhost:11434/v1",
            api_key=None,
            client=client,
        )
        assert local["error"] is None
        assert local["models"] == [{"id": "llama3", "name": "llama3"}]
        assert seen == ["http://localhost:11434/v1/models"]

        rejected = fetch_provider_models(
            profile_id="private",
            provider_label="Private",
            kind="openai",
            base_url="http://192.168.1.5:11434/v1",
            api_key="secret",
            client=client,
        )
        assert "invalid provider base_url" in str(rejected["error"])
        assert len(seen) == 1
    finally:
        client.close()


def test_fetch_provider_models_blocks_redirects_and_bounds_response() -> None:
    redirects: list[httpx.Request] = []

    def redirect_handler(request: httpx.Request) -> httpx.Response:
        redirects.append(request)
        return httpx.Response(302, headers={"Location": "https://evil.example/models"})

    redirect_client = _mock_client(redirect_handler, follow_redirects=True)
    try:
        result = fetch_provider_models(
            profile_id="p",
            provider_label="P",
            kind="openai",
            base_url="https://api.example.test/v1",
            api_key="secret-key",
            client=redirect_client,
        )
    finally:
        redirect_client.close()
    assert result["models"] == []
    assert "redirect" in str(result["error"])
    assert len(redirects) == 1
    assert redirects[0].headers["authorization"] == "Bearer secret-key"

    def oversized_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            content=b'{"data":[{"id":"m"}],"padding":"' + b"x" * 2_000_100 + b'"}',
        )

    oversized_client = _mock_client(oversized_handler)
    try:
        oversized = fetch_provider_models(
            profile_id="big",
            provider_label="Big",
            kind="openai",
            base_url="https://api.example.test/v1",
            api_key="secret-key",
            client=oversized_client,
        )
    finally:
        oversized_client.close()
    assert oversized["models"] == []
    assert "exceeds" in str(oversized["error"])


# --------------------------------------------------------------- trust_env plumbing


def test_bounded_clients_disable_proxy_env_and_redirects() -> None:
    with bounded_client_scope(None, timeout=1.0, follow_redirects=False) as bounded:
        assert isinstance(bounded, BoundedResponseClient)
        raw = bounded._client
        assert raw.trust_env is False
        assert raw.follow_redirects is False

    with search_client_scope(None, 1.0) as search_http:
        assert isinstance(search_http, BoundedResponseClient)
        raw = search_http._client
        assert raw.trust_env is False
        assert raw.follow_redirects is False

    with passive_client_scope(None, 1.0) as passive_http:
        assert isinstance(passive_http, BoundedResponseClient)
        raw = passive_http._client
        assert raw.trust_env is False

    with osint_client_scope(None, 1.0) as osint_http:
        assert osint_http.trust_env is False

    with intel_client_scope(None, 1.0) as intel_http:
        assert intel_http.trust_env is False


# ------------------------------------------------------------------- URL safety


@pytest.mark.parametrize(
    "url",
    [
        "http://2130706433/",
        "http://0x7f000001/",
        "http://0177.0.0.1/",
        "http://017700000001/",
        "http://127.1/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:7f00:1]/",
    ],
)
def test_noncanonical_and_mapped_loopback_ip_literals_are_blocked(url: str) -> None:
    assessment = assess_url(url)
    assert assessment.risk_level == "blocked"
    assert assessment.suspicious is True
    assert "raw IP address host" in assessment.reasons
    assert "private or loopback IP address" in assessment.reasons


def test_noncanonical_public_ip_literal_is_flagged_suspicious() -> None:
    assessment = assess_url("http://0x08080808/")
    assert assessment.risk_level == "suspicious"
    assert assessment.suspicious is True
    assert "raw IP address host" in assessment.reasons
    assert "non-canonical IP literal" in assessment.reasons


# ---------------------------------------------------------- on-chain env URLs


def test_operator_configured_rpc_urls_validate_scheme_and_allow_localhost(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert _rpc_url_from_env("http://127.0.0.1:8545") == "http://127.0.0.1:8545"
    assert _rpc_url_from_env("https://rpc.example/key") == "https://rpc.example/key"
    monkeypatch.setenv("ETH_RPC_URL", "http://localhost:8545")
    assert _rpc_url_from_env(None) == "http://localhost:8545"

    for bad_url in (
        "ftp://rpc.example",
        "file:///etc/passwd",
        "https://user:pass@rpc.example",
        "http://rpc.example/with space",
        "not-a-url",
    ):
        with pytest.raises(OsintToolError):
            _rpc_url_from_env(bad_url)

    with pytest.raises(OsintToolError, match="http"):
        onchain_lookup(TARGET_ADDRESS, rpc_url="ftp://rpc.example")


def test_scamsniffer_configured_urls_validate_scheme_and_allow_localhost(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SCAMSNIFFER_BASE_URL", "http://127.0.0.1:9999")
    monkeypatch.delenv("SCAMSNIFFER_API_URL", raising=False)
    assert _scamsniffer_url(TARGET_ADDRESS) == (
        f"http://127.0.0.1:9999/v1/address/{TARGET_ADDRESS}"
    )

    monkeypatch.setenv("SCAMSNIFFER_BASE_URL", "ftp://sniffer.example")
    with pytest.raises(IntelToolError, match="http"):
        _scamsniffer_url(TARGET_ADDRESS)

    monkeypatch.setenv("SCAMSNIFFER_API_KEY", "scam-secret")
    monkeypatch.delenv("CHAINABUSE_API_KEY", raising=False)

    def no_network(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"unexpected network request: {request.url}")

    client = _mock_client(no_network)
    try:
        result = onchain_scam_reports(TARGET_ADDRESS, client=client)
    finally:
        client.close()
    assert result["screened_sources"] == []
    assert any(item["source"] == "scamsniffer" for item in result["source_errors"])
    assert "scam-secret" not in str(result)


# ------------------------------------------------------ outbound port policy


def test_shared_port_policy_defaults_and_configurable_allowlist() -> None:
    assert validate_url_port("http", None) == 80
    assert validate_url_port("https", None) == 443
    assert validate_url_port("http", 80) == 80
    with pytest.raises(ValueError, match="port"):
        validate_url_port("https", 8443)
    assert validate_url_port("https", 8443, allowed_ports={8443}) == 8443
    with pytest.raises(ValueError, match="port"):
        validate_url_port("https", 443, allowed_ports={8443})
    with pytest.raises(ValueError, match="allowed_ports"):
        normalize_allowed_ports({0})
    with pytest.raises(ValueError, match="allowed_ports"):
        normalize_allowed_ports([])


def test_website_fingerprint_rejects_nonstandard_ports_and_redirect_ports() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if request.url.path == "/redirect":
            return httpx.Response(
                302,
                headers={"Location": "https://www.example.com:8443/home"},
            )
        return httpx.Response(
            200,
            text="<html><title>ok</title></html>",
            headers={"content-type": "text/html"},
        )

    client = _mock_client(handler)
    try:
        with pytest.raises(IntelToolError, match="port"):
            website_fingerprint(
                "https://www.example.com:8443/",
                client=client,
                resolver=_public_resolver,
            )
        assert seen == []
        with pytest.raises(IntelToolError, match="port"):
            website_fingerprint(
                "https://www.example.com/redirect",
                client=client,
                resolver=_public_resolver,
            )
    finally:
        client.close()
    assert seen == ["https://www.example.com/redirect"]


def test_rss_security_posture_and_passive_http_reject_nonstandard_ports_and_redirects() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if request.url.path == "/redirect":
            return httpx.Response(
                302,
                headers={"Location": "https://www.example.com:8443/next"},
            )
        if request.url.host == "example.com" and request.url.path == "/":
            return httpx.Response(
                302,
                headers={"Location": "https://www.example.com:8443/"},
            )
        if request.url.host == "sec.example" and request.url.path == "/.well-known/security.txt":
            return httpx.Response(
                302,
                headers={"Location": "https://sec.example:8443/security.txt"},
            )
        return httpx.Response(200, text="<html></html>")

    client = _mock_client(handler)
    try:
        with pytest.raises(OsintToolError, match="port"):
            rss_feed(
                "https://feeds.example:8443/rss.xml",
                client=client,
                resolver=_public_resolver,
            )
        with pytest.raises(OsintToolError, match="port"):
            rss_feed(
                "https://feeds.example/redirect",
                client=client,
                resolver=_public_resolver,
            )
        with pytest.raises(OsintToolError, match="port"):
            security_posture(
                "https://example.com:8443",
                client=client,
                resolver=_public_resolver,
            )
        with pytest.raises(OsintToolError, match="port"):
            security_posture(
                "example.com",
                client=client,
                resolver=_public_resolver,
            )
        with pytest.raises(OsintToolError, match="port"):
            fetch_public_url(
                "https://public.example:8443/",
                client=client,
                resolver=_public_resolver,
            )
        with pytest.raises(OsintToolError, match="port"):
            fetch_public_url(
                "https://public.example/redirect",
                client=client,
                resolver=_public_resolver,
            )
        sec_result = security_posture(
            "sec.example",
            client=client,
            resolver=_public_resolver,
        )
    finally:
        client.close()
    assert "port" in str(sec_result["security_txt"].get("error"))
    assert not any(":8443" in url for url in seen)


def test_handle_presence_rejects_nonstandard_platform_ports() -> None:
    with pytest.raises(IntelToolError, match="no valid platform"):
        handle_presence(
            "alice",
            checker=lambda _url: 200,
            platforms=[{"name": "Bad Port", "url": "https://public.example:8443/{username}"}],
        )
    result = handle_presence(
        "alice",
        checker=lambda _url: 200,
        platforms=[{"name": "Public", "url": "https://public.example/{username}"}],
    )
    assert result["found_platforms"] == ["Public"]


def test_pinned_public_validators_reject_disallowed_ports_at_connect_time() -> None:
    with _target_client(None, _public_resolver, 1.0) as website_http:
        transport: Any = website_http._transport
        backend = transport._pool._network_backend
        with pytest.raises(IntelToolError, match="port"):
            backend._validate("www.example.com", 8443)
        assert backend._validate("www.example.com", 443) == [ipaddress.ip_address(PUBLIC_IP)]

    with _probe_client(None, 1.0) as handle_http:
        handle_transport: Any = handle_http._transport
        handle_backend = handle_transport._pool._network_backend
        with pytest.raises(IntelToolError, match="port"):
            handle_backend._validate("www.example.com", 8443)

    with pytest.raises(OsintToolError, match="port"):
        osint_validate_public_connection(
            "www.example.com",
            8443,
            resolver=_public_resolver,
        )
    assert osint_validate_public_connection(
        "www.example.com",
        443,
        resolver=_public_resolver,
    ) == [ipaddress.ip_address(PUBLIC_IP)]


# ------------------------------------------------- provider/embedding DNS policy


def test_provider_and_embedding_env_base_urls_are_validated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SCOUT_LLM_MODEL", "env-model")
    monkeypatch.setenv("SCOUT_LLM_BASE_URL", "http://10.0.0.1:11434/v1")
    with pytest.raises(ValueError):
        OpenAICompatibleProvider.from_env()
    monkeypatch.setenv("SCOUT_LLM_BASE_URL", "http://127.0.0.1:11434/v1")
    openai = OpenAICompatibleProvider.from_env()
    assert openai is not None
    assert openai.base_url == "http://127.0.0.1:11434/v1"

    monkeypatch.setenv("SCOUT_LLM_PROVIDER", "anthropic")
    monkeypatch.setenv("SCOUT_LLM_API_KEY", "k")
    monkeypatch.setenv("SCOUT_ANTHROPIC_BASE_URL", "http://169.254.169.254/v1")
    with pytest.raises(ValueError):
        AnthropicProvider.from_env()
    monkeypatch.setenv("SCOUT_ANTHROPIC_BASE_URL", "http://[::1]:8000")
    anthropic = AnthropicProvider.from_env()
    assert anthropic is not None
    assert anthropic.base_url == "http://[::1]:8000"

    monkeypatch.setenv("SCOUT_EMBEDDING_MODEL", "embed-model")
    monkeypatch.setenv("SCOUT_EMBEDDING_BASE_URL", "http://192.168.1.5:8000/v1")
    with pytest.raises(ValueError):
        EmbeddingIdentityMatcher.from_env()
    monkeypatch.setenv("SCOUT_EMBEDDING_BASE_URL", "http://localhost:11434/v1")
    embedding = EmbeddingIdentityMatcher.from_env()
    assert embedding is not None
    assert embedding.base_url == "http://localhost:11434/v1"


@pytest.mark.parametrize(
    "answer",
    ["127.0.0.1", "10.0.0.5", "169.254.169.254", "::1"],
)
def test_provider_connection_validator_rejects_private_resolved_addresses(answer: str) -> None:
    validate = provider_connection_validator(resolver=lambda _host: [answer])
    with pytest.raises(ValueError, match=r"non-public|loopback|refusing"):
        validate("rebind.example", 443)


def test_provider_connection_validator_allows_public_and_explicit_loopback() -> None:
    validate = provider_connection_validator(resolver=lambda _host: [PUBLIC_IP])
    assert validate("api.example.test", 443) == [ipaddress.ip_address(PUBLIC_IP)]
    assert validate("127.0.0.1", 11434) == [ipaddress.ip_address("127.0.0.1")]
    assert validate("::1", 8000) == [ipaddress.ip_address("::1")]
    local_addresses = validate("localhost", 11434)
    assert local_addresses
    assert all(address.is_loopback for address in local_addresses)
    with pytest.raises(ValueError, match="port"):
        validate("api.example.test", 0)


def test_owned_provider_and_embedding_clients_reject_private_dns_at_connect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SCOUT_LLM_MAX_RETRIES", "0")
    monkeypatch.setenv("SCOUT_LLM_RETRY_BACKOFF", "0")

    def fail_connect(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("socket connection must not be attempted")

    monkeypatch.setattr(socket, "create_connection", fail_connect)

    openai = OpenAICompatibleProvider(
        base_url="https://rebind.example/v1",
        model="m",
        resolver=lambda _host: ["127.0.0.1"],
    )
    with pytest.raises(ProviderError, match=r"blocked|failed|non-public"):
        openai.complete([{"role": "user", "content": "{}"}])

    anthropic = AnthropicProvider(
        model="m",
        api_key="k",
        base_url="https://rebind.example",
        resolver=lambda _host: ["169.254.169.254"],
    )
    with pytest.raises(ProviderError, match=r"blocked|failed|non-public"):
        anthropic.complete([{"role": "user", "content": "hi"}])

    embedding = EmbeddingIdentityMatcher(
        base_url="https://rebind.example/v1",
        model="m",
        resolver=lambda _host: ["10.0.0.5"],
    )
    with pytest.raises(ValueError, match=r"blocked|failed|non-public"):
        embedding._embed(["hello"])

    models = fetch_provider_models(
        profile_id="rebind",
        provider_label="Rebind",
        kind="openai",
        base_url="https://rebind.example/v1",
        api_key=None,
        resolver=lambda _host: ["127.0.0.1"],
    )
    assert models["models"] == []
    assert "blocked" in str(models["error"]) or "non-public" in str(models["error"])
