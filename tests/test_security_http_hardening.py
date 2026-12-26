from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Callable

import httpx
import pytest

from scout.intel_tools.errors import IntelToolError
from scout.intel_tools.handles import _probe_client, _probe_with_client, handle_presence
from scout.intel_tools.http import client_scope as intel_client_scope
from scout.intel_tools.onchain import _scamsniffer_url, onchain_scam_reports
from scout.osint_tools import OsintToolError
from scout.osint_tools.http_apis import _client_scope as osint_client_scope
from scout.osint_tools.onchain import _rpc_url_from_env, onchain_lookup
from scout.osint_tools.rss import rss_feed
from scout.providers.profiles import ProviderProfile, fetch_provider_models
from scout.security.http_bounds import BoundedResponseClient, bounded_client_scope
from scout.security.pinned_http import PinnedHTTPTransport
from scout.security.safe_xml import SafeXMLError, parse_xml_bytes
from scout.security.url_safety import assess_url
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
