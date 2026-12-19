from __future__ import annotations

import pytest

from scout.domain.tools import NoiseLevel, ToolClass, ToolManifest
from scout.security.url_safety import (
    assess_tool_call_risk,
    assess_url,
    extract_urls_from_arguments,
)


def _manifest(name: str = "fetch_public_page") -> ToolManifest:
    return ToolManifest(
        id=f"web.{name}",
        server_id="web",
        name=name,
        description="Fetch a public web page",
        input_schema={"type": "object"},
        output_schema={"type": "object"},
        tool_class=ToolClass.PASSIVE,
        noise_level=NoiseLevel.NONE,
    )


def test_safe_trusted_url() -> None:
    assessment = assess_url("https://en.wikipedia.org/wiki/Test_(page)")
    assert assessment.risk_level == "safe"
    assert assessment.trusted is True
    assert assessment.suspicious is False
    assert assessment.reasons == []
    assert assessment.host == "en.wikipedia.org"
    assert assessment.scheme == "https"


@pytest.mark.parametrize(
    ("url", "expected_reason"),
    [
        ("https://bit.ly/abc", "URL shortener domain"),
        ("http://203.0.113.5/login", "raw IP address host"),
        ("https://xn--bcher-kva.example", "punycode/IDN host"),
        ("https://user@bank.example/", "userinfo in URL"),
        ("https://bank.example:8443/", "non-standard port: 8443"),
        ("https://bank.zip/", "suspicious TLD: .zip"),
        ("https://example.test/invoice.pdf.exe", "dangerous file extension: .exe"),
        ("https://example.test/archive.zip", "dangerous file extension: .zip"),
        ("https://example.test/" + ("a" * 230), "very long URL"),
    ],
)
def test_suspicious_url_reasons(url: str, expected_reason: str) -> None:
    assessment = assess_url(url)
    assert assessment.risk_level == "suspicious"
    assert assessment.suspicious is True
    assert expected_reason in assessment.reasons


def test_dangerous_extension_in_query_is_suspicious() -> None:
    assessment = assess_url("https://example.test/download?file=invoice.pdf.exe")
    assert assessment.risk_level == "suspicious"
    assert "dangerous file extension: .exe" in assessment.reasons


def test_internal_host_and_unsupported_scheme_are_blocked() -> None:
    localhost = assess_url("http://localhost/")
    assert localhost.risk_level == "blocked"
    assert localhost.suspicious is True
    assert "internal hostname" in localhost.reasons

    local_suffix = assess_url("http://printer.local/status")
    assert local_suffix.risk_level == "blocked"
    assert "internal hostname" in local_suffix.reasons

    ftp = assess_url("ftp://example.test/file.txt")
    assert ftp.risk_level == "blocked"
    assert ftp.suspicious is True
    assert "unsupported scheme" in ftp.reasons

    missing_host = assess_url("https:///path")
    assert missing_host.risk_level == "blocked"
    assert "missing host" in missing_host.reasons


def test_env_trusted_domains_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SCOUT_TRUSTED_URL_DOMAINS", "example.org")

    safe = assess_url("https://sub.example.org/x")
    assert safe.trusted is True
    assert safe.risk_level == "safe"
    assert safe.suspicious is False

    suspicious = assess_url("https://sub.example.org/x.exe")
    assert suspicious.trusted is True
    assert suspicious.risk_level == "suspicious"
    assert suspicious.suspicious is True
    assert "dangerous file extension: .exe" in suspicious.reasons


def test_extract_urls_from_nested_arguments_dedupes_and_trims() -> None:
    arguments = {
        "url": "https://example.test/a.",
        "notes": [
            "see https://bit.ly/abc, and https://example.test/a.",
            "https://bit.ly/abc",
        ],
        "nested": {"target_url": "https://example.org/path!"},
    }
    assert extract_urls_from_arguments(arguments) == [
        "https://example.test/a",
        "https://bit.ly/abc",
        "https://example.org/path",
    ]


def test_assess_tool_call_risk_flags_suspicious_and_allows_safe() -> None:
    manifest = _manifest()
    suspicious = assess_tool_call_risk(manifest, {"url": "https://bit.ly/suspicious"})
    assert suspicious
    assert any("https://bit.ly/suspicious" in reason for reason in suspicious)
    assert any("URL shortener domain" in reason for reason in suspicious)

    safe = assess_tool_call_risk(
        manifest,
        {"url": "https://en.wikipedia.org/wiki/Test_(page)"},
    )
    assert safe == []


def test_assess_tool_call_risk_flags_scheme_less_fetch_url() -> None:
    reasons = assess_tool_call_risk(_manifest("fetch_public_page"), {"url": "bit.ly/abc"})
    assert reasons == ["bit.ly/abc: scheme-less URL"]
