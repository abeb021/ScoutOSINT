"""Opt-in real network smoke tests for OSINT connectors and optional CLIs.

Skipped by default. Enable explicitly with ``SCOUT_RUN_REAL_OSINT_SMOKE=1`` and
provide the relevant API keys/CLIs in the environment. These tests never run in
normal CI and are not hermetic; each test skips when its credential/binary is
missing.
"""

from __future__ import annotations

import os
import shutil

import pytest

from scout.osint_tools import (
    abuseipdb_lookup,
    breach_lookup,
    censys_lookup,
    gdelt_search,
    github_lookup,
    holehe_check,
    ip2location_lookup,
    ipinfo_lookup,
    phoneinfoga_search,
    sherlock_search,
    shodan_host_lookup,
    sublist3r_search,
    urlscan_lookup,
    virustotal_lookup,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("SCOUT_RUN_REAL_OSINT_SMOKE") != "1",
    reason="set SCOUT_RUN_REAL_OSINT_SMOKE=1 to run real OSINT network smoke tests",
)


def _require_env(name: str) -> None:
    if not os.environ.get(name, "").strip():
        pytest.skip(f"{name} is not set")


def _require_cli(env_var: str, candidates: tuple[str, ...]) -> None:
    configured = os.environ.get(env_var, "").strip()
    if configured:
        if shutil.which(configured) is None:
            pytest.skip(f"{env_var} is set to {configured!r} but no executable was found")
        return
    if not any(shutil.which(candidate) for candidate in candidates):
        pytest.skip(f"optional CLI not available: {' / '.join(candidates)}")


def test_real_shodan_host_lookup() -> None:
    _require_env("SHODAN_API_KEY")
    result = shodan_host_lookup("8.8.8.8")
    assert result["source"] == "shodan"
    assert result["ip"] == "8.8.8.8"
    assert isinstance(result["found"], bool)


def test_real_virustotal_lookup() -> None:
    _require_env("VIRUSTOTAL_API_KEY")
    result = virustotal_lookup("example.com", kind="domain")
    assert result["source"] == "virustotal"
    assert result["kind"] == "domain"
    assert isinstance(result["found"], bool)


def test_real_ip2location_lookup() -> None:
    _require_env("IP2LOCATION_API_KEY")
    result = ip2location_lookup("8.8.8.8")
    assert result["source"] == "ip2location.io"
    assert result["ip"] == "8.8.8.8"
    assert result["found"] is True


def test_real_hibp_breach_lookup() -> None:
    _require_env("HIBP_API_KEY")
    result = breach_lookup("test@example.com")
    assert result["source"] == "haveibeenpwned"
    assert result["email"] == "test@example.com"
    assert isinstance(result["found"], bool)


def test_real_abuseipdb_lookup() -> None:
    _require_env("ABUSEIPDB_API_KEY")
    result = abuseipdb_lookup("8.8.8.8")
    assert result["source"] == "abuseipdb"
    assert result["ip"] == "8.8.8.8"
    assert result["found"] is True


def test_real_censys_lookup() -> None:
    has_token = bool(os.environ.get("CENSYS_API_TOKEN", "").strip())
    has_legacy = bool(
        os.environ.get("CENSYS_API_ID", "").strip() and os.environ.get("CENSYS_SECRET", "").strip()
    )
    if not has_token and not has_legacy:
        pytest.skip("CENSYS_API_TOKEN or legacy CENSYS_API_ID/CENSYS_SECRET is not set")
    result = censys_lookup("8.8.8.8")
    assert result["source"] == "censys"
    assert result["ip"] == "8.8.8.8"
    assert result["api_version"] == ("v3" if has_token else "v2")


def test_real_ipinfo_lookup() -> None:
    result = ipinfo_lookup("8.8.8.8")
    assert result["source"] == "ipinfo.io"
    assert result["ip"] == "8.8.8.8"
    assert result["found"] is True


def test_real_github_lookup() -> None:
    result = github_lookup("octocat")
    assert result["source"] == "github"
    assert result["found"] is True
    assert result["query"] == "octocat"


def test_real_urlscan_lookup() -> None:
    result = urlscan_lookup("example.com", max_results=3)
    assert result["source"] == "urlscan"
    assert result["mode"] == "search"
    assert result["query"] == "page.domain:example.com"


def test_real_gdelt_search() -> None:
    result = gdelt_search("climate", max_results=3, timespan="1week")
    assert result["source"] == "gdelt"
    assert result["query"] == "climate"
    assert isinstance(result["articles"], list)


def test_real_holehe_cli() -> None:
    _require_cli("SCOUT_HOLEHE_BIN", ("holehe",))
    result = holehe_check("scout-smoke-test@example.com")
    assert result["source"] == "holehe"
    assert result["email"] == "scout-smoke-test@example.com"


def test_real_sherlock_cli() -> None:
    _require_cli("SCOUT_SHERLOCK_BIN", ("sherlock", "sherlock-project"))
    result = sherlock_search("scout_smoke_test_user")
    assert result["source"] == "sherlock"
    assert result["username"] == "scout_smoke_test_user"


def test_real_sublist3r_cli() -> None:
    _require_cli("SCOUT_SUBLIST3R_BIN", ("sublist3r",))
    result = sublist3r_search("example.com")
    assert result["source"] == "sublist3r"
    assert result["domain"] == "example.com"


def test_real_phoneinfoga_cli() -> None:
    _require_cli("SCOUT_PHONEINFOGA_BIN", ("phoneinfoga",))
    result = phoneinfoga_search("+14155552671")
    assert result["source"] == "phoneinfoga"
    assert result["phone"] == "+14155552671"
