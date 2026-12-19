from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from scout.dns_tools import (
    allowlist_status,
    check_bank_domain,
    load_bank_allowlist,
    normalize_domain_candidate,
)


def _write_json(path: Path, payload: Any) -> Path:
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _allowlist_file(tmp_path: Path) -> Path:
    return _write_json(
        tmp_path / "bank_allowlist.json",
        {
            "banks": [
                {"name": "Acme Bank", "domains": ["acme-bank.com", "acme-bank.co.uk"]},
                {"name": "Other Bank", "domains": ["other-bank.com"]},
            ]
        },
    )


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("user@Bank.COM", "bank.com"),
        ("@bank.com.", "bank.com"),
        ("https://mail.bank.com/path?q=1", "mail.bank.com"),
        ("HTTP://Mail.Bank.COM.:8080/login", "mail.bank.com"),
        ("mailto:alerts@bank.com?subject=hi", "bank.com"),
        ("bank.com", "bank.com"),
        ("münchen.de", "xn--mnchen-3ya.de"),
    ],
)
def test_normalize_domain_candidate_accepts_domains_emails_and_urls(
    value: str,
    expected: str,
) -> None:
    assert normalize_domain_candidate(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "   ",
        "not a domain",
        "https://",
        "ftp://bank.com",
        "_dmarc.bank.com",
        "bank",
        "user@",
    ],
)
def test_normalize_domain_candidate_rejects_invalid_values(value: str) -> None:
    with pytest.raises(ValueError):
        normalize_domain_candidate(value)


def test_load_bank_allowlist_formats(tmp_path: Path) -> None:
    mapping_path = _write_json(
        tmp_path / "mapping.json",
        {
            "Acme Bank": ["Example.COM", "https://mail.example.com/", "example.com"],
            "Other Bank": ["other.example"],
        },
    )
    loaded_mapping = load_bank_allowlist(mapping_path)
    assert loaded_mapping == {
        "acme bank": ["example.com", "mail.example.com"],
        "other bank": ["other.example"],
    }

    list_path = _write_json(
        tmp_path / "list.json",
        {
            "banks": [
                {
                    "name": "Acme Bank",
                    "domains": ["acme.example", "user@acme.example", "bad domain"],
                },
                {"name": "Empty Bank", "domains": []},
                {"name": "Other Bank", "domains": ["other.example"]},
            ]
        },
    )
    loaded_list = load_bank_allowlist(list_path)
    assert loaded_list == {
        "acme bank": ["acme.example"],
        "other bank": ["other.example"],
    }


def test_load_bank_allowlist_missing_and_invalid_files(tmp_path: Path) -> None:
    assert load_bank_allowlist(tmp_path / "missing.json") == {}

    invalid_json = tmp_path / "invalid.json"
    invalid_json.write_text("{not json", encoding="utf-8")
    assert load_bank_allowlist(invalid_json) == {}

    wrong_shape = _write_json(tmp_path / "wrong.json", ["bank.com"])
    assert load_bank_allowlist(wrong_shape) == {}


def test_load_bank_allowlist_env_path_and_default_data_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env_path = _write_json(
        tmp_path / "env.json",
        {"Acme Bank": ["env-bank.example"]},
    )
    monkeypatch.setenv("SCOUT_BANK_ALLOWLIST_PATH", str(env_path))
    assert load_bank_allowlist() == {"acme bank": ["env-bank.example"]}

    monkeypatch.delenv("SCOUT_BANK_ALLOWLIST_PATH", raising=False)
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    default_path = _write_json(
        data_dir / "bank_allowlist.json",
        {"Default Bank": ["default-bank.example"]},
    )
    monkeypatch.setenv("SCOUT_DATA_DIR", str(data_dir))
    assert load_bank_allowlist() == {"default bank": ["default-bank.example"]}

    status = allowlist_status()
    assert status["path"] == str(default_path)
    assert status["configured"] is True
    assert status["banks"] == ["default bank"]
    assert status["bank_count"] == 1
    assert status["domain_count"] == 1

    explicit_path = _write_json(
        tmp_path / "explicit.json",
        {"Explicit Bank": ["explicit-bank.example"]},
    )
    assert load_bank_allowlist(explicit_path) == {"explicit bank": ["explicit-bank.example"]}


def test_check_bank_domain_exact_subdomain_and_lookalikes(tmp_path: Path) -> None:
    path = _allowlist_file(tmp_path)

    exact = check_bank_domain("acme-bank.com", bank="Acme Bank", allowlist_path=path)
    assert exact["domain"] == "acme-bank.com"
    assert exact["bank_requested"] == "Acme Bank"
    assert exact["bank"] == "acme bank"
    assert exact["allowed"] is True
    assert exact["match_type"] == "exact"
    assert exact["matched_official_domain"] == "acme-bank.com"
    assert exact["matched_banks"] == ["acme bank"]
    assert exact["checked_banks"] == ["acme bank"]
    assert exact["allowlist_configured"] is True
    assert exact["unknown_bank"] is False
    assert "matches" in exact["note"]

    subdomain = check_bank_domain(
        "mail.acme-bank.com",
        bank="ACME BANK",
        allowlist_path=path,
    )
    assert subdomain["allowed"] is True
    assert subdomain["match_type"] == "subdomain"
    assert subdomain["matched_official_domain"] == "acme-bank.com"
    assert subdomain["bank"] == "acme bank"

    for lookalike in [
        "acme-bank.com.evil.com",
        "evilacme-bank.com",
        "acme-bank.com.evil",
        "not-acme-bank.com",
    ]:
        result = check_bank_domain(lookalike, bank="Acme Bank", allowlist_path=path)
        assert result["allowed"] is False
        assert result["match_type"] == "none"
        assert result["bank"] is None
        assert result["matched_official_domain"] is None
        assert result["unknown_bank"] is False


def test_check_bank_domain_email_and_url_inputs(tmp_path: Path) -> None:
    path = _allowlist_file(tmp_path)

    email_result = check_bank_domain(
        "user@ACME-BANK.COM",
        bank="acme bank",
        allowlist_path=path,
    )
    assert email_result["domain"] == "acme-bank.com"
    assert email_result["allowed"] is True
    assert email_result["match_type"] == "exact"
    assert email_result["bank"] == "acme bank"

    url_result = check_bank_domain(
        "https://Mail.Acme-Bank.com/login",
        bank="Acme  Bank",
        allowlist_path=path,
    )
    assert url_result["domain"] == "mail.acme-bank.com"
    assert url_result["allowed"] is True
    assert url_result["match_type"] == "subdomain"


def test_check_bank_domain_unknown_bank_and_missing_allowlist(tmp_path: Path) -> None:
    path = _allowlist_file(tmp_path)

    unknown = check_bank_domain(
        "acme-bank.com",
        bank="Unknown Bank",
        allowlist_path=path,
    )
    assert unknown["allowed"] is False
    assert unknown["unknown_bank"] is True
    assert unknown["bank"] is None
    assert unknown["bank_requested"] == "Unknown Bank"
    assert unknown["checked_banks"] == ["unknown bank"]
    assert unknown["allowlist_configured"] is True
    assert "unknown bank" in unknown["note"].lower()

    missing = check_bank_domain(
        "acme-bank.com",
        allowlist_path=tmp_path / "missing.json",
    )
    assert missing["allowed"] is False
    assert missing["allowlist_configured"] is False
    assert missing["unknown_bank"] is False
    assert missing["match_type"] == "none"
    assert missing["bank"] is None
    assert missing["note"] == "no bank allowlist configured"


def test_check_bank_domain_without_bank_filter_and_multiple_matches(tmp_path: Path) -> None:
    path = _allowlist_file(tmp_path)

    result = check_bank_domain("blog.acme-bank.com", allowlist_path=path)
    assert result["allowed"] is True
    assert result["bank"] == "acme bank"
    assert result["bank_requested"] is None
    assert result["checked_banks"] == ["acme bank", "other bank"]
    assert result["matched_banks"] == ["acme bank"]

    other = check_bank_domain("other-bank.com", allowlist_path=path)
    assert other["allowed"] is True
    assert other["bank"] == "other bank"
    assert other["match_type"] == "exact"

    multi_path = _write_json(
        tmp_path / "multi.json",
        {
            "First Bank": ["shared.example"],
            "Second Bank": ["shared.example"],
        },
    )
    multi = check_bank_domain("sub.shared.example", allowlist_path=multi_path)
    assert multi["allowed"] is True
    assert multi["bank"] == "first bank"
    assert multi["matched_banks"] == ["first bank", "second bank"]
    assert multi["checked_banks"] == ["first bank", "second bank"]


def test_check_bank_domain_env_path_and_invalid_domain(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = _allowlist_file(tmp_path)
    monkeypatch.setenv("SCOUT_BANK_ALLOWLIST_PATH", str(path))

    env_result = check_bank_domain("mail.acme-bank.com", bank="Acme Bank")
    assert env_result["allowed"] is True
    assert env_result["match_type"] == "subdomain"

    invalid = check_bank_domain("not a domain", bank="Acme Bank")
    assert invalid["allowed"] is False
    assert invalid["match_type"] == "none"
    assert invalid["note"].startswith("invalid domain")
    assert invalid["allowlist_configured"] is True
