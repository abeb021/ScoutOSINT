# ruff: noqa: RUF001
from __future__ import annotations

import json
from collections.abc import Sequence
from typing import cast

import pytest
from pydantic import ValidationError

from scout.runtime.claim_verifier import (
    ClaimVerification,
    ClaimVerifier,
    normalize_term,
    verify_claim,
)


def test_supported_claim_against_json_evidence() -> None:
    evidence = json.dumps(
        {
            "username": "@demo",
            "display_name": "Demo Person",
            "platform": "GitHub",
            "bio": "Synthetic profile matches @demo",
        }
    )
    claim = "Username @demo matches synthetic profile Demo Person on GitHub."

    result = verify_claim(claim, [evidence])

    assert result.supported is True
    assert result.score >= 0.55
    assert result.threshold == 0.55
    assert result.missing_terms == []
    assert result.missing_numbers == []
    assert result.missing_identifiers == []
    assert "demo" in result.matched_terms
    assert "grounded" in result.reason
    assert result.method == "lexical-grounding-v1"


def test_fabricated_handle_is_missing_identifier() -> None:
    claim = "Account @ghost_account is linked to Demo Person."
    evidence = "Synthetic profile for Demo Person on GitHub with username @demo."

    result = verify_claim(claim, [evidence])

    assert result.supported is False
    assert "@ghost_account" in result.missing_identifiers
    assert "identifiers not found in evidence" in result.reason


def test_fabricated_number_and_percentage_override_high_term_overlap() -> None:
    claim = "The company was founded in 1999 with 87% ownership."
    evidence = "The company was founded in 2020 with 12% ownership."

    result = verify_claim(claim, [evidence])

    assert result.supported is False
    assert result.score >= 0.55
    assert "1999" in result.missing_numbers
    assert "87%" in result.missing_numbers
    assert "numbers not found in evidence" in result.reason


def test_fabricated_email_url_and_domain_are_missing_identifiers() -> None:
    claim = "Contact analyst@example.org via https://portal.example.net/login or fake.example.io."
    evidence = "Contact @demo through the profile hosted at github.com."

    result = verify_claim(claim, [evidence])

    assert result.supported is False
    assert "analyst@example.org" in result.missing_identifiers
    assert "https://portal.example.net/login" in result.missing_identifiers
    assert "fake.example.io" in result.missing_identifiers
    assert any("identifiers not found in evidence" in part for part in result.reason.split("; "))


def test_low_overlap_general_claim_is_unsupported() -> None:
    claim = "The target operates a secret quantum network in Antarctica."
    evidence = "Demo profile for a synthetic person on GitHub."

    result = verify_claim(claim, [evidence])

    assert result.supported is False
    assert result.score < 0.55
    assert result.missing_terms
    assert "insufficient term overlap" in result.reason


def test_plural_stemming_and_hyphen_underscore_normalization() -> None:
    claim = "API access token and usernames match profiles."
    evidence = "api_access_token records: username profile match."

    result = verify_claim(claim, [evidence])

    assert result.supported is True
    assert result.score == 1.0
    assert result.missing_terms == []
    assert normalize_term("Profiles") == "profile"
    assert normalize_term("matches") == "match"
    assert normalize_term("usernames") == "username"


def test_empty_claim_and_empty_evidence_are_unsupported() -> None:
    empty_claim = verify_claim("   ", ["Some evidence text"])

    assert empty_claim.supported is False
    assert empty_claim.score == 0.0
    assert "no verifiable content" in empty_claim.reason

    empty_evidence = verify_claim("Demo Person works at GitHub", [])

    assert empty_evidence.supported is False
    assert empty_evidence.score == 0.0
    assert empty_evidence.missing_terms
    assert "insufficient term overlap" in empty_evidence.reason


def test_claim_with_only_stopwords_has_no_verifiable_content() -> None:
    result = verify_claim("the and of", ["the and of are present"])

    assert result.supported is False
    assert result.score == 0.0
    assert result.reason == "claim has no verifiable content"


def test_unicode_cyrillic_claim_supported() -> None:
    claim = "Пользователь @demo связан с профилем Демо Персона на GitHub."
    evidence = "Пользователь @demo связан с профилем Демо Персона на GitHub."

    result = verify_claim(claim, [evidence])

    assert result.supported is True
    assert result.score == 1.0
    assert result.missing_identifiers == []
    assert result.missing_terms == []


def test_unicode_cyrillic_missing_term_reported() -> None:
    claim = "Пользователь связан с вымышленным профилем."
    evidence = "Пользователь связан с профилем."

    result = verify_claim(claim, [evidence], threshold=0.9)

    assert result.supported is False
    assert result.score == pytest.approx(0.75)
    assert "вымышленным" in result.missing_terms
    assert "insufficient term overlap" in result.reason


def test_numbers_currency_percent_leading_zeros_and_dates_normalized() -> None:
    claim = "Budget $1,000; rate 07%; date 2024-1-5."
    evidence = "budget: 1000; rate: 7 percent; date: 2024-01-05."

    result = verify_claim(claim, [evidence])

    assert result.supported is True
    assert result.missing_numbers == []


def test_dates_and_protected_identifiers_are_checked() -> None:
    claim = "The sample SYN-0001 matches CVE-2024-1234 for 10.0.0.1 and evi_123 on 2024-01-05."
    evidence = "The sample matches records: syn_0001 cve-2024-1234 10.0.0.1 evi-123 on 2024-01-05."

    supported = verify_claim(claim, [evidence])
    assert supported.supported is True
    assert supported.missing_identifiers == []
    assert supported.missing_numbers == []

    fabricated = verify_claim(
        "The sample matches SYN-0001 and CVE-2024-9999 on 2024-01-05.",
        [evidence],
    )
    assert fabricated.supported is False
    assert "CVE-2024-9999" in fabricated.missing_identifiers


def test_domain_claim_matches_url_in_evidence() -> None:
    claim = "The portal is github.com."
    evidence = "See https://github.com/demo"

    result = verify_claim(claim, [evidence])

    assert result.supported is True
    assert result.missing_identifiers == []


def test_claim_verifier_threshold_override() -> None:
    claim = "alpha beta gamma"
    evidence = "alpha beta delta"

    default_result = verify_claim(claim, [evidence])
    assert default_result.supported is True
    assert default_result.score == pytest.approx(2 / 3)
    assert default_result.missing_terms == ["gamma"]

    strict = ClaimVerifier(threshold=0.9)
    strict_result = strict.verify(claim, [evidence])
    assert strict_result.supported is False
    assert strict_result.threshold == 0.9
    assert "insufficient term overlap" in strict_result.reason
    assert "0.67 < 0.90" in strict_result.reason


def test_threshold_must_be_in_unit_interval() -> None:
    with pytest.raises(ValueError, match="threshold"):
        ClaimVerifier(threshold=1.5)
    with pytest.raises(ValueError, match="threshold"):
        verify_claim("alpha", ["alpha"], threshold=-0.1)


def test_claim_verification_model_validates_constraints() -> None:
    with pytest.raises(ValidationError):
        ClaimVerification(
            supported=False,
            score=1.5,
            threshold=0.55,
            missing_terms=[],
            missing_numbers=[],
            missing_identifiers=[],
            matched_terms=[],
            reason="bad score",
        )
    with pytest.raises(ValidationError):
        ClaimVerification(
            supported=False,
            score=0.0,
            threshold=0.55,
            missing_terms=[""],
            missing_numbers=[],
            missing_identifiers=[],
            matched_terms=[],
            reason="empty term",
        )
    with pytest.raises(ValidationError):
        ClaimVerification(
            supported=False,
            score=0.0,
            threshold=0.55,
            missing_terms=[],
            missing_numbers=[],
            missing_identifiers=[],
            matched_terms=[],
            reason="",
        )


def test_bytes_evidence_are_coerced() -> None:
    evidence = cast(Sequence[str], [b"Demo Person profile on GitHub"])
    result = verify_claim("Demo Person profile on GitHub", evidence)

    assert result.supported is True
    assert result.score == 1.0


def test_iso_timestamp_date_matches_claimed_date() -> None:
    result = verify_claim(
        "Registration date 2012-06-10",
        ['{"registration":"2012-06-10T18:28:28Z"}'],
    )
    assert result.missing_numbers == []


def test_claim_with_only_protected_number_scored_as_grounded() -> None:
    result = verify_claim("1", ["the value is 1"])

    assert result.supported is True
    assert result.score == 1.0
    assert result.missing_numbers == []
    assert "grounded" in result.reason

    missing = verify_claim("1", ["the value is 2"])
    assert missing.supported is False
    assert missing.score == 0.0
    assert missing.missing_numbers == ["1"]


def test_json_escaped_unicode_evidence_and_dmy_dates_are_grounded() -> None:
    evidence = json.dumps(
        {
            "title": "Герман Янгалин",
            "snippet": "Родился в Уфе, изобретатель; публикация 2022-05-31",
        },
        ensure_ascii=True,
    )
    assert "\\u0413" in evidence

    result = verify_claim(
        "Герман Янгалин родился в Уфе как изобретатель 31.05.2022",
        [evidence],
    )

    assert result.supported is True
    assert result.missing_terms == []
    assert result.missing_numbers == []


def test_long_missing_term_reason_is_summarized() -> None:
    claim = " ".join(f"неизвестноеслово{index}" for index in range(40))
    result = verify_claim(claim, ["другое свидетельство"])

    assert result.supported is False
    assert "more)" in result.reason
    assert len(result.reason) < 512
    assert len(result.missing_terms) == 40


def test_schemeless_url_with_path_matches_evidence_url() -> None:
    evidence = json.dumps(
        {"url": "https://xn--b1aaffobumib0c5a.xn--p1ai/vdohnovitel/51"},
        ensure_ascii=True,
    )
    result = verify_claim(
        "Profile page xn--b1aaffobumib0c5a.xn--p1ai/vdohnovitel/51 discusses ideas.",
        [evidence],
    )

    assert result.supported is True
    assert result.missing_numbers == []
    assert result.missing_identifiers == []
