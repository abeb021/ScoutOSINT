from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from scout.api.app import create_app
from scout.cli import main as cli_main
from scout.providers.scripted import ScriptedProvider
from scout.runtime.service import ScoutService, infer_playbook_name
from scout.sdk import ScoutClient
from scout.target_classifier import classify_target, normalize_domain

HEADERS = {"X-Scout-Token": "test-token"}


def test_classifier_precedence_core_types() -> None:
    email = classify_target("  Alice.Smith+tag@Example.COM ")
    assert email.type == "email"
    assert email.normalized == "alice.smith+tag@example.com"
    assert email.confidence >= 0.95
    assert email.candidates and email.candidates[0].type == "email"

    phone = classify_target("+1 (415) 555-2671")
    assert phone.type == "phone"
    assert phone.subtype == "e164"
    assert phone.normalized == "+14155552671"
    assert phone.confidence >= 0.9
    assert classify_target("415-555-2671").type != "phone"

    evm = classify_target("0x" + "Ab" * 20)
    assert evm.type == "evm_address"
    assert evm.subtype == "evm_address"
    assert evm.normalized == "0x" + "ab" * 20
    assert classify_target("0x" + "a" * 39).subtype != "evm_address"

    ens = classify_target("Sub.Alice.ETH")
    assert ens.type == "ens"
    assert ens.subtype == "ens"
    assert ens.normalized == "sub.alice.eth"
    assert classify_target("alice.eth").subtype == "ens"

    domain = classify_target("Support.COM.")
    assert domain.type == "domain"
    assert domain.normalized == "support.com"
    idn = classify_target("münchen.de")
    assert idn.type == "domain"
    assert idn.normalized == "xn--mnchen-3ya.de"
    assert idn.subtype == "idn"
    puny = classify_target("xn--mnchen-3ya.de")
    assert puny.type == "domain"
    assert puny.subtype == "punycode"
    assert normalize_domain("localhost") is None
    assert normalize_domain("bad_domain.com") is None

    url = classify_target("https://Example.com/path?q=1")
    assert url.type == "url"
    assert url.subtype == "https"
    assert url.confidence >= 0.9
    assert any(candidate.type == "domain" for candidate in url.candidates)

    handle = classify_target("@Alice_01")
    assert handle.type == "username"
    assert handle.normalized == "alice_01"
    assert handle.confidence >= 0.9
    bare = classify_target("alice")
    assert bare.type == "username"
    assert bare.confidence < handle.confidence
    assert len(bare.candidates) > 1


def test_classifier_ambiguous_heuristics_and_override() -> None:
    company = classify_target("Acme Holdings")
    assert company.type == "company"
    assert company.confidence >= 0.8
    assert company.candidates[0].type == "company"

    person = classify_target("Jane Doe")
    assert person.type == "person"
    assert any(candidate.type == "person" for candidate in person.candidates)

    ambiguous = classify_target("Red Fox")
    candidate_types = [candidate.type for candidate in ambiguous.candidates]
    assert ambiguous.type in {"company", "topic"}
    assert "company" in candidate_types
    assert "topic" in candidate_types
    confidences = [candidate.confidence for candidate in ambiguous.candidates]
    assert confidences == sorted(confidences, reverse=True)
    assert ambiguous.candidates[0].type == ambiguous.type

    override = classify_target("alice@example.test", override="company")
    assert override.type == "company"
    assert override.confidence == 1.0
    assert override.override is True
    assert override.candidates[0].confidence == 1.0
    assert override.candidates[0].subtype == "operator_override"
    alias = classify_target("alice@example.test", override="organization")
    assert alias.type == "company"
    assert alias.confidence == 1.0
    assert classify_target("alice", override="  ").type == "username"

    with pytest.raises(ValueError):
        classify_target("   ")
    with pytest.raises(ValueError):
        classify_target("x" * 513)


def test_infer_playbook_name_uses_classifier_and_preserves_existing_cases() -> None:
    assert infer_playbook_name("support.com", "Did my bank send this email?") == (
        "domain_infrastructure"
    )
    assert infer_playbook_name("alice@example.test", "Check sender") == ("domain_infrastructure")
    assert infer_playbook_name("https://example.test/page", "Review page") == (
        "domain_infrastructure"
    )
    assert infer_playbook_name("alice.eth", "Check name") == "domain_infrastructure"
    assert infer_playbook_name("Acme Holdings", "Check the company registry") == "company_registry"
    assert infer_playbook_name("Acme Holdings", "Who owns it?") == "company_registry"
    assert infer_playbook_name("Jane Doe", "Who is Jane Doe?") == "person_username"
    assert infer_playbook_name("@alice", "Who is this?") == "person_username"
    assert infer_playbook_name("Acme", "Check the company registry") == "company_registry"


@contextmanager
def make_client(tmp_path: Path) -> Iterator[tuple[TestClient, ScoutService]]:
    service = ScoutService(
        data_dir=tmp_path / f"classifier-{uuid4().hex}",
        provider=ScriptedProvider([]),
        token="test-token",
    )
    client = TestClient(create_app(service))
    try:
        yield client, service
    finally:
        client.close()
        service.close()


def test_service_api_and_sdk_classify_target(tmp_path: Path) -> None:
    with make_client(tmp_path) as (client, service):
        service_result = service.classify_target("alice@example.test")
        assert service_result["type"] == "email"
        assert service_result["confidence"] >= 0.95

        response = client.get(
            "/api/classify",
            headers=HEADERS,
            params={"value": "0x" + "12" * 20},
        )
        assert response.status_code == 200, response.text
        payload = cast(dict[str, Any], response.json())
        assert payload["type"] == "evm_address"
        assert payload["subtype"] == "evm_address"

        overridden = client.get(
            "/api/classify",
            headers=HEADERS,
            params={"value": "alice", "override": "person"},
        )
        assert overridden.status_code == 200
        assert overridden.json()["type"] == "person"
        assert overridden.json()["confidence"] == 1.0

        assert client.get("/api/classify", params={"value": "alice"}).status_code == 401
        empty = client.get("/api/classify", headers=HEADERS, params={"value": " "})
        assert empty.status_code == 400

        sdk = ScoutClient(client=client, token="test-token")
        try:
            sdk_result = sdk.classify_target("Jane Doe")
            assert sdk_result["type"] == "person"
            sdk_override = sdk.classify_target("support.com", override="company")
            assert sdk_override["type"] == "company"
            assert sdk_override["confidence"] == 1.0
        finally:
            sdk.close()


def test_cli_classify_json_and_text(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert cli_main(["classify", "alice@example.test", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["type"] == "email"
    assert payload["normalized"] == "alice@example.test"

    assert cli_main(["classify", "Acme Holdings", "--override", "topic", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["type"] == "topic"
    assert payload["confidence"] == 1.0

    assert cli_main(["classify", "Jane Doe"]) == 0
    text = capsys.readouterr().out
    assert "Type: person" in text
    assert "Candidates:" in text
