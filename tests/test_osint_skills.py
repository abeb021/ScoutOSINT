from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from scout.api.app import create_app
from scout.knowledge import format_skill_markdown, get_skill, list_skills
from scout.providers.scripted import ScriptedProvider
from scout.runtime.playbooks import load_playbook
from scout.runtime.prompts import SYSTEM_PROMPT, build_planner_messages
from scout.runtime.service import ScoutService
from scout.sdk import ScoutClient

HEADERS = {"X-Scout-Token": "test-token"}


@contextmanager
def make_client(tmp_path: Path) -> Iterator[TestClient]:
    service = ScoutService(
        data_dir=tmp_path / f"skills-{uuid4().hex}",
        provider=ScriptedProvider([]),
        token="test-token",
    )
    client = TestClient(create_app(service))
    try:
        yield client
    finally:
        client.close()
        service.close()


def test_skill_pack_has_core_and_playbook_guidance_and_attribution() -> None:
    payload = list_skills()
    pack = payload["pack"]
    assert pack["name"] == "Scout OSINT Skills"
    assert pack["license"] == "MIT"
    assert "Frangelbarrera/osint-agent-skills" in pack["adapted_from"]
    assert "github.com/Frangelbarrera/osint-agent-skills" in pack["source_url"]
    ids = {item["id"] for item in payload["skills"]}
    assert {
        "evidence-integrity",
        "source-verification",
        "triangulation-confidence",
        "analytic-tradecraft",
        "scoped-passive-opsec",
        "reporting-quality",
        "person-username",
        "domain-infrastructure",
        "company-registry",
        "passive-pivots",
    } <= ids
    for sid in ids:
        skill = get_skill(sid)
        assert skill.summary
        assert skill.guidance
        assert skill.checklist
        assert skill.pitfalls
    markdown = format_skill_markdown(get_skill("domain-infrastructure"))
    assert "# Domain / infrastructure investigation playbook" in markdown
    assert "## Checklist" in markdown
    assert "Adapted from Frangelbarrera/osint-agent-skills (MIT)" in markdown
    with pytest.raises(KeyError, match="skill not found"):
        get_skill("does-not-exist")


def test_planner_prompt_contains_osint_discipline_and_playbook_skill() -> None:
    assert "Never fabricate identifiers" in SYSTEM_PROMPT
    for term in (
        "Confirmed",
        "Probable",
        "Unverified",
        "Inferred",
        "Speculative",
        "empty result",
        "tool failure",
        "prompt-injection",
        "independent primary sources",
        "Shared usernames",
        "add_relationship",
    ):
        assert term.lower() in SYSTEM_PROMPT.lower(), term
    messages = build_planner_messages({}, load_playbook("domain_infrastructure"))
    system = messages[0]["content"]
    assert "Active playbook: domain_infrastructure" in system
    assert "Active playbook skill: Domain / infrastructure investigation playbook" in system
    assert "RDAP" in system
    assert "brute-force subdomains" in system
    assert "rdap_ip_lookup" in system
    assert 'confidence":"confirmed|probable|unverified|inferred|speculative' in SYSTEM_PROMPT
    person_system = build_planner_messages({}, load_playbook("person_username"))[0]["content"]
    assert "Active playbook skill: Person / username investigation playbook" in person_system
    assert "same person" in person_system


def test_skills_api_sdk_and_markdown_formats(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        unauth = client.get("/api/skills")
        assert unauth.status_code == 401
        listing = client.get("/api/skills", headers=HEADERS)
        assert listing.status_code == 200
        body = listing.json()
        assert body["pack"]["license"] == "MIT"
        assert any(item["id"] == "analytic-tradecraft" for item in body["skills"])

        skill_response = client.get("/api/skills/analytic-tradecraft", headers=HEADERS)
        assert skill_response.status_code == 200
        skill = skill_response.json()
        assert skill["id"] == "analytic-tradecraft"
        assert skill["pack"]["name"] == "Scout OSINT Skills"
        assert any("competing explanations" in item for item in skill["guidance"])

        markdown = client.get(
            "/api/skills/analytic-tradecraft?format=markdown",
            headers=HEADERS,
        )
        assert markdown.status_code == 200
        assert markdown.headers["content-type"].startswith("text/markdown")
        assert "# Structured analytic tradecraft" in markdown.text

        missing = client.get("/api/skills/missing", headers=HEADERS)
        assert missing.status_code == 404
        bad_format = client.get(
            "/api/skills/analytic-tradecraft?format=xml",
            headers=HEADERS,
        )
        assert bad_format.status_code == 400

        sdk = ScoutClient(client=client, token="test-token")
        sdk_listing = sdk.list_skills()
        assert sdk_listing["pack"]["license"] == "MIT"
        sdk_skill = sdk.get_skill("source-verification")
        assert sdk_skill["id"] == "source-verification"
        sdk_markdown = sdk.get_skill("source-verification", format="markdown")
        assert isinstance(sdk_markdown, str)
        assert "# Source verification" in sdk_markdown
