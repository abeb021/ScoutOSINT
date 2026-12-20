from __future__ import annotations

import json
import re
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi.testclient import TestClient

from scout.api.app import create_app
from scout.domain.events import EventType
from scout.domain.policy import AutonomyMode
from scout.providers.base import LLMResponse
from scout.providers.demo import DemoProvider
from scout.providers.scripted import ScriptedProvider
from scout.runtime.service import ScoutService, infer_playbook_name
from scout.store.models import RunStatus

HEADERS = {"X-Scout-Token": "test-token"}


class RecordingScriptedProvider(ScriptedProvider):
    def __init__(self, actions: list[dict[str, Any] | str]) -> None:
        super().__init__(actions)
        self.messages: list[list[dict[str, str]]] = []

    def complete(
        self,
        messages: list[dict[str, str]],
        *,
        metadata: dict[str, Any] | None = None,
        response_schema: dict[str, Any] | None = None,
    ) -> LLMResponse:
        self.messages.append(messages)
        return super().complete(messages, metadata=metadata, response_schema=response_schema)


@contextmanager
def make_service(tmp_path: Path, provider: RecordingScriptedProvider) -> Iterator[ScoutService]:
    service = ScoutService(
        data_dir=tmp_path / f"chat-{uuid4().hex}",
        provider=provider,
        token="test-token",
    )
    try:
        yield service
    finally:
        service.close()


@contextmanager
def make_client(tmp_path: Path) -> Iterator[TestClient]:
    service = ScoutService(
        data_dir=tmp_path / f"chat-api-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    client = TestClient(create_app(service))
    try:
        yield client
    finally:
        client.close()
        service.close()


def _unwrap_state(content: str) -> dict[str, Any]:
    match = re.match(
        r"\A<<<UNTRUSTED_DATA_([0-9a-f]{16})>>>\n(.*)\n<<<END_UNTRUSTED_DATA_\1>>>\Z",
        content,
        re.DOTALL,
    )
    assert match is not None
    parsed = json.loads(match.group(2))
    assert isinstance(parsed, dict)
    return parsed


def _create_case(service: ScoutService, question: str = "Initial session question") -> str:
    return service.create_case(
        title="Chat session",
        question=question,
        selector="@demo",
        scope="Synthetic fixture only",
        authorization="Synthetic fixture data",
    ).id


def test_chat_message_emits_event_and_enters_planner_state(tmp_path: Path) -> None:
    provider = RecordingScriptedProvider(
        [
            {"action": "finish", "summary": "Follow-up handled."},
            {"action": "finish", "summary": "Second follow-up handled."},
        ]
    )
    with make_service(tmp_path, provider) as service:
        case_id = _create_case(service)
        run = service.start_run(
            case_id,
            mode=AutonomyMode.RESTRICTED,
            max_steps=4,
            message="Follow-up: check example.com",
            background=False,
        )
        assert run.status is RunStatus.COMPLETED
        store = service.manager.get_store(case_id)
        events = store.list_events(run_id=run.id)
        user_events = [event for event in events if event.type is EventType.USER_MESSAGE]
        assert len(user_events) == 1
        assert user_events[0].payload["content"] == "Follow-up: check example.com"
        assert user_events[0].payload["run_id"] == run.id
        assert events[0].type is EventType.USER_MESSAGE

        first_state = _unwrap_state(provider.messages[0][1]["content"])
        assert first_state["user_message"] == "Follow-up: check example.com"
        assert first_state["active_request"] == "Follow-up: check example.com"
        assert first_state["case"]["question"] == "Initial session question"

        saved = service.get_run(case_id, run.id)
        assert saved.checkpoint["user_message"] == "Follow-up: check example.com"

        second = service.start_run(
            case_id,
            mode=AutonomyMode.RESTRICTED,
            max_steps=4,
            message="Second follow-up: inspect WHOIS",
            background=False,
        )
        assert second.status is RunStatus.COMPLETED
        second_state = _unwrap_state(provider.messages[1][1]["content"])
        assert second_state["user_message"] == "Second follow-up: inspect WHOIS"
        second_events = store.list_events(run_id=second.id)
        second_messages = [event for event in second_events if event.type is EventType.USER_MESSAGE]
        assert len(second_messages) == 1
        assert second_messages[0].payload["content"] == "Second follow-up: inspect WHOIS"


def test_run_without_playbook_infers_subject_type(tmp_path: Path) -> None:
    assert (
        infer_playbook_name("support.com", "Did my bank send this email?")
        == "domain_infrastructure"
    )
    assert infer_playbook_name("Acme Holdings", "Check the company registry") == "company_registry"
    assert infer_playbook_name("Jane Doe", "Who is Jane Doe?") == "person_username"
    provider = RecordingScriptedProvider([{"action": "finish", "summary": "Checked."}])
    with make_service(tmp_path, provider) as service:
        case = service.create_case(
            title="Domain check",
            question="Did my bank really send this? Sender: security@paypal-support.com",
            selector="paypal-support.com",
            scope="Public sources",
            authorization="User-provided request",
        )
        run = service.start_run(case.id, mode=AutonomyMode.RESTRICTED, max_steps=4)
        assert run.status is RunStatus.COMPLETED
        assert run.playbook == "domain_infrastructure"


def test_chat_run_api_accepts_message_and_emits_user_message_event(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        created = client.post(
            "/api/cases",
            headers=HEADERS,
            json={
                "title": "Chat API",
                "question": "Initial chat question",
                "selector": "@demo",
                "scope": "Synthetic fixture only",
                "authorization": "Synthetic fixture data",
            },
        )
        assert created.status_code == 200
        case_id = created.json()["id"]
        started = client.post(
            f"/api/cases/{case_id}/runs",
            headers=HEADERS,
            json={
                "mode": "restricted",
                "playbook": "person_username",
                "max_steps": 8,
                "message": "And what about the linked profile?",
            },
        )
        assert started.status_code == 200
        run_id = started.json()["id"]
        deadline = time.time() + 10
        while time.time() < deadline:
            run = client.get(f"/api/cases/{case_id}/runs/{run_id}", headers=HEADERS).json()
            if run["status"] in {"completed", "failed", "awaiting_approval"}:
                break
            time.sleep(0.05)
        assert run["status"] == "completed"
        events = client.get(f"/api/cases/{case_id}/events", headers=HEADERS).json()
        messages = [
            event
            for event in events
            if event["type"] == "user_message" and event["run_id"] == run_id
        ]
        assert len(messages) == 1
        assert messages[0]["payload"]["content"] == "And what about the linked profile?"
