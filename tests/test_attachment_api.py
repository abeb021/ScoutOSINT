from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from scout.api.app import create_app
from scout.providers.demo import DemoProvider
from scout.runtime.service import ScoutService
from scout.sdk import ScoutAPIError, ScoutClient
from scout.team import Role

HEADERS = {"X-Scout-Token": "test-token"}

CASE_PAYLOAD = {
    "title": "Attachment test case",
    "question": "What does the attachment contain?",
    "selector": "@demo",
    "scope": "Synthetic fixture only",
    "authorization": "Synthetic fixture data",
}


@contextmanager
def make_service_and_client(
    tmp_path: Path,
) -> Iterator[tuple[ScoutService, TestClient]]:
    service = ScoutService(
        data_dir=tmp_path / f"attachments-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    app = create_app(service)
    client = TestClient(app)
    try:
        yield service, client
    finally:
        client.close()
        service.close()


def _create_case(client: TestClient) -> str:
    created = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD)
    assert created.status_code == 200
    return str(created.json()["id"])


def test_attachment_api_store_raw_analyze_and_events(tmp_path: Path) -> None:
    with make_service_and_client(tmp_path) as (service, client):
        case_id = _create_case(client)
        data = b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n"
        upload = client.post(
            f"/api/cases/{case_id}/attachments",
            headers=HEADERS,
            params={"filename": "../../invoice.pdf", "source": "email"},
            content=data,
        )
        assert upload.status_code == 200, upload.text
        record = upload.json()
        assert record["filename"] == "invoice.pdf"
        assert record["sha256"] == hashlib.sha256(data).hexdigest()
        assert record["size_bytes"] == len(data)
        assert record["content_type"] == "application/pdf"
        assert record["source"] == "email"
        assert record["created_by"] == "analyst"
        assert record["id"].startswith("att_")
        attachment_id = record["id"]

        listing = client.get(f"/api/cases/{case_id}/attachments", headers=HEADERS)
        assert listing.status_code == 200
        assert [item["id"] for item in listing.json()] == [attachment_id]

        detail = client.get(f"/api/cases/{case_id}/attachments/{attachment_id}", headers=HEADERS)
        assert detail.status_code == 200
        assert detail.json()["filename"] == "invoice.pdf"

        raw = client.get(f"/api/cases/{case_id}/attachments/{attachment_id}/raw", headers=HEADERS)
        assert raw.status_code == 200
        assert raw.content == data
        assert raw.headers["content-type"] == "application/octet-stream"
        assert "attachment;" in raw.headers["content-disposition"]
        assert 'filename="invoice.pdf"' in raw.headers["content-disposition"]
        assert raw.headers["x-content-type-options"] == "nosniff"
        assert raw.headers["content-security-policy"] == "sandbox"

        analyzed = client.post(
            f"/api/cases/{case_id}/attachments/{attachment_id}/analyze",
            headers=HEADERS,
            json={},
        )
        assert analyzed.status_code == 200, analyzed.text
        result = analyzed.json()
        assert result["attachment"]["id"] == attachment_id
        assert result["static"]["detected_type"] == "pdf"
        assert result["static"]["risk_level"] == "low"
        assert result["flags"] == []
        assert result["risk_level"] == "low"
        assert result["sandbox"]["mode"] == "static"
        assert result["sandbox"]["ran"] is False
        assert result["sandbox"]["error"] is None

        # Static mode with an explicit command must never execute on the host.
        static_cmd = client.post(
            f"/api/cases/{case_id}/attachments/{attachment_id}/analyze",
            headers=HEADERS,
            json={"sandbox": "static", "command": ["sh", "-c", "echo should-not-run"]},
        )
        assert static_cmd.status_code == 200
        sandbox = static_cmd.json()["sandbox"]
        assert sandbox["ran"] is False
        assert sandbox["available"] is False
        assert "host execution disabled" in sandbox["error"]

        events = client.get(f"/api/cases/{case_id}/events", headers=HEADERS)
        assert events.status_code == 200
        event_types = [event["type"] for event in events.json()]
        assert "attachment_stored" in event_types
        assert "attachment_analyzed" in event_types
        stored_event = next(
            event for event in events.json() if event["type"] == "attachment_stored"
        )
        assert "attachment" in stored_event["payload"]
        serialized = json.dumps(events.json())
        assert data.decode("utf-8") not in serialized
        assert "operator" in stored_event["payload"]
        assert service.manager.get_store(case_id).verify_event_chain() is True

        missing = client.get(f"/api/cases/{case_id}/attachments/att_missing", headers=HEADERS)
        assert missing.status_code == 404


def test_attachment_api_roles_size_limit_and_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with make_service_and_client(tmp_path) as (service, client):
        case_id = _create_case(client)
        viewer_member, viewer_token = service.team.add_member("Attachment Viewer", Role.VIEWER)
        assert viewer_member["role"] == "viewer"
        viewer_headers = {"X-Scout-Token": viewer_token}

        analyst_member, analyst_token = service.team.add_member("Attachment Analyst", Role.ANALYST)
        assert analyst_member["role"] == "analyst"
        analyst_headers = {"X-Scout-Token": analyst_token}

        upload = client.post(
            f"/api/cases/{case_id}/attachments",
            headers=analyst_headers,
            params={"filename": "notes.txt"},
            content=b"hello https://example.com",
        )
        assert upload.status_code == 200
        attachment_id = upload.json()["id"]

        viewer_list = client.get(f"/api/cases/{case_id}/attachments", headers=viewer_headers)
        assert viewer_list.status_code == 200
        viewer_raw = client.get(
            f"/api/cases/{case_id}/attachments/{attachment_id}/raw", headers=viewer_headers
        )
        assert viewer_raw.status_code == 200
        assert viewer_raw.content == b"hello https://example.com"

        viewer_upload = client.post(
            f"/api/cases/{case_id}/attachments",
            headers=viewer_headers,
            params={"filename": "blocked.txt"},
            content=b"nope",
        )
        assert viewer_upload.status_code == 403
        viewer_analyze = client.post(
            f"/api/cases/{case_id}/attachments/{attachment_id}/analyze",
            headers=viewer_headers,
            json={},
        )
        assert viewer_analyze.status_code == 403

        bad_sandbox = client.post(
            f"/api/cases/{case_id}/attachments/{attachment_id}/analyze",
            headers=HEADERS,
            json={"sandbox": "host"},
        )
        assert bad_sandbox.status_code == 422
        bad_timeout = client.post(
            f"/api/cases/{case_id}/attachments/{attachment_id}/analyze",
            headers=HEADERS,
            json={"timeout_seconds": 999},
        )
        assert bad_timeout.status_code == 422

        monkeypatch.setenv("SCOUT_ATTACHMENT_MAX_BYTES", "4")
        too_large = client.post(
            f"/api/cases/{case_id}/attachments",
            headers=HEADERS,
            params={"filename": "big.bin"},
            content=b"12345",
        )
        assert too_large.status_code == 400
        assert "maximum size" in too_large.json()["detail"]
        monkeypatch.delenv("SCOUT_ATTACHMENT_MAX_BYTES", raising=False)

        empty = client.post(
            f"/api/cases/{case_id}/attachments",
            headers=HEADERS,
            params={"filename": ".pdf"},
            content=b"",
        )
        assert empty.status_code == 200
        assert empty.json()["filename"] == "pdf"
        analyzed_empty = client.post(
            f"/api/cases/{case_id}/attachments/{empty.json()['id']}/analyze",
            headers=HEADERS,
            json={},
        )
        assert analyzed_empty.json()["static"]["detected_type"] == "empty"
        assert "empty_file" in analyzed_empty.json()["flags"]


def test_attachment_sdk_methods(tmp_path: Path) -> None:
    with make_service_and_client(tmp_path) as (service, client):
        with ScoutClient(token="test-token", client=client) as sdk:
            case = sdk.create_case(
                title="SDK attachment case",
                question="q",
                selector="@demo",
                scope="s",
                authorization="a",
            )
            case_id = str(case["id"])
            data = b"<html><script>alert(1)</script></html>"
            record = sdk.add_attachment(case_id, "../page.html", data, source="sdk")
            assert record["filename"] == "page.html"
            assert record["source"] == "sdk"
            assert record["sha256"] == hashlib.sha256(data).hexdigest()
            attachment_id = str(record["id"])

            listed = sdk.list_attachments(case_id)
            assert [item["id"] for item in listed] == [attachment_id]
            assert sdk.get_attachment(case_id, attachment_id)["filename"] == "page.html"
            assert sdk.get_attachment_raw(case_id, attachment_id) == data

            analyzed = sdk.analyze_attachment(
                case_id,
                attachment_id,
                sandbox="static",
                command=["cat"],
                timeout_seconds=5,
            )
            assert analyzed["static"]["detected_type"] == "html"
            assert "script_content" in analyzed["flags"]
            assert analyzed["risk_level"] == "high"
            assert analyzed["sandbox"]["ran"] is False
            assert "host execution disabled" in analyzed["sandbox"]["error"]

            viewer_member, viewer_token = service.team.add_member("SDK Viewer", Role.VIEWER)
            assert viewer_member["role"] == "viewer"
            with ScoutClient(token=viewer_token, client=client) as viewer:
                with pytest.raises(ScoutAPIError) as exc_info:
                    viewer.add_attachment(case_id, "blocked.txt", b"no")
                assert exc_info.value.status_code == 403
