"""Python client SDK for the Scout local API."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any, cast

import httpx

SETTLED_STATUSES = {
    "completed",
    "failed",
    "cancelled",
    "awaiting_approval",
    "paused",
}


class ScoutAPIError(RuntimeError):
    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(f"Scout API error {status_code}: {detail}")
        self.status_code = status_code
        self.detail = detail


class ScoutClient:
    """Synchronous client for a running Scout local API server or injected HTTP client."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8765",
        *,
        token: str | None = None,
        token_path: str | Path | None = None,
        client: httpx.Client | None = None,
        timeout: float = 120.0,
    ) -> None:
        resolved_token = token or os.environ.get("SCOUT_API_TOKEN", "").strip()
        if not resolved_token:
            if token_path is not None:
                path = Path(token_path).expanduser()
            else:
                configured_dir = os.environ.get("SCOUT_DATA_DIR", "").strip()
                data_dir = (
                    Path(configured_dir).expanduser()
                    if configured_dir
                    else Path.home() / ".local" / "share" / "scout"
                )
                path = data_dir / "api_token"
            if not path.exists():
                raise ValueError(f"Scout API token not provided and token file missing: {path}")
            resolved_token = path.read_text(encoding="utf-8").strip()
        if not resolved_token:
            raise ValueError("Scout API token is empty")
        self.token = resolved_token
        self.base_url = base_url.rstrip("/")
        self._owns_client = client is None
        self._client = client or httpx.Client(base_url=self.base_url, timeout=timeout)

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> ScoutClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any | None = None,
        params: dict[str, Any] | None = None,
        content: bytes | None = None,
        raw: bool = False,
    ) -> Any:
        headers = {"X-Scout-Token": self.token}
        response = self._client.request(
            method,
            path,
            headers=headers,
            json=json_body,
            params=params,
            content=content,
        )
        if not response.is_success:
            detail = response.text
            try:
                parsed = response.json()
                if isinstance(parsed, dict) and "detail" in parsed:
                    value = parsed["detail"]
                    detail = value if isinstance(value, str) else str(value)
            except Exception:
                pass
            raise ScoutAPIError(response.status_code, detail)
        if raw:
            return response.content
        content_type = response.headers.get("content-type", "")
        if "application/json" in content_type:
            return cast(Any, response.json())
        return response.text

    # ------------------------------------------------------------------ config

    def config(self) -> dict[str, Any]:
        return cast(dict[str, Any], self._request("GET", "/api/config"))

    def diagnostics(self) -> dict[str, Any]:
        return cast(dict[str, Any], self._request("GET", "/api/diagnostics"))

    def me(self) -> dict[str, Any]:
        return cast(dict[str, Any], self._request("GET", "/api/me"))

    # ------------------------------------------------------------------ skills

    def list_skills(self) -> dict[str, Any]:
        return cast(dict[str, Any], self._request("GET", "/api/skills"))

    def get_skill(self, skill_id: str, *, format: str = "json") -> Any:
        return self._request(
            "GET",
            f"/api/skills/{skill_id}",
            params={"format": format},
        )

    # --------------------------------------------------------------------- MCP

    def mcp_config(self) -> dict[str, Any]:
        return cast(dict[str, Any], self._request("GET", "/api/mcp/config"))

    def save_mcp_server(self, config: dict[str, Any]) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("POST", "/api/mcp/servers", json_body=config),
        )

    def delete_mcp_server(self, server_id: str) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("DELETE", f"/api/mcp/servers/{server_id}"),
        )

    def test_mcp_server(
        self,
        *,
        config: dict[str, Any] | None = None,
        server_id: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if config is not None:
            body["config"] = config
        if server_id is not None:
            body["server_id"] = server_id
        return cast(
            dict[str, Any],
            self._request("POST", "/api/mcp/test", json_body=body),
        )

    def reload_mcp(self) -> dict[str, Any]:
        return cast(dict[str, Any], self._request("POST", "/api/mcp/reload"))

    # --------------------------------------------------------------- providers

    def list_providers(self) -> dict[str, Any]:
        return cast(dict[str, Any], self._request("GET", "/api/providers"))

    def save_provider(
        self,
        profile: dict[str, Any],
        api_key: str | None = None,
        set_default: bool = False,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"profile": profile, "set_default": set_default}
        if api_key is not None:
            body["api_key"] = api_key
        return cast(
            dict[str, Any],
            self._request("POST", "/api/providers", json_body=body),
        )

    def delete_provider(self, profile_id: str) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("DELETE", f"/api/providers/{profile_id}"),
        )

    def set_default_provider(self, profile_id: str) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("POST", f"/api/providers/{profile_id}/default"),
        )

    def list_provider_models(self, profile_id: str) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("GET", f"/api/providers/{profile_id}/models"),
        )

    def test_provider(
        self,
        profile_id: str | None = None,
        profile: dict[str, Any] | None = None,
        api_key: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if profile_id is not None:
            body["profile_id"] = profile_id
        if profile is not None:
            body["profile"] = profile
        if api_key is not None:
            body["api_key"] = api_key
        return cast(
            dict[str, Any],
            self._request("POST", "/api/providers/test", json_body=body),
        )

    # -------------------------------------------------------------------- team

    def list_team(self) -> dict[str, Any]:
        return cast(dict[str, Any], self._request("GET", "/api/team"))

    def add_team_member(self, name: str, role: str = "viewer") -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("POST", "/api/team/members", json_body={"name": name, "role": role}),
        )

    def update_team_member(self, member_id: str, role: str) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("PATCH", f"/api/team/members/{member_id}", json_body={"role": role}),
        )

    def remove_team_member(self, member_id: str) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("DELETE", f"/api/team/members/{member_id}"),
        )

    # ------------------------------------------------------------------ search

    def search(
        self,
        query: str,
        *,
        case_id: str | None = None,
        limit: int = 30,
        offset: int = 0,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"q": query, "limit": limit, "offset": offset}
        if case_id is not None:
            params["case_id"] = case_id
        return cast(dict[str, Any], self._request("GET", "/api/search", params=params))

    # ------------------------------------------------------------------- cases

    def list_cases(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> Any:
        params: dict[str, Any] = {}
        if limit is not None:
            params["limit"] = limit
        if cursor is not None:
            params["cursor"] = cursor
        return self._request("GET", "/api/cases", params=params or None)

    def list_cases_page(self, *, limit: int = 50, cursor: str | None = None) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self.list_cases(limit=limit, cursor=cursor),
        )

    def create_case(
        self,
        *,
        title: str,
        question: str,
        selector: str,
        scope: str,
        authorization: str,
        retention_ttl_days: int | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "title": title,
            "question": question,
            "selector": selector,
            "scope": scope,
            "authorization": authorization,
        }
        if retention_ttl_days is not None:
            body["retention_ttl_days"] = retention_ttl_days
        return cast(
            dict[str, Any],
            self._request("POST", "/api/cases", json_body=body),
        )

    def get_case(self, case_id: str) -> dict[str, Any]:
        return cast(dict[str, Any], self._request("GET", f"/api/cases/{case_id}"))

    def get_map(self, case_id: str) -> dict[str, Any]:
        return cast(dict[str, Any], self._request("GET", f"/api/cases/{case_id}/map"))

    def get_dossier(self, case_id: str, *, branch_id: str | None = None) -> dict[str, Any]:
        params = {"branch_id": branch_id} if branch_id else None
        return cast(
            dict[str, Any],
            self._request("GET", f"/api/cases/{case_id}/dossier", params=params),
        )

    def get_dossier_markdown(self, case_id: str, *, branch_id: str | None = None) -> str:
        params: dict[str, Any] = {"format": "markdown"}
        if branch_id:
            params["branch_id"] = branch_id
        return cast(
            str,
            self._request("GET", f"/api/cases/{case_id}/dossier", params=params),
        )

    def add_entity(
        self,
        case_id: str,
        *,
        name: str,
        entity_type: str = "other",
        identifiers: list[str] | None = None,
        notes: str | None = None,
        attributes: dict[str, Any] | None = None,
        username: str | None = None,
        email: str | None = None,
        phone: str | None = None,
        organization: str | None = None,
        location: str | None = None,
        profile_url: str | None = None,
        photo_url: str | None = None,
        avatar_url: str | None = None,
        platforms: list[str] | None = None,
        status: str | None = None,
        confidence: float | None = None,
        evidence_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "name": name,
            "entity_type": entity_type,
            "identifiers": identifiers or [],
        }
        optional_fields: dict[str, Any] = {
            "notes": notes,
            "attributes": attributes,
            "username": username,
            "email": email,
            "phone": phone,
            "organization": organization,
            "location": location,
            "profile_url": profile_url,
            "photo_url": photo_url,
            "avatar_url": avatar_url,
            "platforms": platforms,
            "status": status,
            "confidence": confidence,
            "evidence_ids": evidence_ids,
        }
        for key, value in optional_fields.items():
            if value is not None:
                body[key] = value
        return cast(
            dict[str, Any],
            self._request("POST", f"/api/cases/{case_id}/entities", json_body=body),
        )

    def update_entity(
        self,
        case_id: str,
        entity_id: str,
        *,
        updates: dict[str, Any] | None = None,
        **fields: Any,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if updates:
            body.update(updates)
        body.update(fields)
        return cast(
            dict[str, Any],
            self._request(
                "PATCH",
                f"/api/cases/{case_id}/entities/{entity_id}",
                json_body=body,
            ),
        )

    def delete_entity(self, case_id: str, entity_id: str) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("DELETE", f"/api/cases/{case_id}/entities/{entity_id}"),
        )

    def compute_entity_avatar_hash(self, case_id: str, entity_id: str) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request(
                "POST",
                f"/api/cases/{case_id}/entities/{entity_id}/avatar-hash",
            ),
        )

    def classify_target(
        self,
        value: str,
        override: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"value": value}
        if override is not None:
            params["override"] = override
        return cast(
            dict[str, Any],
            self._request("GET", "/api/classify", params=params),
        )

    def merge_entities(
        self,
        case_id: str,
        *,
        target_id: str,
        source_ids: list[str] | None = None,
        source_id: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"target_id": target_id}
        if source_ids is not None:
            body["source_ids"] = source_ids
        if source_id is not None:
            body["source_id"] = source_id
        return cast(
            dict[str, Any],
            self._request("POST", f"/api/cases/{case_id}/entities/merge", json_body=body),
        )

    def add_relationship(
        self,
        case_id: str,
        *,
        source_id: str,
        target_id: str,
        kind: str,
        note: str | None = None,
        evidence_ids: list[str] | None = None,
        confidence: float | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "source_id": source_id,
            "target_id": target_id,
            "kind": kind,
            "evidence_ids": evidence_ids or [],
        }
        if note is not None:
            body["note"] = note
        if confidence is not None:
            body["confidence"] = confidence
        return cast(
            dict[str, Any],
            self._request("POST", f"/api/cases/{case_id}/relationships", json_body=body),
        )

    def get_diagram(
        self,
        case_id: str,
        *,
        format: str = "json",
        branch_id: str | None = None,
    ) -> Any:
        params: dict[str, Any] = {"format": format}
        if branch_id:
            params["branch_id"] = branch_id
        return self._request("GET", f"/api/cases/{case_id}/diagram", params=params)

    def case_diagnostics(self, case_id: str) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("GET", f"/api/cases/{case_id}/diagnostics"),
        )

    def list_evidence(
        self,
        case_id: str,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> Any:
        params: dict[str, Any] = {}
        if limit is not None:
            params["limit"] = limit
        if cursor is not None:
            params["cursor"] = cursor
        return self._request(
            "GET",
            f"/api/cases/{case_id}/evidence",
            params=params or None,
        )

    def list_evidence_page(
        self,
        case_id: str,
        *,
        limit: int = 50,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self.list_evidence(case_id, limit=limit, cursor=cursor),
        )

    def get_evidence(self, case_id: str, evidence_id: str) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("GET", f"/api/cases/{case_id}/evidence/{evidence_id}"),
        )

    def get_evidence_raw(self, case_id: str, evidence_id: str) -> bytes:
        return cast(
            bytes,
            self._request(
                "GET",
                f"/api/cases/{case_id}/evidence/{evidence_id}/raw",
                raw=True,
            ),
        )

    def add_attachment(
        self,
        case_id: str,
        filename: str,
        data: bytes,
        source: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"filename": filename}
        if source is not None:
            params["source"] = source
        return cast(
            dict[str, Any],
            self._request(
                "POST",
                f"/api/cases/{case_id}/attachments",
                params=params,
                content=data,
            ),
        )

    def list_attachments(self, case_id: str) -> list[dict[str, Any]]:
        return cast(
            list[dict[str, Any]],
            self._request("GET", f"/api/cases/{case_id}/attachments"),
        )

    def get_attachment(self, case_id: str, attachment_id: str) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("GET", f"/api/cases/{case_id}/attachments/{attachment_id}"),
        )

    def get_attachment_raw(self, case_id: str, attachment_id: str) -> bytes:
        return cast(
            bytes,
            self._request(
                "GET",
                f"/api/cases/{case_id}/attachments/{attachment_id}/raw",
                raw=True,
            ),
        )

    def analyze_attachment(
        self,
        case_id: str,
        attachment_id: str,
        *,
        sandbox: str = "static",
        command: list[str] | None = None,
        timeout_seconds: float = 30.0,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "sandbox": sandbox,
            "command": command,
            "timeout_seconds": timeout_seconds,
        }
        return cast(
            dict[str, Any],
            self._request(
                "POST",
                f"/api/cases/{case_id}/attachments/{attachment_id}/analyze",
                json_body=body,
            ),
        )

    def export_case(self, case_id: str, *, redact_evidence: bool = False) -> bytes:
        params = {"redact": "true"} if redact_evidence else None
        return cast(
            bytes,
            self._request("GET", f"/api/cases/{case_id}/export", params=params, raw=True),
        )

    def import_case(self, bundle: bytes) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("POST", "/api/cases/import", content=bundle),
        )

    def prune(
        self,
        *,
        case_id: str | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"dry_run": dry_run}
        if case_id is not None:
            body["case_id"] = case_id
        return cast(
            dict[str, Any],
            self._request("POST", "/api/prune", json_body=body),
        )

    # -------------------------------------------------------------------- runs

    def list_runs(
        self,
        case_id: str,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> Any:
        params: dict[str, Any] = {}
        if limit is not None:
            params["limit"] = limit
        if cursor is not None:
            params["cursor"] = cursor
        return self._request(
            "GET",
            f"/api/cases/{case_id}/runs",
            params=params or None,
        )

    def list_runs_page(
        self,
        case_id: str,
        *,
        limit: int = 50,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self.list_runs(case_id, limit=limit, cursor=cursor),
        )

    def get_run(self, case_id: str, run_id: str) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("GET", f"/api/cases/{case_id}/runs/{run_id}"),
        )

    def wait_for_run(
        self,
        case_id: str,
        run_id: str,
        *,
        timeout: float = 120.0,
        poll_interval: float = 0.25,
    ) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while True:
            run = self.get_run(case_id, run_id)
            if str(run.get("status")) in SETTLED_STATUSES:
                return run
            if time.monotonic() >= deadline:
                raise TimeoutError(f"run {run_id} did not settle within {timeout}s")
            time.sleep(poll_interval)

    def start_run(
        self,
        case_id: str,
        *,
        mode: str = "restricted",
        playbook: str = "person_username",
        max_steps: int = 12,
        provider_profile: str | None = None,
        model: str | None = None,
        message: str | None = None,
        wait: bool = False,
        timeout: float = 120.0,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "mode": mode,
            "playbook": playbook,
            "max_steps": max_steps,
        }
        if provider_profile is not None:
            body["provider_profile"] = provider_profile
        if model is not None:
            body["model"] = model
        if message is not None:
            body["message"] = message
        run = cast(
            dict[str, Any],
            self._request(
                "POST",
                f"/api/cases/{case_id}/runs",
                json_body=body,
            ),
        )
        if wait:
            return self.wait_for_run(case_id, str(run["id"]), timeout=timeout)
        return run

    def list_case_events(
        self,
        case_id: str,
        *,
        after_seq: int = 0,
        limit: int | None = None,
    ) -> Any:
        params: dict[str, Any] = {"after_seq": after_seq}
        if limit is not None:
            params["limit"] = limit
        return self._request(
            "GET",
            f"/api/cases/{case_id}/events",
            params=params,
        )

    def list_run_events(
        self,
        case_id: str,
        run_id: str,
        *,
        after_seq: int = 0,
        limit: int | None = None,
    ) -> Any:
        params: dict[str, Any] = {"after_seq": after_seq}
        if limit is not None:
            params["limit"] = limit
        return self._request(
            "GET",
            f"/api/cases/{case_id}/runs/{run_id}/events",
            params=params,
        )

    def pause_run(self, case_id: str, run_id: str) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("POST", f"/api/cases/{case_id}/runs/{run_id}/pause"),
        )

    def cancel_run(self, case_id: str, run_id: str) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("POST", f"/api/cases/{case_id}/runs/{run_id}/cancel"),
        )

    def resume_run(self, case_id: str, run_id: str) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("POST", f"/api/cases/{case_id}/runs/{run_id}/resume"),
        )

    def steer_run(self, case_id: str, run_id: str, note: str) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request(
                "POST",
                f"/api/cases/{case_id}/runs/{run_id}/steer",
                json_body={"note": note},
            ),
        )

    def replay_run(self, case_id: str, run_id: str) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("POST", f"/api/cases/{case_id}/runs/{run_id}/replay"),
        )

    def diff_runs(self, case_id: str, run_a: str, run_b: str) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("GET", f"/api/cases/{case_id}/runs/{run_a}/diff/{run_b}"),
        )

    def merge_run(
        self,
        case_id: str,
        run_id: str,
        *,
        node_ids: list[str] | None = None,
        edge_ids: list[str] | None = None,
        conflict_policy: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if node_ids is not None:
            body["node_ids"] = node_ids
        if edge_ids is not None:
            body["edge_ids"] = edge_ids
        if conflict_policy is not None:
            body["conflict_policy"] = conflict_policy
        return cast(
            dict[str, Any],
            self._request(
                "POST",
                f"/api/cases/{case_id}/runs/{run_id}/merge",
                json_body=body or None,
            ),
        )

    # --------------------------------------------------------------- approvals

    def list_approvals(
        self,
        case_id: str,
        *,
        status: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> Any:
        params: dict[str, Any] = {}
        if status is not None:
            params["status"] = status
        if limit is not None:
            params["limit"] = limit
        if cursor is not None:
            params["cursor"] = cursor
        return self._request(
            "GET",
            f"/api/cases/{case_id}/approvals",
            params=params or None,
        )

    def list_approvals_page(
        self,
        case_id: str,
        *,
        status: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self.list_approvals(
                case_id,
                status=status,
                limit=limit,
                cursor=cursor,
            ),
        )

    def resolve_approval(
        self,
        case_id: str,
        approval_id: str,
        *,
        approved: bool,
        note: str | None = None,
        wait: bool = False,
        timeout: float = 120.0,
    ) -> dict[str, Any]:
        result = cast(
            dict[str, Any],
            self._request(
                "POST",
                f"/api/cases/{case_id}/approvals/{approval_id}",
                json_body={"approved": approved, "note": note},
            ),
        )
        if wait and isinstance(result.get("run"), dict):
            run_id = str(result["run"]["id"])
            result["run"] = self.wait_for_run(case_id, run_id, timeout=timeout)
        return result

    # --------------------------------------------------------------- decisions

    def decide_finding(
        self,
        case_id: str,
        finding_id: str,
        *,
        decision: str,
        note: str | None = None,
    ) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request(
                "POST",
                f"/api/cases/{case_id}/decisions",
                json_body={
                    "finding_id": finding_id,
                    "decision": decision,
                    "note": note,
                },
            ),
        )

    # ------------------------------------------------------------------ report

    def get_report_json(self, case_id: str) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("GET", f"/api/cases/{case_id}/report", params={"format": "json"}),
        )

    def export_report(self, case_id: str, format: str = "markdown") -> bytes:
        return cast(
            bytes,
            self._request(
                "GET",
                f"/api/cases/{case_id}/report",
                params={"format": format},
                raw=True,
            ),
        )

    def generate_report(self, case_id: str) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("POST", f"/api/cases/{case_id}/report/generate"),
        )

    # -------------------------------------------------------------- watchlists

    def list_watchlists(self) -> list[dict[str, Any]]:
        return cast(list[dict[str, Any]], self._request("GET", "/api/watchlists"))

    def create_watchlist(
        self,
        *,
        selector: str,
        question: str,
        name: str | None = None,
        title: str | None = None,
        playbook: str = "auto",
        mode: str = "restricted",
        scope: str | None = None,
        authorization: str | None = None,
        provider_profile: str | None = None,
        model: str | None = None,
        max_steps: int = 12,
        budget: dict[str, Any] | None = None,
        interval_seconds: int | None = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "selector": selector,
            "question": question,
            "playbook": playbook,
            "mode": mode,
            "max_steps": max_steps,
            "enabled": enabled,
        }
        if name is not None:
            body["name"] = name
        if title is not None:
            body["title"] = title
        optional_fields: dict[str, Any] = {
            "scope": scope,
            "authorization": authorization,
            "provider_profile": provider_profile,
            "model": model,
            "budget": budget,
            "interval_seconds": interval_seconds,
        }
        for key, value in optional_fields.items():
            if value is not None:
                body[key] = value
        return cast(
            dict[str, Any],
            self._request("POST", "/api/watchlists", json_body=body),
        )

    def get_watchlist(self, watchlist_id: str) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("GET", f"/api/watchlists/{watchlist_id}"),
        )

    def update_watchlist(self, watchlist_id: str, **fields: Any) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request(
                "PATCH",
                f"/api/watchlists/{watchlist_id}",
                json_body=fields,
            ),
        )

    def delete_watchlist(self, watchlist_id: str) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            self._request("DELETE", f"/api/watchlists/{watchlist_id}"),
        )

    def run_watchlist(
        self,
        watchlist_id: str,
        *,
        wait: bool = False,
        timeout: float = 120.0,
    ) -> dict[str, Any]:
        _ = timeout
        params = {"background": "false"} if wait else {"background": "true"}
        return cast(
            dict[str, Any],
            self._request(
                "POST",
                f"/api/watchlists/{watchlist_id}/run",
                params=params,
            ),
        )

    def list_watchlist_changes(
        self, watchlist_id: str, *, limit: int | None = None
    ) -> list[dict[str, Any]]:
        params = {"limit": limit} if limit is not None else None
        return cast(
            list[dict[str, Any]],
            self._request(
                "GET",
                f"/api/watchlists/{watchlist_id}/changes",
                params=params,
            ),
        )

    def list_watchlist_runs(
        self, watchlist_id: str, *, limit: int | None = None
    ) -> list[dict[str, Any]]:
        params = {"limit": limit} if limit is not None else None
        return cast(
            list[dict[str, Any]],
            self._request(
                "GET",
                f"/api/watchlists/{watchlist_id}/runs",
                params=params,
            ),
        )

    # --------------------------------------------------------------- benchmarks

    def run_benchmark(self) -> dict[str, Any]:
        return cast(dict[str, Any], self._request("POST", "/api/benchmarks/run"))

    def latest_benchmark(self) -> dict[str, Any]:
        return cast(dict[str, Any], self._request("GET", "/api/benchmarks/latest"))

    def run_live_benchmark(self) -> dict[str, Any]:
        return cast(dict[str, Any], self._request("POST", "/api/benchmarks/live/run"))

    def latest_live_benchmark(self) -> dict[str, Any]:
        return cast(dict[str, Any], self._request("GET", "/api/benchmarks/live/latest"))
