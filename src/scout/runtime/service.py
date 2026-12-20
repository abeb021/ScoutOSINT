"""Service layer coordinating local cases, runs, approvals, reports, and benchmarks."""

from __future__ import annotations

import fcntl
import json
import math
import os
import re
import secrets
import threading
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

from pydantic import JsonValue

from ..attachment_sandbox import (
    analyze_attachment_security,
    guess_content_type,
    sanitize_filename,
)
from ..domain.attachment import AttachmentRecord
from ..domain.base import Actor, new_id, utc_now
from ..domain.case import CaseRecord
from ..domain.events import EventType
from ..domain.policy import AutonomyMode, ToolPolicyRule
from ..domain.research_map import (
    RELATIONSHIP_EDGE_KINDS,
    EdgeKind,
    EntityNode,
    EntityStatus,
    EntityType,
    EvidenceNode,
    FindingNode,
    FindingStatus,
    ResearchEdge,
    ResearchMap,
    SameAsStatus,
)
from ..dossier import build_dossier
from ..identity import IdentityMatcher, get_identity_matcher_from_env
from ..knowledge import (
    OsintSkill,
    format_skill_markdown,
)
from ..knowledge import get_skill as get_osint_skill
from ..knowledge import list_skills as list_osint_skills
from ..mcp_config import (
    MCPConfigStore,
    mcp_templates,
    test_server_config,
    validate_config_for_api,
)
from ..observability import LocalDiagnostics
from ..policy.engine import PolicyEngine
from ..providers.base import LLMProvider
from ..providers.demo import DemoProvider
from ..providers.factory import provider_from_env
from ..providers.profiles import (
    ProviderConfigStore,
    ProviderProfile,
    fetch_provider_models,
    provider_label_from_provider,
)
from ..store.case_store import SCHEMA_VERSION, StoreManager
from ..store.models import (
    ApprovalRecord,
    ApprovalStatus,
    RunBudget,
    RunRecord,
    RunStatus,
    WatchlistChangeRecord,
    WatchlistRecord,
    WatchlistRunRecord,
)
from ..store.watchlist_store import WatchlistStore
from ..team import TeamManager
from ..tools.gateway import (
    MCPGateway,
    MCPServerConfig,
    ToolGatewayError,
)
from .diagram import build_link_chart as build_link_chart_data
from .engine import RunEngine
from .playbooks import list_playbooks, load_playbook
from .redaction import Redactor
from .report import ReportBuilder
from .watchlists import (
    build_watchlist_snapshot,
    diff_watchlist_snapshots,
    validate_watchlist_name,
    validate_watchlist_question,
    validate_watchlist_selector,
)

_DOMAIN_RE = re.compile(
    r"(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w.-])",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def infer_playbook_name(selector: str, question: str = "") -> str:
    """Choose a playbook automatically when the caller does not specify one."""
    selector_text = selector.strip()
    combined = f"{selector_text} {question}".strip()
    if (
        _EMAIL_RE.search(combined)
        or _DOMAIN_RE.search(selector_text)
        or "://" in selector_text
        or "://" in question
        or _DOMAIN_RE.search(question)
    ):
        return "domain_infrastructure"
    lowered = combined.lower()
    company_markers = (
        "company",
        "corporation",
        "registry",
        "llc",
        "ltd",
        "inc.",
        "holdings",
        "gmbh",
    )
    if any(marker in lowered for marker in company_markers):
        return "company_registry"
    return "person_username"


def _skill_payload(skill: OsintSkill) -> dict[str, Any]:
    payload = skill.model_dump(mode="json")
    payload["pack"] = list_osint_skills()["pack"]
    return payload


class _ServiceGatewayProxy:
    """Route engine gateway calls through the service's current gateway under a lock.

    Gateway reloads (MCP settings changes) swap ``service.gateway`` atomically and close
    the old process set only after in-flight calls finish, so background run threads never
    talk to a half-closed gateway or a stale process table.
    """

    def __init__(self, service: ScoutService) -> None:
        self._service = service

    def _invoke(self, method: str, *args: Any, **kwargs: Any) -> Any:
        with self._service._gateway_lock:
            return getattr(self._service.gateway, method)(*args, **kwargs)

    def connect(self) -> None:
        self._invoke("connect")

    def list_manifests(self) -> Any:
        return self._invoke("list_manifests")

    def get_manifest(self, tool_id: str) -> Any:
        return self._invoke("get_manifest", tool_id)

    def call_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        return self._invoke("call_tool", tool_id, arguments)

    def health_snapshot(self) -> Any:
        return self._invoke("health_snapshot")

    def close(self) -> None:
        return None


class ScoutService:
    def __init__(
        self,
        *,
        data_dir: str | Path | None = None,
        provider: LLMProvider | None = None,
        gateway: MCPGateway | None = None,
        mcp_config_path: str | Path | None = None,
        token: str | None = None,
    ) -> None:
        default_dir = Path.home() / ".local" / "share" / "scout"
        resolved = data_dir or os.environ.get("SCOUT_DATA_DIR") or default_dir
        self.data_dir = Path(resolved).expanduser().resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.provider_store = ProviderConfigStore(self.data_dir)
        self.manager = StoreManager(self.data_dir)
        self.watchlist_store = WatchlistStore(self.data_dir)
        mcp_path: Path | None
        if mcp_config_path is not None:
            mcp_path = Path(mcp_config_path)
        elif os.environ.get("SCOUT_MCP_CONFIG"):
            mcp_path = Path(os.environ["SCOUT_MCP_CONFIG"])
        else:
            mcp_path = None
        self._gateway_lock = threading.RLock()
        self._reload_lock = threading.Lock()
        self.mcp_config_store = MCPConfigStore(self.data_dir, env_config_path=mcp_path)
        configs = self.mcp_config_store.load()
        if provider is not None:
            self.provider: LLMProvider = provider
        else:
            selected_provider = provider_from_env()
            if isinstance(selected_provider, DemoProvider) and any(
                config.id == "web" for config in configs
            ):
                from ..providers.web_local import WebLocalProvider

                selected_provider = WebLocalProvider()
            self.provider = selected_provider
        self.gateway: Any = gateway if gateway is not None else MCPGateway(configs)
        self.policy = PolicyEngine()
        self.redactor = Redactor.from_env()
        self.retention_policy = (
            os.environ.get("SCOUT_RETENTION_POLICY", "local-case").strip() or "local-case"
        )
        self.retention_ttl_days = self._optional_int_env("SCOUT_RETENTION_DAYS")
        self.diagnostics = LocalDiagnostics(self.data_dir / "logs" / "scout.jsonl")
        self._threads: dict[str, threading.Thread] = {}
        self._thread_lock = threading.Lock()
        self.token = token or self._load_or_create_token()
        self.team = TeamManager(self.data_dir, self.token)
        self.benchmark_results_path = self.data_dir / "benchmark_results.json"
        self.live_benchmark_results_path = self.data_dir / "benchmark_live_results.json"
        self._watchlist_lock = threading.RLock()
        self._watchlist_scheduler_lock = threading.Lock()
        self._watchlist_scheduler_stop = threading.Event()
        self._watchlist_scheduler_thread: threading.Thread | None = None
        self.watchlist_scheduler_interval = self._optional_positive_float_env(
            "SCOUT_WATCHLIST_INTERVAL_SECONDS"
        )
        self._data_lock_fd: int | None = self._acquire_data_lock()
        if self._data_lock_fd is not None:
            self._recover_interrupted_runs()
            self._recover_watchlist_runs()
        if self.watchlist_scheduler_interval is not None:
            self.start_watchlist_scheduler(self.watchlist_scheduler_interval)

    def _acquire_data_lock(self) -> int | None:
        """Take a non-blocking lock so only one process recovers/mutates runs."""
        lock_path = self.data_dir / ".scout.lock"
        try:
            fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        except OSError:
            return None
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            return None
        return fd

    def _recover_interrupted_runs(self) -> None:
        """Mark background runs left RUNNING by a previous process as failed."""
        for case in self.manager.list_cases():
            try:
                store = self.manager.get_store(case.id)
                for run in store.list_runs():
                    if run.status is not RunStatus.RUNNING:
                        continue
                    run.status = RunStatus.FAILED
                    run.error = "interrupted by server restart"
                    run.ended_at = utc_now()
                    store.save_run(run)
                    store.append_event(
                        EventType.RUN_COMPLETED,
                        Actor.SYSTEM,
                        {
                            "run_id": run.id,
                            "status": "failed",
                            "error": run.error,
                        },
                        run_id=run.id,
                    )
            except Exception:
                continue

    def _load_or_create_token(self) -> str:
        token_path = self.data_dir / "api_token"
        if token_path.exists():
            existing = token_path.read_text(encoding="utf-8").strip()
            if existing:
                return existing
        token = secrets.token_urlsafe(32)
        token_path.write_text(token + "\n", encoding="utf-8")
        try:
            token_path.chmod(0o600)
        except OSError:
            pass
        return token

    def close(self) -> None:
        self.stop_watchlist_scheduler()
        with self._gateway_lock:
            self.gateway.close()
        if self._data_lock_fd is not None:
            fd = self._data_lock_fd
            self._data_lock_fd = None
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass

    # ------------------------------------------------------------------- MCP UI

    def get_mcp_config(self) -> dict[str, Any]:
        with self._gateway_lock:
            gateway = self.gateway
        return {
            "config_path": str(self.mcp_config_store.path),
            "using_ui_file": self.mcp_config_store.path.exists(),
            "env_config_path": (
                str(self.mcp_config_store.env_config_path)
                if self.mcp_config_store.env_config_path is not None
                else None
            ),
            "servers": self.mcp_config_store.public_configs(),
            "templates": [template.model_dump(mode="json") for template in mcp_templates()],
            "health": gateway.health_snapshot(),
        }

    def reload_gateway(self) -> dict[str, Any]:
        with self._reload_lock:
            configs = self.mcp_config_store.load()
            new_gateway = MCPGateway(configs)
            try:
                new_gateway.connect()
            except ToolGatewayError as exc:
                new_gateway.close()
                raise ValueError(f"MCP reload failed: {exc}") from exc
            with self._gateway_lock:
                old_gateway = self.gateway
                self.gateway = new_gateway
            old_gateway.close()
            self.diagnostics.log(
                "info",
                "mcp_gateway_reloaded",
                server_count=len(configs),
                tool_count=len(new_gateway.list_manifests()),
            )
            return self.get_mcp_config()

    def save_mcp_server(self, config: MCPServerConfig) -> dict[str, Any]:
        validate_config_for_api(config)
        self.mcp_config_store.upsert(config)
        self.diagnostics.log(
            "info",
            "mcp_server_saved",
            server_id=config.id,
            sandbox=config.sandbox.value,
            tool_count=len(config.tool_overrides),
        )
        return self.reload_gateway()

    def delete_mcp_server(self, server_id: str) -> dict[str, Any]:
        self.mcp_config_store.delete(server_id)
        self.diagnostics.log("info", "mcp_server_deleted", server_id=server_id)
        return self.reload_gateway()

    def test_mcp_server(
        self,
        *,
        config: MCPServerConfig | None = None,
        server_id: str | None = None,
    ) -> dict[str, Any]:
        target = config
        if target is None:
            if not server_id:
                raise ValueError("provide config or server_id")
            configs = self.mcp_config_store.load()
            target = next((item for item in configs if item.id == server_id), None)
            if target is None:
                raise KeyError(f"MCP server not found: {server_id}")
        else:
            validate_config_for_api(target)
        result = test_server_config(target)
        self.diagnostics.log(
            "info",
            "mcp_server_tested",
            server_id=target.id,
            ok=result["ok"],
            tool_count=len(result["tools"]),
        )
        return result

    # ------------------------------------------------------------------ config

    @staticmethod
    def _provider_mode(provider: LLMProvider) -> str:
        if provider.name == "demo" and isinstance(provider, DemoProvider):
            return "demo"
        if provider.name == "web-local":
            return "local-web-planner"
        return "configured"

    def _active_provider_info(self) -> dict[str, Any]:
        default_id = self.provider_store.default_profile_id()
        try:
            provider, _ = self.get_provider_profile(default_id)
        except Exception as exc:
            return {
                "name": self.provider.name,
                "provider_label": provider_label_from_provider(self.provider),
                "model": self.provider.model,
                "mode": "unconfigured",
                "capabilities": self.provider.capabilities.model_dump(mode="json"),
                "error": str(exc),
            }
        return {
            "name": provider.name,
            "provider_label": provider_label_from_provider(provider),
            "model": provider.model,
            "mode": self._provider_mode(provider),
            "capabilities": provider.capabilities.model_dump(mode="json"),
        }

    def get_config(self) -> dict[str, Any]:
        try:
            tools = [manifest.model_dump(mode="json") for manifest in self.gateway.list_manifests()]
            tool_error: str | None = None
        except ToolGatewayError as exc:
            tools = []
            tool_error = str(exc)
        return {
            "project": {"name": "Scout AI / ScoutOSINT", "schema_version": SCHEMA_VERSION},
            "provider": self._active_provider_info(),
            "provider_profiles": self.provider_store.public_profiles(),
            "default_provider_profile": self.provider_store.default_profile_id(),
            "tools": tools,
            "tool_error": tool_error,
            "playbooks": [pb.model_dump(mode="json") for pb in list_playbooks()],
            "data_dir": str(self.data_dir),
            "retention_policy": self.retention_policy,
            "retention_ttl_days": self.retention_ttl_days,
            "redaction_presets": self.redactor.presets,
            "redaction_rules": self.redactor.rule_names,
            "local_first": True,
            "telemetry": False,
        }

    # ------------------------------------------------------------------- skills

    def list_skills(self) -> dict[str, Any]:
        return list_osint_skills()

    def get_skill(self, skill_id: str, *, format: str = "json") -> dict[str, Any] | str:
        skill = get_osint_skill(skill_id)
        fmt = format.lower()
        if fmt in {"markdown", "md"}:
            return format_skill_markdown(skill)
        if fmt != "json":
            raise ValueError(f"unknown skill format: {format}")
        return _skill_payload(skill)

    # ---------------------------------------------------------------- providers

    def list_opencode_go_models(self) -> dict[str, Any]:
        result = fetch_provider_models(
            profile_id="opencode-go",
            provider_label="OpenCode Go",
            kind="openai",
            base_url="https://opencode.ai/inference/go/openai/v1",
            api_key="",
        )
        raw_models = result.get("models")
        models: list[Any] = raw_models if isinstance(raw_models, list) else []
        self.diagnostics.log(
            "info" if models else "warning",
            "opencode_go_models_listed",
            count=len(models),
            error=result.get("error"),
        )
        return result

    def list_provider_profiles(self) -> dict[str, Any]:
        return {
            "profiles": self.provider_store.public_profiles(),
            "default_profile": self.provider_store.default_profile_id(),
            "active_provider": self._active_provider_info(),
        }

    def save_provider_profile(
        self,
        profile: ProviderProfile,
        *,
        api_key: str | None = None,
        set_default: bool = False,
    ) -> dict[str, Any]:
        self.provider_store.upsert_profile(profile, api_key=api_key, set_default=set_default)
        self.diagnostics.log(
            "info",
            "provider_profile_saved",
            profile_id=profile.id,
            kind=profile.kind,
            model=profile.model,
            api_key_provided=bool(api_key and api_key.strip()),
            set_default=set_default,
        )
        return self.list_provider_profiles()

    def delete_provider_profile(self, profile_id: str) -> dict[str, Any]:
        self.provider_store.delete_profile(profile_id)
        self.diagnostics.log("info", "provider_profile_deleted", profile_id=profile_id)
        return self.list_provider_profiles()

    def set_default_provider_profile(self, profile_id: str) -> dict[str, Any]:
        self.provider_store.set_default_profile(profile_id)
        self.diagnostics.log(
            "info",
            "provider_profile_default_set",
            profile_id=profile_id,
        )
        return self.list_provider_profiles()

    def list_provider_models(self, profile_id: str) -> dict[str, Any]:
        result = self.provider_store.list_profile_models(profile_id, default_provider=self.provider)
        self.diagnostics.log(
            "info" if not result.get("error") else "warning",
            "provider_models_listed",
            profile_id=profile_id,
            count=len(result.get("models") or []),
            error=result.get("error"),
        )
        return result

    def test_provider_profile(
        self,
        profile_id: str | None = None,
        profile: ProviderProfile | None = None,
        api_key: str | None = None,
    ) -> dict[str, Any]:
        result = self.provider_store.test_profile(
            profile_id=profile_id,
            profile=profile,
            api_key=api_key,
        )
        self.diagnostics.log(
            "info" if result.get("ok") else "warning",
            "provider_profile_tested",
            profile_id=result.get("profile_id"),
            provider=result.get("provider"),
            ok=bool(result.get("ok")),
            error=result.get("error"),
        )
        return result

    # ------------------------------------------------------------------- cases

    def create_case(
        self,
        *,
        title: str,
        question: str,
        selector: str,
        scope: str,
        authorization: str,
        retention_ttl_days: int | None = None,
    ) -> CaseRecord:
        case = self.manager.create_case(
            title=title,
            question=question,
            selector=selector,
            scope=scope,
            authorization=authorization,
            retention_ttl_days=retention_ttl_days,
        )
        self.diagnostics.log(
            "info",
            "case_created",
            case_id=case.id,
            selector=case.selector,
        )
        return case

    def list_cases(self) -> list[CaseRecord]:
        return self.manager.list_cases()

    def get_case(self, case_id: str) -> CaseRecord:
        return self.manager.get_store(case_id).get_case()

    def get_map(self, case_id: str, *, branch_id: str | None = None) -> ResearchMap:
        return self.manager.get_store(case_id).get_map(case_id, branch_id=branch_id)

    def build_dossier(self, case_id: str, *, branch_id: str | None = None) -> dict[str, Any]:
        store = self.manager.get_store(case_id)
        case = store.get_case()
        research_map = store.get_map(case_id, branch_id=branch_id)
        evidence = store.list_evidence()
        events = store.list_events()
        content: dict[str, bytes] = {}
        for record in evidence:
            if store.blobs.exists(record.blob_ref):
                try:
                    content[record.id] = store.blobs.get(record.blob_ref)
                except (OSError, ValueError):
                    continue
        return build_dossier(case, research_map, evidence, events, content)

    def list_evidence_details(self, case_id: str) -> list[dict[str, Any]]:
        store = self.manager.get_store(case_id)
        items: list[dict[str, Any]] = []
        for record in store.list_evidence():
            data = record.model_dump(mode="json")
            exists = store.blobs.exists(record.blob_ref)
            preview = ""
            if exists:
                content = store.blobs.get(record.blob_ref)
                preview = content.decode("utf-8", errors="replace")
            items.append({**data, "blob_exists": exists, "preview": preview})
        return items

    def get_evidence_detail(self, case_id: str, evidence_id: str) -> dict[str, Any]:
        store = self.manager.get_store(case_id)
        record = store.get_evidence(evidence_id)
        if record is None:
            raise KeyError(f"evidence not found: {evidence_id}")
        exists = store.blobs.exists(record.blob_ref)
        raw_text = ""
        truncated = False
        if exists:
            raw_bytes = store.blobs.get(record.blob_ref)
            decoded = raw_bytes.decode("utf-8", errors="replace")
            truncated = len(decoded) > 100_000
            raw_text = decoded[:100_000]
        return {
            **record.model_dump(mode="json"),
            "blob_exists": exists,
            "raw_text": raw_text,
            "truncated": truncated,
        }

    def get_evidence_raw(self, case_id: str, evidence_id: str) -> tuple[bytes, str]:
        store = self.manager.get_store(case_id)
        record = store.get_evidence(evidence_id)
        if record is None:
            raise KeyError(f"evidence not found: {evidence_id}")
        return store.blobs.get(record.blob_ref), record.content_type

    # -------------------------------------------------------------- attachments

    @staticmethod
    def _attachment_max_bytes() -> int:
        raw = os.environ.get("SCOUT_ATTACHMENT_MAX_BYTES", "").strip()
        if not raw:
            return 10_000_000
        try:
            value = int(raw)
        except ValueError:
            return 10_000_000
        return value if value > 0 else 10_000_000

    def add_attachment(
        self,
        case_id: str,
        filename: str,
        data: bytes,
        *,
        content_type: str | None = None,
        source: str | None = None,
        operator: str | None = None,
    ) -> AttachmentRecord:
        store = self.manager.get_store(case_id)
        max_bytes = self._attachment_max_bytes()
        if len(data) > max_bytes:
            raise ValueError(f"attachment exceeds maximum size of {max_bytes} bytes")
        safe_name = sanitize_filename(filename)
        sha256, size_bytes, blob_ref = store.blobs.put(data)
        guessed = guess_content_type(safe_name, data)
        ctype = (content_type or "").strip() or guessed
        record = AttachmentRecord(
            id=new_id("att"),
            case_id=case_id,
            filename=safe_name,
            content_type=ctype,
            size_bytes=size_bytes,
            sha256=sha256,
            blob_ref=blob_ref,
            created_by=Actor.ANALYST,
            source=source,
        )
        store.save_attachment(record)
        event_operator = operator or "analyst"
        payload: dict[str, Any] = {
            "attachment": record.model_dump(mode="json"),
            "operator": event_operator,
        }
        store.append_event(
            EventType.ATTACHMENT_STORED,
            Actor.ANALYST,
            cast(dict[str, JsonValue], payload),
        )
        self.diagnostics.log(
            "info",
            "attachment_added",
            case_id=case_id,
            attachment_id=record.id,
            filename=record.filename,
            size_bytes=record.size_bytes,
            sha256=record.sha256,
            operator=event_operator,
        )
        return record

    def list_attachments(self, case_id: str) -> list[AttachmentRecord]:
        return self.manager.get_store(case_id).list_attachments()

    def get_attachment(self, case_id: str, attachment_id: str) -> AttachmentRecord:
        store = self.manager.get_store(case_id)
        record = store.get_attachment(attachment_id)
        if record is None:
            raise KeyError(f"attachment not found: {attachment_id}")
        return record

    def get_attachment_raw(
        self, case_id: str, attachment_id: str
    ) -> tuple[bytes, AttachmentRecord]:
        store = self.manager.get_store(case_id)
        record = self.get_attachment(case_id, attachment_id)
        return store.blobs.get(record.blob_ref), record

    def analyze_attachment(
        self,
        case_id: str,
        attachment_id: str,
        *,
        sandbox_mode: str = "static",
        command: list[str] | None = None,
        timeout_seconds: float = 30.0,
        operator: str | None = None,
    ) -> dict[str, Any]:
        data, record = self.get_attachment_raw(case_id, attachment_id)
        analysis = analyze_attachment_security(
            record.filename,
            data,
            sandbox_mode=sandbox_mode,
            command=command,
            timeout_seconds=timeout_seconds,
        )
        event_operator = operator or "analyst"
        store = self.manager.get_store(case_id)
        sandbox = analysis["sandbox"]
        payload: dict[str, Any] = {
            "attachment_id": record.id,
            "risk_level": analysis["risk_level"],
            "flags": analysis["flags"],
            "sandbox_mode": sandbox["mode"],
            "sandbox_ran": sandbox["ran"],
            "sandbox_exit_code": sandbox["exit_code"],
            "operator": event_operator,
        }
        store.append_event(
            EventType.ATTACHMENT_ANALYZED,
            Actor.ANALYST,
            cast(dict[str, JsonValue], payload),
        )
        self.diagnostics.log(
            "info",
            "attachment_analyzed",
            case_id=case_id,
            attachment_id=record.id,
            risk_level=analysis["risk_level"],
            flags=analysis["flags"],
            sandbox_mode=sandbox["mode"],
            sandbox_ran=sandbox["ran"],
            operator=event_operator,
        )
        return {"attachment": record.model_dump(mode="json"), **analysis}

    # -------------------------------------------------------------------- runs

    def get_provider_profile(
        self,
        profile_id: str | None,
        *,
        model_override: str | None = None,
    ) -> tuple[LLMProvider, ProviderProfile]:
        requested = profile_id or self.provider_store.default_profile_id()
        profile = self.provider_store.get_profile(requested)
        provider = self.provider_store.build_provider(
            requested,
            default_provider=self.provider,
            model=model_override,
        )
        return provider, profile

    def create_run_record(
        self,
        case_id: str,
        *,
        mode: AutonomyMode = AutonomyMode.RESTRICTED,
        playbook: str | None = None,
        max_steps: int = 12,
        rules: list[ToolPolicyRule] | None = None,
        budget: RunBudget | None = None,
        provider_profile: str | None = None,
        model: str | None = None,
    ) -> RunRecord:
        store = self.manager.get_store(case_id)
        case = store.get_case()
        chosen_playbook = (playbook or "").strip()
        if not chosen_playbook or chosen_playbook == "auto":
            chosen_playbook = infer_playbook_name(case.selector, case.question)
        load_playbook(chosen_playbook)
        profile_id = provider_profile or self.provider_store.default_profile_id()
        provider, _ = self.get_provider_profile(profile_id, model_override=model)
        run = RunRecord(
            id=new_id("run"),
            case_id=case_id,
            playbook=chosen_playbook,
            mode=mode,
            status=RunStatus.RUNNING,
            max_steps=max_steps,
            budget=budget or RunBudget(),
            rules=rules or [],
            provider_profile=profile_id,
            provider_name=provider.name,
            model_name=provider.model,
        )
        store.save_run(run)
        return run

    def start_run(
        self,
        case_id: str,
        *,
        mode: AutonomyMode = AutonomyMode.RESTRICTED,
        playbook: str | None = None,
        max_steps: int = 12,
        rules: list[ToolPolicyRule] | None = None,
        budget: RunBudget | None = None,
        provider_profile: str | None = None,
        model: str | None = None,
        message: str | None = None,
        background: bool = False,
    ) -> RunRecord:
        run = self.create_run_record(
            case_id,
            mode=mode,
            playbook=playbook,
            max_steps=max_steps,
            rules=rules,
            budget=budget,
            provider_profile=provider_profile,
            model=model,
        )
        cleaned_message = message.strip() if isinstance(message, str) else ""
        if cleaned_message:
            store = self.manager.get_store(case_id)
            checkpoint = dict(run.checkpoint)
            checkpoint["user_message"] = cleaned_message
            run.checkpoint = checkpoint
            store.save_run(run)
            store.append_event(
                EventType.USER_MESSAGE,
                Actor.ANALYST,
                {"content": cleaned_message, "run_id": run.id},
                run_id=run.id,
            )
        self.diagnostics.log(
            "info",
            "run_started",
            case_id=case_id,
            run_id=run.id,
            mode=mode.value,
            playbook=run.playbook,
            background=background,
        )
        if background:
            self._spawn(f"run:{run.id}", lambda: self._safe_execute(case_id, run.id))
            return run
        return self._execute_run(case_id, run.id)

    def resolve_approval(
        self,
        case_id: str,
        approval_id: str,
        *,
        approved: bool,
        note: str | None = None,
        background: bool = False,
        operator: str | None = None,
    ) -> dict[str, Any]:
        store = self.manager.get_store(case_id)
        approval = store.get_approval(approval_id)
        if approval is None:
            raise KeyError(f"approval not found: {approval_id}")
        if approval.status is not ApprovalStatus.PENDING:
            raise ValueError("approval has already been resolved")
        resolved_by = operator or "analyst"
        approval = approval.model_copy(
            update={
                "status": ApprovalStatus.APPROVED if approved else ApprovalStatus.DENIED,
                "resolved_at": utc_now(),
                "resolved_by": resolved_by,
                "resolution_note": note,
            }
        )
        store.save_approval(approval)
        run = store.get_run(approval.run_id)
        pending = run.checkpoint.get("pending_action") if run else None
        pending_dict = pending if isinstance(pending, dict) else {}
        tool_call_id = str(pending_dict.get("tool_call_id") or new_id("call"))
        store.append_event(
            EventType.APPROVAL_RESOLVED,
            Actor.ANALYST,
            {
                "approval_id": approval.id,
                "approved": approved,
                "note": note,
                "run_id": approval.run_id,
                "operator": resolved_by,
            },
            run_id=approval.run_id,
        )
        if approved:
            store.append_event(
                EventType.TOOL_CALL_APPROVED,
                Actor.ANALYST,
                {
                    "approval_id": approval.id,
                    "tool_call_id": tool_call_id,
                    "tool_id": approval.tool_id,
                    "run_id": approval.run_id,
                },
                run_id=approval.run_id,
            )
        else:
            store.append_event(
                EventType.TOOL_CALL_DENIED,
                Actor.ANALYST,
                {
                    "approval_id": approval.id,
                    "tool_call_id": tool_call_id,
                    "tool_id": approval.tool_id,
                    "decision": "denied",
                    "reason": "analyst denied approval",
                    "run_id": approval.run_id,
                },
                run_id=approval.run_id,
            )
        run_after = run
        self.diagnostics.log(
            "info",
            "approval_resolved",
            case_id=case_id,
            approval_id=approval.id,
            approved=approved,
            run_id=approval.run_id,
        )
        if run is not None and run.status in {RunStatus.AWAITING_APPROVAL, RunStatus.PAUSED}:
            run_after = self.resume_run(case_id, run.id, background=background)
        return {
            "approval": approval.model_dump(mode="json"),
            "run": run_after.model_dump(mode="json") if run_after is not None else None,
        }

    def _safe_execute(self, case_id: str, run_id: str) -> RunRecord | None:
        try:
            return self._execute_run(case_id, run_id)
        except Exception as exc:
            try:
                store = self.manager.get_store(case_id)
                run = store.get_run(run_id)
                if run is not None and run.status not in {
                    RunStatus.COMPLETED,
                    RunStatus.FAILED,
                    RunStatus.CANCELLED,
                }:
                    run.status = RunStatus.FAILED
                    run.error = f"unhandled runtime error: {exc}"
                    run.ended_at = utc_now()
                    store.save_run(run)
            except Exception:
                pass
            return None
        finally:
            try:
                self._finalize_watchlist_for_run(run_id)
            except Exception as exc:
                self.diagnostics.log(
                    "error",
                    "watchlist_finalize_error",
                    case_id=case_id,
                    run_id=run_id,
                    error=str(exc),
                )

    def _execute_run(self, case_id: str, run_id: str) -> RunRecord:
        store = self.manager.get_store(case_id)
        run_record = store.get_run(run_id)
        profile_id = (
            run_record.provider_profile if run_record is not None else None
        ) or self.provider_store.default_profile_id()
        provider, _ = self.get_provider_profile(
            profile_id,
            model_override=run_record.model_name if run_record is not None else None,
        )
        engine = RunEngine(
            store,
            provider,
            cast(Any, _ServiceGatewayProxy(self)),
            self.policy,
            redactor=self.redactor,
            retention_policy=self.retention_policy,
            retention_ttl_days=self.retention_ttl_days,
        )
        started = time.monotonic()
        try:
            result = engine.execute(run_id)
        except Exception as exc:
            self.diagnostics.log(
                "error",
                "run_execution_error",
                case_id=case_id,
                run_id=run_id,
                error=str(exc),
            )
            raise
        finally:
            try:
                self._finalize_watchlist_for_run(run_id)
            except Exception as exc:
                self.diagnostics.log(
                    "error",
                    "watchlist_finalize_error",
                    case_id=case_id,
                    run_id=run_id,
                    error=str(exc),
                )
        self.diagnostics.log(
            "info",
            "run_execution_finished",
            case_id=case_id,
            run_id=run_id,
            status=result.status.value,
            duration_ms=round((time.monotonic() - started) * 1000.0, 2),
        )
        return result

    def _spawn(self, key: str, target: Any) -> None:
        def runner() -> None:
            try:
                target()
            finally:
                with self._thread_lock:
                    self._threads.pop(key, None)

        thread = threading.Thread(target=runner, daemon=True, name=f"scout-{key}")
        with self._thread_lock:
            self._threads[key] = thread
        thread.start()

    def get_run(self, case_id: str, run_id: str) -> RunRecord:
        store = self.manager.get_store(case_id)
        run = store.get_run(run_id)
        if run is None:
            raise KeyError(f"run not found: {run_id}")
        return run

    def list_runs(self, case_id: str) -> list[RunRecord]:
        return self.manager.get_store(case_id).list_runs()

    def get_run_events(
        self, case_id: str, run_id: str, *, after_seq: int = 0
    ) -> list[dict[str, Any]]:
        store = self.manager.get_store(case_id)
        return [
            event.model_dump(mode="json")
            for event in store.list_events(after_seq=after_seq, run_id=run_id)
        ]

    def get_case_events(self, case_id: str, *, after_seq: int = 0) -> list[dict[str, Any]]:
        store = self.manager.get_store(case_id)
        return [event.model_dump(mode="json") for event in store.list_events(after_seq=after_seq)]

    def pause_run(self, case_id: str, run_id: str) -> RunRecord:
        store = self.manager.get_store(case_id)
        run = self.get_run(case_id, run_id)
        if run.status not in {RunStatus.RUNNING, RunStatus.AWAITING_APPROVAL}:
            raise ValueError(f"cannot pause run in status {run.status.value}")
        run.status = RunStatus.PAUSED
        store.save_run(run)
        store.append_event(
            EventType.RUN_PAUSED,
            Actor.ANALYST,
            {"run_id": run.id},
            run_id=run.id,
        )
        return run

    def cancel_run(self, case_id: str, run_id: str) -> RunRecord:
        store = self.manager.get_store(case_id)
        run = self.get_run(case_id, run_id)
        if run.status in {RunStatus.COMPLETED, RunStatus.FAILED, RunStatus.CANCELLED}:
            return run
        pending = run.checkpoint.get("pending_action")
        pending_dict = pending if isinstance(pending, dict) else {}
        tool_call_id = str(pending_dict.get("tool_call_id") or new_id("call"))
        for approval in store.list_approvals(status=ApprovalStatus.PENDING):
            if approval.run_id != run.id:
                continue
            resolved = approval.model_copy(
                update={
                    "status": ApprovalStatus.DENIED,
                    "resolved_at": utc_now(),
                    "resolved_by": "system",
                    "resolution_note": "run cancelled",
                }
            )
            store.save_approval(resolved)
            store.append_event(
                EventType.APPROVAL_RESOLVED,
                Actor.SYSTEM,
                {
                    "approval_id": approval.id,
                    "approved": False,
                    "note": "run cancelled",
                    "run_id": run.id,
                    "operator": "system",
                },
                run_id=run.id,
            )
            store.append_event(
                EventType.TOOL_CALL_DENIED,
                Actor.SYSTEM,
                {
                    "approval_id": approval.id,
                    "tool_call_id": tool_call_id,
                    "tool_id": approval.tool_id,
                    "decision": "denied",
                    "reason": "run cancelled",
                    "run_id": run.id,
                },
                run_id=run.id,
            )
        run.status = RunStatus.CANCELLED
        run.ended_at = utc_now()
        store.save_run(run)
        store.append_event(
            EventType.RUN_CANCELLED,
            Actor.ANALYST,
            {"run_id": run.id},
            run_id=run.id,
        )
        try:
            self._finalize_watchlist_for_run(run.id)
        except Exception as exc:
            self.diagnostics.log(
                "error",
                "watchlist_finalize_error",
                case_id=case_id,
                run_id=run.id,
                error=str(exc),
            )
        return run

    def resume_run(self, case_id: str, run_id: str, *, background: bool = False) -> RunRecord:
        store = self.manager.get_store(case_id)
        run = self.get_run(case_id, run_id)
        if run.status not in {
            RunStatus.AWAITING_APPROVAL,
            RunStatus.PAUSED,
            RunStatus.RUNNING,
        }:
            raise ValueError(f"cannot resume run in status {run.status.value}")
        if run.status is RunStatus.RUNNING:
            return run
        run.status = RunStatus.RUNNING
        run.error = None
        store.save_run(run)
        store.append_event(
            EventType.RUN_RESUMED,
            Actor.ANALYST,
            {"run_id": run.id},
            run_id=run.id,
        )
        if background:
            self._spawn(f"run:{run.id}", lambda: self._safe_execute(case_id, run.id))
            return run
        return self._execute_run(case_id, run.id)

    def steer_run(
        self, case_id: str, run_id: str, note: str, *, operator: str | None = None
    ) -> RunRecord:
        store = self.manager.get_store(case_id)
        run = self.get_run(case_id, run_id)
        if run.status in {
            RunStatus.COMPLETED,
            RunStatus.FAILED,
            RunStatus.CANCELLED,
        }:
            raise ValueError(f"cannot steer a run in status {run.status.value}")
        checkpoint = dict(run.checkpoint)
        existing = checkpoint.get("steering")
        steering = list(existing) if isinstance(existing, list) else []
        steering.append({"note": note, "at": utc_now().isoformat()})
        checkpoint["steering"] = steering[-50:]
        run.checkpoint = checkpoint
        store.save_run(run)
        store.append_event(
            EventType.RUN_STEERED,
            Actor.ANALYST,
            {"run_id": run.id, "note": note, "operator": operator or "analyst"},
            run_id=run.id,
        )
        self.diagnostics.log(
            "info",
            "run_steered",
            case_id=case_id,
            run_id=run.id,
            note_length=len(note),
        )
        return run

    def fork_run(
        self,
        case_id: str,
        parent_run_id: str,
        *,
        mode: AutonomyMode | None = None,
        playbook: str | None = None,
        max_steps: int | None = None,
        budget: RunBudget | None = None,
        provider_profile: str | None = None,
    ) -> RunRecord:
        store = self.manager.get_store(case_id)
        parent = self.get_run(case_id, parent_run_id)
        parent_map = store.get_map(case_id, branch_id=parent.branch_id)
        branch_id = new_id("branch")
        profile_id = (
            provider_profile or parent.provider_profile or self.provider_store.default_profile_id()
        )
        provider, _ = self.get_provider_profile(profile_id, model_override=parent.model_name)
        run = RunRecord(
            id=new_id("run"),
            case_id=case_id,
            playbook=playbook or parent.playbook,
            mode=mode or parent.mode,
            status=RunStatus.PAUSED,
            max_steps=max_steps or parent.max_steps,
            budget=budget or parent.budget,
            rules=parent.rules,
            parent_run_id=parent.id,
            branch_id=branch_id,
            provider_profile=profile_id,
            provider_name=provider.name,
            model_name=provider.model,
        )
        store.save_run(run)
        store.append_event(
            EventType.BRANCH_FORKED,
            Actor.ANALYST,
            {
                "branch_id": branch_id,
                "parent_run_id": parent.id,
                "parent_branch_id": parent.branch_id,
                "map": parent_map.model_dump(mode="json"),
            },
            run_id=run.id,
            branch_id=branch_id,
        )
        self.diagnostics.log(
            "info",
            "run_forked",
            case_id=case_id,
            parent_run_id=parent.id,
            run_id=run.id,
            branch_id=branch_id,
        )
        return run

    def merge_run(self, case_id: str, branch_run_id: str) -> dict[str, Any]:
        store = self.manager.get_store(case_id)
        branch_run = self.get_run(case_id, branch_run_id)
        if branch_run.branch_id is None:
            raise ValueError("run is not a branch run")
        branch_map = store.get_map(case_id, branch_id=branch_run.branch_id)
        main_map = store.get_map(case_id)
        main_nodes = {node.id: node for node in main_map.nodes}
        main_edges = {edge.id: edge for edge in main_map.edges}
        added_nodes = 0
        updated_nodes = 0
        added_edges = 0
        updated_edges = 0
        for node in branch_map.nodes:
            existing = main_nodes.get(node.id)
            node_data = node.model_dump(mode="json")
            if existing is None:
                store.append_event(
                    EventType.NODE_ADDED,
                    Actor.ANALYST,
                    {
                        "node": node_data,
                        "source_branch_id": branch_run.branch_id,
                    },
                )
                added_nodes += 1
            elif existing.model_dump(mode="json") != node_data:
                store.append_event(
                    EventType.NODE_UPDATED,
                    Actor.ANALYST,
                    {
                        "node": node_data,
                        "source_branch_id": branch_run.branch_id,
                    },
                )
                updated_nodes += 1
        for edge in branch_map.edges:
            existing_edge = main_edges.get(edge.id)
            edge_data = edge.model_dump(mode="json")
            if existing_edge is None:
                store.append_event(
                    EventType.EDGE_ADDED,
                    Actor.ANALYST,
                    {
                        "edge": edge_data,
                        "source_branch_id": branch_run.branch_id,
                    },
                )
                added_edges += 1
            elif existing_edge.model_dump(mode="json") != edge_data:
                store.append_event(
                    EventType.EDGE_ADDED,
                    Actor.ANALYST,
                    {
                        "edge": edge_data,
                        "source_branch_id": branch_run.branch_id,
                    },
                )
                updated_edges += 1
        summary: dict[str, Any] = {
            "branch_run_id": branch_run.id,
            "branch_id": branch_run.branch_id,
            "parent_run_id": branch_run.parent_run_id,
            "added_nodes": added_nodes,
            "updated_nodes": updated_nodes,
            "added_edges": added_edges,
            "updated_edges": updated_edges,
        }
        store.append_event(EventType.BRANCH_MERGED, Actor.ANALYST, summary)
        self.diagnostics.log(
            "info",
            "run_merged",
            case_id=case_id,
            branch_run_id=branch_run.id,
            branch_id=branch_run.branch_id,
            added_nodes=added_nodes,
            updated_nodes=updated_nodes,
        )
        return {
            **summary,
            "map": store.get_map(case_id).model_dump(mode="json"),
        }

    def replay_run(self, case_id: str, run_id: str) -> dict[str, Any]:
        store = self.manager.get_store(case_id)
        run = self.get_run(case_id, run_id)
        replay = store.replay_run(run_id)
        replay["run"] = run.model_dump(mode="json")
        replay["map"] = store.get_map(case_id, branch_id=run.branch_id).model_dump(mode="json")
        return replay

    def diff_runs(self, case_id: str, run_a: str, run_b: str) -> dict[str, Any]:
        store = self.manager.get_store(case_id)
        a = self.get_run(case_id, run_a)
        b = self.get_run(case_id, run_b)
        counts_a = Counter(e.type.value for e in store.list_events(run_id=run_a))
        counts_b = Counter(e.type.value for e in store.list_events(run_id=run_b))
        all_types = sorted(set(counts_a) | set(counts_b))
        return {
            "run_a": {"id": a.id, "status": a.status.value, "mode": a.mode.value},
            "run_b": {"id": b.id, "status": b.status.value, "mode": b.mode.value},
            "event_counts": {
                event_type: {
                    "run_a": counts_a.get(event_type, 0),
                    "run_b": counts_b.get(event_type, 0),
                    "delta": counts_b.get(event_type, 0) - counts_a.get(event_type, 0),
                }
                for event_type in all_types
            },
        }

    # --------------------------------------------------------------- approvals

    def list_approvals(
        self, case_id: str, status: ApprovalStatus | None = None
    ) -> list[ApprovalRecord]:
        return self.manager.get_store(case_id).list_approvals(status=status)

    # --------------------------------------------------------------- decisions

    def decide_finding(
        self,
        case_id: str,
        finding_id: str,
        *,
        decision: str,
        note: str | None = None,
        operator: str | None = None,
    ) -> dict[str, Any]:
        store = self.manager.get_store(case_id)
        research_map = store.get_map(case_id)
        node = next((n for n in research_map.nodes if n.id == finding_id), None)
        if node is None:
            raise KeyError(f"node not found: {finding_id}")
        if not isinstance(node, FindingNode):
            raise ValueError("only findings can receive confirm/reject/needs_review decisions")
        status_by_decision = {
            "confirm": FindingStatus.CONFIRMED,
            "reject": FindingStatus.REJECTED,
            "needs_review": FindingStatus.NEEDS_REVIEW,
        }
        if decision not in status_by_decision:
            raise ValueError(f"unknown decision: {decision}")
        new_status = status_by_decision[decision]
        updated = FindingNode.model_validate(
            {
                **node.model_dump(mode="json"),
                "status": new_status.value,
                "analyst_note": note if note is not None else node.analyst_note,
            }
        )
        store.append_event(
            EventType.NODE_UPDATED,
            Actor.ANALYST,
            {"node": updated.model_dump(mode="json")},
        )
        store.append_event(
            EventType.ANALYST_DECISION,
            Actor.ANALYST,
            {
                "node_id": updated.id,
                "decision": decision,
                "status": new_status.value,
                "note": note,
                "operator": operator or "analyst",
            },
        )
        if new_status is FindingStatus.CONFIRMED:
            store.append_event(
                EventType.FINDING_CONFIRMED,
                Actor.ANALYST,
                {
                    "finding_id": updated.id,
                    "evidence_ids": cast(JsonValue, updated.evidence_ids),
                },
            )
        elif new_status is FindingStatus.REJECTED:
            store.append_event(
                EventType.FINDING_REJECTED,
                Actor.ANALYST,
                {"finding_id": updated.id, "note": note},
            )
        self.diagnostics.log(
            "info",
            "finding_decision",
            case_id=case_id,
            finding_id=updated.id,
            decision=decision,
        )
        return {
            "node": updated.model_dump(mode="json"),
            "map": store.get_map(case_id).model_dump(mode="json"),
        }

    # ------------------------------------------------------------------ report

    def suggest_identity_candidates(
        self,
        case_id: str,
        *,
        branch_id: str | None = None,
        threshold: float = 0.35,
        matcher: IdentityMatcher | None = None,
    ) -> dict[str, Any]:
        store = self.manager.get_store(case_id)
        research_map = store.get_map(case_id, branch_id=branch_id)
        entities = [node for node in research_map.nodes if isinstance(node, EntityNode)]
        active_matcher = matcher or get_identity_matcher_from_env()
        raw_candidates = active_matcher.suggest(entities, threshold=threshold)
        existing_pairs: set[frozenset[str]] = set()
        for edge in research_map.edges:
            if edge.kind is EdgeKind.SAME_AS:
                existing_pairs.add(frozenset({edge.source_id, edge.target_id}))
        candidates = [
            candidate.model_dump(mode="json")
            for candidate in raw_candidates
            if frozenset({candidate.source_id, candidate.target_id}) not in existing_pairs
        ]
        return {
            "case_id": case_id,
            "branch_id": branch_id,
            "matcher": active_matcher.name,
            "threshold": threshold,
            "entity_count": len(entities),
            "candidates": candidates,
        }

    def propose_same_as_link(
        self,
        case_id: str,
        source_id: str,
        target_id: str,
        *,
        rationale: str | None = None,
        score: float | None = None,
        operator: str | None = None,
    ) -> dict[str, Any]:
        store = self.manager.get_store(case_id)
        research_map = store.get_map(case_id)
        nodes_by_id = {node.id: node for node in research_map.nodes}
        source = nodes_by_id.get(source_id)
        target = nodes_by_id.get(target_id)
        if not isinstance(source, EntityNode) or not isinstance(target, EntityNode):
            raise KeyError("same_as requires two existing entity node ids")
        if source_id == target_id:
            raise ValueError("cannot link an entity to itself")
        for edge in research_map.edges:
            if edge.kind is EdgeKind.SAME_AS and {
                edge.source_id,
                edge.target_id,
            } == {source_id, target_id}:
                raise ValueError("same_as candidate already exists for these entities")
        edge = ResearchEdge(
            id=new_id("edge"),
            case_id=case_id,
            created_by=Actor.ANALYST,
            kind=EdgeKind.SAME_AS,
            source_id=source_id,
            target_id=target_id,
            note=rationale,
            same_as_status=SameAsStatus.CANDIDATE,
        )
        payload: dict[str, Any] = {
            "edge": edge.model_dump(mode="json"),
            "operator": operator or "analyst",
        }
        if score is not None:
            payload["score"] = score
        store.append_event(
            EventType.EDGE_ADDED,
            Actor.ANALYST,
            cast(dict[str, JsonValue], payload),
        )
        self.diagnostics.log(
            "info",
            "identity_edge_proposed",
            case_id=case_id,
            edge_id=edge.id,
            source_id=source_id,
            target_id=target_id,
        )
        return {
            "edge": edge.model_dump(mode="json"),
            "map": store.get_map(case_id).model_dump(mode="json"),
        }

    def decide_edge(
        self,
        case_id: str,
        edge_id: str,
        *,
        decision: str,
        note: str | None = None,
        operator: str | None = None,
    ) -> dict[str, Any]:
        store = self.manager.get_store(case_id)
        research_map = store.get_map(case_id)
        edge = next((item for item in research_map.edges if item.id == edge_id), None)
        if edge is None:
            raise KeyError(f"edge not found: {edge_id}")
        if edge.kind is not EdgeKind.SAME_AS:
            raise ValueError("only same_as identity edges support analyst decisions")
        status_by_decision = {
            "confirm": SameAsStatus.CONFIRMED,
            "reject": SameAsStatus.REJECTED,
            "needs_review": SameAsStatus.CANDIDATE,
            "candidate": SameAsStatus.CANDIDATE,
        }
        if decision not in status_by_decision:
            raise ValueError(f"unknown edge decision: {decision}")
        new_status = status_by_decision[decision]
        updated = ResearchEdge.model_validate(
            {
                **edge.model_dump(mode="json"),
                "same_as_status": new_status.value,
                "note": note if note is not None else edge.note,
            }
        )
        store.append_event(
            EventType.EDGE_UPDATED,
            Actor.ANALYST,
            {"edge": updated.model_dump(mode="json")},
        )
        store.append_event(
            EventType.ANALYST_DECISION,
            Actor.ANALYST,
            {
                "edge_id": updated.id,
                "decision": decision,
                "status": new_status.value,
                "note": note,
                "operator": operator or "analyst",
            },
        )
        self.diagnostics.log(
            "info",
            "identity_edge_decision",
            case_id=case_id,
            edge_id=updated.id,
            decision=decision,
        )
        return {
            "edge": updated.model_dump(mode="json"),
            "map": store.get_map(case_id).model_dump(mode="json"),
        }

    # ------------------------------------------------------------ link chart

    def add_entity(
        self,
        case_id: str,
        *,
        name: str,
        entity_type: str | EntityType = EntityType.OTHER,
        identifiers: list[str] | None = None,
        notes: str | None = None,
        attributes: dict[str, JsonValue] | None = None,
        username: str | None = None,
        email: str | None = None,
        phone: str | None = None,
        organization: str | None = None,
        location: str | None = None,
        profile_url: str | None = None,
        photo_url: str | None = None,
        avatar_url: str | None = None,
        platforms: list[str] | None = None,
        status: str | EntityStatus | None = None,
        confidence: float | None = None,
        evidence_ids: list[str] | None = None,
        operator: str | None = None,
    ) -> dict[str, Any]:
        store = self.manager.get_store(case_id)
        cleaned_name = name.strip()
        if not cleaned_name:
            raise ValueError("entity name must not be empty")
        try:
            parsed_type = (
                entity_type if isinstance(entity_type, EntityType) else EntityType(str(entity_type))
            )
        except ValueError as exc:
            raise ValueError(f"unknown entity_type: {entity_type}") from exc
        parsed_status: EntityStatus | None
        if status is None or (isinstance(status, str) and not status.strip()):
            parsed_status = None
        elif isinstance(status, EntityStatus):
            parsed_status = status
        else:
            try:
                parsed_status = EntityStatus(str(status).strip().lower())
            except ValueError as exc:
                raise ValueError(f"unknown entity status: {status}") from exc
        clean_identifiers: list[str] = []
        for item in identifiers or []:
            value = str(item).strip()
            if value and value not in clean_identifiers:
                clean_identifiers.append(value)
        clean_platforms: list[str] = []
        for item in platforms or []:
            value = str(item).strip()
            if value and value not in clean_platforms:
                clean_platforms.append(value)
        research_map = store.get_map(case_id)
        nodes_by_id = {node.id: node for node in research_map.nodes}
        clean_evidence: list[str] = []
        for item in evidence_ids or []:
            evidence_id = str(item).strip()
            if not evidence_id or evidence_id in clean_evidence:
                continue
            node = nodes_by_id.get(evidence_id)
            if not isinstance(node, EvidenceNode):
                raise ValueError(f"evidence node not found: {evidence_id}")
            clean_evidence.append(evidence_id)
        effective_photo_url = photo_url if photo_url not in (None, "") else avatar_url
        node = EntityNode(
            id=new_id("ent"),
            case_id=case_id,
            created_by=Actor.ANALYST,
            kind="entity",
            entity_type=parsed_type,
            name=cleaned_name,
            identifiers=clean_identifiers,
            attributes=dict(attributes or {}),
            notes=notes.strip() if isinstance(notes, str) and notes.strip() else None,
            username=username,
            email=email,
            phone=phone,
            organization=organization,
            location=location,
            profile_url=profile_url,
            photo_url=effective_photo_url,
            platforms=clean_platforms,
            status=parsed_status,
            confidence=confidence,
            evidence_ids=clean_evidence,
        )
        store.append_event(
            EventType.NODE_ADDED,
            Actor.ANALYST,
            {
                "node": node.model_dump(mode="json"),
                "operator": operator or "analyst",
                "origin": "link_chart",
            },
        )
        self.diagnostics.log(
            "info",
            "link_chart_entity_added",
            case_id=case_id,
            entity_id=node.id,
            entity_type=parsed_type.value,
        )
        return {
            "node": node.model_dump(mode="json"),
            "map": store.get_map(case_id).model_dump(mode="json"),
        }

    def add_relationship(
        self,
        case_id: str,
        *,
        source_id: str,
        target_id: str,
        kind: str | EdgeKind,
        note: str | None = None,
        evidence_ids: list[str] | None = None,
        confidence: float | None = None,
        operator: str | None = None,
    ) -> dict[str, Any]:
        store = self.manager.get_store(case_id)
        research_map = store.get_map(case_id)
        nodes_by_id = {node.id: node for node in research_map.nodes}
        if source_id not in nodes_by_id:
            raise KeyError(f"source node not found: {source_id}")
        if target_id not in nodes_by_id:
            raise KeyError(f"target node not found: {target_id}")
        if source_id == target_id:
            raise ValueError("cannot relate a node to itself")
        try:
            parsed_kind = kind if isinstance(kind, EdgeKind) else EdgeKind(str(kind))
        except ValueError as exc:
            raise ValueError(f"unknown relationship kind: {kind}") from exc
        if parsed_kind not in RELATIONSHIP_EDGE_KINDS:
            raise ValueError(f"edge kind {parsed_kind.value!r} is not a relationship kind")
        clean_evidence: list[str] = []
        for item in evidence_ids or []:
            evidence_id = str(item).strip()
            if not evidence_id or evidence_id in clean_evidence:
                continue
            node = nodes_by_id.get(evidence_id)
            if not isinstance(node, EvidenceNode):
                raise ValueError(f"evidence node not found: {evidence_id}")
            clean_evidence.append(evidence_id)
        same_as_status = SameAsStatus.CANDIDATE if parsed_kind is EdgeKind.SAME_AS else None
        edge = ResearchEdge(
            id=new_id("edge"),
            case_id=case_id,
            created_by=Actor.ANALYST,
            kind=parsed_kind,
            source_id=source_id,
            target_id=target_id,
            note=note.strip() if isinstance(note, str) and note.strip() else None,
            same_as_status=same_as_status,
            confidence=confidence,
            evidence_ids=clean_evidence,
        )
        store.append_event(
            EventType.EDGE_ADDED,
            Actor.ANALYST,
            {
                "edge": edge.model_dump(mode="json"),
                "operator": operator or "analyst",
                "origin": "link_chart",
            },
        )
        self.diagnostics.log(
            "info",
            "link_chart_relationship_added",
            case_id=case_id,
            edge_id=edge.id,
            kind=parsed_kind.value,
            source_id=source_id,
            target_id=target_id,
        )
        return {
            "edge": edge.model_dump(mode="json"),
            "map": store.get_map(case_id).model_dump(mode="json"),
        }

    def build_link_chart(
        self,
        case_id: str,
        *,
        branch_id: str | None = None,
    ) -> dict[str, Any]:
        store = self.manager.get_store(case_id)
        case = store.get_case()
        research_map = store.get_map(case_id, branch_id=branch_id)
        evidence = store.list_evidence()
        return build_link_chart_data(case, research_map, evidence)

    def build_report(
        self,
        case_id: str,
        *,
        record_event: bool = False,
        branch_id: str | None = None,
    ) -> dict[str, Any]:
        store = self.manager.get_store(case_id)
        builder = ReportBuilder(store, branch_id=branch_id)
        report = builder.build()
        if record_event:
            store.append_event(
                EventType.REPORT_GENERATED,
                Actor.ANALYST,
                {
                    "report_id": report["id"],
                    "summary": report["summary"],
                    "stop_reason": "manual",
                },
            )
        return report

    # ---------------------------------------------------------- export/import

    def export_case(self, case_id: str, *, redact_evidence: bool = False) -> bytes:
        return self.manager.export_case(case_id, redact_evidence=redact_evidence)

    def import_case(self, bundle: bytes) -> CaseRecord:
        return self.manager.import_case(bundle)

    @staticmethod
    def _optional_int_env(name: str) -> int | None:
        raw = os.environ.get(name, "").strip()
        if not raw:
            return None
        try:
            return max(0, int(raw))
        except ValueError:
            return None

    # --------------------------------------------------------------- retention

    def prune_expired(
        self,
        *,
        case_id: str | None = None,
        now: datetime | None = None,
        dry_run: bool = False,
        operator: str | None = None,
    ) -> dict[str, Any]:
        cutoff = now or datetime.now(UTC)
        if cutoff.tzinfo is None:
            cutoff = cutoff.replace(tzinfo=UTC)
        if case_id is not None:
            stores = [(case_id, self.manager.get_store(case_id))]
        else:
            stores = []
            for case in self.manager.list_cases():
                stores.append((case.id, self.manager.get_store(case.id)))
        candidates: list[dict[str, Any]] = []
        pruned = 0
        blobs_deleted = 0
        bytes_freed = 0
        for cid, store in stores:
            case = store.get_case()
            ttl_days = (
                case.retention_ttl_days
                if case.retention_ttl_days is not None
                else self.retention_ttl_days
            )
            records = store.list_evidence()
            blob_refs_in_use = Counter(record.blob_ref for record in records)
            expired: list[Any] = []
            for record in records:
                expires_at = record.expires_at
                if expires_at is None and ttl_days is not None:
                    expires_at = record.retrieved_at + timedelta(days=ttl_days)
                if expires_at is not None and expires_at <= cutoff:
                    expired.append((record, expires_at))
            for record, expires_at in expired:
                item = {
                    "case_id": cid,
                    "evidence_id": record.id,
                    "sha256": record.sha256,
                    "blob_ref": record.blob_ref,
                    "expires_at": expires_at.isoformat(),
                    "size_bytes": record.size_bytes,
                }
                candidates.append(item)
                if dry_run:
                    continue
                store.append_event(
                    EventType.EVIDENCE_PRUNED,
                    Actor.ANALYST,
                    {
                        "evidence_id": record.id,
                        "sha256": record.sha256,
                        "blob_ref": record.blob_ref,
                        "expires_at": expires_at.isoformat(),
                        "reason": "retention_expired",
                        "operator": operator or "analyst",
                    },
                )
                store.delete_evidence(record.id)
                pruned += 1
                blob_refs_in_use[record.blob_ref] -= 1
                if blob_refs_in_use[record.blob_ref] <= 0:
                    if store.blobs.delete(record.blob_ref):
                        blobs_deleted += 1
                        bytes_freed += record.size_bytes
        if not dry_run:
            self.diagnostics.log(
                "info",
                "retention_prune",
                pruned=pruned,
                blobs_deleted=blobs_deleted,
                bytes_freed=bytes_freed,
                operator=operator or "analyst",
            )
        return {
            "dry_run": dry_run,
            "cutoff": cutoff.isoformat(),
            "candidate_count": len(candidates),
            "pruned": pruned,
            "blobs_deleted": blobs_deleted,
            "bytes_freed": bytes_freed,
            "candidates": candidates,
        }

    # --------------------------------------------------------------- benchmarks

    def run_benchmark(self) -> dict[str, Any]:
        from ..benchmarks.runner import run_benchmark

        result = run_benchmark()
        self.benchmark_results_path.write_text(
            json.dumps(result, indent=2, sort_keys=True), encoding="utf-8"
        )
        self.diagnostics.log(
            "info",
            "benchmark_completed",
            task_count=len(result.get("tasks", [])),
            metrics=result.get("metrics", {}),
        )
        return result

    def latest_benchmark_results(self) -> dict[str, Any] | None:
        if not self.benchmark_results_path.exists():
            return None
        data = json.loads(self.benchmark_results_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None

    def run_live_benchmark(self) -> dict[str, Any]:
        from ..benchmarks.live import run_live_benchmark

        configs = self.mcp_config_store.load()
        result = run_live_benchmark(
            data_dir=self.data_dir,
            provider=self.provider,
            configs=configs,
            cache_dir=self.data_dir / "benchmarks" / "live_cache",
            use_cache=True,
        )
        self.live_benchmark_results_path.write_text(
            json.dumps(result, indent=2, sort_keys=True), encoding="utf-8"
        )
        self.diagnostics.log(
            "info",
            "live_benchmark_completed",
            task_count=len(result.get("tasks", [])),
            metrics=result.get("metrics", {}),
            tools_source=result.get("tools_source"),
        )
        return result

    def latest_live_benchmark_results(self) -> dict[str, Any] | None:
        if not self.live_benchmark_results_path.exists():
            return None
        data = json.loads(self.live_benchmark_results_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None

    # ---------------------------------------------------------------- watchlists

    @staticmethod
    def _optional_positive_float_env(name: str) -> float | None:
        raw = os.environ.get(name, "").strip()
        if not raw:
            return None
        try:
            value = float(raw)
        except ValueError:
            return None
        if not math.isfinite(value) or value <= 0:
            return None
        return value

    @property
    def watchlist_scheduler_running(self) -> bool:
        thread = self._watchlist_scheduler_thread
        return thread is not None and thread.is_alive()

    def _watchlist_validated(self, record: WatchlistRecord) -> WatchlistRecord:
        name = validate_watchlist_name(record.name)
        selector = validate_watchlist_selector(record.selector)
        question = validate_watchlist_question(record.question)
        playbook = record.playbook.strip()
        if playbook != "auto":
            try:
                load_playbook(playbook)
            except KeyError as exc:
                raise ValueError(f"unknown playbook: {playbook}") from exc
            except ValueError as exc:
                raise ValueError(f"invalid playbook: {playbook}") from exc
        if record.scope is not None:
            scope = record.scope.strip()
            if not scope:
                raise ValueError("scope must not be empty")
        else:
            scope = None
        if record.authorization is not None:
            authorization = record.authorization.strip()
            if not authorization:
                raise ValueError("authorization must not be empty")
        else:
            authorization = None
        if record.provider_profile is not None:
            try:
                self.provider_store.get_profile(record.provider_profile)
            except KeyError as exc:
                raise ValueError(f"unknown provider profile: {record.provider_profile}") from exc
        if record.model is not None and any(
            ord(char) < 32 or ord(char) == 127 for char in record.model
        ):
            raise ValueError("model must not contain control characters")
        return record.model_copy(
            update={
                "name": name,
                "selector": selector,
                "question": question,
                "playbook": playbook,
                "scope": scope,
                "authorization": authorization,
            }
        )

    def create_watchlist(
        self,
        *,
        name: str | None = None,
        title: str | None = None,
        selector: str,
        question: str,
        playbook: str = "auto",
        mode: AutonomyMode = AutonomyMode.RESTRICTED,
        scope: str | None = None,
        authorization: str | None = None,
        provider_profile: str | None = None,
        model: str | None = None,
        max_steps: int = 12,
        budget: RunBudget | None = None,
        interval_seconds: int | None = None,
        enabled: bool = True,
    ) -> WatchlistRecord:
        resolved_name = name if name is not None else title
        if resolved_name is None:
            raise ValueError("watchlist name is required")
        now = utc_now()
        record = WatchlistRecord(
            id=new_id("watch"),
            name=resolved_name,
            selector=selector,
            question=question,
            playbook=playbook,
            mode=mode,
            scope=scope,
            authorization=authorization,
            provider_profile=provider_profile,
            model=model,
            max_steps=max_steps,
            budget=budget,
            interval_seconds=interval_seconds,
            enabled=enabled,
            created_at=now,
            updated_at=now,
        )
        record = self._watchlist_validated(record)
        with self._watchlist_lock:
            self.watchlist_store.save_watchlist(record)
        self.diagnostics.log(
            "info",
            "watchlist_created",
            watchlist_id=record.id,
            selector=record.selector,
            enabled=record.enabled,
            mode=record.mode.value,
        )
        return record

    def list_watchlists(self) -> list[WatchlistRecord]:
        return self.watchlist_store.list_watchlists()

    def get_watchlist(self, watchlist_id: str) -> WatchlistRecord:
        return self.watchlist_store.get_watchlist(watchlist_id)

    def update_watchlist(self, watchlist_id: str, **fields: Any) -> WatchlistRecord:
        patch = dict(fields)
        if "title" in patch:
            title_value = patch.pop("title")
            if "name" not in patch:
                patch["name"] = title_value
        allowed = {
            "name",
            "selector",
            "question",
            "playbook",
            "mode",
            "scope",
            "authorization",
            "provider_profile",
            "model",
            "max_steps",
            "budget",
            "interval_seconds",
            "enabled",
        }
        unknown = sorted(set(patch) - allowed)
        if unknown:
            raise ValueError(f"unknown watchlist fields: {', '.join(unknown)}")
        required = {
            "name",
            "selector",
            "question",
            "playbook",
            "mode",
            "max_steps",
            "enabled",
        }
        for key in required:
            if key in patch and patch[key] is None:
                raise ValueError(f"{key} cannot be null")
        with self._watchlist_lock:
            existing = self.watchlist_store.get_watchlist(watchlist_id)
            data = existing.model_dump(mode="python")
            data.update(patch)
            candidate = WatchlistRecord.model_validate(data)
            candidate = self._watchlist_validated(candidate)
            target_changed = (
                candidate.selector != existing.selector or candidate.question != existing.question
            )
            updates: dict[str, Any] = {"updated_at": utc_now()}
            if target_changed:
                updates.update(
                    {
                        "last_case_id": None,
                        "last_run_id": None,
                        "last_run_status": None,
                        "last_error": None,
                        "last_checked_at": None,
                        "last_fingerprint": None,
                        "last_change_summary": None,
                    }
                )
                candidate = candidate.model_copy(update=updates)
            else:
                candidate = candidate.model_copy(update=updates)
            self.watchlist_store.save_watchlist(candidate)
        self.diagnostics.log(
            "info",
            "watchlist_updated",
            watchlist_id=candidate.id,
            fields=sorted(patch),
            target_changed=target_changed,
        )
        return candidate

    def delete_watchlist(self, watchlist_id: str) -> dict[str, Any]:
        with self._watchlist_lock:
            self.watchlist_store.delete_watchlist(watchlist_id)
        self.diagnostics.log("info", "watchlist_deleted", watchlist_id=watchlist_id)
        return {"removed": watchlist_id}

    def list_watchlist_changes(
        self, watchlist_id: str, *, limit: int | None = None
    ) -> list[WatchlistChangeRecord]:
        self.watchlist_store.get_watchlist(watchlist_id)
        return self.watchlist_store.list_changes(watchlist_id, limit=limit)

    def list_watchlist_runs(
        self, watchlist_id: str, *, limit: int | None = None
    ) -> list[WatchlistRunRecord]:
        self.watchlist_store.get_watchlist(watchlist_id)
        return self.watchlist_store.list_runs(watchlist_id, limit=limit)

    def _latest_active_watchlist_run(self, watchlist_id: str) -> WatchlistRunRecord | None:
        runs = self.watchlist_store.list_runs(watchlist_id, limit=1)
        if not runs:
            return None
        latest = runs[0]
        if latest.status not in {
            RunStatus.RUNNING,
            RunStatus.AWAITING_APPROVAL,
            RunStatus.PAUSED,
        }:
            return None
        try:
            run = self.manager.get_store(latest.case_id).get_run(latest.run_id)
        except KeyError:
            run = None
        if run is not None and run.status in {
            RunStatus.COMPLETED,
            RunStatus.FAILED,
            RunStatus.CANCELLED,
        }:
            try:
                self._finalize_watchlist_for_run(latest.run_id)
            except Exception:
                return latest
            refreshed = self.watchlist_store.list_runs(watchlist_id, limit=1)
            if not refreshed:
                return None
            latest = refreshed[0]
            if latest.status not in {
                RunStatus.RUNNING,
                RunStatus.AWAITING_APPROVAL,
                RunStatus.PAUSED,
            }:
                return None
        return latest

    def _watchlist_run_payload(
        self,
        watchlist_id: str,
        watchlist_run_id: str,
        *,
        skipped: bool = False,
        reason: str | None = None,
    ) -> dict[str, Any]:
        watchlist = self.watchlist_store.get_watchlist(watchlist_id)
        watchlist_run = self.watchlist_store.get_run(watchlist_run_id)
        run_record: RunRecord | None = None
        try:
            run_record = self.manager.get_store(watchlist_run.case_id).get_run(watchlist_run.run_id)
        except KeyError:
            run_record = None
        change: WatchlistChangeRecord | None = None
        if watchlist_run.change_id is not None:
            try:
                change = self.watchlist_store.get_change(watchlist_run.change_id)
            except KeyError:
                change = None
        if change is None:
            change = self.watchlist_store.find_change_by_run_id(watchlist_run.run_id)
        payload: dict[str, Any] = {
            "watchlist": watchlist.model_dump(mode="json"),
            "watchlist_run": watchlist_run.model_dump(mode="json"),
            "run": run_record.model_dump(mode="json") if run_record is not None else None,
            "change": change.model_dump(mode="json") if change is not None else None,
            "skipped": skipped,
        }
        if reason is not None:
            payload["skip_reason"] = reason
        return payload

    def run_watchlist(self, watchlist_id: str, *, background: bool = False) -> dict[str, Any]:
        with self._watchlist_lock:
            watchlist = self.watchlist_store.get_watchlist(watchlist_id)
            active = self._latest_active_watchlist_run(watchlist_id)
            if active is not None:
                self.diagnostics.log(
                    "info",
                    "watchlist_run_skipped",
                    watchlist_id=watchlist_id,
                    watchlist_run_id=active.id,
                    status=active.status.value,
                )
                return self._watchlist_run_payload(
                    watchlist_id,
                    active.id,
                    skipped=True,
                    reason="active_run",
                )
            case_id = watchlist.last_case_id
            if case_id is not None:
                try:
                    self.manager.get_store(case_id)
                except KeyError:
                    case_id = None
            if case_id is None:
                case = self.create_case(
                    title=f"Watchlist: {watchlist.name}",
                    question=watchlist.question,
                    selector=watchlist.selector,
                    scope=watchlist.scope or f"Local watchlist monitoring for {watchlist.selector}",
                    authorization=watchlist.authorization
                    or "Local analyst-authorized watchlist monitoring",
                )
                case_id = case.id
                watchlist = watchlist.model_copy(
                    update={"last_case_id": case_id, "updated_at": utc_now()}
                )
                self.watchlist_store.save_watchlist(watchlist)
            run = self.create_run_record(
                case_id,
                mode=watchlist.mode,
                playbook=watchlist.playbook,
                max_steps=watchlist.max_steps,
                budget=watchlist.budget,
                provider_profile=watchlist.provider_profile,
                model=watchlist.model,
            )
            now = utc_now()
            watchlist_run = WatchlistRunRecord(
                id=new_id("wrun"),
                watchlist_id=watchlist.id,
                case_id=case_id,
                run_id=run.id,
                status=RunStatus.RUNNING,
                created_at=now,
                updated_at=now,
                started_at=now,
            )
            self.watchlist_store.save_run(watchlist_run)
            watchlist = watchlist.model_copy(
                update={
                    "last_run_id": run.id,
                    "last_case_id": case_id,
                    "last_checked_at": now,
                    "last_run_status": RunStatus.RUNNING,
                    "last_error": None,
                    "updated_at": now,
                }
            )
            self.watchlist_store.save_watchlist(watchlist)
            log_run_id = run.id
            log_watchlist_run_id = watchlist_run.id
        self.diagnostics.log(
            "info",
            "watchlist_run_started",
            watchlist_id=watchlist_id,
            case_id=case_id,
            run_id=log_run_id,
            watchlist_run_id=log_watchlist_run_id,
            background=background,
        )
        if background:
            self._spawn(
                f"watchlist:{watchlist_id}:{log_watchlist_run_id}",
                lambda cid=case_id, rid=log_run_id: self._safe_execute(cid, rid),
            )
            return self._watchlist_run_payload(watchlist_id, log_watchlist_run_id)
        self._safe_execute(case_id, log_run_id)
        return self._watchlist_run_payload(watchlist_id, log_watchlist_run_id)

    def _finalize_watchlist_for_run(self, run_id: str) -> None:
        watchlist_run = self.watchlist_store.find_run_by_run_id(run_id)
        if watchlist_run is None:
            return
        try:
            store = self.manager.get_store(watchlist_run.case_id)
            run = store.get_run(run_id)
        except KeyError:
            store = None
            run = None
        if run is None:
            if watchlist_run.status is RunStatus.RUNNING:
                now = utc_now()
                updated = watchlist_run.model_copy(
                    update={
                        "status": RunStatus.FAILED,
                        "error": "run not found",
                        "updated_at": now,
                        "finished_at": now,
                    }
                )
                with self._watchlist_lock:
                    self.watchlist_store.save_run(updated)
                    try:
                        watchlist = self.watchlist_store.get_watchlist(watchlist_run.watchlist_id)
                    except KeyError:
                        return
                    if watchlist.last_run_id == run_id:
                        self.watchlist_store.save_watchlist(
                            watchlist.model_copy(
                                update={
                                    "last_run_status": RunStatus.FAILED,
                                    "last_error": "run not found",
                                    "updated_at": now,
                                }
                            )
                        )
            return
        assert store is not None
        if run.status is RunStatus.RUNNING:
            return
        with self._watchlist_lock:
            current = self.watchlist_store.get_run(watchlist_run.id)
            if current.status is run.status:
                return
            try:
                watchlist = self.watchlist_store.get_watchlist(watchlist_run.watchlist_id)
            except KeyError:
                return
            now = utc_now()
            if run.status is RunStatus.COMPLETED:
                snapshot, fingerprint = build_watchlist_snapshot(store, watchlist_run.case_id)
                previous = self.watchlist_store.previous_completed_run(
                    watchlist.id,
                    exclude_run_record_id=watchlist_run.id,
                    case_id=watchlist_run.case_id,
                )
                previous_snapshot = (
                    cast(dict[str, Any], dict(previous.snapshot))
                    if previous is not None and previous.snapshot
                    else None
                )
                previous_fingerprint = previous.fingerprint if previous is not None else None
                baseline = previous_snapshot is None or previous_fingerprint is None
                diff = diff_watchlist_snapshots(
                    previous_snapshot,
                    snapshot,
                    baseline=baseline,
                )
                baseline = bool(diff["baseline"])
                changed = bool(diff["changed"])
                summary = str(diff["summary"])
                change_record: WatchlistChangeRecord | None = None
                if baseline or changed:
                    change_record = WatchlistChangeRecord(
                        id=new_id("wchg"),
                        watchlist_id=watchlist.id,
                        run_id=run.id,
                        case_id=watchlist_run.case_id,
                        previous_fingerprint=previous_fingerprint,
                        fingerprint=fingerprint,
                        baseline=baseline,
                        changed=changed,
                        added_evidence=cast(list[dict[str, JsonValue]], diff["added_evidence"]),
                        changed_evidence=cast(list[dict[str, JsonValue]], diff["changed_evidence"]),
                        removed_evidence=cast(list[dict[str, JsonValue]], diff["removed_evidence"]),
                        added_findings=cast(list[dict[str, JsonValue]], diff["added_findings"]),
                        changed_findings=cast(list[dict[str, JsonValue]], diff["changed_findings"]),
                        removed_findings=cast(list[dict[str, JsonValue]], diff["removed_findings"]),
                        added_entities=cast(list[dict[str, JsonValue]], diff["added_entities"]),
                        changed_entities=cast(list[dict[str, JsonValue]], diff["changed_entities"]),
                        removed_entities=cast(list[dict[str, JsonValue]], diff["removed_entities"]),
                        summary=summary,
                        created_at=now,
                    )
                    self.watchlist_store.save_change(change_record)
                change_summary: dict[str, JsonValue] = {
                    "summary": summary,
                    "baseline": baseline,
                    "changed": changed,
                    "added_evidence": len(cast(list[Any], diff["added_evidence"])),
                    "changed_evidence": len(cast(list[Any], diff["changed_evidence"])),
                    "removed_evidence": len(cast(list[Any], diff["removed_evidence"])),
                    "added_findings": len(cast(list[Any], diff["added_findings"])),
                    "changed_findings": len(cast(list[Any], diff["changed_findings"])),
                    "removed_findings": len(cast(list[Any], diff["removed_findings"])),
                    "added_entities": len(cast(list[Any], diff["added_entities"])),
                    "changed_entities": len(cast(list[Any], diff["changed_entities"])),
                    "removed_entities": len(cast(list[Any], diff["removed_entities"])),
                }
                updated_run = current.model_copy(
                    update={
                        "status": RunStatus.COMPLETED,
                        "fingerprint": fingerprint,
                        "snapshot": snapshot,
                        "changed": changed,
                        "baseline": baseline,
                        "change_id": change_record.id if change_record is not None else None,
                        "change_summary": change_summary,
                        "error": None,
                        "updated_at": now,
                        "finished_at": now,
                    }
                )
                self.watchlist_store.save_run(updated_run)
                updates: dict[str, Any] = {
                    "last_checked_at": now,
                    "last_run_id": run.id,
                    "last_case_id": watchlist_run.case_id,
                    "last_run_status": RunStatus.COMPLETED,
                    "last_error": None,
                    "last_fingerprint": fingerprint,
                    "updated_at": now,
                }
                if change_record is not None:
                    updates["last_change_summary"] = summary
                if changed:
                    updates["last_change_at"] = now
                    updates["change_count"] = watchlist.change_count + 1
                self.watchlist_store.save_watchlist(watchlist.model_copy(update=updates))
                store.append_event(
                    EventType.WATCHLIST_RUN,
                    Actor.SYSTEM,
                    cast(
                        dict[str, JsonValue],
                        {
                            "watchlist_id": watchlist.id,
                            "watchlist_run_id": current.id,
                            "run_id": run.id,
                            "case_id": watchlist_run.case_id,
                            "status": run.status.value,
                            "fingerprint": fingerprint,
                            "baseline": baseline,
                            "changed": changed,
                            "change_id": change_record.id if change_record is not None else None,
                            "summary": summary,
                        },
                    ),
                    run_id=run.id,
                )
                if changed:
                    store.append_event(
                        EventType.WATCHLIST_CHANGE,
                        Actor.SYSTEM,
                        cast(
                            dict[str, JsonValue],
                            {
                                "watchlist_id": watchlist.id,
                                "watchlist_run_id": current.id,
                                "change_id": (
                                    change_record.id if change_record is not None else None
                                ),
                                "run_id": run.id,
                                "fingerprint": fingerprint,
                                "previous_fingerprint": previous_fingerprint,
                                "summary": summary,
                            },
                        ),
                        run_id=run.id,
                    )
                self.diagnostics.log(
                    "info" if not changed else "warning",
                    "watchlist_run_completed",
                    watchlist_id=watchlist.id,
                    run_id=run.id,
                    watchlist_run_id=current.id,
                    changed=changed,
                    baseline=baseline,
                    summary=summary,
                )
                return
            terminal = run.status in {RunStatus.FAILED, RunStatus.CANCELLED}
            updated_run = current.model_copy(
                update={
                    "status": run.status,
                    "error": run.error,
                    "updated_at": now,
                    "finished_at": now if terminal else None,
                }
            )
            self.watchlist_store.save_run(updated_run)
            self.watchlist_store.save_watchlist(
                watchlist.model_copy(
                    update={
                        "last_checked_at": now,
                        "last_run_id": run.id,
                        "last_case_id": watchlist_run.case_id,
                        "last_run_status": run.status,
                        "last_error": run.error,
                        "updated_at": now,
                    }
                )
            )
            store.append_event(
                EventType.WATCHLIST_RUN,
                Actor.SYSTEM,
                cast(
                    dict[str, JsonValue],
                    {
                        "watchlist_id": watchlist.id,
                        "watchlist_run_id": current.id,
                        "run_id": run.id,
                        "case_id": watchlist_run.case_id,
                        "status": run.status.value,
                        "error": run.error,
                    },
                ),
                run_id=run.id,
            )
            self.diagnostics.log(
                "warning" if run.status is not RunStatus.AWAITING_APPROVAL else "info",
                "watchlist_run_settled",
                watchlist_id=watchlist.id,
                run_id=run.id,
                watchlist_run_id=current.id,
                status=run.status.value,
                error=run.error,
            )

    def _recover_watchlist_runs(self) -> None:
        for watchlist_run in self.watchlist_store.list_runs():
            if watchlist_run.status is not RunStatus.RUNNING:
                continue
            try:
                self._finalize_watchlist_for_run(watchlist_run.run_id)
            except Exception:
                continue

    @staticmethod
    def _watchlist_is_due(watchlist: WatchlistRecord, now: datetime) -> bool:
        if watchlist.last_checked_at is None:
            return True
        if watchlist.interval_seconds is None:
            return False
        return (now - watchlist.last_checked_at).total_seconds() >= watchlist.interval_seconds

    def run_due_watchlists(self, *, now: datetime | None = None) -> dict[str, Any]:
        current = now or utc_now()
        if current.tzinfo is None:
            current = current.replace(tzinfo=UTC)
        due_ids: list[str] = []
        ran_ids: list[str] = []
        skipped: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        results: list[dict[str, Any]] = []
        for watchlist in self.watchlist_store.list_watchlists():
            if not watchlist.enabled:
                continue
            if not self._watchlist_is_due(watchlist, current):
                continue
            due_ids.append(watchlist.id)
            with self._watchlist_lock:
                active = self._latest_active_watchlist_run(watchlist.id)
            if active is not None:
                skipped.append(
                    {
                        "watchlist_id": watchlist.id,
                        "reason": "active_run",
                        "status": active.status.value,
                        "watchlist_run_id": active.id,
                        "run_id": active.run_id,
                    }
                )
                continue
            try:
                outcome = self.run_watchlist(watchlist.id, background=False)
                if outcome.get("skipped"):
                    skipped.append(
                        {
                            "watchlist_id": watchlist.id,
                            "reason": outcome.get("skip_reason") or "skipped",
                        }
                    )
                    continue
                ran_ids.append(watchlist.id)
                results.append(outcome)
            except Exception as exc:
                errors.append({"watchlist_id": watchlist.id, "error": str(exc)})
                self.diagnostics.log(
                    "error",
                    "watchlist_scheduler_error",
                    watchlist_id=watchlist.id,
                    error=str(exc),
                )
        return {
            "checked_at": current.isoformat(),
            "due": due_ids,
            "ran": ran_ids,
            "skipped": skipped,
            "errors": errors,
            "results": results,
        }

    def start_watchlist_scheduler(self, interval_seconds: float | None = None) -> None:
        interval = (
            interval_seconds if interval_seconds is not None else self.watchlist_scheduler_interval
        )
        if interval is None or not math.isfinite(interval) or interval <= 0:
            return
        with self._watchlist_scheduler_lock:
            existing = self._watchlist_scheduler_thread
            if existing is not None and existing.is_alive():
                return
            self.watchlist_scheduler_interval = interval
            self._watchlist_scheduler_stop.clear()
            thread = threading.Thread(
                target=self._watchlist_scheduler_loop,
                args=(interval,),
                daemon=True,
                name="scout-watchlist-scheduler",
            )
            self._watchlist_scheduler_thread = thread
            thread.start()
        self.diagnostics.log(
            "info",
            "watchlist_scheduler_started",
            interval_seconds=interval,
        )

    def stop_watchlist_scheduler(self) -> None:
        self._watchlist_scheduler_stop.set()
        with self._watchlist_scheduler_lock:
            thread = self._watchlist_scheduler_thread
            self._watchlist_scheduler_thread = None
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=5.0)
        if thread is not None:
            self.diagnostics.log("info", "watchlist_scheduler_stopped")

    def _watchlist_scheduler_loop(self, interval: float) -> None:
        while not self._watchlist_scheduler_stop.wait(interval):
            if self._watchlist_scheduler_stop.is_set():
                break
            try:
                self.run_due_watchlists()
            except Exception as exc:
                try:
                    self.diagnostics.log(
                        "error",
                        "watchlist_scheduler_error",
                        error=str(exc),
                    )
                except Exception:
                    pass

    # --------------------------------------------------------------- diagnostics

    def get_diagnostics(self) -> dict[str, Any]:
        return {
            "provider": {
                "name": self.provider.name,
                "model": self.provider.model,
                "capabilities": self.provider.capabilities.model_dump(mode="json"),
            },
            "data_dir": str(self.data_dir),
            "log_path": str(self.diagnostics.path),
            "log_lines": self.diagnostics.line_count(),
            "recent_logs": self.diagnostics.recent(50),
            "settings": {
                "retention_policy": self.retention_policy,
                "redaction_rules": self.redactor.rule_names,
                "local_first": True,
                "telemetry": False,
            },
            "cases": len(self.list_cases()),
        }

    def get_case_diagnostics(self, case_id: str) -> dict[str, Any]:
        store = self.manager.get_store(case_id)
        events = store.list_events()
        event_counts = Counter(event.type.value for event in events)
        model_turns = [event for event in events if event.type is EventType.MODEL_TURN]
        input_tokens = 0
        output_tokens = 0
        cost_usd = 0.0
        latencies: list[float] = []
        for event in model_turns:
            usage = event.payload.get("usage")
            if isinstance(usage, dict):
                raw_input = usage.get("input_tokens")
                raw_output = usage.get("output_tokens")
                raw_cost = usage.get("cost_usd")
                if isinstance(raw_input, (int, float)):
                    input_tokens += int(raw_input)
                if isinstance(raw_output, (int, float)):
                    output_tokens += int(raw_output)
                if isinstance(raw_cost, (int, float)):
                    cost_usd += float(raw_cost)
            latency = event.payload.get("latency_ms")
            if isinstance(latency, (int, float)):
                latencies.append(float(latency))
        tool_events = [event for event in events if event.type is EventType.TOOL_CALL_EXECUTED]
        tool_status_counts = Counter(
            str(event.payload.get("status") or "unknown") for event in tool_events
        )
        tool_durations: list[float] = []
        for event in tool_events:
            raw_duration = event.payload.get("duration_ms")
            if isinstance(raw_duration, (int, float)):
                tool_durations.append(float(raw_duration))
        evidence = store.list_evidence()
        return {
            "case_id": case_id,
            "event_count": len(events),
            "event_counts": dict(sorted(event_counts.items())),
            "event_chain_valid": store.verify_event_chain(),
            "runs": [
                {
                    "id": run.id,
                    "status": run.status.value,
                    "mode": run.mode.value,
                    "playbook": run.playbook,
                    "error": run.error,
                }
                for run in store.list_runs()
            ],
            "approvals": {
                status.value: len(store.list_approvals(status=status)) for status in ApprovalStatus
            },
            "model": {
                "turns": len(model_turns),
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "cost_usd": round(cost_usd, 8),
                "mean_latency_ms": round(sum(latencies) / len(latencies), 2) if latencies else 0.0,
            },
            "tools": {
                "calls": len(tool_events),
                "status_counts": dict(sorted(tool_status_counts.items())),
                "mean_duration_ms": round(sum(tool_durations) / len(tool_durations), 2)
                if tool_durations
                else 0.0,
            },
            "evidence": {
                "count": len(evidence),
                "total_bytes": sum(record.size_bytes for record in evidence),
            },
            "log_path": str(self.diagnostics.path),
        }
