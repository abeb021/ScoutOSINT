"""Service layer coordinating local cases, runs, approvals, reports, and benchmarks."""

from __future__ import annotations

import copy
import functools
import json
import math
import os
import re
import secrets
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

from pydantic import JsonValue

from ..attachment_sandbox import (
    analyze_attachment_security,
    guess_content_type,
    sanitize_filename,
)
from ..branch_ops import (
    MergeConflictError,
    edge_conflict,
    node_conflict,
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
    ResearchNode,
    SameAsStatus,
    safe_http_url,
)
from ..dossier import MAX_DOSSIER_CONTENT_BYTES, build_dossier
from ..identity import IdentityMatcher, get_identity_matcher_from_env
from ..identity_images import dhash_from_bytes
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
from ..media import MediaProxy, MediaResult
from ..notifications import Notifier, build_notifier_from_env
from ..observability import LocalDiagnostics
from ..pagination import (
    DEFAULT_PAGE_LIMIT,
    MAX_PAGE_LIMIT,
    decode_cursor,
    encode_cursor,
    page_envelope,
    paginate_by_key,
    validate_page_limit,
)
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
from ..search import clear_search_cache, search_cases
from ..security.data_lock import DataDirLock
from ..security.files import ensure_private_dir, secure_write_text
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
from ..target_classifier import classify_target as classify_target_value
from ..team import Role, TeamManager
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
    derive_unavailable_sources,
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
_EVIDENCE_PREVIEW_MAX_BYTES = 4096
_EVIDENCE_PREVIEW_MAX_CHARS = 4000
_EVIDENCE_RAW_TEXT_LIMIT = 100_000
_EVIDENCE_RAW_TEXT_MAX_BYTES = _EVIDENCE_RAW_TEXT_LIMIT * 4 + 1


def infer_playbook_name(selector: str, question: str = "") -> str:
    """Choose a playbook automatically when the caller does not specify one."""
    selector_text = selector.strip()
    combined = f"{selector_text} {question}".strip()
    classification = None
    if selector_text:
        try:
            classification = classify_target_value(selector_text)
        except ValueError:
            classification = None
    if classification is not None and classification.type in {
        "email",
        "domain",
        "url",
        "ens",
    }:
        return "domain_infrastructure"
    if (
        _EMAIL_RE.search(combined)
        or _DOMAIN_RE.search(selector_text)
        or "://" in selector_text
        or "://" in question
        or _DOMAIN_RE.search(question)
    ):
        return "domain_infrastructure"
    if classification is not None and classification.type == "company":
        return "company_registry"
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
    """Route engine gateway calls through the service's current gateway safely.

    The service lock is held only while pinning the current gateway reference;
    the actual tool call runs outside it so calls to different MCP servers can
    proceed concurrently.  Reloads swap the gateway atomically and defer closing
    a replaced gateway until all in-flight references finish.
    """

    def __init__(self, service: ScoutService) -> None:
        self._service = service

    def _invoke(self, method: str, *args: Any, **kwargs: Any) -> Any:
        gateway = self._service._acquire_gateway_ref()
        try:
            return getattr(gateway, method)(*args, **kwargs)
        finally:
            self._service._release_gateway_ref(gateway)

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


def _service_mutation[**P, R](method: Callable[P, R]) -> Callable[P, R]:
    """Serialize service mutations with restore's exclusive restore gate."""

    @functools.wraps(method)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        service = cast(Any, args[0]) if args else None
        if service is not None:
            with service._mutation_guard():
                return method(*args, **kwargs)
        return method(*args, **kwargs)

    return wrapper


class ScoutService:
    @property
    def manager(self) -> StoreManager:
        if not self._guard_bypass_active() and int(getattr(self._guard_local, "active", 0)) == 0:
            with self._restore_cond:
                while (
                    self._restoring
                    and not self._closed
                    and self._restore_owner_thread != threading.get_ident()
                ):
                    self._restore_cond.wait(timeout=0.1)
        return self._manager

    @manager.setter
    def manager(self, value: StoreManager) -> None:
        old = getattr(self, "_manager", None)
        if old is not None and old is not value:
            clear_search_cache(old)
            old.close()
        self._manager = value

    def __init__(
        self,
        *,
        data_dir: str | Path | None = None,
        provider: LLMProvider | None = None,
        gateway: MCPGateway | None = None,
        mcp_config_path: str | Path | None = None,
        token: str | None = None,
        auto_onboard: bool = True,
        auto_prune: bool | None = None,
        media_proxy: MediaProxy | None = None,
        notifier: Notifier | None = None,
    ) -> None:
        default_dir = Path.home() / ".local" / "share" / "scout"
        resolved = data_dir or os.environ.get("SCOUT_DATA_DIR") or default_dir
        self.data_dir = Path(resolved).expanduser().resolve()

        # Lifecycle/synchronization primitives are created before any resources
        # so init failure cleanup and restore hooks can always release them.
        self._close_lock = threading.Lock()
        self._close_cleanup_lock = threading.Lock()
        self._close_finalized = False
        self._closed = False
        self._stopping = threading.Event()
        self._engine_stop = threading.Event()
        self._restore_cond = threading.Condition(threading.RLock())
        self._restoring = False
        self._active_mutations = 0
        self._guard_local = threading.local()
        self._restore_state: dict[str, Any] | None = None
        self._restore_snapshot: Any | None = None
        self._restore_previous_scheduler_interval: float | None = None
        self._restore_owner_thread: int | None = None
        self._restore_maintenance: Any | None = None
        self._state_generation = 0
        self._gateway_lock = threading.RLock()
        self._reload_lock = threading.Lock()
        self._gateway_inflight: dict[int, int] = {}
        self._retired_gateways: dict[int, Any] = {}
        self._restore_hold_old_gateway = False
        self._restore_previous_gateway: Any | None = None
        self._threads: dict[str, threading.Thread] = {}
        self._thread_lock = threading.Lock()
        self._active_runs: dict[str, str] = {}
        self._active_runs_lock = threading.Lock()
        self._shutdown_timeout = self._positive_float_env("SCOUT_SHUTDOWN_TIMEOUT_SECONDS", 2.0)
        self._provider_injected = provider is not None
        self._gateway_injected = gateway is not None
        self._auto_prune_override = auto_prune

        # One live service/process owns mutation and recovery for a data dir.
        # A conflicting instance is refused instead of running write-enabled.
        # The lock path is deterministic and does not depend on the data dir
        # already existing, so acquire it before creating the directory.
        self.data_lock = DataDirLock(self.data_dir)
        self.data_lock.acquire()
        try:
            ensure_private_dir(self.data_dir)
            # Anchor the lock inside the created data directory while the
            # pre-creation ancestor lock is still held (no ownership gap).
            self.data_lock.handoff()
            self.provider_store = ProviderConfigStore(self.data_dir)
            self.manager = StoreManager(self.data_dir, data_lock=self.data_lock)
            self.media_proxy = media_proxy or MediaProxy(self.data_dir)
            self._owns_media_proxy = media_proxy is None
            self.watchlist_store = WatchlistStore(self.data_dir)
            self.notifier: Notifier = (
                notifier if notifier is not None else build_notifier_from_env()
            )
            mcp_path: Path | None
            explicit_mcp_config = bool(
                mcp_config_path is not None or os.environ.get("SCOUT_MCP_CONFIG")
            )
            if mcp_config_path is not None:
                mcp_path = Path(mcp_config_path)
            elif os.environ.get("SCOUT_MCP_CONFIG"):
                mcp_path = Path(os.environ["SCOUT_MCP_CONFIG"])
            else:
                mcp_path = None
            self._mcp_env_config_path = mcp_path
            self.mcp_config_store = MCPConfigStore(self.data_dir, env_config_path=mcp_path)
            selected_provider = provider if provider is not None else provider_from_env()
            # Zero-friction first run: a real server on a fresh data dir with no
            # explicit MCP config gets the keyless public-web source template persisted
            # to <data_dir>/mcp_servers.json. Injected providers/gateways and explicit
            # MCP config paths keep the existing (hermetic fixture/default) behavior.
            self.onboarded_first_run = False
            if (
                auto_onboard
                and provider is None
                and gateway is None
                and not explicit_mcp_config
                and not self.mcp_config_store.path.exists()
            ):
                self.onboarded_first_run = self.mcp_config_store.seed_first_run_web_defaults()
            configs = self.mcp_config_store.load()
            if provider is not None:
                self.provider: LLMProvider = selected_provider
            else:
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
            self.auto_prune_enabled = (
                auto_prune if auto_prune is not None else self._env_flag("SCOUT_AUTO_PRUNE_EXPIRED")
            )
            self._auto_prune_interval = self._positive_float_env(
                "SCOUT_AUTO_PRUNE_INTERVAL_SECONDS", 3600.0
            )
            self._auto_prune_stop = threading.Event()
            self._auto_prune_thread: threading.Thread | None = None
            self._prune_lock = threading.RLock()
            self.diagnostics = LocalDiagnostics(self.data_dir / "logs" / "scout.jsonl")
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
            self._recover_interrupted_runs()
            self._recover_watchlist_runs()
            if self.onboarded_first_run:
                self.diagnostics.log(
                    "info",
                    "first_run_onboarding",
                    seeded_template="web-public-sources",
                    config_path=str(self.mcp_config_store.path),
                )
            if self.auto_prune_enabled:
                self._start_auto_prune()
            if self.watchlist_scheduler_interval is not None:
                self.start_watchlist_scheduler(self.watchlist_scheduler_interval)
        except BaseException:
            self._cleanup_failed_init()
            self.data_lock.release()
            raise

    def _cleanup_failed_init(self) -> None:
        for action in (
            self._stop_auto_prune,
            self.stop_watchlist_scheduler,
        ):
            try:
                action()
            except Exception:
                pass
        for resource in (
            getattr(self, "gateway", None),
            getattr(self, "_manager", None),
            getattr(self, "media_proxy", None),
            getattr(self, "provider", None),
        ):
            if resource is None:
                continue
            close = getattr(resource, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass

    def _guard_bypass_active(self) -> bool:
        return bool(getattr(self._guard_local, "bypass", 0))

    @contextmanager
    def _bypass_restore_guard(self) -> Iterator[None]:
        depth = int(getattr(self._guard_local, "bypass", 0))
        self._guard_local.bypass = depth + 1
        try:
            yield
        finally:
            self._guard_local.bypass = depth

    @contextmanager
    def _mutation_guard(self) -> Iterator[None]:
        if self._guard_bypass_active():
            yield
            return
        nested_depth = int(getattr(self._guard_local, "active", 0))
        if nested_depth > 0:
            self._guard_local.active = nested_depth + 1
            try:
                yield
            finally:
                self._guard_local.active = nested_depth
            return
        with self._restore_cond:
            while self._restoring and not self._closed:
                if self._stopping.is_set():
                    raise RuntimeError("Scout service is shutting down")
                self._restore_cond.wait(timeout=0.1)
            if self._closed or self._stopping.is_set():
                raise RuntimeError("Scout service is shutting down")
            self._active_mutations += 1
        self._guard_local.active = 1
        try:
            yield
        finally:
            self._guard_local.active = 0
            with self._restore_cond:
                self._active_mutations = max(0, self._active_mutations - 1)
                if self._active_mutations == 0:
                    self._restore_cond.notify_all()

    @contextmanager
    def _try_mutation_guard(self) -> Iterator[bool]:
        """Enter the mutation guard only if no restore is already in progress."""

        if self._guard_bypass_active():
            yield True
            return
        nested_depth = int(getattr(self._guard_local, "active", 0))
        if nested_depth > 0:
            self._guard_local.active = nested_depth + 1
            try:
                yield True
            finally:
                self._guard_local.active = nested_depth
            return
        with self._restore_cond:
            blocked = self._restoring or self._closed or self._stopping.is_set()
            if not blocked:
                self._active_mutations += 1
        if blocked:
            yield False
            return
        self._guard_local.active = 1
        try:
            yield True
        finally:
            self._guard_local.active = 0
            with self._restore_cond:
                self._active_mutations = max(0, self._active_mutations - 1)
                if self._active_mutations == 0:
                    self._restore_cond.notify_all()

    def _register_active_run(self, case_id: str, run_id: str) -> None:
        """Register an executing run so restore can cancel and join it promptly."""

        with self._active_runs_lock:
            self._active_runs[run_id] = case_id

    def _unregister_active_run(self, run_id: str) -> None:
        with self._active_runs_lock:
            self._active_runs.pop(run_id, None)

    def _acquire_gateway_ref(self) -> Any:
        with self._gateway_lock:
            gateway = self.gateway
            key = id(gateway)
            self._gateway_inflight[key] = self._gateway_inflight.get(key, 0) + 1
            return gateway

    def _release_gateway_ref(self, gateway: Any) -> None:
        close_gateway: Any | None = None
        with self._gateway_lock:
            key = id(gateway)
            count = self._gateway_inflight.get(key, 0) - 1
            if count <= 0:
                self._gateway_inflight.pop(key, None)
                if key in self._retired_gateways:
                    close_gateway = self._retired_gateways.pop(key)
            else:
                self._gateway_inflight[key] = count
        if close_gateway is not None:
            self._safe_close_resource(close_gateway)

    @staticmethod
    def _safe_close_resource(resource: Any) -> None:
        close = getattr(resource, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                pass

    def _retire_gateway(self, gateway: Any) -> None:
        """Retire a replaced gateway, deferring close while calls are in flight."""

        close_gateway: Any | None = None
        with self._gateway_lock:
            key = id(gateway)
            if self._gateway_inflight.get(key, 0) > 0:
                self._retired_gateways[key] = gateway
            else:
                close_gateway = gateway
        if close_gateway is not None:
            self._safe_close_resource(close_gateway)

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
                    already_completed = store.has_run_event(run.id, EventType.RUN_COMPLETED)
                    if not already_completed:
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
                try:
                    token_path.chmod(0o600)
                except OSError:
                    pass
                return existing
        token = secrets.token_urlsafe(32)
        secure_write_text(token_path, token + "\n", mode=0o600)
        return token

    @property
    def stopping(self) -> bool:
        """Return whether the service has started shutting down."""

        return self._stopping.is_set()

    @property
    def closed(self) -> bool:
        """Return whether :meth:`close` has begun closing the service."""

        return self._closed

    def __enter__(self) -> ScoutService:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        """Stop workers, close resources, and release the data lock last.

        Thread joins are bounded by ``SCOUT_SHUTDOWN_TIMEOUT_SECONDS`` so a
        provider blocked in an external call cannot hang shutdown forever; the
        engine's stopping checks prevent late writes after a timed-out worker
        eventually returns. Active in-flight mutations and restores are waited
        for (bounded); if one outlives the timeout, resource closing and lock
        release are deferred until it finishes so the lock is never released
        while another operation can still write into the data directory.
        """

        with self._close_lock:
            if self._closed:
                return
            self._closed = True
        self._stopping.set()
        self._engine_stop.set()
        with self._restore_cond:
            self._state_generation += 1
            self._restore_cond.notify_all()
        deadline = time.monotonic() + self._shutdown_timeout
        quiescent = False
        try:
            self._stop_auto_prune()
            self.stop_watchlist_scheduler()
            with self._active_runs_lock:
                active_runs = list(self._active_runs.items())
            for _run_id, case_id in active_runs:
                try:
                    with self._bypass_restore_guard():
                        self.cancel_run(case_id, _run_id)
                except Exception:
                    pass
            while True:
                with self._thread_lock:
                    threads = [
                        thread
                        for thread in self._threads.values()
                        if thread.is_alive() and thread is not threading.current_thread()
                    ]
                if not threads:
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                for thread in threads:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    thread.join(timeout=remaining)
            quiescent = self._wait_for_service_quiescence(deadline)
        finally:
            if quiescent:
                self._finalize_close()
            else:
                self._schedule_deferred_close()

    def _wait_for_service_quiescence(self, deadline: float) -> bool:
        with self._restore_cond:
            while self._active_mutations > 0 or self._restoring:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._restore_cond.wait(timeout=min(0.05, remaining))
            return True

    def _schedule_deferred_close(self) -> None:
        """Close resources and release the data lock once active work drains."""

        def _deferred() -> None:
            with self._restore_cond:
                while self._active_mutations > 0 or self._restoring:
                    self._restore_cond.wait(timeout=0.1)
            self._finalize_close()

        thread = threading.Thread(
            target=_deferred,
            daemon=True,
            name="scout-close-cleanup",
        )
        thread.start()

    def _finalize_close(self) -> None:
        with self._close_cleanup_lock:
            if self._close_finalized:
                return
            self._close_finalized = True
            with self._gateway_lock:
                current_gateway = getattr(self, "gateway", None)
                retired = list(self._retired_gateways.values())
                self._retired_gateways.clear()
            try:
                for gateway in [current_gateway, *retired]:
                    if gateway is not None:
                        self._safe_close_resource(gateway)
            finally:
                try:
                    self._safe_close_resource(getattr(self, "provider", None))
                finally:
                    try:
                        self._safe_close_resource(getattr(self, "_manager", None))
                    finally:
                        try:
                            self._safe_close_resource(getattr(self, "media_proxy", None))
                        finally:
                            self.data_lock.release()

    def quiesce(self) -> None:
        """Close cached SQLite stores and flush cache state before a file swap."""

        with self._bypass_restore_guard():
            try:
                self._manager.close()
            except Exception:
                pass
            self._safe_close_resource(getattr(self, "media_proxy", None))

    def _clear_restore_flags(self) -> None:
        self._restore_previous_scheduler_interval = None
        self._restore_scheduler_was_running = False
        self._restore_auto_prune_was_running = False

    def _complete_restore_release(
        self,
        *,
        restart_scheduler: bool,
        interval: float | None,
        restart_prune: bool,
    ) -> None:
        """Release the restore gate and restart preserved background work safely."""

        with self._close_lock:
            with self._restore_cond:
                self._restoring = False
                self._restore_cond.notify_all()
            if not self._closed:
                if restart_scheduler and interval is not None:
                    self.start_watchlist_scheduler(interval)
                if self.auto_prune_enabled and restart_prune:
                    self._start_auto_prune()

    def _commit_restore_snapshot(self) -> None:
        snapshot = self._restore_snapshot
        self._restore_snapshot = None
        if snapshot is not None:
            try:
                snapshot.commit()
            except Exception:
                pass

    def _rollback_restore_snapshot(self) -> None:
        snapshot = self._restore_snapshot
        self._restore_snapshot = None
        if snapshot is None:
            return
        try:
            snapshot.rollback()
        except Exception as exc:
            try:
                self.diagnostics.log(
                    "error",
                    "restore_snapshot_rollback_failed",
                    error=str(exc),
                )
            except Exception:
                pass

    def begin_restore(self) -> None:
        """Quiesce live work and block mutations before restoring data files.

        Stops schedulers/auto-prune, waits for in-flight mutations, cancels and
        joins active runs (bounded timeout), and closes cached SQLite stores so
        the subsequent atomic file swap cannot race WAL writes. A disk snapshot
        is captured so a later reload failure can roll back the file swap.
        """

        with self._restore_cond:
            if self._closed or self._stopping.is_set():
                raise RuntimeError("cannot restore while Scout service is shutting down")
            if self._restoring:
                raise RuntimeError("a restore is already in progress")
            self._restoring = True
            self._state_generation += 1
            while self._active_mutations > 0 and not self._closed:
                self._restore_cond.wait(timeout=0.1)
            if self._closed:
                self._restoring = False
                self._restore_cond.notify_all()
                raise RuntimeError("Scout service is shutting down")
        self._restore_owner_thread = threading.get_ident()
        try:
            with self._bypass_restore_guard():
                state: dict[str, Any] = {
                    "manager": self._manager,
                    "watchlist_store": self.watchlist_store,
                    "team": self.team,
                    "provider_store": self.provider_store,
                    "mcp_config_store": self.mcp_config_store,
                    "provider": self.provider,
                    "redactor": self.redactor,
                    "retention_policy": self.retention_policy,
                    "retention_ttl_days": self.retention_ttl_days,
                    "auto_prune_enabled": self.auto_prune_enabled,
                    "watchlist_scheduler_interval": self.watchlist_scheduler_interval,
                    "scheduler_was_running": self.watchlist_scheduler_running,
                    "auto_prune_was_running": self.auto_prune_thread_alive,
                }
                self._restore_state = state
                self._restore_maintenance = self.data_lock.maintenance()
                self._restore_maintenance.__enter__()
                self._restore_previous_scheduler_interval = state["watchlist_scheduler_interval"]
                self._restore_scheduler_was_running = bool(state["scheduler_was_running"])
                self._restore_auto_prune_was_running = bool(state["auto_prune_was_running"])
                self._stop_auto_prune()
                self.stop_watchlist_scheduler()
                self._engine_stop.set()
                with self._active_runs_lock:
                    active_runs = list(self._active_runs.items())
                for _run_id, case_id in active_runs:
                    try:
                        self.cancel_run(case_id, _run_id)
                    except Exception:
                        pass
                deadline = time.monotonic() + self._shutdown_timeout
                while True:
                    with self._thread_lock:
                        threads = [
                            thread
                            for thread in self._threads.values()
                            if thread.is_alive() and thread is not threading.current_thread()
                        ]
                    if not threads:
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    for thread in threads:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        thread.join(timeout=remaining)
                self.quiesce()
                from ..backup import DataDirRestoreSnapshot

                self._restore_snapshot = DataDirRestoreSnapshot(self.data_dir)
        except BaseException:
            self.abort_restore()
            raise

    def finish_restore(self) -> None:
        """Reload service state after a successful file restore and resume work."""

        state = self._restore_state
        if state is None:
            return
        with self._bypass_restore_guard():
            new_manager: StoreManager | None = None
            old_mcp_store = state["mcp_config_store"]
            old_provider = state["provider"]
            old_gateway = getattr(self, "gateway", None)
            try:
                with self._restore_cond:
                    if self._closed or self._stopping.is_set():
                        raise RuntimeError(
                            "cannot finish restore while Scout service is shutting down"
                        )
                new_manager = StoreManager(self.data_dir, data_lock=self.data_lock)
                new_watchlist_store = WatchlistStore(self.data_dir)
                new_team = TeamManager(self.data_dir, self.token)
                new_provider_store = ProviderConfigStore(self.data_dir)
                new_mcp_store = MCPConfigStore(
                    self.data_dir, env_config_path=self._mcp_env_config_path
                )
                new_redactor = Redactor.from_env()
                new_retention_policy = (
                    os.environ.get("SCOUT_RETENTION_POLICY", "local-case").strip() or "local-case"
                )
                new_retention_ttl_days = self._optional_int_env("SCOUT_RETENTION_DAYS")
                new_auto_prune_enabled = (
                    self._auto_prune_override
                    if self._auto_prune_override is not None
                    else self._env_flag("SCOUT_AUTO_PRUNE_EXPIRED")
                )
                selected_provider = old_provider
                if not self._provider_injected:
                    selected_provider = provider_from_env()
                    try:
                        configs = new_mcp_store.load()
                    except Exception:
                        configs = []
                    if isinstance(selected_provider, DemoProvider) and any(
                        config.id == "web" for config in configs
                    ):
                        from ..providers.web_local import WebLocalProvider

                        selected_provider = WebLocalProvider()
                with self._restore_cond:
                    if self._closed or self._stopping.is_set():
                        raise RuntimeError(
                            "cannot finish restore while Scout service is shutting down"
                        )
                self._restore_hold_old_gateway = True
                self._restore_previous_gateway = None
                self.mcp_config_store = new_mcp_store
                try:
                    self.reload_gateway()
                finally:
                    self._restore_hold_old_gateway = False
                with self._restore_cond:
                    if self._closed or self._stopping.is_set():
                        raise RuntimeError(
                            "cannot finish restore while Scout service is shutting down"
                        )
                # No further fallible reload step after the gateway swap: commit
                # all restored service state atomically.
                previous_gateway = self._restore_previous_gateway
                self._restore_previous_gateway = None
                self._manager = new_manager
                self.watchlist_store = new_watchlist_store
                self.team = new_team
                self.provider_store = new_provider_store
                self.redactor = new_redactor
                self.retention_policy = new_retention_policy
                self.retention_ttl_days = new_retention_ttl_days
                self.auto_prune_enabled = new_auto_prune_enabled
                if not self._provider_injected:
                    self.provider = selected_provider
                    if old_provider is not self.provider:
                        self._safe_close_resource(old_provider)
                if previous_gateway is not None and previous_gateway is not self.gateway:
                    self._retire_gateway(previous_gateway)
                self._commit_restore_snapshot()
                self._release_restore_maintenance()
                self._restore_owner_thread = None
                self._restore_state = None
                with self._restore_cond:
                    self._state_generation += 1
                if not self._stopping.is_set():
                    self._engine_stop.clear()
                restart_scheduler = bool(getattr(self, "_restore_scheduler_was_running", False))
                restart_prune = bool(getattr(self, "_restore_auto_prune_was_running", False))
                interval = self._restore_previous_scheduler_interval
                self._clear_restore_flags()
                self._complete_restore_release(
                    restart_scheduler=restart_scheduler,
                    interval=interval,
                    restart_prune=restart_prune,
                )
            except BaseException:
                self._restore_hold_old_gateway = False
                previous_gateway = self._restore_previous_gateway
                self._restore_previous_gateway = None
                if previous_gateway is not None:
                    failed_gateway: Any | None = None
                    with self._gateway_lock:
                        if self.gateway is not previous_gateway:
                            failed_gateway = self.gateway
                            self.gateway = previous_gateway
                    if failed_gateway is not None:
                        self._retire_gateway(failed_gateway)
                elif getattr(self, "gateway", None) is not old_gateway:
                    with self._gateway_lock:
                        failed_gateway = self.gateway
                        self.gateway = old_gateway
                    self._retire_gateway(failed_gateway)
                self.mcp_config_store = old_mcp_store
                if new_manager is not None:
                    try:
                        new_manager.close()
                    except Exception:
                        pass
                self._rollback_restore_snapshot()
                self._restore_state = state
                self._restore_auto_prune_was_running = bool(state.get("auto_prune_was_running"))
                self._restore_scheduler_was_running = bool(state.get("scheduler_was_running"))
                self._finish_restore_release()
                raise

    def _release_restore_maintenance(self) -> None:
        cm = self._restore_maintenance
        self._restore_maintenance = None
        if cm is not None:
            try:
                cm.__exit__(None, None, None)
            except Exception:
                pass

    def _finish_restore_release(self) -> None:
        self._release_restore_maintenance()
        self._restore_owner_thread = None
        self._restore_hold_old_gateway = False
        self._restore_previous_gateway = None
        state = self._restore_state
        if state is not None:
            self._manager = state["manager"]
            self.watchlist_store = state["watchlist_store"]
            self.team = state["team"]
            self.provider_store = state["provider_store"]
            self.mcp_config_store = state["mcp_config_store"]
            self.provider = state["provider"]
            self.redactor = state["redactor"]
            self.retention_policy = state["retention_policy"]
            self.retention_ttl_days = state["retention_ttl_days"]
            self.auto_prune_enabled = state["auto_prune_enabled"]
            self.watchlist_scheduler_interval = state["watchlist_scheduler_interval"]
        self._restore_state = None
        if not self._stopping.is_set():
            self._engine_stop.clear()
        restart_scheduler = bool(getattr(self, "_restore_scheduler_was_running", False))
        restart_prune = bool(getattr(self, "_restore_auto_prune_was_running", False))
        interval = self._restore_previous_scheduler_interval
        self._clear_restore_flags()
        self._complete_restore_release(
            restart_scheduler=restart_scheduler,
            interval=interval,
            restart_prune=restart_prune,
        )

    def abort_restore(self) -> None:
        """Release restore gate after a failed restore without losing old refs."""

        if self._restore_state is None:
            self._release_restore_maintenance()
            self._restore_owner_thread = None
            self._rollback_restore_snapshot()
            with self._restore_cond:
                self._restoring = False
                self._restore_cond.notify_all()
            return
        with self._bypass_restore_guard():
            self._rollback_restore_snapshot()
            self._restore_auto_prune_was_running = bool(
                self._restore_state.get("auto_prune_was_running")
            )
            self._restore_scheduler_was_running = bool(
                self._restore_state.get("scheduler_was_running")
            )
            self._finish_restore_release()

    def invalidate_stores(self) -> None:
        """Close cached case stores so subsequent reads reopen from disk."""

        manager = self.manager
        clear_search_cache(manager)
        manager.invalidate()

    # -------------------------------------------------------------------- media

    def _resolve_media_ownership(
        self,
        *,
        case_id: str | None,
        evidence_id: str | None,
    ) -> tuple[str | None, str | None]:
        """Validate optional media ownership against existing cases/evidence."""
        normalized_case: str | None = None
        normalized_evidence: str | None = None
        if case_id is not None:
            normalized_case = case_id.strip()
            if not normalized_case:
                raise ValueError("case_id must not be empty")
        if evidence_id is not None:
            normalized_evidence = evidence_id.strip()
            if not normalized_evidence:
                raise ValueError("evidence_id must not be empty")
        if normalized_case is not None:
            with self.manager.lease_store(normalized_case) as store:
                case = store.get_case()
                normalized_case = case.id
                if normalized_evidence is not None:
                    record = store.get_evidence(normalized_evidence)
                    if record is None:
                        raise KeyError(f"evidence not found: {normalized_evidence}")
                    if record.case_id != normalized_case:
                        raise ValueError("evidence does not belong to case")
        elif normalized_evidence is not None:
            resolved_case_id: str | None = None
            for case in self.manager.list_cases():
                with self.manager.lease_store(case.id) as store:
                    record = store.get_evidence(normalized_evidence)
                if record is not None:
                    resolved_case_id = record.case_id
                    break
            if resolved_case_id is None:
                raise KeyError(f"evidence not found: {normalized_evidence}")
            normalized_case = resolved_case_id
        return normalized_case, normalized_evidence

    @_service_mutation
    def fetch_media(
        self,
        url: str,
        *,
        case_id: str | None = None,
        evidence_id: str | None = None,
    ) -> MediaResult:
        resolved_case_id, resolved_evidence_id = self._resolve_media_ownership(
            case_id=case_id,
            evidence_id=evidence_id,
        )
        return self.media_proxy.fetch(
            url,
            case_id=resolved_case_id,
            evidence_id=resolved_evidence_id,
        )

    @_service_mutation
    def compute_entity_avatar_hash(
        self,
        case_id: str,
        entity_id: str,
        *,
        fetcher: Callable[[str], Any] | bytes | bytearray | None = None,
        image_bytes: bytes | bytearray | None = None,
        operator: str | None = None,
    ) -> dict[str, Any]:
        """Fetch an entity photo via the SSRF-safe media proxy, compute its
        perceptual dHash, and persist ``attributes["avatar_dhash"]`` through
        the normal entity update/NODE_UPDATED audit path.
        """
        with self.manager.lease_store(case_id) as store:
            research_map = store.get_map(case_id)
        node = next((item for item in research_map.nodes if item.id == entity_id), None)
        if node is None:
            raise KeyError(f"entity not found: {entity_id}")
        if not isinstance(node, EntityNode):
            raise ValueError("only entity nodes can have an avatar hash")
        photo_url = node.photo_url
        if not photo_url:
            raw_fallback = node.attributes.get("avatar_url") or node.attributes.get("photo_url")
            if isinstance(raw_fallback, str) and raw_fallback.strip():
                cleaned = safe_http_url(raw_fallback)
                if cleaned is None:
                    raise ValueError("entity avatar URL is invalid")
                photo_url = cleaned
        if not photo_url:
            raise ValueError("entity has no photo_url/avatar_url to hash")

        content: bytes
        if image_bytes is not None:
            if not isinstance(image_bytes, (bytes, bytearray)):
                raise ValueError("image_bytes must be bytes")
            content = bytes(image_bytes)
        elif fetcher is None:
            result = self.media_proxy.fetch(photo_url)
            content = result.content
        elif isinstance(fetcher, (bytes, bytearray)):
            content = bytes(fetcher)
        elif callable(fetcher):
            try:
                fetched = fetcher(photo_url)
            except ValueError:
                raise
            except Exception as exc:
                raise ValueError(f"avatar fetch failed: {exc}") from exc
            if isinstance(fetched, (bytes, bytearray)):
                content = bytes(fetched)
            elif isinstance(fetched, MediaResult):
                content = fetched.content
            else:
                fetched_content = getattr(fetched, "content", None)
                if isinstance(fetched_content, (bytes, bytearray)):
                    content = bytes(fetched_content)
                else:
                    raise ValueError("avatar fetcher must return image bytes")
        else:
            raise ValueError("avatar fetcher must be bytes, a callable, or None")

        self.media_proxy.associate(photo_url, case_id=case_id)
        digest = dhash_from_bytes(content)
        attributes = dict(node.attributes)
        attributes["avatar_dhash"] = digest
        updated = self.update_entity(
            case_id,
            entity_id,
            updates={"attributes": attributes},
            operator=operator,
        )
        self.diagnostics.log(
            "info",
            "entity_avatar_hash_computed",
            case_id=case_id,
            entity_id=entity_id,
            avatar_dhash=digest,
        )
        return {
            "case_id": case_id,
            "entity_id": entity_id,
            "avatar_dhash": digest,
            "node": updated["node"],
            "updated_fields": updated["updated_fields"],
            "map": updated["map"],
        }

    def classify_target(self, value: str, override: str | None = None) -> dict[str, Any]:
        """Classify a selector/target deterministically (see target_classifier)."""
        return classify_target_value(value, override=override).model_dump(mode="json")

    # ------------------------------------------------------------------- MCP UI

    def get_mcp_config(self) -> dict[str, Any]:
        gateway = self._acquire_gateway_ref()
        try:
            health = gateway.health_snapshot()
        finally:
            self._release_gateway_ref(gateway)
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
            "health": health,
        }

    def _snapshot_mcp_config_text(self) -> str | None:
        path = self.mcp_config_store.path
        try:
            return path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None

    def _restore_mcp_config_text(self, previous: str | None) -> None:
        path = self.mcp_config_store.path
        try:
            if previous is None:
                path.unlink(missing_ok=True)
            else:
                secure_write_text(path, previous, mode=0o600)
        except OSError as exc:
            try:
                self.diagnostics.log(
                    "error",
                    "mcp_config_rollback_failed",
                    path=str(path),
                    error=str(exc),
                )
            except Exception:
                pass
            raise RuntimeError(f"MCP config rollback failed: {exc}") from exc

    @_service_mutation
    def reload_gateway(self) -> dict[str, Any]:
        with self._reload_lock:
            try:
                configs = self.mcp_config_store.load()
            except (ValueError, OSError) as exc:
                raise ValueError(f"MCP reload failed: {exc}") from exc
            new_gateway = MCPGateway(configs)
            try:
                new_gateway.connect()
            except ToolGatewayError as exc:
                new_gateway.close()
                raise ValueError(f"MCP reload failed: {exc}") from exc
            with self._gateway_lock:
                old_gateway = self.gateway
                self.gateway = new_gateway
            try:
                try:
                    tool_count = len(new_gateway.list_manifests())
                except Exception:
                    tool_count = 0
                result = self.get_mcp_config()
            except BaseException:
                with self._gateway_lock:
                    if self.gateway is new_gateway:
                        self.gateway = old_gateway
                self._retire_gateway(new_gateway)
                raise
            if self._restore_hold_old_gateway:
                self._restore_previous_gateway = old_gateway
            else:
                self._retire_gateway(old_gateway)
            try:
                self.diagnostics.log(
                    "info",
                    "mcp_gateway_reloaded",
                    server_count=len(configs),
                    tool_count=tool_count,
                )
            except Exception:
                pass
            return result

    def _rollback_mcp_config_or_raise(self, previous: str | None, original: BaseException) -> None:
        try:
            self._restore_mcp_config_text(previous)
        except Exception as rollback_exc:
            raise RuntimeError(
                f"{original}; MCP config rollback failed: {rollback_exc}"
            ) from rollback_exc

    @_service_mutation
    def save_mcp_server(self, config: MCPServerConfig) -> dict[str, Any]:
        validate_config_for_api(config)
        previous = self._snapshot_mcp_config_text()
        self.mcp_config_store.upsert(config)
        try:
            result = self.reload_gateway()
        except BaseException as exc:
            self._rollback_mcp_config_or_raise(previous, exc)
            raise
        self.diagnostics.log(
            "info",
            "mcp_server_saved",
            server_id=config.id,
            sandbox=config.sandbox.value,
            tool_count=len(config.tool_overrides),
        )
        return result

    @_service_mutation
    def delete_mcp_server(self, server_id: str) -> dict[str, Any]:
        previous = self._snapshot_mcp_config_text()
        self.mcp_config_store.delete(server_id)
        try:
            result = self.reload_gateway()
        except BaseException as exc:
            self._rollback_mcp_config_or_raise(previous, exc)
            raise
        self.diagnostics.log("info", "mcp_server_deleted", server_id=server_id)
        return result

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

    # -------------------------------------------------------------------- team

    @_service_mutation
    def add_team_member(self, name: str, role: Role) -> tuple[dict[str, Any], str]:
        return self.team.add_member(name, role)

    @_service_mutation
    def update_team_member(self, member_id: str, role: Role) -> dict[str, Any]:
        return self.team.update_member(member_id, role)

    @_service_mutation
    def delete_team_member(self, member_id: str) -> None:
        self.team.remove_member(member_id)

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
        gateway = self._acquire_gateway_ref()
        try:
            try:
                tools = [manifest.model_dump(mode="json") for manifest in gateway.list_manifests()]
                tool_error: str | None = None
            except ToolGatewayError as exc:
                tools = []
                tool_error = str(exc)
        finally:
            self._release_gateway_ref(gateway)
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
            "auto_prune_expired": self.auto_prune_enabled,
            "auto_prune_interval_seconds": self._auto_prune_interval,
            "first_run_onboarding": {
                "seeded_web_defaults": self.onboarded_first_run,
                "config_path": str(self.mcp_config_store.path),
            },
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

    @_service_mutation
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

    @_service_mutation
    def delete_provider_profile(self, profile_id: str) -> dict[str, Any]:
        self.provider_store.delete_profile(profile_id)
        self.diagnostics.log("info", "provider_profile_deleted", profile_id=profile_id)
        return self.list_provider_profiles()

    @_service_mutation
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

    @_service_mutation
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

    def list_cases_page(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        page_limit = validate_page_limit(
            limit,
            default=DEFAULT_PAGE_LIMIT,
            maximum=MAX_PAGE_LIMIT,
        )
        page, next_cursor = paginate_by_key(
            self.manager.list_cases(),
            limit=page_limit,
            cursor=cursor,
            key_func=lambda case: (case.created_at.isoformat(), case.id),
            reverse=True,
        )
        return page_envelope(
            [case.model_dump(mode="json") for case in page],
            limit=page_limit,
            next_cursor=next_cursor,
            has_more=next_cursor is not None,
        )

    def search(
        self,
        *,
        query: str,
        case_id: str | None = None,
        limit: int = 30,
        offset: int = 0,
    ) -> dict[str, Any]:
        return search_cases(
            self.manager,
            query=query,
            case_id=case_id,
            limit=limit,
            offset=offset,
        )

    def get_case(self, case_id: str) -> CaseRecord:
        return self.manager.get_store(case_id).get_case()

    def get_map(self, case_id: str, *, branch_id: str | None = None) -> ResearchMap:
        return self.manager.get_store(case_id).get_map(case_id, branch_id=branch_id)

    @staticmethod
    def _render_revision(store: Any) -> tuple[Any, ...]:
        """Return a cheap cache revision including DB/WAL file mutations."""

        revision: list[Any] = [store.latest_seq()]
        for suffix in ("", "-wal"):
            path = Path(f"{store.db_path}{suffix}")
            try:
                stat = path.stat()
            except OSError:
                revision.append(None)
            else:
                revision.append((stat.st_mtime_ns, stat.st_size))
        return tuple(revision)

    @staticmethod
    def _cache_get(
        store: Any,
        attr: str,
        key: tuple[Any, ...],
    ) -> dict[str, Any] | None:
        cache = getattr(store, attr, None)
        if not isinstance(cache, dict):
            return None
        value = cache.get(key)
        if not isinstance(value, dict):
            return None
        return copy.deepcopy(value)

    @staticmethod
    def _cache_put(
        store: Any,
        attr: str,
        key: tuple[Any, ...],
        value: dict[str, Any],
    ) -> None:
        cache = getattr(store, attr, None)
        if not isinstance(cache, dict):
            cache = {}
            setattr(store, attr, cache)
        if len(cache) >= 8:
            cache.clear()
        cache[key] = copy.deepcopy(value)

    @staticmethod
    def _is_binary_content_type(content_type: Any) -> bool:
        normalized = str(content_type or "").strip().lower().split(";", 1)[0]
        if not normalized:
            return False
        if normalized.startswith(("image/", "audio/", "video/", "font/")):
            return True
        return normalized in {
            "application/octet-stream",
            "application/pdf",
            "application/zip",
            "application/gzip",
            "application/x-gzip",
            "application/x-tar",
            "application/wasm",
        }

    def build_dossier(self, case_id: str, *, branch_id: str | None = None) -> dict[str, Any]:
        store = self.manager.get_store(case_id)
        cache_key = (case_id, branch_id, self._render_revision(store))
        cached = self._cache_get(store, "_scout_dossier_cache", cache_key)
        if cached is not None:
            return cached
        case = store.get_case()
        research_map = store.get_map(case_id, branch_id=branch_id)
        evidence = store.list_evidence()
        events = store.list_events()

        def _load_content(record: Any) -> bytes | None:
            if ScoutService._is_binary_content_type(getattr(record, "content_type", "")):
                return None
            try:
                return store.blobs.read_prefix(record.blob_ref, MAX_DOSSIER_CONTENT_BYTES + 1)
            except (FileNotFoundError, OSError, ValueError):
                return None

        dossier = build_dossier(
            case,
            research_map,
            evidence,
            events,
            content_loader=_load_content,
        )
        self._cache_put(store, "_scout_dossier_cache", cache_key, dossier)
        return dossier

    @staticmethod
    def _bytes_look_binary(raw: bytes) -> bool:
        if not raw:
            return False
        if b"\x00" in raw:
            return True
        sample = raw[:1024]
        control = sum(1 for byte in sample if byte < 32 and byte not in (9, 10, 13))
        return control / len(sample) > 0.30

    @staticmethod
    def _evidence_preview(store: Any, record: Any) -> tuple[bool, str]:
        try:
            raw = store.blobs.read_prefix(record.blob_ref, _EVIDENCE_PREVIEW_MAX_BYTES + 1)
        except (FileNotFoundError, OSError, ValueError):
            return False, ""
        truncated = len(raw) > _EVIDENCE_PREVIEW_MAX_BYTES
        if truncated:
            raw = raw[:_EVIDENCE_PREVIEW_MAX_BYTES]
        binary_type = ScoutService._is_binary_content_type(getattr(record, "content_type", ""))
        if binary_type or ScoutService._bytes_look_binary(raw):
            return True, "[binary content omitted]"
        text = raw.decode("utf-8", errors="replace")
        if truncated and text.endswith("\ufffd"):
            text = text[:-1]
        if truncated or len(text) > _EVIDENCE_PREVIEW_MAX_CHARS:
            text = text[:_EVIDENCE_PREVIEW_MAX_CHARS]
            return True, f"{text}\n... [truncated]"
        return True, text

    @staticmethod
    def _evidence_detail_payload(
        store: Any,
        record: Any,
    ) -> dict[str, Any]:
        data = record.model_dump(mode="json")
        exists, preview = ScoutService._evidence_preview(store, record)
        return {**data, "blob_exists": exists, "preview": preview}

    def list_evidence_details(self, case_id: str) -> list[dict[str, Any]]:
        store = self.manager.get_store(case_id)
        items: list[dict[str, Any]] = []
        for record in store.list_evidence():
            items.append(self._evidence_detail_payload(store, record))
        return items

    def list_evidence_details_page(
        self,
        case_id: str,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        store = self.manager.get_store(case_id)
        page_limit = validate_page_limit(
            limit,
            default=DEFAULT_PAGE_LIMIT,
            maximum=MAX_PAGE_LIMIT,
        )
        after_rowid = 0
        if cursor is not None:
            payload = decode_cursor(cursor)
            raw_rowid = payload.get("rowid")
            if isinstance(raw_rowid, bool) or not isinstance(raw_rowid, int) or raw_rowid < 0:
                raise ValueError("invalid cursor")
            after_rowid = raw_rowid
        rows, has_more = store.list_evidence_page(after_rowid=after_rowid, limit=page_limit)
        items = [self._evidence_detail_payload(store, record) for _, record in rows]
        next_cursor = encode_cursor({"rowid": rows[-1][0]}) if has_more and rows else None
        return page_envelope(
            items,
            limit=page_limit,
            next_cursor=next_cursor,
            has_more=has_more,
        )

    def get_evidence_detail(self, case_id: str, evidence_id: str) -> dict[str, Any]:
        store = self.manager.get_store(case_id)
        record = store.get_evidence(evidence_id)
        if record is None:
            raise KeyError(f"evidence not found: {evidence_id}")
        exists = True
        raw_text = ""
        truncated = False
        try:
            raw_bytes = store.blobs.read_prefix(record.blob_ref, _EVIDENCE_RAW_TEXT_MAX_BYTES)
        except (FileNotFoundError, OSError, ValueError):
            exists = False
        else:
            decoded = raw_bytes.decode("utf-8", errors="replace")
            truncated = len(decoded) > _EVIDENCE_RAW_TEXT_LIMIT
            raw_text = decoded[:_EVIDENCE_RAW_TEXT_LIMIT]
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

    @_service_mutation
    def add_attachment(
        self,
        case_id: str,
        filename: str,
        data: bytes | Path,
        *,
        content_type: str | None = None,
        source: str | None = None,
        operator: str | None = None,
    ) -> AttachmentRecord:
        store = self.manager.get_store(case_id)
        max_bytes = self._attachment_max_bytes()
        safe_name = sanitize_filename(filename)
        if isinstance(data, Path):
            size_hint = data.stat().st_size
            if size_hint > max_bytes:
                raise ValueError(f"attachment exceeds maximum size of {max_bytes} bytes")
            with data.open("rb") as handle:
                head = handle.read(64)
                handle.seek(0)
                guessed = guess_content_type(safe_name, head)
                try:
                    sha256, size_bytes, blob_ref = store.blobs.put_stream(
                        handle, max_bytes=max_bytes
                    )
                except ValueError as exc:
                    if "maximum size" in str(exc):
                        raise ValueError(
                            f"attachment exceeds maximum size of {max_bytes} bytes"
                        ) from exc
                    raise
        else:
            if len(data) > max_bytes:
                raise ValueError(f"attachment exceeds maximum size of {max_bytes} bytes")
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

    @_service_mutation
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

    @_service_mutation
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
        with self._mutation_guard():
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
            self._register_active_run(case_id, run.id)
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
        should_resume = False
        with self._mutation_guard():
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
            # CAS the pending approval so concurrent resolves emit exactly one
            # decision/event sequence and cannot both resume the run.
            if not store.save_approval_if_status(approval, {ApprovalStatus.PENDING}):
                raise ValueError("approval has already been resolved")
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
                should_resume = True
        if should_resume:
            assert run is not None
            try:
                run_after = self.resume_run(case_id, run.id, background=background)
            except ValueError:
                # A concurrent cancel may have made the run terminal between
                # reading it and resuming; report the decided approval cleanly.
                try:
                    with self._mutation_guard():
                        run_after = self.manager.get_store(case_id).get_run(run.id) or run
                except Exception:
                    run_after = run
        return {
            "approval": approval.model_dump(mode="json"),
            "run": run_after.model_dump(mode="json") if run_after is not None else None,
        }

    def _safe_execute(self, case_id: str, run_id: str) -> RunRecord | None:
        generation = self._state_generation
        depth = int(getattr(self._guard_local, "safe_execute_depth", 0))
        self._guard_local.safe_execute_depth = depth + 1
        try:
            return self._execute_run(case_id, run_id)
        except Exception as exc:
            error_text = f"unhandled runtime error: {exc}"
            if self._state_generation != generation:
                return None
            try:
                with self._bypass_restore_guard():
                    with self.manager.lease_store(case_id) as store:

                        def fail_unhandled(current: RunRecord) -> bool:
                            if current.status in {
                                RunStatus.COMPLETED,
                                RunStatus.FAILED,
                                RunStatus.CANCELLED,
                            }:
                                return False
                            current.status = RunStatus.FAILED
                            current.error = error_text
                            current.ended_at = utc_now()
                            return True

                        with store._lock:
                            run, changed = store.update_run(run_id, fail_unhandled)
                            if run is not None and changed:
                                if not store.has_run_event(run_id, EventType.RUN_COMPLETED):
                                    store.append_event(
                                        EventType.RUN_COMPLETED,
                                        Actor.SYSTEM,
                                        {
                                            "run_id": run_id,
                                            "status": "failed",
                                            "error": error_text,
                                        },
                                        run_id=run_id,
                                    )
                            elif run is not None and run.status in {
                                RunStatus.FAILED,
                                RunStatus.CANCELLED,
                            }:
                                if not store.has_run_event(run_id, EventType.RUN_COMPLETED):
                                    store.append_event(
                                        EventType.RUN_COMPLETED,
                                        Actor.SYSTEM,
                                        {
                                            "run_id": run_id,
                                            "status": run.status.value,
                                            "error": run.error,
                                        },
                                        run_id=run_id,
                                    )
            except Exception:
                pass
            return None
        finally:
            self._guard_local.safe_execute_depth = depth
            try:
                if self._state_generation == generation:
                    try:
                        with self._bypass_restore_guard():
                            self._finalize_watchlist_for_run(run_id)
                    except Exception as exc:
                        self.diagnostics.log(
                            "error",
                            "watchlist_finalize_error",
                            case_id=case_id,
                            run_id=run_id,
                            error=str(exc),
                        )
            finally:
                self._unregister_active_run(run_id)

    def _execute_run(self, case_id: str, run_id: str) -> RunRecord:
        self._register_active_run(case_id, run_id)
        current_thread = threading.current_thread()
        thread_key: str | None = None
        with self._thread_lock:
            if not any(thread is current_thread for thread in self._threads.values()):
                thread_key = f"run-thread:{run_id}"
                self._threads[thread_key] = current_thread
        try:
            if self._stopping.is_set() or self._closed or self._engine_stop.is_set():
                raise RuntimeError("Scout service is shutting down")
            generation = self._state_generation
            store = self.manager.acquire_store(case_id)
            pin_transferred = False
            try:
                run_record = store.get_run(run_id)
                profile_id = (
                    run_record.provider_profile if run_record is not None else None
                ) or self.provider_store.default_profile_id()
                provider, _ = self.get_provider_profile(
                    profile_id,
                    model_override=run_record.model_name if run_record is not None else None,
                )
                # Hand the setup pin directly to the engine. The engine adopts it
                # as its run-lifetime pin instead of acquiring a second pin, which
                # also stays valid if the store was evicted (closing) during setup.
                pin_transferred = True
                try:
                    engine = RunEngine(
                        store,
                        provider,
                        cast(Any, _ServiceGatewayProxy(self)),
                        self.policy,
                        redactor=self.redactor,
                        retention_policy=self.retention_policy,
                        retention_ttl_days=self.retention_ttl_days,
                        stopping=self._engine_stop,
                        store_pin_held=True,
                    )
                except BaseException:
                    if provider is not self.provider:
                        self._safe_close_resource(provider)
                    raise
            finally:
                if not pin_transferred:
                    store.release_pin()
            started = time.monotonic()
            try:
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
                    if provider is not self.provider:
                        self._safe_close_resource(provider)
                    if self._state_generation == generation and not getattr(
                        self._guard_local, "safe_execute_depth", 0
                    ):
                        try:
                            with self._bypass_restore_guard():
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
            finally:
                engine.close()
                if thread_key is not None:
                    with self._thread_lock:
                        self._threads.pop(thread_key, None)
        finally:
            self._unregister_active_run(run_id)

    def _spawn(self, key: str, target: Any) -> None:
        if self._stopping.is_set() or self._closed:
            raise RuntimeError("Scout service is shutting down")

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

    def list_runs(self, case_id: str, *, include_checkpoint: bool = True) -> list[RunRecord]:
        return self.manager.get_store(case_id).list_runs(include_checkpoint=include_checkpoint)

    def list_runs_page(
        self,
        case_id: str,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        include_checkpoint: bool = True,
    ) -> dict[str, Any]:
        page_limit = validate_page_limit(
            limit,
            default=DEFAULT_PAGE_LIMIT,
            maximum=MAX_PAGE_LIMIT,
        )
        page, next_cursor = paginate_by_key(
            self.list_runs(case_id, include_checkpoint=include_checkpoint),
            limit=page_limit,
            cursor=cursor,
            key_func=lambda run: (run.created_at.isoformat(), run.id),
            reverse=True,
        )
        return page_envelope(
            [self.serialize_run(run, include_checkpoint=include_checkpoint) for run in page],
            limit=page_limit,
            next_cursor=next_cursor,
            has_more=next_cursor is not None,
        )

    @staticmethod
    def serialize_run(run: RunRecord, *, include_checkpoint: bool = True) -> dict[str, Any]:
        """Serialize a run, optionally omitting the large checkpoint payload."""

        if include_checkpoint:
            return run.model_dump(mode="json")
        return run.model_dump(mode="json", exclude={"checkpoint"})

    def case_event_version(self, case_id: str) -> int:
        """Return the in-process event version for a case (SSE wake-ups)."""

        return self.manager.event_version(case_id)

    def wait_for_case_event(self, case_id: str, version: int, timeout: float) -> int:
        """Wait for a case event version change (call from a worker thread)."""

        return self.manager.wait_for_case_event(case_id, version, timeout)

    def subscribe_case_events(
        self,
        case_id: str,
        callback: Callable[[int], None],
    ) -> Callable[[], None]:
        """Register an append_event callback for a case; returns unsubscribe."""

        return self.manager.get_store(case_id).subscribe_events(callback)

    @staticmethod
    def _events_payload(
        store: Any,
        *,
        after_seq: int,
        run_id: str | None,
        limit: int | None,
    ) -> Any:
        if after_seq < 0:
            raise ValueError("after_seq must be >= 0")
        if limit is None:
            return [
                event.model_dump(mode="json")
                for event in store.list_events(after_seq=after_seq, run_id=run_id)
            ]
        page_limit = validate_page_limit(
            limit,
            default=DEFAULT_PAGE_LIMIT,
            maximum=MAX_PAGE_LIMIT,
        )
        events = store.list_events(after_seq=after_seq, run_id=run_id, limit=page_limit + 1)
        has_more = len(events) > page_limit
        page = events[:page_limit]
        next_after_seq = page[-1].seq if page else after_seq
        next_cursor = encode_cursor({"after_seq": next_after_seq}) if has_more else None
        return {
            **page_envelope(
                [event.model_dump(mode="json") for event in page],
                limit=page_limit,
                next_cursor=next_cursor,
                has_more=has_more,
            ),
            "next_after_seq": next_after_seq,
        }

    def get_run_events(
        self,
        case_id: str,
        run_id: str,
        *,
        after_seq: int = 0,
        limit: int | None = None,
    ) -> Any:
        store = self.manager.get_store(case_id)
        return self._events_payload(
            store,
            after_seq=after_seq,
            run_id=run_id,
            limit=limit,
        )

    def get_case_events(
        self,
        case_id: str,
        *,
        after_seq: int = 0,
        limit: int | None = None,
    ) -> Any:
        store = self.manager.get_store(case_id)
        return self._events_payload(
            store,
            after_seq=after_seq,
            run_id=None,
            limit=limit,
        )

    @_service_mutation
    def pause_run(self, case_id: str, run_id: str) -> RunRecord:
        store = self.manager.get_store(case_id)
        run = self.get_run(case_id, run_id)
        if run.status not in {RunStatus.RUNNING, RunStatus.AWAITING_APPROVAL}:
            raise ValueError(f"cannot pause run in status {run.status.value}")

        def pause(current: RunRecord) -> bool:
            if current.status not in {RunStatus.RUNNING, RunStatus.AWAITING_APPROVAL}:
                return False
            current.status = RunStatus.PAUSED
            return True

        updated, changed = store.update_run(run.id, pause)
        if not changed or updated is None:
            raise ValueError("run status changed concurrently; cannot pause")
        store.append_event(
            EventType.RUN_PAUSED,
            Actor.ANALYST,
            {"run_id": updated.id},
            run_id=updated.id,
        )
        return updated

    @_service_mutation
    def cancel_run(self, case_id: str, run_id: str) -> RunRecord:
        store = self.manager.get_store(case_id)
        run = self.get_run(case_id, run_id)
        if run.status in {RunStatus.COMPLETED, RunStatus.FAILED, RunStatus.CANCELLED}:
            return run

        def cancel(current: RunRecord) -> bool:
            if current.status in {
                RunStatus.COMPLETED,
                RunStatus.FAILED,
                RunStatus.CANCELLED,
            }:
                return False
            current.status = RunStatus.CANCELLED
            current.error = None
            current.ended_at = utc_now()
            return True

        updated, changed = store.update_run(run.id, cancel)
        if updated is None:
            raise KeyError(f"run not found: {run_id}")
        if not changed:
            return updated
        run = updated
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
            if not store.save_approval_if_status(resolved, {ApprovalStatus.PENDING}):
                continue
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
        if not store.has_run_event(run.id, EventType.RUN_CANCELLED):
            store.append_event(
                EventType.RUN_CANCELLED,
                Actor.ANALYST,
                {"run_id": run.id},
                run_id=run.id,
            )
        already_completed = store.has_run_event(run.id, EventType.RUN_COMPLETED)
        if not already_completed:
            store.append_event(
                EventType.RUN_COMPLETED,
                Actor.SYSTEM,
                {
                    "run_id": run.id,
                    "status": "cancelled",
                    "stop_reason": "cancelled",
                },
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
        with self._mutation_guard():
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

            def mark_running(current: RunRecord) -> bool:
                if current.status not in {RunStatus.AWAITING_APPROVAL, RunStatus.PAUSED}:
                    return False
                current.status = RunStatus.RUNNING
                current.error = None
                current.ended_at = None
                return True

            updated, changed = store.update_run(run.id, mark_running)
            if updated is None:
                raise KeyError(f"run not found: {run_id}")
            if not changed:
                if updated.status is RunStatus.RUNNING:
                    return updated
                raise ValueError(f"cannot resume run in status {updated.status.value}")
            run = updated
            store.append_event(
                EventType.RUN_RESUMED,
                Actor.ANALYST,
                {"run_id": run.id},
                run_id=run.id,
            )
            if background:
                self._spawn(f"run:{run.id}", lambda: self._safe_execute(case_id, run.id))
                return run
            self._register_active_run(case_id, run.id)
        return self._execute_run(case_id, run.id)

    @_service_mutation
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

    @_service_mutation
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

    @_service_mutation
    def merge_run(
        self,
        case_id: str,
        branch_run_id: str,
        *,
        node_ids: list[str] | None = None,
        edge_ids: list[str] | None = None,
        conflict_policy: str = "prefer_branch",
        operator: str | None = None,
    ) -> dict[str, Any]:
        if conflict_policy not in {"prefer_branch", "prefer_main", "fail"}:
            raise ValueError(f"unknown conflict_policy: {conflict_policy}")
        store = self.manager.get_store(case_id)
        branch_run = self.get_run(case_id, branch_run_id)
        if branch_run.branch_id is None:
            raise ValueError("run is not a branch run")
        branch_map = store.get_map(case_id, branch_id=branch_run.branch_id)
        main_map = store.get_map(case_id)
        main_nodes = {node.id: node for node in main_map.nodes}
        main_edges = {edge.id: edge for edge in main_map.edges}
        branch_nodes_by_id = {node.id: node for node in branch_map.nodes}
        branch_edges_by_id = {edge.id: edge for edge in branch_map.edges}

        skipped_node_ids: list[str] = []
        if node_ids is not None:
            unknown_nodes = [item for item in node_ids if item not in branch_nodes_by_id]
            if unknown_nodes:
                raise ValueError("node ids not found in branch map: " + ", ".join(unknown_nodes))
            selected_node_ids = set(node_ids)
            selected_nodes = [node for node in branch_map.nodes if node.id in selected_node_ids]
        else:
            selected_nodes = list(branch_map.nodes)

        node_conflicts: list[dict[str, Any]] = []
        node_updates: list[tuple[str, ResearchNode]] = []
        for node in selected_nodes:
            existing = main_nodes.get(node.id)
            if existing is None:
                node_updates.append(("add", node))
                continue
            conflict = node_conflict(existing, node, resolution=conflict_policy)
            if conflict is None:
                skipped_node_ids.append(node.id)
                continue
            node_conflicts.append(conflict)
            if conflict_policy == "prefer_branch":
                node_updates.append(("update", node))
            else:
                skipped_node_ids.append(node.id)

        final_nodes_by_id: dict[str, ResearchNode] = dict(main_nodes)
        for _, node in node_updates:
            final_nodes_by_id[node.id] = node

        def _edge_available(edge: ResearchEdge) -> bool:
            for endpoint in (edge.source_id, edge.target_id):
                if endpoint not in final_nodes_by_id:
                    return False
            for evidence_id in edge.evidence_ids:
                target = final_nodes_by_id.get(evidence_id)
                if not isinstance(target, EvidenceNode):
                    return False
            return True

        skipped_edge_ids: list[str] = []
        if edge_ids is not None:
            unknown_edges = [item for item in edge_ids if item not in branch_edges_by_id]
            if unknown_edges:
                raise ValueError("edge ids not found in branch map: " + ", ".join(unknown_edges))
            selected_edge_ids = set(edge_ids)
            selected_edges = [edge for edge in branch_map.edges if edge.id in selected_edge_ids]
            for edge in selected_edges:
                if not _edge_available(edge):
                    raise ValueError(
                        f"edge {edge.id} references nodes not present in target map; "
                        "include required branch nodes in node_ids"
                    )
        else:
            selected_edges = []
            for edge in branch_map.edges:
                if _edge_available(edge):
                    selected_edges.append(edge)
                else:
                    skipped_edge_ids.append(edge.id)

        edge_conflicts: list[dict[str, Any]] = []
        edge_updates: list[tuple[str, ResearchEdge]] = []
        for edge in selected_edges:
            existing_edge = main_edges.get(edge.id)
            if existing_edge is None:
                edge_updates.append(("add", edge))
                continue
            conflict = edge_conflict(existing_edge, edge, resolution=conflict_policy)
            if conflict is None:
                skipped_edge_ids.append(edge.id)
                continue
            edge_conflicts.append(conflict)
            if conflict_policy == "prefer_branch":
                edge_updates.append(("update", edge))
            else:
                skipped_edge_ids.append(edge.id)

        conflicts = sorted(
            [*node_conflicts, *edge_conflicts],
            key=lambda item: (0 if item["kind"] == "node" else 1, str(item["id"])),
        )
        if conflict_policy == "fail" and conflicts:
            failure_payload: dict[str, Any] = {
                "branch_run_id": branch_run.id,
                "branch_id": branch_run.branch_id,
                "parent_run_id": branch_run.parent_run_id,
                "conflict_policy": conflict_policy,
                "conflict_count": len(conflicts),
                "conflicts": conflicts,
                "operator": operator or "analyst",
            }
            store.append_event(
                EventType.BRANCH_MERGE_FAILED,
                Actor.ANALYST,
                cast(dict[str, JsonValue], failure_payload),
            )
            self.diagnostics.log(
                "warning",
                "run_merge_conflict",
                case_id=case_id,
                branch_run_id=branch_run.id,
                branch_id=branch_run.branch_id,
                conflict_count=len(conflicts),
                conflict_policy=conflict_policy,
            )
            raise MergeConflictError(
                f"merge conflict: {len(conflicts)} conflicting node(s)/edge(s) "
                "with conflict_policy='fail'",
                conflicts,
            )

        added_nodes = 0
        updated_nodes = 0
        added_edges = 0
        updated_edges = 0
        applied_node_ids: list[str] = []
        applied_edge_ids: list[str] = []
        for action, node in node_updates:
            node_data = node.model_dump(mode="json")
            node_payload: dict[str, Any] = {
                "node": node_data,
                "source_branch_id": branch_run.branch_id,
            }
            if operator is not None:
                node_payload["operator"] = operator
            if action == "add":
                store.append_event(EventType.NODE_ADDED, Actor.ANALYST, node_payload)
                added_nodes += 1
            else:
                store.append_event(EventType.NODE_UPDATED, Actor.ANALYST, node_payload)
                updated_nodes += 1
            applied_node_ids.append(node.id)
        for action, edge in edge_updates:
            edge_data = edge.model_dump(mode="json")
            edge_payload: dict[str, Any] = {
                "edge": edge_data,
                "source_branch_id": branch_run.branch_id,
            }
            if operator is not None:
                edge_payload["operator"] = operator
            store.append_event(EventType.EDGE_ADDED, Actor.ANALYST, edge_payload)
            if action == "add":
                added_edges += 1
            else:
                updated_edges += 1
            applied_edge_ids.append(edge.id)

        summary: dict[str, Any] = {
            "branch_run_id": branch_run.id,
            "branch_id": branch_run.branch_id,
            "parent_run_id": branch_run.parent_run_id,
            "conflict_policy": conflict_policy,
            "added_nodes": added_nodes,
            "updated_nodes": updated_nodes,
            "added_edges": added_edges,
            "updated_edges": updated_edges,
            "applied_node_ids": applied_node_ids,
            "applied_edge_ids": applied_edge_ids,
            "skipped_node_ids": skipped_node_ids,
            "skipped_edge_ids": skipped_edge_ids,
            "conflict_count": len(conflicts),
            "conflicts": conflicts,
            "operator": operator or "analyst",
        }
        store.append_event(
            EventType.BRANCH_MERGED,
            Actor.ANALYST,
            cast(dict[str, JsonValue], dict(summary)),
        )
        self.diagnostics.log(
            "info",
            "run_merged",
            case_id=case_id,
            branch_run_id=branch_run.id,
            branch_id=branch_run.branch_id,
            conflict_policy=conflict_policy,
            added_nodes=added_nodes,
            updated_nodes=updated_nodes,
            conflict_count=len(conflicts),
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
        counts_a = Counter(e.type.value for e in store.iter_events(run_id=run_a))
        counts_b = Counter(e.type.value for e in store.iter_events(run_id=run_b))
        all_types = sorted(set(counts_a) | set(counts_b))
        map_a = store.get_map(case_id, branch_id=a.branch_id)
        map_b = store.get_map(case_id, branch_id=b.branch_id)
        nodes_a = {node.id: node for node in map_a.nodes}
        nodes_b = {node.id: node for node in map_b.nodes}
        edges_a = {edge.id: edge for edge in map_a.edges}
        edges_b = {edge.id: edge for edge in map_b.edges}
        changed_nodes: list[dict[str, Any]] = []
        for node_id in sorted(set(nodes_a) & set(nodes_b)):
            conflict = node_conflict(nodes_a[node_id], nodes_b[node_id])
            if conflict is not None:
                changed_nodes.append(conflict)
        changed_edges: list[dict[str, Any]] = []
        for edge_id in sorted(set(edges_a) & set(edges_b)):
            conflict = edge_conflict(edges_a[edge_id], edges_b[edge_id])
            if conflict is not None:
                changed_edges.append(conflict)
        conflicts = [*changed_nodes, *changed_edges]
        map_diff = {
            "node_ids_only_in_run_a": sorted(set(nodes_a) - set(nodes_b)),
            "node_ids_only_in_run_b": sorted(set(nodes_b) - set(nodes_a)),
            "edge_ids_only_in_run_a": sorted(set(edges_a) - set(edges_b)),
            "edge_ids_only_in_run_b": sorted(set(edges_b) - set(edges_a)),
            "changed_nodes": changed_nodes,
            "changed_edges": changed_edges,
            "conflicts": conflicts,
        }
        return {
            "run_a": {
                "id": a.id,
                "status": a.status.value,
                "mode": a.mode.value,
                "branch_id": a.branch_id,
            },
            "run_b": {
                "id": b.id,
                "status": b.status.value,
                "mode": b.mode.value,
                "branch_id": b.branch_id,
            },
            "event_counts": {
                event_type: {
                    "run_a": counts_a.get(event_type, 0),
                    "run_b": counts_b.get(event_type, 0),
                    "delta": counts_b.get(event_type, 0) - counts_a.get(event_type, 0),
                }
                for event_type in all_types
            },
            "map_diff": map_diff,
            "conflicts": conflicts,
        }

    # --------------------------------------------------------------- approvals

    def list_approvals(
        self, case_id: str, status: ApprovalStatus | None = None
    ) -> list[ApprovalRecord]:
        return self.manager.get_store(case_id).list_approvals(status=status)

    def list_approvals_page(
        self,
        case_id: str,
        *,
        status: ApprovalStatus | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        page_limit = validate_page_limit(
            limit,
            default=DEFAULT_PAGE_LIMIT,
            maximum=MAX_PAGE_LIMIT,
        )
        page, next_cursor = paginate_by_key(
            self.list_approvals(case_id, status=status),
            limit=page_limit,
            cursor=cursor,
            key_func=lambda approval: (approval.created_at.isoformat(), approval.id),
            reverse=True,
        )
        return page_envelope(
            [approval.model_dump(mode="json") for approval in page],
            limit=page_limit,
            next_cursor=next_cursor,
            has_more=next_cursor is not None,
        )

    # --------------------------------------------------------------- decisions

    @_service_mutation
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

    @_service_mutation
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

    @_service_mutation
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

    @_service_mutation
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
        platform_evidence: dict[str, list[str]] | None = None,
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
        clean_platform_evidence = self._clean_platform_evidence(platform_evidence, nodes_by_id)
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
            platform_evidence=clean_platform_evidence,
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

    @staticmethod
    def _clean_entity_list(values: Any, field: str) -> list[str]:
        if values is None:
            return []
        if not isinstance(values, (list, tuple)):
            raise ValueError(f"{field} must be a list")
        cleaned: list[str] = []
        for item in values:
            value = str(item).strip()
            if value and value not in cleaned:
                cleaned.append(value)
        return cleaned

    @staticmethod
    def _clean_platform_evidence(
        values: Any,
        nodes_by_id: dict[str, Any],
    ) -> dict[str, list[str]]:
        if values is None:
            return {}
        if not isinstance(values, dict):
            raise ValueError("platform_evidence must be an object mapping platforms to lists")
        cleaned: dict[str, list[str]] = {}
        for raw_platform, raw_ids in values.items():
            platform = str(raw_platform).strip()
            if not platform:
                raise ValueError("platform_evidence platform names must not be empty")
            if platform in cleaned:
                raise ValueError("platform_evidence must not contain duplicate platforms")
            if raw_ids is not None and not isinstance(raw_ids, (list, tuple)):
                raise ValueError("platform_evidence values must be lists of evidence node ids")
            evidence_ids: list[str] = []
            for item in raw_ids or []:
                evidence_id = str(item).strip()
                if not evidence_id or evidence_id in evidence_ids:
                    continue
                node = nodes_by_id.get(evidence_id)
                if not isinstance(node, EvidenceNode):
                    raise ValueError(f"evidence node not found: {evidence_id}")
                evidence_ids.append(evidence_id)
            cleaned[platform] = evidence_ids
        return cleaned

    @_service_mutation
    def update_entity(
        self,
        case_id: str,
        entity_id: str,
        *,
        updates: dict[str, Any],
        operator: str | None = None,
    ) -> dict[str, Any]:
        store = self.manager.get_store(case_id)
        research_map = store.get_map(case_id)
        nodes_by_id = {node.id: node for node in research_map.nodes}
        node = nodes_by_id.get(entity_id)
        if node is None:
            raise KeyError(f"entity not found: {entity_id}")
        if not isinstance(node, EntityNode):
            raise ValueError("only entity nodes can be updated")

        allowed_fields = {
            "name",
            "entity_type",
            "identifiers",
            "attributes",
            "notes",
            "username",
            "email",
            "phone",
            "organization",
            "location",
            "profile_url",
            "photo_url",
            "avatar_url",
            "platforms",
            "status",
            "confidence",
            "evidence_ids",
            "platform_evidence",
        }
        unknown = sorted(set(updates) - allowed_fields)
        if unknown:
            raise ValueError(f"unknown entity field(s): {', '.join(unknown)}")

        data = node.model_dump(mode="json")
        next_data = dict(data)
        effective_updates = dict(updates)
        if "avatar_url" in effective_updates:
            avatar_value = effective_updates.pop("avatar_url")
            if "photo_url" not in effective_updates:
                effective_updates["photo_url"] = avatar_value

        for key, value in effective_updates.items():
            if key == "name":
                if not isinstance(value, str) or not value.strip():
                    raise ValueError("entity name must not be empty")
                next_data["name"] = value.strip()
            elif key == "entity_type":
                if isinstance(value, EntityType):
                    next_data["entity_type"] = value.value
                else:
                    try:
                        next_data["entity_type"] = EntityType(str(value)).value
                    except ValueError as exc:
                        raise ValueError(f"unknown entity_type: {value}") from exc
            elif key in {"identifiers", "platforms"}:
                next_data[key] = self._clean_entity_list(value, key)
            elif key == "evidence_ids":
                raw_ids = self._clean_entity_list(value, "evidence_ids")
                clean_evidence: list[str] = []
                for evidence_id in raw_ids:
                    evidence_node = nodes_by_id.get(evidence_id)
                    if not isinstance(evidence_node, EvidenceNode):
                        raise ValueError(f"evidence node not found: {evidence_id}")
                    clean_evidence.append(evidence_id)
                next_data["evidence_ids"] = clean_evidence
            elif key == "platform_evidence":
                next_data["platform_evidence"] = self._clean_platform_evidence(value, nodes_by_id)
            elif key == "attributes":
                if value is None:
                    next_data["attributes"] = {}
                elif isinstance(value, dict):
                    next_data["attributes"] = dict(value)
                else:
                    raise ValueError("attributes must be an object")
            elif key == "notes":
                if value is None:
                    next_data["notes"] = None
                elif isinstance(value, str):
                    next_data["notes"] = value.strip() or None
                else:
                    raise ValueError("notes must be a string")
            elif key == "status":
                if value is None or (isinstance(value, str) and not value.strip()):
                    next_data["status"] = None
                elif isinstance(value, EntityStatus):
                    next_data["status"] = value.value
                else:
                    try:
                        next_data["status"] = EntityStatus(str(value).strip().lower()).value
                    except ValueError as exc:
                        raise ValueError(f"unknown entity status: {value}") from exc
            elif key == "confidence":
                if value is None:
                    next_data["confidence"] = None
                else:
                    try:
                        next_data["confidence"] = float(value)
                    except (TypeError, ValueError) as exc:
                        raise ValueError("confidence must be a number between 0 and 1") from exc
            elif key in {"username", "email", "phone", "organization", "location"}:
                if value is not None and not isinstance(value, str):
                    raise ValueError(f"{key} must be a string")
                next_data[key] = value
            elif key in {"profile_url", "photo_url"}:
                if value is not None and not isinstance(value, str):
                    raise ValueError("URL must be a string")
                next_data[key] = value
            else:
                raise ValueError(f"unknown entity field: {key}")

        updated = EntityNode.model_validate(next_data)
        updated_dump = updated.model_dump(mode="json")
        changed_fields = sorted(
            field for field in updated_dump if updated_dump.get(field) != data.get(field)
        )
        if changed_fields:
            store.append_event(
                EventType.NODE_UPDATED,
                Actor.ANALYST,
                cast(
                    dict[str, JsonValue],
                    {
                        "node": updated_dump,
                        "operator": operator or "analyst",
                        "origin": "link_chart",
                        "updated_fields": changed_fields,
                    },
                ),
            )
            self.diagnostics.log(
                "info",
                "link_chart_entity_updated",
                case_id=case_id,
                entity_id=updated.id,
                fields=changed_fields,
            )
        return {
            "node": updated_dump,
            "updated_fields": changed_fields,
            "map": store.get_map(case_id).model_dump(mode="json"),
        }

    @_service_mutation
    def delete_entity(
        self,
        case_id: str,
        entity_id: str,
        *,
        operator: str | None = None,
    ) -> dict[str, Any]:
        store = self.manager.get_store(case_id)
        research_map = store.get_map(case_id)
        node = next((item for item in research_map.nodes if item.id == entity_id), None)
        if node is None:
            raise KeyError(f"entity not found: {entity_id}")
        if not isinstance(node, EntityNode):
            raise ValueError("only entity nodes can be deleted")
        incident_edges = [
            edge
            for edge in research_map.edges
            if edge.source_id == entity_id or edge.target_id == entity_id
        ]
        removed_edge_ids = [edge.id for edge in incident_edges]
        for edge in incident_edges:
            store.append_event(
                EventType.EDGE_REMOVED,
                Actor.ANALYST,
                cast(
                    dict[str, JsonValue],
                    {
                        "edge_id": edge.id,
                        "edge": edge.model_dump(mode="json"),
                        "reason": "entity_deleted",
                        "operator": operator or "analyst",
                    },
                ),
            )
        node_dump = node.model_dump(mode="json")
        store.append_event(
            EventType.NODE_REMOVED,
            Actor.ANALYST,
            cast(
                dict[str, JsonValue],
                {
                    "node_id": node.id,
                    "node": node_dump,
                    "removed_edge_ids": removed_edge_ids,
                    "operator": operator or "analyst",
                    "origin": "link_chart",
                },
            ),
        )
        self.diagnostics.log(
            "info",
            "link_chart_entity_deleted",
            case_id=case_id,
            entity_id=node.id,
            removed_edges=len(removed_edge_ids),
        )
        return {
            "removed": node_dump,
            "removed_edge_ids": removed_edge_ids,
            "map": store.get_map(case_id).model_dump(mode="json"),
        }

    @_service_mutation
    def merge_entities(
        self,
        case_id: str,
        *,
        target_id: str,
        source_ids: list[str] | None = None,
        source_id: str | None = None,
        operator: str | None = None,
    ) -> dict[str, Any]:
        store = self.manager.get_store(case_id)
        research_map = store.get_map(case_id)
        nodes_by_id = {node.id: node for node in research_map.nodes}
        raw_sources: list[str] = []
        if source_id is not None:
            raw_sources.append(str(source_id))
        for item in source_ids or []:
            raw_sources.append(str(item))
        source_set: list[str] = []
        for raw in raw_sources:
            cleaned = raw.strip()
            if not cleaned:
                continue
            if cleaned == target_id:
                raise ValueError("cannot merge an entity into itself")
            if cleaned not in source_set:
                source_set.append(cleaned)
        if not source_set:
            raise ValueError("at least one source entity id is required")

        target = nodes_by_id.get(target_id)
        if target is None:
            raise KeyError(f"entity not found: {target_id}")
        if not isinstance(target, EntityNode):
            raise ValueError("only entity nodes can be merged")
        sources: list[EntityNode] = []
        for source_id_item in source_set:
            source = nodes_by_id.get(source_id_item)
            if source is None:
                raise KeyError(f"entity not found: {source_id_item}")
            if not isinstance(source, EntityNode):
                raise ValueError("only entity nodes can be merged")
            sources.append(source)

        # Combine identity fields into the target; target scalar values win,
        # while lists and attributes are unioned in a stable order.
        merged_data = target.model_dump(mode="json")
        for list_field in ("identifiers", "platforms", "evidence_ids"):
            combined: list[str] = []
            raw_values = [
                *(merged_data.get(list_field) or []),
                *[getattr(source, list_field) for source in sources],
            ]
            for value in raw_values:
                items = value if isinstance(value, list) else [value]
                for item in items:
                    text = str(item).strip()
                    if text and text not in combined:
                        combined.append(text)
            merged_data[list_field] = combined
        merged_platform_evidence: dict[str, list[str]] = {}
        for entity in [target, *sources]:
            for platform, evidence_ids in entity.platform_evidence.items():
                bucket = merged_platform_evidence.setdefault(platform, [])
                for evidence_id in evidence_ids:
                    if evidence_id not in bucket:
                        bucket.append(evidence_id)
        merged_data["platform_evidence"] = merged_platform_evidence
        merged_attributes: dict[str, JsonValue] = {}
        for source in sources:
            merged_attributes.update(dict(source.attributes))
        merged_attributes.update(dict(target.attributes))
        merged_data["attributes"] = merged_attributes
        for field in (
            "username",
            "email",
            "phone",
            "organization",
            "location",
            "profile_url",
            "photo_url",
            "notes",
        ):
            if not merged_data.get(field):
                for source in sources:
                    source_value = source.model_dump(mode="json").get(field)
                    if source_value:
                        merged_data[field] = source_value
                        break
        if merged_data.get("status") is None:
            for source in sources:
                if source.status is not None:
                    merged_data["status"] = source.status.value
                    break
        if merged_data.get("confidence") is None:
            for source in sources:
                if source.confidence is not None:
                    merged_data["confidence"] = source.confidence
                    break
        merged = EntityNode.model_validate(merged_data)
        merged_dump = merged.model_dump(mode="json")
        target_before = target.model_dump(mode="json")

        kept_edges: dict[str, ResearchEdge] = {
            edge.id: edge
            for edge in research_map.edges
            if edge.source_id not in source_set and edge.target_id not in source_set
        }
        key_to_edge_id: dict[tuple[EdgeKind, str, str], str] = {
            (edge.kind, edge.source_id, edge.target_id): edge.id for edge in kept_edges.values()
        }
        edge_updates: dict[str, ResearchEdge] = {}
        removed_edges: list[tuple[ResearchEdge, str]] = []
        for edge in research_map.edges:
            if edge.id in kept_edges:
                continue
            new_source = target_id if edge.source_id in source_set else edge.source_id
            new_target = target_id if edge.target_id in source_set else edge.target_id
            if new_source == new_target:
                removed_edges.append((edge, "self_loop_after_merge"))
                continue
            edge_key = (edge.kind, new_source, new_target)
            existing_id = key_to_edge_id.get(edge_key)
            if existing_id is not None:
                existing = kept_edges[existing_id]
                merged_evidence: list[str] = []
                for evidence_id in [*existing.evidence_ids, *edge.evidence_ids]:
                    if evidence_id not in merged_evidence:
                        merged_evidence.append(evidence_id)
                confidences = [
                    value for value in (existing.confidence, edge.confidence) if value is not None
                ]
                combined_confidence = max(confidences) if confidences else None
                combined_note = existing.note or edge.note
                updated_existing = ResearchEdge.model_validate(
                    {
                        **existing.model_dump(mode="json"),
                        "evidence_ids": merged_evidence,
                        "confidence": combined_confidence,
                        "note": combined_note,
                    }
                )
                if updated_existing.model_dump(mode="json") != existing.model_dump(mode="json"):
                    kept_edges[existing_id] = updated_existing
                    edge_updates[existing_id] = updated_existing
                removed_edges.append((edge, f"duplicate_of:{existing_id}"))
            else:
                rewired = ResearchEdge.model_validate(
                    {
                        **edge.model_dump(mode="json"),
                        "source_id": new_source,
                        "target_id": new_target,
                    }
                )
                kept_edges[rewired.id] = rewired
                key_to_edge_id[edge_key] = rewired.id
                edge_updates[rewired.id] = rewired

        if merged_dump != target_before:
            changed_fields = sorted(
                field for field in merged_dump if merged_dump.get(field) != target_before.get(field)
            )
            store.append_event(
                EventType.NODE_UPDATED,
                Actor.ANALYST,
                cast(
                    dict[str, JsonValue],
                    {
                        "node": merged_dump,
                        "operator": operator or "analyst",
                        "origin": "merge_entities",
                        "updated_fields": changed_fields,
                        "merged_from": source_set,
                    },
                ),
            )
        for edge in edge_updates.values():
            store.append_event(
                EventType.EDGE_UPDATED,
                Actor.ANALYST,
                cast(
                    dict[str, JsonValue],
                    {
                        "edge": edge.model_dump(mode="json"),
                        "operator": operator or "analyst",
                        "origin": "merge_entities",
                    },
                ),
            )
        for edge, reason in removed_edges:
            store.append_event(
                EventType.EDGE_REMOVED,
                Actor.ANALYST,
                cast(
                    dict[str, JsonValue],
                    {
                        "edge_id": edge.id,
                        "edge": edge.model_dump(mode="json"),
                        "reason": reason,
                        "operator": operator or "analyst",
                    },
                ),
            )
        for source in sources:
            source_dump = source.model_dump(mode="json")
            store.append_event(
                EventType.NODE_REMOVED,
                Actor.ANALYST,
                cast(
                    dict[str, JsonValue],
                    {
                        "node_id": source.id,
                        "node": source_dump,
                        "merged_into": target_id,
                        "operator": operator or "analyst",
                        "origin": "merge_entities",
                    },
                ),
            )
        store.append_event(
            EventType.ENTITY_MERGED,
            Actor.ANALYST,
            cast(
                dict[str, JsonValue],
                {
                    "target_id": target_id,
                    "source_ids": source_set,
                    "rewired_edge_ids": sorted(edge_updates),
                    "removed_edge_ids": [edge.id for edge, _ in removed_edges],
                    "operator": operator or "analyst",
                },
            ),
        )
        self.diagnostics.log(
            "info",
            "link_chart_entities_merged",
            case_id=case_id,
            target_id=target_id,
            source_ids=source_set,
        )
        return {
            "node": merged_dump,
            "merged_source_ids": source_set,
            "rewired_edge_ids": sorted(edge_updates),
            "removed_edge_ids": [edge.id for edge, _ in removed_edges],
            "map": store.get_map(case_id).model_dump(mode="json"),
        }

    @_service_mutation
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

    @_service_mutation
    def build_report(
        self,
        case_id: str,
        *,
        record_event: bool = False,
        branch_id: str | None = None,
    ) -> dict[str, Any]:
        store = self.manager.get_store(case_id)
        cache_key: tuple[Any, ...] | None = None
        if not record_event:
            cache_key = (case_id, branch_id, self._render_revision(store))
            cached = self._cache_get(store, "_scout_report_cache", cache_key)
            if cached is not None:
                return cached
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
        elif cache_key is not None:
            self._cache_put(store, "_scout_report_cache", cache_key, report)
        return report

    # ---------------------------------------------------------- export/import

    def export_case(
        self,
        case_id: str,
        *,
        redact_evidence: bool = False,
        output_path: Path | None = None,
    ) -> bytes:
        if output_path is not None:
            self.manager.export_case_to_file(
                case_id,
                output_path,
                redact_evidence=redact_evidence,
                redactor=self.redactor,
            )
            return b""
        return self.manager.export_case(
            case_id, redact_evidence=redact_evidence, redactor=self.redactor
        )

    @_service_mutation
    def import_case(self, bundle: bytes | Path | str) -> CaseRecord:
        return self.manager.import_case(bundle)

    @_service_mutation
    def create_backup_archive(self, output: Path) -> dict[str, Any]:
        from .. import backup as backup_module

        with self.data_lock.maintenance():
            return backup_module.create_backup(self.data_dir, output)

    @_service_mutation
    def verify_data(self) -> dict[str, Any]:
        from .. import backup as backup_module

        with self.data_lock.maintenance():
            return backup_module.verify_data_dir(self.data_dir)

    @staticmethod
    def _optional_int_env(name: str) -> int | None:
        raw = os.environ.get(name, "").strip()
        if not raw:
            return None
        try:
            return max(0, int(raw))
        except ValueError:
            return None

    @staticmethod
    def _env_flag(name: str) -> bool:
        return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}

    @staticmethod
    def _positive_float_env(name: str, default: float) -> float:
        raw = os.environ.get(name, "").strip()
        if not raw:
            return default
        try:
            value = float(raw)
        except ValueError:
            return default
        return value if value > 0 else default

    # --------------------------------------------------------------- retention

    @property
    def auto_prune_thread_alive(self) -> bool:
        thread = self._auto_prune_thread
        return thread is not None and thread.is_alive()

    def _start_auto_prune(self) -> None:
        self._auto_prune_stop.clear()
        thread = threading.Thread(
            target=self._auto_prune_loop,
            name="scout-auto-prune",
            daemon=True,
        )
        self._auto_prune_thread = thread
        thread.start()

    def _stop_auto_prune(self) -> None:
        self._auto_prune_stop.set()
        thread = self._auto_prune_thread
        self._auto_prune_thread = None
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=min(5.0, max(0.05, self._shutdown_timeout)))

    def _auto_prune_loop(self) -> None:
        while not self._auto_prune_stop.is_set():
            try:
                self.run_auto_prune_cycle()
            except Exception as exc:  # pragma: no cover - defensive background boundary
                try:
                    self.diagnostics.log(
                        "warning",
                        "auto_prune_failed",
                        error=str(exc)[:300],
                    )
                except Exception:
                    pass
            if self._auto_prune_stop.wait(self._auto_prune_interval):
                break

    def run_auto_prune_cycle(
        self,
        *,
        now: datetime | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Run one opt-in automatic retention cycle (safe to call directly in tests)."""

        if not self.auto_prune_enabled:
            return {
                "enabled": False,
                "dry_run": dry_run,
                "cutoff": (now or datetime.now(UTC)).isoformat(),
                "candidate_count": 0,
                "pruned": 0,
                "blobs_deleted": 0,
                "bytes_freed": 0,
                "candidates": [],
                "protected_cases": [],
                "protected_evidence": 0,
                "checkpoint_runs_scrubbed": 0,
                "checkpoint_observations_scrubbed": 0,
                "media_cache_entries_cleared": 0,
                "media_cache_bytes_cleared": 0,
            }
        result = self.prune_expired(now=now, dry_run=dry_run, operator="auto")
        result["enabled"] = True
        if not dry_run:
            self.diagnostics.log(
                "info",
                "auto_prune_cycle",
                pruned=result["pruned"],
                blobs_deleted=result["blobs_deleted"],
                bytes_freed=result["bytes_freed"],
                protected_cases=result.get("protected_cases", []),
            )
        return result

    @_service_mutation
    def prune_expired(
        self,
        *,
        case_id: str | None = None,
        now: datetime | None = None,
        dry_run: bool = False,
        operator: str | None = None,
    ) -> dict[str, Any]:
        """Delete expired evidence and scrub derived retained data.

        Removes expired blobs/metadata, rewrites checkpoint excerpts and
        watchlist snapshots/change diffs that reference pruned evidence (or
        findings/entities derived from it), clears dossier/report/search/map/
        fingerprint/verified-evidence caches, and purges media cache entries
        owned by or referenced from pruned evidence without touching active
        case media. Limitations: the append-only event audit log (including
        original EVIDENCE_STORED payloads) is intentionally not rewritten, and
        legacy media entries without URL/case/evidence ownership can only fall
        back to last-accessed cutoff eviction.
        """

        with self._prune_lock:
            return self._prune_expired(
                case_id=case_id,
                now=now,
                dry_run=dry_run,
                operator=operator,
            )

    @staticmethod
    def _scrub_pruned_evidence_from_checkpoints(
        store: Any, pruned_ids: set[str]
    ) -> tuple[int, int]:
        """Remove pruned evidence excerpts from run checkpoints (not event history)."""

        if not pruned_ids:
            return 0, 0
        runs_scrubbed = 0
        observations_scrubbed = 0
        for run in store.list_runs():
            checkpoint = run.checkpoint
            if not isinstance(checkpoint, dict) or not checkpoint:
                continue
            sanitized = dict(checkpoint)
            changed = False
            observations = sanitized.get("observations")
            if isinstance(observations, list):
                updated_observations: list[Any] = []
                observations_changed = False
                for item in observations:
                    if isinstance(item, dict):
                        evidence_id = item.get("evidence_id")
                        if evidence_id is not None and str(evidence_id) in pruned_ids:
                            replacement = dict(item)
                            replacement["result_text"] = (
                                f"[retention_expired] Evidence {evidence_id} was pruned; "
                                "stored observation excerpt removed."
                            )
                            if "error" in replacement:
                                replacement["error"] = "[retention_expired]"
                            replacement["retention_pruned"] = True
                            updated_observations.append(replacement)
                            observations_scrubbed += 1
                            observations_changed = True
                            changed = True
                            continue
                    updated_observations.append(item)
                if observations_changed:
                    sanitized["observations"] = updated_observations
            completed = sanitized.get("completed_tool_calls")
            if isinstance(completed, dict):
                filtered: dict[str, Any] = {}
                removed = False
                for raw_key, value in completed.items():
                    evidence_id = value.get("evidence_id") if isinstance(value, dict) else None
                    if evidence_id is not None and str(evidence_id) in pruned_ids:
                        removed = True
                        changed = True
                        continue
                    filtered[str(raw_key)] = value
                if removed:
                    sanitized["completed_tool_calls"] = filtered
            if changed:
                run.checkpoint = cast(dict[str, JsonValue], sanitized)
                store.save_run(run)
                runs_scrubbed += 1
        return runs_scrubbed, observations_scrubbed

    @staticmethod
    def _extract_media_urls(value: Any) -> set[str]:
        urls: set[str] = set()

        def visit(item: Any) -> None:
            if isinstance(item, str):
                cleaned = item.strip()
                if cleaned.startswith(("http://", "https://")):
                    urls.add(cleaned)
                for match in re.findall(r"https?://[^\s\"'<>]+", item):
                    candidate = match.rstrip(".,;:)]}")
                    if candidate:
                        urls.add(candidate)
            elif isinstance(item, dict):
                for nested in item.values():
                    visit(nested)
            elif isinstance(item, (list, tuple)):
                for nested in item:
                    visit(nested)

        visit(value)
        return urls

    @classmethod
    def _evidence_media_urls(cls, record: Any) -> set[str]:
        urls = cls._extract_media_urls(getattr(record, "source_url", None))
        urls.update(cls._extract_media_urls(getattr(record, "tool_inputs", None)))
        return urls

    @classmethod
    def _case_media_urls(cls, store: Any, case_id: str) -> set[str]:
        """Collect media/profile URLs that a remaining case can still reference."""
        urls: set[str] = set()
        try:
            records = store.list_evidence()
        except Exception:
            records = []
        for record in records:
            urls.update(cls._evidence_media_urls(record))
        try:
            attachments = store.list_attachments()
        except Exception:
            attachments = []
        for attachment in attachments:
            urls.update(cls._extract_media_urls(getattr(attachment, "source", None)))
        try:
            research_map = store.get_map(case_id)
        except Exception:
            research_map = None
        if research_map is not None:
            for node in research_map.nodes:
                if not isinstance(node, EntityNode):
                    continue
                urls.update(cls._extract_media_urls(node.photo_url))
                urls.update(cls._extract_media_urls(node.profile_url))
                urls.update(cls._extract_media_urls(node.identifiers))
                urls.update(cls._extract_media_urls(node.attributes))
        return urls

    @staticmethod
    def _derived_pruned_node_ids(store: Any, pruned_ids: set[str]) -> tuple[set[str], set[str]]:
        if not pruned_ids:
            return set(), set()
        case = store.get_case()
        research_map = store.get_map(case.id)
        finding_ids: set[str] = set()
        entity_ids: set[str] = set()
        for node in research_map.nodes:
            cited = set(getattr(node, "evidence_ids", []) or [])
            if isinstance(node, EntityNode):
                for platform_ids in node.platform_evidence.values():
                    cited.update(platform_ids)
            if not (cited & pruned_ids):
                continue
            if isinstance(node, FindingNode):
                finding_ids.add(node.id)
            elif isinstance(node, EntityNode):
                entity_ids.add(node.id)
        return finding_ids, entity_ids

    @staticmethod
    def _invalidate_pruned_store_caches(store: Any) -> None:
        lock = getattr(store, "_lock", None)
        if lock is not None:
            lock.acquire()
        try:
            for attr in (
                "_scout_dossier_cache",
                "_scout_report_cache",
                "_map_cache",
                "_evidence_fingerprint_cache",
                "_verified_evidence_text_cache",
            ):
                cache = getattr(store, attr, None)
                if isinstance(cache, dict):
                    cache.clear()
                else:
                    clear = getattr(cache, "clear", None)
                    if callable(clear):
                        clear()
        finally:
            if lock is not None:
                lock.release()

    def _prune_expired(
        self,
        *,
        case_id: str | None,
        now: datetime | None,
        dry_run: bool,
        operator: str | None,
    ) -> dict[str, Any]:
        cutoff = now or datetime.now(UTC)
        if cutoff.tzinfo is None:
            cutoff = cutoff.replace(tzinfo=UTC)
        if case_id is not None:
            case_ids = [case_id]
        else:
            case_ids = [case.id for case in self.manager.list_cases()]
        candidates: list[dict[str, Any]] = []
        pruned = 0
        blobs_deleted = 0
        bytes_freed = 0
        protected_cases: list[str] = []
        protected_evidence = 0
        checkpoint_runs_scrubbed = 0
        checkpoint_observations_scrubbed = 0
        media_cache_entries_cleared = 0
        media_cache_bytes_cleared = 0
        watchlist_runs_scrubbed = 0
        watchlist_changes_scrubbed = 0
        search_cache_cleared = False
        fully_pruned_case_ids: set[str] = set()
        pruned_evidence_ids_all: set[str] = set()
        pruned_urls_all: set[str] = set()
        for cid in case_ids:
            with self.manager.lease_store(cid) as store:
                case = store.get_case()
                active_run_ids = [
                    run.id
                    for run in store.list_runs()
                    if run.status
                    in {
                        RunStatus.RUNNING,
                        RunStatus.AWAITING_APPROVAL,
                        RunStatus.PAUSED,
                    }
                ]
                records = store.list_evidence()
                if active_run_ids:
                    protected_cases.append(cid)
                    protected_evidence += len(records)
                    continue
                ttl_days = (
                    case.retention_ttl_days
                    if case.retention_ttl_days is not None
                    else self.retention_ttl_days
                )
                blob_refs_in_use = Counter(record.blob_ref for record in records)
                blob_refs_in_use.update(
                    attachment.blob_ref for attachment in store.list_attachments()
                )
                expired: list[Any] = []
                for record in records:
                    expires_at = record.expires_at
                    if expires_at is None and ttl_days is not None:
                        expires_at = record.retrieved_at + timedelta(days=ttl_days)
                    if expires_at is not None and expires_at <= cutoff:
                        expired.append((record, expires_at))
                pruned_ids: set[str] = set()
                case_pruned_urls: set[str] = set()
                for record, expires_at in expired:
                    case_pruned_urls.update(self._evidence_media_urls(record))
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
                    pruned_ids.add(record.id)
                    blob_refs_in_use[record.blob_ref] -= 1
                    if blob_refs_in_use[record.blob_ref] <= 0:
                        if store.blobs.delete(record.blob_ref):
                            blobs_deleted += 1
                            bytes_freed += record.size_bytes
                if not dry_run and pruned_ids:
                    runs_scrubbed, observations_scrubbed = (
                        self._scrub_pruned_evidence_from_checkpoints(store, pruned_ids)
                    )
                    checkpoint_runs_scrubbed += runs_scrubbed
                    checkpoint_observations_scrubbed += observations_scrubbed
                    finding_ids, entity_ids = self._derived_pruned_node_ids(store, pruned_ids)
                    with self._watchlist_lock:
                        scrub_result = self.watchlist_store.scrub_pruned_content(
                            case_id=cid,
                            evidence_ids=sorted(pruned_ids),
                            evidence_urls=sorted(case_pruned_urls),
                            finding_ids=sorted(finding_ids),
                            entity_ids=sorted(entity_ids),
                        )
                    watchlist_runs_scrubbed += int(scrub_result.get("runs_scrubbed", 0))
                    watchlist_changes_scrubbed += int(scrub_result.get("changes_scrubbed", 0))
                    self._invalidate_pruned_store_caches(store)
                    pruned_evidence_ids_all.update(pruned_ids)
                    pruned_urls_all.update(case_pruned_urls)
                    if records and len(pruned_ids) >= len(records):
                        fully_pruned_case_ids.add(cid)
        if not dry_run and pruned > 0:
            remaining_case_ids: set[str] = set()
            remaining_urls: set[str] = set()
            for remaining_case in self.manager.list_cases():
                if remaining_case.id in fully_pruned_case_ids:
                    continue
                remaining_case_ids.add(remaining_case.id)
                try:
                    with self.manager.lease_store(remaining_case.id) as remaining_store:
                        remaining_urls.update(
                            self._case_media_urls(remaining_store, remaining_case.id)
                        )
                except Exception:
                    continue
            associated_result = self.media_proxy.purge_associated(
                case_ids=fully_pruned_case_ids,
                evidence_ids=pruned_evidence_ids_all,
                urls=pruned_urls_all,
                exclude_case_ids=remaining_case_ids,
                exclude_urls=remaining_urls,
            )
            media_cache_entries_cleared += int(associated_result.get("entries_removed", 0))
            media_cache_bytes_cleared += int(associated_result.get("bytes_removed", 0))
            cache_result = self.media_proxy.purge_expired(
                cutoff,
                exclude_urls=remaining_urls,
                exclude_case_ids=remaining_case_ids,
            )
            media_cache_entries_cleared += int(cache_result.get("entries_removed", 0))
            media_cache_bytes_cleared += int(cache_result.get("bytes_removed", 0))
            clear_search_cache(self.manager)
            search_cache_cleared = True
        if not dry_run:
            self.diagnostics.log(
                "info",
                "retention_prune",
                pruned=pruned,
                blobs_deleted=blobs_deleted,
                bytes_freed=bytes_freed,
                checkpoint_runs_scrubbed=checkpoint_runs_scrubbed,
                checkpoint_observations_scrubbed=checkpoint_observations_scrubbed,
                media_cache_entries_cleared=media_cache_entries_cleared,
                watchlist_runs_scrubbed=watchlist_runs_scrubbed,
                watchlist_changes_scrubbed=watchlist_changes_scrubbed,
                search_cache_cleared=search_cache_cleared,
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
            "protected_cases": protected_cases,
            "protected_evidence": protected_evidence,
            "checkpoint_runs_scrubbed": checkpoint_runs_scrubbed,
            "checkpoint_observations_scrubbed": checkpoint_observations_scrubbed,
            "media_cache_entries_cleared": media_cache_entries_cleared,
            "media_cache_bytes_cleared": media_cache_bytes_cleared,
            "watchlist_runs_scrubbed": watchlist_runs_scrubbed,
            "watchlist_changes_scrubbed": watchlist_changes_scrubbed,
            "search_cache_cleared": search_cache_cleared,
        }

    # --------------------------------------------------------------- benchmarks

    def run_benchmark(self) -> dict[str, Any]:
        from ..benchmarks.runner import run_benchmark

        result = run_benchmark()
        with self._try_mutation_guard() as allowed:
            if allowed:
                secure_write_text(
                    self.benchmark_results_path,
                    json.dumps(result, indent=2, sort_keys=True),
                    mode=0o600,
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

        with self._mutation_guard():
            configs = self.mcp_config_store.load()
            provider = self.provider
            data_dir = self.data_dir
        result = run_live_benchmark(
            data_dir=data_dir,
            provider=provider,
            configs=configs,
            cache_dir=data_dir / "benchmarks" / "live_cache",
            use_cache=True,
        )
        with self._try_mutation_guard() as allowed:
            if allowed:
                secure_write_text(
                    self.live_benchmark_results_path,
                    json.dumps(result, indent=2, sort_keys=True),
                    mode=0o600,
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

    @_service_mutation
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

    @_service_mutation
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

    @_service_mutation
    def delete_watchlist(self, watchlist_id: str) -> dict[str, Any]:
        with self._watchlist_lock:
            self.watchlist_store.delete_watchlist(watchlist_id)
        self.diagnostics.log("info", "watchlist_deleted", watchlist_id=watchlist_id)
        return {"removed": watchlist_id}

    def list_watchlist_changes(
        self, watchlist_id: str, *, limit: int | None = None
    ) -> list[WatchlistChangeRecord]:
        self.watchlist_store.get_watchlist(watchlist_id)
        if limit is not None and (limit < 1 or limit > 1000):
            raise ValueError("limit must be between 1 and 1000")
        return self.watchlist_store.list_changes(watchlist_id, limit=limit)

    def list_watchlist_runs(
        self, watchlist_id: str, *, limit: int | None = None
    ) -> list[WatchlistRunRecord]:
        self.watchlist_store.get_watchlist(watchlist_id)
        if limit is not None and (limit < 1 or limit > 1000):
            raise ValueError("limit must be between 1 and 1000")
        return self.watchlist_store.list_runs(watchlist_id, limit=limit)

    def _latest_active_watchlist_run(
        self, watchlist_id: str, *, finalize_stale: bool = True
    ) -> WatchlistRunRecord | None:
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
            if not finalize_stale:
                return latest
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
        if self._stopping.is_set() or self._closed:
            raise RuntimeError("Scout service is shutting down")
        case_id: str | None = None
        log_run_id = ""
        log_watchlist_run_id = ""
        with self._mutation_guard():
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
            with self._watchlist_lock:
                watchlist = self.watchlist_store.get_watchlist(watchlist_id)
                active = self._latest_active_watchlist_run(watchlist_id, finalize_stale=False)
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
                resolved_case_id = watchlist.last_case_id
                if resolved_case_id is not None:
                    try:
                        self.manager.get_store(resolved_case_id)
                    except KeyError:
                        resolved_case_id = None
                if resolved_case_id is None:
                    case = self.create_case(
                        title=f"Watchlist: {watchlist.name}",
                        question=watchlist.question,
                        selector=watchlist.selector,
                        scope=watchlist.scope
                        or f"Local watchlist monitoring for {watchlist.selector}",
                        authorization=watchlist.authorization
                        or "Local analyst-authorized watchlist monitoring",
                    )
                    resolved_case_id = case.id
                case_id = resolved_case_id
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
                self.watchlist_store.save_batch(runs=[watchlist_run], watchlists=[watchlist])
                log_run_id = run.id
                log_watchlist_run_id = watchlist_run.id
            assert case_id is not None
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
            self._register_active_run(case_id, log_run_id)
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
                    try:
                        current = self.watchlist_store.get_run(watchlist_run.id)
                    except KeyError:
                        return
                    if current.status is not RunStatus.RUNNING:
                        return
                    try:
                        watchlist = self.watchlist_store.get_watchlist(watchlist_run.watchlist_id)
                    except KeyError:
                        self.watchlist_store.save_batch(runs=[updated])
                        return
                    watchlists = []
                    if watchlist.last_run_id == run_id:
                        watchlists.append(
                            watchlist.model_copy(
                                update={
                                    "last_run_status": RunStatus.FAILED,
                                    "last_error": "run not found",
                                    "updated_at": now,
                                }
                            )
                        )
                    self.watchlist_store.save_batch(runs=[updated], watchlists=watchlists)
            return
        assert store is not None
        if run.status is RunStatus.RUNNING:
            return
        with self._watchlist_lock:
            try:
                current = self.watchlist_store.get_run(watchlist_run.id)
            except KeyError:
                return
            if current.status is run.status:
                return

        if run.status is RunStatus.COMPLETED:
            try:
                watchlist = self.watchlist_store.get_watchlist(watchlist_run.watchlist_id)
            except KeyError:
                return
            snapshot, fingerprint = build_watchlist_snapshot(store, watchlist_run.case_id)
            run_events = store.list_events(run_id=run.id)
            unavailable_sources = derive_unavailable_sources(run_events)
            final_current: WatchlistRunRecord | None = None
            final_watchlist: WatchlistRecord | None = None
            change_record: WatchlistChangeRecord | None = None
            previous_fingerprint: str | None = None
            baseline = False
            changed = False
            summary = ""
            unknown_suppressed = 0
            diff_unavailable_sources: list[str] = []
            change_summary: dict[str, JsonValue] = {}
            while True:
                try:
                    watchlist = self.watchlist_store.get_watchlist(watchlist_run.watchlist_id)
                except KeyError:
                    return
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
                    unavailable_sources=unavailable_sources,
                )
                baseline = bool(diff["baseline"])
                changed = bool(diff["changed"])
                summary = str(diff["summary"])
                unknown_suppressed = int(diff.get("unknown_suppressed", 0))
                diff_unavailable_sources = [
                    str(item) for item in cast(list[Any], diff.get("unavailable_sources", []))
                ]
                now = utc_now()
                change_record = None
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
                        unknown_suppressed=unknown_suppressed,
                        unavailable_sources=diff_unavailable_sources,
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
                change_summary = {
                    "summary": summary,
                    "baseline": baseline,
                    "changed": changed,
                    "unknown_suppressed": unknown_suppressed,
                    "unavailable_sources": cast(JsonValue, diff_unavailable_sources),
                    "suppressed_unknown_evidence": len(
                        cast(list[Any], diff.get("suppressed_unknown_evidence", []))
                    ),
                    "suppressed_unknown_findings": len(
                        cast(list[Any], diff.get("suppressed_unknown_findings", []))
                    ),
                    "suppressed_unknown_entities": len(
                        cast(list[Any], diff.get("suppressed_unknown_entities", []))
                    ),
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
                previous_key = (
                    (previous.id, previous.fingerprint, previous.snapshot)
                    if previous is not None
                    else None
                )
                with self._watchlist_lock:
                    try:
                        current = self.watchlist_store.get_run(watchlist_run.id)
                    except KeyError:
                        return
                    if current.status is run.status:
                        return
                    try:
                        latest_watchlist = self.watchlist_store.get_watchlist(
                            watchlist_run.watchlist_id
                        )
                    except KeyError:
                        return
                    previous_now = self.watchlist_store.previous_completed_run(
                        latest_watchlist.id,
                        exclude_run_record_id=watchlist_run.id,
                        case_id=watchlist_run.case_id,
                    )
                    previous_now_key = (
                        (
                            previous_now.id,
                            previous_now.fingerprint,
                            previous_now.snapshot,
                        )
                        if previous_now is not None
                        else None
                    )
                    if previous_now_key != previous_key:
                        continue
                    updated_run = current.model_copy(
                        update={
                            "status": RunStatus.COMPLETED,
                            "fingerprint": fingerprint,
                            "snapshot": snapshot,
                            "changed": changed,
                            "baseline": baseline,
                            "unknown_suppressed": unknown_suppressed,
                            "unavailable_sources": diff_unavailable_sources,
                            "change_id": change_record.id if change_record is not None else None,
                            "change_summary": change_summary,
                            "error": None,
                            "updated_at": now,
                            "finished_at": now,
                        }
                    )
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
                        updates["change_count"] = latest_watchlist.change_count + 1
                    updated_watchlist = latest_watchlist.model_copy(update=updates)
                    self.watchlist_store.save_batch(
                        watchlists=[updated_watchlist],
                        runs=[updated_run],
                        changes=[change_record] if change_record is not None else (),
                    )
                    final_current = current
                    final_watchlist = latest_watchlist
                    break
            assert final_current is not None
            assert final_watchlist is not None
            store.append_event(
                EventType.WATCHLIST_RUN,
                Actor.SYSTEM,
                cast(
                    dict[str, JsonValue],
                    {
                        "watchlist_id": final_watchlist.id,
                        "watchlist_run_id": final_current.id,
                        "run_id": run.id,
                        "case_id": watchlist_run.case_id,
                        "status": run.status.value,
                        "fingerprint": fingerprint,
                        "baseline": baseline,
                        "changed": changed,
                        "unknown_suppressed": unknown_suppressed,
                        "unavailable_sources": cast(JsonValue, diff_unavailable_sources),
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
                            "watchlist_id": final_watchlist.id,
                            "watchlist_run_id": final_current.id,
                            "change_id": (change_record.id if change_record is not None else None),
                            "run_id": run.id,
                            "fingerprint": fingerprint,
                            "previous_fingerprint": previous_fingerprint,
                            "unknown_suppressed": unknown_suppressed,
                            "unavailable_sources": cast(JsonValue, diff_unavailable_sources),
                            "summary": summary,
                        },
                    ),
                    run_id=run.id,
                )
                target_name = final_watchlist.selector.strip() or final_watchlist.name
                try:
                    delivered = bool(self.notifier.notify_change(target_name))
                except Exception as exc:
                    delivered = False
                    self.diagnostics.log(
                        "warning",
                        "watchlist_notification_failed",
                        watchlist_id=final_watchlist.id,
                        run_id=run.id,
                        error_type=type(exc).__name__,
                    )
                if delivered:
                    self.diagnostics.log(
                        "info",
                        "watchlist_notification_sent",
                        watchlist_id=final_watchlist.id,
                        run_id=run.id,
                    )
            self.diagnostics.log(
                "info" if not changed else "warning",
                "watchlist_run_completed",
                watchlist_id=final_watchlist.id,
                run_id=run.id,
                watchlist_run_id=final_current.id,
                changed=changed,
                baseline=baseline,
                unknown_suppressed=unknown_suppressed,
                summary=summary,
            )
            return

        terminal = run.status in {RunStatus.FAILED, RunStatus.CANCELLED}
        with self._watchlist_lock:
            try:
                current = self.watchlist_store.get_run(watchlist_run.id)
            except KeyError:
                return
            if current.status is run.status:
                return
            try:
                watchlist = self.watchlist_store.get_watchlist(watchlist_run.watchlist_id)
            except KeyError:
                return
            now = utc_now()
            updated_run = current.model_copy(
                update={
                    "status": run.status,
                    "error": run.error,
                    "updated_at": now,
                    "finished_at": now if terminal else None,
                }
            )
            updated_watchlist = watchlist.model_copy(
                update={
                    "last_checked_at": now,
                    "last_run_id": run.id,
                    "last_case_id": watchlist_run.case_id,
                    "last_run_status": run.status,
                    "last_error": run.error,
                    "updated_at": now,
                }
            )
            self.watchlist_store.save_batch(watchlists=[updated_watchlist], runs=[updated_run])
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

    def run_due_watchlists(
        self, *, now: datetime | None = None, background: bool = False
    ) -> dict[str, Any]:
        current = now or utc_now()
        if current.tzinfo is None:
            current = current.replace(tzinfo=UTC)
        if self._stopping.is_set() or self._closed:
            return {
                "checked_at": current.isoformat(),
                "due": [],
                "ran": [],
                "skipped": [],
                "errors": [],
                "results": [],
            }
        with self._mutation_guard():
            return self._run_due_watchlists_inner(current=current, background=background)

    def _run_due_watchlists_inner(self, *, current: datetime, background: bool) -> dict[str, Any]:
        due_ids: list[str] = []
        ran_ids: list[str] = []
        skipped: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        results: list[dict[str, Any]] = []
        for watchlist in self.watchlist_store.list_watchlists():
            if self._stopping.is_set() or self._closed:
                break
            if not watchlist.enabled:
                continue
            if not self._watchlist_is_due(watchlist, current):
                continue
            due_ids.append(watchlist.id)
            with self._mutation_guard():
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
                outcome = self.run_watchlist(watchlist.id, background=background)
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
            thread.join(timeout=min(5.0, max(0.05, self._shutdown_timeout)))
        if thread is not None:
            self.diagnostics.log("info", "watchlist_scheduler_stopped")

    def _watchlist_scheduler_loop(self, interval: float) -> None:
        while not self._watchlist_scheduler_stop.wait(interval):
            if (
                self._watchlist_scheduler_stop.is_set()
                or self._stopping.is_set()
                or self._closed
                or self._restoring
            ):
                break
            try:
                with self._try_mutation_guard() as allowed:
                    if not allowed:
                        break
                    self.run_due_watchlists(background=True)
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
                "retention_ttl_days": self.retention_ttl_days,
                "auto_prune_expired": self.auto_prune_enabled,
                "auto_prune_interval_seconds": self._auto_prune_interval,
                "redaction_rules": self.redactor.rule_names,
                "local_first": True,
                "telemetry": False,
            },
            "cases": self.manager.case_count(),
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
