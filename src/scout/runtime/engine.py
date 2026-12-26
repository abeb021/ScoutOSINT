"""Planner -> Executor -> Verifier -> Reporter run loop."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import unicodedata
import weakref
from collections import OrderedDict
from datetime import timedelta
from typing import Any, cast

from pydantic import JsonValue

from .. import __version__
from ..domain.base import Actor, new_id, utc_now
from ..domain.events import EventType
from ..domain.evidence import EvidenceRecord
from ..domain.policy import AutonomyMode, PolicyDecisionType
from ..domain.research_map import (
    RELATIONSHIP_EDGE_KINDS,
    ContradictionNode,
    EdgeKind,
    EntityNode,
    EntityType,
    EvidenceNode,
    FindingConfidence,
    FindingNode,
    FindingStatus,
    GapNode,
    HypothesisNode,
    ResearchEdge,
    ResearchMap,
    SameAsStatus,
)
from ..domain.tools import ToolManifest
from ..policy.engine import PolicyEngine
from ..providers.base import LLMProvider, ProviderError
from ..security.url_safety import assess_tool_call_risk
from ..store.case_store import CaseStore
from ..store.models import ApprovalRecord, ApprovalStatus, RunBudget, RunRecord, RunStatus
from ..tools.gateway import MCPGateway, ToolGatewayError, ToolNotFoundError
from .claim_verifier import ClaimVerification, verify_claim
from .playbooks import PlaybookDefinition, load_playbook
from .prompts import (
    PLANNER_ACTION_SCHEMA,
    build_planner_messages,
    parse_action,
    validate_action,
)
from .redaction import Redactor, redact_structured_value
from .report import ReportBuilder
from .tool_results import classify_tool_result

MAX_TOOL_CALLS = 12
MAX_TOKENS = 120_000
MAX_COST_USD = 5.0
MAX_SECONDS = 300.0
PROMPT_OBSERVATION_CHARS = 8000
PROMPT_OBSERVATION_WINDOW = 12
MAX_NODE_TEXT = 512
MAX_ERROR_EVIDENCE_BYTES = 16_000
MAX_FINGERPRINT_BLOB_BYTES = 2_000_000
FINGERPRINT_INDEX_LIMIT = 1024
FINGERPRINT_SCAN_RECENT_LIMIT = 64
EXISTING_EVIDENCE_LIMIT = 20
CHECKPOINT_OBSERVATION_WINDOW = PROMPT_OBSERVATION_WINDOW
_VOLATILE_EVIDENCE_KEYS = frozenset(
    {
        "fetched_at",
        "retrieved_at",
        "scanned_at",
        "checked_at",
        "measured_at",
        "queried_at",
        "response_time_ms",
        "duration_ms",
        "elapsed_ms",
        "latency",
        "latency_ms",
    }
)
_VOLATILE_EVIDENCE_KEYS_NORMALIZED = frozenset(
    key.replace("_", "").replace("-", "") for key in _VOLATILE_EVIDENCE_KEYS
)
_CALL_SIGNATURE_PREFIX = "hmac-sha256:"
_CALL_SIGNATURE_KEY = os.environ.get("SCOUT_TOOL_CALL_HMAC_KEY", "").encode(
    "utf-8"
) or secrets.token_bytes(32)
# Raw approval arguments stay only in memory between pause and resume. Entries
# are scoped per CaseStore instance (never shared across cases or restores),
# bounded LRU, and expire by TTL or terminal/denied run transitions.
_PENDING_ARGUMENT_CACHE_LIMIT = 256
_PENDING_ARGUMENT_CACHE_TTL_SECONDS = 900.0
_PENDING_ARGUMENT_CACHE: weakref.WeakKeyDictionary[
    CaseStore,
    OrderedDict[tuple[str, str], tuple[float, dict[str, Any], str | None]],
] = weakref.WeakKeyDictionary()
_PENDING_ARGUMENT_CACHE_LOCK = threading.RLock()
_PENDING_ARGUMENT_SUBSCRIBED: weakref.WeakSet[CaseStore] = weakref.WeakSet()


def _hmac_text(text: str) -> str:
    return hmac.new(_CALL_SIGNATURE_KEY, text.encode("utf-8"), hashlib.sha256).hexdigest()


def _pending_argument_cache_keys(pending: dict[str, Any]) -> list[str]:
    keys: list[str] = []
    for field in ("tool_call_id", "approval_id"):
        value = pending.get(field)
        if isinstance(value, str) and value:
            key = f"{field}:{value}"
            if key not in keys:
                keys.append(key)
    return keys


def _drop_pending_store_if_empty_locked(store: CaseStore) -> None:
    cache = _PENDING_ARGUMENT_CACHE.get(store)
    if cache is not None and not cache:
        _PENDING_ARGUMENT_CACHE.pop(store, None)


def _purge_expired_pending_locked(
    store: CaseStore,
    cache: OrderedDict[tuple[str, str], tuple[float, dict[str, Any], str | None]],
) -> None:
    now = time.monotonic()
    for key, entry in list(cache.items()):
        if entry[0] <= now:
            cache.pop(key, None)
    _drop_pending_store_if_empty_locked(store)


def clear_pending_argument_cache(store: CaseStore | None = None) -> int:
    """Clear pending raw approval arguments globally or for one case store."""

    with _PENDING_ARGUMENT_CACHE_LOCK:
        if store is not None:
            cache = _PENDING_ARGUMENT_CACHE.pop(store, None)
            return len(cache) if cache is not None else 0
        count = sum(len(cache) for cache in _PENDING_ARGUMENT_CACHE.values())
        _PENDING_ARGUMENT_CACHE.clear()
        return count


def _prune_pending_arguments_for_store(store: CaseStore) -> None:
    with _PENDING_ARGUMENT_CACHE_LOCK:
        cache = _PENDING_ARGUMENT_CACHE.get(store)
        if cache is None:
            return
        _purge_expired_pending_locked(store, cache)
        cache = _PENDING_ARGUMENT_CACHE.get(store)
        if cache is None:
            return
        run_ids = {key[0] for key in cache}
        for run_id in run_ids:
            if not run_id:
                continue
            try:
                run = store.get_run(run_id)
            except Exception:
                run = None
            if run is None or run.status in {
                RunStatus.CANCELLED,
                RunStatus.COMPLETED,
                RunStatus.FAILED,
            }:
                for key in [item for item in cache if item[0] == run_id]:
                    cache.pop(key, None)
        for key, entry in list(cache.items()):
            approval_id = entry[2]
            if not approval_id:
                continue
            try:
                approval = store.get_approval(approval_id)
            except Exception:
                approval = None
            if approval is None or approval.status is ApprovalStatus.DENIED:
                cache.pop(key, None)
        _drop_pending_store_if_empty_locked(store)


def _ensure_pending_cache_subscription(store: CaseStore) -> None:
    with _PENDING_ARGUMENT_CACHE_LOCK:
        if store in _PENDING_ARGUMENT_SUBSCRIBED:
            return
        _PENDING_ARGUMENT_SUBSCRIBED.add(store)
    store_ref = weakref.ref(store)

    def _on_store_event(_version: int) -> None:
        current = store_ref()
        if current is None:
            return
        try:
            _prune_pending_arguments_for_store(current)
        except Exception:
            clear_pending_argument_cache(current)

    try:
        store.subscribe_events(_on_store_event)
    except Exception:
        with _PENDING_ARGUMENT_CACHE_LOCK:
            _PENDING_ARGUMENT_SUBSCRIBED.discard(store)


def _remember_pending_arguments(
    store: CaseStore,
    run_id: str,
    pending: dict[str, Any],
    arguments: dict[str, Any],
) -> None:
    keys = _pending_argument_cache_keys(pending)
    if not keys:
        return
    _ensure_pending_cache_subscription(store)
    snapshot = copy.deepcopy(arguments)
    approval_id = pending.get("approval_id")
    approval_key = str(approval_id) if isinstance(approval_id, str) and approval_id else None
    expires_at = time.monotonic() + max(0.0, float(_PENDING_ARGUMENT_CACHE_TTL_SECONDS))
    with _PENDING_ARGUMENT_CACHE_LOCK:
        cache = _PENDING_ARGUMENT_CACHE.get(store)
        if cache is None:
            cache = OrderedDict()
            _PENDING_ARGUMENT_CACHE[store] = cache
        _purge_expired_pending_locked(store, cache)
        cache = _PENDING_ARGUMENT_CACHE.get(store)
        if cache is None:
            cache = OrderedDict()
            _PENDING_ARGUMENT_CACHE[store] = cache
        for raw_key in keys:
            key = (run_id, raw_key)
            cache[key] = (expires_at, snapshot, approval_key)
            cache.move_to_end(key)
        while len(cache) > _PENDING_ARGUMENT_CACHE_LIMIT:
            cache.popitem(last=False)


def _take_pending_arguments(
    store: CaseStore,
    run_id: str,
    pending: dict[str, Any],
) -> dict[str, Any] | None:
    with _PENDING_ARGUMENT_CACHE_LOCK:
        cache = _PENDING_ARGUMENT_CACHE.get(store)
        if cache is None:
            return None
        _purge_expired_pending_locked(store, cache)
        cache = _PENDING_ARGUMENT_CACHE.get(store)
        if cache is None:
            return None
        found: dict[str, Any] | None = None
        for raw_key in _pending_argument_cache_keys(pending):
            entry = cache.pop((run_id, raw_key), None)
            if found is None and entry is not None:
                found = entry[1]
        _drop_pending_store_if_empty_locked(store)
    return copy.deepcopy(found) if found is not None else None


def _discard_pending_arguments(
    store: CaseStore,
    run_id: str,
    pending: dict[str, Any],
) -> None:
    with _PENDING_ARGUMENT_CACHE_LOCK:
        cache = _PENDING_ARGUMENT_CACHE.get(store)
        if cache is None:
            return
        for raw_key in _pending_argument_cache_keys(pending):
            cache.pop((run_id, raw_key), None)
        _drop_pending_store_if_empty_locked(store)


def _clip_text(value: str, limit: int = MAX_NODE_TEXT) -> str:
    """Bound model-supplied text to the domain node field length."""

    text = value.strip()
    if len(text) <= limit:
        return text
    if limit <= 1:
        return text[:limit]
    return text[: limit - 1].rstrip() + "…"


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        default=str,
    )


def _bounded_json_value(
    value: Any,
    *,
    depth: int = 5,
    max_items: int = 40,
    max_string: int = 1000,
) -> Any:
    if depth <= 0:
        return str(value)[:max_string]
    if isinstance(value, dict):
        bounded: dict[str, Any] = {}
        items = list(value.items())
        for key, item in items[:max_items]:
            bounded[str(key)[:128]] = _bounded_json_value(
                item,
                depth=depth - 1,
                max_items=max_items,
                max_string=max_string,
            )
        if len(items) > max_items:
            bounded["…"] = f"{len(items) - max_items} more key(s) omitted"
        return bounded
    if isinstance(value, (list, tuple)):
        bounded_list = [
            _bounded_json_value(
                item,
                depth=depth - 1,
                max_items=max_items,
                max_string=max_string,
            )
            for item in list(value)[:max_items]
        ]
        if len(value) > max_items:
            bounded_list.append(f"… {len(value) - max_items} more item(s)")
        return bounded_list
    if isinstance(value, str):
        if len(value) <= max_string:
            return value
        return value[: max_string - 1] + "…"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:max_string]


def _strip_volatile_evidence_keys(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(key): _strip_volatile_evidence_keys(item)
            for key, item in value.items()
            if str(key).lower().replace("_", "").replace("-", "")
            not in _VOLATILE_EVIDENCE_KEYS_NORMALIZED
        }
    if isinstance(value, list):
        return [_strip_volatile_evidence_keys(item) for item in value]
    return value


def evidence_content_fingerprint(text: str) -> str:
    """Fingerprint stored evidence content while ignoring volatile fetch metadata."""

    stripped = text.strip()
    if stripped[:1] in "{[":
        try:
            parsed = json.loads(stripped)
        except (json.JSONDecodeError, TypeError, ValueError):
            parsed = None
        if isinstance(parsed, (dict, list)):
            canonical = _canonical_json(_strip_volatile_evidence_keys(parsed))
            return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    normalized = unicodedata.normalize("NFKC", text)
    normalized = " ".join(normalized.split())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


class _RunStopped(Exception):
    """Internal control-flow signal when a run is cancelled or service stopping."""

    def __init__(self, run: RunRecord) -> None:
        super().__init__("run stopped")
        self.run = run


class RunEngine:
    def __init__(
        self,
        store: CaseStore,
        provider: LLMProvider,
        gateway: MCPGateway,
        policy: PolicyEngine | None = None,
        redactor: Redactor | None = None,
        retention_policy: str = "local-case",
        retention_ttl_days: int | None = None,
        stopping: threading.Event | None = None,
        *,
        store_pin_held: bool = False,
    ) -> None:
        self.store = store
        if store_pin_held:
            self._store_pin_held = True
        else:
            store.acquire_pin()
            self._store_pin_held = True
        try:
            self.provider = provider
            self.gateway = gateway
            self.policy = policy or PolicyEngine()
            self.redactor = redactor or Redactor()
            self.retention_policy = retention_policy
            self.retention_ttl_days = retention_ttl_days
            self.stopping = stopping
            self.max_repair_attempts = self._env_int("SCOUT_PLANNER_MAX_REPAIR", 2, minimum=0)
            self.verify_claims = os.environ.get(
                "SCOUT_CLAIM_VERIFICATION", "1"
            ).strip().lower() not in {"0", "false", "off", "no"}
            self.reporter = ReportBuilder(store)
            self.case = store.get_case()
            self._fingerprint_index: OrderedDict[tuple[str, str, str], str] = OrderedDict()
            self._fingerprint_scanned = False
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        """Release the run-lifetime store pin (idempotent)."""

        if getattr(self, "_store_pin_held", False):
            self._store_pin_held = False
            self.store.release_pin()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def execute(self, run_id: str) -> RunRecord:
        try:
            return self._execute(run_id)
        finally:
            self.close()

    def _execute(self, run_id: str) -> RunRecord:
        run = self.store.get_run(run_id)
        if run is None:
            raise KeyError(f"run not found: {run_id}")
        if run.status in {RunStatus.COMPLETED, RunStatus.FAILED, RunStatus.CANCELLED}:
            sanitized, changed = self._sanitize_checkpoint(dict(run.checkpoint), run_id=run.id)
            if changed:
                run.checkpoint = sanitized
                self.store.save_run(run)
            pending_terminal = run.checkpoint.get("pending_action")
            if isinstance(pending_terminal, dict):
                _discard_pending_arguments(self.store, run.id, pending_terminal)
            if run.status is RunStatus.CANCELLED:
                self._external_stop(run)
            return run
        stopped = self._stopped_now(run)
        if stopped is not None:
            return stopped
        self.reporter = ReportBuilder(self.store, branch_id=run.branch_id)
        try:
            playbook = load_playbook(run.playbook)
        except (KeyError, ValueError) as exc:
            return self._fail(run, f"playbook error: {exc}")

        def mark_running(current: RunRecord) -> bool:
            if current.status not in {
                RunStatus.RUNNING,
                RunStatus.AWAITING_APPROVAL,
                RunStatus.PAUSED,
            }:
                return False
            current.status = RunStatus.RUNNING
            current.error = None
            current.ended_at = None
            if current.started_at is None:
                current.started_at = utc_now()
            return True

        updated_run, changed_run = self.store.update_run(run.id, mark_running)
        if updated_run is None:
            raise KeyError(f"run not found: {run_id}")
        if not changed_run:
            stopped = self._stopped_now(run, current=updated_run)
            return stopped if stopped is not None else updated_run
        run = updated_run

        checkpoint = self._load_checkpoint(run)
        started_emitted = bool(checkpoint.get("started_emitted"))
        if not started_emitted:
            self.store.append_event(
                EventType.RUN_STARTED,
                Actor.SYSTEM,
                {
                    "run_id": run.id,
                    "playbook": playbook.name,
                    "mode": run.mode.value,
                    "provider": self.provider.name,
                    "model": self.provider.model,
                    "max_steps": run.max_steps,
                },
                run_id=run.id,
            )
            checkpoint["started_emitted"] = True
            self._save_checkpoint(run, checkpoint)

        # Resume a paused approval checkpoint first.
        pending = checkpoint.get("pending_action")
        if isinstance(pending, dict):
            try:
                resumed = self._resume_pending_action(run, checkpoint, playbook)
            except _RunStopped as exc:
                return exc.run
            if resumed is not None:
                return resumed
            checkpoint = dict(run.checkpoint)

        steps = self._int(checkpoint.get("steps"))
        observations = self._list(checkpoint.get("observations"))
        usage = self._usage(checkpoint)

        try:
            while True:
                current = self.store.get_run(run.id)
                if current is not None:
                    latest_steering = current.checkpoint.get("steering")
                    if isinstance(latest_steering, list):
                        checkpoint["steering"] = latest_steering
                stopped = self._stopped_now(run, current=current)
                if stopped is not None:
                    return stopped

                if steps >= run.max_steps:
                    return self._wrap_up(
                        run,
                        checkpoint,
                        playbook=playbook,
                        observations=observations,
                        usage=usage,
                        steps=steps,
                    )

                research_map = self.store.get_map(self.case.id, branch_id=run.branch_id)
                manifests = self.gateway.list_manifests()
                state = self._build_state(
                    research_map=research_map,
                    manifests=manifests,
                    observations=observations,
                    usage=usage,
                    playbook=playbook,
                    steering=self._list(checkpoint.get("steering")),
                    compaction_summary=(
                        str(checkpoint.get("compacted_summary"))
                        if checkpoint.get("compacted_summary") is not None
                        else None
                    ),
                    user_message=(
                        str(checkpoint.get("user_message"))
                        if checkpoint.get("user_message") is not None
                        else None
                    ),
                    budget=self._budget_state(run, steps, usage),
                )
                messages = self._planner_messages(state, playbook)
                turn_started = time.monotonic()
                repair_attempt = 0
                action: dict[str, Any] | None = None
                request_messages = list(messages)
                schema = (
                    PLANNER_ACTION_SCHEMA
                    if (
                        self.provider.capabilities.structured_outputs
                        or self.provider.capabilities.native_tool_calling
                    )
                    else None
                )
                while True:
                    self._raise_if_stopped(run)
                    if schema is not None:
                        response = self.provider.complete(
                            request_messages,
                            metadata={"run_id": run.id, "case_id": self.case.id},
                            response_schema=schema,
                        )
                    else:
                        response = self.provider.complete(
                            request_messages,
                            metadata={"run_id": run.id, "case_id": self.case.id},
                        )
                    self._raise_if_stopped(run)
                    turn_elapsed = (time.monotonic() - turn_started) * 1000.0
                    steps += 1
                    usage["input_tokens"] = (
                        self._int(usage.get("input_tokens")) + response.usage.input_tokens
                    )
                    usage["output_tokens"] = (
                        self._int(usage.get("output_tokens")) + response.usage.output_tokens
                    )
                    usage["cost_usd"] = round(
                        float(usage.get("cost_usd", 0.0)) + response.usage.cost_usd, 8
                    )
                    usage["elapsed_seconds"] = round(
                        float(usage.get("elapsed_seconds", 0.0))
                        + max(response.latency_ms, turn_elapsed) / 1000.0,
                        4,
                    )
                    try:
                        action = parse_action(response.content)
                        validate_action(action)
                    except (ValueError, json.JSONDecodeError) as exc:
                        self.store.append_event(
                            EventType.MODEL_TURN,
                            Actor.AGENT,
                            {
                                "step": steps,
                                "provider": response.provider,
                                "model": response.model,
                                "parse_error": str(exc),
                                "repair_attempt": repair_attempt,
                                "response_schema": schema is not None,
                                "response_text": self._redact_model_response_text(response.content),
                            },
                            run_id=run.id,
                        )
                        checkpoint["steps"] = steps
                        checkpoint["usage"] = usage
                        self._save_checkpoint(run, checkpoint)
                        if repair_attempt < self.max_repair_attempts and steps < run.max_steps:
                            repair_attempt += 1
                            request_messages = [
                                *request_messages,
                                {"role": "assistant", "content": response.content},
                                {
                                    "role": "user",
                                    "content": (
                                        f"Your previous response was invalid: {exc}. "
                                        "Return ONLY a valid JSON action object matching the "
                                        "allowed action schema. No prose or markdown."
                                    ),
                                },
                            ]
                            continue
                        return self._fail(
                            run,
                            "planner returned invalid action after "
                            f"{repair_attempt} repair attempt(s): {exc}",
                        )
                    break

                if action is None:  # pragma: no cover - defensive
                    return self._fail(run, "planner returned no action")
                self.store.append_event(
                    EventType.MODEL_TURN,
                    Actor.AGENT,
                    {
                        "step": steps,
                        "provider": response.provider,
                        "model": response.model,
                        "action": action.get("action"),
                        "repair_attempts": repair_attempt,
                        "response_schema": schema is not None,
                        "latency_ms": round(response.latency_ms, 2),
                        "usage": response.usage.model_dump(mode="json"),
                        "response_text": self._redact_model_response_text(response.content),
                        "raw": response.raw_redacted,
                    },
                    run_id=run.id,
                )
                checkpoint["steps"] = steps
                checkpoint["usage"] = usage
                self._save_checkpoint(run, checkpoint)
                stopped = self._stopped_now(run)
                if stopped is not None:
                    return stopped

                action_name = str(action.get("action", ""))
                if action_name == "call_tool":
                    outcome = self._handle_call_tool(
                        run=run,
                        action=action,
                        checkpoint=checkpoint,
                        observations=observations,
                        usage=usage,
                    )
                    if outcome is not None:
                        # Paused awaiting approval.
                        return outcome
                    checkpoint = dict(run.checkpoint)
                    observations = self._list(checkpoint.get("observations"))
                    usage = self._usage(checkpoint)
                    self._maybe_compact(run, checkpoint, observations)
                    continue

                if action_name == "propose_finding":
                    self._handle_propose_finding(
                        run,
                        action,
                        observations,
                        research_map=research_map,
                    )
                elif action_name == "add_hypothesis":
                    self._handle_add_hypothesis(run, action, observations)
                elif action_name == "record_gap":
                    self._handle_record_gap(run, action, observations)
                elif action_name == "record_contradiction":
                    self._handle_record_contradiction(
                        run,
                        action,
                        observations,
                        research_map=research_map,
                    )
                elif action_name == "add_entity":
                    self._handle_add_entity(
                        run,
                        action,
                        observations,
                        research_map=research_map,
                    )
                elif action_name == "add_relationship":
                    self._handle_add_relationship(
                        run,
                        action,
                        observations,
                        research_map=research_map,
                    )
                elif action_name == "propose_same_as":
                    self._handle_propose_same_as(
                        run,
                        action,
                        observations,
                        research_map=research_map,
                    )
                elif action_name == "finish":
                    summary = str(action.get("summary") or "Investigation finished.")
                    return self._finish(
                        run,
                        checkpoint,
                        summary=summary,
                        stop_reason="finish",
                    )
                else:
                    return self._fail(run, f"unknown planner action: {action_name}")

                checkpoint["observations"] = observations
                checkpoint["usage"] = usage
                self._save_checkpoint(run, checkpoint)
        except _RunStopped as exc:
            return exc.run
        except ProviderError as exc:
            return self._fail(run, f"provider error: {exc}")
        except ToolGatewayError as exc:
            return self._fail(run, f"tool gateway error: {exc}")
        except Exception as exc:  # pragma: no cover - defensive failure boundary
            return self._fail(run, f"runtime error: {exc}")

    # ------------------------------------------------------------- action handlers

    def _handle_call_tool(
        self,
        *,
        run: RunRecord,
        action: dict[str, Any],
        checkpoint: dict[str, Any],
        observations: list[Any],
        usage: dict[str, Any],
    ) -> RunRecord | None:
        tool_id = str(action.get("tool_id") or "")
        arguments = action.get("arguments")
        if not isinstance(arguments, dict):
            arguments = {}
        rationale = self.redactor.redact(str(action.get("rationale") or ""))[0]
        redacted_arguments, _argument_redactions = self._redact_tool_arguments(arguments)
        try:
            manifest = self.gateway.get_manifest(tool_id)
        except ToolNotFoundError:
            observations.append(
                {
                    "tool_id": tool_id,
                    "tool_name": tool_id or "unknown",
                    "evidence_id": None,
                    "result_text": f"Tool not found: {tool_id}",
                    "status": "error",
                }
            )
            checkpoint["observations"] = observations
            self._save_checkpoint(run, checkpoint)
            return None

        signature = self._completed_call_signature(manifest.id, arguments)
        tool_call_id = new_id("call")
        risk_reasons = assess_tool_call_risk(manifest, arguments)
        requested_payload: dict[str, JsonValue] = {
            "tool_call_id": tool_call_id,
            "tool_id": manifest.id,
            "tool_name": manifest.name,
            "arguments": cast(JsonValue, redacted_arguments),
            "rationale": rationale,
            "risk_reasons": cast(JsonValue, risk_reasons),
        }

        def emit_requested() -> None:
            self.store.append_event(
                EventType.TOOL_CALL_REQUESTED,
                Actor.AGENT,
                requested_payload,
                run_id=run.id,
            )

        budget_exceeded = self._budget_exceeded(usage, run.budget)
        rate_limit_exceeded = self._rate_limit_exceeded(manifest, checkpoint)
        decision = self.policy.evaluate(
            manifest,
            run.mode,
            run.rules,
            budget_exceeded=budget_exceeded,
            rate_limit_exceeded=rate_limit_exceeded,
            run_id=run.id,
            risk_reasons=risk_reasons,
        )
        if decision.decision in {
            PolicyDecisionType.DENY,
            PolicyDecisionType.BUDGET_EXCEEDED,
            PolicyDecisionType.RATE_LIMITED,
        }:
            emit_requested()
            self.store.append_event(
                EventType.TOOL_CALL_DENIED,
                Actor.SYSTEM,
                {
                    "tool_call_id": tool_call_id,
                    "tool_id": manifest.id,
                    "decision": decision.decision.value,
                    "reason": decision.reason,
                },
                run_id=run.id,
            )
            observations.append(
                {
                    "tool_id": manifest.id,
                    "tool_name": manifest.name,
                    "evidence_id": None,
                    "result_text": f"Tool call denied by policy: {decision.reason}",
                    "status": "denied",
                }
            )
            checkpoint["observations"] = observations
            checkpoint["usage"] = usage
            self._save_checkpoint(run, checkpoint)
            return None

        if decision.decision is PolicyDecisionType.NEEDS_APPROVAL:
            emit_requested()
            approval_rationale = rationale or decision.reason
            if rationale and decision.reason not in rationale:
                approval_rationale = f"{rationale} — {decision.reason}"
            approval_rationale = self.redactor.redact(approval_rationale)[0]
            approval = ApprovalRecord(
                id=new_id("appr"),
                case_id=self.case.id,
                run_id=run.id,
                tool_id=manifest.id,
                tool_name=manifest.name,
                arguments=redacted_arguments,
                rationale=approval_rationale,
            )
            self._raise_if_stopped(run)
            self.store.append_event(
                EventType.APPROVAL_REQUESTED,
                Actor.SYSTEM,
                {
                    "approval_id": approval.id,
                    "run_id": run.id,
                    "tool_id": manifest.id,
                    "tool_name": manifest.name,
                    "arguments": cast(JsonValue, redacted_arguments),
                    "rationale": approval.rationale,
                    "reason": decision.reason,
                },
                run_id=run.id,
            )
            pending_action: dict[str, Any] = {
                "tool_call_id": tool_call_id,
                "approval_id": approval.id,
                "tool_id": manifest.id,
                "tool_name": manifest.name,
                "arguments": redacted_arguments,
                "arguments_redacted": True,
                "rationale": approval_rationale,
            }
            _remember_pending_arguments(self.store, run.id, pending_action, arguments)
            checkpoint["pending_action"] = pending_action
            paused, current_run = self.store.save_approval_and_pause_run(
                approval,
                run.id,
                checkpoint,
                allowed_run_statuses={RunStatus.RUNNING},
            )
            if not paused:
                _discard_pending_arguments(self.store, run.id, pending_action)
                if current_run is None:
                    return run
                stopped = self._stopped_now(run, current=current_run)
                return stopped if stopped is not None else current_run
            if current_run is not None:
                run.status = current_run.status
                run.ended_at = current_run.ended_at
                run.error = current_run.error
                run.checkpoint = checkpoint
            return run

        # Allowed: reuse an already completed identical call instead of repeating it.
        completed_calls = checkpoint.get("completed_tool_calls")
        if isinstance(completed_calls, dict) and signature in completed_calls:
            previous = completed_calls.get(signature)
            previous_map = previous if isinstance(previous, dict) else {}
            evidence_id = previous_map.get("evidence_id")
            observations.append(
                {
                    "tool_id": manifest.id,
                    "tool_name": manifest.name,
                    "evidence_id": evidence_id,
                    "result_text": (
                        "Already executed this exact tool call. Reuse the existing "
                        f"observation/evidence {evidence_id or ''} instead of repeating it."
                    ),
                    "status": "cached",
                }
            )
            checkpoint["observations"] = observations
            checkpoint["usage"] = usage
            self._save_checkpoint(run, checkpoint)
            return None

        emit_requested()
        # Allowed: execute now.
        observation = self._execute_tool(run, manifest, arguments, tool_call_id)
        observations.append(observation)
        usage["tool_calls"] = self._int(usage.get("tool_calls")) + 1
        self._record_tool_call_time(manifest, checkpoint)
        completed_calls = checkpoint.get("completed_tool_calls")
        completed_map = dict(completed_calls) if isinstance(completed_calls, dict) else {}
        completed_map[signature] = {
            "evidence_id": observation.get("evidence_id"),
            "status": observation.get("status"),
        }
        checkpoint["completed_tool_calls"] = completed_map
        checkpoint["observations"] = observations
        checkpoint["usage"] = usage
        self._save_checkpoint(run, checkpoint)
        return None

    def _resume_pending_action(
        self,
        run: RunRecord,
        checkpoint: dict[str, Any],
        playbook: PlaybookDefinition,
    ) -> RunRecord | None:
        pending = checkpoint.get("pending_action")
        if not isinstance(pending, dict):
            checkpoint.pop("pending_action", None)
            self._save_checkpoint(run, checkpoint)
            return None
        approval_id = str(pending.get("approval_id") or "")
        approval = self.store.get_approval(approval_id)
        if approval is None:
            return self._fail(run, f"approval not found: {approval_id}")
        if approval.status is ApprovalStatus.PENDING:
            self._save_checkpoint(run, checkpoint, new_status=RunStatus.AWAITING_APPROVAL)
            return run

        observations = self._list(checkpoint.get("observations"))
        usage = self._usage(checkpoint)
        tool_call_id = str(pending.get("tool_call_id") or new_id("call"))
        tool_id = str(pending.get("tool_id") or "")
        arguments = pending.get("arguments")
        if not isinstance(arguments, dict):
            arguments = {}
        arguments_redacted = pending.get("arguments_redacted") is True

        if approval.status is ApprovalStatus.APPROVED:
            if arguments_redacted:
                raw_arguments = _take_pending_arguments(self.store, run.id, pending)
                if raw_arguments is None:
                    checkpoint.pop("pending_action", None)
                    checkpoint["observations"] = observations
                    checkpoint["usage"] = usage
                    self._save_checkpoint(run, checkpoint)
                    return self._fail(
                        run,
                        "approved tool arguments are unavailable in memory after restart: "
                        f"{approval_id}",
                    )
                arguments = raw_arguments
            else:
                _discard_pending_arguments(self.store, run.id, pending)
            try:
                manifest = self.gateway.get_manifest(tool_id)
            except ToolNotFoundError:
                return self._fail(run, f"tool not found after approval: {tool_id}")
            observation = self._execute_tool(run, manifest, arguments, tool_call_id)
            usage["tool_calls"] = self._int(usage.get("tool_calls")) + 1
            self._record_tool_call_time(manifest, checkpoint)
            observations.append(observation)
        else:
            _discard_pending_arguments(self.store, run.id, pending)
            observations.append(
                {
                    "tool_id": tool_id,
                    "tool_name": str(pending.get("tool_name") or tool_id),
                    "evidence_id": None,
                    "result_text": "Tool call denied by analyst approval decision.",
                    "status": "denied",
                }
            )
        checkpoint.pop("pending_action", None)
        checkpoint["observations"] = observations
        checkpoint["usage"] = usage
        self._save_checkpoint(run, checkpoint, new_status=RunStatus.RUNNING)
        _ = playbook
        return None

    @staticmethod
    def _inputs_key(arguments: dict[str, Any]) -> str:
        return _canonical_json(arguments)

    @staticmethod
    def _signature_digest(manifest_id: str, arguments: dict[str, Any]) -> str:
        payload = f"{manifest_id}\x00{_canonical_json(arguments)}"
        return _hmac_text(payload)

    def _completed_call_signature(self, manifest_id: str, arguments: dict[str, Any]) -> str:
        return (
            f"{manifest_id}:{_CALL_SIGNATURE_PREFIX}"
            f"{self._signature_digest(manifest_id, arguments)}"
        )

    def _normalize_completed_call_key(self, key: str) -> str:
        marker = f":{_CALL_SIGNATURE_PREFIX}"
        marker_index = key.rfind(marker)
        if marker_index > 0:
            digest = key[marker_index + len(marker) :]
            if len(digest) == 64 and all(ch in "0123456789abcdef" for ch in digest):
                return key
        manifest_id = ""
        suffix = key
        json_marker = key.find(":{")
        if json_marker > 0:
            manifest_id = key[:json_marker]
            suffix = key[json_marker + 1 :]
        else:
            left, sep, right = key.partition(":")
            if sep:
                manifest_id = left
                suffix = right
        if manifest_id:
            try:
                parsed = json.loads(suffix)
            except (json.JSONDecodeError, TypeError, ValueError):
                parsed = None
            if isinstance(parsed, dict):
                return self._completed_call_signature(manifest_id, parsed)
            return f"{manifest_id}:{_CALL_SIGNATURE_PREFIX}{_hmac_text(suffix)}"
        return f"{_CALL_SIGNATURE_PREFIX}{_hmac_text(key)}"

    def _sanitize_checkpoint(
        self,
        checkpoint: dict[str, Any],
        *,
        run_id: str = "",
    ) -> tuple[dict[str, Any], bool]:
        sanitized = dict(checkpoint)
        changed = False
        pending = sanitized.get("pending_action")
        if isinstance(pending, dict):
            pending_copy = dict(pending)
            if pending_copy.get("arguments_redacted") is not True:
                raw_arguments = pending_copy.get("arguments")
                if isinstance(raw_arguments, dict):
                    _remember_pending_arguments(self.store, run_id, pending_copy, raw_arguments)
                    redacted_arguments, _ = self._redact_tool_arguments(raw_arguments)
                else:
                    redacted_arguments = {}
                pending_copy["arguments"] = redacted_arguments
                pending_copy["arguments_redacted"] = True
                sanitized["pending_action"] = pending_copy
                changed = True
        completed = sanitized.get("completed_tool_calls")
        if isinstance(completed, dict):
            normalized: dict[str, Any] = {}
            completed_changed = False
            for raw_key, value in completed.items():
                old_key = str(raw_key)
                new_key = self._normalize_completed_call_key(old_key)
                if new_key != old_key:
                    completed_changed = True
                normalized[new_key] = value
            if completed_changed:
                sanitized["completed_tool_calls"] = normalized
                changed = True
        return sanitized, changed

    def _remember_fingerprint(
        self,
        source_url: str,
        arguments: dict[str, Any],
        fingerprint: str,
        evidence_id: str,
        *,
        record: EvidenceRecord | None = None,
    ) -> None:
        key = (source_url, self._inputs_key(arguments), fingerprint)
        self._fingerprint_index[key] = evidence_id
        self._fingerprint_index.move_to_end(key)
        while len(self._fingerprint_index) > FINGERPRINT_INDEX_LIMIT:
            self._fingerprint_index.popitem(last=False)
        if record is not None:
            signature = self._blob_file_signature(record.blob_ref)
            self.store.cache_evidence_fingerprint(
                record,
                fingerprint,
                file_signature=signature,
            )

    def _blob_file_signature(self, blob_ref: str) -> tuple[int, int, int] | None:
        try:
            stat = self.store.blobs.path(blob_ref).stat()
        except (OSError, ValueError):
            return None
        return (stat.st_mtime_ns, stat.st_size, stat.st_ino)

    def _evidence_expired(self, record: EvidenceRecord) -> bool:
        return record.expires_at is not None and record.expires_at <= utc_now()

    def _ensure_fingerprint_index(self) -> None:
        if self._fingerprint_scanned:
            return
        self._fingerprint_scanned = True
        try:
            records = self.store.list_recent_evidence(FINGERPRINT_SCAN_RECENT_LIMIT)
        except Exception:  # pragma: no cover - defensive store boundary
            return
        for record in reversed(records):
            if len(self._fingerprint_index) >= FINGERPRINT_INDEX_LIMIT:
                break
            if self._evidence_expired(record):
                continue
            if not record.blob_ref:
                continue
            if record.size_bytes > MAX_FINGERPRINT_BLOB_BYTES:
                continue
            try:
                stat = self.store.blobs.path(record.blob_ref).stat()
            except (OSError, ValueError):
                continue
            if stat.st_size > MAX_FINGERPRINT_BLOB_BYTES:
                continue
            signature = (stat.st_mtime_ns, stat.st_size, stat.st_ino)
            fingerprint = self.store.get_cached_evidence_fingerprint(
                record,
                file_signature=signature,
            )
            if fingerprint is None:
                try:
                    raw = self.store.blobs.get(record.blob_ref)
                except (OSError, ValueError):
                    continue
                if len(raw) > MAX_FINGERPRINT_BLOB_BYTES:
                    continue
                fingerprint = evidence_content_fingerprint(raw.decode("utf-8", errors="replace"))
                self.store.cache_evidence_fingerprint(
                    record,
                    fingerprint,
                    file_signature=signature,
                )
            key = (
                record.source_url,
                self._inputs_key(record.tool_inputs),
                fingerprint,
            )
            self._fingerprint_index.setdefault(key, record.id)

    def _lookup_existing_evidence(
        self,
        *,
        source_url: str,
        arguments: dict[str, Any],
        fingerprint: str,
    ) -> EvidenceRecord | None:
        self._ensure_fingerprint_index()
        key = (source_url, self._inputs_key(arguments), fingerprint)
        evidence_id = self._fingerprint_index.get(key)
        if evidence_id is None:
            return None
        self._fingerprint_index.move_to_end(key)
        record = self.store.get_evidence(evidence_id)
        if (
            record is None
            or self._evidence_expired(record)
            or not record.blob_ref
            or not self.store.blobs.exists(record.blob_ref)
        ):
            self._fingerprint_index.pop(key, None)
            return None
        return record

    def _persist_evidence(
        self,
        *,
        run: RunRecord,
        manifest: ToolManifest,
        arguments: dict[str, Any],
        tool_call_id: str,
        redacted_text: str,
        redactions: list[str],
        content_type: str,
        source_url: str,
        summary: str,
    ) -> tuple[EvidenceRecord, EvidenceNode]:
        raw_bytes = redacted_text.encode("utf-8")
        sha256, size_bytes, blob_ref = self.store.blobs.put(raw_bytes)
        evidence_id = new_id("evi")
        retrieved_at = utc_now()
        ttl_days = (
            self.case.retention_ttl_days
            if self.case.retention_ttl_days is not None
            else self.retention_ttl_days
        )
        expires_at = retrieved_at + timedelta(days=ttl_days) if ttl_days is not None else None
        record = EvidenceRecord(
            id=evidence_id,
            case_id=self.case.id,
            run_id=run.id,
            source_url=source_url,
            retrieved_at=retrieved_at,
            content_type=content_type,
            sha256=sha256,
            size_bytes=size_bytes,
            blob_ref=blob_ref,
            tool_call_id=tool_call_id,
            tool_inputs=arguments,
            parser_version=(
                manifest.parser_version or f"{manifest.server_id}.{manifest.name}@{__version__}"
            ),
            retention_policy=self.retention_policy,
            expires_at=expires_at,
            redactions=redactions,
        )
        evidence_node = EvidenceNode(
            id=evidence_id,
            evidence_id=evidence_id,
            case_id=self.case.id,
            created_by=Actor.AGENT,
            kind="evidence",
            summary=summary,
        )
        return record, evidence_node

    def _append_evidence_events(
        self, run: RunRecord, record: EvidenceRecord, node: EvidenceNode
    ) -> None:
        self.store.append_event(
            EventType.EVIDENCE_STORED,
            Actor.SYSTEM,
            {"record": record.model_dump(mode="json"), "node_id": node.id},
            run_id=run.id,
        )
        self.store.append_event(
            EventType.NODE_ADDED,
            Actor.AGENT,
            {"node": node.model_dump(mode="json")},
            run_id=run.id,
        )

    def _redact_error_arguments(self, value: Any) -> tuple[Any, list[str]]:
        redacted, redactions = redact_structured_value(self.redactor, value)
        return redacted, redactions

    def _redact_tool_arguments(
        self, arguments: dict[str, Any]
    ) -> tuple[dict[str, JsonValue], list[str]]:
        redacted, redactions = redact_structured_value(self.redactor, arguments)
        if isinstance(redacted, dict):
            return redacted, redactions
        return {}, redactions

    def _redact_model_response_text(self, content: str) -> str:
        parsed: Any = None
        try:
            parsed = json.loads(content)
        except (json.JSONDecodeError, TypeError, ValueError):
            parsed = None
        if isinstance(parsed, (dict, list)):
            redacted, _ = redact_structured_value(
                self.redactor,
                parsed,
                depth=8,
                max_items=80,
                max_string=4000,
            )
            text = _canonical_json(redacted)
        else:
            text = self.redactor.redact(content)[0]
        return text[:4000]

    def _render_error_evidence(
        self,
        manifest: ToolManifest,
        arguments: dict[str, Any],
        error_message: str,
    ) -> tuple[str, list[str]]:
        redacted_arguments, argument_redactions = self._redact_error_arguments(arguments)
        compact_arguments = _bounded_json_value(redacted_arguments)
        arguments_json = _canonical_json(compact_arguments)
        limit = MAX_ERROR_EVIDENCE_BYTES
        last_text = ""
        last_redactions: list[str] = list(argument_redactions)
        for _ in range(6):
            payload: dict[str, Any] = {
                "tool_id": manifest.id,
                "tool_name": manifest.name,
                "server_id": manifest.server_id,
                "status": "error",
                "error": error_message[: max(64, min(1000, limit // 16))],
            }
            max_args = max(32, limit - 512)
            if len(arguments_json.encode("utf-8")) <= max_args:
                payload["arguments"] = compact_arguments
            else:
                payload["arguments"] = {
                    "truncated": True,
                    "preview": arguments_json[: max(32, limit // 8)],
                }
            text = _canonical_json(payload)
            redacted_text, redactions = self.redactor.redact(text)
            combined = list(argument_redactions)
            for name in redactions:
                if name not in combined:
                    combined.append(name)
            last_text = redacted_text
            last_redactions = combined
            if len(redacted_text.encode("utf-8")) <= MAX_ERROR_EVIDENCE_BYTES:
                return redacted_text, combined
            limit = max(256, limit // 2)
        # Defensive byte bound if redaction expansion exceeded the budget.
        encoded = last_text.encode("utf-8")[:MAX_ERROR_EVIDENCE_BYTES]
        return encoded.decode("utf-8", errors="ignore"), last_redactions

    def _execute_tool_error(
        self,
        run: RunRecord,
        manifest: ToolManifest,
        arguments: dict[str, Any],
        tool_call_id: str,
        raw_error: str,
    ) -> dict[str, Any]:
        error_message = self.redactor.redact(raw_error)[0][:1000] or "tool execution failed"
        redacted_arguments, _ = self._redact_tool_arguments(arguments)
        redacted_text, redactions = self._render_error_evidence(manifest, arguments, raw_error)
        source_url = f"mcp://{manifest.server_id}/{manifest.name}"
        fingerprint = evidence_content_fingerprint(redacted_text)
        existing = self._lookup_existing_evidence(
            source_url=source_url,
            arguments=redacted_arguments,
            fingerprint=fingerprint,
        )
        deduplicated = existing is not None
        note = "tool execution error payload retained as evidence"
        record: EvidenceRecord | None = None
        node: EvidenceNode | None = None
        if existing is not None:
            evidence_id = existing.id
            size_bytes = existing.size_bytes
            content_type = existing.content_type
            note += f"; identical error payload already retained as evidence {evidence_id}"
        else:
            record, node = self._persist_evidence(
                run=run,
                manifest=manifest,
                arguments=redacted_arguments,
                tool_call_id=tool_call_id,
                redacted_text=redacted_text,
                redactions=redactions,
                content_type="application/json",
                source_url=source_url,
                summary=(
                    f"{manifest.name} failed via {manifest.server_id} "
                    f"(application/json, {len(redacted_text.encode('utf-8'))} bytes)"
                ),
            )
            evidence_id = record.id
            size_bytes = record.size_bytes
            content_type = record.content_type
            self._remember_fingerprint(
                source_url,
                redacted_arguments,
                fingerprint,
                evidence_id,
                record=record,
            )
        executed_payload: dict[str, Any] = {
            "tool_call_id": tool_call_id,
            "tool_id": manifest.id,
            "tool_name": manifest.name,
            "status": "error",
            "error": error_message,
            "evidence_id": evidence_id,
            "content_type": content_type,
            "size_bytes": size_bytes,
            "cached": False,
            "note": note,
        }
        if deduplicated:
            executed_payload["deduplicated"] = True
            executed_payload["reused_evidence_id"] = evidence_id
        self.store.append_event(
            EventType.TOOL_CALL_EXECUTED,
            Actor.AGENT,
            executed_payload,
            run_id=run.id,
        )
        if record is not None and node is not None:
            self._append_evidence_events(run, record, node)
        observation: dict[str, Any] = {
            "tool_id": manifest.id,
            "tool_name": manifest.name,
            "evidence_id": evidence_id,
            "result_text": (
                f"Tool execution error: {error_message}\n"
                f"Structured error payload retained as evidence {evidence_id}"
            )[:PROMPT_OBSERVATION_CHARS],
            "status": "error",
            "error": error_message,
            "note": note,
        }
        if deduplicated:
            observation["deduplicated"] = True
        return observation

    def _execute_tool(
        self,
        run: RunRecord,
        manifest: ToolManifest,
        arguments: dict[str, Any],
        tool_call_id: str,
    ) -> dict[str, Any]:
        self._raise_if_stopped(run)
        try:
            result = self.gateway.call_tool(manifest.id, arguments)
        except ToolGatewayError as exc:
            self._raise_if_stopped(run)
            return self._execute_tool_error(
                run,
                manifest,
                arguments,
                tool_call_id,
                str(exc) or "tool execution failed",
            )
        self._raise_if_stopped(run)
        classification = classify_tool_result(result.raw_text, result.parsed_json)
        redacted_arguments, argument_redactions = self._redact_tool_arguments(arguments)
        redacted_text, output_redactions = self.redactor.redact(result.raw_text)
        redactions = list(argument_redactions)
        for name in output_redactions:
            if name not in redactions:
                redactions.append(name)
        source_url = f"mcp://{result.server_id}/{result.tool_name}"
        fingerprint = evidence_content_fingerprint(redacted_text)
        existing = self._lookup_existing_evidence(
            source_url=source_url,
            arguments=redacted_arguments,
            fingerprint=fingerprint,
        )
        deduplicated = existing is not None
        note: str | None = classification.note
        record: EvidenceRecord | None = None
        node: EvidenceNode | None = None
        if existing is not None:
            evidence_id = existing.id
            size_bytes = existing.size_bytes
            content_type = existing.content_type
            dedupe_note = (
                f"identical content already retained as evidence {evidence_id}; "
                "evidence record reused"
            )
            note = f"{note}; {dedupe_note}" if note else dedupe_note
        else:
            record, node = self._persist_evidence(
                run=run,
                manifest=manifest,
                arguments=redacted_arguments,
                tool_call_id=tool_call_id,
                redacted_text=redacted_text,
                redactions=redactions,
                content_type=result.content_type,
                source_url=source_url,
                summary=(
                    f"{result.tool_name} output via {result.server_id} "
                    f"({result.content_type}, {len(redacted_text.encode('utf-8'))} bytes)"
                ),
            )
            evidence_id = record.id
            size_bytes = record.size_bytes
            content_type = record.content_type
            self._remember_fingerprint(
                source_url,
                redacted_arguments,
                fingerprint,
                evidence_id,
                record=record,
            )
        executed_payload: dict[str, Any] = {
            "tool_call_id": tool_call_id,
            "tool_id": manifest.id,
            "tool_name": manifest.name,
            "status": classification.status,
            "duration_ms": round(result.duration_ms, 2),
            "evidence_id": evidence_id,
            "content_type": content_type,
            "size_bytes": size_bytes,
            "cached": result.cached,
        }
        if deduplicated:
            executed_payload["deduplicated"] = True
            executed_payload["reused_evidence_id"] = evidence_id
        if classification.error is not None:
            executed_payload["error"] = classification.error
        if note is not None:
            executed_payload["note"] = note
        self.store.append_event(
            EventType.TOOL_CALL_EXECUTED,
            Actor.AGENT,
            executed_payload,
            run_id=run.id,
        )
        if record is not None and node is not None:
            self._append_evidence_events(run, record, node)
        observation: dict[str, Any] = {
            "tool_id": manifest.id,
            "tool_name": manifest.name,
            "evidence_id": evidence_id,
            "result_text": redacted_text[:PROMPT_OBSERVATION_CHARS],
            "status": classification.status,
        }
        if deduplicated:
            observation["deduplicated"] = True
        if classification.error is not None:
            observation["error"] = classification.error
        if note is not None:
            observation["note"] = note
        return observation

    def _handle_propose_finding(
        self,
        run: RunRecord,
        action: dict[str, Any],
        observations: list[Any],
        *,
        research_map: ResearchMap | None = None,
    ) -> None:
        claim = str(action.get("claim") or "").strip()
        raw_ids = action.get("evidence_ids")
        evidence_ids: list[str] = []
        if isinstance(raw_ids, list):
            for item in raw_ids:
                evidence_id = str(item).strip()
                if evidence_id and evidence_id not in evidence_ids:
                    evidence_ids.append(evidence_id)
        rationale = str(action.get("rationale") or "")
        confidence: FindingConfidence | None = None
        raw_confidence = action.get("confidence")
        if raw_confidence is not None and str(raw_confidence).strip():
            normalized_confidence = str(raw_confidence).strip().lower()
            try:
                confidence = FindingConfidence(normalized_confidence)
            except ValueError:
                observations.append(
                    {
                        "tool_id": "internal.propose_finding",
                        "tool_name": "propose_finding",
                        "evidence_id": None,
                        "result_text": (
                            f"Unsupported finding confidence: {normalized_confidence}. "
                            "Expected one of: confirmed, probable, unverified, "
                            "inferred, speculative."
                        ),
                        "status": "error",
                    }
                )
                return
        verification_error = self._verify_finding_evidence(
            evidence_ids, run, research_map=research_map
        )
        semantic: ClaimVerification | None = None
        if not claim:
            verification_error = "claim is empty"
        elif verification_error is None:
            semantic = self._verify_claim_semantics(claim, evidence_ids)
            if self.verify_claims and semantic is not None and not semantic.supported:
                verification_error = f"claim not grounded in evidence: {semantic.reason}"
        if verification_error is not None:
            reason = _clip_text(verification_error)
            gap = GapNode(
                id=new_id("gap"),
                case_id=self.case.id,
                created_by=Actor.SYSTEM,
                kind="gap",
                question="Why was a proposed finding rejected?",
                reason=_clip_text(f"Verifier rejected unsupported finding: {reason}"),
            )
            self.store.append_event(
                EventType.NODE_ADDED,
                Actor.SYSTEM,
                {"node": gap.model_dump(mode="json")},
                run_id=run.id,
            )
            self.store.append_event(
                EventType.GAP_RECORDED,
                Actor.SYSTEM,
                {
                    "gap_id": gap.id,
                    "question": gap.question,
                    "reason": gap.reason,
                    "verification": (
                        semantic.model_dump(mode="json") if semantic is not None else None
                    ),
                },
                run_id=run.id,
            )
            observations.append(
                {
                    "tool_id": "internal.propose_finding",
                    "tool_name": "propose_finding",
                    "evidence_id": None,
                    "result_text": f"Verifier rejected proposed finding: {reason}",
                    "status": "verifier_rejected",
                }
            )
            return

        status = (
            FindingStatus.CONFIRMED
            if run.mode is AutonomyMode.UNRESTRICTED
            else FindingStatus.NEEDS_REVIEW
        )
        stored_claim = _clip_text(claim)
        finding = FindingNode(
            id=new_id("fnd"),
            case_id=self.case.id,
            created_by=Actor.AGENT,
            kind="finding",
            claim=stored_claim,
            evidence_ids=evidence_ids,
            status=status,
            confidence=confidence,
        )
        self.store.append_event(
            EventType.NODE_ADDED,
            Actor.AGENT,
            {"node": finding.model_dump(mode="json")},
            run_id=run.id,
        )
        self.store.append_event(
            EventType.FINDING_PROPOSED,
            Actor.AGENT,
            {
                "finding_id": finding.id,
                "claim": stored_claim,
                "evidence_ids": cast(JsonValue, evidence_ids),
                "status": status.value,
                "confidence": confidence.value if confidence is not None else None,
                "rationale": rationale,
                "semantic_supported": semantic.supported if semantic is not None else None,
                "semantic_score": semantic.score if semantic is not None else None,
            },
            run_id=run.id,
        )
        for evidence_id in evidence_ids:
            edge = ResearchEdge(
                id=new_id("edge"),
                case_id=self.case.id,
                created_by=Actor.AGENT,
                kind=EdgeKind.SUPPORTS,
                source_id=evidence_id,
                target_id=finding.id,
            )
            self.store.append_event(
                EventType.EDGE_ADDED,
                Actor.AGENT,
                {"edge": edge.model_dump(mode="json")},
                run_id=run.id,
            )
        if status is FindingStatus.CONFIRMED:
            self.store.append_event(
                EventType.FINDING_CONFIRMED,
                Actor.SYSTEM,
                {
                    "finding_id": finding.id,
                    "evidence_ids": cast(JsonValue, evidence_ids),
                },
                run_id=run.id,
            )
        observations.append(
            {
                "tool_id": "internal.propose_finding",
                "tool_name": "propose_finding",
                "evidence_id": None,
                "result_text": (
                    f"Finding {finding.id} recorded with status {status.value}"
                    + (f" and confidence {confidence.value}" if confidence is not None else "")
                ),
                "status": "ok",
            }
        )

    def _verify_claim_semantics(
        self, claim: str, evidence_ids: list[str]
    ) -> ClaimVerification | None:
        if not self.verify_claims:
            return None
        texts: list[str] = []
        for evidence_id in evidence_ids:
            record = self.store.get_evidence(evidence_id)
            if record is None:
                continue
            text = self.store.read_verified_evidence_text(record.blob_ref)
            if text is None:
                continue
            texts.append(text)
        if not texts:
            return ClaimVerification(
                supported=False,
                score=0.0,
                threshold=0.55,
                missing_terms=[],
                missing_numbers=[],
                missing_identifiers=[],
                matched_terms=[],
                reason="no readable evidence text available",
            )
        return verify_claim(claim, texts)

    def _verify_finding_evidence(
        self,
        evidence_ids: list[str],
        run: RunRecord,
        *,
        research_map: ResearchMap | None = None,
    ) -> str | None:
        if not evidence_ids:
            return "no evidence ids supplied"
        working_map = (
            research_map
            if research_map is not None
            else self.store.get_map(self.case.id, branch_id=run.branch_id)
        )
        nodes_by_id = {node.id: node for node in working_map.nodes}
        for evidence_id in evidence_ids:
            node = nodes_by_id.get(evidence_id)
            if not isinstance(node, EvidenceNode):
                return f"evidence node not found: {evidence_id}"
            record = self.store.get_evidence(evidence_id)
            if record is None:
                return f"evidence record not found: {evidence_id}"
            if not self.store.blobs.exists(record.blob_ref):
                return f"evidence blob missing: {evidence_id}"
        return None

    def _handle_add_hypothesis(
        self, run: RunRecord, action: dict[str, Any], observations: list[Any]
    ) -> None:
        statement = _clip_text(str(action.get("statement") or "").strip())
        if not statement:
            observations.append(
                {
                    "tool_id": "internal.add_hypothesis",
                    "tool_name": "add_hypothesis",
                    "evidence_id": None,
                    "result_text": "Rejected empty hypothesis statement.",
                    "status": "error",
                }
            )
            return
        hypothesis = HypothesisNode(
            id=new_id("hyp"),
            case_id=self.case.id,
            created_by=Actor.AGENT,
            kind="hypothesis",
            statement=statement,
            rationale=str(action.get("rationale") or "") or None,
        )
        self.store.append_event(
            EventType.NODE_ADDED,
            Actor.AGENT,
            {"node": hypothesis.model_dump(mode="json")},
            run_id=run.id,
        )
        observations.append(
            {
                "tool_id": "internal.add_hypothesis",
                "tool_name": "add_hypothesis",
                "evidence_id": None,
                "result_text": f"Hypothesis {hypothesis.id} recorded.",
                "status": "ok",
            }
        )

    def _handle_record_gap(
        self, run: RunRecord, action: dict[str, Any], observations: list[Any]
    ) -> None:
        question = _clip_text(str(action.get("question") or "").strip())
        reason = _clip_text(str(action.get("reason") or "").strip())
        if not question or not reason:
            observations.append(
                {
                    "tool_id": "internal.record_gap",
                    "tool_name": "record_gap",
                    "evidence_id": None,
                    "result_text": "Rejected gap with missing question or reason.",
                    "status": "error",
                }
            )
            return
        gap = GapNode(
            id=new_id("gap"),
            case_id=self.case.id,
            created_by=Actor.AGENT,
            kind="gap",
            question=question,
            reason=reason,
        )
        self.store.append_event(
            EventType.NODE_ADDED,
            Actor.AGENT,
            {"node": gap.model_dump(mode="json")},
            run_id=run.id,
        )
        self.store.append_event(
            EventType.GAP_RECORDED,
            Actor.AGENT,
            {"gap_id": gap.id, "question": question, "reason": reason},
            run_id=run.id,
        )
        observations.append(
            {
                "tool_id": "internal.record_gap",
                "tool_name": "record_gap",
                "evidence_id": None,
                "result_text": f"Gap {gap.id} recorded.",
                "status": "ok",
            }
        )

    def _handle_record_contradiction(
        self,
        run: RunRecord,
        action: dict[str, Any],
        observations: list[Any],
        *,
        research_map: ResearchMap | None = None,
    ) -> None:
        description = _clip_text(str(action.get("description") or "").strip())
        if not description:
            observations.append(
                {
                    "tool_id": "internal.record_contradiction",
                    "tool_name": "record_contradiction",
                    "evidence_id": None,
                    "result_text": "Rejected contradiction with empty description.",
                    "status": "error",
                }
            )
            return
        raw_finding_ids = action.get("finding_ids")
        finding_ids = (
            [str(item) for item in raw_finding_ids if str(item).strip()]
            if isinstance(raw_finding_ids, list)
            else []
        )
        raw_evidence_ids = action.get("evidence_ids")
        evidence_ids = (
            [str(item) for item in raw_evidence_ids if str(item).strip()]
            if isinstance(raw_evidence_ids, list)
            else []
        )
        working_map = (
            research_map
            if research_map is not None
            else self.store.get_map(self.case.id, branch_id=run.branch_id)
        )
        if evidence_ids:
            verification_error = self._verify_finding_evidence(
                evidence_ids, run, research_map=working_map
            )
            if verification_error is not None:
                observations.append(
                    {
                        "tool_id": "internal.record_contradiction",
                        "tool_name": "record_contradiction",
                        "evidence_id": None,
                        "result_text": f"Rejected contradiction evidence: {verification_error}",
                        "status": "error",
                    }
                )
                return
        finding_node_ids = {node.id for node in working_map.nodes if isinstance(node, FindingNode)}
        missing_findings = [fid for fid in finding_ids if fid not in finding_node_ids]
        if missing_findings:
            observations.append(
                {
                    "tool_id": "internal.record_contradiction",
                    "tool_name": "record_contradiction",
                    "evidence_id": None,
                    "result_text": f"Contradiction references missing findings: {missing_findings}",
                    "status": "error",
                }
            )
            return
        contradiction = ContradictionNode(
            id=new_id("ctr"),
            case_id=self.case.id,
            created_by=Actor.AGENT,
            kind="contradiction",
            description=description,
            finding_ids=finding_ids,
            evidence_ids=evidence_ids,
        )
        self.store.append_event(
            EventType.NODE_ADDED,
            Actor.AGENT,
            {"node": contradiction.model_dump(mode="json")},
            run_id=run.id,
        )
        self.store.append_event(
            EventType.CONTRADICTION_RECORDED,
            Actor.AGENT,
            {
                "contradiction_id": contradiction.id,
                "description": description,
                "finding_ids": cast(JsonValue, finding_ids),
                "evidence_ids": cast(JsonValue, evidence_ids),
            },
            run_id=run.id,
        )
        observations.append(
            {
                "tool_id": "internal.record_contradiction",
                "tool_name": "record_contradiction",
                "evidence_id": None,
                "result_text": f"Contradiction {contradiction.id} recorded.",
                "status": "ok",
            }
        )

    def _handle_add_entity(
        self,
        run: RunRecord,
        action: dict[str, Any],
        observations: list[Any],
        *,
        research_map: ResearchMap | None = None,
    ) -> None:
        name = _clip_text(str(action.get("name") or "").strip())
        raw_type = str(action.get("entity_type") or "other").strip().lower()
        try:
            entity_type = EntityType(raw_type)
        except ValueError:
            observations.append(
                {
                    "tool_id": "internal.add_entity",
                    "tool_name": "add_entity",
                    "evidence_id": None,
                    "result_text": f"Unsupported entity_type: {raw_type}",
                    "status": "error",
                }
            )
            return
        if not name:
            observations.append(
                {
                    "tool_id": "internal.add_entity",
                    "tool_name": "add_entity",
                    "evidence_id": None,
                    "result_text": "Rejected entity with empty name.",
                    "status": "error",
                }
            )
            return
        raw_identifiers = action.get("identifiers")
        identifiers = (
            [_clip_text(str(item).strip()) for item in raw_identifiers if str(item).strip()]
            if isinstance(raw_identifiers, list)
            else []
        )
        raw_platforms = action.get("platforms")
        platforms = (
            [_clip_text(str(item).strip()) for item in raw_platforms if str(item).strip()]
            if isinstance(raw_platforms, list)
            else []
        )
        raw_attributes = action.get("attributes")
        attributes: dict[str, Any] = (
            dict(raw_attributes) if isinstance(raw_attributes, dict) else {}
        )

        def _optional_text(key: str) -> str | None:
            value = action.get(key)
            if isinstance(value, str) and value.strip():
                return _clip_text(value.strip())
            return None

        working_map = (
            research_map
            if research_map is not None
            else self.store.get_map(self.case.id, branch_id=run.branch_id)
        )
        nodes_by_id = {node.id: node for node in working_map.nodes}
        evidence_ids: list[str] = []
        raw_evidence_ids = action.get("evidence_ids")
        if isinstance(raw_evidence_ids, list):
            for item in raw_evidence_ids:
                value = str(item).strip()
                if not value or value in evidence_ids:
                    continue
                target = nodes_by_id.get(value)
                if not isinstance(target, EvidenceNode):
                    observations.append(
                        {
                            "tool_id": "internal.add_entity",
                            "tool_name": "add_entity",
                            "evidence_id": None,
                            "result_text": (
                                f"Unknown evidence node id {value!r} on entity. "
                                "Use evidence node ids present in state.map.nodes."
                            ),
                            "status": "error",
                        }
                    )
                    return
                evidence_ids.append(value)
        platform_evidence: dict[str, list[str]] = {}
        raw_platform_evidence = action.get("platform_evidence")
        if isinstance(raw_platform_evidence, dict):
            for raw_platform, raw_ids in raw_platform_evidence.items():
                platform = str(raw_platform).strip()
                if not platform:
                    observations.append(
                        {
                            "tool_id": "internal.add_entity",
                            "tool_name": "add_entity",
                            "evidence_id": None,
                            "result_text": "platform_evidence platform names must not be empty.",
                            "status": "error",
                        }
                    )
                    return
                if platform in platform_evidence:
                    observations.append(
                        {
                            "tool_id": "internal.add_entity",
                            "tool_name": "add_entity",
                            "evidence_id": None,
                            "result_text": "platform_evidence contains duplicate platforms.",
                            "status": "error",
                        }
                    )
                    return
                if raw_ids is not None and not isinstance(raw_ids, list):
                    observations.append(
                        {
                            "tool_id": "internal.add_entity",
                            "tool_name": "add_entity",
                            "evidence_id": None,
                            "result_text": (
                                f"platform_evidence[{platform!r}] must be a list of "
                                "evidence node ids."
                            ),
                            "status": "error",
                        }
                    )
                    return
                platform_ids: list[str] = []
                for item in raw_ids or []:
                    value = str(item).strip()
                    if not value or value in platform_ids:
                        continue
                    target = nodes_by_id.get(value)
                    if not isinstance(target, EvidenceNode):
                        observations.append(
                            {
                                "tool_id": "internal.add_entity",
                                "tool_name": "add_entity",
                                "evidence_id": None,
                                "result_text": (
                                    f"Unknown evidence node id {value!r} in "
                                    f"platform_evidence[{platform!r}]."
                                ),
                                "status": "error",
                            }
                        )
                        return
                    platform_ids.append(value)
                platform_evidence[platform] = platform_ids
        raw_status = action.get("status")
        status_value = (
            str(raw_status).strip().lower()
            if isinstance(raw_status, str) and raw_status.strip()
            else None
        )
        photo_value = action.get("photo_url")
        if not isinstance(photo_value, str) or not photo_value.strip():
            photo_value = action.get("avatar_url")
        confidence_value = action.get("confidence")
        try:
            entity = EntityNode(
                id=new_id("ent"),
                case_id=self.case.id,
                created_by=Actor.AGENT,
                kind="entity",
                entity_type=entity_type,
                name=name,
                identifiers=identifiers,
                attributes=attributes,
                notes=_optional_text("notes"),
                username=_optional_text("username"),
                email=_optional_text("email"),
                phone=_optional_text("phone"),
                organization=_optional_text("organization"),
                location=_optional_text("location"),
                profile_url=_optional_text("profile_url"),
                photo_url=photo_value if isinstance(photo_value, str) else None,
                platforms=platforms,
                status=status_value,
                confidence=confidence_value,
                evidence_ids=evidence_ids,
                platform_evidence=platform_evidence,
            )
        except Exception as exc:
            observations.append(
                {
                    "tool_id": "internal.add_entity",
                    "tool_name": "add_entity",
                    "evidence_id": None,
                    "result_text": f"Rejected entity: {exc}",
                    "status": "error",
                }
            )
            return
        self.store.append_event(
            EventType.NODE_ADDED,
            Actor.AGENT,
            {"node": entity.model_dump(mode="json")},
            run_id=run.id,
        )
        observations.append(
            {
                "tool_id": "internal.add_entity",
                "tool_name": "add_entity",
                "evidence_id": None,
                "result_text": f"Entity {entity.id} recorded ({entity.name}).",
                "status": "ok",
            }
        )

    @staticmethod
    def _resolve_entity_node_id(value: str, research_map: Any) -> tuple[str | None, str | None]:
        """Resolve an entity node id (or exact name/identifier) to its node."""

        raw = value.strip()
        if not raw:
            return None, None
        entities = [node for node in research_map.nodes if isinstance(node, EntityNode)]
        for node in entities:
            if node.id == raw:
                return node.id, node.name
        lowered = raw.lower()
        for node in entities:
            if node.name.strip().lower() == lowered:
                return node.id, node.name
            if any(str(item).strip().lower() == lowered for item in node.identifiers):
                return node.id, node.name
        return None, None

    def _handle_add_relationship(
        self,
        run: RunRecord,
        action: dict[str, Any],
        observations: list[Any],
        *,
        research_map: ResearchMap | None = None,
    ) -> None:
        raw_source = str(action.get("source_id") or "").strip()
        raw_target = str(action.get("target_id") or "").strip()
        raw_kind = str(action.get("kind") or action.get("relationship") or "").strip().lower()
        rationale = str(action.get("note") or action.get("rationale") or "").strip()
        working_map = (
            research_map
            if research_map is not None
            else self.store.get_map(self.case.id, branch_id=run.branch_id)
        )
        source_id, source_name = self._resolve_entity_node_id(raw_source, working_map)
        target_id, target_name = self._resolve_entity_node_id(raw_target, working_map)
        if source_id is None or target_id is None:
            observations.append(
                {
                    "tool_id": "internal.add_relationship",
                    "tool_name": "add_relationship",
                    "evidence_id": None,
                    "result_text": (
                        "add_relationship requires two existing entity node ids "
                        "(source_id and target_id). Create entities with add_entity first."
                    ),
                    "status": "error",
                }
            )
            return
        if source_id == target_id:
            observations.append(
                {
                    "tool_id": "internal.add_relationship",
                    "tool_name": "add_relationship",
                    "evidence_id": None,
                    "result_text": "Cannot connect an entity to itself.",
                    "status": "error",
                }
            )
            return
        try:
            kind = EdgeKind(raw_kind)
        except ValueError:
            observations.append(
                {
                    "tool_id": "internal.add_relationship",
                    "tool_name": "add_relationship",
                    "evidence_id": None,
                    "result_text": (
                        f"Unknown relationship kind: {raw_kind or '(empty)'}. "
                        "Use one of: "
                        + ", ".join(sorted(item.value for item in RELATIONSHIP_EDGE_KINDS))
                    ),
                    "status": "error",
                }
            )
            return
        if kind not in RELATIONSHIP_EDGE_KINDS:
            observations.append(
                {
                    "tool_id": "internal.add_relationship",
                    "tool_name": "add_relationship",
                    "evidence_id": None,
                    "result_text": (
                        f"Edge kind {kind.value!r} is not a relationship kind. Use one of: "
                        + ", ".join(sorted(item.value for item in RELATIONSHIP_EDGE_KINDS))
                    ),
                    "status": "error",
                }
            )
            return
        raw_evidence_ids = action.get("evidence_ids")
        evidence_ids: list[str] = []
        if isinstance(raw_evidence_ids, list):
            for item in raw_evidence_ids:
                value = str(item).strip()
                if not value or value in evidence_ids:
                    continue
                target = next(
                    (node for node in working_map.nodes if node.id == value),
                    None,
                )
                if not isinstance(target, EvidenceNode):
                    observations.append(
                        {
                            "tool_id": "internal.add_relationship",
                            "tool_name": "add_relationship",
                            "evidence_id": None,
                            "result_text": (
                                f"Unknown evidence node id {value!r} on relationship. "
                                "Use evidence node ids present in state.map.nodes."
                            ),
                            "status": "error",
                        }
                    )
                    return
                evidence_ids.append(value)
        confidence: float | None = None
        raw_confidence = action.get("confidence")
        if raw_confidence is not None and str(raw_confidence).strip() != "":
            try:
                confidence = float(cast(Any, raw_confidence))
            except (TypeError, ValueError):
                observations.append(
                    {
                        "tool_id": "internal.add_relationship",
                        "tool_name": "add_relationship",
                        "evidence_id": None,
                        "result_text": "confidence must be a number between 0 and 1.",
                        "status": "error",
                    }
                )
                return
        try:
            edge = ResearchEdge(
                id=new_id("edge"),
                case_id=self.case.id,
                created_by=Actor.AGENT,
                kind=kind,
                source_id=source_id,
                target_id=target_id,
                note=rationale or None,
                same_as_status=SameAsStatus.CANDIDATE if kind is EdgeKind.SAME_AS else None,
                confidence=confidence,
                evidence_ids=evidence_ids,
            )
        except Exception as exc:
            observations.append(
                {
                    "tool_id": "internal.add_relationship",
                    "tool_name": "add_relationship",
                    "evidence_id": None,
                    "result_text": f"Rejected relationship: {exc}",
                    "status": "error",
                }
            )
            return
        self.store.append_event(
            EventType.EDGE_ADDED,
            Actor.AGENT,
            {"edge": edge.model_dump(mode="json")},
            run_id=run.id,
        )
        evidence_suffix = (
            f" with evidence {', '.join(evidence_ids)}" if evidence_ids else " (no evidence linked)"
        )
        observations.append(
            {
                "tool_id": "internal.add_relationship",
                "tool_name": "add_relationship",
                "evidence_id": None,
                "result_text": (
                    f"Relationship {edge.id} recorded: {source_name or source_id} → "
                    f"{target_name or target_id} ({kind.value}){evidence_suffix}."
                ),
                "status": "ok",
            }
        )

    def _handle_propose_same_as(
        self,
        run: RunRecord,
        action: dict[str, Any],
        observations: list[Any],
        *,
        research_map: ResearchMap | None = None,
    ) -> None:
        source_id = str(action.get("source_id") or "").strip()
        target_id = str(action.get("target_id") or "").strip()
        rationale = str(action.get("rationale") or "").strip()
        working_map = (
            research_map
            if research_map is not None
            else self.store.get_map(self.case.id, branch_id=run.branch_id)
        )
        nodes_by_id = {node.id: node for node in working_map.nodes}
        source = nodes_by_id.get(source_id)
        target = nodes_by_id.get(target_id)
        if not isinstance(source, EntityNode) or not isinstance(target, EntityNode):
            observations.append(
                {
                    "tool_id": "internal.propose_same_as",
                    "tool_name": "propose_same_as",
                    "evidence_id": None,
                    "result_text": "same_as requires two existing entity node ids.",
                    "status": "error",
                }
            )
            return
        if source_id == target_id:
            observations.append(
                {
                    "tool_id": "internal.propose_same_as",
                    "tool_name": "propose_same_as",
                    "evidence_id": None,
                    "result_text": "Cannot link an entity to itself.",
                    "status": "error",
                }
            )
            return
        edge = ResearchEdge(
            id=new_id("edge"),
            case_id=self.case.id,
            created_by=Actor.AGENT,
            kind=EdgeKind.SAME_AS,
            source_id=source_id,
            target_id=target_id,
            note=rationale or None,
            same_as_status=SameAsStatus.CANDIDATE,
        )
        self.store.append_event(
            EventType.EDGE_ADDED,
            Actor.AGENT,
            {"edge": edge.model_dump(mode="json")},
            run_id=run.id,
        )
        observations.append(
            {
                "tool_id": "internal.propose_same_as",
                "tool_name": "propose_same_as",
                "evidence_id": None,
                "result_text": (
                    f"Candidate same_as edge {edge.id} recorded; requires analyst review."
                ),
                "status": "ok",
            }
        )

    # ---------------------------------------------------------------- helpers

    def _planner_messages(
        self, state: dict[str, Any], playbook: PlaybookDefinition
    ) -> list[dict[str, str]]:
        messages = build_planner_messages(state, playbook)
        from ..providers.demo import DemoProvider

        if isinstance(self.provider, DemoProvider):
            # Deterministic offline providers parse the internal state protocol directly;
            # they never interpret natural-language content as model instructions.
            return [
                messages[0],
                {
                    "role": "user",
                    "content": json.dumps(state, sort_keys=True, ensure_ascii=False),
                },
            ]
        return messages

    def _build_state(
        self,
        *,
        research_map: Any,
        manifests: list[ToolManifest],
        observations: list[Any],
        usage: dict[str, Any],
        playbook: PlaybookDefinition,
        steering: list[Any] | None = None,
        compaction_summary: str | None = None,
        user_message: str | None = None,
        budget: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        trimmed_observations: list[dict[str, Any]] = []
        for obs in observations[-PROMPT_OBSERVATION_WINDOW:]:
            if not isinstance(obs, dict):
                continue
            trimmed = {
                "tool_id": obs.get("tool_id"),
                "tool_name": obs.get("tool_name"),
                "evidence_id": obs.get("evidence_id"),
                "result_text": str(obs.get("result_text") or "")[:PROMPT_OBSERVATION_CHARS],
                "status": obs.get("status"),
            }
            if obs.get("error"):
                trimmed["error"] = obs.get("error")
            if obs.get("note"):
                trimmed["note"] = obs.get("note")
            trimmed_observations.append(trimmed)
        return {
            "case": {
                "id": self.case.id,
                "title": self.case.title,
                "question": self.case.question,
                "selector": self.case.selector,
                "scope": self.case.scope,
                "authorization": self.case.authorization,
            },
            "user_message": user_message,
            "active_request": user_message or self.case.question,
            "playbook": {"name": playbook.name, "version": playbook.version},
            "map": {
                "nodes": [node.model_dump(mode="json") for node in research_map.nodes],
                "edges": [edge.model_dump(mode="json") for edge in research_map.edges],
            },
            "tools": [
                {
                    "id": manifest.id,
                    "name": manifest.name,
                    "description": manifest.description,
                    "tool_class": manifest.tool_class.value,
                    "noise_level": manifest.noise_level.value,
                }
                for manifest in manifests
            ],
            "observations": trimmed_observations,
            "existing_evidence": self._existing_evidence_state(),
            "compaction_summary": compaction_summary,
            "steering": [
                item if isinstance(item, dict) else {"note": str(item)}
                for item in (steering or [])[-10:]
            ],
            "budget": budget or {},
            "usage": usage,
        }

    def _existing_evidence_state(self) -> list[dict[str, Any]]:
        try:
            records = self.store.list_recent_evidence(EXISTING_EVIDENCE_LIMIT)
        except Exception:  # pragma: no cover - defensive store boundary
            return []
        usable = [record for record in records if not self._evidence_expired(record)]
        recent = usable[-EXISTING_EVIDENCE_LIMIT:]
        items: list[dict[str, Any]] = []
        for record in recent:
            parser_version = record.parser_version
            tool_name = parser_version.split("@", 1)[0].split(".")[-1]
            items.append(
                {
                    "evidence_id": record.id,
                    "source_url": record.source_url,
                    "tool_name": tool_name,
                    "parser_version": parser_version,
                    "retrieved_at": record.retrieved_at.isoformat(),
                    "content_type": record.content_type,
                    "size_bytes": record.size_bytes,
                    "tool_inputs": _bounded_json_value(
                        record.tool_inputs,
                        depth=3,
                        max_items=12,
                        max_string=240,
                    ),
                }
            )
        return items

    def _budget_state(
        self,
        run: RunRecord,
        steps: int,
        usage: dict[str, Any],
    ) -> dict[str, Any]:
        tool_calls = self._int(usage.get("tool_calls"))
        return {
            "max_steps": run.max_steps,
            "steps_used": steps,
            "steps_remaining": max(0, run.max_steps - steps),
            "max_tool_calls": run.budget.max_tool_calls,
            "tool_calls_used": tool_calls,
            "tool_calls_remaining": max(0, run.budget.max_tool_calls - tool_calls),
            "max_seconds": run.budget.max_seconds,
            "max_tokens": run.budget.max_tokens,
            "max_cost_usd": run.budget.max_cost_usd,
        }

    def _summary_from_map(
        self,
        run: RunRecord,
        *,
        research_map: ResearchMap | None = None,
    ) -> str:
        working_map = (
            research_map
            if research_map is not None
            else self.store.get_map(self.case.id, branch_id=run.branch_id)
        )
        findings = [node for node in working_map.nodes if isinstance(node, FindingNode)]
        gaps = [node for node in working_map.nodes if isinstance(node, GapNode)]
        if findings:
            return findings[-1].claim
        if gaps:
            latest = gaps[-1]
            return (
                latest.reason or latest.question or "Could not verify this with available evidence."
            )
        return "Not enough evidence to answer confidently."

    def _wrap_up(
        self,
        run: RunRecord,
        checkpoint: dict[str, Any],
        *,
        playbook: PlaybookDefinition,
        observations: list[Any],
        usage: dict[str, Any],
        steps: int,
    ) -> RunRecord:
        """Make one final answer-only turn instead of stopping abruptly at max_steps."""
        if checkpoint.get("wrap_up_attempted"):
            return self._finish(
                run,
                checkpoint,
                summary=self._summary_from_map(run),
                stop_reason="max_steps",
            )
        checkpoint["wrap_up_attempted"] = True
        self._save_checkpoint(run, checkpoint)
        research_map = self.store.get_map(self.case.id, branch_id=run.branch_id)
        manifests = self.gateway.list_manifests()
        state = self._build_state(
            research_map=research_map,
            manifests=manifests,
            observations=observations,
            usage=usage,
            playbook=playbook,
            steering=self._list(checkpoint.get("steering")),
            compaction_summary=(
                str(checkpoint.get("compacted_summary"))
                if checkpoint.get("compacted_summary") is not None
                else None
            ),
            user_message=(
                str(checkpoint.get("user_message"))
                if checkpoint.get("user_message") is not None
                else None
            ),
            budget=self._budget_state(run, steps, usage),
        )
        state["wrap_up"] = True
        messages = self._planner_messages(state, playbook)
        messages.append(
            {
                "role": "user",
                "content": (
                    "Action budget is exhausted. Do NOT call any more tools. "
                    'Respond now with {"action":"finish","summary":"<concise direct answer '
                    'to the user based only on existing observations>"}.'
                ),
            }
        )
        summary = self._summary_from_map(run, research_map=research_map)
        try:
            self._raise_if_stopped(run)
            schema = (
                PLANNER_ACTION_SCHEMA
                if (
                    self.provider.capabilities.structured_outputs
                    or self.provider.capabilities.native_tool_calling
                )
                else None
            )
            if schema is not None:
                response = self.provider.complete(
                    messages,
                    metadata={"run_id": run.id, "case_id": self.case.id},
                    response_schema=schema,
                )
            else:
                response = self.provider.complete(
                    messages, metadata={"run_id": run.id, "case_id": self.case.id}
                )
            self._raise_if_stopped(run)
            action = parse_action(response.content)
            validate_action(action)
            self.store.append_event(
                EventType.MODEL_TURN,
                Actor.AGENT,
                {
                    "step": steps + 1,
                    "provider": response.provider,
                    "model": response.model,
                    "action": action.get("action"),
                    "wrap_up": True,
                    "response_schema": schema is not None,
                    "latency_ms": round(response.latency_ms, 2),
                    "usage": response.usage.model_dump(mode="json"),
                    "response_text": self._redact_model_response_text(response.content),
                },
                run_id=run.id,
            )
            if action.get("action") == "finish" and str(action.get("summary") or "").strip():
                summary = str(action.get("summary")).strip()
        except _RunStopped:
            raise
        except (ProviderError, ValueError, json.JSONDecodeError):
            summary = self._summary_from_map(run, research_map=research_map)
        self._raise_if_stopped(run)
        return self._finish(run, checkpoint, summary=summary, stop_reason="max_steps")

    def _trim_checkpoint_observations(self, checkpoint: dict[str, Any]) -> None:
        raw_observations = checkpoint.get("observations")
        if not isinstance(raw_observations, list):
            raw_count = checkpoint.get("observation_count")
            if not isinstance(raw_count, int) or isinstance(raw_count, bool):
                checkpoint["observation_count"] = 0
            return
        observations = raw_observations
        previous_total = checkpoint.get("observation_count")
        if isinstance(previous_total, bool) or not isinstance(previous_total, int):
            total_before = len(observations)
            retained_before = len(observations)
        else:
            total_before = max(0, previous_total)
            retained_before = min(total_before, CHECKPOINT_OBSERVATION_WINDOW)
        added = max(0, len(observations) - retained_before)
        total_after = total_before + added
        overflow = len(observations) - CHECKPOINT_OBSERVATION_WINDOW
        if overflow > 0:
            omitted = list(observations[:overflow])
            del observations[:overflow]
            tool_counts = self._count_map(checkpoint.get("compacted_tool_counts"))
            status_counts = self._count_map(checkpoint.get("compacted_status_counts"))
            for item in omitted:
                if not isinstance(item, dict):
                    continue
                tool_name = str(item.get("tool_name") or "unknown")
                status = str(item.get("status") or "unknown")
                tool_counts[tool_name] = tool_counts.get(tool_name, 0) + 1
                status_counts[status] = status_counts.get(status, 0) + 1
            checkpoint["compacted_tool_counts"] = cast(JsonValue, tool_counts)
            checkpoint["compacted_status_counts"] = cast(JsonValue, status_counts)
        checkpoint["observation_count"] = total_after
        omitted_total = max(0, total_after - CHECKPOINT_OBSERVATION_WINDOW)
        if omitted_total > 0:
            tool_counts = self._count_map(checkpoint.get("compacted_tool_counts"))
            status_counts = self._count_map(checkpoint.get("compacted_status_counts"))
            checkpoint["compacted_summary"] = (
                f"{omitted_total} older observation(s) compacted from planner prompt; "
                f"tools={tool_counts}; statuses={status_counts}"
            )

    def _count_map(self, value: Any) -> dict[str, int]:
        if not isinstance(value, dict):
            return {}
        counts: dict[str, int] = {}
        for key, raw in value.items():
            counts[str(key)] = self._int(raw)
        return counts

    def _maybe_compact(
        self,
        run: RunRecord,
        checkpoint: dict[str, Any],
        observations: list[Any],
    ) -> None:
        _ = observations
        total = self._int(checkpoint.get("observation_count"))
        if total <= PROMPT_OBSERVATION_WINDOW:
            return
        omitted_count = total - CHECKPOINT_OBSERVATION_WINDOW
        if checkpoint.get("compacted_observation_count") == omitted_count:
            return
        tool_counts = self._count_map(checkpoint.get("compacted_tool_counts"))
        status_counts = self._count_map(checkpoint.get("compacted_status_counts"))
        summary = str(checkpoint.get("compacted_summary") or "")
        if not summary:
            summary = (
                f"{omitted_count} older observation(s) compacted from planner prompt; "
                f"tools={tool_counts}; statuses={status_counts}"
            )
            checkpoint["compacted_summary"] = summary
        checkpoint["compacted_observation_count"] = omitted_count
        self.store.append_event(
            EventType.CONTEXT_COMPACTED,
            Actor.SYSTEM,
            {
                "omitted_observations_from_prompt": omitted_count,
                "retained_observation_count": PROMPT_OBSERVATION_WINDOW,
                "omitted_tool_counts": cast(JsonValue, tool_counts),
                "omitted_status_counts": cast(JsonValue, status_counts),
                "summary": summary,
                "source_run_id": run.id,
            },
            run_id=run.id,
        )
        self._save_checkpoint(run, checkpoint)

    def _finish(
        self,
        run: RunRecord,
        checkpoint: dict[str, Any],
        *,
        summary: str,
        stop_reason: str,
    ) -> RunRecord:
        stopped = self._stopped_now(run)
        if stopped is not None:
            return stopped
        report = self.reporter.build()

        def complete(current: RunRecord) -> bool:
            if current.status in {
                RunStatus.CANCELLED,
                RunStatus.PAUSED,
                RunStatus.FAILED,
                RunStatus.COMPLETED,
            }:
                return False
            current.status = RunStatus.COMPLETED
            current.error = None
            current.ended_at = utc_now()
            current.checkpoint = checkpoint
            return True

        updated, changed = self.store.update_run(run.id, complete)
        if not changed or updated is None:
            current = updated if updated is not None else self.store.get_run(run.id)
            if current is None:
                return run
            stopped = self._stopped_now(run, current=current)
            return stopped if stopped is not None else current
        self.store.append_event(
            EventType.REPORT_GENERATED,
            Actor.AGENT,
            {
                "report_id": report["id"],
                "summary": report["summary"],
                "stop_reason": stop_reason,
            },
            run_id=run.id,
        )
        self.store.append_event(
            EventType.RUN_COMPLETED,
            Actor.SYSTEM,
            {
                "run_id": run.id,
                "status": "completed",
                "stop_reason": stop_reason,
                "summary": summary,
                "report_id": report["id"],
            },
            run_id=run.id,
        )
        return updated

    def _fail(self, run: RunRecord, error: str) -> RunRecord:
        stopped = self._stopped_now(run)
        if stopped is not None:
            return stopped

        def fail(current: RunRecord) -> bool:
            if current.status in {
                RunStatus.CANCELLED,
                RunStatus.PAUSED,
                RunStatus.FAILED,
                RunStatus.COMPLETED,
            }:
                return False
            current.status = RunStatus.FAILED
            current.error = error
            current.ended_at = utc_now()
            return True

        updated, changed = self.store.update_run(run.id, fail)
        if not changed or updated is None:
            current = updated if updated is not None else self.store.get_run(run.id)
            if current is None:
                return run
            stopped = self._stopped_now(run, current=current)
            return stopped if stopped is not None else current
        if not self.store.has_run_event(run.id, EventType.RUN_COMPLETED):
            self.store.append_event(
                EventType.RUN_COMPLETED,
                Actor.SYSTEM,
                {"run_id": run.id, "status": "failed", "error": error},
                run_id=run.id,
            )
        return updated

    def _load_checkpoint(self, run: RunRecord) -> dict[str, Any]:
        current = self.store.get_run(run.id)
        source = current.checkpoint if current is not None else run.checkpoint
        sanitized, changed = self._sanitize_checkpoint(dict(source), run_id=run.id)
        if changed:
            self._save_checkpoint(run, sanitized)
        return sanitized

    def _stopped_now(self, run: RunRecord, current: RunRecord | None = None) -> RunRecord | None:
        """Return a terminal/paused run if externally stopped or service stopping."""

        stopping = self.stopping is not None and self.stopping.is_set()
        try:
            if current is None:
                current = self.store.get_run(run.id)
        except Exception:
            if stopping:
                if run.status not in {
                    RunStatus.COMPLETED,
                    RunStatus.FAILED,
                    RunStatus.CANCELLED,
                }:
                    run.status = RunStatus.CANCELLED
                    run.error = None
                    run.ended_at = utc_now()
                return run
            raise
        if current is None:
            return run if stopping else None
        if current.status is RunStatus.CANCELLED:
            return self._external_stop(run, current=current)
        if stopping and current.status not in {
            RunStatus.COMPLETED,
            RunStatus.FAILED,
            RunStatus.PAUSED,
        }:

            def cancel(current_record: RunRecord) -> bool:
                if current_record.status in {
                    RunStatus.COMPLETED,
                    RunStatus.FAILED,
                    RunStatus.PAUSED,
                    RunStatus.CANCELLED,
                }:
                    return False
                current_record.status = RunStatus.CANCELLED
                current_record.error = None
                current_record.ended_at = utc_now()
                return True

            try:
                updated, changed = self.store.update_run(run.id, cancel)
            except Exception:
                updated, changed = current, False
            if updated is None:
                updated = current
            if changed:
                try:
                    if not self.store.has_run_event(run.id, EventType.RUN_CANCELLED):
                        self.store.append_event(
                            EventType.RUN_CANCELLED,
                            Actor.SYSTEM,
                            {"run_id": run.id},
                            run_id=run.id,
                        )
                except Exception:
                    pass
            return self._external_stop(run, current=updated)
        if current.status is RunStatus.PAUSED:
            return self._external_stop(run, current=current)
        return None

    def _raise_if_stopped(self, run: RunRecord) -> None:
        stopped = self._stopped_now(run)
        if stopped is not None:
            raise _RunStopped(stopped)

    def _external_stop(self, run: RunRecord, current: RunRecord | None = None) -> RunRecord | None:
        """Return and finalize a run paused/cancelled externally between steps."""

        if current is None:
            current = self.store.get_run(run.id)
        if current is None or current.status not in {RunStatus.CANCELLED, RunStatus.PAUSED}:
            return None
        if current.status is RunStatus.CANCELLED:
            already_completed = self.store.has_run_event(run.id, EventType.RUN_COMPLETED)
            if not already_completed:
                self.store.append_event(
                    EventType.RUN_COMPLETED,
                    Actor.SYSTEM,
                    {"run_id": run.id, "status": "cancelled", "stop_reason": "cancelled"},
                    run_id=run.id,
                )
        return current

    def _save_checkpoint(
        self,
        run: RunRecord,
        checkpoint: dict[str, Any],
        *,
        new_status: RunStatus | None = None,
    ) -> None:
        self._trim_checkpoint_observations(checkpoint)
        self._raise_if_stopped(run)
        requested_status = new_status

        def update(current: RunRecord) -> bool:
            if current.status is not run.status:
                # External cancel/pause wins over a stale in-flight checkpoint.
                current.checkpoint = checkpoint
                return True
            if requested_status is not None:
                if current.status in {
                    RunStatus.CANCELLED,
                    RunStatus.PAUSED,
                    RunStatus.COMPLETED,
                    RunStatus.FAILED,
                }:
                    current.checkpoint = checkpoint
                    return True
                if (
                    requested_status is RunStatus.AWAITING_APPROVAL
                    and current.status is not RunStatus.RUNNING
                ):
                    current.checkpoint = checkpoint
                    return True
                if (
                    requested_status is RunStatus.RUNNING
                    and current.status is RunStatus.AWAITING_APPROVAL
                ):
                    # Only an explicit resume may move awaiting_approval -> running.
                    current.checkpoint = checkpoint
                    return True
                current.status = requested_status
            current.checkpoint = checkpoint
            return True

        updated, _ = self.store.update_run(run.id, update)
        if updated is not None:
            run.checkpoint = checkpoint
            if updated.status is not run.status or requested_status is None:
                pass
            run.status = updated.status
            run.ended_at = updated.ended_at
            run.error = updated.error
        self._raise_if_stopped(run)

    @staticmethod
    def _int(value: Any) -> int:
        if isinstance(value, bool):
            return 0
        if isinstance(value, int):
            return value
        if isinstance(value, float):
            return int(value)
        return 0

    @staticmethod
    def _list(value: Any) -> list[Any]:
        return list(value) if isinstance(value, list) else []

    def _usage(self, checkpoint: dict[str, Any]) -> dict[str, Any]:
        raw = checkpoint.get("usage")
        usage = dict(raw) if isinstance(raw, dict) else {}
        return {
            "input_tokens": self._int(usage.get("input_tokens")),
            "output_tokens": self._int(usage.get("output_tokens")),
            "cost_usd": float(usage.get("cost_usd", 0.0) or 0.0),
            "tool_calls": self._int(usage.get("tool_calls")),
            "elapsed_seconds": float(usage.get("elapsed_seconds", 0.0) or 0.0),
        }

    @staticmethod
    def _env_int(name: str, default: int, *, minimum: int = 0) -> int:
        raw = os.environ.get(name, "").strip()
        if not raw:
            return default
        try:
            return max(minimum, int(raw))
        except ValueError:
            return default

    @staticmethod
    def _rate_limit_exceeded(manifest: ToolManifest, checkpoint: dict[str, Any]) -> bool:
        rate_limit = manifest.rate_limit
        if rate_limit is None:
            return False
        raw_times = checkpoint.get("tool_call_times")
        if not isinstance(raw_times, list):
            return False
        now = time.time()
        recent = 0
        for item in raw_times:
            if not isinstance(item, dict):
                continue
            if item.get("tool_id") != manifest.id:
                continue
            at = item.get("at")
            if isinstance(at, (int, float)) and now - float(at) < rate_limit.per_seconds:
                recent += 1
        return recent >= rate_limit.max_calls

    @staticmethod
    def _record_tool_call_time(manifest: ToolManifest, checkpoint: dict[str, Any]) -> None:
        now = time.time()
        raw_times = checkpoint.get("tool_call_times")
        times = list(raw_times) if isinstance(raw_times, list) else []
        times.append({"tool_id": manifest.id, "at": now})
        window = manifest.rate_limit.per_seconds if manifest.rate_limit else 3600
        times = [
            item
            for item in times
            if isinstance(item, dict)
            and isinstance(item.get("at"), (int, float))
            and now - float(item["at"]) < max(window, 3600)
        ]
        checkpoint["tool_call_times"] = times[-200:]

    @staticmethod
    def _budget_exceeded(usage: dict[str, Any], budget: RunBudget) -> bool:
        tokens = int(usage.get("input_tokens", 0)) + int(usage.get("output_tokens", 0))
        return (
            int(usage.get("tool_calls", 0)) >= budget.max_tool_calls
            or tokens >= budget.max_tokens
            or float(usage.get("cost_usd", 0.0)) >= budget.max_cost_usd
            or float(usage.get("elapsed_seconds", 0.0)) >= budget.max_seconds
        )
