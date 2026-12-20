"""Planner -> Executor -> Verifier -> Reporter run loop."""

from __future__ import annotations

import json
import os
import time
from datetime import timedelta
from typing import Any, cast

from pydantic import JsonValue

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
from .redaction import Redactor
from .report import ReportBuilder
from .tool_results import classify_tool_result

MAX_TOOL_CALLS = 12
MAX_TOKENS = 120_000
MAX_COST_USD = 5.0
MAX_SECONDS = 300.0
PROMPT_OBSERVATION_CHARS = 8000
PROMPT_OBSERVATION_WINDOW = 12
MAX_NODE_TEXT = 512


def _clip_text(value: str, limit: int = MAX_NODE_TEXT) -> str:
    """Bound model-supplied text to the domain node field length."""

    text = value.strip()
    if len(text) <= limit:
        return text
    if limit <= 1:
        return text[:limit]
    return text[: limit - 1].rstrip() + "…"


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
    ) -> None:
        self.store = store
        self.provider = provider
        self.gateway = gateway
        self.policy = policy or PolicyEngine()
        self.redactor = redactor or Redactor()
        self.retention_policy = retention_policy
        self.retention_ttl_days = retention_ttl_days
        self.max_repair_attempts = self._env_int("SCOUT_PLANNER_MAX_REPAIR", 2, minimum=0)
        self.verify_claims = os.environ.get(
            "SCOUT_CLAIM_VERIFICATION", "1"
        ).strip().lower() not in {"0", "false", "off", "no"}
        self.reporter = ReportBuilder(store)
        self.case = store.get_case()

    def execute(self, run_id: str) -> RunRecord:
        run = self.store.get_run(run_id)
        if run is None:
            raise KeyError(f"run not found: {run_id}")
        if run.status in {RunStatus.COMPLETED, RunStatus.FAILED, RunStatus.CANCELLED}:
            if run.status is RunStatus.CANCELLED:
                self._external_stop(run)
            return run
        self.reporter = ReportBuilder(self.store, branch_id=run.branch_id)
        try:
            playbook = load_playbook(run.playbook)
        except (KeyError, ValueError) as exc:
            return self._fail(run, f"playbook error: {exc}")

        run.status = RunStatus.RUNNING
        run.error = None
        run.ended_at = None
        if run.started_at is None:
            run.started_at = utc_now()
        self.store.save_run(run)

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
            resumed = self._resume_pending_action(run, checkpoint, playbook)
            if resumed is not None:
                return resumed
            checkpoint = self._load_checkpoint(run)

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
                stopped = self._external_stop(run)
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
                                "response_text": self.redactor.redact(response.content)[0][:4000],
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
                        "response_text": self.redactor.redact(response.content)[0][:4000],
                        "raw": response.raw_redacted,
                    },
                    run_id=run.id,
                )
                checkpoint["steps"] = steps
                checkpoint["usage"] = usage
                self._save_checkpoint(run, checkpoint)
                stopped = self._external_stop(run)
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
                    checkpoint = self._load_checkpoint(run)
                    observations = self._list(checkpoint.get("observations"))
                    usage = self._usage(checkpoint)
                    self._maybe_compact(run, checkpoint, observations)
                    continue

                if action_name == "propose_finding":
                    self._handle_propose_finding(run, action, observations)
                elif action_name == "add_hypothesis":
                    self._handle_add_hypothesis(run, action, observations)
                elif action_name == "record_gap":
                    self._handle_record_gap(run, action, observations)
                elif action_name == "record_contradiction":
                    self._handle_record_contradiction(run, action, observations)
                elif action_name == "add_entity":
                    self._handle_add_entity(run, action, observations)
                elif action_name == "add_relationship":
                    self._handle_add_relationship(run, action, observations)
                elif action_name == "propose_same_as":
                    self._handle_propose_same_as(run, action, observations)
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
        rationale = str(action.get("rationale") or "")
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

        signature = f"{manifest.id}:{json.dumps(arguments, sort_keys=True, default=str)}"
        tool_call_id = new_id("call")
        risk_reasons = assess_tool_call_risk(manifest, arguments)
        requested_payload: dict[str, JsonValue] = {
            "tool_call_id": tool_call_id,
            "tool_id": manifest.id,
            "tool_name": manifest.name,
            "arguments": cast(JsonValue, arguments),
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
            approval = ApprovalRecord(
                id=new_id("appr"),
                case_id=self.case.id,
                run_id=run.id,
                tool_id=manifest.id,
                tool_name=manifest.name,
                arguments=arguments,
                rationale=approval_rationale,
            )
            self.store.save_approval(approval)
            self.store.append_event(
                EventType.APPROVAL_REQUESTED,
                Actor.SYSTEM,
                {
                    "approval_id": approval.id,
                    "run_id": run.id,
                    "tool_id": manifest.id,
                    "tool_name": manifest.name,
                    "arguments": arguments,
                    "rationale": approval.rationale,
                    "reason": decision.reason,
                },
                run_id=run.id,
            )
            checkpoint["pending_action"] = {
                "tool_call_id": tool_call_id,
                "approval_id": approval.id,
                "tool_id": manifest.id,
                "tool_name": manifest.name,
                "arguments": arguments,
                "rationale": approval_rationale,
            }
            self._save_checkpoint(run, checkpoint)
            run.status = RunStatus.AWAITING_APPROVAL
            run.checkpoint = checkpoint
            self.store.save_run(run)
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
            run.status = RunStatus.AWAITING_APPROVAL
            self.store.save_run(run)
            return run

        observations = self._list(checkpoint.get("observations"))
        usage = self._usage(checkpoint)
        tool_call_id = str(pending.get("tool_call_id") or new_id("call"))
        tool_id = str(pending.get("tool_id") or "")
        arguments = pending.get("arguments")
        if not isinstance(arguments, dict):
            arguments = {}

        if approval.status is ApprovalStatus.APPROVED:
            try:
                manifest = self.gateway.get_manifest(tool_id)
            except ToolNotFoundError:
                return self._fail(run, f"tool not found after approval: {tool_id}")
            observation = self._execute_tool(run, manifest, arguments, tool_call_id)
            usage["tool_calls"] = self._int(usage.get("tool_calls")) + 1
            self._record_tool_call_time(manifest, checkpoint)
            observations.append(observation)
        else:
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
        self._save_checkpoint(run, checkpoint)
        run = self.store.get_run(run.id) or run
        run.status = RunStatus.RUNNING
        self.store.save_run(run)
        _ = playbook
        return None

    def _execute_tool(
        self,
        run: RunRecord,
        manifest: ToolManifest,
        arguments: dict[str, Any],
        tool_call_id: str,
    ) -> dict[str, Any]:
        try:
            result = self.gateway.call_tool(manifest.id, arguments)
        except ToolGatewayError as exc:
            self.store.append_event(
                EventType.TOOL_CALL_EXECUTED,
                Actor.AGENT,
                {
                    "tool_call_id": tool_call_id,
                    "tool_id": manifest.id,
                    "tool_name": manifest.name,
                    "status": "error",
                    "error": str(exc)[:1000],
                },
                run_id=run.id,
            )
            return {
                "tool_id": manifest.id,
                "tool_name": manifest.name,
                "evidence_id": None,
                "result_text": f"Tool execution error: {exc}",
                "status": "error",
            }

        classification = classify_tool_result(result.raw_text, result.parsed_json)
        redacted_text, redactions = self.redactor.redact(result.raw_text)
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
            source_url=f"mcp://{result.server_id}/{result.tool_name}",
            retrieved_at=retrieved_at,
            content_type=result.content_type,
            sha256=sha256,
            size_bytes=size_bytes,
            blob_ref=blob_ref,
            tool_call_id=tool_call_id,
            tool_inputs=arguments,
            parser_version=(
                manifest.parser_version or f"{result.server_id}.{result.tool_name}@0.1.0"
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
            summary=(
                f"{result.tool_name} output via {result.server_id} "
                f"({result.content_type}, {size_bytes} bytes)"
            ),
        )
        executed_payload: dict[str, Any] = {
            "tool_call_id": tool_call_id,
            "tool_id": manifest.id,
            "tool_name": manifest.name,
            "status": classification.status,
            "duration_ms": round(result.duration_ms, 2),
            "evidence_id": evidence_id,
            "content_type": result.content_type,
            "size_bytes": size_bytes,
            "cached": result.cached,
        }
        if classification.error is not None:
            executed_payload["error"] = classification.error
        if classification.note is not None:
            executed_payload["note"] = classification.note
        self.store.append_event(
            EventType.TOOL_CALL_EXECUTED,
            Actor.AGENT,
            executed_payload,
            run_id=run.id,
        )
        self.store.append_event(
            EventType.EVIDENCE_STORED,
            Actor.SYSTEM,
            {"record": record.model_dump(mode="json"), "node_id": evidence_node.id},
            run_id=run.id,
        )
        self.store.append_event(
            EventType.NODE_ADDED,
            Actor.AGENT,
            {"node": evidence_node.model_dump(mode="json")},
            run_id=run.id,
        )
        observation: dict[str, Any] = {
            "tool_id": manifest.id,
            "tool_name": manifest.name,
            "evidence_id": evidence_id,
            "result_text": redacted_text[:PROMPT_OBSERVATION_CHARS],
            "status": classification.status,
        }
        if classification.error is not None:
            observation["error"] = classification.error
        if classification.note is not None:
            observation["note"] = classification.note
        return observation

    def _handle_propose_finding(
        self,
        run: RunRecord,
        action: dict[str, Any],
        observations: list[Any],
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
        verification_error = self._verify_finding_evidence(evidence_ids, run)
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
            if record is None or not self.store.blobs.exists(record.blob_ref):
                continue
            try:
                raw = self.store.blobs.get(record.blob_ref)
            except (OSError, ValueError):
                continue
            texts.append(raw.decode("utf-8", errors="replace"))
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

    def _verify_finding_evidence(self, evidence_ids: list[str], run: RunRecord) -> str | None:
        if not evidence_ids:
            return "no evidence ids supplied"
        research_map = self.store.get_map(self.case.id, branch_id=run.branch_id)
        nodes_by_id = {node.id: node for node in research_map.nodes}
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
        self, run: RunRecord, action: dict[str, Any], observations: list[Any]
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
        if evidence_ids:
            verification_error = self._verify_finding_evidence(evidence_ids, run)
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
        research_map = self.store.get_map(self.case.id, branch_id=run.branch_id)
        finding_node_ids = {node.id for node in research_map.nodes if isinstance(node, FindingNode)}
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
        self, run: RunRecord, action: dict[str, Any], observations: list[Any]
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

        evidence_ids: list[str] = []
        raw_evidence_ids = action.get("evidence_ids")
        if isinstance(raw_evidence_ids, list):
            research_map = self.store.get_map(self.case.id, branch_id=run.branch_id)
            nodes_by_id = {node.id: node for node in research_map.nodes}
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
        self, run: RunRecord, action: dict[str, Any], observations: list[Any]
    ) -> None:
        raw_source = str(action.get("source_id") or "").strip()
        raw_target = str(action.get("target_id") or "").strip()
        raw_kind = str(action.get("kind") or action.get("relationship") or "").strip().lower()
        rationale = str(action.get("note") or action.get("rationale") or "").strip()
        research_map = self.store.get_map(self.case.id, branch_id=run.branch_id)
        source_id, source_name = self._resolve_entity_node_id(raw_source, research_map)
        target_id, target_name = self._resolve_entity_node_id(raw_target, research_map)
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
                    (node for node in research_map.nodes if node.id == value),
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
        self, run: RunRecord, action: dict[str, Any], observations: list[Any]
    ) -> None:
        source_id = str(action.get("source_id") or "").strip()
        target_id = str(action.get("target_id") or "").strip()
        rationale = str(action.get("rationale") or "").strip()
        research_map = self.store.get_map(self.case.id, branch_id=run.branch_id)
        nodes_by_id = {node.id: node for node in research_map.nodes}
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
            "compaction_summary": compaction_summary,
            "steering": [
                item if isinstance(item, dict) else {"note": str(item)}
                for item in (steering or [])[-10:]
            ],
            "budget": budget or {},
            "usage": usage,
        }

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

    def _summary_from_map(self, run: RunRecord) -> str:
        research_map = self.store.get_map(self.case.id, branch_id=run.branch_id)
        findings = [node for node in research_map.nodes if isinstance(node, FindingNode)]
        gaps = [node for node in research_map.nodes if isinstance(node, GapNode)]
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
        summary = self._summary_from_map(run)
        try:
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
                    "response_text": self.redactor.redact(response.content)[0][:4000],
                },
                run_id=run.id,
            )
            if action.get("action") == "finish" and str(action.get("summary") or "").strip():
                summary = str(action.get("summary")).strip()
        except (ProviderError, ValueError, json.JSONDecodeError):
            summary = self._summary_from_map(run)
        return self._finish(run, checkpoint, summary=summary, stop_reason="max_steps")

    def _maybe_compact(
        self,
        run: RunRecord,
        checkpoint: dict[str, Any],
        observations: list[Any],
    ) -> None:
        if len(observations) <= PROMPT_OBSERVATION_WINDOW:
            return
        omitted_count = len(observations) - PROMPT_OBSERVATION_WINDOW
        if checkpoint.get("compacted_observation_count") == omitted_count:
            return
        omitted = observations[:-PROMPT_OBSERVATION_WINDOW]
        tool_counts: dict[str, int] = {}
        status_counts: dict[str, int] = {}
        for item in omitted:
            if not isinstance(item, dict):
                continue
            tool_name = str(item.get("tool_name") or "unknown")
            status = str(item.get("status") or "unknown")
            tool_counts[tool_name] = tool_counts.get(tool_name, 0) + 1
            status_counts[status] = status_counts.get(status, 0) + 1
        summary = (
            f"{omitted_count} older observation(s) compacted from planner prompt; "
            f"tools={tool_counts}; statuses={status_counts}"
        )
        checkpoint["compacted_observation_count"] = omitted_count
        checkpoint["compacted_summary"] = summary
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
        report = self.reporter.build()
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
        run.status = RunStatus.COMPLETED
        run.error = None
        run.ended_at = utc_now()
        run.checkpoint = checkpoint
        self.store.save_run(run)
        return run

    def _fail(self, run: RunRecord, error: str) -> RunRecord:
        run.status = RunStatus.FAILED
        run.error = error
        run.ended_at = utc_now()
        self.store.save_run(run)
        self.store.append_event(
            EventType.RUN_COMPLETED,
            Actor.SYSTEM,
            {"run_id": run.id, "status": "failed", "error": error},
            run_id=run.id,
        )
        return run

    def _load_checkpoint(self, run: RunRecord) -> dict[str, Any]:
        current = self.store.get_run(run.id)
        source = current.checkpoint if current is not None else run.checkpoint
        return dict(source)

    def _external_stop(self, run: RunRecord) -> RunRecord | None:
        """Return and finalize a run paused/cancelled externally between steps."""

        current = self.store.get_run(run.id)
        if current is None or current.status not in {RunStatus.CANCELLED, RunStatus.PAUSED}:
            return None
        if current.status is RunStatus.CANCELLED:
            already_completed = any(
                event.type is EventType.RUN_COMPLETED
                for event in self.store.list_events(run_id=run.id)
            )
            if not already_completed:
                self.store.append_event(
                    EventType.RUN_COMPLETED,
                    Actor.SYSTEM,
                    {"run_id": run.id, "status": "cancelled", "stop_reason": "cancelled"},
                    run_id=run.id,
                )
        return current

    def _save_checkpoint(self, run: RunRecord, checkpoint: dict[str, Any]) -> None:
        current = self.store.get_run(run.id)
        if current is not None and current.status is not run.status:
            # Do not resurrect a run that the analyst cancelled/paused while a
            # provider or tool call was in flight.
            current.checkpoint = checkpoint
            self.store.save_run(current)
            run.status = current.status
            run.ended_at = current.ended_at
            run.error = current.error
            return
        run.checkpoint = checkpoint
        self.store.save_run(run)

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
