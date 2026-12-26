"""Source-linked report generation and export formats."""

from __future__ import annotations

import html
from typing import Any

from ..domain.base import new_id, utc_now
from ..domain.events import EventEnvelope, EventType
from ..domain.evidence import EvidenceRecord
from ..domain.research_map import (
    ContradictionNode,
    EdgeKind,
    EntityNode,
    FindingNode,
    FindingStatus,
    GapNode,
    GapStatus,
    HypothesisNode,
    HypothesisStatus,
    LeadNode,
    QuestionNode,
    ResearchMap,
    SameAsStatus,
)
from ..store.case_store import CaseStore
from .pdf import render_text_pdf

CONFIDENCE_VS_STATUS_NOTE = (
    "Findings are grouped and counted by review status "
    "(confirmed / needs_review / rejected); analytic confidence "
    "(confirmed / probable / unverified / inferred / speculative) is tracked "
    "separately and does not by itself mean a finding was confirmed in review. "
    "A needs_review finding can carry analytic confidence 'confirmed'."
)
_CONFIDENCE_VALUES = ("confirmed", "probable", "unverified", "inferred", "speculative")


class ReportBuilder:
    def __init__(self, store: CaseStore, *, branch_id: str | None = None) -> None:
        self.store = store
        self.branch_id = branch_id

    def build(self, *, report_id: str | None = None) -> dict[str, Any]:
        case = self.store.get_case()
        research_map = self.store.get_map(case.id, branch_id=self.branch_id)
        evidence = {item.id: item for item in self.store.list_evidence()}
        blob_exists_cache: dict[str, bool] = {}

        def _blob_exists(blob_ref: str) -> bool:
            cached = blob_exists_cache.get(blob_ref)
            if cached is None:
                cached = self.store.blobs.exists(blob_ref)
                blob_exists_cache[blob_ref] = cached
            return cached

        confirmed: list[dict[str, Any]] = []
        needs_review: list[dict[str, Any]] = []
        rejected: list[dict[str, Any]] = []
        confidence_breakdown: dict[str, int] = {
            **{value: 0 for value in _CONFIDENCE_VALUES},
            "unspecified": 0,
        }
        excluded: list[dict[str, str]] = []

        for node in research_map.nodes:
            if not isinstance(node, FindingNode):
                continue
            evidence_items: list[dict[str, Any]] = []
            valid = True
            for evidence_id in node.evidence_ids:
                record = evidence.get(evidence_id)
                if record is None or not _blob_exists(record.blob_ref):
                    valid = False
                    break
                evidence_items.append(self._evidence_summary(record))
            if not valid:
                excluded.append(
                    {
                        "finding_id": node.id,
                        "reason": "missing evidence record or blob",
                    }
                )
                continue
            item = {
                "id": node.id,
                "claim": node.claim,
                "status": node.status.value,
                "confidence": node.confidence.value if node.confidence is not None else None,
                "analyst_note": node.analyst_note,
                "evidence": evidence_items,
            }
            confidence_value = item.get("confidence")
            confidence_key = (
                str(confidence_value) if confidence_value in confidence_breakdown else "unspecified"
            )
            confidence_breakdown[confidence_key] += 1
            if node.status is FindingStatus.CONFIRMED:
                confirmed.append(item)
            elif node.status is FindingStatus.REJECTED:
                rejected.append(item)
            else:
                needs_review.append(item)

        questions = [
            {"id": n.id, "question": n.question, "status": n.status.value}
            for n in research_map.nodes
            if isinstance(n, QuestionNode)
        ]
        hypotheses = [
            {"id": n.id, "statement": n.statement, "status": n.status.value}
            for n in research_map.nodes
            if isinstance(n, HypothesisNode)
        ]
        leads = [
            {"id": n.id, "description": n.description, "status": n.status.value}
            for n in research_map.nodes
            if isinstance(n, LeadNode)
        ]
        entities = [
            {
                "id": n.id,
                "name": n.name,
                "entity_type": n.entity_type.value,
                "identifiers": n.identifiers,
                "username": n.username,
                "email": n.email,
                "phone": n.phone,
                "organization": n.organization,
                "location": n.location,
                "profile_url": n.profile_url,
                "photo_url": n.photo_url,
                "platforms": list(n.platforms),
                "platform_evidence": {
                    platform: list(evidence_ids)
                    for platform, evidence_ids in n.platform_evidence.items()
                },
                "status": n.status.value if n.status is not None else None,
                "confidence": n.confidence,
                "evidence_ids": list(n.evidence_ids),
                "notes": n.notes,
            }
            for n in research_map.nodes
            if isinstance(n, EntityNode)
        ]
        contradictions = [
            {"id": n.id, "description": n.description}
            for n in research_map.nodes
            if isinstance(n, ContradictionNode)
        ]
        gaps = [
            {"id": n.id, "question": n.question, "reason": n.reason, "status": n.status.value}
            for n in research_map.nodes
            if isinstance(n, GapNode)
        ]
        identity_candidates = [
            {
                "id": edge.id,
                "source_id": edge.source_id,
                "target_id": edge.target_id,
                "status": edge.same_as_status.value if edge.same_as_status else None,
                "note": edge.note,
            }
            for edge in research_map.edges
            if edge.kind is EdgeKind.SAME_AS
        ]
        entity_ids = {item["id"] for item in entities}
        relationships = [
            {
                "id": edge.id,
                "source_id": edge.source_id,
                "target_id": edge.target_id,
                "kind": edge.kind.value,
                "status": edge.same_as_status.value if edge.same_as_status else None,
                "confidence": edge.confidence,
                "note": edge.note,
                "evidence_ids": list(edge.evidence_ids),
            }
            for edge in research_map.edges
            if edge.kind is EdgeKind.SAME_AS
            or (edge.source_id in entity_ids and edge.target_id in entity_ids)
        ]

        retained_records = [
            record
            for record in sorted(evidence.values(), key=lambda item: item.retrieved_at)
            if _blob_exists(record.blob_ref)
        ]
        source_appendix: list[dict[str, Any]] = []
        appendix_by_sha: dict[str, dict[str, Any]] = {}
        for record in retained_records:
            summary = self._evidence_summary(record)
            duplicate = appendix_by_sha.get(record.sha256)
            if duplicate is not None:
                duplicate["evidence_ids"].append(record.id)
                duplicate["duplicate_evidence_ids"].append(record.id)
                duplicate["duplicate_count"] = len(duplicate["duplicate_evidence_ids"])
                continue
            summary["evidence_ids"] = [record.id]
            summary["duplicate_evidence_ids"] = []
            summary["duplicate_count"] = 0
            source_appendix.append(summary)
            appendix_by_sha[record.sha256] = summary
        runs = [run.model_dump(mode="json") for run in self.store.list_runs()]
        event_log: list[dict[str, Any]] = []
        tools_used: set[str] = set()
        executed = 0
        succeeded = 0
        failed = 0
        denied = 0
        failed_tool_calls: list[dict[str, str]] = []
        partial_tool_calls: list[dict[str, str]] = []
        event_chain_valid = True
        expected_prev: str | None = None
        expected_seq = 1
        for event in self.store.iter_events():
            event_log.append(
                {
                    "seq": event.seq,
                    "type": event.type.value,
                    "actor": event.actor.value,
                    "timestamp": event.timestamp.isoformat(),
                    "run_id": event.run_id,
                }
            )
            if event_chain_valid:
                if (
                    event.seq != expected_seq
                    or event.prev_hash != expected_prev
                    or event.event_hash != CaseStore._event_hash(event)
                ):
                    event_chain_valid = False
                else:
                    expected_prev = event.event_hash
                    expected_seq += 1
            if event.type is EventType.TOOL_CALL_EXECUTED:
                executed += 1
                payload = event.payload
                status = str(payload.get("status") or "").strip().lower()
                tool_name = str(payload.get("tool_name") or payload.get("tool_id") or "").strip()
                if status in {"ok", "partial"}:
                    succeeded += 1
                    if tool_name:
                        tools_used.add(tool_name)
                elif status == "error":
                    failed += 1
                if status in {"error", "partial"}:
                    tool_id = str(payload.get("tool_id") or "").strip()
                    entry = {
                        "tool_call_id": str(payload.get("tool_call_id") or "").strip(),
                        "tool_id": tool_id,
                        "tool_name": str(payload.get("tool_name") or tool_id).strip(),
                        "error": str(payload.get("error") or "").strip(),
                    }
                    if status == "partial":
                        partial_tool_calls.append(entry)
                    else:
                        failed_tool_calls.append(entry)
            elif event.type is EventType.TOOL_CALL_DENIED:
                denied += 1
        playbooks = sorted({str(run.get("playbook")) for run in runs if run.get("playbook")})
        autonomy_modes = sorted({str(run.get("mode")) for run in runs if run.get("mode")})
        methodology = {
            "runs": len(runs),
            "playbooks": playbooks,
            "autonomy_modes": autonomy_modes,
            "tools_used": sorted(tools_used),
            "tool_calls": {
                "executed": executed,
                "succeeded": succeeded,
                "failed": failed,
                "denied": denied,
            },
            "evidence_items": len(retained_records),
            "source_appendix_items": len(source_appendix),
            "finding_status_note": CONFIDENCE_VS_STATUS_NOTE,
        }
        limitations = {
            "open_gaps": [
                {"id": node.id, "question": node.question, "reason": node.reason}
                for node in research_map.nodes
                if isinstance(node, GapNode) and node.status is GapStatus.OPEN
            ],
            "open_hypotheses": [
                {"id": node.id, "statement": node.statement}
                for node in research_map.nodes
                if isinstance(node, HypothesisNode) and node.status is HypothesisStatus.OPEN
            ],
            "failed_tool_calls": failed_tool_calls,
            "partial_tool_calls": partial_tool_calls,
            "pending_identity_candidates": [
                {
                    "id": edge.id,
                    "source_id": edge.source_id,
                    "target_id": edge.target_id,
                    "status": edge.same_as_status.value if edge.same_as_status else None,
                    "note": edge.note,
                }
                for edge in research_map.edges
                if edge.kind is EdgeKind.SAME_AS
                and edge.same_as_status in {None, SameAsStatus.CANDIDATE}
            ],
        }
        return {
            "id": report_id or new_id("report"),
            "case": case.model_dump(mode="json"),
            "branch_id": self.branch_id,
            "generated_at": utc_now().isoformat(),
            "summary": {
                "confirmed_findings": len(confirmed),
                "findings_needing_review": len(needs_review),
                "rejected_findings": len(rejected),
                "findings_with_confirmed_confidence": confidence_breakdown["confirmed"],
                "confidence_breakdown": confidence_breakdown,
                "gaps": len(gaps),
                "contradictions": len(contradictions),
                "evidence_items": len(retained_records),
                "events": len(event_log),
                "runs": len(runs),
                "identity_candidates": len(identity_candidates),
            },
            "confirmed_findings": confirmed,
            "findings_needing_review": needs_review,
            "rejected_findings": rejected,
            "questions": questions,
            "hypotheses": hypotheses,
            "leads": leads,
            "entities": entities,
            "contradictions": contradictions,
            "gaps": gaps,
            "identity_candidates": identity_candidates,
            "relationships": relationships,
            "source_appendix": source_appendix,
            "runs": runs,
            "event_log": event_log,
            "excluded_findings": excluded,
            "methodology": methodology,
            "limitations": limitations,
            "event_chain_valid": event_chain_valid,
        }

    @staticmethod
    def _build_methodology(
        *,
        runs: list[dict[str, Any]],
        events: list[EventEnvelope],
        evidence_count: int,
        source_appendix_count: int | None = None,
    ) -> dict[str, Any]:
        playbooks = sorted({str(run.get("playbook")) for run in runs if run.get("playbook")})
        autonomy_modes = sorted({str(run.get("mode")) for run in runs if run.get("mode")})
        executed = 0
        succeeded = 0
        failed = 0
        denied = 0
        tools_used: set[str] = set()
        for event in events:
            if event.type is EventType.TOOL_CALL_EXECUTED:
                executed += 1
                status = str(event.payload.get("status") or "").strip().lower()
                tool_name = str(
                    event.payload.get("tool_name") or event.payload.get("tool_id") or ""
                ).strip()
                if status in {"ok", "partial"}:
                    succeeded += 1
                    if tool_name:
                        tools_used.add(tool_name)
                elif status == "error":
                    failed += 1
            elif event.type is EventType.TOOL_CALL_DENIED:
                denied += 1
        return {
            "runs": len(runs),
            "playbooks": playbooks,
            "autonomy_modes": autonomy_modes,
            "tools_used": sorted(tools_used),
            "tool_calls": {
                "executed": executed,
                "succeeded": succeeded,
                "failed": failed,
                "denied": denied,
            },
            "evidence_items": evidence_count,
            "source_appendix_items": (
                source_appendix_count if source_appendix_count is not None else evidence_count
            ),
            "finding_status_note": CONFIDENCE_VS_STATUS_NOTE,
        }

    @staticmethod
    def _build_limitations(
        *,
        research_map: ResearchMap,
        events: list[EventEnvelope],
    ) -> dict[str, Any]:
        open_gaps = [
            {"id": node.id, "question": node.question, "reason": node.reason}
            for node in research_map.nodes
            if isinstance(node, GapNode) and node.status is GapStatus.OPEN
        ]
        open_hypotheses = [
            {"id": node.id, "statement": node.statement}
            for node in research_map.nodes
            if isinstance(node, HypothesisNode) and node.status is HypothesisStatus.OPEN
        ]
        failed_tool_calls: list[dict[str, str]] = []
        partial_tool_calls: list[dict[str, str]] = []
        for event in events:
            if event.type is not EventType.TOOL_CALL_EXECUTED:
                continue
            event_status = str(event.payload.get("status") or "").strip().lower()
            if event_status not in {"error", "partial"}:
                continue
            tool_id = str(event.payload.get("tool_id") or "").strip()
            entry = {
                "tool_call_id": str(event.payload.get("tool_call_id") or "").strip(),
                "tool_id": tool_id,
                "tool_name": str(event.payload.get("tool_name") or tool_id).strip(),
                "error": str(event.payload.get("error") or "").strip(),
            }
            if event_status == "partial":
                partial_tool_calls.append(entry)
            else:
                failed_tool_calls.append(entry)
        pending_identity_candidates = [
            {
                "id": edge.id,
                "source_id": edge.source_id,
                "target_id": edge.target_id,
                "status": edge.same_as_status.value if edge.same_as_status else None,
                "note": edge.note,
            }
            for edge in research_map.edges
            if edge.kind is EdgeKind.SAME_AS
            and edge.same_as_status in {None, SameAsStatus.CANDIDATE}
        ]
        return {
            "open_gaps": open_gaps,
            "open_hypotheses": open_hypotheses,
            "failed_tool_calls": failed_tool_calls,
            "partial_tool_calls": partial_tool_calls,
            "pending_identity_candidates": pending_identity_candidates,
        }

    @staticmethod
    def _evidence_summary(record: EvidenceRecord) -> dict[str, Any]:
        return {
            "id": record.id,
            "source_url": record.source_url,
            "retrieved_at": record.retrieved_at.isoformat(),
            "content_type": record.content_type,
            "sha256": record.sha256,
            "size_bytes": record.size_bytes,
            "blob_ref": record.blob_ref,
            "tool_call_id": record.tool_call_id,
            "tool_inputs": record.tool_inputs,
            "parser_version": record.parser_version,
            "retention_policy": record.retention_policy,
            "redactions": record.redactions,
            "run_id": record.run_id,
        }

    @staticmethod
    def to_markdown(report: dict[str, Any]) -> str:
        case = report["case"]
        lines: list[str] = [
            f"# Scout Investigation Report — {case['title']}",
            "",
            f"- **Case:** `{case['id']}`",
            f"- **Question:** {case['question']}",
            f"- **Selector:** `{case['selector']}`",
            f"- **Scope:** {case['scope']}",
            f"- **Authorization:** {case['authorization']}",
            f"- **Generated:** {report['generated_at']}",
            f"- **Event chain valid:** {report['event_chain_valid']}",
            "",
        ]
        methodology = report.get("methodology") or {}
        if methodology:
            lines += ["## Methodology", ""]
            run_summary = f"- Runs: {methodology.get('runs', 0)}"
            playbooks = methodology.get("playbooks") or []
            if playbooks:
                run_summary += " — playbooks: " + ", ".join(str(item) for item in playbooks)
            autonomy_modes = methodology.get("autonomy_modes") or []
            if autonomy_modes:
                run_summary += " — autonomy modes: " + ", ".join(
                    str(item) for item in autonomy_modes
                )
            lines.append(run_summary)
            tools_used = methodology.get("tools_used") or []
            lines.append(
                "- Tools used: "
                + (
                    ", ".join(f"`{tool}`" for tool in tools_used)
                    if tools_used
                    else "_none recorded_"
                )
            )
            tool_calls = methodology.get("tool_calls") or {}
            lines.append(
                f"- Tool calls: {tool_calls.get('executed', 0)} executed "
                f"({tool_calls.get('succeeded', 0)} succeeded, "
                f"{tool_calls.get('failed', 0)} failed), "
                f"{tool_calls.get('denied', 0)} denied"
            )
            lines.append(f"- Retained evidence items: {methodology.get('evidence_items', 0)}")
            if methodology.get("finding_status_note"):
                lines.append(
                    f"- Finding status vs confidence: {methodology['finding_status_note']}"
                )
            summary_info = report.get("summary") or {}
            if "findings_with_confirmed_confidence" in summary_info:
                lines.append(
                    "- Findings with confirmed analytic confidence: "
                    f"{summary_info.get('findings_with_confirmed_confidence', 0)} "
                    "(analytic confidence is separate from review status)"
                )
            lines.append("")
        lines += ["## Confirmed findings", ""]
        if not report["confirmed_findings"]:
            lines.append("_No confirmed findings._")
        for finding in report["confirmed_findings"]:
            lines.append(f"### {finding['claim']}")
            lines.append(f"- Finding ID: `{finding['id']}`")
            if finding.get("confidence"):
                lines.append(f"- Confidence: {finding['confidence']}")
            for ev in finding["evidence"]:
                lines.append(
                    f"- Evidence `{ev['id']}`: {ev['source_url']} "
                    f"(sha256 `{ev['sha256']}`, retrieved {ev['retrieved_at']}, "
                    f"tool call `{ev['tool_call_id']}`)"
                )
            lines.append("")

        lines += ["## Findings needing analyst review", ""]
        if not report["findings_needing_review"]:
            lines.append("_None._")
        for finding in report["findings_needing_review"]:
            line = f"- **{finding['claim']}** (`{finding['id']}`) — {finding['status']}"
            if finding.get("confidence"):
                line += f" — confidence: {finding['confidence']}"
            lines.append(line)
        lines.append("")

        if report["gaps"]:
            lines += ["## Open gaps", ""]
            for gap in report["gaps"]:
                lines.append(f"- {gap['question']} — {gap['reason']} ({gap['status']})")
            lines.append("")
        if report["hypotheses"]:
            lines += ["## Hypotheses (unconfirmed)", ""]
            for hypothesis in report["hypotheses"]:
                lines.append(f"- {hypothesis['statement']} ({hypothesis['status']})")
            lines.append("")
        if report["contradictions"]:
            lines += ["## Contradictions", ""]
            for item in report["contradictions"]:
                lines.append(f"- {item['description']}")
            lines.append("")
        if report.get("entities"):
            lines += ["## Entities and identities", ""]
            for entity in report["entities"]:
                line = (
                    f"- **{entity.get('name', '')}** — `{entity.get('entity_type', 'other')}` "
                    f"— id `{entity.get('id', '')}`"
                )
                identifiers = [
                    str(item) for item in entity.get("identifiers") or [] if str(item).strip()
                ]
                if identifiers:
                    line += " — identifiers: " + ", ".join(f"`{item}`" for item in identifiers)
                fields = [
                    f"{key}: `{entity[key]}`"
                    for key in (
                        "username",
                        "email",
                        "phone",
                        "organization",
                        "location",
                        "profile_url",
                        "photo_url",
                        "status",
                    )
                    if entity.get(key)
                ]
                if entity.get("confidence") is not None:
                    fields.append(f"confidence: {entity['confidence']}")
                platforms = [
                    str(item) for item in entity.get("platforms") or [] if str(item).strip()
                ]
                if platforms:
                    fields.append("platforms: " + ", ".join(f"`{item}`" for item in platforms))
                platform_evidence = entity.get("platform_evidence")
                if isinstance(platform_evidence, dict) and platform_evidence:
                    rendered_platform_evidence = []
                    for platform, ids in platform_evidence.items():
                        id_list = [str(item) for item in ids or [] if str(item).strip()]
                        if id_list:
                            rendered_platform_evidence.append(
                                f"{platform}: " + ", ".join(f"`{item}`" for item in id_list)
                            )
                    if rendered_platform_evidence:
                        fields.append("platform evidence: " + "; ".join(rendered_platform_evidence))
                evidence_ids = [
                    str(item) for item in entity.get("evidence_ids") or [] if str(item).strip()
                ]
                if evidence_ids:
                    fields.append("evidence: " + ", ".join(f"`{item}`" for item in evidence_ids))
                if fields:
                    line += " — " + "; ".join(fields)
                if entity.get("notes"):
                    line += f" — notes: {entity['notes']}"
                lines.append(line)
            lines.append("")

        if report.get("relationships"):
            lines += ["## Relationships", ""]
            for edge in report["relationships"]:
                line = (
                    f"- `{edge.get('source_id')}` → `{edge.get('target_id')}` — "
                    f"`{edge.get('kind')}`"
                )
                if edge.get("status"):
                    line += f" ({edge['status']})"
                if edge.get("note"):
                    line += f" — {edge['note']}"
                if edge.get("evidence_ids"):
                    line += " — evidence: " + ", ".join(
                        f"`{item}`" for item in edge["evidence_ids"]
                    )
                lines.append(line)
            lines.append("")

        if report.get("identity_candidates"):
            lines += ["## Identity match candidates", ""]
            for edge in report["identity_candidates"]:
                lines.append(
                    f"- `{edge['source_id']}` same_as `{edge['target_id']}` "
                    f"({edge['status']}) — {edge.get('note') or 'no note'}"
                )
            lines.append("")

        limitations = report.get("limitations") or {}
        lines += ["## Limitations and open questions", ""]
        limitation_lines: list[str] = []
        open_gaps = limitations.get("open_gaps") or []
        for gap in open_gaps[:10]:
            limitation_lines.append(
                f"- Open gap: {gap.get('question', '')} — {gap.get('reason', '')}"
            )
        if len(open_gaps) > 10:
            limitation_lines.append(f"- _{len(open_gaps) - 10} more open gap(s) in JSON._")
        open_hypotheses = limitations.get("open_hypotheses") or []
        for hypothesis in open_hypotheses[:10]:
            limitation_lines.append(f"- Open hypothesis: {hypothesis.get('statement', '')}")
        if len(open_hypotheses) > 10:
            limitation_lines.append(
                f"- _{len(open_hypotheses) - 10} more open hypothesis(es) in JSON._"
            )
        failed_calls = limitations.get("failed_tool_calls") or []
        for failed in failed_calls[:10]:
            tool = failed.get("tool_name") or failed.get("tool_id") or "tool"
            call_id = failed.get("tool_call_id") or ""
            error = failed.get("error") or "unknown error"
            suffix = f" (`{call_id}`)" if call_id else ""
            limitation_lines.append(
                f"- Tool call failed (not an empty result): `{tool}`{suffix} — {error}"
            )
        if len(failed_calls) > 10:
            limitation_lines.append(
                f"- _{len(failed_calls) - 10} more failed tool call(s) in JSON._"
            )
        partial_calls = limitations.get("partial_tool_calls") or []
        for partial in partial_calls[:10]:
            tool = partial.get("tool_name") or partial.get("tool_id") or "tool"
            call_id = partial.get("tool_call_id") or ""
            error = partial.get("error") or "provider error"
            suffix = f" (`{call_id}`)" if call_id else ""
            limitation_lines.append(
                f"- Tool call returned partial results: `{tool}`{suffix} — {error}"
            )
        if len(partial_calls) > 10:
            limitation_lines.append(
                f"- _{len(partial_calls) - 10} more partial tool call(s) in JSON._"
            )
        pending_identities = limitations.get("pending_identity_candidates") or []
        for candidate in pending_identities[:10]:
            limitation_lines.append(
                f"- Pending identity match: `{candidate.get('source_id', '')}` ↔ "
                f"`{candidate.get('target_id', '')}` "
                f"({candidate.get('status') or 'candidate'})"
                + (f" — {candidate['note']}" if candidate.get("note") else "")
            )
        if len(pending_identities) > 10:
            limitation_lines.append(
                f"- _{len(pending_identities) - 10} more pending identity match(es) in JSON._"
            )
        if limitation_lines:
            lines += limitation_lines
        else:
            lines.append("_No open limitations recorded._")
        lines.append("")

        lines += ["## Source appendix", ""]
        if not report["source_appendix"]:
            lines.append("_No retained evidence._")
        for source in report["source_appendix"]:
            line = (
                f"- `{source['id']}` — {source['source_url']} — "
                f"sha256 `{source['sha256']}` — blob `{source['blob_ref']}` — "
                f"tool call `{source['tool_call_id']}` — {source['parser_version']}"
            )
            duplicates = [
                str(item)
                for item in source.get("duplicate_evidence_ids") or []
                if str(item).strip()
            ]
            if duplicates:
                line += " — identical content also retained as " + ", ".join(
                    f"`{item}`" for item in duplicates
                )
            lines.append(line)
        lines += ["", "## Run log", ""]
        for run in report["runs"]:
            lines.append(
                f"- Run `{run['id']}` — {run['status']} — mode {run['mode']} — "
                f"playbook {run['playbook']}"
            )
        lines += ["", "### Event log", ""]
        for event in report["event_log"]:
            lines.append(
                f"- #{event['seq']} `{event['type']}` by {event['actor']} at {event['timestamp']}"
            )
        lines.append("")
        return "\n".join(lines)

    @staticmethod
    def to_pdf(report: dict[str, Any]) -> bytes:
        title = f"Scout Investigation Report — {report['case']['title']}"
        return render_text_pdf(title, ReportBuilder.to_markdown(report))

    @staticmethod
    def to_html(report: dict[str, Any]) -> str:
        markdown = ReportBuilder.to_markdown(report)
        escaped = html.escape(markdown)
        case = report["case"]
        return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Scout Report — {html.escape(str(case["title"]))}</title>
<style>
:root {{ color-scheme: dark; }}
body {{
  margin: 0; background: #0b1014; color: #dbe7e4;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
}}
main {{ max-width: 920px; margin: 0 auto; padding: 32px 20px 64px; }}
pre {{
  white-space: pre-wrap; word-break: break-word; line-height: 1.55;
  background: #10181e; border: 1px solid #20313a; border-radius: 12px; padding: 24px;
}}
</style>
</head>
<body><main><pre>{escaped}</pre></main></body>
</html>
"""
