"""Scout MCP server exposing local case/run/report operations to other MCP clients.

Protocol: newline-delimited JSON-RPC 2.0 MCP over stdin/stdout.
Uses SCOUT_DATA_DIR for local storage (default ~/.local/share/scout).

Security defaults:
- The server surface is read-only by default. Mutating tools (case creation,
  run start/resume/cancel/steer, approval resolution, entity/relationship
  edits, benchmark runs, imports/attachments, etc.) are hidden from
  ``tools/list`` and refused with structured permission errors unless
  ``--allow-write`` or ``SCOUT_MCP_ALLOW_WRITE=1`` is set.
- ``scout_start_run`` defaults to ``mode="restricted"``. ``mode="unrestricted"``
  additionally requires explicit ``--allow-unrestricted`` or
  ``SCOUT_MCP_ALLOW_UNRESTRICTED=1`` opt-in and is refused otherwise.
- ``scout_resolve_approval`` requires both write opt-in and a separate server
  approval credential configured via ``SCOUT_MCP_APPROVAL_TOKEN``. Callers must
  pass the matching ``approval_token`` argument; without a configured token the
  tool is hidden and refused. The operator identity recorded on approvals comes
  from ``SCOUT_MCP_OPERATOR`` (default ``mcp-operator``) so prompt-injected
  clients cannot blindly self-approve.
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import sys
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from jsonschema.exceptions import ValidationError as JsonSchemaValidationError

from ..domain.policy import AutonomyMode
from ..dossier import format_dossier_markdown
from ..runtime.diagram import (
    render_link_chart_markdown,
    render_link_chart_mermaid,
    render_link_chart_svg,
)
from ..runtime.playbooks import list_playbooks
from ..runtime.report import ReportBuilder
from ..runtime.service import ScoutService

_service: ScoutService | None = None


def get_service() -> ScoutService:
    global _service
    if _service is None:
        _service = ScoutService(
            data_dir=os.environ.get("SCOUT_DATA_DIR") or None,
            token="mcp-server",
            # Keep embedded/test MCP server behavior on the explicit fixture
            # default; browser/server onboarding belongs to `scout serve`.
            auto_onboard=False,
        )
    return _service


def close_service() -> None:
    global _service
    if _service is not None:
        _service.close()
        _service = None


def _schema(properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


_STR = {"type": "string", "minLength": 1}

READ_ANNOTATIONS: dict[str, Any] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "openWorldHint": False,
}
WRITE_ANNOTATIONS: dict[str, Any] = {
    "readOnlyHint": False,
    "destructiveHint": False,
    "openWorldHint": False,
}
DELETE_ANNOTATIONS: dict[str, Any] = {
    "readOnlyHint": False,
    "destructiveHint": True,
    "openWorldHint": False,
}

ALLOW_WRITE_ENV = "SCOUT_MCP_ALLOW_WRITE"
ALLOW_UNRESTRICTED_ENV = "SCOUT_MCP_ALLOW_UNRESTRICTED"
APPROVAL_TOKEN_ENV = "SCOUT_MCP_APPROVAL_TOKEN"
OPERATOR_ENV = "SCOUT_MCP_OPERATOR"
_TRUE_VALUES = {"1", "true", "yes", "on"}

WRITE_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "scout_create_case",
        "scout_start_run",
        "scout_resolve_approval",
        "scout_add_entity",
        "scout_update_entity",
        "scout_delete_entity",
        "scout_merge_entities",
        "scout_add_relationship",
        "scout_run_benchmark",
    }
)
APPROVAL_TOOL_NAMES: frozenset[str] = frozenset({"scout_resolve_approval"})

TOOLS: list[dict[str, Any]] = [
    {
        "name": "scout_list_cases",
        "description": "List local Scout cases.",
        "inputSchema": _schema({}, []),
        "annotations": READ_ANNOTATIONS,
    },
    {
        "name": "scout_create_case",
        "description": "Create a new local investigation case.",
        "inputSchema": _schema(
            {
                "title": _STR,
                "question": _STR,
                "selector": _STR,
                "scope": _STR,
                "authorization": _STR,
            },
            ["title", "question", "selector", "scope", "authorization"],
        ),
        "annotations": WRITE_ANNOTATIONS,
    },
    {
        "name": "scout_get_case",
        "description": "Get case metadata by case_id.",
        "inputSchema": _schema({"case_id": _STR}, ["case_id"]),
        "annotations": READ_ANNOTATIONS,
    },
    {
        "name": "scout_get_map",
        "description": "Get the typed research map for a case.",
        "inputSchema": _schema({"case_id": _STR}, ["case_id"]),
        "annotations": READ_ANNOTATIONS,
    },
    {
        "name": "scout_list_evidence",
        "description": "List retained evidence metadata for a case.",
        "inputSchema": _schema({"case_id": _STR}, ["case_id"]),
        "annotations": READ_ANNOTATIONS,
    },
    {
        "name": "scout_list_playbooks",
        "description": "List declarative investigation playbooks.",
        "inputSchema": _schema({}, []),
        "annotations": READ_ANNOTATIONS,
    },
    {
        "name": "scout_list_skills",
        "description": (
            "List built-in Scout OSINT methodology and playbook skills "
            "(source verification, triangulation, analytic tradecraft, playbooks)."
        ),
        "inputSchema": _schema({}, []),
        "annotations": READ_ANNOTATIONS,
    },
    {
        "name": "scout_get_skill",
        "description": (
            "Get a built-in OSINT skill by id as structured JSON or analyst-readable Markdown."
        ),
        "inputSchema": _schema(
            {
                "skill_id": _STR,
                "format": {"type": "string", "enum": ["json", "markdown"]},
            },
            ["skill_id"],
        ),
        "annotations": READ_ANNOTATIONS,
    },
    {
        "name": "scout_start_run",
        "description": (
            "Start and run an investigation loop for a case. Mutating tool: disabled "
            "unless --allow-write or SCOUT_MCP_ALLOW_WRITE=1 is enabled. mode defaults to "
            "restricted; mode=unrestricted additionally requires --allow-unrestricted or "
            "SCOUT_MCP_ALLOW_UNRESTRICTED=1."
        ),
        "inputSchema": _schema(
            {
                "case_id": _STR,
                "mode": {"type": "string", "enum": ["restricted", "unrestricted"]},
                "playbook": _STR,
                "max_steps": {"type": "integer", "minimum": 1, "maximum": 100},
            },
            ["case_id"],
        ),
        "annotations": WRITE_ANNOTATIONS,
    },
    {
        "name": "scout_get_run",
        "description": "Get a run record by case_id and run_id.",
        "inputSchema": _schema({"case_id": _STR, "run_id": _STR}, ["case_id", "run_id"]),
        "annotations": READ_ANNOTATIONS,
    },
    {
        "name": "scout_list_runs",
        "description": "List runs for a case.",
        "inputSchema": _schema({"case_id": _STR}, ["case_id"]),
        "annotations": READ_ANNOTATIONS,
    },
    {
        "name": "scout_list_approvals",
        "description": "List approvals for a case, optionally filtered by status.",
        "inputSchema": _schema(
            {
                "case_id": _STR,
                "status": {"type": "string", "enum": ["pending", "approved", "denied"]},
            },
            ["case_id"],
        ),
        "annotations": READ_ANNOTATIONS,
    },
    {
        "name": "scout_resolve_approval",
        "description": (
            "Approve or deny a pending tool approval and resume the run. Mutating tool "
            "disabled unless --allow-write/SCOUT_MCP_ALLOW_WRITE=1 and a server approval "
            "credential via SCOUT_MCP_APPROVAL_TOKEN are configured. The caller must pass "
            "the matching approval_token argument; operator identity is recorded from "
            "SCOUT_MCP_OPERATOR."
        ),
        "inputSchema": _schema(
            {
                "case_id": _STR,
                "approval_id": _STR,
                "approved": {"type": "boolean"},
                "note": {"type": "string"},
                "approval_token": {
                    "type": "string",
                    "description": (
                        "Required on call: must match server env SCOUT_MCP_APPROVAL_TOKEN."
                    ),
                },
            },
            ["case_id", "approval_id", "approved"],
        ),
        "annotations": WRITE_ANNOTATIONS,
    },
    {
        "name": "scout_get_report",
        "description": "Build a source-linked report as JSON or Markdown.",
        "inputSchema": _schema(
            {
                "case_id": _STR,
                "format": {"type": "string", "enum": ["json", "markdown"]},
            },
            ["case_id"],
        ),
        "annotations": READ_ANNOTATIONS,
    },
    {
        "name": "scout_get_dossier",
        "description": (
            "Get the case dossier as structured JSON or AI-friendly Markdown. "
            "Includes target, profiles, findings, sources, timeline, gaps and relationships."
        ),
        "inputSchema": _schema(
            {
                "case_id": _STR,
                "format": {"type": "string", "enum": ["json", "markdown"]},
            },
            ["case_id"],
        ),
        "annotations": READ_ANNOTATIONS,
    },
    {
        "name": "scout_get_diagram",
        "description": (
            "Get the identity link chart (relationship graph) with identity cards and "
            "typed relationship edges as structured JSON, Markdown brief, Mermaid diagram "
            "source, or standalone SVG."
        ),
        "inputSchema": _schema(
            {
                "case_id": _STR,
                "format": {"type": "string", "enum": ["json", "markdown", "mermaid", "svg"]},
            },
            ["case_id"],
        ),
        "annotations": READ_ANNOTATIONS,
    },
    {
        "name": "scout_add_entity",
        "description": (
            "Add an identity node (person, username, profile, email, phone, organization, "
            "domain, url, ip, photo, location, other) to a case link chart. Optional "
            "identity fields: username, email, phone, organization, location, profile_url, "
            "photo_url/avatar_url, platforms, status, confidence, evidence_ids."
        ),
        "inputSchema": _schema(
            {
                "case_id": _STR,
                "name": _STR,
                "entity_type": {
                    "type": "string",
                    "enum": [
                        "person",
                        "username",
                        "profile",
                        "email",
                        "phone",
                        "organization",
                        "domain",
                        "url",
                        "ip",
                        "photo",
                        "location",
                        "other",
                    ],
                },
                "identifiers": {"type": "array", "items": _STR},
                "notes": {"type": "string"},
                "username": {"type": "string"},
                "email": {"type": "string"},
                "phone": {"type": "string"},
                "organization": {"type": "string"},
                "location": {"type": "string"},
                "profile_url": {"type": "string"},
                "photo_url": {"type": "string"},
                "avatar_url": {"type": "string"},
                "platforms": {"type": "array", "items": _STR},
                "status": {
                    "type": "string",
                    "enum": ["confirmed", "probable", "candidate", "open", "excluded"],
                },
                "confidence": {"type": "number", "minimum": 0, "maximum": 1},
                "evidence_ids": {"type": "array", "items": _STR},
                "attributes": {"type": "object"},
            },
            ["case_id", "name"],
        ),
        "annotations": WRITE_ANNOTATIONS,
    },
    {
        "name": "scout_update_entity",
        "description": (
            "Update an existing identity entity in a case link chart (name, type, identity "
            "fields, status, confidence, notes, profile/photo URL, platforms, identifiers, "
            "attributes, evidence links). Changes are validated and appended to the audit log."
        ),
        "inputSchema": _schema(
            {
                "case_id": _STR,
                "entity_id": _STR,
                "name": _STR,
                "entity_type": {
                    "type": "string",
                    "enum": [
                        "person",
                        "username",
                        "profile",
                        "email",
                        "phone",
                        "organization",
                        "domain",
                        "url",
                        "ip",
                        "photo",
                        "location",
                        "other",
                    ],
                },
                "identifiers": {"type": "array", "items": _STR},
                "notes": {"type": "string"},
                "username": {"type": "string"},
                "email": {"type": "string"},
                "phone": {"type": "string"},
                "organization": {"type": "string"},
                "location": {"type": "string"},
                "profile_url": {"type": "string"},
                "photo_url": {"type": "string"},
                "avatar_url": {"type": "string"},
                "platforms": {"type": "array", "items": _STR},
                "status": {
                    "type": "string",
                    "enum": ["confirmed", "probable", "candidate", "open", "excluded"],
                },
                "confidence": {"type": "number", "minimum": 0, "maximum": 1},
                "evidence_ids": {"type": "array", "items": _STR},
                "attributes": {"type": "object"},
            },
            ["case_id", "entity_id"],
        ),
        "annotations": WRITE_ANNOTATIONS,
    },
    {
        "name": "scout_delete_entity",
        "description": (
            "Delete an identity entity from a case link chart. Incident relationships are "
            "cascade-removed and audit events are appended to the hash-chained log."
        ),
        "inputSchema": _schema(
            {
                "case_id": _STR,
                "entity_id": _STR,
            },
            ["case_id", "entity_id"],
        ),
        "annotations": DELETE_ANNOTATIONS,
    },
    {
        "name": "scout_merge_entities",
        "description": (
            "Merge duplicate source identity entities into a target identity: combine fields, "
            "identifiers, platforms, attributes and evidence, rewire relationships to the "
            "target, remove redundant edges/sources and record merge audit events."
        ),
        "inputSchema": _schema(
            {
                "case_id": _STR,
                "target_id": _STR,
                "source_ids": {"type": "array", "items": _STR},
                "source_id": _STR,
            },
            ["case_id", "target_id"],
        ),
        "annotations": WRITE_ANNOTATIONS,
    },
    {
        "name": "scout_add_relationship",
        "description": (
            "Create an evidence-linkable relationship edge between two identity nodes in a "
            "case. Kinds include same_as, alias_of, related_to, associated_with, owns, "
            "operates, uses, works_at, member_of, located_in, contacted_via, "
            "communicates_with, has_account, has_profile, has_username, has_email, "
            "has_phone, has_photo, resides_at, registered_with and others."
        ),
        "inputSchema": _schema(
            {
                "case_id": _STR,
                "source_id": _STR,
                "target_id": _STR,
                "kind": _STR,
                "note": {"type": "string"},
                "evidence_ids": {"type": "array", "items": _STR},
                "confidence": {"type": "number", "minimum": 0, "maximum": 1},
            },
            ["case_id", "source_id", "target_id", "kind"],
        ),
        "annotations": WRITE_ANNOTATIONS,
    },
    {
        "name": "scout_run_benchmark",
        "description": "Run the hermetic starter benchmark and return metrics.",
        "inputSchema": _schema({}, []),
        "annotations": WRITE_ANNOTATIONS,
    },
]


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE_VALUES


def _write_enabled() -> bool:
    return _env_flag(ALLOW_WRITE_ENV)


def _unrestricted_enabled() -> bool:
    return _env_flag(ALLOW_UNRESTRICTED_ENV)


def _approval_token() -> str:
    return os.environ.get(APPROVAL_TOKEN_ENV, "").strip()


def _operator(default: str = "mcp-client") -> str:
    value = os.environ.get(OPERATOR_ENV, "").strip()
    return value or default


def _visible_tools() -> list[dict[str, Any]]:
    write_allowed = _write_enabled()
    approval_configured = bool(_approval_token())
    visible: list[dict[str, Any]] = []
    for tool in TOOLS:
        name = str(tool["name"])
        if name in WRITE_TOOL_NAMES and not write_allowed:
            continue
        if name in APPROVAL_TOOL_NAMES and not approval_configured:
            continue
        visible.append(tool)
    return visible


def _permission_error(name: str, arguments: dict[str, Any]) -> dict[str, Any] | None:
    if name in WRITE_TOOL_NAMES and not _write_enabled():
        how_to_enable = (
            "Enable with --allow-write in the MCP server args or "
            f"{ALLOW_WRITE_ENV}=1 in the MCP server env. The Scout MCP server is "
            "read-only by default; mutating tools are hidden and refused."
        )
        return _tool_result(
            {
                "error": f"tool {name} is disabled in read-only MCP mode; {how_to_enable}",
                "status": "permission_denied",
                "reason": "write_disabled",
                "tool": name,
                "how_to_enable": how_to_enable,
            },
            is_error=True,
        )
    if name in APPROVAL_TOOL_NAMES:
        configured = _approval_token()
        if not configured:
            how_to_enable = (
                f"Set {APPROVAL_TOKEN_ENV} in the MCP server env to enable approval "
                "resolution, and pass the matching approval_token argument on each call."
            )
            return _tool_result(
                {
                    "error": (
                        f"tool {name} is disabled because no approval credential is "
                        f"configured; {how_to_enable}"
                    ),
                    "status": "permission_denied",
                    "reason": "approval_token_not_configured",
                    "tool": name,
                    "how_to_enable": how_to_enable,
                },
                is_error=True,
            )
        provided = arguments.get("approval_token")
        if not isinstance(provided, str) or not provided:
            how_to_enable = (
                f"Pass approval_token matching the server's {APPROVAL_TOKEN_ENV} value "
                "to resolve approvals through MCP."
            )
            return _tool_result(
                {
                    "error": f"tool {name} requires an approval credential; {how_to_enable}",
                    "status": "permission_denied",
                    "reason": "approval_token_required",
                    "tool": name,
                    "how_to_enable": how_to_enable,
                },
                is_error=True,
            )
        if not hmac.compare_digest(
            provided.encode("utf-8"), configured.encode("utf-8")
        ):
            how_to_enable = (
                f"Pass approval_token matching the server's {APPROVAL_TOKEN_ENV} value "
                "to resolve approvals through MCP."
            )
            return _tool_result(
                {
                    "error": f"tool {name} rejected an invalid approval credential",
                    "status": "permission_denied",
                    "reason": "approval_token_invalid",
                    "tool": name,
                    "how_to_enable": how_to_enable,
                },
                is_error=True,
            )
    if name == "scout_start_run":
        raw_mode = arguments.get("mode", AutonomyMode.RESTRICTED.value)
        if (
            str(raw_mode) == AutonomyMode.UNRESTRICTED.value
            and not _unrestricted_enabled()
        ):
            how_to_enable = (
                "Use mode=restricted (default), or opt in with --allow-unrestricted "
                f"in the MCP server args or {ALLOW_UNRESTRICTED_ENV}=1 in the MCP "
                "server env for explicit unrestricted runs."
            )
            return _tool_result(
                {
                    "error": (
                        "scout_start_run mode=unrestricted is disabled by default; "
                        f"{how_to_enable}"
                    ),
                    "status": "permission_denied",
                    "reason": "unrestricted_mode_disabled",
                    "tool": name,
                    "how_to_enable": how_to_enable,
                },
                is_error=True,
            )
    return None


def _validate_tool_arguments(name: str, arguments: dict[str, Any]) -> None:
    tool = next((item for item in TOOLS if item.get("name") == name), None)
    if tool is None:
        return
    schema = tool.get("inputSchema")
    if not isinstance(schema, dict):
        return
    try:
        validator = Draft202012Validator(schema)
    except SchemaError as exc:
        raise ValueError(f"invalid input schema for {name}: {exc.message}") from exc
    error = next(iter(validator.iter_errors(arguments)), None)
    if error is not None:
        location = ".".join(str(part) for part in error.absolute_path) or "<root>"
        raise ValueError(f"invalid arguments for {name} at {location}: {error.message}")


def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    try:
        _validate_tool_arguments(name, arguments)
        permission_error = _permission_error(name, arguments)
        if permission_error is not None:
            return permission_error
        service = get_service()
        if name == "scout_list_cases":
            payload: Any = {
                "cases": [case.model_dump(mode="json") for case in service.list_cases()]
            }
        elif name == "scout_create_case":
            case = service.create_case(
                title=str(arguments["title"]),
                question=str(arguments["question"]),
                selector=str(arguments["selector"]),
                scope=str(arguments["scope"]),
                authorization=str(arguments["authorization"]),
            )
            payload = {"case": case.model_dump(mode="json")}
        elif name == "scout_get_case":
            payload = {"case": service.get_case(str(arguments["case_id"])).model_dump(mode="json")}
        elif name == "scout_get_map":
            case_id = str(arguments["case_id"])
            payload = {"map": service.get_map(case_id).model_dump(mode="json")}
        elif name == "scout_list_evidence":
            case_id = str(arguments["case_id"])
            store = service.manager.get_store(case_id)
            payload = {
                "evidence": [record.model_dump(mode="json") for record in store.list_evidence()]
            }
        elif name == "scout_list_playbooks":
            payload = {"playbooks": [pb.model_dump(mode="json") for pb in list_playbooks()]}
        elif name == "scout_list_skills":
            payload = service.list_skills()
        elif name == "scout_get_skill":
            skill_id = str(arguments["skill_id"])
            fmt = str(arguments.get("format", "json")).lower()
            if fmt in {"markdown", "md"}:
                payload = {
                    "format": "markdown",
                    "content": service.get_skill(skill_id, format="markdown"),
                }
            else:
                payload = {"skill": service.get_skill(skill_id, format="json")}
        elif name == "scout_start_run":
            case_id = str(arguments["case_id"])
            mode = AutonomyMode(str(arguments.get("mode", "restricted")))
            playbook = str(arguments.get("playbook", "person_username"))
            max_steps = int(arguments.get("max_steps", 8))
            run = service.start_run(
                case_id,
                mode=mode,
                playbook=playbook,
                max_steps=max_steps,
                background=False,
            )
            payload = {"run": run.model_dump(mode="json")}
        elif name == "scout_get_run":
            payload = {
                "run": service.get_run(
                    str(arguments["case_id"]), str(arguments["run_id"])
                ).model_dump(mode="json")
            }
        elif name == "scout_list_runs":
            payload = {
                "runs": [
                    run.model_dump(mode="json")
                    for run in service.list_runs(str(arguments["case_id"]))
                ]
            }
        elif name == "scout_list_approvals":
            case_id = str(arguments["case_id"])
            status_value = arguments.get("status")
            approvals = service.list_approvals(case_id)
            if status_value is not None:
                approvals = [a for a in approvals if a.status.value == str(status_value)]
            payload = {"approvals": [item.model_dump(mode="json") for item in approvals]}
        elif name == "scout_resolve_approval":
            payload = service.resolve_approval(
                str(arguments["case_id"]),
                str(arguments["approval_id"]),
                approved=bool(arguments["approved"]),
                note=str(arguments["note"]) if arguments.get("note") is not None else None,
                background=False,
                operator=_operator("mcp-operator"),
            )
        elif name == "scout_get_report":
            case_id = str(arguments["case_id"])
            report = service.build_report(case_id)
            fmt = str(arguments.get("format", "json"))
            if fmt == "markdown":
                payload = {
                    "format": "markdown",
                    "content": ReportBuilder.to_markdown(report),
                }
            else:
                payload = {"report": report}
        elif name == "scout_get_dossier":
            case_id = str(arguments["case_id"])
            dossier = service.build_dossier(case_id)
            if str(arguments.get("format", "json")).lower() in {"markdown", "md"}:
                payload = {"format": "markdown", "content": format_dossier_markdown(dossier)}
            else:
                payload = {"dossier": dossier}
        elif name == "scout_get_diagram":
            case_id = str(arguments["case_id"])
            chart = service.build_link_chart(case_id)
            fmt = str(arguments.get("format", "json")).lower()
            if fmt in {"markdown", "md"}:
                payload = {"format": "markdown", "content": render_link_chart_markdown(chart)}
            elif fmt == "mermaid":
                payload = {"format": "mermaid", "content": render_link_chart_mermaid(chart)}
            elif fmt == "svg":
                payload = {"format": "svg", "content": render_link_chart_svg(chart)}
            else:
                payload = {"diagram": chart}
        elif name == "scout_add_entity":
            raw_attributes = arguments.get("attributes")
            payload = service.add_entity(
                str(arguments["case_id"]),
                name=str(arguments["name"]),
                entity_type=str(arguments.get("entity_type", "other")),
                identifiers=[str(item) for item in arguments.get("identifiers") or []],
                notes=str(arguments["notes"]) if arguments.get("notes") is not None else None,
                attributes=dict(raw_attributes) if isinstance(raw_attributes, dict) else {},
                username=(
                    str(arguments["username"]) if arguments.get("username") is not None else None
                ),
                email=str(arguments["email"]) if arguments.get("email") is not None else None,
                phone=str(arguments["phone"]) if arguments.get("phone") is not None else None,
                organization=(
                    str(arguments["organization"])
                    if arguments.get("organization") is not None
                    else None
                ),
                location=(
                    str(arguments["location"]) if arguments.get("location") is not None else None
                ),
                profile_url=(
                    str(arguments["profile_url"])
                    if arguments.get("profile_url") is not None
                    else None
                ),
                photo_url=(
                    str(arguments["photo_url"]) if arguments.get("photo_url") is not None else None
                ),
                avatar_url=(
                    str(arguments["avatar_url"])
                    if arguments.get("avatar_url") is not None
                    else None
                ),
                platforms=[str(item) for item in arguments.get("platforms") or []],
                status=(str(arguments["status"]) if arguments.get("status") is not None else None),
                confidence=(
                    float(arguments["confidence"])
                    if arguments.get("confidence") is not None
                    else None
                ),
                evidence_ids=[str(item) for item in arguments.get("evidence_ids") or []],
                operator=_operator(),
            )
        elif name == "scout_update_entity":
            raw = arguments
            updates: dict[str, Any] = {}
            for key in (
                "name",
                "entity_type",
                "identifiers",
                "notes",
                "attributes",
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
            ):
                if key in raw:
                    updates[key] = raw[key]
            for key in ("identifiers", "platforms", "evidence_ids"):
                if key in updates:
                    updates[key] = [str(item) for item in (updates[key] or [])]
            if "attributes" in updates and updates["attributes"] is not None:
                if not isinstance(updates["attributes"], dict):
                    raise ValueError("attributes must be an object")
                updates["attributes"] = dict(updates["attributes"])
            if updates.get("confidence") is not None:
                updates["confidence"] = float(updates["confidence"])
            payload = service.update_entity(
                str(arguments["case_id"]),
                str(arguments["entity_id"]),
                updates=updates,
                operator=_operator(),
            )
        elif name == "scout_delete_entity":
            payload = service.delete_entity(
                str(arguments["case_id"]),
                str(arguments["entity_id"]),
                operator=_operator(),
            )
        elif name == "scout_merge_entities":
            merge_sources = [str(item) for item in arguments.get("source_ids") or []]
            merge_source_single = (
                str(arguments["source_id"]) if arguments.get("source_id") is not None else None
            )
            payload = service.merge_entities(
                str(arguments["case_id"]),
                target_id=str(arguments["target_id"]),
                source_ids=merge_sources,
                source_id=merge_source_single,
                operator=_operator(),
            )
        elif name == "scout_add_relationship":
            payload = service.add_relationship(
                str(arguments["case_id"]),
                source_id=str(arguments["source_id"]),
                target_id=str(arguments["target_id"]),
                kind=str(arguments["kind"]),
                note=str(arguments["note"]) if arguments.get("note") is not None else None,
                evidence_ids=[str(item) for item in arguments.get("evidence_ids") or []],
                confidence=(
                    float(arguments["confidence"])
                    if arguments.get("confidence") is not None
                    else None
                ),
                operator=_operator(),
            )
        elif name == "scout_run_benchmark":
            payload = service.run_benchmark()
        else:
            return _tool_result({"error": f"unknown tool: {name}"}, is_error=True)
        return _tool_result(payload)
    except (KeyError, ValueError, TypeError, JsonSchemaValidationError) as exc:
        return _tool_result({"error": str(exc)}, is_error=True)
    except Exception as exc:  # pragma: no cover - defensive MCP boundary
        return _tool_result({"error": f"{exc.__class__.__name__}: {exc}"}, is_error=True)


def _tool_result(payload: object, *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
        "isError": is_error,
    }


def handle_message(message: dict[str, Any]) -> dict[str, Any] | None:
    method = message.get("method")
    request_id = message.get("id")
    if method in {"notifications/initialized", "notifications/cancelled"}:
        return None
    if method == "initialize":
        raw_params = message.get("params")
        params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
        result: Any = {
            "protocolVersion": params.get("protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "scout-mcp-server", "version": "0.1.0"},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": _visible_tools()}
    elif method == "tools/call":
        raw_params = message.get("params")
        params = raw_params if isinstance(raw_params, dict) else {}
        name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            arguments = {}
        result = _call_tool(name, arguments)
    else:
        if request_id is None:
            return None
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32601, "message": f"method not found: {method}"},
        }
    if request_id is None:
        return None
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="scout-mcp-server",
        description=(
            "Expose Scout as a read-only stdio MCP server by default; mutating tools "
            "require explicit opt-in."
        ),
    )
    parser.add_argument(
        "--allow-write",
        action="store_true",
        help=(
            "Also list/call mutating tools (case creation, run control, approval "
            "resolution, entity/relationship edits, benchmark runs). Off by default: "
            f"read-only surface only. Same as {ALLOW_WRITE_ENV}=1."
        ),
    )
    parser.add_argument(
        "--allow-unrestricted",
        action="store_true",
        help=(
            "Allow scout_start_run to use mode=unrestricted. Off by default: restricted "
            f"mode remains the only accepted mode. Same as {ALLOW_UNRESTRICTED_ENV}=1."
        ),
    )
    args = parser.parse_args(argv)
    if args.allow_write:
        os.environ[ALLOW_WRITE_ENV] = "1"
    if args.allow_unrestricted:
        os.environ[ALLOW_UNRESTRICTED_ENV] = "1"
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(message, dict):
                continue
            response = handle_message(message)
            if response is not None:
                sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
                sys.stdout.flush()
    finally:
        close_service()


if __name__ == "__main__":
    main()
