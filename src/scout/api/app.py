"""Scout AI local API and web UI server."""

from __future__ import annotations

import html
import os
import secrets
import shutil
import tempfile
import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any

from fastapi import Body, Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    Response,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool

from .. import __version__
from ..attachment_sandbox import sanitize_filename
from ..branch_ops import MergeConflictError
from ..dossier import format_dossier_markdown
from ..runtime.diagram import (
    LINK_CHART_SCHEMA,
    diagram_download_filename,
    render_link_chart_markdown,
    render_link_chart_mermaid,
    render_link_chart_svg,
)
from ..runtime.report import ReportBuilder
from ..runtime.service import ScoutService
from ..security.data_lock import DataDirectoryLockedError
from ..store.case_store import SCHEMA_VERSION
from ..store.models import ApprovalStatus, RunStatus
from ..streaming import (
    DEFAULT_EVENT_BATCH_LIMIT,
    DEFAULT_STREAM_TIMEOUT,
    TERMINAL_EVENT_TYPES,
    CaseEventHub,
    sse_event_stream,
    validate_stream_params,
)
from ..team import ActorContext, Role, role_allows
from ..tools.gateway import MCPServerConfig
from .models import (
    ApprovalResolveRequest,
    AttachmentAnalyzeRequest,
    CaseCreateRequest,
    DecisionRequest,
    EdgeDecisionRequest,
    EntityCreateRequest,
    EntityMergeRequest,
    EntityUpdateRequest,
    ForkRunRequest,
    IdentityProposeRequest,
    MCPTestRequest,
    MergeRunRequest,
    ProviderProfileSaveRequest,
    ProviderTestRequest,
    PruneRequest,
    RelationshipCreateRequest,
    RunCreateRequest,
    SteerRequest,
    TeamMemberCreate,
    TeamMemberUpdate,
    WatchlistCreateRequest,
    WatchlistUpdateRequest,
)
from .security_middleware import (
    BODY_SPOOL_SCOPE_KEY,
    BUNDLE_BODY_LIMIT,
    SecurityGuardMiddleware,
    SpooledRequestBody,
    _attachment_body_limit,
    allowed_hosts_from_env,
)

WEB_STATIC_DIR = Path(__file__).resolve().parent.parent / "web" / "static"
_OPTIONAL_BODY: Any = Body(default=None)
API_DOCS_ENV = "SCOUT_ENABLE_API_DOCS"
_TRUE_VALUES = {"1", "true", "yes", "on"}


def _api_docs_enabled() -> bool:
    return os.environ.get(API_DOCS_ENV, "").strip().lower() in _TRUE_VALUES


async def _read_limited_body(request: Request, limit: int) -> bytes:
    raw_length = request.headers.get("content-length")
    if raw_length is not None:
        try:
            declared = int(raw_length)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="invalid Content-Length header") from exc
        if declared < 0:
            raise HTTPException(status_code=400, detail="invalid Content-Length header")
        if declared > limit:
            raise HTTPException(status_code=413, detail=f"request body exceeds {limit} byte limit")
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > limit:
            raise HTTPException(status_code=413, detail=f"request body exceeds {limit} byte limit")
        chunks.append(chunk)
    if not chunks:
        return b""
    if len(chunks) == 1:
        return chunks[0]
    return b"".join(chunks)


_TERMINAL_RUN_STATUSES: frozenset[RunStatus] = frozenset(
    {RunStatus.COMPLETED, RunStatus.FAILED, RunStatus.CANCELLED}
)


class _CaseStreamHub:
    """Per-case SSE coordinator shared by concurrent stream clients."""

    def __init__(self, store: Any, *, acquire_pin: bool = True) -> None:
        self.store = store
        self._closed = False
        self._close_lock = threading.Lock()
        if acquire_pin:
            store.acquire_pin()
        try:
            self.events = CaseEventHub(
                event_version=store.event_version,
                subscribe=store.subscribe_events,
            )
        except BaseException:
            if acquire_pin:
                store.release_pin()
            raise
        self.clients = 0
        self._terminal_cache: dict[
            tuple[str, int],
            tuple[RunStatus | None, bool],
        ] = {}
        self._terminal_lock = threading.Lock()

    async def fetch_events(
        self,
        after_seq: int,
        run_id: str | None,
    ) -> list[Any]:
        result: list[Any] = await run_in_threadpool(
            self.store.list_events,
            after_seq=after_seq,
            run_id=run_id,
            limit=DEFAULT_EVENT_BATCH_LIMIT,
        )
        return result

    async def terminal_check(self, run_id: str) -> bool:
        result: bool = await run_in_threadpool(self._terminal_check_sync, run_id)
        return result

    def _terminal_check_sync(self, run_id: str) -> bool:
        with self._terminal_lock:
            version = self.events.current_version()
            key = (run_id, version)
            cached = self._terminal_cache.get(key)
            if cached is not None:
                return cached[0] in _TERMINAL_RUN_STATUSES and cached[1]
            run = self.store.get_run(run_id)
            status = run.status if run is not None else None
            if status not in _TERMINAL_RUN_STATUSES:
                self._remember_terminal(key, (status, False))
                return False
            found = self.store.has_terminal_event_for_run(
                run_id,
                TERMINAL_EVENT_TYPES,
            )
            result = (status, bool(found))
            self._remember_terminal(key, result)
            return result[1]

    def _remember_terminal(
        self,
        key: tuple[str, int],
        result: tuple[RunStatus | None, bool],
    ) -> None:
        self._terminal_cache[key] = result
        if len(self._terminal_cache) > 128:
            for old_key in list(self._terminal_cache)[: len(self._terminal_cache) - 64]:
                self._terminal_cache.pop(old_key, None)

    def close(self) -> None:
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
        try:
            self.events.close()
        finally:
            self.store.release_pin()


async def _spool_limited_body(request: Request, limit: int) -> tuple[Path, int, bool]:
    """Stream a request body into a private temp file with a hard size limit.

    Returns ``(path, size, owned)``. When the security middleware already
    spilled the same request to disk, its spool file is reused directly instead
    of copying the payload a second time.
    """

    raw_length = request.headers.get("content-length")
    if raw_length is not None:
        try:
            declared = int(raw_length)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="invalid Content-Length header") from exc
        if declared < 0:
            raise HTTPException(status_code=400, detail="invalid Content-Length header")
        if declared > limit:
            raise HTTPException(status_code=413, detail=f"request body exceeds {limit} byte limit")
    spooled = request.scope.get(BODY_SPOOL_SCOPE_KEY)
    if isinstance(spooled, SpooledRequestBody):
        if spooled.size > limit:
            raise HTTPException(status_code=413, detail=f"request body exceeds {limit} byte limit")
        if spooled.path.exists():
            return spooled.path, spooled.size, False
    fd, tmp_name = tempfile.mkstemp(prefix="scout-upload-")
    tmp_path = Path(tmp_name)
    total = 0
    try:
        with os.fdopen(fd, "wb") as handle:
            async for chunk in request.stream():
                if not chunk:
                    continue
                total += len(chunk)
                if total > limit:
                    raise HTTPException(
                        status_code=413, detail=f"request body exceeds {limit} byte limit"
                    )
                handle.write(chunk)
            handle.flush()
    except BaseException:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise
    return tmp_path, total, True


def _service_from_request(request: Request) -> ScoutService:
    service_obj: ScoutService = request.app.state.service
    return service_obj


def require_token(
    request: Request,
    x_scout_token: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
) -> ActorContext:
    supplied = x_scout_token or ""
    if not supplied and authorization and authorization.lower().startswith("bearer "):
        supplied = authorization[7:].strip()
    current = _service_from_request(request)
    actor = current.team.authenticate(supplied)
    if actor is None:
        raise HTTPException(status_code=401, detail="invalid or missing local API token")
    request.state.actor = actor
    return actor


def _check_role(actor: ActorContext, minimum: Role) -> ActorContext:
    if not role_allows(actor.role, minimum):
        raise HTTPException(
            status_code=403,
            detail=f"requires {minimum.value} role",
        )
    return actor


def require_analyst(
    actor: Annotated[ActorContext, Depends(require_token)],
) -> ActorContext:
    return _check_role(actor, Role.ANALYST)


def require_admin(
    actor: Annotated[ActorContext, Depends(require_token)],
) -> ActorContext:
    return _check_role(actor, Role.ADMIN)


def _reinitialize_service_after_restore(service_obj: ScoutService) -> None:
    """Compatibility wrapper around the service restore lifecycle hooks."""

    service_obj.finish_restore()


def create_app(service: ScoutService | None = None) -> FastAPI:
    svc = service or ScoutService()
    owns_service = service is None

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            if owns_service:
                svc.close()

    allowed_hosts_from_env()
    docs_enabled = _api_docs_enabled()
    app = FastAPI(
        title="Scout AI Local API",
        version=__version__,
        description="Local-first, auditable agentic OSINT harness API.",
        lifespan=lifespan,
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )
    app.state.service = svc
    stream_hubs: dict[tuple[str, int], _CaseStreamHub] = {}
    stream_hubs_lock = threading.Lock()
    app.add_middleware(SecurityGuardMiddleware)

    @app.exception_handler(KeyError)
    async def _key_error(_: Request, exc: KeyError) -> JSONResponse:
        detail = str(exc.args[0]) if exc.args else "not found"
        return JSONResponse(status_code=404, content={"detail": detail})

    @app.exception_handler(ValueError)
    async def _value_error(_: Request, exc: ValueError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.exception_handler(MergeConflictError)
    async def _merge_conflict(_: Request, exc: MergeConflictError) -> JSONResponse:
        return JSONResponse(
            status_code=409,
            content={"detail": str(exc), "conflicts": exc.conflicts},
        )

    @app.exception_handler(FileNotFoundError)
    async def _file_error(_: Request, exc: FileNotFoundError) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    @app.exception_handler(DataDirectoryLockedError)
    async def _data_directory_locked(_: Request, exc: DataDirectoryLockedError) -> JSONResponse:
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @app.exception_handler(RuntimeError)
    async def _runtime_error(_: Request, exc: RuntimeError) -> JSONResponse:
        detail = str(exc) or "Scout service is unavailable"
        status_code = 409 if "already in progress" in detail.lower() else 503
        return JSONResponse(status_code=status_code, content={"detail": detail})

    def current_service(request: Request) -> ScoutService:
        return _service_from_request(request)

    @app.middleware("http")
    async def audit_middleware(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        if request.url.path.startswith("/api/") and request.method not in {
            "GET",
            "HEAD",
            "OPTIONS",
        }:
            try:
                actor = getattr(request.state, "actor", None)
                actor_id = getattr(actor, "id", None)
                actor_role = getattr(actor, "role", None)
                current_service(request).diagnostics.log(
                    "info",
                    "api_mutation",
                    method=request.method,
                    path=request.url.path,
                    status=response.status_code,
                    actor_id=actor_id,
                    actor_role=actor_role.value if actor_role is not None else None,
                )
            except Exception:
                pass
        return response

    index_template: str | None = None
    index_path = WEB_STATIC_DIR / "index.html"
    try:
        if index_path.exists():
            index_template = index_path.read_text(encoding="utf-8")
    except OSError:
        index_template = None

    def render_index(request: Request) -> HTMLResponse:
        if index_template is None:
            return HTMLResponse(
                "<h1>Scout AI</h1><p>Web UI assets are missing.</p>", status_code=404
            )
        token = current_service(request).token
        nonce = secrets.token_urlsafe(18)
        content = index_template.replace("__SCOUT_TOKEN__", html.escape(token, quote=True)).replace(
            "__SCOUT_NONCE__", nonce
        )
        csp = (
            "default-src 'self'; "
            f"script-src 'self' 'nonce-{nonce}'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; "
            "connect-src 'self'; "
            "font-src 'self'; "
            "object-src 'none'; "
            "base-uri 'none'; "
            "form-action 'self'; "
            "frame-ancestors 'none'"
        )
        return HTMLResponse(
            content,
            headers={
                "Cache-Control": "no-store",
                "Content-Security-Policy": csp,
            },
        )

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request) -> HTMLResponse:
        return render_index(request)

    if WEB_STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=WEB_STATIC_DIR), name="static")

    @app.get("/api/health")
    def health(request: Request) -> JSONResponse:
        svc = current_service(request)
        writable = svc.data_dir.is_dir() and os.access(svc.data_dir, os.W_OK)
        with svc._restore_cond:
            available = not svc._closed and not svc._stopping.is_set() and not svc._restoring
        ready = bool(writable and available)
        payload = {
            "status": "ok" if ready else "degraded",
            "ready": ready,
            "service": "scout-local-api",
            "version": __version__,
            "schema_version": SCHEMA_VERSION,
        }
        return JSONResponse(status_code=200 if ready else 503, content=payload)

    @app.get("/api/search", dependencies=[Depends(require_token)])
    def search(
        request: Request,
        q: str = "",
        case_id: str | None = None,
        limit: int = 30,
        offset: int = 0,
    ) -> dict[str, Any]:
        return current_service(request).search(
            query=q,
            case_id=case_id,
            limit=limit,
            offset=offset,
        )

    @app.get("/api/classify", dependencies=[Depends(require_token)])
    def classify_target(
        request: Request,
        value: str,
        override: str | None = None,
    ) -> dict[str, Any]:
        return current_service(request).classify_target(value, override=override)

    @app.get("/api/media", dependencies=[Depends(require_token)])
    def get_media(
        request: Request,
        url: str,
        case_id: str | None = None,
        evidence_id: str | None = None,
    ) -> Response:
        result = current_service(request).fetch_media(
            url,
            case_id=case_id,
            evidence_id=evidence_id,
        )
        return Response(
            content=result.content,
            media_type=result.content_type,
            headers={
                "Cache-Control": "private, max-age=3600",
                "Content-Disposition": "inline",
                "Content-Security-Policy": "default-src 'none'; sandbox",
                "X-Content-Type-Options": "nosniff",
                "ETag": f'"{result.sha256}"',
                "X-Scout-Media-Cache": "hit" if result.from_cache else "miss",
            },
        )

    @app.get("/api/config", dependencies=[Depends(require_admin)])
    def get_config(request: Request) -> dict[str, Any]:
        return current_service(request).get_config()

    @app.get("/api/diagnostics", dependencies=[Depends(require_admin)])
    def get_diagnostics(request: Request) -> dict[str, Any]:
        return current_service(request).get_diagnostics()

    @app.get("/api/me")
    def get_me(
        actor: Annotated[ActorContext, Depends(require_token)],
    ) -> dict[str, Any]:
        return actor.model_dump(mode="json")

    # --------------------------------------------------------------------- MCP

    @app.get("/api/mcp/config", dependencies=[Depends(require_admin)])
    def get_mcp_config(request: Request) -> dict[str, Any]:
        return current_service(request).get_mcp_config()

    @app.post("/api/mcp/servers")
    def save_mcp_server(
        body: MCPServerConfig,
        request: Request,
        _: Annotated[ActorContext, Depends(require_admin)],
    ) -> dict[str, Any]:
        return current_service(request).save_mcp_server(body)

    @app.put("/api/mcp/servers/{server_id}")
    def update_mcp_server(
        server_id: str,
        body: MCPServerConfig,
        request: Request,
        _: Annotated[ActorContext, Depends(require_admin)],
    ) -> dict[str, Any]:
        if body.id != server_id:
            raise ValueError("server id in body must match path")
        return current_service(request).save_mcp_server(body)

    @app.delete("/api/mcp/servers/{server_id}")
    def delete_mcp_server(
        server_id: str,
        request: Request,
        _: Annotated[ActorContext, Depends(require_admin)],
    ) -> dict[str, Any]:
        return current_service(request).delete_mcp_server(server_id)

    @app.post("/api/mcp/test")
    def test_mcp_server(
        body: MCPTestRequest,
        request: Request,
        _: Annotated[ActorContext, Depends(require_admin)],
    ) -> dict[str, Any]:
        return current_service(request).test_mcp_server(
            config=body.config, server_id=body.server_id
        )

    @app.post("/api/mcp/reload")
    def reload_mcp(
        request: Request,
        _: Annotated[ActorContext, Depends(require_admin)],
    ) -> dict[str, Any]:
        return current_service(request).reload_gateway()

    @app.get("/api/opencode/go/models", dependencies=[Depends(require_token)])
    def list_opencode_go_models(request: Request) -> dict[str, Any]:
        return current_service(request).list_opencode_go_models()

    # ------------------------------------------------------------------ skills

    @app.get("/api/skills", dependencies=[Depends(require_token)])
    def list_skills(request: Request) -> dict[str, Any]:
        return current_service(request).list_skills()

    @app.get("/api/skills/{skill_id}", dependencies=[Depends(require_token)])
    def get_skill(
        skill_id: str,
        request: Request,
        format: str = "json",
    ) -> Response:
        payload = current_service(request).get_skill(skill_id, format=format)
        if isinstance(payload, str):
            return PlainTextResponse(payload, media_type="text/markdown; charset=utf-8")
        return JSONResponse(content=payload)

    # --------------------------------------------------------------- providers

    @app.get("/api/providers", dependencies=[Depends(require_token)])
    def list_providers(request: Request) -> dict[str, Any]:
        return current_service(request).list_provider_profiles()

    @app.post("/api/providers")
    def save_provider(
        body: ProviderProfileSaveRequest,
        request: Request,
        _: Annotated[ActorContext, Depends(require_admin)],
    ) -> dict[str, Any]:
        return current_service(request).save_provider_profile(
            body.profile,
            api_key=body.api_key,
            set_default=body.set_default,
        )

    @app.put("/api/providers/{profile_id}")
    def update_provider(
        profile_id: str,
        body: ProviderProfileSaveRequest,
        request: Request,
        _: Annotated[ActorContext, Depends(require_admin)],
    ) -> dict[str, Any]:
        if body.profile.id != profile_id:
            raise ValueError("provider profile id in body must match path")
        return current_service(request).save_provider_profile(
            body.profile,
            api_key=body.api_key,
            set_default=body.set_default,
        )

    @app.delete("/api/providers/{profile_id}")
    def delete_provider(
        profile_id: str,
        request: Request,
        _: Annotated[ActorContext, Depends(require_admin)],
    ) -> dict[str, Any]:
        return current_service(request).delete_provider_profile(profile_id)

    @app.get(
        "/api/providers/{profile_id}/models",
        dependencies=[Depends(require_analyst)],
    )
    def list_provider_models(profile_id: str, request: Request) -> dict[str, Any]:
        return current_service(request).list_provider_models(profile_id)

    @app.post("/api/providers/{profile_id}/default")
    def set_default_provider(
        profile_id: str,
        request: Request,
        _: Annotated[ActorContext, Depends(require_admin)],
    ) -> dict[str, Any]:
        return current_service(request).set_default_provider_profile(profile_id)

    @app.post("/api/providers/test")
    def test_provider(
        body: ProviderTestRequest,
        request: Request,
        _: Annotated[ActorContext, Depends(require_admin)],
    ) -> dict[str, Any]:
        return current_service(request).test_provider_profile(
            profile_id=body.profile_id,
            profile=body.profile,
            api_key=body.api_key,
        )

    # -------------------------------------------------------------------- team

    @app.get("/api/team", dependencies=[Depends(require_admin)])
    def list_team(request: Request) -> dict[str, Any]:
        return {"members": current_service(request).team.list_members()}

    @app.post("/api/team/members")
    def add_team_member(
        body: TeamMemberCreate,
        request: Request,
        actor: Annotated[ActorContext, Depends(require_admin)],
    ) -> dict[str, Any]:
        service_obj = current_service(request)
        member, token = service_obj.add_team_member(body.name, body.role)
        service_obj.diagnostics.log(
            "info",
            "team_member_added",
            actor_id=actor.id,
            member_id=member["id"],
            role=member["role"],
        )
        return {"member": member, "token": token}

    @app.patch("/api/team/members/{member_id}")
    def update_team_member(
        member_id: str,
        body: TeamMemberUpdate,
        request: Request,
        actor: Annotated[ActorContext, Depends(require_admin)],
    ) -> dict[str, Any]:
        service_obj = current_service(request)
        member = service_obj.update_team_member(member_id, body.role)
        service_obj.diagnostics.log(
            "info",
            "team_member_updated",
            actor_id=actor.id,
            member_id=member_id,
            role=member["role"],
        )
        return {"member": member}

    @app.delete("/api/team/members/{member_id}")
    def delete_team_member(
        member_id: str,
        request: Request,
        actor: Annotated[ActorContext, Depends(require_admin)],
    ) -> dict[str, Any]:
        service_obj = current_service(request)
        service_obj.delete_team_member(member_id)
        service_obj.diagnostics.log(
            "info",
            "team_member_removed",
            actor_id=actor.id,
            member_id=member_id,
        )
        return {"removed": member_id}

    # ------------------------------------------------------------------- cases

    @app.get("/api/cases", dependencies=[Depends(require_token)])
    def list_cases(
        request: Request,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> Any:
        service_obj = current_service(request)
        if limit is None and cursor is None:
            return [case.model_dump(mode="json") for case in service_obj.list_cases()]
        return service_obj.list_cases_page(limit=limit, cursor=cursor)

    @app.post("/api/cases", dependencies=[Depends(require_analyst)])
    def create_case(body: CaseCreateRequest, request: Request) -> dict[str, Any]:
        case = current_service(request).create_case(
            title=body.title,
            question=body.question,
            selector=body.selector,
            scope=body.scope,
            authorization=body.authorization,
            retention_ttl_days=body.retention_ttl_days,
        )
        return case.model_dump(mode="json")

    @app.post("/api/cases/import", dependencies=[Depends(require_admin)])
    async def import_case(request: Request) -> dict[str, Any]:
        upload_path, upload_size, owns_upload = await _spool_limited_body(
            request, BUNDLE_BODY_LIMIT
        )
        try:
            if upload_size == 0:
                raise ValueError("empty case bundle body")
            service_obj = current_service(request)

            def _import_guarded() -> Any:
                with service_obj._mutation_guard():
                    return service_obj.import_case(upload_path)

            case = await run_in_threadpool(_import_guarded)
            payload: dict[str, Any] = case.model_dump(mode="json")
            return payload
        finally:
            if owns_upload:
                try:
                    upload_path.unlink()
                except OSError:
                    pass

    @app.get("/api/cases/{case_id}", dependencies=[Depends(require_token)])
    def get_case(case_id: str, request: Request) -> dict[str, Any]:
        return current_service(request).get_case(case_id).model_dump(mode="json")

    @app.get("/api/cases/{case_id}/map", dependencies=[Depends(require_token)])
    def get_map(
        case_id: str,
        request: Request,
        branch_id: str | None = None,
    ) -> dict[str, Any]:
        return (
            current_service(request).get_map(case_id, branch_id=branch_id).model_dump(mode="json")
        )

    @app.get("/api/cases/{case_id}/dossier", dependencies=[Depends(require_token)])
    def get_dossier(
        case_id: str,
        request: Request,
        branch_id: str | None = None,
        format: str = "json",
    ) -> Response:
        dossier = current_service(request).build_dossier(case_id, branch_id=branch_id)
        if format in {"markdown", "md"}:
            return PlainTextResponse(
                format_dossier_markdown(dossier), media_type="text/markdown; charset=utf-8"
            )
        if format != "json":
            raise ValueError(f"unknown dossier format: {format}")
        return JSONResponse(content=dossier)

    @app.get("/api/cases/{case_id}/diagram", dependencies=[Depends(require_token)])
    def get_diagram(
        case_id: str,
        request: Request,
        format: str = "json",
        branch_id: str | None = None,
    ) -> Response:
        chart = current_service(request).build_link_chart(case_id, branch_id=branch_id)
        fmt = format.lower()
        if fmt in {"markdown", "md"}:
            return PlainTextResponse(
                render_link_chart_markdown(chart),
                media_type="text/markdown; charset=utf-8",
            )
        if fmt == "mermaid":
            return PlainTextResponse(
                render_link_chart_mermaid(chart),
                media_type="text/plain; charset=utf-8",
            )
        if fmt == "svg":
            return Response(
                content=render_link_chart_svg(chart),
                media_type="image/svg+xml; charset=utf-8",
                headers={
                    "Content-Disposition": (
                        f'inline; filename="{diagram_download_filename(case_id, "svg")}"'
                    ),
                    "Content-Security-Policy": (
                        "default-src 'none'; img-src http: https:; "
                        "style-src 'unsafe-inline'; sandbox"
                    ),
                    "Cache-Control": "no-store",
                },
            )
        if fmt != "json":
            raise ValueError(f"unknown diagram format: {format}")
        chart["renderers"] = {
            "markdown": f"/api/cases/{case_id}/diagram?format=markdown",
            "mermaid": f"/api/cases/{case_id}/diagram?format=mermaid",
            "svg": f"/api/cases/{case_id}/diagram?format=svg",
            "schema": LINK_CHART_SCHEMA,
        }
        return JSONResponse(content=chart)

    @app.post("/api/cases/{case_id}/entities")
    def create_entity(
        case_id: str,
        body: EntityCreateRequest,
        request: Request,
        actor: Annotated[ActorContext, Depends(require_analyst)],
    ) -> dict[str, Any]:
        return current_service(request).add_entity(
            case_id,
            name=body.name,
            entity_type=body.entity_type,
            identifiers=list(body.identifiers),
            notes=body.notes,
            attributes=dict(body.attributes),
            username=body.username,
            email=body.email,
            phone=body.phone,
            organization=body.organization,
            location=body.location,
            profile_url=body.profile_url,
            photo_url=body.photo_url,
            avatar_url=body.avatar_url,
            platforms=list(body.platforms),
            status=body.status,
            confidence=body.confidence,
            evidence_ids=list(body.evidence_ids),
            platform_evidence={key: list(values) for key, values in body.platform_evidence.items()},
            operator=actor.id,
        )

    @app.post("/api/cases/{case_id}/entities/merge")
    def merge_entities(
        case_id: str,
        body: EntityMergeRequest,
        request: Request,
        actor: Annotated[ActorContext, Depends(require_analyst)],
    ) -> dict[str, Any]:
        return current_service(request).merge_entities(
            case_id,
            target_id=body.target_id,
            source_ids=list(body.source_ids),
            source_id=body.source_id,
            operator=actor.id,
        )

    @app.patch("/api/cases/{case_id}/entities/{entity_id}")
    def update_entity(
        case_id: str,
        entity_id: str,
        body: EntityUpdateRequest,
        request: Request,
        actor: Annotated[ActorContext, Depends(require_analyst)],
    ) -> dict[str, Any]:
        return current_service(request).update_entity(
            case_id,
            entity_id,
            updates=body.model_dump(exclude_unset=True),
            operator=actor.id,
        )

    @app.post("/api/cases/{case_id}/entities/{entity_id}/avatar-hash")
    def compute_entity_avatar_hash(
        case_id: str,
        entity_id: str,
        request: Request,
        actor: Annotated[ActorContext, Depends(require_analyst)],
    ) -> dict[str, Any]:
        return current_service(request).compute_entity_avatar_hash(
            case_id,
            entity_id,
            operator=actor.id,
        )

    @app.delete("/api/cases/{case_id}/entities/{entity_id}")
    def delete_entity(
        case_id: str,
        entity_id: str,
        request: Request,
        actor: Annotated[ActorContext, Depends(require_analyst)],
    ) -> dict[str, Any]:
        return current_service(request).delete_entity(
            case_id,
            entity_id,
            operator=actor.id,
        )

    @app.post("/api/cases/{case_id}/relationships")
    def create_relationship(
        case_id: str,
        body: RelationshipCreateRequest,
        request: Request,
        actor: Annotated[ActorContext, Depends(require_analyst)],
    ) -> dict[str, Any]:
        return current_service(request).add_relationship(
            case_id,
            source_id=body.source_id,
            target_id=body.target_id,
            kind=body.kind,
            note=body.note,
            evidence_ids=list(body.evidence_ids),
            confidence=body.confidence,
            operator=actor.id,
        )

    @app.get("/api/cases/{case_id}/diagnostics", dependencies=[Depends(require_token)])
    def get_case_diagnostics(case_id: str, request: Request) -> dict[str, Any]:
        return current_service(request).get_case_diagnostics(case_id)

    @app.get(
        "/api/cases/{case_id}/events/stream",
        dependencies=[Depends(require_token)],
    )
    async def stream_case_events(
        case_id: str,
        request: Request,
        after_seq: int = 0,
        run_id: str | None = None,
        timeout_seconds: float = DEFAULT_STREAM_TIMEOUT,
    ) -> StreamingResponse:
        service_obj = current_service(request)
        validate_stream_params(after_seq=after_seq, timeout_seconds=timeout_seconds)
        if run_id is not None:
            await run_in_threadpool(service_obj.get_run, case_id, run_id)
        store = await run_in_threadpool(lambda: service_obj.manager.acquire_store(case_id))
        created_hub = False
        try:
            hub_key = (case_id, id(store))
            with stream_hubs_lock:
                hub = stream_hubs.get(hub_key)
                if hub is None:
                    # Transfers the acquired pin ownership to the shared hub.
                    hub = _CaseStreamHub(store, acquire_pin=False)
                    stream_hubs[hub_key] = hub
                    created_hub = True
                hub.clients += 1
        except BaseException:
            store.release_pin()
            raise
        if not created_hub:
            # The existing hub already owns its own pin.
            store.release_pin()

        async def fetch_events(after: int, requested_run_id: str | None) -> list[Any]:
            if service_obj.stopping or service_obj.closed:
                return []
            try:
                return await hub.fetch_events(after, requested_run_id)
            except RuntimeError:
                if service_obj.stopping or service_obj.closed:
                    return []
                raise

        async def terminal_check() -> bool:
            if run_id is None:
                return False
            if service_obj.stopping or service_obj.closed:
                return True
            try:
                return await hub.terminal_check(run_id)
            except RuntimeError:
                if service_obj.stopping or service_obj.closed:
                    return True
                raise

        async def disconnected() -> bool:
            if service_obj.stopping or service_obj.closed:
                return True
            return await request.is_disconnected()

        async def wait_for_change(version: int, wait_seconds: float) -> None:
            await hub.events.wait_for_change(
                version,
                wait_seconds,
                stop_check=lambda: service_obj.stopping or service_obj.closed,
            )

        generator = sse_event_stream(
            fetch_events,
            after_seq=after_seq,
            run_id=run_id,
            timeout_seconds=timeout_seconds,
            terminal_check=terminal_check,
            event_version=hub.events.current_version,
            wait_for_change=wait_for_change,
            batch_limit=DEFAULT_EVENT_BATCH_LIMIT,
            disconnected=disconnected,
        )

        async def event_generator() -> AsyncIterator[str]:
            try:
                async for frame in generator:
                    yield frame
            finally:
                with stream_hubs_lock:
                    hub.clients = max(0, hub.clients - 1)
                    remove_hub = hub.clients == 0
                    if remove_hub and stream_hubs.get(hub_key) is hub:
                        stream_hubs.pop(hub_key, None)
                if remove_hub:
                    hub.close()

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    @app.get("/api/cases/{case_id}/events", dependencies=[Depends(require_token)])
    def get_case_events(
        case_id: str,
        request: Request,
        after_seq: int = 0,
        limit: int | None = None,
    ) -> Any:
        return current_service(request).get_case_events(
            case_id,
            after_seq=after_seq,
            limit=limit,
        )

    @app.get("/api/cases/{case_id}/evidence", dependencies=[Depends(require_token)])
    def list_evidence(
        case_id: str,
        request: Request,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> Any:
        service_obj = current_service(request)
        if limit is None and cursor is None:
            return service_obj.list_evidence_details(case_id)
        return service_obj.list_evidence_details_page(case_id, limit=limit, cursor=cursor)

    @app.get(
        "/api/cases/{case_id}/evidence/{evidence_id}",
        dependencies=[Depends(require_token)],
    )
    def get_evidence_detail(case_id: str, evidence_id: str, request: Request) -> dict[str, Any]:
        return current_service(request).get_evidence_detail(case_id, evidence_id)

    @app.get(
        "/api/cases/{case_id}/evidence/{evidence_id}/raw",
        dependencies=[Depends(require_token)],
    )
    def get_evidence_raw(case_id: str, evidence_id: str, request: Request) -> Response:
        service_obj = current_service(request)
        store = service_obj.manager.get_store(case_id)
        record = store.get_evidence(evidence_id)
        if record is None:
            raise KeyError(f"evidence not found: {evidence_id}")
        blob_path = store.blobs.verified_path(record.blob_ref)
        safe_name = sanitize_filename(evidence_id).replace('"', "")
        return FileResponse(
            blob_path,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="evidence-{safe_name}.bin"',
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'none'; sandbox",
                "Cache-Control": "no-store",
            },
        )

    # -------------------------------------------------------------- attachments

    @app.post("/api/cases/{case_id}/attachments")
    async def add_attachment(
        case_id: str,
        filename: str,
        request: Request,
        actor: Annotated[ActorContext, Depends(require_analyst)],
        source: str | None = None,
    ) -> dict[str, Any]:
        upload_path, _upload_size, owns_upload = await _spool_limited_body(
            request, _attachment_body_limit()
        )
        try:
            service_obj = current_service(request)
            record = await run_in_threadpool(
                service_obj.add_attachment,
                case_id,
                filename,
                upload_path,
                source=source,
                operator=actor.id,
            )
            return record.model_dump(mode="json")
        finally:
            if owns_upload:
                try:
                    upload_path.unlink()
                except OSError:
                    pass

    @app.get("/api/cases/{case_id}/attachments", dependencies=[Depends(require_token)])
    def list_attachments(case_id: str, request: Request) -> list[dict[str, Any]]:
        return [
            record.model_dump(mode="json")
            for record in current_service(request).list_attachments(case_id)
        ]

    @app.get(
        "/api/cases/{case_id}/attachments/{attachment_id}",
        dependencies=[Depends(require_token)],
    )
    def get_attachment(case_id: str, attachment_id: str, request: Request) -> dict[str, Any]:
        return (
            current_service(request).get_attachment(case_id, attachment_id).model_dump(mode="json")
        )

    @app.get(
        "/api/cases/{case_id}/attachments/{attachment_id}/raw",
        dependencies=[Depends(require_token)],
    )
    def get_attachment_raw(case_id: str, attachment_id: str, request: Request) -> Response:
        service_obj = current_service(request)
        store = service_obj.manager.get_store(case_id)
        record = store.get_attachment(attachment_id)
        if record is None:
            raise KeyError(f"attachment not found: {attachment_id}")
        blob_path = store.blobs.verified_path(record.blob_ref)
        safe_name = sanitize_filename(record.filename).replace('"', "")
        return FileResponse(
            blob_path,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_name}"',
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "sandbox",
            },
        )

    @app.post("/api/cases/{case_id}/attachments/{attachment_id}/analyze")
    def analyze_attachment_route(
        case_id: str,
        attachment_id: str,
        body: AttachmentAnalyzeRequest,
        request: Request,
        actor: Annotated[ActorContext, Depends(require_analyst)],
    ) -> dict[str, Any]:
        return current_service(request).analyze_attachment(
            case_id,
            attachment_id,
            sandbox_mode=body.sandbox,
            command=body.command,
            timeout_seconds=body.timeout_seconds,
            operator=actor.id,
        )

    # -------------------------------------------------------------------- runs

    @app.get("/api/cases/{case_id}/runs", dependencies=[Depends(require_token)])
    def list_runs(
        case_id: str,
        request: Request,
        limit: int | None = None,
        cursor: str | None = None,
        include_checkpoint: bool = True,
    ) -> Any:
        service_obj = current_service(request)
        if limit is None and cursor is None:
            return [
                service_obj.serialize_run(run, include_checkpoint=include_checkpoint)
                for run in service_obj.list_runs(case_id)
            ]
        return service_obj.list_runs_page(
            case_id,
            limit=limit,
            cursor=cursor,
            include_checkpoint=include_checkpoint,
        )

    @app.post("/api/cases/{case_id}/runs", dependencies=[Depends(require_analyst)])
    def create_run(case_id: str, body: RunCreateRequest, request: Request) -> dict[str, Any]:
        run = current_service(request).start_run(
            case_id,
            mode=body.mode,
            playbook=body.playbook,
            max_steps=body.max_steps,
            rules=body.rules,
            budget=body.budget,
            provider_profile=body.provider_profile,
            model=body.model,
            message=body.message,
            background=True,
        )
        return run.model_dump(mode="json")

    @app.get("/api/cases/{case_id}/runs/{run_id}", dependencies=[Depends(require_token)])
    def get_run(case_id: str, run_id: str, request: Request) -> dict[str, Any]:
        return current_service(request).get_run(case_id, run_id).model_dump(mode="json")

    @app.get(
        "/api/cases/{case_id}/runs/{run_id}/events",
        dependencies=[Depends(require_token)],
    )
    def get_run_events(
        case_id: str,
        run_id: str,
        request: Request,
        after_seq: int = 0,
        limit: int | None = None,
    ) -> Any:
        return current_service(request).get_run_events(
            case_id,
            run_id,
            after_seq=after_seq,
            limit=limit,
        )

    @app.post(
        "/api/cases/{case_id}/runs/{run_id}/pause",
        dependencies=[Depends(require_analyst)],
    )
    def pause_run(case_id: str, run_id: str, request: Request) -> dict[str, Any]:
        return current_service(request).pause_run(case_id, run_id).model_dump(mode="json")

    @app.post(
        "/api/cases/{case_id}/runs/{run_id}/cancel",
        dependencies=[Depends(require_analyst)],
    )
    def cancel_run(case_id: str, run_id: str, request: Request) -> dict[str, Any]:
        return current_service(request).cancel_run(case_id, run_id).model_dump(mode="json")

    @app.post(
        "/api/cases/{case_id}/runs/{run_id}/resume",
        dependencies=[Depends(require_analyst)],
    )
    def resume_run(case_id: str, run_id: str, request: Request) -> dict[str, Any]:
        return (
            current_service(request)
            .resume_run(case_id, run_id, background=True)
            .model_dump(mode="json")
        )

    @app.post("/api/cases/{case_id}/runs/{run_id}/steer")
    def steer_run(
        case_id: str,
        run_id: str,
        body: SteerRequest,
        request: Request,
        actor: Annotated[ActorContext, Depends(require_analyst)],
    ) -> dict[str, Any]:
        return (
            current_service(request)
            .steer_run(case_id, run_id, body.note, operator=actor.id)
            .model_dump(mode="json")
        )

    @app.post("/api/cases/{case_id}/runs/{run_id}/fork")
    def fork_run(
        case_id: str,
        run_id: str,
        body: ForkRunRequest,
        request: Request,
        _: Annotated[ActorContext, Depends(require_analyst)],
    ) -> dict[str, Any]:
        return (
            current_service(request)
            .fork_run(
                case_id,
                run_id,
                mode=body.mode,
                playbook=body.playbook,
                max_steps=body.max_steps,
                budget=body.budget,
                provider_profile=body.provider_profile,
            )
            .model_dump(mode="json")
        )

    @app.post("/api/cases/{case_id}/runs/{run_id}/merge")
    def merge_run(
        case_id: str,
        run_id: str,
        request: Request,
        actor: Annotated[ActorContext, Depends(require_analyst)],
        body: MergeRunRequest | None = _OPTIONAL_BODY,
    ) -> dict[str, Any]:
        payload = body or MergeRunRequest()
        return current_service(request).merge_run(
            case_id,
            run_id,
            node_ids=payload.node_ids,
            edge_ids=payload.edge_ids,
            conflict_policy=payload.conflict_policy,
            operator=actor.id,
        )

    @app.post(
        "/api/cases/{case_id}/runs/{run_id}/replay",
        dependencies=[Depends(require_token)],
    )
    def replay_run(case_id: str, run_id: str, request: Request) -> dict[str, Any]:
        return current_service(request).replay_run(case_id, run_id)

    @app.get(
        "/api/cases/{case_id}/runs/{run_a}/diff/{run_b}",
        dependencies=[Depends(require_token)],
    )
    def diff_runs(case_id: str, run_a: str, run_b: str, request: Request) -> dict[str, Any]:
        return current_service(request).diff_runs(case_id, run_a, run_b)

    # --------------------------------------------------------------- approvals

    @app.get("/api/cases/{case_id}/approvals", dependencies=[Depends(require_token)])
    def list_approvals(
        case_id: str,
        request: Request,
        status: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> Any:
        approval_status: ApprovalStatus | None = None
        if status is not None:
            try:
                approval_status = ApprovalStatus(status)
            except ValueError as exc:
                raise ValueError(f"unknown approval status: {status}") from exc
        service_obj = current_service(request)
        if limit is None and cursor is None:
            return [
                item.model_dump(mode="json")
                for item in service_obj.list_approvals(case_id, status=approval_status)
            ]
        return service_obj.list_approvals_page(
            case_id,
            status=approval_status,
            limit=limit,
            cursor=cursor,
        )

    @app.post("/api/cases/{case_id}/approvals/{approval_id}")
    def resolve_approval(
        case_id: str,
        approval_id: str,
        body: ApprovalResolveRequest,
        request: Request,
        actor: Annotated[ActorContext, Depends(require_analyst)],
    ) -> dict[str, Any]:
        return current_service(request).resolve_approval(
            case_id,
            approval_id,
            approved=body.approved,
            note=body.note,
            background=True,
            operator=actor.id,
        )

    # --------------------------------------------------------------- decisions

    @app.post("/api/cases/{case_id}/decisions")
    def decide_finding(
        case_id: str,
        body: DecisionRequest,
        request: Request,
        actor: Annotated[ActorContext, Depends(require_analyst)],
    ) -> dict[str, Any]:
        return current_service(request).decide_finding(
            case_id,
            body.finding_id,
            decision=body.decision,
            note=body.note,
            operator=actor.id,
        )

    @app.post("/api/cases/{case_id}/edge-decisions")
    def decide_edge(
        case_id: str,
        body: EdgeDecisionRequest,
        request: Request,
        actor: Annotated[ActorContext, Depends(require_analyst)],
    ) -> dict[str, Any]:
        return current_service(request).decide_edge(
            case_id,
            body.edge_id,
            decision=body.decision,
            note=body.note,
            operator=actor.id,
        )

    @app.get(
        "/api/cases/{case_id}/identity/candidates",
        dependencies=[Depends(require_token)],
    )
    def identity_candidates(
        case_id: str,
        request: Request,
        threshold: float = 0.35,
        branch_id: str | None = None,
    ) -> dict[str, Any]:
        return current_service(request).suggest_identity_candidates(
            case_id, threshold=threshold, branch_id=branch_id
        )

    @app.post("/api/cases/{case_id}/identity/propose")
    def propose_identity_link(
        case_id: str,
        body: IdentityProposeRequest,
        request: Request,
        actor: Annotated[ActorContext, Depends(require_analyst)],
    ) -> dict[str, Any]:
        return current_service(request).propose_same_as_link(
            case_id,
            body.source_id,
            body.target_id,
            rationale=body.rationale,
            score=body.score,
            operator=actor.id,
        )

    # ------------------------------------------------------------------ report

    @app.get("/api/cases/{case_id}/report", dependencies=[Depends(require_token)])
    async def get_report(
        case_id: str,
        request: Request,
        format: str = "json",
        branch_id: str | None = None,
    ) -> Response:
        service_obj = current_service(request)

        def _build_report_response() -> Response:
            with service_obj._mutation_guard():
                report = service_obj.build_report(case_id, branch_id=branch_id)
            if format == "markdown" or format == "md":
                return PlainTextResponse(
                    ReportBuilder.to_markdown(report), media_type="text/markdown; charset=utf-8"
                )
            if format == "html":
                return HTMLResponse(
                    ReportBuilder.to_html(report),
                    headers={
                        "Content-Security-Policy": (
                            "default-src 'none'; style-src 'unsafe-inline'; "
                            "img-src 'none'; base-uri 'none'; form-action 'none'; "
                            "frame-ancestors 'none'"
                        ),
                        "Cache-Control": "no-store",
                    },
                )
            if format == "pdf":
                return Response(
                    content=ReportBuilder.to_pdf(report),
                    media_type="application/pdf",
                    headers={
                        "Content-Disposition": (
                            f'attachment; filename="{case_id}-scout-report.pdf"'
                        )
                    },
                )
            if format != "json":
                raise ValueError(f"unknown report format: {format}")
            return JSONResponse(content=report)

        return await run_in_threadpool(_build_report_response)

    @app.post("/api/cases/{case_id}/report/generate", dependencies=[Depends(require_analyst)])
    async def generate_report(case_id: str, request: Request) -> dict[str, Any]:
        service_obj = current_service(request)

        def _generate_guarded() -> dict[str, Any]:
            with service_obj._mutation_guard():
                return service_obj.build_report(case_id, record_event=True)

        return await run_in_threadpool(_generate_guarded)

    # ---------------------------------------------------------- export/import

    @app.get("/api/cases/{case_id}/export", dependencies=[Depends(require_analyst)])
    async def export_case(case_id: str, request: Request, redact: bool = False) -> Response:
        service_obj = current_service(request)
        suffix = "-redacted" if redact else ""

        def _build_export_file() -> tuple[Path, Path]:
            tmp_dir = Path(tempfile.mkdtemp(prefix="scout-export-"))
            archive_path = tmp_dir / f"{case_id}{suffix}-scout-bundle.zip"
            try:
                service_obj.export_case(case_id, redact_evidence=redact, output_path=archive_path)
                try:
                    os.chmod(archive_path, 0o600)
                except OSError:
                    pass
            except BaseException:
                shutil.rmtree(tmp_dir, ignore_errors=True)
                raise
            return tmp_dir, archive_path

        tmp_dir, archive_path = await run_in_threadpool(_build_export_file)
        return FileResponse(
            archive_path,
            media_type="application/zip",
            headers={
                "Content-Disposition": (
                    f'attachment; filename="{case_id}{suffix}-scout-bundle.zip"'
                )
            },
            background=BackgroundTask(shutil.rmtree, tmp_dir, ignore_errors=True),
        )

    @app.post("/api/prune")
    def prune_expired(
        body: PruneRequest,
        request: Request,
        actor: Annotated[ActorContext, Depends(require_admin)],
    ) -> dict[str, Any]:
        return current_service(request).prune_expired(
            case_id=body.case_id,
            dry_run=body.dry_run,
            operator=actor.id,
        )

    @app.get("/api/backup")
    async def create_backup_archive(
        request: Request,
        _: Annotated[ActorContext, Depends(require_admin)],
    ) -> Response:
        service_obj = current_service(request)

        def _build_backup_file() -> tuple[str, Path]:
            tmp_dir = tempfile.mkdtemp(prefix="scout-backup-")
            archive_path = Path(tmp_dir) / "scout-backup.zip"
            try:
                service_obj.create_backup_archive(archive_path)
            except BaseException:
                shutil.rmtree(tmp_dir, ignore_errors=True)
                raise
            return tmp_dir, archive_path

        tmp_dir, archive_path = await run_in_threadpool(_build_backup_file)
        return FileResponse(
            archive_path,
            media_type="application/zip",
            filename="scout-backup.zip",
            background=BackgroundTask(shutil.rmtree, tmp_dir, ignore_errors=True),
        )

    @app.post("/api/restore")
    async def restore_backup_archive(
        request: Request,
        _: Annotated[ActorContext, Depends(require_admin)],
        overwrite: bool = False,
    ) -> dict[str, Any]:
        import tempfile

        from ..backup import restore_backup

        body = await _read_limited_body(request, BUNDLE_BODY_LIMIT)
        if not body:
            raise ValueError("empty backup archive body")
        service_obj = current_service(request)

        def _restore_and_reload() -> dict[str, Any]:
            service_obj.begin_restore()
            finished = False
            try:
                with service_obj.data_lock.maintenance():
                    with tempfile.TemporaryDirectory(prefix="scout-restore-") as tmp:
                        archive_path = Path(tmp) / "scout-backup.zip"
                        archive_path.write_bytes(body)
                        result = restore_backup(
                            archive_path,
                            service_obj.data_dir,
                            overwrite=overwrite,
                        )
                _reinitialize_service_after_restore(service_obj)
                finished = True
                return result
            finally:
                if not finished:
                    service_obj.abort_restore()

        return await run_in_threadpool(_restore_and_reload)

    @app.get("/api/verify", dependencies=[Depends(require_admin)])
    async def verify_data(request: Request) -> dict[str, Any]:
        service_obj = current_service(request)
        return await run_in_threadpool(service_obj.verify_data)

    # -------------------------------------------------------------- watchlists

    @app.get("/api/watchlists", dependencies=[Depends(require_token)])
    def list_watchlists(request: Request) -> list[dict[str, Any]]:
        return [item.model_dump(mode="json") for item in current_service(request).list_watchlists()]

    @app.post("/api/watchlists")
    def create_watchlist(
        body: WatchlistCreateRequest,
        request: Request,
        _: Annotated[ActorContext, Depends(require_analyst)],
    ) -> dict[str, Any]:
        record = current_service(request).create_watchlist(
            name=body.name,
            title=body.title,
            selector=body.selector,
            question=body.question,
            playbook=body.playbook,
            mode=body.mode,
            scope=body.scope,
            authorization=body.authorization,
            provider_profile=body.provider_profile,
            model=body.model,
            max_steps=body.max_steps,
            budget=body.budget,
            interval_seconds=body.interval_seconds,
            enabled=body.enabled,
        )
        return record.model_dump(mode="json")

    @app.get("/api/watchlists/{watchlist_id}", dependencies=[Depends(require_token)])
    def get_watchlist(watchlist_id: str, request: Request) -> dict[str, Any]:
        return current_service(request).get_watchlist(watchlist_id).model_dump(mode="json")

    @app.patch("/api/watchlists/{watchlist_id}")
    def update_watchlist(
        watchlist_id: str,
        body: WatchlistUpdateRequest,
        request: Request,
        _: Annotated[ActorContext, Depends(require_analyst)],
    ) -> dict[str, Any]:
        patch = body.model_dump(exclude_unset=True)
        record = current_service(request).update_watchlist(watchlist_id, **patch)
        return record.model_dump(mode="json")

    @app.delete("/api/watchlists/{watchlist_id}")
    def delete_watchlist(
        watchlist_id: str,
        request: Request,
        _: Annotated[ActorContext, Depends(require_analyst)],
    ) -> dict[str, Any]:
        return current_service(request).delete_watchlist(watchlist_id)

    @app.post("/api/watchlists/{watchlist_id}/run")
    def run_watchlist(
        watchlist_id: str,
        request: Request,
        _: Annotated[ActorContext, Depends(require_analyst)],
        background: bool = True,
    ) -> dict[str, Any]:
        return current_service(request).run_watchlist(watchlist_id, background=background)

    @app.get("/api/watchlists/{watchlist_id}/changes", dependencies=[Depends(require_token)])
    def list_watchlist_changes(
        watchlist_id: str,
        request: Request,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        return [
            item.model_dump(mode="json")
            for item in current_service(request).list_watchlist_changes(watchlist_id, limit=limit)
        ]

    @app.get("/api/watchlists/{watchlist_id}/runs", dependencies=[Depends(require_token)])
    def list_watchlist_runs(
        watchlist_id: str,
        request: Request,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        return [
            item.model_dump(mode="json")
            for item in current_service(request).list_watchlist_runs(watchlist_id, limit=limit)
        ]

    # --------------------------------------------------------------- benchmarks

    @app.post("/api/benchmarks/run", dependencies=[Depends(require_analyst)])
    def run_benchmark(request: Request) -> dict[str, Any]:
        return current_service(request).run_benchmark()

    @app.get("/api/benchmarks/latest", dependencies=[Depends(require_token)])
    def latest_benchmark(request: Request) -> dict[str, Any]:
        result = current_service(request).latest_benchmark_results()
        if result is None:
            return {"available": False}
        return {"available": True, **result}

    @app.post("/api/benchmarks/live/run", dependencies=[Depends(require_analyst)])
    def run_live_benchmark(request: Request) -> dict[str, Any]:
        return current_service(request).run_live_benchmark()

    @app.get("/api/benchmarks/live/latest", dependencies=[Depends(require_token)])
    def latest_live_benchmark(request: Request) -> dict[str, Any]:
        result = current_service(request).latest_live_benchmark_results()
        if result is None:
            return {"available": False}
        return {"available": True, **result}

    @app.get("/{full_path:path}", response_class=HTMLResponse, include_in_schema=False)
    def spa_fallback(full_path: str, request: Request) -> Response:
        clean = full_path.strip("/")
        if clean == "api" or clean.startswith("api/"):
            raise HTTPException(status_code=404, detail="Not Found")
        if clean == "static" or clean.startswith("static/"):
            raise HTTPException(status_code=404, detail="Not Found")
        if (
            clean in {"docs", "redoc", "openapi.json"}
            or clean.startswith("docs/")
            or clean.startswith("redoc/")
        ):
            raise HTTPException(status_code=404, detail="Not Found")
        last_segment = clean.rsplit("/", 1)[-1] if clean else ""
        if "." in last_segment:
            raise HTTPException(status_code=404, detail="Not Found")
        return render_index(request)

    app.state.token = svc.token
    return app


class _LazyDefaultApp:
    """Defer default-service creation until an ASGI server actually calls the app.

    Importing `scout.api.app` (e.g. in tests or tooling) must not instantiate a
    ScoutService against the user's live data directory.
    """

    def __init__(self) -> None:
        self._app: FastAPI | None = None

    def _get(self) -> FastAPI:
        if self._app is None:
            self._app = create_app()
        return self._app

    def __getattr__(self, name: str) -> Any:
        return getattr(self._get(), name)

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        await self._get()(scope, receive, send)


app = _LazyDefaultApp()
