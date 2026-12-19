"""Scout AI local API and web UI server."""

from __future__ import annotations

import html
import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles

from ..runtime.report import ReportBuilder
from ..runtime.service import ScoutService
from ..store.models import ApprovalStatus
from .models import (
    ApprovalResolveRequest,
    CaseCreateRequest,
    DecisionRequest,
    RunCreateRequest,
    SteerRequest,
)

WEB_STATIC_DIR = Path(__file__).resolve().parent.parent / "web" / "static"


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

    app = FastAPI(
        title="Scout AI Local API",
        version="0.1.0",
        description="Local-first, auditable agentic OSINT harness API.",
        lifespan=lifespan,
    )
    app.state.service = svc

    @app.exception_handler(KeyError)
    async def _key_error(_: Request, exc: KeyError) -> JSONResponse:
        detail = str(exc.args[0]) if exc.args else "not found"
        return JSONResponse(status_code=404, content={"detail": detail})

    @app.exception_handler(ValueError)
    async def _value_error(_: Request, exc: ValueError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.exception_handler(FileNotFoundError)
    async def _file_error(_: Request, exc: FileNotFoundError) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    def require_token(
        request: Request,
        x_scout_token: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> None:
        supplied = x_scout_token or ""
        if not supplied and authorization and authorization.lower().startswith("bearer "):
            supplied = authorization[7:].strip()
        current: ScoutService = request.app.state.service
        if not supplied or not secrets.compare_digest(supplied, current.token):
            raise HTTPException(status_code=401, detail="invalid or missing local API token")

    def current_service(request: Request) -> ScoutService:
        service_obj: ScoutService = request.app.state.service
        return service_obj

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request) -> HTMLResponse:
        index_path = WEB_STATIC_DIR / "index.html"
        if not index_path.exists():
            return HTMLResponse(
                "<h1>Scout AI</h1><p>Web UI assets are missing.</p>", status_code=404
            )
        token = current_service(request).token
        content = index_path.read_text(encoding="utf-8").replace(
            "__SCOUT_TOKEN__", html.escape(token, quote=True)
        )
        return HTMLResponse(content)

    if WEB_STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=WEB_STATIC_DIR), name="static")

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "service": "scout-local-api", "version": "0.1.0"}

    @app.get("/api/config", dependencies=[Depends(require_token)])
    def get_config(request: Request) -> dict[str, Any]:
        return current_service(request).get_config()

    @app.get("/api/diagnostics", dependencies=[Depends(require_token)])
    def get_diagnostics(request: Request) -> dict[str, Any]:
        return current_service(request).get_diagnostics()

    # ------------------------------------------------------------------- cases

    @app.get("/api/cases", dependencies=[Depends(require_token)])
    def list_cases(request: Request) -> list[dict[str, Any]]:
        return [case.model_dump(mode="json") for case in current_service(request).list_cases()]

    @app.post("/api/cases", dependencies=[Depends(require_token)])
    def create_case(body: CaseCreateRequest, request: Request) -> dict[str, Any]:
        case = current_service(request).create_case(
            title=body.title,
            question=body.question,
            selector=body.selector,
            scope=body.scope,
            authorization=body.authorization,
        )
        return case.model_dump(mode="json")

    @app.post("/api/cases/import", dependencies=[Depends(require_token)])
    async def import_case(request: Request) -> dict[str, Any]:
        body = await request.body()
        if not body:
            raise ValueError("empty case bundle body")
        case = current_service(request).import_case(body)
        return case.model_dump(mode="json")

    @app.get("/api/cases/{case_id}", dependencies=[Depends(require_token)])
    def get_case(case_id: str, request: Request) -> dict[str, Any]:
        return current_service(request).get_case(case_id).model_dump(mode="json")

    @app.get("/api/cases/{case_id}/map", dependencies=[Depends(require_token)])
    def get_map(case_id: str, request: Request) -> dict[str, Any]:
        return current_service(request).get_map(case_id).model_dump(mode="json")

    @app.get("/api/cases/{case_id}/diagnostics", dependencies=[Depends(require_token)])
    def get_case_diagnostics(case_id: str, request: Request) -> dict[str, Any]:
        return current_service(request).get_case_diagnostics(case_id)

    @app.get("/api/cases/{case_id}/evidence", dependencies=[Depends(require_token)])
    def list_evidence(case_id: str, request: Request) -> list[dict[str, Any]]:
        return current_service(request).list_evidence_details(case_id)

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
        raw, content_type = current_service(request).get_evidence_raw(case_id, evidence_id)
        return Response(content=raw, media_type=content_type)

    # -------------------------------------------------------------------- runs

    @app.get("/api/cases/{case_id}/runs", dependencies=[Depends(require_token)])
    def list_runs(case_id: str, request: Request) -> list[dict[str, Any]]:
        return [run.model_dump(mode="json") for run in current_service(request).list_runs(case_id)]

    @app.post("/api/cases/{case_id}/runs", dependencies=[Depends(require_token)])
    def create_run(case_id: str, body: RunCreateRequest, request: Request) -> dict[str, Any]:
        run = current_service(request).start_run(
            case_id,
            mode=body.mode,
            playbook=body.playbook,
            max_steps=body.max_steps,
            rules=body.rules,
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
    ) -> list[dict[str, Any]]:
        return current_service(request).get_run_events(case_id, run_id, after_seq=after_seq)

    @app.post(
        "/api/cases/{case_id}/runs/{run_id}/pause",
        dependencies=[Depends(require_token)],
    )
    def pause_run(case_id: str, run_id: str, request: Request) -> dict[str, Any]:
        return current_service(request).pause_run(case_id, run_id).model_dump(mode="json")

    @app.post(
        "/api/cases/{case_id}/runs/{run_id}/cancel",
        dependencies=[Depends(require_token)],
    )
    def cancel_run(case_id: str, run_id: str, request: Request) -> dict[str, Any]:
        return current_service(request).cancel_run(case_id, run_id).model_dump(mode="json")

    @app.post(
        "/api/cases/{case_id}/runs/{run_id}/resume",
        dependencies=[Depends(require_token)],
    )
    def resume_run(case_id: str, run_id: str, request: Request) -> dict[str, Any]:
        return (
            current_service(request)
            .resume_run(case_id, run_id, background=True)
            .model_dump(mode="json")
        )

    @app.post(
        "/api/cases/{case_id}/runs/{run_id}/steer",
        dependencies=[Depends(require_token)],
    )
    def steer_run(
        case_id: str, run_id: str, body: SteerRequest, request: Request
    ) -> dict[str, Any]:
        return (
            current_service(request).steer_run(case_id, run_id, body.note).model_dump(mode="json")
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
    ) -> list[dict[str, Any]]:
        approval_status: ApprovalStatus | None = None
        if status is not None:
            try:
                approval_status = ApprovalStatus(status)
            except ValueError as exc:
                raise ValueError(f"unknown approval status: {status}") from exc
        return [
            item.model_dump(mode="json")
            for item in current_service(request).list_approvals(case_id, status=approval_status)
        ]

    @app.post(
        "/api/cases/{case_id}/approvals/{approval_id}",
        dependencies=[Depends(require_token)],
    )
    def resolve_approval(
        case_id: str,
        approval_id: str,
        body: ApprovalResolveRequest,
        request: Request,
    ) -> dict[str, Any]:
        return current_service(request).resolve_approval(
            case_id,
            approval_id,
            approved=body.approved,
            note=body.note,
            background=True,
        )

    # --------------------------------------------------------------- decisions

    @app.post("/api/cases/{case_id}/decisions", dependencies=[Depends(require_token)])
    def decide_finding(case_id: str, body: DecisionRequest, request: Request) -> dict[str, Any]:
        return current_service(request).decide_finding(
            case_id,
            body.finding_id,
            decision=body.decision,
            note=body.note,
        )

    # ------------------------------------------------------------------ report

    @app.get("/api/cases/{case_id}/report", dependencies=[Depends(require_token)])
    def get_report(
        case_id: str,
        request: Request,
        format: str = "json",
    ) -> Response:
        report = current_service(request).build_report(case_id)
        if format == "markdown" or format == "md":
            return PlainTextResponse(
                ReportBuilder.to_markdown(report), media_type="text/markdown; charset=utf-8"
            )
        if format == "html":
            return HTMLResponse(ReportBuilder.to_html(report))
        if format == "pdf":
            return Response(
                content=ReportBuilder.to_pdf(report),
                media_type="application/pdf",
                headers={
                    "Content-Disposition": f'attachment; filename="{case_id}-scout-report.pdf"'
                },
            )
        if format != "json":
            raise ValueError(f"unknown report format: {format}")
        return JSONResponse(content=report)

    @app.post("/api/cases/{case_id}/report/generate", dependencies=[Depends(require_token)])
    def generate_report(case_id: str, request: Request) -> dict[str, Any]:
        return current_service(request).build_report(case_id, record_event=True)

    # ---------------------------------------------------------- export/import

    @app.get("/api/cases/{case_id}/export", dependencies=[Depends(require_token)])
    def export_case(case_id: str, request: Request) -> Response:
        bundle = current_service(request).export_case(case_id)
        return Response(
            content=bundle,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{case_id}-scout-bundle.zip"'},
        )

    # --------------------------------------------------------------- benchmarks

    @app.post("/api/benchmarks/run", dependencies=[Depends(require_token)])
    def run_benchmark(request: Request) -> dict[str, Any]:
        return current_service(request).run_benchmark()

    @app.get("/api/benchmarks/latest", dependencies=[Depends(require_token)])
    def latest_benchmark(request: Request) -> dict[str, Any]:
        result = current_service(request).latest_benchmark_results()
        if result is None:
            return {"available": False}
        return {"available": True, **result}

    app.state.token = svc.token
    return app


app = create_app()
