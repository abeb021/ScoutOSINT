from __future__ import annotations

import asyncio
import io
import ipaddress
import json
import socket
import stat
import sys
import warnings
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpcore
import httpx
import pytest
from fastapi.testclient import TestClient

from scout.api.app import create_app
from scout.api.security_middleware import SecurityGuardMiddleware
from scout.attachment_sandbox import run_sandboxed_command
from scout.backup import restore_backup
from scout.domain.base import Actor
from scout.domain.events import EventType
from scout.domain.evidence import EvidenceRecord
from scout.osint_tools import OsintToolError, photo_metadata
from scout.osint_tools import cli_tools as cli_tools_module
from scout.providers.base import ProviderError
from scout.providers.openai_compatible import OpenAICompatibleProvider
from scout.providers.profiles import ProviderProfile
from scout.providers.scripted import ScriptedProvider
from scout.runtime.service import ScoutService
from scout.security.pinned_http import PinnedNetworkBackend
from scout.store.case_store import CaseStore, StoreManager
from scout.team import Role
from scout.tools.gateway import (
    MCPGateway,
    MCPServerConfig,
    SandboxMode,
    ToolGatewayError,
    _extract_text,
    build_launch_command,
    default_mcp_configs,
)
from scout.web_tools import WebFetcher, WebToolError, certificate_transparency, wikipedia_search

HEADERS = {"X-Scout-Token": "test-token"}


@contextmanager
def make_api(
    tmp_path: Path, token: str = "test-token"
) -> Iterator[tuple[TestClient, ScoutService]]:
    service = ScoutService(
        data_dir=tmp_path / f"sec-{uuid4().hex}",
        provider=ScriptedProvider([]),
        token=token,
    )
    client = TestClient(create_app(service))
    try:
        yield client, service
    finally:
        client.close()
        service.close()


def _create_case(client: TestClient) -> str:
    response = client.post(
        "/api/cases",
        headers=HEADERS,
        json={
            "title": "Security audit test",
            "question": "What is public?",
            "selector": "example",
            "scope": "test",
            "authorization": "test",
        },
    )
    assert response.status_code == 200, response.text
    return str(response.json()["id"])


def test_host_allowlist_blocks_dns_rebinding_and_headers_hardened(tmp_path: Path) -> None:
    with make_api(tmp_path) as (client, _service):
        blocked = client.get("/", headers={"Host": "evil.example"})
        assert blocked.status_code == 400
        assert "<title>Scout</title>" not in blocked.text
        blocked_api = client.get("/api/health", headers={"Host": "evil.example:8765"})
        assert blocked_api.status_code == 400
        assert client.get("/api/health", headers={"Host": "[::1]evil"}).status_code == 400
        assert client.get("/api", headers=HEADERS).status_code == 404
        allowed = client.get("/", headers={"Host": "localhost:8765"})
        assert allowed.status_code == 200

        index = client.get("/")
        assert index.headers["x-frame-options"] == "DENY"
        assert index.headers["x-content-type-options"] == "nosniff"
        assert index.headers["referrer-policy"] == "no-referrer"
        assert index.headers["cache-control"] == "no-store"
        csp = index.headers["content-security-policy"]
        assert "frame-ancestors 'none'" in csp
        assert "script-src 'self' 'nonce-" in csp
        assert "nonce-" in csp
        import re

        match = re.search(r'nonce="([^"]+)"', index.text)
        assert match is not None
        assert f"'nonce-{match.group(1)}'" in csp

        health = client.get("/api/health")
        assert health.headers["x-content-type-options"] == "nosniff"
        assert health.headers["x-frame-options"] == "DENY"
        assert "frame-ancestors 'none'" in health.headers["content-security-policy"]


def test_index_escapes_custom_token(tmp_path: Path) -> None:
    custom = 'x"><script>alert(1)</script>'
    with make_api(tmp_path, token=custom) as (client, _service):
        text = client.get("/").text
        assert custom not in text
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in text


def test_request_body_limit_middleware_returns_413() -> None:
    import scout.api.security_middleware as middleware_module

    called = False

    async def dummy_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        nonlocal called
        called = True
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    middleware = SecurityGuardMiddleware(dummy_app)
    messages: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        messages.append(message)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/cases/import",
        "headers": [(b"host", b"localhost"), (b"content-length", str(64_000_001).encode())],
    }
    old_limit = middleware_module.BUNDLE_BODY_LIMIT
    middleware_module.BUNDLE_BODY_LIMIT = 10

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    try:
        asyncio.run(middleware(scope, receive, send))
    finally:
        middleware_module.BUNDLE_BODY_LIMIT = old_limit
    assert messages[0]["status"] == 413
    assert called is False

    # Chunked bodies without Content-Length are also capped.
    chunk_index = 0

    async def chunked_receive() -> dict[str, Any]:
        nonlocal chunk_index
        if chunk_index == 0:
            chunk_index += 1
            return {"type": "http.request", "body": b"12345678901", "more_body": True}
        return {"type": "http.request", "body": b"", "more_body": False}

    messages.clear()
    middleware_module.BUNDLE_BODY_LIMIT = 5
    try:
        asyncio.run(middleware(scope, chunked_receive, send))
    finally:
        middleware_module.BUNDLE_BODY_LIMIT = old_limit
    assert messages[0]["status"] == 413
    assert called is False


def test_evidence_raw_is_never_served_as_active_content(tmp_path: Path) -> None:
    with make_api(tmp_path) as (client, service):
        case_id = _create_case(client)
        store = service.manager.get_store(case_id)
        payload = b"<html><script>fetch('/').then(r=>r.text())</script></html>"
        digest, size, ref = store.blobs.put(payload)
        record = EvidenceRecord(
            id="evi_html",
            case_id=case_id,
            source_url="https://example.test/evil.html",
            retrieved_at=datetime.now(UTC),
            content_type="text/html",
            sha256=digest,
            size_bytes=size,
            blob_ref=ref,
            tool_call_id="call_html",
            parser_version="test@0.1.0",
        )
        store.append_event(
            EventType.EVIDENCE_STORED,
            Actor.SYSTEM,
            {"record": record.model_dump(mode="json")},
        )
        response = client.get(f"/api/cases/{case_id}/evidence/evi_html/raw", headers=HEADERS)
        assert response.status_code == 200
        assert response.content == payload
        assert response.headers["content-type"] == "application/octet-stream"
        assert response.headers["content-disposition"].startswith("attachment;")
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["content-security-policy"] == "default-src 'none'; sandbox"


def test_report_html_and_svg_have_csp_headers(tmp_path: Path) -> None:
    with make_api(tmp_path) as (client, _service):
        case_id = _create_case(client)
        report = client.get(f"/api/cases/{case_id}/report?format=html", headers=HEADERS)
        assert report.status_code == 200
        assert "default-src 'none'" in report.headers["content-security-policy"]
        assert "style-src 'unsafe-inline'" in report.headers["content-security-policy"]
        svg = client.get(f"/api/cases/{case_id}/diagram?format=svg", headers=HEADERS)
        assert svg.status_code == 200
        assert "sandbox" in svg.headers["content-security-policy"]


def test_viewer_cannot_trigger_provider_model_fetch(tmp_path: Path) -> None:
    with make_api(tmp_path) as (client, service):
        _member, viewer_token = service.team.add_member("Viewer", Role.VIEWER)
        response = client.get(
            "/api/providers/default/models",
            headers={"X-Scout-Token": viewer_token},
        )
        assert response.status_code == 403


def test_sensitive_local_files_and_directories_are_private(tmp_path: Path) -> None:
    with make_api(tmp_path) as (client, service):
        data_dir = service.data_dir
        assert stat.S_IMODE(data_dir.stat().st_mode) == 0o700
        case_id = _create_case(client)
        case_dir = service.manager.case_dir(case_id)
        assert stat.S_IMODE(case_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE((case_dir / "case.sqlite").stat().st_mode) == 0o600
        log_path = data_dir / "logs" / "scout.jsonl"
        assert log_path.exists()
        assert stat.S_IMODE(log_path.stat().st_mode) == 0o600

        profile = ProviderProfile(
            id="local-openai",
            label="Local OpenAI",
            kind="openai",
            base_url="https://example.test/v1",
            model="model-x",
        )
        saved = service.save_provider_profile(profile, api_key="super-secret-key")
        assert "super-secret-key" not in json.dumps(saved)
        secrets_path = data_dir / "provider_secrets.json"
        assert stat.S_IMODE(secrets_path.stat().st_mode) == 0o600
        assert stat.S_IMODE((data_dir / "providers.json").stat().st_mode) == 0o600
        assert "super-secret-key" not in log_path.read_text(encoding="utf-8")

        _member, _token = service.team.add_member("Analyst", Role.ANALYST)
        assert stat.S_IMODE((data_dir / "team.json").stat().st_mode) == 0o600

        service.mcp_config_store.upsert(
            MCPServerConfig(id="extra", command="python3", args=["-m", "x"])
        )
        assert stat.S_IMODE((data_dir / "mcp_servers.json").stat().st_mode) == 0o600

    generated = ScoutService(
        data_dir=tmp_path / f"sec-token-{uuid4().hex}",
        provider=ScriptedProvider([]),
    )
    try:
        token_path = generated.data_dir / "api_token"
        assert token_path.exists()
        assert stat.S_IMODE(token_path.stat().st_mode) == 0o600
    finally:
        generated.close()


def test_provider_errors_redact_api_key() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text="rejected key sk-live-secret-123456")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    provider = OpenAICompatibleProvider(
        base_url="https://example.test/v1",
        model="model",
        api_key="sk-live-secret-123456",
        client=client,
    )
    with pytest.raises(ProviderError) as excinfo:
        provider.complete([{"role": "user", "content": "hi"}])
    assert "sk-live-secret-123456" not in str(excinfo.value)
    assert "[redacted]" in str(excinfo.value)
    client.close()


def test_attachment_bubblewrap_does_not_mount_root_or_leak_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SHODAN_API_KEY", "must-not-leak")
    monkeypatch.setattr(
        "scout.attachment_sandbox.shutil.which",
        lambda name: "/usr/bin/bwrap" if name == "bwrap" else None,
    )
    captured: dict[str, Any] = {}

    def fake_run(argv: list[str], **kwargs: Any) -> Any:
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        return type("Done", (), {"returncode": 0, "stdout": b"", "stderr": b""})()

    monkeypatch.setattr("scout.attachment_sandbox.subprocess.run", fake_run)
    result = run_sandboxed_command(["cat"], b"data", mode="bubblewrap")
    assert result["ran"] is True
    argv = captured["argv"]
    assert ["--unshare-all"] == [item for item in argv if item == "--unshare-all"]
    assert "--cap-drop" in argv and argv[argv.index("--cap-drop") + 1] == "ALL"
    assert "--new-session" in argv
    for index, token in enumerate(argv):
        if token == "--ro-bind":
            assert argv[index + 1] != "/"
            assert argv[index + 2] != "/"
    env = captured["kwargs"]["env"]
    assert isinstance(env, dict)
    assert "SHODAN_API_KEY" not in env
    assert env["HOME"] == "/tmp"


def test_mcp_bubblewrap_uses_minimal_mounts_and_namespaces(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("scout.tools.gateway.shutil.which", lambda name: f"/bin/{name}")
    config = MCPServerConfig(
        id="srv",
        command="python3",
        args=["-m", "srv"],
        sandbox=SandboxMode.BUBBLEWRAP,
        allow_network=True,
    )
    argv = build_launch_command(config)
    assert argv[0] == "bwrap"
    assert "--ro-bind" in argv
    for index, token in enumerate(argv):
        if token == "--ro-bind":
            assert argv[index + 1] != "/"
    assert "--unshare-net" not in argv
    for flag in (
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-cgroup",
        "--new-session",
    ):
        assert flag in argv
    assert "--cap-drop" in argv and argv[argv.index("--cap-drop") + 1] == "ALL"
    no_net = config.model_copy(update={"allow_network": False})
    assert "--unshare-net" in build_launch_command(no_net)
    docker = config.model_copy(update={"sandbox": SandboxMode.DOCKER, "allow_network": False})
    docker_argv = build_launch_command(docker)
    assert "--user" in docker_argv
    assert docker_argv[docker_argv.index("--user") + 1] == "65534:65534"
    assert docker_argv[docker_argv.index("--network") + 1] == "none"


def test_mcp_gateway_validates_tool_arguments_and_bounds_output() -> None:
    with MCPGateway(default_mcp_configs(), timeout=10) as gateway:
        with pytest.raises(ToolGatewayError, match="argument validation failed"):
            gateway.call_tool("fixture.search_username", {"wrong": "value"})
        with pytest.raises(ToolGatewayError, match="argument validation failed"):
            gateway.call_tool("fixture.search_username", {"username": "a", "extra": 1})
    huge = "x" * (4_000_001)
    with pytest.raises(ToolGatewayError, match="exceeded"):
        _extract_text({"content": [{"type": "text", "text": huge}]})


def test_mcp_server_rejects_schema_invalid_arguments_before_starting_service(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from scout.mcp_server import server as mcp_server

    def fail_service() -> ScoutService:
        raise AssertionError("service should not have been started")

    monkeypatch.setattr(mcp_server, "get_service", fail_service)
    result = mcp_server._call_tool(
        "scout_resolve_approval",
        {"case_id": "case_x", "approval_id": "appr_x", "approved": "false"},
    )
    assert result["isError"] is True
    assert "invalid arguments" in result["content"][0]["text"]
    handled = mcp_server.handle_message(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": ["bad"]}
    )
    assert handled is not None
    assert "result" in handled


def test_pinned_backend_connects_only_to_validated_ip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, int]] = []

    class DummySocket:
        def setsockopt(self, *args: Any) -> None:
            return None

        def close(self) -> None:
            return None

    def fake_connect(
        address: tuple[str, int],
        timeout: float | None = None,
        source_address: Any = None,
    ) -> DummySocket:
        calls.append(address)
        return DummySocket()

    monkeypatch.setattr(socket, "create_connection", fake_connect)

    def resolve_public(host: str, port: int) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        return [ipaddress.ip_address("93.184.216.34")]

    backend = PinnedNetworkBackend(resolve_public)
    stream = backend.connect_tcp("example.com", 443, timeout=1.0)
    stream.close()
    assert calls == [("93.184.216.34", 443)]

    def blocked(host: str, port: int) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        raise ValueError("blocked non-public address")

    bad_backend = PinnedNetworkBackend(blocked)
    with pytest.raises(httpcore.ConnectError):
        bad_backend.connect_tcp("rebind.example", 443, timeout=1.0)


def test_web_fetch_url_hardening_and_photo_port_restriction() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("must not fetch")

    fetcher = WebFetcher(
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        resolver=lambda host: ["93.184.216.34"],
    )
    for url in (
        "https://user:pass@public.example/",
        "https://public.example/a b",
        "https://public.example:0/",
        "https://public.example.\n/",
    ):
        with pytest.raises(WebToolError):
            fetcher.fetch(url)
    with pytest.raises(OsintToolError, match="port is not allowed"):
        photo_metadata(
            "https://images.example.com:8443/photo.jpg",
            client=httpx.Client(transport=httpx.MockTransport(handler)),
            resolver=lambda host: ["93.184.216.34"],
        )


def test_external_http_tools_bound_response_size() -> None:
    payload = "x" * 2_000_100

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"query": {"search": []}, "padding": payload})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(ValueError, match="exceeds"):
            wikipedia_search("example", client=client)

        def passive_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=b"[" + b"0," * 1_000_100 + b"0]")

        passive_client = httpx.Client(transport=httpx.MockTransport(passive_handler))
        try:
            with pytest.raises(WebToolError, match="exceeds"):
                certificate_transparency("example.com", client=passive_client)
        finally:
            passive_client.close()
    finally:
        client.close()


def test_media_cache_rejects_traversal_digest_and_uses_sniffed_type(tmp_path: Path) -> None:
    from scout.media import MediaProxy

    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "image/jpeg"}, content=png)

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    proxy = MediaProxy(
        tmp_path / "media",
        client=http_client,
        resolver=lambda host, port: ["93.184.216.34"],
    )
    try:
        result = proxy.fetch("https://cdn.example.org/photo.png")
        assert result.content_type == "image/png"
        meta_files = list((proxy.meta_dir).glob("*.json"))
        assert len(meta_files) == 1
        meta = json.loads(meta_files[0].read_text(encoding="utf-8"))
        meta["sha256"] = "../../etc/passwd"
        meta_files[0].write_text(json.dumps(meta), encoding="utf-8")
        second = proxy.fetch("https://cdn.example.org/photo.png")
        assert second.from_cache is False
        assert second.content == png
    finally:
        http_client.close()


def _rewrite_zip(data: bytes, replacements: dict[str, bytes]) -> bytes:
    output = io.BytesIO()
    with (
        zipfile.ZipFile(io.BytesIO(data), "r") as source,
        zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as target,
    ):
        for info in source.infolist():
            if info.filename in replacements:
                target.writestr(info.filename, replacements[info.filename])
            else:
                target.writestr(info.filename, source.read(info.filename))
    return output.getvalue()


def test_case_bundle_import_rejects_traversal_forged_chain_and_bad_blobs(
    tmp_path: Path,
) -> None:
    source = StoreManager(tmp_path / "source")
    case = source.create_case(
        title="Source",
        question="Question",
        selector="example",
        scope="scope",
        authorization="auth",
    )
    store = source.get_store(case.id)
    digest, _size, ref = store.blobs.put(b"evidence")
    record = EvidenceRecord(
        id="evi_import",
        case_id=case.id,
        source_url="https://example.test/",
        retrieved_at=datetime.now(UTC),
        content_type="text/plain",
        sha256=digest,
        size_bytes=7,
        blob_ref=ref,
        tool_call_id="call_import",
        parser_version="test@0.1.0",
    )
    store.append_event(
        EventType.EVIDENCE_STORED,
        Actor.SYSTEM,
        {"record": record.model_dump(mode="json")},
    )
    bundle = source.export_case(case.id)

    # Path traversal member.
    malicious = io.BytesIO()
    with zipfile.ZipFile(malicious, "w") as archive:
        archive.writestr("../../evil.txt", "x")
    target = StoreManager(tmp_path / "target_traversal")
    with pytest.raises(ValueError, match="unsafe path"):
        target.import_case(malicious.getvalue())
    assert not (tmp_path / "evil.txt").exists()

    # Forged event chain.
    with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
        lines = archive.read("events.jsonl").decode("utf-8").splitlines()
    first = json.loads(lines[0])
    first["payload"]["tampered"] = True
    lines[0] = json.dumps(first, separators=(",", ":"))
    forged = _rewrite_zip(bundle, {"events.jsonl": ("\n".join(lines) + "\n").encode()})
    target_forged = StoreManager(tmp_path / "target_forged")
    with pytest.raises(ValueError, match=r"event chain|event hash"):
        target_forged.import_case(forged)

    # Blob digest mismatch.
    blob_name = next(
        name for name in zipfile.ZipFile(io.BytesIO(bundle)).namelist() if name.startswith("blobs/")
    )
    bad_blob = _rewrite_zip(bundle, {blob_name: b"tampered"})
    target_blob = StoreManager(tmp_path / "target_blob")
    with pytest.raises(ValueError, match="digest mismatch"):
        target_blob.import_case(bad_blob)


def test_api_redacted_export_redacts_metadata_not_only_blobs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SCOUT_REDACTION_PRESETS", "secret,pii_email")
    monkeypatch.delenv("SCOUT_REDACTION_PATTERNS", raising=False)
    with make_api(tmp_path) as (client, service):
        case_id = _create_case(client)
        store = service.manager.get_store(case_id)
        raw = b"raw evidence body analyst@example.test Bearer abcdefgh1234567890"
        digest, size, ref = store.blobs.put(raw)
        record = EvidenceRecord(
            id="evi_redacted_api",
            case_id=case_id,
            source_url="https://example.test/report?email=analyst@example.test",
            retrieved_at=datetime.now(UTC),
            content_type="text/plain",
            sha256=digest,
            size_bytes=size,
            blob_ref=ref,
            tool_call_id="call_redacted_api",
            tool_inputs={"query": "analyst@example.test"},
            parser_version="test@0.1.0",
        )
        store.append_event(
            EventType.EVIDENCE_STORED,
            Actor.SYSTEM,
            {"record": record.model_dump(mode="json")},
        )
        response = client.get(
            f"/api/cases/{case_id}/export",
            params={"redact": "true"},
            headers=HEADERS,
        )
        assert response.status_code == 200
        assert "-redacted-scout-bundle.zip" in response.headers["content-disposition"]
        with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
            names = set(archive.namelist())
            assert "REDACTION_NOTICE.txt" in names
            assert not any(name.startswith("blobs/") for name in names)
            for name in names:
                text = archive.read(name).decode("utf-8", errors="replace")
                assert "analyst@example.test" not in text
                assert "abcdefgh1234567890" not in text
            metadata = json.loads(archive.read("evidence.json"))
            exported = next(item for item in metadata if item["id"] == record.id)
            assert "[REDACTED:email]" in exported["source_url"]
            assert exported["tool_inputs"]["query"] == "[REDACTED:email]"
            notice = archive.read("REDACTION_NOTICE.txt").decode("utf-8")
            assert "email" in notice and "bearer_token" in notice


def test_backup_restore_skips_symlink_escape_and_has_entry_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    root = tmp_path / "data"
    cases = root / "cases"
    cases.mkdir(parents=True)
    (cases / "case_escape").symlink_to(outside, target_is_directory=True)
    archive_path = tmp_path / "restore.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("data/cases/case_escape/evil.txt", "owned")
        archive.writestr("data/cases/case_escape/other.txt", "owned")
    report = restore_backup(archive_path, root)
    assert report["restored_files"] == 0
    assert not (outside / "evil.txt").exists()

    import scout.backup as backup_module

    monkeypatch.setattr(backup_module, "MAX_BACKUP_ENTRIES", 1)
    with pytest.raises(ValueError, match="too many entries"):
        restore_backup(archive_path, root)


def test_cli_tool_output_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SCOUT_HOLEHE_BIN", raising=False)
    code = f"import sys; sys.stdout.write('x' * {cli_tools_module.MAX_CLI_OUTPUT_CHARS * 4 + 5000})"
    output = cli_tools_module._run_cli(
        [sys.executable, "-c", code],
        timeout=10.0,
        tool_name="test-cli",
    )
    bounded, truncated = cli_tools_module._bound_output(output)
    assert truncated is True
    assert len(bounded) <= cli_tools_module.MAX_CLI_OUTPUT_CHARS


def test_case_store_db_is_private(tmp_path: Path) -> None:
    case_dir = tmp_path / "case"
    CaseStore(case_dir)
    assert stat.S_IMODE(case_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((case_dir / "case.sqlite").stat().st_mode) == 0o600


def test_markdown_renderer_escapes_html_and_unsafe_links() -> None:
    import shutil
    import subprocess

    node = shutil.which("node")
    if node is None:
        pytest.skip("node executable is unavailable")
    script = r"""
import { renderMarkdown } from './src/scout/web/static/js/markdown.js';
const out = renderMarkdown(
  '<img src=x onerror=alert(1)> [click](javascript:alert(1)) ' +
  '[ok](https://example.com/a?b=1&c=2) **bold**'
);
if (
  out.includes('<img') ||
  out.includes('href="javascript:') ||
  !out.includes('href="https://example.com/a?b=1&amp;c=2"')
) {
  process.exit(1);
}
"""
    result = subprocess.run(
        [node, "--input-type=module", "-e", script],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 0, result.stderr or result.stdout


def test_serve_rejects_non_loopback_host_without_opt_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from scout.cli import main

    monkeypatch.delenv("SCOUT_ALLOW_REMOTE_UI", raising=False)
    called = False

    def fail_run(*_args: Any, **_kwargs: Any) -> None:
        nonlocal called
        called = True

    monkeypatch.setattr("uvicorn.run", fail_run)
    code = main(
        [
            "serve",
            "--host",
            "0.0.0.0",
            "--port",
            "8765",
            "--data-dir",
            str(tmp_path / "serve-denied"),
        ]
    )
    assert code == 2
    assert called is False


@pytest.mark.parametrize(
    ("flag_present", "env_value"),
    [(True, None), (False, "1")],
)
def test_serve_allows_remote_ui_with_explicit_opt_in(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    flag_present: bool,
    env_value: str | None,
) -> None:
    from scout.cli import main

    if env_value is None:
        monkeypatch.delenv("SCOUT_ALLOW_REMOTE_UI", raising=False)
    else:
        monkeypatch.setenv("SCOUT_ALLOW_REMOTE_UI", env_value)
    captured: dict[str, Any] = {}

    def fake_run(app: Any, *, host: str, port: int, log_level: str) -> None:
        captured.update(app=app, host=host, port=port, log_level=log_level)

    monkeypatch.setattr("uvicorn.run", fake_run)
    argv = [
        "serve",
        "--host",
        "0.0.0.0",
        "--port",
        "8765",
        "--data-dir",
        str(tmp_path / f"serve-remote-{flag_present}-{env_value}"),
    ]
    if flag_present:
        argv.insert(3, "--allow-remote-ui")
    assert main(argv) == 0
    assert captured["host"] == "0.0.0.0"
    assert captured["port"] == 8765


def test_wildcard_allowed_hosts_is_rejected_and_warned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from scout.api.security_middleware import allowed_hosts_from_env

    monkeypatch.setenv("SCOUT_ALLOWED_HOSTS", "*")
    with pytest.warns(RuntimeWarning, match="wildcard"):
        assert "*" not in allowed_hosts_from_env()
    with pytest.warns(RuntimeWarning, match="wildcard"):
        with make_api(tmp_path) as (client, _service):
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", RuntimeWarning)
                assert client.get("/", headers={"Host": "evil.example"}).status_code == 400
                assert client.get("/", headers={"Host": "localhost:8765"}).status_code == 200


def test_non_ascii_and_malformed_tokens_return_401(tmp_path: Path) -> None:
    with make_api(tmp_path) as (client, service):
        _member, viewer_token = service.team.add_member("Viewer", Role.VIEWER)
        raw_header_cases: list[list[tuple[bytes, bytes]]] = [
            [(b"x-scout-token", "é".encode())],
            [(b"x-scout-token", "é".encode("latin-1"))],
            [(b"authorization", b"Bearer " + "é".encode())],
            [(b"authorization", b"Bearer " + "é".encode("latin-1"))],
            [(b"x-scout-token", b"x" * 10_000)],
            [(b"authorization", b"Bearer " + b"x" * 10_000)],
            [(b"x-scout-token", b"")],
            [(b"authorization", b"Bearer ")],
        ]
        for headers in raw_header_cases:
            response = client.get("/api/me", headers=headers)
            assert response.status_code == 401, headers

        assert client.get("/api/me").status_code == 401
        assert client.get("/api/me", headers=HEADERS).json()["owner"] is True
        assert (
            client.get("/api/me", headers={"Authorization": "Bearer test-token"}).json()["owner"]
            is True
        )
        member = client.get("/api/me", headers={"X-Scout-Token": viewer_token})
        assert member.status_code == 200
        assert member.json()["role"] == "viewer"

        index = client.get("/")
        assert index.status_code == 200
        assert 'name="scout-token" content="test-token"' in index.text


def test_api_docs_disabled_by_default_and_opt_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SCOUT_ENABLE_API_DOCS", raising=False)
    with make_api(tmp_path) as (client, _service):
        for path in ("/docs", "/redoc", "/openapi.json"):
            assert client.get(path).status_code == 404, path

    monkeypatch.setenv("SCOUT_ENABLE_API_DOCS", "1")
    with make_api(tmp_path) as (client, _service):
        assert client.get("/docs").status_code == 200
        assert client.get("/redoc").status_code == 200
        assert client.get("/openapi.json").status_code == 200


def test_api_responses_disable_caching_except_media(tmp_path: Path) -> None:
    with make_api(tmp_path) as (client, _service):
        unauthenticated = client.get("/api/config")
        assert unauthenticated.status_code == 401
        assert unauthenticated.headers["cache-control"] == "no-store"

        config = client.get("/api/config", headers=HEADERS)
        assert config.status_code == 200
        assert config.headers["cache-control"] == "no-store"

        listing = client.get("/api/cases", headers=HEADERS)
        assert listing.status_code == 200
        assert listing.headers["cache-control"] == "no-store"

        case_id = _create_case(client)
        case = client.get(f"/api/cases/{case_id}", headers=HEADERS)
        assert case.status_code == 200
        assert case.headers["cache-control"] == "no-store"

        evidence = client.get(f"/api/cases/{case_id}/evidence", headers=HEADERS)
        assert evidence.status_code == 200
        assert evidence.headers["cache-control"] == "no-store"

        missing = client.get("/api/cases/case_missing", headers=HEADERS)
        assert missing.status_code == 404
        assert missing.headers["cache-control"] == "no-store"

        invalid_host = client.get("/api/config", headers={"Host": "evil.example"})
        assert invalid_host.status_code == 400
        assert invalid_host.headers["cache-control"] == "no-store"
