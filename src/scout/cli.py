"""Scout CLI: local server, client automation commands, benchmark, schema export."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
from pathlib import Path
from typing import Any

from .domain.export import write_json_schemas
from .domain.policy import AutonomyMode
from .security.files import secure_write_bytes, secure_write_text


def _print_json(value: Any) -> None:
    print(json.dumps(value, indent=2, sort_keys=True, default=str))


REMOTE_UI_ENV = "SCOUT_ALLOW_REMOTE_UI"


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _is_loopback_host(host: str) -> bool:
    candidate = host.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if candidate.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        return False


def _add_client_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--url",
        default="http://127.0.0.1:8765",
        help="Scout local API base URL",
    )
    parser.add_argument("--token", default=None, help="Local API token (default env/file)")
    parser.add_argument("--token-file", default=None, help="Path to local API token file")


def _client(args: argparse.Namespace) -> Any:
    from .sdk import ScoutClient

    return ScoutClient(
        base_url=args.url,
        token=args.token,
        token_path=args.token_file,
    )


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .api.app import create_app
    from .api.security_middleware import allowed_hosts_from_env
    from .runtime.service import ScoutService
    from .security.data_lock import DataDirectoryLockedError

    host = str(args.host)
    allow_remote = bool(getattr(args, "allow_remote_ui", False)) or _env_flag(REMOTE_UI_ENV)
    if not _is_loopback_host(host):
        if not allow_remote:
            print(
                f"Refusing to bind the Scout web UI/API to non-loopback host {host!r}. "
                "Use --allow-remote-ui or SCOUT_ALLOW_REMOTE_UI=1 only behind SSH "
                "tunneling, Tailscale ACLs, or an authenticated reverse proxy; the "
                "local API token is injected into the served page.",
                file=sys.stderr,
            )
            return 2
        print(
            f"WARNING: binding Scout to non-loopback host {host!r}. The web UI injects "
            "the local owner API token into the served page; restrict network access "
            "and configure SCOUT_ALLOWED_HOSTS for remote hostnames/IPs.",
            file=sys.stderr,
        )
    allowed_hosts_from_env()

    try:
        service = ScoutService(data_dir=args.data_dir)
    except DataDirectoryLockedError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    app = create_app(service)
    print(f"Scout AI local server: http://{args.host}:{args.port}")
    print(f"Local data dir: {service.data_dir}")
    print(f"Local API token file: {service.data_dir / 'api_token'}")
    try:
        uvicorn.run(app, host=args.host, port=args.port, log_level=args.log_level)
    finally:
        service.close()
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    from .runtime.service import ScoutService
    from .security.data_lock import DataDirectoryLockedError

    try:
        service = ScoutService(data_dir=args.data_dir, auto_prune=False)
    except DataDirectoryLockedError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    try:
        payload: dict[str, Any] = {
            "data_dir": str(service.data_dir),
            "config_path": str(service.mcp_config_store.path),
            "seeded_first_run": service.onboarded_first_run,
            "servers": [config.id for config in service.mcp_config_store.load()],
            "provider": service.provider.name,
            "provider_model": service.provider.model,
        }
    finally:
        service.close()
    if args.json:
        _print_json(payload)
    else:
        print(f"Scout data dir: {payload['data_dir']}")
        print(f"MCP config: {payload['config_path']} ({', '.join(payload['servers'])})")
        if payload["seeded_first_run"]:
            print("Seeded built-in public web sources (web-public-sources).")
        print(f"Planner/provider: {payload['provider']} / {payload['provider_model']}")
    return 0


def _cmd_benchmark(args: argparse.Namespace) -> int:
    from .benchmarks.live import run_live_benchmark
    from .benchmarks.runner import run_benchmark

    suite = getattr(args, "suite", "hermetic")
    tasks_file = getattr(args, "tasks", None)
    if suite == "live":
        result: dict[str, Any] = run_live_benchmark(tasks_file=tasks_file)
    else:
        result = run_benchmark(tasks_file=tasks_file)
    _print_json(result)
    return 0


def _cmd_export_schemas(args: argparse.Namespace) -> int:
    written = write_json_schemas(Path(args.output_dir))
    print(f"Wrote {len(written)} JSON Schemas to {args.output_dir}")
    return 0


def _cmd_mcp_server(args: argparse.Namespace) -> int:
    from .mcp_server.server import main as mcp_main

    mcp_argv: list[str] = []
    if getattr(args, "allow_write", False):
        mcp_argv.append("--allow-write")
    if getattr(args, "allow_unrestricted", False):
        mcp_argv.append("--allow-unrestricted")
    mcp_main(mcp_argv)
    return 0


# --------------------------------------------------------------- API client CLI


def _resolve_data_dir(data_dir: str | None) -> Path:
    import os

    return (
        Path(
            data_dir
            or os.environ.get("SCOUT_DATA_DIR")
            or (Path.home() / ".local" / "share" / "scout")
        )
        .expanduser()
        .resolve()
    )


def _cmd_doctor(args: argparse.Namespace) -> int:
    from .doctor import format_doctor_report, run_doctor

    report = run_doctor(
        args.data_dir,
        config_path=args.config,
        smoke_provider=args.smoke_provider,
        test_mcp=not args.no_mcp_test,
    )
    if args.json:
        _print_json(report)
    else:
        print(format_doctor_report(report))
    return 0 if report["status"] != "fail" else 1


def _cmd_connect(args: argparse.Namespace) -> int:
    from .mcp_config import (
        MCPConfigStore,
        import_mcp_config_file,
        mcp_templates,
        test_configs,
    )

    data_dir = _resolve_data_dir(args.data_dir)
    if args.templates:
        templates = [template.model_dump(mode="json") for template in mcp_templates()]
        _print_json(templates)
        return 0
    try:
        if args.file:
            configs = import_mcp_config_file(data_dir, Path(args.file))
            print(f"Imported {len(configs)} MCP server config(s) into {data_dir}")
        else:
            env_path = Path(args.config) if args.config else None
            store = MCPConfigStore(data_dir, env_config_path=env_path)
            if args.list:
                _print_json(store.public_configs())
                return 0
            configs = store.load()
        result = test_configs(configs)
        if args.json:
            _print_json(result)
        else:
            for server in result["servers"]:
                status = "ok" if server["ok"] else "fail"
                print(
                    f"[{status}] {server['id']} ({server['sandbox']}): "
                    f"{len(server['tools'])} tool(s)"
                    + (f" — {server['error']}" if server["error"] else "")
                )
                for tool in server["tools"]:
                    print(f"        - {tool['id']} [{tool['tool_class']}/{tool['noise_level']}]")
        return 0 if result["ok"] else 1
    except (ValueError, OSError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


def _cmd_prune(args: argparse.Namespace) -> int:
    import os

    from .providers.demo import DemoProvider
    from .runtime.service import ScoutService
    from .security.data_lock import DataDirectoryLockedError

    if not args.dry_run and not args.yes:
        print("Refusing to prune without --yes (or use --dry-run).", file=sys.stderr)
        return 2
    data_dir = Path(
        args.data_dir
        or os.environ.get("SCOUT_DATA_DIR")
        or (Path.home() / ".local" / "share" / "scout")
    ).expanduser()
    try:
        service = ScoutService(
            data_dir=data_dir,
            provider=DemoProvider(),
            token="cli-prune-token",
            auto_prune=False,
        )
    except DataDirectoryLockedError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    try:
        result = service.prune_expired(
            case_id=args.case_id,
            dry_run=args.dry_run,
            operator="cli",
        )
    finally:
        service.close()
    _print_json(result)
    return 0


def _cmd_export_case(args: argparse.Namespace) -> int:
    with _client(args) as client:
        data = client.export_case(args.case_id, redact_evidence=args.redact)
        output = Path(args.output)
        try:
            secure_write_bytes(output, data, mode=0o600)
        except OSError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        print(f"Wrote case bundle to {output}")
    return 0


def _cmd_backup(args: argparse.Namespace) -> int:
    from .backup import create_backup

    try:
        result = create_backup(_resolve_data_dir(args.data_dir), Path(args.output))
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    _print_json(result)
    return 0


def _cmd_restore(args: argparse.Namespace) -> int:
    from .backup import restore_backup

    try:
        result = restore_backup(
            Path(args.archive),
            _resolve_data_dir(args.data_dir),
            overwrite=args.overwrite,
        )
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    _print_json(result)
    return 0


def _cmd_encrypt(args: argparse.Namespace) -> int:
    from .store.case_store import encrypt_data_dir, resolve_passphrase

    if resolve_passphrase() is None:
        print(
            "Error: encryption passphrase is not set; export SCOUT_DB_PASSPHRASE "
            "with the passphrase to use for the case databases.",
            file=sys.stderr,
        )
        return 1
    if not args.yes:
        print("Refusing to encrypt without --yes.", file=sys.stderr)
        return 2
    try:
        result = encrypt_data_dir(_resolve_data_dir(args.data_dir))
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    _print_json(result)
    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    from .store.case_store import decrypt_data_dir, resolve_passphrase

    if resolve_passphrase() is None:
        print(
            "Error: decryption passphrase is not set; export SCOUT_DB_PASSPHRASE "
            "with the passphrase used to encrypt the case databases.",
            file=sys.stderr,
        )
        return 1
    if not args.yes:
        print("Refusing to decrypt without --yes.", file=sys.stderr)
        return 2
    try:
        result = decrypt_data_dir(_resolve_data_dir(args.data_dir))
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    _print_json(result)
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    from .backup import verify_data_dir

    try:
        result = verify_data_dir(_resolve_data_dir(args.data_dir))
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        _print_json(result)
    else:
        print(
            f"verify: {'OK' if result['ok'] else 'FAIL'} — "
            f"{result['case_count']} case(s), {len(result['errors'])} error(s)"
        )
        for error in result["errors"]:
            print(f"  - {error}")
    return 0 if result["ok"] else 1


def _cmd_skills(args: argparse.Namespace) -> int:
    from .knowledge import format_skill_markdown, get_skill, list_skills

    if args.skill_id:
        try:
            skill = get_skill(args.skill_id)
        except KeyError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        if args.format in {"markdown", "md"}:
            print(format_skill_markdown(skill))
        else:
            _print_json(skill.model_dump(mode="json"))
        return 0
    _print_json(list_skills())
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    with _client(args) as client:
        config = client.config()
        diagnostics = client.diagnostics()
        _print_json(
            {
                "me": client.me(),
                "provider": config["provider"],
                "tools": len(config.get("tools", [])),
                "playbooks": [pb["name"] for pb in config.get("playbooks", [])],
                "local_first": config.get("local_first"),
                "settings": diagnostics.get("settings"),
                "log_path": diagnostics.get("log_path"),
            }
        )
    return 0


def _cmd_cases(args: argparse.Namespace) -> int:
    with _client(args) as client:
        _print_json(client.list_cases())
    return 0


def _cmd_search(args: argparse.Namespace) -> int:
    with _client(args) as client:
        result = client.search(
            args.query,
            case_id=args.case_id,
            limit=args.limit,
            offset=args.offset,
        )
    if args.json:
        _print_json(result)
        return 0
    scope = f" in case {result['case_id']}" if result.get("case_id") else ""
    print(f"{result['total']} match(es) for {result['query']!r}{scope}")
    for item in result["results"]:
        seq = f" seq={item['seq']}" if "seq" in item else ""
        print(f"[{item['kind']}] {item['id']}{seq} — {item['title']}")
        if item.get("snippet"):
            print(f"    {item['snippet']}")
    return 0


def _cmd_case_create(args: argparse.Namespace) -> int:
    with _client(args) as client:
        case = client.create_case(
            title=args.title,
            question=args.question,
            selector=args.selector,
            scope=args.scope,
            authorization=args.authorization,
        )
        _print_json(case)
    return 0


def _cmd_case_map(args: argparse.Namespace) -> int:
    with _client(args) as client:
        _print_json(client.get_map(args.case_id))
    return 0


def _cmd_dossier(args: argparse.Namespace) -> int:
    with _client(args) as client:
        dossier = client.get_dossier(args.case_id, branch_id=args.branch_id)
        if args.output:
            secure_write_text(
                Path(args.output),
                json.dumps(dossier, indent=2, sort_keys=True) + "\n",
                mode=0o600,
            )
            print(f"Wrote dossier to {args.output}")
        else:
            _print_json(dossier)
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    with _client(args) as client:
        run = client.start_run(
            args.case_id,
            mode=args.mode,
            playbook=args.playbook,
            max_steps=args.max_steps,
            wait=not args.no_wait,
        )
        _print_json(run)
        if run.get("status") == "awaiting_approval":
            print(
                "Run is awaiting approval. Use `scout approve CASE_ID` or the web UI.",
                file=sys.stderr,
            )
    return 0


def _cmd_approve(args: argparse.Namespace) -> int:
    with _client(args) as client:
        approval_id = args.approval_id
        if not approval_id:
            pending = client.list_approvals(args.case_id, status="pending")
            if len(pending) != 1:
                raise SystemExit(
                    f"expected exactly one pending approval; found {len(pending)}; "
                    "pass APPROVAL_ID explicitly"
                )
            approval_id = str(pending[0]["id"])
        result = client.resolve_approval(
            args.case_id,
            approval_id,
            approved=not args.deny,
            note=args.note,
            wait=not args.no_wait,
        )
        _print_json(result)
    return 0


def _cmd_case_report(args: argparse.Namespace) -> int:
    with _client(args) as client:
        data = client.export_report(args.case_id, args.format)
        if args.output:
            try:
                secure_write_bytes(Path(args.output), data, mode=0o600)
            except OSError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 1
            print(f"Wrote report to {args.output}")
        else:
            if args.format == "pdf":
                raise SystemExit("PDF output is binary; pass --output FILE")
            sys.stdout.write(data.decode("utf-8", errors="replace"))
            if not data.endswith(b"\n"):
                sys.stdout.write("\n")
    return 0


def _cmd_classify(args: argparse.Namespace) -> int:
    from .target_classifier import classify_target

    result = classify_target(args.value, override=args.override).model_dump(mode="json")
    if args.json:
        _print_json(result)
        return 0
    print(f"Type: {result['type']} (confidence {result['confidence']:.2f})")
    if result.get("subtype"):
        print(f"Subtype: {result['subtype']}")
    if result.get("normalized"):
        print(f"Normalized: {result['normalized']}")
    if result.get("override"):
        print("Override: yes")
    candidates = result.get("candidates") or []
    if candidates:
        print("Candidates:")
        for candidate in candidates:
            print(
                f"  - {candidate['type']} ({candidate['confidence']:.2f})"
                + (f" [{candidate['subtype']}]" if candidate.get("subtype") else "")
            )
    return 0


def _cmd_diagnostics(args: argparse.Namespace) -> int:
    with _client(args) as client:
        if args.case_id:
            _print_json(client.case_diagnostics(args.case_id))
        else:
            _print_json(client.diagnostics())
    return 0


def _cmd_team(args: argparse.Namespace) -> int:
    with _client(args) as client:
        _print_json(client.list_team())
    return 0


def _cmd_team_add(args: argparse.Namespace) -> int:
    with _client(args) as client:
        _print_json(client.add_team_member(args.name, args.role))
    return 0


def _cmd_attachment_upload(args: argparse.Namespace) -> int:
    with _client(args) as client:
        path = Path(args.file)
        dataset = path.read_bytes()
        filename = args.filename or path.name
        record = client.add_attachment(args.case_id, filename, dataset, source=args.source)
        _print_json(record)
    return 0


def _cmd_attachment_analyze(args: argparse.Namespace) -> int:
    with _client(args) as client:
        result = client.analyze_attachment(
            args.case_id,
            args.attachment_id,
            sandbox=args.sandbox,
            command=args.command,
            timeout_seconds=args.timeout,
        )
        _print_json(result)
    return 0


def _cmd_watchlist_add(args: argparse.Namespace) -> int:
    with _client(args) as client:
        record = client.create_watchlist(
            name=args.name,
            selector=args.selector,
            question=args.question,
            playbook=args.playbook,
            mode=args.mode,
            scope=args.scope,
            authorization=args.authorization,
            provider_profile=args.provider_profile,
            model=args.model,
            max_steps=args.max_steps,
            interval_seconds=args.interval_seconds,
            enabled=not args.disabled,
        )
        _print_json(record)
    return 0


def _cmd_watchlist_list(args: argparse.Namespace) -> int:
    with _client(args) as client:
        _print_json(client.list_watchlists())
    return 0


def _cmd_watchlist_show(args: argparse.Namespace) -> int:
    with _client(args) as client:
        _print_json(client.get_watchlist(args.watchlist_id))
    return 0


def _cmd_watchlist_update(args: argparse.Namespace) -> int:
    fields: dict[str, Any] = {}
    for key in (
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
        "interval_seconds",
    ):
        value = getattr(args, key)
        if value is not None:
            fields[key] = value
    if args.clear_scope:
        fields["scope"] = None
    if args.clear_authorization:
        fields["authorization"] = None
    if args.clear_provider_profile:
        fields["provider_profile"] = None
    if args.clear_model:
        fields["model"] = None
    if args.clear_interval:
        fields["interval_seconds"] = None
    if args.enable and args.disable:
        raise SystemExit("choose either --enable or --disable")
    if args.enable:
        fields["enabled"] = True
    if args.disable:
        fields["enabled"] = False
    if not fields:
        raise SystemExit("no watchlist updates specified")
    with _client(args) as client:
        _print_json(client.update_watchlist(args.watchlist_id, **fields))
    return 0


def _cmd_watchlist_remove(args: argparse.Namespace) -> int:
    with _client(args) as client:
        _print_json(client.delete_watchlist(args.watchlist_id))
    return 0


def _cmd_watchlist_run(args: argparse.Namespace) -> int:
    with _client(args) as client:
        result = client.run_watchlist(args.watchlist_id, wait=not args.no_wait)
        _print_json(result)
        watchlist_run = result.get("watchlist_run")
        if isinstance(watchlist_run, dict) and watchlist_run.get("status") == "awaiting_approval":
            case_id = watchlist_run.get("case_id")
            print(
                f"Watchlist run is awaiting approval in case {case_id}. "
                f"Use `scout approve {case_id}` or the web UI.",
                file=sys.stderr,
            )
    return 0


def _cmd_watchlist_changes(args: argparse.Namespace) -> int:
    with _client(args) as client:
        _print_json(client.list_watchlist_changes(args.watchlist_id, limit=args.limit))
    return 0


def _cmd_watchlist_runs(args: argparse.Namespace) -> int:
    with _client(args) as client:
        _print_json(client.list_watchlist_runs(args.watchlist_id, limit=args.limit))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="scout", description="Scout AI local OSINT harness")
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="Run the local API + web UI")
    serve.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host (loopback only unless --allow-remote-ui / SCOUT_ALLOW_REMOTE_UI=1)",
    )
    serve.add_argument(
        "--allow-remote-ui",
        action="store_true",
        help=(
            "Explicitly allow binding beyond loopback; the UI injects the local "
            "owner API token into served pages, so restrict network access"
        ),
    )
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--data-dir", default=None)
    serve.add_argument("--log-level", default="info")
    serve.set_defaults(func=_cmd_serve)

    init = sub.add_parser(
        "init",
        help="Initialize a local data dir (seed default public-web config on first run)",
    )
    init.add_argument("--data-dir", default=None)
    init.add_argument("--json", action="store_true")
    init.set_defaults(func=_cmd_init)

    benchmark = sub.add_parser("benchmark", help="Run the benchmark suite")
    benchmark.add_argument(
        "--suite",
        choices=["hermetic", "live"],
        default="hermetic",
        help="Hermetic fixture suite (default) or live-web-style configured-tools suite",
    )
    benchmark.add_argument(
        "--tasks",
        default=None,
        metavar="FILE",
        help="Optional provenance-tagged JSON task file for the selected suite",
    )
    benchmark.set_defaults(func=_cmd_benchmark)

    schemas = sub.add_parser("export-schemas", help="Export domain JSON Schemas")
    schemas.add_argument("output_dir", nargs="?", default="schemas")
    schemas.set_defaults(func=_cmd_export_schemas)

    mcp_server = sub.add_parser(
        "mcp-server",
        help="Expose Scout as a stdio MCP server (read-only by default)",
    )
    mcp_server.add_argument(
        "--allow-write",
        action="store_true",
        help=(
            "Also expose mutating tools (case creation, run control, approval "
            "resolution with a configured credential, entity/relationship edits, "
            "benchmarks). Off by default. Same as SCOUT_MCP_ALLOW_WRITE=1."
        ),
    )
    mcp_server.add_argument(
        "--allow-unrestricted",
        action="store_true",
        help=(
            "Allow scout_start_run mode=unrestricted. Off by default; restricted mode "
            "remains the default. Same as SCOUT_MCP_ALLOW_UNRESTRICTED=1."
        ),
    )
    mcp_server.set_defaults(func=_cmd_mcp_server)

    doctor = sub.add_parser("doctor", help="Run local preflight diagnostics")
    doctor.add_argument("--data-dir", default=None)
    doctor.add_argument("--config", default=None, help="Path to MCP servers JSON")
    doctor.add_argument("--smoke-provider", action="store_true")
    doctor.add_argument("--no-mcp-test", action="store_true")
    doctor.add_argument("--json", action="store_true")
    doctor.set_defaults(func=_cmd_doctor)

    connect = sub.add_parser("connect", help="Validate, import, list, or test MCP server configs")
    connect.add_argument("--data-dir", default=None)
    connect.add_argument("--config", default=None, help="Path to MCP servers JSON")
    connect.add_argument("--file", default=None, help="Import config JSON file")
    connect.add_argument("--list", action="store_true", help="List configured servers")
    connect.add_argument("--test", action="store_true", help="Test configured servers")
    connect.add_argument("--templates", action="store_true", help="Show example templates")
    connect.add_argument("--json", action="store_true")
    connect.set_defaults(func=_cmd_connect)

    prune = sub.add_parser("prune", help="Prune expired evidence according to retention TTL")
    prune.add_argument("--data-dir", default=None)
    prune.add_argument("--case-id", default=None)
    prune.add_argument("--dry-run", action="store_true")
    prune.add_argument("--yes", action="store_true", help="Confirm actual deletion")
    prune.set_defaults(func=_cmd_prune)

    export_case = sub.add_parser("export-case", help="Export a case zip bundle")
    _add_client_args(export_case)
    export_case.add_argument("case_id")
    export_case.add_argument("--output", required=True)
    export_case.add_argument(
        "--redact",
        action="store_true",
        help="Omit raw blobs and redact textual metadata in the exported bundle",
    )
    export_case.set_defaults(func=_cmd_export_case)

    backup = sub.add_parser("backup", help="Create a local backup archive of cases/config")
    backup.add_argument("output", help="Output zip path")
    backup.add_argument("--data-dir", default=None)
    backup.set_defaults(func=_cmd_backup)

    restore = sub.add_parser("restore", help="Restore a local backup archive")
    restore.add_argument("archive", help="Backup zip path")
    restore.add_argument("--data-dir", default=None)
    restore.add_argument("--overwrite", action="store_true")
    restore.set_defaults(func=_cmd_restore)

    encrypt = sub.add_parser(
        "encrypt",
        help="Encrypt case databases at rest with SQLCipher (uses SCOUT_DB_PASSPHRASE)",
    )
    encrypt.add_argument("--data-dir", default=None)
    encrypt.add_argument(
        "--yes", action="store_true", help="Confirm in-place encryption (required)"
    )
    encrypt.set_defaults(func=_cmd_encrypt)

    decrypt = sub.add_parser(
        "decrypt",
        help="Decrypt case databases to plaintext SQLite (uses SCOUT_DB_PASSPHRASE)",
    )
    decrypt.add_argument("--data-dir", default=None)
    decrypt.add_argument(
        "--yes", action="store_true", help="Confirm in-place decryption (required)"
    )
    decrypt.set_defaults(func=_cmd_decrypt)

    verify = sub.add_parser("verify", help="Verify event chains and blob integrity")
    verify.add_argument("--data-dir", default=None)
    verify.add_argument("--json", action="store_true")
    verify.set_defaults(func=_cmd_verify)

    status = sub.add_parser("status", help="Show local API status via client SDK")
    _add_client_args(status)
    status.set_defaults(func=_cmd_status)

    cases = sub.add_parser("cases", help="List local cases via client SDK")
    _add_client_args(cases)
    cases.set_defaults(func=_cmd_cases)

    search = sub.add_parser(
        "search",
        help="Full-text search across local cases, maps, evidence, and events",
    )
    _add_client_args(search)
    search.add_argument("query")
    search.add_argument("--case-id", default=None)
    search.add_argument("--limit", type=int, default=30)
    search.add_argument("--offset", type=int, default=0)
    search.add_argument("--json", action="store_true")
    search.set_defaults(func=_cmd_search)

    case_create = sub.add_parser("case-create", help="Create a case via client SDK")
    _add_client_args(case_create)
    case_create.add_argument("--title", required=True)
    case_create.add_argument("--question", required=True)
    case_create.add_argument("--selector", required=True)
    case_create.add_argument("--scope", required=True)
    case_create.add_argument("--authorization", required=True)
    case_create.set_defaults(func=_cmd_case_create)

    case_map = sub.add_parser("case-map", help="Show a case research map")
    _add_client_args(case_map)
    case_map.add_argument("case_id")
    case_map.set_defaults(func=_cmd_case_map)

    dossier = sub.add_parser("dossier", help="Show the subject dossier for a case")
    _add_client_args(dossier)
    dossier.add_argument("case_id")
    dossier.add_argument("--branch-id", default=None)
    dossier.add_argument("--output", default=None)
    dossier.set_defaults(func=_cmd_dossier)

    run = sub.add_parser("run", help="Start an investigation run for a case")
    _add_client_args(run)
    run.add_argument("case_id")
    run.add_argument(
        "--mode",
        choices=[AutonomyMode.RESTRICTED.value, AutonomyMode.UNRESTRICTED.value],
        default=AutonomyMode.RESTRICTED.value,
    )
    run.add_argument("--playbook", default="person_username")
    run.add_argument("--max-steps", type=int, default=12)
    run.add_argument("--no-wait", action="store_true")
    run.set_defaults(func=_cmd_run)

    approve = sub.add_parser("approve", help="Approve or deny a pending tool call")
    _add_client_args(approve)
    approve.add_argument("case_id")
    approve.add_argument("approval_id", nargs="?")
    approve.add_argument("--deny", action="store_true")
    approve.add_argument("--note", default=None)
    approve.add_argument("--no-wait", action="store_true")
    approve.set_defaults(func=_cmd_approve)

    case_report = sub.add_parser("case-report", help="Export a case report")
    _add_client_args(case_report)
    case_report.add_argument("case_id")
    case_report.add_argument(
        "--format",
        choices=["json", "markdown", "md", "html", "pdf"],
        default="markdown",
    )
    case_report.add_argument("--output", default=None)
    case_report.set_defaults(func=_cmd_case_report)

    classify = sub.add_parser("classify", help="Classify a selector target deterministically")
    classify.add_argument("value")
    classify.add_argument("--override", default=None, help="Operator override type")
    classify.add_argument("--json", action="store_true")
    classify.set_defaults(func=_cmd_classify)

    diagnostics = sub.add_parser("diagnostics", help="Show local diagnostics")
    _add_client_args(diagnostics)
    diagnostics.add_argument("case_id", nargs="?")
    diagnostics.set_defaults(func=_cmd_diagnostics)

    skills = sub.add_parser("skills", help="List or show built-in OSINT skills")
    skills.add_argument("skill_id", nargs="?", default=None)
    skills.add_argument(
        "--format",
        choices=["json", "markdown", "md"],
        default="markdown",
        help="Output format when showing a skill (default: markdown)",
    )
    skills.set_defaults(func=_cmd_skills)

    team = sub.add_parser("team", help="List local team members")
    _add_client_args(team)
    team.set_defaults(func=_cmd_team)

    team_add = sub.add_parser("team-add", help="Create a local team member + token")
    _add_client_args(team_add)
    team_add.add_argument("name")
    team_add.add_argument("--role", choices=["viewer", "analyst", "admin"], default="viewer")
    team_add.set_defaults(func=_cmd_team_add)

    attachment_upload = sub.add_parser(
        "attachment-upload", help="Upload a case attachment via client SDK"
    )
    _add_client_args(attachment_upload)
    attachment_upload.add_argument("case_id")
    attachment_upload.add_argument("file")
    attachment_upload.add_argument("--filename", default=None)
    attachment_upload.add_argument("--source", default=None)
    attachment_upload.set_defaults(func=_cmd_attachment_upload)

    attachment_analyze = sub.add_parser(
        "attachment-analyze", help="Statically or sandbox-analyze a case attachment"
    )
    _add_client_args(attachment_analyze)
    attachment_analyze.add_argument("case_id")
    attachment_analyze.add_argument("attachment_id")
    attachment_analyze.add_argument(
        "--sandbox",
        choices=["static", "auto", "docker", "bubblewrap"],
        default="static",
    )
    attachment_analyze.add_argument("--command", nargs="+", default=None)
    attachment_analyze.add_argument("--timeout", type=float, default=30.0)
    attachment_analyze.set_defaults(func=_cmd_attachment_analyze)

    watchlist = sub.add_parser("watchlist", help="Manage local monitoring watchlists")
    watch_sub = watchlist.add_subparsers(dest="watchlist_command", required=True)

    watch_add = watch_sub.add_parser("add", help="Create a local watchlist")
    _add_client_args(watch_add)
    watch_add.add_argument("--name", "--title", dest="name", required=True)
    watch_add.add_argument("--selector", required=True)
    watch_add.add_argument("--question", required=True)
    watch_add.add_argument("--playbook", default="auto")
    watch_add.add_argument(
        "--mode",
        choices=[AutonomyMode.RESTRICTED.value, AutonomyMode.UNRESTRICTED.value],
        default=AutonomyMode.RESTRICTED.value,
    )
    watch_add.add_argument("--provider-profile", default=None)
    watch_add.add_argument("--model", default=None)
    watch_add.add_argument("--max-steps", type=int, default=12)
    watch_add.add_argument("--interval-seconds", type=int, default=None)
    watch_add.add_argument("--scope", default=None)
    watch_add.add_argument("--authorization", default=None)
    watch_add.add_argument("--disabled", action="store_true")
    watch_add.set_defaults(func=_cmd_watchlist_add)

    watch_list = watch_sub.add_parser("list", help="List local watchlists")
    _add_client_args(watch_list)
    watch_list.set_defaults(func=_cmd_watchlist_list)

    watch_show = watch_sub.add_parser("show", help="Show a watchlist")
    _add_client_args(watch_show)
    watch_show.add_argument("watchlist_id")
    watch_show.set_defaults(func=_cmd_watchlist_show)

    watch_update = watch_sub.add_parser("update", help="Update a watchlist")
    _add_client_args(watch_update)
    watch_update.add_argument("watchlist_id")
    watch_update.add_argument("--name", "--title", dest="name", default=None)
    watch_update.add_argument("--selector", default=None)
    watch_update.add_argument("--question", default=None)
    watch_update.add_argument("--playbook", default=None)
    watch_update.add_argument(
        "--mode",
        choices=[AutonomyMode.RESTRICTED.value, AutonomyMode.UNRESTRICTED.value],
        default=None,
    )
    watch_update.add_argument("--provider-profile", default=None)
    watch_update.add_argument("--model", default=None)
    watch_update.add_argument("--max-steps", type=int, default=None)
    watch_update.add_argument("--interval-seconds", type=int, default=None)
    watch_update.add_argument("--scope", default=None)
    watch_update.add_argument("--authorization", default=None)
    watch_update.add_argument("--clear-provider-profile", action="store_true")
    watch_update.add_argument("--clear-model", action="store_true")
    watch_update.add_argument("--clear-interval", action="store_true")
    watch_update.add_argument("--clear-scope", action="store_true")
    watch_update.add_argument("--clear-authorization", action="store_true")
    watch_update.add_argument("--enable", action="store_true")
    watch_update.add_argument("--disable", action="store_true")
    watch_update.set_defaults(func=_cmd_watchlist_update)

    watch_remove = watch_sub.add_parser("remove", help="Delete a watchlist and its history")
    _add_client_args(watch_remove)
    watch_remove.add_argument("watchlist_id")
    watch_remove.set_defaults(func=_cmd_watchlist_remove)

    watch_run = watch_sub.add_parser("run", help="Run a watchlist check now")
    _add_client_args(watch_run)
    watch_run.add_argument("watchlist_id")
    watch_run.add_argument("--no-wait", action="store_true")
    watch_run.set_defaults(func=_cmd_watchlist_run)

    watch_changes = watch_sub.add_parser("changes", help="Show stored watchlist changes")
    _add_client_args(watch_changes)
    watch_changes.add_argument("watchlist_id")
    watch_changes.add_argument("--limit", type=int, default=None)
    watch_changes.set_defaults(func=_cmd_watchlist_changes)

    watch_runs = watch_sub.add_parser("runs", help="Show stored watchlist runs")
    _add_client_args(watch_runs)
    watch_runs.add_argument("watchlist_id")
    watch_runs.add_argument("--limit", type=int, default=None)
    watch_runs.set_defaults(func=_cmd_watchlist_runs)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
