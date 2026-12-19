"""Scout CLI: local server, demo, benchmark, and schema export."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

from .domain.export import write_json_schemas
from .domain.policy import AutonomyMode


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .api.app import create_app
    from .runtime.service import ScoutService

    service = ScoutService(data_dir=args.data_dir)
    app = create_app(service)
    print(f"Scout AI local server: http://{args.host}:{args.port}")
    print(f"Local data dir: {service.data_dir}")
    print(f"Local API token file: {service.data_dir / 'api_token'}")
    try:
        uvicorn.run(app, host=args.host, port=args.port, log_level=args.log_level)
    finally:
        service.close()
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    from .providers.demo import DemoProvider
    from .runtime.report import ReportBuilder
    from .runtime.service import ScoutService

    def run_in(data_dir: Path) -> int:
        service = ScoutService(data_dir=data_dir, provider=DemoProvider(), token="cli-demo-token")
        try:
            case = service.create_case(
                title="Demo — @demo synthetic fixture",
                question="Which synthetic profiles belong to @demo?",
                selector="@demo",
                scope="Synthetic fixture demo; offline only",
                authorization="Synthetic fixture data only",
            )
            mode = AutonomyMode(args.mode)
            run = service.start_run(
                case.id,
                mode=mode,
                playbook="person_username",
                max_steps=8,
                background=False,
            )
            report = service.build_report(case.id)
            print(f"Case: {case.id}")
            print(f"Run: {run.id} — status={run.status.value}")
            print(f"Confirmed findings: {len(report['confirmed_findings'])}")
            print(f"Findings needing review: {len(report['findings_needing_review'])}")
            print()
            print(ReportBuilder.to_markdown(report))
            return 0 if run.status.value == "completed" else 1
        finally:
            service.close()

    if args.data_dir:
        return run_in(Path(args.data_dir))
    with tempfile.TemporaryDirectory(prefix="scout-demo-") as tmp:
        return run_in(Path(tmp) / "data")


def _cmd_benchmark(args: argparse.Namespace) -> int:
    from .benchmarks.runner import run_benchmark

    result: dict[str, Any] = run_benchmark()
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def _cmd_export_schemas(args: argparse.Namespace) -> int:
    written = write_json_schemas(Path(args.output_dir))
    print(f"Wrote {len(written)} JSON Schemas to {args.output_dir}")
    return 0


def _cmd_mcp_server(_: argparse.Namespace) -> int:
    from .mcp_server.server import main as mcp_main

    mcp_main()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="scout", description="Scout AI local OSINT harness")
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="Run the local API + web UI")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--data-dir", default=None)
    serve.add_argument("--log-level", default="info")
    serve.set_defaults(func=_cmd_serve)

    demo = sub.add_parser("demo", help="Run an offline fixture demo end-to-end")
    demo.add_argument("--data-dir", default=None)
    demo.add_argument(
        "--mode",
        choices=[AutonomyMode.RESTRICTED.value, AutonomyMode.UNRESTRICTED.value],
        default=AutonomyMode.UNRESTRICTED.value,
    )
    demo.set_defaults(func=_cmd_demo)

    benchmark = sub.add_parser("benchmark", help="Run the starter benchmark")
    benchmark.set_defaults(func=_cmd_benchmark)

    schemas = sub.add_parser("export-schemas", help="Export domain JSON Schemas")
    schemas.add_argument("output_dir", nargs="?", default="schemas")
    schemas.set_defaults(func=_cmd_export_schemas)

    mcp_server = sub.add_parser("mcp-server", help="Expose Scout as a stdio MCP server")
    mcp_server.set_defaults(func=_cmd_mcp_server)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
