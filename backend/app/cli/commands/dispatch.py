"""Top-level CLI command dispatcher."""

from __future__ import annotations

import os
import sys
import time
from collections.abc import Callable, Sequence

import httpx

from . import _cli_attr
from .diff_gate import _run_compare, _run_diff, _run_sarif
from .export_commands import (
    _run_export,
    _run_export_ide_diagnostics,
    _run_export_patch,
    _run_export_sarif,
    _run_patches,
)
from .http_io import _scrub
from .ops_commands import _run_benchmark, _run_doctor, _run_governance, _run_mcp_serve
from .parser import _build_parser
from .pr_commands import _run_pr_audit, _run_pr_review
from .scan_audit import _run_audit, _run_instant, _run_scan


def main(
    argv: Sequence[str] | None = None,
    *,
    transport: httpx.BaseTransport | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> int:
    parser = _cli_attr("_build_parser", _build_parser)()
    args = parser.parse_args(list(argv) if argv is not None else None)
    raw_token = (
        getattr(args, "token", None)
        or os.environ.get("SHADOWLENS_TOKEN")
        or os.environ.get("SHADOWLENS_API_TOKEN")
        or ""
    )

    try:
        if args.command == "scan":
            return _cli_attr("_run_scan", _run_scan)(args, transport=transport, sleep_fn=sleep_fn)
        if args.command == "audit":
            return _cli_attr("_run_audit", _run_audit)(args, transport=transport, sleep_fn=sleep_fn)
        if args.command == "diff":
            return _cli_attr("_run_diff", _run_diff)(args, transport=transport)
        if args.command == "compare":
            return _cli_attr("_run_compare", _run_compare)(args, transport=transport)
        if args.command == "benchmark":
            return _cli_attr("_run_benchmark", _run_benchmark)(args, transport=transport)
        if args.command == "sarif":
            return _cli_attr("_run_sarif", _run_sarif)(args)
        if args.command == "pr-review":
            return _cli_attr("_run_pr_review", _run_pr_review)(args, transport=transport)
        if args.command == "pr-audit":
            return _cli_attr("_run_pr_audit", _run_pr_audit)(args)
        if args.command == "export":
            return _cli_attr("_run_export", _run_export)(args, transport=transport)
        if args.command == "export-sarif":
            return _cli_attr("_run_export_sarif", _run_export_sarif)(args, transport=transport)
        if args.command == "export-patch":
            return _cli_attr("_run_export_patch", _run_export_patch)(args, transport=transport)
        if args.command == "export-ide-diagnostics":
            return _cli_attr("_run_export_ide_diagnostics", _run_export_ide_diagnostics)(
                args, transport=transport
            )
        if args.command == "instant":
            return _cli_attr("_run_instant", _run_instant)(args, transport=transport)
        if args.command == "governance":
            return _cli_attr("_run_governance", _run_governance)(args, transport=transport)
        if args.command == "patches":
            return _cli_attr("_run_patches", _run_patches)(args, transport=transport)
        if args.command == "doctor":
            return _cli_attr("_run_doctor", _run_doctor)(args, transport=transport)
        if args.command == "mcp-serve":
            return _cli_attr("_run_mcp_serve", _run_mcp_serve)(args)
        raise ValueError(f"Unknown command: {args.command}")
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Error: {_scrub(str(exc), raw_token)}", file=sys.stderr)
        return 1
