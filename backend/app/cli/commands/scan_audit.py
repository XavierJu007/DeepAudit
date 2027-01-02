"""Audit, instant single-file analysis, and unified scan CLI command handlers."""

from __future__ import annotations

import argparse
import json
import time
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

from app.mcp.protocol import sanitize_mcp_payload

from . import _cli_attr
from .constants import _SUCCESS_TASK_STATUSES, _TERMINAL_TASK_STATUSES
from .http_io import (
    _api_v1_prefix,
    _as_dict,
    _as_list,
    _infer_language,
    _make_client,
    _request_json,
    _resolve_base_url,
    _resolve_token,
    _write_output_file,
)


def _run_audit(
    args: argparse.Namespace,
    *,
    transport: httpx.BaseTransport | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> int:
    if not args.project_id and not args.task_id:
        raise ValueError("Provide --project-id to start an audit or --task-id to poll one.")
    if args.poll_interval <= 0:
        raise ValueError("--poll-interval must be > 0.")
    if args.timeout <= 0:
        raise ValueError("--timeout must be > 0.")

    base_url = _resolve_base_url(args.base_url)
    token = _resolve_token(args.token)
    api = _api_v1_prefix(base_url)

    with _make_client(transport=transport) as client:
        if args.task_id:
            task_id = args.task_id.strip()
            task_data = _request_json(
                client,
                "GET",
                f"{api}/agent-tasks/{urllib.parse.quote(task_id, safe='')}",
                token,
            )
        else:
            payload: dict[str, Any] = {
                "project_id": args.project_id.strip(),
                "audit_profile": args.profile,
                "engine_mode": args.engine_mode,
                "audit_domain": args.audit_domain,
            }
            if args.name:
                payload["name"] = args.name
            if args.branch:
                payload["branch_name"] = args.branch
            if args.diff_base:
                payload["diff_base"] = args.diff_base
            task_data = _request_json(
                client,
                "POST",
                f"{api}/agent-tasks/",
                token,
                json_body=payload,
            )
            task_id = str(task_data.get("id") or "")
            if not task_id:
                raise RuntimeError("API response did not contain a task id.")

        if not args.no_wait:
            deadline = time.monotonic() + args.timeout
            while str(task_data.get("status") or "").lower() not in _TERMINAL_TASK_STATUSES:
                if time.monotonic() >= deadline:
                    raise RuntimeError(
                        f"Timed out waiting for audit task {task_id} after {args.timeout:g}s."
                    )
                sleep_fn(args.poll_interval)
                task_data = _request_json(
                    client,
                    "GET",
                    f"{api}/agent-tasks/{urllib.parse.quote(task_id, safe='')}",
                    token,
                )

        status = str(task_data.get("status") or "").lower()
        sarif_written: str | None = None
        if args.sarif_out and status in _SUCCESS_TASK_STATUSES:
            sarif_doc = _request_json(
                client,
                "GET",
                f"{api}/agent-tasks/{urllib.parse.quote(task_id, safe='')}/export/sarif",
                token,
            )
            out_path = _write_output_file(
                args.sarif_out,
                (json.dumps(sarif_doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
            )
            sarif_written = str(out_path)

    sanitized = sanitize_mcp_payload(task_data)
    if args.json:
        output = dict(sanitized) if isinstance(sanitized, dict) else {"task": sanitized}
        if sarif_written is not None:
            output["sarif_out"] = sarif_written
        print(json.dumps(output, ensure_ascii=False, indent=2))
    else:
        sanitized_dict = _as_dict(sanitized)
        findings_count = sanitized_dict.get("findings_count", 0)
        print(
            f"ShadowLens Audit {task_id}: status={status or 'unknown'} "
            f"(findings={findings_count}, critical={sanitized_dict.get('critical_count', 0)}, "
            f"high={sanitized_dict.get('high_count', 0)})."
        )
        if sarif_written is not None:
            print(f"SARIF written to: {sarif_written}")

    if args.no_wait:
        return 0
    return 0 if status in _SUCCESS_TASK_STATUSES else 1


def _run_instant(
    args: argparse.Namespace,
    *,
    transport: httpx.BaseTransport | None = None,
) -> int:
    target = Path(args.file)
    if not target.exists() or not target.is_file():
        raise ValueError(f"Input file not found: {args.file}")
    code = target.read_text(encoding="utf-8", errors="replace")
    language = _infer_language(target, args.language)

    if args.local:
        from app.api.v1.endpoints.scan import _run_deterministic_instant_analysis

        findings = _run_deterministic_instant_analysis(code, language, args.domain)
        result: dict[str, Any] = {
            "language": language,
            "audit_domain": args.domain,
            "llm_used": False,
            "deterministic_findings": findings,
            "total_findings": len(findings),
        }
    else:
        base_url = _resolve_base_url(args.base_url)
        token = _resolve_token(args.token)
        api = _api_v1_prefix(base_url)
        with _make_client(transport=transport) as client:
            result = _request_json(
                client,
                "POST",
                f"{api}/scan/instant",
                token,
                json_body={
                    "code": code,
                    "language": language,
                    "audit_domain": args.domain,
                },
            )

    sanitized = sanitize_mcp_payload(result)
    if args.json:
        print(json.dumps(sanitized, ensure_ascii=False, indent=2))
        return 0

    data = _as_dict(sanitized)
    det_list = _as_list(data.get("deterministic_findings"))
    issue_list = _as_list(data.get("issues"))
    mode_label = "local" if args.local else "remote"
    print(
        f"ShadowLens Instant ({mode_label}) language={language}, domain={args.domain}: "
        f"deterministic={len(det_list)}, llm_issues={len(issue_list)}"
    )
    for item in det_list[:20]:
        if isinstance(item, dict):
            print(
                f"- [{item.get('severity', 'info')}] ({item.get('issue_domain', args.domain)}) "
                f"L{item.get('line_start', item.get('line', 1))}: {item.get('title', '')}"
            )
    for item in issue_list[:20]:
        if isinstance(item, dict):
            print(
                f"- [{item.get('severity', 'info')}] "
                f"L{item.get('line_number', item.get('line', 1))}: "
                f"{item.get('title') or item.get('message') or ''}"
            )
    return 0


def _run_scan(
    args: argparse.Namespace,
    *,
    transport: httpx.BaseTransport | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> int:
    has_file = bool(args.file)
    has_remote = bool(args.project_id or args.task_id)
    if has_file == has_remote:
        raise ValueError(
            "Specify either --file for single-file scan or --project-id/--task-id for an audit scan."
        )
    if has_file:
        return _cli_attr("_run_instant", _run_instant)(args, transport=transport)
    return _cli_attr("_run_audit", _run_audit)(args, transport=transport, sleep_fn=sleep_fn)
