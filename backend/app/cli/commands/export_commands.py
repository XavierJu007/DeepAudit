"""Report, patch, SARIF, and IDE diagnostics export CLI command handlers."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.parse
from typing import Any

import httpx

from app.mcp.protocol import sanitize_mcp_payload
from app.services.ide_diagnostics_exporter import export_ide_diagnostics
from app.services.sarif_export import export_task_sarif

from . import _cli_attr
from .constants import _BINARY_EXPORT_FORMATS, _EXCLUDED_AGENT_STATUSES
from .findings_gate import _load_pr_findings_json
from .http_io import (
    _api_v1_prefix,
    _as_dict,
    _as_list,
    _attach_patch_verification,
    _fetch_task_and_findings,
    _make_client,
    _request_bytes,
    _request_json,
    _resolve_base_url,
    _resolve_token,
    _write_output_file,
)


def _run_export(
    args: argparse.Namespace,
    *,
    transport: httpx.BaseTransport | None = None,
) -> int:
    base_url = _resolve_base_url(args.base_url)
    token = _resolve_token(args.token)
    api = _api_v1_prefix(base_url)
    task_id = args.task_id.strip()
    url = f"{api}/agent-tasks/{urllib.parse.quote(task_id, safe='')}/export"
    params = {"format": args.format, "locale": args.locale}

    with _make_client(transport=transport) as client:
        data, headers = _request_bytes(client, "GET", url, token, params=params)

    content_type = headers.get("content-type", "application/octet-stream")
    if args.output:
        out_path = _write_output_file(args.output, data)
        print(
            f"ShadowLens Export saved: format={args.format}, bytes={len(data)}, "
            f"content_type={content_type}, path={out_path}"
        )
        return 0

    if args.format in _BINARY_EXPORT_FORMATS:
        print(
            f"Error: Binary format '{args.format}' ({len(data)} bytes) requires -o/--output <path>.",
            file=sys.stderr,
        )
        return 1

    text = data.decode("utf-8", errors="replace")
    if token:
        text = text.replace(token, "[REDACTED]")
    print(text, end="" if text.endswith("\n") else "\n")
    return 0


def _run_patches(
    args: argparse.Namespace,
    *,
    transport: httpx.BaseTransport | None = None,
    verified_only: bool = False,
) -> int:
    base_url = _resolve_base_url(args.base_url)
    token = _resolve_token(args.token)
    api = _api_v1_prefix(base_url)
    task_id = args.task_id.strip()

    with _make_client(transport=transport) as client:
        task_data, findings = _fetch_task_and_findings(client, api, task_id, token)

    repo_stats = _as_dict(task_data.get("repo_stats"))
    pv_map = _as_dict(repo_stats.get("patch_verification"))

    patches: list[dict[str, Any]] = []
    status_counts: dict[str, int] = {}
    verified_count = 0

    for item in findings:
        verdict = str(item.get("critic_verdict") or "").strip().lower()
        status = str(item.get("status") or "").strip().lower()
        if verdict == "rejected_fp" or status in _EXCLUDED_AGENT_STATUSES:
            continue
        fid = str(item.get("id") or "")
        meta = _as_dict(item.get("finding_metadata"))
        candidate_id = str(item.get("candidate_id") or meta.get("candidate_id") or "").strip()
        raw_pv: Any = pv_map.get(fid)
        if not isinstance(raw_pv, dict) and candidate_id:
            raw_pv = pv_map.get(candidate_id)
        if not isinstance(raw_pv, dict):
            raw_pv = meta.get("patch_verification")
        pv_entry: dict[str, Any] | None = raw_pv if isinstance(raw_pv, dict) else None

        raw_diff = item.get("fix_code")
        if (not isinstance(raw_diff, str) or not raw_diff.strip()) and pv_entry is not None:
            raw_diff = pv_entry.get("applied_diff")
        fix_diff = raw_diff if isinstance(raw_diff, str) and raw_diff.strip() else None

        if fix_diff is None and pv_entry is None:
            continue

        patch_status = (
            str(pv_entry.get("patch_status") or "unverified")
            if pv_entry is not None
            else "unverified"
        )
        if verified_only and patch_status != "patch_verified":
            continue
        status_counts[patch_status] = status_counts.get(patch_status, 0) + 1
        if patch_status == "patch_verified":
            verified_count += 1

        patches.append(
            {
                "finding_id": fid,
                "title": item.get("title") or "",
                "severity": item.get("severity") or "info",
                "file_path": item.get("file_path") or "",
                "line_start": item.get("line_start"),
                "fix_diff": fix_diff,
                "patch_status": patch_status,
                "patch_verification": pv_entry,
            }
        )

    payload = sanitize_mcp_payload(
        {
            "task_id": task_id,
            "total_patches": len(patches),
            "verified_count": verified_count,
            "patch_verification_summary": status_counts,
            "patches": patches,
        }
    )
    payload_dict = _as_dict(payload)
    payload_patches = _as_list(payload_dict.get("patches"))

    if args.output:
        if args.json:
            out_bytes = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        else:
            chunks: list[str] = []
            for p in payload_patches:
                if isinstance(p, dict) and p.get("fix_diff"):
                    chunks.append(
                        f"# finding={p['finding_id']} status={p['patch_status']} "
                        f"file={p['file_path']}\n{str(p['fix_diff']).rstrip()}\n"
                    )
            out_bytes = "\n".join(chunks).encode("utf-8")
        _write_output_file(args.output, out_bytes)

    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    print(
        f"ShadowLens Patches for {task_id}: total={payload_dict.get('total_patches', 0)}, "
        f"verified={payload_dict.get('verified_count', 0)}"
    )
    for p in payload_patches:
        if isinstance(p, dict):
            print(
                f"- [{p['patch_status']}] ({p['severity']}) {p['finding_id']} "
                f"{p['file_path']}: {p['title']}"
            )
    if args.output:
        print(f"Patches written to: {args.output}")
    return 0


def _run_export_sarif(
    args: argparse.Namespace,
    *,
    transport: httpx.BaseTransport | None = None,
) -> int:
    has_task = bool(args.task_id)
    has_file = bool(args.findings_json)
    if has_task == has_file:
        raise ValueError("Specify either --task-id or --findings-json.")

    if has_file:
        findings, _ = _load_pr_findings_json(args.findings_json)
        sarif_doc = export_task_sarif({"id": "local-export"}, findings, kind="agent")
    else:
        base_url = _resolve_base_url(args.base_url)
        token = _resolve_token(args.token)
        api = _api_v1_prefix(base_url)
        task_id = urllib.parse.quote(args.task_id.strip(), safe="")
        with _make_client(transport=transport) as client:
            sarif_doc = _request_json(
                client, "GET", f"{api}/agent-tasks/{task_id}/export/sarif", token
            )

    sanitized = sanitize_mcp_payload(sarif_doc)
    rendered = json.dumps(sanitized, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        out_path = _write_output_file(args.output, rendered.encode("utf-8"))
        print(f"SARIF written to: {out_path}")
    else:
        print(rendered, end="")
    return 0


def _run_export_patch(
    args: argparse.Namespace,
    *,
    transport: httpx.BaseTransport | None = None,
) -> int:
    return _cli_attr("_run_patches", _run_patches)(
        args, transport=transport, verified_only=bool(args.verified_only)
    )


def _run_export_ide_diagnostics(
    args: argparse.Namespace,
    *,
    transport: httpx.BaseTransport | None = None,
) -> int:
    has_task = bool(args.task_id)
    has_file = bool(args.findings_json)
    if has_task == has_file:
        raise ValueError("Specify either --task-id or --findings-json.")

    task_id: str | None = args.task_id.strip() if args.task_id else None
    if has_file:
        findings, pv_map = _load_pr_findings_json(args.findings_json)
        findings = _attach_patch_verification(findings, pv_map)
    else:
        assert task_id is not None
        base_url = _resolve_base_url(args.base_url)
        token = _resolve_token(args.token)
        api = _api_v1_prefix(base_url)
        with _make_client(transport=transport) as client:
            task_data, findings = _fetch_task_and_findings(client, api, task_id, token)
        repo_stats = _as_dict(task_data.get("repo_stats"))
        raw_pv_map = repo_stats.get("patch_verification")
        pv_map = raw_pv_map if isinstance(raw_pv_map, dict) else None
        findings = _attach_patch_verification(findings, pv_map)

    payload = export_ide_diagnostics(
        findings,
        format=args.format,
        task_id=task_id,
        source_name=args.source,
    )
    rendered = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        out_path = _write_output_file(args.output, rendered.encode("utf-8"))
        if args.json:
            print(rendered, end="")
        else:
            count_key = "total_findings" if args.format == "lsp" else "total_entries"
            print(
                f"ShadowLens IDE Diagnostics ({args.format}) written to: {out_path} "
                f"(items={payload.get(count_key, 0)})"
            )
        return 0

    if args.format == "vscode_matcher" and not args.json:
        for entry in payload.get("entries", []):
            print(
                f"{entry['file']}:{entry['line']}:{entry['col']}: "
                f"{entry['severity']} [{entry['code']}] {entry['message']}"
            )
        return 0

    print(rendered, end="")
    return 0
