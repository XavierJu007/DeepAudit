"""PR audit (offline gate + git diff) and PR/MR inline review CLI command handlers."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import urllib.parse
from pathlib import Path
from typing import Any

import httpx

from app.mcp.protocol import sanitize_mcp_payload
from app.services.pr_audit_renderer import (
    build_pr_annotations,
    evaluate_pr_gate,
    render_pr_markdown,
)
from app.services.sarif_export import export_task_sarif

from . import _cli_attr
from .constants import _GIT_REF_RE
from .findings_gate import _load_pr_findings_json
from .http_io import (
    _api_v1_prefix,
    _as_dict,
    _make_client,
    _request_json,
    _resolve_base_url,
    _resolve_token,
    _scrub,
    _write_output_file,
)


def _validate_git_ref(raw_ref: str, *, label: str) -> str:
    if not isinstance(raw_ref, str) or not raw_ref or raw_ref != raw_ref.strip():
        raise ValueError(f"Invalid {label}: must be a non-empty git ref.")
    if raw_ref.startswith("-"):
        raise ValueError(f"Invalid {label}: git ref must not start with '-'.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_ref):
        raise ValueError(f"Invalid {label}: control characters are not allowed.")
    if not _GIT_REF_RE.fullmatch(raw_ref):
        raise ValueError(f"Invalid {label}: contains disallowed characters.")
    if ".." in raw_ref or "//" in raw_ref or raw_ref.endswith("/") or raw_ref.endswith(".lock"):
        raise ValueError(f"Invalid {label}: unsafe git ref syntax.")
    return raw_ref


def _collect_git_changed_files(
    repo: str,
    base_ref: str,
    head_ref: str,
    *,
    raw_token: str = "",
) -> list[str]:
    if not repo or "\x00" in repo:
        raise ValueError("Invalid --repo path.")
    repo_path = Path(repo).resolve()
    if not repo_path.is_dir():
        raise ValueError(f"Repository directory not found: {repo}")
    safe_base = _validate_git_ref(base_ref, label="--base-ref")
    safe_head = _validate_git_ref(head_ref, label="--head-ref")
    subproc = _cli_attr("subprocess", subprocess)
    proc = subproc.run(
        ["git", "-C", str(repo_path), "diff", "--name-only", safe_base, safe_head, "--"],
        shell=False,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        err = _scrub((proc.stderr or proc.stdout or "").strip(), raw_token)
        raise RuntimeError(f"git diff failed (exit {proc.returncode}): {err}")
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def _run_pr_audit(args: argparse.Namespace) -> int:
    if args.max_annotations < 0:
        raise ValueError("--max-annotations must be >= 0.")
    if args.max_count < 0:
        raise ValueError("--max-count must be >= 0.")
    if bool(args.base_ref) != bool(args.head_ref):
        raise ValueError("Provide both --base-ref and --head-ref when computing git diff.")

    raw_token = (
        os.environ.get("SHADOWLENS_TOKEN") or os.environ.get("SHADOWLENS_API_TOKEN") or ""
    )
    changed_files: list[str] | None = None
    base_ref: str | None = None
    head_ref: str | None = None
    if args.base_ref and args.head_ref:
        base_ref = _validate_git_ref(args.base_ref, label="--base-ref")
        head_ref = _validate_git_ref(args.head_ref, label="--head-ref")
        changed_files = _collect_git_changed_files(
            args.repo, base_ref, head_ref, raw_token=raw_token
        )

    findings, patch_verification = _load_pr_findings_json(args.findings_json)
    gate = evaluate_pr_gate(findings, fail_on=args.fail_on, max_count=args.max_count)
    markdown = render_pr_markdown(
        findings,
        patch_verification=patch_verification,
        base_ref=base_ref,
        head_ref=head_ref,
        changed_files=changed_files,
        fail_on=args.fail_on,
        max_count=args.max_count,
    )
    annotations = build_pr_annotations(
        findings,
        max_annotations=args.max_annotations,
        patch_verification=patch_verification,
    )

    if args.markdown_out:
        _write_output_file(args.markdown_out, markdown.encode("utf-8"))
    if args.annotations_out:
        _write_output_file(
            args.annotations_out,
            (json.dumps(annotations, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
        )
    if args.sarif_out:
        sarif_doc = export_task_sarif(
            {"id": "pr-audit"},
            findings,
            kind="agent",
        )
        _write_output_file(
            args.sarif_out,
            (json.dumps(sarif_doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
        )

    result_payload = sanitize_mcp_payload(
        {
            **gate,
            "base_ref": base_ref,
            "head_ref": head_ref,
            "changed_files_count": len(changed_files) if changed_files is not None else None,
            "annotations_count": len(annotations),
            "markdown_out": args.markdown_out,
            "annotations_out": args.annotations_out,
            "sarif_out": args.sarif_out,
        }
    )
    if args.json:
        print(json.dumps(result_payload, ensure_ascii=False, indent=2))
    else:
        changed_label = (
            f", changed_files={len(changed_files)}" if changed_files is not None else ""
        )
        print(
            f"ShadowLens PR Audit {gate['verdict']}: blocking={gate['blocking_count']}, "
            f"max_count={args.max_count}, evaluated={gate['evaluated_count']}, "
            f"annotations={len(annotations)}{changed_label}."
        )
    return 0 if gate["passed"] else 2


def _run_pr_review(
    args: argparse.Namespace,
    *,
    transport: httpx.BaseTransport | None = None,
) -> int:
    if args.pr <= 0:
        raise ValueError("--pr must be a positive integer.")
    if args.max_comments < 0:
        raise ValueError("--max-comments must be >= 0.")

    base_url = _resolve_base_url(args.base_url)
    token = _resolve_token(args.token)
    api = _api_v1_prefix(base_url)
    task_id = args.task_id.strip()
    body: dict[str, Any] = {
        "provider": args.provider,
        "repo": args.repo.strip(),
        "pr_number": args.pr,
        "dry_run": not args.post,
        "only_new": not args.all_active,
        "post_commit_status": bool(args.post_status),
        "max_inline_comments": args.max_comments,
    }
    if args.commit_sha:
        body["commit_sha"] = args.commit_sha.strip()
    if args.api_base:
        body["api_base"] = args.api_base.strip()
    if args.baseline_task_id:
        body["baseline_task_id"] = args.baseline_task_id.strip()

    url = f"{api}/agent-tasks/{urllib.parse.quote(task_id, safe='')}/pr-review"
    with _make_client(transport=transport) as client:
        result = _request_json(client, "POST", url, token, json_body=body)

    sanitized = sanitize_mcp_payload(result)
    if args.json:
        print(json.dumps(sanitized, ensure_ascii=False, indent=2))
    else:
        data = _as_dict(sanitized)
        mode = "DRY-RUN" if data.get("dry_run", True) else "POSTED"
        print(
            f"ShadowLens PR Review ({mode}) {args.provider} {args.repo}#{args.pr}: "
            f"inline_comments={data.get('inline_comments_count', 0)}, "
            f"commit_status={data.get('commit_status', 'unknown')}."
        )
    return 0
