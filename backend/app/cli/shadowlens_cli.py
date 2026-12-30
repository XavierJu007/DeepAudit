"""ShadowLens developer CLI (audit, diff, sarif, pr-review, doctor, mcp-serve)."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
import urllib.parse
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, NoReturn

import httpx

from app.mcp.protocol import sanitize_mcp_payload, sanitize_mcp_text
from app.mcp.stdio_server import DEFAULT_API_URL, run_stdio_server
from app.services.audit_engine.sandbox import cleanup_managed_sandboxes
from app.services.runtime_doctor import collect_runtime_health

VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")
VALID_AUDIT_DOMAINS = ("security", "quality", "performance", "all")
_SUPPRESSED_STATUSES = frozenset({"false_positive", "accepted_risk", "wont_fix"})
_LEVEL_TO_SEVERITY = {
    "error": "high",
    "warning": "medium",
    "note": "low",
}
_TERMINAL_TASK_STATUSES = frozenset({"completed", "partial", "failed", "cancelled"})
_SUCCESS_TASK_STATUSES = frozenset({"completed", "partial"})


class _CliParser(argparse.ArgumentParser):
    """Exit with code 1 on argument errors so code 2 stays reserved for gate failures."""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        sys.exit(1)


def _scrub(text: str, token: str = "") -> str:
    return sanitize_mcp_text(text, token or None)


def _safe_url_for_log(raw_url: str) -> str:
    parts = urllib.parse.urlsplit(raw_url)
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parts.port}" if parts.port else host
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def _resolve_base_url(raw: str | None) -> str:
    candidate = (
        raw or os.environ.get("SHADOWLENS_URL") or os.environ.get("SHADOWLENS_API_URL") or ""
    ).strip()
    if not candidate:
        raise ValueError("ShadowLens API URL required via --base-url or SHADOWLENS_URL.")
    parts = urllib.parse.urlsplit(candidate)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError(
            f"Invalid --base-url (must be http:// or https://): {_safe_url_for_log(candidate)!r}"
        )
    return candidate.rstrip("/")


def _api_v1_prefix(base_url: str) -> str:
    cleaned = base_url.rstrip("/")
    if cleaned.endswith("/api/v1/mcp"):
        return cleaned.removesuffix("/mcp")
    if cleaned.endswith("/api/v1"):
        return cleaned
    return f"{cleaned}/api/v1"


def _mcp_endpoint_url(raw_base_url: str | None) -> str:
    candidate = (
        raw_base_url
        or os.environ.get("SHADOWLENS_URL")
        or os.environ.get("SHADOWLENS_API_URL")
        or ""
    ).strip()
    if not candidate:
        return DEFAULT_API_URL
    cleaned = candidate.rstrip("/")
    if cleaned.endswith("/mcp"):
        return cleaned
    return f"{_api_v1_prefix(cleaned)}/mcp"


def _resolve_token(raw: str | None, *, required: bool = True) -> str:
    token = (
        raw
        if raw is not None
        else os.environ.get("SHADOWLENS_TOKEN") or os.environ.get("SHADOWLENS_API_TOKEN") or ""
    ).strip()
    if required and not token:
        raise ValueError("Authentication token required via --token or SHADOWLENS_TOKEN.")
    return token


def _parse_fail_on(raw: str) -> set[str]:
    values = {part.strip().lower() for part in raw.split(",") if part.strip()}
    if not values:
        raise ValueError("--fail-on must specify at least one severity.")
    invalid = sorted(values - set(VALID_SEVERITIES))
    if invalid:
        raise ValueError(f"Invalid severities in --fail-on: {', '.join(invalid)}")
    return values


def _is_sarif_suppressed(result: dict[str, Any]) -> bool:
    suppressions = result.get("suppressions")
    if not isinstance(suppressions, list) or not suppressions:
        return False
    for entry in suppressions:
        if isinstance(entry, dict):
            status = str(entry.get("status") or "accepted").strip().lower()
            if status == "accepted":
                return True
    return False


def _extract_sarif_findings(doc: Any) -> list[dict[str, Any]]:
    if not isinstance(doc, dict):
        raise ValueError("SARIF document must be a JSON object.")
    if doc.get("version") != "2.1.0":
        raise ValueError(f"Unsupported SARIF version: {doc.get('version')!r} (expected '2.1.0').")
    runs = doc.get("runs")
    if not isinstance(runs, list):
        raise ValueError("SARIF document must contain a 'runs' list.")

    findings: list[dict[str, Any]] = []
    for run in runs:
        if not isinstance(run, dict):
            raise ValueError("Each SARIF run must be a JSON object.")
        results = run.get("results", [])
        if not isinstance(results, list):
            raise ValueError("SARIF run 'results' must be a list.")
        for res in results:
            if not isinstance(res, dict):
                raise ValueError("Each SARIF result must be a JSON object.")
            if _is_sarif_suppressed(res):
                continue
            props = res.get("properties") if isinstance(res.get("properties"), dict) else {}
            raw_sev = props.get("severity")
            if isinstance(raw_sev, str) and raw_sev.strip().lower() in VALID_SEVERITIES:
                severity = raw_sev.strip().lower()
            else:
                level = str(res.get("level") or "").strip().lower()
                severity = _LEVEL_TO_SEVERITY.get(level, "info")

            raw_domain = props.get("issue_domain") or props.get("domain") or "security"
            domain = str(raw_domain).strip().lower() or "security"

            file_path = ""
            line_start: int | str = ""
            locations = res.get("locations")
            if isinstance(locations, list) and locations and isinstance(locations[0], dict):
                phys = locations[0].get("physicalLocation")
                if isinstance(phys, dict):
                    artifact = phys.get("artifactLocation")
                    if isinstance(artifact, dict) and artifact.get("uri"):
                        file_path = str(artifact["uri"])
                    region = phys.get("region")
                    if isinstance(region, dict) and region.get("startLine") is not None:
                        line_start = region["startLine"]

            msg_obj = res.get("message")
            message = str(msg_obj.get("text", "")) if isinstance(msg_obj, dict) else ""
            findings.append(
                {
                    "severity": severity,
                    "domain": domain,
                    "rule": str(res.get("ruleId") or ""),
                    "file_path": file_path,
                    "line_start": line_start,
                    "message": message,
                }
            )
    return findings


def _extract_diff_findings(doc: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if not isinstance(doc, dict):
        raise ValueError("Diff response must be a JSON object.")
    new_findings = doc.get("new_findings")
    if not isinstance(new_findings, list):
        raise ValueError("Diff response must contain a 'new_findings' list.")

    suppressed_keys: set[str] = set()
    raw_suppressed = doc.get("suppressed")
    if isinstance(raw_suppressed, list):
        for entry in raw_suppressed:
            if isinstance(entry, str) and entry:
                suppressed_keys.add(entry)
            elif isinstance(entry, dict):
                for key_name in ("fingerprint", "id"):
                    val = entry.get(key_name)
                    if val:
                        suppressed_keys.add(str(val))

    findings: list[dict[str, Any]] = []
    for item in new_findings:
        if not isinstance(item, dict):
            raise ValueError("Each item in 'new_findings' must be a JSON object.")
        status = str(item.get("status") or "").strip().lower()
        fp = str(item.get("fingerprint") or "")
        item_id = str(item.get("id") or "")
        if (
            item.get("suppressed") is True
            or status in _SUPPRESSED_STATUSES
            or (fp and fp in suppressed_keys)
            or (item_id and item_id in suppressed_keys)
        ):
            continue
        raw_sev = str(item.get("severity") or "").strip().lower()
        severity = raw_sev if raw_sev in VALID_SEVERITIES else "info"
        raw_domain = item.get("issue_domain") or item.get("domain") or "security"
        domain = str(raw_domain).strip().lower() or "security"
        findings.append(
            {
                "severity": severity,
                "domain": domain,
                "rule": str(item.get("category") or item.get("cwe_id") or ""),
                "file_path": str(item.get("file_path") or ""),
                "line_start": item.get("line_start") if item.get("line_start") is not None else "",
                "message": str(item.get("title") or ""),
            }
        )
    summary = doc.get("summary") if isinstance(doc.get("summary"), dict) else {}
    return findings, summary


def _escape_md_cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _render_gate_markdown(
    *,
    title: str,
    passed: bool,
    mode: str,
    fail_on: set[str] | None,
    max_count: int,
    findings: list[dict[str, Any]],
    matched: list[dict[str, Any]],
    diff_summary: dict[str, Any] | None = None,
) -> str:
    counts = dict.fromkeys(VALID_SEVERITIES, 0)
    for item in findings:
        counts[item["severity"]] += 1

    status = "PASS" if passed else "FAIL"
    lines = [
        f"## {title}: {status}",
        "",
        f"- **Mode**: `{mode}`",
        f"- **Evaluated Findings**: `{len(findings)}` (matched: `{len(matched)}`)",
        "- **By Severity**: " + ", ".join(f"{sev}={counts[sev]}" for sev in VALID_SEVERITIES),
    ]
    if fail_on is not None:
        ordered = ",".join(s for s in VALID_SEVERITIES if s in fail_on)
        lines.insert(3, f"- **Threshold**: fail on `{ordered}` when count > `{max_count}`")
    if diff_summary:
        lines.append(
            f"- **Diff**: new=`{diff_summary.get('new_count', len(findings))}`, "
            f"fixed=`{diff_summary.get('fixed_count', 0)}`, "
            f"persistent=`{diff_summary.get('persistent_count', 0)}`"
        )

    rows = matched if matched else findings
    if rows:
        lines.extend(
            [
                "",
                "| Severity | Domain | Rule | Location | Message |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for item in rows[:20]:
            loc = item["file_path"]
            if item["line_start"] != "":
                loc = f"{loc}:{item['line_start']}" if loc else str(item["line_start"])
            lines.append(
                f"| {_escape_md_cell(item['severity'])} "
                f"| {_escape_md_cell(item.get('domain') or 'security')} "
                f"| {_escape_md_cell(item['rule'])} "
                f"| {_escape_md_cell(loc)} "
                f"| {_escape_md_cell(item['message'])} |"
            )
        if len(rows) > 20:
            lines.append(f"\n_...and {len(rows) - 20} more findings._")

    return "\n".join(lines) + "\n"


def _make_client(
    *,
    timeout: float = 30.0,
    transport: httpx.BaseTransport | None = None,
) -> httpx.Client:
    return httpx.Client(timeout=timeout, follow_redirects=False, transport=transport)


def _request_json(
    client: httpx.Client,
    method: str,
    url: str,
    token: str,
    *,
    json_body: dict[str, Any] | None = None,
    params: dict[str, Any] | None = None,
) -> Any:
    safe_url = _safe_url_for_log(url)
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }
    if json_body is not None:
        headers["Content-Type"] = "application/json"

    try:
        response = client.request(method, url, headers=headers, json=json_body, params=params)
    except httpx.HTTPError as exc:
        raise RuntimeError(
            f"API request failed for {safe_url}: {_scrub(str(exc), token)}"
        ) from None

    if response.status_code >= 400:
        detail = ""
        try:
            body = response.json()
            if isinstance(body, dict) and body.get("detail"):
                detail = f": {_scrub(str(body['detail']), token)}"
        except ValueError:
            pass
        raise RuntimeError(
            f"API request failed with HTTP {response.status_code} for {safe_url}{detail}"
        )

    try:
        return response.json()
    except ValueError as exc:
        raise ValueError(f"API returned invalid JSON for {safe_url}: {exc}") from None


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
            out_path = Path(args.sarif_out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                json.dumps(sarif_doc, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            sarif_written = str(out_path)

    sanitized = sanitize_mcp_payload(task_data)
    if args.json:
        output = dict(sanitized) if isinstance(sanitized, dict) else {"task": sanitized}
        if sarif_written is not None:
            output["sarif_out"] = sarif_written
        print(json.dumps(output, ensure_ascii=False, indent=2))
    else:
        findings_count = sanitized.get("findings_count", 0) if isinstance(sanitized, dict) else 0
        print(
            f"ShadowLens Audit {task_id}: status={status or 'unknown'} "
            f"(findings={findings_count}, critical={sanitized.get('critical_count', 0)}, "
            f"high={sanitized.get('high_count', 0)})."
        )
        if sarif_written is not None:
            print(f"SARIF written to: {sarif_written}")

    if args.no_wait:
        return 0
    return 0 if status in _SUCCESS_TASK_STATUSES else 1


def _run_diff(
    args: argparse.Namespace,
    *,
    transport: httpx.BaseTransport | None = None,
) -> int:
    if args.max_count < 0:
        raise ValueError("--max-count must be >= 0.")
    fail_on = _parse_fail_on(args.fail_on) if args.fail_on else None

    base_url = _resolve_base_url(args.base_url)
    token = _resolve_token(args.token)
    api = _api_v1_prefix(base_url)
    segment = "agent-tasks" if args.task_type == "agent" else "tasks"
    url = f"{api}/{segment}/{urllib.parse.quote(args.task_id.strip(), safe='')}/diff"
    params = {"baseline_task_id": args.baseline_task_id.strip()} if args.baseline_task_id else None

    with _make_client(transport=transport) as client:
        doc = _request_json(client, "GET", url, token, params=params)

    findings, diff_summary = _extract_diff_findings(doc)
    matched = [item for item in findings if item["severity"] in fail_on] if fail_on else []
    passed = True if fail_on is None else len(matched) <= args.max_count

    if args.summary_md:
        summary_path = Path(args.summary_md)
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        summary_path.write_text(
            _render_gate_markdown(
                title="ShadowLens Diff Report",
                passed=passed,
                mode=f"diff:{args.task_type}",
                fail_on=fail_on,
                max_count=args.max_count,
                findings=findings,
                matched=matched,
                diff_summary=diff_summary,
            ),
            encoding="utf-8",
        )

    sanitized = sanitize_mcp_payload(doc)
    if args.json:
        print(json.dumps(sanitized, ensure_ascii=False, indent=2))
    else:
        verdict = "PASS" if passed else "FAIL"
        print(
            f"ShadowLens Diff {verdict}: new={diff_summary.get('new_count', len(findings))}, "
            f"fixed={diff_summary.get('fixed_count', 0)}, "
            f"persistent={diff_summary.get('persistent_count', 0)}"
            + (f", matched={len(matched)} (max_count={args.max_count})" if fail_on else "")
            + "."
        )
    return 0 if passed else 2


def _run_sarif(args: argparse.Namespace) -> int:
    if args.sarif_flag and args.path and args.sarif_flag != args.path:
        raise ValueError("Specify the SARIF path either positionally or via --sarif, not both.")
    target = args.sarif_flag or args.path
    if not target:
        raise ValueError("Provide a local SARIF 2.1.0 file path.")
    if args.max_count < 0:
        raise ValueError("--max-count must be >= 0.")
    fail_on = _parse_fail_on(args.fail_on)

    raw_text = Path(target).read_text(encoding="utf-8")
    doc = json.loads(raw_text)
    findings = _extract_sarif_findings(doc)
    matched = [item for item in findings if item["severity"] in fail_on]
    passed = len(matched) <= args.max_count

    if args.summary_md:
        summary_path = Path(args.summary_md)
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        summary_path.write_text(
            _render_gate_markdown(
                title="ShadowLens SARIF Gate",
                passed=passed,
                mode="sarif",
                fail_on=fail_on,
                max_count=args.max_count,
                findings=findings,
                matched=matched,
            ),
            encoding="utf-8",
        )

    if args.json:
        counts = dict.fromkeys(VALID_SEVERITIES, 0)
        for item in findings:
            counts[item["severity"]] += 1
        print(
            json.dumps(
                {
                    "passed": passed,
                    "verdict": "PASS" if passed else "FAIL",
                    "fail_on": [s for s in VALID_SEVERITIES if s in fail_on],
                    "max_count": args.max_count,
                    "evaluated": len(findings),
                    "matched": len(matched),
                    "severity_counts": counts,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        verdict = "PASS" if passed else "FAIL"
        print(
            f"ShadowLens SARIF Gate {verdict}: {len(matched)} matching findings "
            f"(max_count={args.max_count}, evaluated={len(findings)})."
        )
    return 0 if passed else 2


def _run_doctor(
    args: argparse.Namespace,
    *,
    transport: httpx.BaseTransport | None = None,
) -> int:
    if getattr(args, "cleanup_sandboxes", False):
        if args.local:
            cleanup = asyncio.run(cleanup_managed_sandboxes())
        else:
            base_url = _resolve_base_url(args.base_url)
            token = _resolve_token(args.token)
            api = _api_v1_prefix(base_url)
            with _make_client(transport=transport) as client:
                cleanup = _request_json(client, "POST", f"{api}/system/sandboxes/cleanup", token)
        sanitized_cleanup = sanitize_mcp_payload(cleanup)
        if args.json:
            print(json.dumps(sanitized_cleanup, ensure_ascii=False, indent=2))
        else:
            mode_label = "local" if args.local else "remote"
            data = sanitized_cleanup if isinstance(sanitized_cleanup, dict) else {}
            print(
                f"ShadowLens Doctor ({mode_label}) sandbox cleanup: "
                f"containers_removed={data.get('containers_removed', 0)}, "
                f"volumes_removed={data.get('volumes_removed', 0)}, "
                f"temp_dirs_removed={data.get('temp_dirs_removed', 0)}"
            )
            errors = data.get("errors")
            if isinstance(errors, list):
                for err in errors[:10]:
                    print(f"- error: {err}")
        return 0

    if args.local:
        health = collect_runtime_health()
    else:
        base_url = _resolve_base_url(args.base_url)
        token = _resolve_token(args.token)
        api = _api_v1_prefix(base_url)
        with _make_client(transport=transport) as client:
            health = _request_json(client, "GET", f"{api}/system/runtime-health", token)

    sanitized = sanitize_mcp_payload(health)
    if args.json:
        print(json.dumps(sanitized, ensure_ascii=False, indent=2))
    else:
        overall = (
            sanitized.get("overall_status", "UNKNOWN") if isinstance(sanitized, dict) else "UNKNOWN"
        )
        docker_info = sanitized.get("docker", {}) if isinstance(sanitized, dict) else {}
        docker_status = (
            docker_info.get("status", "UNKNOWN") if isinstance(docker_info, dict) else "UNKNOWN"
        )
        mode_label = "local" if args.local else "remote"
        print(f"ShadowLens Doctor ({mode_label}): overall_status={overall}, docker={docker_status}")
        recommendations = sanitized.get("recommendations") if isinstance(sanitized, dict) else None
        if isinstance(recommendations, list):
            for rec in recommendations[:10]:
                print(f"- {rec}")
    return 0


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
        data = sanitized if isinstance(sanitized, dict) else {}
        mode = "DRY-RUN" if data.get("dry_run", True) else "POSTED"
        print(
            f"ShadowLens PR Review ({mode}) {args.provider} {args.repo}#{args.pr}: "
            f"inline_comments={data.get('inline_comments_count', 0)}, "
            f"commit_status={data.get('commit_status', 'unknown')}."
        )
    return 0


def _run_mcp_serve(args: argparse.Namespace) -> int:
    if args.timeout <= 0:
        raise ValueError("--timeout must be > 0.")
    api_url = _mcp_endpoint_url(args.base_url)
    api_token = _resolve_token(args.token, required=False)
    return run_stdio_server(api_url=api_url, api_token=api_token, timeout=args.timeout)


def _build_parser() -> _CliParser:
    parser = _CliParser(
        prog="shadowlens",
        description="ShadowLens developer CLI (audit, diff, sarif, pr-review, doctor, mcp-serve).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # audit
    p_audit = sub.add_parser("audit", help="Start and poll an Agent v2 audit task via API.")
    p_audit.add_argument("--project-id", help="Project ID to start a new audit task.")
    p_audit.add_argument("--task-id", help="Existing Agent task ID to poll.")
    p_audit.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_audit.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_audit.add_argument("--name", help="Optional task name.")
    p_audit.add_argument(
        "--profile",
        choices=("quick", "standard", "deep", "ensemble"),
        default="standard",
        help="Audit depth profile (default: standard).",
    )
    p_audit.add_argument(
        "--engine-mode",
        choices=("standard", "deep_joern", "deep_codeql"),
        default="standard",
        help="Audit engine mode (default: standard).",
    )
    p_audit.add_argument(
        "--audit-domain",
        choices=VALID_AUDIT_DOMAINS,
        default="security",
        help="Audit domain scope (default: security).",
    )
    p_audit.add_argument("--branch", help="Repository branch name.")
    p_audit.add_argument("--diff-base", help="Base git ref for diff-scoped audit.")
    p_audit.add_argument(
        "--no-wait",
        action="store_true",
        help="Return immediately after starting the audit without polling.",
    )
    p_audit.add_argument(
        "--poll-interval",
        type=float,
        default=2.0,
        help="Polling interval in seconds (default: 2.0).",
    )
    p_audit.add_argument(
        "--timeout",
        type=float,
        default=1800.0,
        help="Maximum polling timeout in seconds (default: 1800).",
    )
    p_audit.add_argument("--sarif-out", help="Write exported SARIF 2.1.0 report to path.")
    p_audit.add_argument("--json", action="store_true", help="Output JSON.")

    # diff
    p_diff = sub.add_parser("diff", help="Compare baseline vs head task findings via API.")
    p_diff.add_argument("--task-id", required=True, help="Head task ID.")
    p_diff.add_argument("--baseline-task-id", help="Baseline task ID (optional).")
    p_diff.add_argument(
        "--task-type",
        choices=("agent", "audit"),
        default="agent",
        help="Task type (default: agent).",
    )
    p_diff.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_diff.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_diff.add_argument(
        "--fail-on",
        help="Optional comma-separated severities that fail the regression gate on new findings.",
    )
    p_diff.add_argument(
        "--max-count",
        type=int,
        default=0,
        help="Maximum allowed matching new findings when --fail-on is set (default: 0).",
    )
    p_diff.add_argument("--summary-md", help="Write Markdown diff summary to path.")
    p_diff.add_argument("--json", action="store_true", help="Output JSON.")

    # sarif
    p_sarif = sub.add_parser("sarif", help="Run a local offline SARIF 2.1.0 severity gate.")
    p_sarif.add_argument("path", nargs="?", help="Path to local SARIF 2.1.0 file.")
    p_sarif.add_argument("--sarif", dest="sarif_flag", help="Path to local SARIF 2.1.0 file.")
    p_sarif.add_argument(
        "--fail-on",
        default="critical,high",
        help="Comma-separated severities that fail the gate (default: critical,high).",
    )
    p_sarif.add_argument(
        "--max-count",
        type=int,
        default=0,
        help="Maximum allowed matching findings before failing (default: 0).",
    )
    p_sarif.add_argument("--summary-md", help="Write Markdown gate summary to path.")
    p_sarif.add_argument("--json", action="store_true", help="Output JSON.")

    # doctor
    p_doctor = sub.add_parser("doctor", help="Inspect ShadowLens Engine Doctor runtime health.")
    p_doctor.add_argument(
        "--local",
        action="store_true",
        help="Collect runtime health locally via collect_runtime_health() without calling the API.",
    )
    p_doctor.add_argument(
        "--cleanup-sandboxes",
        action="store_true",
        help="Clean up orphaned managed sandbox containers, volumes, and temp dirs.",
    )
    p_doctor.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_doctor.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_doctor.add_argument("--json", action="store_true", help="Output JSON.")

    # pr-review
    p_pr = sub.add_parser(
        "pr-review",
        help="Preview (dry-run by default) or post PR/MR inline review comments via API.",
    )
    p_pr.add_argument("--task-id", required=True, help="Agent task ID.")
    p_pr.add_argument(
        "--provider",
        choices=("github", "gitlab"),
        required=True,
        help="Code host provider.",
    )
    p_pr.add_argument("--repo", required=True, help="Repository path (owner/repo or group/repo).")
    p_pr.add_argument("--pr", type=int, required=True, help="Pull/merge request number.")
    p_pr.add_argument("--commit-sha", help="Head commit SHA for inline reviews and status.")
    p_pr.add_argument("--api-base", help="Optional HTTPS API base URL override.")
    p_pr.add_argument("--baseline-task-id", help="Optional baseline task ID for new-only filter.")
    p_pr.add_argument(
        "--post",
        action="store_true",
        help="Publish comments to the PR/MR instead of returning a dry-run preview.",
    )
    p_pr.add_argument(
        "--all-active",
        action="store_true",
        help="Include all active findings instead of only new findings.",
    )
    p_pr.add_argument(
        "--post-status",
        action="store_true",
        help="Also post commit status check when --commit-sha is set.",
    )
    p_pr.add_argument(
        "--max-comments",
        type=int,
        default=20,
        help="Maximum inline comments to emit (default: 20).",
    )
    p_pr.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_pr.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_pr.add_argument("--json", action="store_true", help="Output JSON.")

    # mcp-serve
    p_mcp = sub.add_parser("mcp-serve", help="Run the ShadowLens MCP JSON-RPC 2.0 stdio bridge.")
    p_mcp.add_argument("--base-url", help="ShadowLens API/MCP URL (env: SHADOWLENS_URL).")
    p_mcp.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_mcp.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="HTTP forwarding timeout in seconds (default: 60).",
    )

    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    transport: httpx.BaseTransport | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    raw_token = (
        getattr(args, "token", None)
        or os.environ.get("SHADOWLENS_TOKEN")
        or os.environ.get("SHADOWLENS_API_TOKEN")
        or ""
    )

    try:
        if args.command == "audit":
            return _run_audit(args, transport=transport, sleep_fn=sleep_fn)
        if args.command == "diff":
            return _run_diff(args, transport=transport)
        if args.command == "sarif":
            return _run_sarif(args)
        if args.command == "pr-review":
            return _run_pr_review(args, transport=transport)
        if args.command == "doctor":
            return _run_doctor(args, transport=transport)
        if args.command == "mcp-serve":
            return _run_mcp_serve(args)
        raise ValueError(f"Unknown command: {args.command}")
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Error: {_scrub(str(exc), raw_token)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
