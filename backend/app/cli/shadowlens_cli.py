"""ShadowLens developer CLI (audit, diff, sarif, pr-review, pr-audit, export, instant, governance, patches, doctor, mcp-serve)."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, NoReturn

import httpx

from app.mcp.protocol import sanitize_mcp_payload, sanitize_mcp_text
from app.mcp.stdio_server import DEFAULT_API_URL, run_stdio_server
from app.services.audit_engine.sandbox import cleanup_managed_sandboxes
from app.services.ide_diagnostics_exporter import export_ide_diagnostics
from app.services.pr_audit_renderer import (
    build_pr_annotations,
    evaluate_pr_gate,
    render_pr_markdown,
)
from app.services.sarif_export import export_task_sarif

collect_runtime_health: Callable[[], dict[str, Any]] | None = None

VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")
VALID_AUDIT_DOMAINS = ("security", "quality", "performance", "all")
VALID_EXPORT_FORMATS = ("markdown", "json", "html", "slides", "csv", "pdf", "bundle")
_BINARY_EXPORT_FORMATS = frozenset({"pdf", "bundle"})
_SUPPRESSED_STATUSES = frozenset({"false_positive", "accepted_risk", "wont_fix"})
_EXCLUDED_AGENT_STATUSES = frozenset({"false_positive", "rejected_fp"})
_EXT_TO_LANGUAGE = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".jsx": "jsx",
    ".mjs": "mjs",
    ".cjs": "cjs",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".go": "go",
    ".php": "php",
    ".cs": "csharp",
    ".rb": "ruby",
    ".rs": "rust",
}
_LEVEL_TO_SEVERITY = {
    "error": "high",
    "warning": "medium",
    "note": "low",
}
_TERMINAL_TASK_STATUSES = frozenset({"completed", "partial", "failed", "cancelled"})
_SUCCESS_TASK_STATUSES = frozenset({"completed", "partial"})
_GIT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/~^-]*$")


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


def _request_bytes(
    client: httpx.Client,
    method: str,
    url: str,
    token: str,
    *,
    params: dict[str, Any] | None = None,
) -> tuple[bytes, dict[str, str]]:
    safe_url = _safe_url_for_log(url)
    headers = {"Authorization": f"Bearer {token}"}
    try:
        response = client.request(method, url, headers=headers, params=params)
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

    return response.content, dict(response.headers)


def _write_output_file(raw_path: str, data: bytes) -> Path:
    if not raw_path or "\x00" in raw_path:
        raise ValueError("Invalid output file path.")
    target = Path(raw_path)
    if target.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink output path: {raw_path}")
    if target.exists() and target.is_dir():
        raise ValueError(f"Output path is a directory: {raw_path}")
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".shadowlens-out-", dir=str(target.parent))
    try:
        with os.fdopen(fd, "wb") as tmp_file:
            tmp_file.write(data)
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return target


def _infer_language(file_path: Path, raw_language: str | None) -> str:
    if raw_language and raw_language.strip():
        return raw_language.strip().lower()
    return _EXT_TO_LANGUAGE.get(file_path.suffix.lower(), "text")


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
        _write_output_file(
            args.summary_md,
            _render_gate_markdown(
                title="ShadowLens Diff Report",
                passed=passed,
                mode=f"diff:{args.task_type}",
                fail_on=fail_on,
                max_count=args.max_count,
                findings=findings,
                matched=matched,
                diff_summary=diff_summary,
            ).encode("utf-8"),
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
        _write_output_file(
            args.summary_md,
            _render_gate_markdown(
                title="ShadowLens SARIF Gate",
                passed=passed,
                mode="sarif",
                fail_on=fail_on,
                max_count=args.max_count,
                findings=findings,
                matched=matched,
            ).encode("utf-8"),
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
        collector = collect_runtime_health
        if collector is None:
            from app.services.runtime_doctor import collect_runtime_health as collector
        health = collector()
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
    proc = subprocess.run(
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


def _load_pr_findings_json(raw_path: str) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    if not raw_path or "\x00" in raw_path:
        raise ValueError("Invalid --findings-json path.")
    target = Path(raw_path)
    if not target.exists() or not target.is_file():
        raise ValueError(f"Findings JSON file not found: {raw_path}")
    doc = json.loads(target.read_text(encoding="utf-8"))
    if isinstance(doc, list):
        if not all(isinstance(item, dict) for item in doc):
            raise ValueError("Findings JSON list entries must be JSON objects.")
        return doc, None
    if not isinstance(doc, dict):
        raise ValueError("Findings JSON must be a list or object.")
    if doc.get("version") == "2.1.0" and isinstance(doc.get("runs"), list):
        return _extract_sarif_findings(doc), None

    raw_items: Any = None
    for key in ("findings", "new_findings", "items"):
        if key in doc:
            raw_items = doc[key]
            break
    if not isinstance(raw_items, list) or not all(isinstance(item, dict) for item in raw_items):
        raise ValueError(
            "Findings JSON object must contain a 'findings', 'new_findings', or 'items' list of objects."
        )
    pv = doc.get("patch_verification")
    if not isinstance(pv, dict):
        repo_stats = doc.get("repo_stats")
        pv = repo_stats.get("patch_verification") if isinstance(repo_stats, dict) else None
    return raw_items, (pv if isinstance(pv, dict) else None)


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
        data = sanitized if isinstance(sanitized, dict) else {}
        mode = "DRY-RUN" if data.get("dry_run", True) else "POSTED"
        print(
            f"ShadowLens PR Review ({mode}) {args.provider} {args.repo}#{args.pr}: "
            f"inline_comments={data.get('inline_comments_count', 0)}, "
            f"commit_status={data.get('commit_status', 'unknown')}."
        )
    return 0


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

    data = sanitized if isinstance(sanitized, dict) else {}
    det_findings = data.get("deterministic_findings")
    det_list = det_findings if isinstance(det_findings, list) else []
    llm_issues = data.get("issues")
    issue_list = llm_issues if isinstance(llm_issues, list) else []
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


def _run_governance(
    args: argparse.Namespace,
    *,
    transport: httpx.BaseTransport | None = None,
) -> int:
    base_url = _resolve_base_url(args.base_url)
    token = _resolve_token(args.token)
    api = _api_v1_prefix(base_url)
    with _make_client(transport=transport) as client:
        overview = _request_json(client, "GET", f"{api}/projects/overview/governance", token)

    sanitized = sanitize_mcp_payload(overview)
    if args.json:
        print(json.dumps(sanitized, ensure_ascii=False, indent=2))
        return 0

    data = sanitized if isinstance(sanitized, dict) else {}
    by_domain = data.get("by_domain") if isinstance(data.get("by_domain"), dict) else {}
    by_sev = data.get("by_severity") if isinstance(data.get("by_severity"), dict) else {}
    sca = (
        data.get("reachable_sca_summary")
        if isinstance(data.get("reachable_sca_summary"), dict)
        else {}
    )
    print(
        f"ShadowLens Governance: projects={data.get('total_projects', 0)}, "
        f"active={data.get('active_findings', 0)}, "
        f"suppressed={data.get('suppressed_findings', 0)} "
        f"({data.get('suppression_reduction_pct', 0.0)}% reduced)"
    )
    if by_domain:
        print("By Domain: " + ", ".join(f"{k}={v}" for k, v in by_domain.items()))
    if by_sev:
        print("By Severity: " + ", ".join(f"{k}={v}" for k, v in by_sev.items()))
    if sca:
        print(
            f"Reachable SCA: projects={sca.get('projects_with_sca', 0)}, "
            f"reachable={sca.get('reachable_confirmed', 0)}, "
            f"imported_only={sca.get('imported_only', 0)}, "
            f"unreachable={sca.get('unreachable_dependency', 0)}"
        )
    top = data.get("top_priority_findings")
    if isinstance(top, list):
        for item in top[:8]:
            if isinstance(item, dict):
                print(
                    f"- [{item.get('severity', 'info')}] {item.get('project_name', '')}: "
                    f"{item.get('title', '')} ({item.get('file_path', '')}:{item.get('line_start', '')})"
                )
    return 0


def _fetch_task_and_findings(
    client: httpx.Client,
    api: str,
    task_id: str,
    token: str,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    encoded_task = urllib.parse.quote(task_id, safe="")
    task_data = _request_json(client, "GET", f"{api}/agent-tasks/{encoded_task}", token)
    findings: list[dict[str, Any]] = []
    skip = 0
    page_size = 500
    while True:
        batch = _request_json(
            client,
            "GET",
            f"{api}/agent-tasks/{encoded_task}/findings",
            token,
            params={"skip": skip, "limit": page_size},
        )
        if not isinstance(batch, list):
            raise ValueError("API returned non-list findings payload.")
        findings.extend(item for item in batch if isinstance(item, dict))
        if len(batch) < page_size:
            break
        skip += page_size
    return (task_data if isinstance(task_data, dict) else {}), findings


def _attach_patch_verification(
    findings: list[dict[str, Any]],
    pv_map: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    if not isinstance(pv_map, dict) or not pv_map:
        return findings
    enriched: list[dict[str, Any]] = []
    for item in findings:
        if not isinstance(item, dict):
            continue
        meta = dict(item["finding_metadata"]) if isinstance(item.get("finding_metadata"), dict) else {}
        if not isinstance(item.get("patch_verification"), dict) and not isinstance(
            meta.get("patch_verification"), dict
        ):
            fid = str(item.get("id") or item.get("finding_id") or "").strip()
            candidate_id = str(item.get("candidate_id") or meta.get("candidate_id") or "").strip()
            pv_entry = pv_map.get(fid)
            if not isinstance(pv_entry, dict) and candidate_id:
                pv_entry = pv_map.get(candidate_id)
            if isinstance(pv_entry, dict):
                copy = dict(item)
                meta["patch_verification"] = pv_entry
                copy["finding_metadata"] = meta
                enriched.append(copy)
                continue
        enriched.append(item)
    return enriched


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

    repo_stats = (
        task_data.get("repo_stats")
        if isinstance(task_data, dict) and isinstance(task_data.get("repo_stats"), dict)
        else {}
    )
    pv_map = (
        repo_stats.get("patch_verification")
        if isinstance(repo_stats.get("patch_verification"), dict)
        else {}
    )

    patches: list[dict[str, Any]] = []
    status_counts: dict[str, int] = {}
    verified_count = 0

    for item in findings:
        verdict = str(item.get("critic_verdict") or "").strip().lower()
        status = str(item.get("status") or "").strip().lower()
        if verdict == "rejected_fp" or status in _EXCLUDED_AGENT_STATUSES:
            continue
        fid = str(item.get("id") or "")
        meta = (
            item.get("finding_metadata") if isinstance(item.get("finding_metadata"), dict) else {}
        )
        candidate_id = str(item.get("candidate_id") or meta.get("candidate_id") or "").strip()
        pv_entry = pv_map.get(fid)
        if not isinstance(pv_entry, dict) and candidate_id:
            pv_entry = pv_map.get(candidate_id)
        if not isinstance(pv_entry, dict):
            pv_entry = meta.get("patch_verification")
        if not isinstance(pv_entry, dict):
            pv_entry = None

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

    if args.output:
        if args.json:
            out_bytes = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        else:
            chunks: list[str] = []
            for p in payload["patches"]:
                if p.get("fix_diff"):
                    chunks.append(
                        f"# finding={p['finding_id']} status={p['patch_status']} "
                        f"file={p['file_path']}\n{p['fix_diff'].rstrip()}\n"
                    )
            out_bytes = "\n".join(chunks).encode("utf-8")
        _write_output_file(args.output, out_bytes)

    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    print(
        f"ShadowLens Patches for {task_id}: total={payload['total_patches']}, "
        f"verified={payload['verified_count']}"
    )
    for p in payload["patches"]:
        print(
            f"- [{p['patch_status']}] ({p['severity']}) {p['finding_id']} "
            f"{p['file_path']}: {p['title']}"
        )
    if args.output:
        print(f"Patches written to: {args.output}")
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
        raise ValueError("Specify either --file for single-file scan or --project-id/--task-id for an audit scan.")
    if has_file:
        return _run_instant(args, transport=transport)
    return _run_audit(args, transport=transport, sleep_fn=sleep_fn)


def _extract_compare_findings(doc: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if not isinstance(doc, dict):
        raise ValueError("Compare response must be a JSON object.")
    combined: list[dict[str, Any]] = []
    for bucket in ("new", "reopened"):
        raw_items = doc.get(bucket)
        if raw_items is None:
            continue
        if not isinstance(raw_items, list):
            raise ValueError(f"Compare response field '{bucket}' must be a list.")
        for item in raw_items:
            if not isinstance(item, dict):
                raise ValueError(f"Each item in '{bucket}' must be a JSON object.")
            raw_sev = str(item.get("severity") or "").strip().lower()
            severity = raw_sev if raw_sev in VALID_SEVERITIES else "info"
            raw_domain = item.get("issue_domain") or item.get("domain") or "security"
            domain = str(raw_domain).strip().lower() or "security"
            combined.append(
                {
                    "severity": severity,
                    "domain": domain,
                    "rule": str(item.get("cwe_id") or item.get("vulnerability_type") or item.get("category") or ""),
                    "file_path": str(item.get("file_path") or ""),
                    "line_start": item.get("line_start") if item.get("line_start") is not None else "",
                    "message": str(item.get("title") or ""),
                }
            )
    summary = doc.get("summary") if isinstance(doc.get("summary"), dict) else {}
    return combined, summary


def _run_compare(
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
    head_id = urllib.parse.quote(args.task_id.strip(), safe="")
    base_id = urllib.parse.quote(args.baseline_task_id.strip(), safe="")
    url = f"{api}/agent-tasks/{head_id}/compare/{base_id}"
    params = {"persist": "false" if args.no_persist else "true"}

    with _make_client(transport=transport) as client:
        doc = _request_json(client, "GET", url, token, params=params)

    findings, summary = _extract_compare_findings(doc)
    matched = [item for item in findings if item["severity"] in fail_on] if fail_on else []
    passed = True if fail_on is None else len(matched) <= args.max_count

    if args.summary_md:
        diff_summary = {
            "new_count": summary.get("new_count", len(findings)),
            "fixed_count": summary.get("fixed_count", 0),
            "persistent_count": summary.get("persisted_count", 0),
        }
        _write_output_file(
            args.summary_md,
            _render_gate_markdown(
                title="ShadowLens Regression Compare",
                passed=passed,
                mode="compare",
                fail_on=fail_on,
                max_count=args.max_count,
                findings=findings,
                matched=matched,
                diff_summary=diff_summary,
            ).encode("utf-8"),
        )

    sanitized = sanitize_mcp_payload(doc)
    if args.json:
        print(json.dumps(sanitized, ensure_ascii=False, indent=2))
    else:
        verdict = "PASS" if passed else "FAIL"
        print(
            f"ShadowLens Compare {verdict}: new={summary.get('new_count', 0)}, "
            f"reopened={summary.get('reopened_count', 0)}, "
            f"fixed={summary.get('fixed_count', 0)}, "
            f"persisted={summary.get('persisted_count', 0)}"
            + (f", matched={len(matched)} (max_count={args.max_count})" if fail_on else "")
            + "."
        )
    return 0 if passed else 2


def _run_benchmark(
    args: argparse.Namespace,
    *,
    transport: httpx.BaseTransport | None = None,
) -> int:
    if args.limit is not None and args.limit <= 0:
        raise ValueError("--limit must be > 0.")

    base_url = _resolve_base_url(args.base_url)
    token = _resolve_token(args.token)
    api = _api_v1_prefix(base_url)

    with _make_client(transport=transport) as client:
        if args.action == "runs":
            params = {"suite": args.suite} if args.suite else None
            payload = _request_json(client, "GET", f"{api}/benchmark-lab/runs", token, params=params)
        elif args.action == "run":
            params = {"suite": args.suite or "offline"}
            payload = _request_json(
                client, "POST", f"{api}/benchmark-lab/run-offline", token, params=params
            )
        else:
            params = {}
            if args.project_id:
                params["project_id"] = args.project_id.strip()
            if args.limit is not None:
                params["limit"] = args.limit
            payload = _request_json(
                client, "GET", f"{api}/benchmark-lab/compare", token, params=params or None
            )

    sanitized = sanitize_mcp_payload(payload)
    if args.json:
        print(json.dumps(sanitized, ensure_ascii=False, indent=2))
        return 0

    data = sanitized if isinstance(sanitized, dict) else {}
    if args.action == "runs":
        runs = data.get("runs") if isinstance(data.get("runs"), list) else []
        print(f"ShadowLens Benchmark Runs: count={len(runs)}")
    elif args.action == "run":
        print(
            f"ShadowLens Benchmark Run ({data.get('suite', args.suite or 'offline')}): "
            f"run_id={data.get('run_id', data.get('id', 'n/a'))}, "
            f"status={data.get('status', 'completed')}"
        )
    else:
        groups = data.get("groups") if isinstance(data.get("groups"), list) else []
        print(f"ShadowLens Benchmark Compare: groups={len(groups)}")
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
    return _run_patches(args, transport=transport, verified_only=bool(args.verified_only))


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
        repo_stats = task_data.get("repo_stats") if isinstance(task_data.get("repo_stats"), dict) else {}
        pv_map = repo_stats.get("patch_verification") if isinstance(repo_stats.get("patch_verification"), dict) else None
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


def _run_mcp_serve(args: argparse.Namespace) -> int:
    if args.timeout <= 0:
        raise ValueError("--timeout must be > 0.")
    api_url = _mcp_endpoint_url(args.base_url)
    api_token = _resolve_token(args.token, required=False)
    return run_stdio_server(api_url=api_url, api_token=api_token, timeout=args.timeout)


def _build_parser() -> _CliParser:
    parser = _CliParser(
        prog="shadowlens",
        description=(
            "ShadowLens developer CLI (scan, audit, diff, compare, benchmark, sarif, "
            "pr-review, pr-audit, export, export-sarif, export-patch, export-ide-diagnostics, "
            "instant, governance, patches, doctor, mcp-serve)."
        ),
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

    # pr-audit
    p_pr_audit = sub.add_parser(
        "pr-audit",
        help="Render redacted PR review Markdown, inline annotations, optional SARIF, and enforce severity gate.",
    )
    p_pr_audit.add_argument("--base-ref", help="Base git ref for changed-file diff.")
    p_pr_audit.add_argument("--head-ref", help="Head git ref for changed-file diff.")
    p_pr_audit.add_argument("--repo", default=".", help="Path to local git repository (default: .).")
    p_pr_audit.add_argument(
        "--findings-json",
        required=True,
        help="Path to findings JSON (list, dict with findings/new_findings/items, or SARIF 2.1.0).",
    )
    p_pr_audit.add_argument("--markdown-out", help="Write rendered PR Markdown comment to path.")
    p_pr_audit.add_argument(
        "--annotations-out", help="Write GitHub Checks inline annotation JSON array to path."
    )
    p_pr_audit.add_argument(
        "--max-annotations",
        type=int,
        default=50,
        help="Maximum inline annotations to emit (default: 50).",
    )
    p_pr_audit.add_argument(
        "--fail-on",
        default="high",
        help="Severity gate threshold (critical, high, medium, low, info, none, or comma-separated list; default: high).",
    )
    p_pr_audit.add_argument(
        "--max-count",
        type=int,
        default=0,
        help="Maximum allowed blocking findings before failing the gate (default: 0).",
    )
    p_pr_audit.add_argument("--sarif-out", help="Optionally write redacted SARIF 2.1.0 report to path.")
    p_pr_audit.add_argument("--json", action="store_true", help="Output JSON verdict summary.")

    # export
    p_export = sub.add_parser("export", help="Export an Agent audit task report via API.")
    p_export.add_argument("--task-id", required=True, help="Agent task ID.")
    p_export.add_argument(
        "--format",
        required=True,
        choices=VALID_EXPORT_FORMATS,
        help="Report export format.",
    )
    p_export.add_argument("--locale", default="zh-CN", help="Report locale (default: zh-CN).")
    p_export.add_argument("-o", "--output", help="Write exported report bytes to path.")
    p_export.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_export.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")

    # instant
    p_instant = sub.add_parser(
        "instant",
        help="Analyze a local source file via API or offline deterministic rules (--local).",
    )
    p_instant.add_argument("--file", required=True, help="Path to source file.")
    p_instant.add_argument("--language", help="Language override (auto-detected from extension).")
    p_instant.add_argument(
        "--domain",
        choices=VALID_AUDIT_DOMAINS,
        default="security",
        help="Audit domain scope (default: security).",
    )
    p_instant.add_argument(
        "--local",
        action="store_true",
        help="Run deterministic AST/semantic analysis locally without calling the API or LLM.",
    )
    p_instant.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_instant.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_instant.add_argument("--json", action="store_true", help="Output JSON.")

    # governance
    p_gov = sub.add_parser(
        "governance", help="Show global security/quality/performance governance posture."
    )
    p_gov.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_gov.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_gov.add_argument("--json", action="store_true", help="Output JSON.")

    # patches
    p_patches = sub.add_parser(
        "patches", help="Fetch unified diff patches and verification status for an Agent task."
    )
    p_patches.add_argument("--task-id", required=True, help="Agent task ID.")
    p_patches.add_argument("-o", "--output", help="Write patches (or JSON with --json) to path.")
    p_patches.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_patches.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_patches.add_argument("--json", action="store_true", help="Output JSON.")

    # scan
    p_scan = sub.add_parser(
        "scan",
        help="Scan a local file (--file) or start and poll an Agent v2 audit (--project-id/--task-id).",
    )
    p_scan.add_argument("--file", help="Path to local source file to scan.")
    p_scan.add_argument("--language", help="Language override for --file.")
    p_scan.add_argument(
        "--domain",
        choices=VALID_AUDIT_DOMAINS,
        default="security",
        help="Audit domain scope for --file (default: security).",
    )
    p_scan.add_argument(
        "--local",
        action="store_true",
        help="Run deterministic analysis locally without calling the API (with --file).",
    )
    p_scan.add_argument("--project-id", help="Project ID to start a new Agent v2 audit.")
    p_scan.add_argument("--task-id", help="Existing Agent task ID to poll.")
    p_scan.add_argument("--name", help="Optional task name.")
    p_scan.add_argument(
        "--profile",
        choices=("quick", "standard", "deep", "ensemble"),
        default="standard",
        help="Audit depth profile (default: standard).",
    )
    p_scan.add_argument(
        "--engine-mode",
        choices=("standard", "deep_joern", "deep_codeql"),
        default="standard",
        help="Audit engine mode (default: standard).",
    )
    p_scan.add_argument(
        "--audit-domain",
        choices=VALID_AUDIT_DOMAINS,
        default="security",
        help="Audit domain scope for project audits (default: security).",
    )
    p_scan.add_argument("--branch", help="Repository branch name.")
    p_scan.add_argument("--diff-base", help="Base git ref for diff-scoped audit.")
    p_scan.add_argument("--no-wait", action="store_true", help="Return immediately after starting audit.")
    p_scan.add_argument("--poll-interval", type=float, default=2.0, help="Polling interval in seconds.")
    p_scan.add_argument("--timeout", type=float, default=1800.0, help="Maximum polling timeout in seconds.")
    p_scan.add_argument("--sarif-out", help="Write exported SARIF 2.1.0 report to path.")
    p_scan.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_scan.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_scan.add_argument("--json", action="store_true", help="Output JSON.")

    # compare
    p_compare = sub.add_parser(
        "compare",
        help="Compare target vs baseline Agent task findings via regression snapshot API.",
    )
    p_compare.add_argument("--task-id", required=True, help="Target/head Agent task ID.")
    p_compare.add_argument("--baseline-task-id", required=True, help="Baseline Agent task ID.")
    p_compare.add_argument(
        "--no-persist",
        action="store_true",
        help="Do not persist a regression snapshot on the server.",
    )
    p_compare.add_argument(
        "--fail-on",
        help="Optional comma-separated severities failing the gate on new/reopened findings.",
    )
    p_compare.add_argument(
        "--max-count",
        type=int,
        default=0,
        help="Maximum allowed matching new/reopened findings when --fail-on is set (default: 0).",
    )
    p_compare.add_argument("--summary-md", help="Write Markdown comparison summary to path.")
    p_compare.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_compare.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_compare.add_argument("--json", action="store_true", help="Output JSON.")

    # benchmark
    p_bench = sub.add_parser(
        "benchmark",
        help="Inspect offline benchmark runs, trigger offline suite, or compare model/prompt configs.",
    )
    p_bench.add_argument(
        "--action",
        choices=("runs", "run", "compare"),
        default="runs",
        help="Benchmark action (default: runs).",
    )
    p_bench.add_argument(
        "--suite",
        choices=("offline", "v14_cve_corpus", "all"),
        help="Benchmark suite for runs/run actions.",
    )
    p_bench.add_argument("--project-id", help="Optional project ID filter for compare action.")
    p_bench.add_argument("--limit", type=int, help="Optional max runs to include for compare action.")
    p_bench.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_bench.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_bench.add_argument("--json", action="store_true", help="Output JSON.")

    # export-sarif
    p_exp_sarif = sub.add_parser(
        "export-sarif",
        help="Export redacted SARIF 2.1.0 from an Agent task or local findings JSON.",
    )
    p_exp_sarif.add_argument("--task-id", help="Agent task ID (remote API mode).")
    p_exp_sarif.add_argument("--findings-json", help="Path to local findings JSON (offline mode).")
    p_exp_sarif.add_argument("-o", "--output", help="Write SARIF JSON to path.")
    p_exp_sarif.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_exp_sarif.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_exp_sarif.add_argument("--json", action="store_true", help="Output SARIF JSON.")

    # export-patch
    p_exp_patch = sub.add_parser(
        "export-patch",
        help="Export unified diff patches (optionally restricted to verified fixes).",
    )
    p_exp_patch.add_argument("--task-id", required=True, help="Agent task ID.")
    p_exp_patch.add_argument(
        "--verified-only",
        action="store_true",
        help="Only export patches with patch_status == 'patch_verified'.",
    )
    p_exp_patch.add_argument("-o", "--output", help="Write patches (or JSON with --json) to path.")
    p_exp_patch.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_exp_patch.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_exp_patch.add_argument("--json", action="store_true", help="Output JSON.")

    # export-ide-diagnostics
    p_ide = sub.add_parser(
        "export-ide-diagnostics",
        help="Export LSP Diagnostics/CodeActions or VS Code Problem Matcher entries.",
    )
    p_ide.add_argument("--task-id", help="Agent task ID (remote API mode).")
    p_ide.add_argument("--findings-json", help="Path to local findings JSON (offline mode).")
    p_ide.add_argument(
        "--format",
        choices=("lsp", "vscode_matcher"),
        default="lsp",
        help="Diagnostics output format (default: lsp).",
    )
    p_ide.add_argument("--source", default="ShadowLens", help="Diagnostic source name.")
    p_ide.add_argument("-o", "--output", help="Write diagnostics JSON to path.")
    p_ide.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_ide.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_ide.add_argument("--json", action="store_true", help="Output JSON.")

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
        if args.command == "scan":
            return _run_scan(args, transport=transport, sleep_fn=sleep_fn)
        if args.command == "audit":
            return _run_audit(args, transport=transport, sleep_fn=sleep_fn)
        if args.command == "diff":
            return _run_diff(args, transport=transport)
        if args.command == "compare":
            return _run_compare(args, transport=transport)
        if args.command == "benchmark":
            return _run_benchmark(args, transport=transport)
        if args.command == "sarif":
            return _run_sarif(args)
        if args.command == "pr-review":
            return _run_pr_review(args, transport=transport)
        if args.command == "pr-audit":
            return _run_pr_audit(args)
        if args.command == "export":
            return _run_export(args, transport=transport)
        if args.command == "export-sarif":
            return _run_export_sarif(args, transport=transport)
        if args.command == "export-patch":
            return _run_export_patch(args, transport=transport)
        if args.command == "export-ide-diagnostics":
            return _run_export_ide_diagnostics(args, transport=transport)
        if args.command == "instant":
            return _run_instant(args, transport=transport)
        if args.command == "governance":
            return _run_governance(args, transport=transport)
        if args.command == "patches":
            return _run_patches(args, transport=transport)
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
