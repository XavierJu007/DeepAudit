#!/usr/bin/env python3
"""Zero-dependency CI gate for ShadowLens SARIF files and API diff/export endpoints."""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, NoReturn

VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")
_MAX_RESPONSE_BYTES = 20 * 1024 * 1024
_LEVEL_TO_SEVERITY = {
    "error": "high",
    "warning": "medium",
    "note": "low",
}


class _CliParser(argparse.ArgumentParser):
    """Exit with code 1 on argument errors so code 2 is reserved for gate failures."""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        sys.exit(1)


def _parse_fail_on(raw: str) -> set[str]:
    values = {part.strip().lower() for part in raw.split(",") if part.strip()}
    if not values:
        raise ValueError("--fail-on must specify at least one severity.")
    invalid = sorted(values - set(VALID_SEVERITIES))
    if invalid:
        raise ValueError(f"Invalid severities in --fail-on: {', '.join(invalid)}")
    return values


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
            props = res.get("properties") if isinstance(res.get("properties"), dict) else {}
            raw_sev = props.get("severity")
            if isinstance(raw_sev, str) and raw_sev.strip().lower() in VALID_SEVERITIES:
                severity = raw_sev.strip().lower()
            else:
                level = str(res.get("level") or "").strip().lower()
                severity = _LEVEL_TO_SEVERITY.get(level, "info")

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

    findings: list[dict[str, Any]] = []
    for item in new_findings:
        if not isinstance(item, dict):
            raise ValueError("Each item in 'new_findings' must be a JSON object.")
        raw_sev = str(item.get("severity") or "").strip().lower()
        severity = raw_sev if raw_sev in VALID_SEVERITIES else "info"
        findings.append(
            {
                "severity": severity,
                "rule": str(item.get("category") or item.get("cwe_id") or ""),
                "file_path": str(item.get("file_path") or ""),
                "line_start": item.get("line_start") if item.get("line_start") is not None else "",
                "message": str(item.get("title") or ""),
            }
        )
    summary = doc.get("summary") if isinstance(doc.get("summary"), dict) else {}
    return findings, summary


def _sanitize_url(raw_url: str) -> str:
    """Strip userinfo, query, and fragment before logging or reporting a URL."""
    parts = urllib.parse.urlsplit(raw_url)
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        port = None
    netloc = f"{host}:{port}" if port else host
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def _origin_tuple(raw_url: str) -> tuple[str, str, int]:
    parts = urllib.parse.urlsplit(raw_url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port if parts.port is not None else (443 if scheme == "https" else 80)
    return (scheme, host, port)


class _NoCrossOriginAuthRedirect(urllib.request.HTTPRedirectHandler):
    """Block cross-origin or scheme-downgrade redirects so Bearer tokens never leak."""

    def __init__(self, origin: tuple[str, str, int]) -> None:
        self._origin = origin

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        target = urllib.parse.urlsplit(resolved)
        if target.scheme.lower() not in {"http", "https"} or _origin_tuple(resolved) != self._origin:
            raise urllib.error.HTTPError(
                _sanitize_url(req.full_url),
                code,
                "Refused cross-origin or scheme-downgrade redirect for authenticated API request",
                headers,
                fp,
            )
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _api_base(api_url: str, task_type: str, task_id: str) -> str:
    parsed = urllib.parse.urlparse(api_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"Invalid --api-url (must be http/https): {_sanitize_url(api_url)!r}")
    root = api_url.rstrip("/")
    prefix = root if root.endswith("/api/v1") else f"{root}/api/v1"
    segment = "agent-tasks" if task_type == "agent" else "tasks"
    return f"{prefix}/{segment}/{urllib.parse.quote(task_id, safe='')}"


def _fetch_json(url: str, token: str) -> Any:
    safe_url = _sanitize_url(url)
    request = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        },
        method="GET",
    )
    opener = urllib.request.build_opener(_NoCrossOriginAuthRedirect(_origin_tuple(url)))
    try:
        with opener.open(request, timeout=30) as response:
            raw_bytes = response.read(_MAX_RESPONSE_BYTES + 1)
            if len(raw_bytes) > _MAX_RESPONSE_BYTES:
                raise RuntimeError(
                    f"API response exceeded {_MAX_RESPONSE_BYTES} bytes for {safe_url}"
                )
            raw = raw_bytes.decode("utf-8")
    except urllib.error.HTTPError as exc:
        raise RuntimeError(
            f"API request failed with HTTP {exc.code} ({exc.reason}) for {safe_url}"
        ) from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"API request failed for {safe_url}: {exc}") from None
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise ValueError(f"API returned invalid JSON for {safe_url}: {exc}") from None


def _escape_md_cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _render_summary_md(
    *,
    passed: bool,
    mode: str,
    fail_on: set[str],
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
        f"## ShadowLens CI Gate: {status}",
        "",
        f"- **Mode**: `{mode}`",
        f"- **Threshold**: fail on `{','.join(s for s in VALID_SEVERITIES if s in fail_on)}` "
        f"when count > `{max_count}`",
        f"- **Evaluated Findings**: `{len(findings)}` (matched: `{len(matched)}`)",
        "- **By Severity**: " + ", ".join(f"{sev}={counts[sev]}" for sev in VALID_SEVERITIES),
    ]
    if diff_summary:
        lines.append(
            f"- **Diff**: new=`{diff_summary.get('new_count', len(findings))}`, "
            f"fixed=`{diff_summary.get('fixed_count', 0)}`, "
            f"persistent=`{diff_summary.get('persistent_count', 0)}`"
        )

    if matched:
        lines.extend(
            [
                "",
                "| Severity | Rule | Location | Message |",
                "| --- | --- | --- | --- |",
            ]
        )
        for item in matched[:20]:
            loc = item["file_path"]
            if item["line_start"] != "":
                loc = f"{loc}:{item['line_start']}" if loc else str(item["line_start"])
            lines.append(
                f"| {_escape_md_cell(item['severity'])} "
                f"| {_escape_md_cell(item['rule'])} "
                f"| {_escape_md_cell(loc)} "
                f"| {_escape_md_cell(item['message'])} |"
            )
        if len(matched) > 20:
            lines.append(f"\n_...and {len(matched) - 20} more matched findings._")

    return "\n".join(lines) + "\n"


def _build_parser() -> _CliParser:
    parser = _CliParser(description=__doc__)
    parser.add_argument("--sarif", help="Path to a local SARIF 2.1.0 file (offline mode).")
    parser.add_argument("--api-url", help="ShadowLens API base URL (online mode).")
    parser.add_argument(
        "--token",
        help="Bearer token for online mode (defaults to SHADOWLENS_TOKEN env var).",
    )
    parser.add_argument("--task-id", help="Task ID for online mode.")
    parser.add_argument(
        "--task-type",
        choices=("audit", "agent"),
        default="audit",
        help="Task type for online mode (default: audit).",
    )
    parser.add_argument("--baseline-task-id", help="Baseline task ID for diff comparison.")
    parser.add_argument(
        "--new-only",
        action="store_true",
        help="Fail only on newly introduced findings from /diff (requires --baseline-task-id).",
    )
    parser.add_argument(
        "--fail-on",
        default="critical,high",
        help="Comma-separated severities that count against the gate (default: critical,high).",
    )
    parser.add_argument(
        "--max-count",
        type=int,
        default=0,
        help="Maximum allowed matching findings before failing (default: 0).",
    )
    parser.add_argument("--summary-md", help="Write a GitHub Step Summary markdown report to path.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        fail_on = _parse_fail_on(args.fail_on)
        if args.max_count < 0:
            raise ValueError("--max-count must be >= 0.")

        if args.sarif and (args.api_url or args.task_id):
            raise ValueError("Choose either offline --sarif or online --api-url/--task-id.")
        if not args.sarif and not (args.api_url and args.task_id):
            raise ValueError("Provide --sarif or both --api-url and --task-id.")

        diff_summary: dict[str, Any] | None = None
        if args.sarif:
            mode = "sarif"
            raw_text = Path(args.sarif).read_text(encoding="utf-8")
            doc = json.loads(raw_text)
            findings = _extract_sarif_findings(doc)
        else:
            token = args.token or os.environ.get("SHADOWLENS_TOKEN", "")
            if not token:
                raise ValueError("Online mode requires --token or SHADOWLENS_TOKEN.")
            base = _api_base(args.api_url, args.task_type, args.task_id)
            if args.new_only:
                if not args.baseline_task_id:
                    raise ValueError("--new-only requires --baseline-task-id.")
                mode = "diff"
                query = urllib.parse.urlencode({"baseline_task_id": args.baseline_task_id})
                doc = _fetch_json(f"{base}/diff?{query}", token)
                findings, diff_summary = _extract_diff_findings(doc)
            else:
                mode = "api-sarif"
                doc = _fetch_json(f"{base}/export/sarif", token)
                findings = _extract_sarif_findings(doc)

        matched = [item for item in findings if item["severity"] in fail_on]
        passed = len(matched) <= args.max_count

        if args.summary_md:
            summary_path = Path(args.summary_md)
            summary_path.parent.mkdir(parents=True, exist_ok=True)
            summary_path.write_text(
                _render_summary_md(
                    passed=passed,
                    mode=mode,
                    fail_on=fail_on,
                    max_count=args.max_count,
                    findings=findings,
                    matched=matched,
                    diff_summary=diff_summary,
                ),
                encoding="utf-8",
            )

        verdict = "PASS" if passed else "FAIL"
        print(
            f"ShadowLens CI Gate {verdict}: {len(matched)} matching findings "
            f"(max_count={args.max_count}, evaluated={len(findings)}, mode={mode})."
        )
        return 0 if passed else 2
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
