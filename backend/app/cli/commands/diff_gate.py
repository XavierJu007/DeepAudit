"""Diff, regression compare, and offline SARIF gate CLI command handlers."""

from __future__ import annotations

import argparse
import json
import urllib.parse
from pathlib import Path

import httpx

from app.mcp.protocol import sanitize_mcp_payload

from .constants import VALID_SEVERITIES
from .findings_gate import (
    _extract_compare_findings,
    _extract_diff_findings,
    _extract_sarif_findings,
    _parse_fail_on,
    _render_gate_markdown,
)
from .http_io import (
    _api_v1_prefix,
    _make_client,
    _request_json,
    _resolve_base_url,
    _resolve_token,
    _write_output_file,
)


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
