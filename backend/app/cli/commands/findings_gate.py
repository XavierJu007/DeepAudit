"""SARIF/diff/compare finding extraction, gate evaluation helpers, and Markdown rendering."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .constants import _LEVEL_TO_SEVERITY, _SUPPRESSED_STATUSES, VALID_SEVERITIES
from .http_io import _as_dict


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
            props = _as_dict(res.get("properties"))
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
    summary = _as_dict(doc.get("summary"))
    return findings, summary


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
                    "rule": str(
                        item.get("cwe_id")
                        or item.get("vulnerability_type")
                        or item.get("category")
                        or ""
                    ),
                    "file_path": str(item.get("file_path") or ""),
                    "line_start": item.get("line_start")
                    if item.get("line_start") is not None
                    else "",
                    "message": str(item.get("title") or ""),
                }
            )
    summary = _as_dict(doc.get("summary"))
    return combined, summary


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
