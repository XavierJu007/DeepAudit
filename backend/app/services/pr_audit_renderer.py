"""Deterministic, redacted PR review renderer and severity gate evaluator."""

from __future__ import annotations

import html
import re
from collections.abc import Iterable, Mapping, Sequence, Set
from typing import Any

from app.services.audit_engine.poc_template_synthesizer import extract_curl_and_http
from app.services.finding_diff import (
    SEVERITIES,
    get_field,
    normalize_rel_path,
    normalize_severity,
)
from app.utils.redaction import redact_secrets

_SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}
_ANNOTATION_LEVEL: dict[str, str] = {
    "critical": "failure",
    "high": "failure",
    "medium": "warning",
    "low": "notice",
    "info": "notice",
}
_EXCLUDED_STATUSES: frozenset[str] = frozenset(
    {"false_positive", "accepted_risk", "wont_fix", "rejected_fp"}
)
_PATCH_BADGES: dict[str, str] = {
    "patch_verified": "✅ patch_verified",
    "patch_failed": "❌ patch_failed",
    "patch_apply_error": "⚠️ patch_apply_error",
}
_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f\x85\u2028\u2029]")
_MAX_CURL_EXCERPT_CHARS = 600
_MAX_DIFF_CHARS = 4000
_MAX_ANNOTATION_TITLE_CHARS = 255
_MAX_ANNOTATION_MESSAGE_CHARS = 4000


def _redact(value: Any) -> str:
    if value is None:
        return ""
    return redact_secrets(str(value))


def _escape_summary(value: Any) -> str:
    cleaned = _CONTROL_CHAR_RE.sub(" ", _redact(value))
    return html.escape(cleaned, quote=False).replace("`", "&#96;")


def _escape_md_cell(value: Any) -> str:
    return _escape_summary(value).replace("|", "\\|")


def _markdown_fence(content: str) -> str:
    longest = 0
    for match in re.finditer(r"`+", content):
        longest = max(longest, len(match.group(0)))
    return "`" * max(3, longest + 1)


def _parse_gate_severities(fail_on: str) -> tuple[str, list[str]]:
    raw = str(fail_on or "").strip().lower()
    if not raw:
        raise ValueError("fail_on must be one of critical, high, medium, low, info, none.")
    if raw == "none":
        return "none", []
    if "," in raw:
        parts = {part.strip() for part in raw.split(",") if part.strip()}
        if not parts:
            raise ValueError("fail_on must specify at least one severity.")
        if "none" in parts:
            raise ValueError("'none' cannot be combined with other severities in fail_on.")
        invalid = sorted(parts - set(SEVERITIES))
        if invalid:
            raise ValueError(f"Invalid severities in fail_on: {', '.join(invalid)}")
        ordered = [sev for sev in SEVERITIES if sev in parts]
        return ",".join(ordered), ordered
    if raw not in _SEVERITY_RANK:
        raise ValueError(
            f"Invalid fail_on severity {fail_on!r}; expected critical, high, medium, low, info, or none."
        )
    min_rank = _SEVERITY_RANK[raw]
    ordered = [sev for sev in SEVERITIES if _SEVERITY_RANK[sev] >= min_rank]
    return raw, ordered


def _is_suppressed(finding: Any) -> bool:
    if get_field(finding, "suppressed") is True:
        return True
    raw_status = get_field(finding, "status")
    status = str(getattr(raw_status, "value", raw_status) or "").strip().lower()
    if status in _EXCLUDED_STATUSES:
        return True
    raw_verdict = get_field(finding, "critic_verdict")
    verdict = str(getattr(raw_verdict, "value", raw_verdict) or "").strip().lower()
    return verdict == "rejected_fp"


def _positive_int(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 1:
        return value
    return None


def _safe_rel_path(raw_path: Any) -> str:
    if not isinstance(raw_path, str):
        return ""
    cleaned = raw_path.strip().replace("\\", "/")
    if not cleaned or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return ""
    if cleaned.startswith("/") or _URI_SCHEME_RE.match(cleaned):
        return ""
    if ".." in cleaned.split("/"):
        return ""
    rel = normalize_rel_path(cleaned)
    if not rel or rel.startswith("..") or ".." in rel.split("/") or _URI_SCHEME_RE.match(rel):
        return ""
    return rel


def _resolve_patch_info(
    finding: Any,
    patch_verification: Mapping[str, Any] | None,
) -> tuple[str | None, Mapping[str, Any] | None]:
    meta = get_field(finding, "finding_metadata")
    meta_map = meta if isinstance(meta, Mapping) else {}
    fid = str(get_field(finding, "id") or "").strip()
    candidate_id = str(get_field(finding, "candidate_id") or meta_map.get("candidate_id") or "").strip()

    pv_entry: Mapping[str, Any] | None = None
    if isinstance(patch_verification, Mapping):
        if fid and isinstance(patch_verification.get(fid), Mapping):
            pv_entry = patch_verification[fid]
        elif candidate_id and isinstance(patch_verification.get(candidate_id), Mapping):
            pv_entry = patch_verification[candidate_id]
    if pv_entry is None:
        direct_pv = get_field(finding, "patch_verification")
        if isinstance(direct_pv, Mapping):
            pv_entry = direct_pv
    if pv_entry is None:
        va = get_field(finding, "verification_artifact")
        if isinstance(va, Mapping) and isinstance(va.get("patch_verification"), Mapping):
            pv_entry = va["patch_verification"]
    if pv_entry is None:
        meta_pv = meta_map.get("patch_verification")
        if isinstance(meta_pv, Mapping):
            pv_entry = meta_pv

    raw_status = None
    if pv_entry is not None:
        raw_status = pv_entry.get("patch_status") or pv_entry.get("status")
    if not raw_status:
        raw_status = get_field(finding, "patch_status")
    status = _redact(raw_status).strip().lower() if raw_status else None
    return (status or None), pv_entry


def _format_patch_badge(patch_status: str | None) -> str:
    if not patch_status:
        return ""
    return _PATCH_BADGES.get(patch_status, f"ℹ️ {patch_status}")


def _extract_proof_mapping(finding: Any, key: str) -> Mapping[str, Any] | None:
    direct = get_field(finding, key)
    if isinstance(direct, Mapping):
        return direct
    for container_key in ("verification_artifact", "finding_metadata"):
        container = get_field(finding, container_key)
        if isinstance(container, Mapping):
            nested = container.get(key)
            if isinstance(nested, Mapping):
                return nested
    return None


def _extract_v31_proof_badges(finding: Any) -> list[str]:
    badges: list[str] = []

    oast = _extract_proof_mapping(finding, "oast_proof")
    if oast and oast.get("verified") is True:
        protos = [
            _redact(p).upper().strip()
            for p in (oast.get("protocols_observed") or ())
            if p is not None and str(p).strip()
        ]
        proto_str = "/".join(dict.fromkeys(protos))
        label = f"OAST ({proto_str})" if proto_str else "OAST"
        hits = oast.get("hit_count")
        if isinstance(hits, int) and not isinstance(hits, bool) and hits > 0:
            label = f"{label} ×{hits}"
        badges.append(label)

    sym = _extract_proof_mapping(finding, "symbolic_proof")
    if sym:
        status = _redact(sym.get("status") or "").strip().lower()
        if status:
            badges.append(f"Z3: {status}")

    native = _extract_proof_mapping(finding, "native_crash_proof")
    if native and native.get("verified") is True:
        raw_san = _redact(native.get("sanitizer") or "").strip().lower()
        if "asan" in raw_san and "ubsan" in raw_san:
            label = "ASan/UBSan"
        elif "asan" in raw_san:
            label = "ASan"
        elif "ubsan" in raw_san:
            label = "UBSan"
        elif "rust" in raw_san:
            label = "Rust Panic"
        elif "race" in raw_san:
            label = "Go Race"
        else:
            label = "ASan/UBSan"
        err_type = _redact(native.get("error_type") or "").strip()
        if err_type:
            label = f"{label} ({err_type[:40]})"
        badges.append(label)

    redos = _extract_proof_mapping(finding, "redos_proof")
    if redos:
        raw_tc = redos.get("timing_curve")
        tc: Mapping[str, Any] = raw_tc if isinstance(raw_tc, Mapping) else {}
        if redos.get("verified") is True or tc.get("catastrophic") is True:
            ratio = tc.get("growth_ratio")
            if isinstance(ratio, int | float) and not isinstance(ratio, bool) and ratio > 0:
                badges.append(f"ReDoS ({ratio:.1f}x)")
            else:
                badges.append("ReDoS")

    browser = _extract_proof_mapping(finding, "browser_proof") or _extract_proof_mapping(
        finding, "browser_live_proof"
    )
    if browser and (browser.get("verified") is True or browser.get("confirmed") is True):
        mode = _redact(browser.get("mode") or "").strip()
        badges.append(f"Browser Live ({mode[:32]})" if mode else "Browser Live")

    return badges


def _extract_suggestion_block(finding: Any, patch_diff: str, patch_status: str | None) -> str:
    if patch_status != "patch_verified":
        return ""
    raw_fix = get_field(finding, "fix_code")
    if isinstance(raw_fix, str) and raw_fix.strip():
        stripped = raw_fix.strip()
        if not stripped.startswith(("--- ", "+++ ", "diff --git ", "@@ ")):
            return _redact(stripped)[:_MAX_DIFF_CHARS]
    if not patch_diff:
        return ""
    lines = patch_diff.splitlines()
    hunk_headers = [ln for ln in lines if ln.startswith("@@ ")]
    if len(hunk_headers) != 1:
        return ""
    if any(ln.startswith("diff --git ") for ln in lines[1:]):
        return ""
    in_hunk = False
    replaced: list[str] = []
    for ln in lines:
        if ln.startswith("@@ "):
            in_hunk = True
            continue
        if not in_hunk:
            continue
        if ln.startswith("+") and not ln.startswith("+++"):
            replaced.append(ln[1:])
        elif ln.startswith(" "):
            replaced.append(ln[1:])
    if not replaced:
        return ""
    return _redact("\n".join(replaced))[:_MAX_DIFF_CHARS]


def _extract_patch_diff(finding: Any, pv_entry: Mapping[str, Any] | None) -> str:
    for candidate in (
        get_field(finding, "fix_diff"),
        get_field(finding, "fix_code"),
        pv_entry.get("applied_diff") if pv_entry is not None else None,
        pv_entry.get("fix_diff") if pv_entry is not None else None,
    ):
        if isinstance(candidate, str) and candidate.strip():
            return _redact(candidate.strip())[:_MAX_DIFF_CHARS]
    return ""


def _extract_curl_excerpt(finding: Any) -> str:
    explicit = get_field(finding, "curl_command") or get_field(finding, "poc_curl") or ""
    if isinstance(explicit, str) and explicit.strip():
        curl = explicit.strip()
    else:
        poc_blob = str(get_field(finding, "poc_code") or get_field(finding, "poc_script") or "")
        parsed_curl, _ = extract_curl_and_http(poc_blob) if poc_blob.strip() else (None, None)
        curl = (parsed_curl or "").strip()
    if not curl:
        return ""
    redacted = _redact(curl).strip()
    if len(redacted) > _MAX_CURL_EXCERPT_CHARS:
        return redacted[: _MAX_CURL_EXCERPT_CHARS - 3].rstrip() + "..."
    return redacted


def _normalize_finding(
    finding: Any,
    patch_verification: Mapping[str, Any] | None,
) -> dict[str, Any]:
    severity = normalize_severity(get_field(finding, "severity"))
    raw_file = get_field(finding, "file_path")
    safe_path = _safe_rel_path(raw_file)
    display_path = _redact(safe_path)
    line_start = _positive_int(get_field(finding, "line_start")) or _positive_int(
        get_field(finding, "line_number")
    )
    line_end = _positive_int(get_field(finding, "line_end"))
    if line_start is not None and (line_end is None or line_end < line_start):
        line_end = line_start
    rule = _redact(
        get_field(finding, "cwe_id")
        or get_field(finding, "rule")
        or get_field(finding, "vulnerability_type")
        or get_field(finding, "category")
        or ""
    ).strip()
    title = _redact(
        get_field(finding, "title")
        or get_field(finding, "message")
        or rule
        or "Security finding"
    ).strip()
    description = _redact(
        get_field(finding, "description")
        or get_field(finding, "fix_description")
        or get_field(finding, "suggestion")
        or ""
    ).strip()
    patch_status, pv_entry = _resolve_patch_info(finding, patch_verification)
    patch_excerpt = (
        _redact(pv_entry.get("summary_excerpt") or pv_entry.get("error") or "")
        .replace("\r", " ")
        .replace("\n", " ")
        .strip()[:300]
        if pv_entry is not None
        else ""
    )
    patch_diff = _extract_patch_diff(finding, pv_entry)
    return {
        "severity": severity,
        "safe_path": safe_path,
        "file_path": display_path,
        "line_start": line_start,
        "line_end": line_end,
        "rule": rule,
        "title": title,
        "description": description,
        "patch_status": patch_status,
        "patch_excerpt": patch_excerpt,
        "patch_diff": patch_diff,
        "suggestion_block": _extract_suggestion_block(finding, patch_diff, patch_status),
        "proof_badges": _extract_v31_proof_badges(finding),
        "curl_poc": _extract_curl_excerpt(finding),
    }


def _prepare_active_findings(
    findings: Iterable[Any],
    patch_verification: Mapping[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], int]:
    active: list[dict[str, Any]] = []
    suppressed = 0
    for item in findings:
        if _is_suppressed(item):
            suppressed += 1
            continue
        active.append(_normalize_finding(item, patch_verification))
    active.sort(
        key=lambda entry: (
            -_SEVERITY_RANK.get(entry["severity"], 0),
            entry["file_path"],
            entry["line_start"] or 0,
            entry["title"],
        )
    )
    return active, suppressed


def evaluate_pr_gate(
    findings: Iterable[Any],
    *,
    fail_on: str = "high",
    max_count: int = 0,
) -> dict[str, Any]:
    """Evaluate active findings against a severity gate threshold ('critical'|'high'|'medium'|'low'|'info'|'none')."""
    if isinstance(max_count, bool) or not isinstance(max_count, int) or max_count < 0:
        raise ValueError("max_count must be an integer >= 0.")
    norm_fail_on, threshold_severities = _parse_gate_severities(fail_on)
    active, suppressed_count = _prepare_active_findings(findings)
    counts = dict.fromkeys(SEVERITIES, 0)
    for item in active:
        counts[item["severity"]] += 1

    threshold_set = set(threshold_severities)
    blocking_count = sum(1 for item in active if item["severity"] in threshold_set)
    passed = blocking_count <= max_count
    return {
        "passed": passed,
        "verdict": "PASS" if passed else "FAIL",
        "fail_on": norm_fail_on,
        "max_count": max_count,
        "threshold_severities": threshold_severities,
        "evaluated_count": len(active),
        "suppressed_count": suppressed_count,
        "blocking_count": blocking_count,
        "severity_counts": counts,
    }


def build_pr_annotations(
    findings: Iterable[Any],
    *,
    max_annotations: int = 50,
    patch_verification: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Build GitHub Checks inline annotations capped to max_annotations."""
    cap = max(0, int(max_annotations))
    if cap == 0:
        return []
    active, _ = _prepare_active_findings(findings, patch_verification)
    annotations: list[dict[str, Any]] = []
    for item in active:
        if len(annotations) >= cap:
            break
        if not item["safe_path"]:
            continue
        start_line = item["line_start"] or 1
        end_line = item["line_end"] if item["line_end"] and item["line_end"] >= start_line else start_line
        header = f"[{item['severity'].upper()}] {item['title']}"
        if item["rule"] and item["rule"] not in header:
            header = f"{header} ({item['rule']})"
        title = header[:_MAX_ANNOTATION_TITLE_CHARS]

        msg_parts: list[str] = []
        if item["description"]:
            msg_parts.append(item["description"])
        else:
            msg_parts.append(item["title"])
        if item["patch_status"]:
            msg_parts.append(f"Patch status: {_format_patch_badge(item['patch_status'])}")
        if item["proof_badges"]:
            msg_parts.append(f"Proofs: {', '.join(item['proof_badges'])}")
        if item["curl_poc"]:
            msg_parts.append(f"PoC (redacted): {item['curl_poc']}")
        message = "\n\n".join(msg_parts)[:_MAX_ANNOTATION_MESSAGE_CHARS]

        annotations.append(
            {
                "path": item["safe_path"],
                "start_line": start_line,
                "end_line": end_line,
                "annotation_level": _ANNOTATION_LEVEL.get(item["severity"], "notice"),
                "title": title,
                "message": message,
            }
        )
    return annotations


def render_pr_markdown(
    findings: Iterable[Any],
    *,
    patch_verification: Mapping[str, Any] | None = None,
    base_ref: str | None = None,
    head_ref: str | None = None,
    changed_files: Sequence[str] | Set[str] | int | None = None,
    fail_on: str = "high",
    max_count: int = 0,
) -> str:
    """Render deterministic, secret-redacted PR review Markdown with gate verdict, badges, diffs, and curl PoCs."""
    raw_findings = list(findings)
    gate = evaluate_pr_gate(raw_findings, fail_on=fail_on, max_count=max_count)
    active, _ = _prepare_active_findings(raw_findings, patch_verification)

    if isinstance(changed_files, int) and not isinstance(changed_files, bool):
        changed_count = max(0, changed_files)
    elif isinstance(changed_files, Sequence | Set):
        changed_count = len(changed_files)
    else:
        changed_count = len({item["file_path"] for item in active if item["file_path"]})

    counts = gate["severity_counts"]
    patch_counts: dict[str, int] = {}
    for item in active:
        if item["patch_status"]:
            patch_counts[item["patch_status"]] = patch_counts.get(item["patch_status"], 0) + 1

    lines = [
        "<!-- shadowlens-pr-audit-bot -->",
        f"## ShadowLens PR Audit: {gate['verdict']}",
        "",
        (
            f"- **Gate**: `{gate['verdict']}` (fail on `{gate['fail_on']}`, "
            f"blocking: `{gate['blocking_count']}`, max: `{gate['max_count']}`)"
        ),
        f"- **Changed Files**: `{changed_count}`",
        f"- **Evaluated Findings**: `{gate['evaluated_count']}` (suppressed: `{gate['suppressed_count']}`)",
    ]
    if base_ref or head_ref:
        safe_base = _escape_summary(base_ref).strip() if base_ref else "n/a"
        safe_head = _escape_summary(head_ref).strip() if head_ref else "n/a"
        lines.append(f"- **Refs**: `{safe_base}` → `{safe_head}`")
    if patch_counts:
        badge_summary = ", ".join(
            f"`{_escape_summary(_format_patch_badge(status))}`: `{count}`"
            for status, count in sorted(patch_counts.items())
        )
        lines.append(f"- **Patch Verification**: {badge_summary}")

    lines.extend(
        [
            "",
            "| Critical | High | Medium | Low | Info |",
            "| ---: | ---: | ---: | ---: | ---: |",
            (
                f"| {counts['critical']} | {counts['high']} | "
                f"{counts['medium']} | {counts['low']} | {counts['info']} |"
            ),
        ]
    )

    if not active:
        lines.extend(["", "No active findings detected."])
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "",
            "### Findings",
            "",
            "| Severity | Rule | Location | Title | Proofs | Patch |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for item in active:
        loc = item["file_path"]
        if item["line_start"] is not None:
            if item["line_end"] is not None and item["line_end"] > item["line_start"]:
                loc = f"{loc}:{item['line_start']}-{item['line_end']}" if loc else f"{item['line_start']}-{item['line_end']}"
            else:
                loc = f"{loc}:{item['line_start']}" if loc else str(item["line_start"])
        proof_cell = (
            ", ".join(f"`{_escape_md_cell(badge)}`" for badge in item["proof_badges"])
            if item["proof_badges"]
            else "—"
        )
        patch_cell = (
            f"`{_escape_md_cell(_format_patch_badge(item['patch_status']))}`"
            if item["patch_status"]
            else "—"
        )
        lines.append(
            f"| {_escape_md_cell(item['severity'].upper())} "
            f"| {_escape_md_cell(item['rule'])} "
            f"| {_escape_md_cell(loc)} "
            f"| {_escape_md_cell(item['title'])} "
            f"| {proof_cell} "
            f"| {patch_cell} |"
        )

    detail_blocks: list[str] = []
    for item in active:
        if not (
            item["patch_diff"]
            or item["suggestion_block"]
            or item["curl_poc"]
            or item["patch_excerpt"]
            or item["proof_badges"]
        ):
            continue
        loc = f"{item['file_path']}:{item['line_start']}" if item["file_path"] and item["line_start"] else (item["file_path"] or "finding")
        heading_parts = [f"[{item['severity'].upper()}]", item["title"], f"({loc})"]
        if item["patch_status"]:
            heading_parts.append(f"[{_format_patch_badge(item['patch_status'])}]")
        block_lines = [
            f"#### {_escape_summary(' '.join(heading_parts))}",
        ]
        if item["proof_badges"]:
            rendered_badges = ", ".join(f"`{_escape_summary(b)}`" for b in item["proof_badges"])
            block_lines.extend(["", f"- **Verification Proofs**: {rendered_badges}"])
        if item["patch_excerpt"]:
            block_lines.extend(
                ["", f"- **Verification Note**: {_escape_summary(item['patch_excerpt'])}"]
            )
        if item["patch_diff"]:
            fence = _markdown_fence(item["patch_diff"])
            summary_label = (
                f"Suggested Patch ({item['patch_status']})"
                if item["patch_status"]
                else "Suggested Patch"
            )
            block_lines.extend(
                [
                    "",
                    "<details>",
                    f"<summary>{_escape_summary(summary_label)}</summary>",
                    "",
                    f"{fence}diff",
                    item["patch_diff"],
                    fence,
                    "",
                    "</details>",
                ]
            )
        if item["suggestion_block"]:
            s_fence = _markdown_fence(item["suggestion_block"])
            s_label = f"GitHub/GitLab Suggestion ({item['patch_status']})"
            block_lines.extend(
                [
                    "",
                    "<details>",
                    f"<summary>{_escape_summary(s_label)}</summary>",
                    "",
                    f"{s_fence}suggestion",
                    item["suggestion_block"],
                    s_fence,
                    "",
                    "</details>",
                ]
            )
        if item["curl_poc"]:
            fence = _markdown_fence(item["curl_poc"])
            block_lines.extend(
                [
                    "",
                    "<details>",
                    "<summary>Redacted cURL PoC</summary>",
                    "",
                    f"{fence}bash",
                    item["curl_poc"],
                    fence,
                    "",
                    "</details>",
                ]
            )
        detail_blocks.append("\n".join(block_lines))

    if detail_blocks:
        lines.extend(["", "### Remediation & PoC Details", ""])
        lines.extend("\n\n".join(detail_blocks).splitlines())

    return "\n".join(lines) + "\n"


__all__ = [
    "build_pr_annotations",
    "evaluate_pr_gate",
    "render_pr_markdown",
]
