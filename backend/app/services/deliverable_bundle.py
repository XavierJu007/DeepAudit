"""UTF-8 BOM CSV remediation tracker and deterministic one-click deliverable ZIP builder."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import zipfile
from collections.abc import Mapping, Sequence
from typing import Any

from app.services.audit_engine.audit_domain import normalize_audit_domain
from app.services.executive_slide_generator import generate_executive_slides
from app.services.html_report_generator import (
    _build_patch_verification_index,
    extract_issue_domain,
    extract_patch_status,
    extract_suppression_info,
    generate_interactive_html_report,
    infer_cwe,
    is_english_locale,
    map_cwe_to_owasp,
    norm_severity,
    resolve_finding_priority,
    resolve_generated_timestamp,
    safe_redact,
)
from app.services.sarif_export import export_task_sarif

_UTF8_BOM = b"\xef\xbb\xbf"
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")
_DETERMINISTIC_ZIP_TIME = (2026, 1, 1, 0, 0, 0)


def _neutralize_csv_cell(value: Any) -> str:
    """Redact secrets and neutralize spreadsheet formula injection."""
    text = safe_redact(value)
    if not text:
        return text
    if text[0] in _FORMULA_PREFIXES:
        return f"'{text}"
    idx = 0
    n = len(text)
    while idx < n and (text[idx].isspace() or ord(text[idx]) < 32 or ord(text[idx]) == 127):
        idx += 1
    if idx < n and text[idx] in _FORMULA_PREFIXES:
        return f"'{text}"
    return text


def _line_number(item: Mapping[str, Any]) -> str:
    line = item.get("line_start")
    if line is None:
        line = item.get("line_number")
    if line is None:
        return ""
    line_end = item.get("line_end")
    if line_end is not None and line_end != line:
        return f"{line}-{line_end}"
    return str(line)


def build_findings_csv(
    active_findings: Sequence[Mapping[str, Any]],
    *,
    suppressed_findings: Sequence[Mapping[str, Any]] | None = None,
    repo_stats: Mapping[str, Any] | None = None,
    locale: str = "zh",
) -> bytes:
    """Build a UTF-8 BOM CSV remediation tracker with formula-injection neutralization."""
    is_en = is_english_locale(locale)
    pv_by_id = _build_patch_verification_index(repo_stats)
    headers = (
        [
            "State",
            "Priority",
            "Domain",
            "Severity",
            "Title",
            "File",
            "Line",
            "CWE",
            "OWASP",
            "Verification Tier",
            "Status",
            "Suppression Reason",
            "Suppression Expires",
            "Description",
            "Remediation",
            "patch_status",
        ]
        if is_en
        else [
            "记录状态",
            "优先级",
            "维度",
            "严重度",
            "标题",
            "文件",
            "行号",
            "CWE",
            "OWASP",
            "验证层级",
            "状态",
            "忽略原因",
            "到期时间",
            "描述",
            "修复建议",
            "patch_status",
        ]
    )

    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")
    writer.writerow(headers)

    for finding in active_findings:
        dom = extract_issue_domain(finding)
        cwe = (infer_cwe(finding) or "") if dom == "security" else ""
        owasp_id = map_cwe_to_owasp(cwe)[0] if cwe else ""
        writer.writerow(
            [
                _neutralize_csv_cell("active"),
                _neutralize_csv_cell(resolve_finding_priority(finding)),
                _neutralize_csv_cell(dom),
                _neutralize_csv_cell(norm_severity(finding.get("severity"))),
                _neutralize_csv_cell(
                    finding.get("title")
                    or finding.get("message")
                    or finding.get("vulnerability_type")
                    or ""
                ),
                _neutralize_csv_cell(finding.get("file_path") or ""),
                _neutralize_csv_cell(_line_number(finding)),
                _neutralize_csv_cell(cwe),
                _neutralize_csv_cell(owasp_id),
                _neutralize_csv_cell(finding.get("verification_tier") or ""),
                _neutralize_csv_cell(finding.get("status") or ""),
                "",
                "",
                _neutralize_csv_cell(finding.get("description") or finding.get("summary") or ""),
                _neutralize_csv_cell(
                    finding.get("remediation_guide")
                    or finding.get("suggestion")
                    or finding.get("fix_description")
                    or ""
                ),
                _neutralize_csv_cell(extract_patch_status(finding, pv_by_id=pv_by_id)),
            ]
        )

    for finding in suppressed_findings or ():
        dom = extract_issue_domain(finding)
        cwe = (infer_cwe(finding) or "") if dom == "security" else ""
        owasp_id = map_cwe_to_owasp(cwe)[0] if cwe else ""
        sup = extract_suppression_info(finding)
        writer.writerow(
            [
                _neutralize_csv_cell("suppressed"),
                "-",
                _neutralize_csv_cell(dom),
                _neutralize_csv_cell(norm_severity(finding.get("severity"))),
                _neutralize_csv_cell(
                    finding.get("title")
                    or finding.get("message")
                    or finding.get("vulnerability_type")
                    or ""
                ),
                _neutralize_csv_cell(finding.get("file_path") or ""),
                _neutralize_csv_cell(_line_number(finding)),
                _neutralize_csv_cell(cwe),
                _neutralize_csv_cell(owasp_id),
                _neutralize_csv_cell(finding.get("verification_tier") or ""),
                _neutralize_csv_cell(sup["status"]),
                _neutralize_csv_cell(sup["reason"]),
                _neutralize_csv_cell(sup["expires_at"]),
                _neutralize_csv_cell(finding.get("description") or finding.get("summary") or ""),
                _neutralize_csv_cell(
                    finding.get("remediation_guide")
                    or finding.get("suggestion")
                    or finding.get("fix_description")
                    or ""
                ),
                _neutralize_csv_cell(extract_patch_status(finding, pv_by_id=pv_by_id)),
            ]
        )

    return _UTF8_BOM + buf.getvalue().encode("utf-8")


def _build_markdown_fallback(
    task: Mapping[str, Any],
    project_name: str,
    active_findings: Sequence[Mapping[str, Any]],
    suppressed_findings: Sequence[Mapping[str, Any]],
    audit_domain: str,
    locale: str,
) -> str:
    is_en = is_english_locale(locale)
    lines = [
        f"# ShadowLens {'Audit Report' if is_en else '审计报告'} — {safe_redact(project_name)}",
        "",
        f"- **{'Task ID' if is_en else '任务 ID'}**: `{safe_redact(task.get('id') or '')}`",
        f"- **{'Domain' if is_en else '审计维度'}**: `{audit_domain}`",
        f"- **{'Active Findings' if is_en else '有效发现'}**: `{len(active_findings)}`",
        f"- **{'Suppressed Findings' if is_en else '已忽略项'}**: `{len(suppressed_findings)}`",
        f"- **{'Generated (UTC)' if is_en else '生成时间 (UTC)'}**: `{resolve_generated_timestamp(task)}`",
        "",
        f"## {'Findings' if is_en else '发现明细'}",
        "",
    ]
    if not active_findings:
        lines.append("No active findings." if is_en else "暂无有效发现。")
    for idx, f in enumerate(active_findings, start=1):
        sev = norm_severity(f.get("severity")).upper()
        dom = extract_issue_domain(f)
        title = safe_redact(f.get("title") or f.get("vulnerability_type") or f"Finding #{idx}")
        loc = safe_redact(f.get("file_path") or "")
        ln = _line_number(f)
        loc_str = f"{loc}:{ln}" if loc and ln else (loc or "N/A")
        lines.append(f"### {idx}. [{sev}] {title}")
        lines.append(f"- **Domain**: `{dom}` | **Priority**: `{resolve_finding_priority(f)}` | **Location**: `{loc_str}`")
        desc = safe_redact(f.get("description") or f.get("summary") or "")
        if desc:
            lines.append(f"\n{desc}")
        rem = safe_redact(f.get("remediation_guide") or f.get("suggestion") or "")
        if rem:
            lines.append(f"\n**{'Remediation' if is_en else '修复建议'}**: {rem}")
        lines.append("")
    if suppressed_findings:
        lines.append(f"## {'Suppressed Findings Appendix' if is_en else '已忽略发现附录'}")
        lines.append("")
        for s in suppressed_findings:
            sup = extract_suppression_info(s)
            st = safe_redact(s.get("title") or s.get("vulnerability_type") or "Finding")
            lines.append(
                f"- **{st}** — `{sup['status']}`"
                + (f" ({sup['reason']})" if sup["reason"] else "")
                + (f" [expires: {sup['expires_at']}]" if sup["expires_at"] else "")
            )
    return "\n".join(lines).rstrip() + "\n"


def _collect_patch_text(
    active_findings: Sequence[Mapping[str, Any]],
    repo_stats: Mapping[str, Any] | None = None,
) -> str:
    pv_by_id = _build_patch_verification_index(repo_stats)
    entries: list[tuple[str, str, str]] = []
    has_patch_status = False
    for f in active_findings:
        raw_patch = f.get("fix_diff") or f.get("fix_code") or ""
        if not (isinstance(raw_patch, str) and raw_patch.strip()):
            continue
        fid = safe_redact(f.get("finding_id") or f.get("id") or "unknown")
        status = extract_patch_status(f, pv_by_id=pv_by_id)
        if status:
            has_patch_status = True
        entries.append((fid, status, safe_redact(raw_patch).rstrip()))
    if not entries:
        return ""
    if not has_patch_status:
        return "\n\n".join(patch for _, _, patch in entries) + "\n"
    verified_count = sum(1 for _, status, _ in entries if status == "patch_verified")
    unverified_count = len(entries) - verified_count
    blocks = []
    for fid, status, patch in entries:
        if status == "patch_verified":
            tag = "verified (patch_verified)"
        else:
            tag = f"unverified ({status})" if status else "unverified (not_run)"
        blocks.append(f"# Finding: {fid} | Patch Status: {tag}\n{patch}")
    header = (
        "# ShadowLens Unified Fixes Patch\n"
        f"# Verified patches: {verified_count} | Unverified patches: {unverified_count}\n"
    )
    return header + "\n" + "\n\n".join(blocks) + "\n"


def _serialize_json_artifact(doc: str | bytes | Mapping[str, Any]) -> bytes:
    if isinstance(doc, bytes):
        return doc
    if isinstance(doc, str):
        return doc.encode("utf-8")
    return (json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _write_zip_entry(zf: zipfile.ZipFile, name: str, data: bytes) -> None:
    info = zipfile.ZipInfo(filename=name, date_time=_DETERMINISTIC_ZIP_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = 0o644 << 16
    zf.writestr(info, data)


def build_deliverable_zip(
    *,
    task: Mapping[str, Any],
    project_name: str,
    active_findings: Sequence[Mapping[str, Any]],
    suppressed_findings: Sequence[Mapping[str, Any]] | None = None,
    repo_stats: Mapping[str, Any] | None = None,
    audit_domain: str = "security",
    locale: str = "zh",
    html_doc: str | None = None,
    pdf_bytes: bytes | None = None,
    slides_html: str | None = None,
    markdown_doc: str | None = None,
    sarif_doc: str | bytes | Mapping[str, Any] | None = None,
    patch_text: str | None = None,
    sbom_doc: str | bytes | Mapping[str, Any] | None = None,
) -> bytes:
    """Build a deterministic in-memory ZIP deliverable bundle."""
    norm_domain = normalize_audit_domain(audit_domain, "security")
    suppressed_seq = list(suppressed_findings or ())
    task_with_project = {**dict(task), "project_name": project_name}

    html_content = (
        html_doc
        if html_doc is not None
        else generate_interactive_html_report(
            task_with_project,
            active_findings,
            repo_stats=repo_stats,
            locale=locale,
            audit_domain=norm_domain,
            suppressed_findings=suppressed_seq,
        )
    )
    slides_content = (
        slides_html
        if slides_html is not None
        else generate_executive_slides(
            task_with_project,
            active_findings,
            suppressed_findings=suppressed_seq,
            repo_stats=repo_stats,
            audit_domain=norm_domain,
            locale=locale,
        )
    )
    md_content = (
        safe_redact(markdown_doc)
        if markdown_doc is not None
        else _build_markdown_fallback(
            task_with_project, project_name, active_findings, suppressed_seq, norm_domain, locale
        )
    )
    sarif_payload = (
        sarif_doc
        if sarif_doc is not None
        else export_task_sarif(task_with_project, active_findings, kind="agent")
    )
    csv_bytes = build_findings_csv(
        active_findings,
        suppressed_findings=suppressed_seq,
        repo_stats=repo_stats,
        locale=locale,
    )
    resolved_patch = (
        safe_redact(patch_text)
        if patch_text is not None
        else _collect_patch_text(active_findings, repo_stats=repo_stats)
    )

    entries: list[tuple[str, bytes]] = [
        ("01_interactive_report.html", html_content.encode("utf-8")),
    ]
    if pdf_bytes:
        entries.append(("02_executive_report.pdf", bytes(pdf_bytes)))
    entries.extend(
        [
            ("03_executive_slides.html", slides_content.encode("utf-8")),
            ("04_audit_report.md", md_content.encode("utf-8")),
            ("05_findings.sarif.json", _serialize_json_artifact(sarif_payload)),
            ("06_remediation_tracker.csv", csv_bytes),
        ]
    )
    if resolved_patch.strip():
        entries.append(("07_fixes.patch", resolved_patch.encode("utf-8")))
    if sbom_doc is not None:
        sbom_bytes = _serialize_json_artifact(sbom_doc)
        if sbom_bytes.strip():
            entries.append(("08_sbom.cdx.json", sbom_bytes))

    readme_lines = [
        "ShadowLens Audit Deliverable Bundle",
        "===================================",
        f"Project: {safe_redact(project_name)}",
        f"Task ID: {safe_redact(task.get('id') or 'N/A')}",
        f"Audit Domain: {norm_domain}",
        f"Active Findings: {len(active_findings)}",
        f"Suppressed Findings: {len(suppressed_seq)}",
        f"Generated (UTC): {resolve_generated_timestamp(task_with_project)}",
        "",
        "Contents:",
    ]
    for name, payload in entries:
        digest = hashlib.sha256(payload).hexdigest()[:16]
        readme_lines.append(f"  - {name} ({len(payload)} bytes, sha256:{digest}...)")
    readme_lines.extend(
        [
            "",
            "Offline Viewing:",
            "  - Open 01_interactive_report.html or 03_executive_slides.html in any modern browser.",
            "  - Zero external CDN dependencies; strict offline CSP compliant.",
            "  - Use browser Print / Save as PDF on slides for 16:9 presentation PDF.",
            "  - Secrets and tokens are redacted across all exported artifacts.",
            "",
        ]
    )
    entries.append(("README.txt", "\n".join(readme_lines).encode("utf-8")))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, payload in entries:
            _write_zip_entry(zf, name, payload)
    return buf.getvalue()


__all__ = ["build_deliverable_zip", "build_findings_csv"]
