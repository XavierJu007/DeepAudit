"""HTML/JSON escaping, secret redaction, text truncation, and locale/i18n helpers."""

from __future__ import annotations

import html
import json
import math
from collections.abc import Mapping
from typing import Any

from app.services.audit_engine.audit_domain import (
    normalize_audit_domain,
    normalize_issue_domain,
)
from app.utils.redaction import redact_secrets

from . import _resolve_asset_attr
from .constants import (
    _DOMAIN_LABELS_EN,
    _DOMAIN_LABELS_ZH,
    _DOMAIN_TITLES,
)


def is_english_locale(locale: str) -> bool:
    return (locale or "").strip().lower().startswith("en")


def domain_display_title(audit_domain: str, locale: str, *, format_kind: str = "html") -> str:
    norm = _resolve_asset_attr("normalize_audit_domain", normalize_audit_domain)(
        audit_domain, "security"
    )
    titles = _resolve_asset_attr("_DOMAIN_TITLES", _DOMAIN_TITLES)
    bucket = titles.get(format_kind, titles["html"])
    zh, en = bucket.get(norm, bucket["security"])
    return en if _resolve_asset_attr("is_english_locale", is_english_locale)(locale) else zh


def domain_label(domain: str, locale: str) -> str:
    norm = _resolve_asset_attr("normalize_issue_domain", normalize_issue_domain)(domain, "security")
    labels_en = _resolve_asset_attr("_DOMAIN_LABELS_EN", _DOMAIN_LABELS_EN)
    labels_zh = _resolve_asset_attr("_DOMAIN_LABELS_ZH", _DOMAIN_LABELS_ZH)
    return (
        labels_en
        if _resolve_asset_attr("is_english_locale", is_english_locale)(locale)
        else labels_zh
    )[norm]


def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def safe_redact(value: Any) -> str:
    if value is None:
        return ""
    text = str(value)
    if not text:
        return ""
    return _resolve_asset_attr("redact_secrets", redact_secrets)(text)


def _sanitize_json_value(value: Any) -> Any:
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, Mapping):
        return {k: _sanitize_json_value(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_sanitize_json_value(item) for item in value]
    return value


def safe_json_for_script(data: Any) -> str:
    """Serialize JSON safely for inline <script type='application/json'> embedding."""
    raw = json.dumps(
        _sanitize_json_value(data),
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )
    return (
        raw.replace("</", "<\\/")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _truncate(text: str, limit: int) -> str:
    clean = " ".join(text.split())
    if len(clean) <= limit:
        return clean
    return clean[: max(1, limit - 1)] + "…"


def _parse_json_list(raw: Any) -> list[Any]:
    if isinstance(raw, list):
        return raw
    if isinstance(raw, str) and raw.strip().startswith("["):
        try:
            parsed = json.loads(raw)
        except ValueError:
            return []
        return parsed if isinstance(parsed, list) else []
    return []


def _i18n(locale: str, audit_domain: str) -> dict[str, str]:
    title = _resolve_asset_attr("domain_display_title", domain_display_title)(
        audit_domain, locale, format_kind="html"
    )
    if _resolve_asset_attr("is_english_locale", is_english_locale)(locale):
        return {
            "lang": "en",
            "title": title,
            "subtitle": "Offline Publication-Grade Interactive Audit Report",
            "theme_dark": "Obsidian Dark",
            "theme_light": "Light Paper",
            "btn_print": "Print / PDF",
            "nav_overview": "Overview",
            "nav_roadmap": "Roadmap",
            "nav_analysis": "Analysis",
            "nav_findings": "Findings",
            "nav_suppressed": "Suppressed",
            "meta_task": "Task ID",
            "meta_project": "Project",
            "meta_engine": "Engine",
            "meta_domain": "Domain",
            "meta_status": "Status",
            "meta_branch": "Branch / Ref",
            "meta_score": "Score",
            "meta_files": "Files Analyzed",
            "meta_generated": "Generated (UTC)",
            "kpi_total": "Active Findings",
            "kpi_dual_proof": "Dual-Proof Verified",
            "kpi_top25": "CWE Top 25 Hits",
            "kpi_iac": "IaC Findings",
            "kpi_secrets": "Secret Findings",
            "kpi_suppressed": "Suppressed",
            "sec_posture": "Risk Posture & Distribution",
            "matrix_heading": "Severity × Domain Matrix",
            "owasp_heading": "OWASP Top 10 (2021) Distribution",
            "cwe_top25_heading": "CWE Top 25 (2024) Hits",
            "hotspot_quality_heading": "Quality Hotspots",
            "hotspot_perf_heading": "Performance Hotspots",
            "no_top25": "No CWE Top 25 (2024) weaknesses matched.",
            "no_hotspots": "No hotspot scores recorded for this run.",
            "sec_sca": "Reachable SCA Noise Reduction",
            "sca_deps": "Dependencies",
            "sca_total": "Total CVEs",
            "sca_reachable": "Reachable Confirmed",
            "sca_imported": "Imported Only",
            "sca_unreachable": "Unreachable",
            "sca_reduction": "Noise Reduction",
            "sec_roadmap": "Phased Remediation Roadmap",
            "p0_title": "P0 · Immediate Containment",
            "p0_sub": "Critical, live_confirmed, or reachable_confirmed CVEs",
            "p1_title": "P1 · Core Hardening",
            "p1_sub": "High-severity items requiring scheduled remediation",
            "p2_title": "P2 · Technical Debt",
            "p2_sub": "Medium, low, and informational improvements",
            "roadmap_empty": "None in this phase.",
            "sec_coverage": "Coverage Ledger",
            "cov_registered": "Registered",
            "cov_analyzed": "First-Party Analyzed",
            "cov_pending": "Pending",
            "cov_deferred": "Deferred (Budget)",
            "cov_skipped": "Skipped (gen/vendor/test/asset)",
            "sec_attack_paths": "Multi-Hop Attack Paths (Call Chains)",
            "sec_findings": "Findings",
            "filter_search": "Search title, file, CWE, code...",
            "filter_domain": "All Domains",
            "filter_severity": "All Severities",
            "filter_tier": "All Verification Tiers",
            "filter_owasp": "All OWASP Categories",
            "filter_cwe": "All CWEs",
            "filter_reset": "Clear Filters",
            "expand_all": "Expand All",
            "collapse_all": "Collapse All",
            "lbl_showing": "Showing",
            "lbl_of": "/",
            "lbl_findings_unit": "findings",
            "rm_col_p0": "P0",
            "rm_col_p1": "P1",
            "rm_col_p2": "P2",
            "rm_col_live_rate": "Live-Verified Rate",
            "rm_col_patch_rate": "Patch-Verified Rate",
            "rm_col_browser": "Browser Live Proof",
            "rm_col_nornelle": "Nornelle Verified",
            "lbl_nornelle_verifypack": "Nornelle VerifyPack",
            "lbl_browser_live_proof": "Browser Live Proof",
            "lbl_sanitizer_bypass": "Sanitizer Bypass Proven",
            "lbl_sanitizer_sound": "Sanitizer Sound",
            "lbl_sanitizer_inconclusive": "Sanitizer Inconclusive",
            "lbl_sanitizer_evidence": "Sanitizer Bypass Evidence",
            "lbl_surviving_payloads": "Surviving Payloads",
            "lbl_external_verify": "External Verification",
            "lbl_browser_evidence": "Browser Live Proof Evidence",
            "copy_poc": "Copy PoC",
            "no_findings": "No active findings recorded for this task.",
            "no_match": "No findings match the active filters.",
            "lbl_description": "Description & Analysis",
            "lbl_preconditions": "Attack Preconditions",
            "lbl_critic": "Critic Review",
            "lbl_evidence": "Attack-Path Evidence Chain",
            "lbl_snippet": "Code Snippet",
            "lbl_diff": "Suggested Patch / Diff",
            "lbl_remediation": "Remediation",
            "lbl_ai_explain": "AI Explanation",
            "lbl_metrics": "Domain Metrics",
            "lbl_poc": "Verification Request / PoC",
            "lbl_verified_fix": "VERIFIED_FIX",
            "copy_loc": "Copy Location",
            "copy_patch": "Copy Patch",
            "copy_curl": "Copy cURL",
            "copy_burp": "Copy Burp HTTP",
            "copied": "Copied",
            "sec_suppressed": "Suppressed Findings Appendix",
            "suppressed_note": "Excluded from active counts, roadmap, and compliance distributions.",
            "col_title": "Finding",
            "col_domain": "Domain",
            "col_severity": "Severity",
            "col_location": "Location",
            "col_status": "Status",
            "col_reason": "Reason",
            "col_expires": "Expires",
            "no_expiry": "No expiry",
        }
    return {
        "lang": "zh-CN",
        "title": title,
        "subtitle": "离线出版级交互式审计报告",
        "theme_dark": "曜石暗色",
        "theme_light": "纸感浅色",
        "btn_print": "打印 / PDF",
        "nav_overview": "总览",
        "nav_roadmap": "路线图",
        "nav_analysis": "分布分析",
        "nav_findings": "发现明细",
        "nav_suppressed": "已忽略附录",
        "meta_task": "任务 ID",
        "meta_project": "项目",
        "meta_engine": "引擎",
        "meta_domain": "审计维度",
        "meta_status": "状态",
        "meta_branch": "分支 / 提交",
        "meta_score": "评分",
        "meta_files": "已分析文件",
        "meta_generated": "导出时间 (UTC)",
        "kpi_total": "有效发现",
        "kpi_dual_proof": "Dual-Proof 已验证",
        "kpi_top25": "CWE Top 25 命中",
        "kpi_iac": "IaC 配置发现",
        "kpi_secrets": "密钥泄露发现",
        "kpi_suppressed": "已忽略项",
        "sec_posture": "风险态势与维度分布",
        "matrix_heading": "严重度 × 维度矩阵",
        "owasp_heading": "OWASP Top 10 (2021) 分布",
        "cwe_top25_heading": "CWE Top 25 (2024) 命中清单",
        "hotspot_quality_heading": "代码质量热点",
        "hotspot_perf_heading": "性能瓶颈热点",
        "no_top25": "未命中 CWE Top 25 (2024) 弱点。",
        "no_hotspots": "本次运行暂无热点评分记录。",
        "sec_sca": "可达性 SCA 降噪分析",
        "sca_deps": "依赖总数",
        "sca_total": "CVE 总数",
        "sca_reachable": "确认可达",
        "sca_imported": "仅导入",
        "sca_unreachable": "不可达",
        "sca_reduction": "噪音削减率",
        "sec_roadmap": "分阶段修复路线图",
        "p0_title": "P0 · 立即止血",
        "p0_sub": "Critical、实境确认或可达 CVE",
        "p1_title": "P1 · 核心加固",
        "p1_sub": "High 高危项，纳入近期排期",
        "p2_title": "P2 · 技术债务",
        "p2_sub": "Medium / Low / Info 持续改进",
        "roadmap_empty": "该阶段暂无发现。",
        "sec_coverage": "覆盖账本 (Coverage Ledger)",
        "cov_registered": "登记文件",
        "cov_analyzed": "一方代码已分析",
        "cov_pending": "待分析",
        "cov_deferred": "预算延后",
        "cov_skipped": "跳过 (生成/依赖/测试/资源)",
        "sec_attack_paths": "多跳攻击路径 (Call Chains)",
        "sec_findings": "发现与问题清单",
        "filter_search": "搜索标题、文件、CWE、代码...",
        "filter_domain": "全部维度",
        "filter_severity": "全部严重度",
        "filter_tier": "全部验证层级",
        "filter_owasp": "全部 OWASP 分类",
        "filter_cwe": "全部 CWE",
        "filter_reset": "清除筛选",
        "expand_all": "全部展开",
        "collapse_all": "全部折叠",
        "lbl_showing": "显示",
        "lbl_of": "/",
        "lbl_findings_unit": "项",
        "rm_col_p0": "P0",
        "rm_col_p1": "P1",
        "rm_col_p2": "P2",
        "rm_col_live_rate": "实境验证率",
        "rm_col_patch_rate": "补丁验证率",
        "rm_col_browser": "浏览器实证数",
        "rm_col_nornelle": "Nornelle 验证数",
        "lbl_nornelle_verifypack": "Nornelle VerifyPack",
        "lbl_browser_live_proof": "Browser Live Proof",
        "lbl_sanitizer_bypass": "Sanitizer Bypass Proven",
        "lbl_sanitizer_sound": "Sanitizer Sound",
        "lbl_sanitizer_inconclusive": "Sanitizer Inconclusive",
        "lbl_sanitizer_evidence": "消毒器绕过证据",
        "lbl_surviving_payloads": "存活 Payload",
        "lbl_external_verify": "外部验证证据",
        "lbl_browser_evidence": "浏览器实境证明",
        "copy_poc": "复制 PoC",
        "no_findings": "此任务暂无有效发现记录。",
        "no_match": "当前筛选条件下没有匹配项。",
        "lbl_description": "描述与分析",
        "lbl_preconditions": "利用前提",
        "lbl_critic": "Critic 复核",
        "lbl_evidence": "攻击路径证据链",
        "lbl_snippet": "代码片段",
        "lbl_diff": "修复补丁 / Diff",
        "lbl_remediation": "修复建议",
        "lbl_ai_explain": "AI 解释",
        "lbl_metrics": "维度量化指标",
        "lbl_poc": "验证请求 / PoC",
        "lbl_verified_fix": "VERIFIED_FIX",
        "copy_loc": "复制位置",
        "copy_patch": "复制补丁",
        "copy_curl": "复制 cURL",
        "copy_burp": "复制 Burp HTTP",
        "copied": "已复制",
        "sec_suppressed": "已忽略发现附录",
        "suppressed_note": "以下项已排除出有效计数、路线图与合规统计。",
        "col_title": "发现项",
        "col_domain": "维度",
        "col_severity": "严重度",
        "col_location": "位置",
        "col_status": "状态",
        "col_reason": "原因",
        "col_expires": "到期时间",
        "no_expiry": "长期有效",
    }
