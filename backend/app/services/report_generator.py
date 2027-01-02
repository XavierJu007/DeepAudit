"""审计报告生成服务（Markdown 和 PDF）

Implementation lives in ``report_generator_pkg/``; this module is a thin
backward-compatible facade re-exporting ``ReportGenerator``, original imports,
and monkeypatch forwarding via ``_rg_attr``.
"""

from __future__ import annotations

import base64 as base64
import html as html
import io as io
import os as os
import sys as sys
from collections.abc import Mapping as Mapping
from collections.abc import Sequence as Sequence
from datetime import datetime as datetime
from typing import Any as Any

from jinja2 import Template as Template
from markupsafe import Markup as Markup

from app.services.audit_engine.audit_domain import (
    normalize_audit_domain as normalize_audit_domain,
)
from app.services.html_report_generator import (
    _build_patch_verification_index as _build_patch_verification_index,
)
from app.services.html_report_generator import (
    build_compliance_matrix as build_compliance_matrix,
)
from app.services.html_report_generator import (
    build_domain_severity_matrix as build_domain_severity_matrix,
)
from app.services.html_report_generator import (
    build_remediation_roadmap as build_remediation_roadmap,
)
from app.services.html_report_generator import (
    domain_display_title as domain_display_title,
)
from app.services.html_report_generator import domain_label as domain_label
from app.services.html_report_generator import (
    extract_domain_metrics as extract_domain_metrics,
)
from app.services.html_report_generator import (
    extract_hotspots_data as extract_hotspots_data,
)
from app.services.html_report_generator import (
    extract_issue_domain as extract_issue_domain,
)
from app.services.html_report_generator import (
    extract_patch_status as extract_patch_status,
)
from app.services.html_report_generator import (
    extract_poc_commands as extract_poc_commands,
)
from app.services.html_report_generator import (
    extract_reachable_sca_summary as extract_reachable_sca_summary,
)
from app.services.html_report_generator import (
    extract_score_value as extract_score_value,
)
from app.services.html_report_generator import (
    extract_suppression_info as extract_suppression_info,
)
from app.services.html_report_generator import (
    highlight_diff_pygments as highlight_diff_pygments,
)
from app.services.html_report_generator import infer_cwe as infer_cwe
from app.services.html_report_generator import norm_severity as norm_severity
from app.services.html_report_generator import (
    render_horizontal_bars_svg as render_horizontal_bars_svg,
)
from app.services.html_report_generator import (
    render_score_gauge_svg as render_score_gauge_svg,
)
from app.services.html_report_generator import (
    render_severity_domain_svg as render_severity_domain_svg,
)
from app.services.html_report_generator import (
    render_shadowlens_emblem_svg as render_shadowlens_emblem_svg,
)
from app.services.html_report_generator import (
    resolve_finding_priority as resolve_finding_priority,
)
from app.services.html_report_generator import (
    resolve_generated_timestamp as resolve_generated_timestamp,
)
from app.services.html_report_generator import safe_redact as safe_redact
from app.services.report_locale import ReportLocale as ReportLocale
from app.services.task_markdown_report import (
    build_task_markdown_report as build_task_markdown_report,
)
from app.utils.redaction import redact_secrets as redact_secrets

from .report_generator_pkg import _rg_attr as _rg_attr
from .report_generator_pkg.issue_processing import escape_html as _escape_html_impl
from .report_generator_pkg.issue_processing import process_issues as _process_issues_impl
from .report_generator_pkg.pdf_renderer import get_logo_asset as _get_logo_asset_impl
from .report_generator_pkg.pdf_renderer import get_logo_base64 as _get_logo_base64_impl
from .report_generator_pkg.pdf_renderer import logo_candidates as _logo_candidates_impl
from .report_generator_pkg.pdf_renderer import provenance_items as _provenance_items_impl
from .report_generator_pkg.pdf_renderer import render_pdf as _render_pdf_impl
from .report_generator_pkg.publication_context import (
    build_agent_publication_context as _build_agent_publication_context_impl,
)
from .report_generator_pkg.templates_publication import PUBLICATION_REPORT_TEMPLATE
from .report_generator_pkg.templates_standard import STANDARD_REPORT_TEMPLATE


class ReportGenerator:
    """
    基于 HTML/CSS 的专业 PDF 报告生成器
    风格：严谨、高密度、企业级审计报告风格
    """

    _TEMPLATE = STANDARD_REPORT_TEMPLATE
    _PUBLICATION_TEMPLATE = PUBLICATION_REPORT_TEMPLATE

    @classmethod
    def _logo_candidates(cls) -> list[str]:
        """返回按优先级排序的 ShadowLens 打印 Logo 路径列表"""
        return _logo_candidates_impl()

    @classmethod
    def _get_logo_asset(cls) -> tuple[str, str]:
        """读取并编码 ShadowLens Logo 图片，返回 (base64_data, mime_type)"""
        return _get_logo_asset_impl(logo_candidates_fn=cls._logo_candidates)

    @classmethod
    def _get_logo_base64(cls) -> str:
        """读取并编码 Logo 图片"""
        return _get_logo_base64_impl(get_logo_asset_fn=cls._get_logo_asset)

    @classmethod
    def _escape_html(cls, text: Any) -> Markup | None:
        """安全转义 HTML 特殊字符"""
        return _escape_html_impl(text)

    @classmethod
    def _process_issues(cls, issues: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return _process_issues_impl(issues, escape_fn=cls._escape_html)

    @classmethod
    def _render_pdf(
        cls,
        context: dict[str, Any],
        *,
        template_str: str | None = None,
    ) -> bytes:
        return _render_pdf_impl(
            context,
            template_str=template_str,
            get_logo_asset_fn=cls._get_logo_asset,
            default_template=cls._TEMPLATE,
        )

    @classmethod
    def generate_instant_report(
        cls, result: dict[str, Any], language: str, time: float, *, locale: str = "zh"
    ) -> bytes:
        score = result.get("quality_score", 0)
        issues = list(result.get("issues") or [])
        det_findings = list(result.get("deterministic_findings") or [])
        combined_issues = issues + [
            {
                **df,
                "title": (df.get("title_zh") if locale.startswith("zh") else df.get("title"))
                or df.get("title")
                or df.get("rule_id")
                or "Deterministic finding",
                "type": df.get("issue_domain")
                or df.get("category")
                or df.get("engine")
                or "deterministic",
                "suggestion": df.get("remediation") or df.get("suggestion") or "",
                "status": df.get("engine") or "deterministic",
            }
            for df in det_findings
            if isinstance(df, dict)
        ]

        locale_cls = _rg_attr("ReportLocale", ReportLocale)
        dt_cls = _rg_attr("datetime", datetime)
        redact = _rg_attr("redact_secrets", redact_secrets)
        t = locale_cls(locale)
        audit_domain = result.get("audit_domain")
        subtitle_parts = [
            t("即时分析", "Instant Analysis"),
            f"{t('语言', 'Language')}: {redact(str(language)).capitalize()}",
        ]
        if audit_domain:
            subtitle_parts.append(f"{t('维度', 'Domain')}: {redact(str(audit_domain))}")
        context = {
            "t": t,
            "title": t("代码审计报告", "Code Audit Report"),
            "subtitle": " | ".join(subtitle_parts),
            "generated_at": dt_cls.now().strftime("%Y-%m-%d %H:%M:%S"),
            "report_id": f"INST-{int(dt_cls.now().timestamp())}",
            "score": score,
            "stats": [
                (t("问题总数", "Total Issues"), len(combined_issues)),
                (t("确定性发现", "Deterministic Hits"), len(det_findings)),
                (t("耗时", "Duration"), f"{time:.2f}s"),
            ],
            "issues": cls._process_issues(combined_issues),
        }
        return cls._render_pdf(context)

    generate_task_markdown_report = staticmethod(build_task_markdown_report)

    @classmethod
    def _provenance_items(cls, task: dict[str, Any], t: ReportLocale) -> list[tuple[str, str]]:
        return _provenance_items_impl(task, t)

    @classmethod
    def generate_task_report(
        cls,
        task: dict[str, Any],
        issues: list[dict[str, Any]],
        project: str | None = None,
        *,
        locale: str = "zh",
    ) -> bytes:
        score = task.get("quality_score", 0)
        locale_cls = _rg_attr("ReportLocale", ReportLocale)
        dt_cls = _rg_attr("datetime", datetime)
        redact = _rg_attr("redact_secrets", redact_secrets)
        t = locale_cls(locale)
        project = redact(str(project)) if project else t("项目", "Project")
        branch = redact(str(task.get("branch_name", "default")))
        task_id_short = redact(str(task.get("id") or ""))[:8]
        context = {
            "t": t,
            "title": t("项目代码审计报告", "Project Code Audit Report"),
            "subtitle": f"{t('项目', 'Project')}: {project} | {t('分支', 'Branch')}: {branch}",
            "generated_at": dt_cls.now().strftime("%Y-%m-%d %H:%M:%S"),
            "report_id": f"TASK-{task_id_short}",
            "provenance_items": cls._provenance_items(task, t),
            "score": score,
            "stats": [
                (t("扫描文件", "Files Scanned"), task.get("scanned_files", 0)),
                (t("代码行数", "Lines of Code"), f"{task.get('total_lines', 0):,}"),
                (t("问题总数", "Total Issues"), len(issues)),
            ],
            "issues": cls._process_issues(issues),
        }
        return cls._render_pdf(context)

    @classmethod
    def _build_agent_publication_context(
        cls,
        task: dict[str, Any],
        findings: list[dict[str, Any]],
        project: str | None = None,
        *,
        locale: str = "zh",
        audit_domain: str = "security",
        suppressed_findings: Sequence[Mapping[str, Any]] | None = None,
        repo_stats: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        return _build_agent_publication_context_impl(
            task,
            findings,
            project,
            locale=locale,
            audit_domain=audit_domain,
            suppressed_findings=suppressed_findings,
            repo_stats=repo_stats,
            process_issues_fn=cls._process_issues,
            provenance_items_fn=cls._provenance_items,
        )

    @classmethod
    def generate_agent_report(
        cls,
        task: dict[str, Any],
        findings: list[dict[str, Any]],
        project: str | None = None,
        *,
        locale: str = "zh",
        audit_domain: str = "security",
        suppressed_findings: Sequence[Mapping[str, Any]] | None = None,
        repo_stats: Mapping[str, Any] | None = None,
    ) -> bytes:
        context = cls._build_agent_publication_context(
            task,
            findings,
            project,
            locale=locale,
            audit_domain=audit_domain,
            suppressed_findings=suppressed_findings,
            repo_stats=repo_stats,
        )
        return cls._render_pdf(context, template_str=cls._PUBLICATION_TEMPLATE)


__all__ = [
    "Any",
    "Mapping",
    "Markup",
    "ReportGenerator",
    "ReportLocale",
    "Sequence",
    "Template",
    "_build_patch_verification_index",
    "_rg_attr",
    "base64",
    "build_compliance_matrix",
    "build_domain_severity_matrix",
    "build_remediation_roadmap",
    "build_task_markdown_report",
    "datetime",
    "domain_display_title",
    "domain_label",
    "extract_domain_metrics",
    "extract_hotspots_data",
    "extract_issue_domain",
    "extract_patch_status",
    "extract_poc_commands",
    "extract_reachable_sca_summary",
    "extract_score_value",
    "extract_suppression_info",
    "highlight_diff_pygments",
    "html",
    "infer_cwe",
    "io",
    "norm_severity",
    "normalize_audit_domain",
    "os",
    "redact_secrets",
    "render_horizontal_bars_svg",
    "render_score_gauge_svg",
    "render_severity_domain_svg",
    "render_shadowlens_emblem_svg",
    "resolve_finding_priority",
    "resolve_generated_timestamp",
    "safe_redact",
    "sys",
]
