"""
审计报告生成服务（Markdown 和 PDF）
"""

import base64
import html
import io
import os
import sys
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from jinja2 import Template
from markupsafe import Markup

from app.services.audit_engine.audit_domain import normalize_audit_domain
from app.services.html_report_generator import (
    _build_patch_verification_index,
    build_compliance_matrix,
    build_domain_severity_matrix,
    build_remediation_roadmap,
    domain_display_title,
    domain_label,
    extract_domain_metrics,
    extract_hotspots_data,
    extract_issue_domain,
    extract_patch_status,
    extract_poc_commands,
    extract_reachable_sca_summary,
    extract_score_value,
    extract_suppression_info,
    highlight_diff_pygments,
    infer_cwe,
    norm_severity,
    render_horizontal_bars_svg,
    render_score_gauge_svg,
    render_severity_domain_svg,
    render_shadowlens_emblem_svg,
    resolve_finding_priority,
    resolve_generated_timestamp,
    safe_redact,
)
from app.services.report_locale import ReportLocale
from app.services.task_markdown_report import build_task_markdown_report
from app.utils.redaction import redact_secrets


class ReportGenerator:
    """
    基于 HTML/CSS 的专业 PDF 报告生成器
    风格：严谨、高密度、企业级审计报告风格
    """

    # --- HTML 模板 ---
    _TEMPLATE = """
    <!DOCTYPE html>
    <html lang="{{ t.lang }}">
    <head>
        <meta charset="UTF-8">
        <title>{{ title }}</title>
        <style>
            @page {
                size: A4;
                margin: 2.4cm 2cm 2.2cm 2cm;
                @top-left {
                    content: element(logoRunning);
                    vertical-align: middle;
                }
                @top-right {
                    content: "ShadowLens Audit Report";
                    font-size: 8pt;
                    font-weight: 600;
                    letter-spacing: 0.04em;
                    color: #596578;
                    font-family: "Inter", "WenQuanYi Micro Hei", "Noto Sans CJK SC", sans-serif;
                    vertical-align: middle;
                }
                @bottom-left {
                    content: "ShadowLens";
                    font-size: 8pt;
                    color: #7a869a;
                    font-family: "Inter", "WenQuanYi Micro Hei", "Noto Sans CJK SC", sans-serif;
                }
                @bottom-right {
                    content: counter(page) " / " counter(pages);
                    font-size: 8.5pt;
                    color: #596578;
                    font-family: "Inter", "WenQuanYi Micro Hei", sans-serif;
                }
            }

            body {
                font-family: "Inter", "WenQuanYi Micro Hei", "WenQuanYi Zen Hei", "Noto Sans CJK SC", "PingFang SC", "Helvetica Neue", Arial, sans-serif;
                color: #171e2b;
                background-color: #ffffff;
                line-height: 1.4;
                font-size: 9.5pt;
                margin: 0;
            }

            /* 页眉 Logo 定义 */
            .running-logo {
                position: running(logoRunning);
                height: 24px;
                width: auto;
                margin-bottom: 6px;
            }

            .running-wordmark {
                font-size: 9.5pt;
                font-weight: 700;
                letter-spacing: 0.03em;
                color: #4154c9;
                line-height: 24px;
            }

            /* 头部 */
            .header {
                padding-bottom: 10px;
                display: table;
                width: 100%;
            }

            .header-line {
                border-bottom: 2px solid #4154c9;
                margin-bottom: 18px;
                margin-top: 4px;
            }

            .header-left {
                display: table-cell;
                vertical-align: middle;
            }

            .brand-eyebrow {
                font-size: 7.5pt;
                font-weight: 700;
                letter-spacing: 0.14em;
                text-transform: uppercase;
                color: #4154c9;
                margin-bottom: 4px;
            }

            .title-group {
                display: block;
                vertical-align: middle;
            }

            .title {
                font-size: 18pt;
                font-weight: 700;
                margin: 0 0 5px 0;
                color: #171e2b;
                line-height: 1.15;
            }

            .subtitle {
                font-size: 9.5pt;
                color: #596578;
                margin: 0;
                line-height: 1.35;
            }

            .meta-info {
                display: table-cell;
                text-align: right;
                vertical-align: middle;
                font-size: 8.5pt;
                color: #596578;
                width: 240px;
            }

            .meta-item {
                margin-bottom: 3px;
            }

            /* 通用工具类 */
            .text-right { text-align: right; }
            .text-center { text-align: center; }
            .bold { font-weight: 700; }
            .mono { font-family: "JetBrains Mono", "Menlo", "Consolas", "Courier New", "WenQuanYi Micro Hei", monospace; }

            /* 章节标题 */
            .section-header {
                font-size: 10.5pt;
                font-weight: 700;
                color: #171e2b;
                border-left: 3.5px solid #4154c9;
                padding: 5px 10px;
                margin-top: 22px;
                margin-bottom: 10px;
                background-color: #f4f6fa;
                border-radius: 0 4px 4px 0;
            }

            /* 评分栏 */
            .score-box {
                background-color: #f6f8fb;
                border: 1px solid #dde3ec;
                border-left: 4px solid #4154c9;
                border-radius: 6px;
                padding: 14px 16px;
                margin-bottom: 18px;
                display: table;
                width: 100%;
                box-sizing: border-box;
            }

            .score-left {
                display: table-cell;
                vertical-align: middle;
                width: 42%;
            }

            .score-right {
                display: table-cell;
                vertical-align: middle;
                text-align: right;
                width: 58%;
            }

            .score-label {
                font-size: 9.5pt;
                font-weight: 600;
                color: #596578;
                margin-right: 10px;
                vertical-align: middle;
            }

            .score-val {
                font-size: 24pt;
                font-weight: 700;
                color: #171e2b;
                line-height: 1;
                vertical-align: middle;
            }

            .score-max {
                font-size: 9.5pt;
                color: #596578;
                margin-left: 4px;
                vertical-align: middle;
            }

            /* 统计数据表格 */
            .stats-table {
                width: 100%;
                border-collapse: collapse;
            }

            .stats-table td {
                text-align: center;
                padding: 0 10px;
                border-left: 1px solid #dde3ec;
            }

            .stats-table td:first-child {
                border-left: none;
            }

            .stat-label {
                font-size: 7.5pt;
                color: #596578;
                text-transform: uppercase;
                letter-spacing: 0.04em;
                margin-bottom: 3px;
                display: block;
            }

            .stat-value {
                font-size: 11pt;
                font-weight: 700;
                color: #171e2b;
                display: block;
            }

            /* 问题列表 - 高密度 Daylight Precision 排版 */
            .issue-item {
                border-bottom: 1px solid #dde3ec;
                padding: 11px 0;
            }

            .issue-item:last-child {
                border-bottom: none;
            }

            .issue-title-row {
                display: flex;
                justify-content: space-between;
                align-items: flex-start;
                margin-bottom: 6px;
                break-inside: avoid;
                break-after: avoid;
            }

            .issue-title {
                font-size: 10.5pt;
                font-weight: 700;
                color: #171e2b;
                flex: 1;
                margin-right: 14px;
            }

            .issue-severity {
                font-size: 7.5pt;
                font-weight: 700;
                letter-spacing: 0.04em;
                text-transform: uppercase;
                white-space: nowrap;
                padding: 2px 7px;
                border-radius: 3px;
                border: 1px solid #dde3ec;
                background-color: #f4f6fa;
                color: #536174;
            }

            .color-critical {
                color: #b32439;
                background-color: #fdf1f3;
                border-color: #f3c6cd;
            }

            .color-high {
                color: #a13a12;
                background-color: #fdf4ef;
                border-color: #f3d0be;
            }

            .color-medium {
                color: #805a00;
                background-color: #fcf8eb;
                border-color: #eadba6;
            }

            .color-low {
                color: #185ab0;
                background-color: #eff5fc;
                border-color: #c6dbf5;
            }

            .color-info {
                color: #536174;
                background-color: #f3f5f8;
                border-color: #d6dde8;
            }

            .issue-meta {
                font-size: 8pt;
                color: #08748b;
                margin-bottom: 6px;
                background: #f4f6fa;
                border: 1px solid #dde3ec;
                padding: 2px 7px;
                display: inline-block;
                border-radius: 3px;
                break-after: avoid;
            }

            .issue-desc {
                text-align: justify;
                margin-bottom: 8px;
                line-height: 1.45;
                font-size: 9.2pt;
                color: #253042;
            }

            /* 代码块 - Daylight 浅色高对比 */
            .code-snippet {
                background-color: #f6f8fb;
                border: 1px solid #dde3ec;
                border-left: 3px solid #4154c9;
                border-radius: 4px;
                color: #171e2b;
                padding: 8px 10px;
                font-size: 8.2pt;
                line-height: 1.35;
                white-space: pre-wrap;
                word-break: break-all;
                margin: 8px 0;
            }

            /* 建议 */
            .suggestion {
                margin-top: 6px;
                color: #2c384b;
                font-size: 9pt;
                line-height: 1.45;
                background-color: #f8fafc;
                border-left: 2.5px solid #08748b;
                padding: 5px 9px;
                border-radius: 0 3px 3px 0;
            }

            .empty-state {
                padding: 20px;
                text-align: center;
                border: 1px dashed #c6d0df;
                border-radius: 6px;
                background-color: #f8fafc;
                margin-top: 20px;
            }

            .report-footer {
                margin-top: 36px;
                font-size: 8pt;
                color: #7a869a;
                text-align: center;
                border-top: 1px solid #dde3ec;
                padding-top: 10px;
            }
        </style>
    </head>
    <body>
        <!-- 定义页眉 Logo (Running Element) -->
        {% if logo_b64 %}
        <img src="data:{{ logo_mime }};base64,{{ logo_b64 }}" class="running-logo" alt="ShadowLens"/>
        {% else %}
        <div class="running-logo running-wordmark">ShadowLens</div>
        {% endif %}

        <div class="header">
            <div class="header-left">
                <div class="title-group">
                    <div class="brand-eyebrow">ShadowLens</div>
                    <h1 class="title">{{ title }}</h1>
                    <div class="subtitle">{{ subtitle }}</div>
                </div>
            </div>
            <div class="meta-info">
                <div class="meta-item">{{ t('报告编号', 'Report ID') }}: <span class="mono">{{ report_id }}</span></div>
                <div class="meta-item">{{ t('生成时间', 'Generated') }}: {{ generated_at }}</div>
                {% for label, value in provenance_items or [] %}
                <div class="meta-item">{{ label }}: <span class="mono">{{ value }}</span></div>
                {% endfor %}
            </div>
        </div>
        <div class="header-line"></div>

        <!-- 概览区域 -->
        <div class="score-box">
            <div class="score-left">
                <span class="score-label">{{ t('代码质量评分', 'Code Quality Score') }}</span>
                <span class="score-val mono">{{ score|int }}</span>
                <span class="score-max">/ 100</span>
            </div>
            <div class="score-right">
                <table class="stats-table">
                    <tr>
                        {% for label, value in stats %}
                        <td>
                            <span class="stat-label">{{ label }}</span>
                            <span class="stat-value mono">{{ value }}</span>
                        </td>
                        {% endfor %}
                    </tr>
                </table>
            </div>
        </div>

        <!-- 问题详情 -->
        {% if issues %}
        <div class="section-header">{{ t('审计发现明细', 'Audit Findings') }} ({{ issues|length }})</div>

        <div class="issue-list">
            {% for issue in issues %}
            <div class="issue-item">
                <div class="issue-title-row">
                    <div class="issue-title">{{ loop.index }}. {{ issue.title }}</div>
                    <div class="issue-severity color-{{ issue.severity }}">[{{ issue.severity_label }}]</div>
                </div>

                {% if issue.file_path or issue.line_range or issue.status %}
                <div class="issue-meta mono">
                    {% if issue.file_path %}{{ issue.file_path }}{% if issue.line_range %}:{{ issue.line_range }}{% endif %}{% elif issue.line_range %}LINE: {{ issue.line_range }}{% endif %}
                    {% if issue.status %}{% if issue.file_path or issue.line_range %} | {% endif %}STATUS: {{ issue.status }}{% endif %}
                </div>
                {% endif %}

                {% if issue.description %}
                <div class="issue-desc">{{ issue.description }}</div>
                {% endif %}

                {% if issue.code_snippet %}
                <div class="code-snippet mono">{{ issue.code_snippet }}</div>
                {% endif %}

                {% if issue.critic_reasoning %}
                <div class="suggestion">
                    <strong>{{ t('Critic 审查', 'Critic Review') }}:</strong> [{{ issue.critic_verdict or 'reviewed' }}] {{ issue.critic_reasoning }}
                </div>
                {% endif %}

                {% if issue.evidence_chain %}
                <div style="margin: 6px 0; font-size: 8.5pt;">
                    <strong>{{ t('跨文件证据链', 'Cross-File Evidence Chain') }}:</strong>
                    {% for step in issue.evidence_chain %}
                    <div class="mono" style="margin: 3px 0 2px 8px;">
                        {{ step.step }}. [{{ step.role }}] {{ step.file_path }}:{{ step.line_start }}{% if step.symbol %} ({{ step.symbol }}){% endif %} — {{ step.explanation }}
                    </div>
                    {% if step.code_snippet %}
                    <div class="code-snippet mono" style="margin-left: 12px;">{{ step.code_snippet }}</div>
                    {% endif %}
                    {% endfor %}
                </div>
                {% endif %}

                {% if issue.counter_evidence_list %}
                <div class="suggestion">
                    <strong>{{ t('反证与复核依据', 'Counter-Evidence') }}:</strong>
                    {% for ce in issue.counter_evidence_list %}
                    <div class="mono" style="margin-top: 2px;">- {{ ce }}</div>
                    {% endfor %}
                </div>
                {% endif %}

                {% if issue.suggestion %}
                <div class="suggestion">
                    <strong>{{ t('建议', 'Recommendation') }}:</strong> {{ issue.suggestion }}
                </div>
                {% endif %}

                {% if issue.fix_code %}
                <div style="margin-top: 6px; font-size: 8.5pt;"><strong>{{ t('修复补丁', 'Suggested Patch') }}:</strong></div>
                <div class="code-snippet mono">{{ issue.fix_code }}</div>
                {% endif %}
            </div>
            {% endfor %}
        </div>
        {% else %}
        <div class="empty-state">
            <strong>{{ t('未发现代码问题', 'No Code Issues Found') }}</strong>
            <p style="font-size: 9pt; color: #596578; margin-top: 5px;">{{ t('本次扫描未发现任何违规或潜在风险，代码质量符合标准。', 'This scan found no violations or potential risks. The code meets the quality standards.') }}</p>
        </div>
        {% endif %}

        <!-- 页脚声明 -->
        <div class="report-footer">
            ShadowLens · {{ t('本报告由 AI 自动生成，注意核实鉴别。', 'This report was generated by AI. Verify the findings independently.') }}
        </div>
    </body>
    </html>
    """

    @classmethod
    def _logo_candidates(cls) -> list[str]:
        """返回按优先级排序的 ShadowLens 打印 Logo 路径列表"""
        current_dir = os.path.dirname(os.path.abspath(__file__))
        return [
            os.path.normpath(os.path.join(current_dir, "../../static/images/shadowlens-logo.png")),
            os.path.normpath(
                os.path.join(current_dir, "../../../frontend/public/images/logo-icon.png")
            ),
            os.path.normpath(os.path.join(current_dir, "../../../frontend/public/images/logo.png")),
        ]

    @classmethod
    def _get_logo_asset(cls) -> tuple[str, str]:
        """读取并编码 ShadowLens Logo 图片，返回 (base64_data, mime_type)"""
        try:
            for logo_path in cls._logo_candidates():
                if os.path.isfile(logo_path):
                    with open(logo_path, "rb") as image_file:
                        payload = image_file.read()
                    if not payload:
                        continue
                    mime_type = "image/jpeg" if payload.startswith(b"\xff\xd8\xff") else "image/png"
                    return base64.b64encode(payload).decode("utf-8"), mime_type
        except Exception as e:
            print(f"Error loading logo: {e}")
        return "", "image/png"

    @classmethod
    def _get_logo_base64(cls) -> str:
        """读取并编码 Logo 图片"""
        logo_b64, _ = cls._get_logo_asset()
        return logo_b64

    @classmethod
    def _escape_html(cls, text: Any) -> Markup | None:
        """安全转义 HTML 特殊字符"""
        if text is None:
            return None
        return Markup(html.escape(str(text)))

    @classmethod
    def _process_issues(cls, issues: list[dict]) -> list[dict]:
        processed = []
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        sorted_issues = sorted(issues, key=lambda x: order.get(x.get("severity", "low"), 4))

        sev_labels = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}

        for i in sorted_issues:
            item = i.copy()
            item["severity"] = item.get("severity", "low")
            item["severity_label"] = sev_labels.get(item["severity"], "UNKNOWN")
            item["line"] = (
                item.get("line_start")
                if item.get("line_start") is not None
                else (item.get("line_number") or item.get("line"))
            )
            line_end = item.get("line_end")
            if item["line"] is not None and line_end is not None and line_end != item["line"]:
                item["line_range"] = f"{item['line']}-{line_end}"
            elif item["line"] is not None:
                item["line_range"] = str(item["line"])
            else:
                item["line_range"] = None
            raw_status = item.get("status")
            item["status"] = (
                cls._escape_html(redact_secrets(str(raw_status))) if raw_status else None
            )

            # 确保代码片段存在 (处理可能的字段名差异)
            code = item.get("code_snippet") or item.get("code") or item.get("context")
            if isinstance(code, list):
                code = "\n".join(code)
            item["code_snippet"] = cls._escape_html(redact_secrets(str(code))) if code else None

            # 确保 description 不为 None
            desc = item.get("description")
            if not desc or desc == "None":
                desc = item.get("title", "")  # 如果没有描述，使用标题
            item["description"] = (
                cls._escape_html(redact_secrets(str(desc))) if desc is not None else None
            )

            # 确保 suggestion 不为 None
            suggestion = item.get("suggestion")
            if suggestion == "None" or suggestion is None:
                item["suggestion"] = None
            else:
                item["suggestion"] = cls._escape_html(redact_secrets(str(suggestion)))

            # 转义标题和文件路径
            title = item.get("title", "")
            item["title"] = (
                cls._escape_html(redact_secrets(str(title))) if title is not None else None
            )
            item["file_path"] = cls._escape_html(item.get("file_path"))

            # v2 扩展字段（可选，向后兼容）
            item["critic_verdict"] = cls._escape_html(item.get("critic_verdict"))
            critic_reasoning = item.get("critic_reasoning")
            item["critic_reasoning"] = (
                cls._escape_html(redact_secrets(str(critic_reasoning)))
                if critic_reasoning is not None
                else None
            )
            fix_code = item.get("fix_code")
            item["fix_code"] = cls._escape_html(redact_secrets(str(fix_code))) if fix_code else None
            raw_ce = item.get("counter_evidence") or []
            ce_list = []
            if isinstance(raw_ce, list):
                for entry in raw_ce:
                    if isinstance(entry, str) and entry.strip():
                        ce_list.append(cls._escape_html(redact_secrets(entry.strip())))
                    elif isinstance(entry, dict):
                        reason = entry.get("reason") or entry.get("evidence") or entry.get("detail") or ""
                        loc = entry.get("location") or entry.get("file_path") or ""
                        text = f"{loc}: {reason}" if loc and reason else (reason or str(entry))
                        ce_list.append(cls._escape_html(redact_secrets(text)))
            item["counter_evidence_list"] = ce_list
            raw_chain = item.get("evidence_chain") or []
            escaped_chain = []
            if isinstance(raw_chain, list):
                for step in raw_chain:
                    if isinstance(step, dict):
                        explanation = step.get("explanation", "")
                        step_code = step.get("code_snippet")
                        escaped_chain.append(
                            {
                                "step": cls._escape_html(step.get("step", "")),
                                "role": cls._escape_html(step.get("role", "propagator")),
                                "file_path": cls._escape_html(step.get("file_path", "")),
                                "line_start": cls._escape_html(step.get("line_start", "")),
                                "symbol": cls._escape_html(step.get("symbol")),
                                "explanation": (
                                    cls._escape_html(redact_secrets(str(explanation)))
                                    if explanation is not None
                                    else None
                                ),
                                "code_snippet": (
                                    cls._escape_html(redact_secrets(str(step_code)))
                                    if step_code is not None
                                    else None
                                ),
                            }
                        )
            item["evidence_chain"] = escaped_chain

            processed.append(item)
        return processed

    @classmethod
    def _render_pdf(
        cls,
        context: dict[str, Any],
        *,
        template_str: str | None = None,
    ) -> bytes:
        # Load the native renderer only for PDF downloads.
        if sys.platform == "darwin":
            fallback = os.environ.get("DYLD_FALLBACK_LIBRARY_PATH", "")
            if "/opt/homebrew/lib" not in fallback.split(os.pathsep):
                os.environ["DYLD_FALLBACK_LIBRARY_PATH"] = "/opt/homebrew/lib:" + fallback

        from weasyprint import HTML
        from weasyprint.text.fonts import FontConfiguration

        try:
            from weasyprint.urls import URLFetcherResponse
        except ImportError:
            URLFetcherResponse = None

        # 注入 Logo
        logo_b64, logo_mime = cls._get_logo_asset()
        context["logo_b64"] = logo_b64
        context["logo_mime"] = logo_mime

        def fetch_report_resource(url: str) -> Any:
            if logo_b64 and url == f"data:{logo_mime};base64,{logo_b64}":
                payload = base64.b64decode(logo_b64)
                if URLFetcherResponse is not None:
                    return URLFetcherResponse(url, payload, headers={"Content-Type": logo_mime})
                return {"string": payload, "mime_type": logo_mime}
            raise ValueError("报告仅支持内嵌的项目 Logo")

        template = Template(template_str or cls._TEMPLATE, autoescape=True)
        html_content = template.render(**context)
        font_config = FontConfiguration()
        pdf_file = io.BytesIO()
        HTML(string=html_content, url_fetcher=fetch_report_resource).write_pdf(
            pdf_file, font_config=font_config, presentational_hints=True
        )
        pdf_file.seek(0)
        return pdf_file.getvalue()

    _PUBLICATION_TEMPLATE = """<!DOCTYPE html>
<html lang="{{ t.lang }}">
<head>
<meta charset="UTF-8">
<title>{{ title }}</title>
<style>
@page {
    size: A4;
    margin: 2.2cm 1.9cm 2.1cm 1.9cm;
    @top-left {
        content: "SHADOWLENS";
        font-size: 7.5pt;
        font-weight: 700;
        letter-spacing: 0.14em;
        color: #c2410c;
        font-family: "Inter", "PingFang SC", "Noto Sans CJK SC", sans-serif;
    }
    @top-right {
        content: "{{ running_title }}";
        font-size: 7.5pt;
        color: #767067;
        font-family: "Inter", "PingFang SC", "Noto Sans CJK SC", sans-serif;
    }
    @bottom-left {
        content: "{{ running_project }} · {{ report_id }}";
        font-size: 7.5pt;
        color: #767067;
        font-family: "Inter", "PingFang SC", "Noto Sans CJK SC", sans-serif;
    }
    @bottom-right {
        content: counter(page) " / " counter(pages);
        font-size: 8pt;
        color: #4d4840;
        font-family: "Inter", ui-monospace, monospace;
    }
}
@page cover {
    size: A4;
    margin: 0;
    @top-left { content: none; }
    @top-right { content: none; }
    @bottom-left { content: none; }
    @bottom-right { content: none; }
}
* { box-sizing: border-box; }
body {
    margin: 0;
    color: #181715;
    background: #ffffff;
    font-family: "Inter", "PingFang SC", "WenQuanYi Micro Hei", "Noto Sans CJK SC", "Helvetica Neue", Arial, sans-serif;
    font-size: 9pt;
    line-height: 1.5;
}
.mono { font-family: "JetBrains Mono", "Menlo", "Consolas", ui-monospace, monospace; }
.cover-page {
    page: cover;
    break-after: page;
    page-break-after: always;
    padding: 3.2cm 2.4cm 2.4cm 2.4cm;
    background: #faf9f7;
    height: 297mm;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    border-top: 6px solid #c2410c;
}
.cover-brand { display: flex; align-items: center; gap: 10px; font-weight: 700; letter-spacing: 0.14em; font-size: 10pt; color: #181715; }
.cover-eyebrow { font-size: 8.5pt; font-weight: 700; letter-spacing: 0.16em; text-transform: uppercase; color: #c2410c; margin-bottom: 10px; }
.cover-page h1.title { font-size: 27pt; font-weight: 800; line-height: 1.12; letter-spacing: -0.02em; margin: 0 0 10px 0; color: #181715; }
.cover-sub { font-size: 12pt; color: #4d4840; margin: 0 0 28px 0; }
.cover-hero { display: table; width: 100%; border-top: 1px solid #d9d3c7; border-bottom: 1px solid #d9d3c7; padding: 20px 0; margin-bottom: 24px; }
.cover-hero-left { display: table-cell; vertical-align: middle; width: 65%; padding-right: 16px; }
.cover-hero-right { display: table-cell; vertical-align: middle; text-align: right; width: 35%; }
.cover-kpis { width: 100%; border-collapse: collapse; margin-top: 6px; }
.cover-kpis td { padding: 8px 10px 8px 0; vertical-align: top; }
.cover-kpi-lbl { display: block; font-size: 7pt; text-transform: uppercase; letter-spacing: 0.08em; color: #767067; }
.cover-kpi-val { display: block; font-size: 17pt; font-weight: 700; color: #181715; margin-top: 2px; }
.cover-meta { width: 100%; border-collapse: collapse; font-size: 8.5pt; color: #4d4840; }
.cover-meta td { padding: 5px 0; border-bottom: 1px solid #e4e0d8; }
.cover-meta td.k { width: 30%; color: #767067; text-transform: uppercase; font-size: 7.5pt; letter-spacing: 0.08em; }
.cover-foot { font-size: 7.5pt; color: #767067; border-top: 1px solid #d9d3c7; padding-top: 10px; }

.page-break { break-after: page; page-break-after: always; }
.section-h {
    font-size: 12pt;
    font-weight: 700;
    color: #181715;
    letter-spacing: -0.01em;
    border-bottom: 1.5px solid #181715;
    padding-bottom: 5px;
    margin: 22px 0 12px 0;
    break-after: avoid;
}
.sub-h {
    font-size: 8pt;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.09em;
    color: #767067;
    margin: 12px 0 6px 0;
    break-after: avoid;
}
.toc-list { list-style: none; padding: 0; margin: 12px 0 0 0; }
.toc-item { padding: 6px 0; border-bottom: 1px dotted #c7c0b3; font-size: 9.2pt; }
.toc-item.sub { padding-left: 16px; font-size: 8.4pt; color: #4d4840; border-bottom-color: #e4e0d8; }
.toc-item a { text-decoration: none; color: inherit; display: block; }
.toc-item a::after { content: target-counter(attr(href), page); float: right; font-family: ui-monospace, monospace; color: #4d4840; }

.charts-table { width: 100%; border-collapse: collapse; margin: 8px 0 14px 0; }
.charts-table td { vertical-align: top; width: 50%; padding-right: 12px; }
.charts-table td:last-child { padding-right: 0; padding-left: 12px; }
.chart-box svg { max-width: 100%; height: auto; }

.sca-bar { width: 100%; border-collapse: collapse; margin: 6px 0 12px 0; background: #faf9f7; border-top: 2px solid #c2410c; }
.sca-bar td { padding: 8px 10px; border-bottom: 1px solid #e4e0d8; font-size: 8.2pt; }
.clean-tbl { width: 100%; border-collapse: collapse; font-size: 8pt; margin: 8px 0 14px 0; }
.clean-tbl th { text-align: left; font-size: 7pt; text-transform: uppercase; letter-spacing: 0.06em; color: #767067; padding: 5px 6px 5px 0; border-bottom: 1px solid #c7c0b3; }
.clean-tbl td { padding: 5px 6px 5px 0; border-bottom: 1px solid #e4e0d8; color: #2d2924; vertical-align: top; }

.roadmap-tbl { width: 100%; border-collapse: collapse; margin: 8px 0 14px 0; }
.roadmap-tbl td { width: 33.3%; vertical-align: top; padding: 10px 10px 8px 0; border-top: 2.5px solid #c7c0b3; }
.roadmap-tbl td.p0 { border-top-color: #b42318; }
.roadmap-tbl td.p1 { border-top-color: #c2410c; }
.roadmap-tbl td.p2 { border-top-color: #1d4ed8; }
.rm-title { font-size: 8.5pt; font-weight: 700; color: #181715; margin-bottom: 4px; }
.rm-item { font-size: 7.8pt; color: #4d4840; padding: 3px 0; border-top: 1px solid #ece8e1; }

.finding-card {
    border-left: 3px solid #c7c0b3;
    border-bottom: 1px solid #e4e0d8;
    padding: 8px 0 12px 12px;
    margin: 12px 0;
    break-inside: avoid;
    page-break-inside: avoid;
}
.finding-card.sev-critical { border-left-color: #b42318; }
.finding-card.sev-high { border-left-color: #c2410c; }
.finding-card.sev-medium { border-left-color: #a16207; }
.finding-card.sev-low { border-left-color: #1d4ed8; }
.finding-head { display: table; width: 100%; margin-bottom: 3px; }
.finding-title { display: table-cell; font-size: 10pt; font-weight: 700; color: #181715; padding-right: 10px; }
.finding-sev { display: table-cell; text-align: right; white-space: nowrap; font-size: 7.5pt; font-weight: 700; letter-spacing: 0.06em; vertical-align: top; }
.sev-color-critical { color: #b42318; }
.patch-badge { display: inline-block; padding: 0 5px; border-radius: 3px; font-weight: 700; font-size: 7pt; border: 1px solid #767067; color: #4d4840; }
.patch-verified { color: #15803d; border-color: #15803d; }
.patch-failed { color: #b42318; border-color: #b42318; }
.patch-inconclusive { color: #4d4840; border-color: #767067; }
.sev-color-high { color: #c2410c; }
.sev-color-medium { color: #a16207; }
.sev-color-low { color: #1d4ed8; }
.sev-color-info { color: #57534e; }
.finding-meta { font-size: 7.6pt; color: #4d4840; margin-bottom: 6px; }
.metrics-line { font-size: 7.8pt; color: #181715; background: #f4f2ed; padding: 4px 8px; margin: 4px 0 6px 0; border-radius: 2px; }
.finding-desc { font-size: 8.6pt; color: #2d2924; margin: 0 0 6px 0; line-height: 1.48; }
.code-block, .pdf-diff-block {
    background: #f5f3ee;
    border: 1px solid #e4e0d8;
    border-radius: 2px;
    padding: 6px 8px;
    font-size: 7.4pt;
    line-height: 1.38;
    white-space: pre-wrap;
    word-break: break-word;
    font-family: "JetBrains Mono", "Menlo", "Consolas", ui-monospace, monospace;
    margin: 4px 0 6px 0;
}
.diff-line { display: block; padding: 0 3px; }
.diff-add { background: #ecfdf3; color: #14532d; }
.diff-del { background: #fef2f2; color: #7f1d1d; }
.diff-hunk { color: #1e40af; font-weight: 600; }
.diff-meta { color: #6b655c; font-weight: 600; }
.note-line { font-size: 8.2pt; color: #2d2924; border-left: 2px solid #767067; padding: 3px 8px; margin: 5px 0; background: #faf9f7; }
.ev-step { font-size: 7.8pt; color: #2d2924; margin: 3px 0 3px 6px; }
.empty-state { padding: 18px; text-align: center; border: 1px dashed #c7c0b3; color: #767067; margin: 12px 0; }
.report-footer { margin-top: 22px; padding-top: 8px; border-top: 1px solid #e4e0d8; font-size: 7.5pt; color: #767067; text-align: center; }
</style>
</head>
<body>
<!-- Executive Cover Page -->
<section class="cover-page">
    <div class="cover-brand">
        {{ emblem_svg }}
        <span>SHADOWLENS</span>
    </div>
    <div>
        <div class="cover-eyebrow">SHADOWLENS · {{ audit_domain|upper }}</div>
        <h1 class="title">{{ title }}</h1>
        <p class="cover-sub">{{ project_label }}</p>
        <div class="cover-hero">
            <div class="cover-hero-left">
                <table class="cover-kpis">
                    <tr>
                        {% for label, value in cover_kpis %}
                        <td>
                            <span class="cover-kpi-lbl">{{ label }}</span>
                            <span class="cover-kpi-val mono">{{ value }}</span>
                        </td>
                        {% endfor %}
                    </tr>
                </table>
            </div>
            <div class="cover-hero-right">{{ score_gauge_svg }}</div>
        </div>
        <table class="cover-meta">
            <tr><td class="k">{{ t('项目', 'Project') }}</td><td class="mono">{{ project_label }}</td></tr>
            <tr><td class="k">{{ t('报告编号', 'Report ID') }}</td><td class="mono">{{ report_id }}</td></tr>
            <tr><td class="k">{{ t('审计维度', 'Audit Domain') }}</td><td class="mono">{{ audit_domain }}</td></tr>
            <tr><td class="k">{{ t('分支 / 提交', 'Branch / Commit') }}</td><td class="mono">{{ branch_label }} / {{ commit_label }}</td></tr>
            <tr><td class="k">{{ t('引擎', 'Engine') }}</td><td class="mono">{{ engine_label }}</td></tr>
            <tr><td class="k">{{ t('生成时间', 'Generated') }}</td><td class="mono">{{ generated_at }}</td></tr>
            {% for label, value in provenance_items or [] %}
            <tr><td class="k">{{ label }}</td><td class="mono">{{ value }}</td></tr>
            {% endfor %}
        </table>
    </div>
    <div class="cover-foot">
        ShadowLens · {{ t('本报告由 AI 自动生成，注意核实鉴别。', 'This report was generated by AI. Verify the findings independently.') }}
    </div>
</section>

<!-- Table of Contents -->
<section class="page-break">
    <h2 class="section-h">{{ t('目录', 'Table of Contents') }}</h2>
    <ul class="toc-list">
        <li class="toc-item"><a href="#exec-summary">{{ t('执行摘要与分布图表', 'Executive Summary & Distribution Charts') }}</a></li>
        {% if sca_summary %}
        <li class="toc-item"><a href="#sca-section">{{ t('可达性 SCA 降噪分析', 'Reachable SCA Noise Reduction') }}</a></li>
        {% endif %}
        <li class="toc-item"><a href="#roadmap-section">{{ t('分阶段修复路线图 (P0 / P1 / P2)', 'Phased Remediation Roadmap (P0 / P1 / P2)') }}</a></li>
        <li class="toc-item"><a href="#findings-section">{{ t('审计发现明细', 'Audit Findings') }} ({{ issues|length }})</a></li>
        {% for issue in issues[:20] %}
        <li class="toc-item sub"><a href="#pdf-finding-{{ loop.index }}">{{ loop.index }}. [{{ issue.severity|upper }}] {{ issue.title }}</a></li>
        {% endfor %}
        {% if suppressed_items %}
        <li class="toc-item"><a href="#suppressed-section">{{ t('已忽略发现附录', 'Suppressed Findings Appendix') }} ({{ suppressed_items|length }})</a></li>
        {% endif %}
    </ul>
</section>

<!-- Executive Summary & Charts -->
<section id="exec-summary">
    <h2 class="section-h">{{ t('执行摘要与分布图表', 'Executive Summary & Distribution Charts') }}</h2>
    <table class="charts-table">
        <tr>
            <td>
                <div class="sub-h">{{ t('严重度 × 维度矩阵', 'Severity × Domain Matrix') }}</div>
                <div class="chart-box">{{ matrix_svg }}</div>
            </td>
            <td>
                <div class="sub-h">{{ dist_chart_title }}</div>
                <div class="chart-box">{{ dist_chart_svg }}</div>
            </td>
        </tr>
    </table>
    {% if cwe_top25_line %}
    <div class="note-line"><strong>{{ t('CWE Top 25 命中', 'CWE Top 25 Hits') }}:</strong> <span class="mono">{{ cwe_top25_line }}</span></div>
    {% endif %}
</section>

{% if sca_summary %}
<section id="sca-section">
    <h2 class="section-h">{{ t('可达性 SCA 降噪分析', 'Reachable SCA Noise Reduction') }}</h2>
    <table class="sca-bar">
        <tr>
            <td><strong>{{ t('噪音削减率', 'Noise Reduction') }}:</strong> <span class="mono">{{ sca_summary.noise_reduction_pct }}%</span></td>
            <td><strong>{{ t('确认可达', 'Reachable') }}:</strong> <span class="mono">{{ sca_summary.reachable_confirmed }}</span></td>
            <td><strong>{{ t('仅导入', 'Imported') }}:</strong> <span class="mono">{{ sca_summary.imported_only }}</span></td>
            <td><strong>{{ t('不可达', 'Unreachable') }}:</strong> <span class="mono">{{ sca_summary.unreachable_dependency }}</span></td>
            <td><strong>{{ t('CVE 总数', 'Total CVEs') }}:</strong> <span class="mono">{{ sca_summary.total_vulnerabilities }}</span></td>
        </tr>
    </table>
    {% if sca_summary.cves %}
    <table class="clean-tbl">
        <thead><tr><th>CVE</th><th>Package</th><th>Severity</th><th>Reachability</th><th>Fixed</th></tr></thead>
        <tbody>
            {% for c in sca_summary.cves[:8] %}
            <tr>
                <td class="mono">{{ c.cve_id }}</td>
                <td class="mono">{{ c.package }}@{{ c.installed_version }}</td>
                <td class="sev-color-{{ c.severity }}">{{ c.severity|upper }}</td>
                <td class="mono">{{ c.reachability }}</td>
                <td class="mono">{{ c.fixed_version or '—' }}</td>
            </tr>
            {% endfor %}
        </tbody>
    </table>
    {% endif %}
</section>
{% endif %}

<!-- Phased Remediation Roadmap -->
<section id="roadmap-section">
    <h2 class="section-h">{{ t('分阶段修复路线图', 'Phased Remediation Roadmap') }}</h2>
    <table class="roadmap-tbl">
        <tr>
            <td class="p0">
                <div class="rm-title">{{ t('P0 · 立即止血', 'P0 · Immediate Containment') }} ({{ roadmap.P0|length }})</div>
                {% for it in roadmap.P0[:8] %}<div class="rm-item">{{ it.title }} <span class="mono">({{ it.location }})</span></div>{% endfor %}
                {% if not roadmap.P0 %}<div class="rm-item">{{ t('无', 'None') }}</div>{% endif %}
            </td>
            <td class="p1">
                <div class="rm-title">{{ t('P1 · 核心加固', 'P1 · Core Hardening') }} ({{ roadmap.P1|length }})</div>
                {% for it in roadmap.P1[:8] %}<div class="rm-item">{{ it.title }} <span class="mono">({{ it.location }})</span></div>{% endfor %}
                {% if not roadmap.P1 %}<div class="rm-item">{{ t('无', 'None') }}</div>{% endif %}
            </td>
            <td class="p2">
                <div class="rm-title">{{ t('P2 · 技术债务', 'P2 · Technical Debt') }} ({{ roadmap.P2|length }})</div>
                {% for it in roadmap.P2[:8] %}<div class="rm-item">{{ it.title }} <span class="mono">({{ it.location }})</span></div>{% endfor %}
                {% if not roadmap.P2 %}<div class="rm-item">{{ t('无', 'None') }}</div>{% endif %}
            </td>
        </tr>
    </table>
</section>

<!-- Findings Detail -->
<section id="findings-section">
    <h2 class="section-h">{{ t('审计发现明细', 'Audit Findings') }} ({{ issues|length }})</h2>
    {% if issues %}
        {% for issue in issues %}
        <article class="finding-card sev-{{ issue.severity }}" id="pdf-finding-{{ loop.index }}">
            <div class="finding-head">
                <div class="finding-title">{{ loop.index }}. {{ issue.title }}</div>
                <div class="finding-sev sev-color-{{ issue.severity }}">[{{ issue.severity_label }}] · {{ issue.priority }}</div>
            </div>
            <div class="finding-meta mono">
                {{ issue.domain_label }}{% if issue.file_path or issue.line_range %} · {{ issue.file_path }}{% if issue.line_range %}:{{ issue.line_range }}{% endif %}{% endif %}{% if issue.cwe_id and issue.issue_domain == 'security' %} · {{ issue.cwe_id }}{% endif %}{% if issue.verification_tier %} · {{ issue.verification_tier }}{% endif %}{% if issue.patch_status %} · <span class="patch-badge patch-{% if issue.patch_status == 'patch_verified' %}verified{% elif issue.patch_status in ['patch_failed', 'patch_apply_error', 'tests_failed', 'patch_tests_failed', 'still_vulnerable'] %}failed{% else %}inconclusive{% endif %}">{{ issue.patch_status }}</span>{% endif %}{% if issue.status %} · {{ issue.status }}{% endif %}
            </div>
            {% if issue.domain_metrics_text %}
            <div class="metrics-line mono"><strong>{{ t('维度指标', 'Domain Metrics') }}:</strong> {{ issue.domain_metrics_text }}</div>
            {% endif %}
            {% if issue.description %}
            <p class="finding-desc">{{ issue.description }}</p>
            {% endif %}
            {% if issue.code_snippet %}
            <div class="code-block">{{ issue.code_snippet }}</div>
            {% endif %}
            {% if issue.critic_reasoning %}
            <div class="note-line"><strong>{{ t('Critic 审查', 'Critic Review') }}:</strong> [{{ issue.critic_verdict or 'reviewed' }}] {{ issue.critic_reasoning }}</div>
            {% endif %}
            {% if issue.evidence_chain %}
            <div class="sub-h">{{ t('跨文件证据链', 'Cross-File Evidence Chain') }}</div>
            {% for step in issue.evidence_chain %}
            <div class="ev-step mono">{{ step.step }}. [{{ step.role }}] {{ step.file_path }}:{{ step.line_start }}{% if step.symbol %} ({{ step.symbol }}){% endif %} — {{ step.explanation }}</div>
            {% if step.code_snippet %}<div class="code-block">{{ step.code_snippet }}</div>{% endif %}
            {% endfor %}
            {% endif %}
            {% if issue.counter_evidence_list %}
            <div class="note-line"><strong>{{ t('反证与复核依据', 'Counter-Evidence') }}:</strong> {% for ce in issue.counter_evidence_list %}<div class="mono">- {{ ce }}</div>{% endfor %}</div>
            {% endif %}
            {% if issue.issue_domain == 'security' and (issue.poc_curl or issue.poc_burp) %}
            <div class="sub-h">{{ t('验证摘要 / PoC', 'Verification Summary / PoC') }}</div>
            {% if issue.poc_curl %}<div class="code-block">{{ issue.poc_curl }}</div>{% endif %}
            {% if issue.poc_burp %}<div class="code-block">{{ issue.poc_burp }}</div>{% endif %}
            {% endif %}
            {% if issue.suggestion %}
            <div class="note-line"><strong>{{ t('建议', 'Recommendation') }}:</strong> {{ issue.suggestion }}</div>
            {% endif %}
            {% if issue.fix_diff_html %}
            <div class="sub-h">{{ t('修复补丁', 'Suggested Patch') }}</div>
            {{ issue.fix_diff_html }}
            {% endif %}
        </article>
        {% endfor %}
    {% else %}
        <div class="empty-state"><strong>{{ t('未发现代码问题', 'No Code Issues Found') }}</strong></div>
    {% endif %}
</section>

{% if suppressed_items %}
<section id="suppressed-section" style="break-before: page; page-break-before: always;">
    <h2 class="section-h">{{ t('已忽略发现附录', 'Suppressed Findings Appendix') }} ({{ suppressed_items|length }})</h2>
    <p style="font-size:8pt;color:#767067;margin:0 0 8px 0;">{{ t('以下项已排除出有效计数、路线图与分布图表。', 'Excluded from active counts, roadmap, and distribution charts.') }}</p>
    <table class="clean-tbl">
        <thead>
            <tr>
                <th>{{ t('发现项', 'Finding') }}</th>
                <th>{{ t('维度', 'Domain') }}</th>
                <th>{{ t('严重度', 'Severity') }}</th>
                <th>{{ t('位置', 'Location') }}</th>
                <th>{{ t('状态', 'Status') }}</th>
                <th>{{ t('原因', 'Reason') }}</th>
                <th>{{ t('到期时间', 'Expires') }}</th>
            </tr>
        </thead>
        <tbody>
            {% for s in suppressed_items %}
            <tr>
                <td>{{ s.title }}</td>
                <td>{{ s.domain_label }}</td>
                <td class="sev-color-{{ s.severity }}">{{ s.severity|upper }}</td>
                <td class="mono">{{ s.location or '—' }}</td>
                <td class="mono">{{ s.status }}</td>
                <td>{{ s.reason or '—' }}</td>
                <td class="mono">{{ s.expires_at or t('长期有效', 'No expiry') }}</td>
            </tr>
            {% endfor %}
        </tbody>
    </table>
</section>
{% endif %}

<div class="report-footer">
    ShadowLens · {{ t('本报告由 AI 自动生成，注意核实鉴别。', 'This report was generated by AI. Verify the findings independently.') }}
</div>
</body>
</html>"""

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
                "type": df.get("issue_domain") or df.get("category") or df.get("engine") or "deterministic",
                "suggestion": df.get("remediation") or df.get("suggestion") or "",
                "status": df.get("engine") or "deterministic",
            }
            for df in det_findings
            if isinstance(df, dict)
        ]

        t = ReportLocale(locale)
        audit_domain = result.get("audit_domain")
        subtitle_parts = [
            t("即时分析", "Instant Analysis"),
            f"{t('语言', 'Language')}: {language.capitalize()}",
        ]
        if audit_domain:
            subtitle_parts.append(f"{t('维度', 'Domain')}: {audit_domain}")
        context = {
            "t": t,
            "title": t("代码审计报告", "Code Audit Report"),
            "subtitle": " | ".join(subtitle_parts),
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "report_id": f"INST-{int(datetime.now().timestamp())}",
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
        items: list[tuple[str, str]] = []
        raw_provenance = task.get("provenance")
        provenance: dict[str, Any] = raw_provenance if isinstance(raw_provenance, dict) else {}
        commit_sha = task.get("commit_sha") or provenance.get("commit_sha")
        if commit_sha:
            items.append((t("Commit SHA", "Commit SHA"), redact_secrets(str(commit_sha))[:12]))
        diff_base = task.get("diff_base") or provenance.get("diff_base")
        if diff_base:
            items.append((t("Diff 基准", "Diff Base"), redact_secrets(str(diff_base))))
        policy_parts: list[str] = []
        if provenance.get("provider") or provenance.get("model"):
            provider = str(provenance.get("provider") or "").strip()
            model = str(provenance.get("model") or "").strip()
            policy_parts.append(f"{provider}/{model}" if provider and model else (provider or model))
        if provenance.get("policy_version"):
            policy_parts.append(f"policy={provenance['policy_version']}")
        if "masking_enabled" in provenance:
            policy_parts.append(f"masking={'on' if provenance.get('masking_enabled') else 'off'}")
        if policy_parts:
            items.append(
                (t("模型 / 策略", "Model / Policy"), redact_secrets(" · ".join(policy_parts)))
            )
        return items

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

        t = ReportLocale(locale)
        project = project or t("项目", "Project")
        context = {
            "t": t,
            "title": t("项目代码审计报告", "Project Code Audit Report"),
            "subtitle": f"{t('项目', 'Project')}: {project} | {t('分支', 'Branch')}: {task.get('branch_name', 'default')}",
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "report_id": f"TASK-{task.get('id', '')[:8]}",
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
        norm_domain = normalize_audit_domain(audit_domain, "security")
        t = ReportLocale(locale)
        project_name = safe_redact(project or task.get("project_name") or t("项目", "Project"))
        stats = repo_stats if isinstance(repo_stats, Mapping) else task.get("repo_stats")
        if not isinstance(stats, Mapping):
            stats = {}

        score = extract_score_value(task)
        engine_label = safe_redact(
            f"{task.get('engine_version', 'v2')} ({task.get('engine_mode', 'standard')})"
        )
        branch_label = safe_redact(task.get("branch_name") or "—")
        commit_label = safe_redact(str(task.get("commit_sha") or ""))[:12] or "—"
        generated_at = resolve_generated_timestamp(task)
        report_title = domain_display_title(norm_domain, locale, format_kind="pdf")

        pv_by_id = _build_patch_verification_index(stats)
        processed_issues = cls._process_issues(findings)
        for item in processed_issues:
            dom = extract_issue_domain(item)
            item["issue_domain"] = dom
            item["domain_label"] = domain_label(dom, locale)
            item["priority"] = resolve_finding_priority(item)
            item["verification_tier"] = safe_redact(item.get("verification_tier") or "")
            item["patch_status"] = extract_patch_status(item, pv_by_id=pv_by_id)
            raw_cwe = infer_cwe(item) if dom == "security" else None
            item["cwe_id"] = raw_cwe or ""
            metrics = extract_domain_metrics(item)
            item["domain_metrics_text"] = (
                " · ".join(f"{safe_redact(k)}={safe_redact(v)}" for k, v in metrics.items())
                if metrics
                else ""
            )
            diff_raw = item.get("fix_diff") or item.get("fix_code")
            if diff_raw:
                plain_diff = html.unescape(str(diff_raw)) if isinstance(diff_raw, Markup) else str(diff_raw)
                item["fix_diff_html"] = Markup(highlight_diff_pygments(plain_diff, for_pdf=True))
            else:
                item["fix_diff_html"] = None
            if dom == "security":
                poc_curl, poc_burp = extract_poc_commands(item)
                item["poc_curl"] = poc_curl
                item["poc_burp"] = poc_burp
            else:
                item["poc_curl"] = ""
                item["poc_burp"] = ""

        suppressed_items = [
            {
                "title": safe_redact(
                    s.get("title") or s.get("vulnerability_type") or f"Suppressed #{idx + 1}"
                ),
                "severity": norm_severity(s.get("severity")),
                "domain_label": domain_label(extract_issue_domain(s), locale),
                "location": safe_redact(
                    f"{s.get('file_path') or ''}:{s['line_start']}"
                    if s.get("line_start") is not None
                    else str(s.get("file_path") or "")
                ),
                **extract_suppression_info(s),
            }
            for idx, s in enumerate(suppressed_findings or ())
        ]

        domain_matrix = build_domain_severity_matrix(findings)
        compliance = build_compliance_matrix(findings, repo_stats=stats)
        roadmap_raw = build_remediation_roadmap(
            [
                {
                    "index": idx,
                    "title": it.get("title"),
                    "severity": it.get("severity"),
                    "priority": it.get("priority"),
                    "location": (
                        f"{html.unescape(str(it['file_path']))}:{it['line_range']}"
                        if it.get("file_path") and it.get("line_range")
                        else html.unescape(str(it.get("file_path") or "—"))
                    ),
                }
                for idx, it in enumerate(processed_issues)
            ]
        )
        sca_summary = extract_reachable_sca_summary(stats)
        if sca_summary is not None:
            sca_summary = {
                **sca_summary,
                "cves": [
                    {
                        "cve_id": safe_redact(c.get("cve_id") or ""),
                        "package": safe_redact(c.get("package") or ""),
                        "installed_version": safe_redact(c.get("installed_version") or ""),
                        "severity": norm_severity(c.get("severity")),
                        "reachability": safe_redact(c.get("reachability") or ""),
                        "fixed_version": safe_redact(c.get("fixed_version") or ""),
                    }
                    for c in sca_summary["cves"]
                ],
            }

        if norm_domain in {"security", "all"}:
            dist_chart_title = t("OWASP Top 10 (2021) 分布", "OWASP Top 10 (2021) Distribution")
            owasp_items = [
                (cat_id, float(count)) for cat_id, count in compliance["owasp_counts"].items()
            ]
            dist_chart_svg = Markup(
                render_horizontal_bars_svg(
                    owasp_items,
                    width=330,
                    bar_color="#c2410c",
                    theme_vars=False,
                    aria_label=dist_chart_title,
                )
            )
            cwe_top25_line = (
                ", ".join(
                    f"#{h['rank']} {h['cwe_id']} ({h['count']})"
                    for h in compliance["cwe_top25_hits"]
                )
                if compliance["cwe_top25_hits"]
                else ""
            )
        else:
            hs_kind, hs_bars, _ = extract_hotspots_data(stats, findings, norm_domain)
            dist_chart_title = (
                t("性能瓶颈热点", "Performance Hotspots")
                if hs_kind == "performance"
                else t("代码质量热点", "Quality Hotspots")
            )
            dist_chart_svg = Markup(
                render_horizontal_bars_svg(
                    hs_bars[:8],
                    max_value=100.0,
                    width=330,
                    bar_color="#c2410c" if hs_kind == "performance" else "#1d4ed8",
                    theme_vars=False,
                    aria_label=dist_chart_title,
                )
            )
            cwe_top25_line = ""

        crit_high = (
            compliance["severity_counts"]["critical"] + compliance["severity_counts"]["high"]
        )
        cover_kpis = [
            (t("有效发现", "Active Findings"), len(findings)),
            (t("严重 / 高危", "Critical / High"), crit_high),
            (t("已验证", "Verified"), sum(1 for f in findings if f.get("is_verified"))),
            (t("分析文件", "Files Analyzed"), task.get("analyzed_files", 0)),
        ]
        if suppressed_items:
            cover_kpis.append((t("已忽略", "Suppressed"), len(suppressed_items)))

        def _css_safe(val: str) -> str:
            return val.replace("\\", "\\\\").replace('"', '\\"').replace("\r", " ").replace("\n", " ")

        return {
            "t": t,
            "title": report_title,
            "running_title": _css_safe(report_title),
            "running_project": _css_safe(project_name),
            "project_label": project_name,
            "audit_domain": norm_domain,
            "branch_label": branch_label,
            "commit_label": commit_label,
            "engine_label": engine_label,
            "generated_at": generated_at,
            "report_id": f"AGENT-{safe_redact(str(task.get('id', ''))[:8])}",
            "provenance_items": cls._provenance_items(task, t),
            "cover_kpis": cover_kpis,
            "emblem_svg": Markup(render_shadowlens_emblem_svg(44)),
            "score_gauge_svg": Markup(
                render_score_gauge_svg(
                    score, size=116, label=t("评分", "SCORE"), theme_vars=False
                )
            ),
            "matrix_svg": Markup(
                render_severity_domain_svg(domain_matrix, locale=locale, theme_vars=False)
            ),
            "dist_chart_title": dist_chart_title,
            "dist_chart_svg": dist_chart_svg,
            "cwe_top25_line": cwe_top25_line,
            "sca_summary": sca_summary,
            "roadmap": roadmap_raw,
            "issues": processed_issues,
            "suppressed_items": suppressed_items,
        }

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
