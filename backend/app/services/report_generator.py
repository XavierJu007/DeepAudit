"""
审计报告生成服务（Markdown 和 PDF）
"""

import base64
import html
import io
import os
import sys
from datetime import datetime
from typing import Any

from app.services.report_locale import ReportLocale
from app.services.task_markdown_report import build_task_markdown_report
from app.utils.redaction import redact_secrets
from jinja2 import Template
from markupsafe import Markup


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
    def _escape_html(cls, text: str) -> str:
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
    def _render_pdf(cls, context: dict[str, Any]) -> bytes:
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

        def fetch_report_resource(url):
            if logo_b64 and url == f"data:{logo_mime};base64,{logo_b64}":
                payload = base64.b64decode(logo_b64)
                if URLFetcherResponse is not None:
                    return URLFetcherResponse(url, payload, headers={"Content-Type": logo_mime})
                return {"string": payload, "mime_type": logo_mime}
            raise ValueError("报告仅支持内嵌的项目 Logo")

        template = Template(cls._TEMPLATE, autoescape=True)
        html_content = template.render(**context)
        font_config = FontConfiguration()
        pdf_file = io.BytesIO()
        HTML(string=html_content, url_fetcher=fetch_report_resource).write_pdf(
            pdf_file, font_config=font_config, presentational_hints=True
        )
        pdf_file.seek(0)
        return pdf_file.getvalue()

    @classmethod
    def generate_instant_report(
        cls, result: dict[str, Any], language: str, time: float, *, locale: str = "zh"
    ) -> bytes:
        score = result.get("quality_score", 0)
        issues = result.get("issues", [])

        t = ReportLocale(locale)
        context = {
            "t": t,
            "title": t("代码审计报告", "Code Audit Report"),
            "subtitle": f"{t('即时分析', 'Instant Analysis')} | {t('语言', 'Language')}: {language.capitalize()}",
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "report_id": f"INST-{int(datetime.now().timestamp())}",
            "score": score,
            "stats": [
                (t("问题总数", "Total Issues"), len(issues)),
                (t("耗时", "Duration"), f"{time:.2f}s"),
            ],
            "issues": cls._process_issues(issues),
        }
        return cls._render_pdf(context)

    generate_task_markdown_report = staticmethod(build_task_markdown_report)

    @classmethod
    def _provenance_items(cls, task: dict[str, Any], t: ReportLocale) -> list[tuple[str, str]]:
        items: list[tuple[str, str]] = []
        provenance = task.get("provenance") if isinstance(task.get("provenance"), dict) else {}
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
    def generate_agent_report(
        cls,
        task: dict[str, Any],
        findings: list[dict[str, Any]],
        project: str | None = None,
        *,
        locale: str = "zh",
    ) -> bytes:
        score = task.get("security_score")
        if score is None:
            score = task.get("quality_score", 0)
        engine_label = task.get("engine_version", "v2")
        mode_label = task.get("engine_mode", "standard")
        t = ReportLocale(locale)
        project = project or t("项目", "Project")
        context = {
            "t": t,
            "title": t("Agent 白盒安全审计报告", "Agent White-Box Security Audit Report"),
            "subtitle": f"{t('项目', 'Project')}: {project} | {t('引擎', 'Engine')}: {engine_label} ({mode_label})",
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "report_id": f"AGENT-{str(task.get('id', ''))[:8]}",
            "provenance_items": cls._provenance_items(task, t),
            "score": score or 0,
            "stats": [
                (t("有效漏洞", "Active Findings"), len(findings)),
                (t("已验证", "Verified"), sum(1 for f in findings if f.get("is_verified"))),
                (t("分析文件", "Files Analyzed"), task.get("analyzed_files", 0)),
            ],
            "issues": cls._process_issues(findings),
        }
        return cls._render_pdf(context)
