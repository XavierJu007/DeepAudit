"""HTML/CSS template for standard instant and project task PDF audit reports."""

STANDARD_REPORT_TEMPLATE = """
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
                <span class="score-val mono">{% if score is number and score is not sameas true and score is not sameas false and score == score and score > -1e9 and score < 1e9 %}{{ score|int }}{% else %}0{% endif %}</span>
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
