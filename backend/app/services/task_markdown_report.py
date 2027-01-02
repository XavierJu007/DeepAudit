"""GitHub Flavored Markdown reports for file-by-file scan tasks."""

import html
import json
import math
import re
from collections import Counter
from collections.abc import Collection
from datetime import UTC, datetime
from typing import Any

from app.services.report_locale import ReportLocale
from app.utils.redaction import redact_secrets

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_ISSUE_TYPES = ("security", "bug", "performance", "style", "maintainability")


def _text(value: str) -> str:
    """Keep untrusted metadata and prose inside their own Markdown field."""
    line = " ".join(redact_secrets(value).splitlines())
    return re.sub(r"([\\`*_\[\]~|#])", r"\\\1", html.escape(line, quote=False))


def _backticks(value: str, minimum: int) -> str:
    longest = max((len(run[0]) for run in re.finditer(r"`+", value)), default=0)
    return "`" * max(minimum, longest + 1)


def _inline_code(value: str) -> str:
    value = " ".join(redact_secrets(value).splitlines())
    ticks = _backticks(value, 1)
    pad = " " if value.startswith(("`", " ")) or value.endswith(("`", " ")) else ""
    return f"{ticks}{pad}{value}{pad}{ticks}"


def _explanation(value: str, t: ReportLocale) -> str:
    # ZIP scans store XAI as JSON. Repository scans can also store plain text.
    try:
        data = json.loads(value)
    except ValueError:
        return _text(value)
    fields = data.get("xai", data) if isinstance(data, dict) else data
    if isinstance(fields, dict):
        labels = {
            "what": t("问题", "Issue"),
            "why": t("原因", "Cause"),
            "how": t("修复", "Fix"),
            "learn_more": t("参考资料", "References"),
        }
        parts = [
            f"- **{label}**: {_text(fields[key])}"
            for key, label in labels.items()
            if isinstance(fields.get(key), str) and fields[key]
        ]
        if parts:
            return "\n".join(parts)
    return _text(data if isinstance(data, str) else json.dumps(data, ensure_ascii=False))


def _distribution(
    label: str, categories: Collection[str], counts: Counter[str], t: ReportLocale
) -> list[str]:
    # Imported tasks may contain additional categories. Keep their counts visible.
    names = [*categories, *sorted(counts.keys() - set(categories))]
    return [
        f"| {label} | {t('数量', 'Count')} |",
        "| --- | ---: |",
        *(f"| {_text(name)} | {counts[name]} |" for name in names),
    ]


def _category(issue: dict[str, Any], field: str) -> str:
    return (issue.get(field) or "").strip().lower() or "unknown"


def _format_provenance(task: dict[str, Any], t: ReportLocale) -> list[str]:
    meta: list[str] = []
    commit_sha = task.get("commit_sha")
    raw_provenance = task.get("provenance")
    provenance: dict[str, Any] = raw_provenance if isinstance(raw_provenance, dict) else {}
    if not commit_sha and provenance.get("commit_sha"):
        commit_sha = provenance.get("commit_sha")
    if commit_sha:
        meta.append(f"- **{t('Commit SHA', 'Commit SHA')}**: {_inline_code(str(commit_sha))}")
    diff_base = task.get("diff_base") or provenance.get("diff_base")
    if diff_base:
        meta.append(f"- **{t('Diff 基准', 'Diff Base')}**: {_inline_code(str(diff_base))}")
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
        meta.append(
            f"- **{t('模型 / 策略', 'Model / Policy')}**: {_inline_code(' · '.join(policy_parts))}"
        )
    return meta


def _counter_evidence_items(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    items: list[str] = []
    for entry in raw:
        if isinstance(entry, str) and entry.strip():
            items.append(entry.strip())
        elif isinstance(entry, dict):
            text = entry.get("reason") or entry.get("evidence") or entry.get("detail") or ""
            loc = entry.get("location") or entry.get("file_path") or ""
            combined = (
                f"{loc}: {text}"
                if loc and text
                else (text or json.dumps(entry, ensure_ascii=False))
            )
            if combined.strip():
                items.append(combined.strip())
    return items


def build_task_markdown_report(
    task: dict[str, Any],
    issues: list[dict[str, Any]],
    project: str | None = None,
    *,
    locale: str = "zh",
) -> str:
    t = ReportLocale(locale)
    project = project or t("项目", "Project")
    score = task.get("quality_score")
    score_label = (
        f"{float(score):.1f}/100"
        if isinstance(score, int | float) and not isinstance(score, bool) and math.isfinite(score)
        else "—"
    )
    lines = [
        f"# ShadowLens {t('逐文件扫描报告', 'File-by-File Scan Report')}",
        "",
        f"- **{t('项目名称', 'Project Name')}**: {_text(project)}",
        f"- **{t('任务 ID', 'Task ID')}**: {_inline_code(task.get('id') or '—')}",
        f"- **{t('分支', 'Branch')}**: {_inline_code(task.get('branch_name') or '—')}",
        *_format_provenance(task, t),
        f"- **{t('任务状态', 'Task Status')}**: {_inline_code(task.get('status') or '—')}",
        f"- **{t('质量评分', 'Quality Score')}**: {score_label}",
        f"- **{t('已扫描文件 / 总文件数', 'Files Scanned / Total Files')}**: {task.get('scanned_files') or 0}/{task.get('total_files') or 0}",
        f"- **{t('代码总行数', 'Total Lines of Code')}**: {task.get('total_lines') or 0}",
        f"- **{t('导出时间 (UTC)', 'Exported (UTC)')}**: {datetime.now(UTC).isoformat()}",
        "",
        t("## 问题汇总（{count}）", "## Issue Summary ({count})").format(count=len(issues)),
        "",
    ]
    severities = Counter(_category(issue, "severity") for issue in issues)
    types = Counter(_category(issue, "issue_type") for issue in issues)
    lines.extend(_distribution(t("严重程度", "Severity"), _SEVERITY_RANK, severities, t))
    lines.append("")
    lines.extend(_distribution(t("问题类型", "Issue Type"), _ISSUE_TYPES, types, t))
    lines.extend(["", f"## {t('问题明细', 'Issue Details')}", ""])
    if not issues:
        lines.append(t("暂无问题记录。", "No issues recorded."))

    ordered = sorted(
        issues,
        key=lambda issue: _SEVERITY_RANK.get(_category(issue, "severity"), len(_SEVERITY_RANK)),
    )
    for index, issue in enumerate(ordered, 1):
        title = issue.get("title") or issue.get("message") or t("未命名问题", "Untitled Issue")
        location = issue.get("file_path") or "—"
        line_start = (
            issue.get("line_start")
            if issue.get("line_start") is not None
            else issue.get("line_number")
        )
        line_end = issue.get("line_end")
        if line_start is not None:
            if line_end is not None and line_end != line_start:
                location += f":{line_start}-{line_end}"
            else:
                location += f":{line_start}"
                if issue.get("column_number") is not None:
                    location += f":{issue['column_number']}"
        elif issue.get("column_number") is not None:
            location += f" ({t('列', 'Column')} {issue['column_number']})"
        lines.extend(
            [
                f"### {index}. [{_text(_category(issue, 'severity').upper())}] {_text(title)}",
                "",
                f"- **{t('问题类型', 'Issue Type')}**: {_inline_code(_category(issue, 'issue_type'))}",
                f"- **{t('复核状态', 'Review Status')}**: {_inline_code(issue.get('status') or '—')}",
                f"- **{t('位置', 'Location')}**: {_inline_code(location)}",
            ]
        )
        if issue.get("grounding_status"):
            lines.append(
                f"- **{t('定位状态', 'Grounding')}**: {_inline_code(str(issue['grounding_status']))}"
            )
        lines.append("")
        description = issue.get("description") or issue.get("message")
        if description:
            lines.extend([f"**{t('问题描述', 'Description')}**: {_text(description)}", ""])
        if issue.get("code_snippet"):
            code = redact_secrets(issue["code_snippet"])
            fence = _backticks(code, 3)
            lines.extend(
                [
                    f"**{t('代码片段', 'Code Snippet')}**",
                    "",
                    fence,
                    code.removesuffix("\n"),
                    fence,
                    "",
                ]
            )
        ce_items = _counter_evidence_items(issue.get("counter_evidence"))
        if ce_items:
            lines.append(f"**{t('反证与复核依据', 'Counter-Evidence')}**")
            lines.append("")
            for item in ce_items:
                lines.append(f"- {_text(item)}")
            lines.append("")
        if issue.get("suggestion"):
            lines.extend([f"**{t('修复建议', 'Remediation')}**: {_text(issue['suggestion'])}", ""])
        if issue.get("fix_code"):
            patch = redact_secrets(str(issue["fix_code"]))
            fence = _backticks(patch, 3)
            is_diff = patch.startswith(("--- ", "+++ ", "@@ ")) or "\n@@ " in patch
            lang = "diff" if is_diff else ""
            lines.extend(
                [
                    f"**{t('修复补丁', 'Suggested Patch')}**",
                    "",
                    f"{fence}{lang}",
                    patch.removesuffix("\n"),
                    fence,
                    "",
                ]
            )
        if issue.get("ai_explanation"):
            lines.extend(
                [
                    f"**{t('AI 解释', 'AI Explanation')}**",
                    "",
                    _explanation(issue["ai_explanation"], t),
                    "",
                ]
            )

    return "\n".join(lines).rstrip("\n") + "\n"
