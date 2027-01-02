"""Per-file LLM analysis, issue grounding/critic/FP-gate post-processing, and persistence."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

# isort: split
from app.models.audit import AuditIssue, AuditTask, source_position
from app.services.audit_engine.grounding import (
    anchor_finding_in_memory,
    anchor_finding_to_disk,
    ensure_remediation_and_diff,
    evaluate_balanced_fp_gate,
)
from app.services.llm.service import LLMService, OutputLimitError

from . import _sc_attr
from .control_and_config import (
    _accepts_kwarg,
    _merge_usage,
    _normalize_counter_evidence,
    _ScanTotals,
    scan_quality,
)


async def analyze_scan_file(
    service: LLMService,
    content: str,
    language: str,
    scan_config: Mapping[str, Any] | None = None,
    db: AsyncSession | None = None,
    *,
    request: Callable[..., Awaitable[dict[str, Any]]] | None = None,
    cross_file_context: str | None = None,
) -> dict[str, Any]:
    """Batch scans supply a paced request with any custom rules already loaded."""
    accepts_kwarg = _sc_attr("_accepts_kwarg", _accepts_kwarg)

    async def analyze(text: str) -> dict[str, Any]:
        if request is not None:
            if cross_file_context and accepts_kwarg(request, "cross_file_context"):
                return await request(text, language, cross_file_context=cross_file_context)
            return await request(text, language)
        if scan_config and (
            scan_config.get("rule_set_id") or scan_config.get("prompt_template_id")
        ):
            if cross_file_context and accepts_kwarg(
                service.analyze_code_with_rules, "cross_file_context"
            ):
                return await service.analyze_code_with_rules(
                    text,
                    language,
                    rule_set_id=scan_config.get("rule_set_id"),
                    prompt_template_id=scan_config.get("prompt_template_id"),
                    db_session=db,
                    cross_file_context=cross_file_context,
                )
            return await service.analyze_code_with_rules(
                text,
                language,
                rule_set_id=scan_config.get("rule_set_id"),
                prompt_template_id=scan_config.get("prompt_template_id"),
                db_session=db,
            )
        if cross_file_context and accepts_kwarg(service.analyze_code, "cross_file_context"):
            return await service.analyze_code(text, language, cross_file_context=cross_file_context)
        return await service.analyze_code(text, language)

    try:
        return await analyze(content)
    except OutputLimitError:
        lines = content.split("\n")
        midpoint = len(lines) // 2
        if not midpoint:
            raise
        # Retry each half once within the user's existing token limit.
        src_pos = _sc_attr("source_position", source_position)
        quality_fn = _sc_attr("scan_quality", scan_quality)
        merge_usage = _sc_attr("_merge_usage", _merge_usage)
        first = await analyze("\n".join(lines[:midpoint]))
        second = await analyze("\n".join(lines[midpoint:]))
        for issue in first["issues"]:
            issue["line"] = src_pos(issue.get("line"), midpoint)
        for issue in second["issues"]:
            line = src_pos(issue.get("line"), len(lines) - midpoint)
            issue["line"] = line + midpoint if line else None
        scores = [score for part in (first, second) if (score := quality_fn(part)) is not None]
        merged: dict[str, Any] = {"issues": first["issues"] + second["issues"]}
        if first.get("_usage") or second.get("_usage"):
            merged["_usage"] = merge_usage(first.get("_usage"), second.get("_usage"))
        if scores:
            merged["quality_score"] = sum(scores) / len(scores)
        return merged


async def _process_issue_quality(
    issue: dict[str, Any],
    *,
    path: str,
    lines: list[str],
    repo_root: Path | None,
    cross_file_ctx: Any,
    service: Any,
    check_before_review: Callable[[], Awaitable[None]],
    issue_fields: Callable[[dict[str, Any], list[str], int | None], dict[str, Any]],
) -> tuple[dict[str, Any], dict[str, int]]:
    src_pos = _sc_attr("source_position", source_position)
    anchor_disk = _sc_attr("anchor_finding_to_disk", anchor_finding_to_disk)
    anchor_mem = _sc_attr("anchor_finding_in_memory", anchor_finding_in_memory)
    norm_counter = _sc_attr("_normalize_counter_evidence", _normalize_counter_evidence)
    merge_usage = _sc_attr("_merge_usage", _merge_usage)
    fp_gate = _sc_attr("evaluate_balanced_fp_gate", evaluate_balanced_fp_gate)
    remediation_diff = _sc_attr("ensure_remediation_and_diff", ensure_remediation_and_diff)

    line = src_pos(issue.get("line"), len(lines))
    raw_end = src_pos(issue.get("line_end"), len(lines))
    line_end = max(line, raw_end) if (line is not None and raw_end is not None) else line
    raw_snippet = issue.get("code_snippet")
    has_raw_snippet = isinstance(raw_snippet, str) and len(raw_snippet.strip()) >= 5

    # Step 1: Ground line range, snippet, and ±5 line context.
    if repo_root is not None:
        grounded = anchor_disk(
            repo_root,
            path,
            line,
            line_end,
            code_snippet=raw_snippet if has_raw_snippet else None,
            context_lines=5,
        )
    elif lines:
        grounded = anchor_mem(
            path,
            "\n".join(lines),
            line,
            line_end,
            code_snippet=raw_snippet if has_raw_snippet else None,
            context_lines=5,
        )
    else:
        grounded = None

    if grounded is not None:
        line = grounded.line_start if grounded.line_start is not None else line
        line_end = grounded.line_end if grounded.line_end is not None else line_end
        grounding_status = grounded.grounding_status
        code_context = grounded.code_context
        grounded_snippet = (
            grounded.code_snippet
            if has_raw_snippet and grounded.grounding_status in {"grounded", "reanchored"}
            else None
        )
    else:
        grounding_status = "ungrounded"
        code_context = None
        grounded_snippet = None

    issue_type = str(issue.get("type") or "maintainability")
    raw_severity = issue.get("severity", "low")
    severity = str(raw_severity).strip().lower() if raw_severity is not None else "low"
    reachability = str(issue.get("reachability") or "").strip().lower() or None
    if reachability not in {"external_proven", "internal_unproven", "unreachable_or_guarded"}:
        reachability = None
    counter_evidence = norm_counter(issue.get("counter_evidence"))
    suggestion = issue.get("suggestion")
    fix_code = issue.get("fix_code")
    critic_verdict: str | None = None
    caller_checked = bool(cross_file_ctx and cross_file_ctx.callers)
    defense_checked = bool(cross_file_ctx and cross_file_ctx.defenses)
    review_usage = {
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "cached_tokens": 0,
        "total_tokens": 0,
    }

    # Step 2: 2nd-pass Critic FP check for high/critical security findings.
    review_fn = getattr(service, "review_issue_with_context", None)
    needs_second_pass = (
        issue_type.strip().lower() == "security"
        and severity in {"critical", "high"}
        and (reachability != "external_proven" or bool(cross_file_ctx and cross_file_ctx.defenses))
    )
    if needs_second_pass and inspect.iscoroutinefunction(review_fn):
        await check_before_review()
        snippet_for_review = grounded_snippet or (
            raw_snippet
            if has_raw_snippet
            else ("\n".join(lines[max(0, (line or 1) - 3) : (line or 1) + 2]) if line else "")
        )
        ctx_block = cross_file_ctx.to_prompt_block() if cross_file_ctx is not None else ""
        review = await review_fn(
            file_path=path,
            issue={**issue, "line": line, "line_end": line_end},
            code_snippet=snippet_for_review,
            cross_file_context=ctx_block,
        )
        if isinstance(review, dict):
            review_usage = merge_usage(review.get("_usage"), None)
            critic_verdict = str(review.get("verdict") or "").strip().lower() or None
            rev_reach = str(review.get("reachability") or "").strip().lower()
            if rev_reach in {"external_proven", "internal_unproven", "unreachable_or_guarded"}:
                reachability = rev_reach
            counter_evidence.extend(norm_counter(review.get("counter_evidence")))
            if review.get("suggestion"):
                suggestion = review["suggestion"]
            if review.get("fix_code"):
                fix_code = review["fix_code"]
            caller_checked = True
            defense_checked = True

    # Step 3: Balanced traceable FP gate (Decision D2).
    decision = fp_gate(
        file_path=path,
        severity=severity,
        reachability=reachability,
        counter_evidence=counter_evidence,
        grounding_status=grounding_status,
        cross_file_ctx=cross_file_ctx,
        critic_verdict=critic_verdict,
        caller_checked=caller_checked,
        defense_checked=defense_checked,
        issue_type=issue_type,
    )

    # Step 4: Guaranteed remediation + unified diff (Decision D3).
    fields = issue_fields(issue, lines, line)
    if grounded_snippet:
        fields["code_snippet"] = grounded_snippet
    vuln_snippet = fields.get("code_snippet")
    final_suggestion, final_diff = remediation_diff(
        path,
        line,
        line_end,
        vuln_snippet,
        suggestion,
        fix_code,
        vulnerability_type=issue_type,
    )
    raw_conf = issue.get("confidence")
    confidence = (
        float(raw_conf)
        if isinstance(raw_conf, (int, float)) and not isinstance(raw_conf, bool)
        else None
    )
    return (
        {
            "file_path": path,
            "line_number": line,
            "line_end": line_end,
            "column_number": src_pos(issue.get("column")),
            "issue_type": issue_type,
            "severity": None if raw_severity is None else decision.severity,
            "title": issue.get("title", "Issue"),
            "suggestion": final_suggestion,
            "fix_code": final_diff,
            "code_context": code_context,
            "counter_evidence": list(dict.fromkeys([*decision.counter_evidence, *decision.notes]))
            or None,
            "grounding_status": grounding_status,
            "confidence": confidence,
            "status": decision.status,
            **fields,
        },
        review_usage,
    )


async def _save_scan_file(
    db: AsyncSession,
    task: AuditTask,
    totals: _ScanTotals,
    path: str,
    lines: list[str],
    result: Mapping[str, Any],
    processed_issues: list[dict[str, Any]],
    review_usage: dict[str, int],
    *,
    model: str,
    duration_ms: int,
    commit_sha: str | None,
    provenance: dict[str, Any],
    total_files: int | None = None,
) -> _ScanTotals:
    audit_issue_cls = _sc_attr("AuditIssue", AuditIssue)
    merge_usage = _sc_attr("_merge_usage", _merge_usage)
    quality_fn = _sc_attr("scan_quality", scan_quality)
    for row_data in processed_issues:
        db.add(audit_issue_cls(task_id=task.id, **row_data))
    total_usage = merge_usage(result.get("_usage"), review_usage)
    updated = totals.with_file(len(lines), len(processed_issues), quality_fn(result), total_usage)
    updated.update_task(task, model=model, duration_ms=duration_ms)
    if total_files is not None:
        task.total_files = total_files
    if commit_sha:
        task.commit_sha = commit_sha
    task.provenance = provenance
    await db.commit()
    return updated
