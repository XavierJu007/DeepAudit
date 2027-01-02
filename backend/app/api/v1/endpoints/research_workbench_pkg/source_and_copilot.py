"""Source preview and grounded Audit Copilot workbench endpoints."""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.core.permissions import ProjectPermission
from app.db.session import get_db
from app.models.agent_task import AgentFinding, CriticVerdict
from app.models.user import User
from app.services.audit_engine.copilot_service import (
    MAX_SOURCE_PREVIEW_LINES,
    CopilotUnavailableError,
    ask_copilot,
    build_copilot_llm_service,
    detect_source_language,
    get_copilot_history,
    normalize_repo_rel_path,
    read_source_file_lines,
)

from . import _rw_attr
from .schemas import (
    CopilotAskRequest,
    CopilotAskResponse,
    CopilotHistoryResponse,
    SourceFileResponse,
)
from .workspace import _get_authorized_task, open_project_workspace

router = APIRouter()


@router.get("/{task_id}/source-file", response_model=SourceFileResponse)
async def get_task_source_file(
    task_id: str,
    path: str = Query(..., description="Repository-relative source file path"),
    start: int = Query(1, ge=1),
    end: int | None = Query(None, ge=1),
    highlight_start: int | None = Query(None, ge=1),
    highlight_end: int | None = Query(None, ge=1),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """Read a strictly confined repository source window with finding line highlights."""
    task, project = await _rw_attr("_get_authorized_task", _get_authorized_task)(
        db, task_id, current_user, permissions=(ProjectPermission.VIEW,)
    )
    normalize_path_fn = _rw_attr("normalize_repo_rel_path", normalize_repo_rel_path)
    try:
        rel_path = normalize_path_fn(path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    if end is not None and end < start:
        raise HTTPException(status_code=400, detail="end 行号必须大于或等于 start 行号")
    if (
        highlight_start is not None
        and highlight_end is not None
        and highlight_end < highlight_start
    ):
        raise HTTPException(status_code=400, detail="highlight_end 必须大于或等于 highlight_start")

    async with _rw_attr("open_project_workspace", open_project_workspace)(
        db, project, current_user, task=task
    ) as workspace_root:
        try:
            normalized_path, all_lines = await _rw_attr("asyncio", asyncio).to_thread(
                _rw_attr("read_source_file_lines", read_source_file_lines),
                workspace_root,
                rel_path,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        except FileNotFoundError:
            raise HTTPException(status_code=404, detail=f"文件不存在: {rel_path}") from None

    findings = list(
        (
            await db.execute(
                select(AgentFinding).where(
                    AgentFinding.task_id == task_id,
                    AgentFinding.critic_verdict.is_(None)
                    | (AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP),
                )
            )
        )
        .scalars()
        .all()
    )

    finding_refs: list[dict[str, Any]] = []
    highlighted_lines: set[int] = set()
    if highlight_start is not None:
        h_end = highlight_end or highlight_start
        highlighted_lines.update(range(highlight_start, min(h_end, highlight_start + 500) + 1))

    for finding in findings:
        matched_ranges: list[tuple[int, int]] = []
        if finding.file_path:
            try:
                f_rel = normalize_path_fn(finding.file_path.removeprefix("/workspace/"))
            except ValueError:
                f_rel = ""
            if f_rel == normalized_path and finding.line_start:
                matched_ranges.append(
                    (int(finding.line_start), int(finding.line_end or finding.line_start))
                )
        if isinstance(finding.evidence_chain, list):
            for step in finding.evidence_chain:
                if not isinstance(step, dict) or not step.get("file_path"):
                    continue
                try:
                    s_rel = normalize_path_fn(str(step["file_path"]).removeprefix("/workspace/"))
                except ValueError:
                    continue
                if s_rel == normalized_path and step.get("line_start"):
                    s_start = int(step["line_start"])
                    s_end = int(step.get("line_end") or s_start)
                    matched_ranges.append((s_start, s_end))

        if matched_ranges:
            primary_start, primary_end = matched_ranges[0]
            finding_refs.append(
                {
                    "finding_id": finding.id,
                    "title": finding.title,
                    "severity": finding.severity,
                    "line_start": primary_start,
                    "line_end": primary_end,
                }
            )
            for r_start, r_end in matched_ranges:
                highlighted_lines.update(range(r_start, min(r_end, r_start + 500) + 1))

    total_lines = len(all_lines)
    max_preview_lines = _rw_attr("MAX_SOURCE_PREVIEW_LINES", MAX_SOURCE_PREVIEW_LINES)
    requested_end = end if end is not None else start + 199
    clamped_end = min(requested_end, start + max_preview_lines - 1)
    effective_end = min(total_lines, clamped_end) if total_lines > 0 else 0

    lines_payload = [
        {
            "line_no": line_no,
            "text": all_lines[line_no - 1],
            "highlighted": line_no in highlighted_lines,
        }
        for line_no in range(start, effective_end + 1)
        if 1 <= line_no <= total_lines
    ]

    return {
        "file_path": normalized_path,
        "language": _rw_attr("detect_source_language", detect_source_language)(normalized_path),
        "total_lines": total_lines,
        "start_line": start,
        "end_line": effective_end,
        "lines": lines_payload,
        "finding_refs": finding_refs,
    }


@router.post("/{task_id}/copilot/ask", response_model=CopilotAskResponse)
async def copilot_ask(
    task_id: str,
    payload: CopilotAskRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """Ask the grounded Audit Copilot a question with optional sandbox and HardGate promotion."""
    task, project = await _rw_attr("_get_authorized_task", _get_authorized_task)(
        db,
        task_id,
        current_user,
        permissions=(ProjectPermission.SCAN, ProjectPermission.TRIAGE),
        detail="无权使用此任务的 Copilot 研判功能",
    )
    if payload.file_path:
        try:
            _rw_attr("normalize_repo_rel_path", normalize_repo_rel_path)(payload.file_path)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
    if (
        payload.line_start is not None
        and payload.line_end is not None
        and payload.line_end < payload.line_start
    ):
        raise HTTPException(status_code=400, detail="line_end 必须大于或等于 line_start")

    llm_service = await _rw_attr("build_copilot_llm_service", build_copilot_llm_service)(
        db, user_id=current_user.id, task=task
    )

    async with _rw_attr("open_project_workspace", open_project_workspace)(
        db, project, current_user, task=task
    ) as workspace_root:
        try:
            return await _rw_attr("ask_copilot", ask_copilot)(
                db,
                task=task,
                workspace_root=workspace_root,
                llm_service=llm_service,
                question=payload.question,
                finding_id=payload.finding_id,
                file_path=payload.file_path,
                line_start=payload.line_start,
                line_end=payload.line_end,
                allow_sandbox=payload.allow_sandbox,
                promote_findings=payload.promote_findings,
                thread_id=payload.thread_id,
            )
        except CopilotUnavailableError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from None
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=f"文件不存在: {exc}") from None


@router.get("/{task_id}/copilot/history", response_model=CopilotHistoryResponse)
async def copilot_history(
    task_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """Return persisted Audit Copilot conversation history for a task."""
    task, _ = await _rw_attr("_get_authorized_task", _get_authorized_task)(
        db, task_id, current_user, permissions=(ProjectPermission.VIEW,)
    )
    return _rw_attr("get_copilot_history", get_copilot_history)(task)


__all__ = [
    "copilot_ask",
    "copilot_history",
    "get_task_source_file",
    "router",
]
