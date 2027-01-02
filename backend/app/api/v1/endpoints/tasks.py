import re
from datetime import UTC, datetime
from typing import Annotated, Any, Literal
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, or_
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy.orm import contains_eager, selectinload

from app.api import deps
from app.core.permissions import (
    ProjectPermission,
    accessible_projects_filter,
    require_project_permission,
    require_task_mutation_permission,
)
from app.db.session import get_db
from app.models.agent_task import AgentFinding, AgentTask, CriticVerdict, FindingStatus
from app.models.audit import AuditIssue, AuditTask
from app.models.finding_review import FindingReview
from app.models.project import Project
from app.models.user import User
from app.services.audit_engine.audit_domain import (
    classify_finding_domain,
    normalize_issue_domain,
)
from app.services.audit_log_service import record_audit_event
from app.services.finding_diff import compute_task_diff, normalize_audit_issue
from app.services.fp_memory_service import annotate_findings_with_fp_memory, build_fp_memory_fields
from app.services.report_generator import ReportGenerator
from app.services.sarif_export import export_task_sarif
from app.services.scanner import task_control

router = APIRouter()


# Schemas
class AuditIssueSchema(BaseModel):
    id: str
    task_id: str
    file_path: str
    line_number: int | None = None
    line_end: int | None = None
    column_number: int | None = None
    issue_type: str
    severity: str
    title: str | None = None
    message: str | None = None
    description: str | None = None
    suggestion: str | None = None
    code_snippet: str | None = None
    code_context: str | None = None
    fix_code: str | None = None
    counter_evidence: list[Any] | None = None
    grounding_status: str | None = None
    confidence: float | None = None
    ai_explanation: str | None = None
    status: str
    resolved_by: str | None = None
    resolved_at: datetime | None = None
    historical_review: dict[str, Any] | None = None
    needs_reconfirmation: bool = False
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


def _serialize_issue(
    issue: AuditIssue, fp_annotation: dict[str, Any] | None = None
) -> AuditIssueSchema:
    base = AuditIssueSchema.model_validate(issue)
    if not fp_annotation:
        return base
    return base.model_copy(
        update={
            "historical_review": fp_annotation.get("historical_review"),
            "needs_reconfirmation": bool(fp_annotation.get("needs_reconfirmation", False)),
        }
    )


class IssueUpdateSchema(BaseModel):
    status: (
        Literal[
            "open",
            "needs_review",
            "confirmed",
            "suspicious",
            "false_positive",
            "accepted_risk",
            "resolved",
            "closed",
        ]
        | None
    ) = None
    note: str | None = Field(default=None, max_length=2000)
    remember_fp: bool = False
    memory_days: int | None = Field(default=None, ge=1, le=365)


class FindingReviewSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    finding_kind: str
    finding_id: str
    task_id: str
    project_id: str
    reviewer_id: str | None = None
    reviewer_name: str | None = None
    from_status: str | None = None
    to_status: str
    note: str | None = None
    created_at: datetime


class UsageSummarySchema(BaseModel):
    total_tokens: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0
    cache_hit_rate: float = 0.0
    estimated_cost_usd: float | None = None
    avg_duration_ms: float | None = None
    task_count: int = 0


class TaskStats(BaseModel):
    issues_by_type: dict[str, int]


class ProjectSchema(BaseModel):
    id: str
    name: str
    description: str | None = None
    source_type: str | None = None
    repository_url: str | None = None
    repository_type: str | None = None
    default_branch: str | None = None
    programming_languages: str | None = None
    owner_id: str
    is_active: bool
    created_at: datetime
    updated_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)


class AuditTaskSchema(BaseModel):
    id: str
    project_id: str
    task_type: str
    status: str
    branch_name: str | None = None
    commit_sha: str | None = None
    diff_base: str | None = None
    provenance: dict[str, Any] | None = None
    exclude_patterns: str | None = None
    scan_config: str | None = None
    total_files: int = 0
    scanned_files: int = 0
    total_lines: int = 0
    issues_count: int = 0
    quality_score: float = 0.0
    tokens_used: int = 0
    tokens_prompt: int = 0
    tokens_completion: int = 0
    tokens_cached: int = 0
    estimated_cost_usd: float | None = None
    duration_ms: int = 0
    started_at: datetime | None = None
    completed_at: datetime | None = None
    created_by: str
    created_at: datetime
    project: ProjectSchema | None = None

    model_config = ConfigDict(from_attributes=True)


@router.get("/", response_model=list[AuditTaskSchema])
async def list_tasks(
    project_id: str | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
    scope: Annotated[Literal["mine", "all"], Query()] = "all",
) -> Any:
    """List tasks in accessible projects."""
    projects = select(Project.id).where(
        accessible_projects_filter(current_user, scope=scope),
        Project.is_active.is_(True),
    )
    query = (
        select(AuditTask)
        .options(selectinload(AuditTask.project))
        .where(AuditTask.project_id.in_(projects))
    )
    if project_id:
        query = query.where(AuditTask.project_id == project_id)
    query = query.order_by(AuditTask.created_at.desc())
    result = await db.execute(query)
    return result.scalars().all()


_QUALITY_BUG_RE = re.compile(r"bug|null|resource|leak|crash", re.I)
_QUALITY_STYLE_RE = re.compile(r"style|naming|format|dead_code", re.I)


def _map_agent_finding_bucket(vulnerability_type: str | None, finding_metadata: Any) -> str:
    meta = finding_metadata if isinstance(finding_metadata, dict) else {}
    raw_domain = meta.get("issue_domain")
    explicit_domain = (
        normalize_issue_domain(raw_domain)
        if raw_domain is not None and str(raw_domain).strip()
        else None
    )
    vuln_type = vulnerability_type or ""
    classified_by_type = classify_finding_domain({"vulnerability_type": vuln_type})

    if explicit_domain == "performance" or (
        explicit_domain != "quality" and classified_by_type == "performance"
    ):
        return "performance"

    resolved_domain = explicit_domain or classified_by_type
    if resolved_domain == "quality":
        combined = f"{meta.get('category') or ''} {vuln_type}"
        if _QUALITY_BUG_RE.search(combined):
            return "bug"
        if _QUALITY_STYLE_RE.search(combined):
            return "style"
        return "maintainability"

    return "security"


@router.get("/stats", response_model=TaskStats)
async def get_task_stats(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> TaskStats:
    # Match both the project scope of list_tasks and the read_task_issues permission.
    counts = await db.execute(
        select(AuditIssue.issue_type, func.count())
        .join(AuditTask, AuditIssue.task_id == AuditTask.id)
        .join(Project, AuditTask.project_id == Project.id)
        .where(
            accessible_projects_filter(current_user),
            Project.is_active.is_(True),
        )
        .group_by(AuditIssue.issue_type)
    )
    issues_by_type: dict[str, int] = {}
    for issue_type, count in counts:
        issues_by_type[issue_type] = count

    agent_rows = await db.execute(
        select(AgentFinding.vulnerability_type, AgentFinding.finding_metadata)
        .join(AgentTask, AgentFinding.task_id == AgentTask.id)
        .join(Project, AgentTask.project_id == Project.id)
        .where(
            accessible_projects_filter(current_user),
            Project.is_active.is_(True),
            or_(
                AgentFinding.critic_verdict.is_(None),
                AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP,
            ),
            or_(
                AgentFinding.status.is_(None),
                AgentFinding.status.not_in((FindingStatus.FALSE_POSITIVE, "rejected_fp")),
            ),
        )
    )
    for vuln_type, finding_metadata in agent_rows:
        bucket = _map_agent_finding_bucket(vuln_type, finding_metadata)
        issues_by_type[bucket] = issues_by_type.get(bucket, 0) + 1

    return TaskStats(issues_by_type=issues_by_type)


@router.get("/usage-summary", response_model=UsageSummarySchema)
async def get_usage_summary(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> UsageSummarySchema:
    """Aggregate token, cache hit rate, cost, and duration across accessible scan & agent tasks."""
    projects = select(Project.id).where(
        accessible_projects_filter(current_user),
        Project.is_active.is_(True),
    )
    audit_rows = (
        await db.execute(
            select(
                AuditTask.tokens_used,
                AuditTask.tokens_prompt,
                AuditTask.tokens_completion,
                AuditTask.tokens_cached,
                AuditTask.estimated_cost_usd,
                AuditTask.duration_ms,
                AuditTask.started_at,
                AuditTask.completed_at,
            ).where(AuditTask.project_id.in_(projects))
        )
    ).all()
    agent_rows = (
        await db.execute(
            select(
                AgentTask.tokens_used,
                AgentTask.tokens_prompt,
                AgentTask.tokens_completion,
                AgentTask.tokens_cached,
                AgentTask.estimated_cost_usd,
                AgentTask.audit_plan,
                AgentTask.started_at,
                AgentTask.completed_at,
            ).where(AgentTask.project_id.in_(projects))
        )
    ).all()

    total_tokens = prompt_tokens = completion_tokens = cached_tokens = 0
    cost_total = 0.0
    has_cost = False
    durations: list[float] = []

    for used, prompt, completion, cached, cost, duration_ms, started_at, completed_at in audit_rows:
        total_tokens += int(used or 0)
        prompt_tokens += int(prompt or 0)
        completion_tokens += int(completion or 0)
        cached_tokens += int(cached or 0)
        if cost is not None:
            cost_total += float(cost)
            has_cost = True
        if duration_ms and duration_ms > 0:
            durations.append(float(duration_ms))
        elif started_at and completed_at:
            delta_ms = (completed_at - started_at).total_seconds() * 1000.0
            if delta_ms >= 0:
                durations.append(delta_ms)

    for used, prompt, completion, cached, cost, plan, started_at, completed_at in agent_rows:
        total_tokens += int(used or 0)
        prompt_tokens += int(prompt or 0)
        completion_tokens += int(completion or 0)
        cached_tokens += int(cached or 0)
        if cost is not None:
            cost_total += float(cost)
            has_cost = True
        active_ms = plan.get("active_duration_ms") if isinstance(plan, dict) else None
        if isinstance(active_ms, (int, float)) and active_ms > 0:
            durations.append(float(active_ms))
        elif started_at and completed_at:
            delta_ms = (completed_at - started_at).total_seconds() * 1000.0
            if delta_ms >= 0:
                durations.append(delta_ms)

    cache_hit_rate = round(cached_tokens / prompt_tokens, 4) if prompt_tokens > 0 else 0.0
    return UsageSummarySchema(
        total_tokens=total_tokens,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        cached_tokens=cached_tokens,
        cache_hit_rate=cache_hit_rate,
        estimated_cost_usd=round(cost_total, 6) if has_cost else None,
        avg_duration_ms=round(sum(durations) / len(durations), 2) if durations else None,
        task_count=len(audit_rows) + len(agent_rows),
    )


@router.get("/{id}", response_model=AuditTaskSchema)
async def read_task(
    id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Get task status by ID.
    """
    result = await db.execute(
        select(AuditTask).options(selectinload(AuditTask.project)).where(AuditTask.id == id)
    )
    task = result.scalars().first()
    if not task:
        raise HTTPException(status_code=404, detail="任务不存在")

    await require_project_permission(
        db, task.project_id, current_user, ProjectPermission.VIEW, detail="无权查看此任务"
    )

    return task


@router.post("/{id}/cancel")
async def cancel_task(
    id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Cancel a running task.
    """
    result = await db.execute(select(AuditTask).where(AuditTask.id == id).with_for_update())
    task = result.scalars().first()
    if not task:
        raise HTTPException(status_code=404, detail="任务不存在")

    await require_task_mutation_permission(
        db, task.project_id, task.created_by, current_user, detail="无权取消此任务"
    )

    if task.status not in ["pending", "running"]:
        raise HTTPException(status_code=400, detail="只能取消待处理或运行中的任务")

    # 更新数据库状态
    task.status = "cancelled"
    task.completed_at = datetime.now(UTC)
    await record_audit_event(
        db,
        action="task.cancel",
        resource_type="audit_task",
        resource_id=task.id,
        actor=current_user,
        status="success",
        summary=f"取消扫描任务: {task.id}",
        details={"project_id": task.project_id},
        commit=False,
    )
    await db.commit()

    if task_control.is_active(id):
        task_control.cancel_task(id)
    return {"message": "任务已取消", "task_id": id}


@router.get("/{id}/issues", response_model=list[AuditIssueSchema])
async def read_task_issues(
    id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
    severity: str | None = None,
    issue_type: str | None = None,
    status: str | None = None,
    search: str | None = None,
) -> Any:
    """
    Get issues for a specific task.
    """
    task_result = await db.execute(select(AuditTask).where(AuditTask.id == id))
    task = task_result.scalars().first()
    if not task:
        raise HTTPException(status_code=404, detail="任务不存在")

    await require_project_permission(
        db, task.project_id, current_user, ProjectPermission.VIEW, detail="无权查看此任务的问题"
    )

    query = select(AuditIssue).where(AuditIssue.task_id == id)
    if severity:
        query = query.where(AuditIssue.severity == severity)
    if issue_type:
        query = query.where(AuditIssue.issue_type == issue_type)
    if status:
        query = query.where(AuditIssue.status == status)
    term = (search or "").strip()
    if term:
        escaped = term.replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_")
        pattern = f"%{escaped}%"
        query = query.where(
            or_(
                AuditIssue.title.ilike(pattern, escape="\\"),
                AuditIssue.description.ilike(pattern, escape="\\"),
                AuditIssue.file_path.ilike(pattern, escape="\\"),
                AuditIssue.message.ilike(pattern, escape="\\"),
            )
        )
    result = await db.execute(
        query.order_by(AuditIssue.severity.desc(), AuditIssue.created_at.desc())
    )
    issues = result.scalars().all()
    annotations = await annotate_findings_with_fp_memory(
        db, task.project_id, issues, current_tree_hash=task.commit_sha
    )
    return [_serialize_issue(issue, annotations.get(issue.id)) for issue in issues]


@router.patch("/{task_id}/issues/{issue_id}", response_model=AuditIssueSchema)
async def update_issue(
    task_id: str,
    issue_id: str,
    issue_update: IssueUpdateSchema,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Update issue status (e.g., resolve, mark as false positive).
    """
    result = await db.execute(
        select(AuditIssue)
        .join(AuditTask, AuditTask.id == AuditIssue.task_id)
        .options(contains_eager(AuditIssue.task))
        .where(AuditIssue.id == issue_id, AuditIssue.task_id == task_id)
    )
    issue = result.scalars().first()
    if not issue:
        raise HTTPException(status_code=404, detail="问题不存在")

    project_id = issue.task.project_id
    tree_hash = issue.task.commit_sha
    await require_project_permission(db, project_id, current_user, ProjectPermission.TRIAGE)
    previous_status = issue.status
    if issue_update.status:
        issue.status = issue_update.status
        if issue_update.status == "resolved":
            issue.resolved_by = current_user.id
            issue.resolved_at = datetime.now(UTC)

    note = issue_update.note.strip() if issue_update.note and issue_update.note.strip() else None
    if (
        (issue_update.status is not None and issue_update.status != previous_status)
        or note
        or issue_update.remember_fp
    ):
        fp_fields = build_fp_memory_fields(
            finding_item=issue,
            to_status=issue.status,
            remember_fp=issue_update.remember_fp,
            memory_days=issue_update.memory_days,
            tree_hash=tree_hash,
        )
        db.add(
            FindingReview(
                finding_kind="audit_issue",
                finding_id=issue.id,
                task_id=task_id,
                project_id=project_id,
                reviewer_id=current_user.id,
                from_status=previous_status,
                to_status=issue.status,
                note=note,
                **fp_fields,
            )
        )

    await db.commit()
    await db.refresh(issue)
    annotations = await annotate_findings_with_fp_memory(
        db, project_id, [issue], current_tree_hash=tree_hash
    )
    return _serialize_issue(issue, annotations.get(issue.id))


@router.get("/{task_id}/issues/{issue_id}/reviews", response_model=list[FindingReviewSchema])
async def list_issue_reviews(
    task_id: str,
    issue_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> list[FindingReviewSchema]:
    result = await db.execute(
        select(AuditIssue)
        .join(AuditTask, AuditTask.id == AuditIssue.task_id)
        .options(contains_eager(AuditIssue.task))
        .where(AuditIssue.id == issue_id, AuditIssue.task_id == task_id)
    )
    issue = result.scalars().first()
    if not issue:
        raise HTTPException(status_code=404, detail="问题不存在")

    await require_project_permission(
        db, issue.task.project_id, current_user, ProjectPermission.VIEW, detail="无权查看复核记录"
    )
    rows = (
        await db.execute(
            select(FindingReview, User.full_name, User.email)
            .outerjoin(User, FindingReview.reviewer_id == User.id)
            .where(
                FindingReview.finding_kind == "audit_issue",
                FindingReview.finding_id == issue_id,
                FindingReview.task_id == task_id,
            )
            .order_by(FindingReview.created_at.asc(), FindingReview.id.asc())
        )
    ).all()
    return [
        FindingReviewSchema(
            id=review.id,
            finding_kind=review.finding_kind,
            finding_id=review.finding_id,
            task_id=review.task_id,
            project_id=review.project_id,
            reviewer_id=review.reviewer_id,
            reviewer_name=full_name or email,
            from_status=review.from_status,
            to_status=review.to_status,
            note=review.note,
            created_at=review.created_at,
        )
        for review, full_name, email in rows
    ]


async def _load_task_report(
    id: str,
    db: AsyncSession,
    current_user: User,
) -> tuple[dict[str, Any], list[dict[str, Any]], str]:
    # 获取任务
    result = await db.execute(
        select(AuditTask).options(selectinload(AuditTask.project)).where(AuditTask.id == id)
    )
    task = result.scalars().first()
    if not task:
        raise HTTPException(status_code=404, detail="任务不存在")

    await require_project_permission(
        db, task.project_id, current_user, ProjectPermission.VIEW, detail="无权导出此任务报告"
    )

    # 获取问题列表
    issues_result = await db.execute(
        select(AuditIssue)
        .where(AuditIssue.task_id == id)
        .order_by(AuditIssue.severity.desc(), AuditIssue.created_at.desc())
    )
    issues = issues_result.scalars().all()

    # 转换为字典
    task_dict = {
        "id": task.id,
        "status": task.status,
        "branch_name": task.branch_name,
        "commit_sha": task.commit_sha,
        "diff_base": task.diff_base,
        "provenance": task.provenance,
        "total_files": task.total_files,
        "scanned_files": task.scanned_files,
        "total_lines": task.total_lines,
        "issues_count": task.issues_count,
        "quality_score": task.quality_score,
        "created_at": task.created_at.isoformat() if task.created_at else None,
        "completed_at": task.completed_at.isoformat() if task.completed_at else None,
    }

    issues_list = [
        {
            "title": issue.title,
            "message": issue.message,
            "description": issue.description,
            "severity": issue.severity,
            "issue_type": issue.issue_type,
            "status": issue.status,
            "file_path": issue.file_path,
            "line_number": issue.line_number,
            "line_end": issue.line_end,
            "column_number": issue.column_number,
            "code_snippet": issue.code_snippet,
            "suggestion": issue.suggestion,
            "fix_code": issue.fix_code,
            "counter_evidence": issue.counter_evidence,
            "grounding_status": issue.grounding_status,
            "ai_explanation": issue.ai_explanation,
        }
        for issue in issues
    ]

    project_name = task.project.name if task.project else "Unknown Project"
    return task_dict, issues_list, project_name


@router.get(
    "/{id}/report/markdown",
    response_class=Response,
    responses={200: {"content": {"text/markdown": {}}}},
)
async def export_task_report_markdown(
    id: str,
    locale: str = "zh",
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Response:
    task, issues, project = await _load_task_report(id, db, current_user)
    md_content = ReportGenerator.generate_task_markdown_report(task, issues, project, locale=locale)
    filename = f"audit-report-{id[:8]}.md"
    # Imported task IDs can contain characters which cannot go in a quoted HTTP header.
    encoded_filename = quote(filename, safe="")
    disposition = (
        f'attachment; filename="{filename}"'
        if encoded_filename == filename
        else f"attachment; filename*=UTF-8''{encoded_filename}"
    )
    return Response(
        content=md_content.encode("utf-8"),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": disposition},
    )


@router.get("/{id}/report/pdf")
async def export_task_report_pdf(
    id: str,
    locale: str = "zh",
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """Export task audit report as PDF."""
    task_dict, issues_list, project_name = await _load_task_report(id, db, current_user)
    pdf_bytes = ReportGenerator.generate_task_report(
        task_dict, issues_list, project_name, locale=locale
    )

    # 返回 PDF 文件
    filename = f"audit-report-{id[:8]}-{datetime.now(UTC).strftime('%Y%m%d')}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": _sarif_content_disposition(filename)},
    )


@router.get(
    "/{task_id}/report/html",
    response_class=HTMLResponse,
    responses={200: {"content": {"text/html": {}}}},
)
async def export_task_report_html(
    task_id: str,
    locale: str = "zh",
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> HTMLResponse:
    """Export task audit report as a self-contained offline interactive HTML file."""
    from app.services.html_report_generator import (
        HTML_REPORT_CSP,
        generate_interactive_html_report,
    )

    task_dict, issues_list, project_name = await _load_task_report(task_id, db, current_user)
    html_doc = generate_interactive_html_report(
        {**task_dict, "project_name": project_name},
        issues_list,
        locale=locale,
    )
    filename = f"shadowlens-report-{task_id[:8]}.html"
    return HTMLResponse(
        content=html_doc,
        headers={
            "Content-Disposition": _sarif_content_disposition(filename),
            "Content-Security-Policy": HTML_REPORT_CSP,
            "X-Content-Type-Options": "nosniff",
        },
    )


def _sarif_content_disposition(filename: str) -> str:
    encoded_filename = quote(filename, safe="")
    if encoded_filename == filename:
        return f'attachment; filename="{filename}"'
    return f"attachment; filename*=UTF-8''{encoded_filename}"


@router.get("/{task_id}/diff")
async def get_task_diff(
    task_id: str,
    baseline_task_id: str | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Compare a task's findings against an explicit or latest previous completed baseline."""
    task = await db.get(AuditTask, task_id)
    if not task:
        raise HTTPException(status_code=404, detail="任务不存在")
    await require_project_permission(
        db, task.project_id, current_user, ProjectPermission.VIEW, detail="无权查看此任务"
    )

    if baseline_task_id is not None:
        baseline_task = await db.get(AuditTask, baseline_task_id)
        if not baseline_task or baseline_task.project_id != task.project_id:
            raise HTTPException(status_code=404, detail="基线任务不存在")
    else:
        baseline_stmt = select(AuditTask).where(
            AuditTask.project_id == task.project_id,
            AuditTask.status == "completed",
            AuditTask.id != task.id,
        )
        if task.created_at is not None:
            baseline_stmt = baseline_stmt.where(AuditTask.created_at <= task.created_at)
        baseline_stmt = baseline_stmt.order_by(
            AuditTask.created_at.desc(), AuditTask.id.desc()
        ).limit(1)
        baseline_task = (await db.execute(baseline_stmt)).scalars().first()

    current_issues = (
        (await db.execute(select(AuditIssue).where(AuditIssue.task_id == task.id))).scalars().all()
    )
    baseline_issues = (
        (await db.execute(select(AuditIssue).where(AuditIssue.task_id == baseline_task.id)))
        .scalars()
        .all()
        if baseline_task is not None
        else []
    )
    return compute_task_diff(
        [normalize_audit_issue(item) for item in baseline_issues],
        [normalize_audit_issue(item) for item in current_issues],
        baseline_task_id=baseline_task.id if baseline_task is not None else None,
        current_task_id=task.id,
    )


@router.get(
    "/{task_id}/export/sarif",
    responses={200: {"content": {"application/sarif+json": {}}}},
)
async def export_task_sarif_report(
    task_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> JSONResponse:
    """Export task audit issues as a redacted SARIF 2.1.0 document."""
    task = await db.get(AuditTask, task_id)
    if not task:
        raise HTTPException(status_code=404, detail="任务不存在")
    await require_project_permission(
        db, task.project_id, current_user, ProjectPermission.VIEW, detail="无权导出此任务报告"
    )
    issues = (
        (
            await db.execute(
                select(AuditIssue)
                .where(AuditIssue.task_id == task.id)
                .order_by(AuditIssue.severity.desc(), AuditIssue.created_at.desc())
            )
        )
        .scalars()
        .all()
    )
    filename = f"shadowlens-audit-{task.id}.sarif"
    return JSONResponse(
        content=export_task_sarif(task, issues, kind="audit"),
        media_type="application/sarif+json",
        headers={"Content-Disposition": _sarif_content_disposition(filename)},
    )
