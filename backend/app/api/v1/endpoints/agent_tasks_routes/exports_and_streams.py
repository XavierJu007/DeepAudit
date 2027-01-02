"""Slices, signals, blackboard, agent tree, SSE event streams, checkpoints, SARIF, and report routes."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, cast
from urllib.parse import quote
from uuid import uuid4

from fastapi import Depends, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from sqlalchemy import Select, case, func, select, true, tuple_
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer

from app.api import deps
from app.db.session import async_session_factory, get_db
from app.models.agent_task import (
    AgentCheckpoint,
    AgentEvent,
    AgentFinding,
    AgentTask,
    AgentTreeNode,
    AuditBlackboardNote,
    AuditSastSignal,
    AuditSlice,
    CriticVerdict,
)
from app.models.project import Project
from app.models.user import User
from app.services.audit_engine.persistence import (
    _TERMINAL_EVENTS,
    build_json_report,
    build_markdown_report,
    extract_domain_hotspots,
    get_task_bus,
    normalize_audit_domain,
    runtime_event_to_sse_dict,
    stream_activity_log,
)
from app.services.audit_engine.workspace_loader import cleanup_workspace
from app.services.finding_diff import compute_finding_fingerprint
from app.services.sarif_export import export_task_sarif
from app.services.suppression_store import get_active_suppression_map
from app.utils.redaction import redact_log_value, redact_secrets

from . import _at_attr
from .findings_and_diff import (
    _filter_findings_preserving_suppressed,
    _non_rejected_agent_findings_stmt,
    _sarif_content_disposition,
)
from .lifecycle import (
    _EVENT_REPLAY_BATCH_SIZE,
    _TERMINAL_TASK_STATUSES,
    AgentEventResponse,
    AgentTreeResponse,
    CheckpointDetailResponse,
    CheckpointResponse,
    TaskSummaryResponse,
    _build_tree_response,
    _get_authorized_task,
    _get_project_root,
    _serialize_event,
    _serialize_finding,
    _stage_task_workspace,
    logger,
)


async def list_agent_slices(
    task_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    await _at_attr("_get_authorized_task", _get_authorized_task)(db, task_id, current_user)
    status_rank = case(
        (AuditSlice.status == "running", 1),
        (AuditSlice.status == "completed", 2),
        (AuditSlice.status == "pending", 3),
        (AuditSlice.status == "failed", 4),
        (AuditSlice.status == "skipped_budget", 5),
        (AuditSlice.status == "skipped_scope", 6),
        else_=7,
    )
    prio_rank = case(
        (AuditSlice.priority == "P0", 1),
        (AuditSlice.priority == "P1", 2),
        (AuditSlice.priority == "P2", 3),
        else_=4,
    )
    rows = (
        (
            await db.execute(
                select(AuditSlice)
                .where(AuditSlice.task_id == task_id)
                .order_by(status_rank, prio_rank, AuditSlice.created_at.asc())
            )
        )
        .scalars()
        .all()
    )
    return rows


async def list_agent_signals(
    task_id: str,
    tool_name: str | None = None,
    triage_status: str | None = None,
    severity: str | None = None,
    skip: int = Query(0, ge=0),
    limit: int = Query(200, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    await _at_attr("_get_authorized_task", _get_authorized_task)(db, task_id, current_user)
    stmt = select(AuditSastSignal).where(AuditSastSignal.task_id == task_id)
    if tool_name:
        stmt = stmt.where(AuditSastSignal.tool_name == tool_name)
    if triage_status:
        stmt = stmt.where(AuditSastSignal.triage_status == triage_status)
    if severity:
        stmt = stmt.where(func.lower(AuditSastSignal.severity) == severity.lower())
    stmt = (
        stmt.order_by(AuditSastSignal.created_at.asc(), AuditSastSignal.id.asc())
        .offset(skip)
        .limit(limit)
    )
    return (await db.execute(stmt)).scalars().all()


async def list_agent_blackboard(
    task_id: str,
    note_type: str | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    await _at_attr("_get_authorized_task", _get_authorized_task)(db, task_id, current_user)
    stmt = select(AuditBlackboardNote).where(AuditBlackboardNote.task_id == task_id)
    if note_type:
        stmt = stmt.where(AuditBlackboardNote.note_type == note_type)
    stmt = stmt.order_by(AuditBlackboardNote.created_at.asc())
    return (await db.execute(stmt)).scalars().all()


async def get_agent_tree(
    task_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> AgentTreeResponse:
    await _at_attr("_get_authorized_task", _get_authorized_task)(db, task_id, current_user)
    rows = (
        (
            await db.execute(
                select(AgentTreeNode)
                .where(AgentTreeNode.task_id == task_id)
                .order_by(AgentTreeNode.depth.asc(), AgentTreeNode.created_at.asc())
            )
        )
        .scalars()
        .all()
    )
    return cast(
        AgentTreeResponse, _at_attr("_build_tree_response", _build_tree_response)(task_id, rows)
    )


async def list_agent_events(
    task_id: str,
    response: Response,
    after_sequence: int = Query(0, ge=0),
    before_sequence: int | None = Query(None, ge=1),
    limit: int = Query(500, ge=1, le=1000),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> list[AgentEventResponse]:
    await _at_attr("_get_authorized_task", _get_authorized_task)(db, task_id, current_user)
    task_events = AgentEvent.task_id == task_id
    total = await db.scalar(select(func.count()).select_from(AgentEvent).where(task_events))
    response.headers["X-Total-Count"] = str(total)
    history = select(AgentEvent).where(task_events)
    if before_sequence is not None and after_sequence == 0:
        page = history.where(AgentEvent.sequence < before_sequence).order_by(
            AgentEvent.sequence.desc(), AgentEvent.id.desc()
        )
        rows = (await db.scalars(page.limit(limit))).all()
        return [_at_attr("_serialize_event", _serialize_event)(row) for row in reversed(rows)]
    page = history.where(AgentEvent.sequence > after_sequence).order_by(AgentEvent.sequence.asc())
    return [
        _at_attr("_serialize_event", _serialize_event)(row)
        for row in await db.scalars(page.limit(limit))
    ]


async def export_agent_events(
    task_id: str,
    format: Literal["json", "markdown"] = Query("json"),
    agent_id: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> StreamingResponse:
    task, _ = await _at_attr("_get_authorized_task", _get_authorized_task)(
        db, task_id, current_user
    )
    extension, media_type = (
        ("json", "application/json") if format == "json" else ("md", "text/markdown")
    )
    filename = f"deepaudit-activity-log-{quote(task.id[:8], safe='')}.{extension}"
    return StreamingResponse(
        _at_attr("stream_activity_log", stream_activity_log)(db, task, format, agent_id),
        media_type=f"{media_type}; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


async def _replay_event_history(
    history: Select[tuple[AgentEvent]], end_seq: int, end_id: str
) -> AsyncIterator[AgentEvent]:
    event_key = tuple_(AgentEvent.sequence, AgentEvent.id)
    page_query = (
        history.where(event_key <= (end_seq, end_id))
        .order_by(AgentEvent.sequence, AgentEvent.id)
        .limit(_at_attr("_EVENT_REPLAY_BATCH_SIZE", _EVENT_REPLAY_BATCH_SIZE))
    )
    query = page_query
    while True:
        async with _at_attr("async_session_factory", async_session_factory)() as db:
            page = (await db.scalars(query)).all()
        for event in page:
            yield event
        if (
            len(page) < _at_attr("_EVENT_REPLAY_BATCH_SIZE", _EVENT_REPLAY_BATCH_SIZE)
            or page[-1].id == end_id
        ):
            return
        last = page[-1]
        query = page_query.where(event_key > (last.sequence, last.id))


async def stream_agent_events(
    task_id: str,
    after_sequence: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> StreamingResponse:
    async with db:
        await _at_attr("_get_authorized_task", _get_authorized_task)(db, task_id, current_user)

    async def event_generator() -> AsyncIterator[str]:
        bus = _at_attr("get_task_bus", get_task_bus)(task_id)
        queue = bus.subscribe() if bus else None
        try:
            history = select(AgentEvent).where(
                AgentEvent.task_id == task_id, AgentEvent.sequence > after_sequence
            )
            latest = (
                history.with_only_columns(AgentEvent.sequence, AgentEvent.id)
                .order_by(AgentEvent.sequence.desc(), AgentEvent.id.desc())
                .limit(1)
                .subquery()
            )
            async with _at_attr("async_session_factory", async_session_factory)() as replay:
                snapshot = (
                    await replay.execute(
                        select(AgentTask.status, latest.c.sequence, latest.c.id)
                        .outerjoin_from(AgentTask, latest, true())
                        .where(AgentTask.id == task_id)
                    )
                ).one_or_none()
            if snapshot is None:
                return
            initial_status, end_seq, end_id = snapshot
            last_seq = after_sequence
            if end_seq is not None:
                async for event in _at_attr("_replay_event_history", _replay_event_history)(
                    history, end_seq, end_id
                ):
                    last_seq = event.sequence
                    terminal = event.event_type in _at_attr("_TERMINAL_EVENTS", _TERMINAL_EVENTS)
                    if terminal and (
                        initial_status
                        not in _at_attr("_TERMINAL_TASK_STATUSES", _TERMINAL_TASK_STATUSES)
                        or event.id != end_id
                    ):
                        continue
                    data = _at_attr("_serialize_event", _serialize_event)(event).model_dump_json()
                    yield f"id: {last_seq}\nevent: {event.event_type}\ndata: {data}\n\n"
                    if terminal:
                        return
            if initial_status in _at_attr("_TERMINAL_TASK_STATUSES", _TERMINAL_TASK_STATUSES):
                end_frame = {
                    "id": f"{task_id}-end",
                    "task_id": task_id,
                    "event_type": "task_end",
                    "type": "task_end",
                    "status": initial_status,
                    "sequence": last_seq,
                    "timestamp": datetime.now(UTC).isoformat(),
                }
                yield f"event: task_end\ndata: {_at_attr('json', json).dumps(end_frame, ensure_ascii=False)}\n\n"
                return
            if queue is None:
                return
            while True:
                try:
                    ev = await _at_attr("asyncio", asyncio).wait_for(queue.get(), timeout=15.0)
                except TimeoutError:
                    hb = {
                        "event_type": "heartbeat",
                        "type": "heartbeat",
                        "task_id": task_id,
                        "timestamp": datetime.now(UTC).isoformat(),
                    }
                    yield f"event: heartbeat\ndata: {_at_attr('json', json).dumps(hb)}\n\n"
                    if _at_attr("get_task_bus", get_task_bus)(task_id) is None:
                        return
                    continue
                if ev.sequence and ev.sequence <= last_seq:
                    continue
                frame = _at_attr("runtime_event_to_sse_dict", runtime_event_to_sse_dict)(ev)
                last_seq = max(last_seq, int(frame.get("sequence") or 0))
                yield f"id: {last_seq}\nevent: {frame['event_type']}\ndata: {_at_attr('json', json).dumps(frame, ensure_ascii=False)}\n\n"
                if frame["event_type"] in _at_attr("_TERMINAL_EVENTS", _TERMINAL_EVENTS):
                    return
        finally:
            if queue is not None:
                bus.unsubscribe(queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


async def get_agent_task_summary(
    task_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> TaskSummaryResponse:
    task, _ = await _at_attr("_get_authorized_task", _get_authorized_task)(
        db, task_id, current_user
    )
    findings = (
        (await db.execute(select(AgentFinding).where(AgentFinding.task_id == task_id)))
        .scalars()
        .all()
    )
    active = [f for f in findings if f.critic_verdict != CriticVerdict.REJECTED_FP]
    vuln_types: dict[str, dict[str, int]] = {}
    for f in active:
        bucket = vuln_types.setdefault(f.vulnerability_type, {"total": 0, "verified": 0})
        bucket["total"] += 1
        if f.is_verified:
            bucket["verified"] += 1
    duration = (
        (task.completed_at - task.started_at).total_seconds()
        if task.completed_at and task.started_at
        else None
    )
    plan = task.audit_plan if isinstance(task.audit_plan, dict) else {}
    domain_hotspots = _at_attr("extract_domain_hotspots", extract_domain_hotspots)(task)
    return TaskSummaryResponse(
        task_id=task.id,
        status=task.status,
        audit_domain=_at_attr("normalize_audit_domain", normalize_audit_domain)(
            plan.get("audit_domain")
        ),
        progress_percentage=task.progress_percentage,
        security_score=float(task.security_score or 0.0),
        quality_score=float(task.quality_score or 0.0),
        statistics={
            "total_files": task.total_files or 0,
            "indexed_files": task.indexed_files or 0,
            "analyzed_files": task.analyzed_files or 0,
            "files_with_findings": task.files_with_findings or 0,
            "total_chunks": task.total_chunks or 0,
            "findings_count": len(active),
            "verified_count": sum(1 for f in active if f.is_verified),
            "false_positive_count": task.false_positive_count or 0,
        },
        severity_distribution={
            "critical": sum(1 for f in active if (f.severity or "").lower() == "critical"),
            "high": sum(1 for f in active if (f.severity or "").lower() == "high"),
            "medium": sum(1 for f in active if (f.severity or "").lower() == "medium"),
            "low": sum(1 for f in active if (f.severity or "").lower() == "low"),
        },
        vulnerability_types=vuln_types,
        duration_seconds=duration,
        quality_hotspots=domain_hotspots.get("quality_hotspots"),
        performance_hotspots=domain_hotspots.get("performance_hotspots"),
    )


async def list_agent_checkpoints(
    task_id: str,
    agent_id: str | None = None,
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> list[CheckpointResponse]:
    await _at_attr("_get_authorized_task", _get_authorized_task)(db, task_id, current_user)
    stmt = (
        select(_at_attr("AgentCheckpoint", AgentCheckpoint))
        .options(
            defer(_at_attr("AgentCheckpoint", AgentCheckpoint).state_data),
            defer(_at_attr("AgentCheckpoint", AgentCheckpoint).checkpoint_metadata),
        )
        .where(_at_attr("AgentCheckpoint", AgentCheckpoint).task_id == task_id)
    )
    if agent_id:
        stmt = stmt.where(_at_attr("AgentCheckpoint", AgentCheckpoint).agent_id == agent_id)
    stmt = stmt.order_by(
        _at_attr("AgentCheckpoint", AgentCheckpoint).created_at.desc(),
        _at_attr("AgentCheckpoint", AgentCheckpoint).id.desc(),
    ).limit(limit)
    rows = (await db.execute(stmt)).scalars().all()
    return [
        CheckpointResponse(
            id=r.id,
            agent_id=r.agent_id,
            agent_name=r.agent_name,
            agent_type=r.agent_type,
            iteration=r.iteration or 0,
            status=r.status,
            total_tokens=r.total_tokens or 0,
            tool_calls=r.tool_calls or 0,
            findings_count=r.findings_count or 0,
            checkpoint_type=r.checkpoint_type or "auto",
            checkpoint_name=r.checkpoint_name,
            created_at=r.created_at,
        )
        for r in rows
    ]


async def get_agent_checkpoint(
    task_id: str,
    checkpoint_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> CheckpointDetailResponse:
    await _at_attr("_get_authorized_task", _get_authorized_task)(db, task_id, current_user)
    row = await db.get(_at_attr("AgentCheckpoint", AgentCheckpoint), checkpoint_id)
    if row is None or row.task_id != task_id:
        raise HTTPException(status_code=404, detail="检查点不存在")
    try:
        state_data = _at_attr("json", json).loads(row.state_data) if row.state_data else {}
    except Exception:
        state_data = {"raw": row.state_data}
    safe_state = _at_attr("redact_log_value", redact_log_value)(
        state_data if isinstance(state_data, dict) else {"value": state_data}
    )
    safe_metadata = (
        _at_attr("redact_log_value", redact_log_value)(row.checkpoint_metadata)
        if row.checkpoint_metadata is not None
        else None
    )
    return CheckpointDetailResponse(
        id=row.id,
        task_id=row.task_id,
        agent_id=row.agent_id,
        agent_name=row.agent_name,
        agent_type=row.agent_type,
        parent_agent_id=row.parent_agent_id,
        iteration=row.iteration or 0,
        status=row.status,
        total_tokens=row.total_tokens or 0,
        tool_calls=row.tool_calls or 0,
        findings_count=row.findings_count or 0,
        checkpoint_type=row.checkpoint_type or "auto",
        checkpoint_name=row.checkpoint_name,
        created_at=row.created_at,
        state_data=safe_state,
        metadata=safe_metadata,
    )


async def export_agent_task_sarif(
    task_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> JSONResponse:
    """Export active (non-rejected/non-FP) agent findings as redacted SARIF 2.1.0."""
    task, _ = await _at_attr("_get_authorized_task", _get_authorized_task)(
        db, task_id, current_user
    )
    sev_rank = case(
        (func.lower(AgentFinding.severity) == "critical", 1),
        (func.lower(AgentFinding.severity) == "high", 2),
        (func.lower(AgentFinding.severity) == "medium", 3),
        (func.lower(AgentFinding.severity) == "low", 4),
        else_=5,
    )
    suppressed_map = _at_attr("get_active_suppression_map", get_active_suppression_map)(
        task.project_id
    )
    findings = _at_attr(
        "_filter_findings_preserving_suppressed", _filter_findings_preserving_suppressed
    )(
        (
            await db.execute(
                _at_attr("_non_rejected_agent_findings_stmt", _non_rejected_agent_findings_stmt)(
                    task.id
                ).order_by(sev_rank, AgentFinding.created_at.desc())
            )
        )
        .scalars()
        .all(),
        suppressed_map,
    )
    filename = f"shadowlens-agent-{task.id}.sarif"
    return JSONResponse(
        content=_at_attr("export_task_sarif", export_task_sarif)(
            task, findings, kind="agent", suppressed_map=suppressed_map
        ),
        media_type="application/sarif+json",
        headers={
            "Content-Disposition": _at_attr(
                "_sarif_content_disposition", _sarif_content_disposition
            )(filename)
        },
    )


def _partition_report_finding_dicts(
    findings: Sequence[AgentFinding], suppressed_map: Mapping[str, Mapping[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split non-rejected findings into active and live-suppressed report dicts."""
    active_dicts: list[dict[str, Any]] = []
    suppressed_dicts: list[dict[str, Any]] = []
    for finding in findings:
        if finding.critic_verdict == CriticVerdict.REJECTED_FP:
            continue
        fp = _at_attr("compute_finding_fingerprint", compute_finding_fingerprint)(
            {
                "file_path": finding.file_path,
                "vulnerability_type": finding.vulnerability_type,
                "cwe_id": finding.cwe_id,
                "code_snippet": finding.code_snippet,
                "title": finding.title,
                "description": finding.description,
            }
        )
        item = _at_attr("_serialize_finding", _serialize_finding)(finding).model_dump()
        item["fingerprint"] = fp
        item["fix_diff"] = finding.fix_code
        item["verification_result"] = finding.verification_result
        matched_rule = suppressed_map.get(fp)
        if matched_rule is None:
            item["suppressed"] = False
            item["suppression_rule"] = None
            active_dicts.append(item)
            continue
        sup_rule = {
            **dict(matched_rule),
            "status": matched_rule.get("status") or item.get("status") or "suppressed",
            "reason": matched_rule.get("reason") or "",
            "expires_at": matched_rule.get("expires_at") or "",
        }
        item["suppressed"] = True
        item["suppression_rule"] = sup_rule
        meta = (
            dict(item["finding_metadata"]) if isinstance(item.get("finding_metadata"), dict) else {}
        )
        meta["suppression"] = {"active": True, **sup_rule}
        item["finding_metadata"] = meta
        suppressed_dicts.append(item)
    return (active_dicts, suppressed_dicts)


def _run_git_apply(cwd: Path, patch_text: str, *, check_only: bool = False) -> bool:
    """Run ``git apply`` with isolated git config; return True only on exit code 0."""
    import os
    import shutil
    import subprocess
    import tempfile

    git_bin = shutil.which("git")
    if not git_bin:
        logger.warning("git executable not found in PATH; skipping git apply")
        return False
    with tempfile.NamedTemporaryFile("w", suffix=".patch", encoding="utf-8", delete=False) as tf:
        tf.write(patch_text if patch_text.endswith("\n") else patch_text + "\n")
        patch_path = tf.name
    try:
        args = [git_bin, "apply"]
        if check_only:
            args.append("--check")
        args.extend(["--whitespace=nowarn", patch_path])
        proc = subprocess.run(
            args,
            cwd=str(cwd),
            env={
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            },
            shell=False,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return proc.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False
    finally:
        try:
            os.unlink(patch_path)
        except OSError:
            pass


def _passes_strict_git_apply_check(root: Path, patch_text: str) -> bool:
    """Return True only when patch_text applies cleanly under strict git apply (exact line offsets/context)."""
    try:
        resolved = root.resolve(strict=True)
    except OSError:
        return False
    return _run_git_apply(resolved, patch_text, check_only=True)


def _reanchor_patch_to_workspace(workspace_root: Path, clean_patch: str) -> str | None:
    """Ensure clean_patch passes strict ``git apply --check`` against workspace_root, re-anchoring offsets if needed."""
    import shutil
    import tempfile

    from app.services.audit_engine.patch_auto_verifier import (
        _build_exact_workspace_diff,
        _collect_modified_rel_paths,
        _try_fuzzy_unified_diff_apply,
    )
    from app.services.patch_verification_service import _safe_resolve_under_root

    if _passes_strict_git_apply_check(workspace_root, clean_patch):
        return clean_patch
    rel_paths = _collect_modified_rel_paths(clean_patch)
    if not rel_paths:
        return None
    try:
        src_root = workspace_root.resolve(strict=True)
    except OSError:
        return None
    with tempfile.TemporaryDirectory(prefix="shadowlens-bundle-reanchor-") as td:
        tmp_copy = Path(td).resolve(strict=True)
        for rel in rel_paths:
            try:
                src_file = _safe_resolve_under_root(src_root, rel)
                dst_file = _safe_resolve_under_root(tmp_copy, rel)
            except ValueError:
                return None
            if not src_file.is_file():
                continue
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, dst_file)
        ok, _msg = _try_fuzzy_unified_diff_apply(tmp_copy, clean_patch)
        if not ok:
            return None
        reanchored = _build_exact_workspace_diff(src_root, tmp_copy, clean_patch)
        if reanchored and _passes_strict_git_apply_check(src_root, reanchored):
            return reanchored
    return None


def _build_bundle_patch_text(
    active_dicts: Sequence[Mapping[str, Any]],
    *,
    repo_stats: Mapping[str, Any] | None = None,
    workspace_root: Path | None = None,
) -> str:
    """Canonicalize, validate, optionally re-anchor to workspace, and merge non-conflicting unified diffs."""
    import shutil
    import tempfile

    from app.services.audit_engine.patch_auto_verifier import _collect_modified_rel_paths
    from app.services.html_report_generator import (
        _build_patch_verification_index,
        extract_patch_status,
    )
    from app.services.patch_verification_service import (
        _safe_resolve_under_root,
        build_unified_patch_bundle,
        canonicalize_unified_diff_hunks,
    )

    pv_by_id = _build_patch_verification_index(repo_stats)
    check_workspace = workspace_root is not None and Path(workspace_root).is_dir()
    valid_entries: list[tuple[str, str, str]] = []
    has_patch_status = False
    cumulative_root_cm = (
        tempfile.TemporaryDirectory(prefix="shadowlens-bundle-cumulative-")
        if check_workspace
        else None
    )
    cumulative_root = Path(cumulative_root_cm.name).resolve() if cumulative_root_cm else None
    copied_rels: set[str] = set()
    try:
        for item in active_dicts:
            raw_patch = item.get("fix_diff") or item.get("fix_code")
            if not isinstance(raw_patch, str) or not raw_patch.strip():
                continue
            fid = str(item.get("finding_id") or item.get("id") or "finding").strip() or "finding"
            try:
                clean_patch = canonicalize_unified_diff_hunks(raw_patch)
                build_unified_patch_bundle([(fid, clean_patch)])
            except ValueError:
                continue
            if check_workspace:
                assert workspace_root is not None and cumulative_root is not None
                reanchored = _at_attr("_reanchor_patch_to_workspace", _reanchor_patch_to_workspace)(
                    Path(workspace_root), clean_patch
                )
                if reanchored is None:
                    continue
                # Ensure cumulative applicability so 07_fixes.patch passes `git apply --check`.
                src_root = Path(workspace_root).resolve(strict=True)
                rel_paths = _collect_modified_rel_paths(reanchored)
                can_stage = True
                for rel in rel_paths:
                    if rel in copied_rels:
                        continue
                    try:
                        src_file = _safe_resolve_under_root(src_root, rel)
                        dst_file = _safe_resolve_under_root(cumulative_root, rel)
                    except ValueError:
                        can_stage = False
                        break
                    if src_file.is_file():
                        dst_file.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(src_file, dst_file)
                        copied_rels.add(rel)
                if not can_stage or not _passes_strict_git_apply_check(cumulative_root, reanchored):
                    continue
                if not _run_git_apply(cumulative_root, reanchored, check_only=False):
                    continue
                clean_patch = reanchored
            status = extract_patch_status(item, pv_by_id=pv_by_id)
            if status:
                has_patch_status = True
            valid_entries.append((fid, status, clean_patch))
    finally:
        if cumulative_root_cm is not None:
            cumulative_root_cm.cleanup()
    if not valid_entries:
        return ""
    if not has_patch_status:
        return build_unified_patch_bundle([(fid, patch) for fid, _, patch in valid_entries])
    verified_count = sum((1 for _, status, _ in valid_entries if status == "patch_verified"))
    unverified_count = len(valid_entries) - verified_count
    blocks: list[str] = []
    for fid, status, patch in valid_entries:
        safe_id = str(fid).replace("\r", " ").replace("\n", " ").strip() or "finding"
        tag = (
            "verified (patch_verified)"
            if status == "patch_verified"
            else f"unverified ({status})"
            if status
            else "unverified (not_run)"
        )
        body = patch.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")
        blocks.append(f"# ShadowLens Finding: {safe_id} | Patch Status: {tag}\n{body}\n")
    header = f"# ShadowLens Unified Fixes Patch\n# Verified patches: {verified_count} | Unverified patches: {unverified_count}\n"
    return header + "\n" + "\n".join(blocks)


async def _build_bundle_workspace_artifacts(
    project: Project,
    task: AgentTask,
    current_user: User,
    active_dicts: Sequence[Mapping[str, Any]],
    repo_stats: Mapping[str, Any] | None,
) -> tuple[dict[str, Any] | None, str]:
    """Load the project workspace once to build SBOM and workspace-verified 07_fixes.patch."""
    if project.source_type != "zip" and (
        not (project.source_type == "repository" and project.repository_url)
    ):
        return (
            None,
            _at_attr("_build_bundle_patch_text", _build_bundle_patch_text)(
                active_dicts, repo_stats=repo_stats
            ),
        )
    from app.services.sbom_service import generate_cyclonedx_sbom

    workspace_id = f"bundle-artifacts-{uuid4().hex}"
    sbom_doc: dict[str, Any] | None = None
    patch_text = ""
    workspace_loaded = False
    try:
        loaded = (
            await _at_attr("_stage_task_workspace", _stage_task_workspace)(
                project, task, current_user, workspace_id
            )
            if project.source_type == "repository"
            else await _at_attr("_get_project_root", _get_project_root)(
                project, task.id, branch_name=task.branch_name, workspace_id=workspace_id
            )
        )
        workspace_path = Path(loaded[0] if isinstance(loaded, tuple) else loaded)
        workspace_loaded = True
        patch_text = await _at_attr("asyncio", asyncio).to_thread(
            _at_attr("_build_bundle_patch_text", _build_bundle_patch_text),
            active_dicts,
            repo_stats=repo_stats,
            workspace_root=workspace_path,
        )
        try:
            sbom_doc = await _at_attr("asyncio", asyncio).to_thread(
                generate_cyclonedx_sbom, workspace_path, project.name
            )
        except Exception as exc:
            logger.warning(
                "Omitting SBOM from deliverable bundle for task %s: %s",
                task.id,
                _at_attr("redact_secrets", redact_secrets)(str(exc)),
            )
        return (sbom_doc, patch_text)
    except Exception as exc:
        logger.warning(
            "Bundle workspace load failed for task %s: %s",
            task.id,
            _at_attr("redact_secrets", redact_secrets)(str(exc)),
        )
        if not workspace_loaded:
            patch_text = _at_attr("_build_bundle_patch_text", _build_bundle_patch_text)(
                active_dicts, repo_stats=repo_stats
            )
        return (None, patch_text)
    finally:
        await _at_attr("asyncio", asyncio).to_thread(
            _at_attr("cleanup_workspace", cleanup_workspace), workspace_id
        )


async def _try_build_bundle_sbom(
    project: Project, task: AgentTask, current_user: User
) -> dict[str, Any] | None:
    """Optionally attach a CycloneDX VEX SBOM when the project workspace loads cleanly."""
    if project.source_type != "zip" and (
        not (project.source_type == "repository" and project.repository_url)
    ):
        return None
    from app.services.sbom_service import generate_cyclonedx_sbom

    workspace_id = f"bundle-sbom-{uuid4().hex}"
    try:
        loaded = (
            await _at_attr("_stage_task_workspace", _stage_task_workspace)(
                project, task, current_user, workspace_id
            )
            if project.source_type == "repository"
            else await _at_attr("_get_project_root", _get_project_root)(
                project, task.id, branch_name=task.branch_name, workspace_id=workspace_id
            )
        )
        workspace_path = Path(loaded[0] if isinstance(loaded, tuple) else loaded)
        return cast(
            dict[str, Any] | None,
            await _at_attr("asyncio", asyncio).to_thread(
                generate_cyclonedx_sbom, workspace_path, project.name
            ),
        )
    except Exception as exc:
        logger.warning(
            "Omitting SBOM from deliverable bundle for task %s: %s",
            task.id,
            _at_attr("redact_secrets", redact_secrets)(str(exc)),
        )
        return None
    finally:
        await _at_attr("asyncio", asyncio).to_thread(
            _at_attr("cleanup_workspace", cleanup_workspace), workspace_id
        )


async def generate_audit_report(
    task_id: str,
    format: Literal["markdown", "json", "pdf", "html", "slides", "csv", "bundle"] = Query(
        "markdown"
    ),
    locale: str = "zh",
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    task, project = await _at_attr("_get_authorized_task", _get_authorized_task)(
        db, task_id, current_user
    )
    sev_rank = case(
        (func.lower(AgentFinding.severity) == "critical", 1),
        (func.lower(AgentFinding.severity) == "high", 2),
        (func.lower(AgentFinding.severity) == "medium", 3),
        (func.lower(AgentFinding.severity) == "low", 4),
        else_=5,
    )
    findings = (
        (
            await db.execute(
                select(AgentFinding)
                .where(AgentFinding.task_id == task_id)
                .order_by(sev_rank, AgentFinding.created_at.desc())
            )
        )
        .scalars()
        .all()
    )
    audit_domain = _at_attr("normalize_audit_domain", normalize_audit_domain)(
        (task.audit_plan or {}).get("audit_domain")
    )
    repo_stats = task.repo_stats if isinstance(task.repo_stats, dict) else None
    if format == "json":
        return _at_attr("build_json_report", build_json_report)(task, project.name, findings)
    if format == "markdown":
        markdown = _at_attr("build_markdown_report", build_markdown_report)(
            task, project.name, findings, locale=locale
        )
        filename = f"audit-report-{task.id[:8]}.md"
        return Response(
            content=markdown.encode("utf-8"),
            media_type="text/markdown; charset=utf-8",
            headers={
                "Content-Disposition": _at_attr(
                    "_sarif_content_disposition", _sarif_content_disposition
                )(filename)
            },
        )
    suppressed_map = _at_attr("get_active_suppression_map", get_active_suppression_map)(
        task.project_id
    )
    active_dicts, suppressed_dicts = _at_attr(
        "_partition_report_finding_dicts", _partition_report_finding_dicts
    )(findings, suppressed_map)
    task_payload: dict[str, Any] = {
        "id": task.id,
        "project_name": project.name,
        "engine_version": task.engine_version,
        "engine_mode": task.engine_mode,
        "audit_profile": task.audit_profile,
        "audit_domain": audit_domain,
        "status": task.status,
        "branch_name": task.branch_name,
        "commit_sha": task.commit_sha,
        "diff_base": task.diff_base,
        "provenance": task.provenance,
        "security_score": task.security_score,
        "quality_score": task.quality_score,
        "analyzed_files": task.analyzed_files,
        "total_files": task.total_files,
        "completed_at": task.completed_at,
        "started_at": task.started_at,
        "created_at": task.created_at,
    }
    if format == "html":
        from app.services.html_report_generator import (
            HTML_REPORT_CSP,
            generate_interactive_html_report,
        )

        html_doc = generate_interactive_html_report(
            task_payload,
            active_dicts,
            repo_stats=repo_stats,
            locale=locale,
            audit_domain=audit_domain,
            suppressed_findings=suppressed_dicts,
        )
        filename = f"shadowlens-report-{task.id[:8]}.html"
        return HTMLResponse(
            content=html_doc,
            headers={
                "Content-Disposition": _at_attr(
                    "_sarif_content_disposition", _sarif_content_disposition
                )(filename),
                "Content-Security-Policy": HTML_REPORT_CSP,
                "X-Content-Type-Options": "nosniff",
            },
        )
    if format == "pdf":
        from app.services.report_generator import ReportGenerator

        pdf_bytes = await _at_attr("asyncio", asyncio).to_thread(
            ReportGenerator.generate_agent_report,
            task_payload,
            active_dicts,
            project=project.name,
            locale=locale,
            audit_domain=audit_domain,
            suppressed_findings=suppressed_dicts,
            repo_stats=repo_stats,
        )
        filename = f"shadowlens-report-{task.id[:8]}.pdf"
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": _at_attr(
                    "_sarif_content_disposition", _sarif_content_disposition
                )(filename)
            },
        )
    if format == "slides":
        from app.services.executive_slide_generator import generate_executive_slides
        from app.services.html_report_generator import HTML_REPORT_CSP

        slides_html = generate_executive_slides(
            task_payload,
            active_dicts,
            suppressed_findings=suppressed_dicts,
            repo_stats=repo_stats,
            audit_domain=audit_domain,
            locale=locale,
        )
        filename = f"shadowlens-slides-{task.id[:8]}.html"
        return HTMLResponse(
            content=slides_html,
            headers={
                "Content-Disposition": _at_attr(
                    "_sarif_content_disposition", _sarif_content_disposition
                )(filename),
                "Content-Security-Policy": HTML_REPORT_CSP,
                "X-Content-Type-Options": "nosniff",
            },
        )
    if format == "csv":
        from app.services.deliverable_bundle import build_findings_csv

        csv_bytes = build_findings_csv(
            active_dicts, suppressed_findings=suppressed_dicts, locale=locale
        )
        filename = f"shadowlens-tracker-{task.id[:8]}.csv"
        return Response(
            content=csv_bytes,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": _at_attr(
                    "_sarif_content_disposition", _sarif_content_disposition
                )(filename)
            },
        )
    from app.services.deliverable_bundle import build_deliverable_zip
    from app.services.executive_slide_generator import generate_executive_slides
    from app.services.html_report_generator import generate_interactive_html_report
    from app.services.report_generator import ReportGenerator

    html_doc = generate_interactive_html_report(
        task_payload,
        active_dicts,
        repo_stats=repo_stats,
        locale=locale,
        audit_domain=audit_domain,
        suppressed_findings=suppressed_dicts,
    )
    slides_html = generate_executive_slides(
        task_payload,
        active_dicts,
        suppressed_findings=suppressed_dicts,
        repo_stats=repo_stats,
        audit_domain=audit_domain,
        locale=locale,
    )
    markdown_doc = _at_attr("build_markdown_report", build_markdown_report)(
        task, project.name, findings, locale=locale
    )
    sarif_findings = _at_attr(
        "_filter_findings_preserving_suppressed", _filter_findings_preserving_suppressed
    )([f for f in findings if f.critic_verdict != CriticVerdict.REJECTED_FP], suppressed_map)
    sarif_doc = _at_attr("export_task_sarif", export_task_sarif)(
        task, sarif_findings, kind="agent", suppressed_map=suppressed_map
    )
    bundle_pdf_bytes: bytes | None = None
    try:
        bundle_pdf_bytes = await _at_attr("asyncio", asyncio).to_thread(
            ReportGenerator.generate_agent_report,
            task_payload,
            active_dicts,
            project=project.name,
            locale=locale,
            audit_domain=audit_domain,
            suppressed_findings=suppressed_dicts,
            repo_stats=repo_stats,
        )
    except OSError as exc:
        logger.warning(
            "WeasyPrint native libraries unavailable; omitting PDF from bundle for task %s: %s",
            task.id,
            _at_attr("redact_secrets", redact_secrets)(str(exc)),
        )
    sbom_doc, patch_text = await _at_attr(
        "_build_bundle_workspace_artifacts", _build_bundle_workspace_artifacts
    )(project, task, current_user, active_dicts, repo_stats)
    zip_bytes = build_deliverable_zip(
        task=task_payload,
        project_name=project.name,
        active_findings=active_dicts,
        suppressed_findings=suppressed_dicts,
        repo_stats=repo_stats,
        audit_domain=audit_domain,
        locale=locale,
        html_doc=html_doc,
        pdf_bytes=bundle_pdf_bytes,
        slides_html=slides_html,
        markdown_doc=markdown_doc,
        sarif_doc=sarif_doc,
        patch_text=patch_text,
        sbom_doc=sbom_doc,
    )
    filename = f"shadowlens-deliverables-{task.id[:8]}.zip"
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={
            "Content-Disposition": _at_attr(
                "_sarif_content_disposition", _sarif_content_disposition
            )(filename)
        },
    )
