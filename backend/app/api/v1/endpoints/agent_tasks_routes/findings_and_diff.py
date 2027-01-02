"""Findings listing/localization/triage, security memory, reviews, and diff/regression routes."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, cast
from urllib.parse import quote

from fastapi import BackgroundTasks, Depends, HTTPException, Query, Request
from sqlalchemy import Select, case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.core.permissions import ProjectPermission, require_project_permission
from app.db.session import async_session_factory, get_db
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    CriticVerdict,
    FindingStatus,
    VerificationTier,
)
from app.models.finding_review import FindingReview
from app.models.user import User
from app.models.v31_intelligence import AuditRegressionSnapshot
from app.services.audit_engine.agents.prompts import normalize_output_language
from app.services.audit_engine.persistence import _load_user_config_bundle
from app.services.audit_engine.project_security_memory import (
    ProjectSecurityMemory,
    _clean_triage_text,
)
from app.services.audit_log_service import record_audit_event
from app.services.finding_diff import (
    compute_finding_fingerprint,
    compute_task_diff,
    normalize_agent_finding,
)
from app.services.finding_localization_service import localize_findings_with_llm
from app.services.fp_memory_service import (
    annotate_findings_with_fp_memory,
    build_fp_memory_fields,
)
from app.services.llm import LLMService
from app.services.nornelle_stream_hub import (
    nornelle_stream_hub,
    publish_nornelle_event_sync_or_async,
)
from app.services.suppression_store import (
    VALID_SUPPRESSION_STATUSES,
    get_active_suppression_map,
    upsert_suppression,
)
from app.utils.redaction import redact_secrets

from . import _at_attr
from .lifecycle import (
    _VALID_FINDING_STATUSES,
    AgentFindingResponse,
    FindingLocalizeRequest,
    FindingLocalizeResponse,
    FindingReviewResponse,
    FindingUpdateRequest,
    _finding_row_to_dict,
    _get_authorized_task,
    _serialize_finding,
    _task_tree_hash,
    logger,
)


async def list_agent_findings(task_id: str, severity: str | None=None, vulnerability_type: str | None=None, is_verified: bool | None=None, include_rejected: bool=False, include_suppressed: bool=True, verification_tier: str | None=None, critic_verdict: str | None=None, skip: int=Query(0, ge=0), limit: int=Query(200, ge=1, le=500), db: AsyncSession=Depends(get_db), current_user: User=Depends(deps.get_current_user)) -> list[AgentFindingResponse]:
    task, _ = await _at_attr('_get_authorized_task', _get_authorized_task)(db, task_id, current_user)
    active_suppression_map = _at_attr('get_active_suppression_map', get_active_suppression_map)(task.project_id)
    stmt = select(AgentFinding).where(AgentFinding.task_id == task_id)
    if not include_rejected and critic_verdict != CriticVerdict.REJECTED_FP:
        stmt = stmt.where(AgentFinding.critic_verdict.is_(None) | (AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP))
    if severity:
        stmt = stmt.where(func.lower(AgentFinding.severity) == severity.lower())
    if vulnerability_type:
        stmt = stmt.where(AgentFinding.vulnerability_type == vulnerability_type)
    if is_verified is not None:
        stmt = stmt.where(AgentFinding.is_verified == is_verified)
    if verification_tier:
        stmt = stmt.where(AgentFinding.verification_tier == verification_tier)
    if critic_verdict:
        stmt = stmt.where(AgentFinding.critic_verdict == critic_verdict)
    sev_rank = case((func.lower(AgentFinding.severity) == 'critical', 1), (func.lower(AgentFinding.severity) == 'high', 2), (func.lower(AgentFinding.severity) == 'medium', 3), (func.lower(AgentFinding.severity) == 'low', 4), else_=5)
    stmt = stmt.order_by(sev_rank, AgentFinding.created_at.desc(), AgentFinding.id.desc())
    rows: Sequence[AgentFinding]
    if not include_suppressed and active_suppression_map:
        all_rows = (await db.execute(stmt)).scalars().all()
        filtered = [row for row in all_rows if _at_attr('compute_finding_fingerprint', compute_finding_fingerprint)(row) not in active_suppression_map]
        rows = filtered[skip:skip + limit]
    else:
        rows = (await db.execute(stmt.offset(skip).limit(limit))).scalars().all()
    annotations = await _at_attr('annotate_findings_with_fp_memory', annotate_findings_with_fp_memory)(db, task.project_id, rows, current_tree_hash=_at_attr('_task_tree_hash', _task_tree_hash)(task))
    return [_at_attr('_serialize_finding', _serialize_finding)(r, annotations.get(r.id), active_suppression_map=active_suppression_map) for r in rows]


async def localize_agent_findings(task_id: str, body: FindingLocalizeRequest, http_request: Request, db: AsyncSession=Depends(get_db), current_user: User=Depends(deps.get_current_user)) -> FindingLocalizeResponse:
    task, _ = await _at_attr('_get_authorized_task', _get_authorized_task)(db, task_id, current_user, permission=_at_attr('ProjectPermission', ProjectPermission).TRIAGE)
    target_locale = _at_attr('normalize_output_language', normalize_output_language)(body.locale) or _at_attr('normalize_output_language', normalize_output_language)(http_request.headers.get('accept-language')) or 'zh-CN'
    stmt = select(AgentFinding).where(AgentFinding.task_id == task_id)
    if body.finding_ids:
        stmt = stmt.where(AgentFinding.id.in_(body.finding_ids))
    sev_rank = case((func.lower(AgentFinding.severity) == 'critical', 1), (func.lower(AgentFinding.severity) == 'high', 2), (func.lower(AgentFinding.severity) == 'medium', 3), (func.lower(AgentFinding.severity) == 'low', 4), else_=5)
    stmt = stmt.order_by(sev_rank, AgentFinding.created_at.desc(), AgentFinding.id.desc())
    rows = list((await db.execute(stmt)).scalars().all())
    if not rows:
        return FindingLocalizeResponse(locale=target_locale, translated_count=0, skipped_count=0, findings=[])
    user_bundle = await _at_attr('_load_user_config_bundle', _load_user_config_bundle)(_at_attr('async_session_factory', async_session_factory), current_user.id)
    try:
        llm_service = _at_attr('LLMService', LLMService)(user_config=user_bundle)
        translated_count, skipped_count = await _at_attr('localize_findings_with_llm', localize_findings_with_llm)(rows, llm_service, target_locale=target_locale, force=body.force)
    except Exception as exc:
        logger.warning('Failed to localize findings for task %s: %s', task_id, _at_attr('redact_secrets', redact_secrets)(str(exc)))
        raise HTTPException(status_code=400, detail='漏洞本地化翻译失败，请检查模型配置或稍后重试') from None
    if translated_count > 0:
        await db.commit()
        for row in rows:
            await db.refresh(row)
    annotations = await _at_attr('annotate_findings_with_fp_memory', annotate_findings_with_fp_memory)(db, task.project_id, rows, current_tree_hash=_at_attr('_task_tree_hash', _task_tree_hash)(task))
    return FindingLocalizeResponse(locale=target_locale, translated_count=translated_count, skipped_count=skipped_count, findings=[_at_attr('_serialize_finding', _serialize_finding)(r, annotations.get(r.id)) for r in rows])


async def get_agent_finding(task_id: str, finding_id: str, db: AsyncSession=Depends(get_db), current_user: User=Depends(deps.get_current_user)) -> AgentFindingResponse:
    task, _ = await _at_attr('_get_authorized_task', _get_authorized_task)(db, task_id, current_user)
    finding = await db.get(AgentFinding, finding_id)
    if finding is None or finding.task_id != task_id:
        raise HTTPException(status_code=404, detail='发现不存在')
    annotations = await _at_attr('annotate_findings_with_fp_memory', annotate_findings_with_fp_memory)(db, task.project_id, [finding], current_tree_hash=_at_attr('_task_tree_hash', _task_tree_hash)(task))
    return cast(AgentFindingResponse, _at_attr('_serialize_finding', _serialize_finding)(finding, annotations.get(finding.id), active_suppression_map=_at_attr('get_active_suppression_map', get_active_suppression_map)(task.project_id)))


async def update_agent_finding(task_id: str, finding_id: str, body: FindingUpdateRequest, background_tasks: BackgroundTasks, db: AsyncSession=Depends(get_db), current_user: User=Depends(deps.get_current_user)) -> AgentFindingResponse:
    task, _ = await _at_attr('_get_authorized_task', _get_authorized_task)(db, task_id, current_user, permission=_at_attr('ProjectPermission', ProjectPermission).TRIAGE)
    finding = await db.get(AgentFinding, finding_id)
    if finding is None or finding.task_id != task_id:
        raise HTTPException(status_code=404, detail='发现不存在')
    if body.status not in _at_attr('_VALID_FINDING_STATUSES', _VALID_FINDING_STATUSES):
        raise HTTPException(status_code=400, detail=f'无效的状态: {body.status}')
    previous_status = finding.status
    finding.status = body.status
    ext_source = _at_attr('_clean_triage_text', _clean_triage_text)(body.external_source, max_len=64).lower() or None if body.external_source else None
    if body.status in {FindingStatus.CONFIRMED, FindingStatus.VERIFIED}:
        finding.is_verified = True
        if finding.verified_at is None:
            finding.verified_at = datetime.now(UTC)
        if body.verification_tier == VerificationTier.TIER_A_LIVE_VERIFIED or (ext_source == 'nornelle' and body.verification_tier is None):
            finding.verification_tier = VerificationTier.TIER_A_LIVE_VERIFIED
            meta = dict(finding.finding_metadata) if isinstance(finding.finding_metadata, dict) else {}
            meta['verification_status'] = 'live_confirmed'
            finding.finding_metadata = meta
            vr = dict(finding.verification_result) if isinstance(finding.verification_result, dict) else {}
            vr['verification_status'] = 'live_confirmed'
            finding.verification_result = vr
        elif body.verification_tier is not None:
            finding.verification_tier = body.verification_tier
        if body.poc_code and body.poc_code.strip():
            finding.poc_code = _at_attr('redact_secrets', redact_secrets)(body.poc_code.strip())[:32000]
            finding.has_poc = True
        if body.poc_output and body.poc_output.strip():
            finding.poc_output = _at_attr('redact_secrets', redact_secrets)(body.poc_output.strip())[:32000]
    elif body.status in {FindingStatus.FALSE_POSITIVE, 'rejected_fp'}:
        finding.is_verified = False
    note = body.note.strip() if body.note and body.note.strip() else None
    clean_triage_reason = _at_attr('_clean_triage_text', _clean_triage_text)(body.triage_reason, max_len=200) if body.triage_reason is not None else None
    clean_triage_note = _at_attr('_clean_triage_text', _clean_triage_text)(body.triage_note, max_len=2000) if body.triage_note is not None else None
    if clean_triage_reason is not None or clean_triage_note is not None:
        meta = dict(finding.finding_metadata) if isinstance(finding.finding_metadata, dict) else {}
        if clean_triage_reason is not None:
            meta['triage_reason'] = clean_triage_reason
        if clean_triage_note is not None:
            meta['triage_note'] = clean_triage_note
        finding.finding_metadata = meta
    has_external_meta = bool(ext_source or (body.verifypack_id and body.verifypack_id.strip()) or (body.verifypack_summary and body.verifypack_summary.strip()))
    if has_external_meta:
        meta = dict(finding.finding_metadata) if isinstance(finding.finding_metadata, dict) else {}
        meta['external_verification'] = {'source': ext_source or 'external', 'verifypack_id': _at_attr('_clean_triage_text', _clean_triage_text)(body.verifypack_id or '', max_len=128) or None, 'summary': _at_attr('_clean_triage_text', _clean_triage_text)(_at_attr('redact_secrets', redact_secrets)(body.verifypack_summary or ''), max_len=2000) or None, 'verdict': body.status, 'verification_tier': finding.verification_tier, 'updated_at': datetime.now(UTC).isoformat()}
        finding.finding_metadata = meta
    project_id = task.project_id
    applied_rule: dict[str, Any] | None = None
    if body.apply_to_project_baseline and body.status in _at_attr('VALID_SUPPRESSION_STATUSES', VALID_SUPPRESSION_STATUSES):
        normalized = _at_attr('normalize_agent_finding', normalize_agent_finding)(finding)
        reason = body.suppression_reason if body.suppression_reason is not None else clean_triage_note or note or clean_triage_reason or ''
        try:
            applied_rule = _at_attr('upsert_suppression', upsert_suppression)(project_id, fingerprint=normalized['fingerprint'], status=body.status, reason=reason, expires_at=body.suppression_expires_at, created_by=current_user.id, finding_title=normalized['title'], file_path=normalized['file_path'], rule_type=str(normalized.get('category') or ''), issue_domain=normalized['issue_domain'])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)[:200]) from None
        meta = dict(finding.finding_metadata) if isinstance(finding.finding_metadata, dict) else {}
        meta['suppression'] = {'active': True, **applied_rule}
        finding.finding_metadata = meta
    tree_hash = _at_attr('_task_tree_hash', _task_tree_hash)(task)
    triage_verdict: str | None = None
    if body.status in {FindingStatus.CONFIRMED, FindingStatus.VERIFIED}:
        triage_verdict = 'confirmed'
    elif body.status in {FindingStatus.FALSE_POSITIVE, 'rejected_fp'}:
        triage_verdict = 'false_positive'
    if triage_verdict is not None:
        mem_note = clean_triage_note if clean_triage_note is not None else _at_attr('_clean_triage_text', _clean_triage_text)(note or '', max_len=2000)
        try:
            await _at_attr('asyncio', asyncio).to_thread(_at_attr('ProjectSecurityMemory', ProjectSecurityMemory)().record_triage_feedback, project_id, _at_attr('_finding_row_to_dict', _finding_row_to_dict)(finding), triage_verdict, triage_reason=clean_triage_reason or '', note=mem_note)
        except Exception as exc:
            logger.warning('Non-fatal triage memory write failure for project %s finding %s: %s', project_id, finding.id, _at_attr('redact_secrets', redact_secrets)(str(exc)))
    if body.status != previous_status or note or body.remember_fp:
        fp_fields = _at_attr('build_fp_memory_fields', build_fp_memory_fields)(finding_item=finding, to_status=finding.status, remember_fp=body.remember_fp, memory_days=body.memory_days, tree_hash=tree_hash)
        db.add(FindingReview(finding_kind='agent_finding', finding_id=finding.id, task_id=task_id, project_id=project_id, reviewer_id=current_user.id, from_status=previous_status, to_status=finding.status, note=note, **fp_fields))
        await _at_attr('record_audit_event', record_audit_event)(db, action='finding.review', resource_type='agent_finding', resource_id=finding.id, actor=current_user, status='success', summary=f'复核发现 {finding.id}: {previous_status} -> {finding.status}', details={'task_id': task_id, 'project_id': project_id, 'from_status': previous_status, 'to_status': finding.status, 'has_note': bool(note), 'memory_enabled': fp_fields['memory_enabled'], 'applied_to_project_baseline': applied_rule is not None}, commit=False)
    await db.flush()
    all_findings = (await db.execute(select(AgentFinding).where(AgentFinding.task_id == task_id))).scalars().all()
    task.false_positive_count = sum(1 for f in all_findings if f.status in {FindingStatus.FALSE_POSITIVE, 'rejected_fp'} or f.critic_verdict == CriticVerdict.REJECTED_FP)
    task.verified_count = sum(1 for f in all_findings if f.is_verified and f.critic_verdict != CriticVerdict.REJECTED_FP)
    await db.commit()
    await db.refresh(finding)
    if has_external_meta:
        _at_attr('nornelle_stream_hub', nornelle_stream_hub).record_verifypack_writeback(project_id=project_id, task_id=task_id, finding_id=finding.id, status=finding.status, promoted_tier=finding.verification_tier, external_source=ext_source or 'external')
    _at_attr('publish_nornelle_event_sync_or_async', publish_nornelle_event_sync_or_async)(project_id, 'finding_feedback', {'task_id': task_id, 'finding_id': finding.id, 'status': finding.status, 'verification_tier': finding.verification_tier, 'external_source': ext_source})
    if body.trigger_patch_verify and body.status in {FindingStatus.CONFIRMED, FindingStatus.VERIFIED} and (finding.fix_code or '').strip():
        from .verification_and_patches import (
            _background_verify_finding_patch as _fallback_bg_verify,
        )
        background_tasks.add_task(_at_attr('_background_verify_finding_patch', _fallback_bg_verify), task_id, finding.id, current_user.id)
    annotations = await _at_attr('annotate_findings_with_fp_memory', annotate_findings_with_fp_memory)(db, project_id, [finding], current_tree_hash=tree_hash)
    return cast(AgentFindingResponse, _at_attr('_serialize_finding', _serialize_finding)(finding, annotations.get(finding.id), active_suppression_map=_at_attr('get_active_suppression_map', get_active_suppression_map)(project_id)))


async def get_task_security_memory(task_id: str, db: AsyncSession=Depends(get_db), current_user: User=Depends(deps.get_current_user)) -> dict[str, Any]:
    """Return project-level HITL triage security memory entries and stats."""
    task, _ = await _at_attr('_get_authorized_task', _get_authorized_task)(db, task_id, current_user, permission=_at_attr('ProjectPermission', ProjectPermission).VIEW)
    mem = _at_attr('ProjectSecurityMemory', ProjectSecurityMemory)()
    items = await _at_attr('asyncio', asyncio).to_thread(mem.list_project_triage_memories, task.project_id)
    stats = await _at_attr('asyncio', asyncio).to_thread(mem.get_project_memory_stats, task.project_id)
    return {'project_id': task.project_id, 'items': items, 'stats': stats}


async def list_agent_finding_reviews(task_id: str, finding_id: str, db: AsyncSession=Depends(get_db), current_user: User=Depends(deps.get_current_user)) -> list[FindingReviewResponse]:
    await _at_attr('_get_authorized_task', _get_authorized_task)(db, task_id, current_user, permission=_at_attr('ProjectPermission', ProjectPermission).VIEW)
    finding = await db.get(AgentFinding, finding_id)
    if finding is None or finding.task_id != task_id:
        raise HTTPException(status_code=404, detail='发现不存在')
    rows = (await db.execute(select(FindingReview, User.full_name, User.email).outerjoin(User, FindingReview.reviewer_id == User.id).where(FindingReview.finding_kind == 'agent_finding', FindingReview.finding_id == finding_id, FindingReview.task_id == task_id).order_by(FindingReview.created_at.asc(), FindingReview.id.asc()))).all()
    return [FindingReviewResponse(id=review.id, finding_kind=review.finding_kind, finding_id=review.finding_id, task_id=review.task_id, project_id=review.project_id, reviewer_id=review.reviewer_id, reviewer_name=full_name or email, from_status=review.from_status, to_status=review.to_status, note=review.note, created_at=review.created_at) for review, full_name, email in rows]


_EXCLUDED_AGENT_STATUSES = (FindingStatus.FALSE_POSITIVE, "rejected_fp")


def _active_agent_findings_stmt(task_id: str) -> Select[tuple[AgentFinding]]:
    """Exclude rejected/false-positive findings from active diff and SARIF exports."""
    return select(AgentFinding).where(AgentFinding.task_id == task_id, AgentFinding.critic_verdict.is_(None) | (AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP), AgentFinding.status.is_(None) | AgentFinding.status.not_in(_at_attr('_EXCLUDED_AGENT_STATUSES', _EXCLUDED_AGENT_STATUSES)))


def _sarif_content_disposition(filename: str) -> str:
    encoded_filename = quote(filename, safe="")
    if encoded_filename == filename:
        return f'attachment; filename="{filename}"'
    return f"attachment; filename*=UTF-8''{encoded_filename}"


def _filter_findings_preserving_suppressed(findings: Sequence[AgentFinding], suppressed_map: Mapping[str, Mapping[str, Any]]) -> list[AgentFinding]:
    kept: list[AgentFinding] = []
    for item in findings:
        status = str(item.status or '').strip().lower()
        if status not in _at_attr('_EXCLUDED_AGENT_STATUSES', _EXCLUDED_AGENT_STATUSES):
            kept.append(item)
            continue
        if suppressed_map and _at_attr('compute_finding_fingerprint', compute_finding_fingerprint)(item) in suppressed_map:
            kept.append(item)
    return kept


def _non_rejected_agent_findings_stmt(task_id: str) -> Select[tuple[AgentFinding]]:
    """Fetch non-Critic-rejected findings so active suppressions remain traceable."""
    return select(AgentFinding).where(
        AgentFinding.task_id == task_id,
        AgentFinding.critic_verdict.is_(None)
        | (AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP),
    )


async def get_agent_task_diff(task_id: str, baseline_task_id: str | None=None, db: AsyncSession=Depends(get_db), current_user: User=Depends(deps.get_current_user)) -> dict[str, Any]:
    """Compare active (non-rejected/non-FP) findings against a baseline completed task."""
    task, _ = await _at_attr('_get_authorized_task', _get_authorized_task)(db, task_id, current_user)
    if baseline_task_id is not None:
        baseline_task = await db.get(AgentTask, baseline_task_id)
        if baseline_task is None or baseline_task.project_id != task.project_id:
            raise HTTPException(status_code=404, detail='基线任务不存在')
    else:
        baseline_stmt = select(AgentTask).where(AgentTask.project_id == task.project_id, AgentTask.status == AgentTaskStatus.COMPLETED, AgentTask.id != task.id)
        if task.created_at is not None:
            baseline_stmt = baseline_stmt.where(AgentTask.created_at <= task.created_at)
        baseline_stmt = baseline_stmt.order_by(AgentTask.created_at.desc(), AgentTask.id.desc()).limit(1)
        baseline_task = (await db.execute(baseline_stmt)).scalars().first()
    suppressed_map = _at_attr('get_active_suppression_map', get_active_suppression_map)(task.project_id)
    current_findings = _at_attr('_filter_findings_preserving_suppressed', _filter_findings_preserving_suppressed)((await db.execute(_at_attr('_non_rejected_agent_findings_stmt', _non_rejected_agent_findings_stmt)(task.id))).scalars().all(), suppressed_map)
    baseline_findings = (await db.execute(_at_attr('_active_agent_findings_stmt', _active_agent_findings_stmt)(baseline_task.id))).scalars().all() if baseline_task is not None else []
    current_norm = [_at_attr('normalize_agent_finding', normalize_agent_finding)(item) for item in current_findings]
    baseline_norm = [_at_attr('normalize_agent_finding', normalize_agent_finding)(item) for item in baseline_findings]
    suppressed_fingerprints = set(suppressed_map.keys())
    diff_result: dict[str, Any] = _at_attr('compute_task_diff', compute_task_diff)(baseline_norm, current_norm, baseline_task_id=baseline_task.id if baseline_task is not None else None, current_task_id=task.id, suppressed_fingerprints=suppressed_fingerprints)
    from app.services.audit_engine.impact_cone import compare_findings_to_baseline
    impact_cone = task.repo_stats.get('impact_cone') if isinstance(task.repo_stats, dict) and isinstance(task.repo_stats.get('impact_cone'), dict) else None
    diff_result['baseline_diff'] = compare_findings_to_baseline(current_norm, baseline_norm, impact_cone=impact_cone)
    return diff_result


def _safe_json_obj(raw: str | None) -> dict[str, Any]:
    import json

    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except (TypeError, ValueError):
        return {}


async def list_project_regressions(
    project_id: str,
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """List persisted regression snapshots for a project ordered newest first."""
    await _at_attr('require_project_permission', require_project_permission)(
        db,
        project_id,
        current_user,
        _at_attr('ProjectPermission', ProjectPermission).VIEW,
        detail='无权访问此项目',
    )
    total_stmt = (
        select(func.count())
        .select_from(AuditRegressionSnapshot)
        .where(AuditRegressionSnapshot.project_id == project_id)
    )
    total = int((await db.execute(total_stmt)).scalar() or 0)
    rows_stmt = (
        select(AuditRegressionSnapshot)
        .where(AuditRegressionSnapshot.project_id == project_id)
        .order_by(AuditRegressionSnapshot.created_at.desc(), AuditRegressionSnapshot.id.desc())
        .offset(skip)
        .limit(limit)
    )
    rows = (await db.execute(rows_stmt)).scalars().all()
    items = [
        {
            "id": str(row.id),
            "base_task_id": str(row.base_task_id),
            "target_task_id": str(row.target_task_id),
            "new_count": int(row.new_count or 0),
            "fixed_count": int(row.fixed_count or 0),
            "persisted_count": int(row.persisted_count or 0),
            "reopened_count": int(row.reopened_count or 0),
            "verified_patch_count": int(row.verified_patch_count or 0),
            "summary": _safe_json_obj(row.summary_json),
            "created_at": row.created_at.isoformat() if row.created_at else None,
        }
        for row in rows
    ]
    return {"project_id": project_id, "items": items, "total": total}


async def compare_agent_tasks(
    task_id: str,
    baseline_task_id: str,
    persist: bool = Query(False),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Compare target task findings against a baseline task and optionally persist regression snapshot."""
    required_perm = (
        _at_attr('ProjectPermission', ProjectPermission).SCAN
        if persist
        else _at_attr('ProjectPermission', ProjectPermission).VIEW
    )
    task, _ = await _at_attr('_get_authorized_task', _get_authorized_task)(
        db, task_id, current_user, permission=required_perm
    )
    baseline_task = await db.get(AgentTask, baseline_task_id)
    if baseline_task is None or baseline_task.project_id != task.project_id:
        raise HTTPException(status_code=404, detail='基线任务不存在')

    base_rows = (
        await db.execute(select(AgentFinding).where(AgentFinding.task_id == baseline_task.id))
    ).scalars().all()
    target_rows = (
        await db.execute(select(AgentFinding).where(AgentFinding.task_id == task.id))
    ).scalars().all()

    prior_fixed_fps: set[str] = set()
    try:
        prior_snaps = (
            await db.execute(
                select(AuditRegressionSnapshot.diff_payload_json).where(
                    AuditRegressionSnapshot.project_id == task.project_id,
                    AuditRegressionSnapshot.target_task_id == baseline_task.id,
                )
            )
        ).scalars().all()
        for raw_payload in prior_snaps:
            parsed_payload = _safe_json_obj(raw_payload)
            for item in parsed_payload.get("fixed") or ():
                if isinstance(item, Mapping) and item.get("fingerprint"):
                    prior_fixed_fps.add(str(item["fingerprint"]))
    except Exception:
        prior_fixed_fps = set()

    repo_stats = task.repo_stats if isinstance(task.repo_stats, dict) else {}
    raw_impact_cone = repo_stats.get("impact_cone")
    impact_cone = raw_impact_cone if isinstance(raw_impact_cone, dict) else None
    raw_inc_summary = repo_stats.get("incremental_summary")
    inc_summary = raw_inc_summary if isinstance(raw_inc_summary, dict) else {}
    reused_slices = int(inc_summary.get("reusable_slices") or repo_stats.get("slices_skipped_memory") or 0)
    impacted_slices = int(inc_summary.get("impacted_slices") or 0)

    from app.services.audit_engine.incremental_audit import (
        compare_task_findings_regression,
        persist_regression_snapshot,
    )

    result = compare_task_findings_regression(
        base_rows,
        target_rows,
        project_id=task.project_id,
        base_task_id=baseline_task.id,
        target_task_id=task.id,
        impact_cone=impact_cone,
        prior_fixed_fingerprints=prior_fixed_fps,
        reused_slices=reused_slices,
        impacted_slices=impacted_slices,
    )
    if persist:
        try:
            snap = await persist_regression_snapshot(
                db,
                project_id=task.project_id,
                base_task_id=baseline_task.id,
                target_task_id=task.id,
                diff_result=result,
            )
            result["snapshot_id"] = str(snap.id)
        except Exception as exc:
            logger.warning("Non-fatal regression snapshot persist failure: %s", redact_secrets(str(exc)))
            try:
                await db.rollback()
            except Exception:
                pass
            result["snapshot_id"] = None
    return result
