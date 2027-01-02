"""MCP handlers for finding triage reviews, task diffs, comparisons, and verified patches."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, cast

from sqlalchemy import Select, case, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.permissions import ProjectPermission
from app.mcp.protocol import (
    CONFLICT,
    INVALID_PARAMS,
    NOT_FOUND,
    UNTRUSTED_DATA_NOTICE,
    MCPError,
)
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    CriticVerdict,
    FindingStatus,
    VerificationTier,
)
from app.models.audit import AuditIssue, AuditTask
from app.models.finding_review import FindingReview
from app.models.user import User
from app.services.audit_log_service import record_audit_event
from app.services.finding_diff import compute_task_diff, normalize_severity
from app.services.nornelle_stream_hub import (
    nornelle_stream_hub,
    publish_nornelle_event_sync_or_async,
)
from app.utils.redaction import redact_secrets

from . import _mt_attr
from .common import (
    _opt_str_field,
    _optional_str,
    _require_permission,
    _require_str,
    _safe_normalize_agent,
    _safe_normalize_audit,
    _safe_rel_path,
    _str_field,
)
from .specs import (
    _AGENT_FINDING_STATUSES,
    _AUDIT_ISSUE_STATUSES,
    _EXCLUDED_AGENT_STATUSES,
    _VALID_DIFF_KINDS,
    _VALID_FINDING_KINDS,
)


def _new_finding_review(
    *,
    finding_kind: str,
    finding_id: str,
    task_id: str,
    project_id: str,
    reviewer_id: str | None,
    from_status: str | None,
    to_status: str,
    note: str | None,
) -> FindingReview:
    """Instantiate FindingReview with explicit typed kwargs for legacy declarative Base."""
    ctor = cast(Callable[..., FindingReview], _mt_attr("FindingReview", FindingReview))
    return ctor(
        finding_kind=finding_kind,
        finding_id=finding_id,
        task_id=task_id,
        project_id=project_id,
        reviewer_id=reviewer_id,
        from_status=from_status,
        to_status=to_status,
        note=note,
    )


async def _exec_get_task_diff(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    project_id = _require_str(args, "project_id")
    task_id = _require_str(args, "task_id")
    baseline_task_id = _optional_str(args, "baseline_task_id")
    kind = _optional_str(args, "kind") or "agent"
    if kind not in _VALID_DIFF_KINDS:
        raise MCPError(INVALID_PARAMS, f"Invalid diff kind: {kind}")

    await _mt_attr("_require_permission", _require_permission)(
        db, project_id, current_user, ProjectPermission.VIEW
    )
    diff_fn = _mt_attr("compute_task_diff", compute_task_diff)

    if kind == "agent":
        agent_task = await db.get(AgentTask, task_id)
        if agent_task is None or agent_task.project_id != project_id:
            raise MCPError(NOT_FOUND, f"Agent task not found in project: {task_id}")
        if baseline_task_id is not None:
            agent_baseline = await db.get(AgentTask, baseline_task_id)
            if agent_baseline is None or agent_baseline.project_id != project_id:
                raise MCPError(
                    NOT_FOUND, f"Baseline task not found in project: {baseline_task_id}"
                )
        else:
            agent_baseline_stmt = select(AgentTask).where(
                AgentTask.project_id == project_id,
                AgentTask.status == AgentTaskStatus.COMPLETED,
                AgentTask.id != agent_task.id,
            )
            if agent_task.created_at is not None:
                agent_baseline_stmt = agent_baseline_stmt.where(
                    AgentTask.created_at <= agent_task.created_at
                )
            agent_baseline_stmt = agent_baseline_stmt.order_by(
                AgentTask.created_at.desc(), AgentTask.id.desc()
            ).limit(1)
            agent_baseline = (await db.execute(agent_baseline_stmt)).scalars().first()

        def _active_stmt(target_task_id: str) -> Select[tuple[AgentFinding]]:
            return select(AgentFinding).where(
                AgentFinding.task_id == target_task_id,
                AgentFinding.critic_verdict.is_(None)
                | (AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP),
                AgentFinding.status.is_(None)
                | AgentFinding.status.not_in(_EXCLUDED_AGENT_STATUSES),
            )

        agent_task_id_str = _str_field(agent_task.id)
        agent_baseline_id_str = (
            _str_field(agent_baseline.id) if agent_baseline is not None else None
        )
        agent_current_items = (await db.execute(_active_stmt(agent_task_id_str))).scalars().all()
        agent_baseline_items = (
            (await db.execute(_active_stmt(agent_baseline_id_str))).scalars().all()
            if agent_baseline_id_str is not None
            else []
        )
        diff = diff_fn(
            [_safe_normalize_agent(item) for item in agent_baseline_items],
            [_safe_normalize_agent(item) for item in agent_current_items],
            baseline_task_id=agent_baseline_id_str,
            current_task_id=agent_task_id_str,
        )
    else:
        audit_task = await db.get(AuditTask, task_id)
        if audit_task is None or audit_task.project_id != project_id:
            raise MCPError(NOT_FOUND, f"Audit task not found in project: {task_id}")
        if baseline_task_id is not None:
            audit_baseline = await db.get(AuditTask, baseline_task_id)
            if audit_baseline is None or audit_baseline.project_id != project_id:
                raise MCPError(
                    NOT_FOUND, f"Baseline task not found in project: {baseline_task_id}"
                )
        else:
            audit_baseline_stmt = select(AuditTask).where(
                AuditTask.project_id == project_id,
                AuditTask.status == "completed",
                AuditTask.id != audit_task.id,
            )
            if audit_task.created_at is not None:
                audit_baseline_stmt = audit_baseline_stmt.where(
                    AuditTask.created_at <= audit_task.created_at
                )
            audit_baseline_stmt = audit_baseline_stmt.order_by(
                AuditTask.created_at.desc(), AuditTask.id.desc()
            ).limit(1)
            audit_baseline = (await db.execute(audit_baseline_stmt)).scalars().first()

        audit_task_id_str = _str_field(audit_task.id)
        audit_baseline_id_str = (
            _str_field(audit_baseline.id) if audit_baseline is not None else None
        )
        audit_current_items = (
            (await db.execute(select(AuditIssue).where(AuditIssue.task_id == audit_task.id)))
            .scalars()
            .all()
        )
        audit_baseline_items = (
            (await db.execute(select(AuditIssue).where(AuditIssue.task_id == audit_baseline.id)))
            .scalars()
            .all()
            if audit_baseline is not None
            else []
        )
        diff = diff_fn(
            [_safe_normalize_audit(item) for item in audit_baseline_items],
            [_safe_normalize_audit(item) for item in audit_current_items],
            baseline_task_id=audit_baseline_id_str,
            current_task_id=audit_task_id_str,
        )

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "project_id": project_id,
        "kind": kind,
        **diff,
    }


async def _exec_submit_finding_review(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    finding_kind = _require_str(args, "finding_kind")
    if finding_kind not in _VALID_FINDING_KINDS:
        raise MCPError(INVALID_PARAMS, f"Invalid finding_kind: {finding_kind}")
    finding_id = _require_str(args, "finding_id")
    to_status = _require_str(args, "to_status", max_len=64)
    expected_status = _require_str(args, "expected_status", max_len=64)
    note = _optional_str(args, "note", max_len=2000)
    raw_ext_source = _optional_str(args, "external_source", max_len=64)
    ext_source = raw_ext_source.lower() if raw_ext_source else None
    verifypack_id = _optional_str(args, "verifypack_id", max_len=128)
    poc_output = _optional_str(args, "poc_output", max_len=32000)
    verification_tier = _optional_str(args, "verification_tier", max_len=32)
    valid_tiers = {
        VerificationTier.UNVERIFIED,
        VerificationTier.TIER_C_STATIC,
        VerificationTier.TIER_B_SCRIPT,
        VerificationTier.TIER_A_LIVE_VERIFIED,
    }
    if verification_tier is not None and verification_tier not in valid_tiers:
        raise MCPError(INVALID_PARAMS, f"Invalid verification_tier: {verification_tier}")

    valid_statuses = (
        _AGENT_FINDING_STATUSES if finding_kind == "agent_finding" else _AUDIT_ISSUE_STATUSES
    )
    if to_status not in valid_statuses:
        raise MCPError(
            INVALID_PARAMS,
            f"Invalid status '{to_status}' for {finding_kind}.",
        )

    require_perm = _mt_attr("_require_permission", _require_permission)
    now = datetime.now(UTC)
    promoted_tier: str | None = None
    has_external_meta = bool(ext_source or verifypack_id)
    if finding_kind == "agent_finding":
        agent_row = (
            await db.execute(
                select(AgentFinding, AgentTask)
                .join(AgentTask, AgentTask.id == AgentFinding.task_id)
                .where(AgentFinding.id == finding_id)
            )
        ).first()
        if agent_row is None:
            raise MCPError(NOT_FOUND, f"Finding not found: {finding_id}")
        finding, agent_task = agent_row
        project_id = _str_field(agent_task.project_id)
        task_id = _str_field(agent_task.id)
        await require_perm(db, project_id, current_user, ProjectPermission.TRIAGE)

        if finding.status != expected_status:
            raise MCPError(
                CONFLICT,
                f"Status conflict: expected '{expected_status}', current is '{finding.status}'.",
                {"expected_status": expected_status, "current_status": finding.status},
            )

        update_values: dict[str, Any] = {"status": to_status}
        promoted_tier = _opt_str_field(finding.verification_tier) or VerificationTier.UNVERIFIED
        meta: dict[str, Any] = (
            dict(finding.finding_metadata) if isinstance(finding.finding_metadata, dict) else {}
        )
        meta_dirty = False
        if to_status in {FindingStatus.CONFIRMED, FindingStatus.VERIFIED}:
            update_values["is_verified"] = True
            if finding.verified_at is None:
                update_values["verified_at"] = now
            if verification_tier == VerificationTier.TIER_A_LIVE_VERIFIED or (
                ext_source == "nornelle" and verification_tier is None
            ):
                promoted_tier = VerificationTier.TIER_A_LIVE_VERIFIED
                update_values["verification_tier"] = promoted_tier
                meta["verification_status"] = "live_confirmed"
                meta_dirty = True
                vr: dict[str, Any] = (
                    dict(finding.verification_result)
                    if isinstance(finding.verification_result, dict)
                    else {}
                )
                vr["verification_status"] = "live_confirmed"
                update_values["verification_result"] = vr
            elif verification_tier is not None:
                promoted_tier = verification_tier
                update_values["verification_tier"] = promoted_tier
            if poc_output:
                update_values["poc_output"] = redact_secrets(poc_output)[:32000]
        elif to_status in {FindingStatus.FALSE_POSITIVE, "rejected_fp"}:
            update_values["is_verified"] = False

        if has_external_meta:
            meta["external_verification"] = {
                "source": ext_source or "external",
                "verifypack_id": verifypack_id,
                "summary": None,
                "verdict": to_status,
                "verification_tier": promoted_tier,
                "updated_at": now.isoformat(),
            }
            meta_dirty = True
        if meta_dirty:
            update_values["finding_metadata"] = meta

        res = await db.execute(
            update(AgentFinding)
            .where(AgentFinding.id == finding_id, AgentFinding.status == expected_status)
            .values(**update_values)
        )
        if getattr(res, "rowcount", None) != 1:
            current_status = await db.scalar(
                select(AgentFinding.status).where(AgentFinding.id == finding_id)
            )
            raise MCPError(
                CONFLICT,
                f"Status conflict: expected '{expected_status}', current is '{current_status}'.",
                {"expected_status": expected_status, "current_status": current_status},
            )

        all_findings = (
            (await db.execute(select(AgentFinding).where(AgentFinding.task_id == agent_task.id)))
            .scalars()
            .all()
        )
        agent_task.false_positive_count = sum(
            1
            for item in all_findings
            if item.status in {FindingStatus.FALSE_POSITIVE, "rejected_fp"}
            or item.critic_verdict == CriticVerdict.REJECTED_FP
        )
        agent_task.verified_count = sum(
            1
            for item in all_findings
            if item.is_verified and item.critic_verdict != CriticVerdict.REJECTED_FP
        )
    else:
        audit_row = (
            await db.execute(
                select(AuditIssue, AuditTask)
                .join(AuditTask, AuditTask.id == AuditIssue.task_id)
                .where(AuditIssue.id == finding_id)
            )
        ).first()
        if audit_row is None:
            raise MCPError(NOT_FOUND, f"Issue not found: {finding_id}")
        issue, audit_task = audit_row
        project_id = _str_field(audit_task.project_id)
        task_id = _str_field(audit_task.id)
        await require_perm(db, project_id, current_user, ProjectPermission.TRIAGE)

        if issue.status != expected_status:
            raise MCPError(
                CONFLICT,
                f"Status conflict: expected '{expected_status}', current is '{issue.status}'.",
                {"expected_status": expected_status, "current_status": issue.status},
            )

        update_values = {"status": to_status}
        if to_status == "resolved":
            update_values["resolved_by"] = current_user.id
            update_values["resolved_at"] = now

        audit_res = await db.execute(
            update(AuditIssue)
            .where(AuditIssue.id == finding_id, AuditIssue.status == expected_status)
            .values(**update_values)
        )
        if getattr(audit_res, "rowcount", None) != 1:
            current_status = await db.scalar(
                select(AuditIssue.status).where(AuditIssue.id == finding_id)
            )
            raise MCPError(
                CONFLICT,
                f"Status conflict: expected '{expected_status}', current is '{current_status}'.",
                {"expected_status": expected_status, "current_status": current_status},
            )

    review = _new_finding_review(
        finding_kind=finding_kind,
        finding_id=finding_id,
        task_id=task_id,
        project_id=project_id,
        reviewer_id=_opt_str_field(current_user.id),
        from_status=expected_status,
        to_status=to_status,
        note=note,
    )
    db.add(review)
    await db.flush()
    await _mt_attr("record_audit_event", record_audit_event)(
        db,
        action="finding.review",
        resource_type=finding_kind,
        resource_id=finding_id,
        actor=current_user,
        status="success",
        summary=f"Review {finding_kind} {finding_id}: {expected_status} -> {to_status}",
        details={
            "task_id": task_id,
            "project_id": project_id,
            "from_status": expected_status,
            "to_status": to_status,
            "has_note": bool(note),
            "via": "mcp",
        },
        commit=False,
    )
    await db.commit()
    await db.refresh(review)
    if has_external_meta:
        _mt_attr("nornelle_stream_hub", nornelle_stream_hub).record_verifypack_writeback(
            project_id=project_id,
            task_id=task_id,
            finding_id=finding_id,
            status=to_status,
            promoted_tier=promoted_tier,
            external_source=ext_source or "external",
        )
    _mt_attr("publish_nornelle_event_sync_or_async", publish_nornelle_event_sync_or_async)(
        project_id,
        "finding_feedback",
        {
            "task_id": task_id,
            "finding_id": finding_id,
            "status": to_status,
            "verification_tier": promoted_tier,
            "external_source": ext_source,
        },
    )

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "review_id": review.id,
        "finding_kind": finding_kind,
        "finding_id": finding_id,
        "task_id": task_id,
        "project_id": project_id,
        "from_status": expected_status,
        "to_status": to_status,
        "note": note,
        "created_at": review.created_at.isoformat() if review.created_at else None,
    }


async def _exec_shadowlens_get_verified_patches(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    task_id = _require_str(args, "task_id")
    task = await db.get(AgentTask, task_id)
    if task is None:
        raise MCPError(NOT_FOUND, f"Agent task not found: {task_id}")
    await _mt_attr("_require_permission", _require_permission)(
        db, _str_field(task.project_id), current_user, ProjectPermission.VIEW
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
                .where(
                    AgentFinding.task_id == task.id,
                    AgentFinding.critic_verdict.is_(None)
                    | (AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP),
                    AgentFinding.status.is_(None)
                    | AgentFinding.status.not_in(_EXCLUDED_AGENT_STATUSES),
                )
                .order_by(sev_rank, AgentFinding.created_at.desc(), AgentFinding.id.desc())
            )
        )
        .scalars()
        .all()
    )

    repo_stats: dict[str, Any] = task.repo_stats if isinstance(task.repo_stats, dict) else {}
    raw_pv_map = repo_stats.get("patch_verification")
    pv_map: dict[str, Any] = raw_pv_map if isinstance(raw_pv_map, dict) else {}

    patches: list[dict[str, Any]] = []
    status_counts: dict[str, int] = {}
    verified_count = 0

    for finding in findings:
        meta: dict[str, Any] = (
            finding.finding_metadata if isinstance(finding.finding_metadata, dict) else {}
        )
        vr: dict[str, Any] = (
            finding.verification_result if isinstance(finding.verification_result, dict) else {}
        )
        candidate_id = str(meta.get("candidate_id") or "").strip() or None
        pv_entry: Any = pv_map.get(_str_field(finding.id))
        if not isinstance(pv_entry, dict) and candidate_id:
            pv_entry = pv_map.get(candidate_id)
        if not isinstance(pv_entry, dict):
            pv_entry = meta.get("patch_verification")
        if not isinstance(pv_entry, dict):
            pv_entry = vr.get("patch_verification")
        if not isinstance(pv_entry, dict):
            pv_entry = None

        raw_diff: object = finding.fix_code
        if (not isinstance(raw_diff, str) or not raw_diff.strip()) and pv_entry is not None:
            raw_diff = pv_entry.get("applied_diff")
        fix_diff = raw_diff if isinstance(raw_diff, str) and raw_diff.strip() else None

        if fix_diff is None and pv_entry is None:
            continue

        patch_status = (
            str(pv_entry.get("patch_status") or "unverified")
            if pv_entry is not None
            else "unverified"
        )
        status_counts[patch_status] = status_counts.get(patch_status, 0) + 1
        if patch_status == "patch_verified":
            verified_count += 1

        patches.append(
            {
                "finding_id": finding.id,
                "candidate_id": candidate_id,
                "title": finding.title,
                "severity": normalize_severity(_opt_str_field(finding.severity)),
                "category": finding.vulnerability_type,
                "file_path": _safe_rel_path(_opt_str_field(finding.file_path)),
                "line_start": finding.line_start,
                "line_end": finding.line_end,
                "status": finding.status,
                "fix_diff": fix_diff,
                "patch_status": patch_status,
                "patch_verification": pv_entry,
            }
        )

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "task_id": task.id,
        "project_id": task.project_id,
        "total_patches": len(patches),
        "verified_count": verified_count,
        "patch_verification_summary": status_counts,
        "patches": patches,
    }


async def _exec_shadowlens_compare_tasks(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    from app.services.audit_engine.impact_cone import compare_findings_to_baseline

    task_id = _require_str(args, "task_id")
    baseline_task_id = _require_str(args, "baseline_task_id")

    task = await db.get(AgentTask, task_id)
    if task is None:
        raise MCPError(NOT_FOUND, f"Agent task not found: {task_id}")
    await _mt_attr("_require_permission", _require_permission)(
        db, _str_field(task.project_id), current_user, ProjectPermission.VIEW
    )

    baseline_task = await db.get(AgentTask, baseline_task_id)
    if baseline_task is None or baseline_task.project_id != task.project_id:
        raise MCPError(NOT_FOUND, f"Baseline task not found in project: {baseline_task_id}")

    def _non_rejected_stmt(target_task_id: str) -> Select[tuple[AgentFinding]]:
        return select(AgentFinding).where(
            AgentFinding.task_id == target_task_id,
            AgentFinding.critic_verdict.is_(None)
            | (AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP),
        )

    task_id_str = _str_field(task.id)
    baseline_id_str = _str_field(baseline_task.id)
    current_all = (await db.execute(_non_rejected_stmt(task_id_str))).scalars().all()
    baseline_all = (await db.execute(_non_rejected_stmt(baseline_id_str))).scalars().all()

    def _is_active(item: AgentFinding) -> bool:
        st = str(item.status or "").strip().lower()
        return st not in _EXCLUDED_AGENT_STATUSES

    current_active = [item for item in current_all if _is_active(item)]
    baseline_active = [item for item in baseline_all if _is_active(item)]

    task_diff = _mt_attr("compute_task_diff", compute_task_diff)(
        [_safe_normalize_agent(item) for item in baseline_active],
        [_safe_normalize_agent(item) for item in current_active],
        baseline_task_id=baseline_id_str,
        current_task_id=task_id_str,
    )

    def _to_lifecycle_dict(item: AgentFinding) -> dict[str, Any]:
        snippet = _opt_str_field(item.code_snippet)
        return {
            **_safe_normalize_agent(item),
            "status": item.status,
            "file_path": _safe_rel_path(_opt_str_field(item.file_path)),
            "line_start": item.line_start,
            "code_snippet": redact_secrets(snippet) if snippet else "",
        }

    lifecycle = compare_findings_to_baseline(
        [_to_lifecycle_dict(item) for item in current_all],
        [_to_lifecycle_dict(item) for item in baseline_all],
    )

    repo_stats: dict[str, Any] = task.repo_stats if isinstance(task.repo_stats, dict) else {}
    raw_pv_map = repo_stats.get("patch_verification")
    pv_map: dict[str, Any] = raw_pv_map if isinstance(raw_pv_map, dict) else {}
    verified_patch_count = 0
    for finding in current_active:
        meta: dict[str, Any] = (
            finding.finding_metadata if isinstance(finding.finding_metadata, dict) else {}
        )
        vr: dict[str, Any] = (
            finding.verification_result if isinstance(finding.verification_result, dict) else {}
        )
        candidate_id = str(meta.get("candidate_id") or "").strip()
        pv_entry = pv_map.get(_str_field(finding.id)) or (
            pv_map.get(candidate_id) if candidate_id else None
        )
        if not isinstance(pv_entry, dict):
            pv_entry = meta.get("patch_verification")
        if not isinstance(pv_entry, dict):
            pv_entry = vr.get("patch_verification")
        if (
            isinstance(pv_entry, dict)
            and str(pv_entry.get("patch_status") or "").strip().lower() == "patch_verified"
        ):
            verified_patch_count += 1

    lc_summary = lifecycle.get("summary") or {}
    diff_summary = task_diff.get("summary") or {}
    reopened_count = int(lc_summary.get("regressed") or 0)
    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "project_id": task.project_id,
        "task_id": task.id,
        "baseline_task_id": baseline_task.id,
        "summary": {
            "baseline_total": int(diff_summary.get("baseline_total") or 0),
            "current_total": int(diff_summary.get("current_total") or 0),
            "new_count": int(diff_summary.get("new_count") or 0),
            "fixed_count": int(diff_summary.get("fixed_count") or 0),
            "persisted_count": int(diff_summary.get("persistent_count") or 0),
            "reopened_count": reopened_count,
            "verified_patch_count": verified_patch_count,
        },
        "diff": task_diff,
        "lifecycle": lifecycle,
    }
