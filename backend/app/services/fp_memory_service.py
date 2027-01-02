"""Non-silencing false-positive and accepted-risk memory annotation service."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.finding_review import FindingReview
from app.services.finding_diff import compute_finding_fingerprint, get_field

FP_MEMORY_STATUSES: frozenset[str] = frozenset(
    {"false_positive", "rejected_fp", "accepted_risk", "wont_fix"}
)
DEFAULT_MEMORY_DAYS = 90
MIN_MEMORY_DAYS = 1
MAX_MEMORY_DAYS = 365


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def build_fp_memory_fields(
    *,
    finding_item: Any,
    to_status: str,
    remember_fp: bool,
    memory_days: int | None = None,
    tree_hash: str | None = None,
) -> dict[str, Any]:
    """Compute FindingReview FP-memory columns without hiding future findings."""
    fingerprint = compute_finding_fingerprint(finding_item)
    clean_tree_hash = (str(tree_hash).strip()[:64] or None) if tree_hash else None
    enabled = bool(remember_fp and to_status in FP_MEMORY_STATUSES)
    expires_at: datetime | None = None
    if enabled:
        days = DEFAULT_MEMORY_DAYS if memory_days is None else int(memory_days)
        days = max(MIN_MEMORY_DAYS, min(MAX_MEMORY_DAYS, days))
        expires_at = datetime.now(UTC) + timedelta(days=days)
    return {
        "finding_fingerprint": fingerprint,
        "reviewed_tree_hash": clean_tree_hash,
        "memory_enabled": enabled,
        "memory_expires_at": expires_at,
    }


async def annotate_findings_with_fp_memory(
    db: AsyncSession,
    project_id: str,
    findings: Sequence[Any],
    current_tree_hash: str | None = None,
) -> dict[str, dict[str, Any]]:
    """Annotate findings with active historical FP reviews (never drops or hides findings)."""
    if not project_id or not findings:
        return {}

    fp_by_finding_id: dict[str, str] = {}
    for item in findings:
        fid = get_field(item, "id")
        if fid:
            fp_by_finding_id[str(fid)] = compute_finding_fingerprint(item)
    if not fp_by_finding_id:
        return {}

    unique_fps = list(dict.fromkeys(fp_by_finding_id.values()))
    stmt = (
        select(FindingReview)
        .where(
            FindingReview.project_id == project_id,
            FindingReview.finding_fingerprint.in_(unique_fps),
        )
        .order_by(FindingReview.created_at.desc(), FindingReview.id.desc())
    )
    reviews = list((await db.scalars(stmt)).all())
    if not reviews:
        return {}

    latest_by_fp: dict[str, FindingReview] = {}
    for review in reviews:
        fp = review.finding_fingerprint
        if not fp or fp in latest_by_fp:
            continue
        latest_by_fp[fp] = review

    now = datetime.now(UTC)
    active_by_fp: dict[str, FindingReview] = {}
    for fp, review in latest_by_fp.items():
        if not review.memory_enabled or review.to_status not in FP_MEMORY_STATUSES:
            continue
        expires_at = _as_utc(review.memory_expires_at)
        if expires_at is not None and expires_at < now:
            continue
        active_by_fp[fp] = review

    if not active_by_fp:
        return {}

    clean_current_hash = (
        (str(current_tree_hash).strip()[:64] or None) if current_tree_hash else None
    )
    annotations: dict[str, dict[str, Any]] = {}
    for fid, fp in fp_by_finding_id.items():
        active_review = active_by_fp.get(fp)
        if active_review is None:
            continue
        if clean_current_hash and active_review.reviewed_tree_hash:
            code_changed = clean_current_hash != active_review.reviewed_tree_hash
        else:
            code_changed = True
        expires_at = _as_utc(active_review.memory_expires_at)
        created_at = _as_utc(active_review.created_at)
        annotations[fid] = {
            "historical_review": {
                "review_id": active_review.id,
                "finding_kind": active_review.finding_kind,
                "finding_id": active_review.finding_id,
                "task_id": active_review.task_id,
                "to_status": active_review.to_status,
                "note": active_review.note,
                "reviewer_id": active_review.reviewer_id,
                "finding_fingerprint": fp,
                "reviewed_tree_hash": active_review.reviewed_tree_hash,
                "current_tree_hash": clean_current_hash,
                "code_changed": code_changed,
                "memory_expires_at": expires_at.isoformat() if expires_at else None,
                "created_at": created_at.isoformat() if created_at else None,
            },
            "needs_reconfirmation": True,
        }
    return annotations
