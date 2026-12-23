"""Admin-only security audit log query endpoint."""

from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.db.session import get_db
from app.models.audit_log import SecurityAuditLog
from app.models.user import User

router = APIRouter()


@router.get("/")
async def list_audit_logs(
    *,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_admin),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    action: str | None = Query(None),
    status: str | None = Query(None),
    search: str | None = Query(None),
    days: int | None = Query(None, ge=1, le=3650),
) -> Any:
    """List redacted security audit events (admin only)."""
    del current_user
    filters = []
    if action and action.strip():
        filters.append(SecurityAuditLog.action == action.strip())
    if status and status.strip():
        filters.append(SecurityAuditLog.status == status.strip())
    if days is not None:
        cutoff = datetime.now(UTC) - timedelta(days=days)
        filters.append(SecurityAuditLog.created_at >= cutoff)
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        filters.append(
            or_(
                SecurityAuditLog.summary.ilike(pattern),
                SecurityAuditLog.actor_email.ilike(pattern),
                SecurityAuditLog.resource_id.ilike(pattern),
                SecurityAuditLog.action.ilike(pattern),
            )
        )

    count_query = select(func.count(SecurityAuditLog.id))
    rows_query = select(SecurityAuditLog)
    if filters:
        count_query = count_query.where(*filters)
        rows_query = rows_query.where(*filters)

    total = int(await db.scalar(count_query) or 0)
    rows = (
        await db.scalars(
            rows_query.order_by(SecurityAuditLog.created_at.desc(), SecurityAuditLog.id.desc())
            .offset(skip)
            .limit(limit)
        )
    ).all()

    return {
        "items": [
            {
                "id": row.id,
                "actor_id": row.actor_id,
                "actor_email": row.actor_email,
                "action": row.action,
                "resource_type": row.resource_type,
                "resource_id": row.resource_id,
                "status": row.status,
                "ip_address": row.ip_address,
                "summary": row.summary,
                "details": row.details,
                "created_at": row.created_at.isoformat() if row.created_at else None,
            }
            for row in rows
        ],
        "total": total,
        "skip": skip,
        "limit": limit,
    }
