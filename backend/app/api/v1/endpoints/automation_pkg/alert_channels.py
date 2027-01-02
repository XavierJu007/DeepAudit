"""Project outbound alert channel management and test routes."""

from __future__ import annotations

from typing import cast

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.core.permissions import ProjectPermission, require_project_permission
from app.db.session import get_db
from app.models.user import User
from app.services.audit_log_service import record_audit_event
from app.services.outbound_notify import (
    create_alert_channel,
    delete_alert_channel,
    get_alert_channel,
    list_alert_channels,
    send_alert_channel,
    serialize_alert_channel,
    update_alert_channel,
)

from . import _auto_attr
from .common import _clean_name, _client_ip
from .schemas import (
    AlertChannelCreateRequest,
    AlertChannelResponse,
    AlertChannelUpdateRequest,
    DeleteResponse,
)

router = APIRouter()


@router.get(
    "/projects/{project_id}/alert-channels",
    response_model=list[AlertChannelResponse],
)
async def list_project_alert_channels(
    project_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> list[AlertChannelResponse]:
    await _auto_attr("require_project_permission", require_project_permission)(
        db, project_id, current_user, ProjectPermission.VIEW, detail="无权查看项目告警渠道"
    )
    return [
        AlertChannelResponse(**serialize_alert_channel(ch))
        for ch in list_alert_channels(project_id)
    ]


@router.post(
    "/projects/{project_id}/alert-channels",
    response_model=AlertChannelResponse,
    status_code=201,
)
async def create_project_alert_channel(
    project_id: str,
    payload: AlertChannelCreateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> AlertChannelResponse:
    await _auto_attr("require_project_permission", require_project_permission)(
        db,
        project_id,
        current_user,
        ProjectPermission.EDIT_PROJECT,
        detail="无权创建项目告警渠道",
    )
    try:
        record = create_alert_channel(
            project_id,
            name=_clean_name(payload.name),
            provider=payload.provider,
            url=payload.url,
            secret=payload.secret,
            enabled=payload.enabled,
            events=payload.events,
            domains=payload.domains,
            min_severity=payload.min_severity,
            only_if_new_findings=payload.only_if_new_findings,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    serialized = serialize_alert_channel(record)
    await record_audit_event(
        db,
        action="alert_channel.create",
        resource_type="project_alert_channel",
        resource_id=record["id"],
        actor=current_user,
        ip_address=_client_ip(request),
        summary=f"Created {record['provider']} alert channel '{record['name']}' for project {project_id}",
        details={
            "project_id": project_id,
            "provider": record["provider"],
            "enabled": record["enabled"],
            "events": record["events"],
            "domains": record["domains"],
            "min_severity": record["min_severity"],
        },
        commit=True,
    )
    return AlertChannelResponse(**serialized)


@router.patch(
    "/projects/{project_id}/alert-channels/{channel_id}",
    response_model=AlertChannelResponse,
)
async def update_project_alert_channel(
    project_id: str,
    channel_id: str,
    payload: AlertChannelUpdateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> AlertChannelResponse:
    await _auto_attr("require_project_permission", require_project_permission)(
        db,
        project_id,
        current_user,
        ProjectPermission.EDIT_PROJECT,
        detail="无权修改项目告警渠道",
    )
    fields = payload.model_fields_set
    updates: dict[str, object] = {}
    for field_name in (
        "name",
        "provider",
        "url",
        "secret",
        "enabled",
        "events",
        "domains",
        "min_severity",
        "only_if_new_findings",
    ):
        if field_name in fields:
            val = getattr(payload, field_name)
            updates[field_name] = (
                _clean_name(val) if field_name == "name" and val is not None else val
            )

    try:
        updated = update_alert_channel(
            project_id,
            channel_id,
            updates=updates,
            clear_secret=payload.clear_secret,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    if updated is None:
        raise HTTPException(status_code=404, detail="告警渠道不存在")

    serialized = serialize_alert_channel(updated)
    await record_audit_event(
        db,
        action="alert_channel.update",
        resource_type="project_alert_channel",
        resource_id=channel_id,
        actor=current_user,
        ip_address=_client_ip(request),
        summary=f"Updated alert channel '{updated['name']}' for project {project_id}",
        details={"project_id": project_id, "fields": sorted(fields)},
        commit=True,
    )
    return AlertChannelResponse(**serialized)


@router.delete(
    "/projects/{project_id}/alert-channels/{channel_id}",
    response_model=DeleteResponse,
)
async def delete_project_alert_channel(
    project_id: str,
    channel_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> DeleteResponse:
    await _auto_attr("require_project_permission", require_project_permission)(
        db,
        project_id,
        current_user,
        ProjectPermission.EDIT_PROJECT,
        detail="无权删除项目告警渠道",
    )
    if not delete_alert_channel(project_id, channel_id):
        raise HTTPException(status_code=404, detail="告警渠道不存在")
    await record_audit_event(
        db,
        action="alert_channel.delete",
        resource_type="project_alert_channel",
        resource_id=channel_id,
        actor=current_user,
        ip_address=_client_ip(request),
        summary=f"Deleted alert channel {channel_id} from project {project_id}",
        details={"project_id": project_id, "channel_id": channel_id},
        commit=True,
    )
    return DeleteResponse(deleted=True, id=channel_id)


@router.post("/projects/{project_id}/alert-channels/{channel_id}/test")
async def test_project_alert_channel(
    project_id: str,
    channel_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, object]:
    await _auto_attr("require_project_permission", require_project_permission)(
        db,
        project_id,
        current_user,
        ProjectPermission.EDIT_PROJECT,
        detail="无权测试项目告警渠道",
    )
    channel = get_alert_channel(project_id, channel_id)
    if channel is None:
        raise HTTPException(status_code=404, detail="告警渠道不存在")
    sample_summary = {
        "task_id": "test",
        "task_name": "ShadowLens Alert Channel Test",
        "status": "completed",
        "audit_domain": "security",
        "findings_count": 1,
        "critical_count": 0,
        "high_count": 1,
        "medium_count": 0,
        "low_count": 0,
        "new_findings_count": 1,
    }
    return cast(
        dict[str, object],
        await _auto_attr("send_alert_channel", send_alert_channel)(
            channel,
            sample_summary,
            event="audit_completed",
            project_id=project_id,
        ),
    )
