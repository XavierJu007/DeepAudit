"""Protected FastAPI routes for allowlisted notice rendering."""

from __future__ import annotations

from app.schemas.notice import RenderNoticeRequest, RenderNoticeResponse
from app.security.authz import (
    OperatorContext,
    assert_tenant_access,
    require_role_notice_editor,
)
from app.services.notice_service import parse_notice_payload, render_allowlisted_notice
from fastapi import APIRouter, Depends, HTTPException

router = APIRouter(
    prefix="/notices",
    tags=["notices"],
    dependencies=[Depends(require_role_notice_editor)],
)


@router.post("/render", response_model=RenderNoticeResponse)
def render_safe_notice(
    body: RenderNoticeRequest,
    operator: OperatorContext = Depends(require_role_notice_editor),
) -> RenderNoticeResponse:
    try:
        fields = parse_notice_payload(body.payload_json)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    assert_tenant_access(operator, fields["tenant_id"])
    rendered_html = render_allowlisted_notice(body.template_key, fields)
    return RenderNoticeResponse(
        template_key=body.template_key,
        tenant_id=fields["tenant_id"],
        rendered_html=rendered_html,
    )
