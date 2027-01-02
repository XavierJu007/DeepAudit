"""Campaign preview HTTP routes using FastAPI dependency injection."""

from __future__ import annotations

from app.deps.providers import get_render_service
from app.services.campaign_service import CampaignRenderService
from fastapi import APIRouter, Depends
from pydantic import BaseModel

router = APIRouter(prefix="/campaigns", tags=["campaigns"])


class BannerPreviewRequest(BaseModel):
    headline: str
    recipient_name: str
    campaign_code: str = "spring-launch"


@router.post("/preview")
def preview_campaign_banner(
    payload: BannerPreviewRequest,
    service: CampaignRenderService = Depends(get_render_service),
) -> dict[str, str]:
    rendered_html = service.render_preview(
        headline=payload.headline,
        recipient_name=payload.recipient_name,
        campaign_code=payload.campaign_code,
    )
    return {"campaign_code": payload.campaign_code, "html": rendered_html}
