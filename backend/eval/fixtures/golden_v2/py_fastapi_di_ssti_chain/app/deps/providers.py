"""FastAPI dependency providers for campaign rendering services."""

from __future__ import annotations

from app.renderers.jinja_engine import JinjaTemplateEngine
from app.services.campaign_service import CampaignRenderService
from app.services.layout_composer import LayoutComposer


def get_render_service() -> CampaignRenderService:
    """Build a request-scoped CampaignRenderService graph."""
    engine = JinjaTemplateEngine()
    composer = LayoutComposer(engine)
    return CampaignRenderService(composer)
