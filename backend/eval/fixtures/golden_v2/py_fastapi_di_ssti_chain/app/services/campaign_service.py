"""Application service orchestrating campaign banner previews."""

from __future__ import annotations

from app.services.layout_composer import LayoutComposer


class CampaignRenderService:
    """Normalizes preview metadata and delegates layout rendering."""

    def __init__(self, composer: LayoutComposer) -> None:
        self.composer: LayoutComposer = composer

    def render_preview(
        self,
        headline: str,
        recipient_name: str,
        campaign_code: str,
    ) -> str:
        context = {
            "recipient": recipient_name.strip() or "Customer",
            "campaign": campaign_code.strip(),
        }
        return self.composer.compose_banner(headline, context)
