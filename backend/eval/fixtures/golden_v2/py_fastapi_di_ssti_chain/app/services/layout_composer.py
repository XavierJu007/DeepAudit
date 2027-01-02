"""Banner layout composer assembling inline template markup."""

from __future__ import annotations

from app.renderers.jinja_engine import JinjaTemplateEngine


class LayoutComposer:
    """Wraps user-authored headlines into a banner template shell."""

    def __init__(self, engine: JinjaTemplateEngine) -> None:
        self.engine: JinjaTemplateEngine = engine

    def compose_banner(self, headline: str, context: dict[str, str]) -> str:
        template_source = (
            "<section class='banner'>"
            f"<h1>{headline}</h1>"
            "<p>Prepared for {{ recipient }} ({{ campaign }})</p>"
            "</section>"
        )
        return self.engine.render_raw_template(template_source, context)
