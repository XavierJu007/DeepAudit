"""Jinja2 template renderer evaluating dynamic template strings."""

from __future__ import annotations

from jinja2 import Environment, Template


class JinjaTemplateEngine:
    """Compiles and renders inline Jinja2 templates without sandboxing."""

    def __init__(self) -> None:
        self.env = Environment(autoescape=False)

    def render_raw_template(self, template_source: str, context: dict[str, str]) -> str:
        template = Template(template_source)
        return template.render(**context)
