"""Safe JSON parsing and allowlisted Jinja2 SandboxedEnvironment rendering."""

from __future__ import annotations

import json

from app.schemas.notice import ALLOWED_PAYLOAD_FIELDS, ALLOWED_TEMPLATE_KEYS
from jinja2.sandbox import SandboxedEnvironment

TEMPLATE_ALLOWLIST: dict[str, str] = {
    "welcome": "<p>Welcome, {{ recipient }} (ref: {{ reference }}).</p>",
    "receipt": "<p>Receipt confirmed for {{ recipient }}: {{ reference }}.</p>",
    "reminder": "<p>Reminder for {{ recipient }} regarding {{ reference }}.</p>",
}

sandbox_env = SandboxedEnvironment(autoescape=True)


def parse_notice_payload(raw_json: str) -> dict[str, str]:
    """Decode structured JSON notice fields using strict key and type allowlists."""
    decoded = json.loads(raw_json)
    if not isinstance(decoded, dict):
        raise ValueError("Notice payload must be a JSON object")

    unknown_keys = set(decoded) - ALLOWED_PAYLOAD_FIELDS
    if unknown_keys:
        raise ValueError("Unexpected payload fields")

    parsed: dict[str, str] = {}
    for field_name in ALLOWED_PAYLOAD_FIELDS:
        value = decoded.get(field_name)
        if not isinstance(value, str) or not value.strip() or len(value) > 120:
            raise ValueError(f"Invalid field: {field_name}")
        parsed[field_name] = value.strip()
    return parsed


def render_allowlisted_notice(template_key: str, fields: dict[str, str]) -> str:
    """Render only a fixed allowlisted template through a sandboxed autoescaping engine."""
    if template_key not in ALLOWED_TEMPLATE_KEYS:
        raise ValueError("Template key is not allowlisted")
    template_body = TEMPLATE_ALLOWLIST[template_key]
    compiled = sandbox_env.from_string(template_body)
    return compiled.render(
        recipient=fields["recipient"],
        reference=fields["reference"],
    )
