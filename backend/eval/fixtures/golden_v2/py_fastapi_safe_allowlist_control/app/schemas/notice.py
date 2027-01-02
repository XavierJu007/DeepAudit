"""Strict request and response schemas for notice rendering."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

ALLOWED_TEMPLATE_KEYS: frozenset[str] = frozenset({"welcome", "receipt", "reminder"})
ALLOWED_PAYLOAD_FIELDS: frozenset[str] = frozenset({"tenant_id", "recipient", "reference"})


class RenderNoticeRequest(BaseModel):
    template_key: Literal["welcome", "receipt", "reminder"]
    payload_json: str = Field(..., min_length=2, max_length=2048)


class RenderNoticeResponse(BaseModel):
    template_key: str
    tenant_id: str
    rendered_html: str
