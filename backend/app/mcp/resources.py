"""Read-only ShadowLens MCP resources (exact allowlist of 4 shadowlens:// URIs)."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import unquote

from sqlalchemy.ext.asyncio import AsyncSession

from app.mcp.protocol import INVALID_PARAMS, NOT_FOUND, MCPError, sanitize_mcp_payload
from app.mcp.tools import execute_tool_payload
from app.models.user import User
from app.services.zip_storage import is_valid_project_id

_ROUTE_MATRIX_URI_RE = re.compile(r"^shadowlens://projects/([^/]+)/route-matrix$")
_FINDINGS_URI_RE = re.compile(r"^shadowlens://projects/([^/]+)/findings$")

RESOURCE_SPECS: tuple[dict[str, str], ...] = (
    {
        "uri": "shadowlens://engines/status",
        "name": "Engine Status",
        "description": "Redacted Engine Doctor runtime health diagnostics.",
        "mimeType": "application/json",
    },
    {
        "uri": "shadowlens://projects",
        "name": "Projects",
        "description": "Active ShadowLens projects visible to the authenticated user.",
        "mimeType": "application/json",
    },
    {
        "uri": "shadowlens://projects/{project_id}/route-matrix",
        "name": "Project Route Matrix",
        "description": "Deterministic Route x Authz matrix for an authorized project.",
        "mimeType": "application/json",
    },
    {
        "uri": "shadowlens://projects/{project_id}/findings",
        "name": "Project Findings",
        "description": "Redacted finding summaries for an authorized project.",
        "mimeType": "application/json",
    },
)


def list_resource_specs() -> list[dict[str, str]]:
    """Return the exact list of 4 advertised shadowlens:// resources."""
    return [dict(spec) for spec in RESOURCE_SPECS]


def _validate_uri(uri: Any) -> str:
    if not isinstance(uri, str) or not uri.strip():
        raise MCPError(INVALID_PARAMS, "Resource URI must be a non-empty string.")
    if uri != uri.strip() or not uri.startswith("shadowlens://"):
        raise MCPError(INVALID_PARAMS, "Unsupported resource URI scheme.")
    if any(ch in uri for ch in ("\\", "?", "#")) or any(
        ord(ch) < 32 or ord(ch) == 127 for ch in uri
    ):
        raise MCPError(INVALID_PARAMS, "Malformed resource URI.")
    decoded = unquote(uri)
    if (
        "%" in uri
        or ".." in uri
        or ".." in decoded
        or "\\" in decoded
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in decoded)
    ):
        raise MCPError(INVALID_PARAMS, "Invalid or traversal resource URI.")
    return uri


def _validate_project_id(project_id: str) -> str:
    if not is_valid_project_id(project_id) or ".." in project_id:
        raise MCPError(INVALID_PARAMS, "Invalid project_id in resource URI.")
    return project_id


async def read_resource(
    uri: str,
    db: AsyncSession,
    current_user: User,
) -> dict[str, Any]:
    """Read an allowlisted shadowlens:// resource and return MCP resources/read payload."""
    clean_uri = _validate_uri(uri)

    if clean_uri == "shadowlens://engines/status":
        payload = await execute_tool_payload("get_engine_health", {}, db, current_user)
    elif clean_uri == "shadowlens://projects":
        payload = await execute_tool_payload("list_projects", {}, db, current_user)
    elif (match := _ROUTE_MATRIX_URI_RE.fullmatch(clean_uri)) is not None:
        project_id = _validate_project_id(match.group(1))
        payload = await execute_tool_payload(
            "get_route_matrix", {"project_id": project_id}, db, current_user
        )
    elif (match := _FINDINGS_URI_RE.fullmatch(clean_uri)) is not None:
        project_id = _validate_project_id(match.group(1))
        payload = await execute_tool_payload(
            "get_project_findings", {"project_id": project_id}, db, current_user
        )
    else:
        raise MCPError(NOT_FOUND, f"Unknown resource URI: {clean_uri}")

    sanitized = sanitize_mcp_payload(payload)
    return {
        "contents": [
            {
                "uri": clean_uri,
                "mimeType": "application/json",
                "text": json.dumps(sanitized, ensure_ascii=False),
            }
        ]
    }
