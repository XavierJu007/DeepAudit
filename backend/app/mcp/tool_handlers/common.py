"""Shared validation, permission, normalization, and redaction helpers for MCP tools."""

from __future__ import annotations

import difflib
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote, urlsplit, urlunsplit

from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.permissions import ProjectPermission, require_project_permission
from app.mcp.protocol import (
    CONFLICT,
    INVALID_PARAMS,
    NOT_FOUND,
    PERMISSION_DENIED,
    MCPError,
    sanitize_mcp_text,
)
from app.models.agent_task import AgentFinding
from app.models.audit import AuditIssue
from app.models.project import Project
from app.models.user import User
from app.services.finding_diff import (
    normalize_agent_finding,
    normalize_audit_issue,
    normalize_rel_path,
)

from . import _mt_attr


def _str_field(value: object) -> str:
    """Safely extract a required string scalar from a SQLAlchemy 1.x ORM attribute."""
    if value is None:
        return ""
    return value if isinstance(value, str) else str(value)


def _opt_str_field(value: object) -> str | None:
    """Safely extract an optional string scalar from a SQLAlchemy 1.x ORM attribute."""
    if value is None:
        return None
    return value if isinstance(value, str) else str(value)


def _opt_int_field(value: object) -> int | None:
    """Safely extract an optional integer scalar from a SQLAlchemy 1.x ORM attribute."""
    return value if type(value) is int else None


def _translate_http_error(exc: HTTPException) -> MCPError:
    detail = str(exc.detail) if exc.detail is not None else "Request failed"
    if exc.status_code == 404:
        return MCPError(NOT_FOUND, detail)
    if exc.status_code in (401, 403):
        return MCPError(PERMISSION_DENIED, detail)
    if exc.status_code == 409:
        return MCPError(CONFLICT, detail)
    if exc.status_code in (400, 422):
        return MCPError(INVALID_PARAMS, detail)
    return MCPError(-32603, detail)


async def _require_permission(
    db: AsyncSession,
    project_id: str,
    current_user: User,
    permission: ProjectPermission,
) -> Project:
    req_perm = _mt_attr("require_project_permission", require_project_permission)
    try:
        project, _ = await req_perm(db, project_id, current_user, permission)
    except HTTPException as exc:
        raise _translate_http_error(exc) from None
    return project


def _require_str(args: dict[str, Any], key: str, *, max_len: int | None = None) -> str:
    value = args.get(key)
    if not isinstance(value, str) or not value.strip():
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' must be a non-empty string.")
    text = value.strip()
    if max_len is not None and len(text) > max_len:
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' exceeds max length {max_len}.")
    return text


def _optional_str(args: dict[str, Any], key: str, *, max_len: int | None = None) -> str | None:
    if key not in args or args[key] is None:
        return None
    value = args[key]
    if not isinstance(value, str):
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' must be a string.")
    text = value.strip()
    if max_len is not None and len(text) > max_len:
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' exceeds max length {max_len}.")
    return text or None


def _optional_int(
    args: dict[str, Any],
    key: str,
    *,
    default: int,
    minimum: int,
    maximum: int,
    clamp_max: bool = False,
) -> int:
    if key not in args or args[key] is None:
        return default
    value = args[key]
    if type(value) is not int:
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' must be an integer.")
    if value < minimum:
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' must be >= {minimum}.")
    if value > maximum:
        if clamp_max:
            return maximum
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' must be <= {maximum}.")
    return value


def _optional_bool(args: dict[str, Any], key: str, *, default: bool = False) -> bool:
    if key not in args or args[key] is None:
        return default
    value = args[key]
    if type(value) is not bool:
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' must be a boolean.")
    return value


def _optional_str_list(
    args: dict[str, Any],
    key: str,
    *,
    max_items: int,
    max_item_len: int = 128,
) -> list[str] | None:
    if key not in args or args[key] is None:
        return None
    value = args[key]
    if not isinstance(value, list):
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' must be an array of strings.")
    if len(value) > max_items:
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' exceeds max items {max_items}.")
    items: list[str] = []
    seen: set[str] = set()
    for entry in value:
        if not isinstance(entry, str) or not entry.strip():
            raise MCPError(INVALID_PARAMS, f"Parameter '{key}' must contain non-empty strings.")
        cleaned = entry.strip()
        if len(cleaned) > max_item_len:
            raise MCPError(
                INVALID_PARAMS, f"Entries in '{key}' must not exceed {max_item_len} characters."
            )
        if cleaned not in seen:
            seen.add(cleaned)
            items.append(cleaned)
    return items


def _timestamp_key(value: Any) -> float:
    if not isinstance(value, datetime):
        return 0.0
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC).timestamp()
    return value.astimezone(UTC).timestamp()


def _anchor_snippet(code_snippet: str | None, line_start: int | None) -> str | None:
    if not code_snippet:
        return None
    lines = code_snippet.splitlines()
    if not lines:
        return None
    start = line_start if isinstance(line_start, int) and line_start > 0 else 1
    return "\n".join(f"L{start + idx}: {line}" for idx, line in enumerate(lines))


def _safe_rel_path(path: str | None) -> str:
    if not path:
        return ""
    return normalize_rel_path(sanitize_mcp_text(str(path)))


def _safe_normalize_agent(finding: AgentFinding) -> dict[str, Any]:
    summary = normalize_agent_finding(finding)
    summary["file_path"] = _safe_rel_path(_opt_str_field(finding.file_path))
    return summary


def _safe_normalize_audit(issue: AuditIssue) -> dict[str, Any]:
    summary = normalize_audit_issue(issue)
    summary["file_path"] = _safe_rel_path(_opt_str_field(issue.file_path))
    return summary


def _build_remediation_diff(
    file_path: str, code_snippet: str | None, fix_code: str | None
) -> str | None:
    if not code_snippet or not fix_code:
        return None
    rel = file_path or "target"
    diff_lines = list(
        difflib.unified_diff(
            code_snippet.splitlines(),
            fix_code.splitlines(),
            fromfile=f"a/{rel}",
            tofile=f"b/{rel}",
            lineterm="",
        )
    )
    return "\n".join(diff_lines) if diff_lines else None


def _strip_url_userinfo(url: str | None) -> str | None:
    if not url:
        return url
    parsed = urlsplit(url)
    if parsed.scheme.lower() in ("http", "https") and "@" in parsed.netloc:
        _, _, hostport = parsed.netloc.rpartition("@")
        return urlunsplit((parsed.scheme, hostport, parsed.path, parsed.query, parsed.fragment))
    return url


def _extract_url_secrets(url: str | None) -> list[str]:
    if not url:
        return []
    parsed = urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https") or "@" not in parsed.netloc:
        return []
    secrets: list[str] = []
    userinfo, _, _ = parsed.netloc.rpartition("@")
    for candidate in (userinfo, parsed.username, parsed.password):
        if candidate:
            secrets.append(candidate)
            decoded = unquote(candidate)
            if decoded and decoded != candidate:
                secrets.append(decoded)
    return secrets
