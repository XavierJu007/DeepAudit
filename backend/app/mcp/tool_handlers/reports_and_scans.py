"""MCP handlers for report export, instant snippet scan, governance overview, and symbolic prover."""

from __future__ import annotations

import asyncio
import base64
import codecs
import hashlib
import json
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import quote, unquote

from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.mcp.protocol import (
    INVALID_PARAMS,
    UNTRUSTED_DATA_NOTICE,
    MCPError,
    sanitize_mcp_text,
)
from app.models.user import User
from app.services.finding_diff import normalize_severity

from .common import (
    _optional_bool,
    _optional_int,
    _optional_str,
    _require_str,
    _translate_http_error,
)
from .specs import (
    _BINARY_EXPORT_FORMATS,
    _BINARY_PREVIEW_BYTES,
    _CONTENT_DISPOSITION_FILENAME_RE,
    _EXPORT_FORMAT_EXT,
    _EXPORT_FORMAT_MAP,
    _MAX_INSTANT_CODE_LEN,
    _MAX_MCP_INLINE_BASE64_BYTES,
    _MAX_MCP_INLINE_TEXT_BYTES,
    _MAX_SYMBOLIC_CODE_LEN,
    _SYMBOLIC_SINK_KIND_RE,
    _SYMBOLIC_VAR_NAME_RE,
    _TEXT_PREVIEW_CHARS,
    _VALID_EXPORT_LOCALES,
    _VALID_INSTANT_DOMAINS,
    _VALID_SYMBOLIC_LANGUAGES,
)


def _utf8_preview(raw_bytes: bytes, max_chars: int = _TEXT_PREVIEW_CHARS) -> str:
    sample = raw_bytes[: max_chars * 4 + 3]
    if len(raw_bytes) > len(sample):
        text = codecs.getincrementaldecoder("utf-8")(errors="replace").decode(
            sample, final=False
        )
    else:
        text = sample.decode("utf-8", errors="replace")
    return text[:max_chars]


async def _exec_shadowlens_export_report(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    from app.api.v1.endpoints.agent_tasks import generate_audit_report

    task_id = _require_str(args, "task_id")
    raw_fmt = _require_str(args, "format").lower()
    fmt = _EXPORT_FORMAT_MAP.get(raw_fmt)
    if fmt is None:
        raise MCPError(INVALID_PARAMS, f"Invalid export format: {raw_fmt}")
    locale = _optional_str(args, "locale", max_len=16) or "zh-CN"
    if locale not in _VALID_EXPORT_LOCALES:
        raise MCPError(INVALID_PARAMS, f"Invalid locale: {locale}")
    include_base64 = _optional_bool(args, "include_base64", default=False)
    include_content = _optional_bool(args, "include_content", default=True)
    default_max_bytes = (
        _MAX_MCP_INLINE_BASE64_BYTES
        if fmt in _BINARY_EXPORT_FORMATS
        else _MAX_MCP_INLINE_TEXT_BYTES
    )
    max_bytes = _optional_int(
        args,
        "max_bytes",
        default=default_max_bytes,
        minimum=1,
        maximum=_MAX_MCP_INLINE_BASE64_BYTES,
    )

    try:
        exported = await generate_audit_report(
            task_id=task_id,
            format=fmt,
            locale=locale,
            db=db,
            current_user=current_user,
        )
    except HTTPException as exc:
        raise _translate_http_error(exc) from None
    except OSError as exc:
        raise MCPError(
            -32603, sanitize_mcp_text(f"Export failed for format '{fmt}': {exc}")
        ) from None

    ext = _EXPORT_FORMAT_EXT[fmt]
    default_filename = f"shadowlens-report-{task_id[:8]}.{ext}"
    base: dict[str, Any] = {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "task_id": task_id,
        "format": fmt,
        "locale": locale,
    }

    if fmt == "json":
        raw_bytes = json.dumps(exported, ensure_ascii=False, default=str).encode("utf-8")
        content_type = "application/json"
        filename = default_filename
    else:
        headers = getattr(exported, "headers", {}) or {}
        content_type = str(
            getattr(exported, "media_type", None)
            or headers.get("content-type")
            or "application/octet-stream"
        )
        disposition = str(headers.get("content-disposition") or "")
        filename = default_filename
        utf8_marker = "filename*=UTF-8''"
        if utf8_marker in disposition:
            filename = unquote(disposition.split(utf8_marker, 1)[1].split(";", 1)[0].strip())
        else:
            match = _CONTENT_DISPOSITION_FILENAME_RE.search(disposition)
            if match:
                filename = match.group(1).strip()
        raw_body = getattr(exported, "body", b"")
        raw_bytes = raw_body if isinstance(raw_body, bytes) else bytes(raw_body)

    digest = hashlib.sha256(raw_bytes).hexdigest()
    download_path = (
        f"/api/v1/agent-tasks/{quote(task_id, safe='')}/export?format={fmt}&locale={locale}"
    )
    meta: dict[str, Any] = {
        **base,
        "content_type": content_type,
        "filename": filename,
        "size_bytes": len(raw_bytes),
        "sha256": digest,
        "download_path": download_path,
    }

    if fmt in _BINARY_EXPORT_FORMATS:
        meta["is_binary"] = True
        if include_content and include_base64 and len(raw_bytes) <= max_bytes:
            meta["content_base64"] = base64.b64encode(raw_bytes).decode("ascii")
            meta["truncated"] = False
        else:
            meta["base64_preview"] = base64.b64encode(
                raw_bytes[:_BINARY_PREVIEW_BYTES]
            ).decode("ascii")
            meta["truncated"] = True
        return meta

    meta["is_binary"] = False
    if not include_content or len(raw_bytes) > max_bytes:
        meta["content_preview"] = _utf8_preview(
            raw_bytes, max_chars=min(_TEXT_PREVIEW_CHARS, max_bytes)
        )
        meta["truncated"] = True
        return meta

    meta["content"] = exported if fmt == "json" else raw_bytes.decode("utf-8", errors="replace")
    meta["truncated"] = False
    return meta


async def _exec_shadowlens_instant_scan(args: dict[str, Any]) -> dict[str, Any]:
    from app.api.v1.endpoints.scan import (
        _resolve_instant_language,
        _run_deterministic_instant_analysis,
    )

    code = _require_str(args, "code", max_len=_MAX_INSTANT_CODE_LEN)
    language = _require_str(args, "language", max_len=32)
    audit_domain = (_optional_str(args, "audit_domain", max_len=16) or "security").lower()
    if audit_domain not in _VALID_INSTANT_DOMAINS:
        raise MCPError(INVALID_PARAMS, f"Invalid audit_domain: {audit_domain}")

    default_name, _ = _resolve_instant_language(language)
    raw_findings = await asyncio.to_thread(
        _run_deterministic_instant_analysis, code, language, audit_domain
    )

    findings: list[dict[str, Any]] = []
    by_domain: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    for item in raw_findings:
        copied = dict(item)
        raw_path = str(copied.get("file_path") or "").replace("\\", "/")
        copied["file_path"] = PurePosixPath(raw_path).name if raw_path else default_name
        dom = str(copied.get("issue_domain") or "security")
        sev = normalize_severity(copied.get("severity"))
        by_domain[dom] = by_domain.get(dom, 0) + 1
        by_severity[sev] = by_severity.get(sev, 0) + 1
        findings.append(copied)

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "language": language,
        "audit_domain": audit_domain,
        "llm_used": False,
        "total_findings": len(findings),
        "findings_by_domain": by_domain,
        "findings_by_severity": by_severity,
        "findings": findings,
    }


async def _exec_shadowlens_governance_overview(
    db: AsyncSession, current_user: User
) -> dict[str, Any]:
    from app.api.v1.endpoints.governance import get_global_governance_overview

    overview = await get_global_governance_overview(db=db, current_user=current_user)
    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        **overview,
    }


async def _exec_shadowlens_prove_sanitizer_bypass(args: dict[str, Any]) -> dict[str, Any]:
    from app.services.audit_engine.symbolic_constraint_prover import (
        prove_code_path_constraints,
    )

    code = _require_str(args, "code", max_len=_MAX_SYMBOLIC_CODE_LEN)
    sink_kind = _require_str(args, "sink_kind", max_len=64).lower()
    if not _SYMBOLIC_SINK_KIND_RE.match(sink_kind):
        raise MCPError(INVALID_PARAMS, f"Invalid sink_kind format: {sink_kind}")

    language = (_optional_str(args, "language", max_len=32) or "python").lower()
    if language not in _VALID_SYMBOLIC_LANGUAGES:
        raise MCPError(INVALID_PARAMS, f"Unsupported language: {language}")

    var_name = _optional_str(args, "var_name", max_len=128)
    if var_name is not None and not _SYMBOLIC_VAR_NAME_RE.match(var_name):
        raise MCPError(INVALID_PARAMS, f"Invalid var_name identifier: {var_name}")

    timeout_ms = _optional_int(args, "timeout_ms", default=1500, minimum=100, maximum=5000)

    try:
        result = await asyncio.to_thread(
            prove_code_path_constraints,
            code,
            sink_kind,
            language=language,
            var_name=var_name,
            timeout_ms=timeout_ms,
        )
    except ValueError as exc:
        raise MCPError(INVALID_PARAMS, str(exc)) from None

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        **result.to_dict(),
    }
