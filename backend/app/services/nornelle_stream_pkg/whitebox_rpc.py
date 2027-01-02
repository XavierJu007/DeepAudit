"""Whitebox RPC execution over an authenticated Nornelle stream session."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from typing import Any

from fastapi import HTTPException
from pydantic import ValidationError

from app.core.permissions import ProjectPermission, require_project_permission
from app.db.session import AsyncSessionLocal
from app.models.project import Project
from app.models.user import User

from . import _nsh_attr
from .hub import NornelleStreamHub, _StreamSessionState, nornelle_stream_hub
from .protocol_and_framing import (
    _MAX_ERROR_CHARS,
    _format_validation_error,
    logger,
    now_rfc3339,
    redact_safe_text,
)


async def execute_whitebox_rpc(
    session: _StreamSessionState,
    kind: str,
    msg: dict[str, Any],
    enqueue: Callable[..., Awaitable[None]],
) -> None:
    """Validate, authorize, and dispatch a whitebox reverse-slice or diff-cone RPC."""
    now_fn: Callable[[], str] = _nsh_attr("now_rfc3339", now_rfc3339)
    redact_fn: Callable[..., str] = _nsh_attr("redact_safe_text", redact_safe_text)
    max_error = int(_nsh_attr("_MAX_ERROR_CHARS", _MAX_ERROR_CHARS))
    fmt_val_err: Callable[[ValidationError], str] = _nsh_attr(
        "_format_validation_error", _format_validation_error
    )
    session_factory = _nsh_attr("AsyncSessionLocal", AsyncSessionLocal)
    user_cls = _nsh_attr("User", User)
    req_perm_fn: Callable[..., Awaitable[tuple[Project, Any]]] = _nsh_attr(
        "require_project_permission", require_project_permission
    )
    perm_enum = _nsh_attr("ProjectPermission", ProjectPermission)
    log: logging.Logger = _nsh_attr("logger", logger)
    hub: NornelleStreamHub = _nsh_attr("nornelle_stream_hub", nornelle_stream_hub)

    msg_id = str(msg.get("id") or "").strip()
    raw_payload = msg.get("payload")
    env_project_id = str(msg.get("project_id") or "").strip()
    body_project_id = (
        str(raw_payload.get("project_id") or "").strip() if isinstance(raw_payload, dict) else ""
    )

    async def _send_error(error_text: str, project_id: str = "") -> None:
        envelope: dict[str, Any] = {
            "kind": "error",
            "timestamp": now_fn(),
            "error": redact_fn(error_text, max_len=max_error),
        }
        if msg_id:
            envelope["id"] = msg_id
        if project_id:
            envelope["project_id"] = project_id
        await enqueue(envelope)

    if not isinstance(raw_payload, dict):
        await _send_error("payload must be a JSON object", env_project_id)
        return

    if env_project_id and body_project_id and env_project_id != body_project_id:
        await _send_error("project_id mismatch", env_project_id)
        return

    project_id = env_project_id or body_project_id
    if not project_id:
        await _send_error("project_id is required")
        return

    from app.services.nornelle_whitebox import (
        DiffConeRequestModel,
        ReverseSliceRequestModel,
        compute_project_diff_cone_with_meta,
        compute_project_reverse_slice_with_meta,
    )

    req_data = {**raw_payload, "project_id": project_id}
    req_model: ReverseSliceRequestModel | DiffConeRequestModel
    try:
        if kind == "reverse_slice_request":
            req_model = ReverseSliceRequestModel.model_validate(req_data)
        else:
            req_model = DiffConeRequestModel.model_validate(req_data)
    except ValidationError as exc:
        await _send_error(fmt_val_err(exc), project_id)
        return

    started = time.perf_counter()
    try:
        async with session_factory() as db:
            user = await db.get(user_cls, session.user_id, populate_existing=True)
            if user is None or not user.is_active:
                await _send_error("无法验证凭据", project_id)
                return
            project, _ = await req_perm_fn(db, project_id, user, perm_enum.VIEW)
            if isinstance(req_model, ReverseSliceRequestModel):
                result, cache_hit = await compute_project_reverse_slice_with_meta(
                    db, project, user, req_model, source="shadowlens_stream"
                )
                resp_kind = "reverse_slice_response"
            else:
                result, cache_hit = await compute_project_diff_cone_with_meta(
                    db, project, user, req_model
                )
                resp_kind = "diff_cone_response"
    except HTTPException as exc:
        await _send_error(str(exc.detail), project_id)
        return
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        log.exception("Nornelle stream RPC failed kind=%s project=%s", kind, project_id)
        await _send_error(str(exc), project_id)
        return

    elapsed_ms = (time.perf_counter() - started) * 1000.0
    if kind == "reverse_slice_request":
        hub.record_reverse_slice(
            project_id=project_id, latency_ms=elapsed_ms, cache_hit=bool(cache_hit)
        )
    else:
        hub.record_diff_cone(
            project_id=project_id, latency_ms=elapsed_ms, cache_hit=bool(cache_hit)
        )

    resp_envelope: dict[str, Any] = {
        "kind": resp_kind,
        "project_id": project_id,
        "timestamp": now_fn(),
        "payload": result,
    }
    if msg_id:
        resp_envelope["id"] = msg_id
    await enqueue(resp_envelope)
