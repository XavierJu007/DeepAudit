"""HTTP handshake, header parsing, authentication, and error response helpers for ASGI streams."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import quote

from fastapi import HTTPException

from app.api.deps import get_current_user
from app.db.session import AsyncSessionLocal
from app.models.user import User

from . import _nsh_attr
from .protocol_and_framing import STREAM_TRANSPORT_GRPC, redact_safe_text


def _header_map(scope: dict[str, Any]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for raw_name, raw_value in scope.get("headers") or ():
        name = raw_name.decode("latin-1").lower()
        value = raw_value.decode("latin-1")
        headers[name] = value
    return headers


def _extract_bearer_token(auth_header: str | None) -> str | None:
    if not auth_header:
        return None
    parts = auth_header.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


async def _send_json_error(
    send: Callable[[dict[str, Any]], Awaitable[None]],
    status_code: int,
    detail: str,
    *,
    transport: str,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
    grpc_status: bytes | None = None,
    grpc_message: str | None = None,
) -> None:
    body = json.dumps({"detail": detail}, ensure_ascii=False).encode("utf-8")
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json"),
        (b"cache-control", b"no-store"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    if transport == STREAM_TRANSPORT_GRPC and grpc_status is not None:
        headers.append((b"grpc-status", grpc_status))
        if grpc_message:
            headers.append((b"grpc-message", quote(grpc_message, safe="").encode("ascii")))
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


async def authenticate_stream_request(
    scope: dict[str, Any],
    send: Callable[[dict[str, Any]], Awaitable[None]],
    *,
    transport: str,
    content_type_validator: Callable[[str | None], bool],
) -> User | None:
    """Validate HTTP method, Bearer credentials, and media type before opening a stream."""
    send_err_fn: Callable[..., Awaitable[None]] = _nsh_attr("_send_json_error", _send_json_error)
    header_map_fn: Callable[[dict[str, Any]], dict[str, str]] = _nsh_attr(
        "_header_map", _header_map
    )
    bearer_fn: Callable[[str | None], str | None] = _nsh_attr(
        "_extract_bearer_token", _extract_bearer_token
    )
    session_factory = _nsh_attr("AsyncSessionLocal", AsyncSessionLocal)
    get_user_fn: Callable[..., Awaitable[User]] = _nsh_attr("get_current_user", get_current_user)
    redact_fn: Callable[..., str] = _nsh_attr("redact_safe_text", redact_safe_text)

    method = str(scope.get("method") or "").upper()
    if method != "POST":
        await send_err_fn(
            send,
            405,
            "Method Not Allowed",
            transport=transport,
            extra_headers=[(b"allow", b"POST")],
            grpc_status=b"12",
            grpc_message="method not allowed",
        )
        return None

    headers = header_map_fn(scope)
    token = bearer_fn(headers.get("authorization"))
    if not token:
        await send_err_fn(
            send,
            401,
            "无法验证凭据",
            transport=transport,
            extra_headers=[(b"www-authenticate", b"Bearer")],
            grpc_status=b"16",
            grpc_message="unauthenticated",
        )
        return None

    async with session_factory() as db:
        try:
            current_user = await get_user_fn(db=db, token=token)
        except HTTPException as exc:
            if exc.status_code in (401, 404):
                await send_err_fn(
                    send,
                    401,
                    "无法验证凭据",
                    transport=transport,
                    extra_headers=[(b"www-authenticate", b"Bearer")],
                    grpc_status=b"16",
                    grpc_message="unauthenticated",
                )
                return None
            await send_err_fn(
                send,
                exc.status_code,
                redact_fn(exc.detail, max_len=200),
                transport=transport,
                grpc_status=b"7",
                grpc_message="permission denied",
            )
            return None

    if not content_type_validator(headers.get("content-type")):
        await send_err_fn(
            send,
            415,
            "Unsupported Media Type",
            transport=transport,
            grpc_status=b"3",
            grpc_message="unsupported media type",
        )
        return None

    return current_user
