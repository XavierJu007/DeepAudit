"""RFC 6455 WebSocket live security probe over stdlib asyncio sockets."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import ssl
import struct
from contextlib import suppress
from typing import Any

from app.utils.redaction import redact_secrets

from .common import _make_finding, _parse_ws_url, _redact_obj

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_MAX_WS_FRAME_BYTES = 65_536


def _build_ws_frame(payload: bytes, opcode: int = 0x1) -> bytes:
    mask_key = os.urandom(4)
    first = 0x80 | (opcode & 0x0F)
    n = len(payload)
    if n < 126:
        header = bytes((first, 0x80 | n))
    elif n < 65536:
        header = struct.pack("!BBH", first, 0x80 | 126, n)
    else:
        header = struct.pack("!BBQ", first, 0x80 | 127, n)
    masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
    return header + mask_key + masked


async def _read_ws_frame(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    hdr = await reader.readexactly(2)
    opcode = hdr[0] & 0x0F
    masked = bool(hdr[1] & 0x80)
    length = hdr[1] & 0x7F
    if length == 126:
        (length,) = struct.unpack("!H", await reader.readexactly(2))
    elif length == 127:
        (length,) = struct.unpack("!Q", await reader.readexactly(8))
    if length > _MAX_WS_FRAME_BYTES:
        raise ValueError(f"WebSocket frame too large: {length}")
    mask_key = await reader.readexactly(4) if masked else b""
    data = await reader.readexactly(length) if length else b""
    if masked:
        data = bytes(b ^ mask_key[i & 3] for i, b in enumerate(data))
    return opcode, data


async def _close_ws_writer(
    writer: asyncio.StreamWriter,
    *,
    send_close: bool = False,
    timeout_s: float = 0.5,
) -> None:
    try:
        if send_close:
            with suppress(Exception):
                writer.write(_build_ws_frame(b"", opcode=0x8))
                await asyncio.wait_for(writer.drain(), timeout=timeout_s)
    finally:
        writer.close()
    with suppress(Exception):
        await asyncio.wait_for(writer.wait_closed(), timeout=timeout_s)


async def _ws_handshake(
    scheme: str,
    host: str,
    port: int,
    path: str,
    origin: str | None,
    timeout_s: float,
) -> tuple[int, dict[str, str], asyncio.StreamReader | None, asyncio.StreamWriter | None]:
    ssl_ctx = ssl.create_default_context() if scheme == "wss" else None
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=ssl_ctx),
        timeout=timeout_s,
    )
    try:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((key + _WS_GUID).encode("ascii"), usedforsecurity=False).digest()
        ).decode("ascii")
        host_hdr = f"{host}:{port}" if port not in {80, 443} else host
        req_lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host_hdr}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
        ]
        if origin is not None:
            clean_origin = origin.replace("\r", "").replace("\n", "")
            req_lines.append(f"Origin: {clean_origin}")
        req_lines.extend(["", ""])
        writer.write("\r\n".join(req_lines).encode("latin-1", errors="replace"))
        await asyncio.wait_for(writer.drain(), timeout=timeout_s)

        raw_hdr = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout_s)
        lines = raw_hdr.decode("latin-1", errors="replace").split("\r\n")
        status_parts = lines[0].split(" ", 2)
        status_code = (
            int(status_parts[1])
            if len(status_parts) >= 2 and status_parts[1].isascii() and status_parts[1].isdigit()
            else 0
        )
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        if status_code == 101 and headers.get("sec-websocket-accept") == expected_accept:
            return status_code, headers, reader, writer
    except BaseException:
        await _close_ws_writer(writer)
        raise

    await _close_ws_writer(writer)
    return status_code, headers, None, None


async def probe_websocket_live(
    ws_url: str,
    allowed_origin: str | None = None,
    evil_origin: str = "https://evil.example",
    probe_message: str | None = None,
    timeout_s: float = 8.0,
) -> dict[str, Any]:
    """Probe a WebSocket endpoint for CSWSH (spoofed Origin) and unauth messaging."""
    scheme, host, port, path = _parse_ws_url(ws_url)
    verdict: dict[str, Any] = {
        "target_url": ws_url,
        "reachable": False,
        "evil_origin": evil_origin,
        "evil_origin_status": None,
        "cswsh_vulnerable": False,
        "allowed_origin_status": None,
        "unauth_handshake_accepted": False,
        "unauth_message_accepted": False,
        "echo_sample": None,
        "findings": [],
        "error": None,
    }
    try:
        # 1) Spoofed evil Origin handshake
        status, _, reader, writer = await _ws_handshake(
            scheme, host, port, path, evil_origin, timeout_s
        )
        verdict["reachable"] = True
        verdict["evil_origin_status"] = status
        if status == 101 and reader is not None and writer is not None:
            verdict["cswsh_vulnerable"] = True
            verdict["unauth_handshake_accepted"] = True
            verdict["findings"].append(
                _make_finding(
                    "websocket",
                    "WS-LIVE-CSWSH",
                    "high",
                    "WebSocket accepted upgrade handshake from spoofed Origin",
                    {"evil_origin": evil_origin, "status": status},
                    "CWE-346",
                )
            )
            try:
                if probe_message is not None:
                    await _test_ws_message(reader, writer, probe_message, verdict, timeout_s)
            finally:
                await _close_ws_writer(writer, send_close=True, timeout_s=min(timeout_s, 1.0))

        # 2) Optional allowed/default Origin handshake + message probe
        if allowed_origin or (probe_message is not None and not verdict["unauth_message_accepted"]):
            if not (verdict["cswsh_vulnerable"] and not allowed_origin):
                st2, _, r2, w2 = await _ws_handshake(
                    scheme, host, port, path, allowed_origin, timeout_s
                )
                verdict["allowed_origin_status"] = st2
                if st2 == 101 and r2 is not None and w2 is not None:
                    verdict["unauth_handshake_accepted"] = True
                    try:
                        if probe_message is not None and not verdict["unauth_message_accepted"]:
                            await _test_ws_message(r2, w2, probe_message, verdict, timeout_s)
                    finally:
                        await _close_ws_writer(w2, send_close=True, timeout_s=min(timeout_s, 1.0))
    except Exception as exc:
        verdict["error"] = redact_secrets(f"{type(exc).__name__}: {exc}")[:240]
    return verdict


async def _test_ws_message(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    message: str,
    verdict: dict[str, Any],
    timeout_s: float,
) -> None:
    writer.write(_build_ws_frame(message.encode("utf-8", errors="replace"), opcode=0x1))
    await asyncio.wait_for(writer.drain(), timeout=timeout_s)
    read_timeout = min(timeout_s, 2.0)
    try:
        opcode, payload = await asyncio.wait_for(_read_ws_frame(reader), timeout=read_timeout)
    except (TimeoutError, asyncio.IncompleteReadError):
        return
    if opcode == 0x8:
        # Close frame (e.g., 1008 policy violation / 4401 unauth)
        code = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else 1000
        verdict["echo_sample"] = f"CLOSE:{code}"
        return
    if opcode in {0x1, 0x2, 0xA}:
        verdict["unauth_message_accepted"] = True
        verdict["echo_sample"] = _redact_obj(payload.decode("utf-8", errors="replace"))
        verdict["findings"].append(
            _make_finding(
                "websocket",
                "WS-LIVE-UNAUTH-MESSAGE",
                "medium",
                "WebSocket accepted and responded to unauthenticated message",
                {"sample": verdict["echo_sample"]},
                "CWE-306",
            )
        )


__all__ = [
    "_WS_GUID",
    "_MAX_WS_FRAME_BYTES",
    "_build_ws_frame",
    "_read_ws_frame",
    "_close_ws_writer",
    "_ws_handshake",
    "probe_websocket_live",
    "_test_ws_message",
]
