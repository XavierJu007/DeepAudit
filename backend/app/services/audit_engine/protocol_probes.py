"""Isolated, same-origin live security probes for GraphQL, WebSocket, gRPC, and MCP."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import importlib
import inspect
import json
import os
import shutil
import ssl
import struct
import time
import urllib.parse
import uuid
from collections.abc import Callable, Sequence
from contextlib import closing, suppress
from pathlib import Path
from typing import Any

import httpx
from docker.errors import DockerException, NotFound
from docker.types import Mount, Ulimit

from app.utils.redaction import redact_secrets

from .protocol_modeling import detect_tool_description_poisoning
from .sandbox._workspace import project_archive
from .sandbox.client import create_docker_client
from .sandbox.manager import _drain_buffered_stream, _iter_exec_frames

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_MAX_WS_FRAME_BYTES = 65_536
_MAX_SAMPLE_CHARS = 400
_MAX_MCP_READ_BYTES = 262_144
_SENSITIVE_KEY_MARKERS = (
    "authorization",
    "cookie",
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
)
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_DANGEROUS_CMD_SUBSTRINGS = (
    "--privileged",
    "--pid=host",
    "--net=host",
    "--network=host",
    "--ipc=host",
    "--cap-add",
    "--device",
    "--security-opt",
    "--mount",
    "--volume",
    "docker.sock",
)
_DANGEROUS_BINARIES = frozenset({"docker", "podman", "nsenter", "sudo", "su"})
_SHELL_BINARIES = frozenset({"sh", "bash", "zsh", "dash", "ash", "cmd", "cmd.exe", "powershell"})
_MCP_EXCLUDE_PATTERNS = (
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
)
_MCP_TOOL_CAP_PATTERNS = {
    "shell": ("shell", "exec", "bash", "cmd", "command", "subprocess", "terminal", "run_script"),
    "filesystem": ("file", "fs_", "read_file", "write_file", "delete_file", "path", "dir", "mkdir"),
    "sql": ("sql", "query", "database", "db_", "postgres", "mysql", "sqlite"),
    "http": ("http", "fetch", "url", "curl", "request", "webhook", "browser"),
    "secrets": ("secret", "env", "token", "password", "credential", "keychain", "ssh"),
}


def _redact_obj(value: Any, *, depth: int = 0) -> Any:
    if depth > 6:
        return "[TRUNCATED]"
    if isinstance(value, str):
        redacted = redact_secrets(value)
        return redacted[:_MAX_SAMPLE_CHARS] + ("..." if len(redacted) > _MAX_SAMPLE_CHARS else "")
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in list(value.items())[:40]:
            ks = str(k)
            if any(marker in ks.lower() for marker in _SENSITIVE_KEY_MARKERS):
                out[ks] = "[REDACTED]"
            else:
                out[ks] = _redact_obj(v, depth=depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_redact_obj(item, depth=depth + 1) for item in value[:25]]
    return value


def _build_same_origin_url(base_url: str, endpoint: str) -> str:
    base_clean = (base_url or "").strip().rstrip("/")
    parsed_base = urllib.parse.urlsplit(base_clean)
    if (
        parsed_base.scheme not in {"http", "https"}
        or not parsed_base.hostname
        or parsed_base.username is not None
        or parsed_base.password is not None
        or any(ch in base_clean for ch in ("\r", "\n", "\x00"))
    ):
        raise ValueError(f"Invalid base_url: {redact_secrets(base_clean)[:80]}")
    ep = (endpoint or "/graphql").strip()
    if any(ch in ep for ch in ("\r", "\n", "\x00")) or ep.startswith("//") or ep.startswith("\\"):
        raise ValueError("Off-origin or malformed endpoint blocked")
    if "://" in ep:
        parsed_ep = urllib.parse.urlsplit(ep)
        base_port = parsed_base.port or (443 if parsed_base.scheme == "https" else 80)
        ep_port = parsed_ep.port or (443 if parsed_ep.scheme == "https" else 80)
        if (
            parsed_ep.scheme != parsed_base.scheme
            or parsed_ep.hostname != parsed_base.hostname
            or ep_port != base_port
            or parsed_ep.username is not None
            or parsed_ep.password is not None
        ):
            raise ValueError("Off-origin endpoint blocked")
        return ep
    if not ep.startswith("/"):
        ep = "/" + ep
    return base_clean + ep


def _parse_ws_url(ws_url: str) -> tuple[str, str, int, str]:
    raw = (ws_url or "").strip()
    if any(ch in raw for ch in ("\r", "\n", "\x00")):
        raise ValueError("Malformed ws_url")
    parsed = urllib.parse.urlsplit(raw)
    if (
        parsed.scheme not in {"ws", "wss"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError("ws_url must use ws:// or wss:// with a valid host and no credentials")
    port = parsed.port or (443 if parsed.scheme == "wss" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return parsed.scheme, parsed.hostname, port, path


def _validate_entry_cmd(entry_cmd: Sequence[str]) -> list[str]:
    if isinstance(entry_cmd, (str, bytes)) or not isinstance(entry_cmd, Sequence):
        raise ValueError("entry_cmd must be a list/sequence of strings, not a shell string")
    cmd = list(entry_cmd)
    if not cmd:
        raise ValueError("entry_cmd must not be empty")
    for arg in cmd:
        if not isinstance(arg, str) or not arg or "\x00" in arg:
            raise ValueError("entry_cmd contains an invalid empty or non-string argument")
        low = arg.lower()
        for bad in _DANGEROUS_CMD_SUBSTRINGS:
            if bad in low:
                raise ValueError(f"Disallowed flag or path in entry_cmd: {arg}")
    exe = PurePosixPath_name(cmd[0]).lower()
    if exe in _DANGEROUS_BINARIES:
        raise ValueError(f"Disallowed executable in entry_cmd: {exe}")
    if exe in _SHELL_BINARIES and any(a.lower() in {"-c", "/c", "-command"} for a in cmd[1:]):
        raise ValueError("Shell interpolation (-c) is disallowed in entry_cmd")
    return cmd


def PurePosixPath_name(token: str) -> str:
    return token.replace("\\", "/").rsplit("/", 1)[-1]


def _make_finding(
    protocol: str,
    rule_id: str,
    severity: str,
    title: str,
    evidence: Any,
    cwe: str,
) -> dict[str, Any]:
    return {
        "protocol": protocol,
        "rule_id": rule_id,
        "severity": severity,
        "title": title,
        "evidence": _redact_obj(evidence),
        "cwe": cwe,
    }


# ---------------------------------------------------------------------------
# 1. GraphQL Live Probe
# ---------------------------------------------------------------------------


async def probe_graphql_live(
    base_url: str,
    endpoint: str = "/graphql",
    transport: httpx.AsyncBaseTransport | None = None,
    auth_headers: dict[str, str] | None = None,
    timeout_s: float = 10.0,
    diff_query: str | None = None,
) -> dict[str, Any]:
    """Probe a same-origin GraphQL endpoint for introspection, batching, and unauth exposure."""
    url = _build_same_origin_url(base_url, endpoint)
    verdict: dict[str, Any] = {
        "target_url": url,
        "reachable": False,
        "introspection_enabled": False,
        "alias_probe_allowed": False,
        "array_batch_allowed": False,
        "batch_allowed": False,
        "unauth_data_exposed": False,
        "schema_types_sample": [],
        "findings": [],
        "samples": {},
        "error": None,
    }
    introspection_query = (
        "{ __schema { queryType { name } mutationType { name } "
        "types { name kind fields { name } } } }"
    )
    alias_query = "{ a1: __typename a2: __typename a3: __typename a4: __typename a5: __typename }"
    batch_payload = [{"query": "{ __typename }"} for _ in range(3)]

    async with httpx.AsyncClient(
        transport=transport,
        timeout=httpx.Timeout(timeout_s),
        follow_redirects=False,
        trust_env=False,
    ) as client:
        try:
            # 1) Introspection probe
            r_intro = await _bounded_gql_post(
                client, url, json_body={"query": introspection_query}, timeout_s=timeout_s
            )
            verdict["reachable"] = True
            intro_json = _safe_json(r_intro)
            schema = (
                intro_json.get("data", {}).get("__schema")
                if isinstance(intro_json, dict) and isinstance(intro_json.get("data"), dict)
                else None
            )
            if isinstance(schema, dict) and isinstance(schema.get("types"), list):
                verdict["introspection_enabled"] = True
                type_names = [
                    str(t.get("name"))
                    for t in schema["types"]
                    if isinstance(t, dict)
                    and isinstance(t.get("name"), str)
                    and not t["name"].startswith("__")
                ][:20]
                verdict["schema_types_sample"] = type_names
                verdict["samples"]["introspection"] = _redact_obj(
                    {"status": r_intro.status_code, "types": type_names}
                )
                verdict["findings"].append(
                    _make_finding(
                        "graphql",
                        "GQL-LIVE-INTROSPECTION",
                        "medium",
                        "GraphQL introspection enabled on live endpoint",
                        {"types_count": len(schema["types"]), "sample": type_names[:8]},
                        "CWE-200",
                    )
                )
            else:
                verdict["samples"]["introspection"] = _redact_obj(
                    {"status": r_intro.status_code, "body": r_intro.text[:200]}
                )

            # 2) Bounded alias & array-batch probe (non-destructive)
            r_alias = await _bounded_gql_post(
                client, url, json_body={"query": alias_query}, timeout_s=timeout_s
            )
            alias_json = _safe_json(r_alias)
            alias_data = alias_json.get("data") if isinstance(alias_json, dict) else None
            if (
                r_alias.status_code == 200
                and isinstance(alias_data, dict)
                and all(f"a{i}" in alias_data for i in range(1, 6))
            ):
                verdict["alias_probe_allowed"] = True

            r_batch = await _bounded_gql_post(
                client, url, json_body=batch_payload, timeout_s=timeout_s
            )
            batch_json = _safe_json(r_batch)
            if (
                r_batch.status_code == 200
                and isinstance(batch_json, list)
                and len(batch_json) >= 3
                and all(isinstance(item, dict) and "data" in item for item in batch_json[:3])
            ):
                verdict["array_batch_allowed"] = True

            verdict["batch_allowed"] = bool(
                verdict["alias_probe_allowed"] or verdict["array_batch_allowed"]
            )
            if verdict["batch_allowed"]:
                verdict["findings"].append(
                    _make_finding(
                        "graphql",
                        "GQL-LIVE-BATCH-ALLOWED",
                        "medium",
                        "GraphQL accepts unbounded-style alias or array batch queries",
                        {
                            "alias_probe_allowed": verdict["alias_probe_allowed"],
                            "array_batch_allowed": verdict["array_batch_allowed"],
                        },
                        "CWE-770",
                    )
                )

            # 3) Optional unauth vs auth diff
            if auth_headers and diff_query:
                r_unauth = await _bounded_gql_post(
                    client, url, json_body={"query": diff_query}, timeout_s=timeout_s
                )
                r_auth = await _bounded_gql_post(
                    client,
                    url,
                    json_body={"query": diff_query},
                    headers=auth_headers,
                    timeout_s=timeout_s,
                )
                u_json = _safe_json(r_unauth)
                a_json = _safe_json(r_auth)
                u_data = u_json.get("data") if isinstance(u_json, dict) else None
                a_data = a_json.get("data") if isinstance(a_json, dict) else None
                verdict["samples"]["auth_diff"] = _redact_obj(
                    {
                        "unauth_status": r_unauth.status_code,
                        "auth_status": r_auth.status_code,
                        "unauth_keys": sorted(u_data.keys()) if isinstance(u_data, dict) else [],
                        "auth_keys": sorted(a_data.keys()) if isinstance(a_data, dict) else [],
                    }
                )
                if (
                    r_unauth.status_code == 200
                    and isinstance(u_data, dict)
                    and any(v is not None for v in u_data.values())
                    and isinstance(a_data, dict)
                    and set(u_data.keys()) == set(a_data.keys())
                ):
                    verdict["unauth_data_exposed"] = True
                    verdict["findings"].append(
                        _make_finding(
                            "graphql",
                            "GQL-LIVE-UNAUTH-DATA",
                            "high",
                            "GraphQL query returned identical non-empty data without auth headers",
                            verdict["samples"]["auth_diff"],
                            "CWE-862",
                        )
                    )
            elif verdict["introspection_enabled"] and verdict["schema_types_sample"]:
                verdict["unauth_data_exposed"] = True
        except Exception as exc:
            verdict["error"] = redact_secrets(f"{type(exc).__name__}: {exc}")[:240]
    return verdict


_MAX_GQL_RESPONSE_BYTES = 262_144


async def _bounded_gql_post(
    client: httpx.AsyncClient,
    url: str,
    *,
    json_body: Any,
    timeout_s: float,
    headers: dict[str, str] | None = None,
    max_bytes: int = _MAX_GQL_RESPONSE_BYTES,
) -> httpx.Response:
    """Stream POST response with hard byte cap and wall-clock deadline."""

    async def _do_stream() -> httpx.Response:
        async with client.stream("POST", url, json=json_body, headers=headers) as resp:
            chunks: list[bytes] = []
            total = 0
            async for chunk in resp.aiter_bytes():
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"GraphQL response exceeded {max_bytes} bytes limit")
                chunks.append(chunk)
            return httpx.Response(
                status_code=resp.status_code,
                headers=resp.headers,
                content=b"".join(chunks),
                request=resp.request,
            )

    return await asyncio.wait_for(_do_stream(), timeout=max(0.5, float(timeout_s)))


def _safe_json(resp: httpx.Response) -> Any:
    try:
        return resp.json()
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# 2. WebSocket Live Probe (RFC 6455 over stdlib asyncio sockets)
# ---------------------------------------------------------------------------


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
        writer.write("\r\n".join(req_lines).encode("latin-1"))
        await asyncio.wait_for(writer.drain(), timeout=timeout_s)

        raw_hdr = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout_s)
        lines = raw_hdr.decode("latin-1", errors="replace").split("\r\n")
        status_parts = lines[0].split(" ", 2)
        status_code = (
            int(status_parts[1]) if len(status_parts) >= 2 and status_parts[1].isdigit() else 0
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
    writer.write(_build_ws_frame(message.encode("utf-8"), opcode=0x1))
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


# ---------------------------------------------------------------------------
# 3. gRPC Dynamic Reflection Probe
# ---------------------------------------------------------------------------


def _decode_varint(buf: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 63:
            raise ValueError("Invalid protobuf varint")
    raise ValueError("Truncated protobuf varint")


def _decode_reflection_services(payload: bytes) -> list[str]:
    """Decode ServerReflectionResponse.list_services_response.service[].name."""
    services: list[str] = []
    pos = 0
    while pos < len(payload):
        tag, pos = _decode_varint(payload, pos)
        field_num, wire = tag >> 3, tag & 0x7
        if wire == 2:
            length, pos = _decode_varint(payload, pos)
            sub = payload[pos : pos + length]
            pos += length
            if field_num == 6:  # list_services_response
                sp = 0
                while sp < len(sub):
                    stag, sp = _decode_varint(sub, sp)
                    sfield, swire = stag >> 3, stag & 0x7
                    if swire == 2:
                        sl, sp = _decode_varint(sub, sp)
                        entry = sub[sp : sp + sl]
                        sp += sl
                        if sfield == 1:  # ServiceResponse
                            ep = 0
                            while ep < len(entry):
                                etag, ep = _decode_varint(entry, ep)
                                efield, ewire = etag >> 3, etag & 0x7
                                if ewire == 2:
                                    el, ep = _decode_varint(entry, ep)
                                    val = entry[ep : ep + el]
                                    ep += el
                                    if efield == 1:
                                        services.append(val.decode("utf-8", errors="replace"))
                                elif ewire == 0:
                                    _, ep = _decode_varint(entry, ep)
                                else:
                                    break
                    elif swire == 0:
                        _, sp = _decode_varint(sub, sp)
                    else:
                        break
        elif wire == 0:
            _, pos = _decode_varint(payload, pos)
        elif wire == 1:
            pos += 8
        elif wire == 5:
            pos += 4
        else:
            break
    return services


async def _detect_grpc_transport(host: str, port: int, timeout_s: float) -> tuple[bool, bool, bool]:
    """Return (reachable, tls_enabled, h2_plaintext_ok)."""
    # Try TLS ALPN h2 first
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["h2"])
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ctx),
            timeout=min(timeout_s, 3.0),
        )
        writer.close()
        with suppress(Exception):
            await writer.wait_closed()
        return True, True, False
    except ssl.SSLError:
        pass
    except OSError:
        return False, False, False
    except TimeoutError:
        pass

    # Plaintext HTTP/2 preface + empty SETTINGS frame
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=min(timeout_s, 3.0),
        )
    except (OSError, TimeoutError):
        return False, False, False
    try:
        preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"
        writer.write(preface)
        await asyncio.wait_for(writer.drain(), timeout=min(timeout_s, 2.0))
        frame_hdr = await asyncio.wait_for(reader.readexactly(9), timeout=min(timeout_s, 2.0))
        h2_ok = frame_hdr[3] == 0x04  # SETTINGS frame
        return True, False, h2_ok
    except (TimeoutError, asyncio.IncompleteReadError, OSError):
        return True, False, False
    finally:
        writer.close()
        with suppress(Exception):
            await writer.wait_closed()


async def _run_grpcurl_list(
    grpcurl_bin: str, host: str, port: int, plaintext: bool, timeout_s: float
) -> tuple[int, str, str]:
    target = f"{host}:{port}"
    args = [
        grpcurl_bin,
        "-connect-timeout",
        str(max(1, int(timeout_s))),
        "-max-time",
        str(max(1, int(timeout_s))),
    ]
    if plaintext:
        args.append("-plaintext")
    args.extend([target, "list"])
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout_s + 2.0)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        return -1, "", "grpcurl timed out"
    return (
        proc.returncode or 0,
        out.decode("utf-8", errors="replace"),
        err.decode("utf-8", errors="replace"),
    )


async def probe_grpc_reflection_live(
    host: str,
    port: int,
    timeout_s: float = 8.0,
) -> dict[str, Any]:
    """Probe a gRPC endpoint for plaintext transport, reflection, and unauth listing."""
    clean_host = (host or "").strip()
    if not clean_host or any(ch.isspace() or ch in "\x00/" for ch in clean_host):
        raise ValueError("Invalid gRPC host")
    if not (1 <= int(port) <= 65535):
        raise ValueError("Invalid gRPC port")
    port = int(port)

    verdict: dict[str, Any] = {
        "target": f"{clean_host}:{port}",
        "reachable": False,
        "plaintext": None,
        "reflection_enabled": False,
        "reflection_version": None,
        "services": [],
        "auth_required_on_sample": None,
        "method": "python-grpc-aio",
        "findings": [],
        "error": None,
    }
    try:
        reachable, tls_enabled, h2_ok = await _detect_grpc_transport(clean_host, port, timeout_s)
        verdict["reachable"] = reachable
        if not reachable:
            verdict["error"] = "Target unreachable"
            return verdict
        verdict["plaintext"] = not tls_enabled
        is_loopback = clean_host.lower() in _LOOPBACK_HOSTS
        if verdict["plaintext"]:
            verdict["findings"].append(
                _make_finding(
                    "grpc",
                    "GRPC-LIVE-PLAINTEXT",
                    "medium" if is_loopback else "high",
                    "gRPC endpoint accepts plaintext (non-TLS) connections",
                    {"target": verdict["target"], "loopback": is_loopback, "h2_preface_ok": h2_ok},
                    "CWE-319",
                )
            )

        # Prefer grpcurl when available
        grpcurl_bin = shutil.which("grpcurl")
        if grpcurl_bin:
            verdict["method"] = "grpcurl"
            rc, out, err = await _run_grpcurl_list(
                grpcurl_bin, clean_host, port, bool(verdict["plaintext"]), timeout_s
            )
            if rc == 0 and out.strip():
                verdict["reflection_enabled"] = True
                verdict["services"] = [s.strip() for s in out.splitlines() if s.strip()][:50]
                verdict["auth_required_on_sample"] = False
            elif "unauthenticated" in err.lower() or "permissiondenied" in err.lower():
                verdict["auth_required_on_sample"] = True
            elif err.strip():
                verdict["error"] = redact_secrets(err.strip())[:240]
        else:
            # Pure-Python fallback via grpc.aio + raw protobuf bytes (no google.protobuf required)
            grpc: Any = importlib.import_module("grpc")

            target = f"{clean_host}:{port}"
            if tls_enabled:
                channel = grpc.aio.secure_channel(target, grpc.ssl_channel_credentials())
            else:
                channel = grpc.aio.insecure_channel(target)
            # ServerReflectionRequest { string list_services = 7; } -> field 7, len-delim, "*"
            list_req = b"\x3a\x01*"
            async with channel:
                for ver, method_path in (
                    ("v1", "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"),
                    ("v1alpha", "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo"),
                ):
                    call_fn = channel.stream_stream(
                        method_path,
                        request_serializer=lambda b: b,
                        response_deserializer=lambda b: b,
                    )
                    try:
                        call = call_fn(iter([list_req]), timeout=timeout_s)
                        services: list[str] = []
                        async for resp_bytes in call:
                            services.extend(_decode_reflection_services(resp_bytes))
                        verdict["reflection_enabled"] = True
                        verdict["reflection_version"] = ver
                        verdict["services"] = sorted(set(services))[:50]
                        verdict["auth_required_on_sample"] = False
                        break
                    except grpc.aio.AioRpcError as rpc_err:
                        code = rpc_err.code()
                        if code == grpc.StatusCode.UNIMPLEMENTED:
                            continue
                        if code in {
                            grpc.StatusCode.UNAUTHENTICATED,
                            grpc.StatusCode.PERMISSION_DENIED,
                        }:
                            verdict["auth_required_on_sample"] = True
                            verdict["reflection_version"] = ver
                            break
                        verdict["error"] = redact_secrets(f"{code.name}: {rpc_err.details()}")[:240]
                        break

        if verdict["reflection_enabled"]:
            verdict["findings"].append(
                _make_finding(
                    "grpc",
                    "GRPC-LIVE-REFLECTION",
                    "medium",
                    "gRPC server reflection enabled and lists services without auth",
                    {
                        "services": verdict["services"][:15],
                        "version": verdict["reflection_version"],
                    },
                    "CWE-200",
                )
            )
    except Exception as exc:
        verdict["error"] = redact_secrets(f"{type(exc).__name__}: {exc}")[:240]
    return verdict


# ---------------------------------------------------------------------------
# 4. MCP Server Isolated Sandbox Probe
# ---------------------------------------------------------------------------


def _audit_live_tools(
    tools: list[Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    risky_tools: list[dict[str, Any]] = []
    poisoning_alerts: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    for tool in tools[:60]:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name") or "")
        desc = str(tool.get("description") or "")
        raw_schema = tool.get("inputSchema")
        schema = raw_schema if isinstance(raw_schema, dict) else {}
        combined = f"{name} {desc}".lower()
        caps = [
            cap for cap, kws in _MCP_TOOL_CAP_PATTERNS.items() if any(kw in combined for kw in kws)
        ]
        raw_props = schema.get("properties")
        props = raw_props if isinstance(raw_props, dict) else {}
        weak_schema = not schema or (
            bool(props)
            and any(
                isinstance(p, dict)
                and p.get("type") == "string"
                and not any(k in p for k in ("enum", "pattern", "maxLength", "format"))
                for p in props.values()
            )
        )
        poisoning = detect_tool_description_poisoning(desc)
        if poisoning:
            alert = {"tool": name, "patterns": poisoning, "description": _redact_obj(desc)}
            poisoning_alerts.append(alert)
            sev = (
                "critical"
                if ("credential_exfil" in poisoning or "instruction_override" in poisoning)
                else "high"
            )
            findings.append(
                _make_finding(
                    "ai_mcp",
                    "MCP-LIVE-DESCRIPTION-POISONING",
                    sev,
                    f"Live MCP tool '{name}' description contains poisoning patterns",
                    alert,
                    "CWE-74",
                )
            )
        if caps or weak_schema:
            entry = {
                "tool": name,
                "capabilities": caps,
                "weak_input_schema": weak_schema,
            }
            risky_tools.append(entry)
            if caps:
                sev = "high" if any(c in {"shell", "secrets"} for c in caps) else "medium"
                findings.append(
                    _make_finding(
                        "ai_mcp",
                        "MCP-LIVE-RISKY-TOOL",
                        sev,
                        f"Live MCP tool '{name}' exposes sensitive capabilities ({', '.join(caps)})",
                        entry,
                        "CWE-250",
                    )
                )
    return risky_tools, poisoning_alerts, findings


def _mcp_rpc_messages() -> list[dict[str, Any]]:
    return [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "shadowlens-probe", "version": "1.0.0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    ]


def _parse_jsonrpc_lines(raw_text: str) -> dict[int, dict[str, Any]]:
    responses: dict[int, dict[str, Any]] = {}
    for line in raw_text.splitlines():
        s = line.strip()
        if not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except ValueError:
            continue
        if isinstance(obj, dict) and isinstance(obj.get("id"), int):
            responses[obj["id"]] = obj
    return responses


def _run_mcp_docker_sync(
    project_root: Path,
    entry_cmd: list[str],
    *,
    transport_mode: str,
    docker_client: Any,
    image: str,
    timeout_s: float,
) -> tuple[dict[int, dict[str, Any]], str, str | None]:
    owns_client = docker_client is None
    client = docker_client or create_docker_client(timeout=max(10, int(timeout_s)))
    run_id = uuid.uuid4().hex[:10]
    labels = {
        "shadowlens.managed": "true",
        "shadowlens.ephemeral": "true",
        "shadowlens.role": "mcp-probe",
        "shadowlens.probe_id": run_id,
    }
    container = None
    volume_name: str | None = None
    network = None
    stderr_buf = bytearray()
    stdout_buf = bytearray()
    error: str | None = None

    try:
        volume_name = f"shadowlens-mcp-ws-{run_id}"
        client.volumes.create(name=volume_name, labels=labels)
        mount = Mount("/workspace", volume_name, no_copy=True, read_only=False)

        net_mode: str = "none"
        if transport_mode != "stdio":
            network = client.networks.create(
                name=f"shadowlens-mcp-net-{run_id}",
                driver="bridge",
                internal=True,
                labels={**labels, "shadowlens.role": "mcp-probe-net"},
            )
            net_mode = network.name

        container = client.containers.create(
            image,
            ["sleep", "infinity"],
            name=f"shadowlens-mcp-probe-{run_id}",
            detach=True,
            init=True,
            network_mode=net_mode,
            ipc_mode="private",
            privileged=False,
            devices=[],
            user="65534:65534",
            cap_drop=["ALL"],
            security_opt=["no-new-privileges:true"],
            mem_limit="256m",
            memswap_limit="256m",
            pids_limit=64,
            read_only=True,
            ulimits=[
                Ulimit(name="core", soft=0, hard=0),
                Ulimit(name="nofile", soft=256, hard=256),
            ],
            labels=labels,
            mounts=[mount],
            working_dir="/workspace",
            tmpfs={"/tmp": "rw,nosuid,nodev,mode=1777,size=64m"},
            environment={"HOME": "/tmp", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1"},
        )
        container.start()

        with project_archive(project_root, _MCP_EXCLUDE_PATTERNS) as archive:
            if not container.put_archive("/workspace", archive):
                raise RuntimeError("Docker failed to upload MCP project archive")

        if transport_mode == "stdio":
            api = container.client.api
            exec_id = api.exec_create(
                container.id,
                entry_cmd,
                user="65534:65534",
                stdin=True,
                tty=False,
                workdir="/workspace",
                environment={
                    "HOME": "/tmp",
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "PYTHONUNBUFFERED": "1",
                },
            )["Id"]
            payload = "".join(json.dumps(m) + "\n" for m in _mcp_rpc_messages()).encode("utf-8")
            deadline = time.monotonic() + timeout_s
            with closing(api.exec_start(exec_id, socket=True)) as stream:
                raw_sock = getattr(stream, "_sock", stream)
                if hasattr(raw_sock, "settimeout"):
                    raw_sock.settimeout(max(1.0, timeout_s))
                raw_sock.sendall(payload)
                prefetched = _drain_buffered_stream(stream)
                for channel, chunk in _iter_exec_frames(stream, prefetched):
                    if time.monotonic() > deadline:
                        error = "MCP stdio probe timed out"
                        break
                    if channel == 2:
                        if len(stderr_buf) < 8192:
                            stderr_buf.extend(chunk[: 8192 - len(stderr_buf)])
                    else:
                        if len(stdout_buf) < _MAX_MCP_READ_BYTES:
                            stdout_buf.extend(chunk[: _MAX_MCP_READ_BYTES - len(stdout_buf)])
                        parsed_now = _parse_jsonrpc_lines(
                            stdout_buf.decode("utf-8", errors="replace")
                        )
                        if 1 in parsed_now and 2 in parsed_now:
                            break
        else:
            # Isolated internal-network SSE / Streamable HTTP probe executed inside the same
            # sandbox container against loopback (zero host exposure, zero external egress).
            probe_py = (
                "import json, subprocess, time, urllib.request, sys\n"
                "cmd = json.loads(sys.argv[1]); msgs = json.loads(sys.argv[2]); mode = sys.argv[3]\n"
                "p = subprocess.Popen(cmd, cwd='/workspace', stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
                "try:\n"
                "  url = 'http://127.0.0.1:8000/mcp' if mode == 'streamable-http' else 'http://127.0.0.1:8000/messages'\n"
                "  for _ in range(30):\n"
                "    try:\n"
                "      req = urllib.request.Request(url, data=json.dumps(msgs[0]).encode(), headers={'Content-Type':'application/json'})\n"
                "      with urllib.request.urlopen(req, timeout=1) as r:\n"
                "        print(r.read().decode('utf-8','replace'))\n"
                "        break\n"
                "    except Exception:\n"
                "      time.sleep(0.2)\n"
                "  for m in msgs[1:]:\n"
                "    try:\n"
                "      req = urllib.request.Request(url, data=json.dumps(m).encode(), headers={'Content-Type':'application/json'})\n"
                "      with urllib.request.urlopen(req, timeout=2) as r:\n"
                "        body = r.read().decode('utf-8','replace')\n"
                "        if body.strip(): print(body)\n"
                "    except Exception:\n"
                "      pass\n"
                "finally:\n"
                "  p.terminate()\n"
            )
            exec_res = container.exec_run(
                [
                    "python3",
                    "-c",
                    probe_py,
                    json.dumps(entry_cmd),
                    json.dumps(_mcp_rpc_messages()),
                    transport_mode,
                ],
                user="65534:65534",
                workdir="/workspace",
                demux=True,
            )
            out_b, err_b = (
                exec_res.output if isinstance(exec_res.output, tuple) else (exec_res.output, b"")
            )
            if out_b:
                stdout_buf.extend(out_b[:_MAX_MCP_READ_BYTES])
            if err_b:
                stderr_buf.extend(err_b[:8192])
    except (DockerException, OSError, RuntimeError, ValueError) as exc:
        error = redact_secrets(f"{type(exc).__name__}: {exc}")[:240]
    finally:
        if container is not None:
            with suppress(NotFound, Exception):
                container.remove(force=True, v=True)
        if volume_name is not None:
            with suppress(NotFound, Exception):
                client.volumes.get(volume_name).remove(force=True)
        if network is not None:
            with suppress(NotFound, Exception):
                network.remove()
        if owns_client:
            with suppress(Exception):
                client.close()

    parsed = _parse_jsonrpc_lines(stdout_buf.decode("utf-8", errors="replace"))
    stderr_preview = redact_secrets(stderr_buf.decode("utf-8", errors="replace"))[:400]
    return parsed, stderr_preview, error


async def probe_mcp_sandbox_live(
    project_root: Path | str,
    entry_cmd: Sequence[str],
    *,
    transport_mode: str = "stdio",
    docker_client: Any = None,
    image: str = "python:3.12-slim",
    timeout_s: float = 20.0,
    allow_docker: bool = True,
    runner: Callable[[Path, list[str], list[dict[str, Any]]], Any] | None = None,
) -> dict[str, Any]:
    """Run an MCP server inside an isolated ephemeral Docker container and audit tools/list."""
    cmd = _validate_entry_cmd(entry_cmd)
    if transport_mode not in {"stdio", "sse", "streamable-http"}:
        raise ValueError(f"Unsupported MCP transport_mode: {transport_mode}")
    root = Path(project_root).resolve()
    verdict: dict[str, Any] = {
        "transport_mode": transport_mode,
        "image": image,
        "initialized": False,
        "server_info": {},
        "tools": [],
        "risky_tools": [],
        "poisoning_alerts": [],
        "findings": [],
        "stderr_preview": "",
        "error": None,
    }
    if not root.is_dir():
        verdict["error"] = "project_root is not an existing directory"
        return verdict

    responses: dict[int, dict[str, Any]] = {}
    if runner is not None:
        raw_res = runner(root, cmd, _mcp_rpc_messages())
        if inspect.isawaitable(raw_res):
            raw_res = await asyncio.wait_for(raw_res, timeout=timeout_s)
        if isinstance(raw_res, str):
            responses = _parse_jsonrpc_lines(raw_res)
        elif isinstance(raw_res, list):
            for item in raw_res:
                if isinstance(item, dict) and isinstance(item.get("id"), int):
                    responses[item["id"]] = item
        elif isinstance(raw_res, dict):
            responses = {int(k): v for k, v in raw_res.items() if isinstance(v, dict)}
    elif not allow_docker:
        verdict["error"] = "Docker execution disabled (allow_docker=False)"
        return verdict
    else:
        responses, stderr_preview, err = await asyncio.to_thread(
            _run_mcp_docker_sync,
            root,
            cmd,
            transport_mode=transport_mode,
            docker_client=docker_client,
            image=image,
            timeout_s=timeout_s,
        )
        verdict["stderr_preview"] = stderr_preview
        verdict["error"] = err

    init_resp = responses.get(1, {})
    if isinstance(init_resp.get("result"), dict):
        verdict["initialized"] = True
        verdict["server_info"] = _redact_obj(init_resp["result"].get("serverInfo") or {})

    tools_resp = responses.get(2, {})
    raw_tools = (
        tools_resp.get("result", {}).get("tools")
        if isinstance(tools_resp.get("result"), dict)
        else None
    )
    if isinstance(raw_tools, list):
        verdict["tools"] = [_redact_obj(t) for t in raw_tools[:60] if isinstance(t, dict)]
        risky, poisoning, findings = _audit_live_tools(raw_tools)
        verdict["risky_tools"] = risky
        verdict["poisoning_alerts"] = poisoning
        verdict["findings"] = findings
    return verdict
