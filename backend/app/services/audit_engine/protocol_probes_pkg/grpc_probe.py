"""gRPC dynamic reflection and transport security live probe."""

from __future__ import annotations

import asyncio
import importlib
import shutil
import ssl
from contextlib import suppress
from typing import Any

from app.utils.redaction import redact_secrets

from .common import _LOOPBACK_HOSTS, _make_finding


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
    if not clean_host or any(
        ch.isspace() or ch in "\x00/" or 0xD800 <= ord(ch) <= 0xDFFF for ch in clean_host
    ):
        raise ValueError("Invalid gRPC host")
    if isinstance(port, bool) or not (1 <= int(port) <= 65535):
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


__all__ = [
    "_decode_varint",
    "_decode_reflection_services",
    "_detect_grpc_transport",
    "_run_grpcurl_list",
    "probe_grpc_reflection_live",
]
