#!/usr/bin/env python3
"""Policy-enforcing Docker Socket Proxy for ShadowLens hardened deployments.

Zero-dependency Python 3.12 stdlib reverse proxy placed between ``backend`` and
``/var/run/docker.sock`` on an ``internal: true`` Docker network.

Unlike path-only HAProxy socket proxies (where ``PRIVILEGED=0`` is a no-op and
JSON request bodies are never inspected), this proxy enforces:
1. Strict HTTP path canonicalization + method/route allowlist (denies swarm,
   nodes, secrets, configs, services, tasks, auth, build, commit, plugins,
   system, image pulls, container update/export).
2. Case-insensitive, duplicate-key-rejecting JSON body validation on:
   - ``POST /containers/create``: blocks ``Privileged=true``, host bind mounts
     (``Binds`` host paths / ``Mounts`` with ``Type != volume|tmpfs``),
     ``PidMode``/``IpcMode``/``UTSMode``/``UsernsMode``/``CgroupnsMode`` host
     or container sharing, ``NetworkMode=host|container:*``, ``CapAdd``,
     ``Devices``, ``DeviceCgroupRules``, ``DeviceRequests``, ``VolumesFrom``,
     ``Sysctls``, ``Runtime``, ``MaskedPaths``/``ReadonlyPaths`` overrides,
     and unconfined ``SecurityOpt``.
   - ``POST /containers/{id}/exec``: blocks ``Privileged=true``.
   - ``POST /volumes/create``: blocks non-local drivers and ``DriverOpts``.
   - ``POST /networks/create``: requires ``Internal: true`` on ``bridge`` only.
3. Bounded concurrency + socket timeouts + ``Upgrade: tcp`` stream hijacking
   for ``exec_start`` and ``attach_socket``.
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import selectors
import signal
import socket
import threading
import urllib.parse
from typing import Any

MAX_HEADER_BYTES = 64 * 1024
MAX_POLICY_BODY_BYTES = 2 * 1024 * 1024
CLIENT_READ_TIMEOUT_S = 30.0
UPSTREAM_CONNECT_TIMEOUT_S = 10.0
UPSTREAM_RELAY_TIMEOUT_S = 600.0
DEFAULT_MAX_CONCURRENT_CONNS = 64

_VERSION_PREFIX_RE = re.compile(r"^/v[0-9]+\.[0-9]+(?=/|$)")
_VOLUME_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_NAMED_BIND_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9_.-]{0,127}):(/[^:\x00]+)(?::([A-Za-z0-9,_-]+))?$"
)
_ID_SEG = r"[A-Za-z0-9_.-]+"
_IMAGE_SEG = r"[A-Za-z0-9._:@/-]+"

_ALLOWED_ROUTES: tuple[tuple[frozenset[str], re.Pattern[str], str | None], ...] = (
    (frozenset({"GET", "HEAD"}), re.compile(r"^/_ping$"), None),
    (frozenset({"GET"}), re.compile(r"^/version$"), None),
    (frozenset({"GET"}), re.compile(r"^/info$"), None),
    (frozenset({"GET"}), re.compile(r"^/images/json$"), None),
    (frozenset({"GET"}), re.compile(rf"^/images/{_IMAGE_SEG}/json$"), None),
    (frozenset({"GET"}), re.compile(r"^/containers/json$"), None),
    (frozenset({"POST"}), re.compile(r"^/containers/create$"), "container_create"),
    (frozenset({"GET"}), re.compile(rf"^/containers/{_ID_SEG}/json$"), None),
    (
        frozenset({"POST"}),
        re.compile(rf"^/containers/{_ID_SEG}/(?:start|stop|kill|wait|attach)$"),
        None,
    ),
    (frozenset({"DELETE"}), re.compile(rf"^/containers/{_ID_SEG}$"), None),
    (frozenset({"GET"}), re.compile(rf"^/containers/{_ID_SEG}/logs$"), None),
    (
        frozenset({"GET", "HEAD", "PUT"}),
        re.compile(rf"^/containers/{_ID_SEG}/archive$"),
        None,
    ),
    (frozenset({"POST"}), re.compile(rf"^/containers/{_ID_SEG}/exec$"), "exec_create"),
    (frozenset({"POST"}), re.compile(rf"^/exec/{_ID_SEG}/start$"), None),
    (frozenset({"GET"}), re.compile(rf"^/exec/{_ID_SEG}/json$"), None),
    (frozenset({"GET"}), re.compile(r"^/volumes$"), None),
    (frozenset({"POST"}), re.compile(r"^/volumes/create$"), "volume_create"),
    (frozenset({"GET", "DELETE"}), re.compile(rf"^/volumes/{_ID_SEG}$"), None),
    (frozenset({"GET"}), re.compile(r"^/networks$"), None),
    (frozenset({"POST"}), re.compile(r"^/networks/create$"), "network_create"),
    (frozenset({"GET", "DELETE"}), re.compile(rf"^/networks/{_ID_SEG}$"), None),
    (
        frozenset({"POST"}),
        re.compile(rf"^/networks/{_ID_SEG}/(?:connect|disconnect)$"),
        None,
    ),
)

_FORBIDDEN_SECURITY_OPTS = (
    "seccomp=unconfined",
    "seccomp:unconfined",
    "apparmor=unconfined",
    "apparmor:unconfined",
    "label=disable",
    "label:disable",
    "systempaths=unconfined",
    "systempaths:unconfined",
    "no-new-privileges:false",
    "no-new-privileges=false",
)


class PolicyDenied(Exception):
    """Raised when an HTTP request violates the Docker socket security policy."""

    def __init__(self, message: str, status: int = 403) -> None:
        super().__init__(message)
        self.message = message
        self.status = status


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    seen_lower: set[str] = set()
    for key, val in pairs:
        low = key.lower()
        if low in seen_lower:
            raise PolicyDenied(f"duplicate JSON key (case-insensitive): {key!r}", status=400)
        seen_lower.add(low)
        out[key] = val
    return out


def parse_strict_json(raw: bytes) -> dict[str, Any]:
    if not raw.strip():
        return {}
    try:
        parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except PolicyDenied:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PolicyDenied(f"invalid JSON payload: {exc}", status=400) from None
    if not isinstance(parsed, dict):
        raise PolicyDenied("JSON request body must be an object", status=400)
    return parsed


def _ci_map(obj: dict[str, Any]) -> dict[str, Any]:
    return {k.lower(): v for k, v in obj.items()}


def _is_truthy_flag(value: Any) -> bool:
    if value is None or value is False or value == 0 or value == "":
        return False
    return True


def _validate_named_bind(entry: Any) -> None:
    if not isinstance(entry, str):
        raise PolicyDenied("HostConfig.Binds entries must be strings")
    if "docker.sock" in entry.lower():
        raise PolicyDenied("docker.sock mount is forbidden")
    match = _NAMED_BIND_RE.match(entry)
    if not match:
        raise PolicyDenied(f"host bind mount is forbidden: {entry!r}")
    src = match.group(1)
    if not _VOLUME_NAME_RE.match(src):
        raise PolicyDenied(f"invalid named volume in Binds: {src!r}")


def _validate_mounts(mounts: Any) -> None:
    if mounts is None:
        return
    if not isinstance(mounts, list):
        raise PolicyDenied("HostConfig.Mounts must be a list")
    for item in mounts:
        if not isinstance(item, dict):
            raise PolicyDenied("HostConfig.Mounts entries must be objects")
        ci = _ci_map(item)
        mtype = str(ci.get("type") or "").strip().lower()
        if mtype not in ("volume", "tmpfs"):
            raise PolicyDenied(f"HostConfig.Mounts type {mtype!r} is forbidden")
        if mtype == "volume":
            src = ci.get("source")
            if src is not None and src != "":
                if not isinstance(src, str) or not _VOLUME_NAME_RE.match(src):
                    raise PolicyDenied(f"invalid volume source in Mounts: {src!r}")
                if "docker.sock" in src.lower():
                    raise PolicyDenied("docker.sock mount is forbidden")
            vol_opts = ci.get("volumeoptions")
            if isinstance(vol_opts, dict):
                vci = _ci_map(vol_opts)
                if vci.get("driverconfig"):
                    raise PolicyDenied("VolumeOptions.DriverConfig is forbidden")


def validate_container_create(payload: dict[str, Any]) -> None:
    ci = _ci_map(payload)
    host_cfg_raw = ci.get("hostconfig")
    if host_cfg_raw is None:
        return
    if not isinstance(host_cfg_raw, dict):
        raise PolicyDenied("HostConfig must be a JSON object", status=400)
    hc = _ci_map(host_cfg_raw)

    if _is_truthy_flag(hc.get("privileged")):
        raise PolicyDenied("HostConfig.Privileged=true is forbidden")

    binds = hc.get("binds")
    if binds is not None:
        if not isinstance(binds, list):
            raise PolicyDenied("HostConfig.Binds must be a list")
        for entry in binds:
            _validate_named_bind(entry)

    _validate_mounts(hc.get("mounts"))

    for ns_key in ("pidmode", "ipcmode", "utsmode", "usernsmode", "cgroupnsmode"):
        val = hc.get(ns_key)
        if val is not None:
            norm = str(val).strip().lower()
            if norm not in ("", "private"):
                raise PolicyDenied(f"HostConfig.{ns_key}={val!r} is forbidden")

    net_mode = hc.get("networkmode")
    if net_mode is not None:
        norm_net = str(net_mode).strip().lower()
        if norm_net == "host" or norm_net.startswith(("container:", "ns:")):
            raise PolicyDenied(f"HostConfig.NetworkMode={net_mode!r} is forbidden")

    for list_key in (
        "capadd",
        "devices",
        "devicecgrouprules",
        "devicerequests",
        "volumesfrom",
    ):
        val = hc.get(list_key)
        if val:
            raise PolicyDenied(f"HostConfig.{list_key} is forbidden")

    if hc.get("sysctls"):
        raise PolicyDenied("HostConfig.Sysctls is forbidden")

    if hc.get("runtime"):
        raise PolicyDenied("HostConfig.Runtime override is forbidden")

    for path_key in ("maskedpaths", "readonlypaths"):
        if path_key in hc and hc[path_key] is not None:
            raise PolicyDenied(f"HostConfig.{path_key} override is forbidden")

    sec_opts = hc.get("securityopt")
    if sec_opts is not None:
        if not isinstance(sec_opts, list):
            raise PolicyDenied("HostConfig.SecurityOpt must be a list")
        for opt in sec_opts:
            low_opt = str(opt).strip().lower()
            if any(bad in low_opt for bad in _FORBIDDEN_SECURITY_OPTS):
                raise PolicyDenied(f"HostConfig.SecurityOpt entry {opt!r} is forbidden")


def validate_exec_create(payload: dict[str, Any]) -> None:
    ci = _ci_map(payload)
    if _is_truthy_flag(ci.get("privileged")):
        raise PolicyDenied("Exec Privileged=true is forbidden")


def validate_volume_create(payload: dict[str, Any]) -> None:
    ci = _ci_map(payload)
    driver = str(ci.get("driver") or "").strip().lower()
    if driver not in ("", "local"):
        raise PolicyDenied(f"Volume driver {driver!r} is forbidden")
    if ci.get("driveropts"):
        raise PolicyDenied("Volume DriverOpts are forbidden")


def validate_network_create(payload: dict[str, Any]) -> None:
    ci = _ci_map(payload)
    if ci.get("internal") is not True:
        raise PolicyDenied("Network creation requires Internal=true")
    driver = str(ci.get("driver") or "").strip().lower()
    if driver not in ("", "bridge"):
        raise PolicyDenied(f"Network driver {driver!r} is forbidden")
    if ci.get("options"):
        raise PolicyDenied("Network Options override is forbidden")


_POLICY_VALIDATORS = {
    "container_create": validate_container_create,
    "exec_create": validate_exec_create,
    "volume_create": validate_volume_create,
    "network_create": validate_network_create,
}


def authorize_route(method: str, raw_target: str) -> str | None:
    """Validate method + canonicalized path; return policy kind or raise PolicyDenied."""
    if not raw_target.startswith("/"):
        raise PolicyDenied("request target must start with '/'", status=400)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_target):
        raise PolicyDenied("control characters in request target", status=400)

    parsed = urllib.parse.urlsplit(raw_target)
    raw_path = parsed.path
    lower_path = raw_path.lower()
    if (
        ".." in raw_path
        or "//" in raw_path
        or "\\" in raw_path
        or "%2e" in lower_path
        or "%2f" in lower_path
        or "%5c" in lower_path
    ):
        raise PolicyDenied(f"path traversal or encoded separator rejected: {raw_path!r}")

    norm_path = _VERSION_PREFIX_RE.sub("", raw_path, count=1) or "/"
    upper_method = method.upper()
    for methods, pattern, policy_kind in _ALLOWED_ROUTES:
        if upper_method in methods and pattern.match(norm_path):
            return policy_kind
    raise PolicyDenied(f"Docker API route denied: {upper_method} {norm_path}")


def _send_json_error(conn: socket.socket, status: int, message: str) -> None:
    reason = {
        400: "Bad Request",
        403: "Forbidden",
        413: "Payload Too Large",
        502: "Bad Gateway",
    }.get(status, "Error")
    body = json.dumps({"message": message}, ensure_ascii=True).encode("utf-8")
    resp = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii") + body
    try:
        conn.sendall(resp)
    except OSError:
        pass


def _read_until_header_end(conn: socket.socket) -> tuple[bytes, bytes]:
    buf = bytearray()
    while True:
        idx = buf.find(b"\r\n\r\n")
        if idx != -1:
            return bytes(buf[:idx]), bytes(buf[idx + 4 :])
        if len(buf) >= MAX_HEADER_BYTES:
            raise PolicyDenied("HTTP headers exceed maximum size", status=400)
        chunk = conn.recv(min(4096, MAX_HEADER_BYTES - len(buf)))
        if not chunk:
            raise EOFError("client closed before completing headers")
        buf.extend(chunk)


def _parse_headers(raw_head: bytes) -> tuple[str, str, str, list[tuple[str, str]]]:
    lines = raw_head.split(b"\r\n")
    if not lines:
        raise PolicyDenied("empty HTTP request", status=400)
    parts = lines[0].decode("latin1").split(" ")
    if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
        raise PolicyDenied("malformed HTTP request line", status=400)
    method, target, version = parts
    headers: list[tuple[str, str]] = []
    for raw_line in lines[1:]:
        if b":" not in raw_line:
            raise PolicyDenied("malformed HTTP header line", status=400)
        name, val = raw_line.split(b":", 1)
        headers.append((name.decode("latin1").strip(), val.decode("latin1").strip()))
    return method, target, version, headers


def _extract_body_framing(headers: list[tuple[str, str]]) -> tuple[int | None, bool, bool]:
    content_lengths: list[int] = []
    is_chunked = False
    is_upgrade = False
    for name, val in headers:
        low = name.lower()
        if low == "content-length":
            try:
                cl = int(val)
            except ValueError:
                raise PolicyDenied("invalid Content-Length", status=400) from None
            if cl < 0:
                raise PolicyDenied("negative Content-Length", status=400)
            content_lengths.append(cl)
        elif low == "transfer-encoding":
            if "chunked" in val.lower():
                is_chunked = True
            else:
                raise PolicyDenied("unsupported Transfer-Encoding", status=400)
        elif low == "upgrade" and val:
            is_upgrade = True
        elif low == "connection" and "upgrade" in val.lower():
            is_upgrade = True
    if len(content_lengths) > 1 or (content_lengths and is_chunked):
        raise PolicyDenied("ambiguous HTTP body framing", status=400)
    return (content_lengths[0] if content_lengths else None), is_chunked, is_upgrade


def _read_exact_body(conn: socket.socket, initial: bytes, length: int, limit: int) -> bytes:
    if length > limit:
        raise PolicyDenied("JSON request body exceeds policy limit", status=413)
    buf = bytearray(initial[:length])
    while len(buf) < length:
        chunk = conn.recv(min(16384, length - len(buf)))
        if not chunk:
            raise PolicyDenied("truncated HTTP request body", status=400)
        buf.extend(chunk)
    return bytes(buf)


def _read_chunked_body(conn: socket.socket, initial: bytes, limit: int) -> bytes:
    raw = bytearray(initial)
    out = bytearray()

    def _fill(min_bytes: int = 1) -> None:
        while len(raw) < min_bytes:
            chunk = conn.recv(16384)
            if not chunk:
                raise PolicyDenied("truncated chunked request body", status=400)
            raw.extend(chunk)

    while True:
        while b"\r\n" not in raw:
            chunk = conn.recv(4096)
            if not chunk:
                raise PolicyDenied("truncated chunk header", status=400)
            raw.extend(chunk)
            if len(raw) > MAX_HEADER_BYTES:
                raise PolicyDenied("chunk header too large", status=400)
        line_end = raw.find(b"\r\n")
        size_token = bytes(raw[:line_end]).split(b";", 1)[0].strip()
        del raw[: line_end + 2]
        try:
            chunk_size = int(size_token, 16)
        except ValueError:
            raise PolicyDenied("invalid chunk size", status=400) from None
        if chunk_size < 0 or len(out) + chunk_size > limit:
            raise PolicyDenied("chunked body exceeds policy limit", status=413)
        if chunk_size == 0:
            return bytes(out)
        _fill(chunk_size + 2)
        out.extend(raw[:chunk_size])
        if raw[chunk_size : chunk_size + 2] != b"\r\n":
            raise PolicyDenied("malformed chunk terminator", status=400)
        del raw[: chunk_size + 2]


def _relay_bidirectional(
    client: socket.socket, upstream: socket.socket, initial_client_bytes: bytes
) -> None:
    if initial_client_bytes:
        upstream.sendall(initial_client_bytes)
    client.setblocking(False)
    upstream.setblocking(False)
    sel = selectors.DefaultSelector()
    sel.register(client, selectors.EVENT_READ, data="c2u")
    sel.register(upstream, selectors.EVENT_READ, data="u2c")
    try:
        while sel.get_map():
            events = sel.select(timeout=UPSTREAM_RELAY_TIMEOUT_S)
            if not events:
                break
            for key, _ in events:
                src: socket.socket = key.fileobj  # type: ignore[assignment]
                dst = upstream if key.data == "c2u" else client
                try:
                    data = src.recv(32768)
                except BlockingIOError:
                    continue
                except OSError:
                    data = b""
                if not data:
                    sel.unregister(src)
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    continue
                dst.setblocking(True)
                try:
                    dst.settimeout(30.0)
                    dst.sendall(data)
                finally:
                    dst.setblocking(False)
    except OSError:
        pass
    finally:
        sel.close()


class DockerSocketPolicyProxy:
    """Bounded TCP -> Unix Docker socket proxy enforcing JSON body policies."""

    def __init__(
        self,
        *,
        bind_host: str = "0.0.0.0",
        bind_port: int = 2375,
        docker_socket: str = "/var/run/docker.sock",
        max_concurrent_conns: int = DEFAULT_MAX_CONCURRENT_CONNS,
    ) -> None:
        self.bind_host = bind_host
        self.bind_port = int(bind_port)
        self.docker_socket = docker_socket
        self._max_conns = max(1, int(max_concurrent_conns))
        self._sem = threading.BoundedSemaphore(self._max_conns)
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=self._max_conns, thread_name_prefix="docker-proxy"
        )
        self._stop = threading.Event()
        self._server_sock: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self.bound_port = 0

    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.bind_host, self.bind_port))
        sock.listen(64)
        sock.settimeout(0.5)
        self._server_sock = sock
        self.bound_port = int(sock.getsockname()[1])
        self._accept_thread = threading.Thread(
            target=self._accept_loop, name="docker-proxy-accept", daemon=True
        )
        self._accept_thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass
            self._server_sock = None
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2.0)
            self._accept_thread = None
        self._executor.shutdown(wait=False, cancel_futures=True)

    def wait_forever(self) -> None:
        while not self._stop.is_set():
            self._stop.wait(timeout=0.5)

    def _accept_loop(self) -> None:
        assert self._server_sock is not None
        while not self._stop.is_set():
            try:
                conn, _addr = self._server_sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            if not self._sem.acquire(blocking=False):
                try:
                    conn.close()
                except OSError:
                    pass
                continue
            try:
                self._executor.submit(self._handle_client, conn)
            except RuntimeError:
                self._sem.release()
                try:
                    conn.close()
                except OSError:
                    pass

    def _connect_upstream(self) -> socket.socket:
        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        upstream.settimeout(UPSTREAM_CONNECT_TIMEOUT_S)
        upstream.connect(self.docker_socket)
        return upstream

    def _handle_client(self, conn: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            conn.settimeout(CLIENT_READ_TIMEOUT_S)
            raw_head, remainder = _read_until_header_end(conn)
            method, target, version, headers = _parse_headers(raw_head)
            content_length, is_chunked, is_upgrade = _extract_body_framing(headers)
            policy_kind = authorize_route(method, target)

            forward_headers = [
                (k, v)
                for k, v in headers
                if k.lower() not in ("connection", "proxy-connection", "keep-alive")
            ]
            if is_upgrade:
                forward_headers.append(("Connection", "Upgrade"))
            else:
                forward_headers.append(("Connection", "close"))

            if policy_kind is not None:
                if is_chunked:
                    body = _read_chunked_body(conn, remainder, MAX_POLICY_BODY_BYTES)
                elif content_length is not None:
                    body = _read_exact_body(conn, remainder, content_length, MAX_POLICY_BODY_BYTES)
                else:
                    body = b""
                payload = parse_strict_json(body)
                _POLICY_VALIDATORS[policy_kind](payload)
                canonical_body = json.dumps(payload, ensure_ascii=True).encode("utf-8")
                forward_headers = [
                    (k, v)
                    for k, v in forward_headers
                    if k.lower() not in ("content-length", "transfer-encoding")
                ]
                forward_headers.append(("Content-Length", str(len(canonical_body))))
                upstream = self._connect_upstream()
                req_blob = (
                    f"{method} {target} {version}\r\n"
                    + "".join(f"{k}: {v}\r\n" for k, v in forward_headers)
                    + "\r\n"
                ).encode("latin1") + canonical_body
                upstream.sendall(req_blob)
                self._relay_response_only(conn, upstream)
                return

            upstream = self._connect_upstream()
            head_blob = (
                f"{method} {target} {version}\r\n"
                + "".join(f"{k}: {v}\r\n" for k, v in forward_headers)
                + "\r\n"
            ).encode("latin1")
            upstream.sendall(head_blob)

            if is_upgrade:
                _relay_bidirectional(conn, upstream, remainder)
                return

            if is_chunked:
                self._forward_chunked_stream(conn, upstream, remainder)
            elif content_length is not None and content_length > 0:
                sent = 0
                if remainder:
                    to_send = remainder[:content_length]
                    upstream.sendall(to_send)
                    sent += len(to_send)
                while sent < content_length:
                    chunk = conn.recv(min(65536, content_length - sent))
                    if not chunk:
                        raise PolicyDenied("truncated request stream", status=400)
                    upstream.sendall(chunk)
                    sent += len(chunk)

            self._relay_response_only(conn, upstream)
        except EOFError:
            pass
        except PolicyDenied as exc:
            _send_json_error(conn, exc.status, exc.message)
        except OSError as exc:
            _send_json_error(conn, 502, f"upstream docker socket error: {exc}")
        finally:
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass
            try:
                conn.close()
            except OSError:
                pass
            self._sem.release()

    def _forward_chunked_stream(
        self, conn: socket.socket, upstream: socket.socket, initial: bytes
    ) -> None:
        raw = bytearray(initial)
        while True:
            while b"\r\n" not in raw:
                chunk = conn.recv(16384)
                if not chunk:
                    raise PolicyDenied("truncated chunked stream", status=400)
                raw.extend(chunk)
            line_end = raw.find(b"\r\n")
            header_line = bytes(raw[: line_end + 2])
            size_token = bytes(raw[:line_end]).split(b";", 1)[0].strip()
            del raw[: line_end + 2]
            try:
                chunk_size = int(size_token, 16)
            except ValueError:
                raise PolicyDenied("invalid chunk size in stream", status=400) from None
            upstream.sendall(header_line)
            if chunk_size == 0:
                while b"\r\n" not in raw and len(raw) < 2:
                    more = conn.recv(4096)
                    if not more:
                        break
                    raw.extend(more)
                upstream.sendall(bytes(raw[:2]) if len(raw) >= 2 else b"\r\n")
                return
            needed = chunk_size + 2
            while len(raw) < needed:
                more = conn.recv(min(65536, needed - len(raw)))
                if not more:
                    raise PolicyDenied("truncated chunk payload", status=400)
                raw.extend(more)
            upstream.sendall(bytes(raw[:needed]))
            del raw[:needed]

    def _relay_response_only(self, client: socket.socket, upstream: socket.socket) -> None:
        upstream.settimeout(UPSTREAM_RELAY_TIMEOUT_S)
        client.settimeout(CLIENT_READ_TIMEOUT_S)
        while True:
            chunk = upstream.recv(65536)
            if not chunk:
                break
            client.sendall(chunk)


def main() -> int:
    proxy = DockerSocketPolicyProxy(
        bind_host=os.environ.get("PROXY_BIND_HOST", "0.0.0.0"),
        bind_port=int(os.environ.get("PROXY_BIND_PORT", "2375")),
        docker_socket=os.environ.get("DOCKER_SOCKET_PATH", "/var/run/docker.sock"),
        max_concurrent_conns=int(
            os.environ.get("PROXY_MAX_CONCURRENT_CONNS", str(DEFAULT_MAX_CONCURRENT_CONNS))
        ),
    )

    def _on_signal(_signum: int, _frame: Any) -> None:
        proxy._stop.set()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    proxy.start()
    try:
        proxy.wait_forever()
    finally:
        proxy.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
