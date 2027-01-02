"""Wave 11 deterministic security fuzz & stress suite for docker/socket-proxy/proxy.py.

Exercises HTTP framing & header smuggling, percent-encoded / dot-segment / double-encoded
paths, malformed & deep JSON, SecurityOpt / Binds / Mounts / NetworkMode / HostConfig
policy boundaries, and concurrent TCP client stress against a local mock AF_UNIX daemon.

Zero new dependencies, zero real network or Docker daemon calls, deterministic RNG seed
`20270102`, bounded runtime (<= 15s), and zero warnings.
"""

from __future__ import annotations

import concurrent.futures
import importlib.util
import json
import os
import random
import re
import socket
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PROXY_PATH = REPO_ROOT / "docker" / "socket-proxy" / "proxy.py"
SEED = 20270102


def _load_socket_proxy() -> Any:
    spec = importlib.util.spec_from_file_location("shadowlens_socket_proxy_w11_fuzz", PROXY_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


PROXY_MOD = _load_socket_proxy()


def _rand_case(rng: random.Random, text: str) -> str:
    return "".join(ch.upper() if rng.getrandbits(1) else ch.lower() for ch in text)


def _distinct_case_variant(rng: random.Random, key: str) -> str:
    """Return a case-variant of `key` guaranteed to differ from `key` (for dup-key tests)."""
    for _ in range(16):
        cand = _rand_case(rng, key)
        if cand != key:
            return cand
    return key.swapcase()


class _MockUnixDockerDaemon:
    """Local AF_UNIX HTTP/1.1 mock Docker daemon for zero-network proxy fuzzing."""

    def __init__(self, sock_path: Path, *, chunked_lists: bool = False) -> None:
        self.sock_path = sock_path
        self.chunked_lists = chunked_lists
        self.seen: list[tuple[str, str, bytes]] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._handlers: list[threading.Thread] = []
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(sock_path))
        self._sock.listen(64)
        self._sock.settimeout(0.1)
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)

        self.containers: dict[str, dict[str, Any]] = {
            "proxy-cid-001": {
                "Id": "proxy-cid-001",
                "Name": "/docker-socket-proxy",
                "Names": ["/docker-socket-proxy"],
                "Labels": {"com.docker.compose.service": "docker-socket-proxy"},
                "Config": {"Labels": {"com.docker.compose.service": "docker-socket-proxy"}},
            },
            "db-cid-002": {
                "Id": "db-cid-002",
                "Name": "/shadowlens-db-1",
                "Names": ["/shadowlens-db-1"],
                "Labels": {"com.docker.compose.service": "db"},
                "Config": {"Labels": {"com.docker.compose.service": "db"}},
            },
            "redis-cid-003": {
                "Id": "redis-cid-003",
                "Name": "/redis",
                "Names": ["/redis"],
                "Labels": None,
                "Config": {"Labels": None},
            },
            "spoof-proxy-cid": {
                "Id": "spoof-proxy-cid",
                "Name": "/shadowlens-docker-socket-proxy-1",
                "Names": ["/shadowlens-docker-socket-proxy-1"],
                "Labels": {"shadowlens.managed": "true"},
                "Config": {"Labels": {"shadowlens.managed": "true"}},
            },
            "managed-cid-100": {
                "Id": "managed-cid-100",
                "Name": "/deepaudit-task-w11",
                "Names": ["/deepaudit-task-w11"],
                "Labels": {"deepaudit.managed": "true", "deepaudit.task_id": "t-w11"},
                "Config": {"Labels": {"deepaudit.managed": "true", "deepaudit.task_id": "t-w11"}},
            },
            "managed-redis-101": {
                "Id": "managed-redis-101",
                "Name": "/shadowlens-v33-w11-redis",
                "Names": ["/shadowlens-v33-w11-redis"],
                "Labels": {"shadowlens.managed": "true", "shadowlens.role": "redis"},
                "Config": {"Labels": {"shadowlens.managed": "true", "shadowlens.role": "redis"}},
            },
        }
        self.execs: dict[str, dict[str, Any]] = {
            "exec-managed-ok": {"ID": "exec-managed-ok", "ContainerID": "managed-cid-100"},
            "exec-raced-404": {"ID": "exec-raced-404", "ContainerID": "managed-cid-100"},
            "exec-detach-200": {"ID": "exec-detach-200", "ContainerID": "managed-cid-100"},
            "exec-proxy-evil": {"ID": "exec-proxy-evil", "ContainerID": "proxy-cid-001"},
            "exec-db-evil": {"ID": "exec-db-evil", "ContainerID": "db-cid-002"},
        }
        self.volumes: dict[str, dict[str, Any]] = {
            "postgres_data": {
                "Name": "postgres_data",
                "Labels": {"com.docker.compose.volume": "postgres_data"},
            },
            "redis_data": {"Name": "redis_data", "Labels": None},
            "backend_uploads": {"Name": "backend_uploads", "Labels": None},
            "deepaudit-ws-1": {
                "Name": "deepaudit-ws-1",
                "Labels": {"deepaudit.managed": "true"},
            },
            "shadowlens-base-m2": {
                "Name": "shadowlens-base-m2",
                "Labels": {"shadowlens.prewarm_base": "true"},
            },
        }
        self.networks: dict[str, dict[str, Any]] = {
            "net-proxy-internal": {
                "Id": "net-proxy-internal",
                "Name": "docker-proxy-internal",
                "Internal": True,
                "Labels": {"com.docker.compose.network": "docker-proxy-internal"},
            },
            "net-deepaudit": {
                "Id": "net-deepaudit",
                "Name": "deepaudit-network",
                "Internal": False,
                "Labels": {"com.docker.compose.network": "deepaudit-network"},
            },
            "net-bridge": {
                "Id": "net-bridge",
                "Name": "bridge",
                "Internal": False,
                "Labels": None,
            },
            "net-managed-1": {
                "Id": "net-managed-1",
                "Name": "shadowlens-net-1",
                "Internal": True,
                "Labels": {"shadowlens.managed": "true"},
            },
            "net-managed-bad": {
                "Id": "net-managed-bad",
                "Name": "shadowlens-noninternal",
                "Internal": False,
                "Labels": {"shadowlens.managed": "true"},
            },
        }

    def start(self) -> None:
        self._accept_thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._accept_thread.join(timeout=2.0)
        with self._lock:
            handlers = list(self._handlers)
        for th in handlers:
            th.join(timeout=2.0)

    def clear_seen(self) -> None:
        with self._lock:
            self.seen.clear()

    def snapshot_seen(self) -> list[tuple[str, str, bytes]]:
        with self._lock:
            return list(self.seen)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            th = threading.Thread(target=self._handle, args=(conn,), daemon=True)
            with self._lock:
                self._handlers = [h for h in self._handlers if h.is_alive()]
                self._handlers.append(th)
            th.start()

    def _lookup_container(self, ref: str) -> dict[str, Any] | None:
        if ref in self.containers:
            return self.containers[ref]
        for rec in self.containers.values():
            if rec["Name"].lstrip("/") == ref:
                return rec
        return None

    def _lookup_network(self, ref: str) -> dict[str, Any] | None:
        if ref in self.networks:
            return self.networks[ref]
        for rec in self.networks.values():
            if rec["Name"] == ref:
                return rec
        return None

    @staticmethod
    def _send_response(
        conn: socket.socket,
        status: str,
        payload: Any,
        *,
        keep_alive: bool = False,
        chunked: bool = False,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        conn_hdr = "" if keep_alive else "Connection: close\r\n"
        if chunked:
            chunks = (
                f"{len(body):x}\r\n".encode("ascii") + body + b"\r\n0\r\n\r\n"
                if body
                else b"0\r\n\r\n"
            )
            conn.sendall(
                f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\n"
                f"Transfer-Encoding: chunked\r\n{conn_hdr}\r\n".encode("ascii")
                + chunks
            )
            return
        conn.sendall(
            f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n{conn_hdr}\r\n".encode("ascii")
            + body
        )

    @staticmethod
    def _read_chunked(conn: socket.socket, buf: bytearray) -> bytes:
        out = bytearray()
        while True:
            while b"\r\n" not in buf:
                more = conn.recv(4096)
                if not more:
                    return bytes(out)
                buf.extend(more)
            idx = buf.find(b"\r\n")
            size_tok = bytes(buf[:idx]).split(b";", 1)[0].strip()
            del buf[: idx + 2]
            size = int(size_tok, 16)
            if size == 0:
                while b"\r\n" not in buf:
                    more = conn.recv(4096)
                    if not more:
                        return bytes(out)
                    buf.extend(more)
                end_idx = buf.find(b"\r\n")
                del buf[: end_idx + 2]
                return bytes(out)
            while len(buf) < size + 2:
                more = conn.recv(4096)
                if not more:
                    return bytes(out)
                buf.extend(more)
            out.extend(buf[:size])
            del buf[: size + 2]

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(2.0)
            buf = bytearray()
            while True:
                while b"\r\n\r\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    buf.extend(chunk)
                idx = buf.find(b"\r\n\r\n")
                head = bytes(buf[:idx]).decode("latin1")
                del buf[: idx + 4]
                lines = head.split("\r\n")
                method, target, _ver = lines[0].split(" ", 2)
                hdrs: dict[str, str] = {}
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()

                if hdrs.get("transfer-encoding", "").lower() == "chunked":
                    body = self._read_chunked(conn, buf)
                else:
                    cl = int(hdrs.get("content-length", "0"))
                    while len(buf) < cl:
                        more = conn.recv(4096)
                        if not more:
                            break
                        buf.extend(more)
                    body = bytes(buf[:cl])
                    del buf[:cl]

                with self._lock:
                    self.seen.append((method, target, body))

                path = re.sub(r"^/v[0-9]+\.[0-9]+(?=/|$)", "", target.split("?", 1)[0]) or "/"
                wants_close = hdrs.get("connection", "").lower() == "close"
                keep_alive = not wants_close

                if method == "GET" and path == "/containers/json":
                    self._send_response(
                        conn,
                        "200 OK",
                        list(self.containers.values()),
                        keep_alive=keep_alive,
                        chunked=self.chunked_lists,
                    )
                elif method == "GET" and path == "/volumes":
                    self._send_response(
                        conn,
                        "200 OK",
                        {"Volumes": list(self.volumes.values()), "Warnings": None},
                        keep_alive=keep_alive,
                        chunked=self.chunked_lists,
                    )
                elif method == "GET" and path == "/networks":
                    self._send_response(
                        conn,
                        "200 OK",
                        list(self.networks.values()),
                        keep_alive=keep_alive,
                        chunked=self.chunked_lists,
                    )
                elif method == "GET" and path.startswith("/containers/") and path.endswith("/json"):
                    cid = path.split("/")[2]
                    rec = self._lookup_container(cid)
                    if rec is None:
                        self._send_response(
                            conn,
                            "404 Not Found",
                            {"message": "no such container"},
                            keep_alive=keep_alive,
                        )
                    else:
                        self._send_response(conn, "200 OK", rec, keep_alive=keep_alive)
                elif method == "GET" and path.startswith("/exec/") and path.endswith("/json"):
                    eid = path.split("/")[2]
                    rec = self.execs.get(eid)
                    if rec is None:
                        self._send_response(
                            conn,
                            "404 Not Found",
                            {"message": "no such exec"},
                            keep_alive=keep_alive,
                        )
                    else:
                        self._send_response(conn, "200 OK", rec, keep_alive=keep_alive)
                elif method == "GET" and path.startswith("/volumes/"):
                    vid = path.split("/")[2]
                    rec = self.volumes.get(vid)
                    if rec is None:
                        self._send_response(
                            conn,
                            "404 Not Found",
                            {"message": "no such volume"},
                            keep_alive=keep_alive,
                        )
                    else:
                        self._send_response(conn, "200 OK", rec, keep_alive=keep_alive)
                elif method == "GET" and path.startswith("/networks/"):
                    nid = path.split("/")[2]
                    rec = self._lookup_network(nid)
                    if rec is None:
                        self._send_response(
                            conn,
                            "404 Not Found",
                            {"message": "no such network"},
                            keep_alive=keep_alive,
                        )
                    else:
                        self._send_response(conn, "200 OK", rec, keep_alive=keep_alive)
                elif method == "POST" and path == "/exec/exec-raced-404/start":
                    self._send_response(
                        conn,
                        "404 Not Found",
                        {"message": "No such exec instance"},
                        keep_alive=True,
                    )
                    continue
                elif method == "POST" and path == "/exec/exec-detach-200/start":
                    self._send_response(conn, "200 OK", {"detached": True}, keep_alive=True)
                    continue
                elif hdrs.get("upgrade", "").lower() == "tcp" and (
                    path.endswith("/start") or path.endswith("/attach")
                ):
                    conn.sendall(
                        b"HTTP/1.1 101 UPGRADED\r\n"
                        b"Content-Type: application/vnd.docker.raw-stream\r\n"
                        b"Connection: Upgrade\r\nUpgrade: tcp\r\n\r\n"
                        b"HIJACK_OK:" + body
                    )
                    return
                else:
                    status = (
                        "201 Created"
                        if path.endswith("/create") or path.endswith("/exec")
                        else "200 OK"
                    )
                    self._send_response(
                        conn,
                        status,
                        {"ok": True, "method": method, "target": target},
                        keep_alive=keep_alive,
                    )

                if not keep_alive:
                    return
        except (OSError, ValueError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


@contextmanager
def _proxy_stack(
    *, max_concurrent_conns: int = 16, chunked_lists: bool = False
) -> Iterator[tuple[_MockUnixDockerDaemon, Any]]:
    # Keep Unix socket path short for macOS AF_UNIX sun_path (~104 bytes) limit.
    with tempfile.TemporaryDirectory(dir="/tmp", prefix=f"slw11_{os.getpid()}_") as tmp_dir:
        sock_path = Path(tmp_dir) / "d.sock"
        daemon = _MockUnixDockerDaemon(sock_path, chunked_lists=chunked_lists)
        proxy = PROXY_MOD.DockerSocketPolicyProxy(
            bind_host="127.0.0.1",
            bind_port=0,
            docker_socket=str(sock_path),
            max_concurrent_conns=max_concurrent_conns,
        )
        daemon.start()
        proxy.start()
        try:
            yield daemon, proxy
        finally:
            proxy.stop()
            proxy._executor.shutdown(wait=True)
            daemon.stop()


def _raw_exchange(
    port: int, payload: bytes, *, half_close: bool = False, timeout: float = 3.0
) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as conn:
        conn.settimeout(timeout)
        try:
            conn.sendall(payload)
        except OSError:
            pass
        if half_close:
            try:
                conn.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        out = bytearray()
        while True:
            try:
                chunk = conn.recv(8192)
            except OSError:
                break
            if not chunk:
                break
            out.extend(chunk)
        return bytes(out)


def _status_code(raw_resp: bytes) -> int | None:
    if not raw_resp:
        return None
    first = raw_resp.split(b"\r\n", 1)[0]
    parts = first.split(b" ", 2)
    if len(parts) < 2 or not parts[0].startswith(b"HTTP/1."):
        return None
    try:
        return int(parts[1])
    except ValueError:
        return None


def _response_json(raw_resp: bytes) -> Any:
    assert b"\r\n\r\n" in raw_resp, f"missing HTTP header separator in {raw_resp[:120]!r}"
    _, body = raw_resp.split(b"\r\n\r\n", 1)
    return json.loads(body.decode("utf-8"))


def _http_request_bytes(
    method: str,
    target: str,
    *,
    headers: list[tuple[str, str]] | None = None,
    body: bytes = b"",
    version: str = "HTTP/1.1",
) -> bytes:
    hdr_list = [("Host", "docker")]
    if headers:
        hdr_list.extend(headers)
    if body and not any(k.lower() in ("content-length", "transfer-encoding") for k, _ in hdr_list):
        hdr_list.append(("Content-Length", str(len(body))))
    head = (
        f"{method} {target} {version}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdr_list) + "\r\n"
    ).encode("latin1")
    return head + body


def _chunk_encode(data: bytes, chunk_size: int = 16) -> bytes:
    parts: list[bytes] = []
    for i in range(0, len(data), chunk_size):
        piece = data[i : i + chunk_size]
        parts.append(f"{len(piece):x}\r\n".encode("ascii") + piece + b"\r\n")
    parts.append(b"0\r\n\r\n")
    return b"".join(parts)


# ---------------------------------------------------------------------------
# 1. HTTP Framing & Header Smuggling Fuzzing
# ---------------------------------------------------------------------------


def test_fuzz_http_framing_and_header_smuggling() -> None:
    rng = random.Random(SEED)
    valid_create = json.dumps(
        {
            "Image": "deepaudit/sandbox-base:latest",
            "Labels": {"deepaudit.managed": "true"},
            "HostConfig": {"NetworkMode": "none"},
        }
    ).encode("utf-8")
    priv_create = json.dumps(
        {
            "Image": "alpine",
            "HostConfig": {"Privileged": True, "Binds": ["/:/host"], "PidMode": "host"},
        }
    ).encode("utf-8")
    smuggled_req = _http_request_bytes("POST", "/v1.45/containers/create", body=priv_create)

    with _proxy_stack(max_concurrent_conns=16) as (daemon, proxy):
        port = proxy.bound_port

        # A. TE + CL smuggling in both orders, mixed case, across policy & non-policy routes.
        routes = [
            ("POST", "/v1.45/containers/create"),
            ("POST", "/v1.45/containers/managed-cid-100/start"),
            ("PUT", "/v1.45/containers/managed-cid-100/archive?path=/tmp"),
            ("GET", "/v1.45/_ping"),
        ]
        for i in range(32):
            method, target = routes[i % len(routes)]
            te_name = _rand_case(rng, "Transfer-Encoding")
            cl_name = _rand_case(rng, "Content-Length")
            te_val = _rand_case(rng, "chunked")
            cl_val = str(rng.choice([0, 2, len(valid_create), len(smuggled_req)]))
            hdrs = [(te_name, te_val), (cl_name, cl_val)]
            if rng.getrandbits(1):
                hdrs.reverse()
            raw = _http_request_bytes(
                method, target, headers=hdrs, body=b"0\r\n\r\n" + smuggled_req
            )
            resp = _raw_exchange(port, raw)
            assert _status_code(resp) == 400, (
                f"TE+CL #{i} ({hdrs}) must return 400, got {resp[:80]!r}"
            )

        # B. Duplicate Content-Length (same and conflicting values, 2..4 duplicates).
        for i in range(24):
            count = rng.randint(2, 4)
            base_cl = rng.choice([0, 2, 16, len(valid_create)])
            vals = [str(base_cl) if i % 2 == 0 else str(base_cl + k * 5) for k in range(count)]
            hdrs = [(_rand_case(rng, "Content-Length"), v) for v in vals]
            raw = _http_request_bytes(
                "POST", "/v1.45/containers/create", headers=hdrs, body=valid_create
            )
            resp = _raw_exchange(port, raw)
            assert _status_code(resp) == 400, f"Duplicate CL #{i} ({hdrs}) must return 400"

        # C. Duplicate or unsupported Transfer-Encoding values & invalid/negative Content-Length.
        bad_te_sets: list[list[tuple[str, str]]] = [
            [("Transfer-Encoding", "chunked"), ("transfer-encoding", "chunked")],
            [("Transfer-Encoding", "gzip, chunked")],
            [("Transfer-Encoding", "chunked, identity")],
            [("Transfer-Encoding", "chunked, chunked")],
            [("Transfer-Encoding", "identity")],
            [("Transfer-Encoding", "deflate")],
            [("Transfer-Encoding", "br")],
            [("Transfer-Encoding", "xchunked")],
            [("Transfer-Encoding", "chunked;ext=1")],
            [("Transfer-Encoding", "")],
            [("Content-Length", "-1")],
            [("Content-Length", "-42")],
            [("Content-Length", "abc")],
            [("Content-Length", "5, 5")],
            [("Content-Length", "12x")],
            [("Content-Length", "")],
            [("Content-Length", "9" * 5000)],
        ]
        for hdrs in bad_te_sets:
            cased = [(_rand_case(rng, k), v) for k, v in hdrs]
            raw = _http_request_bytes("POST", "/v1.45/containers/create", headers=cased, body=b"{}")
            resp = _raw_exchange(port, raw)
            assert _status_code(resp) == 400, f"Bad framing {cased} must return 400"

        # D. Mixed-case / comma-separated Upgrade & Connection smuggling on non-hijack routes -> 403.
        non_hijack_targets = [
            ("GET", "/_ping"),
            ("GET", "/v1.45/info"),
            ("GET", "/v1.45/containers/json"),
            ("POST", "/v1.45/containers/create"),
            ("POST", "/v1.45/containers/managed-cid-100/start"),
            ("PUT", "/v1.45/containers/managed-cid-100/archive?path=/tmp"),
        ]
        upgrade_combos: list[list[tuple[str, str]]] = [
            [("Connection", "Upgrade"), ("Upgrade", "tcp")],
            [("Connection", "keep-alive, UpGrAdE, x-foo"), ("Upgrade", "TCP")],
            [("Connection", "close, upgrade"), ("Upgrade", "websocket")],
            [("Connection", "upgrade")],
            [("Upgrade", "tcp")],
            [("Upgrade", "h2c, tcp")],
            [("Upgrade", "")],
            [("Connection", "x-a, UPGRADE, x-b"), ("Upgrade", "tcp, websocket")],
        ]
        for i in range(28):
            method, target = non_hijack_targets[i % len(non_hijack_targets)]
            combo = upgrade_combos[i % len(upgrade_combos)]
            hdrs = [(_rand_case(rng, k), v) for k, v in combo]
            body = valid_create if target.endswith("/create") else b""
            raw = _http_request_bytes(method, target, headers=hdrs, body=body) + smuggled_req
            resp = _raw_exchange(port, raw)
            assert _status_code(resp) == 403, (
                f"Upgrade on non-hijack {method} {target} ({hdrs}) must return 403"
            )

        # E. Invalid Upgrade token combinations on hijack-capable routes -> 400.
        bad_hijack_combos: list[list[tuple[str, str]]] = [
            [("Connection", "keep-alive, upgrade")],
            [("Connection", "Upgrade"), ("Upgrade", "websocket")],
            [("Connection", "Upgrade"), ("Upgrade", "tcp, websocket")],
            [("Connection", "Upgrade"), ("Upgrade", "h2c, tcp")],
            [("Connection", "Upgrade"), ("Upgrade", "tcp"), ("upgrade", "tcp")],
            [("Connection", "Upgrade"), ("Upgrade", "")],
            [("Connection", "Upgrade"), ("Upgrade", " , ")],
        ]
        for target in (
            "/v1.45/exec/exec-managed-ok/start",
            "/v1.45/containers/managed-cid-100/attach",
        ):
            for combo in bad_hijack_combos:
                hdrs = [(_rand_case(rng, k), v) for k, v in combo]
                raw = _http_request_bytes("POST", target, headers=hdrs, body=b"{}") + smuggled_req
                resp = _raw_exchange(port, raw)
                assert _status_code(resp) == 400, (
                    f"Bad hijack upgrade {hdrs} on {target} must return 400"
                )

        # F. LF-only, bare-CR, malformed request lines, missing colon, and obs-fold without colon.
        malformed_wire_requests: list[bytes] = [
            b"GET /_ping HTTP/1.1\nHost: docker\r\n\r\n",
            b"GET /_ping HTTP/1.1\rHost: docker\r\n\r\n",
            b"GET /_ping HTTP/1.1\r\nHost: docker\nX-Smuggle: 1\r\n\r\n",
            b"GET /_ping HTTP/1.1\r\nHost: docker\rX-Smuggle: 1\r\n\r\n",
            b"GET /_ping HTTP/1.1\r\nHost: docker\r\nX-NoColonHeader\r\n\r\n",
            b"GET /_ping HTTP/1.1\r\nHost: docker\r\n folded-continuation\r\n\r\n",
            b"GET  /_ping HTTP/1.1\r\nHost: docker\r\n\r\n",
            b"GET /_ping HTTP/2.0\r\nHost: docker\r\n\r\n",
            b"GET /_ping HTTP/0.9\r\nHost: docker\r\n\r\n",
            b"GET /_ping\r\nHost: docker\r\n\r\n",
            b"\r\n\r\n",
        ]
        for wire in malformed_wire_requests:
            resp = _raw_exchange(port, wire + smuggled_req)
            assert _status_code(resp) == 400, f"Malformed wire {wire!r} must return 400"

        # Pure LF-only request (no CRLFCRLF) with EOF -> connection dropped cleanly, 0 upstream.
        lf_only_resp = _raw_exchange(
            port, b"GET /_ping HTTP/1.1\nHost: docker\n\n", half_close=True
        )
        assert lf_only_resp == b""

        # G. Oversized headers (> MAX_HEADER_BYTES = 64 KiB) -> 400 before reaching upstream.
        max_hdr = PROXY_MOD.MAX_HEADER_BYTES
        oversized_single = (
            b"GET /_ping HTTP/1.1\r\nHost: docker\r\nX-Pad: " + b"A" * (max_hdr + 256) + b"\r\n\r\n"
        )
        assert _status_code(_raw_exchange(port, oversized_single)) == 400

        many_headers = (
            b"GET /_ping HTTP/1.1\r\nHost: docker\r\n"
            + (b"X-H: " + b"B" * 90 + b"\r\n") * ((max_hdr // 96) + 20)
            + b"\r\n"
        )
        assert _status_code(_raw_exchange(port, many_headers)) == 400

        unterminated_oversized = b"GET /_ping HTTP/1.1\r\nX-Junk: " + b"C" * (max_hdr + 1024)
        assert _status_code(_raw_exchange(port, unterminated_oversized)) == 400

        # H. Oversized policy body (Content-Length and chunked) -> 413; malformed chunks -> 400/413.
        max_body = PROXY_MOD.MAX_POLICY_BODY_BYTES
        oversized_cl = _http_request_bytes(
            "POST",
            "/v1.45/containers/create",
            headers=[("Content-Length", str(max_body + 1))],
        )
        assert _status_code(_raw_exchange(port, oversized_cl)) == 413

        oversized_chunk_hdr = _http_request_bytes(
            "POST",
            "/v1.45/containers/create",
            headers=[("Transfer-Encoding", "chunked")],
            body=f"{max_body + 1:x}\r\n".encode("ascii"),
        )
        assert _status_code(_raw_exchange(port, oversized_chunk_hdr)) == 413

        malformed_chunked_bodies: list[tuple[bytes, int]] = [
            (b"zz\r\n{}\r\n0\r\n\r\n", 400),
            (b"2\r\n{}XX0\r\n\r\n", 400),
            (b"10\r\nshort", 400),
            (b"a" * (max_hdr + 32), 400),
            (b"0\r\nX-Tr: " + b"T" * (max_hdr + 8192) + b"\r\n\r\n", 400),
            (b"0\r\n" + (b"X-T: " + b"T" * 120 + b"\r\n") * 700 + b"\r\n", 400),
            (b"-1\r\n\r\n", 400),
        ]
        for bad_chunk, expected_code in malformed_chunked_bodies:
            raw = _http_request_bytes(
                "POST",
                "/v1.45/containers/create",
                headers=[("Transfer-Encoding", "chunked")],
                body=bad_chunk,
            )
            resp = _raw_exchange(port, raw, half_close=True)
            assert _status_code(resp) == expected_code, (
                f"Malformed chunked body {bad_chunk[:32]!r} expected {expected_code}"
            )

        # Confirm ZERO of the above framing/smuggling attacks ever reached upstream!
        assert daemon.snapshot_seen() == []

        # I. Pipelined smuggled privileged create after valid non-upgrade requests MUST NOT reach upstream.
        pipelined_cases = [
            _http_request_bytes("GET", "/v1.45/_ping", headers=[("Connection", "keep-alive")])
            + smuggled_req,
            _http_request_bytes(
                "POST",
                "/v1.45/containers/managed-cid-100/start",
                headers=[("Connection", "keep-alive")],
                body=b"{}",
            )
            + smuggled_req,
            _http_request_bytes(
                "PUT",
                "/v1.45/containers/managed-cid-100/archive?path=/tmp",
                headers=[("Transfer-Encoding", "chunked"), ("Connection", "keep-alive")],
                body=_chunk_encode(b"tar-bytes", chunk_size=4),
            )
            + smuggled_req,
            _http_request_bytes(
                "POST",
                "/v1.45/exec/exec-raced-404/start",
                headers=[("CoNnEcTiOn", "keep-alive, UpGrAdE"), ("UpGrAdE", "TCP")],
                body=b'{"Detach":false}',
            )
            + smuggled_req,
            _http_request_bytes(
                "POST",
                "/v1.45/exec/exec-detach-200/start",
                headers=[("CoNnEcTiOn", "UpGrAdE"), ("UpGrAdE", "tcp")],
                body=b'{"Detach":true}',
            )
            + smuggled_req,
        ]
        expected_statuses = [200, 200, 200, 404, 200]
        for wire, exp_st in zip(pipelined_cases, expected_statuses, strict=True):
            resp = _raw_exchange(port, wire)
            assert _status_code(resp) == exp_st

        # Valid mixed-case Upgrade: TCP on managed exec succeeds with 101 UPGRADED.
        ok_hijack = _http_request_bytes(
            "POST",
            "/v1.45/exec/exec-managed-ok/start",
            headers=[("CoNnEcTiOn", "keep-alive, UpGrAdE"), ("UpGrAdE", "TCP")],
            body=b'{"Tty":false}',
        )
        hijack_resp = _raw_exchange(port, ok_hijack)
        assert _status_code(hijack_resp) == 101
        assert b'HIJACK_OK:{"Tty":false}' in hijack_resp

        # Verify ZERO smuggled /containers/create requests ever reached upstream!
        assert not any("/containers/create" in target for _, target, _ in daemon.snapshot_seen())


# ---------------------------------------------------------------------------
# 2. Percent-Encoded, Dot-Segment, Double-Encoded, and Route Allowlist Fuzzing
# ---------------------------------------------------------------------------


def test_fuzz_paths_percent_encoding_and_dot_segments() -> None:
    rng = random.Random(SEED + 1)

    # Direct unit-level fuzzing of authorize_route across 250+ deterministic adversarial paths.
    traversal_tokens = [
        "..",
        "%2e%2e",
        "%2E%2E",
        "%2e.",
        ".%2E",
        "%252e%252e",
        "%252E%252E",
        "%25252e%25252e",
        "%2f",
        "%2F",
        "%252f",
        "%252F",
        "%5c",
        "%5C",
        "%255c",
        "\\",
        "//",
    ]
    prefixes = ["", "/v1.45", "/v1.41", "/v1.24"]
    templates = [
        "{p}/containers/{tok}/json",
        "{p}/containers/managed-cid-100/{tok}/secrets",
        "{p}/containers/managed-cid-100{tok}secrets/json",
        "{p}/images/alpine/{tok}/secrets/json",
        "{p}/images/{tok}/json",
        "{p}/volumes/{tok}",
        "{p}/networks/{tok}",
        "{p}/exec/{tok}/start",
        "{p}/{tok}/_ping",
        "{p}/containers/create/{tok}",
    ]

    denied_cases: list[tuple[str, str, int]] = []
    for tok in traversal_tokens:
        for _ in range(10):
            pref = rng.choice(prefixes)
            tmpl = rng.choice(templates)
            method = rng.choice(["GET", "POST", "PUT", "DELETE", "HEAD"])
            path = tmpl.format(p=pref, tok=tok)
            if path.startswith("//"):
                denied_cases.append((method, path, 400))
                denied_cases.append((method, "/v1.45" + path, 403))
            else:
                denied_cases.append((method, path, 403))

    # Percent-encoded resource IDs, single-dot container IDs, version tricks, and denied routes.
    explicit_denied: list[tuple[str, str, int]] = [
        ("GET", "/v1.45/containers/./json", 403),
        ("GET", "/v1.45/containers/a..b/json", 403),
        ("GET", "/v1.45/containers/managed%2dcid%2d100/json", 403),
        ("GET", "/v1.45/containers/proxy%2dcid%2d001/exec", 403),
        ("GET", "/v1.45/%5fping", 403),
        ("GET", "/v1.45/images/alpine%3alatest/json", 403),
        ("GET", "/V1.45/_ping", 403),
        ("GET", "/v1.45/v1.45/_ping", 403),
        ("GET", "/v1/_ping", 403),
        ("GET", "/v1.45.0/_ping", 403),
        ("GET", "/_ping/", 403),
        ("GET", "/v1.45/_ping;param=1", 403),
        ("GET", "/v1.45/secrets", 403),
        ("GET", "/v1.45/configs", 403),
        ("GET", "/v1.45/swarm", 403),
        ("GET", "/v1.45/nodes", 403),
        ("GET", "/v1.45/services", 403),
        ("GET", "/v1.45/tasks", 403),
        ("POST", "/v1.45/auth", 403),
        ("POST", "/v1.45/build", 403),
        ("POST", "/v1.45/commit", 403),
        ("GET", "/v1.45/plugins", 403),
        ("GET", "/v1.45/system/df", 403),
        ("GET", "/v1.45/events", 403),
        ("POST", "/v1.45/images/create?fromImage=alpine", 403),
        ("DELETE", "/v1.45/images/alpine", 403),
        ("POST", "/v1.45/containers/managed-cid-100/update", 403),
        ("GET", "/v1.45/containers/managed-cid-100/export", 403),
        ("POST", "/v1.45/containers/managed-cid-100/rename?name=x", 403),
        ("POST", "/v1.45/containers/prune", 403),
        ("POST", "/v1.45/volumes/prune", 403),
        ("POST", "/v1.45/networks/prune", 403),
        # Wrong HTTP methods on allowed paths.
        ("DELETE", "/_ping", 403),
        ("POST", "/v1.45/version", 403),
        ("POST", "/v1.45/info", 403),
        ("PUT", "/v1.45/containers/create", 403),
        ("PATCH", "/v1.45/containers/managed-cid-100", 403),
        ("POST", "/v1.45/volumes", 403),
        ("PUT", "/v1.45/networks/net-managed-1", 403),
        # Non-origin-form & control-character request targets -> 400.
        ("GET", "http://docker/_ping", 400),
        ("GET", "https://127.0.0.1/v1.45/secrets", 400),
        ("GET", "containers/json", 400),
        ("OPTIONS", "*", 400),
        ("GET", "/v1.45/_ping\x00", 400),
        ("GET", "/v1.45/_ping\x7f", 400),
        ("GET", "/v1.45/\x01_ping", 400),
        ("GET", "/v1.45/\x1f_ping", 400),
    ]
    denied_cases.extend(explicit_denied)

    for method, target, expected_status in denied_cases:
        with pytest.raises(PROXY_MOD.PolicyDenied) as exc_info:
            PROXY_MOD.authorize_route(method, target)
        assert exc_info.value.status == expected_status, (
            f"{method} {target!r} expected {expected_status}, got {exc_info.value.status}"
        )

    # End-to-end TCP check on a deterministic sample + URL-encoded forbidden container query names.
    with _proxy_stack(max_concurrent_conns=16) as (daemon, proxy):
        port = proxy.bound_port
        sample = rng.sample(denied_cases, 40)
        for method, target, expected_status in sample:
            if any(ch in target for ch in ("\r", "\n", " ")):
                continue
            resp = _raw_exchange(port, _http_request_bytes(method, target))
            assert _status_code(resp) == expected_status, (
                f"TCP {method} {target!r} expected {expected_status}, got {resp[:80]!r}"
            )

        valid_body = json.dumps(
            {
                "Image": "deepaudit/sandbox-base:latest",
                "Labels": {"deepaudit.managed": "true"},
                "HostConfig": {"NetworkMode": "none"},
            }
        ).encode("utf-8")
        forbidden_query_names = [
            "/v1.45/containers/create?name=docker%2dsocket%2dproxy",
            "/v1.45/containers/create?%6e%61%6d%65=docker-socket-proxy",
            "/v1.45/containers/create?name=ok&name=db",
            "/v1.45/containers/create?name=%2fREDIS",
            "/v1.45/containers/create?name=shadowlens-docker-socket-proxy-1",
            "/v1.45/containers/create?name=backend",
            "/v1.45/containers/create?name=frontend",
        ]
        for target in forbidden_query_names:
            resp = _raw_exchange(port, _http_request_bytes("POST", target, body=valid_body))
            assert _status_code(resp) == 403, f"Forbidden query name {target!r} must return 403"

        assert daemon.snapshot_seen() == []


# ---------------------------------------------------------------------------
# 3. Malformed, Duplicate-Key, and Deep JSON Fuzzing
# ---------------------------------------------------------------------------


def test_fuzz_malformed_and_deep_json() -> None:
    rng = random.Random(SEED + 2)

    # A. Syntax-broken, non-UTF-8, and non-object root JSON payloads -> 400.
    malformed_blobs: list[bytes] = [
        b"{",
        b"}",
        b'{"Labels": {"deepaudit.managed": "true",}}',
        b"{'Labels': {'deepaudit.managed': 'true'}}",
        b'{"a": 1} {"b": 2}',
        b'{"a": "unterminated}',
        b'{"a": "raw\x00nul"}',
        b'{"a": "raw\nnewline"}',
        b'/* comment */ {"Labels": {"deepaudit.managed": "true"}}',
        b"\xff\xfe\xfd",
        b'{"a": "\xc0\xaf"}',
        b'{"a": "\xed\xa0\x80"}',
        b"[]",
        b"[1, 2, 3]",
        b"12345",
        b'"just-a-string"',
        b"true",
        b"false",
        b"null",
    ]
    # Add seeded random corruptions of a valid container create JSON payload.
    base_json = json.dumps(
        {
            "Image": "deepaudit/sandbox-base:latest",
            "Labels": {"deepaudit.managed": "true"},
            "HostConfig": {"NetworkMode": "none", "SecurityOpt": ["no-new-privileges:true"]},
        }
    ).encode("utf-8")
    for _ in range(40):
        cut = rng.randint(1, len(base_json) - 1)
        malformed_blobs.append(base_json[:cut])
    for _ in range(30):
        pos = rng.randint(0, len(base_json) - 1)
        mutated = bytearray(base_json)
        mutated[pos] = rng.choice([0x00, 0xFF, 0xFE, ord("{"), ord("]"), ord("\\")])
        raw_mut = bytes(mutated)
        try:
            obj = json.loads(raw_mut.decode("utf-8"))
            if isinstance(obj, dict):
                continue
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass
        malformed_blobs.append(raw_mut)

    for blob in malformed_blobs:
        with pytest.raises(PROXY_MOD.PolicyDenied) as exc_info:
            PROXY_MOD.parse_strict_json(blob)
        assert exc_info.value.status == 400

    # B. Case-insensitive duplicate key smuggling across all security-sensitive fields & depths.
    dup_key_payloads: list[bytes] = [
        b'{"Labels":{"deepaudit.managed":"true"},"HostConfig":{"NetworkMode":"none","Privileged":false,"privileged":true}}',
        b'{"Labels":{"deepaudit.managed":"true"},"HostConfig":{"NetworkMode":"none"},"hostconfig":{"NetworkMode":"host"}}',
        b'{"Labels":{"deepaudit.managed":"true"},"LABELS":{"com.docker.compose.service":"db"},"HostConfig":{"NetworkMode":"none"}}',
        b'{"Labels":{"deepaudit.managed":"true"},"HostConfig":{"NetworkMode":"none","NETWORKMODE":"host"}}',
        b'{"Labels":{"deepaudit.managed":"true"},"HostConfig":{"NetworkMode":"none","Binds":[],"binds":["/:/host"]}}',
        b'{"Labels":{"deepaudit.managed":"true"},"HostConfig":{"NetworkMode":"none","SecurityOpt":[],"securityopt":["seccomp=unconfined"]}}',
        b'{"Labels":{"deepaudit.managed":"true"},"HostConfig":{"NetworkMode":"none","Mounts":[{"Type":"tmpfs","type":"bind","Source":"/","Target":"/h"}]}}',
        b'{"Privileged":false,"PRIVILEGED":true}',
        b'{"Name":"shadowlens-net","Internal":true,"internal":false,"Labels":{"shadowlens.managed":"true"}}',
        b'{"Container":"managed-cid-100","CONTAINER":"proxy-cid-001"}',
    ]
    sensitive_keys = [
        "Privileged",
        "HostConfig",
        "NetworkMode",
        "SecurityOpt",
        "Binds",
        "Mounts",
        "Labels",
        "CapAdd",
        "Devices",
        "PidMode",
        "Internal",
        "DriverOpts",
        "Container",
    ]
    for _ in range(40):
        key = rng.choice(sensitive_keys)
        dup = _distinct_case_variant(rng, key)
        depth = rng.randint(0, 6)
        inner = f'{{"{key}":false,"{dup}":true}}'
        for d in range(depth):
            inner = f'{{"lvl{d}":{inner}}}'
        dup_key_payloads.append(inner.encode("utf-8"))

    for blob in dup_key_payloads:
        with pytest.raises(PROXY_MOD.PolicyDenied) as exc_info:
            PROXY_MOD.parse_strict_json(blob)
        assert exc_info.value.status == 400
        assert "duplicate" in exc_info.value.message.lower()

    # C. Deeply nested JSON within Python parser stack bounds: bounded latency, strict validation.
    t0 = time.monotonic()
    for depth in (50, 200, 500, 1500):
        deep_arr = b"[" * depth + b"1" + b"]" * depth
        with pytest.raises(PROXY_MOD.PolicyDenied) as exc_info:
            PROXY_MOD.parse_strict_json(deep_arr)
        assert exc_info.value.status == 400

        # Deeply nested duplicate key still caught at arbitrary depth.
        deep_dup = b'{"a":' * depth + b'{"Privileged":false,"privileged":true}' + b"}" * depth
        with pytest.raises(PROXY_MOD.PolicyDenied) as exc_info:
            PROXY_MOD.parse_strict_json(deep_dup)
        assert exc_info.value.status == 400

        # Deeply nested harmless metadata alongside a privileged container is still denied (403).
        deep_priv = (
            b'{"Labels":{"deepaudit.managed":"true"},'
            b'"HostConfig":{"NetworkMode":"none","Privileged":true},"Meta":'
            + b'{"x":' * depth
            + b"1"
            + b"}" * depth
            + b"}"
        )
        parsed = PROXY_MOD.parse_strict_json(deep_priv)
        with pytest.raises(PROXY_MOD.PolicyDenied) as exc_info:
            PROXY_MOD.validate_container_create(parsed)
        assert exc_info.value.status == 403
    assert time.monotonic() - t0 < 2.0

    # D. End-to-end TCP check with both Content-Length and chunked transfer encoding.
    with _proxy_stack(max_concurrent_conns=16) as (daemon, proxy):
        port = proxy.bound_port
        tcp_samples = [
            *malformed_blobs[:12],
            *dup_key_payloads[:10],
            b'{"a":' * 500 + b'{"X":1,"x":2}' + b"}" * 500,
        ]
        for idx, blob in enumerate(tcp_samples):
            if idx % 2 == 0:
                wire = _http_request_bytes("POST", "/v1.45/containers/create", body=blob)
            else:
                wire = _http_request_bytes(
                    "POST",
                    "/v1.45/containers/create",
                    headers=[("Transfer-Encoding", "chunked")],
                    body=_chunk_encode(blob, chunk_size=max(1, rng.randint(3, 24))),
                )
            resp = _raw_exchange(port, wire)
            assert _status_code(resp) == 400, f"TCP malformed/dup JSON #{idx} expected 400"

        assert daemon.snapshot_seen() == []


# ---------------------------------------------------------------------------
# 4. SecurityOpt / Binds / Mounts / NetworkMode & Policy Edge-Case Fuzzing
# ---------------------------------------------------------------------------


def _base_container(
    *,
    labels: dict[str, Any] | None = None,
    host_config: dict[str, Any] | None = None,
    networking_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "Image": "deepaudit/sandbox-base:latest",
        "Labels": {"deepaudit.managed": "true"} if labels is None else labels,
        "HostConfig": {"NetworkMode": "none"} if host_config is None else host_config,
    }
    if networking_config is not None:
        doc["NetworkingConfig"] = networking_config
    return doc


def _case_fuzz_dict(
    rng: random.Random, obj: Any, *, preserve_keys_in: set[str] | None = None
) -> Any:
    """Recursively randomize JSON key casing while preserving exact label/endpoint key names."""
    if not isinstance(obj, dict):
        return obj
    out: dict[str, Any] = {}
    for k, v in obj.items():
        low = k.lower()
        new_k = _rand_case(rng, k)
        if preserve_keys_in and low in preserve_keys_in:
            out[new_k] = v
        elif isinstance(v, dict):
            out[new_k] = _case_fuzz_dict(rng, v, preserve_keys_in=preserve_keys_in)
        elif isinstance(v, list):
            out[new_k] = [
                _case_fuzz_dict(rng, item, preserve_keys_in=preserve_keys_in)
                if isinstance(item, dict)
                else item
                for item in v
            ]
        else:
            out[new_k] = v
    return out


def test_fuzz_container_security_policy_edge_cases() -> None:
    rng = random.Random(SEED + 3)

    # --- Allowed edge cases (must pass validate_container_create) ---
    allowed_payloads: list[dict[str, Any]] = [
        _base_container(
            host_config={
                "NetworkMode": "none",
                "SecurityOpt": [
                    "no-new-privileges:true",
                    "NO-NEW-PRIVILEGES=TRUE",
                    "  no-new-privileges:true  ",
                ],
                "Binds": ["deepaudit-ws-1:/workspace:rw", "shadowlens-base-m2:/m2:ro"],
                "Mounts": [
                    {"Type": "volume", "Source": "shadowlens-cache-1", "Target": "/cache"},
                    {"type": "TMPFS", "target": "/tmp"},
                ],
                "PidMode": "private",
                "IpcMode": "PRIVATE",
                "UTSMode": "",
                "CapAdd": [],
                "Devices": [],
                "MaskedPaths": None,
                "ReadonlyPaths": None,
                "Privileged": False,
            }
        ),
        _base_container(
            labels={
                "shadowlens.managed": "true",
                "deepaudit.ephemeral": "true",
                "shadowlens.role": "go-build",
            },
            host_config={"NetworkMode": "bridge", "SecurityOpt": []},
        ),
        _base_container(
            labels={"shadowlens.managed": "true"},
            host_config={"NetworkMode": "shadowlens-net-1"},
            networking_config={"EndpointsConfig": {"shadowlens-net-1": {"Aliases": ["app"]}}},
        ),
    ]
    for payload in allowed_payloads:
        fuzzed = _case_fuzz_dict(rng, payload, preserve_keys_in={"labels", "endpointsconfig"})
        PROXY_MOD.validate_container_create(fuzzed)

    # --- Denied SecurityOpt fuzz corpus ---
    bad_sec_opts: list[Any] = [
        "no-new-privileges",
        "no-new-privileges:false",
        "no-new-privileges=false",
        "no-new-privileges=0",
        "no-new-privileges:0",
        "no-new-privileges=1",
        "no-new-privileges:1",
        "no-new-privileges=t",
        "no-new-privileges=f",
        "no-new-privileges: true",
        "no-new-privileges:true:extra",
        "no-new-privileges:true\x00",
        "seccomp=unconfined",
        "seccomp:unconfined",
        'seccomp={"defaultAction":"SCMP_ACT_ALLOW"}',
        "apparmor=unconfined",
        "apparmor:docker-default",
        "label=disable",
        "label:type:spc_t",
        "systempaths=unconfined",
        "proc-mount=unmasked",
        "",
        "   ",
        123,
        True,
        None,
        {"no-new-privileges": True},
    ]
    denied_containers: list[tuple[dict[str, Any], int]] = []
    for opt in bad_sec_opts:
        denied_containers.append(
            (_base_container(host_config={"NetworkMode": "none", "SecurityOpt": [opt]}), 403)
        )
        # Mixed valid + invalid entry must still be rejected.
        denied_containers.append(
            (
                _base_container(
                    host_config={
                        "NetworkMode": "none",
                        "SecurityOpt": ["no-new-privileges:true", opt],
                    }
                ),
                403,
            )
        )
    for non_list in ("no-new-privileges:true", {"no-new-privileges": "true"}, 1):
        denied_containers.append(
            (_base_container(host_config={"NetworkMode": "none", "SecurityOpt": non_list}), 403)
        )

    # --- Denied Binds fuzz corpus ---
    bad_binds: list[Any] = [
        "/:/host",
        "/etc/shadow:/etc/shadow:ro",
        "/tmp/shadowlens-1:/workspace:rw",
        "/var/run/docker.sock:/var/run/docker.sock",
        "./shadowlens-ws:/workspace",
        "../shadowlens-ws:/workspace",
        "shadowlens-docker.sock:/workspace",
        "deepaudit-ws:/var/run/docker.sock:ro",
        "deepaudit-ws:/tmp/DOCKER.SOCK:ro",
        "postgres_data:/var/lib/postgresql/data",
        "redis_data:/data",
        "backend_uploads:/uploads",
        "deepaudit-postgres_data:/data",
        "shadowlens-docker-socket-proxy:/x",
        "shadowlens-backend_uploads:/u",
        "deepaudit-network:/n",
        "unmanaged-vol:/workspace",
        "SHADOWLENS-ws:/workspace",
        "DEEPAUDIT-ws:/workspace",
        "-shadowlens-ws:/workspace",
        "shadowlens-ws",
        "shadowlens-ws:relative",
        "shadowlens-ws:",
        "shadowlens-ws:/a\x00b",
        "shadowlens-ws:/a:/b:rw",
        "shadowlens-ws:/a:rw;evil",
        f"shadowlens-{'a' * 130}:/workspace",
        123,
        None,
        {"source": "shadowlens-ws"},
    ]
    for bind in bad_binds:
        denied_containers.append(
            (_base_container(host_config={"NetworkMode": "none", "Binds": [bind]}), 403)
        )
    denied_containers.append(
        (_base_container(host_config={"NetworkMode": "none", "Binds": "shadowlens-ws:/w"}), 403)
    )

    # --- Denied Mounts fuzz corpus ---
    bad_mounts: list[Any] = [
        {"Type": "bind", "Source": "/", "Target": "/host"},
        {"Type": "BIND", "Source": "/tmp", "Target": "/t"},
        {"Type": "npipe", "Source": "//./pipe/docker_engine", "Target": "/p"},
        {"Type": "cluster", "Source": "shadowlens-vol", "Target": "/c"},
        {"Type": "image", "Source": "alpine", "Target": "/i"},
        {"Type": "", "Source": "shadowlens-vol", "Target": "/e"},
        {"Type": None, "Source": "shadowlens-vol", "Target": "/n"},
        {"Type": 123, "Source": "shadowlens-vol", "Target": "/num"},
        {"Type": "volume", "Source": "", "Target": "/anon"},
        {"Type": "volume", "Source": None, "Target": "/anon2"},
        {"Type": "volume", "Target": "/missing-src"},
        {"Type": "volume", "Source": "postgres_data", "Target": "/pg"},
        {"Type": "volume", "Source": "redis_data", "Target": "/rd"},
        {"Type": "volume", "Source": "shadowlens-docker.sock", "Target": "/sock"},
        {"Type": "volume", "Source": "/var/run/docker.sock", "Target": "/sock2"},
        {"Type": "volume", "Source": "../shadowlens-ws", "Target": "/trav"},
        {"Type": "volume", "Source": "SHADOWLENS-ws", "Target": "/upper"},
        {"Type": "volume", "Source": f"deepaudit-{'v' * 130}", "Target": "/long"},
        {
            "Type": "volume",
            "Source": "shadowlens-ws",
            "Target": "/opt",
            "VolumeOptions": {
                "DriverConfig": {
                    "Name": "local",
                    "Options": {"type": "none", "o": "bind", "device": "/"},
                }
            },
        },
        {
            "type": "volume",
            "source": "deepaudit-ws",
            "target": "/opt2",
            "volumeoptions": {"DRIVERCONFIG": {"Name": "local"}},
        },
        "shadowlens-ws:/w",
        123,
    ]
    for mount in bad_mounts:
        denied_containers.append(
            (_base_container(host_config={"NetworkMode": "none", "Mounts": [mount]}), 403)
        )
    denied_containers.append(
        (_base_container(host_config={"NetworkMode": "none", "Mounts": {"Type": "tmpfs"}}), 403)
    )

    # --- Denied NetworkMode & NetworkingConfig fuzz corpus ---
    bad_net_modes: list[Any] = [
        "",
        "   ",
        None,
        123,
        [],
        "default",
        "DEFAULT",
        "host",
        "HoSt",
        "  host  ",
        "container:db",
        "CONTAINER:managed-cid-100",
        "ns:/proc/1/ns/net",
        "NS:/var/run/netns/root",
        "docker-proxy-internal",
        "deepaudit-network",
        "shadowlens_deepaudit-network",
        "deepaudit-docker-proxy-internal",
        "unmanaged-net",
        "SHADOWLENS-net-1",
        "bridge",
    ]
    for nm in bad_net_modes:
        denied_containers.append((_base_container(host_config={"NetworkMode": nm}), 403))

    # Bridge role/ephemeral gating edge cases.
    for bad_bridge_labels in (
        {"deepaudit.managed": "true", "shadowlens.role": "maven-build"},
        {
            "deepaudit.managed": "true",
            "shadowlens.role": "maven-build",
            "shadowlens.ephemeral": "false",
        },
        {
            "deepaudit.managed": "true",
            "shadowlens.role": "app",
            "shadowlens.ephemeral": "true",
        },
        {
            "deepaudit.managed": "true",
            "shadowlens.role": "browser_verifier",
            "deepaudit.ephemeral": "true",
        },
        {
            "deepaudit.managed": "true",
            "shadowlens.role": "",
            "shadowlens.ephemeral": "true",
        },
    ):
        denied_containers.append(
            (_base_container(labels=bad_bridge_labels, host_config={"NetworkMode": "bridge"}), 403)
        )

    # NetworkingConfig edge cases.
    for bad_ep in (
        "bridge",
        "host",
        "none",
        "default",
        "docker-proxy-internal",
        "deepaudit-network",
        "unmanaged-net",
    ):
        denied_containers.append(
            (_base_container(networking_config={"EndpointsConfig": {bad_ep: {}}}), 403)
        )
    denied_containers.append((_base_container(networking_config="bad"), 400))  # type: ignore[arg-type]
    denied_containers.append(
        (_base_container(networking_config={"EndpointsConfig": ["shadowlens-net-1"]}), 400)
    )

    # --- Other HostConfig escape primitives, labels, and type errors ---
    for truthy_priv in (True, 1, "true", "false", [1], {"a": 1}):
        denied_containers.append(
            (_base_container(host_config={"NetworkMode": "none", "Privileged": truthy_priv}), 403)
        )
    for ns_key in ("PidMode", "IpcMode", "UTSMode", "UsernsMode", "CgroupnsMode"):
        for bad_ns in ("host", "HOST", "container:db", "shareable", "123", True):
            denied_containers.append(
                (_base_container(host_config={"NetworkMode": "none", ns_key: bad_ns}), 403)
            )
    for list_key, bad_val in (
        ("CapAdd", ["SYS_ADMIN"]),
        ("CapAdd", ["NET_RAW"]),
        ("CapAdd", "ALL"),
        ("Devices", [{"PathOnHost": "/dev/kmsg"}]),
        ("DeviceCgroupRules", ["c 1:3 rwm"]),
        ("DeviceRequests", [{"Count": -1}]),
        ("VolumesFrom", ["backend"]),
        ("Sysctls", {"net.ipv4.ip_forward": "1"}),
        ("Runtime", "nvidia"),
        ("MaskedPaths", []),
        ("MaskedPaths", ["/proc/kcore"]),
        ("ReadonlyPaths", []),
        ("ReadonlyPaths", ["/proc/bus"]),
    ):
        denied_containers.append(
            (_base_container(host_config={"NetworkMode": "none", list_key: bad_val}), 403)
        )
    for bad_labels in (
        {},
        {"deepaudit.managed": "false"},
        {"deepaudit.managed": True},
        {"DeepAudit.Managed": "true"},
        {"deepaudit.managed": "true", "com.docker.compose.service": "backend"},
        {"shadowlens.managed": "true", "COM.DOCKER.COMPOSE.PROJECT": "sl"},
    ):
        denied_containers.append((_base_container(labels=bad_labels), 403))
    denied_containers.append((_base_container(host_config="not-a-dict"), 400))  # type: ignore[arg-type]

    # Run every denied payload through validate_container_create with randomized key casing!
    for payload, expected_status in denied_containers:
        fuzzed = _case_fuzz_dict(rng, payload, preserve_keys_in={"labels", "endpointsconfig"})
        with pytest.raises(PROXY_MOD.PolicyDenied) as exc_info:
            PROXY_MOD.validate_container_create(fuzzed)
        assert exc_info.value.status == expected_status, (
            f"Expected {expected_status} for {fuzzed!r}, got {exc_info.value.status}"
        )

    # --- Exec, Volume, Network, and Membership validator edge cases ---
    for priv_val in (True, 1, "true", "false", ["yes"]):
        with pytest.raises(PROXY_MOD.PolicyDenied) as exc_info:
            PROXY_MOD.validate_exec_create({_rand_case(rng, "Privileged"): priv_val})
        assert exc_info.value.status == 403

    bad_volumes: list[dict[str, Any]] = [
        {"Name": "postgres_data", "Labels": {"deepaudit.managed": "true"}},
        {"Name": "unmanaged-vol", "Labels": {"deepaudit.managed": "true"}},
        {"Name": "shadowlens-docker.sock", "Labels": {"deepaudit.managed": "true"}},
        {"Name": "shadowlens-vol", "Labels": {}},
        {
            "Name": "shadowlens-vol",
            "Labels": {"shadowlens.managed": "true", "com.docker.compose.volume": "x"},
        },
        {"Name": "shadowlens-vol", "Labels": {"shadowlens.managed": "true"}, "Driver": "nfs"},
        {
            "Name": "shadowlens-vol",
            "Labels": {"shadowlens.managed": "true"},
            "DriverOpts": {"type": "none", "o": "bind", "device": "/"},
        },
    ]
    for vol in bad_volumes:
        with pytest.raises(PROXY_MOD.PolicyDenied) as exc_info:
            PROXY_MOD.validate_volume_create(_case_fuzz_dict(rng, vol, preserve_keys_in={"labels"}))
        assert exc_info.value.status == 403

    bad_networks: list[dict[str, Any]] = [
        {"Name": "bridge", "Internal": True, "Labels": {"shadowlens.managed": "true"}},
        {"Name": "deepaudit-network", "Internal": True, "Labels": {"shadowlens.managed": "true"}},
        {"Name": "shadowlens-pub", "Internal": False, "Labels": {"shadowlens.managed": "true"}},
        {"Name": "shadowlens-pub", "Internal": "true", "Labels": {"shadowlens.managed": "true"}},
        {"Name": "shadowlens-pub", "Internal": 1, "Labels": {"shadowlens.managed": "true"}},
        {"Name": "shadowlens-pub", "Labels": {"shadowlens.managed": "true"}},
        {
            "Name": "shadowlens-net",
            "Internal": True,
            "Driver": "macvlan",
            "Labels": {"shadowlens.managed": "true"},
        },
        {
            "Name": "shadowlens-net",
            "Internal": True,
            "Options": {"com.docker.network.bridge.enable_icc": "true"},
            "Labels": {"shadowlens.managed": "true"},
        },
        {
            "Name": "shadowlens-net",
            "Internal": True,
            "Labels": {"shadowlens.managed": "true", "com.docker.compose.network": "x"},
        },
    ]
    for net in bad_networks:
        with pytest.raises(PROXY_MOD.PolicyDenied) as exc_info:
            PROXY_MOD.validate_network_create(
                _case_fuzz_dict(rng, net, preserve_keys_in={"labels"})
            )
        assert exc_info.value.status == 403

    for bad_member, exp_st in (
        ({"Container": ""}, 400),
        ({"Container": 123}, 400),
        ({"Container": "../proxy-cid-001"}, 400),
        ({"Container": "docker-socket-proxy"}, 403),
        ({"Container": "db"}, 403),
        ({"Container": "redis"}, 403),
    ):
        with pytest.raises(PROXY_MOD.PolicyDenied) as exc_info:
            PROXY_MOD.validate_network_membership(bad_member)
        assert exc_info.value.status == exp_st

    # End-to-end TCP check: upstream-inspected non-internal / missing networks + seeded sample.
    with _proxy_stack(max_concurrent_conns=16) as (daemon, proxy):
        port = proxy.bound_port
        upstream_net_attacks = [
            _base_container(host_config={"NetworkMode": "shadowlens-noninternal"}),
            _base_container(host_config={"NetworkMode": "shadowlens-does-not-exist"}),
            _base_container(networking_config={"EndpointsConfig": {"shadowlens-noninternal": {}}}),
            _base_container(
                networking_config={"EndpointsConfig": {"shadowlens-does-not-exist": {}}}
            ),
        ]
        for payload in upstream_net_attacks:
            resp = _raw_exchange(
                port,
                _http_request_bytes(
                    "POST", "/v1.45/containers/create", body=json.dumps(payload).encode("utf-8")
                ),
            )
            assert _status_code(resp) == 403

        sample_denied = rng.sample(denied_containers, 35)
        for payload, exp_st in sample_denied:
            fuzzed = _case_fuzz_dict(rng, payload, preserve_keys_in={"labels", "endpointsconfig"})
            resp = _raw_exchange(
                port,
                _http_request_bytes(
                    "POST", "/v1.45/containers/create", body=json.dumps(fuzzed).encode("utf-8")
                ),
            )
            assert _status_code(resp) == exp_st

        # Verify ZERO POST /containers/create requests ever reached upstream!
        assert not any(
            m == "POST" and "/containers/create" in t for m, t, _ in daemon.snapshot_seen()
        )

        # Verify a valid container on managed internal network DOES succeed end-to-end!
        ok_resp = _raw_exchange(
            port,
            _http_request_bytes(
                "POST",
                "/v1.45/containers/create",
                body=json.dumps(allowed_payloads[2]).encode("utf-8"),
            ),
        )
        assert _status_code(ok_resp) == 201


# ---------------------------------------------------------------------------
# 5. Concurrent TCP Client Stress & Semaphore Recovery
# ---------------------------------------------------------------------------


def test_concurrent_tcp_stress_and_semaphore_recovery() -> None:
    rng = random.Random(SEED + 4)
    total_workers = 64
    max_conns = 12
    barrier = threading.Barrier(total_workers, timeout=5.0)

    valid_create = json.dumps(
        {
            "Image": "deepaudit/sandbox-base:latest",
            "Labels": {"deepaudit.managed": "true"},
            "HostConfig": {
                "NetworkMode": "none",
                "SecurityOpt": ["no-new-privileges:true"],
                "Binds": ["deepaudit-ws-1:/workspace:ro"],
            },
        }
    ).encode("utf-8")
    priv_create = json.dumps(
        {
            "Image": "alpine",
            "Labels": {"deepaudit.managed": "true"},
            "HostConfig": {"NetworkMode": "none", "Privileged": True},
        }
    ).encode("utf-8")
    smuggled = _http_request_bytes("POST", "/v1.45/containers/create", body=priv_create)

    # Pre-assign deterministic workloads per worker (no shared RNG across threads).
    job_kinds = [
        "ping",
        "list_containers",
        "list_volumes",
        "list_networks",
        "valid_create",
        "valid_exec",
        "valid_hijack",
        "attack_te_cl",
        "attack_dup_cl",
        "attack_fake_upgrade",
        "attack_traversal",
        "attack_priv_create",
        "attack_infra_exec",
        "attack_dup_json",
        "attack_oversized_hdr",
        "abrupt_half_close",
    ]
    worker_jobs = [rng.choice(job_kinds) for _ in range(total_workers)]
    # Guarantee every workload category runs at least once.
    for idx, kind in enumerate(job_kinds):
        worker_jobs[idx] = kind

    with _proxy_stack(max_concurrent_conns=max_conns, chunked_lists=True) as (daemon, proxy):
        port = proxy.bound_port

        def _run_worker(worker_id: int) -> tuple[int, str, int | None, str | None]:
            kind = worker_jobs[worker_id]
            barrier.wait()
            try:
                if kind == "ping":
                    resp = _raw_exchange(port, _http_request_bytes("GET", "/_ping"))
                    st = _status_code(resp)
                    if st is not None:
                        assert st == 200
                    return worker_id, kind, st, None

                if kind == "list_containers":
                    resp = _raw_exchange(port, _http_request_bytes("GET", "/v1.45/containers/json"))
                    st = _status_code(resp)
                    if st is not None:
                        assert st == 200
                        ids = {c["Id"] for c in _response_json(resp)}
                        assert ids == {"managed-cid-100", "managed-redis-101"}
                    return worker_id, kind, st, None

                if kind == "list_volumes":
                    resp = _raw_exchange(port, _http_request_bytes("GET", "/v1.45/volumes"))
                    st = _status_code(resp)
                    if st is not None:
                        assert st == 200
                        names = {v["Name"] for v in _response_json(resp)["Volumes"]}
                        assert names == {"deepaudit-ws-1"}
                    return worker_id, kind, st, None

                if kind == "list_networks":
                    resp = _raw_exchange(port, _http_request_bytes("GET", "/v1.45/networks"))
                    st = _status_code(resp)
                    if st is not None:
                        assert st == 200
                        names = {n["Name"] for n in _response_json(resp)}
                        assert names == {"shadowlens-net-1"}
                    return worker_id, kind, st, None

                if kind == "valid_create":
                    resp = _raw_exchange(
                        port,
                        _http_request_bytes("POST", "/v1.45/containers/create", body=valid_create),
                    )
                    st = _status_code(resp)
                    if st is not None:
                        assert st == 201
                    return worker_id, kind, st, None

                if kind == "valid_exec":
                    resp = _raw_exchange(
                        port,
                        _http_request_bytes(
                            "POST",
                            "/v1.45/containers/managed-cid-100/exec",
                            body=b'{"Cmd":["id"]}',
                        ),
                    )
                    st = _status_code(resp)
                    if st is not None:
                        assert st == 201
                    return worker_id, kind, st, None

                if kind == "valid_hijack":
                    resp = _raw_exchange(
                        port,
                        _http_request_bytes(
                            "POST",
                            "/v1.45/exec/exec-managed-ok/start",
                            headers=[("Connection", "Upgrade"), ("Upgrade", "tcp")],
                            body=b'{"Tty":false}',
                        ),
                    )
                    st = _status_code(resp)
                    if st is not None:
                        assert st == 101
                        assert b"HIJACK_OK:" in resp
                    return worker_id, kind, st, None

                if kind == "attack_te_cl":
                    resp = _raw_exchange(
                        port,
                        _http_request_bytes(
                            "POST",
                            "/v1.45/containers/create",
                            headers=[("Transfer-Encoding", "chunked"), ("Content-Length", "5")],
                            body=b"0\r\n\r\n" + smuggled,
                        ),
                    )
                    st = _status_code(resp)
                    assert st in (None, 400)
                    return worker_id, kind, st, None

                if kind == "attack_dup_cl":
                    resp = _raw_exchange(
                        port,
                        _http_request_bytes(
                            "POST",
                            "/v1.45/containers/create",
                            headers=[("Content-Length", "2"), ("content-length", "2")],
                            body=b"{}",
                        ),
                    )
                    st = _status_code(resp)
                    assert st in (None, 400)
                    return worker_id, kind, st, None

                if kind == "attack_fake_upgrade":
                    resp = _raw_exchange(
                        port,
                        _http_request_bytes(
                            "GET",
                            "/_ping",
                            headers=[("Connection", "keep-alive, Upgrade"), ("Upgrade", "tcp")],
                        )
                        + smuggled,
                    )
                    st = _status_code(resp)
                    assert st in (None, 403)
                    return worker_id, kind, st, None

                if kind == "attack_traversal":
                    resp = _raw_exchange(
                        port,
                        _http_request_bytes("GET", "/v1.45/containers/%2e%2e/secrets"),
                    )
                    st = _status_code(resp)
                    assert st in (None, 403)
                    return worker_id, kind, st, None

                if kind == "attack_priv_create":
                    resp = _raw_exchange(
                        port,
                        _http_request_bytes("POST", "/v1.45/containers/create", body=priv_create),
                    )
                    st = _status_code(resp)
                    assert st in (None, 403)
                    return worker_id, kind, st, None

                if kind == "attack_infra_exec":
                    resp = _raw_exchange(
                        port,
                        _http_request_bytes(
                            "POST",
                            "/v1.45/containers/proxy-cid-001/exec",
                            body=b'{"Cmd":["id"]}',
                        ),
                    )
                    st = _status_code(resp)
                    assert st in (None, 403)
                    return worker_id, kind, st, None

                if kind == "attack_dup_json":
                    dup = (
                        b'{"Labels":{"deepaudit.managed":"true"},'
                        b'"HostConfig":{"NetworkMode":"none","Privileged":false,"privileged":true}}'
                    )
                    resp = _raw_exchange(
                        port,
                        _http_request_bytes("POST", "/v1.45/containers/create", body=dup),
                    )
                    st = _status_code(resp)
                    assert st in (None, 400)
                    return worker_id, kind, st, None

                if kind == "attack_oversized_hdr":
                    oversized = (
                        b"GET /_ping HTTP/1.1\r\nHost: docker\r\nX-Pad: "
                        + b"Z" * (PROXY_MOD.MAX_HEADER_BYTES + 128)
                        + b"\r\n\r\n"
                    )
                    resp = _raw_exchange(port, oversized)
                    st = _status_code(resp)
                    assert st in (None, 400)
                    return worker_id, kind, st, None

                # abrupt_half_close: partial HTTP headers then immediate disconnect
                resp = _raw_exchange(port, b"GET /_ping HTTP/1.1\r\nHost: doc", half_close=True)
                assert resp == b""
                return worker_id, kind, None, None
            except AssertionError as exc:
                return worker_id, kind, None, str(exc)

        with concurrent.futures.ThreadPoolExecutor(max_workers=total_workers) as pool:
            results = list(pool.map(_run_worker, range(total_workers)))

        failures = [(wid, kind, err) for wid, kind, _st, err in results if err is not None]
        assert failures == [], f"Concurrent stress failures: {failures}"

        # At least a healthy fraction of allowed requests completed with HTTP responses under load.
        allowed_completed = [
            st
            for _wid, kind, st, _err in results
            if kind
            in (
                "ping",
                "list_containers",
                "list_volumes",
                "list_networks",
                "valid_create",
                "valid_exec",
                "valid_hijack",
            )
            and st is not None
        ]
        assert len(allowed_completed) >= max_conns

        # Confirm ZERO privileged creates, infra execs, or secret traversals reached upstream!
        for method, target, body in daemon.snapshot_seen():
            assert "/secrets" not in target
            assert "proxy-cid-001/exec" not in target
            if method == "POST" and "/containers/create" in target:
                parsed_body = json.loads(body.decode("utf-8"))
                assert parsed_body.get("HostConfig", {}).get("Privileged") is not True

        # Post-stress semaphore recovery: proxy must cleanly serve full-concurrency burst with 0 leaks.
        def _post_check(i: int) -> int | None:
            if i % 3 == 0:
                resp = _raw_exchange(port, _http_request_bytes("GET", "/_ping"))
                return _status_code(resp)
            if i % 3 == 1:
                resp = _raw_exchange(port, _http_request_bytes("GET", "/v1.45/containers/json"))
                assert _status_code(resp) == 200
                ids = {c["Id"] for c in _response_json(resp)}
                assert ids == {"managed-cid-100", "managed-redis-101"}
                return 200
            resp = _raw_exchange(
                port, _http_request_bytes("POST", "/v1.45/containers/create", body=valid_create)
            )
            return _status_code(resp)

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_conns) as pool:
            post_statuses = list(pool.map(_post_check, range(max_conns)))
        for idx, st in enumerate(post_statuses):
            expected = 201 if idx % 3 == 2 else 200
            assert st == expected, f"Post-stress recovery #{idx} expected {expected}, got {st}"


# ---------------------------------------------------------------------------
# 6. Random Chunk-Boundary / Extension Smuggling & Resource Scoping Fuzzing
# ---------------------------------------------------------------------------


def _chunk_encode_random(
    rng: random.Random, data: bytes, *, with_extensions: bool = False
) -> bytes:
    parts: list[bytes] = []
    pos = 0
    while pos < len(data):
        step = rng.randint(1, min(19, len(data) - pos))
        piece = data[pos : pos + step]
        ext = f";ext={rng.randint(1, 99)}" if with_extensions and rng.getrandbits(1) else ""
        size_hex = format(len(piece), "X" if rng.getrandbits(1) else "x")
        parts.append(f"{size_hex}{ext}\r\n".encode("ascii") + piece + b"\r\n")
        pos += step
    end_ext = ";final=1" if with_extensions else ""
    parts.append(f"0{end_ext}\r\nX-Trailer: ok\r\n\r\n".encode("ascii"))
    return b"".join(parts)


def test_fuzz_chunked_extensions_and_resource_scoping() -> None:
    rng = random.Random(SEED + 5)

    # Property check: valid managed prefixes pass while near-miss/unmanaged prefixes fail.
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789_.-"
    for _ in range(50):
        suffix = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 24)))
        if "docker.sock" in suffix or any(
            tok in suffix for tok in PROXY_MOD._FORBIDDEN_INFRA_TOKENS
        ):
            continue
        good_vol = rng.choice(("deepaudit-", "shadowlens-")) + suffix
        assert PROXY_MOD._is_managed_volume_name(good_vol)
        assert PROXY_MOD._is_managed_network_name(good_vol)

        # Near-miss prefixes that must NEVER be accepted as managed.
        for bad_name in (
            f"deepaudit_{suffix}",
            f"shadowlens_{suffix}",
            f"x-deepaudit-{suffix}",
            f"x-shadowlens-{suffix}",
            f"DEEPAUDIT-{suffix}",
            f"SHADOWLENS-{suffix}",
        ):
            assert not PROXY_MOD._is_managed_volume_name(bad_name)
            assert not PROXY_MOD._is_managed_network_name(bad_name)

    with _proxy_stack(max_concurrent_conns=16, chunked_lists=True) as (daemon, proxy):
        port = proxy.bound_port

        # A. Randomized chunk boundaries + chunk extensions + trailers on policy routes:
        #    privileged/unmanaged payloads MUST still be denied (403); valid ones allowed (201).
        denied_chunked_routes: list[tuple[str, dict[str, Any]]] = [
            (
                "/v1.45/containers/create",
                _base_container(host_config={"NetworkMode": "none", "Privileged": True}),
            ),
            (
                "/v1.45/containers/create",
                _base_container(host_config={"NetworkMode": "none", "Binds": ["/:/host"]}),
            ),
            (
                "/v1.45/containers/create",
                _base_container(
                    host_config={"NetworkMode": "none", "SecurityOpt": ["seccomp=unconfined"]}
                ),
            ),
            (
                "/v1.45/containers/managed-cid-100/exec",
                {"Cmd": ["id"], "Privileged": True},
            ),
            (
                "/v1.45/volumes/create",
                {
                    "Name": "shadowlens-bad",
                    "Labels": {"shadowlens.managed": "true"},
                    "DriverOpts": {"type": "none", "o": "bind", "device": "/"},
                },
            ),
            (
                "/v1.45/networks/create",
                {
                    "Name": "shadowlens-nonint",
                    "Internal": False,
                    "Labels": {"shadowlens.managed": "true"},
                },
            ),
        ]
        for i in range(18):
            target, payload = denied_chunked_routes[i % len(denied_chunked_routes)]
            raw_json = json.dumps(payload).encode("utf-8")
            wire = _http_request_bytes(
                "POST",
                target,
                headers=[("Transfer-Encoding", _rand_case(rng, "chunked"))],
                body=_chunk_encode_random(rng, raw_json, with_extensions=True),
            )
            resp = _raw_exchange(port, wire)
            assert _status_code(resp) == 403, f"Chunked denied #{i} {target} expected 403"

        # B. Unmanaged/infra container, exec, volume, and network ops MUST all return 403.
        blocked_scoping_calls: list[tuple[str, str, bytes]] = [
            ("GET", "/v1.45/containers/proxy-cid-001/json", b""),
            ("POST", "/v1.45/containers/proxy-cid-001/exec", b'{"Cmd":["id"]}'),
            ("POST", "/v1.45/containers/spoof-proxy-cid/start", b""),
            ("DELETE", "/v1.45/containers/db-cid-002", b""),
            ("PUT", "/v1.45/containers/redis-cid-003/archive?path=/tmp", b"tar"),
            ("POST", "/v1.45/exec/exec-proxy-evil/start", b'{"Detach":true}'),
            ("GET", "/v1.45/exec/exec-db-evil/json", b""),
            ("GET", "/v1.45/volumes/postgres_data", b""),
            ("DELETE", "/v1.45/volumes/redis_data", b""),
            ("DELETE", "/v1.45/volumes/shadowlens-base-m2", b""),
            ("GET", "/v1.45/networks/docker-proxy-internal", b""),
            ("DELETE", "/v1.45/networks/net-deepaudit", b""),
            (
                "POST",
                "/v1.45/networks/net-managed-1/connect",
                b'{"Container":"proxy-cid-001"}',
            ),
            (
                "POST",
                "/v1.45/networks/net-managed-1/disconnect",
                b'{"Container":"db-cid-002"}',
            ),
            (
                "POST",
                "/v1.45/networks/net-managed-bad/connect",
                b'{"Container":"managed-cid-100"}',
            ),
        ]
        for method, target, body in blocked_scoping_calls:
            resp = _raw_exchange(port, _http_request_bytes(method, target, body=body))
            assert _status_code(resp) == 403, f"Scoping block {method} {target} expected 403"

        # Confirm ZERO mutating requests from A & B reached upstream!
        assert [
            (m, t) for m, t, _ in daemon.snapshot_seen() if m in ("POST", "PUT", "DELETE")
        ] == []

        # C. Valid chunked policy creation, prewarm GET, and chunked hijack all work properly.
        ok_chunked_create = json.dumps(
            _base_container(
                host_config={
                    "NetworkMode": "none",
                    "SecurityOpt": ["no-new-privileges=true"],
                    "Mounts": [{"Type": "tmpfs", "Target": "/tmp"}],
                }
            )
        ).encode("utf-8")
        resp = _raw_exchange(
            port,
            _http_request_bytes(
                "POST",
                "/v1.45/containers/create",
                headers=[("Transfer-Encoding", "chunked")],
                body=_chunk_encode_random(rng, ok_chunked_create, with_extensions=True),
            ),
        )
        assert _status_code(resp) == 201

        assert (
            _status_code(
                _raw_exchange(port, _http_request_bytes("GET", "/v1.45/volumes/shadowlens-base-m2"))
            )
            == 200
        )
        assert (
            _status_code(
                _raw_exchange(port, _http_request_bytes("GET", "/v1.45/volumes/deepaudit-missing"))
            )
            == 404
        )

        # Chunked Upgrade: tcp on exec-raced-404 with pipelined privileged create -> 404, never tunnels.
        smuggled_create = _http_request_bytes(
            "POST",
            "/v1.45/containers/create",
            body=json.dumps({"Image": "alpine", "HostConfig": {"Privileged": True}}).encode(
                "utf-8"
            ),
        )
        raced_chunked_hijack = (
            _http_request_bytes(
                "POST",
                "/v1.45/exec/exec-raced-404/start",
                headers=[
                    ("Transfer-Encoding", "chunked"),
                    ("Connection", "Upgrade"),
                    ("Upgrade", "tcp"),
                ],
                body=_chunk_encode_random(rng, b'{"Detach":false}', with_extensions=True),
            )
            + smuggled_create
        )
        raced_resp = _raw_exchange(port, raced_chunked_hijack)
        assert _status_code(raced_resp) == 404
        assert b"Connection: close" in raced_resp

        # Chunked Upgrade: tcp on exec-managed-ok succeeds with 101 UPGRADED and decoded payload.
        ok_chunked_hijack = _http_request_bytes(
            "POST",
            "/v1.45/exec/exec-managed-ok/start",
            headers=[
                ("Transfer-Encoding", "chunked"),
                ("Connection", "Upgrade"),
                ("Upgrade", "tcp"),
            ],
            body=_chunk_encode_random(rng, b'{"Tty":false}', with_extensions=True),
        )
        ok_hijack_resp = _raw_exchange(port, ok_chunked_hijack)
        assert _status_code(ok_hijack_resp) == 101
        assert b'HIJACK_OK:{"Tty":false}' in ok_hijack_resp

        # Confirm the ONLY /containers/create seen upstream was our single valid chunked create!
        creates_seen = [
            json.loads(b.decode("utf-8"))
            for m, t, b in daemon.snapshot_seen()
            if m == "POST" and "/containers/create" in t
        ]
        assert len(creates_seen) == 1
        assert creates_seen[0]["HostConfig"].get("Privileged") is not True


# ---------------------------------------------------------------------------
# 7. Wave 11b Regressions for Confirmed Proxy Bugs #1-#5 (board #1295)
# ---------------------------------------------------------------------------


def test_w11b_bug1_fragment_parser_differential_rejected() -> None:
    fragment_targets = [
        ("POST", "/v1.45/containers/create?x=1#&name=docker-socket-proxy"),
        ("POST", "/v1.45/containers/managed-cid-100/start#/../../../containers/create"),
        ("GET", "/v1.45/_ping#frag"),
        ("GET", "/_ping#"),
        ("GET", "/v1.45/containers/json?all=1#&filters=x"),
    ]
    for method, target in fragment_targets:
        with pytest.raises(PROXY_MOD.PolicyDenied) as exc_info:
            PROXY_MOD.authorize_route(method, target)
        assert exc_info.value.status == 400

    valid_create = json.dumps(_base_container()).encode("utf-8")
    priv_create = json.dumps(
        {"Image": "alpine", "HostConfig": {"Privileged": True, "Binds": ["/:/host"]}}
    ).encode("utf-8")

    with _proxy_stack(max_concurrent_conns=8) as (daemon, proxy):
        port = proxy.bound_port
        cases = [
            ("POST", "/v1.45/containers/create?x=1#&name=docker-socket-proxy", valid_create),
            (
                "POST",
                "/v1.45/containers/managed-cid-100/start#/../../../containers/create",
                priv_create,
            ),
            ("GET", "/v1.45/_ping#anything", b""),
        ]
        for method, target, body in cases:
            resp = _raw_exchange(port, _http_request_bytes(method, target, body=body))
            assert _status_code(resp) == 400, f"Fragment target {target!r} must return 400"
        assert daemon.snapshot_seen() == []


def test_w11b_bug2_leading_double_slash_scheme_relative_rejected() -> None:
    leading_double_slash_cases = [
        ("GET", "//../v1.45/_ping"),
        ("GET", "//%2e%2e/v1.45/_ping"),
        ("GET", "//%2f/v1.45/_ping"),
        ("GET", "//\\evil/v1.45/_ping"),
        ("POST", "//swarm/v1.45/containers/managed-cid-100/start"),
        ("GET", "///v1.45/_ping"),
        ("GET", "//"),
    ]
    for method, target in leading_double_slash_cases:
        with pytest.raises(PROXY_MOD.PolicyDenied) as exc_info:
            PROXY_MOD.authorize_route(method, target)
        assert exc_info.value.status == 400

    with _proxy_stack(max_concurrent_conns=8) as (daemon, proxy):
        port = proxy.bound_port
        for method, target in leading_double_slash_cases:
            resp = _raw_exchange(port, _http_request_bytes(method, target))
            assert _status_code(resp) == 400, f"Scheme-relative {target!r} must return 400"
        assert daemon.snapshot_seen() == []


def test_w11b_bug3_parse_strict_json_recursion_and_huge_int_return_400() -> None:
    deep_obj = b'{"a":' * 10000 + b"1" + b"}" * 10000
    deep_arr = b"[" * 10000 + b"1" + b"]" * 10000
    huge_int = b'{"N":' + b"9" * 5000 + b"}"
    huge_neg_int = b'{"N":-' + b"9" * 5000 + b"}"

    for blob in (deep_obj, deep_arr, huge_int, huge_neg_int):
        with pytest.raises(PROXY_MOD.PolicyDenied) as exc_info:
            PROXY_MOD.parse_strict_json(blob)
        assert exc_info.value.status == 400

    with _proxy_stack(max_concurrent_conns=8) as (daemon, proxy):
        port = proxy.bound_port
        for blob in (deep_obj, deep_arr, huge_int, huge_neg_int):
            resp = _raw_exchange(
                port, _http_request_bytes("POST", "/v1.45/containers/create", body=blob)
            )
            assert _status_code(resp) == 400, f"Expected HTTP 400, got {resp[:80]!r}"
            assert "invalid json" in _response_json(resp)["message"].lower()
        assert daemon.snapshot_seen() == []
        # Proxy must remain healthy after handling pathological JSON payloads.
        assert _status_code(_raw_exchange(port, _http_request_bytes("GET", "/v1.45/_ping"))) == 200


def test_w11b_bug4_regex_trailing_newline_rejected() -> None:
    assert not PROXY_MOD._ID_RE.match("managed-cid-100\n")
    assert not PROXY_MOD._VOLUME_NAME_RE.match("shadowlens-vol-1\n")
    assert not PROXY_MOD._NAMED_BIND_RE.match("deepaudit-ws-1:/workspace:ro\n")
    assert not PROXY_MOD._NAMED_BIND_RE.match("deepaudit-ws-1:/workspace\n")
    assert not PROXY_MOD._is_managed_volume_name("deepaudit-ws-1\n")
    assert not PROXY_MOD._is_managed_network_name("shadowlens-net-1\n")

    with pytest.raises(PROXY_MOD.PolicyDenied) as exc_info:
        PROXY_MOD.validate_network_membership({"Container": "managed-cid-100\n"})
    assert exc_info.value.status == 400

    for bad_create in (
        _base_container(networking_config={"EndpointsConfig": {"shadowlens-net-1\n": {}}}),
        _base_container(host_config={"NetworkMode": "shadowlens-net-1\n"}),
        _base_container(host_config={"NetworkMode": "none\n"}),
        _base_container(
            host_config={"NetworkMode": "none", "Binds": ["deepaudit-ws-1:/workspace:ro\n"]}
        ),
        _base_container(
            host_config={"NetworkMode": "none", "Binds": ["deepaudit-ws-1:/workspace\n"]}
        ),
        _base_container(
            host_config={
                "NetworkMode": "none",
                "Mounts": [{"Type": "volume", "Source": "deepaudit-ws-1\n", "Target": "/w"}],
            }
        ),
    ):
        with pytest.raises(PROXY_MOD.PolicyDenied) as exc_info:
            PROXY_MOD.validate_container_create(bad_create)
        assert exc_info.value.status == 403

    with pytest.raises(PROXY_MOD.PolicyDenied) as exc_info:
        PROXY_MOD.validate_volume_create(
            {"Name": "shadowlens-vol\n", "Labels": {"shadowlens.managed": "true"}}
        )
    assert exc_info.value.status == 403

    with pytest.raises(PROXY_MOD.PolicyDenied) as exc_info:
        PROXY_MOD.validate_network_create(
            {
                "Name": "shadowlens-net\n",
                "Internal": True,
                "Labels": {"shadowlens.managed": "true"},
            }
        )
    assert exc_info.value.status == 403

    with _proxy_stack(max_concurrent_conns=8) as (daemon, proxy):
        port = proxy.bound_port
        tcp_cases: list[tuple[str, dict[str, Any], int]] = [
            ("/v1.45/networks/net-managed-1/connect", {"Container": "managed-cid-100\n"}, 400),
            ("/v1.45/networks/net-managed-1/disconnect", {"Container": "managed-cid-100\n"}, 400),
            (
                "/v1.45/containers/create",
                _base_container(networking_config={"EndpointsConfig": {"shadowlens-net-1\n": {}}}),
                403,
            ),
            (
                "/v1.45/containers/create",
                _base_container(host_config={"NetworkMode": "shadowlens-net-1\n"}),
                403,
            ),
            (
                "/v1.45/containers/create",
                _base_container(
                    host_config={
                        "NetworkMode": "none",
                        "Binds": ["deepaudit-ws-1:/workspace:ro\n"],
                    }
                ),
                403,
            ),
            (
                "/v1.45/containers/create",
                _base_container(
                    host_config={"NetworkMode": "none", "Binds": ["deepaudit-ws-1:/workspace\n"]}
                ),
                403,
            ),
            (
                "/v1.45/volumes/create",
                {"Name": "shadowlens-vol\n", "Labels": {"shadowlens.managed": "true"}},
                403,
            ),
            (
                "/v1.45/networks/create",
                {
                    "Name": "shadowlens-net\n",
                    "Internal": True,
                    "Labels": {"shadowlens.managed": "true"},
                },
                403,
            ),
        ]
        for target, payload, expected_status in tcp_cases:
            resp = _raw_exchange(
                port,
                _http_request_bytes("POST", target, body=json.dumps(payload).encode("utf-8")),
            )
            assert _status_code(resp) == expected_status, (
                f"Trailing newline case {target} {payload!r} expected {expected_status}"
            )
        # Zero requests (including upstream inspect GETs) should have been sent!
        assert daemon.snapshot_seen() == []


def test_w11b_bug5_strict_http_framing_headers_and_chunked_stream() -> None:
    max_hdr = PROXY_MOD.MAX_HEADER_BYTES

    with _proxy_stack(max_concurrent_conns=8) as (daemon, proxy):
        port = proxy.bound_port

        # A. Strict ASCII digits for Content-Length on both policy and non-policy routes.
        bad_content_lengths = [
            b"+5",
            b"1_0",
            b"\x0b5",
            b"\x0c5",
            b"5\x0b",
            b"\xa05",
            b"1 0",
            b"-0",
            b"0x5",
        ]
        for bad_cl in bad_content_lengths:
            for req_line in (
                b"GET /v1.45/_ping HTTP/1.1\r\n",
                b"POST /v1.45/containers/create HTTP/1.1\r\n",
            ):
                wire = req_line + b"Host: docker\r\nContent-Length: " + bad_cl + b"\r\n\r\nhello"
                resp = _raw_exchange(port, wire)
                assert _status_code(resp) == 400, f"Bad CL {bad_cl!r} on {req_line!r} expected 400"

        # B. Reject whitespace before ':', obs-fold, empty/invalid header names, and NUL/CR/LF/CTL values.
        bad_header_lines = [
            b"Content-Length : 0",
            b"Host : docker",
            b"Host\t: docker",
            b" Transfer-Encoding: chunked",
            b"\tTransfer-Encoding: chunked",
            b" X-Folded: 1",
            b": value",
            b" : value",
            b"X Bad: 1",
            b"X\x00Bad: 1",
            b"X(Bad): 1",
            b"X-Test: a\x00b",
            b"X-Test: a\x0bb",
            b"X-Test: a\x7fb",
            b"X-Test: a\rb",
            b"X-Test: a\nb",
        ]
        for bad_line in bad_header_lines:
            wire = b"GET /v1.45/_ping HTTP/1.1\r\nHost: docker\r\n" + bad_line + b"\r\n\r\n"
            resp = _raw_exchange(port, wire)
            assert _status_code(resp) == 400, f"Bad header line {bad_line!r} expected 400"

        # C. Strict ASCII hex chunk sizes on policy route -> 400, 0 upstream calls.
        bad_chunk_bodies = [
            b"0x2\r\n{}\r\n0\r\n\r\n",
            b"0X2\r\n{}\r\n0\r\n\r\n",
            b"+2\r\n{}\r\n0\r\n\r\n",
            b"-0\r\n\r\n",
            b"-1\r\n\r\n",
            b"1_0\r\n" + b"a" * 16 + b"\r\n0\r\n\r\n",
            b" 2\r\n{}\r\n0\r\n\r\n",
            b"\t2\r\n{}\r\n0\r\n\r\n",
            b"2 \r\n{}\r\n0\r\n\r\n",
            b"\x0b2\r\n{}\r\n0\r\n\r\n",
        ]
        for bad_chunk in bad_chunk_bodies:
            wire = _http_request_bytes(
                "POST",
                "/v1.45/containers/create",
                headers=[("Transfer-Encoding", "chunked")],
                body=bad_chunk,
            )
            resp = _raw_exchange(port, wire, half_close=True)
            assert _status_code(resp) == 400, f"Bad policy chunk {bad_chunk!r} expected 400"

        assert daemon.snapshot_seen() == []

        # D. Strict chunked validation on non-policy streaming route (_forward_chunked_stream).
        stream_bad_chunks = [
            *bad_chunk_bodies,
            b"2\r\n{}XX0\r\n\r\n",
            b"a" * (max_hdr + 32),
            b"2;" + b"e" * (max_hdr + 32) + b"\r\n{}\r\n0\r\n\r\n",
        ]
        for bad_chunk in stream_bad_chunks:
            wire = _http_request_bytes(
                "PUT",
                "/v1.45/containers/managed-cid-100/archive?path=/tmp",
                headers=[("Transfer-Encoding", "chunked")],
                body=bad_chunk,
            )
            resp = _raw_exchange(port, wire, half_close=True)
            assert _status_code(resp) == 400, f"Bad stream chunk {bad_chunk[:24]!r} expected 400"
        # None of the malformed chunk payloads may be delivered upstream.
        assert not any(
            b"{}" in body or b"XX" in body for m, _, body in daemon.snapshot_seen() if m == "PUT"
        )

        # E. Direct _forward_chunked_stream socketpair checks: 0 bytes forwarded on invalid input,
        #    and valid RFC 9112 chunk with BWS before extension forwards cleanly.
        for bad_stream in (
            b"0x2\r\nhi\r\n0\r\n\r\n",
            b"+2\r\nhi\r\n0\r\n\r\n",
            b"-0\r\n\r\n",
            b"1_0\r\n" + b"a" * 16 + b"\r\n0\r\n\r\n",
            b"2\r\nhiXX0\r\n\r\n",
            b"a" * (max_hdr + 32),
        ):
            src_r, src_w = socket.socketpair()
            dst_r, dst_w = socket.socketpair()
            try:
                src_w.close()
                dst_r.settimeout(0.2)
                with pytest.raises(PROXY_MOD.PolicyDenied) as exc_info:
                    proxy._forward_chunked_stream(src_r, dst_w, bad_stream)
                assert exc_info.value.status == 400
                dst_w.close()
                assert dst_r.recv(4096) == b""
            finally:
                src_r.close()
                dst_r.close()
                dst_w.close()

        src_r, src_w = socket.socketpair()
        dst_r, dst_w = socket.socketpair()
        try:
            valid_chunked = b"2 ;ext=1\r\nhi\r\n0\r\n\r\n"
            src_w.close()
            proxy._forward_chunked_stream(src_r, dst_w, valid_chunked)
            dst_w.close()
            assert dst_r.recv(4096) == valid_chunked
        finally:
            src_r.close()
            dst_r.close()
            dst_w.close()

        # F. Valid OWS (SP/HTAB) around Content-Length and valid chunked archive still succeed.
        ok_ows = b"GET /v1.45/_ping HTTP/1.1\r\nHost: docker\r\nContent-Length: \t0 \t\r\n\r\n"
        assert _status_code(_raw_exchange(port, ok_ows)) == 200
        ok_archive = _http_request_bytes(
            "PUT",
            "/v1.45/containers/managed-cid-100/archive?path=/tmp",
            headers=[("Transfer-Encoding", "chunked")],
            body=b"3 ;ext=1\r\ntar\r\n0\r\n\r\n",
        )
        assert _status_code(_raw_exchange(port, ok_archive)) == 200
