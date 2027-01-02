"""ShadowLens v33.0 Wave 2 regression tests for infra, workflows, sandboxes, and scripts.

Covers every P0 and P1 finding in w1-core-8.md:
- P0-1 & P1-10: release.yml & scheduled-release.yml injection, lowercase owner, workflow_call
- P0-2 & P1-1: docker/socket-proxy JSON-body policy enforcement + docker-compose.hardened.yml
- P1-2: docker-compose.prod*.yml required POSTGRES_PASSWORD + docker-compose.override.yml loopback/profile
- P1-3 & P1-4: browser_probe.py origin/redirect guards, CSRF rejection redirect, malformed port
- P1-5: oast_server.py HTTP timeout, bounded concurrency/FD safety, wall-clock deadlines
- P1-6: native_probe.py UBSan halt_on_error=1, _run_bounded pipe cap & detached-grandchild safety
- P1-7: docker/sandbox/seccomp.json clone CLONE_NEW* mask, clone3 ENOSYS, forbidden syscalls removed
- P1-8: scripts/shadowlens_ci_gate.py cross-origin/downgrade redirect block & URL sanitization
- P1-9: shadowlens-audit.yml & shadowlens-pr-audit.example.yml trusted CLI checkout, scoped token, fail-closed SARIF
- P1-11: setup_security_tools.sh & setup_security_tools.ps1 runtime/security/tag fixes
"""

from __future__ import annotations

import http.client
import importlib.util
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_module(name: str, rel_path: str) -> Any:
    path = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# P0-1 & P1-10: release.yml & scheduled-release.yml
# ---------------------------------------------------------------------------


def test_release_workflow_rejects_injection_and_lowercases_owner(tmp_path: Path) -> None:
    raw = (REPO_ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    doc = yaml.safe_load(raw)
    triggers = doc.get("on") or doc.get(True)
    assert "workflow_call" in triggers

    steps = doc["jobs"]["build-and-release"]["steps"]
    for step in steps:
        run_block = step.get("run") or ""
        assert "${{" not in run_block, (
            f"Direct expression interpolation in run: of {step.get('name')}"
        )

    version_step = next(s for s in steps if s.get("id") == "version")
    version_script = version_step["run"]

    def _run_version(
        version_val: str, owner: str = "XavierJu007", event: str = "workflow_dispatch"
    ):
        out_file = tmp_path / "gh_output.txt"
        out_file.write_text("", encoding="utf-8")
        proc = subprocess.run(
            ["bash", "-c", version_script],
            env={
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "EVENT_NAME": event,
                "REPO_OWNER": owner,
                "REF_NAME": version_val,
                "INPUT_VERSION": version_val,
                "INPUT_PRERELEASE": "true",
                "GITHUB_OUTPUT": str(out_file),
            },
            capture_output=True,
            text=True,
            check=False,
        )
        return proc, out_file.read_text(encoding="utf-8")

    proc_ok, out_ok = _run_version("v4.1.0-rc.1", owner="XavierJu007")
    assert proc_ok.returncode == 0, proc_ok.stderr
    assert "owner=xavierju007\n" in out_ok
    assert "VERSION=v4.1.0-rc.1\n" in out_ok
    assert "VERSION_NO_V=4.1.0-rc.1\n" in out_ok
    assert "IS_PRERELEASE=true\n" in out_ok

    for malicious in (
        'v1.0.0"$(id)#',
        "v1.0.0;$(id)",
        "v1.0.0\nIS_PRERELEASE=true",
        "v1.0.0\r\nfoo=bar",
        "v1.0.0/evil&g",
        "1.0.0",
        "v1.0.0 $(whoami)",
    ):
        proc_bad, out_bad = _run_version(malicious)
        assert proc_bad.returncode != 0, f"Should reject malicious version {malicious!r}"
        assert out_bad == ""

    # GHCR tags must use lowercased steps.version.outputs.owner, never raw github.repository_owner
    assert "ghcr.io/${{ github.repository_owner }}" not in raw
    assert raw.count("ghcr.io/${{ steps.version.outputs.owner }}/") >= 6


def test_scheduled_release_uses_workflow_call_and_safe_octal_math() -> None:
    raw = (REPO_ROOT / ".github/workflows/scheduled-release.yml").read_text(encoding="utf-8")
    doc = yaml.safe_load(raw)
    jobs = doc["jobs"]
    assert "release" in jobs
    assert jobs["release"]["uses"] == "./.github/workflows/release.yml"
    assert jobs["release"]["needs"] == "check-and-release"

    for step in jobs["check-and-release"]["steps"]:
        run_block = step.get("run") or ""
        assert "${{" not in run_block, f"Direct interpolation in {step.get('name')}"

    # Verify octal minor version like v4.08.2 increments to v4.9.0 without bash arithmetic error.
    check_step = next(s for s in jobs["check-and-release"]["steps"] if s.get("id") == "check")
    assert "10#" in check_step["run"]
    probe = subprocess.run(
        [
            "bash",
            "-ec",
            'LAST_TAG="v4.08.2-rc.1"; '
            '[[ "$LAST_TAG" =~ ^v([0-9]+)\\.([0-9]+)\\.([0-9]+)([.-][0-9A-Za-z.-]+)?$ ]]; '
            'MAJOR="$((10#${BASH_REMATCH[1]}))"; MINOR="$((10#${BASH_REMATCH[2]}))"; '
            'echo "v${MAJOR}.$((MINOR + 1)).0"',
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert probe.stdout.strip() == "v4.9.0"


# ---------------------------------------------------------------------------
# P0-2 & P1-1: Docker Socket Policy Proxy + docker-compose.hardened.yml
# ---------------------------------------------------------------------------


class _FakeDockerDaemon:
    """HTTP/1.1 AF_UNIX mock Docker daemon with keep-alive, inspect, and hijack support."""

    def __init__(self, sock_path: Path, *, chunked_lists: bool = False) -> None:
        self.sock_path = sock_path
        self.chunked_lists = chunked_lists
        self.seen: list[tuple[str, str, bytes]] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(sock_path))
        self._sock.listen(32)
        self._sock.settimeout(0.2)
        self._thread = threading.Thread(target=self._loop, daemon=True)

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
                "Name": "/deepaudit-task-abc",
                "Names": ["/deepaudit-task-abc"],
                "Labels": {"deepaudit.managed": "true", "deepaudit.task_id": "t1"},
                "Config": {"Labels": {"deepaudit.managed": "true", "deepaudit.task_id": "t1"}},
            },
            "managed-redis-101": {
                "Id": "managed-redis-101",
                "Name": "/shadowlens-v13-abc-redis",
                "Names": ["/shadowlens-v13-abc-redis"],
                "Labels": {"shadowlens.managed": "true", "shadowlens.role": "redis"},
                "Config": {"Labels": {"shadowlens.managed": "true", "shadowlens.role": "redis"}},
            },
        }
        self.execs: dict[str, dict[str, Any]] = {
            "exec-managed-ok": {"ID": "exec-managed-ok", "ContainerID": "managed-cid-100"},
            "exec-raced-404": {"ID": "exec-raced-404", "ContainerID": "managed-cid-100"},
            "exec-raced-chunked-404": {
                "ID": "exec-raced-chunked-404",
                "ContainerID": "managed-cid-100",
            },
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
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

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
                f"Transfer-Encoding: chunked\r\n{conn_hdr}\r\n".encode("ascii") + chunks
            )
            return
        conn.sendall(
            f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n{conn_hdr}\r\n".encode("ascii") + body
        )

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
                method, target, _ver = lines[0].split(" ")
                hdrs: dict[str, str] = {}
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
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
                            conn, "404 Not Found", {"message": "no such container"}, keep_alive=keep_alive
                        )
                    else:
                        self._send_response(conn, "200 OK", rec, keep_alive=keep_alive)
                elif method == "GET" and path.startswith("/exec/") and path.endswith("/json"):
                    eid = path.split("/")[2]
                    rec = self.execs.get(eid)
                    if rec is None:
                        self._send_response(
                            conn, "404 Not Found", {"message": "no such exec"}, keep_alive=keep_alive
                        )
                    else:
                        self._send_response(conn, "200 OK", rec, keep_alive=keep_alive)
                elif method == "GET" and path.startswith("/volumes/"):
                    vid = path.split("/")[2]
                    rec = self.volumes.get(vid)
                    if rec is None:
                        self._send_response(
                            conn, "404 Not Found", {"message": "no such volume"}, keep_alive=keep_alive
                        )
                    else:
                        self._send_response(conn, "200 OK", rec, keep_alive=keep_alive)
                elif method == "GET" and path.startswith("/networks/"):
                    nid = path.split("/")[2]
                    rec = self._lookup_network(nid)
                    if rec is None:
                        self._send_response(
                            conn, "404 Not Found", {"message": "no such network"}, keep_alive=keep_alive
                        )
                    else:
                        self._send_response(conn, "200 OK", rec, keep_alive=keep_alive)
                elif method == "POST" and path == "/exec/exec-raced-404/start":
                    # Simulate real dockerd returning 404 WITHOUT Connection: close on Upgrade.
                    self._send_response(
                        conn,
                        "404 Not Found",
                        {"message": "No such exec instance"},
                        keep_alive=True,
                    )
                    continue
                elif method == "POST" and path == "/exec/exec-raced-chunked-404/start":
                    self._send_response(
                        conn,
                        "404 Not Found",
                        {"message": "No such chunked exec instance"},
                        keep_alive=True,
                        chunked=True,
                    )
                    continue
                elif method == "POST" and path == "/exec/exec-detach-200/start":
                    self._send_response(conn, "200 OK", {"detached": True}, keep_alive=True)
                    continue
                elif hdrs.get("upgrade", "").lower() == "tcp" and (
                    path.endswith("/start") or path.endswith("/attach")
                ):
                    conn.sendall(
                        b"HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\n"
                        b"Connection: Upgrade\r\nUpgrade: tcp\r\n\r\nHIJACK_OK:" + body
                    )
                    if path.endswith("/attach"):
                        conn.settimeout(1.0)
                        try:
                            stdin_chunk = bytes(buf) or conn.recv(4096)
                            if stdin_chunk:
                                conn.sendall(b"|STDIN:" + stdin_chunk)
                        except OSError:
                            pass
                    return
                else:
                    status = "201 Created" if path.endswith("/create") or path.endswith("/exec") else "200 OK"
                    self._send_response(
                        conn,
                        status,
                        {"ok": True, "method": method, "target": target},
                        keep_alive=keep_alive,
                    )

                if not keep_alive:
                    return
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


def _http_call(
    port: int, method: str, path: str, body: dict[str, Any] | bytes | None = None
) -> tuple[int, Any]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        headers: dict[str, str] = {}
        raw: bytes | None = None
        if isinstance(body, dict):
            raw = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif isinstance(body, bytes):
            raw = body
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=raw, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, json.loads(data.decode("utf-8"))
    finally:
        conn.close()


def _make_proxy_stack(*, chunked_lists: bool = False) -> tuple[Any, _FakeDockerDaemon, Any, Path]:
    proxy_mod = _load_module("shadowlens_docker_socket_proxy", "docker/socket-proxy/proxy.py")
    # Keep Unix socket path short (macOS AF_UNIX limit ~104 chars).
    sock_path = Path(f"/tmp/sl_docker_mock_{os.getpid()}_{time.time_ns() % 1_000_000}.sock")
    if sock_path.exists():
        sock_path.unlink()
    daemon = _FakeDockerDaemon(sock_path, chunked_lists=chunked_lists)
    proxy = proxy_mod.DockerSocketPolicyProxy(
        bind_host="127.0.0.1",
        bind_port=0,
        docker_socket=str(sock_path),
        max_concurrent_conns=8,
    )
    daemon.start()
    proxy.start()
    return proxy_mod, daemon, proxy, sock_path


def test_docker_socket_policy_proxy_blocks_escapes_and_allows_hardened_calls() -> None:
    _proxy_mod, daemon, proxy, sock_path = _make_proxy_stack()
    try:
        port = proxy.bound_port
        managed_labels = {"deepaudit.managed": "true", "deepaudit.task_id": "t1"}

        # Allowed ShadowLens calls: _ping, info, managed internal network/volume, hardened containers
        st, _ = _http_call(port, "GET", "/_ping")
        assert st == 200
        st, _ = _http_call(port, "GET", "/v1.45/info")
        assert st == 200
        st, _ = _http_call(
            port,
            "POST",
            "/v1.45/networks/create",
            {
                "Name": "shadowlens-net-2",
                "Driver": "bridge",
                "Internal": True,
                "Labels": {"shadowlens.managed": "true"},
            },
        )
        assert st == 201
        st, _ = _http_call(
            port,
            "POST",
            "/v1.45/volumes/create",
            {
                "Name": "shadowlens-pv-abc123",
                "Labels": {"shadowlens.managed": "true", "deepaudit.ephemeral": "true"},
            },
        )
        assert st == 201
        st, _ = _http_call(
            port,
            "POST",
            "/v1.45/containers/create",
            {
                "Image": "deepaudit/sandbox-base:latest",
                "Labels": managed_labels,
                "HostConfig": {
                    "Privileged": False,
                    "CapDrop": ["ALL"],
                    "NetworkMode": "none",
                    "IpcMode": "private",
                    "SecurityOpt": ["no-new-privileges:true"],
                    "Mounts": [
                        {"Type": "volume", "Source": "deepaudit-ws-1", "Target": "/workspace"},
                        {"Type": "tmpfs", "Target": "/tmp"},
                    ],
                },
            },
        )
        assert st == 201

        # Allowed: no-new-privileges=true + managed internal network + NetworkingConfig
        st, _ = _http_call(
            port,
            "POST",
            "/v1.45/containers/create",
            {
                "Image": "deepaudit/sandbox-browser:latest",
                "Labels": {"shadowlens.managed": "true", "shadowlens.role": "browser_verifier"},
                "HostConfig": {
                    "NetworkMode": "shadowlens-net-1",
                    "SecurityOpt": ["no-new-privileges=true"],
                },
                "NetworkingConfig": {"EndpointsConfig": {"shadowlens-net-1": {"Aliases": ["app"]}}},
            },
        )
        assert st == 201

        # Allowed: ManagedLiveStack ephemeral build containers on bridge
        for build_role in ("maven-build", "py-deps-build", "go-build", "node-deps-build"):
            st, _ = _http_call(
                port,
                "POST",
                "/v1.45/containers/create",
                {
                    "Image": "maven:3.9-eclipse-temurin-17",
                    "Labels": {
                        "shadowlens.managed": "true",
                        "deepaudit.managed": "true",
                        "shadowlens.ephemeral": "true",
                        "shadowlens.role": build_role,
                    },
                    "HostConfig": {
                        "NetworkMode": "bridge",
                        "SecurityOpt": ["no-new-privileges:true"],
                        "Mounts": [
                            {"Type": "volume", "Source": "shadowlens-m2-cache-1", "Target": "/m2"}
                        ],
                    },
                },
            )
            assert st == 201, f"Expected 201 for managed ephemeral build role {build_role}"

        seen_creates_before = sum(
            1 for m, t, _ in daemon.seen if m == "POST" and "/containers/create" in t
        )

        # P0-2 attacks: every escape, missing label, seccomp/nnp bypass, unmanaged volume,
        # and non-managed network MUST be rejected BEFORE reaching POST /containers/create!
        attack_containers = [
            # Missing / false / compose labels
            {"Image": "x", "HostConfig": {"NetworkMode": "none"}},
            {"Image": "x", "Labels": {}, "HostConfig": {"NetworkMode": "none"}},
            {
                "Image": "x",
                "Labels": {"deepaudit.managed": "false"},
                "HostConfig": {"NetworkMode": "none"},
            },
            {
                "Image": "x",
                "Labels": {"shadowlens.managed": "true", "com.docker.compose.service": "backend"},
                "HostConfig": {"NetworkMode": "none"},
            },
            # Missing HostConfig (would default to bridge)
            {"Image": "x", "Labels": managed_labels},
            # Classic container-escape primitives
            {"Image": "x", "Labels": managed_labels, "HostConfig": {"NetworkMode": "none", "Privileged": True}},
            {"image": "x", "labels": managed_labels, "hostconfig": {"networkmode": "none", "privileged": True}},
            {"Image": "x", "Labels": managed_labels, "HostConfig": {"NetworkMode": "none", "Binds": ["/:/host"]}},
            {
                "Image": "x",
                "Labels": managed_labels,
                "HostConfig": {
                    "NetworkMode": "none",
                    "Binds": ["/tmp/shadowlens-pv-1/workspace:/workspace:rw"],
                },
            },
            {
                "Image": "x",
                "Labels": managed_labels,
                "HostConfig": {
                    "NetworkMode": "none",
                    "Binds": ["/var/run/docker.sock:/var/run/docker.sock"],
                },
            },
            {
                "Image": "x",
                "Labels": managed_labels,
                "HostConfig": {
                    "NetworkMode": "none",
                    "Mounts": [{"Type": "bind", "Source": "/", "Target": "/h"}],
                },
            },
            {"Image": "x", "Labels": managed_labels, "HostConfig": {"NetworkMode": "none", "PidMode": "host"}},
            {"Image": "x", "Labels": managed_labels, "HostConfig": {"NetworkMode": "host"}},
            {"Image": "x", "Labels": managed_labels, "HostConfig": {"NetworkMode": "container:db"}},
            {"Image": "x", "Labels": managed_labels, "HostConfig": {"NetworkMode": "none", "IpcMode": "host"}},
            {"Image": "x", "Labels": managed_labels, "HostConfig": {"NetworkMode": "none", "CapAdd": ["SYS_ADMIN"]}},
            {
                "Image": "x",
                "Labels": managed_labels,
                "HostConfig": {"NetworkMode": "none", "Devices": [{"PathOnHost": "/dev/sda"}]},
            },
            {"Image": "x", "Labels": managed_labels, "HostConfig": {"NetworkMode": "none", "MaskedPaths": []}},
            {"Image": "x", "Labels": managed_labels, "HostConfig": {"NetworkMode": "none", "VolumesFrom": ["backend"]}},
            # P0-2 SecurityOpt allowlist bypasses (inline JSON seccomp, Go ParseBool falsy nnp, etc.)
            {
                "Image": "x",
                "Labels": managed_labels,
                "HostConfig": {
                    "NetworkMode": "none",
                    "SecurityOpt": ['seccomp={"defaultAction":"SCMP_ACT_ALLOW"}'],
                },
            },
            {
                "Image": "x",
                "Labels": managed_labels,
                "HostConfig": {"NetworkMode": "none", "SecurityOpt": ["seccomp=unconfined"]},
            },
            {
                "Image": "x",
                "Labels": managed_labels,
                "HostConfig": {"NetworkMode": "none", "SecurityOpt": ["no-new-privileges=0"]},
            },
            {
                "Image": "x",
                "Labels": managed_labels,
                "HostConfig": {"NetworkMode": "none", "SecurityOpt": ["no-new-privileges:0"]},
            },
            {
                "Image": "x",
                "Labels": managed_labels,
                "HostConfig": {"NetworkMode": "none", "SecurityOpt": ["no-new-privileges=f"]},
            },
            {
                "Image": "x",
                "Labels": managed_labels,
                "HostConfig": {"NetworkMode": "none", "SecurityOpt": ["no-new-privileges=false"]},
            },
            {
                "Image": "x",
                "Labels": managed_labels,
                "HostConfig": {"NetworkMode": "none", "SecurityOpt": ["apparmor=unconfined"]},
            },
            {
                "Image": "x",
                "Labels": managed_labels,
                "HostConfig": {"NetworkMode": "none", "SecurityOpt": ["label=disable"]},
            },
            {
                "Image": "x",
                "Labels": managed_labels,
                "HostConfig": {"NetworkMode": "none", "SecurityOpt": ["systempaths=unconfined"]},
            },
            # P0-2 Unmanaged named volumes (postgres_data, redis_data, backend_uploads, arbitrary)
            {
                "Image": "x",
                "Labels": managed_labels,
                "HostConfig": {"NetworkMode": "none", "Binds": ["postgres_data:/var/lib/postgresql/data"]},
            },
            {
                "Image": "x",
                "Labels": managed_labels,
                "HostConfig": {"NetworkMode": "none", "Binds": ["redis_data:/data"]},
            },
            {
                "Image": "x",
                "Labels": managed_labels,
                "HostConfig": {"NetworkMode": "none", "Binds": ["backend_uploads:/uploads"]},
            },
            {
                "Image": "x",
                "Labels": managed_labels,
                "HostConfig": {
                    "NetworkMode": "none",
                    "Mounts": [{"Type": "volume", "Source": "postgres_data", "Target": "/data"}],
                },
            },
            {
                "Image": "x",
                "Labels": managed_labels,
                "HostConfig": {
                    "NetworkMode": "none",
                    "Mounts": [{"Type": "volume", "Source": "", "Target": "/anon"}],
                },
            },
            # P0-2 Non-managed NetworkMode & NetworkingConfig bypasses
            {"Image": "x", "Labels": managed_labels, "HostConfig": {}},
            {"Image": "x", "Labels": managed_labels, "HostConfig": {"NetworkMode": ""}},
            {"Image": "x", "Labels": managed_labels, "HostConfig": {"NetworkMode": "default"}},
            {"Image": "x", "Labels": managed_labels, "HostConfig": {"NetworkMode": "bridge"}},
            {
                "Image": "x",
                "Labels": {**managed_labels, "shadowlens.role": "app", "shadowlens.ephemeral": "true"},
                "HostConfig": {"NetworkMode": "bridge"},
            },
            {
                "Image": "x",
                "Labels": {**managed_labels, "shadowlens.role": "maven-build"},  # missing ephemeral=true
                "HostConfig": {"NetworkMode": "bridge"},
            },
            {"Image": "x", "Labels": managed_labels, "HostConfig": {"NetworkMode": "docker-proxy-internal"}},
            {"Image": "x", "Labels": managed_labels, "HostConfig": {"NetworkMode": "deepaudit-network"}},
            {"Image": "x", "Labels": managed_labels, "HostConfig": {"NetworkMode": "shadowlens_deepaudit-network"}},
            {"Image": "x", "Labels": managed_labels, "HostConfig": {"NetworkMode": "unmanaged-net"}},
            {"Image": "x", "Labels": managed_labels, "HostConfig": {"NetworkMode": "shadowlens-noninternal"}},
            {
                "Image": "x",
                "Labels": managed_labels,
                "HostConfig": {"NetworkMode": "none"},
                "NetworkingConfig": {"EndpointsConfig": {"docker-proxy-internal": {}}},
            },
        ]
        for payload in attack_containers:
            st, _ = _http_call(port, "POST", "/v1.45/containers/create", payload)
            assert st == 403, f"Expected 403 for {payload}"

        # Forbidden infra container name via query param -> 403
        st, _ = _http_call(
            port,
            "POST",
            "/v1.45/containers/create?name=docker-socket-proxy",
            {"Image": "x", "Labels": managed_labels, "HostConfig": {"NetworkMode": "none"}},
        )
        assert st == 403

        # Duplicate JSON key smuggling must return 400
        st, _ = _http_call(
            port,
            "POST",
            "/v1.45/containers/create",
            b'{"Labels":{"deepaudit.managed":"true"},"HostConfig":{"NetworkMode":"none","Privileged":false,"privileged":true}}',
        )
        assert st == 400

        # Privileged exec, unmanaged volume/network creation, non-internal network -> 403
        st, _ = _http_call(port, "POST", "/v1.45/containers/managed-cid-100/exec", {"Privileged": True})
        assert st == 403
        st, _ = _http_call(
            port,
            "POST",
            "/v1.45/volumes/create",
            {
                "Name": "shadowlens-evil",
                "Labels": managed_labels,
                "DriverOpts": {"type": "none", "o": "bind", "device": "/"},
            },
        )
        assert st == 403
        st, _ = _http_call(
            port,
            "POST",
            "/v1.45/volumes/create",
            {"Name": "postgres_data", "Labels": managed_labels},
        )
        assert st == 403
        st, _ = _http_call(
            port,
            "POST",
            "/v1.45/networks/create",
            {"Name": "shadowlens-pub", "Driver": "bridge", "Internal": False, "Labels": managed_labels},
        )
        assert st == 403
        st, _ = _http_call(
            port,
            "POST",
            "/v1.45/networks/create",
            {"Name": "deepaudit-network", "Driver": "bridge", "Internal": True, "Labels": managed_labels},
        )
        assert st == 403

        # Denied API groups and path traversal -> 403
        for method, bad_path in (
            ("GET", "/v1.45/secrets"),
            ("POST", "/v1.45/build"),
            ("POST", "/v1.45/commit"),
            ("GET", "/v1.45/swarm"),
            ("POST", "/v1.45/images/create?fromImage=evil"),
            ("GET", "/v1.45/containers/../secrets"),
            ("GET", "/v1.45/containers/%2e%2e/secrets"),
        ):
            st, _ = _http_call(port, method, bad_path)
            assert st == 403, f"Expected 403 for {method} {bad_path}"

        # Confirm ZERO blocked container creates reached upstream dockerd!
        seen_creates_after = sum(
            1 for m, t, _ in daemon.seen if m == "POST" and "/containers/create" in t
        )
        assert seen_creates_after == seen_creates_before
    finally:
        proxy.stop()
        daemon.stop()
        if sock_path.exists():
            sock_path.unlink()


def test_docker_socket_proxy_blocks_fake_upgrade_and_non_101_hijack_tunnel() -> None:
    """P0-1: fake Upgrade on non-hijack routes and non-101 hijack responses cannot open a tunnel."""
    _proxy_mod, daemon, proxy, sock_path = _make_proxy_stack()
    try:
        port = proxy.bound_port
        smuggled_create = (
            b'{"Image":"alpine","HostConfig":{"Privileged":true,"Binds":["/:/host"],"PidMode":"host"}}'
        )
        smuggled_req = (
            f"POST /v1.45/containers/create HTTP/1.1\r\n"
            f"Host: docker\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(smuggled_create)}\r\n\r\n".encode("ascii")
            + smuggled_create
        )

        # 1. Fake Upgrade on GET /_ping + pipelined privileged POST /containers/create -> 403
        for upgrade_val in ("fake", "tcp"):
            raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
            try:
                raw.sendall(
                    f"GET /_ping HTTP/1.1\r\nHost: docker\r\n"
                    f"Connection: Upgrade\r\nUpgrade: {upgrade_val}\r\n\r\n".encode("ascii")
                    + smuggled_req
                )
                resp = b""
                while chunk := raw.recv(4096):
                    resp += chunk
                assert resp.startswith(b"HTTP/1.1 403 Forbidden")
            finally:
                raw.close()

        # 2. Upgrade header on policy_kind != None route (POST /containers/create) -> 403
        valid_body = json.dumps(
            {
                "Image": "deepaudit/sandbox-base:latest",
                "Labels": {"deepaudit.managed": "true"},
                "HostConfig": {"NetworkMode": "none"},
            }
        ).encode("utf-8")
        raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        try:
            raw.sendall(
                f"POST /v1.45/containers/create HTTP/1.1\r\nHost: docker\r\n"
                f"Connection: Upgrade\r\nUpgrade: tcp\r\n"
                f"Content-Length: {len(valid_body)}\r\n\r\n".encode("ascii")
                + valid_body
            )
            resp = b""
            while chunk := raw.recv(4096):
                resp += chunk
            assert resp.startswith(b"HTTP/1.1 403 Forbidden")
        finally:
            raw.close()

        # 3. Non-tcp Upgrade on allowed hijack route -> 400
        raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        try:
            raw.sendall(
                b"POST /v1.45/exec/exec-managed-ok/start HTTP/1.1\r\nHost: docker\r\n"
                b"Connection: Upgrade\r\nUpgrade: websocket\r\nContent-Length: 2\r\n\r\n{}"
            )
            resp = b""
            while chunk := raw.recv(4096):
                resp += chunk
            assert resp.startswith(b"HTTP/1.1 400 Bad Request")
        finally:
            raw.close()

        # 4. Nonexistent exec ID with Upgrade: tcp + pipelined privileged create -> 404, socket closed
        exec_body = b'{"Tty":false,"Detach":false}'
        raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        try:
            raw.sendall(
                f"POST /v1.45/exec/nonexistent/start HTTP/1.1\r\nHost: docker\r\n"
                f"Connection: Upgrade\r\nUpgrade: tcp\r\n"
                f"Content-Length: {len(exec_body)}\r\n\r\n".encode("ascii")
                + exec_body
                + smuggled_req
            )
            resp = b""
            while chunk := raw.recv(4096):
                resp += chunk
            assert resp.startswith(b"HTTP/1.1 404 Not Found")
        finally:
            raw.close()

        # 5. Raced 404 on /exec/{id}/start (exec passed inspect, then upstream returns 404 WITHOUT
        #    Connection: close) + pipelined privileged POST /containers/create -> relays 404 with
        #    Connection: close, closes both sockets immediately, NEVER forwards smuggled request!
        t0 = time.monotonic()
        raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        try:
            raw.sendall(
                f"POST /v1.45/exec/exec-raced-404/start HTTP/1.1\r\nHost: docker\r\n"
                f"Connection: Upgrade\r\nUpgrade: tcp\r\n"
                f"Content-Length: {len(exec_body)}\r\n\r\n".encode("ascii")
                + exec_body
                + smuggled_req
            )
            resp = b""
            while chunk := raw.recv(4096):
                resp += chunk
            assert resp.startswith(b"HTTP/1.1 404 Not Found")
            assert b"Connection: close" in resp
            assert b"No such exec instance" in resp
            assert time.monotonic() - t0 < 2.0
        finally:
            raw.close()

        # 5b. Chunked non-101 404 on /exec/{id}/start without Connection: close -> closes both
        t0 = time.monotonic()
        raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        try:
            raw.sendall(
                f"POST /v1.45/exec/exec-raced-chunked-404/start HTTP/1.1\r\nHost: docker\r\n"
                f"Connection: Upgrade\r\nUpgrade: tcp\r\n"
                f"Content-Length: {len(exec_body)}\r\n\r\n".encode("ascii")
                + exec_body
                + smuggled_req
            )
            resp = b""
            while chunk := raw.recv(4096):
                resp += chunk
            assert resp.startswith(b"HTTP/1.1 404 Not Found")
            assert b"Connection: close" in resp
            assert b"No such chunked exec instance" in resp
            assert time.monotonic() - t0 < 2.0
        finally:
            raw.close()

        # 6. Non-101 200 OK on /exec/{id}/start with Upgrade: tcp + pipelined create -> closes both
        raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        try:
            raw.sendall(
                f"POST /v1.45/exec/exec-detach-200/start HTTP/1.1\r\nHost: docker\r\n"
                f"Connection: Upgrade\r\nUpgrade: tcp\r\n"
                f"Content-Length: {len(exec_body)}\r\n\r\n".encode("ascii")
                + exec_body
                + smuggled_req
            )
            resp = b""
            while chunk := raw.recv(4096):
                resp += chunk
            assert resp.startswith(b"HTTP/1.1 200 OK")
            assert b"Connection: close" in resp
        finally:
            raw.close()

        # Confirm ZERO smuggled /containers/create requests ever reached upstream dockerd!
        assert not any("/containers/create" in t for _, t, _ in daemon.seen)

        # 7. Allowed managed exec_start hijack (101 UPGRADED) relays bidirectionally!
        raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        try:
            raw.sendall(
                f"POST /v1.45/exec/exec-managed-ok/start HTTP/1.1\r\nHost: docker\r\n"
                f"Connection: Upgrade\r\nUpgrade: tcp\r\n"
                f"Content-Length: {len(exec_body)}\r\n\r\n".encode("ascii")
                + exec_body
            )
            resp = b""
            while chunk := raw.recv(4096):
                resp += chunk
            assert b"HTTP/1.1 101 UPGRADED" in resp
            assert b"HIJACK_OK:" + exec_body in resp
        finally:
            raw.close()

        # 8. Allowed managed container attach hijack (101 UPGRADED) relays stdin after 101!
        raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        try:
            raw.sendall(
                b"POST /v1.45/containers/managed-cid-100/attach?stdin=1&stream=1 HTTP/1.1\r\n"
                b"Host: docker\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\nJOB_STDIN\n"
            )
            resp = b""
            while chunk := raw.recv(4096):
                resp += chunk
            assert b"HTTP/1.1 101 UPGRADED" in resp
            assert b"HIJACK_OK:|STDIN:JOB_STDIN\n" in resp
        finally:
            raw.close()
    finally:
        proxy.stop()
        daemon.stop()
        if sock_path.exists():
            sock_path.unlink()


def test_docker_socket_proxy_enforces_managed_resource_scoping_and_list_filtering() -> None:
    """P0-2: proxy scopes inspect/exec/archive/volume/network ops and filters list endpoints."""
    _proxy_mod, daemon, proxy, sock_path = _make_proxy_stack(chunked_lists=True)
    try:
        port = proxy.bound_port

        # 1. List endpoints filter out docker-socket-proxy, db, redis, postgres_data, infra nets
        st, ctrs = _http_call(port, "GET", "/v1.45/containers/json?all=1")
        assert st == 200
        assert {c["Id"] for c in ctrs} == {"managed-cid-100", "managed-redis-101"}

        st, vols_resp = _http_call(port, "GET", "/v1.45/volumes")
        assert st == 200
        assert {v["Name"] for v in vols_resp["Volumes"]} == {"deepaudit-ws-1"}

        st, nets = _http_call(port, "GET", "/v1.45/networks")
        assert st == 200
        assert {n["Name"] for n in nets} == {"shadowlens-net-1"}

        # 2. Unmanaged / proxy / compose containers are unreachable for exec, archive, attach, delete
        blocked_container_calls: list[tuple[str, str, dict[str, Any] | None]] = [
            ("POST", "/v1.45/containers/proxy-cid-001/exec", {"Cmd": ["id"]}),
            ("POST", "/v1.45/containers/docker-socket-proxy/exec", {"Cmd": ["id"]}),
            ("POST", "/v1.45/containers/spoof-proxy-cid/exec", {"Cmd": ["id"]}),
            ("POST", "/v1.45/containers/db-cid-002/exec", {"Cmd": ["psql"]}),
            ("GET", "/v1.45/containers/proxy-cid-001/archive?path=/etc/passwd", None),
            ("PUT", "/v1.45/containers/proxy-cid-001/archive?path=/tmp", None),
            ("POST", "/v1.45/containers/db-cid-002/kill", None),
            ("DELETE", "/v1.45/containers/proxy-cid-001", None),
            ("GET", "/v1.45/containers/proxy-cid-001/json", None),
            ("POST", "/v1.45/exec/exec-proxy-evil/start", {"Detach": True}),
            ("GET", "/v1.45/exec/exec-proxy-evil/json", None),
            ("POST", "/v1.45/exec/exec-db-evil/start", {"Detach": True}),
        ]
        for method, path, body in blocked_container_calls:
            st, _ = _http_call(port, method, path, body)
            assert st == 403, f"Expected 403 for {method} {path}"

        # Unmanaged container attach with Upgrade: tcp -> 403
        raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        try:
            raw.sendall(
                b"POST /v1.45/containers/db-cid-002/attach?stdin=1&stream=1 HTTP/1.1\r\n"
                b"Host: docker\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n"
            )
            resp = b""
            while chunk := raw.recv(4096):
                resp += chunk
            assert resp.startswith(b"HTTP/1.1 403 Forbidden")
        finally:
            raw.close()

        # 3. Unmanaged volumes & prewarm-base DELETE blocked; prewarm-base GET & 404 preserved
        for method, path in (
            ("GET", "/v1.45/volumes/postgres_data"),
            ("DELETE", "/v1.45/volumes/postgres_data"),
            ("DELETE", "/v1.45/volumes/redis_data"),
            ("DELETE", "/v1.45/volumes/backend_uploads"),
            ("DELETE", "/v1.45/volumes/shadowlens-base-m2"),
        ):
            st, _ = _http_call(port, method, path)
            assert st == 403, f"Expected 403 for {method} {path}"

        st, _ = _http_call(port, "GET", "/v1.45/volumes/shadowlens-base-m2")
        assert st == 200
        st, _ = _http_call(port, "GET", "/v1.45/volumes/deepaudit-ws-1")
        assert st == 200
        st, _ = _http_call(port, "GET", "/v1.45/volumes/deepaudit-does-not-exist")
        assert st == 404

        # 4. Network connect/disconnect requires BOTH network and container to be managed
        for method, path, body in (
            ("POST", "/v1.45/networks/net-proxy-internal/connect", {"Container": "managed-cid-100"}),
            ("POST", "/v1.45/networks/deepaudit-network/connect", {"Container": "managed-cid-100"}),
            ("POST", "/v1.45/networks/bridge/connect", {"Container": "managed-cid-100"}),
            ("POST", "/v1.45/networks/net-managed-bad/connect", {"Container": "managed-cid-100"}),
            ("POST", "/v1.45/networks/net-managed-1/connect", {"Container": "proxy-cid-001"}),
            ("POST", "/v1.45/networks/net-managed-1/connect", {"Container": "db-cid-002"}),
            ("POST", "/v1.45/networks/net-managed-1/disconnect", {"Container": "db-cid-002"}),
            ("DELETE", "/v1.45/networks/net-proxy-internal", None),
            ("GET", "/v1.45/networks/deepaudit-network", None),
        ):
            st, _ = _http_call(port, method, path, body)
            assert st == 403, f"Expected 403 for {method} {path} {body}"

        # Confirm NONE of the blocked mutating calls reached upstream dockerd!
        mutating_hits = [
            (m, t)
            for m, t, _ in daemon.seen
            if m in ("POST", "PUT", "DELETE")
        ]
        assert mutating_hits == []

        # 5. Allowed managed operations succeed end-to-end
        st, _ = _http_call(port, "POST", "/v1.45/containers/managed-cid-100/exec", {"Cmd": ["id"]})
        assert st == 201
        st, _ = _http_call(port, "POST", "/v1.45/containers/managed-redis-101/exec", {"Cmd": ["redis-cli", "ping"]})
        assert st == 201
        st, _ = _http_call(port, "GET", "/v1.45/containers/managed-cid-100/archive?path=/workspace")
        assert st == 200
        st, _ = _http_call(
            port,
            "POST",
            "/v1.45/networks/net-managed-1/connect",
            {"Container": "managed-cid-100"},
        )
        assert st == 200
    finally:
        proxy.stop()
        daemon.stop()
        if sock_path.exists():
            sock_path.unlink()


# ---------------------------------------------------------------------------
# P1-2: Prod Compose Credentials + Override Loopback/Debug Profile
# ---------------------------------------------------------------------------


def test_prod_and_override_compose_security() -> None:
    for fname in ("docker-compose.prod.yml", "docker-compose.prod.cn.yml"):
        raw = (REPO_ROOT / fname).read_text(encoding="utf-8")
        assert "POSTGRES_PASSWORD=postgres" not in raw
        assert "postgres:postgres@db" not in raw
        doc = yaml.safe_load(raw)
        db_env = doc["services"]["db"]["environment"]
        assert any("${POSTGRES_PASSWORD:?" in str(item) for item in db_env)
        backend_env = doc["services"]["backend"]["environment"]
        assert any("${POSTGRES_PASSWORD:?" in str(item) for item in backend_env)
        assert any("http_proxy=" == str(item) for item in backend_env)
        assert any("https_proxy=" == str(item) for item in backend_env)
        migrate_env = doc["services"]["db-migrate"]["environment"]
        assert any("${POSTGRES_PASSWORD:?" in str(item) for item in migrate_env)

    override = yaml.safe_load(
        (REPO_ROOT / "docker-compose.override.yml").read_text(encoding="utf-8")
    )
    adminer = override["services"]["adminer"]
    assert adminer["ports"] == ["127.0.0.1:8081:8080"]
    assert "debug" in (adminer.get("profiles") or [])


# ---------------------------------------------------------------------------
# P1-3 & P1-4: browser_probe.py Origin/Redirect & CSRF Helpers
# ---------------------------------------------------------------------------


def test_browser_probe_origin_redirect_and_csrf_guards() -> None:
    bp = _load_module("shadowlens_browser_probe", "docker/sandbox/browser_probe.py")

    # Malformed port returns None instead of raising ValueError
    assert bp._origin_tuple("http://example.com:99999/test") is None
    assert bp._origin_tuple("http://app:8080/a") == ("http", "app", 8080)

    target = ("http", "app", 8080)
    assert bp._is_same_origin_redirect("http://app:8080/a", "/b", target) is True
    assert (
        bp._is_same_origin_redirect("http://app:8080/a", "http://oast:8888/__oast/events", target)
        is False
    )
    assert bp._is_same_origin_redirect("http://app:8080/a", "//evil.example/steal", target) is False
    assert bp._is_same_origin_redirect("http://app:8080/a", "http://app:99999/bad", target) is False

    # CSRF rejection redirects (login/auth/error/403) must not confirm CSRF
    assert bp._is_csrf_rejection_redirect(302, "/login") is True
    assert bp._is_csrf_rejection_redirect(302, "/auth/signin?next=/pay") is True
    assert bp._is_csrf_rejection_redirect(303, "/error/403") is True
    assert bp._is_csrf_rejection_redirect(302, "/settings?error=csrf_failed") is True
    assert bp._is_csrf_rejection_redirect(302, "/account/profile") is False
    assert bp._is_csrf_rejection_redirect(200, "/login") is False

    # Context-level extra_http_headers must not be used; prototype submit must be used
    src = (REPO_ROOT / "docker/sandbox/browser_probe.py").read_text(encoding="utf-8")
    assert "extra_http_headers=" not in src
    assert "HTMLFormElement.prototype.submit.call" in src
    assert "all_headers()" in src


# ---------------------------------------------------------------------------
# P1-5: oast_server.py HTTP Timeout & Bounded Concurrency
# ---------------------------------------------------------------------------


def test_oast_server_bounded_concurrency_and_http_timeout() -> None:
    oast = _load_module("shadowlens_oast_server_w2", "docker/sandbox/oast_server.py")

    handler_cls = oast._make_http_handler(
        store=oast.EventStore(),
        advertise_ip_getter=lambda: "127.0.0.1",
        http_port_getter=lambda: 8888,
        events_token="",
    )
    assert handler_cls.timeout is not None and handler_cls.timeout > 0

    srv = oast.OastServer(
        bind="127.0.0.1",
        dns_port=0,
        http_port=0,
        ldap_port=0,
        rmi_port=0,
        tcp_port=0,
        max_concurrent_conns=2,
    )
    srv.start()
    stalled: list[socket.socket] = []
    try:
        # Hold the 2 worker slots with stalled SMTP connections.
        for _ in range(2):
            s = socket.create_connection(("127.0.0.1", srv.tcp_port), timeout=2.0)
            s.settimeout(2.0)
            assert b"220" in s.recv(256)
            stalled.append(s)

        # Wait briefly to ensure both slots are occupied, then open an excess connection.
        # Under saturation, excess connections must be immediately rejected/closed without crashing _accept_loop!
        excess = socket.create_connection(("127.0.0.1", srv.tcp_port), timeout=2.0)
        excess.settimeout(1.0)
        try:
            data = excess.recv(256)
            assert data == b""
        finally:
            excess.close()

        # Release the 2 stalled slots; listener must still be alive and handle new HTTP + SMTP requests!
        for s in stalled:
            s.close()
        stalled.clear()
        time.sleep(0.2)

        conn = http.client.HTTPConnection("127.0.0.1", srv.http_port, timeout=3.0)
        try:
            conn.request("GET", "/__oast/health")
            resp = conn.getresponse()
            assert resp.status == 200
            assert resp.read() == b'{"status":"ok"}'
        finally:
            conn.close()
    finally:
        for s in stalled:
            try:
                s.close()
            except OSError:
                pass
        srv.stop()


# ---------------------------------------------------------------------------
# P1-6: native_probe.py UBSan halt_on_error, bounded pipes, detached-child safety
# ---------------------------------------------------------------------------


def test_native_probe_bounded_pipes_detached_child_and_ubsan_config(tmp_path: Path) -> None:
    np = _load_module("shadowlens_native_probe_w2", "docker/sandbox/native_probe.py")

    src = (REPO_ROOT / "docker/sandbox/native_probe.py").read_text(encoding="utf-8")
    assert 'UBSAN_OPTIONS": f"print_stacktrace=1:halt_on_error=1:exitcode={UBSAN_EXIT_CODE}"' in src
    assert "-fno-sanitize-recover=undefined" in src
    assert "subprocess.run(" not in src

    # 1. Pipe spam (2 MiB) must be strictly bounded while preserving both head and tail!
    proc = np._run_bounded(
        [
            sys.executable,
            "-c",
            "import sys; sys.stderr.write('HEAD_MARKER\\n' + 'X' * (2 * 1024 * 1024) + '\\nTAIL_CRASH_MARKER\\n')",
        ],
        cwd=str(tmp_path),
        env=os.environ.copy(),
        timeout=5.0,
        text=True,
        max_capture_bytes=32 * 1024,
    )
    assert proc.returncode == 0
    assert len(proc.stderr) <= 32 * 1024 + 64
    assert "HEAD_MARKER" in proc.stderr
    assert "TAIL_CRASH_MARKER" in proc.stderr

    # 2. Detached setsid() grandchild holding pipe FD must not hang _run_bounded on timeout!
    t0 = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        np._run_bounded(
            [
                sys.executable,
                "-c",
                "import os, subprocess, sys, time; "
                "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], start_new_session=True); "
                "time.sleep(30)",
            ],
            cwd=str(tmp_path),
            env=os.environ.copy(),
            timeout=0.3,
            text=True,
        )
    elapsed = time.monotonic() - t0
    assert elapsed < 3.0, f"_run_bounded hung for {elapsed:.2f}s on detached grandchild"

    # 3. _normalize_args strips NUL bytes cleanly
    assert np._normalize_args(["ok", "a\x00b"]) == ["ok", "ab"]


# ---------------------------------------------------------------------------
# P1-7: docker/sandbox/seccomp.json
# ---------------------------------------------------------------------------


def test_seccomp_profile_restricts_clone_and_blocks_dangerous_syscalls() -> None:
    doc = json.loads((REPO_ROOT / "docker/sandbox/seccomp.json").read_text(encoding="utf-8"))
    unconditional_allow: set[str] = set()
    clone_rule = None
    clone3_rule = None

    for rule in doc["syscalls"]:
        names = set(rule.get("names") or [])
        if rule.get("action") == "SCMP_ACT_ALLOW" and not rule.get("args"):
            unconditional_allow |= names
        if "clone" in names:
            clone_rule = rule
        if "clone3" in names:
            clone3_rule = rule

    for forbidden in (
        "clone",
        "clone3",
        "name_to_handle_at",
        "mknod",
        "mknodat",
        "mlock",
        "mlock2",
        "mlockall",
    ):
        assert forbidden not in unconditional_allow, (
            f"{forbidden} must not be unconditionally allowed"
        )

    assert clone_rule is not None and clone_rule["action"] == "SCMP_ACT_ALLOW"
    assert clone_rule["args"] == [
        {"index": 0, "value": 2114060288, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"}
    ]
    assert clone3_rule is not None
    assert clone3_rule["action"] == "SCMP_ACT_ERRNO"
    assert clone3_rule["errnoRet"] == 38


# ---------------------------------------------------------------------------
# P1-8: scripts/shadowlens_ci_gate.py
# ---------------------------------------------------------------------------


def test_ci_gate_blocks_cross_origin_redirect_and_sanitizes_urls() -> None:
    gate = _load_module("shadowlens_ci_gate_w2", "scripts/shadowlens_ci_gate.py")
    evil_auth: list[str] = []

    class _EvilHandler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            evil_auth.append(self.headers.get("Authorization", ""))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

    evil = HTTPServer(("127.0.0.1", 0), _EvilHandler)
    evil_port = evil.server_address[1]
    threading.Thread(target=evil.serve_forever, daemon=True).start()

    class _RedirHandler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{evil_port}/steal")
            self.end_headers()

    redir = HTTPServer(("127.0.0.1", 0), _RedirHandler)
    redir_port = redir.server_address[1]
    threading.Thread(target=redir.serve_forever, daemon=True).start()

    try:
        with pytest.raises(RuntimeError) as exc_info:
            gate._fetch_json(
                f"http://user:secretpass@127.0.0.1:{redir_port}/api/v1/tasks/t1/export/sarif?token=leakme",
                "SUPER_SECRET_BEARER",
            )
        msg = str(exc_info.value)
        assert "secretpass" not in msg
        assert "leakme" not in msg
        assert evil_auth == []
    finally:
        redir.shutdown()
        redir.server_close()
        evil.shutdown()
        evil.server_close()


# ---------------------------------------------------------------------------
# P1-9: shadowlens-audit.yml & shadowlens-pr-audit.example.yml
# ---------------------------------------------------------------------------


def test_audit_workflows_isolate_pr_code_scope_token_and_fail_closed(tmp_path: Path) -> None:
    for rel in (
        ".github/workflows/shadowlens-audit.yml",
        ".github/workflows/shadowlens-pr-audit.example.yml",
    ):
        raw = (REPO_ROOT / rel).read_text(encoding="utf-8")
        doc = yaml.safe_load(raw)
        job = next(iter(doc["jobs"].values()))
        job_env = job.get("env") or {}
        # Token must NOT be exposed at job-level env; safe Python import env must be enabled
        assert "SHADOWLENS_TOKEN" not in job_env, rel
        assert str(job_env.get("PYTHONSAFEPATH")) == "1", rel
        assert str(job_env.get("PYTHONNOUSERSITE")) == "1", rel
        steps = job["steps"]
        # Trusted CLI checkout must pull from base/default ref into .shadowlens-cli
        trusted_checkouts = [
            s
            for s in steps
            if str(s.get("uses", "")).startswith("actions/checkout@")
            and (s.get("with") or {}).get("path") == ".shadowlens-cli"
        ]
        assert len(trusted_checkouts) == 1, rel
        assert "base.sha" in str(trusted_checkouts[0]["with"].get("ref", ""))
        assert trusted_checkouts[0]["with"].get("persist-credentials") is False

        install_step = next(s for s in steps if s.get("name") == "Install ShadowLens CLI runtime")
        assert install_step["working-directory"] == ".shadowlens-cli/backend"
        assert "pip install -e" not in install_step["run"]
        assert "SHADOWLENS_TOKEN" not in (install_step.get("env") or {})

        # Every python3 invocation in run steps must isolate CWD imports (-I or PYTHONSAFEPATH=1)
        for step in steps:
            run_block = step.get("run") or ""
            for line in run_block.splitlines():
                stripped = line.strip()
                if "python3 " in stripped:
                    assert (
                        "python3 -I " in stripped
                        or "PYTHONSAFEPATH=1 PYTHONNOUSERSITE=1 python3 - <<'PY'" in stripped
                    ), f"Unisolated python3 invocation in {rel} ({step.get('name')}): {stripped}"

        # TASK_ID validation before writing GITHUB_OUTPUT
        assert "^[A-Za-z0-9._-]+$" in raw
        # Fail-closed when SARIF is missing/empty
        assert "[ ! -s shadowlens.sarif ]" in raw
        assert "steps.gate.outputs.sarif_exit || '0'" not in raw

    # Empirically confirm planted ./json.py in untrusted PR checkout cannot hijack python3 -I
    # or PYTHONSAFEPATH=1 heredoc invocations.
    (tmp_path / "json.py").write_text('raise RuntimeError("CWD_JSON_HIJACK")\n', encoding="utf-8")
    (tmp_path / "shadowlens-task.json").write_text('{"id": "task-123"}\n', encoding="utf-8")
    p_dash_i = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            'import json; print(json.load(open("shadowlens-task.json"))["id"])',
        ],
        cwd=tmp_path,
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": str(tmp_path)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_dash_i.returncode == 0 and p_dash_i.stdout.strip() == "task-123", p_dash_i.stderr

    p_safepath = subprocess.run(
        [
            "bash",
            "-ec",
            "env -u PYTHONPATH PYTHONSAFEPATH=1 PYTHONNOUSERSITE=1 "
            f"\"{sys.executable}\" - <<'PY'\n"
            'import json; print(json.load(open("shadowlens-task.json"))["id"])\n'
            "PY\n",
        ],
        cwd=tmp_path,
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": str(tmp_path)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_safepath.returncode == 0 and p_safepath.stdout.strip() == "task-123", p_safepath.stderr


# ---------------------------------------------------------------------------
# P1-11: setup_security_tools.sh & setup_security_tools.ps1
# ---------------------------------------------------------------------------


def test_setup_security_tools_scripts_fixed() -> None:
    sh_raw = (REPO_ROOT / "scripts/setup_security_tools.sh").read_text(encoding="utf-8")
    assert "((installed++))" not in sh_raw
    assert "installed=$((installed + 1))" in sh_raw
    assert "/tmp/gitleaks.tar.gz" not in sh_raw
    assert "/tmp/trufflehog.tar.gz" not in sh_raw
    assert "mktemp -d" in sh_raw
    assert "verify_sha256_manifest" in sh_raw
    assert "deepaudit-sandbox:latest" not in sh_raw
    assert "deepaudit/sandbox-base:latest" in sh_raw
    assert "build.sh" in sh_raw

    ps1_raw = (REPO_ROOT / "scripts/setup_security_tools.ps1").read_text(encoding="utf-8")
    assert "[switch]$Verbose" not in ps1_raw
    assert "$PSBoundParameters.ContainsKey('Verbose')" in ps1_raw
    assert '$script:PipCmd = "python -m pip"' not in ps1_raw
    assert '$script:PipCmd = "python3 -m pip"' not in ps1_raw
    assert "function Invoke-Pip" in ps1_raw
    assert "Invoke-RestMethod get.scoop.sh" not in ps1_raw
    assert "https://get.scoop.sh" in ps1_raw
    assert "deepaudit-sandbox:latest" not in ps1_raw
    assert "deepaudit/sandbox-base:latest" in ps1_raw
    assert not re.search(r"\$env:TEMP\\(gitleaks\.zip|trufflehog\.tar\.gz)", ps1_raw)
