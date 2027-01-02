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
    """Minimal Unix-domain-socket mock Docker daemon for live proxy testing."""

    def __init__(self, sock_path: Path) -> None:
        self.sock_path = sock_path
        self.seen: list[tuple[str, str, bytes]] = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(sock_path))
        self._sock.listen(32)
        self._sock.settimeout(0.2)
        self._thread = threading.Thread(target=self._loop, daemon=True)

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

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(2.0)
            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf.extend(chunk)
            idx = buf.find(b"\r\n\r\n")
            head = bytes(buf[:idx]).decode("latin1")
            rem = bytes(buf[idx + 4 :])
            lines = head.split("\r\n")
            method, target, _ver = lines[0].split(" ")
            hdrs = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    hdrs[k.strip().lower()] = v.strip()
            cl = int(hdrs.get("content-length", "0"))
            body = bytearray(rem)
            while len(body) < cl:
                more = conn.recv(4096)
                if not more:
                    break
                body.extend(more)
            self.seen.append((method, target, bytes(body[:cl])))

            if hdrs.get("upgrade", "").lower() == "tcp":
                conn.sendall(
                    b"HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\n"
                    b"Connection: Upgrade\r\nUpgrade: tcp\r\n\r\nHIJACK_OK:" + bytes(body[:cl])
                )
                return

            payload = json.dumps({"ok": True, "method": method, "target": target}).encode("utf-8")
            status = "201 Created" if target.endswith("/create") else "200 OK"
            conn.sendall(
                f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode("ascii")
                + payload
            )
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


def _http_call(
    port: int, method: str, path: str, body: dict[str, Any] | bytes | None = None
) -> tuple[int, dict[str, Any]]:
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


def test_docker_socket_policy_proxy_blocks_escapes_and_allows_hardened_calls(
    tmp_path: Path,
) -> None:
    proxy_mod = _load_module("shadowlens_docker_socket_proxy", "docker/socket-proxy/proxy.py")
    # Keep Unix socket path short (macOS AF_UNIX limit ~104 chars).
    sock_path = Path(f"/tmp/sl_docker_mock_{os.getpid()}_{time.time_ns() % 100000}.sock")
    if sock_path.exists():
        sock_path.unlink()
    daemon = _FakeDockerDaemon(sock_path)
    proxy = proxy_mod.DockerSocketPolicyProxy(
        bind_host="127.0.0.1",
        bind_port=0,
        docker_socket=str(sock_path),
        max_concurrent_conns=8,
    )
    daemon.start()
    proxy.start()
    try:
        port = proxy.bound_port

        # Allowed ShadowLens calls: _ping, info (P1-1), internal bridge network (P1-1), hardened container
        st, _ = _http_call(port, "GET", "/_ping")
        assert st == 200
        st, _ = _http_call(port, "GET", "/v1.45/info")
        assert st == 200
        st, _ = _http_call(
            port,
            "POST",
            "/v1.45/networks/create",
            {"Name": "shadowlens-net-1", "Driver": "bridge", "Internal": True},
        )
        assert st == 201
        st, _ = _http_call(
            port,
            "POST",
            "/v1.45/containers/create",
            {
                "Image": "deepaudit/sandbox-base:latest",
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

        seen_before_attacks = len(daemon.seen)

        # P0-2 attacks: every container-escape primitive MUST be rejected BEFORE reaching dockerd!
        attack_containers = [
            {"Image": "x", "HostConfig": {"Privileged": True}},
            {"image": "x", "hostconfig": {"privileged": True}},  # Go case-insensitive JSON key
            {"Image": "x", "HostConfig": {"Binds": ["/:/host"]}},
            {"Image": "x", "HostConfig": {"Binds": ["/var/run/docker.sock:/var/run/docker.sock"]}},
            {
                "Image": "x",
                "HostConfig": {"Mounts": [{"Type": "bind", "Source": "/", "Target": "/h"}]},
            },
            {"Image": "x", "HostConfig": {"PidMode": "host"}},
            {"Image": "x", "HostConfig": {"NetworkMode": "host"}},
            {"Image": "x", "HostConfig": {"IpcMode": "host"}},
            {"Image": "x", "HostConfig": {"CapAdd": ["SYS_ADMIN"]}},
            {"Image": "x", "HostConfig": {"Devices": [{"PathOnHost": "/dev/sda"}]}},
            {"Image": "x", "HostConfig": {"SecurityOpt": ["seccomp=unconfined"]}},
            {"Image": "x", "HostConfig": {"MaskedPaths": []}},
            {"Image": "x", "HostConfig": {"VolumesFrom": ["backend"]}},
        ]
        for payload in attack_containers:
            st, _ = _http_call(port, "POST", "/v1.45/containers/create", payload)
            assert st == 403, f"Expected 403 for {payload}"

        # Duplicate JSON key smuggling must return 400
        st, _ = _http_call(
            port,
            "POST",
            "/v1.45/containers/create",
            b'{"HostConfig":{"Privileged":false,"privileged":true}}',
        )
        assert st == 400

        # Privileged exec, volume DriverOpts bind escape, non-internal network creation -> 403
        st, _ = _http_call(port, "POST", "/v1.45/containers/abc/exec", {"Privileged": True})
        assert st == 403
        st, _ = _http_call(
            port,
            "POST",
            "/v1.45/volumes/create",
            {"Name": "evil", "DriverOpts": {"type": "none", "o": "bind", "device": "/"}},
        )
        assert st == 403
        st, _ = _http_call(
            port,
            "POST",
            "/v1.45/networks/create",
            {"Name": "public-net", "Driver": "bridge", "Internal": False},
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

        # Confirm ZERO blocked attacks reached upstream dockerd!
        assert len(daemon.seen) == seen_before_attacks

        # Verify Upgrade: tcp hijacking works for exec_start
        raw_sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        try:
            req_body = b'{"Tty":false,"Detach":false}'
            raw_sock.sendall(
                f"POST /v1.45/exec/exec123/start HTTP/1.1\r\n"
                f"Host: localhost\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n"
                f"Content-Length: {len(req_body)}\r\n\r\n".encode("ascii")
                + req_body
            )
            chunks: list[bytes] = []
            while True:
                data = raw_sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
            joined = b"".join(chunks)
            assert b"HTTP/1.1 101 UPGRADED" in joined
            assert b"HIJACK_OK:" + req_body in joined
        finally:
            raw_sock.close()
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
