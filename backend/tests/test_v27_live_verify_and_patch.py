"""Tests for v27 live HTTP app session detection, PoC evidence export, and red+blue patch verification."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import docker.errors
import pytest

from app.services.audit_engine import patch_auto_verifier as pav_mod
from app.services.audit_engine.patch_auto_verifier import (
    PATCH_APPLY_ERROR,
    PATCH_FAILED,
    PATCH_INCONCLUSIVE,
    PATCH_SKIPPED,
    PATCH_VERIFIED,
    auto_verify_top_patches,
    verify_finding_patch_script_red_blue,
)
from app.services.audit_engine.verifier_live_session import (
    DEFAULT_LOG_PATH,
    DEFAULT_PID_PATH,
    RunnableAppSpec,
    SharedVerifierAppSession,
    build_burp_and_curl_evidence,
    detect_runnable_http_app,
)


class _FakeSandbox:
    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.commands: list[tuple[str, float | None]] = []

    def exec(self, cmd: str, timeout: float | None = None) -> Any:
        self.commands.append((cmd, timeout))
        return self._handler(cmd, timeout)


# ---------------------------------------------------------------------------
# detect_runnable_http_app
# ---------------------------------------------------------------------------


def test_detect_fastapi_nested_backend_package(tmp_path: Path) -> None:
    (tmp_path / "backend").mkdir()
    (tmp_path / "backend" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "backend" / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/health')\n"
        "def health():\n"
        "    return {'ok': True}\n"
        "@app.get('/api/items')\n"
        "def items():\n"
        "    return []\n",
        encoding="utf-8",
    )

    spec = detect_runnable_http_app(tmp_path, port=19001)
    assert spec is not None
    assert spec.framework == "fastapi"
    assert spec.language == "python"
    assert spec.entrypoint == "backend/app.py"
    assert spec.port == 19001
    assert "uvicorn backend.app:app --host 127.0.0.1 --port 19001" == spec.start_command
    assert "/health" in spec.health_paths
    assert "/openapi.json" in spec.health_paths
    assert "/api/items" in spec.routes_hint


def test_detect_fastapi_nested_without_init_and_bare_sibling_import(tmp_path: Path) -> None:
    backend = tmp_path / "backend"
    backend.mkdir()
    (backend / "db.py").write_text("VALUE = 1\n", encoding="utf-8")
    (backend / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "from db import VALUE\n"
        "api = FastAPI()\n"
        "@api.get('/ping')\n"
        "def ping():\n"
        "    return {'v': VALUE}\n",
        encoding="utf-8",
    )

    spec = detect_runnable_http_app(tmp_path, port=18080)
    assert spec is not None
    assert spec.framework == "fastapi"
    assert spec.start_command == "uvicorn app:api --app-dir backend --host 127.0.0.1 --port 18080"
    assert "/ping" in spec.routes_hint


def test_detect_flask_app(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "from flask import Flask\n"
        "app = Flask(__name__)\n"
        "@app.route('/status')\n"
        "def status():\n"
        "    return 'ok'\n",
        encoding="utf-8",
    )

    spec = detect_runnable_http_app(tmp_path, port=18090)
    assert spec is not None
    assert spec.framework == "flask"
    assert spec.language == "python"
    assert spec.entrypoint == "app.py"
    assert spec.start_command == "flask --app app:app run --host 127.0.0.1 --port 18090"
    assert "/status" in spec.routes_hint


def test_detect_express_js_and_ts_apps(tmp_path: Path) -> None:
    js_root = tmp_path / "js_app"
    js_root.mkdir()
    (js_root / "server.js").write_text(
        "const express = require('express');\n"
        "const app = express();\n"
        "app.get('/health', (_req, res) => res.send('ok'));\n"
        "app.listen(process.env.PORT || 3000);\n",
        encoding="utf-8",
    )
    js_spec = detect_runnable_http_app(js_root, port=18100)
    assert js_spec is not None
    assert js_spec.framework == "express"
    assert js_spec.language == "javascript"
    assert js_spec.entrypoint == "server.js"
    assert js_spec.start_command == "PORT=18100 HOST=127.0.0.1 node server.js"
    assert js_spec.health_paths[0] == "/health"

    ts_root = tmp_path / "ts_app"
    (ts_root / "src").mkdir(parents=True)
    (ts_root / "src" / "server.ts").write_text(
        "import express from 'express';\n"
        "const app = express();\n"
        "app.get('/api/users', (_req, res) => res.json([]));\n"
        "app.listen(Number(process.env.PORT) || 3000);\n",
        encoding="utf-8",
    )
    ts_spec = detect_runnable_http_app(ts_root, port=18101)
    assert ts_spec is not None
    assert ts_spec.framework == "express"
    assert ts_spec.language == "typescript"
    assert ts_spec.entrypoint == "src/server.ts"
    assert ts_spec.start_command == "PORT=18101 HOST=127.0.0.1 npx tsx src/server.ts"


def test_detect_go_http_and_gin_apps(tmp_path: Path) -> None:
    http_root = tmp_path / "go_http"
    http_root.mkdir()
    (http_root / "go.mod").write_text("module example.com/svc\n\ngo 1.22\n", encoding="utf-8")
    (http_root / "main.go").write_text(
        'package main\nimport "net/http"\n'
        "func main() {\n"
        '    http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {})\n'
        '    http.ListenAndServe(":8080", nil)\n'
        "}\n",
        encoding="utf-8",
    )
    http_spec = detect_runnable_http_app(http_root, port=18200)
    assert http_spec is not None
    assert http_spec.framework == "go_http"
    assert http_spec.language == "go"
    assert http_spec.start_command == "PORT=18200 HOST=127.0.0.1 go run ."
    assert "/health" in http_spec.routes_hint

    gin_root = tmp_path / "go_gin"
    (gin_root / "cmd" / "api").mkdir(parents=True)
    (gin_root / "go.mod").write_text("module example.com/ginapp\n", encoding="utf-8")
    (gin_root / "cmd" / "api" / "main.go").write_text(
        'package main\nimport "github.com/gin-gonic/gin"\n'
        "func main() {\n"
        "    r := gin.Default()\n"
        '    r.GET("/items", func(c *gin.Context) {})\n'
        '    r.Run(":8080")\n'
        "}\n",
        encoding="utf-8",
    )
    gin_spec = detect_runnable_http_app(gin_root, port=18201)
    assert gin_spec is not None
    assert gin_spec.framework == "gin"
    assert gin_spec.start_command == "PORT=18201 HOST=127.0.0.1 go run ./cmd/api"


def test_detect_returns_none_for_library_repo(tmp_path: Path) -> None:
    (tmp_path / "utils.py").write_text(
        "def add(a: int, b: int) -> int:\n"
        "    # FastAPI() comment must not trigger detection\n"
        "    return a + b\n",
        encoding="utf-8",
    )
    (tmp_path / "helpers.js").write_text(
        "// const app = require('express')(); app.listen(3000);\n"
        "module.exports = { slugify: (s) => s.toLowerCase() };\n",
        encoding="utf-8",
    )
    assert detect_runnable_http_app(tmp_path) is None


# ---------------------------------------------------------------------------
# SharedVerifierAppSession
# ---------------------------------------------------------------------------


def test_shared_session_start_ready_and_idempotent_stop() -> None:
    polls = {"count": 0}
    seen_session: dict[str, str] = {}

    def _handler(cmd: str, _timeout: float | None) -> Any:
        if "nohup sh -c" in cmd:
            assert "127.0.0.1" in cmd
            assert f"SL_SESSION_TOKEN={seen_session['id']}" in cmd
            assert "umask 077" in cmd
            assert "[ -L " in cmd
            assert seen_session["log"] in cmd
            assert seen_session["pid"] in cmd
            return SimpleNamespace(exit_code=0, stdout="4321\n", stderr="")
        if "curl -sS" in cmd:
            polls["count"] += 1
            return SimpleNamespace(exit_code=0, stdout="200" if polls["count"] >= 2 else "000", stderr="")
        if "kill -TERM" in cmd:
            assert seen_session["pid"] in cmd
            assert "[ -L " in cmd
            assert f"SL_SESSION_TOKEN={seen_session['id']}" in cmd
            assert "ps -p" in cmd
            assert cmd.index("owner_ok") < cmd.index("kill -TERM")
            return SimpleNamespace(exit_code=0, stdout="", stderr="")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    sandbox = _FakeSandbox(_handler)
    spec = RunnableAppSpec(
        framework="fastapi",
        language="python",
        entrypoint="backend/app.py",
        start_command="uvicorn backend.app:app --host 127.0.0.1 --port 18080",
        port=18080,
        health_paths=("/health", "/"),
        routes_hint=("/health", "/api/items"),
    )
    session = SharedVerifierAppSession(sandbox, spec, max_poll_attempts=5, poll_interval_seconds=0.0)
    seen_session["id"] = session.session_id
    seen_session["log"] = session._log_path
    seen_session["pid"] = session._pid_path

    assert session.start() is True
    assert session.ready is True
    assert session.pid == 4321
    assert session.base_url == "http://127.0.0.1:18080"
    assert session.framework == "fastapi"
    assert session.routes_hint == ("/health", "/api/items")
    assert session.error is None

    session.stop()
    assert session.ready is False
    assert session.pid is None
    # Idempotent stop must never raise even if called repeatedly.
    session.stop()


def test_shared_session_unique_per_instance_paths() -> None:
    sandbox = _FakeSandbox(lambda _cmd, _t: SimpleNamespace(exit_code=0, stdout="", stderr=""))
    spec = RunnableAppSpec(
        framework="fastapi",
        language="python",
        entrypoint="app.py",
        start_command="uvicorn app:app --host 127.0.0.1 --port 18080",
        port=18080,
    )
    s1 = SharedVerifierAppSession(sandbox, spec)
    s2 = SharedVerifierAppSession(sandbox, spec)

    assert s1.session_id != s2.session_id
    assert s1._pid_path == f"/tmp/sl_live_app_{s1.session_id}.pid"
    assert s1._log_path == f"/tmp/sl_live_app_{s1.session_id}.log"
    assert s1._pid_path != s2._pid_path
    assert s1._log_path != s2._log_path
    assert s1._pid_path != DEFAULT_PID_PATH
    assert s1._log_path != DEFAULT_LOG_PATH


def test_shared_session_refuses_symlinks_on_start_and_stop(tmp_path: Path) -> None:
    sh_bin = shutil.which("sh") or "/bin/sh"

    def _sh_exec(cmd: str, timeout: float | None) -> Any:
        proc = subprocess.run(
            [sh_bin, "-c", cmd],
            capture_output=True,
            text=True,
            timeout=timeout or 5.0,
            check=False,
        )
        return SimpleNamespace(exit_code=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)

    canary = tmp_path / "canary.txt"
    canary.write_text("do-not-touch", encoding="utf-8")
    pid_link = tmp_path / "app.pid"
    log_link = tmp_path / "app.log"
    pid_link.symlink_to(canary)
    log_link.symlink_to(canary)

    sandbox = _FakeSandbox(_sh_exec)
    spec = RunnableAppSpec(
        framework="fastapi",
        language="python",
        entrypoint="app.py",
        start_command="uvicorn app:app --host 127.0.0.1 --port 18085",
        port=18085,
    )
    session = SharedVerifierAppSession(
        sandbox,
        spec,
        pid_path=str(pid_link),
        log_path=str(log_link),
        max_poll_attempts=1,
        poll_interval_seconds=0.0,
    )

    assert session.start() is False
    assert session.error is not None and "symlink" in session.error.lower()
    assert canary.read_text(encoding="utf-8") == "do-not-touch"
    assert pid_link.is_symlink()
    assert log_link.is_symlink()

    session.stop()
    assert canary.read_text(encoding="utf-8") == "do-not-touch"
    assert pid_link.is_symlink()


def test_shared_session_verifies_pid_ownership_before_kill(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    sh_bin = shutil.which("sh") or "/bin/sh"

    def _sh_exec(cmd: str, timeout: float | None) -> Any:
        proc = subprocess.run(
            [sh_bin, "-c", cmd],
            capture_output=True,
            text=True,
            timeout=timeout or 5.0,
            check=False,
        )
        return SimpleNamespace(exit_code=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)

    sandbox = _FakeSandbox(_sh_exec)
    spec = RunnableAppSpec(
        framework="fastapi",
        language="python",
        entrypoint="app.py",
        start_command="uvicorn app:app --host 127.0.0.1 --port 18086",
        port=18086,
    )
    pid_file = tmp_path / "tampered.pid"
    log_file = tmp_path / "app.log"
    unrelated = subprocess.Popen(["sleep", "60"])
    try:
        pid_file.write_text(str(unrelated.pid), encoding="utf-8")
        session = SharedVerifierAppSession(
            sandbox,
            spec,
            pid_path=str(pid_file),
            log_path=str(log_file),
        )
        with caplog.at_level("WARNING"):
            session.stop()
        # Unrelated process must NOT be killed when PID ownership check fails.
        assert unrelated.poll() is None
        assert any("PID ownership mismatch" in rec.message for rec in caplog.records)
        assert not pid_file.exists()
    finally:
        unrelated.kill()
        unrelated.wait(timeout=5)


def test_shared_session_boot_failure_is_non_fatal_and_redacts_logs() -> None:
    def _handler(cmd: str, _timeout: float | None) -> Any:
        if "nohup sh -c" in cmd:
            return SimpleNamespace(exit_code=0, stdout="9999\n", stderr="")
        if "curl -sS" in cmd:
            return SimpleNamespace(exit_code=0, stdout="__SL_DEAD__\n", stderr="")
        if "tail -n 40" in cmd:
            return SimpleNamespace(
                exit_code=0,
                stdout="ModuleNotFoundError: No module named 'missing_dep'\nAuthorization: Bearer super_secret_tok\n",
                stderr="",
            )
        if "kill -TERM" in cmd:
            raise RuntimeError("sandbox already closing")
        return SimpleNamespace(exit_code=0, stdout="", stderr="")

    sandbox = _FakeSandbox(_handler)
    spec = RunnableAppSpec(
        framework="fastapi",
        language="python",
        entrypoint="app.py",
        start_command="uvicorn app:app --host 127.0.0.1 --port 18081",
        port=18081,
    )
    session = SharedVerifierAppSession(sandbox, spec, max_poll_attempts=3, poll_interval_seconds=0.0)

    assert session.start() is False
    assert session.ready is False
    assert session.error is not None and "exited before becoming ready" in session.error
    assert "missing_dep" in session.startup_log_tail
    assert "super_secret_tok" not in session.startup_log_tail
    assert "[REDACTED]" in session.startup_log_tail
    # Must never raise even when sandbox raises during stop.
    session.stop()


@pytest.mark.asyncio
async def test_shared_session_uses_exec_detached_and_survives_blocked_token_env(
    tmp_path: Path,
) -> None:
    from app.services.audit_engine.sandbox.manager import (
        PersistentSandbox,
        _validate_exec_env,
    )
    from app.services.audit_engine.sandbox.models import SandboxSpec

    events: list[tuple[str, Any]] = []

    class _FakeDockerAPI:
        def __init__(self) -> None:
            self.created: list[dict[str, Any]] = []
            self.started: list[tuple[str, bool]] = []

        def exec_create(self, cid: str, cmd: list[str], **kwargs: Any) -> dict[str, str]:
            self.created.append({"cid": cid, "cmd": cmd, **kwargs})
            return {"Id": "exec-det-1"}

        def exec_start(self, exec_id: str, detach: bool = False) -> bytes:
            self.started.append((exec_id, detach))
            return b""

    api = _FakeDockerAPI()
    fake_container = SimpleNamespace(id="cid-123", client=SimpleNamespace(api=api))
    psb = PersistentSandbox(SandboxSpec(task_id="v28-det"), tmp_path)
    psb._container = fake_container
    psb._owns_client = False

    exec_id = await psb.exec_detached(
        "echo detached",
        workdir="/workspace",
        env={"HOST": "127.0.0.1", "PORT": "18080", "PYTHONPATH": "/workspace"},
    )
    assert exec_id == "exec-det-1"
    assert len(api.created) == 1
    assert "_exec_supervisor" not in " ".join(api.created[0]["cmd"])
    assert api.created[0]["user"] == "1000:1000"
    assert api.created[0]["stdin"] is False
    assert api.created[0]["workdir"] == "/workspace"
    assert api.started == [("exec-det-1", True)]

    with pytest.raises(ValueError, match="SL_SESSION_TOKEN"):
        await psb.exec_detached("echo bad", env={"SL_SESSION_TOKEN": "tok"})

    sh_bin = shutil.which("sh") or "/bin/sh"
    pid_file = tmp_path / "det.pid"
    log_file = tmp_path / "det.log"

    class _DetachedSandbox:
        def exec(self, cmd: str, timeout: float | None = None) -> Any:
            events.append(("exec", cmd))
            if "curl -sS" in cmd:
                return SimpleNamespace(exit_code=0, stdout="200", stderr="")
            if "cat " in cmd and str(pid_file) in cmd and "kill -TERM" not in cmd:
                return SimpleNamespace(exit_code=0, stdout="5678\n", stderr="")
            if "kill -TERM" in cmd:
                return SimpleNamespace(exit_code=0, stdout="", stderr="")
            proc = subprocess.run(
                [sh_bin, "-c", cmd],
                capture_output=True,
                text=True,
                timeout=timeout or 5.0,
                check=False,
            )
            return SimpleNamespace(exit_code=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)

        def exec_detached(
            self,
            cmd: str,
            *,
            workdir: str = "/workspace",
            env: dict[str, str] | None = None,
        ) -> str:
            _validate_exec_env(env)
            events.append(("exec_detached", cmd, workdir, env))
            return "det-id-99"

    spec = RunnableAppSpec(
        framework="fastapi",
        language="python",
        entrypoint="app.py",
        start_command="uvicorn app:app --host 127.0.0.1 --port 18089",
        port=18089,
    )
    session = SharedVerifierAppSession(
        _DetachedSandbox(),
        spec,
        pid_path=str(pid_file),
        log_path=str(log_file),
        workdir=str(tmp_path),
        max_poll_attempts=2,
        poll_interval_seconds=0.0,
    )
    assert session.start() is True
    assert session.ready is True
    assert session.pid == 5678
    assert events[0][0] == "exec"
    assert "umask 077" in events[0][1]
    assert events[1][0] == "exec_detached"
    assert f"export SL_SESSION_TOKEN={session.session_id}" in events[1][1]
    assert "exec sh -c" in events[1][1]
    assert events[1][2] == str(tmp_path)
    assert "SL_SESSION_TOKEN" not in events[1][3]
    assert events[1][3] == {
        "HOST": "127.0.0.1",
        "PORT": "18089",
        "PYTHONPATH": str(tmp_path),
    }
    session.stop()

    # Symlink refusal must fail before calling exec_detached.
    canary = tmp_path / "canary_det.txt"
    canary.write_text("safe", encoding="utf-8")
    link_pid = tmp_path / "link_det.pid"
    link_pid.symlink_to(canary)
    events.clear()
    sym_session = SharedVerifierAppSession(
        _DetachedSandbox(),
        spec,
        pid_path=str(link_pid),
        log_path=str(tmp_path / "link_det.log"),
    )
    assert sym_session.start() is False
    assert sym_session.error is not None and "symlink" in sym_session.error.lower()
    assert not any(ev[0] == "exec_detached" for ev in events)


def test_run_isolated_container_mount_work_tmpfs_preserves_hardening(tmp_path: Path) -> None:
    from app.services.patch_verification_service import _run_isolated_container

    captured: list[dict[str, Any]] = []

    class _FakeContainer:
        def wait(self, timeout: int = 30) -> dict[str, int]:
            return {"StatusCode": 0}

        def logs(self, stdout: bool = True, stderr: bool = False) -> bytes:
            return b"ok"

        def remove(self, force: bool = True, v: bool = True) -> None:
            return None

    class _FakeContainers:
        def run(self, **kwargs: Any) -> _FakeContainer:
            captured.append(kwargs)
            return _FakeContainer()

    class _FakeClient:
        containers = _FakeContainers()

        def close(self) -> None:
            return None

    _run_isolated_container(
        image="python:3.12-slim-bookworm",
        command_argv=["python3", "-c", "print(1)"],
        workspace_copy=tmp_path,
        working_subdir=".",
        timeout_seconds=10,
        docker_client_factory=lambda: _FakeClient(),
        purpose="test-tmpfs",
        workspace_mount_path="/workspace",
        mount_work_tmpfs=True,
    )
    assert captured[0]["tmpfs"]["/work"] == "size=256m,rw,nosuid,nodev,mode=1777"
    assert captured[0]["tmpfs"]["/tmp"] == "size=512m,rw,nosuid,nodev,mode=1777"
    assert captured[0]["read_only"] is True
    assert captured[0]["network_mode"] == "none"
    assert captured[0]["user"] == "65534:65534"
    assert captured[0]["cap_drop"] == ["ALL"]
    assert captured[0]["security_opt"] == ["no-new-privileges:true"]

    # Must not inject /work tmpfs when disabled or when repo itself is mounted at /work.
    _run_isolated_container(
        image="python:3.12-slim-bookworm",
        command_argv=["python3", "-c", "print(1)"],
        workspace_copy=tmp_path,
        working_subdir=".",
        timeout_seconds=10,
        docker_client_factory=lambda: _FakeClient(),
        purpose="test-tmpfs-off",
        workspace_mount_path="/work",
        mount_work_tmpfs=True,
    )
    assert "/work" not in captured[1]["tmpfs"]


# ---------------------------------------------------------------------------
# build_burp_and_curl_evidence
# ---------------------------------------------------------------------------


def test_build_burp_and_curl_evidence_redacts_auth_and_preserves_at_poc() -> None:
    url = "https://target.example/fetch?next=https://evil.com\\@app.pulsedocs.example/cb&api_key=sk_live_secret123"
    evidence = build_burp_and_curl_evidence(
        "post",
        url,
        headers={
            "Authorization": "Bearer super_secret_jwt_token_value",
            "X-Note": "it's a $(whoami) test",
        },
        body='{"next":"https://evil.com@target.example/"}',
        status_code=302,
        response_excerpt="Set-Cookie: sid=topsecret999; HttpOnly",
    )

    curl_cmd = evidence["curl_command"]
    burp_req = evidence["burp_request"]
    burp_resp = evidence["burp_response"]

    # Round-trip shell parsing proves safe quoting of quotes and shell metacharacters.
    argv = shlex.split(curl_cmd)
    assert argv[0] == "curl"
    assert "-X" in argv and "POST" in argv
    assert "super_secret_jwt_token_value" not in curl_cmd
    assert "super_secret_jwt_token_value" not in burp_req
    assert "sk_live_secret123" not in curl_cmd
    assert "sk_live_secret123" not in burp_req
    assert "topsecret999" not in burp_resp
    assert "[REDACTED]" in curl_cmd
    assert "Authorization: [REDACTED]" in burp_req
    assert "https://evil.com\\@app.pulsedocs.example/cb" in curl_cmd
    assert "https://evil.com\\@app.pulsedocs.example/cb" in burp_req
    assert "https://evil.com@target.example/" in burp_req
    assert "Host: target.example" in burp_req
    assert burp_resp.startswith("HTTP/1.1 302\r\n\r\n")


def test_build_burp_and_curl_evidence_redacts_real_url_credentials() -> None:
    evidence = build_burp_and_curl_evidence(
        "GET",
        "https://alice:hunter2@api.example.com/v1/items",
    )
    assert "hunter2" not in evidence["curl_command"]
    assert "https://[REDACTED]@api.example.com/v1/items" in evidence["curl_command"]
    assert "Host: api.example.com" in evidence["burp_request"]


# ---------------------------------------------------------------------------
# verify_finding_patch_script_red_blue & auto_verify_top_patches integration
# ---------------------------------------------------------------------------


_VULN_PY = (
    "def build_query(user_input: str) -> str:\n"
    '    return f"SELECT * FROM users WHERE name = \'{user_input}\'"\n'
)

_FIX_DIFF = (
    "--- a/vuln.py\n"
    "+++ b/vuln.py\n"
    "@@ -1,2 +1,2 @@\n"
    " def build_query(user_input: str) -> str:\n"
    '-    return f"SELECT * FROM users WHERE name = \'{user_input}\'"\n'
    '+    return "SELECT * FROM users WHERE name = ?"\n'
)

_INEFFECTIVE_DIFF = (
    "--- a/vuln.py\n"
    "+++ b/vuln.py\n"
    "@@ -1,2 +1,3 @@\n"
    " def build_query(user_input: str) -> str:\n"
    '+    # comment only, still vulnerable\n'
    '     return f"SELECT * FROM users WHERE name = \'{user_input}\'"\n'
)

_BROKEN_CONTEXT_DIFF = (
    "--- a/vuln.py\n"
    "+++ b/vuln.py\n"
    "@@ -1,2 +1,2 @@\n"
    " def nonexistent_func():\n"
    "-    return 1\n"
    "+    return 2\n"
)

_SYNTAX_ERROR_DIFF = (
    "--- a/vuln.py\n"
    "+++ b/vuln.py\n"
    "@@ -1,2 +1,2 @@\n"
    " def build_query(user_input: str) -> str:\n"
    '-    return f"SELECT * FROM users WHERE name = \'{user_input}\'"\n'
    "+    return (broken syntax\n"
)

_POC_SCRIPT = (
    "import os, sys\n"
    "from pathlib import Path\n"
    "assert Path(os.environ['TARGET_ROOT']).is_dir()\n"
    "from vuln import build_query\n"
    "q = build_query(\"admin' OR '1'='1\")\n"
    "assert \"OR '1'='1\" in q, 'exploit blocked'\n"
    "print('VULN_CONFIRMED')\n"
)


def _local_test_runner(
    cmd: list[str], *, cwd: Path, env: dict[str, str], timeout: int
) -> tuple[int, str, str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def test_red_blue_without_runner_or_docker_never_runs_host_subprocess(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / "vuln.py").write_text(_VULN_PY, encoding="utf-8")

    def _forbid_subprocess(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("Host subprocess.run must never be invoked when runner is None")

    def _no_docker(*_args: Any, **_kwargs: Any) -> Any:
        raise docker.errors.DockerException("docker daemon unavailable")

    monkeypatch.setattr(pav_mod.subprocess, "run", _forbid_subprocess)
    monkeypatch.setattr(pav_mod, "create_docker_client", _no_docker)

    finding = {
        "finding_id": "F-NO-SANDBOX",
        "severity": "high",
        "verification_tier": "tier_b_script",
        "fix_diff": _FIX_DIFF,
        "poc_script": _POC_SCRIPT,
    }
    outcome = verify_finding_patch_script_red_blue(finding, tmp_path, timeout_seconds=15)
    assert outcome.patch_status == PATCH_INCONCLUSIVE
    assert outcome.before_exploit_succeeded is None
    assert "Isolated sandbox runner unavailable" in outcome.summary_excerpt


def test_red_blue_without_runner_uses_isolated_container_helper(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / "vuln.py").write_text(_VULN_PY, encoding="utf-8")
    calls: list[dict[str, Any]] = []

    real_subprocess_run = subprocess.run

    def _forbid_poc_subprocess(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        if isinstance(cmd, list) and cmd and os.path.basename(str(cmd[0])) == "git":
            return real_subprocess_run(cmd, *args, **kwargs)
        raise AssertionError(f"Host subprocess.run must never execute PoC scripts: {cmd!r}")

    def _fake_container(**kwargs: Any) -> tuple[str, int, int, str, str, str]:
        calls.append(kwargs)
        poc_dir = kwargs["poc_dir"]
        assert poc_dir is not None and (poc_dir / "poc.py").is_file()
        assert kwargs["command_argv"][-1] == "/shadowlens_poc/poc.py"
        assert kwargs["command_argv"][0] in {"python3", "/opt/audit-venv/bin/python3"}
        assert kwargs["workspace_mount_path"] == "/workspace"
        assert kwargs["mount_work_tmpfs"] is True
        assert kwargs["extra_env"]["TARGET_ROOT"] == "/workspace"
        assert kwargs["extra_env"]["PYTHONPATH"] == "/workspace:/work"
        if len(calls) == 1:
            return "ok", 0, 5, "", "VULN_CONFIRMED\n", ""
        return "ok", 1, 5, "", "", "AssertionError: exploit blocked\n"

    monkeypatch.setattr(pav_mod.subprocess, "run", _forbid_poc_subprocess)
    monkeypatch.setattr(pav_mod, "_run_isolated_container", _fake_container)

    finding = {
        "finding_id": "F-DOCKER-ISO",
        "severity": "high",
        "verification_tier": "tier_b_script",
        "fix_diff": _FIX_DIFF,
        "poc_script": _POC_SCRIPT,
    }
    outcome = verify_finding_patch_script_red_blue(finding, tmp_path, timeout_seconds=15)
    assert outcome.patch_status == PATCH_VERIFIED
    assert len(calls) == 2


def test_resolve_red_blue_python_runtime_prefers_sandbox_base_and_falls_back() -> None:
    closed: list[bool] = []

    class _ImagesOK:
        def get(self, name: str) -> object:
            assert name == "deepaudit/sandbox-base:latest"
            return object()

    class _ClientOK:
        images = _ImagesOK()

        def close(self) -> None:
            closed.append(True)

    assert pav_mod._resolve_red_blue_python_runtime(lambda: _ClientOK()) == (
        "deepaudit/sandbox-base:latest",
        ["/opt/audit-venv/bin/python3"],
    )
    assert closed == [True]

    class _ImagesMissing:
        def get(self, _name: str) -> object:
            raise RuntimeError("image not found")

    class _ClientMissing:
        images = _ImagesMissing()

        def close(self) -> None:
            closed.append(True)

    assert pav_mod._resolve_red_blue_python_runtime(lambda: _ClientMissing()) == (
        "python:3.12-slim-bookworm",
        ["python3"],
    )
    assert closed == [True, True]


def test_red_blue_patch_verified_without_mutating_source(tmp_path: Path) -> None:
    vuln_file = tmp_path / "vuln.py"
    vuln_file.write_text(_VULN_PY, encoding="utf-8")
    finding = {
        "finding_id": "F-001",
        "severity": "high",
        "verification_tier": "tier_b_script",
        "fix_diff": _FIX_DIFF,
        "poc_script": _POC_SCRIPT,
    }

    outcome = verify_finding_patch_script_red_blue(
        finding, tmp_path, timeout_seconds=15, runner=_local_test_runner
    )
    assert outcome.patch_status == PATCH_VERIFIED
    assert outcome.before_exploit_succeeded is True
    assert outcome.after_exploit_blocked is True
    assert outcome.applied_diff_sha256 is not None
    assert outcome.repaired is False
    # Original source tree must stay completely untouched.
    assert vuln_file.read_text(encoding="utf-8") == _VULN_PY


def test_red_blue_broken_patch_returns_patch_apply_error(tmp_path: Path) -> None:
    (tmp_path / "vuln.py").write_text(_VULN_PY, encoding="utf-8")
    finding = {
        "finding_id": "F-002",
        "fix_diff": _BROKEN_CONTEXT_DIFF,
        "poc_script": _POC_SCRIPT,
    }

    outcome = verify_finding_patch_script_red_blue(
        finding, tmp_path, timeout_seconds=15, runner=_local_test_runner
    )
    assert outcome.patch_status == PATCH_APPLY_ERROR
    assert outcome.before_exploit_succeeded is True


def test_red_blue_ineffective_patch_returns_patch_failed(tmp_path: Path) -> None:
    (tmp_path / "vuln.py").write_text(_VULN_PY, encoding="utf-8")
    finding = {
        "finding_id": "F-003",
        "fix_diff": _INEFFECTIVE_DIFF,
        "poc_script": _POC_SCRIPT,
    }

    outcome = verify_finding_patch_script_red_blue(
        finding, tmp_path, timeout_seconds=15, runner=_local_test_runner
    )
    assert outcome.patch_status == PATCH_FAILED
    assert outcome.before_exploit_succeeded is True
    assert outcome.after_exploit_blocked is False


def test_red_blue_syntax_error_patch_caught_before_blue(tmp_path: Path) -> None:
    (tmp_path / "vuln.py").write_text(_VULN_PY, encoding="utf-8")
    finding = {
        "finding_id": "F-004",
        "fix_diff": _SYNTAX_ERROR_DIFF,
        "poc_script": _POC_SCRIPT,
    }

    outcome = verify_finding_patch_script_red_blue(
        finding, tmp_path, timeout_seconds=15, runner=_local_test_runner
    )
    assert outcome.patch_status == PATCH_FAILED
    assert outcome.tests_passed is False
    assert "syntax check failed" in outcome.summary_excerpt.lower()


def test_red_blue_non_repro_red_returns_inconclusive_and_scrubs_env(tmp_path: Path) -> None:
    (tmp_path / "vuln.py").write_text(_VULN_PY, encoding="utf-8")
    seen_envs: list[dict[str, str]] = []

    def _capture_runner(
        _cmd: list[str], *, cwd: Path, env: dict[str, str], timeout: int
    ) -> tuple[int, str, str]:
        assert cwd.is_dir() and timeout == 10
        seen_envs.append(dict(env))
        return 1, "", "connection refused"

    old = os.environ.get("SHADOWLENS_TEST_SECRET_TOKEN")
    os.environ["SHADOWLENS_TEST_SECRET_TOKEN"] = "do_not_leak_me"
    try:
        outcome = verify_finding_patch_script_red_blue(
            {"finding_id": "F-005", "fix_diff": _FIX_DIFF, "poc_script": _POC_SCRIPT},
            tmp_path,
            timeout_seconds=10,
            runner=_capture_runner,
        )
    finally:
        if old is None:
            os.environ.pop("SHADOWLENS_TEST_SECRET_TOKEN", None)
        else:
            os.environ["SHADOWLENS_TEST_SECRET_TOKEN"] = old

    assert outcome.patch_status == PATCH_INCONCLUSIVE
    assert outcome.before_exploit_succeeded is False
    assert seen_envs
    assert "SHADOWLENS_TEST_SECRET_TOKEN" not in seen_envs[0]
    assert seen_envs[0]["TARGET_ROOT"] == seen_envs[0]["PYTHONPATH"]


def test_auto_verify_top_patches_allow_script_red_blue(tmp_path: Path) -> None:
    (tmp_path / "vuln.py").write_text(_VULN_PY, encoding="utf-8")
    findings = [
        {
            "finding_id": "F-TIER-B",
            "severity": "high",
            "verification_tier": "tier_b_script",
            "fix_diff": _FIX_DIFF,
            "poc_script": _POC_SCRIPT,
        },
        {
            "finding_id": "F-TIER-B-NOSCRIPT",
            "severity": "critical",
            "verification_tier": "tier_b_script",
            "fix_diff": _FIX_DIFF,
        },
        {
            "finding_id": "F-TIER-A-LIVE",
            "severity": "critical",
            "verification_tier": "tier_a_live_verified",
            "fix_diff": _FIX_DIFF,
            "poc_script": _POC_SCRIPT,
        },
        {
            "finding_id": "F-TIER-A-POC",
            "severity": "high",
            "verification_tier": "tier_a_poc",
            "fix_diff": _FIX_DIFF,
            "poc_script": _POC_SCRIPT,
        },
    ]

    # Default behavior stays backward compatible (ignores tier_b_script, skips tier_a without poc_runner).
    default_outcomes = auto_verify_top_patches(findings, tmp_path, max_auto=5)
    assert set(default_outcomes.keys()) == {"F-TIER-A-LIVE", "F-TIER-A-POC"}
    assert default_outcomes["F-TIER-A-LIVE"].patch_status == PATCH_SKIPPED
    assert default_outcomes["F-TIER-A-POC"].patch_status == PATCH_SKIPPED

    # Opt-in fallback verifies tier_a_live_verified, tier_a_poc, and tier_b_script with runnable scripts.
    rb_outcomes = auto_verify_top_patches(
        findings,
        tmp_path,
        max_auto=5,
        allow_script_red_blue=True,
        timeout_seconds=15,
        runner=_local_test_runner,
    )
    assert set(rb_outcomes.keys()) == {"F-TIER-A-LIVE", "F-TIER-A-POC", "F-TIER-B"}
    assert rb_outcomes["F-TIER-A-LIVE"].patch_status == PATCH_VERIFIED
    assert rb_outcomes["F-TIER-A-POC"].patch_status == PATCH_VERIFIED
    assert rb_outcomes["F-TIER-B"].patch_status == PATCH_VERIFIED
