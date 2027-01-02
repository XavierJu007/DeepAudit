"""Shared sandbox loopback HTTP app session lifecycle management."""

from __future__ import annotations

import inspect
import logging
import secrets
import shlex
import time
from collections.abc import Mapping
from typing import Any

from app.utils.redaction import redact_secrets

from . import _vls_attr
from .models import _HTTP_STATUS_CODE_RE, RunnableAppSpec

logger = logging.getLogger(__name__)


def _redact(text: str) -> str:
    fn: Any = _vls_attr("redact_secrets", redact_secrets)
    return str(fn(text))


def _run_awaitable_if_needed(value: Any) -> Any:
    if not inspect.isawaitable(value):
        return value
    import asyncio
    import concurrent.futures

    async def _wrap() -> Any:
        return await value

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(_wrap())
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, _wrap()).result()


def _unpack_exec_result(raw: Any) -> tuple[int, str, str]:
    if isinstance(raw, Mapping):
        return (
            int(raw.get("exit_code", -1)),
            str(raw.get("stdout") or ""),
            str(raw.get("stderr") or ""),
        )
    if isinstance(raw, tuple) and len(raw) == 3:
        return int(raw[0]), str(raw[1] or ""), str(raw[2] or "")
    return (
        int(getattr(raw, "exit_code", -1)),
        str(getattr(raw, "stdout", "") or ""),
        str(getattr(raw, "stderr", "") or ""),
    )


def _pid_cmdline_tokens(spec: RunnableAppSpec) -> tuple[str, str]:
    """Return ``(port_marker, target_marker)`` for verifying PID ownership."""
    port_marker = str(int(spec.port))
    try:
        tokens = shlex.split(spec.start_command)
    except ValueError:
        tokens = spec.start_command.split()
    skip_next = False
    candidates: list[str] = []
    for tok in tokens:
        if skip_next:
            skip_next = False
            continue
        if tok in {"--host", "--port", "--app-dir"}:
            skip_next = True
            continue
        if tok.startswith("-") or "=" in tok:
            continue
        candidates.append(tok)
    target = ""
    if len(candidates) >= 2:
        if candidates[0] == "flask" and candidates[-1] == "run":
            target = candidates[1]
        elif candidates[0] == "go" and candidates[1] == "run":
            target = "go run"
        else:
            target = candidates[-1]
    elif candidates:
        target = candidates[0]
    if not target:
        target = spec.entrypoint or spec.framework
    return port_marker, target


class SharedVerifierAppSession:
    """Launch and health-check a single shared loopback HTTP app instance inside a sandbox."""

    def __init__(
        self,
        sandbox: Any,
        spec: RunnableAppSpec,
        *,
        max_poll_attempts: int = 20,
        poll_interval_seconds: float = 0.25,
        exec_timeout_seconds: float = 15.0,
        log_path: str | None = None,
        pid_path: str | None = None,
        workdir: str | None = None,
    ) -> None:
        self._sandbox = sandbox
        self.spec = spec
        self.session_id: str = secrets.token_hex(8)
        self._max_poll_attempts = max(1, int(max_poll_attempts))
        self._poll_interval_seconds = max(0.0, float(poll_interval_seconds))
        self._exec_timeout_seconds = max(1.0, float(exec_timeout_seconds))
        self._log_path = (
            log_path if log_path is not None else f"/tmp/sl_live_app_{self.session_id}.log"
        )
        self._pid_path = (
            pid_path if pid_path is not None else f"/tmp/sl_live_app_{self.session_id}.pid"
        )
        self._workdir = workdir

        self.pid: int | None = None
        self.ready: bool = False
        self.error: str | None = None
        self.startup_log_tail: str = ""

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.spec.port}"

    @property
    def framework(self) -> str:
        return self.spec.framework

    @property
    def routes_hint(self) -> tuple[str, ...]:
        return self.spec.routes_hint

    def _exec(self, cmd: str, *, timeout: float | None = None) -> tuple[int, str, str]:
        raw = self._sandbox.exec(cmd, timeout=timeout or self._exec_timeout_seconds)
        return _unpack_exec_result(_run_awaitable_if_needed(raw))

    def _read_log_tail(self) -> str:
        q_log = shlex.quote(self._log_path)
        try:
            exit_code, stdout, stderr = self._exec(
                f"if [ -L {q_log} ]; then exit 2; fi; if [ -f {q_log} ]; then tail -n 40 {q_log}; fi",
                timeout=min(5.0, self._exec_timeout_seconds),
            )
            if exit_code == 0:
                return _redact((stdout or stderr).strip())[-1500:]
        except Exception:
            pass
        return ""

    def _probe_health_path(self, path: str) -> tuple[int | None, bool]:
        """Return ``(http_status_or_none, process_alive)`` for a single loopback probe."""
        norm_path = path if path.startswith("/") else f"/{path}"
        url = f"{self.base_url}{norm_path}"
        q_url = shlex.quote(url)
        alive_guard = (
            f"if ! kill -0 {self.pid} 2>/dev/null; then echo __SL_DEAD__; exit 0; fi; "
            if self.pid
            else ""
        )
        py_probe = (
            "import sys, urllib.request, urllib.error\n"
            f"u={url!r}\n"
            "try:\n"
            " r=urllib.request.urlopen(u, timeout=2)\n"
            " print(r.status)\n"
            "except urllib.error.HTTPError as e:\n"
            " print(e.code)\n"
            "except Exception:\n"
            " print('000')\n"
        )
        cmd = (
            f"{alive_guard}"
            "if command -v curl >/dev/null 2>&1; then "
            f"curl -sS -o /dev/null -w '%{{http_code}}' --max-time 2 {q_url} || echo 000; "
            f"else python3 -c {shlex.quote(py_probe)}; fi"
        )
        _exit_code, stdout, _stderr = self._exec(cmd, timeout=min(8.0, self._exec_timeout_seconds))
        text = stdout.strip()
        if "__SL_DEAD__" in text:
            return None, False
        match = _HTTP_STATUS_CODE_RE.search(text)
        if not match:
            return None, True
        code = int(match.group(1))
        return code, True

    def start(self) -> bool:
        """Launch the app once on loopback ``127.0.0.1:<port>`` and poll health endpoints."""
        if self.ready:
            return True

        self.pid = None
        self.ready = False
        self.error = None
        self.startup_log_tail = ""

        if not (1 <= int(self.spec.port) <= 65535):
            self.error = f"Invalid port: {self.spec.port}"
            return False

        q_log = shlex.quote(self._log_path)
        q_pid = shlex.quote(self._pid_path)
        q_start = shlex.quote(self.spec.start_command)
        q_token = shlex.quote(self.session_id)
        cd_prefix = f"cd {shlex.quote(self._workdir)} || exit 1; " if self._workdir else ""
        exec_detached = getattr(self._sandbox, "exec_detached", None)

        if callable(exec_detached):
            setup_cmd = (
                f"{cd_prefix}"
                f"if [ -L {q_pid} ] || [ -L {q_log} ]; then echo __SL_SYMLINK__ >&2; exit 2; fi; "
                f"rm -f {q_pid} {q_log}; "
                f"(umask 077; set -C; : > {q_log}; : > {q_pid}) || exit 2"
            )
            try:
                exit_code, stdout, stderr = self._exec(
                    setup_cmd, timeout=self._exec_timeout_seconds
                )
            except Exception as exc:
                self.error = f"Failed to launch live app: {_redact(str(exc))[:240]}"
                return False

            if exit_code != 0:
                if "__SL_SYMLINK__" in stderr:
                    self.error = "Refused symlink at session PID/log path"
                    logger.warning(
                        "SharedVerifierAppSession[%s]: refused symlink on start",
                        self.session_id,
                    )
                    return False
                self.startup_log_tail = self._read_log_tail()
                detail = _redact((stderr or stdout).strip())[:200]
                self.error = f"App launch exited with {exit_code}: {detail or 'unknown error'}"
                return False

            target_wd = self._workdir or "/workspace"
            # SL_SESSION_TOKEN ends with _TOKEN, which PersistentSandbox._validate_exec_env blocks.
            detached_cmd = (
                f"echo $$ > {q_pid}; "
                f"export SL_SESSION_TOKEN={q_token}; "
                f"exec sh -c {q_start} >> {q_log} 2>&1 < /dev/null"
            )
            try:
                _run_awaitable_if_needed(
                    exec_detached(
                        detached_cmd,
                        workdir=target_wd,
                        env={
                            "HOST": "127.0.0.1",
                            "PORT": str(int(self.spec.port)),
                            "PYTHONPATH": target_wd,
                        },
                    )
                )
            except Exception as exc:
                self.error = f"Failed to launch live app: {_redact(str(exc))[:240]}"
                return False

            for pid_attempt in range(15):
                try:
                    p_exit, p_out, _p_err = self._exec(
                        f"cat {q_pid} 2>/dev/null || true",
                        timeout=min(5.0, self._exec_timeout_seconds),
                    )
                except Exception:
                    break
                if p_exit == 0:
                    for line in reversed(p_out.splitlines()):
                        tok = line.strip()
                        if tok.isdigit():
                            self.pid = int(tok)
                            break
                if self.pid is not None:
                    break
                if pid_attempt < 14:
                    time.sleep(0.1)
        else:
            launch_cmd = (
                f"{cd_prefix}"
                f"if [ -L {q_pid} ] || [ -L {q_log} ]; then echo __SL_SYMLINK__ >&2; exit 2; fi; "
                f"rm -f {q_pid} {q_log}; "
                f"(umask 077; set -C; : > {q_log}; : > {q_pid}) || exit 2; "
                f"HOST=127.0.0.1 PORT={int(self.spec.port)} SL_SESSION_TOKEN={q_token} "
                f"nohup sh -c {q_start} >> {q_log} 2>&1 < /dev/null & "
                f"echo $! > {q_pid}; cat {q_pid}"
            )

            try:
                exit_code, stdout, stderr = self._exec(
                    launch_cmd, timeout=self._exec_timeout_seconds
                )
            except Exception as exc:
                self.error = f"Failed to launch live app: {_redact(str(exc))[:240]}"
                return False

            if exit_code != 0:
                if "__SL_SYMLINK__" in stderr:
                    self.error = "Refused symlink at session PID/log path"
                    logger.warning(
                        "SharedVerifierAppSession[%s]: refused symlink on start",
                        self.session_id,
                    )
                    return False
                self.startup_log_tail = self._read_log_tail()
                detail = _redact((stderr or stdout).strip())[:200]
                self.error = f"App launch exited with {exit_code}: {detail or 'unknown error'}"
                return False

            for line in reversed(stdout.splitlines()):
                tok = line.strip()
                if tok.isdigit():
                    self.pid = int(tok)
                    break

        health_paths = self.spec.health_paths or ("/health", "/")
        last_status: int | None = None
        for attempt in range(self._max_poll_attempts):
            saw_4xx = False
            for path in health_paths:
                try:
                    status, alive = self._probe_health_path(path)
                except Exception as exc:
                    self.error = f"Health probe failed: {_redact(str(exc))[:200]}"
                    self.startup_log_tail = self._read_log_tail()
                    self.stop()
                    return False
                if not alive:
                    self.startup_log_tail = self._read_log_tail()
                    self.error = f"App process (pid={self.pid}) exited before becoming ready"
                    self.stop()
                    return False
                if status is not None:
                    last_status = status
                    if (200 <= status < 400) or status in {401, 403, 405}:
                        self.ready = True
                        return True
                    if 400 <= status < 500:
                        saw_4xx = True
            if saw_4xx:
                self.ready = True
                return True
            if attempt + 1 < self._max_poll_attempts and self._poll_interval_seconds > 0:
                time.sleep(self._poll_interval_seconds)

        self.startup_log_tail = self._read_log_tail()
        status_note = f" (last status={last_status})" if last_status is not None else ""
        self.error = (
            f"App did not become ready on {self.base_url} within "
            f"{self._max_poll_attempts} attempts{status_note}"
        )
        self.stop()
        return False

    def stop(self) -> None:
        """Verify session PID ownership and stop the app safely (idempotent, never raises)."""
        q_pid = shlex.quote(self._pid_path)
        q_fallback_pid = shlex.quote(str(self.pid) if self.pid is not None else "")
        q_token_env = shlex.quote(f"SL_SESSION_TOKEN={self.session_id}")
        port_marker, target_marker = _pid_cmdline_tokens(self.spec)
        q_port_marker = shlex.quote(port_marker)
        q_target_marker = shlex.quote(target_marker)
        kill_cmd = (
            f"if [ -L {q_pid} ]; then echo __SL_SYMLINK__ >&2; exit 0; fi; "
            f'pid=""; '
            f"if [ -f {q_pid} ]; then pid=$(cat {q_pid} 2>/dev/null || true); "
            f"elif [ -n {q_fallback_pid} ]; then pid={q_fallback_pid}; fi; "
            f'case "$pid" in ""|*[!0-9]*) if [ ! -L {q_pid} ]; then rm -f {q_pid}; fi; exit 0 ;; esac; '
            f"owner_ok=0; "
            f"if [ -r \"/proc/$pid/environ\" ] && tr '\\0' '\\n' < \"/proc/$pid/environ\" 2>/dev/null "
            f"| grep -Fqx -- {q_token_env}; then owner_ok=1; fi; "
            f'if [ "$owner_ok" -eq 0 ]; then '
            f'cmdline=""; '
            f"if [ -r \"/proc/$pid/cmdline\" ]; then cmdline=$(tr '\\0' ' ' < \"/proc/$pid/cmdline\" 2>/dev/null || true); "
            f'elif command -v ps >/dev/null 2>&1; then cmdline=$(ps -p "$pid" -o args= 2>/dev/null || true); fi; '
            f'if [ -n "$cmdline" ] && printf \'%s\\n\' "$cmdline" | grep -Fq -- {q_port_marker} '
            f"&& printf '%s\\n' \"$cmdline\" | grep -Fq -- {q_target_marker}; then owner_ok=1; fi; "
            f"fi; "
            f'if [ "$owner_ok" -eq 1 ]; then '
            f'kill -TERM "$pid" 2>/dev/null || true; sleep 0.1; kill -KILL "$pid" 2>/dev/null || true; '
            f'else echo "__SL_PID_MISMATCH__:$pid" >&2; fi; '
            f"if [ ! -L {q_pid} ]; then rm -f {q_pid}; fi"
        )
        try:
            _exit_code, _stdout, stderr = self._exec(
                kill_cmd, timeout=min(5.0, self._exec_timeout_seconds)
            )
            if "__SL_SYMLINK__" in stderr:
                logger.warning(
                    "SharedVerifierAppSession[%s]: refused symlink on stop", self.session_id
                )
            elif "__SL_PID_MISMATCH__" in stderr:
                logger.warning(
                    "SharedVerifierAppSession[%s]: skipped kill due to PID ownership mismatch (%s)",
                    self.session_id,
                    _redact(stderr.strip())[:160],
                )
        except Exception:
            pass
        finally:
            self.ready = False
            self.pid = None

    def __enter__(self) -> SharedVerifierAppSession:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()
