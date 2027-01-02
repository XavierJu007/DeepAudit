"""Wave 19b Shard 5 unit tests for sandbox manager, live stack lifecycle/probes, and verifier live session."""

from __future__ import annotations

import ast
import asyncio
import importlib
import io
import json
import os
import shutil
import ssl
import struct
import threading
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest

from app.services.audit_engine import verifier_live_session as vls
from app.services.audit_engine.sandbox import live_stack_deployer as lsd
from app.services.audit_engine.sandbox import manager as sandbox_manager
from app.services.audit_engine.sandbox.live_stack import canary_and_probes, container_lifecycle
from app.services.audit_engine.sandbox.live_stack.canary_and_probes import (
    _probe_error_dict,
    _run_stack_coro_sync,
    _stack_probe_sync,
    _validate_and_lock_probe_url,
)
from app.services.audit_engine.sandbox.live_stack.models_and_helpers import (
    DEFAULT_BASE_SANDBOX_IMAGE,
    DEFAULT_CANARY_PORT,
    DEFAULT_JVM_GO_SANDBOX_IMAGE,
    MANAGED_GO_DEPS_VOLUME,
    MANAGED_M2_CACHE_VOLUME,
    MANAGED_NODE_DEPS_VOLUME,
    MANAGED_PY_DEPS_VOLUME,
    PREWARM_BASE_GO_VOLUME,
    PREWARM_BASE_M2_VOLUME,
    PREWARM_BASE_NPM_VOLUME,
    PREWARM_BASE_PIP_VOLUME,
    StackBlueprint,
    StackDependencyError,
)
from app.services.audit_engine.sandbox.manager import (
    LocalProcessSandbox,
    PersistentSandbox,
    SandboxProtocol,
    _argv,
    _cleanup_stale_temp_dirs,
    _container_labels,
    _container_mount_names,
    _container_network_refs,
    _container_status,
    _drain_buffered_stream,
    _exit_code,
    _extract_task_id,
    _is_blocked_env_key,
    _is_managed_labels,
    _iter_exec_frames,
    _network_labels,
    _Output,
    _parse_docker_timestamp,
    _resolve_image_digest,
    _short_image_id,
    _validate_exec_env,
    _volume_labels,
    cleanup_managed_sandboxes,
    cleanup_orphaned_containers,
    get_managed_sandbox_counts,
)
from app.services.audit_engine.sandbox.models import SandboxSpec
from app.services.audit_engine.verifier_live_session import (
    RunnableAppSpec,
    SharedVerifierAppSession,
    _build_health_paths,
    _dedup_routes,
    _has_main_guard,
    _iter_candidate_files,
    _module_expr_for_python,
    _pid_cmdline_tokens,
    _python_call_name,
    _read_package_json_main,
    _redact_header_pair,
    _run_awaitable_if_needed,
    _split_url_for_http,
    _unpack_exec_result,
    build_burp_and_curl_evidence,
    detect_runnable_http_app,
)

docker_socket: Any = importlib.import_module("docker.utils.socket")
DockerException: Any = lsd.DockerException
NotFound: Any = lsd.NotFound
STDOUT: int = int(docker_socket.STDOUT)
STDERR: int = int(docker_socket.STDERR)


# ---------------------------------------------------------------------------
# Typed fake Docker and sandbox test doubles (zero daemon, zero flaky sleeps)
# ---------------------------------------------------------------------------


def _frame(channel: int, payload: bytes) -> bytes:
    return struct.pack(">BxxxL", channel, len(payload)) + payload


class _FakeExecResult:
    def __init__(self, exit_code: int, output: bytes | tuple[bytes, bytes]) -> None:
        self.exit_code = exit_code
        self.output = output

    def __iter__(self) -> Iterator[Any]:
        return iter((self.exit_code, self.output))


class _FakeVolume:
    def __init__(
        self, name: str, labels: dict[str, Any] | None = None, created_at: str = ""
    ) -> None:
        self.name = name
        self.attrs: dict[str, Any] = {
            "Name": name,
            "Labels": dict(labels or {}),
            "CreatedAt": created_at,
        }
        self.removed_calls: list[bool] = []
        self.remove_error: BaseException | None = None

    def remove(self, force: bool = True) -> None:
        self.removed_calls.append(force)
        if self.remove_error is not None:
            raise self.remove_error


class _FakeNetwork:
    def __init__(
        self,
        net_id: str,
        name: str,
        *,
        labels: dict[str, Any] | None = None,
        containers: dict[str, Any] | None = None,
        created: str = "",
    ) -> None:
        self.id = net_id
        self.name = name
        self.attrs: dict[str, Any] = {
            "Id": net_id,
            "Name": name,
            "Labels": dict(labels or {}),
            "Containers": dict(containers or {}),
            "Created": created,
        }
        self.connect_error: BaseException | None = None
        self.connect_hook: Callable[[_FakeContainer, list[str] | None], None] | None = None
        self.reload_error: BaseException | None = None
        self.remove_error: BaseException | None = None
        self.removed = False

    def connect(self, container: _FakeContainer, aliases: list[str] | None = None) -> None:
        if self.connect_error is not None:
            raise self.connect_error
        if self.connect_hook is not None:
            self.connect_hook(container, aliases)
            return
        nets = self.attrs["Containers"]
        nets[container.id] = {"Name": container.name}
        net_settings = container.attrs.setdefault("NetworkSettings", {}).setdefault("Networks", {})
        net_settings[self.name] = {"NetworkID": self.id, "Aliases": aliases or []}

    def disconnect(self, container: _FakeContainer, force: bool = False) -> None:
        _ = force
        net_settings = container.attrs.get("NetworkSettings", {}).get("Networks", {})
        net_settings.pop(self.name, None)

    def reload(self) -> None:
        if self.reload_error is not None:
            raise self.reload_error

    def remove(self) -> None:
        if self.remove_error is not None:
            raise self.remove_error
        self.removed = True


class _FakeContainer:
    def __init__(
        self,
        cid: str,
        name: str,
        *,
        kwargs: dict[str, Any] | None = None,
        status: str = "running",
        labels: dict[str, Any] | None = None,
        attrs: dict[str, Any] | None = None,
    ) -> None:
        self.id = cid
        self.name = name
        self.kwargs = dict(kwargs or {})
        self.status = status
        self.labels = dict(labels if labels is not None else (self.kwargs.get("labels") or {}))
        self.attrs: dict[str, Any] = (
            dict(attrs)
            if attrs is not None
            else {
                "NetworkSettings": {"Networks": {"bridge": {"NetworkID": "bridge-id"}}},
                "HostConfig": {"Mounts": []},
                "Config": {"Labels": dict(self.labels)},
            }
        )
        self.client: Any = None
        self.image: Any = None
        self.started = False
        self.removed = False
        self.remove_error: BaseException | None = None
        self.put_archive_results: list[bool] = []
        self.put_archive_calls: list[tuple[str, bytes]] = []
        self.exec_run_handler: Callable[[Any, dict[str, Any]], Any] | None = None
        self.wait_results: list[dict[str, int]] = [{"StatusCode": 0}]
        self.logs_bytes: bytes = b""

    def start(self) -> None:
        self.started = True

    def reload(self) -> None:
        return None

    def put_archive(self, path: str, data: bytes | Any) -> bool:
        raw = data.read() if hasattr(data, "read") else bytes(data)
        self.put_archive_calls.append((path, raw))
        if self.put_archive_results:
            return self.put_archive_results.pop(0)
        return True

    def exec_run(self, cmd: Any, **kwargs: Any) -> Any:
        if self.exec_run_handler is not None:
            return self.exec_run_handler(cmd, kwargs)
        return _FakeExecResult(0, b"")

    def wait(self, timeout: float | None = None) -> dict[str, int]:
        _ = timeout
        if len(self.wait_results) > 1:
            return self.wait_results.pop(0)
        return self.wait_results[0]

    def logs(self, **kwargs: Any) -> bytes:
        _ = kwargs
        return self.logs_bytes

    def remove(self, force: bool = True, v: bool = True) -> None:
        _ = force, v
        if self.remove_error is not None:
            raise self.remove_error
        self.removed = True


class _FakeContainersAPI:
    def __init__(self, owner: _FakeDockerClient) -> None:
        self._owner = owner
        self.created: list[_FakeContainer] = []
        self.list_handler: Callable[[bool, dict[str, Any] | None], list[Any]] | None = None
        self.create_hook: Callable[[dict[str, Any], _FakeContainer], None] | None = None

    def create(self, *args: Any, **kwargs: Any) -> _FakeContainer:
        merged = dict(kwargs)
        if args:
            merged["image"] = args[0]
        if len(args) > 1:
            merged["command"] = args[1]
        name = str(merged.get("name") or f"ctr-{len(self.created)}")
        c = _FakeContainer(f"cid-{len(self.created)}", name, kwargs=merged)
        c.client = self._owner
        if self.create_hook is not None:
            self.create_hook(merged, c)
        self.created.append(c)
        return c

    def list(self, *, all: bool = False, filters: dict[str, Any] | None = None) -> list[Any]:
        if self.list_handler is not None:
            return self.list_handler(all, filters)
        return []


class _FakeVolumesAPI:
    def __init__(self) -> None:
        self.store: dict[str, _FakeVolume] = {}
        self.created: list[_FakeVolume] = []
        self.list_handler: Callable[[dict[str, Any] | None], list[Any]] | None = None
        self.get_error: BaseException | None = None

    def get(self, name: str) -> _FakeVolume:
        if self.get_error is not None:
            raise self.get_error
        if name in self.store:
            return self.store[name]
        raise NotFound(f"volume not found: {name}")

    def create(self, *, name: str, labels: dict[str, Any] | None = None) -> _FakeVolume:
        vol = _FakeVolume(name, labels=labels)
        self.store[name] = vol
        self.created.append(vol)
        return vol

    def list(self, *, filters: dict[str, Any] | None = None) -> list[Any]:
        if self.list_handler is not None:
            return self.list_handler(filters)
        return []


class _FakeNetworksAPI:
    def __init__(self) -> None:
        self.store: dict[str, _FakeNetwork] = {
            "bridge": _FakeNetwork("bridge-id", "bridge"),
        }
        self.list_handler: Callable[[dict[str, Any] | None], list[Any]] | None = None

    def create(
        self,
        *,
        name: str,
        driver: str = "bridge",
        internal: bool = True,
        labels: dict[str, Any] | None = None,
    ) -> _FakeNetwork:
        _ = driver, internal
        net = _FakeNetwork(f"net-{len(self.store)}", name, labels=labels)
        self.store[name] = net
        return net

    def get(self, name: str) -> _FakeNetwork:
        if name in self.store:
            return self.store[name]
        raise NotFound(f"network not found: {name}")

    def list(self, *, filters: dict[str, Any] | None = None) -> list[Any]:
        if self.list_handler is not None:
            return self.list_handler(filters)
        return []


class _FakeImagesAPI:
    def __init__(self) -> None:
        self.present: set[str] = set()
        self.errors: dict[str, BaseException] = {}

    def get(self, name: str) -> dict[str, str]:
        if name in self.errors:
            raise self.errors[name]
        if name in self.present or not self.present:
            return {"Id": name}
        raise NotFound(f"image not found: {name}")


class _FakeAPIClient:
    def __init__(self) -> None:
        self.created_execs: list[dict[str, Any]] = []
        self.started_execs: list[tuple[str, bool]] = []
        self.exec_start_handler: Callable[[str, bool], Any] | None = None
        self.exec_inspect_states: list[dict[str, Any]] = [{"Running": False, "ExitCode": 0}]

    def exec_create(self, cid: str, cmd: list[str], **kwargs: Any) -> dict[str, str]:
        self.created_execs.append({"cid": cid, "cmd": cmd, **kwargs})
        return {"Id": f"exec-{len(self.created_execs)}"}

    def exec_start(self, exec_id: str, socket: bool = False, detach: bool = False) -> Any:
        self.started_execs.append((exec_id, detach))
        if self.exec_start_handler is not None:
            return self.exec_start_handler(exec_id, socket)
        return b""

    def exec_inspect(self, exec_id: str) -> dict[str, Any]:
        _ = exec_id
        if len(self.exec_inspect_states) > 1:
            return self.exec_inspect_states.pop(0)
        return self.exec_inspect_states[0]


class _FakeDockerClient:
    def __init__(self) -> None:
        self.containers = _FakeContainersAPI(self)
        self.volumes = _FakeVolumesAPI()
        self.networks = _FakeNetworksAPI()
        self.images = _FakeImagesAPI()
        self.api = _FakeAPIClient()
        self.closed = False
        self.close_error: BaseException | None = None

    def close(self) -> None:
        if self.close_error is not None:
            raise self.close_error
        self.closed = True


def _as_docker_client(client: _FakeDockerClient) -> Any:
    return client


def _patch_sleep_noop(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    sleeps: list[float] = []
    monkeypatch.setattr(time, "sleep", lambda sec: sleeps.append(float(sec)))
    return sleeps


def _setup_live_stack_client(
    *,
    probe_outputs: dict[str, tuple[int, bytes | tuple[bytes, bytes]]] | None = None,
) -> _FakeDockerClient:
    client = _FakeDockerClient()

    def _on_create(kwargs: dict[str, Any], ctr: _FakeContainer) -> None:
        role = str((kwargs.get("labels") or {}).get("shadowlens.role") or "")
        if role == "canary":
            ctr.exec_run_handler = lambda _cmd, _kw: _FakeExecResult(0, b"SHADOWLENS_CANARY_OK\n")
        elif role == "probe":
            default_probe = json.dumps(
                {
                    "status_code": 200,
                    "headers": {"content-type": "application/json"},
                    "set_cookies": [],
                    "body_preview": "ok",
                    "duration_ms": 2,
                    "error": None,
                }
            ).encode("utf-8")
            ctr.exec_run_handler = lambda _cmd, _kw: _FakeExecResult(0, (default_probe, b""))
        elif role == "redis":
            ctr.exec_run_handler = lambda _cmd, _kw: _FakeExecResult(0, b"PONG\n")
        elif role == "mysql":
            ctr.exec_run_handler = lambda _cmd, _kw: _FakeExecResult(0, b"mysqld is alive\n")
        elif role == "postgres":
            ctr.exec_run_handler = lambda _cmd, _kw: _FakeExecResult(0, b"accepting connections\n")
        if probe_outputs and role in probe_outputs:
            rc, out = probe_outputs[role]
            ctr.wait_results = [{"StatusCode": rc}]
            ctr.exec_run_handler = lambda _cmd, _kw, _rc=rc, _out=out: _FakeExecResult(_rc, _out)
            if isinstance(out, bytes):
                ctr.logs_bytes = out

    client.containers.create_hook = _on_create
    return client


# ---------------------------------------------------------------------------
# 1. canary_and_probes.py coverage
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("base_url", "raw_path", "expected_url", "expected_err_sub"),
    [
        ("http://app:8080", 123, None, "Invalid probe path type"),
        ("http://app:8080", "/a\rb", None, "whitespace or control"),
        ("http://app:8080", "//evil.local/x", None, "protocol-relative"),
        ("http://app:badport", "/ok", None, "Invalid probe base URL port"),
        ("http://app:8080", "http://app:8080/api/items?x=1", "http://app:8080/api/items?x=1", None),
        ("http://app:8080", "http://app:bad/api", None, "Malformed probe URL port"),
        ("http://app:8080", "https://app:8080/x", None, "Off-origin URL blocked"),
        ("http://app:8080", "http://user@app:8080/x", None, "Off-origin URL blocked"),
        ("http://app:8080", "items/list", "http://app:8080/items/list", None),
        ("http://user@app:8080", "/items", None, "Off-origin URL blocked after normalization"),
    ],
)
def test_validate_and_lock_probe_url_all_branches(
    base_url: str,
    raw_path: object,
    expected_url: str | None,
    expected_err_sub: str | None,
) -> None:
    locked, err = _validate_and_lock_probe_url(base_url, raw_path)
    assert locked == expected_url
    if expected_err_sub is None:
        assert err is None
    else:
        assert err is not None and expected_err_sub in err


def test_probe_url_post_normalization_bad_port_branch(monkeypatch: pytest.MonkeyPatch) -> None:
    class _SplitResult:
        def __init__(self, scheme: str, netloc: str, hostname: str | None, port: Any) -> None:
            self.scheme = scheme
            self.netloc = netloc
            self.hostname = hostname
            self._port = port
            self.username = None
            self.password = None
            self.path = "/x"

        @property
        def port(self) -> int | None:
            if isinstance(self._port, BaseException):
                raise self._port
            return cast(int | None, self._port)

    calls = {"n": 0}

    class _FakeParse:
        @staticmethod
        def urlsplit(url: str) -> _SplitResult:
            _ = url
            calls["n"] += 1
            if calls["n"] == 1:
                return _SplitResult("http", "app:8080", "app", 8080)
            return _SplitResult("http", "app:bad", "app", ValueError("bad port"))

    fake_urllib = type("FakeUrllib", (), {"parse": _FakeParse})()
    monkeypatch.setattr(lsd, "urllib", fake_urllib, raising=False)
    monkeypatch.setattr(canary_and_probes, "urllib", fake_urllib, raising=False)

    locked, err = _validate_and_lock_probe_url("http://app:8080", "/ok")
    assert locked is None
    assert err is not None and "Malformed probe URL port after normalization" in err


def test_run_stack_coro_sync_both_sync_and_running_loop() -> None:
    async def _sample() -> str:
        return "coro-ok"

    assert _run_stack_coro_sync(_sample()) == "coro-ok"

    async def _inside_loop() -> str:
        return str(_run_stack_coro_sync(_sample()))

    assert asyncio.run(_inside_loop()) == "coro-ok"


def test_stack_probe_sync_all_dispatch_paths() -> None:
    class _SyncPrivateStack:
        def _probe_http_sync(
            self,
            method: str,
            path: str,
            *,
            headers: dict[str, str] | None = None,
            body: Any = None,
            timeout: float = 8.0,
        ) -> dict[str, Any]:
            _ = headers, body, timeout
            return {"status_code": 201, "method": method, "path": path}

    class _SyncPublicStack:
        def probe_http(
            self,
            *,
            method: str,
            path: str,
            headers: dict[str, str] | None = None,
            body: Any = None,
            timeout: float = 8.0,
        ) -> dict[str, Any]:
            _ = method, path, headers, body, timeout
            return {"status_code": 202}

    class _AsyncPublicStack:
        async def probe_http(
            self,
            *,
            method: str,
            path: str,
            headers: dict[str, str] | None = None,
            body: Any = None,
            timeout: float = 8.0,
        ) -> dict[str, Any]:
            _ = method, path, headers, body, timeout
            return {"status_code": 203}

    class _BadPublicStack:
        def probe_http(self, **kwargs: Any) -> str:
            _ = kwargs
            return "not-a-mapping"

    assert _stack_probe_sync(_SyncPrivateStack(), "POST", "/a")["status_code"] == 201
    assert _stack_probe_sync(_SyncPublicStack(), "GET", "/b")["status_code"] == 202
    assert _stack_probe_sync(_AsyncPublicStack(), "GET", "/c")["status_code"] == 203
    assert _stack_probe_sync(_BadPublicStack(), "GET", "/d")["error"] == "Invalid probe result"
    assert (
        _stack_probe_sync(object(), "GET", "/e")["error"] == "Stack provides no HTTP probe method"
    )
    err = _probe_error_dict("boom", duration_ms=15)
    assert err == {
        "status_code": 0,
        "headers": {},
        "set_cookies": [],
        "body_preview": "",
        "duration_ms": 15,
        "error": "boom",
    }


async def test_canary_sidecar_retry_cleanup_and_hit_parsing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sleeps = _patch_sleep_noop(monkeypatch)
    bp = StackBlueprint(language="python", framework="fastapi", app_port=8080)
    client = _setup_live_stack_client()

    ticks = iter([0.0, 1.0, 2.0, 9.0])
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks, 99.0))
    client_fail = _setup_live_stack_client(probe_outputs={"canary": (1, (b"starting", b""))})
    stack_fail = lsd.ManagedLiveStack(
        bp, tmp_path, task_id="canary-timeout", client=_as_docker_client(client_fail)
    )
    stack_fail._create_internal_network(_as_docker_client(client_fail))
    assert stack_fail._start_canary_sidecar(_as_docker_client(client_fail)) is None
    assert sleeps and sleeps[0] == 0.25
    assert stack_fail._canary_container is None
    assert stack_fail._containers == []
    assert client_fail.containers.created[0].removed is True

    monkeypatch.setattr(time, "monotonic", lambda: 0.0)
    stack_ok = lsd.ManagedLiveStack(
        bp, tmp_path, task_id="canary-ok", client=_as_docker_client(client)
    )
    assert stack_ok.read_canary_hits() == []
    stack_ok._create_internal_network(_as_docker_client(client))
    canary = stack_ok._start_canary_sidecar(_as_docker_client(client))
    assert canary is not None
    assert stack_ok.canary_url == f"http://canary:{DEFAULT_CANARY_PORT}"

    canary.exec_run_handler = lambda _cmd, _kw: _FakeExecResult(2, b"")
    assert stack_ok.read_canary_hits() == []

    jsonl = (
        b"\n"
        b"{bad json\n"
        b'"just-a-string"\n'
        b'{"method": "GET", "path": "/tok_alpha", "query": ""}\n'
        b'{"method": "POST", "path": "/other", "query": "q=tok_beta"}\n'
    )
    canary.exec_run_handler = lambda _cmd, _kw: _FakeExecResult(0, jsonl)
    all_hits = await stack_ok.aread_canary_hits()
    assert len(all_hits) == 2
    filtered = await stack_ok.aread_canary_hits("tok_beta")
    assert len(filtered) == 1 and filtered[0]["method"] == "POST"
    await stack_ok.close()


async def test_probe_http_and_burst_sync_and_async_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_sleep_noop(monkeypatch)
    bp = StackBlueprint(language="python", framework="fastapi", app_port=8080)
    client = _setup_live_stack_client()
    stack = lsd.ManagedLiveStack(
        bp, tmp_path, task_id="probe-unit", client=_as_docker_client(client)
    )

    with pytest.raises(RuntimeError, match="has not been started"):
        stack._probe_http_sync("GET", "/")
    with pytest.raises(RuntimeError, match="has not been started"):
        stack._probe_http_burst_sync("POST", "/", concurrency=2)

    with pytest.raises(ValueError, match="positive finite"):
        await stack.probe_http("GET", "/", timeout=0.0)
    with pytest.raises(ValueError, match="positive finite"):
        await stack.probe_http_burst("POST", "/", timeout=float("nan"))

    assert "Unsupported HTTP method" in (await stack.probe_http("TRACE", "/"))["error"]
    assert "Off-origin" in (await stack.probe_http("GET", "//evil.com/x"))["error"]

    burst_del = await stack.probe_http_burst("DELETE", "/items", concurrency=99)
    assert len(burst_del) == 20
    assert all("Burst refuses HTTP method" in item["error"] for item in burst_del)

    burst_off = await stack.probe_http_burst("POST", "http://evil.com/items", concurrency=0)
    assert len(burst_off) == 1
    assert "Off-origin URL blocked" in burst_off[0]["error"]

    stack._create_internal_network(_as_docker_client(client))
    probe = stack._start_probe_container(_as_docker_client(client))

    with pytest.raises(ValueError, match="positive finite"):
        stack._probe_http_sync("GET", "/", timeout=-1.0)
    assert "Unsupported HTTP method" in stack._probe_http_sync("CONNECT", "/")["error"]
    assert "Off-origin" in stack._probe_http_sync("GET", "https://app:8080/a")["error"]

    with pytest.raises(ValueError, match="positive finite"):
        stack._probe_http_burst_sync("POST", "/", concurrency=2, timeout=float("inf"))
    assert "Burst refuses" in stack._probe_http_burst_sync("DELETE", "/", concurrency=1)[0]["error"]
    assert "Off-origin" in stack._probe_http_burst_sync("POST", "//evil", concurrency=2)[1]["error"]

    probe.exec_run_handler = lambda _cmd, _kw: _FakeExecResult(1, (b"not-json", b"trace error"))
    bad_single = stack._probe_http_sync("GET", "/ok")
    assert bad_single["status_code"] == 0
    assert "Probe execution failed (rc=1): trace error" in bad_single["error"]

    bad_burst = stack._probe_http_burst_sync("POST", "/ok", concurrency=2)
    assert len(bad_burst) == 2
    assert all("Burst probe execution failed (rc=1)" in item["error"] for item in bad_burst)

    probe.exec_run_handler = lambda _cmd, _kw: _FakeExecResult(
        0,
        (
            json.dumps(
                {
                    "status_code": 201,
                    "headers": {"X-Test": "1"},
                    "set_cookies": ["sid=abc"],
                    "body_preview": "created",
                    "duration_ms": 4,
                    "error": None,
                }
            ).encode("utf-8"),
            b"",
        ),
    )
    single_burst = await stack.probe_http_burst("POST", "/items", concurrency=1, body={"a": 1})
    assert len(single_burst) == 1
    assert single_burst[0]["status_code"] == 201

    probe.exec_run_handler = lambda _cmd, _kw: _FakeExecResult(
        0,
        (
            json.dumps(
                [
                    {"status_code": 200, "body_preview": f"r{idx}", "duration_ms": idx}
                    for idx in range(3)
                ]
            ).encode("utf-8"),
            b"",
        ),
    )
    multi_burst = await stack.probe_http_burst("POST", "/items", concurrency=3)
    assert [r["status_code"] for r in multi_burst] == [200, 200, 200]

    probe.exec_run_handler = lambda _cmd, _kw: _FakeExecResult(
        0,
        (json.dumps([{"status_code": 200}]).encode("utf-8"), b""),
    )
    short_burst = stack._probe_http_burst_sync("POST", "/items", concurrency=2)
    assert len(short_burst) == 2
    assert all("Burst probe execution failed" in item["error"] for item in short_burst)

    # Async happy-path probe_http before forcing TimeoutError
    probe.exec_run_handler = lambda _cmd, _kw: _FakeExecResult(
        0,
        (
            json.dumps(
                {
                    "status_code": 200,
                    "headers": {"content-type": "text/plain"},
                    "set_cookies": [],
                    "body_preview": "hello",
                    "duration_ms": 1,
                    "error": None,
                }
            ).encode("utf-8"),
            b"",
        ),
    )
    ok_single = await stack.probe_http("GET", "/ok", timeout=2.0)
    assert ok_single["status_code"] == 200 and ok_single["body_preview"] == "hello"

    async def _raise_timeout(coro: Any, **kwargs: Any) -> Any:
        _ = kwargs
        if hasattr(coro, "close"):
            coro.close()
        raise TimeoutError("forced timeout")

    monkeypatch.setattr(asyncio, "wait_for", _raise_timeout)
    t_single = await stack.probe_http("GET", "/slow", timeout=2.0)
    assert t_single["error"] == "Probe timed out after 2.0s"
    assert t_single["duration_ms"] == 2000

    t_burst = await stack.probe_http_burst("POST", "/slow", concurrency=2, timeout=3.0)
    assert len(t_burst) == 2
    assert all(item["error"] == "Burst probe timed out after 3.0s" for item in t_burst)
    await stack.close()


def test_wait_app_ready_sync_404_grace_exited_and_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_sleep_noop(monkeypatch)
    bp = StackBlueprint(language="python", framework="fastapi", health_paths=["/health", "/"])
    client = _setup_live_stack_client()
    stack = lsd.ManagedLiveStack(
        bp, tmp_path, task_id="ready-check", client=_as_docker_client(client), startup_timeout=10.0
    )
    stack._create_internal_network(_as_docker_client(client))
    probe = stack._start_probe_container(_as_docker_client(client))
    app = _FakeContainer("app-1", "shadowlens-app")
    app.logs_bytes = b"uvicorn crashed"
    stack._app_container = app

    app.status = "exited"
    with pytest.raises(RuntimeError, match=r"(?s)exited prematurely.*uvicorn crashed"):
        stack._wait_app_ready_sync()

    app.status = "running"
    probe.exec_run_handler = lambda _cmd, _kw: _FakeExecResult(
        0, (json.dumps({"status_code": 404}).encode("utf-8"), b"")
    )
    stack._wait_app_ready_sync()
    assert "Warning: all health paths returned HTTP 404" in stack.runtime_notes

    ticks = iter([0.0, 1.0, 20.0])
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks, 30.0))
    probe.exec_run_handler = lambda _cmd, _kw: _FakeExecResult(
        0, (json.dumps({"status_code": 0, "error": "conn refused"}).encode("utf-8"), b"")
    )
    with pytest.raises(RuntimeError, match="App failed readiness probe"):
        stack._wait_app_ready_sync()
    stack._close_sync()


# ---------------------------------------------------------------------------
# 2. container_lifecycle.py coverage
# ---------------------------------------------------------------------------


def test_managed_live_stack_init_properties_client_and_volumes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bp = StackBlueprint(
        language="java",
        framework="spring_boot",
        is_ruoyi=True,
        runtime_jvm_args=["-Dshiro.user.captchaEnabled=false"],
    )
    with pytest.raises(ValueError, match="task_id must be a non-empty string"):
        lsd.ManagedLiveStack(bp, tmp_path, task_id="   ")

    truth = {
        "frameworks": ["spring", "shiro"],
        "config_facts": [
            {"key": "shiro.user.captchaEnabled", "raw_bool": True, "framework": "shiro"},
            {"key": "shiro.extra.captchaEnabled", "raw_bool": True, "framework": "shiro"},
        ],
    }
    fake_client = _FakeDockerClient()
    monkeypatch.setattr(lsd, "create_docker_client", lambda timeout=30: fake_client)

    stack = lsd.ManagedLiveStack(bp, tmp_path, task_id="task-props", framework_truth=truth)
    assert stack.blueprint.framework == "spring_boot"
    assert stack.task_id == "task-props"
    assert stack.stack_id.startswith("v13-")
    assert stack.network_name is None
    assert stack.app_internal_url == "http://app:8080"
    assert stack.runtime_credentials == {}
    assert stack.preseeded_sessions == {}
    assert "-Dshiro.extra.captchaEnabled=false" in stack._runtime_jvm_args
    assert stack._managed_node_deps_volume_name().startswith(f"{MANAGED_NODE_DEPS_VOLUME}-")
    assert stack._ensure_client() is fake_client

    bad_vol = _FakeVolume(
        "bad-vol", labels={"shadowlens.managed": "true", "shadowlens.task_id": "other"}
    )
    with pytest.raises(RuntimeError, match="mismatched ownership labels"):
        stack._validate_managed_volume_ownership(bad_vol, "bad-vol")

    owned_name = stack._managed_node_deps_volume_name()
    fake_client.volumes.store[owned_name] = _FakeVolume(
        owned_name,
        labels={"shadowlens.managed": "true", "shadowlens.task_id": "task-props"},
    )
    reused = stack._create_or_get_dep_volume(
        _as_docker_client(fake_client), prefix=MANAGED_NODE_DEPS_VOLUME, role="node-deps"
    )
    assert reused.name == owned_name
    assert reused in stack._ephemeral_volumes
    stack._close_sync()
    assert fake_client.closed is True


def test_create_hardened_container_guards_and_network_cleanup(tmp_path: Path) -> None:
    bp = StackBlueprint(language="python", framework="fastapi")
    client = _FakeDockerClient()
    stack = lsd.ManagedLiveStack(
        bp, tmp_path, task_id="ctr-guards", client=_as_docker_client(client)
    )

    with pytest.raises(RuntimeError, match="Internal stack network has not been created"):
        stack._create_hardened_container(
            _as_docker_client(client), role="app", image="img", command=["id"], alias="app"
        )

    net = stack._create_internal_network(_as_docker_client(client))
    assert stack.network_name == net.name

    for bad_mount in ("/etc/passwd", "./local", "foo_docker.sock"):
        with pytest.raises(ValueError, match="Host bind mount forbidden"):
            stack._create_hardened_container(
                _as_docker_client(client),
                role="app",
                image="img",
                command=["id"],
                alias="app",
                volumes={bad_mount: {"bind": "/mnt", "mode": "ro"}},
            )

    def _keep_rogue_net(container: _FakeContainer, aliases: list[str] | None = None) -> None:
        _ = aliases
        container.attrs["NetworkSettings"]["Networks"][net.name] = {"NetworkID": net.id}
        container.attrs["NetworkSettings"]["Networks"]["rogue-net"] = {"NetworkID": "rogue"}

    net.connect_hook = _keep_rogue_net
    client.containers.create_hook = lambda _kw, c: setattr(c, "remove_error", NotFound("gone"))
    with pytest.raises(RuntimeError, match="remained attached to unexpected networks"):
        stack._create_hardened_container(
            _as_docker_client(client), role="app", image="img", command=["id"], alias="app"
        )
    assert stack._containers == []

    client.containers.create_hook = lambda _kw, c: setattr(c, "remove_error", RuntimeError("rmerr"))
    with pytest.raises(RuntimeError, match="remained attached to unexpected networks"):
        stack._create_hardened_container(
            _as_docker_client(client), role="app", image="img", command=["id"], alias="app"
        )
    stack._close_sync()


def test_load_sql_init_tar_filters_and_size_caps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "sql-repo"
    repo.mkdir()
    (repo / "real_target.sql").write_text("SELECT 1;\n", encoding="utf-8")
    (repo / "docker-compose.sql").write_text("SELECT 2;\n", encoding="utf-8")
    (repo / "notes.txt").write_text("not sql\n", encoding="utf-8")
    (repo / "empty.sql").write_bytes(b"")
    (repo / "dir.sql").mkdir()
    (repo / "sym.sql").symlink_to(repo / "real_target.sql")
    (repo / "big.sql").write_text("SELECT " + "1" * 100 + ";\n", encoding="utf-8")
    (repo / "ok1.sql").write_text("CREATE TABLE t1 (id INT);\n", encoding="utf-8")
    (repo / "ok2.sql").write_text("CREATE TABLE t2 (id INT);\n", encoding="utf-8")

    monkeypatch.setattr(lsd, "_MAX_SQL_SEED_FILE_BYTES", 50)
    monkeypatch.setattr(lsd, "_MAX_SQL_INIT_BYTES", 40)

    bp_skip = StackBlueprint(
        language="java",
        framework="spring_boot",
        sql_init_files=[
            "",
            "bad\x00.sql",
            "/abs.sql",
            "../escape.sql",
            "docker-compose.sql",
            "notes.txt",
            "sym.sql",
            "missing.sql",
            "dir.sql",
            "empty.sql",
            "big.sql",
            "ok1.sql",
        ],
    )
    stack_ok = lsd.ManagedLiveStack(
        bp_skip, repo, task_id="sql-ok", client=_as_docker_client(_FakeDockerClient())
    )
    tar_bytes = stack_ok._load_sql_init_tar()
    assert tar_bytes is not None

    bp_over_total = StackBlueprint(
        language="java",
        framework="spring_boot",
        sql_init_files=["ok1.sql", "ok2.sql"],
    )
    stack_over = lsd.ManagedLiveStack(
        bp_over_total, repo, task_id="sql-over", client=_as_docker_client(_FakeDockerClient())
    )
    with pytest.raises(ValueError, match="SQL init scripts exceed"):
        stack_over._load_sql_init_tar()


def test_sidecars_redis_mysql_postgres_retries_errors_and_timeouts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sleeps = _patch_sleep_noop(monkeypatch)
    (tmp_path / "init.sql").write_text("CREATE TABLE users(id INT);\n", encoding="utf-8")

    # 1. Redis retry + timeout
    ticks = iter([0.0, 0.1, 0.2, 50.0])
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks, 99.0))
    client_redis = _setup_live_stack_client(probe_outputs={"redis": (1, b"LOADING")})
    bp_redis = StackBlueprint(language="python", framework="fastapi", needs_redis=True)
    s_redis = lsd.ManagedLiveStack(
        bp_redis, tmp_path, task_id="redis-fail", client=_as_docker_client(client_redis)
    )
    s_redis._create_internal_network(_as_docker_client(client_redis))
    with pytest.raises(RuntimeError, match="Redis sidecar failed to become ready"):
        s_redis._start_redis_sidecar(_as_docker_client(client_redis))
    assert 0.5 in sleeps
    s_redis._close_sync()

    # 2. MySQL bad db_name fallback, put_archive False, and readiness timeout with logs
    monkeypatch.setattr(time, "monotonic", lambda: 0.0)
    bp_mysql = StackBlueprint(
        language="java",
        framework="spring_boot",
        needs_mysql=True,
        db_name="123-unsafe-db!",
        sql_init_files=["init.sql"],
    )
    client_mysql_put = _setup_live_stack_client()
    client_mysql_put.containers.create_hook = lambda _kw, c: c.put_archive_results.append(False)
    s_mysql_put = lsd.ManagedLiveStack(
        bp_mysql, tmp_path, task_id="mysql-put", client=_as_docker_client(client_mysql_put)
    )
    s_mysql_put._create_internal_network(_as_docker_client(client_mysql_put))
    with pytest.raises(RuntimeError, match="Failed to upload SQL init scripts to MySQL"):
        s_mysql_put._start_mysql_sidecar(_as_docker_client(client_mysql_put))
    assert client_mysql_put.containers.created[-1].kwargs["environment"]["MYSQL_DATABASE"] == "app"
    s_mysql_put._close_sync()

    ticks_m = iter([0.0, 1.0, 100.0])
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks_m, 120.0))
    client_mysql_to = _setup_live_stack_client(probe_outputs={"mysql": (1, b"init error")})
    s_mysql_to = lsd.ManagedLiveStack(
        bp_mysql, tmp_path, task_id="mysql-to", client=_as_docker_client(client_mysql_to)
    )
    s_mysql_to._create_internal_network(_as_docker_client(client_mysql_to))
    with pytest.raises(RuntimeError, match=r"(?s)MySQL sidecar did not become ready.*init error"):
        s_mysql_to._start_mysql_sidecar(_as_docker_client(client_mysql_to))
    assert 1.5 in sleeps
    s_mysql_to._close_sync()

    # 3. Postgres bad db_name fallback, put_archive False, readiness timeout, and non-alpine user
    monkeypatch.setattr(time, "monotonic", lambda: 0.0)
    bp_pg = StackBlueprint(
        language="python",
        framework="fastapi",
        needs_postgres=True,
        db_name="999-bad!",
        sql_init_files=["init.sql"],
    )
    client_pg_put = _setup_live_stack_client()
    client_pg_put.containers.create_hook = lambda _kw, c: c.put_archive_results.append(False)
    s_pg_put = lsd.ManagedLiveStack(
        bp_pg,
        tmp_path,
        task_id="pg-put",
        client=_as_docker_client(client_pg_put),
        postgres_image="postgres:16-bookworm",
    )
    s_pg_put._create_internal_network(_as_docker_client(client_pg_put))
    with pytest.raises(RuntimeError, match="Failed to upload SQL init scripts to PostgreSQL"):
        s_pg_put._start_postgres_sidecar(_as_docker_client(client_pg_put))
    pg_kw = client_pg_put.containers.created[-1].kwargs
    assert pg_kw["environment"]["POSTGRES_DB"] == "app"
    assert pg_kw["user"] == "999:999"
    s_pg_put._close_sync()

    ticks_p = iter([0.0, 1.0, 100.0])
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks_p, 120.0))
    client_pg_to = _setup_live_stack_client(probe_outputs={"postgres": (1, b"pg fatal")})
    s_pg_to = lsd.ManagedLiveStack(
        bp_pg, tmp_path, task_id="pg-to", client=_as_docker_client(client_pg_to)
    )
    s_pg_to._create_internal_network(_as_docker_client(client_pg_to))
    with pytest.raises(
        RuntimeError, match=r"(?s)PostgreSQL sidecar did not become ready.*pg fatal"
    ):
        s_pg_to._start_postgres_sidecar(_as_docker_client(client_pg_to))
    s_pg_to._close_sync()


def test_java_maven_offline_and_prebuilt_jar_validation_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "pom.xml").write_text("<project/>", encoding="utf-8")
    client = _setup_live_stack_client()

    # Offline maven build (allow_dependency_cache=False) adds '-o'
    bp = StackBlueprint(
        language="java",
        framework="spring_boot",
        is_ruoyi=True,
        needs_redis=True,
        needs_postgres=True,
    )
    stack = lsd.ManagedLiveStack(
        bp,
        tmp_path,
        task_id="mvn-offline",
        client=_as_docker_client(client),
        allow_dependency_cache=False,
    )
    out_vol = stack._create_ephemeral_volume(_as_docker_client(client), "out")
    stack._build_maven_jar_into_volume(_as_docker_client(client), out_vol)
    mvn_cmd = client.containers.created[-1].kwargs["command"][-1]
    assert "mvn -B -q -o " in mvn_cmd
    stack._close_sync()

    # Prebuilt JAR symlink / directory / size cap / put_archive failure
    real_jar = tmp_path / "app.jar"
    real_jar.write_bytes(b"PK\x03\x04" + b"A" * 64)
    dir_jar = tmp_path / "dir.jar"
    dir_jar.mkdir()
    s_dir = lsd.ManagedLiveStack(
        bp, tmp_path, task_id="jar-dir", client=_as_docker_client(client), prebuilt_jar_path=dir_jar
    )
    with pytest.raises(ValueError, match="Invalid prebuilt JAR path"):
        s_dir._start_java_app(_as_docker_client(client))
    s_dir._close_sync()

    monkeypatch.setattr(lsd, "_MAX_PREBUILT_JAR_BYTES", 10)
    s_big = lsd.ManagedLiveStack(
        bp,
        tmp_path,
        task_id="jar-big",
        client=_as_docker_client(client),
        prebuilt_jar_path=real_jar,
    )
    with pytest.raises(ValueError, match="Prebuilt JAR exceeds maximum allowed size"):
        s_big._start_java_app(_as_docker_client(client))
    s_big._close_sync()

    monkeypatch.setattr(lsd, "_MAX_PREBUILT_JAR_BYTES", 1024 * 1024)
    client_fail_put = _setup_live_stack_client()
    client_fail_put.containers.create_hook = lambda _kw, c: c.put_archive_results.append(False)
    s_put = lsd.ManagedLiveStack(
        bp,
        tmp_path,
        task_id="jar-put",
        client=_as_docker_client(client_fail_put),
        prebuilt_jar_path=real_jar,
    )
    s_put._create_internal_network(_as_docker_client(client_fail_put))
    with pytest.raises(RuntimeError, match="Failed to upload prebuilt JAR"):
        s_put._start_java_app(_as_docker_client(client_fail_put))
    s_put._close_sync()


def test_python_deps_sqlite_seed_and_app_env_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_sleep_noop(monkeypatch)
    repo = tmp_path / "py-app"
    repo.mkdir()
    (repo / "requirements.txt").write_text("flask>=2.0\ndistutils\n", encoding="utf-8")
    (repo / "app.py").write_text(
        "from flask import Flask\napp = Flask(__name__)\n", encoding="utf-8"
    )
    db_file = repo / "app.db"
    db_file.write_bytes(b"SQLite format 3\x00")
    (repo / "app.db-wal").write_bytes(b"wal")
    (repo / "app.db-shm").write_bytes(b"shm")

    client = _setup_live_stack_client()
    bp = StackBlueprint(
        language="python",
        framework="flask",
        needs_redis=True,
        needs_mysql=True,
        needs_postgres=True,
    )
    stack = lsd.ManagedLiveStack(
        bp, repo, task_id="py-full", client=_as_docker_client(client), allow_dependency_cache=True
    )

    # _probe_python_missing_modules: bad names return [], bad probe output returns safe_mods
    assert (
        stack._probe_python_missing_modules(_as_docker_client(client), "img", ["bad-name!"]) == []
    )
    client_bad_probe = _setup_live_stack_client(probe_outputs={"py-probe": (1, b"not-json")})
    assert stack._probe_python_missing_modules(
        _as_docker_client(client_bad_probe), "img", ["flask", "bad-mod!"]
    ) == ["flask"]

    # _build_python_deps_into_volume branches
    stack_nocache = lsd.ManagedLiveStack(
        bp,
        repo,
        task_id="py-nocache",
        client=_as_docker_client(client),
        allow_dependency_cache=False,
    )
    with pytest.raises(StackDependencyError, match="dependency_cache_disabled"):
        stack_nocache._build_python_deps_into_volume(
            _as_docker_client(client), image=DEFAULT_BASE_SANDBOX_IMAGE, missing_modules=["flask"]
        )

    # Empty missing_modules (no pip_extra_args branch)
    vol_empty = stack._build_python_deps_into_volume(
        _as_docker_client(client), image=DEFAULT_BASE_SANDBOX_IMAGE, missing_modules=[]
    )
    assert vol_empty is not None
    assert (
        "--target /deps/pkg -r /src/requirements.txt"
        in client.containers.created[-1].kwargs["command"][-1]
    )

    # put_archive('/deps') returning False raises StackDependencyError('pip_builder_error')
    client_dep_fail = _setup_live_stack_client()
    client_dep_fail.containers.create_hook = lambda _kw, c: c.put_archive_results.append(False)
    with pytest.raises(StackDependencyError, match="pip_builder_error"):
        stack._build_python_deps_into_volume(
            _as_docker_client(client_dep_fail),
            image=DEFAULT_BASE_SANDBOX_IMAGE,
            missing_modules=["distutils"],
        )

    # Non-transient pip install failure raises pip_install_failed
    client_pip_fail = _setup_live_stack_client(
        probe_outputs={"py-deps-build": (1, b"No matching distribution found")}
    )
    with pytest.raises(StackDependencyError, match="pip_install_failed"):
        stack._build_python_deps_into_volume(
            _as_docker_client(client_pip_fail),
            image=DEFAULT_BASE_SANDBOX_IMAGE,
            missing_modules=["flask"],
        )

    # Unexpected non-StackDependencyError exception wrapped as pip_builder_error
    def _boom_wait(**kwargs: Any) -> _FakeContainer:
        _ = kwargs
        raise OSError("container disappeared")

    client_exc = _setup_live_stack_client()
    monkeypatch.setattr(client_exc.containers, "create", _boom_wait)
    with pytest.raises(StackDependencyError, match="pip_builder_error"):
        stack._build_python_deps_into_volume(
            _as_docker_client(client_exc),
            image=DEFAULT_BASE_SANDBOX_IMAGE,
            missing_modules=["flask"],
        )

    # _apply_sqlite_db_seed_to_container branches: symlink, put_archive False, -wal/-shm, exception
    bp_sqlite = StackBlueprint(language="python", framework="flask")
    stack_sq = lsd.ManagedLiveStack(
        bp_sqlite, repo, task_id="py-sqlite", client=_as_docker_client(client)
    )
    app_ctr = _FakeContainer("app-sq", "app-sq")
    monkeypatch.setattr(
        lsd,
        "_plan_sqlite_session_seed",
        lambda _root: {"db_path": "app.db", "users": []},
        raising=False,
    )
    monkeypatch.setattr(
        container_lifecycle,
        "_plan_sqlite_session_seed",
        lambda _root: {"db_path": "app.db", "users": []},
    )

    def _ok_seed(_src: Path, dst: Path, _plan: Any) -> tuple[str, str, dict[str, Any]]:
        dst.write_bytes(b"seeded")
        return ("", "", {"admin": {"headers": {"X-Auth": "1"}}})

    monkeypatch.setattr(lsd, "_seed_sqlite_db_copy", _ok_seed, raising=False)
    monkeypatch.setattr(container_lifecycle, "_seed_sqlite_db_copy", _ok_seed)
    notes = stack_sq._apply_sqlite_db_seed_to_container(app_ctr)
    assert notes and "Preseeded 1 ephemeral SQLite" in notes[0]

    # put_archive False -> []
    app_ctr.put_archive_results.append(False)
    assert stack_sq._apply_sqlite_db_seed_to_container(app_ctr) == []

    # Exception in _seed_sqlite_db_copy -> []
    def _bad_seed(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("corrupt sqlite")

    monkeypatch.setattr(lsd, "_seed_sqlite_db_copy", _bad_seed, raising=False)
    monkeypatch.setattr(container_lifecycle, "_seed_sqlite_db_copy", _bad_seed)
    assert stack_sq._apply_sqlite_db_seed_to_container(app_ctr) == []

    # Symlink DB -> []
    sym_db = repo / "sym.db"
    sym_db.symlink_to(db_file)
    monkeypatch.setattr(
        lsd,
        "_plan_sqlite_session_seed",
        lambda _root: {"db_path": "sym.db"},
        raising=False,
    )
    monkeypatch.setattr(
        container_lifecycle,
        "_plan_sqlite_session_seed",
        lambda _root: {"db_path": "sym.db"},
    )
    assert stack_sq._apply_sqlite_db_seed_to_container(app_ctr) == []

    # _start_python_app parsed_any=False fallback + redis/mysql/postgres env vars
    monkeypatch.setattr(
        lsd, "_collect_unconditional_python_imports", lambda _r, _c: ([], False), raising=False
    )
    monkeypatch.setattr(
        container_lifecycle, "_collect_unconditional_python_imports", lambda _r, _c: ([], False)
    )
    monkeypatch.setattr(
        lsd, "_parse_python_requirement_modules", lambda _p: ["flask"], raising=False
    )
    monkeypatch.setattr(
        container_lifecycle, "_parse_python_requirement_modules", lambda _p: ["flask"]
    )
    client_py_start = _setup_live_stack_client(probe_outputs={"py-probe": (0, b"[]")})
    stack_py_start = lsd.ManagedLiveStack(
        bp, repo, task_id="py-env", client=_as_docker_client(client_py_start)
    )
    stack_py_start._create_internal_network(_as_docker_client(client_py_start))
    app_started = stack_py_start._start_python_app(_as_docker_client(client_py_start))
    app_env = app_started.kwargs["environment"]
    assert app_env["REDIS_HOST"] == "redis"
    assert app_env["MYSQL_HOST"] == "mysql"
    assert app_env["POSTGRES_HOST"] == "postgres"
    stack._close_sync()
    stack_nocache._close_sync()
    stack_sq._close_sync()
    stack_py_start._close_sync()


def test_go_cgo_goproxy_and_builder_failure_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_sleep_noop(monkeypatch)
    repo = tmp_path / "go-repo"
    repo.mkdir()
    (repo / "go.mod").write_text("module demo\nrequire github.com/mattn/go-sqlite3 v1.14.0\n")
    (repo / "main.go").write_text('package main\nimport "C"\nfunc main() {}\n')

    bp = StackBlueprint(
        language="go",
        framework="gin",
        build_image=DEFAULT_JVM_GO_SANDBOX_IMAGE,
        build_cmd=["go", "build", "-o", "/var/tmp/server", "."],
        seed_credentials_hint="ENTERPRISE_API_TOKEN",
    )
    client = _setup_live_stack_client()
    client.images.errors[lsd._GO_CGO_CANDIDATE_IMAGES[0]] = DockerException("missing")

    # _find_local_go_cgo_image skips DockerException image and finds second image
    stack = lsd.ManagedLiveStack(
        bp, repo, task_id="go-cgo", client=_as_docker_client(client), allow_dependency_cache=True
    )
    cgo_img, checked = stack._find_local_go_cgo_image(
        _as_docker_client(client), DEFAULT_JVM_GO_SANDBOX_IMAGE
    )
    assert cgo_img == DEFAULT_JVM_GO_SANDBOX_IMAGE
    assert checked == [DEFAULT_JVM_GO_SANDBOX_IMAGE]

    # allow_dependency_cache=False raises dependency_cache_disabled
    stack_nc = lsd.ManagedLiveStack(
        bp, repo, task_id="go-nc", client=_as_docker_client(client), allow_dependency_cache=False
    )
    with pytest.raises(StackDependencyError, match="dependency_cache_disabled"):
        stack_nc._build_go_binary_into_volume(
            _as_docker_client(client),
            build_image=DEFAULT_JVM_GO_SANDBOX_IMAGE,
            main_pkg=".",
            requires_cgo=False,
        )

    # SHADOWLENS_GOPROXY set without prewarm volume
    monkeypatch.setenv("SHADOWLENS_GOPROXY", "https://goproxy.cn,direct")
    bin_vol = stack._build_go_binary_into_volume(
        _as_docker_client(client),
        build_image=DEFAULT_JVM_GO_SANDBOX_IMAGE,
        main_pkg=".",
        requires_cgo=True,
    )
    assert bin_vol is not None
    go_build_ctr = next(
        c for c in client.containers.created if c.kwargs["labels"]["shadowlens.role"] == "go-build"
    )
    assert go_build_ctr.kwargs["environment"]["GOPROXY"] == "https://goproxy.cn,direct"
    assert go_build_ctr.kwargs["environment"]["CGO_ENABLED"] == "1"

    # put_archive('/out') False and put_archive('/gomodcache') False
    c_out_fail = _setup_live_stack_client()
    c_out_fail.containers.create_hook = lambda _kw, c: c.put_archive_results.append(False)
    with pytest.raises(StackDependencyError, match="go_builder_error"):
        stack._build_go_binary_into_volume(
            _as_docker_client(c_out_fail),
            build_image=DEFAULT_JVM_GO_SANDBOX_IMAGE,
            main_pkg=".",
            requires_cgo=False,
        )

    c_mod_fail = _setup_live_stack_client()
    c_mod_fail.containers.create_hook = lambda _kw, c: c.put_archive_results.extend([True, False])
    with pytest.raises(StackDependencyError, match="go_builder_error"):
        stack._build_go_binary_into_volume(
            _as_docker_client(c_mod_fail),
            build_image=DEFAULT_JVM_GO_SANDBOX_IMAGE,
            main_pkg=".",
            requires_cgo=False,
        )

    # Non-transient build failure raises go_build_failed
    c_go_fail = _setup_live_stack_client(probe_outputs={"go-build": (2, b"compile error")})
    with pytest.raises(StackDependencyError, match="go_build_failed"):
        stack._build_go_binary_into_volume(
            _as_docker_client(c_go_fail),
            build_image=DEFAULT_JVM_GO_SANDBOX_IMAGE,
            main_pkg=".",
            requires_cgo=False,
        )

    # Unexpected exception wrapped in go_builder_error
    c_go_exc = _setup_live_stack_client()

    def _go_boom(**kwargs: Any) -> _FakeContainer:
        _ = kwargs
        raise RuntimeError("boom")

    monkeypatch.setattr(c_go_exc.containers, "create", _go_boom)
    with pytest.raises(StackDependencyError, match="go_builder_error"):
        stack._build_go_binary_into_volume(
            _as_docker_client(c_go_exc),
            build_image=DEFAULT_JVM_GO_SANDBOX_IMAGE,
            main_pkg=".",
            requires_cgo=False,
        )

    # Unsafe main_pkg in _start_go_app raises ValueError
    bp_bad_go = StackBlueprint(
        language="go", framework="gin", build_cmd=["go", "build", "-o", "s", ";id"]
    )
    stack_bad_go = lsd.ManagedLiveStack(
        bp_bad_go, repo, task_id="go-badpkg", client=_as_docker_client(client)
    )
    with pytest.raises(ValueError, match="Unsafe Go main package path"):
        stack_bad_go._start_go_app(_as_docker_client(client))

    # Full _start_go_app with bin_vol + ENTERPRISE_API_TOKEN
    stack._create_internal_network(_as_docker_client(client))
    go_app = stack._start_go_app(_as_docker_client(client))
    assert "ENTERPRISE_API_TOKEN" in stack.runtime_credentials
    assert "Built in isolated Go builder stage" in stack.runtime_notes
    assert go_app.started is True
    stack._close_sync()
    stack_nc._close_sync()


def test_node_php_start_sync_async_start_and_close_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_sleep_noop(monkeypatch)
    repo = tmp_path / "node-repo"
    repo.mkdir()
    (repo / "package.json").write_text('{"dependencies":{"express":"4.19.2"}}', encoding="utf-8")
    (repo / "index.js").write_text("console.log('ok');\n", encoding="utf-8")

    bp_node = StackBlueprint(
        language="node",
        framework="express",
        needs_redis=True,
        needs_mysql=True,
        needs_postgres=True,
    )
    client = _setup_live_stack_client()
    client.images.errors[lsd._NODE_NPM_CANDIDATE_IMAGES[0]] = DockerException("not found")

    stack_node = lsd.ManagedLiveStack(
        bp_node,
        repo,
        task_id="node-unit",
        client=_as_docker_client(client),
        allow_dependency_cache=True,
    )
    npm_img, _checked = stack_node._find_local_npm_image(_as_docker_client(client))
    assert npm_img == lsd._NODE_NPM_CANDIDATE_IMAGES[1]

    stack_node_nc = lsd.ManagedLiveStack(
        bp_node,
        repo,
        task_id="node-nc",
        client=_as_docker_client(client),
        allow_dependency_cache=False,
    )
    with pytest.raises(StackDependencyError, match="dependency_cache_disabled"):
        stack_node_nc._build_node_deps_into_volume(
            _as_docker_client(client), npm_image=DEFAULT_BASE_SANDBOX_IMAGE, has_lockfile=False
        )

    c_node_put_fail = _setup_live_stack_client()
    c_node_put_fail.containers.create_hook = lambda _kw, c: c.put_archive_results.append(False)
    with pytest.raises(StackDependencyError, match="npm_builder_error"):
        stack_node._build_node_deps_into_volume(
            _as_docker_client(c_node_put_fail),
            npm_image=DEFAULT_BASE_SANDBOX_IMAGE,
            has_lockfile=True,
        )

    c_node_exc = _setup_live_stack_client()

    def _node_boom(**kwargs: Any) -> _FakeContainer:
        _ = kwargs
        raise OSError("npm create crash")

    monkeypatch.setattr(c_node_exc.containers, "create", _node_boom)
    with pytest.raises(StackDependencyError, match="npm_builder_error"):
        stack_node._build_node_deps_into_volume(
            _as_docker_client(c_node_exc),
            npm_image=DEFAULT_BASE_SANDBOX_IMAGE,
            has_lockfile=False,
        )

    # Full _start_sync for Node (covers postgres sidecar, node dispatch, node env defaults)
    stack_node._start_sync()
    assert stack_node.started is True
    node_app = stack_node._app_container
    assert node_app.kwargs["environment"]["REDIS_HOST"] == "redis"
    assert node_app.kwargs["environment"]["MYSQL_HOST"] == "mysql"
    assert node_app.kwargs["environment"]["POSTGRES_HOST"] == "postgres"
    stack_node._close_sync()

    # PHP with needs_postgres=True
    bp_php = StackBlueprint(language="php", framework="laravel", needs_postgres=True)
    c_php = _setup_live_stack_client()
    s_php = lsd.ManagedLiveStack(bp_php, repo, task_id="php-pg", client=_as_docker_client(c_php))
    s_php._start_sync()
    assert s_php._app_container.kwargs["environment"]["POSTGRES_HOST"] == "postgres"
    s_php._close_sync()

    # Non-directory project_root raises NotADirectoryError
    file_root = tmp_path / "not-a-dir.txt"
    file_root.write_text("x", encoding="utf-8")
    s_file = lsd.ManagedLiveStack(
        bp_php, file_root, task_id="file-root", client=_as_docker_client(c_php)
    )
    with pytest.raises(NotADirectoryError):
        s_file._start_sync()

    # Unsupported language + rollback error logging
    bp_bad = StackBlueprint(language="rust", framework="axum")
    s_bad = lsd.ManagedLiveStack(bp_bad, repo, task_id="bad-lang", client=_as_docker_client(c_php))
    monkeypatch.setattr(
        s_bad, "_close_sync", lambda: (_ for _ in ()).throw(RuntimeError("rollback fail"))
    )
    with pytest.raises(ValueError, match="Unsupported stack blueprint language"):
        s_bad._start_sync()

    # _close_sync tolerating NotFound and Exception on container, volume, network, and client.close
    c_close = _FakeDockerClient()
    c_close.close_error = RuntimeError("client close boom")
    s_close = lsd.ManagedLiveStack(bp_php, repo, task_id="close-err")
    s_close._client = _as_docker_client(c_close)
    s_close._owns_client = True
    ctr_nf = _FakeContainer("c1", "c1")
    ctr_nf.remove_error = NotFound("gone")
    ctr_err = _FakeContainer("c2", "c2")
    ctr_err.remove_error = RuntimeError("rm fail")
    vol_nf = _FakeVolume("v1")
    vol_nf.remove_error = NotFound("gone")
    vol_err = _FakeVolume("v2")
    vol_err.remove_error = RuntimeError("vol fail")
    net_nf = _FakeNetwork("n1", "n1")
    net_nf.remove_error = NotFound("gone")
    s_close._containers = [ctr_nf, ctr_err]
    s_close._ephemeral_volumes = [vol_nf, vol_err]
    s_close._network = net_nf
    s_close._close_sync()
    assert s_close._client is None

    s_close_net_err = lsd.ManagedLiveStack(
        bp_php, repo, task_id="close-net-err", client=_as_docker_client(c_close)
    )
    net_err = _FakeNetwork("n2", "n2")
    net_err.remove_error = RuntimeError("net fail")
    s_close_net_err._network = net_err
    s_close_net_err._close_sync()


async def test_managed_live_stack_async_start_idempotent_and_failure_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_sleep_noop(monkeypatch)
    bp = StackBlueprint(language="php", framework="vanilla")
    client = _setup_live_stack_client()

    def _stack_started(s: lsd.ManagedLiveStack) -> bool:
        return s.started

    async with lsd.ManagedLiveStack(
        bp, tmp_path, task_id="async-ok", client=_as_docker_client(client)
    ) as stack:
        assert _stack_started(stack) is True
        # Second start() is a no-op when already started
        await stack.start()
        assert _stack_started(stack) is True
    assert _stack_started(stack) is False

    # Failure in _start_sync triggers _close_sync rollback in async start()
    bp_bad = StackBlueprint(language="cobol", framework="unknown")
    stack_bad = lsd.ManagedLiveStack(
        bp_bad, tmp_path, task_id="async-bad", client=_as_docker_client(client)
    )
    with pytest.raises(ValueError, match="Unsupported stack blueprint language"):
        await stack_bad.start()
    assert stack_bad.started is False
    assert stack_bad._network is None


# ---------------------------------------------------------------------------
# 3. manager.py coverage
# ---------------------------------------------------------------------------


def test_manager_env_argv_output_digest_and_label_helpers() -> None:
    assert _is_blocked_env_key("AWS_REGION") is True
    assert _is_blocked_env_key("CUSTOM_TOKEN") is True
    assert _is_blocked_env_key("PYTHONPATH") is False

    with pytest.raises(ValueError, match="Invalid environment variable name"):
        _validate_exec_env({"BAD=NAME": "1"})
    with pytest.raises(ValueError, match="Invalid environment variable value"):
        _validate_exec_env({"OK_NAME": "bad\x00val"})

    with pytest.raises(ValueError, match="positive timeout"):
        _argv(["echo", "hi"], timeout=0.0, max_output_bytes=10)
    with pytest.raises(ValueError, match="nonempty command"):
        _argv(["echo", "a\x00b"], timeout=1.0, max_output_bytes=10)

    out = _Output(5)
    out.append(out.stdout, b"hello world")
    res = out.result(0, False)
    assert res.stdout == "hello" and res.truncated is True

    assert _short_image_id("abcdef0123456789") == "abcdef012345"
    assert _short_image_id("sha256:0123456789abcdef") == "sha256:0123456789ab"

    # _resolve_image_digest fallback paths
    class _BrokenImageContainer:
        @property
        def image(self) -> Any:
            raise DockerException("no image")

        attrs: dict[str, Any] = {"RepoDigests": ["repo@sha256:1234"]}

    assert _resolve_image_digest(cast(Any, _BrokenImageContainer())) == "repo@sha256:1234"

    class _ImgAttrsContainer:
        image = type(
            "Img", (), {"attrs": {"RepoDigests": ["img@sha256:abcd"]}, "id": "sha256:9999"}
        )()
        attrs: dict[str, Any] = {}

    assert _resolve_image_digest(cast(Any, _ImgAttrsContainer())) == "img@sha256:abcd"

    class _ImgIdContainer:
        image = type("Img", (), {"attrs": {}, "id": "sha256:0123456789abcdef"})()
        attrs: dict[str, Any] = {}

    assert _resolve_image_digest(cast(Any, _ImgIdContainer())) == "sha256:0123456789ab"

    class _AttrsImgContainer:
        image = None
        attrs: dict[str, Any] = {"Image": "sha256:fedcba9876543210"}

    assert _resolve_image_digest(cast(Any, _AttrsImgContainer())) == "sha256:fedcba987654"
    assert _resolve_image_digest(cast(Any, object())) is None

    # Timestamp, label, status, mount, and network ref helpers
    assert _parse_docker_timestamp("") is None
    assert _parse_docker_timestamp("not-a-timestamp") is None
    naive = _parse_docker_timestamp("2027-01-02T01:02:03.123456789")
    assert naive is not None and naive.tzinfo == UTC

    assert _is_managed_labels(["not-a-dict"]) is False
    assert _extract_task_id("not-a-dict") == ""
    assert _container_labels(type("C", (), {"attrs": {"Config": {"Labels": {"a": "1"}}}})()) == {
        "a": "1"
    }
    assert _container_labels(object()) == {}
    assert _volume_labels(type("V", (), {"labels": {"v": "2"}})()) == {"v": "2"}
    assert _volume_labels(object()) == {}
    assert _network_labels(object()) == {}
    assert _container_network_refs(object()) == (set(), set())

    assert (
        _container_status(type("C1", (), {"attrs": {"State": {"Status": "Paused"}}})()) == "paused"
    )
    assert _container_status(type("C2", (), {"attrs": {"State": {"Running": True}}})()) == "running"
    assert _container_status(type("C3", (), {"attrs": {"State": {"Running": False}}})()) == "exited"
    assert _container_status(object()) == ""
    assert _container_mount_names(object()) == set()


def test_manager_exit_code_drain_stream_and_iter_frames(monkeypatch: pytest.MonkeyPatch) -> None:
    sleeps = _patch_sleep_noop(monkeypatch)
    client = _FakeDockerClient()
    client.api.exec_inspect_states = [
        {"Running": True, "ExitCode": 0},
        {"Running": False, "ExitCode": 7},
    ]
    ctr = _FakeContainer("c1", "c1")
    ctr.client = client
    assert _exit_code(cast(Any, ctr), "exec-1") == 7
    assert sleeps == [0.01]

    # _drain_buffered_stream defensive branches
    assert _drain_buffered_stream(object()) == b""

    raw_bytes = io.BytesIO(b"hello")
    buf_reader = io.BufferedReader(raw_bytes)
    fake_stream_mismatch = type(
        "Stream",
        (),
        {
            "_response": type(
                "Resp",
                (),
                {"raw": type("Raw", (), {"_fp": type("Fp", (), {"fp": buf_reader})()})()},
            )(),
            "_sock": object(),
        },
    )()
    assert _drain_buffered_stream(fake_stream_mismatch) == b""

    class _NoTimeoutSock:
        pass

    class _SockHolder:
        closed = False

        def __init__(self, sock: Any) -> None:
            self._sock = sock

        def readable(self) -> bool:
            return True

        def readinto(self, _b: Any) -> int:
            return 0

    holder = _SockHolder(_NoTimeoutSock())
    buf2 = io.BufferedReader(cast(Any, holder))
    stream_no_methods = type(
        "Stream",
        (),
        {
            "_response": type(
                "Resp", (), {"raw": type("Raw", (), {"_fp": type("Fp", (), {"fp": buf2})()})()}
            )(),
            "_sock": holder._sock,
        },
    )()
    assert _drain_buffered_stream(stream_no_methods) == b""

    class _BlockingSock:
        def gettimeout(self) -> float:
            return 1.0

        def setblocking(self, flag: bool) -> None:
            _ = flag

        def settimeout(self, t: float) -> None:
            _ = t

    class _BlockingRaw:
        closed = False

        def __init__(self, sock: _BlockingSock) -> None:
            self._sock = sock

        def readinto(self, _b: Any) -> int:
            raise ssl.SSLWantReadError("would block")

        def readable(self) -> bool:
            return True

    bsock = _BlockingSock()
    braw = _BlockingRaw(bsock)
    buf3 = io.BufferedReader(cast(Any, braw))
    stream_blocking = type(
        "Stream",
        (),
        {
            "_response": type(
                "Resp", (), {"raw": type("Raw", (), {"_fp": type("Fp", (), {"fp": buf3})()})()}
            )(),
            "_sock": bsock,
        },
    )()
    assert _drain_buffered_stream(stream_blocking) == b""

    # _iter_exec_frames with prefetched + None reads + truncated payload EOF
    chunks = iter([None, _frame(STDERR, b"err")[2:], b""])
    monkeypatch.setattr(docker_socket, "read", lambda _s, _n: next(chunks, b""))
    prefetched = _frame(STDOUT, b"hi") + _frame(STDERR, b"err")[:2]
    frames = list(_iter_exec_frames(object(), prefetched=prefetched))
    assert frames == [(STDOUT, b"hi"), (STDERR, b"err")]

    # Empty stream after header payload truncation exits cleanly
    chunks2 = iter([None, b""])
    monkeypatch.setattr(docker_socket, "read", lambda _s, _n: next(chunks2, b""))
    partial = struct.pack(">BxxxL", STDOUT, 10) + b"abc"
    assert list(_iter_exec_frames(object(), prefetched=partial)) == [(STDOUT, b"abc")]


async def test_persistent_sandbox_shared_volume_errors_exec_and_work_io(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_sleep_noop(monkeypatch)
    vol_root = tmp_path / "ws_root"
    proj = vol_root / "subproj"
    proj.mkdir(parents=True)
    (proj / "a.py").write_text("x = 1\n", encoding="utf-8")

    # Mismatched workspace_volume / workspace_volume_root
    bad_spec = SandboxSpec(
        task_id="bad-wv", workspace_volume="shared-vol", workspace_volume_root=None
    )
    client = _FakeDockerClient()
    client.volumes.store["shared-vol"] = _FakeVolume("shared-vol")
    sb_bad = PersistentSandbox(bad_spec, client=_as_docker_client(client))
    with pytest.raises(ValueError, match="Configure both workspace_volume"):
        await sb_bad.start(proj)

    # subpath == '.' rejected
    dot_spec = SandboxSpec(
        task_id="dot-wv", workspace_volume="shared-vol", workspace_volume_root=vol_root
    )
    sb_dot = PersistentSandbox(dot_spec, client=_as_docker_client(client))
    with pytest.raises(ValueError, match="requires a project subdirectory"):
        await sb_dot.start(vol_root)

    # Daemon rejecting Subpath / ReadOnly triggers RuntimeError + _close rollback error logged
    client.containers.create_hook = lambda _kw, c: c.attrs["HostConfig"].__setitem__(
        "Mounts", [{"VolumeOptions": {"Subpath": "wrong"}, "ReadOnly": False}]
    )
    sb_rej = PersistentSandbox(dot_spec, client=_as_docker_client(client))
    with pytest.raises(RuntimeError, match="did not accept the read-only project subdirectory"):
        await sb_rej.start(proj)

    # Rollback when _close itself raises on first rollback inside _create()
    sb_roll = PersistentSandbox(dot_spec, client=_as_docker_client(client))
    close_calls = {"n": 0}

    def _close_first_fails() -> None:
        close_calls["n"] += 1
        if close_calls["n"] == 1:
            raise RuntimeError("close boom")

    monkeypatch.setattr(sb_roll, "_close", _close_first_fails)
    with pytest.raises(RuntimeError, match="did not accept"):
        await sb_roll.start(proj)
    assert close_calls["n"] == 2

    # Valid shared volume mount + properties + start idempotence + different root error
    def _valid_mount(kw: dict[str, Any], c: _FakeContainer) -> None:
        _ = kw
        c.attrs["HostConfig"]["Mounts"] = [
            {"VolumeOptions": {"Subpath": "subproj"}, "ReadOnly": True}
        ]
        c.image = type("Img", (), {"attrs": {"RepoDigests": ["sbx@sha256:abc"]}, "id": "id1"})()

    client.containers.create_hook = _valid_mount
    sb_ok = PersistentSandbox(dot_spec, client=_as_docker_client(client))
    assert sb_ok.image == sb_ok.spec.image
    assert sb_ok.network_mode == "none"

    file_target = tmp_path / "file.txt"
    file_target.write_text("f", encoding="utf-8")
    with pytest.raises(NotADirectoryError):
        await sb_ok.start(file_target)
    with pytest.raises(RuntimeError, match="Sandbox has not been started"):
        await sb_ok.exec(["echo", "x"])

    await sb_ok.start(proj)
    assert sb_ok.image_digest == "sbx@sha256:abc"
    await sb_ok.start(proj)  # idempotent same root
    other_dir = vol_root / "other"
    other_dir.mkdir()
    with pytest.raises(RuntimeError, match="already has a different workspace"):
        await sb_ok.start(other_dir)

    # Fast job.done() branch in PersistentSandbox.exec
    monkeypatch.setattr(
        PersistentSandbox,
        "_run",
        staticmethod(lambda *_a: 0),
    )
    fast_res = await sb_ok.exec(["true"])
    assert fast_res.exit_code == 0 and fast_res.timed_out is False

    # _work_io FileNotFoundError (status=3) and ValueError (other non-zero)
    class _FakeStream:
        def __init__(self, data: bytes) -> None:
            self._buf = io.BytesIO(data)
            self._sock = self

        def recv(self, n: int) -> bytes:
            return self._buf.read(n)

        def sendall(self, _data: bytes) -> None:
            return None

        def shutdown(self, _how: int) -> None:
            return None

        def close(self) -> None:
            return None

    monkeypatch.setattr(
        docker_socket,
        "read",
        lambda stream, count: cast(_FakeStream, stream).recv(count),
    )
    client.api.exec_start_handler = lambda _eid, _sock: _FakeStream(_frame(STDERR, b"missing"))
    client.api.exec_inspect_states = [{"Running": False, "ExitCode": 3}]
    with pytest.raises(FileNotFoundError):
        await sb_ok.read_work_file("missing.txt")

    client.api.exec_start_handler = lambda _eid, _sock: _FakeStream(_frame(STDERR, b"bad io"))
    client.api.exec_inspect_states = [{"Running": False, "ExitCode": 2}]
    with pytest.raises(ValueError, match="bad io"):
        await sb_ok.write_work_file("ok.txt", "data")

    await sb_ok.close()

    # _close handling volume NotFound / Exception and owned client.close Exception
    owned_client = _FakeDockerClient()
    owned_client.close_error = RuntimeError("close client fail")
    owned_client.volumes.get_error = NotFound("gone")
    sb_owned = PersistentSandbox(SandboxSpec(task_id="owned-close"))
    sb_owned._client = _as_docker_client(owned_client)
    sb_owned._owns_client = True
    sb_owned._ephemeral_volume_name = "vol-missing"
    sb_owned._close()
    assert sb_owned._client is None

    owned_client2 = _FakeDockerClient()
    owned_client2.volumes.get_error = RuntimeError("vol error")
    sb_owned2 = PersistentSandbox(SandboxSpec(task_id="owned-close-2"))
    sb_owned2._client = _as_docker_client(owned_client2)
    sb_owned2._owns_client = True
    sb_owned2._ephemeral_volume_name = "vol-err"
    sb_owned2._close()
    assert owned_client2.closed is True


async def test_sandbox_gc_counts_cleanup_temp_dirs_and_orphans(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # get_managed_sandbox_counts with owned client=None
    fake_client = _FakeDockerClient()
    c_managed = _FakeContainer(
        "c1", "c1", labels={"deepaudit.managed": "true", "deepaudit.task_id": "t1"}
    )
    v_managed = _FakeVolume("v1", labels={"deepaudit.managed": "true"})
    n_managed = _FakeNetwork("n1", "shadowlens-net-1", labels={"shadowlens.managed": "true"})
    fake_client.containers.list_handler = lambda _all, _f: [c_managed]
    fake_client.volumes.list_handler = lambda _f: [v_managed]
    fake_client.networks.list_handler = lambda _f: [n_managed]
    monkeypatch.setattr(sandbox_manager, "create_docker_client", lambda timeout=5: fake_client)

    counts = get_managed_sandbox_counts()
    assert counts == {"managed_containers": 1, "managed_volumes": 1, "managed_networks": 1}
    assert fake_client.closed is True

    # _cleanup_stale_temp_dirs edge cases
    monkeypatch.setattr(sandbox_manager, "_TEMP_CLEANUP_ROOT", tmp_path / "missing-root")
    assert _cleanup_stale_temp_dirs(10.0, time.time()) == (0, [])

    temp_root = tmp_path / "tmp-root"
    temp_root.mkdir()
    (temp_root / "deepaudit-file").write_text("x", encoding="utf-8")
    (temp_root / "deepaudit-link").symlink_to(temp_root)
    stale_dir = temp_root / "deepaudit-stale"
    stale_dir.mkdir()
    os.utime(stale_dir, (1.0, 1.0))
    monkeypatch.setattr(sandbox_manager, "_TEMP_CLEANUP_ROOT", temp_root)

    monkeypatch.setattr(
        shutil,
        "rmtree",
        lambda _p: (_ for _ in ()).throw(PermissionError("denied")),
    )
    removed_n, errs = _cleanup_stale_temp_dirs(10.0, 1000.0)
    assert removed_n == 0 and any("temp dir deepaudit-stale" in e for e in errs)
    monkeypatch.undo()

    # iterdir OSError branch
    monkeypatch.setattr(Path, "iterdir", lambda _self: (_ for _ in ()).throw(OSError("scan fail")))
    assert _cleanup_stale_temp_dirs(10.0, 1000.0) == (0, ["temp dir scan failed: scan fail"])
    monkeypatch.undo()

    # cleanup_managed_sandboxes negative max_age & Docker unavailable
    with pytest.raises(ValueError, match="nonnegative maximum age"):
        await cleanup_managed_sandboxes(-1.0)

    monkeypatch.setattr(
        sandbox_manager,
        "create_docker_client",
        lambda timeout=10: (_ for _ in ()).throw(DockerException("daemon down")),
    )
    down_res = await cleanup_managed_sandboxes(10.0, cleanup_temp_dirs=False)
    assert down_res["errors"] == ["Docker unavailable: daemon down"]

    # cleanup_managed_sandboxes error branches for containers, volumes, networks + owned client close
    now = datetime.now(UTC)
    old_iso = (now - timedelta(hours=5)).isoformat()
    fresh_iso = (now - timedelta(seconds=5)).isoformat()

    c_rm_fail = _FakeContainer(
        "c-fail",
        "c-fail",
        status="exited",
        labels={"deepaudit.managed": "true", "deepaudit.task_id": "dead"},
    )
    c_rm_fail.remove_error = RuntimeError("cannot rm ctr")
    c_unlabeled = _FakeContainer("c-unl", "c-unl", status="exited", labels={})

    v_unl = _FakeVolume("v-unl", labels={})
    v_nf = _FakeVolume(
        "v-nf",
        labels={"deepaudit.managed": "true", "deepaudit.ephemeral": "true"},
    )
    v_nf.remove_error = NotFound("gone")
    v_err = _FakeVolume(
        "v-err",
        labels={"deepaudit.managed": "true", "deepaudit.ephemeral": "true"},
    )
    v_err.remove_error = RuntimeError("vol locked")

    n_builtin = _FakeNetwork("nb", "bridge", labels={"shadowlens.managed": "true"})
    n_reload_nf = _FakeNetwork("n-rnf", "shadowlens-net-rnf", labels={"shadowlens.managed": "true"})
    n_reload_nf.reload_error = NotFound("gone")
    n_reload_err_unl = _FakeNetwork("n-reu", "shadowlens-net-reu", labels={})
    n_reload_err_unl.reload_error = RuntimeError("reload fail")
    n_fresh_skip = _FakeNetwork(
        "n-fresh",
        "shadowlens-net-fresh",
        labels={"shadowlens.managed": "true"},
        created=fresh_iso,
    )
    n_rm_nf = _FakeNetwork(
        "n-rmnf",
        "shadowlens-net-rmnf",
        labels={"shadowlens.managed": "true"},
        created=old_iso,
    )
    n_rm_nf.remove_error = NotFound("gone")
    n_rm_err = _FakeNetwork(
        "n-rmerr",
        "shadowlens-net-rmerr",
        labels={"shadowlens.managed": "true"},
        created=old_iso,
    )
    n_rm_err.remove_error = RuntimeError("net busy")

    gc_client = _FakeDockerClient()

    def _gc_containers(all: bool = False, filters: dict[str, Any] | None = None) -> list[Any]:
        _ = all
        f = filters or {}
        if f.get("status") == "running":
            return []
        if f.get("label") == "deepaudit.managed=true":
            return [c_rm_fail, c_unlabeled]
        return []

    gc_client.containers.list_handler = _gc_containers
    gc_client.volumes.list_handler = lambda _f: [v_unl, v_nf, v_err]
    gc_client.networks.list_handler = lambda _f: [
        n_builtin,
        n_reload_nf,
        n_reload_err_unl,
        n_fresh_skip,
        n_rm_nf,
        n_rm_err,
    ]
    monkeypatch.setattr(sandbox_manager, "create_docker_client", lambda timeout=10: gc_client)
    res_gc = await cleanup_managed_sandboxes(7200.0, remove_stopped=False, cleanup_temp_dirs=False)
    assert gc_client.closed is True
    assert any("volume v-err: vol locked" in e for e in res_gc["errors"])
    assert any("network shadowlens-net-rmerr: net busy" in e for e in res_gc["errors"])

    # Also cover remove_stopped=True container rm error + volumes.list / networks.list raising
    gc_client2 = _FakeDockerClient()
    gc_client2.containers.list_handler = _gc_containers
    gc_client2.volumes.list_handler = lambda _f: (_ for _ in ()).throw(
        RuntimeError("vol list fail")
    )
    gc_client2.networks.list_handler = lambda _f: (_ for _ in ()).throw(
        RuntimeError("net list fail")
    )
    res_gc2 = await cleanup_managed_sandboxes(
        7200.0, client=_as_docker_client(gc_client2), remove_stopped=True, cleanup_temp_dirs=False
    )
    assert any("container c-fail: cannot rm ctr" in e for e in res_gc2["errors"])
    assert any("list managed volumes: vol list fail" in e for e in res_gc2["errors"])
    assert any("list managed networks: net list fail" in e for e in res_gc2["errors"])

    # cleanup_orphaned_containers negative age + owned client close
    with pytest.raises(ValueError, match="nonnegative maximum age"):
        await cleanup_orphaned_containers(-5.0)

    orphan_client = _FakeDockerClient()
    old_c = _FakeContainer(
        "old-1",
        "old-1",
        labels={"deepaudit.managed": "true", "deepaudit.task_id": "dead"},
        attrs={"Created": old_iso},
    )
    orphan_client.containers.list_handler = lambda _all, _f: [old_c]
    monkeypatch.setattr(sandbox_manager, "create_docker_client", lambda: orphan_client)
    assert await cleanup_orphaned_containers(60.0) == 1
    assert old_c.removed is True and orphan_client.closed is True


async def test_local_process_sandbox_edge_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(LocalProcessSandbox(), SandboxProtocol)
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "hello.txt").write_text("hi", encoding="utf-8")
    file_only = tmp_path / "plain.txt"
    file_only.write_text("x", encoding="utf-8")

    sb = LocalProcessSandbox()
    with pytest.raises(RuntimeError, match="Sandbox has not been started"):
        await sb.exec(["true"])
    with pytest.raises(NotADirectoryError):
        await sb.start(file_only)

    # Cancelled during start() prepare cleans up temp dir
    sb_cancel = LocalProcessSandbox()
    monkeypatch.setattr(
        sandbox_manager,
        "project_archive",
        lambda *_a, **_kw: (_ for _ in ()).throw(asyncio.CancelledError()),
    )
    with pytest.raises(asyncio.CancelledError):
        await sb_cancel.start(proj)
    assert sb_cancel._temp is None
    monkeypatch.undo()

    await sb.start(proj)
    await sb.start(proj)  # idempotent same root
    other = tmp_path / "other"
    other.mkdir()
    with pytest.raises(RuntimeError, match="already has a different workspace"):
        await sb.start(other)
    with pytest.raises(ValueError, match="under /workspace or /work"):
        await sb.exec(["pwd"], workdir="/etc")

    # Cancelled exec kills subprocess & re-raises CancelledError
    async def _raise_cancel(coro: Any, *_a: Any, **_kw: Any) -> Any:
        if hasattr(coro, "close"):
            coro.close()
        raise asyncio.CancelledError()

    # Create a real short subprocess tracked in _processes and cancel via wait_for
    orig_wait_for = asyncio.wait_for
    monkeypatch.setattr(asyncio, "wait_for", _raise_cancel)
    with pytest.raises(asyncio.CancelledError):
        await sb.exec(["sleep", "30"])
    monkeypatch.setattr(asyncio, "wait_for", orig_wait_for)

    # Lingering process in _processes is killed by close()
    proc = await asyncio.create_subprocess_exec("sleep", "30", start_new_session=True)
    sb._processes.add(proc)
    await sb.close()
    assert proc.returncode is not None


# ---------------------------------------------------------------------------
# 4. verifier_live_session.py coverage
# ---------------------------------------------------------------------------


def test_verifier_live_session_discovery_helpers_and_edge_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # _iter_candidate_files: depth cap, non-matching ext, _MAX_SCAN_FILES, symlink, oversize, stat OSError
    deep = tmp_path / "a" / "b" / "c" / "d" / "e"
    deep.mkdir(parents=True)
    (deep / "too_deep.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "readme.md").write_text("# hi\n", encoding="utf-8")
    (tmp_path / "real.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "link.py").symlink_to(tmp_path / "real.py")
    (tmp_path / "big.py").write_text("x = " + "1" * 100 + "\n", encoding="utf-8")

    monkeypatch.setattr(vls, "_MAX_FILE_BYTES", 50)
    files = _iter_candidate_files(tmp_path, frozenset({".py"}))
    assert [rel for _p, rel in files] == ["real.py"]

    cap_dir = tmp_path / "cap_dir"
    cap_dir.mkdir()
    (cap_dir / "one.py").write_text("x = 1\n", encoding="utf-8")
    (cap_dir / "two.py").write_text("y = 2\n", encoding="utf-8")
    monkeypatch.setattr(vls, "_MAX_SCAN_FILES", 1)
    assert len(_iter_candidate_files(cap_dir, frozenset({".py"}))) == 1
    monkeypatch.undo()

    # _dedup_routes and _build_health_paths
    assert _dedup_routes(["no-slash", "/a", "/a", "/b", "/c"], limit=2) == ("/a", "/b")
    assert _build_health_paths(("/health", "/"), ("/readyz", "/health")) == (
        "/readyz",
        "/health",
        "/",
    )

    # _module_expr_for_python, _python_call_name, _has_main_guard
    pkg_root = tmp_path / "py_mod"
    (pkg_root / "svc").mkdir(parents=True)
    (pkg_root / "svc" / "helper.py").write_text("X = 1\n", encoding="utf-8")
    src_pkg_import = "import svc.helper\nfrom svc import helper\n"
    mod, app_dir = _module_expr_for_python(pkg_root, "svc/app.py", ast.parse(src_pkg_import))
    assert (mod, app_dir) == ("svc.app", None)

    src_bare = "import helper\nfrom helper import X\n"
    mod2, app_dir2 = _module_expr_for_python(pkg_root, "svc/app.py", ast.parse(src_bare))
    assert (mod2, app_dir2) == ("app", "svc")

    call_attr = ast.parse("fa.FastAPI()").body[0]
    assert isinstance(call_attr, ast.Expr) and isinstance(call_attr.value, ast.Call)
    assert _python_call_name(call_attr.value.func, {"fa": "fastapi"}) == "fastapi.FastAPI"
    call_other = ast.parse("factory()()").body[0]
    assert isinstance(call_other, ast.Expr) and isinstance(call_other.value, ast.Call)
    assert _python_call_name(call_other.value.func, {}) is None

    assert _has_main_guard(ast.parse("if __name__ == '__main__':\n    pass\n")) is True
    assert _has_main_guard(ast.parse("x = 1\n")) is False

    # Starlette annotated assign + Flask in subdir without __init__.py + SyntaxError file
    py_repo = tmp_path / "star_repo"
    (py_repo / "sub").mkdir(parents=True)
    (py_repo / "broken.py").write_text("def bad(:\n", encoding="utf-8")
    (py_repo / "sub" / "app.py").write_text(
        "from starlette.applications import Starlette\n"
        "def dec(fn): return fn\n"
        "@dec\n"
        "def helper(): pass\n"
        "app: Starlette = Starlette()\n"
        "if __name__ == '__main__':\n"
        "    pass\n",
        encoding="utf-8",
    )
    star_spec = detect_runnable_http_app(py_repo, port=18500)
    assert star_spec is not None and star_spec.framework == "starlette"

    flask_repo = tmp_path / "flask_subdir"
    (flask_repo / "web").mkdir(parents=True)
    (flask_repo / "web" / "db.py").write_text("X = 1\n", encoding="utf-8")
    (flask_repo / "web" / "srv.py").write_text(
        "from flask import Flask\nimport db\napp = Flask(__name__)\n",
        encoding="utf-8",
    )
    flask_spec = detect_runnable_http_app(flask_repo, port=18501)
    assert flask_spec is not None and flask_spec.framework == "flask"
    assert "cd web && flask --app srv:app run" in flask_spec.start_command

    # _read_package_json_main + JS/Go OSError / non-HTTP filtering
    node_repo = tmp_path / "node_bad"
    node_repo.mkdir()
    (node_repo / "package.json").write_text("{bad json", encoding="utf-8")
    assert _read_package_json_main(node_repo) is None
    (node_repo / "package.json").write_text('{"main":"./src/srv.js"}', encoding="utf-8")
    assert _read_package_json_main(node_repo) == "src/srv.js"
    (node_repo / "package.json").write_text('{"name":"x"}', encoding="utf-8")
    assert _read_package_json_main(node_repo) is None

    go_repo = tmp_path / "go_lib"
    go_repo.mkdir()
    (go_repo / "lib.go").write_text("package lib\nfunc Foo() {}\n", encoding="utf-8")
    (go_repo / "cli.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
    assert detect_runnable_http_app(go_repo) is None

    assert detect_runnable_http_app(tmp_path / "nonexistent") is None
    with pytest.raises(ValueError, match="Invalid port"):
        detect_runnable_http_app(tmp_path, port=70000)


def test_verifier_live_session_async_unpack_pid_and_session_edges(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sleeps = _patch_sleep_noop(monkeypatch)

    async def _coro() -> str:
        return "awaited"

    assert _run_awaitable_if_needed(_coro()) == "awaited"

    async def _in_loop() -> str:
        return str(_run_awaitable_if_needed(_coro()))

    assert asyncio.run(_in_loop()) == "awaited"

    assert _unpack_exec_result({"exit_code": 2, "stdout": "o", "stderr": "e"}) == (2, "o", "e")
    assert _unpack_exec_result((3, "a", "b")) == (3, "a", "b")

    # _pid_cmdline_tokens edge branches
    bad_q = RunnableAppSpec("fastapi", "python", "app.py", 'uvicorn "unclosed --port 8080', 8080)
    assert _pid_cmdline_tokens(bad_q)[0] == "8080"
    go_s = RunnableAppSpec("gin", "go", "main.go", "PORT=8080 go run ./cmd", 8080)
    assert _pid_cmdline_tokens(go_s) == ("8080", "go run")
    single_s = RunnableAppSpec("custom", "python", "app.py", "./server --port 8080", 8080)
    assert _pid_cmdline_tokens(single_s) == ("8080", "./server")
    empty_s = RunnableAppSpec("custom", "python", "app.py", "--port 8080", 8080)
    assert _pid_cmdline_tokens(empty_s) == ("8080", "app.py")

    # SharedVerifierAppSession edge cases
    spec = RunnableAppSpec("fastapi", "python", "app.py", "uvicorn app:app --port 18080", 18080)

    # 1. Invalid port & already ready
    class _StubBox:
        def __init__(self, handler: Callable[[str, float | None], Any]) -> None:
            self._handler = handler

        def exec(self, cmd: str, timeout: float | None = None) -> Any:
            return self._handler(cmd, timeout)

    bad_port_spec = RunnableAppSpec("fastapi", "python", "app.py", "uvicorn app:app", 0)
    s_bad_port = SharedVerifierAppSession(_StubBox(lambda _c, _t: (0, "", "")), bad_port_spec)
    assert s_bad_port.start() is False and "Invalid port" in (s_bad_port.error or "")

    s_ready = SharedVerifierAppSession(_StubBox(lambda _c, _t: (0, "", "")), spec)
    s_ready.ready = True
    assert s_ready.start() is True

    # 2. _read_log_tail exception tolerance + nohup non-zero exit
    def _fail_launch_handler(cmd: str, _t: float | None) -> tuple[int, str, str]:
        if "nohup" in cmd:
            return (1, "", "bind failed")
        raise RuntimeError("tail failed")

    s_nohup_fail = SharedVerifierAppSession(_StubBox(_fail_launch_handler), spec)
    assert s_nohup_fail.start() is False
    assert "App launch exited with 1: bind failed" in (s_nohup_fail.error or "")
    assert s_nohup_fail.startup_log_tail == ""

    # 3. 4xx readiness & polling exhaustion + context manager
    s_404 = SharedVerifierAppSession(
        _StubBox(
            lambda cmd, _t: (
                (0, "111\n", "")
                if "nohup" in cmd
                else ((0, "404", "") if "curl" in cmd else (0, "", ""))
            )
        ),
        spec,
        max_poll_attempts=2,
        poll_interval_seconds=0.1,
    )
    with s_404 as active:
        assert active.ready is True
    assert s_404._started if hasattr(s_404, "_started") else not s_404.ready

    # Poll timeout with last_status=503
    s_503 = SharedVerifierAppSession(
        _StubBox(
            lambda cmd, _t: (
                (0, "222\n", "")
                if "nohup" in cmd
                else ((0, "503", "") if "curl" in cmd else (0, "", ""))
            )
        ),
        spec,
        max_poll_attempts=2,
        poll_interval_seconds=0.05,
    )
    assert s_503.start() is False
    assert "last status=503" in (s_503.error or "")
    assert 0.05 in sleeps

    # Probe raising exception stops cleanly
    def _probe_boom(cmd: str, _t: float | None) -> tuple[int, str, str]:
        if "nohup" in cmd:
            return (0, "333\n", "")
        if "curl" in cmd:
            raise OSError("probe transport closed")
        return (0, "", "")

    s_probe_err = SharedVerifierAppSession(_StubBox(_probe_boom), spec)
    assert s_probe_err.start() is False
    assert "Health probe failed" in (s_probe_err.error or "")

    # 4. exec_detached error & PID poll retry branches
    class _DetachedFailBox:
        def __init__(
            self,
            exec_fn: Callable[[str, float | None], Any],
            det_fn: Callable[..., str],
        ) -> None:
            self._exec_fn = exec_fn
            self._det_fn = det_fn

        def exec(self, cmd: str, timeout: float | None = None) -> Any:
            return self._exec_fn(cmd, timeout)

        def exec_detached(
            self, cmd: str, *, workdir: str = "/workspace", env: dict[str, str] | None = None
        ) -> str:
            return self._det_fn(cmd, workdir=workdir, env=env)

    s_det_setup_exc = SharedVerifierAppSession(
        _DetachedFailBox(
            lambda _c, _t: (_ for _ in ()).throw(RuntimeError("exec err")), lambda *_a, **_k: "1"
        ),
        spec,
    )
    assert s_det_setup_exc.start() is False and "Failed to launch live app" in (
        s_det_setup_exc.error or ""
    )

    s_det_setup_fail = SharedVerifierAppSession(
        _DetachedFailBox(
            lambda cmd, _t: (2, "", "perm denied") if "umask" in cmd else (0, "", ""),
            lambda *_a, **_k: "1",
        ),
        spec,
    )
    assert s_det_setup_fail.start() is False and "exited with 2" in (s_det_setup_fail.error or "")

    s_det_launch_exc = SharedVerifierAppSession(
        _DetachedFailBox(
            lambda _c, _t: (0, "", ""),
            lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("det fail")),
        ),
        spec,
    )
    assert s_det_launch_exc.start() is False and "det fail" in (s_det_launch_exc.error or "")

    # PID poll sleeps once then reads PID error & breaks, then health succeeds
    cat_calls = {"n": 0}

    def _pid_retry_exec(cmd: str, _t: float | None) -> tuple[int, str, str]:
        if "cat " in cmd and "kill -TERM" not in cmd:
            cat_calls["n"] += 1
            if cat_calls["n"] == 1:
                return (0, "", "")
            raise RuntimeError("cat error")
        if "curl" in cmd:
            return (0, "200", "")
        return (0, "", "")

    s_pid_retry = SharedVerifierAppSession(
        _DetachedFailBox(_pid_retry_exec, lambda *_a, **_k: "det-id"),
        spec,
        max_poll_attempts=1,
        poll_interval_seconds=0.0,
    )
    assert s_pid_retry.start() is True
    assert 0.1 in sleeps


def test_build_burp_and_curl_evidence_edge_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    # Token userinfo redacted while parser-differential '@' URL is preserved
    ev_tok = build_burp_and_curl_evidence(
        "POST",
        "https://x-access-token:secret123@github.com/org/repo",
        headers={"Authorization": "Bearer secret_tok\r\n", "X-Custom": "ok"},
        body='{"url": "http://admin@evil.local"}',
        status_code=None,
        response_excerpt="resp body token=ghp_abc123456",
    )
    assert "secret123" not in ev_tok["curl_command"]
    assert "http://admin@evil.local" in ev_tok["burp_request"]
    assert ev_tok["burp_response"] == "resp body token=[REDACTED]"

    # _split_url_for_http ValueError regex fallback and relative URL fallback
    assert _split_url_for_http("https://[invalid-ipv6/api/v1?x=1#frag") == (
        "/api/v1?x=1",
        "[invalid-ipv6",
    )
    assert _split_url_for_http("not-a-url") == ("not-a-url", "")
    assert _split_url_for_http("http://") == ("http://", "")

    # _redact_header_pair colonless fallback when redact_secrets removes ':'
    monkeypatch.setattr(
        vls, "redact_secrets", lambda s: s.replace(":", "") if "stripcolon" in s else s
    )
    assert _redact_header_pair("X-Test", "stripcolon") == ("X-Test", "stripcolon")


def test_real_open_os_error_branch_in_iter_candidate_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n", encoding="utf-8"
    )
    orig_read_text = Path.read_text

    def _err_read(self: Path, *args: Any, **kwargs: Any) -> str:
        if self.name == "app.py":
            raise OSError("unreadable")
        return orig_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", _err_read)
    assert detect_runnable_http_app(tmp_path) is None

    (tmp_path / "app.js").write_text("const express = require('express');\n", encoding="utf-8")
    (tmp_path / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")

    def _err_all(self: Path, *args: Any, **kwargs: Any) -> str:
        if self.suffix in {".py", ".js", ".go"}:
            raise OSError("unreadable")
        return orig_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", _err_all)
    assert detect_runnable_http_app(tmp_path) is None

    # stat OSError in _iter_candidate_files
    orig_stat = Path.stat

    def _err_stat(self: Path, *args: Any, **kwargs: Any) -> os.stat_result:
        if self.name == "app.py":
            raise OSError("stat failed")
        return orig_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", _err_stat)
    assert _iter_candidate_files(tmp_path, frozenset({".py"})) == []


def test_container_lifecycle_cache_retries_mirrors_and_full_language_stacks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sleeps = _patch_sleep_noop(monkeypatch)
    repo = tmp_path / "poly"
    repo.mkdir()
    (repo / "pom.xml").write_text("<project/>", encoding="utf-8")
    (repo / "requirements.txt").write_text("flask\n", encoding="utf-8")
    (repo / "app.py").write_text(
        "from flask import Flask\napp = Flask(__name__)\n", encoding="utf-8"
    )
    (repo / "go.mod").write_text("module demo\n", encoding="utf-8")
    (repo / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
    (repo / "package.json").write_text('{"dependencies":{"express":"4.19.2"}}', encoding="utf-8")
    (repo / "index.js").write_text("console.log('hi');\n", encoding="utf-8")
    (repo / "index.php").write_text("<?php echo 1;\n", encoding="utf-8")

    # Runtime override notes fallback without framework_truth
    bp_ovr = StackBlueprint(
        language="java",
        framework="spring_boot",
        runtime_jvm_args=["-Dfoo=bar"],
        runtime_env_overrides={"ENV_A": "1"},
        needs_mysql=True,
    )
    client = _setup_live_stack_client()
    for prewarm in (
        PREWARM_BASE_M2_VOLUME,
        PREWARM_BASE_PIP_VOLUME,
        PREWARM_BASE_GO_VOLUME,
        PREWARM_BASE_NPM_VOLUME,
    ):
        client.volumes.store[prewarm] = _FakeVolume(
            prewarm, labels={"shadowlens.prewarm_base": "true"}
        )

    s_ovr = lsd.ManagedLiveStack(
        bp_ovr,
        repo,
        task_id="task-ovr",
        client=_as_docker_client(client),
        allow_dependency_cache=True,
    )
    assert "Applied isolated test-runtime overrides" in s_ovr._runtime_override_notes[0]
    assert s_ovr._managed_m2_cache_volume_name().startswith(f"{MANAGED_M2_CACHE_VOLUME}-")
    assert s_ovr._managed_py_deps_volume_name().startswith(f"{MANAGED_PY_DEPS_VOLUME}-")
    assert s_ovr._managed_go_deps_volume_name().startswith(f"{MANAGED_GO_DEPS_VOLUME}-")
    assert s_ovr._ensure_managed_m2_cache_volume(_as_docker_client(client)).startswith(
        MANAGED_M2_CACHE_VOLUME
    )
    assert s_ovr._ensure_managed_m2_cache_volume(_as_docker_client(client)).startswith(
        MANAGED_M2_CACHE_VOLUME
    )

    # _create_hardened_container alias reconnect when already on internal network & _upload_project_source failure
    net = s_ovr._create_internal_network(_as_docker_client(client))
    client.containers.create_hook = lambda _kw, ctr: ctr.attrs["NetworkSettings"][
        "Networks"
    ].__setitem__(net.name, {"NetworkID": net.id})
    c_reconn = s_ovr._create_hardened_container(
        _as_docker_client(client), role="probe-x", image="img", command=["id"], alias="alias-x"
    )
    assert net.name in c_reconn.attrs["NetworkSettings"]["Networks"]
    c_reconn.put_archive_results.append(False)
    with pytest.raises(RuntimeError, match="Docker failed to upload project archive"):
        s_ovr._upload_project_source(c_reconn)
    client.containers.create_hook = None
    s_ovr._close_sync()

    # Maven transient retry -> success with mirror settings & prewarm + [ERROR] failure formatting
    monkeypatch.setenv("SHADOWLENS_MAVEN_MIRROR_URL", "https://maven.example.com/repo")
    c_mvn = _setup_live_stack_client()
    for prewarm in (PREWARM_BASE_M2_VOLUME,):
        c_mvn.volumes.store[prewarm] = _FakeVolume(
            prewarm, labels={"shadowlens.prewarm_base": "true"}
        )
    mvn_attempts = {"n": 0}
    orig_mvn_hook = c_mvn.containers.create_hook

    def _mvn_hook(kw: dict[str, Any], ctr: _FakeContainer) -> None:
        if orig_mvn_hook is not None:
            orig_mvn_hook(kw, ctr)
        if (kw.get("labels") or {}).get("shadowlens.role") == "maven-build":
            mvn_attempts["n"] += 1
            if mvn_attempts["n"] == 1:
                ctr.wait_results = [{"StatusCode": 1}]
                ctr.logs_bytes = b"Temporary failure in name resolution"
            else:
                ctr.wait_results = [{"StatusCode": 0}]

    c_mvn.containers.create_hook = _mvn_hook
    s_mvn = lsd.ManagedLiveStack(
        bp_ovr,
        repo,
        task_id="task-mvn-retry",
        client=_as_docker_client(c_mvn),
        allow_dependency_cache=True,
    )
    s_mvn._start_sync()
    assert mvn_attempts["n"] == 2 and 2.0 in sleeps
    assert "jdbc:mysql://mysql:3306/" in " ".join(s_mvn._app_container.kwargs["command"])
    s_mvn._close_sync()

    # Maven permanent failure formatting with [ERROR] and without [ERROR]
    for log_bytes in (
        b"[ERROR] Failed to execute goal\nCaused by: Boom\nmore tail\n",
        b"generic build error line\n",
    ):
        c_mfail = _setup_live_stack_client(probe_outputs={"maven-build": (1, log_bytes)})
        s_mfail = lsd.ManagedLiveStack(
            bp_ovr, repo, task_id="task-mfail", client=_as_docker_client(c_mfail)
        )
        out_v = s_mfail._create_ephemeral_volume(_as_docker_client(c_mfail), "out")
        with pytest.raises(RuntimeError, match="Maven build failed"):
            s_mfail._build_maven_jar_into_volume(_as_docker_client(c_mfail), out_v)
        s_mfail._close_sync()

    # Java embedded SQL session seed injection
    (repo / "src" / "main" / "resources").mkdir(parents=True)
    (repo / "src" / "main" / "resources" / "application.yml").write_text(
        "ops:\n  session:\n    header-name: X-Tok\n", encoding="utf-8"
    )
    (repo / "src" / "main" / "resources" / "schema.sql").write_text(
        "CREATE TABLE users (id INT PRIMARY KEY, username VARCHAR(32), role VARCHAR(32));\n"
        "CREATE TABLE user_session (token VARCHAR(64) PRIMARY KEY, user_id INT, expires_at TIMESTAMP);\n",
        encoding="utf-8",
    )
    (repo / "src" / "main" / "resources" / "data.sql").write_text(
        "INSERT INTO users (id, username, role) VALUES (1, 'admin', 'ADMIN');\n",
        encoding="utf-8",
    )
    jar = tmp_path / "demo.jar"
    jar.write_bytes(b"PK\x03\x04jar")
    bp_emb = StackBlueprint(language="java", framework="spring_boot")
    c_emb = _setup_live_stack_client()
    s_emb = lsd.ManagedLiveStack(
        bp_emb, repo, task_id="task-emb-sql", client=_as_docker_client(c_emb), prebuilt_jar_path=jar
    )
    s_emb._create_internal_network(_as_docker_client(c_emb))
    app_emb = s_emb._start_java_app(_as_docker_client(c_emb))
    assert "SHADOWLENS_SESSION_SEED_B64" in app_emb.kwargs["environment"]
    assert "Preseeded" in s_emb.runtime_notes
    s_emb._close_sync()

    # Python prewarm + pip mirror + transient retry + _start_python_app mounting deps_vol
    monkeypatch.setenv("SHADOWLENS_PIP_INDEX_URL", "https://pypi.example.com/simple")
    c_py = _setup_live_stack_client()
    c_py.volumes.store[PREWARM_BASE_PIP_VOLUME] = _FakeVolume(
        PREWARM_BASE_PIP_VOLUME, labels={"shadowlens.prewarm_base": "true"}
    )
    pip_attempts = {"n": 0}
    orig_py_hook = c_py.containers.create_hook

    def _py_hook(kw: dict[str, Any], ctr: _FakeContainer) -> None:
        if orig_py_hook is not None:
            orig_py_hook(kw, ctr)
        role = (kw.get("labels") or {}).get("shadowlens.role")
        if role == "py-probe":
            ctr.exec_run_handler = lambda _cmd, _kw: _FakeExecResult(0, b'["flask"]\n')
            ctr.logs_bytes = b'["flask"]\n'
        elif role == "py-deps-build":
            pip_attempts["n"] += 1
            if pip_attempts["n"] == 1:
                ctr.wait_results = [{"StatusCode": 1}]
                ctr.logs_bytes = b"502 Bad Gateway"
            else:
                ctr.wait_results = [{"StatusCode": 0}]

    c_py.containers.create_hook = _py_hook
    bp_py = StackBlueprint(language="python", framework="flask")
    s_py = lsd.ManagedLiveStack(
        bp_py,
        repo,
        task_id="task-py-retry",
        client=_as_docker_client(c_py),
        allow_dependency_cache=True,
    )
    s_py._start_sync()
    assert pip_attempts["n"] == 2
    assert "/deps/pkg" in s_py._app_container.kwargs["environment"]["PYTHONPATH"]
    assert "Mounted task-scoped Python dependencies" in s_py.runtime_notes
    s_py._close_sync()

    # Go missing CGO compiler + transient retry + without external requires
    c_nocgo = _setup_live_stack_client(
        probe_outputs={"go-cgo-probe-0": (1, b""), "go-cgo-probe-1": (1, b"")}
    )
    s_nocgo = lsd.ManagedLiveStack(
        StackBlueprint(language="go", framework="gin"),
        repo,
        task_id="task-nocgo",
        client=_as_docker_client(c_nocgo),
    )
    with pytest.raises(StackDependencyError, match="missing_cgo_compiler"):
        s_nocgo._build_go_binary_into_volume(
            _as_docker_client(c_nocgo),
            build_image=DEFAULT_JVM_GO_SANDBOX_IMAGE,
            main_pkg=".",
            requires_cgo=True,
        )

    c_goretry = _setup_live_stack_client()
    c_goretry.volumes.store[PREWARM_BASE_GO_VOLUME] = _FakeVolume(
        PREWARM_BASE_GO_VOLUME, labels={"shadowlens.prewarm_base": "true"}
    )
    go_attempts = {"n": 0}

    def _go_hook(kw: dict[str, Any], ctr: _FakeContainer) -> None:
        if (kw.get("labels") or {}).get("shadowlens.role") == "go-build":
            go_attempts["n"] += 1
            if go_attempts["n"] == 1:
                ctr.wait_results = [{"StatusCode": 1}]
                ctr.logs_bytes = b"TLS handshake timeout"
            else:
                ctr.wait_results = [{"StatusCode": 0}]

    c_goretry.containers.create_hook = _go_hook
    s_goretry = lsd.ManagedLiveStack(
        StackBlueprint(language="go", framework="gin"),
        repo,
        task_id="task-go-retry",
        client=_as_docker_client(c_goretry),
        allow_dependency_cache=True,
    )
    s_goretry._build_go_binary_into_volume(
        _as_docker_client(c_goretry),
        build_image=DEFAULT_JVM_GO_SANDBOX_IMAGE,
        main_pkg=".",
        requires_cgo=False,
    )
    assert go_attempts["n"] == 2

    # _start_sync with Go (no external requires)
    s_go_simple = lsd.ManagedLiveStack(
        StackBlueprint(language="go", framework="gin"),
        repo,
        task_id="task-go-simple",
        client=_as_docker_client(_setup_live_stack_client()),
    )
    s_go_simple._start_sync()
    assert s_go_simple.started is True
    s_go_simple._close_sync()

    # Node missing npm image + transient retry + npm_install_failed
    c_nonpm = _setup_live_stack_client(probe_outputs={f"npm-probe-{i}": (1, b"") for i in range(6)})
    s_nonpm = lsd.ManagedLiveStack(
        StackBlueprint(language="node", framework="express"),
        repo,
        task_id="task-nonpm",
        client=_as_docker_client(c_nonpm),
    )
    with pytest.raises(StackDependencyError, match="missing_npm_in_sandbox_image"):
        s_nonpm._start_node_app(_as_docker_client(c_nonpm))

    monkeypatch.setenv("SHADOWLENS_NPM_REGISTRY", "https://npm.example.com")
    c_nretry = _setup_live_stack_client()
    c_nretry.volumes.store[PREWARM_BASE_NPM_VOLUME] = _FakeVolume(
        PREWARM_BASE_NPM_VOLUME, labels={"shadowlens.prewarm_base": "true"}
    )
    npm_attempts = {"n": 0}

    def _npm_hook(kw: dict[str, Any], ctr: _FakeContainer) -> None:
        if (kw.get("labels") or {}).get("shadowlens.role") == "node-deps-build":
            npm_attempts["n"] += 1
            if npm_attempts["n"] == 1:
                ctr.wait_results = [{"StatusCode": 1}]
                ctr.logs_bytes = b"EAI_AGAIN"
            else:
                ctr.wait_results = [{"StatusCode": 0}]

    c_nretry.containers.create_hook = _npm_hook
    s_nretry = lsd.ManagedLiveStack(
        StackBlueprint(language="node", framework="express"),
        repo,
        task_id="task-npm-retry",
        client=_as_docker_client(c_nretry),
        allow_dependency_cache=True,
    )
    assert s_nretry._build_node_deps_into_volume(
        _as_docker_client(c_nretry), npm_image=DEFAULT_BASE_SANDBOX_IMAGE, has_lockfile=False
    )
    assert npm_attempts["n"] == 2

    c_nfail = _setup_live_stack_client(probe_outputs={"node-deps-build": (1, b"ERESOLVE failed")})
    with pytest.raises(StackDependencyError, match="npm_install_failed"):
        s_nretry._build_node_deps_into_volume(
            _as_docker_client(c_nfail), npm_image=DEFAULT_BASE_SANDBOX_IMAGE, has_lockfile=False
        )
    s_nretry._close_sync()

    # PHP with needs_redis and needs_mysql
    c_php = _setup_live_stack_client()
    s_php = lsd.ManagedLiveStack(
        StackBlueprint(language="php", framework="laravel", needs_redis=True, needs_mysql=True),
        repo,
        task_id="task-php-db",
        client=_as_docker_client(c_php),
    )
    s_php._create_internal_network(_as_docker_client(c_php))
    php_app = s_php._start_php_app(_as_docker_client(c_php))
    assert php_app.kwargs["environment"]["REDIS_HOST"] == "redis"
    assert php_app.kwargs["environment"]["MYSQL_HOST"] == "mysql"
    s_php._close_sync()


async def test_manager_lifecycle_exec_work_io_and_gc_happy_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_sleep_noop(monkeypatch)
    assert _is_blocked_env_key("SECRET_KEY") is True
    assert _validate_exec_env({"SAFE_VAR": "ok"}) == {"SAFE_VAR": "ok"}

    proj = tmp_path / "sb_proj"
    proj.mkdir()
    (proj / "main.py").write_text("print('hi')\n", encoding="utf-8")

    # 1. PersistentSandbox __aenter__/__aexit__, ephemeral volume, exec, write/read work file, _close container remove error
    client = _FakeDockerClient()
    frame_bytes = _frame(STDOUT, b"out-data") + _frame(STDERR, b"err-data")

    class _StreamWithSock:
        def __init__(self, payload: bytes) -> None:
            self._buf = io.BytesIO(payload)
            self._sock = self
            self.written: list[bytes] = []

        def recv(self, n: int) -> bytes:
            return self._buf.read(n)

        def sendall(self, data: bytes) -> None:
            self.written.append(data)

        def shutdown(self, _how: int) -> None:
            return None

        def close(self) -> None:
            return None

    monkeypatch.setattr(
        docker_socket,
        "read",
        lambda stream, count: cast(_StreamWithSock, stream).recv(count),
    )

    def _exec_start_handler(exec_id: str, _sock: bool) -> _StreamWithSock:
        _ = exec_id
        return _StreamWithSock(frame_bytes)

    client.api.exec_start_handler = _exec_start_handler

    async with PersistentSandbox(
        SandboxSpec(task_id="psb-full"), proj, client=_as_docker_client(client)
    ) as psb:
        res = await psb.exec(["echo", "hi"], timeout=2.0)
        assert res.exit_code == 0
        assert res.stdout == "out-data" and res.stderr == "err-data"
        await psb.write_work_file("note.txt", "abc")
        data = await psb.read_work_file("note.txt")
        assert data == b"out-data"

    # Container remove error in _close() + put_archive/chmod failures in _create()
    c_fail_put = _FakeDockerClient()
    c_fail_put.containers.create_hook = lambda _kw, ctr: ctr.put_archive_results.append(False)
    psb_put = PersistentSandbox(
        SandboxSpec(task_id="psb-put"), client=_as_docker_client(c_fail_put)
    )
    with pytest.raises(RuntimeError, match="upload the project archive"):
        await psb_put.start(proj)

    c_fail_chmod = _FakeDockerClient()

    def _chmod_fail_hook(_kw: dict[str, Any], ctr: _FakeContainer) -> None:
        ctr.exec_run_handler = lambda _cmd, _k: (1, b"denied")
        ctr.remove_error = RuntimeError("remove fail")

    c_fail_chmod.containers.create_hook = _chmod_fail_hook
    psb_chmod = PersistentSandbox(
        SandboxSpec(task_id="psb-chmod"), client=_as_docker_client(c_fail_chmod)
    )
    with pytest.raises(RuntimeError, match="seal /workspace"):
        await psb_chmod.start(proj)

    # PersistentSandbox.exec TimeoutError + CancelledError branches
    c_to = _FakeDockerClient()
    psb_to = PersistentSandbox(SandboxSpec(task_id="psb-to"), proj, client=_as_docker_client(c_to))
    await psb_to.start(proj)
    unblock = threading.Event()

    def _slow_run(
        _ctr: Any,
        _argv: Any,
        _wd: Any,
        _env: Any,
        _out: Any,
        connected: Callable[[Any], None],
        _t: float,
    ) -> int:
        class _FakeSock:
            def shutdown(self, _how: int) -> None:
                unblock.set()

        connected(_FakeSock())
        unblock.wait(timeout=2.0)
        return 0

    monkeypatch.setattr(PersistentSandbox, "_run", staticmethod(_slow_run))
    orig_wait_for = asyncio.wait_for

    async def _timeout_wait(coro: Any, timeout: float | None = None) -> Any:
        _ = timeout
        if hasattr(coro, "close"):
            coro.close()
        raise TimeoutError("exec timeout")

    monkeypatch.setattr(asyncio, "wait_for", _timeout_wait)
    unblock.clear()
    to_res = await psb_to.exec(["sleep", "5"], timeout=0.5)
    assert to_res.timed_out is True and to_res.exit_code == 124

    async def _cancel_wait(coro: Any, timeout: float | None = None) -> Any:
        _ = timeout
        if hasattr(coro, "close"):
            coro.close()
        raise asyncio.CancelledError()

    monkeypatch.setattr(asyncio, "wait_for", _cancel_wait)
    unblock.clear()
    with pytest.raises(asyncio.CancelledError):
        await psb_to.exec(["sleep", "5"], timeout=0.5)
    monkeypatch.setattr(asyncio, "wait_for", orig_wait_for)
    await psb_to.close()

    # get_managed_sandbox_counts exception fallback
    monkeypatch.setattr(
        sandbox_manager,
        "create_docker_client",
        lambda timeout=5: (_ for _ in ()).throw(DockerException("offline")),
    )
    assert get_managed_sandbox_counts() == {
        "managed_containers": 0,
        "managed_volumes": 0,
        "managed_networks": 0,
    }

    # _cleanup_stale_temp_dirs happy deletion + FileNotFoundError on stat
    tmp_gc = tmp_path / "gc_tmp"
    tmp_gc.mkdir()
    stale_d = tmp_gc / "deepaudit-old-dir"
    stale_d.mkdir()
    os.utime(stale_d, (1.0, 1.0))
    vanishing_d = tmp_gc / "shadowlens-patch-vanish"
    vanishing_d.mkdir()
    monkeypatch.setattr(sandbox_manager, "_TEMP_CLEANUP_ROOT", tmp_gc)

    orig_stat = Path.stat

    def _vanish_stat(self: Path, *args: Any, **kwargs: Any) -> os.stat_result:
        if self.name == "shadowlens-patch-vanish":
            raise FileNotFoundError(self)
        return orig_stat(self, *args, **kwargs)

    with monkeypatch.context() as m:
        m.setattr(Path, "stat", _vanish_stat)
        rm_cnt, rm_errs = _cleanup_stale_temp_dirs(10.0, 1000.0)
        assert rm_cnt == 1 and rm_errs == [] and not stale_d.exists()

    # cleanup_managed_sandboxes full happy path: active exemptions, kept mounts/nets, orphan removals
    now = datetime.now(UTC)
    old_iso = (now - timedelta(hours=4)).isoformat()
    fresh_iso = (now - timedelta(seconds=10)).isoformat()

    c_active = _FakeContainer(
        "c-act",
        "c-act",
        status="running",
        labels={"deepaudit.managed": "true", "deepaudit.task_id": "keep-task"},
        attrs={
            "Created": old_iso,
            "State": {"Status": "running"},
            "Config": {"Labels": {"deepaudit.managed": "true", "deepaudit.task_id": "keep-task"}},
            "Mounts": [{"Name": "vol-kept"}],
            "NetworkSettings": {"Networks": {"net-kept": {"NetworkID": "n-kept"}}},
        },
    )
    c_dead = _FakeContainer(
        "c-dead",
        "c-dead",
        status="exited",
        labels={"deepaudit.managed": "true", "deepaudit.task_id": "dead-task"},
        attrs={
            "Created": old_iso,
            "State": {"Status": "exited"},
            "Config": {"Labels": {"deepaudit.managed": "true", "deepaudit.task_id": "dead-task"}},
        },
    )
    v_kept = _FakeVolume(
        "vol-kept", labels={"deepaudit.managed": "true", "deepaudit.ephemeral": "true"}
    )
    v_active = _FakeVolume(
        "vol-act",
        labels={
            "deepaudit.managed": "true",
            "deepaudit.task_id": "keep-task",
            "deepaudit.ephemeral": "true",
        },
    )
    v_fresh_persist = _FakeVolume(
        "vol-fresh", labels={"deepaudit.managed": "true"}, created_at=fresh_iso
    )
    v_orphan = _FakeVolume(
        "vol-orphan", labels={"deepaudit.managed": "true", "deepaudit.ephemeral": "true"}
    )

    n_kept = _FakeNetwork(
        "n-kept", "net-kept", labels={"shadowlens.managed": "true"}, created=old_iso
    )
    n_active = _FakeNetwork(
        "n-act",
        "net-act",
        labels={"shadowlens.managed": "true", "shadowlens.task_id": "keep-task"},
        created=old_iso,
    )
    n_busy = _FakeNetwork(
        "n-busy",
        "net-busy",
        labels={"shadowlens.managed": "true"},
        containers={"other": {}},
        created=old_iso,
    )
    n_orphan = _FakeNetwork(
        "n-orp", "net-orp", labels={"shadowlens.managed": "true"}, created=old_iso
    )

    happy_gc = _FakeDockerClient()

    def _happy_ctrs(all: bool = False, filters: dict[str, Any] | None = None) -> list[Any]:
        _ = all
        f = filters or {}
        if f.get("status") == "running":
            return [c_active]
        if f.get("label") == "deepaudit.managed=true":
            return [c_active, c_dead]
        return []

    happy_gc.containers.list_handler = _happy_ctrs
    happy_gc.volumes.list_handler = lambda _f: [v_kept, v_active, v_fresh_persist, v_orphan]
    happy_gc.networks.list_handler = lambda _f: [n_kept, n_active, n_busy, n_orphan]

    gc_summary = await cleanup_managed_sandboxes(
        7200.0,
        client=_as_docker_client(happy_gc),
        active_task_ids=["keep-task"],
        cleanup_temp_dirs=False,
    )
    assert gc_summary == {
        "containers_removed": 1,
        "volumes_removed": 1,
        "networks_removed": 1,
        "temp_dirs_removed": 0,
        "errors": [],
    }
    assert c_dead.removed and not c_active.removed
    assert (
        v_orphan.removed_calls == [True] and not v_kept.removed_calls and not v_active.removed_calls
    )
    assert n_orphan.removed and not n_kept.removed and not n_active.removed and not n_busy.removed

    # cleanup_orphaned_containers active task exemption
    c_exempt = _FakeContainer(
        "c-ex",
        "c-ex",
        labels={"deepaudit.managed": "true", "deepaudit.task_id": "exempt-id"},
        attrs={"Created": old_iso},
    )
    c_old_rm = _FakeContainer(
        "c-rm",
        "c-rm",
        labels={"deepaudit.managed": "true", "deepaudit.task_id": "old-id"},
        attrs={"Created": old_iso},
    )
    orp_cli = _FakeDockerClient()
    orp_cli.containers.list_handler = lambda _all, _f: [c_exempt, c_old_rm]
    assert (
        await cleanup_orphaned_containers(
            60.0, client=_as_docker_client(orp_cli), active_task_ids=["exempt-id"]
        )
        == 1
    )
    assert not c_exempt.removed and c_old_rm.removed

    # LocalProcessSandbox __aenter__/__aexit__, exec, truncation, timeout, write/read work file
    async with LocalProcessSandbox(proj) as lsb:
        out_ok = await lsb.exec(["cat", "main.py"])
        assert out_ok.exit_code == 0 and "print('hi')" in out_ok.stdout
        out_trunc = await lsb.exec(["printf", "123456"], max_output_bytes=3)
        assert out_trunc.truncated is True and out_trunc.stdout == "123"
        out_to = await lsb.exec(["sleep", "5"], timeout=0.05)
        assert out_to.timed_out is True and out_to.exit_code == 124
        await lsb.write_work_file("w.txt", "payload")
        assert await lsb.read_work_file("w.txt") == b"payload"


def test_verifier_live_session_remaining_discovery_and_session_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_sleep_noop(monkeypatch)

    # _is_test_filename skipped + _module_expr_for_python top-level & __init__.py package
    repo = tmp_path / "app_repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "test_ignore.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n", encoding="utf-8"
    )
    (repo / "pkg" / "api.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/health')\n"
        "def health(): return {'ok': True}\n",
        encoding="utf-8",
    )
    py_spec = detect_runnable_http_app(repo, port=18600)
    assert py_spec is not None and py_spec.framework == "fastapi"
    assert "uvicorn pkg.api:app --host 127.0.0.1 --port 18600" == py_spec.start_command
    assert _module_expr_for_python(repo, "top.py", ast.parse("x = 1\n")) == ("top", None)

    # Express JS/TS and Go gin/http detection
    js_dir = tmp_path / "js"
    js_dir.mkdir()
    (js_dir / "package.json").write_text('{"main":"srv.js"}', encoding="utf-8")
    (js_dir / "srv.js").write_text(
        "const express = require('express'); const app = express(); app.get('/ping', ()=>{}); app.listen(3000);",
        encoding="utf-8",
    )
    js_spec = detect_runnable_http_app(js_dir, port=18601)
    assert js_spec is not None and js_spec.framework == "express" and "/ping" in js_spec.routes_hint

    go_dir = tmp_path / "go"
    go_dir.mkdir()
    (go_dir / "main.go").write_text(
        'package main\nimport "github.com/gin-gonic/gin"\nfunc main(){ r := gin.Default(); r.GET("/x", nil) }',
        encoding="utf-8",
    )
    go_spec = detect_runnable_http_app(go_dir, port=18602)
    assert go_spec is not None and go_spec.framework == "gin" and "/x" in go_spec.routes_hint

    # _unpack_exec_result object + _pid_cmdline_tokens flask run
    obj_res = type("ObjRes", (), {"exit_code": 4, "stdout": "so", "stderr": "se"})()
    assert _unpack_exec_result(obj_res) == (4, "so", "se")
    flask_s = RunnableAppSpec(
        "flask", "python", "app.py", "flask --app app:app run --host 127.0.0.1 --port 8080", 8080
    )
    assert _pid_cmdline_tokens(flask_s) == ("8080", "app:app")

    # SharedVerifierAppSession properties, symlink refusal on nohup & exec_detached & stop, __SL_DEAD__, and stop mismatch/exception
    class _SessBox:
        def __init__(
            self,
            fn: Callable[[str, float | None], Any],
            det_fn: Callable[..., str] | None = None,
        ) -> None:
            self._fn = fn
            if det_fn is not None:
                self.exec_detached = det_fn

        def exec(self, cmd: str, timeout: float | None = None) -> Any:
            return self._fn(cmd, timeout)

    s_props = SharedVerifierAppSession(_SessBox(lambda _c, _t: (0, "", "")), flask_s)
    assert s_props.base_url == "http://127.0.0.1:8080"
    assert s_props.framework == "flask"
    assert s_props.routes_hint == ()

    # nohup symlink error & __SL_DEAD__
    s_sym_nohup = SharedVerifierAppSession(
        _SessBox(lambda _c, _t: (2, "", "__SL_SYMLINK__")), flask_s
    )
    assert s_sym_nohup.start() is False and "symlink" in (s_sym_nohup.error or "").lower()

    s_dead = SharedVerifierAppSession(
        _SessBox(
            lambda cmd, _t: (
                (0, "555\n", "")
                if "nohup" in cmd
                else ((0, "__SL_DEAD__", "") if "curl" in cmd else (0, "", ""))
            )
        ),
        flask_s,
    )
    assert s_dead.start() is False and "exited before becoming ready" in (s_dead.error or "")

    # exec_detached symlink refusal + successful PID read + stop symlink/mismatch/exception
    s_sym_det = SharedVerifierAppSession(
        _SessBox(lambda _c, _t: (2, "", "__SL_SYMLINK__"), det_fn=lambda *_a, **_k: "det"),
        flask_s,
    )
    assert s_sym_det.start() is False and "symlink" in (s_sym_det.error or "").lower()

    s_det_ok = SharedVerifierAppSession(
        _SessBox(
            lambda cmd, _t: (
                (0, "888\n", "")
                if "cat " in cmd and "kill -TERM" not in cmd
                else ((0, "200", "") if "curl" in cmd else (0, "", ""))
            ),
            det_fn=lambda *_a, **_k: "det-ok",
        ),
        flask_s,
    )
    assert s_det_ok.start() is True and s_det_ok.pid == 888

    # stop() symlink, PID mismatch, and exception
    s_stop_sym = SharedVerifierAppSession(
        _SessBox(lambda _c, _t: (0, "", "__SL_SYMLINK__")), flask_s
    )
    s_stop_sym.stop()
    s_stop_mis = SharedVerifierAppSession(
        _SessBox(lambda _c, _t: (0, "", "__SL_PID_MISMATCH__:999")), flask_s
    )
    s_stop_mis.stop()
    s_stop_exc = SharedVerifierAppSession(
        _SessBox(lambda _c, _t: (_ for _ in ()).throw(RuntimeError("stop boom"))), flask_s
    )
    s_stop_exc.stop()

    # build_burp_and_curl_evidence with status_code=204 and empty response_excerpt
    ev_empty = build_burp_and_curl_evidence("GET", "http://example.com/health", status_code=204)
    assert ev_empty["burp_response"] == "HTTP/1.1 204\r\n\r\n"
