import asyncio
import hashlib
import io
import logging
import math
import os
import re
import shutil
import signal
import socket
import ssl
import struct
import tarfile
import tempfile
import time
import uuid
from collections.abc import Callable, Collection, Iterator
from contextlib import closing, suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, Self, cast, runtime_checkable

import docker  # type: ignore[import-untyped]
from docker.errors import DockerException, NotFound  # type: ignore[import-untyped]
from docker.models.containers import Container  # type: ignore[import-untyped]
from docker.types import Mount, Ulimit  # type: ignore[import-untyped]
from docker.utils import socket as docker_socket  # type: ignore[import-untyped]
from docker.utils.socket import STDERR, frames_iter  # type: ignore[import-untyped]

from . import _exec_supervisor, _work_files
from ._workspace import project_archive
from .client import create_docker_client
from .models import ExecResult, SandboxSpec

logger = logging.getLogger(__name__)

_SUPERVISOR_SCRIPT = Path(_exec_supervisor.__file__).read_text(encoding="utf-8")
_WORK_FILES_SCRIPT = Path(_work_files.__file__).read_text(encoding="utf-8")
_CONNECT_TIMEOUT_FLOOR = 5.0
_MANAGED_LABELS: tuple[tuple[str, str], ...] = (
    ("deepaudit.managed", "true"),
    ("shadowlens.managed", "true"),
)
_TASK_ID_LABELS: tuple[str, ...] = ("deepaudit.task_id", "shadowlens.task_id")
_TEMP_CLEANUP_ROOT = Path("/tmp")
_TEMP_DIR_PREFIXES: tuple[str, ...] = ("deepaudit-", "shadowlens-patch-")
_ISO_FRAC_RE = re.compile(r"(\.\d{6})\d+")
_SANDBOX_MAX_FSIZE_BYTES = 268_435_456  # 256 MiB max single file size
_SANDBOX_MAX_NOFILE = 1024
_BLOCKED_ENV_EXACT: frozenset[str] = frozenset(
    {
        "SECRET_KEY",
        "JWT_SECRET",
        "ENCRYPTION_KEY",
        "DATABASE_URL",
        "REDIS_URL",
        "REDIS_PASSWORD",
        "POSTGRES_PASSWORD",
        "POSTGRES_USER",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "LLM_API_KEY",
        "DEEPSEEK_API_KEY",
        "AZURE_OPENAI_API_KEY",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GITLAB_TOKEN",
        "DOCKER_HOST",
        "DOCKER_TLS_VERIFY",
        "DOCKER_CERT_PATH",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_ACCESS_KEY_ID",
        "AWS_SESSION_TOKEN",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "KUBECONFIG",
        "NPM_TOKEN",
        "PYPI_TOKEN",
        "DEEPAUDIT_GIT_AUTH",
        "SSH_AUTH_SOCK",
        "SSH_PRIVATE_KEY",
    }
)
_BLOCKED_ENV_PREFIXES: tuple[str, ...] = (
    "AWS_",
    "OPENAI_",
    "ANTHROPIC_",
    "GEMINI_",
    "DOCKER_",
    "DATABASE_",
    "REDIS_",
    "POSTGRES_",
    "PGPASSWORD",
    "JWT_",
    "SECRET_",
    "GITHUB_TOKEN",
    "GITLAB_TOKEN",
    "ENCRYPTION_",
    "PRIVATE_KEY",
    "SSH_AUTH_",
)
_BLOCKED_ENV_SUFFIXES: tuple[str, ...] = (
    "_API_KEY",
    "_SECRET_KEY",
    "_SECRET",
    "_PASSWORD",
    "_PASSWD",
    "_TOKEN",
    "_PRIVATE_KEY",
    "_CREDENTIALS",
    "_ACCESS_KEY",
)


def _is_blocked_env_key(key: str) -> bool:
    upper = key.strip().upper()
    if upper in _BLOCKED_ENV_EXACT:
        return True
    if any(upper.startswith(prefix) for prefix in _BLOCKED_ENV_PREFIXES):
        return True
    return any(upper.endswith(suffix) for suffix in _BLOCKED_ENV_SUFFIXES)


def _validate_exec_env(env: dict[str, str] | None) -> dict[str, str] | None:
    if env is None:
        return None
    validated: dict[str, str] = {}
    for key, value in env.items():
        if not isinstance(key, str) or not key or "=" in key or "\0" in key:
            raise ValueError("Invalid environment variable name for sandbox exec")
        if not isinstance(value, str) or "\0" in value:
            raise ValueError(f"Invalid environment variable value for {key!r}")
        if _is_blocked_env_key(key):
            raise ValueError(
                f"Blocked sensitive host environment variable in sandbox exec: {key!r}"
            )
        validated[key] = value
    return validated


def _sandbox_ulimits() -> list[Ulimit]:
    return [
        Ulimit(name="core", soft=0, hard=0),
        Ulimit(name="nofile", soft=_SANDBOX_MAX_NOFILE, hard=_SANDBOX_MAX_NOFILE),
        Ulimit(name="fsize", soft=_SANDBOX_MAX_FSIZE_BYTES, hard=_SANDBOX_MAX_FSIZE_BYTES),
    ]


@runtime_checkable
class SandboxProtocol(Protocol):
    async def start(self, project_root: Path) -> None: ...
    async def exec(
        self,
        cmd: list[str] | str,
        workdir: str = "/workspace",
        timeout: float = 60.0,
        env: dict[str, str] | None = None,
        max_output_bytes: int = 512_000,
    ) -> ExecResult: ...
    async def write_work_file(self, rel_path: str, content: str | bytes) -> None: ...
    async def read_work_file(self, rel_path: str) -> bytes: ...
    async def close(self) -> None: ...
    async def __aenter__(self) -> Self: ...
    async def __aexit__(self, *exc: object) -> None: ...


def _argv(cmd: list[str] | str, timeout: float, max_output_bytes: int) -> list[str]:
    if not math.isfinite(timeout) or timeout <= 0 or max_output_bytes < 0:
        raise ValueError("Expected a positive timeout and a nonnegative output limit")
    args = ["/bin/sh", "-c", cmd] if isinstance(cmd, str) else cmd
    if not args or not args[0] or any(not isinstance(arg, str) or "\0" in arg for arg in args):
        raise ValueError("Expected a nonempty command with valid arguments")
    return args


class _Output:
    def __init__(self, limit: int):
        self.remaining = limit
        self.stdout = bytearray()
        self.stderr = bytearray()
        self.truncated = False
        self.started = time.monotonic()

    def append(self, dest: bytearray, data: bytes) -> None:
        count = min(self.remaining, len(data))
        dest.extend(data[:count])
        self.remaining -= count
        self.truncated |= count < len(data)

    def result(self, exit_code: int, timed_out: bool) -> ExecResult:
        return ExecResult(
            exit_code=exit_code,
            stdout=self.stdout.decode(errors="replace"),
            stderr=self.stderr.decode(errors="replace"),
            duration_ms=round((time.monotonic() - self.started) * 1000),
            timed_out=timed_out,
            truncated=self.truncated,
        )


def _remove(container: Container) -> None:
    with suppress(NotFound):
        container.remove(force=True, v=True)


def _short_image_id(raw: str) -> str:
    cleaned = raw.strip()
    if ":" in cleaned:
        algo, _, hex_digest = cleaned.partition(":")
        return f"{algo}:{hex_digest[:12]}" if len(hex_digest) > 12 else cleaned
    return cleaned[:12]


def _resolve_image_digest(container: Container) -> str | None:
    """Return the first RepoDigest or short image ID without failing on mock containers."""
    image_obj = None
    try:
        image_obj = getattr(container, "image", None)
    except (DockerException, AttributeError, KeyError):
        image_obj = None
    if image_obj is not None:
        img_attrs = getattr(image_obj, "attrs", None)
        if isinstance(img_attrs, dict):
            repo_digests = img_attrs.get("RepoDigests")
            if isinstance(repo_digests, list):
                for entry in repo_digests:
                    if isinstance(entry, str) and entry.strip():
                        return entry.strip()
        image_id = getattr(image_obj, "id", None)
        if isinstance(image_id, str) and image_id.strip():
            return _short_image_id(image_id)
    attrs = getattr(container, "attrs", None)
    if isinstance(attrs, dict):
        repo_digests = attrs.get("RepoDigests")
        if isinstance(repo_digests, list):
            for entry in repo_digests:
                if isinstance(entry, str) and entry.strip():
                    return entry.strip()
        raw_image = attrs.get("Image")
        if isinstance(raw_image, str) and raw_image.strip():
            return _short_image_id(raw_image)
    return None


def _exit_code(container: Container, exec_id: str) -> int:
    state = container.client.api.exec_inspect(exec_id)
    while state["Running"]:
        time.sleep(0.01)
        state = container.client.api.exec_inspect(exec_id)
    exit_code: int = state["ExitCode"]
    return exit_code


def _drain_buffered_stream(stream: Any) -> bytes:
    """Recover bytes http.client buffered past the HTTP 101 Upgrade headers."""
    response = getattr(stream, "_response", None)
    fp = getattr(getattr(getattr(response, "raw", None), "_fp", None), "fp", None)
    if not isinstance(fp, io.BufferedReader) or fp.closed:
        return b""
    raw = getattr(fp, "raw", None)
    sock = getattr(stream, "_sock", stream)
    if raw is not stream and getattr(raw, "_sock", None) is not sock:
        return b""
    if not hasattr(sock, "gettimeout") or not hasattr(sock, "setblocking"):
        return b""
    timeout = sock.gettimeout()
    try:
        sock.setblocking(False)
        try:
            return fp.read1() or b""
        except (BlockingIOError, ssl.SSLWantReadError, OSError):
            return b""
    finally:
        with suppress(OSError):
            sock.settimeout(timeout)


def _iter_exec_frames(stream: Any, prefetched: bytes = b"") -> Iterator[tuple[int, bytes]]:
    """Yield multiplexed Docker exec frames without losing pre-buffered bytes."""
    if not prefetched:
        yield from frames_iter(stream, tty=False)
        return

    pending = bytearray(prefetched)

    def read_exact(count: int) -> bytes | None:
        while len(pending) < count:
            chunk = docker_socket.read(stream, count - len(pending))
            if chunk is None:
                continue
            if not chunk:
                return None
            pending.extend(chunk)
        data = bytes(pending[:count])
        del pending[:count]
        return data

    while True:
        header = read_exact(8)
        if header is None:
            return
        channel, remaining = struct.unpack(">BxxxL", header)
        while remaining > 0:
            if pending:
                take = min(remaining, len(pending))
                chunk = bytes(pending[:take])
                del pending[:take]
            else:
                chunk = docker_socket.read(stream, min(remaining, 65536))
                if chunk is None:
                    continue
                if not chunk:
                    return
            remaining -= len(chunk)
            yield channel, chunk


class PersistentSandbox:
    def __init__(
        self,
        spec: SandboxSpec,
        project_root: Path | None = None,
        *,
        client: docker.DockerClient | None = None,
    ):
        self.spec = spec.model_copy(deep=True)
        self._root = project_root
        self._client = client
        self._owns_client = client is None
        self._container: Container | None = None
        self._ephemeral_volume_name: str | None = None
        self._image: str = self.spec.image
        self._image_digest: str | None = None
        self._lifecycle = asyncio.Lock()

    @property
    def image(self) -> str:
        return self._image

    @property
    def image_digest(self) -> str | None:
        return self._image_digest

    @property
    def network_mode(self) -> str:
        return self.spec.network_mode

    async def __aenter__(self) -> Self:
        if self._root is not None:
            await self.start(self._root)
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    def _create(self, root: Path) -> None:
        spec = self.spec
        if bool(spec.workspace_volume) != bool(spec.workspace_volume_root):
            raise ValueError("Configure both workspace_volume and workspace_volume_root")
        client = self._client = self._client or create_docker_client()
        # A cancelled run can still be tearing down its container when a peer resumes.
        key = spec.labels.get("deepaudit.run_id") or spec.task_id
        task_key = hashlib.sha256(key.encode()).hexdigest()[:32]
        try:
            if spec.workspace_volume:
                assert spec.workspace_volume_root is not None  # both-or-neither validated above
                subpath = root.relative_to(
                    spec.workspace_volume_root.resolve(strict=True)
                ).as_posix()
                if subpath == ".":
                    raise ValueError("A shared workspace volume requires a project subdirectory")
                client.volumes.get(spec.workspace_volume)
                mount = Mount(
                    "/workspace",
                    spec.workspace_volume,
                    no_copy=True,
                    read_only=True,
                )
                mount["VolumeOptions"]["Subpath"] = subpath
            else:
                volume_name = f"deepaudit-ws-{task_key}-{uuid.uuid4().hex[:8]}"
                client.volumes.create(
                    name=volume_name,
                    labels={
                        "deepaudit.managed": "true",
                        "deepaudit.ephemeral": "true",
                        "deepaudit.task_id": spec.task_id,
                    },
                )
                self._ephemeral_volume_name = volume_name
                mount = Mount(
                    "/workspace",
                    volume_name,
                    no_copy=True,
                    read_only=False,
                )

            container = self._container = client.containers.create(
                spec.image,
                ["sleep", "infinity"],
                name=f"deepaudit-task-{task_key}",
                detach=True,
                init=True,
                network_mode=spec.network_mode,
                ipc_mode="private",
                privileged=False,
                devices=[],
                user="1000:1000",
                cap_drop=["ALL"],
                security_opt=["no-new-privileges:true"],
                mem_limit=spec.memory_limit,
                memswap_limit=spec.memory_limit,
                nano_cpus=int(spec.cpu_limit * 1_000_000_000),
                pids_limit=spec.pids_limit,
                read_only=spec.read_only_root,
                ulimits=_sandbox_ulimits(),
                labels={
                    **spec.labels,
                    "deepaudit.managed": "true",
                    "deepaudit.task_id": spec.task_id,
                },
                mounts=[mount],
                working_dir="/workspace",
                tmpfs={
                    "/work": "rw,nosuid,nodev,mode=0700,uid=1000,gid=1000,size=256m",
                    "/tmp": "rw,nosuid,nodev,mode=1777,size=256m",
                    "/var/tmp": "rw,exec,nosuid,nodev,mode=1777,size=256m",
                    "/home/sandbox": "rw,nosuid,nodev,mode=0700,uid=1000,gid=1000,size=64m",
                },
            )
            if spec.workspace_volume:
                # Older daemons can silently discard unknown mount options.
                actual = container.attrs["HostConfig"]["Mounts"][0]
                if (
                    actual.get("VolumeOptions", {}).get("Subpath") != subpath
                    or not actual["ReadOnly"]
                ):
                    raise RuntimeError(
                        "Docker did not accept the read-only project subdirectory mount"
                    )
            container.start()
            self._image = spec.image
            self._image_digest = _resolve_image_digest(container)
            if not spec.workspace_volume:
                with project_archive(root, spec.exclude_patterns) as archive:
                    if not container.put_archive("/workspace", archive):
                        raise RuntimeError("Docker failed to upload the project archive")
                # The mount point itself can retain its original mode after tar extraction.
                status, error = container.exec_run(["/bin/chmod", "0555", "/workspace"], user="0:0")
                if status != 0:
                    raise RuntimeError(f"Could not seal /workspace: {error!r}")
        except BaseException:
            try:
                self._close()
            except Exception:
                logger.warning("Failed to roll back partial sandbox resources", exc_info=True)
            raise

    async def start(self, project_root: Path) -> None:
        root = Path(project_root).resolve(strict=True)
        if not root.is_dir():
            raise NotADirectoryError(root)
        async with self._lifecycle:
            if self._container is not None:
                if self._root != root:
                    raise RuntimeError("This task already has a different workspace")
                return
            job = asyncio.create_task(asyncio.to_thread(self._create, root))
            try:
                await asyncio.shield(job)
            except BaseException:
                # to_thread may still be creating the container after cancellation.
                try:
                    await job
                finally:
                    await asyncio.to_thread(self._close)
                raise
            self._root = root

    async def _running(self) -> Container:
        async with self._lifecycle:
            if self._container is None:
                raise RuntimeError("Sandbox has not been started")
            return self._container

    @staticmethod
    def _run(
        container: Container,
        argv: list[str],
        workdir: str,
        env: dict[str, str] | None,
        output: _Output,
        connected: Callable[[socket.socket], None],
        timeout: float,
    ) -> int:
        command = [
            "/usr/local/bin/python",
            "-I",
            "-S",
            "-c",
            _SUPERVISOR_SCRIPT,
            str(timeout + 2),
            *argv,
        ]
        api = container.client.api
        exec_id = api.exec_create(
            container.id, command, user="1000:1000", stdin=True, workdir=workdir, environment=env
        )["Id"]
        with closing(api.exec_start(exec_id, socket=True)) as stream:
            prefetched = _drain_buffered_stream(stream)
            connected(getattr(stream, "_sock", stream))
            for channel, chunk in _iter_exec_frames(stream, prefetched):
                output.append(output.stderr if channel == STDERR else output.stdout, chunk)
        return _exit_code(container, exec_id)

    async def exec(
        self,
        cmd: list[str] | str,
        workdir: str = "/workspace",
        timeout: float = 60.0,
        env: dict[str, str] | None = None,
        max_output_bytes: int = 512_000,
    ) -> ExecResult:
        argv = _argv(cmd, timeout, max_output_bytes)
        sanitized_env = _validate_exec_env(env)
        container = await self._running()
        output = _Output(max_output_bytes)
        loop = asyncio.get_running_loop()
        connection = loop.create_future()

        def set_connection(transport: socket.socket) -> None:
            if not connection.done():
                connection.set_result(transport)

        def connected(transport: socket.socket) -> None:
            loop.call_soon_threadsafe(set_connection, transport)

        job = asyncio.create_task(
            asyncio.to_thread(
                self._run,
                container,
                argv,
                workdir,
                sanitized_env,
                output,
                connected,
                timeout,
            )
        )
        connected_in_time = False
        try:
            # Start the command deadline once Docker attaches the exec socket, while
            # still bounding daemon stalls during exec_create/exec_start.
            async with asyncio.timeout(max(timeout, _CONNECT_TIMEOUT_FLOOR)):
                await asyncio.wait([connection, job], return_when=asyncio.FIRST_COMPLETED)
            connected_in_time = True
            if job.done():
                status = await job
            else:
                status = await asyncio.wait_for(asyncio.shield(job), timeout)
        except (TimeoutError, asyncio.CancelledError) as exc:
            try:
                if not connected_in_time and isinstance(exc, TimeoutError):
                    raise exc
                # Cancellation can arrive even before the SDK starts the exec.
                async with asyncio.timeout(5):
                    await asyncio.wait([connection, job], return_when=asyncio.FIRST_COMPLETED)
                    if connection.done() and not job.done():
                        with suppress(OSError):
                            connection.result().shutdown(socket.SHUT_WR)
                    await asyncio.shield(job)
            except Exception:
                # Never return a usable sandbox with an unaccounted-for runaway process.
                async with self._lifecycle:
                    if self._container is container:
                        await asyncio.to_thread(self._close)
                await asyncio.gather(job, return_exceptions=True)
            if isinstance(exc, asyncio.CancelledError):
                raise
            return output.result(124, True)
        return output.result(status, False)

    async def exec_detached(
        self,
        cmd: list[str] | str,
        workdir: str = "/workspace",
        env: dict[str, str] | None = None,
    ) -> str:
        """Start a command without _exec_supervisor.py so descendants survive return."""
        argv = _argv(cmd, 10.0, 0)
        sanitized_env = _validate_exec_env(env)
        container = await self._running()

        def _start() -> str:
            api = container.client.api
            exec_id = api.exec_create(
                container.id,
                argv,
                user="1000:1000",
                stdin=False,
                workdir=workdir,
                environment=sanitized_env,
            )["Id"]
            api.exec_start(exec_id, detach=True)
            return str(exec_id)

        return await asyncio.to_thread(_start)

    @staticmethod
    def _work_io(container: Container, path: str, content: bytes | None) -> bytes:
        argv = [
            "/usr/local/bin/python",
            "-I",
            "-c",
            _WORK_FILES_SCRIPT,
            "read" if content is None else "write",
            path,
            str(len(content or b"")),
        ]
        api = container.client.api
        exec_id = api.exec_create(
            container.id, argv, user="1000:1000", stdin=content is not None, workdir="/"
        )["Id"]
        stdout, stderr = bytearray(), bytearray()
        with closing(api.exec_start(exec_id, socket=True)) as stream:
            prefetched = _drain_buffered_stream(stream)
            if content is not None:
                transport = getattr(stream, "_sock", stream)
                with suppress(BrokenPipeError):
                    transport.sendall(content)
                    transport.shutdown(socket.SHUT_WR)
            for channel, chunk in _iter_exec_frames(stream, prefetched):
                (stderr if channel == STDERR else stdout).extend(chunk)
        status = _exit_code(container, exec_id)
        if status == 3:
            raise FileNotFoundError(path)
        if status != 0:
            raise ValueError(stderr.decode(errors="replace").strip() or "Work file I/O failed")
        return bytes(stdout)

    async def write_work_file(self, rel_path: str, content: str | bytes) -> None:
        _work_files.relative_parts(rel_path)
        data = content.encode() if isinstance(content, str) else content
        await asyncio.to_thread(self._work_io, await self._running(), rel_path, data)

    async def read_work_file(self, rel_path: str) -> bytes:
        _work_files.relative_parts(rel_path)
        return await asyncio.to_thread(self._work_io, await self._running(), rel_path, None)

    def _close(self) -> None:
        container = self._container
        volume_name = self._ephemeral_volume_name
        self._container = None
        self._ephemeral_volume_name = None
        try:
            if container is not None:
                try:
                    _remove(container)
                except Exception as exc:
                    logger.warning(
                        "Failed to remove sandbox container %r: %s",
                        getattr(container, "name", None) or getattr(container, "id", "unknown"),
                        exc,
                    )
            if volume_name is not None and self._client is not None:
                try:
                    self._client.volumes.get(volume_name).remove(force=True)
                except NotFound:
                    pass
                except Exception as exc:
                    logger.warning("Failed to remove sandbox volume %r: %s", volume_name, exc)
        finally:
            if self._owns_client and self._client is not None:
                try:
                    self._client.close()
                except Exception as exc:
                    logger.warning("Failed to close sandbox Docker client: %s", exc)
                self._client = None

    async def close(self) -> None:
        async with self._lifecycle:
            job = asyncio.create_task(asyncio.to_thread(self._close))
            try:
                await asyncio.shield(job)
            finally:
                await job


def _parse_docker_timestamp(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    text = _ISO_FRAC_RE.sub(r"\1", text)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def _is_managed_labels(labels: Any) -> bool:
    if not isinstance(labels, dict):
        return False
    return any(labels.get(key) == val for key, val in _MANAGED_LABELS)


def _extract_task_id(labels: Any) -> str:
    if not isinstance(labels, dict):
        return ""
    for key in _TASK_ID_LABELS:
        val = labels.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _container_labels(container: Any) -> dict[str, Any]:
    labels = getattr(container, "labels", None)
    if isinstance(labels, dict):
        return labels
    attrs = getattr(container, "attrs", None)
    if isinstance(attrs, dict):
        cfg = attrs.get("Config")
        if isinstance(cfg, dict) and isinstance(cfg.get("Labels"), dict):
            return cast("dict[str, Any]", cfg["Labels"])
    return {}


def _volume_labels(volume: Any) -> dict[str, Any]:
    attrs = getattr(volume, "attrs", None)
    if isinstance(attrs, dict) and isinstance(attrs.get("Labels"), dict):
        return cast("dict[str, Any]", attrs["Labels"])
    labels = getattr(volume, "labels", None)
    if isinstance(labels, dict):
        return labels
    return {}


_BUILTIN_NETWORK_NAMES: frozenset[str] = frozenset({"bridge", "host", "none"})


def _network_labels(network: Any) -> dict[str, Any]:
    """Read Docker network labels from attrs['Labels'] (docker-py Network has no .labels)."""
    attrs = getattr(network, "attrs", None)
    if isinstance(attrs, dict) and isinstance(attrs.get("Labels"), dict):
        return cast("dict[str, Any]", attrs["Labels"])
    return {}


def _container_network_refs(container: Any) -> tuple[set[str], set[str]]:
    net_ids: set[str] = set()
    net_names: set[str] = set()
    attrs = getattr(container, "attrs", None)
    if not isinstance(attrs, dict):
        return net_ids, net_names
    net_settings = attrs.get("NetworkSettings")
    if not isinstance(net_settings, dict):
        return net_ids, net_names
    networks = net_settings.get("Networks")
    if isinstance(networks, dict):
        for net_name, details in networks.items():
            if isinstance(net_name, str) and net_name:
                net_names.add(net_name)
            if isinstance(details, dict):
                nid = details.get("NetworkID")
                if isinstance(nid, str) and nid:
                    net_ids.add(nid)
    return net_ids, net_names


def _container_status(container: Any) -> str:
    raw = getattr(container, "status", None)
    if isinstance(raw, str) and raw.strip():
        return raw.strip().lower()
    attrs = getattr(container, "attrs", None)
    if isinstance(attrs, dict):
        state = attrs.get("State")
        if isinstance(state, dict):
            st = state.get("Status")
            if isinstance(st, str) and st.strip():
                return st.strip().lower()
            if state.get("Running") is True:
                return "running"
            if state.get("Running") is False:
                return "exited"
    return ""


def _container_mount_names(container: Any) -> set[str]:
    names: set[str] = set()
    attrs = getattr(container, "attrs", None)
    if not isinstance(attrs, dict):
        return names
    mounts = attrs.get("Mounts")
    if isinstance(mounts, list):
        for mount in mounts:
            if isinstance(mount, dict) and mount.get("Name"):
                names.add(str(mount["Name"]))
    return names


def _list_managed_containers(engine: docker.DockerClient) -> list[Any]:
    seen: dict[Any, Any] = {}
    for label_key, label_val in _MANAGED_LABELS:
        for container in engine.containers.list(
            all=True, filters={"label": f"{label_key}={label_val}"}
        ):
            if not _is_managed_labels(_container_labels(container)):
                continue
            cid = getattr(container, "id", None) or id(container)
            seen.setdefault(cid, container)
    return list(seen.values())


def _list_managed_volumes(engine: docker.DockerClient) -> list[Any]:
    seen: dict[str, Any] = {}
    for label_key, label_val in _MANAGED_LABELS:
        for volume in engine.volumes.list(filters={"label": f"{label_key}={label_val}"}):
            if not _is_managed_labels(_volume_labels(volume)):
                continue
            name = str(getattr(volume, "name", "") or "")
            if name:
                seen.setdefault(name, volume)
    return list(seen.values())


def _list_managed_networks(engine: docker.DockerClient) -> list[Any]:
    seen: dict[Any, Any] = {}
    for label_key, label_val in _MANAGED_LABELS:
        for network in engine.networks.list(filters={"label": f"{label_key}={label_val}"}):
            net_name = str(getattr(network, "name", "") or "")
            if net_name in _BUILTIN_NETWORK_NAMES:
                continue
            if not _is_managed_labels(_network_labels(network)):
                continue
            nid = getattr(network, "id", None) or net_name or id(network)
            seen.setdefault(nid, network)
    return list(seen.values())


def get_managed_sandbox_counts(
    *,
    client: docker.DockerClient | None = None,
) -> dict[str, int]:
    """Return counts of ShadowLens/DeepAudit managed containers, volumes, and networks."""
    engine = client
    owns_client = client is None
    try:
        if engine is None:
            engine = create_docker_client(timeout=5)
        containers = _list_managed_containers(engine)
        volumes = _list_managed_volumes(engine)
        networks = _list_managed_networks(engine)
        return {
            "managed_containers": len(containers),
            "managed_volumes": len(volumes),
            "managed_networks": len(networks),
        }
    except Exception:
        return {"managed_containers": 0, "managed_volumes": 0, "managed_networks": 0}
    finally:
        if owns_client and engine is not None:
            with suppress(Exception):
                engine.close()


def _cleanup_stale_temp_dirs(max_age_seconds: float, now_ts: float) -> tuple[int, list[str]]:
    removed = 0
    errors: list[str] = []
    root = _TEMP_CLEANUP_ROOT
    if not root.is_dir():
        return 0, []
    try:
        entries = list(root.iterdir())
    except OSError as exc:
        return 0, [f"temp dir scan failed: {exc}"]
    for entry in entries:
        if not entry.name.startswith(_TEMP_DIR_PREFIXES):
            continue
        try:
            if entry.is_symlink() or not entry.is_dir():
                continue
            mtime = entry.stat().st_mtime
            if now_ts - mtime >= max_age_seconds:
                shutil.rmtree(entry)
                removed += 1
        except FileNotFoundError:
            continue
        except Exception as exc:
            errors.append(f"temp dir {entry.name}: {exc}")
    return removed, errors


async def cleanup_managed_sandboxes(
    max_age_seconds: float = 7200.0,
    *,
    client: docker.DockerClient | None = None,
    active_task_ids: Collection[str] = (),
    remove_stopped: bool = True,
    cleanup_temp_dirs: bool = True,
) -> dict[str, Any]:
    """Clean up orphaned managed containers, volumes, and temp dirs using strict label isolation."""
    if not math.isfinite(max_age_seconds) or max_age_seconds < 0:
        raise ValueError("Expected a nonnegative maximum age")

    active_ids = {str(tid).strip() for tid in active_task_ids if str(tid or "").strip()}

    def cleanup() -> dict[str, Any]:
        containers_removed = 0
        volumes_removed = 0
        networks_removed = 0
        temp_dirs_removed = 0
        errors: list[str] = []
        now = datetime.now(UTC)

        engine = client
        owns_client = client is None
        try:
            if engine is None:
                engine = create_docker_client(timeout=10)
        except Exception as exc:
            errors.append(f"Docker unavailable: {exc}")
            engine = None

        if engine is not None:
            try:
                kept_containers: list[Any] = []
                containers_listed_ok = True
                try:
                    managed_containers = _list_managed_containers(engine)
                except Exception as exc:
                    managed_containers = []
                    containers_listed_ok = False
                    errors.append(f"list managed containers: {exc}")

                for container in managed_containers:
                    labels = _container_labels(container)
                    if not _is_managed_labels(labels):
                        continue
                    task_id = _extract_task_id(labels)
                    if task_id and task_id in active_ids:
                        kept_containers.append(container)
                        continue
                    status = _container_status(container)
                    attrs = getattr(container, "attrs", None)
                    created = _parse_docker_timestamp(
                        attrs.get("Created") if isinstance(attrs, dict) else None
                    )
                    is_old = (
                        created is not None and (now - created).total_seconds() >= max_age_seconds
                    )
                    should_remove = (remove_stopped and status in {"exited", "dead"}) or is_old
                    if not should_remove:
                        kept_containers.append(container)
                        continue
                    try:
                        _remove(container)
                        containers_removed += 1
                    except Exception as exc:
                        kept_containers.append(container)
                        cname = getattr(container, "name", None) or getattr(
                            container, "id", "unknown"
                        )
                        errors.append(f"container {cname}: {exc}")

                in_use_volumes: set[str] = set()
                in_use_network_ids: set[str] = set()
                in_use_network_names: set[str] = set()
                for kept in kept_containers:
                    in_use_volumes.update(_container_mount_names(kept))
                    nids, nnames = _container_network_refs(kept)
                    in_use_network_ids.update(nids)
                    in_use_network_names.update(nnames)
                running_listed_ok = True
                try:
                    for running in engine.containers.list(filters={"status": "running"}):
                        in_use_volumes.update(_container_mount_names(running))
                        nids, nnames = _container_network_refs(running)
                        in_use_network_ids.update(nids)
                        in_use_network_names.update(nnames)
                except Exception as exc:
                    running_listed_ok = False
                    errors.append(f"list running containers: {exc}")

                if not (containers_listed_ok and running_listed_ok):
                    managed_volumes = []
                    managed_networks = []
                else:
                    try:
                        managed_volumes = _list_managed_volumes(engine)
                    except Exception as exc:
                        managed_volumes = []
                        errors.append(f"list managed volumes: {exc}")

                    for volume in managed_volumes:
                        labels = _volume_labels(volume)
                        if not _is_managed_labels(labels):
                            continue
                        vol_name = str(getattr(volume, "name", "") or "")
                        if not vol_name or vol_name in in_use_volumes:
                            continue
                        task_id = _extract_task_id(labels)
                        if task_id and task_id in active_ids:
                            continue
                        is_ephemeral = labels.get("deepaudit.ephemeral") == "true"
                        attrs = getattr(volume, "attrs", None)
                        created = _parse_docker_timestamp(
                            attrs.get("CreatedAt") if isinstance(attrs, dict) else None
                        )
                        is_old = (
                            created is not None
                            and (now - created).total_seconds() >= max_age_seconds
                        )
                        if not (is_ephemeral or is_old):
                            continue
                        try:
                            volume.remove(force=True)
                            volumes_removed += 1
                        except NotFound:
                            continue
                        except Exception as exc:
                            errors.append(f"volume {vol_name}: {exc}")

                    try:
                        managed_networks = _list_managed_networks(engine)
                    except Exception as exc:
                        managed_networks = []
                        errors.append(f"list managed networks: {exc}")

                    for network in managed_networks:
                        net_name = str(getattr(network, "name", "") or "")
                        if net_name in _BUILTIN_NETWORK_NAMES:
                            continue
                        try:
                            network.reload()
                        except NotFound:
                            continue
                        except Exception:
                            pass
                        labels = _network_labels(network)
                        if not _is_managed_labels(labels):
                            continue
                        net_id = str(getattr(network, "id", "") or "")
                        if (net_id and net_id in in_use_network_ids) or (
                            net_name and net_name in in_use_network_names
                        ):
                            continue
                        task_id = _extract_task_id(labels)
                        if task_id and task_id in active_ids:
                            continue
                        attrs = getattr(network, "attrs", None)
                        attached = attrs.get("Containers") if isinstance(attrs, dict) else None
                        if isinstance(attached, dict) and attached:
                            continue
                        created = _parse_docker_timestamp(
                            attrs.get("Created") if isinstance(attrs, dict) else None
                        )
                        is_old = (
                            created is not None
                            and (now - created).total_seconds() >= max_age_seconds
                        )
                        if not (remove_stopped or is_old):
                            continue
                        try:
                            network.remove()
                            networks_removed += 1
                        except NotFound:
                            continue
                        except Exception as exc:
                            errors.append(f"network {net_name or net_id or 'unknown'}: {exc}")
            finally:
                if owns_client:
                    with suppress(Exception):
                        engine.close()

        if cleanup_temp_dirs:
            temp_dirs_removed, temp_errors = _cleanup_stale_temp_dirs(
                max_age_seconds, now.timestamp()
            )
            errors.extend(temp_errors)

        return {
            "containers_removed": containers_removed,
            "volumes_removed": volumes_removed,
            "networks_removed": networks_removed,
            "temp_dirs_removed": temp_dirs_removed,
            "errors": errors,
        }

    return await asyncio.to_thread(cleanup)


async def cleanup_orphaned_containers(
    max_age_seconds: float = 86_400,
    *,
    client: docker.DockerClient | None = None,
    active_task_ids: Collection[str] = (),
) -> int:
    """Remove old managed containers, exempting any task IDs still owned by the caller."""
    if not math.isfinite(max_age_seconds) or max_age_seconds < 0:
        raise ValueError("Expected a nonnegative maximum age")

    def cleanup() -> int:
        engine = client or create_docker_client()
        try:
            now = datetime.now(UTC)
            removed = 0
            for container in engine.containers.list(
                all=True, filters={"label": "deepaudit.managed=true"}
            ):
                if container.labels.get("deepaudit.task_id") in active_task_ids:
                    continue
                created = _parse_docker_timestamp(container.attrs.get("Created"))
                if created is not None and (now - created).total_seconds() >= max_age_seconds:
                    _remove(container)
                    removed += 1
            return removed
        finally:
            if client is None:
                engine.close()

    return await asyncio.to_thread(cleanup)


class LocalProcessSandbox:
    """Explicit test double for trusted local commands. Workdirs map to private copies.

    Commands see native host paths and permissions. Production isolation requires Docker.
    """

    def __init__(self, project_root: Path | None = None):
        self._root = project_root
        self._temp: tempfile.TemporaryDirectory | None = None
        self._processes: set[asyncio.subprocess.Process] = set()
        self._lifecycle = asyncio.Lock()

    async def __aenter__(self) -> Self:
        if self._root is not None:
            await self.start(self._root)
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    async def start(self, project_root: Path) -> None:
        root = Path(project_root).resolve(strict=True)
        if not root.is_dir():
            raise NotADirectoryError(root)
        async with self._lifecycle:
            if self._temp:
                if self._root != root:
                    raise RuntimeError("This task already has a different workspace")
                return
            temp = tempfile.TemporaryDirectory(prefix="deepaudit-test-")
            base = Path(temp.name)

            def prepare() -> None:
                (base / "work").mkdir()
                with project_archive(root, ()) as file, tarfile.open(fileobj=file) as archive:
                    archive.extractall(base / "workspace", filter="tar")

            job = asyncio.create_task(asyncio.to_thread(prepare))
            try:
                await asyncio.shield(job)
            except BaseException:
                try:
                    await job
                finally:
                    temp.cleanup()
                raise
            self._temp, self._root = temp, root

    def _path(self, path: str) -> Path:
        if self._temp is None:
            raise RuntimeError("Sandbox has not been started")
        base = Path(self._temp.name).resolve()
        directory = (base / path.lstrip("/")).resolve()
        if not any(directory.is_relative_to(base / name) for name in ("work", "workspace")):
            raise ValueError("Expected a workdir under /workspace or /work")
        return directory

    @staticmethod
    def _kill(process: asyncio.subprocess.Process) -> None:
        with suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)

    async def exec(
        self,
        cmd: list[str] | str,
        workdir: str = "/workspace",
        timeout: float = 60.0,
        env: dict[str, str] | None = None,
        max_output_bytes: int = 512_000,
    ) -> ExecResult:
        argv = _argv(cmd, timeout, max_output_bytes)
        sanitized_env = _validate_exec_env(env)
        output = _Output(max_output_bytes)
        async with self._lifecycle:
            process = await asyncio.create_subprocess_exec(
                *argv,
                cwd=self._path(workdir),
                env={**os.environ, **(sanitized_env or {})},
                start_new_session=True,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            self._processes.add(process)

        async def drain(stream: asyncio.StreamReader, destination: bytearray) -> None:
            while chunk := await stream.read(64 * 1024):
                output.append(destination, chunk)

        assert process.stdout is not None and process.stderr is not None  # stdout/stderr=PIPE
        done = asyncio.gather(
            process.wait(),
            drain(process.stdout, output.stdout),
            drain(process.stderr, output.stderr),
        )
        try:
            await asyncio.wait_for(asyncio.shield(done), timeout)
        except (TimeoutError, asyncio.CancelledError) as exc:
            self._kill(process)
            await done
            if isinstance(exc, asyncio.CancelledError):
                raise
            return output.result(124, True)
        finally:
            self._processes.discard(process)
        assert process.returncode is not None  # process.wait() completed in `done`
        return output.result(process.returncode, False)

    async def write_work_file(self, rel_path: str, content: str | bytes) -> None:
        data = content.encode() if isinstance(content, str) else content
        async with self._lifecycle:
            await asyncio.to_thread(
                _work_files.transfer,
                str(self._path("/work")),
                rel_path,
                io.BytesIO(data),
                write=True,
            )

    async def read_work_file(self, rel_path: str) -> bytes:
        output = io.BytesIO()
        async with self._lifecycle:
            await asyncio.to_thread(
                _work_files.transfer, str(self._path("/work")), rel_path, output, write=False
            )
        return output.getvalue()

    async def close(self) -> None:
        async with self._lifecycle:
            for process in self._processes:
                self._kill(process)
            await asyncio.gather(*(process.wait() for process in self._processes))
            if self._temp:
                await asyncio.to_thread(self._temp.cleanup)
                self._temp = None
