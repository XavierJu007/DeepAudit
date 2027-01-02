"""Regression tests for ShadowLens v33.0 Wave 8 (w8-fix-pv).

Covers:
- P1-1: Ephemeral named Docker volumes + put_archive() for patch verification & dual-proof,
  verified against docker/socket-proxy/proxy.py validate_container_create.
- P2-1: entrypoint=[""] (Moby ENTRYPOINT clear) in container_runner.py & container_lifecycle.py,
  plus ManagedLiveStack ephemeral labels and direct internal network_mode alignment.
- P2-2: .git metadata stripping in archive.py & scan.py without probing host git HEAD SHA.
- P2-3: Joined cancellable extraction & off-loop rmtree in endpoints/patch_verification.py,
  _TEMP_DIR_PREFIXES in sandbox/manager.py, diff_engine ancestor collision atomicity,
  and archive.py backslash dir / file-vs-dir collision ArchiveError.
- w8-rev-5 P2-1: Zero symlinks=True across patch_verification_service facade and subpackage.
"""

from __future__ import annotations

import asyncio
import importlib.util
import io
import os
import subprocess
import tarfile
import time
import zipfile
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import docker
import docker.errors
import docker.models.containers as docker_containers
import pytest
import requests.exceptions
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints import patch_verification as pv_endpoint
from app.api.v1.endpoints import scan as scan_endpoint
from app.models.audit import AuditTask
from app.services import archive
from app.services import patch_verification_service as pvs
from app.services.audit_engine.sandbox import manager as sandbox_manager
from app.services.audit_engine.sandbox.live_stack.container_lifecycle import ManagedLiveStack
from app.services.audit_engine.sandbox.live_stack.models_and_helpers import StackBlueprint

REPO_ROOT = Path(__file__).resolve().parents[2]
PROXY_PATH = REPO_ROOT / "docker" / "socket-proxy" / "proxy.py"

_SIMPLE_DIFF = (
    "--- a/app.py\n"
    "+++ b/app.py\n"
    "@@ -1,2 +1,2 @@\n"
    " def check(x):\n"
    "-    return True\n"
    "+    return x == 'ok'\n"
)


def _load_socket_proxy() -> Any:
    spec = importlib.util.spec_from_file_location("shadowlens_socket_proxy_w8_pv", PROXY_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _docker_create_payload_from_kwargs(run_kwargs: dict[str, Any]) -> dict[str, Any]:
    """Serialize high-level docker-py containers.create(**kwargs) into Docker Engine JSON."""
    kwargs = dict(run_kwargs)
    kwargs.pop("name", None)
    kwargs["version"] = "1.45"
    create_args = docker_containers._create_container_args(kwargs)
    api = docker.APIClient(base_url="http://127.0.0.1:2375", version="1.45")
    return api.create_container_config(**create_args)


class _RecordingVolume:
    def __init__(self, name: str, labels: dict[str, str]) -> None:
        self.name = name
        self.labels = dict(labels)
        self.attrs = {"Name": name, "Labels": dict(labels)}
        self.removed_force: list[bool] = []

    def remove(self, force: bool = False) -> None:
        self.removed_force.append(force)


class _RecordingContainer:
    def __init__(
        self,
        *,
        exit_code: int = 0,
        stdout: bytes = b"ok\n",
        stderr: bytes = b"",
        put_archive_result: bool = True,
        put_archive_error: Exception | None = None,
        start_error: Exception | None = None,
        wait_error: Exception | None = None,
    ) -> None:
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr
        self.put_archive_result = put_archive_result
        self.put_archive_error = put_archive_error
        self.start_error = start_error
        self.wait_error = wait_error
        self.events: list[str] = []
        self.uploaded_archives: list[tuple[str, bytes]] = []
        self.removed: list[tuple[bool, bool]] = []

    def put_archive(self, path: str, data: Any) -> bool:
        self.events.append(f"put_archive:{path}")
        raw = data.read() if hasattr(data, "read") else bytes(data)
        self.uploaded_archives.append((path, raw))
        if self.put_archive_error is not None:
            raise self.put_archive_error
        return self.put_archive_result

    def start(self) -> None:
        self.events.append("start")
        if self.start_error is not None:
            raise self.start_error

    def wait(self, timeout: int | None = None) -> dict[str, int]:
        del timeout
        self.events.append("wait")
        if self.wait_error is not None:
            raise self.wait_error
        return {"StatusCode": self.exit_code}

    def logs(self, stdout: bool = True, stderr: bool = False, tail: int = 2000) -> bytes:
        del tail
        return self.stdout if stdout else self.stderr

    def remove(self, force: bool = False, v: bool = False) -> None:
        self.events.append("remove")
        self.removed.append((force, v))


class _RecordingDockerClient(docker.DockerClient):
    """Real docker.DockerClient subclass exercising the exact create -> put_archive -> start path."""

    def __init__(
        self,
        *,
        container: _RecordingContainer | None = None,
        image_error: Exception | None = None,
        volume_create_errors: list[Exception | None] | None = None,
    ) -> None:
        self._container = container or _RecordingContainer()
        self._image_error = image_error
        self._volume_create_errors = list(volume_create_errors or [])
        self.created_volumes: list[_RecordingVolume] = []
        self.create_kwargs: list[dict[str, Any]] = []
        self.images_checked: list[str] = []
        self.closed = False

        client_self = self

        class _ImagesAPI:
            def get(self, image: str) -> SimpleNamespace:
                client_self.images_checked.append(image)
                if client_self._image_error is not None:
                    raise client_self._image_error
                return SimpleNamespace(id="sha256:local")

        class _VolumesAPI:
            def create(self, *, name: str, labels: dict[str, str] | None = None) -> _RecordingVolume:
                err = (
                    client_self._volume_create_errors.pop(0)
                    if client_self._volume_create_errors
                    else None
                )
                if err is not None:
                    raise err
                vol = _RecordingVolume(name=name, labels=dict(labels or {}))
                client_self.created_volumes.append(vol)
                return vol

            def get(self, name: str) -> _RecordingVolume:
                for vol in client_self.created_volumes:
                    if vol.name == name:
                        return vol
                raise docker.errors.NotFound(name)

        class _ContainersAPI:
            def create(self, **kwargs: Any) -> _RecordingContainer:
                client_self.create_kwargs.append(kwargs)
                return client_self._container

            def run(self, **kwargs: Any) -> Any:
                raise AssertionError(f"containers.run must not be called on DockerClient: {kwargs}")

        self._images = _ImagesAPI()
        self._volumes = _VolumesAPI()
        self._containers = _ContainersAPI()

    @property
    def images(self) -> Any:
        return self._images

    @property
    def volumes(self) -> Any:
        return self._volumes

    @property
    def containers(self) -> Any:
        return self._containers

    def close(self) -> None:
        self.closed = True


def _tar_members(raw: bytes) -> dict[str, tarfile.TarInfo]:
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r") as tf:
        return {m.name: m for m in tf.getmembers()}


# ---------------------------------------------------------------------------
# 1. P1-1 & P2-1: Patch Verification + Dual-Proof Named Volumes, put_archive,
#    entrypoint=[""], Socket Proxy Compatibility, and Cleanup on Error
# ---------------------------------------------------------------------------


def test_patch_verify_and_dual_proof_pass_socket_proxy_and_populate_via_put_archive(
    tmp_path: Path,
) -> None:
    proxy = _load_socket_proxy()

    outside = tmp_path / "host_secret.txt"
    outside.write_text("TOP_SECRET", encoding="utf-8")

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "app.py").write_text("def check(x):\n    return True\n", encoding="utf-8")
    (ws / ".git").mkdir()
    (ws / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    (ws / "link.py").symlink_to(outside)
    os.mkfifo(ws / "trap.fifo")

    # 1) _execute_in_temp_workspace
    pv_container = _RecordingContainer(exit_code=0, stdout=b"1 passed\n")
    pv_client = _RecordingDockerClient(container=pv_container)

    outcome, exit_code, *_ = pvs._execute_in_temp_workspace(
        project_id="proj-proxy-1",
        source_root=ws,
        patch_text=_SIMPLE_DIFF,
        docker_image="python:3.12-slim-bookworm",
        command_argv=["pytest", "-q"],
        working_subdir=".",
        timeout_seconds=15,
        network_disabled=False,
        has_profile_or_preset=True,
        docker_client_factory=lambda: pv_client,
    )

    assert outcome == pvs.OUTCOME_TESTS_PASSED
    assert exit_code == 0
    assert pv_client.closed is True
    assert len(pv_client.created_volumes) == 1
    pv_vol = pv_client.created_volumes[0]
    assert pv_vol.name.startswith("shadowlens-pv-")
    for k in ("shadowlens.managed", "deepaudit.managed", "deepaudit.ephemeral", "shadowlens.ephemeral"):
        assert pv_vol.labels[k] == "true"
    assert pv_vol.removed_force == [True]
    assert pv_container.removed == [(True, True)]
    assert pv_container.events == ["put_archive:/workspace", "start", "wait", "remove"]

    pv_kwargs = pv_client.create_kwargs[0]
    assert pv_kwargs["entrypoint"] == [""]
    assert pv_kwargs["network_mode"] == "none"
    assert list(pv_kwargs["volumes"].keys()) == [pv_vol.name]
    assert not any(k.startswith("/") for k in pv_kwargs["volumes"])

    # Real Docker Engine JSON payload passes socket-proxy validate_container_create.
    pv_payload = _docker_create_payload_from_kwargs(pv_kwargs)
    assert pv_payload["Entrypoint"] == [""]
    assert pv_payload["HostConfig"]["Binds"] == [f"{pv_vol.name}:/workspace:rw"]
    proxy.validate_container_create(pv_payload)

    # Uploaded workspace tar contains patched app.py owned by 65534:65534 and skips .git/symlink/fifo.
    assert len(pv_container.uploaded_archives) == 1
    dest, raw_tar = pv_container.uploaded_archives[0]
    assert dest == "/workspace"
    members = _tar_members(raw_tar)
    assert "app.py" in members
    assert members["app.py"].uid == 65534 and members["app.py"].gid == 65534
    assert members["."].uid == 65534 and members["."].mode == 0o755
    assert not any(bad in members for bad in (".git", ".git/config", "link.py", "trap.fifo"))

    # 2) _run_isolated_container with poc_dir + extra_ro_volumes
    poc_dir = tmp_path / "poc"
    poc_dir.mkdir()
    (poc_dir / "poc.py").write_text("print('SHADOWLENS_VULN_CONFIRMED')\n", encoding="utf-8")
    (poc_dir / "evil_link.py").symlink_to(outside)

    dp_container = _RecordingContainer(exit_code=0, stdout=b"SHADOWLENS_VULN_CONFIRMED\n")
    dp_client = _RecordingDockerClient(container=dp_container)

    status, code2, *_ = pvs._run_isolated_container(
        image="golang:1.22-alpine",
        command_argv=["python3", "/shadowlens_poc/poc.py"],
        workspace_copy=ws,
        working_subdir=".",
        timeout_seconds=15,
        docker_client_factory=lambda: dp_client,
        purpose="dual-proof-before",
        project_id="proj-proxy-1",
        poc_dir=poc_dir,
        extra_ro_volumes={"shadowlens-base-go": "/go-base"},
    )

    assert status == "ok" and code2 == 0
    assert dp_client.closed is True
    assert len(dp_client.created_volumes) == 2
    vol_names = [v.name for v in dp_client.created_volumes]
    assert vol_names[0].startswith("shadowlens-dp-")
    assert vol_names[1].startswith("shadowlens-dp-poc-")
    for vol in dp_client.created_volumes:
        for k in (
            "shadowlens.managed",
            "deepaudit.managed",
            "deepaudit.ephemeral",
            "shadowlens.ephemeral",
        ):
            assert vol.labels[k] == "true"
        assert vol.removed_force == [True]
    assert dp_container.removed == [(True, True)]
    assert dp_container.events == [
        "put_archive:/workspace",
        "put_archive:/shadowlens_poc",
        "start",
        "wait",
        "remove",
    ]

    dp_kwargs = dp_client.create_kwargs[0]
    assert dp_kwargs["entrypoint"] == [""]
    assert dp_kwargs["network_mode"] == "none"
    assert not any(k.startswith("/") for k in dp_kwargs["volumes"])
    dp_payload = _docker_create_payload_from_kwargs(dp_kwargs)
    assert dp_payload["Entrypoint"] == [""]
    proxy.validate_container_create(dp_payload)

    # PoC tar is owned by 0:0 with read-only permissions (0555/0444) and skips symlinks.
    poc_dest, poc_raw = dp_container.uploaded_archives[1]
    assert poc_dest == "/shadowlens_poc"
    poc_members = _tar_members(poc_raw)
    assert "poc.py" in poc_members and "evil_link.py" not in poc_members
    assert poc_members["."].uid == 0 and poc_members["."].mode == 0o555
    assert poc_members["poc.py"].uid == 0 and poc_members["poc.py"].mode == 0o444


@pytest.mark.parametrize(
    "scenario,client_kwargs,expected_outcome",
    [
        (
            "image_not_found",
            {"image_error": docker.errors.ImageNotFound("not cached")},
            pvs.OUTCOME_SANDBOX_UNAVAILABLE,
        ),
        (
            "put_archive_false",
            {"container": _RecordingContainer(put_archive_result=False)},
            pvs.OUTCOME_SANDBOX_UNAVAILABLE,
        ),
        (
            "start_error",
            {"container": _RecordingContainer(start_error=docker.errors.APIError("start boom"))},
            pvs.OUTCOME_SANDBOX_UNAVAILABLE,
        ),
        (
            "wait_timeout",
            {"container": _RecordingContainer(wait_error=requests.exceptions.ReadTimeout("slow"))},
            pvs.OUTCOME_TIMED_OUT,
        ),
    ],
)
def test_ephemeral_volumes_and_containers_cleaned_up_on_all_errors(
    tmp_path: Path,
    scenario: str,
    client_kwargs: dict[str, Any],
    expected_outcome: str,
) -> None:
    ws = tmp_path / f"ws-{scenario}"
    ws.mkdir()
    (ws / "app.py").write_text("def check(x):\n    return True\n", encoding="utf-8")

    client = _RecordingDockerClient(**client_kwargs)
    outcome, *_ = pvs._execute_in_temp_workspace(
        project_id="proj-err",
        source_root=ws,
        patch_text=_SIMPLE_DIFF,
        docker_image="python:3.12-slim-bookworm",
        command_argv=["pytest", "-q"],
        working_subdir=".",
        timeout_seconds=10,
        network_disabled=True,
        has_profile_or_preset=True,
        docker_client_factory=lambda: client,
    )
    assert outcome == expected_outcome
    assert client.closed is True
    assert len(client.created_volumes) == 1
    assert client.created_volumes[0].removed_force == [True]
    if client.create_kwargs:
        assert client._container.removed == [(True, True)]


def test_dual_proof_cleans_first_volume_when_poc_volume_creation_fails(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "app.py").write_text("x = 1\n", encoding="utf-8")
    poc = tmp_path / "poc"
    poc.mkdir()
    (poc / "poc.py").write_text("print('hi')\n", encoding="utf-8")

    client = _RecordingDockerClient(
        volume_create_errors=[None, docker.errors.APIError("poc vol quota")]
    )
    status, *_ = pvs._run_isolated_container(
        image="python:3.12-slim-bookworm",
        command_argv=["python3", "/shadowlens_poc/poc.py"],
        workspace_copy=ws,
        working_subdir=".",
        timeout_seconds=10,
        docker_client_factory=lambda: client,
        purpose="dual-proof-err",
        poc_dir=poc,
    )
    assert status == "unavailable"
    assert client.closed is True
    assert len(client.created_volumes) == 1
    assert client.created_volumes[0].removed_force == [True]


def test_pvs_attr_two_arg_start_container_monkeypatch_remains_compatible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "app.py").write_text("def check(x):\n    return True\n", encoding="utf-8")

    captured: list[dict[str, Any]] = []
    fake_container = _RecordingContainer(exit_code=0, stdout=b"ok\n")

    def _legacy_two_arg_start(client: Any, run_kwargs: dict[str, Any]) -> Any:
        del client
        captured.append(run_kwargs)
        return fake_container

    monkeypatch.setattr(pvs, "_start_local_verification_container", _legacy_two_arg_start)
    client = _RecordingDockerClient(container=fake_container)
    outcome, exit_code, *_ = pvs._execute_in_temp_workspace(
        project_id="proj-compat",
        source_root=ws,
        patch_text=_SIMPLE_DIFF,
        docker_image="python:3.12-slim-bookworm",
        command_argv=["pytest", "-q"],
        working_subdir=".",
        timeout_seconds=10,
        network_disabled=True,
        has_profile_or_preset=True,
        docker_client_factory=lambda: client,
    )
    assert outcome == pvs.OUTCOME_TESTS_PASSED and exit_code == 0
    assert len(captured) == 1 and captured[0]["entrypoint"] == [""]
    assert client.created_volumes[0].removed_force == [True]


# ---------------------------------------------------------------------------
# 2. P2-1 & #1182: ManagedLiveStack entrypoint=[""], ephemeral labels, network_mode
# ---------------------------------------------------------------------------


def test_live_stack_builders_and_probes_use_clear_entrypoint_ephemeral_labels_and_internal_network(
    tmp_path: Path,
) -> None:
    proxy = _load_socket_proxy()
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pom.xml").write_text("<project/>", encoding="utf-8")
    (repo / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
    (repo / "go.mod").write_text("module example.com/t\ngo 1.22\n", encoding="utf-8")
    (repo / "package.json").write_text('{"dependencies":{"express":"^4.0.0"}}', encoding="utf-8")

    created_kwargs: list[dict[str, Any]] = []
    client = MagicMock()
    net = MagicMock()
    net.name = "shadowlens-net-ep-test"
    net.id = "net-id-1"
    net.disconnect = MagicMock()
    net.connect = MagicMock()

    def _fake_vol_create(**kwargs: Any) -> MagicMock:
        v = MagicMock()
        v.name = kwargs["name"]
        v.attrs = {"Name": kwargs["name"], "Labels": kwargs.get("labels", {})}
        return v

    client.volumes.create.side_effect = _fake_vol_create
    client.volumes.get.side_effect = docker.errors.NotFound("missing")

    def _fake_create(**kwargs: Any) -> MagicMock:
        created_kwargs.append(kwargs)
        c = MagicMock()
        c.name = kwargs["name"]
        c.put_archive.return_value = True
        c.wait.return_value = {"StatusCode": 0}
        c.logs.return_value = b"[]"
        attached_net = kwargs.get("network_mode") or "bridge"
        c.attrs = {"NetworkSettings": {"Networks": {attached_net: {"NetworkID": "net-id-1"}}}}
        return c

    client.containers.create.side_effect = _fake_create

    bp = StackBlueprint(language="python", framework="flask")
    stack = ManagedLiveStack(
        bp,
        repo,
        task_id="task-ep-1",
        stack_id="ep-test",
        client=client,
        allow_dependency_cache=True,
    )
    stack._network = net

    # Exercise all 5 entrypoint=[""] container creation sites.
    out_vol = stack._create_ephemeral_volume(client, "out")
    stack._build_maven_jar_into_volume(client, out_vol)
    stack._run_offline_probe_container(
        client, role="py-probe", image="python:3.12-slim", command=["python3", "--version"]
    )
    stack._build_python_deps_into_volume(
        client, image="python:3.12-slim", missing_modules=["flask"]
    )
    stack._build_go_binary_into_volume(
        client, build_image="golang:1.22-alpine", main_pkg=".", requires_cgo=False
    )
    stack._build_node_deps_into_volume(client, npm_image="node:20-slim", has_lockfile=False)

    # Also verify runtime container attaches internal network directly with alias reconnect.
    stack._create_hardened_container(
        client,
        role="app",
        image="python:3.12-slim",
        command=["python3", "-m", "http.server"],
        alias="app",
        attach_internal_network=True,
    )

    by_role = {kw["labels"]["shadowlens.role"]: kw for kw in created_kwargs}
    for role in ("maven-build", "py-probe", "py-deps-build", "go-build", "node-deps-build"):
        kw = by_role[role]
        assert kw["entrypoint"] == [""], f"{role} must clear ENTRYPOINT with ['']"
        assert kw["labels"]["shadowlens.ephemeral"] == "true"
        assert kw["labels"]["deepaudit.ephemeral"] == "true"
        assert kw["labels"]["shadowlens.managed"] == "true"
        assert kw["labels"]["deepaudit.managed"] == "true"
        payload = _docker_create_payload_from_kwargs(kw)
        assert payload["Entrypoint"] == [""]
        proxy.validate_container_create(payload)

    app_kw = by_role["app"]
    assert app_kw["network_mode"] == net.name
    assert app_kw["labels"]["shadowlens.ephemeral"] == "true"
    assert app_kw["labels"]["deepaudit.ephemeral"] == "true"
    proxy.validate_container_create(_docker_create_payload_from_kwargs(app_kw))
    # Already on net.name -> disconnected from net and reconnected with alias=['app'], never touching bridge.
    net.disconnect.assert_called_once()
    net.connect.assert_called_once()
    assert net.connect.call_args.kwargs["aliases"] == ["app"]
    client.networks.get.assert_not_called()


# ---------------------------------------------------------------------------
# 3. P2-2: ZIP .git Stripping & No Host Git HEAD SHA Probe in scan.py
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_zip_extract_and_scan_strip_git_metadata_and_skip_host_sha_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Create a real host git repository with a known HEAD commit SHA.
    host_repo = tmp_path / "host_repo"
    host_repo.mkdir()
    subprocess.run(["git", "init"], cwd=host_repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@example.test"], cwd=host_repo, check=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=host_repo, check=True)
    (host_repo / "secret.py").write_text("SECRET = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=host_repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=host_repo, check=True, capture_output=True)
    host_head_sha = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=host_repo, text=True
    ).strip()

    # Craft a ZIP with a malicious `.git` file pointing at host_repo/.git plus nested `.git` dirs.
    zip_path = tmp_path / "malicious.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr(".git", f"gitdir: {host_repo / '.git'}\n")
        zf.writestr("sub/.git/config", "[core]\n\tfsmonitor = false\n")
        zf.writestr("nested\\.GIT\\HEAD", "ref: refs/heads/main\n")
        zf.writestr("app.py", "def ok():\n    return 42\n")

    # 1) archive.extract_zip strips every .git file/dir while preserving valid app.py.
    out_dir = tmp_path / "extracted"
    with zipfile.ZipFile(zip_path, "r") as zf:
        archive.extract_zip(zf, str(out_dir))
    assert (out_dir / "app.py").read_text(encoding="utf-8") == "def ok():\n    return 42\n"
    assert not (out_dir / ".git").exists()
    assert not (out_dir / "sub" / ".git").exists()
    assert not (out_dir / "nested" / ".GIT").exists()

    # 2) scan.process_zip_task completes cleanly without probing host_repo HEAD SHA.
    git_calls: list[Any] = []
    real_subproc_run = subprocess.run

    def _spy_run(*args: Any, **kwargs: Any) -> Any:
        cmd = args[0] if args else kwargs.get("args")
        if isinstance(cmd, (list, tuple)) and cmd and str(cmd[0]) == "git":
            git_calls.append(cmd)
        return real_subproc_run(*args, **kwargs)

    monkeypatch.setattr(subprocess, "run", _spy_run)

    task = AuditTask(
        id="t-zip-git",
        project_id="p-zip-git",
        created_by="owner",
        task_type="zip_upload",
        status="pending",
        scan_config="{}",
    )
    creator = SimpleNamespace(id="owner", role="member", is_active=True)
    project = SimpleNamespace(id="p-zip-git", owner_id="owner", source_type="zip")
    db = MagicMock(spec=AsyncSession)
    db.get.side_effect = [task, project, creator]

    @asynccontextmanager
    async def session():
        yield db

    llm = AsyncMock()
    llm.analyze_code.return_value = {"issues": [], "quality_score": 100}
    monkeypatch.setattr(scan_endpoint, "load_project_zip", AsyncMock(return_value=str(zip_path)))
    monkeypatch.setattr(scan_endpoint, "LLMService", lambda **kwargs: llm)
    monkeypatch.setattr(
        scan_endpoint, "get_analysis_config", lambda _: {"max_analyze_files": 0, "llm_gap_ms": 0}
    )

    await scan_endpoint.process_zip_task(task.id, str(zip_path), session)
    assert task.status == "completed"
    assert task.scanned_files == 1
    assert git_calls == []
    assert getattr(task, "commit_sha", None) is None
    assert host_head_sha not in (task.scan_config or "")
    llm.analyze_code.assert_awaited_once()
    assert "Phase 0 Recon Summary" in llm.analyze_code.await_args.kwargs.get(
        "cross_file_context", ""
    )


# ---------------------------------------------------------------------------
# 4. P2-3: Joined Cancel Cleanup, _TEMP_DIR_PREFIXES, diff_engine & archive.py
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_patch_verification_workspace_joins_extraction_on_cancel_and_removes_tempdir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started = asyncio.Event()
    loop = asyncio.get_running_loop()
    state = {"worker_finished": False, "closed_while_running": False, "tmp_dir": ""}

    class _TrackedArchive:
        def __init__(self) -> None:
            self.closed = False

        def close(self) -> None:
            if not state["worker_finished"]:
                state["closed_while_running"] = True
            self.closed = True

    @asynccontextmanager
    async def _fake_open_zip(_pid: str, _owner_id: str):
        fh = _TrackedArchive()
        try:
            yield fh
        finally:
            fh.close()

    def _slow_extract(archive_file: Any, dest_dir: str, *, cancel_check=None) -> Path:
        state["tmp_dir"] = dest_dir
        loop.call_soon_threadsafe(started.set)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if cancel_check and cancel_check():
                assert archive_file.closed is False
                state["worker_finished"] = True
                raise asyncio.CancelledError("cancelled")
            time.sleep(0.005)
        raise AssertionError("cancel_check was never signalled")

    monkeypatch.setattr(pv_endpoint, "open_project_zip", _fake_open_zip)
    monkeypatch.setattr(pv_endpoint, "_extract_archive_file", _slow_extract)

    project = SimpleNamespace(id="p-cancel", owner_id="u1", source_type="zip")
    user = SimpleNamespace(id="u1", role="member")

    async def _never_called(_ws: Path) -> None:
        raise AssertionError("runner should not run after cancellation")

    task = asyncio.create_task(
        pv_endpoint._run_with_project_workspace(AsyncMock(), project, user, _never_called)
    )
    await asyncio.wait_for(started.wait(), timeout=2.0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, timeout=2.0)

    assert state["worker_finished"] is True
    assert state["closed_while_running"] is False
    assert state["tmp_dir"] and not Path(state["tmp_dir"]).exists()


def test_sandbox_manager_temp_dir_prefixes_reap_pv_and_dp_dirs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert "shadowlens-pv-" in sandbox_manager._TEMP_DIR_PREFIXES
    assert "shadowlens-dp-" in sandbox_manager._TEMP_DIR_PREFIXES

    monkeypatch.setattr(sandbox_manager, "_TEMP_CLEANUP_ROOT", tmp_path)
    old_ts = time.time() - 7200
    stale_dirs = [
        tmp_path / "shadowlens-pv-src-abc123",
        tmp_path / "shadowlens-pv-def456",
        tmp_path / "shadowlens-dp-ghi789",
    ]
    unrelated = tmp_path / "unrelated-dir"
    for d in (*stale_dirs, unrelated):
        d.mkdir()
        os.utime(d, (old_ts, old_ts))

    removed, errors = sandbox_manager._cleanup_stale_temp_dirs(3600.0, time.time())
    assert errors == []
    assert removed == len(stale_dirs)
    for d in stale_dirs:
        assert not d.exists()
    assert unrelated.exists()


def test_diff_engine_rejects_ancestor_and_intrapatch_collisions_atomically(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "a.py").write_text("x = 1\n", encoding="utf-8")
    (ws / "blocker").write_text("i am a file\n", encoding="utf-8")

    # 1) Multi-file patch: first file modifies a.py, second creates blocker/child.py -> must abort
    #    with zero partial write to a.py and no FileExistsError.
    disk_collision_patch = (
        "--- a/a.py\n"
        "+++ b/a.py\n"
        "@@ -1 +1 @@\n"
        "-x = 1\n"
        "+x = 999\n"
        "--- /dev/null\n"
        "+++ b/blocker/sub/child.py\n"
        "@@ -0,0 +1 @@\n"
        "+print('boom')\n"
    )
    ok, msg = pvs.apply_unified_patch_strict(ws, disk_collision_patch)
    assert ok is False
    assert "collides" in msg.lower()
    assert (ws / "a.py").read_text(encoding="utf-8") == "x = 1\n"
    assert (ws / "blocker").read_text(encoding="utf-8") == "i am a file\n"

    # 2) Intra-patch collision: file created first, then used as parent dir.
    intra_1 = (
        "--- /dev/null\n"
        "+++ b/newmod\n"
        "@@ -0,0 +1 @@\n"
        "+file\n"
        "--- /dev/null\n"
        "+++ b/newmod/child.py\n"
        "@@ -0,0 +1 @@\n"
        "+child\n"
    )
    ok1, msg1 = pvs.apply_unified_patch_strict(ws, intra_1)
    assert ok1 is False and "collides" in msg1.lower()
    assert not (ws / "newmod").exists()

    # 3) Intra-patch collision: child created first, then parent created as file.
    intra_2 = (
        "--- /dev/null\n"
        "+++ b/newdir/child.py\n"
        "@@ -0,0 +1 @@\n"
        "+child\n"
        "--- /dev/null\n"
        "+++ b/newdir\n"
        "@@ -0,0 +1 @@\n"
        "+file\n"
    )
    ok2, msg2 = pvs.apply_unified_patch_strict(ws, intra_2)
    assert ok2 is False and "collides" in msg2.lower()
    assert not (ws / "newdir").exists()

    # 4) Valid delete-then-replace: deleting regular file `blocker` then creating `blocker/child.py`.
    replace_patch = (
        "--- a/blocker\n"
        "+++ /dev/null\n"
        "@@ -1 +0,0 @@\n"
        "-i am a file\n"
        "--- /dev/null\n"
        "+++ b/blocker/child.py\n"
        "@@ -0,0 +1 @@\n"
        "+replaced = True\n"
    )
    ok3, _ = pvs.apply_unified_patch_strict(ws, replace_patch)
    assert ok3 is True
    assert (ws / "blocker" / "child.py").read_text(encoding="utf-8") == "replaced = True\n"


def test_archive_extract_zip_handles_backslash_dirs_and_wraps_collisions_in_archive_error(
    tmp_path: Path,
) -> None:
    # 1) Windows-style backslash directory entries extract cleanly.
    bs_buf = io.BytesIO()
    with zipfile.ZipFile(bs_buf, "w") as zf:
        zf.writestr("dir\\", b"")
        zf.writestr("dir\\sub\\", b"")
        zf.writestr("dir\\sub\\app.py", "print('win')\n")
    bs_dest = tmp_path / "bs_out"
    with zipfile.ZipFile(bs_buf, "r") as zf:
        archive.extract_zip(zf, str(bs_dest))
    assert (bs_dest / "dir" / "sub").is_dir()
    assert (bs_dest / "dir" / "sub" / "app.py").read_text(encoding="utf-8") == "print('win')\n"

    # 2) File-vs-dir collisions in all orders raise ArchiveError and leave destination empty.
    collision_cases = [
        [("foo", b"file"), ("foo/bar.py", b"x")],
        [("foo/bar.py", b"x"), ("foo", b"file")],
        [("foo", b"file"), ("foo/sub/", b"")],
        [("foo", b"file"), ("foo\\sub\\", b"")],
    ]
    for idx, entries in enumerate(collision_cases):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for name, data in entries:
                zf.writestr(name, data)
        dest = tmp_path / f"collision_{idx}"
        with zipfile.ZipFile(buf, "r") as zf:
            with pytest.raises(archive.ArchiveError, match="conflicting file and directory"):
                archive.extract_zip(zf, str(dest))
        assert list(dest.iterdir()) == []


# ---------------------------------------------------------------------------
# 5. w8-rev-5 P2-1: Zero symlinks=True across facade AND patch_verify_service_pkg
# ---------------------------------------------------------------------------


def test_patch_verify_service_pkg_contains_no_symlinks_true() -> None:
    facade = Path(pvs.__file__)
    pkg_dir = facade.with_name("patch_verify_service_pkg")
    pkg_files = sorted(pkg_dir.rglob("*.py"))
    assert len(pkg_files) >= 5
    for path in [facade, *pkg_files]:
        assert "symlinks=True" not in path.read_text(encoding="utf-8"), str(path)
