"""Unit and live Docker tests for Wave 12A sandbox lifecycle GC, tmpfs caps, doctor & CLI."""

from __future__ import annotations

import asyncio
import json
import os
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import httpx
import pytest
from app import main as app_main
from app.api import deps
from app.api.v1.api import api_router
from app.cli import shadowlens_cli
from app.core.security import create_access_token
from app.db.base import Base
from app.db.session import get_db
from app.models import AgentTask, Project, SecurityAuditLog, User
from app.services import patch_verification_service, runtime_doctor
from app.services.audit_engine.sandbox import (
    PersistentSandbox,
    SandboxProfile,
    SandboxSpec,
    cleanup_managed_sandboxes,
    get_managed_sandbox_counts,
)
from app.services.audit_engine.sandbox import manager as sandbox_manager
from docker.errors import DockerException, ImageNotFound, NotFound
from fastapi import FastAPI
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

import docker

# ---------------------------------------------------------------------------
# 1. Unit tests: ephemeral volume creation, tmpfs caps, rollback, GC & counts
# ---------------------------------------------------------------------------


async def test_create_uses_labeled_ephemeral_volume_tmpfs_caps_and_rolls_back_on_error(
    tmp_path: Path,
):
    (tmp_path / "app.py").write_text("print(1)\n", encoding="utf-8")
    client = MagicMock()
    container = client.containers.create.return_value
    container.put_archive.return_value = False  # triggers RuntimeError after create+start

    spec = SandboxSpec(task_id="task-rollback-unit")
    sandbox = PersistentSandbox(spec, client=client)

    with pytest.raises(RuntimeError, match="upload the project archive"):
        await sandbox.start(tmp_path)

    # Ephemeral volume was created with explicit managed + ephemeral + task_id labels.
    client.volumes.create.assert_called_once()
    vol_kwargs = client.volumes.create.call_args.kwargs
    vol_name = vol_kwargs["name"]
    assert vol_name.startswith("deepaudit-ws-")
    assert vol_kwargs["labels"] == {
        "deepaudit.managed": "true",
        "deepaudit.ephemeral": "true",
        "deepaudit.task_id": "task-rollback-unit",
    }

    # Container created with capped tmpfs preserving security options and named volume mount.
    create_kwargs = client.containers.create.call_args.kwargs
    assert create_kwargs["tmpfs"] == {
        "/work": "rw,nosuid,nodev,mode=0700,uid=1000,gid=1000,size=256m",
        "/tmp": "rw,nosuid,nodev,mode=1777,size=256m",
        "/var/tmp": "rw,exec,nosuid,nodev,mode=1777,size=256m",
        "/home/sandbox": "rw,nosuid,nodev,mode=0700,uid=1000,gid=1000,size=64m",
    }
    assert create_kwargs["mounts"][0]["Source"] == vol_name
    assert create_kwargs["mounts"][0]["ReadOnly"] is False

    # Failed _create() rolled back both container and ephemeral volume cleanly.
    container.remove.assert_called_once_with(force=True, v=True)
    client.volumes.get.assert_called_once_with(vol_name)
    client.volumes.get.return_value.remove.assert_called_once_with(force=True)
    assert sandbox._container is None
    assert sandbox._ephemeral_volume_name is None


async def test_create_rolls_back_container_and_volume_on_chmod_failure(tmp_path: Path):
    (tmp_path / "app.py").write_text("print(1)\n", encoding="utf-8")
    client = MagicMock()
    container = client.containers.create.return_value
    container.put_archive.return_value = True
    container.exec_run.return_value = (1, b"chmod denied")

    sandbox = PersistentSandbox(SandboxSpec(task_id="task-chmod-fail"), client=client)
    with pytest.raises(RuntimeError, match="seal /workspace"):
        await sandbox.start(tmp_path)

    vol_name = client.volumes.create.call_args.kwargs["name"]
    container.remove.assert_called_once_with(force=True, v=True)
    client.volumes.get.assert_called_once_with(vol_name)
    client.volumes.get.return_value.remove.assert_called_once_with(force=True)
    assert sandbox._container is None
    assert sandbox._ephemeral_volume_name is None


async def test_cleanup_managed_sandboxes_unit_isolation_exemption_and_temp_dirs(
    tmp_path: Path, monkeypatch
):
    now = datetime.now(UTC)

    def _mock_container(
        cid: str,
        *,
        status: str,
        age_s: float,
        labels: dict[str, str],
        mounts: list[dict] | None = None,
    ):
        c = MagicMock()
        c.id = cid
        c.name = cid
        c.status = status
        c.labels = labels
        c.attrs = {
            "Created": (now - timedelta(seconds=age_s)).isoformat(),
            "State": {"Status": status, "Running": status == "running"},
            "Config": {"Labels": labels},
            "Mounts": mounts or [],
        }
        return c

    def _mock_volume(name: str, *, age_s: float, labels: dict[str, str]):
        v = MagicMock()
        v.name = name
        v.attrs = {
            "Name": name,
            "CreatedAt": (now - timedelta(seconds=age_s)).isoformat(),
            "Labels": labels,
        }
        return v

    def _mock_network(
        net_id: str,
        name: str,
        *,
        age_s: float,
        labels: dict[str, str],
        containers: dict[str, dict] | None = None,
    ):
        # Deliberately omit `.labels` attr to mirror real docker-py Network objects!
        n = MagicMock(spec=["id", "name", "attrs", "reload", "remove"])
        n.id = net_id
        n.name = name
        n.attrs = {
            "Id": net_id,
            "Name": name,
            "Created": (now - timedelta(seconds=age_s)).isoformat(),
            "Labels": labels,
            "Containers": containers or {},
        }
        return n

    c_stopped_da = _mock_container(
        "c-stopped-da",
        status="exited",
        age_s=10,
        labels={"deepaudit.managed": "true", "deepaudit.task_id": "dead-1"},
    )
    c_running_old = _mock_container(
        "c-running-old",
        status="running",
        age_s=9000,
        labels={"shadowlens.managed": "true", "shadowlens.task_id": "dead-2"},
    )
    c_running_fresh = _mock_container(
        "c-running-fresh",
        status="running",
        age_s=30,
        labels={"deepaudit.managed": "true", "deepaudit.task_id": "fresh-1"},
        mounts=[{"Type": "volume", "Name": "vol-in-use"}],
    )
    c_active = _mock_container(
        "c-active",
        status="running",
        age_s=99999,
        labels={"deepaudit.managed": "true", "deepaudit.task_id": "active-task"},
    )
    # Defense-in-depth: even if daemon returned an unlabeled container, never touch it!
    c_unlabeled = _mock_container(
        "shadowlens-postgres",
        status="exited",
        age_s=99999,
        labels={},
    )

    v_ephemeral_orphan = _mock_volume(
        "deepaudit-ws-orphan",
        age_s=5,
        labels={
            "deepaudit.managed": "true",
            "deepaudit.ephemeral": "true",
            "deepaudit.task_id": "dead-1",
        },
    )
    v_in_use = _mock_volume(
        "vol-in-use",
        age_s=99999,
        labels={
            "deepaudit.managed": "true",
            "deepaudit.ephemeral": "true",
            "deepaudit.task_id": "fresh-1",
        },
    )
    v_active_task = _mock_volume(
        "vol-active-task",
        age_s=99999,
        labels={
            "deepaudit.managed": "true",
            "deepaudit.ephemeral": "true",
            "deepaudit.task_id": "active-task",
        },
    )
    v_managed_old = _mock_volume(
        "vol-managed-old",
        age_s=9000,
        labels={"shadowlens.managed": "true"},
    )
    v_managed_fresh = _mock_volume(
        "vol-managed-fresh",
        age_s=10,
        labels={"shadowlens.managed": "true"},
    )
    v_unlabeled = _mock_volume("nornelle-pg-data", age_s=99999, labels={})

    n_orphan = _mock_network(
        "net-orphan-id",
        "shadowlens-net-orphan",
        age_s=60,
        labels={"shadowlens.managed": "true", "shadowlens.task_id": "dead-1"},
    )
    n_active_task = _mock_network(
        "net-active-id",
        "shadowlens-net-active",
        age_s=99999,
        labels={"shadowlens.managed": "true", "shadowlens.task_id": "active-task"},
    )
    n_attached = _mock_network(
        "net-attached-id",
        "shadowlens-net-attached",
        age_s=99999,
        labels={"deepaudit.managed": "true", "deepaudit.task_id": "fresh-1"},
        containers={"c-running-fresh": {"Name": "c-running-fresh"}},
    )
    n_unlabeled = _mock_network(
        "net-unlabeled-id",
        "nornelle-sbx-net-keep",
        age_s=99999,
        labels={},
    )

    client = MagicMock()

    def fake_containers_list(*, all=False, filters=None):
        filters = filters or {}
        if filters.get("status") == "running":
            return [c_running_fresh, c_active]
        if filters.get("label") == "deepaudit.managed=true":
            return [c_stopped_da, c_running_fresh, c_active, c_unlabeled]
        if filters.get("label") == "shadowlens.managed=true":
            return [c_running_old]
        return []

    def fake_volumes_list(*, filters=None):
        filters = filters or {}
        if filters.get("label") == "deepaudit.managed=true":
            return [v_ephemeral_orphan, v_in_use, v_active_task, v_unlabeled]
        if filters.get("label") == "shadowlens.managed=true":
            return [v_managed_old, v_managed_fresh]
        return []

    def fake_networks_list(*, filters=None):
        filters = filters or {}
        if filters.get("label") == "deepaudit.managed=true":
            return [n_attached, n_unlabeled]
        if filters.get("label") == "shadowlens.managed=true":
            return [n_orphan, n_active_task]
        return []

    client.containers.list.side_effect = fake_containers_list
    client.volumes.list.side_effect = fake_volumes_list
    client.networks.list.side_effect = fake_networks_list

    # Temp dir cleanup setup
    monkeypatch.setattr(sandbox_manager, "_TEMP_CLEANUP_ROOT", tmp_path)
    stale_da = tmp_path / "deepaudit-stale-1"
    stale_patch = tmp_path / "shadowlens-patch-stale-2"
    fresh_da = tmp_path / "deepaudit-fresh-3"
    unrelated = tmp_path / "other-app-dir"
    for d in (stale_da, stale_patch, fresh_da, unrelated):
        d.mkdir()
    old_mtime = time.time() - 9000
    os.utime(stale_da, (old_mtime, old_mtime))
    os.utime(stale_patch, (old_mtime, old_mtime))
    os.utime(unrelated, (old_mtime, old_mtime))

    res = await cleanup_managed_sandboxes(
        max_age_seconds=7200.0,
        client=client,
        active_task_ids={"active-task"},
        remove_stopped=True,
        cleanup_temp_dirs=True,
    )
    assert res == {
        "containers_removed": 2,
        "volumes_removed": 2,
        "networks_removed": 1,
        "temp_dirs_removed": 2,
        "errors": [],
    }
    c_stopped_da.remove.assert_called_once_with(force=True, v=True)
    c_running_old.remove.assert_called_once_with(force=True, v=True)
    c_running_fresh.remove.assert_not_called()
    c_active.remove.assert_not_called()
    c_unlabeled.remove.assert_not_called()

    v_ephemeral_orphan.remove.assert_called_once_with(force=True)
    v_managed_old.remove.assert_called_once_with(force=True)
    v_in_use.remove.assert_not_called()
    v_active_task.remove.assert_not_called()
    v_managed_fresh.remove.assert_not_called()
    v_unlabeled.remove.assert_not_called()

    n_orphan.remove.assert_called_once_with()
    n_active_task.remove.assert_not_called()
    n_attached.remove.assert_not_called()
    n_unlabeled.remove.assert_not_called()

    assert not stale_da.exists()
    assert not stale_patch.exists()
    assert fresh_da.exists()
    assert unrelated.exists()


def test_get_managed_sandbox_counts_graceful_on_docker_error(monkeypatch):
    monkeypatch.setattr(
        sandbox_manager,
        "create_docker_client",
        lambda timeout=5: (_ for _ in ()).throw(DockerException("daemon down")),
    )
    assert get_managed_sandbox_counts() == {
        "managed_containers": 0,
        "managed_volumes": 0,
        "managed_networks": 0,
    }


def test_patch_verification_service_removes_containers_with_v_true(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")

    fake_container = MagicMock()
    fake_container.wait.return_value = {"StatusCode": 0}
    fake_container.logs.return_value = b"ok"
    fake_client = MagicMock()
    fake_client.containers.run.return_value = fake_container

    # 1. Patch verification site (~722)
    outcome, exit_code, *_ = patch_verification_service._execute_in_temp_workspace(
        project_id="proj-1",
        source_root=repo,
        patch_text="--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n",
        docker_image="python:3.12-slim",
        command_argv=["python", "-c", "print(1)"],
        working_subdir=".",
        timeout_seconds=10,
        network_disabled=True,
        has_profile_or_preset=True,
        docker_client_factory=lambda: fake_client,
    )
    assert outcome == patch_verification_service.OUTCOME_TESTS_PASSED
    assert exit_code == 0
    assert fake_client.containers.run.call_args.kwargs["labels"]["shadowlens.managed"] == "true"
    fake_container.remove.assert_called_once_with(force=True, v=True)

    # 2. Dual-proof execution site (~1094)
    fake_container.reset_mock()
    fake_client.reset_mock()
    status, code, *_ = patch_verification_service._run_isolated_container(
        workspace_copy=repo,
        image="python:3.12-slim",
        command_argv=["python", "-c", "print(1)"],
        working_subdir=".",
        timeout_seconds=10,
        purpose="dual-proof-test",
        docker_client_factory=lambda: fake_client,
    )
    assert status == "ok" and code == 0
    assert fake_client.containers.run.call_args.kwargs["labels"]["shadowlens.managed"] == "true"
    fake_container.remove.assert_called_once_with(force=True, v=True)


# ---------------------------------------------------------------------------
# 2. Lifespan startup GC + periodic reaper, Runtime Doctor, API, and CLI
# ---------------------------------------------------------------------------


async def test_main_lifespan_runs_startup_gc_swallows_docker_error_and_cancels_reaper(
    monkeypatch,
):
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setenv("SHADOWLENS_DISABLE_SCHEDULER", "1")
    monkeypatch.setenv("SHADOWLENS_DISABLE_AUTO_RESUME", "1")
    monkeypatch.delenv("SHADOWLENS_DISABLE_SANDBOX_REAPER", raising=False)

    cleanup_calls: list[dict] = []

    async def fake_cleanup(**kwargs):
        cleanup_calls.append(kwargs)
        raise DockerException("daemon offline during startup")

    reaper_cancelled = asyncio.Event()

    async def fake_reaper_loop(*, interval_seconds: float, max_age_seconds: float):
        assert interval_seconds == 600.0
        assert max_age_seconds == 7200.0
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            reaper_cancelled.set()
            raise

    fake_db = MagicMock()
    fake_db.scalars = AsyncMock(return_value=["running-task-42"])

    class _FakeWorkerPresence:
        async def __aenter__(self):
            return True

        async def __aexit__(self, *exc):
            return False

    with (
        patch.object(app_main, "AsyncSessionLocal") as mock_sessions,
        patch.object(app_main, "worker_presence", return_value=_FakeWorkerPresence()),
        patch.object(app_main, "init_db", new_callable=AsyncMock),
        patch.object(
            app_main, "recover_interrupted_v2_tasks", new_callable=AsyncMock, return_value=[]
        ),
        patch.object(app_main, "check_agent_services", new_callable=AsyncMock, return_value=[]),
        patch.object(app_main, "cleanup_managed_sandboxes", side_effect=fake_cleanup),
        patch.object(app_main, "_sandbox_reaper_loop", side_effect=fake_reaper_loop),
    ):
        mock_sessions.return_value.__aenter__.return_value = fake_db
        async with app_main.lifespan(app_main.app):
            await asyncio.sleep(0)

    assert len(cleanup_calls) == 1
    assert cleanup_calls[0]["max_age_seconds"] == 300.0
    assert cleanup_calls[0]["remove_stopped"] is True
    assert set(cleanup_calls[0]["active_task_ids"]) == {"running-task-42"}
    assert reaper_cancelled.is_set()


async def test_system_health_api_sandbox_cleanup_and_doctor_counts(
    tmp_path: Path, monkeypatch, mock_settings
):
    monkeypatch.setattr(deps, "settings", mock_settings)
    monkeypatch.setenv("SHADOWLENS_ANALYSIS_CACHE_DIR", str(tmp_path / "cache"))
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")

    @event.listens_for(engine.sync_engine, "connect")
    def enable_foreign_keys(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")

    sessions = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with sessions() as db:
        db.add_all(
            [
                User(
                    id="admin-1",
                    email="admin@example.org",
                    full_name="Admin",
                    hashed_password="x",
                    role="admin",
                    is_superuser=True,
                    is_active=True,
                ),
                User(
                    id="member-1",
                    email="member@example.org",
                    full_name="Member",
                    hashed_password="x",
                    role="member",
                    is_superuser=False,
                    is_active=True,
                ),
                Project(
                    id="proj-1",
                    name="Demo",
                    source_type="zip",
                    owner_id="admin-1",
                    is_active=True,
                ),
            ]
        )
        await db.flush()
        db.add_all(
            [
                AgentTask(
                    id="task-live",
                    project_id="proj-1",
                    created_by="admin-1",
                    engine_version="v2",
                    status="running",
                ),
                AgentTask(
                    id="task-done",
                    project_id="proj-1",
                    created_by="admin-1",
                    engine_version="v2",
                    status="completed",
                ),
            ]
        )
        await db.commit()

    app = FastAPI()
    app.include_router(api_router, prefix="/api/v1")

    async def override_db():
        async with sessions() as db:
            yield db

    app.dependency_overrides[get_db] = override_db

    # Mock runtime_doctor managed counts
    fake_docker = MagicMock()
    fake_docker.ping.return_value = True
    fake_docker.info.return_value = {"ServerVersion": "27.0"}
    fake_docker.images.get.side_effect = ImageNotFound("missing")
    monkeypatch.setattr(runtime_doctor, "create_docker_client", lambda timeout=5: fake_docker)
    monkeypatch.setattr(
        runtime_doctor,
        "get_managed_sandbox_counts",
        lambda client=None: {
            "managed_containers": 3,
            "managed_volumes": 2,
            "managed_networks": 1,
        },
    )
    monkeypatch.setattr(runtime_doctor.shutil, "which", lambda _tool: None)

    recorded_kwargs: dict = {}

    async def fake_cleanup(**kwargs):
        recorded_kwargs.update(kwargs)
        return {
            "containers_removed": 2,
            "volumes_removed": 1,
            "networks_removed": 1,
            "temp_dirs_removed": 3,
            "errors": ["failed at /Users/alice/.docker/run/docker.sock"],
        }

    from app.api.v1.endpoints import system_health

    monkeypatch.setattr(system_health, "cleanup_managed_sandboxes", fake_cleanup)

    def _hdr(uid: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {create_access_token(uid, token_version=0)}"}

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # Doctor surfaces managed_containers, managed_volumes & managed_networks.
            health = (
                await client.get("/api/v1/system/runtime-health", headers=_hdr("member-1"))
            ).json()
            assert health["managed_containers"] == 3
            assert health["managed_volumes"] == 2
            assert health["managed_networks"] == 1
            assert health["docker"]["managed_containers"] == 3
            assert health["docker"]["managed_volumes"] == 2
            assert health["docker"]["managed_networks"] == 1

            # RBAC: 401 unauthenticated, 403 non-admin, 200 admin.
            assert (await client.post("/api/v1/system/sandboxes/cleanup")).status_code == 401
            assert (
                await client.post("/api/v1/system/sandboxes/cleanup", headers=_hdr("member-1"))
            ).status_code == 403

            resp = await client.post("/api/v1/system/sandboxes/cleanup", headers=_hdr("admin-1"))
            assert resp.status_code == 200, resp.text
            payload = resp.json()
            assert payload["containers_removed"] == 2
            assert payload["volumes_removed"] == 1
            assert payload["networks_removed"] == 1
            assert payload["temp_dirs_removed"] == 3
            assert "alice" not in json.dumps(payload)
            assert "docker.sock" not in json.dumps(payload)

            assert recorded_kwargs["active_task_ids"] == {"task-live"}

        async with sessions() as db:
            logs = (
                await db.scalars(
                    select(SecurityAuditLog).where(SecurityAuditLog.action == "sandbox.cleanup")
                )
            ).all()
            assert len(logs) == 1
            assert logs[0].actor_id == "admin-1"
            assert logs[0].resource_type == "sandbox"
    finally:
        await engine.dispose()


def test_cli_doctor_cleanup_sandboxes_remote_and_local(monkeypatch, capsys):
    raw_token = "sl_cleanup_secret_token_9988"

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        assert request.url.path == "/api/v1/system/sandboxes/cleanup"
        assert request.headers.get("Authorization") == f"Bearer {raw_token}"
        return httpx.Response(
            200,
            json={
                "containers_removed": 4,
                "volumes_removed": 2,
                "temp_dirs_removed": 1,
                "errors": [],
            },
        )

    code_remote = shadowlens_cli.main(
        [
            "doctor",
            "--cleanup-sandboxes",
            "--base-url",
            "https://shadowlens.example.com",
            "--token",
            raw_token,
            "--json",
        ],
        transport=httpx.MockTransport(handler),
    )
    assert code_remote == 0
    out_remote = capsys.readouterr()
    assert raw_token not in out_remote.out and raw_token not in out_remote.err
    assert json.loads(out_remote.out)["containers_removed"] == 4

    async def fake_local_cleanup():
        return {
            "containers_removed": 1,
            "volumes_removed": 1,
            "temp_dirs_removed": 0,
            "errors": [],
        }

    monkeypatch.setattr(shadowlens_cli, "cleanup_managed_sandboxes", fake_local_cleanup)
    code_local = shadowlens_cli.main(["doctor", "--local", "--cleanup-sandboxes"])
    assert code_local == 0
    local_out = capsys.readouterr().out
    assert "containers_removed=1" in local_out
    assert "volumes_removed=1" in local_out


# ---------------------------------------------------------------------------
# 3. LIVE Docker integration tests
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def live_docker_client():
    try:
        client = docker.from_env()
        client.ping()
    except DockerException as exc:
        pytest.skip(f"Docker daemon unavailable: {exc}")
    try:
        try:
            client.images.get(SandboxProfile.BASE.image)
        except ImageNotFound:
            pytest.skip(f"Build {SandboxProfile.BASE.image} to run live Docker GC tests")
        yield client
    finally:
        client.close()


async def test_live_docker_ephemeral_volume_tmpfs_caps_and_close_cleanup(
    tmp_path: Path, live_docker_client
):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "hello.py").write_text("print('wave12a')\n", encoding="utf-8")

    task_id = f"v12a-live-{uuid4().hex[:12]}"
    spec = SandboxSpec(task_id=task_id)
    sandbox = PersistentSandbox(spec, repo, client=live_docker_client)
    volume_name: str | None = None

    try:
        async with sandbox:
            volume_name = sandbox._ephemeral_volume_name
            assert volume_name is not None and volume_name.startswith("deepaudit-ws-")

            vol = live_docker_client.volumes.get(volume_name)
            labels = vol.attrs.get("Labels") or {}
            assert labels.get("deepaudit.managed") == "true"
            assert labels.get("deepaudit.ephemeral") == "true"
            assert labels.get("deepaudit.task_id") == task_id

            # Verify tmpfs size caps inside the live container.
            (container,) = live_docker_client.containers.list(
                filters={"label": f"deepaudit.task_id={task_id}"}
            )
            tmpfs_cfg = container.attrs["HostConfig"]["Tmpfs"]
            assert "size=256m" in tmpfs_cfg["/work"]
            assert "size=256m" in tmpfs_cfg["/tmp"]
            assert "size=64m" in tmpfs_cfg["/home/sandbox"]

            df_res = await sandbox.exec(["df", "-m", "/work", "/tmp", "/home/sandbox"])
            assert df_res.exit_code == 0, df_res.stderr
            counts = get_managed_sandbox_counts(client=live_docker_client)
            assert counts["managed_containers"] >= 1
            assert counts["managed_volumes"] >= 1
    finally:
        await sandbox.close()

    assert sandbox._ephemeral_volume_name is None
    assert (
        live_docker_client.containers.list(
            all=True, filters={"label": f"deepaudit.task_id={task_id}"}
        )
        == []
    )
    assert volume_name is not None
    with pytest.raises(NotFound):
        live_docker_client.volumes.get(volume_name)


async def test_live_docker_create_failure_rolls_back_container_and_volume(
    tmp_path: Path, live_docker_client, monkeypatch
):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "hello.py").write_text("print('fail')\n", encoding="utf-8")

    task_id = f"v12a-rollback-{uuid4().hex[:12]}"
    spec = SandboxSpec(task_id=task_id)
    sandbox = PersistentSandbox(spec, client=live_docker_client)

    def boom_archive(*_args, **_kwargs):
        raise RuntimeError("simulated archive upload failure")

    monkeypatch.setattr(sandbox_manager, "project_archive", boom_archive)

    with pytest.raises(RuntimeError, match="simulated archive upload failure"):
        await sandbox.start(repo)

    assert sandbox._container is None
    assert sandbox._ephemeral_volume_name is None
    assert (
        live_docker_client.containers.list(
            all=True, filters={"label": f"deepaudit.task_id={task_id}"}
        )
        == []
    )
    assert live_docker_client.volumes.list(filters={"label": f"deepaudit.task_id={task_id}"}) == []


async def test_live_docker_cleanup_managed_sandboxes_preserves_unlabeled_and_active(
    live_docker_client,
):
    suffix = uuid4().hex[:10]
    unlabeled_container_name = f"v12a-unlabeled-keep-{suffix}"
    unlabeled_volume_name = f"v12a-unlabeled-vol-{suffix}"
    active_task_id = f"v12a-active-{suffix}"
    dead_da_task_id = f"v12a-dead-da-{suffix}"
    dead_sl_task_id = f"v12a-dead-sl-{suffix}"
    active_vol_name = f"deepaudit-ws-active-{suffix}"
    dead_vol_name = f"deepaudit-ws-dead-{suffix}"

    created_containers: list[str] = []
    created_volumes: list[str] = []

    try:
        # 1. Unlabeled container + unlabeled volume (MUST NEVER BE TOUCHED).
        live_docker_client.volumes.create(name=unlabeled_volume_name)
        created_volumes.append(unlabeled_volume_name)
        unlabeled_c = live_docker_client.containers.create(
            SandboxProfile.BASE.image,
            ["true"],
            name=unlabeled_container_name,
            network_mode="none",
        )
        created_containers.append(unlabeled_c.id)
        unlabeled_c.start()
        unlabeled_c.wait(timeout=10)

        # 2. Active managed container + active ephemeral volume (MUST BE EXEMPT).
        live_docker_client.volumes.create(
            name=active_vol_name,
            labels={
                "deepaudit.managed": "true",
                "deepaudit.ephemeral": "true",
                "deepaudit.task_id": active_task_id,
            },
        )
        created_volumes.append(active_vol_name)
        active_c = live_docker_client.containers.create(
            SandboxProfile.BASE.image,
            ["sleep", "60"],
            name=f"v12a-active-c-{suffix}",
            network_mode="none",
            labels={"deepaudit.managed": "true", "deepaudit.task_id": active_task_id},
        )
        created_containers.append(active_c.id)
        active_c.start()

        # 3. Dead managed stopped containers (both deepaudit.managed and shadowlens.managed)
        #    + orphaned ephemeral volume (MUST BE REMOVED).
        dead_da_c = live_docker_client.containers.create(
            SandboxProfile.BASE.image,
            ["true"],
            name=f"v12a-dead-da-c-{suffix}",
            network_mode="none",
            labels={"deepaudit.managed": "true", "deepaudit.task_id": dead_da_task_id},
        )
        created_containers.append(dead_da_c.id)
        dead_da_c.start()
        dead_da_c.wait(timeout=10)

        dead_sl_c = live_docker_client.containers.create(
            SandboxProfile.BASE.image,
            ["true"],
            name=f"v12a-dead-sl-c-{suffix}",
            network_mode="none",
            labels={"shadowlens.managed": "true", "shadowlens.task_id": dead_sl_task_id},
        )
        created_containers.append(dead_sl_c.id)
        dead_sl_c.start()
        dead_sl_c.wait(timeout=10)

        live_docker_client.volumes.create(
            name=dead_vol_name,
            labels={
                "deepaudit.managed": "true",
                "deepaudit.ephemeral": "true",
                "deepaudit.task_id": dead_da_task_id,
            },
        )
        created_volumes.append(dead_vol_name)

        result = await cleanup_managed_sandboxes(
            max_age_seconds=7200.0,
            client=live_docker_client,
            active_task_ids={active_task_id},
            remove_stopped=True,
            cleanup_temp_dirs=False,
        )
        assert result["errors"] == []
        assert result["containers_removed"] >= 2
        assert result["volumes_removed"] >= 1

        # Dead managed containers & dead ephemeral volume are GONE.
        with pytest.raises(NotFound):
            live_docker_client.containers.get(dead_da_c.id)
        with pytest.raises(NotFound):
            live_docker_client.containers.get(dead_sl_c.id)
        with pytest.raises(NotFound):
            live_docker_client.volumes.get(dead_vol_name)

        # Active managed container & active volume SURVIVED.
        assert live_docker_client.containers.get(active_c.id).status == "running"
        assert live_docker_client.volumes.get(active_vol_name).name == active_vol_name

        # Unlabeled container & unlabeled volume STRICTLY SURVIVED!
        assert live_docker_client.containers.get(unlabeled_c.id).name == unlabeled_container_name
        assert live_docker_client.volumes.get(unlabeled_volume_name).name == unlabeled_volume_name
    finally:
        for cid in created_containers:
            try:
                live_docker_client.containers.get(cid).remove(force=True, v=True)
            except NotFound:
                pass
        for vname in created_volumes:
            try:
                live_docker_client.volumes.get(vname).remove(force=True)
            except NotFound:
                pass


# ---------------------------------------------------------------------------
# 4. Wave 2 GC Fail-Safe & Independent Teardown Unit Tests (M1, M2)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("fail_target", ["managed", "running"])
async def test_m1_cleanup_skips_volume_and_network_deletion_when_container_listing_fails(
    fail_target: str,
):
    client = MagicMock()
    orphan_vol = MagicMock()
    orphan_vol.name = "deepaudit-ws-orphan"
    orphan_vol.attrs = {
        "Name": "deepaudit-ws-orphan",
        "CreatedAt": (datetime.now(UTC) - timedelta(hours=5)).isoformat(),
        "Labels": {"deepaudit.managed": "true", "deepaudit.ephemeral": "true"},
    }
    orphan_net = MagicMock(spec=["id", "name", "attrs", "reload", "remove"])
    orphan_net.id = "net-1"
    orphan_net.name = "shadowlens-net-orphan"
    orphan_net.attrs = {
        "Id": "net-1",
        "Name": "shadowlens-net-orphan",
        "Created": (datetime.now(UTC) - timedelta(hours=5)).isoformat(),
        "Labels": {"shadowlens.managed": "true"},
        "Containers": {},
    }

    def fake_containers_list(*, all=False, filters=None):
        filters = filters or {}
        if fail_target == "managed" and filters.get("label"):
            raise DockerException("managed list failed")
        if fail_target == "running" and filters.get("status") == "running":
            raise DockerException("running list failed")
        return []

    client.containers.list.side_effect = fake_containers_list
    client.volumes.list.return_value = [orphan_vol]
    client.networks.list.return_value = [orphan_net]

    res = await cleanup_managed_sandboxes(
        max_age_seconds=60.0,
        client=client,
        remove_stopped=True,
        cleanup_temp_dirs=False,
    )
    assert res["volumes_removed"] == 0
    assert res["networks_removed"] == 0
    assert any(
        ("managed list failed" if fail_target == "managed" else "running list failed") in err
        for err in res["errors"]
    )
    orphan_vol.remove.assert_not_called()
    orphan_net.remove.assert_not_called()
    client.volumes.list.assert_not_called()
    client.networks.list.assert_not_called()


def test_m2_manager_close_removes_volume_even_when_container_remove_fails(caplog):
    import logging

    client = MagicMock()
    container = MagicMock()
    container.name = "deepaudit-task-stuck"
    container.remove.side_effect = DockerException("container removal failed")
    vol = MagicMock()
    client.volumes.get.return_value = vol

    sandbox = PersistentSandbox(SandboxSpec(task_id="t-m2-close"), client=client)
    sandbox._owns_client = True
    sandbox._container = container
    sandbox._ephemeral_volume_name = "deepaudit-ws-m2"

    with caplog.at_level(logging.WARNING):
        sandbox._close()

    container.remove.assert_called_once_with(force=True, v=True)
    client.volumes.get.assert_called_once_with("deepaudit-ws-m2")
    vol.remove.assert_called_once_with(force=True)
    client.close.assert_called_once_with()
    assert sandbox._client is None
    assert "container removal failed" in caplog.text
