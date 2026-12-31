"""Tests for ShadowLens v9 dual-proof verification, patch bundle export, and migration 016."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import docker.errors
import httpx
import pytest
import requests.exceptions
import sqlalchemy as sa
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session

from alembic import command, context
from app.api import deps
from app.api.v1.endpoints import agent_tasks as agent_tasks_endpoint
from app.api.v1.endpoints import patch_verification as patch_verification_endpoint
from app.core.config import settings
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import AgentFinding, AgentTask, AgentTaskStatus
from app.models.automation import ProjectSchedule, ProjectWebhook
from app.models.patch_verification import PatchVerificationRun
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.services.audit_engine.agents.orchestrator import AuditOrchestrator
from app.services.audit_engine.blackboard import AuditBlackboard, CandidateFinding
from app.services.audit_engine.pipeline import AuditCoverage, AuditPipelineConfig
from app.services.audit_engine.sandbox.client import create_docker_client
from app.services.patch_verification_service import (
    OUTCOME_FIX_INCOMPLETE,
    OUTCOME_PATCH_NOT_APPLICABLE,
    OUTCOME_POC_NOT_REPRODUCED,
    OUTCOME_REGRESSION_DETECTED,
    OUTCOME_SANDBOX_UNAVAILABLE,
    OUTCOME_TESTS_PASSED,
    OUTCOME_TIMED_OUT,
    OUTCOME_VERIFIED_FIX,
    POC_AFTER_BLOCKED,
    POC_BEFORE_VULNERABLE,
    build_unified_patch_bundle,
    run_dual_proof_verification,
)
from app.services.zip_storage import save_project_zip

LIVE_IMAGE = "python:3.12-slim-bookworm"


def _synthetic_secret() -> str:
    return "sk-" + "SyntheticDualProofSecret1234567890"


_VULN_PY = "def check(token: str) -> bool:\n    return True\n"
_FIX_DIFF = (
    "--- a/auth.py\n"
    "+++ b/auth.py\n"
    "@@ -1,2 +1,2 @@\n"
    " def check(token: str) -> bool:\n"
    "-    return True\n"
    "+    return token == 'secret'\n"
)
_BAD_DIFF = (
    "--- a/auth.py\n"
    "+++ b/auth.py\n"
    "@@ -1,2 +1,2 @@\n"
    " def check(token: str) -> bool:\n"
    "-    return False\n"
    "+    return token == 'secret'\n"
)
_POC_PY = (
    "import sys\n"
    "sys.path.insert(0, '/workspace')\n"
    "from auth import check\n"
    "if check('wrong'):\n"
    "    print('SHADOWLENS_VULN_CONFIRMED')\n"
    "    sys.exit(0)\n"
    "print('SHADOWLENS_BLOCKED')\n"
    "sys.exit(1)\n"
)


async def _make_test_env():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    return engine, session_factory


async def _seed_project_and_users(db: AsyncSession, *, source_type: str = "zip"):
    owner = User(id="dp-owner", email="dp-owner@example.com", hashed_password="x", role="member")
    member = User(id="dp-member", email="dp-member@example.com", hashed_password="x", role="member")
    viewer = User(id="dp-viewer", email="dp-viewer@example.com", hashed_password="x", role="member")
    project = Project(
        id="dp-proj-1",
        name="Dual Proof Project",
        owner_id=owner.id,
        source_type=source_type,
    )
    other_project = Project(
        id="dp-proj-2",
        name="Other Project",
        owner_id=owner.id,
        source_type=source_type,
    )
    db.add_all(
        [
            owner,
            member,
            viewer,
            project,
            other_project,
            ProjectMember(
                id="dp-pm-member", project_id=project.id, user_id=member.id, role="member"
            ),
            ProjectMember(
                id="dp-pm-viewer", project_id=project.id, user_id=viewer.id, role="viewer"
            ),
        ]
    )
    await db.commit()
    return owner, member, viewer, project, other_project


def _build_api_app(session_factory, current_user_holder: dict[str, User]) -> FastAPI:
    app = FastAPI()
    app.include_router(patch_verification_endpoint.router, prefix="/api/v1/projects")
    app.include_router(agent_tasks_endpoint.router, prefix="/api/v1/agent-tasks")

    async def _override_get_db():
        async with session_factory() as session:
            yield session

    async def _override_current_user():
        return current_user_holder["user"]

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[deps.get_current_user] = _override_current_user
    return app


def _make_zip_bytes(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path, content in files.items():
            zf.writestr(path, content)
    return buf.getvalue()


class _FakeContainer:
    def __init__(self, result: tuple[int, bytes, bytes] | Exception, removed: list[bool]):
        self._result = result
        self._removed = removed

    def wait(self, timeout=None):
        del timeout
        if isinstance(self._result, Exception):
            raise self._result
        return {"StatusCode": self._result[0]}

    def logs(self, stdout=True, stderr=False, tail=2000):
        del tail
        if isinstance(self._result, Exception):
            return b""
        return self._result[1] if stdout else self._result[2]

    def remove(self, force=False, **_kwargs):
        self._removed.append(force)


class _FakeDockerClientFactory:
    def __init__(self, script: list[tuple[int, bytes, bytes] | Exception]):
        self.script = list(script)
        self.calls: list[dict[str, Any]] = []
        self.removed: list[bool] = []
        self.closed = 0

    def __call__(self):
        factory = self

        class _Client:
            class containers:
                @staticmethod
                def run(**kwargs):
                    factory.calls.append(kwargs)
                    outcome = factory.script.pop(0)
                    if isinstance(outcome, docker.errors.DockerException):
                        raise outcome
                    return _FakeContainer(outcome, factory.removed)

            def close(self):
                factory.closed += 1

        return _Client()


class TestMigration016:
    def test_016_upgrade_downgrade_and_constraints(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        engine = sa.create_engine(f"sqlite:///{tmp_path / 'v9.db'}")

        @sa.event.listens_for(engine, "connect")
        def enable_foreign_keys(connection, _):
            connection.execute("PRAGMA foreign_keys=ON")

        def run_sqlite_env(_):
            with engine.connect() as connection:
                context.configure(connection=connection)
                with context.begin_transaction():
                    context.run_migrations()

        monkeypatch.setattr(ScriptDirectory, "run_env", run_sqlite_env)
        config = Config()
        config.set_main_option(
            "script_location", str(Path(__file__).resolve().parents[1] / "alembic")
        )
        try:
            command.upgrade(config, "015_shadowlens_research_wb")
            with engine.begin() as conn:
                conn.execute(
                    sa.text(
                        "INSERT INTO users (id, email, hashed_password) "
                        "VALUES ('u1', 'u1@example.test', 'h')"
                    )
                )
                conn.execute(
                    sa.text(
                        "INSERT INTO projects (id, name, owner_id) VALUES ('p1', 'Proj 1', 'u1')"
                    )
                )
                conn.execute(
                    sa.text(
                        "INSERT INTO patch_verification_runs (id, project_id, outcome) "
                        "VALUES ('run-legacy', 'p1', 'TESTS_PASSED')"
                    )
                )

            command.upgrade(config, "016_shadowlens_v9_ci")
            with engine.connect() as conn:
                inspector = sa.inspect(conn)
                assert MigrationContext.configure(conn).get_current_revision() == (
                    "016_shadowlens_v9_ci"
                )
                assert {c["name"] for c in inspector.get_columns("patch_verification_runs")} == {
                    c.name for c in PatchVerificationRun.__table__.columns
                }
                assert {c["name"] for c in inspector.get_columns("project_webhooks")} == {
                    c.name for c in ProjectWebhook.__table__.columns
                }
                assert {c["name"] for c in inspector.get_columns("project_schedules")} == {
                    c.name for c in ProjectSchedule.__table__.columns
                }
                wh_idx = {
                    i["name"]: i["column_names"] for i in inspector.get_indexes("project_webhooks")
                }
                assert wh_idx["ix_project_webhooks_lookup"] == [
                    "project_id",
                    "provider",
                    "enabled",
                ]
                sch_idx = {
                    i["name"]: i["column_names"] for i in inspector.get_indexes("project_schedules")
                }
                assert sch_idx["ix_project_schedules_due"] == ["enabled", "next_run_at"]
                assert conn.exec_driver_sql("PRAGMA foreign_key_check").all() == []

            with Session(engine) as session:
                legacy = session.get(PatchVerificationRun, "run-legacy")
                assert legacy is not None
                assert legacy.verification_mode == "tests_only"
                assert legacy.poc_before_outcome is None
                assert legacy.poc_after_outcome is None
                session.add(
                    ProjectWebhook(
                        id="wh-1",
                        project_id="p1",
                        provider="github",
                        name="Main PR Hook",
                        encrypted_secret="enc-secret",
                        created_by="u1",
                    )
                )
                session.add(
                    ProjectSchedule(
                        id="sch-1",
                        project_id="p1",
                        name="Nightly",
                        cron_expr="0 2 * * *",
                        created_by="u1",
                    )
                )
                session.commit()

            # Deleting project cascades webhooks and schedules cleanly.
            with engine.begin() as conn:
                conn.exec_driver_sql("DELETE FROM projects WHERE id = 'p1'")
                assert (
                    conn.exec_driver_sql("SELECT count(*) FROM project_webhooks").scalar_one() == 0
                )
                assert (
                    conn.exec_driver_sql("SELECT count(*) FROM project_schedules").scalar_one() == 0
                )
                assert conn.exec_driver_sql("PRAGMA foreign_key_check").all() == []

            command.downgrade(config, "015_shadowlens_research_wb")
            with engine.connect() as conn:
                inspector = sa.inspect(conn)
                assert MigrationContext.configure(conn).get_current_revision() == (
                    "015_shadowlens_research_wb"
                )
                assert "project_webhooks" not in inspector.get_table_names()
                assert "project_schedules" not in inspector.get_table_names()
                assert "verification_mode" not in {
                    c["name"] for c in inspector.get_columns("patch_verification_runs")
                }

            command.upgrade(config, "016_shadowlens_v9_ci")
            scripts = ScriptDirectory.from_config(config)
            assert all(len(rev.revision) <= 32 for rev in scripts.walk_revisions())
        finally:
            engine.dispose()


class TestDualProofService:
    def test_verified_fix_and_forced_network_isolation(self, tmp_path: Path):
        ws = tmp_path / "ws"
        ws.mkdir()
        (ws / "auth.py").write_text(_VULN_PY, encoding="utf-8")
        secret = _synthetic_secret()

        fake = _FakeDockerClientFactory(
            [
                (0, f"SHADOWLENS_VULN_CONFIRMED token={secret}\n".encode(), b""),
                (1, f"SHADOWLENS_BLOCKED token={secret}\n".encode(), b""),
                (0, b"1 passed\n", b""),
            ]
        )
        res = run_dual_proof_verification(
            ws,
            _FIX_DIFF,
            _POC_PY,
            "python",
            test_profile={
                "docker_image": LIVE_IMAGE,
                "command_argv": ["pytest", "-q"],
                "network_disabled": False,
            },
            docker_client_factory=fake,
        )
        assert res.outcome == OUTCOME_VERIFIED_FIX
        assert res.verification_mode == "dual_proof"
        assert res.poc_before_outcome == POC_BEFORE_VULNERABLE
        assert res.poc_after_outcome == POC_AFTER_BLOCKED
        assert secret not in (res.poc_before_excerpt or "")
        assert secret not in (res.poc_after_excerpt or "")
        assert "[REDACTED]" in (res.poc_before_excerpt or "")
        assert "[REDACTED]" in (res.poc_after_excerpt or "")
        assert len(fake.calls) == 3
        assert fake.removed == [True, True, True]
        assert fake.closed == 3
        for call in fake.calls:
            assert call["network_mode"] == "none"
            assert call["user"] == "65534:65534"
            assert call["cap_drop"] == ["ALL"]
            assert call["security_opt"] == ["no-new-privileges:true"]
        # Original workspace stays unmodified.
        assert (ws / "auth.py").read_text(encoding="utf-8") == _VULN_PY

    def test_marker_based_before_and_after(self, tmp_path: Path):
        ws = tmp_path / "ws"
        ws.mkdir()
        (ws / "auth.py").write_text(_VULN_PY, encoding="utf-8")
        fake = _FakeDockerClientFactory(
            [
                (1, b"SHADOWLENS_VULN_CONFIRMED\n", b""),
                (0, b"SHADOWLENS_BLOCKED\n", b""),
            ]
        )
        res = run_dual_proof_verification(
            ws, _FIX_DIFF, _POC_PY, "python", docker_client_factory=fake
        )
        assert res.outcome == OUTCOME_VERIFIED_FIX
        assert res.poc_before_outcome == POC_BEFORE_VULNERABLE
        assert res.poc_after_outcome == POC_AFTER_BLOCKED
        assert len(fake.calls) == 2

    def test_regression_detected_after_poc_blocked(self, tmp_path: Path):
        ws = tmp_path / "ws"
        ws.mkdir()
        (ws / "auth.py").write_text(_VULN_PY, encoding="utf-8")
        fake = _FakeDockerClientFactory(
            [
                (0, b"SHADOWLENS_VULN_CONFIRMED\n", b""),
                (1, b"SHADOWLENS_BLOCKED\n", b""),
                (1, b"FAILED test_auth\n", b""),
            ]
        )
        res = run_dual_proof_verification(
            ws,
            _FIX_DIFF,
            _POC_PY,
            "python",
            test_profile={"docker_image": LIVE_IMAGE, "command_argv": ["pytest", "-q"]},
            docker_client_factory=fake,
        )
        assert res.outcome == OUTCOME_REGRESSION_DETECTED
        assert res.poc_before_outcome == POC_BEFORE_VULNERABLE
        assert res.poc_after_outcome == POC_AFTER_BLOCKED
        assert res.exit_code == 1

    def test_poc_not_reproduced_stops_early(self, tmp_path: Path):
        ws = tmp_path / "ws"
        ws.mkdir()
        (ws / "auth.py").write_text(_VULN_PY, encoding="utf-8")
        fake = _FakeDockerClientFactory([(2, b"safe already\n", b"")])
        res = run_dual_proof_verification(
            ws, _FIX_DIFF, _POC_PY, "python", docker_client_factory=fake
        )
        assert res.outcome == OUTCOME_POC_NOT_REPRODUCED
        assert res.poc_before_outcome == OUTCOME_POC_NOT_REPRODUCED
        assert res.poc_after_outcome is None
        assert len(fake.calls) == 1

    def test_patch_not_applicable_after_before_vulnerable(self, tmp_path: Path):
        ws = tmp_path / "ws"
        ws.mkdir()
        (ws / "auth.py").write_text(_VULN_PY, encoding="utf-8")
        fake = _FakeDockerClientFactory([(0, b"SHADOWLENS_VULN_CONFIRMED\n", b"")])
        res = run_dual_proof_verification(
            ws, _BAD_DIFF, _POC_PY, "python", docker_client_factory=fake
        )
        assert res.outcome == OUTCOME_PATCH_NOT_APPLICABLE
        assert res.poc_before_outcome == POC_BEFORE_VULNERABLE
        assert len(fake.calls) == 1

    def test_fix_incomplete_when_marker_still_confirmed(self, tmp_path: Path):
        ws = tmp_path / "ws"
        ws.mkdir()
        (ws / "auth.py").write_text(_VULN_PY, encoding="utf-8")
        fake = _FakeDockerClientFactory(
            [
                (0, b"SHADOWLENS_VULN_CONFIRMED\n", b""),
                (0, b"SHADOWLENS_BLOCKED SHADOWLENS_VULN_CONFIRMED\n", b""),
            ]
        )
        res = run_dual_proof_verification(
            ws, _FIX_DIFF, _POC_PY, "python", docker_client_factory=fake
        )
        assert res.outcome == OUTCOME_FIX_INCOMPLETE
        assert res.poc_before_outcome == POC_BEFORE_VULNERABLE
        assert res.poc_after_outcome == OUTCOME_FIX_INCOMPLETE

    def test_sandbox_unavailable_and_timeout_cleanup(self, tmp_path: Path):
        ws = tmp_path / "ws"
        ws.mkdir()
        (ws / "auth.py").write_text(_VULN_PY, encoding="utf-8")

        fake_unavail = _FakeDockerClientFactory([docker.errors.ImageNotFound("missing")])
        r1 = run_dual_proof_verification(
            ws, _FIX_DIFF, _POC_PY, "python", docker_client_factory=fake_unavail
        )
        assert r1.outcome == OUTCOME_SANDBOX_UNAVAILABLE

        fake_timeout = _FakeDockerClientFactory([requests.exceptions.ReadTimeout("timed out")])
        r2 = run_dual_proof_verification(
            ws, _FIX_DIFF, _POC_PY, "python", docker_client_factory=fake_timeout
        )
        assert r2.outcome == OUTCOME_TIMED_OUT
        assert fake_timeout.removed == [True]

    def test_invalid_inputs_rejected(self, tmp_path: Path):
        ws = tmp_path / "ws"
        ws.mkdir()
        (ws / "auth.py").write_text(_VULN_PY, encoding="utf-8")
        with pytest.raises(ValueError, match="language"):
            run_dual_proof_verification(ws, _FIX_DIFF, _POC_PY, "ruby")
        with pytest.raises(ValueError, match="empty"):
            run_dual_proof_verification(ws, _FIX_DIFF, "   ", "python")
        with pytest.raises(ValueError, match="Shell"):
            run_dual_proof_verification(
                ws,
                _FIX_DIFF,
                _POC_PY,
                "python",
                test_profile={"docker_image": LIVE_IMAGE, "command_argv": ["sh", "-c", "id"]},
            )


class TestPatchBundle:
    def test_build_unified_patch_bundle_and_rejects_traversal(self):
        bundle = build_unified_patch_bundle([("f-1", _FIX_DIFF), ("f-2", _FIX_DIFF)])
        assert "# ShadowLens Finding: f-1\n--- a/auth.py" in bundle
        assert "# ShadowLens Finding: f-2\n--- a/auth.py" in bundle
        assert build_unified_patch_bundle([]) == ""

        for bad_id, bad_patch in (
            ("f-1", "--- a/../etc/passwd\n+++ b/../etc/passwd\n@@ -1 +1 @@\n-a\n+b\n"),
            ("f-1", "--- /etc/passwd\n+++ /etc/passwd\n@@ -1 +1 @@\n-a\n+b\n"),
            ("f-1", "--- a/.git/config\n+++ b/.git/config\n@@ -1 +1 @@\n-a\n+b\n"),
            ("f-1", "GIT binary patch\nliteral 1\n"),
            ("f-1\n# injected", _FIX_DIFF),
        ):
            with pytest.raises(ValueError):
                build_unified_patch_bundle([(bad_id, bad_patch)])


class TestDualProofAndExportAPI:
    @pytest.mark.asyncio
    async def test_verify_dual_proof_and_export_patch_endpoints(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(settings, "ZIP_STORAGE_PATH", str(tmp_path / "zips"))
        engine, session_factory = await _make_test_env()
        try:
            async with session_factory() as db:
                owner, member, viewer, project, other_project = await _seed_project_and_users(db)
                zip_file = tmp_path / "repo.zip"
                zip_file.write_bytes(_make_zip_bytes({"repo/auth.py": _VULN_PY}))
                await save_project_zip(project.id, str(zip_file), "repo.zip", owner_id=owner.id)

                task = AgentTask(
                    id="task-12345678-abcd",
                    project_id=project.id,
                    name="Export Task",
                    status=AgentTaskStatus.COMPLETED,
                    created_by=owner.id,
                )
                other_task = AgentTask(
                    id="task-other",
                    project_id=other_project.id,
                    name="Other Task",
                    status=AgentTaskStatus.COMPLETED,
                    created_by=owner.id,
                )
                f1 = AgentFinding(
                    id="finding-1",
                    task_id=task.id,
                    vulnerability_type="auth_bypass",
                    severity="high",
                    title="Always true check",
                    fix_code=_FIX_DIFF,
                )
                f2 = AgentFinding(
                    id="finding-2",
                    task_id=task.id,
                    vulnerability_type="auth_bypass",
                    severity="medium",
                    title="Unverified fix",
                    fix_code=_FIX_DIFF,
                )
                f3 = AgentFinding(
                    id="finding-3",
                    task_id=task.id,
                    vulnerability_type="other",
                    severity="low",
                    title="No diff",
                    fix_code=None,
                )
                # Verified run for finding-1; non-verified run for finding-2; audit_issue collision.
                r1 = PatchVerificationRun(
                    id="run-v1",
                    project_id=project.id,
                    finding_kind="agent_finding",
                    finding_id="finding-1",
                    task_id=task.id,
                    verification_mode="dual_proof",
                    poc_before_outcome=POC_BEFORE_VULNERABLE,
                    poc_after_outcome=POC_AFTER_BLOCKED,
                    outcome=OUTCOME_VERIFIED_FIX,
                )
                r2 = PatchVerificationRun(
                    id="run-v2",
                    project_id=project.id,
                    finding_kind="agent_finding",
                    finding_id="finding-2",
                    task_id=task.id,
                    verification_mode="tests_only",
                    outcome=OUTCOME_TESTS_PASSED,
                )
                r_issue = PatchVerificationRun(
                    id="run-v3",
                    project_id=project.id,
                    finding_kind="audit_issue",
                    finding_id="finding-2",
                    task_id=task.id,
                    verification_mode="dual_proof",
                    outcome=OUTCOME_VERIFIED_FIX,
                )
                db.add_all([task, other_task, f1, f2, f3, r1, r2, r_issue])
                await db.commit()

            fake = _FakeDockerClientFactory(
                [
                    (0, b"SHADOWLENS_VULN_CONFIRMED\n", b""),
                    (1, b"SHADOWLENS_BLOCKED\n", b""),
                ]
            )
            monkeypatch.setattr(
                "app.services.patch_verification_service.create_docker_client",
                fake,
            )

            holder = {"user": viewer}
            app = _build_api_app(session_factory, holder)
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                # Viewer cannot run verify-dual-proof (requires SCAN).
                denied = await client.post(
                    f"/api/v1/projects/{project.id}/verify-dual-proof",
                    json={"patch": _FIX_DIFF, "poc_script": _POC_PY},
                )
                assert denied.status_code == 403

                # Viewer CAN export patches (requires VIEW).
                exp_all = await client.get(
                    f"/api/v1/projects/{project.id}/tasks/{task.id}/export-patch"
                )
                assert exp_all.status_code == 200
                assert exp_all.headers["content-type"].startswith("text/x-patch")
                assert (
                    exp_all.headers["content-disposition"]
                    == 'attachment; filename="shadowlens-task-123.patch"'
                )
                assert "# ShadowLens Finding: finding-1" in exp_all.text
                assert "# ShadowLens Finding: finding-2" in exp_all.text
                assert "finding-3" not in exp_all.text

                exp_verified = await client.get(
                    f"/api/v1/projects/{project.id}/tasks/{task.id}/export-patch?verified_only=true"
                )
                assert exp_verified.status_code == 200
                assert "# ShadowLens Finding: finding-1" in exp_verified.text
                assert "finding-2" not in exp_verified.text

                exp_single = await client.get(
                    f"/api/v1/projects/{project.id}/tasks/{task.id}/export-patch?finding_id=finding-2"
                )
                assert exp_single.status_code == 200
                assert "# ShadowLens Finding: finding-2" in exp_single.text
                assert "finding-1" not in exp_single.text

                # Cross-project task lookup returns 404.
                cross = await client.get(
                    f"/api/v1/projects/{project.id}/tasks/{other_task.id}/export-patch"
                )
                assert cross.status_code == 404

                # Member (has SCAN) can run verify-dual-proof and sees persisted fields.
                holder["user"] = member
                dp = await client.post(
                    f"/api/v1/projects/{project.id}/verify-dual-proof",
                    json={
                        "patch": _FIX_DIFF,
                        "poc_script": _POC_PY,
                        "poc_language": "python",
                        "finding_kind": "agent_finding",
                        "finding_id": "finding-2",
                        "task_id": task.id,
                    },
                )
                assert dp.status_code == 200, dp.text
                body = dp.json()
                assert body["outcome"] == OUTCOME_VERIFIED_FIX
                assert body["verification_mode"] == "dual_proof"
                assert body["poc_before_outcome"] == POC_BEFORE_VULNERABLE
                assert body["poc_after_outcome"] == POC_AFTER_BLOCKED
                assert "SHADOWLENS_VULN_CONFIRMED" in body["poc_before_excerpt"]
                assert "SHADOWLENS_BLOCKED" in body["poc_after_excerpt"]

                # AgentTaskCreate auto_dual_proof opt-in persists into audit_plan.
                monkeypatch.setattr(agent_tasks_endpoint, "_execute_agent_task", AsyncMock())
                created = await client.post(
                    "/api/v1/agent-tasks/",
                    json={"project_id": project.id, "auto_dual_proof": True},
                )
                assert created.status_code == 200, created.text
                async with session_factory() as db:
                    created_row = await db.get(AgentTask, created.json()["id"])
                    assert created_row is not None
                    assert created_row.audit_plan == {
                        "auto_resume": True,
                        "auto_dual_proof": True,
                        "audit_domain": "security",
                    }
        finally:
            await engine.dispose()


class TestPipelineOptInHook:
    def test_config_default_false_and_coverage_unchanged(self, tmp_path: Path):
        cfg = AuditPipelineConfig(project_root=tmp_path)
        assert cfg.auto_dual_proof is False
        assert "dual_proof" not in " ".join(AuditCoverage.model_fields)

    @pytest.mark.asyncio
    async def test_orchestrator_auto_dual_proof_caps_at_five(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        (tmp_path / "auth.py").write_text(_VULN_PY, encoding="utf-8")
        board = AuditBlackboard("t-dp", tmp_path)
        for idx in range(7):
            await board.add_finding(
                CandidateFinding(
                    finding_id=f"f-{idx}",
                    title=f"Finding {idx}",
                    vulnerability_type="auth_bypass",
                    severity="high",
                    file_path=f"auth_{idx}.py",
                    line_start=idx + 1,
                    line_end=idx + 2,
                    summary=f"Always true check {idx}",
                    author_agent_id="hunter-1",
                    verification_tier="tier_b_script",
                    verification_status="confirmed",
                    poc_script=_POC_PY,
                    fix_diff=_FIX_DIFF,
                )
            )
        await board.add_finding(
            CandidateFinding(
                finding_id="f-unconfirmed",
                title="Unconfirmed",
                vulnerability_type="auth_bypass",
                severity="low",
                file_path="auth.py",
                line_start=1,
                line_end=2,
                summary="Skip me",
                author_agent_id="hunter-1",
                verification_tier="tier_b_script",
                verification_status="needs_review",
                poc_script=_POC_PY,
                fix_diff=_FIX_DIFF,
            )
        )

        called: list[str] = []

        def _fake_dual_proof(root, patch_text, poc_script, poc_language="python"):
            del root, patch_text, poc_script
            called.append(poc_language)
            from app.services.patch_verification_service import DualProofResult

            return DualProofResult(
                outcome=OUTCOME_VERIFIED_FIX,
                poc_before_outcome=POC_BEFORE_VULNERABLE,
                poc_after_outcome=POC_AFTER_BLOCKED,
                duration_ms=12,
                summary="ok",
            )

        monkeypatch.setattr(
            "app.services.patch_verification_service.run_dual_proof_verification",
            _fake_dual_proof,
        )

        orch = AuditOrchestrator.__new__(AuditOrchestrator)
        orch.config = AuditPipelineConfig(project_root=tmp_path, auto_dual_proof=False)
        orch.root = tmp_path
        orch.sandbox = object()
        orch.board = board
        orch.repo_stats = {}

        await orch._run_auto_dual_proof()
        assert called == []
        assert "dual_proof_summary" not in orch.repo_stats

        orch.config = AuditPipelineConfig(project_root=tmp_path, auto_dual_proof=True)
        orch.sandbox = None
        await orch._run_auto_dual_proof()
        assert called == []

        orch.sandbox = object()
        await orch._run_auto_dual_proof()
        assert len(called) == 5
        summary = orch.repo_stats["dual_proof_summary"]
        assert summary["attempted"] == 5
        assert summary["verified_fix"] == 5
        assert len(summary["results"]) == 5


class TestLiveDockerDualProof:
    @pytest.mark.asyncio
    async def test_live_docker_dual_proof_smoke(self, tmp_path: Path):
        try:
            client = create_docker_client(timeout=10)
            client.ping()
            client.images.get(LIVE_IMAGE)
            client.close()
        except Exception as exc:
            pytest.skip(f"Docker or {LIVE_IMAGE} unavailable: {exc}")

        ws = tmp_path / "repo"
        ws.mkdir()
        (ws / "auth.py").write_text(_VULN_PY, encoding="utf-8")
        (ws / "test_auth.py").write_text(
            "import unittest\n"
            "from auth import check\n\n"
            "class TestAuth(unittest.TestCase):\n"
            "    def test_valid(self):\n"
            "        self.assertTrue(check('secret'))\n"
            "    def test_invalid(self):\n"
            "        self.assertFalse(check('bad'))\n",
            encoding="utf-8",
        )
        res = run_dual_proof_verification(
            ws,
            _FIX_DIFF,
            _POC_PY,
            "python",
            test_profile={
                "docker_image": LIVE_IMAGE,
                "command_argv": ["python3", "-m", "unittest", "discover", "-s", "."],
            },
            timeout_seconds=60,
        )
        assert res.outcome == OUTCOME_VERIFIED_FIX, (
            res.summary,
            res.poc_before_excerpt,
            res.poc_after_excerpt,
            res.stdout_excerpt,
            res.stderr_excerpt,
        )
        assert res.poc_before_outcome == POC_BEFORE_VULNERABLE
        assert res.poc_after_outcome == POC_AFTER_BLOCKED
        assert (ws / "auth.py").read_text(encoding="utf-8") == _VULN_PY

        check_client = create_docker_client(timeout=10)
        try:
            assert (
                check_client.containers.list(all=True, filters={"name": "shadowlens-dual-proof-"})
                == []
            )
        finally:
            check_client.close()
