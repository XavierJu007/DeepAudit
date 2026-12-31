"""Tests for Wave C: task steering, non-silencing FP memory, and patch verification lab."""

from __future__ import annotations

import asyncio
import hashlib
import io
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import docker.errors
import httpx
import pytest
import requests.exceptions
from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.endpoints import agent_tasks as agent_tasks_endpoint
from app.api.v1.endpoints import patch_verification as patch_verification_endpoint
from app.api.v1.endpoints import tasks as tasks_endpoint
from app.core.config import settings
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    CriticVerdict,
    FindingStatus,
    VerificationTier,
)
from app.models.audit import AuditIssue, AuditTask
from app.models.finding_review import FindingReview
from app.models.patch_verification import ProjectTestProfile
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.services.audit_engine.agents.orchestrator import AuditOrchestrator
from app.services.audit_engine.sandbox.client import create_docker_client
from app.services.fp_memory_service import annotate_findings_with_fp_memory, build_fp_memory_fields
from app.services.patch_verification_service import (
    BUILTIN_TEST_PRESETS,
    OUTCOME_NO_TEST_PROFILE,
    OUTCOME_PATCH_APPLIED_NO_TESTS,
    OUTCOME_PATCH_NOT_APPLICABLE,
    OUTCOME_REGRESSION_DETECTED,
    OUTCOME_SANDBOX_UNAVAILABLE,
    OUTCOME_TESTS_PASSED,
    OUTCOME_TIMED_OUT,
    apply_unified_patch_strict,
    run_patch_verification,
    validate_command_argv,
    validate_docker_image,
    validate_working_subdir,
)
from app.services.task_steering_service import (
    consume_pending_steering_events,
    enqueue_control_event,
    list_control_events,
)
from app.services.zip_storage import save_project_zip

LIVE_IMAGE = "python:3.12-slim-bookworm"


def _synthetic_secret() -> str:
    # Build dynamically so secret scanners do not flag test fixtures.
    return "sk-" + "SyntheticPatchVerifyToken9876543210"


async def _make_test_env():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    return engine, session_factory


async def _seed_project_and_users(db: AsyncSession, *, source_type: str = "zip"):
    owner = User(id="user-owner", email="owner@example.com", hashed_password="x", role="member")
    member = User(id="user-member", email="member@example.com", hashed_password="x", role="member")
    viewer = User(id="user-viewer", email="viewer@example.com", hashed_password="x", role="member")
    project = Project(
        id="proj-1",
        name="Research WB",
        owner_id=owner.id,
        source_type=source_type,
    )
    db.add_all(
        [
            owner,
            member,
            viewer,
            project,
            ProjectMember(id="pm-member", project_id=project.id, user_id=member.id, role="member"),
            ProjectMember(id="pm-viewer", project_id=project.id, user_id=viewer.id, role="viewer"),
        ]
    )
    await db.commit()
    return owner, member, viewer, project


def _build_api_app(session_factory, current_user_holder: dict[str, User]) -> FastAPI:
    app = FastAPI()
    app.include_router(agent_tasks_endpoint.router, prefix="/api/v1/agent-tasks")
    app.include_router(tasks_endpoint.router, prefix="/api/v1/tasks")
    app.include_router(patch_verification_endpoint.router, prefix="/api/v1/projects")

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


def _create_python_calc_workspace(root: Path, *, emit_secret: str | None = None) -> None:
    (root / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a - b\n",
        encoding="utf-8",
    )
    log_line = f'        print("OPENAI_KEY={emit_secret}", flush=True)\n' if emit_secret else ""
    (root / "test_calc.py").write_text(
        "import unittest\n"
        "from calc import add\n\n"
        "class TestCalc(unittest.TestCase):\n"
        "    def test_add(self):\n"
        f"{log_line}"
        "        self.assertEqual(add(2, 3), 5)\n",
        encoding="utf-8",
    )


_FIX_CALC_DIFF = """\
--- a/calc.py
+++ b/calc.py
@@ -1,2 +1,2 @@
 def add(a: int, b: int) -> int:
-    return a - b
+    return a + b
"""

_REGRESSION_CALC_DIFF = """\
--- a/calc.py
+++ b/calc.py
@@ -1,2 +1,2 @@
 def add(a: int, b: int) -> int:
-    return a - b
+    return a * b
"""

_UNAPPLICABLE_CALC_DIFF = """\
--- a/calc.py
+++ b/calc.py
@@ -1,2 +1,2 @@
 def add(a: int, b: int) -> int:
-    return a + 999
+    return a + b
"""


class TestTaskSteering:
    @pytest.mark.asyncio
    async def test_steering_service_api_and_rbac(self):
        engine, session_factory = await _make_test_env()
        try:
            async with session_factory() as db:
                owner, member, viewer, project = await _seed_project_and_users(db)
                task = AgentTask(
                    id="at-steer-1",
                    project_id=project.id,
                    name="Steering Task",
                    status=AgentTaskStatus.RUNNING,
                    created_by=owner.id,
                )
                db.add(task)
                await db.commit()

                # Invalid action fails cleanly in service.
                with pytest.raises(ValueError):
                    await enqueue_control_event(db, task=task, actor=owner, action="DROP_DB")

                # Secret in steering directive is redacted before persistence.
                secret = _synthetic_secret()
                ev = await enqueue_control_event(
                    db,
                    task=task,
                    actor=owner,
                    action="STEER",
                    payload={"directive": f"Focus on auth token={secret}"},
                )
                assert secret not in (ev.payload or {}).get("directive", "")
                assert "[REDACTED]" in (ev.payload or {}).get("directive", "")

                # Atomic consume transitions pending -> applied once.
                consumed = await consume_pending_steering_events(db, task.id)
                assert len(consumed) == 1
                assert consumed[0]["action"] == "STEER"
                assert consumed[0]["status"] == "applied"
                assert await consume_pending_steering_events(db, task.id) == []

                all_events = await list_control_events(db, task.id)
                assert len(all_events) == 1
                assert all_events[0].status == "applied"

            holder = {"user": viewer}
            app = _build_api_app(session_factory, holder)
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                # Viewer can list control events but cannot mutate.
                assert (
                    await client.get("/api/v1/agent-tasks/at-steer-1/control")
                ).status_code == 200
                denied = await client.post(
                    "/api/v1/agent-tasks/at-steer-1/control",
                    json={"action": "PAUSE"},
                )
                assert denied.status_code == 403

                # Member (has SCAN) can enqueue valid actions; invalid action returns 400.
                holder["user"] = member
                bad = await client.post(
                    "/api/v1/agent-tasks/at-steer-1/control",
                    json={"action": "INVALID"},
                )
                assert bad.status_code == 400

                for body in (
                    {"action": "PAUSE", "reason": "Inspect intermediate state"},
                    {"action": "RESUME"},
                    {"action": "RUN_ENGINE", "engine": "semgrep"},
                    {"action": "SKIP_ENGINE", "engine": "joern"},
                    {"action": "STEER", "directive": "Check IDOR handlers"},
                    {"action": "CANCEL"},
                ):
                    resp = await client.post("/api/v1/agent-tasks/at-steer-1/control", json=body)
                    assert resp.status_code == 200, resp.text
                    assert resp.json()["action"] == body["action"]
                    assert resp.json()["status"] == "pending"

                listed = await client.get("/api/v1/agent-tasks/at-steer-1/control")
                assert listed.status_code == 200
                assert len(listed.json()) == 7
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_orchestrator_poll_steering_handles_all_actions(self):
        events_recorded: list[tuple[str, str, dict[str, Any]]] = []
        poll_calls = 0

        async def _fake_event(event_type: str, message: str, **meta: Any) -> None:
            events_recorded.append((event_type, message, meta))

        async def _on_check(_phase: str) -> list[dict[str, Any]]:
            nonlocal poll_calls
            poll_calls += 1
            if poll_calls == 1:
                return [
                    {"action": "PAUSE"},
                    {"action": "STEER", "payload": {"directive": "Prioritize SQLi"}},
                    {"action": "RUN_ENGINE", "payload": {"engine": "semgrep"}},
                    {"action": "SKIP_ENGINE", "payload": {"engine": "joern"}},
                ]
            return [{"action": "RESUME"}]

        orch = AuditOrchestrator.__new__(AuditOrchestrator)
        orch.on_steering_check = _on_check
        orch.steering_directives = []
        orch.engine_overrides = {}
        orch._paused = False
        orch._pause_poll_interval = 0.001
        orch.cancel = asyncio.Event()
        orch._event = _fake_event  # type: ignore[method-assign]

        await orch._poll_steering("hunting")
        assert poll_calls == 2
        assert orch._paused is False
        assert orch.steering_directives == ["Prioritize SQLi"]
        assert orch.engine_overrides == {"semgrep": "RUN_ENGINE", "joern": "SKIP_ENGINE"}
        assert not orch.cancel.is_set()

        # CANCEL clears paused flag and sets cancel event.
        async def _on_cancel(_phase: str) -> list[dict[str, Any]]:
            return [{"action": "PAUSE"}, {"action": "CANCEL"}]

        orch.on_steering_check = _on_cancel
        await orch._poll_steering("critic")
        assert orch._paused is False
        assert orch.cancel.is_set()


class TestFpMemory:
    @pytest.mark.asyncio
    async def test_fp_memory_annotates_across_tasks_and_ignores_expired_without_dropping(self):
        engine, session_factory = await _make_test_env()
        try:
            async with session_factory() as db:
                owner, _, _, project = await _seed_project_and_users(db)
                t1 = AgentTask(
                    id="at-fp-1",
                    project_id=project.id,
                    name="Run 1",
                    status=AgentTaskStatus.COMPLETED,
                    commit_sha="tree-hash-aaa",
                    created_by=owner.id,
                )
                t2 = AgentTask(
                    id="at-fp-2",
                    project_id=project.id,
                    name="Run 2 (same tree)",
                    status=AgentTaskStatus.COMPLETED,
                    commit_sha="tree-hash-aaa",
                    created_by=owner.id,
                )
                t3 = AgentTask(
                    id="at-fp-3",
                    project_id=project.id,
                    name="Run 3 (changed tree)",
                    status=AgentTaskStatus.COMPLETED,
                    commit_sha="tree-hash-bbb",
                    created_by=owner.id,
                )
                common = {
                    "vulnerability_type": "sql_injection",
                    "severity": "high",
                    "title": "Raw SQL query",
                    "description": "Dynamic query",
                    "file_path": "app/db.py",
                    "line_start": 10,
                    "line_end": 10,
                    "code_snippet": "cursor.execute(f'SELECT {x}')",
                    "cwe_id": "CWE-89",
                    "verification_tier": VerificationTier.TIER_A_POC,
                    "critic_verdict": CriticVerdict.ACCEPTED,
                }
                f1 = AgentFinding(id="af-1", task_id=t1.id, status=FindingStatus.NEW, **common)
                f2 = AgentFinding(id="af-2", task_id=t2.id, status=FindingStatus.NEW, **common)
                f3 = AgentFinding(id="af-3", task_id=t3.id, status=FindingStatus.NEW, **common)
                db.add_all([t1, t2, t3, f1, f2, f3])
                await db.commit()

                # Non-FP status never enables FP memory.
                non_fp = build_fp_memory_fields(
                    finding_item=f1,
                    to_status="resolved",
                    remember_fp=True,
                    memory_days=30,
                    tree_hash="tree-hash-aaa",
                )
                assert non_fp["memory_enabled"] is False

                # Also verify AuditIssue path via tasks endpoint.
                at1 = AuditTask(
                    id="scan-1",
                    project_id=project.id,
                    created_by=owner.id,
                    task_type="repository",
                    status="completed",
                    commit_sha="tree-hash-aaa",
                )
                at2 = AuditTask(
                    id="scan-2",
                    project_id=project.id,
                    created_by=owner.id,
                    task_type="repository",
                    status="completed",
                    commit_sha="tree-hash-bbb",
                )
                iss1 = AuditIssue(
                    id="iss-1",
                    task_id=at1.id,
                    file_path="app/db.py",
                    line_number=10,
                    issue_type="sql_injection",
                    severity="high",
                    title="Raw SQL query",
                    description="Dynamic query",
                    code_snippet="cursor.execute(f'SELECT {x}')",
                    status="open",
                )
                iss2 = AuditIssue(
                    id="iss-2",
                    task_id=at2.id,
                    file_path="app/db.py",
                    line_number=10,
                    issue_type="sql_injection",
                    severity="high",
                    title="Raw SQL query",
                    description="Dynamic query",
                    code_snippet="cursor.execute(f'SELECT {x}')",
                    status="open",
                )
                db.add_all([at1, at2, iss1, iss2])
                await db.commit()

            holder = {"user": owner}
            app = _build_api_app(session_factory, holder)
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                # Mark f1 false_positive with FP memory enabled.
                upd = await client.patch(
                    "/api/v1/agent-tasks/at-fp-1/findings/af-1",
                    json={
                        "status": "false_positive",
                        "note": "Validated safe wrapper",
                        "remember_fp": True,
                        "memory_days": 30,
                    },
                )
                assert upd.status_code == 200, upd.text

                # Same tree: finding still returned, needs_reconfirmation=True, code_changed=False.
                r2 = await client.get("/api/v1/agent-tasks/at-fp-2/findings")
                assert r2.status_code == 200
                items2 = r2.json()
                assert len(items2) == 1
                assert items2[0]["id"] == "af-2"
                assert items2[0]["needs_reconfirmation"] is True
                assert items2[0]["historical_review"]["to_status"] == "false_positive"
                assert items2[0]["historical_review"]["code_changed"] is False

                # Changed tree: finding still returned, needs_reconfirmation=True, code_changed=True.
                r3 = await client.get("/api/v1/agent-tasks/at-fp-3/findings")
                assert r3.status_code == 200
                items3 = r3.json()
                assert len(items3) == 1
                assert items3[0]["needs_reconfirmation"] is True
                assert items3[0]["historical_review"]["code_changed"] is True

                # Tasks endpoint AuditIssue FP memory round-trip.
                iu = await client.patch(
                    "/api/v1/tasks/scan-1/issues/iss-1",
                    json={
                        "status": "false_positive",
                        "note": "Safe constant",
                        "remember_fp": True,
                        "memory_days": 90,
                    },
                )
                assert iu.status_code == 200, iu.text
                iss_list = await client.get("/api/v1/tasks/scan-2/issues")
                assert iss_list.status_code == 200
                iss_items = iss_list.json()
                assert len(iss_items) == 1
                assert iss_items[0]["needs_reconfirmation"] is True
                assert iss_items[0]["historical_review"]["code_changed"] is True

            # Force memory expiry -> expired review is ignored; finding is NEVER dropped.
            async with session_factory() as db:
                reviews = (await db.scalars(select(FindingReview))).all()
                for rev in reviews:
                    rev.memory_expires_at = datetime.now(UTC) - timedelta(seconds=10)
                await db.commit()
                f2_row = await db.get(AgentFinding, "af-2")
                assert f2_row is not None
                assert (
                    await annotate_findings_with_fp_memory(
                        db, project.id, [f2_row], current_tree_hash="tree-hash-aaa"
                    )
                    == {}
                )
        finally:
            await engine.dispose()


class TestPatchVerificationValidators:
    @pytest.mark.parametrize(
        "argv",
        [
            ["pytest", "-q"],
            ["npx", "vitest", "run"],
            ["go", "test", "./..."],
            ["mvn", "-q", "test"],
            ["python3", "-m", "unittest", "discover", "-s", "."],
        ],
    )
    def test_validate_command_argv_accepts_safe_runners(self, argv):
        assert validate_command_argv(argv) == argv

    @pytest.mark.parametrize(
        "argv",
        [
            [],
            "pytest -q",
            ["sh"],
            ["/bin/sh", "-c", "id"],
            ["bash", "-c", "echo hi"],
            ["/usr/bin/env", "python3"],
            ["cmd", "/c", "dir"],
            [r"C:\Windows\System32\cmd.exe"],
            ["powershell", "-Command", "whoami"],
            ["pwsh", "-command", "whoami"],
            ["zsh"],
            ["python3", "-c", "print(1)"],
            ["node", "-e", "console.log(1)"],
            ["node", "--eval", "1+1"],
            ["pytest", "tests&&id"],
            ["pytest", "tests;id"],
            ["pytest", "tests||id"],
            ["pytest", "tests|cat"],
            ["pytest", "`whoami`"],
            ["pytest", "$(id)"],
            ["pytest", "a>b"],
            ["pytest", "a<b"],
            ["pytest", "bad\narg"],
            ["pytest", "bad\x00arg"],
            ["pytest"] * 33,
            ["pytest", "a" * 257],
            ["-flag"],
            ["py test", "-q"],
        ],
    )
    def test_validate_command_argv_rejects_shells_and_injection(self, argv):
        with pytest.raises(ValueError):
            validate_command_argv(argv)

    @pytest.mark.parametrize(
        ("subdir", "expected"),
        [(None, "."), ("", "."), (".", "."), ("backend", "backend"), ("a/b", "a/b")],
    )
    def test_validate_working_subdir_accepts_safe_paths(self, subdir, expected):
        assert validate_working_subdir(subdir) == expected

    @pytest.mark.parametrize(
        "subdir",
        ["../etc", "sub/../../etc", "/etc", r"sub\dir", "C:windows", "sub\x00dir", "sub\ndir"],
    )
    def test_validate_working_subdir_rejects_traversal(self, subdir):
        with pytest.raises(ValueError):
            validate_working_subdir(subdir)

    def test_validate_docker_image(self):
        assert validate_docker_image(LIVE_IMAGE) == LIVE_IMAGE
        for bad in ("", "python 3.12", "python\n3.12", "-bad"):
            with pytest.raises(ValueError):
                validate_docker_image(bad)

    def test_apply_unified_patch_strict_security_and_atomicity(self, tmp_path: Path):
        ws = tmp_path / "ws"
        ws.mkdir()
        (ws / "a.py").write_text("x = 1\n", encoding="utf-8")
        (ws / "b.py").write_text("y = 2\n", encoding="utf-8")
        outside = tmp_path / "outside.txt"
        outside.write_text("secret\n", encoding="utf-8")
        (ws / "link.py").symlink_to(outside)

        for bad_patch in (
            "--- a/../outside.txt\n+++ b/../outside.txt\n@@ -1 +1 @@\n-secret\n+pwn\n",
            "--- /etc/passwd\n+++ /etc/passwd\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/.git/config\n+++ b/.git/config\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/link.py\n+++ b/link.py\n@@ -1 +1 @@\n-secret\n+pwn\n",
            "diff --git a/a.py b/a.py\nnew mode 120000\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n",
            "GIT binary patch\nliteral 1\n",
            "not a diff at all",
        ):
            ok, reason = apply_unified_patch_strict(ws, bad_patch)
            assert ok is False
            assert reason
        assert outside.read_text(encoding="utf-8") == "secret\n"

        # Atomic rollback when second file hunk fails: a.py must remain untouched.
        partial_bad = (
            "--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-x = 1\n+x = 9\n"
            "--- a/b.py\n+++ b/b.py\n@@ -1 +1 @@\n-y = 999\n+y = 3\n"
        )
        ok, _ = apply_unified_patch_strict(ws, partial_bad)
        assert ok is False
        assert (ws / "a.py").read_text(encoding="utf-8") == "x = 1\n"

    @pytest.mark.asyncio
    async def test_non_docker_and_failure_outcomes(self, tmp_path: Path):
        ws = tmp_path / "ws"
        ws.mkdir()
        _create_python_calc_workspace(ws)
        engine, session_factory = await _make_test_env()
        try:
            async with session_factory() as db:
                owner, _, _, project = await _seed_project_and_users(db)

                # NO_TEST_PROFILE records hashes.
                r_no_profile = await run_patch_verification(
                    db,
                    project_id=project.id,
                    workspace_dir=ws,
                    patch_text=_FIX_CALC_DIFF,
                    actor=owner,
                )
                assert r_no_profile.outcome == OUTCOME_NO_TEST_PROFILE
                assert r_no_profile.source_tree_hash
                assert (
                    r_no_profile.patch_sha256
                    == hashlib.sha256(_FIX_CALC_DIFF.encode("utf-8")).hexdigest()
                )

                # PATCH_APPLIED_NO_TESTS when enabled profile has empty argv.
                empty_prof = ProjectTestProfile(
                    id="prof-empty",
                    project_id=project.id,
                    name="empty",
                    docker_image=LIVE_IMAGE,
                    command_argv=[],
                    working_subdir=".",
                    timeout_seconds=30,
                    network_disabled=True,
                    enabled=True,
                )
                db.add(empty_prof)
                await db.commit()
                r_empty = await run_patch_verification(
                    db,
                    project_id=project.id,
                    workspace_dir=ws,
                    patch_text=_FIX_CALC_DIFF,
                    actor=owner,
                    profile=empty_prof,
                )
                assert r_empty.outcome == OUTCOME_PATCH_APPLIED_NO_TESTS

                # SANDBOX_UNAVAILABLE on ImageNotFound.
                class _UnavailableClient:
                    class containers:
                        @staticmethod
                        def run(**_kwargs):
                            raise docker.errors.ImageNotFound("missing")

                    def close(self):
                        pass

                r_unavail = await run_patch_verification(
                    db,
                    project_id=project.id,
                    workspace_dir=ws,
                    patch_text=_FIX_CALC_DIFF,
                    actor=owner,
                    preset="python-pytest",
                    docker_client_factory=_UnavailableClient,
                )
                assert r_unavail.outcome == OUTCOME_SANDBOX_UNAVAILABLE

                # TIMED_OUT cleans up container via remove(force=True).
                removed = []

                class _TimeoutContainer:
                    def wait(self, timeout=None):
                        raise requests.exceptions.ReadTimeout(f"timed out after {timeout}")

                    def logs(self, stdout=True, stderr=False, tail=2000):
                        return b"partial"

                    def remove(self, force=False, **_kwargs):
                        removed.append(force)

                class _TimeoutClient:
                    class containers:
                        @staticmethod
                        def run(**_kwargs):
                            return _TimeoutContainer()

                    def close(self):
                        pass

                r_timeout = await run_patch_verification(
                    db,
                    project_id=project.id,
                    workspace_dir=ws,
                    patch_text=_FIX_CALC_DIFF,
                    actor=owner,
                    preset="python-pytest",
                    docker_client_factory=_TimeoutClient,
                )
                assert r_timeout.outcome == OUTCOME_TIMED_OUT
                assert removed == [True]
        finally:
            await engine.dispose()


class TestPatchVerificationAPI:
    @pytest.mark.asyncio
    async def test_profiles_and_verify_patch_rbac_and_zip_flow(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(settings, "ZIP_STORAGE_PATH", str(tmp_path / "zips"))
        engine, session_factory = await _make_test_env()
        try:
            async with session_factory() as db:
                owner, member, viewer, project = await _seed_project_and_users(
                    db, source_type="zip"
                )
                zip_bytes = _make_zip_bytes(
                    {
                        "repo/calc.py": "def add(a: int, b: int) -> int:\n    return a - b\n",
                        "repo/test_calc.py": "import unittest\n",
                    }
                )
                zip_file = tmp_path / "repo.zip"
                zip_file.write_bytes(zip_bytes)
                await save_project_zip(
                    project.id,
                    str(zip_file),
                    "repo.zip",
                    owner_id=owner.id,
                )

            holder = {"user": viewer}
            app = _build_api_app(session_factory, holder)
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                # Viewer can list presets/profiles but cannot write or verify.
                r_list = await client.get(f"/api/v1/projects/{project.id}/test-profiles")
                assert r_list.status_code == 200
                preset_names = {p["preset"] for p in r_list.json()["presets"]}
                assert preset_names == set(BUILTIN_TEST_PRESETS.keys())

                assert (
                    await client.post(
                        f"/api/v1/projects/{project.id}/test-profiles",
                        json={"name": "py", "preset": "python-pytest"},
                    )
                ).status_code == 403

                assert (
                    await client.post(
                        f"/api/v1/projects/{project.id}/verify-patch",
                        json={"patch": _FIX_CALC_DIFF},
                    )
                ).status_code == 403

                # Member cannot edit profiles (EDIT_PROJECT required) but can verify-patch (TRIAGE).
                holder["user"] = member
                assert (
                    await client.post(
                        f"/api/v1/projects/{project.id}/test-profiles",
                        json={"name": "py", "preset": "python-pytest"},
                    )
                ).status_code == 403

                # Owner creates preset profile, rejects shell wrapper and traversal.
                holder["user"] = owner
                bad_shell = await client.post(
                    f"/api/v1/projects/{project.id}/test-profiles",
                    json={
                        "name": "bad",
                        "docker_image": LIVE_IMAGE,
                        "command_argv": ["bash", "-c", "id"],
                    },
                )
                assert bad_shell.status_code == 400

                bad_subdir = await client.post(
                    f"/api/v1/projects/{project.id}/test-profiles",
                    json={
                        "name": "bad2",
                        "preset": "python-pytest",
                        "working_subdir": "../etc",
                    },
                )
                assert bad_subdir.status_code == 400

                created = await client.post(
                    f"/api/v1/projects/{project.id}/test-profiles",
                    json={"name": "default-py", "preset": "python-pytest"},
                )
                assert created.status_code == 200, created.text
                prof = created.json()
                assert prof["docker_image"] == LIVE_IMAGE
                assert prof["command_argv"] == ["pytest", "-q"]

                # Upsert updates in place by (project_id, name).
                updated = await client.post(
                    f"/api/v1/projects/{project.id}/test-profiles",
                    json={
                        "name": "default-py",
                        "preset": "python-pytest",
                        "timeout_seconds": 60,
                    },
                )
                assert updated.status_code == 200
                assert updated.json()["id"] == prof["id"]
                assert updated.json()["timeout_seconds"] == 60

                # Verify patch with no profile/preset records NO_TEST_PROFILE (ignores extra path field).
                vr = await client.post(
                    f"/api/v1/projects/{project.id}/verify-patch",
                    json={
                        "patch": _FIX_CALC_DIFF,
                        "finding_kind": "agent_finding",
                        "finding_id": "af-99",
                        "workspace_path": "/etc",
                    },
                )
                assert vr.status_code == 200, vr.text
                assert vr.json()["outcome"] == OUTCOME_NO_TEST_PROFILE
                assert vr.json()["finding_id"] == "af-99"

                runs = await client.get(
                    f"/api/v1/projects/{project.id}/verification-runs?finding_id=af-99"
                )
                assert runs.status_code == 200
                assert len(runs.json()) == 1

                # Viewer denied DELETE, owner deletes cleanly.
                holder["user"] = viewer
                assert (
                    await client.delete(f"/api/v1/projects/{project.id}/test-profiles/{prof['id']}")
                ).status_code == 403

                holder["user"] = owner
                deleted = await client.delete(
                    f"/api/v1/projects/{project.id}/test-profiles/{prof['id']}"
                )
                assert deleted.status_code == 200
                assert deleted.json() == {"deleted": True, "id": prof["id"]}
        finally:
            await engine.dispose()


class TestLiveDockerPatchVerification:
    @pytest.mark.asyncio
    async def test_live_docker_python_slim_smoke(self, tmp_path: Path):
        try:
            client = create_docker_client(timeout=10)
            client.ping()
            client.images.get(LIVE_IMAGE)
            client.close()
        except Exception as exc:
            pytest.skip(f"Docker or {LIVE_IMAGE} unavailable: {exc}")

        ws = tmp_path / "repo"
        ws.mkdir()
        secret = _synthetic_secret()
        _create_python_calc_workspace(ws, emit_secret=secret)
        original_calc = (ws / "calc.py").read_text(encoding="utf-8")

        engine, session_factory = await _make_test_env()
        try:
            async with session_factory() as db:
                owner, _, _, project = await _seed_project_and_users(db)
                profile = ProjectTestProfile(
                    id="prof-live-py",
                    project_id=project.id,
                    name="live-unittest",
                    preset="python-pytest",
                    docker_image=LIVE_IMAGE,
                    command_argv=["python3", "-m", "unittest", "discover", "-s", "."],
                    working_subdir=".",
                    timeout_seconds=60,
                    network_disabled=True,
                    enabled=True,
                    created_by=owner.id,
                )
                db.add(profile)
                await db.commit()

                passed = await run_patch_verification(
                    db,
                    project_id=project.id,
                    workspace_dir=ws,
                    patch_text=_FIX_CALC_DIFF,
                    actor=owner,
                    profile=profile,
                )
                assert passed.outcome == OUTCOME_TESTS_PASSED, (
                    passed.summary,
                    passed.stdout_excerpt,
                    passed.stderr_excerpt,
                )
                assert passed.exit_code == 0
                assert passed.source_tree_hash
                assert (
                    passed.patch_sha256
                    == hashlib.sha256(_FIX_CALC_DIFF.encode("utf-8")).hexdigest()
                )
                combined_passed = f"{passed.stdout_excerpt}\n{passed.stderr_excerpt}"
                assert secret not in combined_passed
                assert "[REDACTED]" in combined_passed
                assert (ws / "calc.py").read_text(encoding="utf-8") == original_calc

                regressed = await run_patch_verification(
                    db,
                    project_id=project.id,
                    workspace_dir=ws,
                    patch_text=_REGRESSION_CALC_DIFF,
                    actor=owner,
                    profile=profile,
                )
                assert regressed.outcome == OUTCOME_REGRESSION_DETECTED
                assert regressed.exit_code != 0
                combined_reg = f"{regressed.stdout_excerpt}\n{regressed.stderr_excerpt}"
                assert secret not in combined_reg
                assert "[REDACTED]" in combined_reg
                assert (ws / "calc.py").read_text(encoding="utf-8") == original_calc

                unapplicable = await run_patch_verification(
                    db,
                    project_id=project.id,
                    workspace_dir=ws,
                    patch_text=_UNAPPLICABLE_CALC_DIFF,
                    actor=owner,
                    profile=profile,
                )
                assert unapplicable.outcome == OUTCOME_PATCH_NOT_APPLICABLE
                assert (ws / "calc.py").read_text(encoding="utf-8") == original_calc

            check_client = create_docker_client(timeout=10)
            try:
                leaked = check_client.containers.list(
                    all=True,
                    filters={"name": "shadowlens-patch-verify-"},
                )
                assert leaked == []
            finally:
                check_client.close()
        finally:
            await engine.dispose()
