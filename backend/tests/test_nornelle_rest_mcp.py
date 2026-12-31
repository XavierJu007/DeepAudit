"""Tests for Nornelle REST, persistence, and MCP wiring (Worker 3 slice)."""

from __future__ import annotations

import importlib
import sys
import types
from types import SimpleNamespace

import httpx
import pytest
from fastapi import APIRouter, FastAPI
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api import deps
from app.db.base import Base
from app.db.session import get_db
from app.mcp.protocol import INVALID_PARAMS, PERMISSION_DENIED, UNTRUSTED_DATA_NOTICE, MCPError
from app.models import (
    AgentFinding,
    AgentTask,
    AuditIssue,
    AuditTask,
    FindingReview,
    Project,
    ProjectMember,
    User,
)
from app.models.agent_task import AgentTaskStatus, CriticVerdict, FindingStatus, VerificationTier


class _StubStreamHub:
    def __init__(self) -> None:
        self.writebacks: list[dict] = []

    def record_verifypack_writeback(self, **kwargs) -> None:
        self.writebacks.append(kwargs)


class _StubStreamASGIApp:
    def __init__(self, transport: str = "ndjson") -> None:
        self.transport = transport

    async def __call__(self, scope, receive, send) -> None:
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/x-ndjson")],
            }
        )
        await send({"type": "http.response.body", "body": b"", "more_body": False})


_STUB_EVENTS: list[tuple[str, str, dict]] = []
_STUB_HUB = _StubStreamHub()


def _install_missing_sibling_stubs() -> None:
    """Stub parallel workers' modules only when absent in this isolated share workspace."""
    try:
        importlib.import_module("app.services.nornelle_stream_hub")
    except ModuleNotFoundError:
        mod = types.ModuleType("app.services.nornelle_stream_hub")
        mod.NornelleStreamASGIApp = _StubStreamASGIApp
        mod.nornelle_stream_hub = _STUB_HUB

        def _publish(project_id: str, event_type: str, payload: dict) -> None:
            _STUB_EVENTS.append((project_id, event_type, dict(payload)))

        mod.publish_nornelle_event_sync_or_async = _publish
        sys.modules["app.services.nornelle_stream_hub"] = mod

    try:
        importlib.import_module("app.services.nornelle_whitebox")
    except ModuleNotFoundError:
        wb = types.ModuleType("app.services.nornelle_whitebox")

        async def _stub_reverse_slice(db, project, current_user, request, *, source="shadowlens_stream"):
            return {"source": source, "project_id": project.id, "request": dict(request)}

        async def _stub_diff_cone(db, project, current_user, request):
            return {"project_id": project.id, "request": dict(request)}

        async def _stub_call_graph(
            db, project, current_user, *, branch=None, max_symbols=4000, max_edges=12000
        ):
            return {
                "project_id": project.id,
                "branch": branch,
                "max_symbols": max_symbols,
                "max_edges": max_edges,
            }

        wb.compute_project_reverse_slice = _stub_reverse_slice
        wb.compute_project_diff_cone = _stub_diff_cone
        wb.export_project_call_graph = _stub_call_graph
        sys.modules["app.services.nornelle_whitebox"] = wb

    try:
        importlib.import_module("app.api.v1.endpoints.nornelle_bridge")
    except ModuleNotFoundError:
        br = types.ModuleType("app.api.v1.endpoints.nornelle_bridge")
        router = APIRouter()

        @router.get("/integrations/nornelle/status")
        async def _stub_status():
            return {"protocol_version": "v7.0"}

        br.router = router
        sys.modules["app.api.v1.endpoints.nornelle_bridge"] = br


_install_missing_sibling_stubs()

from app.api.v1.api import api_router  # noqa: E402
from app.api.v1.endpoints import agent_tasks as agent_tasks_ep  # noqa: E402
from app.main import app as main_app  # noqa: E402
from app.mcp import tools as mcp_tools  # noqa: E402
from app.services.audit_engine import persistence as persistence_mod  # noqa: E402
from app.services.audit_engine.blackboard import models as board_models  # noqa: E402
from app.services.audit_engine.pipeline import (  # noqa: E402
    AuditCoverage,
    AuditPipelineResult,
    AuditUsage,
)


@pytest.fixture
async def rest_mcp_env(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'rest_mcp.db'}")

    @event.listens_for(engine.sync_engine, "connect")
    def _enable_fk(dbapi_conn, _):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    sessions = async_sessionmaker(engine, expire_on_commit=False)

    async with sessions() as db:
        owner = User(
            id="u-owner",
            email="owner@example.com",
            hashed_password="x",
            full_name="Owner",
            role="user",
            is_active=True,
        )
        viewer = User(
            id="u-viewer",
            email="viewer@example.com",
            hashed_password="x",
            full_name="Viewer",
            role="user",
            is_active=True,
        )
        outsider = User(
            id="u-outsider",
            email="outsider@example.com",
            hashed_password="x",
            full_name="Outsider",
            role="user",
            is_active=True,
        )
        project = Project(
            id="proj-1",
            name="DemoApp",
            source_type="zip",
            owner_id=owner.id,
            is_active=True,
        )
        member_view = ProjectMember(
            id="pm-viewer",
            project_id=project.id,
            user_id=viewer.id,
            role="viewer",
        )
        task_init = AgentTask(
            id="task-init",
            project_id=project.id,
            created_by=owner.id,
            name="Init Task",
            engine_version="v2",
            status=AgentTaskStatus.INITIALIZING,
        )
        task_run = AgentTask(
            id="task-run",
            project_id=project.id,
            created_by=owner.id,
            name="Running Task",
            engine_version="v2",
            status=AgentTaskStatus.RUNNING,
        )
        task_done = AgentTask(
            id="task-done",
            project_id=project.id,
            created_by=owner.id,
            name="Done Task",
            engine_version="v2",
            status=AgentTaskStatus.COMPLETED,
        )
        task_pending = AgentTask(
            id="task-pending",
            project_id=project.id,
            created_by=owner.id,
            name="Pending Task",
            engine_version="v2",
            status=AgentTaskStatus.PENDING,
        )
        finding_plain = AgentFinding(
            id="af-plain",
            task_id=task_done.id,
            vulnerability_type="sqli",
            severity="high",
            title="Plain SQLi",
            file_path="app/db.py",
            line_start=10,
            status=FindingStatus.NEW,
            verification_tier=VerificationTier.UNVERIFIED,
            fix_code="--- a/app/db.py\n+++ b/app/db.py\n@@ -1 +1 @@\n-bad\n+good\n",
        )
        finding_ext = AgentFinding(
            id="af-ext",
            task_id=task_done.id,
            vulnerability_type="ssrf",
            severity="critical",
            title="SSRF finding",
            file_path="app/http.py",
            line_start=20,
            status=FindingStatus.NEW,
            verification_tier=VerificationTier.TIER_C_STATIC,
            fix_code="--- a/app/http.py\n+++ b/app/http.py\n@@ -1 +1 @@\n-fetch(u)\n+safe(u)\n",
        )
        finding_no_fix = AgentFinding(
            id="af-nofix",
            task_id=task_done.id,
            vulnerability_type="xss",
            severity="medium",
            title="No Fix Finding",
            file_path="app/view.py",
            line_start=5,
            status=FindingStatus.NEW,
            verification_tier=VerificationTier.UNVERIFIED,
            fix_code=None,
        )
        audit_task = AuditTask(
            id="at-1",
            project_id=project.id,
            task_type="repository",
            created_by=owner.id,
            status="completed",
        )
        audit_issue = AuditIssue(
            id="ai-1",
            task_id=audit_task.id,
            issue_type="sqli",
            severity="high",
            title="Legacy SQLi",
            message="Legacy SQLi message",
            file_path="legacy.py",
            line_number=3,
            status="open",
        )
        db.add_all(
            [
                owner,
                viewer,
                outsider,
                project,
                member_view,
                task_init,
                task_run,
                task_done,
                task_pending,
                finding_plain,
                finding_ext,
                finding_no_fix,
                audit_task,
                audit_issue,
            ]
        )
        await db.commit()

    app = FastAPI()
    app.include_router(agent_tasks_ep.router, prefix="/api/v1/agent-tasks")

    async def _override_db():
        async with sessions() as db:
            yield db

    async def _override_user():
        async with sessions() as db:
            return await db.get(User, "u-owner")

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[deps.get_current_user] = _override_user

    try:
        yield app, sessions
    finally:
        await engine.dispose()


def _wire_event_spies(monkeypatch):
    events: list[tuple[str, str, dict]] = []
    writebacks: list[dict] = []
    hub = _StubStreamHub()

    def _publish(project_id: str, event_type: str, payload: dict) -> None:
        events.append((project_id, event_type, dict(payload)))

    def _record(**kwargs) -> None:
        writebacks.append(kwargs)
        hub.record_verifypack_writeback(**kwargs)

    hub_proxy = SimpleNamespace(record_verifypack_writeback=_record)
    monkeypatch.setattr(agent_tasks_ep, "nornelle_stream_hub", hub_proxy)
    monkeypatch.setattr(agent_tasks_ep, "publish_nornelle_event_sync_or_async", _publish)
    monkeypatch.setattr(persistence_mod, "publish_nornelle_event_sync_or_async", _publish)
    monkeypatch.setattr(mcp_tools, "nornelle_stream_hub", hub_proxy)
    monkeypatch.setattr(mcp_tools, "publish_nornelle_event_sync_or_async", _publish)
    return events, writebacks


def test_main_and_api_wiring():
    routes = {getattr(r, "name", None): r for r in main_app.router.routes}
    assert "nornelle_stream_ndjson" in routes
    ndjson_route = routes["nornelle_stream_ndjson"]
    assert ndjson_route.path == "/api/v1/stream"
    assert ndjson_route.methods == {"POST"}
    assert ndjson_route.include_in_schema is False
    assert ndjson_route.app.transport == "ndjson"

    assert "nornelle_stream_grpc" in routes
    grpc_route = routes["nornelle_stream_grpc"]
    assert grpc_route.path == "/shadowlens.v1.StreamService/LiveStream"
    assert grpc_route.methods == {"POST"}
    assert grpc_route.include_in_schema is False
    assert grpc_route.app.transport == "grpc"

    api_paths = {getattr(r, "path", "") for r in api_router.routes}
    assert "/integrations/nornelle/status" in api_paths


@pytest.mark.asyncio
async def test_start_agent_task_idempotent_for_initializing_and_running(
    rest_mcp_env, monkeypatch
):
    app, _ = rest_mcp_env
    started: list[str] = []

    async def _fake_execute(tid: str) -> None:
        started.append(tid)

    monkeypatch.setattr(agent_tasks_ep, "_execute_agent_task", _fake_execute)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        r_init = await client.post("/api/v1/agent-tasks/task-init/start")
        assert r_init.status_code == 200
        assert r_init.json() == {"message": "任务已在运行中", "task_id": "task-init"}

        r_run = await client.post("/api/v1/agent-tasks/task-run/start")
        assert r_run.status_code == 200
        assert r_run.json() == {"message": "任务已在运行中", "task_id": "task-run"}

        # Live asyncio handle on a pending task also returns idempotent 200
        agent_tasks_ep._running_asyncio_tasks["task-pending"] = SimpleNamespace(done=lambda: False)
        try:
            r_live = await client.post("/api/v1/agent-tasks/task-pending/start")
            assert r_live.status_code == 200
            assert r_live.json() == {"message": "任务已在运行中", "task_id": "task-pending"}
        finally:
            agent_tasks_ep._running_asyncio_tasks.pop("task-pending", None)

        r_done = await client.post("/api/v1/agent-tasks/task-done/start")
        assert r_done.status_code == 400

        r_pending = await client.post("/api/v1/agent-tasks/task-pending/start")
        assert r_pending.status_code == 200
        assert r_pending.json() == {"message": "任务已启动", "task_id": "task-pending"}
        assert started == ["task-pending"]


@pytest.mark.asyncio
async def test_patch_finding_backward_compat_plain_v214(rest_mcp_env, monkeypatch):
    app, sessions = rest_mcp_env
    events, writebacks = _wire_event_spies(monkeypatch)
    triage_calls: list[dict] = []

    monkeypatch.setattr(
        agent_tasks_ep,
        "ProjectSecurityMemory",
        lambda: SimpleNamespace(
            record_triage_feedback=lambda *a, **kw: triage_calls.append({"args": a, "kw": kw})
        ),
    )
    bg_called: list[tuple] = []

    async def _fake_bg(*args):
        bg_called.append(args)

    monkeypatch.setattr(agent_tasks_ep, "_background_verify_finding_patch", _fake_bg)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        resp = await client.patch(
            "/api/v1/agent-tasks/task-done/findings/af-plain",
            json={"status": "confirmed", "note": "manual ok", "triage_reason": "real_bug"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "confirmed"
        assert data["is_verified"] is True
        assert data["verification_tier"] == VerificationTier.UNVERIFIED
        assert "external_verification" not in (data.get("finding_metadata") or {})

    assert writebacks == []
    assert bg_called == []
    assert len(triage_calls) == 1
    assert any(
        ev[0] == "proj-1" and ev[1] == "finding_feedback" and ev[2]["finding_id"] == "af-plain"
        for ev in events
    )
    async with sessions() as db:
        reviews = (
            (await db.execute(select(FindingReview).where(FindingReview.finding_id == "af-plain")))
            .scalars()
            .all()
        )
        assert len(reviews) == 1


@pytest.mark.asyncio
async def test_patch_finding_verifypack_enriched_and_patch_verify(
    rest_mcp_env, monkeypatch, tmp_path
):
    app, sessions = rest_mcp_env
    events, writebacks = _wire_event_spies(monkeypatch)
    triage_calls: list[dict] = []
    cleaned: list[str] = []

    monkeypatch.setattr(
        agent_tasks_ep,
        "ProjectSecurityMemory",
        lambda: SimpleNamespace(
            record_triage_feedback=lambda *a, **kw: triage_calls.append({"args": a, "kw": kw})
        ),
    )
    monkeypatch.setattr(agent_tasks_ep, "async_session_factory", sessions)

    async def _fake_stage(project, task, user, workspace_id):
        return tmp_path

    monkeypatch.setattr(agent_tasks_ep, "_stage_task_workspace", _fake_stage)
    monkeypatch.setattr(agent_tasks_ep, "cleanup_workspace", lambda wid: cleaned.append(wid))

    def _fake_verify_patch(finding_dict, project_root, *, test_command=None, timeout_seconds=120):
        return SimpleNamespace(
            to_dict=lambda: {
                "patch_status": "patch_verified",
                "tests_passed": True,
                "summary_excerpt": "All tests green",
                "repaired": False,
                "applied_diff_sha256": "deadbeef",
            }
        )

    monkeypatch.setattr(agent_tasks_ep, "verify_single_finding_patch", _fake_verify_patch)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        resp = await client.patch(
            "/api/v1/agent-tasks/task-done/findings/af-ext",
            json={
                "status": "confirmed",
                "external_source": "Nornelle",
                "poc_code": "curl -H 'Authorization: Bearer sk-secret12345678901234567890' http://x",
                "poc_output": "token=supersecretvalue123456",
                "verifypack_id": "vp-42",
                "verifypack_summary": "Verified with api_key=sk-12345678901234567890",
                "trigger_patch_verify": True,
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["verification_tier"] == VerificationTier.TIER_A_LIVE_VERIFIED
        assert body["verification_status"] == "live_confirmed"
        assert body["has_poc"] is True
        assert "sk-secret12345678901234567890" not in (body["poc_code"] or "")
        assert "supersecretvalue123456" not in (body["poc_output"] or "")
        ext = body["finding_metadata"]["external_verification"]
        assert ext["source"] == "nornelle"
        assert ext["verifypack_id"] == "vp-42"
        assert ext["verification_tier"] == VerificationTier.TIER_A_LIVE_VERIFIED
        assert "sk-12345678901234567890" not in (ext["summary"] or "")

    assert len(writebacks) == 1
    assert writebacks[0]["promoted_tier"] == VerificationTier.TIER_A_LIVE_VERIFIED
    assert len(triage_calls) == 1
    assert len(cleaned) == 1
    assert any(ev[1] == "finding_feedback" and ev[2]["finding_id"] == "af-ext" for ev in events)
    assert any(
        ev[1] == "patch_verification_completed"
        and ev[2]["finding_id"] == "af-ext"
        and ev[2]["patch_status"] == "patch_verified"
        for ev in events
    )

    async with sessions() as db:
        row = await db.get(AgentFinding, "af-ext")
        assert row is not None
        assert row.verification_tier == VerificationTier.TIER_A_LIVE_VERIFIED
        assert row.finding_metadata["verification_status"] == "live_confirmed"
        assert row.verification_result["verification_status"] == "live_confirmed"
        assert row.finding_metadata["patch_status"] == "patch_verified"

    # Without fix_code, trigger_patch_verify does not stage workspace
    bg_before = len(cleaned)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        r_fp = await client.patch(
            "/api/v1/agent-tasks/task-done/findings/af-nofix",
            json={
                "status": "false_positive",
                "external_source": "nornelle",
                "verifypack_id": "vp-fp-1",
                "trigger_patch_verify": True,
            },
        )
        assert r_fp.status_code == 200
        assert r_fp.json()["verification_tier"] == VerificationTier.UNVERIFIED
        assert r_fp.json()["finding_metadata"]["external_verification"]["verdict"] == "false_positive"
    assert len(cleaned) == bg_before


@pytest.mark.asyncio
async def test_background_verify_patch_cleans_up_on_error(rest_mcp_env, monkeypatch, tmp_path):
    _, sessions = rest_mcp_env
    cleaned: list[str] = []
    monkeypatch.setattr(agent_tasks_ep, "async_session_factory", sessions)

    async def _boom_stage(project, task, user, workspace_id):
        raise RuntimeError("boom secret=sk-topsecret1234567890")

    monkeypatch.setattr(agent_tasks_ep, "_stage_task_workspace", _boom_stage)
    monkeypatch.setattr(agent_tasks_ep, "cleanup_workspace", lambda wid: cleaned.append(wid))

    await agent_tasks_ep._background_verify_finding_patch("task-done", "af-plain", "u-owner")
    assert len(cleaned) == 1


@pytest.mark.asyncio
async def test_persistence_emits_finding_and_terminal_events(rest_mcp_env, monkeypatch):
    _, sessions = rest_mcp_env
    events, _ = _wire_event_spies(monkeypatch)

    async def _noop_alert(*args, **kwargs):
        return None

    monkeypatch.setattr(persistence_mod, "_dispatch_task_alerts_safely", _noop_alert)

    cand_live = board_models.CandidateFinding(
        finding_id="cand-1",
        title="SQLi with sk-12345678901234567890",
        vulnerability_type="sqli",
        severity="high",
        file_path="app.py",
        line_start=12,
        line_end=14,
        summary="Unsanitized SQL query",
        author_agent_id="hunter-1",
    )
    cand_fp = board_models.CandidateFinding(
        finding_id="cand-fp",
        title="Rejected FP",
        vulnerability_type="xss",
        severity="low",
        file_path="ui.py",
        line_start=1,
        line_end=2,
        summary="Not exploitable",
        author_agent_id="hunter-1",
        critic_verdict=CriticVerdict.REJECTED_FP,
    )
    snapshot = AuditPipelineResult(
        task_id="task-run",
        status="completed",
        phase="reporting",
        repo_stats={},
        blackboard_notes={},
        slices=[],
        signals=[],
        findings=[cand_live, cand_fp],
        agent_nodes=[],
        coverage=AuditCoverage(),
        usage=AuditUsage(),
        warnings=[],
    )

    await persistence_mod.sync_pipeline_state(sessions, "task-run", snapshot)
    found_events = [e for e in events if e[1] == "finding_discovered"]
    status_events = [e for e in events if e[1] == "task_status_changed"]
    assert len(found_events) == 1
    assert "sk-12345678901234567890" not in found_events[0][2]["title"]
    assert len(status_events) == 1
    assert status_events[0][2]["status"] == AgentTaskStatus.COMPLETED
    assert status_events[0][2]["previous_status"] == AgentTaskStatus.RUNNING

    # Second sync with identical state emits neither duplicate finding nor duplicate status change
    events.clear()
    await persistence_mod.sync_pipeline_state(sessions, "task-run", snapshot)
    assert events == []


@pytest.mark.asyncio
async def test_mcp_new_whitebox_tools_and_rbac(rest_mcp_env, monkeypatch):
    _, sessions = rest_mcp_env
    spec_names = {s["name"] for s in mcp_tools.TOOL_SPECS}
    assert len(mcp_tools.TOOL_SPECS) == 18
    assert {
        "shadowlens_reverse_slice",
        "shadowlens_diff_cone",
        "shadowlens_get_call_graph",
    }.issubset(spec_names)

    captured: dict[str, dict] = {}

    async def _rs(db, project, current_user, req, *, source="shadowlens_stream"):
        captured["rs"] = {"project_id": project.id, "req": req, "source": source}
        return {"route": "/api/items", "guards": ["auth"]}

    async def _dc(db, project, current_user, req):
        captured["dc"] = {"project_id": project.id, "req": req}
        return {"changed_files": ["a.py"]}

    async def _cg(db, project, current_user, *, branch=None, max_symbols=4000, max_edges=12000):
        captured["cg"] = {
            "project_id": project.id,
            "branch": branch,
            "max_symbols": max_symbols,
            "max_edges": max_edges,
        }
        return {"symbols": [], "edges": []}

    monkeypatch.setattr(mcp_tools, "compute_project_reverse_slice", _rs)
    monkeypatch.setattr(mcp_tools, "compute_project_diff_cone", _dc)
    monkeypatch.setattr(mcp_tools, "export_project_call_graph", _cg)

    raw_diff = "diff --git a/a.py b/a.py\n@@ -1,1 +1,1 @@\n-old\n+new\n   context"

    async with sessions() as db:
        viewer = await db.get(User, "u-viewer")
        outsider = await db.get(User, "u-outsider")

        for tool_name, tool_args in [
            ("shadowlens_reverse_slice", {"project_id": "proj-1", "path": "/api/items"}),
            ("shadowlens_diff_cone", {"project_id": "proj-1", "unified_diff": raw_diff}),
            ("shadowlens_get_call_graph", {"project_id": "proj-1"}),
        ]:
            with pytest.raises(MCPError) as exc_info:
                await mcp_tools.execute_tool_payload(tool_name, tool_args, db, outsider)
            assert exc_info.value.code == PERMISSION_DENIED

        rs_out = await mcp_tools.execute_tool_payload(
            "shadowlens_reverse_slice",
            {"project_id": "proj-1", "method": "POST", "path": "/api/items", "headers": {"X-A": "1"}},
            db,
            viewer,
        )
        assert rs_out["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
        assert captured["rs"]["source"] == "shadowlens_mcp"
        assert captured["rs"]["req"]["headers"] == {"X-A": "1"}

        dc_out = await mcp_tools.execute_tool_payload(
            "shadowlens_diff_cone",
            {"project_id": "proj-1", "unified_diff": raw_diff, "max_reverse_hops": 4},
            db,
            viewer,
        )
        assert dc_out["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
        assert captured["dc"]["req"]["unified_diff"] == raw_diff
        assert captured["dc"]["req"]["max_reverse_hops"] == 4

        cg_out = await mcp_tools.execute_tool_payload(
            "shadowlens_get_call_graph",
            {"project_id": "proj-1", "branch": "main", "max_symbols": 100, "max_edges": 200},
            db,
            viewer,
        )
        assert cg_out["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
        assert captured["cg"] == {
            "project_id": "proj-1",
            "branch": "main",
            "max_symbols": 100,
            "max_edges": 200,
        }

        with pytest.raises(MCPError) as bad_hdr:
            await mcp_tools.execute_tool_payload(
                "shadowlens_reverse_slice",
                {"project_id": "proj-1", "headers": {"X-Bad": 123}},
                db,
                viewer,
            )
        assert bad_hdr.value.code == INVALID_PARAMS

        with pytest.raises(MCPError) as bad_diff:
            await mcp_tools.execute_tool_payload(
                "shadowlens_diff_cone",
                {"project_id": "proj-1", "unified_diff": "   "},
                db,
                viewer,
            )
        assert bad_diff.value.code == INVALID_PARAMS


@pytest.mark.asyncio
async def test_mcp_submit_finding_review_enriched(rest_mcp_env, monkeypatch):
    _, sessions = rest_mcp_env
    events, writebacks = _wire_event_spies(monkeypatch)

    async with sessions() as db:
        owner = await db.get(User, "u-owner")

        # Enriched agent_finding review
        res = await mcp_tools.execute_tool_payload(
            "submit_finding_review",
            {
                "finding_kind": "agent_finding",
                "finding_id": "af-ext",
                "to_status": "verified",
                "expected_status": "new",
                "external_source": "Nornelle",
                "verifypack_id": "vp-mcp-1",
                "poc_output": "HTTP 200 Bearer sk-mcpsecret1234567890",
            },
            db,
            owner,
        )
        assert res["to_status"] == "verified"

        row = await db.get(AgentFinding, "af-ext")
        assert row is not None
        assert row.verification_tier == VerificationTier.TIER_A_LIVE_VERIFIED
        assert row.finding_metadata["verification_status"] == "live_confirmed"
        assert row.verification_result["verification_status"] == "live_confirmed"
        assert row.finding_metadata["external_verification"]["verifypack_id"] == "vp-mcp-1"
        assert row.finding_metadata["external_verification"]["source"] == "nornelle"
        assert "sk-mcpsecret1234567890" not in (row.poc_output or "")

        # Backward-compat audit_issue review
        issue_res = await mcp_tools.execute_tool_payload(
            "submit_finding_review",
            {
                "finding_kind": "audit_issue",
                "finding_id": "ai-1",
                "to_status": "resolved",
                "expected_status": "open",
                "external_source": "nornelle",
            },
            db,
            owner,
        )
        assert issue_res["to_status"] == "resolved"

        # Invalid verification_tier rejected
        with pytest.raises(MCPError) as bad_tier:
            await mcp_tools.execute_tool_payload(
                "submit_finding_review",
                {
                    "finding_kind": "agent_finding",
                    "finding_id": "af-plain",
                    "to_status": "confirmed",
                    "expected_status": "new",
                    "verification_tier": "bogus_tier",
                },
                db,
                owner,
            )
        assert bad_tier.value.code == INVALID_PARAMS

    assert len(writebacks) == 2
    assert any(
        ev[1] == "finding_feedback" and ev[2]["finding_id"] == "af-ext" for ev in events
    )
    assert any(
        ev[1] == "finding_feedback" and ev[2]["finding_id"] == "ai-1" for ev in events
    )
