"""ShadowLens v33.0 Wave 7 integration coverage tests for agent_tasks_routes.

Covers real HTTP/DB flows across:
- app/api/v1/endpoints/agent_tasks_routes/findings_and_diff.py
- app/api/v1/endpoints/agent_tasks_routes/verification_and_patches.py
- app/api/v1/endpoints/agent_tasks_routes/exports_and_streams.py
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import subprocess
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.api import api_router
from app.api.v1.endpoints import agent_tasks
from app.api.v1.endpoints.agent_tasks_routes import (
    exports_and_streams,
    findings_and_diff,
    verification_and_patches,
)
from app.core.encryption import encrypt_sensitive_data
from app.core.security import create_access_token
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import (
    AgentCheckpoint,
    AgentEvent,
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    AgentTreeNode,
    AuditBlackboardNote,
    AuditSastSignal,
    AuditSlice,
    CriticVerdict,
    FindingStatus,
    VerificationTier,
)
from app.models.audit_log import SecurityAuditLog
from app.models.finding_review import FindingReview
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.models.user_config import UserConfig
from app.models.v31_intelligence import AuditRegressionSnapshot
from app.services.audit_engine.blind_repro.verdict_and_enrichment import BlindReproResult
from app.services.audit_engine.patch_verify.diff_normalization import (
    PATCH_VERIFIED,
    PatchVerificationOutcome,
)
from app.services.audit_engine.runtime.events import RuntimeEvent, TaskEventBus
from app.services.finding_diff import compute_finding_fingerprint
from app.services.nornelle_stream_hub import nornelle_stream_hub
from app.services.report_generator import ReportGenerator
from app.services.suppression_store import upsert_suppression


@dataclass
class _RouteTestEnv:
    app: FastAPI
    sessions: async_sessionmaker[AsyncSession]
    tmp_path: Path
    owner: User
    member: User
    viewer: User
    admin: User
    outsider: User
    project: Project
    other_project: Project

    def headers(self, user_id: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {create_access_token(user_id)}"}

    def client(self, user_id: str | None = None) -> httpx.AsyncClient:
        hdrs = self.headers(user_id) if user_id else {}
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app),
            base_url="http://test",
            headers=hdrs,
        )


@pytest.fixture
async def route_env(tmp_path: Path, mock_settings: Any, monkeypatch: pytest.MonkeyPatch):
    """Real FastAPI app + isolated SQLite DB + isolated suppression/memory stores."""
    monkeypatch.setenv("SHADOWLENS_SUPPRESSION_DIR", str(tmp_path / "suppressions"))
    monkeypatch.setenv("SHADOWLENS_PROJECT_MEMORY_DIR", str(tmp_path / "security_memory"))
    monkeypatch.delenv("SHADOWLENS_ALLOW_PRIVATE_STAGING", raising=False)
    monkeypatch.setattr(deps, "settings", mock_settings)

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")

    @event.listens_for(engine.sync_engine, "connect")
    def _enable_fk(connection: Any, _: Any) -> None:
        connection.execute("PRAGMA foreign_keys=ON")

    sessions = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(agent_tasks, "async_session_factory", sessions)
    monkeypatch.setattr(findings_and_diff, "async_session_factory", sessions)
    monkeypatch.setattr(verification_and_patches, "async_session_factory", sessions)
    monkeypatch.setattr(exports_and_streams, "async_session_factory", sessions)

    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

        owner = User(
            id="u-owner",
            email="owner@example.org",
            full_name="Owner User",
            hashed_password="x",
            role="member",
            is_active=True,
        )
        member = User(
            id="u-member",
            email="member@example.org",
            full_name="Member User",
            hashed_password="x",
            role="member",
            is_active=True,
        )
        viewer = User(
            id="u-viewer",
            email="viewer@example.org",
            full_name=None,
            hashed_password="x",
            role="member",
            is_active=True,
        )
        admin = User(
            id="u-admin",
            email="admin@example.org",
            full_name="System Admin",
            hashed_password="x",
            role="admin",
            is_superuser=True,
            is_active=True,
        )
        outsider = User(
            id="u-outsider",
            email="outsider@example.org",
            full_name="Outsider",
            hashed_password="x",
            role="member",
            is_active=True,
        )
        project = Project(
            id="proj-main",
            name="ShadowLens Target",
            source_type="zip",
            owner_id=owner.id,
        )
        other_project = Project(
            id="proj-other",
            name="Other Project",
            source_type="zip",
            owner_id=outsider.id,
        )
        async with sessions() as db:
            db.add_all(
                [
                    owner,
                    member,
                    viewer,
                    admin,
                    outsider,
                    project,
                    other_project,
                    ProjectMember(project_id=project.id, user_id=member.id, role="member"),
                    ProjectMember(project_id=project.id, user_id=viewer.id, role="viewer"),
                ]
            )
            await db.commit()

        app = FastAPI()
        app.include_router(api_router, prefix="/api/v1")

        async def _override_db():
            async with sessions() as db:
                yield db

        app.dependency_overrides[get_db] = _override_db

        yield _RouteTestEnv(
            app=app,
            sessions=sessions,
            tmp_path=tmp_path,
            owner=owner,
            member=member,
            viewer=viewer,
            admin=admin,
            outsider=outsider,
            project=project,
            other_project=other_project,
        )
    finally:
        await engine.dispose()


def _make_sample_workspace(root: Path) -> tuple[Path, str]:
    """Create a real minimal Python project on disk and return (root, valid_unified_diff)."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "requirements.txt").write_text("flask==3.0.3\nrequests==2.32.3\n", encoding="utf-8")
    (root / "app.py").write_text(
        "import sqlite3\n"
        "\n"
        "def get_user(conn, user_id):\n"
        '    query = f"SELECT * FROM users WHERE id = {user_id}"\n'
        "    return conn.execute(query).fetchall()\n",
        encoding="utf-8",
    )
    valid_diff = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -2,4 +2,4 @@\n"
        " \n"
        " def get_user(conn, user_id):\n"
        '-    query = f"SELECT * FROM users WHERE id = {user_id}"\n'
        "-    return conn.execute(query).fetchall()\n"
        '+    query = "SELECT * FROM users WHERE id = ?"\n'
        "+    return conn.execute(query, (user_id,)).fetchall()\n"
    )
    return root, valid_diff


# ===========================================================================
# 1. findings_and_diff.py: pagination tie-breakers, filtering, localization
# ===========================================================================


async def test_list_and_get_findings_pagination_tiebreakers_filters_and_suppressions(
    route_env: _RouteTestEnv,
) -> None:
    t0 = datetime(2026, 5, 1, 10, 0, 0, tzinfo=UTC)
    t_earlier = t0 - timedelta(minutes=5)

    task = AgentTask(
        id="task-find-list",
        project_id=route_env.project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        commit_sha="abc12345",
    )
    other_task = AgentTask(
        id="task-other",
        project_id=route_env.project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
    )
    findings = [
        AgentFinding(
            id="f-crit",
            task_id=task.id,
            vulnerability_type="command_injection",
            severity="critical",
            title="RCE in runner",
            file_path="runner.py",
            code_snippet="os.system(cmd)",
            is_verified=True,
            verification_tier=VerificationTier.TIER_A_LIVE_VERIFIED,
            critic_verdict=CriticVerdict.ACCEPTED,
            created_at=t_earlier,
        ),
        # Three high findings with IDENTICAL created_at -> must tie-break by id DESC.
        AgentFinding(
            id="f-high-1",
            task_id=task.id,
            vulnerability_type="sql_injection",
            severity="high",
            title="SQLi A",
            file_path="db_a.py",
            code_snippet="execute(a)",
            critic_verdict=CriticVerdict.ACCEPTED,
            created_at=t0,
        ),
        AgentFinding(
            id="f-high-3",
            task_id=task.id,
            vulnerability_type="sql_injection",
            severity="high",
            title="SQLi C",
            file_path="db_c.py",
            code_snippet="execute(c)",
            critic_verdict=CriticVerdict.ACCEPTED,
            created_at=t0,
        ),
        AgentFinding(
            id="f-high-2",
            task_id=task.id,
            vulnerability_type="sql_injection",
            severity="high",
            title="SQLi B",
            file_path="db_b.py",
            code_snippet="execute(b)",
            critic_verdict=CriticVerdict.ACCEPTED,
            created_at=t0,
        ),
        AgentFinding(
            id="f-med-sup",
            task_id=task.id,
            vulnerability_type="xss",
            severity="medium",
            title="Reflected XSS",
            file_path="views.py",
            code_snippet="return html",
            critic_verdict=CriticVerdict.ACCEPTED,
            created_at=t0,
        ),
        AgentFinding(
            id="f-low-info",
            task_id=task.id,
            vulnerability_type="other",
            severity="info",
            title="Informational note",
            file_path="readme.md",
            code_snippet="note",
            created_at=t0,
        ),
        AgentFinding(
            id="f-rejected",
            task_id=task.id,
            vulnerability_type="ssrf",
            severity="high",
            title="Rejected SSRF",
            file_path="client.py",
            code_snippet="requests.get(u)",
            critic_verdict=CriticVerdict.REJECTED_FP,
            created_at=t0,
        ),
    ]
    async with route_env.sessions() as db:
        db.add_all([task, other_task, *findings])
        await db.commit()

    suppressed_fp = compute_finding_fingerprint(findings[4])
    upsert_suppression(
        route_env.project.id,
        fingerprint=suppressed_fp,
        status="accepted_risk",
        reason="Internal admin-only view",
        created_by=route_env.owner.id,
        finding_title=findings[4].title,
        file_path=findings[4].file_path or "",
    )

    async with route_env.client(route_env.viewer.id) as client:
        # Full list excludes REJECTED_FP by default and orders by sev_rank, created_at desc, id desc.
        resp = await client.get(f"/api/v1/agent-tasks/{task.id}/findings")
        assert resp.status_code == 200
        ids = [item["id"] for item in resp.json()]
        assert ids == ["f-crit", "f-high-3", "f-high-2", "f-high-1", "f-med-sup", "f-low-info"]
        med_item = next(item for item in resp.json() if item["id"] == "f-med-sup")
        assert med_item["suppressed"] is True
        assert med_item["suppression_rule"]["status"] == "accepted_risk"

        # Paginate across tied high findings: non-overlapping deterministic slices.
        p1 = (await client.get(f"/api/v1/agent-tasks/{task.id}/findings?skip=0&limit=2")).json()
        p2 = (await client.get(f"/api/v1/agent-tasks/{task.id}/findings?skip=2&limit=2")).json()
        p3 = (await client.get(f"/api/v1/agent-tasks/{task.id}/findings?skip=4&limit=2")).json()
        assert [x["id"] for x in p1 + p2 + p3] == ids

        # include_suppressed=false slices over unsuppressed findings in Python.
        nosup_p1 = (
            await client.get(
                f"/api/v1/agent-tasks/{task.id}/findings?include_suppressed=false&skip=3&limit=2"
            )
        ).json()
        assert [x["id"] for x in nosup_p1] == ["f-high-1", "f-low-info"]

        # Filters: severity (case-insensitive), vulnerability_type, is_verified, verification_tier.
        filt = (
            await client.get(
                f"/api/v1/agent-tasks/{task.id}/findings"
                "?severity=CRITICAL&vulnerability_type=command_injection"
                "&is_verified=true&verification_tier=tier_a_live_verified&critic_verdict=accepted"
            )
        ).json()
        assert [x["id"] for x in filt] == ["f-crit"]

        # include_rejected=true and explicit critic_verdict=rejected_fp both surface rejected row.
        with_rej = (
            await client.get(f"/api/v1/agent-tasks/{task.id}/findings?include_rejected=true")
        ).json()
        assert "f-rejected" in [x["id"] for x in with_rej]
        only_rej = (
            await client.get(f"/api/v1/agent-tasks/{task.id}/findings?critic_verdict=rejected_fp")
        ).json()
        assert [x["id"] for x in only_rej] == ["f-rejected"]

        # Single finding detail + cross-task / missing 404.
        detail = await client.get(f"/api/v1/agent-tasks/{task.id}/findings/f-med-sup")
        assert detail.status_code == 200
        assert detail.json()["suppressed"] is True

        wrong_task = await client.get(f"/api/v1/agent-tasks/{other_task.id}/findings/f-med-sup")
        assert wrong_task.status_code == 404
        missing = await client.get(f"/api/v1/agent-tasks/{task.id}/findings/does-not-exist")
        assert missing.status_code == 404


async def test_localize_findings_rbac_empty_success_and_error(
    route_env: _RouteTestEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    task = AgentTask(
        id="task-loc",
        project_id=route_env.project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
    )
    finding = AgentFinding(
        id="f-loc-1",
        task_id=task.id,
        vulnerability_type="xss",
        severity="medium",
        title="Stored XSS in profile bio",
        description="Unescaped bio rendered in template",
        file_path="profile.py",
    )
    async with route_env.sessions() as db:
        db.add_all([task, finding])
        await db.commit()

    # Viewer lacks TRIAGE permission -> 403.
    async with route_env.client(route_env.viewer.id) as v_client:
        forbidden = await v_client.post(f"/api/v1/agent-tasks/{task.id}/findings/localize", json={})
        assert forbidden.status_code == 403

    async with route_env.client(route_env.member.id) as m_client:
        # Empty match with Accept-Language fallback and default zh-CN fallback.
        empty_en = await m_client.post(
            f"/api/v1/agent-tasks/{task.id}/findings/localize",
            json={"finding_ids": ["nonexistent"]},
            headers={"Accept-Language": "en-US,en;q=0.9"},
        )
        assert empty_en.status_code == 200
        assert empty_en.json() == {
            "locale": "en-US",
            "translated_count": 0,
            "skipped_count": 0,
            "findings": [],
        }

        empty_default = await m_client.post(
            f"/api/v1/agent-tasks/{task.id}/findings/localize",
            json={"finding_ids": ["nonexistent"]},
        )
        assert empty_default.status_code == 200
        assert empty_default.json()["locale"] == "zh-CN"

        # Successful translation persists metadata to DB.
        async def _fake_localize(rows: list[AgentFinding], _llm: Any, *, target_locale: str, force: bool):
            assert target_locale == "zh-CN"
            assert force is True
            for row in rows:
                meta = dict(row.finding_metadata or {})
                meta["translations"] = {"zh": {"title": "个人简介存储型 XSS"}}
                row.finding_metadata = meta
            return len(rows), 0

        monkeypatch.setattr(findings_and_diff, "localize_findings_with_llm", _fake_localize)
        ok_resp = await m_client.post(
            f"/api/v1/agent-tasks/{task.id}/findings/localize",
            json={"locale": "zh", "finding_ids": [finding.id], "force": True},
        )
        assert ok_resp.status_code == 200
        body = ok_resp.json()
        assert body["translated_count"] == 1
        assert body["findings"][0]["translations"]["zh"]["title"] == "个人简介存储型 XSS"

        # Skipped translation path (translated_count == 0 skips commit).
        async def _noop_localize(rows: list[AgentFinding], _llm: Any, *, target_locale: str, force: bool):
            return 0, len(rows)

        monkeypatch.setattr(findings_and_diff, "localize_findings_with_llm", _noop_localize)
        skip_resp = await m_client.post(
            f"/api/v1/agent-tasks/{task.id}/findings/localize",
            json={"locale": "zh"},
        )
        assert skip_resp.status_code == 200
        assert skip_resp.json()["translated_count"] == 0
        assert skip_resp.json()["skipped_count"] == 1

        # Error path redacts secrets and returns 400.
        async def _boom_localize(*_args: Any, **_kwargs: Any):
            raise RuntimeError("Upstream error with sk-1234567890abcdef1234567890abcdef")

        monkeypatch.setattr(findings_and_diff, "localize_findings_with_llm", _boom_localize)
        err_resp = await m_client.post(
            f"/api/v1/agent-tasks/{task.id}/findings/localize",
            json={"locale": "en"},
        )
        assert err_resp.status_code == 400
        assert "本地化翻译失败" in err_resp.json()["detail"]


async def test_finding_triage_state_transitions_reviews_and_security_memory(
    route_env: _RouteTestEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    task = AgentTask(
        id="task-triage",
        project_id=route_env.project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        commit_sha="deadbeef01",
    )
    other_task = AgentTask(
        id="task-triage-other",
        project_id=route_env.project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
    )
    finding = AgentFinding(
        id="f-triage-1",
        task_id=task.id,
        vulnerability_type="sql_injection",
        severity="high",
        title="Raw SQL interpolation",
        file_path="repo/dao.py",
        line_start=42,
        code_snippet='db.execute(f"SELECT * FROM t WHERE id={uid}")',
        fix_code="--- a/repo/dao.py\n+++ b/repo/dao.py\n@@ -1 +1 @@\n-old\n+new\n",
        status=FindingStatus.NEW,
    )
    async with route_env.sessions() as db:
        db.add_all([task, other_task, finding])
        await db.commit()

    # Viewer forbidden on PATCH.
    async with route_env.client(route_env.viewer.id) as v_client:
        r_forbid = await v_client.patch(
            f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}",
            json={"status": "confirmed"},
        )
        assert r_forbid.status_code == 403

    bg_calls: list[tuple[str, str, str]] = []
    published_events: list[tuple[str, str, dict[str, Any]]] = []
    writeback_calls: list[dict[str, Any]] = []

    async def _capture_bg(tid: str, fid: str, uid: str) -> None:
        bg_calls.append((tid, fid, uid))

    def _capture_publish(project_id: str, event_type: str, payload: dict[str, Any]) -> None:
        published_events.append((project_id, event_type, payload))

    orig_writeback = nornelle_stream_hub.record_verifypack_writeback

    def _capture_writeback(**kwargs: Any) -> Any:
        writeback_calls.append(kwargs)
        return orig_writeback(**kwargs)

    monkeypatch.setattr(agent_tasks, "_background_verify_finding_patch", _capture_bg)
    monkeypatch.setattr(agent_tasks, "publish_nornelle_event_sync_or_async", _capture_publish)
    monkeypatch.setattr(nornelle_stream_hub, "record_verifypack_writeback", _capture_writeback)

    async with route_env.client(route_env.member.id) as m_client:
        # 404 on wrong task or nonexistent finding; 400 on invalid status.
        assert (
            await m_client.patch(
                f"/api/v1/agent-tasks/{other_task.id}/findings/{finding.id}",
                json={"status": "confirmed"},
            )
        ).status_code == 404
        assert (
            await m_client.patch(
                f"/api/v1/agent-tasks/{task.id}/findings/missing",
                json={"status": "confirmed"},
            )
        ).status_code == 404
        bad_status = await m_client.patch(
            f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}",
            json={"status": "totally_invalid"},
        )
        assert bad_status.status_code == 400

        # Transition 1: new -> confirmed with external_source='Nornelle' auto-promotes tier_a_live_verified,
        # redacts secrets in poc_code / poc_output / verifypack_summary, triggers writeback.
        secret = "sk-1234567890abcdef1234567890abcdef"
        r1 = await m_client.patch(
            f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}",
            json={
                "status": "confirmed",
                "external_source": "Nornelle",
                "verifypack_id": "vp-99",
                "verifypack_summary": f"Exploited using {secret}",
                "poc_code": f"curl -H 'Authorization: Bearer {secret}' http://target/api",
                "poc_output": f"leaked={secret}",
                "note": "Verified in staging",
            },
        )
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["status"] == "confirmed"
        assert d1["is_verified"] is True
        assert d1["has_poc"] is True
        assert d1["verification_tier"] == VerificationTier.TIER_A_LIVE_VERIFIED
        assert d1["verification_status"] == "live_confirmed"
        assert secret not in (d1["poc_code"] or "")
        assert secret not in (d1["poc_output"] or "")
        assert secret not in json.dumps(d1["finding_metadata"])
        assert len(writeback_calls) == 1
        assert writeback_calls[0]["promoted_tier"] == VerificationTier.TIER_A_LIVE_VERIFIED
        assert published_events[-1][1] == "finding_feedback"

        # Transition 2: confirmed -> verified with explicit verification_tier, triage_reason/note,
        # and trigger_patch_verify=True schedules background patch verification.
        r2 = await m_client.patch(
            f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}",
            json={
                "status": "verified",
                "verification_tier": "tier_b_script",
                "triage_reason": "confirmed_sqli",
                "triage_note": "Confirmed parameterized query needed",
                "trigger_patch_verify": True,
            },
        )
        assert r2.status_code == 200
        d2 = r2.json()
        assert d2["status"] == "verified"
        assert d2["verification_tier"] == "tier_b_script"
        assert d2["finding_metadata"]["triage_reason"] == "confirmed_sqli"
        assert d2["finding_metadata"]["triage_note"] == "Confirmed parameterized query needed"
        assert bg_calls == [(task.id, finding.id, route_env.member.id)]

        # Transition 3: verified -> false_positive with baseline suppression & FP memory.
        r3 = await m_client.patch(
            f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}",
            json={
                "status": "false_positive",
                "remember_fp": True,
                "memory_days": 30,
                "apply_to_project_baseline": True,
                "suppression_reason": "Dead code path unreachable",
                "suppression_expires_at": "2099-12-31T00:00:00Z",
                "note": "Marked FP after code review",
            },
        )
        assert r3.status_code == 200
        d3 = r3.json()
        assert d3["status"] == "false_positive"
        assert d3["is_verified"] is False
        assert d3["suppressed"] is True
        assert d3["suppression_rule"]["reason"] == "Dead code path unreachable"

        # Verify task counters updated in DB.
        async with route_env.sessions() as db:
            refreshed_task = await db.get(AgentTask, task.id)
            assert refreshed_task is not None
            assert refreshed_task.false_positive_count == 1
            assert refreshed_task.verified_count == 0

        # Invalid suppression_expires_at raises ValueError -> 400.
        r_bad_sup = await m_client.patch(
            f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}",
            json={
                "status": "false_positive",
                "apply_to_project_baseline": True,
                "suppression_expires_at": "not-a-timestamp",
            },
        )
        assert r_bad_sup.status_code == 400

        # Non-fatal security memory failure still succeeds and transitions to rejected_fp.
        class _BrokenMem:
            def record_triage_feedback(self, *_a: Any, **_kw: Any) -> None:
                raise RuntimeError("sqlite busy")

        with monkeypatch.context() as mp:
            mp.setattr(agent_tasks, "ProjectSecurityMemory", _BrokenMem)
            r4 = await m_client.patch(
                f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}",
                json={"status": "rejected_fp"},
            )
            assert r4.status_code == 200
            assert r4.json()["status"] == "rejected_fp"

            # Unchanged status with no note and remember_fp=False adds no new review row.
            async with route_env.sessions() as db:
                count_before = len(
                    (
                        await db.execute(
                            select(FindingReview).where(FindingReview.finding_id == finding.id)
                        )
                    )
                    .scalars()
                    .all()
                )
            r5 = await m_client.patch(
                f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}",
                json={"status": "rejected_fp"},
            )
            assert r5.status_code == 200
            async with route_env.sessions() as db:
                count_after = len(
                    (
                        await db.execute(
                            select(FindingReview).where(FindingReview.finding_id == finding.id)
                        )
                    )
                    .scalars()
                    .all()
                )
            assert count_after == count_before

    # Seed two reviews with identical created_at (including viewer with full_name=None -> email fallback)
    # to verify list_agent_finding_reviews ordering tie-breaker (created_at.asc(), id.asc()).
    tied_ts = datetime(2030, 1, 1, 0, 0, 0, tzinfo=UTC)
    async with route_env.sessions() as db:
        db.add_all(
            [
                FindingReview(
                    id="rev-z",
                    finding_kind="agent_finding",
                    finding_id=finding.id,
                    task_id=task.id,
                    project_id=route_env.project.id,
                    reviewer_id=route_env.viewer.id,
                    from_status="rejected_fp",
                    to_status="closed",
                    note="second tie",
                    created_at=tied_ts,
                ),
                FindingReview(
                    id="rev-a",
                    finding_kind="agent_finding",
                    finding_id=finding.id,
                    task_id=task.id,
                    project_id=route_env.project.id,
                    reviewer_id=route_env.owner.id,
                    from_status="rejected_fp",
                    to_status="needs_review",
                    note="first tie",
                    created_at=tied_ts,
                ),
            ]
        )
        await db.commit()

    async with route_env.client(route_env.viewer.id) as v_client:
        mem_resp = await v_client.get(f"/api/v1/agent-tasks/{task.id}/security-memory")
        assert mem_resp.status_code == 200
        mem_data = mem_resp.json()
        assert mem_data["project_id"] == route_env.project.id
        assert len(mem_data["items"]) >= 1
        assert "stats" in mem_data

        rev_resp = await v_client.get(
            f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/reviews"
        )
        assert rev_resp.status_code == 200
        revs = rev_resp.json()
        assert [r["id"] for r in revs[-2:]] == ["rev-a", "rev-z"]
        assert revs[-2]["reviewer_name"] == "Owner User"
        assert revs[-1]["reviewer_name"] == "viewer@example.org"

        # 404 for unknown finding or wrong task on reviews endpoint.
        assert (
            await v_client.get(
                f"/api/v1/agent-tasks/{other_task.id}/findings/{finding.id}/reviews"
            )
        ).status_code == 404


async def test_diff_compare_persist_rbac_and_regressions_pagination(
    route_env: _RouteTestEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    t_base = datetime(2026, 4, 1, 12, 0, 0, tzinfo=UTC)
    t_target = datetime(2026, 4, 2, 12, 0, 0, tzinfo=UTC)

    # Two baseline tasks with identical created_at -> auto-baseline tie-breaks by id DESC.
    base_a = AgentTask(
        id="task-base-a",
        project_id=route_env.project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        created_at=t_base,
    )
    base_z = AgentTask(
        id="task-base-z",
        project_id=route_env.project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        created_at=t_base,
    )
    target = AgentTask(
        id="task-target",
        project_id=route_env.project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        created_at=t_target,
        repo_stats={
            "impact_cone": {"changed_files": ["auth.py"], "impacted_files": ["auth.py"]},
            "incremental_summary": {"reusable_slices": 4, "impacted_slices": 2},
        },
    )
    solo_task = AgentTask(
        id="task-solo",
        project_id=route_env.other_project.id,
        created_by=route_env.outsider.id,
        status=AgentTaskStatus.COMPLETED,
        created_at=t_base,
    )

    f_persisted_base = AgentFinding(
        id="fb-1",
        task_id=base_z.id,
        vulnerability_type="sql_injection",
        severity="high",
        title="SQLi in auth",
        file_path="auth.py",
        code_snippet="cur.execute(q)",
    )
    f_fixed_base = AgentFinding(
        id="fb-2",
        task_id=base_z.id,
        vulnerability_type="xss",
        severity="medium",
        title="Old XSS",
        file_path="old.py",
        code_snippet="render(x)",
    )
    f_persisted_target = AgentFinding(
        id="ft-1",
        task_id=target.id,
        vulnerability_type="sql_injection",
        severity="high",
        title="SQLi in auth",
        file_path="auth.py",
        code_snippet="cur.execute(q)",
    )
    f_new_reopened = AgentFinding(
        id="ft-2",
        task_id=target.id,
        vulnerability_type="ssrf",
        severity="critical",
        title="Reopened SSRF",
        file_path="fetch.py",
        code_snippet="httpx.get(url)",
    )
    f_suppressed_fp = AgentFinding(
        id="ft-3",
        task_id=target.id,
        vulnerability_type="path_traversal",
        severity="medium",
        title="Suppressed traversal",
        file_path="files.py",
        code_snippet="open(p)",
        status=FindingStatus.FALSE_POSITIVE,
    )
    f_unsuppressed_fp = AgentFinding(
        id="ft-4",
        task_id=target.id,
        vulnerability_type="other",
        severity="low",
        title="Plain FP",
        file_path="misc.py",
        code_snippet="noop()",
        status=FindingStatus.FALSE_POSITIVE,
    )
    f_critic_rej = AgentFinding(
        id="ft-5",
        task_id=target.id,
        vulnerability_type="other",
        severity="low",
        title="Critic Rejected",
        file_path="misc2.py",
        code_snippet="noop2()",
        critic_verdict=CriticVerdict.REJECTED_FP,
    )

    reopened_fp = compute_finding_fingerprint(f_new_reopened)
    suppressed_fp = compute_finding_fingerprint(f_suppressed_fp)

    prior_snap = AuditRegressionSnapshot(
        id="snap-prior",
        project_id=route_env.project.id,
        base_task_id=base_a.id,
        target_task_id=base_z.id,
        fixed_count=1,
        summary_json="not-valid-json",
        diff_payload_json=json.dumps({"fixed": [{"fingerprint": reopened_fp}]}),
        created_at=t_base,
    )
    # Two extra snapshots with identical created_at for regressions pagination tie-breaker.
    snap_tie_1 = AuditRegressionSnapshot(
        id="snap-tie-1",
        project_id=route_env.project.id,
        base_task_id=base_a.id,
        target_task_id=base_z.id,
        summary_json="[1, 2, 3]",  # non-dict JSON -> {}
        diff_payload_json="{}",
        created_at=t_target,
    )
    snap_tie_2 = AuditRegressionSnapshot(
        id="snap-tie-2",
        project_id=route_env.project.id,
        base_task_id=base_a.id,
        target_task_id=base_z.id,
        summary_json="",  # empty -> {}
        diff_payload_json="{}",
        created_at=t_target,
    )

    async with route_env.sessions() as db:
        db.add_all(
            [
                base_a,
                base_z,
                target,
                solo_task,
                f_persisted_base,
                f_fixed_base,
                f_persisted_target,
                f_new_reopened,
                f_suppressed_fp,
                f_unsuppressed_fp,
                f_critic_rej,
                prior_snap,
                snap_tie_1,
                snap_tie_2,
            ]
        )
        await db.commit()

    upsert_suppression(
        route_env.project.id,
        fingerprint=suppressed_fp,
        status="false_positive",
        reason="Tracked baseline suppression",
        created_by=route_env.owner.id,
    )

    async with route_env.client(route_env.viewer.id) as v_client:
        # Auto-baseline diff selects task-base-z (id desc tie-breaker) and preserves suppressed FP.
        diff_resp = await v_client.get(f"/api/v1/agent-tasks/{target.id}/diff")
        assert diff_resp.status_code == 200
        diff_data = diff_resp.json()
        assert diff_data["baseline_task_id"] == base_z.id
        assert "baseline_diff" in diff_data
        # Unsuppressed FP and Critic REJECTED_FP excluded; suppressed finding preserved as suppressed.
        all_curr_fps = {
            item["fingerprint"]
            for bucket in ("new", "persisted", "suppressed")
            for item in diff_data.get(bucket, [])
        }
        assert suppressed_fp in all_curr_fps
        assert compute_finding_fingerprint(f_unsuppressed_fp) not in all_curr_fps
        assert compute_finding_fingerprint(f_critic_rej) not in all_curr_fps

        # Explicit baseline_task_id works; cross-project or unknown baseline -> 404.
        explicit_diff = await v_client.get(
            f"/api/v1/agent-tasks/{target.id}/diff?baseline_task_id={base_a.id}"
        )
        assert explicit_diff.status_code == 200
        assert explicit_diff.json()["baseline_task_id"] == base_a.id
        assert (
            await v_client.get(
                f"/api/v1/agent-tasks/{target.id}/diff?baseline_task_id={solo_task.id}"
            )
        ).status_code == 404
        assert (
            await v_client.get(f"/api/v1/agent-tasks/{target.id}/diff?baseline_task_id=missing")
        ).status_code == 404

        # Compare with persist=false: VIEWER allowed, does NOT persist snapshot, detects reopened!
        cmp_ro = await v_client.get(
            f"/api/v1/agent-tasks/{target.id}/compare/{base_z.id}?persist=false"
        )
        assert cmp_ro.status_code == 200
        cmp_data = cmp_ro.json()
        assert cmp_data.get("snapshot_id") is None
        assert cmp_data["summary"]["reopened_count"] == 1
        assert cmp_data["summary"]["fixed_count"] == 1
        assert cmp_data["summary"]["persisted_count"] == 1
        async with route_env.sessions() as db:
            snap_count = len(
                (
                    await db.execute(
                        select(AuditRegressionSnapshot).where(
                            AuditRegressionSnapshot.project_id == route_env.project.id
                        )
                    )
                )
                .scalars()
                .all()
            )
        assert snap_count == 3

        # Compare with persist=true as VIEWER -> 403 Forbidden (requires ProjectPermission.SCAN)!
        cmp_forbid = await v_client.get(
            f"/api/v1/agent-tasks/{target.id}/compare/{base_z.id}?persist=true"
        )
        assert cmp_forbid.status_code == 403

        # Compare with nonexistent/cross-project baseline -> 404.
        assert (
            await v_client.get(f"/api/v1/agent-tasks/{target.id}/compare/{solo_task.id}")
        ).status_code == 404

        # Regressions list pagination + tie-breaker + _safe_json_obj branches.
        reg_p1 = await v_client.get(
            f"/api/v1/agent-tasks/projects/{route_env.project.id}/regressions?skip=0&limit=2"
        )
        assert reg_p1.status_code == 200
        p1_data = reg_p1.json()
        assert p1_data["total"] == 3
        assert [item["id"] for item in p1_data["items"]] == ["snap-tie-2", "snap-tie-1"]
        assert p1_data["items"][0]["summary"] == {}
        assert p1_data["items"][1]["summary"] == {}

        reg_p2 = await v_client.get(
            f"/api/v1/agent-tasks/projects/{route_env.project.id}/regressions?skip=2&limit=2"
        )
        assert [item["id"] for item in reg_p2.json()["items"]] == ["snap-prior"]
        assert reg_p2.json()["items"][0]["summary"] == {}

    # Outsider cannot view project regressions, and solo task diff works with no baseline.
    async with route_env.client(route_env.outsider.id) as out_client:
        assert (
            await out_client.get(
                f"/api/v1/agent-tasks/projects/{route_env.project.id}/regressions"
            )
        ).status_code == 403
        solo_diff = await out_client.get(f"/api/v1/agent-tasks/{solo_task.id}/diff")
        assert solo_diff.status_code == 200
        assert solo_diff.json()["baseline_task_id"] is None

    # Member has SCAN permission -> persist=true creates real AuditRegressionSnapshot row!
    async with route_env.client(route_env.member.id) as m_client:
        cmp_persist = await m_client.get(
            f"/api/v1/agent-tasks/{target.id}/compare/{base_z.id}?persist=true"
        )
        assert cmp_persist.status_code == 200
        snap_id = cmp_persist.json()["snapshot_id"]
        assert isinstance(snap_id, str) and len(snap_id) > 0

        async with route_env.sessions() as db:
            persisted = await db.get(AuditRegressionSnapshot, snap_id)
            assert persisted is not None
            assert persisted.reopened_count == 1
            assert persisted.fixed_count == 1

        # Non-fatal persist exception returns snapshot_id=None and rolls back cleanly.
        from app.services.audit_engine import incremental_audit

        async def _fail_persist(*_a: Any, **_kw: Any) -> Any:
            raise RuntimeError("db disk full")

        monkeypatch.setattr(incremental_audit, "persist_regression_snapshot", _fail_persist)
        cmp_err = await m_client.get(
            f"/api/v1/agent-tasks/{target.id}/compare/{base_z.id}?persist=true"
        )
        assert cmp_err.status_code == 200
        assert cmp_err.json()["snapshot_id"] is None


# ===========================================================================
# 2. verification_and_patches.py: blind-repro, patch verify, chain live, distill
# ===========================================================================


async def test_blind_reproduce_validation_rbac_and_full_flow(
    route_env: _RouteTestEnv,
    public_git_dns: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    del public_git_dns
    repo_project = Project(
        id="proj-ssh",
        name="SSH Repo",
        source_type="repository",
        repository_url="git@github.com:org/app.git",
        owner_id=route_env.owner.id,
    )
    task_disabled = AgentTask(
        id="task-repro-disabled",
        project_id=repo_project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
    )
    task_bad_cfg = AgentTask(
        id="task-repro-bad",
        project_id=repo_project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        agent_config={"live_verification": {"mode": "invalid_mode"}},
    )
    task_stored_priv = AgentTask(
        id="task-repro-priv",
        project_id=repo_project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        agent_config={
            "live_verification": {
                "mode": "external_staging",
                "staging_url": "https://staging-a.example.com",
                "allow_private_staging": True,
                "staging_credentials": {"api_key": encrypt_sensitive_data("secret-tok")},
            }
        },
        audit_plan={"output_language": "en", "role_models": {}},
    )
    f_disabled = AgentFinding(
        id="f-rep-dis",
        task_id=task_disabled.id,
        vulnerability_type="idor",
        severity="high",
        title="IDOR",
        file_path="api.py",
    )
    f_bad = AgentFinding(
        id="f-rep-bad",
        task_id=task_bad_cfg.id,
        vulnerability_type="idor",
        severity="high",
        title="IDOR",
        file_path="api.py",
    )
    f_priv = AgentFinding(
        id="f-rep-priv",
        task_id=task_stored_priv.id,
        vulnerability_type="idor",
        severity="high",
        title="IDOR",
        file_path="api.py",
    )
    owner_cfg = UserConfig(
        user_id=route_env.owner.id,
        llm_config=json.dumps({}),
        other_config=json.dumps({"sshPrivateKey": encrypt_sensitive_data("FAKE-SSH-KEY")}),
    )
    async with route_env.sessions() as db:
        db.add_all(
            [
                repo_project,
                ProjectMember(project_id=repo_project.id, user_id=route_env.viewer.id, role="viewer"),
                task_disabled,
                task_bad_cfg,
                task_stored_priv,
                f_disabled,
                f_bad,
                f_priv,
                owner_cfg,
            ]
        )
        await db.commit()

    # Viewer lacks task mutation permission -> 403.
    async with route_env.client(route_env.viewer.id) as v_client:
        assert (
            await v_client.post(
                f"/api/v1/agent-tasks/{task_disabled.id}/findings/{f_disabled.id}/blind-reproduce"
            )
        ).status_code == 403

    async with route_env.client(route_env.owner.id) as o_client:
        # 404 for unknown / wrong task finding.
        assert (
            await o_client.post(
                f"/api/v1/agent-tasks/{task_disabled.id}/findings/{f_bad.id}/blind-reproduce"
            )
        ).status_code == 404
        # 400 when stored live_verification config is invalid.
        assert (
            await o_client.post(
                f"/api/v1/agent-tasks/{task_bad_cfg.id}/findings/{f_bad.id}/blind-reproduce"
            )
        ).status_code == 400
        # 400 when mode remains disabled.
        assert (
            await o_client.post(
                f"/api/v1/agent-tasks/{task_disabled.id}/findings/{f_disabled.id}/blind-reproduce"
            )
        ).status_code == 400
        # 400 when merged config fails LiveVerificationConfig validation (external_staging without URL).
        assert (
            await o_client.post(
                f"/api/v1/agent-tasks/{task_disabled.id}/findings/{f_disabled.id}/blind-reproduce",
                json={"mode": "external_staging"},
            )
        ).status_code == 400
        # 403 when non-admin requests allow_private_staging=True in body.
        assert (
            await o_client.post(
                f"/api/v1/agent-tasks/{task_disabled.id}/findings/{f_disabled.id}/blind-reproduce",
                json={
                    "mode": "external_staging",
                    "staging_url": "http://127.0.0.1:8080",
                    "allow_private_staging": True,
                },
            )
        ).status_code == 403
        # 403 when stored config has allow_private_staging=True for non-admin.
        assert (
            await o_client.post(
                f"/api/v1/agent-tasks/{task_stored_priv.id}/findings/{f_priv.id}/blind-reproduce",
                json={},
            )
        ).status_code == 403

        # Full success flow: changing staging_url strips inherited staging_credentials & role_credentials;
        # enable_enrichment_retry=True loads workspace with decrypted SSH key and cleans up in finally.
        captured_calls: list[dict[str, Any]] = []
        cleaned_workspaces: list[str] = []

        async def _fake_get_root(_proj: Any, _tid: str, **kwargs: Any) -> tuple[str, str]:
            assert kwargs["ssh_private_key"] == "FAKE-SSH-KEY"
            return str(route_env.tmp_path), "tree-fp"

        async def _fake_blind_repro(
            finding_row: AgentFinding,
            *,
            config: Any,
            llm_service: Any,
            task_id: str,
            project_root: Path | None,
            output_language: str | None,
        ) -> BlindReproResult:
            captured_calls.append(
                {
                    "finding_id": finding_row.id,
                    "config": config,
                    "project_root": project_root,
                    "output_language": output_language,
                }
            )
            return BlindReproResult(
                verdict="live_reproduced",
                mode=config.mode,
                target_origin=config.staging_url,
                attempts=1,
                enrichment_used=True,
                evidence_summary="Returned victim account payload",
            )

        monkeypatch.setattr(agent_tasks, "_get_project_root", _fake_get_root)
        monkeypatch.setattr(agent_tasks, "run_single_finding_blind_reproduction", _fake_blind_repro)
        monkeypatch.setattr(
            agent_tasks, "cleanup_workspace", lambda wid: cleaned_workspaces.append(wid)
        )

        ok_resp = await o_client.post(
            f"/api/v1/agent-tasks/{task_stored_priv.id}/findings/{f_priv.id}/blind-reproduce",
            json={
                "staging_url": "https://staging-b.example.com",
                "allow_private_staging": False,
                "enable_enrichment_retry": True,
            },
        )
        assert ok_resp.status_code == 200, ok_resp.text
        body = ok_resp.json()
        assert body["verdict"] == "live_reproduced"
        assert body["is_verified"] is True
        assert body["verification_tier"] == VerificationTier.TIER_A_LIVE_VERIFIED
        # Changing staging_url cleared inherited staging_credentials!
        assert captured_calls[-1]["config"].staging_credentials is None
        assert captured_calls[-1]["project_root"] == route_env.tmp_path
        assert len(cleaned_workspaces) == 1

        # Verify task verified_count, telemetry breakdown, and AuditLog persisted.
        async with route_env.sessions() as db:
            t_db = await db.get(AgentTask, task_stored_priv.id)
            assert t_db is not None
            assert t_db.verified_count == 1
            assert "verification_breakdown" in (t_db.repo_stats or {}).get("stage_telemetry", {})
            logs = (
                await db.execute(
                    select(SecurityAuditLog).where(
                        SecurityAuditLog.action == "finding.blind_reproduce"
                    )
                )
            ).scalars().all()
            assert len(logs) == 1

        # managed_stack mode when workspace staging fails -> non-fatal fallback project_root=None.
        async def _broken_root(*_a: Any, **_kw: Any) -> str:
            raise RuntimeError("clone failed token=sk-1234567890abcdef1234567890abcdef")

        monkeypatch.setattr(agent_tasks, "_get_project_root", _broken_root)
        ms_resp = await o_client.post(
            f"/api/v1/agent-tasks/{task_disabled.id}/findings/{f_disabled.id}/blind-reproduce",
            json={"mode": "managed_stack"},
        )
        assert ms_resp.status_code == 200
        assert captured_calls[-1]["project_root"] is None
        assert len(cleaned_workspaces) == 2


async def test_verify_patch_error_allowlist_and_background_paths(
    route_env: _RouteTestEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws_dir, valid_diff = _make_sample_workspace(route_env.tmp_path / "patch_ws")

    task = AgentTask(
        id="task-patch",
        project_id=route_env.project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
    )
    f_valid = AgentFinding(
        id="f-patch-valid",
        task_id=task.id,
        vulnerability_type="sql_injection",
        severity="high",
        title="SQLi patchable",
        file_path="app.py",
        fix_code=valid_diff,
    )
    f_nodiff = AgentFinding(
        id="f-patch-nodiff",
        task_id=task.id,
        vulnerability_type="sql_injection",
        severity="high",
        title="No diff",
        file_path="app.py",
        fix_code="",
    )
    f_baddiff = AgentFinding(
        id="f-patch-bad",
        task_id=task.id,
        vulnerability_type="sql_injection",
        severity="high",
        title="Unapplicable diff",
        file_path="app.py",
        fix_code="--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n-nonexistent line\n+replacement\n",
    )
    async with route_env.sessions() as db:
        db.add_all([task, f_valid, f_nodiff, f_baddiff])
        await db.commit()

    # Viewer forbidden -> 403.
    async with route_env.client(route_env.viewer.id) as v_client:
        assert (
            await v_client.post(
                f"/api/v1/agent-tasks/{task.id}/findings/{f_valid.id}/verify-patch"
            )
        ).status_code == 403

    cleaned: list[str] = []
    monkeypatch.setattr(agent_tasks, "cleanup_workspace", lambda wid: cleaned.append(wid))

    async with route_env.client(route_env.owner.id) as o_client:
        # 404 for unknown finding.
        assert (
            await o_client.post(f"/api/v1/agent-tasks/{task.id}/findings/missing/verify-patch")
        ).status_code == 404

        # Workspace stage failure -> 400 with redacted secret + cleanup_workspace called.
        async def _fail_stage(*_a: Any, **_kw: Any) -> Path:
            raise RuntimeError("clone error sk-1234567890abcdef1234567890abcdef")

        monkeypatch.setattr(agent_tasks, "_stage_task_workspace", _fail_stage)
        stage_err = await o_client.post(
            f"/api/v1/agent-tasks/{task.id}/findings/{f_valid.id}/verify-patch"
        )
        assert stage_err.status_code == 400
        assert "sk-1234567890abcdef1234567890abcdef" not in stage_err.json()["detail"]
        assert len(cleaned) == 1

        # Point workspace staging at the real tmp workspace and run REAL verify_single_finding_patch!
        async def _ok_stage(*_a: Any, **_kw: Any) -> Path:
            return ws_dir

        monkeypatch.setattr(agent_tasks, "_stage_task_workspace", _ok_stage)

        # Allowlist rejection #1: forbidden shell interpreter ("sh -c id").
        shell_reject = await o_client.post(
            f"/api/v1/agent-tasks/{task.id}/findings/{f_valid.id}/verify-patch",
            json={"test_command": ["sh", "-c", "id"], "timeout_seconds": 30},
        )
        assert shell_reject.status_code == 200
        shell_data = shell_reject.json()
        assert shell_data["patch_status"] == "patch_failed"
        assert "Invalid test command" in shell_data["summary_excerpt"]

        # Allowlist rejection #2: forbidden python -c eval flag.
        eval_reject = await o_client.post(
            f"/api/v1/agent-tasks/{task.id}/findings/{f_valid.id}/verify-patch",
            json={"test_command": ["python3", "-c", "print(1)"], "timeout_seconds": 30},
        )
        assert eval_reject.status_code == 200
        assert eval_reject.json()["patch_status"] == "patch_failed"
        assert "Invalid test command" in eval_reject.json()["summary_excerpt"]

        # Empty fix_code -> real PATCH_SKIPPED.
        skip_resp = await o_client.post(
            f"/api/v1/agent-tasks/{task.id}/findings/{f_nodiff.id}/verify-patch",
            json={"timeout_seconds": 30},
        )
        assert skip_resp.status_code == 200
        assert skip_resp.json()["patch_status"] == "skipped"

        # Unapplicable diff -> real PATCH_APPLY_ERROR.
        bad_resp = await o_client.post(
            f"/api/v1/agent-tasks/{task.id}/findings/{f_baddiff.id}/verify-patch",
            json={"timeout_seconds": 30},
        )
        assert bad_resp.status_code == 200
        assert bad_resp.json()["patch_status"] == "patch_apply_error"

        # Verified patch outcome persists full metadata fields + AuditLog.
        def _fake_verified(*_a: Any, **_kw: Any) -> PatchVerificationOutcome:
            return PatchVerificationOutcome(
                finding_id=f_valid.id,
                patch_status=PATCH_VERIFIED,
                before_exploit_succeeded=True,
                after_exploit_blocked=True,
                tests_passed=True,
                duration_ms=42,
                summary_excerpt="  Applied cleanly and tests passed  ",
                language="python",
                applied_diff_sha256="sha256deadbeef",
                repaired=True,
            )

        monkeypatch.setattr(agent_tasks, "verify_single_finding_patch", _fake_verified)
        ok_resp = await o_client.post(
            f"/api/v1/agent-tasks/{task.id}/findings/{f_valid.id}/verify-patch",
            json={"test_command": ["pytest", "-q"], "timeout_seconds": 45},
        )
        assert ok_resp.status_code == 200
        assert ok_resp.json()["patch_status"] == PATCH_VERIFIED

        async with route_env.sessions() as db:
            f_db = await db.get(AgentFinding, f_valid.id)
            assert f_db is not None
            assert f_db.finding_metadata["patch_status"] == PATCH_VERIFIED
            assert f_db.finding_metadata["patch_summary"] == "Applied cleanly and tests passed"
            assert f_db.finding_metadata["patch_repaired"] is True
            assert f_db.finding_metadata["applied_diff_sha256"] == "sha256deadbeef"
            assert f_db.verification_result["patch_verification"]["tests_passed"] is True

    # Background patch verification paths: missing task, empty fix_code, full success, exception.
    published: list[tuple[str, str, dict[str, Any]]] = []
    monkeypatch.setattr(
        agent_tasks,
        "publish_nornelle_event_sync_or_async",
        lambda pid, ev, payload: published.append((pid, ev, payload)),
    )

    await verification_and_patches._background_verify_finding_patch(
        "missing-task", f_valid.id, route_env.owner.id
    )
    await verification_and_patches._background_verify_finding_patch(
        task.id, f_nodiff.id, route_env.owner.id
    )
    await verification_and_patches._background_verify_finding_patch(
        task.id, f_valid.id, route_env.owner.id
    )
    assert len(published) == 1
    assert published[0][1] == "patch_verification_completed"
    assert published[0][2]["patch_status"] == PATCH_VERIFIED

    # Race condition: finding deleted while verify_single_finding_patch is executing -> returns cleanly.
    f_ephemeral = AgentFinding(
        id="f-patch-ephemeral",
        task_id=task.id,
        vulnerability_type="sql_injection",
        severity="medium",
        title="Deleted mid-verify",
        file_path="app.py",
        fix_code=valid_diff,
    )
    async with route_env.sessions() as db:
        db.add(f_ephemeral)
        await db.commit()

    def _verify_and_drop_target(*_a: Any, **_kw: Any) -> PatchVerificationOutcome:
        return PatchVerificationOutcome(
            finding_id=f_ephemeral.id,
            patch_status=PATCH_VERIFIED,
            tests_passed=True,
        )

    orig_stage = agent_tasks._stage_task_workspace

    async def _stage_then_delete(
        project_obj: Any, task_obj: Any, user_obj: Any, workspace_id: str
    ) -> Path:
        root = await orig_stage(project_obj, task_obj, user_obj, workspace_id)
        async with route_env.sessions() as inner_db:
            row = await inner_db.get(AgentFinding, f_ephemeral.id)
            if row is not None:
                await inner_db.delete(row)
                await inner_db.commit()
        return root

    with monkeypatch.context() as mp:
        mp.setattr(agent_tasks, "_stage_task_workspace", _stage_then_delete)
        mp.setattr(agent_tasks, "verify_single_finding_patch", _verify_and_drop_target)
        await verification_and_patches._background_verify_finding_patch(
            task.id, f_ephemeral.id, route_env.owner.id
        )
    assert len(published) == 1

    # Exception in background helper is caught and still cleans up workspace.
    before_clean_count = len(cleaned)

    def _boom_verify(*_a: Any, **_kw: Any) -> Any:
        raise RuntimeError("sandbox crash")

    monkeypatch.setattr(agent_tasks, "verify_single_finding_patch", _boom_verify)
    await verification_and_patches._background_verify_finding_patch(
        task.id, f_valid.id, route_env.owner.id
    )
    assert len(cleaned) == before_clean_count + 1


async def test_verify_composite_chain_live_external_and_managed_stack(
    route_env: _RouteTestEnv,
    public_git_dns: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    del public_git_dns
    chain_entry = {"chain_id": "chain-1", "title": "Auth bypass -> RCE", "steps": ["cand-1"]}
    task_no_chains = AgentTask(
        id="task-chain-empty",
        project_id=route_env.project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
    )
    task_bad_cfg = AgentTask(
        id="task-chain-badcfg",
        project_id=route_env.project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        attack_surface_summary={"composed_attack_chains": [chain_entry]},
        agent_config={"live_verification": {"mode": "bogus"}},
    )
    task_chain = AgentTask(
        id="task-chain-main",
        project_id=route_env.project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        # Intentionally store chains only in repo_stats to exercise the repo_stats fallback!
        attack_surface_summary={"framework_truth": {"framework": "fastapi"}},
        repo_stats={"composed_attack_chains": [dict(chain_entry)]},
        agent_config={
            "live_verification": {
                "mode": "external_staging",
                "staging_url": "https://staging-old.example.com",
                "role_credentials": {
                    "user_a": {
                        "headers": {"Authorization": encrypt_sensitive_data("Bearer tok-a")}
                    }
                },
            }
        },
    )
    finding = AgentFinding(
        id="f-chain-1",
        task_id=task_chain.id,
        vulnerability_type="auth_bypass",
        severity="critical",
        title="Auth bypass",
        file_path="auth.py",
        finding_metadata={"candidate_id": "cand-1"},
    )
    async with route_env.sessions() as db:
        db.add_all([task_no_chains, task_bad_cfg, task_chain, finding])
        await db.commit()

    # Viewer forbidden -> 403.
    async with route_env.client(route_env.viewer.id) as v_client:
        assert (
            await v_client.post(f"/api/v1/agent-tasks/{task_chain.id}/chains/chain-1/verify-live")
        ).status_code == 403

    async with route_env.client(route_env.owner.id) as o_client:
        # 404 when no chains or chain_id missing.
        assert (
            await o_client.post(
                f"/api/v1/agent-tasks/{task_no_chains.id}/chains/chain-1/verify-live"
            )
        ).status_code == 404
        assert (
            await o_client.post(
                f"/api/v1/agent-tasks/{task_chain.id}/chains/unknown-chain/verify-live"
            )
        ).status_code == 404

        # 400 invalid stored live_verification config.
        assert (
            await o_client.post(f"/api/v1/agent-tasks/{task_bad_cfg.id}/chains/chain-1/verify-live")
        ).status_code == 400

        # 403 non-admin allow_private_staging=True.
        assert (
            await o_client.post(
                f"/api/v1/agent-tasks/{task_chain.id}/chains/chain-1/verify-live",
                json={"allow_private_staging": True},
            )
        ).status_code == 403

        # 400 invalid merged config (bad staging_url).
        assert (
            await o_client.post(
                f"/api/v1/agent-tasks/{task_chain.id}/chains/chain-1/verify-live",
                json={"mode": "external_staging", "staging_url": "ftp://invalid.example.com"},
            )
        ).status_code == 400

        # 400 when mode is disabled on a task with no live_verification config.
        async with route_env.sessions() as db:
            t_dis = AgentTask(
                id="task-chain-dis",
                project_id=route_env.project.id,
                created_by=route_env.owner.id,
                status=AgentTaskStatus.COMPLETED,
                attack_surface_summary={"composed_attack_chains": [dict(chain_entry)]},
            )
            db.add(t_dis)
            await db.commit()
        assert (
            await o_client.post(f"/api/v1/agent-tasks/{t_dis.id}/chains/chain-1/verify-live")
        ).status_code == 400

        # External staging transport constructor raising ValueError -> 400.
        class _BadTransport:
            def __init__(self, *_a: Any, **_kw: Any) -> None:
                raise ValueError("blocked host sk-1234567890abcdef1234567890abcdef")

        monkeypatch.setattr(agent_tasks, "ExternalStagingHttpTransport", _BadTransport)
        bad_tr = await o_client.post(
            f"/api/v1/agent-tasks/{task_chain.id}/chains/chain-1/verify-live",
            json={},
        )
        assert bad_tr.status_code == 400
        assert "sk-1234567890abcdef1234567890abcdef" not in bad_tr.json()["detail"]

        # External staging success (with role_credentials provisioning failure fallback + redaction).
        class _FakeExtTransport:
            def __init__(self, url: str, *, allow_private_staging: bool = False) -> None:
                self.url = url
                self.allow_private_staging = allow_private_staging

            async def __aenter__(self) -> _FakeExtTransport:
                return self

            async def __aexit__(self, *_a: Any) -> None:
                return None

        async def _fake_chain_verify(
            chain: dict[str, Any],
            findings_by_id: dict[str, dict[str, Any]],
            _transport: Any,
            *,
            sessions: Any,
            max_steps: int,
        ) -> dict[str, Any]:
            assert "cand-1" in findings_by_id
            assert max_steps == 4
            return {
                **chain,
                "live_verified": True,
                "verification_status": "live_confirmed",
                "evidence_summary": "Bearer sk-1234567890abcdef1234567890abcdef",
                "staging_credentials": {"api_key": "must-strip"},
                "sessions_seen": sessions is not None,
            }

        monkeypatch.setattr(agent_tasks, "ExternalStagingHttpTransport", _FakeExtTransport)
        monkeypatch.setattr(
            agent_tasks, "run_composite_chain_live_verification", _fake_chain_verify
        )
        monkeypatch.setattr(
            agent_tasks,
            "provision_multirole_sessions",
            lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("login endpoint down")),
        )

        ext_ok = await o_client.post(
            f"/api/v1/agent-tasks/{task_chain.id}/chains/chain-1/verify-live",
            json={"max_steps": 4},
        )
        assert ext_ok.status_code == 200
        ext_data = ext_ok.json()
        assert ext_data["live_verified"] is True
        assert "sk-1234567890abcdef1234567890abcdef" not in json.dumps(ext_data)
        assert "staging_credentials" not in ext_data

        # Verify both attack_surface_summary and repo_stats chains were updated!
        async with route_env.sessions() as db:
            t_db = await db.get(AgentTask, task_chain.id)
            assert t_db is not None
            assert t_db.attack_surface_summary["composed_attack_chains"][0]["live_verified"] is True
            assert t_db.repo_stats["composed_attack_chains"][0]["live_verified"] is True

        # External staging with changed staging_url strips role_credentials.
        ext_changed = await o_client.post(
            f"/api/v1/agent-tasks/{task_chain.id}/chains/chain-1/verify-live",
            json={"staging_url": "https://staging-new.example.com", "max_steps": 4},
        )
        assert ext_changed.status_code == 200
        assert ext_changed.json()["sessions_seen"] is False

        # Managed stack paths: stage failure -> 400, no blueprint -> 400, start failure -> 400, success -> 200.
        cleaned: list[str] = []
        closed_stacks: list[str] = []
        monkeypatch.setattr(agent_tasks, "cleanup_workspace", lambda wid: cleaned.append(wid))

        async def _fail_stage(*_a: Any, **_kw: Any) -> Path:
            raise RuntimeError("stage failed")

        monkeypatch.setattr(agent_tasks, "_stage_task_workspace", _fail_stage)
        assert (
            await o_client.post(
                f"/api/v1/agent-tasks/{task_chain.id}/chains/chain-1/verify-live",
                json={"mode": "managed_stack"},
            )
        ).status_code == 400

        async def _ok_stage(*_a: Any, **_kw: Any) -> Path:
            return route_env.tmp_path

        monkeypatch.setattr(agent_tasks, "_stage_task_workspace", _ok_stage)
        monkeypatch.setattr(agent_tasks, "detect_stack_blueprint", lambda *_a, **_kw: None)
        assert (
            await o_client.post(
                f"/api/v1/agent-tasks/{task_chain.id}/chains/chain-1/verify-live",
                json={"mode": "managed_stack"},
            )
        ).status_code == 400

        monkeypatch.setattr(agent_tasks, "detect_stack_blueprint", lambda *_a, **_kw: {"kind": "py"})

        class _FailingStack:
            def __init__(self, *_a: Any, **_kw: Any) -> None:
                pass

            async def start(self) -> None:
                raise RuntimeError("docker start failed")

            async def close(self) -> None:
                closed_stacks.append("failed")

        monkeypatch.setattr(agent_tasks, "ManagedLiveStack", _FailingStack)
        assert (
            await o_client.post(
                f"/api/v1/agent-tasks/{task_chain.id}/chains/chain-1/verify-live",
                json={"mode": "managed_stack"},
            )
        ).status_code == 400
        assert closed_stacks == ["failed"]

        class _WorkingStack:
            def __init__(self, *_a: Any, **_kw: Any) -> None:
                pass

            async def start(self) -> None:
                return None

            async def close(self) -> None:
                closed_stacks.append("worked")

        monkeypatch.setattr(agent_tasks, "ManagedLiveStack", _WorkingStack)
        monkeypatch.setattr(agent_tasks, "ManagedStackHttpTransport", lambda st: st)
        monkeypatch.setattr(
            verification_and_patches, "extract_route_matrix", lambda _root: []
        )
        # Session provisioning fails non-fatally -> chain verify still succeeds!
        ms_ok = await o_client.post(
            f"/api/v1/agent-tasks/{task_chain.id}/chains/chain-1/verify-live",
            json={"mode": "managed_stack", "max_steps": 4},
        )
        assert ms_ok.status_code == 200
        assert closed_stacks == ["failed", "worked"]
        assert len(cleaned) == 4


async def test_distill_finding_rule_rbac_validation_and_real_pack_write(
    route_env: _RouteTestEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    task = AgentTask(
        id="task-distill",
        project_id=route_env.project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
    )
    finding = AgentFinding(
        id="f-distill-1",
        task_id=task.id,
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="high",
        title="SQL Injection in search",
        file_path="app/search.py",
        function_name="search_items",
        code_snippet='cursor.execute("SELECT * FROM items WHERE q=" + q)',
    )
    async with route_env.sessions() as db:
        db.add_all([task, finding])
        await db.commit()

    # Viewer -> 403 (lacks TRIAGE); project owner (non-admin) -> 403 (system admin only).
    async with route_env.client(route_env.viewer.id) as v_client:
        assert (
            await v_client.post(
                f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/distill-rule",
                json={"verdict": "confirmed", "triage_reason": "real sqli"},
            )
        ).status_code == 403
    async with route_env.client(route_env.owner.id) as o_client:
        r_non_admin = await o_client.post(
            f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/distill-rule",
            json={"verdict": "confirmed", "triage_reason": "real sqli"},
        )
        assert r_non_admin.status_code == 403

    # Isolate distilled pack output to tmp_path.
    monkeypatch.setattr(agent_tasks, "_REPO_ROOT", route_env.tmp_path)

    async with route_env.client(route_env.admin.id) as a_client:
        assert (
            await a_client.post(
                f"/api/v1/agent-tasks/{task.id}/findings/missing/distill-rule",
                json={"verdict": "confirmed"},
            )
        ).status_code == 404

        # Real distill_finding_to_private_pack writes YAML under tmp_path/packs/private/distilled_rules.
        ok_resp = await a_client.post(
            f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/distill-rule",
            json={"verdict": "confirmed", "triage_reason": "Confirmed SQLi sink"},
        )
        assert ok_resp.status_code == 200, ok_resp.text
        res = ok_resp.json()
        assert res["rule_id"]
        assert (route_env.tmp_path / res["relative_path"]).is_file()

        async with route_env.sessions() as db:
            logs = (
                await db.execute(
                    select(SecurityAuditLog).where(SecurityAuditLog.action == "finding.distill_rule")
                )
            ).scalars().all()
            assert len(logs) == 1

        # ValueError from distiller -> 400 with redacted detail.
        monkeypatch.setattr(
            verification_and_patches,
            "distill_finding_to_private_pack",
            lambda *_a, **_kw: (_ for _ in ()).throw(
                ValueError("bad pattern sk-1234567890abcdef1234567890abcdef")
            ),
        )
        err_resp = await a_client.post(
            f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/distill-rule",
            json={"verdict": "false_positive"},
        )
        assert err_resp.status_code == 400
        assert "sk-1234567890abcdef1234567890abcdef" not in err_resp.json()["detail"]


# ===========================================================================
# 3. exports_and_streams.py: slices, signals, blackboard, tree, events,
#    checkpoints, summary, SSE streams, SARIF, reports, bundle patches
# ===========================================================================


async def test_slices_signals_blackboard_tree_events_summary_and_checkpoints(
    route_env: _RouteTestEnv,
) -> None:
    t0 = datetime(2026, 5, 10, 8, 0, 0, tzinfo=UTC)
    t1 = t0 + timedelta(seconds=90)

    task = AgentTask(
        id="task-ops-1234",
        project_id=route_env.project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        security_score=82.5,
        quality_score=74.0,
        total_files=10,
        indexed_files=10,
        analyzed_files=8,
        files_with_findings=2,
        total_chunks=25,
        false_positive_count=1,
        started_at=t0,
        completed_at=t1,
        audit_plan={"audit_domain": "quality"},
    )
    other_task = AgentTask(
        id="task-ops-other",
        project_id=route_env.project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
    )
    slices = [
        AuditSlice(
            id="sl-skip-scope",
            task_id=task.id,
            slice_key="k1",
            slice_type="module",
            title="Skipped scope",
            priority="P0",
            status="skipped_scope",
            created_at=t0,
        ),
        AuditSlice(
            id="sl-run-p1",
            task_id=task.id,
            slice_key="k2",
            slice_type="module",
            title="Running P1",
            priority="P1",
            status="running",
            created_at=t0,
        ),
        AuditSlice(
            id="sl-run-p0",
            task_id=task.id,
            slice_key="k3",
            slice_type="module",
            title="Running P0",
            priority="P0",
            status="running",
            created_at=t1,
        ),
        AuditSlice(
            id="sl-comp-p2",
            task_id=task.id,
            slice_key="k4",
            slice_type="module",
            title="Completed P2",
            priority="P2",
            status="completed",
            created_at=t0,
        ),
        AuditSlice(
            id="sl-other",
            task_id=task.id,
            slice_key="k5",
            slice_type="module",
            title="Custom status",
            priority="P9",
            status="custom",
            created_at=t0,
        ),
    ]
    # Signals with identical created_at -> tie-break by id ASC.
    signals = [
        AuditSastSignal(
            id="sig-b",
            task_id=task.id,
            tool_name="semgrep",
            rule_id="r2",
            severity="HIGH",
            file_path="b.py",
            message="msg b",
            triage_status="pending",
            created_at=t0,
        ),
        AuditSastSignal(
            id="sig-a",
            task_id=task.id,
            tool_name="semgrep",
            rule_id="r1",
            severity="high",
            file_path="a.py",
            message="msg a",
            triage_status="pending",
            created_at=t0,
        ),
        AuditSastSignal(
            id="sig-c",
            task_id=task.id,
            tool_name="bandit",
            rule_id="b1",
            severity="low",
            file_path="c.py",
            message="msg c",
            triage_status="triaged",
            created_at=t1,
        ),
    ]
    notes = [
        AuditBlackboardNote(
            id="bb-2",
            task_id=task.id,
            note_type="hypothesis",
            note_key="h1",
            payload={"text": "second"},
            created_at=t1,
        ),
        AuditBlackboardNote(
            id="bb-1",
            task_id=task.id,
            note_type="architecture",
            note_key="a1",
            payload={"text": "first"},
            created_at=t0,
        ),
    ]
    tree_nodes = [
        AgentTreeNode(
            id="tn-root",
            task_id=task.id,
            agent_id="ag-root",
            agent_name="Orchestrator",
            agent_type="orchestrator",
            depth=0,
            status="completed",
            findings_count=1,
            created_at=t0,
        ),
        AgentTreeNode(
            id="tn-child",
            task_id=task.id,
            agent_id="ag-child",
            agent_name="Hunter",
            agent_type="hunter",
            parent_agent_id="ag-root",
            depth=1,
            status="running",
            findings_count=2,
            created_at=t1,
        ),
    ]
    # Events with tied sequence=2 to verify backward before_sequence tie-breaker (sequence desc, id desc) reversed.
    events = [
        AgentEvent(
            id="ev-1",
            task_id=task.id,
            event_type="task_start",
            agent_id="ag-root",
            message="started",
            sequence=1,
            created_at=t0,
        ),
        AgentEvent(
            id="ev-2a",
            task_id=task.id,
            event_type="thinking",
            agent_id="ag-root",
            message="step 2a",
            sequence=2,
            created_at=t0,
        ),
        AgentEvent(
            id="ev-2b",
            task_id=task.id,
            event_type="thinking",
            agent_id="ag-child",
            message="step 2b",
            sequence=2,
            created_at=t0,
        ),
        AgentEvent(
            id="ev-3",
            task_id=task.id,
            event_type="progress",
            agent_id="ag-child",
            message="step 3",
            sequence=3,
            created_at=t1,
        ),
    ]
    findings = [
        AgentFinding(
            id="fs-1",
            task_id=task.id,
            vulnerability_type="sql_injection",
            severity="critical",
            title="Critical SQLi",
            file_path="a.py",
            is_verified=True,
        ),
        AgentFinding(
            id="fs-2",
            task_id=task.id,
            vulnerability_type="sql_injection",
            severity="low",
            title="Low SQLi",
            file_path="b.py",
            is_verified=False,
        ),
        AgentFinding(
            id="fs-rej",
            task_id=task.id,
            vulnerability_type="xss",
            severity="high",
            title="Rejected XSS",
            file_path="c.py",
            critic_verdict=CriticVerdict.REJECTED_FP,
        ),
    ]
    # Checkpoints with identical created_at -> tie-break by id DESC; plus non-dict and invalid JSON states.
    checkpoints = [
        AgentCheckpoint(
            id="cp-1",
            task_id=task.id,
            agent_id="ag-root",
            agent_name="Orchestrator",
            agent_type="orchestrator",
            state_data=json.dumps({"api_key": "sk-1234567890abcdef1234567890abcdef", "step": 1}),
            status="completed",
            checkpoint_metadata={"token": "secret-val"},
            created_at=t0,
        ),
        AgentCheckpoint(
            id="cp-2",
            task_id=task.id,
            agent_id="ag-root",
            agent_name="Orchestrator",
            agent_type="orchestrator",
            state_data=json.dumps([1, 2, 3]),
            status="running",
            created_at=t0,
        ),
        AgentCheckpoint(
            id="cp-3",
            task_id=task.id,
            agent_id="ag-child",
            agent_name="Hunter",
            agent_type="hunter",
            state_data="{not valid json",
            status="failed",
            created_at=t1,
        ),
    ]
    async with route_env.sessions() as db:
        db.add_all([task, other_task])
        await db.flush()
        db.add_all(
            [
                *slices,
                *signals,
                *notes,
                *tree_nodes,
                *events,
                *findings,
                *checkpoints,
            ]
        )
        await db.commit()

    async with route_env.client(route_env.viewer.id) as client:
        # Slices ordering: running(P0, P1) -> completed(P2) -> skipped_scope -> custom.
        sl_resp = await client.get(f"/api/v1/agent-tasks/{task.id}/slices")
        assert sl_resp.status_code == 200
        assert [s["id"] for s in sl_resp.json()] == [
            "sl-run-p0",
            "sl-run-p1",
            "sl-comp-p2",
            "sl-skip-scope",
            "sl-other",
        ]

        # Signals filters + tie-breaker pagination.
        sig_resp = await client.get(
            f"/api/v1/agent-tasks/{task.id}/signals?tool_name=semgrep&triage_status=pending&severity=high"
        )
        assert sig_resp.status_code == 200
        assert [s["id"] for s in sig_resp.json()] == ["sig-a", "sig-b"]
        sig_page = await client.get(
            f"/api/v1/agent-tasks/{task.id}/signals?skip=1&limit=1"
        )
        assert [s["id"] for s in sig_page.json()] == ["sig-b"]

        # Blackboard unfiltered + note_type filter.
        bb_all = (await client.get(f"/api/v1/agent-tasks/{task.id}/blackboard")).json()
        assert [n["id"] for n in bb_all] == ["bb-1", "bb-2"]
        bb_filt = (
            await client.get(f"/api/v1/agent-tasks/{task.id}/blackboard?note_type=hypothesis")
        ).json()
        assert [n["id"] for n in bb_filt] == ["bb-2"]

        # Agent tree (/agent-tree and /tree alias).
        tree = (await client.get(f"/api/v1/agent-tasks/{task.id}/agent-tree")).json()
        assert tree["root_agent_id"] == "ag-root"
        assert tree["total_agents"] == 2
        assert tree["running_agents"] == 1
        assert tree["completed_agents"] == 1
        assert tree["total_findings"] == 3
        assert tree["nodes"][0]["children"][0]["agent_id"] == "ag-child"
        assert (await client.get(f"/api/v1/agent-tasks/{task.id}/tree")).status_code == 200

        # Events list: forward after_sequence + backward before_sequence + X-Total-Count.
        ev_fwd = await client.get(f"/api/v1/agent-tasks/{task.id}/events/list?after_sequence=1")
        assert ev_fwd.status_code == 200
        assert ev_fwd.headers["x-total-count"] == "4"
        assert len(ev_fwd.json()) == 3

        ev_back = await client.get(
            f"/api/v1/agent-tasks/{task.id}/events/list?before_sequence=3&limit=2"
        )
        assert ev_back.status_code == 200
        # Taking top 2 descending before seq=3 gives (2, ev-2b), (2, ev-2a); reversed -> [ev-2a, ev-2b].
        assert [e["id"] for e in ev_back.json()] == ["ev-2a", "ev-2b"]

        # Events export: json and markdown + agent_id filter + headers.
        exp_json = await client.get(
            f"/api/v1/agent-tasks/{task.id}/events/export?format=json&agent_id=ag-child"
        )
        assert exp_json.status_code == 200
        assert exp_json.headers["cache-control"] == "no-store"
        assert 'filename="deepaudit-activity-log-task-ops.json"' in exp_json.headers["content-disposition"]
        assert "step 2b" in exp_json.text
        assert "started" not in exp_json.text

        exp_md = await client.get(f"/api/v1/agent-tasks/{task.id}/events/export?format=markdown")
        assert exp_md.status_code == 200
        assert exp_md.headers["content-type"].startswith("text/markdown")
        assert 'filename="deepaudit-activity-log-task-ops.md"' in exp_md.headers["content-disposition"]
        assert "step 3" in exp_md.text

        # Task summary aggregates active findings and duration.
        summary = (await client.get(f"/api/v1/agent-tasks/{task.id}/summary")).json()
        assert summary["audit_domain"] == "quality"
        assert summary["duration_seconds"] == 90.0
        assert summary["statistics"]["findings_count"] == 2
        assert summary["statistics"]["verified_count"] == 1
        assert summary["severity_distribution"] == {"critical": 1, "high": 0, "medium": 0, "low": 1}
        assert summary["vulnerability_types"]["sql_injection"] == {"total": 2, "verified": 1}

        # Checkpoints list with agent_id filter + id.desc() tie-breaker.
        cp_root = (
            await client.get(f"/api/v1/agent-tasks/{task.id}/checkpoints?agent_id=ag-root")
        ).json()
        assert [c["id"] for c in cp_root] == ["cp-2", "cp-1"]

        # Checkpoint detail: redacted dict, list wrapper, raw invalid JSON wrapper, 404 cross-task.
        d_cp1 = (await client.get(f"/api/v1/agent-tasks/{task.id}/checkpoints/cp-1")).json()
        assert "sk-1234567890abcdef1234567890abcdef" not in json.dumps(d_cp1["state_data"])
        assert d_cp1["state_data"]["step"] == 1
        assert "secret-val" not in json.dumps(d_cp1["metadata"])

        d_cp2 = (await client.get(f"/api/v1/agent-tasks/{task.id}/checkpoints/cp-2")).json()
        assert d_cp2["state_data"] == {"value": [1, 2, 3]}

        d_cp3 = (await client.get(f"/api/v1/agent-tasks/{task.id}/checkpoints/cp-3")).json()
        assert d_cp3["state_data"] == {"raw": "{not valid json"}

        assert (
            await client.get(f"/api/v1/agent-tasks/{other_task.id}/checkpoints/cp-1")
        ).status_code == 404
        assert (
            await client.get(f"/api/v1/agent-tasks/{task.id}/checkpoints/missing")
        ).status_code == 404


async def test_sse_stream_empty_replay_live_heartbeat_and_cancellation(
    route_env: _RouteTestEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Empty completed task -> emits synthetic task_end event.
    t_empty = AgentTask(
        id="task-sse-empty",
        project_id=route_env.project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
    )
    # 2. Completed task with 5 events (including tied sequence & terminal task_complete at end)
    #    replayed with batch_size=2 to exercise multi-batch _replay_event_history.
    t_replay = AgentTask(
        id="task-sse-replay",
        project_id=route_env.project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
    )
    # 3. Running task with stale terminal event in history & no bus -> skips terminal, returns empty tail.
    t_running_nobus = AgentTask(
        id="task-sse-nobus",
        project_id=route_env.project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.RUNNING,
    )
    # 4. Running task with live TaskEventBus (dedup, live delivery, heartbeat, bus teardown, terminal).
    t_live = AgentTask(
        id="task-sse-live",
        project_id=route_env.project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.RUNNING,
    )
    # 5. Running task for cancellation/unsubscribe verification.
    t_cancel = AgentTask(
        id="task-sse-cancel",
        project_id=route_env.project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.RUNNING,
    )
    async with route_env.sessions() as db:
        db.add_all(
            [
                t_empty,
                t_replay,
                t_running_nobus,
                t_live,
                t_cancel,
                AgentEvent(id="re-1", task_id=t_replay.id, event_type="task_start", sequence=1),
                AgentEvent(id="re-2a", task_id=t_replay.id, event_type="progress", sequence=2),
                AgentEvent(id="re-2b", task_id=t_replay.id, event_type="progress", sequence=2),
                # Stale intermediate terminal event (not end_id) must be skipped!
                AgentEvent(id="re-3", task_id=t_replay.id, event_type="task_error", sequence=3),
                AgentEvent(id="re-4", task_id=t_replay.id, event_type="task_complete", sequence=4),
                AgentEvent(id="nb-1", task_id=t_running_nobus.id, event_type="task_error", sequence=1),
                AgentEvent(id="lv-1", task_id=t_live.id, event_type="task_start", sequence=1),
            ]
        )
        await db.commit()

    monkeypatch.setattr(agent_tasks, "_EVENT_REPLAY_BATCH_SIZE", 2)

    async with route_env.client(route_env.viewer.id) as client:
        # Empty completed task -> task_end frame.
        r_empty = await client.get(f"/api/v1/agent-tasks/{t_empty.id}/stream")
        assert r_empty.status_code == 200
        assert r_empty.headers["content-type"].startswith("text/event-stream")
        assert "event: task_end\n" in r_empty.text

        # Multi-batch replay skips intermediate task_error and stops on final task_complete.
        r_replay = await client.get(f"/api/v1/agent-tasks/{t_replay.id}/events")
        assert r_replay.status_code == 200
        assert "event: task_start\n" in r_replay.text
        assert "event: task_error\n" not in r_replay.text
        assert "event: task_complete\n" in r_replay.text
        assert "event: task_end\n" not in r_replay.text

        # Running task with no live bus skips stale terminal event and closes cleanly.
        r_nobus = await client.get(f"/api/v1/agent-tasks/{t_running_nobus.id}/stream")
        assert r_nobus.status_code == 200
        assert r_nobus.text == ""

    # Task deleted between auth and generator snapshot -> snapshot is None -> empty stream.
    async with route_env.sessions() as db:
        t_vanish = AgentTask(
            id="task-sse-vanish",
            project_id=route_env.project.id,
            created_by=route_env.owner.id,
            status=AgentTaskStatus.RUNNING,
        )
        db.add(t_vanish)
        await db.commit()
    async with route_env.sessions() as db:
        resp_obj = await exports_and_streams.stream_agent_events(
            t_vanish.id, after_sequence=0, db=db, current_user=route_env.owner
        )
    async with route_env.sessions() as db:
        row = await db.get(AgentTask, t_vanish.id)
        if row is not None:
            await db.delete(row)
            await db.commit()
    vanish_chunks = [chunk async for chunk in resp_obj.body_iterator]
    assert vanish_chunks == []

    # Live TaskEventBus: dedup seq<=1, stream seq=2, emit heartbeat on timeout, then close when bus removed.
    live_bus = TaskEventBus(t_live.id)
    bus_holder: dict[str, TaskEventBus | None] = {t_live.id: live_bus}
    monkeypatch.setattr(exports_and_streams, "get_task_bus", lambda tid: bus_holder.get(tid))

    wait_calls = 0
    real_wait_for = asyncio.wait_for

    async def _fast_wait_for(coro: Any, timeout: float | None = None) -> Any:
        nonlocal wait_calls
        wait_calls += 1
        # Wait #3 triggers heartbeat while bus is STILL active (exercises `continue`);
        # Wait #4 triggers heartbeat after bus disappears (exercises graceful exit).
        if wait_calls == 3:
            coro.close()
            raise TimeoutError
        if wait_calls >= 4:
            coro.close()
            bus_holder[t_live.id] = None
            raise TimeoutError
        return await real_wait_for(coro, timeout=2.0)

    monkeypatch.setattr(exports_and_streams.asyncio, "wait_for", _fast_wait_for)

    async with route_env.sessions() as db:
        live_resp = await exports_and_streams.stream_agent_events(
            t_live.id, after_sequence=0, db=db, current_user=route_env.owner
        )

    aiter = live_resp.body_iterator.__aiter__()
    first_chunk = await aiter.__anext__()  # Replayed seq=1 from DB, bus is now subscribed!
    assert "event: task_start" in first_chunk
    assert len(live_bus._subscribers) == 1

    # Push duplicate seq=1 (must be ignored) and seq=2 (must be streamed).
    q = next(iter(live_bus._subscribers))
    q.put_nowait(
        RuntimeEvent(
            task_id=t_live.id,
            agent_id="ag-1",
            agent_role="hunter",
            phase="hunting",
            event_type="progress",
            message="dup",
            sequence=1,
        )
    )
    q.put_nowait(
        RuntimeEvent(
            task_id=t_live.id,
            agent_id="ag-1",
            agent_role="hunter",
            phase="hunting",
            event_type="progress",
            message="fresh live event",
            sequence=2,
        )
    )

    chunks = [first_chunk]
    async for chunk in aiter:
        chunks.append(chunk)
    joined = "".join(chunks)
    assert "dup" not in joined
    assert "fresh live event" in joined
    assert "event: heartbeat\n" in joined
    assert len(live_bus._subscribers) == 0

    # Live terminal event closes stream immediately and unsubscribes.
    monkeypatch.setattr(exports_and_streams.asyncio, "wait_for", real_wait_for)
    term_bus = TaskEventBus(t_live.id)
    bus_holder[t_live.id] = term_bus
    async with route_env.sessions() as db:
        term_resp = await exports_and_streams.stream_agent_events(
            t_live.id, after_sequence=0, db=db, current_user=route_env.owner
        )
    term_iter = term_resp.body_iterator.__aiter__()
    replayed = await term_iter.__anext__()
    assert "event: task_start" in replayed
    assert len(term_bus._subscribers) == 1
    next(iter(term_bus._subscribers)).put_nowait(
        RuntimeEvent(
            task_id=t_live.id,
            agent_id="ag-1",
            agent_role="orchestrator",
            phase="reporting",
            event_type="task_complete",
            message="done",
            sequence=5,
        )
    )
    term_frame = await term_iter.__anext__()
    assert "event: task_complete\n" in term_frame
    with pytest.raises(StopAsyncIteration):
        await term_iter.__anext__()
    assert len(term_bus._subscribers) == 0

    # SSE stream cancellation mid-flight unsubscribes queue cleanly!
    cancel_bus = TaskEventBus(t_cancel.id)
    bus_holder[t_cancel.id] = cancel_bus
    async with route_env.sessions() as db:
        cancel_resp = await exports_and_streams.stream_agent_events(
            t_cancel.id, after_sequence=0, db=db, current_user=route_env.owner
        )

    subscribed = asyncio.Event()
    orig_subscribe = cancel_bus.subscribe

    def _tracked_subscribe() -> asyncio.Queue[RuntimeEvent]:
        q_sub = orig_subscribe()
        subscribed.set()
        return q_sub

    monkeypatch.setattr(cancel_bus, "subscribe", _tracked_subscribe)

    async def _consume_until_cancelled() -> None:
        async for _chunk in cancel_resp.body_iterator:
            pass

    consumer = asyncio.create_task(_consume_until_cancelled())
    await asyncio.wait_for(subscribed.wait(), timeout=2.0)
    await asyncio.sleep(0)
    assert len(cancel_bus._subscribers) == 1
    consumer.cancel()
    with pytest.raises(asyncio.CancelledError):
        await consumer
    assert len(cancel_bus._subscribers) == 0


async def test_exports_sarif_reports_content_disposition_and_bundle_patches(
    route_env: _RouteTestEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Content-Disposition sanitization: safe ASCII vs injection / CRLF / quotes / Unicode.
    assert (
        findings_and_diff._sarif_content_disposition("shadowlens-agent-abc123.sarif")
        == 'attachment; filename="shadowlens-agent-abc123.sarif"'
    )
    for tricky in (
        'evil"\r\nX-Injected: 1.sarif',
        "report; filename=bad.exe",
        "path/../../escape.md",
        "安全审计报告 2026.html",
    ):
        hdr = findings_and_diff._sarif_content_disposition(tricky)
        assert hdr.startswith("attachment; filename*=UTF-8''")
        assert "\r" not in hdr and "\n" not in hdr and '"' not in hdr and ";" not in hdr.split(";", 1)[1]

    # 2. Seed real workspace + task with active, suppressed, rejected, and patched findings.
    ws_dir, valid_diff = _make_sample_workspace(route_env.tmp_path / "bundle_ws")
    # Stale surrounding context line fails strict `git apply --check`, forcing fuzzy re-anchoring!
    shifted_diff = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -40,4 +40,4 @@\n"
        " # stale context line that does not exist in app.py\n"
        " def get_user(conn, user_id):\n"
        '-    query = f"SELECT * FROM users WHERE id = {user_id}"\n'
        "-    return conn.execute(query).fetchall()\n"
        '+    query = "SELECT * FROM users WHERE id = ?"\n'
        "+    return conn.execute(query, (user_id,)).fetchall()\n"
    )
    unapplicable_diff = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,2 @@\n"
        "-completely_missing_symbol()\n"
        "+fixed_symbol()\n"
    )
    # Use a task ID with characters requiring RFC 5987 encoding in Content-Disposition.
    task = AgentTask(
        id="task exp;1",
        project_id=route_env.project.id,
        created_by=route_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        security_score=88.0,
        quality_score=80.0,
        analyzed_files=2,
        total_files=2,
        audit_plan={"audit_domain": "security"},
    )
    f_active = AgentFinding(
        id="fx-active",
        task_id=task.id,
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="high",
        title="SQLi in get_user",
        description="Unsanitized SQL interpolation",
        file_path="app.py",
        line_start=4,
        code_snippet='query = f"SELECT * FROM users WHERE id = {user_id}"',
        fix_code=shifted_diff,
        finding_metadata={"patch_status": "patch_verified"},
    )
    f_conflict = AgentFinding(
        id="fx-conflict",
        task_id=task.id,
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="medium",
        title="Conflicting patch on same lines",
        file_path="app.py",
        line_start=4,
        code_snippet="return conn.execute(query).fetchall()",
        fix_code=valid_diff,
    )
    f_suppressed = AgentFinding(
        id="fx-sup",
        task_id=task.id,
        vulnerability_type="xss",
        severity="low",
        title="Suppressed finding",
        file_path="app.py",
        line_start=1,
        code_snippet="import sqlite3",
        status=FindingStatus.FALSE_POSITIVE,
    )
    f_rejected = AgentFinding(
        id="fx-rej",
        task_id=task.id,
        vulnerability_type="other",
        severity="low",
        title="Critic FP",
        file_path="app.py",
        critic_verdict=CriticVerdict.REJECTED_FP,
    )
    async with route_env.sessions() as db:
        db.add_all([task, f_active, f_conflict, f_suppressed, f_rejected])
        await db.commit()

    upsert_suppression(
        route_env.project.id,
        fingerprint=compute_finding_fingerprint(f_suppressed),
        status="false_positive",
        reason="Acceptable helper",
        created_by=route_env.owner.id,
    )

    cleaned: list[str] = []
    monkeypatch.setattr(agent_tasks, "cleanup_workspace", lambda wid: cleaned.append(wid))

    async def _fake_ws_root(*_a: Any, **_kw: Any) -> str:
        return str(ws_dir)

    monkeypatch.setattr(agent_tasks, "_get_project_root", _fake_ws_root)

    async with route_env.client(route_env.viewer.id) as client:
        # SARIF export: valid SARIF 2.1.0 + RFC 5987 Content-Disposition for special chars in task_id.
        sarif_resp = await client.get(f"/api/v1/agent-tasks/{task.id}/export/sarif")
        assert sarif_resp.status_code == 200
        assert sarif_resp.headers["content-type"].startswith("application/sarif+json")
        assert sarif_resp.headers["content-disposition"].startswith("attachment; filename*=UTF-8''")
        sarif_doc = sarif_resp.json()
        assert sarif_doc["version"] == "2.1.0"
        assert len(sarif_doc["runs"][0]["results"]) == 3  # active + conflict + suppressed; rejected excluded

        # JSON report
        r_json = await client.get(f"/api/v1/agent-tasks/{task.id}/export?format=json")
        assert r_json.status_code == 200
        assert r_json.json()["report_metadata"]["project_name"] == route_env.project.name

        # Markdown report (en + zh) via /report alias
        r_md = await client.get(f"/api/v1/agent-tasks/{task.id}/report?format=markdown&locale=en")
        assert r_md.status_code == 200
        assert r_md.headers["content-type"].startswith("text/markdown")
        assert r_md.headers["content-disposition"].startswith("attachment; filename*=UTF-8''")
        assert "SQLi in get_user" in r_md.text

        # HTML report: CSP + nosniff + Content-Disposition
        r_html = await client.get(f"/api/v1/agent-tasks/{task.id}/export?format=html&locale=zh")
        assert r_html.status_code == 200
        assert "content-security-policy" in r_html.headers
        assert r_html.headers["x-content-type-options"] == "nosniff"
        assert "SQLi in get_user" in r_html.text

        # Slides report: CSP + nosniff
        r_slides = await client.get(f"/api/v1/agent-tasks/{task.id}/export?format=slides&locale=en")
        assert r_slides.status_code == 200
        assert "content-security-policy" in r_slides.headers
        assert r_slides.headers["x-content-type-options"] == "nosniff"

        # CSV report: valid CSV rows with active & suppressed
        r_csv = await client.get(f"/api/v1/agent-tasks/{task.id}/export?format=csv&locale=en")
        assert r_csv.status_code == 200
        assert r_csv.headers["content-type"].startswith("text/csv")
        csv_rows = list(csv.reader(io.StringIO(r_csv.text.lstrip("\ufeff"))))
        assert len(csv_rows) >= 3

        # Bundle export when WeasyPrint raises OSError -> gracefully omits PDF while building
        # workspace-reanchored 07_fixes.patch AND real CycloneDX SBOM!
        monkeypatch.setattr(
            ReportGenerator,
            "_render_pdf",
            classmethod(lambda cls, *_a, **_kw: (_ for _ in ()).throw(OSError("no libgobject"))),
        )
        r_bundle_nopdf = await client.get(
            f"/api/v1/agent-tasks/{task.id}/export?format=bundle&locale=en"
        )
        assert r_bundle_nopdf.status_code == 200
        assert r_bundle_nopdf.headers["content-type"] == "application/zip"
        with zipfile.ZipFile(io.BytesIO(r_bundle_nopdf.content)) as zf:
            names = set(zf.namelist())
            assert not any(n.endswith(".pdf") for n in names)
            patch_member = next(n for n in names if n.endswith("07_fixes.patch"))
            patch_content = zf.read(patch_member).decode("utf-8")
            assert "# Verified patches: 1 | Unverified patches: 0" in patch_content
            # Re-anchored patch MUST pass strict git apply --check on the original workspace!
            assert exports_and_streams._passes_strict_git_apply_check(ws_dir, patch_content)
            sbom_member = next(n for n in names if n.endswith("sbom.cdx.json") or "sbom" in n)
            sbom_json = json.loads(zf.read(sbom_member).decode("utf-8"))
            assert sbom_json["bomFormat"] == "CycloneDX"

        # PDF export + Bundle export with PDF enabled (exercises real _build_agent_publication_context).
        monkeypatch.setattr(
            ReportGenerator,
            "_render_pdf",
            classmethod(lambda cls, context, **_kw: b"%PDF-1.4\n" + context["title"].encode("utf-8")),
        )
        r_pdf = await client.get(f"/api/v1/agent-tasks/{task.id}/export?format=pdf&locale=en")
        assert r_pdf.status_code == 200
        assert r_pdf.headers["content-type"] == "application/pdf"
        assert r_pdf.content.startswith(b"%PDF-1.4\n")

        r_bundle_pdf = await client.get(
            f"/api/v1/agent-tasks/{task.id}/export?format=bundle&locale=en"
        )
        assert r_bundle_pdf.status_code == 200
        with zipfile.ZipFile(io.BytesIO(r_bundle_pdf.content)) as zf:
            assert any(n.endswith(".pdf") for n in zf.namelist())

    # 3. Direct edge-case checks for patch & workspace artifact helpers in exports_and_streams.py.
    assert exports_and_streams._passes_strict_git_apply_check(
        route_env.tmp_path / "does_not_exist", valid_diff
    ) is False
    assert (
        exports_and_streams._reanchor_patch_to_workspace(
            route_env.tmp_path / "does_not_exist", shifted_diff
        )
        is None
    )
    assert exports_and_streams._reanchor_patch_to_workspace(ws_dir, valid_diff) == valid_diff
    assert not exports_and_streams._passes_strict_git_apply_check(ws_dir, shifted_diff)
    reanchored = exports_and_streams._reanchor_patch_to_workspace(ws_dir, shifted_diff)
    assert reanchored is not None
    assert exports_and_streams._passes_strict_git_apply_check(ws_dir, reanchored)
    assert exports_and_streams._reanchor_patch_to_workspace(ws_dir, unapplicable_diff) is None
    # Patch targeting a missing file exercises `if not src_file.is_file(): continue` and fails fuzzy apply.
    missing_file_diff = (
        "--- a/does_not_exist.py\n"
        "+++ b/does_not_exist.py\n"
        "@@ -1,2 +1,2 @@\n"
        "-old_line()\n"
        "+new_line()\n"
    )
    assert exports_and_streams._reanchor_patch_to_workspace(ws_dir, missing_file_diff) is None
    assert (
        exports_and_streams._reanchor_patch_to_workspace(
            ws_dir, "--- a/../../etc/passwd\n+++ b/../../etc/passwd\n@@ -1 +1 @@\n-a\n+b\n"
        )
        is None
    )
    # _build_bundle_patch_text with workspace skips unapplicable patch (reanchored is None).
    ws_filtered = exports_and_streams._build_bundle_patch_text(
        [
            {"id": "f-bad", "fix_code": unapplicable_diff},
            {"id": "f-good", "fix_code": shifted_diff},
        ],
        workspace_root=ws_dir,
    )
    assert "f-bad" not in ws_filtered and "--- a/app.py" in ws_filtered
    # _build_bundle_patch_text: empty, invalid diff skipped, valid diff without status -> plain bundle.
    assert exports_and_streams._build_bundle_patch_text([{"id": "1", "fix_code": ""}]) == ""
    assert (
        exports_and_streams._build_bundle_patch_text([{"id": "1", "fix_code": "not a diff"}]) == ""
    )
    plain_bundle = exports_and_streams._build_bundle_patch_text(
        [{"id": "f1", "fix_code": valid_diff}]
    )
    assert "--- a/app.py" in plain_bundle
    assert "# Verified patches:" not in plain_bundle

    # _passes_strict_git_apply_check timeout handling.
    with monkeypatch.context() as mp:
        mp.setattr(
            subprocess,
            "run",
            lambda *_a, **_kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(["git"], 10)),
        )
        assert exports_and_streams._passes_strict_git_apply_check(ws_dir, valid_diff) is False

    # _build_bundle_workspace_artifacts & _try_build_bundle_sbom branches:
    # non-zip/no-url project, SBOM failure fallback, workspace load failure fallback.
    monkeypatch.setattr(agent_tasks, "cleanup_workspace", lambda wid: cleaned.append(wid))
    no_src_project = Project(
        id="proj-nosrc",
        name="No Source",
        source_type="repository",
        repository_url="",
        owner_id=route_env.owner.id,
    )
    sbom_none, patch_fallback = await exports_and_streams._build_bundle_workspace_artifacts(
        no_src_project, task, route_env.owner, [{"id": "f1", "fix_code": valid_diff}], None
    )
    assert sbom_none is None
    assert "--- a/app.py" in patch_fallback
    assert (
        await exports_and_streams._try_build_bundle_sbom(no_src_project, task, route_env.owner)
        is None
    )

    # Repository project branch uses _stage_task_workspace in both bundle helpers.
    repo_project = Project(
        id="proj-repo-bundle",
        name="Repo Bundle",
        source_type="repository",
        repository_url="https://github.com/org/demo.git",
        owner_id=route_env.owner.id,
    )

    async def _fake_stage_ws(*_a: Any, **_kw: Any) -> Path:
        return ws_dir

    monkeypatch.setattr(agent_tasks, "_stage_task_workspace", _fake_stage_ws)
    repo_sbom, repo_patch = await exports_and_streams._build_bundle_workspace_artifacts(
        repo_project, task, route_env.owner, [{"id": "f1", "fix_code": valid_diff}], None
    )
    assert repo_sbom is not None and repo_sbom["bomFormat"] == "CycloneDX"
    assert "--- a/app.py" in repo_patch
    assert (
        await exports_and_streams._try_build_bundle_sbom(repo_project, task, route_env.owner)
        is not None
    )

    # Zip project where SBOM fails -> returns (None, workspace_verified_patch).
    from app.services import sbom_service

    monkeypatch.setattr(agent_tasks, "_get_project_root", _fake_ws_root)
    orig_sbom = sbom_service.generate_cyclonedx_sbom
    sbom_ok = await exports_and_streams._try_build_bundle_sbom(
        route_env.project, task, route_env.owner
    )
    assert sbom_ok is not None and sbom_ok["bomFormat"] == "CycloneDX"

    monkeypatch.setattr(
        sbom_service,
        "generate_cyclonedx_sbom",
        lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("sbom crash")),
    )
    sbom_err, patch_still_ok = await exports_and_streams._build_bundle_workspace_artifacts(
        route_env.project, task, route_env.owner, [{"id": "f1", "fix_code": valid_diff}], None
    )
    assert sbom_err is None
    assert "--- a/app.py" in patch_still_ok
    assert (
        await exports_and_streams._try_build_bundle_sbom(route_env.project, task, route_env.owner)
        is None
    )
    monkeypatch.setattr(sbom_service, "generate_cyclonedx_sbom", orig_sbom)

    # Workspace load failure -> falls back to non-workspace patch text.
    async def _fail_ws(*_a: Any, **_kw: Any) -> str:
        raise RuntimeError("zip missing")

    monkeypatch.setattr(agent_tasks, "_get_project_root", _fail_ws)
    sbom_ws_err, patch_ws_err = await exports_and_streams._build_bundle_workspace_artifacts(
        route_env.project, task, route_env.owner, [{"id": "f1", "fix_code": valid_diff}], None
    )
    assert sbom_ws_err is None
    assert "--- a/app.py" in patch_ws_err
