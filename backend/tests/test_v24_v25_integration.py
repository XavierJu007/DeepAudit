"""End-to-end integration tests for ShadowLens v25 Wave 2 wiring."""

from __future__ import annotations

import json
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1 import api as v1_api
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    CriticVerdict,
    VerificationTier,
)
from app.models.project import Project
from app.models.user import User
from app.services.audit_engine import persistence, recon_model
from app.services.audit_engine.blackboard.models import (
    CandidateFinding,
    EvidenceStep,
)
from app.services.audit_engine.pipeline import AuditCoverage, AuditPipelineResult, AuditUsage
from app.services.finding_diff import compute_finding_fingerprint
from app.services.sarif_export import export_task_sarif
from app.services.suppression_store import list_suppressions, upsert_suppression


async def _make_app_and_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    supp_dir = tmp_path / "suppressions"
    alert_dir = tmp_path / "alert_channels"
    meta_dir = tmp_path / "automation_meta"
    monkeypatch.setenv("SHADOWLENS_SUPPRESSION_DIR", str(supp_dir))
    monkeypatch.setenv("SHADOWLENS_ALERT_CHANNELS_DIR", str(alert_dir))
    monkeypatch.setenv("SHADOWLENS_AUTOMATION_META_DIR", str(meta_dir))

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    owner = User(
        id=str(uuid4()),
        email="owner@example.com",
        hashed_password="x",
        is_active=True,
        is_superuser=False,
    )
    proj_zip = tmp_path / "demo_repo.zip"
    with zipfile.ZipFile(proj_zip, "w") as zf:
        zf.writestr("requirements.txt", "requests==2.30.0\n")
        zf.writestr(
            "app.py",
            "import requests\ndef fetch(url):\n    return requests.get(url)\n",
        )
    project = Project(
        id=f"proj-{uuid4().hex[:8]}",
        name="IntegrationRepo",
        owner_id=owner.id,
        repository_type="local",
        repository_url=str(proj_zip),
    )
    async with session_factory() as db:
        db.add_all([owner, project])
        await db.commit()

    app = FastAPI()
    app.include_router(v1_api.api_router, prefix="/api/v1")

    async def override_db():
        async with session_factory() as db:
            yield db

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[deps.get_current_user] = lambda: owner
    return engine, session_factory, app, owner, project


@pytest.mark.asyncio
async def test_governance_routes_mounted_and_reachable_sca_and_trend(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    engine, session_factory, app, owner, project = await _make_app_and_db(tmp_path, monkeypatch)
    try:
        route_paths = {route.path for route in app.routes}
        assert "/api/v1/projects/{project_id}/suppressions" in route_paths
        assert "/api/v1/projects/{project_id}/suppressions/{rule_id}" in route_paths
        assert "/api/v1/projects/{project_id}/health-trend" in route_paths
        assert "/api/v1/projects/{project_id}/reachable-sca" in route_paths

        t1_id = str(uuid4())
        async with session_factory() as db:
            db.add(
                AgentTask(
                    id=t1_id,
                    project_id=project.id,
                    created_by=owner.id,
                    status=AgentTaskStatus.COMPLETED,
                    audit_plan={"audit_domain": "security"},
                )
            )
            db.add(
                AgentFinding(
                    id=str(uuid4()),
                    task_id=t1_id,
                    vulnerability_type="sql_injection",
                    severity="high",
                    title="SQLi",
                    file_path="db.py",
                    line_start=10,
                    code_snippet="cursor.execute(sql)",
                )
            )
            await db.commit()

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            supps = await client.get(f"/api/v1/projects/{project.id}/suppressions")
            assert supps.status_code == 200
            assert supps.json()["total"] == 0

            trend = await client.get(f"/api/v1/projects/{project.id}/health-trend")
            assert trend.status_code == 200
            assert len(trend.json()["points"]) == 1
            assert trend.json()["points"][0]["active_count"] == 1

            repo_dir = tmp_path / "repo_dir"
            repo_dir.mkdir()
            (repo_dir / "requirements.txt").write_text("requests==2.30.0\n", encoding="utf-8")
            (repo_dir / "app.py").write_text(
                "import requests\n\ndef fetch(url):\n    return requests.get(url)\n",
                encoding="utf-8",
            )
            async with session_factory() as db:
                proj_row = await db.get(Project, project.id)
                proj_row.repository_url = str(repo_dir)
                await db.commit()

            async def _fake_ws(_db, _project, _user, callback):
                return await callback(repo_dir)

            monkeypatch.setattr(
                "app.api.v1.endpoints.governance._run_with_project_workspace",
                _fake_ws,
            )
            sca = await client.get(f"/api/v1/projects/{project.id}/reachable-sca")
            assert sca.status_code == 200
            sca_body = sca.json()
            assert sca_body["project_id"] == project.id
            assert sca_body["summary"]["total_dependencies"] >= 1
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_full_suppression_lifecycle_across_findings_diff_sarif_and_tasks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    engine, session_factory, app, owner, project = await _make_app_and_db(tmp_path, monkeypatch)
    t0 = datetime(2026, 3, 1, 10, 0, tzinfo=UTC)
    base_id = str(uuid4())
    curr_id = str(uuid4())
    f_sqli_id = str(uuid4())
    f_qual_id = str(uuid4())
    f_expired_id = str(uuid4())
    try:
        async with session_factory() as db:
            db.add_all(
                [
                    AgentTask(
                        id=base_id,
                        project_id=project.id,
                        created_by=owner.id,
                        status=AgentTaskStatus.COMPLETED,
                        created_at=t0,
                        audit_plan={"audit_domain": "all"},
                    ),
                    AgentTask(
                        id=curr_id,
                        project_id=project.id,
                        created_by=owner.id,
                        status=AgentTaskStatus.COMPLETED,
                        created_at=t0 + timedelta(minutes=10),
                        audit_plan={"audit_domain": "all"},
                    ),
                    AgentFinding(
                        id=str(uuid4()),
                        task_id=base_id,
                        vulnerability_type="xss",
                        severity="medium",
                        title="Baseline XSS",
                        file_path="app/ui.py",
                        line_start=5,
                        code_snippet="render(x)",
                        finding_metadata={"issue_domain": "security"},
                    ),
                    AgentFinding(
                        id=f_sqli_id,
                        task_id=curr_id,
                        vulnerability_type="sql_injection",
                        severity="high",
                        title="SQLi in users",
                        file_path="app/db.py",
                        line_start=12,
                        code_snippet="cursor.execute(f'SELECT {uid}')",
                        finding_metadata={"issue_domain": "security"},
                    ),
                    AgentFinding(
                        id=f_qual_id,
                        task_id=curr_id,
                        vulnerability_type="high_cognitive_complexity",
                        severity="low",
                        title="Complex handler",
                        file_path="app/service.py",
                        line_start=30,
                        code_snippet="def handle(): pass",
                        finding_metadata={"issue_domain": "quality"},
                    ),
                    AgentFinding(
                        id=f_expired_id,
                        task_id=curr_id,
                        vulnerability_type="n_plus_one",
                        severity="medium",
                        title="N+1 loop",
                        file_path="app/repo.py",
                        line_start=8,
                        code_snippet="for u in users: db.get(u.id)",
                        finding_metadata={
                            "issue_domain": "performance",
                            "suppression": {
                                "active": True,
                                "id": "stale-expired-rule",
                                "status": "wont_fix",
                                "reason": "stale snapshot",
                            },
                        },
                    ),
                ]
            )
            await db.commit()

        # Also seed an already-expired rule matching f_expired_id.
        expired_fp = compute_finding_fingerprint(
            {
                "file_path": "app/repo.py",
                "vulnerability_type": "n_plus_one",
                "code_snippet": "for u in users: db.get(u.id)",
                "title": "N+1 loop",
            }
        )
        upsert_suppression(
            project.id,
            fingerprint=expired_fp,
            status="wont_fix",
            reason="expired reason",
            expires_at=(datetime.now(UTC) - timedelta(days=1)).isoformat(),
            issue_domain="performance",
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Invalid expiration timestamp returns 400 without mutating status.
            bad_patch = await client.patch(
                f"/api/v1/agent-tasks/{curr_id}/findings/{f_sqli_id}",
                json={
                    "status": "accepted_risk",
                    "apply_to_project_baseline": True,
                    "suppression_expires_at": "not-a-timestamp",
                },
            )
            assert bad_patch.status_code == 400

            # Patch f_sqli_id with accepted_risk + apply_to_project_baseline=True.
            patch_resp = await client.patch(
                f"/api/v1/agent-tasks/{curr_id}/findings/{f_sqli_id}",
                json={
                    "status": "accepted_risk",
                    "apply_to_project_baseline": True,
                    "suppression_reason": "Accepted risk in internal admin tool",
                    "suppression_expires_at": (
                        datetime.now(UTC) + timedelta(days=30)
                    ).isoformat(),
                },
            )
            assert patch_resp.status_code == 200, patch_resp.text
            patched = patch_resp.json()
            assert patched["suppressed"] is True
            assert patched["fingerprint"]
            rule = patched["suppression_rule"]
            assert rule is not None
            assert rule["status"] == "accepted_risk"
            assert rule["reason"] == "Accepted risk in internal admin tool"
            rule_id = rule["id"]
            assert patched["finding_metadata"]["suppression"]["active"] is True

            # GET /findings shows live overlay and strips stale expired snapshot.
            all_resp = await client.get(f"/api/v1/agent-tasks/{curr_id}/findings")
            assert all_resp.status_code == 200
            by_id = {item["id"]: item for item in all_resp.json()}
            assert by_id[f_sqli_id]["suppressed"] is True
            assert by_id[f_sqli_id]["suppression_rule"]["id"] == rule_id
            assert by_id[f_qual_id]["suppressed"] is False
            assert by_id[f_qual_id]["suppression_rule"] is None
            assert by_id[f_expired_id]["suppressed"] is False
            assert "suppression" not in (by_id[f_expired_id]["finding_metadata"] or {})

            # include_suppressed=false omits suppressed finding and preserves pagination.
            unsupp_resp = await client.get(
                f"/api/v1/agent-tasks/{curr_id}/findings",
                params={"include_suppressed": "false", "skip": 0, "limit": 2},
            )
            assert unsupp_resp.status_code == 200
            unsupp_ids = [item["id"] for item in unsupp_resp.json()]
            assert f_sqli_id not in unsupp_ids
            assert len(unsupp_ids) == 2

            # list_agent_tasks & get_agent_task expose audit_domain & suppressed_findings_count.
            list_resp = await client.get(
                "/api/v1/agent-tasks/", params={"project_id": project.id}
            )
            assert list_resp.status_code == 200
            tasks_by_id = {t["id"]: t for t in list_resp.json()}
            assert tasks_by_id[curr_id]["audit_domain"] == "all"
            assert tasks_by_id[curr_id]["suppressed_findings_count"] == 1
            assert tasks_by_id[base_id]["suppressed_findings_count"] == 0

            detail_resp = await client.get(f"/api/v1/agent-tasks/{curr_id}")
            assert detail_resp.status_code == 200
            assert detail_resp.json()["audit_domain"] == "all"
            assert detail_resp.json()["suppressed_findings_count"] == 1

            # GET /diff excludes suppressed finding into suppressed bucket.
            diff_resp = await client.get(f"/api/v1/agent-tasks/{curr_id}/diff")
            assert diff_resp.status_code == 200
            diff = diff_resp.json()
            assert diff["summary"]["suppressed_count"] == 1
            assert [item["id"] for item in diff["suppressed"]] == [f_sqli_id]
            assert f_sqli_id not in [item["id"] for item in diff["new_findings"]]

            # GET /export/sarif includes suppressed finding with SARIF 2.1.0 suppressions
            # and emits properties.issue_domain on every result.
            sarif_resp = await client.get(f"/api/v1/agent-tasks/{curr_id}/export/sarif")
            assert sarif_resp.status_code == 200
            results = sarif_resp.json()["runs"][0]["results"]
            assert len(results) == 3
            res_by_rule = {r["ruleId"]: r for r in results}
            sqli_res = res_by_rule["shadowlens/sql-injection"]
            assert sqli_res["properties"]["issue_domain"] == "security"
            assert sqli_res["suppressions"] == [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": "Accepted risk in internal admin tool",
                }
            ]
            assert res_by_rule["shadowlens/high-cognitive-complexity"]["properties"][
                "issue_domain"
            ] == "quality"
            assert "suppressions" not in res_by_rule["shadowlens/high-cognitive-complexity"]
            assert res_by_rule["shadowlens/n-plus-one"]["properties"]["issue_domain"] == (
                "performance"
            )
            assert "suppressions" not in res_by_rule["shadowlens/n-plus-one"]

            # DELETE suppression rule restores active state immediately everywhere.
            del_resp = await client.delete(
                f"/api/v1/projects/{project.id}/suppressions/{rule_id}"
            )
            assert del_resp.status_code == 200
            assert del_resp.json() == {"deleted": True, "id": rule_id}

            after_findings = await client.get(f"/api/v1/agent-tasks/{curr_id}/findings")
            after_by_id = {item["id"]: item for item in after_findings.json()}
            assert after_by_id[f_sqli_id]["suppressed"] is False
            assert after_by_id[f_sqli_id]["suppression_rule"] is None
            assert "suppression" not in (after_by_id[f_sqli_id]["finding_metadata"] or {})

            after_task = await client.get(f"/api/v1/agent-tasks/{curr_id}")
            assert after_task.json()["suppressed_findings_count"] == 0

            after_diff = await client.get(f"/api/v1/agent-tasks/{curr_id}/diff")
            assert after_diff.json()["summary"]["suppressed_count"] == 0
            assert f_sqli_id in [item["id"] for item in after_diff.json()["new_findings"]]

            after_sarif = await client.get(f"/api/v1/agent-tasks/{curr_id}/export/sarif")
            after_res_by_rule = {
                r["ruleId"]: r for r in after_sarif.json()["runs"][0]["results"]
            }
            assert "suppressions" not in after_res_by_rule["shadowlens/sql-injection"]
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_patch_false_positive_baseline_creates_suppression_rule(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    engine, session_factory, app, owner, project = await _make_app_and_db(tmp_path, monkeypatch)
    t_id = str(uuid4())
    f_id = str(uuid4())
    try:
        async with session_factory() as db:
            db.add(
                AgentTask(
                    id=t_id,
                    project_id=project.id,
                    created_by=owner.id,
                    status=AgentTaskStatus.COMPLETED,
                )
            )
            db.add(
                AgentFinding(
                    id=f_id,
                    task_id=t_id,
                    vulnerability_type="xss",
                    severity="medium",
                    title="Escaped template",
                    file_path="app/view.py",
                    line_start=4,
                    code_snippet="return render_template('x.html', name=name)",
                )
            )
            await db.commit()

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.patch(
                f"/api/v1/agent-tasks/{t_id}/findings/{f_id}",
                json={
                    "status": "false_positive",
                    "apply_to_project_baseline": True,
                    "suppression_reason": "Auto-escaped by Jinja2",
                },
            )
            assert resp.status_code == 200, resp.text
            body = resp.json()
            assert body["suppressed"] is True
            assert body["suppression_rule"]["status"] == "false_positive"
            assert body["finding_metadata"]["suppression"]["active"] is True
            stored = list_suppressions(project.id, active_only=True)
            assert len(stored) == 1
            assert stored[0]["fingerprint"] == body["fingerprint"]
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_pr_review_honors_live_suppressions_and_auto_baseline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from app.services import outbound_notify

    monkeypatch.setattr(
        outbound_notify.socket,
        "getaddrinfo",
        lambda host, port, type=0: [(2, 1, 6, "", ("140.82.121.6", port))],
    )
    engine, session_factory, app, owner, project = await _make_app_and_db(tmp_path, monkeypatch)
    t0 = datetime(2026, 4, 1, 9, 0, tzinfo=UTC)
    base_id = str(uuid4())
    curr_id = str(uuid4())
    try:
        async with session_factory() as db:
            db.add_all(
                [
                    AgentTask(
                        id=base_id,
                        project_id=project.id,
                        created_by=owner.id,
                        status=AgentTaskStatus.COMPLETED,
                        created_at=t0,
                    ),
                    AgentTask(
                        id=curr_id,
                        project_id=project.id,
                        created_by=owner.id,
                        status=AgentTaskStatus.COMPLETED,
                        created_at=t0 + timedelta(minutes=5),
                    ),
                    AgentFinding(
                        id=str(uuid4()),
                        task_id=base_id,
                        vulnerability_type="ssrf",
                        severity="high",
                        title="Pre-existing SSRF",
                        file_path="app/net.py",
                        line_start=10,
                        code_snippet="requests.get(url)",
                    ),
                    AgentFinding(
                        id=str(uuid4()),
                        task_id=curr_id,
                        vulnerability_type="ssrf",
                        severity="high",
                        title="Pre-existing SSRF",
                        file_path="app/net.py",
                        line_start=15,
                        code_snippet="requests.get(url)",
                    ),
                    AgentFinding(
                        id=str(uuid4()),
                        task_id=curr_id,
                        vulnerability_type="sql_injection",
                        severity="critical",
                        title="Suppressed SQLi",
                        file_path="app/db.py",
                        line_start=20,
                        code_snippet="cursor.execute(raw)",
                    ),
                    AgentFinding(
                        id=str(uuid4()),
                        task_id=curr_id,
                        vulnerability_type="command_injection",
                        severity="high",
                        title="New CmdInj",
                        file_path="app/exec.py",
                        line_start=7,
                        code_snippet="os.system(cmd)",
                    ),
                ]
            )
            await db.commit()

        suppressed_fp = compute_finding_fingerprint(
            {
                "file_path": "app/db.py",
                "vulnerability_type": "sql_injection",
                "code_snippet": "cursor.execute(raw)",
                "title": "Suppressed SQLi",
            }
        )
        upsert_suppression(
            project.id,
            fingerprint=suppressed_fp,
            status="accepted_risk",
            reason="Known internal script",
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # only_new=True auto-loads baseline from latest prior completed task + live suppressions.
            resp = await client.post(
                f"/api/v1/agent-tasks/{curr_id}/pr-review",
                json={
                    "provider": "github",
                    "repo": "org/repo",
                    "pr_number": 9,
                    "dry_run": True,
                    "only_new": True,
                },
            )
            assert resp.status_code == 200, resp.text
            body = resp.json()
            assert "suppressed filtered: `1`" in body["summary_markdown"]
            assert "baseline filtered: `1`" in body["summary_markdown"]
            assert body["inline_comments_count"] == 1
            assert "New CmdInj" in body["requests"][0]["json"]["comments"][0]["body"]

            # only_new=False skips baseline filtering but still honors live suppressions.
            resp_all = await client.post(
                f"/api/v1/agent-tasks/{curr_id}/pr-review",
                json={
                    "provider": "github",
                    "repo": "org/repo",
                    "pr_number": 9,
                    "dry_run": True,
                    "only_new": False,
                },
            )
            assert resp_all.status_code == 200, resp_all.text
            body_all = resp_all.json()
            assert "suppressed filtered: `1`" in body_all["summary_markdown"]
            assert "baseline filtered: `0`" in body_all["summary_markdown"]
            assert body_all["inline_comments_count"] == 2
    finally:
        await engine.dispose()


def test_sarif_export_backward_compat_and_redacted_suppression():
    task = SimpleNamespace(id="t-sarif")
    token = "sk-" + "projSecretSuppressionToken987654"
    item = {
        "id": "f1",
        "vulnerability_type": "blocking_in_async",
        "severity": "medium",
        "title": "Blocking call",
        "file_path": "api.py",
        "line_start": 10,
        "code_snippet": "time.sleep(5)",
    }
    doc_default = export_task_sarif(task, [item], kind="agent")
    res_default = doc_default["runs"][0]["results"][0]
    assert res_default["properties"]["issue_domain"] == "performance"
    assert "suppressions" not in res_default

    fp = res_default["partialFingerprints"]["primaryLocationLineHash"]
    doc_supp = export_task_sarif(
        task,
        [item],
        kind="agent",
        suppressed_map={fp: {"status": "wont_fix", "reason": f"Temp skip {token}"}},
    )
    res_supp = doc_supp["runs"][0]["results"][0]
    assert res_supp["suppressions"][0]["kind"] == "external"
    assert res_supp["suppressions"][0]["status"] == "accepted"
    assert token not in json.dumps(doc_supp)


@pytest.mark.asyncio
async def test_persistence_suppression_annotation_nonfatal_alerts_and_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    engine, session_factory, _app, owner, project = await _make_app_and_db(tmp_path, monkeypatch)
    t0 = datetime(2026, 5, 1, 8, 0, tzinfo=UTC)
    prior_id = str(uuid4())
    task_id = str(uuid4())
    failed_id = str(uuid4())
    try:
        async with session_factory() as db:
            db.add_all(
                [
                    AgentTask(
                        id=prior_id,
                        project_id=project.id,
                        created_by=owner.id,
                        name="Prior Task",
                        status=AgentTaskStatus.COMPLETED,
                        created_at=t0,
                        audit_plan={"audit_domain": "all"},
                    ),
                    AgentFinding(
                        id=str(uuid4()),
                        task_id=prior_id,
                        vulnerability_type="sql_injection",
                        severity="high",
                        title="Known SQLi",
                        file_path="app/db.py",
                        line_start=12,
                        code_snippet="cursor.execute(old_q)",
                        finding_metadata={"issue_domain": "security"},
                    ),
                    AgentTask(
                        id=task_id,
                        project_id=project.id,
                        created_by=owner.id,
                        name="Current Task",
                        status=AgentTaskStatus.RUNNING,
                        created_at=t0 + timedelta(minutes=5),
                        audit_plan={"audit_domain": "all"},
                    ),
                    AgentTask(
                        id=failed_id,
                        project_id=project.id,
                        created_by=owner.id,
                        name="Failed Task",
                        status=AgentTaskStatus.RUNNING,
                        created_at=t0 + timedelta(minutes=10),
                        audit_plan={"audit_domain": "quality"},
                    ),
                ]
            )
            await db.commit()

        suppressed_fp = compute_finding_fingerprint(
            {
                "file_path": "app/sup.py",
                "vulnerability_type": "xss",
                "code_snippet": "render(raw)",
                "title": "Suppressed XSS",
            }
        )
        upsert_suppression(
            project.id,
            fingerprint=suppressed_fp,
            status="accepted_risk",
            reason="Mitigated by CSP",
        )

        cand_known = CandidateFinding(
            finding_id="c-known",
            author_agent_id="hunter-1",
            title="Known SQLi",
            vulnerability_type="sql_injection",
            severity="high",
            summary="Known SQLi",
            file_path="app/db.py",
            line_start=12,
            line_end=12,
            evidence_chain=[
                EvidenceStep(
                    step=1,
                    role="sink",
                    file_path="app/db.py",
                    line_start=12,
                    line_end=12,
                    code_snippet="cursor.execute(old_q)",
                    explanation="Direct execute",
                )
            ],
            critic_verdict=CriticVerdict.ACCEPTED,
            verification_tier=VerificationTier.TIER_C_STATIC,
        )
        cand_suppressed = CandidateFinding(
            finding_id="c-sup",
            author_agent_id="hunter-1",
            title="Suppressed XSS",
            vulnerability_type="xss",
            severity="critical",
            summary="Suppressed XSS",
            file_path="app/sup.py",
            line_start=5,
            line_end=5,
            evidence_chain=[
                EvidenceStep(
                    step=1,
                    role="sink",
                    file_path="app/sup.py",
                    line_start=5,
                    line_end=5,
                    code_snippet="render(raw)",
                    explanation="Raw HTML",
                )
            ],
            critic_verdict=CriticVerdict.ACCEPTED,
            verification_tier=VerificationTier.TIER_C_STATIC,
        )
        cand_new_perf = CandidateFinding(
            finding_id="c-perf",
            author_agent_id="hunter-1",
            title="N+1 Query",
            vulnerability_type="n_plus_one",
            severity="medium",
            summary="DB query inside loop",
            file_path="app/perf.py",
            line_start=18,
            line_end=18,
            evidence_chain=[
                EvidenceStep(
                    step=1,
                    role="sink",
                    file_path="app/perf.py",
                    line_start=18,
                    line_end=18,
                    code_snippet="for x in xs: query(x)",
                    explanation="Loop query",
                )
            ],
            critic_verdict=CriticVerdict.ACCEPTED,
            verification_tier=VerificationTier.TIER_C_STATIC,
            issue_domain="performance",
        )

        dispatched: list[tuple[str, str, dict]] = []

        async def _raising_dispatch(proj_id: str, summary: dict, *, event: str = "audit_completed"):
            dispatched.append((proj_id, event, dict(summary)))
            raise RuntimeError("webhook network down")

        snap_done = AuditPipelineResult(
            task_id=task_id,
            phase="reporting",
            status="completed",
            repo_stats={"total_files": 3},
            blackboard_notes={},
            slices=[],
            signals=[],
            findings=[cand_known, cand_suppressed, cand_new_perf],
            agent_nodes=[],
            coverage=AuditCoverage(),
            usage=AuditUsage(),
            warnings=[],
        )
        with patch(
            "app.services.outbound_notify.dispatch_task_alerts",
            side_effect=_raising_dispatch,
        ):
            await persistence.sync_pipeline_state(session_factory, task_id, snap_done)

        # Failed task emits audit_failed non-fatally.
        snap_fail = AuditPipelineResult(
            task_id=failed_id,
            phase="hunting",
            status="failed",
            error="boom",
            repo_stats={"total_files": 1},
            blackboard_notes={},
            slices=[],
            signals=[],
            findings=[],
            agent_nodes=[],
            coverage=AuditCoverage(),
            usage=AuditUsage(),
            warnings=[],
        )
        with patch(
            "app.services.outbound_notify.dispatch_task_alerts",
            side_effect=_raising_dispatch,
        ):
            await persistence.sync_pipeline_state(session_factory, failed_id, snap_fail)

        assert len(dispatched) == 2
        assert dispatched[0][0] == project.id
        assert dispatched[0][1] == "audit_completed"
        assert dispatched[0][2]["audit_domain"] == "all"
        assert dispatched[0][2]["findings_count"] == 2
        assert dispatched[0][2]["active_findings_count"] == 2
        assert dispatched[0][2]["suppressed_count"] == 1
        assert dispatched[0][2]["critical_count"] == 0
        assert dispatched[0][2]["high_count"] == 1
        assert dispatched[0][2]["medium_count"] == 1
        assert dispatched[0][2]["new_findings_count"] == 1

        assert dispatched[1][1] == "audit_failed"
        assert dispatched[1][2]["audit_domain"] == "quality"

        async with session_factory() as db:
            db_task = await db.get(AgentTask, task_id)
            assert db_task.status == AgentTaskStatus.COMPLETED
            assert db_task.findings_count == 2
            assert db_task.critical_count == 0
            assert db_task.attack_surface_summary["suppressed_count"] == 1
            assert db_task.attack_surface_summary["active_findings_count"] == 2
            db_findings = list(
                (
                    await db.scalars(select(AgentFinding).where(AgentFinding.task_id == task_id))
                ).all()
            )
            assert len(db_findings) == 3  # Full audit trail kept!
            sup_row = next(f for f in db_findings if f.title == "Suppressed XSS")
            assert sup_row.finding_metadata["suppression"]["active"] is True
            assert sup_row.finding_metadata["suppression"]["reason"] == "Mitigated by CSP"

            report_json = persistence.build_json_report(db_task, project.name, db_findings)
            assert report_json["report_metadata"]["audit_domain"] == "all"
            assert report_json["report_metadata"]["suppressed_count"] == 1
            assert report_json["report_metadata"]["active_findings_count"] == 2
            assert report_json["report_metadata"]["by_domain"] == {
                "security": 1,
                "quality": 0,
                "performance": 1,
            }
            assert report_json["summary"]["suppressed_count"] == 1
            assert report_json["summary"]["active_findings_count"] == 2
            assert report_json["summary"]["by_domain"] == {
                "security": 1,
                "quality": 0,
                "performance": 1,
            }
            assert len(report_json["findings"]) == 2

            md_all = persistence.build_markdown_report(
                db_task, project.name, db_findings, locale="en"
            )
            assert md_all.startswith("# ShadowLens Full-Stack Audit Report — IntegrationRepo")
            assert "**Suppressed Findings**: `1`" in md_all
            assert "`security=1`, `quality=0`, `performance=1`" in md_all

            md_zh_all = persistence.build_markdown_report(
                db_task, project.name, db_findings, locale="zh"
            )
            assert md_zh_all.startswith("# ShadowLens 全维度审计报告 — IntegrationRepo")

        # Domain-specific report headers for quality & performance.
        for domain, expected_en, expected_zh in (
            ("quality", "Code Quality Audit Report", "代码质量审计报告"),
            ("performance", "Performance Audit Report", "性能审计报告"),
            ("security", "Security Audit Report", "安全审计报告"),
        ):
            stub_task = SimpleNamespace(
                id="stub",
                project_id=None,
                engine_version="v2",
                engine_mode="standard",
                target_files=None,
                status="completed",
                security_score=90.0,
                slices_completed=1,
                slices_total=1,
                signals_triaged=0,
                signals_total=0,
                error_message=None,
                audit_plan={"audit_domain": domain},
            )
            assert persistence.build_markdown_report(
                stub_task, "Demo", [], locale="en"
            ).startswith(f"# ShadowLens {expected_en} — Demo")
            assert persistence.build_markdown_report(
                stub_task, "Demo", [], locale="zh"
            ).startswith(f"# ShadowLens {expected_zh} — Demo")
    finally:
        await engine.dispose()


def test_recon_model_attaches_reachable_sca_only_for_security_domains(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    repo = tmp_path / "svc"
    repo.mkdir()
    (repo / "requirements.txt").write_text("requests==2.30.0\n", encoding="utf-8")
    (repo / "app.py").write_text(
        "import requests\ndef go(u):\n    return requests.get(u)\n",
        encoding="utf-8",
    )

    calls: list[bool] = []
    fake_findings = [
        {
            "cve_id": f"CVE-2026-{idx:04d}",
            "ecosystem": "PyPI",
            "package": "requests",
            "installed_version": "2.30.0",
            "fixed_version": "2.31.0",
            "severity": "high",
            "reachability": "reachable_confirmed" if idx < 10 else "imported_only",
            "manifest_path": "requirements.txt",
            "import_sites": ["app.py:1"],
            "call_sites": ["app.py:3"],
        }
        for idx in range(20)
    ] + [
        {
            "cve_id": "CVE-2026-9999",
            "ecosystem": "PyPI",
            "package": "unused",
            "installed_version": "1.0.0",
            "fixed_version": "1.1.0",
            "severity": "low",
            "reachability": "unreachable_dependency",
            "manifest_path": "requirements.txt",
            "import_sites": [],
            "call_sites": [],
        }
    ]

    def _fake_sca(_root: Path, *, online_osv: bool = False):
        calls.append(online_osv)
        return {
            "summary": {
                "total_dependencies": 2,
                "total_vulnerabilities": 21,
                "reachable_confirmed": 10,
                "imported_only": 10,
                "unreachable_dependency": 1,
                "noise_reduction_pct": 4.8,
                "source_files_scanned": 1,
            },
            "findings": fake_findings,
        }

    monkeypatch.setattr("app.services.reachable_sca.analyze_reachable_sca", _fake_sca)

    sec_model = recon_model.build_recon_model(repo, audit_domain="security")
    assert calls == [False]
    assert "reachable_sca" in sec_model
    assert sec_model["reachable_sca"]["summary"]["reachable_confirmed"] == 10
    assert len(sec_model["reachable_sca"]["top_reachable_cves"]) == 15
    assert all(
        item["reachability"] in {"reachable_confirmed", "imported_only"}
        for item in sec_model["reachable_sca"]["top_reachable_cves"]
    )

    all_model = recon_model.build_recon_model(repo, audit_domain="all")
    assert calls == [False, False]
    assert "reachable_sca" in all_model

    qual_model = recon_model.build_recon_model(repo, audit_domain="quality")
    perf_model = recon_model.build_recon_model(repo, audit_domain="performance")
    assert calls == [False, False]
    assert "reachable_sca" not in qual_model
    assert "reachable_sca" not in perf_model

    # Non-fatal when analyze_reachable_sca raises.
    def _boom(_root: Path, *, online_osv: bool = False):
        raise RuntimeError("sca boom")

    monkeypatch.setattr("app.services.reachable_sca.analyze_reachable_sca", _boom)
    resilient = recon_model.build_recon_model(repo, audit_domain="security")
    assert "reachable_sca" not in resilient
    assert resilient["summary"]["files_indexed"] >= 1
