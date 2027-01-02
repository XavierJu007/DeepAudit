"""Wave 10 regression tests: active task listings & stats exclude soft-deleted projects.

Verifies that active task lists (`GET /agent-tasks/`, `GET /tasks/`), task stats
(`GET /tasks/stats`, `GET /tasks/usage-summary`), project task/issue stats
(`GET /projects/stats`), and benchmark comparison (`GET /benchmark-lab/compare`)
align with detail endpoints enforcing `allow_inactive=False`, while recycle-bin
endpoints (`/projects/deleted`, `/projects/{id}/restore`, `include_deleted=true`)
remain intact.
"""

from __future__ import annotations

import pytest

from app.core.security import create_access_token
from app.models import (
    AgentFinding,
    AgentTask,
    AuditIssue,
    AuditTask,
    Project,
    ProjectMember,
)


def _login(client, who: str) -> None:
    client.headers["Authorization"] = f"Bearer {create_access_token(who)}"


@pytest.fixture
async def mixed_active_deleted_env(rbac_sessions):
    """Seed active and soft-deleted projects owned by both owner and system_admin."""
    async with rbac_sessions() as db:
        db.add_all(
            [
                Project(
                    id="proj-active-owner",
                    owner_id="owner",
                    name="Active Owner Project",
                    source_type="zip",
                    is_active=True,
                ),
                Project(
                    id="proj-deleted-owner",
                    owner_id="owner",
                    name="Deleted Owner Project",
                    source_type="zip",
                    is_active=False,
                ),
                Project(
                    id="proj-active-sys",
                    owner_id="system_admin",
                    name="Active Admin Project",
                    source_type="zip",
                    is_active=True,
                ),
                Project(
                    id="proj-deleted-sys",
                    owner_id="system_admin",
                    name="Deleted Admin Project",
                    source_type="zip",
                    is_active=False,
                ),
            ]
        )
        await db.flush()

        for project_id in ("proj-active-owner", "proj-deleted-owner"):
            for role in ("admin", "member", "viewer"):
                db.add(
                    ProjectMember(
                        id=f"{project_id}-{role}",
                        project_id=project_id,
                        user_id=role,
                        role=role,
                    )
                )

        db.add_all(
            [
                AgentTask(
                    id="agent-active-owner",
                    project_id="proj-active-owner",
                    created_by="owner",
                    status="completed",
                    engine_version="v2",
                    quality_score=80.0,
                    tokens_used=1000,
                    tokens_prompt=800,
                    tokens_completion=200,
                    tokens_cached=400,
                    estimated_cost_usd=0.04,
                    audit_plan={"model": "active-owner-model"},
                ),
                AgentTask(
                    id="agent-deleted-owner",
                    project_id="proj-deleted-owner",
                    created_by="owner",
                    status="completed",
                    engine_version="v2",
                    quality_score=10.0,
                    tokens_used=9000,
                    tokens_prompt=8000,
                    tokens_completion=1000,
                    tokens_cached=0,
                    estimated_cost_usd=9.99,
                    audit_plan={"model": "deleted-owner-model"},
                ),
                AgentTask(
                    id="agent-active-sys",
                    project_id="proj-active-sys",
                    created_by="system_admin",
                    status="completed",
                    engine_version="v2",
                    quality_score=70.0,
                    tokens_used=200,
                    tokens_prompt=100,
                    tokens_completion=100,
                    tokens_cached=50,
                    estimated_cost_usd=0.01,
                    audit_plan={"model": "active-sys-model"},
                ),
                AgentTask(
                    id="agent-deleted-sys",
                    project_id="proj-deleted-sys",
                    created_by="system_admin",
                    status="completed",
                    engine_version="v2",
                    quality_score=5.0,
                    tokens_used=5000,
                    tokens_prompt=4000,
                    tokens_completion=1000,
                    tokens_cached=0,
                    estimated_cost_usd=5.0,
                    audit_plan={"model": "deleted-sys-model"},
                ),
                AuditTask(
                    id="audit-active-owner",
                    project_id="proj-active-owner",
                    created_by="owner",
                    status="completed",
                    task_type="zip",
                    quality_score=90.0,
                    tokens_used=500,
                    tokens_prompt=400,
                    tokens_completion=100,
                    tokens_cached=200,
                    estimated_cost_usd=0.02,
                ),
                AuditTask(
                    id="audit-deleted-owner",
                    project_id="proj-deleted-owner",
                    created_by="owner",
                    status="completed",
                    task_type="zip",
                    quality_score=10.0,
                    tokens_used=9000,
                    tokens_prompt=8000,
                    tokens_completion=1000,
                    tokens_cached=0,
                    estimated_cost_usd=9.99,
                ),
                AuditTask(
                    id="audit-active-sys",
                    project_id="proj-active-sys",
                    created_by="system_admin",
                    status="completed",
                    task_type="zip",
                    quality_score=70.0,
                    tokens_used=100,
                    tokens_prompt=60,
                    tokens_completion=40,
                    tokens_cached=30,
                    estimated_cost_usd=0.005,
                ),
                AuditTask(
                    id="audit-deleted-sys",
                    project_id="proj-deleted-sys",
                    created_by="system_admin",
                    status="completed",
                    task_type="zip",
                    quality_score=5.0,
                    tokens_used=5000,
                    tokens_prompt=4000,
                    tokens_completion=1000,
                    tokens_cached=0,
                    estimated_cost_usd=5.0,
                ),
            ]
        )
        await db.flush()

        db.add_all(
            [
                AgentFinding(
                    id="af-active-owner",
                    task_id="agent-active-owner",
                    vulnerability_type="sql_injection",
                    severity="high",
                    title="Active owner SQLi",
                ),
                AgentFinding(
                    id="af-deleted-owner",
                    task_id="agent-deleted-owner",
                    vulnerability_type="sql_injection",
                    severity="critical",
                    title="Deleted owner SQLi",
                ),
                AgentFinding(
                    id="af-active-sys",
                    task_id="agent-active-sys",
                    vulnerability_type="n_plus_one",
                    severity="medium",
                    title="Active admin perf",
                ),
                AgentFinding(
                    id="af-deleted-sys",
                    task_id="agent-deleted-sys",
                    vulnerability_type="xss",
                    severity="high",
                    title="Deleted admin XSS",
                ),
                AuditIssue(
                    id="ai-active-owner",
                    task_id="audit-active-owner",
                    file_path="app.py",
                    severity="medium",
                    issue_type="bug",
                ),
                AuditIssue(
                    id="ai-deleted-owner",
                    task_id="audit-deleted-owner",
                    file_path="dead.py",
                    severity="low",
                    issue_type="style",
                ),
                AuditIssue(
                    id="ai-active-sys",
                    task_id="audit-active-sys",
                    file_path="sys.py",
                    severity="medium",
                    issue_type="maintainability",
                ),
                AuditIssue(
                    id="ai-deleted-sys",
                    task_id="audit-deleted-sys",
                    file_path="trash.py",
                    severity="low",
                    issue_type="style",
                ),
            ]
        )
        await db.commit()


@pytest.mark.parametrize(
    "actor",
    ["system_admin", "owner", "admin", "member", "viewer", "outsider"],
)
async def test_active_task_lists_exclude_soft_deleted_projects_and_match_detail(
    actor: str,
    mixed_active_deleted_env,
    rbac_client,
) -> None:
    _login(rbac_client, actor)

    expected_by_scope: dict[str, set[str]] = {
        "all": {
            "system_admin": {"active-owner", "active-sys"},
            "owner": {"active-owner"},
            "admin": {"active-owner"},
            "member": {"active-owner"},
            "viewer": {"active-owner"},
            "outsider": set(),
        }[actor],
        "mine": {
            "system_admin": {"active-sys"},
            "owner": {"active-owner"},
            "admin": {"active-owner"},
            "member": {"active-owner"},
            "viewer": {"active-owner"},
            "outsider": set(),
        }[actor],
    }

    for scope, expected_suffixes in expected_by_scope.items():
        agent_resp = await rbac_client.get("/agent-tasks/", params={"scope": scope})
        assert agent_resp.status_code == 200
        agent_ids = {item["id"] for item in agent_resp.json()}
        assert agent_ids == {f"agent-{suffix}" for suffix in expected_suffixes}

        # Every task returned by the active list MUST open cleanly on its detail route.
        for task_id in agent_ids:
            detail = await rbac_client.get(f"/agent-tasks/{task_id}")
            assert detail.status_code == 200, (actor, scope, task_id, detail.text)

        legacy_resp = await rbac_client.get("/tasks/", params={"scope": scope})
        assert legacy_resp.status_code == 200
        legacy_ids = {item["id"] for item in legacy_resp.json()}
        assert legacy_ids == {f"audit-{suffix}" for suffix in expected_suffixes}

        for task_id in legacy_ids:
            detail = await rbac_client.get(f"/tasks/{task_id}")
            assert detail.status_code == 200, (actor, scope, task_id, detail.text)

    # Filtering explicitly by a soft-deleted project_id returns empty lists.
    for deleted_project_id in ("proj-deleted-owner", "proj-deleted-sys"):
        assert (
            await rbac_client.get("/agent-tasks/", params={"project_id": deleted_project_id})
        ).json() == []
        assert (
            await rbac_client.get("/tasks/", params={"project_id": deleted_project_id})
        ).json() == []

    # Direct detail reads for soft-deleted project tasks remain 403 for all roles.
    for task_id in ("agent-deleted-owner", "agent-deleted-sys"):
        resp = await rbac_client.get(f"/agent-tasks/{task_id}")
        assert resp.status_code == 403
        assert resp.json()["detail"] == "无权访问此任务"

    for task_id in ("audit-deleted-owner", "audit-deleted-sys"):
        resp = await rbac_client.get(f"/tasks/{task_id}")
        assert resp.status_code == 403


async def test_stats_usage_and_benchmark_compare_exclude_soft_deleted_projects(
    mixed_active_deleted_env,
    rbac_client,
) -> None:
    # 1. System admin sees both active projects' tasks/findings, never deleted ones.
    _login(rbac_client, "system_admin")

    task_stats = (await rbac_client.get("/tasks/stats")).json()["issues_by_type"]
    assert task_stats == {"security": 1, "bug": 1, "performance": 1, "maintainability": 1}

    usage = (await rbac_client.get("/tasks/usage-summary")).json()
    assert usage["task_count"] == 4
    assert usage["total_tokens"] == 1800
    assert usage["estimated_cost_usd"] == pytest.approx(0.075)

    proj_stats_all = (await rbac_client.get("/projects/stats", params={"scope": "all"})).json()
    assert proj_stats_all["total_projects"] == 4
    assert proj_stats_all["active_projects"] == 2
    assert proj_stats_all["total_tasks"] == 4
    assert proj_stats_all["completed_tasks"] == 4
    assert proj_stats_all["total_issues"] == 4
    assert proj_stats_all["avg_quality_score"] == pytest.approx(77.5)

    proj_stats_mine = (await rbac_client.get("/projects/stats", params={"scope": "mine"})).json()
    assert proj_stats_mine["total_projects"] == 2
    assert proj_stats_mine["active_projects"] == 1
    assert proj_stats_mine["total_tasks"] == 2
    assert proj_stats_mine["total_issues"] == 2
    assert proj_stats_mine["avg_quality_score"] == pytest.approx(70.0)

    compare = (await rbac_client.get("/benchmark-lab/compare")).json()
    assert compare["total_tasks_analyzed"] == 2
    assert {g["model"] for g in compare["groups"]} == {"active-owner-model", "active-sys-model"}
    assert (
        await rbac_client.get(
            "/benchmark-lab/compare", params={"project_id": "proj-deleted-owner"}
        )
    ).status_code == 403

    # 2. Owner sees only proj-active-owner tasks/findings; recycle-bin project count stays intact.
    _login(rbac_client, "owner")

    assert (await rbac_client.get("/tasks/stats")).json()["issues_by_type"] == {
        "security": 1,
        "bug": 1,
    }
    owner_usage = (await rbac_client.get("/tasks/usage-summary")).json()
    assert owner_usage["task_count"] == 2
    assert owner_usage["total_tokens"] == 1500
    assert owner_usage["estimated_cost_usd"] == pytest.approx(0.06)

    owner_proj_stats = (await rbac_client.get("/projects/stats")).json()
    assert owner_proj_stats["total_projects"] == 2
    assert owner_proj_stats["active_projects"] == 1
    assert owner_proj_stats["total_tasks"] == 2
    assert owner_proj_stats["total_issues"] == 2
    assert owner_proj_stats["avg_quality_score"] == pytest.approx(85.0)

    owner_compare = (await rbac_client.get("/benchmark-lab/compare")).json()
    assert owner_compare["total_tasks_analyzed"] == 1
    assert [g["model"] for g in owner_compare["groups"]] == ["active-owner-model"]

    # 3. Member sees only proj-active-owner tasks/findings.
    _login(rbac_client, "member")

    assert (await rbac_client.get("/tasks/stats")).json()["issues_by_type"] == {
        "security": 1,
        "bug": 1,
    }
    member_usage = (await rbac_client.get("/tasks/usage-summary")).json()
    assert member_usage["task_count"] == 2
    assert member_usage["total_tokens"] == 1500

    member_proj_stats = (await rbac_client.get("/projects/stats")).json()
    assert member_proj_stats["total_projects"] == 1
    assert member_proj_stats["active_projects"] == 1
    assert member_proj_stats["total_tasks"] == 2
    assert member_proj_stats["total_issues"] == 2

    member_compare = (await rbac_client.get("/benchmark-lab/compare")).json()
    assert member_compare["total_tasks_analyzed"] == 1
    assert [g["model"] for g in member_compare["groups"]] == ["active-owner-model"]


async def test_recycle_bin_restore_and_soft_delete_keep_task_lists_synchronized(
    mixed_active_deleted_env,
    rbac_client,
) -> None:
    _login(rbac_client, "owner")

    # Recycle-bin listing remains unaffected for owner.
    deleted_projects = (await rbac_client.get("/projects/deleted")).json()
    assert [p["id"] for p in deleted_projects] == ["proj-deleted-owner"]

    # Restoring the project makes its tasks visible AND accessible on detail routes again.
    restore_resp = await rbac_client.post("/projects/proj-deleted-owner/restore")
    assert restore_resp.status_code == 200

    assert {item["id"] for item in (await rbac_client.get("/agent-tasks/")).json()} == {
        "agent-active-owner",
        "agent-deleted-owner",
    }
    assert {item["id"] for item in (await rbac_client.get("/tasks/")).json()} == {
        "audit-active-owner",
        "audit-deleted-owner",
    }
    assert (await rbac_client.get("/agent-tasks/agent-deleted-owner")).status_code == 200
    assert (await rbac_client.get("/tasks/audit-deleted-owner")).status_code == 200

    # Soft-deleting again hides the tasks from owner, member, and system_admin immediately.
    del_resp = await rbac_client.delete("/projects/proj-deleted-owner")
    assert del_resp.status_code == 200

    for who, expected_agent_ids in (
        ("owner", {"agent-active-owner"}),
        ("member", {"agent-active-owner"}),
        ("system_admin", {"agent-active-owner", "agent-active-sys"}),
    ):
        _login(rbac_client, who)
        assert {item["id"] for item in (await rbac_client.get("/agent-tasks/")).json()} == (
            expected_agent_ids
        )
        assert (await rbac_client.get("/agent-tasks/agent-deleted-owner")).status_code == 403
