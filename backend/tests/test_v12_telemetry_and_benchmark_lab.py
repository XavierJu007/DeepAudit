"""Tests for Wave 12C Telemetry Heatmap & Dual-Mode Benchmark Lab APIs."""

from __future__ import annotations

import asyncio
import json
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from app.api import deps
from app.api.v1.api import api_router
from app.core.security import create_access_token
from app.db.session import get_db
from app.models.agent_task import (
    AgentEvent,
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    AgentTreeNode,
    AuditSlice,
    CriticVerdict,
    VerificationTier,
)
from app.models.project import Project, ProjectMember
from app.services.audit_engine import benchmark_lab


def _auth_headers(user_id: str) -> dict[str, str]:
    token = create_access_token(user_id, token_version=0)
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
async def v12_api_client(rbac_sessions, mock_settings, tmp_path, monkeypatch):
    """FastAPI test client mounted at /api/v1 with isolated DB and benchmark store."""
    store_path = tmp_path / "benchmark_lab_runs.json"
    monkeypatch.setenv("SHADOWLENS_BENCHMARK_LAB_STORE", str(store_path))
    monkeypatch.setattr(deps, "settings", mock_settings)

    app = FastAPI()
    app.include_router(api_router, prefix="/api/v1")

    async def override_get_db():
        async with rbac_sessions() as db:
            yield db

    app.dependency_overrides[get_db] = override_get_db
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client, rbac_sessions, store_path, app


async def _seed_projects_and_tasks(sessions) -> dict[str, str]:
    """Seed two projects (proj-a shared with viewer, proj-b private to outsider) and rich tasks."""
    now = datetime.now(UTC)
    async with sessions() as db:
        proj_a = Project(
            id="proj-a",
            name="Project Alpha",
            owner_id="owner",
            source_type="zip",
        )
        proj_b = Project(
            id="proj-b",
            name="Project Beta Private",
            owner_id="outsider",
            source_type="zip",
        )
        db.add_all([proj_a, proj_b])
        db.add(
            ProjectMember(
                id="pm-viewer-a",
                project_id="proj-a",
                user_id="viewer",
                role="viewer",
            )
        )

        # Task 1: rich telemetry task in proj-a (gpt-5 / OWASP-Strict / deep / deep_joern)
        task_1 = AgentTask(
            id="task-telemetry-1",
            project_id="proj-a",
            name="Deep Audit Run 1",
            status=AgentTaskStatus.COMPLETED,
            engine_version="v2",
            engine_mode="deep_joern",
            audit_profile="deep",
            tokens_used=20000,
            tokens_prompt=15000,
            tokens_completion=5000,
            tokens_cached=6000,
            findings_count=3,
            findings_rejected_fp=1,
            provenance={
                "model": "gpt-5",
                "prompt_template_name": "OWASP-Strict",
            },
            audit_plan={
                "active_duration_ms": 42000,
                "prompt_template_name": "OWASP-Strict",
            },
            repo_stats={
                "memory_cache_hits": 12,
                "memory_reused_files": 4,
                "slices_skipped_memory": 2,
            },
            started_at=now - timedelta(seconds=60),
            completed_at=now - timedelta(seconds=18),
            created_at=now - timedelta(minutes=10),
            created_by="owner",
        )

        # Task 2: second run in same comparison group (proj-a, partial status)
        task_2 = AgentTask(
            id="task-compare-2",
            project_id="proj-a",
            name="Deep Audit Run 2",
            status=AgentTaskStatus.PARTIAL,
            engine_version="v2",
            engine_mode="deep_joern",
            audit_profile="deep",
            tokens_used=10000,
            tokens_prompt=8000,
            tokens_completion=2000,
            tokens_cached=2000,
            findings_count=2,
            findings_rejected_fp=1,
            provenance={
                "model": "gpt-5",
                "prompt_template_name": "OWASP-Strict",
            },
            audit_plan={"active_duration_ms": 18000},
            repo_stats={"slices_skipped_memory": 1},
            created_at=now - timedelta(minutes=8),
            created_by="owner",
        )

        # Task 3: different model/profile in proj-a with secret inside llm_config
        task_3 = AgentTask(
            id="task-compare-3",
            project_id="proj-a",
            name="Standard Audit Run 3",
            status=AgentTaskStatus.COMPLETED,
            engine_version="v2",
            engine_mode="standard",
            audit_profile="standard",
            tokens_used=6000,
            tokens_prompt=4500,
            tokens_completion=1500,
            tokens_cached=1500,
            findings_count=1,
            findings_rejected_fp=0,
            llm_config={
                "model": "qwen3-coder",
                "api_key": "sk-super-secret-value-9999999999",
            },
            audit_plan={"active_duration_ms": 12000},
            created_at=now - timedelta(minutes=6),
            created_by="owner",
        )

        # Task 4: empty/zero-finding task in proj-a (tests null tokens_per_active_finding)
        task_empty = AgentTask(
            id="task-empty-1",
            project_id="proj-a",
            name="Clean Audit",
            status=AgentTaskStatus.COMPLETED,
            engine_version="v2",
            engine_mode="standard",
            audit_profile="quick",
            tokens_used=0,
            tokens_prompt=0,
            tokens_completion=0,
            tokens_cached=0,
            findings_count=0,
            findings_rejected_fp=0,
            provenance={"model": "qwen3-coder"},
            created_at=now - timedelta(minutes=5),
            created_by="owner",
        )

        # Task 5: private task in proj-b owned by outsider
        task_private = AgentTask(
            id="task-private-b",
            project_id="proj-b",
            name="Private Outsider Audit",
            status=AgentTaskStatus.COMPLETED,
            engine_version="v2",
            engine_mode="standard",
            audit_profile="standard",
            tokens_used=9000,
            findings_count=1,
            provenance={
                "model": "secret-private-model",
                "prompt_template_name": "Private-Prompt",
            },
            audit_plan={"active_duration_ms": 9500},
            created_at=now - timedelta(minutes=2),
            created_by="outsider",
        )

        db.add_all([task_1, task_2, task_3, task_empty, task_private])

        # Slices for task_1
        sl_heavy = AuditSlice(
            id="sl-heavy",
            task_id="task-telemetry-1",
            slice_key="slice-auth-core",
            slice_type="module",
            title="Auth Controller /Users/alice/secret-repo/auth.py",
            priority="P0",
            status="completed",
            assigned_agent_id="hunter-1",
            findings_count=2,
            duration_ms=18000,
        )
        sl_mem_status = AuditSlice(
            id="sl-mem-status",
            task_id="task-telemetry-1",
            slice_key="slice-billing-status",
            slice_type="module",
            title="Billing (skipped_memory)",
            priority="P1",
            status="skipped_memory",
            findings_count=1,
            duration_ms=0,
        )
        sl_mem_agent = AuditSlice(
            id="sl-mem-agent",
            task_id="task-telemetry-1",
            slice_key="slice-orders-wave12a",
            slice_type="module",
            title="Orders (Wave 12A reused)",
            priority="P1",
            status="completed",
            assigned_agent_id="project-security-memory",
            findings_count=1,
            duration_ms=0,
        )
        sl_mem_event = AuditSlice(
            id="sl-mem-event",
            task_id="task-telemetry-1",
            slice_key="slice-users-event",
            slice_type="module",
            title="Users (event marker) sk_live_secret1234567890abcdef",
            priority="P2",
            status="completed",
            findings_count=0,
            duration_ms=0,
        )
        db.add_all([sl_heavy, sl_mem_status, sl_mem_agent, sl_mem_event])

        # Tree nodes for task_1
        db.add_all(
            [
                AgentTreeNode(
                    id="node-orch",
                    task_id="task-telemetry-1",
                    agent_id="orchestrator",
                    agent_name="Audit orchestrator",
                    agent_type="orchestrator",
                    role="orchestrator",
                    status="completed",
                    tokens_used=0,
                    duration_ms=42000,
                ),
                AgentTreeNode(
                    id="node-arch",
                    task_id="task-telemetry-1",
                    agent_id="architect-1",
                    agent_name="Architect",
                    agent_type="architect",
                    role="architect",
                    status="completed",
                    tokens_used=4000,
                    duration_ms=5000,
                    checkpoint_state={
                        "tokens_prompt": 3000,
                        "tokens_completion": 1000,
                        "tokens_cached": 1200,
                    },
                ),
                AgentTreeNode(
                    id="node-hunter-1",
                    task_id="task-telemetry-1",
                    agent_id="hunter-1",
                    agent_name="Hunter Auth",
                    agent_type="hunter",
                    role="hunter",
                    slice_id="sl-heavy",
                    status="completed",
                    tokens_used=10000,
                    duration_ms=18000,
                ),
                AgentTreeNode(
                    id="node-critic-1",
                    task_id="task-telemetry-1",
                    agent_id="critic-1",
                    agent_name="Critic",
                    agent_type="critic",
                    role="critic",
                    status="completed",
                    tokens_used=3500,
                    duration_ms=6000,
                ),
                AgentTreeNode(
                    id="node-verifier-1",
                    task_id="task-telemetry-1",
                    agent_id="verifier-1",
                    agent_name="Verifier",
                    agent_type="verifier",
                    role="verifier",
                    status="completed",
                    tokens_used=2500,
                    duration_ms=8000,
                ),
            ]
        )

        # Findings for task_1, task_2, task_3, task_private
        db.add_all(
            [
                AgentFinding(
                    id="f-t1-1",
                    task_id="task-telemetry-1",
                    slice_id="sl-heavy",
                    vulnerability_type="sql_injection",
                    severity="high",
                    title="SQLi in auth",
                    critic_verdict=CriticVerdict.ACCEPTED,
                    verification_tier=VerificationTier.TIER_A_POC,
                    is_verified=True,
                ),
                AgentFinding(
                    id="f-t1-2",
                    task_id="task-telemetry-1",
                    slice_id="sl-heavy",
                    vulnerability_type="idor",
                    severity="medium",
                    title="IDOR in orders",
                    critic_verdict=CriticVerdict.DOWNGRADED,
                    verification_tier=VerificationTier.TIER_C_STATIC,
                    is_verified=False,
                ),
                AgentFinding(
                    id="f-t1-3",
                    task_id="task-telemetry-1",
                    slice_id="sl-heavy",
                    vulnerability_type="xss",
                    severity="low",
                    title="Rejected FP",
                    critic_verdict=CriticVerdict.REJECTED_FP,
                    verification_tier=VerificationTier.UNVERIFIED,
                    is_verified=False,
                ),
                AgentFinding(
                    id="f-t2-1",
                    task_id="task-compare-2",
                    vulnerability_type="command_injection",
                    severity="critical",
                    title="Cmd injection",
                    critic_verdict=CriticVerdict.ACCEPTED,
                    verification_tier=VerificationTier.TIER_B_SCRIPT,
                    is_verified=True,
                ),
                AgentFinding(
                    id="f-t2-2",
                    task_id="task-compare-2",
                    vulnerability_type="ssrf",
                    severity="medium",
                    title="Rejected FP 2",
                    critic_verdict=CriticVerdict.REJECTED_FP,
                    verification_tier=VerificationTier.UNVERIFIED,
                    is_verified=False,
                ),
                AgentFinding(
                    id="f-t3-1",
                    task_id="task-compare-3",
                    vulnerability_type="path_traversal",
                    severity="high",
                    title="Path traversal",
                    critic_verdict=CriticVerdict.ACCEPTED,
                    verification_tier=VerificationTier.TIER_A_POC,
                    is_verified=True,
                ),
                AgentFinding(
                    id="f-priv-1",
                    task_id="task-private-b",
                    vulnerability_type="sql_injection",
                    severity="critical",
                    title="Private finding",
                    critic_verdict=CriticVerdict.ACCEPTED,
                    verification_tier=VerificationTier.TIER_A_POC,
                    is_verified=True,
                ),
            ]
        )

        # Events for task_1: phase spans + Wave 12A slice_update + 20 sandbox_exec calls + 3 read_file calls
        t_base = now - timedelta(seconds=60)
        events: list[AgentEvent] = [
            AgentEvent(
                id="ev-p-base",
                task_id="task-telemetry-1",
                event_type="phase_start",
                phase="baseline",
                message="baseline",
                sequence=1,
                created_at=t_base,
            ),
            AgentEvent(
                id="ev-p-arch",
                task_id="task-telemetry-1",
                event_type="phase_start",
                phase="architect",
                message="architect",
                sequence=2,
                created_at=t_base + timedelta(milliseconds=2500),
            ),
            AgentEvent(
                id="ev-p-rep",
                task_id="task-telemetry-1",
                event_type="phase_start",
                phase="reporting",
                message="reporting",
                sequence=3,
                created_at=t_base + timedelta(seconds=40),
            ),
            AgentEvent(
                id="ev-p-done",
                task_id="task-telemetry-1",
                event_type="task_complete",
                phase="reporting",
                message="completed",
                sequence=4,
                created_at=t_base + timedelta(seconds=41, milliseconds=200),
            ),
            AgentEvent(
                id="ev-mem-slice",
                task_id="task-telemetry-1",
                event_type="slice_update",
                phase="hunting",
                message="Users (event marker)",
                payload={
                    "slice_id": "slice-users-event",
                    "memory_reused": True,
                    "summary": "Reused verified slice findings from project security memory.",
                },
                sequence=5,
                created_at=t_base + timedelta(seconds=10),
            ),
        ]

        seq = 10
        for idx in range(1, 21):
            call_id = f"call-sb-{idx}"
            dur = idx * 100  # 100..2000 -> avg=1050.0, p95=1900, max=2000
            is_timeout = idx in (19, 20)
            is_plain_error = idx == 18
            events.append(
                AgentEvent(
                    id=f"ev-sb-call-{idx}",
                    task_id="task-telemetry-1",
                    event_type="tool_call",
                    phase="verification",
                    tool_name="sandbox_exec",
                    payload={"call_id": call_id, "tool_name": "sandbox_exec"},
                    sequence=seq,
                    created_at=t_base + timedelta(seconds=20, milliseconds=idx * 10),
                )
            )
            seq += 1
            events.append(
                AgentEvent(
                    id=f"ev-sb-res-{idx}",
                    task_id="task-telemetry-1",
                    event_type="tool_result",
                    phase="verification",
                    tool_name="sandbox_exec",
                    tool_duration_ms=dur,
                    tool_output=(
                        json.dumps({"error": "timeout", "timed_out": True})
                        if is_timeout
                        else ("exit_code=1" if is_plain_error else "ok")
                    ),
                    payload={
                        "call_id": call_id,
                        "tool_name": "sandbox_exec",
                        "duration_ms": dur,
                        "is_error": is_timeout or is_plain_error,
                    },
                    sequence=seq,
                    created_at=t_base + timedelta(seconds=20, milliseconds=idx * 10 + 5),
                )
            )
            seq += 1

        # 3 normal read_file calls whose code output mentions "timeout=30" (must NOT count as timeouts)
        for idx, dur in enumerate((25, 40, 55), start=1):
            events.append(
                AgentEvent(
                    id=f"ev-rf-{idx}",
                    task_id="task-telemetry-1",
                    event_type="tool_result",
                    phase="hunting",
                    tool_name="read_file",
                    tool_duration_ms=dur,
                    tool_output="httpx.get(url, timeout=30) # /Users/bob/app.py unix:///var/run/docker.sock",
                    payload={"tool_name": "read_file", "duration_ms": dur, "is_error": False},
                    sequence=seq,
                    created_at=t_base + timedelta(seconds=12, milliseconds=idx * 10),
                )
            )
            seq += 1

        db.add_all(events)
        await db.commit()

    return {
        "task_1": "task-telemetry-1",
        "task_empty": "task-empty-1",
        "task_private": "task-private-b",
    }


async def test_routes_registered_without_collisions(v12_api_client):
    _client, _sessions, _store, app = v12_api_client
    paths = {route.path for route in app.routes}
    assert "/api/v1/agent-tasks/{task_id}/telemetry-heatmap" in paths
    assert "/api/v1/benchmark-lab/runs" in paths
    assert "/api/v1/benchmark-lab/run-offline" in paths
    assert "/api/v1/benchmark-lab/compare" in paths
    # Existing agent-tasks routes remain intact
    assert "/api/v1/agent-tasks/{task_id}" in paths
    assert "/api/v1/agent-tasks/{task_id}/summary" in paths


async def test_telemetry_heatmap_rbac_and_not_found(v12_api_client):
    client, sessions, _store, _app = v12_api_client
    ids = await _seed_projects_and_tasks(sessions)

    # Unauthenticated -> 401
    r_unauth = await client.get(f"/api/v1/agent-tasks/{ids['task_1']}/telemetry-heatmap")
    assert r_unauth.status_code == 401

    # Non-existent task -> 404
    r_missing = await client.get(
        "/api/v1/agent-tasks/does-not-exist/telemetry-heatmap",
        headers=_auth_headers("owner"),
    )
    assert r_missing.status_code == 404

    # Outsider lacks ProjectPermission.VIEW -> 403
    r_outsider = await client.get(
        f"/api/v1/agent-tasks/{ids['task_1']}/telemetry-heatmap",
        headers=_auth_headers("outsider"),
    )
    assert r_outsider.status_code == 403

    # Viewer has ProjectPermission.VIEW -> 200
    r_viewer = await client.get(
        f"/api/v1/agent-tasks/{ids['task_1']}/telemetry-heatmap",
        headers=_auth_headers("viewer"),
    )
    assert r_viewer.status_code == 200

    # Owner and system_admin -> 200
    for actor in ("owner", "system_admin"):
        resp = await client.get(
            f"/api/v1/agent-tasks/{ids['task_1']}/telemetry-heatmap",
            headers=_auth_headers(actor),
        )
        assert resp.status_code == 200


async def test_telemetry_heatmap_metrics_percentiles_memory_and_sanitization(v12_api_client):
    client, sessions, _store, _app = v12_api_client
    ids = await _seed_projects_and_tasks(sessions)

    resp = await client.get(
        f"/api/v1/agent-tasks/{ids['task_1']}/telemetry-heatmap",
        headers=_auth_headers("viewer"),
    )
    assert resp.status_code == 200
    data = resp.json()

    assert data["task_id"] == ids["task_1"]
    assert data["status"] == "completed"
    assert data["duration_ms"] == 42000
    assert data["tokens_used"] == 20000
    assert data["tokens_prompt"] == 15000
    assert data["tokens_completion"] == 5000
    assert data["tokens_cached"] == 6000

    # Stage breakdown: includes event-derived baseline & reporting + node-derived stages, excludes orchestrator
    stages = {row["stage"]: row for row in data["stage_breakdown"]}
    assert "orchestrator" not in stages
    assert stages["baseline"]["duration_ms"] == 2500
    assert stages["reporting"]["duration_ms"] == 1200
    assert stages["architect"]["tokens_total"] == 4000
    assert stages["architect"]["tokens_prompt"] == 3000
    assert stages["architect"]["tokens_completion"] == 1000
    assert stages["architect"]["tokens_cached"] == 1200
    assert stages["hunting"]["tokens_total"] == 10000
    assert stages["hunting"]["tokens_prompt"] == 7500
    assert stages["hunting"]["tokens_completion"] == 2500
    assert stages["hunting"]["tokens_cached"] == 3000
    assert stages["critic"]["tokens_total"] == 3500
    assert stages["verification"]["tokens_total"] == 2500

    # Role breakdown sorted by tokens_total desc; orchestrator excluded when worker nodes exist
    roles = data["role_breakdown"]
    assert [r["role"] for r in roles] == ["hunter", "architect", "critic", "verifier"]
    assert all(r["node_count"] == 1 for r in roles)

    # Slice heatmap: sorted by token burn & duration desc; detects all 3 Wave 12A memory reuse forms
    slices = data["slice_heatmap"]
    assert slices[0]["slice_key"] == "slice-auth-core"
    assert slices[0]["tokens_total"] == 10000
    assert slices[0]["duration_ms"] == 18000
    assert slices[0]["reused_memory"] is False
    by_key = {row["slice_key"]: row for row in slices}
    assert by_key["slice-billing-status"]["reused_memory"] is True
    assert by_key["slice-orders-wave12a"]["reused_memory"] is True
    assert by_key["slice-users-event"]["reused_memory"] is True

    # Slow tools: sorted by p95_ms desc; paired tool_call+tool_result not double counted; no false timeouts
    tools = {row["tool_name"]: row for row in data["slow_tools"]}
    assert data["slow_tools"][0]["tool_name"] == "sandbox_exec"
    sb = tools["sandbox_exec"]
    assert sb["call_count"] == 20
    assert sb["avg_ms"] == 1050.0
    assert sb["p95_ms"] == 1900
    assert sb["max_ms"] == 2000
    assert sb["timeout_count"] == 2
    assert sb["error_count"] == 3

    rf = tools["read_file"]
    assert rf["call_count"] == 3
    assert rf["avg_ms"] == 40.0
    assert rf["p95_ms"] == 55
    assert rf["max_ms"] == 55
    assert rf["timeout_count"] == 0
    assert rf["error_count"] == 0

    # Efficiency KPIs
    eff = data["efficiency"]
    assert eff["tokens_per_active_finding"] == 10000.0  # 20000 / 2 active (1 rejected_fp excluded)
    assert eff["cache_hit_ratio"] == 0.4  # 6000 / 15000
    assert eff["slices_skipped_memory"] == 3  # max(repo_stats=2, actual reused=3)
    assert eff["estimated_tokens_saved"] == 30000  # 3 skipped * 10000 avg executed slice tokens
    assert eff["memory_cache_hits"] == 12
    assert eff["memory_reused_files"] == 4

    # Zero host-path or secret leakage
    serialized = json.dumps(data)
    assert "/Users/alice" not in serialized
    assert "/Users/bob" not in serialized
    assert "sk_live_secret1234567890abcdef" not in serialized
    assert "unix:///var/run/docker.sock" not in serialized

    # Empty task edge case -> tokens_per_active_finding is None (not 0 or ZeroDivisionError)
    r_empty = await client.get(
        f"/api/v1/agent-tasks/{ids['task_empty']}/telemetry-heatmap",
        headers=_auth_headers("owner"),
    )
    assert r_empty.status_code == 200
    empty_data = r_empty.json()
    assert empty_data["efficiency"]["tokens_per_active_finding"] is None
    assert empty_data["efficiency"]["cache_hit_ratio"] == 0.0
    assert empty_data["slice_heatmap"] == []
    assert empty_data["slow_tools"] == []


async def test_offline_benchmark_suite_end_to_end_persistence_and_no_leaks(v12_api_client):
    client, _sessions, store_path, _app = v12_api_client

    # Unauthenticated rejected
    assert (await client.get("/api/v1/benchmark-lab/runs")).status_code == 401
    assert (await client.post("/api/v1/benchmark-lab/run-offline")).status_code == 401

    # Initially empty
    r_init = await client.get("/api/v1/benchmark-lab/runs", headers=_auth_headers("member"))
    assert r_init.status_code == 200
    init_body = r_init.json()
    assert init_body["runs"] == []
    assert init_body["running"] is False
    assert init_body["max_history"] == 30

    # Non-admin cannot trigger host-wide offline benchmarks (403)
    assert (
        await client.post("/api/v1/benchmark-lab/run-offline", headers=_auth_headers("member"))
    ).status_code == 403

    # Trigger full deterministic offline suite (25-case multi-lang + 4 smoke checks) as admin
    t0 = time.perf_counter()
    r_run = await client.post(
        "/api/v1/benchmark-lab/run-offline", headers=_auth_headers("system_admin")
    )
    elapsed = time.perf_counter() - t0
    assert r_run.status_code == 200
    assert elapsed < 5.0, f"Offline benchmark took {elapsed:.2f}s >= 5.0s budget"

    run_body = r_run.json()
    assert run_body["status"] == "passed"
    cc = run_body["call_chain"]
    assert cc["total_cases"] == 25
    assert cc["vulnerable_cases"] == 20
    assert cc["negative_controls"] == 5
    assert cc["recall"] >= 0.90
    assert cc["precision"] >= 0.90
    assert cc["guard_precision"] >= 0.90
    assert set(cc["per_language"]) == {"go", "java", "php", "python", "typescript"}

    smoke_by_id = {item["id"]: item for item in run_body["smoke_checks"]}
    assert set(smoke_by_id) == {
        "bizlogic_idor",
        "reachable_sca",
        "cross_service_bridges",
        "prompt_poisoning_defense",
    }
    assert all(item["passed"] is True for item in smoke_by_id.values()), smoke_by_id
    assert run_body["summary"]["all_passed"] is True
    assert run_body["summary"]["smoke_passed"] == 4
    assert run_body["summary"]["smoke_total"] == 4

    # Persisted atomically and retrievable via GET /runs
    assert store_path.is_file()
    raw_disk = store_path.read_text(encoding="utf-8")
    r_after = await client.get("/api/v1/benchmark-lab/runs", headers=_auth_headers("member"))
    assert r_after.status_code == 200
    after_body = r_after.json()
    assert len(after_body["runs"]) == 1
    assert after_body["runs"][0]["run_id"] == run_body["run_id"]

    # Zero host-path or secret leakage in HTTP response and on-disk JSON
    for text in (json.dumps(run_body), raw_disk):
        assert "/Users/" not in text
        assert "/home/" not in text
        assert "/var/folders/" not in text
        assert str(store_path.parent) not in text
        assert "SECRET_KEY" not in text


async def test_offline_benchmark_single_flight_409_and_history_cap(v12_api_client, monkeypatch):
    client, _sessions, store_path, _app = v12_api_client

    # Pre-seed 35 older runs to test MAX_BENCHMARK_HISTORY = 30 cap
    seeded_runs: list[dict[str, Any]] = [
        {
            "run_id": f"seed-{idx}",
            "created_at": datetime.now(UTC).isoformat(),
            "status": "passed",
            "duration_ms": 100,
            "call_chain": {
                "total_cases": 25,
                "recall": 1.0,
                "precision": 1.0,
                "guard_precision": 1.0,
            },
            "smoke_checks": [],
            "summary": {
                "passed_checks": 25,
                "total_checks": 25,
                "smoke_passed": 0,
                "smoke_total": 0,
                "all_passed": True,
            },
        }
        for idx in range(35)
    ]
    store_path.parent.mkdir(parents=True, exist_ok=True)
    store_path.write_text(json.dumps({"runs": seeded_runs}), encoding="utf-8")

    started = threading.Event()
    release = threading.Event()

    def _gated_sync_run(target_path: Path) -> dict[str, Any]:
        started.set()
        release.wait(timeout=5.0)
        record = {
            "run_id": "newest-gated-run",
            "created_at": datetime.now(UTC).isoformat(),
            "status": "passed",
            "duration_ms": 42,
            "call_chain": {
                "total_cases": 25,
                "vulnerable_cases": 20,
                "negative_controls": 5,
                "tp": 20,
                "fn": 0,
                "tn": 5,
                "fp": 0,
                "recall": 1.0,
                "precision": 1.0,
                "guard_precision": 1.0,
                "runtime_seconds": 0.04,
                "per_language": {},
                "failed_cases": [],
            },
            "smoke_checks": [],
            "summary": {
                "passed_checks": 25,
                "total_checks": 25,
                "smoke_passed": 0,
                "smoke_total": 0,
                "all_passed": True,
            },
        }
        existing = benchmark_lab._load_runs_sync(target_path)
        benchmark_lab._save_runs_atomic_sync(target_path, [record, *existing])
        return record

    monkeypatch.setattr(benchmark_lab, "_run_offline_suite_sync", _gated_sync_run)

    req1 = asyncio.create_task(
        client.post("/api/v1/benchmark-lab/run-offline", headers=_auth_headers("system_admin"))
    )
    # Wait for first run to acquire the single-flight lock
    for _ in range(50):
        if started.is_set():
            break
        await asyncio.sleep(0.01)
    assert started.is_set()

    # Running flag reported while active, and second concurrent POST returns HTTP 409
    r_status = await client.get("/api/v1/benchmark-lab/runs", headers=_auth_headers("member"))
    assert r_status.status_code == 200
    assert r_status.json()["running"] is True

    r_conflict = await client.post(
        "/api/v1/benchmark-lab/run-offline", headers=_auth_headers("system_admin")
    )
    assert r_conflict.status_code == 409

    release.set()
    r_ok = await req1
    assert r_ok.status_code == 200
    assert r_ok.json()["run_id"] == "newest-gated-run"

    # History capped cleanly to 30 with newest run first
    r_list = await client.get("/api/v1/benchmark-lab/runs", headers=_auth_headers("member"))
    assert r_list.status_code == 200
    runs = r_list.json()["runs"]
    assert len(runs) == 30
    assert runs[0]["run_id"] == "newest-gated-run"
    assert runs[1]["run_id"] == "seed-0"


def test_offline_benchmark_subprocess_fallback(monkeypatch):
    def _boom():
        raise ImportError("forced in-process failure")

    monkeypatch.setattr(benchmark_lab, "_run_v10_multilang_benchmark_in_process", _boom)
    metrics = benchmark_lab._execute_v10_call_chain_benchmark()
    assert metrics["total_cases"] == 25
    assert metrics["recall"] >= 0.90
    assert metrics["precision"] >= 0.90
    assert metrics["guard_precision"] >= 0.90


async def test_model_prompt_comparison_rbac_isolation_and_metrics(v12_api_client):
    client, sessions, _store, _app = v12_api_client
    await _seed_projects_and_tasks(sessions)

    # Unauthenticated -> 401
    assert (await client.get("/api/v1/benchmark-lab/compare")).status_code == 401

    # Viewer sees ONLY proj-a tasks (4 tasks), NEVER outsider's proj-b task
    r_viewer = await client.get("/api/v1/benchmark-lab/compare", headers=_auth_headers("viewer"))
    assert r_viewer.status_code == 200
    v_body = r_viewer.json()
    assert v_body["total_tasks_analyzed"] == 4
    v_models = {g["model"] for g in v_body["groups"]}
    assert "secret-private-model" not in v_models
    assert v_models == {"gpt-5", "qwen3-coder"}
    assert "sk-super-secret-value" not in json.dumps(v_body)

    # Exact group math for (gpt-5, OWASP-Strict, deep, deep_joern)
    gpt5_group = next(g for g in v_body["groups"] if g["model"] == "gpt-5")
    assert gpt5_group["prompt_template_name"] == "OWASP-Strict"
    assert gpt5_group["audit_profile"] == "deep"
    assert gpt5_group["engine_mode"] == "deep_joern"
    assert gpt5_group["runs_count"] == 2
    assert gpt5_group["completed_count"] == 1
    assert gpt5_group["active_findings"] == 3  # 2 from task_1 + 1 from task_2
    assert gpt5_group["rejected_fp_count"] == 2  # 1 from task_1 + 1 from task_2
    assert gpt5_group["fp_reject_rate"] == 0.4  # 2 / (3 + 2)
    # Tier A (f-t1-1) + Tier B (f-t2-1) = 2 dynamic verified (Tier C static f-t1-2 excluded!)
    assert gpt5_group["dynamic_verified_count"] == 2
    assert gpt5_group["dynamic_proof_rate"] == round(2 / 3, 4)
    assert gpt5_group["total_tokens"] == 30000
    assert gpt5_group["tokens_per_finding"] == 10000.0
    assert gpt5_group["avg_duration_ms"] == 30000  # avg(42000, 18000)
    assert gpt5_group["memory_skipped_slices"] == 3  # max(2,2) from task_1 + 1 from task_2

    # Viewer requesting private proj-b explicitly -> 403
    r_viewer_priv = await client.get(
        "/api/v1/benchmark-lab/compare?project_id=proj-b",
        headers=_auth_headers("viewer"),
    )
    assert r_viewer_priv.status_code == 403

    # Viewer requesting non-existent project -> 404
    r_missing_proj = await client.get(
        "/api/v1/benchmark-lab/compare?project_id=no-such-proj",
        headers=_auth_headers("viewer"),
    )
    assert r_missing_proj.status_code == 404

    # Outsider sees ONLY proj-b (1 task) and gets 403 on proj-a
    r_outsider = await client.get(
        "/api/v1/benchmark-lab/compare", headers=_auth_headers("outsider")
    )
    assert r_outsider.status_code == 200
    o_body = r_outsider.json()
    assert o_body["total_tasks_analyzed"] == 1
    assert o_body["groups"][0]["model"] == "secret-private-model"

    r_outsider_a = await client.get(
        "/api/v1/benchmark-lab/compare?project_id=proj-a",
        headers=_auth_headers("outsider"),
    )
    assert r_outsider_a.status_code == 403

    # System admin sees all 5 tasks across both projects, and limit query param bounds result
    r_admin = await client.get(
        "/api/v1/benchmark-lab/compare", headers=_auth_headers("system_admin")
    )
    assert r_admin.status_code == 200
    assert r_admin.json()["total_tasks_analyzed"] == 5

    r_limited = await client.get(
        "/api/v1/benchmark-lab/compare?project_id=proj-a&limit=1",
        headers=_auth_headers("viewer"),
    )
    assert r_limited.status_code == 200
    assert r_limited.json()["total_tasks_analyzed"] == 1
