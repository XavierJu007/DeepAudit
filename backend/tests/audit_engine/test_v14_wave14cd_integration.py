"""Integration tests for ShadowLens v14 Wave 14C+14D backend wiring."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.endpoints import agent_tasks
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
from app.models.project import Project
from app.models.user import User
from app.services.audit_engine.blackboard import (
    AuditBlackboard,
    CandidateFinding,
    EvidenceStep,
)
from app.services.audit_engine.blind_reproducer import BlindReproResult
from app.services.audit_engine.live_authz_prober import MultiRoleSessionJar
from app.services.audit_engine.patch_auto_verifier import (
    PATCH_VERIFIED,
    PatchVerificationOutcome,
)
from app.services.audit_engine.persistence import sync_pipeline_state
from app.services.audit_engine.pipeline import (
    AuditCoverage,
    AuditPipelineConfig,
    AuditPipelineResult,
    AuditUsage,
)
from app.services.audit_engine.project_security_memory import ProjectSecurityMemory
from app.services.audit_engine.rule_distiller import _is_private_pack_gitignored
from app.services.audit_engine.sandbox import StackBlueprint
from app.services.llm import LLMConfig, LLMProvider, LLMService


class _StubLLM(LLMService):
    def __init__(self, model: str = "stub-model"):
        super().__init__()
        self._config = LLMConfig(LLMProvider.OPENAI, "unused", model, max_tokens=128)


def _ev(path: str = "app/orders.py", line: int = 10, snippet: str = "execute(q)") -> EvidenceStep:
    return EvidenceStep(
        step=1,
        role="sink",
        file_path=path,
        line_start=line,
        line_end=line,
        symbol="get_order",
        code_snippet=snippet,
        explanation="grounded sink",
    )


def test_gitignore_ignores_private_distilled_packs() -> None:
    repo_root = Path(__file__).resolve().parents[3]
    gitignore = (repo_root / ".gitignore").read_text(encoding="utf-8")
    assert "packs/private/" in gitignore
    assert _is_private_pack_gitignored(repo_root) is True


@pytest.mark.asyncio
async def test_orchestrator_triage_memory_recall_critic_injection_and_fp_annotation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHADOWLENS_PROJECT_MEMORY_DIR", str(tmp_path / "mem"))
    from app.services.audit_engine.agents.orchestrator import AuditOrchestrator

    cfg = AuditPipelineConfig(
        project_root=tmp_path,
        task_id="t-mem",
        project_id="proj-mem",
        use_sandbox=False,
        enable_verifier=False,
        force_full_reaudit=True,
        dual_critic_high_severity=False,
    )
    orch = AuditOrchestrator(cfg, _StubLLM())
    orch.task_dir = tmp_path / ".task"
    orch.task_dir.mkdir()
    orch.board = AuditBlackboard(cfg.task_id, orch.task_dir)

    # Absent/empty SQLite DB must not crash.
    await orch._hydrate_project_security_memory()
    assert orch._triage_memory_digest == ""

    # Populate human-confirmed FP entry containing a secret that must be redacted.
    secret = "SuperSecretToken98765"
    mem = ProjectSecurityMemory()
    mem.record_triage_feedback(
        "proj-mem",
        {
            "finding_id": "f-fp-1",
            "fingerprint": "fp-abc-123",
            "cwe_id": "CWE-89",
            "file_path": "app/orders.py",
            "symbol_name": "get_order",
            "title": "Parameterized query FP",
        },
        "false_positive",
        triage_reason="parameterized_query",
        note=f"verified manually db_pass={secret}",
    )

    # Digest still loads when force_full_reaudit=True.
    await orch._hydrate_project_security_memory()
    assert "FALSE_POSITIVE" in orch._triage_memory_digest
    assert secret not in orch._triage_memory_digest

    orch.repo_stats["live_authz_probe"] = {
        "guarded_routes": [
            {
                "method": "DELETE",
                "path": "/api/admin/users/{id}",
                "file_path": "app/admin.py",
                "status_code": 403,
                "verdict": "confirmed_guarded",
                "reason": "status_403",
            }
        ]
    }
    f1 = CandidateFinding(
        finding_id="f-fp-1",
        author_agent_id="h1",
        title="SQLi in get_order",
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="low",
        file_path="app/orders.py",
        line_start=10,
        line_end=10,
        symbol_name="get_order",
        fingerprint="fp-abc-123",
        hard_gate_passed=True,
        evidence_chain=[_ev()],
    )
    f2 = CandidateFinding(
        finding_id="f-other",
        author_agent_id="h1",
        title="Other low finding",
        vulnerability_type="info_exposure",
        cwe_id="CWE-200",
        severity="low",
        file_path="app/admin.py",
        line_start=5,
        line_end=5,
        symbol_name="list_users",
        fingerprint="fp-xyz-999",
        hard_gate_passed=True,
        evidence_chain=[_ev("app/admin.py", 5)],
    )
    await orch.board.add_finding(f1)
    await orch.board.add_finding(f2)

    captured_tasks: list[dict] = []

    async def fake_agent(_role, _name, _prompt, task, **_kwargs):
        captured_tasks.append(task)

    orch._agent = AsyncMock(side_effect=fake_agent)  # type: ignore[method-assign]

    # Single Critic review path (_review_one).
    await orch._review_one(f1.model_dump(), verify=False, candidate_tests={})
    assert len(captured_tasks) == 1
    assert "FALSE_POSITIVE" in captured_tasks[0]["triage_memory_digest"]
    assert captured_tasks[0]["live_guarded_routes"][0]["path"] == "/api/admin/users/{id}"
    assert any(
        ev.get("source") == "project_triage_memory"
        for ev in captured_tasks[0]["findings"][0]["counter_evidence"]
    )
    board_f1 = (await orch.board.to_snapshot())["findings"]["f-fp-1"]
    assert any(ev.get("source") == "project_triage_memory" for ev in board_f1["counter_evidence"])
    assert "[project_triage_memory]" in (board_f1.get("critic_reasoning") or "")
    assert secret not in json.dumps(board_f1)

    # Batched Critic review path (_review_critic_batch).
    captured_tasks.clear()
    await orch._review_critic_batch([f1.model_dump(), f2.model_dump()], candidate_tests={})
    assert len(captured_tasks) == 1
    assert "FALSE_POSITIVE" in captured_tasks[0]["triage_memory_digest"]
    assert captured_tasks[0]["live_guarded_routes"][0]["status_code"] == 403
    batch_f1 = next(f for f in captured_tasks[0]["findings"] if f["finding_id"] == "f-fp-1")
    # Deduplicated: still exactly 1 project_triage_memory note.
    assert (
        sum(1 for ev in batch_f1["counter_evidence"] if ev.get("source") == "project_triage_memory")
        == 1
    )


@pytest.mark.asyncio
async def test_orchestrator_phase45_managed_stack_multirole_probe_chains_and_auto_patch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.services.audit_engine.agents.orchestrator import AuditOrchestrator

    raw_cookie = "JSESSIONID=UltraSensitiveCookieVal123456"
    raw_token = "Bearer SuperSensitiveJwtToken987654"
    seen: dict[str, object] = {}

    class _FakeManagedStack:
        def __init__(
            self,
            blueprint,
            project_root,
            *,
            task_id,
            allow_dependency_cache=False,
            framework_truth=None,
        ):
            seen["stack_framework_truth"] = framework_truth
            self.base_url = "http://app:8080"
            self.runtime_credentials = {"admin": "ephemeral-secret"}
            self.runtime_notes = "isolated stack"

        async def start(self) -> None:
            seen["started"] = True

        async def close(self) -> None:
            seen["closed"] = True

        async def probe_http(self, **_kwargs):
            return {"status_code": 200, "headers": {}, "body_preview": "ok"}

    jar = MultiRoleSessionJar()
    jar.set_session(
        "user_a",
        headers={"Authorization": raw_token},
        cookies={"JSESSIONID": raw_cookie.split("=", 1)[1]},
        user_id="101",
    )

    def _fake_detect(root, *, framework_truth=None):
        seen["detect_framework_truth"] = framework_truth
        return StackBlueprint(language="python", framework="fastapi")

    def _fake_provision(stack, truth, route_matrix):
        seen["provision_called"] = (stack is not None, truth is not None, bool(route_matrix))
        return jar

    def _fake_probe(route_matrix, transport, sessions, *, allow_mutations=False):
        seen["probe_allow_mutations"] = allow_mutations
        seen["probe_sessions"] = sessions
        return {
            "findings": [],
            "guarded_routes": [{"method": "GET", "path": "/admin", "verdict": "confirmed_guarded"}],
            "skipped_routes": [],
            "inconclusive_routes": [],
            "routes_probed": 1,
            "mutations_allowed": allow_mutations,
            "sessions": sessions.to_public_dict(),
            "summary": {"confirmed_guarded": 1},
        }

    async def _fake_blind_repro(finding, *, sessions=None, **_kwargs):
        seen["repro_sessions"] = sessions
        return BlindReproResult(
            verdict="live_reproduced",
            mode="managed_stack",
            evidence_summary="Returned target order record",
            previous_verification_tier=finding.verification_tier,
            resulting_verification_tier=VerificationTier.TIER_A_LIVE_VERIFIED,
        )

    async def _fake_chain_verify(chain, findings_by_id, transport, *, sessions=None, **_kwargs):
        seen["chain_sessions"] = sessions
        updated = dict(chain)
        updated["verification_status"] = "confirmed"
        updated["live_verified"] = True
        updated["confidence"] = "confirmed"
        return updated

    def _fake_auto_patch(findings, repo_root, *, max_auto=5, **_kwargs):
        seen["patch_max_auto"] = max_auto
        seen["patch_ids"] = [f["finding_id"] for f in findings]
        return {
            "f-hc": PatchVerificationOutcome(
                finding_id="f-hc",
                patch_status=PATCH_VERIFIED,
                before_exploit_succeeded=True,
                after_exploit_blocked=True,
                tests_passed=True,
                summary_excerpt="Patch verified",
            )
        }

    monkeypatch.setattr(
        "app.services.audit_engine.agents.orchestrator.detect_stack_blueprint", _fake_detect
    )
    monkeypatch.setattr(
        "app.services.audit_engine.agents.orchestrator.ManagedLiveStack", _FakeManagedStack
    )
    monkeypatch.setattr(
        "app.services.audit_engine.agents.orchestrator.provision_multirole_sessions",
        _fake_provision,
    )
    monkeypatch.setattr(
        "app.services.audit_engine.agents.orchestrator.probe_live_authz_matrix", _fake_probe
    )
    monkeypatch.setattr(
        "app.services.audit_engine.agents.orchestrator.run_blind_reproduction_for_finding",
        _fake_blind_repro,
    )
    monkeypatch.setattr(
        "app.services.audit_engine.agents.orchestrator.run_composite_chain_live_verification",
        _fake_chain_verify,
    )
    monkeypatch.setattr(
        "app.services.audit_engine.agents.orchestrator.auto_verify_top_patches",
        _fake_auto_patch,
    )

    cfg = AuditPipelineConfig(
        project_root=tmp_path,
        task_id="t-live",
        live_verification={"mode": "managed_stack", "trigger_severities": ["critical", "high"]},
        reproducer_llm=_StubLLM(),
    )
    orch = AuditOrchestrator(cfg, _StubLLM())
    orch.task_dir = tmp_path / ".task"
    orch.task_dir.mkdir()
    orch.board = AuditBlackboard(cfg.task_id, orch.task_dir)
    orch.status = "completed"
    orch.framework_truth = SimpleNamespace(frameworks=["fastapi"])  # type: ignore[assignment]
    orch._raw_route_matrix = {"routes": [{"method": "GET", "path": "/admin"}]}
    orch.repo_stats["composed_attack_chains"] = [
        {"chain_id": "comp-001", "composite_severity": "high", "steps": [{"finding_id": "f-hc"}]}
    ]
    cand = CandidateFinding(
        finding_id="f-hc",
        author_agent_id="h1",
        title="High Authz Bypass",
        vulnerability_type="broken_access_control",
        severity="high",
        critic_verdict="accepted",
        verification_tier=VerificationTier.TIER_C_STATIC,
        fix_diff="--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-x=1\n+x=2\n",
    )
    await orch.board.add_finding(cand)

    await orch._run_blind_live_reproduction()
    assert seen["detect_framework_truth"] is orch.framework_truth
    assert seen["stack_framework_truth"] is orch.framework_truth
    assert seen["provision_called"] == (True, True, True)
    assert seen["probe_allow_mutations"] is True
    assert seen["probe_sessions"] is jar
    assert seen["repro_sessions"] is jar
    assert seen["chain_sessions"] is jar
    assert seen["closed"] is True
    assert orch.repo_stats["live_authz_probe"]["guarded_routes"][0]["path"] == "/admin"
    assert orch.repo_stats["composed_attack_chains"][0]["live_verified"] is True
    assert orch.repo_stats["live_confirmation_gate"]["live_confirmed_chains_count"] == 1
    serialized_stats = json.dumps(orch.repo_stats)
    assert raw_cookie.split("=", 1)[1] not in serialized_stats
    assert raw_token.split(" ", 1)[1] not in serialized_stats

    # Without sandbox, auto patch verification skips cleanly without failing.
    orch.sandbox = None
    orch._baseline_had_sandbox = False
    await orch._run_auto_patch_verification()
    assert "patch_verification" not in orch.repo_stats

    # With sandbox available, auto_verify_top_patches runs with max_auto=3.
    orch._baseline_had_sandbox = True
    await orch._run_auto_patch_verification()
    assert seen["patch_max_auto"] == 3
    assert seen["patch_ids"] == ["f-hc"]
    assert orch.repo_stats["patch_verification"]["f-hc"]["patch_status"] == PATCH_VERIFIED


@pytest.mark.asyncio
async def test_persistence_mirrors_live_authz_probe_and_patch_verification() -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    user = User(
        id=str(uuid4()),
        email="p@example.com",
        hashed_password="x",
        full_name="P",
        role="admin",
        is_active=True,
    )
    project = Project(id=str(uuid4()), name="Persist Proj", source_type="zip", owner_id=user.id)
    task = AgentTask(
        id=str(uuid4()),
        project_id=project.id,
        created_by=user.id,
        status=AgentTaskStatus.RUNNING,
    )
    async with session_factory() as db:
        db.add_all([user, project, task])
        await db.commit()

    cand = CandidateFinding(
        finding_id="f-pv-1",
        author_agent_id="h1",
        title="SQLi",
        vulnerability_type="sql_injection",
        severity="high",
        critic_verdict="accepted",
        verification_tier=VerificationTier.TIER_A_LIVE_VERIFIED,
        verification_status="live_confirmed",
        evidence_chain=[_ev()],
    )
    probe_payload = {"routes_probed": 3, "guarded_routes": [{"path": "/admin"}]}
    pv_payload = {
        "finding_id": "f-pv-1",
        "patch_status": PATCH_VERIFIED,
        "before_exploit_succeeded": True,
        "after_exploit_blocked": True,
        "tests_passed": True,
        "duration_ms": 42,
        "summary_excerpt": "verified",
        "language": "python",
    }
    snap = AuditPipelineResult(
        task_id=task.id,
        status="completed",
        phase="reporting",
        blackboard_notes={},
        slices=[],
        signals=[],
        agent_nodes=[],
        warnings=[],
        findings=[cand],
        coverage=AuditCoverage(slices_total=1, slices_completed=1),
        usage=AuditUsage(),
        repo_stats={
            "live_authz_probe": probe_payload,
            "patch_verification": {"f-pv-1": pv_payload},
        },
    )
    await sync_pipeline_state(session_factory, task.id, snap)

    async with session_factory() as db:
        db_task = await db.get(AgentTask, task.id)
        db_finding = (
            await db.execute(select(AgentFinding).where(AgentFinding.task_id == task.id))
        ).scalar_one()
        assert db_task is not None
        assert db_task.attack_surface_summary["live_authz_probe"] == probe_payload
        assert db_finding.finding_metadata["patch_verification"] == pv_payload
        assert db_finding.verification_result["patch_verification"] == pv_payload

    # Later sync without patch_verification preserves existing metadata entry.
    snap2 = snap.model_copy(update={"repo_stats": {"live_authz_probe": probe_payload}})
    await sync_pipeline_state(session_factory, task.id, snap2)
    async with session_factory() as db:
        db_finding = (
            await db.execute(select(AgentFinding).where(AgentFinding.task_id == task.id))
        ).scalar_one()
        assert db_finding.finding_metadata["patch_verification"] == pv_payload
    await engine.dispose()


@pytest.mark.asyncio
async def test_api_wave14cd_endpoints_rbac_memory_verify_patch_chain_and_distill(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHADOWLENS_PROJECT_MEMORY_DIR", str(tmp_path / "mem"))
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    owner = User(
        id=str(uuid4()),
        email="owner@example.com",
        hashed_password="x",
        full_name="Owner",
        role="admin",
        is_active=True,
    )
    outsider = User(
        id=str(uuid4()),
        email="outsider@example.com",
        hashed_password="x",
        full_name="Outsider",
        role="member",
        is_active=True,
    )
    project = Project(id=str(uuid4()), name="Wave14CD API", source_type="zip", owner_id=owner.id)
    chain_entry = {
        "chain_id": "comp-001",
        "composite_severity": "high",
        "verification_status": "static_hypothesis",
        "live_verified": False,
        "steps": [{"finding_id": "f-1", "method": "GET", "path": "/step1"}],
    }
    task = AgentTask(
        id=str(uuid4()),
        project_id=project.id,
        created_by=owner.id,
        status=AgentTaskStatus.COMPLETED,
        attack_surface_summary={"composed_attack_chains": [chain_entry]},
        repo_stats={"composed_attack_chains": [chain_entry]},
    )
    finding = AgentFinding(
        id=str(uuid4()),
        task_id=task.id,
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="high",
        title="SQLi in order lookup",
        file_path="app/orders.py",
        line_start=12,
        line_end=12,
        function_name="get_order",
        code_snippet="cursor.execute(f'SELECT * FROM orders WHERE id={oid}')",
        fix_code="--- a/app/orders.py\n+++ b/app/orders.py\n@@ -1 +1 @@\n-bad\n+good\n",
        status=FindingStatus.NEW,
        verification_tier=VerificationTier.TIER_A_LIVE_VERIFIED,
        critic_verdict=CriticVerdict.ACCEPTED,
        finding_metadata={"candidate_id": "f-1"},
    )
    async with session_factory() as db:
        db.add_all([owner, outsider, project, task, finding])
        await db.commit()

    current_user_holder = {"user": owner}
    app = FastAPI()
    app.include_router(agent_tasks.router, prefix="/api/v1/agent-tasks")

    async def override_db():
        async with session_factory() as db:
            yield db

    async def override_user():
        return current_user_holder["user"]

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[deps.get_current_user] = override_user
    monkeypatch.setattr(agent_tasks, "async_session_factory", session_factory)
    monkeypatch.setattr(agent_tasks, "_REPO_ROOT", tmp_path)

    async def _fake_get_root(*_args, **_kwargs):
        return str(tmp_path)

    monkeypatch.setattr(agent_tasks, "_get_project_root", _fake_get_root)
    monkeypatch.setattr(agent_tasks, "cleanup_workspace", lambda _wid: None)
    monkeypatch.setattr(
        agent_tasks,
        "verify_single_finding_patch",
        lambda f, _root, **_kw: PatchVerificationOutcome(
            finding_id=f["finding_id"],
            patch_status=PATCH_VERIFIED,
            before_exploit_succeeded=True,
            after_exploit_blocked=True,
            tests_passed=True,
            duration_ms=15,
            summary_excerpt="Patched cleanly",
            language="python",
        ),
    )

    class _FakeExtTransport:
        def __init__(self, url: str, *, allow_private_staging: bool = False):
            # Delegate real SSRF validation to real ExternalStagingHttpTransport!
            from app.services.audit_engine.blind_reproducer import validate_staging_url

            validate_staging_url(url, allow_private_staging=allow_private_staging)
            self.base_url = url

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_exc):
            return None

        async def probe_http(self, **_kw):
            return {"status_code": 200, "headers": {}, "body_preview": "ok"}

    monkeypatch.setattr(agent_tasks, "ExternalStagingHttpTransport", _FakeExtTransport)

    async def _fake_chain_live(chain, findings_by_id, _transport, **_kw):
        assert "f-1" in findings_by_id
        out = dict(chain)
        out["verification_status"] = "confirmed"
        out["live_verified"] = True
        out["confidence"] = "confirmed"
        return out

    monkeypatch.setattr(agent_tasks, "run_composite_chain_live_verification", _fake_chain_live)

    secret = "TopSecretPass777"
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. PATCH persists redacted triage_reason/triage_note & records ProjectSecurityMemory.
        patch_resp = await client.patch(
            f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}",
            json={
                "status": "false_positive",
                "triage_reason": "prepared_statement",
                "triage_note": f"checked manually db_pass={secret}",
            },
        )
        assert patch_resp.status_code == 200
        async with session_factory() as db:
            db_f = await db.get(AgentFinding, finding.id)
            assert db_f is not None
            assert db_f.finding_metadata["triage_reason"] == "prepared_statement"
            assert secret not in db_f.finding_metadata["triage_note"]

        # 2. GET security-memory returns recorded entry without secrets.
        mem_resp = await client.get(f"/api/v1/agent-tasks/{task.id}/security-memory")
        assert mem_resp.status_code == 200
        mem_json = mem_resp.json()
        assert mem_json["project_id"] == project.id
        assert len(mem_json["items"]) == 1
        assert mem_json["stats"]["triage_entries"] == 1
        assert secret not in json.dumps(mem_json)

        # 3. POST verify-patch persists outcome in metadata & verification_result.
        vp_resp = await client.post(
            f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/verify-patch",
            json={"timeout_seconds": 60},
        )
        assert vp_resp.status_code == 200
        vp_json = vp_resp.json()
        assert vp_json["patch_status"] == PATCH_VERIFIED
        async with session_factory() as db:
            db_f = await db.get(AgentFinding, finding.id)
            assert db_f is not None
            assert db_f.finding_metadata["patch_verification"]["patch_status"] == PATCH_VERIFIED
            assert db_f.verification_result["patch_verification"]["patch_status"] == PATCH_VERIFIED

        # 4. POST chains/{chain_id}/verify-live rejects metadata IP & unknown chain, succeeds validly.
        ssrf_resp = await client.post(
            f"/api/v1/agent-tasks/{task.id}/chains/comp-001/verify-live",
            json={
                "mode": "external_staging",
                "staging_url": "http://169.254.169.254/latest/meta-data",
                "allow_private_staging": True,
            },
        )
        assert ssrf_resp.status_code in {400, 422}

        nf_resp = await client.post(
            f"/api/v1/agent-tasks/{task.id}/chains/missing/verify-live",
            json={"mode": "external_staging", "staging_url": "https://93.184.216.34"},
        )
        assert nf_resp.status_code == 404

        chain_resp = await client.post(
            f"/api/v1/agent-tasks/{task.id}/chains/comp-001/verify-live",
            json={"mode": "external_staging", "staging_url": "https://93.184.216.34"},
        )
        assert chain_resp.status_code == 200
        chain_json = chain_resp.json()
        assert chain_json["live_verified"] is True
        async with session_factory() as db:
            db_t = await db.get(AgentTask, task.id)
            assert db_t is not None
            assert db_t.attack_surface_summary["composed_attack_chains"][0]["live_verified"] is True

        # 5. POST distill-rule writes to tmp_path/packs/private/distilled_rules and returns redacted dict.
        distill_resp = await client.post(
            f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/distill-rule",
            json={"verdict": "false_positive", "triage_reason": f"guarded db_pass={secret}"},
        )
        assert distill_resp.status_code == 200
        distill_json = distill_resp.json()
        assert distill_json["private_pack_isolated"] is True
        assert distill_json["relative_path"].startswith("packs/private/distilled_rules/")
        assert secret not in json.dumps(distill_json)
        assert (tmp_path / distill_json["relative_path"]).is_file()

        # 6. Outsider gets 403 across all 5 endpoints.
        current_user_holder["user"] = outsider
        assert (
            await client.patch(
                f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}",
                json={"status": "confirmed"},
            )
        ).status_code == 403
        assert (
            await client.get(f"/api/v1/agent-tasks/{task.id}/security-memory")
        ).status_code == 403
        assert (
            await client.post(f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/verify-patch")
        ).status_code == 403
        assert (
            await client.post(
                f"/api/v1/agent-tasks/{task.id}/chains/comp-001/verify-live",
                json={"mode": "external_staging", "staging_url": "https://93.184.216.34"},
            )
        ).status_code == 403
        assert (
            await client.post(
                f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/distill-rule",
                json={"verdict": "confirmed"},
            )
        ).status_code == 403

    await engine.dispose()
