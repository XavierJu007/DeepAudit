"""Tests for v23 audit_domain / issue_domain / domain_metrics API & persistence plumbing."""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.endpoints import agent_tasks
from app.api.v1.endpoints.agent_tasks import AgentTaskCreate, _infer_audit_domain
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import AgentFinding, AgentTask, AgentTaskStatus
from app.models.project import Project
from app.models.prompt_template import PromptTemplate
from app.models.user import User
from app.services.audit_engine import persistence
from app.services.audit_engine.blackboard import AuditSlice, CandidateFinding, EvidenceStep
from app.services.audit_engine.extensions.schemas import RemoteAuditSubmitRequest
from app.services.audit_engine.pipeline import (
    AuditCoverage,
    AuditPipelineConfig,
    AuditPipelineResult,
    AuditUsage,
)
from app.services.audit_engine.tools.registry import AuditToolContext
from app.services.audit_engine.tools.submissions import (
    FindingInput,
    HunterSubmission,
    SubmitArtifactTool,
)


class _DomainCandidate(CandidateFinding):
    issue_domain: str = "security"
    domain_metrics: dict | None = None


class _FakeBoard:
    def __init__(self) -> None:
        self.findings: dict[str, CandidateFinding] = {}

    async def get_finding(self, finding_id: str) -> CandidateFinding | None:
        return self.findings.get(finding_id)

    async def add_finding(self, finding: CandidateFinding) -> CandidateFinding:
        self.findings[finding.finding_id] = finding
        return finding

    async def possible_duplicate_of(self, finding: CandidateFinding) -> str | None:
        del finding
        return None


class _FakeHardGate:
    def validate_aligned(self, finding: CandidateFinding):
        del finding
        return True, [], {}


def _base_finding_payload(**overrides) -> dict:
    payload = {
        "finding_id": "f-1",
        "slice_id": "s-1",
        "title": "Deeply nested billing handler",
        "vulnerability_type": "high_complexity",
        "severity": "medium",
        "file_path": "app.py",
        "line_start": 1,
        "line_end": 2,
        "summary": "Function exceeds maintainability threshold.",
        "remediation_guide": "Extract helper functions.",
        "evidence_chain": [
            {
                "step": 1,
                "role": "sink",
                "file_path": "app.py",
                "line_start": 1,
                "line_end": 2,
                "code_snippet": "def run(x):\n    return x\n",
                "explanation": "Complex control flow.",
            }
        ],
    }
    payload.update(overrides)
    return payload


def test_task_create_and_pipeline_config_audit_domain_validation(tmp_path):
    assert AgentTaskCreate(project_id="p1").audit_domain is None
    for domain in ("security", "quality", "performance", "all"):
        assert AgentTaskCreate(project_id="p1", audit_domain=domain).audit_domain == domain
        cfg = AuditPipelineConfig(project_root=tmp_path, audit_domain=domain)
        assert cfg.audit_domain == domain
        wire = RemoteAuditSubmitRequest.from_pipeline_config(cfg)
        assert wire.metadata["audit_domain"] == domain

    default_cfg = AuditPipelineConfig(project_root=tmp_path)
    assert default_cfg.audit_domain == "security"
    assert RemoteAuditSubmitRequest.from_pipeline_config(default_cfg).metadata["audit_domain"] == "security"

    with pytest.raises(ValidationError):
        AgentTaskCreate(project_id="p1", audit_domain="invalid")
    with pytest.raises(ValidationError):
        AuditPipelineConfig(project_root=tmp_path, audit_domain="invalid")


def test_infer_audit_domain_matches_templates_and_fallback():
    assert _infer_audit_domain("代码质量审计", "") == "quality"
    assert _infer_audit_domain("Custom", "Focus on code quality issues") == "quality"
    assert _infer_audit_domain("性能优化审计", "") == "performance"
    assert _infer_audit_domain("Custom", "You are a performance optimization expert") == "performance"
    assert _infer_audit_domain("安全专项审计", "") == "security"
    assert _infer_audit_domain("Custom", "You are a security audit expert") == "security"
    assert _infer_audit_domain("默认代码审计", "全面分析代码") == "all"
    assert _infer_audit_domain("Unknown custom template", "Nothing matching") == "security"
    assert _infer_audit_domain(None, None) == "security"


def test_finding_input_and_submit_artifact_domain_validation_and_bounds():
    # Valid omitted, security, quality, performance with bounded metrics
    default_in = FindingInput.model_validate(_base_finding_payload())
    assert default_in.issue_domain is None
    assert default_in.domain_metrics is None

    quality_in = FindingInput.model_validate(
        _base_finding_payload(
            issue_domain="quality",
            domain_metrics={"cyclomatic_complexity": 24, "nesting_depth": 5},
        )
    )
    assert quality_in.issue_domain == "quality"
    assert quality_in.domain_metrics == {"cyclomatic_complexity": 24, "nesting_depth": 5}

    perf_in = FindingInput.model_validate(
        _base_finding_payload(
            issue_domain="performance",
            domain_metrics={"bottleneck_kind": "n_plus_one", "complexity_before": "O(N)"},
        )
    )
    assert perf_in.issue_domain == "performance"

    # Rejects task-level "all", bogus values, too many keys, oversized payload, NaN/Inf
    with pytest.raises(ValidationError):
        FindingInput.model_validate(_base_finding_payload(issue_domain="all"))
    with pytest.raises(ValidationError):
        FindingInput.model_validate(_base_finding_payload(issue_domain="bogus"))
    with pytest.raises(ValidationError):
        FindingInput.model_validate(
            _base_finding_payload(domain_metrics={f"k{i}": i for i in range(33)})
        )
    with pytest.raises(ValidationError):
        FindingInput.model_validate(
            _base_finding_payload(domain_metrics={"blob": "x" * 9000})
        )
    with pytest.raises(ValidationError):
        FindingInput.model_validate(
            _base_finding_payload(domain_metrics={"ratio": float("nan")})
        )


async def test_submit_artifact_tool_handles_domain_fields(tmp_path):
    (tmp_path / "app.py").write_text("def run(x):\n    return x\n", encoding="utf-8")
    ctx = AuditToolContext(
        project_root=tmp_path,
        task_id="t-1",
        agent_id="hunter-1",
        role="hunter",
        intelligence=SimpleNamespace(),
        blackboard=_FakeBoard(),
        hard_gate=_FakeHardGate(),
    )
    tool = SubmitArtifactTool(ctx)
    res = await tool.execute(
        HunterSubmission(
            artifact_type="candidate_finding",
            payload=_base_finding_payload(
                issue_domain="quality",
                domain_metrics={"cyclomatic_complexity": 18, "loc": 95},
            ),
        )
    )
    assert not res.is_error
    assert res.artifact["issue_domain"] == "quality"
    assert res.artifact["domain_metrics"] == {"cyclomatic_complexity": 18, "loc": 95}

    # Also verify hunter assignment exposes submit_candidate_finding with domain schema fields
    from app.services.audit_engine.agents.assignments import (
        _AssignedSubmission,
        _SubmitCandidateFinding,
    )

    assigned = _SubmitCandidateFinding(_AssignedSubmission(ctx, None, [], None))
    schema = assigned.args_model.model_json_schema()
    assert "issue_domain" in schema["properties"]
    assert "domain_metrics" in schema["properties"]


async def test_api_template_inference_override_responses_and_worker_forwarding(
    tmp_path, monkeypatch
):
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    owner = User(
        id=str(uuid4()),
        email="owner@example.com",
        hashed_password="x",
        full_name="Owner",
        role="admin",
        is_active=True,
    )
    project = Project(
        id=str(uuid4()),
        name="Domain Repo",
        description="Test repo",
        source_type="zip",
        owner_id=owner.id,
    )
    tpl_quality = PromptTemplate(
        id="tpl-quality",
        name="代码质量审计",
        template_type="system",
        content_zh="专注于代码质量问题",
        content_en="Focus on code quality issues",
        is_system=True,
        is_active=True,
    )
    tpl_perf = PromptTemplate(
        id="tpl-perf",
        name="性能优化审计",
        template_type="system",
        content_zh="专注于性能问题",
        content_en="Focus on performance optimization",
        is_system=True,
        is_active=True,
    )
    tpl_sec = PromptTemplate(
        id="tpl-sec",
        name="安全专项审计",
        template_type="system",
        content_zh="专注于安全问题",
        content_en="Focus on security audit",
        is_system=True,
        is_active=True,
    )
    tpl_default = PromptTemplate(
        id="tpl-default",
        name="默认代码审计",
        template_type="system",
        content_zh="全面分析代码",
        content_en="Comprehensive analysis",
        is_system=True,
        is_active=True,
    )
    tpl_custom = PromptTemplate(
        id="tpl-custom",
        name="Custom Template",
        template_type="system",
        content_zh="自定义检查清单",
        content_en="Custom checklist",
        is_system=True,
        is_active=True,
    )
    async with factory() as db:
        db.add_all([owner, project, tpl_quality, tpl_perf, tpl_sec, tpl_default, tpl_custom])
        await db.commit()

    app = FastAPI_app(factory, owner)
    monkeypatch.setattr(agent_tasks, "async_session_factory", factory)
    monkeypatch.setattr(agent_tasks, "_execute_agent_task", AsyncMock())

    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            expectations = [
                (tpl_quality.id, None, "quality"),
                (tpl_perf.id, None, "performance"),
                (tpl_sec.id, None, "security"),
                (tpl_default.id, None, "all"),
                (tpl_custom.id, None, "security"),
                (None, None, "security"),
                (tpl_quality.id, "performance", "performance"),
            ]
            created_ids: list[tuple[str, str]] = []
            for tpl_id, explicit, expected in expectations:
                body = {"project_id": project.id}
                if tpl_id is not None:
                    body["prompt_template_id"] = tpl_id
                if explicit is not None:
                    body["audit_domain"] = explicit
                resp = await client.post("/api/v1/agent-tasks/", json=body)
                assert resp.status_code == 200
                data = resp.json()
                assert data["audit_domain"] == expected
                created_ids.append((data["id"], expected))
                async with factory() as db:
                    row = await db.get(AgentTask, data["id"])
                    assert row.audit_plan["audit_domain"] == expected

            # Legacy task with missing/invalid audit_plan defaults cleanly to "security"
            legacy_id = str(uuid4())
            async with factory() as db:
                db.add(
                    AgentTask(
                        id=legacy_id,
                        project_id=project.id,
                        name="Legacy",
                        status=AgentTaskStatus.PENDING,
                        engine_version="v2",
                        audit_plan={"audit_domain": "unknown_value"},
                        created_by=owner.id,
                    )
                )
                await db.commit()

            list_resp = await client.get("/api/v1/agent-tasks/")
            assert list_resp.status_code == 200
            by_id = {item["id"]: item for item in list_resp.json()}
            assert by_id[legacy_id]["audit_domain"] == "security"
            for tid, expected in created_ids:
                assert by_id[tid]["audit_domain"] == expected
                detail = await client.get(f"/api/v1/agent-tasks/{tid}")
                assert detail.status_code == 200
                assert detail.json()["audit_domain"] == expected
                summary = await client.get(f"/api/v1/agent-tasks/{tid}/summary")
                assert summary.status_code == 200
                assert summary.json()["audit_domain"] == expected

            # Worker forwards audit_domain to AuditPipelineConfig, provenance, and audit_plan
            quality_task_id = created_ids[0][0]
            seen_cfgs: list[AuditPipelineConfig] = []

            class _FakeProvider:
                async def run(self, cfg, _llm, **_kwargs):
                    seen_cfgs.append(cfg)

            monkeypatch.setattr(persistence, "get_audit_engine_provider", lambda **_kw: _FakeProvider())
            monkeypatch.setattr(
                persistence.LLMFactory, "create_adapter", lambda _cfg, **_kw: AsyncMock()
            )
            await persistence.run_v2_task_worker(
                quality_task_id, factory, workspace_loader=AsyncMock(return_value=tmp_path)
            )
            assert seen_cfgs[-1].audit_domain == "quality"
            async with factory() as db:
                t_row = await db.get(AgentTask, quality_task_id)
                assert t_row.provenance["audit_domain"] == "quality"
                assert t_row.audit_plan["audit_domain"] == "quality"

            # Invalid stored audit_domain falls back to "security" in worker
            await persistence.run_v2_task_worker(
                legacy_id, factory, workspace_loader=AsyncMock(return_value=tmp_path)
            )
            assert len(seen_cfgs) == 2
            assert seen_cfgs[-1].audit_domain == "security"

            # Persistence round-trip for issue_domain, domain_metrics, and recon hotspots
            quality_hotspots = {
                "hotspots": {"src/service.py": 88.5},
                "metrics_summary": {"files_scanned": 12, "max_complexity": 31},
            }
            perf_hotspots = {
                "hotspots": {"src/db.py": 92.0},
                "metrics_summary": {"n_plus_one_count": 3},
            }
            cand_quality = _DomainCandidate(
                finding_id="f-quality-1",
                slice_id="s-1",
                author_agent_id="hunter-1",
                title="Excessive cyclomatic complexity",
                vulnerability_type="high_complexity",
                severity="medium",
                file_path="src/service.py",
                line_start=10,
                line_end=120,
                summary="Complex branching impairs maintainability.",
                remediation_guide="Split into cohesive helpers.",
                evidence_chain=[
                    EvidenceStep(
                        step=1,
                        role="sink",
                        file_path="src/service.py",
                        line_start=10,
                        line_end=12,
                        code_snippet="def process(): pass",
                        explanation="High CC entry.",
                    )
                ],
                issue_domain="quality",
                domain_metrics={"cyclomatic_complexity": 31, "nesting_depth": 6},
            )
            cand_sec = CandidateFinding(
                finding_id="f-sec-1",
                slice_id="s-1",
                author_agent_id="hunter-1",
                title="SQL injection",
                vulnerability_type="sql_injection",
                cwe_id="CWE-89",
                severity="high",
                file_path="src/db.py",
                line_start=5,
                line_end=5,
                summary="Unparameterized SQL.",
                evidence_chain=[
                    EvidenceStep(
                        step=1,
                        role="sink",
                        file_path="src/db.py",
                        line_start=5,
                        line_end=5,
                        code_snippet="db.execute(q)",
                        explanation="Raw query.",
                    )
                ],
            )
            snapshot = AuditPipelineResult.model_construct(
                task_id=quality_task_id,
                phase="reporting",
                status="completed",
                repo_stats={
                    "total_files": 12,
                    "languages": {"python": 12},
                    "recon_model": {
                        "quality_hotspots": quality_hotspots,
                        "performance_hotspots": perf_hotspots,
                    },
                },
                blackboard_notes={},
                slices=[
                    AuditSlice(
                        slice_id="s-1",
                        slice_type="entrypoint_module",
                        title="Service",
                        priority="P0",
                        target_files=["src/service.py"],
                        status="completed",
                    )
                ],
                signals=[],
                findings=[cand_quality, cand_sec],
                agent_nodes=[],
                coverage=AuditCoverage(slices_total=1, slices_completed=1),
                usage=AuditUsage(),
                security_score=80.0,
                warnings=[],
                error=None,
            )
            await persistence.sync_pipeline_state(
                factory, quality_task_id, snapshot, run_id=seen_cfgs[0].run_id
            )

            async with factory() as db:
                t_row = await db.get(AgentTask, quality_task_id)
                assert t_row.repo_stats["quality_hotspots"] == quality_hotspots
                assert t_row.repo_stats["performance_hotspots"] == perf_hotspots
                assert t_row.attack_surface_summary["quality_hotspots"] == quality_hotspots
                assert t_row.attack_surface_summary["performance_hotspots"] == perf_hotspots
                assert t_row.repo_stats["languages"] == {"python": 12}

                recovered = await persistence._state_from_tables(db, t_row)
                assert recovered["blackboard"]["findings"]["f-quality-1"]["issue_domain"] == "quality"
                assert recovered["blackboard"]["findings"]["f-quality-1"]["domain_metrics"] == {
                    "cyclomatic_complexity": 31,
                    "nesting_depth": 6,
                }
                assert recovered["blackboard"]["findings"]["f-sec-1"]["issue_domain"] == "security"
                assert recovered["blackboard"]["findings"]["f-sec-1"]["domain_metrics"] is None

                db_findings = (
                    await db.execute(
                        AgentFinding.__table__.select().where(AgentFinding.task_id == quality_task_id)
                    )
                ).all()
                assert len(db_findings) == 2

            # Verify API summary & findings serializers return domain fields and hotspots
            summary_resp = await client.get(f"/api/v1/agent-tasks/{quality_task_id}/summary")
            assert summary_resp.status_code == 200
            summary_json = summary_resp.json()
            assert summary_json["audit_domain"] == "quality"
            assert summary_json["quality_hotspots"] == quality_hotspots
            assert summary_json["performance_hotspots"] == perf_hotspots

            findings_resp = await client.get(f"/api/v1/agent-tasks/{quality_task_id}/findings")
            assert findings_resp.status_code == 200
            by_cid = {f["candidate_id"]: f for f in findings_resp.json()}
            assert by_cid["f-quality-1"]["issue_domain"] == "quality"
            assert by_cid["f-quality-1"]["domain_metrics"] == {
                "cyclomatic_complexity": 31,
                "nesting_depth": 6,
            }
            assert by_cid["f-sec-1"]["issue_domain"] == "security"
            assert by_cid["f-sec-1"]["domain_metrics"] is None

            detail_resp = await client.get(
                f"/api/v1/agent-tasks/{quality_task_id}/findings/{by_cid['f-quality-1']['id']}"
            )
            assert detail_resp.status_code == 200
            assert detail_resp.json()["issue_domain"] == "quality"
            assert detail_resp.json()["domain_metrics"] == {
                "cyclomatic_complexity": 31,
                "nesting_depth": 6,
            }

            # JSON & Markdown report serializers
            json_report_resp = await client.get(
                f"/api/v1/agent-tasks/{quality_task_id}/report?format=json"
            )
            assert json_report_resp.status_code == 200
            report = json_report_resp.json()
            assert report["report_metadata"]["audit_domain"] == "quality"
            assert report["summary"]["quality_hotspots"] == quality_hotspots
            assert report["summary"]["performance_hotspots"] == perf_hotspots
            report_by_title = {item["title"]: item for item in report["findings"]}
            assert report_by_title["Excessive cyclomatic complexity"]["issue_domain"] == "quality"
            assert report_by_title["Excessive cyclomatic complexity"]["domain_metrics"] == {
                "cyclomatic_complexity": 31,
                "nesting_depth": 6,
            }
            assert report_by_title["SQL injection"]["issue_domain"] == "security"
            assert report_by_title["SQL injection"]["domain_metrics"] is None

            # Pure security task keeps reports free of extra hotspot/domain noise
            sec_task = SimpleNamespace(
                id="sec-only",
                project_id="p-1",
                engine_version="v2",
                engine_mode="standard",
                audit_profile="deep",
                audit_plan={},
                repo_stats={"total_files": 1},
                attack_surface_summary={},
                target_files=None,
                status="completed",
                security_score=90.0,
                analyzed_files=1,
                slices_total=1,
                slices_completed=1,
                signals_total=0,
                signals_triaged=0,
                total_iterations=1,
                tool_calls_count=1,
                tokens_used=10,
                tokens_prompt=5,
                tokens_completion=5,
                tokens_cached=0,
                estimated_cost_usd=0.0,
                started_at=datetime.now(UTC),
                completed_at=datetime.now(UTC),
                error_message=None,
            )
            sec_json = persistence.build_json_report(sec_task, "SecProj", [])
            assert sec_json["report_metadata"]["audit_domain"] == "security"
            assert "quality_hotspots" not in sec_json["summary"]
            assert "performance_hotspots" not in sec_json["summary"]

            md_sec = persistence.build_markdown_report(sec_task, "SecProj", [], locale="en")
            assert "Audit Domain" not in md_sec

            md_quality_resp = await client.get(
                f"/api/v1/agent-tasks/{quality_task_id}/report?format=markdown&locale=en"
            )
            assert md_quality_resp.status_code == 200
            assert "**Audit Domain**: `quality`" in md_quality_resp.text
            assert "**Issue Domain**: `quality`" in md_quality_resp.text
            assert "cyclomatic_complexity" in md_quality_resp.text

    finally:
        await engine.dispose()


def FastAPI_app(factory, owner: User):
    from fastapi import FastAPI

    app = FastAPI()
    app.include_router(agent_tasks.router, prefix="/api/v1/agent-tasks")

    async def override_get_db():
        async with factory() as db:
            yield db

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[deps.get_current_user] = lambda: owner
    return app
