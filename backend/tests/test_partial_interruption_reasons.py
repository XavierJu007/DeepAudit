"""Tests for actionable partial/budget interruption reasons in orchestrator and persistence."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock
from uuid import uuid4

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.base import Base
from app.models.agent_task import AgentTask, AgentTaskStatus
from app.models.project import Project
from app.models.user import User
from app.services.audit_engine.agents import prompts
from app.services.audit_engine.blackboard import AuditSlice
from app.services.audit_engine.persistence import sync_pipeline_state
from app.services.audit_engine.pipeline import (
    AgentTreeNodeRecord,
    AuditCoverage,
    AuditPipelineConfig,
    AuditPipelineResult,
    AuditUsage,
    run_standalone_audit,
)
from app.services.audit_engine.sandbox import PersistentSandbox
from app.services.llm import LLMConfig, LLMProvider, LLMService


class _LoopingLLM(LLMService):
    def __init__(self, respond):
        super().__init__()
        self._config = LLMConfig(LLMProvider.OPENAI, "unused", "test-model", max_tokens=2048)
        self._respond = respond

    async def chat_completion_stream(self, messages, **_options):
        system = messages[0]["content"]
        task = json.loads(messages[1]["content"]) if messages[1]["content"].startswith("{") else {}
        turn = sum(m["role"] == "assistant" for m in messages)
        actions = self._respond(system, task, turn)
        calls = [
            {
                "id": f"call-{turn}-{i}",
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(args)},
            }
            for i, (name, args) in enumerate(actions)
        ]
        yield {
            "type": "done",
            "content": "",
            "finish_reason": "tool_calls" if calls else "stop",
            "tool_calls": calls,
            "usage": {
                "prompt_tokens": 10,
                "completion_tokens": 5,
                "total_tokens": 15,
                "cached_tokens": 0,
                "cost_usd": 0.001,
            },
        }


async def _make_db():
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
        name="Partial Reason Repo",
        description="Test repo",
        source_type="zip",
        owner_id=owner.id,
    )
    task = AgentTask(
        id=str(uuid4()),
        project_id=project.id,
        name="Partial Test",
        status=AgentTaskStatus.RUNNING,
        engine_version="v2",
        created_by=owner.id,
        audit_plan={"output_language": "zh-CN"},
    )
    async with factory() as db:
        db.add_all([owner, project, task])
        await db.commit()
    return engine, factory, task.id


def _make_snapshot(
    task_id: str,
    *,
    status: str = "partial",
    nodes: list[AgentTreeNodeRecord] | None = None,
    slices: list[AuditSlice] | None = None,
    warnings: list[str] | None = None,
    slices_completed: int = 1,
    slices_total: int = 3,
    cost_usd: float = 0.0,
    total_tokens: int = 100,
) -> AuditPipelineResult:
    return AuditPipelineResult(
        task_id=task_id,
        phase="hunting",
        status=status,  # type: ignore[arg-type]
        repo_stats={"total_files": 4, "languages": {"python": 1}},
        blackboard_notes={},
        slices=slices or [],
        signals=[],
        findings=[],
        agent_nodes=nodes or [],
        coverage=AuditCoverage(
            slices_total=slices_total,
            slices_completed=slices_completed,
        ),
        usage=AuditUsage(prompt_tokens=total_tokens, completion_tokens=0, total_tokens=total_tokens, cost_usd=cost_usd),
        warnings=warnings or [],
    )


async def test_max_iterations_populates_summary_and_persists_partial_reason(tmp_path, monkeypatch):
    (tmp_path / "app.py").write_text(
        "def run_query(user_id):\n    return db.execute(f'SELECT * FROM users WHERE id={user_id}')\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        PersistentSandbox, "start", AsyncMock(side_effect=OSError("no sandbox"))
    )

    def responder(system: str, _task: dict, turn: int):
        if system.startswith(prompts.QUICK_REVIEW_SYSTEM_PROMPT):
            return [("code_search", {"mode": "fts", "query": f"user_{turn}"})]
        return []

    cfg = AuditPipelineConfig(
        project_root=tmp_path,
        audit_profile="quick",
        use_sandbox=False,
        use_offline_vuln_db=False,
        output_language="zh-CN",
        max_hunter_iterations=2,
        streaming_pipeline=False,
    )
    result = await run_standalone_audit(cfg, _LoopingLLM(responder))
    assert result.status == "partial"
    hunter = next(n for n in result.agent_nodes if n.role == "hunter")
    assert hunter.status == "max_iterations"
    assert "达到最大迭代轮数上限" in hunter.result_summary

    engine, factory, task_id = await _make_db()
    try:
        await sync_pipeline_state(factory, task_id, result.model_copy(update={"task_id": task_id}))
        async with factory() as db:
            row = await db.get(AgentTask, task_id)
            assert "审计尚未完整完成" in row.error_message
            assert "达到最大迭代轮数上限" in row.error_message
            assert "可点击断点续跑继续审计" in row.error_message
            reasons = row.attack_surface_summary["interruption_reasons"]
            assert len(reasons) == 1
            assert reasons[0]["status"] == "max_iterations"
            assert reasons[0]["agent_id"] == hunter.agent_id
    finally:
        await engine.dispose()


async def test_timeout_missing_submission_and_secret_redaction():
    engine, factory, task_id = await _make_db()
    try:
        secret = "sk-secret12345678901234567890"
        snap = _make_snapshot(
            task_id,
            nodes=[
                AgentTreeNodeRecord(
                    agent_id="hunter-1",
                    role="hunter",
                    name="Auth routes",
                    status="failed",
                    result_summary="Agent time limit exceeded",
                    iterations=4,
                ),
                AgentTreeNodeRecord(
                    agent_id="hunter-2",
                    role="hunter",
                    name="Order API",
                    status="failed",
                    result_summary="Missing required slice_complete submission",
                    iterations=3,
                ),
                AgentTreeNodeRecord(
                    agent_id="critic-1",
                    role="critic",
                    name="Review f-1",
                    status="failed",
                    result_summary=f"401 Unauthorized using api_key={secret}",
                    iterations=1,
                ),
            ],
            slices_completed=1,
            slices_total=4,
        )
        await sync_pipeline_state(factory, task_id, snap)
        async with factory() as db:
            row = await db.get(AgentTask, task_id)
            assert "已完成 1/4 个切片" in row.error_message
            assert "单 Agent 执行超时" in row.error_message
            assert "未提交必需结果" in row.error_message
            assert "等共 3 项异常" in row.error_message
            assert secret not in row.error_message
            reasons = row.attack_surface_summary["interruption_reasons"]
            assert len(reasons) == 3
            assert secret not in json.dumps(reasons, ensure_ascii=False)
            assert "[REDACTED]" in reasons[2]["reason"]
    finally:
        await engine.dispose()


async def test_cost_budget_exhausted_reports_usd_cap():
    engine, factory, task_id = await _make_db()
    try:
        async with factory() as db:
            row = await db.get(AgentTask, task_id)
            row.max_cost_usd = 1.5
            await db.commit()
        snap = _make_snapshot(
            task_id,
            status="budget_exhausted",
            cost_usd=1.75,
            total_tokens=4200,
            slices_completed=2,
            slices_total=5,
        )
        await sync_pipeline_state(factory, task_id, snap)
        async with factory() as db:
            row = await db.get(AgentTask, task_id)
            assert "费用预算已耗尽" in row.error_message
            assert "$1.7500" in row.error_message
            assert "$1.5000" in row.error_message
            assert "已完成 2/5 个切片" in row.error_message
            assert "可点击断点续跑继续审计" in row.error_message
    finally:
        await engine.dispose()


async def test_auto_resume_skipped_failed_node_records_reason_warning(tmp_path, monkeypatch):
    (tmp_path / "app.py").write_text("def hello():\n    return 1\n", encoding="utf-8")
    monkeypatch.setattr(
        PersistentSandbox, "start", AsyncMock(side_effect=OSError("no sandbox"))
    )
    from app.services.audit_engine.agents.orchestrator import AuditOrchestrator

    cfg = AuditPipelineConfig(
        project_root=tmp_path,
        audit_profile="quick",
        use_sandbox=False,
        use_offline_vuln_db=False,
        output_language="zh-CN",
        automatic_resume=True,
        streaming_pipeline=False,
    )
    orch = AuditOrchestrator(cfg, _LoopingLLM(lambda *_: []))
    orch.slices = [
        AuditSlice(
            slice_id="s1",
            slice_type="entrypoint_module",
            title="Core Slice",
            priority="P0",
            target_files=["app.py"],
            entry_points=["app.py:1"],
        )
    ]
    from app.services.audit_engine.blackboard import AuditBlackboard
    from app.services.audit_engine.intelligence import CodeIndex

    orch.task_dir = tmp_path
    orch.board = AuditBlackboard(cfg.task_id, tmp_path)
    await orch.board.add_slice(orch.slices[0])
    orch.index = CodeIndex(tmp_path, tmp_path / "idx.sqlite")
    try:
        from app.services.audit_engine.runtime import ModelRole

        checkpoint = {
            "agent_id": "hunter-1",
            "status": "failed",
            "auto_retry_count": 1,
            "state": {"error": "Upstream HTTP 502 Bad Gateway", "iterations": 2, "retryable": False},
        }
        await orch._agent(
            ModelRole.HUNTER,
            "Core Slice",
            prompts.QUICK_REVIEW_SYSTEM_PROMPT,
            {"slice": {"slice_id": "s1"}},
            slice_=orch.slices[0],
            resume_checkpoint=checkpoint,
        )
        assert orch.partial is True
        assert any("Upstream HTTP 502 Bad Gateway" in w for w in orch.warnings)
    finally:
        orch.index.close()


async def test_partial_and_budget_exhausted_persist_as_partial_status_and_progress():
    engine, factory, task_id = await _make_db()
    try:
        for outcome in ("partial", "budget_exhausted"):
            snap = _make_snapshot(
                task_id,
                status=outcome,
                total_tokens=4200,
                slices_completed=2,
                slices_total=19,
            )
            await sync_pipeline_state(factory, task_id, snap)
            async with factory() as db:
                row = await db.get(AgentTask, task_id)
                assert row.status == AgentTaskStatus.PARTIAL
                assert row.completed_at is not None
                assert row.progress_percentage == 10.5
    finally:
        await engine.dispose()


def test_agent_task_response_normalizes_legacy_completed_incomplete_rows():
    from datetime import UTC, datetime

    from app.api.v1.endpoints.agent_tasks import AgentTaskResponse

    now = datetime.now(UTC)
    resp = AgentTaskResponse(
        id="legacy-1",
        project_id="proj-1",
        status=AgentTaskStatus.COMPLETED,
        engine_version="v2",
        slices_completed=2,
        slices_total=19,
        progress_percentage=100.0,
        error_message="Token budget exhausted",
        created_at=now,
    )
    assert resp.status == AgentTaskStatus.PARTIAL
    assert resp.progress_percentage == 10.5

    # Cleanly completed v2 task must remain completed at 100%.
    clean = AgentTaskResponse(
        id="clean-1",
        project_id="proj-1",
        status=AgentTaskStatus.COMPLETED,
        engine_version="v2",
        slices_completed=5,
        slices_total=5,
        progress_percentage=100.0,
        created_at=now,
    )
    assert clean.status == AgentTaskStatus.COMPLETED
    assert clean.progress_percentage == 100.0
