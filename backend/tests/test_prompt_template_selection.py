"""Tests for user-selected preset prompt templates in Agent v2 audits."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.endpoints import agent_tasks
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import AgentTask
from app.models.project import Project
from app.models.prompt_template import PromptTemplate
from app.models.user import User
from app.services.audit_engine import persistence
from app.services.audit_engine.agents import prompts
from app.services.audit_engine.pipeline import AuditPipelineConfig, run_standalone_audit
from app.services.audit_engine.sandbox import PersistentSandbox
from app.services.llm import LLMConfig, LLMProvider, LLMService


class _ScriptedLLM(LLMService):
    def __init__(self, respond):
        super().__init__()
        self._config = LLMConfig(LLMProvider.OPENAI, "unused", "test-model", max_tokens=4096)
        self._respond = respond
        self.calls: list[tuple[str, dict]] = []

    async def chat_completion_stream(self, messages, **_options):
        system = messages[0]["content"]
        user_content = messages[1]["content"]
        task = json.loads(user_content) if user_content.startswith("{") else {}
        turn = sum(m["role"] == "assistant" for m in messages)
        self.calls.append((system, task))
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


def test_apply_prompt_template_guidance_identity_and_cap():
    assert (
        prompts.apply_prompt_template_guidance(prompts.ARCHITECT_SYSTEM_PROMPT, None)
        == prompts.ARCHITECT_SYSTEM_PROMPT
    )
    assert (
        prompts.apply_prompt_template_guidance(prompts.ARCHITECT_SYSTEM_PROMPT, "   ")
        == prompts.ARCHITECT_SYSTEM_PROMPT
    )
    long_body = "A" * 7000
    merged = prompts.apply_prompt_template_guidance(
        prompts.CRITIC_SYSTEM_PROMPT, long_body, "安全专项审计"
    )
    assert merged.startswith(prompts.CRITIC_SYSTEM_PROMPT)
    assert "## Preset Audit Prompt Template (安全专项审计)" in merged
    assert "A" * 6000 in merged
    assert "A" * 6001 not in merged


async def test_orchestrator_applies_template_before_language_directive_and_skips_verifier(
    tmp_path, monkeypatch
):
    (tmp_path / "app.py").write_text(
        "def run_query(user_id):\n    return db.execute(f'SELECT * FROM users WHERE id={user_id}')\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        PersistentSandbox, "start", AsyncMock(side_effect=OSError("no sandbox"))
    )
    focus_marker = "重点关注鉴权绕过、IDOR 和时间盲注。"

    def responder(system: str, task: dict, turn: int):
        if system.startswith(prompts.ARCHITECT_SYSTEM_PROMPT):
            return [
                (
                    "submit_artifact",
                    {
                        "artifact_type": "architecture_plan",
                        "payload": {
                            "defense_primitives": [],
                            "taint_spec": {"sources": [], "sinks": [], "sanitizers": [], "notes": ""},
                            "entry_points": ["app.py:1"],
                            "slices": [
                                {
                                    "slice_id": "s1",
                                    "slice_type": "entrypoint_module",
                                    "title": "入口审计",
                                    "priority": "P0",
                                    "target_files": ["app.py"],
                                    "entry_points": ["app.py:1"],
                                    "signal_ids": [],
                                }
                            ],
                            "summary": "1 个切片",
                        },
                    },
                )
            ]
        if system.startswith(prompts.HUNTER_SYSTEM_PROMPTS["entrypoint_module"]):
            if turn == 0:
                return [
                    (
                        "submit_candidate_finding",
                        {
                            "finding_id": "f-1",
                            "slice_id": "s1",
                            "title": "SQLi 风险",
                            "vulnerability_type": "sql_injection",
                            "cwe_id": "CWE-89",
                            "severity": "high",
                            "file_path": "app.py",
                            "line_start": 2,
                            "line_end": 2,
                            "summary": "直接拼接 SQL。",
                            "reachability": "external_proven",
                            "evidence_chain": [
                                {
                                    "step": 1,
                                    "role": "source",
                                    "file_path": "app.py",
                                    "line_start": 1,
                                    "line_end": 1,
                                    "code_snippet": "def run_query(user_id):",
                                    "explanation": "参数传入。",
                                },
                                {
                                    "step": 2,
                                    "role": "sink",
                                    "file_path": "app.py",
                                    "line_start": 2,
                                    "line_end": 2,
                                    "code_snippet": "    return db.execute(f'SELECT * FROM users WHERE id={user_id}')",
                                    "explanation": "SQL 执行。",
                                },
                            ],
                        },
                    )
                ]
            return [
                ("complete_slice", {"slice_id": "s1", "summary": "done", "triaged_signals": []})
            ]
        if system.startswith(prompts.QUICK_REVIEW_SYSTEM_PROMPT):
            return [
                (
                    "complete_slice",
                    {"slice_id": task["slice"]["slice_id"], "summary": "done", "triaged_signals": []},
                )
            ]
        if system.startswith(prompts.CRITIC_SYSTEM_PROMPT):
            return [
                (
                    "submit_artifact",
                    {
                        "artifact_type": "critic_review",
                        "payload": {
                            "finding_id": "f-1",
                            "verdict": "accepted",
                            "confidence": 0.9,
                            "reasoning": "确认 SQLi。",
                            "caller_checked": True,
                            "defense_checked": True,
                            "reachability": "external_proven",
                        },
                    },
                )
            ]
        if system.startswith(prompts.VERIFIER_SYSTEM_PROMPT):
            return [
                (
                    "submit_artifact",
                    {
                        "artifact_type": "verification_record",
                        "payload": {
                            "finding_id": "f-1",
                            "verification_tier": "tier_c_static",
                            "verification_status": "confirmed",
                            "remediation_guide": "使用参数化查询。",
                            "fix_diff": "--- a/app.py\n+++ b/app.py\n@@ -2,1 +2,1 @@\n-    return db.execute(f'SELECT * FROM users WHERE id={user_id}')\n+    return db.execute('SELECT * FROM users WHERE id=?', (user_id,))",
                        },
                    },
                )
            ]
        return []

    cfg = AuditPipelineConfig(
        project_root=tmp_path,
        use_sandbox=False,
        use_offline_vuln_db=False,
        output_language="zh-CN",
        prompt_template_id="tpl-sec",
        prompt_template_name="安全专项审计",
        prompt_template_content=focus_marker,
        streaming_pipeline=False,
    )
    llm = _ScriptedLLM(responder)
    result = await run_standalone_audit(cfg, llm)
    assert result.status == "completed"

    for prefix in (
        prompts.ARCHITECT_SYSTEM_PROMPT,
        prompts.HUNTER_SYSTEM_PROMPTS["entrypoint_module"],
        prompts.CRITIC_SYSTEM_PROMPT,
    ):
        matched = [(s, t) for s, t in llm.calls if s.startswith(prefix)]
        assert matched, f"missing role {prefix[:20]}"
        sys_p, task_payload = matched[0]
        tpl_pos = sys_p.index(focus_marker)
        lang_pos = sys_p.index("Output Language Requirement (简体中文)")
        assert tpl_pos < lang_pos
        assert task_payload["prompt_template"] == {"id": "tpl-sec", "name": "安全专项审计"}

    verifier_calls = [(s, t) for s, t in llm.calls if s.startswith(prompts.VERIFIER_SYSTEM_PROMPT)]
    assert verifier_calls
    assert focus_marker not in verifier_calls[0][0]
    assert "prompt_template" not in verifier_calls[0][1]

    quick_cfg = AuditPipelineConfig(
        project_root=tmp_path,
        audit_profile="quick",
        use_sandbox=False,
        use_offline_vuln_db=False,
        output_language="zh-CN",
        prompt_template_id="tpl-sec",
        prompt_template_name="安全专项审计",
        prompt_template_content=focus_marker,
        streaming_pipeline=False,
    )
    quick_llm = _ScriptedLLM(responder)
    assert (await run_standalone_audit(quick_cfg, quick_llm)).status == "completed"
    quick_calls = [
        (s, t) for s, t in quick_llm.calls if s.startswith(prompts.QUICK_REVIEW_SYSTEM_PROMPT)
    ]
    assert quick_calls and focus_marker in quick_calls[0][0]
    assert quick_calls[0][1]["prompt_template"] == {"id": "tpl-sec", "name": "安全专项审计"}


async def test_api_rbac_and_worker_prompt_template_resolution(tmp_path, monkeypatch):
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
    other = User(
        id=str(uuid4()),
        email="other@example.com",
        hashed_password="x",
        full_name="Other",
        role="member",
        is_active=True,
    )
    project = Project(
        id=str(uuid4()),
        name="Template Repo",
        description="Test repo",
        source_type="zip",
        owner_id=owner.id,
    )
    sys_tpl = PromptTemplate(
        id="tpl-system-sec",
        name="安全专项审计",
        description="Security focused",
        template_type="system",
        content_zh="中文安全模板内容",
        content_en="English security template content",
        is_system=True,
        is_active=True,
    )
    private_tpl = PromptTemplate(
        id="tpl-other-private",
        name="Other Private",
        template_type="system",
        content_zh="私密内容",
        is_system=False,
        is_active=True,
        created_by=other.id,
    )
    inactive_tpl = PromptTemplate(
        id="tpl-inactive",
        name="Inactive",
        template_type="system",
        content_zh="停用内容",
        is_system=True,
        is_active=False,
    )
    async with factory() as db:
        db.add_all([owner, other, project, sys_tpl, private_tpl, inactive_tpl])
        await db.commit()

    app = FastAPI()
    app.include_router(agent_tasks.router, prefix="/api/v1/agent-tasks")

    async def override_get_db():
        async with factory() as db:
            yield db

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[deps.get_current_user] = lambda: owner
    monkeypatch.setattr(agent_tasks, "async_session_factory", factory)
    monkeypatch.setattr(agent_tasks, "_execute_agent_task", AsyncMock())

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Valid system template persisted on audit_plan
        ok_resp = await client.post(
            "/api/v1/agent-tasks/",
            json={
                "project_id": project.id,
                "prompt_template_id": sys_tpl.id,
                "output_language": "zh-CN",
            },
        )
        assert ok_resp.status_code == 200
        zh_task_id = ok_resp.json()["id"]
        async with factory() as db:
            t_zh = await db.get(AgentTask, zh_task_id)
            assert t_zh.audit_plan["prompt_template_id"] == sys_tpl.id
            assert t_zh.audit_plan["prompt_template_name"] == "安全专项审计"

        # 2. English task uses content_en in worker
        en_resp = await client.post(
            "/api/v1/agent-tasks/",
            json={
                "project_id": project.id,
                "prompt_template_id": sys_tpl.id,
                "output_language": "en-US",
            },
        )
        assert en_resp.status_code == 200
        en_task_id = en_resp.json()["id"]

        # 3. Other user's private template -> 403
        forbidden_resp = await client.post(
            "/api/v1/agent-tasks/",
            json={"project_id": project.id, "prompt_template_id": private_tpl.id},
        )
        assert forbidden_resp.status_code == 403

        # 4. Inactive / missing template -> 404
        inactive_resp = await client.post(
            "/api/v1/agent-tasks/",
            json={"project_id": project.id, "prompt_template_id": inactive_tpl.id},
        )
        assert inactive_resp.status_code == 404
        missing_resp = await client.post(
            "/api/v1/agent-tasks/",
            json={"project_id": project.id, "prompt_template_id": "does-not-exist"},
        )
        assert missing_resp.status_code == 404

        # 5. Worker loads localized template content and writes provenance
        seen_cfgs: list[AuditPipelineConfig] = []

        class _FakeProvider:
            async def run(self, cfg, _llm, **_kwargs):
                seen_cfgs.append(cfg)

        monkeypatch.setattr(persistence, "get_audit_engine_provider", lambda **_kw: _FakeProvider())
        monkeypatch.setattr(
            persistence.LLMFactory, "create_adapter", lambda _cfg, **_kw: AsyncMock()
        )
        await persistence.run_v2_task_worker(
            zh_task_id, factory, workspace_loader=AsyncMock(return_value=tmp_path)
        )
        assert seen_cfgs[-1].prompt_template_id == sys_tpl.id
        assert seen_cfgs[-1].prompt_template_name == "安全专项审计"
        assert seen_cfgs[-1].prompt_template_content == "中文安全模板内容"
        async with factory() as db:
            row_zh = await db.get(AgentTask, zh_task_id)
            assert row_zh.provenance["prompt_template_id"] == sys_tpl.id
            assert row_zh.provenance["prompt_template_name"] == "安全专项审计"

        await persistence.run_v2_task_worker(
            en_task_id, factory, workspace_loader=AsyncMock(return_value=tmp_path)
        )
        assert seen_cfgs[-1].prompt_template_content == "English security template content"

    await engine.dispose()
