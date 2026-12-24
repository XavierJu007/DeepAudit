"""Tests for Agent Audit output-language propagation and cached finding localization."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from app.api import deps
from app.api.v1.endpoints import agent_tasks
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import AgentFinding, AgentTask, AgentTaskStatus, VerificationTier
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.audit_engine import persistence
from app.services.audit_engine.agents import orchestrator as orch_mod
from app.services.audit_engine.agents import prompts
from app.services.audit_engine.grounding import (
    ensure_remediation_and_diff,
    evaluate_balanced_fp_gate,
)
from app.services.audit_engine.pipeline import AuditPipelineConfig, run_standalone_audit
from app.services.audit_engine.sandbox import PersistentSandbox
from app.services.html_report_generator import generate_interactive_html_report
from app.services.llm import LLMConfig, LLMProvider, LLMService
from app.services.llm.types import LLMResponse
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine


class _ScriptedLLM(LLMService):
    def __init__(self, responder):
        super().__init__()
        self._config = LLMConfig(LLMProvider.OPENAI, "unused", "test-model", max_tokens=4096)
        self._responder = responder
        self.calls: list[tuple[str, dict]] = []

    async def chat_completion_stream(self, messages, **_options):
        system = messages[0]["content"]
        user_content = messages[1]["content"]
        task = json.loads(user_content) if user_content.startswith("{") else {}
        turn = sum(m["role"] == "assistant" for m in messages)
        self.calls.append((system, task))
        actions = self._responder(system, task, turn)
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


def test_normalize_and_apply_output_language_directive():
    assert prompts.normalize_output_language(None) is None
    assert prompts.normalize_output_language("fr-FR") is None
    assert prompts.normalize_output_language("zh") == "zh-CN"
    assert prompts.normalize_output_language("zh-CN,zh;q=0.9,en;q=0.8") == "zh-CN"
    assert prompts.normalize_output_language("en-GB,en;q=0.9") == "en-US"

    # Unset language MUST leave built-in prompt untouched for legacy equality checks.
    assert (
        prompts.apply_output_language_directive(prompts.ARCHITECT_SYSTEM_PROMPT, None)
        == prompts.ARCHITECT_SYSTEM_PROMPT
    )

    zh_prompt = prompts.apply_output_language_directive(
        prompts.HUNTER_SYSTEM_PROMPTS["entrypoint_module"], "zh-CN"
    )
    assert zh_prompt.startswith(prompts.HUNTER_SYSTEM_PROMPTS["entrypoint_module"])
    assert "简体中文" in zh_prompt
    assert "SQLi" in zh_prompt and "CWE-xxx" in zh_prompt

    en_prompt = prompts.apply_output_language_directive(prompts.CRITIC_SYSTEM_PROMPT, "en-US")
    assert "Output Language Requirement (English)" in en_prompt


def test_grounding_helpers_respect_output_language():
    en_guide, en_diff = ensure_remediation_and_diff(
        "app.py", 10, 10, "cursor.execute(sql)", None, None, "sql_injection"
    )
    assert "parameterized queries" in en_guide.lower()
    assert "TODO: Replace dynamic SQL" in en_diff

    zh_guide, zh_diff = ensure_remediation_and_diff(
        "app.py",
        10,
        10,
        "cursor.execute(sql)",
        None,
        None,
        "sql_injection",
        output_language="zh-CN",
    )
    assert "参数化查询" in zh_guide
    assert "PreparedStatement" in zh_guide
    assert "动态 SQL" in zh_diff

    zh_decision = evaluate_balanced_fp_gate(
        file_path="tests/test_app.py",
        severity="high",
        reachability="internal_unproven",
        grounding_status="ungrounded",
        output_language="zh-CN",
    )
    assert zh_decision.verdict == "needs_review"
    assert any("internal_unproven" in n and "可达性" in n for n in zh_decision.notes)
    assert any("降级" in n for n in zh_decision.notes)


async def test_orchestrator_applies_zh_directive_to_all_roles(tmp_path, monkeypatch):
    app_file = tmp_path / "app.py"
    app_file.write_text(
        "def run_query(user_id):\n    return db.execute(f'SELECT * FROM users WHERE id={user_id}')\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        PersistentSandbox, "start", AsyncMock(side_effect=OSError("no sandbox in unit test"))
    )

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
                                    "title": "入口 SQLi 审计",
                                    "priority": "P0",
                                    "target_files": ["app.py"],
                                    "entry_points": ["app.py:1"],
                                    "signal_ids": [],
                                }
                            ],
                            "summary": "发现 1 个高危入口切片",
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
                            "finding_id": "f-sqli",
                            "slice_id": "s1",
                            "title": "run_query 中存在 SQLi 注入风险",
                            "vulnerability_type": "sql_injection",
                            "cwe_id": "CWE-89",
                            "severity": "high",
                            "file_path": "app.py",
                            "line_start": 2,
                            "line_end": 2,
                            "summary": "user_id 未经参数化直接拼接到 SQL 语句中。",
                            "reachability": "external_proven",
                            "evidence_chain": [
                                {
                                    "step": 1,
                                    "role": "source",
                                    "file_path": "app.py",
                                    "line_start": 1,
                                    "line_end": 1,
                                    "code_snippet": "def run_query(user_id):",
                                    "explanation": "外部参数 user_id 进入函数。",
                                },
                                {
                                    "step": 2,
                                    "role": "sink",
                                    "file_path": "app.py",
                                    "line_start": 2,
                                    "line_end": 2,
                                    "code_snippet": "    return db.execute(f'SELECT * FROM users WHERE id={user_id}')",
                                    "explanation": "拼接后的字符串直接传入 db.execute。",
                                },
                            ],
                        },
                    )
                ]
            return [
                (
                    "complete_slice",
                    {"slice_id": "s1", "summary": "已完成切片审计", "triaged_signals": []},
                )
            ]
        if system.startswith(prompts.QUICK_REVIEW_SYSTEM_PROMPT):
            return [
                (
                    "complete_slice",
                    {
                        "slice_id": task["slice"]["slice_id"],
                        "summary": "快速审计完成",
                        "triaged_signals": [],
                    },
                )
            ]
        if system.startswith(prompts.CRITIC_SYSTEM_PROMPT):
            return [
                (
                    "submit_artifact",
                    {
                        "artifact_type": "critic_review",
                        "payload": {
                            "finding_id": "f-sqli",
                            "verdict": "accepted",
                            "confidence": 0.95,
                            "reasoning": "确认存在 SQLi 拼接漏洞且无参数化防护。",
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
                            "finding_id": "f-sqli",
                            "verification_tier": "tier_c_static",
                            "verification_status": "confirmed",
                            "remediation_guide": "改用参数化查询。",
                            "fix_diff": "--- a/app.py\n+++ b/app.py\n@@ -2,1 +2,1 @@\n-    return db.execute(f'SELECT * FROM users WHERE id={user_id}')\n+    return db.execute('SELECT * FROM users WHERE id=?', (user_id,))",
                        },
                    },
                )
            ]
        return []

    llm = _ScriptedLLM(responder)
    cfg = AuditPipelineConfig(
        project_root=tmp_path,
        use_sandbox=False,
        use_offline_vuln_db=False,
        output_language="zh",
        streaming_pipeline=False,
    )
    assert cfg.output_language == "zh-CN"
    result = await run_standalone_audit(cfg, llm)
    assert result.status == "completed"
    assert len(result.findings) == 1
    assert any(
        "简体中文" in sys_p and task.get("output_language") == "zh-CN"
        for sys_p, task in llm.calls
        if sys_p.startswith(prompts.ARCHITECT_SYSTEM_PROMPT)
    )
    assert any(
        "简体中文" in sys_p and task.get("output_language") == "zh-CN"
        for sys_p, task in llm.calls
        if sys_p.startswith(prompts.HUNTER_SYSTEM_PROMPTS["entrypoint_module"])
    )
    assert any(
        "简体中文" in sys_p and task.get("output_language") == "zh-CN"
        for sys_p, task in llm.calls
        if sys_p.startswith(prompts.CRITIC_SYSTEM_PROMPT)
    )
    assert any(
        "简体中文" in sys_p and task.get("output_language") == "zh-CN"
        for sys_p, task in llm.calls
        if sys_p.startswith(prompts.VERIFIER_SYSTEM_PROMPT)
    )

    quick_llm = _ScriptedLLM(responder)
    quick_cfg = AuditPipelineConfig(
        project_root=tmp_path,
        audit_profile="quick",
        use_sandbox=False,
        use_offline_vuln_db=False,
        output_language="zh-CN",
        streaming_pipeline=False,
    )
    quick_result = await run_standalone_audit(quick_cfg, quick_llm)
    assert quick_result.status == "completed"
    assert any(
        "简体中文" in sys_p and task.get("output_language") == "zh-CN"
        for sys_p, task in quick_llm.calls
        if sys_p.startswith(prompts.QUICK_REVIEW_SYSTEM_PROMPT)
    )


async def test_api_language_resolution_and_cached_localization(monkeypatch, tmp_path):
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
    viewer = User(
        id=str(uuid4()),
        email="viewer@example.com",
        hashed_password="x",
        full_name="Viewer",
        role="member",
        is_active=True,
    )
    project = Project(
        id=str(uuid4()),
        name="Localization Repo",
        description="Test repo",
        source_type="zip",
        owner_id=owner.id,
    )
    membership = ProjectMember(project_id=project.id, user_id=viewer.id, role="viewer")
    user_cfg = UserConfig(
        id=str(uuid4()),
        user_id=owner.id,
        llm_config=json.dumps(
            {
                "llmProvider": "openai",
                "llmApiKey": "sk-test-fake",
                "llmModel": "gpt-test",
                "llmBaseUrl": "https://api.example.test",
            }
        ),
        other_config=json.dumps({"outputLanguage": "en-US"}),
    )
    async with factory() as db:
        db.add_all([owner, viewer, project, membership, user_cfg])
        await db.commit()

    current_user_holder = {"user": owner}

    async def override_get_db():
        async with factory() as db:
            yield db

    app = FastAPI()
    app.include_router(agent_tasks.router, prefix="/api/v1/agent-tasks")
    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[deps.get_current_user] = lambda: current_user_holder["user"]
    monkeypatch.setattr(agent_tasks, "async_session_factory", factory)
    monkeypatch.setattr(agent_tasks, "_execute_agent_task", AsyncMock())

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Accept-Language fallback stored on audit_plan
        r1 = await client.post(
            "/api/v1/agent-tasks/",
            json={"project_id": project.id},
            headers={"Accept-Language": "zh-CN,zh;q=0.9"},
        )
        assert r1.status_code == 200
        t1_id = r1.json()["id"]
        async with factory() as db:
            t1 = await db.get(AgentTask, t1_id)
            assert (t1.audit_plan or {}).get("output_language") == "zh-CN"

        # 2. Explicit output_language overrides Accept-Language
        r2 = await client.post(
            "/api/v1/agent-tasks/",
            json={"project_id": project.id, "output_language": "en-US"},
            headers={"Accept-Language": "zh-CN"},
        )
        assert r2.status_code == 200
        t2_id = r2.json()["id"]
        async with factory() as db:
            t2 = await db.get(AgentTask, t2_id)
            assert (t2.audit_plan or {}).get("output_language") == "en-US"

        # 3. Worker resolution priority: audit_plan > UserConfig.otherConfig.outputLanguage
        seen_configs: list[AuditPipelineConfig] = []

        async def fake_run(cfg, _llm, **_kwargs):
            seen_configs.append(cfg)
            return SimpleNamespace(status="completed")

        monkeypatch.setattr(persistence, "run_standalone_audit", fake_run)
        monkeypatch.setattr(orch_mod.AuditOrchestrator, "run", AsyncMock())
        monkeypatch.setattr(
            persistence.LLMFactory, "create_adapter", lambda _cfg, **_kw: AsyncMock()
        )

        class _FakeProvider:
            async def run(self, cfg, _llm, **_kwargs):
                seen_configs.append(cfg)

        monkeypatch.setattr(
            persistence, "get_audit_engine_provider", lambda **_kw: _FakeProvider()
        )
        await persistence.run_v2_task_worker(
            t1_id, factory, workspace_loader=AsyncMock(return_value=tmp_path)
        )
        assert seen_configs[-1].output_language == "zh-CN"

        # Without audit_plan output_language, falls back to UserConfig.otherConfig.outputLanguage ("en-US")
        t3_id = str(uuid4())
        async with factory() as db:
            db.add(
                AgentTask(
                    id=t3_id,
                    project_id=project.id,
                    name="No plan lang",
                    status=AgentTaskStatus.PENDING,
                    engine_version="v2",
                    created_by=owner.id,
                )
            )
            await db.commit()
        await persistence.run_v2_task_worker(
            t3_id, factory, workspace_loader=AsyncMock(return_value=tmp_path)
        )
        assert seen_configs[-1].output_language == "en-US"

        # 4. Seed an English finding and test POST /{task_id}/findings/localize
        finding_id = str(uuid4())
        async with factory() as db:
            db.add(
                AgentFinding(
                    id=finding_id,
                    task_id=t1_id,
                    vulnerability_type="sql_injection",
                    severity="high",
                    title="SQLi in user search endpoint",
                    description="Untrusted input reaches cursor.execute without parameterization.",
                    suggestion="Use parameterized SQL queries.",
                    critic_reasoning="Confirmed lack of parameter binding in db.py.",
                    cwe_id="CWE-89",
                    file_path="db.py",
                    line_start=12,
                    line_end=12,
                    code_snippet="cursor.execute(f'SELECT * FROM users WHERE name={q}')",
                    evidence_chain=[
                        {
                            "step": 1,
                            "role": "source",
                            "file_path": "api.py",
                            "line_start": 5,
                            "line_end": 5,
                            "code_snippet": "q = request.args.get('q')",
                            "explanation": "User-controlled query param enters handler.",
                        }
                    ],
                    verification_tier=VerificationTier.TIER_C_STATIC,
                    finding_metadata={"candidate_id": "cand-1"},
                )
            )
            await db.commit()

        # Viewer forbidden (403)
        current_user_holder["user"] = viewer
        denied = await client.post(f"/api/v1/agent-tasks/{t1_id}/findings/localize", json={})
        assert denied.status_code == 403

        # Owner translates and caches
        current_user_holder["user"] = owner
        translate_calls = 0

        class _MockTranslateAdapter:
            async def complete(self, _request):
                nonlocal translate_calls
                translate_calls += 1
                payload = {
                    "items": [
                        {
                            "id": finding_id,
                            "title": "用户搜索接口存在 SQLi 注入漏洞",
                            "description": "不可信输入未经参数化直接流入 cursor.execute。",
                            "suggestion": "改用参数化 SQL 查询。",
                            "critic_reasoning": "确认 db.py 中缺少参数绑定。",
                            "evidence_explanations": ["用户可控查询参数进入处理器。"],
                        }
                    ]
                }
                return LLMResponse(content=f"```json\n{json.dumps(payload, ensure_ascii=False)}\n```")

        monkeypatch.setattr(
            "app.services.finding_localization_service.LLMFactory.create_adapter",
            lambda _cfg, **_kw: _MockTranslateAdapter(),
        )

        loc1 = await client.post(
            f"/api/v1/agent-tasks/{t1_id}/findings/localize",
            json={"locale": "zh-CN"},
        )
        assert loc1.status_code == 200
        body1 = loc1.json()
        assert body1["translated_count"] == 1
        assert body1["skipped_count"] == 0
        assert translate_calls == 1
        assert body1["findings"][0]["translations"]["zh"]["title"] == "用户搜索接口存在 SQLi 注入漏洞"
        # Original DB columns remain intact for lossless EN <-> CN switching
        assert body1["findings"][0]["title"] == "SQLi in user search endpoint"
        assert (
            body1["findings"][0]["code_snippet"]
            == "cursor.execute(f'SELECT * FROM users WHERE name={q}')"
        )

        # Second call hits cache and does NOT call LLM again
        loc2 = await client.post(
            f"/api/v1/agent-tasks/{t1_id}/findings/localize",
            json={"locale": "zh-CN"},
        )
        assert loc2.status_code == 200
        assert loc2.json()["translated_count"] == 0
        assert loc2.json()["skipped_count"] == 1
        assert translate_calls == 1

        # GET /findings exposes cached translations
        listed = await client.get(f"/api/v1/agent-tasks/{t1_id}/findings")
        assert listed.status_code == 200
        assert listed.json()[0]["translations"]["zh"]["title"] == "用户搜索接口存在 SQLi 注入漏洞"

        # Markdown report overlays cached Chinese translation for locale=zh
        md_zh = await client.get(
            f"/api/v1/agent-tasks/{t1_id}/report", params={"format": "markdown", "locale": "zh"}
        )
        assert md_zh.status_code == 200
        assert "用户搜索接口存在 SQLi 注入漏洞" in md_zh.text
        assert "不可信输入未经参数化直接流入 cursor.execute" in md_zh.text
        assert "用户可控查询参数进入处理器。" in md_zh.text

        # Markdown report keeps original English for locale=en
        md_en = await client.get(
            f"/api/v1/agent-tasks/{t1_id}/report", params={"format": "markdown", "locale": "en"}
        )
        assert md_en.status_code == 200
        assert "SQLi in user search endpoint" in md_en.text

        # Interactive HTML report overlays cached Chinese translation for locale=zh
        html_doc = generate_interactive_html_report(
            {"id": t1_id, "project_name": project.name},
            listed.json(),
            locale="zh",
        )
        assert "用户搜索接口存在 SQLi 注入漏洞" in html_doc

    await engine.dispose()
