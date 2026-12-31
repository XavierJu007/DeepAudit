"""End-to-end integration tests for ShadowLens P0+P1 features."""

from __future__ import annotations

import asyncio
import json
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.endpoints import agent_tasks as agent_tasks_ep
from app.api.v1.endpoints import config as config_ep
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import (
    AgentCheckpoint,
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    FindingStatus,
)
from app.models.audit import AuditIssue, AuditTask
from app.models.project import Project
from app.models.user import User
from app.models.user_config import UserConfig
from app.services import scanner as scanner_mod
from app.services.audit_engine.agents.budget import AuditGateway, AuditTokenBudget
from app.services.audit_engine.agents.orchestrator import AuditOrchestrator, _build_role_overrides
from app.services.audit_engine.blackboard.models import CandidateFinding, EvidenceStep
from app.services.audit_engine.extensions.provider import RemoteAuditEngineProvider
from app.services.audit_engine.extensions.remote_client import (
    RemoteEngineClient,
    RemoteEngineError,
    _map_sse_event_to_runtime,
)
from app.services.audit_engine.extensions.schemas import RemoteEngineSettings, RemoteSSEEvent
from app.services.audit_engine.persistence import persist_checkpoint, sync_pipeline_state
from app.services.audit_engine.pipeline import (
    AuditCoverage,
    AuditPipelineConfig,
    AuditPipelineResult,
    AuditUsage,
    run_standalone_audit,
)
from app.services.audit_engine.runtime.gateway import BudgetExhaustedError, LLMGateway, ModelRole
from app.services.llm.service import LLMService
from app.services.masking import MaskingScope
from app.services.scanner import _repo_issue_fields, run_file_scan, scan_repo_task, task_control
from app.services.task_markdown_report import build_task_markdown_report


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _init_git_repo(repo: Path, files: dict[str, str]) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@shadowlens.local")
    _git(repo, "config", "user.name", "ShadowLens Test")
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    return _git(repo, "rev-parse", "HEAD")


def _commit_changes(repo: Path, updates: dict[str, str], msg: str = "update") -> str:
    for rel, content in updates.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", msg)
    return _git(repo, "rev-parse", "HEAD")


async def _make_db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    return engine, factory


# ---------------------------------------------------------------------------
# 1. End-to-end File-by-File Scan (run_file_scan)
# ---------------------------------------------------------------------------


async def test_file_scan_end_to_end_diff_grounding_fp_gate_cost_and_provenance(tmp_path: Path):
    repo = tmp_path / "repo"
    base_sha = _init_git_repo(
        repo,
        {
            "app/security.py": "def require_auth(user):\n    return get_current_user(user)\n",
            "app/utils.py": (
                "import sqlite3\n"
                "from app.security import require_auth\n"
                "\n"
                "def pad_one():\n"
                "    return 1\n"
                "\n"
                "def run_unsafe_query(user_input):\n"
                "    conn = sqlite3.connect('db.sqlite')\n"
                "    sql = f'SELECT * FROM items WHERE id = {user_input}'\n"
                "    return conn.execute(sql)\n"
            ),
            "app/routes.py": (
                "from fastapi import APIRouter\n"
                "from app.utils import run_unsafe_query\n"
                "router = APIRouter()\n"
                "\n"
                "@router.get('/items')\n"
                "def list_items(user_input: str):\n"
                "    return run_unsafe_query(user_input)\n"
            ),
            "app/untouched.py": "def untouched():\n    return 'ok'\n",
        },
    )
    head_sha = _commit_changes(
        repo,
        {
            "app/utils.py": (
                "import sqlite3\n"
                "from app.security import require_auth\n"
                "\n"
                "def pad_one():\n"
                "    return 2\n"
                "\n"
                "def run_unsafe_query(user_input):\n"
                "    conn = sqlite3.connect('db.sqlite')\n"
                "    sql = f'SELECT * FROM items WHERE id = {user_input}'\n"
                "    return conn.execute(sql)\n"
            ),
        },
        "modify utils",
    )

    seen_contexts: list[str | None] = []
    seen_files: list[str] = []
    review_calls: list[dict] = []

    class FakeScanService:
        config = SimpleNamespace(model="gpt-4o-mini", provider=SimpleNamespace(value="openai"))
        _masking_policy = None

        async def analyze_code(self, code: str, language: str, *, cross_file_context=None):
            seen_contexts.append(cross_file_context)
            return {
                "issues": [
                    {
                        "title": "SQL injection risk",
                        "description": "Dynamic SQL string interpolation",
                        "type": "security",
                        "severity": "high",
                        "line": 3,  # Drifted from actual line 9.
                        "code_snippet": "sql = f'SELECT * FROM items WHERE id = {user_input}'",
                        "reachability": "internal_unproven",
                        "confidence": 0.82,
                    },
                    {
                        "title": "Guarded helper issue",
                        "description": "Already guarded by middleware",
                        "type": "security",
                        "severity": "high",
                        "line": 10,
                        "code_snippet": "return conn.execute(sql)",
                        "reachability": "internal_unproven",
                    },
                ],
                "_usage": {
                    "prompt_tokens": 1000,
                    "completion_tokens": 200,
                    "cached_tokens": 100,
                    "total_tokens": 1200,
                },
            }

        async def review_issue_with_context(
            self, *, file_path, issue, code_snippet, cross_file_context, output_language=None
        ):
            review_calls.append(
                {
                    "file_path": file_path,
                    "title": issue["title"],
                    "ctx": cross_file_context,
                }
            )
            if issue["title"] == "Guarded helper issue":
                return {
                    "verdict": "rejected_fp",
                    "reachability": "unreachable_or_guarded",
                    "counter_evidence": ["app/security.py:1 enforces require_auth"],
                    "fix_code": None,
                    "suggestion": "Keep require_auth check",
                    "_usage": {
                        "prompt_tokens": 500,
                        "completion_tokens": 100,
                        "cached_tokens": 50,
                        "total_tokens": 600,
                    },
                }
            return {
                "verdict": "needs_review",
                "reachability": "internal_unproven",
                "counter_evidence": [],
                "fix_code": None,
                "suggestion": "Use parameterized query placeholders",
                "_usage": {
                    "prompt_tokens": 500,
                    "completion_tokens": 100,
                    "cached_tokens": 50,
                    "total_tokens": 600,
                },
            }

    engine, factory = await _make_db()
    try:
        async with factory() as db:
            db.add(User(id="u1", email="u1@test.local", hashed_password="x"))
            db.add(Project(id="p1", name="P1", owner_id="u1"))
            task = AuditTask(
                id="scan-e2e",
                project_id="p1",
                created_by="u1",
                task_type="repository",
                status="running",
                branch_name="main",
                diff_base=base_sha,
            )
            db.add(task)
            await db.commit()

            files = [
                {"path": "app/security.py"},
                {"path": "app/utils.py"},
                {"path": "app/routes.py"},
                {"path": "app/untouched.py"},
            ]

            async def load_content(info):
                seen_files.append(info["path"])
                return (repo / info["path"]).read_text(encoding="utf-8")

            async def analyze_file(svc, content, lang, *, request, cross_file_context=None):
                return await request(content, lang, cross_file_context=cross_file_context)

            await run_file_scan(
                db,
                task,
                files,
                {"max_analyze_files": 50, "llm_concurrency": 1, "llm_gap_ms": 0},
                FakeScanService(),
                {},
                load_content=load_content,
                analyze_file=analyze_file,
                issue_fields=_repo_issue_fields,
                repo_root=repo,
            )

            await db.refresh(task)
            assert task.status == "completed"
            # Only changed file scanned, yet full-repo caller app/routes.py was visible in context.
            assert seen_files == ["app/utils.py"]
            assert seen_contexts[0] is not None and "app/routes.py" in seen_contexts[0]
            assert "app/security.py" in seen_contexts[0]
            assert len(review_calls) == 2

            # Initial (1000/200/100/1200) + two reviews (2 * 500/100/50/600).
            assert task.tokens_prompt == 2000
            assert task.tokens_completion == 400
            assert task.tokens_cached == 200
            assert task.tokens_used == 2400
            assert task.estimated_cost_usd is not None and task.estimated_cost_usd > 0
            assert task.duration_ms >= 0
            assert task.commit_sha == head_sha
            assert task.provenance is not None
            assert task.provenance["commit_sha"] == head_sha
            assert task.provenance["diff_base"] == base_sha
            assert task.provenance["model"] == "gpt-4o-mini"
            assert task.provenance["provider"] == "openai"

            issues = (
                await db.scalars(select(AuditIssue).where(AuditIssue.task_id == task.id))
            ).all()
            by_title = {i.title: i for i in issues}
            sqli = by_title["SQL injection risk"]
            assert sqli.line_number == 9
            assert sqli.grounding_status == "reanchored"
            ctx_json = json.loads(sqli.code_context)
            assert ctx_json["highlight_start"] == 9
            assert ctx_json["start_line"] == 4
            assert sqli.status == "needs_review"
            assert sqli.severity == "medium"
            assert sqli.fix_code and "--- a/app/utils.py" in sqli.fix_code
            assert sqli.confidence == pytest.approx(0.82)

            guarded = by_title["Guarded helper issue"]
            assert guarded.status == "false_positive"
            assert guarded.counter_evidence
            assert any("app/security.py:1" in c for c in guarded.counter_evidence)
            assert guarded.fix_code and "--- a/app/utils.py" in guarded.fix_code
    finally:
        task_control.cleanup_task("scan-e2e")
        await engine.dispose()


async def test_file_scan_cancel_stops_before_next_file(tmp_path: Path):
    calls: list[str] = []
    engine, factory = await _make_db()
    task_id = "scan-cancel"
    try:
        async with factory() as db:
            db.add(User(id="u1", email="u1@test.local", hashed_password="x"))
            db.add(Project(id="p1", name="P1", owner_id="u1"))
            task = AuditTask(
                id=task_id,
                project_id="p1",
                created_by="u1",
                task_type="repository",
                status="running",
            )
            db.add(task)
            await db.commit()

            class CancellingService:
                config = SimpleNamespace(
                    model="gpt-4o-mini", provider=SimpleNamespace(value="openai")
                )
                _masking_policy = None

                async def analyze_code(self, code: str, language: str):
                    calls.append(code.strip())
                    task_control.cancel_task(task_id)
                    return {
                        "issues": [],
                        "_usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
                    }

            async def load_content(info):
                return f"# {info['path']}\n"

            async def analyze_file(svc, content, lang, *, request):
                return await request(content, lang)

            await run_file_scan(
                db,
                task,
                [{"path": "a.py"}, {"path": "b.py"}, {"path": "c.py"}],
                {"max_analyze_files": 50, "llm_concurrency": 1, "llm_gap_ms": 0},
                CancellingService(),
                {},
                load_content=load_content,
                analyze_file=analyze_file,
                issue_fields=_repo_issue_fields,
            )
            assert calls == ["# a.py"]
    finally:
        task_control.cleanup_task(task_id)
        await engine.dispose()


async def test_remote_file_scan_in_memory_cross_file_grounding_and_fp_gate():
    security_src = "def require_auth(user):\n    return get_current_user(user)\n"
    utils_src = "\n".join(
        [
            "import sqlite3",
            "from app.security import require_auth",
            "",
            "def pad_one():",
            "    return 1",
            "",
            "def pad_two():",
            "    return 2",
            "",
            "def run_unsafe_query(user_input):",
            "    conn = sqlite3.connect('db.sqlite')",
            "    sql = f'SELECT * FROM items WHERE id = {user_input}'",
            "    return conn.execute(sql)",
            "",
            "def pad_three():",
            "    return 3",
            "",
            "def pad_four():",
            "    return 4",
            "",
            "def pad_five():",
            "    return 5",
        ]
    )
    routes_src = (
        "from fastapi import APIRouter\n"
        "from app.utils import run_unsafe_query\n"
        "router = APIRouter()\n"
        "\n"
        "@router.get('/items')\n"
        "def list_items(user_input: str):\n"
        "    return run_unsafe_query(user_input)\n"
    )
    test_src = "def test_helper():\n    return eval('1+1')\n"

    files = [
        {"path": "app/security.py", "content": security_src},
        {"path": "app/utils.py", "content": utils_src},
        {"path": "app/routes.py", "content": routes_src},
        {"path": "tests/test_utils.py", "content": test_src},
    ]
    seen_contexts: dict[str, str | None] = {}

    class FakeRemoteScanService:
        config = SimpleNamespace(model="gpt-4o-mini", provider=SimpleNamespace(value="openai"))
        _masking_policy = None

        async def analyze_code(self, code: str, language: str, *, cross_file_context=None):
            if "run_unsafe_query(user_input)" in code and "def run_unsafe_query" in code:
                seen_contexts["app/utils.py"] = cross_file_context
                return {
                    "issues": [
                        {
                            "title": "Drifted SQLi",
                            "description": "Dynamic SQL interpolation",
                            "type": "security",
                            "severity": "high",
                            "line": 3,  # Drifted from line 12.
                            "code_snippet": "sql = f'SELECT * FROM items WHERE id = {user_input}'",
                            "reachability": "external_proven",
                        },
                        {
                            "title": "Hallucinated finding",
                            "description": "Snippet does not exist",
                            "type": "security",
                            "severity": "high",
                            "line": 4,
                            "code_snippet": "os.system(nonexistent_payload_var)",
                            "reachability": "external_proven",
                        },
                    ]
                }
            if "def test_helper" in code:
                seen_contexts["tests/test_utils.py"] = cross_file_context
                return {
                    "issues": [
                        {
                            "title": "Test eval",
                            "description": "Eval inside unit test",
                            "type": "security",
                            "severity": "high",
                            "line": 2,
                            "code_snippet": "return eval('1+1')",
                        }
                    ]
                }
            return {"issues": []}

    engine, factory = await _make_db()
    task_id = "scan-remote-inmem"
    try:
        async with factory() as db:
            db.add(User(id="u1", email="u1@test.local", hashed_password="x"))
            db.add(Project(id="p1", name="P1", owner_id="u1"))
            task = AuditTask(
                id=task_id,
                project_id="p1",
                created_by="u1",
                task_type="repository",
                status="running",
            )
            db.add(task)
            await db.commit()

            async def load_content(info):
                return info["content"]

            async def analyze_file(svc, content, lang, *, request, cross_file_context=None):
                return await request(content, lang, cross_file_context=cross_file_context)

            await run_file_scan(
                db,
                task,
                files,
                {"max_analyze_files": 50, "llm_concurrency": 1, "llm_gap_ms": 0},
                FakeRemoteScanService(),
                {},
                load_content=load_content,
                analyze_file=analyze_file,
                issue_fields=_repo_issue_fields,
                repo_root=None,
            )

            ctx_utils = seen_contexts["app/utils.py"]
            assert ctx_utils is not None
            assert "app/routes.py" in ctx_utils
            assert "app/security.py" in ctx_utils

            issues = (
                await db.scalars(select(AuditIssue).where(AuditIssue.task_id == task_id))
            ).all()
            by_title = {i.title: i for i in issues}

            drifted = by_title["Drifted SQLi"]
            assert drifted.grounding_status == "reanchored"
            assert (drifted.line_number, drifted.line_end) == (12, 12)
            d_ctx = json.loads(drifted.code_context)
            assert (d_ctx["start_line"], d_ctx["end_line"]) == (7, 17)
            assert (d_ctx["highlight_start"], d_ctx["highlight_end"]) == (12, 12)
            assert drifted.status == "open"

            hallucinated = by_title["Hallucinated finding"]
            assert hallucinated.grounding_status == "ungrounded"
            assert hallucinated.code_context is None
            assert hallucinated.status == "needs_review"
            assert hallucinated.severity == "medium"

            test_issue = by_title["Test eval"]
            assert test_issue.status == "false_positive"
            assert test_issue.counter_evidence
            assert any("tests/test_utils.py:" in c for c in test_issue.counter_evidence)
    finally:
        task_control.cleanup_task(task_id)
        await engine.dispose()


async def test_scan_repo_task_stages_git_checkout_for_diff_base_and_cleans_up(
    tmp_path: Path, monkeypatch
):
    repo = tmp_path / "staged_repo"
    file_contents_v1 = {
        "app/security.py": "def require_auth(user):\n    return get_current_user(user)\n",
        "app/utils.py": (
            "from app.security import require_auth\n"
            "def run_unsafe_query(name):\n"
            "    return f'SELECT * FROM t WHERE n={name}'\n"
        ),
        "app/routes.py": (
            "from fastapi import APIRouter\n"
            "from app.utils import run_unsafe_query\n"
            "router = APIRouter()\n"
            "@router.get('/items')\n"
            "def list_items(name: str):\n"
            "    return run_unsafe_query(name)\n"
        ),
        "app/untouched.py": "def untouched():\n    return 1\n",
    }
    base_sha = _init_git_repo(repo, file_contents_v1)
    head_sha = _commit_changes(
        repo,
        {
            "app/utils.py": (
                "from app.security import require_auth\n"
                "def run_unsafe_query(name):\n"
                "    # changed\n"
                "    return f'SELECT * FROM t WHERE n={name}'\n"
            )
        },
        "update utils",
    )

    stage_calls: list[dict] = []
    cleanup_calls: list[str] = []
    seen_files: list[str] = []
    seen_contexts: list[str | None] = []

    async def fake_load_workspace(project, task_id, **kwargs):
        stage_calls.append({"task_id": task_id, **kwargs})
        return str(repo), "fake-fingerprint"

    async def fake_github_files(repo_url, branch, token, exclude_patterns):
        return [{"path": rel, "url": f"https://example.invalid/{rel}"} for rel in file_contents_v1]

    async def fail_fetch(url, headers):
        raise AssertionError(f"Expected local staged checkout read, not HTTP fetch: {url}")

    class FakeLLMService:
        def __init__(self, user_config=None):
            self.config = SimpleNamespace(
                model="gpt-4o-mini", provider=SimpleNamespace(value="openai")
            )
            self._masking_policy = None

        async def analyze_code(self, code: str, language: str, *, cross_file_context=None):
            seen_files.append(code)
            seen_contexts.append(cross_file_context)
            return {
                "issues": [
                    {
                        "title": "SQLi",
                        "description": "Unsanitized SQL",
                        "type": "security",
                        "severity": "high",
                        "line": 4,
                        "code_snippet": "return f'SELECT * FROM t WHERE n={name}'",
                        "reachability": "external_proven",
                    }
                ]
            }

    monkeypatch.setattr(scanner_mod, "validate_git_url", lambda _url, _type: True)
    monkeypatch.setattr(scanner_mod, "load_project_workspace", fake_load_workspace)
    monkeypatch.setattr(scanner_mod, "cleanup_workspace", cleanup_calls.append)
    monkeypatch.setattr(scanner_mod, "get_github_files", fake_github_files)
    monkeypatch.setattr(scanner_mod, "fetch_file_content", fail_fetch)
    monkeypatch.setattr(scanner_mod, "LLMService", FakeLLMService)

    engine, factory = await _make_db()
    task_id = "scan-staged-diff"
    try:
        async with factory() as db:
            db.add(User(id="u1", email="u1@test.local", hashed_password="x"))
            db.add(
                Project(
                    id="p1",
                    name="P1",
                    owner_id="u1",
                    source_type="repository",
                    repository_type="github",
                    repository_url="https://github.com/acme/demo",
                    default_branch="main",
                )
            )
            db.add(
                AuditTask(
                    id=task_id,
                    project_id="p1",
                    created_by="u1",
                    task_type="repository",
                    status="pending",
                    branch_name="main",
                    diff_base=base_sha,
                )
            )
            await db.commit()

        await scan_repo_task(
            task_id,
            factory,
            user_config={
                "otherConfig": {"maxAnalyzeFiles": 50, "llmConcurrency": 1, "llmGapMs": 0}
            },
        )

        async with factory() as db:
            task = await db.get(AuditTask, task_id)
            assert task.status == "completed"
            assert task.commit_sha == head_sha
            assert task.total_files == 1
            assert task.scanned_files == 1
            assert len(stage_calls) == 1
            assert stage_calls[0]["workspace_id"] == f"scan-{task_id}"
            assert stage_calls[0]["branch_name"] == "main"
            assert stage_calls[0]["with_fingerprint"] is True
            assert len(seen_files) == 1
            assert "# changed" in seen_files[0]
            assert seen_contexts[0] is not None
            assert "app/routes.py" in seen_contexts[0]
            assert "app/security.py" in seen_contexts[0]
            assert cleanup_calls == [f"scan-{task_id}"]
    finally:
        task_control.cleanup_task(task_id)
        await engine.dispose()


# ---------------------------------------------------------------------------
# 2. Agent Audit: cost cap, role_routing, cancel zero-billing, diff expansion,
#    postprocess D2/D3, checkpoint masking metadata, sync_pipeline_state
# ---------------------------------------------------------------------------


async def test_agent_budget_cost_cap_and_role_routing_and_cancel_zero_billing():
    # max_cost_usd cap + snapshot/restore non-increasing cap.
    budget = AuditTokenBudget(100_000, max_cost_usd=0.05)
    call_id, _ = budget.reserve("hunter-1", 100, 100)
    from app.services.audit_engine.runtime.gateway import TokenTotals

    budget.settle(
        call_id,
        TokenTotals(prompt_tokens=100, completion_tokens=50, total_tokens=150, cost_usd=0.05),
    )
    with pytest.raises(BudgetExhaustedError, match="cost budget exhausted"):
        budget.check()
    with pytest.raises(BudgetExhaustedError, match="cost budget exhausted"):
        budget.reserve("hunter-1", 10, 10)

    snap = budget.snapshot()
    restored = AuditTokenBudget(100_000, max_cost_usd=5.0)
    restored.restore(snap, allow_cap_increase=False)
    assert restored.max_cost_usd == 0.05
    assert restored.cost_usd == pytest.approx(0.05)

    # role_routing creates per-role LLMService instances sharing ONE MaskingScope.
    scope = MaskingScope()
    base_svc = LLMService(
        user_config={
            "llmConfig": {
                "llmProvider": "openai",
                "llmApiKey": "sk-test-key",
                "llmModel": "gpt-4o-mini",
            }
        },
        masking_scope=scope,
    )
    overrides = _build_role_overrides(
        base_svc,
        {
            "critic": {"model": "gpt-4o", "reasoningEffort": "high"},
            "hunter": {"model": "gpt-4.1-mini"},
        },
    )
    assert overrides[ModelRole.CRITIC].config.model == "gpt-4o"
    assert overrides[ModelRole.CRITIC].config.reasoning_effort == "high"
    assert overrides[ModelRole.CRITIC]._masking_scope is scope
    assert overrides[ModelRole.HUNTER].config.model == "gpt-4.1-mini"
    assert overrides[ModelRole.HUNTER]._masking_scope is scope

    gw = LLMGateway(base_svc, role_overrides=overrides)
    assert gw.for_role(ModelRole.CRITIC) is overrides[ModelRole.CRITIC]
    assert gw.for_role(ModelRole.ARCHITECT) is base_svc

    # Immediate cancel releases reservation with zero billing (including _PendingSettlement loop).
    cancel_ev = asyncio.Event()
    dispatched = False

    class NeverCalledService:
        config = SimpleNamespace(model="gpt-4o-mini", output_token_limit=lambda _m=None: 100)

        async def chat_completion_stream(self, *args, **kwargs):
            nonlocal dispatched
            dispatched = True
            yield {
                "type": "done",
                "content": "",
                "usage": {"prompt_tokens": 50, "completion_tokens": 50, "total_tokens": 100},
            }

    cancel_budget = AuditTokenBudget(1000)
    cancel_ev.set()
    cancel_gw = AuditGateway(NeverCalledService(), budget=cancel_budget, cancel_event=cancel_ev)
    with pytest.raises(asyncio.CancelledError):
        async for _ in cancel_gw.stream(
            ModelRole.HUNTER, "h1", [{"role": "user", "content": "hi"}]
        ):
            pass
    assert dispatched is False
    assert cancel_budget.usage.total_tokens == 0
    assert cancel_budget.in_flight == 0

    # Blocked in _PendingSettlement wait: cancelling wakes and exits with zero billing.
    pending_ev = asyncio.Event()
    retry_budget = AuditTokenBudget(150)
    inflight_id, _ = retry_budget.reserve(
        "h0", 70, 80
    )  # Reserves 150/150 -> triggers _PendingSettlement.
    retry_gw = AuditGateway(NeverCalledService(), budget=retry_budget, cancel_event=pending_ev)

    async def run_waiting():
        async for _ in retry_gw.stream(ModelRole.HUNTER, "h1", [{"role": "user", "content": "hi"}]):
            pass

    task = asyncio.create_task(run_waiting())
    await asyncio.sleep(0.02)
    pending_ev.set()
    retry_budget.release(inflight_id)  # Releases lock and fires changed event.
    with pytest.raises(asyncio.CancelledError):
        await task
    assert dispatched is False
    assert retry_budget.usage.total_tokens == 0
    assert retry_budget.in_flight == 0


async def test_agent_diff_base_expansion_and_postprocess_guarantees_context_and_diff(
    tmp_path: Path,
):
    repo = tmp_path / "agent_repo"
    base_sha = _init_git_repo(
        repo,
        {
            "app/helper.py": "def run_dynamic_eval(expr):\n    return eval(expr)\n",
            "app/routes.py": (
                "from fastapi import APIRouter\n"
                "from app.helper import run_dynamic_eval\n"
                "router = APIRouter()\n"
                "@router.get('/calc')\n"
                "def calc(expr: str):\n"
                "    return run_dynamic_eval(expr)\n"
            ),
            "app/other.py": "def other_func():\n    return 1\n",
        },
    )
    _commit_changes(
        repo,
        {"app/helper.py": "def run_dynamic_eval(expr):\n    # changed\n    return eval(expr)\n"},
        "touch helper",
    )

    # Verify AuditOrchestrator._apply_diff_scope expands changed helper.py with 1-hop caller routes.py.
    cfg = AuditPipelineConfig(
        project_root=repo, use_sandbox=False, enable_verifier=False, diff_base=base_sha
    )
    orch = AuditOrchestrator(cfg, SimpleNamespace(config=SimpleNamespace(model="gpt-4o-mini")))
    await orch._apply_diff_scope()
    assert orch._effective_target_files is not None
    assert "app/helper.py" in orch._effective_target_files
    assert "app/routes.py" in orch._effective_target_files
    assert "app/other.py" not in orch._effective_target_files

    # Run standalone audit with enable_verifier=False and verify code_context + fix_diff are populated.
    from app.services.audit_engine.agents import prompts

    turn = {"n": 0}

    def tool(name, **args):
        return (name, args)

    def submit(artifact_type, **payload):
        return ("submit_artifact", {"artifact_type": artifact_type, "payload": payload})

    class ScriptedAgentLLM:
        config = SimpleNamespace(model="gpt-4o-mini", output_token_limit=lambda _m=None: 512)

        async def chat_completion_stream(self, messages, tools=None, **_kwargs):
            turn["n"] += 1
            sys_prompt = messages[0]["content"]
            if sys_prompt == prompts.ARCHITECT_SYSTEM_PROMPT:
                calls = [
                    submit(
                        "architecture_plan",
                        defense_primitives=[],
                        taint_spec={},
                        entry_points=["app/routes.py:5 calc"],
                        slices=[
                            {
                                "slice_id": "s1",
                                "slice_type": "entrypoint_module",
                                "title": "Eval slice",
                                "priority": "P0",
                                "target_files": ["app/helper.py", "app/routes.py"],
                            }
                        ],
                        summary="Plan",
                    )
                ]
            elif sys_prompt.startswith(prompts._HUNTER[:40]):
                slice_id = json.loads(messages[1]["content"])["slice"]["slice_id"]
                if slice_id == "s1" and len(messages) == 2:
                    calls = [
                        tool(
                            "submit_candidate_finding",
                            finding_id="f-eval",
                            slice_id="s1",
                            title="Eval injection",
                            vulnerability_type="code_injection",
                            cwe_id="CWE-94",
                            severity="high",
                            file_path="app/helper.py",
                            line_start=3,
                            line_end=3,
                            symbol_name="run_dynamic_eval",
                            summary="Untrusted expr evaluated",
                            evidence_chain=[
                                {
                                    "step": 1,
                                    "file_path": "app/routes.py",
                                    "line_start": 6,
                                    "line_end": 6,
                                    "symbol": "calc",
                                    "role": "source",
                                    "code_snippet": "return run_dynamic_eval(expr)",
                                    "explanation": "Route forwards query param.",
                                },
                                {
                                    "step": 2,
                                    "file_path": "app/helper.py",
                                    "line_start": 3,
                                    "line_end": 3,
                                    "symbol": "run_dynamic_eval",
                                    "role": "sink",
                                    "code_snippet": "return eval(expr)",
                                    "explanation": "Evaluates input.",
                                },
                            ],
                        )
                    ]
                else:
                    calls = [
                        tool(
                            "complete_slice",
                            slice_id=slice_id,
                            summary="Done.",
                        )
                    ]
            else:
                calls = [
                    submit(
                        "critic_review",
                        finding_id="f-eval",
                        verdict="accepted",
                        confidence=0.9,
                        reasoning="Reachable via @router.get('/calc').",
                        caller_checked=True,
                        defense_checked=True,
                        reachability="external_proven",
                    )
                ]
            formatted = [
                {
                    "id": f"c-{turn['n']}-{i}",
                    "type": "function",
                    "function": {"name": name, "arguments": json.dumps(args)},
                }
                for i, (name, args) in enumerate(calls)
            ]
            yield {
                "type": "done",
                "content": "",
                "finish_reason": "tool_calls",
                "tool_calls": formatted,
                "usage": {"prompt_tokens": 100, "completion_tokens": 40, "total_tokens": 140},
            }

    result = await run_standalone_audit(
        AuditPipelineConfig(project_root=repo, use_sandbox=False, enable_verifier=False),
        ScriptedAgentLLM(),
    )
    assert result.status == "completed"
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.code_context is not None
    ctx_json = json.loads(finding.code_context)
    assert ctx_json["highlight_start"] == 3
    assert finding.remediation_guide
    assert finding.fix_diff and "--- a/app/helper.py" in finding.fix_diff


async def test_sync_pipeline_state_and_checkpoint_masking_metadata():
    engine, factory = await _make_db()
    try:
        async with factory() as db:
            db.add(User(id="u1", email="u1@test.local", hashed_password="x"))
            db.add(Project(id="p1", name="P1", owner_id="u1"))
            task = AgentTask(
                id="ag-1",
                project_id="p1",
                created_by="u1",
                status=AgentTaskStatus.RUNNING,
                audit_plan={"masking_enabled": True},
            )
            db.add(task)
            db.add(
                AgentFinding(
                    id="f-human",
                    task_id="ag-1",
                    fingerprint="fp-human",
                    title="Human triaged",
                    vulnerability_type="rce",
                    severity="high",
                    status=FindingStatus.ACCEPTED_RISK,
                    finding_metadata={"candidate_id": "f-human"},
                )
            )
            await db.commit()

        await persist_checkpoint(
            factory,
            "ag-1",
            {
                "agent_id": "orchestrator",
                "agent_name": "Orchestrator",
                "agent_type": "orchestrator",
                "checkpoint_type": "phase",
                "checkpoint_name": "critic_done",
                "status": "running",
                "state_data": {"version": 2, "blackboard": {}},
            },
        )
        async with factory() as db:
            cp = await db.scalar(select(AgentCheckpoint).where(AgentCheckpoint.task_id == "ag-1"))
            assert cp.checkpoint_metadata["masking"] == {
                "enabled": True,
                "policy_version": "v1",
                "format_version": "v1",
            }
            assert "mapping" not in json.dumps(cp.checkpoint_metadata)

        result = AuditPipelineResult(
            task_id="ag-1",
            phase="reporting",
            status="completed",
            repo_stats={},
            blackboard_notes={},
            slices=[],
            signals=[],
            findings=[
                CandidateFinding(
                    finding_id="f-human",
                    author_agent_id="hunter-1",
                    fingerprint="fp-human",
                    title="Human triaged",
                    vulnerability_type="rce",
                    severity="high",
                    critic_verdict="downgraded",
                    code_context='{"start_line":1,"end_line":2}',
                    grounding_status="grounded",
                    reachability="internal_unproven",
                    evidence_chain=[
                        EvidenceStep(
                            step=1,
                            file_path="app.py",
                            line_start=1,
                            line_end=1,
                            symbol="f",
                            role="sink",
                            code_snippet="eval(x)",
                            explanation="eval",
                        )
                    ],
                ),
                CandidateFinding(
                    finding_id="f-fp",
                    author_agent_id="hunter-1",
                    fingerprint="fp-fp",
                    title="FP finding",
                    vulnerability_type="sqli",
                    severity="high",
                    critic_verdict="rejected_fp",
                    code_context='{"start_line":1,"end_line":3}',
                    grounding_status="grounded",
                    evidence_chain=[
                        EvidenceStep(
                            step=1,
                            file_path="app.py",
                            line_start=1,
                            line_end=1,
                            symbol="f",
                            role="sink",
                            code_snippet="eval(x)",
                            explanation="eval",
                        )
                    ],
                ),
                CandidateFinding(
                    finding_id="f-down",
                    author_agent_id="hunter-1",
                    fingerprint="fp-down",
                    title="Needs review finding",
                    vulnerability_type="xss",
                    severity="medium",
                    critic_verdict="downgraded",
                    code_context='{"start_line":2,"end_line":4}',
                    grounding_status="reanchored",
                    evidence_chain=[
                        EvidenceStep(
                            step=1,
                            file_path="app.py",
                            line_start=2,
                            line_end=2,
                            symbol="g",
                            role="sink",
                            code_snippet="render(x)",
                            explanation="xss",
                        )
                    ],
                ),
            ],
            agent_nodes=[],
            coverage=AuditCoverage(),
            usage=AuditUsage(),
            security_score=70,
            warnings=[],
        )
        await sync_pipeline_state(factory, "ag-1", result)
        async with factory() as db:
            rows = (
                await db.scalars(select(AgentFinding).where(AgentFinding.task_id == "ag-1"))
            ).all()
            by_fp = {r.fingerprint: r for r in rows}
            # Human-triaged ACCEPTED_RISK is preserved!
            assert by_fp["fp-human"].status == FindingStatus.ACCEPTED_RISK
            assert by_fp["fp-human"].code_context == '{"start_line":1,"end_line":2}'
            assert by_fp["fp-fp"].status == FindingStatus.FALSE_POSITIVE
            assert by_fp["fp-down"].status == FindingStatus.NEEDS_REVIEW
            assert by_fp["fp-down"].finding_metadata["grounding_status"] == "reanchored"
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# 3. Sidecar Egress Policy & Redaction
# ---------------------------------------------------------------------------


async def test_sidecar_egress_strict_block_and_mask_metadata_and_redaction(tmp_path: Path):
    sent_requests: list[httpx.Request] = []
    secret_tok = "sk-supersecretvalue1234567890"
    engine_tok = "eng-tok-secret-999"

    def handler(request: httpx.Request) -> httpx.Response:
        sent_requests.append(request)
        if request.url.path == "/v1/audits" and request.method == "POST":
            return httpx.Response(202, json={"run_id": "run-1", "status": "running"})
        if request.url.path == "/v1/audits/run-1/events":
            body = (
                'event: progress\ndata: {"event_type":"progress",'
                f'"message":"leak {secret_tok}","payload":{{"token":"{secret_tok}"}}}}\n\n'
                'event: task_complete\ndata: {"event_type":"task_complete"}\n\n'
            )
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, text=body)
        if request.url.path == "/v1/audits/run-1/result":
            return httpx.Response(
                200,
                json={
                    "run_id": "run-1",
                    "status": "completed",
                    "phase": "reporting",
                    "warnings": [f"warn with {engine_tok}"],
                },
            )
        return httpx.Response(500, text=f"server error {secret_tok}")

    transport = httpx.MockTransport(handler)
    cfg = AuditPipelineConfig(
        project_root=tmp_path,
        use_sandbox=False,
        exclude_patterns=[f"token={secret_tok}"],
    )

    # strict_block refuses non-loopback BEFORE any HTTP request is sent.
    blocked_settings = RemoteEngineSettings(
        engine_url="https://sidecar.example.com",
        engine_token=engine_tok,
        egress_policy="strict_block",
    )
    with pytest.raises(RemoteEngineError, match="strict_block"):
        await RemoteAuditEngineProvider(blocked_settings, transport=transport).run(
            cfg, SimpleNamespace()
        )
    assert sent_requests == []

    # strict_block allows loopback URLs.
    loopback_settings = RemoteEngineSettings(
        engine_url="http://127.0.0.1:9999",
        engine_token=engine_tok,
        egress_policy="strict_block",
    )
    res_local = await RemoteAuditEngineProvider(loopback_settings, transport=transport).run(
        cfg, SimpleNamespace()
    )
    assert res_local.status == "completed"
    assert len(sent_requests) >= 1
    assert sent_requests[0].headers["X-ShadowLens-Egress-Policy"] == "strict_block"
    assert engine_tok not in " ".join(res_local.warnings)

    # mask_metadata redacts secrets in outgoing payload and sets X-ShadowLens-Egress-Policy header.
    sent_requests.clear()
    mask_settings = RemoteEngineSettings(
        engine_url="https://sidecar.example.com",
        engine_token=engine_tok,
        egress_policy="mask_metadata",
    )
    res_mask = await RemoteAuditEngineProvider(mask_settings, transport=transport).run(
        cfg, SimpleNamespace()
    )
    assert res_mask.status == "completed"
    submit_req = sent_requests[0]
    assert submit_req.headers["X-ShadowLens-Egress-Policy"] == "mask_metadata"
    assert secret_tok not in submit_req.content.decode("utf-8")

    # SSE event redaction.
    evt = _map_sse_event_to_runtime(
        RemoteSSEEvent(
            event_type="progress",
            message=f"leaked {secret_tok}",
            payload={"api_key": secret_tok},
        ),
        task_id="t1",
    )
    assert evt is not None
    assert secret_tok not in evt.message
    assert secret_tok not in json.dumps(evt.payload)

    # HTTP error response redaction.
    err_client = RemoteEngineClient(
        mask_settings,
        transport=httpx.MockTransport(lambda _r: httpx.Response(500, text=f"boom {secret_tok}")),
    )
    with pytest.raises(RemoteEngineError) as exc_info:
        await err_client.get_result("run-1", task_id="t1")
    assert secret_tok not in str(exc_info.value)


# ---------------------------------------------------------------------------
# 4. FastAPI Endpoints: reviews, resume 409, usage-summary, config/me
# ---------------------------------------------------------------------------


async def test_fastapi_reviews_resume_409_usage_summary_and_config(monkeypatch):
    from app.main import app

    engine, factory = await _make_db()
    try:
        async with factory() as db:
            owner = User(
                id="owner-1",
                email="owner@test.local",
                full_name="Alice Reviewer",
                hashed_password="x",
            )
            other = User(id="other-1", email="other@test.local", hashed_password="x")
            db.add_all([owner, other])
            db.add_all(
                [
                    Project(id="proj-1", name="P1", owner_id="owner-1"),
                    Project(id="proj-2", name="P2", owner_id="other-1"),
                ]
            )
            t0 = datetime(2026, 5, 1, 10, 0, tzinfo=UTC)
            db.add_all(
                [
                    AuditTask(
                        id="scan-1",
                        project_id="proj-1",
                        created_by="owner-1",
                        task_type="repository",
                        status="completed",
                        tokens_used=1000,
                        tokens_prompt=800,
                        tokens_completion=200,
                        tokens_cached=400,
                        estimated_cost_usd=0.02,
                        duration_ms=1500,
                    ),
                    AuditTask(
                        id="scan-foreign",
                        project_id="proj-2",
                        created_by="other-1",
                        task_type="repository",
                        status="completed",
                        tokens_used=99999,
                        tokens_prompt=99999,
                        tokens_cached=99999,
                        estimated_cost_usd=99.0,
                        duration_ms=99999,
                    ),
                    AuditIssue(
                        id="iss-1",
                        task_id="scan-1",
                        file_path="app.py",
                        issue_type="security",
                        severity="high",
                        status="open",
                        message="Test issue",
                    ),
                    AgentTask(
                        id="agent-1",
                        project_id="proj-1",
                        created_by="owner-1",
                        status=AgentTaskStatus.PAUSED,
                        tokens_used=500,
                        tokens_prompt=200,
                        tokens_completion=300,
                        tokens_cached=100,
                        estimated_cost_usd=0.03,
                        started_at=t0,
                        completed_at=t0 + timedelta(seconds=3),
                        audit_plan={"resumable": True},
                    ),
                    AgentFinding(
                        id="af-1",
                        task_id="agent-1",
                        title="Agent finding",
                        vulnerability_type="sqli",
                        severity="high",
                        status=FindingStatus.NEEDS_REVIEW,
                    ),
                ]
            )
            await db.commit()

            monkeypatch.setitem(app.dependency_overrides, get_db, lambda: db)
            monkeypatch.setitem(app.dependency_overrides, deps.get_current_user, lambda: owner)
            monkeypatch.setattr(agent_tasks_ep, "_execute_agent_task", AsyncMock())

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as client:
                # AuditIssue PATCH + GET reviews history.
                from app.models.finding_review import FindingReview

                r1 = await client.patch(
                    "/api/v1/tasks/scan-1/issues/iss-1",
                    json={"status": "accepted_risk", "note": "Mitigated by WAF"},
                )
                assert r1.status_code == 200 and r1.json()["status"] == "accepted_risk"
                first_iss_rev = await db.scalar(
                    select(FindingReview).where(
                        FindingReview.finding_kind == "audit_issue",
                        FindingReview.finding_id == "iss-1",
                    )
                )
                first_iss_rev.created_at = t0
                await db.commit()
                r2 = await client.patch(
                    "/api/v1/tasks/scan-1/issues/iss-1",
                    json={"status": "closed", "note": "Fixed upstream"},
                )
                assert r2.status_code == 200 and r2.json()["status"] == "closed"
                hist = await client.get("/api/v1/tasks/scan-1/issues/iss-1/reviews")
                assert hist.status_code == 200
                rows = hist.json()
                assert len(rows) == 2
                assert [(r["from_status"], r["to_status"], r["note"]) for r in rows] == [
                    ("open", "accepted_risk", "Mitigated by WAF"),
                    ("accepted_risk", "closed", "Fixed upstream"),
                ]
                assert rows[0]["finding_kind"] == "audit_issue"
                assert rows[0]["reviewer_name"] == "Alice Reviewer"

                # AgentFinding PATCH + GET reviews history.
                ar1 = await client.patch(
                    "/api/v1/agent-tasks/agent-1/findings/af-1",
                    json={"status": "accepted_risk", "note": "Internal tool"},
                )
                assert ar1.status_code == 200 and ar1.json()["status"] == "accepted_risk"
                first_ag_rev = await db.scalar(
                    select(FindingReview).where(
                        FindingReview.finding_kind == "agent_finding",
                        FindingReview.finding_id == "af-1",
                    )
                )
                first_ag_rev.created_at = t0
                await db.commit()
                ar2 = await client.patch(
                    "/api/v1/agent-tasks/agent-1/findings/af-1",
                    json={"status": "closed", "note": "Retired endpoint"},
                )
                assert ar2.status_code == 200 and ar2.json()["status"] == "closed"
                ahist = await client.get("/api/v1/agent-tasks/agent-1/findings/af-1/reviews")
                assert ahist.status_code == 200
                arows = ahist.json()
                assert len(arows) == 2
                assert [(r["from_status"], r["to_status"], r["note"]) for r in arows] == [
                    ("needs_review", "accepted_risk", "Internal tool"),
                    ("accepted_risk", "closed", "Retired endpoint"),
                ]
                assert arows[0]["finding_kind"] == "agent_finding"
                assert arows[0]["reviewer_name"] == "Alice Reviewer"

                # GET /api/v1/tasks/usage-summary route precedence + exact aggregation.
                # Run BEFORE /resume clears agent-1.completed_at.
                summary_resp = await client.get("/api/v1/tasks/usage-summary")
                assert summary_resp.status_code == 200
                summary = summary_resp.json()
                assert summary == {
                    "total_tokens": 1500,
                    "prompt_tokens": 1000,
                    "completion_tokens": 500,
                    "cached_tokens": 500,
                    "cache_hit_rate": 0.5,
                    "estimated_cost_usd": 0.05,
                    "avg_duration_ms": 2250.0,
                    "task_count": 2,
                }

                # POST /agent-tasks/{tid}/resume returns 409 on duplicate/active resume.
                ok_resume = await client.post("/api/v1/agent-tasks/agent-1/resume")
                assert ok_resume.status_code == 200
                dup_resume = await client.post("/api/v1/agent-tasks/agent-1/resume")
                assert dup_resume.status_code == 409

                # GET/PUT /api/v1/config/me symmetry + partial PUT + explicit maxCostUsd: null clear.
                defaults = config_ep.get_default_config()["llmConfig"]
                get_def = await client.get("/api/v1/config/me")
                assert get_def.status_code == 200
                def_llm = get_def.json()["llmConfig"]
                for key in ("roleRouting", "maxCostUsd", "maxRetries"):
                    assert def_llm[key] == defaults[key]

                put1 = await client.put(
                    "/api/v1/config/me",
                    json={
                        "llmConfig": {
                            "roleRouting": {
                                "critic": {"model": "gpt-4o", "reasoningEffort": "high"}
                            },
                            "maxCostUsd": 3.5,
                            "maxRetries": 3,
                        }
                    },
                )
                assert put1.status_code == 200
                llm1 = put1.json()["llmConfig"]
                assert llm1["roleRouting"]["critic"] == {
                    "model": "gpt-4o",
                    "reasoningEffort": "high",
                }
                assert llm1["roleRouting"]["hunter"] == {"model": "", "reasoningEffort": ""}
                assert llm1["maxCostUsd"] == 3.5
                assert llm1["maxRetries"] == 3

                # Partial PUT clearing maxCostUsd explicitly without clobbering maxRetries.
                put2 = await client.put(
                    "/api/v1/config/me",
                    json={"llmConfig": {"maxCostUsd": None}},
                )
                assert put2.status_code == 200
                llm2 = put2.json()["llmConfig"]
                assert llm2["maxCostUsd"] is None
                assert llm2["maxRetries"] == 3

                saved_row = await db.scalar(
                    select(UserConfig).where(UserConfig.user_id == "owner-1")
                )
                assert saved_row is not None
                assert "maxCostUsd" not in json.loads(saved_row.llm_config)
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# 5. build_task_markdown_report
# ---------------------------------------------------------------------------


def test_markdown_report_includes_provenance_spans_diff_counter_evidence_and_redacts():
    secret = "sk-reportsecret1234567890abcdef"
    md = build_task_markdown_report(
        {
            "id": "task-rep-1",
            "branch_name": "main",
            "status": "completed",
            "commit_sha": "deadbeef12345678",
            "diff_base": "origin/main",
            "provenance": {
                "provider": "openai",
                "model": "gpt-4o-mini",
                "policy_version": "v1",
                "masking_enabled": True,
                "token_leak": secret,
            },
            "scanned_files": 2,
            "total_files": 2,
            "total_lines": 50,
            "quality_score": 88.0,
        },
        [
            {
                "title": "Command injection",
                "severity": "high",
                "issue_type": "security",
                "status": "needs_review",
                "file_path": "app/runner.py",
                "line_start": 12,
                "line_end": 18,
                "grounding_status": "reanchored",
                "description": f"Uses shell=True with {secret}",
                "counter_evidence": [f"app/auth.py:7 guards endpoint (key={secret})"],
                "fix_code": (
                    f"--- a/app/runner.py\n+++ b/app/runner.py\n@@ -12,1 +12,1 @@\n"
                    f"-cmd = '{secret}'\n+cmd = os.environ['CMD']"
                ),
            }
        ],
        project="ShadowLens Demo",
        locale="en",
    )
    assert "deadbeef12345678" in md
    assert "origin/main" in md
    assert "openai/gpt-4o-mini" in md
    assert "policy=v1" in md
    assert "masking=on" in md
    assert "app/runner.py:12-18" in md
    assert "reanchored" in md
    assert "```diff" in md
    assert "app/auth.py:7" in md
    assert secret not in md
