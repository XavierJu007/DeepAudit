"""Regression tests for real-run audit fixes discovered on java-sec-code."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

from app.services.audit_engine.agents.assignments import _ArtifactArgs, _ArtifactReader
from app.services.audit_engine.agents.orchestrator import AuditOrchestrator
from app.services.audit_engine.blackboard import AuditBlackboard
from app.services.audit_engine.call_chain_engine import (
    CompositionalSummaryRecord,
    TracedCallChain,
)
from app.services.audit_engine.evidence_prefetch import build_slice_prefetch_packet
from app.services.audit_engine.pipeline import AuditPipelineConfig
from app.services.audit_engine.runtime import ContextManager
from app.services.audit_engine.semantic_cache import SemanticCache
from app.services.audit_engine.tools import AuditToolContext


def _make_ctx(tmp_path: Path, board: AuditBlackboard, task_id: str) -> AuditToolContext:
    return AuditToolContext(
        task_id=task_id,
        agent_id="architect-1",
        role="architect",
        project_root=tmp_path,
        intelligence=MagicMock(),
        blackboard=board,
        hard_gate=MagicMock(),
    )


async def test_artifact_reader_char_and_line_modes_across_stores(tmp_path: Path):
    board = AuditBlackboard("task-art", tmp_path / "board")
    big_text = "".join(f"line-{i:04d}: {'x' * 40}\n" for i in range(1, 301))
    saved = await board.artifacts.store_output(big_text)
    assert saved.artifact_id

    context = ContextManager("sys", "task", max_inline_chars=120, max_inline_lines=50)
    context._local_artifacts["local-1"] = "\n".join(f"L{i}" for i in range(1, 20)) + "\n"
    reader = _ArtifactReader(_make_ctx(tmp_path, board, "task-art"), context)

    # Character pagination on shared ArtifactStore must advance past line 1 instead of repeating.
    page1 = await reader.execute(_ArtifactArgs(artifact_id=saved.artifact_id, offset=0, limit=120))
    page2 = await reader.execute(_ArtifactArgs(artifact_id=saved.artifact_id, offset=120, limit=120))
    assert not page1.is_error and not page2.is_error
    assert page1.content == big_text[0:120]
    assert page2.content == big_text[120:240]
    assert page1.content != page2.content

    # Error handling for missing or invalid shared artifacts in char mode.
    missing = await reader.execute(_ArtifactArgs(artifact_id="0" * 32, offset=10, limit=20))
    invalid = await reader.execute(_ArtifactArgs(artifact_id="../bad", offset=10, limit=20))
    assert missing.is_error and "artifact_not_found" in missing.content
    assert invalid.is_error and "invalid_artifact" in invalid.content

    # Line pagination on ContextManager local artifact must honor 1-based offset_lines/limit_lines.
    local_page = await reader.execute(
        _ArtifactArgs(artifact_id="local-1", offset_lines=5, limit_lines=3)
    )
    assert not local_page.is_error
    assert local_page.content == "L5\nL6\nL7\n"


def _make_orchestrator(
    tmp_path: Path,
    *,
    use_offline_vuln_db: bool = True,
    baseline_completed: bool = False,
    sandbox: object | None = None,
    max_concurrency: int = 3,
) -> AuditOrchestrator:
    tmp_path.mkdir(parents=True, exist_ok=True)
    cfg = AuditPipelineConfig(
        project_root=tmp_path,
        audit_profile="standard",
        use_sandbox=sandbox is not None,
        use_offline_vuln_db=use_offline_vuln_db,
        max_concurrency=max_concurrency,
    )
    orch = AuditOrchestrator.__new__(AuditOrchestrator)
    orch.config = cfg
    orch.root = tmp_path
    orch.task_dir = tmp_path / "task"
    orch.board = AuditBlackboard(cfg.task_id, orch.task_dir)
    orch.sandbox = sandbox
    orch.baseline_completed = baseline_completed
    orch.in_scope_files = None
    orch.budget_limited = False
    orch.cancel = asyncio.Event()
    orch.repo_stats = {}
    orch.recon_model = {
        "entrypoints": [],
        "offline_hits": [
            {
                "pattern_id": "java-sqli-concat",
                "title": "SQL concatenation",
                "cwe_id": "CWE-89",
                "severity": "high",
                "file_path": "src/App.java",
                "line": 12,
                "snippet": 'stmt.executeQuery("SELECT " + q)',
            },
            {
                "pattern_id": "test-only-hit",
                "title": "Ignored test file",
                "cwe_id": "CWE-89",
                "severity": "critical",
                "file_path": "src/test/AppTest.java",
                "line": 4,
                "snippet": "ignored",
            },
        ],
    }
    orch.call_chains = []
    orch.compositional_summaries = {}
    orch.call_supergraph = None
    return orch


async def test_seed_offline_signals_respects_sandbox_offline_flag_and_resume(tmp_path: Path):
    builtin_sinks = [
        {
            "pattern_id": "java-runtime-exec",
            "title": "Runtime.exec sink",
            "cwe_id": "CWE-78",
            "severity": "critical",
            "file_path": "src/Cmd.java",
            "line": 20,
            "snippet": "Runtime.getRuntime().exec(cmd);",
        },
        {
            # Same location & CWE as offline hit -> deduplicated in favor of offline_vuln_db.
            "pattern_id": "builtin-sqli",
            "title": "Duplicate SQL sink",
            "cwe_id": "CWE-89",
            "severity": "high",
            "file_path": "src/App.java",
            "line": 12,
            "snippet": 'stmt.executeQuery("SELECT " + q)',
        },
    ]

    # Disabled when use_offline_vuln_db=False.
    orch_off = _make_orchestrator(tmp_path / "off", use_offline_vuln_db=False)
    assert await orch_off._seed_offline_signals(builtin_sinks) == 0

    # Disabled when baseline_completed=True (resume).
    orch_res = _make_orchestrator(tmp_path / "res", baseline_completed=True)
    assert await orch_res._seed_offline_signals(builtin_sinks) == 0

    # Disabled when sandbox is present (avoid polluting real SAST signal sets).
    orch_sb = _make_orchestrator(tmp_path / "sb", sandbox=object())
    assert await orch_sb._seed_offline_signals(builtin_sinks) == 0

    # Active when sandbox is None, use_offline_vuln_db=True, and baseline not yet completed.
    orch = _make_orchestrator(tmp_path / "on")
    added = await orch._seed_offline_signals(builtin_sinks)
    assert added == 2
    snap = await orch.board.to_snapshot()
    sigs = list(snap["signals"].values())
    assert {(s["tool_name"], s["file_path"], s["line_start"]) for s in sigs} == {
        ("offline_vuln_db", "src/App.java", 12),
        ("builtin_sink", "src/Cmd.java", 20),
    }
    assert orch.repo_stats["baseline_sast"]["tools_executed"] == [
        "builtin_sink",
        "offline_vuln_db",
    ]


async def test_refresh_summaries_skips_on_resume_and_uses_bounded_concurrency_and_json_fallback(
    tmp_path: Path, monkeypatch
):
    cache_path = tmp_path / "semantic_cache.sqlite"
    monkeypatch.setenv("SHADOWLENS_SEMANTIC_CACHE_DIR", str(tmp_path))

    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    src_file = repo_root / "Bridge.java"
    src_file.write_text("public class Bridge {\n  String run(String x) { return x; }\n}\n")

    orch = _make_orchestrator(repo_root, max_concurrency=2)
    records = {
        f"Bridge.java::m{i}": CompositionalSummaryRecord(
            symbol_key=f"Bridge.java::m{i}",
            file_path="Bridge.java",
            signature=f"m{i}(String x)",
            line_start=1,
            line_end=3,
            content_sha256=f"hash-{i}",
            callee_summary_sha256=f"chash-{i}",
            is_ambiguous_bridge=True,
            tier="ast",
        )
        for i in range(4)
    }
    chain = TracedCallChain(
        chain_id="c1",
        entrypoint_id="ep",
        entrypoint_label="ep",
        entrypoint_file="Bridge.java",
        sink_id="sk",
        sink_label="sk",
        sink_file="Bridge.java",
        sink_line=2,
        hops=[{"file_path": "Bridge.java", "line": 2, "symbol": "m0"}],
        files=["Bridge.java"],
        edge_kinds=["direct"],
        guards_along_chain=[],
        hop_count=2,
        cwe_id="CWE-78",
        pattern_id="cmd",
        severity="high",
    )

    class _FakeGraph:
        def discover_builtin_sinks(self):
            return []

        def trace_multi_hop_chains(self, *_a, **_kw):
            return [chain]

        def compute_compositional_summaries(self, *_a, **_kw):
            return dict(records)

        def _read_lines(self, _path):
            return src_file.read_text().splitlines()

    orch.call_supergraph = _FakeGraph()
    seen_max_tokens: list[int | None] = []
    in_flight = 0
    peak_in_flight = 0

    class _FakeGateway:
        async def stream(self, _role, _agent_id, _messages, *, max_tokens=None, **_kw):
            nonlocal in_flight, peak_in_flight
            seen_max_tokens.append(max_tokens)
            in_flight += 1
            peak_in_flight = max(peak_in_flight, in_flight)
            try:
                await asyncio.sleep(0.03)
                yield {
                    "type": "done",
                    "content": (
                        "Here is the summary:\n"
                        '{"tainted_params_to_sink": ["x"], "tainted_params_to_return": [], '
                        '"sanitizers": [], "auth_checks": [], "sinks_reached": ["exec"]}\n'
                        "Done."
                    ),
                }
            finally:
                in_flight -= 1

    orch.gateway = _FakeGateway()

    # When allow_llm_summaries=False (resume path), zero LLM calls are made.
    await orch._refresh_call_chains_and_summaries(allow_llm_summaries=False)
    assert seen_max_tokens == []

    # When allow_llm_summaries=True, calls run concurrently (bounded by max_concurrency=2)
    # with max_tokens=1200, extract JSON wrapped in prose, and persist tier='llm' to SemanticCache.
    await orch._refresh_call_chains_and_summaries(allow_llm_summaries=True)
    assert len(seen_max_tokens) == 4
    assert all(tok == 1200 for tok in seen_max_tokens)
    assert peak_in_flight == 2
    assert all(r.tier == "llm" for r in orch.compositional_summaries.values())
    cache = SemanticCache(cache_path)
    hit = cache.get_summary("Bridge.java::m0", "hash-0", "chash-0")
    assert hit is not None and hit["tier"] == "llm"


def test_prefetch_packet_compacts_and_bounds_summaries():
    target_slice = SimpleNamespace(target_files=["src/A.java", "src/B.java"])
    summaries = {
        f"src/A.java::f{i}": CompositionalSummaryRecord(
            symbol_key=f"src/A.java::f{i}",
            file_path="src/A.java",
            signature=f"f{i}({'x' * 60})",
            line_start=i + 1,
            line_end=i + 10,
            content_sha256="a" * 64,
            callee_summary_sha256="b" * 64,
            tainted_params_to_sink=["arg0"],
            tainted_params_to_return=[],
            sanitizers=[],
            auth_checks=[],
            sinks_reached=["Runtime.exec"],
            tier="ast",
        )
        for i in range(20)
    }
    pkt = build_slice_prefetch_packet(
        target_slice,
        None,
        (),
        summaries,
        max_summary_chars=900,
        max_summaries=10,
    )
    rel = pkt["compositional_summaries"]
    assert 1 <= len(rel) <= 10
    assert len(json.dumps(rel, ensure_ascii=False)) <= 900
    sample = next(iter(rel.values()))
    for stripped in ("content_sha256", "callee_summary_sha256", "schema_version", "tier"):
        assert stripped not in sample
    assert "sanitizers" not in sample and "auth_checks" not in sample
    assert sample["sinks_reached"] == ["Runtime.exec"]


def test_llm_timeout_config_defaults_unlimited_and_does_not_clamp(monkeypatch):
    from app.core.config import settings
    from app.services.llm import LLMService

    monkeypatch.setattr(settings, "AGENT_TIMEOUT_SECONDS", 0)
    monkeypatch.setattr(settings, "SUB_AGENT_TIMEOUT_SECONDS", 0)
    defaults = LLMService({"llmConfig": {}}).get_agent_timeout_config()
    assert defaults["agent_timeout"] == 0
    assert defaults["sub_agent_timeout"] == 0
    assert defaults["tool_timeout"] >= 1

    custom_large = LLMService(
        {"llmConfig": {"agentTimeout": 14400, "subAgentTimeout": 7200, "toolTimeout": 300}}
    ).get_agent_timeout_config()
    assert custom_large["agent_timeout"] == 14400
    assert custom_large["sub_agent_timeout"] == 7200
    assert custom_large["tool_timeout"] == 300

    explicit_zero = LLMService(
        {"llmConfig": {"agentTimeout": 0, "subAgentTimeout": 0}}
    ).get_agent_timeout_config()
    assert explicit_zero["agent_timeout"] == 0
    assert explicit_zero["sub_agent_timeout"] == 0


def test_pipeline_and_agent_config_normalize_zero_agent_timeout_to_none(tmp_path: Path):
    from app.services.audit_engine.runtime import AgentConfig, ModelRole

    cfg = AuditPipelineConfig(project_root=tmp_path, agent_timeout_seconds=0)
    assert cfg.agent_timeout_seconds is None
    cfg_str = AuditPipelineConfig(project_root=tmp_path, agent_timeout_seconds="0")
    assert cfg_str.agent_timeout_seconds is None

    ac = AgentConfig(
        agent_id="a1",
        task_id="t1",
        role=ModelRole.HUNTER,
        name="Hunter",
        system_prompt="sys",
        timeout_seconds=0,
    )
    assert ac.timeout_seconds is None


async def test_agent_runner_supports_unlimited_timeout_and_cancel():
    from app.services.audit_engine.runtime import (
        AgentConfig,
        AgentRunner,
        ModelRole,
        TaskEventBus,
    )
    from app.services.audit_engine.runtime.gateway import LLMGateway
    from app.services.llm import LLMConfig, LLMProvider, LLMService

    class _DoneLLM(LLMService):
        def __init__(self):
            self._config = LLMConfig(provider=LLMProvider.OPENAI, api_key="k", model="m")
            self._user_config = {}

        async def chat_completion_stream(self, *_a, **_kw):
            yield {"type": "done", "content": "ok", "tool_calls": [], "usage": None}

    runner = AgentRunner(
        AgentConfig(
            agent_id="a1",
            task_id="t1",
            role=ModelRole.HUNTER,
            name="Hunter",
            system_prompt="sys",
            timeout_seconds=None,
        ),
        LLMGateway(_DoneLLM()),
        TaskEventBus("t1"),
    )
    res = await runner.run("hello")
    assert res.status == "completed" and res.final_text == "ok"

    cancel = asyncio.Event()
    cancel.set()
    cancelled_runner = AgentRunner(
        AgentConfig(
            agent_id="a2",
            task_id="t2",
            role=ModelRole.HUNTER,
            name="Hunter",
            system_prompt="sys",
            timeout_seconds=None,
        ),
        LLMGateway(_DoneLLM()),
        TaskEventBus("t2"),
        cancel_event=cancel,
    )
    res2 = await cancelled_runner.run("hello")
    assert res2.status == "cancelled"


async def test_resume_clears_old_timeout_cap_after_timeout_failure():
    from fastapi import BackgroundTasks
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    from app.api.v1.endpoints.agent_tasks import AgentTaskResumeRequest, resume_agent_task
    from app.db.base import Base
    from app.models.agent_task import AgentTask, AgentTaskStatus
    from app.models.project import Project
    from app.models.user import User

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    try:
        async with factory() as db:
            user = User(
                id="u1",
                email="u1@example.com",
                username="u1",
                hashed_password="x",
                role="admin",
                is_active=True,
            )
            project = Project(id="p1", name="proj", owner_id="u1")
            task = AgentTask(
                id="t-timeout",
                project_id="p1",
                created_by="u1",
                engine_version="v2",
                status=AgentTaskStatus.FAILED,
                timeout_seconds=900,
                error_message="任务执行超过 900 秒上限",
                audit_plan={},
            )
            db.add_all([user, project, task])
            await db.commit()

            bg = BackgroundTasks()
            await resume_agent_task(
                "t-timeout", bg, AgentTaskResumeRequest(), db=db, current_user=user
            )
            refreshed = await db.get(AgentTask, "t-timeout")
            assert refreshed.timeout_seconds is None
            assert refreshed.status == AgentTaskStatus.RUNNING
    finally:
        await engine.dispose()
