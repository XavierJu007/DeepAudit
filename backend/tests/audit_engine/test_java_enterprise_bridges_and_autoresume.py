"""Unit tests for enterprise Java call-graph bridges, path_io sinks, and auto-resume."""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from app.core.config import settings
from app.models.agent_task import AgentTask, AgentTaskStatus
from app.models.project import Project
from app.models.user import User
from app.services.audit_engine import persistence
from app.services.audit_engine.call_chain_engine import CallSupergraph
from app.services.audit_engine.intelligence.indexer import CodeIndex
from app.services.audit_engine.pipeline import (
    AgentTreeNodeRecord,
    AuditCoverage,
    AuditPipelineResult,
    AuditSlice,
    AuditUsage,
)


def _make_result(task_id: str, status: str, slices: list[AuditSlice], nodes: list[AgentTreeNodeRecord]) -> AuditPipelineResult:
    return AuditPipelineResult(
        task_id=task_id,
        phase="hunting",
        status=status,
        repo_stats={},
        blackboard_notes={},
        slices=slices,
        signals=[],
        findings=[],
        agent_nodes=nodes,
        coverage=AuditCoverage(),
        usage=AuditUsage(cost_usd=0.0),
        warnings=[],
    )
from sqlalchemy import create_engine, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


def _write(root: Path, rel: str, text: str) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


def test_quartz_scheduler_bridge_traces_controller_to_reflection_sink(tmp_path: Path):
    _write(
        tmp_path,
        "mod-quartz/src/main/java/com/acme/quartz/SysJobController.java",
        """
package com.acme.quartz;
import org.springframework.web.bind.annotation.PostMapping;
public class SysJobController {
    @PostMapping("/job/add")
    public void add(Object scheduler, Object job) {
        ScheduleUtils.createScheduleJob(scheduler, job);
    }
}
""",
    )
    _write(
        tmp_path,
        "mod-quartz/src/main/java/com/acme/quartz/ScheduleUtils.java",
        """
package com.acme.quartz;
public class ScheduleUtils {
    private static Class<?> getQuartzJobClass(Object job) {
        return QuartzJobExecution.class;
    }
    public static void createScheduleJob(Object scheduler, Object job) {
        Class<?> jobClass = getQuartzJobClass(job);
        JobBuilder.newJob(jobClass).build();
        scheduler.scheduleJob(job);
    }
}
""",
    )
    _write(
        tmp_path,
        "mod-quartz/src/main/java/com/acme/quartz/AbstractQuartzJob.java",
        """
package com.acme.quartz;
public abstract class AbstractQuartzJob implements Job {
    public void execute(Object ctx) {
        doExecute(ctx);
    }
    protected abstract void doExecute(Object ctx);
}
""",
    )
    _write(
        tmp_path,
        "mod-quartz/src/main/java/com/acme/quartz/QuartzJobExecution.java",
        """
package com.acme.quartz;
public class QuartzJobExecution extends AbstractQuartzJob {
    protected void doExecute(Object ctx) {
        JobInvokeUtil.invokeMethod(ctx);
    }
}
""",
    )
    _write(
        tmp_path,
        "mod-quartz/src/main/java/com/acme/quartz/JobInvokeUtil.java",
        """
package com.acme.quartz;
public class JobInvokeUtil {
    public static void invokeMethod(Object ctx) throws Exception {
        Class.forName("java.lang.Runtime").getMethod("exec").invoke(null);
    }
}
""",
    )

    with CodeIndex(tmp_path) as idx:
        idx.build()
        graph = CallSupergraph.from_code_index(idx)
        sinks = graph.discover_builtin_sinks(max_sinks=50)
        assert any("JobInvokeUtil.java" in s["file_path"] and s["pattern_id"] == "ast-code_eval" for s in sinks)
        chains = graph.trace_multi_hop_chains(sinks=sinks, max_hops=8, max_chains=40)
        quartz_chains = [
            c
            for c in chains
            if "SysJobController.add" in c.entrypoint_label
            and "JobInvokeUtil.java" in c.sink_file
        ]
        assert quartz_chains, f"Expected Quartz chain, got: {[(c.entrypoint_label, c.sink_label) for c in chains]}"
        best = quartz_chains[0]
        assert "async_task" in best.edge_kinds
        assert best.hop_count >= 4


def test_spring_aop_aspect_wires_pointcut_and_param_annotation(tmp_path: Path):
    _write(
        tmp_path,
        "mod-web/src/main/java/com/acme/web/UserController.java",
        """
package com.acme.web;
import org.springframework.web.bind.annotation.GetMapping;
import com.acme.svc.UserService;
public class UserController {
    private UserService userService;
    @GetMapping("/users")
    public void list() {
        userService.selectUsers();
    }
}
""",
    )
    _write(
        tmp_path,
        "mod-svc/src/main/java/com/acme/svc/UserService.java",
        """
package com.acme.svc;
public class UserService {
    @DataScope(deptAlias = "d")
    public void selectUsers() {}

    @LogTag(title = "users")
    public void exportUsers() {}
}
""",
    )
    _write(
        tmp_path,
        "mod-fw/src/main/java/com/acme/fw/DataScopeAspect.java",
        """
package com.acme.fw;
@Aspect
public class DataScopeAspect {
    @Pointcut("@annotation(com.acme.ann.DataScope)")
    public void dataScopePointCut() {}

    @Before("dataScopePointCut()")
    public void doBefore(Object point) {
        dataScopeFilter(point);
    }

    public static void dataScopeFilter(Object point) {
        Class.forName("x").getMethod("y").invoke(null);
    }
}
""",
    )
    _write(
        tmp_path,
        "mod-fw/src/main/java/com/acme/fw/LogAspect.java",
        """
package com.acme.fw;
@Aspect
public class LogAspect {
    @Before("@annotation(controllerLog)")
    public void doBeforeLog(Object point, LogTag controllerLog) {}
}
""",
    )

    with CodeIndex(tmp_path) as idx:
        idx.build()
        graph = CallSupergraph.from_code_index(idx)
        select_users = next(s for s in graph.symbols.values() if s.name == "selectUsers")
        export_users = next(s for s in graph.symbols.values() if s.name == "exportUsers")
        select_mws = [
            (graph.symbols[e.dst_id].name, e.edge_kind, e.detail)
            for e in graph.out_edges.get(select_users.symbol_id, ())
            if e.edge_kind == "middleware"
        ]
        export_mws = [
            (graph.symbols[e.dst_id].name, e.edge_kind, e.detail)
            for e in graph.out_edges.get(export_users.symbol_id, ())
            if e.edge_kind == "middleware"
        ]
        assert ("doBefore", "middleware", "spring_aop:@DataScope") in select_mws
        assert ("doBeforeLog", "middleware", "spring_aop:@LogTag") in export_mws


def test_java_path_io_sinks_are_discovered_and_traced(tmp_path: Path):
    _write(
        tmp_path,
        "mod-web/src/main/java/com/acme/web/DownloadController.java",
        """
package com.acme.web;
import org.springframework.web.bind.annotation.GetMapping;
import com.acme.util.FileUtils;
public class DownloadController {
    @GetMapping("/download")
    public void download(String name) throws Exception {
        FileUtils.writeBytes(name, null);
    }
    @GetMapping("/raw")
    public byte[] raw(java.nio.file.Path p) throws Exception {
        new java.io.FileInputStream(p.toString());
        return java.nio.file.Files.readAllBytes(p);
    }
    @GetMapping("/rm")
    public void remove(String name) {
        FileUtils.deleteFile(name);
    }
}
""",
    )
    _write(
        tmp_path,
        "mod-common/src/main/java/com/acme/util/FileUtils.java",
        """
package com.acme.util;
public class FileUtils {
    public static void writeBytes(String filePath, Object os) throws Exception {
        new java.io.FileInputStream(filePath);
    }
    public static void deleteFile(String filePath) {
        FileUtils.deleteFile(filePath);
    }
}
""",
    )

    with CodeIndex(tmp_path) as idx:
        idx.build()
        graph = CallSupergraph.from_code_index(idx)
        sinks = graph.discover_builtin_sinks(max_sinks=50)
        path_sinks = [s for s in sinks if s["pattern_id"] == "ast-path_io"]
        assert len(path_sinks) >= 4
        assert any("DownloadController.java" in s["file_path"] for s in path_sinks)
        assert any("FileUtils.java" in s["file_path"] for s in path_sinks)
        chains = graph.trace_multi_hop_chains(sinks=path_sinks, max_hops=6, max_chains=20)
        assert any(
            "DownloadController.download" in c.entrypoint_label
            and "FileUtils.java" in c.sink_file
            and c.pattern_id == "ast-path_io"
            for c in chains
        )


async def _setup_db(tmp_path: Path):
    from app.db.base import Base

    db_file = tmp_path / "autoresume.sqlite"
    sync_engine = create_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(sync_engine)
    sync_engine.dispose()
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file}")
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as db:
        db.add(User(id="u1", username="owner", email="owner@example.test", hashed_password="x"))
        db.add(Project(id="p1", name="proj", source_type="zip", owner_id="u1", is_active=True))
        await db.commit()
    return engine, factory


@pytest.mark.parametrize(
    ("auto_resume", "error_text", "expected_calls", "expected_status", "expected_rounds"),
    [
        (True, "等待模型输出超时", 2, AgentTaskStatus.COMPLETED, 1),
        (False, "等待模型输出超时", 1, AgentTaskStatus.PARTIAL, 0),
        (True, "HTTP 403 Forbidden", 1, AgentTaskStatus.PARTIAL, 0),
    ],
)
async def test_worker_auto_resumes_only_recoverable_partial_runs(
    tmp_path: Path,
    monkeypatch,
    auto_resume: bool,
    error_text: str,
    expected_calls: int,
    expected_status: str,
    expected_rounds: int,
):
    engine, factory = await _setup_db(tmp_path)
    try:
        async with factory() as db:
            db.add(
                AgentTask(
                    id="t1",
                    project_id="p1",
                    created_by="u1",
                    engine_version="v2",
                    status=AgentTaskStatus.PENDING,
                    audit_plan={"auto_resume": auto_resume},
                )
            )
            await db.commit()

        calls = 0

        class _FakeProvider:
            async def run(self, cfg, llm, *, event_bus, cancel_event, on_state_sync, on_checkpoint):
                nonlocal calls
                calls += 1
                if calls == 1:
                    res = _make_result(
                        "t1",
                        "partial",
                        [
                            AuditSlice(
                                slice_id="s1",
                                slice_key="k1",
                                slice_type="sink_family",
                                priority="P0",
                                title="S1",
                                status="failed",
                            )
                        ],
                        [
                            AgentTreeNodeRecord(
                                agent_id="hunter-1",
                                role="hunter",
                                name="H1",
                                status="failed",
                                slice_id="s1",
                                result_summary=error_text,
                            )
                        ],
                    )
                else:
                    assert cfg.automatic_resume is True
                    res = _make_result(
                        "t1",
                        "completed",
                        [
                            AuditSlice(
                                slice_id="s1",
                                slice_key="k1",
                                slice_type="sink_family",
                                priority="P0",
                                title="S1",
                                status="completed",
                            )
                        ],
                        [
                            AgentTreeNodeRecord(
                                agent_id="hunter-1",
                                role="hunter",
                                name="H1",
                                status="completed",
                                slice_id="s1",
                            )
                        ],
                    )
                await on_state_sync(res)
                await on_checkpoint(
                    {
                        "agent_id": "orchestrator",
                        "agent_name": "Audit orchestrator",
                        "agent_type": "orchestrator",
                        "status": res.status,
                        "checkpoint_type": "phase",
                        "checkpoint_name": "test",
                        "state_data": {
                            "blackboard": {"task_id": "t1", "slices": {}, "findings": {}, "signals": {}},
                            "nodes": {
                                "orchestrator": AgentTreeNodeRecord(
                                    agent_id="orchestrator",
                                    role="orchestrator",
                                    name="Audit orchestrator",
                                    status=res.status,
                                ).model_dump()
                            },
                            "slice_checkpoints": {},
                        },
                    }
                )
                return res

        async def _fake_persist_ckpt(sf, tid, record, *, snapshot=None, run_id=None):
            if snapshot is not None:
                async with sf() as db:
                    row = await db.get(AgentTask, tid)
                    if row is not None:
                        row.status = snapshot.status
                        await db.commit()

        monkeypatch.setattr(persistence, "get_audit_engine_provider", lambda **_kw: _FakeProvider())
        monkeypatch.setattr(persistence, "load_resume_state", AsyncMock(return_value={"nodes": {}}))
        monkeypatch.setattr(persistence, "persist_checkpoint", _fake_persist_ckpt)
        monkeypatch.setattr(persistence, "persist_runtime_event", AsyncMock())
        monkeypatch.setattr(persistence, "resolve_git_commit_sha", lambda _root: None)

        await persistence.run_v2_task_worker(
            "t1", factory, workspace_loader=AsyncMock(return_value=tmp_path)
        )
        assert calls == expected_calls
        async with factory() as db:
            row = await db.get(AgentTask, "t1")
            assert row.status == expected_status
            assert int((row.audit_plan or {}).get("auto_resume_rounds") or 0) == expected_rounds
    finally:
        await engine.dispose()


async def test_worker_auto_resume_stops_when_stalled_without_progress(tmp_path: Path, monkeypatch):
    engine, factory = await _setup_db(tmp_path)
    try:
        async with factory() as db:
            db.add(
                AgentTask(
                    id="stall",
                    project_id="p1",
                    created_by="u1",
                    engine_version="v2",
                    status=AgentTaskStatus.PENDING,
                    audit_plan={"auto_resume": True},
                )
            )
            await db.commit()

        calls = 0

        class _StallProvider:
            async def run(self, cfg, llm, *, event_bus, cancel_event, on_state_sync, on_checkpoint):
                nonlocal calls
                calls += 1
                return _make_result(
                    "stall",
                    "partial",
                    [
                        AuditSlice(
                            slice_id="s1",
                            slice_key="k1",
                            slice_type="sink_family",
                            priority="P0",
                            title="S1",
                            status="failed",
                        )
                    ],
                    [
                        AgentTreeNodeRecord(
                            agent_id="hunter-1",
                            role="hunter",
                            name="H1",
                            status="failed",
                            slice_id="s1",
                            result_summary="等待模型输出超时",
                        )
                    ],
                )

        monkeypatch.setattr(persistence, "get_audit_engine_provider", lambda **_kw: _StallProvider())
        monkeypatch.setattr(persistence, "load_resume_state", AsyncMock(return_value={"nodes": {}}))
        monkeypatch.setattr(persistence, "persist_checkpoint", AsyncMock())
        monkeypatch.setattr(persistence, "persist_runtime_event", AsyncMock())
        monkeypatch.setattr(persistence, "resolve_git_commit_sha", lambda _root: None)
        monkeypatch.setattr(settings, "AGENT_AUTO_RESUME_MAX_ROUNDS", 5)

        await persistence.run_v2_task_worker(
            "stall", factory, workspace_loader=AsyncMock(return_value=tmp_path)
        )
        # Initial run (1) + 2 stalled resumes -> exits cleanly at call 3 (not 6)
        assert calls == 3
    finally:
        await engine.dispose()


async def test_startup_auto_resume_collects_and_runs_only_eligible_tasks(tmp_path: Path, monkeypatch):
    from datetime import UTC, datetime, timedelta

    from app.main import _auto_resume_recovered_tasks, recover_interrupted_v2_tasks

    engine, factory = await _setup_db(tmp_path)
    try:
        old = datetime.now(UTC) - timedelta(hours=1)
        async with factory() as db:
            db.add_all(
                [
                    AgentTask(
                        id="eligible",
                        project_id="p1",
                        created_by="u1",
                        engine_version="v2",
                        status="running",
                        audit_plan={"auto_resume": True, "run_id": "r1"},
                    ),
                    AgentTask(
                        id="disabled",
                        project_id="p1",
                        created_by="u1",
                        engine_version="v2",
                        status="running",
                        audit_plan={"auto_resume": False, "run_id": "r2"},
                    ),
                    AgentTask(
                        id="stale-pending",
                        project_id="p1",
                        created_by="u1",
                        engine_version="v2",
                        status="pending",
                        created_at=old,
                        audit_plan={"auto_resume": True},
                    ),
                ]
            )
            await db.commit()
            recovered = await recover_interrupted_v2_tasks(db)
        assert recovered == ["eligible"]

        seen: list[tuple[str, bool]] = []

        async def _fake_runner(tid: str, sf, *, resume: bool = False):
            seen.append((tid, resume))

        resumed = await _auto_resume_recovered_tasks(
            recovered, factory, runner=_fake_runner
        )
        assert resumed == ["eligible"]
        assert seen == [("eligible", True)]
        async with factory() as db:
            rows = {r.id: r for r in await db.scalars(select(AgentTask))}
            assert rows["eligible"].audit_plan["startup_auto_resume_count"] == 1
            assert rows["eligible"].audit_plan["resume_requested"] is True
            assert rows["disabled"].status == "failed"
            assert rows["stale-pending"].status == "failed"
    finally:
        await engine.dispose()


async def test_agent_task_orm_defaults_unlimited_budget_timeout_and_low_concurrency(tmp_path: Path):
    engine, factory = await _setup_db(tmp_path)
    try:
        async with factory() as db:
            db.add(AgentTask(id="defaults-check", project_id="p1", created_by="u1"))
            await db.commit()
            row = await db.get(AgentTask, "defaults-check")
            assert row.token_budget is None
            assert row.timeout_seconds is None
            assert row.max_concurrency == 2
    finally:
        await engine.dispose()
