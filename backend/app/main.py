import asyncio
import json
import logging
import os
from collections.abc import AsyncIterator, Callable, Collection, Coroutine
from contextlib import AbstractAsyncContextManager, AsyncExitStack, asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import ColumnElement, event, func, inspect, or_, select, update
from sqlalchemy.engine import Connection, CursorResult
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Mapper
from starlette.routing import Route

from app.api.v1.api import api_router
from app.core.config import settings
from app.core.security_headers import SecurityHeadersMiddleware
from app.db.init_db import init_db
from app.db.session import AsyncSessionLocal
from app.models.agent_task import AgentTask
from app.models.audit import AuditTask
from app.services.audit_engine.persistence import (
    _running_asyncio_tasks,
    get_task_bus,
    worker_identity,
    worker_presence,
)
from app.services.audit_engine.sandbox import cleanup_managed_sandboxes
from app.services.nornelle_stream_hub import NornelleStreamASGIApp
from app.services.scanner import record_scan_failure, task_control
from app.services.schedule_service import tick_due_schedules

# 配置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# 禁用 uvicorn access log 和 LiteLLM INFO 日志
logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
logging.getLogger("LiteLLM").setLevel(logging.WARNING)
logging.getLogger("litellm").setLevel(logging.WARNING)


SessionFactory = Callable[[], AbstractAsyncContextManager[AsyncSession]]


async def check_agent_services() -> list[str]:
    """检查 Agent 必须服务的可用性"""
    issues: list[str] = []

    # 检查 Docker/沙箱服务
    def _probe_docker() -> None:
        from app.services.audit_engine.sandbox.client import create_docker_client

        client = create_docker_client()
        try:
            client.ping()
        finally:
            client.close()

    try:
        await asyncio.to_thread(_probe_docker)
        logger.info("  - Docker 服务可用")
    except ImportError:
        issues.append("Docker Python 库未安装 (pip install docker)")
    except Exception as e:
        issues.append(f"Docker 服务不可用: {e}")

    # 检查 Redis 连接（可选警告）
    def _probe_redis() -> None:
        import redis

        redis_url = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
        r = redis.Redis.from_url(
            redis_url,
            password=os.environ.get("REDIS_PASSWORD") or None,
            socket_connect_timeout=3,
            socket_timeout=3,
        )
        try:
            r.ping()
        finally:
            r.close()

    try:
        await asyncio.to_thread(_probe_redis)
        logger.info("  - Redis 服务可用")
    except ImportError:
        logger.warning("  - Redis Python 库未安装，部分功能可能受限")
    except Exception as e:
        logger.warning(f"  - Redis 服务连接失败: {e}")

    return issues


def _scan_config(task: AuditTask) -> dict[str, Any]:
    try:
        config = json.loads(task.scan_config or "{}")
    except (ValueError, TypeError):
        return {}
    return config if isinstance(config, dict) else {}


@event.listens_for(AuditTask, "before_update")
def _record_legacy_worker(
    mapper: Mapper[AuditTask], connection: Connection, task: AuditTask
) -> None:
    # Both legacy scan entry points register locally before committing RUNNING.
    if (
        task.status == "running"
        and inspect(task).attrs.status.history.has_changes()
        and task_control.is_active(task.id)
    ):
        task.scan_config = json.dumps(
            {**_scan_config(task), **worker_identity()}, ensure_ascii=False
        )


async def recover_interrupted_v2_tasks(
    db: AsyncSession, *, first_worker: bool = True
) -> list[str]:
    now = datetime.now(UTC)
    # BackgroundTasks starts after the create response commits.
    cutoff = now - timedelta(minutes=5)
    live: dict[int, bool] = {}

    async def owner_alive(plan: dict[str, Any]) -> bool:
        owner = plan.get("worker_instance")
        if type(owner) is not int or not 0 <= owner < 2**63:
            return False
        if owner not in live:
            if db.get_bind().dialect.name == "postgresql":
                live[owner] = not await db.scalar(select(func.pg_try_advisory_xact_lock(owner)))
            else:
                pid = plan.get("worker_pid")
                live[owner] = False
                if type(pid) is int and 0 < pid < 2**31 and pid != os.getpid():
                    try:
                        os.kill(pid, 0)
                    except ProcessLookupError:
                        pass
                    except PermissionError:
                        live[owner] = True
                    else:
                        live[owner] = True
        return live[owner]

    def _stale_condition(
        model: type[AgentTask] | type[AuditTask],
    ) -> ColumnElement[bool]:
        return or_(
            model.status == "running",
            (model.status == "pending") & (model.created_at < cutoff),
        )

    auto_resume_ids: list[str] = []
    agent_query = (
        select(AgentTask)
        .where(_stale_condition(AgentTask), AgentTask.engine_version == "v2")
        .with_for_update(skip_locked=True)
    )
    for task in await db.scalars(agent_query):
        worker = _running_asyncio_tasks.get(task.id)
        plan = task.audit_plan or {}
        if (worker and not worker.done()) or get_task_bus(task.id) or await owner_alive(plan):
            continue
        was_running = task.status == "running"
        agent_match: list[ColumnElement[bool]] = [
            AgentTask.id == task.id,
            AgentTask.status == task.status,
            AgentTask.audit_plan["run_id"].as_string() == plan.get("run_id"),
        ]
        if (
            was_running
            and plan.get("auto_resume", True) is True
            and int(plan.get("startup_auto_resume_count") or 0)
            < settings.AGENT_AUTO_RESUME_MAX_ROUNDS
        ):
            auto_resume_ids.append(task.id)
        await db.execute(
            update(AgentTask)
            .where(*agent_match)
            .values(
                status="failed",
                completed_at=now,
                error_message="服务重启导致任务中断，可点击断点续跑从最近检查点恢复",
            )
        )

    audit_query = (
        select(AuditTask)
        .where(_stale_condition(AuditTask))
        .with_for_update(skip_locked=True)
    )
    for audit_task in await db.scalars(audit_query):
        plan = _scan_config(audit_task)
        if task_control.is_active(audit_task.id):
            continue
        if audit_task.status == "running":
            if await owner_alive(plan):
                continue
            # Pre-ownership rows cannot be attributed during a rolling restart.
            if not plan.get("worker_instance") and (
                not first_worker
                or (audit_task.started_at and audit_task.started_at.replace(tzinfo=UTC) >= cutoff)
            ):
                continue
        audit_match: list[ColumnElement[bool]] = [
            AuditTask.id == audit_task.id,
            AuditTask.status == audit_task.status,
            AuditTask.started_at == audit_task.started_at,
        ]
        record_scan_failure(audit_task, "服务重启导致扫描中断")
        audit_values: dict[str, Any] = {
            "status": "failed",
            "completed_at": now,
            "scan_config": audit_task.scan_config,
        }
        db.expunge(audit_task)
        await db.execute(update(AuditTask).where(*audit_match).values(**audit_values))
    await db.commit()
    return auto_resume_ids


async def _auto_resume_recovered_tasks(
    task_ids: list[str],
    session_factory: SessionFactory = AsyncSessionLocal,
    *,
    runner: Callable[..., Coroutine[Any, Any, Any]] | None = None,
) -> list[str]:
    """Sequentially auto-resume orphaned running v2 tasks after backend restart."""
    from app.services.audit_engine.persistence import run_v2_task_worker

    exec_runner = runner or run_v2_task_worker
    resumed: list[str] = []
    for tid in task_ids:
        async with session_factory() as db:
            task = await db.get(AgentTask, tid)
            if task is None or task.engine_version != "v2" or task.status != "failed":
                continue
            plan = dict(task.audit_plan or {})
            if plan.get("auto_resume", True) is not True:
                continue
            startup_count = int(plan.get("startup_auto_resume_count") or 0)
            if startup_count >= settings.AGENT_AUTO_RESUME_MAX_ROUNDS:
                continue
            next_plan = {
                **plan,
                **worker_identity(),
                "startup_auto_resume_count": startup_count + 1,
                "auto_retry_count": 0,
                "auto_resume_rounds": 0,
                "run_id": None,
                "run_started_at": datetime.now(UTC).isoformat(),
                "resume_requested": True,
                "requested_checkpoint_id": None,
            }
            res = cast(
                CursorResult[Any],
                await db.execute(
                    update(AgentTask)
                    .where(AgentTask.id == tid, AgentTask.status == "failed")
                    .values(
                        status="running",
                        error_message=None,
                        completed_at=None,
                        audit_plan=next_plan,
                    )
                ),
            )
            if res.rowcount != 1:
                continue
            await db.commit()
        logger.info("Auto-resuming interrupted v2 task %s after backend restart", tid)
        resumed.append(tid)
        child = asyncio.create_task(exec_runner(tid, session_factory, resume=True))
        try:
            await child
        except asyncio.CancelledError:
            if not child.done():
                child.cancel()
                await asyncio.gather(child, return_exceptions=True)
                raise
            current = asyncio.current_task()
            if current is not None and current.cancelling() > 0:
                raise
            logger.info("Auto-resume task %s was cancelled; continuing remaining tasks", tid)
        except Exception:
            logger.exception("Auto-resume failed for interrupted v2 task %s", tid)
            try:
                async with session_factory() as db:
                    row = await db.get(AgentTask, tid)
                    if (
                        row is not None
                        and row.status == "running"
                        and not (row.audit_plan or {}).get("run_id")
                    ):
                        await db.execute(
                            update(AgentTask)
                            .where(AgentTask.id == tid, AgentTask.status == "running")
                            .values(
                                status="failed",
                                completed_at=datetime.now(UTC),
                                error_message="自动断点续跑启动失败，可点击断点续跑重试",
                            )
                        )
                        await db.commit()
            except Exception:
                logger.exception("Failed to reset unclaimed auto-resume task %s", tid)
    return resumed


async def _list_running_agent_task_ids(db: AsyncSession) -> set[str]:
    rows = await db.scalars(select(AgentTask.id).where(AgentTask.status == "running"))
    return {str(tid) for tid in rows if tid}


async def _run_sandbox_gc_sweep(
    session_factory: SessionFactory = AsyncSessionLocal,
    *,
    max_age_seconds: float = 7200.0,
    remove_stopped: bool = True,
    active_task_ids: Collection[str] | None = None,
) -> dict[str, Any]:
    if active_task_ids is None:
        async with session_factory() as db:
            live_ids: Collection[str] = await _list_running_agent_task_ids(db)
    else:
        live_ids = set(active_task_ids)
    try:
        result = await cleanup_managed_sandboxes(
            max_age_seconds=max_age_seconds,
            active_task_ids=live_ids,
            remove_stopped=remove_stopped,
        )
    except Exception as exc:
        logger.warning("Sandbox GC sweep skipped (Docker unavailable): %s", exc)
        return {
            "containers_removed": 0,
            "volumes_removed": 0,
            "temp_dirs_removed": 0,
            "errors": [str(exc)],
        }
    if result.get("errors"):
        logger.warning("Sandbox GC sweep reported warnings: %s", result["errors"])
    if (
        result.get("containers_removed")
        or result.get("volumes_removed")
        or result.get("temp_dirs_removed")
    ):
        logger.info(
            "Sandbox GC sweep removed containers=%d volumes=%d temp_dirs=%d",
            result.get("containers_removed", 0),
            result.get("volumes_removed", 0),
            result.get("temp_dirs_removed", 0),
        )
    return result


async def _sandbox_reaper_loop(
    interval_seconds: float = 600.0,
    *,
    max_age_seconds: float = 7200.0,
    session_factory: SessionFactory = AsyncSessionLocal,
) -> None:
    while True:
        await asyncio.sleep(interval_seconds)
        try:
            await _run_sandbox_gc_sweep(
                session_factory=session_factory,
                max_age_seconds=max_age_seconds,
                remove_stopped=True,
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("Periodic sandbox reaper sweep failed", exc_info=True)


async def _scheduler_loop(interval_seconds: float = 60.0) -> None:
    while True:
        try:
            await tick_due_schedules(AsyncSessionLocal)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Scheduled audit tick failed")
        await asyncio.sleep(interval_seconds)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """
    应用生命周期管理
    启动时检查旧版演示凭据并初始化系统模板
    """
    logger.info("DeepAudit 后端服务启动中...")

    # 先完成凭据升级，再开始接受请求。
    scheduler_task: asyncio.Task[None] | None = None
    reaper_task: asyncio.Task[None] | None = None
    resume_task: asyncio.Task[list[str]] | None = None
    async with AsyncExitStack() as stack:
        running_ids: set[str] | None = None
        async with AsyncSessionLocal() as db:
            first_worker = await stack.enter_async_context(worker_presence(db))
            await init_db(db)
            recovered_ids = await recover_interrupted_v2_tasks(db, first_worker=first_worker)
            if (
                os.getenv("SHADOWLENS_DISABLE_SANDBOX_REAPER") != "1"
                and "PYTEST_CURRENT_TEST" not in os.environ
            ):
                running_ids = await _list_running_agent_task_ids(db)
        if running_ids is not None:
            await _run_sandbox_gc_sweep(
                max_age_seconds=300.0,
                active_task_ids=running_ids,
                remove_stopped=True,
            )
            reaper_task = asyncio.create_task(
                _sandbox_reaper_loop(interval_seconds=600.0, max_age_seconds=7200.0)
            )
        await _log_startup_services()
        if (
            os.getenv("SHADOWLENS_DISABLE_SCHEDULER") != "1"
            and "PYTEST_CURRENT_TEST" not in os.environ
        ):
            scheduler_task = asyncio.create_task(_scheduler_loop())
        if (
            recovered_ids
            and settings.AGENT_AUTO_RESUME_ON_STARTUP
            and "PYTEST_CURRENT_TEST" not in os.environ
            and os.getenv("SHADOWLENS_DISABLE_AUTO_RESUME") != "1"
        ):
            resume_task = asyncio.create_task(_auto_resume_recovered_tasks(recovered_ids))
        try:
            yield
        finally:
            pending_tasks = [t for t in (scheduler_task, reaper_task, resume_task) if t is not None]
            for task in pending_tasks:
                task.cancel()
            if pending_tasks:
                await asyncio.gather(*pending_tasks, return_exceptions=True)

    logger.info("DeepAudit 后端服务已关闭")


async def _log_startup_services() -> None:
    # 检查 Agent 服务
    logger.info("检查 Agent 核心服务...")
    issues = await check_agent_services()
    if issues:
        logger.warning("=" * 50)
        logger.warning("Agent 服务检查发现问题:")
        for issue in issues:
            logger.warning(f"  - {issue}")
        logger.warning("部分功能可能不可用，请检查配置")
        logger.warning("=" * 50)
    else:
        logger.info("  - Agent 核心服务检查通过")

    logger.info("=" * 50)
    logger.info("DeepAudit 后端服务已启动")
    logger.info("API 文档: http://localhost:8000/docs")
    logger.info("=" * 50)


app = FastAPI(
    title=settings.PROJECT_NAME,
    openapi_url=f"{settings.API_V1_STR}/openapi.json",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=[
        "X-Total-Count",
        "Content-Disposition",
        "X-SBOM-Components",
        "X-SBOM-Vulnerabilities",
    ],
)
app.add_middleware(SecurityHeadersMiddleware)

app.include_router(api_router, prefix=settings.API_V1_STR)
app.router.routes.append(
    Route(
        f"{settings.API_V1_STR}/stream",
        endpoint=NornelleStreamASGIApp(transport="ndjson"),
        methods=["POST"],
        name="nornelle_stream_ndjson",
        include_in_schema=False,
    )
)
app.router.routes.append(
    Route(
        "/shadowlens.v1.StreamService/LiveStream",
        endpoint=NornelleStreamASGIApp(transport="grpc"),
        methods=["POST"],
        name="nornelle_stream_grpc",
        include_in_schema=False,
    )
)


@app.get("/health")
async def health_check() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/")
async def root() -> dict[str, str]:
    return {
        "message": "Welcome to DeepAudit API",
        "docs": "/docs",
    }
