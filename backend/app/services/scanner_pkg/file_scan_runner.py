"""Concurrent bounded file scan coordinator with cross-file grounding and Phase 0 recon."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

# isort: split
from app.models.audit import AuditTask
from app.services.audit_engine.grounding import (
    RepoSymbolIndex,
    build_cross_file_context,
    build_cross_file_context_in_memory,
)
from app.services.audit_engine.recon_model import build_recon_model
from app.services.audit_engine.workspace_loader import (
    resolve_git_commit_sha,
    resolve_git_diff_scope,
)
from app.services.llm.service import LLMService, OutputLimitError
from app.services.llm.types import FatalLLMError
from app.utils.file_extensions import get_language_from_path

from . import _sc_attr
from .control_and_config import (
    ScanInputError,
    _accepts_kwarg,
    _merge_scan_config_json,
    _merge_usage,
    _ScanCancelled,
    _ScanOneResult,
    _ScanTotals,
    _service_provenance,
    build_file_audit_prompt_with_recon,
    record_scan_failure,
    task_control,
)
from .issue_pipeline import _process_issue_quality, _save_scan_file


async def run_file_scan(
    db: AsyncSession,
    task: AuditTask,
    files: Sequence[Mapping[str, Any]],
    analysis_config: Mapping[str, Any],
    service: LLMService,
    scan_config: Mapping[str, Any],
    *,
    load_content: Callable[[Any], Awaitable[str | None]],
    analyze_file: Callable[..., Awaitable[dict[str, Any]]],
    issue_fields: Callable[[dict[str, Any], list[str], int | None], dict[str, Any]],
    max_consecutive_failures: int | None = None,
    repo_root: Path | None = None,
) -> None:
    """Keep a bounded window of file jobs. Only the coordinator commits their results."""
    ctrl = _sc_attr("task_control", task_control)
    symbol_index_cls = _sc_attr("RepoSymbolIndex", RepoSymbolIndex)
    resolve_commit = _sc_attr("resolve_git_commit_sha", resolve_git_commit_sha)
    recon_builder = _sc_attr("build_recon_model", build_recon_model)
    resolve_diff = _sc_attr("resolve_git_diff_scope", resolve_git_diff_scope)
    provenance_fn = _sc_attr("_service_provenance", _service_provenance)
    accepts_kwarg = _sc_attr("_accepts_kwarg", _accepts_kwarg)
    cross_ctx_disk = _sc_attr("build_cross_file_context", build_cross_file_context)
    cross_ctx_mem = _sc_attr(
        "build_cross_file_context_in_memory", build_cross_file_context_in_memory
    )
    build_prompt = _sc_attr(
        "build_file_audit_prompt_with_recon", build_file_audit_prompt_with_recon
    )
    lang_from_path = _sc_attr("get_language_from_path", get_language_from_path)
    process_quality = _sc_attr("_process_issue_quality", _process_issue_quality)
    merge_usage = _sc_attr("_merge_usage", _merge_usage)
    merge_scan_cfg = _sc_attr("_merge_scan_config_json", _merge_scan_config_json)
    save_file = _sc_attr("_save_scan_file", _save_scan_file)
    record_failure = _sc_attr("record_scan_failure", record_scan_failure)
    totals_cls = _sc_attr("_ScanTotals", _ScanTotals)

    try:
        concurrency = max(1, min(int(analysis_config.get("llm_concurrency") or 1), 16))
    except (TypeError, ValueError, OverflowError):
        concurrency = 1
    gap = max(0, analysis_config["llm_gap_ms"]) / 1000
    task_id = task.id
    started_mono = time.monotonic()
    print(
        f"📊 任务 {task_id}: {len(files)} 个文件 (max_analyze_files={analysis_config['max_analyze_files']}, "
        f"llm_concurrency={concurrency}, llm_gap_ms={analysis_config['llm_gap_ms']})"
    )

    # P1-01 / P1-02: Build full-repo index BEFORE diff filtering so cross-file callers/defenses stay visible.
    repo_index: RepoSymbolIndex | None = None
    recon_model: dict[str, Any] | None = None
    recon_summary: dict[str, Any] | None = None
    commit_sha: str | None = None
    diff_info: dict[str, Any] | None = None
    filtered_total_files: int | None = None
    if repo_root is not None and repo_root.exists():
        commit_sha = await asyncio.to_thread(resolve_commit, repo_root)
        repo_index = symbol_index_cls(repo_root)
        await asyncio.to_thread(repo_index.build)
        raw_excludes = getattr(task, "exclude_patterns", None)
        exclude_patterns: list[str] | None = None
        if isinstance(raw_excludes, str) and raw_excludes.strip():
            try:
                parsed = json.loads(raw_excludes)
                if isinstance(parsed, list):
                    exclude_patterns = [str(p) for p in parsed]
            except ValueError:
                exclude_patterns = None
        recon_model = await asyncio.to_thread(
            recon_builder,
            repo_root,
            exclude_patterns=exclude_patterns,
        )
        recon_summary = {
            **recon_model["summary"],
            "languages": recon_model["languages"],
            "frameworks": recon_model["frameworks"],
        }
        diff_base = getattr(task, "diff_base", None)
        if diff_base:
            diff_scope = await asyncio.to_thread(resolve_diff, repo_root, diff_base)
            diff_info = {
                "diff_base": diff_scope.diff_base,
                "commit_sha": diff_scope.commit_sha,
                "changed_files": diff_scope.changed_files,
                "warning": diff_scope.warning,
            }
            if diff_scope.changed_files or diff_scope.warning is None:
                changed_set = set(diff_scope.changed_files)
                files = [f for f in files if f["path"] in changed_set]
                filtered_total_files = len(files)
    else:
        if repo_root is None:
            preloaded = {
                f["path"]: f["content"]
                for f in files
                if isinstance(f.get("content"), str) and f["content"].strip()
            }
            repo_index = await asyncio.to_thread(symbol_index_cls.from_file_map, preloaded)
        if getattr(task, "diff_base", None):
            diff_info = {
                "diff_base": task.diff_base,
                "warning": "diff_base requires a local git checkout; scanned configured file list",
            }

    max_analyze_files = int(analysis_config.get("max_analyze_files") or 0)
    if (
        not (scan_config or {}).get("file_paths")
        and max_analyze_files > 0
        and len(files) > max_analyze_files
    ):
        files = files[:max_analyze_files]
        filtered_total_files = len(files)

    provenance, model_name = provenance_fn(
        service, task, commit_sha=commit_sha, diff_info=diff_info
    )
    if recon_summary is not None:
        provenance["recon_summary"] = recon_summary
    # Persist provenance and recon_summary inside _save_scan_file / final commit so we never leave
    # task dirty across autoflushed status checks while LLM calls are in flight.

    analyze: Callable[..., Awaitable[dict[str, Any]]] = service.analyze_code
    if scan_config.get("rule_set_id") or scan_config.get("prompt_template_id"):
        analyze = await service.prepare_code_analysis(
            db, scan_config.get("rule_set_id"), scan_config.get("prompt_template_id")
        )

    db_lock = asyncio.Lock()
    start_lock = asyncio.Lock()
    index_lock = asyncio.Lock()
    clock = asyncio.get_running_loop().time
    next_start = 0.0
    fatal_error: FatalLLMError | None = None
    stopping = False

    def elapsed_ms() -> int:
        return max(0, int((time.monotonic() - started_mono) * 1000))

    def check_status() -> None:
        if stopping or ctrl.is_cancelled(task_id) or task.status == "cancelled":
            raise _ScanCancelled
        if fatal_error is not None:
            raise fatal_error

    async def refresh_status(*, for_update: bool = False) -> None:
        await db.refresh(task, attribute_names=["status"], with_for_update=for_update)
        check_status()

    async def request(
        code: str, language: str, *, cross_file_context: str | None = None
    ) -> dict[str, Any]:
        nonlocal next_start
        async with start_lock:
            delay = next_start - clock()
            if delay > 0:
                await asyncio.sleep(delay)
            async with db_lock:
                await refresh_status()
            next_start = clock() + gap
        if cross_file_context and accepts_kwarg(analyze, "cross_file_context"):
            return await analyze(code, language, cross_file_context=cross_file_context)
        return await analyze(code, language)

    async def check_before_review() -> None:
        async with db_lock:
            await refresh_status()

    async def scan_one(file_info: Mapping[str, Any]) -> _ScanOneResult | None:
        nonlocal fatal_error
        async with db_lock:
            await refresh_status()
        content = await load_content(file_info)
        if content is None:
            return None
        if not content.strip():
            print(f"⚠️ 文件内容为空，跳过: {file_info['path']}")
            return None
        async with db_lock:
            await refresh_status()
        cross_file_ctx = None
        cross_file_prompt = None
        if repo_root is not None and repo_index is not None:
            cross_file_ctx = await asyncio.to_thread(
                cross_ctx_disk,
                repo_root,
                file_info["path"],
                content,
                index=repo_index,
            )
            if (
                cross_file_ctx.callers
                or cross_file_ctx.defenses
                or cross_file_ctx.is_test_or_dead_file
            ):
                prompt_block = cross_file_ctx.to_prompt_block()
                cross_file_prompt = prompt_block or None
        elif repo_root is None and repo_index is not None:
            norm_path = (
                file_info["path"].replace("\\", "/").removeprefix("/workspace/").lstrip("./")
            )
            async with index_lock:
                if norm_path not in repo_index.files:
                    await asyncio.to_thread(repo_index.add_file, file_info["path"], content)
                cross_file_ctx = await asyncio.to_thread(
                    cross_ctx_mem,
                    file_info["path"],
                    content,
                    index=repo_index,
                )
            if (
                cross_file_ctx.callers
                or cross_file_ctx.defenses
                or cross_file_ctx.is_test_or_dead_file
            ):
                prompt_block = cross_file_ctx.to_prompt_block()
                cross_file_prompt = prompt_block or None
        cross_file_prompt = build_prompt(
            cross_file_prompt,
            recon_model,
            file_info["path"],
            max_chars=1800,
        )
        try:
            extra = (
                {"cross_file_context": cross_file_prompt}
                if cross_file_prompt and accepts_kwarg(analyze_file, "cross_file_context")
                else {}
            )
            result = await analyze_file(
                service,
                content,
                lang_from_path(file_info["path"]),
                request=request,
                **extra,
            )
            lines = content.split("\n")
            processed_issues: list[dict[str, Any]] = []
            review_usage = {
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "cached_tokens": 0,
                "total_tokens": 0,
            }
            for raw_issue in result.get("issues", []):
                row_data, item_usage = await process_quality(
                    raw_issue,
                    path=file_info["path"],
                    lines=lines,
                    repo_root=repo_root,
                    cross_file_ctx=cross_file_ctx,
                    service=service,
                    check_before_review=check_before_review,
                    issue_fields=issue_fields,
                )
                processed_issues.append(row_data)
                review_usage = merge_usage(review_usage, item_usage)
        except FatalLLMError as exc:
            fatal_error = exc
            raise
        return lines, result, processed_issues, review_usage

    remaining = iter(files)
    pending: dict[asyncio.Task[_ScanOneResult | None], str] = {}
    finished: asyncio.Queue[asyncio.Task[Any]] = asyncio.Queue(maxsize=concurrency + 1)
    cancellation = asyncio.create_task(ctrl.wait_cancelled(task_id))
    cancellation.add_done_callback(finished.put_nowait)

    def start_next() -> None:
        file_info = next(remaining, None)
        if file_info is not None:
            job = asyncio.create_task(scan_one(file_info))
            pending[job] = file_info["path"]
            job.add_done_callback(finished.put_nowait)

    totals = totals_cls()
    failed_files = consecutive_failures = 0
    last_error = ""
    try:
        for _ in range(min(concurrency, len(files))):
            start_next()
        while pending:
            job = await finished.get()
            if job is cancellation:
                return
            async with db_lock:
                path = pending.pop(job)
                try:
                    outcome: _ScanOneResult | None = job.result()
                    await refresh_status(for_update=outcome is not None)
                    if outcome is not None:
                        lines, result, processed_issues, review_usage = outcome
                        if recon_summary is not None:
                            task.scan_config = merge_scan_cfg(
                                task.scan_config, {"recon_summary": recon_summary}
                            )
                        totals = await save_file(
                            db,
                            task,
                            totals,
                            path,
                            lines,
                            result,
                            processed_issues,
                            review_usage,
                            model=model_name,
                            duration_ms=elapsed_ms(),
                            commit_sha=commit_sha,
                            provenance=provenance,
                            total_files=filtered_total_files,
                        )
                        consecutive_failures = 0
                        print(f"📈 任务 {task_id}: 进度 {totals.files}/{len(files)} ({path})")
                except (_ScanCancelled, FatalLLMError):
                    raise
                except Exception as exc:
                    await db.rollback()
                    await db.refresh(task)
                    check_status()
                    failed_files += 1
                    last_error = (
                        str(exc) if isinstance(exc, OutputLimitError) else type(exc).__name__
                    )
                    consecutive_failures = (
                        0 if isinstance(exc, OutputLimitError) else consecutive_failures + 1
                    )
                    print(f"❌ 分析文件失败 ({path}): {exc}")
                    if (
                        max_consecutive_failures
                        and consecutive_failures >= max_consecutive_failures
                    ):
                        raise ScanInputError(
                            f"连续 {consecutive_failures} 个文件分析失败，最近一次错误为 {last_error}"
                        ) from exc
                check_status()
                start_next()

        async with db_lock:
            await db.refresh(task, with_for_update=True)
            check_status()
            totals.update_task(task, model=model_name, duration_ms=elapsed_ms())
            if filtered_total_files is not None:
                task.total_files = filtered_total_files
            if commit_sha:
                task.commit_sha = commit_sha
            task.provenance = provenance
            if recon_summary is not None:
                task.scan_config = merge_scan_cfg(
                    task.scan_config, {"recon_summary": recon_summary}
                )
            if failed_files:
                record_failure(task, f"{failed_files} 个文件分析失败，最近一次错误为 {last_error}")
                if not totals.files:
                    task.quality_score = 0
            task.status = "failed" if failed_files else "completed"
            task.completed_at = datetime.now(UTC)
            await db.commit()
    except _ScanCancelled:
        return
    except FatalLLMError as exc:
        raise ScanInputError(str(exc)) from exc
    finally:
        # Let any status query finish before cancelling and joining the remaining I/O.
        stopping = True
        cancellation.cancel()
        async with db_lock:
            for job in pending:
                job.cancel()
        await asyncio.gather(cancellation, *pending, return_exceptions=True)
