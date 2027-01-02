"""Hunter execution, ensemble passes, hybrid Joern enrichment, and tiered KV-cache routing."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
from collections import defaultdict
from collections.abc import Awaitable, Callable, Iterable, Mapping
from copy import deepcopy
from itertools import chain, islice
from pathlib import Path, PurePosixPath
from time import monotonic
from typing import Any

from app.services.llm.tiered_routing import select_funnel_stage, select_hunter_tier

from ...audit_domain import normalize_audit_domain
from ...blackboard import AuditBlackboard, AuditSlice, CandidateFinding
from ...blackboard.artifacts import MAX_INLINE_CHARS, MAX_INLINE_LINES
from ...blackboard.store import blackboard_delta
from ...ensemble import (
    EnsemblePassOutcome,
    merge_ensemble_pass_findings,
    order_slices_for_pass,
)
from ...evidence_prefetch import ToolResultMemo, build_slice_prefetch_packet
from ...extensions.pack_loader import redact_checkpoint_history
from ...intelligence._detection import TEST_PATH
from ...intelligence.backends import ProjectTaintSpec
from ...intelligence.hybrid_joern import run_hybrid_joern_enrichment
from ...pipeline import (
    AgentTreeNodeRecord,
    _compact_agent_checkpoint,
    build_ensemble_pass_llms,
    select_adaptive_role_llm,
)
from ...recon_model import format_recon_prompt_context
from ...review_batcher import group_findings_for_critic
from ...runtime import AgentConfig, AgentRunner, ContextManager, ModelRole
from ...runtime.gateway import is_context_poisoning_error, is_recoverable_error
from ...runtime.loop import blackboard_arguments
from ...sandbox import PersistentSandbox
from ...tools import AuditToolContext
from ..assignments import _AssignedSubmission, assignment_tools
from ..budget import AuditGateway
from ..prompts import (
    QUICK_REVIEW_SYSTEM_PROMPT,
    is_chinese_output,
    select_hunter_prompt,
)
from . import (
    _DEFAULT_PERSISTENT_SANDBOX,
    _MAX_POISONING_IN_NODE_RETRIES,
    _MAX_POISONING_TOTAL_RETRIES,
    _VERIFIER_OUTPUT_LIMIT_GUARD,
    _VERIFIER_OUTPUT_LIMIT_GUARD_ZH,
    _add_reused_finding,
    _candidate_test_files,
    _extract_recon_routes,
    _is_recoverable_ephemeral_sandbox_checkpoint,
    _is_recoverable_poisoning_checkpoint,
    _is_verification_complete,
    _orch_attr,
    _sanitize_ux_value,
    _should_fast_path_verifier,
)

_FULL_SLICE_INTERVAL = 16

_DEFAULT_RUN_HYBRID_JOERN_ENRICHMENT = run_hybrid_joern_enrichment

_STANDARD_EXTERNAL_HUNTER_ROLES = (
    "entrypoint_module",
    "sast_cluster",
    "sink_family",
    "variant_expansion",
)
_MAX_SEMANTIC_CACHE_FILE_BYTES = 512 * 1024


def _resolve_slice_semantic_cache_path() -> tuple[Path | None, bool]:
    """Return ``(db_path_or_none, enabled)`` honoring env flag and pytest isolation."""
    if os.getenv("SHADOWLENS_SLICE_SEMANTIC_CACHE", "1") == "0":
        return None, False
    explicit_path = os.getenv("SHADOWLENS_SLICE_CACHE_PATH", "").strip()
    if explicit_path:
        return Path(explicit_path), True
    explicit_dir = os.getenv("SHADOWLENS_SLICE_CACHE_DIR", "").strip()
    if explicit_dir:
        return Path(explicit_dir) / "slice_semantic_cache.sqlite3", True
    if "PYTEST_CURRENT_TEST" in os.environ:
        return None, False
    return None, True


def _extract_model_id(gateway: Any) -> str:
    if gateway is None or not callable(getattr(gateway, "for_role", None)):
        return ""
    try:
        llm = gateway.for_role(ModelRole.HUNTER)
    except Exception:
        return ""
    cfg = getattr(llm, "config", None) or getattr(llm, "_config", None)
    return str(getattr(cfg, "model", "") or getattr(cfg, "llm_model", "") or "").strip()


class HunterStageMixin:
    """Agent runner wrapper, slice hunter pool, ensemble passes, hybrid Joern, and tier routing."""

    async def _agent(
        self,
        role: ModelRole,
        name,
        system_prompt,
        task,
        *,
        parent="orchestrator",
        slice_: AuditSlice | None = None,
        finding_ids=(),
        iterations=50,
        max_extension_iterations: int = 0,
        resume_checkpoint: dict | None = None,
        is_external_prompt: bool = False,
        gateway_override: AuditGateway | None = None,
        board_override: AuditBlackboard | None = None,
        temperature_override: float | None = None,
        tool_memo_override: ToolResultMemo | None = None,
        agent_id_prefix: str | None = None,
        track_slice_checkpoint: bool = True,
    ):
        active_gateway = gateway_override if gateway_override is not None else self.gateway
        active_board = board_override if board_override is not None else self.board
        active_memo = tool_memo_override if tool_memo_override is not None else self.tool_memo
        active_temp = (
            temperature_override
            if temperature_override is not None
            else self.config.audit_temperature
        )
        is_isolated_board = board_override is not None
        if self.gateway.fatal_error is not None:
            raise self.gateway.fatal_error
        if active_gateway.fatal_error is not None:
            self.gateway.fatal_error = active_gateway.fatal_error
            raise active_gateway.fatal_error
        if self.budget_limited or self.cancel.is_set():
            return
        if resume_checkpoint:
            agent_id = resume_checkpoint["agent_id"]
        else:
            prefix = agent_id_prefix or role.value
            serial = len(self.nodes)
            while f"{prefix}-{serial}" in self.nodes:
                serial += 1
            agent_id = f"{prefix}-{serial}"
        previous = self.nodes.get(agent_id)
        if previous and previous.parent_agent_id in self.nodes:
            parent = previous.parent_agent_id
        ephemeral_sandbox_resume = _is_recoverable_ephemeral_sandbox_checkpoint(resume_checkpoint)
        poisoning_auto_resume = (
            self.config.max_auto_retries >= 1
            and _is_recoverable_poisoning_checkpoint(resume_checkpoint)
        )
        if resume_checkpoint and self.config.automatic_resume:
            prior_status = resume_checkpoint.get("status")
            if prior_status == "budget_exhausted":
                self.budget_limited = True
                return
            if (
                not ephemeral_sandbox_resume
                and not poisoning_auto_resume
                and prior_status in {"failed", "max_iterations"}
                and (
                    resume_checkpoint.get("auto_retry_count")
                    or not resume_checkpoint["state"].get("retryable", True)
                )
            ):
                self.partial = True
                prior_state = resume_checkpoint.get("state") or {}
                prior_error = str(prior_state.get("error") or "").strip()
                prior_iters = int(prior_state.get("iterations") or 0)
                if prior_status == "max_iterations" and not prior_error:
                    prior_error = (
                        f"达到最大迭代轮数上限（{prior_iters} 轮），未在限定轮数内提交终态结果"
                        if is_chinese_output(self.config.output_language)
                        else f"Reached max iterations ({prior_iters}) without submitting terminal result"
                    )
                if (
                    previous is not None
                    and not (previous.result_summary or "").strip()
                    and prior_error
                ):
                    previous.result_summary = prior_error
                warn_msg = f"{name}: {prior_error or prior_status}"
                if warn_msg not in self.warnings:
                    await self._warn(warn_msg)
                if slice_:
                    slice_.status = "failed"
                    await self.board.add_slice(slice_)
                return
        node = AgentTreeNodeRecord(
            agent_id=agent_id,
            role=role.value,
            name=name,
            parent_agent_id=parent,
            depth=self.nodes[parent].depth + 1,
            slice_id=slice_.slice_id if slice_ else None,
        )
        if previous:
            # A resumed ID represents the latest attempt for supersession ordering.
            del self.nodes[agent_id]
        self.nodes[agent_id] = node
        ctx = AuditToolContext(
            tool_timeout_seconds=self.config.tool_timeout_seconds,
            task_id=self.config.task_id,
            agent_id=agent_id,
            role=role.value,
            project_root=self.root,
            intelligence=self.intelligence,
            blackboard=active_board,
            hard_gate=self.hard_gate,
            sandbox=self.sandbox,
            custom_rule_runner=self.custom_rules,
            taint_backend=self.taint_backend,
            taint_backend_ready=self.taint_ready,
            event_bus=self.bus,
            in_scope_files=self.in_scope_files,
            call_supergraph=self.call_supergraph,
            tool_memo=active_memo,
        )
        context = ContextManager(
            system_prompt,
            json.dumps(task, ensure_ascii=False),
            max_context_tokens=48_000,
            recent_turns=3 if role == ModelRole.HUNTER else 4,
            max_inline_chars=MAX_INLINE_CHARS,
            max_inline_lines=MAX_INLINE_LINES,
        )
        tools = assignment_tools(
            ctx, slice_, list(finding_ids), self.config.verification_level == "sandbox", context
        )
        attempt = 0
        if resume_checkpoint and self.config.automatic_resume:
            if poisoning_auto_resume:
                attempt = int(resume_checkpoint.get("auto_retry_count") or 0)
            elif not ephemeral_sandbox_resume:
                attempt = int(resume_checkpoint.get("auto_retry_count", 0))
                if resume_checkpoint.get("status") in {"failed", "max_iterations"}:
                    attempt = 1
        last_point = None
        write_action = None

        async def save(ckpt: dict, *, final: bool = False):
            nonlocal last_point, write_action
            # The runner can finish with text alone. Validate the required submission
            # before replacing the last resumable conversation with a completion marker.
            status = ckpt.get("status", "running")
            if status == "completed" and not final:
                return
            async with self.checkpoint_lock:
                ckpt = redact_checkpoint_history(ckpt, is_external_prompt)
                state = ckpt["state"]
                point = (
                    state["iterations"],
                    state["tool_calls"],
                    state["in_flight_write"],
                    status,
                    attempt,
                    len(state["pending"]),
                    state["error"],
                )
                if point == last_point:
                    return
                wrote = last_point is not None and last_point[2] and not state["in_flight_write"]
                if state["in_flight_write"] and state["pending"]:
                    write_action = blackboard_arguments(state["pending"][0]).get("action")
                ckpt.update(
                    status=status,
                    slice_id=node.slice_id,
                    finding_ids=list(finding_ids),
                    auto_retry_count=attempt,
                )
                if status == "completed":
                    ckpt = _compact_agent_checkpoint(ckpt)
                elif shared := self.board.artifacts.referenced_outputs(ckpt["context"]):
                    ckpt["shared_artifacts"] = shared
                node.iterations, node.tool_calls = state["iterations"], state["tool_calls"]
                node.status, node.duration_ms = status, state["duration_ms"]
                node.tokens_used = self.budget.usage_for(agent_id).total_tokens
                node.findings_count = len(
                    {a["finding_id"] for a in state["submitted_artifacts"] if "finding_id" in a}
                )
                node.checkpoint_state = ckpt
                if status == "completed":
                    self.agent_checkpoints.pop(agent_id, None)
                    if slice_ and track_slice_checkpoint:
                        self.slice_checkpoints.pop(slice_.slice_id, None)
                    for fid in finding_ids:
                        self.finding_checkpoints.pop((role.value, fid), None)
                else:
                    self.agent_checkpoints[agent_id] = ckpt
                    if slice_ and track_slice_checkpoint:
                        self.slice_checkpoints[slice_.slice_id] = ckpt
                    for fid in finding_ids:
                        self.finding_checkpoints[role.value, fid] = ckpt
                if self.on_checkpoint and not is_isolated_board:
                    if last_point is None and status == "running":
                        kind = "start"
                    elif status in {"failed", "max_iterations"}:
                        kind = "error"
                    elif status != "running":
                        kind = status
                    elif state["in_flight_write"]:
                        kind = "write_intent"
                    elif wrote:
                        kind = "write_result"
                    else:
                        kind = (
                            "turn"
                            if not last_point or node.iterations != last_point[0]
                            else "tool_result"
                        )
                    metadata = {"slice_id": node.slice_id, "depth": node.depth}
                    if status == "completed":
                        metadata.update(
                            duration_ms=node.duration_ms, result_summary=node.result_summary
                        )
                    if wrote:
                        if role == ModelRole.ARCHITECT:
                            for art in state.get("submitted_artifacts") or ():
                                if art.get("artifact_type") == "architecture_plan":
                                    self._apply_architecture_plan_artifacts(art)
                        board = await self.board.to_snapshot()
                        if self._last_checkpoint_board is not None:
                            metadata["blackboard_delta"] = blackboard_delta(
                                self._last_checkpoint_board, board
                            )
                        else:
                            metadata["blackboard"] = board
                        await self._sync(board)
                    await self.on_checkpoint(
                        {
                            "agent_id": agent_id,
                            "agent_name": name,
                            "agent_type": role.value,
                            "parent_agent_id": parent,
                            "iteration": node.iterations,
                            "status": status,
                            "total_tokens": node.tokens_used,
                            "tool_calls": node.tool_calls,
                            "task_usage": self.budget.usage.model_dump(),
                            "findings_count": node.findings_count,
                            "checkpoint_type": kind,
                            "checkpoint_name": f"{role.value}:{node.iterations}",
                            "state_data": ckpt,
                            "metadata": metadata,
                        }
                    )
                    if wrote:
                        self._last_checkpoint_board = {**board, "slices": board["slices"].copy()}
                last_point = point

        runner = AgentRunner(
            AgentConfig(
                agent_id=agent_id,
                task_id=self.config.task_id,
                role=role,
                name=name,
                system_prompt=system_prompt,
                max_iterations=iterations,
                max_extension_iterations=max_extension_iterations,
                timeout_seconds=self.config.agent_timeout_seconds,
                require_terminal_tool=True,
                temperature=active_temp,
                tool_memo=active_memo,
            ),
            active_gateway,
            self.bus,
            tools,
            context=context,
            cancel_event=self.cancel,
            phase=self.phase,
            on_checkpoint=save,
        )

        async def execute(checkpoint, *, manual_resume=False):
            if not checkpoint:
                return await runner.run()
            saved = checkpoint["state"]
            if (
                checkpoint.get("shared_artifacts")
                and self.board.artifacts.checkpoint_outputs is not None
            ):
                self.board.artifacts.checkpoint_outputs.update(checkpoint["shared_artifacts"])
            wrap_up = (
                checkpoint.get("status") == "max_iterations" or saved["iterations"] >= iterations
            )
            runner.config.max_iterations = (
                max(iterations, saved["iterations"] + 4) if wrap_up else iterations
            )
            runner.config.timeout_seconds = (
                self.config.agent_timeout_seconds + saved.get("duration_ms", 0) / 1000
                if self.config.agent_timeout_seconds is not None
                else None
            )
            if "stalled" in str(saved.get("error") or "").lower():
                base_temp = active_temp if active_temp is not None else 0.1
                runner.config.temperature = round(min(0.6, base_temp + 0.15), 2)
            # Keep the saved evidence and tool-call history, using this worker's
            # role instructions and the test inventory of the restored workspace.
            history = checkpoint["context"]["messages"]
            initial = history[1]
            if role == ModelRole.VERIFIER:
                assignment = json.loads(initial["content"])
                assignment.update(
                    candidate_test_files=task["candidate_test_files"],
                    sandbox_available=task["sandbox_available"],
                    sandbox_tests_available=task["sandbox_tests_available"],
                )
                if "auth_bootstrap" in task:
                    assignment["auth_bootstrap"] = task["auth_bootstrap"]
                for key in ("SHARED_TARGET_URL", "shared_live_app", "verifier_output_limit_guard"):
                    if key in task:
                        assignment[key] = task[key]
                initial = {**initial, "content": json.dumps(assignment, ensure_ascii=False)}
            checkpoint = {
                **checkpoint,
                "context": {
                    **checkpoint["context"],
                    "messages": [
                        {**history[0], "content": system_prompt},
                        initial,
                        *history[2:],
                    ],
                },
            }
            legacy_tools = ()
            if role == ModelRole.HUNTER and any(
                c["function"]["name"] == "submit_artifact" for c in saved.get("pending", ())
            ):
                legacy_tools = (_AssignedSubmission(ctx, slice_, [], None),)
            return await runner.resume_from_checkpoint(
                checkpoint,
                allow_cap_increase=True,
                wrap_up=wrap_up,
                skip_interrupted_write=manual_resume,
                pending_tools=legacy_tools,
            )

        async def execute_fresh_depoisoned(prior_error: str, *, retry_step: int = 1):
            nonlocal runner
            fresh_context = ContextManager(
                system_prompt,
                json.dumps(task, ensure_ascii=False),
                max_context_tokens=48_000,
                recent_turns=3 if role == ModelRole.HUNTER else 4,
                max_inline_chars=MAX_INLINE_CHARS,
                max_inline_lines=MAX_INLINE_LINES,
            )
            recovery_notice = (
                "[系统恢复提示] 上一次尝试因模型推理循环或推理耗尽空回复被中止，"
                "已清空历史对话并重置上下文。请聚焦最核心的证据行，保持简短直白的推理"
                "（严禁重复列举），尽快调用终态工具提交结论。"
                if is_chinese_output(self.config.output_language)
                else "[RECOVERY NOTICE] The previous attempt aborted due to repetitive reasoning "
                "or an empty reasoning-exhausted reply; conversation context has been reset. "
                "Inspect only essential evidence lines, keep reasoning brief without repetition, "
                "and submit your terminal artifact promptly."
            )
            if role == ModelRole.VERIFIER:
                recovery_notice = (
                    f"{recovery_notice} {_VERIFIER_OUTPUT_LIMIT_GUARD_ZH}"
                    if is_chinese_output(self.config.output_language)
                    else f"{recovery_notice} {_VERIFIER_OUTPUT_LIMIT_GUARD}"
                )
            fresh_context.messages.append({"role": "user", "content": recovery_notice})
            fresh_tools = assignment_tools(
                ctx,
                slice_,
                list(finding_ids),
                self.config.verification_level == "sandbox",
                fresh_context,
            )
            base_temp = active_temp if active_temp is not None else 0.1
            retry_temp = round(min(0.7, base_temp + 0.15 * max(1, retry_step)), 2)
            runner = AgentRunner(
                AgentConfig(
                    agent_id=agent_id,
                    task_id=self.config.task_id,
                    role=role,
                    name=name,
                    system_prompt=system_prompt,
                    max_iterations=iterations,
                    max_extension_iterations=max_extension_iterations,
                    timeout_seconds=self.config.agent_timeout_seconds,
                    require_terminal_tool=True,
                    temperature=retry_temp,
                    reasoning_effort="low",
                    tool_memo=active_memo,
                ),
                active_gateway,
                self.bus,
                fresh_tools,
                context=fresh_context,
                cancel_event=self.cancel,
                phase=self.phase,
                on_checkpoint=save,
            )
            return await runner.run()

        _kv_before = self.budget.usage_for(agent_id)
        _kv_tier_map = getattr(self, "_slice_tier_by_id", None)
        _kv_tier = (
            _kv_tier_map.get(slice_.slice_id, "deep")
            if slice_ is not None and isinstance(_kv_tier_map, dict)
            else "deep"
        )
        try:
            if slice_:
                slice_.status, slice_.assigned_agent_id = "running", agent_id
                await active_board.add_slice(slice_)
                if not is_isolated_board:
                    await self._event("slice_update", name, **slice_.model_dump())
            resume_state = (resume_checkpoint or {}).get("state") or {}
            resume_error = str(resume_state.get("error") or "")
            if (
                resume_checkpoint
                and resume_checkpoint.get("status") == "failed"
                and is_context_poisoning_error(resume_error)
                and not resume_state.get("in_flight_write")
                and not resume_state.get("submitted_artifacts")
            ):
                if self.config.automatic_resume and poisoning_auto_resume:
                    attempt = min(_MAX_POISONING_TOTAL_RETRIES, attempt + 1)
                    retry_step = max(1, attempt)
                else:
                    retry_step = 1
                await self._warn(
                    f"{name}: 检测到上次检查点因推理循环/空回复中断，已丢弃脏上下文并微调温度干净重跑"
                    if is_chinese_output(self.config.output_language)
                    else f"{name}: Previous checkpoint failed with reasoning loop/empty reply; resetting context with bumped temperature"
                )
                result = await execute_fresh_depoisoned(resume_error, retry_step=retry_step)
            else:
                result = await execute(
                    resume_checkpoint, manual_resume=not self.config.automatic_resume
                )
            checkpoint = result.checkpoint
            await save(checkpoint)
            state = checkpoint["state"]
            if (
                self.config.automatic_resume
                and resume_checkpoint
                and resume_checkpoint.get("status") in {"failed", "max_iterations"}
                and not poisoning_auto_resume
            ):
                attempt = 0
            while (
                result.status in {"failed", "max_iterations"}
                and self.config.max_auto_retries >= 1
                and not self.cancel.is_set()
                and self.gateway.fatal_error is None
                and active_gateway.fatal_error is None
                and not self.budget_limited
                and not state["in_flight_write"]
                and state.get("retryable", True)
                and is_recoverable_error(result.error or "")
            ):
                depoison_retry = (
                    result.status == "failed"
                    and is_context_poisoning_error(result.error)
                    and not state.get("submitted_artifacts")
                )
                retry_limit = _MAX_POISONING_IN_NODE_RETRIES if depoison_retry else 1
                if attempt >= retry_limit:
                    break
                attempt += 1
                await save({**checkpoint, "auto_retry_count": attempt})
                await self._warn(
                    (
                        f"{name}: 检测到模型推理循环/空回复 ({result.error})，正在清空脏上下文并切换低推理模式+微调温度重试 ({attempt}/{retry_limit})"
                        if is_chinese_output(self.config.output_language)
                        else f"{name}: Repetitive reasoning/empty reply ({result.error}); resetting context with low reasoning effort and bumped temperature ({attempt}/{retry_limit})"
                    )
                    if depoison_retry
                    else f"{name}: 执行中断 ({result.error or result.status})，正在从检查点自动断点重试 ({attempt}/{retry_limit})"
                )
                if (
                    self.config.auto_retry_backoff_seconds > 0
                    and "PYTEST_CURRENT_TEST" not in os.environ
                ):
                    try:
                        await asyncio.wait_for(
                            self.cancel.wait(), timeout=self.config.auto_retry_backoff_seconds
                        )
                    except TimeoutError:
                        pass
                if self.cancel.is_set():
                    node.status, node.result_summary = "cancelled", "Interrupted"
                    raise asyncio.CancelledError
                result = (
                    await execute_fresh_depoisoned(result.error or "", retry_step=attempt)
                    if depoison_retry
                    else await execute(checkpoint)
                )
                checkpoint = result.checkpoint
                await save(checkpoint)
                state = checkpoint["state"]
            node.status = result.status
            node.result_summary = result.error or result.final_text
            if node.status == "max_iterations" and not (node.result_summary or "").strip():
                node.result_summary = (
                    f"达到最大迭代轮数上限（{node.iterations}/{runner.config.max_iterations} 轮），未在限定轮数内提交终态结果"
                    if is_chinese_output(self.config.output_language)
                    else f"Reached max iterations ({node.iterations}/{runner.config.max_iterations}) without submitting terminal result"
                )
            if active_gateway.fatal_error is not None:
                self.gateway.fatal_error = self.gateway.fatal_error or active_gateway.fatal_error
            if result.status == "failed" and self.gateway.fatal_error is not None:
                raise self.gateway.fatal_error
            artifacts = result.submitted_artifacts
            required = {
                "architect": "architecture_plan",
                "hunter": "slice_complete",
                "critic": "critic_review",
                "verifier": "verification_record",
            }[role.value]
            submitted = [a for a in artifacts if a["artifact_type"] == required]
            if node.status == "completed" and len(submitted) < (len(finding_ids) or 1):
                node.status, node.result_summary = (
                    "failed",
                    f"Missing required {required} submission",
                )
            if submitted and node.status == "completed":
                node.result_summary = submitted[-1].get("summary", node.result_summary)
                if role == ModelRole.ARCHITECT:
                    self._apply_architecture_plan_artifacts(submitted[-1])
            if node.status == "budget_exhausted":
                self.budget_limited = True
            elif node.status not in {"completed", "cancelled"}:
                self.partial = True
                await self._warn(f"{name}: {node.result_summary or node.status}")
        except asyncio.CancelledError:
            node.status, node.result_summary = "cancelled", "Interrupted"
            raise
        except Exception as exc:
            node.status, node.result_summary = "failed", str(exc)
            raise
        finally:
            _kv_tracker = getattr(self, "_kv_cache_tracker", None)
            if _kv_tracker is not None:
                _kv_after = self.budget.usage_for(agent_id)
                _kv_prompt_delta = max(0, _kv_after.prompt_tokens - _kv_before.prompt_tokens)
                _kv_cached_delta = max(0, _kv_after.cached_tokens - _kv_before.cached_tokens)
                if _kv_prompt_delta > 0 or _kv_cached_delta > 0:
                    _kv_tracker.record_call(
                        prompt_tokens=_kv_prompt_delta,
                        cached_tokens=_kv_cached_delta,
                        role=role.value,
                        tier=_kv_tier,
                    )
                    self.repo_stats["kv_cache_telemetry"] = _kv_tracker.to_dict()
            checkpoint = runner.checkpoint
            checkpoint["status"] = node.status
            await save(checkpoint, final=True)
            state = checkpoint["state"]
            artifacts = state["submitted_artifacts"]
            if slice_:
                completed = next(
                    (a for a in artifacts if a["artifact_type"] == "slice_complete"), None
                )
                if completed is None:
                    # Cancellation can land after the board write but before AgentRunner journals
                    # the tool result. Preserve committed work and its real finding count.
                    snapshot = await active_board.to_snapshot()
                    stored = snapshot["slices"][slice_.slice_id]
                    if stored["status"] == "completed":
                        completed = stored
                    slice_.findings_count = sum(
                        f["slice_id"] == slice_.slice_id for f in snapshot["findings"].values()
                    )
                if completed is not None:
                    slice_.status, slice_.findings_count = "completed", completed["findings_count"]
                else:
                    slice_.status = {
                        "budget_exhausted": "skipped_budget",
                        "cancelled": "pending",
                    }.get(node.status, "failed")
                slice_.duration_ms = node.duration_ms
                await active_board.add_slice(slice_)
                if not is_isolated_board:
                    await self._event("slice_update", name, **slice_.model_dump())

    async def _pool(self, items: Iterable, work: Callable[..., Awaitable[None]]):
        queue = iter(items)

        async def bounded(first):
            async with self.slots:
                for item in chain((first,), queue):
                    if (
                        self.cancel.is_set()
                        or self.budget_limited
                        or self.gateway.fatal_error is not None
                    ):
                        return
                    await work(item)

        try:
            async with asyncio.TaskGroup() as group:
                for item in islice(queue, self.config.max_concurrency):
                    group.create_task(bounded(item))
        except ExceptionGroup:
            # TaskGroup has cancelled and joined the siblings. Report the first provider failure.
            if self.gateway.fatal_error is not None:
                raise self.gateway.fatal_error from None
            raise

    async def _packet(self, items, *, max_inline_chars: int = 0):
        """Keep large assignments accessible through the existing paginated artifact tool."""
        if max_inline_chars > 0:
            compact = json.dumps(items, ensure_ascii=False, separators=(",", ":"))
            if len(compact) <= max_inline_chars:
                return items
        saved = await self.board.artifacts.store_output(
            json.dumps(items, ensure_ascii=False, indent=2)
        )
        if saved.artifact_id:
            return {
                "artifact_id": saved.artifact_id,
                "total_lines": saved.total_lines,
                "preview": saved.preview,
            }
        return items

    async def _build_hunter_task(
        self,
        snapshot: dict,
        slice_: AuditSlice,
        *,
        board_override: AuditBlackboard | None = None,
        perspective_hint: str | None = None,
    ) -> tuple[dict, int, int]:
        is_quick = self.config.audit_profile == "quick"
        target_board = board_override if board_override is not None else self.board
        digest = await target_board.render_prompt_digest(relevant_files=slice_.target_files)
        signals = [snapshot["signals"][s] for s in slice_.signal_ids if s in snapshot["signals"]]
        task = {
            "blackboard_digest": digest,
            "slice": slice_.model_dump(
                include={"slice_id", "slice_type", "title", "priority", "target_files"}
            ),
            "entry_points": await self._packet(slice_.entry_points),
            "signals": await self._packet(signals),
        }
        if len(slice_.target_files) >= 5 or any(
            str(ep).startswith("Focus (") for ep in slice_.entry_points
        ):
            task["coalesced_coverage_instruction"] = (
                "This coalesced slice covers multiple files and Architect focus hypotheses. "
                "Systematically inspect EVERY file in slice.target_files and evaluate EVERY "
                "'Focus (...)' item in entry_points (including medium-severity "
                "redirect/parser-differential/validation bypasses and frontend/API helpers) "
                "before calling slice_complete."
            )
        if perspective_hint:
            task["ensemble_perspective"] = perspective_hint
        if self.shared_context_prefix:
            task["shared_context_prefix"] = self.shared_context_prefix
        if self.recon_model:
            recon_context = format_recon_prompt_context(
                self.recon_model,
                target_files=slice_.target_files,
                max_chars=2000,
            )
            if recon_context:
                task["recon_context"] = recon_context
        prefetch = build_slice_prefetch_packet(
            slice_,
            self.call_supergraph,
            self.call_chains,
            self.compositional_summaries,
            signals=signals,
            recon_model=self.recon_model,
            framework_truth=getattr(self, "framework_truth", None),
            route_matrix=_orch_attr("_extract_recon_routes", _extract_recon_routes)(self.recon_model),
            repo_root=getattr(self, "root", None),
        )
        matched_cpg_flows = self._match_hybrid_joern_flows_for_slice(slice_)
        if matched_cpg_flows:
            prefetch = (
                dict(prefetch)
                if prefetch
                else {
                    "call_chain_packets": [],
                    "compositional_summaries": {},
                    "signal_hints": [],
                }
            )
            prefetch["cpg_taint_flows"] = matched_cpg_flows
        if prefetch:
            task["prefetch_packet"] = prefetch
        if self.config.target_vulnerabilities:
            task["target_vulnerabilities"] = self.config.target_vulnerabilities
        if self.config.output_language:
            task["output_language"] = self.config.output_language
        if template_meta := self._prompt_template_meta():
            task["prompt_template"] = template_meta
        if self.steering_directives:
            task["steering_directives"] = list(self.steering_directives)
        slice_targets = set(slice_.target_files)
        n_files = len(slice_.target_files)
        n_signals = len(slice_.signal_ids)
        n_chains = sum(1 for c in self.call_chains if slice_targets.intersection(c.files))
        has_multihop = any(
            c.hop_count >= 3 and slice_targets.intersection(c.files) for c in self.call_chains
        )
        adaptive_bump = min(4, max(0, n_files - 3) // 2 + n_chains // 2)
        if self.config.max_hunter_iterations is not None:
            iterations = self.config.max_hunter_iterations
            ext_iterations = 0
        elif is_quick:
            iterations = 4
            ext_iterations = 0
        elif self.config.audit_profile == "standard":
            base = (
                14
                if (slice_.slice_type == "call_chain" or (has_multihop and n_signals >= 3))
                else 10
            )
            iterations = min(18, base + adaptive_bump)
            ext_iterations = 6 if (slice_.slice_type == "call_chain" or has_multihop) else 0
        else:
            base = (
                18
                if (slice_.slice_type == "call_chain" or (has_multihop and n_signals >= 3))
                else 15
            )
            iterations = min(22, base + adaptive_bump)
            ext_iterations = 6 if (slice_.slice_type == "call_chain" or has_multihop) else 0
        return task, iterations, ext_iterations

    def _resolve_hunter_prompt(self, slice_type: str, base_prompt: str):
        resolved = self.external_pack.resolve_prompt(f"hunter.{slice_type}", base_prompt)
        if not resolved.is_external and slice_type not in _STANDARD_EXTERNAL_HUNTER_ROLES:
            # Inherit a configured standard hunter override when a Wave 14A/14B role key is
            # omitted from the pack so prompt application and checkpoint redaction stay consistent.
            for fallback_type in _STANDARD_EXTERNAL_HUNTER_ROLES:
                fallback = self.external_pack.resolve_prompt(f"hunter.{fallback_type}", base_prompt)
                if fallback.is_external:
                    return fallback
        return resolved

    async def _init_slice_semantic_cache(self) -> tuple[Any | None, bool, bool]:
        """Lazily open SliceSemanticCache when enabled; returns (cache, enabled, owned)."""
        injected = getattr(self, "_slice_semantic_cache", None)
        cache_path, enabled = _resolve_slice_semantic_cache_path()
        if not enabled:
            self._record_slice_semantic_cache_stats(None, enabled=False)
            return None, False, False
        if injected is not None:
            self._record_slice_semantic_cache_stats(injected, enabled=True)
            return injected, True, False
        try:
            from ...slice_semantic_cache import SliceSemanticCache
        except ImportError:
            self._record_slice_semantic_cache_stats(None, enabled=False)
            return None, False, False
        try:
            cache = await asyncio.to_thread(SliceSemanticCache, db_path=cache_path)
        except Exception as exc:
            await self._warn(f"SliceSemanticCache unavailable; continuing without cache. {exc}")
            self._record_slice_semantic_cache_stats(None, enabled=False)
            return None, False, False
        self._record_slice_semantic_cache_stats(cache, enabled=True)
        return cache, True, True

    def _record_slice_semantic_cache_stats(
        self,
        cache: Any | None,
        *,
        enabled: bool,
    ) -> dict[str, Any]:
        if cache is None or not enabled:
            stats: dict[str, Any] = {
                "hits": 0,
                "misses": 0,
                "hit_ratio": 0.0,
                "enabled": False,
            }
        else:
            raw = cache.stats()
            stats = {
                "hits": int(raw.get("hits", 0)),
                "misses": int(raw.get("misses", 0)),
                "hit_ratio": float(raw.get("hit_ratio", 0.0)),
                "enabled": True,
            }
        self.repo_stats["slice_semantic_cache"] = stats
        return stats

    def _build_slice_semantic_key(
        self,
        slice_: AuditSlice,
        snapshot: Mapping[str, Any],
        *,
        model_id: str,
        prompt_digest: str,
    ) -> str | None:
        root_dir = getattr(self, "root", None)
        if root_dir is None or not slice_.target_files:
            return None
        try:
            from ...slice_semantic_cache import compute_slice_semantic_key
        except ImportError:
            return None
        resolved_root = Path(root_dir).resolve()
        file_texts: dict[str, str] = {}
        for raw_rel in slice_.target_files:
            norm = str(raw_rel or "").replace("\\", "/").lstrip("./")
            if not norm or norm.startswith("/") or ".." in PurePosixPath(norm).parts:
                continue
            cand = resolved_root / norm
            try:
                if cand.is_symlink():
                    continue
                resolved = cand.resolve(strict=True)
                if not resolved.is_relative_to(resolved_root) or not resolved.is_file():
                    continue
                if resolved.stat().st_size > _MAX_SEMANTIC_CACHE_FILE_BYTES:
                    continue
                file_texts[norm] = resolved.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
        if not file_texts:
            return None
        signals_map = snapshot.get("signals") if isinstance(snapshot, Mapping) else None
        rule_tokens: list[str] = []
        if isinstance(signals_map, Mapping):
            for sid in slice_.signal_ids or ():
                sig = signals_map.get(sid)
                if isinstance(sig, Mapping):
                    rule_tokens.append(
                        f"{sig.get('rule_id') or ''}:{sig.get('cwe_id') or ''}:{sig.get('severity') or ''}"
                    )
        ruleset_digest = (
            hashlib.sha256("\n".join(sorted(rule_tokens)).encode("utf-8")).hexdigest()[:16]
            if rule_tokens
            else ""
        )
        summaries = getattr(self, "compositional_summaries", None)
        callee_parts: list[str] = []
        if isinstance(summaries, Mapping):
            target_set = set(file_texts)
            for rec in summaries.values():
                rec_file = str(getattr(rec, "file_path", "") or "").replace("\\", "/").lstrip("./")
                if rec_file in target_set:
                    callee_parts.append(
                        f"{getattr(rec, 'symbol_key', '')}:{getattr(rec, 'callee_summary_sha256', '')}"
                    )
        callee_signatures = "\n".join(sorted(callee_parts))
        project_scope = str(getattr(self.config, "project_id", None) or resolved_root)
        return compute_slice_semantic_key(
            slice_.target_files,
            file_texts,
            callee_signatures=callee_signatures,
            ruleset_digest=ruleset_digest,
            model_id=model_id,
            prompt_digest=prompt_digest,
            project_scope=project_scope,
        )

    async def _try_reuse_slice_from_semantic_cache(
        self,
        cache: Any,
        cache_key: str,
        slice_: AuditSlice,
    ) -> bool:
        try:
            cached = await asyncio.to_thread(cache.get, cache_key)
        except Exception as exc:
            await self._warn(f"SliceSemanticCache read skipped for {slice_.slice_id}: {exc}")
            self._record_slice_semantic_cache_stats(cache, enabled=True)
            return False
        self._record_slice_semantic_cache_stats(cache, enabled=True)
        if cached is None:
            return False
        validated: list[CandidateFinding] = []
        for raw_item in cached:
            if not isinstance(raw_item, Mapping):
                return False
            cand_dict = dict(raw_item)
            cand_dict["slice_id"] = slice_.slice_id
            cand_dict.setdefault("author_agent_id", "slice-semantic-cache")
            art = (
                dict(cand_dict.get("verification_artifact"))
                if isinstance(cand_dict.get("verification_artifact"), Mapping)
                else {}
            )
            art["slice_semantic_cache_hit"] = True
            cand_dict["verification_artifact"] = art
            try:
                validated.append(CandidateFinding.model_validate(cand_dict))
            except Exception:
                return False
        restored = 0
        for cand in validated:
            if await _add_reused_finding(self.board, cand, slice_.slice_id) is not None:
                restored += 1
        slice_.status = "completed"
        slice_.assigned_agent_id = "slice-semantic-cache"
        slice_.findings_count = restored
        slice_.duration_ms = 0
        await self.board.add_slice(slice_)
        await self._event(
            "slice_update",
            slice_.title,
            **slice_.model_dump(),
            semantic_cache_hit=True,
        )
        if self.coverage_ledger is not None:
            for rel_path in slice_.target_files:
                self.coverage_ledger.mark_analyzed(rel_path)
        return True

    async def _store_slice_to_semantic_cache(
        self,
        cache: Any,
        cache_key: str,
        slice_: AuditSlice,
    ) -> None:
        if (
            slice_.status != "completed"
            or self.cancel.is_set()
            or self.budget_limited
        ):
            return
        try:
            live = await self.board.to_snapshot()
            slice_findings = [
                dict(f)
                for f in (live.get("findings") or {}).values()
                if isinstance(f, Mapping) and f.get("slice_id") == slice_.slice_id
            ]
            await asyncio.to_thread(
                cache.put,
                cache_key,
                slice_findings,
                metadata={"slice_type": slice_.slice_type},
            )
            self._record_slice_semantic_cache_stats(cache, enabled=True)
        except Exception as exc:
            await self._warn(f"SliceSemanticCache write skipped for {slice_.slice_id}: {exc}")

    async def _hunters(self, *, streaming: bool | None = None):
        snapshot = await self.board.to_snapshot()
        is_quick = self.config.audit_profile == "quick"
        streaming = self._streaming_active if streaming is None else streaming
        self._streaming_active = streaming
        semantic_cache, semantic_cache_enabled, owns_semantic_cache = (
            await self._init_slice_semantic_cache()
        )

        critic_queue: asyncio.Queue[list[dict] | None] = asyncio.Queue()
        verifier_queue: asyncio.Queue[dict | None] = asyncio.Queue()
        queued_critic: set[str] = set()
        queued_verifier: set[str] = set()
        tests_cache: list[PurePosixPath] = (
            [PurePosixPath(p) for p in self.index.file_paths() if TEST_PATH.search(p)]
            if streaming and self.config.enable_verifier
            else []
        )
        candidate_tests: dict[str, list[str]] = {}
        stream_workers = max(1, min(self.config.max_concurrency, 2)) if streaming else 0
        critic_tasks: list[asyncio.Task] = []
        verifier_tasks: list[asyncio.Task] = []

        async def _enqueue_ready_findings(slice_id: str | None = None):
            live = await self.board.to_snapshot()
            ready = [
                live["findings"][fid]
                for fid in sorted(live["findings"])
                if live["findings"][fid]["hard_gate_passed"]
                and live["findings"][fid]["critic_verdict"] is None
                and fid not in queued_critic
                and (slice_id is None or live["findings"][fid].get("slice_id") == slice_id)
            ]
            if not ready:
                return
            for batch in group_findings_for_critic(
                ready,
                dual_critic_high_severity=bool(
                    getattr(self.config, "dual_critic_high_severity", False)
                ),
                max_batch_size=6,
                audit_domain=self.audit_domain,
                batch_across_slices=self._is_small_security_repo(),
            ):
                if not batch:
                    continue
                for f in batch:
                    queued_critic.add(f["finding_id"])
                await critic_queue.put(batch)

        async def _critic_worker():
            while True:
                batch = await critic_queue.get()
                try:
                    if batch is None:
                        return
                    if (
                        self.cancel.is_set()
                        or self.budget_limited
                        or self.gateway.fatal_error is not None
                    ):
                        continue
                    lock_key = str(batch[0].get("slice_id") or batch[0].get("file_path") or "")
                    lock = self._streaming_critic_locks.setdefault(lock_key, asyncio.Lock())
                    async with lock, self.slots:
                        try:
                            if len(batch) > 1:
                                reviewed = await self._review_critic_batch(
                                    batch, candidate_tests=candidate_tests
                                )
                            else:
                                one = await self._review_one(
                                    batch[0], verify=False, candidate_tests=candidate_tests
                                )
                                reviewed = [one] if one is not None else []
                        finally:
                            await self._save_orchestrator_checkpoint("review", "critic_batch")
                    if not self.config.enable_verifier:
                        continue
                    fast_pathed = False
                    for updated in reviewed:
                        fid = updated["finding_id"]
                        if (
                            updated.get("critic_verdict") in {"accepted", "downgraded"}
                            and not _orch_attr("_is_verification_complete", _is_verification_complete)(updated)
                            and fid not in queued_verifier
                        ):
                            if _orch_attr("_should_fast_path_verifier", _should_fast_path_verifier)(
                                updated, audit_domain=self.audit_domain
                            ):
                                if await self._apply_low_info_static_fast_path(fid) is not None:
                                    fast_pathed = True
                            else:
                                f_path = updated.get("file_path") or ""
                                if f_path not in candidate_tests:
                                    candidate_tests[f_path] = _orch_attr("_candidate_test_files", _candidate_test_files)(
                                        f_path, tests_cache
                                    )
                                queued_verifier.add(fid)
                                await verifier_queue.put(updated)
                    if fast_pathed:
                        await self._save_orchestrator_checkpoint("review", "verify_finding")
                finally:
                    critic_queue.task_done()

        async def _verifier_worker():
            while True:
                item = await verifier_queue.get()
                try:
                    if item is None:
                        return
                    if (
                        self.cancel.is_set()
                        or self.budget_limited
                        or self.gateway.fatal_error is not None
                    ):
                        continue
                    async with self.slots:
                        await self._ensure_verification_sandbox()
                        try:
                            await self._review_one(
                                item, verify=True, candidate_tests=candidate_tests
                            )
                        finally:
                            await self._save_orchestrator_checkpoint("review", "verify_finding")
                finally:
                    verifier_queue.task_done()

        total_indexed = int(
            (getattr(self, "repo_stats", None) or {}).get("indexed_files")
            or (getattr(self, "repo_stats", None) or {}).get("total_files")
            or 0
        )
        funnel_stats: dict[str, int] = {
            "screen_fast": 0,
            "deep_audit": 0,
            "escalated": 0,
            "total_indexed_files": total_indexed,
            "large_repo_threshold": 100,
        }

        async def hunt(item):
            parent, slice_ = item
            if await self._try_reuse_slice_from_memory(slice_):
                return
            task, hunter_iters, ext_iters = await self._build_hunter_task(snapshot, slice_)
            cur_domain = getattr(self, "audit_domain", "security")
            base_prompt = (
                QUICK_REVIEW_SYSTEM_PROMPT
                if is_quick and cur_domain == "security"
                else select_hunter_prompt(cur_domain, slice_.slice_type)
            )
            resolved = self._resolve_hunter_prompt(slice_.slice_type, base_prompt)
            slice_targets = set(slice_.target_files)
            hop_count = max(
                (c.hop_count for c in self.call_chains if slice_targets.intersection(c.files)),
                default=0,
            )
            tier_llms = getattr(self, "_tier_llms", None)
            fast_llm = (
                tier_llms.get("hunter_fast")
                if isinstance(tier_llms, Mapping)
                else None
            )
            default_hunter_gw = self._gateway_for_adaptive_role(
                ModelRole.HUNTER,
                slice_priority="P0" if fast_llm is not None else slice_.priority,
                slice_type=slice_.slice_type,
                hop_count=hop_count,
            )
            fast_hunter_gw = (
                None
                if fast_llm is None
                else default_hunter_gw
                if fast_llm is default_hunter_gw.for_role(ModelRole.HUNTER)
                else AuditGateway(
                    fast_llm,
                    self.budget,
                    role_overrides={ModelRole.HUNTER: fast_llm},
                    cancel_event=self.cancel,
                )
            )
            signals_map = snapshot.get("signals") if isinstance(snapshot, Mapping) else None
            slice_signals = [
                signals_map[sid]
                for sid in (slice_.signal_ids or ())
                if isinstance(signals_map, Mapping) and sid in signals_map
            ]
            slice_view = {
                "priority": slice_.priority,
                "slice_type": slice_.slice_type,
                "status": slice_.status,
                "signal_ids": list(slice_.signal_ids or ()),
                "signals": slice_signals,
            }
            funnel_stage = select_funnel_stage(
                slice_view,
                total_indexed_files=total_indexed,
                has_fast_model=fast_hunter_gw is not None,
            )
            funnel_stats[funnel_stage] += 1
            self.repo_stats["funnel_telemetry"] = dict(funnel_stats)
            if funnel_stage == "screen_fast" and fast_hunter_gw is not None:
                selected_tier, hunter_gateway = "fast", fast_hunter_gw
                task["funnel_stage"] = "screen_fast"
            else:
                selected_tier, hunter_gateway = select_hunter_tier(
                    slice_view,
                    role_models=getattr(self.config, "role_models", None),
                    default_gateway=default_hunter_gw,
                    fast_gateway=fast_hunter_gw,
                )
                if total_indexed >= 100:
                    task["funnel_stage"] = "deep_audit"
            tier_map = getattr(self, "_slice_tier_by_id", None)
            if isinstance(tier_map, dict):
                tier_map[slice_.slice_id] = selected_tier
            tracker = getattr(self, "_kv_cache_tracker", None)
            if tracker is not None:
                tracker.record_slice_tier(selected_tier)
                self.repo_stats["kv_cache_telemetry"] = tracker.to_dict()
            resume_ckpt = self.slice_checkpoints.get(slice_.slice_id)
            sem_key: str | None = None
            if (
                semantic_cache is not None
                and semantic_cache_enabled
                and resume_ckpt is None
                and not getattr(self.config, "force_full_reaudit", False)
            ):
                prompt_digest = hashlib.sha256(
                    resolved.content.encode("utf-8", errors="replace")
                ).hexdigest()[:16]
                model_id = _extract_model_id(hunter_gateway)
                sem_key = await asyncio.to_thread(
                    self._build_slice_semantic_key,
                    slice_,
                    snapshot,
                    model_id=model_id,
                    prompt_digest=prompt_digest,
                )
                if sem_key is not None and await self._try_reuse_slice_from_semantic_cache(
                    semantic_cache, sem_key, slice_
                ):
                    await self._record_slice_to_memory(slice_)
                    return
            await self._agent(
                ModelRole.HUNTER,
                slice_.title,
                self._localize_prompt(resolved.content),
                task,
                parent=parent,
                slice_=slice_,
                iterations=hunter_iters,
                max_extension_iterations=ext_iters,
                resume_checkpoint=resume_ckpt,
                is_external_prompt=resolved.is_external,
                gateway_override=hunter_gateway,
            )
            if (
                funnel_stage == "screen_fast"
                and slice_.findings_count > 0
                and default_hunter_gw is not fast_hunter_gw
                and not self.cancel.is_set()
                and not self.budget_limited
            ):
                prior_completed = slice_.status == "completed"
                prior_findings_count = slice_.findings_count
                prior_assigned_agent_id = slice_.assigned_agent_id
                funnel_stats["escalated"] += 1
                self.repo_stats["funnel_telemetry"] = dict(funnel_stats)
                task["funnel_stage"] = "deep_audit"
                if isinstance(tier_map, dict):
                    tier_map[slice_.slice_id] = "deep"
                try:
                    await self._agent(
                        ModelRole.HUNTER,
                        f"{slice_.title} (deep escalation)",
                        self._localize_prompt(resolved.content),
                        task,
                        parent=parent,
                        slice_=slice_,
                        iterations=hunter_iters,
                        max_extension_iterations=ext_iters,
                        resume_checkpoint=None,
                        is_external_prompt=resolved.is_external,
                        gateway_override=default_hunter_gw,
                    )
                finally:
                    if prior_completed and slice_.status != "completed":
                        esc_snapshot = await self.board.to_snapshot()
                        board_count = sum(
                            1
                            for f in esc_snapshot["findings"].values()
                            if f.get("slice_id") == slice_.slice_id
                        )
                        slice_.status = "completed"
                        slice_.assigned_agent_id = prior_assigned_agent_id
                        slice_.findings_count = max(prior_findings_count, board_count)
                        await self.board.add_slice(slice_)
                        await self._event("slice_update", slice_.title, **slice_.model_dump())
            if semantic_cache is not None and sem_key is not None:
                await self._store_slice_to_semantic_cache(semantic_cache, sem_key, slice_)
            if slice_.status == "completed" and self.coverage_ledger is not None:
                for rel_path in slice_.target_files:
                    self.coverage_ledger.mark_analyzed(rel_path)
            await self._record_slice_to_memory(slice_)

        async def hunt_group(assignments):
            completed = 0

            async def hunt_and_save(item):
                nonlocal completed
                try:
                    await hunt(item)
                    if streaming and item[1].status == "completed":
                        await _enqueue_ready_findings(item[1].slice_id)
                finally:
                    completed += 1
                    if (
                        not self.on_checkpoint
                        or item[1].status != "completed"
                        or len(self.warnings) != self._checkpoint_warning_count
                        or completed in (1, len(assignments))
                        or completed % _FULL_SLICE_INTERVAL == 0
                    ):
                        await self._save_orchestrator_checkpoint(
                            "slice", f"slice:{item[1].slice_id}"
                        )
                    else:
                        await self._save_slice_state(item[1])

            await self._pool(assignments, hunt_and_save)

        if streaming:
            critic_tasks = [asyncio.create_task(_critic_worker()) for _ in range(stream_workers)]
            if self.config.enable_verifier:
                verifier_tasks = [
                    asyncio.create_task(_verifier_worker()) for _ in range(stream_workers)
                ]
        try:
            pending_slices = [s for s in self.slices if s.status == "pending"]
            baseline_by_slice = getattr(self, "_baseline_findings_by_slice", None)
            if baseline_by_slice is None and isinstance(self.repo_stats, Mapping):
                baseline_by_slice = self.repo_stats.get("baseline_findings_by_slice")
            cone_info = (
                self.repo_stats.get("impact_cone")
                if isinstance(self.repo_stats, Mapping)
                else None
            )
            impacted_files_raw = None
            if isinstance(cone_info, Mapping):
                impacted_files_raw = cone_info.get("impacted_files") or cone_info.get(
                    "changed_files"
                )
            elif getattr(self, "_diff_scope", None) is not None:
                impacted_files_raw = getattr(self._diff_scope, "changed_files", None)

            if (
                pending_slices
                and not getattr(self.config, "force_full_reaudit", False)
                and self.config.audit_profile != "ensemble"
                and isinstance(baseline_by_slice, Mapping)
                and impacted_files_raw is not None
            ):
                try:
                    from ...incremental_audit import partition_incremental_slices

                    impacted_list, reusable_list, inherited_raw = partition_incremental_slices(
                        pending_slices,
                        impacted_files_raw,
                        baseline_by_slice,
                    )
                    by_slice_inherited: dict[str, list[dict[str, Any]]] = defaultdict(list)
                    for raw_item in inherited_raw:
                        sid = str(
                            raw_item.get("inherited_from_slice_id")
                            or raw_item.get("slice_id")
                            or ""
                        )
                        by_slice_inherited[sid].append(raw_item)
                    inherited_total = 0
                    reused_ok: list[AuditSlice] = []
                    for r_slice in reusable_list:
                        validated_cands: list[CandidateFinding] = []
                        failed_validation = False
                        for raw_item in by_slice_inherited.get(r_slice.slice_id, ()):
                            cand_dict = dict(raw_item)
                            inherited_task = cand_dict.pop("inherited_from_task_id", None)
                            cand_dict.pop("inherited_from_slice_id", None)
                            cand_dict["slice_id"] = r_slice.slice_id
                            cand_dict.setdefault("author_agent_id", "incremental-baseline")
                            if inherited_task:
                                art = (
                                    dict(cand_dict.get("verification_artifact"))
                                    if isinstance(cand_dict.get("verification_artifact"), Mapping)
                                    else {}
                                )
                                art["inherited_from_task_id"] = str(inherited_task)
                                cand_dict["verification_artifact"] = art
                            try:
                                validated_cands.append(CandidateFinding.model_validate(cand_dict))
                            except Exception:
                                failed_validation = True
                                break
                        if failed_validation:
                            impacted_list.append(r_slice)
                            continue
                        restored_count = 0
                        for cand in validated_cands:
                            if await _add_reused_finding(self.board, cand, r_slice.slice_id) is not None:
                                restored_count += 1
                        r_slice.status = "completed"
                        r_slice.assigned_agent_id = "incremental-baseline"
                        r_slice.findings_count = restored_count
                        r_slice.duration_ms = 0
                        await self.board.add_slice(r_slice)
                        await self._event(
                            "slice_update",
                            r_slice.title,
                            **r_slice.model_dump(),
                            incremental_reused=True,
                        )
                        if self.coverage_ledger is not None:
                            for rel_path in r_slice.target_files:
                                self.coverage_ledger.mark_analyzed(rel_path)
                        inherited_total += restored_count
                        reused_ok.append(r_slice)
                    self.repo_stats["incremental_summary"] = {
                        "impacted_slices": len(impacted_list),
                        "reusable_slices": len(reused_ok),
                        "inherited_findings": inherited_total,
                        "impacted_files_count": len(list(impacted_files_raw)),
                    }
                    pending_slices = impacted_list
                except Exception as exc:
                    await self._warn(f"Incremental slice inheritance skipped: {exc}")

            await hunt_group([("orchestrator", s) for s in pending_slices if s.status == "pending"])
            if self.config.audit_profile == "deep":
                snapshot = await self.board.to_snapshot()
                variants = await asyncio.to_thread(self.slicer.variants, snapshot, self.slices)
                for _, item in variants:
                    await self.board.add_slice(item)
                await hunt_group([(p, s) for p, s in variants if s.status == "pending"])
            if streaming:
                await _enqueue_ready_findings()
                if critic_tasks:
                    self.phase = "critic"
                    await self._event("progress", "critic")
                    if self.on_state_sync:
                        await self._sync()
                for _ in critic_tasks:
                    await critic_queue.put(None)
                await asyncio.gather(*critic_tasks)
                critic_tasks = []
                if verifier_tasks:
                    self.phase = "verification"
                    await self._event("progress", "verification")
                for _ in verifier_tasks:
                    await verifier_queue.put(None)
                await asyncio.gather(*verifier_tasks)
                verifier_tasks = []
        finally:
            if semantic_cache is not None and semantic_cache_enabled:
                self._record_slice_semantic_cache_stats(semantic_cache, enabled=True)
                if owns_semantic_cache:
                    try:
                        await asyncio.to_thread(semantic_cache.close)
                    except Exception:
                        pass
            for t in [*critic_tasks, *verifier_tasks]:
                t.cancel()
            if critic_tasks or verifier_tasks:
                await asyncio.gather(*critic_tasks, *verifier_tasks, return_exceptions=True)
            self._streaming_active = False
            if streaming and self._owns_sandbox and not self.taint_ready:
                await self._release_owned_sandbox()
            elif streaming:
                await self._stop_shared_live_app()

    async def _run_ensemble_hunters(self) -> None:
        """Run 3–5 strictly memory-isolated Hunter passes, then merge before Critic/Verifier."""
        ens_state = self._ensemble_state if isinstance(self._ensemble_state, dict) else {}
        if ens_state.get("merged"):
            return
        completed_map: dict[str, dict[str, Any]] = dict(ens_state.get("completed_passes") or {})
        self._ensemble_state = {"completed_passes": completed_map, "merged": False}

        base_snapshot = await self.board.to_snapshot()
        # Guarantee zero cross-pass finding leakage in the frozen pass baseline snapshot.
        base_snapshot["findings"] = {}
        base_slices = [s.model_copy(deep=True) for s in self.slices]

        pass_entries = list(self.config.ensemble_pass_llms or ())
        if not pass_entries:
            pass_entries = build_ensemble_pass_llms(
                self.gateway.llm_service,
                self.config.ensemble_config,
                role_models=self.config.role_models,
                base_temperature=self.config.audit_temperature,
                output_language=self.config.output_language,
            )
        execution_mode = str(
            (self.config.ensemble_config or {}).get("execution_mode") or "sequential"
        ).strip().lower()
        if execution_mode not in {"sequential", "parallel"}:
            execution_mode = "sequential"

        total_passes = len(pass_entries)
        lock = asyncio.Lock()

        async def _run_single_pass(entry: dict[str, Any]) -> None:
            p_idx = int(entry["pass_index"])
            p_key = str(p_idx)
            prior_rec = completed_map.get(p_key)
            if isinstance(prior_rec, dict) and prior_rec.get("status") == "completed":
                return
            p_label = str(entry.get("label") or entry.get("model") or f"pass-{p_idx}")
            p_provider = str(entry.get("provider") or "default")
            p_model = str(entry.get("model") or "default")
            p_temp = float(entry.get("temperature") or 0.0)
            p_hint = str(entry.get("perspective_hint") or "")
            p_llm = entry.get("llm_service") or self.gateway.llm_service

            await self._event(
                "progress",
                f"Ensemble Pass {p_idx}/{total_passes} · {p_label}",
                pass_index=p_idx,
                total_passes=total_passes,
                model=p_model,
                provider=p_provider,
                temperature=p_temp,
            )

            pass_board = await AuditBlackboard.from_snapshot(
                deepcopy(base_snapshot), self.task_dir
            )
            pass_board.artifacts = self.board.artifacts
            pass_memo = ToolResultMemo()
            pass_gateway = AuditGateway(p_llm, self.budget, cancel_event=self.cancel)
            pass_slices = order_slices_for_pass(base_slices, p_idx)
            for s in pass_slices:
                await pass_board.add_slice(s)

            started = _orch_attr("monotonic", monotonic)()
            pass_agent_prefix = f"hunter-p{p_idx}-"
            pass_slice_statuses: dict[str, str] = {}

            async def _hunt_pass_slice(item: tuple[str, AuditSlice]) -> None:
                parent, slice_ = item
                if self.cancel.is_set() or self.budget_limited:
                    return
                task, hunter_iters, ext_iters = await self._build_hunter_task(
                    base_snapshot,
                    slice_,
                    board_override=pass_board,
                    perspective_hint=p_hint,
                )
                resolved = self._resolve_hunter_prompt(
                    slice_.slice_type,
                    select_hunter_prompt(
                        getattr(self, "audit_domain", "security"), slice_.slice_type
                    ),
                )
                await self._agent(
                    ModelRole.HUNTER,
                    f"[P{p_idx}/{total_passes} · {p_label}] {slice_.title}",
                    self._localize_prompt(resolved.content),
                    task,
                    parent=parent,
                    slice_=slice_,
                    iterations=hunter_iters,
                    max_extension_iterations=ext_iters,
                    is_external_prompt=resolved.is_external,
                    gateway_override=pass_gateway,
                    board_override=pass_board,
                    temperature_override=p_temp,
                    tool_memo_override=pass_memo,
                    agent_id_prefix=f"hunter-p{p_idx}",
                    track_slice_checkpoint=False,
                )
                pass_slice_statuses[slice_.slice_id] = slice_.status

            await self._pool([("orchestrator", s) for s in pass_slices], _hunt_pass_slice)
            if not self.cancel.is_set() and not self.budget_limited:
                pass_snap = await pass_board.to_snapshot()
                variants = await asyncio.to_thread(
                    self.slicer.variants, pass_snap, pass_slices
                )
                for _, v_slice in variants:
                    await pass_board.add_slice(v_slice)
                if variants:
                    await self._pool(
                        [(parent, s) for parent, s in variants if s.status == "pending"],
                        _hunt_pass_slice,
                    )

            pass_snap = await pass_board.to_snapshot()
            raw_findings = list((pass_snap.get("findings") or {}).values())
            slices_completed = sum(1 for st in pass_slice_statuses.values() if st == "completed")
            pass_failed = any(
                st not in {"completed", "skipped_budget", "cancelled"}
                for st in pass_slice_statuses.values()
            )
            if pass_failed:
                async with lock:
                    self.partial = True
            pass_status = (
                "cancelled"
                if self.cancel.is_set()
                else "budget_exhausted"
                if self.budget_limited
                else "partial"
                if pass_failed
                else "completed"
            )
            duration_ms = round((_orch_attr("monotonic", monotonic)() - started) * 1000)
            tokens_used = sum(
                self.budget.usage_for(aid).total_tokens
                for aid in list(self.nodes)
                if aid.startswith(pass_agent_prefix)
            )
            merged_raw_findings = raw_findings
            if (
                not merged_raw_findings
                and isinstance(prior_rec, dict)
                and isinstance(prior_rec.get("findings"), list)
                and pass_status != "completed"
            ):
                merged_raw_findings = list(prior_rec["findings"])
            record = {
                "pass_index": p_idx,
                "model_label": p_label,
                "provider": p_provider,
                "model": p_model,
                "temperature": p_temp,
                "status": pass_status,
                "slices_completed": slices_completed,
                "duration_ms": duration_ms,
                "tokens_used": tokens_used,
                "raw_findings_count": len(merged_raw_findings),
                "slice_statuses": pass_slice_statuses,
                "findings": merged_raw_findings,
            }
            async with lock:
                if pass_status == "completed" or merged_raw_findings:
                    completed_map[p_key] = record
                self._ensemble_state = {"completed_passes": completed_map, "merged": False}
                self.repo_stats["ensemble_summary"] = {
                    "pass_count": total_passes,
                    "completed_passes": sum(
                        1 for rec in completed_map.values() if rec.get("status") == "completed"
                    ),
                    "execution_mode": execution_mode,
                    "passes": [
                        {
                            "pass_index": rec["pass_index"],
                            "label": rec["model_label"],
                            "provider": rec["provider"],
                            "model": rec["model"],
                            "temperature": rec["temperature"],
                            "status": rec["status"],
                            "slices_completed": rec["slices_completed"],
                            "raw_findings": rec["raw_findings_count"],
                            "duration_ms": rec["duration_ms"],
                            "tokens_used": rec["tokens_used"],
                        }
                        for rec in sorted(completed_map.values(), key=lambda r: r["pass_index"])
                    ],
                }
                if self.on_checkpoint and not self.cancel.is_set():
                    await self._save_orchestrator_checkpoint("phase", f"ensemble_pass_{p_idx}")

        if execution_mode == "parallel" and total_passes > 1:
            pass_tasks = [asyncio.create_task(_run_single_pass(entry)) for entry in pass_entries]
            try:
                await asyncio.gather(*pass_tasks)
            except BaseException:
                for task in pass_tasks:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*pass_tasks, return_exceptions=True)
                raise
        else:
            for entry in pass_entries:
                if self.cancel.is_set() or self.budget_limited:
                    break
                await _run_single_pass(entry)

        if self.cancel.is_set():
            self.status = "cancelled"
            return

        # Strict barrier: merge ALL completed passes into the main blackboard only AFTER hunting finishes.
        outcomes: list[EnsemblePassOutcome] = []
        for rec in sorted(completed_map.values(), key=lambda r: int(r["pass_index"])):
            parsed_findings: list[CandidateFinding] = []
            for raw in rec.get("findings") or ():
                try:
                    parsed_findings.append(CandidateFinding.model_validate(raw))
                except Exception:
                    continue
            outcomes.append(
                EnsemblePassOutcome(
                    pass_index=int(rec["pass_index"]),
                    model_label=str(rec["model_label"]),
                    provider=str(rec["provider"]),
                    model=str(rec["model"]),
                    temperature=float(rec["temperature"]),
                    status=str(rec["status"]),
                    slices_completed=int(rec["slices_completed"]),
                    duration_ms=int(rec["duration_ms"]),
                    tokens_used=int(rec["tokens_used"]),
                    findings=parsed_findings,
                    raw_findings_count=int(rec.get("raw_findings_count") or len(parsed_findings)),
                )
            )

        merged_findings, ensemble_summary = merge_ensemble_pass_findings(
            outcomes,
            total_passes=total_passes,
            execution_mode=execution_mode,
        )
        findings_per_slice: dict[str, int] = defaultdict(int)
        for cand in merged_findings:
            stored = await self.board.add_finding(cand)
            if stored.slice_id:
                findings_per_slice[stored.slice_id] += 1

        for s in self.slices:
            per_pass_statuses = [
                str((rec.get("slice_statuses") or {}).get(s.slice_id) or "")
                for rec in completed_map.values()
            ]
            if any(st == "completed" for st in per_pass_statuses):
                s.status = "completed"
                if self.coverage_ledger is not None:
                    for rel_path in s.target_files:
                        self.coverage_ledger.mark_analyzed(rel_path)
            elif per_pass_statuses and all(st == "skipped_budget" for st in per_pass_statuses):
                s.status = "skipped_budget"
            elif per_pass_statuses:
                s.status = "failed"
            s.findings_count = findings_per_slice.get(s.slice_id, 0)
            await self.board.add_slice(s)

        self.repo_stats["ensemble_summary"] = ensemble_summary
        all_passes_completed = (
            len(completed_map) >= total_passes
            and all(
                (completed_map.get(str(int(e["pass_index"]))) or {}).get("status") == "completed"
                for e in pass_entries
            )
        )
        self._ensemble_state = {
            "completed_passes": completed_map,
            "merged": all_passes_completed,
        }
        await self._event(
            "progress",
            (
                f"Ensemble merge complete: {ensemble_summary['raw_candidates_total']} raw -> "
                f"{ensemble_summary['merged_candidates_total']} unique "
                f"(unanimous={ensemble_summary['unanimous_count']}, "
                f"majority={ensemble_summary['majority_count']}, "
                f"single_pass={ensemble_summary['single_pass_count']})"
            ),
            **ensemble_summary,
        )
        if self.on_checkpoint:
            await self._save_orchestrator_checkpoint("phase", "ensemble_merged")

    async def _maybe_run_hybrid_joern(
        self, custom_taint_spec: ProjectTaintSpec | None = None
    ) -> None:
        if (
            self.audit_domain in {"quality", "performance"}
            or self.config.audit_profile == "quick"
            or not self.config.use_sandbox
            or not self.config.enable_hybrid_joern
            or self.config.engine_mode != "standard"
            or self.cancel.is_set()
            or self.budget_limited
            or self._taint_engine_skipped()
        ):
            return
        top_n = int(getattr(self.config, "hybrid_joern_top_n", 3))
        if top_n <= 0:
            self.repo_stats["hybrid_joern"] = {
                "enabled": False,
                "triggered": False,
                "image": None,
                "slices_analyzed": 0,
                "flows_found": 0,
                "duration_ms": 0,
                "fallback_reason": "disabled_by_config",
                "flows_by_slice": {},
                "cpg_taint_flows": [],
            }
            return
        active_joern = _orch_attr("run_hybrid_joern_enrichment", run_hybrid_joern_enrichment)
        using_default_runner = active_joern is _DEFAULT_RUN_HYBRID_JOERN_ENRICHMENT
        active_sandbox_cls = _orch_attr("PersistentSandbox", PersistentSandbox)
        mocked_sandbox = active_sandbox_cls is not _DEFAULT_PERSISTENT_SANDBOX or (
            self.sandbox is not None
            and not self._owns_sandbox
            and not isinstance(self.sandbox, _DEFAULT_PERSISTENT_SANDBOX)
        )
        if using_default_runner and mocked_sandbox:
            self.repo_stats["hybrid_joern"] = {
                "enabled": True,
                "triggered": False,
                "image": None,
                "slices_analyzed": 0,
                "flows_found": 0,
                "duration_ms": 0,
                "fallback_reason": "mocked_sandbox",
                "flows_by_slice": {},
                "cpg_taint_flows": [],
            }
            return
        try:
            kwargs: dict[str, Any] = {
                "task_id": self.config.task_id,
                "max_slices": top_n,
                "exclude_patterns": tuple(self.config.exclude_patterns),
            }
            if using_default_runner and custom_taint_spec is not None:
                kwargs["taint_spec"] = custom_taint_spec
            summary = await active_joern(
                self.root,
                self.slices,
                **kwargs,
            )
        except Exception as exc:
            await self._warn(f"Hybrid Joern enrichment skipped: {exc}")
            summary = {
                "enabled": True,
                "triggered": False,
                "image": None,
                "slices_analyzed": 0,
                "flows_found": 0,
                "duration_ms": 0,
                "fallback_reason": str(exc)[:200] or type(exc).__name__,
                "flows_by_slice": {},
                "cpg_taint_flows": [],
            }
        if isinstance(summary, dict):
            sanitized = _sanitize_ux_value(summary, self.root)
            self.repo_stats["hybrid_joern"] = sanitized
            raw_by_slice = sanitized.get("flows_by_slice")
            if isinstance(raw_by_slice, dict):
                self._hybrid_joern_flows_by_slice = {
                    str(k): list(v) for k, v in raw_by_slice.items() if isinstance(v, list)
                }
            raw_flows = sanitized.get("cpg_taint_flows")
            if isinstance(raw_flows, list):
                self._hybrid_joern_flows = [item for item in raw_flows if isinstance(item, dict)]

    def _match_hybrid_joern_flows_for_slice(self, slice_: AuditSlice) -> list[dict[str, Any]]:
        matched: list[dict[str, Any]] = []
        seen: set[str] = set()

        def _add(item: Any) -> None:
            if not isinstance(item, dict):
                return
            key = json.dumps(item, sort_keys=True, ensure_ascii=False, default=str)
            if key not in seen:
                seen.add(key)
                matched.append(item)

        by_slice = getattr(self, "_hybrid_joern_flows_by_slice", None) or {}
        all_flows = getattr(self, "_hybrid_joern_flows", None) or []
        if not by_slice and not all_flows:
            repo_stats = getattr(self, "repo_stats", None)
            hj_stats = repo_stats.get("hybrid_joern") if isinstance(repo_stats, dict) else None
            if isinstance(hj_stats, dict):
                raw_by_slice = hj_stats.get("flows_by_slice")
                if isinstance(raw_by_slice, dict):
                    by_slice = raw_by_slice
                raw_flows = hj_stats.get("cpg_taint_flows")
                if isinstance(raw_flows, list):
                    all_flows = raw_flows

        for item in by_slice.get(slice_.slice_id) or ():
            _add(item)

        target_files = {
            norm for raw in (slice_.target_files or ()) if (norm := self._norm_rel_path(raw))
        }
        if target_files and all_flows:
            for flow in all_flows:
                if not isinstance(flow, dict):
                    continue
                flow_files = {
                    norm
                    for fp in (
                        flow.get("source_file"),
                        flow.get("sink_file"),
                        *(flow.get("files") or ()),
                    )
                    if isinstance(fp, str) and (norm := self._norm_rel_path(fp))
                }
                if target_files.intersection(flow_files):
                    _add(flow)
        return matched[:10]

    def _is_small_security_repo(self) -> bool:
        cur_domain = normalize_audit_domain(
            getattr(self, "audit_domain", None)
            or getattr(getattr(self, "config", None), "audit_domain", None)
        )
        if cur_domain != "security":
            return False
        repo_stats = getattr(self, "repo_stats", None) or {}
        for key in ("indexed_files", "total_files"):
            raw = repo_stats.get(key)
            if raw is not None:
                try:
                    return int(raw) <= 12
                except (TypeError, ValueError):
                    pass
        slices = getattr(self, "slices", None) or ()
        return 0 < len(slices) <= 2

    def _gateway_for_adaptive_role(
        self,
        role: ModelRole,
        *,
        slice_priority: str = "P1",
        slice_type: str = "",
        hop_count: int = 0,
        severity: str = "",
        critic_disagreement: bool = False,
    ) -> AuditGateway:
        base_gateway = self.gateway
        overrides = getattr(base_gateway, "_overrides", getattr(self, "_role_overrides", {}))
        default_llm = getattr(self, "_default_llm", base_gateway.service)
        selected = select_adaptive_role_llm(
            role,
            overrides,
            default_llm,
            tier_llms=getattr(self, "_tier_llms", None),
            slice_priority=slice_priority,
            slice_type=slice_type,
            hop_count=hop_count,
            severity=severity,
            critic_disagreement=critic_disagreement,
        )
        if selected is base_gateway.for_role(role):
            return base_gateway
        return AuditGateway(
            selected,
            self.budget,
            role_overrides={role: selected},
            cancel_event=self.cancel,
        )
