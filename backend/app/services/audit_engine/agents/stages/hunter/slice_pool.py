"""Hunter slice execution pool, funnel routing, incremental baseline reuse, and streaming pipeline."""

from __future__ import annotations

import asyncio
import hashlib
from collections import defaultdict
from collections.abc import Mapping
from pathlib import PurePosixPath
from typing import Any

from app.services.llm.tiered_routing import select_funnel_stage, select_hunter_tier

from ....blackboard import AuditSlice, CandidateFinding
from ....intelligence._detection import TEST_PATH
from ....review_batcher import group_findings_for_critic
from ....runtime import ModelRole
from ...budget import AuditGateway
from ...prompts import QUICK_REVIEW_SYSTEM_PROMPT, select_hunter_prompt
from .. import (
    _add_reused_finding,
    _candidate_test_files,
    _is_verification_complete,
    _should_fast_path_verifier,
)
from . import _hs_attr, _resolve_stage_attr
from .contracts import _FULL_SLICE_INTERVAL, _extract_model_id, _HunterHostMixin


class HunterSlicePoolMixin(_HunterHostMixin):
    """Streaming/batched Hunter pool with funnel escalation, semantic cache, and incremental reuse."""

    async def _reuse_incremental_baseline_slices(
        self, pending_slices: list[AuditSlice]
    ) -> list[AuditSlice]:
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
            impacted_files_raw = cone_info.get("impacted_files") or cone_info.get("changed_files")
        elif getattr(self, "_diff_scope", None) is not None:
            impacted_files_raw = getattr(self._diff_scope, "changed_files", None)

        if not (
            pending_slices
            and not getattr(self.config, "force_full_reaudit", False)
            and self.config.audit_profile != "ensemble"
            and isinstance(baseline_by_slice, Mapping)
            and impacted_files_raw is not None
        ):
            return pending_slices

        try:
            from ....incremental_audit import partition_incremental_slices

            impacted_list, reusable_list, inherited_raw = partition_incremental_slices(
                pending_slices,
                impacted_files_raw,
                baseline_by_slice,
            )
            by_slice_inherited: dict[str, list[dict[str, Any]]] = defaultdict(list)
            for raw_item in inherited_raw:
                sid = str(
                    raw_item.get("inherited_from_slice_id") or raw_item.get("slice_id") or ""
                )
                by_slice_inherited[sid].append(raw_item)
            add_reused = _hs_attr("_add_reused_finding", _add_reused_finding)
            inherited_total = 0
            reused_ok: list[AuditSlice] = []
            for r_slice in reusable_list:
                validated_cands: list[CandidateFinding] = []
                failed_validation = False
                for raw_item in by_slice_inherited.get(r_slice.slice_id, ()):
                    cand_dict: dict[str, Any] = dict(raw_item)
                    inherited_task = cand_dict.pop("inherited_from_task_id", None)
                    cand_dict.pop("inherited_from_slice_id", None)
                    cand_dict["slice_id"] = r_slice.slice_id
                    cand_dict.setdefault("author_agent_id", "incremental-baseline")
                    if inherited_task:
                        raw_art = cand_dict.get("verification_artifact")
                        art: dict[str, Any] = dict(raw_art) if isinstance(raw_art, Mapping) else {}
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
                    if await add_reused(self.board, cand, r_slice.slice_id) is not None:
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
            return impacted_list
        except Exception as exc:
            await self._warn(f"Incremental slice inheritance skipped: {exc}")
            return pending_slices

    async def _hunters(self, *, streaming: bool | None = None) -> None:
        snapshot = await self.board.to_snapshot()
        is_quick = self.config.audit_profile == "quick"
        streaming = self._streaming_active if streaming is None else streaming
        self._streaming_active = streaming
        semantic_cache, semantic_cache_enabled, owns_semantic_cache = (
            await self._init_slice_semantic_cache()
        )

        critic_queue: asyncio.Queue[list[dict[str, Any]] | None] = asyncio.Queue()
        verifier_queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        queued_critic: set[str] = set()
        queued_verifier: set[str] = set()
        tests_cache: list[PurePosixPath] = (
            [PurePosixPath(p) for p in self.index.file_paths() if TEST_PATH.search(p)]
            if streaming and self.config.enable_verifier
            else []
        )
        candidate_tests: dict[str, list[str]] = {}
        stream_workers = max(1, min(self.config.max_concurrency, 2)) if streaming else 0
        critic_tasks: list[asyncio.Task[None]] = []
        verifier_tasks: list[asyncio.Task[None]] = []

        async def _enqueue_ready_findings(slice_id: str | None = None) -> None:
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
            group_fn = _resolve_stage_attr("group_findings_for_critic", group_findings_for_critic)
            for batch in group_fn(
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

        async def _critic_worker() -> None:
            is_verif_done = _resolve_stage_attr(
                "_is_verification_complete", _is_verification_complete
            )
            should_fast_path = _resolve_stage_attr(
                "_should_fast_path_verifier", _should_fast_path_verifier
            )
            cand_tests_fn = _resolve_stage_attr("_candidate_test_files", _candidate_test_files)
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
                            and not is_verif_done(updated)
                            and fid not in queued_verifier
                        ):
                            if should_fast_path(updated, audit_domain=self.audit_domain):
                                if await self._apply_low_info_static_fast_path(fid) is not None:
                                    fast_pathed = True
                            else:
                                f_path = updated.get("file_path") or ""
                                if f_path not in candidate_tests:
                                    candidate_tests[f_path] = cand_tests_fn(f_path, tests_cache)
                                queued_verifier.add(fid)
                                await verifier_queue.put(updated)
                    if fast_pathed:
                        await self._save_orchestrator_checkpoint("review", "verify_finding")
                finally:
                    critic_queue.task_done()

        async def _verifier_worker() -> None:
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
        funnel_selector = _hs_attr("select_funnel_stage", select_funnel_stage)
        tier_selector = _resolve_stage_attr("select_hunter_tier", select_hunter_tier)
        extract_model_id = _hs_attr("_extract_model_id", _extract_model_id)
        full_slice_interval = int(
            _resolve_stage_attr("_FULL_SLICE_INTERVAL", _FULL_SLICE_INTERVAL)
        )

        async def hunt(item: tuple[str, AuditSlice]) -> None:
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
            fast_llm = tier_llms.get("hunter_fast") if isinstance(tier_llms, Mapping) else None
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
            funnel_stage = funnel_selector(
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
                selected_tier, hunter_gateway = tier_selector(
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
                model_id = extract_model_id(hunter_gateway)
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

        async def hunt_group(assignments: list[tuple[str, AuditSlice]]) -> None:
            completed = 0

            async def hunt_and_save(item: tuple[str, AuditSlice]) -> None:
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
                        or completed % full_slice_interval == 0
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
            pending_slices = await self._reuse_incremental_baseline_slices(pending_slices)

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


__all__ = ["HunterSlicePoolMixin"]
