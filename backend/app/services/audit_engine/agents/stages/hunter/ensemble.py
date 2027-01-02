"""Memory-isolated multi-pass Ensemble Hunter execution and strict barrier merge."""

from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from copy import deepcopy
from time import monotonic
from typing import Any

from ....blackboard import AuditBlackboard, AuditSlice, CandidateFinding
from ....ensemble import (
    EnsemblePassOutcome,
    merge_ensemble_pass_findings,
    order_slices_for_pass,
)
from ....evidence_prefetch import ToolResultMemo
from ....pipeline import build_ensemble_pass_llms
from ....runtime import ModelRole
from ...budget import AuditGateway
from ...prompts import select_hunter_prompt
from . import _resolve_stage_attr
from .contracts import _HunterHostMixin

logger = logging.getLogger(__name__)


class HunterEnsembleMixin(_HunterHostMixin):
    """Multi-pass isolated Hunter orchestration with barrier-synchronized finding merge."""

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

        base_llm = getattr(self.gateway, "llm_service", None)
        if base_llm is None:
            base_llm = self.gateway.service

        build_passes = _resolve_stage_attr("build_ensemble_pass_llms", build_ensemble_pass_llms)
        order_slices = _resolve_stage_attr("order_slices_for_pass", order_slices_for_pass)
        merge_findings = _resolve_stage_attr(
            "merge_ensemble_pass_findings", merge_ensemble_pass_findings
        )

        pass_entries = list(self.config.ensemble_pass_llms or ())
        if not pass_entries:
            pass_entries = build_passes(
                base_llm,
                self.config.ensemble_config,
                role_models=self.config.role_models,
                base_temperature=self.config.audit_temperature,
                output_language=self.config.output_language,
            )
        execution_mode = (
            str((self.config.ensemble_config or {}).get("execution_mode") or "sequential")
            .strip()
            .lower()
        )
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
            p_llm = entry.get("llm_service") or base_llm

            await self._event(
                "progress",
                f"Ensemble Pass {p_idx}/{total_passes} · {p_label}",
                pass_index=p_idx,
                total_passes=total_passes,
                model=p_model,
                provider=p_provider,
                temperature=p_temp,
            )

            pass_board = await AuditBlackboard.from_snapshot(deepcopy(base_snapshot), self.task_dir)
            pass_board.artifacts = self.board.artifacts
            pass_memo = ToolResultMemo()
            pass_gateway = AuditGateway(p_llm, self.budget, cancel_event=self.cancel)
            pass_slices = order_slices(base_slices, p_idx)
            for s in pass_slices:
                await pass_board.add_slice(s)

            monotonic_fn = _resolve_stage_attr("monotonic", monotonic)
            started = monotonic_fn()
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
                variants = await asyncio.to_thread(self.slicer.variants, pass_snap, pass_slices)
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
            duration_ms = round((monotonic_fn() - started) * 1000)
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
            record: dict[str, Any] = {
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
                except Exception as exc:
                    logger.debug(
                        "Skipping invalid ensemble pass %s finding: %s",
                        rec.get("pass_index"),
                        exc,
                    )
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

        merged_findings, ensemble_summary = merge_findings(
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
        all_passes_completed = len(completed_map) >= total_passes and all(
            (completed_map.get(str(int(e["pass_index"]))) or {}).get("status") == "completed"
            for e in pass_entries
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


__all__ = ["HunterEnsembleMixin"]
