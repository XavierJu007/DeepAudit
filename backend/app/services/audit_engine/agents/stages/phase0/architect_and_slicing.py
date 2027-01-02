"""Phase 0 Architect stage, slice planning, git diff scoping, and resume slice recovery."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from typing import Any

from ....blackboard import AuditBlackboard, AuditSlice, CustomTaintSpec, SastSignal
from ....framework_truth import format_truth_prompt_digest
from ....grounding import expand_diff_with_callers
from ....intelligence.backends import ProjectTaintSpec
from ....recon_model import format_recon_prompt_context
from ....runtime import ModelRole
from ....workspace_loader import DiffScope, resolve_git_diff_scope
from ...prompts import select_architect_prompt
from ...slicer import MAX_VARIANT_SLICES
from .. import _extract_truth_anomalies
from . import _resolve_phase0_attr
from .contracts import _Phase0HostMixin


class Phase0ArchitectAndSlicingMixin(_Phase0HostMixin):
    """Architect phase orchestration, slice planner wiring, diff scoping, and resume."""

    async def _architect(self) -> None:
        snapshot = await self.board.to_snapshot()
        if self.architect_completed and snapshot["slices"]:
            await self._restore_resume_slices(snapshot)
            await self._save_orchestrator_checkpoint("phase", "architect_complete")
            return
        select_prompt_fn = _resolve_phase0_attr("select_architect_prompt", select_architect_prompt)
        resolved = self.external_pack.resolve_prompt(
            "architect", select_prompt_fn(self.audit_domain)
        )
        indexed_files = len(self.index.file_paths())
        if (
            self.audit_domain in {"quality", "performance"}
            and indexed_files <= 6
            and not resolved.is_external
            and not self.architect_completed
        ):
            self.repo_stats["architect_fast_path"] = {
                "reason": "micro_repo_non_security",
                "indexed_files": indexed_files,
            }
            await self._plan_slices(snapshot)
            self.architect_completed = not self.budget_limited and not self.cancel.is_set()
            await self._save_orchestrator_checkpoint("phase", "architect_complete")
            return
        architect = next(
            (c for c in self.agent_checkpoints.values() if c["role"] == "architect"), None
        )
        architect_task_text = {
            "quality": (
                "Map this repository's module structure, maintainability and complexity hotspots, "
                "duplication, error handling, and resource lifecycles, then propose focused "
                "code-quality review slices."
            ),
            "performance": (
                "Map this repository's hot paths, IO/network/DB loops, unbounded queries, blocking "
                "async calls, and caching/lifecycle modules, then propose focused performance "
                "review slices."
            ),
            "all": (
                "Map this repository's external inputs, defenses, code-quality hotspots, and "
                "performance hotspots, then propose comprehensive review slices."
            ),
        }.get(
            self.audit_domain,
            "Map this repository's external inputs and defenses, then propose review slices.",
        )
        task: dict[str, Any] = {
            "task": architect_task_text,
            "languages": self.repo_stats["languages"],
            "sandbox_available": self.sandbox is not None,
        }
        if self.recon_model:
            fmt_recon_fn = _resolve_phase0_attr(
                "format_recon_prompt_context", format_recon_prompt_context
            )
            recon_context = fmt_recon_fn(self.recon_model, max_chars=4500)
            if recon_context:
                task["recon_context"] = recon_context
        fmt_truth_fn = _resolve_phase0_attr(
            "format_truth_prompt_digest", format_truth_prompt_digest
        )
        truth_digest = fmt_truth_fn(
            getattr(self, "framework_truth", None),
            target_files=self._effective_target_files,
            max_chars=2500,
        )
        if truth_digest:
            task["framework_truth_digest"] = truth_digest
        if self.config.target_vulnerabilities:
            task["target_vulnerabilities"] = self.config.target_vulnerabilities
        if self.config.output_language:
            task["output_language"] = self.config.output_language
        if template_meta := self._prompt_template_meta():
            task["prompt_template"] = template_meta
        if self.steering_directives:
            task["steering_directives"] = list(self.steering_directives)
        if not any(n.role == "architect" and n.status == "completed" for n in self.nodes.values()):
            model_role_enum = _resolve_phase0_attr("ModelRole", ModelRole)
            await self._agent(
                model_role_enum.ARCHITECT,
                "Architect",
                self._localize_prompt(resolved.content),
                task,
                iterations=30,
                resume_checkpoint=architect,
                is_external_prompt=resolved.is_external,
            )
        snapshot = await self.board.to_snapshot()
        custom_taint_cls = _resolve_phase0_attr("CustomTaintSpec", CustomTaintSpec)
        proj_taint_cls = _resolve_phase0_attr("ProjectTaintSpec", ProjectTaintSpec)
        custom = custom_taint_cls.model_validate(snapshot["taint_spec"])
        validated_taint_spec: ProjectTaintSpec | None = None
        if custom.sources or custom.sinks or custom.sanitizers:
            try:
                validated_taint_spec = proj_taint_cls.model_validate(custom)
            except ValueError as exc:
                if self.taint_ready:
                    await self._warn(f"Unusable custom taint specification: {exc}")
            else:
                if self.taint_ready:
                    await self._ingest_taint(
                        await self.taint_backend.run_taint_analysis(
                            self.sandbox, validated_taint_spec
                        ),
                        custom=True,
                    )
                    snapshot = await self.board.to_snapshot()
        await self._plan_slices(snapshot)
        await self._maybe_run_hybrid_joern(validated_taint_spec)
        # The deterministic planner also produces a usable plan when an Architect falls back.
        self.architect_completed = not self.budget_limited and not self.cancel.is_set()
        await self._save_orchestrator_checkpoint("phase", "architect_complete")

    async def _plan_slices(self, snapshot: dict[str, Any]) -> None:
        sast_signal_cls = _resolve_phase0_attr("SastSignal", SastSignal)
        audit_slice_cls = _resolve_phase0_attr("AuditSlice", AuditSlice)
        extract_anoms_fn = _resolve_phase0_attr(
            "_extract_truth_anomalies", _extract_truth_anomalies
        )
        blackboard_cls = _resolve_phase0_attr("AuditBlackboard", AuditBlackboard)
        merged_call_chains: list[Any] = list(self.call_chains or ())
        for idx, seed in enumerate(getattr(self, "_interproc_seeds", ()) or ()):
            if not isinstance(seed, Mapping):
                continue
            files = list(seed.get("target_files") or ())
            if len(files) < 2:
                continue
            entry_pts = list(seed.get("entry_points") or ())
            chain_entry: dict[str, Any] = {
                "chain_id": f"interproc-{idx}",
                "hop_count": max(3, len(files)),
                "files": files,
                "cwe_id": str(seed.get("title") or "interproc_taint")[:120],
                "sink_file": files[-1],
                "entrypoint_file": files[0],
                "entrypoint_label": str(entry_pts[0]) if entry_pts else "",
            }
            for v2_key in ("access_path", "dispatch_hops", "closure_hops", "step_locations"):
                if seed.get(v2_key) is not None:
                    chain_entry[v2_key] = seed[v2_key]
            merged_call_chains.append(chain_entry)
        self.slices = await self.index.read_in_thread(
            self.slicer.plan,
            (sast_signal_cls.model_validate(s) for s in snapshot["signals"].values()),
            (audit_slice_cls.model_validate(s) for s in snapshot["slices"].values()),
            p0_signals=self.p0_signals,
            target_files=self.in_scope_files if self._effective_target_files is not None else None,
            recon_model=self.recon_model,
            call_chains=merged_call_chains or self.call_chains,
            coverage_ledger=self.coverage_ledger,
            truth_anomalies=extract_anoms_fn(getattr(self, "framework_truth", None)),
            second_order_seeds=getattr(self, "_second_order_seeds", ()),
            business_logic_seeds=getattr(self, "_business_logic_seeds", ()),
            fullstack_seeds=getattr(self, "_fullstack_seeds", ()),
            audit_domain=self.audit_domain,
        )
        if self.budget_limited:
            for item in self.slices:
                if item.status == "skipped_scope":
                    continue
                item.status = "skipped_budget"
                if self.coverage_ledger is not None:
                    for rel_path in item.target_files:
                        self.coverage_ledger.mark_deferred(rel_path, "DEFERRED_BY_BUDGET")
            if self.coverage_ledger is not None:
                self.repo_stats["coverage_ledger"] = self.coverage_ledger.to_dict()
        self.repo_stats["slices_skipped_scope"] = sum(
            s.status == "skipped_scope" for s in self.slices
        )
        # Replace the proposal set atomically between phases. Merged/renamed proposals must
        # not survive as phantom pending work. Artifact handles remain in the same task directory.
        snapshot["slices"] = {s.slice_id: s.model_dump() for s in self.slices}
        artifacts = self.board.artifacts
        self.board = await blackboard_cls.from_snapshot(snapshot, self.task_dir)
        self.board.artifacts = artifacts

    async def _apply_diff_scope(self) -> None:
        if not self.config.diff_base:
            return
        diff_scope_cls = _resolve_phase0_attr("DiffScope", DiffScope)
        explicit = (
            [p.replace("\\", "/").lstrip("./") for p in self.config.target_files]
            if self.config.target_files is not None
            else None
        )
        saved_scope = self.repo_stats.get("diff_scope")
        if self.config.resume_state and isinstance(saved_scope, dict):
            expanded = saved_scope.get("expanded_files")
            saved_changed = saved_scope.get("changed_files")
            if isinstance(saved_changed, list) and saved_changed:
                saved_lines = saved_scope.get("changed_lines")
                parsed_lines: dict[str, list[tuple[int, int]]] = {}
                if isinstance(saved_lines, dict):
                    for k, pairs in saved_lines.items():
                        if isinstance(pairs, list):
                            parsed_lines[str(k)] = [
                                (int(p[0]), int(p[1]))
                                for p in pairs
                                if isinstance(p, (list, tuple)) and len(p) >= 2
                            ]
                self._diff_scope = diff_scope_cls(
                    diff_base=str(saved_scope.get("diff_base") or self.config.diff_base),
                    commit_sha=saved_scope.get("commit_sha"),
                    changed_files=[str(p) for p in saved_changed],
                    changed_lines=parsed_lines,
                    warning=saved_scope.get("warning"),
                )
            if isinstance(expanded, list) and (
                not saved_scope.get("warning") or saved_scope.get("changed_files")
            ):
                self._effective_target_files = (
                    [p for p in expanded if p in set(explicit)]
                    if explicit is not None
                    else list(expanded)
                )
            return

        diff_resolver = _resolve_phase0_attr("resolve_git_diff_scope", resolve_git_diff_scope)
        expand_diff_fn = _resolve_phase0_attr("expand_diff_with_callers", expand_diff_with_callers)
        diff_scope = await asyncio.to_thread(diff_resolver, self.root, self.config.diff_base)
        self._diff_scope = diff_scope
        expanded = await asyncio.to_thread(expand_diff_fn, self.root, diff_scope.changed_files)
        if diff_scope.commit_sha and "commit_sha" not in self.repo_stats:
            self.repo_stats["commit_sha"] = diff_scope.commit_sha
        self.repo_stats["diff_scope"] = {
            "diff_base": diff_scope.diff_base,
            "commit_sha": diff_scope.commit_sha,
            "changed_files": diff_scope.changed_files,
            "expanded_files": expanded,
            "changed_lines": {
                k: [list(pair) for pair in v] for k, v in diff_scope.changed_lines.items()
            },
            "warning": diff_scope.warning,
        }
        if diff_scope.warning:
            await self._warn(diff_scope.warning)
        if diff_scope.warning and not diff_scope.changed_files:
            return
        if explicit is not None:
            explicit_set = set(explicit)
            self._effective_target_files = [p for p in expanded if p in explicit_set]
        else:
            self._effective_target_files = expanded

    async def _restore_resume_slices(self, snapshot: dict[str, Any]) -> None:
        audit_slice_cls = _resolve_phase0_attr("AuditSlice", AuditSlice)
        max_variant_slices = int(_resolve_phase0_attr("MAX_VARIANT_SLICES", MAX_VARIANT_SLICES))
        self.slices = sorted(
            (audit_slice_cls.model_validate(s) for s in snapshot["slices"].values()),
            key=lambda s: s.priority,
        )
        skipped_statuses = {"skipped_budget", "skipped_scope"}
        active = sum(s.status not in skipped_statuses for s in self.slices)
        active_variants = sum(
            s.status not in skipped_statuses and s.slice_type == "variant_expansion"
            for s in self.slices
        )
        for item in self.slices:
            if item.status == "skipped_scope":
                # Intentional profile exclusion: never auto-promote back to pending on resume.
                await self.board.add_slice(item)
                continue
            if item.status in {"failed", "running"}:
                item.status = "pending"
            elif (
                item.status == "skipped_budget"
                and (self.slicer.cap is None or active < self.slicer.cap)
                and (item.slice_type != "variant_expansion" or active_variants < max_variant_slices)
            ):
                item.status = "pending"
                active += 1
                active_variants += item.slice_type == "variant_expansion"
            await self.board.add_slice(item)
        self.repo_stats["slices_skipped_scope"] = sum(
            s.status == "skipped_scope" for s in self.slices
        )


__all__ = ["Phase0ArchitectAndSlicingMixin"]
