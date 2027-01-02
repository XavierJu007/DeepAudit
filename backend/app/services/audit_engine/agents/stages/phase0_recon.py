"""Phase 0 reconnaissance, parallel DAG execution, taint ingestion, and slice planning."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
from collections import defaultdict
from collections.abc import Mapping, Sequence
from contextlib import AsyncExitStack
from dataclasses import asdict
from pathlib import Path
from typing import Any

from docker.errors import DockerException  # type: ignore[import-untyped]

from app.services.code_stats import compute_code_stats
from app.services.llm.prompt_cache import build_stable_shared_prefix
from app.utils.async_utils import prepare_in_thread

from ...blackboard import (
    AuditBlackboard,
    AuditSlice,
    CandidateFinding,
    CustomTaintSpec,
    HardGateValidator,
    SastSignal,
)
from ...business_logic_analyzer import (
    analyze_business_logic_anomalies,
    build_business_logic_slice_seeds,
)
from ...call_chain_engine import (
    CallSupergraph,
    TracedCallChain,
    _merge_llm_summary,
)
from ...coverage_ledger import build_coverage_ledger
from ...framework_truth import extract_framework_truth, format_truth_prompt_digest
from ...fullstack_analyzer import analyze_fullstack_gaps, build_fullstack_slice_seeds
from ...grounding import expand_diff_with_callers
from ...impact_cone import compute_impact_cone
from ...intelligence import CodeIndex, CodeIntelligenceService, LSPBridge
from ...intelligence._detection import TEST_PATH
from ...intelligence.backends import ProjectTaintSpec, TaintBackendResult, create_taint_backend
from ...phase0_scheduler import Phase0BatchResult, run_phase0_dag
from ...reachable_sca import analyze_gadget_reachability
from ...recon_model import build_recon_model, format_recon_prompt_context
from ...repo_snapshot import IncrementalSnapshotCache, build_repo_snapshot
from ...route_matrix import extract_route_matrix
from ...runtime import ModelRole
from ...sandbox import PersistentSandbox, SandboxImageRouter, SandboxSpec
from ...sast import BaselineSastRunner, CustomRuleRunner
from ...sast.local_fallback import is_host_sast_fallback_enabled, run_host_static_fallback
from ...second_order_bridge import build_second_order_bridges
from ...semantic_cache import SemanticCache
from ...workspace_loader import DiffScope, resolve_git_diff_scope
from ..prompts import select_architect_prompt
from ..slicer import MAX_VARIANT_SLICES
from . import (
    _HIGH_SEVERITIES,
    _extract_truth_anomalies,
    _orch_attr,
    _sanitize_ux_value,
)
from .contracts import _StageHostMixin


def _build_index(
    root: Path,
    database: Path,
    *,
    exclude_patterns: Any,
    target_files: Any,
    cancel_check: Any,
) -> Any:
    # Build and close on the writer thread. The event loop opens its own SQLite connection.
    code_index_cls = _orch_attr("CodeIndex", CodeIndex)
    with code_index_cls(root, database) as writer:
        writer._db.set_progress_handler(cancel_check, 1000)
        return writer.build(exclude_patterns=exclude_patterns, target_files=target_files)


def _open_incremental_index(
    root: Path,
    *,
    exclude_patterns: Any,
    target_files: Any,
    cancel_check: Any,
) -> tuple[Any, Path, dict[str, Any] | None]:
    code_index_cls = _orch_attr("CodeIndex", CodeIndex)
    with code_index_cls.open_incremental(
        root,
        exclude_patterns=exclude_patterns,
        target_files=target_files,
        cancel_check=cancel_check,
    ) as writer:
        stats = writer.incremental_stats
        cache_info = (
            {
                "hit_ratio": float(stats.cache_hit_ratio),
                "reused_files": int(stats.reused_files),
                "reparsed_files": int(stats.reparsed_files),
                "removed_files": int(stats.removed_files),
                "elapsed_ms": float(stats.elapsed_ms),
                "total_files": int(stats.total_files),
            }
            if stats is not None
            else None
        )
        return writer.get_repo_map(), writer.db_path, cache_info


class Phase0ReconMixin(_StageHostMixin):
    """Phase 0 baseline indexing, DAG analyzers, taint ingestion, Architect, and slicing."""

    async def _baseline(self, stack: AsyncExitStack, scratch: Path) -> None:
        self._resources = stack
        database = scratch / "index.sqlite"
        code_index_cls = _orch_attr("CodeIndex", CodeIndex)
        build_fn = _orch_attr("_build_index", _build_index)
        active_db = database
        repo = None
        inc_env = os.getenv("SHADOWLENS_INCREMENTAL_INDEX")
        use_incremental = inc_env != "0" and (
            "PYTEST_CURRENT_TEST" not in os.environ
            or inc_env == "1"
            or bool(os.getenv("SHADOWLENS_INDEX_CACHE_DIR", "").strip())
        )
        if (
            build_fn is _build_index
            and use_incremental
            and callable(getattr(code_index_cls, "open_incremental", None))
        ):
            try:
                repo, active_db, index_cache = await prepare_in_thread(
                    _open_incremental_index,
                    self.root,
                    exclude_patterns=self.config.exclude_patterns,
                    target_files=self._effective_target_files,
                )
                if index_cache is not None:
                    self.repo_stats["index_cache"] = index_cache
            except (asyncio.CancelledError, InterruptedError):
                raise
            except Exception as exc:
                await self._warn(
                    f"Incremental CodeIndex cache unavailable; falling back to full build. {exc}"
                )
                repo = None
                active_db = database
        if repo is None:
            repo = await prepare_in_thread(
                build_fn,
                self.root,
                database,
                exclude_patterns=self.config.exclude_patterns,
                target_files=self._effective_target_files,
            )
            active_db = database
        self.repo_stats.update(asdict(repo))
        self.index = stack.enter_context(code_index_cls(self.root, active_db))
        if self._effective_target_files is not None or self.config.exclude_patterns:
            self.in_scope_files = self.index.file_paths()
        languages = sorted(repo.languages, key=lambda lang: (-repo.languages[lang], lang))
        self._sandbox_languages = list(languages)
        is_non_security = self.audit_domain in {"quality", "performance"}
        if is_non_security:
            self.repo_stats["baseline_sast"] = {
                "tools_executed": [],
                "skipped_reason": f"Skipped security SAST for {self.audit_domain} domain",
            }
        else:
            if self.sandbox is not None:
                # Caller/test injected an external sandbox; do not overwrite or close it.
                self._owns_sandbox = False
                self._baseline_had_sandbox = True
            elif self.config.use_sandbox:
                try:
                    router_cls = _orch_attr("SandboxImageRouter", SandboxImageRouter)
                    selection = await asyncio.to_thread(
                        router_cls().route, languages, self.config.engine_mode
                    )
                    requested = selection.requested_profile or selection.profile
                    actual = selection.actual_profile or selection.profile
                    self.engine_selection = {
                        "requested_profile": requested.value,
                        "actual_profile": actual.value,
                        "selected_image": selection.image,
                        "build_command": selection.build_command,
                        "degraded": bool(selection.degraded),
                        "degraded_reason": selection.degraded_reason,
                    }
                    self.degraded = bool(selection.degraded)
                    self.degraded_reason = selection.degraded_reason
                    if selection.degraded:
                        notice = (
                            selection.fallback_notice
                            or selection.degraded_reason
                            or f"Sandbox degraded from {requested.value} to {actual.value}."
                        )
                        await self._warn(notice)
                        if self.config.require_engine:
                            raise RuntimeError(
                                f"Required engine profile '{requested.value}' is unavailable "
                                f"({selection.degraded_reason or notice})"
                            )
                    elif selection.fallback_notice:
                        await self._warn(selection.fallback_notice)
                    sandbox_cls = _orch_attr("PersistentSandbox", PersistentSandbox)
                    sandbox = sandbox_cls(
                        SandboxSpec(
                            task_id=self.config.task_id,
                            profile=selection.profile,
                            image=selection.image,
                            labels={"deepaudit.run_id": self.config.run_id}
                            if self.config.run_id
                            else {},
                            exclude_patterns=self.config.exclude_patterns,
                        )
                    )
                    stack.push_async_callback(sandbox.close)
                    await sandbox.start(self.root)
                    self.sandbox = sandbox
                    self._owned_sandbox = sandbox
                    self._owns_sandbox = True
                    self._baseline_had_sandbox = True
                except (DockerException, OSError, RuntimeError) as exc:
                    if self.config.require_engine and self.degraded:
                        raise
                    await self._warn(
                        f"Sandbox unavailable. Continuing with the source index. {exc}"
                    )
            try:
                if self.sandbox is not None:
                    custom_rule_cls = _orch_attr("CustomRuleRunner", CustomRuleRunner)
                    self.custom_rules = custom_rule_cls(self.sandbox)
                if self.baseline_completed:
                    # Deep analysis databases are sandbox-local, even when the baseline signals are durable.
                    if self.sandbox is not None and not self._taint_engine_skipped():
                        await self._prepare_taint(languages)
                elif self.sandbox is None:
                    if (
                        not self._is_engine_skipped("baseline", "sast", "baseline_sast")
                        and is_host_sast_fallback_enabled()
                    ):
                        fallback_fn = _orch_attr(
                            "run_host_static_fallback", run_host_static_fallback
                        )
                        fallback = await fallback_fn(
                            self.root,
                            languages=languages,
                            exclude_patterns=self.config.exclude_patterns,
                            external_rules=self.external_pack.external_rules(),
                        )
                        self.repo_stats["baseline_scan_source"] = fallback.source
                        self.repo_stats["baseline_sast"] = {
                            "source": fallback.source,
                            "tools_executed": fallback.tools_executed,
                            "tools_skipped": fallback.tools_skipped,
                            "errors": fallback.errors,
                            "duration_ms": fallback.duration_ms,
                        }
                        for signal in fallback.signals:
                            if self.in_scope_files is None or signal.file_path in self.in_scope_files:
                                await self.board.add_signal(signal)
                        await self._warn(
                            "Docker sandbox unavailable; ran opt-in read-only host static SAST fallback "
                            "(dynamic sandbox verification remains disabled)."
                        )
                        for warning in fallback.errors:
                            await self._warn(warning)
                    else:
                        self.repo_stats["baseline_sast"] = {
                            "tools_executed": [],
                            "skipped_reason": "No task sandbox",
                        }
                elif self._is_engine_skipped("baseline", "sast", "baseline_sast"):
                    self.repo_stats["baseline_sast"] = {
                        "tools_executed": [],
                        "skipped_reason": "Skipped by steering control",
                    }
                else:
                    await self._baseline_scans(languages)
            finally:
                if self._owns_sandbox and not self.taint_ready:
                    await self._release_owned_sandbox()
        lsp_cls = _orch_attr("LSPBridge", LSPBridge)
        lsp = lsp_cls(self.sandbox, primary_languages=languages if self.sandbox else [])
        stack.push_async_callback(lsp.close)
        self.intelligence = CodeIntelligenceService(
            self.index, self.sandbox, lsp=lsp, exclude_patterns=self.config.exclude_patterns
        )
        self.coverage_ledger = await asyncio.to_thread(
            build_coverage_ledger,
            self.root,
            self.index.file_paths(),
            explicit_targets=self._effective_target_files,
        )
        self.repo_stats["coverage_ledger"] = self.coverage_ledger.to_dict()
        self.call_supergraph = await self.index.read_in_thread(CallSupergraph.from_code_index)

        sast_signals: list[Any] = []
        if not is_non_security and hasattr(self, "board"):
            board_snap = await self.board.to_snapshot()
            sast_signals = list((board_snap.get("signals") or {}).values())

        # Resolve orchestrator-level overrides so monkeypatches take effect inside run_phase0_dag.
        route_fn = _orch_attr("extract_route_matrix", extract_route_matrix)
        stats_fn: Any = _orch_attr("compute_code_stats", compute_code_stats)
        code_stats_missing = False
        if stats_fn is compute_code_stats:
            try:
                from app.services.code_stats import compute_code_stats as _live_code_stats
            except ModuleNotFoundError as exc:
                if exc.name not in {"app.services.code_stats", "app.services", "app"}:
                    raise
                code_stats_missing = True
            else:
                stats_fn = _live_code_stats
        truth_fn = _orch_attr("extract_framework_truth", extract_framework_truth)
        so_fn = _orch_attr("build_second_order_bridges", build_second_order_bridges)
        bl_fn = _orch_attr("analyze_business_logic_anomalies", analyze_business_logic_anomalies)
        gadget_fn = _orch_attr("analyze_gadget_reachability", analyze_gadget_reachability)
        fs_fn = _orch_attr("analyze_fullstack_gaps", analyze_fullstack_gaps)

        has_analyzer_override = (
            route_fn is not extract_route_matrix
            or code_stats_missing
            or stats_fn is not compute_code_stats
            or truth_fn is not extract_framework_truth
            or so_fn is not build_second_order_bridges
            or bl_fn is not analyze_business_logic_anomalies
            or gadget_fn is not analyze_gadget_reachability
            or fs_fn is not analyze_fullstack_gaps
        )
        effective_stats_fn = (lambda _r: None) if code_stats_missing else stats_fn
        dag_analyzers: dict[str, Any] | None = None
        if is_non_security:
            dag_analyzers = {
                "snapshot": build_repo_snapshot,
                "route_matrix": route_fn,
                "code_stats": effective_stats_fn,
                "framework_truth": lambda _r: None,
                "second_order_report": lambda _r, **_kw: None,
                "business_logic_anomalies": lambda _r, *_a, **_kw: [],
                "gadget_report": lambda _r, **_kw: {},
                "fullstack_report": lambda _r, **_kw: {},
            }
        elif has_analyzer_override:
            dag_analyzers = {
                "snapshot": build_repo_snapshot,
                "route_matrix": route_fn,
                "code_stats": effective_stats_fn,
                "framework_truth": truth_fn,
                "second_order_report": so_fn,
                "business_logic_anomalies": bl_fn,
                "gadget_report": gadget_fn,
                "fullstack_report": fs_fn,
            }

        snapshot_cache: IncrementalSnapshotCache | None = None
        if dag_analyzers is None and self.in_scope_files is None:
            env_cache_path = os.getenv("SHADOWLENS_PHASE0_CACHE_PATH", "").strip()
            if env_cache_path:
                snapshot_cache = IncrementalSnapshotCache(db_path=env_cache_path)
            elif "PYTEST_CURRENT_TEST" not in os.environ:
                snapshot_cache = IncrementalSnapshotCache()

        phase0 = await run_phase0_dag(
            self.root,
            scope_files=self.in_scope_files,
            call_supergraph=self.call_supergraph,
            sast_signals=sast_signals,
            recon_model=self.recon_model if isinstance(self.recon_model, Mapping) else None,
            snapshot_cache=snapshot_cache,
            analyzers=dag_analyzers,
        )
        timings = dict(phase0.phase_timings_ms)
        timings["wave_wall_ms"] = phase0.wall_ms
        self.repo_stats["phase_timings_ms"] = timings
        self.repo_stats["phase0_cache_hits"] = list(phase0.cache_hits)
        if phase0.code_stats is not None:
            self.repo_stats["code_stats"] = phase0.code_stats
        for err_name, err_msg in sorted(phase0.errors.items()):
            await self._warn(f"Phase 0 analyzer '{err_name}' failed: {err_msg}")

        raw_route_matrix = phase0.route_matrix if phase0.route_matrix is not None else {"routes": []}
        self._raw_route_matrix = raw_route_matrix
        if (
            self.config.use_offline_vuln_db or self.audit_domain != "security"
        ) and self.recon_model is None:
            recon_fn = _orch_attr("build_recon_model", build_recon_model)

            def _run_recon(index: CodeIndex) -> Any:
                return recon_fn(
                    self.root,
                    exclude_patterns=self.config.exclude_patterns,
                    target_files=self._effective_target_files,
                    code_index=index,
                    call_supergraph=self.call_supergraph,
                    route_matrix=raw_route_matrix,
                    audit_domain=self.audit_domain,
                )

            self.recon_model = await self.index.read_in_thread(_run_recon)
            self.repo_stats["recon_model"] = self.recon_model
            for hk in ("quality_hotspots", "performance_hotspots"):
                if isinstance(self.recon_model, Mapping) and self.recon_model.get(hk):
                    self.repo_stats[hk] = self.recon_model[hk]
        self._sync_phase0_ux_stats()
        if is_non_security:
            self.framework_truth = None
            self.hard_gate = HardGateValidator(
                self.root,
                framework_truth=None,
                audit_domain=self.audit_domain,
            )
            await self._hydrate_project_security_memory()
        else:
            self.framework_truth = phase0.framework_truth
            if self.framework_truth is not None:
                self.repo_stats["framework_truth"] = self.framework_truth.to_public_dict()
                try:
                    from ...framework_truth import emit_truth_sast_signals
                except ImportError:
                    emit_truth_sast_signals = None  # type: ignore[assignment]
                if callable(emit_truth_sast_signals):
                    for sig in emit_truth_sast_signals(self.framework_truth):
                        if self.in_scope_files is not None and sig.file_path not in self.in_scope_files:
                            continue
                        await self.board.add_signal(sig)
                        if str(sig.severity or "").strip().lower() in _HIGH_SEVERITIES:
                            self.p0_signals.add(sig.signal_id)
            self.hard_gate = HardGateValidator(
                self.root,
                framework_truth=self.framework_truth,
                audit_domain=self.audit_domain,
            )
            await self._run_wave14b_analyzers(raw_route_matrix, phase0_result=phase0)
            await self._run_artifact_audit()
            await self._hydrate_project_security_memory()
            await self._refresh_call_chains_and_summaries(
                allow_llm_summaries=not self.baseline_completed
            )
        if self.config.diff_base and self.call_supergraph is not None:
            diff_scope = self._diff_scope
            if diff_scope is None and (self.root / ".git").exists():
                diff_resolver = _orch_attr("resolve_git_diff_scope", resolve_git_diff_scope)
                diff_scope = await asyncio.to_thread(
                    diff_resolver, self.root, self.config.diff_base
                )
                self._diff_scope = diff_scope
            if diff_scope is not None and diff_scope.changed_files:
                total_indexed = self.repo_stats.get("indexed_files") or len(self.index.file_paths())
                cone_chains = [
                    *self.call_chains,
                    *(getattr(self, "_interproc_taint_chains", ()) or ()),
                ]
                impact_cone = await asyncio.to_thread(
                    compute_impact_cone,
                    diff_scope,
                    self.call_supergraph,
                    total_indexed_files=total_indexed,
                    chains=cone_chains,
                )
                self.repo_stats["impact_cone"] = impact_cone.to_dict()
                if self.in_scope_files is not None and self.config.target_files is None:
                    self.in_scope_files.update(impact_cone.impacted_files)
        self.shared_context_prefix = build_stable_shared_prefix(
            repo_overview={
                "languages": self.repo_stats.get("languages", {}),
                "frameworks": self.repo_stats.get("frameworks", []),
                "indexed_files": self.repo_stats.get("indexed_files", 0),
            },
            recon_summary=(self.recon_model or {}).get("summary"),
            defenses=[
                {
                    "name": d.get("name"),
                    "category": d.get("category"),
                    "file_path": d.get("file_path"),
                    "scope": d.get("scope"),
                }
                for d in (self.recon_model or {}).get("defenses") or ()
            ][:20],
            vuln_cards=[
                {
                    "id": c.get("id"),
                    "cwe_id": c.get("cwe_id"),
                    "title": c.get("title"),
                }
                for c in (self.recon_model or {}).get("matched_knowledge_cards") or ()
            ][:12],
        )
        self.baseline_completed = True
        await self._save_orchestrator_checkpoint("phase", "baseline_complete")

    async def _run_wave14b_analyzers(
        self,
        raw_route_matrix: dict[str, Any] | None = None,
        *,
        phase0_result: Phase0BatchResult | None = None,
    ) -> None:
        """Run deterministic Wave 14B analyzers off the event loop, reusing Phase-0 DAG outputs."""
        route_matrix = raw_route_matrix
        if route_matrix is None and phase0_result is not None:
            route_matrix = phase0_result.route_matrix
        if route_matrix is None:
            route_fn = _orch_attr("extract_route_matrix", extract_route_matrix)
            route_matrix = await asyncio.to_thread(route_fn, self.root)
        raw_routes = (
            route_matrix.get("routes") if isinstance(route_matrix, Mapping) else route_matrix
        )

        def _norm_rel(value: Any) -> str:
            text = str(value or "").replace("\\", "/").strip()
            while text.startswith("./"):
                text = text[2:]
            return text

        scoped_routes = [
            r
            for r in (raw_routes or ())
            if isinstance(r, Mapping)
            and (
                self.in_scope_files is None or _norm_rel(r.get("file_path")) in self.in_scope_files
            )
        ]
        scoped_matrix: dict[str, Any] = (
            {**route_matrix, "routes": scoped_routes}
            if isinstance(route_matrix, Mapping)
            else {"routes": scoped_routes}
        )

        # 1. Storage-mediated second-order bridges & server-only storage counter-evidence.
        if phase0_result is not None:
            so_report = phase0_result.second_order_report
        else:
            so_fn = _orch_attr("build_second_order_bridges", build_second_order_bridges)
            so_report = await asyncio.to_thread(
                so_fn,
                self.root,
                route_matrix=scoped_matrix,
                call_supergraph=self.call_supergraph,
            )
        if so_report is not None and hasattr(so_report, "to_dict"):
            so_dict = so_report.to_dict()
            server_only_facts = _sanitize_ux_value(
                list(so_dict.get("server_only_storage_facts") or ())[:60], self.root
            )
            self._server_only_storage_facts = server_only_facts
            self._second_order_seeds = _sanitize_ux_value(
                so_report.to_slice_seeds()[:40], self.root
            )
            self.repo_stats["second_order_bridges"] = _sanitize_ux_value(
                {
                    "summary": dict(so_dict.get("summary") or {}),
                    "second_order_chains": list(so_dict.get("second_order_chains") or ())[:60],
                    "server_only_storage_facts": server_only_facts,
                    "notes": list(so_dict.get("notes") or ())[:20],
                },
                self.root,
            )
            if isinstance(self.recon_model, dict) and server_only_facts:
                self.recon_model["server_only_storage_facts"] = list(server_only_facts)

        # 2. Business logic hypotheses (reuse Phase-0 DAG or recon_model output when available).
        bl_anomalies: list[Any]
        if phase0_result is not None:
            bl_anomalies = list(phase0_result.business_logic_anomalies or ())
        elif isinstance(self.recon_model, dict) and "business_logic_anomalies" in self.recon_model:
            bl_anomalies = list(self.recon_model.get("business_logic_anomalies") or ())
        else:
            bl_fn = _orch_attr("analyze_business_logic_anomalies", analyze_business_logic_anomalies)
            bl_anomalies = await asyncio.to_thread(bl_fn, self.root, scoped_routes)
            if self.in_scope_files is not None:
                bl_anomalies = [
                    a
                    for a in bl_anomalies
                    if isinstance(a, Mapping)
                    and _norm_rel(a.get("file_path")) in self.in_scope_files
                ]
        bl_seeds = build_business_logic_slice_seeds({"business_logic_anomalies": bl_anomalies})
        by_kind: dict[str, int] = defaultdict(int)
        for item in bl_anomalies:
            if isinstance(item, Mapping):
                by_kind[str(item.get("kind") or "unknown")] += 1
        self._business_logic_seeds = _sanitize_ux_value(bl_seeds[:40], self.root)
        self.repo_stats["business_logic_hypotheses"] = _sanitize_ux_value(
            {
                "summary": {
                    "anomalies_count": len(bl_anomalies),
                    "seeds_count": len(bl_seeds),
                    "by_kind": dict(sorted(by_kind.items())),
                },
                "anomalies": bl_anomalies[:40],
                "slice_seeds": self._business_logic_seeds,
            },
            self.root,
        )

        # 3. Gadget-chain reachable SCA.
        if phase0_result is not None:
            gadget_report = phase0_result.gadget_report or {}
        else:
            sast_signals: list[Any] = []
            if hasattr(self, "board"):
                board_snap = await self.board.to_snapshot()
                sast_signals = list((board_snap.get("signals") or {}).values())
            gadget_fn = _orch_attr("analyze_gadget_reachability", analyze_gadget_reachability)
            gadget_report = await asyncio.to_thread(
                gadget_fn,
                self.root,
                call_supergraph=self.call_supergraph,
                sast_signals=sast_signals,
            )
        self.repo_stats["gadget_reachability"] = _sanitize_ux_value(
            {
                "summary": dict(gadget_report.get("summary") or {}),
                "gadgets": list(gadget_report.get("gadgets") or ())[:60],
                "dependencies_count": len(gadget_report.get("dependencies_scanned") or ()),
            },
            self.root,
        )

        # 4. Fullstack frontend <-> backend gaps.
        if phase0_result is not None:
            fs_report = phase0_result.fullstack_report or {}
        else:
            fs_fn = _orch_attr("analyze_fullstack_gaps", analyze_fullstack_gaps)
            fs_report = await asyncio.to_thread(fs_fn, self.root, route_matrix=scoped_matrix)
        fs_seeds = build_fullstack_slice_seeds(fs_report)
        self._fullstack_seeds = _sanitize_ux_value(fs_seeds[:40], self.root)
        self.repo_stats["fullstack_gaps"] = _sanitize_ux_value(
            {
                "summary": dict(fs_report.get("summary") or {}),
                "frontend_only_authz_gaps": list(fs_report.get("frontend_only_authz_gaps") or ())[
                    :40
                ],
                "stored_dom_xss_candidates": list(fs_report.get("stored_dom_xss_candidates") or ())[
                    :40
                ],
                "client_sinks": list(fs_report.get("client_sinks") or ())[:40],
                "slice_seeds": self._fullstack_seeds,
            },
            self.root,
        )

        # 5. Interprocedural cross-function taint analysis (best-effort, off the event loop).
        await self._run_interproc_taint_analysis()

    async def _run_artifact_audit(self) -> None:
        """Lazily scan compiled artifacts and Dockerfiles (non-fatal, skipped when empty)."""
        try:
            from ...artifact_auditor import audit_compiled_artifacts
        except ImportError:
            return
        try:
            report = await asyncio.to_thread(audit_compiled_artifacts, self.root)
        except Exception as exc:
            await self._warn(f"Artifact audit skipped: {exc}")
            return
        if not isinstance(report, Mapping):
            return
        summary = dict(report.get("summary") or {}) if isinstance(report.get("summary"), Mapping) else {}
        raw_findings = [dict(item) for item in (report.get("findings") or ()) if isinstance(item, Mapping)]
        artifacts_scanned = list(report.get("artifacts_scanned") or ())
        if int(summary.get("artifacts_scanned") or 0) == 0 and not raw_findings:
            return
        sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        raw_findings.sort(
            key=lambda item: (
                -sev_rank.get(str(item.get("severity") or "").lower(), 0),
                str(item.get("artifact_path") or ""),
                int(item.get("line_start") or 0),
                str(item.get("rule_id") or ""),
            )
        )
        safe_artifact_findings = _sanitize_ux_value(raw_findings[:40], self.root)
        self.repo_stats["artifact_audit"] = _sanitize_ux_value(
            {
                "summary": summary,
                "artifacts_scanned": artifacts_scanned[:50],
                "findings": raw_findings[:40],
            },
            self.root,
        )
        # Promote deterministic critical/high compiled-artifact findings to the blackboard
        # so they surface in Findings API, SARIF, HTML reports, and UI with zero LLM cost.
        board = getattr(self, "board", None)
        if board is not None and isinstance(safe_artifact_findings, list):
            cwe_by_prefix = (
                ("JVM-JNDI-", "CWE-917"),
                ("JVM-DESER-", "CWE-502"),
                ("JVM-SCA-LOG4J", "CWE-502"),
                ("JVM-GADGET-", "CWE-502"),
                ("DOCKER-EXPOSE-", "CWE-200"),
                ("DOCKER-PIPE-SH-", "CWE-494"),
                ("DOCKER-USER-ROOT-", "CWE-250"),
                ("PY-PTH-EXEC-", "CWE-94"),
                ("PY-PYC-EXEC-", "CWE-94"),
                ("PY-PYC-CMD-", "CWE-78"),
                ("PY-PYC-DESER-", "CWE-502"),
                ("PY-SETUP-HOOK-", "CWE-94"),
            )
            seen_keys: set[tuple[str, str, int, str]] = set()
            promoted = 0
            for item in safe_artifact_findings:
                if promoted >= 12 or not isinstance(item, Mapping):
                    continue
                sev = str(item.get("severity") or "").strip().lower()
                if sev not in {"critical", "high"}:
                    continue
                art_path = str(item.get("artifact_path") or "").strip()
                rule_id = str(item.get("rule_id") or "ARTIFACT-RULE").strip()
                line_start = max(1, int(item.get("line_start") or 1))
                indicator = str(item.get("indicator") or "").strip()
                dedup_key = (art_path, rule_id, line_start, indicator)
                if not art_path or dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)
                cwe_id = str(item.get("cwe_id") or "").strip().upper() or next(
                    (cwe for prefix, cwe in cwe_by_prefix if rule_id.upper().startswith(prefix)),
                    "",
                )
                title = str(item.get("title") or f"{rule_id} in {art_path}").strip()
                desc = str(item.get("description") or item.get("detail") or title).strip()
                if indicator and indicator not in title:
                    title = f"{title} ({indicator})"
                fid_hash = hashlib.sha256(
                    f"{art_path}:{rule_id}:{line_start}:{indicator}".encode()
                ).hexdigest()[:12]
                cand = CandidateFinding(
                    finding_id=f"artifact-{fid_hash}",
                    slice_id=None,
                    author_agent_id="artifact-auditor",
                    title=title[:240],
                    vulnerability_type=rule_id,
                    cwe_id=cwe_id or None,
                    severity=sev,
                    file_path=art_path,
                    line_start=line_start,
                    line_end=line_start,
                    summary=f"{desc} [artifact={art_path}, indicator={indicator}]"[:1000],
                    hard_gate_passed=True,
                    critic_verdict="accepted",
                    critic_confidence=0.95,
                    verification_tier="tier_c_static",
                    verification_status="confirmed",
                    verification_artifact={
                        "artifact_audit": dict(item),
                        "deterministic_artifact_finding": True,
                    },
                )
                try:
                    await board.add_finding(cand)
                    promoted += 1
                except ValueError:
                    continue

    async def _run_interproc_taint_analysis(self) -> None:
        self._interproc_taint_chains: list[dict[str, Any]] = []
        self._interproc_sanitized_paths: list[dict[str, Any]] = []
        self._interproc_seeds: list[dict[str, Any]] = []
        if self.call_supergraph is None:
            return
        try:
            from ...interproc_taint import build_interprocedural_taint_report
        except ImportError as exc:
            await self._warn(f"Interprocedural taint analysis unavailable: {exc}")
            return
        try:
            report = await asyncio.to_thread(
                build_interprocedural_taint_report,
                self.root,
                self.call_supergraph,
            )
        except Exception as exc:
            await self._warn(f"Interprocedural taint analysis failed: {exc}")
            return
        if not isinstance(report, Mapping):
            return

        summary = dict(report.get("summary") or {}) if isinstance(report.get("summary"), Mapping) else {}
        raw_chains = [dict(c) for c in (report.get("chains") or ()) if isinstance(c, Mapping)][:40]
        raw_sanitized = [
            dict(s) for s in (report.get("sanitized_paths") or ()) if isinstance(s, Mapping)
        ][:40]

        safe_summary = _sanitize_ux_value(summary, self.root)
        safe_chains = _sanitize_ux_value(raw_chains, self.root)
        safe_sanitized = _sanitize_ux_value(raw_sanitized, self.root)

        self._interproc_taint_chains = safe_chains
        self._interproc_sanitized_paths = safe_sanitized
        self.repo_stats["interproc_taint"] = {
            "summary": safe_summary,
            "chains": safe_chains,
            "sanitized_paths": safe_sanitized,
        }

        seeds: list[dict[str, Any]] = []
        for chain in safe_chains:
            if chain.get("sanitized") is True or chain.get("is_sanitized") is True:
                continue
            hops = chain.get("hops") if isinstance(chain.get("hops"), Sequence) else ()
            files: list[str] = []
            raw_files = chain.get("files") if isinstance(chain.get("files"), Sequence) else ()
            for raw in (
                *raw_files,
                chain.get("source_file"),
                chain.get("sink_file"),
                *(h.get("file_path") for h in hops if isinstance(h, Mapping)),
            ):
                if raw:
                    norm = str(raw).replace("\\", "/").lstrip("./")
                    if norm and norm not in files:
                        files.append(norm)
            hop_count = int(chain.get("hop_count") or len(hops) or len(files) or 0)
            if hop_count < 2 or not files:
                continue
            sev = str(chain.get("severity") or "high").strip().lower()
            cwe = str(chain.get("cwe_id") or chain.get("sink_kind") or "taint").strip()
            sink_label = str(chain.get("sink_label") or chain.get("sink_file") or files[-1]).strip()
            entry_pts = [
                str(ep).strip()
                for ep in (
                    chain.get("entry_point"),
                    chain.get("source_symbol"),
                    chain.get("entrypoint_label"),
                )
                if ep
            ]
            seed_item: dict[str, Any] = {
                "slice_type": "call_chain",
                "priority": "P0" if sev in _HIGH_SEVERITIES else "P1",
                "title": f"Interproc {cwe}: {sink_label}"[:240],
                "target_files": files[:8],
                "entry_points": entry_pts[:4],
            }
            if chain.get("access_path") is not None:
                seed_item["access_path"] = chain.get("access_path")
            if isinstance(chain.get("dispatch_hops"), Sequence) and not isinstance(
                chain.get("dispatch_hops"), (str, bytes)
            ):
                seed_item["dispatch_hops"] = list(chain["dispatch_hops"])
            if isinstance(chain.get("closure_hops"), Sequence) and not isinstance(
                chain.get("closure_hops"), (str, bytes)
            ):
                seed_item["closure_hops"] = list(chain["closure_hops"])
            if isinstance(chain.get("step_locations"), Sequence) and not isinstance(
                chain.get("step_locations"), (str, bytes)
            ):
                seed_item["step_locations"] = list(chain["step_locations"])
            seeds.append(seed_item)
            if len(seeds) >= 20:
                break
        self._interproc_seeds = seeds

    async def _seed_offline_signals(self, builtin_sinks: Sequence[dict]) -> int:
        if self.baseline_completed or not self.config.use_offline_vuln_db:
            return 0
        has_sandbox = self.sandbox is not None or bool(
            getattr(self, "_baseline_had_sandbox", False)
        )
        # In sandboxed runs, avoid duplicating real SAST signals with generic builtin_sinks,
        # but still surface offline rules covering patterns Semgrep misses (templates / file:// denylists).
        sandbox_supplemental_rules = frozenset(
            {
                "template-xss-safe-filter",
                "incomplete-file-uri-denylist",
                "headless-browser-unvalidated-url-scheme",
            }
        )
        existing_signals = (await self.board.to_snapshot()).get("signals") or {}
        seen_locs = {
            (
                str(s.get("file_path") or "").replace("\\", "/"),
                int(s.get("line_start") or 0),
                str(s.get("cwe_id") or s.get("rule_id") or ""),
            )
            for s in existing_signals.values()
        }
        sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        candidates: list[dict] = []
        for hit in (self.recon_model or {}).get("offline_hits") or ():
            pattern_id = str(hit.get("pattern_id") or "offline_pattern")
            if has_sandbox and pattern_id not in sandbox_supplemental_rules:
                continue
            file_path = str(hit.get("file_path") or "").replace("\\", "/")
            if not file_path or TEST_PATH.search(file_path):
                continue
            if self.in_scope_files is not None and file_path not in self.in_scope_files:
                continue
            candidates.append(
                {
                    "tool_name": "offline_vuln_db",
                    "rule_id": pattern_id,
                    "cwe_id": hit.get("cwe_id"),
                    "severity": str(hit.get("severity") or "medium").lower(),
                    "file_path": file_path,
                    "line": max(1, int(hit.get("line") or 1)),
                    "message": str(hit.get("title") or pattern_id or "Offline vulnerability match"),
                    "snippet": str(hit.get("snippet") or "")[:240],
                }
            )
        if has_sandbox and not candidates:
            return 0
        for bs in () if has_sandbox else builtin_sinks:
            file_path = str(bs.get("file_path") or "").replace("\\", "/")
            if not file_path or TEST_PATH.search(file_path):
                continue
            if self.in_scope_files is not None and file_path not in self.in_scope_files:
                continue
            rule_id = str(bs.get("pattern_id") or "builtin_sink")
            candidates.append(
                {
                    "tool_name": "builtin_sink",
                    "rule_id": rule_id,
                    "cwe_id": bs.get("cwe_id"),
                    "severity": str(bs.get("severity") or "high").lower(),
                    "file_path": file_path,
                    "line": max(1, int(bs.get("line") or 1)),
                    "message": str(bs.get("title") or rule_id or "Built-in dangerous sink"),
                    "snippet": str(bs.get("snippet") or "")[:240],
                }
            )
        candidates.sort(
            key=lambda item: (
                -sev_rank.get(item["severity"], 0),
                0 if item["tool_name"] == "offline_vuln_db" else 1,
                item["file_path"],
                item["line"],
                item["rule_id"],
            )
        )
        added = 0
        tools_used: set[str] = set()
        for item in candidates:
            if added >= 120:
                break
            loc_key = (item["file_path"], item["line"], str(item["cwe_id"] or item["rule_id"]))
            if loc_key in seen_locs:
                continue
            digest = hashlib.sha256(
                f"{item['tool_name']}:{item['rule_id']}:{item['file_path']}:{item['line']}".encode()
            ).hexdigest()[:16]
            signal_id = f"off-{digest}"
            if signal_id in existing_signals:
                continue
            seen_locs.add(loc_key)
            existing_signals[signal_id] = item
            sig = SastSignal(
                signal_id=signal_id,
                tool_name=item["tool_name"],
                rule_id=item["rule_id"],
                cwe_id=item["cwe_id"],
                severity=item["severity"],
                file_path=item["file_path"],
                line_start=item["line"],
                line_end=item["line"],
                message=item["message"],
                snippet=item["snippet"],
                cluster_key=f"{item['cwe_id'] or item['rule_id']}:{item['file_path']}",
            )
            await self.board.add_signal(sig)
            tools_used.add(item["tool_name"])
            added += 1
        if added > 0 and self.repo_stats.get("baseline_scan_source") != "host_static_fallback":
            if has_sandbox:
                baseline_stats = dict(self.repo_stats.get("baseline_sast") or {})
                tools_executed = list(baseline_stats.get("tools_executed") or ())
                if "offline_vuln_db" not in tools_executed:
                    tools_executed.append("offline_vuln_db")
                baseline_stats["tools_executed"] = tools_executed
                self.repo_stats["baseline_sast"] = baseline_stats
            else:
                self.repo_stats["baseline_sast"] = {
                    "tools_executed": sorted(tools_used),
                    "skipped_reason": "No task sandbox (offline fallback signals seeded)",
                }
        return added

    async def _refresh_call_chains_and_summaries(self, *, allow_llm_summaries: bool = True) -> None:
        if self.call_supergraph is None:
            return
        max_hops = (
            6
            if self.config.audit_profile == "quick"
            else 10
            if self.config.audit_profile in {"deep", "ensemble"}
            else 8
        )
        entrypoints = list((self.recon_model or {}).get("entrypoints") or ())
        sinks: list[dict] = list((self.recon_model or {}).get("offline_hits") or ())
        snapshot = await self.board.to_snapshot()
        for sig in snapshot.get("signals", {}).values():
            sinks.append(
                {
                    "file_path": sig["file_path"],
                    "line": sig["line_start"],
                    "pattern_id": sig["rule_id"],
                    "cwe_id": sig.get("cwe_id"),
                    "severity": sig.get("severity", "high"),
                }
            )
        seen_sink_locs = {
            (str(s.get("file_path") or "").replace("\\", "/"), int(s.get("line") or 0))
            for s in sinks
        }
        builtin_sinks = await asyncio.to_thread(self.call_supergraph.discover_builtin_sinks)
        for bs in builtin_sinks:
            loc = (bs["file_path"], bs["line"])
            if loc not in seen_sink_locs:
                sinks.append(bs)
                seen_sink_locs.add(loc)
        await self._seed_offline_signals(builtin_sinks)
        new_chains = await asyncio.to_thread(
            self.call_supergraph.trace_multi_hop_chains,
            entrypoints,
            sinks,
            max_hops=max_hops,
            max_chains=60,
        )
        existing_ids = {c.chain_id for c in self.call_chains}
        for chain_item in new_chains:
            if chain_item.chain_id not in existing_ids:
                self.call_chains.append(chain_item)
                existing_ids.add(chain_item.chain_id)
        self.repo_stats["call_chains"] = [c.to_dict() for c in self.call_chains[:60]]
        if not self.call_chains:
            return
        cache = SemanticCache()
        project_key = self.root.name
        hydrated_summaries = dict(self.compositional_summaries)
        summaries = await asyncio.to_thread(
            self.call_supergraph.compute_compositional_summaries,
            self.call_chains,
            semantic_cache=cache,
            project_key=project_key,
        )
        for sym_key, mem_rec in hydrated_summaries.items():
            fresh = summaries.get(sym_key)
            if fresh is None:
                summaries[sym_key] = mem_rec
                continue
            if (
                getattr(fresh, "tier", None) != "llm"
                and getattr(mem_rec, "content_sha256", "") == getattr(fresh, "content_sha256", "")
                and getattr(mem_rec, "callee_summary_sha256", "")
                == getattr(fresh, "callee_summary_sha256", "")
            ):
                summaries[sym_key] = mem_rec
        if (
            allow_llm_summaries
            and self.config.enable_llm_summaries
            and self.config.audit_profile != "quick"
            and any(c.hop_count >= 2 for c in self.call_chains)
            and not self.budget_limited
            and not self.cancel.is_set()
        ):
            ambiguous = [
                rec for rec in summaries.values() if rec.is_ambiguous_bridge and rec.tier != "llm"
            ][:8]
            sem = asyncio.Semaphore(max(1, min(self.config.max_concurrency, 4)))

            async def _run_summary(idx: int, rec: Any) -> None:
                if self.budget_limited or self.cancel.is_set():
                    return
                async with sem:
                    if self.budget_limited or self.cancel.is_set():
                        return
                    llm_out = await self._summarize_ambiguous_symbol(idx, rec)
                    if llm_out is not None:
                        merged = _merge_llm_summary(rec, llm_out)
                        summaries[rec.symbol_key] = merged
                        await asyncio.to_thread(
                            cache.put_summary,
                            merged.symbol_key,
                            merged.content_sha256,
                            merged.to_dict(),
                            merged.callee_summary_sha256,
                            project_key=project_key,
                            tier="llm",
                        )

            await asyncio.gather(*(_run_summary(idx, rec) for idx, rec in enumerate(ambiguous)))
        self.compositional_summaries = summaries
        for key, rec in summaries.items():
            hydrated_rec = hydrated_summaries.get(key)
            if (
                hydrated_rec is not None
                and getattr(hydrated_rec, "content_sha256", "")
                == getattr(rec, "content_sha256", "")
                and getattr(hydrated_rec, "callee_summary_sha256", "")
                == getattr(rec, "callee_summary_sha256", "")
                and await self.board.get_function_summary(key) is not None
            ):
                continue
            await self.board.put_function_summary(rec.to_blackboard_summary())

    async def _summarize_ambiguous_symbol(self, idx: int, rec: Any) -> dict[str, Any] | None:
        if self.call_supergraph is None:
            return None
        lines = self.call_supergraph._read_lines(rec.file_path)
        body = "\n".join(lines[max(0, rec.line_start - 1) : min(len(lines), rec.line_end)])[:4000]
        messages = [
            {
                "role": "system",
                "content": (
                    "Summarize dataflow for this ambiguous bridge symbol as compact JSON with keys: "
                    "tainted_params_to_sink (list[str]), tainted_params_to_return (list[str]), "
                    "sanitizers (list[str]), auth_checks (list[str]), sinks_reached (list[str])."
                ),
            },
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "symbol_key": rec.symbol_key,
                        "signature": rec.signature,
                        "source": body,
                    },
                    ensure_ascii=False,
                ),
            },
        ]
        try:
            content = ""
            async for chunk in self.gateway.stream(
                ModelRole.ARCHITECT,
                f"summarizer-{idx}",
                messages,
                temperature=self.config.audit_temperature,
                max_tokens=1200,
            ):
                if chunk.get("type") == "done":
                    content = str(chunk.get("content") or "")
            if not content:
                return None
            stripped = content.strip()
            if stripped.startswith("```"):
                stripped = re.sub(r"^```(?:json)?\s*|\s*```$", "", stripped, flags=re.S).strip()
            try:
                parsed = json.loads(stripped)
            except ValueError:
                start = stripped.find("{")
                end = stripped.rfind("}")
                if start == -1 or end <= start:
                    return None
                parsed = json.loads(stripped[start : end + 1])
            return parsed if isinstance(parsed, dict) else None
        except (ValueError, RuntimeError):
            return None

    async def _baseline_scans(self, languages: list[str]) -> None:
        external_rules = self.external_pack.external_rules()
        sast_runner = (
            _orch_attr("BaselineSastRunner", BaselineSastRunner)(self.sandbox, external_rules=external_rules)
            if external_rules
            else _orch_attr("BaselineSastRunner", BaselineSastRunner)(self.sandbox)
        )
        baseline = await sast_runner.run(languages)
        self.repo_stats["baseline_sast"] = {
            "tools_executed": baseline.tools_executed,
            "tools_skipped": baseline.tools_skipped,
            "errors": baseline.errors,
            "duration_ms": baseline.duration_ms,
        }
        for signal in baseline.signals:
            if self.in_scope_files is None or signal.file_path in self.in_scope_files:
                await self.board.add_signal(signal)
        for warning in baseline.errors:
            await self._warn(warning)
        if self._taint_engine_skipped():
            return
        await self._prepare_taint(languages)
        if self.taint_ready:
            await self._ingest_taint(await self.taint_backend.run_taint_analysis(self.sandbox))

    async def _prepare_taint(self, languages: list[str]) -> None:
        if self._taint_engine_skipped():
            return
        self.taint_backend = _orch_attr("create_taint_backend", create_taint_backend)(self.config.engine_mode)
        if self.taint_backend is not None:
            build = await self.taint_backend.build(self.sandbox, languages)
            self.taint_ready = build.available and build.built
            for warning in [*build.warnings, *build.errors]:
                await self._warn(warning)

    async def _ingest_taint(self, result: TaintBackendResult, *, custom: bool = False) -> None:
        for warning in [*result.warnings, *result.errors]:
            await self._warn(warning)
        paths = defaultdict(set)
        lifted = 0
        existing_chain_ids = {c.chain_id for c in self.call_chains}
        for flow in result.flows:
            locations = " -> ".join(
                f"{s['file_path']}:{s['line']} {s['symbol']}" for s in flow.steps
            )
            paths[flow.rule_id, flow.sink_file, flow.sink_line].add(locations)
            flow_files = list(dict.fromkeys(s["file_path"] for s in flow.steps))
            if len(flow.steps) >= 2 and len(flow_files) >= 2:
                chain_id = f"taint-{flow.backend}-{flow.rule_id}-{flow.sink_file}:{flow.sink_line}"
                if chain_id not in existing_chain_ids:
                    hops: list[dict[str, Any]] = [
                        {
                            "symbol_id": f"{s['file_path']}:{s['line']}:{s['symbol']}",
                            "symbol": s["symbol"],
                            "file_path": s["file_path"],
                            "line": s["line"],
                            "line_start": s["line"],
                            "line_end": s["line"],
                            "edge_kind": "entrypoint" if idx == 0 else "direct",
                        }
                        for idx, s in enumerate(flow.steps)
                    ]
                    self.call_chains.insert(
                        0,
                        TracedCallChain(
                            chain_id=chain_id,
                            entrypoint_id=hops[0]["symbol_id"],
                            entrypoint_label=flow.source_symbol,
                            entrypoint_file=flow.source_file,
                            sink_id=hops[-1]["symbol_id"],
                            sink_label=f"{flow.sink_file}:{flow.sink_line} {flow.rule_id}",
                            sink_file=flow.sink_file,
                            sink_line=flow.sink_line,
                            hops=hops,
                            files=flow_files,
                            edge_kinds=["direct"] * (len(hops) - 1),
                            guards_along_chain=[],
                            hop_count=len(hops),
                            cwe_id=flow.cwe_id,
                            pattern_id=flow.rule_id,
                            severity=(flow.severity or "high").lower(),
                        ),
                    )
                    existing_chain_ids.add(chain_id)
                    lifted += 1
        if lifted:
            self.repo_stats["call_chains"] = [c.to_dict() for c in self.call_chains[:60]]
        known = (await self.board.to_snapshot())["signals"]
        for signal in result.signals:
            if self.in_scope_files is not None and signal.file_path not in self.in_scope_files:
                continue
            evidence = paths[signal.rule_id, signal.file_path, signal.line_start]
            prior = known.get(signal.signal_id)
            previous = prior["message"].splitlines() if prior else []
            if custom and evidence.difference(previous):
                self.p0_signals.add(signal.signal_id)
            if previous or evidence:
                lines = dict.fromkeys([*previous, *signal.message.splitlines(), *sorted(evidence)])
                signal = signal.model_copy(update={"message": "\n".join(lines)})
            await self.board.add_signal(signal)

    async def _architect(self) -> None:
        snapshot = await self.board.to_snapshot()
        if self.architect_completed and snapshot["slices"]:
            await self._restore_resume_slices(snapshot)
            await self._save_orchestrator_checkpoint("phase", "architect_complete")
            return
        resolved = self.external_pack.resolve_prompt(
            "architect", select_architect_prompt(self.audit_domain)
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
        task = {
            "task": architect_task_text,
            "languages": self.repo_stats["languages"],
            "sandbox_available": self.sandbox is not None,
        }
        if self.recon_model:
            recon_context = format_recon_prompt_context(self.recon_model, max_chars=4500)
            if recon_context:
                task["recon_context"] = recon_context
        truth_digest = format_truth_prompt_digest(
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
            await self._agent(
                ModelRole.ARCHITECT,
                "Architect",
                self._localize_prompt(resolved.content),
                task,
                iterations=30,
                resume_checkpoint=architect,
                is_external_prompt=resolved.is_external,
            )
        snapshot = await self.board.to_snapshot()
        custom = CustomTaintSpec.model_validate(snapshot["taint_spec"])
        validated_taint_spec: ProjectTaintSpec | None = None
        if custom.sources or custom.sinks or custom.sanitizers:
            try:
                validated_taint_spec = ProjectTaintSpec.model_validate(custom)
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
            (SastSignal.model_validate(s) for s in snapshot["signals"].values()),
            (AuditSlice.model_validate(s) for s in snapshot["slices"].values()),
            p0_signals=self.p0_signals,
            target_files=self.in_scope_files if self._effective_target_files is not None else None,
            recon_model=self.recon_model,
            call_chains=merged_call_chains or self.call_chains,
            coverage_ledger=self.coverage_ledger,
            truth_anomalies=_orch_attr("_extract_truth_anomalies", _extract_truth_anomalies)(getattr(self, "framework_truth", None)),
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
        self.board = await AuditBlackboard.from_snapshot(snapshot, self.task_dir)
        self.board.artifacts = artifacts

    async def _apply_diff_scope(self) -> None:
        if not self.config.diff_base:
            return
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
                self._diff_scope = DiffScope(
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

        diff_scope = await asyncio.to_thread(
            _orch_attr("resolve_git_diff_scope", resolve_git_diff_scope),
            self.root,
            self.config.diff_base,
        )
        self._diff_scope = diff_scope
        expanded = await asyncio.to_thread(
            expand_diff_with_callers, self.root, diff_scope.changed_files
        )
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

    async def _restore_resume_slices(self, snapshot: dict) -> None:
        self.slices = sorted(
            (AuditSlice.model_validate(s) for s in snapshot["slices"].values()),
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
                and (item.slice_type != "variant_expansion" or active_variants < MAX_VARIANT_SLICES)
            ):
                item.status = "pending"
                active += 1
                active_variants += item.slice_type == "variant_expansion"
            await self.board.add_slice(item)
        self.repo_stats["slices_skipped_scope"] = sum(
            s.status == "skipped_scope" for s in self.slices
        )
