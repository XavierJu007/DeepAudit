"""Wave 19b Shard 8 coverage tests for core audit engine modules.

Targets:
- app.services.audit_engine.agents.stages.memory_checkpoint
- app.services.audit_engine.call_chain.path_finder
- app.services.audit_engine.evidence_prefetch
- app.services.audit_engine.route_matrix_pkg.python_extractor
- app.services.audit_engine.workspace_loader
"""

from __future__ import annotations

import ast
import asyncio
import io
import os
import shutil
import subprocess
import sys
import zipfile
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any, Literal

import httpx
import pytest

from app.models.project import Project
from app.services.archive import ArchiveError
from app.services.audit_engine import evidence_prefetch, slice_memory, workspace_loader
from app.services.audit_engine.agents.budget import AuditTokenBudget
from app.services.audit_engine.agents.stages import memory_checkpoint as mc_mod
from app.services.audit_engine.agents.stages.memory_checkpoint import (
    MemoryCheckpointMixin,
    _compute_file_hashes,
    _strip_review_fields_for_slice_memory,
)
from app.services.audit_engine.blackboard import (
    AuditBlackboard,
    AuditSlice,
    CandidateFinding,
    EvidenceStep,
    FunctionSummary,
    SastSignal,
)
from app.services.audit_engine.call_chain import graph_builder, path_finder
from app.services.audit_engine.call_chain.models import (
    CompositionalSummaryRecord,
    SupergraphEdge,
    TracedCallChain,
    _SymbolNode,
)
from app.services.audit_engine.call_chain.path_finder import (
    _analyze_python_param_flow,
    _merge_llm_summary,
)
from app.services.audit_engine.evidence_prefetch import (
    ToolResultMemo,
    _canonical_key,
    _collect_java_mappers,
    _extract_direct_callee_snippets,
    _extract_mybatis_snippets,
    _extract_route_authz_rows,
    _extract_truth_sections,
    _item_to_mapping,
    _mask_config_value,
    _norm_rel_path,
    _safe_resolve_under,
    build_slice_prefetch_packet,
)
from app.services.audit_engine.pipeline import AgentTreeNodeRecord, AuditPipelineConfig
from app.services.audit_engine.route_matrix_pkg.python_extractor import (
    _apply_py_include_edges,
    _extract_python_routes,
    _py_resolve_module_file,
    _py_router_prefix_and_guards,
)
from app.services.audit_engine.runtime.tool_protocol import ToolExecutionResult
from app.services.audit_engine.workspace_loader import (
    cleanup_workspace,
    load_project_workspace,
    resolve_git_commit_sha,
    resolve_git_diff_scope,
    validate_branch_name,
    workspace_fingerprint,
)
from app.services.git_ssh_service import GitSSHOperations

# ---------------------------------------------------------------------------
# Shared helpers & deterministic stubs
# ---------------------------------------------------------------------------


def _patch_memory_cls(monkeypatch: pytest.MonkeyPatch, cls: type[Any]) -> None:
    """Patch ProjectSecurityMemory on both stage module and orchestrator if loaded."""
    monkeypatch.setattr(mc_mod, "ProjectSecurityMemory", cls)
    orch = sys.modules.get("app.services.audit_engine.agents.orchestrator")
    if orch is not None and hasattr(orch, "ProjectSecurityMemory"):
        monkeypatch.setattr(orch, "ProjectSecurityMemory", cls)


_VerificationTier = Literal[
    "tier_a_live_verified",
    "tier_a_poc",
    "tier_b_script",
    "tier_c_static",
    "legacy_verified",
    "unreproducible",
    "unverified",
]
_CriticVerdict = Literal["accepted", "downgraded", "rejected_fp"]


def _make_candidate(
    finding_id: str,
    *,
    slice_id: str = "sl-1",
    file_path: str = "app/main.py",
    severity: str = "high",
    hard_gate_passed: bool = True,
    verification_tier: _VerificationTier = "unverified",
    critic_verdict: _CriticVerdict | None = None,
    author_agent_id: str = "hunter-1",
) -> CandidateFinding:
    return CandidateFinding(
        finding_id=finding_id,
        title=f"Issue {finding_id}",
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity=severity,
        slice_id=slice_id,
        file_path=file_path,
        line_start=1,
        line_end=3,
        summary="Unsanitized SQL query",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="sink",
                file_path=file_path,
                line_start=1,
                line_end=3,
                symbol="run_query",
                code_snippet="cursor.execute(q)",
                explanation="sink",
            )
        ],
        hard_gate_passed=hard_gate_passed,
        verification_tier=verification_tier,
        critic_verdict=critic_verdict,
        author_agent_id=author_agent_id,
    )


def _make_zip_bytes(entries: Sequence[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


class _FakeIndex:
    def __init__(self, files: Sequence[str]) -> None:
        self._files = list(files)

    def file_paths(self) -> list[str]:
        return list(self._files)


class _FakeCoverageLedger:
    def __init__(self) -> None:
        self.analyzed: list[str] = []

    def mark_analyzed(self, rel_path: str) -> None:
        self.analyzed.append(rel_path)


class _FakeKVTracker:
    def to_dict(self) -> dict[str, Any]:
        return {"hit_rate": 0.75, "hits": 3, "misses": 1}


class _MemoryHost(MemoryCheckpointMixin):
    """Minimal typed host exercising MemoryCheckpointMixin against real AuditBlackboard."""

    def __init__(
        self,
        root: Path,
        task_dir: Path,
        board: Any,
        config: AuditPipelineConfig,
    ) -> None:
        self.config = config
        self.root = root
        self.task_dir = task_dir
        self.board = board
        self.index: Any = _FakeIndex([])
        self.in_scope_files: set[str] | None = None
        self.phase: Any = "hunting"
        self.status = "running"
        self.error: str | None = None
        self.warnings: list[str] = []
        self.events: list[tuple[str, str, dict[str, Any]]] = []
        self.repo_stats: dict[str, Any] = {"indexed_files": 2}
        self.recon_model: dict[str, Any] | None = None
        self.p0_signals: set[str] = {"sig-p0"}
        self.degraded = False
        self.degraded_reason: str | None = None
        self.engine_selection: dict[str, Any] | None = {"taint": "native"}
        self.steering_directives: list[str] = []
        self.engine_overrides: dict[str, str] = {}
        self.budget = AuditTokenBudget(cap=10000)
        self.checkpoint_lock = asyncio.Lock()
        self._last_checkpoint_board: dict[str, Any] | None = None
        self._checkpoint_warning_count = 0
        self.agent_checkpoints: dict[str, dict[str, Any]] = {}
        self.slice_checkpoints: dict[str, dict[str, Any]] = {}
        self.finding_checkpoints: dict[tuple[str, str], dict[str, Any]] = {}
        self.baseline_completed = False
        self.architect_completed = False
        self._ensemble_state: dict[str, Any] = {}
        self._hybrid_joern_flows_by_slice: dict[str, list[dict[str, Any]]] = {}
        self._hybrid_joern_flows: list[dict[str, Any]] = []
        self._arbitrations: list[dict[str, Any]] = []
        self._dual_critic_decisions: list[dict[str, Any]] = []
        self._dual_critic_arbitrations = 0
        self._last_progress_signature: tuple[Any, ...] | None = None
        self._last_progress_at = ""
        self._run_started: float | None = 10.0
        self._prior_duration_ms = 250
        self._triage_memory_digest = ""
        self._scope_file_hashes: dict[str, str] = {}
        self._auth_config_fp: str | None = None
        self.compositional_summaries: dict[str, Any] = {}
        self.coverage_ledger: Any = _FakeCoverageLedger()
        self.cancel = asyncio.Event()
        self.budget_limited = False
        self.audit_domain = "security"
        self.on_state_sync: Any = None
        self.on_checkpoint: Any = None
        self.root_node = AgentTreeNodeRecord(
            agent_id="orchestrator",
            name="Orchestrator",
            role="orchestrator",
            status="running",
        )
        self.nodes: dict[str, AgentTreeNodeRecord] = {"orchestrator": self.root_node}
        self._kv_cache_tracker: Any = None

    async def _warn(self, text: str) -> None:
        self.warnings.append(text)

    async def _event(self, kind: str, message: str, **payload: Any) -> None:
        self.events.append((kind, message, dict(payload)))

    def _mark_superseded(self, slices: list[dict[str, Any]]) -> None:
        return None

    def _refresh_live_confirmation_gate(
        self,
        findings: Sequence[Mapping[str, Any]],
        *,
        slices_completed: int | None = None,
    ) -> dict[str, Any]:
        return {"passed": True, "count": len(findings), "slices_completed": slices_completed}


def _make_symbol(
    sid: str,
    name: str,
    qual: str,
    file_path: str,
    line_start: int,
    line_end: int,
    *,
    kind: str = "function",
    language: str = "python",
    signature: str = "",
    is_entrypoint: bool = False,
    is_declaration: bool = False,
) -> _SymbolNode:
    return _SymbolNode(
        symbol_id=sid,
        name=name,
        qualified_name=qual,
        kind=kind,
        parent_name=None,
        file_path=file_path,
        line_start=line_start,
        line_end=line_end,
        decorators=[],
        language=language,
        family="other",
        signature=signature or f"def {name}(x)",
        is_entrypoint=is_entrypoint,
        is_declaration=is_declaration,
    )


def _register_symbol(graph: graph_builder.CallSupergraph, sym: _SymbolNode) -> None:
    graph.symbols[sym.symbol_id] = sym
    graph.by_file[sym.file_path].append(sym.symbol_id)
    graph.by_name[sym.name].append(sym.symbol_id)


# ---------------------------------------------------------------------------
# 1. memory_checkpoint.py
# ---------------------------------------------------------------------------


class TestMemoryCheckpointCoverage:
    def test_compute_file_hashes_edge_cases_and_oserror(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        good = tmp_path / "app" / "ok.py"
        good.parent.mkdir(parents=True)
        good.write_text("print('hi')\n", encoding="utf-8")
        err_file = tmp_path / "app" / "boom.py"
        err_file.write_text("secret = 1\n", encoding="utf-8")
        err_resolved = err_file.resolve()

        orig_open = Path.open

        def flaky_open(self: Path, *args: Any, **kwargs: Any) -> Any:
            if self == err_resolved:
                raise OSError("permission denied")
            return orig_open(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", flaky_open)

        hashes = _compute_file_hashes(
            tmp_path,
            [
                "",
                "   ",
                "././app/ok.py",
                "app/ok.py",
                "../escape.py",
                "app/missing.py",
                "app/boom.py",
            ],
        )
        assert list(hashes.keys()) == ["app/ok.py"]
        assert len(hashes["app/ok.py"]) == 64

    def test_strip_review_fields_removes_review_keys(self) -> None:
        raw = {
            "finding_id": "F-1",
            "title": "SQLi",
            "critic_verdict": "accepted",
            "fingerprint": "abc",
            "blind_repro": {"ok": True},
        }
        cleaned = _strip_review_fields_for_slice_memory(raw)
        assert cleaned["finding_id"] == "F-1"
        assert cleaned["hard_gate_passed"] is True
        assert "critic_verdict" not in cleaned
        assert "fingerprint" not in cleaned
        assert "blind_repro" not in cleaned

    async def test_snapshot_restore_and_slice_state_persistence(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path / "repo"
        root.mkdir()
        task_dir = tmp_path / "task"
        task_dir.mkdir()
        board = AuditBlackboard("task-mem-1", task_dir)
        cfg = AuditPipelineConfig(project_root=root, task_id="task-mem-1", project_id="proj-1")
        host = _MemoryHost(root, task_dir, board, cfg)
        host.budget.cost_known = False
        host.budget.has_observed_cost = False
        host.steering_directives = ["focus auth"]
        host.engine_overrides = {"sast": "skip"}
        host.status = "completed"
        sl = AuditSlice(
            slice_id="sl-1",
            slice_type="entrypoint_module",
            title="API slice",
            priority="P0",
            target_files=["app/main.py"],
            status="completed",
            duration_ms=1200,
        )
        await board.add_slice(sl)
        cand = _make_candidate("F-1", critic_verdict="accepted", verification_tier="tier_a_poc")
        await board.add_finding(cand)

        saved_ckpts: list[dict[str, Any]] = []
        synced: list[Any] = []

        async def save_ckpt(payload: dict[str, Any]) -> None:
            saved_ckpts.append(payload)

        async def sync_fn(res: Any) -> None:
            synced.append(res)

        host.on_checkpoint = save_ckpt
        host.on_state_sync = sync_fn
        monkeypatch.setattr(mc_mod, "monotonic", lambda: 12.5)

        result = await host._save_orchestrator_checkpoint("phase", "done")
        assert result is not None
        assert result.security_score == 85
        assert result.usage.cost_usd is None
        assert result.blackboard_notes["steering_directives"] == ["focus auth"]
        assert result.blackboard_notes["engine_overrides"] == {"sast": "skip"}
        assert len(synced) == 1
        assert len(saved_ckpts) == 1

        # _save_slice_state updates _last_checkpoint_board when present.
        await host._save_slice_state(sl.model_copy(update={"findings_count": 1}))
        assert host._last_checkpoint_board is not None
        assert host._last_checkpoint_board["slices"]["sl-1"]["findings_count"] == 1
        assert saved_ckpts[-1]["checkpoint_type"] == "slice_state"

        # Restore rejects mismatched task_id.
        bad_state = dict(saved_ckpts[0]["state_data"])
        bad_state["blackboard"] = {**bad_state["blackboard"], "task_id": "other-task"}
        with pytest.raises(ValueError, match="another task"):
            await host._restore(bad_state)

        # Restore recovers hybrid_joern, arbitrations, dual_critic_decisions, telemetry,
        # slice_checkpoints fallback, child budget, completed compaction, and active v1 ckpt.
        restored_host = _MemoryHost(root, task_dir, AuditBlackboard("task-mem-1", task_dir), cfg)
        restore_state = dict(saved_ckpts[0]["state_data"])
        restore_state["repo_stats"] = {
            "recon_model": {"summary": {"poisoning_alerts_count": 2}},
            "hybrid_joern": {
                "flows_by_slice": {"sl-1": [{"id": "flow-1"}], "bad": "skip"},
                "cpg_taint_flows": [{"id": "flow-1"}, "skip"],
            },
            "arbitrations": [{"dual_critic_dispute": True}, {"dual_critic_dispute": False}],
            "dual_critic_decisions": [
                {"escalated_to_arbiter": True},
                {"escalated_to_arbiter": True},
            ],
            "stage_telemetry": {"last_progress_at": "2027-01-01T00:00:00+00:00"},
        }
        restore_state["slice_checkpoints"] = {
            "sl-active": {
                "version": 1,
                "agent_id": "hunter-active",
                "status": "failed",
                "state": {"cursor": 1},
                "finding_ids": ["F-9"],
                "budget": restored_host.budget.snapshot(),
            }
        }
        restore_state["nodes"] = {
            "orchestrator": host.root_node.orchestrator_checkpoint(),
            "hunter-done": AgentTreeNodeRecord(
                agent_id="hunter-done",
                name="Done",
                role="hunter",
                status="completed",
                checkpoint_state={"version": 1, "state": {"big": True}},
            ).orchestrator_checkpoint(),
            "hunter-active": AgentTreeNodeRecord(
                agent_id="hunter-active",
                name="Active",
                role="hunter",
                status="failed",
                slice_id="sl-active",
                checkpoint_state={},
            ).orchestrator_checkpoint(),
        }
        await restored_host._restore(restore_state)
        assert restored_host._hybrid_joern_flows_by_slice == {"sl-1": [{"id": "flow-1"}]}
        assert restored_host._hybrid_joern_flows == [{"id": "flow-1"}]
        assert restored_host._dual_critic_arbitrations == 2
        assert restored_host._last_progress_at == "2027-01-01T00:00:00+00:00"
        assert "hunter-active" in restored_host.agent_checkpoints
        assert ("hunter", "F-9") in restored_host.finding_checkpoints
        assert restored_host.nodes["hunter-done"].checkpoint_state.get("state") is None

    async def test_hydrate_and_persist_project_security_memory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path / "repo"
        (root / "app").mkdir(parents=True)
        (root / "app" / "ok.py").write_text("def f(x): return x\n", encoding="utf-8")
        (root / "app" / "bb_only.py").write_text("def g(y): return y\n", encoding="utf-8")
        (root / "app" / "incomplete.py").write_text("def h(z): return z\n", encoding="utf-8")
        task_dir = tmp_path / "task"
        task_dir.mkdir()
        board = AuditBlackboard("task-h1", task_dir)
        cfg = AuditPipelineConfig(project_root=root, task_id="task-h1", project_id="proj-1")
        host = _MemoryHost(root, task_dir, board, cfg)
        host.index = _FakeIndex(["app/ok.py", "app/bb_only.py", "app/incomplete.py"])

        # Disabled / no project_id early returns.
        host_off = _MemoryHost(
            root,
            task_dir,
            board,
            AuditPipelineConfig(
                project_root=root,
                task_id="t-off",
                project_id="proj-1",
                enable_project_security_memory=False,
            ),
        )
        await host_off._hydrate_project_security_memory()
        await host_off._persist_project_security_memory()
        assert host_off.repo_stats.get("memory_cache_hits") is None

        recorded_entries: list[list[dict[str, Any]]] = []

        class _MemHappy:
            def format_triage_memory_digest(self, project_id: str) -> str:
                assert project_id == "proj-1"
                return "digest-text"

            def lookup_reusable_summaries(
                self, project_id: str, file_hashes: dict[str, str]
            ) -> dict[str, Any]:
                return {
                    "bad_row": "not-a-dict",
                    "no_summary": {"file_path": "app/ok.py"},
                    "no_fp": {"function_summary": {"signature": "s()"}},
                    "app/ok.py::f": {
                        "file_path": "app/ok.py",
                        "file_sha256": file_hashes["app/ok.py"],
                        "signature": "f(x)",
                        "function_summary": {
                            "line_start": 1,
                            "line_end": 1,
                            "taint_propagation": "x -> sink",
                            "sanitizers": ["escape", ""],
                            "sinks_reached": ["sql_exec"],
                            "auth_checks": ["require_auth"],
                        },
                        "defenses": [
                            "not-a-dict",
                            {"bad": "schema"},
                            {
                                "id": "def-1",
                                "name": "auth",
                                "category": "auth",
                                "file_path": "app/ok.py",
                                "line_start": 1,
                                "scope": "route",
                                "description": "requires login",
                                "confidence": 0.9,
                            },
                        ],
                    },
                    "app/bb_only.py::g": {
                        "file_path": "app/bb_only.py",
                        "file_sha256": file_hashes["app/bb_only.py"],
                        "signature": "g(y)",
                        "function_summary": {
                            "line_start": 1,
                            "line_end": 1,
                            "tainted_params_to_return": ["y"],
                        },
                    },
                }

            def record_verified_summaries(
                self, project_id: str, entries: list[dict[str, Any]], core_version: str = "v11"
            ) -> int:
                recorded_entries.append(entries)
                return len(entries)

        _patch_memory_cls(monkeypatch, _MemHappy)
        await host._hydrate_project_security_memory()
        assert host._triage_memory_digest == "digest-text"
        assert host.repo_stats["memory_cache_hits"] == 2
        assert host.repo_stats["memory_reused_files"] == 2
        assert "app/ok.py::f" in host.compositional_summaries
        assert "app/bb_only.py::g" in host.compositional_summaries

        # Add incomplete slice, blackboard-only summary, and a missing-hash entry.
        await board.add_slice(
            AuditSlice(
                slice_id="sl-inc",
                slice_type="entrypoint_module",
                title="Incomplete",
                priority="P1",
                target_files=["app/incomplete.py"],
                status="failed",
            )
        )
        await board.put_function_summary(
            FunctionSummary(
                symbol_key="app/bb_only.py::extra",
                file_path="app/bb_only.py",
                signature="extra()",
                taint_propagation="none",
                author_agent_id="hunter-1",
            )
        )
        await board.put_function_summary(
            FunctionSummary(
                symbol_key="app/missing.py::m",
                file_path="app/missing.py",
                signature="m()",
                taint_propagation="none",
                author_agent_id="hunter-1",
            )
        )
        await board.put_function_summary(
            FunctionSummary(
                symbol_key="app/incomplete.py::h",
                file_path="app/incomplete.py",
                signature="h()",
                taint_propagation="none",
                author_agent_id="hunter-1",
            )
        )
        # Clear cached hashes so missing_files hashing branch runs.
        host._scope_file_hashes = {}
        host.status = "completed"
        await host._persist_project_security_memory()
        assert host.repo_stats["memory_persisted_entries"] == 3
        persisted_keys = {e["symbol_key"] for e in recorded_entries[0]}
        assert persisted_keys == {"app/ok.py::f", "app/bb_only.py::g", "app/bb_only.py::extra"}

        # Force full reaudit skips lookup, and error branches emit warnings.
        class _MemBroken:
            def format_triage_memory_digest(self, project_id: str) -> str:
                raise RuntimeError("digest boom")

            def lookup_reusable_summaries(
                self, project_id: str, file_hashes: dict[str, str]
            ) -> dict[str, Any]:
                raise RuntimeError("lookup boom")

            def record_verified_summaries(
                self, project_id: str, entries: list[dict[str, Any]], core_version: str = "v11"
            ) -> int:
                raise RuntimeError("persist boom")

        _patch_memory_cls(monkeypatch, _MemBroken)
        host.warnings.clear()
        await host._hydrate_project_security_memory()
        assert any("digest unavailable" in w for w in host.warnings)
        assert any("lookup unavailable" in w for w in host.warnings)
        await host._persist_project_security_memory()
        assert any("persistence unavailable" in w for w in host.warnings)

        host.config = AuditPipelineConfig(
            project_root=root,
            task_id="task-h1",
            project_id="proj-1",
            force_full_reaudit=True,
        )
        host.warnings.clear()
        await host._hydrate_project_security_memory()
        assert any("digest unavailable" in w for w in host.warnings)
        assert not any("lookup unavailable" in w for w in host.warnings)

    async def test_slice_memory_reuse_record_and_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path / "repo"
        (root / "app").mkdir(parents=True)
        (root / "app" / "api.py").write_text("def route(): return 1\n", encoding="utf-8")
        task_dir = tmp_path / "task"
        task_dir.mkdir()
        board = AuditBlackboard("task-sm-1", task_dir)
        cfg = AuditPipelineConfig(project_root=root, task_id="task-sm-1", project_id="proj-sm")
        host = _MemoryHost(root, task_dir, board, cfg)
        host.index = _FakeIndex(["app/api.py"])

        sl = AuditSlice(
            slice_id="sl-api",
            slice_type="entrypoint_module",
            title="API",
            priority="P0",
            target_files=["./app/api.py"],
            status="pending",
        )

        # Ensemble profile short-circuits both reuse and record.
        ens_host = _MemoryHost(
            root,
            task_dir,
            board,
            AuditPipelineConfig(
                project_root=root,
                task_id="task-ens",
                project_id="proj-sm",
                audit_profile="ensemble",
            ),
        )
        assert await ens_host._try_reuse_slice_from_memory(sl) is False
        await ens_host._record_slice_to_memory(sl.model_copy(update={"status": "completed"}))

        # Empty target_files & blank normalized targets return (None, None).
        empty_sl = sl.model_copy(update={"target_files": []})
        assert await host._compute_slice_memory_fingerprint(empty_sl) == (None, None)
        blank_sl = sl.model_copy(update={"target_files": ["   ", "./"]})
        assert await host._compute_slice_memory_fingerprint(blank_sl) == (None, None)

        # Auth fingerprint failure branch.
        host._auth_config_fp = None
        monkeypatch.setattr(
            slice_memory,
            "compute_auth_route_config_fingerprint",
            lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("fp fail")),
        )
        assert await host._ensure_slice_memory_context() == (None, None)
        assert any("fingerprint unavailable" in w for w in host.warnings)

        # Restore working slice_memory functions and exercise reuse + validation warnings.
        monkeypatch.undo()
        host.warnings.clear()
        host._auth_config_fp = None

        saved_slices: list[dict[str, Any]] = []
        valid_raw = _make_candidate("F-MEM", slice_id="sl-api", file_path="app/api.py").model_dump()
        valid_raw["critic_verdict"] = "accepted"

        class _MemReuse:
            mode = "ok"

            def lookup_reusable_slice(self, project_id: str, slice_id: str, slice_fp: str) -> Any:
                if self.mode == "error":
                    raise RuntimeError("db down")
                if self.mode == "nondict":
                    return "bad"
                if self.mode == "badlist":
                    return {"findings": "not-a-list"}
                if self.mode == "invalid_finding":
                    return {"findings": [{"finding_id": "X"}]}
                return {"findings": [valid_raw], "summary": "cached clean hit"}

            def record_verified_slice(
                self,
                project_id: str,
                slice_id: str,
                slice_fp: str,
                *,
                target_files: list[str],
                findings: list[dict[str, Any]],
                summary: str,
                core_version: str,
            ) -> None:
                if self.mode == "record_error":
                    raise RuntimeError("write failed")
                saved_slices.append(
                    {
                        "slice_id": slice_id,
                        "findings": findings,
                        "summary": summary,
                    }
                )

        _patch_memory_cls(monkeypatch, _MemReuse)

        _MemReuse.mode = "error"
        assert await host._try_reuse_slice_from_memory(sl) is False
        assert any("lookup unavailable" in w for w in host.warnings)

        _MemReuse.mode = "nondict"
        assert await host._try_reuse_slice_from_memory(sl) is False

        _MemReuse.mode = "badlist"
        assert await host._try_reuse_slice_from_memory(sl) is False

        # Validation drops finding -> warning + re-audit.
        monkeypatch.setattr(slice_memory, "validate_cached_slice_findings", lambda items: [])
        _MemReuse.mode = "ok"
        assert await host._try_reuse_slice_from_memory(sl) is False
        assert any("failed finding validation" in w for w in host.warnings)

        # Validation passes malformed finding -> CandidateFinding.model_validate fails -> warning.
        monkeypatch.setattr(slice_memory, "validate_cached_slice_findings", lambda items: items)
        _MemReuse.mode = "invalid_finding"
        assert await host._try_reuse_slice_from_memory(sl) is False
        assert any("could not be validated" in w for w in host.warnings)

        # Happy reuse restores finding and marks coverage_ledger analyzed.
        _MemReuse.mode = "ok"
        reused = await host._try_reuse_slice_from_memory(sl)
        assert reused is True
        assert sl.status == "completed"
        assert sl.findings_count == 1
        assert host.repo_stats["slices_skipped_memory"] == 1
        assert host.coverage_ledger.analyzed == ["./app/api.py"]

        # _record_slice_to_memory: incomplete agent node skipped, validation drop warns, success writes.
        host.nodes["hunter-1"] = AgentTreeNodeRecord(
            agent_id="hunter-1", name="H1", role="hunter", status="failed", result_summary="nope"
        )
        sl_rec = sl.model_copy(update={"assigned_agent_id": "hunter-1", "status": "completed"})
        await host._record_slice_to_memory(sl_rec)
        assert saved_slices == []

        host.nodes["hunter-1"] = AgentTreeNodeRecord(
            agent_id="hunter-1",
            name="H1",
            role="hunter",
            status="completed",
            result_summary="all good",
        )
        monkeypatch.setattr(slice_memory, "validate_cached_slice_findings", lambda items: [])
        host.warnings.clear()
        await host._record_slice_to_memory(sl_rec)
        assert any("Skipping slice memory write" in w for w in host.warnings)

        monkeypatch.setattr(slice_memory, "validate_cached_slice_findings", lambda items: items)
        await host._record_slice_to_memory(sl_rec)
        assert len(saved_slices) == 1
        assert saved_slices[0]["summary"] == "all good"

        _MemReuse.mode = "record_error"
        host.warnings.clear()
        await host._record_slice_to_memory(sl_rec)
        assert any("persistence unavailable" in w for w in host.warnings)

    async def test_triage_memory_matches_and_stage_telemetry(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path / "repo"
        root.mkdir()
        task_dir = tmp_path / "task"
        task_dir.mkdir()
        board = AuditBlackboard("task-tm-1", task_dir)
        cfg = AuditPipelineConfig(
            project_root=root,
            task_id="task-tm-1",
            project_id="proj-tm",
            live_verification={"mode": "enabled"},
        )
        host = _MemoryHost(root, task_dir, board, cfg)
        cand = _make_candidate("F-TM", verification_tier="tier_a_live_verified")
        await board.add_finding(cand)
        await board.add_signal(
            SastSignal(
                signal_id="sig-1",
                tool_name="semgrep",
                rule_id="r-sqli",
                cwe_id="CWE-89",
                severity="high",
                file_path="app/main.py",
                line_start=1,
                line_end=1,
                message="SQL injection detected\nsecond line",
                cluster_key="sqli-cluster",
            )
        )

        # Early return with empty findings.
        assert await host._annotate_triage_memory_matches([]) == []

        class _MemTriage:
            fail = False

            def match_triage_memory(
                self, project_id: str, item: dict[str, Any]
            ) -> dict[str, Any] | None:
                if self.fail:
                    raise RuntimeError("boom")
                if item.get("finding_id") == "F-TM":
                    return {
                        "verdict": "false_positive",
                        "match_kind": "exact",
                        "triage_reason": "prepared stmt",
                        "note": "verified by sec team",
                    }
                return None

        _patch_memory_cls(monkeypatch, _MemTriage)
        items = [
            {"finding_id": ""},
            {"finding_id": "F-NO"},
            cand.model_dump(),
        ]
        updated = await host._annotate_triage_memory_matches(items)
        assert len(updated) == 3
        assert updated[2]["counter_evidence"][0]["source"] == "project_triage_memory"
        assert "prepared stmt" in updated[2]["counter_evidence"][0]["evidence"]
        assert board._state.findings["F-TM"].counter_evidence == updated[2]["counter_evidence"]

        _MemTriage.fail = True
        assert await host._annotate_triage_memory_matches(items) == items

        # _refresh_stage_telemetry with snapshot=None reads board._state, includes live tiers & kv cache.
        await board.add_finding(
            _make_candidate(
                "F-UNR",
                file_path="app/other.py",
                verification_tier="unreproducible",
            )
        )
        host._kv_cache_tracker = _FakeKVTracker()
        host.repo_stats["phase_timings_ms"] = {"baseline": 42}
        host._refresh_stage_telemetry(None)
        tel = host.repo_stats["stage_telemetry"]
        assert tel["verification_breakdown"]["tier_a_live_verified"] == 1
        assert tel["verification_breakdown"]["unreproducible"] == 1
        assert tel["kv_cache_telemetry"]["hits"] == 3
        assert tel["phase_timings_ms"] == {"baseline": 42}

        # _refresh_stage_telemetry with board lacking _state falls back cleanly.
        no_state_host = _MemoryHost(root, task_dir, object(), cfg)
        no_state_host._refresh_stage_telemetry(None)
        assert no_state_host.repo_stats["stage_telemetry"]["critic_funnel"]["candidates"] == 0

    async def test_memory_error_edges_and_arch_plan_artifacts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path / "repo"
        (root / "app").mkdir(parents=True)
        (root / "app" / "ok.py").write_text("x = 1\n", encoding="utf-8")
        task_dir = tmp_path / "task"
        task_dir.mkdir()
        board = AuditBlackboard("task-edge-1", task_dir)
        cfg = AuditPipelineConfig(project_root=root, task_id="task-edge-1", project_id="proj-e")
        host = _MemoryHost(root, task_dir, board, cfg)
        host.index = _FakeIndex(["app/ok.py"])
        host.status = "completed"

        # _persist_project_security_memory: to_snapshot() raises, empty keys, incomplete only, hash error, empty entries.
        class _BadSnapBoard:
            async def to_snapshot(self) -> dict[str, Any]:
                raise RuntimeError("snap fail")

        bad_host = _MemoryHost(root, task_dir, _BadSnapBoard(), cfg)
        bad_host.status = "completed"
        await bad_host._persist_project_security_memory()
        assert any("snapshot unavailable" in w for w in bad_host.warnings)

        await host._persist_project_security_memory()  # empty all_keys

        await board.add_slice(
            AuditSlice(
                slice_id="sl-inc",
                slice_type="entrypoint_module",
                title="Inc",
                priority="P1",
                target_files=["app/ok.py"],
                status="running",
            )
        )
        await board.put_function_summary(
            FunctionSummary(
                symbol_key="app/ok.py::fn",
                file_path="app/ok.py",
                signature="fn()",
                taint_propagation="none",
                author_agent_id="h",
            )
        )
        await host._persist_project_security_memory()  # all candidate files incomplete

        await board.put_function_summary(
            FunctionSummary(
                symbol_key="app/missing.py::m",
                file_path="app/missing.py",
                signature="m()",
                taint_propagation="none",
                author_agent_id="h",
            )
        )
        host._scope_file_hashes = {}
        host.warnings.clear()

        def boom_hash(*a: Any, **kw: Any) -> dict[str, str]:
            raise RuntimeError("hash boom")

        monkeypatch.setattr(mc_mod, "_compute_file_hashes", boom_hash)
        orch = sys.modules.get("app.services.audit_engine.agents.orchestrator")
        if orch is not None and hasattr(orch, "_compute_file_hashes"):
            monkeypatch.setattr(orch, "_compute_file_hashes", boom_hash)
        await host._persist_project_security_memory()
        assert any("hashing unavailable" in w for w in host.warnings)

        # _ensure_slice_memory_context disabled, no project_id, import failure, hash error.
        dis_host = _MemoryHost(
            root,
            task_dir,
            board,
            AuditPipelineConfig(
                project_root=root,
                task_id="t-dis",
                project_id="proj-e",
                enable_project_security_memory=False,
            ),
        )
        assert await dis_host._ensure_slice_memory_context() == (None, None)
        nop_host = _MemoryHost(
            root, task_dir, board, AuditPipelineConfig(project_root=root, task_id="t-nop")
        )
        assert await nop_host._ensure_slice_memory_context() == (None, None)

        with monkeypatch.context() as m:
            import app.services.audit_engine as ae_pkg

            m.delattr(ae_pkg, "slice_memory", raising=False)
            m.setitem(sys.modules, "app.services.audit_engine.slice_memory", None)
            imp_host = _MemoryHost(root, task_dir, board, cfg)
            assert await imp_host._ensure_slice_memory_context() == (None, None)
            assert any("Slice memory unavailable" in w for w in imp_host.warnings)

        host.warnings.clear()
        host._scope_file_hashes = {}
        assert await host._ensure_slice_memory_context() == (None, None)
        assert any("file hashing unavailable" in w for w in host.warnings)

        # _compute_slice_memory_fingerprint target hash error, missing target, fp computation error.
        sl_target = AuditSlice(
            slice_id="sl-t",
            slice_type="entrypoint_module",
            title="T",
            priority="P0",
            target_files=["app/ok.py"],
            status="completed",
        )
        host._scope_file_hashes = {"app/other.py": "abc"}
        host._auth_config_fp = "auth-fp"
        host.warnings.clear()
        assert await host._compute_slice_memory_fingerprint(sl_target) == (None, None)
        assert any("target hashing unavailable" in w for w in host.warnings)

        monkeypatch.setattr(mc_mod, "_compute_file_hashes", _compute_file_hashes)
        if orch is not None and hasattr(orch, "_compute_file_hashes"):
            monkeypatch.setattr(orch, "_compute_file_hashes", _compute_file_hashes)
        sl_miss = sl_target.model_copy(update={"target_files": ["app/nope.py"]})
        assert await host._compute_slice_memory_fingerprint(sl_miss) == (None, None)

        with monkeypatch.context() as m:
            m.setattr(
                slice_memory,
                "compute_slice_fingerprint",
                lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("slice fp boom")),
            )
            host.warnings.clear()
            assert await host._compute_slice_memory_fingerprint(sl_target) == (None, None)
            assert any("computation failed" in w for w in host.warnings)

        # _try_reuse_slice_from_memory force_full_reaudit and _record_slice_to_memory cancelled.
        force_host = _MemoryHost(
            root,
            task_dir,
            board,
            AuditPipelineConfig(
                project_root=root,
                task_id="t-force",
                project_id="proj-e",
                force_full_reaudit=True,
            ),
        )
        assert await force_host._try_reuse_slice_from_memory(sl_target) is False
        host.cancel.set()
        await host._record_slice_to_memory(sl_target)

        # _refresh_stage_telemetry covers tier_a_poc, tier_b_script, tier_c_static, dual_proof_summary.
        host.repo_stats["dual_proof_summary"] = {"verified_fix": 2}
        host._refresh_stage_telemetry(
            {
                "slices": [],
                "signals": [],
                "findings": [
                    {"verification_tier": "tier_a_poc", "critic_verdict": "accepted"},
                    {"verification_tier": "tier_b_script", "critic_verdict": "accepted"},
                    {"verification_tier": "tier_c_static", "critic_verdict": "accepted"},
                    {"verification_tier": "tier_a_poc", "critic_verdict": "rejected_fp"},
                ],
            }
        )
        vb = host.repo_stats["stage_telemetry"]["verification_breakdown"]
        assert vb["tier_a_poc"] == 1
        assert vb["tier_b_script"] == 1
        assert vb["tier_c_static"] == 1
        assert vb["dual_proof_verified"] == 2

        # _apply_architecture_plan_artifacts merges recon, high_risk_flows, project_map & defenses.
        host.recon_model = {
            "baseline_project_map": {
                "system_overview": "base overview",
                "modules": [{"name": "core"}],
                "roles_and_identities": ["admin"],
                "trust_boundaries": ["http"],
                "crown_jewels": {
                    "data_and_storage": ["users_db"],
                    "credentials_and_secrets": ["jwt_key"],
                },
            }
        }
        host._apply_architecture_plan_artifacts(
            {
                "entrypoint_reconciliation": {
                    "scanned_count": 3,
                    "added_from_code": 1,
                    "removed_non_entrypoints": 1,
                    "final_audit_count": 3,
                    "added_items": ["GET /new", "  "],
                    "removed_items": ["helper()"],
                },
                "high_risk_flows": ["login -> token", ""],
                "project_map": {"source": "architect"},
                "defense_primitives": [
                    {
                        "name": "AuthGuard",
                        "category": "auth",
                        "scope": "global",
                        "file_path": "app/ok.py",
                        "line_start": 1,
                    }
                ],
            }
        )
        assert host.repo_stats["entrypoint_reconciliation"]["final_audit_count"] == 3
        assert host.repo_stats["high_risk_flows"] == ["login -> token"]
        pm = host.repo_stats["project_map"]
        assert pm["system_overview"] == "base overview"
        assert pm["security_controls"][0]["name"] == "AuthGuard"
        assert pm["crown_jewels"]["data_and_storage"] == ["users_db"]


# ---------------------------------------------------------------------------
# 2. call_chain/path_finder.py
# ---------------------------------------------------------------------------


class TestPathFinderCoverage:
    def _make_graph(self, tmp_path: Path) -> graph_builder.CallSupergraph:
        return graph_builder.CallSupergraph(tmp_path)

    def test_trace_symbol_not_found_cycle_polymorphic_and_truncation(self, tmp_path: Path) -> None:
        (tmp_path / "a.py").write_text("def ep():\n    helper()\n", encoding="utf-8")
        (tmp_path / "b.py").write_text("def helper():\n    sink()\n", encoding="utf-8")
        (tmp_path / "c.py").write_text("def sink():\n    ep()\n", encoding="utf-8")

        g = self._make_graph(tmp_path)
        s_ep = _make_symbol("sym_ep", "ep", "ep", "a.py", 1, 2, is_entrypoint=True)
        s_h = _make_symbol("sym_h", "helper", "helper", "b.py", 1, 2)
        s_s = _make_symbol("sym_s", "sink", "sink", "c.py", 1, 2)
        for s in (s_ep, s_h, s_s):
            _register_symbol(g, s)
        g._add_edge(SupergraphEdge("sym_ep", "sym_h", "direct", 2, 0.9, ""))
        g._add_edge(SupergraphEdge("sym_h", "sym_s", "polymorphic_impl", 2, 0.8, ""))
        g._add_edge(SupergraphEdge("sym_s", "sym_ep", "direct", 2, 0.9, ""))

        miss = g.trace_symbol("does_not_exist")
        assert miss["found"] is False
        assert miss["nodes"] == []

        # Direct symbol_id lookup + include_polymorphic=False skips polymorphic edge.
        no_poly = g.trace_symbol(
            "sym_ep", direction="outgoing", include_polymorphic=False, max_hops=4
        )
        assert no_poly["found"] is True
        assert {n["symbol_id"] for n in no_poly["nodes"]} == {"sym_ep", "sym_h"}

        # Incoming + max_nodes=2 truncates cleanly and handles cycle.
        trunc = g.trace_symbol("sym_s", direction="both", max_nodes=2, max_hops=5)
        assert trunc["truncated"] is True
        assert len(trunc["nodes"]) == 2

    def test_discover_builtin_sinks_jinja_php_rust_csharp(self, tmp_path: Path) -> None:
        (tmp_path / "tpl.py").write_text(
            "from jinja2 import Template\n"
            "def render(u):\n"
            "    # comment line\n"
            "\n"
            "    return Template(u).render()\n",
            encoding="utf-8",
        )
        (tmp_path / "bad.php").write_text(
            "<?php\n"
            "function handle($c, $conn, $f) {\n"
            "    shell_exec($c);\n"
            "    mysqli_query($conn, 'SELECT * FROM t WHERE id=' . $c);\n"
            "    mysqli_query($conn, 'SELECT * FROM t');\n"
            "    include($f);\n"
            "}\n",
            encoding="utf-8",
        )
        (tmp_path / "lib.rs").write_text(
            "use reqwest;\n"
            "fn run(cmd: &str, url: &str, path: &str, ptr: *const u8) {\n"
            '    std::process::Command::new("ls");\n'
            "    std::process::Command::new(cmd);\n"
            '    sqlx::query(format!("SELECT {}", cmd));\n'
            "    reqwest::blocking::get(url);\n"
            "    client.get(url);\n"
            "    let _ = map.get(url);\n"
            '    let _ = client.get("https://example.com");\n'
            "    std::fs::read_to_string(path);\n"
            "    unsafe {\n"
            "        let raw: *const u8 = ptr;\n"
            "        let _v = *ptr;\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        (tmp_path / "Svc.cs").write_text(
            "using System.Net.Http;\n"
            "using System.Runtime.Serialization.Formatters.Binary;\n"
            "class Svc {\n"
            "    void Go(string url, Stream s) {\n"
            "        var c = new HttpClient();\n"
            "        c.GetAsync(url);\n"
            "        var b = new BinaryFormatter();\n"
            "        b.Deserialize(s);\n"
            "        JsonSerializer.Deserialize(s);\n"
            "        var d = new XmlDocument();\n"
            "        d.XmlResolver = new XmlUrlResolver();\n"
            "        Html.Raw(HtmlEncoder.Default.Encode(url));\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )

        g = self._make_graph(tmp_path)
        _register_symbol(g, _make_symbol("py_r", "render", "render", "tpl.py", 2, 5))
        _register_symbol(
            g, _make_symbol("php_h", "handle", "handle", "bad.php", 2, 7, language="php")
        )
        _register_symbol(g, _make_symbol("rs_r", "run", "run", "lib.rs", 2, 15, language="rust"))
        _register_symbol(
            g, _make_symbol("cs_g", "Go", "Svc.Go", "Svc.cs", 4, 13, language="csharp")
        )
        _register_symbol(
            g, _make_symbol("test_ign", "t", "t", "tests/test_x.py", 1, 2, kind="function")
        )

        hits = g.discover_builtin_sinks(max_sinks=100)
        by_file_pat = {(h["file_path"], h["pattern_id"]) for h in hits}
        assert ("tpl.py", "ast-ssti") in by_file_pat
        assert ("bad.php", "ast-cmd_exec") in by_file_pat
        assert ("bad.php", "ast-sql_exec") in by_file_pat
        assert ("bad.php", "ast-path_io") in by_file_pat
        assert ("lib.rs", "ast-cmd_exec") in by_file_pat
        assert ("lib.rs", "ast-sql_exec") in by_file_pat
        assert ("lib.rs", "ast-ssrf") in by_file_pat
        assert ("lib.rs", "ast-path_io") in by_file_pat
        assert ("lib.rs", "ast-unsafe_mem") in by_file_pat
        assert ("Svc.cs", "ast-ssrf") in by_file_pat
        assert ("Svc.cs", "ast-deser") in by_file_pat
        assert ("Svc.cs", "ast-xxe") in by_file_pat
        assert ("Svc.cs", "ast-xss") not in by_file_pat

    def test_trace_chains_summaries_packet_and_lsp(self, tmp_path: Path) -> None:
        (tmp_path / "api.py").write_text(
            "def route(cmd):\n    return bridge(cmd)\n", encoding="utf-8"
        )
        (tmp_path / "mid.py").write_text(
            "def bridge(cmd):\n    return getattr(mod, 'run')(cmd)\n", encoding="utf-8"
        )
        (tmp_path / "sink.py").write_text("def run(cmd):\n    os.system(cmd)\n", encoding="utf-8")
        (tmp_path / "iface.cs").write_text(
            "interface ISvc { void Run(string q); }\n", encoding="utf-8"
        )

        g = self._make_graph(tmp_path)
        s_ep = _make_symbol("ep1", "route", "route", "api.py", 1, 2, signature="def route(cmd)")
        s_mid = _make_symbol("m1", "bridge", "bridge", "mid.py", 1, 2, signature="def bridge(cmd)")
        s_sink = _make_symbol("sk1", "run", "run", "sink.py", 1, 2, signature="def run(cmd)")
        s_iface = _make_symbol(
            "if1",
            "Run",
            "ISvc.Run",
            "iface.cs",
            1,
            1,
            language="csharp",
            signature="void Run(string q)",
            is_declaration=True,
        )
        for s in (s_ep, s_mid, s_sink, s_iface):
            _register_symbol(g, s)
        g._add_edge(SupergraphEdge("ep1", "m1", "direct", 2, 0.9, ""))
        g._add_edge(SupergraphEdge("m1", "sk1", "ambiguous_candidate", 2, 0.6, ""))
        g._add_edge(SupergraphEdge("sk1", "m1", "direct", 2, 0.9, ""))
        g._add_edge(SupergraphEdge("ep1", "sk1", "polymorphic_impl", 2, 0.7, ""))
        g._bridge_guards["m1"] = [
            {"kind": "auth_check", "detail": "require_auth"},
            {"kind": "sanitizer", "detail": "shlex.quote"},
            {"kind": "auth_check", "detail": ""},
        ]

        # Test dict entrypoint without line, string entrypoint, skipped test sink, unmapped sink.
        chains = g.trace_multi_hop_chains(
            entrypoints=[{"file_path": "api.py", "symbol": "route"}, "ep1"],
            sinks=[
                {"file_path": "tests/test_sink.py", "line": 1, "pattern_id": "skip"},
                {"file_path": "unknown.py", "line": 1, "pattern_id": "skip2"},
                {
                    "file_path": "sink.py",
                    "line": 2,
                    "pattern_id": "cmd_exec",
                    "severity": "critical",
                },
            ],
            include_polymorphic=False,
        )
        assert len(chains) == 1
        assert "ambiguous_candidate" in chains[0].edge_kinds

        # Empty chains return empty dict.
        assert g.compute_compositional_summaries([]) == {}

        # Compositional summaries invoke LLM summarizer for ambiguous node and exercise SCC cycle.
        llm_calls = 0

        def fake_llm(
            meta: dict[str, Any], body: str, callees: list[dict[str, Any]]
        ) -> dict[str, Any]:
            nonlocal llm_calls
            llm_calls += 1
            return {
                "tainted_params_to_sink": ["cmd"],
                "sanitizers": ["allowlist"],
                "auth_checks": ["rbac"],
                "sinks_reached": ["cmd_exec"],
            }

        sums = g.compute_compositional_summaries(chains, llm_summarizer=fake_llm, max_llm_calls=4)
        assert llm_calls >= 1
        assert sums["mid.py::bridge"].tier == "llm"
        assert "require_auth" in sums["mid.py::bridge"].auth_checks
        assert "shlex.quote" in sums["mid.py::bridge"].sanitizers

        # C# interface declaration forwards callee taint summaries.
        cs_rec = g._tier1_ast_summary(
            s_iface,
            "void Run(string q);",
            "iface.cs::ISvc.Run",
            "sha1",
            "sha2",
            [sums["sink.py::run"]],
            False,
        )
        assert cs_rec.sinks_reached

        # build_call_chain_packet covers missing symbol_id, truncation, sanitized_hops, auth_checks.
        chain_with_ghost = TracedCallChain(
            chain_id="ch-ghost",
            entrypoint_id="ep1",
            entrypoint_label="route",
            entrypoint_file="api.py",
            sink_id="sk1",
            sink_label="sink.py:2 cmd_exec",
            sink_file="sink.py",
            sink_line=2,
            hops=[
                {
                    "symbol_id": "ep1",
                    "symbol": "route",
                    "file_path": "api.py",
                    "line_start": 1,
                    "line_end": 2,
                },
                {"symbol_id": "missing-id", "symbol": "ghost", "file_path": "ghost.py", "line": 5},
                {
                    "symbol_id": "sk1",
                    "symbol": "run",
                    "file_path": "sink.py",
                    "line_start": 1,
                    "line_end": 2,
                },
            ],
            files=["api.py", "ghost.py", "sink.py"],
            edge_kinds=["direct", "direct"],
            guards_along_chain=[{"kind": "auth_check", "detail": "x"}],
            hop_count=3,
            cwe_id="CWE-78",
            pattern_id="cmd_exec",
            severity="critical",
        )
        pkt = g.build_call_chain_packet(chain_with_ghost, sums, max_total_chars=215)
        assert pkt["truncated"] is True
        assert pkt["auth_guard_count"] >= 1
        assert pkt["hops"][1]["code"] == ""

        single_chain = TracedCallChain(
            chain_id="ch-single",
            entrypoint_id="sk1",
            entrypoint_label="run",
            entrypoint_file="sink.py",
            sink_id="sk1",
            sink_label="sink.py:2 cmd_exec",
            sink_file="sink.py",
            sink_line=2,
            hops=[
                {
                    "symbol_id": "sk1",
                    "symbol": "run",
                    "file_path": "sink.py",
                    "line_start": 1,
                    "line_end": 2,
                }
            ],
            files=["sink.py"],
            edge_kinds=[],
            guards_along_chain=[],
            hop_count=1,
            cwe_id="CWE-78",
            pattern_id="cmd_exec",
            severity="critical",
        )
        single_pkt = g.build_call_chain_packet(single_chain, sums)
        assert single_pkt["taint_connected"] is True

        # _merge_llm_summary and _analyze_python_param_flow (AST + SyntaxError fallback).
        merged = _merge_llm_summary(cs_rec, {"tainted_params_to_return": ["q"]})
        assert merged.tier == "llm"
        assert "q" in merged.tainted_params_to_return

        t_sink, t_ret = _analyze_python_param_flow(
            "def f(a, b):\n    c = a\n    os.system(c, shell=b)\n    return c\n",
            ["a", "b"],
            ["cmd_exec"],
        )
        assert t_sink == ["a"]
        assert t_ret == ["a"]

        syn_sink, syn_ret = _analyze_python_param_flow(
            "def broken(x):\n    os.system(x)\n    return x\n    if (\n",
            ["x"],
            ["cmd_exec"],
        )
        assert syn_sink == ["x"]
        assert syn_ret == ["x"]

        # disambiguate_with_lsp: None, empty, valid + invalid entries.
        assert asyncio.run(g.disambiguate_with_lsp(None, "route", "api.py")) == []

        class _FakeIntel:
            def __init__(self, payload: dict[str, Any]) -> None:
                self._payload = payload

            async def symbol_nav(
                self, action: str, symbol: str, *, file_path: str
            ) -> dict[str, Any]:
                return self._payload

        assert (
            asyncio.run(g.disambiguate_with_lsp(_FakeIntel({"results": []}), "route", "api.py"))
            == []
        )
        res = asyncio.run(
            g.disambiguate_with_lsp(
                _FakeIntel(
                    {
                        "results": [
                            {"file_path": "", "line_start": 0},
                            {"file_path": "sink.py", "line_start": 2},
                        ]
                    }
                ),
                "route",
                "api.py",
            )
        )
        assert len(res) == 2
        assert any(e.detail == "lsp_disambiguated" for e in g.out_edges["ep1"])

    def test_python_fallback_when_treesitter_empty(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        g = self._make_graph(tmp_path)
        sym = _make_symbol("py1", "run", "run", "a.py", 1, 2, signature="def run(cmd)")
        _register_symbol(g, sym)

        class _EmptyML:
            tainted_params_to_sink: dict[str, list[str]] = {}
            tainted_params_to_return: list[str] = []
            sinks_reached: list[str] = []
            unsafe_constructs: list[str] = []
            sanitizers: list[str] = []
            auth_checks: list[str] = []

        monkeypatch.setattr(path_finder, "analyze_function_taint", lambda *a, **kw: _EmptyML())
        cc_mod = sys.modules.get("app.services.audit_engine.call_chain_engine")
        if cc_mod is not None and hasattr(cc_mod, "analyze_function_taint"):
            monkeypatch.setattr(cc_mod, "analyze_function_taint", lambda *a, **kw: _EmptyML())
        rec = g._tier1_ast_summary(
            sym,
            "def run(cmd):\n    require_auth(cmd)\n    x = shlex.quote(cmd)\n    os.system(x)\n",
            "a.py::run",
            "s1",
            "s2",
            [],
            False,
        )
        assert rec.tainted_params_to_sink == ["cmd"]
        assert rec.auth_checks
        assert rec.sanitizers

    def test_semantic_cache_and_packet_truncation_branches(self, tmp_path: Path) -> None:
        (tmp_path / "ep.py").write_text(
            "def entry(cmd):\n    return " + ("a + " * 80) + "cmd\n",
            encoding="utf-8",
        )
        (tmp_path / "sk.py").write_text(
            "def sink(cmd):\n    os.system(cmd)\n",
            encoding="utf-8",
        )
        g = self._make_graph(tmp_path)
        s_ep = _make_symbol("e1", "entry", "entry", "ep.py", 1, 2, signature="def entry(cmd)")
        s_sk = _make_symbol("s1", "sink", "sink", "sk.py", 1, 2, signature="def sink(cmd)")
        _register_symbol(g, s_ep)
        _register_symbol(g, s_sk)
        g._add_edge(SupergraphEdge("e1", "s1", "direct", 2, 0.9, ""))
        ch = TracedCallChain(
            chain_id="ch-cache",
            entrypoint_id="e1",
            entrypoint_label="entry",
            entrypoint_file="ep.py",
            sink_id="s1",
            sink_label="sk.py:2 cmd_exec",
            sink_file="sk.py",
            sink_line=2,
            hops=[
                {
                    "symbol_id": "e1",
                    "symbol": "entry",
                    "file_path": "ep.py",
                    "line_start": 1,
                    "line_end": 2,
                },
                {
                    "symbol_id": "s1",
                    "symbol": "sink",
                    "file_path": "sk.py",
                    "line_start": 1,
                    "line_end": 2,
                },
            ],
            files=["ep.py", "sk.py"],
            edge_kinds=["direct"],
            guards_along_chain=[],
            hop_count=2,
            cwe_id="CWE-78",
            pattern_id="cmd_exec",
            severity="critical",
        )

        class _FakeCache:
            def __init__(self) -> None:
                self.puts: list[str] = []

            def get_summary(
                self, sym_key: str, content_sha: str, callee_sha: str
            ) -> dict[str, Any] | None:
                if sym_key == "sk.py::sink":
                    return {
                        "symbol_key": sym_key,
                        "file_path": "sk.py",
                        "line_start": 1,
                        "line_end": 2,
                        "signature": "def sink(cmd)",
                        "tainted_params_to_sink": ["cmd"],
                        "sanitizers": ["escape_fn"],
                        "auth_checks": [],
                        "sinks_reached": ["cmd_exec"],
                        "tier": "cache",
                    }
                return None

            def put_summary(
                self,
                sym_key: str,
                content_sha: str,
                payload: dict[str, Any],
                callee_sha: str,
                *,
                project_key: str,
                tier: str,
            ) -> None:
                self.puts.append(sym_key)

        cache = _FakeCache()
        sums = g.compute_compositional_summaries([ch], semantic_cache=cache, project_key="p1")
        assert sums["sk.py::sink"].tier == "cache"
        assert cache.puts == ["ep.py::entry"]

        pkt = g.build_call_chain_packet(ch, sums, max_total_chars=260)
        assert pkt["truncated"] is True
        assert "[truncated]" in pkt["hops"][0]["code"]
        assert pkt["sanitized_hops"][0]["symbol"] == "sink"
        assert pkt["taint_connected"] is False


# ---------------------------------------------------------------------------
# 3. evidence_prefetch.py
# ---------------------------------------------------------------------------


@dataclass
class _PlainFact:
    key: str
    value_masked: str
    is_secret: bool
    file_path: str
    line_start: int
    framework: str
    raw_bool: bool | None = None


@dataclass
class _PlainRule:
    pattern: str
    expression: str
    auth_required: bool
    file_path: str
    line_start: int
    framework: str


@dataclass
class _PlainTruth:
    config_facts: list[_PlainFact]
    filter_rules: list[_PlainRule]


class TestEvidencePrefetchCoverage:
    def test_memo_canonical_key_and_eviction(self) -> None:
        assert _canonical_key("read_code", "{bad-json").startswith('read_code:"{bad-json')
        memo = ToolResultMemo(max_entries=1)
        res1 = ToolExecutionResult(content="one")
        res2 = ToolExecutionResult(content="two")
        memo.set("read_code", {"path": "a.py"}, res1)
        memo.set("read_code", {"path": "b.py"}, res2)
        assert memo.get("read_code", {"path": "a.py"}) is None
        hit = memo.get("read_code", {"path": "b.py"})
        assert hit is not None and hit.content == "two"
        assert memo.get("unknown_tool", {"path": "b.py"}) is None
        memo.set("read_code", {"path": "c.py"}, ToolExecutionResult(content="err", is_error=True))
        assert memo.stats() == {"hits": 1, "misses": 1, "entries": 1}

    def test_norm_rel_path_safe_resolve_and_masking(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert _norm_rel_path("") == ""
        assert _norm_rel_path("a\x00b.py") == ""
        assert _norm_rel_path("/workspace/src/App.java") == "src/App.java"
        assert _norm_rel_path("/etc/passwd") == ""
        assert _norm_rel_path("C:/Windows/win.ini") == ""
        assert _norm_rel_path("../secret.py") == ""
        assert _norm_rel_path("./src/a.py") == "src/a.py"

        big = tmp_path / "big.txt"
        big.write_bytes(b"a" * (512 * 1024 + 10))
        assert _safe_resolve_under(tmp_path.resolve(), "big.txt") is None
        assert _safe_resolve_under(tmp_path.resolve(), "../outside.txt") is None

        err_file = tmp_path / "err.txt"
        err_file.write_text("ok", encoding="utf-8")
        err_resolved = err_file.resolve()
        orig_stat = Path.stat

        def flaky_stat(self: Path, *args: Any, **kwargs: Any) -> os.stat_result:
            if self == err_resolved:
                raise OSError("stat fail")
            return orig_stat(self, *args, **kwargs)

        monkeypatch.setattr(Path, "stat", flaky_stat)
        assert _safe_resolve_under(tmp_path.resolve(), "err.txt") is None

        assert _item_to_mapping(object()) is None
        assert _mask_config_value("raw-secret-val", is_secret=True) == "****"
        assert _mask_config_value("abc****xyz", is_secret=True) == "abc****xyz"

    def test_truth_sections_routes_mybatis_and_snippet_budgets(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        truth = _PlainTruth(
            config_facts=[
                _PlainFact("", "skip", False, "a.py", 1, "spring"),
                _PlainFact(
                    "auth.secret", "rawval", True, "cfg/app.yml", 2, "spring", raw_bool=False
                ),
            ],
            filter_rules=[
                _PlainRule("", "", False, "a.py", 1, "spring"),
                _PlainRule("/**", "permitAll", False, "cfg/sec.java", 3, "spring"),
            ],
        )
        facts, guards = _extract_truth_sections(truth, {"src/UserMapper.java"})
        assert facts[0]["value_masked"] == "****"
        assert facts[0]["raw_bool"] is False
        assert guards[0]["pattern"] == "/**"

        # Route matrix accepts list directly, skips non-mapping, reads singular `guard`.
        assert _extract_route_authz_rows(123, {"src/a.py"}) == []
        rows = _extract_route_authz_rows(
            [
                "not-a-mapping",
                {
                    "method": "post",
                    "path": "/items",
                    "file_path": "src/a.py",
                    "line": 9,
                    "guard": "require_admin",
                },
            ],
            {"src/a.py"},
        )
        assert rows[0]["guards"] == ["require_admin"]

        # Java mappers + MyBatis XML (skip non-xml, no namespace, unknown namespace, short-name rank 1).
        mapper_dir = tmp_path / "src"
        mapper_dir.mkdir()
        (mapper_dir / "UserMapper.java").write_text(
            "package com.example.dao;\npublic interface UserMapper {\n  List findById(String id);\n}\n",
            encoding="utf-8",
        )
        (mapper_dir / "Helper.java").write_text("public class Helper {}\n", encoding="utf-8")
        (tmp_path / "notes.txt").write_text("ignore", encoding="utf-8")
        (tmp_path / "no_ns.xml").write_text("<root/>", encoding="utf-8")
        (tmp_path / "other_ns.xml").write_text(
            '<mapper namespace="com.other.FooMapper"><select id="x">SELECT 1</select></mapper>',
            encoding="utf-8",
        )
        (tmp_path / "short_match.xml").write_text(
            '<mapper namespace="alt.pkg.UserMapper">\n'
            '  <select id="unrelatedSafe">SELECT 1</select>\n'
            '  <select id="unrelatedInterp">SELECT * FROM t ORDER BY ${sort}</select>\n'
            "</mapper>\n",
            encoding="utf-8",
        )
        by_fqcn, by_simple = _collect_java_mappers(
            tmp_path.resolve(),
            {"src/UserMapper.java", "src/Helper.java", "src/Missing.java"},
        )
        assert "com.example.dao.UserMapper" in by_fqcn
        assert "Helper" not in by_simple

        mb = _extract_mybatis_snippets(tmp_path.resolve(), {"src/UserMapper.java"})
        assert len(mb) == 1
        assert mb[0][1]["symbol"] == "UserMapper.unrelatedInterp"

        # _MAX_XML_SCAN_FILES cap exits cleanly.
        with monkeypatch.context() as m:
            m.setattr(evidence_prefetch, "_MAX_XML_SCAN_FILES", 1)
            capped = _extract_mybatis_snippets(tmp_path.resolve(), {"src/UserMapper.java"})
            assert len(capped) <= 1

        # Direct callee snippet edge cases: non-dir root, zero budget, long snippet, budget breaks.
        file_root = tmp_path / "not_a_dir.txt"
        file_root.write_text("x", encoding="utf-8")
        assert _extract_direct_callee_snippets(file_root, {"a.py"}, [], []) == []
        assert (
            _extract_direct_callee_snippets(tmp_path, {"a.py"}, [], [], max_snippet_chars=0) == []
        )

        (tmp_path / "callee.py").write_text(
            "\n".join(f"x_{i} = '{'a' * 60}'" for i in range(25)), encoding="utf-8"
        )
        ch = TracedCallChain(
            chain_id="c1",
            entrypoint_id="e1",
            entrypoint_label="ep",
            entrypoint_file="src/UserMapper.java",
            sink_id="s1",
            sink_label="sk",
            sink_file="callee.py",
            sink_line=1,
            hops=[
                {"file_path": "missing_callee.py", "line_start": 1, "symbol": "miss"},
                {"file_path": "callee.py", "line_start": 1, "line_end": 20, "symbol": "fn"},
                {"file_path": "callee.py", "line_start": 1, "line_end": 20, "symbol": "fn"},
            ],
            files=["src/UserMapper.java", "callee.py"],
            edge_kinds=["direct"],
            guards_along_chain=[],
            hop_count=2,
            cwe_id="CWE-89",
            pattern_id="sql",
            severity="high",
        )
        snips_full = _extract_direct_callee_snippets(
            tmp_path, {"src/UserMapper.java"}, [], [(1, ch)], max_snippet_chars=2500
        )
        assert any("[truncated]" in s["snippet"] for s in snips_full)

        snips_tiny = _extract_direct_callee_snippets(
            tmp_path, {"src/UserMapper.java"}, [], [(1, ch)], max_snippet_chars=300
        )
        assert len(snips_tiny) <= 1

    def test_build_slice_prefetch_packet_caps_and_offline_hits(self, tmp_path: Path) -> None:
        sl = type("SliceStub", (), {"target_files": []})()
        assert build_slice_prefetch_packet(sl, None) == {}

        sl2 = type("SliceStub", (), {"target_files": ["app/a.py"]})()
        unrelated_chain = TracedCallChain(
            chain_id="c-unrel",
            entrypoint_id="e",
            entrypoint_label="e",
            entrypoint_file="other.py",
            sink_id="s",
            sink_label="s",
            sink_file="other2.py",
            sink_line=1,
            hops=[],
            files=["other.py", "other2.py"],
            edge_kinds=[],
            guards_along_chain=[],
            hop_count=1,
            cwe_id="CWE-79",
            pattern_id="xss",
            severity="medium",
        )
        summaries = {
            f"app/a.py::fn{i}": CompositionalSummaryRecord(
                symbol_key=f"app/a.py::fn{i}",
                file_path="app/a.py",
                line_start=i,
                line_end=i + 1,
                signature=f"fn{i}()",
                content_sha256="a",
                callee_summary_sha256="b",
                tainted_params_to_sink=[f"param_{i}_" + ("x" * 60)],
                tainted_params_to_return=[],
                sanitizers=[],
                auth_checks=[],
                sinks_reached=["sql_exec"],
                tier="ast",
                is_ambiguous_bridge=False,
            )
            for i in range(1, 6)
        }
        offline_hits = [
            {
                "file_path": "app/a.py",
                "pattern_id": f"pat-{i}",
                "cwe_id": "CWE-89",
                "severity": "high",
                "line": i,
                "title": f"Offline hit {i}",
            }
            for i in range(15)
        ]
        pkt = build_slice_prefetch_packet(
            sl2,
            None,
            [unrelated_chain],
            summaries,
            signals=(),
            recon_model={"offline_hits": offline_hits},
            max_summary_chars=250,
            max_summaries=4,
            repo_root=tmp_path,
        )
        assert len(pkt["signal_hints"]) == 12
        assert 1 <= len(pkt["compositional_summaries"]) < 4

        # Full packet with real CallSupergraph, truth dict, route_matrix dict, and direct callee snippet.
        (tmp_path / "app").mkdir(exist_ok=True)
        (tmp_path / "app" / "a.py").write_text("def ep(x):\n    helper(x)\n", encoding="utf-8")
        (tmp_path / "app" / "b.py").write_text(
            "def helper(x):\n    os.system(x)\n", encoding="utf-8"
        )
        sg = graph_builder.CallSupergraph(tmp_path)
        _register_symbol(sg, _make_symbol("e1", "ep", "ep", "app/a.py", 1, 2))
        _register_symbol(sg, _make_symbol("h1", "helper", "helper", "app/b.py", 1, 2))
        ch = TracedCallChain(
            chain_id="ch-pf",
            entrypoint_id="e1",
            entrypoint_label="ep",
            entrypoint_file="app/a.py",
            sink_id="h1",
            sink_label="app/b.py:2 cmd_exec",
            sink_file="app/b.py",
            sink_line=2,
            hops=[
                {
                    "symbol_id": "e1",
                    "symbol": "ep",
                    "file_path": "app/a.py",
                    "line_start": 1,
                    "line_end": 2,
                },
                {
                    "symbol_id": "h1",
                    "symbol": "helper",
                    "file_path": "app/b.py",
                    "line_start": 1,
                    "line_end": 2,
                },
            ],
            files=["app/a.py", "app/b.py"],
            edge_kinds=["direct"],
            guards_along_chain=[],
            hop_count=2,
            cwe_id="CWE-78",
            pattern_id="cmd_exec",
            severity="critical",
        )

        class _DictTruth:
            def to_public_dict(self) -> dict[str, Any]:
                return {
                    "config_facts": [
                        {
                            "key": "debug",
                            "value_masked": "true",
                            "is_secret": False,
                            "file_path": "app/a.py",
                            "line_start": 1,
                            "framework": "fastapi",
                            "raw_bool": True,
                        }
                    ],
                    "filter_rules": [
                        {
                            "pattern": "/admin/**",
                            "expression": "authenticated",
                            "auth_required": True,
                            "file_path": "app/a.py",
                            "line_start": 1,
                            "framework": "fastapi",
                        }
                    ],
                }

        full_pkt = build_slice_prefetch_packet(
            sl2,
            sg,
            [ch, unrelated_chain],
            summaries,
            signals=(),
            framework_truth=_DictTruth(),
            route_matrix={
                "routes": [
                    {
                        "method": "get",
                        "path": "/admin",
                        "file_path": "app/a.py",
                        "line": 1,
                        "guards": ["require_admin"],
                    }
                ]
            },
            repo_root=tmp_path,
            max_chars=5000,
        )
        assert len(full_pkt["call_chain_packets"]) == 1
        assert full_pkt["relevant_config_facts"][0]["key"] == "debug"
        assert full_pkt["active_guards"][0]["pattern"] == "/admin/**"
        assert full_pkt["route_authz_rows"][0]["guards"] == ["require_admin"]
        assert full_pkt["direct_callee_snippets"][0]["file_path"] == "app/b.py"

        # Tiny snippet budget exercises remaining < 80 break & exact FQCN MyBatis unclosed tag.
        (tmp_path / "src").mkdir(exist_ok=True)
        (tmp_path / "src" / "ExactMapper.java").write_text(
            "package com.acme;\npublic interface ExactMapper { void findAll(); }\n",
            encoding="utf-8",
        )
        (tmp_path / "exact.xml").write_text(
            '<mapper namespace="com.acme.ExactMapper"><select id="findAll">SELECT 1',
            encoding="utf-8",
        )
        fq_mb = _extract_mybatis_snippets(tmp_path.resolve(), {"src/ExactMapper.java"})
        assert fq_mb[0][1]["symbol"] == "ExactMapper.findAll"
        assert (
            _extract_direct_callee_snippets(
                tmp_path, {"app/a.py"}, full_pkt["call_chain_packets"], [], max_snippet_chars=20
            )
            == []
        )

        # Route matrix max_rows cap.
        many_routes = [
            {"method": "GET", "path": f"/r{i}", "file_path": "app/a.py", "line": i}
            for i in range(15)
        ]
        assert len(_extract_route_authz_rows({"routes": many_routes}, {"app/a.py"})) == 12


# ---------------------------------------------------------------------------
# 4. route_matrix_pkg/python_extractor.py
# ---------------------------------------------------------------------------


class TestPythonRouteExtractorCoverage:
    def test_module_resolution_and_syntax_error(self) -> None:
        py_files = {"pkg/__init__.py", "pkg/sub/routes.py", "pkg/sub/__init__.py"}
        assert (
            _py_resolve_module_file("pkg/sub/app.py", "routes", 1, py_files) == "pkg/sub/routes.py"
        )
        assert _py_resolve_module_file("pkg/sub/app.py", "", 1, py_files) == "pkg/sub/__init__.py"
        assert _py_resolve_module_file("pkg/sub/app.py", "nope", 2, py_files) is None
        assert _py_resolve_module_file("pkg/sub/app.py", "", 0, py_files) is None
        bp_expr = ast.parse("Blueprint('bp', __name__, url_prefix='/bp')", mode="eval").body
        other_expr = ast.parse("Other()", mode="eval").body
        assert isinstance(bp_expr, ast.Call) and isinstance(other_expr, ast.Call)
        assert _py_router_prefix_and_guards(bp_expr) == ("/bp", [], "flask")
        assert _py_router_prefix_and_guards(other_expr) == ("", [], "")

        routes, routers, includes = _extract_python_routes("bad.py", "def broken(:\n", py_files)
        assert routes == [] and routers == {} and includes == []

        # Exercise _py_has_fastapi_validation (plain model type & default Query call) and public Depends.
        sample_src = """
@app.get("/items")
def list_items(item: MySchema, q: str = Query("x"), pub=Depends(public_route)):
    return item
"""
        s_routes, _, _ = _extract_python_routes("app/items.py", sample_src, {"app/items.py"})
        assert s_routes[0].has_input_validation is True
        assert "Depends(public_route)" in s_routes[0].public_markers

    def test_fastapi_flask_drf_django_and_include_edges(self) -> None:
        py_files = {"app/main.py", "app/v1.py", "app/users.py"}
        users_src = """
from fastapi import APIRouter, Depends, Security, Query, Body
from typing import Annotated

router = APIRouter(prefix="/users", dependencies=[Depends(lambda: None)])

class ItemPayload:
    pass

@public
def pub_helper():
    pass

# @public
@router.get("/health", dependencies=[Depends(get_current_user)])
def health():
    return {"ok": True}

@router.post(DYNAMIC_PATH)
def dyn(payload: Annotated[ItemPayload, Query(...)], body: dict = Body(...)):
    def nested():
        require_admin()
    if not current_user.is_admin:
        return None
    if not is_authenticated:
        return None
    serializer.is_valid()
    return payload

@router.get("/scoped")
def scoped(user=Security(get_current_user, scopes=["admin"])):
    return user

def imper_handler():
    require_role()

router.add_api_route(
    "/imper",
    imper_handler,
    methods=["POST"],
    dependencies=[Depends(require_admin)],
)
"""
        v1_src = """
from fastapi import APIRouter
from . import users
from .users import router as direct_users

v1_router = APIRouter(prefix="/v1", dependencies=[Depends(get_current_user)])
v1_router.include_router(users.router, prefix="/u", dependencies=[Depends(require_tenant)])
v1_router.include_router(direct_users, prefix="/d")
v1_router.include_router(v1_router)
"""
        main_src = """
from fastapi import FastAPI
from flask import Blueprint
from .v1 import v1_router

app = FastAPI()
app.include_router(v1_router, prefix="/api")

bp = Blueprint("bp", __name__, url_prefix="/bp")

def check_auth():
    return True

bp.before_request(check_auth)

@bp.before_request
def hook():
    if not current_user.role:
        return None

@bp.route("/info")
def info():
    return "ok"

class OrderView(APIView):
    permission_classes = [IsAuthenticated, AllowAny, CustomPermission]

    # @public
    def get(self, request):
        return None

    def post(self, request):
        require_owner()
        return None

urlpatterns = [
    "not-a-call",
    other_helper("x"),
    path("included/", include("other.urls")),
    # @public
    re_path(r"^orders/$", imper_view),
    path(DYNAMIC_ROUTE, dyn_view),
]

# @public
app.add_url_rule("/pub-rule", imper_view, methods=["GET"])
"""
        u_routes, u_routers, u_inc = _extract_python_routes("app/users.py", users_src, py_files)
        v_routes, v_routers, v_inc = _extract_python_routes("app/v1.py", v1_src, py_files)
        m_routes, m_routers, m_inc = _extract_python_routes("app/main.py", main_src, py_files)

        all_routes = [*u_routes, *v_routes, *m_routes]
        all_routers = {**u_routers, **v_routers, **m_routers}
        all_includes = [*m_inc, *u_inc, *v_inc]
        _apply_py_include_edges(all_routes, all_routers, all_includes)

        health = next(r for r in all_routes if r.handler == "health")
        assert "comment:public" in health.public_markers
        assert health.path == "/api/v1/u/users/health"
        assert "require_tenant" in health.inherited_guards
        assert "get_current_user" in health.inherited_guards

        dyn = next(r for r in all_routes if r.handler == "dyn")
        assert dyn.is_dynamic is True
        assert dyn.path == "<dynamic>"
        assert dyn.has_input_validation is True
        assert "if_not_current_user" in dyn.direct_guards

        scoped = next(r for r in all_routes if r.handler == "scoped")
        assert any("Security(get_current_user,scopes)" in g for g in scoped.direct_guards)

        imper = next(r for r in all_routes if r.handler == "imper_handler")
        assert "require_admin" in imper.direct_guards

        bp_info = next(r for r in all_routes if r.handler == "info")
        assert bp_info.framework == "flask"
        assert bp_info.path == "/bp/info"
        assert "check_auth" in bp_info.inherited_guards

        drf_get = next(r for r in all_routes if r.handler == "OrderView.get")
        assert "AllowAny" in drf_get.public_markers
        assert "comment:public" in drf_get.public_markers
        assert "IsAuthenticated" in drf_get.inherited_guards
        assert "CustomPermission" in drf_get.inherited_guards

        django_paths = {r.path for r in all_routes if r.framework == "django" and r.method == "ANY"}
        assert "/orders" in django_paths
        assert "<dynamic>" in django_paths


# ---------------------------------------------------------------------------
# 5. workspace_loader.py
# ---------------------------------------------------------------------------


def _make_project(
    *,
    source_type: str = "repository",
    repository_url: str | None = "https://github.com/org/repo",
    repository_type: str = "github",
    default_branch: str | None = "main",
    project_id: str = "proj-1",
    owner_id: str = "owner-1",
) -> Project:
    return Project(
        id=project_id,
        name="demo",
        owner_id=owner_id,
        source_type=source_type,
        repository_url=repository_url,
        repository_type=repository_type,
        default_branch=default_branch,
    )


class _FakeStreamResponse:
    def __init__(
        self,
        status_code: int,
        chunks: Sequence[bytes] = (),
        next_request: httpx.Request | None = None,
    ) -> None:
        self.status_code = status_code
        self._chunks = list(chunks)
        self.next_request = next_request

    async def aiter_bytes(self, chunk_size: int) -> AsyncIterator[bytes]:
        for c in self._chunks:
            yield c

    async def aclose(self) -> None:
        return None


class _FakeHttpClient:
    def __init__(self, responses: list[_FakeStreamResponse | Exception]) -> None:
        self._responses = list(responses)
        self.requests: list[httpx.Request] = []

    def build_request(
        self, method: str, url: str | httpx.URL, headers: Mapping[str, str] | None = None
    ) -> httpx.Request:
        return httpx.Request(method, url, headers=headers)

    async def send(self, request: httpx.Request, stream: bool = False) -> _FakeStreamResponse:
        self.requests.append(request)
        nxt = self._responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt


class TestWorkspaceLoaderCoverage:
    def test_resolve_git_commit_sha_and_fingerprint_edge_cases(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)

        monkeypatch.setattr(shutil, "which", lambda _name: None)
        assert resolve_git_commit_sha(repo) is None
        with pytest.raises(FileNotFoundError):
            workspace_fingerprint(repo)

        monkeypatch.setattr(shutil, "which", lambda _name: "/usr/bin/git")

        def run_oserr(*a: Any, **kw: Any) -> subprocess.CompletedProcess[str]:
            raise OSError("git broken")

        monkeypatch.setattr(subprocess, "run", run_oserr)
        assert resolve_git_commit_sha(repo) is None

        monkeypatch.setattr(
            subprocess,
            "run",
            lambda *a, **kw: subprocess.CompletedProcess([], 0, stdout="not-a-sha\n", stderr=""),
        )
        assert resolve_git_commit_sha(repo) is None
        with pytest.raises(ValueError, match="Invalid Git HEAD"):
            workspace_fingerprint(repo)

        # Directory fingerprint handles regular files, symlinks, and subdirectories.
        plain = tmp_path / "plain"
        (plain / "sub").mkdir(parents=True)
        (plain / "a.txt").write_text("hello", encoding="utf-8")
        (plain / "link").symlink_to("a.txt")
        fp = workspace_fingerprint(plain)
        assert len(fp) == 64
        assert validate_branch_name("feature/ok-1") is True
        assert validate_branch_name("../bad") is False

    def test_resolve_git_diff_scope_fetch_and_diff_parsing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)
        (repo / "src").mkdir()
        kept = repo / "src" / "kept.py"
        kept.write_text("a = 1\nb = 2\n", encoding="utf-8")
        outside = tmp_path / "outside.py"
        outside.write_text("x = 1\n", encoding="utf-8")
        (repo / "link_out.py").symlink_to(outside)

        monkeypatch.setattr(shutil, "which", lambda _name: None)
        no_git_scope = resolve_git_diff_scope(repo, "main")
        assert (
            no_git_scope.warning is not None and "git executable not found" in no_git_scope.warning
        )

        monkeypatch.setattr(shutil, "which", lambda _name: "/usr/bin/git")

        diff_out = "\n".join(
            [
                "+++ /dev/null",
                "+++ b/../escape.py",
                "+++ b/link_out.py",
                "+++ b/src/kept.py",
                "@@ not-a-hunk @@",
                "@@ -1,0 +2,0 @@",
                "@@ -1,1 +3 @@",
                "@@ -2,1 +5,2 @@",
            ]
        )
        remote_url = "https://github.com/org/repo.git"

        def fake_run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            if "rev-parse" in cmd and "HEAD" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout=("a" * 40) + "\n", stderr="")
            if "rev-parse" in cmd:
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")
            if "config" in cmd:
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=f"remote.origin.url\n{remote_url}\x00", stderr=""
                )
            if "diff" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout=diff_out, stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setattr(subprocess, "run", fake_run)
        monkeypatch.setattr(workspace_loader, "validate_git_url", lambda url: False)
        blocked = resolve_git_diff_scope(repo, "main")
        assert blocked.warning is not None and "untrusted origin remote URL" in blocked.warning
        assert blocked.changed_files == ["src/kept.py"]
        assert blocked.changed_lines["src/kept.py"] == [(3, 3), (5, 6)]

        monkeypatch.setattr(workspace_loader, "validate_git_url", lambda url: True)
        monkeypatch.setattr(
            workspace_loader,
            "run_git_remote",
            lambda *a, **kw: (_ for _ in ()).throw(ValueError("bad remote")),
        )
        # Error handling in _extract_git_metadata cleanup + diff scope unsafe config / origin/ branch / fallback.
        extract_dst = tmp_path / "git_strip"
        (extract_dst / ".git" / "hooks").mkdir(parents=True)
        (extract_dst / "sub").mkdir()
        (extract_dst / "sub" / ".git").write_text("gitdir: /evil\n", encoding="utf-8")
        (extract_dst / "sub" / "link_git").mkdir()
        (extract_dst / "sub" / "link_git" / ".git").symlink_to(tmp_path)
        workspace_loader._strip_untrusted_git_metadata(extract_dst)
        assert not (extract_dst / ".git").exists()
        assert not (extract_dst / "sub" / ".git").exists()
        assert not (extract_dst / "sub" / "link_git" / ".git").exists()

        err_scope = resolve_git_diff_scope(repo, "main")
        assert err_scope.warning is not None and "blocked" in err_scope.warning

        def fake_unsafe_cfg(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            if "rev-parse" in cmd and "HEAD" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout=("b" * 40) + "\n", stderr="")
            if "rev-parse" in cmd:
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")
            if "config" in cmd:
                return subprocess.CompletedProcess(
                    cmd, 0, stdout="core.fsmonitor\ntrue\x00", stderr=""
                )
            if "diff" in cmd:
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="diff err")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setattr(subprocess, "run", fake_unsafe_cfg)
        unsafe_scope = resolve_git_diff_scope(repo, "origin/main")
        assert (
            unsafe_scope.warning is not None and "untrusted git transport" in unsafe_scope.warning
        )
        assert unsafe_scope.changed_files == []

        def fake_no_origin(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            if "rev-parse" in cmd and "HEAD" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout=("c" * 40) + "\n", stderr="")
            if "rev-parse" in cmd:
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")
            if "config" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            if "diff" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setattr(subprocess, "run", fake_no_origin)
        no_origin = resolve_git_diff_scope(repo, "origin/main")
        assert no_origin.warning is not None and "no origin remote" in no_origin.warning

        def fake_subproc_err(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            if "rev-parse" in cmd and "HEAD" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout=("d" * 40) + "\n", stderr="")
            raise OSError("subproc fail")

        monkeypatch.setattr(subprocess, "run", fake_subproc_err)
        fail_scope = resolve_git_diff_scope(repo, "main")
        assert fail_scope.warning is not None and "Git diff failed" in fail_scope.warning

    async def test_load_project_workspace_zip_errors_and_cancel(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ws_root = tmp_path / "ws"
        monkeypatch.setattr(workspace_loader, "_WORKSPACE_ROOT", ws_root)

        # Pre-existing directory is wiped and rebuilt; FileNotFoundError maps to RuntimeError.
        (ws_root / "t-zip-miss").mkdir(parents=True)
        (ws_root / "t-zip-miss" / "stale.txt").write_text("old", encoding="utf-8")

        fake_zip_mod = ModuleType("app.services.zip_storage")

        @asynccontextmanager
        async def open_missing(pid: str, oid: str) -> AsyncIterator[io.BytesIO]:
            if pid:
                raise FileNotFoundError("no zip")
            yield io.BytesIO()

        monkeypatch.setattr(fake_zip_mod, "open_project_zip", open_missing, raising=False)
        monkeypatch.setitem(sys.modules, "app.services.zip_storage", fake_zip_mod)
        proj = _make_project(source_type="zip", repository_url=None)
        with pytest.raises(RuntimeError, match="ZIP 文件不存在"):
            await load_project_workspace(proj, "t-zip-miss")

        @asynccontextmanager
        async def open_corrupt(pid: str, oid: str) -> AsyncIterator[io.BytesIO]:
            yield io.BytesIO(b"not-a-zip")

        monkeypatch.setattr(fake_zip_mod, "open_project_zip", open_corrupt, raising=False)
        with pytest.raises(RuntimeError, match="无法解压项目文件"):
            await load_project_workspace(proj, "t-zip-bad")

        # Cancel during fingerprint hashing in _extract_workspace.
        good_zip = _make_zip_bytes([("pkg/app.py", b"x = 1\n")])
        with pytest.raises(asyncio.CancelledError):
            workspace_loader._extract_workspace(
                io.BytesIO(good_zip),
                str(tmp_path / "cancel_dst"),
                True,
                cancel_check=lambda: True,
            )

        zip_file = tmp_path / "sample.zip"
        zip_file.write_bytes(good_zip)
        extract_dst = tmp_path / "extract_dst"
        extract_dst.mkdir()
        assert (
            workspace_loader._extract_workspace_path(
                str(zip_file), str(extract_dst), cancel_check=lambda: False
            )
            is None
        )
        assert (extract_dst / "pkg" / "app.py").is_file()

    async def test_load_project_workspace_archive_download_and_git_fallbacks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ws_root = tmp_path / "ws"
        monkeypatch.setattr(workspace_loader, "_WORKSPACE_ROOT", ws_root)
        monkeypatch.setattr(workspace_loader, "validate_git_url", lambda url, repo_type=None: True)

        valid_zip = _make_zip_bytes([("repo-main/src/app.py", b"print(1)\n")])

        # 1) GitHub codeload redirect + single top-level directory unwrap.
        redirect_req = httpx.Request("GET", "https://codeload.github.com/org/repo/zip/main")
        gh_client = _FakeHttpClient(
            [
                _FakeStreamResponse(302, next_request=redirect_req),
                _FakeStreamResponse(200, chunks=[valid_zip]),
            ]
        )

        @asynccontextmanager
        async def fake_gh_ctx(timeout: float = 60.0) -> AsyncIterator[_FakeHttpClient]:
            yield gh_client

        monkeypatch.setattr(workspace_loader, "git_http_client", fake_gh_ctx)
        out = await load_project_workspace(
            _make_project(repository_type="github"),
            "t-gh-ok",
            github_token="ghp_test",
        )
        assert isinstance(out, str)
        assert out.endswith("repo-main")
        assert (Path(out) / "src" / "app.py").is_file()
        cleanup_workspace("t-gh-ok")
        assert not (ws_root / "t-gh-ok").exists()

        # 2) GitLab archive download with PRIVATE-TOKEN.
        gl_client = _FakeHttpClient([_FakeStreamResponse(200, chunks=[valid_zip])])

        @asynccontextmanager
        async def fake_gl_ctx(timeout: float = 60.0) -> AsyncIterator[_FakeHttpClient]:
            yield gl_client

        monkeypatch.setattr(workspace_loader, "git_http_client", fake_gl_ctx)
        gl_out = await load_project_workspace(
            _make_project(
                repository_url="https://gitlab.com/grp/proj",
                repository_type="gitlab",
            ),
            "t-gl-ok",
            gitlab_token="glpat_test",
        )
        assert isinstance(gl_out, str)
        assert gl_client.requests[0].headers["PRIVATE-TOKEN"] == "glpat_test"
        assert (Path(gl_out) / "src" / "app.py").is_file()

        # 3) Archive exceeding MAX_ARCHIVE_BYTES raises ArchiveError (patch limit, no 500MB alloc).
        with monkeypatch.context() as m:
            m.setattr(workspace_loader, "MAX_ARCHIVE_BYTES", 10)
            oversized_client = _FakeHttpClient([_FakeStreamResponse(200, chunks=[b"x" * 16])])

            @asynccontextmanager
            async def fake_big_ctx(timeout: float = 60.0) -> AsyncIterator[_FakeHttpClient]:
                yield oversized_client

            m.setattr(workspace_loader, "git_http_client", fake_big_ctx)
            with pytest.raises(ArchiveError, match="500 MB"):
                await load_project_workspace(_make_project(repository_type="github"), "t-big")

        # 4) Archive 404 + exception fall back to git clone; test git --version failures.
        fail_client = _FakeHttpClient(
            [
                _FakeStreamResponse(404),
                RuntimeError("stream reset"),
                RuntimeError("stream reset"),
                RuntimeError("stream reset"),
                RuntimeError("stream reset"),
                RuntimeError("stream reset"),
            ]
        )

        @asynccontextmanager
        async def fake_fail_ctx(timeout: float = 60.0) -> AsyncIterator[_FakeHttpClient]:
            yield fail_client

        monkeypatch.setattr(workspace_loader, "git_http_client", fake_fail_ctx)

        monkeypatch.setattr(
            subprocess,
            "run",
            lambda *a, **kw: subprocess.CompletedProcess([], 1, stdout="", stderr="no git"),
        )
        with pytest.raises(RuntimeError, match="Git 未安装"):
            await load_project_workspace(_make_project(repository_type="github"), "t-nogit1")

        def raise_fnf(*a: Any, **kw: Any) -> subprocess.CompletedProcess[str]:
            raise FileNotFoundError("git")

        monkeypatch.setattr(subprocess, "run", raise_fnf)
        with pytest.raises(RuntimeError, match="Git 未安装"):
            await load_project_workspace(_make_project(repository_type="github"), "t-nogit2")

        def raise_to(*a: Any, **kw: Any) -> subprocess.CompletedProcess[str]:
            raise subprocess.TimeoutExpired(["git"], 10)

        monkeypatch.setattr(subprocess, "run", raise_to)
        with pytest.raises(RuntimeError, match="Git 检测超时"):
            await load_project_workspace(_make_project(repository_type="github"), "t-gito")

        # 5) gitblit HTTP/SSH, bitbucket creds, SSH clone success/fail, error mapping, empty dir, with_fingerprint.
        monkeypatch.setattr(
            subprocess,
            "run",
            lambda *a, **kw: subprocess.CompletedProcess([], 0, stdout="git 2.45\n", stderr=""),
        )
        monkeypatch.setattr(
            workspace_loader,
            "gitblit_http_remote",
            lambda url, token: (url, {"GIT_CONFIG_NOSYSTEM": "1"}),
        )

        with pytest.raises(RuntimeError, match="SSH 密钥"):
            await load_project_workspace(
                _make_project(
                    repository_url="ssh://git@gitblit.example.com/repo.git",
                    repository_type="gitblit",
                ),
                "t-gb-ssh",
            )

        def clone_ok(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            dst = Path(cmd[-1])
            (dst / "main.py").write_text("x = 1\n", encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        gb_http_out = await load_project_workspace(
            _make_project(
                repository_url="https://gitblit.example.com/r/repo.git",
                repository_type="gitblit",
            ),
            "t-gb-http",
            gitblit_token="gb_tok",
            git_clone_fn=clone_ok,
        )
        assert isinstance(gb_http_out, str)
        assert (Path(gb_http_out) / "main.py").is_file()

        bb_res = await load_project_workspace(
            _make_project(
                repository_url="https://bitbucket.org/org/repo.git",
                repository_type="bitbucket",
            ),
            "t-bb-ok",
            bitbucket_token="user:pass",
            git_clone_fn=clone_ok,
            with_fingerprint=True,
        )
        assert isinstance(bb_res, tuple)
        path_fp, fp = bb_res
        assert Path(path_fp).is_dir()
        assert len(fp) == 64

        def clone_empty(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with pytest.raises(RuntimeError, match="项目目录为空"):
            await load_project_workspace(
                _make_project(
                    repository_url="https://example.com/org/repo.git",
                    repository_type="other",
                ),
                "t-empty",
                branch_name="main",
                git_clone_fn=clone_empty,
            )

        # SSH clone branch failure then fallback success.
        ssh_calls: list[str | None] = []

        def fake_ssh_clone(
            url: str, key: str, dst: str, branch: str | None = None, **kwargs: Any
        ) -> dict[str, Any]:
            ssh_calls.append(branch)
            if branch is None:
                (Path(dst) / "app.py").write_text("ok = True\n", encoding="utf-8")
                return {"success": True}
            return {"success": False, "message": "branch missing"}

        monkeypatch.setattr(GitSSHOperations, "clone_repo_with_ssh", fake_ssh_clone)
        ssh_out = await load_project_workspace(
            _make_project(
                repository_url="git@github.com:org/repo.git",
                repository_type="other",
            ),
            "t-ssh-fb",
            ssh_private_key="FAKE-KEY",
        )
        assert isinstance(ssh_out, str)
        assert ssh_calls[-1] is None
        assert (Path(ssh_out) / "app.py").is_file()

        # Error classification branches.
        error_cases = [
            ("Authentication failed", "认证失败", "other"),
            ("Repository not found", "仓库不存在", "other"),
            ("Could not resolve host", "无法解析主机名", "other"),
            ("Permission denied", "无访问权限", "other"),
            ("weird bitbucket leak", "Bitbucket", "bitbucket"),
            ("weird gitblit leak", "Gitblit", "gitblit"),
            ("generic boom", "generic boom", "other"),
        ]
        for stderr, expected, rtype in error_cases:

            def clone_fail(
                cmd: list[str], _err: str = stderr, **kw: Any
            ) -> subprocess.CompletedProcess[str]:
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr=_err)

            repo_url = (
                "https://bitbucket.org/org/repo.git"
                if rtype == "bitbucket"
                else "https://example.com/org/repo.git"
            )
            with pytest.raises(RuntimeError, match=expected):
                await load_project_workspace(
                    _make_project(
                        repository_url=repo_url,
                        repository_type=rtype,
                    ),
                    f"t-err-{abs(hash((stderr, rtype))) % 10000}",
                    branch_name="main",
                    git_clone_fn=clone_fail,
                )

        # TimeoutExpired in clone branch and fallback.
        def clone_timeout(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            raise subprocess.TimeoutExpired(cmd, 120)

        with pytest.raises(RuntimeError, match="克隆超时"):
            await load_project_workspace(
                _make_project(
                    repository_url="https://example.com/org/repo.git",
                    repository_type="other",
                ),
                "t-to",
                git_clone_fn=clone_timeout,
            )

        # validate_git_url false raises RuntimeError.
        monkeypatch.setattr(workspace_loader, "validate_git_url", lambda url, repo_type=None: False)
        with pytest.raises(RuntimeError, match="未获授权"):
            await load_project_workspace(
                _make_project(
                    repository_url="https://evil.invalid/org/repo.git",
                    repository_type="other",
                ),
                "t-blocked",
            )
