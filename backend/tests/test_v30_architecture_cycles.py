"""Architecture invariants for ShadowLens v30.0 orchestrator split and acyclic imports."""

from __future__ import annotations

import ast
import sys
from contextlib import AsyncExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.services.audit_engine import live_authz_prober
from app.services.audit_engine.agents import orchestrator as orch_mod
from app.services.audit_engine.agents.orchestrator import AuditOrchestrator
from app.services.audit_engine.blackboard import AuditBlackboard, AuditSlice
from app.services.audit_engine.pipeline import AuditPipelineConfig
from app.services.audit_engine.sandbox import client as sandbox_client
from app.services.llm.service import LLMService
from app.services.llm.types import LLMConfig, LLMProvider

_AUDIT_ENGINE_ROOT = Path(__file__).resolve().parents[1] / "app" / "services" / "audit_engine"
_PKG_PREFIX = "app.services.audit_engine"
_AGENTS_DIR = _AUDIT_ENGINE_ROOT / "agents"
_STAGES_DIR = _AGENTS_DIR / "stages"

_EXPECTED_STAGE_FILES = (
    "__init__.py",
    "phase0_recon.py",
    "memory_checkpoint.py",
    "hunter_stage.py",
    "critic_stage.py",
    "live_verify_stage.py",
    "patch_stage.py",
)

_EXPECTED_ORCHESTRATOR_METHODS = (
    # Facade
    "__init__",
    "_localize_prompt",
    "_prompt_template_meta",
    "_event",
    "_warn",
    "_mark_superseded",
    "_has_unrecovered_partial_work",
    "_norm_rel_path",
    "_is_engine_skipped",
    "_taint_engine_skipped",
    "_poll_steering",
    "_phases",
    "_drive",
    "run",
    # phase0_recon
    "_baseline",
    "_run_wave14b_analyzers",
    "_seed_offline_signals",
    "_refresh_call_chains_and_summaries",
    "_summarize_ambiguous_symbol",
    "_baseline_scans",
    "_prepare_taint",
    "_ingest_taint",
    "_architect",
    "_plan_slices",
    "_apply_diff_scope",
    "_restore_resume_slices",
    # memory_checkpoint
    "_snapshot",
    "_sync",
    "_save_orchestrator_checkpoint",
    "_restore",
    "_save_slice_state",
    "_hydrate_project_security_memory",
    "_persist_project_security_memory",
    "_ensure_slice_memory_context",
    "_compute_slice_memory_fingerprint",
    "_try_reuse_slice_from_memory",
    "_record_slice_to_memory",
    "_annotate_triage_memory_matches",
    "_refresh_stage_telemetry",
    "_sync_phase0_ux_stats",
    "_apply_architecture_plan_artifacts",
    # hunter_stage
    "_agent",
    "_pool",
    "_packet",
    "_build_hunter_task",
    "_resolve_hunter_prompt",
    "_hunters",
    "_run_ensemble_hunters",
    "_maybe_run_hybrid_joern",
    "_match_hybrid_joern_flows_for_slice",
    "_is_small_security_repo",
    "_gateway_for_adaptive_role",
    # critic_stage
    "_should_use_dual_critic",
    "_run_dual_critic",
    "_review_one",
    "_review_critic_batch",
    "_review",
    "_should_arbitrate",
    "_arbitrate_finding",
    "_apply_low_info_static_fast_path",
    "_server_only_facts_for_prompt",
    "_live_guarded_routes_for_prompt",
    # live_verify_stage
    "_ensure_shared_live_app",
    "_stop_shared_live_app",
    "_ensure_verification_sandbox",
    "_release_owned_sandbox",
    "_extract_shared_live_http_candidates",
    "_promote_shared_live_http_finding",
    "_run_blind_live_reproduction",
    "_run_auto_dual_proof",
    "_refresh_live_confirmation_gate",
    "_detect_auth_bootstrap",
    "_sync_intelligence_sandbox",
    "_verifier_iteration_budget",
    "_critic_iteration_budget",
    # patch_stage
    "_postprocess_findings",
    "_record_patch_verification_outcomes",
    "_resolve_patch_repair_llm",
    "_run_script_red_blue_patch_verification",
    "_run_auto_patch_verification",
)

_EXPECTED_MODULE_REEXPORTS = (
    "AuditOrchestrator",
    "TaskCompleteEvent",
    "CodeIndex",
    "LSPBridge",
    "PersistentSandbox",
    "SandboxImageRouter",
    "ManagedLiveStack",
    "ExternalStagingHttpTransport",
    "SharedVerifierAppSession",
    "ProjectSecurityMemory",
    "BaselineSastRunner",
    "CustomRuleRunner",
    "extract_route_matrix",
    "extract_framework_truth",
    "build_second_order_bridges",
    "analyze_business_logic_anomalies",
    "analyze_gadget_reachability",
    "analyze_fullstack_gaps",
    "auto_verify_top_patches",
    "run_blind_reproduction_for_finding",
    "run_composite_chain_live_verification",
    "deserialize_live_verification_from_storage",
    "detect_runnable_http_app",
    "detect_stack_blueprint",
    "provision_multirole_sessions",
    "probe_live_authz_matrix",
    "create_docker_client",
    "create_taint_backend",
    "resolve_git_diff_scope",
    "run_host_static_fallback",
    "run_hybrid_joern_enrichment",
    "build_recon_model",
    "compute_code_stats",
    "_LoopBoundRepairLLM",
    "_LoopBoundSandboxProxy",
    "_LoopBoundStackAdapter",
    "_ManagedToHttpxTransport",
    "_ArbiterDecisionArgs",
    "_ArbiterDecisionTool",
    "_ARBITER_SYSTEM_PROMPT",
    "_extract_recon_routes",
    "_build_index",
    "_candidate_test_files",
    "_build_role_overrides",
    "_format_counter_evidence",
    "_merge_counter_evidence",
    "_lower_severity",
    "_append_reasoning_notes",
    "_compute_file_hashes",
    "_strip_review_fields_for_slice_memory",
    "_is_recoverable_ephemeral_sandbox_checkpoint",
    "_is_recoverable_poisoning_checkpoint",
    "_is_verification_complete",
    "_should_fast_path_low_info_verifier",
    "_should_fast_path_verifier",
    "_extract_truth_anomalies",
    "_evaluate_finding_confirmation",
    "_finding_sink_file",
    "_collect_related_candidates",
    "_is_http_reproducible_medium",
    "_is_login_first_candidate",
    "_merge_missing_roles",
    "_project_repro_lessons_path",
    "_append_repro_lesson_hints",
    "_resolve_fallback_repro_llm",
    "_index_direct_pass_evidence",
    "_run_modern_protocol_live_probes",
    "_VERIFIER_BASE_ITERATIONS",
    "_VERIFIER_HIGH_MULTIHOP_ITERATIONS",
    "_VERIFIER_EXTENSION_ITERATIONS",
)


def _module_name_for(path: Path) -> str:
    rel = path.relative_to(_AUDIT_ENGINE_ROOT).with_suffix("")
    parts = list(rel.parts)
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join([_PKG_PREFIX, *parts])


def _is_type_checking_guard(node: ast.If) -> bool:
    test = node.test
    return (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
        isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
    )


def _iter_module_level_imports(stmts: list[ast.stmt]):
    for node in stmts:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            yield node
        elif isinstance(node, ast.If) and not _is_type_checking_guard(node):
            yield from _iter_module_level_imports(node.body)
            yield from _iter_module_level_imports(node.orelse)
        elif isinstance(node, (ast.Try, ast.TryStar)):
            yield from _iter_module_level_imports(node.body)
            for handler in node.handlers:
                yield from _iter_module_level_imports(handler.body)
            yield from _iter_module_level_imports(node.orelse)
            yield from _iter_module_level_imports(node.finalbody)


def _tarjan_sccs(graph: dict[str, set[str]]) -> list[list[str]]:
    sys.setrecursionlimit(max(10000, len(graph) * 10 + 1000))
    index = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    cycles: list[list[str]] = []

    def strongconnect(node: str) -> None:
        nonlocal index
        indices[node] = lowlink[node] = index
        index += 1
        stack.append(node)
        on_stack.add(node)

        for dep in sorted(graph[node]):
            if dep not in indices:
                strongconnect(dep)
                lowlink[node] = min(lowlink[node], lowlink[dep])
            elif dep in on_stack:
                lowlink[node] = min(lowlink[node], indices[dep])

        if lowlink[node] == indices[node]:
            scc: list[str] = []
            while True:
                member = stack.pop()
                on_stack.remove(member)
                scc.append(member)
                if member == node:
                    break
            if len(scc) > 1:
                cycles.append(sorted(scc))

    for mod in sorted(graph):
        if mod not in indices:
            strongconnect(mod)
    return cycles


def test_audit_engine_has_zero_non_trivial_import_cycles() -> None:
    files = sorted(_AUDIT_ENGINE_ROOT.rglob("*.py"))
    modules = {_module_name_for(f): f for f in files}
    graph: dict[str, set[str]] = {mod: set() for mod in modules}

    for mod, path in modules.items():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        is_pkg = path.name == "__init__.py"
        pkg_parts = mod.split(".") if is_pkg else mod.split(".")[:-1]
        for node in _iter_module_level_imports(tree.body):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in modules and alias.name != mod:
                        graph[mod].add(alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.level > 0:
                    base_parts = pkg_parts[: len(pkg_parts) - (node.level - 1)]
                    target = ".".join(base_parts + (node.module.split(".") if node.module else []))
                else:
                    target = node.module or ""
                needs_target = False
                for alias in node.names:
                    if alias.name == "*":
                        needs_target = True
                        continue
                    sub = f"{target}.{alias.name}" if target else alias.name
                    if sub in modules:
                        if sub != mod:
                            graph[mod].add(sub)
                    else:
                        needs_target = True
                if needs_target and target in modules and target != mod:
                    graph[mod].add(target)

    cycles = _tarjan_sccs(graph)
    assert cycles == [], f"Unexpected non-trivial import cycles: {cycles}"


def test_orchestrator_facade_and_stage_decomposition_contract() -> None:
    orch_path = _AGENTS_DIR / "orchestrator.py"
    orch_lines = orch_path.read_text(encoding="utf-8").splitlines()
    assert len(orch_lines) < 1300, f"orchestrator.py too large: {len(orch_lines)} LOC"
    assert len(orch_lines) < 1200, f"orchestrator.py exceeded 1200 LOC goal: {len(orch_lines)}"

    for filename in _EXPECTED_STAGE_FILES:
        stage_file = _STAGES_DIR / filename
        assert stage_file.is_file(), f"Missing stage module: {stage_file}"
        tree = ast.parse(stage_file.read_text(encoding="utf-8"), filename=str(stage_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.endswith(".orchestrator")
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                assert module != "orchestrator"
                assert not module.endswith(".orchestrator")

    for method_name in _EXPECTED_ORCHESTRATOR_METHODS:
        assert callable(getattr(AuditOrchestrator, method_name, None)), (
            f"AuditOrchestrator missing method: {method_name}"
        )

    for symbol in _EXPECTED_MODULE_REEXPORTS:
        assert hasattr(orch_mod, symbol), f"orchestrator missing re-export: {symbol}"

    assert orch_mod.provision_multirole_sessions is live_authz_prober.provision_multirole_sessions
    assert orch_mod.create_docker_client is sandbox_client.create_docker_client


class _StubLLM(LLMService):
    def __init__(self, tag: str = "default") -> None:
        self.tag = tag
        self._config = LLMConfig(
            provider=LLMProvider.OPENAI,
            api_key="test-key",
            model=f"stub-{tag}",
            timeout=10,
        )


@pytest.mark.asyncio
async def test_phase0_recon_invokes_run_phase0_dag_and_records_timings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "app.py").write_text(
        "def health():\n    return {'ok': True}\n", encoding="utf-8"
    )
    scratch = tmp_path / "scratch"
    scratch.mkdir()

    called = {"route": 0, "truth": 0, "dag": 0}
    from app.services.audit_engine.agents.stages import phase0_recon as phase0_mod

    orig_dag = phase0_mod.run_phase0_dag

    async def _wrapped_dag(*args, **kwargs):
        called["dag"] += 1
        return await orig_dag(*args, **kwargs)

    def _route_stub(_root: Path):
        called["route"] += 1
        return {"routes": [{"file_path": "app.py", "path": "/health", "method": "GET"}]}

    def _truth_stub(_root: Path):
        called["truth"] += 1
        return SimpleNamespace(
            feature_flags={},
            to_public_dict=lambda: {"frameworks": ["stub"]},
        )

    monkeypatch.setattr(phase0_mod, "run_phase0_dag", _wrapped_dag)
    monkeypatch.setattr(orch_mod, "extract_route_matrix", _route_stub)
    monkeypatch.setattr(orch_mod, "extract_framework_truth", _truth_stub)

    cfg = AuditPipelineConfig(project_root=tmp_path, use_sandbox=False, enable_verifier=False)
    orch = AuditOrchestrator(cfg, _StubLLM())
    orch.task_dir = tmp_path / ".task"
    orch.task_dir.mkdir()
    orch.board = AuditBlackboard(cfg.task_id, orch.task_dir)

    async with AsyncExitStack() as stack:
        await orch._baseline(stack, scratch)

    assert called["dag"] == 1
    assert called["route"] == 1
    assert called["truth"] == 1
    timings = orch.repo_stats["phase_timings_ms"]
    assert "wave_wall_ms" in timings
    assert "route_matrix" in timings
    assert "code_stats" in timings
    assert "framework_truth" in timings
    assert orch.repo_stats["phase0_cache_hits"] == []
    orch._refresh_stage_telemetry()
    assert orch.repo_stats["stage_telemetry"]["phase_timings_ms"] == timings


@pytest.mark.asyncio
async def test_hunter_stage_integrates_tiered_routing_and_kv_telemetry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "fmt.py").write_text("def fmt(x):\n    return str(x)\n", encoding="utf-8")
    (tmp_path / "auth.py").write_text("def login(u):\n    return u\n", encoding="utf-8")

    cfg = AuditPipelineConfig(
        project_root=tmp_path,
        use_sandbox=False,
        enable_verifier=False,
        streaming_pipeline=False,
    )
    deep_llm = _StubLLM("deep")
    fast_llm = _StubLLM("fast")
    orch = AuditOrchestrator(cfg, deep_llm)
    orch._tier_llms = {"hunter_fast": fast_llm, "hunter_deep": deep_llm}
    orch.task_dir = tmp_path / ".task"
    orch.task_dir.mkdir()
    orch.board = AuditBlackboard(cfg.task_id, orch.task_dir)

    low_slice = AuditSlice(
        slice_id="s-low",
        slice_type="entrypoint_module",
        title="Formatter helpers",
        priority="P2",
        target_files=["fmt.py"],
        signal_ids=[],
    )
    high_slice = AuditSlice(
        slice_id="s-high",
        slice_type="entrypoint_module",
        title="Auth login",
        priority="P0",
        target_files=["auth.py"],
        signal_ids=[],
    )
    orch.slices = [low_slice, high_slice]
    await orch.board.add_slice(low_slice)
    await orch.board.add_slice(high_slice)

    chosen_models: dict[str, str] = {}

    async def _fake_agent(_role, _name, _prompt, _task, *, slice_=None, gateway_override=None, **_kw):
        assert slice_ is not None
        chosen_models[slice_.slice_id] = gateway_override.service.tag
        slice_.status = "completed"

    monkeypatch.setattr(orch, "_agent", _fake_agent)
    monkeypatch.setattr(
        orch, "_build_hunter_task", AsyncMock(return_value=({"slice": "stub"}, 4, 0))
    )
    monkeypatch.setattr(orch, "_try_reuse_slice_from_memory", AsyncMock(return_value=False))
    monkeypatch.setattr(orch, "_record_slice_to_memory", AsyncMock())
    monkeypatch.setattr(orch, "_save_orchestrator_checkpoint", AsyncMock())
    monkeypatch.setattr(orch, "_save_slice_state", AsyncMock())

    await orch._hunters(streaming=False)

    assert chosen_models == {"s-low": "fast", "s-high": "deep"}
    kv = orch.repo_stats["kv_cache_telemetry"]
    assert kv["tiered_fast_slices"] == 1
    assert kv["tiered_deep_slices"] == 1
    orch._refresh_stage_telemetry()
    assert orch.repo_stats["stage_telemetry"]["kv_cache_telemetry"] == kv
