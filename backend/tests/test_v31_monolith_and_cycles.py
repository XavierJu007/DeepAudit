"""Architecture, facade parity, monkeypatch propagation, and route-order invariants for v31.0."""

from __future__ import annotations

import ast
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import BackgroundTasks

from app.api.v1.endpoints import agent_tasks
from app.services.audit_engine import live_authz_prober, patch_auto_verifier
from app.services.audit_engine.sandbox import live_stack_deployer

_BACKEND_APP = Path(__file__).resolve().parents[1] / "app"
_AUDIT_ENGINE_ROOT = _BACKEND_APP / "services" / "audit_engine"
_ENDPOINTS_ROOT = _BACKEND_APP / "api" / "v1" / "endpoints"

# Exact pre-split snapshot of (path, tuple(sorted(methods)), endpoint_name) at commit 203322c.
_EXPECTED_AGENT_TASK_ROUTES: tuple[tuple[str, tuple[str, ...], str], ...] = (
    ("/", ("POST",), "create_agent_task"),
    ("/", ("GET",), "list_agent_tasks"),
    ("/projects/{project_id}/regressions", ("GET",), "list_project_regressions"),
    ("/{task_id}", ("GET",), "get_agent_task"),
    ("/{task_id}/start", ("POST",), "start_agent_task"),
    ("/{task_id}/resume", ("POST",), "resume_agent_task"),
    ("/{task_id}/expand-slices", ("POST",), "expand_agent_task_slices"),
    ("/{task_id}/cancel", ("POST",), "cancel_agent_task"),
    ("/{task_id}/control", ("POST",), "create_agent_task_control"),
    ("/{task_id}/control", ("GET",), "list_agent_task_controls"),
    ("/{task_id}", ("DELETE",), "delete_agent_task"),
    ("/{task_id}/findings", ("GET",), "list_agent_findings"),
    ("/{task_id}/findings/localize", ("POST",), "localize_agent_findings"),
    ("/{task_id}/findings/{finding_id}", ("GET",), "get_agent_finding"),
    ("/{task_id}/findings/{finding_id}", ("PATCH",), "update_agent_finding"),
    ("/{task_id}/findings/{finding_id}/blind-reproduce", ("POST",), "blind_reproduce_agent_finding"),
    ("/{task_id}/findings/{finding_id}/verify-patch", ("POST",), "verify_agent_finding_patch"),
    ("/{task_id}/chains/{chain_id}/verify-live", ("POST",), "verify_composite_chain_live"),
    ("/{task_id}/findings/{finding_id}/distill-rule", ("POST",), "distill_agent_finding_rule"),
    ("/{task_id}/security-memory", ("GET",), "get_task_security_memory"),
    ("/{task_id}/findings/{finding_id}/reviews", ("GET",), "list_agent_finding_reviews"),
    ("/{task_id}/slices", ("GET",), "list_agent_slices"),
    ("/{task_id}/signals", ("GET",), "list_agent_signals"),
    ("/{task_id}/blackboard", ("GET",), "list_agent_blackboard"),
    ("/{task_id}/agent-tree", ("GET",), "get_agent_tree"),
    ("/{task_id}/tree", ("GET",), "get_agent_tree"),
    ("/{task_id}/events/list", ("GET",), "list_agent_events"),
    ("/{task_id}/events/export", ("GET",), "export_agent_events"),
    ("/{task_id}/stream", ("GET",), "stream_agent_events"),
    ("/{task_id}/events", ("GET",), "stream_agent_events"),
    ("/{task_id}/summary", ("GET",), "get_agent_task_summary"),
    ("/{task_id}/checkpoints", ("GET",), "list_agent_checkpoints"),
    ("/{task_id}/checkpoints/{checkpoint_id}", ("GET",), "get_agent_checkpoint"),
    ("/{task_id}/diff", ("GET",), "get_agent_task_diff"),
    ("/{task_id}/compare/{baseline_task_id}", ("GET",), "compare_agent_tasks"),
    ("/{task_id}/export/sarif", ("GET",), "export_agent_task_sarif"),
    ("/{task_id}/export", ("GET",), "generate_audit_report"),
    ("/{task_id}/report", ("GET",), "generate_audit_report"),
)


def _module_name_for(path: Path) -> str:
    rel = path.relative_to(_BACKEND_APP).with_suffix("")
    parts = list(rel.parts)
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(["app", *parts])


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


def test_audit_engine_and_endpoints_have_zero_import_cycles() -> None:
    files = sorted(
        list(_AUDIT_ENGINE_ROOT.rglob("*.py")) + list(_ENDPOINTS_ROOT.rglob("*.py"))
    )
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
                    target = ".".join(
                        base_parts + (node.module.split(".") if node.module else [])
                    )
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


def test_v31_facade_loc_ceilings_and_submodule_isolation() -> None:
    specs = [
        (
            _AUDIT_ENGINE_ROOT / "sandbox" / "live_stack_deployer.py",
            700,
            _AUDIT_ENGINE_ROOT / "sandbox" / "live_stack",
            (
                "__init__.py",
                "models_and_helpers.py",
                "sql_and_session_seed.py",
                "language_blueprints.py",
                "canary_and_probes.py",
                "container_lifecycle.py",
            ),
            "live_stack_deployer",
        ),
        (
            _AUDIT_ENGINE_ROOT / "live_authz_prober.py",
            500,
            _AUDIT_ENGINE_ROOT / "live_authz",
            (
                "__init__.py",
                "redaction_and_jar.py",
                "response_classifiers.py",
                "seed_extraction.py",
                "matrix_runner.py",
            ),
            "live_authz_prober",
        ),
        (
            _AUDIT_ENGINE_ROOT / "patch_auto_verifier.py",
            500,
            _AUDIT_ENGINE_ROOT / "patch_verify",
            (
                "__init__.py",
                "diff_normalization.py",
                "fuzzy_apply.py",
                "llm_repair.py",
                "runner.py",
            ),
            "patch_auto_verifier",
        ),
        (
            _ENDPOINTS_ROOT / "agent_tasks.py",
            400,
            _ENDPOINTS_ROOT / "agent_tasks_routes",
            (
                "__init__.py",
                "lifecycle.py",
                "findings_and_diff.py",
                "verification_and_patches.py",
                "exports_and_streams.py",
            ),
            "agent_tasks",
        ),
    ]

    for facade_path, max_loc, pkg_dir, expected_files, facade_name in specs:
        loc = len(facade_path.read_text(encoding="utf-8").splitlines())
        assert loc < max_loc, f"{facade_path.name} exceeded {max_loc} LOC ceiling: {loc}"

        for filename in expected_files:
            sub = pkg_dir / filename
            assert sub.is_file(), f"Missing submodule: {sub}"
            tree = ast.parse(sub.read_text(encoding="utf-8"), filename=str(sub))
            for node in _iter_module_level_imports(tree.body):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        assert not alias.name.endswith(f".{facade_name}"), (
                            f"{sub} imports facade {facade_name}"
                        )
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    assert mod != facade_name and not mod.endswith(f".{facade_name}"), (
                        f"{sub} imports facade {facade_name}"
                    )


def test_v31_facade_reexport_and_all_parity() -> None:
    expected = {
        live_stack_deployer: (
            "DEFAULT_APP_PORT",
            "DEFAULT_CANARY_PORT",
            "DEFAULT_POSTGRES_IMAGE",
            "ManagedLiveStack",
            "StackBlueprint",
            "StackDependencyError",
            "detect_stack_blueprint",
            "discover_safe_sql_seeds",
            "provision_multirole_sessions",
            "resolve_local_postgres_image",
            "_PROBE_SCRIPT",
            "_CANARY_SERVER_SCRIPT",
            "_plan_sql_session_seed",
            "_validate_and_lock_probe_url",
            "_stack_probe_sync",
            "_ls_attr",
        ),
        live_authz_prober: (
            "STANDARD_ROLES",
            "MultiRoleSessionJar",
            "LoopBoundStackAdapter",
            "probe_live_authz_matrix",
            "provision_multirole_sessions",
            "extract_confirmed_authz_direct_pass",
            "_classify_response_guard",
            "_extract_login_credentials",
            "_stack_probe_sync",
            "_redact_headers",
            "_redact_body_preview",
            "_seed_generic_sql_sessions",
            "_la_attr",
        ),
        patch_auto_verifier: (
            "PATCH_VERIFIED",
            "PATCH_FAILED",
            "PATCH_APPLY_ERROR",
            "PATCH_TESTS_FAILED",
            "PATCH_STILL_VULNERABLE",
            "PATCH_INCONCLUSIVE",
            "PATCH_SKIPPED",
            "PatchVerificationOutcome",
            "auto_verify_top_patches",
            "repair_failed_patch_with_llm",
            "repair_patch_diff_once",
            "verify_finding_patch_script_red_blue",
            "verify_single_finding_patch",
            "_match_and_apply_fuzzy_hunk",
            "_try_fuzzy_unified_diff_apply",
            "_normalize_unified_diff_for_workspace",
            "_build_exact_workspace_diff",
            "_passes_git_apply_check",
            "_pv_attr",
        ),
        agent_tasks: (
            "router",
            "AgentTaskCreate",
            "AgentTaskResponse",
            "AgentTaskResumeRequest",
            "AgentFindingResponse",
            "_REPO_ROOT",
            "_EVENT_REPLAY_BATCH_SIZE",
            "_running_asyncio_tasks",
            "_execute_agent_task",
            "_run_agent_task",
            "_get_project_root",
            "_stage_task_workspace",
            "_background_verify_finding_patch",
            "_serialize_finding",
            "_build_bundle_patch_text",
            "_infer_audit_domain",
            "async_session_factory",
            "run_git_clone",
            "validate_git_url",
            "validate_branch_name",
            "cleanup_workspace",
            "load_project_workspace",
            "LLMService",
            "record_audit_event",
            "nornelle_stream_hub",
            "publish_nornelle_event_sync_or_async",
            "ExternalStagingHttpTransport",
            "run_single_finding_blind_reproduction",
            "run_composite_chain_live_verification",
            "verify_single_finding_patch",
            "resume_agent_task",
            "generate_audit_report",
            "_at_attr",
        ),
    }
    for mod, symbols in expected.items():
        exported = set(getattr(mod, "__all__", ()))
        for sym in symbols:
            assert hasattr(mod, sym), f"{mod.__name__} missing attribute {sym}"
            assert sym in exported, f"{mod.__name__}.__all__ missing {sym}"


def test_v31_monkeypatch_propagation_across_all_four_facades(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.api.v1.endpoints.agent_tasks_routes import _at_attr
    from app.services.audit_engine.live_authz import _la_attr
    from app.services.audit_engine.patch_verify import _pv_attr
    from app.services.audit_engine.sandbox.live_stack import _ls_attr, canary_and_probes

    # 1. live_stack_deployer -> canary_and_probes / _ls_attr
    monkeypatch.setattr(
        live_stack_deployer,
        "_validate_and_lock_probe_url",
        lambda _base, path: (f"http://sentinel.invalid{path}", None),
    )
    assert _ls_attr("_validate_and_lock_probe_url", None)("http://app:8000", "/ok") == (
        "http://sentinel.invalid/ok",
        None,
    )
    assert canary_and_probes._probe_error_dict("boom")["error"] == "boom"

    # 2. live_authz_prober -> MultiRoleSessionJar lazy cross-submodule lookup
    called: list[str] = []

    def _fake_probe(_stack, _method, path, **_kw):
        called.append(path)
        return {"status_code": 200, "headers": {}, "body_preview": "{}"}

    def _fake_extract(_resp):
        return {"Authorization": "Bearer sentinel-tok"}, {}, 42

    monkeypatch.setattr(live_authz_prober, "_stack_probe_sync", _fake_probe)
    monkeypatch.setattr(live_authz_prober, "_extract_login_credentials", _fake_extract)
    assert _la_attr("_stack_probe_sync", None) is _fake_probe
    jar = live_authz_prober.MultiRoleSessionJar()
    jar.record_login_recipe(
        "user_a",
        method="POST",
        path="/login",
        body={"u": "a"},
    )
    fresh = jar.replay_login_recipes(SimpleNamespace())
    assert called == ["/login"]
    assert fresh.as_headers("user_a") == {"Authorization": "Bearer sentinel-tok"}

    # 3. patch_auto_verifier -> patch_verify/runner via _pv_attr
    sentinel_fn = lambda *_a, **_kw: "sentinel"  # noqa: E731
    monkeypatch.setattr(patch_auto_verifier, "_normalize_unified_diff_for_workspace", sentinel_fn)
    assert _pv_attr("_normalize_unified_diff_for_workspace", None) is sentinel_fn

    # 4. agent_tasks -> agent_tasks_routes via _at_attr
    sentinel_bg = lambda *_a, **_kw: None  # noqa: E731
    monkeypatch.setattr(agent_tasks, "_EVENT_REPLAY_BATCH_SIZE", 7)
    monkeypatch.setattr(agent_tasks, "_background_verify_finding_patch", sentinel_bg)
    assert _at_attr("_EVENT_REPLAY_BATCH_SIZE", 500) == 7
    assert _at_attr("_background_verify_finding_patch", None) is sentinel_bg
    bg = BackgroundTasks()
    bg.add_task(_at_attr("_background_verify_finding_patch", None))
    assert bg.tasks[0].func is sentinel_bg


def test_agent_tasks_router_exact_route_order_parity() -> None:
    actual = tuple(
        (r.path, tuple(sorted(r.methods or ())), r.name) for r in agent_tasks.router.routes
    )
    assert actual == _EXPECTED_AGENT_TASK_ROUTES

    index_of = {(p, m): i for i, (p, m, _n) in enumerate(actual)}
    assert index_of[("/projects/{project_id}/regressions", ("GET",))] < index_of[
        ("/{task_id}", ("GET",))
    ]
    assert index_of[("/{task_id}/findings/localize", ("POST",))] < index_of[
        ("/{task_id}/findings/{finding_id}", ("GET",))
    ]
    assert index_of[("/{task_id}/events/list", ("GET",))] < index_of[
        ("/{task_id}/events", ("GET",))
    ]
    assert index_of[("/{task_id}/events/export", ("GET",))] < index_of[
        ("/{task_id}/events", ("GET",))
    ]
    assert index_of[("/{task_id}/export/sarif", ("GET",))] < index_of[
        ("/{task_id}/export", ("GET",))
    ]
    assert index_of[("/{task_id}/agent-tree", ("GET",))] < index_of[
        ("/{task_id}/tree", ("GET",))
    ]
    assert index_of[("/{task_id}/stream", ("GET",))] < index_of[("/{task_id}/events", ("GET",))]
    assert index_of[("/{task_id}/export", ("GET",))] < index_of[("/{task_id}/report", ("GET",))]
