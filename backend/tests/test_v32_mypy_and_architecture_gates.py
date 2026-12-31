"""Unified architecture, 12-facade LOC, Tarjan SCC cycle, and core mypy gates for ShadowLens v32.0."""

from __future__ import annotations

import ast
import shutil
import subprocess
import sys
from pathlib import Path

_BACKEND_ROOT = Path(__file__).resolve().parents[1]
_BACKEND_APP = _BACKEND_ROOT / "app"
_SERVICES_ROOT = _BACKEND_APP / "services"
_ENDPOINTS_ROOT = _BACKEND_APP / "api" / "v1" / "endpoints"

_FACADE_LOC_CEILINGS: tuple[tuple[Path, int], ...] = (
    (_SERVICES_ROOT / "audit_engine" / "agents" / "orchestrator.py", 1200),
    (_SERVICES_ROOT / "audit_engine" / "blind_reproducer.py", 500),
    (_SERVICES_ROOT / "audit_engine" / "sandbox" / "live_stack_deployer.py", 700),
    (_SERVICES_ROOT / "audit_engine" / "live_authz_prober.py", 500),
    (_SERVICES_ROOT / "audit_engine" / "patch_auto_verifier.py", 500),
    (_ENDPOINTS_ROOT / "agent_tasks.py", 400),
    (_SERVICES_ROOT / "audit_engine" / "interproc_taint.py", 600),
    (_SERVICES_ROOT / "audit_engine" / "call_chain_engine.py", 500),
    (_SERVICES_ROOT / "audit_engine" / "second_order_bridge.py", 500),
    (_SERVICES_ROOT / "audit_engine" / "vuln_db" / "semantic_rules.py", 400),
    (_SERVICES_ROOT / "html_report_generator.py", 500),
    (_SERVICES_ROOT / "audit_engine" / "persistence.py", 500),
)

_CORE_MYPY_MODULES: tuple[str, ...] = (
    "app/services/audit_engine/repo_snapshot.py",
    "app/services/audit_engine/phase0_scheduler.py",
    "app/services/audit_engine/scale_scheduler.py",
    "app/services/audit_engine/interproc_dispatch.py",
    "app/services/audit_engine/symbolic_constraint_prover.py",
    "app/services/audit_engine/native_live_verifier.py",
    "app/services/audit_engine/oast_canary_server.py",
    "app/services/audit_engine/browser_live_verifier.py",
    "app/services/audit_engine/coverage_fuzzer.py",
    "app/services/audit_engine/artifact_auditor.py",
    "app/services/audit_engine/slice_semantic_cache.py",
    "app/services/audit_engine/incremental_audit.py",
    "app/services/audit_engine/sandbox/microservice_topology.py",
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
    sys.setrecursionlimit(max(20000, len(graph) * 10 + 1000))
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


def test_all_services_and_endpoints_have_zero_import_cycles() -> None:
    files = sorted(
        list(_SERVICES_ROOT.rglob("*.py")) + list(_ENDPOINTS_ROOT.rglob("*.py"))
    )
    assert files, "Expected Python modules under app/services and app/api/v1/endpoints"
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


def test_all_12_decomposed_facades_stay_under_loc_ceilings() -> None:
    assert len(_FACADE_LOC_CEILINGS) == 12
    for facade_path, ceiling in _FACADE_LOC_CEILINGS:
        assert facade_path.is_file(), f"Missing facade: {facade_path}"
        loc = len(facade_path.read_text(encoding="utf-8").splitlines())
        assert loc < ceiling, f"{facade_path.name} exceeded {ceiling} LOC ceiling: {loc}"


def test_13_flagship_core_modules_pass_mypy() -> None:
    mypy_candidate = Path(sys.executable).with_name("mypy")
    mypy_bin = str(mypy_candidate) if mypy_candidate.is_file() else shutil.which("mypy")
    assert mypy_bin, "mypy executable not found in active Python environment"

    proc = subprocess.run(
        [mypy_bin, "--follow-imports=silent", *_CORE_MYPY_MODULES],
        cwd=str(_BACKEND_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, (
        f"mypy failed on flagship core modules (exit {proc.returncode}):\n"
        f"{proc.stdout}\n{proc.stderr}"
    )
