"""Module architecture invariants for ``app.services.audit_engine``.

Enforces:
1. Zero circular module-level imports across all Python modules under
   ``backend/app/services/audit_engine/`` (ignoring ``if TYPE_CHECKING:`` blocks).
2. Backward-compatible public API snapshot for ``call_chain_engine.py``.
3. Strict decoupling: ``call_chain_bridges/*.py`` must never import ``call_chain_engine``.
"""

from __future__ import annotations

import ast
import dataclasses
import importlib
from pathlib import Path

AUDIT_ENGINE_ROOT = Path(__file__).resolve().parents[2] / "app" / "services" / "audit_engine"
BASE_PACKAGE = "app.services.audit_engine"

EXPECTED_CALL_CHAIN_ENGINE_EXPORTS = frozenset(
    {
        "GENERIC_UTILITY_NAMES",
        "CallSupergraph",
        "CompositionalSummaryRecord",
        "EdgeKind",
        "SupergraphEdge",
        "TracedCallChain",
    }
)

EXPECTED_CALL_SUPERGRAPH_METHODS = frozenset(
    {
        "from_code_index",
        "trace_symbol",
        "discover_builtin_sinks",
        "trace_multi_hop_chains",
        "compute_compositional_summaries",
        "build_call_chain_packet",
        "disambiguate_with_lsp",
    }
)

EXPECTED_BRIDGE_FILES = frozenset(
    {
        "__init__.py",
        "go_bridges.py",
        "python_bridges.py",
        "node_php_bridges.py",
        "java_bridges.py",
    }
)

EXPECTED_BRIDGE_EXPORTS = frozenset(
    {
        "apply_go_bridges",
        "apply_python_bridges",
        "apply_node_php_bridges",
        "apply_java_bridges",
    }
)


def _path_to_module(py_path: Path) -> str:
    rel = py_path.relative_to(AUDIT_ENGINE_ROOT).with_suffix("")
    parts = list(rel.parts)
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return BASE_PACKAGE if not parts else f"{BASE_PACKAGE}.{'.'.join(parts)}"


def _is_type_checking_guard(node: ast.If) -> bool:
    test = node.test
    if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
        return True
    return isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"


def _resolve_import_from(
    node: ast.ImportFrom,
    pkg_parts: list[str],
    known_modules: set[str],
) -> set[str]:
    if node.level > 0:
        up = node.level - 1
        base = pkg_parts[: len(pkg_parts) - up] if up > 0 else list(pkg_parts)
        target = ".".join([*base, *node.module.split(".")]) if node.module else ".".join(base)
    else:
        target = node.module or ""

    if not target:
        return set()

    deps: set[str] = set()
    references_target_attr = False
    for alias in node.names:
        if alias.name == "*":
            references_target_attr = True
            continue
        candidate_submod = f"{target}.{alias.name}"
        if candidate_submod in known_modules:
            deps.add(candidate_submod)
        else:
            references_target_attr = True
    if references_target_attr:
        deps.add(target)
    return deps


def _collect_internal_imports(
    tree: ast.AST,
    mod_name: str,
    *,
    is_package: bool,
    known_modules: set[str],
    include_function_bodies: bool = False,
) -> set[str]:
    pkg_parts = mod_name.split(".") if is_package else mod_name.split(".")[:-1]
    raw_targets: set[str] = set()

    def _visit(node: ast.AST) -> None:
        if not include_function_bodies and isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            return
        if isinstance(node, ast.If) and _is_type_checking_guard(node):
            for stmt in node.orelse:
                _visit(stmt)
            return
        if isinstance(node, ast.Import):
            for alias in node.names:
                raw_targets.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            raw_targets.update(_resolve_import_from(node, pkg_parts, known_modules))
        for child in ast.iter_child_nodes(node):
            _visit(child)

    _visit(tree)
    return {t for t in raw_targets if t in known_modules and t != mod_name}


def _find_sccs(adj: dict[str, set[str]]) -> list[list[str]]:
    """Tarjan strongly connected components over a deterministic sorted graph."""
    index_counter = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    sccs: list[list[str]] = []

    def strongconnect(node: str) -> None:
        nonlocal index_counter
        indices[node] = index_counter
        lowlink[node] = index_counter
        index_counter += 1
        stack.append(node)
        on_stack.add(node)

        for nxt in sorted(adj.get(node, ())):
            if nxt not in indices:
                strongconnect(nxt)
                lowlink[node] = min(lowlink[node], lowlink[nxt])
            elif nxt in on_stack:
                lowlink[node] = min(lowlink[node], indices[nxt])

        if lowlink[node] == indices[node]:
            component: list[str] = []
            while True:
                member = stack.pop()
                on_stack.remove(member)
                component.append(member)
                if member == node:
                    break
            sccs.append(sorted(component))

    for node in sorted(adj):
        if node not in indices:
            strongconnect(node)
    return sccs


def test_audit_engine_has_zero_circular_imports() -> None:
    py_files = sorted(AUDIT_ENGINE_ROOT.rglob("*.py"))
    assert len(py_files) >= 50, f"Unexpectedly few audit_engine files: {len(py_files)}"

    modules = {_path_to_module(p): p for p in py_files}
    known_modules = set(modules)

    adj: dict[str, set[str]] = {}
    for mod_name, py_path in modules.items():
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        adj[mod_name] = _collect_internal_imports(
            tree,
            mod_name,
            is_package=py_path.name == "__init__.py",
            known_modules=known_modules,
            include_function_bodies=False,
        )

    cycles = [comp for comp in _find_sccs(adj) if len(comp) > 1]
    if cycles:
        details = []
        for comp in cycles:
            comp_set = set(comp)
            edge_lines = [
                f"  {src} -> {sorted(adj[src] & comp_set)}" for src in comp if adj[src] & comp_set
            ]
            details.append("Cycle SCC:\n" + "\n".join(edge_lines))
        raise AssertionError(
            "Circular module-level imports detected in audit_engine:\n" + "\n".join(details)
        )

    # Also verify call_chain_engine + call_chain_bridges have zero cycles even with lazy imports.
    cc_modules = {
        mod_name: py_path
        for mod_name, py_path in modules.items()
        if mod_name == f"{BASE_PACKAGE}.call_chain_engine"
        or mod_name == f"{BASE_PACKAGE}.call_chain_bridges"
        or mod_name.startswith(f"{BASE_PACKAGE}.call_chain_bridges.")
    }
    cc_adj: dict[str, set[str]] = {}
    for mod_name, py_path in cc_modules.items():
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        cc_adj[mod_name] = _collect_internal_imports(
            tree,
            mod_name,
            is_package=py_path.name == "__init__.py",
            known_modules=set(cc_modules),
            include_function_bodies=True,
        )
    cc_cycles = [comp for comp in _find_sccs(cc_adj) if len(comp) > 1]
    assert not cc_cycles, f"Cycle detected between call_chain_engine and bridges: {cc_cycles}"


def test_call_chain_engine_public_api_snapshot() -> None:
    mod = importlib.import_module(f"{BASE_PACKAGE}.call_chain_engine")

    exported = set(getattr(mod, "__all__", ()))
    missing_all = EXPECTED_CALL_CHAIN_ENGINE_EXPORTS - exported
    assert not missing_all, f"call_chain_engine.__all__ missing exports: {sorted(missing_all)}"

    for sym_name in sorted(EXPECTED_CALL_CHAIN_ENGINE_EXPORTS):
        assert hasattr(mod, sym_name), f"call_chain_engine missing public attribute {sym_name!r}"

    supergraph_cls = mod.CallSupergraph
    for method_name in sorted(EXPECTED_CALL_SUPERGRAPH_METHODS):
        attr = getattr(supergraph_cls, method_name, None)
        assert callable(attr), f"CallSupergraph missing public method {method_name!r}"

    edge_fields = {f.name for f in dataclasses.fields(mod.SupergraphEdge)}
    assert {"src_id", "dst_id", "edge_kind", "line", "confidence", "detail"}.issubset(edge_fields)

    chain_fields = {f.name for f in dataclasses.fields(mod.TracedCallChain)}
    assert {
        "chain_id",
        "entrypoint_id",
        "entrypoint_label",
        "entrypoint_file",
        "sink_id",
        "sink_label",
        "sink_file",
        "sink_line",
        "hops",
        "files",
        "edge_kinds",
        "guards_along_chain",
        "hop_count",
        "cwe_id",
        "pattern_id",
        "severity",
    }.issubset(chain_fields)

    summary_fields = {f.name for f in dataclasses.fields(mod.CompositionalSummaryRecord)}
    assert {
        "symbol_key",
        "file_path",
        "tainted_params_to_sink",
        "tainted_params_to_return",
        "sanitizers",
        "auth_checks",
        "sinks_reached",
        "is_ambiguous_bridge",
    }.issubset(summary_fields)


def _scan_bridge_file_for_engine_import(py_path: Path) -> list[str]:
    source = py_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(py_path))
    mod_name = _path_to_module(py_path)
    pkg_parts = mod_name.split(".") if py_path.name == "__init__.py" else mod_name.split(".")[:-1]
    violations: list[str] = []

    def _scan(node: ast.AST) -> None:
        if isinstance(node, ast.If) and _is_type_checking_guard(node):
            for stmt in node.orelse:
                _scan(stmt)
            return
        if isinstance(node, ast.Import):
            for alias in node.names:
                if "call_chain_engine" in alias.name:
                    violations.append(f"{py_path.name}:{node.lineno} imports {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                up = node.level - 1
                base = pkg_parts[: len(pkg_parts) - up] if up > 0 else list(pkg_parts)
                target = (
                    ".".join([*base, *node.module.split(".")]) if node.module else ".".join(base)
                )
            else:
                target = node.module or ""
            if "call_chain_engine" in target or any(
                alias.name == "call_chain_engine" for alias in node.names
            ):
                violations.append(
                    f"{py_path.name}:{node.lineno} from-imports {target} "
                    f"({[a.name for a in node.names]})"
                )
        elif isinstance(node, ast.Call):
            # Catch dynamic importlib.import_module("...call_chain_engine...") as well.
            callee = ast.unparse(node.func)
            if callee.endswith(("import_module", "__import__")):
                for arg in node.args:
                    if (
                        isinstance(arg, ast.Constant)
                        and isinstance(arg.value, str)
                        and "call_chain_engine" in arg.value
                    ):
                        violations.append(
                            f"{py_path.name}:{node.lineno} dynamically imports {arg.value!r}"
                        )
        for child in ast.iter_child_nodes(node):
            _scan(child)

    _scan(tree)
    return violations


def test_call_chain_bridges_never_import_call_chain_engine() -> None:
    bridges_dir = AUDIT_ENGINE_ROOT / "call_chain_bridges"
    assert bridges_dir.is_dir(), f"Missing call_chain_bridges package at {bridges_dir}"

    bridge_files = sorted(bridges_dir.glob("*.py"))
    actual_names = {p.name for p in bridge_files}
    missing_files = EXPECTED_BRIDGE_FILES - actual_names
    assert not missing_files, f"Missing expected bridge modules: {sorted(missing_files)}"

    violations: list[str] = []
    for py_path in bridge_files:
        violations.extend(_scan_bridge_file_for_engine_import(py_path))

    assert not violations, (
        "call_chain_bridges modules must not import call_chain_engine:\n"
        + "\n".join(f"  - {v}" for v in violations)
    )

    bridges_pkg = importlib.import_module(f"{BASE_PACKAGE}.call_chain_bridges")
    for fn_name in sorted(EXPECTED_BRIDGE_EXPORTS):
        fn = getattr(bridges_pkg, fn_name, None)
        assert callable(fn), f"call_chain_bridges missing callable export {fn_name!r}"
