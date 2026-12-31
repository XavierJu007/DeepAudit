"""Architecture, re-export parity, monkeypatch propagation, and cycle invariants for v32 Wave 2B."""

from __future__ import annotations

import ast
import dataclasses
import sys
from pathlib import Path
from typing import Any

from app.services.audit_engine import call_chain_engine, interproc_taint
from app.services.audit_engine.call_chain import (
    _cc_attr,
    bridge_resolver,
    graph_builder,
    path_finder,
)
from app.services.audit_engine.call_chain import models as cc_models
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.interproc import (
    _it_attr,
    ast_extractors,
    chain_propagator,
    summary_builder,
)
from app.services.audit_engine.interproc import models as it_models

_BACKEND_APP = Path(__file__).resolve().parents[1] / "app"
_AUDIT_ENGINE_ROOT = _BACKEND_APP / "services" / "audit_engine"

_EXPECTED_INTERPROC_EXPORTS: tuple[str, ...] = (
    "FunctionTaintSummary",
    "InterprocTaintChain",
    "build_interprocedural_taint_report",
    "_it_attr",
    "_CALLABLE_KINDS",
    "_IMPLICIT_SOURCE",
    "_MAX_SCC_PASSES",
    "_MAX_SNIPPET_LEN",
    "_CALL_NODE_TYPES",
    "_FUNC_DECL_TYPES",
    "_SKIP_PARAM_NAMES",
    "_C_TYPES_RE",
    "_WINDOWS_DRIVE_RE",
    "_ALLOWLIST_COND_RE",
    "_PATH_CONTAINMENT_COND_RE",
    "_SEVERITY_BY_SINK",
    "_SEVERITY_RANK",
    "_EXTRA_JVM_SINKS",
    "_EXTRA_GO_SINKS",
    "_EXTRA_CSHARP_SINKS",
    "_ALL_DOMAIN_SANITIZERS",
    "_SINK_DOMAIN_SANITIZERS",
    "_NON_KILLING_SAN_LABELS",
    "_LANG_SINK_TABLES",
    "_COMMON_SINK_LABELS",
    "_build_lang_sink_kind_map",
    "_SINK_KIND_BY_LANG",
    "_FlowValue",
    "_FieldEdge",
    "_EdgeTarget",
    "_FuncMeta",
    "_sanitizer_applies_to_sink",
    "_canonical_sink_kind",
    "_normalize_rel_path",
    "_scrub_snippet",
    "_line_snippet",
    "_dedup_dicts",
    "_field_excluded",
    "_propagate_field",
    "_extract_params_from_ast",
    "_extract_param_names",
    "_build_callee_signature",
    "_merge_entry_flows",
    "_map_callee_return",
    "_FunctionFlowWalker",
    "_compute_reverse_topo_sccs",
    "_summarize_function",
    "_build_step_locations",
    "_select_roots",
    "_make_chain_id",
    "_trace_chains",
    "DispatchResolver",
    "analyze_function_taint",
    "assess_sanitizer",
    "_normalize_lang",
    "_parse_fragment",
    "_find_body_node",
)

_EXPECTED_CALL_CHAIN_EXPORTS: tuple[str, ...] = (
    "GENERIC_UTILITY_NAMES",
    "CallSupergraph",
    "CompositionalSummaryRecord",
    "EdgeKind",
    "SupergraphEdge",
    "TracedCallChain",
    "_cc_attr",
    "_BridgeResolverMixin",
    "_PathFinderMixin",
    "_EDGE_COST",
    "_SEVERITY_RANK",
    "_DANGEROUS_SINK_PATTERNS",
    "_SINK_FAMILY_META",
    "_SAFE_SINK_LINE_RE",
    "_SAFE_SQL_LITERAL",
    "_SAFE_SQL_LINE_RE",
    "_JINJA_IMPORT_RE",
    "_JINJA_BARE_TEMPLATE_RE",
    "_AUTH_GUARD_RE",
    "_SANITIZER_RE",
    "_DYNAMIC_DISPATCH_RE",
    "_strip_generics",
    "_normalize_rel",
    "_parse_py_bases",
    "_split_type_list",
    "_SymbolNode",
    "_extract_balanced_call_args",
    "_strip_rust_path",
    "_strip_php_type",
    "_strip_rust_type",
    "_split_top_level_commas",
    "_extract_param_names",
    "_extract_guards_from_lines",
    "_merge_llm_summary",
    "_analyze_python_param_flow",
    "TEST_PATH",
    "family",
    "analyze_function_taint",
    "apply_cross_service_bridges",
    "apply_go_bridges",
    "apply_java_bridges",
    "apply_node_php_bridges",
    "apply_python_bridges",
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


def _iter_imports(stmts: list[ast.stmt], *, include_functions: bool = False):
    for node in stmts:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            yield node
        elif isinstance(node, ast.If) and not _is_type_checking_guard(node):
            yield from _iter_imports(node.body, include_functions=include_functions)
            yield from _iter_imports(node.orelse, include_functions=include_functions)
        elif isinstance(node, (ast.Try, ast.TryStar)):
            yield from _iter_imports(node.body, include_functions=include_functions)
            for handler in node.handlers:
                yield from _iter_imports(handler.body, include_functions=include_functions)
            yield from _iter_imports(node.orelse, include_functions=include_functions)
            yield from _iter_imports(node.finalbody, include_functions=include_functions)
        elif include_functions and isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ):
            yield from _iter_imports(node.body, include_functions=True)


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


def _build_import_graph(
    files: list[Path], *, include_functions: bool = False
) -> dict[str, set[str]]:
    modules = {_module_name_for(f): f for f in files}
    graph: dict[str, set[str]] = {mod: set() for mod in modules}
    for mod, path in modules.items():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        pkg_parts = mod.split(".") if path.name == "__init__.py" else mod.split(".")[:-1]
        for node in _iter_imports(tree.body, include_functions=include_functions):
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
    return graph


def test_v32_facade_loc_ceilings_and_submodule_isolation() -> None:
    specs = [
        (
            _AUDIT_ENGINE_ROOT / "interproc_taint.py",
            600,
            _AUDIT_ENGINE_ROOT / "interproc",
            (
                "__init__.py",
                "models.py",
                "ast_extractors.py",
                "summary_builder.py",
                "chain_propagator.py",
            ),
            "interproc_taint",
        ),
        (
            _AUDIT_ENGINE_ROOT / "call_chain_engine.py",
            500,
            _AUDIT_ENGINE_ROOT / "call_chain",
            (
                "__init__.py",
                "models.py",
                "graph_builder.py",
                "bridge_resolver.py",
                "path_finder.py",
            ),
            "call_chain_engine",
        ),
    ]

    for facade_path, max_loc, pkg_dir, expected_files, facade_name in specs:
        loc = len(facade_path.read_text(encoding="utf-8").splitlines())
        assert loc < max_loc, f"{facade_path.name} exceeded {max_loc} LOC ceiling: {loc}"

        for filename in expected_files:
            sub = pkg_dir / filename
            assert sub.is_file(), f"Missing submodule: {sub}"
            tree = ast.parse(sub.read_text(encoding="utf-8"), filename=str(sub))
            for node in _iter_imports(tree.body, include_functions=True):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        assert not alias.name.endswith(f".{facade_name}"), (
                            f"{sub} imports facade {facade_name}"
                        )
                        if facade_name == "interproc_taint":
                            assert "agents" not in alias.name.split(".")
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    assert mod != facade_name and not mod.endswith(f".{facade_name}"), (
                        f"{sub} imports facade {facade_name}"
                    )
                    if facade_name == "interproc_taint" and mod:
                        assert "agents" not in mod.split(".")


def test_v32_reexport_and_all_parity() -> None:
    it_all = set(interproc_taint.__all__)
    for sym in _EXPECTED_INTERPROC_EXPORTS:
        assert sym in it_all, f"interproc_taint.__all__ missing {sym}"
        assert hasattr(interproc_taint, sym), f"interproc_taint missing {sym}"

    assert interproc_taint.FunctionTaintSummary is it_models.FunctionTaintSummary
    assert interproc_taint.InterprocTaintChain is it_models.InterprocTaintChain
    assert interproc_taint._FunctionFlowWalker is ast_extractors._FunctionFlowWalker
    assert interproc_taint._summarize_function is summary_builder._summarize_function
    assert (
        interproc_taint.build_interprocedural_taint_report
        is chain_propagator.build_interprocedural_taint_report
    )
    assert interproc_taint._it_attr is _it_attr

    cc_all = set(call_chain_engine.__all__)
    for sym in _EXPECTED_CALL_CHAIN_EXPORTS:
        assert sym in cc_all, f"call_chain_engine.__all__ missing {sym}"
        assert hasattr(call_chain_engine, sym), f"call_chain_engine missing {sym}"

    assert call_chain_engine.CallSupergraph is graph_builder.CallSupergraph
    assert call_chain_engine._BridgeResolverMixin is bridge_resolver._BridgeResolverMixin
    assert call_chain_engine._PathFinderMixin is path_finder._PathFinderMixin
    assert call_chain_engine.SupergraphEdge is cc_models.SupergraphEdge
    assert call_chain_engine.TracedCallChain is cc_models.TracedCallChain
    assert call_chain_engine.CompositionalSummaryRecord is cc_models.CompositionalSummaryRecord
    assert call_chain_engine._merge_llm_summary is path_finder._merge_llm_summary
    assert call_chain_engine._analyze_python_param_flow is path_finder._analyze_python_param_flow
    assert call_chain_engine._cc_attr is _cc_attr

    assert dataclasses.is_dataclass(interproc_taint.FunctionTaintSummary)
    assert dataclasses.is_dataclass(interproc_taint.InterprocTaintChain)
    assert dataclasses.is_dataclass(call_chain_engine.SupergraphEdge)
    assert dataclasses.is_dataclass(call_chain_engine.TracedCallChain)
    assert dataclasses.is_dataclass(call_chain_engine.CompositionalSummaryRecord)

    for method in (
        "from_code_index",
        "trace_symbol",
        "discover_builtin_sinks",
        "trace_multi_hop_chains",
        "compute_compositional_summaries",
        "build_call_chain_packet",
        "disambiguate_with_lsp",
        "add_bridge_edge",
        "add_bridge_guard",
        "entrypoints",
    ):
        assert hasattr(call_chain_engine.CallSupergraph, method)


def test_v32_attr_monkeypatch_propagation(tmp_path: Path, monkeypatch) -> None:
    app_py = tmp_path / "app.py"
    app_py.write_text(
        "import os\n"
        "from fastapi import FastAPI\n\n"
        "app = FastAPI()\n\n"
        "def run_cmd(user_cmd: str):\n"
        "    fn = getattr(os, 'system')\n"
        "    return os.system(user_cmd) if fn else None\n\n"
        "@app.get('/run')\n"
        "def endpoint(cmd: str):\n"
        "    return run_cmd(cmd)\n",
        encoding="utf-8",
    )

    bridge_calls: list[str] = []
    orig_py_bridges = call_chain_engine.apply_python_bridges

    def spy_py_bridges(graph: Any, *args: Any, **kwargs: Any) -> Any:
        bridge_calls.append("python")
        return orig_py_bridges(graph, *args, **kwargs)

    monkeypatch.setattr(call_chain_engine, "apply_python_bridges", spy_py_bridges)

    index = CodeIndex(tmp_path)
    index.build()
    try:
        graph = call_chain_engine.CallSupergraph.from_code_index(index)
    finally:
        index.close()
    assert bridge_calls == ["python"]

    sinks = graph.discover_builtin_sinks()
    chains = graph.trace_multi_hop_chains(sinks=sinks)
    assert chains

    taint_calls: list[str] = []
    orig_taint_fn = call_chain_engine.analyze_function_taint

    def spy_taint_fn(*args: Any, **kwargs: Any) -> Any:
        taint_calls.append(str(args[0]) if args else "")
        return orig_taint_fn(*args, **kwargs)

    monkeypatch.setattr(call_chain_engine, "analyze_function_taint", spy_taint_fn)
    summaries = graph.compute_compositional_summaries(chains)
    assert summaries
    assert "python" in taint_calls

    merge_calls: list[str] = []
    orig_merge = call_chain_engine._merge_llm_summary

    def spy_merge(*args: Any, **kwargs: Any) -> Any:
        merge_calls.append("merge")
        return orig_merge(*args, **kwargs)

    monkeypatch.setattr(call_chain_engine, "_merge_llm_summary", spy_merge)
    merged = graph.compute_compositional_summaries(
        chains,
        llm_summarizer=lambda *_args: {"sinks_reached": ["cmd_exec"]},
        max_llm_calls=1,
    )
    assert merged
    assert merge_calls == ["merge"]

    summarize_calls: list[str] = []
    orig_summarize = interproc_taint._summarize_function

    def spy_summarize(*args: Any, **kwargs: Any) -> Any:
        summarize_calls.append(str(kwargs.get("sym_id", "")))
        return orig_summarize(*args, **kwargs)

    monkeypatch.setattr(interproc_taint, "_summarize_function", spy_summarize)
    report = interproc_taint.build_interprocedural_taint_report(tmp_path, graph)
    assert report["chains"] or summarize_calls
    assert summarize_calls

    extract_calls: list[int] = []
    orig_extract = interproc_taint._extract_params_from_ast

    def spy_extract(*args: Any, **kwargs: Any) -> Any:
        extract_calls.append(1)
        return orig_extract(*args, **kwargs)

    monkeypatch.setattr(interproc_taint, "_extract_params_from_ast", spy_extract)
    parsed = interproc_taint._parse_fragment("python", "def f(a, b): pass")
    assert parsed is not None
    parsed_root = parsed[0]
    assert interproc_taint._extract_param_names(object(), "python", parsed_root) == ["a", "b"]
    assert extract_calls == [1]


def test_v32_audit_engine_tarjan_zero_cycles() -> None:
    files = sorted(_AUDIT_ENGINE_ROOT.rglob("*.py"))
    graph = _build_import_graph(files, include_functions=False)
    cycles = _tarjan_sccs(graph)
    assert cycles == [], f"Non-trivial import cycles across audit_engine: {cycles}"

    # Verify strict DAG inside interproc/, call_chain/, and call_chain_bridges/ even with lazy imports.
    scoped_files = sorted(
        [
            _AUDIT_ENGINE_ROOT / "interproc_taint.py",
            _AUDIT_ENGINE_ROOT / "call_chain_engine.py",
            *(_AUDIT_ENGINE_ROOT / "interproc").glob("*.py"),
            *(_AUDIT_ENGINE_ROOT / "call_chain").glob("*.py"),
            *(_AUDIT_ENGINE_ROOT / "call_chain_bridges").glob("*.py"),
        ]
    )
    scoped_graph = _build_import_graph(scoped_files, include_functions=True)
    scoped_cycles = _tarjan_sccs(scoped_graph)
    assert scoped_cycles == [], f"Scoped lazy-import cycles detected: {scoped_cycles}"
