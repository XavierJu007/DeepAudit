"""Deterministic Wave 20a adversarial fuzz & regression tests for call-chain bridges.

Covers all four Wave 14 call-chain bridges:
- ``csharp_bridges.py``
- ``ruby_bridges.py``
- ``rust_bridges.py``
- ``graphql_trpc_ws_bridges.py``

Exercises:
- Out-of-range, zero, negative, and inverted ``line_start`` / ``line_end`` bounds and empty files.
- 64KB malformed inputs, unclosed escaped strings, nested generics/closures/arrows (< 50ms each).
- Cyclic inheritance, DI, ActiveSupport::Concern, tRPC procedure, and router graphs.
- Unicode, lone surrogates (``\\ud800``/``\\udfff``), and embedded NUL bytes (``\\x00``).
- Seeded randomized token-soup + ``CodeIndex`` / ``CallSupergraph`` determinism & invariants.
"""

from __future__ import annotations

import ast
import random
import re
import time
from pathlib import Path
from typing import Any

import pytest

from app.services.audit_engine.call_chain.graph_builder import CallSupergraph
from app.services.audit_engine.call_chain.models import _SymbolNode
from app.services.audit_engine.call_chain_bridges import (
    csharp_bridges,
    graphql_trpc_ws_bridges,
    ruby_bridges,
    rust_bridges,
)
from app.services.audit_engine.call_chain_bridges.csharp_bridges import apply_csharp_bridges
from app.services.audit_engine.call_chain_bridges.graphql_trpc_ws_bridges import (
    apply_graphql_trpc_ws_bridges,
)
from app.services.audit_engine.call_chain_bridges.ruby_bridges import apply_ruby_bridges
from app.services.audit_engine.call_chain_bridges.rust_bridges import apply_rust_bridges
from app.services.audit_engine.intelligence import CodeIndex

SEED = 20270120
_BRIDGE_MODULES = (csharp_bridges, ruby_bridges, rust_bridges, graphql_trpc_ws_bridges)


def _add_sym(
    graph: CallSupergraph,
    *,
    symbol_id: str,
    file_path: str,
    name: str,
    kind: str = "function",
    parent_name: str | None = None,
    signature: str = "",
    line_start: int = 1,
    line_end: int = 1,
    decorators: list[str] | None = None,
    language: str = "rust",
    family: str = "rust",
    is_declaration: bool = False,
) -> _SymbolNode:
    qname = f"{parent_name}.{name}" if parent_name else name
    node = _SymbolNode(
        symbol_id=symbol_id,
        file_path=file_path,
        name=name,
        qualified_name=qname,
        kind=kind,
        parent_name=parent_name,
        signature=signature or name,
        line_start=line_start,
        line_end=line_end,
        decorators=list(decorators or []),
        language=language,
        family=family,
        is_declaration=is_declaration,
        is_entrypoint=False,
    )
    graph.symbols[symbol_id] = node
    graph.by_file[file_path].append(symbol_id)
    graph.by_name[name].append(symbol_id)
    if kind in {"class", "struct", "interface", "module"}:
        graph.classes_by_name[name].append(symbol_id)
    elif parent_name:
        for cid in graph.classes_by_name.get(parent_name, ()):
            if graph.symbols[cid].file_path == file_path:
                graph.methods_by_class[cid][name].append(symbol_id)
    return node


def _assert_graph_invariants(graph: CallSupergraph) -> None:
    seen_out: set[tuple[str, str, str]] = set()
    seen_in: set[tuple[str, str, str]] = set()
    for src_id, edges in graph.out_edges.items():
        assert src_id in graph.symbols
        for edge in edges:
            assert edge.src_id == src_id
            assert edge.dst_id in graph.symbols
            assert edge.src_id != edge.dst_id
            assert 0.0 <= edge.confidence <= 1.0
            assert edge.line >= 1, f"Non-positive edge.line={edge.line} ({edge.detail})"
            key = (edge.src_id, edge.dst_id, edge.edge_kind)
            assert key not in seen_out
            seen_out.add(key)
    for dst_id, edges in graph.in_edges.items():
        assert dst_id in graph.symbols
        for edge in edges:
            assert edge.dst_id == dst_id
            seen_in.add((edge.src_id, edge.dst_id, edge.edge_kind))
    assert seen_out == seen_in
    for sid, guards in graph._bridge_guards.items():
        assert sid in graph.symbols
        for guard in guards:
            assert int(guard.get("line", 1)) >= 1, f"Non-positive guard line on {sid}: {guard}"


def _edge_sigs(graph: CallSupergraph) -> set[tuple[str, str, str, int]]:
    return {
        (e.src_id, e.dst_id, e.edge_kind, e.line)
        for edges in graph.out_edges.values()
        for e in edges
    }


# ===========================================================================
# 1. Out-of-range / negative / inverted line bounds & empty files
# ===========================================================================


@pytest.mark.parametrize(
    ("label", "lines", "ls", "le"),
    [
        ("empty_file_oob", [], 5, 10),
        ("single_empty_line_oob", [""], 5, 10),
        ("zero_line_start", ["line1", "line2"], 0, 2),
        ("negative_start_and_end", ["line1", "line2"], -5, -1),
        ("positive_start_neg1_end", ["line1", "line2", "line3", "line4"], 1, -1),
        ("positive_start_neg_below_len", ["line1", "line2", "line3", "line4"], 1, -10),
        ("inverted_range", ["line1", "line2", "line3", "line4"], 4, 1),
        ("start_past_eof", ["line1", "line2"], 3, 5),
        ("far_oob", ["line1", "line2"], 5000, 9999),
    ],
)
def test_out_of_range_line_bounds_and_empty_files_all_four_bridges(
    tmp_path: Path, label: str, lines: list[str], ls: int, le: int
) -> None:
    # 1a. Rust: active timpls + struct + fn + tokio + actix wrap (exercises lines 473, 494, 534)
    g_rs = CallSupergraph(tmp_path / f"rs_{label}")
    _add_sym(g_rs, symbol_id="t", file_path="ok.rs", name="T", kind="interface")
    _add_sym(g_rs, symbol_id="tm", file_path="ok.rs", name="m", kind="method", parent_name="T")
    _add_sym(
        g_rs, symbol_id="s", file_path="ok.rs", name="S", kind="struct", line_start=2, line_end=2
    )
    _add_sym(
        g_rs,
        symbol_id="sm",
        file_path="ok.rs",
        name="m",
        kind="method",
        parent_name="S",
        line_start=3,
        line_end=3,
    )
    _add_sym(g_rs, symbol_id="mw", file_path="ok.rs", name="AuthMw", kind="struct")
    _add_sym(
        g_rs, symbol_id="mwc", file_path="ok.rs", name="call", kind="method", parent_name="AuthMw"
    )
    _add_sym(
        g_rs,
        symbol_id="bs",
        file_path="bad.rs",
        name="BadStruct",
        kind="struct",
        line_start=ls,
        line_end=le,
    )
    _add_sym(
        g_rs,
        symbol_id="bf",
        file_path="bad.rs",
        name="bad_fn",
        kind="function",
        line_start=ls,
        line_end=le,
        decorators=['#[get("/x", wrap="AuthMw")]'],
    )
    ok_rs = [
        "pub trait T { fn m(&self); }",
        "pub struct S {}",
        "impl T for S { fn m(&self) {} }",
    ]
    apply_rust_bridges(
        g_rs,
        file_lines={"ok.rs": ok_rs, "bad.rs": lines},
        syms_by_file={"ok.rs": g_rs.by_file["ok.rs"], "bad.rs": g_rs.by_file["bad.rs"]},
    )
    _assert_graph_invariants(g_rs)

    # 1b. C#
    g_cs = CallSupergraph(tmp_path / f"cs_{label}")
    _add_sym(
        g_cs,
        symbol_id="flt",
        file_path="F.cs",
        name="AuthFilter",
        kind="class",
        language="csharp",
        family="dotnet",
    )
    _add_sym(
        g_cs,
        symbol_id="fltm",
        file_path="F.cs",
        name="OnActionExecutionAsync",
        kind="method",
        parent_name="AuthFilter",
        language="csharp",
        family="dotnet",
    )
    _add_sym(
        g_cs,
        symbol_id="c",
        file_path="Bad.cs",
        name="UsersController",
        kind="class",
        line_start=ls,
        line_end=le,
        signature="[ApiController] class UsersController : ControllerBase",
        language="csharp",
        family="dotnet",
    )
    _add_sym(
        g_cs,
        symbol_id="m",
        file_path="Bad.cs",
        name="Get",
        kind="method",
        parent_name="UsersController",
        line_start=ls,
        line_end=le,
        signature='[HttpGet("/u")] [Authorize] [ServiceFilter(typeof(AuthFilter))] public void Get()',
        language="csharp",
        family="dotnet",
    )
    apply_csharp_bridges(
        g_cs,
        file_lines={
            "F.cs": ["class AuthFilter { void OnActionExecutionAsync() {} }"],
            "Bad.cs": lines,
        },
        syms_by_file={"F.cs": g_cs.by_file["F.cs"], "Bad.cs": g_cs.by_file["Bad.cs"]},
    )
    _assert_graph_invariants(g_cs)

    # 1c. Ruby
    g_rb = CallSupergraph(tmp_path / f"rb_{label}")
    _add_sym(
        g_rb,
        symbol_id="rc",
        file_path="bad.rb",
        name="UsersController",
        kind="class",
        line_start=ls,
        line_end=le,
        signature="class UsersController < ApplicationController",
        language="ruby",
        family="ruby",
    )
    _add_sym(
        g_rb,
        symbol_id="rm",
        file_path="bad.rb",
        name="index",
        kind="method",
        parent_name="UsersController",
        line_start=ls,
        line_end=le,
        language="ruby",
        family="ruby",
    )
    apply_ruby_bridges(
        g_rb,
        file_lines={"bad.rb": lines},
        syms_by_file={"bad.rb": g_rb.by_file["bad.rb"]},
    )
    _assert_graph_invariants(g_rb)

    # 1d. GraphQL / tRPC / WS / Next.js
    g_gql = CallSupergraph(tmp_path / f"gql_{label}")
    _add_sym(
        g_gql,
        symbol_id="grd",
        file_path="app/api/route.ts",
        name="AuthGuard",
        kind="class",
        language="typescript",
        family="js",
    )
    _add_sym(
        g_gql,
        symbol_id="grdm",
        file_path="app/api/route.ts",
        name="canActivate",
        kind="method",
        parent_name="AuthGuard",
        language="typescript",
        family="js",
    )
    _add_sym(
        g_gql,
        symbol_id="gm",
        file_path="app/api/route.ts",
        name="GET",
        kind="method",
        parent_name="AuthGuard",
        line_start=ls,
        line_end=le,
        signature="export async function GET()",
        decorators=['@SubscribeMessage("chat")', "@UseGuards(AuthGuard)"],
        language="typescript",
        family="js",
    )
    apply_graphql_trpc_ws_bridges(
        g_gql,
        file_lines={"app/api/route.ts": lines},
        syms_by_file={"app/api/route.ts": g_gql.by_file["app/api/route.ts"]},
    )
    _assert_graph_invariants(g_gql)


def test_negative_line_end_does_not_wrap_around_into_file_body(tmp_path: Path) -> None:
    # C#: symbol with line_start=1, line_end=-1 must NOT read EF Core calls on line 2
    g_cs = CallSupergraph(tmp_path / "cs_wrap")
    cs_lines = [
        "class AppDbContext : DbContext { public DbSet<User> Users { get; set; } }",
        "class Repo { private readonly AppDbContext _db; void Run() { _db.Users.Add(x); } }",
        "// tail",
    ]
    _add_sym(
        g_cs,
        symbol_id="db",
        file_path="R.cs",
        name="AppDbContext",
        kind="class",
        line_start=1,
        line_end=1,
        signature="class AppDbContext : DbContext",
        language="csharp",
        family="dotnet",
    )
    _add_sym(
        g_cs,
        symbol_id="repo",
        file_path="R.cs",
        name="Repo",
        kind="class",
        line_start=2,
        line_end=2,
        language="csharp",
        family="dotnet",
    )
    _add_sym(
        g_cs,
        symbol_id="run",
        file_path="R.cs",
        name="Run",
        kind="method",
        parent_name="Repo",
        line_start=1,
        line_end=-1,
        language="csharp",
        family="dotnet",
    )
    apply_csharp_bridges(
        g_cs, file_lines={"R.cs": cs_lines}, syms_by_file={"R.cs": g_cs.by_file["R.cs"]}
    )
    assert g_cs._bridge_metadata.get("ef_core_dispatch", []) == []

    # Next.js: symbol with line_start=0, line_end=-1 must NOT scan 'use server' on line 1
    g_js = CallSupergraph(tmp_path / "js_wrap")
    js_lines = ["  'use server';", "export async function fn() {}", "// tail"]
    fn_node = _add_sym(
        g_js,
        symbol_id="fn",
        file_path="actions.ts",
        name="fn",
        kind="function",
        line_start=0,
        line_end=-1,
        signature="async function fn()",
        language="typescript",
        family="js",
    )
    apply_graphql_trpc_ws_bridges(
        g_js,
        file_lines={"actions.ts": js_lines},
        syms_by_file={"actions.ts": g_js.by_file["actions.ts"]},
    )
    assert fn_node.is_entrypoint is False

    # Rust: tokio::spawn(ident) with caller.line_start > len(ls) must not raise IndexError
    class _StaleCallerGraph(CallSupergraph):
        def _enclosing_symbol(self, file_path: str, line: int) -> Any:
            return self.symbols.get("stale_caller")

    g_rs = _StaleCallerGraph(tmp_path / "rs_stale")
    _add_sym(
        g_rs, symbol_id="stale_caller", file_path="a.rs", name="run", line_start=99, line_end=120
    )
    _add_sym(g_rs, symbol_id="work", file_path="a.rs", name="work", line_start=1, line_end=1)
    apply_rust_bridges(
        g_rs,
        file_lines={"a.rs": ["use tokio::spawn;", "fn run() { let f = work; spawn(f); }"]},
        syms_by_file={"a.rs": g_rs.by_file["a.rs"]},
    )
    _assert_graph_invariants(g_rs)


# ===========================================================================
# 2. 64KB malformed inputs & nested generics/closures/arrows (< 50ms each)
# ===========================================================================


@pytest.mark.parametrize(
    ("case_name", "src"),
    [
        ("unclosed_escaped_dquote_64k", '"' + '\\"' * 32000),
        ("unclosed_escaped_bquote_64k", 'b"' + '\\"' * 32000),
        ("multiline_backslash_str_64k", '"' + "\\\n" * 32000),
        (
            "nested_tokio_spawn_64k",
            "fn f() {\n" + "tokio::spawn(" * 4600 + "work()" + ")" * 4600 + "\n}",
        ),
        (
            "nested_axum_get_64k",
            'fn f() {\nRouter::new().route("/", ' + "get(" * 13000 + "h" + ")" * 13000 + ");\n}",
        ),
        (
            "nested_actix_to_64k",
            'fn f() {\nApp::new().route("/", web::get()'
            + ".to(" * 13000
            + "h"
            + ")" * 13000
            + ");\n}",
        ),
        ("nested_generics_64k", "fn f(x: " + "Arc<Box<" * 4000 + "Svc" + ">>" * 4000 + ") {}\n"),
        ("nested_closures_64k", "fn f() {\n" + "|x| " * 16000 + "work();\n}"),
        ("raw_hashes_64k", "r" + "#" * 65500),
        (
            "unclosed_impls_and_fns_64k",
            "pub trait T { fn m(&self); }\n" + "impl T for S { fn f() {}\n" * 2000,
        ),
    ],
)
def test_rust_64kb_adversarial_inputs_under_50ms(tmp_path: Path, case_name: str, src: str) -> None:
    g = CallSupergraph(tmp_path / case_name)
    lines = src.splitlines() or [src]
    _add_sym(g, symbol_id="f", file_path="a.rs", name="f", line_start=1, line_end=len(lines))
    _add_sym(g, symbol_id="h", file_path="a.rs", name="h", line_start=1, line_end=1)
    _add_sym(g, symbol_id="w", file_path="a.rs", name="work", line_start=1, line_end=1)
    t0 = time.perf_counter()
    apply_rust_bridges(g, file_lines={"a.rs": lines}, syms_by_file={"a.rs": g.by_file["a.rs"]})
    dt_ms = (time.perf_counter() - t0) * 1000.0
    assert dt_ms < 50.0, f"Rust {case_name} took {dt_ms:.2f}ms"
    _assert_graph_invariants(g)


@pytest.mark.parametrize(
    ("case_name", "src"),
    [
        ("unclosed_escaped_str_64k", '"' + '\\"' * 32000),
        ("unclosed_verbatim_str_64k", '@"' + '""' * 32000),
        (
            "nested_generics_64k",
            "class C {\n  public " + "Task<List<" * 3200 + "Svc" + ">>" * 3200 + " M() {}\n}",
        ),
        (
            "nested_arrows_64k",
            'class C { void M() { app.MapGet("/a", ' + "() => " * 10500 + "H()); } }",
        ),
        (
            "nested_parens_64k",
            "class C { void M() { app.MapGet(" + "(" * 32000 + "a" + ")" * 32000 + "); } }",
        ),
        ("many_readonly_mods_64k", "class C {\n  public " + "readonly " * 7200 + "int x;\n}"),
        (
            "many_use_middleware_64k",
            "class Mw { public void InvokeAsync() {} }\n" + "app.UseMiddleware<Mw>();\n" * 2600,
        ),
    ],
)
def test_csharp_64kb_adversarial_inputs_under_50ms(
    tmp_path: Path, case_name: str, src: str
) -> None:
    g = CallSupergraph(tmp_path / case_name)
    lines = src.splitlines() or [src]
    _add_sym(
        g,
        symbol_id="mw",
        file_path="A.cs",
        name="Mw",
        kind="class",
        language="csharp",
        family="dotnet",
    )
    _add_sym(
        g,
        symbol_id="mwm",
        file_path="A.cs",
        name="InvokeAsync",
        kind="method",
        parent_name="Mw",
        language="csharp",
        family="dotnet",
    )
    _add_sym(
        g,
        symbol_id="c",
        file_path="A.cs",
        name="CController",
        kind="class",
        line_start=1,
        line_end=len(lines),
        signature="[ApiController] class CController : ControllerBase",
        language="csharp",
        family="dotnet",
    )
    for i in range(40):
        _add_sym(
            g,
            symbol_id=f"ep_{i}",
            file_path="A.cs",
            name=f"Ep{i}",
            kind="method",
            parent_name="CController",
            line_start=1,
            line_end=1,
            signature=f'[HttpGet("/p{i}")] public void Ep{i}()',
            language="csharp",
            family="dotnet",
        )
    t0 = time.perf_counter()
    apply_csharp_bridges(g, file_lines={"A.cs": lines}, syms_by_file={"A.cs": g.by_file["A.cs"]})
    dt_ms = (time.perf_counter() - t0) * 1000.0
    assert dt_ms < 50.0, f"C# {case_name} took {dt_ms:.2f}ms"
    _assert_graph_invariants(g)


@pytest.mark.parametrize(
    ("case_name", "rel", "src"),
    [
        ("unclosed_escaped_str_64k", "a.rb", '"' + '\\"' * 32000),
        ("nested_interpolation_64k", "a.rb", '"' + "#{" * 16000 + "1" + "}" * 16000 + '"'),
        ("unclosed_begin_pod_64k", "a.rb", "=begin\n" + "x" * 65000),
        (
            "nested_inline_routes_64k",
            "config/routes.rb",
            "Rails.application.routes.draw do\n"
            + "namespace(:a) { " * 2200
            + "get :x"
            + " }" * 2200
            + "\nend\n",
        ),
        ("long_do_pipe_64k", "a.rb", "class C\n" + "do |a" * 13000 + "\nend\n"),
        (
            "long_const_perform_64k",
            "a.rb",
            "def f\n" + "A::" * 21000 + "Job.perform_later(1)\nend\n",
        ),
    ],
)
def test_ruby_64kb_adversarial_inputs_under_50ms(
    tmp_path: Path, case_name: str, rel: str, src: str
) -> None:
    g = CallSupergraph(tmp_path / case_name)
    lines = src.splitlines() or [src]
    _add_sym(
        g,
        symbol_id="c",
        file_path=rel,
        name="C",
        kind="class",
        line_start=1,
        line_end=len(lines),
        language="ruby",
        family="ruby",
    )
    _add_sym(
        g,
        symbol_id="f",
        file_path=rel,
        name="f",
        kind="method",
        parent_name="C",
        line_start=1,
        line_end=len(lines),
        language="ruby",
        family="ruby",
    )
    t0 = time.perf_counter()
    apply_ruby_bridges(g, file_lines={rel: lines}, syms_by_file={rel: g.by_file[rel]})
    dt_ms = (time.perf_counter() - t0) * 1000.0
    assert dt_ms < 50.0, f"Ruby {case_name} took {dt_ms:.2f}ms"
    _assert_graph_invariants(g)


@pytest.mark.parametrize(
    ("case_name", "rel", "src"),
    [
        (
            "nested_arrows_64k",
            "src/r.ts",
            "const resolvers = { Query: { a: " + "() => " * 10500 + "h() } };",
        ),
        (
            "nested_unbraced_ws_arrows_64k",
            "src/w.ts",
            "io.on('a', () => " + "wrap(() => " * 5000 + "h()" + ")" * 5000 + ");",
        ),
        (
            "nested_trpc_router_64k",
            "src/t.ts",
            "const r = router(" + "{ a: " * 4000 + "t.procedure.query(h)" + " }" * 4000 + ");",
        ),
        ("unclosed_backtick_gql_64k", "src/g.ts", "`type Query { a: String }\n" + "a" * 65000),
        (
            "sdl_nested_args_64k",
            "schema.graphql",
            "type Query {\n  f(" + "a: Int, " * 7500 + "): String @auth\n}",
        ),
        (
            "next_hof_nested_64k",
            "app/api/x/route.ts",
            "export const GET = " + "withAuth(" * 5000 + "async () => {}" + ")" * 5000 + ";",
        ),
        ("random_brackets_quotes_64k", "src/b.ts", "({[}])'\"`" * 7200),
    ],
)
def test_graphql_trpc_ws_64kb_adversarial_inputs_under_50ms(
    tmp_path: Path, case_name: str, rel: str, src: str
) -> None:
    g = CallSupergraph(tmp_path / case_name)
    lines = src.splitlines() or [src]
    if rel.endswith(".ts"):
        _add_sym(g, symbol_id="h", file_path=rel, name="h", language="typescript", family="js")
        _add_sym(
            g,
            symbol_id="f",
            file_path=rel,
            name="f",
            line_start=1,
            line_end=len(lines),
            language="typescript",
            family="js",
        )
    t0 = time.perf_counter()
    apply_graphql_trpc_ws_bridges(
        g, file_lines={rel: lines}, syms_by_file={rel: g.by_file.get(rel, [])}
    )
    dt_ms = (time.perf_counter() - t0) * 1000.0
    assert dt_ms < 50.0, f"GraphQL/tRPC/WS {case_name} took {dt_ms:.2f}ms"
    _assert_graph_invariants(g)


# ===========================================================================
# 3. Cyclic inheritance, DI, Concern, tRPC procedure, and router graphs
# ===========================================================================


def test_cyclic_graphs_zero_infinite_recursion_and_bounded_latency(tmp_path: Path) -> None:
    # 3a. Rust cyclic trait/struct DI + cyclic router reassignment
    g_rs = CallSupergraph(tmp_path / "cyc_rs")
    rs_lines = [
        "pub trait TA { fn go(&self); }",
        "pub trait TB { fn go(&self); }",
        "pub struct SA { b: Arc<dyn TB> }",
        "pub struct SB { a: Arc<dyn TA> }",
        "impl TA for SB { fn go(&self) { self.a.go(); } }",
        "impl TB for SA { fn go(&self) { self.b.go(); } }",
        "fn h() {}",
        "fn app() {",
        '  let r = Router::new().route("/a", get(h));',
        '  let r = r.merge(r).nest("/x", r);',
        "}",
    ]
    _add_sym(
        g_rs,
        symbol_id="TA",
        file_path="c.rs",
        name="TA",
        kind="interface",
        line_start=1,
        line_end=1,
    )
    _add_sym(
        g_rs,
        symbol_id="TA.go",
        file_path="c.rs",
        name="go",
        kind="method",
        parent_name="TA",
        line_start=1,
        line_end=1,
        is_declaration=True,
    )
    _add_sym(
        g_rs,
        symbol_id="TB",
        file_path="c.rs",
        name="TB",
        kind="interface",
        line_start=2,
        line_end=2,
    )
    _add_sym(
        g_rs,
        symbol_id="TB.go",
        file_path="c.rs",
        name="go",
        kind="method",
        parent_name="TB",
        line_start=2,
        line_end=2,
        is_declaration=True,
    )
    _add_sym(
        g_rs, symbol_id="SA", file_path="c.rs", name="SA", kind="struct", line_start=3, line_end=3
    )
    _add_sym(
        g_rs, symbol_id="SB", file_path="c.rs", name="SB", kind="struct", line_start=4, line_end=4
    )
    _add_sym(
        g_rs,
        symbol_id="SB.go",
        file_path="c.rs",
        name="go",
        kind="method",
        parent_name="SB",
        line_start=5,
        line_end=5,
    )
    _add_sym(
        g_rs,
        symbol_id="SA.go",
        file_path="c.rs",
        name="go",
        kind="method",
        parent_name="SA",
        line_start=6,
        line_end=6,
    )
    _add_sym(g_rs, symbol_id="h", file_path="c.rs", name="h", line_start=7, line_end=7)
    _add_sym(g_rs, symbol_id="app", file_path="c.rs", name="app", line_start=8, line_end=11)
    apply_rust_bridges(
        g_rs, file_lines={"c.rs": rs_lines}, syms_by_file={"c.rs": g_rs.by_file["c.rs"]}
    )
    _assert_graph_invariants(g_rs)
    assert g_rs.symbols["h"].is_entrypoint is True
    assert any(
        e.dst_id == "SB.go" and e.edge_kind == "polymorphic_impl" for e in g_rs.out_edges["TA.go"]
    )

    # 3b. C# cyclic DI bindings + cyclic inheritance + cyclic MapGroup reassignment
    g_cs = CallSupergraph(tmp_path / "cyc_cs")
    cs_lines = [
        "public interface IA { void Run(); }",
        "public interface IB { void Run(); }",
        "public class A : IB { private readonly IB _b; public A(IB b) { _b = b; } public void Run() { _b.Run(); } }",
        "public class B : IA { private readonly IA _a; public B(IA a) { _a = a; } public void Run() { _a.Run(); } }",
        "public class Program {",
        "  public static void Main(WebApplication app, IServiceCollection s) {",
        "    s.AddScoped<IA, IB>(); s.AddScoped<IB, IA>();",
        "    s.AddScoped<IA, B>(); s.AddScoped<IB, A>();",
        '    var g = app.MapGroup("/x").RequireAuthorization("p");',
        '    g = g.MapGroup("/y");',
        '    g.MapGet("/z", (IA a) => a.Run());',
        "  }",
        "}",
    ]
    for nm, kind, ln, le in [
        ("IA", "interface", 1, 1),
        ("IB", "interface", 2, 2),
        ("A", "class", 3, 3),
        ("B", "class", 4, 4),
        ("Program", "class", 5, 13),
    ]:
        _add_sym(
            g_cs,
            symbol_id=nm,
            file_path="C.cs",
            name=nm,
            kind=kind,
            line_start=ln,
            line_end=le,
            signature=cs_lines[ln - 1],
            language="csharp",
            family="dotnet",
        )
    for cls, ln in [("IA", 1), ("IB", 2), ("A", 3), ("B", 4)]:
        _add_sym(
            g_cs,
            symbol_id=f"{cls}.Run",
            file_path="C.cs",
            name="Run",
            kind="method",
            parent_name=cls,
            line_start=ln,
            line_end=ln,
            is_declaration=cls in {"IA", "IB"},
            language="csharp",
            family="dotnet",
        )
    _add_sym(
        g_cs,
        symbol_id="Program.Main",
        file_path="C.cs",
        name="Main",
        kind="method",
        parent_name="Program",
        line_start=6,
        line_end=12,
        language="csharp",
        family="dotnet",
    )
    g_cs.class_impls["IA"] = ["IB", "B"]
    g_cs.class_impls["IB"] = ["IA", "A"]
    apply_csharp_bridges(
        g_cs, file_lines={"C.cs": cs_lines}, syms_by_file={"C.cs": g_cs.by_file["C.cs"]}
    )
    _assert_graph_invariants(g_cs)
    assert any(
        e.dst_id == "B.Run" and e.edge_kind == "di_binding" for e in g_cs.out_edges["IA.Run"]
    )

    # 3c. Ruby 400-class active before_action inheritance cycle + mutual Concern cycle (< 50ms)
    g_rb = CallSupergraph(tmp_path / "cyc_rb")
    rb_lines: list[str] = [
        "module M1",
        "  extend ActiveSupport::Concern",
        "  include M2",
        "  def f1; f2; end",
        "end",
        "module M2",
        "  extend ActiveSupport::Concern",
        "  include M1",
        "  def f2; f1; end",
        "end",
    ]
    _add_sym(
        g_rb,
        symbol_id="M1",
        file_path="cyc.rb",
        name="M1",
        kind="module",
        line_start=1,
        line_end=5,
        language="ruby",
        family="ruby",
    )
    _add_sym(
        g_rb,
        symbol_id="M1.f1",
        file_path="cyc.rb",
        name="f1",
        kind="method",
        parent_name="M1",
        line_start=4,
        line_end=4,
        language="ruby",
        family="ruby",
    )
    _add_sym(
        g_rb,
        symbol_id="M2",
        file_path="cyc.rb",
        name="M2",
        kind="module",
        line_start=6,
        line_end=10,
        language="ruby",
        family="ruby",
    )
    _add_sym(
        g_rb,
        symbol_id="M2.f2",
        file_path="cyc.rb",
        name="f2",
        kind="method",
        parent_name="M2",
        line_start=9,
        line_end=9,
        language="ruby",
        family="ruby",
    )
    n_cyc = 400
    for i in range(n_cyc):
        nxt = (i + 1) % n_cyc
        ln = len(rb_lines) + 1
        rb_lines.extend(
            [
                f"class C{i}Controller < C{nxt}Controller",
                "  before_action :auth",
                "  def index; end",
                "  def auth; end",
                "end",
            ]
        )
        _add_sym(
            g_rb,
            symbol_id=f"c{i}",
            file_path="cyc.rb",
            name=f"C{i}Controller",
            kind="class",
            line_start=ln,
            line_end=ln + 4,
            signature=rb_lines[ln - 1],
            language="ruby",
            family="ruby",
        )
        _add_sym(
            g_rb,
            symbol_id=f"m{i}",
            file_path="cyc.rb",
            name="index",
            kind="method",
            parent_name=f"C{i}Controller",
            line_start=ln + 2,
            line_end=ln + 2,
            language="ruby",
            family="ruby",
        )
        _add_sym(
            g_rb,
            symbol_id=f"a{i}",
            file_path="cyc.rb",
            name="auth",
            kind="method",
            parent_name=f"C{i}Controller",
            line_start=ln + 3,
            line_end=ln + 3,
            language="ruby",
            family="ruby",
        )
    t0 = time.perf_counter()
    apply_ruby_bridges(
        g_rb, file_lines={"cyc.rb": rb_lines}, syms_by_file={"cyc.rb": g_rb.by_file["cyc.rb"]}
    )
    dt_ms = (time.perf_counter() - t0) * 1000.0
    assert dt_ms < 50.0, f"Ruby 400-class active cycle took {dt_ms:.2f}ms"
    _assert_graph_invariants(g_rb)
    assert any(e.dst_id == "a0" and e.edge_kind == "middleware" for e in g_rb.out_edges["m0"])

    # 3d. tRPC cyclic procedure inheritance + self-referencing procedure
    g_trpc = CallSupergraph(tmp_path / "cyc_trpc")
    trpc_lines = [
        "function mw1() {}",
        "function mw2() {}",
        "function handler() {}",
        "const procedureA = procedureB.use(mw1);",
        "const procedureB = procedureA.use(mw2);",
        "const procedureSelf = procedureSelf.use(mw1);",
        "export const r = createTRPCRouter({ a: procedureA.query(handler), b: procedureSelf.mutation(handler) });",
    ]
    for nm, ln in [("mw1", 1), ("mw2", 2), ("handler", 3)]:
        _add_sym(
            g_trpc,
            symbol_id=nm,
            file_path="t.ts",
            name=nm,
            line_start=ln,
            line_end=ln,
            language="typescript",
            family="js",
        )
    apply_graphql_trpc_ws_bridges(
        g_trpc, file_lines={"t.ts": trpc_lines}, syms_by_file={"t.ts": g_trpc.by_file["t.ts"]}
    )
    _assert_graph_invariants(g_trpc)
    assert g_trpc.symbols["handler"].is_entrypoint is True
    assert {e.dst_id for e in g_trpc.out_edges["handler"] if e.edge_kind == "middleware"} == {
        "mw1",
        "mw2",
    }


# ===========================================================================
# 4. Unicode, lone surrogates, and embedded NUL bytes
# ===========================================================================


def test_unicode_surrogates_and_null_bytes_across_all_four_bridges(tmp_path: Path) -> None:
    weird = "\ud800\udfff\x00🚀中文"

    # Rust
    g_rs = CallSupergraph(tmp_path / "u_rs")
    rs_lines = [
        f'fn h() {{ let _ = "{weird}"; }}',
        f'fn app() {{ Router::new().route("/{weird}", get(h)); }}',
    ]
    _add_sym(g_rs, symbol_id="h", file_path="u.rs", name="h", line_start=1, line_end=1)
    _add_sym(g_rs, symbol_id="app", file_path="u.rs", name="app", line_start=2, line_end=2)
    apply_rust_bridges(
        g_rs, file_lines={"u.rs": rs_lines}, syms_by_file={"u.rs": g_rs.by_file["u.rs"]}
    )
    assert g_rs.symbols["h"].is_entrypoint is True
    _assert_graph_invariants(g_rs)

    # C#
    g_cs = CallSupergraph(tmp_path / "u_cs")
    cs_lines = [
        "[ApiController]",
        "public class ItemsController : ControllerBase {",
        f'  [HttpGet("/{weird}")]',
        "  public void Get() {}",
        "}",
    ]
    _add_sym(
        g_cs,
        symbol_id="c",
        file_path="U.cs",
        name="ItemsController",
        kind="class",
        line_start=2,
        line_end=5,
        language="csharp",
        family="dotnet",
    )
    _add_sym(
        g_cs,
        symbol_id="m",
        file_path="U.cs",
        name="Get",
        kind="method",
        parent_name="ItemsController",
        line_start=4,
        line_end=4,
        language="csharp",
        family="dotnet",
    )
    apply_csharp_bridges(
        g_cs, file_lines={"U.cs": cs_lines}, syms_by_file={"U.cs": g_cs.by_file["U.cs"]}
    )
    assert g_cs.symbols["m"].is_entrypoint is True
    _assert_graph_invariants(g_cs)

    # Ruby
    g_rb = CallSupergraph(tmp_path / "u_rb")
    rb_lines = [
        "class ItemsController < ApplicationController",
        f"  # {weird}",
        "  before_action :verify_token",
        "  def index; end",
        "  def verify_token; end",
        "end",
    ]
    _add_sym(
        g_rb,
        symbol_id="c",
        file_path="u.rb",
        name="ItemsController",
        kind="class",
        line_start=1,
        line_end=6,
        signature=rb_lines[0],
        language="ruby",
        family="ruby",
    )
    _add_sym(
        g_rb,
        symbol_id="i",
        file_path="u.rb",
        name="index",
        kind="method",
        parent_name="ItemsController",
        line_start=4,
        line_end=4,
        language="ruby",
        family="ruby",
    )
    _add_sym(
        g_rb,
        symbol_id="v",
        file_path="u.rb",
        name="verify_token",
        kind="method",
        parent_name="ItemsController",
        line_start=5,
        line_end=5,
        language="ruby",
        family="ruby",
    )
    apply_ruby_bridges(
        g_rb, file_lines={"u.rb": rb_lines}, syms_by_file={"u.rb": g_rb.by_file["u.rb"]}
    )
    assert any(e.dst_id == "v" and e.edge_kind == "middleware" for e in g_rb.out_edges["i"])
    _assert_graph_invariants(g_rb)

    # GraphQL/tRPC/WS/Next.js
    g_gql = CallSupergraph(tmp_path / "u_gql")
    ts_lines = [
        f'function onEvt() {{ return "{weird}"; }}',
        f'io.on("chat_{weird}", onEvt);',
    ]
    _add_sym(
        g_gql,
        symbol_id="onEvt",
        file_path="u.ts",
        name="onEvt",
        line_start=1,
        line_end=1,
        language="typescript",
        family="js",
    )
    apply_graphql_trpc_ws_bridges(
        g_gql, file_lines={"u.ts": ts_lines}, syms_by_file={"u.ts": g_gql.by_file["u.ts"]}
    )
    assert g_gql.symbols["onEvt"].is_entrypoint is True
    _assert_graph_invariants(g_gql)


# ===========================================================================
# 5. Deterministic randomized fuzzing & CodeIndex/CallSupergraph E2E
# ===========================================================================


def test_deterministic_randomized_fuzz_and_polyglot_e2e(tmp_path: Path) -> None:
    rng = random.Random(SEED)
    alphabet = list("abcXYZ012_.:;()[]{}<>'\"`\\/#*@?!&$|=+-\n\t \x00\ud800é")

    for trial in range(30):
        n_lines = rng.choice([0, 1, 2, 6, 15])
        lines = [
            "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 96))) for _ in range(n_lines)
        ]
        ls = rng.choice([-8, -1, 0, 1, n_lines, n_lines + 1, n_lines + 30])
        le = rng.choice([-8, -1, 0, 1, n_lines, n_lines + 1, n_lines + 30])

        for bridge_tag in ("rust", "csharp", "ruby", "gql"):
            g = CallSupergraph(tmp_path / f"t{trial}_{bridge_tag}")
            if bridge_tag == "rust":
                _add_sym(
                    g,
                    symbol_id="s",
                    file_path="f.rs",
                    name="S",
                    kind="struct",
                    line_start=ls,
                    line_end=le,
                )
                _add_sym(g, symbol_id="fn", file_path="f.rs", name="f", line_start=ls, line_end=le)
                apply_rust_bridges(
                    g, file_lines={"f.rs": lines}, syms_by_file={"f.rs": g.by_file["f.rs"]}
                )
            elif bridge_tag == "csharp":
                _add_sym(
                    g,
                    symbol_id="c",
                    file_path="F.cs",
                    name="C",
                    kind="class",
                    line_start=ls,
                    line_end=le,
                    language="csharp",
                    family="dotnet",
                )
                _add_sym(
                    g,
                    symbol_id="m",
                    file_path="F.cs",
                    name="M",
                    kind="method",
                    parent_name="C",
                    line_start=ls,
                    line_end=le,
                    language="csharp",
                    family="dotnet",
                )
                apply_csharp_bridges(
                    g, file_lines={"F.cs": lines}, syms_by_file={"F.cs": g.by_file["F.cs"]}
                )
            elif bridge_tag == "ruby":
                _add_sym(
                    g,
                    symbol_id="c",
                    file_path="config/routes.rb",
                    name="C",
                    kind="class",
                    line_start=ls,
                    line_end=le,
                    language="ruby",
                    family="ruby",
                )
                _add_sym(
                    g,
                    symbol_id="m",
                    file_path="config/routes.rb",
                    name="m",
                    kind="method",
                    parent_name="C",
                    line_start=ls,
                    line_end=le,
                    language="ruby",
                    family="ruby",
                )
                apply_ruby_bridges(
                    g,
                    file_lines={"config/routes.rb": lines},
                    syms_by_file={"config/routes.rb": g.by_file["config/routes.rb"]},
                )
            else:
                _add_sym(
                    g,
                    symbol_id="f",
                    file_path="app/api/route.ts",
                    name="GET",
                    line_start=ls,
                    line_end=le,
                    language="typescript",
                    family="js",
                )
                apply_graphql_trpc_ws_bridges(
                    g,
                    file_lines={"app/api/route.ts": lines},
                    syms_by_file={"app/api/route.ts": g.by_file["app/api/route.ts"]},
                )
            _assert_graph_invariants(g)

    # End-to-end determinism through real CodeIndex -> CallSupergraph with malformed polyglot files
    def _run_e2e(tag: str) -> set[tuple[str, str, str, int]]:
        repo = tmp_path / tag
        files = {
            "src/main.rs": 'pub fn ping() {}\npub fn app() { Router::new().route("/p", get(ping)); let s = "unclosed\\";\n',
            "Controllers/OkController.cs": '[ApiController]\n[Route("api/[controller]")]\npublic class OkController : ControllerBase { [HttpGet] public void Get() {} }\n/* unclosed',
            "app/controllers/u_controller.rb": "class UController < ApplicationController\n  before_action :auth\n  def index; end\n  def auth; end\nend\n=begin\nunclosed",
            "src/resolvers.ts": "export const resolvers = { Query: { hi: () => helper() } };\nfunction helper() {}\nconst broken = `type Query { hi: String @auth`;\n",
        }
        for rel, body in files.items():
            p = repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        idx = CodeIndex(repo, tmp_path / f"{tag}.sqlite")
        try:
            idx.build()
            sg = CallSupergraph.from_code_index(idx)
            _assert_graph_invariants(sg)
            return _edge_sigs(sg)
        finally:
            idx.close()

    assert _run_e2e("e2e_a") == _run_e2e("e2e_b")


# ===========================================================================
# 6. Architecture & hygiene gates across all 4 bridges
# ===========================================================================


def test_all_four_bridges_loc_acyclic_and_hygiene_gates() -> None:
    for mod in _BRIDGE_MODULES:
        assert mod.__file__ is not None
        path = Path(mod.__file__).resolve()
        src = path.read_text(encoding="utf-8")
        loc = len(src.splitlines())
        assert loc <= 600, f"{path.name} exceeds 600 LOC: {loc}"
        assert not re.search(r"#\s*type:\s*ignore", src), f"Disallowed type: ignore in {path.name}"
        assert not re.search(r"#\s*noqa\b", src), f"Disallowed noqa in {path.name}"
        tree = ast.parse(src, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "call_chain" not in alias.name, (
                        f"Cyclic import in {path.name}: {alias.name}"
                    )
            elif isinstance(node, ast.ImportFrom):
                mod_name = node.module or ""
                assert "call_chain" not in mod_name, f"Cyclic import in {path.name}: {mod_name}"
