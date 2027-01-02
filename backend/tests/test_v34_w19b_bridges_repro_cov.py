"""Wave 19b deterministic coverage tests for Go/Java bridges, blind_repro, and fallback solver."""

from __future__ import annotations

import json
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any, cast

import pytest

from app.services.audit_engine.blind_repro import config_and_redaction as cr
from app.services.audit_engine.blind_repro import session_runner as sr
from app.services.audit_engine.blind_repro.transports import ManagedStackHttpTransport
from app.services.audit_engine.call_chain.graph_builder import CallSupergraph
from app.services.audit_engine.call_chain.models import _SymbolNode
from app.services.audit_engine.call_chain_bridges import go_bridges, java_bridges
from app.services.audit_engine.jwt_forge import forge_hs256_jwt
from app.services.audit_engine.sandbox import ManagedLiveStack
from app.services.audit_engine.symbolic_prover import fallback_backend as fb
from app.services.audit_engine.symbolic_prover.models import (
    _INT32_MAX,
    _INT32_MIN,
    ConstraintPredicate,
    PathConstraintSet,
    _UnsupportedConstraint,
)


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
    line_end: int = 5,
    decorators: list[str] | None = None,
    language: str = "go",
    family: str = "go",
    is_declaration: bool = False,
    is_entrypoint: bool = False,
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
        is_entrypoint=is_entrypoint,
    )
    graph.symbols[symbol_id] = node
    graph.by_file[file_path].append(symbol_id)
    graph.by_name[name].append(symbol_id)
    if kind in {"class", "interface", "struct"}:
        graph.classes_by_name[name].append(symbol_id)
    elif parent_name:
        for cid in graph.classes_by_name.get(parent_name, ()):
            if graph.symbols[cid].file_path == file_path:
                graph.methods_by_class[cid][name].append(symbol_id)
    return node


def _edge_pairs(graph: CallSupergraph, kind: str | None = None) -> set[tuple[str, str, str]]:
    out: set[tuple[str, str, str]] = set()
    for src_id, edges in graph.out_edges.items():
        for edge in edges:
            if kind is None or edge.edge_kind == kind:
                out.add((src_id, edge.dst_id, edge.edge_kind))
    return out


# ===========================================================================
# 1. go_bridges.py
# ===========================================================================


def test_go_bridges_pkg_vars_ctors_and_callable_resolution(tmp_path: Path) -> None:
    graph = CallSupergraph(tmp_path)
    # Imports: one unresolved (ignored), one aliased, one unaliased.
    graph.imports_by_file["api/handler.go"] = [
        ("example.com/missing", None, None, None),
        ("example.com/auth", None, "authpkg", "auth/mw.go"),
        ("example.com/store/", None, None, "store/repo.go"),
        ("", None, None, "empty/skip.go"),
    ]
    pkg_dirs = go_bridges._go_pkg_dirs_for_file(graph, "api/handler.go")
    assert pkg_dirs == {"authpkg": {"auth"}, "store": {"store"}}

    # Structs, interfaces, methods, constructors.
    _add_sym(
        graph,
        symbol_id="s:Handler",
        file_path="api/handler.go",
        name="Handler",
        kind="struct",
        signature="type Handler struct",
    )
    _add_sym(
        graph,
        symbol_id="s:Repo",
        file_path="store/repo.go",
        name="Repo",
        kind="interface",
        signature="type Repo interface",
    )
    _add_sym(
        graph,
        symbol_id="s:SqlRepo",
        file_path="store/sql_repo.go",
        name="SqlRepo",
        kind="struct",
        signature="type SqlRepo struct",
    )
    graph.class_impls["s:Repo"].append("s:SqlRepo")
    graph._di_field_types[("s:Handler", "repo")].append("Repo")

    save_m = _add_sym(
        graph,
        symbol_id="m:SqlRepo.Save",
        file_path="store/sql_repo.go",
        name="Save",
        kind="method",
        parent_name="SqlRepo",
        signature="func (r *SqlRepo) Save()",
        line_start=3,
        line_end=6,
    )
    other_fn = _add_sym(
        graph,
        symbol_id="f:LocalHelper",
        file_path="api/other.go",
        name="LocalHelper",
        signature="func LocalHelper()",
    )
    mw_fn = _add_sym(
        graph,
        symbol_id="f:auth.Check",
        file_path="auth/mw.go",
        name="Check",
        signature="func Check()",
    )
    ctor_typed = _add_sym(
        graph,
        symbol_id="f:NewCustomHandler",
        file_path="api/handler.go",
        name="NewCustomHandler",
        signature="func NewCustomHandler() *Handler {",
    )
    _add_sym(
        graph,
        symbol_id="f:NewHandler",
        file_path="api/handler.go",
        name="NewHandler",
        signature="func NewHandler() interface{} {",
    )
    _add_sym(
        graph,
        symbol_id="f:NotACtor",
        file_path="api/handler.go",
        name="NotACtor",
        signature="func NotACtor() int {",
    )
    _add_sym(
        graph,
        symbol_id="f:PyOnly",
        file_path="py/mod.py",
        name="PyOnly",
        signature="def PyOnly():",
        language="python",
        family="python",
    )
    handler_lines = [
        "package api",
        "func (h *Handler) Handle(dep *SqlRepo) {",
        "    alt := NewCustomHandler()",
        "    bare := NewHandler()",
        "    lit := &SqlRepo{}",
        "    var declared *Handler",
        "    _ = alt; _ = bare; _ = lit; _ = declared",
        "    h.repo.Save()",
        "    h.missing.Save()",
        "}",
    ]
    handle_m = _add_sym(
        graph,
        symbol_id="m:Handler.Handle",
        file_path="api/handler.go",
        name="Handle",
        kind="method",
        parent_name="Handler",
        signature="func (h *Handler) Handle(dep *SqlRepo)",
        line_start=2,
        line_end=10,
    )
    go_files_by_dir = {
        "api": ["api/handler.go", "api/other.go"],
        "auth": ["auth/mw.go"],
        "store": ["store/repo.go", "store/sql_repo.go"],
    }

    assert go_bridges._infer_scope_var_types(graph, "api/handler.go", None, handler_lines) == {}
    inferred = go_bridges._infer_scope_var_types(graph, "api/handler.go", handle_m, handler_lines)
    assert inferred["h"] == ["Handler"]
    assert inferred["dep"] == ["SqlRepo"]
    assert inferred["alt"] == ["Handler"]
    assert inferred["bare"] == ["Handler"]
    assert inferred["lit"] == ["SqlRepo"]
    assert inferred["declared"] == ["Handler"]

    assert (
        go_bridges._constructor_return_type(graph, "api/handler.go", ctor_typed.name) == "Handler"
    )
    assert go_bridges._constructor_return_type(graph, "api/handler.go", "NewHandler") == "Handler"
    assert go_bridges._constructor_return_type(graph, "api/handler.go", "NotACtor") is None

    assert (
        go_bridges._resolve_go_symbol_in_pkg(
            graph, "api/handler.go", "unknown", "Check", pkg_dirs, go_files_by_dir
        )
        == []
    )
    assert go_bridges._resolve_go_symbol_in_pkg(
        graph,
        "api/handler.go",
        "authpkg",
        "Check",
        pkg_dirs,
        go_files_by_dir,
        kinds={"function"},
    ) == [mw_fn.symbol_id]

    def _resolve_go(
        g: CallSupergraph,
        rel: str,
        expr: str,
        lineno: int,
        lines: list[str],
        pdirs: dict[str, set[str]],
        gfiles: dict[str, list[str]],
    ) -> str | None:
        return go_bridges._resolve_go_callable(
            cast(Any, g), rel, expr, lineno, lines, pdirs, gfiles
        )

    assert (
        _resolve_go(
            graph, "api/handler.go", '"/literal"', 8, handler_lines, pkg_dirs, go_files_by_dir
        )
        is None
    )
    assert (
        _resolve_go(
            graph, "api/handler.go", "func() {}", 8, handler_lines, pkg_dirs, go_files_by_dir
        )
        is None
    )
    assert (
        _resolve_go(
            graph, "api/handler.go", "bad+expr", 8, handler_lines, pkg_dirs, go_files_by_dir
        )
        is None
    )
    assert (
        _resolve_go(graph, "api/handler.go", "log", 8, handler_lines, pkg_dirs, go_files_by_dir)
        is None
    )
    assert (
        _resolve_go(
            graph, "api/handler.go", "LocalHelper", 8, handler_lines, pkg_dirs, go_files_by_dir
        )
        == other_fn.symbol_id
    )
    assert (
        _resolve_go(graph, "api/handler.go", "PyOnly", 8, handler_lines, pkg_dirs, go_files_by_dir)
        is None
    )
    assert (
        _resolve_go(
            graph, "api/handler.go", "authpkg.Check()", 8, handler_lines, pkg_dirs, go_files_by_dir
        )
        == mw_fn.symbol_id
    )
    # 3-part DI field traversal resolves interface -> impl method.
    assert (
        _resolve_go(
            graph, "api/handler.go", "h.repo.Save", 8, handler_lines, pkg_dirs, go_files_by_dir
        )
        == save_m.symbol_id
    )
    # Intermediate missing field breaks early and falls back to _find_preferred_symbol.
    assert (
        _resolve_go(
            graph, "api/handler.go", "h.missing.Save", 9, handler_lines, pkg_dirs, go_files_by_dir
        )
        == save_m.symbol_id
    )
    # Direct fallback on interface type hits class_impls method.
    assert (
        _resolve_go(
            graph,
            "api/handler.go",
            "h.missing.NoSuchMethod",
            9,
            handler_lines,
            pkg_dirs,
            go_files_by_dir,
        )
        is None
    )
    _add_sym(
        graph,
        symbol_id="m:Repo.Check",
        file_path="api/other.go",
        name="OnlyGo",
        kind="function",
        signature="func OnlyGo()",
    )
    # Preferred-symbol single-part fallback when symbol lives in another directory.
    assert (
        _resolve_go(
            graph, "auth/mw.go", "OnlyGo", 1, ["package auth"], {}, {"auth": ["auth/mw.go"]}
        )
        == "m:Repo.Check"
    )
    # Direct receiver inference without explicit scope var.
    assert (
        _resolve_go(
            graph,
            "api/handler.go",
            "s.Handle",
            8,
            handler_lines,
            pkg_dirs,
            go_files_by_dir,
        )
        == handle_m.symbol_id
    )

    # Direct coverage of Go delimiter scanner, argument splitter, and closure finder.
    inner, close_idx = go_bridges._scan_balanced(
        'fn("a\\"b", \'x\', `r(a)w`, // c)\n /* d) */ nested(1))', 2, "(", ")"
    )
    assert close_idx > 2 and "nested(1)" in inner
    assert go_bridges._scan_balanced("abc", 0, "(", ")") == ("", 0)
    assert go_bridges._scan_balanced("(`unterm", 0, "(", ")")[0] == "`unterm"
    assert go_bridges._split_top_level_args(
        'a, // c\n /* d */ "e,\\"f", `g,h`, fn(1, 2), `unterm'
    ) == ["a", '"e,\\"f"', "`g,h`", "fn(1, 2)", "`unterm"]
    assert go_bridges._find_closure_body("func()", -1) is None
    assert go_bridges._find_closure_body("func() no_brace", 4) is None
    assert go_bridges._find_closure_body("func(a int) { run() }", 4) is not None


def test_go_bridges_routers_comments_closures_mount_and_unclosed(tmp_path: Path) -> None:
    graph = CallSupergraph(tmp_path)
    src_lines = [
        "package main",
        'import "github.com/labstack/echo/v4"',
        "// comment with (unbalanced parens and { braces",
        "/* block comment with ) and } */",
        "func AuthMw() error { return nil }",
        "func AuditMw() error { return nil }",
        "func DoWork() error { return nil }",
        "func EmptyHandler() error { return nil }",
        "func SubOnly() error { return nil }",
        "func SubRouter() interface{} {",
        "    sub := echo.New()",
        '    sub.GET("/inner", SubOnly)',
        "    return sub",
        "}",
        "func Setup() {",
        "    e := echo.New()",
        '    raw := `raw ( backtick` + "quoted \\") brace }"',
        "    _ = raw",
        "    e.Use(AuthMw)",
        '    api := e.Group("/v1", AuditMw)',
        "    w := api.With(AuditMw)",
        '    w.GET("/with", DoWork)',
        '    api.GET("/closure", func(c echo.Context) error {',
        "        DoWork()",
        "        return nil",
        "    })",
        '    api.GET("/empty", func(c echo.Context) error { return nil })',
        '    api.Match([]string{"GET"}, "/match", DoWork, AuditMw)',
        '    api.GET("/single")',
        '    api.Mount("/sub", SubRouter())',
        '    api.Group(func(gr chi.Router) { gr.GET("/g", DoWork) })',
        '    api.Route("/r", func(rr chi.Router) { rr.GET("/x", DoWork) })',
        "    api.Route(`a,b`, func() {})",
        '    api.GET("a,\\"b", DoWork)',
        "    api.Group(func(bad",
        "}",
    ]
    _add_sym(
        graph,
        symbol_id="f:AuthMw",
        file_path="main.go",
        name="AuthMw",
        line_start=5,
        line_end=5,
    )
    _add_sym(
        graph,
        symbol_id="f:AuditMw",
        file_path="main.go",
        name="AuditMw",
        line_start=6,
        line_end=6,
    )
    _add_sym(
        graph,
        symbol_id="f:DoWork",
        file_path="main.go",
        name="DoWork",
        line_start=7,
        line_end=7,
    )
    _add_sym(
        graph,
        symbol_id="f:SubOnly",
        file_path="main.go",
        name="SubOnly",
        line_start=9,
        line_end=9,
    )
    _add_sym(
        graph,
        symbol_id="f:SubRouter",
        file_path="main.go",
        name="SubRouter",
        line_start=10,
        line_end=14,
    )
    _add_sym(
        graph,
        symbol_id="f:Setup",
        file_path="main.go",
        name="Setup",
        line_start=15,
        line_end=37,
    )

    go_bridges.apply_go_bridges(
        graph,
        file_lines={"main.go": src_lines, "empty.go": []},
        syms_by_file={},
    )
    go_bridges.apply_go_bridges(
        graph,
        file_lines={
            "trunc.go": [
                "package trunc",
                "func Broken() {",
                '    r.GET("/unclosed", DoWork',
            ]
        },
        syms_by_file={},
    )
    mw_edges = _edge_pairs(graph, "middleware")
    assert ("f:DoWork", "f:AuthMw", "middleware") in mw_edges
    assert ("f:DoWork", "f:AuditMw", "middleware") in mw_edges
    assert ("f:Setup", "f:AuthMw", "middleware") in mw_edges
    assert graph.symbols["f:DoWork"].is_entrypoint is True
    assert graph.symbols["f:Setup"].is_entrypoint is True
    # SubRouter's mounted handler receives AuthMw + AuditMw via Mount propagation.
    assert any(e.detail == "go_mount_mw:AuthMw" for e in graph.out_edges["f:SubOnly"])


def test_go_bridges_grpc_and_async_closures(tmp_path: Path) -> None:
    graph = CallSupergraph(tmp_path)
    grpc_lines = [
        "package svc",
        "type UserSvc struct{}",
        "func (u *UserSvc) GetUser() {}",
        "func (u *UserSvc) helper() {}",
        "func (u *UserSvc) mustEmbedUnimplemented() {}",
        'func (u *UserSvc) String() string { return "" }',
        "func (u *UserSvc) Declared() {}",
        "func NewUserSvc() *UserSvc { return &UserSvc{} }",
        "func UnaryAuth() {}",
        "func ChainLog() {}",
        "func Worker() {}",
        "func AsyncTask() {}",
        "func DirectEdge() {}",
        "func Wire() {",
        "    opts := grpc.UnaryInterceptor(UnaryAuth)",
        "    _ = opts",
        "    s := grpc.NewServer(grpc.UnaryInterceptor())",
        "    RegisterUserServer(s)",
        "    RegisterUserServer(s, NewUserSvc())",
        "    impl := &UserSvc{}",
        "    RegisterUserServer(s, impl)",
        "    s2 := grpc.NewServer(grpc.ChainUnaryInterceptor(ChainLog))",
        "    RegisterUserServer(s2, &UserSvc{})",
        "    go log(1)",
        "    go func() { AsyncTask(); DirectEdge() }()",
        "    g.Go()",
        "    g.Go(func() error { Worker(); return nil })",
        "    g.Go(Worker)",
        "}",
    ]
    _add_sym(
        graph,
        symbol_id="s:UserSvc",
        file_path="svc/grpc.go",
        name="UserSvc",
        kind="struct",
        line_start=2,
        line_end=2,
    )
    get_user = _add_sym(
        graph,
        symbol_id="m:UserSvc.GetUser",
        file_path="svc/grpc.go",
        name="GetUser",
        kind="method",
        parent_name="UserSvc",
        signature="func (u *UserSvc) GetUser()",
        line_start=3,
        line_end=3,
    )
    helper_m = _add_sym(
        graph,
        symbol_id="m:UserSvc.helper",
        file_path="svc/grpc.go",
        name="helper",
        kind="method",
        parent_name="UserSvc",
        line_start=4,
        line_end=4,
    )
    embed_m = _add_sym(
        graph,
        symbol_id="m:UserSvc.mustEmbed",
        file_path="svc/grpc.go",
        name="mustEmbedUnimplemented",
        kind="method",
        parent_name="UserSvc",
        line_start=5,
        line_end=5,
    )
    string_m = _add_sym(
        graph,
        symbol_id="m:UserSvc.String",
        file_path="svc/grpc.go",
        name="String",
        kind="method",
        parent_name="UserSvc",
        line_start=6,
        line_end=6,
    )
    decl_m = _add_sym(
        graph,
        symbol_id="m:UserSvc.Declared",
        file_path="svc/grpc.go",
        name="Declared",
        kind="method",
        parent_name="UserSvc",
        line_start=7,
        line_end=7,
        is_declaration=True,
    )
    _add_sym(
        graph,
        symbol_id="f:NewUserSvc",
        file_path="svc/grpc.go",
        name="NewUserSvc",
        signature="func NewUserSvc() *UserSvc {",
        line_start=8,
        line_end=8,
    )
    _add_sym(
        graph,
        symbol_id="f:UnaryAuth",
        file_path="svc/grpc.go",
        name="UnaryAuth",
        line_start=9,
        line_end=9,
    )
    _add_sym(
        graph,
        symbol_id="f:ChainLog",
        file_path="svc/grpc.go",
        name="ChainLog",
        line_start=10,
        line_end=10,
    )
    _add_sym(
        graph,
        symbol_id="f:Worker",
        file_path="svc/grpc.go",
        name="Worker",
        line_start=11,
        line_end=11,
    )
    _add_sym(
        graph,
        symbol_id="f:AsyncTask",
        file_path="svc/grpc.go",
        name="AsyncTask",
        line_start=12,
        line_end=12,
    )
    _add_sym(
        graph,
        symbol_id="f:DirectEdge",
        file_path="svc/grpc.go",
        name="DirectEdge",
        line_start=13,
        line_end=13,
    )
    _add_sym(
        graph,
        symbol_id="f:Wire",
        file_path="svc/grpc.go",
        name="Wire",
        line_start=14,
        line_end=29,
    )
    # Seed an existing direct edge inside the anonymous `go func()` line 25.
    graph.add_bridge_edge("f:Wire", "f:DirectEdge", "direct", 25, confidence=0.9)

    go_bridges.apply_go_bridges(
        graph,
        file_lines={
            "svc/grpc.go": grpc_lines,
            "svc/plain.go": ["package svc", "func Plain() {}"],
        },
        syms_by_file={},
    )
    assert get_user.is_entrypoint is True
    assert helper_m.is_entrypoint is False
    assert embed_m.is_entrypoint is False
    assert string_m.is_entrypoint is False
    assert decl_m.is_entrypoint is False

    mw_edges = _edge_pairs(graph, "middleware")
    assert ("m:UserSvc.GetUser", "f:UnaryAuth", "middleware") in mw_edges
    assert ("m:UserSvc.GetUser", "f:ChainLog", "middleware") in mw_edges

    async_edges = _edge_pairs(graph, "async_task")
    assert ("f:Wire", "f:AsyncTask", "async_task") in async_edges
    assert ("f:Wire", "f:DirectEdge", "async_task") in async_edges
    assert ("f:Wire", "f:Worker", "async_task") in async_edges

    # File-level interceptor fallback when registration has no enclosing function.
    file_level_lines = [
        "package svc",
        "var _ = grpc.UnaryInterceptor(UnaryAuth)",
        "var _ = RegisterUserServer(srv, &UserSvc{})",
    ]
    g2 = CallSupergraph(tmp_path)
    _add_sym(g2, symbol_id="s:U", file_path="a.go", name="UserSvc", kind="struct")
    m_rpc = _add_sym(
        g2,
        symbol_id="m:U.Run",
        file_path="a.go",
        name="Run",
        kind="method",
        parent_name="UserSvc",
        line_start=4,
        line_end=4,
    )
    _add_sym(g2, symbol_id="f:UnaryAuth", file_path="a.go", name="UnaryAuth", line_start=5)
    go_bridges._apply_go_grpc(
        g2, "a.go", "\n".join(file_level_lines), file_level_lines, {}, {"a.go": ["a.go"]}
    )
    assert m_rpc.is_entrypoint is True
    assert ("m:U.Run", "f:UnaryAuth", "middleware") in _edge_pairs(g2, "middleware")


# ===========================================================================
# 2. java_bridges.py
# ===========================================================================


def test_java_bridges_add_edge_fallbacks_and_helpers() -> None:
    class _UpgradeOnlyGraph:
        def __init__(self) -> None:
            self.calls: list[tuple[str, str, str, int, float, str]] = []
            self._route_middleware: dict[str, list[str]] = {"a": []}

        def _upgrade_or_add_edge(
            self,
            src_id: str,
            dst_id: str,
            edge_kind: str,
            line: int,
            *,
            confidence: float,
            detail: str,
        ) -> bool:
            self.calls.append((src_id, dst_id, edge_kind, line, confidence, detail))
            return True

    ug = _UpgradeOnlyGraph()
    assert java_bridges._add_edge(ug, "a", "a", "middleware", 1) is False
    assert (
        java_bridges._add_edge(
            ug,
            "a",
            "b",
            "middleware",
            12,
            detail="spring_aop",
            evidence="ev1",
            approximate=True,
        )
        is True
    )
    assert ug.calls[0][5] == "spring_aop (ev1) [approximate]"
    assert ug._route_middleware["a"] == ["b"]

    class _BareGraph:
        symbols: dict[str, Any] = {}
        by_file: dict[str, list[str]] = {}

    assert java_bridges._add_edge(_BareGraph(), "a", "b", "async_task", 1) is False
    assert java_bridges._get_lines(_BareGraph(), {}, "missing.java") == []


def test_java_bridges_spring_aop_quartz_and_jvm_tasks(tmp_path: Path) -> None:
    graph = CallSupergraph(tmp_path)

    # Empty / non-JVM early exit.
    java_bridges.apply_java_bridges(
        graph,
        file_lines={"README.md": ["hi"]},
        syms_by_file={"README.md": []},
    )
    assert graph.out_edges == {}

    aspect_lines = [
        "@Aspect",
        "class GlobalAspect {",
        '    @Pointcut("@annotation(com.acme.SecCheck)")',
        "    public void secPointcut() {}",
        '    @Before("secPointcut() && @within(w)")',
        "    public void checkWithin(Audited w) {}",
        '    @Around("@annotation(tag)")',
        "    public void checkBoth(RateLimit tag) {}",
        '    @Before("@within(com.acme.Tracked)")',
        "    public void checkTracked() {}",
        "}",
    ]
    svc_lines = [
        "@Audited",
        "@Tracked",
        "class OrderService {",
        "    @SecCheck",
        "    @RateLimit",
        "    public void placeOrder() {}",
        "}",
    ]
    job_lines = [
        "abstract class AbstractQuartzJob implements Job {",
        "    public void execute() {}",
        "}",
        "class BillingJob extends AbstractQuartzJob {",
        "    public void doExecute() {}",
        "}",
        "class StandaloneJob implements Job {",
        "    public void doExecute() {}",
        "}",
        "class JobLauncher {",
        "    Class<?> resolveJob() { return BillingJob.class; }",
        "    void launch() {",
        "        Class<?> cls = resolveJob();",
        "        JobBuilder.newJob(cls);",
        "        scheduler.scheduleJob(trigger);",
        "        Runnable r = new NamedTask();",
        "        executor.submit(r);",
        "        executor.submit(new Runnable() {",
        "            public void run() {}",
        "        });",
        "    }",
        "}",
        "class NamedTask implements Runnable {",
        "    public void run() {}",
        "}",
    ]
    # Also add a line-0 unattached comment & separate-module fallback Quartz caller.
    fallback_lines = [
        "JobBuilder.newJob(NoCaller.class);",
        "class OtherLauncher {",
        "    void trigger() {",
        "        scheduler.scheduleJob(t);",
        "    }",
        "}",
    ]

    _add_sym(
        graph,
        symbol_id="c:GlobalAspect",
        file_path="mod1/GlobalAspect.java",
        name="GlobalAspect",
        kind="class",
        decorators=["@Aspect"],
        language="java",
        family="java",
        line_start=1,
        line_end=9,
    )
    _add_sym(
        graph,
        symbol_id="m:GlobalAspect.secPointcut",
        file_path="mod1/GlobalAspect.java",
        name="secPointcut",
        kind="method",
        parent_name="GlobalAspect",
        decorators=['@Pointcut("@annotation(com.acme.SecCheck)")'],
        language="java",
        family="java",
        line_start=3,
        line_end=4,
    )
    adv_within = _add_sym(
        graph,
        symbol_id="m:GlobalAspect.checkWithin",
        file_path="mod1/GlobalAspect.java",
        name="checkWithin",
        kind="method",
        parent_name="GlobalAspect",
        decorators=['@Before("secPointcut() && @within(w)")'],
        signature="public void checkWithin(Audited w)",
        language="java",
        family="java",
        line_start=5,
        line_end=6,
    )
    adv_both = _add_sym(
        graph,
        symbol_id="m:GlobalAspect.checkBoth",
        file_path="mod1/GlobalAspect.java",
        name="checkBoth",
        kind="method",
        parent_name="GlobalAspect",
        decorators=['@Around("@annotation(tag)")'],
        signature="public void checkBoth(RateLimit tag)",
        language="java",
        family="java",
        line_start=7,
        line_end=8,
    )
    _add_sym(
        graph,
        symbol_id="m:GlobalAspect.checkTracked",
        file_path="mod1/GlobalAspect.java",
        name="checkTracked",
        kind="method",
        parent_name="GlobalAspect",
        decorators=['@Before("@within(com.acme.Tracked)")'],
        signature="public void checkTracked()",
        language="java",
        family="java",
        line_start=9,
        line_end=10,
    )
    _add_sym(
        graph,
        symbol_id="c:OrderService",
        file_path="mod1/OrderService.java",
        name="OrderService",
        kind="class",
        decorators=["@Audited", "@Tracked"],
        language="java",
        family="java",
        line_start=1,
        line_end=7,
    )
    place_order = _add_sym(
        graph,
        symbol_id="m:OrderService.placeOrder",
        file_path="mod1/OrderService.java",
        name="placeOrder",
        kind="method",
        parent_name="OrderService",
        decorators=["@SecCheck", "@RateLimit"],
        language="java",
        family="java",
        line_start=4,
        line_end=6,
    )

    _add_sym(
        graph,
        symbol_id="c:AbstractQuartzJob",
        file_path="mod1/Jobs.java",
        name="AbstractQuartzJob",
        kind="class",
        signature="abstract class AbstractQuartzJob implements Job",
        language="java",
        family="java",
        line_start=1,
        line_end=3,
    )
    abs_exec = _add_sym(
        graph,
        symbol_id="m:AbstractQuartzJob.execute",
        file_path="mod1/Jobs.java",
        name="execute",
        kind="method",
        parent_name="AbstractQuartzJob",
        language="java",
        family="java",
        line_start=2,
        line_end=2,
    )
    _add_sym(
        graph,
        symbol_id="c:BillingJob",
        file_path="mod1/Jobs.java",
        name="BillingJob",
        kind="class",
        signature="class BillingJob extends AbstractQuartzJob",
        language="java",
        family="java",
        line_start=4,
        line_end=6,
    )
    billing_do = _add_sym(
        graph,
        symbol_id="m:BillingJob.doExecute",
        file_path="mod1/Jobs.java",
        name="doExecute",
        kind="method",
        parent_name="BillingJob",
        language="java",
        family="java",
        line_start=5,
        line_end=5,
    )
    graph.class_impls["c:AbstractQuartzJob"].append("c:BillingJob")

    _add_sym(
        graph,
        symbol_id="c:StandaloneJob",
        file_path="mod1/Jobs.java",
        name="StandaloneJob",
        kind="class",
        signature="class StandaloneJob implements Job",
        language="java",
        family="java",
        line_start=7,
        line_end=9,
    )
    standalone_do = _add_sym(
        graph,
        symbol_id="m:StandaloneJob.doExecute",
        file_path="mod1/Jobs.java",
        name="doExecute",
        kind="method",
        parent_name="StandaloneJob",
        language="java",
        family="java",
        line_start=8,
        line_end=8,
    )
    _add_sym(
        graph,
        symbol_id="c:JobLauncher",
        file_path="mod1/Jobs.java",
        name="JobLauncher",
        kind="class",
        language="java",
        family="java",
        line_start=10,
        line_end=22,
    )
    _add_sym(
        graph,
        symbol_id="m:JobLauncher.resolveJob",
        file_path="mod1/Jobs.java",
        name="resolveJob",
        kind="method",
        parent_name="JobLauncher",
        language="java",
        family="java",
        line_start=11,
        line_end=11,
    )
    launcher_m = _add_sym(
        graph,
        symbol_id="m:JobLauncher.launch",
        file_path="mod1/Jobs.java",
        name="launch",
        kind="method",
        parent_name="JobLauncher",
        language="java",
        family="java",
        line_start=12,
        line_end=21,
    )
    anon_run = _add_sym(
        graph,
        symbol_id="m:anon.run",
        file_path="mod1/Jobs.java",
        name="run",
        kind="method",
        language="java",
        family="java",
        line_start=19,
        line_end=19,
    )
    _add_sym(
        graph,
        symbol_id="c:NamedTask",
        file_path="mod1/Jobs.java",
        name="NamedTask",
        kind="class",
        signature="class NamedTask implements Runnable",
        language="java",
        family="java",
        line_start=23,
        line_end=25,
    )
    named_run = _add_sym(
        graph,
        symbol_id="m:NamedTask.run",
        file_path="mod1/Jobs.java",
        name="run",
        kind="method",
        parent_name="NamedTask",
        language="java",
        family="java",
        line_start=24,
        line_end=24,
    )
    _add_sym(
        graph,
        symbol_id="c:OtherLauncher",
        file_path="mod2/OtherLauncher.java",
        name="OtherLauncher",
        kind="class",
        language="java",
        family="java",
        line_start=2,
        line_end=6,
    )
    other_trigger = _add_sym(
        graph,
        symbol_id="m:OtherLauncher.trigger",
        file_path="mod2/OtherLauncher.java",
        name="trigger",
        kind="method",
        parent_name="OtherLauncher",
        language="java",
        family="java",
        line_start=3,
        line_end=5,
    )

    graph._file_lines = {
        "mod1/GlobalAspect.java": aspect_lines,
        "mod1/OrderService.java": svc_lines,
        "mod1/Jobs.java": job_lines,
        "mod2/OtherLauncher.java": fallback_lines,
    }
    # Pass syms_by_file using string IDs on one file and omit others to cover both _file_symbols branches.
    java_bridges.apply_java_bridges(
        graph,
        file_lines={"mod1/GlobalAspect.java": aspect_lines},
        syms_by_file={"mod1/GlobalAspect.java": list(graph.by_file["mod1/GlobalAspect.java"])},
    )

    mw_edges = _edge_pairs(graph, "middleware")
    assert (place_order.symbol_id, adv_within.symbol_id, "middleware") in mw_edges
    assert (place_order.symbol_id, adv_both.symbol_id, "middleware") in mw_edges
    assert any(
        e.detail == "spring_aop:@within(Tracked) [approximate]"
        for e in graph.out_edges[place_order.symbol_id]
    )

    poly_edges = _edge_pairs(graph, "polymorphic_impl")
    assert (abs_exec.symbol_id, billing_do.symbol_id, "polymorphic_impl") in poly_edges

    async_edges = _edge_pairs(graph, "async_task")
    assert (launcher_m.symbol_id, abs_exec.symbol_id, "async_task") in async_edges
    assert (launcher_m.symbol_id, named_run.symbol_id, "async_task") in async_edges
    assert (launcher_m.symbol_id, anon_run.symbol_id, "async_task") in async_edges
    assert (other_trigger.symbol_id, standalone_do.symbol_id, "async_task") in async_edges


# ===========================================================================
# 3. config_and_redaction.py
# ===========================================================================


def test_config_validation_ssrf_and_role_specs() -> None:
    for bad_url in (
        123,
        "   ",
        "http://example.com/\r\n",
        "ftp://example.com",
        "http://user:pass@example.com",
        "http://example.com?q=1",
        "http://example.com#frag",
        "http:///nohost",
        "http://example.com:99999",
        "http://example.com:abc",
        "http://metadata.google.internal/",
        "http://foo.metadata.internal/",
        "http://0.0.0.0/",
        "http://224.0.0.1/",
        "http://localhost:8080/",
    ):
        with pytest.raises(ValueError):
            cr.validate_staging_url(cast(str, bad_url), allow_private_staging=False)

    # DNS failure and empty sockaddr handling.
    def _fail_dns(*_args: Any, **_kwargs: Any) -> list[Any]:
        raise OSError("nxdomain")

    with pytest.raises(ValueError, match="Failed to resolve"):
        cr.validate_staging_url("https://bad.example.test", resolver=_fail_dns)

    def _empty_dns(*_args: Any, **_kwargs: Any) -> list[Any]:
        return [(2, 1, 6, "", ())]

    with pytest.raises(ValueError, match="no usable IP"):
        cr.validate_staging_url("https://empty.example.test", resolver=_empty_dns)

    def _bad_ip_dns(*_args: Any, **_kwargs: Any) -> list[Any]:
        return [(2, 1, 6, "", ("not-an-ip", 80))]

    with pytest.raises(ValueError, match="no usable IP"):
        cr.validate_staging_url("https://badip.example.test", resolver=_bad_ip_dns)

    assert (
        cr.validate_staging_url("http://[::1]:8080/", allow_private_staging=True)
        == "http://[::1]:8080"
    )

    # _validate_kv_dict error branches.
    assert cr._validate_kv_dict(None, field_name="hdr") is None
    with pytest.raises(ValueError, match="key-value object"):
        cr._validate_kv_dict(["not-a-dict"], field_name="hdr")
    with pytest.raises(ValueError, match="at most"):
        cr._validate_kv_dict({f"k{i}": "v" for i in range(33)}, field_name="hdr")
    with pytest.raises(ValueError, match="non-empty"):
        cr._validate_kv_dict({"  ": "v"}, field_name="hdr")
    with pytest.raises(ValueError, match="exceeds maximum"):
        cr._validate_kv_dict({"k" * 4100: "v"}, field_name="hdr")
    with pytest.raises(ValueError, match="exceeds maximum"):
        cr._validate_kv_dict({"k": "v" * 4100}, field_name="hdr")
    with pytest.raises(ValueError, match="Control character"):
        cr._validate_kv_dict({"k": "v\n"}, field_name="hdr", reject_control_chars=True)

    # RoleCredentialSpec edge cases.
    spec = cr.RoleCredentialSpec(username="  ", email=None, password=None, headers={"X-T": "tok1"})
    assert spec.username is None
    assert spec.headers == {"X-T": "tok1"}
    with pytest.raises(ValueError, match="maximum length"):
        cr.RoleCredentialSpec(username="u" * 4100, password="pw")
    with pytest.raises(ValueError, match="Control character"):
        cr.RoleCredentialSpec(username="u\r\nx", password="pw")
    with pytest.raises(ValueError, match="maximum length"):
        cr.RoleCredentialSpec(password="p" * 4100)
    with pytest.raises(ValueError, match="Control character"):
        cr.RoleCredentialSpec(password="pw\x00")
    with pytest.raises(ValueError, match="requires at least one"):
        cr.RoleCredentialSpec(username="alice", password="")

    # LiveVerificationConfig validation branches.
    with pytest.raises(ValueError, match="role-keyed object"):
        cr.LiveVerificationConfig.model_validate({"role_credentials": ["bad"]})
    with pytest.raises(ValueError, match="Unsupported role key"):
        cr.LiveVerificationConfig.model_validate({"role_credentials": {"root": {"password": "pw"}}})
    with pytest.raises(ValueError, match="must not be null"):
        cr.LiveVerificationConfig.model_validate({"role_credentials": {"admin": None}})
    with pytest.raises(ValueError, match="staging_url is required"):
        cr.LiveVerificationConfig(mode="external_staging", staging_url="   ")

    cfg = cr.LiveVerificationConfig(
        mode="managed_stack",
        trigger_severities=["high", "high", "critical"],
        role_credentials={"admin": spec},
    )
    assert cfg.trigger_severities == ["high", "critical"]


def test_config_storage_roundtrip_sanitize_and_redaction(monkeypatch: pytest.MonkeyPatch) -> None:
    assert cr.serialize_live_verification_for_storage(None) is None
    cfg = cr.LiveVerificationConfig(
        mode="external_staging",
        staging_url="http://127.0.0.1:9000",
        allow_private_staging=True,
        staging_credentials={"api_key": "secret-val-123456"},
        role_credentials={"admin": cr.RoleCredentialSpec(username="adm", password="adm-pass-999")},
    )
    stored = cr.serialize_live_verification_for_storage(cfg)
    assert stored is not None
    assert stored["has_staging_credentials"] is True
    assert stored["has_role_credentials"] is True
    assert stored["configured_roles"] == ["admin"]
    assert "secret-val-123456" not in json.dumps(stored)

    # Existing ciphertext preservation when dict omits plaintext credentials.
    re_stored = cr.serialize_live_verification_for_storage(
        {
            "mode": "external_staging",
            "staging_url": "http://127.0.0.1:9000",
            "allow_private_staging": True,
            "staging_credentials_encrypted": stored["staging_credentials_encrypted"],
            "role_credentials_encrypted": stored["role_credentials_encrypted"],
            "configured_roles": ["ADMIN", "invalid_role"],
        }
    )
    assert re_stored is not None
    assert re_stored["has_staging_credentials"] is True
    assert re_stored["configured_roles"] == ["admin"]

    loaded = cr.deserialize_live_verification_from_storage(stored)
    assert loaded.staging_credentials == {"api_key": "secret-val-123456"}
    assert loaded.role_credentials is not None
    assert loaded.role_credentials["admin"].password == "adm-pass-999"

    assert cr.deserialize_live_verification_from_storage(None).mode == "disabled"
    assert cr.deserialize_live_verification_from_storage(cfg) == cfg
    with pytest.raises(ValueError, match="must be a mapping"):
        cr.deserialize_live_verification_from_storage(cast(Any, "bad"))

    # Corrupt decrypted JSON / non-dict payloads.
    monkeypatch.setattr(cr, "decrypt_sensitive_data", lambda _x: "{not-json")
    with pytest.raises(ValueError, match="Failed to decrypt stored staging"):
        cr.deserialize_live_verification_from_storage(
            {"staging_credentials_encrypted": "tok", "mode": "disabled"}
        )
    with pytest.raises(ValueError, match="Failed to decrypt stored role"):
        cr.deserialize_live_verification_from_storage(
            {"role_credentials_encrypted": "tok", "mode": "disabled"}
        )
    monkeypatch.setattr(cr, "decrypt_sensitive_data", lambda _x: '["list"]')
    with pytest.raises(ValueError, match="staging credentials payload is invalid"):
        cr.deserialize_live_verification_from_storage(
            {"staging_credentials_encrypted": "tok", "mode": "disabled"}
        )
    with pytest.raises(ValueError, match="role credentials payload is invalid"):
        cr.deserialize_live_verification_from_storage(
            {"role_credentials_encrypted": "tok", "mode": "disabled"}
        )

    # sanitize_live_verification_for_response & strip_live_verification_secrets.
    assert cr.sanitize_live_verification_for_response(None) is None
    assert cr.sanitize_live_verification_for_response("bad") is None
    san_model = cr.sanitize_live_verification_for_response(cfg)
    assert san_model is not None and san_model["configured_roles"] == ["admin"]
    san_dict = cr.sanitize_live_verification_for_response(
        {"role_credentials": {"user_a": {"password": "pw"}}, "mode": "managed_stack"}
    )
    assert san_dict is not None and san_dict["configured_roles"] == ["user_a"]
    san_roles = cr.sanitize_live_verification_for_response(
        {"configured_roles": ["USER_B"], "mode": "managed_stack"}
    )
    assert san_roles is not None and san_roles["configured_roles"] == ["user_b"]

    assert cr.strip_live_verification_secrets(None) is None
    stripped = cr.strip_live_verification_secrets(
        {
            "nested": [
                {
                    "staging_credentials": {"k": "v"},
                    "staging_credentials_encrypted": "enc",
                    "role_credentials": {"admin": {"password": "pw"}},
                    "role_credentials_encrypted": "renc",
                    "live_verification": cfg,
                    "keep": "ok",
                }
            ]
        }
    )
    assert stripped is not None
    item = stripped["nested"][0]
    assert "staging_credentials" not in item
    assert "role_credentials_encrypted" not in item
    assert item["live_verification"]["has_role_credentials"] is True
    assert item["keep"] == "ok"

    # Redaction helpers & brief/JSON parsing.
    assert cr.redact_secret_value("") == ""
    assert cr.redact_secret_value("Bearer short") == "Bearer [REDACTED len=5]"
    assert cr.redact_secret_value("Bearer 1234567890abcdef") == "Bearer 123...[REDACTED len=16]"
    assert cr._redact_cookie_string("") == ""
    assert cr._redact_cookie_string("sid=abcdef123456; ; HttpOnly", is_set_cookie=True) == (
        "sid=abc...[REDACTED len=12]; HttpOnly"
    )
    mapped = cr._redact_mapping(
        {
            "x-api-token": ["secret123456"],
            "items": [{"password": "pw"}, "rawsecret1234"],
            "count": 3,
        },
        extra_secrets=("rawsecret1234",),
    )
    assert mapped["x-api-token"] == ["sec...[REDACTED len=12]"]
    assert mapped["items"][0]["password"] == "[REDACTED len=2]"
    assert "rawsecret1234" not in mapped["items"][1]
    assert mapped["count"] == 3

    hits = cr._redact_canary_hits(
        ["skip-me", {"path": "/cb/sl_canary_abc", "query": ""}],
        canary_token="sl_canary_abc",
    )
    assert len(hits) == 1 and hits[0]["token_matched"] is True

    tx = cr.redact_transcript_entry(
        {
            "request": {
                "headers": {"Authorization": "Bearer secret_hdr_1234", "Cookie": "sid=ck_999999"},
                "cookies": {"sid": "ck_888888"},
                "params": {"token": "ptok_777777"},
                "body": {"password": "pw123", "ok": True},
                "path": "/api?token=rawsecret1234",
            },
            "headers": {"Set-Cookie": ["sid=sc_11111111; HttpOnly", "a=b; Path=/"]},
            "set_cookies": ["sid=sc_22222222; Secure"],
            "body_preview": '{"access_token": "bp_tok_333333"}',
            "error": "failed with rawsecret1234",
            "canary_hits": [{"path": "/cb/rawsecret1234"}],
            "burst_summary": {"token": "tok999999999"},
        },
        extra_secrets=("rawsecret1234",),
    )
    assert tx["request"]["body"]["password"] == "[REDACTED len=5]"
    assert tx["burst_summary"]["token"] == "tok...[REDACTED len=12]"
    assert "rawsecret1234" not in json.dumps(tx)
    assert cr._redact_body_text("token=plain_tok_1234") != "token=plain_tok_1234"
    assert cr._redact_body_text("{not-json password=pw_bad}") != "{not-json password=pw_bad}"
    assert cr.redact_blind_repro_payload(None) is None
    redacted_payload = cr.redact_blind_repro_payload(
        {
            "http_transcript": [tx, "raw-item"],
            "evidence_summary": "leak rawsecret1234",
            "staging_credentials": {"k": "v"},
            "role_credentials_encrypted": "enc",
        },
        extra_secrets=("rawsecret1234",),
    )
    assert redacted_payload is not None
    assert "staging_credentials" not in redacted_payload
    assert "rawsecret1234" not in redacted_payload["evidence_summary"]

    finding = {
        "title": "Bug in app/views.py:12",
        "file_path": "app/views.py",
        "code_snippet": "line_one_very_long_snippet_text_here()\nshort",
        "evidence_chain": json.dumps(
            [{"file_path": "app/dao.py", "code_snippet": "select * from secret_table where id=1"}]
        ),
        "attack_preconditions": "Requires user_a session",
        "reproduction_steps": json.dumps(["Step 1 in app/views.py:12"]),
        "verification_artifact": {"expected_observation": "Contains leaked token"},
    }
    brief = cr.build_blind_finding_brief(finding)
    assert "app/views.py" not in brief["title"]
    assert brief["attack_preconditions"] == "Requires user_a session"
    assert brief["expected_observation"] == "Contains leaked token"
    # Invalid JSON evidence_chain & reproduction_steps strings.
    brief2 = cr.build_blind_finding_brief(
        {"evidence_chain": "{bad", "reproduction_steps": "plain step"}
    )
    assert brief2["reproduction_steps"] == ["plain step"]
    assert cr._strip_source_leaks("", forbidden_paths=(), forbidden_snippets=()) == ""

    assert cr._parse_json_object("") is None
    assert cr._parse_json_object('```json\n{"a": 1}\n```') == {"a": 1}
    assert cr._parse_json_object("[1, 2]") is None
    assert cr._parse_json_object('prefix {"ok": true} suffix') == {"ok": True}
    assert cr._parse_json_object("prefix {bad} suffix") is None


# ===========================================================================
# 4. session_runner.py
# ===========================================================================


class _FakeSessions:
    def __init__(self, initial: dict[str, dict[str, Any]] | None = None) -> None:
        self.slots: dict[str, dict[str, Any]] = dict(initial or {})
        self.secrets: list[str] = []
        self.recipes: list[dict[str, Any]] = []
        self.raise_recipe = False

    def available_roles(self) -> list[str]:
        return list(self.slots.keys())

    def get_session(self, role: str) -> dict[str, Any] | None:
        return self.slots.get(role)

    def as_headers(self, role: str) -> dict[str, str]:
        return dict((self.slots.get(role) or {}).get("headers") or {})

    def as_cookies(self, role: str) -> dict[str, str]:
        return dict((self.slots.get(role) or {}).get("cookies") or {})

    def secret_values(self) -> list[str]:
        return ["", "Bearer abcd1234", *self.secrets]

    def add_redaction_secret(self, value: str) -> None:
        self.secrets.append(value)

    def set_session(
        self,
        role: str,
        *,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        user_id: str | None = None,
        username: str | None = None,
    ) -> None:
        self.slots[role] = {
            "headers": dict(headers or {}),
            "cookies": dict(cookies or {}),
            "user_id": user_id,
            "username": username,
        }

    def record_login_recipe(self, role: str, **kwargs: Any) -> None:
        if self.raise_recipe:
            raise ValueError("recipe rejected")
        self.recipes.append({"role": role, **kwargs})


class _FakeManagedStack:
    def __init__(self) -> None:
        self.base_url = "http://127.0.0.1:19999"
        self.canary_url = "http://canary.internal:8888"
        self.calls: list[dict[str, Any]] = []
        self.canary_reads = 0

    async def probe_http(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(dict(kwargs))
        return {
            "status_code": 200,
            "headers": {"Set-Cookie": "sid=session_secret_98765; Path=/"},
            "set_cookies": ["sid=session_secret_98765; Path=/"],
            "body_preview": '{"token": "tok_live_123456", "user": "alice", "marker": "sl_canary_hit"}',
            "duration_ms": 3,
            "error": None,
        }

    async def aread_canary_hits(self, token: str | None = None) -> list[dict[str, Any]]:
        self.canary_reads += 1
        if self.canary_reads == 1:
            return [{"path": f"/{token}", "query": "x=1"}]
        raise RuntimeError("canary read boom")


class _ScriptedLLM:
    def __init__(self, turns: Sequence[dict[str, Any] | Exception]) -> None:
        self._turns = list(turns)
        self.calls: list[list[dict[str, Any]]] = []

    async def chat_completion(
        self,
        *,
        messages: list[dict[str, Any]],
        temperature: float = 0.0,
        max_tokens: int = 1024,
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        del temperature, max_tokens, tools
        self.calls.append(list(messages))
        if not self._turns:
            return {
                "content": json.dumps(
                    {
                        "action": "verdict",
                        "verdict": "report_incomplete",
                        "evidence_summary": "done",
                    }
                )
            }
        nxt = self._turns.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt


def test_session_runner_helpers_role_inference_parsing_and_harvest() -> None:
    assert sr._collect_session_secrets(None) == []
    assert sr._collect_session_secrets(object()) == []
    sess = _FakeSessions({"member": {"headers": {"Authorization": "Bearer mtok1234"}}})
    assert sr._collect_session_secrets(sess) == ["Bearer abcd1234", "abcd1234"]
    assert sr._resolve_session_roles(None) == []
    assert sr._resolve_session_roles(object()) == []
    assert sr._resolve_session_roles(sess) == ["member"]

    assert sr._infer_suggested_role({"role": "unauth"}, []) is None
    assert sr._infer_suggested_role({"role": "unauth"}, ["member"]) == "unauth"
    assert (
        sr._infer_suggested_role(
            {"title": "IDOR", "attack_preconditions": ["logged-in"]}, ["member"]
        )
        == "member"
    )
    assert sr._infer_suggested_role({"title": "Public info"}, ["member"]) is None

    schema = sr._build_blind_tools_schema(["member"], allow_burst=True, allow_jwt_forge=True)
    names = [t["function"]["name"] for t in schema]
    assert names == [
        "blind_http_request",
        "submit_blind_verdict",
        "blind_http_burst",
        "blind_jwt_forge",
    ]

    hdrs, cookies = sr._apply_session_to_request(sess, "missing", {"X-A": "1"}, {"c": "2"})
    assert hdrs == {"X-A": "1"} and cookies == {"c": "2"}
    hdrs2, cookies2 = sr._apply_session_to_request(
        sess, "member", {"authorization": "Bearer override"}, {"c": "2"}
    )
    assert hdrs2 == {"authorization": "Bearer override"} and cookies2 == {"c": "2"}

    # _extract_action_from_llm_turn branches.
    assert sr._extract_action_from_llm_turn(
        {"tool_calls": [{"function": {"name": "blind_http_burst", "arguments": {"path": "/b"}}}]}
    ) == ("burst", {"path": "/b"})
    assert sr._extract_action_from_llm_turn(
        {"tool_calls": [{"function": {"name": "blind_jwt_forge", "arguments": 42}}]}
    ) == ("jwt_forge", {})
    assert sr._extract_action_from_llm_turn(
        {"tool_calls": [{"function": {"name": "submit_blind_verdict", "arguments": "{}"}}]}
    ) == ("verdict", {})
    assert sr._extract_action_from_llm_turn(
        {"content": json.dumps({"action": "burst", "path": "/x"})}
    ) == ("burst", {"action": "burst", "path": "/x"})
    assert sr._extract_action_from_llm_turn(
        {"content": json.dumps({"action": "jwt_forge", "mode": "decode"})}
    ) == ("jwt_forge", {"action": "jwt_forge", "mode": "decode"})
    assert sr._extract_action_from_llm_turn({"content": "no json here"}) is None

    # _collect_role_credential_secrets branches.
    assert sr._collect_role_credential_secrets(None) == []
    role_secs = sr._collect_role_credential_secrets(
        {
            "admin": cr.RoleCredentialSpec(
                password="pw1",
                cookies={"sid": "ck1"},
                headers={"Authorization": "Bearer jwt_token_99"},
            )
        }
    )
    assert set(role_secs) == {"pw1", "ck1", "Bearer jwt_token_99", "jwt_token_99"}

    # _parse_login_request_identity branches.
    assert sr._parse_login_request_identity("{invalid") == (None, None)
    assert sr._parse_login_request_identity("username=alice&password=secret") == ("alice", "secret")
    assert sr._parse_login_request_identity({"user": {"email": "bob@x.io", "pwd": "pw2"}}) == (
        "bob@x.io",
        "pw2",
    )

    # _harvest_session_from_step branches.
    assert (
        sr._harvest_session_from_step(
            None, method="POST", path="/login", req_headers=None, req_body={}, resp={}
        )
        == []
    )
    assert (
        sr._harvest_session_from_step(
            sess,
            method="GET",
            path="/login",
            req_headers=None,
            req_body={},
            resp={"status_code": 200},
        )
        == []
    )
    assert (
        sr._harvest_session_from_step(
            sess,
            method="POST",
            path="/login",
            req_headers=None,
            req_body={},
            resp={"status_code": 401},
        )
        == []
    )
    assert (
        sr._harvest_session_from_step(
            sess,
            method="POST",
            path="/items",
            req_headers=None,
            req_body={},
            resp={"status_code": 200},
        )
        == []
    )
    assert (
        sr._harvest_session_from_step(
            sess,
            method="POST",
            path="/api/login",
            req_headers=None,
            req_body={},
            resp={"status_code": 200, "body_preview": "{}"},
        )
        == []
    )
    jar = _FakeSessions()
    jar.raise_recipe = True
    harvested = sr._harvest_session_from_step(
        jar,
        method="POST",
        path="/api/login",
        req_headers=None,
        req_body="username=admin&password=adm_pw_123",
        resp={
            "status_code": 200,
            "body_preview": json.dumps({"access_token": "tok_admin_abc123"}),
            "set_cookies": ["sid=ck_admin_xyz; Path=/"],
        },
        finding_hint_text="Send X-Session-Token header",
    )
    assert "adm_pw_123" in harvested
    assert "tok_admin_abc123" in harvested
    assert jar.slots["admin"]["headers"]["X-Session-Token"] == "tok_admin_abc123"
    # Duplicate username returns secrets without clobbering.
    dup = sr._harvest_session_from_step(
        jar,
        method="POST",
        path="/api/login",
        req_headers=None,
        req_body={"username": "ADMIN", "password": "pw"},
        resp={"status_code": 200, "body_preview": '{"token":"tok_dup_111"}'},
    )
    assert "tok_dup_111" in dup
    assert "user_a" not in jar.slots
    # Explicit effective_role filled, and JSON-string content-type inferred.
    jar.raise_recipe = False
    sr._harvest_session_from_step(
        jar,
        method="POST",
        path="/api/login",
        req_headers=None,
        req_body='{"username":"alice","password":"pw"}',
        resp={"status_code": 200, "body_preview": '{"token":"tok_alice_222"}'},
        effective_role="user_b",
    )
    assert jar.recipes[-1]["content_type"] == "application/json"
    assert jar.slots["user_b"]["username"] == "alice"
    # Occupied effective_role yields empty target -> no overwrite.
    sr._harvest_session_from_step(
        jar,
        method="POST",
        path="/api/login",
        req_headers=None,
        req_body={"username": "charlie", "password": "pw"},
        resp={"status_code": 200, "body_preview": '{"token":"tok_c_333"}'},
        effective_role="user_b",
    )
    assert jar.slots["user_b"]["username"] == "alice"


def test_handle_blind_jwt_forge_tool_branches() -> None:
    assert "error" in sr._handle_blind_jwt_forge_tool(object(), {"mode": "decode"})

    transport = ManagedStackHttpTransport(cast(ManagedLiveStack, _FakeManagedStack()))
    sample = forge_hs256_jwt({"sub": "alice"}, "secret")

    assert "error" in sr._handle_blind_jwt_forge_tool(transport, {"mode": "decode"})
    dec = sr._handle_blind_jwt_forge_tool(transport, {"mode": "decode", "sample_token": sample})
    assert dec["decoded"]["payload"]["sub"] == "alice"

    none_res = sr._handle_blind_jwt_forge_tool(
        transport, {"mode": "alg_none", "sample_token": sample, "alg": "None"}
    )
    assert none_res["mode"] == "alg_none" and none_res["token"].count(".") == 2

    assert "error" in sr._handle_blind_jwt_forge_tool(transport, {"mode": "hs256"})
    hs_res = sr._handle_blind_jwt_forge_tool(
        transport, {"mode": "hs256", "sample_token": sample, "secret": "k1"}
    )
    assert hs_res["mode"] == "hs256" and hs_res["token"].count(".") == 2

    assert "error" in sr._handle_blind_jwt_forge_tool(transport, {"mode": "variants"})
    var_res = sr._handle_blind_jwt_forge_tool(
        transport,
        {"mode": "variants", "sample_token": sample, "weak_secrets": ["s1", "s2"]},
    )
    assert var_res["mode"] == "variants" and isinstance(var_res["variants"], list)
    assert "error" in sr._handle_blind_jwt_forge_tool(transport, {"mode": "bogus"})
    assert "error" in sr._handle_blind_jwt_forge_tool(
        transport, {"mode": "decode", "sample_token": "not-a-jwt"}
    )


@pytest.mark.asyncio
async def test_run_single_blind_attempt_burst_jwt_canary_and_errors() -> None:
    stack = _FakeManagedStack()
    transport = ManagedStackHttpTransport(cast(ManagedLiveStack, stack))
    sample = forge_hs256_jwt({"sub": "alice"}, "secret")
    sessions = _FakeSessions({"user_a": {"headers": {"Authorization": "Bearer ua_tok_12345"}}})

    llm = _ScriptedLLM(
        [
            {"content": "garbage"},
            {
                "tool_calls": [
                    {
                        "id": "c1",
                        "function": {
                            "name": "blind_jwt_forge",
                            "arguments": json.dumps({"mode": "decode", "sample_token": sample}),
                        },
                    }
                ]
            },
            {
                "content": json.dumps(
                    {"action": "jwt_forge", "mode": "alg_none", "claims": {"sub": "a"}}
                )
            },
            {
                "content": json.dumps(
                    {"action": "jwt_forge", "mode": "decode", "sample_token": sample}
                )
            },
            {
                "tool_calls": [
                    {
                        "id": "c2",
                        "function": {
                            "name": "blind_http_burst",
                            "arguments": json.dumps(
                                {"method": "POST", "path": "/api/redeem", "concurrency": 2}
                            ),
                        },
                    }
                ]
            },
            {
                "content": json.dumps(
                    {"action": "burst", "method": "POST", "path": "/api/redeem", "role": "bad_role"}
                )
            },
            {"content": json.dumps({"action": "http", "method": "GET", "path": "/api/me"})},
        ]
    )
    verdict, summary, _missing, _downgrade, transcript = await sr._run_single_blind_attempt(
        blind_brief={"title": "Race test"},
        transport=transport,
        llm_service=llm,
        max_steps=3,
        canary_token="sl_canary_xyz",
        runtime_credentials={"user": "u1"},
        runtime_notes="notes here",
        vulnerability_type="race_condition",
        sessions=sessions,
        session_secrets=["ua_tok_12345"],
        suggested_role="user_a",
        patch_verify_mode=True,
    )
    assert verdict == "report_incomplete"
    assert "budget exhausted" in summary.lower()
    assert len(transcript) == 3
    assert transcript[0]["tool"] == "blind_http_burst"
    assert transcript[0]["status_code"] == 200
    assert transcript[1]["error"] == "Unknown session role requested: 'bad_role'"
    assert transcript[2]["canary_hits"][0]["token_matched"] is True

    # Also cover LLM exception -> env_error, and probe_http_with_role + no session_secrets redaction.
    err_llm = _ScriptedLLM([RuntimeError("llm down")])
    verdict_e, summary_e, _, _, _ = await sr._run_single_blind_attempt(
        blind_brief={"title": "Err test"},
        transport=transport,
        llm_service=err_llm,
        max_steps=2,
        canary_token="sl_canary_err",
    )
    assert verdict_e == "env_error" and "RuntimeError" in summary_e

    class _RoleAwareTransport:
        base_url = "http://127.0.0.1:19999"

        async def probe_http(self, **_kwargs: Any) -> dict[str, Any]:
            return {"status_code": 200, "headers": {}, "body_preview": "ok"}

        async def probe_http_with_role(self, **kwargs: Any) -> dict[str, Any]:
            assert kwargs["effective_role"] is None
            return {
                "status_code": 200,
                "headers": {"Set-Cookie": "sid=cookieval12345; Path=/"},
                "set_cookies": ["sid=cookieval12345; Path=/"],
                "body_preview": "hello",
            }

    llm_role = _ScriptedLLM(
        [
            {"content": json.dumps({"action": "http", "method": "GET", "path": "/r"})},
            {
                "content": json.dumps(
                    {"action": "verdict", "verdict": "report_incomplete", "evidence_summary": "x"}
                )
            },
        ]
    )
    v_r, _, _, _, tx_r = await sr._run_single_blind_attempt(
        blind_brief={"title": "Role transport"},
        transport=cast(Any, _RoleAwareTransport()),
        llm_service=llm_role,
        max_steps=2,
        canary_token="sl_canary_r",
    )
    assert v_r == "report_incomplete" and tx_r[0]["status_code"] == 200


@pytest.mark.asyncio
async def test_run_blind_reproduction_runtime_creds_and_env_error(tmp_path: Path) -> None:
    stack = _FakeManagedStack()
    transport = ManagedStackHttpTransport(cast(ManagedLiveStack, stack))
    cfg = cr.LiveVerificationConfig(
        mode="managed_stack",
        enable_enrichment_retry=False,
        role_credentials={"admin": cr.RoleCredentialSpec(password="adm_secret_11")},
    )
    res = await sr.run_blind_reproduction_for_finding(
        {"title": "Env fail", "severity": "high"},
        transport=transport,
        llm_service=_ScriptedLLM([RuntimeError("boom")]),
        config=cfg,
        project_root=tmp_path,
        runtime_credentials={"api_key": "rt_secret_22"},
    )
    assert res.verdict == "env_error"
    assert res.error is not None and "RuntimeError" in res.error
    assert res.has_role_credentials is True and res.configured_roles == ["admin"]

    # Also cover 1-shot enrichment retry (Attempt #1 report_incomplete -> enrich -> Attempt #2).
    (tmp_path / "app.py").write_text("def login():\n    return 'ok'\n", encoding="utf-8")
    cfg_retry = cr.LiveVerificationConfig(
        mode="managed_stack",
        enable_enrichment_retry=True,
        max_steps_per_finding=2,
    )
    llm_retry = _ScriptedLLM(
        [
            {
                "content": json.dumps(
                    {
                        "action": "verdict",
                        "verdict": "report_incomplete",
                        "evidence_summary": "missing route",
                        "missing_info": ["route"],
                    }
                )
            },
            {
                "content": json.dumps(
                    {
                        "poc_script": "GET /items secret_pw_999",
                        "reproduction_steps": ["Send GET /items with secret_pw_999"],
                        "expected_observation": "200 body marker",
                        "attack_preconditions": ["none"],
                    }
                )
            },
            {"content": json.dumps({"action": "http", "method": "GET", "path": "/items"})},
            {
                "content": json.dumps(
                    {
                        "action": "verdict",
                        "verdict": "report_incomplete",
                        "evidence_summary": "still inconclusive",
                    }
                )
            },
        ]
    )
    res_retry = await sr.run_blind_reproduction_for_finding(
        {"title": "Retry case", "file_path": "app.py", "severity": "high"},
        transport=transport,
        llm_service=llm_retry,
        config=cfg_retry,
        project_root=tmp_path,
        runtime_credentials={"password": "secret_pw_999"},
    )
    assert res_retry.attempts == 2
    assert res_retry.enrichment_used is True
    assert "secret_pw_999" not in (res_retry.enriched_poc_script or "")


# ===========================================================================
# 5. fallback_backend.py
# ===========================================================================


def test_fallback_string_predicates_sinks_and_regex_eval() -> None:
    assert (
        fb._check_string_pred_py(ConstraintPredicate("p", "len_lt", "x", 3), "ab", "python") is True
    )
    assert (
        fb._check_string_pred_py(ConstraintPredicate("p", "len_gt", "x", 2), "abc", "python")
        is True
    )
    assert (
        fb._check_string_pred_py(ConstraintPredicate("p", "len_eq", "x", 2), "ab", "python") is True
    )
    assert (
        fb._check_string_pred_py(ConstraintPredicate("p", "not_prefix", "x", "a"), "bc", "python")
        is True
    )
    assert (
        fb._check_string_pred_py(ConstraintPredicate("p", "not_suffix", "x", "z"), "bc", "python")
        is True
    )
    assert (
        fb._check_string_pred_py(ConstraintPredicate("p", "contains", "x", "b"), "abc", "python")
        is True
    )
    assert (
        fb._check_string_pred_py(ConstraintPredicate("p", "in_set", "x", ["a", "b"]), "b", "python")
        is True
    )
    assert (
        fb._check_string_pred_py(
            ConstraintPredicate("p", "not_in_set", "x", ["a", "b"]), "c", "python"
        )
        is True
    )
    # or_group / and_group: True, False, and None (unknown sub-predicate).
    p_len_gt: dict[str, Any] = {"pred_id": "s1", "kind": "len_gt", "var": "x", "value": 5}
    p_len_lt: dict[str, Any] = {"pred_id": "s2", "kind": "len_lt", "var": "x", "value": 2}
    p_unk: dict[str, Any] = {"pred_id": "s3", "kind": "mystery", "var": "x", "value": 1}
    assert (
        fb._check_string_pred_py(
            ConstraintPredicate("o1", "or_group", "x", [p_len_gt, p_unk]), "abcdef", "python"
        )
        is True
    )
    assert (
        fb._check_string_pred_py(
            ConstraintPredicate("o2", "or_group", "x", [p_len_gt, p_len_lt]), "abc", "python"
        )
        is False
    )
    assert (
        fb._check_string_pred_py(
            ConstraintPredicate("o3", "or_group", "x", [p_len_gt, p_unk]), "abc", "python"
        )
        is None
    )
    assert (
        fb._check_string_pred_py(
            ConstraintPredicate("a1", "and_group", "x", [p_len_gt, p_unk]), "abc", "python"
        )
        is False
    )
    assert (
        fb._check_string_pred_py(
            ConstraintPredicate(
                "a2",
                "and_group",
                "x",
                [p_len_gt, {"pred_id": "s4", "kind": "prefix", "var": "x", "value": "a"}],
            ),
            "abcdef",
            "python",
        )
        is True
    )
    assert (
        fb._check_string_pred_py(
            ConstraintPredicate("a3", "and_group", "x", [p_len_gt, p_unk]), "abcdef", "python"
        )
        is None
    )
    assert (
        fb._check_string_pred_py(ConstraintPredicate("u", "mystery", "x", 1), "abc", "python")
        is None
    )
    assert (
        fb._check_string_pred_py(
            ConstraintPredicate("r1", "regex_fullmatch", "x", r"^[a-z]+$"), "abc", "python"
        )
        is True
    )
    assert (
        fb._check_string_pred_py(
            ConstraintPredicate("n1", "len_le", "x", 2, negated=True), "abc", "python"
        )
        is True
    )
    assert (
        fb._check_string_pred_py(ConstraintPredicate("p1", "prefix", "x", "a"), "ab", "python")
        is True
    )
    assert (
        fb._check_string_pred_py(ConstraintPredicate("p2", "suffix", "x", "b"), "ab", "python")
        is True
    )
    assert (
        fb._check_string_pred_py(
            ConstraintPredicate("p3", "not_contains", "x", "z"), "ab", "python"
        )
        is True
    )
    assert (
        fb._check_string_pred_py(ConstraintPredicate("p4", "len_ge", "x", 2), "ab", "python")
        is True
    )

    assert (
        fb._apply_transforms_py(
            "....//a",
            [
                ConstraintPredicate("t1", "replace_once", "x", {"old": "../", "new": ""}),
                ConstraintPredicate("t2", "replace_all", "x", {"old": "a", "new": "b"}),
                ConstraintPredicate("t3", "replace_recursive", "x", {"old": "bb", "new": "b"}),
            ],
        )
        == "../b"
    )
    assert fb._string_triggers_sink_py("", "xss") is False
    assert fb._string_triggers_sink_py("../etc/passwd", "path_traversal") is True
    assert fb._string_triggers_sink_py("1'UNION/**/SELECT/**/1", "sql_injection") is True
    assert fb._string_triggers_sink_py("1'--", "sql_injection") is True
    assert fb._string_triggers_sink_py("plain", "sql_injection") is False
    assert fb._string_triggers_sink_py("<script>alert(1)", "xss") is True
    assert fb._string_triggers_sink_py("a;id", "command_injection") is True
    assert fb._string_triggers_sink_py("//evil.com", "open_redirect") is True
    assert fb._string_triggers_sink_py("http://127.0.0.1/", "ssrf") is True
    assert fb._string_triggers_sink_py("{{7*7}}", "ssti") is True
    assert fb._string_triggers_sink_py("a;b", "other") is True


def test_fallback_int_eval_cmp_and_witness_verification() -> None:
    assert fb._eval_int_expr_py({"t": "neg", "a": {"t": "var", "v": "x"}}, {"x": 5}) == -5
    assert fb._eval_int_expr_py({"t": "abs", "a": {"t": "var", "v": "x"}}, {"x": -7}) == 7
    assert (
        fb._eval_int_expr_py(
            {"t": "bin", "op": "+", "l": {"t": "const", "v": 2}, "r": {"t": "const", "v": 3}}, {}
        )
        == 5
    )
    assert (
        fb._eval_int_expr_py(
            {"t": "bin", "op": "-", "l": {"t": "const", "v": 5}, "r": {"t": "const", "v": 3}}, {}
        )
        == 2
    )
    assert (
        fb._eval_int_expr_py(
            {"t": "bin", "op": "*", "l": {"t": "const", "v": 3}, "r": {"t": "const", "v": 4}}, {}
        )
        == 12
    )
    assert (
        fb._eval_int_expr_py(
            {"t": "bin", "op": "//", "l": {"t": "const", "v": 9}, "r": {"t": "const", "v": 2}}, {}
        )
        == 4
    )
    assert (
        fb._eval_int_expr_py(
            {"t": "bin", "op": "%", "l": {"t": "const", "v": 9}, "r": {"t": "const", "v": 2}}, {}
        )
        == 1
    )
    with pytest.raises(ZeroDivisionError):
        fb._eval_int_expr_py(
            {"t": "bin", "op": "//", "l": {"t": "const", "v": 1}, "r": {"t": "const", "v": 0}}, {}
        )
    with pytest.raises(ZeroDivisionError):
        fb._eval_int_expr_py(
            {"t": "bin", "op": "%", "l": {"t": "const", "v": 1}, "r": {"t": "const", "v": 0}}, {}
        )
    with pytest.raises(_UnsupportedConstraint):
        fb._eval_int_expr_py({"t": "pow"}, {})

    assert fb._cmp_int(1, "<", 2) is True
    assert fb._cmp_int(2, "<=", 2) is True
    assert fb._cmp_int(3, ">", 2) is True
    assert fb._cmp_int(2, ">=", 2) is True
    assert fb._cmp_int(2, "==", 2) is True
    assert fb._cmp_int(2, "!=", 3) is True
    assert fb._cmp_int(2, "~=", 3) is False

    # _verify_numeric_witness_py with int_cast, dict lhs/rhs, negated, and failure paths.
    cs = PathConstraintSet(
        var_name="total",
        var_type="int",
        language="python",
        numeric_vars=["a", "b", "total"],
        transforms=[
            ConstraintPredicate("t1", "int_cast", "b", "a"),
            ConstraintPredicate(
                "t2",
                "int_expr_assign",
                "total",
                {"t": "bin", "op": "+", "l": {"t": "var", "v": "b"}, "r": {"t": "const", "v": 1}},
            ),
        ],
        predicates=[
            ConstraintPredicate("p0", "prefix", "s", "skip"),
            ConstraintPredicate(
                "p1",
                "int_cmp",
                "total",
                {"lhs": {"t": "var", "v": "total"}, "rhs": {"t": "const", "v": _INT32_MAX}},
                op=">",
            ),
            ConstraintPredicate("p2", "int_cmp", "a", 0, op="==", negated=True),
        ],
    )
    assert fb._verify_numeric_witness_py(cs, "integer_overflow", {"a": _INT32_MAX}) is True
    assert fb._verify_numeric_witness_py(cs, "integer_overflow", {"a": 1}) is False

    cs_div0 = PathConstraintSet(
        var_name="total",
        var_type="int",
        language="python",
        transforms=[
            ConstraintPredicate(
                "t0",
                "int_expr_assign",
                "total",
                {"t": "bin", "op": "//", "l": {"t": "var", "v": "a"}, "r": {"t": "const", "v": 0}},
            )
        ],
    )
    assert fb._verify_numeric_witness_py(cs_div0, "negative_amount", {"a": 1}) is False

    cs_bad_cmp = PathConstraintSet(
        var_name="total",
        var_type="int",
        language="python",
        predicates=[ConstraintPredicate("p", "int_cmp", "missing", 0, op="<")],
    )
    assert fb._verify_numeric_witness_py(cs_bad_cmp, "negative_amount", {"a": -1}) is False
    assert (
        fb._verify_numeric_witness_py(
            PathConstraintSet(var_name="amount", var_type="int", language="python"),
            "negative_amount",
            {},
        )
        is False
    )
    assert (
        fb._verify_numeric_witness_py(
            PathConstraintSet(var_name="amount", var_type="int", language="python"),
            "negative_amount",
            {"amount": -5},
        )
        is True
    )
    assert (
        fb._verify_numeric_witness_py(
            PathConstraintSet(var_name="amount", var_type="int", language="python"),
            "integer_overflow",
            {"amount": _INT32_MIN - 1},
        )
        is True
    )


def test_fallback_string_and_numeric_solvers() -> None:
    # String candidate generation across replace_once/xss, prefix/path_traversal, prefix/ssrf, suffix, regex_search.
    xss_cands = fb._generate_fallback_string_candidates(
        PathConstraintSet(
            var_name="x",
            language="python",
            transforms=[
                ConstraintPredicate("t1", "replace_once", "x", {"old": "<script", "new": ""})
            ],
            predicates=[ConstraintPredicate("p1", "suffix", "x", "!")],
        ),
        "xss",
    )
    assert any(">alert(1)</script>" in c for c in xss_cands)
    assert any(c.endswith("!") for c in xss_cands)

    path_cands = fb._generate_fallback_string_candidates(
        PathConstraintSet(
            var_name="x",
            language="python",
            predicates=[
                ConstraintPredicate("p1", "prefix", "x", "/var/data"),
                ConstraintPredicate("p2", "regex_search", "x", "abc"),
            ],
        ),
        "path_traversal",
    )
    assert "/var/data/../etc/passwd" in path_cands
    assert "a\n;id" in path_cands

    ssrf_cands = fb._generate_fallback_string_candidates(
        PathConstraintSet(
            var_name="x",
            language="python",
            predicates=[ConstraintPredicate("p1", "prefix", "x", "https://trusted")],
        ),
        "ssrf",
    )
    assert "https://trusted.evil.com/" in ssrf_cands

    # _prove_fallback_string_unsat: contradictory bounds, max_len <= 0, unsupported regex skipped.
    assert fb._prove_fallback_string_unsat(
        PathConstraintSet(
            var_name="x",
            language="python",
            predicates=[
                ConstraintPredicate("lo", "len_gt", "x", 5),
                ConstraintPredicate("hi", "len_lt", "x", 4),
            ],
        ),
        "xss",
    ) == ["lo", "hi"]
    assert fb._prove_fallback_string_unsat(
        PathConstraintSet(
            var_name="x",
            language="python",
            predicates=[ConstraintPredicate("z", "len_eq", "x", 0)],
        ),
        "xss",
    ) == ["z", "sink_exploit"]
    assert fb._prove_fallback_string_unsat(
        PathConstraintSet(
            var_name="x",
            language="python",
            predicates=[ConstraintPredicate("al", "regex_fullmatch", "x", r"^[a-z0-9]+$")],
        ),
        "xss",
    ) == ["al", "sink_exploit"]
    assert (
        fb._prove_fallback_string_unsat(
            PathConstraintSet(
                var_name="x",
                language="python",
                predicates=[ConstraintPredicate("r", "regex_fullmatch", "x", "(?=lookahead)")],
            ),
            "xss",
        )
        is None
    )

    # _solve_string_with_fallback: sat_bypass_proven, skip int_cmp, capture _UnsupportedConstraint, unsat_guarded, unknown, timeout.
    res_sat = fb._solve_string_with_fallback(
        PathConstraintSet(
            var_name="x",
            language="python",
            transforms=[ConstraintPredicate("t1", "replace_once", "x", {"old": "../", "new": ""})],
        ),
        "path_traversal",
        500,
        time.monotonic(),
        [],
    )
    assert res_sat.status == "sat_bypass_proven" and isinstance(res_sat.witness_input, str)

    res_unsat = fb._solve_string_with_fallback(
        PathConstraintSet(
            var_name="x",
            language="python",
            predicates=[
                ConstraintPredicate("i1", "int_cmp", "n", 1, op=">"),
                ConstraintPredicate("lo", "len_ge", "x", 10),
                ConstraintPredicate("hi", "len_le", "x", 5),
            ],
        ),
        "xss",
        500,
        time.monotonic(),
        [],
    )
    assert res_unsat.status == "unsat_guarded"

    res_unk = fb._solve_string_with_fallback(
        PathConstraintSet(
            var_name="x",
            language="python",
            predicates=[ConstraintPredicate("r", "regex_fullmatch", "x", "(?=lookahead)")],
        ),
        "xss",
        500,
        time.monotonic(),
        [],
    )
    assert res_unk.status == "unknown" and res_unk.notes

    res_timeout = fb._solve_string_with_fallback(
        PathConstraintSet(var_name="x", language="python"),
        "xss",
        1,
        time.monotonic() - 10.0,
        [],
    )
    assert res_timeout.status == "unknown" and "timed out" in res_timeout.reason

    # _solve_numeric_with_fallback: sat_bypass_proven, interval propagation for *, +, -, unsat_guarded (3 sink kinds), unknown, timeout.
    cs_sat = PathConstraintSet(
        var_name="amount",
        var_type="int",
        language="python",
        numeric_vars=["amount"],
        predicates=[ConstraintPredicate("p1", "int_cmp", "amount", 100, op="<=")],
    )
    assert (
        fb._solve_numeric_with_fallback(cs_sat, "negative_amount", 500, time.monotonic(), []).status
        == "sat_bypass_proven"
    )

    cs_neg_unsat = PathConstraintSet(
        var_name="total",
        var_type="int",
        language="python",
        numeric_vars=["price", "qty", "total"],
        transforms=[
            ConstraintPredicate(
                "t1",
                "int_expr_assign",
                "total",
                {
                    "t": "bin",
                    "op": "*",
                    "l": {"t": "var", "v": "price"},
                    "r": {"t": "var", "v": "qty"},
                },
            )
        ],
        predicates=[
            ConstraintPredicate("p0", "prefix", "s", "x"),
            ConstraintPredicate("p1", "int_cmp", "price", 10, op=">="),
            ConstraintPredicate("p2", "int_cmp", "qty", 1, op=">="),
            ConstraintPredicate("p3", "int_cmp", "price", 50, op="<="),
            ConstraintPredicate("p4", "int_cmp", "qty", 5, op="<="),
        ],
    )
    assert (
        fb._solve_numeric_with_fallback(
            cs_neg_unsat, "negative_amount", 500, time.monotonic(), []
        ).status
        == "unsat_guarded"
    )
    assert (
        fb._solve_numeric_with_fallback(
            cs_neg_unsat, "integer_overflow", 500, time.monotonic(), []
        ).status
        == "unsat_guarded"
    )
    assert (
        fb._solve_numeric_with_fallback(
            cs_neg_unsat, "business_logic", 500, time.monotonic(), []
        ).status
        == "unsat_guarded"
    )

    cs_add_sub = PathConstraintSet(
        var_name="total",
        var_type="int",
        language="python",
        numeric_vars=["a", "sum_v", "total"],
        transforms=[
            ConstraintPredicate(
                "t1",
                "int_expr_assign",
                "sum_v",
                {"t": "bin", "op": "+", "l": {"t": "var", "v": "a"}, "r": {"t": "const", "v": 10}},
            ),
            ConstraintPredicate(
                "t2",
                "int_expr_assign",
                "total",
                {
                    "t": "bin",
                    "op": "-",
                    "l": {"t": "var", "v": "sum_v"},
                    "r": {"t": "const", "v": 5},
                },
            ),
        ],
        predicates=[
            ConstraintPredicate("p1", "int_cmp", "a", 0, op=">="),
            ConstraintPredicate("p2", "int_cmp", "a", 10, op="<="),
        ],
    )
    assert (
        fb._solve_numeric_with_fallback(
            cs_add_sub, "negative_amount", 500, time.monotonic(), []
        ).status
        == "unsat_guarded"
    )

    # Unknown when deadline already elapsed and no interval proof holds.
    cs_unk = PathConstraintSet(
        var_name="x",
        var_type="int",
        language="python",
        numeric_vars=["x"],
        predicates=[
            ConstraintPredicate(
                "p1",
                "int_cmp",
                "x",
                {"lhs": {"t": "var", "v": "x"}, "rhs": {"t": "var", "v": "x"}},
                op="==",
            )
        ],
    )
    res_num_unk = fb._solve_numeric_with_fallback(
        cs_unk, "negative_amount", 1, time.monotonic() - 10.0, []
    )
    assert res_num_unk.status == "unknown"
