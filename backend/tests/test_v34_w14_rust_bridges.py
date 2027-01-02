"""Comprehensive tests for Rust enterprise call-graph bridges (Wave 14 w14-cc-3)."""

from __future__ import annotations

import ast
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.services.audit_engine.call_chain.graph_builder import CallSupergraph
from app.services.audit_engine.call_chain_bridges import rust_bridges
from app.services.audit_engine.call_chain_bridges.rust_bridges import apply_rust_bridges
from app.services.audit_engine.intelligence import CodeIndex

_MODULE_PATH = (
    Path(__file__).resolve().parent.parent
    / "app"
    / "services"
    / "audit_engine"
    / "call_chain_bridges"
    / "rust_bridges.py"
)


@dataclass
class _FakeSym:
    symbol_id: str
    name: str
    kind: str
    file_path: str
    line_start: int
    line_end: int
    language: str = "rust"
    parent_name: str = ""
    signature: str = ""
    decorators: list[str] = field(default_factory=list)
    is_declaration: bool = False
    is_entrypoint: bool = False


@dataclass
class _FakeEdge:
    src_id: str
    dst_id: str
    edge_kind: str
    line: int
    confidence: float = 0.88
    detail: str = ""


class _FakeRustGraph:
    """Minimal duck-typed graph satisfying ``_RustBridgeGraph`` (via ``_upgrade_or_add_edge``)."""

    def __init__(self) -> None:
        self.symbols: dict[str, _FakeSym] = {}
        self.by_file: dict[str, list[str]] = defaultdict(list)
        self._by_name: dict[str, list[str]] = defaultdict(list)
        self.classes_by_name: dict[str, list[str]] = defaultdict(list)
        self.methods_by_class: dict[str, dict[str, list[str]]] = defaultdict(
            lambda: defaultdict(list)
        )
        self.out_edges: dict[str, list[_FakeEdge]] = defaultdict(list)
        self._edges_by_pair: dict[tuple[str, str], list[_FakeEdge]] = defaultdict(list)
        self._di_field_types: dict[tuple[str, str], list[str]] = defaultdict(list)
        self._route_middleware: dict[str, list[str]] = defaultdict(list)
        self._max_impls_per_interface = 8

    def add_sym(
        self,
        rel: str,
        name: str,
        kind: str,
        line_start: int,
        line_end: int,
        *,
        parent_name: str = "",
        signature: str = "",
        decorators: list[str] | None = None,
        is_declaration: bool = False,
    ) -> str:
        sid = f"{rel}:{parent_name + '.' if parent_name else ''}{name}:{line_start}"
        sym = _FakeSym(
            symbol_id=sid,
            name=name,
            kind=kind,
            file_path=rel,
            line_start=line_start,
            line_end=line_end,
            parent_name=parent_name,
            signature=signature,
            decorators=list(decorators or ()),
            is_declaration=is_declaration,
        )
        self.symbols[sid] = sym
        self.by_file[rel].append(sid)
        self._by_name[name].append(sid)
        if kind in {"struct", "interface", "class"}:
            self.classes_by_name[name].append(sid)
        if kind == "method" and parent_name:
            for cid in self.classes_by_name.get(parent_name, ()):
                self.methods_by_class[cid][name].append(sid)
        return sid

    def _find_preferred_symbol(self, from_file: str, name: str) -> str | None:
        cands = self._by_name.get(name, ())
        for sid in cands:
            if self.symbols[sid].file_path == from_file:
                return sid
        return cands[0] if cands else None

    def _enclosing_symbol(self, file_path: str, line: int) -> _FakeSym | None:
        best: _FakeSym | None = None
        for sid in self.by_file.get(file_path, ()):
            s = self.symbols[sid]
            if s.kind in {"function", "method"} and s.line_start <= line <= s.line_end:
                if best is None or (s.line_end - s.line_start) < (best.line_end - best.line_start):
                    best = s
        return best

    def _resolve_type_ids(self, file_path: str, type_name: str, lang_family: str) -> list[str]:
        del file_path, lang_family
        return list(self.classes_by_name.get(type_name, ()))

    def _upgrade_or_add_edge(
        self,
        src_id: str,
        dst_id: str,
        edge_kind: str,
        line: int,
        confidence: float = 0.88,
        detail: str = "",
    ) -> bool:
        pair_edges = self._edges_by_pair[(src_id, dst_id)]
        for e in pair_edges:
            if e.edge_kind == edge_kind:
                return False
            if e.line == line and e.edge_kind == "direct":
                e.edge_kind = edge_kind
                e.confidence = max(e.confidence, confidence)
                e.detail = detail
                return True
        edge = _FakeEdge(src_id, dst_id, edge_kind, line, confidence, detail)
        self.out_edges[src_id].append(edge)
        pair_edges.append(edge)
        return True

    def edges_of(self, kind: str) -> set[tuple[str, str]]:
        return {
            (self.symbols[e.src_id].name, self.symbols[e.dst_id].name)
            for es in self.out_edges.values()
            for e in es
            if e.edge_kind == kind
        }


def _build_real_graph(
    tmp_path: Path, files: dict[str, str], *, pass_nodes: bool = False
) -> tuple[CallSupergraph, set[str], dict[str, set[tuple[str, str]]]]:
    for rel, content in files.items():
        full = tmp_path / rel
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_text(content, encoding="utf-8")
    idx = CodeIndex(tmp_path, db_path=tmp_path / ".code_index.db")
    idx.build()
    try:
        graph = CallSupergraph.from_code_index(idx)
    finally:
        idx.close()
    pre_eps = _entrypoints(graph)
    pre_edges = {
        k: _real_edges_by_owner(graph, k)
        for k in ("direct", "middleware", "async_task", "polymorphic_impl")
    }
    file_lines = {rel: content.splitlines() for rel, content in files.items()}
    if pass_nodes:
        syms_by_file: dict[str, list[Any]] = {
            rel: [graph.symbols[sid] for sid in graph.by_file.get(rel, ())] for rel in files
        }
    else:
        syms_by_file = {rel: list(graph.by_file.get(rel, ())) for rel in files}
    apply_rust_bridges(graph, file_lines=file_lines, syms_by_file=syms_by_file)
    return graph, pre_eps, pre_edges


def _real_edges(graph: CallSupergraph, kind: str) -> set[tuple[str, str]]:
    out: set[tuple[str, str]] = set()
    for es in graph.out_edges.values():
        for e in es:
            if e.edge_kind == kind:
                out.add((graph.symbols[e.src_id].name, graph.symbols[e.dst_id].name))
    return out


def _real_edges_by_owner(graph: CallSupergraph, kind: str) -> set[tuple[str, str]]:
    def _lbl(sid: str) -> str:
        s = graph.symbols[sid]
        return f"{s.parent_name}::{s.name}" if s.parent_name else s.name

    return {
        (_lbl(e.src_id), _lbl(e.dst_id))
        for es in graph.out_edges.values()
        for e in es
        if e.edge_kind == kind
    }


def _entrypoints(graph: CallSupergraph) -> set[str]:
    return {s.name for s in graph.symbols.values() if s.is_entrypoint}


def test_architecture_acyclic_imports_loc_and_zero_type_ignore() -> None:
    src = _MODULE_PATH.read_text(encoding="utf-8")
    lines = src.splitlines()
    assert len(lines) <= 600, f"rust_bridges.py exceeded 600 LOC ({len(lines)})"
    assert "# type: ignore" not in src
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert "call_chain" not in alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert "call_chain" not in node.module


def test_axum_router_nest_merge_layers_ordering_and_negative_controls(tmp_path: Path) -> None:
    files = {
        "src/handlers.rs": "\n".join(
            [
                "pub async fn create_item() {}",
                "pub async fn delete_item() {}",
                "pub async fn public_health() {}",
                "pub async fn admin_stats() {}",
                "pub async fn dead_handler() {}",
            ]
        ),
        "src/middleware.rs": "\n".join(
            [
                "pub async fn auth_mw() {}",
                "pub async fn rbac_mw() {}",
                "pub async fn per_route_mw() {}",
                "pub struct AuditLayer;",
                "impl AuditLayer {",
                "    pub fn new() -> Self { Self }",
                "    pub fn call(&self) {}",
                "}",
            ]
        ),
        "src/main.rs": "\n".join(
            [
                "use axum::{Router, routing::{get, post}, middleware::{from_fn, from_fn_with_state}};",
                "mod handlers;",
                "mod middleware;",
                "async fn list_items() {}",
                "fn admin_router() -> Router {",
                '    Router::new().route("/stats", get(handlers::admin_stats))',
                "}",
                "fn build_app() -> Router {",
                "    let app = Router::new()",
                '        .route("/items", get(list_items).post(handlers::create_item).layer(from_fn(middleware::per_route_mw)))',
                '        .nest("/v1", Router::new().route("/del", get(handlers::delete_item)))',
                "        .merge(admin_router())",
                "        .route_layer(from_fn(middleware::auth_mw))",
                "        .layer(from_fn_with_state(st, middleware::rbac_mw))",
                "        .layer(middleware::AuditLayer::new())",
                "        .layer(Extension(db))",
                "        .layer(State(app_state))",
                '        .route("/health", get(handlers::public_health));',
                '    // .route("/dead", get(handlers::dead_handler))',
                '    let _ = map.get("k");',
                '    let _raw = r#"Router::new().route("/raw", get(handlers::dead_handler))"#;',
                "    app",
                "}",
                "fn isolated_other_app() -> Router {",
                '    let app = Router::new().route("/other", get(handlers::public_health));',
                "    let app = app.layer(from_fn(middleware::per_route_mw));",
                "    app",
                "}",
            ]
        ),
    }
    graph, pre_eps, pre_edges = _build_real_graph(tmp_path, files, pass_nodes=True)
    eps = _entrypoints(graph)
    assert {"list_items", "create_item", "delete_item", "admin_stats", "public_health"} <= eps
    assert "dead_handler" not in (eps - pre_eps)

    direct = _real_edges(graph, "direct")
    assert ("build_app", "list_items") in direct
    assert ("build_app", "create_item") in direct
    assert ("build_app", "delete_item") in direct
    assert ("build_app", "admin_router") in direct
    assert ("build_app", "public_health") in direct
    assert ("build_app", "dead_handler") not in (
        _real_edges_by_owner(graph, "direct") - pre_edges["direct"]
    )

    mw = _real_edges(graph, "middleware")
    for handler in ("list_items", "create_item", "delete_item", "admin_stats"):
        assert (handler, "auth_mw") in mw
        assert (handler, "rbac_mw") in mw
        assert (handler, "call") in mw  # AuditLayer::new() -> AuditLayer::call
    assert ("list_items", "per_route_mw") in mw
    assert ("create_item", "per_route_mw") in mw
    # Strict Axum ordering: /health registered AFTER auth_mw/rbac_mw MUST NOT get them!
    assert ("public_health", "auth_mw") not in mw
    assert ("public_health", "rbac_mw") not in mw
    # Isolated second function using same local var name `app` attaches per_route_mw only there
    assert ("public_health", "per_route_mw") in mw
    assert ("delete_item", "per_route_mw") not in mw


def test_actix_web_attrs_services_routes_scope_isolation_and_configure(tmp_path: Path) -> None:
    files = {
        "src/main.rs": "\n".join(
            [
                "struct AuditMw;",
                "impl AuditMw { fn call(&self) {} }",
                "struct AdminGuard;",
                "impl AdminGuard { fn new_transform(&self) {} }",
                "struct AttrGuard;",
                "impl AttrGuard { fn call(&self) {} }",
                '#[get("/users")]',
                "async fn get_users() {}",
                '#[post("/users")]',
                "async fn create_user() {}",
                '#[put("/users/{id}")]',
                "async fn update_user() {}",
                '#[delete("/users/{id}")]',
                "async fn delete_user() {}",
                "#[actix_web::patch(",
                '    "/users/{id}",',
                '    wrap = "AttrGuard"',
                ")]",
                "async fn patch_user() {}",
                "async fn legacy_handler() {}",
                "async fn admin_panel() {}",
                "async fn cfg_handler() {}",
                "#[derive(Debug)]",
                "struct NotARoute;",
                '// #[get("/commented")]',
                "async fn commented_fn() {}",
                "fn configure_v2(cfg: &mut web::ServiceConfig) {",
                "    cfg.service(cfg_handler);",
                "}",
                "fn build_actix() {",
                "    let _app = App::new()",
                "        .service(get_users)",
                '        .route("/legacy", web::get().to(legacy_handler))',
                "        .service(",
                '            web::scope("/admin")',
                "                .wrap(AdminGuard)",
                "                .service(admin_panel)",
                "        )",
                "        .configure(configure_v2)",
                "        .wrap(AuditMw);",
                "}",
            ]
        )
    }
    graph, pre_eps, _ = _build_real_graph(tmp_path, files)
    eps = _entrypoints(graph)
    assert {
        "get_users",
        "create_user",
        "update_user",
        "delete_user",
        "patch_user",
        "legacy_handler",
        "admin_panel",
        "cfg_handler",
    } <= eps
    assert "commented_fn" not in (eps - pre_eps)

    mw = _real_edges_by_owner(graph, "middleware")
    # Order-independent App::wrap applies to outer services, routes, nested scopes, and configure()
    assert ("get_users", "AuditMw::call") in mw
    assert ("legacy_handler", "AuditMw::call") in mw
    assert ("admin_panel", "AuditMw::call") in mw
    assert ("cfg_handler", "AuditMw::call") in mw
    # Scope wrap applies to admin_panel, and DOES NOT leak outward to get_users / legacy_handler!
    assert ("admin_panel", "AdminGuard::new_transform") in mw
    assert ("get_users", "AdminGuard::new_transform") not in mw
    assert ("legacy_handler", "AdminGuard::new_transform") not in mw
    # Multi-line #[actix_web::patch(..., wrap = "AttrGuard")]
    assert ("patch_user", "AttrGuard::call") in mw


def test_rocket_attributes_routes_macro_and_negative_controls(tmp_path: Path) -> None:
    files = {
        "src/routes.rs": "\n".join(
            [
                '#[rocket::get("/ping")]',
                "pub fn ping() {}",
                "pub fn create_order() {}",
                "pub fn not_a_route() {}",
            ]
        ),
        "src/main.rs": "\n".join(
            [
                "mod routes;",
                '#[post("/submit")]',
                "fn submit() {}",
                "fn launch_rocket() {",
                '    let _ = rocket::build().mount("/api", routes![submit, routes::create_order]);',
                "    let _v = vec![routes::not_a_route];",
                "    // routes![routes::not_a_route]",
                "}",
            ]
        ),
    }
    graph, pre_eps, _ = _build_real_graph(tmp_path, files)
    eps = _entrypoints(graph)
    assert {"ping", "submit", "create_order"} <= eps
    assert "not_a_route" not in (eps - pre_eps)
    direct = _real_edges(graph, "direct")
    assert ("launch_rocket", "submit") in direct
    assert ("launch_rocket", "create_order") in direct
    assert ("launch_rocket", "not_a_route") not in direct


def test_tower_service_builder_inline_local_var_standalone_and_unused(tmp_path: Path) -> None:
    files = {
        "src/main.rs": "\n".join(
            [
                "async fn mw_one() {}",
                "async fn mw_two() {}",
                "async fn unused_mw() {}",
                "async fn inline_handler() {}",
                "async fn var_handler() {}",
                "async fn rpc_handler() {}",
                "async fn unrelated_handler() {}",
                "struct MySvc;",
                "impl MySvc { fn new() -> Self { Self } fn call(&self) {} }",
                "fn wire_tower() {",
                "    let _unused = ServiceBuilder::new().layer(from_fn(unused_mw));",
                "    let stack = ServiceBuilder::new().layer(from_fn(mw_one)).layer(from_fn(mw_two));",
                "    let _r1 = Router::new()",
                '        .route("/a", get(inline_handler))',
                "        .layer(ServiceBuilder::new().layer(from_fn(mw_one)).layer(from_fn(mw_two)));",
                "    let _r2 = Router::new()",
                '        .route("/b", get(var_handler))',
                "        .layer(stack);",
                "    let _s1 = ServiceBuilder::new().layer(from_fn(mw_one)).service_fn(rpc_handler);",
                "    let _s2 = ServiceBuilder::new().layer(from_fn(mw_two)).service(MySvc::new());",
                "}",
            ]
        )
    }
    graph, _, _ = _build_real_graph(tmp_path, files)
    mw = _real_edges(graph, "middleware")
    assert ("inline_handler", "mw_one") in mw
    assert ("inline_handler", "mw_two") in mw
    assert ("var_handler", "mw_one") in mw
    assert ("var_handler", "mw_two") in mw
    assert ("rpc_handler", "mw_one") in mw
    assert ("call", "mw_two") in mw
    # Negative controls: unused ServiceBuilder does NOT attach anywhere
    assert all(dst != "unused_mw" for _, dst in mw)
    assert all(src != "unrelated_handler" for src, _ in mw)


def test_tokio_spawn_and_spawn_blocking_positive_and_negative_controls(tmp_path: Path) -> None:
    files = {
        "src/async_jobs.rs": "\n".join(
            [
                "use tokio::spawn;",
                "async fn send_email() {}",
                "async fn write_audit() {}",
                "async fn deferred_job() {}",
                "fn heavy_hash() {}",
                "fn blocking_direct() {}",
                "async fn dead_job() {}",
                "async fn handle_request() {",
                "    tokio::spawn(send_email());",
                "    tokio::spawn(async move {",
                "        write_audit().await;",
                "    });",
                "    tokio::task::spawn_blocking(move || {",
                "        heavy_hash();",
                "    });",
                "    tokio::spawn_blocking(blocking_direct);",
                "    let fut = deferred_job();",
                "    spawn(fut);",
                "    let exec = tokio::runtime::Handle::current();",
                "    exec.spawn(send_email());",
                "    // tokio::spawn(dead_job());",
                '    let _ = std::process::Command::new("sh").spawn();',
                '    let mut cmd = std::process::Command::new("ls");',
                "    let _ = cmd.spawn();",
                "}",
            ]
        ),
        "src/no_tokio.rs": "\n".join(
            [
                "fn orphan_worker() {}",
                "fn non_tokio_caller() {",
                "    spawn(orphan_worker());",
                "}",
            ]
        ),
    }
    graph, _, _ = _build_real_graph(tmp_path, files)
    async_edges = _real_edges(graph, "async_task")
    assert ("handle_request", "send_email") in async_edges
    assert ("handle_request", "write_audit") in async_edges
    assert ("handle_request", "heavy_hash") in async_edges
    assert ("handle_request", "blocking_direct") in async_edges
    assert ("handle_request", "deferred_job") in async_edges
    # Negative controls: commented spawn, Command::spawn, bare spawn without `use tokio::`
    assert ("handle_request", "dead_job") not in async_edges
    assert ("non_tokio_caller", "orphan_worker") not in async_edges
    assert all(dst != "Command" for _, dst in async_edges)


def test_trait_impl_dispatch_generics_dyn_fields_ufcs_and_negative_controls(
    tmp_path: Path,
) -> None:
    files = {
        "src/payments.rs": "\n".join(
            [
                "pub trait Gateway {",
                "    fn charge(&self, amount: u64);",
                "}",
                "pub trait Repo<T> {",
                "    fn load(&self) -> T;",
                "}",
                "pub struct Stripe;",
                "pub struct Paypal;",
                "pub struct Unrelated;",
                "pub struct PgRepo<T>(T);",
                "impl Gateway for Stripe {",
                "    fn charge(&self, _amount: u64) {}",
                "}",
                "impl Gateway for Paypal {",
                "    fn charge(&self, _amount: u64) {}",
                "}",
                "impl Unrelated {",
                "    fn charge(&self, _amount: u64) {}",
                "}",
                "impl std::fmt::Debug for Stripe {",
                "    fn fmt(&self) {}",
                "}",
                "// impl Gateway for Unrelated { fn charge(&self, _amount: u64) {} }",
                "impl<T: Send> Repo<Vec<T>> for PgRepo<T> {",
                "    fn load(&self) -> Vec<T> { Vec::new() }",
                "}",
                "pub struct CheckoutService {",
                "    gw: Arc<dyn Gateway>,",
                "}",
                "impl CheckoutService {",
                "    pub fn run_field(&self) {",
                "        self.gw.charge(10);",
                "    }",
                "}",
                "pub fn via_dyn(gw: &dyn Gateway) {",
                "    gw.charge(1);",
                "}",
                "pub fn via_state(State(gw): State<Arc<dyn Gateway + Send + Sync>>) {",
                "    gw.charge(2);",
                "}",
                "pub fn via_impl(gw: impl Gateway) {",
                "    gw.charge(3);",
                "}",
                "pub fn via_generic<G: Gateway>(gw: &G) {",
                "    gw.charge(4);",
                "}",
                "pub fn via_where<G>(gw: &G) where G: Gateway + Send {",
                "    gw.charge(5);",
                "}",
                "pub fn via_local_let() {",
                "    let gw: Box<dyn Gateway> = Box::new(Stripe);",
                "    gw.charge(6);",
                "}",
                "pub fn via_exact_ufcs(s: &Stripe) {",
                "    <Stripe as Gateway>::charge(s, 7);",
                "}",
                "pub fn via_trait_ufcs(s: &Stripe) {",
                "    Gateway::charge(s, 8);",
                "}",
                "pub fn via_repo(r: &dyn Repo<Vec<String>>) {",
                "    let _ = r.load();",
                "}",
                "pub fn with_lifetimes<'a>(s: &'a str, gw: &'a dyn Gateway) {",
                "    let _ch = 'x';",
                "    gw.charge(9);",
                "}",
            ]
        )
    }
    graph, _, pre_edges = _build_real_graph(tmp_path, files)
    poly = _real_edges_by_owner(graph, "polymorphic_impl")
    new_poly = poly - pre_edges["polymorphic_impl"]

    # Trait declaration -> concrete impls
    assert ("Gateway::charge", "Stripe::charge") in poly
    assert ("Gateway::charge", "Paypal::charge") in poly
    assert ("Repo::load", "PgRepo::load") in poly
    # Negative control: our bridge adds zero dispatch to Unrelated or std::fmt::Debug
    assert ("Gateway::charge", "Unrelated::charge") not in new_poly
    assert all("fmt" not in dst for _, dst in new_poly)

    # Trait-bound dispatch preserves either direct polymorphic_impl or 2-hop trait -> impl provenance.
    all_edges = (
        _real_edges_by_owner(graph, "di_binding") | _real_edges_by_owner(graph, "direct") | poly
    )

    def _reaches(caller: str, target: str, trait_m: str) -> bool:
        return (caller, target) in poly or (
            (caller, trait_m) in all_edges and (trait_m, target) in poly
        )

    for caller in (
        "CheckoutService::run_field",
        "via_dyn",
        "via_state",
        "via_impl",
        "via_generic",
        "via_where",
        "via_local_let",
        "via_trait_ufcs",
        "with_lifetimes",
    ):
        assert _reaches(caller, "Stripe::charge", "Gateway::charge"), (
            f"missing Stripe dispatch for {caller}"
        )
        assert _reaches(caller, "Paypal::charge", "Gateway::charge"), (
            f"missing Paypal dispatch for {caller}"
        )
        assert (caller, "Unrelated::charge") not in poly

    # Exact UFCS <Stripe as Gateway>::charge MUST dispatch ONLY to Stripe, NOT Paypal!
    assert ("via_exact_ufcs", "Stripe::charge") in poly
    assert ("via_exact_ufcs", "Paypal::charge") not in poly
    # Generic impl<T: Send> Repo<Vec<T>> for PgRepo<T>
    assert _reaches("via_repo", "PgRepo::load", "Repo::load")


def test_duck_typed_fake_graph_string_ids_and_non_rs_ignored() -> None:
    src_lines = [
        "use tokio::spawn;",
        "fn auth_mw() {}",
        "fn handler_a() {}",
        "fn bg_job() {}",
        "fn app() {",
        '    let _ = Router::new().route("/a", get(handler_a)).layer(from_fn(auth_mw));',
        "    spawn(bg_job());",
        "}",
    ]
    g = _FakeRustGraph()
    g.add_sym("src/lib.rs", "auth_mw", "function", 2, 2)
    h_id = g.add_sym("src/lib.rs", "handler_a", "function", 3, 3)
    g.add_sym("src/lib.rs", "bg_job", "function", 4, 4)
    g.add_sym("src/lib.rs", "app", "function", 5, 8)
    # Non-.rs file + malformed truncated .rs file must be handled cleanly without error
    apply_rust_bridges(
        g,
        file_lines={
            "src/lib.rs": src_lines,
            "src/ignored.py": ["Router::new().route('/x', get(handler_a))"],
            "src/broken.rs": ['fn broken( { Router::new().route("/u', "/* unclosed"],
        },
        syms_by_file={"src/lib.rs": list(g.by_file["src/lib.rs"])},
    )
    assert g.symbols[h_id].is_entrypoint is True
    assert ("handler_a", "auth_mw") in g.edges_of("middleware")
    assert ("app", "bg_job") in g.edges_of("async_task")
    assert g._route_middleware[h_id]


def test_clean_slate_negative_controls_comments_raw_strings_and_non_impls() -> None:
    """Verify from a blank graph that comments, raw strings, and non-impls emit zero edges."""
    lines = [
        '// #[get("/commented")]',
        "fn commented_actix() {}",
        "fn dead_handler() {}",
        "trait Gateway { fn charge(&self); }",
        "struct Fake;",
        "impl Fake { fn charge(&self) {} }",
        "// impl Gateway for Fake { fn charge(&self) {} }",
        "fn main() {",
        '    // Router::new().route("/dead", get(dead_handler));',
        '    let _raw = r#"Router::new().route("/raw", get(dead_handler))"#;',
        "    let _str = \"Router::new().route('/str', get(dead_handler))\";",
        '    let _tk_str = "tokio::spawn(dead_handler())";',
        "    let _v = vec![dead_handler];",
        "    // routes![dead_handler];",
        "    // tokio::spawn(dead_handler());",
        '    let _ = Command::new("sh").spawn();',
        "}",
        "fn call_gw(g: &dyn Gateway) { g.charge(); }",
    ]
    g = _FakeRustGraph()
    c_id = g.add_sym("src/main.rs", "commented_actix", "function", 2, 2)
    d_id = g.add_sym("src/main.rs", "dead_handler", "function", 3, 3)
    g.add_sym("src/main.rs", "Gateway", "interface", 4, 4)
    g.add_sym("src/main.rs", "charge", "method", 4, 4, parent_name="Gateway", is_declaration=True)
    g.add_sym("src/main.rs", "Fake", "struct", 5, 5)
    g.add_sym("src/main.rs", "charge", "method", 6, 6, parent_name="Fake")
    g.add_sym("src/main.rs", "main", "function", 8, 17)
    g.add_sym("src/main.rs", "call_gw", "function", 18, 18)
    apply_rust_bridges(
        g,
        file_lines={"src/main.rs": lines},
        syms_by_file={"src/main.rs": list(g.by_file["src/main.rs"])},
    )
    assert g.symbols[c_id].is_entrypoint is False
    assert g.symbols[d_id].is_entrypoint is False
    assert not any(g.out_edges.values())


def test_redos_64kb_adversarial_regexes_and_end_to_end_under_50ms() -> None:
    src = _MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src)
    regexes: dict[str, re.Pattern[str]] = {
        k: v for k, v in vars(rust_bridges).items() if isinstance(v, re.Pattern)
    }
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "re"
            and node.func.attr in {"search", "match", "finditer", "findall", "sub", "split"}
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            regexes[f"inline_L{node.lineno}"] = re.compile(node.args[0].value)

    payloads = {
        "a_64k": "a" * 65536,
        "a_dot_64k": "a." * 32768,
        "a_colons_64k": "a::" * 21845,
        "space_64k": " " * 65536,
        "slash_star_64k": "/*" + "a*" * 32760,
        "slash_alt_64k": "/* " * 21845,
        "stars_64k": "/*" + "*" * 65530,
        "quotes_64k": '"' + "a\\" * 32760,
        "raw_hashes_64k": "r" + "#" * 65530 + '"',
        "parens_64k": "(" * 32768 + ")" * 32768,
        "angles_64k": "<" * 65536,
        "lt_as_64k": "<a as " * 10922,
        "let_col_64k": "let a:" + " " * 65520,
        "dot_route_64k": "a.route(" * 8192,
        "amp_lt_64k": "&'a mut " * 8192,
        "impl_64k": "a::" * 21845 + " for " + "b::" * 100,
        "tokio_64k": "tokio::spawn(" * 5041,
        "ufcs_64k": "<" + "a:" * 32760,
        "ws_dot_64k": " " * 32768 + ".a" * 16384,
        "multiline_fld_64k": ("pub a:" + " " * 120 + "\n") * 512,
        "newlines_64k": "\n" * 65536,
        "sp_newlines_64k": " \n" * 32768,
        "tab_newlines_64k": "\t\n" * 32768,
    }
    for rname, pat in regexes.items():
        for pname, pay in payloads.items():
            t0 = time.perf_counter()
            pat.findall(pay)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert elapsed_ms < 50.0, f"{rname} took {elapsed_ms:.2f}ms on {pname}"

    # End-to-end 64KB adversarial inputs + deep router nesting (recursion-safe)
    e2e_cases = {
        "unclosed_block_64k.rs": ["fn f() {", "/* " * 21845, "}"],
        "unclosed_raw_64k.rs": ["fn f() {", "let s = r" + "#" * 65500 + '"', "}"],
        "chained_routes_64k.rs": [
            "fn f() {",
            "Router::new()" + '.route("/x", get(h))' * 3000 + ";",
            "}",
        ],
        "deep_nested_routers.rs": [
            "fn f() {",
            'Router::new().nest("/a", ' * 500 + "Router::new()" + ")" * 500 + ";",
            "}",
        ],
        "deep_angles_impl_64k.rs": ["impl" + "<" * 32768 + "T" + ">" * 32768 + " for S {}"],
        "huge_colons_64k.rs": ["fn f() {", "a::" * 21845, "}"],
    }
    for rel, lines in e2e_cases.items():
        g = _FakeRustGraph()
        g.add_sym(rel, "f", "function", 1, len(lines))
        t0 = time.perf_counter()
        apply_rust_bridges(g, file_lines={rel: lines}, syms_by_file={rel: list(g.by_file[rel])})
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 50.0, f"E2E {rel} took {elapsed_ms:.2f}ms"

    # Dense 64KB adversarial multi-symbol scaling checks (no O(N^2) loops)
    dense_cases: dict[str, tuple[list[str], list[tuple[str, str, int, int, str]]]] = {
        "1500_impls.rs": (
            [
                "trait T { fn m(&self); }",
                *(f"impl T for S{i} {{ fn m(&self) {{}} }}" for i in range(1500)),
            ],
            [
                *(("S" + str(i), "struct", i + 2, i + 2, "") for i in range(1500)),
                *(("m", "method", i + 2, i + 2, "S" + str(i)) for i in range(1500)),
            ],
        ),
        "1200_chained_routers.rs": (
            [
                "fn app() {",
                'let r0 = Router::new().route("/0", get(h0));',
                *(f'let r{i} = r{i - 1}.route("/{i}", get(h0));' for i in range(1, 1200)),
                "}",
            ],
            [("h0", "function", 1, 1, ""), ("app", "function", 1, 1202, "")],
        ),
        "1500_routes_1000_layers.rs": (
            [
                "fn app() {",
                "Router::new()"
                + '.route("/x", get(h0))' * 1500
                + ".layer(from_fn(mw))" * 1000
                + ";",
                "}",
            ],
            [
                ("h0", "function", 1, 1, ""),
                ("mw", "function", 1, 1, ""),
                ("app", "function", 1, 3, ""),
            ],
        ),
        "1800_tokio_vars.rs": (
            [
                "use tokio::spawn;",
                "fn work() {}",
                "fn big() {",
                *(f"let f{i} = work(); spawn(f{i});" for i in range(1800)),
                "}",
            ],
            [("work", "function", 2, 2, ""), ("big", "function", 3, 1804, "")],
        ),
        "500_nested_scopes.rs": (
            [
                "fn a() {",
                "App::new()"
                + '.service(web::scope("/a").wrap(M)' * 500
                + ".service(h)"
                + ")" * 500
                + ";",
                "}",
            ],
            [("h", "function", 1, 1, ""), ("M", "struct", 1, 1, ""), ("a", "function", 1, 3, "")],
        ),
        "1800_trait_callers.rs": (
            [
                "trait G { fn run(&self); }",
                "impl G for S { fn run(&self) {} }",
                *(f"fn f{i}(g: &dyn G) {{ g.run(); }}" for i in range(1800)),
            ],
            [
                ("G", "interface", 1, 1, ""),
                ("S", "struct", 2, 2, ""),
                ("run", "method", 2, 2, "S"),
                *((f"f{i}", "function", i + 3, i + 3, "") for i in range(1800)),
            ],
        ),
        "blank_struct_64k.rs": (
            ["struct Big {", *("" for _ in range(65500)), "}"],
            [("Big", "struct", 1, 65502, "")],
        ),
        "actix_2800w_2800s.rs": (
            [
                "fn a() {",
                "App::new()"
                + "".join(f".wrap(M{i})" for i in range(2800))
                + ".service(h)" * 2800
                + ";",
                "}",
            ],
            [("h", "function", 1, 1, ""), ("a", "function", 1, 3, "")],
        ),
        "nested_500_tokio_spawns.rs": (
            [
                "fn work() {}",
                "fn run() {",
                "tokio::spawn(async {" * 500 + "work();" + "});" * 500,
                "}",
            ],
            [("work", "function", 1, 1, ""), ("run", "function", 2, 4, "")],
        ),
        "nested_1000_rocket_routes.rs": (
            ["fn h() {}", "fn r() {", "routes![" * 1000 + "h" + "]" * 1000, "}"],
            [("h", "function", 1, 1, ""), ("r", "function", 2, 4, "")],
        ),
    }
    for rel, (lines, syms) in dense_cases.items():
        g = _FakeRustGraph()
        for nm, kind, ls, le, pn in syms:
            g.add_sym(rel, nm, kind, ls, le, parent_name=pn)
        t0 = time.perf_counter()
        apply_rust_bridges(g, file_lines={rel: lines}, syms_by_file={rel: list(g.by_file[rel])})
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 50.0, f"Dense E2E {rel} took {elapsed_ms:.2f}ms"

    # Dense Tokio spawns with 1100 pre-existing direct out_edges on caller (#1471 repro #3)
    tk_rel = "tokio_1100_spawns_edges.rs"
    tk_lines = [
        "fn run() {",
        *(f"tokio::spawn(async {{ h{i}(); }});" for i in range(1100)),
        "}",
        *(f"fn h{i}() {{}}" for i in range(1100)),
    ]
    g_tk = _FakeRustGraph()
    run_id = g_tk.add_sym(tk_rel, "run", "function", 1, 1102)
    for i in range(1100):
        hid = g_tk.add_sym(tk_rel, f"h{i}", "function", 1103 + i, 1103 + i)
        g_tk._upgrade_or_add_edge(run_id, hid, "direct", 2 + i)
    t0 = time.perf_counter()
    apply_rust_bridges(
        g_tk, file_lines={tk_rel: tk_lines}, syms_by_file={tk_rel: list(g_tk.by_file[tk_rel])}
    )
    tk_ms = (time.perf_counter() - t0) * 1000.0
    assert tk_ms < 50.0, f"Dense E2E {tk_rel} took {tk_ms:.2f}ms"
    assert ("run", "h0") in g_tk.edges_of("async_task")
    assert ("run", "h1099") in g_tk.edges_of("async_task")
