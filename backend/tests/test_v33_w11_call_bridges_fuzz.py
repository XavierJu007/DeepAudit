"""Deterministic Wave 11 fuzz & property test suite for call_chain_bridges and bridge_resolver_pkg.

Covers:
- Malformed, truncated, and deeply-nested Python, JS/TS, PHP, Java/Kotlin, Go, Rust, C#, C/C++,
  .proto, and Docker Compose / K8s YAML inputs (both unit-level and end-to-end via CodeIndex).
- Stacked and multiline decorators across Python, TypeScript/NestJS, and Java/Spring.
- Bounded-latency pathological regex and lexer inputs.
- Cyclic inheritance, cyclic DI fields, cyclic router/pointcut/event graphs (zero infinite recursion).
"""

from __future__ import annotations

import random
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from app.services.audit_engine.call_chain.bridge_resolver_pkg.di_annotations import (
    collect_class_and_route_annotations,
    collect_symbol_annotations,
)
from app.services.audit_engine.call_chain.bridge_resolver_pkg.di_wiring import (
    build_di_middleware_and_events,
)
from app.services.audit_engine.call_chain.bridge_resolver_pkg.events_and_async import (
    collect_events_async_and_filters,
)
from app.services.audit_engine.call_chain.bridge_resolver_pkg.polymorphic import (
    build_polymorphic_edges,
)
from app.services.audit_engine.call_chain.bridge_resolver_pkg.symbol_lookup import (
    build_ambiguous_edges,
    find_preferred_symbol,
    link_member_call,
    link_middleware_target,
    resolve_rust_handler_ref,
    resolve_rust_module_target,
    resolve_type_ids,
)
from app.services.audit_engine.call_chain.graph_builder import CallSupergraph
from app.services.audit_engine.call_chain.models import (
    _CPP_CLASS_RE,
    _JVM_CLASS_RE,
    _extract_balanced_call_args,
    _extract_param_names,
    _normalize_rel,
    _parse_py_bases,
    _split_top_level_commas,
    _split_type_list,
    _strip_generics,
    _strip_php_type,
    _strip_rust_path,
    _strip_rust_type,
    _SymbolNode,
)
from app.services.audit_engine.call_chain_bridges import (
    apply_cross_service_bridges,
    apply_go_bridges,
    apply_java_bridges,
    apply_node_php_bridges,
    apply_python_bridges,
    parse_proto_services,
    scan_infra_manifests,
)
from app.services.audit_engine.call_chain_bridges.cross_service_pkg.repo_graph import (
    _read_bounded_text,
    _safe_rel,
    _walk_repo_files,
)
from app.services.audit_engine.call_chain_bridges.cross_service_pkg.text_utils import (
    _canonicalize_route_path,
    _extract_attr_list,
    _extract_attr_str,
    _extract_balanced_block,
    _join_http_path,
    strip_comments_preserve_lines,
)
from app.services.audit_engine.call_chain_bridges.cross_service_pkg.text_utils import (
    _split_top_level_args as _xs_split_top_level_args,
)
from app.services.audit_engine.call_chain_bridges.go_bridges import (
    _find_closure_body,
    _resolve_go_callable,
    _scan_balanced,
)
from app.services.audit_engine.call_chain_bridges.go_bridges import (
    _split_top_level_args as _go_split_top_level_args,
)
from app.services.audit_engine.call_chain_bridges.node_php_pkg.constants import (
    _LARAVEL_JOB_STATIC_DISPATCH_RE,
    _NEST_INJECT_PARAM_RE,
)
from app.services.audit_engine.call_chain_bridges.node_php_pkg.helpers import (
    _decorator_blob,
    _extract_balanced_parens,
    _file_has_top_level_use_server,
    _is_static_php_string_expr,
    _parse_php_middleware_targets,
    _symbol_has_inline_use_server,
    _wildcard_event_matches,
)
from app.services.audit_engine.call_chain_bridges.node_php_pkg.helpers import (
    _split_top_level_args as _np_split_top_level_args,
)
from app.services.audit_engine.call_chain_bridges.python_bridges import (
    _contiguous_decorator_lines,
    _extract_balanced,
    _parse_base_names,
    _parse_perm_list,
    _py_bracket_delta,
    _resolve_py_symbol,
)
from app.services.audit_engine.call_chain_bridges.python_bridges import (
    _split_top_level_args as _py_split_top_level_args,
)
from app.services.audit_engine.intelligence import CodeIndex

SEED = 20270102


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
    language: str = "python",
    family: str = "python",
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


def _assert_graph_invariants(graph: CallSupergraph, *, max_impls: int) -> None:
    """Verify structural consistency of edges, inverse maps, and class_impls."""
    seen_out: set[tuple[str, str, str]] = set()
    seen_in: set[tuple[str, str, str]] = set()
    for src_id, edges in graph.out_edges.items():
        assert src_id in graph.symbols
        for edge in edges:
            assert edge.src_id == src_id
            assert edge.dst_id in graph.symbols
            assert edge.src_id != edge.dst_id
            assert 0.0 <= edge.confidence <= 1.0
            assert edge.line >= 1
            key = (edge.src_id, edge.dst_id, edge.edge_kind)
            assert key in graph._edge_keys
            assert key not in seen_out
            seen_out.add(key)

    for dst_id, edges in graph.in_edges.items():
        assert dst_id in graph.symbols
        for edge in edges:
            assert edge.dst_id == dst_id
            seen_in.add((edge.src_id, edge.dst_id, edge.edge_kind))

    assert seen_out == seen_in

    for base_id, impls in graph.class_impls.items():
        assert base_id not in impls
        assert len(impls) == len(set(impls))
        assert len(impls) <= max_impls


def _edge_signature_set(graph: CallSupergraph) -> set[tuple[str, str, str, int]]:
    return {
        (e.src_id, e.dst_id, e.edge_kind, e.line)
        for edges in graph.out_edges.values()
        for e in edges
    }


# ===========================================================================
# 1. Pure parser / splitter / comment-stripper fuzzing (all languages)
# ===========================================================================


def test_pure_parsers_and_splitters_malformed_truncated_deeply_nested() -> None:
    rng = random.Random(SEED)
    alphabet = list("abcXYZ012_.,:;()[]{}<>'\"`\\/#*@?!&$|=+-\n\t \x00")

    for i in range(250):
        raw_len = rng.randint(0, 180)
        blob = "".join(rng.choice(alphabet) for _ in range(raw_len))
        # Inject realistic prefix fragments half the time
        prefix = rng.choice(
            [
                "",
                "(",
                "class A(",
                "fn(",
                "func (r *Srv) Handle(",
                "#[attr(",
                "std::sync::Arc<Box<Option<",
                "/* unclosed",
                '"""unclosed',
                "'escaped\\'",
            ]
        )
        sample = prefix + blob
        idx = rng.randint(-3, len(sample) + 2)

        assert isinstance(_extract_balanced(sample, idx), str)
        assert isinstance(_py_split_top_level_args(sample), list)
        assert isinstance(_py_bracket_delta(sample), int)
        assert isinstance(_parse_base_names(sample), list)
        assert isinstance(_parse_perm_list(sample), list)

        balanced_go, close_go = _scan_balanced(sample, max(0, min(idx, len(sample))), "(", ")")
        assert isinstance(balanced_go, str)
        assert isinstance(close_go, int)
        assert isinstance(_go_split_top_level_args(sample), list)
        if "(" in sample:
            res_closure = _find_closure_body(sample, sample.index("("))
            assert res_closure is None or len(res_closure) == 3

        np_inner, np_close = _extract_balanced_parens(sample, max(0, min(idx, len(sample))))
        assert isinstance(np_inner, str)
        assert isinstance(np_close, int)
        assert isinstance(_np_split_top_level_args(sample), list)
        assert isinstance(_is_static_php_string_expr(sample), bool)
        assert isinstance(_parse_php_middleware_targets(sample), list)

        xs_inner, xs_close = _extract_balanced_block(
            sample, max(0, min(idx, len(sample))), "{", "}"
        )
        assert isinstance(xs_inner, str)
        assert isinstance(xs_close, int)
        assert isinstance(_xs_split_top_level_args(sample), list)
        assert isinstance(_extract_attr_str(sample, "value", "path"), str)
        assert isinstance(_extract_attr_list(sample, "topics", "queues", consts={"A": "t"}), list)
        assert isinstance(_join_http_path(sample[:20], sample[20:40]), str)
        assert _canonicalize_route_path(sample[:40]).startswith("/")

        assert isinstance(_extract_balanced_call_args(sample, max(0, min(idx, len(sample)))), str)
        assert isinstance(_split_top_level_commas(sample), list)
        assert isinstance(_split_type_list(sample), list)
        assert isinstance(_parse_py_bases(sample), list)
        assert isinstance(_strip_generics(sample), str)
        assert isinstance(_strip_php_type(sample), str)
        assert isinstance(_strip_rust_path(sample), str)
        assert isinstance(_strip_rust_type(sample), str)
        assert isinstance(_normalize_rel(sample[:40]), str)
        for lang in ("python", "typescript", "java", "csharp", "go", "php", "rust"):
            assert isinstance(_extract_param_names(sample, lang), list)

        for style in ("c", "hash", "yaml"):
            cleaned = strip_comments_preserve_lines(sample, style=style)
            assert cleaned.count("\n") == sample.count("\n")

        if i % 25 == 0:
            # Verify deeply nested generics/brackets stay bounded & linear
            nested_rust = "std::sync::Arc<" * 150 + "&'a mut Foo::Bar" + ">" * 150
            assert _strip_rust_type(nested_rust) == "Bar"
            nested_args = "(" * 200 + "a, b" + ")" * 200
            assert _extract_balanced(nested_args, 0) == "(" * 199 + "a, b" + ")" * 199
            assert _extract_balanced_parens(nested_args, 0)[0] == "(" * 199 + "a, b" + ")" * 199
            assert _scan_balanced(nested_args, 0, "(", ")")[0] == "(" * 199 + "a, b" + ")" * 199


def test_strip_comments_preserves_string_literals_and_line_counts() -> None:
    c_src = (
        'const url = "https://example.com/a//b /* keep */"; // line comment\n'
        "const tpl = `keep // inside\n/* keep too */`; /* block\ncomment */\n"
        "const tail = 'single // keep';\n"
    )
    c_clean = strip_comments_preserve_lines(c_src, style="c")
    assert c_clean.count("\n") == c_src.count("\n")
    assert "https://example.com/a//b /* keep */" in c_clean
    assert "keep // inside" in c_clean
    assert "line comment" not in c_clean
    assert "block" not in c_clean

    py_src = (
        "s = 'http://x/#frag'  # trailing\n"
        'doc = """line1\n# keep inside docstring\nline3"""\n'
        "# full comment line\n"
    )
    py_clean = strip_comments_preserve_lines(py_src, style="hash")
    assert py_clean.count("\n") == py_src.count("\n")
    assert "http://x/#frag" in py_clean
    assert "# keep inside docstring" in py_clean
    assert "trailing" not in py_clean
    assert "full comment line" not in py_clean

    yaml_src = "ports:\n  - '127.0.0.1:6379:6379' # bind local\n  - 8080:8080#not-a-comment\n"
    yaml_clean = strip_comments_preserve_lines(yaml_src, style="yaml")
    assert yaml_clean.count("\n") == yaml_src.count("\n")
    assert "bind local" not in yaml_clean
    assert "8080:8080#not-a-comment" in yaml_clean


# ===========================================================================
# 2. Stacked / multiline decorators & non-bleed fuzzing
# ===========================================================================


def test_stacked_and_multiline_decorators_fuzz_and_non_bleed(tmp_path: Path) -> None:
    rng = random.Random(SEED + 1)

    # 2a. Property-test _contiguous_decorator_lines across randomized stacked/multiline blocks
    for trial in range(120):
        lines: list[str] = []
        # Optional preceding body call that must NEVER bleed into a later undecorated function
        if rng.random() < 0.5:
            lines.extend(
                [
                    "def prior():",
                    "    return helper(",
                    "        arg='value )',",
                    "        # comment (",
                    "    )",
                ]
            )
            if rng.random() < 0.3:
                lines.append("# comment between call and undecorated fn")
            lines.append("def plain_fn():")
            plain_lineno = len(lines)
            lines.append("    pass")
            assert _contiguous_decorator_lines(lines, plain_lineno) == []

        # Build stacked single-line and multiline decorators
        n_decs = rng.randint(1, 5)
        expected_present = True
        dec_lines_added: list[str] = []
        for d_idx in range(n_decs):
            if rng.random() < 0.4:
                dec = f"@outer_{trial}_{d_idx}("
                dec_lines_added.append(dec)
                dec_lines_added.append("    # comment inside multiline dec )")
                dec_lines_added.append("    dependencies=[Depends(auth_fn)],  # )")
                dec_lines_added.append(")")
            else:
                dec_lines_added.append(f"@dec_{trial}_{d_idx}('arg)')  # trailing")
            if rng.random() < 0.35:
                dec_lines_added.append("# comment between stacked decorators")
        if len(dec_lines_added) > 12:
            expected_present = False
        lines.extend(dec_lines_added)
        # Truncated case vs complete def case
        if trial % 15 == 0:
            # Truncated multiline decorator directly above def -> must not crash or bleed badly
            lines.append("@broken_dec(")
            lines.append("def target_fn():")
            fn_line = len(lines)
            res = _contiguous_decorator_lines(lines, fn_line)
            assert isinstance(res, list)
        else:
            lines.append("def target_fn():")
            fn_line = len(lines)
            lines.append("    return 1")
            res = _contiguous_decorator_lines(lines, fn_line)
            if expected_present:
                assert all(not ln.strip().startswith("#") for ln in res)
                assert any("@" in ln for ln in res)
                assert res == [ln for ln in dec_lines_added if not ln.strip().startswith("#")]

    # Edge indices never crash
    assert _contiguous_decorator_lines([], 1) == []
    assert _contiguous_decorator_lines(["@dec", "def f(): pass"], 0) == []
    assert _contiguous_decorator_lines(["@dec", "def f(): pass"], 9999) == []
    assert _contiguous_decorator_lines(["@dec", "def f(): pass"], 1) == []

    # 2b. End-to-end stacked multiline decorators across Python (FastAPI/DRF), TS (NestJS), Java (Spring)
    graph = CallSupergraph(tmp_path)
    py_lines = [
        "from fastapi import APIRouter, Depends",
        "def verify_jwt(): return True",
        "def require_admin(): return True",
        "router = APIRouter()",
        "@router.post(",
        "    '/admin/action',",
        "    # comment inside route dec",
        "    dependencies=[",
        "        Depends(verify_jwt),",
        "        Depends(require_admin),",
        "    ],",
        ")",
        "# comment between stacked decorators",
        "@login_required",
        "def admin_action():",
        "    return helper_call(",
        "        ok=True,",
        "    )",
        "def unauthenticated_helper():",
        "    return 1",
    ]
    _add_sym(
        graph,
        symbol_id="py_jwt",
        file_path="py/routes.py",
        name="verify_jwt",
        line_start=2,
        line_end=2,
    )
    _add_sym(
        graph,
        symbol_id="py_adm",
        file_path="py/routes.py",
        name="require_admin",
        line_start=3,
        line_end=3,
    )
    ep_sym = _add_sym(
        graph,
        symbol_id="py_ep",
        file_path="py/routes.py",
        name="admin_action",
        line_start=15,
        line_end=18,
    )
    plain_sym = _add_sym(
        graph,
        symbol_id="py_plain",
        file_path="py/routes.py",
        name="unauthenticated_helper",
        line_start=19,
        line_end=20,
    )
    apply_python_bridges(
        graph,
        file_lines={"py/routes.py": py_lines},
        syms_by_file={"py/routes.py": [graph.symbols[s] for s in graph.by_file["py/routes.py"]]},
    )
    assert ep_sym.is_entrypoint is True
    assert plain_sym.is_entrypoint is False
    mw_dsts = {e.dst_id for e in graph.out_edges.get("py_ep", ()) if e.edge_kind == "middleware"}
    assert {"py_jwt", "py_adm"} <= mw_dsts
    assert graph.out_edges.get("py_plain", []) == []
    assert graph._bridge_guards.get("py_plain", []) == []

    # TS/NestJS _decorator_blob clamped & multiline decorators
    ts_lines = [
        "@UseGuards(AuthGuard)",
        "// comment between decorators",
        "@UsePipes(ValidationPipe)",
        "@Post('submit')",
        "async submit(@Body() dto: any) {}",
    ]
    ts_sym = _add_sym(
        graph,
        symbol_id="ts_submit",
        file_path="ts/ctrl.ts",
        name="submit",
        kind="method",
        parent_name="Ctrl",
        line_start=5,
        line_end=5,
        language="typescript",
        family="javascript",
    )
    blob = _decorator_blob(ts_sym, ts_lines, lookback=4)
    assert "@UseGuards(AuthGuard)" in blob
    assert "@UsePipes(ValidationPipe)" in blob
    assert "@Post('submit')" in blob


# ===========================================================================
# 3. Malformed / truncated / deeply-nested multi-language corpus fuzzing
# ===========================================================================


def _build_fuzzed_sources(rng: random.Random, trial: int) -> dict[str, str]:
    py_tokens = [
        "def fn():\n",
        "async def ep():\n",
        "class View(ModelViewSet):\n",
        "    permission_classes = [IsAuthenticated]\n",
        "    self.svc = Svc()\n",
        "@app.get('/a', dependencies=[Depends(auth)])\n",
        "@router.post('/b')\n",
        "@app.before_request\n",
        "@receiver(post_save, sender=User)\n",
        "@api_view(['GET'])\n",
        "@permission_classes([AllowAny])\n",
        "app = FastAPI(dependencies=[Depends(g)])\n",
        "r = APIRouter(dependencies=[Depends(l)])\n",
        "app.include_router(r)\n",
        "app.add_middleware(MW)\n",
        "MIDDLEWARE = ['a.b.MW']\n",
        "urlpatterns = [path('x/', View.as_view({'get': 'list'}))]\n",
        "asyncio.create_task(partial(worker, 1))\n",
        "task.delay(1)\n",
        "bg.add_task(send_mail)\n",
        "Thread(target=run_bg)\n",
        "sig.send(sender=User)\n",
        "u.save()\n",
        "u.delete()\n",
        "    ",
        "(",
        ")",
        "[",
        "]",
        '"""',
        "# comment\n",
        "\n",
    ]
    ts_tokens = [
        "'use server';\n",
        "export async function doAct() {\n",
        "  'use server';\n",
        "}\n",
        "const EV = 'order.created';\n",
        "@UseGuards(AuthGuard)\n",
        "@UsePipes(ValidationPipe)\n",
        "@Processor('emails')\n",
        "class Worker {\n",
        "  constructor(private readonly svc: Svc) {}\n",
        "  @Inject('TOKEN') tok: Svc;\n",
        "  @OnEvent('order.*') onEv() {}\n",
        "  @Process('send') async handle() {}\n",
        "  @Get('/items') list() { this.svc.fetch(); }\n",
        "}\n",
        "const q = new Queue('emails');\n",
        "q.add('send', {id: 1});\n",
        "q.addBulk([{name: 'send'}]);\n",
        "new Worker('emails', (job) => doAct(job));\n",
        "this.ee.emit('order.done');\n",
        "const v = schema.parse(x);\n",
        "prisma.user.findMany({});\n",
        "<form action={doAct} />\n",
        "useActionState(doAct, null);\n",
        "app.use(mw);\n",
        "router.get('/r', mw, handler);\n",
        "(",
        ")",
        "{",
        "}",
        "`",
        "// c\n",
        "\n",
    ]
    php_tokens = [
        "<?php\n",
        "Route::get('/u', [UserController::class, 'show'])->middleware(['auth']);\n",
        "Route::match(['get', 'post'], '/m', 'User@edit')->middleware(AuthMw::class);\n",
        "Route::post('/t', 'user/search');\n",
        "class UserController {\n",
        "  public function __construct(private Repo $repo) {\n",
        "    $this->middleware('auth:api')->only(['edit']);\n",
        "    $this->middleware(LogMw::class)->except(['show']);\n",
        "  }\n",
        "  public function show(Request $req) {\n",
        "    Db::query('SELECT * FROM u WHERE id = ?', [$id]);\n",
        '    Db::execute("SELECT * FROM u WHERE id = $id");\n',
        "    $pdo->prepare('SELECT 1');\n",
        "    JobA::dispatch($x);\n",
        "    Bus::chain([new JobA(), new JobB()]);\n",
        "    event(new EvA());\n",
        "  }\n",
        "}\n",
        "Event::listen(EvA::class, [L1::class, 'handle']);\n",
        "$listen = [EvA::class => [L2::class]];\n",
        "(",
        ")",
        "[",
        "]",
        "{",
        "}",
        ";",
        "\n",
    ]
    java_tokens = [
        "import org.apache.dubbo.config.annotation.DubboService;\n",
        "@Aspect\nclass LogAspect {\n",
        '  @Pointcut("@annotation(Audit)") void pc() {}\n',
        '  @Before("pc() && @within(Secured)") void log() {}\n',
        "}\n",
        '@FeignClient(name="user-svc", path="/api")\ninterface UserClient {\n',
        '  @GetMapping("/users/{id}") String getUser();\n',
        "}\n",
        '@RestController\n@RequestMapping("/api")\nclass UserCtrl {\n',
        "  @Autowired private UserClient client;\n",
        "  @DubboReference private PaySvc pay;\n",
        '  @Audit @GetMapping("/users/{id}")\n  public String getUser() {\n',
        "    JobBuilder.newJob(SyncJob.class);\n",
        "    scheduler.scheduleJob(jd, trig);\n",
        "    exec.submit(new MyTask());\n",
        "    exec.execute(new Runnable() { public void run() { work(); } });\n",
        "    CompletableFuture.supplyAsync(this::work);\n",
        "    pub.publishEvent(new EvA());\n",
        '    kafkaTemplate.send("orders", msg);\n',
        '    rabbitTemplate.convertAndSend("q.orders", msg);\n',
        "    return client.getUser();\n",
        "  }\n",
        '  @KafkaListener(topics = {"orders"})\n  public void onKafka(String m) {}\n',
        '  @RabbitListener(queues = "q.orders")\n  public void onRabbit(String m) {}\n',
        "}\n",
        "class SyncJob implements Job { public void execute(Object c) {} }\n",
        "class MyTask implements Runnable { public void run() {} }\n",
        "@DubboService class PaySvcImpl implements PaySvc { public void pay() {} }\n",
        "(",
        ")",
        "{",
        "}",
        ";",
        "\n",
    ]
    go_tokens = [
        'package main\nimport "github.com/labstack/echo/v4"\n',
        "type Svc interface { Do() }\n",
        "type Impl struct { next *Impl }\n",
        "func (i *Impl) Do() {}\n",
        "func handler(c echo.Context) {}\n",
        "func authMw(next echo.HandlerFunc) echo.HandlerFunc { return next }\n",
        "func main() {\n",
        "  r := chi.NewRouter()\n",
        "  r.Use(authMw)\n",
        '  r.With(authMw).Get("/items", handler)\n',
        '  r.Group(func(sub chi.Router) { sub.Post("/p", handler) })\n',
        '  r.Route("/v1", func(v1 chi.Router) { v1.Delete("/d", handler) })\n',
        '  r.Mount("/sub", subRouter())\n',
        "  s := grpc.NewServer(grpc.UnaryInterceptor(authMw))\n",
        "  pb.RegisterAuthServer(s, &Impl{})\n",
        "  go handler(nil)\n",
        "  go func() { handler(nil) }()\n",
        "  g.Go(func() error { return nil })\n",
        '  msg := kafka.Message{Topic: "orders"}\n',
        '  ch.Publish("", "q.orders", false, false, msg)\n',
        "}\n",
        "(",
        ")",
        "{",
        "}",
        "\n",
    ]
    rust_tokens = [
        "pub trait Store { fn save(&self); }\n",
        "pub struct PgStore { pool: Pool }\n",
        "impl Store for PgStore { fn save(&self) {} }\n",
        '#[get("/items")]\nasync fn list_items(s: Arc<PgStore>) {\n',
        "  let local: Box<PgStore> = PgStore::new();\n",
        "}\n",
        'fn router() { app.route("/items", get(list_items)); }\n',
    ]

    def _gen(pool: list[str]) -> str:
        picked = [rng.choice(pool) for _ in range(rng.randint(4, 24))]
        text = "".join(picked)
        if rng.random() < 0.45 and text:
            # Truncate mid-construct (but avoid generating pathological unclosed Go/PHP loops)
            cut = rng.randint(1, len(text))
            text = text[:cut]
        return text

    return {
        f"mod_{trial}/app.py": _gen(py_tokens),
        f"mod_{trial}/ctrl.ts": _gen(ts_tokens),
        f"mod_{trial}/web.php": _gen(php_tokens),
        f"mod_{trial}/Svc.java": _gen(java_tokens),
        f"mod_{trial}/main.go": _gen(go_tokens),
        f"mod_{trial}/lib.rs": _gen(rust_tokens),
    }


def test_end_to_end_code_index_and_all_bridges_malformed_truncated_fuzz(tmp_path: Path) -> None:
    rng = random.Random(SEED + 2)
    start_t = time.perf_counter()

    for trial in range(25):
        repo = tmp_path / f"repo_{trial}"
        repo.mkdir()
        sources = _build_fuzzed_sources(rng, trial)
        for rel, content in sources.items():
            fpath = repo / rel
            fpath.parent.mkdir(parents=True, exist_ok=True)
            fpath.write_text(content, encoding="utf-8", errors="replace")

        # Also add malformed/truncated .proto and YAML manifests
        proto_raw = (
            'syntax = "proto3";\npackage demo;\n'
            "service Auth {\n"
            "  rpc Check (Req) returns (Resp);\n"
            "  rpc Stream (stream Req) returns (stream Resp);\n"
            "}\n"
        )
        if trial % 2 == 0:
            proto_raw = proto_raw[: rng.randint(5, len(proto_raw))]
        (repo / "auth.proto").write_text(proto_raw, encoding="utf-8")

        compose_raw = (
            "services:\n  db:\n    privileged: true\n    network_mode: host\n"
            "    ports:\n      - '6379:6379'\n      - '127.0.0.1:5432:5432'\n"
            "      - published: 9200\n"
        )
        if trial % 3 == 0:
            compose_raw = compose_raw[: rng.randint(5, len(compose_raw))]
        (repo / "docker-compose.yml").write_text(compose_raw, encoding="utf-8")

        k8s_raw = (
            "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nrules:\n"
            "- verbs: ['*']\n---\nkind: Service\nspec:\n  type: NodePort\n"
            "  ports:\n    - port: 6379\n"
        )
        k8s_path = repo / "k8s" / "deploy.yaml"
        k8s_path.parent.mkdir(parents=True, exist_ok=True)
        k8s_path.write_text(k8s_raw[: rng.randint(10, len(k8s_raw))], encoding="utf-8")

        idx = CodeIndex(repo, tmp_path / f"idx_{trial}.sqlite")
        try:
            idx.build()
            sg = CallSupergraph.from_code_index(idx, max_impls_per_interface=6)
            _assert_graph_invariants(sg, max_impls=6)
        finally:
            idx.close()

    # Direct deeply-nested bracket/decorator/closure stress across bridges (depth >= 1100)
    deep_graph = CallSupergraph(tmp_path / "deep")
    (tmp_path / "deep").mkdir()
    _add_sym(
        deep_graph,
        symbol_id="py_f",
        file_path="deep.py",
        name="f",
        line_start=1,
        line_end=4,
    )
    _add_sym(
        deep_graph,
        symbol_id="py_t",
        file_path="deep.py",
        name="target",
        line_start=5,
        line_end=6,
    )
    nested_partial = "partial(" * 1200 + "target" + ")" * 1200
    apply_python_bridges(
        deep_graph,
        file_lines={
            "deep.py": [
                "def f():",
                f"    asyncio.create_task({nested_partial})",
                "def target():",
                "    pass",
            ]
        },
        syms_by_file={"deep.py": [deep_graph.symbols["py_f"], deep_graph.symbols["py_t"]]},
    )
    assert any(
        e.dst_id == "py_t" and e.edge_kind == "async_task"
        for e in deep_graph.out_edges.get("py_f", ())
    )

    deep_go = (
        "package main\nfunc f() {\n"
        + "r.Group(func(r chi.Router) {\n" * 1100
        + 'r.GET("/deep", h)\n'
        + "})\n" * 1100
        + "}\n"
    )
    _add_sym(
        deep_graph,
        symbol_id="go_h",
        file_path="deep.go",
        name="h",
        language="go",
        family="go",
        line_start=2204,
        line_end=2205,
    )
    apply_go_bridges(deep_graph, file_lines={"deep.go": deep_go.splitlines()}, syms_by_file={})
    assert deep_graph.symbols["go_h"].is_entrypoint is True
    _assert_graph_invariants(deep_graph, max_impls=8)

    elapsed = time.perf_counter() - start_t
    assert elapsed < 6.0


# ===========================================================================
# 4. Pathological regex & bounded-runtime stress tests
# ===========================================================================


def test_pathological_regex_and_scanner_inputs_bounded_runtime(tmp_path: Path) -> None:
    start_t = time.perf_counter()

    # 4a. Wildcard event matching beyond previous exponential ReDoS threshold (n up to 34)
    for n in range(1, 35):
        pat = ".".join(["**"] * n) + ".done"
        assert _wildcard_event_matches(pat, ".".join(["x"] * n) + ".done") is True
        assert _wildcard_event_matches(pat, ".".join(["x"] * n) + ".fail") is False
    assert _wildcard_event_matches("**", "anything.at.all") is True
    assert _wildcard_event_matches("order.*.paid", "order.123.paid") is True
    assert _wildcard_event_matches("order.*.paid", "order.1.2.paid") is False

    # 4b. Large adversarial single-file inputs across all 5 bridge entrypoints (< 0.5s total)
    g = CallSupergraph(tmp_path)

    long_py = [
        "from fastapi import FastAPI, Depends",
        "def d(): return 1",
        "app = FastAPI(dependencies=[Depends(" + ".".join(["m"] * 80) + ")])",
        "MIDDLEWARE = [" + ", ".join(f"'pkg.m{i}.MW{i}'" for i in range(60)) + "]",
        "#" + "a" * 4000,
        "def fn():",
        "    return helper(" + ", ".join(f"k{i}='v{i}'" for i in range(60)) + ")",
    ]
    _add_sym(g, symbol_id="p_fn", file_path="big.py", name="fn", line_start=6, line_end=7)

    long_ts = [
        "class BigService {",
        "  @Inject('TOK_" + "X" * 200 + "') private readonly svc: MissingSvc;",
        "  @OnEvent('evt." + ".".join(["*"] * 8) + "')",
        "  handle() {}",
        "  run() { this.ee.emit('evt." + ".".join(["sub"] * 8) + "'); " + "a." * 200 + "x(); }",
        "}",
    ]
    _add_sym(
        g,
        symbol_id="ts_cls",
        file_path="big.ts",
        name="BigService",
        kind="class",
        line_start=1,
        line_end=6,
        language="typescript",
        family="javascript",
    )
    _add_sym(
        g,
        symbol_id="ts_h",
        file_path="big.ts",
        name="handle",
        kind="method",
        parent_name="BigService",
        line_start=3,
        line_end=4,
        language="typescript",
        family="javascript",
    )

    long_php = [
        "<?php",
        "Route::get('/p', [Ctrl::class, 'act'])->middleware(["
        + ", ".join(f"'mw{i}'" for i in range(40))
        + "]);",
        "class Ctrl {",
        "  public function act() {",
        "    Db::query('" + "SELECT 1 " * 200 + "');",
        "    $x = '" + "A\\" * 120 + "';",
        "  }",
        "}",
    ]
    _add_sym(
        g,
        symbol_id="php_c",
        file_path="big.php",
        name="Ctrl",
        kind="class",
        line_start=3,
        line_end=8,
        language="php",
        family="php",
    )
    _add_sym(
        g,
        symbol_id="php_a",
        file_path="big.php",
        name="act",
        kind="method",
        parent_name="Ctrl",
        line_start=4,
        line_end=7,
        language="php",
        family="php",
    )

    long_java = [
        "@Aspect",
        "class BigAspect {",
        '  @Pointcut("' + "execution(* com.example..*(..)) || " * 25 + '@annotation(Audited)")',
        "  void pc() {}",
        '  @Around("pc()") void wrap() {}',
        "}",
        "class Target {",
        "  @Audited public void go() { " + "x." * 150 + "y(); }",
        "}",
    ]
    _add_sym(
        g,
        symbol_id="j_a",
        file_path="Big.java",
        name="BigAspect",
        kind="class",
        decorators=["@Aspect"],
        line_start=1,
        line_end=6,
        language="java",
        family="jvm",
    )
    _add_sym(
        g,
        symbol_id="j_pc",
        file_path="Big.java",
        name="pc",
        kind="method",
        parent_name="BigAspect",
        decorators=['@Pointcut("' + "execution(* a..*(..)) || " * 20 + '@annotation(Audited)")'],
        line_start=4,
        line_end=4,
        language="java",
        family="jvm",
    )
    _add_sym(
        g,
        symbol_id="j_w",
        file_path="Big.java",
        name="wrap",
        kind="method",
        parent_name="BigAspect",
        decorators=['@Around("pc()")'],
        line_start=5,
        line_end=5,
        language="java",
        family="jvm",
    )
    _add_sym(
        g,
        symbol_id="j_go",
        file_path="Big.java",
        name="go",
        kind="method",
        parent_name="Target",
        decorators=["@Audited"],
        line_start=8,
        line_end=8,
        language="java",
        family="jvm",
    )

    long_go = [
        "package main",
        "func setup() {",
        "  r" + ".With(mw)" * 80 + '.Get("/ok", handler)',
        "  // " + "r.GET( " * 200,
        "}",
        "func handler() {}",
    ]
    _add_sym(
        g,
        symbol_id="go_h",
        file_path="big.go",
        name="handler",
        line_start=6,
        line_end=6,
        language="go",
        family="go",
    )

    file_lines = {
        "big.py": long_py,
        "big.ts": long_ts,
        "big.php": long_php,
        "Big.java": long_java,
        "big.go": long_go,
    }
    syms_by_file = {fp: [g.symbols[s] for s in sids] for fp, sids in g.by_file.items()}

    t0 = time.perf_counter()
    apply_python_bridges(g, file_lines=file_lines, syms_by_file=syms_by_file)
    apply_node_php_bridges(g, file_lines=file_lines, syms_by_file=syms_by_file)
    apply_java_bridges(g, file_lines=file_lines, syms_by_file=syms_by_file)
    apply_go_bridges(g, file_lines=file_lines, syms_by_file=syms_by_file)
    apply_cross_service_bridges(g, file_lines=file_lines, syms_by_file=syms_by_file)
    bridge_dt = time.perf_counter() - t0

    assert bridge_dt < 1.0
    assert any(e.dst_id == "j_w" and e.edge_kind == "middleware" for e in g.out_edges["j_go"])
    assert g.symbols["go_h"].is_entrypoint is True
    _assert_graph_invariants(g, max_impls=8)
    assert time.perf_counter() - start_t < 2.0


# ===========================================================================
# 5. Cyclic inheritance, cyclic DI, cyclic router/pointcut/event graphs
# ===========================================================================


def test_cyclic_inheritance_and_di_graphs_zero_infinite_recursion(tmp_path: Path) -> None:
    graph = CallSupergraph(tmp_path)

    # 5a. Multi-language cyclic inheritance:
    # Python self-cycle & 3-cycle, TS 2-cycle, Java 2-cycle, PHP 2-cycle, C# 2-cycle, C++ 2-cycle,
    # Go mutual structural interfaces, Rust mutual impl traits
    _add_sym(
        graph,
        symbol_id="py_self",
        file_path="cyc.py",
        name="SelfNode",
        kind="class",
        signature="class SelfNode(SelfNode):",
        line_start=1,
        line_end=4,
    )
    _add_sym(
        graph,
        symbol_id="py_self_m",
        file_path="cyc.py",
        name="step",
        kind="method",
        parent_name="SelfNode",
        signature="def step(self, nxt: SelfNode):",
        line_start=2,
        line_end=4,
    )
    for idx, (cname, base) in enumerate(
        [("PyA", "PyC"), ("PyB", "PyA"), ("PyC", "PyB")],
        start=1,
    ):
        cls_start = 10 * idx + 1
        meth_line = cls_start + 2 if cname == "PyA" else cls_start + 1
        _add_sym(
            graph,
            symbol_id=f"py_c{idx}",
            file_path="cyc.py",
            name=cname,
            kind="class",
            signature=f"class {cname}({base}, ModelViewSet):",
            line_start=cls_start,
            line_end=cls_start + 3,
        )
        _add_sym(
            graph,
            symbol_id=f"py_m{idx}",
            file_path="cyc.py",
            name="list",
            kind="method",
            parent_name=cname,
            signature="def list(self, request):",
            line_start=meth_line,
            line_end=meth_line,
        )

    for cname, _base, lang, fam, fp, sig in [
        ("TsA", "TsB", "typescript", "javascript", "cyc.ts", "class TsA extends TsB {"),
        ("TsB", "TsA", "typescript", "javascript", "cyc.ts", "class TsB extends TsA {"),
        ("JvA", "JvB", "java", "jvm", "Cyc.java", "class JvA extends JvB {"),
        ("JvB", "JvA", "java", "jvm", "Cyc.java", "class JvB extends JvA {"),
        ("PhpA", "PhpB", "php", "php", "cyc.php", "class PhpA extends PhpB {"),
        ("PhpB", "PhpA", "php", "php", "cyc.php", "class PhpB extends PhpA {"),
        ("CsA", "CsB", "csharp", "dotnet", "Cyc.cs", "class CsA(CsB dep) : CsB {"),
        ("CsB", "CsA", "csharp", "dotnet", "Cyc.cs", "class CsB(CsA dep) : CsA {"),
        ("CppA", "CppB", "cpp", "native", "cyc.hpp", "class CppA : public CppB {"),
        ("CppB", "CppA", "cpp", "native", "cyc.hpp", "class CppB : public CppA {"),
    ]:
        _add_sym(
            graph,
            symbol_id=f"cls_{cname}",
            file_path=fp,
            name=cname,
            kind="class",
            signature=sig,
            language=lang,
            family=fam,
            line_start=1,
            line_end=10,
        )
        _add_sym(
            graph,
            symbol_id=f"m_{cname}",
            file_path=fp,
            name="exec",
            kind="method",
            parent_name=cname,
            signature="void exec()",
            language=lang,
            family=fam,
            line_start=3,
            line_end=5,
        )

    # Go structural interfaces & structs
    _add_sym(
        graph,
        symbol_id="go_i1",
        file_path="cyc.go",
        name="I1",
        kind="interface",
        signature="type I1 interface {",
        language="go",
        family="go",
        line_start=1,
        line_end=3,
    )
    _add_sym(
        graph,
        symbol_id="go_i2",
        file_path="cyc.go",
        name="I2",
        kind="interface",
        signature="type I2 interface {",
        language="go",
        family="go",
        line_start=4,
        line_end=6,
    )
    _add_sym(
        graph,
        symbol_id="go_s1",
        file_path="cyc.go",
        name="S1",
        kind="struct",
        signature="type S1 struct {",
        language="go",
        family="go",
        line_start=7,
        line_end=9,
    )
    _add_sym(
        graph,
        symbol_id="go_s1_m",
        file_path="cyc.go",
        name="Do",
        kind="method",
        parent_name="S1",
        signature="func (s *S1) Do()",
        language="go",
        family="go",
        line_start=10,
        line_end=14,
    )

    # Rust traits + mutual references
    _add_sym(
        graph,
        symbol_id="rs_t1",
        file_path="cyc.rs",
        name="T1",
        kind="interface",
        signature="pub trait T1 {",
        language="rust",
        family="rust",
        line_start=1,
        line_end=3,
    )
    _add_sym(
        graph,
        symbol_id="rs_s1",
        file_path="cyc.rs",
        name="R1",
        kind="struct",
        signature="pub struct R1 {",
        language="rust",
        family="rust",
        line_start=4,
        line_end=6,
    )
    _add_sym(
        graph,
        symbol_id="rs_s1_m",
        file_path="cyc.rs",
        name="run",
        kind="method",
        parent_name="R1",
        signature="fn run(&self)",
        language="rust",
        family="rust",
        line_start=7,
        line_end=9,
    )

    # Populate _file_lines directly so bridges and polymorphic resolver can read lines without disk
    graph._file_lines = {
        "cyc.py": [
            "class SelfNode(SelfNode):",
            "    def step(self, nxt: SelfNode):",
            "        self.nxt = nxt",
            "        return self.nxt.step(nxt)",
        ]
        + [""] * 6
        + [
            "class PyA(PyC, ModelViewSet):",
            "    permission_classes = [IsAuthenticated]",
            "    def list(self, request): return 1",
        ]
        + [""] * 7
        + [
            "class PyB(PyA, ModelViewSet):",
            "    def list(self, request): return 2",
        ]
        + [""] * 8
        + [
            "class PyC(PyB, ModelViewSet):",
            "    def list(self, request): return 3",
        ],
        "cyc.ts": [
            "class TsA extends TsB {",
            "  constructor(private b: TsB) {}",
            "  exec() { return this.b.exec(); }",
            "}",
            "class TsB extends TsA {",
            "  constructor(private a: TsA) {}",
            "  exec() { return this.a.exec(); }",
            "}",
        ],
        "Cyc.java": [
            "@Aspect",
            "class JvA extends JvB {",
            "  @Autowired JvB b;",
            '  @Pointcut("pcB()") void pcA() {}',
            '  @Before("pcB()") void exec() { b.exec(); }',
            "}",
            "@Aspect",
            "class JvB extends JvA {",
            "  @Autowired JvA a;",
            '  @Pointcut("pcA()") void pcB() {}',
            '  @Around("pcA()") void exec() { a.exec(); }',
            "}",
        ],
        "cyc.php": [
            "<?php",
            "class PhpA extends PhpB {",
            "  private PhpB $b;",
            "  public function exec() { $this->b->exec(); }",
            "}",
            "class PhpB extends PhpA {",
            "  private PhpA $a;",
            "  public function exec() { $this->a->exec(); }",
            "}",
        ],
        "Cyc.cs": [
            "namespace App.Cyc;",
            "class CsA(CsB dep) : CsB { void exec() {} }",
            "class CsB(CsA dep) : CsA { void exec() {} }",
        ],
        "cyc.hpp": [
            "class CppA : public CppB { void exec(); };",
            "class CppB : public CppA { void exec(); };",
        ],
        "cyc.go": [
            "type I1 interface {",
            "  Do()",
            "}",
            "type I2 interface {",
            "  Do()",
            "}",
            "type S1 struct {",
            "  self *S1",
            "}",
            "func (s *S1) Do() {",
            "  r1 := r2.With(mw1)",
            "  r2 := r1.With(mw2)",
            "  r1.GET('/cyc', s.self.Do)",
            "}",
        ],
        "cyc.rs": [
            "pub trait T1 { fn run(&self); }",
            "pub struct R1 { r: R1 }",
            "impl T1 for R1 {}",
            "impl R1 { fn run(&self) {} }",
        ],
    }

    build_polymorphic_edges(graph, max_impls_per_interface=4)
    # SelfNode must NOT list itself in class_impls; PyA/PyB/PyC cycle must terminate & stay acyclic in lists
    assert "py_self" not in graph.class_impls.get("py_self", [])
    for cid in ("py_c1", "py_c2", "py_c3"):
        assert cid not in graph.class_impls.get(cid, [])
        assert set(graph.class_impls.get(cid, [])) <= {"py_c1", "py_c2", "py_c3"} - {cid}
    assert "go_s1" in graph.class_impls.get("go_i1", [])
    assert "go_s1" in graph.class_impls.get("go_i2", [])
    assert "rs_s1" in graph.class_impls.get("rs_t1", [])

    file_lang = {
        "cyc.py": "python",
        "cyc.ts": "typescript",
        "Cyc.java": "java",
        "cyc.php": "php",
        "Cyc.cs": "csharp",
        "cyc.hpp": "cpp",
        "cyc.go": "go",
        "cyc.rs": "rust",
    }
    unresolved = [
        ("py_self_m", "cyc.py", "step", "self.nxt", 4),
        ("m_TsA", "cyc.ts", "exec", "this.b", 3),
        ("m_TsB", "cyc.ts", "exec", "this.a", 7),
        ("m_JvA", "Cyc.java", "exec", "b", 5),
        ("m_JvB", "Cyc.java", "exec", "a", 11),
        ("m_PhpA", "cyc.php", "exec", "$this->b", 4),
        ("m_PhpB", "cyc.php", "exec", "$this->a", 8),
        ("go_s1_m", "cyc.go", "Do", "s.self", 13),
    ]
    build_di_middleware_and_events(
        graph,
        file_lang,
        unresolved,
        max_impls_per_interface=4,
        resolved_qualified_edges=[("m_TsA", "cyc.ts", "m_TsB", "this.b", 3)],
    )
    build_ambiguous_edges(graph, unresolved, max_impls_per_interface=4)

    _assert_graph_invariants(graph, max_impls=4)
    # Verify cyclic DI edges were actually wired (not silently dropped!)
    assert any(
        e.dst_id == "m_TsB" and e.edge_kind == "di_binding" for e in graph.out_edges["m_TsA"]
    )
    assert any(
        e.dst_id == "m_JvB" and e.edge_kind == "di_binding" for e in graph.out_edges["m_JvA"]
    )
    assert any(
        e.dst_id == "m_PhpB" and e.edge_kind == "di_binding" for e in graph.out_edges["m_PhpA"]
    )
    # Inherited permission_classes across cyclic PyA -> PyB -> PyC -> PyA
    assert graph._bridge_guards.get("py_m2") or graph._bridge_guards.get("py_m3")


# ===========================================================================
# 6. bridge_resolver_pkg, cross_service_pkg, node_php_pkg targeted edge cases
# ===========================================================================


def test_bridge_resolver_pkg_direct_module_coverage(tmp_path: Path) -> None:
    graph = CallSupergraph(tmp_path)
    cls_rust = _add_sym(
        graph,
        symbol_id="rs_ctrl",
        file_path="src/api/users.rs",
        name="UserApi",
        kind="struct",
        language="rust",
        family="rust",
        line_start=1,
        line_end=5,
    )
    fn_rust = _add_sym(
        graph,
        symbol_id="rs_get",
        file_path="src/api/users.rs",
        name="get_user",
        kind="function",
        signature="async fn get_user(Path(id): Path<u64>, svc: Arc<UserSvc>)",
        language="rust",
        family="rust",
        line_start=6,
        line_end=10,
    )
    fn_rust_caller = _add_sym(
        graph,
        symbol_id="rs_routes",
        file_path="src/main.rs",
        name="routes",
        kind="function",
        signature="fn routes()",
        language="rust",
        family="rust",
        line_start=1,
        line_end=5,
    )
    graph._file_lines = {
        "src/api/users.rs": [
            "pub struct UserApi {",
            "  pub(crate) svc: Arc<UserSvc>,",
            "}",
            "#[axum::get('/users')]",
            "async fn get_user(Path(id): Path<u64>, svc: Arc<UserSvc>) {",
            "  let local: Box<UserApi> = UserApi::new();",
            "}",
        ],
        "src/main.rs": [
            "fn routes() {",
            '  Router::new().route("/users", axum::routing::get(crate::api::users::get_user));',
            "}",
        ],
    }

    var_types: dict[tuple[str, str], list[str]] = defaultdict(list)
    emitters: dict[str, list[tuple[str, int]]] = defaultdict(list)
    listeners: dict[str, list[tuple[str, int]]] = defaultdict(list)
    spring_emitters: dict[str, list[tuple[str, int]]] = defaultdict(list)
    spring_listeners: dict[str, list[tuple[str, int]]] = defaultdict(list)
    spring_async_ids: set[str] = set()
    spring_filter_mids: list[str] = []
    mw_by_file: dict[str, list[str]] = defaultdict(list)

    def rec_field(scope: str, f: str, t: str) -> None:
        graph._di_field_types[(scope, f)].append(t)

    def rec_var(sid: str, v: str, t: str) -> None:
        var_types[(sid, v)].append(t)

    collect_symbol_annotations(
        graph,
        "src/api/users.rs",
        "rust",
        graph._file_lines["src/api/users.rs"],
        [cls_rust.symbol_id, fn_rust.symbol_id],
        {"UserApi": cls_rust.symbol_id},
        rec_field,
        rec_var,
    )
    collect_class_and_route_annotations(
        graph,
        "src/main.rs",
        "rust",
        "\n".join(graph._file_lines["src/main.rs"]),
        graph._file_lines["src/main.rs"],
        [fn_rust_caller.symbol_id],
        {},
        rec_field,
        rec_var,
        mw_by_file,
    )
    collect_events_async_and_filters(
        graph,
        "src/api/users.rs",
        "rust",
        "\n".join(graph._file_lines["src/api/users.rs"]),
        graph._file_lines["src/api/users.rs"],
        [cls_rust.symbol_id, fn_rust.symbol_id],
        {"UserApi": cls_rust.symbol_id},
        var_types,
        emitters,
        listeners,
        spring_emitters,
        spring_listeners,
        spring_async_ids,
        spring_filter_mids,
    )

    assert (
        resolve_rust_module_target(graph, "src/main.rs", "crate::api::users", "get_user")
        == "rs_get"
    )
    assert resolve_rust_handler_ref(graph, "src/main.rs", "crate::api::users::get_user") == "rs_get"
    assert resolve_rust_module_target(graph, "src/api/users.rs", "self", "get_user") == "rs_get"
    assert resolve_rust_module_target(graph, "src/api/users.rs", "super::super", "missing") is None
    assert resolve_rust_module_target(graph, "src/main.rs", ":::", "x") is None
    assert find_preferred_symbol(graph, "src/main.rs", "get_user") == "rs_get"
    assert resolve_type_ids(graph, "src/api/users.rs", "UserApi", "rust") == ["rs_ctrl"]
    assert (
        link_member_call(graph, "rs_routes", "src/main.rs", "missing", ["UserApi"], 2, "rust", 4)
        is False
    )
    link_middleware_target(graph, "rs_routes", "src/main.rs", "log", 2)  # generic utility skipped
    assert fn_rust.is_entrypoint is True
    assert any(e.dst_id == "rs_get" for e in graph.out_edges["rs_routes"])


def test_cross_service_repo_guardrails_and_manifest_invariants(tmp_path: Path) -> None:
    repo = tmp_path / "xs_repo"
    repo.mkdir()
    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    (repo / "tests" / "test_ignore.proto").write_text("service Ignored { rpc X (A) returns (B); }")
    (repo / "src" / "real.proto").write_text(
        "syntax='proto3';\nservice Real { rpc Ping (Req) returns (Resp); }\n"
    )
    (repo / "oversized.proto").write_bytes(b"a" * 1024)

    # Symlink escape test (must be skipped by _walk_repo_files)
    outside = tmp_path / "secret.proto"
    outside.write_text("service Leak { rpc Grab (A) returns (B); }")
    (repo / "src" / "leak.proto").symlink_to(outside)

    walked = _walk_repo_files(repo, skip_tests=True)
    walked_rels = [rel for rel, _ in walked]
    assert "src/real.proto" in walked_rels
    assert "tests/test_ignore.proto" not in walked_rels
    assert "src/leak.proto" not in walked_rels

    assert _read_bounded_text(repo / "oversized.proto", max_bytes=100) == ""
    assert _safe_rel("/workspace/a/b.py", repo) == "a/b.py"
    assert _safe_rel("../etc/passwd", repo) == ""
    assert _safe_rel("a\x00b.py", repo) == ""

    protos = parse_proto_services(repo)
    assert [p["service"] for p in protos] == ["Real"]

    # Loopback docker-compose ports must NOT be flagged; 0.0.0.0/unscoped sensitive ports MUST be flagged
    (repo / "docker-compose.yml").write_text(
        "services:\n"
        "  safe_redis:\n"
        "    ports:\n"
        "      - '127.0.0.1:6379:6379'\n"
        "      - '[::1]:5432:5432'\n"
        "      - host_ip: localhost\n"
        "        published: 3306\n"
        "  unsafe_db:\n"
        "    privileged: true\n"
        "    network_mode: host\n"
        "    ports:\n"
        "      - '0.0.0.0:6379:6379'\n",
        encoding="utf-8",
    )
    (repo / "k8s").mkdir()
    (repo / "k8s" / "rbac.yaml").write_text(
        "apiVersion: rbac.authorization.k8s.io/v1\n"
        "kind: ClusterRoleBinding\n"
        "roleRef:\n"
        "  name: cluster-admin\n"
        "---\n"
        "kind: Role\n"
        "rules:\n"
        "  - verbs:\n"
        "      - '*'\n",
        encoding="utf-8",
    )
    findings = scan_infra_manifests(repo)
    rule_ids = [f["rule_id"] for f in findings]
    assert "infra-privileged-container" in rule_ids
    assert "infra-host-network" in rule_ids
    assert "infra-exposed-sensitive-port" in rule_ids
    assert "infra-k8s-cluster-admin-binding" in rule_ids
    assert "infra-k8s-wildcard-rbac" in rule_ids
    assert all(
        "6379" in f["detail"] for f in findings if f["rule_id"] == "infra-exposed-sensitive-port"
    )
    assert len(scan_infra_manifests(repo, max_findings=2)) == 2


def test_php_and_nextjs_security_and_determinism_invariants(tmp_path: Path) -> None:
    def _run_once(
        tag: str,
    ) -> tuple[set[tuple[str, str, str, int]], list[dict[str, Any]], list[dict[str, Any]]]:
        root = tmp_path / tag
        root.mkdir()
        graph = CallSupergraph(root)
        php_lines = [
            "<?php",
            "Route::get('/safe', [Ctrl::class, 'safeOp'])->middleware(['auth:api']);",
            "Route::get('/vuln', [Ctrl::class, 'vulnOp']);",
            "class AuthMiddleware { public function handle($r, $next) {} }",
            "class Ctrl {",
            "  public function __construct() {",
            "    $this->middleware('auth')->only(['safeOp']);",
            "  }",
            "  public function safeOp($id) {",
            "    Db::query('SELECT * FROM users WHERE id = ?', [$id]);",
            "  }",
            "  public function vulnOp($id) {",
            '    Db::query("SELECT * FROM users WHERE id = $id");',
            "  }",
            "}",
        ]
        ts_lines = [
            "'use server';",
            "export async function createUser(data: any) {}",
        ]
        client_lines = [
            "import { createUser } from './actions';",
            "export function Form() {",
            "  return <form action={createUser} />;",
            "}",
        ]
        _add_sym(
            graph,
            symbol_id="mw",
            file_path="app.php",
            name="AuthMiddleware",
            kind="class",
            language="php",
            family="php",
            line_start=4,
            line_end=4,
        )
        _add_sym(
            graph,
            symbol_id="mw_h",
            file_path="app.php",
            name="handle",
            kind="method",
            parent_name="AuthMiddleware",
            language="php",
            family="php",
            line_start=4,
            line_end=4,
        )
        _add_sym(
            graph,
            symbol_id="ctrl",
            file_path="app.php",
            name="Ctrl",
            kind="class",
            language="php",
            family="php",
            line_start=5,
            line_end=15,
        )
        _add_sym(
            graph,
            symbol_id="ctor",
            file_path="app.php",
            name="__construct",
            kind="method",
            parent_name="Ctrl",
            language="php",
            family="php",
            line_start=6,
            line_end=8,
        )
        _add_sym(
            graph,
            symbol_id="safe",
            file_path="app.php",
            name="safeOp",
            kind="method",
            parent_name="Ctrl",
            language="php",
            family="php",
            line_start=9,
            line_end=11,
        )
        _add_sym(
            graph,
            symbol_id="vuln",
            file_path="app.php",
            name="vulnOp",
            kind="method",
            parent_name="Ctrl",
            language="php",
            family="php",
            line_start=12,
            line_end=14,
        )
        _add_sym(
            graph,
            symbol_id="act",
            file_path="actions.ts",
            name="createUser",
            kind="function",
            signature="export async function createUser(data: any)",
            language="typescript",
            family="javascript",
            line_start=2,
            line_end=2,
        )
        _add_sym(
            graph,
            symbol_id="form",
            file_path="form.tsx",
            name="Form",
            kind="function",
            signature="export function Form()",
            language="typescript",
            family="javascript",
            line_start=2,
            line_end=4,
        )
        graph.imports_by_file["form.tsx"].append(("./actions", "createUser", None, "actions.ts"))

        fl = {"app.php": php_lines, "actions.ts": ts_lines, "form.tsx": client_lines}
        sbf = {fp: [graph.symbols[s] for s in sids] for fp, sids in graph.by_file.items()}
        apply_node_php_bridges(graph, file_lines=fl, syms_by_file=sbf)
        _assert_graph_invariants(graph, max_impls=8)
        return (
            _edge_signature_set(graph),
            list(graph._bridge_guards.get("safe", ())),
            list(graph._bridge_metadata.get("thinkphp_dynamic_sql", ())),
        )

    edges1, guards1, meta1 = _run_once("run1")
    edges2, guards2, meta2 = _run_once("run2")
    assert edges1 == edges2
    assert guards1 == guards2
    assert meta1 == meta2
    assert ("form", "act", "async_task", 3) in edges1
    assert any(g["kind"] == "auth_check" for g in guards1)
    assert any(g["kind"] == "sanitizer" for g in guards1)
    assert len(meta1) == 1
    assert meta1[0]["cwe_id"] == "CWE-89"
    assert meta1[0]["symbol"] == "Ctrl.vulnOp"
    assert _file_has_top_level_use_server(["// comment", "/* block */", "'use server';"]) is True
    assert _file_has_top_level_use_server(["const x = 1;", "'use server';"]) is False
    sym_inline = _SymbolNode(
        "s",
        "x.ts",
        "fn",
        "fn",
        "function",
        None,
        "async function fn()",
        1,
        3,
        [],
        "typescript",
        "javascript",
        False,
        False,
    )
    assert (
        _symbol_has_inline_use_server(["async function fn() {", "  'use server';", "}"], sym_inline)
        is True
    )
    assert _resolve_py_symbol(CallSupergraph(tmp_path), "x.py", "") is None


def test_cross_service_and_java_quartz_cyclic_and_malformed_fuzz(tmp_path: Path) -> None:
    repo = tmp_path / "svc_mesh"
    repo.mkdir()
    (repo / "orders.proto").write_text(
        'syntax = "proto3";\n'
        "package orders;\n"
        "service OrderService {\n"
        "  rpc CreateOrder (OrderReq) returns (OrderResp);\n"
        "}\n",
        encoding="utf-8",
    )

    graph = CallSupergraph(repo)
    svc_a_lines = [
        "import org.apache.dubbo.config.annotation.DubboReference;",
        "import org.apache.dubbo.config.annotation.DubboService;",
        '@FeignClient(name = "svc-b", path = "/api/b")',
        "interface SvcBClient {",
        '  @PostMapping("/ping") String ping();',
        "}",
        "@RestController",
        '@RequestMapping("/api/a")',
        "class SvcACtrl {",
        "  @Autowired private SvcBClient bClient;",
        "  @DubboReference private PayApi payApi;",
        '  @GetMapping("/start")',
        "  public String start() {",
        '    kafkaTemplate.send("topic.orders", "1");',
        '    rabbitTemplate.convertAndSend("q.notify", "1");',
        "    JobBuilder.newJob(NightlyJob.class);",
        "    payApi.charge();",
        "    return bClient.ping();",
        "  }",
        "}",
        "@DubboService",
        "class BillingImpl implements BillingApi {",
        "  public void settle() {}",
        "}",
        "class AbstractBaseJob implements Job {",
        "  public void execute(Object ctx) {}",
        "}",
        "class NightlyJob extends AbstractBaseJob {",
        "  public void doExecute() {}",
        "}",
    ]
    svc_b_lines = [
        "import org.apache.dubbo.config.annotation.DubboReference;",
        "import org.apache.dubbo.config.annotation.DubboService;",
        '@FeignClient(name = "svc-a", path = "/api/a")',
        "interface SvcAClient {",
        '  @GetMapping("/start") String start();',
        "}",
        "@RestController",
        '@RequestMapping("/api/b")',
        "class SvcBCtrl {",
        "  @Autowired private SvcAClient aClient;",
        '  @PostMapping("/ping")',
        "  public String ping() { return aClient.start(); }",
        '  @KafkaListener(topics = "topic.orders")',
        "  public void onOrder(String msg) {}",
        '  @RabbitListener(queues = "q.notify")',
        "  public void onNotify(String msg) {}",
        "}",
        "@DubboService",
        "class PayImpl implements PayApi {",
        "  @DubboReference private BillingApi billing;",
        "  public void charge() { billing.settle(); }",
        "}",
    ]
    py_grpc_srv_lines = [
        "class OrderServiceServicer:",
        "    def CreateOrder(self, req, ctx):",
        "        return None",
    ]
    py_grpc_cli_lines = [
        "def trigger_grpc(channel, req):",
        "    stub = OrderServiceStub(channel)",
        "    return stub.CreateOrder(req)",
    ]

    # Service A Java symbols
    _add_sym(
        graph,
        symbol_id="j_bcli",
        file_path="SvcA.java",
        name="SvcBClient",
        kind="interface",
        line_start=3,
        line_end=6,
        language="java",
        family="jvm",
    )
    _add_sym(
        graph,
        symbol_id="j_bcli_ping",
        file_path="SvcA.java",
        name="ping",
        kind="method",
        parent_name="SvcBClient",
        line_start=5,
        line_end=5,
        language="java",
        family="jvm",
        is_declaration=True,
    )
    _add_sym(
        graph,
        symbol_id="j_actrl",
        file_path="SvcA.java",
        name="SvcACtrl",
        kind="class",
        line_start=7,
        line_end=20,
        language="java",
        family="jvm",
    )
    _add_sym(
        graph,
        symbol_id="j_start",
        file_path="SvcA.java",
        name="start",
        kind="method",
        parent_name="SvcACtrl",
        line_start=12,
        line_end=19,
        language="java",
        family="jvm",
    )
    _add_sym(
        graph,
        symbol_id="j_bill",
        file_path="SvcA.java",
        name="BillingImpl",
        kind="class",
        signature="class BillingImpl implements BillingApi {",
        line_start=21,
        line_end=24,
        language="java",
        family="jvm",
    )
    _add_sym(
        graph,
        symbol_id="j_settle",
        file_path="SvcA.java",
        name="settle",
        kind="method",
        parent_name="BillingImpl",
        line_start=23,
        line_end=23,
        language="java",
        family="jvm",
    )
    _add_sym(
        graph,
        symbol_id="j_abs_job",
        file_path="SvcA.java",
        name="AbstractBaseJob",
        kind="class",
        signature="class AbstractBaseJob implements Job {",
        line_start=25,
        line_end=27,
        language="java",
        family="jvm",
    )
    _add_sym(
        graph,
        symbol_id="j_abs_exec",
        file_path="SvcA.java",
        name="execute",
        kind="method",
        parent_name="AbstractBaseJob",
        line_start=26,
        line_end=26,
        language="java",
        family="jvm",
    )
    _add_sym(
        graph,
        symbol_id="j_night_job",
        file_path="SvcA.java",
        name="NightlyJob",
        kind="class",
        signature="class NightlyJob extends AbstractBaseJob {",
        line_start=28,
        line_end=30,
        language="java",
        family="jvm",
    )
    _add_sym(
        graph,
        symbol_id="j_night_do",
        file_path="SvcA.java",
        name="doExecute",
        kind="method",
        parent_name="NightlyJob",
        line_start=29,
        line_end=29,
        language="java",
        family="jvm",
    )

    # Service B Java symbols
    _add_sym(
        graph,
        symbol_id="j_acli",
        file_path="SvcB.java",
        name="SvcAClient",
        kind="interface",
        line_start=3,
        line_end=6,
        language="java",
        family="jvm",
    )
    _add_sym(
        graph,
        symbol_id="j_acli_start",
        file_path="SvcB.java",
        name="start",
        kind="method",
        parent_name="SvcAClient",
        line_start=5,
        line_end=5,
        language="java",
        family="jvm",
        is_declaration=True,
    )
    _add_sym(
        graph,
        symbol_id="j_bctrl",
        file_path="SvcB.java",
        name="SvcBCtrl",
        kind="class",
        line_start=7,
        line_end=17,
        language="java",
        family="jvm",
    )
    _add_sym(
        graph,
        symbol_id="j_ping",
        file_path="SvcB.java",
        name="ping",
        kind="method",
        parent_name="SvcBCtrl",
        line_start=11,
        line_end=12,
        language="java",
        family="jvm",
    )
    _add_sym(
        graph,
        symbol_id="j_kaf",
        file_path="SvcB.java",
        name="onOrder",
        kind="method",
        parent_name="SvcBCtrl",
        line_start=13,
        line_end=14,
        language="java",
        family="jvm",
    )
    _add_sym(
        graph,
        symbol_id="j_rab",
        file_path="SvcB.java",
        name="onNotify",
        kind="method",
        parent_name="SvcBCtrl",
        line_start=15,
        line_end=16,
        language="java",
        family="jvm",
    )
    _add_sym(
        graph,
        symbol_id="j_pay",
        file_path="SvcB.java",
        name="PayImpl",
        kind="class",
        signature="class PayImpl implements PayApi {",
        line_start=18,
        line_end=22,
        language="java",
        family="jvm",
    )
    _add_sym(
        graph,
        symbol_id="j_charge",
        file_path="SvcB.java",
        name="charge",
        kind="method",
        parent_name="PayImpl",
        line_start=21,
        line_end=21,
        language="java",
        family="jvm",
    )

    # Python gRPC client & server
    _add_sym(
        graph,
        symbol_id="py_srv_cls",
        file_path="grpc_srv.py",
        name="OrderServiceServicer",
        kind="class",
        line_start=1,
        line_end=3,
    )
    _add_sym(
        graph,
        symbol_id="py_srv_m",
        file_path="grpc_srv.py",
        name="CreateOrder",
        kind="method",
        parent_name="OrderServiceServicer",
        line_start=2,
        line_end=3,
    )
    _add_sym(
        graph,
        symbol_id="py_cli",
        file_path="grpc_cli.py",
        name="trigger_grpc",
        kind="function",
        line_start=1,
        line_end=3,
    )

    # Cyclic Quartz class_impls between NightlyJob and AbstractBaseJob
    graph.class_impls["j_abs_job"] = ["j_night_job"]
    graph.class_impls["j_night_job"] = ["j_abs_job"]

    file_lines = {
        "SvcA.java": svc_a_lines,
        "SvcB.java": svc_b_lines,
        "grpc_srv.py": py_grpc_srv_lines,
        "grpc_cli.py": py_grpc_cli_lines,
    }
    syms_by_file = {fp: [graph.symbols[s] for s in sids] for fp, sids in graph.by_file.items()}

    apply_java_bridges(graph, file_lines=file_lines, syms_by_file=syms_by_file)
    stats = apply_cross_service_bridges(graph, file_lines=file_lines, syms_by_file=syms_by_file)

    assert set(stats.keys()) == {
        "feign_edges",
        "dubbo_edges",
        "grpc_edges",
        "mq_edges",
        "infra_findings",
    }
    assert stats["feign_edges"] >= 2
    assert stats["dubbo_edges"] >= 2
    assert stats["grpc_edges"] >= 1
    assert stats["mq_edges"] >= 2
    assert any(
        e.dst_id == "j_abs_exec" and e.edge_kind == "async_task" for e in graph.out_edges["j_start"]
    )
    assert any(
        e.dst_id == "j_night_do" and e.edge_kind == "polymorphic_impl"
        for e in graph.out_edges["j_abs_exec"]
    )
    assert any(
        e.dst_id == "j_kaf" and e.edge_kind == "message_queue" for e in graph.out_edges["j_start"]
    )
    assert any(
        e.dst_id == "j_rab" and e.edge_kind == "message_queue" for e in graph.out_edges["j_start"]
    )
    assert any(
        e.dst_id == "py_srv_m" and e.edge_kind == "rpc_call" for e in graph.out_edges["py_cli"]
    )
    _assert_graph_invariants(graph, max_impls=8)


def test_events_signals_grpc_go_and_native_fnptr_fuzz(tmp_path: Path) -> None:
    graph = CallSupergraph(tmp_path)

    # Native C header declaration -> impl + fnptr assignment
    _add_sym(
        graph,
        symbol_id="c_decl",
        file_path="ops.h",
        name="run_op",
        kind="function",
        signature="void run_op(int x);",
        language="c",
        family="native",
        line_start=1,
        line_end=1,
        is_declaration=True,
    )
    _add_sym(
        graph,
        symbol_id="c_impl",
        file_path="ops.c",
        name="run_op",
        kind="function",
        signature="void run_op(int x)",
        language="c",
        family="native",
        line_start=2,
        line_end=4,
    )
    _add_sym(
        graph,
        symbol_id="c_caller",
        file_path="ops.c",
        name="dispatch_op",
        kind="function",
        signature="void dispatch_op(void)",
        language="c",
        family="native",
        line_start=5,
        line_end=8,
    )
    graph.imports_by_file["ops.c"].append(("ops.h", None, None, "ops.h"))

    # Python Django signals + Celery + Thread lambda + DRF @action permission override
    _add_sym(
        graph,
        symbol_id="py_sig_recv",
        file_path="sig.py",
        name="on_user_saved",
        line_start=2,
        line_end=3,
    )
    _add_sym(
        graph,
        symbol_id="py_sig_emit",
        file_path="sig.py",
        name="create_user",
        line_start=4,
        line_end=9,
    )
    _add_sym(
        graph,
        symbol_id="py_celery_fn",
        file_path="sig.py",
        name="send_welcome",
        line_start=10,
        line_end=11,
    )
    _add_sym(
        graph,
        symbol_id="py_user_cls",
        file_path="sig.py",
        name="User",
        kind="class",
        line_start=12,
        line_end=13,
    )

    # Go gRPC + Echo router + errgroup + Chi Mount
    _add_sym(
        graph,
        symbol_id="go_srv_cls",
        file_path="srv.go",
        name="GreeterImpl",
        kind="struct",
        language="go",
        family="go",
        line_start=2,
        line_end=3,
    )
    _add_sym(
        graph,
        symbol_id="go_rpc_m",
        file_path="srv.go",
        name="SayHello",
        kind="method",
        parent_name="GreeterImpl",
        signature="func (g *GreeterImpl) SayHello()",
        language="go",
        family="go",
        line_start=4,
        line_end=5,
    )
    _add_sym(
        graph,
        symbol_id="go_mw",
        file_path="srv.go",
        name="grpcAuth",
        kind="function",
        language="go",
        family="go",
        line_start=6,
        line_end=7,
    )
    _add_sym(
        graph,
        symbol_id="go_boot",
        file_path="srv.go",
        name="bootServer",
        kind="function",
        language="go",
        family="go",
        line_start=8,
        line_end=15,
    )
    _add_sym(
        graph,
        symbol_id="go_echo_h",
        file_path="srv.go",
        name="echoHandler",
        kind="function",
        language="go",
        family="go",
        line_start=16,
        line_end=17,
    )

    # JS/TS promise + timer + BullMQ WorkerHost
    _add_sym(
        graph,
        symbol_id="js_cb",
        file_path="jobs.ts",
        name="onDone",
        kind="function",
        language="typescript",
        family="javascript",
        line_start=1,
        line_end=2,
    )
    _add_sym(
        graph,
        symbol_id="js_start",
        file_path="jobs.ts",
        name="startJob",
        kind="function",
        language="typescript",
        family="javascript",
        line_start=3,
        line_end=8,
    )
    _add_sym(
        graph,
        symbol_id="js_proc_cls",
        file_path="jobs.ts",
        name="MailProcessor",
        kind="class",
        language="typescript",
        family="javascript",
        line_start=9,
        line_end=12,
    )
    _add_sym(
        graph,
        symbol_id="js_proc_m",
        file_path="jobs.ts",
        name="process",
        kind="method",
        parent_name="MailProcessor",
        language="typescript",
        family="javascript",
        line_start=10,
        line_end=11,
    )

    # Spring @EventListener + @Async + OncePerRequestFilter
    _add_sym(
        graph,
        symbol_id="jv_flt_cls",
        file_path="App.java",
        name="SecFilter",
        kind="class",
        signature="class SecFilter extends OncePerRequestFilter {",
        language="java",
        family="jvm",
        line_start=1,
        line_end=3,
    )
    _add_sym(
        graph,
        symbol_id="jv_flt_m",
        file_path="App.java",
        name="doFilterInternal",
        kind="method",
        parent_name="SecFilter",
        language="java",
        family="jvm",
        line_start=2,
        line_end=2,
    )
    _add_sym(
        graph,
        symbol_id="jv_ctrl_m",
        file_path="App.java",
        name="pub",
        kind="method",
        decorators=["@PostMapping('/pub')"],
        language="java",
        family="jvm",
        line_start=4,
        line_end=7,
    )
    _add_sym(
        graph,
        symbol_id="jv_ev_m",
        file_path="App.java",
        name="onEv",
        kind="method",
        decorators=["@EventListener(OrderEv.class)", "@Async"],
        language="java",
        family="jvm",
        line_start=8,
        line_end=10,
    )

    graph._file_lines = {
        "ops.h": ["void run_op(int x);"],
        "ops.c": [
            '#include "ops.h"',
            "void run_op(int x) {",
            "  return;",
            "}",
            "void dispatch_op(void) {",
            "  ops.cb = run_op;",
            "  ops.cb(1);",
            "}",
        ],
        "sig.py": [
            "@receiver(post_save, sender=User)",
            "def on_user_saved(sender, instance, **kw):",
            "    pass",
            "def create_user():",
            "    u = User()",
            "    u.save()",
            "    send_welcome.delay(1)",
            "    Thread(target=lambda: send_welcome(1))",
            "    return u",
            "def send_welcome(uid):",
            "    pass",
            "class User:",
            "    pass",
        ],
        "srv.go": [
            'import "github.com/labstack/echo/v4"',
            "type GreeterImpl struct{}",
            "",
            "func (g *GreeterImpl) SayHello() {",
            "}",
            "func grpcAuth() {}",
            "",
            "func bootServer() {",
            "  s := grpc.NewServer(grpc.UnaryInterceptor(grpcAuth))",
            "  pb.RegisterGreeterServer(s, &GreeterImpl{})",
            "  e := echo.New()",
            '  e.GET("/hi", echoHandler, grpcAuth)',
            "  var eg errgroup.Group",
            "  eg.Go(func() error { echoHandler(); return nil })",
            "}",
            "func echoHandler() {}",
            "",
        ],
        "jobs.ts": [
            "function onDone() {}",
            "",
            "function startJob(p: Promise<any>) {",
            "  p.then(onDone);",
            "  setTimeout(onDone, 10);",
            "  const q = new Queue('mail');",
            "  q.add('deliver', {});",
            "}",
            "@Processor('mail')",
            "class MailProcessor {",
            "  process(job: any) {}",
            "}",
        ],
        "App.java": [
            "class SecFilter extends OncePerRequestFilter {",
            "  protected void doFilterInternal() {}",
            "}",
            '@PostMapping("/pub")',
            "public void pub() {",
            "  publisher.publishEvent(new OrderEv());",
            "}",
            "@EventListener(OrderEv.class)",
            "@Async",
            "public void onEv(OrderEv ev) {}",
        ],
    }

    build_polymorphic_edges(graph, max_impls_per_interface=6)
    unresolved = [("c_caller", "ops.c", "cb", "ops", 7)]
    build_di_middleware_and_events(
        graph,
        {
            "ops.h": "c",
            "ops.c": "c",
            "sig.py": "python",
            "srv.go": "go",
            "jobs.ts": "typescript",
            "App.java": "java",
        },
        unresolved,
        max_impls_per_interface=6,
    )
    _assert_graph_invariants(graph, max_impls=6)

    assert any(
        e.dst_id == "c_impl" and e.edge_kind == "polymorphic_impl"
        for e in graph.out_edges["c_decl"]
    )
    assert any(
        e.dst_id == "c_impl" and e.edge_kind == "polymorphic_impl"
        for e in graph.out_edges["c_caller"]
    )
    assert any(
        e.dst_id == "py_sig_recv" and e.edge_kind == "event_topic"
        for e in graph.out_edges["py_sig_emit"]
    )
    assert any(
        e.dst_id == "py_celery_fn" and e.edge_kind == "async_task"
        for e in graph.out_edges["py_sig_emit"]
    )
    assert graph.symbols["go_rpc_m"].is_entrypoint is True
    assert graph.symbols["go_echo_h"].is_entrypoint is True
    assert any(
        e.dst_id == "go_mw" and e.edge_kind == "middleware" for e in graph.out_edges["go_rpc_m"]
    )
    assert any(
        e.dst_id == "go_echo_h" and e.edge_kind == "async_task" for e in graph.out_edges["go_boot"]
    )
    assert any(
        e.dst_id == "js_cb" and e.edge_kind == "callback" for e in graph.out_edges["js_start"]
    )
    assert any(
        e.dst_id == "js_cb" and e.edge_kind == "async_task" for e in graph.out_edges["js_start"]
    )
    assert any(
        e.dst_id == "js_proc_m" and e.edge_kind == "async_task" for e in graph.out_edges["js_start"]
    )
    assert any(
        e.dst_id == "jv_flt_m" and e.edge_kind == "middleware" for e in graph.out_edges["jv_ctrl_m"]
    )
    assert any(
        e.dst_id == "jv_ev_m" and e.edge_kind == "event_topic" for e in graph.out_edges["jv_ctrl_m"]
    )


def test_wave11b_confirmed_bug_regressions(tmp_path: Path) -> None:
    """Strict regression coverage for all 9 Wave 11 confirmed bridge/resolver bugs."""
    # 1. Rust qualifier="crate" (empty rel_parts) must not raise TypeError, and resolves crate::handler.
    rust_repo = tmp_path / "rust_crate"
    rust_repo.mkdir()
    (rust_repo / "src").mkdir()
    (rust_repo / "src" / "lib.rs").write_text("pub fn crate_handler() {}\n", encoding="utf-8")
    (rust_repo / "src" / "routes.rs").write_text(
        'pub fn routes() { Router::new().route("/", get(crate::crate_handler)); }\n',
        encoding="utf-8",
    )
    r_idx = CodeIndex(rust_repo, tmp_path / "rust.sqlite")
    try:
        r_idx.build()
        r_sg = CallSupergraph.from_code_index(r_idx)
    finally:
        r_idx.close()
    assert resolve_rust_module_target(r_sg, "src/routes.rs", "crate", "missing_fn") is None
    handler_sid = resolve_rust_module_target(r_sg, "src/routes.rs", "crate", "crate_handler")
    assert handler_sid is not None
    assert r_sg.symbols[handler_sid].is_entrypoint is True
    assert any(
        e.dst_id == handler_sid
        for sid in r_sg.by_file.get("src/routes.rs", ())
        for e in r_sg.out_edges.get(sid, ())
    )

    # 2. _unwrap_callable_expr bounded iterative loop handles >2048 partials without RecursionError.
    py_graph = CallSupergraph(tmp_path / "py_partial")
    _add_sym(py_graph, symbol_id="pf", file_path="p.py", name="f", line_start=1, line_end=3)
    _add_sym(py_graph, symbol_id="pt", file_path="p.py", name="target", line_start=4, line_end=5)
    t0 = time.perf_counter()
    apply_python_bridges(
        py_graph,
        file_lines={
            "p.py": [
                "def f():",
                "    asyncio.create_task(" + "partial(" * 2500 + "target" + ")" * 2500 + ")",
                "def target():",
                "    pass",
            ]
        },
        syms_by_file={"p.py": [py_graph.symbols["pf"], py_graph.symbols["pt"]]},
    )
    assert time.perf_counter() - t0 < 1.0

    # 3. Go router/closure/DI fixes: O(2^d) Group, unclosed r.GET( O(N^2), cyclic DI 24-hop blowup.
    go_graph = CallSupergraph(tmp_path / "go_reg")
    _add_sym(
        go_graph,
        symbol_id="gh",
        file_path="g.go",
        name="h",
        language="go",
        family="go",
        line_start=50,
        line_end=51,
    )
    blowup_src = (
        "package main\nfunc f() {\n"
        + "r.Group(func())\nr.Group(func())\n" * 18
        + '{\nr.GET("/x", h)\n}\n}\n'
    )
    t0 = time.perf_counter()
    apply_go_bridges(go_graph, file_lines={"g.go": blowup_src.splitlines()}, syms_by_file={})
    assert time.perf_counter() - t0 < 0.5
    assert go_graph.symbols["gh"].is_entrypoint is True
    assert _find_closure_body("r.Group(func())\n{ x }", 8, end_off=15) is None

    t0 = time.perf_counter()
    apply_go_bridges(
        CallSupergraph(tmp_path / "go_unclosed"),
        file_lines={"u.go": ["    r.GET("] * 3000},
        syms_by_file={},
    )
    assert time.perf_counter() - t0 < 0.5

    di_graph = CallSupergraph(tmp_path / "go_di")
    for cname in ("NodeA", "NodeB"):
        _add_sym(
            di_graph,
            symbol_id=cname,
            file_path="di.go",
            name=cname,
            kind="struct",
            language="go",
            family="go",
            line_start=1,
            line_end=3,
        )
        di_graph._di_field_types[(cname, "next")] = ["NodeA", "NodeB"]
    _add_sym(
        di_graph,
        symbol_id="di_run",
        file_path="di.go",
        name="Run",
        kind="method",
        parent_name="NodeA",
        language="go",
        family="go",
        line_start=4,
        line_end=5,
    )
    _add_sym(
        di_graph,
        symbol_id="di_caller",
        file_path="di.go",
        name="callIt",
        language="go",
        family="go",
        line_start=6,
        line_end=8,
    )
    t0 = time.perf_counter()
    resolved_di = _resolve_go_callable(
        di_graph,
        "di.go",
        "a." + "next." * 24 + "Run",
        7,
        ["", "", "", "", "", "func callIt(a NodeA) {", "}", ""],
        {},
        {"": ["di.go"]},
    )
    assert time.perf_counter() - t0 < 0.2
    assert resolved_di == "di_run"

    # 4. _wildcard_event_matches linear glob matching on 30+ `**` segments & exact semantics.
    t0 = time.perf_counter()
    assert (
        _wildcard_event_matches(".".join(["**"] * 30) + ".done", ".".join(["x"] * 30) + ".fail")
        is False
    )
    assert (
        _wildcard_event_matches(".".join(["**"] * 30) + ".done", ".".join(["x"] * 30) + ".done")
        is True
    )
    assert time.perf_counter() - t0 < 0.1
    assert _wildcard_event_matches("a.**.b", "a.b") is False
    assert _wildcard_event_matches("a.**.b", "a..b") is False
    assert _wildcard_event_matches("a.**.b", "a.x.y.b") is True

    # 5. _decorator_blob clamps sym.line_start > len(lines) + 1 without IndexError.
    out_of_range_sym = _SymbolNode(
        "s_oor",
        "ctrl.ts",
        "act",
        "Ctrl.act",
        "method",
        "Ctrl",
        "act()",
        50,
        55,
        ["@Post()"],
        "typescript",
        "javascript",
        False,
        False,
    )
    assert "@Post()" in _decorator_blob(out_of_range_sym, ["@Get()", "act()"])
    assert _decorator_blob(out_of_range_sym, []) == "@Post()\nact()"

    # 6. Pathological ReDoS regexes & unclosed Route::get( quadratic rescan.
    t0 = time.perf_counter()
    assert _JVM_CLASS_RE.search("public class Foo extends " + " " * 2000 + " : Bar {}") is None
    assert _CPP_CLASS_RE.search("class Foo : " + " " * 2000 + ";") is None
    assert _NEST_INJECT_PARAM_RE.search("@Inject(" + " " * 2000 + ") 123") is None
    assert _LARAVEL_JOB_STATIC_DISPATCH_RE.search("A\\" * 10000) is None
    m_lar = _LARAVEL_JOB_STATIC_DISPATCH_RE.search(r"\App\Jobs\SendMail::dispatch($x)")
    assert m_lar is not None and m_lar.group(1) == "SendMail"
    apply_node_php_bridges(
        CallSupergraph(tmp_path / "php_unclosed"),
        file_lines={"routes.php": ["<?php"] + ["Route::get("] * 3000},
        syms_by_file={},
    )
    assert time.perf_counter() - t0 < 0.5

    java_repo = tmp_path / "java_redos"
    java_repo.mkdir()
    (java_repo / "Foo.java").write_text(
        "public class Foo extends " + " " * 1500 + " : Bar {}\n", encoding="utf-8"
    )
    t0 = time.perf_counter()
    j_idx = CodeIndex(java_repo, tmp_path / "java.sqlite")
    try:
        j_idx.build()
        CallSupergraph.from_code_index(j_idx)
    finally:
        j_idx.close()
    assert time.perf_counter() - t0 < 1.0

    # 7. infra_manifests rejects Unicode superscripts and >4300-digit ports cleanly.
    infra_repo = tmp_path / "infra_ports"
    infra_repo.mkdir()
    (infra_repo / "docker-compose.yml").write_text(
        "services:\n"
        "  bad_ports:\n"
        "    ports:\n"
        "      - '²:6379'\n"
        f"      - '{'9' * 5000}:6379'\n"
        f"      - published: {'9' * 5000}\n"
        "      - target: ²\n",
        encoding="utf-8",
    )
    (infra_repo / "k8s").mkdir()
    (infra_repo / "k8s" / "svc.yaml").write_text(
        "apiVersion: v1\n"
        "kind: Service\n"
        "spec:\n"
        "  type: NodePort\n"
        "  ports:\n"
        f"    - port: {'9' * 5000}\n"
        "    - targetPort: ²\n"
        f"    - hostPort: {'9' * 5000}\n",
        encoding="utf-8",
    )
    infra_findings = scan_infra_manifests(infra_repo)
    assert len(infra_findings) == 2
    assert all("6379" in f["detail"] for f in infra_findings)

    # 8. _extract_param_names guards empty token after lstrip("*&").
    assert _extract_param_names("fn(*: int)", "python") == []
    assert _extract_param_names("def f(**, a):", "python") == ["a"]
    assert _extract_param_names("fn(&)", "python") == []
    assert _extract_param_names("fn f(&: Foo)", "rust") == []
    assert _extract_param_names("def g(*args, **kwargs):", "python") == ["args", "kwargs"]
    assert _extract_param_names("fn f(&mut self, item: &Item)", "rust") == ["item"]

    # 9. Python gRPC stub regex does not let earlier `:` across lines hijack stub capture.
    grpc_repo = tmp_path / "py_grpc_colon"
    grpc_repo.mkdir()
    (grpc_repo / "orders.proto").write_text(
        'syntax = "proto3";\nservice OrderService { rpc CreateOrder (Req) returns (Resp); }\n',
        encoding="utf-8",
    )
    g_sg = CallSupergraph(grpc_repo)
    _add_sym(
        g_sg,
        symbol_id="g_srv_cls",
        file_path="srv.py",
        name="OrderServiceServicer",
        kind="class",
        line_start=1,
        line_end=3,
    )
    _add_sym(
        g_sg,
        symbol_id="g_srv_m",
        file_path="srv.py",
        name="CreateOrder",
        kind="method",
        parent_name="OrderServiceServicer",
        line_start=2,
        line_end=3,
    )
    _add_sym(
        g_sg,
        symbol_id="g_cli",
        file_path="cli.py",
        name="handle",
        kind="method",
        parent_name="Client",
        line_start=2,
        line_end=4,
    )
    g_stats = apply_cross_service_bridges(
        g_sg,
        file_lines={
            "srv.py": [
                "class OrderServiceServicer:",
                "    def CreateOrder(self, req, ctx):",
                "        return None",
            ],
            "cli.py": [
                "class Client:",
                "    def handle(self, req: dict):",
                "        stub = OrderServiceStub(channel)",
                "        return stub.CreateOrder(req)",
            ],
        },
        syms_by_file={fp: [g_sg.symbols[s] for s in sids] for fp, sids in g_sg.by_file.items()},
    )
    assert g_stats["grpc_edges"] == 1
    assert any(e.dst_id == "g_srv_m" and e.edge_kind == "rpc_call" for e in g_sg.out_edges["g_cli"])
