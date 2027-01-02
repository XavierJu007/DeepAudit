"""Unit, negative-control, ReDoS, and CallSupergraph tests for C# / ASP.NET Core bridges."""

from __future__ import annotations

import ast
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.services.audit_engine.call_chain_bridges import csharp_bridges
from app.services.audit_engine.call_chain_bridges.csharp_bridges import apply_csharp_bridges
from app.services.audit_engine.call_chain_engine import CallSupergraph
from app.services.audit_engine.intelligence import CodeIndex


@dataclass
class _FakeSymbol:
    symbol_id: str
    name: str
    qualified_name: str
    kind: str
    file_path: str
    line_start: int
    line_end: int
    language: str = "csharp"
    parent_name: str | None = None
    signature: str = ""
    decorators: list[str] = field(default_factory=list)
    is_declaration: bool = False
    is_entrypoint: bool = False


class _FakeCSharpGraph:
    """Lightweight duck-type matching ``CallSupergraph`` surface for unit tests."""

    def __init__(self) -> None:
        self.symbols: dict[str, _FakeSymbol] = {}
        self.by_file: dict[str, list[str]] = defaultdict(list)
        self.classes_by_name: dict[str, list[str]] = defaultdict(list)
        self.methods_by_class: dict[str, dict[str, list[str]]] = defaultdict(
            lambda: defaultdict(list)
        )
        self.class_impls: dict[str, list[str]] = defaultdict(list)
        self._di_field_types: dict[tuple[str, str], list[str]] = defaultdict(list)
        self._route_middleware: dict[str, list[str]] = defaultdict(list)
        self._bridge_guards: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self._bridge_metadata: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.edges: list[dict[str, Any]] = []
        self._edge_keys: set[tuple[str, str, str]] = set()
        self._max_impls_per_interface = 8

    def add_class(
        self,
        file_path: str,
        name: str,
        line_start: int,
        line_end: int,
        *,
        kind: str = "class",
        signature: str = "",
        language: str = "csharp",
    ) -> _FakeSymbol:
        sid = f"{file_path}::{name}"
        sym = _FakeSymbol(
            symbol_id=sid,
            name=name,
            qualified_name=name,
            kind=kind,
            file_path=file_path,
            line_start=line_start,
            line_end=line_end,
            language=language,
            signature=signature,
        )
        self.symbols[sid] = sym
        self.by_file[file_path].append(sid)
        self.classes_by_name[name].append(sid)
        return sym

    def add_method(
        self,
        file_path: str,
        class_name: str | None,
        name: str,
        line_start: int,
        line_end: int,
        *,
        signature: str = "",
        is_declaration: bool = False,
        language: str = "csharp",
    ) -> _FakeSymbol:
        qname = f"{class_name}.{name}" if class_name else name
        sid = f"{file_path}::{qname}:{line_start}"
        sym = _FakeSymbol(
            symbol_id=sid,
            name=name,
            qualified_name=qname,
            kind="method" if class_name else "function",
            file_path=file_path,
            line_start=line_start,
            line_end=line_end,
            language=language,
            parent_name=class_name,
            signature=signature,
            is_declaration=is_declaration,
        )
        self.symbols[sid] = sym
        self.by_file[file_path].append(sid)
        if class_name:
            cid = f"{file_path}::{class_name}"
            self.methods_by_class[cid][name].append(sid)
        return sym

    def _find_preferred_symbol(self, from_file: str, name: str) -> str | None:
        cands = [
            s
            for s in self.symbols.values()
            if s.name == name and not s.is_declaration and s.kind in {"method", "function"}
        ]
        same = [s for s in cands if s.file_path == from_file]
        picked = same[0] if same else (cands[0] if cands else None)
        return picked.symbol_id if picked else None

    def _enclosing_symbol(self, file_path: str, line: int) -> _FakeSymbol | None:
        cands = [
            self.symbols[sid]
            for sid in self.by_file.get(file_path, ())
            if self.symbols[sid].kind in {"method", "function"}
            and self.symbols[sid].line_start <= line <= self.symbols[sid].line_end
        ]
        if not cands:
            return None
        return min(cands, key=lambda s: s.line_end - s.line_start)

    def _resolve_type_ids(self, file_path: str, type_name: str, lang_family: str) -> list[str]:
        ids = [
            cid
            for cid in self.classes_by_name.get(type_name, ())
            if self.symbols[cid].language == lang_family
        ]
        same = [cid for cid in ids if self.symbols[cid].file_path == file_path]
        return same or ids

    def add_bridge_edge(
        self,
        src_id: str,
        dst_id: str,
        edge_kind: str,
        line: int,
        *,
        confidence: float = 0.85,
        detail: str = "",
        upgrade_direct: bool = False,
        record_middleware: bool = False,
    ) -> bool:
        key = (src_id, dst_id, edge_kind)
        if key not in self._edge_keys:
            self._edge_keys.add(key)
            self.edges.append(
                {
                    "src_id": src_id,
                    "dst_id": dst_id,
                    "edge_kind": edge_kind,
                    "line": line,
                    "confidence": confidence,
                    "detail": detail,
                    "upgrade_direct": upgrade_direct,
                }
            )
        if record_middleware and dst_id not in self._route_middleware[src_id]:
            self._route_middleware[src_id].append(dst_id)
        return True

    def add_bridge_guard(
        self,
        symbol_id: str,
        *,
        kind: str,
        file_path: str,
        line: int,
        symbol: str,
        detail: str,
    ) -> None:
        item = {
            "kind": kind,
            "file_path": file_path,
            "line": line,
            "symbol": symbol,
            "detail": detail,
        }
        if item not in self._bridge_guards[symbol_id]:
            self._bridge_guards[symbol_id].append(item)


class _MinimalAddEdgeGraph:
    """Minimal duck-type exposing ONLY ``_add_edge`` (no ``add_bridge_*`` helpers)."""

    def __init__(self) -> None:
        self.symbols: dict[str, _FakeSymbol] = {}
        self.by_file: dict[str, list[str]] = defaultdict(list)
        self.classes_by_name: dict[str, list[str]] = defaultdict(list)
        self.methods_by_class: dict[str, dict[str, list[str]]] = defaultdict(
            lambda: defaultdict(list)
        )
        self.class_impls: dict[str, list[str]] = defaultdict(list)
        self._di_field_types: dict[tuple[str, str], list[str]] = defaultdict(list)
        self.raw_edges: list[Any] = []

    def _find_preferred_symbol(self, from_file: str, name: str) -> str | None:
        return None

    def _enclosing_symbol(self, file_path: str, line: int) -> Any:
        return None

    def _resolve_type_ids(self, file_path: str, type_name: str, lang_family: str) -> list[str]:
        return list(self.classes_by_name.get(type_name, ()))

    def _add_edge(self, edge: Any) -> bool:
        self.raw_edges.append(edge)
        return True


def _lines(src: str) -> list[str]:
    return src.strip("\n").splitlines()


def _edges_from(
    graph: _FakeCSharpGraph, src_id: str, kind: str | None = None
) -> list[dict[str, Any]]:
    return [
        e for e in graph.edges if e["src_id"] == src_id and (kind is None or e["edge_kind"] == kind)
    ]


# ---------------------------------------------------------------------------
# 1. Acyclic architecture, hygiene, and duck-type contract tests
# ---------------------------------------------------------------------------


def test_acyclic_imports_loc_and_no_type_ignore() -> None:
    path = Path(csharp_bridges.__file__)
    text = path.read_text(encoding="utf-8")
    assert len(text.splitlines()) <= 600
    assert "type: ignore" not in text

    tree = ast.parse(text)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert "call_chain" not in alias.name
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            assert "call_chain" not in mod
            for alias in node.names:
                assert "call_chain" not in alias.name


def test_empty_and_non_csharp_files_are_noop() -> None:
    g = _FakeCSharpGraph()
    g.add_class("app.py", "OrdersController", 1, 5, language="python")
    g.add_method("app.py", "OrdersController", "Get", 2, 4, language="python")
    apply_csharp_bridges(
        g,
        file_lines={"app.py": ["[HttpGet]", "def Get(): pass"]},
        syms_by_file={"app.py": list(g.by_file["app.py"])},
    )
    assert g.edges == []
    assert g._bridge_guards == {}
    assert g._bridge_metadata == {}


def test_accepts_symbol_id_strings_and_symbol_objects() -> None:
    src = _lines("""
[ApiController]
[Route("api/[controller]")]
public class PingController : ControllerBase
{
    [HttpGet("now")]
    public string Now() => "ok";
}
""")
    for pass_objects in (False, True):
        g = _FakeCSharpGraph()
        g.add_class("PingController.cs", "PingController", 3, 7)
        m = g.add_method("PingController.cs", "PingController", "Now", 6, 6)
        sbf: dict[str, list[object]] = {
            "PingController.cs": (
                [g.symbols[sid] for sid in g.by_file["PingController.cs"]]
                if pass_objects
                else list(g.by_file["PingController.cs"])
            )
        }
        apply_csharp_bridges(g, file_lines={"PingController.cs": src}, syms_by_file=sbf)
        assert m.is_entrypoint is True
        routes = g._bridge_metadata["aspnet_routes"]
        assert len(routes) == 1
        assert routes[0]["method"] == "GET"
        assert routes[0]["path"] == "/api/ping/now"


def test_minimal_add_edge_only_duck_type_fallback() -> None:
    src = _lines("""
public class AuditFilter { public void OnActionExecuting() {} }
[Authorize]
[ServiceFilter(typeof(AuditFilter))]
[Route("api/items")]
public class ItemsController : ControllerBase
{
    [HttpGet]
    public void List() {}
}
""")
    g = _MinimalAddEdgeGraph()
    flt_cls = _FakeSymbol("A.cs::AuditFilter", "AuditFilter", "AuditFilter", "class", "A.cs", 1, 1)
    flt_m = _FakeSymbol(
        "A.cs::AuditFilter.OnActionExecuting:1",
        "OnActionExecuting",
        "AuditFilter.OnActionExecuting",
        "method",
        "A.cs",
        1,
        1,
        parent_name="AuditFilter",
    )
    ctrl = _FakeSymbol(
        "A.cs::ItemsController", "ItemsController", "ItemsController", "class", "A.cs", 5, 9
    )
    act = _FakeSymbol(
        "A.cs::ItemsController.List:8",
        "List",
        "ItemsController.List",
        "method",
        "A.cs",
        8,
        8,
        parent_name="ItemsController",
    )
    for sym in (flt_cls, flt_m, ctrl, act):
        g.symbols[sym.symbol_id] = sym
        g.by_file["A.cs"].append(sym.symbol_id)
    g.classes_by_name["AuditFilter"].append(flt_cls.symbol_id)
    g.classes_by_name["ItemsController"].append(ctrl.symbol_id)
    g.methods_by_class[flt_cls.symbol_id]["OnActionExecuting"].append(flt_m.symbol_id)
    g.methods_by_class[ctrl.symbol_id]["List"].append(act.symbol_id)

    apply_csharp_bridges(
        g, file_lines={"A.cs": src}, syms_by_file={"A.cs": list(g.by_file["A.cs"])}
    )

    assert act.is_entrypoint is True
    assert any(
        e.src_id == act.symbol_id and e.dst_id == flt_m.symbol_id and e.edge_kind == "middleware"
        for e in g.raw_edges
    )
    g_vars = vars(g)
    assert g_vars["_route_middleware"][act.symbol_id] == [flt_m.symbol_id]
    assert g_vars["_bridge_guards"][act.symbol_id][0]["kind"] == "auth_check"
    assert g_vars["_bridge_metadata"]["aspnet_routes"][0]["path"] == "/api/items"


# ---------------------------------------------------------------------------
# 2. ASP.NET Core Controllers ([Route], [Http*], [NonAction])
# ---------------------------------------------------------------------------


def test_controller_routes_verbs_placeholders_and_negative_controls() -> None:
    src = _lines("""
[ApiController]
[Route("api/[controller]")]
public class OrdersController : ControllerBase
{
    [HttpGet("{id}")]
    public IActionResult Get(int id) => Ok();

    [HttpPost]
    public IActionResult Create() => Ok();

    [HttpPut("{id}")]
    public IActionResult Update(int id) => Ok();

    [HttpDelete("{id}")]
    public IActionResult Remove(int id) => Ok();

    [HttpPatch("{id}/status")]
    public IActionResult PatchStatus(int id) => Ok();

    [HttpGet("[action]/summary")]
    public IActionResult Export() => Ok();

    [HttpGet("~/health")]
    public IActionResult Health() => Ok();

    [HttpGet(Name = "ListOrders")]
    public IActionResult ListAll() => Ok();

    [HttpGet(Name = "ByCode", Template = "code/{code}")]
    public IActionResult ByCode(string code) => Ok();

    [HttpGet("inline"), Authorize(Roles = "Auditor")]
    public IActionResult InlineAuth() => Ok();

    [NonAction]
    [HttpGet("blocked")]
    public IActionResult InternalHelper() => Ok();

    // [HttpGet("commented-out")]
    /* [HttpPost("also-commented")] */
    public IActionResult PlainPrivate() => Ok();
}

public class PlainService
{
    [Route("not-an-action")]
    public void Helper() {}
}
""")
    g = _FakeCSharpGraph()
    g.add_class("OrdersController.cs", "OrdersController", 3, 42)
    # Test both line_start on signature and line_start on attribute line
    m_get = g.add_method("OrdersController.cs", "OrdersController", "Get", 5, 6)
    m_post = g.add_method("OrdersController.cs", "OrdersController", "Create", 9, 9)
    m_put = g.add_method("OrdersController.cs", "OrdersController", "Update", 12, 12)
    m_del = g.add_method("OrdersController.cs", "OrdersController", "Remove", 15, 15)
    m_patch = g.add_method("OrdersController.cs", "OrdersController", "PatchStatus", 18, 18)
    m_exp = g.add_method("OrdersController.cs", "OrdersController", "Export", 21, 21)
    m_hlth = g.add_method("OrdersController.cs", "OrdersController", "Health", 24, 24)
    m_list = g.add_method("OrdersController.cs", "OrdersController", "ListAll", 27, 27)
    m_code = g.add_method("OrdersController.cs", "OrdersController", "ByCode", 30, 30)
    m_inl = g.add_method("OrdersController.cs", "OrdersController", "InlineAuth", 33, 33)
    m_non = g.add_method("OrdersController.cs", "OrdersController", "InternalHelper", 37, 37)
    m_cmt = g.add_method("OrdersController.cs", "OrdersController", "PlainPrivate", 41, 41)
    g.add_class("OrdersController.cs", "PlainService", 44, 48)
    m_plain = g.add_method("OrdersController.cs", "PlainService", "Helper", 47, 47)

    # Empty syms_by_file verifies fallback to graph.by_file
    apply_csharp_bridges(g, file_lines={"OrdersController.cs": src}, syms_by_file={})

    routes = {(r["symbol_id"], r["method"], r["path"]) for r in g._bridge_metadata["aspnet_routes"]}
    assert (m_get.symbol_id, "GET", "/api/orders/{id}") in routes
    assert (m_post.symbol_id, "POST", "/api/orders") in routes
    assert (m_put.symbol_id, "PUT", "/api/orders/{id}") in routes
    assert (m_del.symbol_id, "DELETE", "/api/orders/{id}") in routes
    assert (m_patch.symbol_id, "PATCH", "/api/orders/{id}/status") in routes
    assert (m_exp.symbol_id, "GET", "/api/orders/export/summary") in routes
    assert (m_hlth.symbol_id, "GET", "/health") in routes
    # Named parameter `Name = "ListOrders"` must NOT be misparsed as route template
    assert (m_list.symbol_id, "GET", "/api/orders") in routes
    assert (m_code.symbol_id, "GET", "/api/orders/code/{code}") in routes
    assert (m_inl.symbol_id, "GET", "/api/orders/inline") in routes
    assert any(gd["kind"] == "auth_check" for gd in g._bridge_guards[m_inl.symbol_id])

    # Negative controls: [NonAction], commented attributes, non-controller [Route]
    assert m_non.is_entrypoint is False
    assert m_cmt.is_entrypoint is False
    assert m_plain.is_entrypoint is False
    assert not any(
        r["symbol_id"] in {m_non.symbol_id, m_cmt.symbol_id, m_plain.symbol_id}
        for r in g._bridge_metadata["aspnet_routes"]
    )


# ---------------------------------------------------------------------------
# 3. [Authorize] / [AllowAnonymous], Filters, and Global Middleware
# ---------------------------------------------------------------------------


def test_authorize_allow_anonymous_filters_and_global_middleware() -> None:
    ctrl_src = _lines("""
public class AuditFilter { public Task OnActionExecutionAsync() => Task.CompletedTask; }
public class PolicyFilter { public Task OnAuthorizationAsync() => Task.CompletedTask; }
public class RequestLoggingMiddleware { public Task InvokeAsync() => Task.CompletedTask; }

[Authorize(Roles = "Admin")]
[ServiceFilter(typeof(AuditFilter))]
[Route("api/admin")]
public class AdminController : ControllerBase
{
    [HttpGet("users")]
    public IActionResult ListUsers() => Ok();

    [AllowAnonymous]
    [HttpGet("login")]
    public IActionResult Login() => Ok();

    [Authorize(Policy = "SuperAdmin")]
    [TypeFilter(typeof(PolicyFilter))]
    [HttpDelete("users/{id}")]
    public IActionResult DeleteUser(int id) => Ok();
}

[AllowAnonymous]
[Route("api/public")]
public class PublicController : ControllerBase
{
    [HttpGet("info")]
    public IActionResult Info() => Ok();

    [Authorize]
    [ServiceFilter<AuditFilter>]
    [HttpPost("feedback")]
    public IActionResult Submit() => Ok();
}

[Route("api/open")]
public class OpenController : ControllerBase
{
    // [Authorize(Roles = "Ghost")]
    [HttpGet("ping")]
    public IActionResult Ping() => Ok();
}
""")
    prog_src = _lines("""
// app.UseMiddleware<FakeMiddleware>();
app.UseMiddleware<RequestLoggingMiddleware>();
""")
    g = _FakeCSharpGraph()
    g.add_class("Controllers.cs", "AuditFilter", 1, 1)
    m_audit = g.add_method("Controllers.cs", "AuditFilter", "OnActionExecutionAsync", 1, 1)
    g.add_class("Controllers.cs", "PolicyFilter", 2, 2)
    m_pol = g.add_method("Controllers.cs", "PolicyFilter", "OnAuthorizationAsync", 2, 2)
    g.add_class("Controllers.cs", "RequestLoggingMiddleware", 3, 3)
    m_mw = g.add_method("Controllers.cs", "RequestLoggingMiddleware", "InvokeAsync", 3, 3)

    g.add_class("Controllers.cs", "AdminController", 8, 21)
    m_list = g.add_method("Controllers.cs", "AdminController", "ListUsers", 11, 11)
    m_login = g.add_method("Controllers.cs", "AdminController", "Login", 15, 15)
    m_del = g.add_method("Controllers.cs", "AdminController", "DeleteUser", 20, 20)

    g.add_class("Controllers.cs", "PublicController", 25, 34)
    m_info = g.add_method("Controllers.cs", "PublicController", "Info", 28, 28)
    m_sub = g.add_method("Controllers.cs", "PublicController", "Submit", 33, 33)

    g.add_class("Controllers.cs", "OpenController", 37, 42)
    m_ping = g.add_method("Controllers.cs", "OpenController", "Ping", 41, 41)

    apply_csharp_bridges(
        g,
        file_lines={"Controllers.cs": ctrl_src, "Program.cs": prog_src},
        syms_by_file={"Controllers.cs": list(g.by_file["Controllers.cs"]), "Program.cs": []},
    )

    # Inherited class [Authorize]
    assert [x["kind"] for x in g._bridge_guards[m_list.symbol_id]] == ["auth_check"]
    assert 'Roles = "Admin"' in g._bridge_guards[m_list.symbol_id][0]["detail"]

    # [AllowAnonymous] overrides class [Authorize] -> ZERO auth_check, gets allow_anonymous!
    login_guards = g._bridge_guards[m_login.symbol_id]
    assert [x["kind"] for x in login_guards] == ["allow_anonymous"]
    assert "overrides class [Authorize]" in login_guards[0]["detail"]
    login_route = next(
        r for r in g._bridge_metadata["aspnet_routes"] if r["symbol_id"] == m_login.symbol_id
    )
    assert login_route["auth"] == "allow_anonymous"

    # Method [Authorize] overrides class [AllowAnonymous]
    assert [x["kind"] for x in g._bridge_guards[m_sub.symbol_id]] == ["auth_check"]
    assert [x["kind"] for x in g._bridge_guards[m_info.symbol_id]] == ["allow_anonymous"]

    # Unauthenticated action with commented [Authorize] gets zero guards and auth="none"
    assert g._bridge_guards[m_ping.symbol_id] == []
    ping_route = next(
        r for r in g._bridge_metadata["aspnet_routes"] if r["symbol_id"] == m_ping.symbol_id
    )
    assert ping_route["auth"] == "none"

    # ServiceFilter, TypeFilter, generic ServiceFilter<T>, and global UseMiddleware<T>
    assert m_audit.symbol_id in g._route_middleware[m_list.symbol_id]
    assert m_pol.symbol_id in g._route_middleware[m_del.symbol_id]
    assert m_audit.symbol_id in g._route_middleware[m_sub.symbol_id]
    for ep in (m_list, m_login, m_del, m_info, m_sub, m_ping):
        assert m_mw.symbol_id in g._route_middleware[ep.symbol_id]


# ---------------------------------------------------------------------------
# 4. Minimal API (MapGet/Post/Put/Delete/Patch/MapMethods/MapGroup)
# ---------------------------------------------------------------------------


def test_minimal_api_groups_lambdas_mediatr_and_negative_controls() -> None:
    handlers_src = _lines("""
public interface IOrderService { Task<string> GetByIdAsync(int id); }
public class OrderService : IOrderService { public Task<string> GetByIdAsync(int id) => Task.FromResult(""); }
public class AuditEndpointFilter { public ValueTask<object> InvokeAsync() => default; }
public class UserHandlers
{
    public static IResult List() => Results.Ok();
    public static IResult Create() => Results.Ok();
    public static IResult Update() => Results.Ok();
    public static IResult Delete() => Results.Ok();
    public static IResult Patch() => Results.Ok();
    public static IResult Status() => Results.Ok();
    public static IResult Ping() => Results.Ok();
}
public record CreateOrderCmd(int Qty);
public class CreateOrderHandler : IRequestHandler<CreateOrderCmd, string>
{
    public Task<string> Handle(CreateOrderCmd request) => Task.FromResult("ok");
}
""")
    prog_src = _lines("""
services.AddScoped<IOrderService, OrderService>();
app.MapGet("/users", UserHandlers.List);
app.MapPost("/users", UserHandlers.Create);
app.MapPut("/users/{id}", UserHandlers.Update);
app.MapPatch("/users/{id}", UserHandlers.Patch);
app.MapMethods("/ping", new[] { "HEAD" }, UserHandlers.Ping);

var api = app.MapGroup("/api").AddEndpointFilter<AuditEndpointFilter>();
var admin = api.MapGroup("/admin").RequireAuthorization("AdminOnly");
admin.MapDelete("/users/{id}", UserHandlers.Delete);
admin.MapGet("/status", UserHandlers.Status).AllowAnonymous();

app.MapGet("/orders/{id}", async (int id, IOrderService svc) => await svc.GetByIdAsync(id));
app.MapPost("/orders", async (CreateOrderCmd cmd, ISender sender) => {
    if (cmd.Qty < 10) return await sender.Send(cmd);
    return null;
}).RequireAuthorization("OrdersWrite");

// Negative controls: AutoMapper Map<T>, commented MapGet, cyclic MapGroup
var dto = _mapper.Map<UserDto>(user);
// app.MapGet("/ghost", UserHandlers.List);
var loop = loop.MapGroup("/loop");
loop.MapGet("/safe", UserHandlers.Ping);
""")
    g = _FakeCSharpGraph()
    g.add_class("Handlers.cs", "IOrderService", 1, 1, kind="interface")
    g.add_method("Handlers.cs", "IOrderService", "GetByIdAsync", 1, 1, is_declaration=True)
    g.add_class("Handlers.cs", "OrderService", 2, 2)
    m_ord_get = g.add_method("Handlers.cs", "OrderService", "GetByIdAsync", 2, 2)
    g.add_class("Handlers.cs", "AuditEndpointFilter", 3, 3)
    m_ep_flt = g.add_method("Handlers.cs", "AuditEndpointFilter", "InvokeAsync", 3, 3)
    g.add_class("Handlers.cs", "UserHandlers", 4, 13)
    m_list = g.add_method("Handlers.cs", "UserHandlers", "List", 6, 6)
    m_create = g.add_method("Handlers.cs", "UserHandlers", "Create", 7, 7)
    m_update = g.add_method("Handlers.cs", "UserHandlers", "Update", 8, 8)
    m_delete = g.add_method("Handlers.cs", "UserHandlers", "Delete", 9, 9)
    m_patch = g.add_method("Handlers.cs", "UserHandlers", "Patch", 10, 10)
    m_status = g.add_method("Handlers.cs", "UserHandlers", "Status", 11, 11)
    m_ping = g.add_method("Handlers.cs", "UserHandlers", "Ping", 12, 12)
    g.add_class(
        "Handlers.cs",
        "CreateOrderHandler",
        15,
        18,
        signature="public class CreateOrderHandler : IRequestHandler<CreateOrderCmd, string>",
    )
    m_mt = g.add_method("Handlers.cs", "CreateOrderHandler", "Handle", 17, 17)

    # Top-level Program.cs has NO symbols in syms_by_file!
    apply_csharp_bridges(
        g,
        file_lines={"Handlers.cs": handlers_src, "Program.cs": prog_src},
        syms_by_file={"Handlers.cs": list(g.by_file["Handlers.cs"]), "Program.cs": []},
    )

    routes = {
        (r["symbol_id"], r["method"], r["path"], r["auth"])
        for r in g._bridge_metadata["aspnet_routes"]
    }
    assert (m_list.symbol_id, "GET", "/users", "none") in routes
    assert (m_create.symbol_id, "POST", "/users", "none") in routes
    assert (m_update.symbol_id, "PUT", "/users/{id}", "none") in routes
    assert (m_patch.symbol_id, "PATCH", "/users/{id}", "none") in routes
    assert (m_ping.symbol_id, "METHODS", "/ping", "none") in routes
    assert (m_delete.symbol_id, "DELETE", "/api/admin/users/{id}", "authorized") in routes
    assert (m_status.symbol_id, "GET", "/api/admin/status", "allow_anonymous") in routes
    assert (m_ord_get.symbol_id, "GET", "/orders/{id}", "none") in routes
    assert (m_mt.symbol_id, "POST", "/orders", "authorized") in routes
    assert (m_ping.symbol_id, "GET", "/loop/safe", "none") in routes

    # Group endpoint filter inherited by child routes
    assert m_ep_flt.symbol_id in g._route_middleware[m_delete.symbol_id]
    assert m_ep_flt.symbol_id in g._route_middleware[m_status.symbol_id]

    # Child .AllowAnonymous() overrides parent group's RequireAuthorization!
    assert [x["kind"] for x in g._bridge_guards[m_status.symbol_id]] == ["allow_anonymous"]
    assert (
        "overrides group RequireAuthorization" in g._bridge_guards[m_status.symbol_id][0]["detail"]
    )
    assert [x["kind"] for x in g._bridge_guards[m_delete.symbol_id]] == ["auth_check"]
    assert [x["kind"] for x in g._bridge_guards[m_mt.symbol_id]] == ["auth_check"]

    # Commented-out route ignored
    assert not any(r["path"] == "/ghost" for r in g._bridge_metadata["aspnet_routes"])


def test_minimal_api_enclosed_program_main_edges() -> None:
    src = _lines("""
public class HealthHandlers { public static IResult Check() => Results.Ok(); }
public class Program
{
    public static void Main()
    {
        app.MapGet("/health", HealthHandlers.Check);
        app.MapGet("/inline-ok", () => Results.Ok("ok"));
    }
}
""")
    g = _FakeCSharpGraph()
    g.add_class("Program.cs", "HealthHandlers", 1, 1)
    m_chk = g.add_method("Program.cs", "HealthHandlers", "Check", 1, 1)
    g.add_class("Program.cs", "Program", 2, 9)
    m_main = g.add_method("Program.cs", "Program", "Main", 4, 8)
    apply_csharp_bridges(
        g,
        file_lines={"Program.cs": src},
        syms_by_file={"Program.cs": list(g.by_file["Program.cs"])},
    )
    assert any(e["dst_id"] == m_chk.symbol_id for e in _edges_from(g, m_main.symbol_id, "direct"))
    assert m_chk.is_entrypoint is True
    assert m_main.is_entrypoint is True


# ---------------------------------------------------------------------------
# 5. DI Registration & Constructor Injection (Positive + Negative Control)
# ---------------------------------------------------------------------------


def test_di_registration_constructor_injection_and_registered_impl_preference() -> None:
    prog_src = _lines("""
services.AddScoped<IOrderService, RealOrderService>();
services.TryAddTransient<IEmailSender, SmtpEmailSender>();
services.AddSingleton<IClock>(sp => new SystemClock());
services.AddKeyedScoped<ICache, RedisCache>("primary");
services.AddScoped(typeof(IRepository<>), typeof(EfRepository<>));
/* services.AddScoped<IOrderService, MockOrderService>(); */
""")
    app_src = _lines("""
public interface IOrderService { void Process(); }
public class RealOrderService : IOrderService { public void Process() {} }
public class MockOrderService : IOrderService { public void Process() {} }
public interface IEmailSender { void Deliver(); }
public class SmtpEmailSender : IEmailSender { public void Deliver() {} }
public interface IClock { long Now(); }
public class SystemClock : IClock { public long Now() => 0; }
public interface ICache { string Get(); }
public class RedisCache : ICache { public string Get() => ""; }
public interface IRepository<T> { void GetById(int id); }
public class EfRepository<T> : IRepository<T> { public void GetById(int id) {} }

public class ClassicController
{
    private readonly IOrderService _svc;
    private readonly IEmailSender _mail;
    private readonly IRepository<string> _repo;
    public ClassicController(IOrderService svc, IEmailSender mail, IRepository<string> repo)
    {
        _svc = svc;
        _mail = mail ?? throw new ArgumentNullException(nameof(mail));
        _repo = repo;
    }
    public void Run([FromServices] ICache cache)
    {
        _svc.Process();
        _mail.Deliver();
        cache.Get();
        _repo.GetById(42);
    }
}

public class PrimaryController(IOrderService svc, IClock clock)
{
    public void Tick()
    {
        svc.Process();
        clock.Now();
    }
}
""")
    g = _FakeCSharpGraph()
    c_iord = g.add_class("App.cs", "IOrderService", 1, 1, kind="interface")
    m_iord = g.add_method("App.cs", "IOrderService", "Process", 1, 1, is_declaration=True)
    c_real = g.add_class("App.cs", "RealOrderService", 2, 2)
    m_real = g.add_method("App.cs", "RealOrderService", "Process", 2, 2)
    c_mock = g.add_class("App.cs", "MockOrderService", 3, 3)
    m_mock = g.add_method("App.cs", "MockOrderService", "Process", 3, 3)
    # Pre-seed BOTH impls in class_impls to test that DI registration takes strict precedence
    g.class_impls[c_iord.symbol_id] = [c_mock.symbol_id, c_real.symbol_id]

    g.add_class("App.cs", "IEmailSender", 4, 4, kind="interface")
    g.add_method("App.cs", "IEmailSender", "Deliver", 4, 4, is_declaration=True)
    g.add_class("App.cs", "SmtpEmailSender", 5, 5)
    m_smtp = g.add_method("App.cs", "SmtpEmailSender", "Deliver", 5, 5)

    g.add_class("App.cs", "IClock", 6, 6, kind="interface")
    g.add_class("App.cs", "SystemClock", 7, 7)
    m_clk = g.add_method("App.cs", "SystemClock", "Now", 7, 7)

    g.add_class("App.cs", "ICache", 8, 8, kind="interface")
    g.add_class("App.cs", "RedisCache", 9, 9)
    m_cache = g.add_method("App.cs", "RedisCache", "Get", 9, 9)

    g.add_class("App.cs", "IRepository", 10, 10, kind="interface")
    g.add_class("App.cs", "EfRepository", 11, 11)
    m_repo = g.add_method("App.cs", "EfRepository", "GetById", 11, 11)

    c_classic = g.add_class("App.cs", "ClassicController", 13, 31)
    g.add_method(
        "App.cs",
        "ClassicController",
        "ClassicController",
        18,
        23,
        signature="public ClassicController(IOrderService svc, IEmailSender mail, IRepository<string> repo)",
    )
    m_run = g.add_method(
        "App.cs",
        "ClassicController",
        "Run",
        24,
        30,
        signature="public void Run([FromServices] ICache cache)",
    )

    c_prim = g.add_class(
        "App.cs",
        "PrimaryController",
        33,
        40,
        signature="public class PrimaryController(IOrderService svc, IClock clock)",
    )
    m_tick = g.add_method("App.cs", "PrimaryController", "Tick", 35, 39)

    apply_csharp_bridges(
        g,
        file_lines={"Program.cs": prog_src, "App.cs": app_src},
        syms_by_file={"Program.cs": [], "App.cs": list(g.by_file["App.cs"])},
    )

    # Interface -> impl DI edge
    assert any(
        e["dst_id"] == m_real.symbol_id for e in _edges_from(g, m_iord.symbol_id, "di_binding")
    )
    # Classic ctor + [FromServices] + open generic repo
    run_dsts = {e["dst_id"] for e in _edges_from(g, m_run.symbol_id, "di_binding")}
    assert m_real.symbol_id in run_dsts
    assert m_smtp.symbol_id in run_dsts
    assert m_cache.symbol_id in run_dsts
    assert m_repo.symbol_id in run_dsts
    # Negative control: MockOrderService MUST NOT be linked when RealOrderService is DI-bound!
    assert m_mock.symbol_id not in run_dsts

    # C# 12 primary constructor injection + factory lambda DI (IClock -> SystemClock)
    tick_dsts = {e["dst_id"] for e in _edges_from(g, m_tick.symbol_id, "di_binding")}
    assert m_real.symbol_id in tick_dsts
    assert m_clk.symbol_id in tick_dsts
    assert m_mock.symbol_id not in tick_dsts

    # _di_field_types populated for downstream analyzers
    assert "IOrderService" in g._di_field_types[(c_classic.symbol_id, "_svc")]
    assert "IClock" in g._di_field_types[(c_prim.symbol_id, "clock")]


# ---------------------------------------------------------------------------
# 6. MediatR (ISender / IMediator / IPublisher + Negative Controls)
# ---------------------------------------------------------------------------


def test_mediatr_send_publish_and_non_mediatr_negative_controls() -> None:
    src = _lines("""
public class CreateOrderHandler : IRequestHandler<CreateOrderCmd, OrderDto>
{
    public Task<OrderDto> Handle(CreateOrderCmd r) => Task.FromResult(new OrderDto());
}
public class DeleteUserHandler : IRequestHandler<DeleteUserCmd>
{
    public Task Handle(DeleteUserCmd r) => Task.CompletedTask;
}
public class OrderCreatedHandler : INotificationHandler<OrderCreatedEvent>
{
    public Task Handle(OrderCreatedEvent e) => Task.CompletedTask;
}
public class OrdersEndpoint
{
    private readonly ISender _sender;
    private readonly IMediator _mediator;
    private readonly IPublisher _pub;
    private readonly HttpClient _http;
    public async Task Dispatch(UpdateCmd paramCmd)
    {
        await _sender.Send(new CreateOrderCmd());
        var del = new DeleteUserCmd();
        await _mediator.Send(del);
        await _pub.Publish(new OrderCreatedEvent());
    }
    public async Task NonMediatR(HttpClient _sender, SmtpClient smtp)
    {
        await _http.Send(new CreateOrderCmd());
        await _sender.Send(new CreateOrderCmd());
        smtp.Send(new DeleteUserCmd());
    }
}
""")
    g = _FakeCSharpGraph()
    g.add_class(
        "Mediatr.cs",
        "CreateOrderHandler",
        1,
        4,
        signature="public class CreateOrderHandler : IRequestHandler<CreateOrderCmd, OrderDto>",
    )
    h_create = g.add_method("Mediatr.cs", "CreateOrderHandler", "Handle", 3, 3)

    g.add_class(
        "Mediatr.cs",
        "DeleteUserHandler",
        5,
        8,
        signature="public class DeleteUserHandler : IRequestHandler<DeleteUserCmd>",
    )
    h_del = g.add_method("Mediatr.cs", "DeleteUserHandler", "Handle", 7, 7)

    g.add_class(
        "Mediatr.cs",
        "OrderCreatedHandler",
        9,
        12,
        signature="public class OrderCreatedHandler : INotificationHandler<OrderCreatedEvent>",
    )
    h_evt = g.add_method("Mediatr.cs", "OrderCreatedHandler", "Handle", 11, 11)

    g.add_class("Mediatr.cs", "OrdersEndpoint", 13, 32)
    m_disp = g.add_method(
        "Mediatr.cs",
        "OrdersEndpoint",
        "Dispatch",
        19,
        25,
        signature="public async Task Dispatch(UpdateCmd paramCmd)",
    )
    m_neg = g.add_method(
        "Mediatr.cs",
        "OrdersEndpoint",
        "NonMediatR",
        26,
        31,
        signature="public async Task NonMediatR(HttpClient _sender, SmtpClient smtp)",
    )

    apply_csharp_bridges(
        g,
        file_lines={"Mediatr.cs": src},
        syms_by_file={"Mediatr.cs": list(g.by_file["Mediatr.cs"])},
    )

    send_dsts = {e["dst_id"] for e in _edges_from(g, m_disp.symbol_id, "di_binding")}
    pub_dsts = {e["dst_id"] for e in _edges_from(g, m_disp.symbol_id, "event_topic")}
    assert h_create.symbol_id in send_dsts
    assert h_del.symbol_id in send_dsts
    assert h_evt.symbol_id in pub_dsts

    # Negative controls: HttpClient.Send / HttpClient named _sender / SmtpClient.Send -> ZERO edges
    assert _edges_from(g, m_neg.symbol_id) == []


# ---------------------------------------------------------------------------
# 7. EF Core Repository / DbContext Dispatch + Raw vs Parameterized SQL
# ---------------------------------------------------------------------------


def test_ef_core_dbcontext_repository_sql_safety_and_list_negative_control() -> None:
    prog_src = _lines("""
services.AddDbContext<IAppDbContext, AppDbContext>();
""")
    src = _lines("""
public interface IAppDbContext {}
public class AppDbContext : DbContext, IAppDbContext
{
    public DbSet<User> Users { get; set; }
}
public class EfRepository<T>
{
    protected readonly IAppDbContext _db;
}
public class UserRepository : EfRepository<User>
{
    public void UnsafeQuery(string name)
    {
        var rows = _db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Name = '{name}'");
        var concat = _db.Users.FromSqlRaw("SELECT * FROM Users WHERE Name = '" + name + "'", 1);
    }
    public void SafeQueries(int id, User u)
    {
        var a = _db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Id = {id}");
        var b = _db.Database.ExecuteSqlInterpolatedAsync($"DELETE FROM Users WHERE Id = {id}");
        var c = _db.Users.FromSqlRaw(@"SELECT * FROM Users WHERE Id = {0}", id);
        var d = _db.Set<Order>().FindAsync(id);
        _db.Add(u);
        _db.SaveChangesAsync();
    }
    public void PlainListNegativeControl(List<User> items, User u)
    {
        items.Add(u);
        items.Find(x => x.Id == 1);
    }
}
""")
    g = _FakeCSharpGraph()
    g.add_class("Data.cs", "IAppDbContext", 1, 1, kind="interface")
    c_db = g.add_class(
        "Data.cs",
        "AppDbContext",
        2,
        5,
        signature="public class AppDbContext : DbContext, IAppDbContext",
    )
    g.add_class("Data.cs", "EfRepository", 6, 9)
    g.add_class(
        "Data.cs",
        "UserRepository",
        10,
        31,
        signature="public class UserRepository : EfRepository<User>",
    )
    m_unsafe = g.add_method("Data.cs", "UserRepository", "UnsafeQuery", 12, 16)
    m_safe = g.add_method("Data.cs", "UserRepository", "SafeQueries", 17, 25)
    m_list = g.add_method(
        "Data.cs",
        "UserRepository",
        "PlainListNegativeControl",
        26,
        30,
        signature="public void PlainListNegativeControl(List<User> items, User u)",
    )

    apply_csharp_bridges(
        g,
        file_lines={"Program.cs": prog_src, "Data.cs": src},
        syms_by_file={"Program.cs": [], "Data.cs": list(g.by_file["Data.cs"])},
    )

    # Inherited _db field resolved via IAppDbContext -> AppDbContext!
    assert any(
        e["dst_id"] == c_db.symbol_id for e in _edges_from(g, m_unsafe.symbol_id, "di_binding")
    )
    assert any(
        e["dst_id"] == c_db.symbol_id for e in _edges_from(g, m_safe.symbol_id, "di_binding")
    )

    ef_rows = g._bridge_metadata["ef_core_dispatch"]
    unsafe_rows = [r for r in ef_rows if r["symbol_id"] == m_unsafe.symbol_id]
    assert len(unsafe_rows) == 2
    assert all(r["entity"] == "User" and r["operation"] == "FromSqlRaw" for r in unsafe_rows)
    assert all(r["raw_sql"] is True and r["parameterized"] is False for r in unsafe_rows)
    # Raw interpolated / string-concatenated SQL must NOT get a sanitizer guard!
    assert g._bridge_guards[m_unsafe.symbol_id] == []

    # Safe interpolated + static-format parameterized queries get sanitizer guards
    safe_rows = [r for r in ef_rows if r["symbol_id"] == m_safe.symbol_id]
    ops = {r["operation"]: r for r in safe_rows}
    assert ops["FromSqlInterpolated"]["parameterized"] is True
    assert ops["ExecuteSqlInterpolatedAsync"]["parameterized"] is True
    assert ops["FromSqlRaw"]["parameterized"] is True
    assert ops["FromSqlRaw"]["raw_sql"] is False
    assert ops["FindAsync"]["entity"] == "Order"
    assert "Add" in ops
    assert "SaveChangesAsync" in ops
    san_guards = [gd for gd in g._bridge_guards[m_safe.symbol_id] if gd["kind"] == "sanitizer"]
    assert len(san_guards) == 3

    # Negative control: plain List<User>.Add / List<User>.Find -> ZERO edges and ZERO EF metadata
    assert _edges_from(g, m_list.symbol_id) == []
    assert not any(r["symbol_id"] == m_list.symbol_id for r in ef_rows)


# ---------------------------------------------------------------------------
# 8. Real CallSupergraph + CodeIndex End-to-End Smoke Test
# ---------------------------------------------------------------------------


def test_real_call_supergraph_integration(tmp_path: Path) -> None:
    files = {
        "Program.cs": (
            "services.AddScoped<IItemService, ItemService>();\n"
            'app.MapGet("/items", async (IItemService svc) => await svc.FetchAsync());\n'
        ),
        "Items.cs": (
            "public interface IItemService { Task<string> FetchAsync(); }\n"
            "public class ItemService : IItemService\n"
            "{\n"
            '    public Task<string> FetchAsync() => Task.FromResult("ok");\n'
            "}\n"
            "[ApiController]\n"
            '[Route("api/[controller]")]\n'
            "[Authorize]\n"
            "public class ItemsController : ControllerBase\n"
            "{\n"
            "    private readonly IItemService _svc;\n"
            "    public ItemsController(IItemService svc) { _svc = svc; }\n"
            "    [HttpGet]\n"
            "    public Task<string> Get() => _svc.FetchAsync();\n"
            "}\n"
        ),
    }
    for rel, content in files.items():
        p = tmp_path / rel
        p.write_text(content, encoding="utf-8")

    index = CodeIndex(tmp_path, db_path=tmp_path / ".code_index.db")
    index.build()
    try:
        graph = CallSupergraph.from_code_index(index)
    finally:
        index.close()

    file_lines = {rel: content.splitlines() for rel, content in files.items()}
    syms_by_file = {
        rel: [graph.symbols[sid] for sid in graph.by_file.get(rel, ()) if sid in graph.symbols]
        for rel in files
    }
    apply_csharp_bridges(graph, file_lines=file_lines, syms_by_file=syms_by_file)

    get_sym = next(
        s for s in graph.symbols.values() if s.name == "Get" and s.parent_name == "ItemsController"
    )
    fetch_sym = next(
        s
        for s in graph.symbols.values()
        if s.name == "FetchAsync" and s.parent_name == "ItemService"
    )
    assert get_sym.is_entrypoint is True
    assert fetch_sym.is_entrypoint is True
    assert any(
        e.dst_id == fetch_sym.symbol_id and e.edge_kind == "di_binding"
        for e in graph.out_edges.get(get_sym.symbol_id, [])
    )
    assert any(gd["kind"] == "auth_check" for gd in graph._bridge_guards.get(get_sym.symbol_id, []))


# ---------------------------------------------------------------------------
# 9. 64KB Adversarial ReDoS Latency Check (< 50ms each)
# ---------------------------------------------------------------------------


_ADVERSARIAL_64KB: list[tuple[str, str]] = [
    ("escaped_quotes", r"\"" * 32768),
    ("open_block_comments", "/*" * 32768),
    ("long_line_comment", "//" + "a" * 65534),
    ("dotted_idents", "a." * 32768),
    ("single_long_ident", "a" * 65536),
    ("unclosed_di_generic", ".AddScoped<a" * 5461),
    ("unclosed_mediatr", "IRequestHandler<a" * 3855),
    ("nested_map_get", "app.MapGet(" * 5957),
    ("nested_closed_map_get", ("app.MapGet(" * 40 + ")" * 40) * 130),
    ("many_di_regs", ".AddScoped<A, B>();" * 3449),
    ("many_map_routes", 'app.MapGet("/a", F);' * 3276),
    ("unclosed_authorize", "[Authorize(" * 5957),
    ("repeated_field_mods", "private readonly " * 3855),
    ("var_decls", "var x = " * 8192),
    ("colon_inheritance", ":" + "a" * 65535),
    ("open_brackets", "[" * 65536),
    ("nested_parens", "(" * 32768 + ")" * 32768),
    ("many_calls", "a.b(" * 16384),
    ("unclosed_attr_paren", "[a(" * 21845),
    ("dotted_chain_words", "foo.bar_" * 8192),
    ("colon_pairs", ":a" * 32768),
    ("open_commas", "(a," * 21845),
]


def test_redos_64kb_all_regexes_and_full_bridge_under_50ms() -> None:
    patterns = [
        (name, val) for name, val in vars(csharp_bridges).items() if isinstance(val, re.Pattern)
    ]
    assert len(patterns) >= 20

    for pname, pat in patterns:
        for case_name, payload in _ADVERSARIAL_64KB:
            t0 = time.perf_counter()
            list(pat.finditer(payload))
            elapsed = time.perf_counter() - t0
            assert elapsed < 0.05, f"Regex {pname} took {elapsed * 1000:.1f}ms on {case_name}"

    for case_name, payload in _ADVERSARIAL_64KB:
        g = _FakeCSharpGraph()
        g.add_class("Adversarial.cs", "AdversarialController", 1, 5)
        g.add_method("Adversarial.cs", "AdversarialController", "Run", 1, 5)
        t0 = time.perf_counter()
        apply_csharp_bridges(
            g,
            file_lines={"Adversarial.cs": payload.splitlines() or [payload]},
            syms_by_file={"Adversarial.cs": list(g.by_file["Adversarial.cs"])},
        )
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.05, f"apply_csharp_bridges took {elapsed * 1000:.1f}ms on {case_name}"


def test_redos_64kb_nested_mapgroup_and_dense_metadata_under_50ms() -> None:
    # 1. 60.5KB chained MapGroup (1000 groups) + 1000 routes
    grp_lines = ['var g0 = a.MapGroup("/0");'] + [
        f'var g{i} = g{i - 1}.MapGroup("/{i}");' for i in range(1, 1000)
    ]
    grp_lines += [f'g999.MapGet("/r{i}", H.M);' for i in range(1000)]
    g1 = _FakeCSharpGraph()
    g1.add_class("H.cs", "H", 1, 2)
    g1.add_method("H.cs", "H", "M", 1, 2)
    t0 = time.perf_counter()
    apply_csharp_bridges(
        g1,
        file_lines={"Program.cs": grp_lines, "H.cs": ["class H { void M() {} }"]},
        syms_by_file={"Program.cs": [], "H.cs": list(g1.by_file["H.cs"])},
    )
    dt1 = time.perf_counter() - t0
    assert dt1 < 0.05, f"nested MapGroup chain took {dt1 * 1000:.1f}ms"
    assert len(g1._bridge_metadata["aspnet_routes"]) == 1000

    # 2. 64KB 2850 distinct Minimal API routes (tests O(1) ctx.meta & ctx.eps dedup)
    route_lines = [f'a.MapGet("/{i}", H.M);' for i in range(2850)]
    g2 = _FakeCSharpGraph()
    g2.add_class("H.cs", "H", 1, 2)
    g2.add_method("H.cs", "H", "M", 1, 2)
    t0 = time.perf_counter()
    apply_csharp_bridges(
        g2,
        file_lines={"Program.cs": route_lines, "H.cs": ["class H { void M() {} }"]},
        syms_by_file={"Program.cs": [], "H.cs": list(g2.by_file["H.cs"])},
    )
    dt2 = time.perf_counter() - t0
    assert dt2 < 0.05, f"2850 MapGet routes took {dt2 * 1000:.1f}ms"
    assert len(g2._bridge_metadata["aspnet_routes"]) == 2850

    # 3. 64KB 2900 EF Core DbSet calls inside a single method
    ef_body = [
        "public class AppDbContext : DbContext { public DbSet<User> Users { get; set; } }",
        "public class Repo {",
        "    private readonly AppDbContext _db;",
        "    public void Bulk(User u) {",
        *["_db.Users.Add(u);" for _ in range(2900)],
        "    }",
        "}",
    ]
    g3 = _FakeCSharpGraph()
    g3.add_class("Bulk.cs", "AppDbContext", 1, 1, signature="public class AppDbContext : DbContext")
    g3.add_class("Bulk.cs", "Repo", 2, len(ef_body))
    g3.add_method("Bulk.cs", "Repo", "Bulk", 4, len(ef_body), signature="public void Bulk(User u)")
    t0 = time.perf_counter()
    apply_csharp_bridges(
        g3,
        file_lines={"Bulk.cs": ef_body},
        syms_by_file={"Bulk.cs": list(g3.by_file["Bulk.cs"])},
    )
    dt3 = time.perf_counter() - t0
    assert dt3 < 0.05, f"2900 EF Core calls took {dt3 * 1000:.1f}ms"
    assert len(g3._bridge_metadata["ef_core_dispatch"]) == 2900
