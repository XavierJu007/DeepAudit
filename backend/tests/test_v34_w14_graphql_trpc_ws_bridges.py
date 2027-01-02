"""Tests for Wave 14 GraphQL, tRPC, WebSocket/Socket.IO/STOMP, and Next.js bridges."""

from __future__ import annotations

import ast
import re
import time
from pathlib import Path

import pytest

from app.services.audit_engine.call_chain.graph_builder import CallSupergraph
from app.services.audit_engine.call_chain.models import _SymbolNode
from app.services.audit_engine.call_chain_bridges import graphql_trpc_ws_bridges as mod
from app.services.audit_engine.call_chain_bridges.graphql_trpc_ws_bridges import (
    apply_graphql_trpc_ws_bridges,
)
from app.services.audit_engine.intelligence import CodeIndex

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _add_sym(
    graph: CallSupergraph,
    file_path: str,
    name: str,
    *,
    line_start: int,
    line_end: int | None = None,
    kind: str = "function",
    parent_name: str | None = None,
    language: str = "typescript",
    family: str = "js",
    signature: str = "",
    decorators: tuple[str, ...] = (),
    is_declaration: bool = False,
    is_entrypoint: bool = False,
) -> str:
    qualified = f"{parent_name}.{name}" if parent_name else name
    sid = f"{file_path}:{qualified}:{line_start}"
    node = _SymbolNode(
        symbol_id=sid,
        name=name,
        qualified_name=qualified,
        kind=kind,
        file_path=file_path,
        line_start=line_start,
        line_end=line_end if line_end is not None else line_start + 3,
        parent_name=parent_name,
        language=language,
        family=family,
        signature=signature or f"{kind} {name}()",
        decorators=list(decorators),
        is_declaration=is_declaration,
        is_entrypoint=is_entrypoint,
    )
    graph.symbols[sid] = node
    graph.by_file.setdefault(file_path, []).append(sid)
    graph.by_name.setdefault(name, []).append(sid)
    if kind == "class":
        graph.classes_by_name.setdefault(name, []).append(sid)
    if kind == "method" and parent_name:
        for cid in graph.classes_by_name.get(parent_name, ()):
            graph.methods_by_class.setdefault(cid, {}).setdefault(name, []).append(sid)
    return sid


def _edges_of(
    graph: CallSupergraph,
    src_id: str | None = None,
    *,
    kind: str | None = None,
) -> list[tuple[str, str, str, str]]:
    out: list[tuple[str, str, str, str]] = []
    sources = [src_id] if src_id is not None else list(graph.out_edges)
    for src in sources:
        for e in graph.out_edges.get(src, ()):
            if kind is None or e.edge_kind == kind:
                out.append((e.src_id, e.dst_id, e.edge_kind, e.detail))
    return out


def _guards_of(graph: CallSupergraph, sid: str) -> list[tuple[str, str]]:
    return [(g["kind"], g["detail"]) for g in graph._bridge_guards.get(sid, ())]


def _build_real_graph(
    tmp_path: Path, files: dict[str, str]
) -> tuple[CallSupergraph, dict[str, list[str]]]:
    file_lines: dict[str, list[str]] = {}
    for rel, content in files.items():
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        file_lines[rel] = content.splitlines()
    idx = CodeIndex(tmp_path, db_path=tmp_path / ".code_index.db")
    idx.build()
    try:
        graph = CallSupergraph.from_code_index(idx)
    finally:
        idx.close()
    return graph, file_lines


# ---------------------------------------------------------------------------
# 1. GraphQL SDL + Apollo/JS + Strawberry/Graphene + graphql-java
# ---------------------------------------------------------------------------


def test_graphql_sdl_and_apollo_resolvers_positive_and_negative() -> None:
    g = CallSupergraph(repo_root=Path("/tmp/gql"))
    sdl = """
# type Query { fakeCommented: String @auth }
\"\"\"
type Query { fakeDescription: String @auth }
\"\"\"
type User {
  secretField: String @auth
}
type Query {
  getUser(
    id: ID!
    includeMeta: Boolean
  ): User @auth
  listItems: [Item!]!
}
extend type Query {
  searchOrders(term: String!): [Order] @hasRole(role: ADMIN)
}
type Mutation {
  deleteUser(id: ID!): Boolean @requiresAuth
}
type Subscription {
  orderUpdated: Order
}
"""
    ts_src = """
function fetchUser(id: string) { return id; }
function loadItems() { return []; }
function queryOrders(term: string) { return term; }
function removeUser(id: string) { return id; }
function subscribeOrder() { return null; }
function nonResolverHelper() { return null; }
function setupServer() {
  const resolvers: Resolvers = {
    Query: {
      getUser: fetchUser,
      listItems: (_, args) => loadItems(args),
      searchOrders: term => queryOrders(term),
    },
    Mutation: {
      async deleteUser(_, args) {
        return removeUser(args);
      },
    },
    Subscription: {
      orderUpdated: subscribeOrder,
    },
  };
  const plainConfig = {
    Query: {
      getUser: nonResolverHelper,
    },
  };
  return [resolvers, plainConfig];
}
"""
    f_user = _add_sym(g, "src/resolvers.ts", "fetchUser", line_start=2, line_end=2)
    f_items = _add_sym(g, "src/resolvers.ts", "loadItems", line_start=3, line_end=3)
    f_orders = _add_sym(g, "src/resolvers.ts", "queryOrders", line_start=4, line_end=4)
    f_del = _add_sym(g, "src/resolvers.ts", "deleteUser", line_start=16, line_end=18)
    f_sub = _add_sym(g, "src/resolvers.ts", "subscribeOrder", line_start=6, line_end=6)
    f_plain = _add_sym(g, "src/resolvers.ts", "nonResolverHelper", line_start=7, line_end=7)
    f_setup = _add_sym(g, "src/resolvers.ts", "setupServer", line_start=8, line_end=31)

    apply_graphql_trpc_ws_bridges(
        g,
        file_lines={"schema.graphql": sdl.splitlines(), "src/resolvers.ts": ts_src.splitlines()},
        syms_by_file={"src/resolvers.ts": g.by_file["src/resolvers.ts"]},
    )

    for sid in (f_user, f_items, f_orders, f_del, f_sub):
        assert g.symbols[sid].is_entrypoint is True
    # Negative control: plain object literal not named `resolvers` is ignored.
    assert g.symbols[f_plain].is_entrypoint is False

    # SDL @auth / @hasRole / @requiresAuth directives propagated as auth_check guards.
    assert ("auth_check", "graphql_directive:@auth") in _guards_of(g, f_user)
    assert ("auth_check", "graphql_directive:@hasRole") in _guards_of(g, f_orders)
    assert ("auth_check", "graphql_directive:@requiresAuth") in _guards_of(g, f_del)
    assert _guards_of(g, f_items) == []

    rpc_edges = _edges_of(g, f_setup, kind="rpc_call")
    dsts = {dst for _, dst, _, _ in rpc_edges}
    assert {f_user, f_items, f_orders, f_del, f_sub} <= dsts
    assert f_plain not in dsts


def test_graphql_inline_template_sdl_python_strawberry_graphene_and_java() -> None:
    g = CallSupergraph(repo_root=Path("/tmp/gql-poly"))
    inline_sdl_ts = """
const typeDefs = gql`
  type Query {
    fetchOrders: [Order] @auth
  }
  type Mutation {
    deleteOrder(id: ID!): Boolean @hasRole
  }
`;
"""
    py_src = """
import strawberry
import graphene

class IsAuthenticated:
    def has_permission(self, source, info):
        return True

class Query(graphene.ObjectType):
    def resolve_fetch_orders(self, info):
        return []

class PlainHelper:
    def resolve_fetch_orders(self, info):
        return []

class Mutation:
    @strawberry.mutation(permission_classes=[IsAuthenticated])
    def delete_order(self, order_id: str) -> bool:
        return True

    # @strawberry.field
    def commented_resolver(self) -> str:
        return "no"

class Subscription:
    @strawberry.subscription
    async def order_events(self):
        yield 1
"""
    java_src = """
public class OrderGraphController {
    @QueryMapping
    public List<Order> fetchOrders() { return List.of(); }

    @MutationMapping
    public boolean deleteOrder(String id) { return true; }

    @SubscriptionMapping
    public Flux<Order> orderUpdates() { return Flux.empty(); }

    @SchemaMapping(typeName = "Query", field = "fetchOrders")
    public List<Order> mappedQuery() { return List.of(); }

    @SchemaMapping(typeName = "User", field = "email")
    public String userEmail() { return ""; }

    // @QueryMapping
    public String commentedJava() { return ""; }

    @GetMapping("/rest")
    public String restEndpoint() { return ""; }
}
"""
    _add_sym(
        g,
        "api.py",
        "IsAuthenticated",
        line_start=5,
        line_end=7,
        kind="class",
        language="python",
        family="python",
    )
    py_perm = _add_sym(
        g,
        "api.py",
        "has_permission",
        line_start=6,
        line_end=7,
        kind="method",
        parent_name="IsAuthenticated",
        language="python",
        family="python",
    )
    py_gr = _add_sym(
        g,
        "api.py",
        "resolve_fetch_orders",
        line_start=10,
        line_end=11,
        kind="method",
        parent_name="Query",
        language="python",
        family="python",
    )
    py_plain = _add_sym(
        g,
        "api.py",
        "resolve_fetch_orders",
        line_start=14,
        line_end=15,
        kind="method",
        parent_name="PlainHelper",
        language="python",
        family="python",
    )
    py_straw_mut = _add_sym(
        g,
        "api.py",
        "delete_order",
        line_start=19,
        line_end=20,
        kind="method",
        parent_name="Mutation",
        language="python",
        family="python",
        decorators=("@strawberry.mutation(permission_classes=[IsAuthenticated])",),
    )
    py_commented = _add_sym(
        g,
        "api.py",
        "commented_resolver",
        line_start=23,
        line_end=24,
        kind="method",
        parent_name="Mutation",
        language="python",
        family="python",
    )
    py_straw_sub = _add_sym(
        g,
        "api.py",
        "order_events",
        line_start=28,
        line_end=29,
        kind="method",
        parent_name="Subscription",
        language="python",
        family="python",
        decorators=("@strawberry.subscription",),
    )

    j_q = _add_sym(
        g,
        "OrderGraphController.java",
        "fetchOrders",
        line_start=4,
        line_end=4,
        kind="method",
        language="java",
        family="jvm",
    )
    j_m = _add_sym(
        g,
        "OrderGraphController.java",
        "deleteOrder",
        line_start=7,
        line_end=7,
        kind="method",
        language="java",
        family="jvm",
    )
    j_s = _add_sym(
        g,
        "OrderGraphController.java",
        "orderUpdates",
        line_start=10,
        line_end=10,
        kind="method",
        language="java",
        family="jvm",
    )
    j_sq = _add_sym(
        g,
        "OrderGraphController.java",
        "mappedQuery",
        line_start=13,
        line_end=13,
        kind="method",
        language="java",
        family="jvm",
    )
    j_su = _add_sym(
        g,
        "OrderGraphController.java",
        "userEmail",
        line_start=16,
        line_end=16,
        kind="method",
        language="java",
        family="jvm",
    )
    j_cm = _add_sym(
        g,
        "OrderGraphController.java",
        "commentedJava",
        line_start=19,
        line_end=19,
        kind="method",
        language="java",
        family="jvm",
    )
    j_rest = _add_sym(
        g,
        "OrderGraphController.java",
        "restEndpoint",
        line_start=22,
        line_end=22,
        kind="method",
        language="java",
        family="jvm",
    )

    # Pass _SymbolNode objects in syms_by_file to verify both caller shapes work.
    apply_graphql_trpc_ws_bridges(
        g,
        file_lines={
            "schema.ts": inline_sdl_ts.splitlines(),
            "api.py": py_src.splitlines(),
            "OrderGraphController.java": java_src.splitlines(),
        },
        syms_by_file={
            "api.py": [g.symbols[s] for s in g.by_file["api.py"]],
            "OrderGraphController.java": [
                g.symbols[s] for s in g.by_file["OrderGraphController.java"]
            ],
        },
    )

    # Python Strawberry & Graphene positives + normalized snake_case <-> camelCase SDL directive link.
    assert g.symbols[py_gr].is_entrypoint is True
    assert ("auth_check", "graphql_directive:@auth") in _guards_of(g, py_gr)
    assert g.symbols[py_straw_mut].is_entrypoint is True
    assert ("auth_check", "graphql_directive:@hasRole") in _guards_of(g, py_straw_mut)
    assert ("auth_check", "strawberry_permission:IsAuthenticated") in _guards_of(g, py_straw_mut)
    assert any(dst == py_perm for _, dst, _, _ in _edges_of(g, py_straw_mut, kind="middleware"))
    assert g.symbols[py_straw_sub].is_entrypoint is True

    # Python negative controls.
    assert g.symbols[py_plain].is_entrypoint is False
    assert g.symbols[py_commented].is_entrypoint is False

    # Java graphql-java positives + SDL directive propagation.
    for sid in (j_q, j_m, j_s, j_sq):
        assert g.symbols[sid].is_entrypoint is True
    assert ("auth_check", "graphql_directive:@auth") in _guards_of(g, j_q)
    assert ("auth_check", "graphql_directive:@hasRole") in _guards_of(g, j_m)

    # Java negative controls.
    assert g.symbols[j_su].is_entrypoint is False
    assert g.symbols[j_cm].is_entrypoint is False
    assert g.symbols[j_rest].is_entrypoint is False


# ---------------------------------------------------------------------------
# 2. tRPC routers, multi-hop procedures, middleware, and negative controls
# ---------------------------------------------------------------------------


def test_trpc_routers_inheritance_cycle_safety_and_negative_controls() -> None:
    g = CallSupergraph(repo_root=Path("/tmp/trpc"))
    proc_src = """
function isAuthed(opts: any) { return opts.next(); }
function isAdmin(opts: any) { return opts.next(); }
function rateLimit(opts: any) { return opts.next(); }
export const publicProcedure = t.procedure;
export const protectedProcedure = t.procedure.use(isAuthed);
export const adminProcedure = protectedProcedure.use(isAdmin);
export const cycProcedureA = cycProcedureB.use(isAuthed);
export const cycProcedureB = cycProcedureA.use(isAdmin);
"""
    router_src = """
function healthCheck() { return "ok"; }
function listUsers(ctx: any) { return ctx; }
function banUser(id: string) { return id; }
function streamEvents() { return null; }
function sqlRunner(q: string) { return q; }
function buildRouter() {
  const appRouter = createTRPCRouter({
    health: publicProcedure.query(healthCheck),
    users: {
      list: protectedProcedure.input(z.object({})).query(({ ctx }) => listUsers(ctx)),
      admin: {
        ban: adminProcedure.use(rateLimit).input(z.string()).mutation(({ input }) => banUser(input)),
      },
    },
    events: cycProcedureA.subscription(streamEvents),
  });
  db.query("SELECT * FROM users");
  const notRouter = { users: { query: sqlRunner } };
  return [appRouter, notRouter];
}
"""
    mw_auth = _add_sym(g, "src/trpc.ts", "isAuthed", line_start=2, line_end=2)
    mw_admin = _add_sym(g, "src/trpc.ts", "isAdmin", line_start=3, line_end=3)
    mw_rate = _add_sym(g, "src/trpc.ts", "rateLimit", line_start=4, line_end=4)
    f_health = _add_sym(g, "src/router.ts", "healthCheck", line_start=2, line_end=2)
    f_list = _add_sym(g, "src/router.ts", "listUsers", line_start=3, line_end=3)
    f_ban = _add_sym(g, "src/router.ts", "banUser", line_start=4, line_end=4)
    f_stream = _add_sym(g, "src/router.ts", "streamEvents", line_start=5, line_end=5)
    f_sql = _add_sym(g, "src/router.ts", "sqlRunner", line_start=6, line_end=6)
    f_build = _add_sym(g, "src/router.ts", "buildRouter", line_start=7, line_end=21)
    g.imports_by_file["src/router.ts"] = [
        ("./trpc", "isAuthed", None, "src/trpc.ts"),
        ("./trpc", "isAdmin", None, "src/trpc.ts"),
        ("./trpc", "rateLimit", None, "src/trpc.ts"),
    ]

    apply_graphql_trpc_ws_bridges(
        g,
        file_lines={"src/trpc.ts": proc_src.splitlines(), "src/router.ts": router_src.splitlines()},
        syms_by_file={
            "src/trpc.ts": g.by_file["src/trpc.ts"],
            "src/router.ts": g.by_file["src/router.ts"],
        },
    )

    for sid in (f_health, f_list, f_ban, f_stream):
        assert g.symbols[sid].is_entrypoint is True
    assert g.symbols[f_sql].is_entrypoint is False

    # Middleware inheritance: publicProcedure has none; protected has isAuthed; admin has all 3.
    assert _edges_of(g, f_health, kind="middleware") == []
    assert [dst for _, dst, _, _ in _edges_of(g, f_list, kind="middleware")] == [mw_auth]
    assert [dst for _, dst, _, _ in _edges_of(g, f_ban, kind="middleware")] == [
        mw_auth,
        mw_admin,
        mw_rate,
    ]
    # Cyclic procedure defs terminate and still resolve middleware cleanly.
    assert {dst for _, dst, _, _ in _edges_of(g, f_stream, kind="middleware")} == {
        mw_auth,
        mw_admin,
    }

    # .input(...) emits sanitizer guards; health has none.
    assert ("sanitizer", "trpc_input:list") in _guards_of(g, f_list)
    assert ("sanitizer", "trpc_input:ban") in _guards_of(g, f_ban)
    assert _guards_of(g, f_health) == []

    # Router -> handler rpc_call edges.
    rpc_dsts = {dst for _, dst, _, _ in _edges_of(g, f_build, kind="rpc_call")}
    assert {f_health, f_list, f_ban, f_stream} <= rpc_dsts
    assert f_sql not in rpc_dsts


# ---------------------------------------------------------------------------
# 3. WebSocket / Socket.IO / NestJS Gateway / Spring STOMP
# ---------------------------------------------------------------------------


def test_ws_socketio_nestjs_stomp_positive_and_negative() -> None:
    g = CallSupergraph(repo_root=Path("/tmp/ws"))
    ws_ts = """
function wsAuth(sock: any, next: any) { return next(); }
function handleChat(msg: any) { return msg; }
function handleAck(msg: any) { return msg; }
function onConnect(client: any) { return client; }
function onShutdown() { return null; }
function onChunk(d: any) { return d; }
function onDisconnect() { return null; }
function registerWs(io: any) {
  io.use(wsAuth);
  io.on("connection", (client) => {
    client.on("chat:send", handleChat);
    client.once("order:ack", msg => handleAck(msg));
    client.on("disconnect", onDisconnect);
  });
  io.on("connection", onConnect);
  // socket.on("chat:fake", onShutdown);
  process.on("SIGTERM", onShutdown);
  stream.on("data", onChunk);
}
function broadcastChat(socket: any, payload: any) {
  socket.emit("chat:send", payload);
  socket.emit("order:create", payload);
}
"""
    nest_ts = """
class WsAuthGuard {
  canActivate(ctx: any) { return true; }
}
@WebSocketGateway()
@UseGuards(WsAuthGuard)
class OrdersGateway {
  @UsePipes(ValidationPipe)
  @SubscribeMessage("order:create")
  createOrder(payload: any) {
    return payload;
  }
}
"""
    stomp_java = """
public class ChatStompController {
    @MessageMapping("/chat")
    public ChatMessage send(ChatMessage msg) { return msg; }

    @SubscribeMapping("/topic/news")
    public News latestNews() { return null; }

    // @MessageMapping("/fake")
    public void commentedStomp() {}
}
"""
    mw_ws = _add_sym(g, "src/ws.ts", "wsAuth", line_start=2, line_end=2)
    f_chat = _add_sym(g, "src/ws.ts", "handleChat", line_start=3, line_end=3)
    f_ack = _add_sym(g, "src/ws.ts", "handleAck", line_start=4, line_end=4)
    f_conn = _add_sym(g, "src/ws.ts", "onConnect", line_start=5, line_end=5)
    f_shut = _add_sym(g, "src/ws.ts", "onShutdown", line_start=6, line_end=6)
    f_chunk = _add_sym(g, "src/ws.ts", "onChunk", line_start=7, line_end=7)
    f_disc = _add_sym(g, "src/ws.ts", "onDisconnect", line_start=8, line_end=8)
    f_reg = _add_sym(g, "src/ws.ts", "registerWs", line_start=9, line_end=20)
    f_bcast = _add_sym(g, "src/ws.ts", "broadcastChat", line_start=21, line_end=24)

    _add_sym(g, "src/gateway.ts", "WsAuthGuard", line_start=2, line_end=4, kind="class")
    f_can_act = _add_sym(
        g,
        "src/gateway.ts",
        "canActivate",
        line_start=3,
        line_end=3,
        kind="method",
        parent_name="WsAuthGuard",
    )
    _add_sym(g, "src/gateway.ts", "OrdersGateway", line_start=7, line_end=13, kind="class")
    f_nest_ord = _add_sym(
        g,
        "src/gateway.ts",
        "createOrder",
        line_start=10,
        line_end=12,
        kind="method",
        parent_name="OrdersGateway",
    )

    j_msg = _add_sym(
        g,
        "ChatStompController.java",
        "send",
        line_start=4,
        line_end=4,
        kind="method",
        language="java",
        family="jvm",
    )
    j_sub = _add_sym(
        g,
        "ChatStompController.java",
        "latestNews",
        line_start=7,
        line_end=7,
        kind="method",
        language="java",
        family="jvm",
    )
    j_fake = _add_sym(
        g,
        "ChatStompController.java",
        "commentedStomp",
        line_start=10,
        line_end=10,
        kind="method",
        language="java",
        family="jvm",
    )

    apply_graphql_trpc_ws_bridges(
        g,
        file_lines={
            "src/ws.ts": ws_ts.splitlines(),
            "src/gateway.ts": nest_ts.splitlines(),
            "ChatStompController.java": stomp_java.splitlines(),
        },
        syms_by_file={
            "src/ws.ts": g.by_file["src/ws.ts"],
            "src/gateway.ts": g.by_file["src/gateway.ts"],
            "ChatStompController.java": g.by_file["ChatStompController.java"],
        },
    )

    # Socket.IO / WS positives.
    for sid in (f_chat, f_ack, f_conn, f_nest_ord, j_msg, j_sub):
        assert g.symbols[sid].is_entrypoint is True
    for sid in (f_chat, f_ack, f_conn):
        assert any(dst == mw_ws for _, dst, _, _ in _edges_of(g, sid, kind="middleware"))
    reg_ev = {dst for _, dst, _, _ in _edges_of(g, f_reg, kind="event_topic")}
    assert {f_chat, f_ack, f_conn} <= reg_ev

    # socket.emit("chat:send") & socket.emit("order:create") -> event_topic edges to handlers.
    emit_dsts = {dst for _, dst, _, _ in _edges_of(g, f_bcast, kind="event_topic")}
    assert {f_chat, f_nest_ord} <= emit_dsts

    # NestJS @UseGuards + @UsePipes guards + canActivate middleware edge.
    assert ("auth_check", "nest_ws_UseGuards:WsAuthGuard") in _guards_of(g, f_nest_ord)
    assert ("sanitizer", "nest_ws_UsePipes:ValidationPipe") in _guards_of(g, f_nest_ord)
    assert any(dst == f_can_act for _, dst, _, _ in _edges_of(g, f_nest_ord, kind="middleware"))

    # Negative controls: process.on, stream.on, disconnect lifecycle, and commented annotations ignored.
    for sid in (f_shut, f_chunk, f_disc, j_fake):
        assert g.symbols[sid].is_entrypoint is False


# ---------------------------------------------------------------------------
# 4. Next.js App Router Route Handlers & "use server" Server Actions
# ---------------------------------------------------------------------------


def test_nextjs_app_router_and_server_actions_positive_and_negative() -> None:
    g = CallSupergraph(repo_root=Path("/tmp/next"))
    route_ts = """
function withAuth(fn: any) { return fn; }
function withAudit(fn: any) { return fn; }
function createOrder(req: any) { return req; }
function updateOrder(req: any) { return req; }
function deleteOrder(req: any) { return req; }
export async function GET(req: any) { return req; }
async function PUT(req: any) { return req; }
export const POST = withAuth(withAudit(createOrder));
export const PATCH = withAuth(async (req) => updateOrder(req));
export const DELETE = withAuth(deleteOrder, { role: "admin" });
"""
    non_route_ts = """
export async function GET() { return "not a route handler"; }
"""
    actions_ts = """
"use server";
export async function createInvoice(fd: FormData) { return fd; }
async function internalHelper(fd: FormData) { return fd; }
export function formatInvoice(id: string) { return id; }
"""
    commented_srv_ts = """
// "use server";
export async function fakeAction() { return null; }
"""
    page_tsx = """
import { createInvoice as submitInv } from "./actions";

export async function SettingsPage() {
  async function saveInline(fd: FormData) {
    "use server";
    return fd;
  }
  const [state, dispatch] = useActionState(submitInv, null);
  return (
    <form action={submitInv}>
      <button formAction={saveInline}>Save</button>
    </form>
  );
}
export async function clientTrigger(fd: FormData) {
  return await submitInv(fd);
}
"""
    mw_auth = _add_sym(g, "src/app/api/orders/route.ts", "withAuth", line_start=2, line_end=2)
    mw_audit = _add_sym(g, "src/app/api/orders/route.ts", "withAudit", line_start=3, line_end=3)
    f_create = _add_sym(g, "src/app/api/orders/route.ts", "createOrder", line_start=4, line_end=4)
    f_update = _add_sym(g, "src/app/api/orders/route.ts", "updateOrder", line_start=5, line_end=5)
    f_delete = _add_sym(g, "src/app/api/orders/route.ts", "deleteOrder", line_start=6, line_end=6)
    f_get = _add_sym(g, "src/app/api/orders/route.ts", "GET", line_start=7, line_end=7)
    f_put_priv = _add_sym(g, "src/app/api/orders/route.ts", "PUT", line_start=8, line_end=8)
    f_post = _add_sym(g, "src/app/api/orders/route.ts", "POST", line_start=9, line_end=9)
    f_patch = _add_sym(g, "src/app/api/orders/route.ts", "PATCH", line_start=10, line_end=10)
    f_del_v = _add_sym(g, "src/app/api/orders/route.ts", "DELETE", line_start=11, line_end=11)

    f_non_route_get = _add_sym(g, "src/app/orders/page.tsx", "GET", line_start=2, line_end=2)

    f_act = _add_sym(
        g,
        "src/app/actions.ts",
        "createInvoice",
        line_start=3,
        line_end=3,
        signature="export async function createInvoice(fd)",
    )
    f_act_priv = _add_sym(
        g,
        "src/app/actions.ts",
        "internalHelper",
        line_start=4,
        line_end=4,
        signature="async function internalHelper(fd)",
    )
    f_act_sync = _add_sym(
        g,
        "src/app/actions.ts",
        "formatInvoice",
        line_start=5,
        line_end=5,
        signature="export function formatInvoice(id)",
    )
    f_fake_act = _add_sym(
        g,
        "src/app/commented.ts",
        "fakeAction",
        line_start=3,
        line_end=3,
        signature="export async function fakeAction()",
    )
    f_page = _add_sym(
        g,
        "src/app/settings/page.tsx",
        "SettingsPage",
        line_start=4,
        line_end=15,
        signature="export async function SettingsPage()",
    )
    f_inline = _add_sym(
        g,
        "src/app/settings/page.tsx",
        "saveInline",
        line_start=5,
        line_end=8,
        parent_name="SettingsPage",
        signature="async function saveInline(fd)",
    )
    f_trig = _add_sym(
        g,
        "src/app/settings/page.tsx",
        "clientTrigger",
        line_start=16,
        line_end=18,
        signature="export async function clientTrigger(fd)",
    )
    g.imports_by_file["src/app/settings/page.tsx"] = [
        ("./actions", "createInvoice", "submitInv", "src/app/actions.ts"),
    ]

    apply_graphql_trpc_ws_bridges(
        g,
        file_lines={
            "src/app/api/orders/route.ts": route_ts.splitlines(),
            "src/app/orders/page.tsx": non_route_ts.splitlines(),
            "src/app/actions.ts": actions_ts.splitlines(),
            "src/app/commented.ts": commented_srv_ts.splitlines(),
            "src/app/settings/page.tsx": page_tsx.splitlines(),
        },
        syms_by_file=dict(g.by_file),
    )

    # App Router positives.
    for sid in (f_get, f_post, f_patch, f_del_v, f_create, f_update, f_delete):
        assert g.symbols[sid].is_entrypoint is True
    assert [dst for _, dst, _, _ in _edges_of(g, f_create, kind="middleware")] == [
        mw_auth,
        mw_audit,
    ]
    assert [dst for _, dst, _, _ in _edges_of(g, f_update, kind="middleware")] == [mw_auth]
    assert [dst for _, dst, _, _ in _edges_of(g, f_delete, kind="middleware")] == [mw_auth]
    assert any(dst == f_create for _, dst, _, _ in _edges_of(g, f_post, kind="callback"))

    # App Router negative controls.
    assert g.symbols[f_put_priv].is_entrypoint is False
    assert g.symbols[f_non_route_get].is_entrypoint is False

    # Server Actions positives.
    assert g.symbols[f_act].is_entrypoint is True
    assert g.symbols[f_inline].is_entrypoint is True
    page_async = {dst for _, dst, _, _ in _edges_of(g, f_page, kind="async_task")}
    assert {f_act, f_inline} <= page_async
    trig_async = {dst for _, dst, _, _ in _edges_of(g, f_trig, kind="async_task")}
    assert f_act in trig_async

    # Server Actions negative controls (private, sync, commented directive, outer page fn).
    assert g.symbols[f_act_priv].is_entrypoint is False
    assert g.symbols[f_act_sync].is_entrypoint is False
    assert g.symbols[f_fake_act].is_entrypoint is False
    assert g.symbols[f_page].is_entrypoint is False


# ---------------------------------------------------------------------------
# 5. Real production CodeIndex -> CallSupergraph E2E + _read_lines fallback
# ---------------------------------------------------------------------------


def test_real_code_index_supergraph_e2e_and_fallback(tmp_path: Path) -> None:
    files = {
        "schema.graphql": "type Mutation {\n  runDeploy(cmd: String!): Boolean @auth\n}\n",
        "src/resolvers.ts": (
            "function execDeploy(cmd: string) { return cmd; }\n"
            "export function makeResolvers() {\n"
            "  const resolvers = {\n"
            "    Mutation: {\n"
            "      runDeploy: (_, args) => execDeploy(args.cmd),\n"
            "    },\n"
            "  };\n"
            "  return resolvers;\n"
            "}\n"
        ),
        "src/app/api/ping/route.ts": (
            "function authWrap(h: any) { return h; }\n"
            "function handlePing(req: any) { return req; }\n"
            "export const POST = authWrap(handlePing);\n"
        ),
    }
    graph, file_lines = _build_real_graph(tmp_path, files)
    # Deliberately omit `src/app/api/ping/route.ts` from file_lines to verify `_read_lines` fallback.
    partial_lines = {k: v for k, v in file_lines.items() if k != "src/app/api/ping/route.ts"}
    apply_graphql_trpc_ws_bridges(graph, file_lines=partial_lines, syms_by_file={})

    # Real CodeIndex extracts `runDeploy` as a symbol with an AST call edge to `execDeploy`.
    run_ids = graph.by_name.get("runDeploy", [])
    assert run_ids
    run_id = run_ids[0]
    assert graph.symbols[run_id].is_entrypoint is True
    assert ("auth_check", "graphql_directive:@auth") in _guards_of(graph, run_id)
    traced_exec = graph.trace_symbol("execDeploy", direction="incoming")
    assert any(n["name"] == "runDeploy" for n in traced_exec.get("nodes", []))

    ping_ids = graph.by_name.get("handlePing", [])
    assert ping_ids
    ping_id = ping_ids[0]
    assert graph.symbols[ping_id].is_entrypoint is True
    traced = graph.trace_symbol("handlePing", direction="both")
    assert any(n["name"] == "authWrap" for n in traced.get("nodes", []))


# ---------------------------------------------------------------------------
# 6. 64KB Adversarial ReDoS & Quadratic-Parser Latency Tests (< 50ms)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "payload"),
    [
        ("spaces_64k", " " * 65536),
        ("ident_64k", "a" * 65536),
        ("dot_chain_64k", "var x = " + "a." * 32768 + "b;"),
        ("leading_dot_64k", ". " * 32768),
        ("unclosed_braces_64k", "{abc:" * 13107),
        ("unclosed_parens_64k", "[a(" * 21845),
        ("router_unclosed_64k", "router({" * 8192),
        ("socket_unclosed_64k", "socket.on(" * 6553),
        ("resolvers_unclosed_64k", "resolvers = { Query: {" * 2978),
        ("resolvers_type_64k", "resolvers: " + "a " * 32760),
        ("sdl_unclosed_64k", "type Query { a(" * 4369),
        ("sdl_type_query_rep_64k", "type Query " * 5900),
        ("sdl_extend_type_query_rep_64k", "extend type Query " * 3600),
        ("sdl_directives_64k", "a: String " + "@auth " * 10920),
        ("ws_fn_spaces_64k", "function" + " " * 65500 + "!"),
        ("use_server_spaces_64k", '"use server"' + " " * 65500 + "!"),
        ("resolvers_colon_spaces_64k", "resolvers: a" + " " * 65500 + "!"),
        ("use_guards_64k", "@UseGuards(" * 5957),
        ("arrows_64k", "() => " * 10922),
        ("hof_unclosed_64k", "export const POST = withAuth(" * 2259),
    ],
)
def test_all_module_regexes_linear_time_64kb(name: str, payload: str) -> None:
    for rname, pat in mod._R.items():
        t0 = time.perf_counter()
        pat.search(payload)
        list(pat.finditer(payload))
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 50.0, f"ReDoS risk in {rname} on {name}: {elapsed_ms:.2f}ms"


@pytest.mark.parametrize(
    ("case_name", "rel_path", "content"),
    [
        (
            "nested_trpc_1500",
            "app/trpc.ts",
            "export const r = router({"
            + "a:{" * 1500
            + "x: publicProcedure.query(fn)"
            + "}" * 1500
            + "});",
        ),
        ("router_no_brace_3000", "app/trpc2.ts", "router(" * 3000 + "a" * 20000 + ")" * 3000),
        (
            "nested_ws_1500",
            "app/ws.ts",
            'socket.on("ev", () => {' * 1500 + "fn()" + "})" * 1500,
        ),
        (
            "nested_emit_3000",
            "app/ws2.ts",
            "socket.emit(" * 3000 + '"ev"' + ")" * 3000,
        ),
        (
            "nested_resolvers_1500",
            "app/res.ts",
            "resolvers = { Query: { a: " * 1500 + "fn" + "}}" * 1500,
        ),
        (
            "long_handler_dots_64k",
            "app/ws3.ts",
            'socket.on("ev", () => { ' + "a." * 32000 + "fn(); })",
        ),
        (
            "unclosed_next_hof_5000",
            "app/api/users/route.ts",
            "export const POST = " + "withAuth(" * 5000 + "fn",
        ),
        (
            "nested_sdl_3000",
            "schema.graphql",
            "type Query { " * 3000 + "a: String" + " }" * 3000,
        ),
        (
            "unclosed_sdl_4000",
            "schema2.graphql",
            "type Query { a(" * 4000,
        ),
        (
            "sdl_type_query_rep_5900",
            "schema3.graphql",
            "type Query " * 5900,
        ),
        (
            "ts_tpl_type_query_rep_5900",
            "src/tpl.ts",
            "const x = `" + "type Query " * 5900 + "`;",
        ),
        (
            "ws_fn_spaces_64k_e2e",
            "src/ws_adv.ts",
            'io.on("connection", function' + " " * 65500 + "!)",
        ),
    ],
)
def test_e2e_apply_linear_time_64kb_adversarial(
    case_name: str, rel_path: str, content: str
) -> None:
    g = CallSupergraph(repo_root=Path("/tmp/adv"))
    _add_sym(g, rel_path, "fn", line_start=1, line_end=10)
    flines = {rel_path: content.splitlines()}
    t0 = time.perf_counter()
    apply_graphql_trpc_ws_bridges(
        g, file_lines=flines, syms_by_file={rel_path: g.by_file[rel_path]}
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 50.0, f"Adversarial E2E latency too high on {case_name}: {elapsed_ms:.2f}ms"


def test_dense_64kb_graphs_linear_time() -> None:
    # 1. Dense WS: 200 distinct middlewares + 1000 socket.on + 1000 socket.emit
    g1 = CallSupergraph(repo_root=Path("/tmp/adv-ws"))
    ws_lines = ["function fn() {}"]
    _add_sym(g1, "ws.ts", "fn", line_start=1, line_end=1)
    for i in range(200):
        ws_lines.append(f"function m{i}() {{}}")
        _add_sym(g1, "ws.ts", f"m{i}", line_start=len(ws_lines), line_end=len(ws_lines))
    ws_lines.append("function reg(io) {")
    reg_s = len(ws_lines)
    ws_lines.extend(f"  io.use(m{i});" for i in range(200))
    for i in range(1000):
        ws_lines.append(f'  socket.on("e{i % 50}", fn);')
        ws_lines.append(f'  socket.emit("e{i % 50}", x);')
    ws_lines.append("}")
    _add_sym(g1, "ws.ts", "reg", line_start=reg_s, line_end=len(ws_lines))
    t0 = time.perf_counter()
    apply_graphql_trpc_ws_bridges(g1, file_lines={"ws.ts": ws_lines}, syms_by_file=dict(g1.by_file))
    assert (time.perf_counter() - t0) * 1000.0 < 50.0

    # 2. Dense GraphQL: 1500 SDL fields with @auth mapped to 1500 resolvers
    g2 = CallSupergraph(repo_root=Path("/tmp/adv-gql"))
    sdl_l = ["type Query {", *(f"  f{i}: String @auth" for i in range(1500)), "}"]
    res_l = [
        "function fn() {}",
        "const resolvers = { Query: {",
        *(f"  f{i}: fn," for i in range(1500)),
        "}};",
    ]
    _add_sym(g2, "r.ts", "fn", line_start=1, line_end=1)
    t0 = time.perf_counter()
    apply_graphql_trpc_ws_bridges(
        g2, file_lines={"s.graphql": sdl_l, "r.ts": res_l}, syms_by_file=dict(g2.by_file)
    )
    assert (time.perf_counter() - t0) * 1000.0 < 50.0

    # 3. Dense Next.js: 1200 functions in one client file calling an imported server action
    g3 = CallSupergraph(repo_root=Path("/tmp/adv-next"))
    act_l = ['"use server";', "export async function doAct() {}"]
    _add_sym(
        g3, "act.ts", "doAct", line_start=2, line_end=2, signature="export async function doAct()"
    )
    cli_l = ['import { doAct } from "./act";']
    for i in range(1200):
        ln = i + 2
        cli_l.append(f"function c{i}() {{ return doAct(); }}")
        _add_sym(g3, "cli.ts", f"c{i}", line_start=ln, line_end=ln)
    g3.imports_by_file["cli.ts"] = [("./act", "doAct", None, "act.ts")]
    t0 = time.perf_counter()
    apply_graphql_trpc_ws_bridges(
        g3, file_lines={"act.ts": act_l, "cli.ts": cli_l}, syms_by_file=dict(g3.by_file)
    )
    assert (time.perf_counter() - t0) * 1000.0 < 50.0

    # 4. Dense tRPC: 500 chained procedure defs + 1500 routes
    g4 = CallSupergraph(repo_root=Path("/tmp/adv-trpc"))
    t_l = [
        "function mw() {}",
        "function fn() {}",
        "const p0 = t.procedure.use(mw);",
        *(f"const p{i} = p{i - 1}.use(mw);" for i in range(1, 500)),
        "const r = router({",
        *(f"  k{i}: p499.input(z).query(fn)," for i in range(1500)),
        "});",
    ]
    _add_sym(g4, "r.ts", "mw", line_start=1, line_end=1)
    _add_sym(g4, "r.ts", "fn", line_start=2, line_end=2)
    t0 = time.perf_counter()
    apply_graphql_trpc_ws_bridges(g4, file_lines={"r.ts": t_l}, syms_by_file=dict(g4.by_file))
    assert (time.perf_counter() - t0) * 1000.0 < 50.0


# ---------------------------------------------------------------------------
# 7. Architecture & Hygiene Invariants
# ---------------------------------------------------------------------------


def test_module_architecture_and_hygiene_invariants() -> None:
    src_path = Path(mod.__file__).resolve()
    source = src_path.read_text(encoding="utf-8")
    lines = source.splitlines()
    assert len(lines) <= 600, f"Module exceeds 600 LOC budget: {len(lines)}"
    assert not re.search(r"#\s*type:\s*ignore", source), "Zero # type: ignore allowed"

    tree = ast.parse(source)
    forbidden: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if "call_chain_engine" in alias.name or "call_chain" in alias.name:
                    forbidden.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            mod_name = node.module or ""
            if "call_chain_engine" in mod_name or "call_chain" in mod_name:
                forbidden.append(mod_name)
    assert forbidden == [], f"Forbidden imports break acyclicity: {forbidden}"
    assert "apply_graphql_trpc_ws_bridges" in mod.__all__
    # Empty graph invocation must be a clean no-op.
    empty_g = CallSupergraph(repo_root=Path("/tmp/empty"))
    apply_graphql_trpc_ws_bridges(empty_g, file_lines={}, syms_by_file={})
    assert dict(empty_g.out_edges) == {}
