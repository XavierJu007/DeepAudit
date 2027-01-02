"""Tests for Ruby on Rails enterprise call-graph bridges (Wave 14, shard w14-cc-2)."""

from __future__ import annotations

import ast
import inspect
import re
import time
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.services.audit_engine.call_chain.graph_builder import CallSupergraph
from app.services.audit_engine.call_chain_bridges import ruby_bridges
from app.services.audit_engine.call_chain_bridges.ruby_bridges import apply_ruby_bridges
from app.services.audit_engine.intelligence.indexer import CodeIndex

_MODULE_PATH = Path(ruby_bridges.__file__).resolve()


@dataclass
class _FakeSym:
    symbol_id: str
    name: str
    qualified_name: str
    kind: str
    file_path: str
    line_start: int
    line_end: int
    language: str = "ruby"
    signature: str = ""
    parent_name: str | None = None
    is_entrypoint: bool = False
    is_declaration: bool = False


@dataclass
class _FakeEdge:
    src_id: str
    dst_id: str
    edge_kind: str
    line: int
    confidence: float
    detail: str


class _BaseFakeGraph:
    """Minimal duck-typed ``CallSupergraph`` base."""

    def __init__(self) -> None:
        self.symbols: dict[str, _FakeSym] = {}
        self.by_file: dict[str, list[str]] = defaultdict(list)
        self.methods_by_class: dict[str, dict[str, list[str]]] = defaultdict(
            lambda: defaultdict(list)
        )
        self.edges: list[_FakeEdge] = []
        self._edge_keys: set[tuple[str, str, str, str]] = set()
        self._by_name: dict[str, list[str]] = defaultdict(list)
        self.guards: list[tuple[str, dict[str, Any]]] = []
        self._route_middleware: dict[str, list[str]] = defaultdict(list)

    def add_sym(self, sym: _FakeSym, *, owner_cid: str | None = None) -> _FakeSym:
        self.symbols[sym.symbol_id] = sym
        self.by_file[sym.file_path].append(sym.symbol_id)
        self._by_name[sym.name].append(sym.symbol_id)
        if owner_cid and sym.kind in {"method", "function"}:
            self.methods_by_class[owner_cid][sym.name.removeprefix("self.")].append(sym.symbol_id)
        return sym

    def _find_preferred_symbol(self, from_file: str, name: str) -> str | None:
        cands = self._by_name.get(name, ())
        for sid in cands:
            if self.symbols[sid].file_path == from_file:
                return sid
        return cands[0] if cands else None

    def _enclosing_symbol(self, file_path: str, line: int) -> _FakeSym | None:
        hits = [
            self.symbols[sid]
            for sid in self.by_file.get(file_path, ())
            if self.symbols[sid].line_start <= line <= self.symbols[sid].line_end
        ]
        if not hits:
            return None
        return min(hits, key=lambda s: (s.line_end - s.line_start, 0 if s.kind == "method" else 1))

    def _record_edge(
        self,
        src_id: str,
        dst_id: str,
        edge_kind: str,
        line: int,
        *,
        confidence: float = 0.85,
        detail: str = "",
        record_middleware: bool | None = None,
        upgrade_direct: bool = False,
    ) -> bool:
        _ = upgrade_direct
        if src_id == dst_id:
            return False
        key = (src_id, dst_id, edge_kind, detail)
        if key in self._edge_keys:
            return False
        self._edge_keys.add(key)
        self.edges.append(_FakeEdge(src_id, dst_id, edge_kind, line, confidence, detail))
        if record_middleware or (record_middleware is None and edge_kind == "middleware"):
            if dst_id not in self._route_middleware[src_id]:
                self._route_middleware[src_id].append(dst_id)
        return True

    def has_edge(
        self,
        src_id: str,
        dst_id: str,
        edge_kind: str | None = None,
        detail_contains: str | None = None,
    ) -> bool:
        return any(
            e.src_id == src_id
            and e.dst_id == dst_id
            and (edge_kind is None or e.edge_kind == edge_kind)
            and (detail_contains is None or detail_contains in e.detail)
            for e in self.edges
        )


class _FakeGraph(_BaseFakeGraph):
    """Duck-typed graph exposing ``add_bridge_edge`` and ``add_bridge_guard``."""

    def add_bridge_edge(
        self,
        src_id: str,
        dst_id: str,
        edge_kind: str,
        line: int,
        *,
        confidence: float = 0.85,
        detail: str = "",
        record_middleware: bool | None = None,
        upgrade_direct: bool = False,
    ) -> bool:
        return self._record_edge(
            src_id,
            dst_id,
            edge_kind,
            line,
            confidence=confidence,
            detail=detail,
            record_middleware=record_middleware,
            upgrade_direct=upgrade_direct,
        )

    def add_bridge_guard(self, sym_id: str, **kwargs: Any) -> None:
        self.guards.append((sym_id, kwargs))


class _FallbackHostGraph(_BaseFakeGraph):
    """Mimics ``_BridgeHost`` which exposes ``_upgrade_or_add_edge`` without ``add_bridge_edge``."""

    def _upgrade_or_add_edge(
        self,
        src_id: str,
        dst_id: str,
        edge_kind: str,
        line: int,
        *,
        confidence: float = 0.85,
        detail: str = "",
    ) -> bool:
        return self._record_edge(
            src_id,
            dst_id,
            edge_kind,
            line,
            confidence=confidence,
            detail=detail,
            record_middleware=False,
        )


def _add_ruby_class(
    g: _BaseFakeGraph,
    rel: str,
    fqn: str,
    methods: dict[str, tuple[int, int]],
    *,
    kind: str = "class",
    line_start: int = 1,
    line_end: int = 50,
    signature: str = "",
) -> tuple[str, dict[str, str]]:
    cid = f"{rel}:{fqn}"
    short = fqn.rsplit("::", 1)[-1]
    parent = fqn.rpartition("::")[0] or None
    g.add_sym(
        _FakeSym(
            symbol_id=cid,
            name=short,
            qualified_name=fqn,
            kind=kind,
            file_path=rel,
            line_start=line_start,
            line_end=line_end,
            signature=signature or f"{kind} {fqn}",
            parent_name=parent,
        )
    )
    mids: dict[str, str] = {}
    for mname, (ms, me) in methods.items():
        mid = f"{rel}:{fqn}#{mname}"
        g.add_sym(
            _FakeSym(
                symbol_id=mid,
                name=mname,
                qualified_name=f"{fqn}#{mname}",
                kind="method",
                file_path=rel,
                line_start=ms,
                line_end=me,
                signature=f"def {mname}",
                parent_name=fqn,
            ),
            owner_cid=cid if kind == "class" else None,
        )
        mids[mname] = mid
    return cid, mids


def test_acyclic_imports_loc_and_clean_typing() -> None:
    """Verify ruby_bridges.py stays strictly acyclic, <= 600 LOC, and has 0 type: ignore."""
    src = _MODULE_PATH.read_text(encoding="utf-8")
    lines = src.splitlines()
    assert len(lines) <= 600, f"ruby_bridges.py has {len(lines)} LOC (> 600)"
    assert "type: ignore" not in src

    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert "call_chain" not in alias.name
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            assert "call_chain" not in mod

    sig = inspect.signature(apply_ruby_bridges)
    assert list(sig.parameters) == ["graph", "file_lines", "syms_by_file"]
    assert sig.parameters["file_lines"].kind is inspect.Parameter.KEYWORD_ONLY
    assert sig.parameters["syms_by_file"].kind is inspect.Parameter.KEYWORD_ONLY


def test_rails_routes_positive_and_negative_controls() -> None:
    """Cover Rails routes.rb verbs, resources/resource, namespace/scope, blocks, and negatives."""
    g = _FakeGraph()
    _, home = _add_ruby_class(
        g, "app/controllers/home_controller.rb", "HomeController", {"index": (2, 3)}
    )
    _, health = _add_ruby_class(
        g, "app/controllers/health_controller.rb", "HealthController", {"ping": (2, 3)}
    )
    _, users = _add_ruby_class(
        g,
        "app/controllers/users_controller.rb",
        "UsersController",
        {
            "index": (2, 3),
            "show": (4, 5),
            "create": (6, 7),
            "destroy": (8, 9),
            "search": (10, 11),
            "ban": (12, 13),
            "export": (14, 15),
        },
    )
    _, comments = _add_ruby_class(
        g,
        "app/controllers/comments_controller.rb",
        "CommentsController",
        {"create": (2, 3), "destroy": (4, 5)},
    )
    _, profiles = _add_ruby_class(
        g,
        "app/controllers/profiles_controller.rb",
        "ProfilesController",
        {"index": (2, 3), "show": (4, 5), "update": (6, 7)},
    )
    _, reports = _add_ruby_class(
        g, "app/controllers/reports_controller.rb", "ReportsController", {"summary": (2, 3)}
    )
    _, pages = _add_ruby_class(
        g,
        "app/controllers/pages_controller.rb",
        "PagesController",
        {"about": (2, 3), "terms": (4, 5)},
    )
    _, sessions = _add_ruby_class(
        g, "app/controllers/sessions_controller.rb", "SessionsController", {"create": (2, 3)}
    )
    _, admin_orders = _add_ruby_class(
        g,
        "app/controllers/admin/orders_controller.rb",
        "Admin::OrdersController",
        {"index": (2, 3), "show": (4, 5), "destroy": (6, 7)},
    )
    _, api_v1_items = _add_ruby_class(
        g,
        "app/controllers/api/v1/items_controller.rb",
        "Api::V1::ItemsController",
        {"index": (2, 3)},
    )
    _, billing_inv = _add_ruby_class(
        g,
        "app/controllers/billing/invoices_controller.rb",
        "Billing::InvoicesController",
        {"show": (2, 3)},
    )
    _, ghost = _add_ruby_class(
        g, "app/controllers/ghost_controller.rb", "GhostController", {"index": (2, 3)}
    )

    routes_rel = "config/routes.rb"
    routes_code = [
        "Rails.application.routes.draw do",
        '  root to: "home#index"',
        '  get "/search" => "users#search"',
        '  get "reports/summary"',
        '  match "/ping", controller: :health, action: :ping, via: :get',
        "  resources :users,",
        "    only: [:index, :show] do",
        "    member { post :ban }",
        "    collection { get :export }",
        "    resources :comments, only: %i[create]",
        "  end",
        "  resource :profile",
        "  scope module: :billing do",
        "    resources :invoices, only: [:show]",
        "  end",
        "  scope controller: :pages do",
        "    get :about",
        "  end",
        "  controller :sessions do",
        "    post :create",
        "  end",
        "  namespace :admin do",
        '    if Rails.env.development?; get "/dev_unused", to: "ghost#index"; end',
        '    get "/health", to: "/health#ping"',
        "    resources :orders, except: %w[destroy]",
        '    get "/missing", to: "ghost#index"',
        "  end",
        "  namespace :api { namespace :v1 { resources :items, only: [:index] } }",
        '  # get "/commented", to: "pages#terms"',
        "=begin",
        '  delete "/block_comment", to: "users#destroy"',
        "=end",
        "  resources :ghost, only: []",
        "end",
    ]
    rmod = f"{routes_rel}:module"
    g.add_sym(_FakeSym(rmod, "routes.rb", routes_rel, "module", routes_rel, 1, len(routes_code)))

    file_lines = {routes_rel: routes_code}
    apply_ruby_bridges(g, file_lines=file_lines, syms_by_file=dict(g.by_file))

    # Positives
    for mid in (
        home["index"],
        health["ping"],
        users["index"],
        users["show"],
        users["search"],
        users["ban"],
        users["export"],
        comments["create"],
        profiles["show"],
        profiles["update"],
        reports["summary"],
        pages["about"],
        sessions["create"],
        admin_orders["index"],
        admin_orders["show"],
        api_v1_items["index"],
        billing_inv["show"],
    ):
        assert g.symbols[mid].is_entrypoint is True, f"expected entrypoint: {mid}"
        assert g.has_edge(rmod, mid, "direct", "rails_route:"), f"missing route edge: {mid}"

    # Negative controls
    for excluded in (
        users["create"],  # excluded by only: [:index, :show]
        users["destroy"],  # inside =begin..=end block comment
        comments["destroy"],  # excluded by only: %i[create]
        profiles["index"],  # singular `resource` has no index action
        pages["terms"],  # inside # line comment
        admin_orders["destroy"],  # excluded by except: %w[destroy]
        ghost[
            "index"
        ],  # namespace :admin must NOT fall back to top-level GhostController; only: []
    ):
        assert g.symbols[excluded].is_entrypoint is False, f"unexpected entrypoint: {excluded}"
        assert not g.has_edge(rmod, excluded, "direct"), f"unexpected route edge: {excluded}"


def test_before_action_ordering_skip_inheritance_privacy_and_fallback_host() -> None:
    """Cover before_action, prepend_before_action, skip_before_action, concerns, and private defs."""
    auth_rel = "app/controllers/concerns/jwt_auth.rb"
    auth_lines = [
        "module JwtAuth",
        "  extend ActiveSupport::Concern",
        "  included do",
        "    before_action :verify_jwt",
        "  end",
        "  def verify_jwt",
        "    true",
        "  end",
        "end",
    ]
    app_rel = "app/controllers/application_controller.rb"
    app_lines = [
        "class ApplicationController < ActionController::Base",
        "  before_action :authenticate_user!",
        "  before_action :audit_log",
        "  def authenticate_user!",
        "    true",
        "  end",
        "  def audit_log",
        "    true",
        "  end",
        "end",
    ]
    users_rel = "app/controllers/users_controller.rb"
    users_lines = [
        "class UsersController < ApplicationController",
        "  include JwtAuth",
        "  prepend_before_action :load_tenant, :init_ctx",
        "  before_action :load_user, only: %i[show update destroy]",
        "  before_action :check_quota, except: [:index, :show]",
        "  skip_before_action :authenticate_user!, only: [:index]",
        "  skip_before_action :verify_jwt, only: :index",
        "  before_action :require_admin, only: :destroy",
        "  # before_action :ghost_filter",
        "  def initialize; end",
        "  def index; end",
        "  def show; end",
        "  def create; end",
        "  def destroy; end",
        "  private def inline_helper; end",
        "  def sym_private; end",
        "  private :sym_private",
        "  private",
        "  def load_tenant; end",
        "  def init_ctx; end",
        "  def load_user; end",
        "  def check_quota; end",
        "  def require_admin; end",
        "  def hidden_helper; end",
        "end",
    ]

    for use_fallback in (False, True):
        g: _BaseFakeGraph = _FallbackHostGraph() if use_fallback else _FakeGraph()
        _, jwt_m = _add_ruby_class(
            g, auth_rel, "JwtAuth", {"verify_jwt": (6, 8)}, kind="module", line_end=9
        )
        _, app_m = _add_ruby_class(
            g,
            app_rel,
            "ApplicationController",
            {"authenticate_user!": (4, 6), "audit_log": (7, 9)},
            line_end=10,
            signature="class ApplicationController < ActionController::Base",
        )
        _, u_m = _add_ruby_class(
            g,
            users_rel,
            "UsersController",
            {
                "initialize": (10, 10),
                "index": (11, 11),
                "show": (12, 12),
                "create": (13, 13),
                "destroy": (14, 14),
                "inline_helper": (15, 15),
                "sym_private": (16, 16),
                "load_tenant": (19, 19),
                "init_ctx": (20, 20),
                "load_user": (21, 21),
                "check_quota": (22, 22),
                "require_admin": (23, 23),
                "hidden_helper": (24, 24),
            },
            line_end=25,
            signature="class UsersController < ApplicationController",
        )
        apply_ruby_bridges(
            g,
            file_lines={auth_rel: auth_lines, app_rel: app_lines, users_rel: users_lines},
            syms_by_file=dict(g.by_file),
        )

        # Exact middleware order (prepend preserves :load_tenant then :init_ctx before inherited!)
        assert g._route_middleware[u_m["index"]] == [
            u_m["load_tenant"],
            u_m["init_ctx"],
            app_m["audit_log"],
        ]
        assert g._route_middleware[u_m["show"]] == [
            u_m["load_tenant"],
            u_m["init_ctx"],
            app_m["authenticate_user!"],
            app_m["audit_log"],
            jwt_m["verify_jwt"],
            u_m["load_user"],
        ]
        assert g._route_middleware[u_m["create"]] == [
            u_m["load_tenant"],
            u_m["init_ctx"],
            app_m["authenticate_user!"],
            app_m["audit_log"],
            jwt_m["verify_jwt"],
            u_m["check_quota"],
        ]
        assert g._route_middleware[u_m["destroy"]] == [
            u_m["load_tenant"],
            u_m["init_ctx"],
            app_m["authenticate_user!"],
            app_m["audit_log"],
            jwt_m["verify_jwt"],
            u_m["load_user"],
            u_m["check_quota"],
            u_m["require_admin"],
        ]

        # Negative controls: private/initialize/filter methods get ZERO middleware edges
        for non_action in (
            "initialize",
            "inline_helper",
            "sym_private",
            "hidden_helper",
            "load_user",
        ):
            assert g._route_middleware[u_m[non_action]] == []

        if not use_fallback:
            guard_by_sym: dict[str, list[str]] = defaultdict(list)
            for sid, kw in g.guards:
                if kw.get("kind") == "auth_check":
                    guard_by_sym[sid].append(str(kw.get("detail", "")))
            assert guard_by_sym[u_m["index"]] == []
            assert any("authenticate_user!" in d for d in guard_by_sym[u_m["show"]])
            assert any("verify_jwt" in d for d in guard_by_sym[u_m["show"]])
            assert any("require_admin" in d for d in guard_by_sym[u_m["destroy"]])
            assert not any("require_admin" in d for d in guard_by_sym[u_m["show"]])


def test_activesupport_concern_include_prepend_transitive_cycles_and_plain_module_negative() -> (
    None
):
    """Cover ActiveSupport::Concern links, prepend overrides, transitive dispatch, cycles, negatives."""
    g = _FakeGraph()
    files: dict[str, list[str]] = {
        "app/concerns/trackable.rb": [
            "module Trackable",
            "  extend ActiveSupport::Concern",
            "  def track_event; end",
            "end",
        ],
        "app/concerns/auditable.rb": [
            "module Auditable",
            "  extend ActiveSupport::Concern",
            "  include Trackable",
            "  def audit_action; end",
            "end",
        ],
        "app/concerns/timing_wrapper.rb": [
            "module TimingWrapper",
            "  extend ActiveSupport::Concern",
            "  def process; super; end",
            "end",
        ],
        "app/concerns/plain_helper.rb": [
            "module PlainHelper",
            "  included do",
            "    before_action :authenticate_user!",
            "  end",
            "  def plain_util; end",
            "end",
        ],
        "app/concerns/cycles.rb": [
            "module CycleA",
            "  extend ActiveSupport::Concern",
            "  include CycleB",
            "  def cyc_a; end",
            "end",
            "module CycleB",
            "  extend ActiveSupport::Concern",
            "  include CycleA",
            "  def cyc_b; end",
            "end",
        ],
        "app/services/order_service.rb": [
            "class OrderService",
            "  include Auditable",
            "  prepend TimingWrapper",
            "  include PlainHelper",
            "  include Sidekiq::Worker",
            "  # include CycleA",
            "  def process",
            "    audit_action",
            "    track_event",
            "    plain_util",
            "  end",
            "end",
        ],
        "app/services/cycle_user.rb": [
            "class CycleUser",
            "  include CycleA",
            "  def run",
            "    cyc_b",
            "  end",
            "end",
        ],
    }

    track_cid, track_m = _add_ruby_class(
        g,
        "app/concerns/trackable.rb",
        "Trackable",
        {"track_event": (3, 3)},
        kind="module",
        line_end=4,
    )
    audit_cid, audit_m = _add_ruby_class(
        g,
        "app/concerns/auditable.rb",
        "Auditable",
        {"audit_action": (4, 4)},
        kind="module",
        line_end=5,
    )
    wrap_cid, wrap_m = _add_ruby_class(
        g,
        "app/concerns/timing_wrapper.rb",
        "TimingWrapper",
        {"process": (3, 3)},
        kind="module",
        line_end=4,
    )
    plain_cid, plain_m = _add_ruby_class(
        g,
        "app/concerns/plain_helper.rb",
        "PlainHelper",
        {"plain_util": (5, 5)},
        kind="module",
        line_end=6,
    )
    cyc_a_cid, _ = _add_ruby_class(
        g,
        "app/concerns/cycles.rb",
        "CycleA",
        {"cyc_a": (4, 4)},
        kind="module",
        line_start=1,
        line_end=5,
    )
    _, cyc_b_m = _add_ruby_class(
        g,
        "app/concerns/cycles.rb",
        "CycleB",
        {"cyc_b": (9, 9)},
        kind="module",
        line_start=6,
        line_end=10,
    )
    svc_cid, svc_m = _add_ruby_class(
        g, "app/services/order_service.rb", "OrderService", {"process": (7, 11)}, line_end=12
    )
    cyc_u_cid, cyc_u_m = _add_ruby_class(
        g, "app/services/cycle_user.rb", "CycleUser", {"run": (3, 5)}, line_end=6
    )

    apply_ruby_bridges(g, file_lines=files, syms_by_file=dict(g.by_file))

    # Positives
    assert g.has_edge(svc_cid, audit_cid, "polymorphic_impl", "rails_concern_include:Auditable")
    assert g.has_edge(svc_cid, wrap_cid, "polymorphic_impl", "rails_concern_prepend:TimingWrapper")
    assert g.has_edge(
        svc_m["process"],
        wrap_m["process"],
        "polymorphic_impl",
        "rails_concern_prepend:TimingWrapper#process",
    )
    assert g.has_edge(
        svc_m["process"],
        audit_m["audit_action"],
        "polymorphic_impl",
        "rails_concern_method:Auditable#audit_action",
    )
    assert g.has_edge(
        svc_m["process"],
        track_m["track_event"],
        "polymorphic_impl",
        "rails_concern_method:Trackable#track_event",
    )
    assert g.has_edge(audit_cid, track_cid, "polymorphic_impl", "rails_concern_include:Trackable")
    # Cyclic concerns terminate cleanly and still resolve transitive methods
    assert g.has_edge(cyc_u_cid, cyc_a_cid, "polymorphic_impl", "rails_concern_include:CycleA")
    assert g.has_edge(
        cyc_u_m["run"], cyc_b_m["cyc_b"], "polymorphic_impl", "rails_concern_method:CycleB#cyc_b"
    )

    # Negative controls: plain non-Concern module & commented include
    assert not g.has_edge(svc_cid, plain_cid)
    assert not g.has_edge(svc_m["process"], plain_m["plain_util"])
    assert not g.has_edge(svc_cid, cyc_a_cid)
    assert g._route_middleware[svc_m["process"]] == []


def test_activejob_and_sidekiq_positive_and_negative_controls() -> None:
    """Cover perform_later, .set(...).perform_later, perform_async/in/at, self.class, negatives."""
    g = _FakeGraph()
    _, export_m = _add_ruby_class(
        g, "app/jobs/export_job.rb", "ExportJob", {"perform": (2, 4)}, line_end=5
    )
    _, billing_m = _add_ruby_class(
        g, "app/workers/billing_worker.rb", "BillingWorker", {"perform": (2, 4)}, line_end=5
    )
    _, sync_m = _add_ruby_class(
        g, "app/jobs/admin/sync_job.rb", "Admin::SyncJob", {"perform": (2, 4)}, line_end=5
    )
    _, batch_m = _add_ruby_class(
        g,
        "app/jobs/batch_job.rb",
        "BatchJob",
        {"perform": (2, 4), "enqueue_next": (5, 7)},
        line_end=8,
    )
    _add_ruby_class(g, "app/jobs/no_perform_job.rb", "NoPerformJob", {"helper": (2, 3)}, line_end=4)
    _, ctrl_m = _add_ruby_class(
        g,
        "app/controllers/admin/dispatch_controller.rb",
        "Admin::DispatchController",
        {"kickoff": (2, 13), "safe_strings": (14, 21)},
        line_end=22,
    )
    # Non-ruby file negative control
    py_sym = _FakeSym(
        "app/jobs/fake.py:run",
        "run",
        "run",
        "function",
        "app/jobs/fake.py",
        1,
        3,
        language="python",
    )
    g.add_sym(py_sym)

    files = {
        "app/jobs/export_job.rb": [
            "class ExportJob < ApplicationJob",
            "  def perform(id)",
            "  end",
            "end",
        ],
        "app/workers/billing_worker.rb": [
            "class BillingWorker",
            "  def perform(id)",
            "  end",
            "end",
        ],
        "app/jobs/admin/sync_job.rb": [
            "class Admin::SyncJob < ApplicationJob",
            "  def perform(id)",
            "  end",
            "end",
        ],
        "app/jobs/batch_job.rb": [
            "class BatchJob < ApplicationJob",
            "  def perform(cursor)",
            "  end",
            "  def enqueue_next(cursor)",
            "    self.class.perform_later(cursor + 1)",
            "  end",
            "end",
        ],
        "app/jobs/no_perform_job.rb": ["class NoPerformJob", "  def helper; end", "end"],
        "app/controllers/admin/dispatch_controller.rb": [
            "class Admin::DispatchController < ApplicationController",
            "  def kickoff",
            "    ExportJob.perform_later(1)",
            "    ExportJob.set(wait: 5.minutes, queue: :low).perform_later(2)",
            "    BillingWorker.perform_async(3)",
            "    BillingWorker.perform_in(10.minutes, 4)",
            "    BillingWorker.perform_at(1.hour.from_now, 5)",
            "    SyncJob.perform_later(6)",
            "    UnknownJob.perform_later(7)",
            "    NoPerformJob.perform_later(8)",
            "  end",
            "  def safe_strings",
            '    msg1 = "ExportJob.perform_later(1)"',
            "    msg2 = 'BillingWorker.perform_async(2)'",
            "    # Admin::SyncJob.perform_later(3)",
            "=begin",
            "    ExportJob.perform_in(1, 2)",
            "=end",
            "  end",
            "end",
        ],
        "app/jobs/fake.py": ["def run():", "    ExportJob.perform_later(1)", ""],
    }

    apply_ruby_bridges(g, file_lines=files, syms_by_file=dict(g.by_file))

    # Positives
    assert g.has_edge(
        ctrl_m["kickoff"], export_m["perform"], "async_task", "ExportJob.perform_later->perform"
    )
    assert g.has_edge(
        ctrl_m["kickoff"],
        billing_m["perform"],
        "async_task",
        "BillingWorker.perform_async->perform",
    )
    assert g.has_edge(
        ctrl_m["kickoff"], billing_m["perform"], "async_task", "BillingWorker.perform_in->perform"
    )
    assert g.has_edge(
        ctrl_m["kickoff"], billing_m["perform"], "async_task", "BillingWorker.perform_at->perform"
    )
    assert g.has_edge(
        ctrl_m["kickoff"], sync_m["perform"], "async_task", "Admin::SyncJob.perform_later->perform"
    )
    assert g.has_edge(
        batch_m["enqueue_next"], batch_m["perform"], "async_task", "BatchJob.perform_later->perform"
    )

    # Negative controls
    assert not any(e.src_id == ctrl_m["safe_strings"] for e in g.edges)
    assert not any(e.src_id == py_sym.symbol_id for e in g.edges)


def test_activerecord_callbacks_lifecycle_on_filtering_skip_and_negative_controls() -> None:
    """Cover AR callbacks (before_save/after_commit/before_validation/after_create) and negatives."""
    g = _FakeGraph()
    files = {
        "app/models/concerns/stampable.rb": [
            "module Stampable",
            "  extend ActiveSupport::Concern",
            "  included do",
            "    before_save :stamp_record",
            "  end",
            "  def stamp_record; end",
            "end",
        ],
        "app/models/application_record.rb": [
            "class ApplicationRecord < ActiveRecord::Base",
            "  before_save :skipped_hook",
            "  def skipped_hook; end",
            "end",
        ],
        "app/models/user.rb": [
            "class User < ApplicationRecord",
            "  include Stampable",
            "  skip_callback :save, :before, :skipped_hook",
            "  before_validation :normalize_email",
            "  before_save :hash_token",
            "  after_create :send_welcome",
            "  after_update :notify_profile_change",
            "  after_destroy :cleanup_sessions",
            "  after_commit :sync_create_only, on: :create",
            "  after_commit :sync_write, on: [:create, :update]",
            "  after_commit :audit_all_commits",
            "  after_destroy_commit :purge_cdn",
            "  def normalize_email; end",
            "  def hash_token; end",
            "  def send_welcome; end",
            "  def notify_profile_change; end",
            "  def cleanup_sessions; end",
            "  def sync_create_only; end",
            "  def sync_write; end",
            "  def audit_all_commits; end",
            "  def purge_cdn; end",
            "  def refresh!",
            "    self.save!",
            "  end",
            "end",
        ],
        "app/models/other_model.rb": [
            "class OtherModel < ActiveRecord::Base",
            "end",
        ],
        "app/controllers/users_controller.rb": [
            "class UsersController < ApplicationController",
            "  def set_user",
            "    @user = User.find(params[:id])",
            "  end",
            "  def create_via_class",
            "    User.create!(email: params[:email])",
            "  end",
            "  def create_via_new",
            "    u = User.new(email: params[:email])",
            "    u.save!",
            "  end",
            "  def update_existing",
            "    @user.update!(email: params[:email])",
            "  end",
            "  def destroy_existing",
            "    @user.destroy!",
            "  end",
            "  def validate_only",
            "    u = User.find(params[:id])",
            "    u.valid?",
            "  end",
            "  def callback_skippers",
            "    u = User.find(params[:id])",
            "    User.update_all(active: false)",
            '    u.update_column(:email, "x")',
            '    u.update_columns(email: "x")',
            "    u.delete",
            "    User.delete_all",
            "    User.insert_all([{ email: 'a' }])",
            "    User.upsert_all([{ email: 'a' }])",
            "    OtherModel.create!(name: 'z')",
            '    note = "User.create!(email: 1)"',
            "  end",
            "end",
        ],
    }

    _, stamp_m = _add_ruby_class(
        g,
        "app/models/concerns/stampable.rb",
        "Stampable",
        {"stamp_record": (6, 6)},
        kind="module",
        line_end=7,
    )
    _, app_rec_m = _add_ruby_class(
        g,
        "app/models/application_record.rb",
        "ApplicationRecord",
        {"skipped_hook": (3, 3)},
        line_end=4,
        signature="class ApplicationRecord < ActiveRecord::Base",
    )
    user_cid, user_m = _add_ruby_class(
        g,
        "app/models/user.rb",
        "User",
        {
            "normalize_email": (13, 13),
            "hash_token": (14, 14),
            "send_welcome": (15, 15),
            "notify_profile_change": (16, 16),
            "cleanup_sessions": (17, 17),
            "sync_create_only": (18, 18),
            "sync_write": (19, 19),
            "audit_all_commits": (20, 20),
            "purge_cdn": (21, 21),
            "refresh!": (22, 24),
        },
        line_end=25,
        signature="class User < ApplicationRecord",
    )
    _add_ruby_class(
        g,
        "app/models/other_model.rb",
        "OtherModel",
        {},
        line_end=2,
        signature="class OtherModel < ActiveRecord::Base",
    )
    _, ctrl_m = _add_ruby_class(
        g,
        "app/controllers/users_controller.rb",
        "UsersController",
        {
            "set_user": (2, 4),
            "create_via_class": (5, 7),
            "create_via_new": (8, 11),
            "update_existing": (12, 14),
            "destroy_existing": (15, 17),
            "validate_only": (18, 21),
            "callback_skippers": (22, 33),
        },
        line_end=34,
    )

    apply_ruby_bridges(g, file_lines=files, syms_by_file=dict(g.by_file))

    def _cb_targets(src_id: str) -> set[str]:
        return {e.dst_id for e in g.edges if e.src_id == src_id and e.edge_kind == "callback"}

    # Structural model -> callback edges (includes concern, excludes skip_callback)
    assert _cb_targets(user_cid) == {
        stamp_m["stamp_record"],
        user_m["normalize_email"],
        user_m["hash_token"],
        user_m["send_welcome"],
        user_m["notify_profile_change"],
        user_m["cleanup_sessions"],
        user_m["sync_create_only"],
        user_m["sync_write"],
        user_m["audit_all_commits"],
        user_m["purge_cdn"],
    }
    assert app_rec_m["skipped_hook"] not in _cb_targets(user_cid)

    expected_create = {
        stamp_m["stamp_record"],
        user_m["normalize_email"],
        user_m["hash_token"],
        user_m["send_welcome"],
        user_m["sync_create_only"],
        user_m["sync_write"],
        user_m["audit_all_commits"],
    }
    assert _cb_targets(ctrl_m["create_via_class"]) == expected_create
    assert _cb_targets(ctrl_m["create_via_new"]) == expected_create

    # Cross-method @user.update! fires update/save/commit (NOT after_create or on: :create)
    assert _cb_targets(ctrl_m["update_existing"]) == {
        stamp_m["stamp_record"],
        user_m["normalize_email"],
        user_m["hash_token"],
        user_m["notify_profile_change"],
        user_m["sync_write"],
        user_m["audit_all_commits"],
    }

    # @user.destroy! fires ONLY destroy + destroy_commit + unrestricted after_commit
    assert _cb_targets(ctrl_m["destroy_existing"]) == {
        user_m["cleanup_sessions"],
        user_m["audit_all_commits"],
        user_m["purge_cdn"],
    }

    # u.valid? fires ONLY before_validation
    assert _cb_targets(ctrl_m["validate_only"]) == {user_m["normalize_email"]}

    # self.save! inside model fires save/create/update callbacks
    assert user_m["hash_token"] in _cb_targets(user_m["refresh!"])
    assert user_m["audit_all_commits"] in _cb_targets(user_m["refresh!"])

    # Negative controls: callback-skipping methods + OtherModel + string literal fire ZERO callbacks
    assert _cb_targets(ctrl_m["callback_skippers"]) == set()


def test_real_code_index_and_call_supergraph_e2e(tmp_path: Path) -> None:
    """Verify end-to-end against real CodeIndex + CallSupergraph with both symbol objects and IDs."""
    repo = tmp_path / "rails_app"
    files = {
        "config/routes.rb": (
            "Rails.application.routes.draw do\n"
            "  namespace :admin do\n"
            "    resources :orders, only: [:index, :create]\n"
            "  end\n"
            "end\n"
        ),
        "app/controllers/concerns/authenticatable.rb": (
            "module Authenticatable\n"
            "  extend ActiveSupport::Concern\n"
            "  included do\n"
            "    before_action :authenticate_user!\n"
            "  end\n"
            "  def authenticate_user!\n"
            "    current_user\n"
            "  end\n"
            "  def current_user\n"
            "    @current_user\n"
            "  end\n"
            "end\n"
        ),
        "app/controllers/application_controller.rb": (
            "class ApplicationController < ActionController::Base\n"
            "  include Authenticatable\n"
            "  def load_tenant\n"
            "    @tenant = 1\n"
            "  end\n"
            "end\n"
        ),
        "app/controllers/admin/orders_controller.rb": (
            "module Admin\n"
            "  class OrdersController < ApplicationController\n"
            "    prepend_before_action :load_tenant\n"
            "    skip_before_action :authenticate_user!, only: [:index]\n"
            "    def index\n"
            "      Order.update_all(seen: true)\n"
            "    end\n"
            "    def create\n"
            "      current_user\n"
            "      Order.create!(total: params[:total])\n"
            "      InvoiceJob.perform_later(1)\n"
            "    end\n"
            "  end\n"
            "end\n"
        ),
        "app/models/order.rb": (
            "class Order < ApplicationRecord\n"
            "  before_validation :normalize_total\n"
            "  after_commit :publish_event, on: :create\n"
            "  def normalize_total; end\n"
            "  def publish_event; end\n"
            "end\n"
        ),
        "app/jobs/invoice_job.rb": (
            "class InvoiceJob < ApplicationJob\n  def perform(order_id)\n    order_id\n  end\nend\n"
        ),
    }
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    code_idx = CodeIndex(repo)
    code_idx.build()
    file_lines = {rel: content.splitlines() for rel, content in files.items()}

    for pass_symbol_objects in (True, False):
        sg = CallSupergraph.from_code_index(code_idx)
        syms_by_file: dict[str, list[Any]] = (
            {rel: [sg.symbols[sid] for sid in sids] for rel, sids in sg.by_file.items()}
            if pass_symbol_objects
            else {rel: list(sids) for rel, sids in sg.by_file.items()}
        )
        apply_ruby_bridges(sg, file_lines=file_lines, syms_by_file=syms_by_file)

        def _find(
            graph_obj: CallSupergraph, file_suffix: str, name: str, kind: str = "method"
        ) -> str:
            hits = [
                sid
                for sid, s in graph_obj.symbols.items()
                if s.file_path.endswith(file_suffix) and s.name == name and s.kind == kind
            ]
            assert len(hits) == 1, (
                f"expected 1 symbol for {file_suffix}:{name} ({kind}), got {hits}"
            )
            return hits[0]

        idx_m = _find(sg, "orders_controller.rb", "index")
        cre_m = _find(sg, "orders_controller.rb", "create")
        auth_m = _find(sg, "authenticatable.rb", "authenticate_user!")
        cur_m = _find(sg, "authenticatable.rb", "current_user")
        ten_m = _find(sg, "application_controller.rb", "load_tenant")
        inv_m = _find(sg, "invoice_job.rb", "perform")
        norm_m = _find(sg, "order.rb", "normalize_total")
        pub_m = _find(sg, "order.rb", "publish_event")
        app_c = _find(sg, "application_controller.rb", "ApplicationController", "class")
        auth_c = _find(sg, "authenticatable.rb", "Authenticatable", "module")

        # 1. Routes marked as entrypoints
        assert sg.symbols[idx_m].is_entrypoint is True
        assert sg.symbols[cre_m].is_entrypoint is True
        # 2. before_action + prepend + skip_before_action + auth_check guard
        assert sg._route_middleware[cre_m] == [ten_m, auth_m]
        assert sg._route_middleware[idx_m] == [ten_m]
        assert any(g.get("kind") == "auth_check" for g in sg._bridge_guards.get(cre_m, ()))
        assert not any(g.get("kind") == "auth_check" for g in sg._bridge_guards.get(idx_m, ()))
        # 3. Concern container link
        assert any(
            e.dst_id == auth_c and e.edge_kind == "polymorphic_impl" for e in sg.out_edges[app_c]
        )
        # 4. ActiveJob async_task link
        assert any(e.dst_id == inv_m and e.edge_kind == "async_task" for e in sg.out_edges[cre_m])
        # 5. ActiveRecord callbacks on Order.create! and NOT on Order.update_all
        cre_cbs = {e.dst_id for e in sg.out_edges[cre_m] if e.edge_kind == "callback"}
        idx_cbs = {e.dst_id for e in sg.out_edges[idx_m] if e.edge_kind == "callback"}
        assert {norm_m, pub_m} <= cre_cbs
        assert idx_cbs == set()
        # 6. Concern method exists and is reachable
        assert cur_m in sg.symbols


def test_64kb_adversarial_redos_all_regexes_and_e2e() -> None:
    """Every compiled regex and full apply_ruby_bridges must finish < 50ms on 64KB payloads."""
    patterns = [
        (name, obj) for name, obj in vars(ruby_bridges).items() if isinstance(obj, re.Pattern)
    ]
    assert len(patterns) >= 12

    payloads: dict[str, str] = {
        "upper_64k": "A" * 65536,
        "lower_64k": "a" * 65536,
        "const_chain_64k": "A::" * 21845,
        "dotted_64k": "a." * 32768,
        "job_set_64k": "A.set(" * 10922,
        "sym_list_64k": ":a, " * 16384,
        "opt_only_64k": ",only: " * 9362,
        "opt_unclosed_arr_64k": ",only: [a" * 7281,
        "arrow_64k": "=>'a" * 16384,
        "do_pipe_64k": "do |a" * 13107,
        "brace_space_64k": "{ " * 32768 + "x",
        "spaces_64k": " " * 65530 + "x",
        "escaped_dquote_64k": r"\"" * 32768 + " # c",
        "interp_64k": "#{" * 32768,
        "begin_block_64k": "=begin\n" * 9362,
        "ar_assign_64k": "@a = A::B." * 6553,
        "route_line_64k": "get '/a', " * 6553,
        "ident_spaces_64k": "a" + " " * 65530 + "x",
    }

    for pname, pat in patterns:
        for label, payload in payloads.items():
            t0 = time.perf_counter()
            for _ in pat.finditer(payload):
                pass
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert elapsed_ms < 50.0, f"{pname} took {elapsed_ms:.2f}ms on {label}"

    # End-to-end 64KB adversarial inputs into apply_ruby_bridges
    e2e_cases: dict[str, tuple[str, list[str]]] = {
        "routes_64k_single_line": ("config/routes.rb", ["get '/a', " * 6553 + "to: 'u#show'"]),
        "routes_64k_nested_ns": (
            "config/routes.rb",
            ["namespace :a do"] * 2048 + ['get "/x", to: "u#show"'] + ["end"] * 2048,
        ),
        "controller_64k_many_methods": (
            "app/controllers/big_controller.rb",
            ["class BigController < ApplicationController", "  before_action :a, " * 200]
            + [f"  def m{i}; end" for i in range(1800)]
            + ["end"],
        ),
        "controller_single_line_4k_before_action": (
            "app/controllers/big_filters_controller.rb",
            [
                "class BigFiltersController < ApplicationController",
                "  before_action " + ", ".join(f":f{i}" for i in range(4000)),
            ]
            + [f"  def a{j}; end" for j in range(20)]
            + ["end"],
        ),
        "controller_1500_before_action_50_actions": (
            "app/controllers/many_filters_controller.rb",
            ["class ManyFiltersController < ApplicationController"]
            + [f"  before_action :f{i}" for i in range(1500)]
            + [f"  def a{j}; end" for j in range(50)]
            + ["end"],
        ),
        "controller_2500_before_action_5_actions": (
            "app/controllers/huge_filters_controller.rb",
            ["class HugeFiltersController < ApplicationController"]
            + [f"  before_action :f{i}" for i in range(2500)]
            + [f"  def a{j}; end" for j in range(5)]
            + ["end"],
        ),
        "models_2100_classes_with_methods": (
            "app/models/many_models.rb",
            [line for i in range(2100) for line in (f"class C{i}", f"  def m{i}; end", "end")],
        ),
        "modules_1500_nested": (
            "app/models/nested_mods.rb",
            [f"module M{i}" for i in range(1500)] + ["  def leaf; end"] + ["end"] * 1500,
        ),
        "chained_inheritance_2000_classes": (
            "app/controllers/chain_ctrl.rb",
            [
                "class C0 < ApplicationController",
                "  before_action :authenticate_user!",
                "  def authenticate_user!; end",
                "end",
            ]
            + [line for i in range(1, 2000) for line in (f"class C{i} < C{i - 1}", "end")]
            + ["class LeafController < C1999", "  def index; end", "end"],
        ),
        "chained_concerns_1000": (
            "app/models/concerns_chain.rb",
            ["module K0", "  extend ActiveSupport::Concern", "  def helper_x; end", "end"]
            + [
                line
                for i in range(1, 1000)
                for line in (
                    f"module K{i}",
                    "  extend ActiveSupport::Concern",
                    f"  include K{i - 1}",
                    "end",
                )
            ],
        ),
        "chained_controllers_500_unres": (
            "app/controllers/chained_unres.rb",
            [
                line
                for i in range(500)
                for line in (
                    f"class Ctrl{i} < {'Ctrl' + str(i - 1) if i > 0 else 'ApplicationController'}",
                    f"  before_action :f{i}",
                    f"  def a{i}; end",
                    "end",
                )
            ],
        ),
        "service_64k_lexer_and_ar": (
            "app/services/adv_service.rb",
            [
                "class AdvService",
                "  def run",
                "    x = '" + r"\'" * 10000 + "' # comment",
                '    y = "' + "#{" * 8000 + '"',
                "    " + "A::" * 8000,
                "    " + "a." * 10000,
                "  end",
                "end",
            ],
        ),
    }

    for label, (rel, lines) in e2e_cases.items():
        g = _FakeGraph()
        if label == "controller_64k_many_methods":
            meths = {f"m{i}": (i + 3, i + 3) for i in range(1800)}
            _add_ruby_class(g, rel, "BigController", meths, line_start=1, line_end=len(lines))
        elif label == "controller_single_line_4k_before_action":
            meths = {f"a{j}": (j + 3, j + 3) for j in range(20)}
            _add_ruby_class(
                g, rel, "BigFiltersController", meths, line_start=1, line_end=len(lines)
            )
        elif label == "controller_1500_before_action_50_actions":
            meths = {f"a{j}": (1502 + j, 1502 + j) for j in range(50)}
            _add_ruby_class(
                g, rel, "ManyFiltersController", meths, line_start=1, line_end=len(lines)
            )
        elif label == "controller_2500_before_action_5_actions":
            meths = {f"a{j}": (2502 + j, 2502 + j) for j in range(5)}
            _add_ruby_class(
                g, rel, "HugeFiltersController", meths, line_start=1, line_end=len(lines)
            )
        elif label == "models_2100_classes_with_methods":
            for i in range(2100):
                base_ln = i * 3 + 1
                _add_ruby_class(
                    g,
                    rel,
                    f"C{i}",
                    {f"m{i}": (base_ln + 1, base_ln + 1)},
                    line_start=base_ln,
                    line_end=base_ln + 2,
                )
        elif label == "modules_1500_nested":
            tot_ln = len(lines)
            for i in range(1500):
                _add_ruby_class(
                    g,
                    rel,
                    f"M{i}",
                    {"leaf": (1501, 1501)} if i == 1499 else {},
                    kind="module",
                    line_start=i + 1,
                    line_end=tot_ln - i,
                )
        elif label == "chained_inheritance_2000_classes":
            _add_ruby_class(
                g,
                rel,
                "C0",
                {"authenticate_user!": (3, 3)},
                line_start=1,
                line_end=4,
                signature="class C0 < ApplicationController",
            )
            for i in range(1, 2000):
                st = 5 + (i - 1) * 2
                _add_ruby_class(
                    g,
                    rel,
                    f"C{i}",
                    {},
                    line_start=st,
                    line_end=st + 1,
                    signature=f"class C{i} < C{i - 1}",
                )
            leaf_st = 5 + 1999 * 2
            _add_ruby_class(
                g,
                rel,
                "LeafController",
                {"index": (leaf_st + 1, leaf_st + 1)},
                line_start=leaf_st,
                line_end=leaf_st + 2,
                signature="class LeafController < C1999",
            )
        elif label == "chained_concerns_1000":
            _add_ruby_class(
                g, rel, "K0", {"helper_x": (3, 3)}, kind="module", line_start=1, line_end=4
            )
            for i in range(1, 1000):
                st = 5 + (i - 1) * 4
                _add_ruby_class(g, rel, f"K{i}", {}, kind="module", line_start=st, line_end=st + 3)
        elif label == "chained_controllers_500_unres":
            for i in range(500):
                st = 1 + i * 4
                sup = f"Ctrl{i - 1}" if i > 0 else "ApplicationController"
                _add_ruby_class(
                    g,
                    rel,
                    f"Ctrl{i}",
                    {f"a{i}": (st + 2, st + 2)},
                    line_start=st,
                    line_end=st + 3,
                    signature=f"class Ctrl{i} < {sup}",
                )
        elif label == "service_64k_lexer_and_ar":
            _add_ruby_class(
                g, rel, "AdvService", {"run": (2, 7)}, line_start=1, line_end=len(lines)
            )
        else:
            g.add_sym(_FakeSym(f"{rel}:module", "routes.rb", rel, "module", rel, 1, len(lines)))
        t0 = time.perf_counter()
        apply_ruby_bridges(g, file_lines={rel: lines}, syms_by_file=dict(g.by_file))
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 50.0, f"E2E apply_ruby_bridges took {elapsed_ms:.2f}ms on {label}"
