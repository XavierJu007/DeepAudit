"""Positive, negative-control, e2e, and 64KB adversarial timing tests for Wave 14 route matrix."""

from __future__ import annotations

import json
import time
from pathlib import Path

from app.services.audit_engine.route_matrix import extract_route_matrix
from app.services.audit_engine.route_matrix_pkg.modern_langs_extractor import (
    _extract_modern_lang_routes,
)


def _by_key(matrix: dict, *, framework: str | None = None) -> dict[tuple[str, str], dict]:
    return {
        (r["method"], r["path"]): r
        for r in matrix["routes"]
        if framework is None or r["framework"] == framework
    }


def test_csharp_controller_minimal_api_and_negative_controls(tmp_path: Path) -> None:
    cs_file = tmp_path / "OrdersController.cs"
    cs_file.write_text(
        """
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

public class GenericRepo<T> where T : class {
    public T Find() { return default; }
}

[ApiController]
[Route("api/[controller]")]
[Authorize]
public class OrdersController : ControllerBase {
    // [HttpGet("/fake-comment")]
    private readonly string _hint = "[HttpPost(\\"/fake-string\\")]";

    [HttpGet("{id}")]
    public IActionResult GetOrder(string id) { return Ok(); }

    [Authorize(Roles = "Admin")]
    [HttpDelete("{id}")]
    public IActionResult DeleteOrder(string id) { return Ok(); }

    [Authorize(Policy = "CanEdit")]
    [HttpPatch("{id}")]
    public IActionResult PatchOrder(string id, [FromBody] object body) { return Ok(); }

    [AllowAnonymous]
    [HttpGet("health")]
    public IActionResult Health() { return Ok(); }
}

[Route("api/billing")]
public class BillingController : ControllerBase {
    [Authorize]
    [HttpGet("invoices")]
    public IActionResult ListInvoices() { return Ok(); }

    [Authorize(AuthenticationSchemes = "Bearer")]
    [HttpGet("status")]
    public IActionResult Status() { return Ok(); }

    [HttpPost("charge")]
    public IActionResult Charge() { return Ok(); }
}

public static class MinimalRoutes {
    public static void Map(WebApplication app) {
        app.MapGet("/api/min/open", () => "open");
        app.MapPost("/api/min/auth", () => "auth").RequireAuthorization();
        app.MapPut("/api/min/admin", () => "admin").RequireAuthorization("AdminPolicy");
        app.MapDelete("/api/min/pub", () => "pub").AllowAnonymous();
        var g = app.MapGroup("/api/grouped").RequireAuthorization();
        g.MapGet("/items", ListItems);
    }
}
""".strip()
        + "\n",
        encoding="utf-8",
    )

    matrix = extract_route_matrix(tmp_path)
    routes = _by_key(matrix, framework="aspnetcore")

    assert ("GET", "/fake-comment") not in routes
    assert ("POST", "/fake-string") not in routes
    assert routes[("GET", "/api/orders/{id}")]["guard_status"] == "router_inherited"
    assert routes[("DELETE", "/api/orders/{id}")]["guard_status"] == "explicit_authz"
    assert routes[("PATCH", "/api/orders/{id}")]["guard_status"] == "explicit_authz"
    assert routes[("PATCH", "/api/orders/{id}")]["has_input_validation"] is True
    assert routes[("GET", "/api/orders/health")]["guard_status"] == "public_declared"

    assert routes[("GET", "/api/billing/invoices")]["guard_status"] == "authenticated_only"
    assert routes[("GET", "/api/billing/status")]["guard_status"] == "authenticated_only"
    assert routes[("POST", "/api/billing/charge")]["guard_status"] == "missing_guard"
    assert routes[("POST", "/api/billing/charge")]["anomaly"] is True

    assert routes[("GET", "/api/min/open")]["guard_status"] == "missing_guard"
    assert routes[("POST", "/api/min/auth")]["guard_status"] == "authenticated_only"
    assert routes[("PUT", "/api/min/admin")]["guard_status"] == "explicit_authz"
    assert routes[("DELETE", "/api/min/pub")]["guard_status"] == "public_declared"
    assert routes[("GET", "/api/grouped/items")]["guard_status"] == "router_inherited"


def test_rails_routes_controllers_inheritance_skip_and_negative_controls(tmp_path: Path) -> None:
    cfg = tmp_path / "config"
    ctrls = tmp_path / "app" / "controllers"
    (ctrls / "api" / "v1").mkdir(parents=True)
    cfg.mkdir(parents=True)

    (cfg / "routes.rb").write_text(
        """
Rails.application.routes.draw do
  # get "/fake", to: "fake#show"
  get "/health", to: "health#show"
  namespace :api do
    scope "/v1", module: :v1 do
      resources :orders, only: [:index, :show, :create, :destroy] do
        member do
          post :approve
        end
        collection do
          get :export
        end
      end
    end
  end
  resources :reports, only: [:index, :destroy]
end
""".strip()
        + "\n",
        encoding="utf-8",
    )
    (ctrls / "application_controller.rb").write_text(
        """
class ApplicationController < ActionController::Base
  before_action :authenticate_user!
end
""".strip()
        + "\n",
        encoding="utf-8",
    )
    (ctrls / "api" / "v1" / "orders_controller.rb").write_text(
        """
module Api
  module V1
    class OrdersController < ApplicationController
      before_action :set_order
      skip_before_action :authenticate_user!, only: [:destroy]

      def index
      end

      def show
        authorize! @order
      end

      def create
        params.require(:order).permit(:item)
      end

      def destroy
      end

      def approve
      end

      def export
      end
    end
  end
end
""".strip()
        + "\n",
        encoding="utf-8",
    )
    (ctrls / "reports_controller.rb").write_text(
        """
class ReportsController < ActionController::Base
  before_action :authenticate_user!, only: [:index]
  before_action :set_report, only: [:destroy]

  def index
  end

  def destroy
  end
end
""".strip()
        + "\n",
        encoding="utf-8",
    )

    matrix = extract_route_matrix(tmp_path)
    routes = _by_key(matrix, framework="rails")

    assert ("GET", "/fake") not in routes
    assert routes[("GET", "/health")]["guard_status"] == "public_declared"
    assert routes[("GET", "/api/v1/orders")]["guard_status"] == "router_inherited"
    assert routes[("GET", "/api/v1/orders/:id")]["guard_status"] == "explicit_authz"
    assert routes[("POST", "/api/v1/orders")]["has_input_validation"] is True
    assert routes[("DELETE", "/api/v1/orders/:id")]["guard_status"] == "missing_guard"
    assert routes[("DELETE", "/api/v1/orders/:id")]["anomaly"] is True
    assert ("POST", "/api/v1/orders/:id/approve") in routes
    assert ("GET", "/api/v1/orders/export") in routes
    assert routes[("GET", "/reports")]["guard_status"] == "authenticated_only"
    assert routes[("DELETE", "/reports/:id")]["guard_status"] == "missing_guard"
    assert routes[("DELETE", "/reports/:id")]["anomaly"] is True


def test_rails_standalone_controller_emits_no_phantom_routes(tmp_path: Path) -> None:
    (tmp_path / "users_controller.rb").write_text(
        "class UsersController < ApplicationController\n  def index\n  end\nend\n",
        encoding="utf-8",
    )
    matrix = extract_route_matrix(tmp_path)
    assert matrix["routes"] == []


def test_rust_axum_actix_rocket_and_negative_controls(tmp_path: Path) -> None:
    (tmp_path / "axum_app.rs").write_text(
        """
use axum::{Router, routing::get};

async fn list_items(user: AuthUser) {}
async fn create_item() {}
async fn delete_user(admin: AdminUser) {}
async fn public_cors() {}

fn build() -> Router {
    Router::new()
        .route("/api/items", get(list_items).post(create_item))
        .route("/api/admin/users", delete(delete_user))
        .route("/api/open", get(public_cors)).layer(CorsLayer::permissive());
    Router::new()
        .route("/api/layered", get(public_cors)).layer(AuthLayer::new());
}
""".strip()
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "actix_app.rs").write_text(
        """
use actix_web::{get, post, web};

// #[get("/fake-comment")]
const S: &str = "#[get(\\"/fake-string\\")]";

#[get("/profile")]
async fn profile(claims: Claims) {}

#[get("/admin")]
#[protect("ADMIN")]
async fn admin_panel() {}

#[post("/orders")]
async fn create_order() {}

#[get("/secrets")]
async fn get_secrets() {}

fn cfg(cfg: &mut web::ServiceConfig) {
    cfg.service(web::scope("/api/v2").wrap(HttpAuthentication::bearer(v)).service(get_secrets));
    cfg.service(web::scope("/api/raw").wrap(Logger::default()).service(create_order));
}
""".strip()
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "rocket_app.rs").write_text(
        """
use rocket::get;

#[get("/me", format = "json")]
fn me(user: AuthUser) {}
""".strip()
        + "\n",
        encoding="utf-8",
    )

    matrix = extract_route_matrix(tmp_path)
    axum = _by_key(matrix, framework="axum")
    actix = _by_key(matrix, framework="actix")
    rocket = _by_key(matrix, framework="rocket")

    assert axum[("GET", "/api/items")]["guard_status"] == "authenticated_only"
    assert axum[("POST", "/api/items")]["guard_status"] == "missing_guard"
    assert axum[("DELETE", "/api/admin/users")]["guard_status"] == "explicit_authz"
    assert axum[("GET", "/api/open")]["guard_status"] == "missing_guard"
    assert axum[("GET", "/api/layered")]["guard_status"] == "router_inherited"

    assert ("GET", "/fake-comment") not in actix
    assert ("GET", "/fake-string") not in actix
    assert actix[("GET", "/profile")]["guard_status"] == "authenticated_only"
    assert actix[("GET", "/admin")]["guard_status"] == "explicit_authz"
    assert actix[("POST", "/api/raw/orders")]["guard_status"] == "missing_guard"
    assert actix[("GET", "/api/v2/secrets")]["guard_status"] == "router_inherited"

    assert rocket[("GET", "/me")]["guard_status"] == "authenticated_only"


def test_graphql_sdl_directives_and_negative_controls(tmp_path: Path) -> None:
    (tmp_path / "schema.graphql").write_text(
        '''
"""
type Query {
  fakeDoc: String @auth
}
"""
# fakeComment: String @auth

type Query @auth {
  me: User
  publicBanner: String @public
  search(filter: Filter = { role: "guest" }): [Item!]! @requiresRole(role: ADMIN)
}

type Mutation {
  login(email: String!): String @public
  promoteUser(id: ID!): Boolean! @auth(requires: ADMIN)
  deleteAccount(id: ID!): Boolean!
}
'''.strip()
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "extra.gql").write_text(
        "extend type Query {\n  health: String\n  auditLog: [String!]! @auth\n}\n",
        encoding="utf-8",
    )

    matrix = extract_route_matrix(tmp_path)
    gql = _by_key(matrix, framework="graphql")

    assert ("QUERY", "/graphql/query/fakeDoc") not in gql
    assert ("QUERY", "/graphql/query/fakeComment") not in gql
    assert gql[("QUERY", "/graphql/query/me")]["guard_status"] == "router_inherited"
    assert gql[("QUERY", "/graphql/query/publicBanner")]["guard_status"] == "public_declared"
    assert gql[("QUERY", "/graphql/query/search")]["guard_status"] == "explicit_authz"
    assert gql[("POST", "/graphql/mutation/login")]["guard_status"] == "public_declared"
    assert gql[("POST", "/graphql/mutation/promoteUser")]["guard_status"] == "explicit_authz"
    assert gql[("POST", "/graphql/mutation/deleteAccount")]["guard_status"] == "missing_guard"
    assert gql[("POST", "/graphql/mutation/deleteAccount")]["anomaly"] is True
    assert gql[("QUERY", "/graphql/query/health")]["guard_status"] == "public_declared"
    assert gql[("QUERY", "/graphql/query/auditLog")]["guard_status"] == "authenticated_only"


def test_end_to_end_extract_route_matrix_all_modern_langs(tmp_path: Path) -> None:
    (tmp_path / "App.cs").write_text(
        'app.MapGet("/api/cs", () => "x").RequireAuthorization("Admin");\n', encoding="utf-8"
    )
    (tmp_path / "routes.rb").write_text('get "/api/rb", to: "items#index"\n', encoding="utf-8")
    (tmp_path / "items_controller.rb").write_text(
        "class ItemsController\n  before_action :authenticate_user!\n  def index\n  end\nend\n",
        encoding="utf-8",
    )
    (tmp_path / "main.rs").write_text(
        '#[get("/api/rs")]\nasync fn rs_ep(u: AuthUser) {}\n', encoding="utf-8"
    )
    (tmp_path / "api.graphql").write_text("type Query { viewer: String @auth }\n", encoding="utf-8")

    matrix = extract_route_matrix(tmp_path)
    assert matrix["files_scanned"] == 5
    assert {"aspnetcore", "rails", "actix", "graphql"} <= set(matrix["frameworks"])
    assert matrix["summary"]["total_routes"] == len(matrix["routes"])
    status_sum = sum(
        matrix["summary"][k]
        for k in (
            "explicit_authz",
            "authenticated_only",
            "public_declared",
            "missing_guard",
            "router_inherited",
            "unknown",
        )
    )
    assert status_sum == matrix["summary"]["total_routes"]
    assert str(tmp_path) not in json.dumps(matrix)


def test_adversarial_64kb_inputs_stay_linear_under_50ms() -> None:
    cases = [
        ("a.cs", ".cs", "class A " * 8192),
        ("b.cs", ".cs", "[" * 65536),
        ("c.cs", ".cs", "/*" + "a*" * 32000),
        ("d.cs", ".cs", '"' + '\\"' * 32000),
        ("e.cs", ".cs", "app.MapGet(" * 6000),
        ("config/routes.rb", ".rb", 'get "/x", to: "x#y"\n' * 3400),
        ("g.rs", ".rs", '.route("/a", get(h))' * 3200),
        ("h.rs", ".rs", "fn f(" * 13000),
        ("i.graphql", ".graphql", "type Query { " + "a(b: Int): String @auth " * 2700),
        ("j.graphql", ".graphql", "a(" * 32000),
    ]
    for rel, suffix, payload in cases:
        t0 = time.perf_counter()
        _extract_modern_lang_routes(rel, payload, suffix)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 50.0, f"{rel} took {elapsed_ms:.1f}ms on {len(payload)} bytes"
