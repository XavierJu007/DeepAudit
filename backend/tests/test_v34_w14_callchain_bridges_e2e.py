"""End-to-end integration tests for Wave 14 call-chain bridges, route matrix, and framework truth."""

from __future__ import annotations

import ast
from pathlib import Path

from app.services.audit_engine import call_chain_bridges
from app.services.audit_engine.call_chain import bridge_resolver
from app.services.audit_engine.call_chain.graph_builder import CallSupergraph
from app.services.audit_engine.framework_truth_pkg.extractor import extract_framework_truth
from app.services.audit_engine.intelligence.indexer import CodeIndex
from app.services.audit_engine.route_matrix_pkg.matrix_builder import extract_route_matrix

_BRIDGES_DIR = Path(call_chain_bridges.__file__).resolve().parent


def test_call_chain_bridges_exports_and_strict_acyclic_imports() -> None:
    expected = {
        "apply_csharp_bridges",
        "apply_ruby_bridges",
        "apply_rust_bridges",
        "apply_graphql_trpc_ws_bridges",
    }
    assert expected.issubset(set(call_chain_bridges.__all__))
    for name in expected:
        assert callable(getattr(call_chain_bridges, name))
        assert callable(getattr(bridge_resolver, name))

    for py_file in sorted(_BRIDGES_DIR.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "call_chain_engine" not in alias.name, py_file
                    assert not alias.name.endswith(".call_chain"), py_file
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                assert "call_chain_engine" not in mod, py_file
                assert mod != "call_chain" and not mod.startswith("call_chain."), py_file


def test_call_supergraph_invokes_all_four_new_bridges_end_to_end(tmp_path: Path) -> None:
    repo = tmp_path / "polyglot_repo"
    files = {
        "Controllers/OrdersController.cs": (
            "using Microsoft.AspNetCore.Authorization;\n"
            "using Microsoft.AspNetCore.Mvc;\n"
            "[ApiController]\n"
            '[Route("api/[controller]")]\n'
            "public class OrdersController : ControllerBase {\n"
            '  [HttpGet("{id}")]\n'
            '  [Authorize(Roles = "Admin")]\n'
            "  public IActionResult GetOrder(int id) => Ok(id);\n"
            "}\n"
        ),
        "Program.cs": (
            'var app = builder.Build();\napp.MapGet("/health", () => "ok");\napp.Run();\n'
        ),
        "config/routes.rb": (
            "Rails.application.routes.draw do\n"
            "  namespace :admin do\n"
            '    get "users", to: "users#index"\n'
            "  end\n"
            "end\n"
        ),
        "app/controllers/admin/users_controller.rb": (
            "class Admin::UsersController < ApplicationController\n"
            "  before_action :authenticate_user!\n"
            "  def index\n"
            "    render json: []\n"
            "  end\n"
            "  def authenticate_user!\n"
            "    true\n"
            "  end\n"
            "end\n"
        ),
        "src/main.rs": (
            "use axum::{routing::get, Router};\n"
            'async fn ping() -> &\'static str { "pong" }\n'
            "fn app() -> Router {\n"
            '    Router::new().route("/ping", get(ping))\n'
            "}\n"
        ),
        "schema.graphql": (
            "type Query {\n"
            "  viewer: String @auth\n"
            "}\n"
            "type Mutation {\n"
            "  deleteItem(id: ID!): Boolean\n"
            "}\n"
        ),
        "src/resolvers.ts": (
            "export const resolvers = {\n"
            "  Query: { viewer: () => 'ok' },\n"
            "  Mutation: { deleteItem: (_, { id }: { id: string }) => Boolean(id) },\n"
            "};\n"
        ),
        "app/api/orders/route.ts": (
            "export async function GET() {\n  return new Response('ok');\n}\n"
        ),
        "appsettings.json": (
            '{"AllowedHosts": "*", "ConnectionStrings": {"Default": "Server=db;Password=super-secret-pw-999"}}\n'
        ),
        "Gemfile": 'source "https://rubygems.org"\ngem "rails"\ngem "devise"\n',
        "Cargo.toml": '[package]\nname = "svc"\n[dependencies]\naxum = "0.7"\ntower-http = "0.5"\n',
    }
    for rel, body in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")

    code_idx = CodeIndex(repo)
    code_idx.build()
    sg = CallSupergraph.from_code_index(code_idx)
    assert sg.symbols

    matrix = extract_route_matrix(repo)
    assert matrix["files_scanned"] >= 5
    paths = {str(r["path"]) for r in matrix["routes"]}
    assert any("orders" in p.lower() for p in paths), paths
    assert any("users" in p.lower() for p in paths), paths
    assert any("ping" in p.lower() for p in paths), paths
    assert any("viewer" in p.lower() or "deleteItem" in p for p in paths), paths

    truth = extract_framework_truth(repo)
    assert "aspnet" in truth.frameworks or "aspnet_core" in truth.frameworks, truth.frameworks
    assert "rails" in truth.frameworks, truth.frameworks
    assert "axum" in truth.frameworks, truth.frameworks
    serialized = repr(truth)
    assert "super-secret-pw-999" not in serialized
