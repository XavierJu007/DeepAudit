"""Tests for Wave 14 modern language framework_truth parsers (ASP.NET, Rails, Rust, Next/GQL)."""

from __future__ import annotations

import json
import time
from pathlib import Path

from app.services.audit_engine.framework_truth import (
    emit_truth_sast_signals,
    extract_framework_truth,
    format_truth_prompt_digest,
)
from app.services.audit_engine.framework_truth_pkg.models import FrameworkTruthTable
from app.services.audit_engine.framework_truth_pkg.modern_parsers import (
    _RB_PARAM_RE,
    _parse_appsettings_json,
    _parse_csharp_file,
    _parse_nextjs_graphql_file,
    _parse_ruby_file,
    _parse_rust_file,
)


def _write(root: Path, rel_path: str, content: str) -> Path:
    path = root / rel_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_aspnet_core_controls_sql_and_secret_redaction(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "Program.cs",
        """using Microsoft.AspNetCore.Builder;
using Microsoft.EntityFrameworkCore;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAntiforgery();
builder.Services.AddCors(options => {
    options.AddPolicy("Open", p => p.AllowAnyOrigin().AllowAnyHeader());
    options.AddPolicy("Creds", p => p.WithOrigins("https://ok.example").AllowCredentials());
});
builder.Services.AddAuthentication().AddJwtBearer(o => {
    o.RequireHttpsMetadata = false;
    o.TokenValidationParameters.ValidateIssuer = false;
    o.TokenValidationParameters.ValidateAudience = true;
});
var app = builder.Build();
app.UseHttpsRedirection();
app.UseAuthorization();
app.UseAuthentication();
app.UseCors("Open");
// app.UseCors(p => p.AllowAnyOrigin().AllowCredentials());
// var dead = ctx.Users.FromSqlRaw($"SELECT * FROM Ignored WHERE id = '{x}'");
var raw = ctx.Users.FromSqlRaw($"SELECT * FROM Users WHERE name = '{name}'");
var rawPwd = ctx.Users.FromSqlRaw($"SELECT * FROM Users WHERE pw = 'INLINE_SQL_PWD_7777' AND id = {id}");
var rawSafe = ctx.Users.FromSqlRaw("SELECT * FROM Users WHERE id = {0}", id);
var interp = ctx.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE id = {id}");
""",
    )
    _write(
        tmp_path,
        "appsettings.json",
        """{
  // JSONC comment allowed in ASP.NET Core
  "AllowedHosts": "*",
  "ConnectionStrings": {
    "DefaultConnection": "Server=prod-db;Database=App;User Id=sa;Password=TopSecretConnPwd!;",
  },
  "Jwt": {
    "Key": "SuperSecretJwtSigningKey999",
    "Secret": "AnotherRawSecretValue888",
    "RequireHttpsMetadata": false,
  },
  "Cors": {
    "AllowedOrigins": ["*"],
  },
}
""",
    )
    _write(
        tmp_path,
        "appsettings.Development.json",
        '{"ConnectionStrings": {"Bad": "Password=BrokenJsonSecret123;"},',
    )

    table = extract_framework_truth(tmp_path)
    assert "aspnet_core" in table.frameworks

    public_json = json.dumps(table.to_public_dict())
    digest = format_truth_prompt_digest(table)
    for raw_secret in (
        "TopSecretConnPwd!",
        "prod-db",
        "SuperSecretJwtSigningKey999",
        "AnotherRawSecretValue888",
        "BrokenJsonSecret123",
        "INLINE_SQL_PWD_7777",
    ):
        assert raw_secret not in public_json
        assert raw_secret not in repr(table)
        assert raw_secret not in digest
        assert all(raw_secret not in note for note in table.notes)

    conn_fact = next(
        f for f in table.config_facts if f.key == "ConnectionStrings.DefaultConnection"
    )
    assert conn_fact.is_secret is True
    assert conn_fact.value_masked.startswith("[REDACTED len=")
    assert conn_fact.matches_value(
        "Server=prod-db;Database=App;User Id=sa;Password=TopSecretConnPwd!;"
    )
    jwt_key_fact = next(f for f in table.config_facts if f.key == "Jwt.Key")
    assert jwt_key_fact.is_secret is True
    assert jwt_key_fact.value_masked.startswith("[REDACTED len=")

    assert table.feature_flags["aspnet_core.use_authentication"]["enabled"] is True
    assert table.feature_flags["aspnet_core.use_authorization"]["enabled"] is True
    assert table.feature_flags["aspnet_core.use_cors"]["enabled"] is True
    assert table.feature_flags["aspnet_core.use_https_redirection"]["enabled"] is True
    assert table.feature_flags["aspnet_core.antiforgery"]["enabled"] is True
    assert table.feature_flags["aspnet_core.allowed_hosts_wildcard"]["enabled"] is True
    assert table.feature_flags["aspnet_core.jwt.require_https_metadata"]["enabled"] is False
    assert table.feature_flags["aspnet_core.jwt.validate_issuer"]["enabled"] is False
    assert table.feature_flags["aspnet_core.jwt.validate_audience"]["enabled"] is True
    # Per-statement policy scoping: AllowCredentials on "Creds" must not taint "Open".
    assert table.feature_flags["aspnet_core.cors.permissive_default"]["enabled"] is True
    assert "aspnet_core.cors.wildcard_credentials" not in table.feature_flags

    assert any("UseAuthorization precedes UseAuthentication" in n for n in table.notes)
    assert any('AllowedHosts is wildcard "*"' in n for n in table.notes)
    assert any("Malformed ASP.NET Core appsettings JSON" in n for n in table.notes)

    sql_by_line = {
        s.snippet.split("(", 1)[0]: s.kind
        for s in table.sql_binding_sites
        if "Ignored" not in s.snippet
    }
    assert sql_by_line["FromSqlInterpolated"] == "parameterized"
    kinds = sorted(s.kind for s in table.sql_binding_sites)
    assert kinds == ["interpolated", "interpolated", "parameterized", "parameterized"]
    assert all("Ignored" not in s.snippet for s in table.sql_binding_sites)
    assert all("INLINE_SQL_PWD_7777" not in s.snippet for s in table.sql_binding_sites)
    assert any("pw=[REDACTED]" in s.snippet for s in table.sql_binding_sites)

    sigs = emit_truth_sast_signals(table)
    assert any(
        s.rule_id == "truth-aspnet_core.cors.permissive_default" and s.cwe_id == "CWE-942"
        for s in sigs
    )


def test_aspnet_core_negative_controls(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "appsettings.Production.json",
        json.dumps(
            {
                "AllowedHosts": "app.example.com",
                "Cors": {"AllowedOrigins": ["https://app.example.com"]},
                "Jwt": {
                    "RequireHttpsMetadata": True,
                    "ValidateIssuer": True,
                    "ValidateAudience": True,
                },
            }
        ),
    )
    _write(
        tmp_path,
        "SafeProgram.cs",
        """using Microsoft.AspNetCore.Builder;
var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.UseCors(p => p.WithOrigins("https://app.example.com"));
var q = ctx.Users.FromSqlRaw("SELECT * FROM Users WHERE id = {0}", id);
""",
    )
    table = extract_framework_truth(tmp_path)
    assert "aspnet_core.allowed_hosts_wildcard" not in table.feature_flags
    assert "aspnet_core.cors.permissive_default" not in table.feature_flags
    assert not any("precedes" in n for n in table.notes)
    assert not any("disabled (false)" in n for n in table.notes)
    assert [s.kind for s in table.sql_binding_sites] == ["parameterized"]


def test_rails_gemfile_controls_and_sql(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "Gemfile",
        """source 'https://rubygems.org'
gem 'rails', '~> 7.1'
gem 'devise'
gem 'pundit'
# gem 'cancancan'
""",
    )
    _write(
        tmp_path,
        "app/controllers/application_controller.rb",
        """class ApplicationController < ActionController::Base
  include Pundit::Authorization
  before_action :authenticate_user!
  protect_from_forgery with: :exception
  skip_before_action :verify_authenticity_token
  # load_and_authorize_resource
=begin
  config.force_ssl = false
=end
  def index
    @a = User.find_by_sql("SELECT * FROM users WHERE name = '#{params[:name]}' AND password='LeakSqlPassword1'")
    @tok = User.find_by_sql("SELECT * FROM users WHERE token = 'sk-live-secret-token-4444' AND id = #{id}")
    @b = User.find_by_sql(["SELECT * FROM users WHERE id = ?", params[:id]])
    @c = User.where("email = '#{params[:email]}'")
    @d = User.where(email: params[:email])
    @e = User.where("age + 1 > ?", params[:min_age])
  end
end
""",
    )
    _write(
        tmp_path,
        "config/application.rb",
        """module Demo
  class Application < Rails::Application
    config.force_ssl = false
    config.filter_parameters += %i[passw secret token]
  end
end
""",
    )
    _write(
        tmp_path,
        "app/models/ability.rb",
        """class Ability
  include CanCan::Ability
end
""",
    )

    table = extract_framework_truth(tmp_path)
    assert {"rails", "devise", "pundit", "cancancan"} <= set(table.frameworks)
    assert table.feature_flags["rails.gem.devise"]["enabled"] is True
    assert table.feature_flags["rails.gem.pundit"]["enabled"] is True
    assert "rails.gem.cancancan" not in table.feature_flags
    assert table.feature_flags["rails.cancancan"]["enabled"] is True
    assert table.feature_flags["rails.protect_from_forgery"]["enabled"] is True
    assert table.feature_flags["rails.verify_authenticity_token"]["enabled"] is False
    assert table.feature_flags["rails.force_ssl"]["enabled"] is False
    assert table.feature_flags["rails.filter_parameters"]["enabled"] is True
    fp_fact = next(f for f in table.config_facts if f.key == "rails.config.filter_parameters")
    assert fp_fact.value_masked == "passw,secret,token"
    assert fp_fact.is_secret is False

    assert any(
        r.expression == "before_action :authenticate_user!" and r.auth_required
        for r in table.filter_rules
    )
    assert any("skips CSRF check" in n for n in table.notes)
    assert any("force_ssl is false" in n for n in table.notes)

    assert "LeakSqlPassword1" not in json.dumps(table.to_public_dict())
    assert "sk-live-secret-token-4444" not in json.dumps(table.to_public_dict())
    interp = [s for s in table.sql_binding_sites if s.kind == "interpolated"]
    param = [s for s in table.sql_binding_sites if s.kind == "parameterized"]
    assert len(interp) == 3
    assert len(param) == 3
    assert sum("[REDACTED]" in s.snippet for s in interp) == 2


def test_rust_cargo_lifetimes_cors_tls_and_sqlx(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "Cargo.toml",
        """[package]
name = "demo"
version = "0.1.0"

[dependencies]
axum = "0.7"
tower-http = { version = "0.5", features = ["cors"] }
jsonwebtoken = "9"
sqlx = "0.7"

[dev-dependencies]
actix-web = "4"

[workspace.dependencies]
rocket = "0.5"
""",
    )
    _write(
        tmp_path,
        "src/main.rs",
        """use axum::Router;
use tower_http::cors::CorsLayer;
// let bad = CorsLayer::permissive();
// let tls = reqwest::Client::builder().danger_accept_invalid_certs(true);
fn fetch<'a>(pool: &'a sqlx::PgPool, name: &'a str) -> String {
    let cors = CorsLayer::permissive();
    let c = reqwest::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
    let _safe_tls = reqwest::Client::builder().danger_accept_invalid_certs(false);
    let _raw = sqlx::query(&format!("SELECT * FROM users WHERE name = '{}'", name));
    let _dyn = sqlx::query(&dynamic_sql);
    let _ok = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1");
    let _mac = sqlx::query!(r#"SELECT * FROM users WHERE id = $1"#, 1);
    let _ = (pool, cors, c);
    name.to_string()
}
""",
    )
    _write(
        tmp_path,
        "services/bad/Cargo.toml",
        '[dependencies\nsecret = "CargoRawSecret99"\n',
    )

    table = extract_framework_truth(tmp_path)
    assert {"axum", "actix-web", "rocket", "tower-http", "jsonwebtoken", "sqlx"} <= set(
        table.frameworks
    )
    assert table.feature_flags["tower-http.cors.permissive_default"]["enabled"] is True
    assert table.feature_flags["rust.jsonwebtoken"]["enabled"] is True
    assert any("danger_accept_invalid_certs(true)" in n for n in table.notes)
    assert any("Malformed Cargo.toml" in n for n in table.notes)
    assert "CargoRawSecret99" not in json.dumps(table.to_public_dict())

    interp = [s for s in table.sql_binding_sites if s.kind == "interpolated"]
    param = [s for s in table.sql_binding_sites if s.kind == "parameterized"]
    assert len(interp) == 2
    assert len(param) == 2

    sigs = emit_truth_sast_signals(table)
    assert any(
        s.rule_id == "truth-tower-http.cors.permissive_default" and s.cwe_id == "CWE-942"
        for s in sigs
    )


def test_nextjs_app_router_graphql_and_existing_js_hook(tmp_path: Path) -> None:
    _write(tmp_path, "next.config.mjs", "export default { reactStrictMode: true };\n")
    _write(
        tmp_path,
        "web/next.config.ts",
        "export default { experimental: { serverActions: { bodySizeLimit: '2mb' } } };\n",
    )
    _write(
        tmp_path,
        "safe/next.config.js",
        "module.exports = { experimental: { serverActions: { allowedOrigins: ['app.example.com'] } } };\n",
    )
    _write(tmp_path, "app/actions.ts", '"use server";\nexport async function save() {}\n')
    _write(
        tmp_path,
        "app/api/graphql/route.ts",
        """import { ApolloServer } from '@apollo/server';
const server = new ApolloServer({ introspection: true, csrfPrevention: false });
export async function POST() {}
""",
    )
    _write(
        tmp_path,
        "graphql/safe.ts",
        """import { ApolloServer } from '@apollo/server';
const server = new ApolloServer({ introspection: false, csrfPrevention: true });
""",
    )
    _write(
        tmp_path,
        "server.js",
        "const express = require('express'); const app = express(); app.use(helmet());\n",
    )

    table = extract_framework_truth(tmp_path)
    assert {"nextjs", "graphql", "express"} <= set(table.frameworks)
    assert table.feature_flags["express.helmet"]["enabled"] is True
    assert table.feature_flags["nextjs.server_actions"]["enabled"] is True
    assert any(
        "lacks serverActions.allowedOrigins" in n and "next.config.mjs" in n for n in table.notes
    )
    assert any("missing allowedOrigins" in n and "web/next.config.ts" in n for n in table.notes)
    assert not any("safe/next.config.js" in n for n in table.notes)
    assert any(
        f.key == "nextjs.server_actions.allowed_origins_configured"
        and f.file_path == "safe/next.config.js"
        and f.raw_bool is True
        for f in table.config_facts
    )
    assert any("introspection: true" in n and "route.ts" in n for n in table.notes)
    assert any("csrfPrevention: false" in n and "route.ts" in n for n in table.notes)
    assert not any("graphql/safe.ts" in n for n in table.notes)


def test_adversarial_64kb_inputs_finish_linearly() -> None:
    size = 64 * 1024
    cases = [
        (_parse_csharp_file, "Microsoft.AspNetCore " + ("'" * size), "adv.cs"),
        (_parse_csharp_file, "UseCors(" + ("a" * size), "adv2.cs"),
        (_parse_appsettings_json, '{"a": "' + ("x" * size), "appsettings.json"),
        (_parse_ruby_file, "Rails " + ('"' * size), "adv.rb"),
        (_parse_ruby_file, "ActiveRecord find_by_sql(" + (" " * size), "adv2.rb"),
        (_parse_rust_file, "sqlx:: " + ("r####" * (size // 5)), "adv.rs"),
        (_parse_rust_file, "sqlx::query::<" + ("A" * size), "adv2.rs"),
        (_parse_nextjs_graphql_file, "serverActions: {" + ("{" * size), "next.config.js"),
        (_parse_nextjs_graphql_file, "@apollo/server " + ("/*" * (size // 2)), "gql.ts"),
    ]
    for parser, payload, rel in cases:
        t = FrameworkTruthTable()
        start = time.perf_counter()
        parser(payload, rel, t, set())
        elapsed_ms = (time.perf_counter() - start) * 1000
        assert elapsed_ms < 50.0, f"{parser.__name__} on {rel} took {elapsed_ms:.1f}ms"

    for adv_re_input in ("a" * size, "a " * (size // 2), "a" * (size - 1) + "!"):
        start = time.perf_counter()
        _RB_PARAM_RE.search(adv_re_input)
        elapsed_ms = (time.perf_counter() - start) * 1000
        assert elapsed_ms < 50.0, f"_RB_PARAM_RE took {elapsed_ms:.1f}ms"
