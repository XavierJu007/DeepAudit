"""Unit tests for Wave 13 C#/.NET, Ruby/Rails, and Rust native rules."""

from __future__ import annotations

import time
from typing import Any

import pytest

from app.services.audit_engine.vuln_db.rules_packs import _blank_comments
from app.services.audit_engine.vuln_db.rules_packs.dotnet_ruby_rust_native import (
    _RULES,
    scan_dotnet_ruby_rust_rules,
)

_REQUIRED_KEYS = {
    "pattern_id",
    "rule_id",
    "title",
    "title_zh",
    "description",
    "cwe_id",
    "cwe",
    "severity",
    "category",
    "language",
    "confidence",
    "file_path",
    "line",
    "snippet",
    "evidence",
    "remediation",
    "engine",
}


def _scan(
    rel_posix: str, language: str, source: str, *, preblank: bool = True
) -> list[dict[str, Any]]:
    blanked = _blank_comments(source, language) if preblank else ""
    return scan_dotnet_ruby_rust_rules(rel_posix, language, source, source.splitlines(), blanked)


def _rule_ids(hits: list[dict[str, Any]]) -> set[str]:
    return {str(h["rule_id"]) for h in hits}


# ---------------------------------------------------------------------------
# 1. C# / .NET (9 rules: positives + hardened negative controls)
# ---------------------------------------------------------------------------


def test_dotnet_unsafe_deserializer_pos_and_neg() -> None:
    vuln = """
using System.Runtime.Serialization.Formatters.Binary;
public class DeserSvc {
    public object A(Stream s) => new BinaryFormatter().Deserialize(s);
    public object B(string s) => new LosFormatter().Deserialize(s);
    public object C(Stream s) => new NetDataContractSerializer().ReadObject(s);
    public object D(Stream s) => new SoapFormatter().Deserialize(s);
}
"""
    hits = _scan("Services/DeserSvc.cs", "csharp", vuln)
    assert _rule_ids(hits) == {"v34-dotnet-unsafe-deserializer"}
    assert len(hits) == 4

    safe = """
using System.Text.Json;
public class SafeDeserSvc {
    // new BinaryFormatter() in comment must be ignored
    public OrderDto Load(string json) => JsonSerializer.Deserialize<OrderDto>(json)!;
}
"""
    assert _scan("Services/SafeDeserSvc.cs", "csharp", safe) == []


def test_dotnet_newtonsoft_typename_handling_pos_and_neg() -> None:
    vuln = """
using Newtonsoft.Json;
public class JsonSvc {
    public object LoadA(string raw) => JsonConvert.DeserializeObject(raw, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All });
    public object LoadB(string raw) => JsonConvert.DeserializeObject(raw, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.Auto });
    public object LoadC(string raw) => JsonConvert.DeserializeObject(raw, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.Objects });
    public object LoadD(string raw) => JsonConvert.DeserializeObject(raw, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.Arrays });
}
"""
    hits = _scan("Services/JsonSvc.cs", "dotnet", vuln)
    assert _rule_ids(hits) == {"v34-dotnet-newtonsoft-typename-handling"}
    assert len(hits) == 4

    safe = """
using Newtonsoft.Json;
public class SafeJsonSvc {
    public OrderDto LoadNone(string raw) => JsonConvert.DeserializeObject<OrderDto>(raw, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None })!;
}
public class AllowlistBinder : ISerializationBinder {
    public Type BindToType(string? asm, string typeName) => typeof(OrderDto);
    public object LoadBound(string raw) => JsonConvert.DeserializeObject(raw, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.Objects, SerializationBinder = this })!;
}
"""
    assert _scan("Services/SafeJsonSvc.cs", "dotnet", safe) == []


def test_dotnet_ef_raw_sqli_pos_and_neg() -> None:
    vuln = """
public class UserRepo {
    public void FindBad(AppDb db, string name) {
        db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Name = '{name}'");
        db.Database.ExecuteSqlRaw("DELETE FROM Users WHERE Name = '" + name + "'");
        var sql = string.Format("UPDATE Users SET Active = 0 WHERE Name = '{0}'", name);
        db.Database.ExecuteSqlRawAsync(sql);
    }
}
"""
    hits = _scan("Data/UserRepo.cs", "cs", vuln)
    assert _rule_ids(hits) == {"v34-dotnet-ef-raw-sqli"}
    assert len(hits) == 3

    safe = """
public class SafeUserRepo {
    public void FindSafe(AppDb db, string name, int id) {
        db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Name = {name}");
        db.Users.FromSqlRaw("SELECT * FROM Users WHERE Id = {0}", id);
        db.Database.ExecuteSqlInterpolated($"DELETE FROM Sessions WHERE UserId = {id}");
        const string q = "SELECT * FROM Users WHERE Active = 1";
        db.Users.FromSqlRaw(q);
    }
}
"""
    assert _scan("Data/SafeUserRepo.cs", "cs", safe) == []


def test_dotnet_process_shell_exec_pos_and_neg() -> None:
    vuln = """
using System.Diagnostics;
public class Runner {
    public void RunCmd(string host) {
        Process.Start("cmd.exe", "/c ping " + host);
        Process.Start("/bin/sh", $"-c ls {host}");
        var psi = new ProcessStartInfo { FileName = "bash", Arguments = $"-c echo {host}" };
        Process.Start(psi);
    }
}
"""
    hits = _scan("Services/Runner.cs", "c#", vuln)
    assert _rule_ids(hits) == {"v34-dotnet-process-shell-exec"}
    assert len(hits) == 3

    safe = """
using System.Diagnostics;
public class SafeRunner {
    public void RunSafe(string target) {
        Process.Start("cmd.exe", "/c echo healthcheck");
        var psi = new ProcessStartInfo { FileName = "git", UseShellExecute = false };
        psi.ArgumentList.Add("status");
        psi.ArgumentList.Add(target);
        Process.Start(psi);
    }
}
"""
    assert _scan("Services/SafeRunner.cs", "c#", safe) == []


def test_dotnet_xxe_xml_parser_pos_and_neg() -> None:
    vuln = """
using System.Xml;
public class XmlSvc {
    public void LoadUnsafeDoc(Stream s) {
        var doc = new XmlDocument { XmlResolver = new XmlUrlResolver() };
        doc.Load(s);
    }
    public void LoadUnsafeReader(Stream s) {
        var reader = new XmlTextReader(s);
        reader.Read();
    }
    public void LoadUnsafeSettings(Stream s) {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };
        XmlReader.Create(s, settings);
    }
}
"""
    hits = _scan("Services/XmlSvc.cs", "csharp", vuln)
    assert _rule_ids(hits) == {"v34-dotnet-xxe-xml-parser"}
    assert len(hits) == 3

    safe = """
using System.Xml;
public class SafeXmlSvc {
    public void LoadDefaultDoc(Stream s) {
        var doc = new XmlDocument();
        doc.Load(s);
    }
    public void LoadExplicitNullDoc(Stream s) {
        var doc = new XmlDocument { XmlResolver = null };
        doc.Load(s);
    }
    public void LoadSafeReader(Stream s) {
        var reader = new XmlTextReader(s) { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
        reader.Read();
    }
    public void LoadSafeSettings(Stream s) {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
        XmlReader.Create(s, settings);
    }
}
"""
    assert _scan("Services/SafeXmlSvc.cs", "csharp", safe) == []


def test_dotnet_allow_anonymous_sensitive_pos_and_neg() -> None:
    vuln = """
public class AdminController : Controller {
    [AllowAnonymous]
    [HttpGet("/admin/users")]
    public IActionResult ListUsers() => Ok();

    [AllowAnonymous]
    public IActionResult DeleteAdminUser(int id) => Ok();
}
"""
    hits = _scan("Controllers/AdminController.cs", "csharp", vuln)
    assert _rule_ids(hits) == {"v34-dotnet-allow-anonymous-sensitive"}
    assert len(hits) == 2

    safe = """
public class AuthController : Controller {
    [AllowAnonymous]
    public IActionResult Login(LoginDto dto) => Ok();

    [AllowAnonymous]
    public IActionResult HealthCheck() => Ok();

    [Authorize(Roles = "Admin")]
    public IActionResult DeleteAdminUser(int id) => Ok();
}
"""
    assert _scan("Controllers/AuthController.cs", "csharp", safe) == []


def test_dotnet_missing_antiforgery_token_pos_and_neg() -> None:
    vuln = """
public class AccountController : Controller {
    [HttpPost]
    public IActionResult UpdateEmail(string email) {
        return RedirectToAction("Index");
    }

    [HttpDelete]
    public IActionResult RemoveCard(int id) {
        return RedirectToAction("Billing");
    }
}
"""
    hits = _scan("Controllers/AccountController.cs", "csharp", vuln)
    assert _rule_ids(hits) == {"v34-dotnet-missing-antiforgery-token"}
    assert len(hits) == 2

    safe = """
public class SafeAccountController : Controller {
    [HttpGet]
    public IActionResult Profile() => View();

    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult UpdateEmail(string email) => RedirectToAction("Index");
}

[AutoValidateAntiforgeryToken]
public class AutoProtectedController : Controller {
    [HttpPost]
    public IActionResult ChangeName(string name) => RedirectToAction("Index");
}

[ApiController]
public class OrdersApiController : ControllerBase {
    [HttpPost]
    public IActionResult CreateOrder(OrderDto dto) => Ok();
}
"""
    assert _scan("Controllers/SafeAccountController.cs", "csharp", safe) == []


def test_dotnet_razor_html_raw_xss_pos_and_neg() -> None:
    vuln = """
@model ProfileViewModel
<div class="bio">@Html.Raw(Model.Bio)</div>
"""
    hits = _scan("Views/Profile/Index.cshtml", "razor", vuln)
    assert _rule_ids(hits) == {"v34-dotnet-razor-html-raw-xss"}

    safe = """
@model ProfileViewModel
@* @Html.Raw(Model.Bio) commented out *@
<div>@Model.Bio</div>
<div>@Html.Raw("<strong>Static Notice</strong>")</div>
<div>@Html.Raw(HtmlEncoder.Default.Encode(Model.Bio))</div>
<div>@Html.Raw(sanitizer.Sanitize(Model.Bio))</div>
"""
    assert _scan("Views/Profile/Safe.cshtml", "cshtml", safe) == []


def test_dotnet_ldap_injection_pos_and_neg() -> None:
    vuln = """
using System.DirectoryServices;
public class LdapSvc {
    public SearchResult? FindA(DirectoryEntry entry, string username) {
        var searcher = new DirectorySearcher(entry);
        searcher.Filter = $"(sAMAccountName={username})";
        return searcher.FindOne();
    }
    public SearchResult? FindB(DirectoryEntry entry, string cn) {
        var searcher = new DirectorySearcher(entry, "(cn=" + cn + ")");
        return searcher.FindOne();
    }
}
"""
    hits = _scan("Services/LdapSvc.cs", "csharp", vuln)
    assert _rule_ids(hits) == {"v34-dotnet-ldap-injection"}
    assert len(hits) == 2

    safe = """
using System.DirectoryServices;
using Microsoft.Security.Application;
public class SafeLdapSvc {
    public SearchResult? FindStatic(DirectoryEntry entry) {
        var searcher = new DirectorySearcher(entry) { Filter = "(objectClass=user)" };
        return searcher.FindOne();
    }
    public SearchResult? FindEncoded(DirectoryEntry entry, string username) {
        var safeUser = Encoder.LdapFilterEncode(username);
        var searcher = new DirectorySearcher(entry) { Filter = $"(sAMAccountName={safeUser})" };
        return searcher.FindOne();
    }
}
"""
    assert _scan("Services/SafeLdapSvc.cs", "csharp", safe) == []


# ---------------------------------------------------------------------------
# 2. Ruby / Rails (8 rules: positives + hardened negative controls)
# ---------------------------------------------------------------------------


def test_ruby_unsafe_deserialization_pos_and_neg() -> None:
    vuln = """
def load_session(raw, yaml_body)
  obj = Marshal.load(raw)
  cfg = YAML.load(yaml_body)
  raw_cfg = YAML.unsafe_load params[:config]
  [obj, cfg, raw_cfg]
end
"""
    hits = _scan("app/services/session_loader.rb", "ruby", vuln)
    assert _rule_ids(hits) == {"v34-ruby-unsafe-deserialization"}
    assert len(hits) == 3

    safe = """
# Marshal.load(raw) inside comment must not fire
=begin
YAML.load(untrusted)
=end
def load_safe(json_body, yaml_body)
  data = JSON.parse(json_body)
  cfg = YAML.safe_load(yaml_body, permitted_classes: [Date])
  [data, cfg]
end
"""
    assert _scan("app/services/safe_loader.rb", "rb", safe) == []


def test_ruby_dynamic_code_exec_pos_and_neg() -> None:
    vuln = """
def dispatch(target, code, method_name)
  eval(code)
  target.instance_eval(params[:script])
  User.class_eval(code)
  target.send(params[:action])
  target.public_send(method_name)
end
"""
    hits = _scan("app/services/dispatcher.rb", "ruby", vuln)
    assert _rule_ids(hits) == {"v34-ruby-dynamic-code-exec"}
    assert len(hits) == 5

    safe = """
ALLOWED_ACTIONS = %w[archive publish].freeze

def send(msg)
  msg
end

def dispatch_safe(target, action)
  eval("1 + 1")
  target.instance_eval { @ready = true }
  target.send(:to_s)
  target.public_send("name")
  target.public_send(action) if ALLOWED_ACTIONS.include?(action)
end
"""
    assert _scan("app/services/safe_dispatcher.rb", "rails", safe) == []


def test_ruby_erb_ssti_pos_and_neg() -> None:
    vuln = """
require "erb"
def render_greeting(user_template)
  ERB.new(user_template).result(binding)
end
"""
    hits = _scan("app/services/mailer.rb", "ruby", vuln)
    assert _rule_ids(hits) == {"v34-ruby-erb-ssti"}

    safe = """
require "erb"
def render_safe(name)
  ERB.new("<h1>Hello <%= ERB::Util.h(name) %></h1>").result(binding)
end
"""
    assert _scan("app/services/safe_mailer.rb", "ruby", safe) == []


def test_ruby_activerecord_sqli_pos_and_neg() -> None:
    vuln = """
class UsersController < ApplicationController
  def search
    @a = User.where("email = '#{params[:email]}'")
    @b = User.where("name = '" + params[:name] + "'")
    @c = User.order(params[:sort])
    @d = User.find_by_sql("SELECT * FROM users WHERE role = '#{params[:role]}'")
  end
end
"""
    hits = _scan("app/controllers/users_controller.rb", "rails", vuln)
    assert _rule_ids(hits) == {"v34-ruby-activerecord-sqli"}
    assert len(hits) == 4

    safe = """
class SafeUsersController < ApplicationController
  ALLOWED_SORTS = %w[created_at email].freeze
  def search
    @a = User.where(email: params[:email])
    @b = User.where("email = ?", params[:email])
    @c = User.order(created_at: :desc)
    sort_col = ALLOWED_SORTS.include?(params[:sort]) ? params[:sort] : "created_at"
    @d = User.order(sort_col)
  end
end
"""
    assert _scan("app/controllers/safe_users_controller.rb", "rails", safe) == []


def test_ruby_rails_csrf_and_mass_assignment_pos_and_neg() -> None:
    vuln = """
class BillingController < ApplicationController
  skip_before_action :verify_authenticity_token

  def update
    current_user.update!(params.require(:user).permit!)
  end
end
"""
    hits = _scan("app/controllers/billing_controller.rb", "rails", vuln)
    assert _rule_ids(hits) == {
        "v34-ruby-rails-csrf-bypass",
        "v34-ruby-rails-mass-assignment",
    }

    safe = """
class SafeBillingController < ApplicationController
  protect_from_forgery with: :exception
  skip_before_action :verify_authenticity_token, only: [:webhook], if: :verify_webhook_signature?

  def update
    note = "Never call .permit! on untrusted params"
    current_user.update!(params.require(:user).permit(:display_name, :billing_email))
    note
  end
end
"""
    assert _scan("app/controllers/safe_billing_controller.rb", "rails", safe) == []


def test_ruby_command_injection_pos_and_neg() -> None:
    vuln = """
def run_tools(host, dir)
  Kernel.open("|ls #{dir}")
  IO.popen("ping -c 1 #{host}")
  out = `whois #{host}`
  system("rm -rf #{dir}")
  system("sh", "-c", host)
  out
end
"""
    hits = _scan("app/services/diag.rb", "ruby", vuln)
    assert _rule_ids(hits) == {"v34-ruby-command-injection"}
    assert len(hits) == 5

    safe = """
def run_tools_safe(host, dir, file_path)
  File.open(file_path, "r") { |f| f.read }
  IO.popen(["git", "log", "-n", "1", dir]) { |io| io.read }
  rev = `git rev-parse HEAD`
  system("ls", "-la", dir)
  system("bundle exec rake db:version")
  rev
end
"""
    assert _scan("app/services/safe_diag.rb", "ruby", safe) == []


def test_ruby_xss_raw_html_safe_pos_and_neg() -> None:
    vuln = """
def render_comment(comment)
  a = comment.html_safe
  b = "<p>#{comment}</p>".html_safe
  c = ("<p>" + comment + "</p>").html_safe
  d = raw(comment)
  [a, b, c, d]
end
"""
    hits = _scan("app/helpers/comments_helper.rb", "ruby", vuln)
    assert _rule_ids(hits) == {"v34-ruby-xss-raw-html-safe"}
    assert len(hits) == 4

    safe = """
def raw(value)
  value
end

def render_comment_safe(comment)
  a = "<hr/>".html_safe
  b = sanitize(comment).html_safe
  c = ERB::Util.html_escape(comment).html_safe
  d = raw("<hr/>")
  e = raw(sanitize(comment))
  [a, b, c, d, e]
end
"""
    assert _scan("app/helpers/safe_comments_helper.rb", "ruby", safe) == []


# ---------------------------------------------------------------------------
# 3. Rust Native (4 rules: positives + hardened negative controls)
# ---------------------------------------------------------------------------


def test_rust_command_shell_injection_pos_and_neg() -> None:
    vuln = """
use std::process::Command;
fn run_bad(cmd: &str) {
    let _ = Command::new("sh").arg("-c").arg(cmd).output();
    let _ = Command::new("bash").arg("-c").arg(format!("echo {}", cmd)).status();
    let _ = Command::new("/bin/sh").args(["-c", cmd]).output();
}
"""
    hits = _scan("src/exec.rs", "rust", vuln)
    assert _rule_ids(hits) == {"v34-rust-command-shell-injection"}
    assert len(hits) == 3

    safe = """
use std::process::Command;
fn run_safe(arg: &str) {
    let _ = Command::new("ls").arg("-la").arg(arg).output();
    let _ = Command::new("sh").arg("-c").arg("echo ok").output();
    let _ = Command::new("/bin/sh").args(["-c", "uname -a"]).status();
}
"""
    assert _scan("src/safe_exec.rs", "rs", safe) == []


def test_rust_sqlx_sqli_pos_and_neg() -> None:
    vuln = """
async fn find_bad(pool: &PgPool, name: &str, role: &str) {
    let _ = sqlx::query(&format!("SELECT * FROM users WHERE name = '{}'", name)).fetch_all(pool).await;
    let _ = sqlx::query_as::<_, User>(&format!("SELECT * FROM users WHERE role = '{}'", role)).fetch_all(pool).await;
    let q = format!("DELETE FROM sessions WHERE user = '{}'", name);
    let _ = sqlx::query(&q).execute(pool).await;
}
"""
    hits = _scan("src/db.rs", "rust", vuln)
    assert _rule_ids(hits) == {"v34-rust-sqlx-sqli"}
    assert len(hits) == 3

    safe = """
async fn find_safe(pool: &PgPool, name: &str, id: i64) {
    let _ = sqlx::query("SELECT * FROM users WHERE name = $1").bind(name).fetch_all(pool).await;
    let _ = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1").bind(id).fetch_one(pool).await;
    let _ = sqlx::query!("SELECT * FROM users WHERE id = $1", id).fetch_one(pool).await;
}
"""
    assert _scan("src/safe_db.rs", "rust", safe) == []


def test_rust_unsafe_ffi_memory_pos_and_neg() -> None:
    vuln = """
fn bad_ffi(ptr: *const u8, len: usize, addr: u64) -> &'static [u8] {
    let _fn_ptr: *const u8 = unsafe { std::mem::transmute::<u64, *const u8>(addr) };
    unsafe { std::slice::from_raw_parts(ptr, len) }
}
"""
    hits = _scan("src/ffi.rs", "rust", vuln)
    assert _rule_ids(hits) == {"v34-rust-unsafe-ffi-memory"}
    assert len(hits) == 2

    safe = """
fn safe_ffi(ptr: *const u8, len: usize, bytes: [u8; 4]) -> Option<(&'static [u8], u32)> {
    let num = u32::from_le_bytes(bytes);
    if !ptr.is_null() {
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        return Some((slice, num));
    }
    None
}
fn safe_transmute<A, B>(a: A) -> Option<B> {
    if std::mem::size_of::<A>() == std::mem::size_of::<B>() {
        return Some(unsafe { std::mem::transmute_copy(&a) });
    }
    None
}
"""
    assert _scan("src/safe_ffi.rs", "rust", safe) == []


def test_rust_reqwest_danger_certs_pos_and_neg() -> None:
    vuln = """
fn bad_client() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap()
}
"""
    hits = _scan("src/http.rs", "rust", vuln)
    assert _rule_ids(hits) == {"v34-rust-reqwest-danger-certs"}

    safe = """
fn safe_client(cert: reqwest::Certificate) -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(false)
        .add_root_certificate(cert)
        .use_rustls_tls()
        .build()
        .unwrap()
}
"""
    assert _scan("src/safe_http.rs", "rust", safe) == []


# ---------------------------------------------------------------------------
# 4. Schema parity, aliases, test-path skipping, and 64KB ReDoS budget
# ---------------------------------------------------------------------------


def test_schema_aliases_and_test_path_skipping() -> None:
    cs_sample = "var bf = new BinaryFormatter();\n"
    rb_sample = "Marshal.load(raw)\n"
    rs_sample = "reqwest::Client::builder().danger_accept_invalid_certs(true);\n"

    for alias, path, sample, expected_lang in (
        ("cs", "App.cs", cs_sample, "csharp"),
        ("c#", "App.cs", cs_sample, "csharp"),
        ("dotnet", "App.cs", cs_sample, "csharp"),
        ("", "App.cs", cs_sample, "csharp"),
        ("rb", "app.rb", rb_sample, "ruby"),
        ("rails", "app.rb", rb_sample, "ruby"),
        ("", "app.rb", rb_sample, "ruby"),
        ("rs", "lib.rs", rs_sample, "rust"),
        ("", "lib.rs", rs_sample, "rust"),
    ):
        hits = _scan(path, alias, sample, preblank=False)
        assert len(hits) == 1
        hit = hits[0]
        assert _REQUIRED_KEYS.issubset(hit.keys())
        assert hit["language"] == expected_lang
        assert hit["rule_id"] == hit["pattern_id"]
        assert hit["cwe"] == hit["cwe_id"]
        assert hit["evidence"] == hit["snippet"]
        assert hit["engine"] == "semantic"
        assert str(hit["rule_id"]).startswith("v34-")

    # Non-target language returns empty.
    assert _scan("app.py", "python", rb_sample) == []
    assert _scan("main.go", "go", rs_sample) == []

    # Test paths are skipped cleanly across all 3 ecosystems.
    assert _scan("tests/App.cs", "csharp", cs_sample) == []
    assert _scan("Controllers/AdminTests.cs", "csharp", cs_sample) == []
    assert _scan("spec/models/user_spec.rb", "ruby", rb_sample) == []
    assert _scan("app/models/user_spec.rb", "ruby", rb_sample) == []
    assert _scan("tests/client.rs", "rust", rs_sample) == []
    assert _scan("src/client_test.rs", "rust", rs_sample) == []

    # All 21 rules are defined with v34- prefix.
    assert len(_RULES) == 21
    assert all(rid.startswith("v34-") for rid in _RULES)


@pytest.mark.parametrize(
    ("rel_posix", "lang", "payload"),
    [
        (
            "Stress.cs",
            "csharp",
            ("Html.Raw(" * 4000) + ("\n[HttpPost]\n" * 1200) + ("new DirectorySearcher(" * 600),
        ),
        (
            "StressWhitespace.cs",
            "csharp",
            "public " + (" " * 32000) + "new " + ("a" * 32000),
        ),
        (
            "stress.rb",
            "ruby",
            ('User.where("' + "a" * 30 + '")\n') * 1400
            + ("# " + "x" * 60 + "\n") * 200
            + ("`echo " + "y" * 50 + "`\n") * 100,
        ),
        (
            "stress_quotes.rb",
            "ruby",
            '"' + ("\\a" * 16000) + (" " * 32000) + "eval(x)",
        ),
        (
            "stress_eval_line.rb",
            "ruby",
            '"' + ("eval " * 13100),
        ),
        (
            "stress_escaped_dq.rb",
            "ruby",
            r"\"" * 32000 + " # c",
        ),
        (
            "stress_escaped_sq.rb",
            "ruby",
            r"\'" * 32000 + " # c",
        ),
        (
            "stress_escaped_bt.rb",
            "ruby",
            r"\`" * 32000 + " # c",
        ),
        (
            "stress.rs",
            "rust",
            ("unsafe { " * 4000) + ("sqlx::query(" * 2000) + ('Command::new("sh")' * 200),
        ),
        (
            "stress_ws.rs",
            "rust",
            "unsafe" + (" " * 64000) + "fn foo() {}",
        ),
    ],
)
def test_redos_64kb_latency_under_50ms(rel_posix: str, lang: str, payload: str) -> None:
    padded = (payload + "\n" + ("a" * 100 + "\n") * 700)[:65536]
    assert len(padded) == 65536
    lines = padded.splitlines()
    # Warm up regex caches, then measure best of 3 runs to verify O(N) linear latency.
    timings_ms: list[float] = []
    for _ in range(3):
        t0 = time.perf_counter()
        scan_dotnet_ruby_rust_rules(rel_posix, lang, padded, lines, padded)
        timings_ms.append((time.perf_counter() - t0) * 1000.0)
    assert min(timings_ms) < 50.0, f"{lang} 64KB scan took {min(timings_ms):.2f}ms (>= 50ms)"
