"""Tests for expanded Tree-sitter AST security rules across 12 languages."""

from __future__ import annotations

import time
from pathlib import Path

from app.services.audit_engine.vuln_db import OfflineVulnDbStore, scan_code_with_offline_db
from app.services.audit_engine.vuln_db.ast_rules import (
    AST_SUPPORTED_LANGUAGES,
    scan_file_with_ast_rules,
)

REQUIRED_KEYS = {
    "pattern_id",
    "title",
    "title_zh",
    "cwe_id",
    "severity",
    "category",
    "file_path",
    "line",
    "snippet",
    "remediation",
    "engine",
}


def _pattern_ids(hits: list[dict]) -> set[str]:
    return {str(h["pattern_id"]) for h in hits}


def test_supported_languages_aliases_and_boundary_guards() -> None:
    expected = {
        "python",
        "javascript",
        "typescript",
        "java",
        "kotlin",
        "go",
        "php",
        "c",
        "cpp",
        "rust",
        "csharp",
        "ruby",
    }
    assert expected.issubset(AST_SUPPORTED_LANGUAGES)

    assert scan_file_with_ast_rules("a.cs", "", "csharp") == []
    assert scan_file_with_ast_rules("../escape.cs", "new BinaryFormatter();", "csharp") == []
    assert scan_file_with_ast_rules("a.unknown", "eval(x)", "unknown_lang") == []

    cs_hits = scan_file_with_ast_rules("Svc.cs", "var bf = new BinaryFormatter();", "cs")
    assert _pattern_ids(cs_hits) == {"ast-csharp-deser-unsafe-formatter"}
    rb_hits = scan_file_with_ast_rules("app.rb", "eval(code)", "rb")
    assert _pattern_ids(rb_hits) == {"ast-ruby-code-eval"}

    for hit in cs_hits + rb_hits:
        assert REQUIRED_KEYS.issubset(hit.keys())
        assert hit["engine"] == "tree_sitter_ast"


def test_csharp_ast_rules_positive_and_negative_controls() -> None:
    cs_vuln = """using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
using System.Xml;

public class VulnService {
    public void BadSql(string id, MyDb db) {
        db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Id = {id}");
        db.Users.FromSqlRaw("SELECT * FROM Users WHERE Id = " + id);
        db.Database.ExecuteSqlRaw($"DELETE FROM Users WHERE Id = {id}");
        db.Database.ExecuteSqlRawAsync(string.Format("DELETE FROM Logs WHERE Id = {0}", id));
        db.Users.FromSqlRaw(sql: $"SELECT * FROM Users WHERE Id = {id}");
        var sql = $"SELECT * FROM Orders WHERE UserId = {id}";
        db.Orders.FromSqlRaw(sql);
    }

    public void BadCmd(string cmd) {
        Process.Start("cmd.exe", "/c " + cmd);
        Process.Start("bash", $"-c {cmd}");
        Process.Start(cmd);
        Process.Start(new ProcessStartInfo("sh", $"-c {cmd}"));
        var psi = new ProcessStartInfo("cmd.exe");
        psi.Arguments = "/c " + cmd;
        Process.Start(psi);
    }

    public void BadDeser(Stream s, BinaryFormatter bfParam) {
        new BinaryFormatter().Deserialize(s);
        var bf = new BinaryFormatter();
        bf.Deserialize(s);
        var los = new LosFormatter();
        var ndcs = new NetDataContractSerializer();
        bfParam.Deserialize(s);
    }

    public void BadXml(Stream s) {
        var xr1 = new XmlTextReader(s);
        var xr2 = new XmlTextReader(s) { DtdProcessing = DtdProcessing.Parse };
        var xr3 = new XmlTextReader(s);
        xr3.DtdProcessing = DtdProcessing.Ignore;
    }
}
"""
    hits = scan_file_with_ast_rules("Services/VulnService.cs", cs_vuln, "csharp")
    assert _pattern_ids(hits) == {
        "ast-csharp-sqli-ef-raw",
        "ast-csharp-cmdi-process-start",
        "ast-csharp-deser-unsafe-formatter",
        "ast-csharp-xxe-xmltextreader",
    }
    assert {h["cwe_id"] for h in hits} == {"CWE-89", "CWE-78", "CWE-502", "CWE-611"}
    by_pid: dict[str, list[int]] = {}
    for h in hits:
        by_pid.setdefault(str(h["pattern_id"]), []).append(int(h["line"]))
    assert by_pid["ast-csharp-sqli-ef-raw"] == [9, 10, 11, 12, 13, 15]
    assert by_pid["ast-csharp-cmdi-process-start"] == [19, 20, 21, 22, 25]
    assert by_pid["ast-csharp-deser-unsafe-formatter"] == [29, 31, 32, 33, 34]
    assert by_pid["ast-csharp-xxe-xmltextreader"] == [38, 39, 40]

    cs_safe = """using System;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Xml;
using System.Xml.Serialization;

public class SafeService {
    // db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Id = {id}");
    public void GoodSql(int id, MyDb db) {
        db.Users.FromSqlRaw("SELECT * FROM Users WHERE Id = {0}", id);
        db.Users.FromSqlRaw(@"SELECT * FROM Users WHERE Id = @p0", id);
        db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Id = {id}");
        db.Database.ExecuteSqlRaw("DELETE FROM TempLogs");
        var q = "SELECT * FROM Users WHERE Id = {0}";
        db.Users.FromSqlRaw(q, id);
    }

    public void GoodCmd(string target) {
        Process.Start("ls", "-la");
        Process.Start("dotnet", "--version");
        Process.Start("git", new[] { "status", target });
        var psi = new ProcessStartInfo { FileName = "git", UseShellExecute = false };
        psi.ArgumentList.Add(target);
        Process.Start(psi);
    }

    public void GoodDeser(string json, Stream s) {
        JsonSerializer.Deserialize<UserDto>(json);
        new XmlSerializer(typeof(UserDto)).Deserialize(s);
    }

    public void GoodXml(Stream s) {
        var xr1 = new XmlTextReader(s) { DtdProcessing = DtdProcessing.Prohibit };
        var xr2 = new XmlTextReader(s);
        xr2.DtdProcessing = DtdProcessing.Prohibit;
        using (var xr3 = new XmlTextReader(s)) {
            xr3.DtdProcessing = DtdProcessing.Prohibit;
        }
        var xr4 = XmlReader.Create(s, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit });
    }
}
"""
    assert scan_file_with_ast_rules("Services/SafeService.cs", cs_safe, "csharp") == []


def test_ruby_ast_rules_positive_and_negative_controls() -> None:
    rb_vuln = """# eval(user_input)
eval(user_input)
eval raw_code
obj.instance_eval(expr)
Klass.class_eval(body)
system(cmd)
system "echo #{cmd}"
system("sh", "-c", cmd)
Kernel.open(path)
Kernel::open("|" + cmd)
open("|#{cmd}")
IO.popen(cmd)
IO.popen(["bash", "-c", cmd])
Marshal.load(raw_data)
YAML.load(yaml_body)
YAML.unsafe_load(yaml_body)
User.where("name = '#{name}'")
User.where("name = '" + name + "'")
User.where("name = '%s'" % name)
User.where(sprintf("name = '%s'", name))
sql = "email = '#{email}'"
User.where(sql)
User.where(["role = '#{role}'"])
"""
    hits = scan_file_with_ast_rules("app/models/user_ops.rb", rb_vuln, "ruby")
    assert _pattern_ids(hits) == {
        "ast-ruby-code-eval",
        "ast-ruby-cmdi-exec",
        "ast-ruby-deser-unsafe",
        "ast-ruby-sqli-activerecord-where",
    }
    assert {h["cwe_id"] for h in hits} == {"CWE-94", "CWE-78", "CWE-502", "CWE-89"}
    by_pid: dict[str, list[int]] = {}
    for h in hits:
        by_pid.setdefault(str(h["pattern_id"]), []).append(int(h["line"]))
    assert by_pid["ast-ruby-code-eval"] == [2, 3, 4, 5]
    assert by_pid["ast-ruby-cmdi-exec"] == [6, 7, 8, 9, 10, 11, 12, 13]
    assert by_pid["ast-ruby-deser-unsafe"] == [14, 15, 16]
    assert by_pid["ast-ruby-sqli-activerecord-where"] == [17, 18, 19, 20, 22, 23]

    rb_safe = """# User.where("name = '#{name}'")
eval("1 + 1")
obj.instance_eval("self.class")
Klass.class_eval { def ok; true; end }
system("ls", "-la")
system("git", "status", branch)
system(["ls", "ls"], "-la", path)
Kernel.open("/etc/hosts")
File.open(user_path)
open(user_path)
IO.popen("ls -la")
IO.popen(["ls", "-la", path])
YAML.safe_load(yaml_body)
Psych.safe_load(yaml_body)
YAML.load(yaml_body, permitted_classes: [Date])
YAML.load("a: 1")
JSON.parse(raw_data)
User.where("name = ?", name)
User.where("name = :name", name: name)
User.where(name: name)
User.where({ role: params[:role] })
User.where(["name = ? AND active = ?", name, true])
User.where("active = true")
"""
    assert scan_file_with_ast_rules("app/models/safe_ops.rb", rb_safe, "ruby") == []


def test_java_and_kotlin_ast_rules_positive_and_negative_controls() -> None:
    java_vuln = """import javax.naming.InitialContext;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;

class EvalVuln {
    Object run(String expr, String jndi, String cmd, ObjectInputStream ois) throws Exception {
        new SpelExpressionParser().parseExpression(expr);
        ExpressionParser parser = new SpelExpressionParser();
        parser.parseExpression(expr).getValue();
        new InitialContext().lookup(jndi);
        InitialContext ctx = new InitialContext();
        ctx.lookup(jndi);
        InitialContext.doLookup(jndi);
        ois.readObject();
        Runtime.getRuntime().exec(cmd);
        Runtime.getRuntime().exec(new String[]{"sh", "-c", cmd});
        return null;
    }
}
"""
    java_hits = scan_file_with_ast_rules("src/EvalVuln.java", java_vuln, "java")
    assert _pattern_ids(java_hits) == {
        "ast-jvm-spel-parse-expression",
        "ast-jvm-jndi-initialcontext-lookup",
        "ast-jvm-deser-objectinputstream",
        "ast-jvm-cmdi-runtime-exec",
    }
    by_pid_java: dict[str, list[int]] = {}
    for h in java_hits:
        by_pid_java.setdefault(str(h["pattern_id"]), []).append(int(h["line"]))
    assert by_pid_java["ast-jvm-spel-parse-expression"] == [7, 9]
    assert by_pid_java["ast-jvm-jndi-initialcontext-lookup"] == [10, 12, 13]
    assert by_pid_java["ast-jvm-deser-objectinputstream"] == [14]
    assert by_pid_java["ast-jvm-cmdi-runtime-exec"] == [15, 16]

    java_safe = """import javax.naming.InitialContext;
import org.springframework.expression.EvaluationContext;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.SimpleEvaluationContext;

class EvalSafe {
    Object run(String expr, String key, ObjectInputStream ois, ObjectInputFilter filter) throws Exception {
        ExpressionParser parser = new SpelExpressionParser();
        parser.parseExpression("1 + 1");
        EvaluationContext simple = SimpleEvaluationContext.forReadOnlyDataBinding().build();
        parser.parseExpression(expr).getValue(simple);
        parser.parseExpression(expr).getValue(SimpleEvaluationContext.forReadOnlyDataBinding().build());
        new InitialContext().lookup("java:comp/env/jdbc/app");
        ois.setObjectInputFilter(filter);
        ois.readObject();
        Runtime.getRuntime().exec("whoami");
        Runtime.getRuntime().exec(new String[]{"ls", "-la"});
        return cache.lookup(key);
    }
}
"""
    assert scan_file_with_ast_rules("src/EvalSafe.java", java_safe, "java") == []

    kt_vuln = """fun run(expr: String, jndi: String, cmd: String, ois: ObjectInputStream) {
    SpelExpressionParser().parseExpression(expr)
    val p = SpelExpressionParser()
    p.parseExpression(expr)
    InitialContext().lookup(jndi)
    val ctx = InitialContext()
    ctx.lookup(jndi)
    ois.readObject()
    Runtime.getRuntime().exec(cmd)
}
"""
    kt_hits = scan_file_with_ast_rules("src/EvalVuln.kt", kt_vuln, "kotlin")
    assert _pattern_ids(kt_hits) == {
        "ast-jvm-spel-parse-expression",
        "ast-jvm-jndi-initialcontext-lookup",
        "ast-jvm-deser-objectinputstream",
        "ast-jvm-cmdi-runtime-exec",
    }

    kt_safe = """fun runSafe(expr: String, key: String) {
    val p = SpelExpressionParser()
    p.parseExpression("1 + 1")
    val simple = SimpleEvaluationContext.forReadOnlyDataBinding().build()
    p.parseExpression(expr).getValue(simple)
    InitialContext().lookup("java:comp/env/jdbc/app")
    Runtime.getRuntime().exec("whoami")
    Runtime.getRuntime().exec(arrayOf("ls", "-la"))
    cache.lookup(key)
}
"""
    assert scan_file_with_ast_rules("src/EvalSafe.kt", kt_safe, "kotlin") == []


def test_js_ts_go_and_python_expanded_rules_positive_and_negative_controls() -> None:
    ts_vuln = """import { execSync } from "node:child_process";
import vm from "vm";

export function run(cmd: string, code: string, body: string, html: string, el: HTMLElement) {
    execSync(cmd);
    require("child_process").exec(cmd);
    eval(code);
    new Function("x", body);
    vm.runInNewContext(code as string, {});
    el.innerHTML = html;
    el.innerHTML += html;
    return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
"""
    ts_hits = scan_file_with_ast_rules("web/Runner.tsx", ts_vuln, "typescript")
    assert _pattern_ids(ts_hits) == {
        "ast-js-cmdi-exec",
        "ast-js-code-eval",
        "ast-js-code-new-function",
        "ast-js-code-vm-run",
        "ast-js-xss-innerhtml",
        "ast-js-xss-dangerously-set-innerhtml",
    }

    ts_safe = """import { execSync } from "node:child_process";
import vm from "vm";

export function runSafe(code: string, html: string, el: HTMLElement) {
    execSync("ls -la");
    eval("1 + 1");
    new Function("x", "return x + 1");
    vm.runInNewContext("1 + 1" as const, {});
    sandbox.runInNewContext(code, {});
    el.innerHTML = "<b>ok</b>";
    el.innerHTML = DOMPurify.sanitize(html);
    return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}
"""
    assert scan_file_with_ast_rules("web/SafeRunner.tsx", ts_safe, "typescript") == []

    go_vuln = """package main
import (
    "context"
    htpl "html/template"
    "os/exec"
)
func run(ctx context.Context, cmd string, raw string) any {
    _ = exec.Command("sh", "-c", cmd)
    _ = exec.CommandContext(ctx, "bash", "-c", cmd)
    return htpl.HTML(raw)
}
"""
    go_hits = scan_file_with_ast_rules("pkg/run.go", go_vuln, "go")
    assert _pattern_ids(go_hits) == {"ast-go-cmdi-exec-shell", "ast-go-xss-template-html"}

    go_safe = """package main
import (
    "html"
    "html/template"
    "os/exec"
)
func runSafe(cmd string, raw string) template.HTML {
    _ = exec.Command("sh", "-c", "echo ok")
    _ = exec.Command("ls", "-la", cmd)
    _ = template.HTML("<b>ok</b>")
    _ = template.HTML(html.EscapeString(raw))
    return template.HTML(bluemonday.UGCPolicy().Sanitize(raw))
}
"""
    assert scan_file_with_ast_rules("pkg/safe.go", go_safe, "go") == []

    py_vuln = """import jinja2
import yaml
from jinja2 import Template

def run(expr: str, raw: bytes, tpl: str):
    eval(expr)
    exec(expr)
    yaml.load(raw)
    yaml.load(raw, Loader=yaml.Loader)
    jinja2.Template(tpl)
    return Template(tpl)
"""
    py_hits = scan_file_with_ast_rules("app/dyn.py", py_vuln, "python")
    assert _pattern_ids(py_hits) == {
        "ast-py-code-eval-exec",
        "ast-py-deser-yaml-unsafe",
        "ast-py-ssti-jinja2-template",
    }

    py_safe = """from string import Template
import jinja2
import yaml

def run_safe(raw: bytes, user_str: str):
    eval("1 + 1")
    exec("x = 1")
    yaml.load(raw, Loader=yaml.SafeLoader)
    yaml.load(raw, Loader=yaml.CSafeLoader)
    yaml.safe_load(raw)
    jinja2.Template("<h1>{{ name }}</h1>")
    return Template("hi $name").safe_substitute(name=user_str)
"""
    assert scan_file_with_ast_rules("app/safe.py", py_safe, "python") == []


def test_no_duplicate_hits_and_scanner_compatibility(tmp_path: Path) -> None:
    # Single-line multiple calls sharing CWE-94 emit once per (file_path, line, cwe_id).
    dup_src = "eval(a); vm.runInNewContext(b, {});\n"
    dup_hits = scan_file_with_ast_rules("web/dup.js", dup_src, "javascript")
    assert len(dup_hits) == 1
    assert dup_hits[0]["cwe_id"] == "CWE-94"

    # Full offline scanner preserves sem-csharp-binary-formatter and routes new C# AST rules.
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "Controller.cs").write_text(
        """using System.Diagnostics;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
using System.Xml;

public class Controller {
    public object Run(string id, string cmd, Stream s) {
        db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Id = {id}");
        Process.Start("cmd.exe", "/c " + cmd);
        var xr = new XmlTextReader(s);
        var fmt = new BinaryFormatter();
        return fmt.Deserialize(s);
    }
}
""",
        encoding="utf-8",
    )
    store = OfflineVulnDbStore(data_dir=tmp_path / "store")
    hits = scan_code_with_offline_db(proj, store=store)
    ids = {h.get("pattern_id") or h.get("rule_id") for h in hits}
    assert {
        "ast-csharp-sqli-ef-raw",
        "ast-csharp-cmdi-process-start",
        "ast-csharp-xxe-xmltextreader",
        "ast-csharp-deser-unsafe-formatter",
        "sem-csharp-binary-formatter",
    }.issubset(ids)


def test_regex_and_scanner_redos_latency_64kb() -> None:
    from app.services.audit_engine.vuln_db import ast_rules

    payloads = [
        "from " + (" " * 65500) + ";",
        "require" + (" " * 65500) + ";",
        (" " * 65500) + "jinja2",
    ]
    for rx in (
        ast_rules._JS_CHILD_PROCESS_IMPORT_RE,
        ast_rules._JS_VM_IMPORT_RE,
        ast_rules._PY_JINJA2_IMPORT_RE,
    ):
        for payload in payloads:
            best = min(_time_call(lambda r=rx, p=payload: r.search(p)) for _ in range(3))
            assert best < 0.05

    js_64kb = "from " + (" " * 65500) + "\n"
    best_js = min(
        _time_call(lambda: scan_file_with_ast_rules("web/big.js", js_64kb, "javascript"))
        for _ in range(3)
    )
    assert best_js < 0.05


def _time_call(fn: object) -> float:
    assert callable(fn)
    t0 = time.perf_counter()
    fn()
    return time.perf_counter() - t0
