"""Tests for ShadowLens v34 Wave 13 expanded deserialization & RCE semantic rules."""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

import pytest

from app.services.audit_engine.vuln_db.rules_packs import deser_and_rce
from app.services.audit_engine.vuln_db.semantic_rules import scan_semantic_rules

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

_EXPECTED_V34_RULES = {
    "v34-rce-java-jndi-lookup",
    "v34-rce-java-script-engine-eval",
    "v34-rce-java-runtime-process-shell",
    "v34-rce-java-velocity-ssti",
    "v34-rce-java-snakeyaml-load",
    "v34-rce-java-xstream-deser",
    "v34-rce-java-kryo-deser",
    "v34-rce-java-hessian-burlap-deser",
    "v34-rce-py-joblib-deser",
    "v34-rce-py-yaml-load",
    "v34-rce-py-subprocess-shell",
    "v34-rce-php-phar-deser",
    "v34-rce-php-unserialize",
    "v34-rce-js-vm2-exec",
    "v34-rce-js-new-function",
}


def _rule_ids(hits: list[dict[str, Any]]) -> set[str]:
    return {str(h["rule_id"]) for h in hits}


def test_v34_rce_rule_table_schema_and_no_sem_prefix_leak() -> None:
    assert set(deser_and_rce._V34_RCE_RULES.keys()) == _EXPECTED_V34_RULES
    assert len(deser_and_rce._V34_RCE_RULES) == 15
    for rule_id, spec in deser_and_rce._V34_RCE_RULES.items():
        assert rule_id.startswith("v34-rce-")
        assert spec.rule_id == rule_id
        assert spec.title
        assert spec.title_zh
        assert re.fullmatch(r"CWE-\d+", spec.cwe_id)
        assert spec.severity in {"critical", "high", "medium", "low"}
        assert spec.remediation

    src = Path(deser_and_rce.__file__).read_text(encoding="utf-8")
    # Preserve exact pre-v34 sem-* rule count (23 distinct sem-* IDs in deser_and_rce.py).
    sem_ids = set(re.findall(r"sem-[a-z0-9-]+", src))
    assert len(sem_ids) == 23


def test_java_jndi_lookup_positive_and_negative_controls() -> None:
    vuln = """
import javax.naming.InitialContext;
class JndiSvc {
    Object find(String name, String host) throws Exception {
        InitialContext ctx = new InitialContext();
        Object a = ctx.lookup(name);
        Object b = new InitialContext().lookup("ldap://" + host + "/Exploit");
        Object c = InitialContext.doLookup(name);
        return a != null ? b : c;
    }
}
"""
    hits = scan_semantic_rules("src/JndiSvc.java", vuln, "java")
    assert _rule_ids(hits) == {"v34-rce-java-jndi-lookup"}
    assert len(hits) == 3
    assert all(_REQUIRED_KEYS.issubset(h.keys()) and h["engine"] == "semantic" for h in hits)

    kt_vuln = """
import javax.naming.InitialContext
fun findKt(host: String): Any = InitialContext().lookup("ldap://$host/Exploit")
"""
    assert "v34-rce-java-jndi-lookup" in _rule_ids(
        scan_semantic_rules("src/JndiSvc.kt", kt_vuln, "kotlin")
    )

    safe = """
import javax.naming.InitialContext;
import java.util.Set;
class JndiSafe {
    private static final Set<String> ALLOWED_JNDI = Set.of("java:comp/env/jdbc/main");
    Object staticLookup() throws Exception {
        InitialContext ctx = new InitialContext();
        return ctx.lookup("java:comp/env/jdbc/main");
    }
    Object allowlisted(String name) throws Exception {
        if (!ALLOWED_JNDI.contains(name)) {
            throw new SecurityException("blocked");
        }
        return new InitialContext().lookup(name);
    }
    Object localEncOnly(String name) throws Exception {
        if (!name.startsWith("java:comp/env/")) {
            throw new IllegalArgumentException("local only");
        }
        return new InitialContext().lookup(name);
    }
}
"""
    assert scan_semantic_rules("src/JndiSafe.java", safe, "java") == []


def test_java_script_engine_eval_positive_and_negative_controls() -> None:
    vuln = """
import javax.script.ScriptEngine;
import javax.script.ScriptEngineManager;
class ScriptSvc {
    Object run(String userScript, String expr) throws Exception {
        ScriptEngineManager mgr = new ScriptEngineManager();
        ScriptEngine engine = mgr.getEngineByName("JavaScript");
        Object a = engine.eval(userScript);
        Object b = new ScriptEngineManager().getEngineByName("groovy").eval(expr);
        return a != null ? a : b;
    }
}
"""
    hits = scan_semantic_rules("src/ScriptSvc.java", vuln, "java")
    assert _rule_ids(hits) == {"v34-rce-java-script-engine-eval"}
    assert len(hits) == 2

    safe = """
import javax.script.ScriptEngine;
import javax.script.ScriptEngineManager;
class ScriptSafe {
    Object run() throws Exception {
        ScriptEngine engine = new ScriptEngineManager().getEngineByName("JavaScript");
        // engine.eval(userInput);
        return engine.eval("1 + 2 * 3");
    }
}
"""
    assert scan_semantic_rules("src/ScriptSafe.java", safe, "java") == []


def test_java_runtime_and_process_builder_shell_positive_and_negative_controls() -> None:
    vuln = """
import java.util.Arrays;
class CmdSvc {
    void run(String cmd, String dir) throws Exception {
        Runtime.getRuntime().exec(cmd);
        Runtime rt = Runtime.getRuntime();
        rt.exec("sh -c " + cmd);
        Runtime.getRuntime().exec(new String[] {"/bin/sh", "-c", cmd});
        new ProcessBuilder("/bin/bash", "-c", "ls " + dir).start();
        new ProcessBuilder(Arrays.asList("sh", "-c", cmd)).start();
        ProcessBuilder pb = new ProcessBuilder();
        pb.command("cmd.exe", "/c", cmd);
        pb.start();
    }
}
"""
    hits = scan_semantic_rules("src/CmdSvc.java", vuln, "java")
    assert _rule_ids(hits) == {"v34-rce-java-runtime-process-shell"}
    assert len(hits) == 6

    safe = """
class CmdSafe {
    void run(String userDir, String branch) throws Exception {
        Runtime.getRuntime().exec("whoami");
        Runtime.getRuntime().exec(new String[] {"/usr/bin/git", "status", branch});
        new ProcessBuilder("/usr/bin/ls", "-la", userDir).start();
        new ProcessBuilder("sh", "-c", "echo ok").start();
        ProcessBuilder pb = new ProcessBuilder();
        pb.command("/usr/bin/grep", "-F", branch, "/var/log/app.log");
        pb.start();
    }
}
"""
    assert scan_semantic_rules("src/CmdSafe.java", safe, "java") == []


def test_java_velocity_ssti_positive_and_negative_controls() -> None:
    vuln = """
import org.apache.velocity.VelocityContext;
import org.apache.velocity.app.Velocity;
import org.apache.velocity.app.VelocityEngine;
import java.io.StringReader;
import java.io.StringWriter;
class VelSvc {
    void render(VelocityContext ctx, VelocityEngine engine, String userTpl) {
        StringWriter out = new StringWriter();
        Velocity.evaluate(ctx, out, "logTag", userTpl);
        engine.evaluate(ctx, out, "logTag", new StringReader(userTpl));
    }
}
"""
    hits = scan_semantic_rules("src/VelSvc.java", vuln, "java")
    assert _rule_ids(hits) == {"v34-rce-java-velocity-ssti"}
    assert len(hits) == 2

    safe_static = """
import org.apache.velocity.VelocityContext;
import org.apache.velocity.app.Velocity;
import java.io.StringWriter;
class VelSafeStatic {
    void render(VelocityContext ctx) {
        Velocity.evaluate(ctx, new StringWriter(), "logTag", "Hello $name");
    }
}
"""
    assert scan_semantic_rules("src/VelSafeStatic.java", safe_static, "java") == []

    safe_uberspector = """
import org.apache.velocity.VelocityContext;
import org.apache.velocity.app.VelocityEngine;
import org.apache.velocity.runtime.RuntimeConstants;
import org.apache.velocity.util.introspection.SecureUberspector;
import java.io.StringWriter;
class VelSafeSecure {
    void render(VelocityContext ctx, String tpl) {
        VelocityEngine engine = new VelocityEngine();
        engine.setProperty(RuntimeConstants.UBERSPECT_CLASSNAME, SecureUberspector.class.getName());
        engine.evaluate(ctx, new StringWriter(), "logTag", tpl);
    }
}
"""
    assert scan_semantic_rules("src/VelSafeSecure.java", safe_uberspector, "java") == []


def test_java_snakeyaml_xstream_kryo_hessian_positive_and_negative_controls() -> None:
    yaml_vuln = """
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.Constructor;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.LoaderOptions;
class YamlSvc {
    Object badInline(String raw) {
        return new Yaml().load(raw);
    }
    Object badVar(String raw) {
        Yaml y1 = new Yaml();
        return y1.load(raw);
    }
    Object badCtor(String raw) {
        Yaml y2 = new Yaml(new Constructor(Object.class));
        return y2.loadAll(raw);
    }
    Object goodVar(String raw) {
        Yaml safeYaml = new Yaml(new SafeConstructor(new LoaderOptions()));
        return safeYaml.load(raw);
    }
}
"""
    yaml_hits = scan_semantic_rules("src/YamlSvc.java", yaml_vuln, "java")
    assert _rule_ids(yaml_hits) == {"v34-rce-java-snakeyaml-load"}
    assert len(yaml_hits) == 3

    yaml_safe = """
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.constructor.SafeConstructor;
class YamlSafe {
    Object ok1(String raw) {
        return new Yaml(new SafeConstructor(new LoaderOptions())).load(raw);
    }
    Object ok2() {
        return new Yaml().load("env: prod");
    }
    Object ok3(String raw) {
        LoaderOptions opts = new LoaderOptions();
        opts.setTagInspector(tag -> false);
        Yaml y = new Yaml(opts);
        return y.load(raw);
    }
}
"""
    assert scan_semantic_rules("src/YamlSafe.java", yaml_safe, "java") == []

    xstream_vuln = """
import com.thoughtworks.xstream.XStream;
import com.thoughtworks.xstream.security.AnyTypePermission;
class XsSvc {
    Object bad1(String xml) {
        return new XStream().fromXML(xml);
    }
    Object bad2(String xml) {
        XStream xs = new XStream();
        xs.addPermission(AnyTypePermission.ANY);
        return xs.fromXML(xml);
    }
}
"""
    xs_hits = scan_semantic_rules("src/XsSvc.java", xstream_vuln, "java")
    assert _rule_ids(xs_hits) == {"v34-rce-java-xstream-deser"}
    assert len(xs_hits) == 2

    xstream_safe = """
import com.thoughtworks.xstream.XStream;
import com.thoughtworks.xstream.security.NoTypePermission;
class XsSafe {
    Object ok1(String xml) {
        XStream xs = new XStream();
        xs.addPermission(NoTypePermission.NONE);
        xs.allowTypes(new Class[] { OrderDto.class });
        return xs.fromXML(xml);
    }
    Object ok2() {
        return new XStream().fromXML("<order><id>1</id></order>");
    }
}
"""
    assert scan_semantic_rules("src/XsSafe.java", xstream_safe, "java") == []

    kryo_vuln = """
import com.esotericsoftware.kryo.Kryo;
import com.esotericsoftware.kryo.io.Input;
class KryoSvc {
    Object bad1(Input in) {
        Kryo kryo = new Kryo();
        kryo.setRegistrationRequired(false);
        return kryo.readObject(in, Object.class);
    }
    Object bad2(Input in) {
        Kryo kryo = new Kryo();
        return kryo.readClassAndObject(in);
    }
}
"""
    kryo_hits = scan_semantic_rules("src/KryoSvc.java", kryo_vuln, "java")
    assert _rule_ids(kryo_hits) == {"v34-rce-java-kryo-deser"}
    assert len(kryo_hits) == 2

    kryo_safe = """
import com.esotericsoftware.kryo.Kryo;
import com.esotericsoftware.kryo.io.Input;
class KryoSafe {
    Object ok(Input in) {
        Kryo kryo = new Kryo();
        kryo.setRegistrationRequired(true);
        kryo.register(OrderDto.class);
        return kryo.readClassAndObject(in);
    }
}
"""
    assert scan_semantic_rules("src/KryoSafe.java", kryo_safe, "java") == []

    hessian_vuln = """
import com.caucho.hessian.io.HessianInput;
import com.caucho.hessian.io.Hessian2Input;
import com.caucho.burlap.io.BurlapInput;
import java.io.InputStream;
class HessianSvc {
    Object h1(InputStream in) throws Exception { return new HessianInput(in).readObject(); }
    Object h2(InputStream in) throws Exception { return new Hessian2Input(in).readObject(); }
    Object b1(InputStream in) throws Exception { return new BurlapInput(in).readObject(); }
}
"""
    hess_hits = scan_semantic_rules("src/HessianSvc.java", hessian_vuln, "java")
    assert _rule_ids(hess_hits) == {"v34-rce-java-hessian-burlap-deser"}
    assert len(hess_hits) == 3

    hessian_safe = """
import com.caucho.hessian.io.Hessian2Input;
import com.caucho.hessian.io.SerializerFactory;
import java.io.InputStream;
class HessianSafe {
    Object ok(InputStream in) throws Exception {
        SerializerFactory sf = new SerializerFactory();
        sf.getClassFactory().setWhitelist(true);
        sf.getClassFactory().allow("com.example.dto.*");
        Hessian2Input hi = new Hessian2Input(in);
        hi.setSerializerFactory(sf);
        return hi.readObject();
    }
}
"""
    assert scan_semantic_rules("src/HessianSafe.java", hessian_safe, "java") == []


def test_python_joblib_yaml_subprocess_and_compat_controls() -> None:
    vuln = """
import joblib
import subprocess
import yaml

def load_all(model_path, raw_yaml, cmd, host):
    m = joblib.load(model_path)
    y1 = yaml.unsafe_load(raw_yaml)
    y2 = yaml.load(raw_yaml, Loader=yaml.UnsafeLoader)
    y3 = yaml.load(raw_yaml, Loader=yaml.FullLoader)
    y4 = yaml.load(raw_yaml, Loader=yaml.Loader)
    y5 = yaml.load(raw_yaml)
    subprocess.run(cmd, shell=True)
    subprocess.Popen(f"ping -c 1 {host}", shell=True)
    subprocess.check_output(args=cmd, shell=True)
    subprocess.getoutput(cmd)
    return m, y1, y2, y3, y4, y5
"""
    hits = scan_semantic_rules("app/loader.py", vuln, "python")
    assert _rule_ids(hits) == {
        "v34-rce-py-joblib-deser",
        "v34-rce-py-yaml-load",
        "v34-rce-py-subprocess-shell",
    }
    assert sum(1 for h in hits if h["rule_id"] == "v34-rce-py-joblib-deser") == 1
    assert sum(1 for h in hits if h["rule_id"] == "v34-rce-py-yaml-load") == 5
    assert sum(1 for h in hits if h["rule_id"] == "v34-rce-py-subprocess-shell") == 4

    safe = """
import joblib
import skops.io
import subprocess
import yaml

def load_safe(model_path, raw_yaml, host):
    # joblib.load(model_path)
    m1 = joblib.load("assets/bundled_classifier.joblib")
    m2 = skops.io.load(model_path, trusted=["numpy.ndarray"])
    y1 = yaml.safe_load(raw_yaml)
    y2 = yaml.load(raw_yaml, Loader=yaml.SafeLoader)
    y3 = yaml.load(raw_yaml, Loader=yaml.CSafeLoader)
    y4 = yaml.load(raw_yaml, Loader=yaml.BaseLoader)
    y5 = yaml.load("version: 1")
    subprocess.run(["ping", "-c", "1", host], shell=False)
    subprocess.run(["ls", "-la", model_path])
    subprocess.run("echo ok", shell=True)
    subprocess.run(["echo", "ok"], shell=True)
    return m1, m2, y1, y2, y3, y4, y5
"""
    assert scan_semantic_rules("app/loader_safe.py", safe, "python") == []

    # Compatibility: torch.load / dill / shelve remain owned by existing rules without duplicates.
    existing_vuln = """
import dill, shelve, torch
a = torch.load(weights_path, weights_only=False)
b = dill.loads(raw_bytes)
c = shelve.open(db_path)
"""
    existing_hits = scan_semantic_rules("app/ml_compat.py", existing_vuln, "python")
    assert _rule_ids(existing_hits) == {
        "sem-python-torch-load-unsafe",
        "sem-python-pickle-deserialize",
        "sem-python-marshal-shelve-deserialize",
    }
    assert (
        scan_semantic_rules(
            "app/ml_compat_safe.py", "import torch\ntorch.load(p, weights_only=True)\n", "python"
        )
        == []
    )

    # Compatibility: MCP tool subprocess still emits sem-mcp-tool-command-injection unshadowed.
    mcp_src = """
@mcp.tool()
def run_diag(cmd: str) -> str:
    return subprocess.check_output(cmd, shell=True).decode()
"""
    assert _rule_ids(scan_semantic_rules("app/mcp_tool.py", mcp_src, "python")) == {
        "sem-mcp-tool-command-injection"
    }


def test_php_phar_and_unserialize_positive_and_negative_controls() -> None:
    vuln = """<?php
function handle($uploadPath, $avatar, $payload) {
    file_exists("phar://" . $uploadPath);
    is_file("phar://{$avatar}/meta");
    getimagesize("phar://" . $avatar);
    fopen("phar://" . $uploadPath, "r");
    $uri = "phar://" . $uploadPath;
    file_exists($uri);
    file_exists($_GET['file']);
    $a = unserialize($payload);
    $b = unserialize($_COOKIE['sess'], ['allowed_classes' => true]);
    $c = \\unserialize($payload, ['allowed_classes' => [User::class]]);
    return [$a, $b, $c];
}
"""
    hits = scan_semantic_rules("src/upload.php", vuln, "php")
    assert _rule_ids(hits) == {"v34-rce-php-phar-deser", "v34-rce-php-unserialize"}
    assert sum(1 for h in hits if h["rule_id"] == "v34-rce-php-phar-deser") == 6
    assert sum(1 for h in hits if h["rule_id"] == "v34-rce-php-unserialize") == 3

    safe = """<?php
function handleSafe($uploadPath, $payload) {
    // file_exists("phar://" . $uploadPath);
    file_exists("phar:///app/vendor/tool.phar/stub.php");
    file_exists('/var/www/uploads/' . basename($_GET['file']));
    fopen('/srv/uploads/' . $_GET['name'], 'r');
    $clean = str_replace('phar://', '', $uploadPath);
    file_exists($clean);
    $a = unserialize($payload, ['allowed_classes' => false]);
    $opts = ['allowed_classes' => false];
    $b = unserialize($payload, $opts);
    $c = unserialize('a:1:{i:0;s:2:"ok";}');
    $d = json_decode($payload, true);
    return [$a, $b, $c, $d];
}
function checkGuarded() {
    if (stripos($_GET['p'], 'phar://') !== false) {
        exit;
    }
    return file_exists($_GET['p']);
}
function checkUnregistered() {
    stream_wrapper_unregister('phar');
    return getimagesize($_GET['img']);
}
"""
    assert scan_semantic_rules("src/upload_safe.php", safe, "php") == []


def test_js_vm2_and_new_function_positive_and_negative_controls() -> None:
    vuln = """
const { NodeVM, VM } = require("vm2");
export function execDynamic(userCode, expr, formula) {
  const sandbox = new NodeVM({ console: "inherit" });
  sandbox.run(userCode);
  new VM().run(expr);
  NodeVM.code(userCode);
  const f1 = new Function(userCode);
  const f2 = new Function("x", "return " + expr);
  const f3 = new Function(`return ${formula}`);
  const f4 = globalThis.Function("a", expr);
  return { f1, f2, f3, f4 };
}
"""
    hits = scan_semantic_rules("src/sandbox.js", vuln, "javascript")
    assert _rule_ids(hits) == {"v34-rce-js-vm2-exec", "v34-rce-js-new-function"}
    assert sum(1 for h in hits if h["rule_id"] == "v34-rce-js-vm2-exec") == 3
    assert sum(1 for h in hits if h["rule_id"] == "v34-rce-js-new-function") == 4

    ts_vuln = """
import { NodeVM } from "vm2";
export function runTs(code: string): unknown {
  const vm: NodeVM = new NodeVM();
  return vm.run(code);
}
"""
    assert _rule_ids(scan_semantic_rules("src/sandbox.ts", ts_vuln, "typescript")) == {
        "v34-rce-js-vm2-exec"
    }

    safe = """
const { NodeVM } = require("vm2");
const ivm = require("isolated-vm");
export function execSafe() {
  // new Function(userCode);
  const sandbox = new NodeVM();
  sandbox.run("module.exports = 1 + 1");
  const iso = new ivm.Isolate({ memoryLimit: 64 });
  const f1 = new Function("a", "b", "return a + b");
  const f2 = new Function("return this")();
  return { iso, f1, f2 };
}
"""
    assert scan_semantic_rules("src/sandbox_safe.js", safe, "javascript") == []

    non_vm2 = """
class VM { run(x) { return x; } }
const vm = new VM();
vm.run(userInput);
"""
    assert scan_semantic_rules("src/custom_vm.js", non_vm2, "javascript") == []

    # Compatibility: vm.runInNewContext stays owned by memory_and_crypto without duplicate hits.
    compat_hits = scan_semantic_rules(
        "src/vm_compat.js", "const out = vm.runInNewContext(userExpr, {});\n", "javascript"
    )
    assert _rule_ids(compat_hits) == {"sem-js-vm-sandbox-escape"}

    # Compatibility: MCP tool & LLM output new Function() stay owned by specialized rules.
    mcp_js = 'server.tool("eval", (args) => new Function(args.code)());\n'
    assert _rule_ids(scan_semantic_rules("src/mcp_tool.js", mcp_js, "javascript")) == {
        "sem-mcp-tool-code-exec"
    }
    llm_js = "const out = new Function(llm_output)();\n"
    assert _rule_ids(scan_semantic_rules("src/llm_eval.js", llm_js, "javascript")) == {
        "sem-llm-output-code-exec"
    }


@pytest.mark.parametrize(
    ("file_path", "lang", "payload"),
    [
        (
            "src/Adversarial.java",
            "java",
            (
                "import javax.naming.InitialContext;\n"
                "import org.yaml.snakeyaml.Yaml;\n"
                "class Big {\n"
                + ("  String x = new Yaml(" + " " * 40 + ";\n") * 1024
                + "  // "
                + ("a" * 16384)
                + "\n}\n"
            ),
        ),
        (
            "app/adversarial.py",
            "python",
            (
                "import yaml, subprocess, joblib\n"
                + ("x = subprocess.run(" + " " * 40 + "\n") * 1024
                + "# "
                + ("b" * 16384)
                + "\n"
            ),
        ),
        (
            "src/adversarial.php",
            "php",
            (
                "<?php\n"
                + ("$a = stripos($x, 'a" + "b" * 105 + "');\n") * 400
                + "$u = unserialize("
                + " " * 16384
                + ";\n"
            ),
        ),
        (
            "src/adversarial.ts",
            "typescript",
            (
                'import { NodeVM } from "vm2";\n'
                + ("const f = new Function(" + " " * 40 + ";\n") * 1024
                + "// "
                + ("c" * 16384)
                + "\n"
            ),
        ),
    ],
)
def test_v34_rce_64kb_redos_latency_under_50ms(file_path: str, lang: str, payload: str) -> None:
    assert len(payload.encode("utf-8")) >= 64 * 1024
    # Verify both the deser_and_rce pack directly and full scan_semantic_rules stay < 50ms.
    clean_lines = payload.splitlines()
    best_pack_ms = min(_time_pack_ms(file_path, payload, clean_lines, lang) for _ in range(3))
    assert best_pack_ms < 50.0, f"{lang} 64KB pack scan took {best_pack_ms:.2f}ms (budget < 50ms)"

    best_full_ms = min(_time_scan_ms(file_path, payload, lang) for _ in range(3))
    assert best_full_ms < 50.0, f"{lang} 64KB full scan took {best_full_ms:.2f}ms (budget < 50ms)"


def _time_pack_ms(file_path: str, payload: str, lines: list[str], lang: str) -> float:
    t0 = time.perf_counter()
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()
    deser_and_rce._scan_deser_and_templates(file_path, payload, lines, lines, lang, out, seen)
    deser_and_rce._scan_mcp_and_llm(file_path, payload, lines, lines, lang, out, seen)
    return (time.perf_counter() - t0) * 1000.0


def _time_scan_ms(file_path: str, payload: str, lang: str) -> float:
    t0 = time.perf_counter()
    scan_semantic_rules(file_path, payload, lang)
    return (time.perf_counter() - t0) * 1000.0
