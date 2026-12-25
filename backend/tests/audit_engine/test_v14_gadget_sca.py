"""Wave 14B tests: Deterministic gadget-chain reachability SCA."""

from __future__ import annotations

import json
import os
from pathlib import Path

from app.services.audit_engine.blackboard.models import SastSignal
from app.services.audit_engine.call_chain_engine import CallSupergraph
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.reachable_sca import (
    _MAX_MANIFEST_BYTES,
    analyze_gadget_reachability,
)


def _write(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _assert_no_host_path(obj: object, root: Path) -> None:
    blob = json.dumps(obj, ensure_ascii=False)
    for prefix in (str(root), str(root.resolve(strict=False))):
        assert prefix not in blob, f"Host path leaked: {prefix}"


def test_java_maven_submodules_gradle_and_all_java_gadgets(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "pom.xml",
        """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <groupId>com.acme</groupId>
  <artifactId>root-app</artifactId>
  <version>1.0.0</version>
  <properties>
    <cc.version>3.2.1</cc.version>
    <fastjson.version>1.2.68</fastjson.version>
  </properties>
  <modules>
    <module>service-a</module>
  </modules>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.apache.commons</groupId>
        <artifactId>commons-collections4</artifactId>
        <version>4.0</version>
      </dependency>
      <dependency>
        <groupId>commons-beanutils</groupId>
        <artifactId>commons-beanutils</artifactId>
        <version>1.9.2</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>commons-collections</groupId>
      <artifactId>commons-collections</artifactId>
      <version>${cc.version}</version>
      <exclusions>
        <exclusion>
          <groupId>org.apache.groovy</groupId>
          <artifactId>groovy</artifactId>
        </exclusion>
      </exclusions>
    </dependency>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>2.9.8</version>
    </dependency>
    <dependency>
      <groupId>org.yaml</groupId>
      <artifactId>snakeyaml</artifactId>
      <version>1.30</version>
    </dependency>
    <dependency>
      <groupId>org.springframework</groupId>
      <artifactId>spring-expression</artifactId>
      <version>5.3.18</version>
    </dependency>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
    <dependency>
      <groupId>org.apache.shiro</groupId>
      <artifactId>shiro-core</artifactId>
      <version>1.2.4</version>
    </dependency>
    <dependency>
      <groupId>org.apache.shiro</groupId>
      <artifactId>shiro-web</artifactId>
      <version>1.2.4</version>
    </dependency>
    <dependency>
      <groupId>org.codehaus.groovy</groupId>
      <artifactId>groovy</artifactId>
      <version>2.4.21</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
</project>
""",
    )
    _write(
        tmp_path,
        "service-a/pom.xml",
        """<project>
  <modelVersion>4.0.0</modelVersion>
  <artifactId>service-a</artifactId>
  <dependencies>
    <dependency>
      <groupId>com.alibaba</groupId>
      <artifactId>fastjson</artifactId>
      <version>${fastjson.version}</version>
    </dependency>
  </dependencies>
</project>
""",
    )
    _write(
        tmp_path,
        "gradle.lockfile",
        "\n".join(
            [
                "# Gradle lockfile comment",
                "org.codehaus.groovy:groovy:3.0.9=compileClasspath,runtimeClasspath",
                "empty=testRuntimeClasspath",
            ]
        ),
    )
    _write(
        tmp_path,
        "service-a/src/main/java/com/acme/Demo.java",
        "\n".join(
            [
                "package com.acme;",
                "import java.io.ObjectInputStream;",
                "import java.io.InputStream;",
                "import com.alibaba.fastjson.JSON;",
                "import com.fasterxml.jackson.databind.ObjectMapper;",
                "import org.apache.logging.log4j.LogManager;",
                "import org.apache.logging.log4j.Logger;",
                "import org.apache.shiro.web.mgt.CookieRememberMeManager;",
                "import org.springframework.expression.spel.standard.SpelExpressionParser;",
                "public class Demo {",
                "    private static final Logger logger = LogManager.getLogger(Demo.class);",
                "    public Object read(InputStream in) throws Exception {",
                "        return new ObjectInputStream(in).readObject();",
                "    }",
                "    public Object parseJson(String raw) { return JSON.parseObject(raw); }",
                "    public void setupJackson(ObjectMapper mapper) { mapper.enableDefaultTyping(); }",
                "    public Object eval(String expr) { return new SpelExpressionParser().parseExpression(expr).getValue(); }",
                "    public void log(String s) { logger.error(s); }",
                "    public CookieRememberMeManager mgr() { return new CookieRememberMeManager(); }",
                "}",
            ]
        ),
    )
    # Negative controls: SafeConstructor SnakeYAML must NOT flag snakeyaml as reachable.
    _write(
        tmp_path,
        "service-a/src/main/java/com/acme/SafeYaml.java",
        "\n".join(
            [
                "package com.acme;",
                "import org.yaml.snakeyaml.Yaml;",
                "import org.yaml.snakeyaml.constructor.SafeConstructor;",
                "public class SafeYaml {",
                "    public Object parse(String raw) {",
                "        Yaml yaml = new Yaml(new SafeConstructor());",
                "        return yaml.load(raw);",
                "    }",
                "}",
            ]
        ),
    )

    report = analyze_gadget_reachability(tmp_path)
    _assert_no_host_path(report, tmp_path)

    # Verify dependency parsing: parent property resolution, exclusions ignored, test scope skipped,
    # gradle.lockfile picked up groovy (transitive).
    dep_coords = {
        (d["name"], d["version"], d["manifest_path"], d["is_transitive"])
        for d in report["dependencies_scanned"]
    }
    assert ("commons-collections:commons-collections", "3.2.1", "pom.xml", False) in dep_coords
    assert ("com.alibaba:fastjson", "1.2.68", "service-a/pom.xml", False) in dep_coords
    assert ("org.apache.commons:commons-collections4", "4.0", "pom.xml", True) in dep_coords
    assert ("org.codehaus.groovy:groovy", "3.0.9", "gradle.lockfile", True) in dep_coords
    assert all(
        d["manifest_path"] != "pom.xml" or d["name"] != "org.apache.groovy:groovy"
        for d in report["dependencies_scanned"]
    )
    assert all(
        d["manifest_path"] != "pom.xml" or d["name"] != "org.codehaus.groovy:groovy"
        for d in report["dependencies_scanned"]
    )

    by_id = {g["gadget_id"]: g for g in report["gadgets"]}
    assert (
        by_id["maven:commons-collections:commons-collections"]["classification"]
        == "gadget_chain_reachable"
    )
    assert (
        by_id["maven:org.apache.commons:commons-collections4"]["classification"]
        == "gadget_chain_reachable"
    )
    assert (
        by_id["maven:commons-beanutils:commons-beanutils"]["classification"]
        == "gadget_chain_reachable"
    )
    assert by_id["maven:com.alibaba:fastjson"]["classification"] == "gadget_chain_reachable"
    assert (
        by_id["maven:com.fasterxml.jackson.core:jackson-databind"]["classification"]
        == "gadget_chain_reachable"
    )
    assert (
        by_id["maven:org.springframework:spring-expression"]["classification"]
        == "gadget_chain_reachable"
    )
    assert (
        by_id["maven:org.apache.logging.log4j:log4j-core"]["classification"]
        == "gadget_chain_reachable"
    )
    assert by_id["maven:org.apache.shiro:shiro-core"]["classification"] == "gadget_chain_reachable"
    assert by_id["maven:org.apache.shiro:shiro-web"]["classification"] == "gadget_chain_reachable"
    # SafeConstructor snakeyaml & unused groovy -> unused_transitive_dep
    assert by_id["maven:org.yaml:snakeyaml"]["classification"] == "unused_transitive_dep"
    assert by_id["maven:org.codehaus.groovy:groovy"]["classification"] == "unused_transitive_dep"
    assert report["summary"]["sink_without_known_gadget"] == 0
    assert report["summary"]["ecosystems"] == ["maven"]


def test_python_lockfiles_stdlib_pickle_and_safe_loader_controls(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "requirements-prod.txt",
        "\n".join(
            [
                "# production deps",
                "-r base.txt",
                "PyYAML==5.3.1 ; python_version >= '3.8'",
                "Jinja2>=3.0.0",
            ]
        ),
    )
    _write(
        tmp_path,
        "poetry.lock",
        "\n".join(
            [
                "[[package]]",
                'name = "jsonpickle"',
                'version = "2.2.0"',
            ]
        ),
    )
    _write(
        tmp_path,
        "uv.lock",
        "\n".join(
            [
                "[[package]]",
                'name = "my-app"',
                'version = "0.1.0"',
                'source = { virtual = "." }',
                "",
                "[[package]]",
                'name = "unused-pkg"',
                'version = "1.0.0"',
            ]
        ),
    )
    _write(
        tmp_path,
        "app/handlers.py",
        "\n".join(
            [
                "import pickle",
                "import yaml as yml",
                "from jinja2 import Template",
                "",
                "def load_blob(raw: bytes):",
                "    return pickle.loads(raw)",
                "",
                "def load_unsafe(raw: str):",
                "    return yml.load(raw)",
                "",
                "def load_safe_inline(raw: str):",
                "    return yml.load(raw, Loader=yml.SafeLoader)",
                "",
                "def load_safe_multiline(raw: str):",
                "    return yml.load(",
                "        raw,",
                "        Loader=yml.CSafeLoader,",
                "    )",
                "",
                "def render(name: str):",
                "    return Template(name).render()",
            ]
        ),
    )
    # Test file using jsonpickle MUST NOT mark jsonpickle reachable.
    _write(
        tmp_path,
        "tests/test_jp.py",
        "import jsonpickle\njsonpickle.decode('{}')\n",
    )

    report = analyze_gadget_reachability(tmp_path)
    _assert_no_host_path(report, tmp_path)

    dep_names = {d["name"] for d in report["dependencies_scanned"]}
    assert {"pyyaml", "jinja2", "jsonpickle", "unused-pkg"} <= dep_names
    assert "my-app" not in dep_names  # virtual uv.lock project skipped

    by_id = {g["gadget_id"]: g for g in report["gadgets"]}
    assert by_id["pypi:pickle"]["classification"] == "gadget_chain_reachable"
    assert by_id["pypi:pickle"]["is_stdlib"] is True
    assert by_id["pypi:pyyaml"]["classification"] == "gadget_chain_reachable"
    # Only the unsafe call on line 9 should appear; SafeLoader lines 12 & 15 excluded.
    assert by_id["pypi:pyyaml"]["sink_evidence"] == ["app/handlers.py:9"]
    assert by_id["pypi:jinja2"]["classification"] == "gadget_chain_reachable"
    assert by_id["pypi:jsonpickle"]["classification"] == "unused_transitive_dep"
    assert report["summary"]["ecosystems"] == ["pypi"]


def test_node_lockfiles_package_lock_pnpm_yarn_and_negative_controls(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "package.json",
        json.dumps(
            {
                "name": "web",
                "dependencies": {"vm2": "3.9.10"},
                "devDependencies": {"eslint": "8.0.0"},
            }
        ),
    )
    _write(
        tmp_path,
        "package-lock.json",
        json.dumps(
            {
                "name": "web",
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"vm2": "3.9.10"}},
                    "node_modules/vm2": {"version": "3.9.10"},
                    "node_modules/wrapper/node_modules/lodash": {"version": "4.17.15"},
                },
            }
        ),
    )
    _write(
        tmp_path,
        "pnpm-lock.yaml",
        "\n".join(
            [
                "lockfileVersion: '9.0'",
                "packages:",
                "  'node-serialize@0.0.4':",
                "    resolution: {integrity: sha512-abc}",
                "  /@scope/helper@1.2.3(react@18.2.0):",
                "    resolution: {integrity: sha512-def}",
                "  /legacy-pkg/2.1.0_peer@1.0.0:",
                "    resolution: {integrity: sha512-ghi}",
                "snapshots:",
                "  'node-serialize@0.0.4': {}",
            ]
        ),
    )
    _write(
        tmp_path,
        "yarn.lock",
        "\n".join(
            [
                "# yarn lockfile v1",
                "__metadata:",
                "  version: 6",
                '"@acme/ui@npm:^1.0.0":',
                "  version: 1.4.2",
                "lodash@^4.17.15, lodash@^4.17.20:",
                '  version "4.17.20"',
            ]
        ),
    )
    _write(
        tmp_path,
        "src/runner.ts",
        "\n".join(
            [
                "import { NodeVM } from 'vm2';",
                "export function run(code: string) {",
                "  const vm = new NodeVM();",
                "  return vm.run(code);",
                "}",
                "export function mapSafe(m: Map<string, string>) {",
                "  m.set('k', 'v');",
                "}",
            ]
        ),
    )

    report = analyze_gadget_reachability(tmp_path)
    _assert_no_host_path(report, tmp_path)

    deps = {
        (d["name"], d["version"], d["manifest_path"], d["is_transitive"])
        for d in report["dependencies_scanned"]
    }
    assert ("vm2", "3.9.10", "package.json", False) in deps
    assert ("vm2", "3.9.10", "package-lock.json", False) in deps
    assert ("lodash", "4.17.15", "package-lock.json", True) in deps
    assert ("node-serialize", "0.0.4", "pnpm-lock.yaml", True) in deps
    assert ("@scope/helper", "1.2.3", "pnpm-lock.yaml", True) in deps
    assert ("legacy-pkg", "2.1.0", "pnpm-lock.yaml", True) in deps
    assert ("@acme/ui", "1.4.2", "yarn.lock", True) in deps
    assert ("lodash", "4.17.20", "yarn.lock", True) in deps

    by_id = {g["gadget_id"]: g for g in report["gadgets"]}
    assert by_id["npm:vm2"]["classification"] == "gadget_chain_reachable"
    # Map.set() MUST NOT trigger lodash prototype pollution!
    assert by_id["npm:lodash"]["classification"] == "unused_transitive_dep"
    assert by_id["npm:node-serialize"]["classification"] == "unused_transitive_dep"


def test_go_mod_go_sum_stdlib_and_html_template_negative_control(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "go.mod",
        "\n".join(
            [
                "module example.com/app",
                "go 1.22",
                "require (",
                "    gopkg.in/yaml.v3 v3.0.1",
                "    gopkg.in/yaml.v2 v2.4.0 // indirect",
                ")",
            ]
        ),
    )
    _write(
        tmp_path,
        "go.sum",
        "\n".join(
            [
                "gopkg.in/yaml.v3 v3.0.1 h1:abc=",
                "gopkg.in/yaml.v3 v3.0.1/go.mod h1:def=",
            ]
        ),
    )
    _write(
        tmp_path,
        "cmd/main.go",
        "\n".join(
            [
                "package main",
                "import (",
                '    "os/exec"',
                '    tmpl "text/template"',
                '    "gopkg.in/yaml.v3"',
                ")",
                "func run(data []byte, out any, s string) error {",
                "    _ = exec.Command(s)",
                '    _ = tmpl.New("t")',
                "    return yaml.Unmarshal(data, out)",
                "}",
            ]
        ),
    )
    # html/template MUST NOT trigger text/template finding.
    _write(
        tmp_path,
        "cmd/safe.go",
        "\n".join(
            [
                "package main",
                'import "html/template"',
                'func safe() any { return template.New("ok") }',
            ]
        ),
    )

    report = analyze_gadget_reachability(tmp_path)
    _assert_no_host_path(report, tmp_path)

    by_id = {g["gadget_id"]: g for g in report["gadgets"]}
    assert by_id["go:text/template"]["classification"] == "gadget_chain_reachable"
    assert by_id["go:text/template"]["sink_evidence"] == ["cmd/main.go:9"]
    assert by_id["go:os/exec"]["classification"] == "gadget_chain_reachable"
    assert by_id["go:gopkg.in/yaml.v3"]["classification"] == "gadget_chain_reachable"
    assert by_id["go:gopkg.in/yaml.v3"]["is_transitive"] is False
    # v2 is only indirect and never imported -> unused_transitive_dep (NOT conflated with v3!).
    assert by_id["go:gopkg.in/yaml.v2"]["classification"] == "unused_transitive_dep"
    assert by_id["go:gopkg.in/yaml.v2"]["is_transitive"] is True
    assert report["summary"]["ecosystems"] == ["go"]


def test_sink_without_known_gadget_and_plain_jackson_negative_control(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/Legacy.java",
        "\n".join(
            [
                "import java.io.ObjectInputStream;",
                "import java.io.InputStream;",
                "import javax.naming.InitialContext;",
                "import com.fasterxml.jackson.databind.ObjectMapper;",
                "public class Legacy {",
                "    public Object read(InputStream in) throws Exception {",
                "        return new ObjectInputStream(in).readObject();",
                "    }",
                "    public Object lookup(String url) throws Exception {",
                "        return new InitialContext().lookup(url);",
                "    }",
                "    public Object plainJackson(String s, ObjectMapper m) throws Exception {",
                "        return m.readValue(s, Object.class);",
                "    }",
                '    public void normalLog(Logger logger) { logger.info("hi"); }',
                "}",
            ]
        ),
    )
    _write(
        tmp_path,
        "web/api.js",
        "const data = JSON.parse(raw);\nconsole.log(data);\n",
    )
    _write(
        tmp_path,
        "pkg/cfg.go",
        'package pkg\nimport "gopkg.in/yaml.v3"\nfunc load(b []byte, out any) { _ = yaml.Unmarshal(b, out) }\n',
    )

    report = analyze_gadget_reachability(tmp_path)
    _assert_no_host_path(report, tmp_path)

    families = {g["sink_family"]: g for g in report["gadgets"]}
    assert set(families) == {"java_deserialization", "log4j_jndi", "go_yaml"}
    for g in families.values():
        assert g["classification"] == "sink_without_known_gadget"
    assert report["summary"]["gadget_chain_reachable"] == 0
    assert report["summary"]["unused_transitive_dep"] == 0
    assert report["summary"]["sink_without_known_gadget"] == 3


def test_call_supergraph_and_sast_signals_integration(tmp_path: Path) -> None:
    _write(tmp_path, "requirements.txt", "pyyaml==5.3.1\n")
    _write(
        tmp_path,
        "app/routes.py",
        "\n".join(
            [
                "from fastapi import APIRouter",
                "from app.loader import parse_cfg",
                "router = APIRouter()",
                "",
                "@router.post('/api/cfg')",
                "def upload(raw: str):",
                "    return parse_cfg(raw)",
            ]
        ),
    )
    _write(
        tmp_path,
        "app/loader.py",
        "\n".join(
            [
                "import yaml",
                "",
                "def parse_cfg(raw: str):",
                "    return yaml.load(raw)",
            ]
        ),
    )
    _write(
        tmp_path,
        "app/dead.py",
        "\n".join(
            [
                "import jsonpickle",
                "",
                "def dead_helper(raw: str):",
                "    return jsonpickle.decode(raw)",
            ]
        ),
    )

    signals = [
        SastSignal(
            signal_id="sig-1",
            tool_name="semgrep",
            rule_id="python.lang.security.deserialization.avoid-pyyaml-load",
            cwe_id="CWE-502",
            severity="ERROR",
            file_path=str(tmp_path / "app" / "loader.py"),
            line_start=4,
            line_end=4,
            message="Avoid yaml.load without SafeLoader",
            snippet="yaml.load(raw)",
            cluster_key="pyyaml",
        ),
        {
            "signal_id": "sig-2",
            "rule_id": "custom.node-serialize",
            "file_path": "web/legacy.js",
            "line_start": 12,
            "message": "Detected node-serialize unserialize sink",
            "snippet": "serialize.unserialize(payload)",
        },
        # Traversal path MUST be dropped.
        {
            "signal_id": "sig-evil",
            "rule_id": "custom.pickle",
            "file_path": "../../etc/passwd",
            "line_start": 1,
            "message": "pickle.loads(x)",
        },
    ]

    with CodeIndex(tmp_path) as index:
        index.build()
        supergraph = CallSupergraph.from_code_index(index)
        report = analyze_gadget_reachability(
            tmp_path, call_supergraph=supergraph, sast_signals=signals
        )

    _assert_no_host_path(report, tmp_path)
    by_id = {g["gadget_id"]: g for g in report["gadgets"]}
    assert by_id["pypi:pyyaml"]["classification"] == "gadget_chain_reachable"
    assert by_id["pypi:pyyaml"]["entrypoint_reachable"] is True
    assert by_id["pypi:pyyaml"]["signal_ids"] == ["sig-1"]
    assert by_id["pypi:sink:jsonpickle"]["classification"] == "sink_without_known_gadget"
    assert by_id["pypi:sink:jsonpickle"]["entrypoint_reachable"] is False
    assert by_id["npm:sink:node_serialize"]["classification"] == "sink_without_known_gadget"
    assert by_id["npm:sink:node_serialize"]["signal_ids"] == ["sig-2"]
    assert "pypi:pickle" not in by_id

    # Determinism check.
    with CodeIndex(tmp_path) as index:
        index.build()
        supergraph = CallSupergraph.from_code_index(index)
        report2 = analyze_gadget_reachability(
            tmp_path, call_supergraph=supergraph, sast_signals=signals
        )
    assert report == report2


def test_security_bounds_symlinks_xxe_dtd_and_oversized_manifest(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_pom = _write(
        outside,
        "pom.xml",
        "<project><dependencies><dependency><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId><version>1.2.47</version></dependency></dependencies></project>",
    )
    outside_dir = outside / "sub"
    outside_dir.mkdir()
    _write(outside_dir, "requirements.txt", "pyyaml==5.3.1\n")

    os.symlink(outside_pom, repo / "pom.xml")
    os.symlink(outside_dir, repo / "linked_sub")

    # XML DTD / entity expansion bomb MUST be rejected safely.
    _write(
        repo,
        "sub/pom.xml",
        """<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY lol "lol">
  <!ENTITY lol2 "&lol;&lol;&lol;">
]>
<project><dependencies><dependency><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId><version>&lol2;</version></dependency></dependencies></project>
""",
    )

    # Oversized manifest exceeding _MAX_MANIFEST_BYTES MUST be skipped.
    big_lock = repo / "package-lock.json"
    big_lock.write_text(" " * (_MAX_MANIFEST_BYTES + 16), encoding="utf-8")

    # Valid manifest still parsed.
    _write(repo, "requirements.txt", "jsonpickle==3.0.0\n")

    report = analyze_gadget_reachability(repo)
    _assert_no_host_path(report, repo)
    assert [d["name"] for d in report["dependencies_scanned"]] == ["jsonpickle"]
    assert [g["gadget_id"] for g in report["gadgets"]] == ["pypi:jsonpickle"]
    assert report["summary"]["unused_transitive_dep"] == 1
