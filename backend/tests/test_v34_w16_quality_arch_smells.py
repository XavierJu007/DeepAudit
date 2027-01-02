"""Comprehensive unit, cross-language, deep-graph, and adversarial 64KB tests for architecture_smells."""

from __future__ import annotations

import sys
import time
from pathlib import Path
from typing import Any

from app.services.audit_engine.quality_pkg.architecture_smells import (
    _detect_architecture_smells,
    _find_sccs_iterative,
)
from app.services.audit_engine.quality_pkg.constants import _MAX_CYCLE_FINDINGS
from app.services.audit_engine.quality_pkg.models import _AnalysisState, _make_finding, _SourceFile

_REQUIRED_FINDING_KEYS = frozenset(
    {
        "rule_id",
        "issue_domain",
        "vulnerability_type",
        "category",
        "severity",
        "title",
        "title_zh",
        "file_path",
        "line_start",
        "line_end",
        "symbol_name",
        "summary",
        "domain_metrics",
        "remediation",
    }
)
_VALID_CATEGORIES = frozenset({"architecture", "error_handling"})
_VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low"})


def _src(
    rel_path: str,
    text: str,
    language: str = "unknown",
    imports: list[tuple[str, int, str]] | None = None,
) -> _SourceFile:
    return _SourceFile(
        rel_path=rel_path,
        language=language,
        text=text,
        lines=text.splitlines(),
        imports=imports or [],
    )


def _assert_valid_findings(findings: list[dict[str, Any]]) -> None:
    for f in findings:
        assert _REQUIRED_FINDING_KEYS.issubset(f.keys())
        assert f["issue_domain"] == "quality"
        assert f["category"] in _VALID_CATEGORIES
        assert f["severity"] in _VALID_SEVERITIES
        assert isinstance(f["title"], str) and f["title"]
        assert isinstance(f["title_zh"], str) and f["title_zh"]
        assert isinstance(f["line_start"], int) and f["line_start"] >= 1
        assert isinstance(f["line_end"], int) and f["line_end"] >= f["line_start"]


def test_empty_sources_and_dedup_existing_findings(tmp_path: Path) -> None:
    state = _AnalysisState()
    assert _detect_architecture_smells([], tmp_path, state) == 0
    assert state.findings == []

    pre = _make_finding(
        rule_id="qual-swallowed-exception",
        vulnerability_type="swallowed_exception",
        category="error_handling",
        severity="high",
        title="Existing",
        title_zh="已有",
        file_path="a.py",
        line_start=2,
        line_end=3,
        symbol_name=None,
        summary="existing",
        domain_metrics={"exception_type": "bare except"},
        remediation="fix",
    )
    state_dedup = _AnalysisState(findings=[pre])
    srcs = [_src("a.py", "try:\n    work()\nexcept:\n    pass\n", "python")]
    added = _detect_architecture_smells(srcs, tmp_path, state_dedup)
    # _scan_py reports line_start=3 (the `except:` line), distinct from line 2
    assert added == 1
    assert len(state_dedup.findings) == 2

    state_dup = _AnalysisState(findings=[{**pre, "line_start": 3}])
    assert _detect_architecture_smells(srcs, tmp_path, state_dup) == 0
    assert len(state_dup.findings) == 1
    _assert_valid_findings(state_dedup.findings)


def test_iterative_tarjan_deep_graph_exceeding_recursion_limit(tmp_path: Path) -> None:
    n_nodes = max(sys.getrecursionlimit() * 2 + 500, 2600)
    # Direct iterative Tarjan stress test: single large cycle of 2600 nodes
    big_adj = {f"m{i}.py": {f"m{(i + 1) % n_nodes}.py"} for i in range(n_nodes)}
    sccs = _find_sccs_iterative(big_adj)
    assert len(sccs) == 1
    assert len(sccs[0]) == n_nodes

    # End-to-end _detect_architecture_smells on a 2600-node deep chain ending in a 3-node cycle
    sources: list[_SourceFile] = []
    for i in range(n_nodes - 3):
        sources.append(_src(f"pkg/n{i}.py", "", "python", [(f"pkg.n{i + 1}", 1, "py_abs")]))
    tail_base = n_nodes - 3
    sources.extend(
        [
            _src(f"pkg/n{tail_base}.py", "", "python", [(f"pkg.n{tail_base + 1}", 1, "py_abs")]),
            _src(
                f"pkg/n{tail_base + 1}.py",
                "",
                "python",
                [(f"pkg.n{tail_base + 2}", 1, "py_abs")],
            ),
            _src(
                f"pkg/n{tail_base + 2}.py",
                "",
                "python",
                [(f"pkg.n{tail_base}", 1, "py_abs")],
            ),
        ]
    )
    state = _AnalysisState()
    t0 = time.perf_counter()
    added = _detect_architecture_smells(sources, tmp_path, state)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    cycles = [f for f in state.findings if f["vulnerability_type"] == "circular_dependency"]
    assert added == 1
    assert len(cycles) == 1
    assert cycles[0]["domain_metrics"]["cycle_length"] == 3
    assert elapsed_ms < 1000.0
    _assert_valid_findings(state.findings)


def test_shortest_cycle_cap_and_acyclic_negative_control(tmp_path: Path) -> None:
    # Overlapping SCC where shortest chord is length 2
    srcs = [
        _src("a.py", "import b\n", "python"),
        _src("b.py", "import a\nimport c\n", "python"),
        _src("c.py", "import a\n", "python"),
        _src("self_loop.py", "import self_loop\n", "python"),
    ]
    state = _AnalysisState()
    _detect_architecture_smells(srcs, tmp_path, state)
    cycles = [f for f in state.findings if f["vulnerability_type"] == "circular_dependency"]
    assert len(cycles) == 1
    assert cycles[0]["domain_metrics"]["cycle_path"] == ["a.py", "b.py", "a.py"]
    assert cycles[0]["domain_metrics"]["cycle_length"] == 2
    assert cycles[0]["severity"] == "medium"

    # Cap at _MAX_CYCLE_FINDINGS
    many_cycles: list[_SourceFile] = []
    for i in range(_MAX_CYCLE_FINDINGS + 5):
        many_cycles.append(_src(f"g{i}/x.py", "", "python", [(f"g{i}.y", 1, "py_abs")]))
        many_cycles.append(_src(f"g{i}/y.py", "", "python", [(f"g{i}.x", 1, "py_abs")]))
    st_cap = _AnalysisState()
    _detect_architecture_smells(many_cycles, tmp_path, st_cap)
    assert (
        len([f for f in st_cap.findings if f["vulnerability_type"] == "circular_dependency"])
        == _MAX_CYCLE_FINDINGS
    )

    # Disconnected + DAG + TYPE_CHECKING negative controls
    clean_srcs = [
        _src(
            "x.py",
            "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import y\nimport json\n",
            "python",
        ),
        _src("y.py", "import x\n", "python"),
        _src("z.py", "import x\n", "python"),
    ]
    st_clean = _AnalysisState()
    assert _detect_architecture_smells(clean_srcs, tmp_path, st_clean) == 0


def test_cross_language_import_cycles_py_ts_go_java_cs_rb_rs_php(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
    srcs = [
        # TS/JS cycle + import type negative control
        _src("web/a.ts", "import { b } from './b';\nexport { c } from '@/web/c';\n", "typescript"),
        _src("web/b.ts", "const a = require('./a');\n", "typescript"),
        _src("web/c.ts", "import type { A } from './a';\nexport const c = 1;\n", "typescript"),
        # Go grouped & direct imports cycle
        _src("go_a/a.go", 'package go_a\nimport (\n  _ "example.com/app/go_b"\n)\n', "go"),
        _src("go_b/b.go", 'package go_b\nimport "example.com/app/go_a"\n', "go"),
        # Java package + import
        _src("java/com/acme/A.java", "package com.acme;\nimport com.acme.B;\n", "java"),
        _src("java/com/acme/B.java", "package com.acme;\nimport com.acme.*;\n", "java"),
        # C# using + c_sharp alias + extension auto-detect
        _src("cs/Ns1/Alpha.cs", "namespace App.Ns1;\nusing App.Ns2;\n", "c_sharp"),
        _src("cs/Ns2/Beta.cs", "namespace App.Ns2;\nglobal using App.Ns1;\n", "unknown"),
        # Ruby require_relative & require
        _src("rb/svc/one.rb", "require_relative '../repo/two'\n", "ruby"),
        _src("rb/repo/two.rb", "require 'svc/one'\n", "ruby"),
        # Rust mod + use crate/self/super::super/super
        _src("crates/core/src/lib.rs", "pub mod alpha;\npub mod beta;\npub mod delta;\n", "rust"),
        _src("crates/core/src/alpha.rs", "use crate::beta::{Thing, Helper};\n", "rust"),
        _src("crates/core/src/beta.rs", "use self::sub::Leaf;\n", "rust"),
        _src("crates/core/src/beta/sub.rs", "use super::super::delta::RootRef;\n", "rust"),
        _src("crates/core/src/delta.rs", "use super::alpha::Other;\n", "rust"),
        # PHP namespace + braced use (mixed case) + require __DIR__
        _src("php/App/One.php", "<?php\nnamespace App;\nuse App\\Two\\{Foo, Bar as B};\n", "php"),
        _src(
            "php/App/Two/foo.php",
            "<?php\nnamespace App\\Two;\nrequire_once __DIR__ . '/../One.php';\n",
            "php",
        ),
    ]
    state = _AnalysisState()
    _detect_architecture_smells(srcs, tmp_path, state)
    cycles = [f for f in state.findings if f["vulnerability_type"] == "circular_dependency"]
    cycle_nodes = {n for c in cycles for n in c["domain_metrics"]["cycle_path"]}

    assert "web/a.ts" in cycle_nodes and "web/b.ts" in cycle_nodes
    assert "web/c.ts" not in cycle_nodes
    assert "go_a/a.go" in cycle_nodes and "go_b/b.go" in cycle_nodes
    assert "java/com/acme/A.java" in cycle_nodes and "java/com/acme/B.java" in cycle_nodes
    assert "cs/Ns1/Alpha.cs" in cycle_nodes and "cs/Ns2/Beta.cs" in cycle_nodes
    assert "rb/svc/one.rb" in cycle_nodes and "rb/repo/two.rb" in cycle_nodes
    assert {
        "crates/core/src/alpha.rs",
        "crates/core/src/beta.rs",
        "crates/core/src/beta/sub.rs",
        "crates/core/src/delta.rs",
    }.issubset(cycle_nodes)
    assert "php/App/One.php" in cycle_nodes and "php/App/Two/foo.php" in cycle_nodes
    _assert_valid_findings(state.findings)


def test_layer_inversion_positive_and_valid_top_down_negative_control(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text("module example.com/layered\n", encoding="utf-8")
    srcs = [
        _src("controllers/auth.py", "from services.auth_svc import login\n", "python"),
        _src("services/auth_svc.py", "from repositories.user_repo import get_user\n", "python"),
        _src("repositories/user_repo.py", "from models.user import User\n", "python"),
        # Positive violations:
        _src("models/user.py", "from controllers.auth import session_ctx\n", "python"),
        _src("repositories/bad_repo.ts", "import { router } from '../routes/api';\n", "typescript"),
        _src("routes/api.ts", "export const router = {};\n", "typescript"),
        _src("dao/item_dao.go", 'package dao\nimport "example.com/layered/handlers"\n', "go"),
        _src("handlers/item.go", "package handlers\n", "go"),
        _src("domain/acct.rb", "require_relative '../views/acct_view'\n", "ruby"),
        _src("views/acct_view.rb", "class AcctView; end\n", "ruby"),
        _src("services/pay_svc.py", "from api.checkout import pay\n", "python"),
        _src("api/checkout.py", "def pay(): pass\n", "python"),
    ]
    state = _AnalysisState()
    _detect_architecture_smells(srcs, tmp_path, state)
    invs = {
        f["file_path"]: f for f in state.findings if f["vulnerability_type"] == "layer_inversion"
    }
    assert set(invs) == {
        "models/user.py",
        "repositories/bad_repo.ts",
        "dao/item_dao.go",
        "domain/acct.rb",
        "services/pay_svc.py",
    }
    assert invs["models/user.py"]["severity"] == "high"
    assert invs["repositories/bad_repo.ts"]["severity"] == "high"
    assert invs["services/pay_svc.py"]["severity"] == "medium"
    assert "controllers/auth.py" not in invs
    assert "repositories/user_repo.py" not in invs
    _assert_valid_findings(state.findings)


def test_god_module_fan_out_fan_in_and_negative_controls(tmp_path: Path) -> None:
    # 1) hub_out has 15 unique internal imports -> god_module (medium); leaf_in has 20 callers -> god_module
    srcs: list[_SourceFile] = []
    out_imps = [(f"mods.m{i}", i + 1, "py_abs") for i in range(15)]
    srcs.append(_src("hub_out.py", "", "python", out_imps))
    for i in range(15):
        srcs.append(_src(f"mods/m{i}.py", "", "python"))

    srcs.append(_src("leaf_in.py", "", "python"))
    for i in range(20):
        srcs.append(_src(f"callers/c{i}.py", "", "python", [("leaf_in", 1, "py_abs")]))

    # 2) Negative controls:
    # - ok_out has 14 internal imports + 10 external stdlib imports -> NOT god_module
    ok_imps = [(f"mods.m{i}", i + 1, "py_abs") for i in range(14)] + [
        (f"ext_lib_{j}", 20 + j, "py_abs") for j in range(10)
    ]
    srcs.append(_src("ok_out.py", "", "python", ok_imps))
    # - pkg_user imports 16 symbols from bigpkg/__init__.py (non-file symbols -> 1 logical edge)
    srcs.append(_src("bigpkg/__init__.py", "", "python"))
    srcs.append(
        _src(
            "pkg_user.py",
            "from bigpkg import " + ", ".join(f"fn{i}" for i in range(16)) + "\n",
            "python",
        )
    )
    # - sub_dedup imports 14 submodules via `from pkg14 import m0` -> `pkg14/__init__.py` deduplicated
    srcs.append(_src("pkg14/__init__.py", "", "python"))
    for i in range(14):
        srcs.append(_src(f"pkg14/s{i}.py", "", "python"))
    sub_code = "\n".join(f"from pkg14 import s{i}" for i in range(14)) + "\n"
    srcs.append(_src("sub_dedup.py", sub_code, "python"))
    # - cs_user does wildcard `using HugeNs;` with 16 files in HugeNs -> 1 logical fan-out
    for i in range(16):
        srcs.append(_src(f"cs/Huge{i}.cs", f"namespace HugeNs;\nclass C{i} {{}}\n", "csharp"))
    srcs.append(_src("cs/Consumer.cs", "namespace Other;\nusing HugeNs;\n", "csharp"))

    state = _AnalysisState()
    _detect_architecture_smells(srcs, tmp_path, state)
    gods = {f["file_path"]: f for f in state.findings if f["vulnerability_type"] == "god_module"}
    assert set(gods) == {"hub_out.py", "leaf_in.py"}
    assert gods["hub_out.py"]["domain_metrics"]["fan_out"] == 15
    assert gods["leaf_in.py"]["domain_metrics"]["fan_in"] == 20
    # Verify pkg_sub dedup prevents 14 submodule imports + __init__.py from hitting fan_out=15
    assert "sub_dedup.py" not in gods
    _assert_valid_findings(state.findings)


def test_missing_http_timeout_python_js_go_positive_and_negative_controls(tmp_path: Path) -> None:
    py_bad = """
import requests, httpx, urllib.request
from urllib.request import urlopen

def run(url):
    requests.get(url)
    httpx.post(url, json={"a": 1})
    requests.put(url, timeout=None)
    urllib.request.urlopen(url)
    urlopen(url)
"""
    py_good = """
import requests, httpx
from urllib.request import urlopen

def safe(url, opts):
    requests.get(url, timeout=5)
    httpx.post(url, timeout=2.5)
    urlopen(url, None, 10)
    requests.get(url, **opts)
    # requests.get(url) in comment and "requests.post(url)" in string
    s = "requests.post(url)"
    return s
"""
    py_no_uo = """
def custom():
    urlopen("https://example.com")  # not urllib.request.urlopen
"""
    py_deferred_uo = """
def lazy(url):
    urlopen(url)
from urllib.request import urlopen
"""
    ts_bad = """
const emptyCfg = { method: "POST" };
async function bad(url, body) {
    await fetch(url);
    await fetch(url, { method: "GET" });
    await fetch(url, { timeout: undefined });
    await fetch(url, { headers: { timeout: 100 } });
    await axios.get(url);
    await axios.post(url, body, emptyCfg);
    await axios.get(url, { timeout: 0 });
    axios.create({ baseURL: "/api" });
}
"""
    ts_good = """
const goodCfg = { signal: AbortSignal.timeout(2000) };
async function good(url, body, opts) {
    await fetch(url, { signal: AbortSignal.timeout(3000) });
    await fetch(url, goodCfg);
    await fetch(url, { timeout: 0.5 });
    await axios.get(url, { timeout: 5000 });
    await axios.post(url, body, { ...opts });
    // fetch(url)
    return "axios.get(url)";
}
"""
    ts_defaults = """
axios.defaults.timeout = 5000;
export function req(url) { return axios.get(url); }
"""
    go_bad = """
package client
import "net/http"
func call(u string) {
    http.Get(u)
    _ = &http.Client{}
    c2 := &http.Client{Timeout: 0}
    var c3 = &http.Client{Transport: &http.Transport{IdleConnTimeout: 10}, Timeout: 0}
    _ = c2
    _ = c3
}
"""
    go_good = """
package client
import ("net/http"; "time")
func ok() {
    c1 := &http.Client{Timeout: 5 * time.Second}
    c2 := &http.Client{}
    c2.Timeout = 3 * time.Second
    _ = c1
    _ = c2
    // http.Get("https://ignored")
    _ = "http.Post(u)"
}
"""
    srcs = [
        _src("py_bad.py", py_bad, "python"),
        _src("py_good.py", py_good, "python"),
        _src("py_no_uo.py", py_no_uo, "python"),
        _src("py_deferred_uo.py", py_deferred_uo, "python"),
        _src("ts_bad.ts", ts_bad, "typescript"),
        _src("ts_good.ts", ts_good, "typescript"),
        _src("ts_defaults.ts", ts_defaults, "typescript"),
        _src("go_bad.go", go_bad, "go"),
        _src("go_good.go", go_good, "go"),
    ]
    state = _AnalysisState()
    _detect_architecture_smells(srcs, tmp_path, state)
    timeouts = [f for f in state.findings if f["vulnerability_type"] == "missing_http_timeout"]
    by_file: dict[str, list[dict[str, Any]]] = {}
    for f in timeouts:
        by_file.setdefault(str(f["file_path"]), []).append(f)

    assert len(by_file.get("py_bad.py", [])) == 5
    assert len(by_file.get("py_deferred_uo.py", [])) == 1
    assert "py_good.py" not in by_file
    assert "py_no_uo.py" not in by_file
    assert len(by_file.get("ts_bad.ts", [])) == 8
    assert "ts_good.ts" not in by_file
    assert "ts_defaults.ts" not in by_file
    assert len(by_file.get("go_bad.go", [])) == 4
    assert "go_good.go" not in by_file
    _assert_valid_findings(state.findings)


def test_swallowed_exception_multi_lang_positive_and_negative_controls(tmp_path: Path) -> None:
    srcs = [
        # Python
        _src(
            "sw_py.py",
            "try:\n    a()\nexcept:\n    pass\ntry:\n    b()\nexcept ValueError:\n    ...\n",
            "python",
        ),
        _src(
            "ok_py.py", "try:\n    a()\nexcept Exception as e:\n    log(e)\n    raise\n", "python"
        ),
        # JS / Java / C# / PHP
        _src("sw.js", "try { f(); } catch (e) {}\ntry { g(); } catch {}\n", "javascript"),
        _src("ok.js", "try { f(); } catch (e) { console.error(e); }\n", "javascript"),
        _src("Sw.java", "class Sw { void m() { try { f(); } catch (Exception e) {} } }", "java"),
        _src("Sw.cs", "class Sw { void M() { try { f(); } catch (Exception) {} } }", "csharp"),
        _src("sw.php", "<?php try { f(); } catch (\\Throwable $e) {}\n", "php"),
        # Ruby
        _src("sw.rb", "def f\n  work rescue => nil\n  work rescue nil\nend\n", "ruby"),
        _src(
            "sw_ml.rb",
            "begin\n  work\nrescue StandardError\n  nil\nend\n",
            "ruby",
        ),
        _src("ok.rb", "begin\n  work\nrescue => e\n  warn e\nend\n", "ruby"),
        # Go direct `_ = fn()` and multi-line `err := fn(); _ = err`
        _src(
            "sw.go",
            (
                "package main\nfunc run() {\n"
                '    _ = db.Exec("DELETE")\n'
                "    err := os.Remove(path)\n"
                "    _ = err\n"
                "}\n"
            ),
            "go",
        ),
        _src(
            "ok.go",
            (
                "package main\nfunc ok() error {\n"
                '    _ = fmt.Println("ok")\n'
                '    err := db.Exec("SELECT 1")\n'
                "    if err != nil {\n"
                "        return err\n"
                "    }\n"
                "    return nil\n"
                "}\n"
            ),
            "go",
        ),
    ]
    state = _AnalysisState()
    _detect_architecture_smells(srcs, tmp_path, state)
    swallows = [f for f in state.findings if f["vulnerability_type"] == "swallowed_exception"]
    by_file: dict[str, list[dict[str, Any]]] = {}
    for f in swallows:
        by_file.setdefault(str(f["file_path"]), []).append(f)

    assert [f["severity"] for f in by_file["sw_py.py"]] == ["high", "medium"]
    assert len(by_file["sw.js"]) == 2
    assert len(by_file["Sw.java"]) == 1
    assert len(by_file["Sw.cs"]) == 1
    assert len(by_file["sw.php"]) == 1
    assert len(by_file["sw.rb"]) == 2
    assert len(by_file["sw_ml.rb"]) == 1
    assert len(by_file["sw.go"]) == 2
    assert by_file["sw.go"][0]["domain_metrics"]["resource_api"] == "db.Exec"
    assert by_file["sw.go"][1]["domain_metrics"]["resource_api"] == "os.Remove"
    for clean_fp in ("ok_py.py", "ok.js", "ok.rb", "ok.go"):
        assert clean_fp not in by_file
    _assert_valid_findings(state.findings)


def test_64kb_adversarial_inputs_performance_and_no_false_positives(tmp_path: Path) -> None:
    # Warm up regex/engine path cleanly
    _detect_architecture_smells([_src("warm.py", "x = 1\n", "python")], tmp_path, _AnalysisState())

    # 1) 64KB unclosed block comment & nested parens in JS/TS (ReDoS guard)
    js_unclosed = "/* " * 16000 + "\nfetch(url)\n"  # ~48-64KB padded to >=64KB
    js_unclosed = js_unclosed.ljust(65536, "a")
    js_nested = ("fetch(" + "(" * 120 + "a" + ")" * 120 + ", { timeout: 1000 });\n") * 250
    # 2) 64KB Go `err := db.Exec(...)` without `_ = err` + long comments
    go_adv = ('err := db.Exec("SELECT 1")\nif err != nil { return }\n') * 1300
    # 3) 64KB decoy strings/comments containing catch/rescue/requests.get
    py_comment_64k = ('# except: pass\n_ = "requests.get(url)"\n') * 1700
    rb_comment_64k = ('# rescue => nil\ns = "rescue nil"\n') * 2000

    cases: list[tuple[str, str, str, int, int]] = [
        ("adv_unclosed.js", js_unclosed, "javascript", 65536, 0),
        ("adv_nested.ts", js_nested, "typescript", 65536, 0),
        ("adv_go.go", go_adv, "go", 65536, 0),
        ("adv_py.py", py_comment_64k, "python", 65536, 0),
        ("adv_rb.rb", rb_comment_64k, "ruby", 65536, 0),
        ("go_spaces_64k.go", "package p\n" + " " * 65536, "go", 65536, 0),
        ("go_ident_64k.go", "package p\n" + "a" * 65536, "go", 65536, 0),
        ("rs_pub_nl_64k.rs", "pub(\n" * 13108, "rust", 65536, 0),
        ("js_unclosed_cfg.ts", "fetch(u);\n" + "a" * 65536, "typescript", 65536, 1),
        (
            "js_nested_cfg.ts",
            "fetch(u);\n" + "a={" * 16400 + "1" + "}" * 16400,
            "typescript",
            65536,
            1,
        ),
        ("js_nested_fetch.ts", "fetch(u,{" * 6000 + "a:1" + "})" * 6000, "typescript", 65536, 1),
        (
            "go_nested_client.go",
            "package p\nvar x = " + "&http.Client{T:" * 4100 + "nil" + "}" * 4100,
            "go",
            65536,
            1,
        ),
        ("dense_catch.js", "try{}catch{}\n" * 5500, "javascript", 65536, 5500),
        ("dense_fetch.ts", "fetch(u)\n" * 7300, "typescript", 65536, 7300),
        ("dense_ruby.rb", "x rescue nil\n" * 5100, "ruby", 65536, 5100),
        (
            "dense_go.go",
            "package p\nfunc f() {\n" + "http.Get(u)\n" * 5500 + "}\n",
            "go",
            65536,
            5500,
        ),
        ("dense_rust.rs", "use crate::b;\n" * 4700, "rust", 65536, 0),
        ("dense_js_imp.ts", "import './a';\n" * 4700, "typescript", 65536, 0),
        ("dense_php_use.php", "<?php\n" + "use A\\B\\C;\n" * 6000, "php", 65536, 0),
        ("py_deep_attr_2k.py", "import requests\nx = a" + ".b" * 2000 + "()\n", "python", 4000, 0),
        (
            "py_deep_except.py",
            "try:\n  work()\nexcept " + "a" + ".b" * 2000 + ":\n  pass\n",
            "python",
            4000,
            1,
        ),
    ]
    for fp, content, lang, min_bytes, expected in cases:
        assert len(content.encode("utf-8")) >= min_bytes
        st = _AnalysisState()
        t0 = time.perf_counter()
        added = _detect_architecture_smells([_src(fp, content, lang)], tmp_path, st)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert added == expected, f"{fp}: expected {expected}, got {added}"
        assert elapsed_ms < 50.0, f"{fp} took {elapsed_ms:.2f}ms (>= 50ms)"
