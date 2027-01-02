"""Tests for multi-language deterministic code quality analyzer."""

from __future__ import annotations

import os
from pathlib import Path

from app.services.audit_engine.quality_analyzer import analyze_code_quality

_REQUIRED_FINDING_KEYS = {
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
_VALID_CATEGORIES = {
    "complexity",
    "structure",
    "duplication",
    "error_handling",
    "resource_leak",
    "architecture",
    "dead_code",
}
_VALID_SEVERITIES = {"critical", "high", "medium", "low"}


def _assert_canonical_schema(result: dict) -> None:
    assert set(result.keys()) == {"hotspots", "metrics_summary", "findings"}
    summary = result["metrics_summary"]
    assert set(summary.keys()) == {
        "files_scanned",
        "total_findings",
        "by_category",
        "by_severity",
        "max_cyclomatic_complexity",
        "max_cognitive_complexity",
        "clone_cluster_count",
        "circular_dependency_count",
        "architecture_smell_count",
    }
    findings = result["findings"]
    assert summary["total_findings"] == len(findings)
    scores = list(result["hotspots"].values())
    assert scores == sorted(scores, reverse=True)
    for path, score in result["hotspots"].items():
        assert "\\" not in path
        assert 0.0 <= score <= 100.0
    for f in findings:
        assert _REQUIRED_FINDING_KEYS.issubset(f.keys())
        assert f["issue_domain"] == "quality"
        assert f["category"] in _VALID_CATEGORIES
        assert f["severity"] in _VALID_SEVERITIES
        assert f["line_start"] >= 1
        assert f["line_end"] >= f["line_start"]
        assert "\\" not in f["file_path"]
        assert isinstance(f["domain_metrics"], dict)


def _by_type(result: dict, vuln_type: str) -> list[dict]:
    return [f for f in result["findings"] if f["vulnerability_type"] == vuln_type]


def test_empty_and_missing_root(tmp_path: Path) -> None:
    res = analyze_code_quality(tmp_path / "does_not_exist")
    _assert_canonical_schema(res)
    assert res["metrics_summary"]["files_scanned"] == 0
    assert res["findings"] == []


def test_clean_negative_controls_produce_zero_findings(tmp_path: Path) -> None:
    (tmp_path / "clean.py").write_text(
        """
import logging
import sqlite3
import threading

logger = logging.getLogger(__name__)


def classify(x, y, z):
    if x > 0:
        return "pos"
    elif x == 0:
        return "zero"
    elif y > 0:
        return "y"
    elif y == 0:
        return "y0"
    elif z > 0:
        return "z"
    elif z == 0:
        return "z0"
    return "neg"


def safe_resources(path: str, lock: threading.Lock) -> str:
    with open(path, encoding="utf-8") as fh:
        data = fh.read()
    conn = sqlite3.connect(":memory:")
    conn.close()
    with lock:
        data = data.strip()
    lock.acquire()
    try:
        return data
    finally:
        lock.release()


def logged_exception() -> int:
    try:
        return int("bad")
    except ValueError as exc:
        logger.warning("invalid number: %s", exc)
        return 0


def reraised_exception() -> None:
    try:
        1 / 0
    except ZeroDivisionError:
        raise


class SixParams:
    def method(self, a, b, c, d, e, f):
        return (a, b, c, d, e, f)
""",
        encoding="utf-8",
    )
    (tmp_path / "Clean.java").write_text(
        """
import java.io.*;

class Clean {
    void readFile(String p) throws IOException {
        try (InputStream in = new FileInputStream(p)) {
            in.read();
        } catch (IOException e) {
            throw e;
        }
    }

    void manualClose(String p) throws IOException {
        InputStream in = new FileInputStream(p);
        try {
            in.read();
        } finally {
            in.close();
        }
    }
}
""",
        encoding="utf-8",
    )
    (tmp_path / "clean.go").write_text(
        """
package sample

import (
    "database/sql"
    "fmt"
    "net/http"
    "os"
    "time"
)

func ok(db *sql.DB, url string, path string) error {
    f, err := os.Open(path)
    if err != nil {
        return err
    }
    defer f.Close()

    client := &http.Client{Timeout: 5 * time.Second}
    resp, err := client.Get(url)
    if err != nil {
        return err
    }
    defer resp.Body.Close()

    rows, err := db.Query("SELECT 1")
    if err != nil {
        return err
    }
    defer rows.Close()

    _ = fmt.Println("ok")
    return nil
}
""",
        encoding="utf-8",
    )
    (tmp_path / "clean.ts").write_text(
        """
import type { Foo } from "./peer";

export function run(x: number): number {
    try {
        if (x > 0) {
            return x;
        }
    } catch (err) {
        console.error(err);
    }
    return helper(x);
    function helper(n: number): number {
        return n + 1;
    }
}
""",
        encoding="utf-8",
    )
    (tmp_path / "peer.ts").write_text(
        """
import type { run } from "./clean";
export interface Foo { id: string; }
""",
        encoding="utf-8",
    )

    res = analyze_code_quality(tmp_path)
    _assert_canonical_schema(res)
    assert res["metrics_summary"]["files_scanned"] == 5
    assert res["findings"] == [], f"Unexpected findings: {res['findings']}"
    assert res["metrics_summary"]["max_cyclomatic_complexity"] >= 7


def test_python_complexity_structure_errors_resources_dead_code(tmp_path: Path) -> None:
    body_85 = "\n".join(f"    v{i} = {i}" for i in range(85))
    god_methods = "\n".join(f"    def m{i}(self):\n        return {i}" for i in range(16))
    (tmp_path / "bad.py").write_text(
        f"""
import sqlite3
import socket
import threading

def complex_fn(a, b, c, d, e, f, g):
    total = 0
    if a:
        if b:
            for i in range(c):
                if d and e:
                    while f:
                        if g or a:
                            total += i
                        f -= 1
                elif b and c:
                    total += 1
        elif c:
            total += 2
    if a and b:
        total += 3
    if c or d:
        total += 4
    if e:
        total += 5
    if f:
        total += 6
    if g:
        return total
        total += 99
    return total

def oversized():
{body_85}
    return v0

class GodService:
{god_methods}

def bad_handlers():
    try:
        do_a()
    except:
        pass
    try:
        do_b()
    except Exception:
        ...

def leaks():
    fh = open("data.txt")
    data = fh.read()
    conn = sqlite3.connect("app.db")
    sock = socket.socket()
    threading.Lock().acquire()
    return data
""",
        encoding="utf-8",
    )

    res = analyze_code_quality(tmp_path)
    _assert_canonical_schema(res)

    cyc = _by_type(res, "high_cyclomatic_complexity")
    assert cyc and cyc[0]["domain_metrics"]["cyclomatic_complexity"] >= 12
    assert res["metrics_summary"]["max_cyclomatic_complexity"] == cyc[0]["domain_metrics"]["cyclomatic_complexity"]

    cog = _by_type(res, "high_cognitive_complexity")
    assert cog and cog[0]["domain_metrics"]["cognitive_complexity"] >= 15

    assert _by_type(res, "deep_nesting")[0]["domain_metrics"]["nesting_depth"] >= 5
    assert _by_type(res, "long_parameter_list")[0]["domain_metrics"]["param_count"] == 7
    assert _by_type(res, "oversized_function")[0]["domain_metrics"]["loc"] > 80
    assert _by_type(res, "god_class")[0]["domain_metrics"]["method_count"] == 16

    swallowed = _by_type(res, "swallowed_exception")
    assert len(swallowed) == 2
    assert {f["severity"] for f in swallowed} == {"high", "medium"}

    leaks = _by_type(res, "resource_leak")
    assert len(leaks) == 4
    apis = {f["domain_metrics"]["resource_api"] for f in leaks}
    assert apis == {"open", "sqlite3.connect", "socket.socket", "threading.Lock().acquire"}

    dead = _by_type(res, "unreachable_code")
    assert len(dead) == 1
    assert dead[0]["symbol_name"] == "complex_fn"


def test_js_ts_java_go_findings(tmp_path: Path) -> None:
    (tmp_path / "app.ts").write_text(
        """
export function messy(a: number, b: number, c: number, d: number, e: number, f: number, g: number): number {
    let x = 0;
    if (a > 0) {
        if (b > 0) {
            for (let i = 0; i < c; i++) {
                if (d > 0 && e > 0) {
                    while (f > 0) {
                        if (g > 0 || a > 1) {
                            x += i;
                        }
                        f--;
                    }
                }
            }
        }
    }
    if (b > 1 && c > 1) { x += 1; }
    if (d > 1 || e > 1) { x += 2; }
    if (f > 1) { x += 3; }
    try {
        return x;
        x += 100;
    } catch (err) {
        /* swallowed */
    }
    return x;
}
""",
        encoding="utf-8",
    )
    (tmp_path / "Service.java").write_text(
        """
import java.io.*;
import java.sql.*;

class Service {
    void leakAndSwallow(Connection conn, String sql, String p) {
        try {
            InputStream in = new FileInputStream(p);
            Statement stmt = conn.createStatement();
            ResultSet rs = stmt.executeQuery(sql);
            in.read();
            if (rs != null) {
                return;
                int dead = 1;
            }
        } catch (Exception e) {
        }
    }
}
""",
        encoding="utf-8",
    )
    go_methods = "\n".join(f"func (s *BigSvc) M{i}() int {{ return {i} }}" for i in range(16))
    (tmp_path / "svc.go").write_text(
        f"""
package svc

import (
    "database/sql"
    "encoding/json"
    "net/http"
    "os"
)

type BigSvc struct{{}}

{go_methods}

func badGo(db *sql.DB, data []byte, out interface{{}}, url string, path string) error {{
    _ = os.Remove(path)
    _ = json.Unmarshal(data, out)
    f, err := os.Open(path)
    if err != nil {{
        return err
    }}
    _ = f.Close()
    resp, err := http.Get(url)
    if err != nil {{
        return err
    }}
    rows, err := db.Query("SELECT id FROM items")
    if err != nil {{
        return err
    }}
    switch len(data) {{
    case 1:
        return nil
        _ = resp
    default:
        return nil
    }}
    _ = rows
    return nil
}}
""",
        encoding="utf-8",
    )

    res = analyze_code_quality(tmp_path)
    _assert_canonical_schema(res)

    assert any(f["file_path"] == "app.ts" for f in _by_type(res, "high_cyclomatic_complexity"))
    assert any(f["file_path"] == "app.ts" for f in _by_type(res, "high_cognitive_complexity"))
    assert any(f["file_path"] == "app.ts" for f in _by_type(res, "deep_nesting"))
    assert any(f["file_path"] == "app.ts" for f in _by_type(res, "long_parameter_list"))
    assert any(f["file_path"] == "app.ts" for f in _by_type(res, "swallowed_exception"))
    assert any(f["file_path"] == "app.ts" for f in _by_type(res, "unreachable_code"))

    java_leaks = [f for f in _by_type(res, "resource_leak") if f["file_path"] == "Service.java"]
    assert len(java_leaks) == 3
    assert any(f["file_path"] == "Service.java" for f in _by_type(res, "swallowed_exception"))
    assert any(f["file_path"] == "Service.java" for f in _by_type(res, "unreachable_code"))

    assert any(
        f["file_path"] == "svc.go" and f["symbol_name"] == "BigSvc"
        for f in _by_type(res, "god_class")
    )
    go_swallowed = [f for f in _by_type(res, "swallowed_exception") if f["file_path"] == "svc.go"]
    assert len(go_swallowed) == 3
    go_leaks = [f for f in _by_type(res, "resource_leak") if f["file_path"] == "svc.go"]
    assert len(go_leaks) == 3
    assert any(f["file_path"] == "svc.go" for f in _by_type(res, "unreachable_code"))


def test_duplicate_code_clones_clustered_and_imports_excluded(tmp_path: Path) -> None:
    imports = "\n".join(f"import mod_{i}" for i in range(15))
    body_a = """
def process_orders_a(records):
    normalized = []
    for item in records:
        label = item.get("alpha", "default_a")
        amount = item.get("amount", 10)
        if amount <= 0:
            continue
        adjusted = amount * 1.15
        rounded = round(adjusted, 2)
        tag = f"order-{label}-{rounded}"
        entry = {"label": label, "amount": rounded, "tag": tag}
        normalized.append(entry)
    normalized.sort(key=lambda x: x["amount"])
    return normalized
"""
    body_b = """
def process_orders_b(records):
    normalized = []
    for item in records:
        label = item.get("beta", "default_b")
        amount = item.get("amount", 25)
        if amount <= 0:
            continue
        adjusted = amount * 1.25
        rounded = round(adjusted, 2)
        tag = f"order-{label}-{rounded}"
        entry = {"label": label, "amount": rounded, "tag": tag}
        normalized.append(entry)
    normalized.sort(key=lambda x: x["amount"])
    return normalized
"""
    (tmp_path / "alpha.py").write_text(f"{imports}\n{body_a}", encoding="utf-8")
    (tmp_path / "beta.py").write_text(f"{imports}\n{body_b}", encoding="utf-8")

    res = analyze_code_quality(tmp_path)
    _assert_canonical_schema(res)
    clones = _by_type(res, "duplicate_code")
    assert len(clones) == 1
    assert res["metrics_summary"]["clone_cluster_count"] == 1
    metrics = clones[0]["domain_metrics"]
    assert metrics["clone_lines"] >= 12
    assert metrics["occurrence_count"] == 2
    assert len(metrics["peer_locations"]) == 1
    peer = metrics["peer_locations"][0]
    assert peer.startswith("beta.py:") and "-" in peer


def test_circular_dependencies_python_js_go_and_type_checking_ignored(tmp_path: Path) -> None:
    # Python real 2-file cycle + TYPE_CHECKING non-cycle
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "a.py").write_text("from . import b\n", encoding="utf-8")
    (pkg / "b.py").write_text("from . import a\n", encoding="utf-8")
    (pkg / "tc_a.py").write_text(
        "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from . import tc_b\n",
        encoding="utf-8",
    )
    (pkg / "tc_b.py").write_text("from . import tc_a\n", encoding="utf-8")

    # JS/TS 3-file cycle
    (tmp_path / "one.ts").write_text('import { two } from "./two";\nexport const one = two;\n', encoding="utf-8")
    (tmp_path / "two.ts").write_text('import { three } from "./three";\nexport const two = three;\n', encoding="utf-8")
    (tmp_path / "three.ts").write_text('import { one } from "./one";\nexport const three = one;\n', encoding="utf-8")

    # Go cross-package cycle via go.mod
    (tmp_path / "go.mod").write_text("module example.com/demo\n\ngo 1.22\n", encoding="utf-8")
    (tmp_path / "pa").mkdir()
    (tmp_path / "pb").mkdir()
    (tmp_path / "pa" / "a1.go").write_text('package pa\nimport "example.com/demo/pb"\nvar _ = pb.V\n', encoding="utf-8")
    (tmp_path / "pa" / "a2.go").write_text("package pa\nvar W = 1\n", encoding="utf-8")
    (tmp_path / "pb" / "b1.go").write_text('package pb\nimport "example.com/demo/pa"\nvar V = pa.W\n', encoding="utf-8")

    res = analyze_code_quality(tmp_path)
    _assert_canonical_schema(res)
    cycles = _by_type(res, "circular_dependency")
    assert res["metrics_summary"]["circular_dependency_count"] == 3
    cycle_paths = [c["domain_metrics"]["cycle_path"] for c in cycles]
    assert ["pkg/a.py", "pkg/b.py", "pkg/a.py"] in cycle_paths
    assert ["one.ts", "two.ts", "three.ts", "one.ts"] in cycle_paths
    assert ["pa/a1.go", "pb/b1.go", "pa/a1.go"] in cycle_paths


def test_skips_tests_vendor_minified_generated_symlinks_and_respects_max_files(
    tmp_path: Path,
) -> None:
    outside = tmp_path.parent / f"{tmp_path.name}_outside.py"
    outside.write_text("try:\n    x()\nexcept:\n    pass\n", encoding="utf-8")
    try:
        (tmp_path / "tests").mkdir()
        (tmp_path / "tests" / "helper.py").write_text("except:\n    pass\n", encoding="utf-8")
        (tmp_path / "vendor").mkdir()
        (tmp_path / "vendor" / "lib.py").write_text("try:\n    x()\nexcept:\n    pass\n", encoding="utf-8")
        (tmp_path / "node_modules").mkdir()
        (tmp_path / "node_modules" / "dep.js").write_text("try{}catch(e){}", encoding="utf-8")
        (tmp_path / "test_unit.py").write_text("try:\n    x()\nexcept:\n    pass\n", encoding="utf-8")
        (tmp_path / "app.test.ts").write_text("try{}catch(e){}", encoding="utf-8")
        (tmp_path / "FooTest.java").write_text("class FooTest {}", encoding="utf-8")
        (tmp_path / "svc_test.go").write_text("package p", encoding="utf-8")
        (tmp_path / "bundle.min.js").write_text("function a(){}", encoding="utf-8")
        (tmp_path / "singleline.js").write_text("const x = '" + ("a" * 2500) + "';", encoding="utf-8")
        (tmp_path / "gen.py").write_text("# Code generated by tool. DO NOT EDIT.\ntry:\n    x()\nexcept:\n    pass\n", encoding="utf-8")
        (tmp_path / "bin.py").write_bytes(b"a = 1\x00b = 2\n")
        os.symlink(outside, tmp_path / "linked.py")

        (tmp_path / "real1.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
        (tmp_path / "real2.py").write_text("def ok2():\n    return 2\n", encoding="utf-8")

        res = analyze_code_quality(tmp_path)
        _assert_canonical_schema(res)
        assert res["metrics_summary"]["files_scanned"] == 2
        assert res["findings"] == []

        capped = analyze_code_quality(tmp_path, max_files=1)
        assert capped["metrics_summary"]["files_scanned"] == 1
    finally:
        outside.unlink(missing_ok=True)
