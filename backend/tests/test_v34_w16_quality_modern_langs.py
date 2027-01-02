"""Tests for Wave 16 modern language quality analyzer (C#, Ruby, Rust, PHP)."""

from __future__ import annotations

import time
from typing import Any

import pytest

from app.services.audit_engine.quality_pkg.constants import (
    _DEEP_NESTING_THRESHOLD,
    _GOD_CLASS_METHOD_THRESHOLD,
    _LONG_PARAM_THRESHOLD,
    _OVERSIZED_LOC_THRESHOLD,
)
from app.services.audit_engine.quality_pkg.models import _AnalysisState, _SourceFile
from app.services.audit_engine.quality_pkg.modern_lang_analyzer import _analyze_modern_lang_file

_REQUIRED_KEYS = {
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


def _run(rel_path: str, language: str, code: str) -> _AnalysisState:
    src = _SourceFile(rel_path=rel_path, language=language, text=code, lines=code.splitlines())
    state = _AnalysisState()
    _analyze_modern_lang_file(src, state)
    for finding in state.findings:
        assert _REQUIRED_KEYS.issubset(finding.keys())
        assert finding["issue_domain"] == "quality"
        assert finding["category"] in _VALID_CATEGORIES
        assert finding["severity"] in _VALID_SEVERITIES
        assert finding["file_path"] == rel_path
        assert finding["line_start"] >= 1
        assert finding["line_end"] >= finding["line_start"]
        assert isinstance(finding["domain_metrics"], dict)
        assert finding["title"]
        assert finding["title_zh"]
    return state


def _types(state: _AnalysisState) -> set[str]:
    return {str(f["vulnerability_type"]) for f in state.findings}


def _by_type(state: _AnalysisState, vuln_type: str) -> list[dict[str, Any]]:
    return [f for f in state.findings if f["vulnerability_type"] == vuln_type]


def test_unsupported_language_is_noop() -> None:
    state = _run("app.py", "python", "def foo():\n    pass\n")
    assert state.findings == []
    assert state.max_cyclomatic == 0


def test_csharp_positive_findings() -> None:
    body_lines = "\n".join(f"        var v{i} = {i};" for i in range(_OVERSIZED_LOC_THRESHOLD + 5))
    god_methods = "\n".join(
        f"    public int M{i}() {{ return {i}; }}" for i in range(_GOD_CLASS_METHOD_THRESHOLD)
    )
    code = f"""
using System.Data.SqlClient;
using System.IO;

class HugeService {{
{god_methods}
}}

class AnalyzerTarget {{
    public int Complex(int a, int b, int c, int d, int e, int f, int g) {{
        var total = 0;
        if (a > 0 && b > 0 || c > 0) {{
            for (int i = 0; i < d; i++) {{
                foreach (var x in new int[] {{ e, f, g }}) {{
                    while (total < x) {{
                        if (x > 2) {{
                            switch (x) {{
                                case 1: total += 1; break;
                                case 2: total += 2; break;
                                case 3: total += 3; break;
                                default: total += 4; break;
                            }}
                        }}
                    }}
                }}
            }}
        }}
        var t = a > b ? a : b;
        try {{
            var fs = new FileStream("data.bin", FileMode.Open);
            FileStream fs2 = new("data2.bin", FileMode.Open);
            var conn = new System.Data.SqlClient.SqlConnection("Server=db;");
            total += t;
        }} catch (Exception e1) {{
        }} catch (IOException e2) {{
            // silently ignored
        }}
        return total;
    }}

    public void Big() {{
{body_lines}
    }}
}}
"""
    state = _run("Service.cs", "csharp", code)
    found = _types(state)
    assert {
        "high_cyclomatic_complexity",
        "high_cognitive_complexity",
        "oversized_function",
        "god_class",
        "long_parameter_list",
        "deep_nesting",
        "swallowed_exception",
        "resource_leak",
    }.issubset(found)

    gods = _by_type(state, "god_class")
    assert any(g["symbol_name"] == "HugeService" for g in gods)
    assert all(g["domain_metrics"]["method_count"] >= _GOD_CLASS_METHOD_THRESHOLD for g in gods)

    params = _by_type(state, "long_parameter_list")
    assert params[0]["domain_metrics"]["param_count"] == _LONG_PARAM_THRESHOLD

    nesting = _by_type(state, "deep_nesting")
    assert nesting[0]["domain_metrics"]["nesting_depth"] >= _DEEP_NESTING_THRESHOLD

    catches = _by_type(state, "swallowed_exception")
    assert len(catches) == 2
    assert all(c["domain_metrics"]["exception_type"] == "catch" for c in catches)

    leaks = _by_type(state, "resource_leak")
    by_api = {lk["domain_metrics"]["resource_api"]: lk for lk in leaks}
    assert len(leaks) == 3
    assert by_api["FileStream"]["severity"] == "medium"
    assert by_api["SqlConnection"]["severity"] == "high"


def test_csharp_negative_controls() -> None:
    methods_14 = "\n".join(
        f"    public int M{i}() {{ return {i}; }}" for i in range(_GOD_CLASS_METHOD_THRESHOLD - 1)
    )
    code = f"""
using System.Data.SqlClient;
using System.IO;

class CleanService {{
{methods_14}
}}

class SafeUsage {{
    public int Classify(int a, int b, int c, int d, int e, int f) {{
        if (a == 1) return 1;
        else if (b == 1) return 2;
        else if (c == 1) return 3;
        else if (d == 1) return 4;
        else if (e == 1) return 5;
        else if (f == 1) return 6;
        return 0;
    }}

    public async Task SafeIo(string path, string cs) {{
        using var conn = new SqlConnection(cs);
        using (var fs = new FileStream(path, FileMode.Open)) {{
            await using var fsAsync = new FileStream(path, FileMode.Open);
            var manual = new FileStream(path, FileMode.Open);
            using (manual) {{
                var disposed = new SqlConnection(cs);
                try {{
                    disposed.Open();
                }} catch (Exception ex) {{
                    Console.WriteLine(ex.Message);
                }} finally {{
                    disposed.Dispose();
                }}
            }}
        }}
        var closed = new SqlConnection(cs);
        closed.Close();
    }}

    public FileStream CreateStream(string path) {{
        return new FileStream(path, FileMode.Open);
    }}

    public FileStream CreateStreamVar(string path) {{
        var fs = new FileStream(path, FileMode.Open);
        return fs;
    }}
}}
"""
    state = _run("Clean.cs", "csharp", code)
    assert state.findings == [], f"Unexpected findings: {state.findings}"


def test_ruby_positive_findings() -> None:
    body_lines = "\n".join(f"    v{i} = {i}" for i in range(_OVERSIZED_LOC_THRESHOLD + 5))
    god_methods = "\n".join(
        f"  def m{i}\n    {i}\n  end" for i in range(_GOD_CLASS_METHOD_THRESHOLD)
    )
    code = f"""
class GodRuby
{god_methods}
end

class Worker
  def complex(a, b, c, d, e, f, g)
    total = 0
    if a && b || c and true
      for x in d
        while x > 0
          until total > 10
            if e
              case x
              when 1
                total += 1
              when 2
                total += 2
              when 3
                total += 3
              else
                total += 4
              end
            end
          end
        end
      end
    end
    begin
      fh = File.open("data.txt", "r")
      File.open("bare.txt", "r").read
      total += f ? g : 0
    rescue StandardError => err
      # swallow error
    rescue
    end
    total
  end

  def huge
{body_lines}
  end
end

top_fh = File.open("top.txt", "r")
"""
    state = _run("worker.rb", "ruby", code)
    found = _types(state)
    assert {
        "high_cyclomatic_complexity",
        "high_cognitive_complexity",
        "oversized_function",
        "god_class",
        "long_parameter_list",
        "deep_nesting",
        "swallowed_exception",
        "resource_leak",
    }.issubset(found)

    rescues = _by_type(state, "swallowed_exception")
    assert len(rescues) == 2
    assert all(r["domain_metrics"]["exception_type"] == "rescue" for r in rescues)

    leaks = _by_type(state, "resource_leak")
    assert len(leaks) == 3
    assert all(lk["domain_metrics"]["resource_api"] == "File.open" for lk in leaks)


def test_ruby_negative_controls() -> None:
    methods_14 = "\n".join(
        f"  def m{i}\n    {i}\n  end" for i in range(_GOD_CLASS_METHOD_THRESHOLD - 1)
    )
    code = f"""
class SmallRuby
{methods_14}
end

class SafeRuby
  def classify(a, b, c, d, e, f)
    return 0 unless a
    if a == 1
      1
    elsif b == 2
      2
    elsif c == 3
      3
    elsif d == 4
      4
    elsif e == 5
      5
    else
      f
    end
  end

  def read_safe(path)
    # #{("comment " * 15).strip()}
    File.open(path, "r") {{ |f| f.read }}
    File.open(path, "r") do |f|
      f.read
    end
    fh = File.open(path, "r")
    begin
      fh.read
    rescue StandardError => err
      warn err.message
    ensure
      fh&.close
    end
  end

  def open_and_return(path)
    fh = File.open(path, "r")
    return fh
  end

  def open_inline_return(path)
    return File.open(path, "r")
  end

  def open_with_block_pass(path)
    File.open(path, "r", &:read)
  end
end
"""
    state = _run("clean.rb", "ruby", code)
    assert state.findings == [], f"Unexpected findings: {state.findings}"


def test_rust_positive_findings() -> None:
    body_lines = "\n".join(f"        let v{i} = {i};" for i in range(_OVERSIZED_LOC_THRESHOLD + 5))
    part_a = "\n".join(f"    pub fn m{i}(&self) -> i32 {{ {i} }}" for i in range(8))
    part_b = "\n".join(
        f"    pub fn m{i}(&self) -> i32 {{ {i} }}" for i in range(8, _GOD_CLASS_METHOD_THRESHOLD)
    )
    code = f"""
pub struct SplitGod;

impl SplitGod {{
{part_a}
}}

impl SplitGod {{
{part_b}
}}

impl SplitGod {{
    pub fn complex(&self, a: i32, b: i32, c: i32, d: i32, e: i32, f: i32, g: i32) -> i32 {{
        let mut total = 0;
        if a > 0 && b > 0 || c > 0 {{
            for i in 0..d {{
                while total < e {{
                    loop {{
                        if i > f {{
                            match g {{
                                1 => total += 1,
                                2 => total += 2,
                                3 => total += 3,
                                4 => total += 4,
                                _ => break,
                            }}
                        }}
                        break;
                    }}
                }}
            }}
        }}
        total
    }}

    pub fn huge(&self) {{
{body_lines}
    }}
}}
"""
    state = _run("lib.rs", "rust", code)
    found = _types(state)
    assert {
        "high_cyclomatic_complexity",
        "high_cognitive_complexity",
        "oversized_function",
        "god_class",
        "long_parameter_list",
        "deep_nesting",
    }.issubset(found)

    gods = _by_type(state, "god_class")
    assert any(g["symbol_name"] == "SplitGod" for g in gods)
    assert gods[0]["domain_metrics"]["method_count"] >= _GOD_CLASS_METHOD_THRESHOLD
    params = _by_type(state, "long_parameter_list")
    assert params[0]["domain_metrics"]["param_count"] == _LONG_PARAM_THRESHOLD


def test_rust_trait_god_type() -> None:
    sigs = "\n".join(f"    fn m{i}(&self);" for i in range(_GOD_CLASS_METHOD_THRESHOLD))
    state = _run("traits.rs", "rust", f"pub trait BigTrait {{\n{sigs}\n}}\n")
    gods = _by_type(state, "god_class")
    assert len(gods) == 1
    assert gods[0]["symbol_name"] == "BigTrait"
    assert gods[0]["domain_metrics"]["method_count"] == _GOD_CLASS_METHOD_THRESHOLD

    sigs_14 = "\n".join(f"    fn m{i}(&self);" for i in range(_GOD_CLASS_METHOD_THRESHOLD - 1))
    clean = _run("traits_ok.rs", "rust", f"pub trait SmallTrait {{\n{sigs_14}\n}}\n")
    assert clean.findings == []


def test_rust_negative_controls() -> None:
    methods_14 = "\n".join(
        f"    pub fn m{i}(&self) -> i32 {{ {i} }}" for i in range(_GOD_CLASS_METHOD_THRESHOLD - 1)
    )
    code = f"""
pub struct SmallRust;

impl SmallRust {{
{methods_14}
}}

pub fn classify(a: i32, b: i32, c: i32, d: i32, e: i32, f: i32) -> i32 {{
    if a == 1 {{
        1
    }} else if b == 2 {{
        2
    }} else if c == 3 {{
        3
    }} else if d == 4 {{
        4
    }} else if e == 5 {{
        5
    }} else {{
        f
    }}
}}

pub fn six_plus_self(s: &str, a: i32, b: i32, c: i32, d: i32, e: i32) -> i32 {{
    match a {{
        1 => b + c,
        _ => d + e + s.len() as i32,
    }}
}}
"""
    state = _run("clean.rs", "rust", code)
    assert state.findings == [], f"Unexpected findings: {state.findings}"


def test_php_positive_findings() -> None:
    body_lines = "\n".join(f"        $v{i} = {i};" for i in range(_OVERSIZED_LOC_THRESHOLD + 5))
    god_methods = "\n".join(
        f"    public function m{i}() {{ return {i}; }}" for i in range(_GOD_CLASS_METHOD_THRESHOLD)
    )
    code = f"""<?php
class GodPhp {{
{god_methods}
}}

class Processor {{
    public function complex($a, $b, $c, $d, $e, $f, $g) {{
        $total = 0;
        if ($a > 0 && $b > 0 || $c > 0 and true) {{
            foreach ($d as $item) {{
                for ($i = 0; $i < $e; $i++) {{
                    while ($total < $f) {{
                        if ($item > 0) {{
                            switch ($g) {{
                                case 1: $total += 1; break;
                                case 2: $total += 2; break;
                                case 3: $total += 3; break;
                                default: $total += 4; break;
                            }}
                        }}
                    }}
                }}
            }}
        }}
        $t = $a > $b ? $a : $b;
        try {{
            $fp = fopen("data.txt", "r");
            $raw = stream_get_contents(fopen("inline.txt", "r"));
            $total += $t + strlen($raw);
        }} catch (\\Exception $e1) {{
        }} catch (\\RuntimeException $e2) {{
            // intentionally ignored
        }}
        return $total;
    }}

    public function huge() {{
{body_lines}
    }}
}}

$top = fopen("top.txt", "r");
"""
    state = _run("Processor.php", "php", code)
    found = _types(state)
    assert {
        "high_cyclomatic_complexity",
        "high_cognitive_complexity",
        "oversized_function",
        "god_class",
        "long_parameter_list",
        "deep_nesting",
        "swallowed_exception",
        "resource_leak",
    }.issubset(found)

    catches = _by_type(state, "swallowed_exception")
    assert len(catches) == 2
    assert all(c["domain_metrics"]["exception_type"] == "catch" for c in catches)

    leaks = _by_type(state, "resource_leak")
    assert len(leaks) == 3
    assert all(lk["domain_metrics"]["resource_api"] == "fopen" for lk in leaks)


def test_php_negative_controls() -> None:
    methods_14 = "\n".join(
        f"    public function m{i}() {{ return {i}; }}"
        for i in range(_GOD_CLASS_METHOD_THRESHOLD - 1)
    )
    code = f"""<?php
class SmallPhp {{
{methods_14}
}}

class SafePhp {{
    public function classify($a, $b, $c, $d, $e, $f) {{
        if ($a === 1) {{
            return 1;
        }} elseif ($b === 2) {{
            return 2;
        }} elseif ($c === 3) {{
            return 3;
        }} elseif ($d === 4) {{
            return 4;
        }} elseif ($e === 5) {{
            return 5;
        }} else {{
            return $f;
        }}
    }}

    public function readSafe($path) {{
        $fp = fopen($path, "r");
        try {{
            return fread($fp, 64);
        }} catch (\\Exception $e) {{
            error_log($e->getMessage());
            return "";
        }} finally {{
            fclose($fp);
        }}
    }}

    public function readNamespaced($path) {{
        $fp = \\fopen($path, "r");
        \\fclose($fp);
    }}

    public function openAndReturn($path) {{
        $fp = fopen($path, "r");
        return $fp;
    }}

    public function openInlineReturn($path) {{
        return fopen($path, "r");
    }}
}}
"""
    state = _run("Safe.php", "php", code)
    assert state.findings == [], f"Unexpected findings: {state.findings}"


@pytest.mark.parametrize(
    ("rel_path", "language", "payload"),
    [
        (
            "Adv.cs",
            "csharp",
            "class A { void M() { var x = "
            + "a && " * 2500
            + "a; "
            + "if (a) { " * 120
            + 'var s = "'
            + "z" * 40000
            + '";'
            + " }" * 120
            + " } }",
        ),
        (
            "adv.rb",
            "ruby",
            "def f\n  x = "
            + "a && " * 1500
            + "a\n"
            + '  s = "'
            + "z" * 40000
            + '"\n'
            + "  File.open('a') { |h| h.read }\n" * 600
            + "end\n",
        ),
        (
            "adv.rs",
            "rust",
            "fn f() { let x = "
            + "a && " * 2500
            + "a; "
            + 'let s = "'
            + "z" * 45000
            + '"; '
            + "if a { " * 120
            + "let y = 1;"
            + " }" * 120
            + " }",
        ),
        (
            "adv.php",
            "php",
            "<?php function f() { $x = "
            + "$a && " * 2000
            + "$a; "
            + '$s = "'
            + "z" * 45000
            + '"; '
            + "if ($a) { " * 120
            + "$y = 1;"
            + " }" * 120
            + " }",
        ),
    ],
)
def test_64kb_adversarial_inputs_are_linear_time(
    rel_path: str, language: str, payload: str
) -> None:
    padded = payload + "\n" + (" " * max(0, 65536 - len(payload)))
    assert len(padded.encode("utf-8")) >= 65536
    # Warm up grammar parser cache before measuring analyzer runtime.
    _run(
        rel_path,
        language,
        "class W {}"
        if language == "csharp"
        else (
            "<?php" if language == "php" else "fn w() {}" if language == "rust" else "def w; end"
        ),
    )
    t0 = time.perf_counter()
    _run(rel_path, language, padded)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 50.0, f"{language} took {elapsed_ms:.2f}ms on 64KB adversarial input"
