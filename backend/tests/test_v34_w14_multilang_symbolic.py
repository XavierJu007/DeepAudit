"""Wave 14 multi-language symbolic extractor & end-to-end prover tests."""

from __future__ import annotations

import time

import pytest

from app.services.audit_engine import symbolic_constraint_prover as facade
from app.services.audit_engine.symbolic_prover import multilang_extractor as mx
from app.services.audit_engine.symbolic_prover.runner import (
    extract_path_constraints,
    prove_code_path_constraints,
)


def _solve_both(code: str, sink: str, language: str, var_name: str | None = None):
    z3_res = prove_code_path_constraints(code, sink, language=language, var_name=var_name)
    fb_res = prove_code_path_constraints(
        code, sink, language=language, var_name=var_name, force_fallback=True
    )
    return z3_res, fb_res


# ---------------------------------------------------------------------------
# Facade re-export compatibility
# ---------------------------------------------------------------------------


def test_facade_reexports_preserved() -> None:
    expected = (
        "_GO_REGEX_MATCH_RE",
        "_JAVA_PATTERN_MATCHES_RE",
        "_JS_REGEX_TEST_RE",
        "_MULTILANG_ENDS_RE",
        "_MULTILANG_INCLUDES_RE",
        "_MULTILANG_INT_ASSIGN_RE",
        "_MULTILANG_INT_CMP_RE",
        "_MULTILANG_LEN_RE",
        "_MULTILANG_REPLACE_RE",
        "_MULTILANG_STARTS_RE",
        "_PHP_PREG_MATCH_RE",
        "_extract_multilang_constraints",
    )
    for name in expected:
        assert getattr(facade, name) is getattr(mx, name)


# ---------------------------------------------------------------------------
# C#
# ---------------------------------------------------------------------------


def test_csharp_strict_regex_blocks_cmdi_and_caret_dollar_bypasses_newline() -> None:
    strict_code = r'if (!Regex.IsMatch(x, @"\A[a-z0-9_]+\z")) { return; }'
    # Positive path condition: guard succeeds -> Regex.IsMatch(x, ...)
    guarded = r'if (Regex.IsMatch(x, @"\A[a-z0-9_]+\z")) { Run(x); }'
    z3_g, fb_g = _solve_both(guarded, "command_injection", "csharp", "x")
    assert z3_g.status == "unsat_guarded"
    assert fb_g.status == "unsat_guarded"

    # Negative control on negated guard
    cs_strict = extract_path_constraints(strict_code, language="csharp", var_name="x")
    assert cs_strict.predicates[0].negated is True
    assert cs_strict.predicates[0].kind == "regex_fullmatch"

    # .NET Regex $ allows trailing \n before end-of-string (strict_dollar=False)
    caret_dollar = r'if (Regex.IsMatch(x, @"^[a-z]+$")) { Run(x); }'
    z3_bypass = prove_code_path_constraints(
        caret_dollar, "regex_validation", language="csharp", var_name="x"
    )
    assert z3_bypass.status == "sat_bypass_proven"
    assert z3_bypass.witness_input is not None
    assert "\n" in z3_bypass.witness_input


def test_csharp_string_methods_ignorecase_verbatim_replace_and_length() -> None:
    # Regression guard: IgnoreCase prefix must NOT corrupt 'n'/'r'/'t'/'0' via _UNESC
    ic_code = 'if (x.StartsWith("admin", StringComparison.OrdinalIgnoreCase)) { Sink(x); }'
    cs_ic = extract_path_constraints(ic_code, language="csharp", var_name="x")
    assert len(cs_ic.predicates) == 1
    assert cs_ic.predicates[0].kind == "regex_search"
    assert cs_ic.predicates[0].value == "^admin"
    assert cs_ic.predicates[0].flags == "i"

    # Replace bypass on path traversal ("....//" -> "../" after single replace_all pass)
    rep_code = 'var clean = x.Replace("../", ""); OpenFile(clean);'
    z3_rep, fb_rep = _solve_both(rep_code, "path_traversal", "csharp", "x")
    assert z3_rep.status == "sat_bypass_proven"
    assert fb_rep.status == "sat_bypass_proven"
    assert z3_rep.witness_input is not None and ".." in z3_rep.witness_input

    # Negative control: blocking only ".." leaves null-byte bypass; blocking ".." AND "\0" guards
    partial_blk = 'if (!x.Contains("..")) { OpenFile(x); }'
    assert (
        prove_code_path_constraints(
            partial_blk, "path_traversal", language="csharp", var_name="x"
        ).status
        == "sat_bypass_proven"
    )
    blk_code = 'if (!x.Contains("..") && Uri.TryCreate(x, UriKind.RelativeOrAbsolute, out _)) { OpenFile(x); }'
    z3_blk = prove_code_path_constraints(
        blk_code, "path_traversal", language="csharp", var_name="x"
    )
    assert z3_blk.status == "unsat_guarded"
    fb_blk = prove_code_path_constraints(
        blk_code, "path_traversal", language="csharp", var_name="x", force_fallback=True
    )
    assert fb_blk.status != "sat_bypass_proven"

    # StartsWith + EndsWith + Length <= N + verbatim doubled quote
    combo = r'if (x.StartsWith(@"a""b") && x.EndsWith(".txt") && x.Length <= 24) { Sink(x); }'
    cs_combo = extract_path_constraints(combo, language="csharp", var_name="x")
    kinds = [(p.kind, p.value) for p in cs_combo.predicates]
    assert ("prefix", 'a"b') in kinds
    assert ("suffix", ".txt") in kinds
    assert ("len_le", 24) in kinds


def test_csharp_uri_trycreate_absolute_relative_and_relative_or_absolute() -> None:
    abs_code = "if (Uri.TryCreate(x, UriKind.Absolute, out var uri)) { Fetch(x); }"
    z3_ssrf, fb_ssrf = _solve_both(abs_code, "ssrf", "csharp", "x")
    assert z3_ssrf.status == "sat_bypass_proven"
    assert fb_ssrf.status == "sat_bypass_proven"
    assert z3_ssrf.witness_input is not None and ":" in z3_ssrf.witness_input

    # Open redirect via UriKind.Relative allows schemeless "//evil.com"
    rel_code = "if (Uri.TryCreate(x, UriKind.Relative, out _)) { Redirect(x); }"
    z3_red, fb_red = _solve_both(rel_code, "open_redirect", "csharp", "x")
    assert z3_red.status == "sat_bypass_proven"
    assert fb_red.status == "sat_bypass_proven"
    assert z3_red.witness_input is not None and z3_red.witness_input.startswith("//")

    roa_code = "if (Uri.TryCreate(x, UriKind.RelativeOrAbsolute, out Uri? u)) { Use(x); }"
    cs_roa = extract_path_constraints(roa_code, language="csharp", var_name="x")
    assert any(p.kind == "not_contains" and p.value == "\x00" for p in cs_roa.predicates)


def test_csharp_compiled_regex_and_negation() -> None:
    code = r'var re = new Regex(@"\A[a-z]+\z"); if (re.IsMatch(x)) { Run(x); }'
    z3_res, fb_res = _solve_both(code, "command_injection", "csharp", "x")
    assert z3_res.status == "unsat_guarded"
    assert fb_res.status == "unsat_guarded"

    neg_code = 'if (!x.StartsWith("http://") && !(x.Length <= 5)) { Use(x); }'
    cs_neg = extract_path_constraints(neg_code, language="csharp", var_name="x")
    assert [(p.kind, p.value) for p in cs_neg.predicates] == [
        ("not_prefix", "http://"),
        ("len_gt", 5),
    ]


# ---------------------------------------------------------------------------
# Ruby
# ---------------------------------------------------------------------------


def test_ruby_strict_az_vs_multiline_caret_dollar_and_char_class_caret() -> None:
    strict = r"run(x) if x.match?(/\A[a-z0-9]+\z/)"
    z3_s, fb_s = _solve_both(strict, "command_injection", "ruby", "x")
    assert z3_s.status == "unsat_guarded"
    assert fb_s.status == "unsat_guarded"

    # Ruby ^ and $ are always multiline -> /^[a-z]+$/ bypassable with newline
    multiline = "run(x) if x =~ /^[a-z]+$/"
    z3_m = prove_code_path_constraints(multiline, "regex_validation", language="ruby", var_name="x")
    assert z3_m.status == "sat_bypass_proven"
    assert z3_m.witness_input is not None and "\n" in z3_m.witness_input

    # Negative control: '^' inside character class [^;\n] must NOT force multiline flag
    cls_caret = r"run(x) if x.match?(/\A[^;\n]+\z/)"
    cs_cls = extract_path_constraints(cls_caret, language="ruby", var_name="x")
    assert cs_cls.predicates[0].kind == "regex_fullmatch"
    assert "m" not in cs_cls.predicates[0].flags


def test_ruby_predicates_negation_gsub_sub_and_length() -> None:
    # Negated include?("..") + include?("\0") blocks path_traversal; gsub/sub still bypass
    guarded = (
        'open_it(x) if not x.include?("..") && not x.include?("\\0") '
        '&& x.start_with?("docs/") && x.end_with?(".md")'
    )
    z3_g, fb_g = _solve_both(guarded, "path_traversal", "ruby", "x")
    assert z3_g.status == "unsat_guarded"
    assert fb_g.status != "sat_bypass_proven"

    gsub_code = 'p = x.gsub("../", ""); File.read(p)'
    z3_gs, fb_gs = _solve_both(gsub_code, "path_traversal", "ruby", "x")
    assert z3_gs.status == "sat_bypass_proven"
    assert fb_gs.status == "sat_bypass_proven"

    sub_code = 'p = x.sub("../", ""); File.read(p)'
    cs_sub = extract_path_constraints(sub_code, language="ruby", var_name="x")
    assert cs_sub.transforms[0].kind == "replace_once"
    z3_sub = prove_code_path_constraints(sub_code, "path_traversal", language="ruby", var_name="x")
    assert z3_sub.status == "sat_bypass_proven"

    ops = 'if x !~ /\\.\\./ && !x.start_with?("http://") && x.length <= 16\n  run(x)\nend'
    cs_ops = extract_path_constraints(ops, language="ruby", var_name="x")
    assert cs_ops.predicates[0].negated is True
    assert cs_ops.predicates[1].kind == "not_prefix"
    assert (cs_ops.predicates[2].kind, cs_ops.predicates[2].value) == ("len_le", 16)

    comp = r"re = /\A[a-z]+\z/; run(x) if re.match?(x)"
    assert (
        prove_code_path_constraints(comp, "command_injection", language="ruby", var_name="x").status
        == "unsat_guarded"
    )


# ---------------------------------------------------------------------------
# Rust
# ---------------------------------------------------------------------------


def test_rust_regex_strict_vs_multiline_and_unresolved_fail_closed() -> None:
    strict = 'if Regex::new(r"^[a-z0-9_]+$").unwrap().is_match(&x) { exec(x); }'
    z3_s, fb_s = _solve_both(strict, "command_injection", "rust", "x")
    assert z3_s.status == "unsat_guarded"
    assert fb_s.status == "unsat_guarded"

    compiled_neg = 'let re = Regex::new(r#"^[a-z]+$"#)?;\nif !re.is_match(x.as_str()) { return; }'
    cs_cn = extract_path_constraints(compiled_neg, language="rust", var_name="x")
    assert cs_cn.predicates[0].kind == "regex_fullmatch"
    assert cs_cn.predicates[0].negated is True

    # Negative control: unresolved compiled regex variable must fail closed as unknown
    unresolved = "if re.is_match(&x) { exec(&x); }"
    cs_unres = extract_path_constraints(unresolved, language="rust", var_name="x")
    assert cs_unres.has_unsupported is True
    z3_u, fb_u = _solve_both(unresolved, "command_injection", "rust", "x")
    assert z3_u.status == "unknown"
    assert fb_u.status == "unknown"


def test_rust_string_guards_macro_non_negation_replace_and_len() -> None:
    # Negative control: Rust macro bang in assert!(...) must NOT negate inner predicate
    macro_code = 'assert!(x.starts_with("https://")); assert!(!x.contains(".."));'
    cs_mac = extract_path_constraints(macro_code, language="rust", var_name="x")
    assert [(p.kind, p.value) for p in cs_mac.predicates] == [
        ("prefix", "https://"),
        ("not_contains", ".."),
    ]

    guards = (
        'if !x.contains("..") && !x.contains("\\0") && x.ends_with(".rs") '
        "&& !(x.len() <= 2) && x.len() <= 20 { f(x); }"
    )
    cs_g = extract_path_constraints(guards, language="rust", var_name="x")
    assert [(p.kind, p.value) for p in cs_g.predicates] == [
        ("not_contains", ".."),
        ("not_contains", "\x00"),
        ("suffix", ".rs"),
        ("len_gt", 2),
        ("len_le", 20),
    ]
    z3_g, fb_g = _solve_both(guards, "path_traversal", "rust", "x")
    assert z3_g.status == "unsat_guarded"
    assert fb_g.status != "sat_bypass_proven"

    rep = 'let a = x.replace("../", ""); let b = a.replacen("../", "", 1); let c = b.replacen("x", "", 0);'
    cs_r = extract_path_constraints(rep, language="rust", var_name="x")
    assert [(t.kind, t.value) for t in cs_r.transforms] == [
        ("replace_all", {"old": "../", "new": ""}),
        ("replace_once", {"old": "../", "new": ""}),
    ]


# ---------------------------------------------------------------------------
# Kotlin
# ---------------------------------------------------------------------------


def test_kotlin_matches_strict_vs_caret_dollar_and_string_guards() -> None:
    strict = 'if (x.matches(Regex("[a-z0-9_]+"))) { exec(x) }'
    z3_s, fb_s = _solve_both(strict, "command_injection", "kotlin", "x")
    assert z3_s.status == "unsat_guarded"
    assert fb_s.status == "unsat_guarded"

    # JVM Regex("^[a-z]+$").matches(x) allows trailing newline on '$'
    jvm_dol = 'if (Regex("^[a-z]+$").matches(x)) { exec(x) }'
    z3_j = prove_code_path_constraints(jvm_dol, "regex_validation", language="kotlin", var_name="x")
    assert z3_j.status == "sat_bypass_proven"
    assert z3_j.witness_input is not None and "\n" in z3_j.witness_input

    guards = (
        'if (x.startsWith("safe/") && x.endsWith(".kt") && !x.contains("..") '
        '&& !x.contains("\\0") && x.length <= 32)'
    )
    cs_g = extract_path_constraints(guards, language="kotlin", var_name="x")
    assert [(p.kind, p.value) for p in cs_g.predicates] == [
        ("prefix", "safe/"),
        ("suffix", ".kt"),
        ("not_contains", ".."),
        ("not_contains", "\x00"),
        ("len_le", 32),
    ]
    z3_g, fb_g = _solve_both(guards, "path_traversal", "kotlin", "x")
    assert z3_g.status == "unsat_guarded"
    assert fb_g.status != "sat_bypass_proven"

    # Literal replace vs literal regex replace vs unsupported regex replace
    rep = 'val y = x.replace("../", ""); val z = y.replace(Regex("\\\\.\\\\./"), "")'
    cs_rep = extract_path_constraints(rep, language="kotlin", var_name="x")
    assert len(cs_rep.transforms) == 2
    assert all(t.kind == "replace_all" for t in cs_rep.transforms)

    unsup_rep = 'val z = x.replace(Regex("[^a-z]"), "")'
    z3_u, fb_u = _solve_both(unsup_rep, "path_traversal", "kotlin", "x")
    assert z3_u.status == "unknown"
    assert fb_u.status == "unknown"

    comp = 'val re = Regex("[a-z]+"); if (re.matches(x)) { exec(x) }'
    assert (
        prove_code_path_constraints(
            comp, "command_injection", language="kotlin", var_name="x"
        ).status
        == "unsat_guarded"
    )
    unres = "if (re.containsMatchIn(x)) { exec(x) }"
    assert (
        prove_code_path_constraints(
            unres, "command_injection", language="kotlin", var_name="x"
        ).status
        == "unknown"
    )


# ---------------------------------------------------------------------------
# Java, Go, PHP Deepened Patterns & Negative Controls
# ---------------------------------------------------------------------------


def test_java_go_php_deepened_patterns_and_negative_controls() -> None:
    # Java x.matches & replaceAll literal expansion vs unsupported regex replaceAll
    jv_strict = 'if (x.matches("[a-z0-9]+")) { exec(x); }'
    z3_j, fb_j = _solve_both(jv_strict, "command_injection", "java", "x")
    assert z3_j.status == "unsat_guarded"
    assert fb_j.status == "unsat_guarded"

    jv_rep = 'String c = x.replaceAll("\\\\.\\\\./", "").replaceAll("[<>]", "");'
    cs_jv = extract_path_constraints(jv_rep, language="java", var_name="x")
    olds = [t.value["old"] for t in cs_jv.transforms]
    assert olds == ["../", "<", ">"]
    assert (
        prove_code_path_constraints(
            'String c = x.replaceAll("\\\\.\\\\./", ""); read(c);',
            "path_traversal",
            language="java",
            var_name="x",
        ).status
        == "sat_bypass_proven"
    )

    jv_unsup = 'String c = x.replaceAll("[^a-z]", "");'
    assert (
        prove_code_path_constraints(
            jv_unsup, "command_injection", language="java", var_name="x"
        ).status
        == "unknown"
    )

    # Go strings.ReplaceAll (including raw backticks) and strings.Replace counts 0 / 1 / -1
    go_code = 'c := strings.ReplaceAll(x, `../`, ""); d := strings.Replace(c, ";", "", 1); e := strings.Replace(d, "a", "b", 0)'
    cs_go = extract_path_constraints(go_code, language="go", var_name="x")
    assert [(t.kind, t.value["old"]) for t in cs_go.transforms] == [
        ("replace_all", "../"),
        ("replace_once", ";"),
    ]
    assert (
        prove_code_path_constraints(
            'c := strings.ReplaceAll(x, "../", ""); open(c)',
            "path_traversal",
            language="go",
            var_name="x",
        ).status
        == "sat_bypass_proven"
    )

    # PHP preg_replace literal slash unescape vs unsupported pattern + negated preg_match
    php_rep = '$x = preg_replace("/\\.\\.\\//", "", $x);'
    cs_php = extract_path_constraints(php_rep, language="php", var_name="$x")
    assert cs_php.transforms[0].kind == "replace_all"
    assert cs_php.transforms[0].value == {"old": "../", "new": ""}
    assert (
        prove_code_path_constraints(php_rep, "path_traversal", language="php", var_name="$x").status
        == "sat_bypass_proven"
    )

    php_unsup = '$x = preg_replace("/[^a-z0-9]/", "", $x);'
    assert (
        prove_code_path_constraints(
            php_unsup, "path_traversal", language="php", var_name="$x"
        ).status
        == "unknown"
    )

    php_blk = 'if (!preg_match("/\\.\\.|\\x00/", $x)) { readfile($x); }'
    assert (
        prove_code_path_constraints(php_blk, "path_traversal", language="php", var_name="$x").status
        == "unsat_guarded"
    )


# ---------------------------------------------------------------------------
# Edge Cases: Chaining, Double Negation, Unary Bang Negative Control
# ---------------------------------------------------------------------------


def test_chaining_double_negation_and_bang_negative_control() -> None:
    chained = '!x.Trim().StartsWith("http://") && !!x.EndsWith(".png")'
    cs = extract_path_constraints(chained, language="csharp", var_name="x")
    assert [(p.kind, p.value) for p in cs.predicates] == [
        ("not_prefix", "http://"),
        ("suffix", ".png"),
    ]

    # Identifier immediately before '!' (foo!) must not trigger negation
    ident_bang = 'foo!x.contains("..")'
    cs_ib = extract_path_constraints(ident_bang, language="kotlin", var_name="x")
    assert cs_ib.predicates[0].kind == "contains"
    assert cs_ib.predicates[0].negated is False


# ---------------------------------------------------------------------------
# 64KB Adversarial ReDoS Checks (< 50ms each)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("lang", "payload"),
    [
        ("csharp", " " * 65536),
        ("csharp", "!" * 65536),
        ("csharp", "a" * 65536),
        ("csharp", 'x.Replace("' + '\\"' * 32768),
        ("csharp", 'x.Replace(@"' + '""' * 32768),
        ("csharp", 'Regex.IsMatch(x, "' + "\\a" * 32768),
        ("ruby", "x =~ " + "/a" * 32768),
        ("ruby", "x =~ /" + "\\a" * 32768),
        ("ruby", "x =~ /" + "a" * 65536),
        ("ruby", 'x.gsub("' + "\\a" * 32768),
        ("rust", 'Regex::new(r#"' + "a" * 65536),
        ("rust", "a.len() " * 8192),
        ("kotlin", 'x.replace(Regex("' + "\\a" * 32768),
        ("kotlin", "(" * 32768 + 'x.startsWith("a")'),
        ("kotlin", ").a" * 16384 + '.startsWith("a")'),
        ("kotlin", ")" * 65536),
        ("kotlin", ").a(" * 13107),
        ("csharp", ").Trim()" * 8192 + '.StartsWith("a")'),
        ("php", 'preg_match("/' + "a" * 65536),
        ("js", "/a".repeat if False else ("/a" * 32768 + ".test(x)")),
    ],
)
def test_adversarial_64kb_redos_under_50ms(lang: str, payload: str) -> None:
    t0 = time.perf_counter()
    res = extract_path_constraints(payload, language=lang)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert res.language == lang
    assert elapsed_ms < 50.0, f"{lang} 64KB payload took {elapsed_ms:.2f}ms"
