"""Wave 11 deterministic property & fuzz suite for symbolic_prover and sanitizer_prover_pkg."""

from __future__ import annotations

import json
import os
import random
import re
import time
from pathlib import Path
from typing import Any

import pytest
import z3

from app.services.audit_engine import sanitizer_bypass_prover
from app.services.audit_engine.sanitizer_bypass_prover import (
    SanitizerProof,
    prove_sanitizer_strength,
)
from app.services.audit_engine.sanitizer_prover_pkg import concrete_sandbox
from app.services.audit_engine.sanitizer_prover_pkg.ast_validator import _prepare_python_target
from app.services.audit_engine.symbolic_constraint_prover import (
    ConstraintPredicate,
    PathConstraintSet,
    SymbolicProofResult,
    extract_path_constraints,
    prove_code_path_constraints,
    solve_path_constraints,
)
from app.services.audit_engine.symbolic_prover.fallback_backend import (
    _apply_transforms_py,
    _check_string_pred_py,
    _string_triggers_sink_py,
)
from app.services.audit_engine.symbolic_prover.models import (
    _MAX_PATTERN_LEN,
    _MAX_QUANTIFIER,
    _MAX_RE_DEPTH,
    _UnsupportedConstraint,
)
from app.services.audit_engine.symbolic_prover.regex_engine import (
    _eval_parsed_regex,
    _parse_regex_predicate,
    _regex_is_strictly_anchored,
    _RegexParser,
)
from app.services.audit_engine.symbolic_prover.z3_backend import _compile_regex_pred_z3

SEED = 20270102

_REGEX_ATOMS: tuple[str, ...] = (
    "a",
    "b",
    "c",
    "0",
    "1",
    "\n",
    r"\d",
    r"\D",
    r"\w",
    r"\W",
    r"\s",
    r"\S",
    r"\$",
    r"\|",
    r"\\",
    ".",
    "[a-c]",
    "[^a-c]",
    "[0-9a-f]",
    r"[\d_]",
)
_REGEX_QUANTS: tuple[str, ...] = (
    "",
    "",
    "",
    "*",
    "+",
    "?",
    "{1}",
    "{2}",
    "{1,3}",
    "{1,}",
    "*?",
    "+?",
    "??",
    "{1,3}?",
)
_REGEX_STRINGS: tuple[str, ...] = (
    "",
    "a",
    "ab",
    "abc",
    "aBc",
    "a\n",
    "\na",
    "a\nb",
    "a\n\n",
    "0",
    "12",
    "z",
    "A",
    "_",
    " ",
    "\t",
    "\f",
    "\v",
    "\r",
    "a;id",
    "valid\n",
    "123\n",
    "a\x00",
    "$|",
    "\\",
)


def _gen_regex_seq(rng: random.Random, depth: int = 0) -> str:
    parts: list[str] = []
    for _ in range(rng.randint(1, 3)):
        if depth < 2 and rng.random() < 0.25:
            b1 = _gen_regex_seq(rng, depth + 1)
            b2 = _gen_regex_seq(rng, depth + 1)
            atom = f"(?:{b1}|{b2})" if rng.random() < 0.6 else f"({b1})"
        else:
            atom = rng.choice(_REGEX_ATOMS)
        parts.append(atom + rng.choice(_REGEX_QUANTS))
    return "".join(parts)


def _gen_regex_pattern(rng: random.Random) -> str:
    s_ancs = ("", "^", r"\A")
    e_ancs = ("", "$", r"\Z", r"\z")
    branches: list[str] = []
    for _ in range(rng.choice((1, 1, 2, 3))):
        body = "" if rng.random() < 0.12 else _gen_regex_seq(rng, 0)
        branches.append(rng.choice(s_ancs) + body + rng.choice(e_ancs))
    pat = "|".join(branches)
    if rng.random() < 0.25:
        inline = "".join(rng.sample("ims", rng.randint(1, 3)))
        pat = f"(?{inline}){pat}"
    return pat


def _assert_json_roundtrip(res: SymbolicProofResult | SanitizerProof) -> dict[str, Any]:
    raw = json.dumps(res.to_dict())
    decoded = json.loads(raw)
    assert isinstance(decoded, dict)
    return decoded


# ===========================================================================
# 1. symbolic_prover: seeded regex ASTs (Z3 vs Python fallback + anchors + DoS)
# ===========================================================================


def test_fuzz_seeded_regex_ast_z3_vs_fallback_equivalence() -> None:
    """Verify Z3 regex compilation matches Python NFA evaluation across seeded ASTs."""
    rng = random.Random(SEED)
    t0 = time.monotonic()
    checked = 0
    compared = 0

    for idx in range(260):
        pat = _gen_regex_pattern(rng)
        kind = rng.choice(("regex_fullmatch", "regex_match", "regex_search"))
        flags = "".join(ch for ch in "imsD" if rng.random() < 0.25)
        lang = rng.choice(("python", "javascript", "go", "php", "java"))
        pred = ConstraintPredicate(f"p{idx}", kind, "x", pat, flags=flags)
        try:
            parsed = _parse_regex_predicate(pred, lang)
            z3_re = _compile_regex_pred_z3(z3, pred, lang)
        except _UnsupportedConstraint:
            continue

        checked += 1
        for sample in rng.sample(_REGEX_STRINGS, 8):
            py_ok = _eval_parsed_regex(parsed, kind, sample)
            solver = z3.Solver()
            solver.set("timeout", 200)
            solver.add(z3.InRe(z3.StringVal(sample), z3_re))
            chk = solver.check()
            if chk == z3.unknown:
                continue
            z3_ok = chk == z3.sat
            assert py_ok == z3_ok, (
                f"Z3 vs fallback mismatch: pat={pat!r}, kind={kind}, flags={flags!r}, "
                f"lang={lang}, sample={sample!r}, py={py_ok}, z3={z3_ok}"
            )
            compared += 1

    elapsed = time.monotonic() - t0
    assert checked >= 180
    assert compared >= 1200
    assert elapsed < 8.0


def test_per_branch_anchor_semantics_across_languages_and_backends() -> None:
    """Verify per-branch ^/$/\\A/\\Z/\\z and strict-dollar semantics in Z3 and fallback."""
    cases: list[tuple[str, str, str, str, bool, dict[str, bool]]] = [
        # (pattern, kind, flags, language, expected_strict_anchor, sample -> expected)
        (
            r"^a$|b",
            "regex_search",
            "",
            "javascript",
            False,
            {"a": True, "a\n": False, "xxbxx": True, "c": False},
        ),
        (
            r"^a$|\Ab",
            "regex_search",
            "",
            "javascript",
            False,
            {"a": True, "a\n": False, "b": True, "bxxx": True, "xb": False},
        ),
        (
            r"^a$|\Ab\z",
            "regex_search",
            "",
            "javascript",
            True,
            {"a": True, "a\n": False, "b": True, "b\n": False, "xb": False},
        ),
        (
            r"^a\Z|\Ab$",
            "regex_search",
            "",
            "python",
            False,
            {"a": True, "a\n": True, "a\n\n": False, "b": True, "b\n": True, "xb": False},
        ),
        (
            r"^a\z|\Ab\z",
            "regex_search",
            "",
            "python",
            True,
            {"a": True, "a\n": False, "b": True, "b\n": False, "\nb": False},
        ),
        (
            r"^a$|\Ab\Z",
            "regex_search",
            "m",
            "javascript",
            False,
            {
                "a": True,
                "x\na\ny": True,
                "b": True,
                "b\n": True,
                "x\nb\n": False,
                "b\n\n": False,
            },
        ),
        (
            r"^[a-z]+$|\A[0-9]+\z",
            "regex_search",
            "",
            "php",
            False,
            {"abc": True, "abc\n": True, "123": True, "123\n": False, "abc;": False},
        ),
        (
            r"^[a-z]+$|\A[0-9]+\z",
            "regex_search",
            "D",
            "php",
            True,
            {"abc": True, "abc\n": False, "123": True, "123\n": False},
        ),
        (
            r"^$|\Aok\z",
            "regex_search",
            "m",
            "python",
            False,
            {"": True, "a\n": True, "a\n\nb": True, "ok": True, "bad": False},
        ),
        (
            r"^a|b$",
            "regex_match",
            "",
            "javascript",
            False,
            {"axx": True, "xax": False, "b": True, "b\n": False, "xb": False},
        ),
        (
            r"^a|b$",
            "regex_match",
            "",
            "python",
            False,
            {"axx": True, "xax": False, "b": True, "b\n": True, "xb": False},
        ),
    ]

    for idx, (pat, kind, flags, lang, expect_strict, samples) in enumerate(cases):
        pred = ConstraintPredicate(f"anc_{idx}", kind, "x", pat, flags=flags)
        parsed = _parse_regex_predicate(pred, lang)
        assert _regex_is_strictly_anchored(parsed, kind) is expect_strict, (pat, flags, lang)
        z3_re = _compile_regex_pred_z3(z3, pred, lang)

        for text, expected in samples.items():
            py_ok = _eval_parsed_regex(parsed, kind, text)
            solver = z3.Solver()
            solver.set("timeout", 250)
            solver.add(z3.InRe(z3.StringVal(text), z3_re))
            assert solver.check() == (z3.sat if expected else z3.unsat), (
                f"Z3 mismatch for {pat!r} ({lang}, flags={flags!r}) on {text!r}"
            )
            assert py_ok is expected, (
                f"Fallback mismatch for {pat!r} ({lang}, flags={flags!r}) on {text!r}"
            )


def test_fuzz_regex_bounded_latency_and_parser_limits() -> None:
    """Verify pathological ReDoS patterns stay bounded and invalid patterns fail closed."""
    redos_cases = (
        (r"^(a+)+b$", "a" * 80 + "c"),
        (r"^(a|a?)+$", "a" * 80 + "!"),
        (r"^([a-zA-Z]+)*$", "a" * 80 + "!"),
        (r"^((a*)*)*b$", "a" * 40 + "!"),
        (r"^(a|aa)+b$", "a" * 80 + "!"),
        (r"^([a-z]+){1,64}$", "a" * 50 + "!"),
        (r"^(a{1,64}){1,64}b$", "a" * 60 + "!"),
    )
    for pat, txt in redos_cases:
        t0 = time.monotonic()
        pred = ConstraintPredicate("dos", "regex_fullmatch", "x", pat)
        parsed = _parse_regex_predicate(pred, "python")
        try:
            res = _eval_parsed_regex(parsed, "regex_fullmatch", txt)
            assert res is False
        except _UnsupportedConstraint:
            pass
        assert (time.monotonic() - t0) < 0.25

        t1 = time.monotonic()
        code = f'import re\ndef f(x: str) -> bool:\n    return bool(re.fullmatch(r"{pat}", x))\n'
        proof = prove_code_path_constraints(code, "command_injection", timeout_ms=250)
        assert proof.status in {"unsat_guarded", "unknown"}
        assert (time.monotonic() - t1) < 1.0
        _assert_json_roundtrip(proof)

    rng = random.Random(SEED)
    invalid_patterns = [
        "a" * (_MAX_PATTERN_LEN + 1),
        "(" * (_MAX_RE_DEPTH + 2) + "a" + ")" * (_MAX_RE_DEPTH + 2),
        "a+" * 128,
        "(?=abc)a",
        "(?!abc)a",
        "(?<=a)b",
        "(?<!a)b",
        "(?x)a",
        "(?ia",
        "a^b",
        "a$b",
        "a\\Ab",
        "a\\Zb",
        "a\\zb",
        "^\\Ab",
        "b\\z$",
        "\\bword\\b",
        "(a)\\1",
        "unclosed(",
        "extra)",
        "trail\\",
        "bad\\xZZ",
        "[unclosed",
        "[trail\\",
        "[z-a]",
        "[a-\\d]",
        "[\\xGG]",
        "[]",
        "[^]",
        "a|)",
        f"a{{{_MAX_QUANTIFIER + 1}}}",
        f"a{{1,{_MAX_QUANTIFIER + 1}}}",
        "a{7,3}",
    ]
    # Add deterministic random unclosed brackets/escapes
    for _ in range(40):
        invalid_patterns.append(
            rng.choice(("(", "[", "[z-a", "(?=", "\\x", "a{999}", "a^"))
            + "".join(rng.choice("abc()[]\\") for _ in range(rng.randint(1, 12)))
        )
        # Ensure at least one guaranteed invalid prefix
        invalid_patterns[-1] = "(?=" + invalid_patterns[-1]

    for pat in invalid_patterns:
        with pytest.raises(_UnsupportedConstraint):
            _RegexParser(
                pat, multiline=False, ignorecase=False, dotall=False, strict_dollar=False
            ).parse()
        sym_res = solve_path_constraints(
            PathConstraintSet(
                var_name="x",
                predicates=[ConstraintPredicate("bad", "regex_fullmatch", "x", pat)],
            ),
            "command_injection",
            timeout_ms=100,
        )
        assert sym_res.status == "unknown"


def test_fuzz_solve_path_constraints_z3_vs_fallback_soundness() -> None:
    """Verify end-to-end Z3 vs fallback witness soundness and unsat parity."""
    rng = random.Random(SEED)
    sinks = (
        "path_traversal",
        "sql_injection",
        "command_injection",
        "ssrf",
        "ssti",
        "regex_validation",
    )
    regex_choices = (
        ("regex_fullmatch", r"^[a-z0-9_]+$", ""),
        ("regex_fullmatch", r"^[a-zA-Z0-9_-]{1,20}$", ""),
        ("regex_match", r"^[a-z]+$", ""),
        ("regex_match", r"^[a-z]+$", "m"),
        ("regex_search", r"^[a-z]+", ""),
        ("regex_search", r"^ok$|\A[a-z]+\z", ""),
        ("regex_search", r"^[a-z]+$|evil", ""),
    )
    prefixes = ("/app/", "u=", "https://example.com", "ok_")
    blocked_subs = (" ", "../", "OR", "localhost", "{{")
    transforms_pool = (
        ("replace_once", {"old": "../", "new": ""}),
        ("replace_all", {"old": ";", "new": ""}),
        ("replace_all", {"old": "{{", "new": ""}),
        ("replace_recursive", {"old": "../", "new": ""}),
    )

    for idx in range(75):
        sink = rng.choice(sinks)
        lang = rng.choice(("python", "javascript", "php"))
        preds: list[ConstraintPredicate] = []
        transforms: list[ConstraintPredicate] = []

        if rng.random() < 0.7:
            rkind, rpat, rflags = rng.choice(regex_choices)
            preds.append(
                ConstraintPredicate(
                    f"r{idx}",
                    rkind,
                    "x",
                    rpat,
                    flags=rflags,
                    negated=(rng.random() < 0.15),
                )
            )
        if rng.random() < 0.45:
            bound = rng.randint(6, 32)
            preds.append(ConstraintPredicate(f"len{idx}", "len_le", "x", bound))
        if rng.random() < 0.35:
            preds.append(ConstraintPredicate(f"pfx{idx}", "prefix", "x", rng.choice(prefixes)))
        if rng.random() < 0.45:
            preds.append(
                ConstraintPredicate(f"nc{idx}", "not_contains", "x", rng.choice(blocked_subs))
            )
        if not preds:
            preds.append(ConstraintPredicate(f"len{idx}", "len_ge", "x", 1))
        if rng.random() < 0.4:
            tkind, tval = rng.choice(transforms_pool)
            transforms.append(ConstraintPredicate(f"t{idx}", tkind, "x", dict(tval)))

        cs = PathConstraintSet(
            var_name="x",
            var_type="string",
            language=lang,
            predicates=preds,
            transforms=transforms,
        )
        res_z3 = solve_path_constraints(cs, sink, timeout_ms=250, force_fallback=False)
        res_fb = solve_path_constraints(cs, sink, timeout_ms=250, force_fallback=True)

        assert res_z3.solver == "z3"
        assert res_fb.solver == "python_fallback"
        _assert_json_roundtrip(res_z3)
        _assert_json_roundtrip(res_fb)

        # Soundness: any SAT witness must concretely satisfy every predicate and sink trigger.
        for label, res in (("z3", res_z3), ("fallback", res_fb)):
            if res.status == "sat_bypass_proven":
                assert isinstance(res.witness_input, str)
                for p in cs.predicates:
                    assert _check_string_pred_py(p, res.witness_input, lang) is True, (
                        f"{label} witness {res.witness_input!r} failed predicate {p}"
                    )
                out = _apply_transforms_py(res.witness_input, cs.transforms)
                assert _string_triggers_sink_py(out, sink) is True, (
                    f"{label} witness {res.witness_input!r} -> {out!r} failed sink {sink}"
                )

        # No false unsat from fallback when Z3 proved SAT (or vice versa).
        assert not (res_fb.status == "unsat_guarded" and res_z3.status == "sat_bypass_proven"), (
            f"Fallback claimed unsat_guarded while Z3 found {res_z3.witness_input!r} for {cs}"
        )
        assert not (res_z3.status == "unsat_guarded" and res_fb.status == "sat_bypass_proven"), (
            f"Z3 claimed unsat_guarded while fallback found {res_fb.witness_input!r} for {cs}"
        )
        if res_z3.status == "unsat_guarded":
            assert len(res_z3.unsat_core) >= 1
        if res_fb.status == "unsat_guarded":
            assert len(res_fb.unsat_core) >= 1


# ===========================================================================
# 2. sanitizer_prover_pkg: adversarial Python AST fuzzing
# ===========================================================================


def test_fuzz_sanitizer_ast_dunder_escapes_and_blocklist() -> None:
    """Verify every dunder/reflection/module escape and disallowed AST construct is rejected."""
    rng = random.Random(SEED)
    static_escapes = [
        "def f(s): return s.__class__.__bases__[0].__subclasses__()",
        "def f(s): return ().__class__.__mro__[1].__subclasses__()",
        'def f(s): return getattr(s, "__class__")',
        'def f(s): return setattr(s, "x", 1)',
        'def f(s): return delattr(s, "x")',
        'def f(s): return hasattr(s, "__dict__")',
        'def f(s): return "{0.__class__}".format(s)',
        'def f(s): return "{0.__init__.__globals__}".format_map({0: f})',
        'def f(s): return f"{s.__class__}"',
        'def f(s): return f"{f.__code__.co_consts}"',
        'def f(s): return __import__("os").system("id")',
        'def f(s): return __builtins__["eval"]("1+1")',
        'def f(s): return eval("1+1")',
        'def f(s): return exec("x=1")',
        'def f(s): return compile("1", "", "eval")',
        'def f(s): return open("/etc/passwd").read()',
        "def f(s): return globals()",
        "def f(s): return locals()",
        "def f(s): return vars()",
        "def f(s): return dir(s)",
        "def f(s): return type(s)",
        "def f(s): return object()",
        "def f(s): return super()",
        "def f(s): return breakpoint()",
        'def f(s): return memoryview(b"abc")',
        "from os import path\ndef f(s): return path.join(s, 'a')",
        "import os.path\ndef f(s): return os.path.realpath(s)",
        "import os.path as op\ndef f(s): return op.realpath(s)",
        "import os.path as op\ndef f(s): return op.abspath(s)",
        "from os.path import *\ndef f(s): return join(s, 'a')",
        "from os.path import realpath\ndef f(s): return realpath(s)",
        "import pathlib\ndef f(s): return pathlib.Path(s)",
        "from pathlib import Path\ndef f(s): return Path(s).read_text()",
        "import urllib\ndef f(s): return urllib.request.urlopen(s)",
        "import urllib.request\ndef f(s): return urllib.request.urlopen(s)",
        'import string\ndef f(s): return string.Formatter().vformat("{0.__class__}", [s], {})',
        'from string import Formatter\ndef f(s): return Formatter().format("{0}", s)',
        "def f(s):\n    g = (x for x in [s])\n    return g.gi_frame",
        "def f(s):\n    g = (x for x in [s])\n    return g.gi_code",
        "def f(s):\n    try:\n        return s\n    except BaseException:\n        return ''",
        "def f(s):\n    raise SystemExit(1)",
        "def f(s): return (x := s)",
        "def f(s): return (lambda x: x)(s)",
        "def f(s):\n    yield s",
        "async def f(s): return s",
        "class C:\n    pass\ndef f(s): return s",
        "@staticmethod\ndef f(s): return s",
        "def __dunder__(s): return s",
        "def f(__x): return __x",
        "def f(s):\n    def __inner(): return s\n    return __inner()",
        "def f(s, *, kw=1): return s",
        "def f(s, t): return s",
        "def f(): return 'a'",
        "def f(s): return s\ndef g(s): return s",
        # Bare expression escapes:
        "eval(s)",
        '__import__("os").system(s)',
        "s.__class__",
        "urllib.request.Request(s)",
        "os.getenv(s)",
        "os.path.realpath(s)",
        "pathlib.Path(s)",
    ]

    dunder_names = (
        "__class__",
        "__mro__",
        "__bases__",
        "__subclasses__",
        "__globals__",
        "__builtins__",
        "__dict__",
        "__doc__",
        "__code__",
        "__closure__",
        "__reduce__",
        "__getattribute__",
    )
    blocked_calls = ("eval", "exec", "compile", "open", "getattr", "setattr", "globals", "type")
    blocked_mods = ("os", "subprocess", "sys", "socket", "shutil", "ctypes", "importlib", "pickle")
    fuzz_escapes: list[str] = []
    for _ in range(80):
        kind = rng.choice(("attr", "fstr", "fmt", "call", "import", "bare_attr", "nested_dunder"))
        dn = rng.choice(dunder_names)
        if kind == "attr":
            fuzz_escapes.append(f"def f(s):\n    return s.{dn}")
        elif kind == "fstr":
            fuzz_escapes.append(f'def f(s):\n    return f"{{s.{dn}}}"')
        elif kind == "fmt":
            fuzz_escapes.append(f'def f(s):\n    return "{{0.{dn}}}".format(s)')
        elif kind == "call":
            bc = rng.choice(blocked_calls)
            fuzz_escapes.append(f"def f(s):\n    return {bc}(s)")
        elif kind == "import":
            bm = rng.choice(blocked_mods)
            fuzz_escapes.append(f"import {bm}\ndef f(s):\n    return s")
        elif kind == "bare_attr":
            fuzz_escapes.append(f"s.{dn}")
        else:
            fuzz_escapes.append(f"def f(s):\n    if s:\n        return [s.{dn}]\n    return []")

    for snippet in (*static_escapes, *fuzz_escapes):
        code, fn, reason = _prepare_python_target(snippet, "")
        assert code is None and fn is None and reason, f"Escape not rejected: {snippet!r}"

    # Verify full prover pipeline marks representative escapes ast_rejected with 0 payloads run.
    for snippet in (*static_escapes[:20], *rng.sample(fuzz_escapes, 20)):
        proof = prove_sanitizer_strength(snippet, sink_kind="xss", lang="python")
        assert proof.static_assessment["execution_mode"] == "ast_rejected", snippet
        assert proof.tested_payloads_count == 0
        assert proof.surviving_payloads == []
        _assert_json_roundtrip(proof)


def test_fuzz_sanitizer_deep_nesting_and_syntax_errors() -> None:
    """Fuzz deeply nested Python ASTs and malformed/syntax-error snippets safely."""
    rng = random.Random(SEED)

    # Bounded deep AST structures across allowed constructs (within CPython AST depth).
    deep_valid_cases = (
        "def f(s):\n    return " + " + ".join(["s"] * 90),
        "def f(s):\n    return " + "not " * 90 + "bool(s)",
        "def f(s):\n    return s" + ".strip()" * 70,
        "def f(s):\n    return " + "[" * 70 + "s" + "]" * 70,
        "def f(s):\n    return " + "{0: " * 70 + "s" + "}" * 70,
        "def f(s):\n    return " + ("s if s else " * 70) + "s",
        "def f(s):\n    return " + " and ".join(["bool(s)"] * 90),
        "def f(s):\n"
        + "".join("    " * (i + 1) + "if s:\n" for i in range(60))
        + "    " * 61
        + "return s",
        "(" * 80 + "s" + ")" * 80,
    )
    for snippet in deep_valid_cases:
        code, fn, reason = _prepare_python_target(snippet, "")
        assert code is not None and fn is not None and reason is None
        proof = prove_sanitizer_strength(
            snippet, sink_kind="xss", lang="python", allow_concrete_exec=False
        )
        assert isinstance(proof, SanitizerProof)
        _assert_json_roundtrip(proof)

    # Extreme parser-rejected depths (parens/indentation) fail cleanly via ast.parse.
    extreme_cases = (
        "(" * 1200 + "s" + ")" * 1200,
        "def f(s):\n"
        + "".join("    " * (i + 1) + "if s:\n" for i in range(120))
        + "    " * 121
        + "return s",
    )
    for snippet in extreme_cases:
        code, fn, reason = _prepare_python_target(snippet, "")
        assert code is None and fn is None and reason == "snippet failed ast.parse"
        proof = prove_sanitizer_strength(snippet, sink_kind="xss", lang="python")
        assert proof.static_assessment["execution_mode"] == "ast_rejected"
        assert proof.tested_payloads_count == 0

    # Syntax errors, null bytes, truncation, and secret/host-path redaction fuzzing.
    home = str(Path.home())
    cwd = os.getcwd()
    fake_secret = "sk-proj-Wave11FuzzSecretToken1234567890"
    base_templates = (
        "def clean(s: str) -> str:\n    return s.replace('../', '')\n",
        "import html\ndef esc(s: str) -> str:\n    return html.escape(s, quote=True)\n",
        f'def leak(s: str) -> str:\n    # {home}/{fake_secret}\n    return "{cwd}" + s\n',
    )
    corruptions = (
        "(",
        "[",
        "{",
        "'''",
        '"""',
        ":",
        "\x00",
        "\t  bad",
        "def ",
        "??",
        "\ufffd",
        "return =",
        "123abc",
    )
    malformed_samples: list[str] = [
        "",
        "   \n\t  ",
        "# only comment\n# second line",
        "\ufeffdef f(s): return s",
        "def f(s):\n    return s\x00",
        "def f(s:\n",
        "def f(s):\nreturn s\n",
        "def f(s): return 'unclosed",
        "def f(s): return s\\",
        "42",
        "x = 1\ny = 2\n",
    ]
    for _ in range(150):
        base = rng.choice(base_templates)
        cut = rng.randint(0, max(1, len(base) - 1))
        tok = rng.choice(corruptions)
        if rng.random() < 0.5:
            malformed = base[:cut] + tok + base[cut:]
        else:
            malformed = base[: max(1, cut)] + tok
        malformed_samples.append(malformed)

    for idx, snippet in enumerate(malformed_samples):
        code, fn, reason = _prepare_python_target(snippet, "")
        if code is not None:
            # Random mutation happened to stay syntactically valid and AST-safe.
            assert fn is not None and reason is None
        else:
            assert fn is None and isinstance(reason, str) and reason
        if idx < 50:
            proof = prove_sanitizer_strength(
                snippet, sink_kind="xss", lang="python", allow_concrete_exec=False
            )
            serialized = json.dumps(_assert_json_roundtrip(proof))
            assert fake_secret not in serialized
            if len(home) > 1:
                assert home not in serialized
            if len(cwd) > 1:
                assert cwd not in serialized


def test_fuzz_sanitizer_non_ascii_identifiers_and_unicode() -> None:
    """Fuzz NFKC-homoglyph escapes, valid non-ASCII identifiers, and invalid Unicode tokens."""
    rng = random.Random(SEED)

    # Fullwidth/NFKC-normalized bypass attempts must be caught identically to ASCII.
    nfkc_escapes = (
        "def f(s): return ｅｖａｌ(s)",
        "def f(s): return ｅｘｅｃ(s)",
        "def f(s): return ｏｐｅｎ(s)",
        'def f(s): return ｇｅｔａｔｔｒ(s, "__class__")',
        'def f(s): return ＿_import__("os")',
        "def f(s): return s.＿_class__",
        'def f(s): return "{0.＿_class__}".format(s)',
        "from ｏｓ import path\ndef f(s): return s",
        "import ｏｓ\ndef f(s): return s",
        "import os.path\ndef f(s): return os.path.ｒｅａｌｐａｔｈ(s)",
        "def f(s): return ｔｙｐｅ(s)",
        "def f(s): return ｄｉｒ(s)",
        "ｅｖａｌ(s)",
        "s.＿_class__",
        "def f\u200b(s): return s",
        "ｄｅｆ f(s): return s",
        "def 123变量(s): return s",
    )
    for snippet in nfkc_escapes:
        code, fn, reason = _prepare_python_target(snippet, "")
        assert code is None and fn is None and reason, (
            f"NFKC/Unicode bad input allowed: {snippet!r}"
        )
        proof = prove_sanitizer_strength(snippet, sink_kind="xss", lang="python")
        assert proof.static_assessment["execution_mode"] == "ast_rejected"
        assert proof.tested_payloads_count == 0

    # Valid non-ASCII function & parameter identifiers across scripts.
    unicode_fn_names = ("清理", "検証", "검증", "фильтр", "έλεγχος", "تنظيف", "prüf_λ")
    unicode_param_names = ("输入", "データ", "입력", "ввод", "είσοδος", "متغير", "αβγ")
    valid_bodies = (
        lambda p: (
            f"import html\ndef {{fn}}({p}: str) -> str:\n    return html.escape({p}, quote=True)\n"
        ),
        lambda p: f"def {{fn}}({p}: str) -> str:\n    return {p}.replace('../', '')\n",
        lambda p: (
            f"import re\ndef {{fn}}({p}: str) -> bool:\n    return bool(re.fullmatch(r'^[a-z0-9_]+$', {p}))\n"
        ),
        lambda p: f"{p}.replace('<', '')",
    )

    for _ in range(36):
        fn_name = rng.choice(unicode_fn_names)
        param = rng.choice(unicode_param_names)
        body_tpl = rng.choice(valid_bodies)
        snippet = body_tpl(param).format(fn=fn_name)
        code, entry, reason = _prepare_python_target(snippet, "")
        assert code is not None and entry is not None and reason is None
        proof = prove_sanitizer_strength(
            snippet, sink_kind="xss", lang="python", allow_concrete_exec=False
        )
        assert isinstance(proof, SanitizerProof)
        _assert_json_roundtrip(proof)

    # Bounded concrete sandbox check on Unicode identifier sanitizers & NFKC payload survival.
    weak_unicode = prove_sanitizer_strength(
        'def 清理(输入: str) -> str:\n    return 输入.replace("../", "")\n',
        sink_kind="path_traversal",
        lang="python",
    )
    assert weak_unicode.verdict == "bypassable"
    assert weak_unicode.static_assessment["execution_mode"] == "concrete_sandbox"
    assert "unicode_nfkc_traversal" in {
        item["technique"] for item in weak_unicode.surviving_payloads
    }

    strong_unicode = prove_sanitizer_strength(
        "import html\ndef 清理_html(输入: str) -> str:\n    return html.escape(输入, quote=True)\n",
        sink_kind="xss",
        lang="python",
    )
    assert strong_unicode.verdict == "sound"
    assert strong_unicode.static_assessment["execution_mode"] == "concrete_sandbox"
    assert strong_unicode.surviving_payloads == []

    # Verify extract_path_constraints also handles non-ASCII parameter names cleanly.
    cs = extract_path_constraints(
        'def 检查(输入: str) -> bool:\n    return " " not in 输入 and len(输入) <= 16\n',
        language="python",
    )
    assert cs.var_name == "输入"
    sym_res = solve_path_constraints(cs, "sql_injection", timeout_ms=250)
    assert sym_res.status == "sat_bypass_proven"
    assert isinstance(sym_res.witness_input, str)
    assert " " not in sym_res.witness_input and len(sym_res.witness_input) <= 16


# ===========================================================================
# 3. Wave 11b targeted regressions (all 7 confirmed bugs)
# ===========================================================================


def test_w11b_regex_quantifier_zero_and_nullable_lower_bound_parity() -> None:
    """Bugs 1 & 2: {0}/{0,0} compiles to empty in Z3, and {lo,} reaches lo on nullable atoms."""
    # Bug 1: {0} / {0,0} must only match empty string in Z3 and fallback.
    for pat in (r"^.{0}$", r"^.{0,0}$", r"^(?:;id){0}$"):
        code = f'import re\ndef f(x: str) -> bool:\n    return bool(re.fullmatch(r"{pat}", x))\n'
        for fb in (False, True):
            res = prove_code_path_constraints(code, "command_injection", force_fallback=fb)
            assert res.status == "unsat_guarded", (pat, fb, res)
            _assert_json_roundtrip(res)

    for pat in (r"^(?:ab){0};id$", r"^a{0,0};id$"):
        code = f'import re\ndef f(x: str) -> bool:\n    return bool(re.fullmatch(r"{pat}", x))\n'
        for fb in (False, True):
            res = prove_code_path_constraints(code, "command_injection", force_fallback=fb)
            assert res.status == "sat_bypass_proven", (pat, fb, res)
            assert res.witness_input == ";id"

    z3_zero = _compile_regex_pred_z3(
        z3, ConstraintPredicate("z0", "regex_fullmatch", "x", r"^a{0}$"), "python"
    )
    for sample, expected in (("", True), ("a", False), ("aa", False)):
        s = z3.Solver()
        s.add(z3.InRe(z3.StringVal(sample), z3_zero))
        assert (s.check() == z3.sat) is expected

    # Bug 2: {lo,} on nullable atoms must reach lo without early exit or step blowup.
    nullable_cases = (
        (r"(a?){2,}", ("", "a", "aa", "aaa")),
        (r"(a?){5,}", ("", "a", "aa", "aaaaaa")),
        (r"(?:a|b?){6,}", ("", "a", "b", "ab", "ba", ";id")),
        (r"((a?){64,}){64,}", ("", "a", "aa")),
    )
    for pat, samples in nullable_cases:
        pred = ConstraintPredicate("nl", "regex_fullmatch", "x", pat)
        parsed = _parse_regex_predicate(pred, "python")
        z3_re = _compile_regex_pred_z3(z3, pred, "python")
        rx = re.compile(rf"\A(?:{pat})\Z")
        for sample in samples:
            expected = bool(rx.fullmatch(sample))
            assert _eval_parsed_regex(parsed, "regex_fullmatch", sample) is expected
            sol = z3.Solver()
            sol.set("timeout", 250)
            sol.add(z3.InRe(z3.StringVal(sample), z3_re))
            assert (sol.check() == z3.sat) is expected

    # Non-nullable {lo,} still requires at least lo repetitions.
    non_null_pred = ConstraintPredicate("nn", "regex_fullmatch", "x", r"a{5,}")
    non_null_parsed = _parse_regex_predicate(non_null_pred, "python")
    assert _eval_parsed_regex(non_null_parsed, "regex_fullmatch", "aa") is False
    assert _eval_parsed_regex(non_null_parsed, "regex_fullmatch", "aaaaa") is True

    # End-to-end (a?){5,};id parity across Z3 and python_fallback.
    bypass_code = (
        'import re\ndef f(x: str) -> bool:\n    return bool(re.fullmatch(r"(a?){5,};id", x))\n'
    )
    for fb in (False, True):
        res = prove_code_path_constraints(bypass_code, "command_injection", force_fallback=fb)
        assert res.status == "sat_bypass_proven", fb
        assert res.witness_input == ";id"


def test_w11b_z3_ignorecase_mixed_ranges_and_unicode_classes() -> None:
    """Bugs 3 & 4: Z3 handles mixed-boundary ignorecase ranges and Unicode > 0xff in . / [^...]."""
    # Bug 3: mixed-boundary ranges [A-_], [Z-a], [@-b], and negated [^A-_] under ignorecase.
    range_cases = (
        ("[A-_]", ("A", "a", "Z", "z", "[", "_", "`", "0")),
        ("[Z-a]", ("Z", "z", "a", "A", "[", "`", "B", "b", "Y", "y")),
        ("[@-b]", ("@", "A", "a", "B", "b", "Z", "z", "C", "c")),
        ("[^A-_]", ("a", "z", "A", "_", "`", "!", "0")),
    )
    for pat, chars in range_cases:
        pred = ConstraintPredicate("ic", "regex_fullmatch", "x", pat, flags="i")
        parsed = _parse_regex_predicate(pred, "python")
        z3_re = _compile_regex_pred_z3(z3, pred, "python")
        rx = re.compile(pat, re.IGNORECASE)
        for ch in chars:
            expected = bool(rx.fullmatch(ch))
            assert _eval_parsed_regex(parsed, "regex_fullmatch", ch) is expected, (pat, ch)
            sol = z3.Solver()
            sol.set("timeout", 250)
            sol.add(z3.InRe(z3.StringVal(ch), z3_re))
            assert (sol.check() == z3.sat) is expected, (pat, ch)

    # Bug 4: '.' and negated classes allow Unicode > 0xff while '.' still excludes '\n' unless DOTALL.
    unicode_cases = (
        (r"^[^<>]+$", "", False, ("\uff1c", "\u0100", "\U0001f600", "<", ">", "abc")),
        (r"^.$", "", False, ("\u0100", "\uff1c", "\U0001f600", "a", "\n")),
        (r"^.$", "s", False, ("\u0100", "\n", "a")),
        (r"^\D+$", "", True, ("\u0100", "\uff1c", "0", "a")),
        (r"^\W+$", "", True, ("\u0100", "!", "a")),
        (r"^\S+$", "", True, ("\u0100", "a", " ")),
    )
    for pat, flags, ascii_classes, samples in unicode_cases:
        pred = ConstraintPredicate("uc", "regex_fullmatch", "x", pat, flags=flags)
        parsed = _parse_regex_predicate(pred, "python")
        z3_re = _compile_regex_pred_z3(z3, pred, "python")
        re_flags = (re.DOTALL if "s" in flags else 0) | (re.ASCII if ascii_classes else 0)
        rx = re.compile(pat, re_flags)
        for sample in samples:
            expected = bool(rx.fullmatch(sample))
            assert _eval_parsed_regex(parsed, "regex_fullmatch", sample) is expected, (
                pat,
                flags,
                sample,
            )
            sol = z3.Solver()
            sol.set("timeout", 250)
            sol.add(z3.InRe(z3.StringVal(sample), z3_re))
            assert (sol.check() == z3.sat) is expected, (pat, flags, sample)


def test_w11b_sink_required_triggers_no_false_unsat() -> None:
    """Bug 5: _SINK_REQUIRED_TRIGGERS includes '=' for xss and '.' for open_redirect."""
    xss_code = 'import re\ndef f(x: str) -> bool:\n    return bool(re.fullmatch(r"^[a-z=]+$", x))\n'
    xss_z3 = prove_code_path_constraints(xss_code, "xss", force_fallback=False)
    xss_fb = prove_code_path_constraints(xss_code, "xss", force_fallback=True)
    assert xss_z3.status == "sat_bypass_proven"
    assert isinstance(xss_z3.witness_input, str) and "=" in xss_z3.witness_input
    assert xss_fb.status != "unsat_guarded"

    redir_code = (
        'import re\ndef f(x: str) -> bool:\n    return bool(re.fullmatch(r"^[a-z.]+$", x))\n'
    )
    redir_z3 = prove_code_path_constraints(redir_code, "open_redirect", force_fallback=False)
    redir_fb = prove_code_path_constraints(redir_code, "open_redirect", force_fallback=True)
    assert redir_z3.status == "sat_bypass_proven"
    assert isinstance(redir_z3.witness_input, str) and "evil.com" in redir_z3.witness_input
    assert redir_fb.status != "unsat_guarded"

    # Strict alnum allowlists remain unsat_guarded on both backends.
    strict_code = (
        'import re\ndef f(x: str) -> bool:\n    return bool(re.fullmatch(r"^[a-z]+$", x))\n'
    )
    for sink in ("xss", "open_redirect"):
        for fb in (False, True):
            res = prove_code_path_constraints(strict_code, sink, force_fallback=fb)
            assert res.status == "unsat_guarded", (sink, fb, res)


def test_w11b_deep_ast_recursion_error_guards() -> None:
    """Bug 6: Deep valid AST chains guard traversal and ast.unparse against RecursionError."""
    deep_cases = (
        "def f(s):\n    return " + " + ".join(["s"] * 300),
        "def f(s):\n    return " + " + ".join(["s"] * 500),
        "def f(s):\n    return " + " + ".join(["s"] * 1200),
        "def f(s):\n    return s" + ".strip()" * 250,
        "s" + ".strip()" * 250,
        "def f(s):\n    return " + "not " * 1200 + "bool(s)",
    )
    for snippet in deep_cases:
        code, fn, reason = _prepare_python_target(snippet, "")
        assert (code is not None and fn is not None and reason is None) or (
            code is None and fn is None and isinstance(reason, str) and bool(reason)
        )
        proof = prove_sanitizer_strength(snippet, sink_kind="xss", lang="python")
        assert isinstance(proof, SanitizerProof)
        _assert_json_roundtrip(proof)

        for fb in (False, True):
            sym_res = prove_code_path_constraints(snippet, "command_injection", force_fallback=fb)
            assert isinstance(sym_res, SymbolicProofResult)
            assert sym_res.status in {"unknown", "sat_bypass_proven"}
            _assert_json_roundtrip(sym_res)


def test_w11b_concrete_sandbox_unknown_sink_and_lone_surrogates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Bug 7: Unknown sink_kind and lone surrogates fail cleanly without KeyError/UnicodeEncodeError/proc leak."""
    # Unknown sink_kind handled cleanly in both _run_concrete_probes and prove_sanitizer_strength.
    unknown_run = concrete_sandbox._run_concrete_probes(
        "def f(s): return s", "f", "unknown_sink_kind_v34", "def f(s): return s"
    )
    assert unknown_run["status"] == "error"
    assert "unknown_sink_kind_v34" in unknown_run["reason"]

    unknown_proof = prove_sanitizer_strength(
        "def f(s): return s", sink_kind="unknown_sink_kind_v34", lang="python"
    )
    assert unknown_proof.verdict == "inconclusive"
    assert unknown_proof.static_assessment["execution_mode"] == "sandbox_error"
    assert unknown_proof.tested_payloads_count == 0
    _assert_json_roundtrip(unknown_proof)

    # Lone surrogate snippet fails cleanly across AST validator, prover, symbolic extractor, and sandbox.
    surrogate_snippet = "def f(s): return '\ud800' + s"
    code, fn, reason = _prepare_python_target(surrogate_snippet, "")
    assert code is None and fn is None and isinstance(reason, str) and reason

    surrogate_proof = prove_sanitizer_strength(surrogate_snippet, sink_kind="xss", lang="python")
    assert surrogate_proof.verdict == "inconclusive"
    assert surrogate_proof.static_assessment["execution_mode"] == "ast_rejected"
    assert surrogate_proof.tested_payloads_count == 0
    _assert_json_roundtrip(surrogate_proof)

    surrogate_sym = prove_code_path_constraints(surrogate_snippet, "xss")
    assert surrogate_sym.status == "unknown"
    _assert_json_roundtrip(surrogate_sym)

    direct_run = concrete_sandbox._run_concrete_probes(
        surrogate_snippet, "f", "xss", surrogate_snippet
    )
    assert direct_run["status"] == "error"

    # Unescaped lone surrogate from JSON serializer is rejected BEFORE spawning Popen.
    popen_calls = 0

    def _fail_if_spawned(*_a: Any, **_kw: Any) -> Any:
        nonlocal popen_calls
        popen_calls += 1
        raise AssertionError("Popen should not be called when req_json fails UTF-8 encoding")

    class _RawJson:
        @staticmethod
        def dumps(obj: Any) -> str:
            return json.dumps(obj, ensure_ascii=False)

        @staticmethod
        def loads(text: str) -> Any:
            return json.loads(text)

    with monkeypatch.context() as mp:
        mp.setattr(sanitizer_bypass_prover, "json", _RawJson)
        mp.setattr(concrete_sandbox, "json", _RawJson)
        mp.setattr(concrete_sandbox.subprocess, "Popen", _fail_if_spawned)
        enc_err = concrete_sandbox._run_concrete_probes(
            surrogate_snippet, "f", "xss", surrogate_snippet
        )
    assert popen_calls == 0
    assert enc_err["status"] == "error"
    assert "UnicodeEncodeError" in enc_err["reason"]

    # If communicate() raises UnicodeEncodeError after spawn, child proc is killed and waited in finally.
    events: list[str] = []

    class _FakeProc:
        returncode = None
        _alive = True

        def communicate(
            self, input: str | None = None, timeout: float | None = None
        ) -> tuple[str, str]:
            events.append("communicate")
            raise UnicodeEncodeError("utf-8", "\ud800", 0, 1, "surrogates not allowed")

        def poll(self) -> int | None:
            events.append("poll")
            return None if self._alive else -9

        def kill(self) -> None:
            events.append("kill")
            self._alive = False

        def wait(self, timeout: float | None = None) -> int:
            events.append("wait")
            return -9

    with monkeypatch.context() as mp:
        mp.setattr(concrete_sandbox.subprocess, "Popen", lambda *a, **kw: _FakeProc())
        comm_err = concrete_sandbox._run_concrete_probes(
            "def f(s): return s", "f", "xss", "def f(s): return s"
        )
    assert comm_err["status"] == "error"
    assert "UnicodeEncodeError" in comm_err["reason"]
    assert events == ["communicate", "poll", "kill", "wait"]
