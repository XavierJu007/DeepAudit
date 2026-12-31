"""Unit and integration tests for ShadowLens v31.0 symbolic_constraint_prover."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from app.services.audit_engine.sanitizer_bypass_prover import prove_sanitizer_strength
from app.services.audit_engine.symbolic_constraint_prover import (
    ConstraintPredicate,
    PathConstraintSet,
    SymbolicProofResult,
    extract_path_constraints,
    prove_code_path_constraints,
    solve_path_constraints,
)


def _assert_json_safe(res: SymbolicProofResult) -> dict[str, object]:
    payload = res.to_dict()
    encoded = json.dumps(payload)
    decoded = json.loads(encoded)
    assert set(decoded.keys()) == {
        "status",
        "solver",
        "witness_input",
        "unsat_core",
        "sink_kind",
        "predicates_count",
        "elapsed_ms",
        "notes",
        "reason",
    }
    return decoded


@pytest.mark.parametrize("force_fallback,expected_solver", [(False, "z3"), (True, "python_fallback")])
def test_compound_sqli_nospace_length_bypass(force_fallback: bool, expected_solver: str) -> None:
    code = (
        "def allow_query(x: str) -> bool:\n"
        '    return " " not in x and len(x) <= 24\n'
    )
    res = prove_code_path_constraints(code, "sql_injection", force_fallback=force_fallback)
    assert res.status == "sat_bypass_proven"
    assert res.solver == expected_solver
    assert isinstance(res.witness_input, str)
    assert " " not in res.witness_input
    assert len(res.witness_input) <= 24
    assert "'" in res.witness_input
    assert res.predicates_count == 2
    assert res.unsat_core == []
    _assert_json_safe(res)


def test_z3_synthesizes_novel_sqli_witness_when_canonical_excluded() -> None:
    code = (
        "def filter_param(x: str) -> bool:\n"
        '    return x.startswith("u=") and " " not in x and "OR" not in x and len(x) <= 10\n'
    )
    res = prove_code_path_constraints(code, "sql_injection", force_fallback=False)
    assert res.status == "sat_bypass_proven"
    assert res.solver == "z3"
    assert isinstance(res.witness_input, str)
    w = res.witness_input
    assert w.startswith("u=")
    assert " " not in w
    assert "OR" not in w
    assert len(w) <= 10
    assert "'" in w
    assert any(tok in w for tok in ("--", "/*", ";", "1=1"))


@pytest.mark.parametrize("force_fallback,expected_solver", [(False, "z3"), (True, "python_fallback")])
@pytest.mark.parametrize("sink_kind", ["sql_injection", "command_injection", "path_traversal", "regex_validation"])
def test_anchored_allowlist_regex_unsat_guarded(
    force_fallback: bool,
    expected_solver: str,
    sink_kind: str,
) -> None:
    code = (
        "import re\n"
        "def valid_id(x: str) -> bool:\n"
        '    return bool(re.fullmatch(r"^[a-zA-Z0-9_]+$", x))\n'
    )
    res = prove_code_path_constraints(code, sink_kind, force_fallback=force_fallback)
    assert res.status == "unsat_guarded"
    assert res.solver == expected_solver
    assert res.witness_input is None
    assert len(res.unsat_core) >= 1
    assert any("regex_fullmatch" in item for item in res.unsat_core)
    _assert_json_safe(res)


@pytest.mark.parametrize("force_fallback,expected_solver", [(False, "z3"), (True, "python_fallback")])
def test_unanchored_and_trailing_newline_regex_bypasses(force_fallback: bool, expected_solver: str) -> None:
    # Missing '$' lets arbitrary suffix follow letters.
    unanchored = (
        "import re\n"
        "def check(x: str) -> bool:\n"
        '    return bool(re.search(r"^[a-z]+", x))\n'
    )
    res_cmd = prove_code_path_constraints(unanchored, "command_injection", force_fallback=force_fallback)
    assert res_cmd.status == "sat_bypass_proven"
    assert res_cmd.solver == expected_solver
    assert isinstance(res_cmd.witness_input, str)
    assert re.search(r"^[a-z]+", res_cmd.witness_input)
    assert any(ch in res_cmd.witness_input for ch in (";", "|", "&", "\n", "$(", "`"))

    # Python re.match(r"^[a-z]+$", x) allows trailing '\n' before end-of-string.
    dollar_nl = (
        "import re\n"
        "def check_nl(x: str) -> bool:\n"
        '    return bool(re.match(r"^[a-z]+$", x))\n'
    )
    res_nl = prove_code_path_constraints(dollar_nl, "regex_validation", force_fallback=force_fallback)
    assert res_nl.status == "sat_bypass_proven"
    assert res_nl.solver == expected_solver
    assert isinstance(res_nl.witness_input, str)
    assert re.match(r"^[a-z]+$", res_nl.witness_input)
    assert "\n" in res_nl.witness_input

    # Multiline flag allows newline + injected shell command.
    multiline = (
        "import re\n"
        "def check_ml(x: str) -> bool:\n"
        '    return bool(re.match(r"^[a-z]+$", x, re.MULTILINE))\n'
    )
    res_ml = prove_code_path_constraints(multiline, "command_injection", force_fallback=force_fallback)
    assert res_ml.status == "sat_bypass_proven"
    assert isinstance(res_ml.witness_input, str)
    assert re.match(r"^[a-z]+$", res_ml.witness_input, re.MULTILINE)
    assert "\n" in res_ml.witness_input


def test_multilang_regex_anchor_semantics() -> None:
    # JS without /m: '$' is strictly anchored.
    js_strict = prove_code_path_constraints(
        "const ok = (s) => /^[a-z0-9_]+$/.test(s);",
        "command_injection",
        language="javascript",
    )
    assert js_strict.status == "unsat_guarded"
    assert js_strict.unsat_core

    # JS with /m: multiline bypassable.
    js_ml = prove_code_path_constraints(
        "const ok = (s) => /^[a-z0-9_]+$/m.test(s);",
        "command_injection",
        language="javascript",
    )
    assert js_ml.status == "sat_bypass_proven"
    assert isinstance(js_ml.witness_input, str)
    assert "\n" in js_ml.witness_input

    # Go strict vs unanchored.
    go_strict = prove_code_path_constraints(
        'ok, _ := regexp.MatchString("^[a-z0-9_]+$", name)',
        "sql_injection",
        language="go",
    )
    assert go_strict.status == "unsat_guarded"

    go_unanchored = prove_code_path_constraints(
        'ok, _ := regexp.MatchString("[a-z]+", name)',
        "sql_injection",
        language="go",
    )
    assert go_unanchored.status == "sat_bypass_proven"

    # PHP without /D allows trailing newline; with /D is strict.
    php_weak = prove_code_path_constraints(
        'return preg_match("/^[a-z]+$/", $x) === 1;',
        "regex_validation",
        language="php",
    )
    assert php_weak.status == "sat_bypass_proven"

    php_strict = prove_code_path_constraints(
        'return preg_match("/^[a-z]+$/D", $x) === 1;',
        "regex_validation",
        language="php",
    )
    assert php_strict.status == "unsat_guarded"

    # Java Matcher.find() is unanchored.
    java_find = prove_code_path_constraints(
        'boolean ok = Pattern.compile("^[a-z]+").matcher(s).find();',
        "path_traversal",
        language="java",
    )
    assert java_find.status == "sat_bypass_proven"


@pytest.mark.parametrize("force_fallback,expected_solver", [(False, "z3"), (True, "python_fallback")])
def test_single_pass_replace_traversal_witness(force_fallback: bool, expected_solver: str) -> None:
    code = (
        "def clean_path(x: str) -> str:\n"
        '    return x.replace("../", "")\n'
    )
    res = prove_code_path_constraints(code, "path_traversal", force_fallback=force_fallback)
    assert res.status == "sat_bypass_proven"
    assert res.solver == expected_solver
    assert isinstance(res.witness_input, str)
    # Concrete execution of single-pass replace must leave '../' intact.
    transformed = res.witness_input.replace("../", "")
    assert "../" in transformed or "..\\" in transformed
    assert "....//" in res.witness_input or "..././" in res.witness_input
    _assert_json_safe(res)


def test_recursive_replace_does_not_claim_literal_dotdot_survives() -> None:
    code = (
        "def clean_loop(x: str) -> str:\n"
        '    while "../" in x:\n'
        '        x = x.replace("../", "")\n'
        "    return x\n"
    )
    cs = extract_path_constraints(code)
    assert any(t.kind == "replace_recursive" for t in cs.transforms)
    res = solve_path_constraints(cs, "path_traversal", force_fallback=False)
    assert res.status == "sat_bypass_proven"
    assert isinstance(res.witness_input, str)
    after = res.witness_input
    while "../" in after:
        after = after.replace("../", "")
    assert "../" not in after
    assert any(tok in after for tok in ("..\\", "..;", "\x00"))


@pytest.mark.parametrize("force_fallback,expected_solver", [(False, "z3"), (True, "python_fallback")])
def test_numeric_business_logic_constraints(force_fallback: bool, expected_solver: str) -> None:
    # Unbounded qty allows negative/zero total.
    unbounded = (
        "def checkout(price: int, qty: int) -> int:\n"
        "    amount = price * qty\n"
        "    return amount\n"
    )
    res_sat = prove_code_path_constraints(unbounded, "negative_amount", force_fallback=force_fallback)
    assert res_sat.status == "sat_bypass_proven"
    assert res_sat.solver == expected_solver
    assert isinstance(res_sat.witness_input, dict)
    assert res_sat.witness_input["price"] * res_sat.witness_input["qty"] < 0
    _assert_json_safe(res_sat)

    # Discount can exceed subtotal even with positive price & qty.
    discount_code = (
        "def checkout(price: int, qty: int, discount: int) -> bool:\n"
        "    if price <= 0 or qty <= 0 or discount < 0:\n"
        "        return False\n"
        "    total = price * qty - discount\n"
        "    return total\n"
    )
    res_disc = prove_code_path_constraints(discount_code, "negative_amount", force_fallback=force_fallback)
    assert res_disc.status == "sat_bypass_proven"
    assert isinstance(res_disc.witness_input, dict)
    w = res_disc.witness_input
    assert w["price"] > 0 and w["qty"] > 0 and w["discount"] >= 0
    assert w["price"] * w["qty"] - w["discount"] < 0

    # Strictly bounded positive inputs guarantee positive amount (unsat_guarded).
    guarded = (
        "def checkout(price: int, qty: int) -> bool:\n"
        "    if price <= 0 or qty <= 0:\n"
        "        return False\n"
        "    amount = price * qty\n"
        "    return amount > 0\n"
    )
    res_unsat = prove_code_path_constraints(guarded, "business_logic", force_fallback=force_fallback)
    assert res_unsat.status == "unsat_guarded"
    assert res_unsat.solver == expected_solver
    assert res_unsat.witness_input is None
    assert len(res_unsat.unsat_core) >= 2

    # 32-bit overflow bounded vs unbounded.
    bounded_ovf = (
        "def calc(price: int, qty: int) -> bool:\n"
        "    if not (0 <= price <= 100 and 0 <= qty <= 100):\n"
        "        return False\n"
        "    amount = price * qty\n"
        "    return amount >= 0\n"
    )
    res_ovf_ok = prove_code_path_constraints(bounded_ovf, "integer_overflow", force_fallback=force_fallback)
    assert res_ovf_ok.status == "unsat_guarded"
    assert res_ovf_ok.unsat_core

    unbounded_ovf = (
        "def calc(price: int, qty: int) -> int:\n"
        "    amount = price * qty\n"
        "    return amount\n"
    )
    res_ovf_bad = prove_code_path_constraints(unbounded_ovf, "integer_overflow", force_fallback=force_fallback)
    assert res_ovf_bad.status == "sat_bypass_proven"
    assert isinstance(res_ovf_bad.witness_input, dict)
    prod = res_ovf_bad.witness_input["price"] * res_ovf_bad.witness_input["qty"]
    assert prod > (1 << 31) - 1 or prod < -(1 << 31)


def test_numeric_modulo_and_int_cast() -> None:
    code = (
        "def bucket(raw: str) -> bool:\n"
        "    x = int(raw)\n"
        "    rem = x % 10\n"
        "    return rem >= 0\n"
    )
    res = prove_code_path_constraints(code, "negative_amount", force_fallback=False)
    assert res.status == "unsat_guarded"
    assert res.unsat_core


def test_sanitizer_bypass_prover_integration_and_redaction() -> None:
    path_proof = prove_sanitizer_strength(
        'def clean_path(s: str) -> str:\n    return s.replace("../", "")\n',
        sink_kind="path_traversal",
        lang="python",
    )
    assert path_proof.verdict == "bypassable"
    assert path_proof.symbolic_proof is not None
    assert path_proof.symbolic_proof["status"] == "sat_bypass_proven"
    assert path_proof.symbolic_proof["solver"] == "z3"
    d = path_proof.to_dict()
    assert d["symbolic_proof"]["status"] == "sat_bypass_proven"
    assert isinstance(d["symbolic_proof"]["witness_input"], str)

    sound_proof = prove_sanitizer_strength(
        'import re\ndef ok(s: str) -> bool:\n    return bool(re.fullmatch(r"[a-z0-9_-]{1,32}", s, re.ASCII))\n',
        sink_kind="regex_validation",
        lang="python",
    )
    assert sound_proof.verdict == "sound"
    assert sound_proof.symbolic_proof is not None
    assert sound_proof.symbolic_proof["status"] == "unsat_guarded"
    assert sound_proof.symbolic_proof["unsat_core"]

    # Ensure secrets / host paths never leak into symbolic_proof.
    home = str(Path.home())
    token = "sk-proj-9876543210abcdefghijklmnop"
    leak_proof = prove_sanitizer_strength(
        f'def leak(s: str) -> str:\n    return "{home}/secret/{token}:" + s\n',
        sink_kind="xss",
        lang="python",
    )
    serialized = json.dumps(leak_proof.to_dict())
    assert token not in serialized
    assert home not in serialized


def test_timeout_unsupported_and_no_code_execution(tmp_path: Path) -> None:
    sentinel = tmp_path / "never_created"
    evil = (
        "import os\n"
        "def run(x: str) -> bool:\n"
        f'    os.system("touch {sentinel}")\n'
        '    return " " not in x\n'
    )
    res = prove_code_path_constraints(evil, "sql_injection")
    assert not sentinel.exists()
    assert res.status == "sat_bypass_proven"

    # Unsupported lookahead regex falls back safely instead of crashing.
    lookahead = (
        "import re\n"
        "def check(x: str) -> bool:\n"
        '    return bool(re.fullmatch(r"(?=.*[a-z])[a-z0-9]+", x))\n'
    )
    res_la = prove_code_path_constraints(lookahead, "sql_injection")
    assert res_la.status == "unknown"
    assert res_la.notes

    # Excessive quantifier bound is rejected safely without memory blowup.
    huge_q = (
        "import re\n"
        "def check(x: str) -> bool:\n"
        '    return bool(re.fullmatch(r"[a-z]{1,10000}", x))\n'
    )
    res_hq = prove_code_path_constraints(huge_q, "sql_injection")
    assert res_hq.status == "unknown"

    # Empty constraints / opaque guard returns unknown cleanly.
    res_empty = prove_code_path_constraints("def f(x): return x", "sql_injection")
    assert res_empty.status == "unknown"
    assert res_empty.predicates_count == 0

    res_opaque = prove_code_path_constraints("def f(x): return external_guard(x)", "sql_injection")
    assert res_opaque.status == "unknown"

    # Explicit unknown predicate kind triggers safe fallback.
    weird_cs = PathConstraintSet(
        var_name="x",
        predicates=[ConstraintPredicate("p1", "custom_opaque", "x", value="foo")],
    )
    res_weird = solve_path_constraints(weird_cs, "sql_injection", timeout_ms=50)
    assert res_weird.status == "unknown"
    assert any("z3 fallback" in n for n in res_weird.notes)
