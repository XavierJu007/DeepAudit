"""Concrete IR evaluators and deterministic pure-Python fallback solver backend."""

from __future__ import annotations

import time
from typing import Any

from . import _sp_attr
from .models import (
    _INT32_MAX,
    _INT32_MIN,
    _SINK_REQUIRED_TRIGGERS,
    _STRING_CANDIDATES,
    ConstraintPredicate,
    PathConstraintSet,
    SymbolicProofResult,
    _numeric_target_and_inputs,
    _UnsupportedConstraint,
)
from .regex_engine import (
    _eval_parsed_regex,
    _node_allows_char,
    _parse_regex_predicate,
    _regex_is_strictly_anchored,
)


def _apply_transforms_py(value: str, transforms: list[ConstraintPredicate]) -> str:
    cur = value
    for tr in transforms:
        if tr.kind == "replace_once" and isinstance(tr.value, dict):
            cur = cur.replace(str(tr.value["old"]), str(tr.value["new"]), 1)
        elif tr.kind == "replace_all" and isinstance(tr.value, dict):
            cur = cur.replace(str(tr.value["old"]), str(tr.value["new"]))
        elif tr.kind == "replace_recursive" and isinstance(tr.value, dict):
            old = str(tr.value["old"])
            new = str(tr.value["new"])
            for _ in range(16):
                nxt = cur.replace(old, new)
                if nxt == cur:
                    break
                cur = nxt
    return cur


def _check_string_pred_py(pred: ConstraintPredicate, value: str, language: str) -> bool | None:
    kind = pred.kind
    res: bool
    if kind == "len_le":
        res = len(value) <= int(pred.value)
    elif kind == "len_lt":
        res = len(value) < int(pred.value)
    elif kind == "len_ge":
        res = len(value) >= int(pred.value)
    elif kind == "len_gt":
        res = len(value) > int(pred.value)
    elif kind == "len_eq":
        res = len(value) == int(pred.value)
    elif kind == "prefix":
        res = value.startswith(str(pred.value))
    elif kind == "not_prefix":
        res = not value.startswith(str(pred.value))
    elif kind == "suffix":
        res = value.endswith(str(pred.value))
    elif kind == "not_suffix":
        res = not value.endswith(str(pred.value))
    elif kind == "contains":
        res = str(pred.value) in value
    elif kind == "not_contains":
        res = str(pred.value) not in value
    elif kind == "in_set":
        res = value in list(pred.value or [])
    elif kind == "not_in_set":
        res = value not in list(pred.value or [])
    elif kind in {"regex_fullmatch", "regex_match", "regex_search"}:
        parsed = _parse_regex_predicate(pred, language)
        res = _eval_parsed_regex(parsed, kind, value)
    elif kind == "or_group":
        sub_results = [_check_string_pred_py(ConstraintPredicate(**d), value, language) for d in (pred.value or [])]
        if any(r is True for r in sub_results):
            res = True
        elif all(r is False for r in sub_results):
            res = False
        else:
            return None
    elif kind == "and_group":
        sub_results = [_check_string_pred_py(ConstraintPredicate(**d), value, language) for d in (pred.value or [])]
        if any(r is False for r in sub_results):
            res = False
        elif all(r is True for r in sub_results):
            res = True
        else:
            return None
    else:
        return None
    return (not res) if pred.negated else res


def _string_triggers_sink_py(output: str, sink_kind: str) -> bool:
    if not output:
        return False
    if sink_kind == "path_traversal":
        return any(tok in output for tok in ("../", "..\\", "..;", "\x00"))
    if sink_kind == "sql_injection":
        if "UNION/**/SELECT" in output or "OR/**/1=1" in output:
            return True
        if "'" in output and any(tok in output for tok in ("--", "/*", ";", "1=1")):
            return True
        return False
    if sink_kind == "xss":
        return ("<" in output and ">" in output) or any(
            tok in output for tok in ("<script", "<svg", "javascript:", "onerror=", "onload=", '"on', "'on")
        )
    if sink_kind == "command_injection":
        return any(tok in output for tok in (";", "&&", "||", "|", "$(", "`", "\n", "\r", "\x00"))
    if sink_kind == "open_redirect":
        return output.startswith(("//", "\\\\", "/\\", "javascript:")) or any(
            tok in output for tok in ("\r", "\n", "evil.com")
        )
    if sink_kind == "ssrf":
        return output.startswith("file://") or any(
            tok in output for tok in ("127.0.0.1", "127.1", "2130706433", "169.254.169.254", "::1", "localhost", "evil.com")
        )
    if sink_kind == "ssti":
        return any(tok in output for tok in ("{{", "{%", "${", "#{", "<%"))
    return any(tok in output for tok in ("\n", "\r", ";", "'", "<", "../", "\x00"))


def _eval_int_expr_py(expr: dict[str, Any], env: dict[str, int]) -> int:
    tag = expr["t"]
    if tag == "const":
        return int(expr["v"])
    if tag == "var":
        return int(env[expr["v"]])
    if tag == "neg":
        return -_eval_int_expr_py(expr["a"], env)
    if tag == "abs":
        return abs(_eval_int_expr_py(expr["a"], env))
    if tag == "bin":
        lv = _eval_int_expr_py(expr["l"], env)
        rv = _eval_int_expr_py(expr["r"], env)
        op = expr["op"]
        if op == "+":
            return lv + rv
        if op == "-":
            return lv - rv
        if op == "*":
            return lv * rv
        if op == "//":
            if rv == 0:
                raise ZeroDivisionError("division by zero")
            return lv // rv
        if op == "%":
            if rv == 0:
                raise ZeroDivisionError("modulo by zero")
            return lv % rv
    raise _UnsupportedConstraint(f"unsupported numeric expr tag: {tag}")


def _cmp_int(lv: int, op: str, rv: int) -> bool:
    if op == "<":
        return lv < rv
    if op == "<=":
        return lv <= rv
    if op == ">":
        return lv > rv
    if op == ">=":
        return lv >= rv
    if op == "==":
        return lv == rv
    if op == "!=":
        return lv != rv
    return False


def _verify_numeric_witness_py(constraints: PathConstraintSet, sink_kind: str, witness: dict[str, int]) -> bool:
    env = dict(witness)
    for tr in constraints.transforms:
        if tr.kind == "int_expr_assign" and isinstance(tr.value, dict):
            try:
                env[tr.var] = _eval_int_expr_py(tr.value, env)
            except (KeyError, ZeroDivisionError, _UnsupportedConstraint):
                return False
        elif tr.kind == "int_cast" and isinstance(tr.value, str) and tr.value in env:
            env[tr.var] = int(env[tr.value])
    for p in constraints.predicates:
        if p.kind != "int_cmp":
            continue
        try:
            if isinstance(p.value, dict):
                lv = _eval_int_expr_py(p.value["lhs"], env)
                rv = _eval_int_expr_py(p.value["rhs"], env)
            else:
                lv = int(env[p.var])
                rv = int(p.value)
        except (KeyError, ZeroDivisionError, _UnsupportedConstraint):
            return False
        ok = _cmp_int(lv, p.op, rv)
        if p.negated:
            ok = not ok
        if not ok:
            return False
    target, inputs = _sp_attr("_numeric_target_and_inputs", _numeric_target_and_inputs)(constraints)
    if target not in env:
        return False
    tval = env[target]
    if sink_kind == "integer_overflow":
        return tval > _INT32_MAX or tval < _INT32_MIN
    if sink_kind == "negative_amount":
        return tval < 0
    return tval <= 0 or any(env.get(vn, 0) < 0 for vn in inputs)


def _generate_fallback_string_candidates(constraints: PathConstraintSet, sink_kind: str) -> list[str]:
    candidate_table = _sp_attr("_STRING_CANDIDATES", _STRING_CANDIDATES)
    base = list(candidate_table.get(sink_kind, candidate_table["regex_validation"]))
    extra: list[str] = []

    # Nested bypasses tailored to each string replace transform.
    for tr in constraints.transforms:
        if tr.kind in {"replace_once", "replace_all"} and isinstance(tr.value, dict):
            old = str(tr.value["old"])
            if len(old) >= 2:
                mid = len(old) // 2
                nested = old[:mid] + old + old[mid:]
                extra.append(nested)
                if sink_kind == "path_traversal":
                    extra.append(nested + "etc/passwd")
                elif sink_kind == "xss":
                    extra.append(nested + ">alert(1)</script>")

    prefixes = [str(p.value) for p in constraints.predicates if p.kind == "prefix" and p.value is not None]
    suffixes = [str(p.value) for p in constraints.predicates if p.kind == "suffix" and p.value is not None]
    for pfx in prefixes:
        for cand in base[:6]:
            extra.append(pfx + cand)
        if sink_kind == "path_traversal":
            extra.append(pfx + "/../etc/passwd")
            extra.append(pfx + "_evil/secret")
        elif sink_kind in {"ssrf", "open_redirect"}:
            extra.append(pfx + ".evil.com/")
    for sfx in suffixes:
        for cand in base[:5]:
            extra.append(cand + sfx)

    # Regex-guided prefix samples (e.g., "a\n", "a;id", "a'/**/OR/**/1=1--").
    for p in constraints.predicates:
        if p.kind in {"regex_match", "regex_search"}:
            for head in ("a", "abc", "valid", "0", "1"):
                extra.extend([f"{head}\n", f"{head}\n;id", f"{head};id", f"{head}'/**/OR/**/1=1--", f"{head}/../etc/passwd"])

    seen: set[str] = set()
    out: list[str] = []
    for cand in (*extra, *base):
        if cand not in seen:
            seen.add(cand)
            out.append(cand)
    return out


def _prove_fallback_string_unsat(constraints: PathConstraintSet, sink_kind: str) -> list[str] | None:
    # Contradictory length bounds.
    min_len = 0
    max_len: int | None = None
    min_id = ""
    max_id = ""
    for p in constraints.predicates:
        if p.kind in {"len_ge", "len_gt", "len_eq"}:
            v = int(p.value) + (1 if p.kind == "len_gt" else 0)
            if v > min_len:
                min_len, min_id = v, p.pred_id
        if p.kind in {"len_le", "len_lt", "len_eq"}:
            v = int(p.value) - (1 if p.kind == "len_lt" else 0)
            if max_len is None or v < max_len:
                max_len, max_id = v, p.pred_id
    if max_len is not None and min_len > max_len:
        return [min_id, max_id]
    if max_len is not None and max_len <= 0:
        return [max_id, "sink_exploit"]

    # Strict anchored allowlist regex excluding every exploit trigger character.
    trigger_table = _sp_attr("_SINK_REQUIRED_TRIGGERS", _SINK_REQUIRED_TRIGGERS)
    triggers = trigger_table.get(sink_kind, trigger_table["regex_validation"])
    for p in constraints.predicates:
        if p.negated or p.kind not in {"regex_fullmatch", "regex_match", "regex_search"}:
            continue
        try:
            parsed = _parse_regex_predicate(p, constraints.language)
        except _UnsupportedConstraint:
            continue
        if not _regex_is_strictly_anchored(parsed, p.kind):
            continue
        if not any(_node_allows_char(parsed.node, ch, parsed.ignorecase) for ch in triggers):
            return [p.pred_id, "sink_exploit"]

    return None


def _solve_string_with_fallback(
    constraints: PathConstraintSet,
    sink_kind: str,
    timeout_ms: int,
    t0: float,
    notes: list[str],
) -> SymbolicProofResult:
    deadline = t0 + max(1, timeout_ms) / 1000.0
    count = len([p for p in constraints.predicates if p.kind != "int_cmp"]) + len(constraints.transforms)

    gen_candidates = _sp_attr("_generate_fallback_string_candidates", _generate_fallback_string_candidates)
    check_pred = _sp_attr("_check_string_pred_py", _check_string_pred_py)
    apply_transforms = _sp_attr("_apply_transforms_py", _apply_transforms_py)
    triggers_sink = _sp_attr("_string_triggers_sink_py", _string_triggers_sink_py)

    for cand in gen_candidates(constraints, sink_kind):
        if time.monotonic() >= deadline:
            return SymbolicProofResult(
                status="unknown",
                solver="python_fallback",
                witness_input=None,
                unsat_core=[],
                sink_kind=sink_kind,
                predicates_count=count,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                notes=[*notes, "python_fallback reached timeout deadline"],
                reason="Pure-Python fallback solver timed out before concluding.",
            )
        all_ok = True
        for p in constraints.predicates:
            if p.kind == "int_cmp":
                continue
            try:
                res = check_pred(p, cand, constraints.language)
            except _UnsupportedConstraint as exc:
                notes.append(str(exc))
                res = None
            if res is not True:
                all_ok = False
                break
        if not all_ok:
            continue
        transformed = apply_transforms(cand, constraints.transforms)
        if triggers_sink(transformed, sink_kind):
            return SymbolicProofResult(
                status="sat_bypass_proven",
                solver="python_fallback",
                witness_input=cand,
                unsat_core=[],
                sink_kind=sink_kind,
                predicates_count=count,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                notes=notes,
                reason=f"Pure-Python fallback verified concrete {sink_kind} bypass witness.",
            )

    core = _sp_attr("_prove_fallback_string_unsat", _prove_fallback_string_unsat)(constraints, sink_kind)
    if core is not None:
        return SymbolicProofResult(
            status="unsat_guarded",
            solver="python_fallback",
            witness_input=None,
            unsat_core=core,
            sink_kind=sink_kind,
            predicates_count=count,
            elapsed_ms=(time.monotonic() - t0) * 1000.0,
            notes=notes,
            reason=f"Pure-Python fallback proved {sink_kind} exploit tokens excluded by strict guard.",
        )

    return SymbolicProofResult(
        status="unknown",
        solver="python_fallback",
        witness_input=None,
        unsat_core=[],
        sink_kind=sink_kind,
        predicates_count=count,
        elapsed_ms=(time.monotonic() - t0) * 1000.0,
        notes=notes,
        reason="Pure-Python fallback could neither synthesize a bypass nor prove unsatisfiability.",
    )


def _solve_numeric_with_fallback(
    constraints: PathConstraintSet,
    sink_kind: str,
    timeout_ms: int,
    t0: float,
    notes: list[str],
) -> SymbolicProofResult:
    deadline = t0 + max(1, timeout_ms) / 1000.0
    target, inputs = _sp_attr("_numeric_target_and_inputs", _numeric_target_and_inputs)(constraints)
    count = len([p for p in constraints.predicates if p.kind == "int_cmp"]) + len(
        [t for t in constraints.transforms if t.kind in {"int_expr_assign", "int_cast"}]
    )

    # Interval propagation for sound unsat proofs on simple bounds/products/sums.
    lows: dict[str, tuple[int, str]] = {}
    highs: dict[str, tuple[int, str]] = {}
    for p in constraints.predicates:
        if p.kind != "int_cmp" or isinstance(p.value, dict) or p.negated:
            continue
        v = int(p.value)
        if p.op in {">", ">=", "=="}:
            lo = v + (1 if p.op == ">" else 0)
            if p.var not in lows or lo > lows[p.var][0]:
                lows[p.var] = (lo, p.pred_id)
        if p.op in {"<", "<=", "=="}:
            hi = v - (1 if p.op == "<" else 0)
            if p.var not in highs or hi < highs[p.var][0]:
                highs[p.var] = (hi, p.pred_id)

    for tr in constraints.transforms:
        if tr.kind == "int_expr_assign" and isinstance(tr.value, dict):
            expr = tr.value
            if expr.get("t") == "bin" and expr["l"]["t"] == "var" and expr["r"]["t"] in {"var", "const"}:
                ln = expr["l"]["v"]
                rn_lo = expr["r"]["v"] if expr["r"]["t"] == "const" else (lows[expr["r"]["v"]][0] if expr["r"]["v"] in lows else None)
                rn_hi = expr["r"]["v"] if expr["r"]["t"] == "const" else (highs[expr["r"]["v"]][0] if expr["r"]["v"] in highs else None)
                ln_lo = lows[ln][0] if ln in lows else None
                ln_hi = highs[ln][0] if ln in highs else None
                if expr["op"] == "*" and ln_lo is not None and rn_lo is not None and ln_lo >= 0 and rn_lo >= 0:
                    prod_lo = ln_lo * rn_lo
                    if tr.var not in lows or prod_lo > lows[tr.var][0]:
                        lows[tr.var] = (prod_lo, tr.pred_id)
                    if ln_hi is not None and rn_hi is not None and ln_hi >= 0 and rn_hi >= 0:
                        prod_hi = ln_hi * rn_hi
                        if tr.var not in highs or prod_hi < highs[tr.var][0]:
                            highs[tr.var] = (prod_hi, tr.pred_id)
                elif expr["op"] == "+" and ln_lo is not None and rn_lo is not None:
                    if tr.var not in lows or ln_lo + rn_lo > lows[tr.var][0]:
                        lows[tr.var] = (ln_lo + rn_lo, tr.pred_id)
                    if ln_hi is not None and rn_hi is not None:
                        if tr.var not in highs or ln_hi + rn_hi < highs[tr.var][0]:
                            highs[tr.var] = (ln_hi + rn_hi, tr.pred_id)
                elif expr["op"] == "-" and ln_lo is not None and rn_hi is not None:
                    if tr.var not in lows or ln_lo - rn_hi > lows[tr.var][0]:
                        lows[tr.var] = (ln_lo - rn_hi, tr.pred_id)

    # Deterministic witness search across boundary constants & sign flips.
    constants = {-100, -1, 0, 1, 2, 10, 100, 1000}
    if sink_kind == "integer_overflow":
        constants.update({_INT32_MAX, _INT32_MAX + 1, _INT32_MIN, _INT32_MIN - 1, 100000})
    for p in constraints.predicates:
        if p.kind == "int_cmp" and not isinstance(p.value, dict):
            c = int(p.value)
            constants.update({c - 1, c, c + 1})
    sample_vals = sorted(constants)

    # Limit combinatorial blowup deterministically (at most 4 input vars grid-searched).
    search_vars = list(dict.fromkeys(inputs or [target]))[:4]
    idx = [0] * len(search_vars)
    # Build per-var compact list respecting known lower/upper bounds where present.
    per_var_vals: list[list[int]] = []
    for vn in search_vars:
        vals = list(sample_vals)
        if vn in lows:
            lo = lows[vn][0]
            vals = [v for v in vals if v >= lo] or [lo, lo + 1]
        if vn in highs:
            hi = highs[vn][0]
            vals = [v for v in vals if v <= hi] or [hi - 1, hi]
        per_var_vals.append(vals[:10])

    verify_witness = _sp_attr("_verify_numeric_witness_py", _verify_numeric_witness_py)

    # Search bounded cartesian product.
    total_combos = 1
    for vals in per_var_vals:
        total_combos *= max(1, len(vals))
    if total_combos <= 10_000 and all(per_var_vals):
        while True:
            if time.monotonic() >= deadline:
                break
            candidate = {search_vars[i]: per_var_vals[i][idx[i]] for i in range(len(search_vars))}
            if verify_witness(constraints, sink_kind, candidate):
                return SymbolicProofResult(
                    status="sat_bypass_proven",
                    solver="python_fallback",
                    witness_input=candidate,
                    unsat_core=[],
                    sink_kind=sink_kind,
                    predicates_count=count,
                    elapsed_ms=(time.monotonic() - t0) * 1000.0,
                    notes=notes,
                    reason=f"Pure-Python fallback found numeric witness violating {sink_kind} invariant.",
                )
            carry = len(search_vars) - 1
            while carry >= 0:
                idx[carry] += 1
                if idx[carry] < len(per_var_vals[carry]):
                    break
                idx[carry] = 0
                carry -= 1
            if carry < 0:
                break

    # Check interval-based unsat guarantees.
    if sink_kind == "negative_amount" and target in lows and lows[target][0] >= 0:
        core = [lows[v][1] for v in inputs if v in lows] or [lows[target][1]]
        return SymbolicProofResult(
            status="unsat_guarded",
            solver="python_fallback",
            witness_input=None,
            unsat_core=[*dict.fromkeys(core), "sink_exploit"],
            sink_kind=sink_kind,
            predicates_count=count,
            elapsed_ms=(time.monotonic() - t0) * 1000.0,
            notes=notes,
            reason=f"Pure-Python interval analysis proved {target} >= 0 under active guards.",
        )
    if sink_kind == "integer_overflow" and target in lows and target in highs:
        if lows[target][0] >= _INT32_MIN and highs[target][0] <= _INT32_MAX:
            core = list(dict.fromkeys([lows[target][1], highs[target][1], *(lows[v][1] for v in inputs if v in lows), *(highs[v][1] for v in inputs if v in highs)]))
            return SymbolicProofResult(
                status="unsat_guarded",
                solver="python_fallback",
                witness_input=None,
                unsat_core=[*core, "sink_exploit"],
                sink_kind=sink_kind,
                predicates_count=count,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                notes=notes,
                reason=f"Pure-Python interval analysis proved {target} stays within signed 32-bit bounds.",
            )
    if sink_kind in {"numeric_logic", "business_logic"} and target in lows and lows[target][0] > 0:
        if all(v in lows and lows[v][0] >= 0 for v in inputs):
            core = list(dict.fromkeys([lows[target][1], *(lows[v][1] for v in inputs if v in lows)]))
            return SymbolicProofResult(
                status="unsat_guarded",
                solver="python_fallback",
                witness_input=None,
                unsat_core=[*core, "sink_exploit"],
                sink_kind=sink_kind,
                predicates_count=count,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                notes=notes,
                reason=f"Pure-Python interval analysis proved {target} > 0 with non-negative inputs.",
            )

    return SymbolicProofResult(
        status="unknown",
        solver="python_fallback",
        witness_input=None,
        unsat_core=[],
        sink_kind=sink_kind,
        predicates_count=count,
        elapsed_ms=(time.monotonic() - t0) * 1000.0,
        notes=notes,
        reason="Pure-Python fallback could neither synthesize a numeric witness nor prove bounds.",
    )
