"""Z3 SMT solver backend for string and integer path constraints."""

from __future__ import annotations

import time
from typing import Any

from . import _sp_attr
from .models import (
    _INT32_MAX,
    _INT32_MIN,
    _STRING_CANDIDATES,
    ConstraintPredicate,
    PathConstraintSet,
    SymbolicProofResult,
    _numeric_target_and_inputs,
    _unescape_z3_string,
    _UnsupportedConstraint,
)
from .regex_engine import _parse_regex_predicate, _ParsedRegex


def _z3_replace_all(z3: Any, s: Any, old: str, new: str) -> Any:
    old_v = z3.StringVal(old)
    new_v = z3.StringVal(new)
    if hasattr(z3.z3core, "Z3_mk_seq_replace_all"):
        ctx = s.ctx
        return z3.SeqRef(
            z3.z3core.Z3_mk_seq_replace_all(ctx.ref(), s.as_ast(), old_v.as_ast(), new_v.as_ast()),
            ctx,
        )
    return z3.Replace(s, old_v, new_v)


def _z3_char_set(z3: Any, ranges: tuple[tuple[str, str], ...], ignorecase: bool) -> Any:
    parts: list[Any] = []
    for lo, hi in ranges:
        parts.append(z3.Re(lo) if lo == hi else z3.Range(lo, hi))
        if not ignorecase:
            continue
        if lo == hi:
            if lo.isalpha():
                for alt in (lo.lower(), lo.upper()):
                    if alt != lo and len(alt) == 1:
                        parts.append(z3.Re(alt))
            continue
        lo_ord, hi_ord = ord(lo), ord(hi)
        u_lo, u_hi = max(lo_ord, 65), min(hi_ord, 90)
        if u_lo <= u_hi:
            parts.append(
                z3.Re(chr(u_lo + 32)) if u_lo == u_hi else z3.Range(chr(u_lo + 32), chr(u_hi + 32))
            )
        l_lo, l_hi = max(lo_ord, 97), min(hi_ord, 122)
        if l_lo <= l_hi:
            parts.append(
                z3.Re(chr(l_lo - 32)) if l_lo == l_hi else z3.Range(chr(l_lo - 32), chr(l_hi - 32))
            )
        if hi_ord > 127:
            non_ascii_lo = max(lo_ord, 128)
            if hi_ord - non_ascii_lo <= 512:
                for code in range(non_ascii_lo, hi_ord + 1):
                    ch = chr(code)
                    if ch.isalpha():
                        for alt in (ch.lower(), ch.upper()):
                            if alt != ch and len(alt) == 1:
                                parts.append(z3.Re(alt))
            elif lo.islower() and hi.islower():
                parts.append(z3.Range(lo.upper(), hi.upper()))
            elif lo.isupper() and hi.isupper():
                parts.append(z3.Range(lo.lower(), hi.lower()))
    return parts[0] if len(parts) == 1 else z3.Union(*parts)


def _compile_regex_node_z3(z3: Any, node: tuple[Any, ...], ignorecase: bool) -> Any:
    tag = node[0]
    if tag == "empty":
        return z3.Re("")
    if tag == "lit":
        ch = node[1]
        if ignorecase and ch.isalpha():
            return z3.Union(z3.Re(ch.lower()), z3.Re(ch.upper()))
        return z3.Re(ch)
    if tag == "dot":
        all_ch = z3.AllChar(z3.ReSort(z3.StringSort()))
        return all_ch if node[1] else z3.Diff(all_ch, z3.Re("\n"))
    if tag == "class":
        negated, ranges = node[1], node[2]
        inner = _z3_char_set(z3, ranges, ignorecase)
        if not negated:
            return inner
        return z3.Diff(z3.AllChar(z3.ReSort(z3.StringSort())), inner)
    if tag == "seq":
        return z3.Concat(*(_compile_regex_node_z3(z3, item, ignorecase) for item in node[1]))
    if tag == "alt":
        return z3.Union(*(_compile_regex_node_z3(z3, b, ignorecase) for b in node[1]))
    if tag == "rep":
        atom_re = _compile_regex_node_z3(z3, node[1], ignorecase)
        lo, hi = node[2], node[3]
        if hi is None:
            if lo == 0:
                return z3.Star(atom_re)
            if lo == 1:
                return z3.Plus(atom_re)
            return z3.Concat(z3.Loop(atom_re, lo, lo), z3.Star(atom_re))
        if hi == 0:
            return z3.Re("")
        if lo == 0 and hi == 1:
            return z3.Option(atom_re)
        return z3.Loop(atom_re, lo, hi)
    if tag == "anchored":
        return _compile_regex_node_z3(z3, node[3], ignorecase)
    raise _UnsupportedConstraint(f"unsupported regex node: {tag}")


def _compile_anchored_branch_z3(
    z3: Any,
    node: tuple[Any, ...],
    start_anchor: str,
    end_anchor: str,
    parsed: _ParsedRegex,
    pred_kind: str,
    full_re: Any,
) -> Any:
    body = _compile_regex_node_z3(z3, node, parsed.ignorecase)
    if pred_kind == "regex_match" and not parsed.multiline:
        prefix = None
    elif start_anchor == "A":
        prefix = None
    elif start_anchor == "^":
        prefix = z3.Union(z3.Re(""), z3.Concat(full_re, z3.Re("\n"))) if parsed.multiline else None
    else:
        prefix = full_re

    strict_dollar = parsed.strict_dollar or end_anchor in {"z", "Z"}
    if not end_anchor:
        suffix = full_re
    elif end_anchor == "z":
        suffix = None
    elif end_anchor == "Z":
        suffix = z3.Option(z3.Re("\n"))
    elif end_anchor == "$":
        if parsed.multiline:
            suffix = z3.Union(z3.Re(""), z3.Concat(z3.Re("\n"), full_re))
        elif not strict_dollar:
            suffix = z3.Option(z3.Re("\n"))
        else:
            suffix = None
    else:
        suffix = None

    parts = [p for p in (prefix, body, suffix) if p is not None]
    return parts[0] if len(parts) == 1 else z3.Concat(*parts)


def _compile_regex_pred_z3(z3: Any, pred: ConstraintPredicate, language: str) -> Any:
    parsed = _parse_regex_predicate(pred, language)
    full_re = z3.Full(z3.ReSort(z3.StringSort()))
    if pred.kind == "regex_fullmatch":
        return _compile_regex_node_z3(z3, parsed.node, parsed.ignorecase)

    if (
        parsed.node[0] == "alt"
        and parsed.node[1]
        and any(b[0] == "anchored" for b in parsed.node[1])
    ):
        compiled = [
            _compile_anchored_branch_z3(
                z3,
                b[3] if b[0] == "anchored" else b,
                b[1] if b[0] == "anchored" else "",
                b[2] if b[0] == "anchored" else "",
                parsed,
                pred.kind,
                full_re,
            )
            for b in parsed.node[1]
        ]
        return compiled[0] if len(compiled) == 1 else z3.Union(*compiled)

    return _compile_anchored_branch_z3(
        z3,
        parsed.node,
        parsed.start_anchor,
        parsed.end_anchor,
        parsed,
        pred.kind,
        full_re,
    )


def _z3_string_pred(z3: Any, pred: ConstraintPredicate, x: Any, language: str) -> Any:
    kind = pred.kind
    if kind == "len_le":
        expr = z3.Length(x) <= int(pred.value)
    elif kind == "len_lt":
        expr = z3.Length(x) < int(pred.value)
    elif kind == "len_ge":
        expr = z3.Length(x) >= int(pred.value)
    elif kind == "len_gt":
        expr = z3.Length(x) > int(pred.value)
    elif kind == "len_eq":
        expr = z3.Length(x) == int(pred.value)
    elif kind == "prefix":
        expr = z3.PrefixOf(z3.StringVal(str(pred.value)), x)
    elif kind == "not_prefix":
        expr = z3.Not(z3.PrefixOf(z3.StringVal(str(pred.value)), x))
    elif kind == "suffix":
        expr = z3.SuffixOf(z3.StringVal(str(pred.value)), x)
    elif kind == "not_suffix":
        expr = z3.Not(z3.SuffixOf(z3.StringVal(str(pred.value)), x))
    elif kind == "contains":
        expr = z3.Contains(x, z3.StringVal(str(pred.value)))
    elif kind == "not_contains":
        expr = z3.Not(z3.Contains(x, z3.StringVal(str(pred.value))))
    elif kind == "in_set":
        expr = z3.Or(*(x == z3.StringVal(str(v)) for v in (pred.value or [])))
    elif kind == "not_in_set":
        expr = z3.And(*(x != z3.StringVal(str(v)) for v in (pred.value or [])))
    elif kind in {"regex_fullmatch", "regex_match", "regex_search"}:
        expr = z3.InRe(x, _compile_regex_pred_z3(z3, pred, language))
    elif kind == "or_group":
        sub = [
            _z3_string_pred(z3, ConstraintPredicate(**d), x, language) for d in (pred.value or [])
        ]
        expr = z3.Or(*sub)
    elif kind == "and_group":
        sub = [
            _z3_string_pred(z3, ConstraintPredicate(**d), x, language) for d in (pred.value or [])
        ]
        expr = z3.And(*sub)
    else:
        raise _UnsupportedConstraint(f"unsupported string predicate kind: {kind}")
    return z3.Not(expr) if pred.negated else expr


def _z3_string_exploit_expr(z3: Any, y: Any, sink_kind: str) -> Any:
    if sink_kind == "path_traversal":
        return z3.Or(
            z3.Contains(y, z3.StringVal("../")),
            z3.Contains(y, z3.StringVal("..\\")),
            z3.Contains(y, z3.StringVal("..;")),
            z3.Contains(y, z3.StringVal("\x00")),
        )
    if sink_kind == "sql_injection":
        return z3.Or(
            z3.Contains(y, z3.StringVal("UNION/**/SELECT")),
            z3.Contains(y, z3.StringVal("OR/**/1=1")),
            z3.And(
                z3.Contains(y, z3.StringVal("'")),
                z3.Or(
                    z3.Contains(y, z3.StringVal("--")),
                    z3.Contains(y, z3.StringVal("/*")),
                    z3.Contains(y, z3.StringVal(";")),
                    z3.Contains(y, z3.StringVal("1=1")),
                ),
            ),
        )
    if sink_kind == "xss":
        return z3.Or(
            z3.And(z3.Contains(y, z3.StringVal("<")), z3.Contains(y, z3.StringVal(">"))),
            z3.Contains(y, z3.StringVal("<script")),
            z3.Contains(y, z3.StringVal("<svg")),
            z3.Contains(y, z3.StringVal("javascript:")),
            z3.Contains(y, z3.StringVal("onerror=")),
            z3.Contains(y, z3.StringVal("onload=")),
            z3.Contains(y, z3.StringVal('"on')),
            z3.Contains(y, z3.StringVal("'on")),
        )
    if sink_kind == "command_injection":
        return z3.Or(
            z3.Contains(y, z3.StringVal(";")),
            z3.Contains(y, z3.StringVal("&&")),
            z3.Contains(y, z3.StringVal("||")),
            z3.Contains(y, z3.StringVal("|")),
            z3.Contains(y, z3.StringVal("$(")),
            z3.Contains(y, z3.StringVal("`")),
            z3.Contains(y, z3.StringVal("\n")),
            z3.Contains(y, z3.StringVal("\r")),
            z3.Contains(y, z3.StringVal("\x00")),
        )
    if sink_kind == "open_redirect":
        return z3.Or(
            z3.PrefixOf(z3.StringVal("//"), y),
            z3.PrefixOf(z3.StringVal("\\\\"), y),
            z3.PrefixOf(z3.StringVal("/\\"), y),
            z3.PrefixOf(z3.StringVal("javascript:"), y),
            z3.Contains(y, z3.StringVal("\r")),
            z3.Contains(y, z3.StringVal("\n")),
            z3.Contains(y, z3.StringVal("evil.com")),
        )
    if sink_kind == "ssrf":
        return z3.Or(
            z3.Contains(y, z3.StringVal("127.0.0.1")),
            z3.Contains(y, z3.StringVal("127.1")),
            z3.Contains(y, z3.StringVal("2130706433")),
            z3.Contains(y, z3.StringVal("169.254.169.254")),
            z3.Contains(y, z3.StringVal("::1")),
            z3.Contains(y, z3.StringVal("localhost")),
            z3.Contains(y, z3.StringVal("evil.com")),
            z3.PrefixOf(z3.StringVal("file://"), y),
        )
    if sink_kind == "ssti":
        return z3.Or(
            z3.Contains(y, z3.StringVal("{{")),
            z3.Contains(y, z3.StringVal("{%")),
            z3.Contains(y, z3.StringVal("${")),
            z3.Contains(y, z3.StringVal("#{")),
            z3.Contains(y, z3.StringVal("<%")),
        )
    return z3.Or(
        z3.Contains(y, z3.StringVal("\n")),
        z3.Contains(y, z3.StringVal("\r")),
        z3.Contains(y, z3.StringVal(";")),
        z3.Contains(y, z3.StringVal("'")),
        z3.Contains(y, z3.StringVal("<")),
        z3.Contains(y, z3.StringVal("../")),
        z3.Contains(y, z3.StringVal("\x00")),
    )


def _z3_int_expr(z3: Any, expr: dict[str, Any], zvars: dict[str, Any]) -> Any:
    tag = expr["t"]
    if tag == "const":
        return z3.IntVal(int(expr["v"]))
    if tag == "var":
        name = str(expr["v"])
        if name not in zvars:
            zvars[name] = z3.Int(name)
        return zvars[name]
    if tag == "neg":
        return -_z3_int_expr(z3, expr["a"], zvars)
    if tag == "abs":
        inner = _z3_int_expr(z3, expr["a"], zvars)
        return z3.If(inner >= 0, inner, -inner)
    if tag == "bin":
        lv = _z3_int_expr(z3, expr["l"], zvars)
        rv = _z3_int_expr(z3, expr["r"], zvars)
        op = expr["op"]
        if op == "+":
            return lv + rv
        if op == "-":
            return lv - rv
        if op == "*":
            return lv * rv
        if op == "//":
            return lv / rv
        if op == "%":
            return lv % rv
    raise _UnsupportedConstraint(f"unsupported z3 int expr: {tag}")


def _z3_int_cmp(lv: Any, op: str, rv: Any) -> Any:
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
    raise _UnsupportedConstraint(f"unsupported cmp op: {op}")


def _solve_numeric_with_z3(
    z3: Any,
    constraints: PathConstraintSet,
    sink_kind: str,
    timeout_ms: int,
    t0: float,
) -> SymbolicProofResult:
    solver = z3.Solver()
    solver.set("timeout", max(1, int(timeout_ms)))
    zvars: dict[str, Any] = {}
    notes = list(constraints.notes)
    tracked_count = 0

    def _get_var(name: str) -> Any:
        if name not in zvars:
            zvars[name] = z3.Int(name)
        return zvars[name]

    for vn in constraints.numeric_vars:
        _get_var(vn)

    try:
        for tr in constraints.transforms:
            if tr.kind == "int_expr_assign" and isinstance(tr.value, dict):
                lhs = _get_var(tr.var)
                rhs = _z3_int_expr(z3, tr.value, zvars)
                solver.assert_and_track(lhs == rhs, z3.Bool(tr.pred_id))
                tracked_count += 1
            elif tr.kind == "int_cast" and isinstance(tr.value, str):
                solver.assert_and_track(_get_var(tr.var) == _get_var(tr.value), z3.Bool(tr.pred_id))
                tracked_count += 1

        for pred in constraints.predicates:
            if pred.kind != "int_cmp":
                continue
            if isinstance(pred.value, dict):
                lv = _z3_int_expr(z3, pred.value["lhs"], zvars)
                rv = _z3_int_expr(z3, pred.value["rhs"], zvars)
            else:
                lv = _get_var(pred.var)
                rv = z3.IntVal(int(pred.value))
            cmp_expr = _z3_int_cmp(lv, pred.op, rv)
            if pred.negated:
                cmp_expr = z3.Not(cmp_expr)
            solver.assert_and_track(cmp_expr, z3.Bool(pred.pred_id))
            tracked_count += 1
    except RecursionError as exc:
        raise _UnsupportedConstraint("numeric expression exceeds recursion limit") from exc

    target, inputs = _sp_attr("_numeric_target_and_inputs", _numeric_target_and_inputs)(constraints)
    tvar = _get_var(target)
    if sink_kind == "integer_overflow":
        exploit = z3.Or(tvar > _INT32_MAX, tvar < _INT32_MIN)
    elif sink_kind == "negative_amount":
        exploit = tvar < 0
    else:
        terms = [tvar <= 0, *(_get_var(vn) < 0 for vn in inputs if vn in zvars)]
        exploit = terms[0] if len(terms) == 1 else z3.Or(*terms)
    solver.assert_and_track(exploit, z3.Bool("sink_exploit"))

    check = solver.check()
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    if check == z3.sat:
        model = solver.model()
        witness: dict[str, int] = {}
        has_base_var = any("__ssa" not in name for name in zvars)
        for name, zvar in zvars.items():
            if has_base_var and "__ssa" in name:
                continue
            val = model.eval(zvar, model_completion=True)
            witness[name] = int(val.as_long())
        return SymbolicProofResult(
            status="sat_bypass_proven",
            solver="z3",
            witness_input=witness,
            unsat_core=[],
            sink_kind=sink_kind,
            predicates_count=tracked_count,
            elapsed_ms=elapsed_ms,
            notes=notes,
            reason=f"Z3 found concrete numeric witness violating {sink_kind} invariant for {target}.",
        )
    if check == z3.unsat:
        core = [str(c) for c in solver.unsat_core()]
        return SymbolicProofResult(
            status="unsat_guarded",
            solver="z3",
            witness_input=None,
            unsat_core=core,
            sink_kind=sink_kind,
            predicates_count=tracked_count,
            elapsed_ms=elapsed_ms,
            notes=notes,
            reason=f"Z3 proved {sink_kind} invariant unsatisfiable under active numeric guards.",
        )
    notes.append(f"z3 reason_unknown: {solver.reason_unknown()}")
    return SymbolicProofResult(
        status="unknown",
        solver="z3",
        witness_input=None,
        unsat_core=[],
        sink_kind=sink_kind,
        predicates_count=tracked_count,
        elapsed_ms=elapsed_ms,
        notes=notes,
        reason="Z3 returned unknown for numeric path constraints.",
    )


def _solve_string_with_z3(
    z3: Any,
    constraints: PathConstraintSet,
    sink_kind: str,
    timeout_ms: int,
    t0: float,
) -> SymbolicProofResult:
    solver = z3.Solver()
    solver.set("timeout", max(1, int(timeout_ms)))
    x = z3.String(constraints.var_name)
    y = x
    notes = list(constraints.notes)
    tracked_count = 0

    has_recursive_replace = False
    for tr in constraints.transforms:
        if tr.kind == "replace_once" and isinstance(tr.value, dict):
            nxt = z3.String(f"{constraints.var_name}_{tr.pred_id}")
            solver.assert_and_track(
                nxt
                == z3.Replace(
                    y, z3.StringVal(str(tr.value["old"])), z3.StringVal(str(tr.value["new"]))
                ),
                z3.Bool(tr.pred_id),
            )
            y = nxt
            tracked_count += 1
        elif tr.kind == "replace_all" and isinstance(tr.value, dict):
            nxt = z3.String(f"{constraints.var_name}_{tr.pred_id}")
            solver.assert_and_track(
                nxt == _z3_replace_all(z3, y, str(tr.value["old"]), str(tr.value["new"])),
                z3.Bool(tr.pred_id),
            )
            y = nxt
            tracked_count += 1
        elif tr.kind == "replace_recursive" and isinstance(tr.value, dict):
            nxt = z3.String(f"{constraints.var_name}_{tr.pred_id}")
            old = str(tr.value["old"])
            # Sound fixed-point under-approximation: only inputs untouched by the
            # loop satisfy this; any witness is concretely valid, while unsat is
            # downgraded to unknown below to avoid missing deletion-recombination.
            solver.assert_and_track(
                z3.And(z3.Not(z3.Contains(y, z3.StringVal(old))), nxt == y),
                z3.Bool(tr.pred_id),
            )
            y = nxt
            tracked_count += 1
            has_recursive_replace = True
            notes.append(f"recursive strip modeled as sound fixed-point for {old!r}")

    string_pred_fn = _sp_attr("_z3_string_pred", _z3_string_pred)
    for pred in constraints.predicates:
        if pred.kind == "int_cmp":
            continue
        expr = string_pred_fn(z3, pred, x, constraints.language)
        solver.assert_and_track(expr, z3.Bool(pred.pred_id))
        tracked_count += 1

    exploit_expr = _sp_attr("_z3_string_exploit_expr", _z3_string_exploit_expr)(z3, y, sink_kind)
    solver.assert_and_track(exploit_expr, z3.Bool("sink_exploit"))

    # Prefer realistic canonical PoC candidates when consistent with every tracked Z3 constraint.
    candidate_table = _sp_attr("_STRING_CANDIDATES", _STRING_CANDIDATES)
    candidates = candidate_table.get(sink_kind, candidate_table["regex_validation"])
    for cand in candidates:
        if (time.monotonic() - t0) * 1000.0 >= max(1, timeout_ms) * 0.65:
            break
        solver.push()
        solver.add(x == z3.StringVal(cand))
        if solver.check() == z3.sat:
            solver.pop()
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            return SymbolicProofResult(
                status="sat_bypass_proven",
                solver="z3",
                witness_input=cand,
                unsat_core=[],
                sink_kind=sink_kind,
                predicates_count=tracked_count,
                elapsed_ms=elapsed_ms,
                notes=notes,
                reason=f"Z3 verified concrete {sink_kind} bypass witness satisfying all extracted constraints.",
            )
        solver.pop()

    check = solver.check()
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    if check == z3.sat:
        model = solver.model()
        raw_val = model.eval(x, model_completion=True).as_string()
        witness = _sp_attr("_unescape_z3_string", _unescape_z3_string)(raw_val)
        return SymbolicProofResult(
            status="sat_bypass_proven",
            solver="z3",
            witness_input=witness,
            unsat_core=[],
            sink_kind=sink_kind,
            predicates_count=tracked_count,
            elapsed_ms=elapsed_ms,
            notes=notes,
            reason=f"Z3 synthesized concrete {sink_kind} bypass witness satisfying all extracted constraints.",
        )
    if check == z3.unsat:
        if has_recursive_replace:
            notes.append("unsat downgraded to unknown due to recursive replace under-approximation")
            return SymbolicProofResult(
                status="unknown",
                solver="z3",
                witness_input=None,
                unsat_core=[],
                sink_kind=sink_kind,
                predicates_count=tracked_count,
                elapsed_ms=elapsed_ms,
                notes=notes,
                reason="Z3 found no fixed-point bypass for recursive replace; recombination not ruled out.",
            )
        core = [str(c) for c in solver.unsat_core()]
        return SymbolicProofResult(
            status="unsat_guarded",
            solver="z3",
            witness_input=None,
            unsat_core=core,
            sink_kind=sink_kind,
            predicates_count=tracked_count,
            elapsed_ms=elapsed_ms,
            notes=notes,
            reason=f"Z3 proved {sink_kind} exploit predicate unsatisfiable under active guards.",
        )
    notes.append(f"z3 reason_unknown: {solver.reason_unknown()}")
    return SymbolicProofResult(
        status="unknown",
        solver="z3",
        witness_input=None,
        unsat_core=[],
        sink_kind=sink_kind,
        predicates_count=tracked_count,
        elapsed_ms=elapsed_ms,
        notes=notes,
        reason="Z3 returned unknown within solver budget.",
    )
