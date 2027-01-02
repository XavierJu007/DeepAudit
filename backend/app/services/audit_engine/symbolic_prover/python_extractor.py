"""Python AST guard and transform extractor for the symbolic prover."""

from __future__ import annotations

import ast
import re
from typing import Any, Literal

from .models import (
    _BIN_OP_MAP,
    _COMPARE_OP_MAP,
    _NEGATE_CMP,
    ConstraintPredicate,
    PathConstraintSet,
    _collect_expr_vars,
)
from .python_ast_helpers import (
    _ast_const_int,
    _ast_const_str,
    _ast_int_expr,
    _extract_re_flags,
    _guess_var_from_ast,
    _is_accept_body,
    _is_reject_body,
)

_MAX_INT_EXPR_DEPTH = 250


def _safe_unparse(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except RecursionError:
        return "<deep-ast>"


def _expr_exceeds_depth(expr: dict[str, Any], max_depth: int = _MAX_INT_EXPR_DEPTH) -> bool:
    stack: list[tuple[dict[str, Any], int]] = [(expr, 1)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            return True
        tag = cur.get("t")
        if tag in {"neg", "abs"}:
            stack.append((cur["a"], depth + 1))
        elif tag == "bin":
            stack.append((cur["l"], depth + 1))
            stack.append((cur["r"], depth + 1))
    return False


def _extract_python_constraints(code: str, *, var_name: str | None) -> PathConstraintSet:
    try:
        tree = ast.parse(code)
    except (UnicodeError, RecursionError) as exc:
        return PathConstraintSet(
            var_name=var_name or "x",
            var_type="string",
            language="python",
            has_unsupported=True,
            notes=[f"Python AST parse rejected ({type(exc).__name__})"],
        )
    compiled_res: dict[str, tuple[str, str]] = {}
    predicates: list[ConstraintPredicate] = []
    transforms: list[ConstraintPredicate] = []
    numeric_vars: list[str] = []
    notes: list[str] = []
    has_unsupported = False
    counter = 0

    def _next_id(kind: str) -> str:
        nonlocal counter
        counter += 1
        return f"p{counter}_{kind}"

    def _track_num(name: str) -> None:
        if name and name not in numeric_vars:
            numeric_vars.append(name)

    ssa_ver: dict[str, int] = {}

    def _ssa_read(name: str) -> str:
        ver = ssa_ver.setdefault(name, 0)
        return name if ver == 0 else f"{name}__ssa{ver}"

    def _ssa_write(name: str) -> str:
        if name in ssa_ver:
            ssa_ver[name] += 1
        else:
            ssa_ver[name] = 0
        ver = ssa_ver[name]
        return name if ver == 0 else f"{name}__ssa{ver}"

    def _record_compiled_re(name: str, val: ast.AST) -> bool:
        if (
            isinstance(val, ast.Call)
            and isinstance(val.func, ast.Attribute)
            and isinstance(val.func.value, ast.Name)
            and val.func.value.id == "re"
            and val.func.attr == "compile"
            and val.args
        ):
            pat = _ast_const_str(val.args[0])
            if pat is not None:
                fl = _extract_re_flags(val.args[1] if len(val.args) > 1 else None)
                compiled_res[name] = (pat, fl)
                return True
        return False

    for stmt in tree.body:
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
        ):
            _record_compiled_re(stmt.targets[0].id, stmt.value)

    target_fn = next((n for n in tree.body if isinstance(n, ast.FunctionDef)), None)
    body_stmts: list[ast.stmt] = target_fn.body if target_fn is not None else tree.body
    if var_name:
        primary_var = var_name
    elif target_fn is not None:
        fn_args = (
            list(target_fn.args.posonlyargs)
            + list(target_fn.args.args)
            + list(target_fn.args.kwonlyargs)
        )
        params = [a.arg for a in fn_args if a.arg not in {"self", "cls"}]
        primary_var = params[0] if params else "x"
        for a in fn_args:
            if a.arg not in {"self", "cls"}:
                ssa_ver.setdefault(a.arg, 0)
                if a.annotation is not None:
                    ann = _safe_unparse(a.annotation).strip()
                    if ann in {"int", "float"}:
                        _track_num(a.arg)
    else:
        primary_var = _guess_var_from_ast(tree)

    def _extract_replace_chain(expr: ast.AST, dest_var: str) -> bool:
        if not isinstance(expr, ast.Call):
            return False
        if (
            isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "replace"
            and len(expr.args) in (2, 3)
        ):
            old = _ast_const_str(expr.args[0])
            new = _ast_const_str(expr.args[1])
            if old is None or new is None or not old:
                return False
            count = _ast_const_int(expr.args[2]) if len(expr.args) == 3 else None
            # Recurse into receiver if chained: s.replace("a", "").replace("b", "")
            inner = expr.func.value
            if isinstance(inner, ast.Call):
                _extract_replace_chain(inner, dest_var)
            elif isinstance(inner, ast.Name):
                dest_var = inner.id if dest_var == "__auto__" else dest_var
            kind = "replace_once" if count == 1 else "replace_all"
            if count is not None and count not in (0, 1, -1):
                kind = "replace_all"
                notes.append(
                    f"replace count={count} approximated as non-recursive single-pass replace_all"
                )
            transforms.append(
                ConstraintPredicate(
                    pred_id=_next_id(kind),
                    kind=kind,
                    var=dest_var if dest_var != "__auto__" else primary_var,
                    value={"old": old, "new": new, "count": count},
                    raw=f"{dest_var}.replace({old!r}, {new!r})",
                )
            )
            return True
        if (
            isinstance(expr.func, ast.Attribute)
            and isinstance(expr.func.value, ast.Name)
            and expr.func.value.id == "re"
            and expr.func.attr == "sub"
            and len(expr.args) >= 3
        ):
            pat = _ast_const_str(expr.args[0])
            repl = _ast_const_str(expr.args[1])
            if pat is not None and repl is not None:
                # Decode simple literal regex patterns like r"\.\./" -> "../".
                if re.fullmatch(r"(?:\\.|[^\\^$*+?{}\[\]|()])+", pat):
                    literal_old = re.sub(r"\\(.)", r"\1", pat)
                    count_kw = next((kw.value for kw in expr.keywords if kw.arg == "count"), None)
                    count = (
                        _ast_const_int(expr.args[3])
                        if len(expr.args) > 3
                        else (_ast_const_int(count_kw) if count_kw else None)
                    )
                    kind = "replace_once" if count == 1 else "replace_all"
                    transforms.append(
                        ConstraintPredicate(
                            pred_id=_next_id(kind),
                            kind=kind,
                            var=primary_var,
                            value={"old": literal_old, "new": repl, "count": count},
                            raw=f"re.sub({pat!r}, {repl!r})",
                        )
                    )
                    return True
        return False

    def _extract_guard_expr(expr: ast.AST, *, negated: bool = False) -> list[ConstraintPredicate]:
        nonlocal has_unsupported
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
            return _extract_guard_expr(expr.operand, negated=not negated)
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Name)
            and expr.func.id == "bool"
            and len(expr.args) == 1
        ):
            return _extract_guard_expr(expr.args[0], negated=negated)
        if isinstance(expr, ast.BoolOp):
            is_and = isinstance(expr.op, ast.And)
            # De Morgan when negated: not (A and B) == (not A) or (not B)
            effective_and = is_and if not negated else not is_and
            parts: list[ConstraintPredicate] = []
            for val in expr.values:
                sub = _extract_guard_expr(val, negated=negated)
                if effective_and:
                    parts.extend(sub)
                elif sub:
                    parts.append(
                        sub[0]
                        if len(sub) == 1
                        else ConstraintPredicate(
                            pred_id=_next_id("and_group"),
                            kind="and_group",
                            var=primary_var,
                            value=[p.to_dict() for p in sub],
                            raw="and_group",
                        )
                    )
            if effective_and:
                return parts
            if parts:
                return [
                    ConstraintPredicate(
                        pred_id=_next_id("or_group"),
                        kind="or_group",
                        var=primary_var,
                        value=[p.to_dict() for p in parts],
                        raw="or_group",
                    )
                ]
            return []

        if isinstance(expr, ast.Compare) and len(expr.ops) == len(expr.comparators):
            out: list[ConstraintPredicate] = []
            left = expr.left
            for op_node, right in zip(expr.ops, expr.comparators, strict=False):
                p = _extract_single_compare(left, op_node, right, negated=negated)
                if p is not None:
                    out.append(p)
                else:
                    has_unsupported = True
                    notes.append(f"unsupported comparison: {_safe_unparse(expr)[:60]}")
                left = right
            if negated and len(out) > 1:
                return [
                    ConstraintPredicate(
                        pred_id=_next_id("or_group"),
                        kind="or_group",
                        var=primary_var,
                        value=[p.to_dict() for p in out],
                        raw="or_group",
                    )
                ]
            return out

        if isinstance(expr, ast.Call):
            p = _extract_guard_call(expr, negated=negated)
            if p is not None:
                return [p]
            has_unsupported = True
            notes.append(f"unsupported guard call: {_safe_unparse(expr)[:60]}")
            return []

        return []

    def _extract_single_compare(
        left: ast.AST, op_node: ast.cmpop, right: ast.AST, *, negated: bool
    ) -> ConstraintPredicate | None:
        # len(x) <= N (or N >= len(x))
        len_kind_map = {
            "<=": "len_le",
            "<": "len_lt",
            ">=": "len_ge",
            ">": "len_gt",
            "==": "len_eq",
        }
        if type(op_node) in _COMPARE_OP_MAP:
            op_sym = _COMPARE_OP_MAP[type(op_node)]
            if negated:
                op_sym = _NEGATE_CMP[op_sym]
            if (
                isinstance(left, ast.Call)
                and isinstance(left.func, ast.Name)
                and left.func.id == "len"
                and len(left.args) == 1
                and isinstance(left.args[0], ast.Name)
            ):
                bound = _ast_const_int(right)
                if bound is not None and op_sym in len_kind_map:
                    kind = len_kind_map[op_sym]
                    return ConstraintPredicate(
                        pred_id=_next_id(kind),
                        kind=kind,
                        var=left.args[0].id,
                        value=bound,
                        op=op_sym,
                        raw=f"len({left.args[0].id}) {op_sym} {bound}",
                    )
            if (
                isinstance(right, ast.Call)
                and isinstance(right.func, ast.Name)
                and right.func.id == "len"
                and len(right.args) == 1
                and isinstance(right.args[0], ast.Name)
            ):
                bound = _ast_const_int(left)
                rev_op = {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "==": "==", "!=": "!="}[
                    op_sym
                ]
                if bound is not None and rev_op in len_kind_map:
                    kind = len_kind_map[rev_op]
                    return ConstraintPredicate(
                        pred_id=_next_id(kind),
                        kind=kind,
                        var=right.args[0].id,
                        value=bound,
                        op=rev_op,
                        raw=f"len({right.args[0].id}) {rev_op} {bound}",
                    )

            # Integer/numeric comparison (e.g. amount > 0, price * qty <= 100)
            lhs_expr = _ast_int_expr(left, resolve_var=_ssa_read)
            rhs_expr = _ast_int_expr(right, resolve_var=_ssa_read)
            if lhs_expr is not None and rhs_expr is not None:
                if lhs_expr["t"] == "var" and rhs_expr["t"] == "const":
                    _track_num(lhs_expr["v"])
                    return ConstraintPredicate(
                        pred_id=_next_id("int_cmp"),
                        kind="int_cmp",
                        var=lhs_expr["v"],
                        value=rhs_expr["v"],
                        op=op_sym,
                        raw=f"{lhs_expr['v']} {op_sym} {rhs_expr['v']}",
                    )
                if lhs_expr["t"] == "const" and rhs_expr["t"] == "var":
                    rev_op = {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "==": "==", "!=": "!="}[
                        op_sym
                    ]
                    _track_num(rhs_expr["v"])
                    return ConstraintPredicate(
                        pred_id=_next_id("int_cmp"),
                        kind="int_cmp",
                        var=rhs_expr["v"],
                        value=lhs_expr["v"],
                        op=rev_op,
                        raw=f"{rhs_expr['v']} {rev_op} {lhs_expr['v']}",
                    )
                # General integer expression comparison (e.g., price * qty > 0)
                if _expr_exceeds_depth(lhs_expr) or _expr_exceeds_depth(rhs_expr):
                    return None
                for vn in _collect_expr_vars(lhs_expr) + _collect_expr_vars(rhs_expr):
                    _track_num(vn)
                return ConstraintPredicate(
                    pred_id=_next_id("int_cmp"),
                    kind="int_cmp",
                    var=primary_var,
                    value={"lhs": lhs_expr, "rhs": rhs_expr},
                    op=op_sym,
                    raw=f"{_safe_unparse(left)} {op_sym} {_safe_unparse(right)}",
                )

        # Membership / substring: " " not in x, "admin" in x, x in ("a", "b")
        if isinstance(op_node, (ast.In, ast.NotIn)):
            is_not = isinstance(op_node, ast.NotIn)
            if negated:
                is_not = not is_not
            lit_sub = _ast_const_str(left)
            if lit_sub is not None and isinstance(right, ast.Name):
                kind = "not_contains" if is_not else "contains"
                return ConstraintPredicate(
                    pred_id=_next_id(kind),
                    kind=kind,
                    var=right.id,
                    value=lit_sub,
                    raw=f"{lit_sub!r} {'not in' if is_not else 'in'} {right.id}",
                )
            if isinstance(left, ast.Name) and isinstance(right, (ast.Tuple, ast.List, ast.Set)):
                items = [_ast_const_str(elt) for elt in right.elts]
                if all(item is not None for item in items) and items:
                    kind = "not_in_set" if is_not else "in_set"
                    return ConstraintPredicate(
                        pred_id=_next_id(kind),
                        kind=kind,
                        var=left.id,
                        value=list(items),
                        raw=f"{left.id} {'not in' if is_not else 'in'} set({len(items)})",
                    )
        return None

    def _extract_guard_call(call: ast.Call, *, negated: bool) -> ConstraintPredicate | None:
        # x.startswith("...") / x.endswith("...")
        if (
            isinstance(call.func, ast.Attribute)
            and call.func.attr in {"startswith", "endswith"}
            and len(call.args) == 1
        ):
            lit = _ast_const_str(call.args[0])
            if lit is not None and isinstance(call.func.value, ast.Name):
                base_kind = "prefix" if call.func.attr == "startswith" else "suffix"
                kind = f"not_{base_kind}" if negated else base_kind
                return ConstraintPredicate(
                    pred_id=_next_id(kind),
                    kind=kind,
                    var=call.func.value.id,
                    value=lit,
                    raw=f"{call.func.value.id}.{call.func.attr}({lit!r})",
                )
        # re.match / re.fullmatch / re.search
        if (
            isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id == "re"
            and call.func.attr in {"match", "fullmatch", "search"}
            and len(call.args) >= 2
        ):
            pat = _ast_const_str(call.args[0])
            target = call.args[1].id if isinstance(call.args[1], ast.Name) else primary_var
            if pat is not None:
                flags_node = (
                    call.args[2]
                    if len(call.args) > 2
                    else next((kw.value for kw in call.keywords if kw.arg == "flags"), None)
                )
                flags = _extract_re_flags(flags_node)
                kind = f"regex_{call.func.attr}"
                return ConstraintPredicate(
                    pred_id=_next_id(kind),
                    kind=kind,
                    var=target,
                    value=pat,
                    flags=flags,
                    negated=negated,
                    raw=f"re.{call.func.attr}({pat!r}, {target})",
                )
        # compiled_re.match(x) / fullmatch(x) / search(x)
        if (
            isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id in compiled_res
            and call.func.attr in {"match", "fullmatch", "search"}
            and call.args
        ):
            pat, flags = compiled_res[call.func.value.id]
            target = call.args[0].id if isinstance(call.args[0], ast.Name) else primary_var
            kind = f"regex_{call.func.attr}"
            return ConstraintPredicate(
                pred_id=_next_id(kind),
                kind=kind,
                var=target,
                value=pat,
                flags=flags,
                negated=negated,
                raw=f"{call.func.value.id}.{call.func.attr}({target})",
            )
        return None

    def _record_int_expr(
        target_name: str, num_expr: dict[str, Any], raw_rhs: str, *, ssa: bool = True
    ) -> None:
        nonlocal has_unsupported
        if _expr_exceeds_depth(num_expr):
            has_unsupported = True
            notes.append("numeric expression exceeds max AST depth")
            return
        var_id = _ssa_write(target_name) if ssa else target_name
        _track_num(var_id)
        for vn in _collect_expr_vars(num_expr):
            _track_num(vn)
        raw = f"return {raw_rhs}" if target_name == "__return__" else f"{var_id} = {raw_rhs}"
        transforms.append(
            ConstraintPredicate(
                pred_id=_next_id("int_expr_assign"),
                kind="int_expr_assign",
                var=var_id,
                value=num_expr,
                raw=raw,
            )
        )

    def _visit_stmt(stmt: ast.stmt) -> None:
        nonlocal has_unsupported
        if isinstance(stmt, (ast.Import, ast.ImportFrom, ast.Pass)):
            return
        if isinstance(stmt, ast.Expr):
            if isinstance(stmt.value, ast.Call):
                _extract_guard_call(stmt.value, negated=False)
            return
        if isinstance(stmt, ast.Assert):
            predicates.extend(_extract_guard_expr(stmt.test, negated=False))
            return
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
        ):
            dest = stmt.targets[0].id
            if _record_compiled_re(dest, stmt.value) or _extract_replace_chain(stmt.value, dest):
                return
            if (
                isinstance(stmt.value, ast.Call)
                and isinstance(stmt.value.func, ast.Name)
                and stmt.value.func.id == "int"
                and len(stmt.value.args) == 1
            ):
                raw_src = (
                    stmt.value.args[0].id
                    if isinstance(stmt.value.args[0], ast.Name)
                    else primary_var
                )
                src = _ssa_read(raw_src)
                dest_ssa = _ssa_write(dest)
                _track_num(src)
                _track_num(dest_ssa)
                transforms.append(
                    ConstraintPredicate(
                        pred_id=_next_id("int_cast"),
                        kind="int_cast",
                        var=dest_ssa,
                        value=src,
                        raw=f"{dest_ssa} = int({src})",
                    )
                )
                return
            num_expr = _ast_int_expr(stmt.value, resolve_var=_ssa_read)
            if num_expr is not None and num_expr["t"] != "var":
                _record_int_expr(dest, num_expr, _safe_unparse(stmt.value))
            return
        if (
            isinstance(stmt, ast.AugAssign)
            and isinstance(stmt.target, ast.Name)
            and type(stmt.op) in _BIN_OP_MAP
        ):
            rhs_expr = _ast_int_expr(stmt.value, resolve_var=_ssa_read)
            if rhs_expr is not None:
                lhs_ssa = _ssa_read(stmt.target.id)
                op_sym = _BIN_OP_MAP[type(stmt.op)]
                num_expr = {
                    "t": "bin",
                    "op": op_sym,
                    "l": {"t": "var", "v": lhs_ssa},
                    "r": rhs_expr,
                }
                _record_int_expr(
                    stmt.target.id, num_expr, f"{lhs_ssa} {op_sym} {_safe_unparse(stmt.value)}"
                )
            return
        if (
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and stmt.value is not None
        ):
            dest = stmt.target.id
            if not _extract_replace_chain(stmt.value, dest):
                num_expr = _ast_int_expr(stmt.value, resolve_var=_ssa_read)
                if num_expr is not None and num_expr["t"] != "var":
                    _record_int_expr(dest, num_expr, _safe_unparse(stmt.value))
            return
        if isinstance(stmt, ast.While):
            # Detect recursive fixed-point strip: while "../" in x: x = x.replace("../", "")
            if (
                isinstance(stmt.test, ast.Compare)
                and len(stmt.test.ops) == 1
                and isinstance(stmt.test.ops[0], ast.In)
                and len(stmt.body) == 1
                and isinstance(stmt.body[0], ast.Assign)
                and len(stmt.body[0].targets) == 1
                and isinstance(stmt.body[0].targets[0], ast.Name)
                and isinstance(stmt.body[0].value, ast.Call)
                and isinstance(stmt.body[0].value.func, ast.Attribute)
                and stmt.body[0].value.func.attr == "replace"
                and len(stmt.body[0].value.args) == 2
            ):
                needle = _ast_const_str(stmt.test.left)
                old = _ast_const_str(stmt.body[0].value.args[0])
                new = _ast_const_str(stmt.body[0].value.args[1])
                if needle and old == needle and new == "":
                    dest = stmt.body[0].targets[0].id
                    transforms.append(
                        ConstraintPredicate(
                            pred_id=_next_id("replace_recursive"),
                            kind="replace_recursive",
                            var=dest,
                            value={"old": old, "new": new},
                            raw=f"while {old!r} in {dest}: replace",
                        )
                    )
                    return
            has_unsupported = True
            notes.append("unsupported loop construct encountered")
            return
        if isinstance(stmt, ast.If):
            if _is_reject_body(stmt.body):
                predicates.extend(_extract_guard_expr(stmt.test, negated=True))
                if stmt.orelse:
                    _visit_stmts(stmt.orelse)
            elif _is_accept_body(stmt.body) and stmt.orelse and _is_reject_body(stmt.orelse):
                predicates.extend(_extract_guard_expr(stmt.test, negated=False))
            elif _is_accept_body(stmt.body) and not stmt.orelse:
                predicates.extend(_extract_guard_expr(stmt.test, negated=False))
            else:
                _visit_stmts(stmt.body)
                _visit_stmts(stmt.orelse)
            return
        if isinstance(stmt, ast.Return) and stmt.value is not None:
            if _extract_replace_chain(stmt.value, "__auto__"):
                return
            val_num = _ast_int_expr(stmt.value, resolve_var=_ssa_read)
            if val_num is not None and val_num["t"] == "bin":
                _record_int_expr("__return__", val_num, _safe_unparse(stmt.value), ssa=False)
                return
            predicates.extend(_extract_guard_expr(stmt.value, negated=False))

    def _visit_stmts(stmts: list[ast.stmt]) -> None:
        nonlocal has_unsupported
        for stmt in stmts:
            try:
                _visit_stmt(stmt)
            except RecursionError:
                has_unsupported = True
                notes.append("AST traversal exceeded recursion limit")

    _visit_stmts(body_stmts)

    has_str = any(p.kind not in {"int_cmp"} for p in predicates) or any(
        t.kind in {"replace_once", "replace_all", "replace_recursive"} for t in transforms
    )
    has_int = (
        bool(numeric_vars)
        or any(p.kind == "int_cmp" for p in predicates)
        or any(t.kind in {"int_expr_assign", "int_cast"} for t in transforms)
    )
    var_type: Literal["string", "int", "mixed"]
    if has_str and has_int:
        var_type = "mixed"
    elif has_int:
        var_type = "int"
    else:
        var_type = "string"

    return PathConstraintSet(
        var_name=primary_var,
        var_type=var_type,
        language="python",
        predicates=predicates,
        transforms=transforms,
        numeric_vars=numeric_vars,
        has_unsupported=has_unsupported,
        notes=notes,
    )
