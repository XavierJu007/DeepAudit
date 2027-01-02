"""Python AST code quality, complexity, resource, and dead-code analyzer."""

from __future__ import annotations

import ast
from typing import Any

from .constants import _PY_RESOURCE_CALLS
from .files_and_metrics import (
    _count_code_lines,
    _emit_complexity_and_structure,
    _emit_god_class,
)
from .models import _AnalysisState, _make_finding, _qa_attr, _SourceFile

_PY_SHADOW = frozenset({"id", "list", "dict", "str", "type", "input"})
_PY_MAST: dict[type[ast.expr], str] = {
    ast.List: "list literal",
    ast.Dict: "dict literal",
    ast.Set: "set literal",
    ast.ListComp: "list comprehension",
    ast.DictComp: "dict comprehension",
    ast.SetComp: "set comprehension",
}
_PY_HTTP_LIBS = frozenset({"requests", "httpx"})
_PY_HTTP_VERBS = frozenset("get post put patch delete head options request stream".split())
_PY_MCTORS = frozenset(
    (
        "list builtins.list dict builtins.dict set builtins.set bytearray builtins.bytearray "
        "collections.defaultdict collections.OrderedDict collections.Counter collections.deque"
    ).split()
)
_PY_LEAF_AST = (ast.Name, ast.Constant, ast.expr_context, ast.Pass, ast.Break, ast.Continue)
_PY_DEFS: tuple[type[ast.AST], ...] = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
_PY_FLOW = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)
_PY_COMPOUND: tuple[type[ast.AST], ...] = (*_PY_DEFS, *_PY_FLOW, ast.Try, ast.TryStar, ast.Match)


def _py_push(stack: list[ast.AST], node: ast.AST) -> None:
    ch = [c for c in ast.iter_child_nodes(node) if not isinstance(c, _PY_LEAF_AST)]
    ch.reverse()
    stack.extend(ch)


def _py_is_type_checking(node: ast.If) -> bool:
    test = node.test
    return (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
        isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
    )


def _py_dotted_name(node: ast.expr) -> str:
    parts: list[str] = []
    cur: ast.expr = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _py_count_boolop_sequences(node: ast.BoolOp) -> int:
    """Count contiguous same-operator runs inside a boolean expression."""
    runs = 0

    def _walk(expr: ast.expr, parent_op: type[ast.boolop] | None) -> None:
        nonlocal runs
        if isinstance(expr, ast.BoolOp):
            cur_op = type(expr.op)
            if cur_op is not parent_op:
                runs += 1
            for val in expr.values:
                _walk(val, cur_op)

    _walk(node, None)
    return runs


def _py_is_wildcard_case(case: ast.match_case) -> bool:
    pat = case.pattern
    return isinstance(pat, ast.MatchAs) and pat.pattern is None and pat.name is None


def _py_is_elif(node: ast.If, lines: list[str]) -> bool:
    idx = node.lineno - 1
    return 0 <= idx < len(lines) and lines[idx].lstrip().startswith("elif")


def _py_function_metrics(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
    lines: list[str],
    *,
    is_method: bool,
) -> tuple[int, int, int, int, int]:
    """Return (cyclomatic, cognitive, param_count, max_depth, deepest_line)."""
    is_elif = _qa_attr("_py_is_elif", _py_is_elif)
    is_wildcard_case = _qa_attr("_py_is_wildcard_case", _py_is_wildcard_case)
    count_boolop_seqs = _qa_attr("_py_count_boolop_sequences", _py_count_boolop_sequences)

    cyclomatic = 1
    cognitive = 0
    max_depth = 0
    deepest_line = fn_node.lineno
    fn_name = fn_node.name

    raw_params = [a.arg for a in (*fn_node.args.posonlyargs, *fn_node.args.args)]
    if is_method and raw_params and raw_params[0] in {"self", "cls"}:
        raw_params = raw_params[1:]
    param_count = len(raw_params) + len(fn_node.args.kwonlyargs)

    def _note_depth(depth: int, lineno: int) -> None:
        nonlocal max_depth, deepest_line
        if depth > max_depth:
            max_depth = depth
            deepest_line = lineno

    def _walk(node: ast.AST, depth: int, in_boolop: bool = False) -> None:
        nonlocal cyclomatic, cognitive
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        if isinstance(node, ast.Lambda):
            _walk(node.body, depth + 1, False)
            return
        if isinstance(node, ast.If):
            cyclomatic += 1
            if is_elif(node, lines):
                cognitive += 1
                next_depth = depth
            else:
                cognitive += 1 + depth
                next_depth = depth + 1
                _note_depth(next_depth, node.lineno)
            _walk(node.test, depth, False)
            for stmt in node.body:
                _walk(stmt, next_depth, False)
            if node.orelse:
                if (
                    len(node.orelse) == 1
                    and isinstance(node.orelse[0], ast.If)
                    and is_elif(node.orelse[0], lines)
                ):
                    _walk(node.orelse[0], next_depth, False)
                else:
                    cognitive += 1
                    for stmt in node.orelse:
                        _walk(stmt, next_depth, False)
            return
        if isinstance(node, (ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler)):
            cyclomatic += 1
            cognitive += 1 + depth
            next_depth = depth + 1
            _note_depth(next_depth, node.lineno)
            if isinstance(node, ast.While):
                _walk(node.test, depth, False)
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                _walk(node.iter, depth, False)
            for stmt in node.body:
                _walk(stmt, next_depth, False)
            if isinstance(node, (ast.For, ast.AsyncFor, ast.While)) and node.orelse:
                cognitive += 1
                for stmt in node.orelse:
                    _walk(stmt, next_depth, False)
            return
        if isinstance(node, ast.Match):
            cognitive += 1 + depth
            next_depth = depth + 1
            _note_depth(next_depth, node.lineno)
            for case in node.cases:
                if not is_wildcard_case(case):
                    cyclomatic += 1
                for stmt in case.body:
                    _walk(stmt, next_depth, False)
            return
        if isinstance(node, ast.IfExp):
            cyclomatic += 1
            cognitive += 1 + depth
            _walk(node.test, depth, False)
            _walk(node.body, depth + 1, False)
            _walk(node.orelse, depth + 1, False)
            return
        if isinstance(node, ast.BoolOp):
            cyclomatic += max(0, len(node.values) - 1)
            if not in_boolop:
                cognitive += count_boolop_seqs(node)
            for val in node.values:
                _walk(val, depth, True)
            return
        if isinstance(node, ast.comprehension):
            cyclomatic += 1 + len(node.ifs)
            _walk(node.iter, depth, False)
            for cond in node.ifs:
                _walk(cond, depth, False)
            return
        if isinstance(node, ast.Call):
            fn_expr = node.func
            is_self = (
                is_method
                and isinstance(fn_expr, ast.Attribute)
                and isinstance(fn_expr.value, ast.Name)
                and fn_expr.value.id == "self"
                and fn_expr.attr == fn_name
            )
            if (isinstance(fn_expr, ast.Name) and fn_expr.id == fn_name) or is_self:
                cognitive += 1
        for child in ast.iter_child_nodes(node):
            _walk(child, depth, False)

    for stmt in fn_node.body:
        _walk(stmt, 0, False)
    return cyclomatic, cognitive, param_count, max_depth, deepest_line


def _py_is_swallowed_except(handler: ast.ExceptHandler) -> bool:
    if not handler.body:
        return True
    for stmt in handler.body:
        if isinstance(stmt, ast.Pass):
            continue
        if (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and (stmt.value.value is Ellipsis or isinstance(stmt.value.value, str))
        ):
            continue
        return False
    return True


def _py_except_severity(h: ast.ExceptHandler, exc_desc: str) -> str:
    if h.type is None:
        return "high"
    is_tup = isinstance(h.type, ast.Tuple) and any(
        _py_dotted_name(e) in {"Exception", "BaseException"} for e in h.type.elts
    )
    return "medium" if exc_desc in {"Exception", "BaseException"} or is_tup else "low"


def _py_resolve_alias(dotted: str, alias_map: dict[str, str]) -> str:
    if not dotted:
        return ""
    head, sep, rest = dotted.partition(".")
    res = alias_map.get(head, head)
    return f"{res}{sep}{rest}" if sep else res


def _py_has_valid_timeout(call: ast.Call) -> bool:
    return any(
        kw.arg is None
        or (
            kw.arg == "timeout"
            and not (isinstance(kw.value, ast.Constant) and kw.value.value is None)
        )
        for kw in call.keywords
    )


def _py_qfinding(
    state: _AnalysisState,
    path: str,
    ln: tuple[int, int],
    sym: str | None,
    kind: str,
    k: str,
    v: str = "",
    o: str = "",
) -> None:
    dm: dict[str, Any]
    if kind == "m":
        rid, vt, cat, sev = "qual-mutable-default", "mutable_default_arg", "structure", "medium"
        ti, tzh = f"Mutable default for '{k}' in {o}", f"函数 {o} 参数 '{k}' 使用可变默认值"
        sm, rem = f"Parameter `{k}` defaults to mutable `{v}`.", "Use `None` as default."
        dm = {"param_name": k, "default_kind": v}
    elif kind == "s":
        rid, vt, cat, sev = "qual-shadow-builtin", "shadowed_builtin", "structure", "low"
        ti, tzh = f"Shadowed builtin '{k}' ({v})", f"遮蔽 Python 内置标识符 '{k}' ({v})"
        sm, rem = f"`{k}` shadows builtin `{k}` in {v} scope.", f"Rename `{k}`."
        dm = {"builtin_name": k, "scope_kind": v}
    elif kind == "t":
        rid, vt, cat, sev = "qual-missing-timeout", "missing_timeout", "error_handling", "medium"
        ti, tzh = f"Missing timeout on {k}()", f"出站 HTTP 请求 {k}() 缺少 timeout 参数"
        sm, rem = f"`{k}()` omits `timeout=`.", "Pass an explicit `timeout=`."
        dm = {"http_api": k}
    elif kind == "u":
        d = int(v)
        rid, vt, cat = "qual-unreachable-code", "unreachable_code", "dead_code"
        sev = "medium" if d >= 5 else "low"
        ti, tzh = f"Unreachable code after {k}", f"{k} 之后存在不可达代码"
        sm, rem = f"{d} line(s) follow `{k}`.", "Remove dead code or guard exit."
        dm = {"dead_lines": d}
    elif kind == "x":
        rid, vt, cat, sev = "qual-swallowed-exception", "swallowed_exception", "error_handling", v
        ti, tzh = f"Swallowed exception ({k})", f"异常被静默吞掉 ({k})"
        sm, rem = f"Handler for `{k}` has only `pass`/`...`.", "Log, handle, or re-raise."
        dm = {"exception_type": k}
    else:
        rid, vt, cat, sev = "qual-unclosed-resource", "resource_leak", "resource_leak", v
        dm = {"resource_api": k}
        if k.endswith(".acquire") and not k.endswith("().acquire"):
            rn = k.removesuffix(".acquire")
            ti, tzh = f"Lock without release: {k}()", f"锁 {k}() 缺少 release()"
            sm, rem = f"`{k}()` lacks `.release()` in scope.", f"Use `with {rn}:` or `.release()`."
        else:
            ti, tzh = f"Unclosed resource from {k}()", f"资源未正确关闭：{k}()"
            sm, rem = f"`{k}()` lacks `with` or `.{o}()`.", f"Use `with` or `.{o}()` in `finally`."
    mk = _qa_attr("_make_finding", _make_finding)
    state.findings.append(
        mk(
            rule_id=rid,
            vulnerability_type=vt,
            category=cat,
            severity=sev,
            title=ti,
            title_zh=tzh,
            file_path=path,
            line_start=ln[0],
            line_end=ln[1],
            symbol_name=sym,
            summary=sm,
            domain_metrics=dm,
            remediation=rem,
        )
    )


def _py_check_scope_quality(
    stmts: list[ast.stmt],
    path: str,
    sym: str | None,
    scope_kind: str,
    alias_map: dict[str, str],
    state: _AnalysisState,
    *,
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef | None = None,
    skip_tc: bool = False,
) -> None:
    """Detect mutable defaults, builtin shadowing, and missing HTTP timeouts."""
    is_tc = _qa_attr("_py_is_type_checking", _py_is_type_checking)
    local_alias, seen, bad_cli, ok_cli = alias_map, set[str](), set[str](), set[str]()

    def _sp(n: ast.AST) -> tuple[int, int]:
        ln = getattr(n, "lineno", 1)
        return (ln, getattr(n, "end_lineno", ln) or ln)

    def _sh(n: ast.AST, name: str, sk: str) -> None:
        if name in _PY_SHADOW and name not in seen:
            seen.add(name)
            _py_qfinding(state, path, _sp(n), sym, "s", name, sk)

    def _defaults(fn: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda) -> None:
        pos = [*fn.args.posonlyargs, *fn.args.args]
        off = len(pos) - len(fn.args.defaults)
        pairs = [(pos[off + i].arg, d) for i, d in enumerate(fn.args.defaults)]
        kw_zip = zip(fn.args.kwonlyargs, fn.args.kw_defaults, strict=True)
        pairs.extend((k.arg, d) for k, d in kw_zip if d is not None)
        owner = sym or "<lambda>"
        for pn, df in pairs:
            kd = _PY_MAST.get(type(df))
            if kd is None and isinstance(df, ast.Call):
                res = _py_resolve_alias(_py_dotted_name(df.func), local_alias)
                if res in _PY_MCTORS:
                    kd = f"{res.rsplit('.', 1)[-1]}()"
            if kd is not None:
                _py_qfinding(state, path, _sp(df), sym, "m", pn, kd, owner)

    def _names(tgt: ast.AST, sk: str) -> None:
        ts: list[ast.AST] = [tgt]
        while ts:
            c = ts.pop()
            if isinstance(c, ast.Name):
                _sh(c, c.id, sk)
            elif isinstance(c, (ast.Tuple, ast.List)):
                ts.extend(reversed(c.elts))
            elif isinstance(c, ast.Starred):
                ts.append(c.value)

    def _cli(vn: str, val: ast.expr | None) -> None:
        if isinstance(val, ast.Call):
            ctor = _py_resolve_alias(_py_dotted_name(val.func), local_alias)
            hx = ctor in {"httpx.Client", "httpx.AsyncClient"}
            if ctor == "requests.Session" or (hx and not _py_has_valid_timeout(val)):
                bad_cli.add(vn)
                ok_cli.discard(vn)
            elif hx:
                ok_cli.add(vn)
                bad_cli.discard(vn)

    if fn_node is not None:
        _defaults(fn_node)
        a = fn_node.args
        for an in (*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg):
            if an is not None:
                _sh(an, an.arg, "parameter")

    stack: list[ast.AST] = list(reversed(stmts))
    while stack:
        node = stack.pop()
        if isinstance(node, ast.If) and skip_tc and is_tc(node):
            stack.extend(reversed(node.orelse))
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            _sh(node, node.name, scope_kind)
            continue
        if isinstance(node, ast.Lambda):
            _defaults(node)
        elif isinstance(node, ast.Assign) or (
            isinstance(node, ast.AnnAssign) and node.value is not None
        ):
            for t in node.targets if isinstance(node, ast.Assign) else (node.target,):
                _names(t, scope_kind)
                if isinstance(t, ast.Name):
                    _cli(t.id, node.value)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.NamedExpr, ast.comprehension)):
            _names(
                node.target, "comprehension" if isinstance(node, ast.comprehension) else scope_kind
            )
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for it in node.items:
                if it.optional_vars is not None:
                    _names(it.optional_vars, scope_kind)
                    if isinstance(it.optional_vars, ast.Name):
                        _cli(it.optional_vars.id, it.context_expr)
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs)) and node.name:
            _sh(node, node.name, scope_kind)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            if local_alias is alias_map:
                local_alias = dict(alias_map)
            base = node.module or "" if isinstance(node, ast.ImportFrom) else ""
            for al in node.names:
                if al.name == "*":
                    continue
                bn = al.asname or (al.name if base else al.name.split(".", 1)[0])
                if base in {"requests", "httpx", "collections", "builtins"}:
                    local_alias[bn] = f"{base}.{al.name}"
                elif not base and isinstance(node, ast.Import):
                    local_alias[bn] = al.name if al.asname else bn
                _sh(node, bn, scope_kind)
            continue
        elif isinstance(node, ast.Call):
            if not isinstance(node.func, ast.Name) or node.func.id in local_alias:
                res = _py_resolve_alias(_py_dotted_name(node.func), local_alias)
                api: str | None = None
                if "." in res:
                    pkg, m = res.rsplit(".", 1)
                    lib = pkg in _PY_HTTP_LIBS and (pkg == "httpx" or m != "stream")
                    if m in _PY_HTTP_VERBS and (lib or (pkg in bad_cli and pkg not in ok_cli)):
                        api = res
                elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Call):
                    ctor = _py_resolve_alias(_py_dotted_name(node.func.value.func), local_alias)
                    m = node.func.attr
                    s_ok = ctor == "requests.Session" and m in _PY_HTTP_VERBS - {"stream"}
                    h_ok = ctor in {"httpx.Client", "httpx.AsyncClient"} and m in _PY_HTTP_VERBS
                    if s_ok or (h_ok and not _py_has_valid_timeout(node.func.value)):
                        api = f"{ctor}().{m}"
                if api is not None and not _py_has_valid_timeout(node):
                    _py_qfinding(state, path, _sp(node), sym, "t", api)
        _py_push(stack, node)


def _py_check_unreachable_in_block(
    stmts: list[ast.stmt], file_path: str, symbol_name: str | None, state: _AnalysisState
) -> None:
    for idx, stmt in enumerate(stmts):
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            if idx + 1 < len(stmts):
                d_s, d_e = stmts[idx + 1].lineno, stmts[-1].end_lineno or stmts[-1].lineno
                d_l, kw = max(1, d_e - d_s + 1), type(stmt).__name__.lower()
                _py_qfinding(state, file_path, (d_s, d_e), symbol_name, "u", kw, str(d_l))
            break


def _py_check_scope_resources(
    body: list[ast.stmt], file_path: str, symbol_name: str | None, state: _AnalysisState
) -> None:
    """Detect Python open/sqlite3.connect/socket.socket/Lock.acquire lacking with or close/release."""
    dotted_name = _qa_attr("_py_dotted_name", _py_dotted_name)
    py_resource_calls = _qa_attr("_PY_RESOURCE_CALLS", _PY_RESOURCE_CALLS)
    safe_vars, closed_vars = set[str](), set[str]()
    released_vars, returned_vars = set[str](), set[str]()
    with_cids, ret_cids, skip_attr = set[int](), set[int](), set[int]()
    assigned: dict[int, str] = {}
    calls: list[ast.Call] = []

    stack: list[ast.AST] = list(reversed(body))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                for sub in ast.walk(item.context_expr):
                    if isinstance(sub, ast.Call):
                        with_cids.add(id(sub))
                    elif isinstance(sub, ast.Name):
                        safe_vars.add(sub.id)
        elif isinstance(node, ast.Return) and node.value is not None:
            if isinstance(node.value, ast.Call):
                ret_cids.add(id(node.value))
            elif isinstance(node.value, ast.Name):
                returned_vars.add(node.value.id)
            elif isinstance(node.value, (ast.Tuple, ast.List)):
                returned_vars.update(e.id for e in node.value.elts if isinstance(e, ast.Name))
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Call):
            for tgt in node.targets if isinstance(node, ast.Assign) else [node.target]:
                if isinstance(tgt, ast.Name):
                    assigned[id(node.value)] = tgt.id
                elif isinstance(tgt, ast.Attribute):
                    skip_attr.add(id(node.value))
        elif isinstance(node, ast.Call):
            calls.append(node)
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"close", "release"}:
                if t := dotted_name(node.func.value):
                    (closed_vars if node.func.attr == "close" else released_vars).add(t)
        _py_push(stack, node)

    for node in calls:
        if id(node) in with_cids or id(node) in ret_cids or id(node) in skip_attr:
            continue
        dotted, kind, exp, sev = dotted_name(node.func), None, "close", "medium"
        if dotted in py_resource_calls:
            kind = dotted
            if dotted in {"sqlite3.connect", "socket.socket"}:
                sev = "high"
        elif isinstance(node.func, ast.Attribute) and node.func.attr == "acquire":
            recv = node.func.value
            rname = dotted_name(recv)
            if isinstance(recv, ast.Call) and (callee := dotted_name(recv.func)).endswith(
                ("Lock", "RLock", "Semaphore", "BoundedSemaphore")
            ):
                kind, exp, sev = f"{callee}().acquire", "release", "high"
            elif rname and ("lock" in rname.lower() or "sem" in rname.lower()):
                if rname in released_vars:
                    continue
                kind, exp, sev = f"{rname}.acquire", "release", "high"
        if kind is None:
            continue
        is_lock = kind.endswith(".acquire") and not kind.endswith("().acquire")
        if not is_lock:
            var = assigned.get(id(node))
            if var is not None and (
                var in safe_vars
                or var in returned_vars
                or (var in closed_vars if exp == "close" else var in released_vars)
            ):
                continue
        ln = (node.lineno, node.end_lineno or node.lineno)
        _py_qfinding(state, file_path, ln, symbol_name, "r", kind, sev, exp)


def _analyze_python_file(src: _SourceFile, state: _AnalysisState) -> None:
    try:
        tree = ast.parse(src.text, filename=src.rel_path)
    except (SyntaxError, RecursionError, ValueError):
        return

    is_type_checking = _qa_attr("_py_is_type_checking", _py_is_type_checking)
    check_unreachable = _qa_attr("_py_check_unreachable_in_block", _py_check_unreachable_in_block)
    check_scope_resources = _qa_attr("_py_check_scope_resources", _py_check_scope_resources)
    is_swallowed_except = _qa_attr("_py_is_swallowed_except", _py_is_swallowed_except)
    emit_god_class = _qa_attr("_emit_god_class", _emit_god_class)
    fn_metrics = _qa_attr("_py_function_metrics", _py_function_metrics)
    count_code_lines = _qa_attr("_count_code_lines", _count_code_lines)
    emit_cx = _qa_attr("_emit_complexity_and_structure", _emit_complexity_and_structure)

    alias_map: dict[str, str] = {}

    # Collect module-level imports (excluding TYPE_CHECKING blocks and function bodies).
    def _collect_imports(stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(stmt, ast.If):
                if not is_type_checking(stmt):
                    _collect_imports(stmt.body)
                _collect_imports(stmt.orelse)
                continue
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    src.imports.append((alias.name, stmt.lineno, "py_abs"))
                    local_name = alias.asname or alias.name.split(".", 1)[0]
                    alias_map[local_name] = alias.name if alias.asname else local_name
            elif isinstance(stmt, ast.ImportFrom):
                base = stmt.module or ""
                kind = f"py_rel:{stmt.level}" if stmt.level > 0 else "py_abs"
                if base:
                    src.imports.append((base, stmt.lineno, kind))
                for alias in stmt.names:
                    if alias.name == "*":
                        continue
                    sub = f"{base}.{alias.name}" if base else alias.name
                    src.imports.append((sub, stmt.lineno, kind))
                    if base in {"requests", "httpx", "collections", "builtins"}:
                        alias_map[alias.asname or alias.name] = f"{base}.{alias.name}"
            elif isinstance(stmt, (ast.Try, ast.TryStar)):
                for blk in (
                    stmt.body,
                    *(h.body for h in stmt.handlers),
                    stmt.orelse,
                    stmt.finalbody,
                ):
                    _collect_imports(blk)

    _collect_imports(tree.body)
    check_unreachable(tree.body, src.rel_path, None, state)
    check_scope_resources(tree.body, src.rel_path, None, state)
    _py_check_scope_quality(tree.body, src.rel_path, None, "module", alias_map, state, skip_tc=True)

    def _walk_body_checks(stmts: list[ast.stmt], sym: str | None) -> None:
        check_unreachable(stmts, src.rel_path, sym, state)
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While)):
                _walk_body_checks(stmt.body, sym)
                if stmt.orelse:
                    _walk_body_checks(stmt.orelse, sym)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                _walk_body_checks(stmt.body, sym)
            elif isinstance(stmt, (ast.Try, ast.TryStar)):
                _walk_body_checks(stmt.body, sym)
                for h in stmt.handlers:
                    if is_swallowed_except(h):
                        ed = ast.unparse(h.type) if h.type is not None else "bare except"
                        hl = (h.lineno, h.end_lineno or h.lineno)
                        _py_qfinding(
                            state, src.rel_path, hl, sym, "x", ed, _py_except_severity(h, ed)
                        )
                    _walk_body_checks(h.body, sym)
                for tail in (stmt.orelse, stmt.finalbody):
                    if tail:
                        _walk_body_checks(tail, sym)
            elif isinstance(stmt, ast.Match):
                for case in stmt.cases:
                    _walk_body_checks(case.body, sym)

    def _visit_def(node: ast.AST, class_prefix: str = "") -> None:
        if isinstance(node, ast.ClassDef):
            cls_name = f"{class_prefix}{node.name}"
            mc = sum(1 for x in node.body if isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef)))
            emit_god_class(
                state,
                file_path=src.rel_path,
                class_name=cls_name,
                start_line=node.lineno,
                end_line=node.end_lineno or node.lineno,
                method_count=mc,
            )
            _walk_body_checks(node.body, cls_name)
            for item in node.body:
                _visit_def(item, class_prefix=f"{cls_name}.")
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            full_name = f"{class_prefix}{node.name}"
            end_line = node.end_lineno or node.lineno
            cyc, cog, params, max_depth, deepest_line = fn_metrics(
                node, src.lines, is_method=bool(class_prefix)
            )
            loc = count_code_lines(src.lines, node.lineno, end_line, "python")
            emit_cx(
                state,
                file_path=src.rel_path,
                symbol_name=full_name,
                start_line=node.lineno,
                end_line=end_line,
                cyclomatic=cyc,
                cognitive=cog,
                loc=loc,
                param_count=params,
                max_depth=max_depth,
                deepest_line=deepest_line,
            )
            _py_check_scope_quality(
                node.body, src.rel_path, full_name, "variable", alias_map, state, fn_node=node
            )
            _walk_body_checks(node.body, full_name)
            check_scope_resources(node.body, src.rel_path, full_name, state)
            pending: list[ast.AST] = [s for s in reversed(node.body) if isinstance(s, _PY_COMPOUND)]
            while pending:
                cur = pending.pop()
                if isinstance(cur, _PY_DEFS):
                    _visit_def(cur, class_prefix=f"{full_name}.")
                else:
                    ch = [c for c in ast.iter_child_nodes(cur) if isinstance(c, _PY_COMPOUND)]
                    ch.reverse()
                    pending.extend(ch)
            return
        if hasattr(node, "body") and isinstance(node.body, list):
            for stmt in node.body:
                _visit_def(stmt, class_prefix=class_prefix)

    _walk_body_checks(tree.body, None)
    for stmt in tree.body:
        _visit_def(stmt)
