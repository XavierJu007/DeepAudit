"""Python AST code quality, complexity, resource, and dead-code analyzer."""

from __future__ import annotations

import ast
from collections.abc import Iterator

from .constants import _PY_RESOURCE_CALLS
from .files_and_metrics import (
    _count_code_lines,
    _emit_complexity_and_structure,
    _emit_god_class,
)
from .models import _AnalysisState, _make_finding, _qa_attr, _SourceFile


def _py_is_type_checking(node: ast.If) -> bool:
    test = node.test
    return (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
        isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
    )


def _py_dotted_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _py_dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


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
                if len(node.orelse) == 1 and isinstance(node.orelse[0], ast.If) and is_elif(
                    node.orelse[0], lines
                ):
                    _walk(node.orelse[0], next_depth, False)
                else:
                    cognitive += 1
                    for stmt in node.orelse:
                        _walk(stmt, next_depth, False)
            return
        if isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            cyclomatic += 1
            cognitive += 1 + depth
            next_depth = depth + 1
            _note_depth(next_depth, node.lineno)
            if isinstance(node, ast.While):
                _walk(node.test, depth, False)
            else:
                _walk(node.iter, depth, False)
            for stmt in node.body:
                _walk(stmt, next_depth, False)
            if node.orelse:
                cognitive += 1
                for stmt in node.orelse:
                    _walk(stmt, next_depth, False)
            return
        if isinstance(node, ast.ExceptHandler):
            cyclomatic += 1
            cognitive += 1 + depth
            next_depth = depth + 1
            _note_depth(next_depth, node.lineno)
            for stmt in node.body:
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
            if isinstance(node.func, ast.Name) and node.func.id == fn_name:
                cognitive += 1
            elif (
                is_method
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "self"
                and node.func.attr == fn_name
            ):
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
            and stmt.value.value is Ellipsis
        ):
            continue
        return False
    return True


def _py_check_unreachable_in_block(
    stmts: list[ast.stmt], file_path: str, symbol_name: str | None, state: _AnalysisState
) -> None:
    make_finding = _qa_attr("_make_finding", _make_finding)
    for idx, stmt in enumerate(stmts):
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            if idx + 1 < len(stmts):
                first_dead = stmts[idx + 1]
                last_dead = stmts[-1]
                dead_start = first_dead.lineno
                dead_end = last_dead.end_lineno or last_dead.lineno
                dead_lines = max(1, dead_end - dead_start + 1)
                state.findings.append(
                    make_finding(
                        rule_id="qual-unreachable-code",
                        vulnerability_type="unreachable_code",
                        category="dead_code",
                        severity="medium" if dead_lines >= 5 else "low",
                        title=f"Unreachable code after {type(stmt).__name__.lower()}",
                        title_zh=f"{type(stmt).__name__.lower()} 之后存在不可达代码",
                        file_path=file_path,
                        line_start=dead_start,
                        line_end=dead_end,
                        symbol_name=symbol_name,
                        summary=(
                            f"{dead_lines} line(s) immediately follow an unconditional "
                            f"`{type(stmt).__name__.lower()}` statement and can never execute."
                        ),
                        domain_metrics={"dead_lines": dead_lines},
                        remediation=(
                            "Remove the dead statements or move the terminating control-flow "
                            "statement behind the intended condition."
                        ),
                    )
                )
            break


def _py_check_scope_resources(
    body: list[ast.stmt],
    file_path: str,
    symbol_name: str | None,
    state: _AnalysisState,
) -> None:
    """Detect Python open/sqlite3.connect/socket.socket/Lock.acquire lacking with or close/release."""
    dotted_name = _qa_attr("_py_dotted_name", _py_dotted_name)
    py_resource_calls = _qa_attr("_PY_RESOURCE_CALLS", _PY_RESOURCE_CALLS)
    make_finding = _qa_attr("_make_finding", _make_finding)

    safe_vars: set[str] = set()
    closed_vars: set[str] = set()
    released_vars: set[str] = set()
    with_call_ids: set[int] = set()
    returned_call_ids: set[int] = set()
    returned_vars: set[str] = set()

    def _iter_scope(node: ast.AST) -> Iterator[ast.AST]:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        yield node
        for child in ast.iter_child_nodes(node):
            yield from _iter_scope(child)

    def _collect_context_refs(expr: ast.expr) -> None:
        for sub in ast.walk(expr):
            if isinstance(sub, ast.Call):
                with_call_ids.add(id(sub))
            elif isinstance(sub, ast.Name):
                safe_vars.add(sub.id)

    nodes: list[ast.AST] = []
    for stmt in body:
        nodes.extend(_iter_scope(stmt))

    for node in nodes:
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                _collect_context_refs(item.context_expr)
        elif isinstance(node, ast.Return) and node.value is not None:
            if isinstance(node.value, ast.Call):
                returned_call_ids.add(id(node.value))
            elif isinstance(node.value, ast.Name):
                returned_vars.add(node.value.id)
            elif isinstance(node.value, (ast.Tuple, ast.List)):
                for elt in node.value.elts:
                    if isinstance(elt, ast.Name):
                        returned_vars.add(elt.id)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "close":
                target = dotted_name(node.func.value)
                if target:
                    closed_vars.add(target)
            elif node.func.attr == "release":
                target = dotted_name(node.func.value)
                if target:
                    released_vars.add(target)

    # Track direct assignment targets for each call expression in the scope.
    assigned_target: dict[int, str] = {}
    skip_attr_assign: set[int] = set()
    for node in nodes:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    assigned_target[id(node.value)] = tgt.id
                elif isinstance(tgt, ast.Attribute):
                    skip_attr_assign.add(id(node.value))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.value, ast.Call):
            if isinstance(node.target, ast.Name):
                assigned_target[id(node.value)] = node.target.id
            elif isinstance(node.target, ast.Attribute):
                skip_attr_assign.add(id(node.value))

    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        if id(node) in with_call_ids or id(node) in returned_call_ids or id(node) in skip_attr_assign:
            continue
        dotted = dotted_name(node.func)
        kind: str | None = None
        expected_close = "close"
        severity = "medium"
        if dotted in py_resource_calls:
            kind = dotted
            if dotted in {"sqlite3.connect", "socket.socket"}:
                severity = "high"
        elif isinstance(node.func, ast.Attribute) and node.func.attr == "acquire":
            # Distinguish lock.acquire() / Lock().acquire() from unrelated acquire() calls.
            recv = node.func.value
            recv_name = dotted_name(recv)
            if isinstance(recv, ast.Call):
                callee = dotted_name(recv.func)
                if callee.endswith(("Lock", "RLock", "Semaphore", "BoundedSemaphore")):
                    kind = f"{callee}().acquire"
                    expected_close = "release"
                    severity = "high"
            elif recv_name and ("lock" in recv_name.lower() or "sem" in recv_name.lower()):
                if recv_name in released_vars:
                    continue
                state.findings.append(
                    make_finding(
                        rule_id="qual-unclosed-resource",
                        vulnerability_type="resource_leak",
                        category="resource_leak",
                        severity="high",
                        title=f"Lock acquired without matching release: {recv_name}.acquire()",
                        title_zh=f"锁 {recv_name}.acquire() 缺少对应的 release()",
                        file_path=file_path,
                        line_start=node.lineno,
                        line_end=node.end_lineno or node.lineno,
                        symbol_name=symbol_name,
                        summary=(
                            f"`{recv_name}.acquire()` is called outside a `with` block and has "
                            "no matching `.release()` in the same scope."
                        ),
                        domain_metrics={"resource_api": f"{recv_name}.acquire"},
                        remediation=(
                            f"Use `with {recv_name}:` or wrap the critical section in "
                            f"`try: ... finally: {recv_name}.release()`."
                        ),
                    )
                )
                continue
        if kind is None:
            continue
        var = assigned_target.get(id(node))
        if var is not None:
            if var in safe_vars or var in returned_vars:
                continue
            if expected_close == "close" and var in closed_vars:
                continue
            if expected_close == "release" and var in released_vars:
                continue
        state.findings.append(
            make_finding(
                rule_id="qual-unclosed-resource",
                vulnerability_type="resource_leak",
                category="resource_leak",
                severity=severity,
                title=f"Unclosed resource from {kind}()",
                title_zh=f"资源未正确关闭：{kind}()",
                file_path=file_path,
                line_start=node.lineno,
                line_end=node.end_lineno or node.lineno,
                symbol_name=symbol_name,
                summary=(
                    f"`{kind}()` is opened outside a `with` context manager without a matching "
                    f"`.{expected_close}()` in the same scope."
                ),
                domain_metrics={"resource_api": kind},
                remediation=(
                    f"Manage `{kind}()` with a `with` statement or ensure "
                    f"`.{expected_close}()` runs in a `finally` block."
                ),
            )
        )


def _analyze_python_file(src: _SourceFile, state: _AnalysisState) -> None:
    try:
        tree = ast.parse(src.text, filename=src.rel_path)
    except SyntaxError:
        return

    is_type_checking = _qa_attr("_py_is_type_checking", _py_is_type_checking)
    check_unreachable = _qa_attr("_py_check_unreachable_in_block", _py_check_unreachable_in_block)
    check_scope_resources = _qa_attr("_py_check_scope_resources", _py_check_scope_resources)
    is_swallowed_except = _qa_attr("_py_is_swallowed_except", _py_is_swallowed_except)
    make_finding = _qa_attr("_make_finding", _make_finding)
    emit_god_class = _qa_attr("_emit_god_class", _emit_god_class)
    fn_metrics = _qa_attr("_py_function_metrics", _py_function_metrics)
    count_code_lines = _qa_attr("_count_code_lines", _count_code_lines)
    emit_cx = _qa_attr("_emit_complexity_and_structure", _emit_complexity_and_structure)

    # Collect module-level imports (excluding TYPE_CHECKING blocks and function bodies).
    def _collect_imports(stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(stmt, ast.If):
                if is_type_checking(stmt):
                    _collect_imports(stmt.orelse)
                else:
                    _collect_imports(stmt.body)
                    _collect_imports(stmt.orelse)
                continue
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    src.imports.append((alias.name, stmt.lineno, "py_abs"))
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
            elif isinstance(stmt, (ast.Try, ast.TryStar)):
                _collect_imports(stmt.body)
                for h in stmt.handlers:
                    _collect_imports(h.body)
                _collect_imports(stmt.orelse)
                _collect_imports(stmt.finalbody)

    _collect_imports(tree.body)
    check_unreachable(tree.body, src.rel_path, None, state)
    check_scope_resources(tree.body, src.rel_path, None, state)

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
                        exc_desc = ast.unparse(h.type) if h.type is not None else "bare except"
                        sev = (
                            "high"
                            if h.type is None
                            else ("medium" if exc_desc in {"Exception", "BaseException"} else "low")
                        )
                        state.findings.append(
                            make_finding(
                                rule_id="qual-swallowed-exception",
                                vulnerability_type="swallowed_exception",
                                category="error_handling",
                                severity=sev,
                                title=f"Swallowed exception ({exc_desc})",
                                title_zh=f"异常被静默吞掉 ({exc_desc})",
                                file_path=src.rel_path,
                                line_start=h.lineno,
                                line_end=h.end_lineno or h.lineno,
                                symbol_name=sym,
                                summary=(
                                    f"Exception handler for `{exc_desc}` only contains `pass`/`...` "
                                    "without logging, handling, or re-raising."
                                ),
                                domain_metrics={"exception_type": exc_desc},
                                remediation=(
                                    "Log the exception with context, handle the specific failure "
                                    "mode, or re-raise it instead of silently suppressing errors."
                                ),
                            )
                        )
                    _walk_body_checks(h.body, sym)
                if stmt.orelse:
                    _walk_body_checks(stmt.orelse, sym)
                if stmt.finalbody:
                    _walk_body_checks(stmt.finalbody, sym)
            elif isinstance(stmt, ast.Match):
                for case in stmt.cases:
                    _walk_body_checks(case.body, sym)

    def _visit_def(node: ast.AST, class_prefix: str = "") -> None:
        if isinstance(node, ast.ClassDef):
            methods = [
                item
                for item in node.body
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
            ]
            emit_god_class(
                state,
                file_path=src.rel_path,
                class_name=f"{class_prefix}{node.name}",
                start_line=node.lineno,
                end_line=node.end_lineno or node.lineno,
                method_count=len(methods),
            )
            for item in node.body:
                _visit_def(item, class_prefix=f"{class_prefix}{node.name}.")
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
            _walk_body_checks(node.body, full_name)
            check_scope_resources(node.body, src.rel_path, full_name, state)
            for stmt in node.body:
                for child in _py_direct_nested_defs(stmt):
                    _visit_def(child, class_prefix=f"{full_name}.")
            return
        if hasattr(node, "body") and isinstance(node.body, list):
            for stmt in node.body:
                _visit_def(stmt, class_prefix=class_prefix)

    def _py_direct_nested_defs(stmt: ast.AST) -> list[ast.AST]:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return [stmt]
        found: list[ast.AST] = []
        for child in ast.iter_child_nodes(stmt):
            found.extend(_py_direct_nested_defs(child))
        return found

    _walk_body_checks(tree.body, None)
    for stmt in tree.body:
        _visit_def(stmt)
