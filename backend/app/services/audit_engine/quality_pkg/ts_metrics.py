"""Tree-sitter function metrics, empty-catch, and unreachable-code helpers."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from app.services.audit_engine.ast_context import (
    _node_end_line,
    _node_line,
    _node_text,
    _ts_call_callee,
    _walk_ts,
)

from .constants import (
    _TS_BLOCK_TYPES,
    _TS_CASE_TYPES,
    _TS_FUNC_TYPES,
    _TS_LOGICAL_OPS,
    _TS_LOOP_TYPES,
    _TS_SWITCH_TYPES,
    _TS_TERMINATOR_TYPES,
    _TS_TERNARY_TYPES,
)
from .models import _AnalysisState, _make_finding, _qa_attr


def _ts_is_else_if(node: Any) -> bool:
    parent = node.parent
    if parent is None:
        return False
    if parent.type == "else_clause":
        return True
    if parent.type == "if_statement":
        alt = parent.child_by_field_name("alternative")
        return alt is not None and alt.id == node.id
    return False


def _ts_is_default_case(node: Any) -> bool:
    node_text = _qa_attr("_node_text", _node_text)
    if node.type == "switch_block_statement_group":
        for c in node.named_children:
            if c.type == "switch_label" and node_text(c).strip() == "default":
                return True
    return False


def _ts_binary_op(node: Any) -> str:
    node_text: Callable[[Any], str] = _qa_attr("_node_text", _node_text)
    logical_ops = _qa_attr("_TS_LOGICAL_OPS", _TS_LOGICAL_OPS)
    op = node.child_by_field_name("operator")
    if op is not None:
        return node_text(op).strip()
    for c in node.children:
        if not c.is_named:
            txt = node_text(c).strip()
            if txt in logical_ops:
                return txt
    return ""


def _ts_count_logical_runs(node: Any) -> int:
    binary_op = _qa_attr("_ts_binary_op", _ts_binary_op)
    logical_ops = _qa_attr("_TS_LOGICAL_OPS", _TS_LOGICAL_OPS)
    runs = 0

    def _walk(expr: Any, prev_op: str | None) -> None:
        nonlocal runs
        if expr.type == "parenthesized_expression" and expr.named_children:
            _walk(expr.named_children[0], prev_op)
            return
        if expr.type == "binary_expression":
            op = binary_op(expr)
            if op in logical_ops:
                if op != prev_op:
                    runs += 1
                left = expr.child_by_field_name("left")
                right = expr.child_by_field_name("right")
                if left is not None:
                    _walk(left, op)
                if right is not None:
                    _walk(right, op)

    _walk(node, None)
    return runs


def _ts_param_count(fn_node: Any, language: str) -> int:
    params_node = fn_node.child_by_field_name("parameters")
    if params_node is None:
        return 0
    if language == "go":
        total = 0
        for decl in params_node.named_children:
            if decl.type == "parameter_declaration":
                names = decl.children_by_field_name("name")
                total += len(names) if names else 1
            elif decl.type == "variadic_parameter_declaration":
                total += 1
        return total
    return len(params_node.named_children)


def _ts_function_name(fn_node: Any) -> str:
    node_text: Callable[[Any], str] = _qa_attr("_node_text", _node_text)
    node_line: Callable[[Any], int] = _qa_attr("_node_line", _node_line)
    name_node = fn_node.child_by_field_name("name")
    if name_node is not None:
        return node_text(name_node)
    parent = fn_node.parent
    if parent is not None and parent.type == "variable_declarator":
        vname = parent.child_by_field_name("name")
        if vname is not None:
            return node_text(vname)
    return f"<anonymous:{node_line(fn_node)}>"


def _ts_function_metrics(
    fn_node: Any, body_node: Any, fn_name: str, language: str
) -> tuple[int, int, int, int, int]:
    param_count_fn: Callable[[Any, str], int] = _qa_attr("_ts_param_count", _ts_param_count)
    is_else_if_fn = _qa_attr("_ts_is_else_if", _ts_is_else_if)
    is_default_case_fn = _qa_attr("_ts_is_default_case", _ts_is_default_case)
    binary_op_fn = _qa_attr("_ts_binary_op", _ts_binary_op)
    count_runs_fn = _qa_attr("_ts_count_logical_runs", _ts_count_logical_runs)
    node_line: Callable[[Any], int] = _qa_attr("_node_line", _node_line)
    node_text = _qa_attr("_node_text", _node_text)
    call_callee = _qa_attr("_ts_call_callee", _ts_call_callee)
    func_types = _qa_attr("_TS_FUNC_TYPES", _TS_FUNC_TYPES)
    loop_types = _qa_attr("_TS_LOOP_TYPES", _TS_LOOP_TYPES)
    switch_types = _qa_attr("_TS_SWITCH_TYPES", _TS_SWITCH_TYPES)
    case_types = _qa_attr("_TS_CASE_TYPES", _TS_CASE_TYPES)
    ternary_types = _qa_attr("_TS_TERNARY_TYPES", _TS_TERNARY_TYPES)
    logical_ops = _qa_attr("_TS_LOGICAL_OPS", _TS_LOGICAL_OPS)

    cyclomatic = 1
    cognitive = 0
    max_depth = 0
    deepest_line = node_line(fn_node)
    param_count = param_count_fn(fn_node, language)

    def _note_depth(depth: int, lineno: int) -> None:
        nonlocal max_depth, deepest_line
        if depth > max_depth:
            max_depth = depth
            deepest_line = lineno

    def _walk(node: Any, depth: int, in_logical: bool = False) -> None:
        nonlocal cyclomatic, cognitive
        ntype = node.type
        if ntype in func_types and node.id != fn_node.id:
            return
        if ntype == "if_statement":
            cyclomatic += 1
            is_else_if = is_else_if_fn(node)
            if is_else_if:
                cognitive += 1
                next_depth = depth
            else:
                cognitive += 1 + depth
                next_depth = depth + 1
                _note_depth(next_depth, node_line(node))
            cond = node.child_by_field_name("condition")
            if cond is not None:
                _walk(cond, depth, False)
            conseq = node.child_by_field_name("consequence")
            if conseq is not None:
                _walk(conseq, next_depth, False)
            alt = node.child_by_field_name("alternative")
            if alt is not None:
                if alt.type == "else_clause":
                    alt_body = alt.named_children[0] if alt.named_children else None
                    if alt_body is not None and alt_body.type == "if_statement":
                        _walk(alt_body, next_depth, False)
                    elif alt_body is not None:
                        cognitive += 1
                        _walk(alt_body, next_depth, False)
                elif alt.type == "if_statement":
                    _walk(alt, next_depth, False)
                else:
                    cognitive += 1
                    _walk(alt, next_depth, False)
            return
        if ntype in loop_types:
            cyclomatic += 1
            cognitive += 1 + depth
            next_depth = depth + 1
            _note_depth(next_depth, node_line(node))
            for child in node.named_children:
                _walk(child, next_depth, False)
            return
        if ntype in switch_types:
            cognitive += 1 + depth
            next_depth = depth + 1
            _note_depth(next_depth, node_line(node))
            for child in node.named_children:
                _walk(child, next_depth, False)
            return
        if ntype in case_types:
            if not is_default_case_fn(node):
                cyclomatic += 1
            for child in node.named_children:
                _walk(child, depth, False)
            return
        if ntype == "catch_clause":
            cyclomatic += 1
            cognitive += 1 + depth
            next_depth = depth + 1
            _note_depth(next_depth, node_line(node))
            for child in node.named_children:
                _walk(child, next_depth, False)
            return
        if ntype in ternary_types:
            cyclomatic += 1
            cognitive += 1 + depth
            for child in node.named_children:
                _walk(child, depth + 1, False)
            return
        if ntype == "parenthesized_expression":
            for child in node.named_children:
                _walk(child, depth, in_logical)
            return
        if ntype == "binary_expression":
            op = binary_op_fn(node)
            if op in logical_ops:
                cyclomatic += 1
                if not in_logical:
                    cognitive += count_runs_fn(node)
                for child in node.named_children:
                    _walk(child, depth, True)
                return
        if ntype in {"call_expression", "method_invocation"} and not fn_name.startswith("<"):
            callee = (
                node_text(node.child_by_field_name("name"))
                if ntype == "method_invocation" and node.child_by_field_name("name") is not None
                else call_callee(node)[1]
            )
            if callee == fn_name:
                cognitive += 1
        for child in node.named_children:
            _walk(child, depth, False)

    _walk(body_node, 0, False)
    return cyclomatic, cognitive, param_count, max_depth, deepest_line


def _ts_enclosing_func_id(node: Any) -> int:
    func_types = _qa_attr("_TS_FUNC_TYPES", _TS_FUNC_TYPES)
    cur = node.parent
    while cur is not None:
        if cur.type in func_types:
            return int(cur.id)
        cur = cur.parent
    return -1


def _ts_check_empty_catch(
    body_node: Any, file_path: str, symbol_name: str, state: _AnalysisState
) -> None:
    enclosing_func_id = _qa_attr("_ts_enclosing_func_id", _ts_enclosing_func_id)
    make_finding = _qa_attr("_make_finding", _make_finding)
    node_line = _qa_attr("_node_line", _node_line)
    node_end_line = _qa_attr("_node_end_line", _node_end_line)
    walk_ts = _qa_attr("_walk_ts", _walk_ts)

    for node in walk_ts(body_node):
        if node.type != "catch_clause":
            continue
        if node.parent is not None and enclosing_func_id(node) != enclosing_func_id(body_node):
            continue
        catch_body = next(
            (c for c in node.named_children if c.type in {"statement_block", "block"}),
            None,
        )
        if catch_body is None:
            continue
        stmts = [c for c in catch_body.named_children if c.type != "comment"]
        if not stmts:
            state.findings.append(
                make_finding(
                    rule_id="qual-swallowed-exception",
                    vulnerability_type="swallowed_exception",
                    category="error_handling",
                    severity="medium",
                    title="Empty catch block swallows exception",
                    title_zh="空的 catch 代码块静默吞掉异常",
                    file_path=file_path,
                    line_start=node_line(node),
                    line_end=node_end_line(node),
                    symbol_name=symbol_name,
                    summary="Empty `catch` block silently discards runtime errors without logging or handling.",
                    domain_metrics={"exception_type": "catch"},
                    remediation=(
                        "Log the error with context, rethrow/propagate it, or implement explicit "
                        "recovery logic inside the catch block."
                    ),
                )
            )


def _ts_check_unreachable(
    body_node: Any, file_path: str, symbol_name: str, language: str, state: _AnalysisState
) -> None:
    enclosing_func_id = _qa_attr("_ts_enclosing_func_id", _ts_enclosing_func_id)
    block_types = _qa_attr("_TS_BLOCK_TYPES", _TS_BLOCK_TYPES)
    terminator_types = _qa_attr("_TS_TERMINATOR_TYPES", _TS_TERMINATOR_TYPES)
    make_finding = _qa_attr("_make_finding", _make_finding)
    node_line = _qa_attr("_node_line", _node_line)
    node_end_line = _qa_attr("_node_end_line", _node_end_line)
    walk_ts = _qa_attr("_walk_ts", _walk_ts)

    owner_id = enclosing_func_id(body_node)
    seen_blocks: set[int] = set()

    for node in walk_ts(body_node):
        if node.type not in block_types or node.id in seen_blocks:
            continue
        if enclosing_func_id(node) != owner_id:
            continue
        seen_blocks.add(node.id)
        stmts = [
            c
            for c in node.named_children
            if c.type not in {"comment", "empty_statement", "switch_label"}
            and not (language in {"javascript", "typescript", "tsx"} and c.type == "function_declaration")
        ]
        # In switch_case / switch_default, skip the case expression itself (first child for switch_case).
        if node.type == "switch_case" and stmts:
            stmts = stmts[1:]
        for idx, stmt in enumerate(stmts):
            if stmt.type in terminator_types:
                if idx + 1 < len(stmts):
                    dead_start = node_line(stmts[idx + 1])
                    dead_end = node_end_line(stmts[-1])
                    dead_lines = max(1, dead_end - dead_start + 1)
                    term = stmt.type.removesuffix("_statement")
                    state.findings.append(
                        make_finding(
                            rule_id="qual-unreachable-code",
                            vulnerability_type="unreachable_code",
                            category="dead_code",
                            severity="medium" if dead_lines >= 5 else "low",
                            title=f"Unreachable code after {term}",
                            title_zh=f"{term} 之后存在不可达代码",
                            file_path=file_path,
                            line_start=dead_start,
                            line_end=dead_end,
                            symbol_name=symbol_name,
                            summary=(
                                f"{dead_lines} line(s) follow an unconditional `{term}` statement "
                                "and can never execute."
                            ),
                            domain_metrics={"dead_lines": dead_lines},
                            remediation=(
                                "Remove unreachable statements or guard the terminating statement "
                                "with the intended condition."
                            ),
                        )
                    )
                break
