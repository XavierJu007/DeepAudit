"""Closure, callback, and async capture hop extraction across languages."""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Callable
from typing import Any

from tree_sitter import Node

from . import _disp_attr
from .access_paths import _node_text
from .constants import _COMMENT_TYPES, _IDENT_RE


def extract_closure_hops(
    lang: str,
    root: Node,
    *,
    rel_path: str,
    line_start: int,
    line_offset: int,
    enclosing_symbol: str,
    param_names: list[str],
    file_lines: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Extract structured closure, callback, and async capture hops from a function AST."""
    hops: list[dict[str, Any]] = []
    seen: set[tuple[str, int, tuple[str, ...]]] = set()
    walk_bindings_fn: Callable[[Node, str], set[str]] = _disp_attr(
        "_walk_shallow_bindings", _walk_shallow_bindings
    )
    iter_params_fn: Callable[[Node, str], list[str]] = _disp_attr(
        "_iter_param_idents", _iter_param_idents
    )
    node_text_fn: Callable[[Node | None], str] = _disp_attr("_node_text", _node_text)
    comment_types: frozenset[str] = _disp_attr("_COMMENT_TYPES", _COMMENT_TYPES)

    outer_vars = set(param_names)
    for child in walk_bindings_fn(root, lang):
        outer_vars.add(child)

    def _abs_line(node: Node) -> int:
        rel = max(1, node.start_point.row + 1 - line_offset)
        return line_start + rel - 1

    def _snippet(abs_ln: int, node: Node) -> str:
        if file_lines and 1 <= abs_ln <= len(file_lines):
            return " ".join(file_lines[abs_ln - 1].strip().split())[:200]
        return " ".join(node_text_fn(node).strip().split())[:200]

    def _closure_params(node: Node) -> set[str]:
        found: set[str] = set()
        params = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
        if params is not None:
            for ident in iter_params_fn(params, lang):
                found.add(ident)
        return found

    def _captured_in(body: Node | None, local_params: set[str]) -> list[str]:
        if body is None:
            return []
        used: set[str] = set()
        stack = [body]
        while stack:
            cur = stack.pop()
            if cur.type in comment_types:
                continue
            if cur.type in {"identifier", "simple_identifier", "variable_name"}:
                name = node_text_fn(cur).strip()
                if name in outer_vars and name not in local_params:
                    used.add(name)
            else:
                stack.extend(cur.named_children)
        return sorted(used)

    def _emit(kind: str, node: Node, captured: list[str]) -> None:
        ln = _abs_line(node)
        key = (kind, ln, tuple(captured))
        if key in seen:
            return
        seen.add(key)
        hops.append(
            {
                "kind": kind,
                "file": rel_path,
                "line": ln,
                "enclosing_symbol": enclosing_symbol,
                "captured_vars": captured,
                "snippet": _snippet(ln, node),
            }
        )

    stack_dfs: list[tuple[Node, bool]] = [(root, True)]
    while stack_dfs:
        node, is_root_fn = stack_dfs.pop()
        if node.type in comment_types:
            continue
        ntype = node.type
        if lang == "python":
            if ntype == "lambda":
                lparams = _closure_params(node)
                _emit("py_lambda", node, _captured_in(node.child_by_field_name("body"), lparams))
            elif ntype == "function_definition" and not is_root_fn:
                lparams = _closure_params(node)
                _emit(
                    "py_nested_def",
                    node,
                    _captured_in(node.child_by_field_name("body"), lparams),
                )
            elif ntype == "await":
                _emit("await", node, _captured_in(node, set()))
        elif lang in {"javascript", "typescript"}:
            if ntype == "arrow_function":
                lparams = _closure_params(node)
                _emit("js_arrow", node, _captured_in(node.child_by_field_name("body"), lparams))
            elif ntype == "function_expression" and not is_root_fn:
                lparams = _closure_params(node)
                _emit("js_callback", node, _captured_in(node.child_by_field_name("body"), lparams))
            elif ntype == "await_expression":
                _emit("await", node, _captured_in(node, set()))
            elif ntype == "call_expression":
                fn = node.child_by_field_name("function")
                if fn is not None and fn.type == "member_expression":
                    prop = node_text_fn(fn.child_by_field_name("property")).strip()
                    if prop in {"then", "catch", "finally"}:
                        _emit("promise_then", node, _captured_in(node, set()))
        elif lang in {"java", "kotlin"}:
            if ntype == "lambda_expression":
                lparams = _closure_params(node)
                _emit("java_lambda", node, _captured_in(node.child_by_field_name("body"), lparams))
            elif ntype == "method_reference":
                _emit("java_method_ref", node, _captured_in(node, set()))
        elif lang == "go":
            if ntype == "go_statement":
                _emit("go_goroutine", node, _captured_in(node, set()))
            elif ntype == "func_literal":
                lparams = _closure_params(node)
                _emit(
                    "go_func_literal",
                    node,
                    _captured_in(node.child_by_field_name("body"), lparams),
                )
        elif lang == "rust":
            if ntype == "closure_expression":
                lparams = _closure_params(node)
                _emit("rust_closure", node, _captured_in(node.child_by_field_name("body"), lparams))
            elif ntype == "await_expression":
                _emit("rust_await", node, _captured_in(node, set()))
        elif lang == "csharp":
            if ntype == "lambda_expression":
                lparams = _closure_params(node)
                _emit(
                    "csharp_lambda",
                    node,
                    _captured_in(node.child_by_field_name("body"), lparams),
                )
            elif ntype == "await_expression":
                _emit("await", node, _captured_in(node, set()))
        elif lang == "php":
            if ntype in {"anonymous_function_creation_expression", "arrow_function"}:
                lparams = _closure_params(node)
                _emit("php_closure", node, _captured_in(node.child_by_field_name("body"), lparams))

        children = node.named_children
        for idx in range(len(children) - 1, -1, -1):
            stack_dfs.append((children[idx], False))

    return hops


def _iter_param_idents(params_node: Node, lang: str) -> list[str]:
    node_text_fn: Callable[[Node | None], str] = _disp_attr("_node_text", _node_text)
    comment_types: frozenset[str] = _disp_attr("_COMMENT_TYPES", _COMMENT_TYPES)
    ident_re: re.Pattern[str] = _disp_attr("_IDENT_RE", _IDENT_RE)
    idents: list[str] = []
    if params_node.type in {"identifier", "simple_identifier", "variable_name"}:
        return [node_text_fn(params_node).strip()]
    queue: deque[Node] = deque([params_node])
    while queue:
        cur = queue.popleft()
        if cur.type in comment_types:
            continue
        if cur.type == "type_annotation":
            continue
        if cur.type in {"identifier", "simple_identifier", "variable_name"}:
            name = node_text_fn(cur).strip()
            if name and (lang == "php" or ident_re.match(name)):
                idents.append(name)
            continue
        name_node = cur.child_by_field_name("name") or cur.child_by_field_name("pattern")
        if name_node is not None and cur.type in {
            "parameter",
            "typed_parameter",
            "default_parameter",
            "required_parameter",
            "optional_parameter",
            "formal_parameter",
            "parameter_declaration",
            "simple_parameter",
        }:
            queue.append(name_node)
            continue
        queue.extend(cur.named_children)
    return idents


def _walk_shallow_bindings(root: Node, lang: str) -> set[str]:
    """Collect local variable names assigned in ``root`` to identify captured vars."""
    node_text_fn: Callable[[Node | None], str] = _disp_attr("_node_text", _node_text)
    comment_types: frozenset[str] = _disp_attr("_COMMENT_TYPES", _COMMENT_TYPES)
    ident_re: re.Pattern[str] = _disp_attr("_IDENT_RE", _IDENT_RE)
    names: set[str] = set()
    stack = [root]
    while stack:
        cur = stack.pop()
        if cur.type in comment_types:
            continue
        if cur.type in {
            "assignment",
            "assignment_expression",
            "short_var_declaration",
            "assignment_statement",
        }:
            lhs = cur.child_by_field_name("left")
            if lhs is not None:
                if lhs.type == "expression_list":
                    for sub in lhs.named_children:
                        t = node_text_fn(sub).strip()
                        if ident_re.match(t):
                            names.add(t)
                else:
                    t = node_text_fn(lhs).strip()
                    if ident_re.match(t) or (lang == "php" and t.startswith("$")):
                        names.add(t)
        elif cur.type in {"variable_declarator", "init_declarator", "let_declaration"}:
            lhs = cur.child_by_field_name("name") or cur.child_by_field_name("pattern")
            if lhs is not None:
                t = node_text_fn(lhs).strip()
                if ident_re.match(t):
                    names.add(t)
        stack.extend(cur.named_children)
    return names
