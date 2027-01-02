"""Tree-sitter parser cache and shared AST node helpers for TS/JS, Go, and Java."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Any, cast

from . import _ac_attr
from .models import _SHELL_BINARIES, _tail_ident

if TYPE_CHECKING:
    from tree_sitter_language_pack import SupportedLanguage

_PARSER_CACHE: dict[str, Any] = {}


def _get_ts_parser(language: str) -> Any | None:
    cache = _ac_attr("_PARSER_CACHE", _PARSER_CACHE)
    if language in cache:
        return cache[language]
    try:
        from tree_sitter_language_pack import get_parser

        parser = get_parser(cast("SupportedLanguage", language))
    except Exception:
        parser = None
    cache[language] = parser
    return parser


def _node_text(node: Any) -> str:
    return node.text.decode("utf-8", errors="replace") if node.text is not None else ""


def _node_line(node: Any) -> int:
    return int(node.start_point[0]) + 1


def _node_end_line(node: Any) -> int:
    return int(node.end_point[0]) + 1


def _walk_ts(node: Any) -> Iterator[Any]:
    yield node
    for child in node.children:
        yield from _walk_ts(child)


def _ts_call_callee(call_node: Any) -> tuple[str, str]:
    fn = call_node.child_by_field_name("function")
    if fn is None:
        return "", ""
    dotted = _node_text(fn).strip()
    if fn.type in {"member_expression", "selector_expression"}:
        prop = fn.child_by_field_name("property") or fn.child_by_field_name("field")
        return dotted, _node_text(prop) if prop is not None else _tail_ident(dotted)
    if fn.type in {"identifier", "property_identifier", "field_identifier"}:
        return dotted, dotted
    return dotted, _tail_ident(dotted)


def _ts_args(call_node: Any) -> list[Any]:
    args_node = call_node.child_by_field_name("arguments")
    if args_node is None:
        return []
    return list(args_node.named_children)


def _ts_is_const_string(node: Any, const_vars: set[str]) -> bool:
    if node.type in {
        "string",
        "interpreted_string_literal",
        "raw_string_literal",
        "string_literal",
    }:
        return True
    if node.type == "template_string":
        return not any(c.type == "template_substitution" for c in node.named_children)
    if node.type == "identifier":
        return _node_text(node) in const_vars
    if node.type == "binary_expression":
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        return bool(
            left is not None
            and right is not None
            and _ts_is_const_string(left, const_vars)
            and _ts_is_const_string(right, const_vars)
        )
    return False


def _ts_const_string_value(node: Any, const_str_map: dict[str, str]) -> str | None:
    if node is None:
        return None
    if node.type in {
        "string",
        "interpreted_string_literal",
        "raw_string_literal",
        "string_literal",
    }:
        raw = _node_text(node)
        if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {"'", '"', "`"}:
            return raw[1:-1]
        return raw.strip("'\"`")
    if node.type == "template_string":
        if any(c.type == "template_substitution" for c in node.named_children):
            return None
        raw = _node_text(node)
        return raw[1:-1] if len(raw) >= 2 and raw[0] == "`" and raw[-1] == "`" else raw
    if node.type == "identifier":
        return const_str_map.get(_node_text(node))
    if node.type == "binary_expression":
        left = _ts_const_string_value(node.child_by_field_name("left"), const_str_map)
        right = _ts_const_string_value(node.child_by_field_name("right"), const_str_map)
        if left is not None and right is not None:
            return left + right
    return None


def _ts_is_dynamic_sql(node: Any, const_vars: set[str]) -> bool:
    if node.type == "template_string":
        return any(c.type == "template_substitution" for c in node.named_children)
    if node.type == "binary_expression":
        return not _ts_is_const_string(node, const_vars)
    if node.type == "call_expression":
        _, tail = _ts_call_callee(node)
        if tail in {"Sprintf", "concat", "format"}:
            return True
    return False


def _ts_apply_assignment(
    vname: str,
    val_node: Any,
    const_vars: set[str],
    const_str_map: dict[str, str],
    dyn_sql_vars: set[str],
    *,
    op: str = "=",
) -> None:
    """Update or invalidate constant-string tracking on Tree-sitter assignments."""
    if op == "+=":
        if vname in const_vars and _ts_is_const_string(val_node, const_vars):
            rhs_val = _ts_const_string_value(val_node, const_str_map)
            if rhs_val is not None and vname in const_str_map:
                const_str_map[vname] = const_str_map[vname] + rhs_val
            else:
                const_str_map.pop(vname, None)
        else:
            const_vars.discard(vname)
            const_str_map.pop(vname, None)
            dyn_sql_vars.add(vname)
    elif op in {"=", ":="}:
        if _ts_is_const_string(val_node, const_vars):
            const_vars.add(vname)
            dyn_sql_vars.discard(vname)
            sval = _ts_const_string_value(val_node, const_str_map)
            if sval is not None:
                const_str_map[vname] = sval
            else:
                const_str_map.pop(vname, None)
        else:
            const_vars.discard(vname)
            const_str_map.pop(vname, None)
            if _ts_is_dynamic_sql(val_node, const_vars):
                dyn_sql_vars.add(vname)
    else:
        const_vars.discard(vname)
        const_str_map.pop(vname, None)
        if _ts_is_dynamic_sql(val_node, const_vars):
            dyn_sql_vars.add(vname)


def _ts_is_shell_array_cmd(cmd_node: Any, args_node: Any) -> bool:
    cmd = PurePosixPath(_node_text(cmd_node).strip("'\"`")).name.lower()
    if cmd not in _SHELL_BINARIES or args_node is None or args_node.type != "array":
        return False
    elts = list(args_node.named_children)
    if not elts:
        return False
    return _node_text(elts[0]).strip("'\"`").lower() in {"-c", "/c"}
