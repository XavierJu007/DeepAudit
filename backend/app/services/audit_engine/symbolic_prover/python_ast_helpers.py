"""Stateless Python AST inspection helpers for symbolic constraint extraction."""

from __future__ import annotations

import ast
import re
from collections.abc import Callable
from typing import Any

from .models import _BIN_OP_MAP


def _ast_const_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _ast_const_int(node: ast.AST) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return int(node.value)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        inner = _ast_const_int(node.operand)
        if inner is not None:
            return -inner
    return None


def _ast_int_expr(
    node: ast.AST,
    *,
    resolve_var: Callable[[str], str] | None = None,
) -> dict[str, Any] | None:
    const = _ast_const_int(node)
    if const is not None:
        return {"t": "const", "v": const}
    if isinstance(node, ast.Name):
        return {"t": "var", "v": resolve_var(node.id) if resolve_var is not None else node.id}
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"int", "abs"} and len(node.args) == 1:
        inner = _ast_int_expr(node.args[0], resolve_var=resolve_var)
        if inner is not None:
            return inner if node.func.id == "int" else {"t": "abs", "a": inner}
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        inner = _ast_int_expr(node.operand, resolve_var=resolve_var)
        if inner is not None:
            return inner if isinstance(node.op, ast.UAdd) else {"t": "neg", "a": inner}
    if isinstance(node, ast.BinOp) and type(node.op) in _BIN_OP_MAP:
        left = _ast_int_expr(node.left, resolve_var=resolve_var)
        right = _ast_int_expr(node.right, resolve_var=resolve_var)
        if left is not None and right is not None:
            return {"t": "bin", "op": _BIN_OP_MAP[type(node.op)], "l": left, "r": right}
    return None


def _extract_re_flags(node: ast.AST | None) -> str:
    if node is None:
        return ""
    text = ast.unparse(node)
    flags = ""
    if re.search(r"\b(?:re\.)?(?:MULTILINE|M)\b", text):
        flags += "m"
    if re.search(r"\b(?:re\.)?(?:IGNORECASE|I)\b", text):
        flags += "i"
    if re.search(r"\b(?:re\.)?(?:DOTALL|S)\b", text):
        flags += "s"
    if re.search(r"\b(?:re\.)?(?:ASCII|A)\b", text):
        flags += "a"
    return flags


def _is_reject_body(stmts: list[ast.stmt]) -> bool:
    if not stmts:
        return False
    last = stmts[-1]
    if isinstance(last, ast.Raise):
        return True
    if isinstance(last, ast.Return):
        if last.value is None:
            return True
        if isinstance(last.value, ast.Constant) and last.value.value in (False, None, ""):
            return True
    return False


def _is_accept_body(stmts: list[ast.stmt]) -> bool:
    if not stmts:
        return False
    last = stmts[-1]
    if isinstance(last, ast.Return) and last.value is not None:
        if isinstance(last.value, ast.Constant) and last.value.value in (False, None, ""):
            return False
        return True
    return False


def _guess_var_from_ast(tree: ast.AST) -> str:
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if node.id not in {"re", "len", "int", "str", "bool", "html", "shlex", "os", "urllib"}:
                return node.id
    return "x"
