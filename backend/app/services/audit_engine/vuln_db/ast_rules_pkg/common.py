"""Shared Tree-sitter parser, AST traversal, expression, and emitter helpers."""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any

from tree_sitter import Node, Parser
from tree_sitter_language_pack import get_parser

from . import _ar_attr
from .constants import (
    _AST_PARSER_NAMES,
    _INTERP_CHILD_TYPES,
    _LANG_ALIASES,
    _MAX_SNIPPET_CHARS,
    _PARSER_LOCAL,
    _SIMPLE_CONST_TYPES,
    _STRING_NODE_TYPES,
    AST_SUPPORTED_LANGUAGES,
    _AstParserName,
)


def _get_thread_parser(parser_name: _AstParserName) -> Parser | None:
    parser_local = _ar_attr("_PARSER_LOCAL", _PARSER_LOCAL)
    get_parser_fn = _ar_attr("get_parser", get_parser)
    cache: dict[str, Parser] | None = getattr(parser_local, "parsers", None)
    if cache is None:
        cache = {}
        parser_local.parsers = cache
    parser = cache.get(parser_name)
    if parser is None:
        try:
            parser = get_parser_fn(parser_name)
        except Exception:
            return None
        cache[parser_name] = parser
    return parser


def _canonical_lang(language: str) -> str:
    raw = language.lower().strip()
    lang_aliases: dict[str, str] = _ar_attr("_LANG_ALIASES", _LANG_ALIASES)
    return lang_aliases.get(raw, raw)


def _parser_name_for(language: str, file_path: str) -> _AstParserName | None:
    lang: str = _ar_attr("_canonical_lang", _canonical_lang)(language)
    supported: frozenset[str] = _ar_attr("AST_SUPPORTED_LANGUAGES", AST_SUPPORTED_LANGUAGES)
    if lang not in supported:
        return None
    suffix = PurePosixPath(file_path).suffix.lower()
    if lang in {"javascript", "typescript"} and suffix in {".tsx", ".jsx"}:
        return "tsx"
    parser_names: dict[str, _AstParserName] = _ar_attr("_AST_PARSER_NAMES", _AST_PARSER_NAMES)
    return parser_names.get(lang)


def _safe_rel_path(raw: str) -> str:
    text = str(raw or "").replace("\\", "/").strip()
    if not text or "\x00" in text:
        return ""
    if text.startswith("/workspace/"):
        text = text[len("/workspace/") :]
    if PureWindowsPath(text).drive:
        return ""
    parsed = PurePosixPath(text)
    if parsed.is_absolute():
        return ""
    parts = [p for p in parsed.parts if p not in ("", ".")]
    if not parts or ".." in parts:
        return ""
    return "/".join(parts)


def _node_text(node: Node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="ignore")


def _strip_quotes(text: str) -> str:
    raw = text.strip()
    if len(raw) >= 2 and raw[0] in {"'", '"', "`"} and raw[-1] == raw[0]:
        return raw[1:-1]
    return raw


def _cs_unwrap_args(args_node: Node | None) -> list[Node]:
    if args_node is None:
        return []
    return [
        c.named_children[-1] if c.type == "argument" and c.named_children else c
        for c in args_node.named_children
        if c.type != "comment"
    ]


def _is_plain_string_literal(node: Node, lang: str) -> bool:
    stack = [node]
    while stack:
        cur = stack.pop()
        ntype = cur.type
        if ntype in {"parenthesized_expression", "argument", "value_argument"}:
            named = cur.named_children
            if len(named) != 1:
                return False
            stack.append(named[0])
        elif ntype == "concatenated_string":
            stack.extend(cur.named_children)
        elif ntype in _STRING_NODE_TYPES:
            for child in cur.named_children:
                if child.type in _INTERP_CHILD_TYPES:
                    return False
                if lang == "php" and ntype == "encapsed_string":
                    if child.type not in {"string_content", "escape_sequence"}:
                        return False
        else:
            return False
    return True


def _is_const_expr(node: Node, lang: str) -> bool:
    stack = [node]
    while stack:
        cur = stack.pop()
        ntype = cur.type
        if ntype in _SIMPLE_CONST_TYPES:
            continue
        if ntype in {
            "parenthesized_expression",
            "argument",
            "value_argument",
            "reference_expression",
        }:
            named = cur.named_children
            if len(named) != 1:
                return False
            stack.append(named[0])
        elif ntype in _STRING_NODE_TYPES or ntype == "concatenated_string":
            if not _is_plain_string_literal(cur, lang):
                return False
        elif ntype in {"list", "tuple", "array", "array_creation_expression"}:
            stack.extend(cur.named_children)
        elif ntype in {"binary_operator", "binary_expression", "additive_expression", "binary"}:
            if len(cur.named_children) < 2:
                return False
            stack.extend(cur.named_children)
        elif ntype in {"unary_operator", "unary_expression"} and len(cur.named_children) == 1:
            stack.append(cur.named_children[0])
        elif (
            lang in {"javascript", "typescript"} and ntype == "as_expression" and cur.named_children
        ):
            stack.append(cur.named_children[0])
        else:
            return False
    return True


def _walk(root: Node) -> Iterator[Node]:
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        children = node.named_children
        for idx in range(len(children) - 1, -1, -1):
            stack.append(children[idx])


def _is_dynamic_format_call(node: Node, lang: str, src: bytes) -> bool:
    """Return True for str.format(...), fmt.Sprintf(...), or format!(...) with non-const args."""
    if lang == "python" and node.type == "call":
        func = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        if func and func.type == "attribute" and args_node:
            attr = func.child_by_field_name("attribute")
            if attr and _node_text(attr, src) == "format":
                args = [c for c in args_node.named_children if c.type != "comment"]
                return any(not _is_const_expr(a, lang) for a in args)
    if lang == "go" and node.type == "call_expression":
        func = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        if func and args_node and _node_text(func, src) == "fmt.Sprintf":
            args = [c for c in args_node.named_children if c.type != "comment"]
            return len(args) > 1 or any(not _is_const_expr(a, lang) for a in args)
    if lang == "rust":
        while node.type == "reference_expression" and len(node.named_children) == 1:
            node = node.named_children[0]
        if node.type == "macro_invocation":
            macro = node.child_by_field_name("macro")
            if macro and _node_text(macro, src) in {"format", "std::format"}:
                token_tree = next(
                    (c for c in node.named_children if c.type == "token_tree"),
                    None,
                )
                if token_tree is not None:
                    args = token_tree.named_children
                    return len(args) > 1 or any(not _is_const_expr(a, lang) for a in args)
                return True
    if lang == "csharp" and node.type == "invocation_expression":
        func = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        if func and args_node and _node_text(func, src) in {"string.Format", "String.Format"}:
            args = _ar_attr("_cs_unwrap_args", _cs_unwrap_args)(args_node)
            return any(not _is_const_expr(a, lang) for a in args)
    if lang == "ruby" and node.type == "call":
        recv = node.child_by_field_name("receiver")
        meth = node.child_by_field_name("method")
        args_node = node.child_by_field_name("arguments")
        if (
            (recv is None or _node_text(recv, src) == "Kernel")
            and meth
            and _node_text(meth, src) in {"sprintf", "format"}
            and args_node
        ):
            args = [c for c in args_node.named_children if c.type != "comment"]
            return any(not _is_const_expr(a, lang) for a in args)
    if lang in {"java", "kotlin"} and node.type in {"method_invocation", "call_expression"}:
        if lang == "java":
            obj = node.child_by_field_name("object")
            name = node.child_by_field_name("name")
            args_node = node.child_by_field_name("arguments")
            if (
                obj
                and name
                and args_node
                and _node_text(obj, src) == "String"
                and _node_text(name, src) == "format"
            ):
                args = [c for c in args_node.named_children if c.type != "comment"]
                return any(not _is_const_expr(a, lang) for a in args)
        else:
            children = node.named_children
            if (
                len(children) >= 2
                and children[0].type == "navigation_expression"
                and _node_text(children[0], src) == "String.format"
            ):
                args_holder = next(
                    (c for c in children[1].named_children if c.type == "value_arguments"),
                    None,
                )
                if args_holder is not None:
                    args = [c for c in args_holder.named_children if c.type == "value_argument"]
                    return any(not _is_const_expr(a, lang) for a in args)
    return False


def _is_dynamic_string_expr(node: Node, lang: str, src: bytes, dynamic_vars: set[str]) -> bool:
    """Return True if an expression builds a string dynamically from non-constant inputs."""
    cur = node
    while True:
        ntype = cur.type
        if ntype in {
            "parenthesized_expression",
            "argument",
            "value_argument",
            "reference_expression",
        }:
            named = cur.named_children
            if len(named) != 1:
                return False
            cur = named[0]
            continue
        if lang in {"javascript", "typescript"} and ntype in {
            "as_expression",
            "non_null_expression",
        }:
            named = cur.named_children
            if not named:
                return False
            cur = named[0]
            continue
        break
    if ntype in {"identifier", "simple_identifier", "variable_name"}:
        return _node_text(cur, src) in dynamic_vars
    if ntype in _STRING_NODE_TYPES:
        return not _is_plain_string_literal(cur, lang)
    if ntype in {"binary_operator", "binary_expression", "additive_expression", "binary"}:
        return not _is_const_expr(cur, lang)
    if _is_dynamic_format_call(cur, lang, src):
        return True
    if lang == "python" and ntype == "concatenated_string":
        return any(not _is_plain_string_literal(c, lang) for c in cur.named_children)
    return False


def _collect_dynamic_vars(root: Node, lang: str, src: bytes) -> set[str]:
    """Collect local variable names assigned interpolated/concatenated non-const strings."""
    walk = _ar_attr("_walk", _walk)
    node_text = _ar_attr("_node_text", _node_text)
    is_dynamic_string_expr = _ar_attr("_is_dynamic_string_expr", _is_dynamic_string_expr)
    dynamic_vars: set[str] = set()
    assign_types = {
        "assignment",
        "assignment_expression",
        "variable_declarator",
        "short_var_declaration",
        "property_declaration",
        "let_declaration",
    }
    # Two bounded passes handle single-hop chained assignments (q = f"..."; q2 = q + x).
    for _ in range(2):
        changed = False
        for node in walk(root):
            if node.type not in assign_types:
                continue
            lhs = node.child_by_field_name("left") or node.child_by_field_name("name")
            rhs = node.child_by_field_name("right") or node.child_by_field_name("value")
            if (
                lhs is not None
                and rhs is None
                and node.type == "variable_declarator"
                and len(node.named_children) >= 2
            ):
                rhs = node.named_children[-1]
            elif (
                lang == "kotlin"
                and node.type == "property_declaration"
                and len(node.named_children) >= 2
            ):
                vd = next(
                    (c for c in node.named_children if c.type == "variable_declaration"), None
                )
                if vd is not None:
                    lhs = vd
                    rhs = node.named_children[-1]
            if lhs is None or rhs is None:
                continue
            var_name = node_text(lhs, src).strip()
            if not var_name or not re.match(r"^\$?[A-Za-z_][A-Za-z0-9_]*$", var_name):
                continue
            if var_name not in dynamic_vars and is_dynamic_string_expr(
                rhs, lang, src, dynamic_vars
            ):
                dynamic_vars.add(var_name)
                changed = True
        if not changed:
            break
    return dynamic_vars


def _emit(
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
    *,
    pattern_id: str,
    title: str,
    title_zh: str,
    cwe_id: str,
    severity: str,
    category: str,
    file_path: str,
    line: int,
    lines: list[str],
    remediation: str,
) -> None:
    dedup_key = (file_path, line, cwe_id)
    if dedup_key in seen:
        return
    seen.add(dedup_key)
    max_snippet_chars = _ar_attr("_MAX_SNIPPET_CHARS", _MAX_SNIPPET_CHARS)
    raw_line = lines[line - 1].strip() if 1 <= line <= len(lines) else ""
    out.append(
        {
            "pattern_id": pattern_id,
            "title": title,
            "title_zh": title_zh,
            "cwe_id": cwe_id,
            "severity": severity,
            "category": category,
            "file_path": file_path,
            "line": line,
            "snippet": raw_line[:max_snippet_chars],
            "remediation": remediation,
            "engine": "tree_sitter_ast",
        }
    )
