"""Tree-sitter fragment parsing, AST node helpers, call decoding, and signature utilities."""

from __future__ import annotations

import re
import textwrap
import threading
from typing import Any

from tree_sitter import Node, Parser
from tree_sitter_language_pack import SupportedLanguage, get_parser

from . import _tm_attr
from .models import (
    _BLOCK_NODE_TYPES,
    _BODY_FIELD_NAMES,
    _COMMENT_TYPES,
    _FUNC_NODE_TYPES,
    _LANG_MAP,
)
from .sink_tables import _CS_ATTR_STRIP_RE, _RUST_NUMERIC_TYPES

_THREAD_LOCAL = threading.local()


def _normalize_lang(language: str) -> SupportedLanguage | None:
    return _LANG_MAP.get((language or "").strip().lower())


def _get_parser(lang: str) -> Parser:
    thread_local = _tm_attr("_THREAD_LOCAL", _THREAD_LOCAL)
    cache: dict[str, Parser] | None = getattr(thread_local, "parsers", None)
    if cache is None:
        cache = {}
        thread_local.parsers = cache
    parser = cache.get(lang)
    if parser is None:
        canonical = _LANG_MAP.get(lang)
        if canonical is None:
            raise LookupError(f"Could not find language library for {lang}")
        parser_factory = _tm_attr("get_parser", get_parser)
        parser = parser_factory(canonical)
        cache[lang] = parser
    return parser


def _count_errors(root: Node) -> int:
    count = 0
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == "ERROR" or node.is_missing:
            count += 1
            continue
        if node.has_error:
            stack.extend(node.children)
    return count


def _parse_fragment(lang: str, source: str) -> tuple[Node, int, bool]:
    """Parse ``source`` with minimal wrapper fallback, returning ``(root, line_offset, wrapped_fn)``."""
    parser = _tm_attr("_get_parser", _get_parser)(lang)
    dedented = textwrap.dedent(source)
    candidates: list[tuple[str, int, bool]] = []

    if lang == "python":
        candidates.append((dedented, 0, False))
        indented = textwrap.indent(dedented, "    ")
        candidates.append((f"def __sl_w__():\n{indented}\n", 1, True))
    elif lang == "php":
        if "<?" in dedented:
            candidates.append((dedented, 0, False))
        else:
            candidates.append((f"<?php\n{dedented}\n", 1, False))
            candidates.append((f"<?php\nclass __SLW__ {{\n{dedented}\n}}\n", 2, False))
            candidates.append((f"<?php\nfunction __sl_w__() {{\n{dedented}\n}}\n", 2, True))
    elif lang == "java":
        candidates.append((dedented, 0, False))
        candidates.append((f"class __SLW__ {{\n{dedented}\n}}\n", 1, False))
        candidates.append((f"class __SLW__ {{ void __sl_w__() {{\n{dedented}\n}} }}\n", 1, True))
    elif lang == "kotlin":
        candidates.append((dedented, 0, False))
        candidates.append((f"class __SLW__ {{\n{dedented}\n}}\n", 1, False))
        candidates.append((f"fun __sl_w__() {{\n{dedented}\n}}\n", 1, True))
    elif lang == "csharp":
        candidates.append((dedented, 0, False))
        candidates.append((f"class __SLW__ {{\n{dedented}\n}}\n", 1, False))
        candidates.append((f"class __SLW__ {{ void __sl_w__() {{\n{dedented}\n}} }}\n", 1, True))
    elif lang == "go":
        if re.search(r"^[ \t]*package[ \t]+", dedented, re.M):
            candidates.append((dedented, 0, False))
        else:
            candidates.append((f"package __slp__\n{dedented}\n", 1, False))
            candidates.append((f"package __slp__\nfunc __sl_w__() {{\n{dedented}\n}}\n", 2, True))
    elif lang in {"javascript", "typescript"}:
        candidates.append((dedented, 0, False))
        candidates.append((f"class __SLW__ {{\n{dedented}\n}}\n", 1, False))
        candidates.append((f"function __sl_w__() {{\n{dedented}\n}}\n", 1, True))
    elif lang in {"c", "cpp"}:
        candidates.append((dedented, 0, False))
        candidates.append((f"void __sl_w__() {{\n{dedented}\n}}\n", 1, True))
        candidates.append((f"class __SLW__ {{\npublic:\n{dedented}\n}};\n", 2, False))
    elif lang == "rust":
        candidates.append((dedented, 0, False))
        candidates.append((f"impl __SLW__ {{\n{dedented}\n}}\n", 1, False))
        candidates.append((f"fn __sl_w__() {{\n{dedented}\n}}\n", 1, True))
    else:
        candidates.append((dedented, 0, False))

    best: tuple[Node, int, bool, int] | None = None
    for code, offset, wrapped_fn in candidates:
        tree = parser.parse(code.encode("utf-8", errors="replace"))
        root = tree.root_node
        if not root.has_error:
            return root, offset, wrapped_fn
        errs = _count_errors(root)
        if best is None or errs < best[3]:
            best = (root, offset, wrapped_fn, errs)
    assert best is not None
    return best[0], best[1], best[2]


def _node_text(node: Node | None) -> str:
    if node is None or node.text is None:
        return ""
    return node.text.decode("utf-8", errors="replace")


def _split_sig_params(param_text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in param_text:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _extract_rust_extractor_bindings(pattern_text: str) -> list[str]:
    cleaned = pattern_text.strip()
    m = re.match(
        r"^(?:[A-Za-z_]\w*::)*(?:Query|Path|Json|Form)\s*\((.*)\)\s*$",
        cleaned,
        re.S,
    )
    if not m:
        return []
    inner = m.group(1).strip()
    if inner.startswith("(") and inner.endswith(")"):
        inner = inner[1:-1]
    return [
        ident
        for tok in _split_sig_params(inner)
        if re.match(r"^[A-Za-z_]\w*$", (ident := tok.strip().removeprefix("mut ").strip()))
    ]


def _extract_params_from_sig(signature: str) -> list[str]:
    m = re.search(r"func\s*\([^)]*\)\s*[A-Za-z_]\w*\s*\(([^)]*)\)", signature)
    if not m:
        # Skip leading Java/Kotlin annotations and C# attributes with parens.
        cleaned = re.sub(r"@[A-Za-z_]\w*\s*\([^)]*\)", "", signature)
        cleaned = _CS_ATTR_STRIP_RE.sub("", cleaned)
        m = re.search(r"\((.*)\)", cleaned, re.S)
    if not m:
        return []
    params: list[str] = []
    for raw in _split_sig_params(m.group(1)):
        tok = raw.strip()
        if not tok or tok in {"*", "/", "void", "..."}:
            continue
        if "=" in tok:
            tok = tok.split("=", 1)[0].strip()
        tok = re.sub(r"\[[^\]]*\]$", "", tok).strip()
        if ":" in tok and "::" not in tok.split(":", 1)[0]:
            lhs = tok.split(":", 1)[0].strip()
            extracted = _extract_rust_extractor_bindings(lhs)
            if extracted:
                params.extend(extracted)
                continue
            name = lhs.lstrip("*&").split()[-1]
        elif ":" in tok:
            lhs = re.split(r"(?<!:):(?!:)", tok, maxsplit=1)[0].strip()
            extracted = _extract_rust_extractor_bindings(lhs)
            if extracted:
                params.extend(extracted)
                continue
            name = lhs.lstrip("*&").split()[-1]
        elif php_var := re.search(r"\$[A-Za-z_]\w*", tok):
            name = php_var.group(0)
        else:
            parts = tok.split()
            if not parts:
                continue
            # Go style `name type` vs C/Java style `type name`.
            if (
                len(parts) >= 2
                and parts[0].isidentifier()
                and parts[0]
                not in {
                    "const",
                    "final",
                    "mut",
                    "var",
                    "val",
                    "unsigned",
                    "signed",
                    "struct",
                    "enum",
                    "char",
                    "int",
                    "long",
                    "short",
                    "float",
                    "double",
                    "void",
                    "bool",
                    "byte",
                    "string",
                    "String",
                    "Object",
                    "size_t",
                }
            ):
                if re.match(r"^[A-Z]", parts[0]) and re.match(r"^[a-z]", parts[-1]):
                    name = parts[-1].lstrip("*&")
                else:
                    name = parts[0].lstrip("*&")
            else:
                name = parts[-1].lstrip("*&")
        name = name.lstrip("*&").strip()
        if name in {"self", "cls", "this", "void", ""}:
            continue
        if re.match(r"^[A-Za-z_$][\w$]*$", name):
            params.append(name)
    return params


def _summary_get(summary: Any, key: str, default: Any = None) -> Any:
    if isinstance(summary, dict):
        return summary.get(key, default)
    return getattr(summary, key, default)


def _is_string_literal_node(node: Node | None, lang: str, depth: int = 0) -> bool:
    if node is None or depth >= 96:
        return False
    if node.type in {
        "raw_string_literal",
        "character_literal",
        "interpreted_string_literal",
        "verbatim_string_literal",
    }:
        return True
    if node.type in {"string_literal", "string"}:
        # Check for Python f-string / Kotlin string interpolation.
        for child in node.named_children:
            if child.type in {
                "interpolation",
                "interpolated_identifier",
                "interpolated_expression",
                "variable_name",
                "template_substitution",
            }:
                return False
        if lang == "python":
            txt = _node_text(node).lstrip()
            if txt.startswith(('f"', "f'", 'F"', "F'", 'fr"', "fr'", 'rf"', "rf'")):
                return False
        return True
    if node.type == "template_string":
        return not any(c.type == "template_substitution" for c in node.named_children)
    if node.type == "encapsed_string":
        return not any(c.type == "variable_name" for c in node.named_children)
    if node.type == "parenthesized_expression" and len(node.named_children) == 1:
        return _is_string_literal_node(node.named_children[0], lang, depth + 1)
    if node.type == "argument" and len(node.named_children) == 1:
        return _is_string_literal_node(node.named_children[0], lang, depth + 1)
    return False


def _string_literal_value(node: Node | None, lang: str) -> str | None:
    if not _is_string_literal_node(node, lang) or node is None:
        return None
    txt = _node_text(node).strip()
    if len(txt) >= 2 and txt[0] in {"'", '"', "`"} and txt[-1] == txt[0]:
        return txt[1:-1]
    if txt.startswith(('r#"', 'r"')) and txt.endswith(('"#', '"')):
        return txt.strip('r#"')
    return txt


def _normalize_var_key(node: Node, lang: str, depth: int = 0) -> str | None:
    if depth >= 96:
        return None
    ntype = node.type
    if ntype in {"identifier", "simple_identifier", "variable_name"}:
        return _node_text(node).strip()
    if ntype in {
        "attribute",
        "member_expression",
        "field_expression",
        "selector_expression",
        "navigation_expression",
        "member_access_expression",
    }:
        txt = re.sub(r"\s+", "", _node_text(node)).replace("->", ".")
        if re.match(r"^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$", txt):
            return txt
        return None
    if ntype in {
        "pointer_declarator",
        "array_declarator",
        "reference_declarator",
        "parenthesized_declarator",
        "parenthesized_expression",
        "argument",
    }:
        for child in node.named_children:
            key = _normalize_var_key(child, lang, depth + 1)
            if key:
                return key
    if ntype in {
        "subscript",
        "subscript_expression",
        "index_expression",
        "element_access_expression",
    }:
        obj = (
            node.child_by_field_name("value")
            or node.child_by_field_name("object")
            or node.child_by_field_name("expression")
            or (node.named_children[0] if node.named_children else None)
        )
        if obj is not None:
            return _normalize_var_key(obj, lang, depth + 1)
    return None


def _call_target_and_args(
    node: Node, lang: str
) -> tuple[str, Node | None, list[Node], dict[str, Node]]:
    """Return ``(callee_text, receiver_node, positional_args, keyword_args)`` for a call node."""
    pos_args: list[Node] = []
    kw_args: dict[str, Node] = {}
    receiver: Node | None = None

    if node.type == "macro_invocation":
        macro = node.child_by_field_name("macro") or (
            node.named_children[0] if node.named_children else None
        )
        name = _node_text(macro).strip()
        if name and not name.endswith("!"):
            name += "!"
        tree = node.child_by_field_name("token_tree") or next(
            (c for c in node.named_children if c.type == "token_tree"), None
        )
        if tree is not None:
            pos_args = [c for c in tree.named_children if c.type not in _COMMENT_TYPES]
        return name, None, pos_args, kw_args

    if node.type == "object_creation_expression":
        typ = node.child_by_field_name("type")
        callee = _node_text(typ).strip()
        args_node = node.child_by_field_name("arguments")
        if args_node:
            for c in args_node.named_children:
                if c.type in _COMMENT_TYPES:
                    continue
                pos_args.append(
                    c.named_children[-1] if c.type == "argument" and c.named_children else c
                )
        return callee, None, pos_args, kw_args

    if node.type == "new_expression":
        ctor = node.child_by_field_name("constructor")
        callee = _node_text(ctor).strip()
        args_node = node.child_by_field_name("arguments")
        if args_node:
            pos_args = [c for c in args_node.named_children if c.type not in _COMMENT_TYPES]
        return callee, None, pos_args, kw_args

    if node.type == "method_invocation":
        obj = node.child_by_field_name("object")
        name_node = node.child_by_field_name("name")
        receiver = obj
        mname = _node_text(name_node).strip()
        callee = f"{_node_text(obj).strip()}.{mname}" if obj is not None else mname
        args_node = node.child_by_field_name("arguments")
        if args_node:
            pos_args = [c for c in args_node.named_children if c.type not in _COMMENT_TYPES]
        return callee, receiver, pos_args, kw_args

    if node.type == "member_call_expression":
        obj = node.child_by_field_name("object")
        name_node = node.child_by_field_name("name")
        receiver = obj
        mname = _node_text(name_node).strip()
        callee = f"{_node_text(obj).strip()}->{mname}" if obj is not None else mname
        args_node = node.child_by_field_name("arguments")
        if args_node:
            for c in args_node.named_children:
                if c.type in _COMMENT_TYPES:
                    continue
                pos_args.append(
                    c.named_children[0]
                    if c.type == "argument" and len(c.named_children) == 1
                    else c
                )
        return callee, receiver, pos_args, kw_args

    if node.type == "scoped_call_expression":
        scope = node.child_by_field_name("scope")
        name_node = node.child_by_field_name("name")
        callee = (
            f"{_node_text(scope).strip()}::{_node_text(name_node).strip()}"
            if scope
            else _node_text(name_node).strip()
        )
        args_node = node.child_by_field_name("arguments")
        if args_node:
            for c in args_node.named_children:
                if c.type in _COMMENT_TYPES:
                    continue
                pos_args.append(
                    c.named_children[0]
                    if c.type == "argument" and len(c.named_children) == 1
                    else c
                )
        return callee, None, pos_args, kw_args

    func = node.child_by_field_name("function") or (
        node.named_children[0] if node.named_children else None
    )
    args_node = node.child_by_field_name("arguments")
    if args_node is None and lang == "kotlin":
        for c in node.named_children:
            if c.type == "call_suffix":
                for sub in c.named_children:
                    if sub.type == "value_arguments":
                        args_node = sub
                        break

    if func is not None and func.type == "generic_function" and lang == "rust":
        func = func.child_by_field_name("function") or func
    if func is not None and func.type in {
        "attribute",
        "member_expression",
        "field_expression",
        "selector_expression",
        "navigation_expression",
        "member_access_expression",
    }:
        receiver = (
            func.child_by_field_name("object")
            or func.child_by_field_name("value")
            or func.child_by_field_name("operand")
            or func.child_by_field_name("expression")
            or (func.named_children[0] if func.named_children else None)
        )
    callee_node = node.child_by_field_name("function") or (
        node.named_children[0] if node.named_children else None
    )
    callee = re.sub(r"\s+", "", _node_text(callee_node)) if callee_node is not None else ""
    if lang == "rust":
        callee = re.sub(r"::<[^>]*>", "", callee)

    if args_node is not None:
        for child in args_node.named_children:
            if child.type in _COMMENT_TYPES:
                continue
            if child.type == "keyword_argument":
                k = child.child_by_field_name("name")
                v = child.child_by_field_name("value")
                if k is not None and v is not None:
                    kw_args[_node_text(k).strip()] = v
            elif child.type in {"argument", "value_argument"} and child.named_children:
                pos_args.append(child.named_children[-1])
            else:
                pos_args.append(child)
    return callee, receiver, pos_args, kw_args


def _extract_rust_command_chain(node: Node) -> tuple[str | None, bool, list[Node]]:
    """If ``node`` is a ``Command::new(...).arg(...)`` chain, return ``(cmd_bin, has_dash_c, arg_nodes)``."""
    arg_nodes: list[Node] = []
    has_dash_c = False
    cur: Node | None = node
    while cur is not None and cur.type == "call_expression":
        callee, recv, args, _ = _call_target_and_args(cur, "rust")
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1]
        if bare == "new" and ("Command::new" in callee or callee == "Command.new"):
            cmd_bin = _string_literal_value(args[0], "rust") if args else None
            if cmd_bin is None and args:
                return "__dynamic__", has_dash_c, [*args, *arg_nodes]
            return cmd_bin, has_dash_c, arg_nodes
        if bare in {"arg", "args"} and recv is not None:
            for a in args:
                items = a.named_children if a.type == "array_expression" else [a]
                for item in items:
                    val = _string_literal_value(item, "rust")
                    if val in {"-c", "/c", "/C", "-Command"}:
                        has_dash_c = True
                    else:
                        arg_nodes.append(item)
            cur = recv
            continue
        break
    return None, False, []


def _extract_rust_sqlx_chain(node: Node) -> tuple[bool, Node | None]:
    """Return ``(has_bind, query_node)`` if ``node`` is a ``sqlx::query`` or ``diesel::sql_query`` chain."""
    has_bind = False
    cur: Node | None = node
    while cur is not None and cur.type == "call_expression":
        callee, recv, _args, _ = _call_target_and_args(cur, "rust")
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1]
        if bare == "bind" and recv is not None:
            has_bind = True
            cur = recv
            continue
        if (bare in {"query", "query_as", "query_scalar"} and "sqlx" in callee) or (
            bare == "sql_query" and ("diesel" in callee or callee == "sql_query")
        ):
            return has_bind, cur
        break
    return False, None


def _rust_parse_numeric_type(call_node: Node) -> str | None:
    """Return the parsed scalar type if ``call_node`` is ``expr.parse::<T>()`` with numeric ``T``."""
    func = call_node.child_by_field_name("function")
    if func is None or func.type != "generic_function":
        return None
    inner_fn = func.child_by_field_name("function")
    type_args = func.child_by_field_name("type_arguments")
    if inner_fn is None or type_args is None:
        return None
    if _node_text(inner_fn).rsplit(".", 1)[-1].strip() != "parse":
        return None
    raw_t = _node_text(type_args).strip().strip("<>").strip()
    return raw_t if raw_t in _RUST_NUMERIC_TYPES else None


def _find_body_node(root: Node, wrapped_fn: bool) -> Node:
    if wrapped_fn:
        stack = [root]
        while stack:
            cur = stack.pop(0)
            if cur.type in _FUNC_NODE_TYPES:
                for field_name in _BODY_FIELD_NAMES:
                    b = cur.child_by_field_name(field_name)
                    if b is not None:
                        return b
                for child in cur.named_children:
                    if child.type in _BLOCK_NODE_TYPES:
                        return child
            stack.extend(cur.named_children)
        return root

    stack = [root]
    while stack:
        cur = stack.pop(0)
        if cur.type in _FUNC_NODE_TYPES:
            for field_name in _BODY_FIELD_NAMES:
                b = cur.child_by_field_name(field_name)
                if b is not None:
                    return b
            for child in cur.named_children:
                if child.type in _BLOCK_NODE_TYPES:
                    return child
        stack.extend(cur.named_children)
    return root
