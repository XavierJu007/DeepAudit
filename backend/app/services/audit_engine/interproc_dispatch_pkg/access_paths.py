"""Field-sensitive access path canonicalization, matching, and literal extraction."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from tree_sitter import Node

from . import _disp_attr
from .constants import (
    _COMMENT_TYPES,
    _GETTER_RE,
    _IDENT_RE,
    _IS_GETTER_RE,
    _KEY_LOOKUP_METHODS,
    _QUOTED_STR_RE,
    _TRANSPARENT_CHAIN_METHODS,
)


@dataclass(frozen=True, slots=True)
class AccessPath:
    """Canonicalized field/subscript/getter access path."""

    root: str
    segments: tuple[str, ...] = ()

    @property
    def canonical(self) -> str:
        if not self.segments:
            return self.root
        return f"{self.root}.{'.'.join(self.segments)}"

    @property
    def field_path(self) -> str:
        return ".".join(self.segments)

    def append(self, segment: str) -> AccessPath:
        clean = segment.strip()
        if not clean:
            return self
        return AccessPath(root=self.root, segments=(*self.segments, clean))

    def matches(self, other: AccessPath, *, allow_prefix: bool = True) -> bool:
        match_fn: Callable[..., bool] = _disp_attr("access_paths_match", access_paths_match)
        return match_fn(self.canonical, other.canonical, allow_prefix=allow_prefix)


def _node_text(node: Node | None) -> str:
    if node is None or node.text is None:
        return ""
    return node.text.decode("utf-8", errors="replace")


def _strip_quotes(raw: str) -> str | None:
    m = _QUOTED_STR_RE.match(raw.strip())
    return m.group(1) if m else None


def _normalize_getter_name(name: str) -> str | None:
    m = _GETTER_RE.match(name)
    if m:
        tail = m.group(1)
        return tail[0].lower() + tail[1:]
    m = _IS_GETTER_RE.match(name)
    if m:
        tail = m.group(1)
        return tail[0].lower() + tail[1:]
    return None


def _tokenize_access_chain(raw: str) -> list[str] | None:
    """Split an expression like ``dto["user"]->getName()`` into canonical segments."""
    text = raw.strip()
    if not text:
        return None
    # Strip outer balanced parens in O(n) and leading C/Rust borrow/deref operators.
    if text.startswith("(") and text.endswith(")"):
        open_stack: list[int] = []
        pairs: dict[int, int] = {}
        for idx, ch in enumerate(text):
            if ch == "(":
                open_stack.append(idx)
            elif ch == ")" and open_stack:
                pairs[idx] = open_stack.pop()
        left = 0
        right = len(text) - 1
        while left < right:
            while left < right and text[left].isspace():
                left += 1
            while right > left and text[right].isspace():
                right -= 1
            if text[left] == "(" and text[right] == ")" and pairs.get(right) == left:
                left += 1
                right -= 1
            else:
                break
        text = text[left : right + 1].strip()
    text = text.lstrip("*&").strip()
    if not text:
        return None

    segments: list[str] = []
    i = 0
    n = len(text)

    while i < n:
        ch = text[i]
        if ch.isspace() or ch in {"?", "!"}:
            i += 1
            continue
        if ch == "." or (ch == "-" and i + 1 < n and text[i + 1] == ">"):
            i += 2 if ch == "-" else 1
            continue
        if ch == "[":
            end = text.find("]", i + 1)
            if end == -1:
                return None
            inner = text[i + 1 : end].strip()
            quoted = _strip_quotes(inner)
            if quoted is not None and re.match(r"^[A-Za-z0-9_$-]+$", quoted):
                segments.append(quoted)
            elif inner.isdigit():
                segments.append(inner)
            else:
                return None
            i = end + 1
            continue
        if ch == "(":
            # Parse argument list of the immediately preceding method segment.
            depth = 1
            j = i + 1
            while j < n and depth > 0:
                if text[j] == "(":
                    depth += 1
                elif text[j] == ")":
                    depth -= 1
                j += 1
            if depth != 0:
                return None
            arg_txt = text[i + 1 : j - 1].strip()
            if not segments:
                return None
            last_seg = segments[-1]
            if not arg_txt:
                getter_prop = _normalize_getter_name(last_seg)
                if getter_prop is not None:
                    segments[-1] = getter_prop
                elif last_seg in _TRANSPARENT_CHAIN_METHODS:
                    # e.g. r.URL.Query().Get("cmd") -> drop empty Query() marker
                    segments.pop()
                else:
                    # Only treat as access path if receiver is established and call is a getter.
                    return None
            elif last_seg in _KEY_LOOKUP_METHODS:
                first_arg = arg_txt.split(",", 1)[0].strip()
                quoted = _strip_quotes(first_arg)
                if quoted is not None and re.match(r"^[A-Za-z0-9_$.-]+$", quoted):
                    segments[-1] = quoted
                else:
                    return None
            else:
                return None
            i = j
            continue
        if ch.isalpha() or ch in {"_", "$"}:
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in {"_", "$"}):
                j += 1
            segments.append(text[i:j])
            i = j
            continue
        return None

    return segments if segments else None


def parse_access_path(raw: str | Node | None, lang: str = "") -> AccessPath | None:
    """Parse a raw expression string or Tree-sitter node into an ``AccessPath``."""
    if raw is None:
        return None
    if isinstance(raw, str):
        text = raw
    else:
        ntype = raw.type
        if ntype in {
            "identifier",
            "simple_identifier",
            "variable_name",
            "interpolated_identifier",
            "attribute",
            "member_expression",
            "field_expression",
            "selector_expression",
            "navigation_expression",
            "member_access_expression",
            "subscript",
            "subscript_expression",
            "index_expression",
            "element_access_expression",
            "call_expression",
            "call",
            "method_invocation",
            "invocation_expression",
            "member_call_expression",
            "parenthesized_expression",
            "argument",
        }:
            text_fn: Callable[[Node | None], str] = _disp_attr("_node_text", _node_text)
            text = text_fn(raw)
        else:
            return None

    tok_fn: Callable[[str], list[str] | None] = _disp_attr(
        "_tokenize_access_chain", _tokenize_access_chain
    )
    parts = tok_fn(text)
    if not parts:
        return None
    root = parts[0]
    ident_re: re.Pattern[str] = _disp_attr("_IDENT_RE", _IDENT_RE)
    if lang == "php" and root.startswith("$"):
        pass
    elif not ident_re.match(root):
        return None
    return AccessPath(root=root, segments=tuple(parts[1:]))


def canonicalize_access_path(raw: str | Node | None, lang: str = "") -> str | None:
    """Canonicalize field, subscript, and getter access chains across languages.

    Examples:
        ``dto.user.bio`` -> ``"dto.user.bio"``
        ``req["body"]["cmd"]`` -> ``"req.body.cmd"``
        ``ctx.Query("q")`` -> ``"ctx.q"``
        ``user.getName()`` -> ``"user.name"``
    """
    parse_fn: Callable[[str | Node | None, str], AccessPath | None] = _disp_attr(
        "parse_access_path", parse_access_path
    )
    parsed = parse_fn(raw, lang)
    return parsed.canonical if parsed is not None else None


def split_access_path(path: str | None) -> tuple[str, str]:
    """Split canonical path into ``(root_var, relative_field_path)``."""
    if not path:
        return "", ""
    canon_fn: Callable[[str | Node | None, str], str | None] = _disp_attr(
        "canonicalize_access_path", canonicalize_access_path
    )
    norm = canon_fn(path, "") or path.strip()
    if "." not in norm:
        return norm, ""
    root, rest = norm.split(".", 1)
    return root, rest


def join_access_path(base: str, field_path: str) -> str:
    """Join a variable/base path and a relative field path."""
    if not field_path:
        return base
    if not base:
        return field_path
    return f"{base}.{field_path}"


def access_paths_match(
    src_path: str | None,
    dst_path: str | None,
    *,
    allow_prefix: bool = True,
) -> bool:
    """Check whether taint at ``src_path`` reaches ``dst_path`` with strict sibling isolation.

    Segment-wise comparison guarantees ``dto.raw`` matches ``dto.raw`` and
    ``dto.raw.nested``, never ``dto.safe`` and never ``dto.raw_id``.
    """
    if src_path is None or dst_path is None:
        return False
    canon_fn: Callable[[str | Node | None, str], str | None] = _disp_attr(
        "canonicalize_access_path", canonicalize_access_path
    )
    src_norm = canon_fn(src_path, "") if src_path != "" else ""
    dst_norm = canon_fn(dst_path, "") if dst_path != "" else ""
    if src_norm is None or dst_norm is None:
        return False
    if src_norm == "" or dst_norm == "":
        return True
    src_parts = tuple(src_norm.split("."))
    dst_parts = tuple(dst_norm.split("."))
    if src_parts == dst_parts:
        return True
    if not allow_prefix:
        return False
    if len(src_parts) < len(dst_parts):
        return dst_parts[: len(src_parts)] == src_parts
    return src_parts[: len(dst_parts)] == dst_parts


def field_paths_match(src_field: str, dst_field: str) -> bool:
    """Match caller/callee relative field paths (``""`` represents the whole object)."""
    if not src_field or not dst_field:
        return True
    match_fn: Callable[..., bool] = _disp_attr("access_paths_match", access_paths_match)
    return match_fn(src_field, dst_field, allow_prefix=True)


def extract_field_literals(node: Node, lang: str) -> list[tuple[str, Node]]:
    """Extract literal field/key -> value node pairs from dict/object/struct literals."""
    pairs: list[tuple[str, Node]] = []
    ntype = node.type
    comment_types: frozenset[str] = _disp_attr("_COMMENT_TYPES", _COMMENT_TYPES)
    ident_re: re.Pattern[str] = _disp_attr("_IDENT_RE", _IDENT_RE)
    node_text_fn: Callable[[Node | None], str] = _disp_attr("_node_text", _node_text)
    strip_quotes_fn: Callable[[str], str | None] = _disp_attr("_strip_quotes", _strip_quotes)

    if ntype in {"dictionary", "object"}:
        for child in node.named_children:
            if child.type in comment_types:
                continue
            if child.type == "pair":
                key_node = child.child_by_field_name("key")
                val_node = child.child_by_field_name("value")
                if key_node is None or val_node is None:
                    continue
                k_raw = node_text_fn(key_node).strip()
                key = strip_quotes_fn(k_raw) or (k_raw if ident_re.match(k_raw) else None)
                if key:
                    pairs.append((key, val_node))
            elif child.type == "shorthand_property_identifier":
                key = node_text_fn(child).strip()
                if key and ident_re.match(key):
                    pairs.append((key, child))
    elif ntype == "composite_literal" and lang == "go":
        body = node.child_by_field_name("body")
        if body is not None:
            for child in body.named_children:
                if child.type == "keyed_element":
                    named = [c for c in child.named_children if c.type not in comment_types]
                    if len(named) >= 2:
                        k_raw = node_text_fn(named[0]).strip()
                        key = strip_quotes_fn(k_raw) or (k_raw if ident_re.match(k_raw) else None)
                        if key:
                            pairs.append((key, named[1]))
    elif ntype == "struct_expression" and lang == "rust":
        body = node.child_by_field_name("body")
        if body is not None:
            for child in body.named_children:
                if child.type == "field_initializer":
                    f_node = child.child_by_field_name("field")
                    v_node = child.child_by_field_name("value")
                    if f_node is not None and v_node is not None:
                        key = node_text_fn(f_node).strip()
                        if ident_re.match(key):
                            pairs.append((key, v_node))
                elif child.type == "shorthand_field_initializer":
                    key = node_text_fn(child).strip()
                    if ident_re.match(key):
                        pairs.append((key, child))
    elif ntype == "array_creation_expression" and lang == "php":
        for child in node.named_children:
            if child.type == "array_element_initializer":
                named = [c for c in child.named_children if c.type not in comment_types]
                if len(named) >= 2:
                    key = strip_quotes_fn(node_text_fn(named[0]).strip())
                    if key:
                        pairs.append((key, named[1]))
    return pairs
