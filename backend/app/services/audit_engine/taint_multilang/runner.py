"""Framework entry-parameter collectors and public analyze_function_taint entrypoint."""

from __future__ import annotations

import re
from typing import Any

from tree_sitter import Node

from . import _tm_attr
from .ast_helpers import (
    _extract_rust_extractor_bindings,
    _find_body_node,
    _node_text,
    _normalize_lang,
    _parse_fragment,
)
from .models import MultiLangTaintResult
from .sink_tables import (
    _CS_HTTP_ATTR_RE,
    _CS_PARAM_BIND_ATTR_RE,
    _RUST_EXTRACTOR_TYPES,
    _RUST_ROUTE_ATTR_RE,
)
from .walker import _TaintAnalyzer


def _collect_csharp_entry_params_and_attrs(root: Node, analyzer: _TaintAnalyzer) -> None:
    """Seed ASP.NET Core HTTP/binding parameters and capture method-level auth attributes."""
    stack = [root]
    while stack:
        cur = stack.pop()
        if cur.type == "attribute_list":
            analyzer._check_auth_text(_node_text(cur))
            continue
        if cur.type in {"method_declaration", "local_function_statement"}:
            method_attrs = " ".join(
                _node_text(c) for c in cur.named_children if c.type == "attribute_list"
            )
            analyzer._check_auth_text(method_attrs)
            is_http_action = bool(_CS_HTTP_ATTR_RE.search(method_attrs))
            params_node = cur.child_by_field_name("parameters")
            if params_node is not None:
                for pnode in params_node.named_children:
                    if pnode.type != "parameter":
                        continue
                    pattrs = " ".join(
                        _node_text(c) for c in pnode.named_children if c.type == "attribute_list"
                    )
                    if is_http_action or _CS_PARAM_BIND_ATTR_RE.search(pattrs):
                        pname = _node_text(pnode.child_by_field_name("name")).strip()
                        if pname and pname not in analyzer.env:
                            analyzer.param_lookup[pname] = pname
                            analyzer.env[pname] = {pname}
            continue
        stack.extend(cur.named_children)


def _collect_php_entry_params(root: Node, analyzer: _TaintAnalyzer) -> None:
    """Track Laravel/ThinkPHP ``Request`` typed parameters."""
    stack = [root]
    while stack:
        cur = stack.pop()
        if cur.type in {"method_declaration", "function_definition"}:
            params_node = cur.child_by_field_name("parameters")
            if params_node is not None:
                for pnode in params_node.named_children:
                    if pnode.type != "simple_parameter":
                        continue
                    ptype = _node_text(pnode.child_by_field_name("type")).strip().rsplit("\\", 1)[-1]
                    pname = _node_text(pnode.child_by_field_name("name")).strip()
                    if pname and ptype == "Request":
                        analyzer.php_request_vars.add(pname)
            continue
        stack.extend(cur.named_children)


def _collect_rust_entry_params_and_attrs(root: Node, analyzer: _TaintAnalyzer) -> None:
    """Seed Actix/Axum/Rocket extractor params (``Query``, ``Path``, ``Json``, ``Form``)."""
    stack = [root]
    while stack:
        cur = stack.pop()
        if cur.type == "attribute_item":
            attr_txt = _node_text(cur)
            if _RUST_ROUTE_ATTR_RE.search(attr_txt):
                analyzer._check_auth_text(attr_txt)
            continue
        if cur.type == "function_item":
            params_node = cur.child_by_field_name("parameters")
            if params_node is not None:
                for pnode in params_node.named_children:
                    if pnode.type != "parameter":
                        continue
                    type_node = pnode.child_by_field_name("type")
                    type_base = re.sub(r"<.*$", "", _node_text(type_node)).strip()
                    type_leaf = type_base.rsplit("::", 1)[-1].lstrip("&").strip()
                    pat_node = pnode.child_by_field_name("pattern")
                    if pat_node is None:
                        continue
                    pat_txt = _node_text(pat_node).strip()
                    bound: list[str] = []
                    if type_leaf in _RUST_EXTRACTOR_TYPES:
                        bound = _extract_rust_extractor_bindings(pat_txt)
                        if not bound:
                            clean_pat = pat_txt.removeprefix("mut ").strip()
                            if re.match(r"^[A-Za-z_]\w*$", clean_pat):
                                bound = [clean_pat]
                    else:
                        bound = _extract_rust_extractor_bindings(pat_txt)
                    for pname in bound:
                        if pname and pname not in analyzer.env:
                            analyzer.param_lookup[pname] = pname
                            analyzer.env[pname] = {pname}
            continue
        stack.extend(cur.named_children)


def analyze_function_taint(
    language: str,
    source: str,
    param_names: list[str],
    *,
    callee_summaries: dict[str, Any] | None = None,
) -> MultiLangTaintResult:
    """Analyze intra-procedural taint flow for a function/method in any supported language."""
    norm_fn = _tm_attr("_normalize_lang", _normalize_lang)
    lang = norm_fn(language)
    if lang is None or not source or not source.strip():
        return MultiLangTaintResult()

    parse_fn = _tm_attr("_parse_fragment", _parse_fragment)
    analyzer_cls = _tm_attr("_TaintAnalyzer", _TaintAnalyzer)
    find_body_fn = _tm_attr("_find_body_node", _find_body_node)

    root, line_offset, wrapped_fn = parse_fn(lang, source)
    analyzer = analyzer_cls(
        lang=lang,
        param_names=list(param_names),
        line_offset=line_offset,
        callee_summaries=callee_summaries,
    )
    if lang == "csharp":
        _tm_attr("_collect_csharp_entry_params_and_attrs", _collect_csharp_entry_params_and_attrs)(
            root, analyzer
        )
    elif lang == "php":
        _tm_attr("_collect_php_entry_params", _collect_php_entry_params)(root, analyzer)
    elif lang == "rust":
        _tm_attr("_collect_rust_entry_params_and_attrs", _collect_rust_entry_params_and_attrs)(
            root, analyzer
        )
    # Inspect decorators/annotations preceding the body for auth guards.
    for child in root.named_children:
        if child.type in {"decorated_definition", "modifiers", "annotation", "marker_annotation"}:
            analyzer._check_auth_text(_node_text(child))
    body = find_body_fn(root, wrapped_fn)
    return analyzer.analyze_body(body)
