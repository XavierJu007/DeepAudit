"""Java tree-sitter route extractor (Spring MVC / Boot)."""

from __future__ import annotations

import re
from typing import Any

from app.services.audit_engine.ast_context import _get_ts_parser, _node_line, _node_text, _walk_ts

from .models_and_scoring import (
    _join_paths,
    _RawRoute,
    _ts_collect_comments,
    _ts_has_public_comment,
)

_JAVA_METHOD_MAP = {
    "GetMapping": "GET",
    "PostMapping": "POST",
    "PutMapping": "PUT",
    "DeleteMapping": "DELETE",
    "PatchMapping": "PATCH",
}


def _java_annotations(node: Any) -> list[tuple[str, str, int]]:
    out: list[tuple[str, str, int]] = []
    if node is None:
        return out
    for child in node.named_children:
        if child.type == "modifiers":
            for mod in child.named_children:
                if mod.type in {"marker_annotation", "annotation"}:
                    name_n = mod.child_by_field_name("name")
                    name = _node_text(name_n).split(".")[-1] if name_n is not None else ""
                    args_n = mod.child_by_field_name("arguments")
                    args_txt = _node_text(args_n) if args_n is not None else ""
                    out.append((name, args_txt, _node_line(mod)))
    return out


def _java_mapping_paths(args_txt: str) -> list[str]:
    if not args_txt:
        return [""]
    m_named = re.search(r'(?:value|path)\s*=\s*(?:\{([^}]+)\}|"([^"]*)")', args_txt)
    if m_named:
        if m_named.group(2) is not None:
            return [m_named.group(2)]
        vals = re.findall(r'"([^"]*)"', m_named.group(1) or "")
        return vals or [""]
    stripped = args_txt.strip().strip("()").strip()
    if stripped.startswith("{"):
        vals = re.findall(r'"([^"]*)"', stripped)
        return vals or [""]
    m_pos = re.match(r'^"([^"]*)"$', stripped)
    if m_pos:
        return [m_pos.group(1)]
    # Fallback: first string literal if not exclusively a method/produces attribute
    m_any = re.search(r'^"([^"]*)"', stripped)
    if m_any:
        return [m_any.group(1)]
    return [""]


def _java_mapping_methods(ann_name: str, args_txt: str) -> list[str]:
    if ann_name in _JAVA_METHOD_MAP:
        return [_JAVA_METHOD_MAP[ann_name]]
    found = re.findall(r"RequestMethod\.(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)", args_txt)
    return found if found else ["ANY"]


def _java_classify_auth_annotation(name: str, args_txt: str) -> tuple[list[str], list[str]]:
    if name in {"PermitAll", "Public", "AnonymousAllowed"}:
        return [], [f"@{name}"]
    if name == "PreAuthorize":
        low = args_txt.lower()
        if "permitall" in low:
            return [], [f"@PreAuthorize{args_txt[:40]}"]
        return [f"@PreAuthorize{args_txt[:60]}"], []
    if name in {"Secured", "RolesAllowed", "PostAuthorize"}:
        return [f"@{name}{args_txt[:60]}"], []
    return [], []


def _extract_java_routes(rel_path: str, text: str) -> list[_RawRoute]:
    parser = _get_ts_parser("java")
    if parser is None:
        return []
    tree = parser.parse(text.encode("utf-8", errors="replace"))
    root = tree.root_node
    comments = _ts_collect_comments(root)
    routes: list[_RawRoute] = []

    for cls in _walk_ts(root):
        if cls.type != "class_declaration":
            continue
        cls_anns = _java_annotations(cls)
        cls_base_paths = [""]
        cls_guards: list[str] = []
        cls_pub: list[str] = []
        for name, args_txt, _ in cls_anns:
            if name == "RequestMapping":
                cls_base_paths = _java_mapping_paths(args_txt)
            else:
                g, p = _java_classify_auth_annotation(name, args_txt)
                cls_guards.extend(g)
                cls_pub.extend(p)

        body = cls.child_by_field_name("body")
        if body is None:
            continue
        for member in body.named_children:
            if member.type != "method_declaration":
                continue
            m_anns = _java_annotations(member)
            m_name_n = member.child_by_field_name("name")
            m_name = _node_text(m_name_n) if m_name_n is not None else "<method>"
            params_n = member.child_by_field_name("parameters")
            params_txt = _node_text(params_n) if params_n is not None else ""
            has_val = "@Valid" in params_txt or "@Validated" in params_txt

            m_guards: list[str] = []
            m_pub = list(cls_pub)
            mappings: list[tuple[str, str, int]] = []
            for name, args_txt, aline in m_anns:
                if name in _JAVA_METHOD_MAP or name == "RequestMapping":
                    for method in _java_mapping_methods(name, args_txt):
                        for sub in _java_mapping_paths(args_txt):
                            mappings.append((method, sub, aline))
                else:
                    g, p = _java_classify_auth_annotation(name, args_txt)
                    m_guards.extend(g)
                    m_pub.extend(p)
            if not mappings:
                continue
            for method, sub, aline in mappings:
                pub = list(m_pub)
                if _ts_has_public_comment(comments, aline, _node_line(member)):
                    pub.append("comment:public")
                for base_p in cls_base_paths:
                    routes.append(
                        _RawRoute(
                            method=method,
                            path=_join_paths(base_p, sub),
                            file_path=rel_path,
                            line=aline,
                            handler=m_name,
                            framework="spring",
                            direct_guards=m_guards,
                            inherited_guards=list(cls_guards),
                            public_markers=pub,
                            has_input_validation=has_val,
                        )
                    )
    return routes
