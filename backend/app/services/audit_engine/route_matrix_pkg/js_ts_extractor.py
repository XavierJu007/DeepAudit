"""TS/JS tree-sitter route extractor (Express, Fastify, Next.js, NestJS)."""

from __future__ import annotations

import re
from typing import Any

from app.services.audit_engine.ast_context import _get_ts_parser, _node_line, _node_text, _walk_ts

from .models_and_scoring import (
    _classify_guard_symbol,
    _is_public_symbol,
    _join_paths,
    _RawRoute,
    _ts_collect_comments,
    _ts_has_public_comment,
)

_JS_ROUTE_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "all"})
_JS_VALIDATION_RE = re.compile(
    r"\b(?:zod|joi|yup|ajv|validationResult|class-validator|ValidationPipe|ParseIntPipe|ParseUUIDPipe)\b"
    r"|\.(?:safeParse|parse|validate|validateAsync)\s*\(",
    re.I,
)
_NEXT_ROUTE_RE = re.compile(
    r"(?:^|/)(?:app/(?P<app_rest>(?:.*/)?)route\.[cm]?[jt]sx?$"
    r"|pages/api/(?P<pages_rest>.*)\.[cm]?[jt]sx?$)"
)
_NEXT_HTTP_HANDLERS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})


def _ts_unquote(node: Any) -> str | None:
    if node.type in {"string", "template_string"}:
        if node.type == "template_string" and any(
            c.type == "template_substitution" for c in node.named_children
        ):
            return None
        return _node_text(node).strip("'\"`")
    return None


def _ts_callee(call_node: Any) -> tuple[str, str, str]:
    fn = call_node.child_by_field_name("function")
    if fn is None:
        return "", "", ""
    if fn.type == "member_expression":
        obj = fn.child_by_field_name("object")
        prop = fn.child_by_field_name("property")
        obj_txt = _node_text(obj).strip() if obj is not None else ""
        prop_txt = _node_text(prop).strip() if prop is not None else ""
        return f"{obj_txt}.{prop_txt}", obj_txt, prop_txt
    txt = _node_text(fn).strip()
    return txt, "", txt


def _ts_extract_guards_from_expr(node: Any) -> tuple[list[str], list[str]]:
    guards: list[str] = []
    pub: list[str] = []
    if node is None:
        return guards, pub
    if node.type in {"arrow_function", "function_expression", "function"}:
        return guards, pub
    if node.type == "object":
        for pair in node.named_children:
            if pair.type != "pair":
                continue
            key_n = pair.child_by_field_name("key")
            val_n = pair.child_by_field_name("value")
            key_txt = _node_text(key_n).strip("'\"`") if key_n is not None else ""
            if key_txt in {
                "preHandler",
                "onRequest",
                "preValidation",
                "middleware",
                "beforeHandler",
            }:
                g, p = _ts_extract_guards_from_expr(val_n)
                guards.extend(g)
                pub.extend(p)
        return guards, pub
    if node.type == "array":
        for elt in node.named_children:
            g, p = _ts_extract_guards_from_expr(elt)
            guards.extend(g)
            pub.extend(p)
        return guards, pub
    if node.type == "call_expression":
        full, _, tail = _ts_callee(node)
        if _is_public_symbol(tail) or _is_public_symbol(full):
            pub.append(full or tail)
        elif _classify_guard_symbol(full) or _classify_guard_symbol(tail):
            guards.append(full or tail)
        args = node.child_by_field_name("arguments")
        if args is not None:
            for arg in args.named_children:
                if arg.type in {"identifier", "member_expression", "call_expression"}:
                    ag, ap = _ts_extract_guards_from_expr(arg)
                    guards.extend(ag)
                    pub.extend(ap)
        return guards, pub
    txt = _node_text(node).strip()
    if txt:
        if _is_public_symbol(txt):
            pub.append(txt)
        elif _classify_guard_symbol(txt):
            guards.append(txt)
    return guards, pub


def _ts_body_guards_and_validation(node: Any) -> tuple[list[str], bool]:
    guards: list[str] = []
    has_validation = False
    if node is None:
        return guards, has_validation
    txt = _node_text(node)
    if _JS_VALIDATION_RE.search(txt):
        has_validation = True
    for sub in _walk_ts(node):
        if sub.type == "call_expression":
            full, _, tail = _ts_callee(sub)
            if _classify_guard_symbol(full) or _classify_guard_symbol(tail):
                guards.append(full or tail)
        elif sub.type == "if_statement":
            cond = sub.child_by_field_name("condition")
            if cond is not None:
                ctext = _node_text(cond)
                if re.search(r"!\s*(?:req|request|ctx)\.(?:user|session|auth)\b", ctext):
                    guards.append("if_no_req_user")
                elif re.search(
                    r"(?:req|request|user)\.(?:role|roles|isAdmin|permissions|tenantId)\b", ctext
                ):
                    guards.append("if_role_check")
    return guards, has_validation


def _ts_next_route_path(rel_path: str) -> tuple[str, str] | None:
    match = _NEXT_ROUTE_RE.search(rel_path.replace("\\", "/"))
    if not match:
        return None
    pages_rest = match.group("pages_rest")
    if pages_rest is not None:
        parts = [
            p for p in pages_rest.split("/") if p and not (p.startswith("(") and p.endswith(")"))
        ]
        if parts and parts[-1] == "index":
            parts = parts[:-1]
        return "pages/api", _join_paths("/api", "/".join(parts))
    app_rest = (match.group("app_rest") or "").rstrip("/")
    parts = [p for p in app_rest.split("/") if p and not (p.startswith("(") and p.endswith(")"))]
    return "app", _join_paths("", "/".join(parts))


def _ts_extract_decorators(node: Any) -> list[tuple[str, str, int, list[Any]]]:
    out: list[tuple[str, str, int, list[Any]]] = []
    for child in node.children:
        if child.type == "decorator":
            line = _node_line(child)
            inner = next((c for c in child.named_children), None)
            if inner is None:
                continue
            if inner.type == "call_expression":
                full, _, tail = _ts_callee(inner)
                args_n = inner.child_by_field_name("arguments")
                args = list(args_n.named_children) if args_n is not None else []
                out.append((tail, full, line, args))
            else:
                name = _node_text(inner).strip()
                out.append((name.split(".")[-1], name, line, []))
    return out


def _extract_nextjs_routes(
    rel_path: str, root: Any, comments: dict[int, str]
) -> list[_RawRoute]:
    next_info = _ts_next_route_path(rel_path)
    if next_info is None:
        return []
    kind, next_path = next_info
    routes: list[_RawRoute] = []
    for node in root.named_children:
        if node.type != "export_statement":
            continue
        is_default = any(c.type == "default" for c in node.children)
        if kind == "pages/api" and is_default:
            line = _node_line(node)
            guards, val = _ts_body_guards_and_validation(node)
            pub = ["comment:public"] if _ts_has_public_comment(comments, line, line) else []
            routes.append(
                _RawRoute(
                    method="ANY",
                    path=next_path,
                    file_path=rel_path,
                    line=line,
                    handler="default",
                    framework="nextjs",
                    direct_guards=guards,
                    public_markers=pub,
                    has_input_validation=val,
                )
            )
            continue
        decl = node.child_by_field_name("declaration")
        if decl is None:
            continue
        if decl.type == "function_declaration":
            name_n = decl.child_by_field_name("name")
            name = _node_text(name_n) if name_n is not None else ""
            if name in _NEXT_HTTP_HANDLERS:
                line = _node_line(decl)
                guards, val = _ts_body_guards_and_validation(decl)
                pub = ["comment:public"] if _ts_has_public_comment(comments, line, line) else []
                routes.append(
                    _RawRoute(
                        method=name,
                        path=next_path,
                        file_path=rel_path,
                        line=line,
                        handler=name,
                        framework="nextjs",
                        direct_guards=guards,
                        public_markers=pub,
                        has_input_validation=val,
                    )
                )
        elif decl.type == "lexical_declaration":
            for var in decl.named_children:
                if var.type != "variable_declarator":
                    continue
                name_n = var.child_by_field_name("name")
                val_n = var.child_by_field_name("value")
                name = _node_text(name_n) if name_n is not None else ""
                if name in _NEXT_HTTP_HANDLERS and val_n is not None:
                    line = _node_line(var)
                    wg, wp = (
                        _ts_extract_guards_from_expr(val_n)
                        if val_n.type == "call_expression"
                        else ([], [])
                    )
                    bg, bval = _ts_body_guards_and_validation(val_n)
                    pub = wp + (
                        ["comment:public"]
                        if _ts_has_public_comment(comments, line, line)
                        else []
                    )
                    routes.append(
                        _RawRoute(
                            method=name,
                            path=next_path,
                            file_path=rel_path,
                            line=line,
                            handler=name,
                            framework="nextjs",
                            direct_guards=wg + bg,
                            public_markers=pub,
                            has_input_validation=bval,
                        )
                    )
    return routes


def _extract_nestjs_routes(
    rel_path: str, root: Any, comments: dict[int, str]
) -> list[_RawRoute]:
    routes: list[_RawRoute] = []
    for node in _walk_ts(root):
        if node.type != "class_declaration":
            continue
        cls_decs = _ts_extract_decorators(node)
        ctrl_dec = next((d for d in cls_decs if d[0] == "Controller"), None)
        if ctrl_dec is None and node.parent is not None and node.parent.type == "export_statement":
            cls_decs = _ts_extract_decorators(node.parent)
            ctrl_dec = next((d for d in cls_decs if d[0] == "Controller"), None)
        if ctrl_dec is None:
            continue
        base_prefix = _ts_unquote(ctrl_dec[3][0]) or "" if ctrl_dec[3] else ""
        cls_guards: list[str] = []
        cls_pub: list[str] = []
        for tail, _, _, args in cls_decs:
            if _is_public_symbol(tail):
                cls_pub.append(f"@{tail}")
            elif tail in {"UseGuards", "Roles", "Permissions"} or _classify_guard_symbol(tail):
                if args:
                    for a in args:
                        cls_guards.append(f"{tail}({_node_text(a)})")
                else:
                    cls_guards.append(tail)
        body = node.child_by_field_name("body")
        if body is None:
            continue
        pending_decs: list[tuple[str, str, int, list[Any]]] = []
        for member in body.named_children:
            if member.type == "decorator":
                # Some tree-sitter grammars attach decorators as sibling nodes in class_body.
                inner = next((c for c in member.named_children), None)
                if inner is not None:
                    if inner.type == "call_expression":
                        full, _, tail = _ts_callee(inner)
                        args_n = inner.child_by_field_name("arguments")
                        args = list(args_n.named_children) if args_n is not None else []
                        pending_decs.append((tail, full, _node_line(member), args))
                    else:
                        nm = _node_text(inner).strip()
                        pending_decs.append((nm.split(".")[-1], nm, _node_line(member), []))
                continue
            if member.type != "method_definition":
                pending_decs = []
                continue
            m_decs = pending_decs + _ts_extract_decorators(member)
            pending_decs = []
            m_name_n = member.child_by_field_name("name")
            m_name = _node_text(m_name_n) if m_name_n is not None else "<method>"
            m_guards: list[str] = []
            m_pub = list(cls_pub)
            m_routes: list[tuple[str, str, int, bool]] = []
            for tail, _, dline, args in m_decs:
                if _is_public_symbol(tail):
                    m_pub.append(f"@{tail}")
                elif tail in {"UseGuards", "Roles", "Permissions"} or _classify_guard_symbol(tail):
                    if args:
                        for a in args:
                            m_guards.append(f"{tail}({_node_text(a)})")
                    else:
                        m_guards.append(tail)
                elif tail in {"Get", "Post", "Put", "Delete", "Patch", "Head", "Options", "All"}:
                    sub = ""
                    is_dyn = False
                    if args:
                        unq = _ts_unquote(args[0])
                        if unq is None:
                            is_dyn = True
                            sub = "<dynamic>"
                        else:
                            sub = unq
                    m_routes.append((tail.upper() if tail != "All" else "ANY", sub, dline, is_dyn))
            if not m_routes:
                continue
            bg, bval = _ts_body_guards_and_validation(member)
            member_txt = _node_text(member)
            if (
                "@Body(" in member_txt
                or "ValidationPipe" in member_txt
                or "ParseIntPipe" in member_txt
            ):
                bval = True
            for method, sub, dline, is_dyn in m_routes:
                pub = list(m_pub)
                if _ts_has_public_comment(comments, dline, _node_line(member)):
                    pub.append("comment:public")
                routes.append(
                    _RawRoute(
                        method=method,
                        path="<dynamic>" if is_dyn else _join_paths(base_prefix, sub),
                        file_path=rel_path,
                        line=dline,
                        handler=m_name,
                        framework="nestjs",
                        direct_guards=m_guards + bg,
                        inherited_guards=list(cls_guards),
                        public_markers=pub,
                        has_input_validation=bval,
                        is_dynamic=is_dyn,
                    )
                )
    return routes


def _extract_express_fastify_routes(
    rel_path: str, root: Any, comments: dict[int, str]
) -> list[_RawRoute]:
    routes: list[_RawRoute] = []
    mw_hooks: list[tuple[str, str, int, list[str]]] = []  # (owner, prefix, line, guards)
    for node in _walk_ts(root):
        if node.type != "call_expression":
            continue
        _, obj, prop = _ts_callee(node)
        args_n = node.child_by_field_name("arguments")
        args = list(args_n.named_children) if args_n is not None else []
        if not args or not obj:
            continue
        if prop in {"use", "addHook"}:
            if prop == "addHook":
                hook_name = _ts_unquote(args[0]) or ""
                if hook_name not in {"onRequest", "preHandler", "preValidation"}:
                    continue
                g: list[str] = []
                for a in args[1:]:
                    ag, _ = _ts_extract_guards_from_expr(a)
                    g.extend(ag)
                if g:
                    mw_hooks.append((obj, "", _node_line(node), g))
                continue
            first_path = _ts_unquote(args[0])
            prefix = first_path if first_path is not None else ""
            mw_args = args[1:] if first_path is not None else args
            g = []
            for a in mw_args:
                ag, _ = _ts_extract_guards_from_expr(a)
                g.extend(ag)
            if g:
                mw_hooks.append((obj, prefix, _node_line(node), g))

    seen_calls: set[tuple[int, str, str]] = set()
    for node in _walk_ts(root):
        if node.type != "call_expression":
            continue
        _, obj, prop = _ts_callee(node)
        args_n = node.child_by_field_name("arguments")
        args = list(args_n.named_children) if args_n is not None else []
        if not obj or not args:
            continue
        line = _node_line(node)

        # Fastify .route({ method, url, preHandler, schema, handler })
        if prop == "route" and args[0].type == "object":
            opts = args[0]
            method = "ANY"
            url = ""
            is_dyn = False
            guards: list[str] = []
            pub: list[str] = []
            has_val = False
            handler_name = "<handler>"
            for pair in opts.named_children:
                if pair.type != "pair":
                    continue
                k = _node_text(pair.child_by_field_name("key")).strip("'\"`")
                v = pair.child_by_field_name("value")
                if v is None:
                    continue
                if k == "method":
                    mv = _ts_unquote(v)
                    method = mv.upper() if mv else "ANY"
                elif k in {"url", "path"}:
                    uv = _ts_unquote(v)
                    if uv is None:
                        is_dyn = True
                        url = "<dynamic>"
                    else:
                        url = uv
                elif k in {"preHandler", "onRequest", "preValidation"}:
                    g, p = _ts_extract_guards_from_expr(v)
                    guards.extend(g)
                    pub.extend(p)
                elif k == "schema":
                    has_val = True
                elif k == "handler":
                    bg, bv = _ts_body_guards_and_validation(v)
                    guards.extend(bg)
                    has_val = has_val or bv
                    if v.type == "identifier":
                        handler_name = _node_text(v)
            inherited = [
                g
                for hook_obj, hook_prefix, hook_line, hook_guards in mw_hooks
                if hook_obj == obj
                and hook_line <= line
                and (not hook_prefix or url.startswith(hook_prefix))
                for g in hook_guards
            ]
            if _ts_has_public_comment(comments, line, line):
                pub.append("comment:public")
            routes.append(
                _RawRoute(
                    method=method,
                    path=url or "/",
                    file_path=rel_path,
                    line=line,
                    handler=handler_name,
                    framework="fastify",
                    direct_guards=guards,
                    inherited_guards=inherited,
                    public_markers=pub,
                    has_input_validation=has_val,
                    is_dynamic=is_dyn,
                )
            )
            continue

        if prop not in _JS_ROUTE_METHODS:
            continue
        # Handle chained router.route("/path").get(...)
        route_path: str | None = None
        base_obj = obj
        if obj.endswith(")") and ".route(" in obj:
            fn_node = node.child_by_field_name("function")
            if fn_node is not None and fn_node.type == "member_expression":
                route_call = fn_node.child_by_field_name("object")
                if route_call is not None and route_call.type == "call_expression":
                    _, inner_obj, inner_prop = _ts_callee(route_call)
                    if inner_prop == "route":
                        r_args_n = route_call.child_by_field_name("arguments")
                        r_args = list(r_args_n.named_children) if r_args_n is not None else []
                        if r_args:
                            route_path = _ts_unquote(r_args[0])
                            base_obj = inner_obj
                            mw_and_handler = args
                            is_dyn = route_path is None
                        else:
                            continue
                    else:
                        continue
                else:
                    continue
            else:
                continue
        else:
            # Skip non-router calls like map.get("key") or axios.get(url) when no handler arg.
            if len(args) < 2:
                continue
            first_is_str = args[0].type in {"string", "template_string"}
            if not first_is_str:
                continue
            if not re.search(r"(?:app|router|route|server|fastify|api|express)", obj, re.I):
                continue
            route_path = _ts_unquote(args[0])
            is_dyn = route_path is None
            mw_and_handler = args[1:]

        full_path = "<dynamic>" if is_dyn else _join_paths("", route_path or "/")
        method = "ANY" if prop == "all" else prop.upper()
        key = (line, method, full_path)
        if key in seen_calls:
            continue
        seen_calls.add(key)

        guards = []
        pub = []
        has_val = False
        fw = "fastify" if "fastify" in base_obj.lower() else "express"
        handler_name = "<handler>"
        if mw_and_handler:
            last = mw_and_handler[-1]
            if last.type == "identifier":
                handler_name = _node_text(last)
            elif last.type == "call_expression":
                _, _, ltail = _ts_callee(last)
                handler_name = ltail or "<handler>"
            for arg in mw_and_handler:
                if arg.type == "object":
                    txt_arg = _node_text(arg)
                    if "schema" in txt_arg:
                        has_val = True
                        fw = "fastify"
                    ag, ap = _ts_extract_guards_from_expr(arg)
                    guards.extend(ag)
                    pub.extend(ap)
                elif arg.type in {"arrow_function", "function_expression", "function"}:
                    bg, bv = _ts_body_guards_and_validation(arg)
                    guards.extend(bg)
                    has_val = has_val or bv
                else:
                    ag, ap = _ts_extract_guards_from_expr(arg)
                    guards.extend(ag)
                    pub.extend(ap)

        inherited = [
            g
            for hook_obj, hook_prefix, hook_line, hook_guards in mw_hooks
            if hook_obj == base_obj
            and hook_line <= line
            and (not hook_prefix or (not is_dyn and full_path.startswith(hook_prefix)))
            for g in hook_guards
        ]
        if _ts_has_public_comment(comments, line, line):
            pub.append("comment:public")
        routes.append(
            _RawRoute(
                method=method,
                path=full_path,
                file_path=rel_path,
                line=line,
                handler=handler_name,
                framework=fw,
                direct_guards=guards,
                inherited_guards=inherited,
                public_markers=pub,
                has_input_validation=has_val,
                is_dynamic=is_dyn,
            )
        )
    return routes


def _extract_js_ts_routes(rel_path: str, text: str, language: str) -> list[_RawRoute]:
    parser = _get_ts_parser(language)
    if parser is None:
        return []
    tree = parser.parse(text.encode("utf-8", errors="replace"))
    root = tree.root_node
    comments = _ts_collect_comments(root)

    next_routes = _extract_nextjs_routes(rel_path, root, comments)
    if next_routes:
        return next_routes
    return _extract_nestjs_routes(rel_path, root, comments) + _extract_express_fastify_routes(
        rel_path, root, comments
    )
