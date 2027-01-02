"""Python AST route extractor (FastAPI, Flask, Django/DRF)."""

from __future__ import annotations

import ast
import re
from pathlib import PurePosixPath

from .models_and_scoring import (
    _classify_guard_symbol,
    _has_public_comment,
    _is_public_symbol,
    _join_paths,
    _PyIncludeEdge,
    _PyRouterDef,
    _RawRoute,
)

_PY_ROUTE_METHODS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "route", "api_route"}
)
_PY_PRIMITIVE_TYPES = frozenset(
    {
        "str",
        "int",
        "float",
        "bool",
        "bytes",
        "Any",
        "object",
        "None",
        "Request",
        "Response",
        "BackgroundTasks",
        "AsyncSession",
        "Session",
        "User",
        "dict",
        "list",
        "set",
        "tuple",
    }
)
_PY_VALIDATION_RE = re.compile(
    r"validate|Serializer|is_valid|model_validate|schema\.load|pydantic|marshmallow|cerberus|jsonschema",
    re.I,
)


def _py_dotted(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _py_dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _py_str(node: ast.expr | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _py_str_list(node: ast.expr | None) -> list[str]:
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        vals = [_py_str(e) for e in node.elts]
        return [v.upper() for v in vals if v]
    return []


def _py_extract_dep_guards(expr: ast.expr) -> tuple[list[str], list[str]]:
    guards: list[str] = []
    public_markers: list[str] = []
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Call):
            fn = _py_dotted(sub.func).split(".")[-1]
            if fn in {"Depends", "Security"} and sub.args:
                dep_arg = sub.args[0].func if isinstance(sub.args[0], ast.Call) else sub.args[0]
                target = _py_dotted(dep_arg)
                if not target:
                    continue
                if _is_public_symbol(target):
                    public_markers.append(f"{fn}({target})")
                    continue
                has_scopes = fn == "Security" and any(
                    kw.arg == "scopes"
                    and isinstance(kw.value, (ast.List, ast.Tuple))
                    and len(kw.value.elts) > 0
                    for kw in sub.keywords
                )
                if has_scopes:
                    guards.append(f"Security({target},scopes)")
                elif _classify_guard_symbol(target):
                    guards.append(target)
    return guards, public_markers


def _py_kwarg(call: ast.Call, name: str) -> ast.expr | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _py_has_fastapi_validation(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for arg in (*fn_node.args.posonlyargs, *fn_node.args.args, *fn_node.args.kwonlyargs):
        ann = arg.annotation
        if ann is None:
            continue
        ann_str = ast.unparse(ann) if hasattr(ast, "unparse") else ""
        if any(tok in ann_str for tok in ("Body(", "Query(", "Path(", "Form(", "Field(")):
            return True
        base_name = ""
        if isinstance(ann, ast.Name):
            base_name = ann.id
        elif isinstance(ann, ast.Subscript) and isinstance(ann.value, ast.Name):
            if ann.value.id == "Annotated" and isinstance(ann.slice, ast.Tuple) and ann.slice.elts:
                first = ann.slice.elts[0]
                base_name = first.id if isinstance(first, ast.Name) else ""
                if any(tok in ann_str for tok in ("Body(", "Query(", "Path(", "Form(", "Field(")):
                    return True
        if base_name and base_name not in _PY_PRIMITIVE_TYPES and base_name[0].isupper():
            return True
    for default in (*fn_node.args.defaults, *fn_node.args.kw_defaults):
        if isinstance(default, ast.Call):
            cname = _py_dotted(default.func).split(".")[-1]
            if cname in {"Body", "Query", "Path", "Form", "Field"}:
                return True
    return False


def _py_body_guards_and_validation(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> tuple[list[str], bool]:
    guards: list[str] = []
    has_validation = False
    stack: list[ast.AST] = list(fn_node.body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(node, ast.Call):
            dotted = _py_dotted(node.func)
            if _classify_guard_symbol(dotted):
                guards.append(dotted)
            if _PY_VALIDATION_RE.search(dotted):
                has_validation = True
        elif isinstance(node, ast.If):
            test_text = ast.unparse(node.test) if hasattr(ast, "unparse") else ""
            if re.search(
                r"\b(?:not\s+)?(?:current_user|user)\.(?:is_admin|is_superuser|role|roles|permissions|tenant_id)\b",
                test_text,
            ):
                guards.append(f"if:{test_text[:48]}")
            elif re.search(r"\bnot\s+(?:current_user|is_authenticated)\b", test_text):
                guards.append("if_not_current_user")
        stack.extend(ast.iter_child_nodes(node))
    return guards, has_validation


def _py_router_prefix_and_guards(call: ast.Call) -> tuple[str, list[str], str]:
    callee = _py_dotted(call.func).split(".")[-1]
    prefix = ""
    guards: list[str] = []
    if callee in {"APIRouter", "FastAPI"}:
        p = _py_kwarg(call, "prefix")
        prefix = _py_str(p) or ""
        deps = _py_kwarg(call, "dependencies")
        if deps is not None:
            g, _ = _py_extract_dep_guards(deps)
            guards.extend(g)
        return prefix, guards, "fastapi"
    if callee == "Blueprint":
        p = _py_kwarg(call, "url_prefix")
        prefix = _py_str(p) or ""
        return prefix, guards, "flask"
    return "", [], ""


def _py_resolve_module_file(
    importer_file: str, module: str, level: int, py_files: set[str]
) -> str | None:
    importer_dir = PurePosixPath(importer_file).parent
    if level > 0:
        base = importer_dir
        for _ in range(level - 1):
            base = base.parent
        rel_mod = module.replace(".", "/") if module else ""
        candidates = [
            (base / rel_mod).as_posix() + ".py" if rel_mod else (base / "__init__.py").as_posix(),
            (base / rel_mod / "__init__.py").as_posix() if rel_mod else "",
        ]
        for cand in candidates:
            norm = cand.lstrip("./")
            if norm in py_files:
                return norm
        return None
    if not module:
        return None
    mod_path = module.replace(".", "/")
    suffixes = (f"{mod_path}.py", f"{mod_path}/__init__.py")
    matches = [
        f
        for f in py_files
        if f == suffixes[0]
        or f.endswith("/" + suffixes[0])
        or f == suffixes[1]
        or f.endswith("/" + suffixes[1])
    ]
    if len(matches) == 1:
        return matches[0]
    return None


def _extract_python_routes(
    rel_path: str,
    text: str,
    py_files: set[str],
) -> tuple[list[_RawRoute], dict[tuple[str, str], _PyRouterDef], list[_PyIncludeEdge]]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return [], {}, []

    lines = text.splitlines()
    routers: dict[str, _PyRouterDef] = {}
    router_fw: dict[str, str] = {}
    router_before_guards: dict[str, list[str]] = {}
    imports: dict[str, tuple[str, str]] = {}  # alias -> (target_file, exported_name)
    includes: list[_PyIncludeEdge] = []
    routes: list[_RawRoute] = []
    local_fn_guards: dict[str, tuple[list[str], list[str], bool]] = {}

    # Pass 1: imports, router/blueprint declarations, before_request hooks, local fn guards
    for node in tree.body:
        if isinstance(node, ast.ImportFrom):
            base_target = _py_resolve_module_file(rel_path, node.module or "", node.level, py_files)
            for alias in node.names:
                sub_mod = f"{node.module}.{alias.name}" if node.module else alias.name
                sub_target = _py_resolve_module_file(rel_path, sub_mod, node.level, py_files)
                if sub_target:
                    imports[alias.asname or alias.name] = (sub_target, alias.name)
                elif base_target:
                    imports[alias.asname or alias.name] = (base_target, alias.name)
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            prefix, rguards, fw = _py_router_prefix_and_guards(node.value)
            if fw:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        routers[tgt.id] = _PyRouterDef(
                            var_name=tgt.id, prefix=prefix, guards=list(rguards)
                        )
                        router_fw[tgt.id] = fw
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            call = node.value
            if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
                owner = call.func.value.id
                attr = call.func.attr
                if attr == "before_request" and call.args:
                    arg_name = _py_dotted(call.args[0])
                    if _classify_guard_symbol(arg_name):
                        router_before_guards.setdefault(owner, []).append(arg_name)
                elif attr == "include_router" and call.args:
                    first = call.args[0]
                    target_info: tuple[str, str] | None = None
                    if isinstance(first, ast.Attribute) and isinstance(first.value, ast.Name):
                        mod = imports.get(first.value.id)
                        if mod:
                            target_info = (mod[0], first.attr)
                    elif isinstance(first, ast.Name):
                        mod = imports.get(first.id)
                        if mod:
                            target_info = (mod[0], mod[1])
                        elif first.id in routers:
                            target_info = (rel_path, first.id)
                    if target_info:
                        p = _py_str(_py_kwarg(call, "prefix")) or ""
                        inc_guards: list[str] = []
                        deps = _py_kwarg(call, "dependencies")
                        if deps is not None:
                            inc_guards, _ = _py_extract_dep_guards(deps)
                        includes.append(
                            _PyIncludeEdge(
                                importer_file=rel_path,
                                parent_var=owner,
                                target_file=target_info[0],
                                target_var=target_info[1],
                                prefix=p,
                                guards=inc_guards,
                            )
                        )
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                    if isinstance(dec.func.value, ast.Name) and dec.func.attr == "before_request":
                        bg, _ = _py_body_guards_and_validation(node)
                        if bg:
                            router_before_guards.setdefault(dec.func.value.id, []).extend(bg)
            dguards: list[str] = []
            dpub: list[str] = []
            for dec in node.decorator_list:
                name = _py_dotted(dec.func if isinstance(dec, ast.Call) else dec)
                if _is_public_symbol(name):
                    dpub.append(f"@{name.split('.')[-1]}")
                elif _classify_guard_symbol(name):
                    dguards.append(name.split(".")[-1])
            bguards, bval = _py_body_guards_and_validation(node)
            local_fn_guards[node.name] = (dguards + bguards, dpub, bval)

    # Pass 2: decorated functions, DRF classes, imperative add_url_rule / add_api_route, Django urlpatterns
    def _process_function(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        fn_guards: list[str] = []
        fn_pub: list[str] = []
        route_decs: list[tuple[ast.Call, str, str]] = []

        for dec in fn_node.decorator_list:
            target = dec.func if isinstance(dec, ast.Call) else dec
            dotted = _py_dotted(target)
            tail = dotted.split(".")[-1]
            if _is_public_symbol(tail):
                fn_pub.append(f"@{tail}")
                continue
            if tail in _PY_ROUTE_METHODS and isinstance(dec, ast.Call):
                owner = _py_dotted(dec.func.value) if isinstance(dec.func, ast.Attribute) else ""
                route_decs.append((dec, owner, tail))
                continue
            if _classify_guard_symbol(dotted):
                fn_guards.append(dotted.split(".")[-1])

        if not route_decs:
            return

        # FastAPI Depends / Security from signature
        for default in (*fn_node.args.defaults, *fn_node.args.kw_defaults):
            if default is not None:
                dg, dp = _py_extract_dep_guards(default)
                fn_guards.extend(dg)
                fn_pub.extend(dp)
        for arg in (*fn_node.args.posonlyargs, *fn_node.args.args, *fn_node.args.kwonlyargs):
            if arg.annotation is not None:
                ag, ap = _py_extract_dep_guards(arg.annotation)
                fn_guards.extend(ag)
                fn_pub.extend(ap)

        body_guards, body_val = _py_body_guards_and_validation(fn_node)
        fn_guards.extend(body_guards)
        has_val = body_val or _py_has_fastapi_validation(fn_node)

        for dec, owner, method_attr in route_decs:
            raw_sub = _py_str(dec.args[0]) if dec.args else ""
            is_dyn = bool(dec.args) and raw_sub is None
            subpath = "<dynamic>" if is_dyn else (raw_sub or "/")
            methods_kw = _py_kwarg(dec, "methods")
            if method_attr in {"route", "api_route"}:
                methods = _py_str_list(methods_kw) or ["GET"]
            else:
                methods = [method_attr.upper()]

            dec_guards: list[str] = []
            dec_pub: list[str] = []
            deps = _py_kwarg(dec, "dependencies")
            if deps is not None:
                dg, dp = _py_extract_dep_guards(deps)
                dec_guards.extend(dg)
                dec_pub.extend(dp)

            rdef = routers.get(owner)
            inherited = list(rdef.guards if rdef else []) + list(
                router_before_guards.get(owner, [])
            )
            fw = router_fw.get(owner) or ("flask" if method_attr == "route" else "fastapi")
            full_path = "<dynamic>" if is_dyn else _join_paths(rdef.prefix if rdef else "", subpath)

            if _has_public_comment(lines, dec.lineno, fn_node.lineno):
                dec_pub.append("comment:public")

            for method in methods:
                routes.append(
                    _RawRoute(
                        method=method,
                        path=full_path,
                        file_path=rel_path,
                        line=dec.lineno,
                        handler=fn_node.name,
                        framework=fw,
                        direct_guards=fn_guards + dec_guards,
                        inherited_guards=inherited,
                        public_markers=fn_pub + dec_pub,
                        has_input_validation=has_val,
                        is_dynamic=is_dyn,
                        router_var=owner,
                        raw_subpath=subpath,
                    )
                )

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _process_function(node)
        elif isinstance(node, ast.ClassDef):
            base_names = {_py_dotted(b).split(".")[-1] for b in node.bases}
            is_drf = any(
                b
                in {
                    "APIView",
                    "GenericAPIView",
                    "ViewSet",
                    "ModelViewSet",
                    "ReadOnlyModelViewSet",
                    "View",
                }
                for b in base_names
            )
            if is_drf:
                cls_guards: list[str] = []
                cls_pub: list[str] = []
                for stmt in node.body:
                    if isinstance(stmt, ast.Assign):
                        for tgt in stmt.targets:
                            if isinstance(tgt, ast.Name) and tgt.id == "permission_classes":
                                if isinstance(stmt.value, (ast.List, ast.Tuple)):
                                    for elt in stmt.value.elts:
                                        ename = _py_dotted(elt).split(".")[-1]
                                        if _is_public_symbol(ename):
                                            cls_pub.append(ename)
                                        elif _classify_guard_symbol(ename) or ename.endswith(
                                            "Permission"
                                        ):
                                            cls_guards.append(ename)
                for stmt in node.body:
                    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        if stmt.name in {
                            "get",
                            "post",
                            "put",
                            "patch",
                            "delete",
                            "head",
                            "options",
                        }:
                            bg, bval = _py_body_guards_and_validation(stmt)
                            pub = list(cls_pub)
                            if _has_public_comment(lines, stmt.lineno, stmt.lineno):
                                pub.append("comment:public")
                            routes.append(
                                _RawRoute(
                                    method=stmt.name.upper(),
                                    path=f"/{node.name.lower()}",
                                    file_path=rel_path,
                                    line=stmt.lineno,
                                    handler=f"{node.name}.{stmt.name}",
                                    framework="django",
                                    direct_guards=bg,
                                    inherited_guards=cls_guards,
                                    public_markers=pub,
                                    has_input_validation=bval,
                                )
                            )
        elif isinstance(node, ast.Assign):
            is_urlpatterns = any(
                isinstance(t, ast.Name) and t.id == "urlpatterns" for t in node.targets
            )
            if is_urlpatterns and isinstance(node.value, (ast.List, ast.Tuple)):
                for elt in node.value.elts:
                    if not isinstance(elt, ast.Call):
                        continue
                    cname = _py_dotted(elt.func).split(".")[-1]
                    if cname not in {"path", "re_path", "url"} or len(elt.args) < 2:
                        continue
                    if (
                        isinstance(elt.args[1], ast.Call)
                        and _py_dotted(elt.args[1].func).split(".")[-1] == "include"
                    ):
                        continue
                    raw_p = _py_str(elt.args[0])
                    is_dyn = raw_p is None
                    p = (
                        "<dynamic>"
                        if raw_p is None
                        else _join_paths("", raw_p.lstrip("^").rstrip("$"))
                    )
                    handler_name = _py_dotted(elt.args[1]) or "<handler>"
                    local_info = local_fn_guards.get(handler_name.split(".")[-1])
                    dguards, dpub, dval = local_info if local_info else ([], [], False)
                    pub = list(dpub)
                    if _has_public_comment(lines, elt.lineno, elt.lineno):
                        pub.append("comment:public")
                    routes.append(
                        _RawRoute(
                            method="ANY",
                            path=p,
                            file_path=rel_path,
                            line=elt.lineno,
                            handler=handler_name,
                            framework="django",
                            direct_guards=dguards,
                            public_markers=pub,
                            has_input_validation=dval,
                            is_dynamic=is_dyn,
                        )
                    )
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            call = node.value
            if isinstance(call.func, ast.Attribute) and call.func.attr in {
                "add_url_rule",
                "add_api_route",
            }:
                owner = _py_dotted(call.func.value)
                raw_p = _py_str(call.args[0]) if call.args else None
                is_dyn = raw_p is None
                rdef = routers.get(owner)
                full_p = (
                    "<dynamic>"
                    if raw_p is None
                    else _join_paths(rdef.prefix if rdef else "", raw_p)
                )
                methods = _py_str_list(_py_kwarg(call, "methods")) or ["GET"]
                handler = _py_dotted(call.args[1]) if len(call.args) > 1 else "<handler>"
                inherited = list(rdef.guards if rdef else []) + list(
                    router_before_guards.get(owner, [])
                )
                fw = "flask" if call.func.attr == "add_url_rule" else "fastapi"
                local_info = local_fn_guards.get(handler.split(".")[-1])
                dguards, dpub, dval = local_info if local_info else ([], [], False)
                deps = _py_kwarg(call, "dependencies")
                if deps is not None:
                    dg, dp = _py_extract_dep_guards(deps)
                    dguards = dguards + dg
                    dpub = dpub + dp
                if _has_public_comment(lines, call.lineno, call.lineno):
                    dpub = dpub + ["comment:public"]
                for m in methods:
                    routes.append(
                        _RawRoute(
                            method=m,
                            path=full_p,
                            file_path=rel_path,
                            line=call.lineno,
                            handler=handler,
                            framework=fw,
                            direct_guards=dguards,
                            inherited_guards=inherited,
                            public_markers=dpub,
                            has_input_validation=dval,
                            is_dynamic=is_dyn,
                            router_var=owner,
                            raw_subpath=raw_p or "",
                        )
                    )

    keyed_routers = {(rel_path, name): rdef for name, rdef in routers.items()}
    return routes, keyed_routers, includes


def _apply_py_include_edges(
    routes: list[_RawRoute],
    routers: dict[tuple[str, str], _PyRouterDef],
    edges: list[_PyIncludeEdge],
) -> None:
    if not edges:
        return
    # Propagate prefix and dependencies up to 3 hops (e.g. app -> api_router -> feature_router).
    edge_by_target: dict[tuple[str, str], _PyIncludeEdge] = {}
    for edge in edges:
        edge_by_target.setdefault((edge.target_file, edge.target_var), edge)

    def _resolve_chain(file_path: str, var_name: str) -> tuple[str, list[str]]:
        prefix_parts: list[str] = []
        guards: list[str] = []
        cur = (file_path, var_name)
        seen: set[tuple[str, str]] = set()
        for _ in range(4):
            if cur in seen:
                break
            seen.add(cur)
            edge = edge_by_target.get(cur)
            if edge is None:
                break
            if edge.prefix:
                prefix_parts.append(edge.prefix)
            if edge.guards:
                guards.extend(edge.guards)
            parent_def = routers.get((edge.importer_file, edge.parent_var))
            if parent_def:
                if parent_def.prefix:
                    prefix_parts.append(parent_def.prefix)
                if parent_def.guards:
                    guards.extend(parent_def.guards)
            cur = (edge.importer_file, edge.parent_var)
        prefix_parts.reverse()
        full_prefix = ""
        for part in prefix_parts:
            full_prefix = _join_paths(full_prefix, part)
        return ("" if full_prefix == "/" else full_prefix), guards

    for r in routes:
        if not r.router_var or r.framework != "fastapi":
            continue
        inc_prefix, inc_guards = _resolve_chain(r.file_path, r.router_var)
        if inc_prefix and not r.is_dynamic:
            r.path = _join_paths(inc_prefix, r.path)
        if inc_guards:
            r.inherited_guards.extend(inc_guards)
