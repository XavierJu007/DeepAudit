"""Python stdlib AST extraction for entrypoints, guards, and sink safety."""

from __future__ import annotations

import ast
import re
from pathlib import PurePosixPath

from .models import (
    _PY_AUTH_DECORATORS,
    _PY_COERCION_FUNCS,
    _PY_ORM_METHODS,
    _PY_ROUTE_METHODS,
    _PY_SQL_METHODS,
    _PY_SUBPROCESS_FUNCS,
    _SHELL_BINARIES,
    AstGuardInfo,
    FileAstInfo,
    _CallSite,
    _classify_subprocess_argv,
    _dedupe_guards,
    _FunctionInfo,
    _is_allowlist_name,
    _is_auth_symbol,
    _is_path_guard_name,
    _tail_ident,
)


def _py_call_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _py_dotted_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _py_dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _py_is_const_expr(node: ast.expr, const_vars: set[str]) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.Name):
        return node.id in const_vars
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(_py_is_const_expr(elt, const_vars) for elt in node.elts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _py_is_const_expr(node.left, const_vars) and _py_is_const_expr(
            node.right, const_vars
        )
    return False


def _py_unwrap_sql_expr(node: ast.expr) -> ast.expr:
    if isinstance(node, ast.Call) and _py_call_name(node.func) == "text" and node.args:
        return node.args[0]
    return node


def _py_const_string_value(node: ast.expr, const_str_map: dict[str, str]) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return const_str_map.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _py_const_string_value(node.left, const_str_map)
        right = _py_const_string_value(node.right, const_str_map)
        if left is not None and right is not None:
            return left + right
    return None


def _py_is_shell_list_cmd(arg: ast.expr) -> bool:
    if not isinstance(arg, (ast.List, ast.Tuple)) or len(arg.elts) < 2:
        return False
    first, second = arg.elts[0], arg.elts[1]
    if (
        isinstance(first, ast.Constant)
        and isinstance(first.value, str)
        and isinstance(second, ast.Constant)
        and isinstance(second.value, str)
    ):
        return PurePosixPath(
            first.value
        ).name.lower() in _SHELL_BINARIES and second.value.lower() in {
            "-c",
            "/c",
        }
    return False


def _py_is_dynamic_sql(node: ast.expr, const_vars: set[str]) -> bool:
    unwrapped = _py_unwrap_sql_expr(node)
    if isinstance(unwrapped, ast.JoinedStr):
        return True
    if isinstance(unwrapped, ast.BinOp) and isinstance(unwrapped.op, (ast.Add, ast.Mod)):
        return not (
            _py_is_const_expr(unwrapped.left, const_vars)
            and _py_is_const_expr(unwrapped.right, const_vars)
        )
    if (
        isinstance(unwrapped, ast.Call)
        and isinstance(unwrapped.func, ast.Attribute)
        and unwrapped.func.attr == "format"
    ):
        return True
    return False


def _py_decorator_extract(
    dec: ast.expr,
    fn_name: str,
    rel_path: str,
) -> tuple[AstGuardInfo | None, AstGuardInfo | None]:
    call_target = dec.func if isinstance(dec, ast.Call) else dec
    dotted = _py_dotted_name(call_target)
    tail = _tail_ident(dotted)
    line = dec.lineno
    if tail in _PY_ROUTE_METHODS and isinstance(dec, ast.Call):
        route_path = ""
        if (
            dec.args
            and isinstance(dec.args[0], ast.Constant)
            and isinstance(dec.args[0].value, str)
        ):
            route_path = dec.args[0].value
        ep = AstGuardInfo(
            kind="entrypoint",
            symbol=fn_name,
            file_path=rel_path,
            line=line,
            detail=f"@{dotted}({route_path!r})" if route_path else f"@{dotted}(...)",
        )
        # Also inspect decorator kwargs like dependencies=[Depends(require_admin)].
        guard = None
        if isinstance(dec, ast.Call):
            for kw in dec.keywords:
                if kw.arg == "dependencies":
                    for sub in ast.walk(kw.value):
                        if (
                            isinstance(sub, ast.Call)
                            and _py_call_name(sub.func) == "Depends"
                            and sub.args
                        ):
                            dep_name = _py_dotted_name(sub.args[0]) or ast.unparse(sub.args[0])
                            if _is_auth_symbol(dep_name):
                                guard = AstGuardInfo(
                                    kind="upstream_auth_guard",
                                    symbol=_tail_ident(dep_name),
                                    file_path=rel_path,
                                    line=sub.lineno,
                                    detail=f"Depends({dep_name})",
                                )
                                break
        return ep, guard
    if tail in _PY_AUTH_DECORATORS or _is_auth_symbol(tail):
        return None, AstGuardInfo(
            kind="upstream_auth_guard",
            symbol=tail,
            file_path=rel_path,
            line=line,
            detail=f"@{dotted}",
        )
    return None, None


def _py_extract_depends_guards(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef, rel_path: str
) -> list[AstGuardInfo]:
    guards: list[AstGuardInfo] = []
    defaults = [d for d in (*fn_node.args.defaults, *fn_node.args.kw_defaults) if d is not None]
    for default in defaults:
        if (
            isinstance(default, ast.Call)
            and _py_call_name(default.func) == "Depends"
            and default.args
        ):
            dep = _py_dotted_name(default.args[0])
            if not dep:
                continue
            if _is_auth_symbol(dep):
                guards.append(
                    AstGuardInfo(
                        kind="upstream_auth_guard",
                        symbol=_tail_ident(dep),
                        file_path=rel_path,
                        line=default.lineno,
                        detail=f"Depends({dep})",
                    )
                )
    return guards


def _py_inspect_function(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
    rel_path: str,
    prefix: str = "",
) -> _FunctionInfo:
    fn_name = f"{prefix}{fn_node.name}" if prefix else fn_node.name
    params = [
        a.arg for a in (*fn_node.args.posonlyargs, *fn_node.args.args, *fn_node.args.kwonlyargs)
    ]
    param_set = set(params)
    info = _FunctionInfo(
        name=fn_node.name,
        file_path=rel_path,
        start_line=min(
            [fn_node.lineno, *(d.lineno for d in fn_node.decorator_list)],
        ),
        end_line=fn_node.end_lineno or fn_node.lineno,
        params=params,
    )

    for dec in fn_node.decorator_list:
        ep, guard = _py_decorator_extract(dec, fn_name, rel_path)
        if ep is not None:
            info.is_entrypoint = True
            info.entrypoints.append(ep)
        if guard is not None:
            info.guards.append(guard)
    info.guards.extend(_py_extract_depends_guards(fn_node, rel_path))

    # Track local constant variables and dynamic SQL variables in statement order.
    const_vars: set[str] = set()
    const_str_map: dict[str, str] = {}
    dynamic_sql_vars: set[str] = set()
    has_resolve = False

    def _discard_target(tgt: ast.AST) -> None:
        if isinstance(tgt, ast.Name):
            const_vars.discard(tgt.id)
            const_str_map.pop(tgt.id, None)
        elif isinstance(tgt, (ast.Tuple, ast.List)):
            for elt in tgt.elts:
                _discard_target(elt)

    def _apply_assign_value(targets: list[ast.expr], value: ast.expr) -> None:
        if _py_is_const_expr(value, const_vars):
            val = _py_const_string_value(value, const_str_map)
            for tgt in targets:
                if isinstance(tgt, ast.Name):
                    const_vars.add(tgt.id)
                    dynamic_sql_vars.discard(tgt.id)
                    if val is not None:
                        const_str_map[tgt.id] = val
                    else:
                        const_str_map.pop(tgt.id, None)
                else:
                    _discard_target(tgt)
        else:
            is_dyn = _py_is_dynamic_sql(value, const_vars)
            for tgt in targets:
                _discard_target(tgt)
                if is_dyn and isinstance(tgt, ast.Name):
                    dynamic_sql_vars.add(tgt.id)

    def _visit(node: ast.AST) -> None:
        nonlocal has_resolve
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            and node is not fn_node
        ):
            return
        if isinstance(node, ast.Assign):
            _apply_assign_value(node.targets, node.value)
        elif isinstance(node, ast.AnnAssign):
            if node.value is None:
                _discard_target(node.target)
            else:
                _apply_assign_value([node.target], node.value)
        elif isinstance(node, ast.AugAssign):
            if isinstance(node.target, ast.Name):
                tname = node.target.id
                if tname in const_vars and _py_is_const_expr(node.value, const_vars):
                    if isinstance(node.op, ast.Add) and tname in const_str_map:
                        rhs_val = _py_const_string_value(node.value, const_str_map)
                        if rhs_val is not None:
                            const_str_map[tname] = const_str_map[tname] + rhs_val
                        else:
                            const_str_map.pop(tname, None)
                    else:
                        const_str_map.pop(tname, None)
                else:
                    const_vars.discard(tname)
                    const_str_map.pop(tname, None)
                    if isinstance(node.op, (ast.Add, ast.Mod)) or _py_is_dynamic_sql(
                        node.value, const_vars
                    ):
                        dynamic_sql_vars.add(tname)
            else:
                _discard_target(node.target)
        elif isinstance(node, ast.If):
            test_src = ast.unparse(node.test) if hasattr(ast, "unparse") else ""
            low = test_src.lower()
            if re.search(
                r"\bnot\s+(?:current_user|user|is_admin|is_authenticated|has_role|authorized|allowed)\b",
                low,
            ) or re.search(r"\b(?:user|current_user)\.(?:is_admin|role|tenant_id)\b", low):
                info.guards.append(
                    AstGuardInfo(
                        kind="upstream_auth_guard",
                        symbol="if_auth_check",
                        file_path=rel_path,
                        line=node.lineno,
                        detail=f"if {test_src[:100]}",
                    )
                )
            if (
                "is_relative_to" in low
                or "commonpath" in low
                or (has_resolve and "startswith" in low)
            ):
                info.sink_defenses.append(
                    AstGuardInfo(
                        kind="path_containment",
                        symbol="path_guard",
                        file_path=rel_path,
                        line=node.lineno,
                        detail=f"if {test_src[:100]}",
                    )
                )
            is_literal_substr_in = (
                isinstance(node.test, ast.Compare)
                and isinstance(node.test.left, ast.Constant)
                and isinstance(node.test.left.value, str)
                and any(isinstance(op, (ast.In, ast.NotIn)) for op in node.test.ops)
            )
            if _is_allowlist_name(test_src) and not is_literal_substr_in:
                info.sink_defenses.append(
                    AstGuardInfo(
                        kind="ssrf_allowlist",
                        symbol="host_allowlist",
                        file_path=rel_path,
                        line=node.lineno,
                        detail=f"if {test_src[:100]}",
                    )
                )
        elif isinstance(node, ast.Call):
            dotted = _py_dotted_name(node.func)
            name = _py_call_name(node.func)
            if name in {"resolve", "realpath"}:
                has_resolve = True
            if name == "is_relative_to" or dotted.endswith("commonpath"):
                info.sink_defenses.append(
                    AstGuardInfo(
                        kind="path_containment",
                        symbol=name or dotted,
                        file_path=rel_path,
                        line=node.lineno,
                        detail=ast.unparse(node)[:120],
                    )
                )
            if _is_allowlist_name(name) or _is_allowlist_name(dotted):
                info.sink_defenses.append(
                    AstGuardInfo(
                        kind="ssrf_allowlist",
                        symbol=name or dotted,
                        file_path=rel_path,
                        line=node.lineno,
                        detail=ast.unparse(node)[:120],
                    )
                )
            if _is_path_guard_name(name) and name not in {"is_relative_to", "commonpath"}:
                info.sink_defenses.append(
                    AstGuardInfo(
                        kind="path_containment",
                        symbol=name,
                        file_path=rel_path,
                        line=node.lineno,
                        detail=ast.unparse(node)[:120],
                    )
                )
            if name in _PY_COERCION_FUNCS and node.args:
                info.sink_defenses.append(
                    AstGuardInfo(
                        kind="typed_coercion",
                        symbol=name,
                        file_path=rel_path,
                        line=node.lineno,
                        detail=ast.unparse(node)[:100],
                    )
                )
            # Parameterized SQL & dynamic SQL detection.
            if name in _PY_SQL_METHODS and node.args:
                raw_sql = node.args[0]
                sql_expr = _py_unwrap_sql_expr(raw_sql)
                sql_const = _py_const_string_value(sql_expr, const_str_map)
                is_dyn = _py_is_dynamic_sql(raw_sql, const_vars) or (
                    isinstance(sql_expr, ast.Name) and sql_expr.id in dynamic_sql_vars
                )
                has_params = len(node.args) >= 2 or any(
                    kw.arg in {"params", "parameters"} for kw in node.keywords
                )
                if is_dyn:
                    info.unsafe_sinks.append(
                        AstGuardInfo(
                            kind="unsafe_sql_sink",
                            symbol=dotted or name,
                            file_path=rel_path,
                            line=node.lineno,
                            detail=ast.unparse(node)[:120],
                        )
                    )
                elif sql_const is not None and not has_params:
                    info.sink_defenses.append(
                        AstGuardInfo(
                            kind="constant_only_input",
                            symbol=dotted or name,
                            file_path=rel_path,
                            line=node.lineno,
                            detail=f"constant SQL literal in {dotted or name}",
                        )
                    )
                    info.sink_defenses.append(
                        AstGuardInfo(
                            kind="parameterized_sql",
                            symbol=dotted or name,
                            file_path=rel_path,
                            line=node.lineno,
                            detail=f"constant SQL in {dotted or name}",
                        )
                    )
                elif sql_const is not None and has_params:
                    info.sink_defenses.append(
                        AstGuardInfo(
                            kind="parameterized_sql",
                            symbol=dotted or name,
                            file_path=rel_path,
                            line=node.lineno,
                            detail=ast.unparse(node)[:120],
                        )
                    )
                elif isinstance(sql_expr, ast.Name) and sql_expr.id in param_set and has_params:
                    info.sql_param_wrapper_lines[node.lineno] = (
                        dotted or name,
                        params.index(sql_expr.id),
                    )
            elif name in _PY_ORM_METHODS and isinstance(node.func, ast.Attribute):
                recv = _py_dotted_name(node.func.value).lower()
                if any(
                    tok in recv
                    for tok in ("query", "objects", "select", "stmt", "session", "model")
                ):
                    if not any(_py_is_dynamic_sql(a, const_vars) for a in node.args):
                        info.sink_defenses.append(
                            AstGuardInfo(
                                kind="parameterized_sql",
                                symbol=dotted or name,
                                file_path=rel_path,
                                line=node.lineno,
                                detail=f"ORM {dotted or name}(...)",
                            )
                        )
            # Subprocess safety.
            if name in _PY_SUBPROCESS_FUNCS and ("subprocess" in dotted or name == "Popen"):
                shell_true = any(
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and bool(kw.value.value)
                    for kw in node.keywords
                )
                shell_unknown = any(
                    kw.arg == "shell" and not isinstance(kw.value, ast.Constant)
                    for kw in node.keywords
                )
                if shell_true:
                    info.unsafe_sinks.append(
                        AstGuardInfo(
                            kind="unsafe_subprocess",
                            symbol=dotted or name,
                            file_path=rel_path,
                            line=node.lineno,
                            detail=ast.unparse(node)[:120],
                        )
                    )
                elif (
                    not shell_unknown
                    and node.args
                    and isinstance(node.args[0], (ast.List, ast.Tuple))
                ):
                    elts = node.args[0].elts
                    cmd_val = _py_const_string_value(elts[0], const_str_map) if elts else None
                    arg_vals = [_py_const_string_value(elt, const_str_map) for elt in elts[1:]]
                    verdict = _classify_subprocess_argv(cmd_val, arg_vals)
                    if verdict == "unsafe_subprocess":
                        info.unsafe_sinks.append(
                            AstGuardInfo(
                                kind="unsafe_subprocess",
                                symbol=dotted or name,
                                file_path=rel_path,
                                line=node.lineno,
                                detail=ast.unparse(node)[:120],
                            )
                        )
                    elif verdict == "safe_subprocess_list":
                        info.sink_defenses.append(
                            AstGuardInfo(
                                kind="safe_subprocess_list",
                                symbol=dotted or name,
                                file_path=rel_path,
                                line=node.lineno,
                                detail=f"{dotted or name}([...], shell=False)",
                            )
                        )
                        if all(_py_is_const_expr(elt, const_vars) for elt in elts):
                            info.sink_defenses.append(
                                AstGuardInfo(
                                    kind="constant_only_input",
                                    symbol=dotted or name,
                                    file_path=rel_path,
                                    line=node.lineno,
                                    detail=f"constant command args in {dotted or name}",
                                )
                            )
            if dotted in {"os.system", "os.popen"}:
                info.unsafe_sinks.append(
                    AstGuardInfo(
                        kind="unsafe_subprocess",
                        symbol=dotted,
                        file_path=rel_path,
                        line=node.lineno,
                        detail=ast.unparse(node)[:120],
                    )
                )
            if name and name not in _PY_COERCION_FUNCS and name not in {"Depends", "text"}:
                const_indices = tuple(
                    idx
                    for idx, arg in enumerate(node.args)
                    if _py_is_const_expr(_py_unwrap_sql_expr(arg), const_vars)
                )
                info.calls.append(
                    _CallSite(
                        name=name,
                        line=node.lineno,
                        const_arg_indices=const_indices,
                        has_multiple_args=len(node.args) >= 2,
                        arg_count=len(node.args),
                    )
                )
        for child in ast.iter_child_nodes(node):
            _visit(child)

    for stmt in fn_node.body:
        _visit(stmt)
    info.guards = _dedupe_guards(info.guards)
    info.sink_defenses = _dedupe_guards(info.sink_defenses)
    info.unsafe_sinks = _dedupe_guards(info.unsafe_sinks)
    return info


def _extract_python_ast_info(rel_path: str, text: str) -> FileAstInfo:
    info = FileAstInfo(rel_path=rel_path, language="python")
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return info

    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module:
            info.imports.append(("." * node.level) + node.module)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                info.imports.append(alias.name)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn = _py_inspect_function(node, rel_path)
            info.functions.append(fn)
            info.entrypoints.extend(fn.entrypoints)
            info.guards.extend(fn.guards)
        elif isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fn = _py_inspect_function(item, rel_path, prefix=f"{node.name}.")
                    info.functions.append(fn)
                    info.entrypoints.extend(fn.entrypoints)
                    info.guards.extend(fn.guards)
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            # Django path("route/", views.handler) / re_path(...)
            call = node.value
            if _py_call_name(call.func) in {"path", "re_path"} and len(call.args) >= 2:
                target = _tail_ident(_py_dotted_name(call.args[1]))
                if target:
                    ep = AstGuardInfo(
                        kind="entrypoint",
                        symbol=target,
                        file_path=rel_path,
                        line=call.lineno,
                        detail=ast.unparse(call)[:120],
                    )
                    info.entrypoints.append(ep)
        elif isinstance(node, ast.Assign):
            # Django urlpatterns = [path("...", view_fn)]
            for sub in ast.walk(node.value):
                if (
                    isinstance(sub, ast.Call)
                    and _py_call_name(sub.func) in {"path", "re_path"}
                    and len(sub.args) >= 2
                ):
                    target = _tail_ident(_py_dotted_name(sub.args[1]))
                    if target:
                        ep = AstGuardInfo(
                            kind="entrypoint",
                            symbol=target,
                            file_path=rel_path,
                            line=sub.lineno,
                            detail=ast.unparse(sub)[:120],
                        )
                        info.entrypoints.append(ep)
                        # Record callback registration on a synthetic module-level function.
                        info.functions.append(
                            _FunctionInfo(
                                name=f"<url:{sub.lineno}>",
                                file_path=rel_path,
                                start_line=sub.lineno,
                                end_line=sub.end_lineno or sub.lineno,
                                is_entrypoint=True,
                                entrypoints=[ep],
                                calls=[
                                    _CallSite(name=target, line=sub.lineno, is_callback_ref=True)
                                ],
                            )
                        )
    info.entrypoints = _dedupe_guards(info.entrypoints)
    info.guards = _dedupe_guards(info.guards)
    return info
