"""Python AST performance bottleneck analyzer."""

from __future__ import annotations

import ast
import re
from typing import Any

from app.services.audit_engine.ast_context import _py_call_name, _py_dotted_name

from .constants import (
    _EVICTION_RE,
    _FAST_NAME_RE,
    _HANDLER_NAME_RE,
    _HTTP_METHODS,
    _LOCK_NAME_RE,
    _PY_BULK_METHODS,
    _PY_CLEANUP_RE_FMT,
    _PY_DB_RECEIVER_RE,
    _PY_DJANGO_QUERY_METHODS,
    _PY_FILE_PATH_METHODS,
    _PY_HTTP_LIBS,
    _PY_MUTATION_METHODS,
    _PY_ROUTE_DECORATORS,
    _PY_SQL_KEYWORDS_RE,
    _PY_SUBPROCESS_FUNCS,
    _STRING_NAME_RE,
)
from .findings import (
    _blocking_async_finding,
    _io_in_loop_finding,
    _io_under_lock_finding,
    _loop_string_concat_finding,
    _n_plus_one_finding,
    _quadratic_lookup_finding,
    _redos_finding,
    _regex_in_loop_finding,
    _unbounded_cache_finding,
    _unbounded_query_finding,
)
from .patterns_and_files import _has_redos_pattern, _is_unbounded_sql_literal, _receiver_of


def _py_is_string_expr(node: ast.expr | None, str_vars: set[str]) -> bool:
    if node is None:
        return False
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return True
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.Call) and _py_call_name(node.func) == "str":
        return True
    if isinstance(node, ast.Name) and node.id in str_vars:
        return True
    return False


def _py_is_fast_collection_expr(node: ast.expr | None) -> bool:
    if node is None:
        return False
    if isinstance(node, (ast.Set, ast.Dict, ast.SetComp, ast.DictComp)):
        return True
    if isinstance(node, ast.Call) and _py_call_name(node.func) in {
        "set",
        "frozenset",
        "dict",
        "defaultdict",
        "Counter",
        "OrderedDict",
    }:
        return True
    return False


def _py_is_seq_expr(node: ast.expr | None) -> bool:
    if node is None:
        return False
    if isinstance(node, (ast.List, ast.Tuple, ast.ListComp)):
        return True
    if isinstance(node, ast.Call) and _py_call_name(node.func) in {"list", "tuple"}:
        return True
    return False


def _py_annotation_kind(ann: ast.expr | None) -> str | None:
    if ann is None:
        return None
    head = ann.value if isinstance(ann, ast.Subscript) else ann
    name = _tail_name(head)
    if name == "str":
        return "str"
    if name in {"set", "frozenset", "dict", "Set", "FrozenSet", "Dict", "Mapping", "MutableMapping"}:
        return "fast"
    if name in {"list", "tuple", "List", "Tuple", "Sequence", "MutableSequence"}:
        return "seq"
    return None


def _tail_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _py_is_lock_expr(node: ast.expr) -> bool:
    target = node.func if isinstance(node, ast.Call) else node
    dotted = _py_dotted_name(target)
    return bool(_LOCK_NAME_RE.search(dotted))


def _py_has_chain_call(node: ast.Call, method_names: frozenset[str]) -> bool:
    cur: ast.expr = node.func
    while isinstance(cur, ast.Attribute):
        inner = cur.value
        if isinstance(inner, ast.Call):
            if _py_call_name(inner.func) in method_names:
                return True
            cur = inner.func
        else:
            break
    return False


def _py_is_db_call(node: ast.Call, alias_map: dict[str, str]) -> bool:
    dotted = _py_resolve_dotted(node.func, alias_map)
    name = _py_call_name(node.func)
    if name in _PY_BULK_METHODS:
        return False
    recv = _receiver_of(dotted)
    if name == "execute" and (
        _PY_DB_RECEIVER_RE.search(recv)
        or (
            node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
            and _PY_SQL_KEYWORDS_RE.search(node.args[0].value)
        )
    ):
        return True
    if name == "query" and _PY_DB_RECEIVER_RE.search(recv):
        return True
    if name in {"scalars", "scalar", "raw"} and _PY_DB_RECEIVER_RE.search(recv):
        return True
    if name in _PY_DJANGO_QUERY_METHODS and (recv == "objects" or recv.endswith(".objects")):
        return True
    if name == "get" and _PY_DB_RECEIVER_RE.search(recv):
        return True
    return False


def _py_resolve_dotted(expr: ast.expr, alias_map: dict[str, str]) -> str:
    dotted = _py_dotted_name(expr)
    if not dotted:
        return ""
    head, *rest = dotted.split(".")
    resolved = alias_map.get(head, head)
    return ".".join([resolved, *rest]) if rest else resolved


def _py_classify_io_call(node: ast.Call, alias_map: dict[str, str]) -> tuple[str | None, str]:
    dotted = _py_resolve_dotted(node.func, alias_map)
    name = _py_call_name(node.func)
    recv = _receiver_of(dotted)
    head = dotted.split(".", 1)[0]
    if head in _PY_HTTP_LIBS and name in _HTTP_METHODS:
        return "network", dotted
    if dotted.startswith("urllib.request.") and name in {"urlopen", "urlretrieve"}:
        return "network", dotted
    if head == "subprocess" and name in _PY_SUBPROCESS_FUNCS:
        return "subprocess", dotted
    if dotted in {"os.system", "os.popen"}:
        return "subprocess", dotted
    if dotted in {"open", "io.open", "builtins.open"}:
        return "file", dotted
    if name in _PY_FILE_PATH_METHODS and recv:
        return "file", dotted
    return None, dotted or name


def _py_is_blocking_in_async(node: ast.Call, alias_map: dict[str, str]) -> str | None:
    dotted = _py_resolve_dotted(node.func, alias_map)
    name = _py_call_name(node.func)
    head = dotted.split(".", 1)[0]
    if dotted == "time.sleep":
        return dotted
    if head in _PY_HTTP_LIBS and name in _HTTP_METHODS:
        return dotted
    if dotted.startswith("urllib.request.") and name in {"urlopen", "urlretrieve"}:
        return dotted
    if head == "subprocess" and name in _PY_SUBPROCESS_FUNCS:
        return dotted
    if dotted in {"open", "io.open", "builtins.open"}:
        return dotted
    return None


def _py_is_blocking_under_lock(node: ast.Call, alias_map: dict[str, str]) -> str | None:
    dotted = _py_resolve_dotted(node.func, alias_map)
    if dotted in {"time.sleep", "asyncio.sleep"}:
        return dotted
    io_kind, label = _py_classify_io_call(node, alias_map)
    if io_kind is not None:
        return label
    if _py_is_db_call(node, alias_map):
        return dotted or _py_call_name(node.func)
    return None


def _py_is_route_or_handler(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in fn.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if _py_call_name(target) in _PY_ROUTE_DECORATORS:
            return True
    return bool(_HANDLER_NAME_RE.search(fn.name))


def _analyze_python(rel_path: str, source: str) -> list[dict[str, Any]]:
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return []

    findings: list[dict[str, Any]] = []
    alias_map: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                asname = alias.asname or alias.name.split(".", 1)[0]
                alias_map[asname] = alias.name if alias.asname else asname
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                asname = alias.asname or alias.name
                alias_map[asname] = f"{node.module}.{alias.name}"

    # Track module-level mutable collections for unbounded_cache rule.
    module_collections: dict[str, int] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            name = stmt.targets[0].id
            val = stmt.value
            is_mutable = isinstance(val, (ast.Dict, ast.List, ast.Set)) or (
                isinstance(val, ast.Call) and _py_call_name(val.func) in {"dict", "list", "set", "defaultdict"}
            )
            if is_mutable:
                module_collections[name] = stmt.lineno
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            val = stmt.value
            is_mutable = isinstance(val, (ast.Dict, ast.List, ast.Set)) or (
                isinstance(val, ast.Call) and _py_call_name(val.func) in {"dict", "list", "set", "defaultdict"}
            )
            if is_mutable:
                module_collections[stmt.target.id] = stmt.lineno

    has_global_eviction_by_var: dict[str, bool] = {}
    for var in module_collections:
        pat = re.compile(_PY_CLEANUP_RE_FMT.format(n=re.escape(var)))
        has_global_eviction_by_var[var] = bool(pat.search(source)) or bool(_EVICTION_RE.search(source))

    # Build parent map so we can suppress chained receiver calls and sliced queries.
    parent_map: dict[ast.AST, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parent_map[child] = parent

    reported_cache_vars: set[str] = set()

    def _is_db_chain_outer_call(call_node: ast.Call) -> bool:
        parent = parent_map.get(call_node)
        if isinstance(parent, ast.Attribute):
            grand = parent_map.get(parent)
            if isinstance(grand, ast.Call) and grand.func is parent and _py_is_db_call(grand, alias_map):
                return True
        return False

    def _walk(
        node: ast.AST,
        *,
        fn_name: str | None,
        is_async: bool,
        is_handler: bool,
        loop_depth: int,
        lock_name: str | None,
        str_vars: set[str],
        fast_vars: set[str],
        seq_vars: set[str],
    ) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            local_str: set[str] = set()
            local_fast: set[str] = set()
            local_seq: set[str] = set()
            for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
                kind = _py_annotation_kind(arg.annotation)
                if kind == "str":
                    local_str.add(arg.arg)
                elif kind == "fast":
                    local_fast.add(arg.arg)
                elif kind == "seq":
                    local_seq.add(arg.arg)
            fn_async = isinstance(node, ast.AsyncFunctionDef)
            fn_handler = _py_is_route_or_handler(node)
            active_lock: str | None = None
            for stmt in node.body:
                active_lock = _visit_stmt_with_acquire(
                    stmt,
                    active_lock,
                    fn_name=node.name,
                    is_async=fn_async,
                    is_handler=fn_handler,
                    loop_depth=0,
                    str_vars=local_str,
                    fast_vars=local_fast,
                    seq_vars=local_seq,
                )
            return

        if isinstance(node, ast.ClassDef):
            for stmt in node.body:
                _walk(
                    stmt,
                    fn_name=fn_name,
                    is_async=False,
                    is_handler=False,
                    loop_depth=0,
                    lock_name=None,
                    str_vars=str_vars,
                    fast_vars=fast_vars,
                    seq_vars=seq_vars,
                )
            return

        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    if _py_is_string_expr(node.value, str_vars):
                        str_vars.add(tgt.id)
                    if _py_is_fast_collection_expr(node.value):
                        fast_vars.add(tgt.id)
                        seq_vars.discard(tgt.id)
                    elif _py_is_seq_expr(node.value):
                        seq_vars.add(tgt.id)
                        fast_vars.discard(tgt.id)
                elif (
                    is_handler
                    and isinstance(tgt, ast.Subscript)
                    and isinstance(tgt.value, ast.Name)
                    and tgt.value.id in module_collections
                ):
                    cname = tgt.value.id
                    if cname not in reported_cache_vars and not has_global_eviction_by_var.get(cname):
                        reported_cache_vars.add(cname)
                        findings.append(
                            _unbounded_cache_finding(
                                rel_path, node.lineno, node.end_lineno or node.lineno, fn_name, cname
                            )
                        )

        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            kind = _py_annotation_kind(node.annotation)
            if kind == "str" or _py_is_string_expr(node.value, str_vars):
                str_vars.add(node.target.id)
            if kind == "fast" or _py_is_fast_collection_expr(node.value):
                fast_vars.add(node.target.id)
            elif kind == "seq" or _py_is_seq_expr(node.value):
                seq_vars.add(node.target.id)

        elif isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Add) and loop_depth >= 1:
            if isinstance(node.target, ast.Name) and (
                node.target.id in str_vars or _py_is_string_expr(node.value, str_vars)
            ):
                if not (isinstance(node.value, ast.Constant) and isinstance(node.value.value, (int, float))):
                    findings.append(
                        _loop_string_concat_finding(
                            rel_path, node.lineno, node.end_lineno or node.lineno, fn_name, node.target.id
                        )
                    )

        elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            next_depth = loop_depth + 1
            for child in ast.iter_child_nodes(node):
                _walk(
                    child,
                    fn_name=fn_name,
                    is_async=is_async,
                    is_handler=is_handler,
                    loop_depth=next_depth if child is not getattr(node, "iter", None) else loop_depth,
                    lock_name=lock_name,
                    str_vars=str_vars,
                    fast_vars=fast_vars,
                    seq_vars=seq_vars,
                )
            return

        elif isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            next_depth = loop_depth + 1
            for child in ast.iter_child_nodes(node):
                _walk(
                    child,
                    fn_name=fn_name,
                    is_async=is_async,
                    is_handler=is_handler,
                    loop_depth=next_depth,
                    lock_name=lock_name,
                    str_vars=str_vars,
                    fast_vars=fast_vars,
                    seq_vars=seq_vars,
                )
            return

        elif isinstance(node, (ast.With, ast.AsyncWith)):
            acquired_lock = lock_name
            for item in node.items:
                if _py_is_lock_expr(item.context_expr):
                    acquired_lock = _py_dotted_name(
                        item.context_expr.func if isinstance(item.context_expr, ast.Call) else item.context_expr
                    ) or "lock"
                _walk(
                    item.context_expr,
                    fn_name=fn_name,
                    is_async=is_async,
                    is_handler=is_handler,
                    loop_depth=loop_depth,
                    lock_name=lock_name,
                    str_vars=str_vars,
                    fast_vars=fast_vars,
                    seq_vars=seq_vars,
                )
            active_lock = acquired_lock
            for stmt in node.body:
                active_lock = _visit_stmt_with_acquire(
                    stmt,
                    active_lock,
                    fn_name=fn_name,
                    is_async=is_async,
                    is_handler=is_handler,
                    loop_depth=loop_depth,
                    str_vars=str_vars,
                    fast_vars=fast_vars,
                    seq_vars=seq_vars,
                )
            return

        elif isinstance(node, ast.Compare) and loop_depth >= 1:
            if any(isinstance(op, (ast.In, ast.NotIn)) for op in node.ops):
                rhs = node.comparators[0]
                is_quad = False
                detail = ""
                if isinstance(rhs, (ast.Set, ast.Dict)):
                    is_quad = False
                elif isinstance(rhs, (ast.List, ast.Tuple)) and len(rhs.elts) > 5:
                    is_quad = True
                    detail = "x in literal sequence"
                elif isinstance(rhs, ast.Name):
                    name = rhs.id
                    if name in fast_vars or _FAST_NAME_RE.search(name):
                        is_quad = False
                    elif name in seq_vars or (loop_depth >= 2 and not _STRING_NAME_RE.search(name)):
                        is_quad = True
                        detail = f"in {name}"
                elif isinstance(rhs, ast.Call) and _py_call_name(rhs.func) == "list":
                    is_quad = True
                    detail = "in list(...)"
                if is_quad:
                    findings.append(
                        _quadratic_lookup_finding(
                            rel_path, node.lineno, node.end_lineno or node.lineno, fn_name, detail, loop_depth
                        )
                    )

        elif isinstance(node, ast.Call):
            dotted = _py_resolve_dotted(node.func, alias_map)
            name = _py_call_name(node.func)
            line = node.lineno
            end_line = node.end_lineno or line

            # Unbounded cache mutation via method call (.append/.add/.update).
            if (
                is_handler
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in module_collections
                and name in _PY_MUTATION_METHODS
            ):
                cname = node.func.value.id
                if cname not in reported_cache_vars and not has_global_eviction_by_var.get(cname):
                    reported_cache_vars.add(cname)
                    findings.append(_unbounded_cache_finding(rel_path, line, end_line, fn_name, cname))

            # Regex compilation in loop & ReDoS pattern check.
            if dotted == "re.compile":
                if loop_depth >= 1:
                    findings.append(_regex_in_loop_finding(rel_path, line, end_line, fn_name, dotted))
            if dotted in {
                "re.compile",
                "re.match",
                "re.search",
                "re.fullmatch",
                "re.sub",
                "re.subn",
                "re.findall",
                "re.finditer",
                "re.split",
            } and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                    if _has_redos_pattern(arg0.value):
                        findings.append(_redos_finding(rel_path, line, end_line, fn_name, dotted))

            # N+1 DB queries inside loops.
            is_db = _py_is_db_call(node, alias_map)
            if loop_depth >= 1 and is_db and not _is_db_chain_outer_call(node):
                findings.append(_n_plus_one_finding(rel_path, line, end_line, fn_name, dotted or name, loop_depth))

            # IO inside loops (when not already reported as DB).
            if loop_depth >= 1 and not is_db:
                io_kind, io_label = _py_classify_io_call(node, alias_map)
                if io_kind is not None:
                    findings.append(_io_in_loop_finding(rel_path, line, end_line, fn_name, io_label, io_kind))

            # Blocking sync calls inside async def.
            if is_async:
                blk = _py_is_blocking_in_async(node, alias_map)
                if blk is not None:
                    findings.append(_blocking_async_finding(rel_path, line, end_line, fn_name, blk))

            # Blocking IO / sleep under lock.
            if lock_name is not None:
                lk_call = _py_is_blocking_under_lock(node, alias_map)
                if lk_call is not None:
                    findings.append(_io_under_lock_finding(rel_path, line, end_line, fn_name, lk_call, lock_name))

            # Unbounded raw SQL or ORM .all().
            if name in {"execute", "raw"} and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Call) and _py_call_name(arg0.func) == "text" and arg0.args:
                    arg0 = arg0.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                    if _is_unbounded_sql_literal(arg0.value):
                        findings.append(_unbounded_query_finding(rel_path, line, end_line, fn_name, dotted or name))
            elif name == "all" and isinstance(node.func, ast.Attribute):
                parent = parent_map.get(node)
                is_sliced = isinstance(parent, ast.Subscript)
                if not is_sliced:
                    recv = _py_resolve_dotted(node.func.value, alias_map)
                    has_bound = _py_has_chain_call(
                        node, frozenset({"limit", "slice", "offset", "fetch", "first", "one"})
                    )
                    if (recv == "objects" or recv.endswith(".objects")) and not has_bound:
                        findings.append(_unbounded_query_finding(rel_path, line, end_line, fn_name, f"{recv}.all()"))
                    elif (
                        _py_has_chain_call(node, frozenset({"query"}))
                        or re.search(r"\bobjects\.", ast.unparse(node.func.value))
                    ) and not has_bound:
                        findings.append(_unbounded_query_finding(rel_path, line, end_line, fn_name, "query().all()"))

        for child in ast.iter_child_nodes(node):
            _walk(
                child,
                fn_name=fn_name,
                is_async=is_async,
                is_handler=is_handler,
                loop_depth=loop_depth,
                lock_name=lock_name,
                str_vars=str_vars,
                fast_vars=fast_vars,
                seq_vars=seq_vars,
            )

    def _visit_stmt_with_acquire(
        stmt: ast.stmt,
        active_lock: str | None,
        *,
        fn_name: str | None,
        is_async: bool,
        is_handler: bool,
        loop_depth: int,
        str_vars: set[str],
        fast_vars: set[str],
        seq_vars: set[str],
    ) -> str | None:
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            call_name = _py_call_name(stmt.value.func)
            dotted = _py_dotted_name(stmt.value.func)
            if call_name == "acquire" and _LOCK_NAME_RE.search(_receiver_of(dotted)):
                return _receiver_of(dotted) or "lock"
            if call_name == "release" and _LOCK_NAME_RE.search(_receiver_of(dotted)):
                return None
        _walk(
            stmt,
            fn_name=fn_name,
            is_async=is_async,
            is_handler=is_handler,
            loop_depth=loop_depth,
            lock_name=active_lock,
            str_vars=str_vars,
            fast_vars=fast_vars,
            seq_vars=seq_vars,
        )
        return active_lock

    module_str: set[str] = set()
    module_fast: set[str] = set()
    module_seq: set[str] = set()
    for stmt in tree.body:
        _walk(
            stmt,
            fn_name=None,
            is_async=False,
            is_handler=False,
            loop_depth=0,
            lock_name=None,
            str_vars=module_str,
            fast_vars=module_fast,
            seq_vars=module_seq,
        )
    return findings
