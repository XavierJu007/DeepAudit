"""Python enterprise call-graph bridges (FastAPI, Django Signals, DRF CBVs, async tasks).

Duck-types ``CallSupergraph`` without importing ``call_chain_engine`` so the
``audit_engine`` module dependency graph remains strictly acyclic.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from typing import Protocol

    class _PyBridgeGraph(Protocol):
        symbols: Mapping[str, Any]
        by_file: Mapping[str, Sequence[str]]
        classes_by_name: Mapping[str, Sequence[str]]
        methods_by_class: Mapping[str, Mapping[str, Sequence[str]]]
        class_impls: Mapping[str, Sequence[str]]
        imports_by_file: Mapping[
            str, Sequence[tuple[str | None, str | None, str | None, str | None]]
        ]
        _di_field_types: Mapping[tuple[str, str], Sequence[str]]

        def _resolve_type_ids(
            self, file_path: str, type_name: str, lang_family: str
        ) -> list[str]: ...

        def _find_preferred_symbol(self, from_file: str, name: str) -> str | None: ...


_GENERIC_UTILITY_NAMES = frozenset(
    {
        "log",
        "debug",
        "info",
        "warn",
        "error",
        "format",
        "str",
        "len",
        "toString",
        "print",
        "repr",
        "get",
        "set",
        "keys",
        "values",
        "items",
        "append",
        "push",
        "pop",
        "join",
        "split",
        "strip",
    }
)

_PY_DEPENDS_RE = re.compile(r"\b(?:Depends|Security)\s*\(\s*([A-Za-z_][\w.]*)")
_FASTAPI_ROUTER_DEF_RE = re.compile(r"\b([A-Za-z_]\w*)\s*=\s*APIRouter\s*\(")
_FASTAPI_APP_DEF_RE = re.compile(r"\b([A-Za-z_]\w*)\s*=\s*FastAPI\s*\(")
_FASTAPI_INCLUDE_RE = re.compile(r"\b([A-Za-z_]\w*)\.include_router\s*\(")
_FASTAPI_ADD_MW_RE = re.compile(r"\b([A-Za-z_]\w*)\.add_middleware\s*\(")
_FASTAPI_ROUTE_DEC_RE = re.compile(
    r"@([A-Za-z_]\w*)\.(?:get|post|put|patch|delete|api_route|websocket)\s*\("
)
_FASTAPI_HTTP_MW_DEC_RE = re.compile(r"@([A-Za-z_]\w*)\.middleware\s*\(\s*['\"]http['\"]\s*\)")
_FLASK_BEFORE_REQ_RE = re.compile(r"@[A-Za-z_][\w.]*\.before_request\b")

_DJANGO_MW_BLOCK_RE = re.compile(r"\bMIDDLEWARE\s*=\s*(?:\[([^\]]*)\]|\(([^)]*)\))", re.S)
_DJANGO_URL_RE = re.compile(
    r"\b(?:path|re_path|url)\s*\(\s*r?['\"][^'\"]*['\"]\s*,\s*([A-Za-z_]\w*(?:\.(?!as_view\b)[A-Za-z_]\w*)*)(?:\.as_view\s*\(([^)]*)\))?"
)
_DRF_ROUTER_REG_RE = re.compile(
    r"\b[A-Za-z_]\w*\.register\s*\(\s*r?['\"][^'\"]*['\"]\s*,\s*([A-Za-z_][\w.]*)"
)
_DRF_API_VIEW_DEC_RE = re.compile(r"@api_view\b")
_DRF_ACTION_DEC_RE = re.compile(r"@action\s*\(")
_DRF_PERM_DEC_RE = re.compile(r"@permission_classes\s*\(\s*([\[\(][^\]\)]*[\]\)])")
_DRF_PERM_ATTR_RE = re.compile(r"^\s*permission_classes\s*=\s*([\[\(][^\]\)]*[\]\)])", re.M | re.S)
_DJANGO_METHOD_AUTH_DEC_RE = re.compile(
    r"@(?:method_decorator\s*\([^)]*(?:login_required|permission_required|user_passes_test|staff_member_required)|"
    r"login_required|permission_required|user_passes_test|staff_member_required)\b"
)

_PY_CLASS_BASES_RE = re.compile(r"^\s*class\s+([A-Za-z_]\w*)\s*\(([^)]*)\)")

_DJANGO_CBV_BASES = frozenset(
    {
        "View",
        "TemplateView",
        "RedirectView",
        "ListView",
        "DetailView",
        "FormView",
        "CreateView",
        "UpdateView",
        "DeleteView",
        "APIView",
        "GenericAPIView",
        "ListAPIView",
        "CreateAPIView",
        "RetrieveAPIView",
        "UpdateAPIView",
        "DestroyAPIView",
        "ListCreateAPIView",
        "RetrieveUpdateAPIView",
        "RetrieveDestroyAPIView",
        "RetrieveUpdateDestroyAPIView",
        "ViewSet",
        "GenericViewSet",
        "ModelViewSet",
        "ReadOnlyModelViewSet",
        "ViewSetMixin",
    }
)
_DJANGO_AUTH_MIXINS = frozenset(
    {
        "LoginRequiredMixin",
        "PermissionRequiredMixin",
        "UserPassesTestMixin",
        "StaffMemberRequiredMixin",
    }
)
_DRF_OPEN_PERMS = frozenset({"AllowAny"})
_DRF_CBV_METHODS = frozenset(
    {
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "head",
        "options",
        "list",
        "create",
        "retrieve",
        "update",
        "partial_update",
        "destroy",
        "perform_create",
        "perform_update",
        "perform_destroy",
    }
)

# Django Signals
_SIGNAL_RECEIVER_DEC_RE = re.compile(r"@(?:[A-Za-z_]\w*\.)?receiver\s*\(")
_SIGNAL_CONNECT_RE = re.compile(r"\b(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\.connect\s*\(")
_SIGNAL_SEND_RE = re.compile(r"\b(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\.(?:send|send_robust)\s*\(")
_MODEL_SAVE_RE = re.compile(r"\b([A-Za-z_][\w.]*)\.save\s*\(")
_MODEL_CREATE_RE = re.compile(
    r"\b([A-Za-z_][\w.]*)\.objects\.(?:create|get_or_create|update_or_create)\s*\("
)
_MODEL_DELETE_RE = re.compile(r"\b([A-Za-z_][\w.]*)\.delete\s*\(")
_PY_VAR_CTOR_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*(?::\s*['\"]?([A-Za-z_][\w.]*)['\"]?)?\s*=\s*"
    r"(?:([A-Za-z_][\w.]*)\s*\(|get_object_or_404\s*\(\s*([A-Za-z_][\w.]*))"
)
_PY_PARAM_ANN_RE = re.compile(r"([A-Za-z_]\w*)\s*:\s*['\"]?([A-Za-z_][\w.]*)['\"]?")

# Python Async / Background Tasks
_PY_CELERY_CALL_RE = re.compile(r"\b([A-Za-z_][\w.]*)\.(?:delay|apply_async)\s*\(")
_PY_BG_TASK_RE = re.compile(r"\badd_task\s*\(\s*([A-Za-z_][\w.]*)")
_PY_CREATE_TASK_RE = re.compile(r"\b(?:asyncio|[A-Za-z_]\w*)\.(?:create_task|ensure_future)\s*\(")
_PY_EXECUTOR_RE = re.compile(r"\b[A-Za-z_]\w*\.run_in_executor\s*\(")
_PY_TO_THREAD_RE = re.compile(r"\b(?:asyncio\.to_thread|[A-Za-z_]\w*\.submit)\s*\(")
_PY_THREAD_PROC_RE = re.compile(r"\b(?:(?:threading|multiprocessing)\.)?(?:Thread|Process)\s*\(")
_PY_PARTIAL_RE = re.compile(r"(?:functools\.)?partial\s*\(")
_PY_LAMBDA_RE = re.compile(r"^lambda\b[^:]*:(.*)$", re.S)
_PY_CALL_RE = re.compile(r"\b([A-Za-z_][\w.]*)\s*\(")
_PY_ASSIGN_CALL_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s*=\s*([A-Za-z_][\w.]*)\s*\(")


def _py_bracket_delta(line: str) -> int:
    """Return net ``(closing - opening)`` bracket count outside strings and ``#`` comments."""
    delta = 0
    quote: str | None = None
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch == "#":
            break
        if ch in ('"', "'"):
            quote = ch
        elif ch in ")]}":
            delta += 1
        elif ch in "([{":
            delta -= 1
        i += 1
    return delta


def _contiguous_decorator_lines(
    lines: list[str],
    line_start: int,
    max_lookback: int = 12,
) -> list[str]:
    """Return contiguous decorator lines immediately preceding ``line_start`` (1-indexed)."""
    if line_start <= 1 or not lines:
        return []
    idx = line_start - 1
    if idx < len(lines) and lines[idx].lstrip().startswith("@"):
        return []
    start = min(idx - 1, len(lines) - 1)
    stop = max(-1, idx - max_lookback - 1)
    collected: list[str] = []
    pending: list[str] = []
    depth = 0
    for i in range(start, stop, -1):
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            if depth > 0:
                continue
            break
        if stripped.startswith("#"):
            continue
        if depth == 0:
            if stripped.startswith("@") and _py_bracket_delta(line) == 0:
                collected.append(line)
                continue
            delta = _py_bracket_delta(line)
            if delta > 0:
                depth = delta
                pending.append(line)
                continue
            break
        pending.append(line)
        depth += _py_bracket_delta(line)
        if depth < 0:
            pending.clear()
            break
        if depth == 0:
            if stripped.startswith("@"):
                collected.extend(pending)
                pending.clear()
                continue
            pending.clear()
            break
    collected.reverse()
    return collected


def _extract_balanced(text: str, open_idx: int, open_ch: str = "(", close_ch: str = ")") -> str:
    n = len(text)
    if open_idx < 0 or open_idx >= n or text[open_idx] != open_ch:
        return ""
    depth = 0
    buf: list[str] = []
    i = open_idx
    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            quote = ch
            if text[i : i + 3] == quote * 3:
                end = text.find(quote * 3, i + 3)
                chunk = text[i:] if end < 0 else text[i : end + 3]
                if depth >= 1:
                    buf.append(chunk)
                i = n if end < 0 else end + 3
                continue
            start = i
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            if depth >= 1:
                buf.append(text[start:i])
            continue
        if ch == open_ch:
            depth += 1
            if depth == 1:
                i += 1
                continue
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                break
        if depth >= 1:
            buf.append(ch)
        i += 1
    return "".join(buf)


def _split_top_level_args(text: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            quote = ch
            buf.append(ch)
            i += 1
            while i < n:
                buf.append(text[i])
                if text[i] == "\\" and i + 1 < n:
                    i += 1
                    buf.append(text[i])
                elif text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_base_names(signature: str) -> list[str]:
    m = _PY_CLASS_BASES_RE.match(signature)
    if not m:
        return []
    bases: list[str] = []
    for part in _split_top_level_args(m.group(2)):
        if "=" in part:
            continue
        cleaned = re.sub(r"\[[^\]]*\]", "", part).strip().rsplit(".", 1)[-1]
        if cleaned and cleaned not in {"object", "ABC", "Protocol", "Generic"}:
            bases.append(cleaned)
    return bases


def _parse_perm_list(raw_seq: str) -> list[str]:
    inner = raw_seq.strip()
    if len(inner) >= 2 and inner[0] in "[(" and inner[-1] in "])":
        inner = inner[1:-1]
    perms: list[str] = []
    for item in _split_top_level_args(inner):
        tok = item.strip().split("(", 1)[0].strip().rsplit(".", 1)[-1]
        if re.match(r"^[A-Za-z_]\w*$", tok) and tok not in perms:
            perms.append(tok)
    return perms


def _resolve_py_symbol(
    graph: _PyBridgeGraph,
    rel: str,
    expr: str,
    *,
    caller: Any | None = None,
    lines: list[str] | None = None,
    prefer_kinds: set[str] | None = None,
) -> str | None:
    """Resolve a Python symbol expression like ``fn``, ``mod.fn``, ``self.fn``, ``self.svc.fn``."""
    clean = expr.strip()
    if not clean:
        return None
    clean = clean.split("(", 1)[0].strip()
    if not re.match(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$", clean):
        return None
    parts = clean.split(".")
    leaf = parts[-1]
    if leaf in _GENERIC_UTILITY_NAMES and prefer_kinds != {"class"}:
        return None

    # 1. `self.method` or `self.field.method`
    if parts[0] in {"self", "cls"} and caller is not None and caller.parent_name:
        cls_ids = [
            cid
            for cid in graph.classes_by_name.get(caller.parent_name, ())
            if graph.symbols[cid].file_path == rel
        ] or list(graph.classes_by_name.get(caller.parent_name, ()))
        if len(parts) == 2:
            for cid in cls_ids:
                mids = graph.methods_by_class.get(cid, {}).get(leaf, ())
                if mids:
                    return mids[0]
        elif len(parts) >= 3:
            field_name = parts[1]
            for cid in cls_ids:
                for tname in graph._di_field_types.get((cid, field_name), ()):
                    for tid in graph._resolve_type_ids(rel, tname, "python"):
                        mids = graph.methods_by_class.get(tid, {}).get(leaf, ())
                        if mids:
                            return mids[0]
                        for sub_id in graph.class_impls.get(tid, ()):
                            sub_mids = graph.methods_by_class.get(sub_id, {}).get(leaf, ())
                            if sub_mids:
                                return sub_mids[0]

    # 2. Imported module alias `mod.fn`
    if len(parts) >= 2:
        mod_alias = parts[0]
        for _mod, imp_name, alias, resolved in graph.imports_by_file.get(rel, ()):
            if resolved and mod_alias in {imp_name, alias}:
                for sid in graph.by_file.get(resolved, ()):
                    sym = graph.symbols[sid]
                    if sym.name == leaf and (prefer_kinds is None or sym.kind in prefer_kinds):
                        return sid
        # Local var `svc.method` via constructor/type hint in caller body.
        if caller is not None and lines:
            inferred = _infer_py_local_types(caller, lines)
            for tname in inferred.get(mod_alias, ()):
                for tid in graph._resolve_type_ids(rel, tname, "python"):
                    mids = graph.methods_by_class.get(tid, {}).get(leaf, ())
                    if mids:
                        return mids[0]
                    for sub_id in graph.class_impls.get(tid, ()):
                        sub_mids = graph.methods_by_class.get(sub_id, {}).get(leaf, ())
                        if sub_mids:
                            return sub_mids[0]

    # 3. Direct import alias `from x import foo as bar`
    if len(parts) == 1:
        for _mod, imp_name, alias, resolved in graph.imports_by_file.get(rel, ()):
            if resolved and alias == leaf and imp_name:
                for sid in graph.by_file.get(resolved, ()):
                    sym = graph.symbols[sid]
                    if sym.name == imp_name and (prefer_kinds is None or sym.kind in prefer_kinds):
                        return sid

    if prefer_kinds == {"class"}:
        cids = graph._resolve_type_ids(rel, leaf, "python")
        if cids:
            return cids[0]

    cand = graph._find_preferred_symbol(rel, leaf)
    if cand and graph.symbols[cand].language == "python":
        if prefer_kinds is None or graph.symbols[cand].kind in prefer_kinds:
            return cand
    return None


def _infer_py_local_types(caller: Any, lines: list[str]) -> dict[str, list[str]]:
    inferred: dict[str, list[str]] = defaultdict(list)

    def _add(var: str, raw_type: str) -> None:
        clean = raw_type.strip().rsplit(".", 1)[-1]
        if clean and clean[0].isupper() and clean not in inferred[var]:
            inferred[var].append(clean)

    for pname, tname in _PY_PARAM_ANN_RE.findall(caller.signature):
        _add(pname, tname)

    body = "\n".join(lines[max(0, caller.line_start - 1) : min(len(lines), caller.line_end)])
    for m in _PY_VAR_CTOR_RE.finditer(body):
        var, ann, ctor, g404 = m.groups()
        if ann:
            _add(var, ann)
        if ctor:
            # Handle `Model.objects.get(...)` -> `Model`
            ctor_head = ctor.split(".objects", 1)[0]
            _add(var, ctor_head)
        if g404:
            _add(var, g404)
    return inferred


def _resolve_router_target_files(graph: Any, rel: str, router_expr: str) -> set[str]:
    """Resolve `users.router`, `api.users.router`, or `users_router` to imported router file(s)."""
    clean = router_expr.strip()
    if not clean:
        return set()
    parts = clean.split(".")
    prefix_mod = ".".join(parts[:-1]) if len(parts) > 1 else ""
    targets: set[str] = set()
    for mod, imp_name, alias, resolved in graph.imports_by_file.get(rel, ()):
        if not resolved:
            continue
        mod_str = str(mod or "")
        mod_tail = mod_str.rsplit(".", 1)[-1] if mod_str else ""
        if (prefix_mod and mod_str == prefix_mod) or any(
            p in {imp_name, alias, mod_tail} for p in parts
        ):
            targets.add(resolved)
    return targets


def _apply_fastapi_and_flask_bridges(
    graph: Any,
    py_files: list[str],
    file_lines: dict[str, list[str]],
    syms_by_file: dict[str, list[Any]],
) -> None:
    """Wire FastAPI ``include_router``, ``APIRouter``, ``@app.middleware('http')``, and Flask hooks."""
    # router_file -> list of (defining_file, mw_name)
    fastapi_router_mws: dict[str, list[tuple[str, str]]] = defaultdict(list)
    fastapi_local_router_mws: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    # (defining_file, app_var) -> set of router_files included into this app
    app_included_files: dict[tuple[str, str], set[str]] = defaultdict(set)
    # (defining_file, app_var) -> list of (defining_file, mw_symbol_id, label)
    app_http_middlewares: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    app_global_deps: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    fastapi_files: set[str] = set()

    for rel in py_files:
        lines = file_lines.get(rel) or []
        if not lines:
            continue
        source = "\n".join(lines)
        syms = syms_by_file.get(rel) or []

        if "FastAPI" in source or "APIRouter" in source or "include_router" in source:
            fastapi_files.add(rel)

        # 1. `app = FastAPI(dependencies=[Depends(...)])`
        for m in _FASTAPI_APP_DEF_RE.finditer(source):
            app_var = m.group(1)
            args_txt = _extract_balanced(source, m.end() - 1)
            for dep in _PY_DEPENDS_RE.findall(args_txt):
                app_global_deps[(rel, app_var)].append((rel, dep))

        # 2. `router = APIRouter(dependencies=[Depends(...)])`
        local_routers: set[str] = set()
        for m in _FASTAPI_ROUTER_DEF_RE.finditer(source):
            rvar = m.group(1)
            local_routers.add(rvar)
            args_txt = _extract_balanced(source, m.end() - 1)
            for dep in _PY_DEPENDS_RE.findall(args_txt):
                fastapi_local_router_mws[(rel, rvar)].append((rel, dep))

        # 3. `app.include_router(router_expr, dependencies=[Depends(...)])`
        for m in _FASTAPI_INCLUDE_RE.finditer(source):
            app_var = m.group(1)
            args_txt = _extract_balanced(source, m.end() - 1)
            top_args = _split_top_level_args(args_txt)
            if not top_args:
                continue
            first_arg = top_args[0].strip()
            if "=" in first_arg:
                first_arg = first_arg.split("=", 1)[1].strip()
            target_files = _resolve_router_target_files(graph, rel, first_arg)
            deps = _PY_DEPENDS_RE.findall(args_txt)
            rvar_leaf = first_arg.rsplit(".", 1)[-1]
            if not target_files and rvar_leaf in local_routers:
                app_included_files[(rel, app_var)].add(rel)
                for dep in deps:
                    fastapi_local_router_mws[(rel, rvar_leaf)].append((rel, dep))
            else:
                if not target_files:
                    target_files = {rel}
                for tf in target_files:
                    app_included_files[(rel, app_var)].add(tf)
                    fastapi_files.add(tf)
                    for dep in deps:
                        fastapi_router_mws[tf].append((rel, dep))

        # 4. `app.add_middleware(CustomMiddleware, ...)`
        for m in _FASTAPI_ADD_MW_RE.finditer(source):
            app_var = m.group(1)
            args_txt = _extract_balanced(source, m.end() - 1)
            top_args = _split_top_level_args(args_txt)
            if not top_args:
                continue
            cls_expr = top_args[0].strip()
            cls_id = _resolve_py_symbol(graph, rel, cls_expr, prefer_kinds={"class"})
            if cls_id:
                target_id = cls_id
                for mname in ("dispatch", "__call__"):
                    mids = graph.methods_by_class.get(cls_id, {}).get(mname, ())
                    if mids:
                        target_id = mids[0]
                        break
                app_http_middlewares[(rel, app_var)].append(
                    (target_id, f"fastapi_mw:{graph.symbols[cls_id].name}")
                )

        # 5. `@app.middleware("http")`, route-level `@router.get(..., dependencies=[Depends(...)])`,
        #    and Flask `@app.before_request`.
        before_req_ids: list[str] = []
        for sym in syms:
            if sym.kind not in {"function", "method", "route"}:
                continue
            dec_lines = _contiguous_decorator_lines(lines, sym.line_start)
            dec_blob = " ".join(str(d) for d in sym.decorators) + "\n" + "\n".join(dec_lines)
            if hm := _FASTAPI_HTTP_MW_DEC_RE.search(dec_blob):
                app_var = hm.group(1)
                app_http_middlewares[(rel, app_var)].append(
                    (sym.symbol_id, f"fastapi_http_mw:{sym.name}")
                )
            if _FASTAPI_ROUTE_DEC_RE.search(dec_blob):
                sym.is_entrypoint = True
                fastapi_files.add(rel)
                for dep in _PY_DEPENDS_RE.findall(dec_blob):
                    dep_id = _resolve_py_symbol(graph, rel, dep)
                    if dep_id and dep_id != sym.symbol_id:
                        graph.add_bridge_edge(
                            sym.symbol_id,
                            dep_id,
                            "middleware",
                            sym.line_start,
                            confidence=0.9,
                            detail=f"fastapi_depends:{dep.rsplit('.', 1)[-1]}",
                            record_middleware=True,
                        )
            if _FLASK_BEFORE_REQ_RE.search(dec_blob):
                before_req_ids.append(sym.symbol_id)

        if before_req_ids:
            for sym in syms:
                if (
                    sym.is_entrypoint or sym.kind == "route"
                ) and sym.symbol_id not in before_req_ids:
                    for mw_id in before_req_ids:
                        graph.add_bridge_edge(
                            sym.symbol_id,
                            mw_id,
                            "middleware",
                            sym.line_start,
                            confidence=0.84,
                            detail=f"flask_before_request:{graph.symbols[mw_id].qualified_name}",
                            record_middleware=True,
                        )

    def _link_dep_to_endpoint(
        ep_sym: Any, def_file: str, router_file: str, dep_expr: str, lineno: int
    ) -> None:
        dep_id = _resolve_py_symbol(graph, def_file, dep_expr)
        if dep_id is None and router_file != def_file:
            dep_id = _resolve_py_symbol(graph, router_file, dep_expr)
        if dep_id and dep_id != ep_sym.symbol_id:
            graph.add_bridge_edge(
                ep_sym.symbol_id,
                dep_id,
                "middleware",
                lineno,
                confidence=0.9,
                detail=f"fastapi_depends:{dep_expr.rsplit('.', 1)[-1]}",
                record_middleware=True,
            )

    # Wire imported router dependencies (`include_router(router, dependencies=[Depends(...)])`).
    for router_file, dep_pairs in fastapi_router_mws.items():
        for sym in syms_by_file.get(router_file, ()):
            if sym.kind in {"function", "method", "route"} and (
                sym.is_entrypoint or sym.kind == "route"
            ):
                for def_file, dep_expr in dict.fromkeys(dep_pairs):
                    _link_dep_to_endpoint(sym, def_file, router_file, dep_expr, sym.line_start)

    # Wire local router dependencies (`r = APIRouter(dependencies=...)` + local `include_router`).
    for (router_file, rvar), dep_pairs in fastapi_local_router_mws.items():
        rlines = file_lines.get(router_file) or []
        dedup_pairs = list(dict.fromkeys(dep_pairs))
        for idx, ltxt in enumerate(rlines, 1):
            if route_m := _FASTAPI_ROUTE_DEC_RE.search(ltxt):
                if route_m.group(1) == rvar:
                    # Find handler def on following lines (may have stacked decorators).
                    encl = None
                    for probe in range(idx + 1, min(len(rlines), idx + 6) + 1):
                        encl = graph._enclosing_symbol(router_file, probe)
                        if encl is not None and encl.kind in {"function", "method", "route"}:
                            break
                    if encl is not None:
                        encl.is_entrypoint = True
                        for def_file, dep_expr in dedup_pairs:
                            _link_dep_to_endpoint(encl, def_file, router_file, dep_expr, idx)

    # Wire `@app.middleware("http")`, `app.add_middleware(...)`, and `FastAPI(dependencies=...)`.
    all_app_keys = set(app_http_middlewares) | set(app_global_deps)
    for app_key in all_app_keys:
        def_file, _app_var = app_key
        target_files = set(app_included_files.get(app_key, ()))
        target_files.add(def_file)
        if len(target_files) == 1 and fastapi_files:
            target_files.update(fastapi_files)
        app_mws = app_http_middlewares.get(app_key) or ()
        global_deps = app_global_deps.get(app_key) or ()
        for tf in target_files:
            for sym in syms_by_file.get(tf, ()):
                if sym.kind not in {"function", "method", "route"}:
                    continue
                if not (sym.is_entrypoint or sym.kind == "route"):
                    continue
                for mw_id, label in app_mws:
                    if mw_id != sym.symbol_id:
                        graph.add_bridge_edge(
                            sym.symbol_id,
                            mw_id,
                            "middleware",
                            sym.line_start,
                            confidence=0.86,
                            detail=label,
                            record_middleware=True,
                        )
                for dep_file, dep_expr in dict.fromkeys(global_deps):
                    _link_dep_to_endpoint(sym, dep_file, tf, dep_expr, sym.line_start)


def _apply_django_drf_cbv_and_middleware(
    graph: Any,
    py_files: list[str],
    file_lines: dict[str, list[str]],
    syms_by_file: dict[str, list[Any]],
) -> None:
    """Wire Django/DRF CBVs, ``urls.py``, ``permission_classes`` guards, and ``MIDDLEWARE``."""
    django_mw_targets: list[tuple[str, str]] = []
    cbv_class_ids: set[str] = set()
    as_view_custom_actions: dict[str, set[str]] = defaultdict(set)
    class_bases_by_cid: dict[str, list[str]] = {}

    # 1. Identify Django/DRF CBVs via inheritance & urls.py / router.register.
    for rel in py_files:
        lines = file_lines.get(rel) or []
        if not lines:
            continue
        source = "\n".join(lines)
        syms = syms_by_file.get(rel) or []

        for sym in syms:
            if sym.kind == "class":
                bases = _parse_base_names(sym.signature)
                class_bases_by_cid[sym.symbol_id] = bases
                if any(b in _DJANGO_CBV_BASES for b in bases):
                    cbv_class_ids.add(sym.symbol_id)
                    cbv_class_ids.update(graph.class_impls.get(sym.symbol_id, ()))
            elif sym.kind in {"function", "method"}:
                dec_lines = _contiguous_decorator_lines(lines, sym.line_start)
                dec_blob = " ".join(str(d) for d in sym.decorators) + "\n" + "\n".join(dec_lines)
                if _DRF_API_VIEW_DEC_RE.search(dec_blob):
                    sym.is_entrypoint = True
                    if pm := _DRF_PERM_DEC_RE.search(dec_blob):
                        perms = [
                            p for p in _parse_perm_list(pm.group(1)) if p not in _DRF_OPEN_PERMS
                        ]
                        if perms:
                            graph.add_bridge_guard(
                                sym.symbol_id,
                                kind="auth_check",
                                file_path=rel,
                                line=max(1, sym.line_start - 1),
                                symbol=sym.qualified_name,
                                detail=f"permission_classes=[{', '.join(perms)}]",
                            )
                if _DJANGO_METHOD_AUTH_DEC_RE.search(dec_blob):
                    graph.add_bridge_guard(
                        sym.symbol_id,
                        kind="auth_check",
                        file_path=rel,
                        line=max(1, sym.line_start - 1),
                        symbol=sym.qualified_name,
                        detail=dec_blob.strip().splitlines()[-1][:140],
                    )

        # Django MIDDLEWARE setting
        if "MIDDLEWARE" in source:
            for m in _DJANGO_MW_BLOCK_RE.finditer(source):
                block = m.group(1) or m.group(2) or ""
                for entry in re.findall(r"['\"]([A-Za-z_][\w.]*)['\"]", block):
                    cls_name = entry.rsplit(".", 1)[-1]
                    if cls_name and cls_name not in _GENERIC_UTILITY_NAMES:
                        django_mw_targets.append((cls_name, entry))

        # Django urls.py & DRF router.register
        if (
            rel.endswith("urls.py")
            or "urlpatterns" in source
            or ".as_view(" in source
            or ".register(" in source
        ):
            for um in _DJANGO_URL_RE.finditer(source):
                target_expr = um.group(1).strip()
                as_view_args = um.group(2)
                view_tok = target_expr.rsplit(".", 1)[-1]
                if not view_tok or view_tok in {"include", "RedirectView"}:
                    continue
                vid = _resolve_py_symbol(graph, rel, target_expr)
                if vid is None:
                    continue
                vsym = graph.symbols[vid]
                if vsym.kind == "class":
                    cbv_class_ids.add(vid)
                    cbv_class_ids.update(graph.class_impls.get(vid, ()))
                    if as_view_args:
                        # `MyViewSet.as_view({'get': 'list', 'post': 'export_data'})`
                        for mapped in re.findall(r":\s*['\"]([A-Za-z_]\w*)['\"]", as_view_args):
                            as_view_custom_actions[vid].add(mapped)
                else:
                    vsym.is_entrypoint = True

            for rm in _DRF_ROUTER_REG_RE.finditer(source):
                vs_expr = rm.group(1).strip()
                vid = _resolve_py_symbol(graph, rel, vs_expr, prefer_kinds={"class"})
                if vid is not None:
                    cbv_class_ids.add(vid)
                    cbv_class_ids.update(graph.class_impls.get(vid, ()))

    # 2. Extract class-level `permission_classes` & auth mixins for every CBV class (with inheritance).
    # Build subclass -> base class map for inheriting `permission_classes`.
    super_cids: dict[str, list[str]] = defaultdict(list)
    for base_cid, impls in graph.class_impls.items():
        for impl_cid in impls:
            super_cids[impl_cid].append(base_cid)

    # class_id -> (explicitly_defined, active_perms, perm_lineno, auth_mixins)
    class_auth_info: dict[str, tuple[bool, list[str], int, list[str]]] = {}

    def _inspect_class_auth(cid: str) -> tuple[bool, list[str], int, list[str]]:
        if cid in class_auth_info:
            return class_auth_info[cid]
        cnode = graph.symbols[cid]
        clines = file_lines.get(cnode.file_path) or []
        # Collect class-level lines OUTSIDE method bodies so method locals don't collide.
        method_ranges = [
            (graph.symbols[mid].line_start, graph.symbols[mid].line_end)
            for mlist in graph.methods_by_class.get(cid, {}).values()
            for mid in mlist
        ]
        cls_body_lines: list[tuple[int, str]] = []
        for ln in range(max(1, cnode.line_start), min(len(clines), cnode.line_end) + 1):
            if any(ms <= ln <= me for ms, me in method_ranges):
                continue
            cls_body_lines.append((ln, clines[ln - 1]))
        cls_chunk = "\n".join(txt for _, txt in cls_body_lines)

        explicit = False
        active_perms: list[str] = []
        perm_lineno = cnode.line_start
        if pm := _DRF_PERM_ATTR_RE.search(cls_chunk):
            explicit = True
            raw_perms = _parse_perm_list(pm.group(1))
            active_perms = [p for p in raw_perms if p not in _DRF_OPEN_PERMS]
            offset_line = cls_chunk.count("\n", 0, pm.start())
            if 0 <= offset_line < len(cls_body_lines):
                perm_lineno = cls_body_lines[offset_line][0]

        bases = class_bases_by_cid.get(cid) or _parse_base_names(cnode.signature)
        auth_mixins = [b for b in bases if b in _DJANGO_AUTH_MIXINS]

        # Check class-level `@method_decorator(login_required, ...)`
        c_dec_lines = _contiguous_decorator_lines(clines, cnode.line_start)
        c_dec_blob = " ".join(str(d) for d in cnode.decorators) + "\n" + "\n".join(c_dec_lines)
        if _DJANGO_METHOD_AUTH_DEC_RE.search(c_dec_blob):
            auth_mixins.append("method_decorator_auth")

        info = (explicit, active_perms, perm_lineno, auth_mixins)
        class_auth_info[cid] = info
        return info

    for cid in cbv_class_ids:
        cnode = graph.symbols[cid]
        clines = file_lines.get(cnode.file_path) or []
        explicit, active_perms, perm_lineno, auth_mixins = _inspect_class_auth(cid)
        if not explicit:
            for base_cid in super_cids.get(cid, ()):
                b_exp, b_perms, b_line, b_mixins = _inspect_class_auth(base_cid)
                if b_exp and b_perms:
                    active_perms = list(b_perms)
                    perm_lineno = b_line
                for mx in b_mixins:
                    if mx not in auth_mixins:
                        auth_mixins.append(mx)

        custom_actions = as_view_custom_actions.get(cid, set())
        for mname, mids in graph.methods_by_class.get(cid, {}).items():
            for mid in mids:
                msym = graph.symbols[mid]
                dec_lines = _contiguous_decorator_lines(clines, msym.line_start)
                dec_blob = " ".join(str(d) for d in msym.decorators) + "\n" + "\n".join(dec_lines)
                is_drf_action = bool(_DRF_ACTION_DEC_RE.search(dec_blob))
                if (
                    mname not in _DRF_CBV_METHODS
                    and mname not in custom_actions
                    and not is_drf_action
                ):
                    continue
                msym.is_entrypoint = True

                # Check method-level `@action(..., permission_classes=[...])` override.
                method_perms = list(active_perms)
                method_perm_line = perm_lineno
                if is_drf_action and (
                    ap := re.search(r"permission_classes\s*=\s*([\[\(][^\]\)]*[\]\)])", dec_blob)
                ):
                    parsed = _parse_perm_list(ap.group(1))
                    method_perms = [p for p in parsed if p not in _DRF_OPEN_PERMS]
                    method_perm_line = max(1, msym.line_start - 1)

                if method_perms:
                    graph.add_bridge_guard(
                        mid,
                        kind="auth_check",
                        file_path=cnode.file_path,
                        line=method_perm_line,
                        symbol=cnode.qualified_name,
                        detail=f"permission_classes=[{', '.join(method_perms)}]",
                    )
                    # Link custom permission classes defined in repo as middleware edges.
                    for perm_name in method_perms:
                        perm_cids = graph._resolve_type_ids(cnode.file_path, perm_name, "python")
                        if not perm_cids:
                            continue
                        perm_cid = perm_cids[0]
                        perm_target = perm_cid
                        for pmname in ("has_permission", "has_object_permission"):
                            pmids = graph.methods_by_class.get(perm_cid, {}).get(pmname, ())
                            if pmids:
                                perm_target = pmids[0]
                                break
                        if perm_target != mid:
                            graph.add_bridge_edge(
                                mid,
                                perm_target,
                                "middleware",
                                method_perm_line,
                                confidence=0.88,
                                detail=f"drf_permission:{perm_name}",
                                record_middleware=True,
                            )

                if auth_mixins:
                    graph.add_bridge_guard(
                        mid,
                        kind="auth_check",
                        file_path=cnode.file_path,
                        line=cnode.line_start,
                        symbol=cnode.qualified_name,
                        detail=f"django_auth_mixin:{','.join(auth_mixins)}",
                    )

    # 3. Wire Django global MIDDLEWARE classes to Python view entrypoints (including DRF CBVs).
    if django_mw_targets:
        resolved_django_mws: list[tuple[str, str]] = []
        for cls_name, dotted in django_mw_targets:
            cands = [
                cid
                for cid in graph.classes_by_name.get(cls_name, ())
                if graph.symbols[cid].language == "python"
            ]
            if not cands:
                continue
            mod_suffix = dotted.rsplit(".", 1)[0].replace(".", "/")
            chosen = next(
                (cid for cid in cands if mod_suffix in graph.symbols[cid].file_path),
                cands[0],
            )
            target_id = chosen
            for mname in ("__call__", "process_request", "process_view"):
                mids = graph.methods_by_class.get(chosen, {}).get(mname, ())
                if mids:
                    target_id = mids[0]
                    break
            resolved_django_mws.append((cls_name, target_id))
        if resolved_django_mws:
            py_entries = [
                sid
                for sid, sym in graph.symbols.items()
                if sym.language == "python"
                and (sym.is_entrypoint or sym.kind == "route")
                and sym.kind in {"function", "method", "route"}
            ][:60]
            for ep_id in py_entries:
                ep_sym = graph.symbols[ep_id]
                for cls_name, mw_id in resolved_django_mws:
                    if ep_id != mw_id:
                        graph.add_bridge_edge(
                            ep_id,
                            mw_id,
                            "middleware",
                            ep_sym.line_start,
                            confidence=0.84,
                            detail=f"django_middleware:{cls_name}",
                            record_middleware=True,
                        )


def _apply_django_signals(
    graph: Any,
    py_files: list[str],
    file_lines: dict[str, list[str]],
    syms_by_file: dict[str, list[Any]],
) -> None:
    """Wire Django ``@receiver(...)`` and ``signal.connect(fn)`` to ``.save()`` / ``.send()`` callers."""
    # signal_name -> list of (sender_name_or_None, receiver_sid, receiver_file)
    receivers: dict[str, list[tuple[str | None, str, str]]] = defaultdict(list)

    def _parse_sender_kwarg(args_txt: str) -> str | None:
        sm = re.search(r"\bsender\s*=\s*([A-Za-z_][\w.]*)", args_txt)
        if not sm:
            return None
        val = sm.group(1).rsplit(".", 1)[-1]
        return None if val == "None" else val

    # 1. Discover `@receiver(...)` decorators and `signal.connect(...)` registrations.
    for rel in py_files:
        lines = file_lines.get(rel) or []
        if not lines:
            continue
        source = "\n".join(lines)
        if "receiver" not in source and ".connect(" not in source:
            continue

        for m in _SIGNAL_RECEIVER_DEC_RE.finditer(source):
            args_txt = _extract_balanced(source, m.end() - 1)
            top_args = _split_top_level_args(args_txt)
            if not top_args:
                continue
            raw_sig = top_args[0].strip()
            sig_names: list[str] = []
            if raw_sig.startswith(("[", "(")):
                for item in _split_top_level_args(raw_sig[1:-1]):
                    name = item.strip().rsplit(".", 1)[-1]
                    if re.match(r"^[A-Za-z_]\w*$", name):
                        sig_names.append(name)
            else:
                name = raw_sig.rsplit(".", 1)[-1]
                if re.match(r"^[A-Za-z_]\w*$", name):
                    sig_names.append(name)
            sender_name = _parse_sender_kwarg(args_txt)
            dec_line = source.count("\n", 0, m.start()) + 1
            # Locate decorated function symbol on following lines.
            target_sym = None
            for probe in range(dec_line + 1, min(len(lines), dec_line + 8) + 1):
                encl = graph._enclosing_symbol(rel, probe)
                if encl is not None and encl.kind in {"function", "method"}:
                    target_sym = encl
                    break
            if target_sym is not None:
                for sig_name in sig_names:
                    receivers[sig_name].append((sender_name, target_sym.symbol_id, rel))

        for m in _SIGNAL_CONNECT_RE.finditer(source):
            sig_name = m.group(1)
            if sig_name in {
                "socket",
                "sock",
                "db",
                "conn",
                "sqlite3",
                "psycopg2",
                "pymysql",
                "redis",
            }:
                continue
            args_txt = _extract_balanced(source, m.end() - 1)
            top_args = _split_top_level_args(args_txt)
            if not top_args:
                continue
            recv_expr = ""
            for arg in top_args:
                if arg.startswith("receiver="):
                    recv_expr = arg.split("=", 1)[1].strip()
                    break
            if not recv_expr and "=" not in top_args[0]:
                recv_expr = top_args[0].strip()
            if not recv_expr:
                continue
            recv_id = _resolve_py_symbol(graph, rel, recv_expr)
            if recv_id:
                sender_name = _parse_sender_kwarg(args_txt)
                receivers[sig_name].append((sender_name, recv_id, rel))

    if not receivers:
        return

    max_impls = int(getattr(graph, "_max_impls_per_interface", 8))
    save_receivers = [*receivers.get("post_save", ()), *receivers.get("pre_save", ())]
    delete_receivers = [*receivers.get("post_delete", ()), *receivers.get("pre_delete", ())]

    def _link_model_signal(
        caller: Any,
        rel: str,
        lineno: int,
        inferred_models: list[str],
        sig_receivers: list[tuple[str | None, str, str]],
        event_label: str,
        file_source: str,
    ) -> None:
        linked = 0
        for sender_name, recv_id, _recv_file in sig_receivers:
            if linked >= max_impls or recv_id == caller.symbol_id:
                continue
            if sender_name is None:
                graph.add_bridge_edge(
                    caller.symbol_id,
                    recv_id,
                    "event_topic",
                    lineno,
                    confidence=0.76,
                    detail=f"django_signal:{event_label}",
                    approximate=True,
                )
                linked += 1
            elif inferred_models:
                if sender_name in inferred_models:
                    graph.add_bridge_edge(
                        caller.symbol_id,
                        recv_id,
                        "event_topic",
                        lineno,
                        confidence=0.88,
                        detail=f"django_signal:{event_label}:{sender_name}",
                    )
                    linked += 1
            else:
                # Untyped `.save()` (e.g. `serializer.save()` or dynamic arg): check model mention.
                if re.search(rf"\b{re.escape(sender_name)}\b", file_source):
                    graph.add_bridge_edge(
                        caller.symbol_id,
                        recv_id,
                        "event_topic",
                        lineno,
                        confidence=0.80,
                        detail=f"django_signal:{event_label}:{sender_name}",
                        approximate=True,
                    )
                    linked += 1
                elif len(sig_receivers) <= 4:
                    graph.add_bridge_edge(
                        caller.symbol_id,
                        recv_id,
                        "event_topic",
                        lineno,
                        confidence=0.70,
                        detail=f"django_signal:{event_label}:{sender_name}",
                        approximate=True,
                    )
                    linked += 1

    # 2. Discover emitters (`.send(...)`, `.send_robust(...)`, `.save(...)`, `.objects.create(...)`, `.delete(...)`).
    for rel in py_files:
        lines = file_lines.get(rel) or []
        if not lines:
            continue
        source = "\n".join(lines)
        has_save = ".save(" in source or ".objects." in source
        has_delete = ".delete(" in source
        has_send = ".send(" in source or ".send_robust(" in source
        if not (has_save or has_delete or has_send):
            continue

        scope_cache: dict[str, dict[str, list[str]]] = {}

        def _get_scope_types(
            caller: Any,
            _lines: list[str] = lines,
            _cache: dict[str, dict[str, list[str]]] = scope_cache,
        ) -> dict[str, list[str]]:
            if caller.symbol_id not in _cache:
                _cache[caller.symbol_id] = _infer_py_local_types(caller, _lines)
            return _cache[caller.symbol_id]

        if has_send:
            for m in _SIGNAL_SEND_RE.finditer(source):
                sig_name = m.group(1)
                recs = receivers.get(sig_name)
                if not recs:
                    continue
                lineno = source.count("\n", 0, m.start()) + 1
                caller = graph._enclosing_symbol(rel, lineno)
                if caller is None:
                    continue
                args_txt = _extract_balanced(source, m.end() - 1)
                sender_arg = _parse_sender_kwarg(args_txt)
                if not sender_arg:
                    top = _split_top_level_args(args_txt)
                    if top and "=" not in top[0]:
                        cand = top[0].strip().rsplit(".", 1)[-1]
                        if cand and cand[0].isupper():
                            sender_arg = cand
                for recv_sender, recv_id, _ in recs[:max_impls]:
                    if recv_id == caller.symbol_id:
                        continue
                    if recv_sender and sender_arg and recv_sender != sender_arg:
                        continue
                    graph.add_bridge_edge(
                        caller.symbol_id,
                        recv_id,
                        "event_topic",
                        lineno,
                        confidence=0.86,
                        detail=f"django_signal:{sig_name}",
                    )

        for lineno, line_text in enumerate(lines, 1):
            if save_receivers and has_save:
                for m in _MODEL_CREATE_RE.finditer(line_text):
                    caller = graph._enclosing_symbol(rel, lineno)
                    if caller is None:
                        continue
                    model_name = m.group(1).rsplit(".", 1)[-1]
                    models = [model_name] if model_name and model_name[0].isupper() else []
                    _link_model_signal(
                        caller, rel, lineno, models, save_receivers, "post_save", source
                    )
                for m in _MODEL_SAVE_RE.finditer(line_text):
                    caller = graph._enclosing_symbol(rel, lineno)
                    if caller is None:
                        continue
                    var_expr = m.group(1)
                    var_name = var_expr.rsplit(".", 1)[-1]
                    models = []
                    if var_name == "self" and caller.parent_name:
                        models.append(caller.parent_name)
                    else:
                        models.extend(_get_scope_types(caller).get(var_name, ()))
                    _link_model_signal(
                        caller, rel, lineno, models, save_receivers, "post_save", source
                    )

            if delete_receivers and has_delete:
                for m in _MODEL_DELETE_RE.finditer(line_text):
                    caller = graph._enclosing_symbol(rel, lineno)
                    if caller is None:
                        continue
                    var_expr = m.group(1)
                    var_name = var_expr.split(".objects", 1)[0].rsplit(".", 1)[-1]
                    models = []
                    if var_name == "self" and caller.parent_name:
                        models.append(caller.parent_name)
                    elif var_name and var_name[0].isupper():
                        models.append(var_name)
                    else:
                        models.extend(_get_scope_types(caller).get(var_name, ()))
                    _link_model_signal(
                        caller, rel, lineno, models, delete_receivers, "post_delete", source
                    )


def _apply_python_async_tasks(
    graph: Any,
    py_files: list[str],
    file_lines: dict[str, list[str]],
) -> None:
    """Wire Python async/background dispatch (Celery, BackgroundTasks, asyncio, executor, Thread)."""

    def _unwrap_callable_expr(expr: str, max_depth: int = 2048) -> tuple[str | None, bool]:
        """Return ``(callee_expr, is_approximate)`` from a callable/partial/lambda expression."""
        s = expr.strip()
        if not s:
            return None, False
        pos = 0
        n = len(s)
        partials = 0
        while partials < max_depth:
            while pos < n and s[pos].isspace():
                pos += 1
            pm = _PY_PARTIAL_RE.match(s, pos)
            if not pm:
                break
            partials += 1
            pos = pm.end()
            while pos < n and (s[pos].isspace() or s[pos] == ","):
                pos += 1
        else:
            return None, False

        if partials > 0:
            # Extract the first top-level argument of the innermost `partial(...)` in one pass.
            start = pos
            depth = 0
            i = pos
            while i < n:
                ch = s[i]
                if ch in ('"', "'"):
                    quote = ch
                    if s[i : i + 3] == quote * 3:
                        end = s.find(quote * 3, i + 3)
                        i = n if end < 0 else end + 3
                        continue
                    i += 1
                    while i < n:
                        if s[i] == "\\":
                            i += 2
                            continue
                        if s[i] == quote:
                            i += 1
                            break
                        i += 1
                    continue
                if ch in "([{":
                    depth += 1
                elif ch in ")]}":
                    if depth == 0:
                        break
                    depth -= 1
                elif ch == "," and depth == 0:
                    break
                i += 1
            s = s[start:i].strip()
            if not s:
                return None, False

        if lm := _PY_LAMBDA_RE.match(s):
            lbody = lm.group(1).strip()
            if cm := _PY_CALL_RE.search(lbody):
                return cm.group(1), True
            return None, True
        return s.split("(", 1)[0].strip(), False

    for rel in py_files:
        lines = file_lines.get(rel) or []
        if not lines:
            continue
        source = "\n".join(lines)

        # Quick check if file has any async dispatch keyword at all.
        has_celery = ".delay(" in source or ".apply_async(" in source
        has_bg = "add_task(" in source
        has_asyncio = (
            "create_task(" in source
            or "ensure_future(" in source
            or "run_in_executor(" in source
            or "to_thread(" in source
        )
        has_exec = ".submit(" in source
        has_thread = "Thread(" in source or "Process(" in source
        if not (has_celery or has_bg or has_asyncio or has_exec or has_thread):
            continue

        # Precompute simple local coroutine assignments `coro = fn(...)` per line for create_task(coro).
        coro_assigns: dict[tuple[str, str], str] = {}
        if has_asyncio:
            for ln, ltxt in enumerate(lines, 1):
                if am := _PY_ASSIGN_CALL_RE.match(ltxt):
                    encl = graph._enclosing_symbol(rel, ln)
                    if encl is not None:
                        coro_assigns[(encl.symbol_id, am.group(1))] = am.group(2)

        def _wire_async(
            caller: Any,
            lineno: int,
            target_expr: str,
            tag: str,
            *,
            confidence: float = 0.88,
            approximate: bool = False,
            _rel: str = rel,
            _lines: list[str] = lines,
        ) -> None:
            dst_id = _resolve_py_symbol(graph, _rel, target_expr, caller=caller, lines=_lines)
            if dst_id and dst_id != caller.symbol_id:
                dst_name = graph.symbols[dst_id].name
                graph.add_bridge_edge(
                    caller.symbol_id,
                    dst_id,
                    "async_task",
                    lineno,
                    confidence=confidence,
                    detail=f"{tag}:{dst_name}",
                    approximate=approximate,
                    upgrade_direct=True,
                )

        if has_celery:
            for m in _PY_CELERY_CALL_RE.finditer(source):
                lineno = source.count("\n", 0, m.start()) + 1
                caller = graph._enclosing_symbol(rel, lineno)
                if caller is not None:
                    _wire_async(caller, lineno, m.group(1), "celery_task", confidence=0.88)

        if has_bg:
            for m in _PY_BG_TASK_RE.finditer(source):
                lineno = source.count("\n", 0, m.start()) + 1
                caller = graph._enclosing_symbol(rel, lineno)
                if caller is not None:
                    _wire_async(caller, lineno, m.group(1), "bg_task", confidence=0.87)

        if has_asyncio:
            for m in _PY_CREATE_TASK_RE.finditer(source):
                lineno = source.count("\n", 0, m.start()) + 1
                caller = graph._enclosing_symbol(rel, lineno)
                if caller is None:
                    continue
                args_txt = _extract_balanced(source, m.end() - 1)
                top = _split_top_level_args(args_txt)
                if not top:
                    continue
                first = top[0].strip()
                if "(" in first:
                    target_expr, approx = _unwrap_callable_expr(first)
                else:
                    target_expr = coro_assigns.get((caller.symbol_id, first), first)
                    approx = False
                if target_expr:
                    _wire_async(
                        caller,
                        lineno,
                        target_expr,
                        "asyncio_task",
                        confidence=0.88,
                        approximate=approx,
                    )

            for m in _PY_EXECUTOR_RE.finditer(source):
                lineno = source.count("\n", 0, m.start()) + 1
                caller = graph._enclosing_symbol(rel, lineno)
                if caller is None:
                    continue
                args_txt = _extract_balanced(source, m.end() - 1)
                top = _split_top_level_args(args_txt)
                if len(top) >= 2:
                    target_expr, approx = _unwrap_callable_expr(top[1])
                    if target_expr:
                        _wire_async(
                            caller,
                            lineno,
                            target_expr,
                            "executor_task",
                            confidence=0.86,
                            approximate=approx,
                        )

        if has_asyncio or has_exec:
            for m in _PY_TO_THREAD_RE.finditer(source):
                lineno = source.count("\n", 0, m.start()) + 1
                caller = graph._enclosing_symbol(rel, lineno)
                if caller is None:
                    continue
                args_txt = _extract_balanced(source, m.end() - 1)
                top = _split_top_level_args(args_txt)
                if top:
                    target_expr, approx = _unwrap_callable_expr(top[0])
                    if target_expr:
                        _wire_async(
                            caller,
                            lineno,
                            target_expr,
                            "executor_task",
                            confidence=0.86,
                            approximate=approx,
                        )

        if has_thread:
            for m in _PY_THREAD_PROC_RE.finditer(source):
                lineno = source.count("\n", 0, m.start()) + 1
                caller = graph._enclosing_symbol(rel, lineno)
                if caller is None:
                    continue
                args_txt = _extract_balanced(source, m.end() - 1)
                top = _split_top_level_args(args_txt)
                raw_target = ""
                for arg in top:
                    if re.match(r"^target\s*=", arg):
                        raw_target = arg.split("=", 1)[1].strip()
                        break
                if not raw_target and len(top) >= 2 and "=" not in top[1]:
                    raw_target = top[1].strip()
                if raw_target:
                    target_expr, approx = _unwrap_callable_expr(raw_target)
                    if target_expr:
                        _wire_async(
                            caller,
                            lineno,
                            target_expr,
                            "thread_task",
                            confidence=0.88,
                            approximate=approx,
                        )


def apply_python_bridges(
    graph: Any,
    *,
    file_lines: dict[str, list[str]],
    syms_by_file: dict[str, list[Any]],
) -> None:
    """Apply Python enterprise bridges (FastAPI, Django Signals, DRF CBVs, async tasks)."""
    py_files = [rel for rel in file_lines if rel.endswith(".py")]
    if not py_files:
        return

    _apply_fastapi_and_flask_bridges(graph, py_files, file_lines, syms_by_file)
    _apply_django_drf_cbv_and_middleware(graph, py_files, file_lines, syms_by_file)
    _apply_django_signals(graph, py_files, file_lines, syms_by_file)
    _apply_python_async_tasks(graph, py_files, file_lines)
