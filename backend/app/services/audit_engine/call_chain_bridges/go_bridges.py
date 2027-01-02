"""Go enterprise call-graph bridges (Echo, Chi, Fiber, Gin, gRPC, closures).

Duck-types ``CallSupergraph`` without importing ``call_chain_engine`` so the
``audit_engine`` module dependency graph remains strictly acyclic.
"""

from __future__ import annotations

import posixpath
import re
from collections import defaultdict
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from typing import Protocol

    class _GoBridgeGraph(Protocol):
        symbols: Mapping[str, Any]
        by_file: Mapping[str, Sequence[str]]
        methods_by_class: Mapping[str, Mapping[str, Sequence[str]]]
        class_impls: Mapping[str, Sequence[str]]
        _di_field_types: Mapping[tuple[str, str], Sequence[str]]

        def _find_preferred_symbol(self, from_file: str, name: str) -> str | None: ...

        def _enclosing_symbol(self, file_path: str, line: int) -> Any: ...

        def _resolve_type_ids(
            self, file_path: str, type_name: str, lang_family: str
        ) -> list[str]: ...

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

_GO_SKIP_CALLS = frozenset(
    {
        "if",
        "for",
        "switch",
        "select",
        "return",
        "defer",
        "func",
        "go",
        "make",
        "new",
        "len",
        "cap",
        "append",
        "copy",
        "close",
        "delete",
        "panic",
        "recover",
        "print",
        "println",
        "complex",
        "real",
        "imag",
        "min",
        "max",
        "clear",
        "String",
        "Error",
        "Close",
        "Context",
        "Query",
        "QueryParam",
        "Param",
        "Params",
        "FormValue",
        "Body",
        "Bind",
        "JSON",
        "Status",
        "SendString",
        "Write",
        "WriteHeader",
        "Sprintf",
        "Errorf",
        "Printf",
        "Println",
        "New",
        "Next",
        "WithContext",
        "Background",
        "TODO",
    }
)

_GRPC_NON_RPC_METHODS = frozenset(
    {
        "String",
        "Error",
        "Close",
        "Init",
        "Start",
        "Stop",
        "Shutdown",
    }
)

_ECHO_HINT_RE = re.compile(r"(?:labstack/echo|\becho\.(?:New|Context|Echo|Group)\b)")

_GO_LAUNCH_RE = re.compile(r"\bgo\s+(?:([A-Za-z_]\w*)\s*\.\s*)?([A-Za-z_]\w*)\s*\(")
_GO_ANON_CLOSURE_RE = re.compile(r"\bgo\s+func\s*\(")
_GO_ERRGROUP_GO_RE = re.compile(r"\b([A-Za-z_]\w*)\.Go\s*\(")
_GO_CALL_EXPR_RE = re.compile(r"\b(?:([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?)\.)?([A-Za-z_]\w*)\s*\(")

_GO_ROUTER_CALL_RE = re.compile(
    r"(?:\b(?P<lhs>[A-Za-z_]\w*)\s*:?=\s*)?"
    r"\b(?P<recv>[A-Za-z_]\w*)"
    r"(?P<with_chain>(?:\.With\s*\([^)]*\))*)"
    r"\.(?P<meth>Use|Group|Route|With|Mount|"
    r"GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|Any|ANY|Handle|Match|Add|"
    r"Get|Post|Put|Patch|Delete|Head|Options|All|Method|MethodFunc|HandleFunc)\s*\("
)
_GO_WITH_CALL_RE = re.compile(r"\.With\s*\(([^)]*)\)")

_GRPC_NEW_SERVER_RE = re.compile(r"(?:\b([A-Za-z_]\w*)\s*:?=\s*)?\bgrpc\.NewServer\s*\(")
_GRPC_INTERCEPTOR_RE = re.compile(
    r"\bgrpc\.(?:UnaryInterceptor|ChainUnaryInterceptor|StreamInterceptor|ChainStreamInterceptor)\s*\("
)
_GRPC_REGISTER_RE = re.compile(r"\b(?:[A-Za-z_]\w*\.)?Register[A-Za-z_]\w*Server\s*\(")
_GO_LOCAL_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*:?=\s*&?(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*(?:\{|\()"
)
_GO_VAR_DECL_RE = re.compile(r"\bvar\s+([A-Za-z_]\w*)\s+\*?(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\b")
_GO_PARAM_SIG_RE = re.compile(r"\bfunc\s*(?:\([^)]*\)\s*)?[A-Za-z_]\w*\s*\(([^)]*)\)")
_GO_RECV_SIG_RE = re.compile(r"\bfunc\s*\(\s*([A-Za-z_]\w*)\s+\*?([A-Za-z_]\w*)\s*\)")
_GO_RET_TYPE_RE = re.compile(r"\)\s*\*?(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*(?:\{|$)")


def _scan_balanced(text: str, open_idx: int, open_ch: str, close_ch: str) -> tuple[str, int]:
    """Return ``(inner_text, close_idx)`` for a balanced delimiter pair, skipping strings/comments."""
    n = len(text)
    if open_idx < 0 or open_idx >= n or text[open_idx] != open_ch:
        return "", open_idx
    depth = 0
    i = open_idx
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                nl = text.find("\n", i + 2)
                i = n if nl < 0 else nl + 1
                continue
            if nxt == "*":
                end = text.find("*/", i + 2)
                i = n if end < 0 else end + 2
                continue
        if ch in ('"', "'"):
            quote = ch
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch == "`":
            end = text.find("`", i + 1)
            i = n if end < 0 else end + 1
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i], i
        i += 1
    return text[open_idx + 1 :], n - 1


def _split_top_level_args(text: str) -> list[str]:
    """Split comma-separated Go arguments at depth 0, respecting strings and nested blocks."""
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            i = n if nl < 0 else nl + 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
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
        if ch == "`":
            end = text.find("`", i + 1)
            if end < 0:
                buf.append(text[i:])
                break
            buf.append(text[i : end + 1])
            i = end + 1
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


def _is_string_literal(expr: str) -> bool:
    s = expr.strip()
    return (len(s) >= 2) and ((s[0] == '"' and s[-1] == '"') or (s[0] == "`" and s[-1] == "`"))


def _find_closure_body(text: str, func_open_paren: int) -> tuple[int, int, str] | None:
    """Given the ``(`` of ``func(...) ... { ... }``, return ``(open_brace, close_brace, body)``."""
    _, close_paren = _scan_balanced(text, func_open_paren, "(", ")")
    brace_idx = text.find("{", close_paren + 1)
    if brace_idx < 0:
        return None
    body, close_brace = _scan_balanced(text, brace_idx, "{", "}")
    return brace_idx, close_brace, body


def _go_pkg_dirs_for_file(graph: Any, rel: str) -> dict[str, set[str]]:
    pkg_dirs: dict[str, set[str]] = defaultdict(set)
    for mod, _imp_name, alias, resolved in graph.imports_by_file.get(rel, ()):
        if not resolved:
            continue
        pkg = alias or (str(mod).strip("/").rsplit("/", 1)[-1] if mod else "")
        if pkg:
            pkg_dirs[pkg].add(posixpath.dirname(resolved))
    return pkg_dirs


def _infer_scope_var_types(
    graph: Any,
    rel: str,
    enclosing_sym: Any | None,
    lines: list[str],
) -> dict[str, list[str]]:
    """Infer Go local/param/receiver variable -> struct type names inside ``enclosing_sym``."""
    var_types: dict[str, list[str]] = defaultdict(list)

    def _add(var: str, tname: str) -> None:
        clean = tname.strip().lstrip("*").rsplit(".", 1)[-1]
        if clean and clean in graph.classes_by_name and clean not in var_types[var]:
            var_types[var].append(clean)

    if enclosing_sym is None:
        return var_types

    if rm := _GO_RECV_SIG_RE.search(enclosing_sym.signature):
        _add(rm.group(1), rm.group(2))
    if pm := _GO_PARAM_SIG_RE.search(enclosing_sym.signature):
        for raw in pm.group(1).split(","):
            toks = raw.strip().split()
            if len(toks) >= 2:
                _add(toks[0], toks[-1])

    body = "\n".join(
        lines[max(0, enclosing_sym.line_start - 1) : min(len(lines), enclosing_sym.line_end)]
    )
    for m in _GO_LOCAL_ASSIGN_RE.finditer(body):
        var, rhs = m.groups()
        if rhs in graph.classes_by_name:
            _add(var, rhs)
        elif rhs.startswith("New") and len(rhs) > 3:
            # Constructor convention `NewFooServer(...)` -> check symbol return type or strip `New`.
            ret_t = _constructor_return_type(graph, rel, rhs)
            if ret_t:
                _add(var, ret_t)
            elif rhs[3:] in graph.classes_by_name:
                _add(var, rhs[3:])
    for m in _GO_VAR_DECL_RE.finditer(body):
        _add(m.group(1), m.group(2))
    return var_types


def _constructor_return_type(graph: Any, rel: str, ctor_name: str) -> str | None:
    sid = graph._find_preferred_symbol(rel, ctor_name)
    if sid and sid in graph.symbols:
        sym = graph.symbols[sid]
        if m := _GO_RET_TYPE_RE.search(sym.signature):
            cand = m.group(1)
            if cand in graph.classes_by_name:
                return cand
    stripped = ctor_name[3:] if ctor_name.startswith("New") and len(ctor_name) > 3 else ""
    if stripped and stripped in graph.classes_by_name:
        return stripped
    return None


def _resolve_go_symbol_in_pkg(
    graph: Any,
    rel: str,
    pkg_name: str,
    sym_name: str,
    pkg_dirs: dict[str, set[str]],
    go_files_by_dir: dict[str, list[str]],
    *,
    kinds: set[str] | None = None,
) -> list[str]:
    dirs = pkg_dirs.get(pkg_name)
    if not dirs:
        return []
    matches: list[str] = []
    for d in dirs:
        for fpath in go_files_by_dir.get(d, ()):
            for sid in graph.by_file.get(fpath, ()):
                sym = graph.symbols[sid]
                if sym.name == sym_name and (kinds is None or sym.kind in kinds):
                    matches.append(sid)
    return matches


def _resolve_go_callable(
    graph: _GoBridgeGraph,
    rel: str,
    expr: str,
    lineno: int,
    lines: list[str],
    pkg_dirs: dict[str, set[str]],
    go_files_by_dir: dict[str, list[str]],
) -> str | None:
    """Resolve a Go handler/middleware/callee expression like ``h.GetUser``, ``mw.Auth()``, or ``Run``."""
    clean = expr.strip()
    if not clean or _is_string_literal(clean) or clean.startswith("func"):
        return None
    # Unwrap simple factory call `mw.AuthMiddleware(cfg)` -> `mw.AuthMiddleware`
    callee_head = clean.split("(", 1)[0].strip()
    if not re.match(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$", callee_head):
        return None

    parts = callee_head.split(".")
    leaf = parts[-1]
    if leaf in _GENERIC_UTILITY_NAMES or leaf in _GO_SKIP_CALLS:
        return None

    if len(parts) == 1:
        # Prefer same-package Go function/method.
        cur_dir = posixpath.dirname(rel)
        for fpath in go_files_by_dir.get(cur_dir, ()):
            for sid in graph.by_file.get(fpath, ()):
                sym = graph.symbols[sid]
                if sym.name == leaf and sym.kind in {"function", "method"}:
                    return sid
        cand = graph._find_preferred_symbol(rel, leaf)
        if cand and graph.symbols[cand].language == "go":
            return cand
        return None

    # Qualified `pkg.Func`, `h.Method`, or `h.svc.Method`
    first = parts[0]
    if len(parts) == 2 and first in pkg_dirs:
        pkg_hits = _resolve_go_symbol_in_pkg(
            graph, rel, first, leaf, pkg_dirs, go_files_by_dir, kinds={"function", "method"}
        )
        if pkg_hits:
            return pkg_hits[0]

    encl = graph._enclosing_symbol(rel, lineno)
    scope_vars = _infer_scope_var_types(graph, rel, encl, lines)
    owner_types = list(scope_vars.get(first, ()))
    if not owner_types and encl is not None and encl.parent_name:
        if (
            first in {"s", "h", "r", "c", "srv", "svc"}
            or (rm := _GO_RECV_SIG_RE.search(encl.signature))
            and rm.group(1) == first
        ):
            owner_types.append(encl.parent_name)

    # Walk intermediate fields like `h.svc.Run` -> resolve `h` type, then field `svc` type.
    if len(parts) >= 3 and owner_types:
        cur_types = owner_types
        for field_name in parts[1:-1]:
            next_types: list[str] = []
            for ot in cur_types:
                for tid in graph._resolve_type_ids(rel, ot, "go"):
                    next_types.extend(graph._di_field_types.get((tid, field_name), ()))
            cur_types = next_types
        owner_types = cur_types

    for ot in owner_types:
        for tid in graph._resolve_type_ids(rel, ot, "go"):
            mids = graph.methods_by_class.get(tid, {}).get(leaf, ())
            if mids:
                return mids[0]
            for sub_id in graph.class_impls.get(tid, ()):
                sub_mids = graph.methods_by_class.get(sub_id, {}).get(leaf, ())
                if sub_mids:
                    return sub_mids[0]

    cand = graph._find_preferred_symbol(rel, leaf)
    if cand and graph.symbols[cand].language == "go":
        return cand
    return None


def _extract_mw_exprs(raw_args: list[str]) -> list[str]:
    out: list[str] = []
    for arg in raw_args:
        s = arg.strip()
        if not s or _is_string_literal(s) or s in {"nil", "true", "false"}:
            continue
        if s.startswith("func"):
            continue
        head = s.split("(", 1)[0].strip()
        if re.match(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$", head):
            leaf = head.rsplit(".", 1)[-1]
            if leaf not in _GENERIC_UTILITY_NAMES and leaf not in _GO_SKIP_CALLS:
                out.append(head)
    return out


def _apply_go_routers(
    graph: Any,
    rel: str,
    source: str,
    lines: list[str],
    pkg_dirs: dict[str, set[str]],
    go_files_by_dir: dict[str, list[str]],
) -> None:
    """Wire Echo, Chi, Fiber, Gin, and net/http route & middleware groups."""
    is_echo = bool(_ECHO_HINT_RE.search(source))
    mounted_subrouters: list[tuple[str, list[str], int]] = []
    registered_handlers_by_encl: dict[str, list[str]] = defaultdict(list)

    def _link_handler_and_mws(
        handler_expr: str,
        mw_exprs: list[str],
        lineno: int,
        handler_offset: int | None = None,
    ) -> None:
        handler_ids: list[str] = []
        clean_handler = handler_expr.strip()
        if clean_handler.startswith("func"):
            # Inline closure handler: resolve direct targets inside closure, else mark enclosing fn.
            open_p = clean_handler.find("(")
            if open_p >= 0:
                res = _find_closure_body(clean_handler, open_p)
                if res is not None:
                    _, _, body = res
                    encl = graph._enclosing_symbol(rel, lineno)
                    for cm in _GO_CALL_EXPR_RE.finditer(body):
                        qual, fn = cm.groups()
                        if fn in _GO_SKIP_CALLS or fn in _GENERIC_UTILITY_NAMES:
                            continue
                        expr_txt = f"{qual}.{fn}" if qual else fn
                        tid = _resolve_go_callable(
                            graph, rel, expr_txt, lineno, lines, pkg_dirs, go_files_by_dir
                        )
                        if (
                            tid
                            and (encl is None or tid != encl.symbol_id)
                            and tid not in handler_ids
                        ):
                            handler_ids.append(tid)
                    if not handler_ids and encl is not None:
                        handler_ids.append(encl.symbol_id)
        else:
            hid = _resolve_go_callable(
                graph, rel, clean_handler, lineno, lines, pkg_dirs, go_files_by_dir
            )
            if hid is not None:
                handler_ids.append(hid)
            else:
                encl = graph._enclosing_symbol(rel, lineno)
                if encl is not None:
                    handler_ids.append(encl.symbol_id)

        encl_sym = graph._enclosing_symbol(rel, lineno)
        for hid in handler_ids:
            graph.symbols[hid].is_entrypoint = True
            if encl_sym is not None and hid not in registered_handlers_by_encl[encl_sym.symbol_id]:
                registered_handlers_by_encl[encl_sym.symbol_id].append(hid)
            for mw_expr in dict.fromkeys(mw_exprs):
                mw_id = _resolve_go_callable(
                    graph, rel, mw_expr, lineno, lines, pkg_dirs, go_files_by_dir
                )
                if mw_id and mw_id != hid:
                    mw_leaf = mw_expr.rsplit(".", 1)[-1]
                    graph.add_bridge_edge(
                        hid,
                        mw_id,
                        "middleware",
                        lineno,
                        confidence=0.9,
                        detail=f"go_mw:{mw_leaf}",
                        record_middleware=True,
                    )

    def _process_block(
        start_off: int,
        end_off: int,
        group_mws: dict[str, list[str]],
        group_parent: dict[str, str] | None = None,
    ) -> None:
        parents: dict[str, str] = dict(group_parent or {})

        def _effective_mws(var_name: str) -> list[str]:
            chain_vars: list[str] = []
            cur: str | None = var_name
            seen: set[str] = set()
            while cur and cur not in seen:
                seen.add(cur)
                chain_vars.append(cur)
                cur = parents.get(cur)
            merged: list[str] = []
            for v in reversed(chain_vars):
                for mw in group_mws.get(v, ()):
                    if mw not in merged:
                        merged.append(mw)
            return merged

        skip_until = start_off
        for m in _GO_ROUTER_CALL_RE.finditer(source, start_off, end_off):
            if m.start() < skip_until:
                continue
            lhs = m.group("lhs")
            recv = m.group("recv")
            with_chain = m.group("with_chain") or ""
            meth = m.group("meth")
            open_paren = m.end() - 1
            args_text, close_paren = _scan_balanced(source, open_paren, "(", ")")
            lineno = source.count("\n", 0, m.start()) + 1

            # Collect any chained `.With(mw1, mw2)` before this call.
            chained_mws: list[str] = []
            if with_chain:
                for wm in _GO_WITH_CALL_RE.finditer(with_chain):
                    chained_mws.extend(_extract_mw_exprs(_split_top_level_args(wm.group(1))))

            base_mws = list(dict.fromkeys([*_effective_mws(recv), *chained_mws]))
            args = _split_top_level_args(args_text)

            if meth == "Use":
                added = _extract_mw_exprs(args)
                for mw_expr in added:
                    if mw_expr not in group_mws[recv]:
                        group_mws[recv].append(mw_expr)
                continue

            if meth == "With":
                if lhs:
                    group_mws[lhs] = list(dict.fromkeys([*base_mws, *_extract_mw_exprs(args)]))
                    if lhs != recv:
                        parents[lhs] = recv
                continue

            if meth == "Group":
                # Chi `r.Group(func(r chi.Router) { ... })` vs Echo/Gin/Fiber `g := e.Group("/p", mws...)`
                if args and args[0].lstrip().startswith("func"):
                    func_pos = source.find("func", open_paren, close_paren)
                    func_paren = source.find("(", func_pos, close_paren) if func_pos >= 0 else -1
                    if func_paren >= 0:
                        param_txt, _ = _scan_balanced(source, func_paren, "(", ")")
                        sub_var = param_txt.strip().split()[0] if param_txt.strip() else recv
                        body_res = _find_closure_body(source, func_paren)
                        if body_res is not None:
                            b_open, b_close, _ = body_res
                            nested_mws: dict[str, list[str]] = defaultdict(list)
                            for k, v in group_mws.items():
                                nested_mws[k] = list(v)
                            nested_mws[sub_var] = list(base_mws)
                            nested_parents = {k: v for k, v in parents.items() if k != sub_var}
                            _process_block(b_open + 1, b_close, nested_mws, nested_parents)
                            skip_until = max(skip_until, close_paren + 1)
                elif lhs:
                    group_mws[lhs] = list(dict.fromkeys([*base_mws, *_extract_mw_exprs(args)]))
                    if lhs != recv:
                        parents[lhs] = recv
                continue

            if meth == "Route":
                # Chi `r.Route("/prefix", func(sub chi.Router) { ... })`
                if len(args) >= 2 and args[1].lstrip().startswith("func"):
                    func_pos = source.find("func", open_paren, close_paren)
                    func_paren = source.find("(", func_pos, close_paren) if func_pos >= 0 else -1
                    if func_paren >= 0:
                        param_txt, _ = _scan_balanced(source, func_paren, "(", ")")
                        sub_var = param_txt.strip().split()[0] if param_txt.strip() else recv
                        body_res = _find_closure_body(source, func_paren)
                        if body_res is not None:
                            b_open, b_close, _ = body_res
                            nested_mws = defaultdict(list)
                            for k, v in group_mws.items():
                                nested_mws[k] = list(v)
                            nested_mws[sub_var] = list(base_mws)
                            nested_parents = {k: v for k, v in parents.items() if k != sub_var}
                            _process_block(b_open + 1, b_close, nested_mws, nested_parents)
                            skip_until = max(skip_until, close_paren + 1)
                continue

            if meth == "Mount":
                # Chi `r.Mount("/sub", SubRouter())`
                if len(args) >= 2 and base_mws:
                    mounted_subrouters.append((args[1], list(base_mws), lineno))
                continue

            # Route registration (Echo / Chi / Fiber / Gin / net/http)
            if not args:
                continue
            if meth in {"Add", "Match", "Method", "MethodFunc"}:
                handler_args = args[2:]
            elif _is_string_literal(args[0]) or len(args) >= 2:
                handler_args = args[1:]
            else:
                handler_args = []
            if not handler_args:
                continue

            if is_echo:
                handler_expr = handler_args[0]
                route_mws = _extract_mw_exprs(handler_args[1:])
            else:
                handler_expr = handler_args[-1]
                route_mws = _extract_mw_exprs(handler_args[:-1])

            _link_handler_and_mws(handler_expr, [*base_mws, *route_mws], lineno)
            if close_paren > open_paren:
                skip_until = max(skip_until, close_paren + 1)

    _process_block(0, len(source), defaultdict(list))

    # Propagate Chi `r.Mount("/sub", subRouter())` middlewares to handlers registered inside `subRouter`.
    for target_expr, mws, lineno in mounted_subrouters:
        sub_id = _resolve_go_callable(
            graph, rel, target_expr, lineno, lines, pkg_dirs, go_files_by_dir
        )
        if not sub_id:
            continue
        for hid in registered_handlers_by_encl.get(sub_id, ()):
            for mw_expr in dict.fromkeys(mws):
                mw_id = _resolve_go_callable(
                    graph, rel, mw_expr, lineno, lines, pkg_dirs, go_files_by_dir
                )
                if mw_id and mw_id != hid:
                    graph.add_bridge_edge(
                        hid,
                        mw_id,
                        "middleware",
                        lineno,
                        confidence=0.86,
                        detail=f"go_mount_mw:{mw_expr.rsplit('.', 1)[-1]}",
                        record_middleware=True,
                    )


def _apply_go_grpc(
    graph: Any,
    rel: str,
    source: str,
    lines: list[str],
    pkg_dirs: dict[str, set[str]],
    go_files_by_dir: dict[str, list[str]],
) -> None:
    """Wire gRPC ``Register*Server(s, impl)`` RPC entrypoints and unary/stream interceptors."""
    if "Register" not in source and "grpc." not in source:
        return

    server_interceptors: dict[str, list[str]] = defaultdict(list)
    encl_interceptors: dict[str, list[str]] = defaultdict(list)
    file_interceptors: list[str] = []

    # 1. Extract interceptors passed directly to `grpc.NewServer(...)`.
    for m in _GRPC_NEW_SERVER_RE.finditer(source):
        srv_var = m.group(1)
        args_text, _ = _scan_balanced(source, m.end() - 1, "(", ")")
        lineno = source.count("\n", 0, m.start()) + 1
        encl = graph._enclosing_symbol(rel, lineno)
        found: list[str] = []
        for im in _GRPC_INTERCEPTOR_RE.finditer(args_text):
            i_args, _ = _scan_balanced(args_text, im.end() - 1, "(", ")")
            found.extend(_extract_mw_exprs(_split_top_level_args(i_args)))
        if found:
            if srv_var:
                server_interceptors[srv_var].extend(found)
            if encl is not None:
                encl_interceptors[encl.symbol_id].extend(found)
            file_interceptors.extend(found)

    # 2. Extract standalone `grpc.UnaryInterceptor(...)` / `ChainUnaryInterceptor(...)` (e.g. opts slice).
    for im in _GRPC_INTERCEPTOR_RE.finditer(source):
        i_args, _ = _scan_balanced(source, im.end() - 1, "(", ")")
        found = _extract_mw_exprs(_split_top_level_args(i_args))
        if not found:
            continue
        lineno = source.count("\n", 0, im.start()) + 1
        encl = graph._enclosing_symbol(rel, lineno)
        if encl is not None:
            for item in found:
                if item not in encl_interceptors[encl.symbol_id]:
                    encl_interceptors[encl.symbol_id].append(item)
        for item in found:
            if item not in file_interceptors:
                file_interceptors.append(item)

    # 3. Resolve `pb.Register*Server(s, impl)` calls.
    for m in _GRPC_REGISTER_RE.finditer(source):
        args_text, _ = _scan_balanced(source, m.end() - 1, "(", ")")
        args = _split_top_level_args(args_text)
        if len(args) < 2:
            continue
        srv_var = args[0].strip()
        impl_expr = args[1].strip()
        lineno = source.count("\n", 0, m.start()) + 1
        encl = graph._enclosing_symbol(rel, lineno)

        # Resolve impl_expr to struct type name(s).
        struct_cids: list[str] = []
        # Case A: `&pkg.ImplStruct{...}` or `ImplStruct{...}`
        lit_m = re.match(r"^&?\s*(?:([A-Za-z_]\w*)\.)?([A-Za-z_]\w*)\s*\{", impl_expr)
        # Case B: `pkg.NewImplStruct(...)` or `NewImplStruct(...)`
        ctor_m = re.match(r"^(?:([A-Za-z_]\w*)\.)?([A-Za-z_]\w*)\s*\(", impl_expr)
        # Case C: bare identifier `impl`
        var_m = re.match(r"^&?\s*([A-Za-z_]\w*)$", impl_expr)

        type_candidates: list[tuple[str | None, str]] = []
        if lit_m:
            type_candidates.append((lit_m.group(1), lit_m.group(2)))
        elif ctor_m:
            pkg_q, fn_name = ctor_m.groups()
            ret_t = _constructor_return_type(graph, rel, fn_name)
            if ret_t:
                type_candidates.append((pkg_q, ret_t))
        elif var_m:
            var_name = var_m.group(1)
            scope_vars = _infer_scope_var_types(graph, rel, encl, lines)
            for tname in scope_vars.get(var_name, ()):
                type_candidates.append((None, tname))

        for pkg_q, tname in type_candidates:
            if pkg_q and pkg_q in pkg_dirs:
                pkg_structs = _resolve_go_symbol_in_pkg(
                    graph, rel, pkg_q, tname, pkg_dirs, go_files_by_dir, kinds={"struct"}
                )
                for cid in pkg_structs:
                    if cid not in struct_cids:
                        struct_cids.append(cid)
            if not struct_cids:
                for cid in graph._resolve_type_ids(rel, tname, "go"):
                    if graph.symbols[cid].kind == "struct" and cid not in struct_cids:
                        struct_cids.append(cid)

        if not struct_cids:
            continue

        interceptors = list(server_interceptors.get(srv_var, ()))
        if not interceptors and encl is not None:
            interceptors = list(encl_interceptors.get(encl.symbol_id, ()))
        if not interceptors:
            interceptors = list(file_interceptors)
        interceptors = list(dict.fromkeys(interceptors))

        resolved_mws: list[tuple[str, str]] = []
        for mw_expr in interceptors:
            mw_id = _resolve_go_callable(
                graph, rel, mw_expr, lineno, lines, pkg_dirs, go_files_by_dir
            )
            if mw_id:
                resolved_mws.append((mw_expr.rsplit(".", 1)[-1], mw_id))

        for cid in struct_cids:
            for mname, mids in graph.methods_by_class.get(cid, {}).items():
                if (
                    not mname
                    or not mname[0].isupper()
                    or mname.startswith("mustEmbed")
                    or mname in _GRPC_NON_RPC_METHODS
                ):
                    continue
                for mid in mids:
                    msym = graph.symbols[mid]
                    if msym.is_declaration:
                        continue
                    msym.is_entrypoint = True
                    for mw_leaf, mw_id in resolved_mws:
                        if mw_id != mid:
                            graph.add_bridge_edge(
                                mid,
                                mw_id,
                                "middleware",
                                lineno,
                                confidence=0.88,
                                detail=f"grpc_interceptor:{mw_leaf}",
                                record_middleware=True,
                            )


def _apply_go_async_closures(
    graph: Any,
    rel: str,
    source: str,
    lines: list[str],
    pkg_dirs: dict[str, set[str]],
    go_files_by_dir: dict[str, list[str]],
) -> None:
    """Wire named goroutines, anonymous ``go func()`` closures, and ``errgroup.Go`` tasks."""
    # 1. Named goroutines (`go fn(...)` / `go obj.Method(...)`)
    for lineno, line_text in enumerate(lines, 1):
        for m in _GO_LAUNCH_RE.finditer(line_text):
            qual, fn_name = m.groups()
            if fn_name == "func" or fn_name in _GENERIC_UTILITY_NAMES:
                continue
            caller = graph._enclosing_symbol(rel, lineno)
            if caller is None:
                continue
            expr = f"{qual}.{fn_name}" if qual else fn_name
            dst_id = _resolve_go_callable(
                graph, rel, expr, lineno, lines, pkg_dirs, go_files_by_dir
            )
            if dst_id and dst_id != caller.symbol_id:
                graph.add_bridge_edge(
                    caller.symbol_id,
                    dst_id,
                    "async_task",
                    lineno,
                    confidence=0.88,
                    detail=f"goroutine:{fn_name}",
                    upgrade_direct=True,
                )

    def _link_closure_targets(
        caller: Any,
        body_open_offset: int,
        body_close_offset: int,
        body_text: str,
        kind_tag: str,
    ) -> None:
        start_line = source.count("\n", 0, body_open_offset) + 1
        end_line = source.count("\n", 0, body_close_offset) + 1
        seen_dsts: set[str] = set()

        # First capture any calls inside the closure already resolved by CodeIndex / DI.
        for edge in list(graph.out_edges.get(caller.symbol_id, ())):
            if (
                start_line <= edge.line <= end_line
                and edge.edge_kind in {"direct", "di_binding"}
                and edge.dst_id != caller.symbol_id
            ):
                dst_name = graph.symbols[edge.dst_id].name
                seen_dsts.add(edge.dst_id)
                graph.add_bridge_edge(
                    caller.symbol_id,
                    edge.dst_id,
                    "async_task",
                    edge.line,
                    confidence=0.80,
                    detail=f"{kind_tag}:{dst_name}",
                    approximate=True,
                    upgrade_direct=True,
                )

        # Also scan call expressions inside the closure body directly.
        for cm in _GO_CALL_EXPR_RE.finditer(body_text):
            qual, fn = cm.groups()
            if fn in _GO_SKIP_CALLS or fn in _GENERIC_UTILITY_NAMES:
                continue
            call_line = start_line + body_text.count("\n", 0, cm.start())
            expr = f"{qual}.{fn}" if qual else fn
            dst_id = _resolve_go_callable(
                graph, rel, expr, call_line, lines, pkg_dirs, go_files_by_dir
            )
            if dst_id and dst_id != caller.symbol_id and dst_id not in seen_dsts:
                seen_dsts.add(dst_id)
                graph.add_bridge_edge(
                    caller.symbol_id,
                    dst_id,
                    "async_task",
                    call_line,
                    confidence=0.80,
                    detail=f"{kind_tag}:{fn}",
                    approximate=True,
                    upgrade_direct=True,
                )

    # 2. Anonymous goroutine closures: `go func(...) { target(...) }(...)`
    for m in _GO_ANON_CLOSURE_RE.finditer(source):
        lineno = source.count("\n", 0, m.start()) + 1
        caller = graph._enclosing_symbol(rel, lineno)
        if caller is None:
            continue
        res = _find_closure_body(source, m.end() - 1)
        if res is not None:
            b_open, b_close, body = res
            _link_closure_targets(caller, b_open, b_close, body, "go_closure")

    # 3. `errgroup.Group.Go(...)`: closure `g.Go(func() error { ... })` or direct ref `g.Go(fn)`
    for m in _GO_ERRGROUP_GO_RE.finditer(source):
        lineno = source.count("\n", 0, m.start()) + 1
        caller = graph._enclosing_symbol(rel, lineno)
        if caller is None:
            continue
        open_paren = m.end() - 1
        args_text, close_paren = _scan_balanced(source, open_paren, "(", ")")
        stripped = args_text.strip()
        if not stripped:
            continue
        if stripped.startswith("func"):
            func_pos = source.find("func", open_paren, close_paren)
            func_paren = source.find("(", func_pos, close_paren) if func_pos >= 0 else -1
            if func_paren >= 0:
                res = _find_closure_body(source, func_paren)
                if res is not None:
                    b_open, b_close, body = res
                    _link_closure_targets(caller, b_open, b_close, body, "errgroup_closure")
        else:
            dst_id = _resolve_go_callable(
                graph, rel, stripped, lineno, lines, pkg_dirs, go_files_by_dir
            )
            if dst_id and dst_id != caller.symbol_id:
                dst_name = graph.symbols[dst_id].name
                graph.add_bridge_edge(
                    caller.symbol_id,
                    dst_id,
                    "async_task",
                    lineno,
                    confidence=0.86,
                    detail=f"errgroup:{dst_name}",
                    upgrade_direct=True,
                )


def apply_go_bridges(
    graph: Any,
    *,
    file_lines: dict[str, list[str]],
    syms_by_file: dict[str, list[Any]],
) -> None:
    """Apply Go enterprise bridges (Echo/Chi/Fiber/Gin routers, gRPC, goroutine/errgroup closures)."""
    go_files = [rel for rel in file_lines if rel.endswith(".go")]
    if not go_files:
        return

    go_files_by_dir: dict[str, list[str]] = defaultdict(list)
    for rel in go_files:
        go_files_by_dir[posixpath.dirname(rel)].append(rel)

    for rel in go_files:
        lines = file_lines.get(rel) or []
        if not lines:
            continue
        source = "\n".join(lines)
        pkg_dirs = _go_pkg_dirs_for_file(graph, rel)
        _apply_go_routers(graph, rel, source, lines, pkg_dirs, go_files_by_dir)
        _apply_go_grpc(graph, rel, source, lines, pkg_dirs, go_files_by_dir)
        _apply_go_async_closures(graph, rel, source, lines, pkg_dirs, go_files_by_dir)
