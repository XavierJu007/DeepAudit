"""Event bus emit/subscribe, JS/TS callback/timer, JVM async, and Laravel/Spring discovery."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from ..models import (
    _EVENT_EMIT_RE,
    _EVENT_LISTEN_RE,
    _JS_CALL_RE,
    _JS_THEN_RE,
    _JS_TIMER_RE,
    _JVM_ASYNC_METHOD_REF_RE,
    _LARAVEL_MW_RE,
    _LARAVEL_ROUTE_RE,
    _SKIP_JS_CB_CALLEES,
    _SPRING_EVENT_ANN_RE,
    _SPRING_FILTER_BASE_RE,
    _SPRING_PUB_NEW_RE,
    _SPRING_PUB_VAR_RE,
    _SPRING_ROUTE_DECORATOR_RE,
    GENERIC_UTILITY_NAMES,
    _strip_generics,
    _strip_php_type,
)
from . import _br_attr

if TYPE_CHECKING:
    from .symbol_lookup import _BridgeHost


def collect_events_async_and_filters(
    host: _BridgeHost,
    rel: str,
    lang: str,
    source: str,
    lines: list[str],
    sids: list[str],
    local_classes: dict[str, str],
    var_types: dict[tuple[str, str], list[str]],
    emitters: dict[str, list[tuple[str, int]]],
    listeners: dict[str, list[tuple[str, int]]],
    spring_emitters: dict[str, list[tuple[str, int]]],
    spring_listeners: dict[str, list[tuple[str, int]]],
    spring_async_ids: set[str],
    spring_filter_mids: list[str],
) -> None:
    """Collect literal event bus pairs, async/callback edges, and Laravel/Spring metadata."""
    generic_names = _br_attr("GENERIC_UTILITY_NAMES", GENERIC_UTILITY_NAMES)
    strip_generics_fn = _br_attr("_strip_generics", _strip_generics)

    for lineno, line_text in enumerate(lines, 1):
        for m in _EVENT_EMIT_RE.finditer(line_text):
            topic = m.group(1).strip()
            caller = host._enclosing_symbol(rel, lineno)
            if topic and caller:
                emitters[topic].append((caller.symbol_id, lineno))
        for m in _EVENT_LISTEN_RE.finditer(line_text):
            topic = m.group(1).strip()
            cb = m.group(2)
            if not topic:
                continue
            target_sid = None
            if cb:
                cb_name = cb.rsplit(".", 1)[-1]
                target_sid = host._find_preferred_symbol(rel, cb_name)
            if target_sid is None:
                encl = host._enclosing_symbol(rel, lineno)
                target_sid = encl.symbol_id if encl else None
            if target_sid:
                listeners[topic].append((target_sid, lineno))

        # JS/TS promises, timers, and callback identifiers passed to helpers.
        if lang in {"javascript", "typescript"}:
            caller = host._enclosing_symbol(rel, lineno)
            if caller is not None:
                for m in _JS_THEN_RE.finditer(line_text):
                    cb_name = m.group(1).rsplit(".", 1)[-1]
                    if cb_name in generic_names or cb_name in {"function", "async"}:
                        continue
                    dst_id = host._find_preferred_symbol(rel, cb_name)
                    if (
                        dst_id
                        and dst_id != caller.symbol_id
                        and host.symbols[dst_id].kind in {"function", "method"}
                    ):
                        host._upgrade_or_add_edge(
                            caller.symbol_id,
                            dst_id,
                            "callback",
                            lineno,
                            confidence=0.85,
                            detail=f"promise_cb:{cb_name}",
                        )
                for m in _JS_TIMER_RE.finditer(line_text):
                    cb_name = m.group(1).rsplit(".", 1)[-1]
                    if cb_name in generic_names or cb_name in {"function", "async"}:
                        continue
                    dst_id = host._find_preferred_symbol(rel, cb_name)
                    if (
                        dst_id
                        and dst_id != caller.symbol_id
                        and host.symbols[dst_id].kind in {"function", "method"}
                    ):
                        host._upgrade_or_add_edge(
                            caller.symbol_id,
                            dst_id,
                            "async_task",
                            lineno,
                            confidence=0.85,
                            detail=f"js_timer:{cb_name}",
                        )
                imported_js = {res for _, _, _, res in host.imports_by_file.get(rel, ()) if res}
                for m in _JS_CALL_RE.finditer(line_text):
                    callee_bare = m.group(1).rsplit(".", 1)[-1]
                    if callee_bare in _SKIP_JS_CB_CALLEES:
                        continue
                    for raw_arg in m.group(2).split(","):
                        arg_tok = raw_arg.strip()
                        if (
                            not re.match(r"^[A-Za-z_$][\w$]*$", arg_tok)
                            or arg_tok in generic_names
                            or arg_tok in {"req", "res", "next", "err", "error", "data"}
                        ):
                            continue
                        for cand in host.by_name.get(arg_tok, ()):
                            csym = host.symbols[cand]
                            if (
                                cand != caller.symbol_id
                                and csym.kind in {"function", "method"}
                                and csym.family == caller.family
                                and (csym.file_path == rel or csym.file_path in imported_js)
                            ):
                                host._upgrade_or_add_edge(
                                    caller.symbol_id,
                                    cand,
                                    "callback",
                                    lineno,
                                    confidence=0.72,
                                    detail=f"callback:{arg_tok}",
                                )
                                break

        # Java/Kotlin Spring publishEvent(...) & CompletableFuture/executor async refs.
        elif lang in {"java", "kotlin"}:
            for m in _SPRING_PUB_NEW_RE.finditer(line_text):
                caller = host._enclosing_symbol(rel, lineno)
                if caller is not None:
                    spring_emitters[m.group(1)].append((caller.symbol_id, lineno))
            for m in _SPRING_PUB_VAR_RE.finditer(line_text):
                caller = host._enclosing_symbol(rel, lineno)
                if caller is not None:
                    for tname in var_types.get((caller.symbol_id, m.group(1)), ()):
                        spring_emitters[tname].append((caller.symbol_id, lineno))
            for m in _JVM_ASYNC_METHOD_REF_RE.finditer(line_text):
                caller = host._enclosing_symbol(rel, lineno)
                if caller is None:
                    continue
                target_owner, method_name = m.groups()
                jvm_dst_id: str | None = None
                if target_owner == "this" and caller.parent_name:
                    owner_cid = local_classes.get(caller.parent_name)
                    if owner_cid:
                        mids = host.methods_by_class.get(owner_cid, {}).get(method_name, ())
                        jvm_dst_id = mids[0] if mids else None
                if jvm_dst_id is None:
                    owner_types = var_types.get((caller.symbol_id, target_owner), [])
                    if (
                        not owner_types
                        and caller.parent_name
                        and caller.parent_name in local_classes
                    ):
                        owner_types = list(
                            host._di_field_types.get(
                                (local_classes[caller.parent_name], target_owner), ()
                            )
                        )
                    if not owner_types and target_owner in host.classes_by_name:
                        owner_types = [target_owner]
                    for ot in owner_types:
                        for tid in host._resolve_type_ids(rel, ot, caller.family):
                            mids = host.methods_by_class.get(tid, {}).get(method_name, ())
                            if mids:
                                jvm_dst_id = mids[0]
                                break
                        if jvm_dst_id:
                            break
                if jvm_dst_id is None:
                    jvm_dst_id = host._find_preferred_symbol(rel, method_name)
                if jvm_dst_id and jvm_dst_id != caller.symbol_id:
                    host._upgrade_or_add_edge(
                        caller.symbol_id,
                        jvm_dst_id,
                        "async_task",
                        lineno,
                        confidence=0.88,
                        detail=f"jvm_async:{target_owner}::{method_name}",
                    )

    # File-level framework middleware & Spring @Async / @EventListener discovery.
    if lang == "php" and "Route::" in source:
        for rm in _LARAVEL_ROUTE_RE.finditer(source):
            stmt = rm.group(1)
            lineno = source.count("\n", 0, rm.start()) + 1
            route_id = None
            if arr_m := re.search(
                r"\[\s*\\?([A-Za-z_\\][\w\\]*)::class\s*,\s*['\"]([A-Za-z_]\w*)['\"]\s*\]",
                stmt,
            ):
                ctrl_name = _strip_php_type(arr_m.group(1))
                meth_name = arr_m.group(2)
                for cid in host.classes_by_name.get(ctrl_name, ()):
                    mids = host.methods_by_class.get(cid, {}).get(meth_name, ())
                    if mids:
                        route_id = mids[0]
                        break
            elif str_m := re.search(r"['\"]([A-Za-z_\\][\w\\]*)@([A-Za-z_]\w*)['\"]", stmt):
                ctrl_name = _strip_php_type(str_m.group(1))
                meth_name = str_m.group(2)
                for cid in host.classes_by_name.get(ctrl_name, ()):
                    mids = host.methods_by_class.get(cid, {}).get(meth_name, ())
                    if mids:
                        route_id = mids[0]
                        break
            if route_id is not None:
                host.symbols[route_id].is_entrypoint = True
                for mw_m in _LARAVEL_MW_RE.finditer(stmt):
                    for raw_mw in re.findall(r"['\"]([A-Za-z_][\w.:-]*)['\"]", mw_m.group(1)):
                        mw_tok = raw_mw.split(":", 1)[0].rsplit(".", 1)[-1]
                        if mw_tok:
                            host._link_middleware_target(route_id, rel, mw_tok, lineno)

    elif lang in {"java", "kotlin"}:
        for sid in sids:
            sym = host.symbols[sid]
            if sym.kind in {"class", "interface"}:
                if _SPRING_FILTER_BASE_RE.search(sym.signature):
                    for mname in ("preHandle", "doFilterInternal", "doFilter"):
                        spring_filter_mids.extend(host.methods_by_class.get(sid, {}).get(mname, ()))
            elif sym.kind in {"method", "function"}:
                dec_blob = " ".join(str(d) for d in sym.decorators) + "\n" + sym.signature
                if _SPRING_ROUTE_DECORATOR_RE.search(dec_blob):
                    sym.is_entrypoint = True
                if "@Async" in dec_blob:
                    spring_async_ids.add(sid)
                ev_m = _SPRING_EVENT_ANN_RE.search(dec_blob)
                if ev_m:
                    ev_type = ev_m.group(1)
                    if not ev_type:
                        if paren := re.search(
                            r"\(([^)]*)\)",
                            re.sub(r"@[A-Za-z_]\w*\s*\([^)]*\)", "", sym.signature),
                        ):
                            first_param = paren.group(1).split(",", 1)[0].strip().split()
                            if first_param:
                                ev_type = strip_generics_fn(first_param[0])
                    if ev_type and re.match(r"^[A-Z][A-Za-z0-9_]*$", ev_type):
                        spring_listeners[ev_type].append((sid, sym.line_start))
