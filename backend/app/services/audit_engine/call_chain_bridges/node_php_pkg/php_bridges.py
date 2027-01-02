"""PHP ThinkPHP and Laravel enterprise call-chain bridges."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from .constants import (
    _LARAVEL_AUTH_MW_RE,
    _LARAVEL_BUS_CHAIN_RE,
    _LARAVEL_BUS_DISPATCH_RE,
    _LARAVEL_CTRL_MW_RE,
    _LARAVEL_EVENT_CALL_RE,
    _LARAVEL_EVENT_LISTEN_RE,
    _LARAVEL_JOB_STATIC_DISPATCH_RE,
    _LARAVEL_KERNEL_ALIAS_RE,
    _LARAVEL_LISTEN_MAP_RE,
    _PHP_NEW_CLASS_RE,
    _PHP_TYPE_HINT_RE,
    _PHP_VAR_NEW_RE,
)
from .helpers import (
    _add_edge,
    _add_guard,
    _extract_balanced_parens,
    _np_attr,
    _parse_php_middleware_targets,
    _parse_php_string_list,
    _resolve_php_class_id,
    _resolve_php_method_id,
    _split_top_level_args,
    _strip_php_type,
    _strip_quotes,
)
from .php_routes_sql import (
    _collect_php_sanitizer_guards,
    _process_php_routes,
    _process_thinkphp_dynamic_sql,
)


def _collect_laravel_pass_a(
    graph: Any,
    php_files: list[tuple[str, list[Any], list[str]]],
    *,
    kernel_mw_aliases: dict[str, str],
    laravel_event_listeners: dict[str, list[tuple[str, bool, str]]],
    autodiscover_listeners: dict[str, list[str]],
) -> None:
    """Pass A: collect Kernel aliases, EventServiceProvider::$listen, Event::listen, auto-discovery."""
    strip_php_type = _np_attr("_strip_php_type", _strip_php_type)
    strip_quotes = _np_attr("_strip_quotes", _strip_quotes)
    extract_balanced_parens = _np_attr("_extract_balanced_parens", _extract_balanced_parens)
    split_top_level_args = _np_attr("_split_top_level_args", _split_top_level_args)
    resolve_php_method_id = _np_attr("_resolve_php_method_id", _resolve_php_method_id)

    for rel, syms, lines in php_files:
        source = "\n".join(lines)

        if "Middleware" in source or "Kernel" in rel:
            for alias, cls_ref in _LARAVEL_KERNEL_ALIAS_RE.findall(source):
                kernel_mw_aliases[alias] = strip_php_type(cls_ref)

        # EventServiceProvider::$listen = [ Event::class => [ Listener::class, ... ] ]
        if "$listen" in source:
            for ev_cls_raw, listener_block in _LARAVEL_LISTEN_MAP_RE.findall(source):
                ev_cls = strip_php_type(ev_cls_raw)
                for l_cls_raw in re.findall(r"\\?([A-Za-z_\\][\w\\]*)::class", listener_block):
                    l_cls = strip_php_type(l_cls_raw)
                    mid = resolve_php_method_id(
                        graph, rel, l_cls, "handle", fallback_methods=("__invoke",)
                    )
                    if mid:
                        laravel_event_listeners[ev_cls].append((mid, False, l_cls))

        # Event::listen(...)
        for m in _LARAVEL_EVENT_LISTEN_RE.finditer(source):
            lineno = source.count("\n", 0, m.start()) + 1
            args_text, _ = extract_balanced_parens(source, m.end() - 1)
            args = split_top_level_args(args_text)
            if len(args) < 2:
                continue
            ev_arg = args[0].strip()
            listener_arg = args[1].strip()

            ev_key = ""
            if cls_m := re.search(r"\\?([A-Za-z_\\][\w\\]*)::class", ev_arg):
                ev_key = strip_php_type(cls_m.group(1))
            elif re.match(r"""^['"][^'"]+['"]$""", ev_arg):
                ev_key = strip_quotes(ev_arg).strip()
            if not ev_key:
                continue

            # Listener can be Listener::class, [Listener::class, 'method'], [L1::class, L2::class],
            # 'Listener@method', or closure `function (...) { ... }`.
            if pair_m := re.fullmatch(
                r"\[\s*\\?([A-Za-z_\\][\w\\]*)::class\s*,\s*['\"]([A-Za-z_]\w*)['\"]\s*\]",
                listener_arg,
            ):
                l_cls = strip_php_type(pair_m.group(1))
                l_meth = pair_m.group(2)
                mid = resolve_php_method_id(graph, rel, l_cls, l_meth)
                if mid:
                    laravel_event_listeners[ev_key].append((mid, False, f"{l_cls}::{l_meth}"))
            elif "::class" in listener_arg:
                for l_cls_raw in re.findall(r"\\?([A-Za-z_\\][\w\\]*)::class", listener_arg):
                    l_cls = strip_php_type(l_cls_raw)
                    mid = resolve_php_method_id(
                        graph, rel, l_cls, "handle", fallback_methods=("__invoke",)
                    )
                    if mid:
                        laravel_event_listeners[ev_key].append((mid, False, l_cls))
            elif at_m := re.search(
                r"""['"]\\?([A-Za-z_\\][\w\\]*)@([A-Za-z_]\w*)['"]""", listener_arg
            ):
                l_cls = strip_php_type(at_m.group(1))
                l_meth = at_m.group(2)
                mid = resolve_php_method_id(graph, rel, l_cls, l_meth)
                if mid:
                    laravel_event_listeners[ev_key].append((mid, False, f"{l_cls}::{l_meth}"))
            elif str_cls_m := re.fullmatch(r"""['"]\\?([A-Za-z_\\][\w\\]*)['"]""", listener_arg):
                l_cls = strip_php_type(str_cls_m.group(1))
                mid = resolve_php_method_id(
                    graph, rel, l_cls, "handle", fallback_methods=("__invoke",)
                )
                if mid:
                    laravel_event_listeners[ev_key].append((mid, False, l_cls))
            elif re.match(r"^(?:static\s+)?(?:function|fn)\b", listener_arg):
                encl = graph._enclosing_symbol(rel, lineno)
                if encl is not None:
                    laravel_event_listeners[ev_key].append((encl.symbol_id, True, "closure"))

        # Auto-discovery candidates: class method `handle(FooEvent $event)`
        for sym in syms:
            if sym.kind == "method" and sym.name == "handle" and not sym.is_declaration:
                if paren := re.search(r"\(([^)]*)\)", sym.signature):
                    for raw_t in _PHP_TYPE_HINT_RE.findall(paren.group(1)):
                        ev_t = strip_php_type(raw_t)
                        if ev_t and ev_t not in {"Request", "Closure", "Throwable", "Exception"}:
                            if sym.symbol_id not in autodiscover_listeners[ev_t]:
                                autodiscover_listeners[ev_t].append(sym.symbol_id)


def _collect_laravel_dispatches(
    graph: Any,
    rel: str,
    syms: list[Any],
    lines: list[str],
    *,
    laravel_event_listeners: dict[str, list[tuple[str, bool, str]]],
    autodiscover_listeners: dict[str, list[str]],
    laravel_job_dispatchers: list[tuple[str, str, int, str]],
    laravel_event_dispatchers: list[tuple[str, str, int, str]],
) -> None:
    """Collect Laravel ``Job::dispatch*``, ``Bus::dispatch*``, ``Bus::chain``, and event calls."""
    strip_php_type = _np_attr("_strip_php_type", _strip_php_type)
    strip_quotes = _np_attr("_strip_quotes", _strip_quotes)
    extract_balanced_parens = _np_attr("_extract_balanced_parens", _extract_balanced_parens)
    split_top_level_args = _np_attr("_split_top_level_args", _split_top_level_args)
    resolve_php_method_id = _np_attr("_resolve_php_method_id", _resolve_php_method_id)

    for sym in syms:
        if sym.kind not in {"function", "method", "route"} or sym.is_declaration:
            continue
        start_idx = max(0, sym.line_start - 1)
        end_idx = min(len(lines), sym.line_end)
        sym_body = "\n".join(lines[start_idx:end_idx])
        local_new_types: dict[str, str] = {}
        for vname, raw_cls in _PHP_VAR_NEW_RE.findall(sym_body):
            local_new_types[vname] = strip_php_type(raw_cls)

        # Static Foo::dispatch(...) — distinguish Jobs (have handle) vs Events (have listeners).
        for dm in _LARAVEL_JOB_STATIC_DISPATCH_RE.finditer(sym_body):
            cls_name = dm.group(1)
            if cls_name in {"Bus", "Event", "Queue"}:
                continue
            lineno = sym.line_start + sym_body.count("\n", 0, dm.start())
            if resolve_php_method_id(
                graph, rel, cls_name, "handle", fallback_methods=("__invoke",)
            ):
                laravel_job_dispatchers.append((sym.symbol_id, rel, lineno, cls_name))
            elif cls_name in laravel_event_listeners or cls_name in autodiscover_listeners:
                laravel_event_dispatchers.append((sym.symbol_id, rel, lineno, cls_name))

        # Bus::dispatch(...) / Queue::push(...) / dispatch(...) / $this->dispatch(...)
        for bm in _LARAVEL_BUS_DISPATCH_RE.finditer(sym_body):
            lineno = sym.line_start + sym_body.count("\n", 0, bm.start())
            args_text, _ = extract_balanced_parens(sym_body, bm.end() - 1)
            args = split_top_level_args(args_text)
            if not args:
                continue
            arg0 = args[0].strip()
            job_cls = ""
            if new_m := _PHP_NEW_CLASS_RE.search(arg0):
                job_cls = strip_php_type(new_m.group(1))
            elif cls_m := re.search(r"\\?([A-Za-z_\\][\w\\]*)::class", arg0):
                job_cls = strip_php_type(cls_m.group(1))
            elif var_m := re.fullmatch(r"\$([A-Za-z_]\w*)", arg0):
                job_cls = local_new_types.get(var_m.group(1), "")
            if job_cls:
                laravel_job_dispatchers.append((sym.symbol_id, rel, lineno, job_cls))

        # Bus::chain([new JobA(...), new JobB(...)])
        for cm in _LARAVEL_BUS_CHAIN_RE.finditer(sym_body):
            lineno = sym.line_start + sym_body.count("\n", 0, cm.start())
            for raw_cls in _PHP_NEW_CLASS_RE.findall(cm.group(1)):
                laravel_job_dispatchers.append(
                    (sym.symbol_id, rel, lineno, strip_php_type(raw_cls))
                )

        # event(new FooEvent(...)) / Event::dispatch(new FooEvent(...)) / Event::dispatch('topic')
        for em in _LARAVEL_EVENT_CALL_RE.finditer(sym_body):
            lineno = sym.line_start + sym_body.count("\n", 0, em.start())
            args_text, _ = extract_balanced_parens(sym_body, em.end() - 1)
            args = split_top_level_args(args_text)
            if not args:
                continue
            arg0 = args[0].strip()
            ev_key = ""
            if new_m := _PHP_NEW_CLASS_RE.search(arg0):
                ev_key = strip_php_type(new_m.group(1))
            elif var_m := re.fullmatch(r"\$([A-Za-z_]\w*)", arg0):
                ev_key = local_new_types.get(var_m.group(1), "")
            elif re.match(r"""^['"][^'"]+['"]$""", arg0):
                ev_key = strip_quotes(arg0).strip()
            if ev_key:
                laravel_event_dispatchers.append((sym.symbol_id, rel, lineno, ev_key))


def _process_laravel_controller_middleware(
    graph: Any,
    rel: str,
    syms: list[Any],
    lines: list[str],
    *,
    kernel_mw_aliases: dict[str, str],
) -> None:
    """Wire Laravel Controller ``__construct`` ``$this->middleware(...)`` respecting ``only``/``except``."""
    extract_balanced_parens = _np_attr("_extract_balanced_parens", _extract_balanced_parens)
    parse_php_string_list = _np_attr("_parse_php_string_list", _parse_php_string_list)
    parse_php_middleware_targets = _np_attr(
        "_parse_php_middleware_targets", _parse_php_middleware_targets
    )
    resolve_php_method_id = _np_attr("_resolve_php_method_id", _resolve_php_method_id)
    resolve_php_class_id = _np_attr("_resolve_php_class_id", _resolve_php_class_id)
    add_edge = _np_attr("_add_edge", _add_edge)
    add_guard = _np_attr("_add_guard", _add_guard)

    local_classes = {sym.name: sym.symbol_id for sym in syms if sym.kind in {"class", "interface"}}
    for _cname, cid in local_classes.items():
        ctors = graph.methods_by_class.get(cid, {}).get("__construct", ())
        if not ctors:
            continue
        action_mids = [
            mid
            for mname, mlist in graph.methods_by_class.get(cid, {}).items()
            if not mname.startswith("__")
            for mid in mlist
            if not graph.symbols[mid].is_declaration
        ]
        if not action_mids:
            continue

        for ctor_id in ctors:
            csym = graph.symbols[ctor_id]
            ctor_body = "\n".join(
                lines[max(0, csym.line_start - 1) : min(len(lines), csym.line_end)]
            )
            for mwm in _LARAVEL_CTRL_MW_RE.finditer(ctor_body):
                lineno = csym.line_start + ctor_body.count("\n", 0, mwm.start())
                args_text, close_idx = extract_balanced_parens(ctor_body, mwm.end() - 1)
                semi_idx = ctor_body.find(";", close_idx)
                tail = ctor_body[close_idx : semi_idx if semi_idx >= 0 else close_idx + 160]

                only_set: set[str] | None = None
                except_set: set[str] = set()
                if only_m := re.search(r"->only\s*\(([^)]+)\)", tail):
                    only_set = set(parse_php_string_list(only_m.group(1)))
                if exc_m := re.search(r"->except\s*\(([^)]+)\)", tail):
                    except_set = set(parse_php_string_list(exc_m.group(1)))

                targets = parse_php_middleware_targets(args_text)
                if not targets:
                    continue

                for action_mid in action_mids:
                    action_sym = graph.symbols[action_mid]
                    if only_set is not None and action_sym.name not in only_set:
                        continue
                    if action_sym.name in except_set:
                        continue

                    for mw_tok, is_cls in targets:
                        base_tok = mw_tok.split(":", 1)[0]
                        resolved_cls = (
                            mw_tok if is_cls else kernel_mw_aliases.get(base_tok, base_tok)
                        )
                        mw_target = (
                            resolve_php_method_id(
                                graph,
                                rel,
                                resolved_cls,
                                "handle",
                                fallback_methods=("__invoke",),
                            )
                            or resolve_php_class_id(graph, rel, resolved_cls)
                            or graph._find_preferred_symbol(rel, resolved_cls)
                        )
                        if mw_target and mw_target != action_mid:
                            add_edge(
                                graph,
                                action_mid,
                                mw_target,
                                "middleware",
                                lineno,
                                confidence=0.9,
                                detail=f"laravel_ctrl_middleware:{resolved_cls}",
                                record_middleware=True,
                            )
                        if _LARAVEL_AUTH_MW_RE.search(mw_tok):
                            add_guard(
                                graph,
                                action_mid,
                                kind="auth_check",
                                file_path=rel,
                                line=lineno,
                                symbol=action_sym.qualified_name,
                                detail=f"$this->middleware({mw_tok})",
                            )


def _wire_laravel_jobs_and_events(
    graph: Any,
    *,
    laravel_job_dispatchers: list[tuple[str, str, int, str]],
    laravel_event_dispatchers: list[tuple[str, str, int, str]],
    laravel_event_listeners: dict[str, list[tuple[str, bool, str]]],
    autodiscover_listeners: dict[str, list[str]],
    max_impls: int,
) -> None:
    """Pass C & D: wire Laravel Job -> handle (``async_task``) and Event -> Listener (``event_topic``)."""
    resolve_php_method_id = _np_attr("_resolve_php_method_id", _resolve_php_method_id)
    add_edge = _np_attr("_add_edge", _add_edge)

    # Pass C: Wire Laravel Job::dispatch -> Job::handle (`async_task`).
    for caller_id, rel, lineno, job_cls in laravel_job_dispatchers:
        handle_mid = resolve_php_method_id(
            graph, rel, job_cls, "handle", fallback_methods=("__invoke",)
        )
        if handle_mid and handle_mid != caller_id:
            add_edge(
                graph,
                caller_id,
                handle_mid,
                "async_task",
                lineno,
                confidence=0.9,
                detail=f"laravel_job:{job_cls}::handle",
                upgrade_direct=True,
            )

    # Pass D: Wire Laravel Event -> Listener::handle (`event_topic`).
    for caller_id, _rel, lineno, ev_key in laravel_event_dispatchers:
        explicit_subs = laravel_event_listeners.get(ev_key)
        if explicit_subs:
            for dst_id, is_approx, label in explicit_subs[:max_impls]:
                if caller_id != dst_id:
                    add_edge(
                        graph,
                        caller_id,
                        dst_id,
                        "event_topic",
                        lineno,
                        confidence=0.82 if is_approx else 0.9,
                        detail=f"laravel_event:{ev_key}->{label}",
                        approximate=is_approx,
                    )
        else:
            auto_subs = autodiscover_listeners.get(ev_key, ())
            for dst_id in auto_subs[:max_impls]:
                if caller_id != dst_id:
                    add_edge(
                        graph,
                        caller_id,
                        dst_id,
                        "event_topic",
                        lineno,
                        confidence=0.82,
                        detail=f"laravel_event_autodiscover:{ev_key}",
                        approximate=True,
                    )


def _apply_php_bridges(
    graph: Any,
    php_files: list[tuple[str, list[Any], list[str]]],
    *,
    max_impls: int,
) -> None:
    if not php_files:
        return

    # Collect Laravel Kernel middleware aliases & EventServiceProvider::$listen maps first.
    kernel_mw_aliases: dict[str, str] = {}
    laravel_event_listeners: dict[str, list[tuple[str, bool, str]]] = defaultdict(list)
    laravel_event_dispatchers: list[tuple[str, str, int, str]] = []
    laravel_job_dispatchers: list[tuple[str, str, int, str]] = []
    autodiscover_listeners: dict[str, list[str]] = defaultdict(list)

    # Pass A: Kernel aliases, EventServiceProvider::$listen, Event::listen, Listener auto-discovery.
    _collect_laravel_pass_a(
        graph,
        php_files,
        kernel_mw_aliases=kernel_mw_aliases,
        laravel_event_listeners=laravel_event_listeners,
        autodiscover_listeners=autodiscover_listeners,
    )

    # Pass B: ThinkPHP routes & dynamic SQL metadata, Laravel Job/Event dispatches, Controller middleware.
    for rel, syms, lines in php_files:
        source = "\n".join(lines)
        _process_php_routes(graph, rel, source, kernel_mw_aliases=kernel_mw_aliases)
        _process_thinkphp_dynamic_sql(graph, rel, source, lines)
        _collect_php_sanitizer_guards(graph, rel, syms, lines)
        _collect_laravel_dispatches(
            graph,
            rel,
            syms,
            lines,
            laravel_event_listeners=laravel_event_listeners,
            autodiscover_listeners=autodiscover_listeners,
            laravel_job_dispatchers=laravel_job_dispatchers,
            laravel_event_dispatchers=laravel_event_dispatchers,
        )
        _process_laravel_controller_middleware(
            graph, rel, syms, lines, kernel_mw_aliases=kernel_mw_aliases
        )

    # Pass C & D: Wire Laravel Job -> handle and Event -> Listener.
    _wire_laravel_jobs_and_events(
        graph,
        laravel_job_dispatchers=laravel_job_dispatchers,
        laravel_event_dispatchers=laravel_event_dispatchers,
        laravel_event_listeners=laravel_event_listeners,
        autodiscover_listeners=autodiscover_listeners,
        max_impls=max_impls,
    )
