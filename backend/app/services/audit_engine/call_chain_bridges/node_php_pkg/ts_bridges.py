"""TypeScript / Node.js enterprise bridges: Next.js Server Actions, NestJS, and Bull/BullMQ."""

from __future__ import annotations

import posixpath
import re
from collections import defaultdict
from typing import Any

from .constants import (
    _BULL_NEW_QUEUE_RE,
    _BULL_NEW_WORKER_RE,
    _BULL_QUEUE_ADD_RE,
    _BULL_QUEUE_PROCESS_RE,
    _NEST_PROVIDER_OBJ_RE,
    _NEXT_HOOK_ACTION_RE,
    _NEXT_JSX_ACTION_RE,
    _TS_CALL_SITE_RE,
    _TS_CONST_STR_RE,
    _TS_EXPORT_ASYNC_RE,
    _TS_EXPORT_DEFAULT_ID_RE,
    _TS_EXPORT_LIST_RE,
)
from .helpers import (
    _add_edge,
    _extract_balanced_parens,
    _extract_inline_callback_targets,
    _file_has_top_level_use_server,
    _np_attr,
    _split_top_level_args,
    _strip_quotes,
    _symbol_has_inline_use_server,
)
from .ts_nest import (
    _collect_nest_emitters,
    _collect_ts_sanitizer_guards,
    _process_nest_class,
    _wire_nest_events,
)


def _collect_nextjs_actions(
    rel: str,
    syms: list[Any],
    lines: list[str],
    source: str,
    *,
    server_actions_by_file: dict[str, dict[str, str]],
    server_action_defaults: dict[str, str],
    all_server_actions_by_name: dict[str, list[str]],
    inline_actions_by_file: dict[str, dict[str, str]],
) -> None:
    """Discover Next.js file-level and inline ``"use server"`` Server Actions."""
    file_has_top_level_use_server = _np_attr(
        "_file_has_top_level_use_server", _file_has_top_level_use_server
    )
    symbol_has_inline_use_server = _np_attr(
        "_symbol_has_inline_use_server", _symbol_has_inline_use_server
    )

    file_is_use_server = file_has_top_level_use_server(lines)
    reexported_names: set[str] = set()
    default_export_name: str | None = None
    if file_is_use_server:
        for exp_list in _TS_EXPORT_LIST_RE.findall(source):
            for part in exp_list.split(","):
                tok = part.strip().split(" as ")[0].strip()
                if tok:
                    reexported_names.add(tok)
        if m_def := _TS_EXPORT_DEFAULT_ID_RE.search(source):
            default_export_name = m_def.group(1)

    for sym in syms:
        if sym.kind not in {"function", "method"} or sym.is_declaration:
            continue
        header_slice = "\n".join(
            lines[max(0, sym.line_start - 1) : min(len(lines), sym.line_start + 2)]
        )
        if file_is_use_server and sym.parent_name is None:
            is_exported = (
                bool(_TS_EXPORT_ASYNC_RE.search(header_slice))
                or bool(re.search(r"\bexport\b", header_slice))
                or sym.name in reexported_names
                or sym.name == default_export_name
            )
            is_async = bool(re.search(r"\basync\b", sym.signature + "\n" + header_slice))
            if is_exported and is_async:
                sym.is_entrypoint = True
                server_actions_by_file[rel][sym.name] = sym.symbol_id
                all_server_actions_by_name[sym.name].append(sym.symbol_id)
                if "export default" in header_slice or sym.name == default_export_name:
                    server_action_defaults[rel] = sym.symbol_id
        elif symbol_has_inline_use_server(lines, sym):
            sym.is_entrypoint = True
            inline_actions_by_file[rel][sym.name] = sym.symbol_id
            if sym.parent_name is None:
                server_actions_by_file[rel][sym.name] = sym.symbol_id
                all_server_actions_by_name[sym.name].append(sym.symbol_id)


def _collect_bull_producers_and_workers(
    graph: Any,
    rel: str,
    source: str,
    *,
    consts: dict[str, str],
    local_classes: dict[str, str],
    class_queue_fields: dict[tuple[str, str], str],
    file_queue_vars: dict[tuple[str, str], str],
    global_queue_vars: dict[str, str],
    bull_producers: list[tuple[str, str, int, str, str]],
    bull_consumers: list[tuple[str, str, str, bool]],
    max_impls: int,
) -> None:
    """Collect Bull/BullMQ ``queue.add``/``addBulk`` producers, ``new Worker``, and ``queue.process``."""
    extract_balanced_parens = _np_attr("_extract_balanced_parens", _extract_balanced_parens)
    split_top_level_args = _np_attr("_split_top_level_args", _split_top_level_args)
    strip_quotes = _np_attr("_strip_quotes", _strip_quotes)
    extract_inline_callback_targets = _np_attr(
        "_extract_inline_callback_targets", _extract_inline_callback_targets
    )

    # --- Bull / BullMQ queue.add / addBulk producers ---
    for m in _BULL_QUEUE_ADD_RE.finditer(source):
        qvar, method_name = m.groups()
        lineno = source.count("\n", 0, m.start()) + 1
        caller = graph._enclosing_symbol(rel, lineno)
        if caller is None:
            continue
        args_text, _ = extract_balanced_parens(source, m.end() - 1)
        qname = ""
        if caller.parent_name and caller.parent_name in local_classes:
            qname = class_queue_fields.get((local_classes[caller.parent_name], qvar), "")
        if not qname:
            qname = file_queue_vars.get((rel, qvar), "") or global_queue_vars.get(qvar, "")

        if method_name == "addBulk":
            job_names = [
                j.strip()
                for _q, j in re.findall(r"""name\s*:\s*(['"`])([^'"`]+)\1""", args_text)
            ]
            for jname in job_names or [""]:
                bull_producers.append((caller.symbol_id, rel, lineno, qname, jname))
        else:
            args = split_top_level_args(args_text)
            jname = ""
            if args and re.match(r"""^['"`][^'"`${}]+['"`]$""", args[0]):
                jname = strip_quotes(args[0]).strip()
            elif args and args[0] in consts:
                jname = consts[args[0]]
            if qname or jname:
                bull_producers.append((caller.symbol_id, rel, lineno, qname, jname))

    # --- BullMQ `new Worker('queue', handlerOrArrow)` consumers ---
    for m in _BULL_NEW_WORKER_RE.finditer(source):
        qname = m.group(2).strip()
        lineno = source.count("\n", 0, m.start()) + 1
        open_paren = source.find("(", m.start())
        if open_paren < 0:
            continue
        args_text, _ = extract_balanced_parens(source, open_paren)
        args = split_top_level_args(args_text)
        if len(args) < 2:
            continue
        handler_arg = args[1].strip()
        encl = graph._enclosing_symbol(rel, lineno)
        if re.match(r"^(?:this\.)?[A-Za-z_$][\w$.]*$", handler_arg):
            hname = handler_arg.rsplit(".", 1)[-1]
            hsid = graph._find_preferred_symbol(rel, hname)
            if hsid:
                bull_consumers.append((qname, "", hsid, False))
        else:
            # Inline arrow / function expression callback.
            callees = extract_inline_callback_targets(
                graph, rel, handler_arg, encl.symbol_id if encl else None
            )
            for csid in callees[:max_impls]:
                bull_consumers.append((qname, "", csid, True))
            if encl is not None and not callees:
                bull_consumers.append((qname, "", encl.symbol_id, True))

    # --- Bull `queue.process(['job',] handlerOrArrow)` consumers ---
    for m in _BULL_QUEUE_PROCESS_RE.finditer(source):
        qvar = m.group(1)
        lineno = source.count("\n", 0, m.start()) + 1
        encl = graph._enclosing_symbol(rel, lineno)
        args_text, _ = extract_balanced_parens(source, m.end() - 1)
        args = split_top_level_args(args_text)
        if not args:
            continue
        qname = ""
        if encl and encl.parent_name and encl.parent_name in local_classes:
            qname = class_queue_fields.get((local_classes[encl.parent_name], qvar), "")
        if not qname:
            qname = file_queue_vars.get((rel, qvar), "") or global_queue_vars.get(qvar, "")
        jname = ""
        handler_arg = args[-1].strip()
        if len(args) >= 2 and re.match(r"""^['"`][^'"`${}]+['"`]$""", args[0]):
            jname = strip_quotes(args[0]).strip()
        if not qname and not jname:
            continue
        if re.match(r"^(?:this\.)?[A-Za-z_$][\w$.]*$", handler_arg):
            hname = handler_arg.rsplit(".", 1)[-1]
            hsid = graph._find_preferred_symbol(rel, hname)
            if hsid:
                bull_consumers.append((qname, jname, hsid, False))
        else:
            callees = extract_inline_callback_targets(
                graph, rel, handler_arg, encl.symbol_id if encl else None
            )
            for csid in callees[:max_impls]:
                bull_consumers.append((qname, jname, csid, True))
            if encl is not None and not callees:
                bull_consumers.append((qname, jname, encl.symbol_id, True))


def _link_nextjs_server_actions(
    graph: Any,
    rel: str,
    lines: list[str],
    *,
    server_actions_by_file: dict[str, dict[str, str]],
    server_action_defaults: dict[str, str],
    all_server_actions_by_name: dict[str, list[str]],
    inline_actions_by_file: dict[str, dict[str, str]],
) -> None:
    """Link Next.js Server Action imported/JSX/hook/direct call sites as ``async_task``."""
    add_edge = _np_attr("_add_edge", _add_edge)
    local_action_map: dict[str, str] = dict(inline_actions_by_file.get(rel, {}))
    namespace_action_map: dict[str, dict[str, str]] = {}

    for mod, imp_name, alias, resolved in graph.imports_by_file.get(rel, ()):
        target_file = resolved
        if not target_file and mod:
            clean_mod = re.sub(r"^[@~]/", "", mod.strip()).lstrip("./")
            for candidate_file in server_actions_by_file:
                stem = posixpath.splitext(candidate_file)[0]
                if stem == clean_mod or stem.endswith("/" + clean_mod):
                    target_file = candidate_file
                    break
        if target_file and target_file in server_actions_by_file:
            file_actions = server_actions_by_file[target_file]
            if imp_name == "*" and alias:
                namespace_action_map[alias] = file_actions
            elif imp_name == "default" and alias:
                def_sid = server_action_defaults.get(target_file)
                if def_sid:
                    local_action_map[alias] = def_sid
            elif imp_name and imp_name in file_actions:
                local_action_map[alias or imp_name] = file_actions[imp_name]
        elif imp_name and len(all_server_actions_by_name.get(imp_name, ())) == 1:
            local_action_map[alias or imp_name] = all_server_actions_by_name[imp_name][0]

    if not local_action_map and not namespace_action_map:
        return

    for lineno, line_text in enumerate(lines, 1):
        stripped_line = line_text.lstrip()
        if stripped_line.startswith(("import ", "export ")):
            continue
        is_fn_decl = bool(re.match(r"^(?:async\s+)?function\b", stripped_line))
        caller = graph._enclosing_symbol(rel, lineno)
        if caller is None:
            continue
        matched_sids: list[str] = []
        pats = (
            (_NEXT_JSX_ACTION_RE, _NEXT_HOOK_ACTION_RE)
            if is_fn_decl
            else (_NEXT_JSX_ACTION_RE, _NEXT_HOOK_ACTION_RE, _TS_CALL_SITE_RE)
        )
        for pat in pats:
            for ns, ident in pat.findall(line_text):
                if ns and ns in namespace_action_map:
                    sid = namespace_action_map[ns].get(ident)
                    if sid:
                        matched_sids.append(sid)
                elif not ns and ident in local_action_map:
                    matched_sids.append(local_action_map[ident])
        for action_sid in dict.fromkeys(matched_sids):
            if action_sid != caller.symbol_id:
                action_sym = graph.symbols[action_sid]
                add_edge(
                    graph,
                    caller.symbol_id,
                    action_sid,
                    "async_task",
                    lineno,
                    confidence=0.9,
                    detail=f"next_server_action:{action_sym.name}",
                    upgrade_direct=True,
                )


def _wire_bull_edges(
    graph: Any,
    bull_producers: list[tuple[str, str, int, str, str]],
    bull_consumers: list[tuple[str, str, str, bool]],
    *,
    max_impls: int,
) -> None:
    """Wire Bull / BullMQ ``async_task`` edges (priority: queue+job > queue-wide > job-only)."""
    add_edge = _np_attr("_add_edge", _add_edge)
    if not bull_producers or not bull_consumers:
        return
    for caller_id, _rel, lineno, qname, jname in bull_producers:
        exact: list[tuple[str, float, str, bool]] = []
        queue_wide: list[tuple[str, float, str, bool]] = []
        job_only: list[tuple[str, float, str, bool]] = []
        for cq, cj, target_sid, is_inline in bull_consumers:
            if qname and cq == qname and jname and cj == jname:
                exact.append((target_sid, 0.9, f"bull_job:{qname}/{jname}", is_inline))
            elif qname and cq == qname and not cj:
                label = f"bullmq_worker:{qname}/{jname}" if jname else f"bullmq_worker:{qname}"
                queue_wide.append((target_sid, 0.86, label, is_inline or bool(jname)))
            elif jname and cj == jname and (not qname or not cq):
                job_only.append((target_sid, 0.82, f"bull_job:{jname}", True))

        chosen = exact or queue_wide or job_only
        for target_sid, conf, detail, approx in chosen[:max_impls]:
            if caller_id != target_sid:
                add_edge(
                    graph,
                    caller_id,
                    target_sid,
                    "async_task",
                    lineno,
                    confidence=conf,
                    detail=detail,
                    approximate=approx,
                )


def _apply_ts_node_bridges(
    graph: Any,
    ts_files: list[tuple[str, list[Any], list[str]]],
    *,
    max_impls: int,
) -> None:
    if not ts_files:
        return

    strip_quotes = _np_attr("_strip_quotes", _strip_quotes)

    # 1. Next.js "use server" Server Actions discovery.
    server_actions_by_file: dict[str, dict[str, str]] = defaultdict(dict)  # file -> {name: sid}
    server_action_defaults: dict[str, str] = {}  # file -> default action sid
    all_server_actions_by_name: dict[str, list[str]] = defaultdict(list)
    inline_actions_by_file: dict[str, dict[str, str]] = defaultdict(dict)

    # 2. NestJS @Module provider token -> concrete class map & const string tables.
    nest_token_to_class: dict[str, str] = {}
    ts_consts_by_file: dict[str, dict[str, str]] = defaultdict(dict)

    # 3. NestJS EventEmitter2 emitters & @OnEvent listeners.
    nest_emitters: dict[str, list[tuple[str, int]]] = defaultdict(list)
    nest_listeners: dict[str, list[tuple[str, int]]] = defaultdict(list)
    nest_wildcard_listeners: list[tuple[str, str, int]] = []

    # 4. Bull / BullMQ queue producers & consumers.
    bull_producers: list[tuple[str, str, int, str, str]] = []
    bull_consumers: list[tuple[str, str, str, bool]] = []
    file_queue_vars: dict[tuple[str, str], str] = {}  # (rel, var_name) -> queue_name
    class_queue_fields: dict[tuple[str, str], str] = {}  # (class_id, field_name) -> queue_name
    global_queue_vars: dict[str, str] = {}

    # Pass A: Collect module-level providers, constants, queue declarations, and Next.js Server Actions.
    for rel, syms, lines in ts_files:
        source = "\n".join(lines)

        for cname, _q, cval in _TS_CONST_STR_RE.findall(source):
            ts_consts_by_file[rel][cname] = cval

        for raw_token, use_cls in _NEST_PROVIDER_OBJ_RE.findall(source):
            clean_tok = strip_quotes(raw_token)
            if clean_tok and use_cls in graph.classes_by_name:
                nest_token_to_class[clean_tok] = use_cls

        for qvar, _q, qname in _BULL_NEW_QUEUE_RE.findall(source):
            file_queue_vars[(rel, qvar)] = qname
            global_queue_vars.setdefault(qvar, qname)

        _collect_nextjs_actions(
            rel,
            syms,
            lines,
            source,
            server_actions_by_file=server_actions_by_file,
            server_action_defaults=server_action_defaults,
            all_server_actions_by_name=all_server_actions_by_name,
            inline_actions_by_file=inline_actions_by_file,
        )

    # Pass B: Per-file NestJS DI, Guards, EventEmitter2, Bull/BullMQ, and Next.js client bindings.
    for rel, syms, lines in ts_files:
        source = "\n".join(lines)
        consts = ts_consts_by_file.get(rel, {})
        local_classes = {
            sym.name: sym.symbol_id for sym in syms if sym.kind in {"class", "interface"}
        }

        for _cname, cid in local_classes.items():
            _process_nest_class(
                graph,
                rel,
                cid,
                lines,
                consts=consts,
                nest_token_to_class=nest_token_to_class,
                class_queue_fields=class_queue_fields,
                nest_listeners=nest_listeners,
                nest_wildcard_listeners=nest_wildcard_listeners,
                bull_consumers=bull_consumers,
                max_impls=max_impls,
            )

        _collect_ts_sanitizer_guards(graph, rel, syms, lines)
        _collect_nest_emitters(graph, rel, lines, consts=consts, nest_emitters=nest_emitters)
        _collect_bull_producers_and_workers(
            graph,
            rel,
            source,
            consts=consts,
            local_classes=local_classes,
            class_queue_fields=class_queue_fields,
            file_queue_vars=file_queue_vars,
            global_queue_vars=global_queue_vars,
            bull_producers=bull_producers,
            bull_consumers=bull_consumers,
            max_impls=max_impls,
        )

        if server_actions_by_file or inline_actions_by_file:
            _link_nextjs_server_actions(
                graph,
                rel,
                lines,
                server_actions_by_file=server_actions_by_file,
                server_action_defaults=server_action_defaults,
                all_server_actions_by_name=all_server_actions_by_name,
                inline_actions_by_file=inline_actions_by_file,
            )

    # Pass C: Wire NestJS EventEmitter2 edges.
    _wire_nest_events(
        graph,
        nest_emitters,
        nest_listeners,
        nest_wildcard_listeners,
        max_impls=max_impls,
    )

    # Pass D: Wire Bull / BullMQ edges (strict priority: queue+job > queue-wide > job-only).
    _wire_bull_edges(graph, bull_producers, bull_consumers, max_impls=max_impls)
