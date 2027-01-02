"""NestJS DI, guards/pipes, EventEmitter2, and TS/Node.js sanitizer guard bridges."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from .constants import (
    _BULL_INJECT_QUEUE_RE,
    _BULL_PROCESS_DEC_RE,
    _BULL_PROCESSOR_RE,
    _BULL_THIS_QUEUE_RE,
    _NEST_CTOR_PARAM_RE,
    _NEST_CTOR_PROP_RE,
    _NEST_EMIT_CONST_RE,
    _NEST_EMIT_LITERAL_RE,
    _NEST_INJECT_PARAM_RE,
    _NEST_ON_EVENT_ARRAY_RE,
    _NEST_ON_EVENT_CONST_RE,
    _NEST_ON_EVENT_SINGLE_RE,
    _NEST_ROUTE_DEC_RE,
    _NEST_THIS_ASSIGN_VAR_RE,
    _NEST_THIS_CALL_RE,
    _NEST_USE_GUARDS_RE,
    _NEST_USE_PIPES_RE,
    _TS_PRISMA_SAFE_RE,
    _TS_PRISMA_UNSAFE_RE,
    _TS_ZOD_PARSE_RE,
)
from .helpers import (
    _add_edge,
    _add_guard,
    _decorator_blob,
    _np_attr,
    _strip_quotes,
    _wildcard_event_matches,
)


def _process_nest_class(
    graph: Any,
    rel: str,
    cid: str,
    lines: list[str],
    *,
    consts: dict[str, str],
    nest_token_to_class: dict[str, str],
    class_queue_fields: dict[tuple[str, str], str],
    nest_listeners: dict[str, list[tuple[str, int]]],
    nest_wildcard_listeners: list[tuple[str, str, int]],
    bull_consumers: list[tuple[str, str, str, bool]],
    max_impls: int,
) -> None:
    """Wire NestJS constructor/@Inject DI, @UseGuards/@UsePipes, @OnEvent, and @Processor/@Process."""
    decorator_blob = _np_attr("_decorator_blob", _decorator_blob)
    strip_quotes = _np_attr("_strip_quotes", _strip_quotes)
    add_edge = _np_attr("_add_edge", _add_edge)
    add_guard = _np_attr("_add_guard", _add_guard)

    cnode = graph.symbols[cid]
    class_chunk = "\n".join(lines[max(0, cnode.line_start - 1) : min(len(lines), cnode.line_end)])
    c_blob = decorator_blob(cnode, lines)
    di_fields: dict[str, list[str]] = defaultdict(list)

    def _record_ts_di(
        field_name: str,
        type_name: str,
        _cid: str = cid,
        _di_fields: dict[str, list[str]] = di_fields,
    ) -> None:
        clean = type_name.strip()
        if not clean or clean not in graph.classes_by_name:
            return
        if clean not in _di_fields[field_name]:
            _di_fields[field_name].append(clean)
        if hasattr(graph, "_di_field_types"):
            existing = graph._di_field_types[(_cid, field_name)]
            if clean not in existing:
                existing.append(clean)

    # @InjectQueue on constructor / class fields
    for _q, qname, fname in _BULL_INJECT_QUEUE_RE.findall(class_chunk):
        class_queue_fields[(cid, fname)] = qname
    for fname, _q, qname in _BULL_THIS_QUEUE_RE.findall(class_chunk):
        class_queue_fields[(cid, fname)] = qname

    # @Inject(Token) on properties or constructor params
    for raw_tok, fname, declared_type in _NEST_INJECT_PARAM_RE.findall(class_chunk):
        tok = strip_quotes(raw_tok)
        resolved_cls = nest_token_to_class.get(tok)
        if resolved_cls:
            _record_ts_di(fname, resolved_cls)
        elif tok in graph.classes_by_name:
            _record_ts_di(fname, tok)
        if declared_type:
            _record_ts_di(fname, declared_type)

    # Class-level and constructor parameter properties (private readonly svc: FooService)
    for fname, tname in _NEST_CTOR_PROP_RE.findall(class_chunk):
        _record_ts_di(fname, tname)

    # Constructor parameter -> `this.field = param` bindings
    for ctor_id in graph.methods_by_class.get(cid, {}).get("constructor", ()):
        csym = graph.symbols[ctor_id]
        ctor_body = "\n".join(lines[max(0, csym.line_start - 1) : min(len(lines), csym.line_end)])
        param_types: dict[str, str] = {}
        if paren := re.search(r"\((.*)\)", csym.signature, re.S):
            param_types = {
                pname: tname
                for pname, tname in _NEST_CTOR_PARAM_RE.findall(paren.group(1))
                if tname in graph.classes_by_name
            }
        for fname, rhs in _NEST_THIS_ASSIGN_VAR_RE.findall(ctor_body):
            if rhs in param_types:
                _record_ts_di(fname, param_types[rhs])

    # Class-level @UseGuards / @UsePipes
    class_guards: list[tuple[str, int]] = []
    class_pipes: list[tuple[str, int]] = []
    for gm in _NEST_USE_GUARDS_RE.finditer(c_blob):
        class_guards.append((gm.group(1).strip(), cnode.line_start))
    for pm in _NEST_USE_PIPES_RE.finditer(c_blob):
        class_pipes.append((pm.group(1).strip(), cnode.line_start))

    # @Processor('queue-name')
    proc_queue = ""
    if proc_m := _BULL_PROCESSOR_RE.search(c_blob):
        proc_queue = (proc_m.group(1) or proc_m.group(2) or "").strip()

    has_explicit_process_dec = False
    class_methods = [
        graph.symbols[mid]
        for mlist in graph.methods_by_class.get(cid, {}).values()
        for mid in mlist
    ]

    for msym in class_methods:
        mid = msym.symbol_id
        m_blob = decorator_blob(msym, lines)
        m_lines = lines[max(0, msym.line_start - 1) : min(len(lines), msym.line_end)]

        # Wire `this.<di_field>.<method>(...)` calls directly so DI bindings work
        # regardless of bridge execution order.
        if di_fields:
            for offset, bline in enumerate(m_lines):
                call_line = msym.line_start + offset
                for fname, callee_m in _NEST_THIS_CALL_RE.findall(bline):
                    for tname in di_fields.get(fname, ()):
                        type_ids = graph._resolve_type_ids(rel, tname, "javascript")
                        for tid in type_ids:
                            target_mids = list(
                                graph.methods_by_class.get(tid, {}).get(callee_m, ())
                            )
                            if target_mids:
                                for tmid in target_mids[:max_impls]:
                                    add_edge(
                                        graph,
                                        mid,
                                        tmid,
                                        "di_binding",
                                        call_line,
                                        confidence=0.88,
                                        detail=f"nest_di:{fname}->{tname}.{callee_m}",
                                        upgrade_direct=True,
                                    )
                            else:
                                for sub_id in graph.class_impls.get(tid, ())[:max_impls]:
                                    for sub_mid in graph.methods_by_class.get(sub_id, {}).get(
                                        callee_m, ()
                                    ):
                                        add_edge(
                                            graph,
                                            mid,
                                            sub_mid,
                                            "di_binding",
                                            call_line,
                                            confidence=0.78,
                                            detail=f"nest_di:{fname}->{graph.symbols[sub_id].name}.{callee_m}",
                                            upgrade_direct=True,
                                        )

        # NestJS @UseGuards / @UsePipes on route handlers or guarded methods
        method_guards = list(class_guards)
        for gm in _NEST_USE_GUARDS_RE.finditer(m_blob):
            method_guards.append((gm.group(1).strip(), msym.line_start))
        method_pipes = list(class_pipes)
        for pm in _NEST_USE_PIPES_RE.finditer(m_blob):
            method_pipes.append((pm.group(1).strip(), msym.line_start))

        is_route_method = bool(_NEST_ROUTE_DEC_RE.search(m_blob)) or msym.is_entrypoint
        if is_route_method or _NEST_USE_GUARDS_RE.search(m_blob):
            for raw_g, gline in method_guards:
                add_guard(
                    graph,
                    mid,
                    kind="auth_check",
                    file_path=rel,
                    line=gline,
                    symbol=msym.qualified_name,
                    detail=f"@UseGuards({raw_g[:100]})",
                )
                for part in raw_g.split(","):
                    tok = part.strip().split("(", 1)[0].strip().rsplit(".", 1)[-1]
                    if not tok or not re.match(r"^[A-Za-z_$][\w$]*$", tok):
                        continue
                    target_id = None
                    for gcid in graph.classes_by_name.get(tok, ()):
                        can_act = graph.methods_by_class.get(gcid, {}).get("canActivate", ())
                        target_id = can_act[0] if can_act else gcid
                        break
                    if target_id is None:
                        target_id = graph._find_preferred_symbol(rel, tok)
                    if target_id and target_id != mid:
                        add_edge(
                            graph,
                            mid,
                            target_id,
                            "middleware",
                            gline,
                            confidence=0.9,
                            detail=f"nest_guard:{tok}",
                            record_middleware=True,
                        )
        if is_route_method or _NEST_USE_PIPES_RE.search(m_blob):
            for raw_p, pline in method_pipes:
                if re.search(r"Validation|Zod|Parse|Sanitize|Pipe", raw_p, re.I):
                    add_guard(
                        graph,
                        mid,
                        kind="sanitizer",
                        file_path=rel,
                        line=pline,
                        symbol=msym.qualified_name,
                        detail=f"@UsePipes({raw_p[:100]})",
                    )

        # NestJS EventEmitter2 @OnEvent(...)
        on_event_topics: list[str] = []
        for _q, topic in _NEST_ON_EVENT_SINGLE_RE.findall(m_blob):
            on_event_topics.append(topic.strip())
        for arr_body in _NEST_ON_EVENT_ARRAY_RE.findall(m_blob):
            for _q, topic in re.findall(r"""(['"`])([^'"`${}]{1,120})\1""", arr_body):
                on_event_topics.append(topic.strip())
        for const_name in _NEST_ON_EVENT_CONST_RE.findall(m_blob):
            if const_name in consts:
                on_event_topics.append(consts[const_name])
        for topic in dict.fromkeys(t for t in on_event_topics if t):
            if "*" in topic:
                nest_wildcard_listeners.append((topic, mid, msym.line_start))
            else:
                nest_listeners[topic].append((mid, msym.line_start))

        # Bull @Process('job') / @Process()
        for pm in _BULL_PROCESS_DEC_RE.finditer(m_blob):
            has_explicit_process_dec = True
            job_name = (pm.group(1) or pm.group(2) or "").strip()
            bull_consumers.append((proc_queue, job_name, mid, False))

    # BullMQ WorkerHost: @Processor('queue') class with `process(job)` method
    if proc_queue and not has_explicit_process_dec:
        for pmid in graph.methods_by_class.get(cid, {}).get("process", ()):
            if not graph.symbols[pmid].is_declaration:
                bull_consumers.append((proc_queue, "", pmid, False))


def _collect_ts_sanitizer_guards(graph: Any, rel: str, syms: list[Any], lines: list[str]) -> None:
    """Attach per-symbol Zod validation and parameterized Prisma safe sanitizer guards."""
    add_guard = _np_attr("_add_guard", _add_guard)
    for sym in syms:
        if sym.kind not in {"function", "method", "route"} or sym.is_declaration:
            continue
        body_text = "\n".join(lines[max(0, sym.line_start - 1) : min(len(lines), sym.line_end)])
        if m := _TS_ZOD_PARSE_RE.search(body_text):
            ln = sym.line_start + body_text.count("\n", 0, m.start())
            add_guard(
                graph,
                sym.symbol_id,
                kind="sanitizer",
                file_path=rel,
                line=ln,
                symbol=sym.qualified_name,
                detail="zod_validation",
            )
        if (pm := _TS_PRISMA_SAFE_RE.search(body_text)) and not _TS_PRISMA_UNSAFE_RE.search(
            body_text
        ):
            ln = sym.line_start + body_text.count("\n", 0, pm.start())
            add_guard(
                graph,
                sym.symbol_id,
                kind="sanitizer",
                file_path=rel,
                line=ln,
                symbol=sym.qualified_name,
                detail="prisma_parameterized_query",
            )


def _collect_nest_emitters(
    graph: Any,
    rel: str,
    lines: list[str],
    *,
    consts: dict[str, str],
    nest_emitters: dict[str, list[tuple[str, int]]],
) -> None:
    """Record NestJS EventEmitter2 ``emit`` / ``emitAsync`` calls per topic."""
    for lineno, line_text in enumerate(lines, 1):
        for _q, topic in _NEST_EMIT_LITERAL_RE.findall(line_text):
            caller = graph._enclosing_symbol(rel, lineno)
            if caller is not None:
                nest_emitters[topic.strip()].append((caller.symbol_id, lineno))
        for const_name in _NEST_EMIT_CONST_RE.findall(line_text):
            if const_name in consts:
                caller = graph._enclosing_symbol(rel, lineno)
                if caller is not None:
                    nest_emitters[consts[const_name]].append((caller.symbol_id, lineno))


def _wire_nest_events(
    graph: Any,
    nest_emitters: dict[str, list[tuple[str, int]]],
    nest_listeners: dict[str, list[tuple[str, int]]],
    nest_wildcard_listeners: list[tuple[str, str, int]],
    *,
    max_impls: int,
) -> None:
    """Wire NestJS EventEmitter2 exact and wildcard ``event_topic`` edges."""
    add_edge = _np_attr("_add_edge", _add_edge)
    wildcard_event_matches = _np_attr("_wildcard_event_matches", _wildcard_event_matches)
    for topic, emits in nest_emitters.items():
        exact_subs = nest_listeners.get(topic, ())
        for src_id, lineno in emits:
            for dst_id, _ in exact_subs[:max_impls]:
                add_edge(
                    graph,
                    src_id,
                    dst_id,
                    "event_topic",
                    lineno,
                    confidence=0.88,
                    detail=f"nest_event:{topic}",
                )
            for pattern, dst_id, _ in nest_wildcard_listeners[:max_impls]:
                if wildcard_event_matches(pattern, topic):
                    add_edge(
                        graph,
                        src_id,
                        dst_id,
                        "event_topic",
                        lineno,
                        confidence=0.72,
                        detail=f"nest_event_wildcard:{pattern}<-{topic}",
                        approximate=True,
                    )
