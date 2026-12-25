"""Java / Kotlin enterprise call-chain bridges.

Extracts framework-level Java/Kotlin bridges without importing ``call_chain_engine``:
- Spring AOP ``@Aspect`` / ``@Pointcut`` / ``@Before`` / ``@Around`` / ``@After*``
  (including ``@annotation(pkg.Ann)``, parameter-bound ``@annotation(param)``,
  ``@within(...)``, and named pointcut references across aspects)
- Quartz Scheduler ``JobBuilder.newJob`` (including local variable & helper
  ``.class`` literal tracing), ``scheduler.scheduleJob``, and
  ``AbstractQuartzJob.execute`` -> concrete ``doExecute`` bridging
- Inline JVM ``Runnable`` / ``Callable`` task submission (direct ``new Task()``,
  local task variable, and anonymous inner-class ``run`` / ``call`` bodies)

Indirect / fallback edges are marked transparently as ``async_task`` or
``ambiguous_candidate`` with ``approximate=True`` so callers never mistake
heuristic dispatch for sound container/reflection resolution.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

_SPRING_ASPECT_ANN_RE = re.compile(r"@Aspect\b")
_SPRING_POINTCUT_RE = re.compile(r'@Pointcut\s*\(\s*(?:value\s*=\s*)?"([^"]+)"')
_SPRING_ADVICE_RE = re.compile(
    r'@(?:Before|Around|After|AfterReturning|AfterThrowing)\s*\(\s*(?:(?:value|pointcut)\s*=\s*)?"([^"]+)"'
)
_SPRING_ANN_EXPR_RE = re.compile(r"@annotation\s*\(\s*([A-Za-z_][\w.$]*)\s*\)")
_SPRING_WITHIN_EXPR_RE = re.compile(r"@within\s*\(\s*([A-Za-z_][\w.$]*)\s*\)")
_JAVA_METHOD_ANN_RE = re.compile(r"@([A-Z][A-Za-z0-9_]*)\b")
_NON_AOP_JAVA_ANNS = frozenset(
    {
        "Override",
        "SuppressWarnings",
        "Deprecated",
        "Bean",
        "Autowired",
        "Resource",
        "Inject",
        "RequestMapping",
        "GetMapping",
        "PostMapping",
        "PutMapping",
        "DeleteMapping",
        "PatchMapping",
        "ResponseBody",
        "Transactional",
        "Pointcut",
        "Before",
        "Around",
        "After",
        "AfterReturning",
        "AfterThrowing",
        "Aspect",
        "Component",
        "Service",
        "Controller",
        "RestController",
        "Repository",
        "Configuration",
    }
)

_QUARTZ_JOB_BASE_RE = re.compile(
    r"\b(?:implements|extends)\b[^{]*\b(?:Job|QuartzJobBean|InterruptableJob)\b"
)
_QUARTZ_NEW_JOB_RE = re.compile(r"\bJobBuilder\.newJob\s*\(\s*([A-Za-z_]\w*(?:\.class)?)\s*\)")
_QUARTZ_SCHEDULE_RE = re.compile(r"\b[A-Za-z_]\w*\.scheduleJob\s*\(")
_JAVA_CLASS_LITERAL_RE = re.compile(r"\b([A-Z][A-Za-z0-9_]*)\.class\b")

_JVM_NEW_TASK_RE = re.compile(
    r"\b(?:submit|execute|schedule|scheduleAtFixedRate|scheduleWithFixedDelay|Thread)\s*\(\s*"
    r"new\s+([A-Z][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\("
)
_JVM_TASK_VAR_SUBMIT_RE = re.compile(
    r"\b(?:submit|execute|schedule|scheduleAtFixedRate|scheduleWithFixedDelay|Thread)\s*\(\s*"
    r"([a-z_][A-Za-z0-9_]*)\s*[,)]"
)
_JVM_LOCAL_NEW_RE = re.compile(
    r"\b([a-z_][A-Za-z0-9_]*)\s*=\s*new\s+([A-Z][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\("
)
_JVM_ANON_TASK_RE = re.compile(r"\bnew\s+(Runnable|Callable)\s*(?:<[^>]*>)?\s*\(\s*\)\s*\{")
_JVM_TASK_BASE_RE = re.compile(
    r"\b(?:implements|extends)\b[^{]*\b(?:Runnable|Callable|RecursiveTask|RecursiveAction|TimerTask)\b"
)


def _add_edge(
    graph: Any,
    src_id: str,
    dst_id: str,
    edge_kind: str,
    line: int,
    *,
    confidence: float = 0.85,
    detail: str = "",
    evidence: str = "",
    approximate: bool = False,
    upgrade_direct: bool = False,
    record_middleware: bool | None = None,
) -> bool:
    if src_id == dst_id:
        return False
    add_bridge = getattr(graph, "add_bridge_edge", None)
    if callable(add_bridge):
        return bool(
            add_bridge(
                src_id,
                dst_id,
                edge_kind,
                line,
                confidence=confidence,
                detail=detail,
                evidence=evidence,
                approximate=approximate,
                upgrade_direct=upgrade_direct,
                record_middleware=record_middleware,
            )
        )
    rendered = detail
    if evidence and evidence not in rendered:
        rendered = f"{rendered} ({evidence})" if rendered else evidence
    if approximate and "[approximate]" not in rendered:
        rendered = f"{rendered} [approximate]" if rendered else "[approximate]"
    upgrade = getattr(graph, "_upgrade_or_add_edge", None)
    if callable(upgrade):
        added = bool(
            upgrade(
                src_id,
                dst_id,
                edge_kind,
                line,
                confidence=confidence,
                detail=rendered,
            )
        )
        should_record_mw = (
            edge_kind == "middleware" if record_middleware is None else record_middleware
        )
        if added and should_record_mw and hasattr(graph, "_route_middleware"):
            mw_list = graph._route_middleware[src_id]
            if dst_id not in mw_list:
                mw_list.append(dst_id)
        return added
    return False


def _file_symbols(graph: Any, syms_by_file: dict[str, list[Any]], rel: str) -> list[Any]:
    raw = syms_by_file.get(rel)
    if raw:
        if isinstance(raw[0], str):
            return [graph.symbols[sid] for sid in raw if sid in graph.symbols]
        return list(raw)
    return [graph.symbols[sid] for sid in graph.by_file.get(rel, ()) if sid in graph.symbols]


def _get_lines(graph: Any, file_lines: dict[str, list[str]], rel: str) -> list[str]:
    lines = file_lines.get(rel)
    if lines is not None:
        return lines
    reader = getattr(graph, "_read_lines", None)
    return reader(rel) if callable(reader) else []


def _extract_param_annotation_type(signature: str, param_name: str) -> str | None:
    match = re.search(rf"\b([A-Z][A-Za-z0-9_]*)\s+{re.escape(param_name)}\b", signature)
    return match.group(1) if match else None


def apply_java_bridges(
    graph: Any,
    *,
    file_lines: dict[str, list[str]],
    syms_by_file: dict[str, list[Any]],
) -> None:
    """Wire Spring AOP, Quartz Scheduler, and inline JVM Runnable/Callable bridges."""
    max_impls = max(1, int(getattr(graph, "_max_impls_per_interface", 8) or 8))

    all_files = list(dict.fromkeys([*syms_by_file.keys(), *graph.by_file.keys()]))
    jvm_files: list[tuple[str, list[Any], list[str]]] = []
    for rel in all_files:
        syms = _file_symbols(graph, syms_by_file, rel)
        if not syms or syms[0].language not in {"java", "kotlin"}:
            continue
        lines = _get_lines(graph, file_lines, rel)
        if not lines:
            continue
        jvm_files.append((rel, syms, lines))

    if not jvm_files:
        return

    # Pass 1: Collect Spring @Aspect pointcuts, Quartz job classes, Runnable/Callable classes,
    # and annotated JVM methods/classes.
    global_pointcut_anns: dict[str, set[str]] = defaultdict(set)
    aspect_classes: list[tuple[str, dict[str, set[str]], list[Any]]] = []
    jvm_annotated_methods: dict[str, list[str]] = defaultdict(list)
    jvm_within_annotated_methods: dict[str, list[str]] = defaultdict(list)
    quartz_job_classes: set[str] = set()
    jvm_task_classes: set[str] = set()
    quartz_callers: list[tuple[str, str, int, list[str]]] = []
    jvm_task_callers: list[tuple[str, str, int, str]] = []
    jvm_anon_task_callers: list[tuple[str, str, int, str]] = []

    for rel, syms, lines in jvm_files:
        local_classes = {
            sym.name: sym.symbol_id for sym in syms if sym.kind in {"class", "interface", "struct"}
        }

        for sym in syms:
            sid = sym.symbol_id
            if sym.kind in {"class", "interface"}:
                c_dec_blob = " ".join(str(d) for d in sym.decorators) + "\n" + sym.signature
                if _QUARTZ_JOB_BASE_RE.search(sym.signature):
                    quartz_job_classes.add(sid)
                    quartz_job_classes.update(graph.class_impls.get(sid, ()))
                if _JVM_TASK_BASE_RE.search(sym.signature):
                    jvm_task_classes.add(sid)
                    jvm_task_classes.update(graph.class_impls.get(sid, ()))

                # Class-level annotations for @within(...) AOP matching.
                for ann_name in _JAVA_METHOD_ANN_RE.findall(
                    " ".join(str(d) for d in sym.decorators)
                ):
                    if ann_name not in _NON_AOP_JAVA_ANNS:
                        for mlist in graph.methods_by_class.get(sid, {}).values():
                            for mid in mlist:
                                if not graph.symbols[mid].is_declaration:
                                    jvm_within_annotated_methods[ann_name].append(mid)

                if _SPRING_ASPECT_ANN_RE.search(c_dec_blob):
                    pointcut_anns: dict[str, set[str]] = {}
                    class_methods = [
                        graph.symbols[mid]
                        for mlist in graph.methods_by_class.get(sid, {}).values()
                        for mid in mlist
                    ]
                    for ms in class_methods:
                        m_blob = " ".join(str(d) for d in ms.decorators) + "\n" + ms.signature
                        for pc_m in _SPRING_POINTCUT_RE.finditer(m_blob):
                            expr = pc_m.group(1)
                            anns = {
                                tok.rsplit(".", 1)[-1]
                                for tok in (
                                    _SPRING_ANN_EXPR_RE.findall(expr)
                                    + _SPRING_WITHIN_EXPR_RE.findall(expr)
                                )
                                if tok
                            }
                            if anns:
                                pointcut_anns[ms.name] = anns
                                global_pointcut_anns[ms.name].update(anns)
                    aspect_classes.append((sid, pointcut_anns, class_methods))
            elif sym.kind in {"method", "function"}:
                for ann_name in _JAVA_METHOD_ANN_RE.findall(
                    " ".join(str(d) for d in sym.decorators)
                ):
                    if ann_name not in _NON_AOP_JAVA_ANNS:
                        jvm_annotated_methods[ann_name].append(sid)

        # Scan source lines for Quartz JobBuilder / scheduleJob & inline JVM task launches.
        for lineno, line_text in enumerate(lines, 1):
            for m in _QUARTZ_NEW_JOB_RE.finditer(line_text):
                caller = graph._enclosing_symbol(rel, lineno)
                if caller is None:
                    continue
                arg = m.group(1)
                hints: list[str] = []
                if arg.endswith(".class"):
                    hints.append(arg[:-6])
                else:
                    c_body = "\n".join(
                        lines[max(0, caller.line_start - 1) : min(len(lines), caller.line_end)]
                    )
                    assign_m = re.search(
                        rf"\b{re.escape(arg)}\s*=\s*(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*\(",
                        c_body,
                    )
                    if assign_m:
                        helper_name = assign_m.group(1)
                        helper_sids = list(
                            graph.methods_by_class.get(
                                local_classes.get(caller.parent_name or "", ""), {}
                            ).get(helper_name, ())
                        )
                        if not helper_sids:
                            pref = graph._find_preferred_symbol(rel, helper_name)
                            if pref:
                                helper_sids.append(pref)
                        for hsid in helper_sids:
                            hsym = graph.symbols[hsid]
                            h_lines = _get_lines(graph, file_lines, hsym.file_path)
                            h_body = "\n".join(
                                h_lines[
                                    max(0, hsym.line_start - 1) : min(len(h_lines), hsym.line_end)
                                ]
                            )
                            for cls_lit in _JAVA_CLASS_LITERAL_RE.findall(h_body):
                                if cls_lit not in hints:
                                    hints.append(cls_lit)
                    for cls_lit in _JAVA_CLASS_LITERAL_RE.findall(c_body):
                        if cls_lit not in hints:
                            hints.append(cls_lit)
                quartz_callers.append((caller.symbol_id, rel, lineno, hints))

            if _QUARTZ_SCHEDULE_RE.search(line_text):
                caller = graph._enclosing_symbol(rel, lineno)
                if caller is not None:
                    quartz_callers.append((caller.symbol_id, rel, lineno, []))

            for m in _JVM_NEW_TASK_RE.finditer(line_text):
                caller = graph._enclosing_symbol(rel, lineno)
                if caller is not None:
                    task_cls = m.group(1)
                    if task_cls not in {"Runnable", "Callable"}:
                        jvm_task_callers.append((caller.symbol_id, rel, lineno, task_cls))

            for m in _JVM_ANON_TASK_RE.finditer(line_text):
                caller = graph._enclosing_symbol(rel, lineno)
                if caller is not None:
                    jvm_anon_task_callers.append((caller.symbol_id, rel, lineno, m.group(1)))

            for m in _JVM_TASK_VAR_SUBMIT_RE.finditer(line_text):
                caller = graph._enclosing_symbol(rel, lineno)
                if caller is None:
                    continue
                var_name = m.group(1)
                c_body = "\n".join(lines[max(0, caller.line_start - 1) : min(len(lines), lineno)])
                for loc_var, cls_name in _JVM_LOCAL_NEW_RE.findall(c_body):
                    if loc_var == var_name and cls_name not in {"Runnable", "Callable"}:
                        jvm_task_callers.append((caller.symbol_id, rel, lineno, cls_name))

    # Pass 2: Resolve Spring AOP advice expressions (after global pointcuts are collected).
    spring_aspect_advices: dict[str, list[tuple[str, int]]] = defaultdict(list)
    spring_within_advices: dict[str, list[tuple[str, int]]] = defaultdict(list)

    for _aspect_cid, pointcut_anns, class_methods in aspect_classes:
        for ms in class_methods:
            m_blob = " ".join(str(d) for d in ms.decorators) + "\n" + ms.signature
            for adv_m in _SPRING_ADVICE_RE.finditer(m_blob):
                expr = adv_m.group(1)
                matched_anns: set[str] = set()
                matched_withins: set[str] = set()

                for tok in _SPRING_ANN_EXPR_RE.findall(expr):
                    if "." in tok or tok[:1].isupper():
                        matched_anns.add(tok.rsplit(".", 1)[-1])
                    else:
                        ann_type = _extract_param_annotation_type(ms.signature, tok)
                        if ann_type:
                            matched_anns.add(ann_type)

                for tok in _SPRING_WITHIN_EXPR_RE.findall(expr):
                    if "." in tok or tok[:1].isupper():
                        matched_withins.add(tok.rsplit(".", 1)[-1])
                    else:
                        ann_type = _extract_param_annotation_type(ms.signature, tok)
                        if ann_type:
                            matched_withins.add(ann_type)

                for ref_name in re.findall(r"\b([A-Za-z_]\w*)\s*\(\s*\)", expr):
                    if ref_name in pointcut_anns:
                        matched_anns.update(pointcut_anns[ref_name])
                    elif ref_name in global_pointcut_anns:
                        matched_anns.update(global_pointcut_anns[ref_name])

                for ann_name in matched_anns:
                    spring_aspect_advices[ann_name].append((ms.symbol_id, ms.line_start))
                for ann_name in matched_withins:
                    spring_within_advices[ann_name].append((ms.symbol_id, ms.line_start))

    # Wire Spring AOP @Aspect advice edges to annotated JVM methods.
    for ann_name, advices in spring_aspect_advices.items():
        targets = jvm_annotated_methods.get(ann_name)
        if not targets:
            continue
        for target_sid in targets[:80]:
            target_sym = graph.symbols[target_sid]
            for advice_sid, _ in advices[:max_impls]:
                if target_sid != advice_sid:
                    _add_edge(
                        graph,
                        target_sid,
                        advice_sid,
                        "middleware",
                        target_sym.line_start,
                        confidence=0.88,
                        detail=f"spring_aop:@{ann_name}",
                    )

    for ann_name, advices in spring_within_advices.items():
        targets = jvm_within_annotated_methods.get(ann_name)
        if not targets:
            continue
        for target_sid in targets[:80]:
            target_sym = graph.symbols[target_sid]
            for advice_sid, _ in advices[:max_impls]:
                if target_sid != advice_sid:
                    _add_edge(
                        graph,
                        target_sid,
                        advice_sid,
                        "middleware",
                        target_sym.line_start,
                        confidence=0.84,
                        detail=f"spring_aop:@within({ann_name})",
                        approximate=True,
                    )

    # Pass 3: Wire Quartz JobBuilder / scheduleJob async bridges.
    if quartz_callers and quartz_job_classes:
        super_map: dict[str, list[str]] = defaultdict(list)
        for base_cid, impls in graph.class_impls.items():
            for impl_cid in impls:
                super_map[impl_cid].append(base_cid)

        def _job_entry_methods(job_cid: str) -> list[str]:
            entries: list[str] = []
            for mname in ("execute", "executeInternal"):
                for mid in graph.methods_by_class.get(job_cid, {}).get(mname, ()):
                    if not graph.symbols[mid].is_declaration:
                        entries.append(mid)
            if not entries:
                for base_cid in super_map.get(job_cid, ()):
                    for mname in ("execute", "executeInternal"):
                        for mid in graph.methods_by_class.get(base_cid, {}).get(mname, ()):
                            if not graph.symbols[mid].is_declaration:
                                entries.append(mid)
            if not entries:
                for mid in graph.methods_by_class.get(job_cid, {}).get("doExecute", ()):
                    if not graph.symbols[mid].is_declaration:
                        entries.append(mid)
            return list(dict.fromkeys(entries))

        # Ensure abstract execute()/executeInternal() bridges to concrete doExecute() when lacking out-edges.
        for job_cid in quartz_job_classes:
            for exec_name in ("execute", "executeInternal"):
                for exec_mid in graph.methods_by_class.get(job_cid, {}).get(exec_name, ()):
                    exec_sym = graph.symbols[exec_mid]
                    if exec_sym.is_declaration:
                        continue
                    has_do_edge = any(
                        graph.symbols[e.dst_id].name == "doExecute"
                        for e in graph.out_edges.get(exec_mid, ())
                    )
                    if not has_do_edge:
                        for sub_cid in graph.class_impls.get(job_cid, ())[:max_impls]:
                            for do_mid in graph.methods_by_class.get(sub_cid, {}).get(
                                "doExecute", ()
                            ):
                                if not graph.symbols[do_mid].is_declaration:
                                    _add_edge(
                                        graph,
                                        exec_mid,
                                        do_mid,
                                        "polymorphic_impl",
                                        graph.symbols[do_mid].line_start,
                                        confidence=0.86,
                                        detail="quartz_do_execute",
                                    )

        linked_quartz_callers: set[str] = set()
        # Process explicit/hinted JobBuilder.newJob callers first.
        for caller_id, _rel, lineno, hints in quartz_callers:
            if not hints:
                continue
            matched_cids: list[tuple[str, float, str, bool]] = []
            for hint in hints:
                for cid in graph.classes_by_name.get(hint, ()):
                    if cid in quartz_job_classes:
                        is_multi = len(hints) > 1
                        conf = 0.88 if is_multi else 0.9
                        matched_cids.append((cid, conf, f"quartz_job:{hint}", is_multi))
            if matched_cids:
                for cid, conf, detail, is_approx in matched_cids[:max_impls]:
                    for entry_mid in _job_entry_methods(cid):
                        if caller_id != entry_mid:
                            _add_edge(
                                graph,
                                caller_id,
                                entry_mid,
                                "async_task",
                                lineno,
                                confidence=conf,
                                detail=detail,
                                approximate=is_approx,
                            )
                            linked_quartz_callers.add(caller_id)

        # Fallback for unresolved JobBuilder.newJob / scheduler.scheduleJob callers.
        for caller_id, rel, lineno, _hints in quartz_callers:
            if caller_id in linked_quartz_callers:
                continue
            caller_mod = rel.split("/", 1)[0] if "/" in rel else ""
            ordered_jobs = sorted(
                quartz_job_classes,
                key=lambda cid: (
                    0 if graph.symbols[cid].file_path.split("/", 1)[0] == caller_mod else 1,
                    graph.symbols[cid].file_path,
                ),
            )
            for cid in ordered_jobs[:max_impls]:
                for entry_mid in _job_entry_methods(cid):
                    if caller_id != entry_mid:
                        _add_edge(
                            graph,
                            caller_id,
                            entry_mid,
                            "async_task",
                            lineno,
                            confidence=0.78,
                            detail="quartz_schedule",
                            approximate=True,
                        )
                        linked_quartz_callers.add(caller_id)

    # Pass 4: Wire inline JVM Runnable / Callable task instantiations.
    for caller_id, _rel, lineno, task_cls in jvm_task_callers:
        cands = list(graph.classes_by_name.get(task_cls, ()))
        if jvm_task_classes:
            preferred = [cid for cid in cands if cid in jvm_task_classes]
            if preferred:
                cands = preferred
        for cid in cands[:max_impls]:
            for mname in ("run", "call"):
                for mid in graph.methods_by_class.get(cid, {}).get(mname, ()):
                    if caller_id != mid and not graph.symbols[mid].is_declaration:
                        _add_edge(
                            graph,
                            caller_id,
                            mid,
                            "async_task",
                            lineno,
                            confidence=0.88,
                            detail=f"jvm_task:{task_cls}",
                        )

    # Anonymous inner-class Runnable / Callable bodies nested inside caller.
    for caller_id, rel, lineno, task_iface in jvm_anon_task_callers:
        caller_sym = graph.symbols.get(caller_id)
        if caller_sym is None:
            continue
        for sid in graph.by_file.get(rel, ()):
            if sid == caller_id:
                continue
            sym = graph.symbols[sid]
            if (
                sym.kind in {"method", "function"}
                and sym.name in {"run", "call"}
                and not sym.is_declaration
                and lineno <= sym.line_start <= caller_sym.line_end
            ):
                _add_edge(
                    graph,
                    caller_id,
                    sid,
                    "async_task",
                    lineno,
                    confidence=0.84,
                    detail=f"jvm_anon_task:{task_iface}",
                    approximate=True,
                )
                break
