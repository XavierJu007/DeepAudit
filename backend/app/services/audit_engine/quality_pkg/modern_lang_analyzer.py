"""Tree-sitter quality analyzer for C#, Ruby, Rust, and PHP."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterator
from typing import Any

from app.services.audit_engine.ast_context import (
    _get_ts_parser,
    _node_end_line,
    _node_line,
    _node_text,
)

from .constants import _GOD_CLASS_METHOD_THRESHOLD
from .files_and_metrics import _count_code_lines, _emit_complexity_and_structure
from .models import _AnalysisState, _make_finding, _qa_attr, _SourceFile

_TextFn = Callable[[Any], str]
_LineFn = Callable[[Any], int]
_C = frozenset[str]
_Cand = tuple[Any, str, str, str, str]
_S = {
    k: (cl, tuple(frozenset(p.split()) for p in raw.split(";")))
    for k, cl, raw in (
        (
            "csharp",
            "csharp",
            "method_declaration constructor_declaration local_function_statement lambda_expression;block;if_statement;;for_statement foreach_statement while_statement do_statement;switch_statement switch_expression;switch_section switch_expression_arm;conditional_expression;catch_clause;&& || ??;class_declaration struct_declaration record_declaration;method_declaration constructor_declaration;invocation_expression",
        ),
        (
            "ruby",
            "python",
            "method singleton_method;body_statement;if unless;if_modifier unless_modifier while_modifier until_modifier;for while until;case;when;conditional;rescue;&& || and or;class module;method singleton_method;call",
        ),
        (
            "rust",
            "rust",
            "function_item closure_expression;block;if_expression;;for_expression while_expression loop_expression;match_expression;match_arm;;;&& ||;impl_item trait_item;function_item function_signature_item;call_expression",
        ),
        (
            "php",
            "php",
            "method_declaration function_definition anonymous_function arrow_function;compound_statement;if_statement;;for_statement foreach_statement while_statement do_statement;switch_statement match_expression;case_statement match_conditional_expression;conditional_expression;catch_clause;&& || ?? and or;class_declaration trait_declaration enum_declaration;method_declaration;function_call_expression member_call_expression",
        ),
    )
}
_FN, _BD, _IF, _MIF, _LP, _SW, _CS, _TR, _CT, _OP, _TY, _MT, _CL = range(13)
_CS_HIGH = frozenset(
    "SqlConnection NpgsqlConnection MySqlConnection SqliteConnection DbConnection "
    "SqlCommand SqlDataReader TcpClient Socket".split()
)
_CS_DISP = _CS_HIGH | frozenset(
    "FileStream StreamReader StreamWriter BinaryReader BinaryWriter NetworkStream ZipArchive".split()
)
_REMS = {
    "C#": "Wrap in `using var ... = new ...;` or call `.Dispose()` in a `finally` block.",
    "Ruby": "Use block form `File.open(...) { |f| ... }` or close in an `ensure` clause.",
    "PHP": "Call `fclose($handle)` in a `finally` block or return the handle to the caller.",
}


def _iter_wp(root: Any, stop: _C = frozenset(), skip: bool = False) -> Iterator[tuple[Any, Any]]:
    st: list[tuple[Any, Any]] = (
        [(c, root) for c in reversed(root.named_children)] if skip else [(root, None)]
    )
    while st:
        n, p = st.pop()
        if not (stop and n.type in stop):
            yield n, p
            st.extend((c, n) for c in reversed(n.named_children))


def _tail(node: Any, tf: _TextFn) -> str:
    if node is None:
        return ""
    if node.type == "generic_type":
        return _tail(node.child_by_field_name("type"), tf)
    if node.type in {"qualified_name", "scoped_type_identifier"}:
        return tf(nm).strip() if (nm := node.child_by_field_name("name")) is not None else ""
    raw = tf(node).strip().lstrip("\\:")
    return raw.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("\\", 1)[-1].split("<", 1)[0]


def _lruns(root: Any, ops: _C) -> int:
    runs, st = 0, list[tuple[Any, str | None]]([(root, None)])
    while st:
        e, prev = st.pop()
        if e.type == "parenthesized_expression" and e.named_children:
            st.append((e.named_children[0], prev))
        elif e.type in {"binary_expression", "binary"}:
            if op := next(
                (str(c.type) for c in e.children if not c.is_named and c.type in ops), ""
            ):
                runs += int(op != prev)
                st.extend((ch, op) for f in ("right", "left") if (ch := e.child_by_field_name(f)))
    return runs


def _call_tail(n: Any, lang: str, tf: _TextFn) -> str:
    cb = n.child_by_field_name
    if lang == "ruby":
        return tf(m).strip() if (m := cb("method")) is not None else ""
    if lang == "php" and n.type == "member_call_expression":
        return tf(m).strip() if (m := cb("name")) is not None else ""
    if (fn := cb("function")) is None:
        return ""
    if lang == "csharp" and fn.type == "member_access_expression":
        return tf(m).strip() if (m := fn.child_by_field_name("name")) is not None else ""
    return _tail(fn, tf) if lang == "php" else (tf(fn).strip() if fn.type == "identifier" else "")


def _metrics(
    fn: Any, body: Any, fname: str, lang: str, sp: tuple[_C, ...], lf: _LineFn, tf: _TextFn
) -> tuple[int, int, int, int, int]:
    """Iteratively compute (cyclomatic, cognitive, param_count, max_depth, deepest_line)."""
    pn = fn.child_by_field_name("parameters")
    p = (
        0
        if pn is None
        else sum(1 for c in pn.named_children if c.type != "self_parameter")
        if lang == "rust"
        else sum(1 for c in pn.named_children if c.type == "parameter")
        if lang == "csharp"
        else len(pn.named_children)
    )
    cyc, cog, md, dl = 1, 0, 0, lf(fn)
    st: list[tuple[Any, int, bool, bool]] = [(body, 0, False, False)]

    def _bump(d: int, n: Any) -> int:
        nonlocal md, dl
        if (nd := d + 1) > md:
            md, dl = nd, lf(n)
        return nd

    while st:
        n, d, lg, ei = st.pop()
        nt, cb, nd, nlg = n.type, n.child_by_field_name, d, False
        if nt in sp[_FN] and n.id != fn.id:
            continue
        if nt in sp[_IF] or nt == "elsif":
            flat = ei or nt == "elsif"
            cyc, cog, nd = cyc + 1, cog + (1 if flat else 1 + d), d if flat else _bump(d, n)
            for alt in n.children_by_field_name("alternative"):
                if alt.type == "else_if_clause":
                    cyc, cog = cyc + 1, cog + 1
                    st.extend(
                        (c, nd if f == "body" else max(0, nd - 1), False, False)
                        for f in ("body", "condition")
                        if (c := alt.child_by_field_name(f))
                    )
                elif alt.type == "elsif" or alt.type in sp[_IF]:
                    st.append((alt, nd, False, True))
                elif alt.type == "else_clause" and alt.named_children:
                    inn = alt.named_children[0]
                    cog += int(inn.type not in sp[_IF])
                    st.append((inn, nd, False, inn.type in sp[_IF]))
                else:
                    cog += 1
                    st.append((alt, nd, False, False))
            if (cs := cb("consequence") or cb("body")) is not None:
                st.append((cs, nd, False, False))
            if (cd := cb("condition")) is not None:
                st.append((cd, max(0, nd - 1), False, False))
            continue
        if nt in sp[_MIF]:
            cyc, cog = cyc + 1, cog + 1 + d
        elif nt in sp[_LP] or nt in sp[_CT]:
            cyc, cog, nd = cyc + 1, cog + 1 + d, _bump(d, n)
        elif nt in sp[_SW]:
            cog, nd = cog + 1 + d, _bump(d, n)
        elif nt in sp[_CS]:
            pat = cb("pattern") if lang == "rust" else None
            cs_def = lang == "csharp" and any(
                (not c.is_named and c.type == "default") or c.type == "discard_pattern"
                for c in n.children
            )
            rs_def = pat is not None and any(
                c.type == "wildcard_pattern" or (not c.is_named and c.type == "_")
                for c in pat.children
            )
            cyc += int(not (cs_def or rs_def))
        elif nt in sp[_TR]:
            cyc, cog, nd = cyc + 1, cog + 1 + d, d + 1
        elif nt == "parenthesized_expression":
            nlg = lg
        elif nt in {"binary_expression", "binary"} and any(
            not c.is_named and c.type in sp[_OP] for c in n.children
        ):
            cyc, cog, nlg = cyc + 1, cog + (0 if lg else _lruns(n, sp[_OP])), True
        elif nt in sp[_CL] and not fname.startswith("<") and _call_tail(n, lang, tf) == fname:
            cog += 1
        st.extend((c, nd, nlg, False) for c in reversed(n.named_children))
    return cyc, cog, p, md, dl


def _god(state: _AnalysisState, path: str, nm: str, s: int, e: int, cnt: int) -> None:
    if cnt < (thr := _qa_attr("_GOD_CLASS_METHOD_THRESHOLD", _GOD_CLASS_METHOD_THRESHOLD)):
        return
    f = _qa_attr("_make_finding", _make_finding)(
        rule_id="qual-god-class",
        vulnerability_type="god_class",
        category="structure",
        severity="high" if cnt > 25 else "medium",
        title=f"God class {nm} ({cnt} methods)",
        title_zh=f"类 {nm} 职责过重 ({cnt} 个方法)",
        file_path=path,
        line_start=s,
        line_end=e,
        symbol_name=nm,
        summary=f"`{nm}` has {cnt} methods (>= {thr}).",
        domain_metrics={"method_count": cnt},
        remediation="Decompose into focused collaborators.",
    )
    state.findings.append(f)


def _res_node(
    n: Any,
    p: Any,
    lang: str,
    tf: _TextFn,
    mgd: set[str],
    mids: set[int],
    vds: dict[int, Any],
    out: list[_Cand],
) -> None:
    nt, cb, nc = n.type, n.child_by_field_name, n.named_children
    if nt in {"return_statement", "return"}:
        if lang == "ruby":
            for c in nc:
                for t in c.named_children if c.type == "argument_list" else (c,):
                    if t.type == "identifier":
                        mgd.add(tf(t).strip())
                    elif t.type == "call":
                        mids.add(int(t.id))
        elif nc and nc[0].type == ("identifier" if lang == "csharp" else "variable_name"):
            mgd.add(tf(nc[0]).strip())
        return
    if lang == "csharp":
        if nt == "using_statement" or (
            nt == "local_declaration_statement"
            and any(not c.is_named and c.type == "using" for c in n.children)
        ):
            if nt == "using_statement":
                b = cb("body")
                mgd.update(
                    tf(c).strip() for c in nc if (not b or c.id != b.id) and c.type == "identifier"
                )
            if vd := next((c for c in nc if c.type == "variable_declaration"), None):
                mids.add(int(vd.id))
        elif nt == "variable_declaration":
            vds.update((int(c.id), n) for c in nc if c.type == "variable_declarator")
        elif (
            nt == "invocation_expression"
            and (fn := cb("function"))
            and fn.type == "member_access_expression"
        ):
            ex, mn = fn.child_by_field_name("expression"), fn.child_by_field_name("name")
            if (
                ex
                and ex.type == "identifier"
                and mn
                and tf(mn).strip() in {"Dispose", "DisposeAsync", "Close"}
            ):
                mgd.add(tf(ex).strip())
        elif nt in {"object_creation_expression", "implicit_object_creation_expression"} and (
            not p or p.type not in {"using_statement", "return_statement"}
        ):
            d = vds.get(int(p.id)) if p and p.type == "variable_declarator" else None
            if not (d and int(d.id) in mids):
                tn = (
                    cb("type")
                    if nt == "object_creation_expression"
                    else (d.child_by_field_name("type") if d else None)
                )
                if (rt := _tail(tn, tf)) in _CS_DISP:
                    vn = p.child_by_field_name("name") if d and p else None
                    out.append(
                        (
                            n,
                            rt,
                            tf(vn).strip() if vn else "",
                            "high" if rt in _CS_HIGH else "medium",
                            "C#",
                        )
                    )
    elif lang == "ruby" and nt == "call" and (rv := cb("receiver")) and (m := cb("method")):
        mn = tf(m).strip()
        if mn == "close" and rv.type == "identifier":
            mgd.add(tf(rv).strip())
        elif (
            mn == "open"
            and rv.type in {"constant", "scope_resolution"}
            and (rn := _tail(rv, tf)) in {"File", "IO"}
            and int(n.id) not in mids
            and not cb("block")
            and not (
                (ar := cb("arguments"))
                and any(c.type == "block_argument" for c in ar.named_children)
            )
        ):
            lv = p.child_by_field_name("left") if p and p.type == "assignment" else None
            out.append(
                (
                    n,
                    f"{rn}.open",
                    tf(lv).strip() if lv and lv.type == "identifier" else "",
                    "medium",
                    "Ruby",
                )
            )
    elif lang == "php" and nt == "function_call_expression":
        fn = _tail(cb("function"), tf).lower()
        if fn == "fclose" and (args := cb("arguments")):
            for a in args.named_children:
                inn = a.named_children[0] if a.type == "argument" and a.named_children else a
                if inn.type == "variable_name":
                    mgd.add(tf(inn).strip())
                elif inn.type == "function_call_expression":
                    mids.add(int(inn.id))
        elif fn == "fopen" and int(n.id) not in mids and (not p or p.type != "return_statement"):
            lv = p.child_by_field_name("left") if p and p.type == "assignment_expression" else None
            out.append(
                (
                    n,
                    "fopen",
                    tf(lv).strip() if lv and lv.type == "variable_name" else "",
                    "medium",
                    "PHP",
                )
            )


def _check_scope(
    root: Any, sp: tuple[_C, ...], lang: str, path: str, sym: str, state: _AnalysisState
) -> None:
    if lang == "rust":
        return
    mk = _qa_attr("_make_finding", _make_finding)
    lf, ef, tf = (
        _qa_attr("_node_line", _node_line),
        _qa_attr("_node_end_line", _node_end_line),
        _qa_attr("_node_text", _node_text),
    )
    mgd, mids, vds, out = set[str](), set[int](), dict[int, Any](), list[_Cand]()
    for n, p in _iter_wp(root, sp[_FN], skip=True):
        if n.type in sp[_CT]:
            b = (
                n.child_by_field_name("body")
                if lang == "ruby"
                else next((c for c in n.named_children if c.type in sp[_BD]), None)
            )
            if (b is None and lang == "ruby") or (
                b and not any(c.type != "comment" for c in b.named_children)
            ):
                k = "rescue" if lang == "ruby" else "catch"
                state.findings.append(
                    mk(
                        rule_id="qual-swallowed-exception",
                        vulnerability_type="swallowed_exception",
                        category="error_handling",
                        severity="medium",
                        title=f"Empty {k} block swallows exception",
                        title_zh=f"空的 {k} 代码块静默吞掉异常",
                        file_path=path,
                        line_start=lf(n),
                        line_end=ef(n),
                        symbol_name=sym,
                        summary=f"Empty `{k}` block discards errors.",
                        domain_metrics={"exception_type": k},
                        remediation=f"Log or handle errors in `{k}`.",
                    )
                )
        _res_node(n, p, lang, tf, mgd, mids, vds, out)
    for n, api, vn, sev, lbl in out:
        if not (vn and vn in mgd):
            d = vn or api
            state.findings.append(
                mk(
                    rule_id="qual-unclosed-resource",
                    vulnerability_type="resource_leak",
                    category="resource_leak",
                    severity=sev,
                    title=f"Unclosed {lbl} resource {d} ({api})",
                    title_zh=f"{lbl} 资源未关闭：{d} ({api})",
                    file_path=path,
                    line_start=lf(n),
                    line_end=ef(n),
                    symbol_name=sym,
                    summary=f"Resource `{d}` ({api}) has no close/dispose in scope.",
                    domain_metrics={"resource_api": api},
                    remediation=_REMS[lbl],
                )
            )


def _analyze_modern_lang_file(src: _SourceFile, state: _AnalysisState) -> None:
    """Analyze C#, Ruby, Rust, and PHP source files for quality findings."""
    entry = _S.get(src.language)
    if (
        entry is None
        or (parser := _qa_attr("_get_ts_parser", _get_ts_parser)(src.language)) is None
    ):
        return
    cl, sp = entry
    cloc = _qa_attr("_count_code_lines", _count_code_lines)
    ecx = _qa_attr("_emit_complexity_and_structure", _emit_complexity_and_structure)
    lf, ef, tf = (
        _qa_attr("_node_line", _node_line),
        _qa_attr("_node_end_line", _node_end_line),
        _qa_attr("_node_text", _node_text),
    )
    root = parser.parse(src.text.encode("utf-8", errors="replace")).root_node
    rimpls: dict[str, tuple[int, int, int]] = defaultdict(lambda: (0, 0, 0))
    for n, _ in _iter_wp(root):
        cb = n.child_by_field_name
        if n.type in sp[_TY] and (b := cb("body")) is not None:
            mc = sum(1 for c in b.named_children if c.type in sp[_MT])
            if src.language == "rust" and n.type == "impl_item" and (tn := _tail(cb("type"), tf)):
                ps, pe, pc = rimpls[tn]
                rimpls[tn] = (lf(n) if ps == 0 else min(ps, lf(n)), max(pe, ef(n)), pc + mc)
            elif (nn := cb("name")) is not None:
                _god(state, src.rel_path, _tail(nn, tf), lf(n), ef(n), mc)
        if n.type in sp[_FN] and (b := cb("body")) is not None and b.type in sp[_BD]:
            s, e = lf(n), ef(n)
            nm = tf(nn).strip() if (nn := cb("name")) is not None else f"<anonymous:{s}>"
            cyc, cog, prm, dep, dl = _metrics(n, b, nm, src.language, sp, lf, tf)
            ecx(
                state,
                file_path=src.rel_path,
                symbol_name=nm,
                start_line=s,
                end_line=e,
                cyclomatic=cyc,
                cognitive=cog,
                loc=cloc(src.lines, s, e, cl),
                param_count=prm,
                max_depth=dep,
                deepest_line=dl,
            )
            _check_scope(b, sp, src.language, src.rel_path, nm, state)
    for tn, (s, e, cnt) in sorted(rimpls.items()):
        _god(state, src.rel_path, tn, s, e, cnt)
    _check_scope(root, sp, src.language, src.rel_path, "<module>", state)
