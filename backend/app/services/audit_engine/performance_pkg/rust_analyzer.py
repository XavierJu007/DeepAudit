"""Rust tree-sitter performance bottleneck analyzer."""

from __future__ import annotations

import re
from typing import Any

from app.services.audit_engine import ast_context as _ac

from . import findings as _f

_TEST_ATTR_RE = re.compile(r"^(?:cfg\s*\(\s*test\s*\)|(?:[A-Za-z0-9_]+::)*test|bench)\b")
_DB_CONN_RE = re.compile(
    r"(?:^|_)(?:db|pool|conn|connection|tx|txn|client|executor|store|repo)$", re.I
)
_IDENT_RE, _CHEAP_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*"), re.compile(r"\b(?:Arc|Rc|Weak)\s*<")
_ASYNC_P = ("tokio::sync::", "async_std::sync::", "futures::lock::", "smol::lock::")
_LOCK_M = {"lock", "try_lock", "read", "try_read", "write", "try_write"}
_WRAPPERS = {"unwrap", "expect", "unwrap_or_else", "ok"}
_DROPS = {"drop", "std::mem::drop", "mem::drop", "core::mem::drop"}
_NET_BLK = {"TcpStream", "TcpListener", "UdpSocket", "ToSocketAddrs"}
_FS_SKIP = {"Permissions", "Metadata", "FileType"}
_RE_OWN = {"Regex", "RegexBuilder", "RegexSet"}
_DIESEL_FN = {"sql_query", "insert_into", "update", "delete", "select"}
_DIESEL_DSL = set(
    "filter find select inner_join left_join order order_by group_by set values limit offset returning on_conflict".split()
)
_DIESEL_TM = {"load", "load_iter", "first", "get_result", "get_results", "execute"}
_SQLX_EX = {"fetch_one", "fetch_all", "fetch_optional", "fetch", "execute"}
_REQ_M = {"get", "post", "put", "patch", "delete", "head", "request", "execute", "send"}
_CHEAP_FN = ("Arc::new", "Arc::clone", "Rc::new", "Rc::clone", "Weak::clone")
_OFFLOAD = ("spawn_blocking", "block_in_place", "thread::spawn")
_T_ALOCK, _T_BCLIENT, _T_CHEAP, _F_ASYNC, _F_ONCE = 1, 2, 4, 1, 2

_Scope = tuple[dict[str, tuple[int, str]], dict[str, int], dict[str, str]]
_Frame = tuple[Any, str | None, int, int, _Scope, set[tuple[int, str]]]


def _fork(sc: _Scope, clear: bool = False) -> _Scope:
    return ({} if clear else dict(sc[0]), dict(sc[1]), sc[2])


def _txt(n: Any) -> str:
    if n is None or int(n.end_byte) - int(n.start_byte) > 160:
        return ""
    return _ac._node_text(n).strip()


def _res(path: str, uses: dict[str, str]) -> str:
    c = path.removeprefix("::")
    h, sep, rest = c.partition("::")
    m = uses.get(h)
    return (f"{m}::{rest}" if sep else m) if m else c


def _non_test_children(node: Any) -> list[Any]:
    kept, test_attr = [], False
    for ch in node.named_children:
        ct = str(ch.type)
        if ct == "attribute_item":
            test_attr = test_attr or bool(_TEST_ATTR_RE.search(_txt(ch).lstrip("#[")))
        elif ct not in {"line_comment", "block_comment"}:
            if not (test_attr and ct in {"mod_item", "function_item", "use_declaration"}):
                kept.append(ch)
            test_attr = False
    return kept


def _has_async(n: Any) -> bool:
    for c in n.children:
        if str(c.type) == "async" or (str(c.type) == "function_modifiers" and "async" in _txt(c)):
            return True
    return False


def _parse_use(arg: Any, uses: dict[str, str], crates: set[str]) -> None:
    st: list[tuple[Any, str]] = [(arg, "")]
    while st:
        cur, pref = st.pop()
        nt, cf = str(cur.type), cur.child_by_field_name
        if nt == "use_list":
            st.extend((ch, pref) for ch in cur.named_children)
            continue
        pn = cf("path") if nt in {"use_as_clause", "scoped_use_list"} else cur
        raw = "" if nt == "self" else _txt(pn).removeprefix("::")
        full = f"{pref}::{raw}" if (pref and raw) else (raw or pref)
        if not full:
            continue
        crates.add(full.split("::", 1)[0])
        if nt == "scoped_use_list" and (lst := cf("list")) is not None:
            st.extend((ch, full) for ch in lst.named_children)
        elif nt == "use_as_clause" and (alias := _txt(cf("alias"))):
            uses[alias] = full
        elif nt not in {"scoped_use_list", "use_as_clause", "use_wildcard"}:
            uses[full.rsplit("::", 1)[-1]] = full


def _call_target(node: Any) -> tuple[str, str, Any | None]:
    fn = node.child_by_field_name("function")
    if fn is not None and str(fn.type) == "generic_function":
        fn = fn.child_by_field_name("function")
    if fn is None:
        return "", "", None
    ft = str(fn.type)
    if ft in {"identifier", "scoped_identifier"}:
        return "path", _txt(fn).removeprefix("::"), None
    if ft == "field_expression":
        return "method", _txt(fn.child_by_field_name("field")), fn.child_by_field_name("value")
    return "", "", None


def _bound_idents(pattern: Any) -> list[str]:
    names: list[str] = []
    st: list[Any] = [pattern] if pattern is not None else []
    for _ in range(16):
        if not st:
            break
        cur = st.pop()
        ct = str(cur.type)
        if ct == "identifier" and (t := _txt(cur)) and t != "_":
            names.append(t)
        elif ct == "tuple_struct_pattern":
            tn = cur.child_by_field_name("type")
            if _txt(tn) not in {"Err", "None"}:
                st.extend(c for c in cur.named_children if c != tn)
        elif ct in {"mut_pattern", "match_pattern", "tuple_pattern"}:
            st.extend(cur.named_children)
    return names


def _tag_vars(ptype: str, val: Any, names: list[str], sc: _Scope) -> None:
    if not names:
        return
    bits = _T_CHEAP if _CHEAP_RE.search(ptype) else 0
    if ptype:
        toks, uses, bc = _IDENT_RE.findall(ptype), sc[2], "reqwest::blocking::Client"
        al = any(p in ptype for p in _ASYNC_P) or any(
            uses.get(t, "").startswith(_ASYNC_P) for t in toks
        )
        bits |= _T_ALOCK if ("Mutex" in ptype or "RwLock" in ptype) and al else 0
        bits |= _T_BCLIENT if bc in ptype or any(uses.get(t) == bc for t in toks) else 0
    if val is not None and str(val.type) == "call_expression":
        vk, vn, _ = _call_target(val)
        vr = _res(vn, sc[2]) if vk == "path" else ""
        bits |= _T_CHEAP if vr.endswith(_CHEAP_FN) else 0
        bits |= _T_ALOCK if vr.startswith(_ASYNC_P) and vr.endswith("::new") else 0
        bits |= _T_BCLIENT if vr == "reqwest::blocking::Client::new" else 0
    for n in names if bits else ():
        sc[1][n] = sc[1].get(n, 0) | bits


def _sync_lock(expr: Any, sc: _Scope) -> str | None:
    cur = expr
    for _ in range(8):
        if cur is None:
            return None
        ct = str(cur.type)
        if ct in {"parenthesized_expression", "try_expression"}:
            cur = cur.named_children[0] if cur.named_children else None
            continue
        if ct != "call_expression":
            return None
        k, nm, rv = _call_target(cur)
        if k == "method" and nm in _WRAPPERS and rv is not None:
            cur = rv
            continue
        an = cur.child_by_field_name("arguments")
        nargs = len(an.named_children) if an is not None else 0
        if k == "method" and nm in _LOCK_M and nargs == 0:
            rt = _txt(rv)
            base = rt.split(".", 1)[0].lstrip("&*") if rt else ""
            sym = "Mutex" if nm == "try_lock" else "RwLock"
            at = nm.startswith("try_") and sc[2].get(sym, "").startswith(_ASYNC_P)
            return None if (sc[1].get(base, 0) & _T_ALOCK) or at else f"{rt or 'lock'}.{nm}()"
        if k == "path" and nargs == 1:
            r = _res(nm, sc[2])
            own, _, meth = r.rpartition("::")
            ok = meth in _LOCK_M and not own.startswith(_ASYNC_P)
            return f"{r}(...)" if ok and own.endswith(("Mutex", "RwLock")) else None
        return None
    return None


def _await_temp_lock(node: Any, sc: _Scope) -> str | None:
    op = node.named_children[0] if node.named_children else None
    if op is None or str(op.type) != "call_expression":
        return None
    k, nm, _ = _call_target(op)
    if k == "method" and nm in _LOCK_M:
        return None
    an = op.child_by_field_name("arguments")
    st: list[tuple[Any, int]] = [(a, 0) for a in (an.named_children if an else ())]
    for _ in range(24):
        if not st:
            break
        cur, d = st.pop()
        if (desc := _sync_lock(cur, sc)) is not None:
            return desc
        if d < 4:
            st.extend((ch, d + 1) for ch in cur.named_children)
    return None


def _inspect_chain(recv: Any, uses: dict[str, str]) -> tuple[bool, bool, str]:
    cur, has_root, has_dsl, rid = recv, False, False, ""
    for _ in range(12):
        if cur is None:
            break
        ct = str(cur.type)
        if ct == "call_expression":
            k, nm, inner = _call_target(cur)
            if k == "method":
                has_dsl, cur = has_dsl or nm in _DIESEL_DSL, inner
                continue
            if k == "path":
                r = _res(nm, uses)
                has_root = r.startswith("sqlx::query") or (
                    r.startswith("diesel::") and r[8:] in _DIESEL_FN
                )
        elif ct == "macro_invocation":
            has_root = _res(_txt(cur.child_by_field_name("macro")), uses).startswith("sqlx::query")
        elif ct == "scoped_identifier":
            t = _txt(cur)
            has_dsl, rid = has_dsl or t.endswith("::table") or "::dsl::" in t, t.rsplit("::", 1)[-1]
        elif ct in {"identifier", "field_expression"}:
            rid = _txt(cur if ct == "identifier" else cur.child_by_field_name("field"))
        break
    return has_root, has_dsl, rid


def _rust_finding(
    is_lock: bool, p: str, ln: int, end: int, fn: str | None, d: str, meta: int, g: str = ""
) -> dict[str, Any]:
    if is_lock:
        return _f._make_finding(
            rule_id="perf-rust-lock-across-await",
            vulnerability_type="lock_held_across_await",
            category="concurrency",
            severity="high",
            title=f"Sync lock guard '{g}' ({d}) held across .await",
            title_zh=f"同步锁守卫 '{g}'（{d}）跨越 .await 持有",
            file_path=p,
            line_start=ln,
            line_end=end,
            symbol_name=fn,
            summary=f"Guard '{g}' ({d}, line {meta}) held across .await in '{fn or '<anon>'}'.",
            bottleneck_kind="sync_lock_across_await",
            complexity_before="Worker blocked / deadlock risk across .await",
            complexity_after="Guard dropped before .await or async lock used",
            expected_gain="Prevents async executor stalls and deadlocks.",
            remediation="Drop std::sync guard before .await or use tokio::sync locks.",
            extra_metrics={"lock_line": meta, "guard_name": g},
        )
    return _f._make_finding(
        rule_id="perf-rust-clone-in-loop",
        vulnerability_type="clone_in_loop",
        category="memory",
        severity="medium",
        title=f"Repeated .clone() inside hot loop ({d})",
        title_zh=f"热循环内重复调用 .clone()（{d}）",
        file_path=p,
        line_start=ln,
        line_end=end,
        symbol_name=fn,
        summary=f"Calling '{d}' inside a loop (depth={meta}) allocates/copies every iteration.",
        bottleneck_kind="hot_loop_clone",
        complexity_before="O(N) heap allocations / deep copies",
        complexity_after="O(1) borrowed references (&T / &str) or move semantics",
        expected_gain="Eliminates per-iteration heap allocations in hot loops.",
        remediation="Borrow (&T / &str), use into_iter() or Cow<'_, T>, or hoist clones.",
        extra_metrics={"loop_depth": meta},
    )


def _check_call(node: Any, fr: _Frame, p: str, crates: set[str], out: list[dict[str, Any]]) -> int:
    _, fn, fl, dep, sc, _ = fr
    k, nm, rv = _call_target(node)
    if not nm:
        return fl
    an = node.child_by_field_name("arguments")
    args = list(an.named_children) if an is not None else []
    ln, end = _ac._node_line(node), _ac._node_end_line(node)
    cfl = fl
    if k == "path":
        r = _res(nm, sc[2])
        cfl = (cfl & ~_F_ASYNC) if r.endswith(_OFFLOAD) else cfl
        if r.endswith(("LazyLock::new", "Lazy::new")):
            cfl |= _F_ONCE
        if r in _DROPS and len(args) == 1 and str(args[0].type) == "identifier":
            sc[0].pop(_txt(args[0]), None)
        is_fs = r.startswith("std::fs::") and r[9:].split("::", 1)[0] not in _FS_SKIP
        is_net = r.startswith("std::net::") and r[10:].split("::", 1)[0] in _NET_BLK
        is_slp = r in {"std::thread::sleep", "thread::sleep"} or r.startswith("reqwest::blocking::")
        if (fl & _F_ASYNC) and (is_fs or is_net or is_slp):
            out.append(_f._blocking_async_finding(p, ln, end, fn, nm))
        own, _, meth = r.rpartition("::")
        re_src = "::" not in own or own.startswith(("regex::", "fancy_regex::"))
        re_ok = meth == "new" and re_src and own.rsplit("::", 1)[-1] in _RE_OWN
        if dep >= 1 and not (fl & _F_ONCE) and re_ok:
            rf = _f._regex_in_loop_finding(p, ln, end, fn, nm)
            rf["remediation"] = "Hoist Regex::new(...) outside loops or use OnceLock / LazyLock."
            out.append(rf)
        is_db = r.startswith("sqlx::query") or r == "sqlx::raw_sql"
        if dep >= 1 and (is_db or (r.startswith("diesel::") and r[8:] in _DIESEL_FN)):
            out.append(_f._n_plus_one_finding(p, ln, end, fn, nm, dep))
    elif k == "method" and rv is not None:
        if nm in {"get_or_init", "get_or_try_init"}:
            cfl |= _F_ONCE
        rt = _txt(rv)
        if (fl & _F_ASYNC) and nm in _REQ_M and (sc[1].get(rt, 0) & _T_BCLIENT):
            out.append(_f._blocking_async_finding(p, ln, end, fn, f"{rt}.{nm}"))
        if dep >= 1 and nm == "clone" and not args:
            base = rt.split(".", 1)[0].lstrip("&*") if rt else ""
            if not (sc[1].get(base, 0) & _T_CHEAP):
                desc = f"{rt}.clone()" if rt else ".clone()"
                out.append(_rust_finding(False, p, ln, end, fn, desc, dep))
        if dep >= 1 and len(args) == 1 and (nm in _DIESEL_TM or nm in _SQLX_EX):
            at = _txt(args[0])
            if "Ordering::" not in at:
                has_root, has_dsl, rid = _inspect_chain(rv, sc[2])
                if not has_root:
                    c_ok = bool(_DB_CONN_RE.search(at.lstrip("&mut ").strip()))
                    is_d = nm in _DIESEL_TM and (has_dsl or ("diesel" in crates and c_ok))
                    is_s = nm in _SQLX_EX and bool(_DB_CONN_RE.search(rid))
                    if is_d or (is_s and (nm != "execute" or "sqlx" in crates or has_dsl)):
                        desc = f"{rid}.{nm}" if rid else f".{nm}"
                        out.append(_f._n_plus_one_finding(p, ln, end, fn, desc, dep))
    return cfl


def _analyze_rust(rel_path: str, source: str) -> list[dict[str, Any]]:
    """Analyze Rust source for async blocking, locks across .await, loop clones, N+1, and Regex::new."""
    parser = _ac._get_ts_parser("rust")
    if parser is None or not source:
        return []
    root = parser.parse(source.encode("utf-8")).root_node
    uses: dict[str, str] = {}
    crates: set[str] = set()
    scan: list[Any] = [root]
    while scan:
        for ch in _non_test_children(scan.pop()):
            ct = str(ch.type)
            if ct == "use_declaration" and (arg := ch.child_by_field_name("argument")):
                _parse_use(arg, uses, crates)
            elif ct == "mod_item" and (b := ch.child_by_field_name("body")) is not None:
                scan.append(b)
    out: list[dict[str, Any]] = []
    stack: list[_Frame | tuple[_Scope, list[str], int, str]] = [
        (root, None, 0, 0, ({}, {}, uses), set())
    ]
    while stack:
        item = stack.pop()
        if len(item) == 4:
            for n in item[1]:
                item[0][0][n] = (item[2], item[3])
            continue
        node, fn, fl, dep, sc, seen = item
        nt, cf = str(node.type), node.child_by_field_name
        if nt in {"source_file", "declaration_list", "async_block", "block"}:
            nsc = _fork(sc) if nt in {"async_block", "block"} else sc
            nfl = fl | (_F_ASYNC if nt == "async_block" else 0)
            kids = node.named_children if nt == "async_block" else _non_test_children(node)
            stack.extend((c, fn, nfl, dep, nsc, seen) for c in reversed(kids))
            continue
        if nt == "use_declaration" and fn is not None and (arg := cf("argument")):
            _parse_use(arg, sc[2], crates)
            continue
        if nt == "function_item":
            if (body := cf("body")) is not None:
                fsc: _Scope = ({}, {}, dict(sc[2]))
                for p in ps.named_children if (ps := cf("parameters")) else ():
                    pn = _txt(p.child_by_field_name("pattern")).removeprefix("mut ").strip()
                    if str(p.type) == "parameter" and pn:
                        _tag_vars(_txt(p.child_by_field_name("type")), None, [pn], fsc)
                nfl = _F_ASYNC if _has_async(node) else 0
                stack.append((body, _txt(cf("name")) or fn, nfl, 0, fsc, set()))
            continue
        if nt in {"static_item", "const_item", "closure_expression"}:
            is_cl = nt == "closure_expression"
            if (sub := cf("body" if is_cl else "value")) is not None:
                nfl = (fl | (_F_ASYNC if _has_async(node) else 0)) if is_cl else _F_ONCE
                stack.append((sub, fn, nfl, dep if is_cl else 0, _fork(sc, True), seen))
            continue
        if nt == "let_declaration":
            val, bound = cf("value"), _bound_idents(cf("pattern"))
            _tag_vars(_txt(cf("type")), val, bound, sc)
            if bound and val and (ld := _sync_lock(val, sc)) is not None:
                stack.append((sc, bound, _ac._node_line(node), ld))
            if val is not None:
                stack.append((val, fn, fl, dep, sc, seen))
            continue
        if nt in {"if_expression", "for_expression", "while_expression", "loop_expression"}:
            cond = cf("condition") if nt in {"if_expression", "while_expression"} else None
            tgt = cf("consequence") if nt == "if_expression" else cf("body")
            tsc = _fork(sc)
            if cond and str(cond.type) == "let_condition":
                if (ld := _sync_lock(cond.child_by_field_name("value"), sc)) is not None:
                    for b in _bound_idents(cond.child_by_field_name("pattern")):
                        tsc[0][b] = (_ac._node_line(cond), ld)
            if nt == "if_expression":
                for nc, cs in ((cf("alternative"), _fork(sc)), (tgt, tsc), (cond, sc)):
                    if nc is not None:
                        stack.append((nc, fn, fl, dep, cs, seen))
            else:
                for c in reversed(node.named_children):
                    hot = c == tgt or (cond is not None and c == cond)
                    stack.append((c, fn, fl, dep + int(hot), tsc if c == tgt else sc, seen))
            continue
        if nt == "match_expression":
            mv, mb = cf("value"), cf("body")
            ml = _sync_lock(mv, sc) if mv else None
            for arm in reversed(mb.named_children) if mb else ():
                if str(arm.type) == "match_arm" and (av := arm.child_by_field_name("value")):
                    asc = _fork(sc)
                    for b in _bound_idents(arm.child_by_field_name("pattern")) if ml else ():
                        asc[0][b] = (_ac._node_line(node), ml or "")
                    stack.append((av, fn, fl, dep, asc, seen))
            if mv is not None:
                stack.append((mv, fn, fl, dep, sc, seen))
            continue
        if nt == "await_expression":
            ln, end = _ac._node_line(node), _ac._node_end_line(node)
            for gn, (ll, ldesc) in sc[0].items():
                if (ll, gn) not in seen:
                    seen.add((ll, gn))
                    out.append(_rust_finding(True, rel_path, ln, end, fn, ldesc, ll, gn))
            sc[0].clear()
            if (tl := _await_temp_lock(node, sc)) is not None and (ln, "<temp>") not in seen:
                seen.add((ln, "<temp>"))
                out.append(_rust_finding(True, rel_path, ln, end, fn, tl, ln, "<temporary>"))
        elif nt == "macro_invocation":
            mp = _txt(cf("macro")).removeprefix("::")
            mr = _res(mp, sc[2])
            if mr.rsplit("::", 1)[-1] in {"lazy_static", "thread_local"}:
                continue
            if dep >= 1 and mr.startswith("sqlx::query"):
                ln, end = _ac._node_line(node), _ac._node_end_line(node)
                out.append(_f._n_plus_one_finding(rel_path, ln, end, fn, f"{mp}!", dep))
        elif nt == "call_expression":
            cfl = _check_call(node, item, rel_path, crates, out)
            if cfl != fl and (an := cf("arguments")) is not None:
                cdep = 0 if (cfl & _F_ONCE) else dep
                for a in reversed(an.named_children):
                    is_cl = str(a.type) == "closure_expression"
                    stack.append((a, fn, cfl if is_cl else fl, cdep if is_cl else dep, sc, seen))
                if (fn_n := cf("function")) is not None:
                    stack.append((fn_n, fn, fl, dep, sc, seen))
                continue
        stack.extend((c, fn, fl, dep, sc, seen) for c in reversed(node.named_children))
    return out
