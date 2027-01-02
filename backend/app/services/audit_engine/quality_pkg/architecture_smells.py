"""Cross-language architectural smell, iterative SCC cycle, timeout, and swallow detectors."""

from __future__ import annotations

import ast
import re
from bisect import bisect_left
from collections import defaultdict, deque
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from posixpath import normpath as _norm
from typing import Any

from . import constants as _qc
from . import dependencies as _qd
from . import models as _qm
from . import python_analyzer as _qp

_FAN_OUT, _FAN_IN = 15, 20
_GRAPH_LANGS = frozenset({"python", "javascript", "typescript", "tsx", "go"})
_JS_LANGS = frozenset({"javascript", "typescript", "tsx"})
_JS_IDX = {"post": 2, "put": 2, "patch": 2, "axios": 0, "request": 0, "create": 0}
_PY_HTTP = frozenset("get post put patch delete head options request".split())
_GO_TRIV = frozenset("fmt log slog strings bytes strconv math time".split())
_GO_W = frozenset("Save Delete Remove Send Connect Parse Read Write Unmarshal Marshal".split())
_EXT_S = "py:python js:javascript jsx:javascript mjs:javascript cjs:javascript ts:typescript mts:typescript cts:typescript tsx:tsx go:go java:java cs:csharp rb:ruby rs:rust php:php"
_EXT_LANG = {f".{a}": b for p in _EXT_S.split() for a, _, b in (p.partition(":"),)}
_L_S = "controller route router api view handler endpoint|service usecase|repository repo dao persistence|model domain entity"
_LAYER_RANK = {w: i for i, g in enumerate(_L_S.split("|")) for w in g.split()}
_DQ, _SQ, _BQ = r'"(?:\\.|[^"\\])*"', r"'(?:\\.|[^'\\])*'", r"`(?:\\.|[^`\\])*`"
_CMT = r"//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)"
_MASKS = (
    re.compile(f"({_DQ}|{_SQ}|{_BQ})|({_CMT})"),
    re.compile(f"({_DQ}|{_SQ})|({_CMT}|#[^\n]*)"),
    re.compile(f"({_DQ})|({_CMT})"),
)
_BRACKETS, _BR_PAIR = re.compile(r"[()\[\]{}]"), {"(": ")", "[": "]", "{": "}"}
_R = {
    k: re.compile(v)
    for k, v in {
        "nl": r"\n",
        "js_i": r"""(?m)^[ \t]*(?:import|export)\s+(?!type\b)(?:[^;'"\n]{0,200}?\bfrom\s+)?['"]([^'"]+)['"]""",
        "js_r": r"""\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)""",
        "go_i": r'(?m)^[ \t]*import[ \t]+(?:\(([^)]{0,4000})\)|(?:[A-Za-z_.]\w*[ \t]+)?"([^"]+)")',
        "ns": r"(?m)^[ \t]*(?:package|namespace)\s+([A-Za-z_][\w.\\]*)\s*[;{]?",
        "jv_i": r"(?m)^[ \t]*import\s+(?:static\s+)?([A-Za-z_][\w.*]*)\s*;",
        "cs_u": r"(?m)^[ \t]*(?:global\s+)?using\s+(?:static\s+)?(?:\w+\s*=\s*)?([A-Za-z_][\w.]*)\s*;",
        "rb": r"""\b(require_relative|require)[ \t]*(?:\([ \t]*)?['"]([^'"]+)['"]""",
        "rs_m": r"(?m)^[ \t]*(?:pub(?:\([^)\n]{1,32}\))?[ \t]+)?mod[ \t]+([A-Za-z_]\w*)[ \t]*;",
        "rs_u": r"(?m)^[ \t]*(?:pub(?:\([^)\n]{1,32}\))?[ \t]+)?use[ \t]+((?:crate|super|self)::[^;]{1,300});",
        "ph_u": r"(?m)^[ \t]*use[ \t]+([A-Za-z_\\][\w\\]{1,300}(?:\{[^}]{1,300}\})?(?:\s+as\s+\w+)?)[ \t]*;",
        "ph_r": r"""\b(?:require|require_once|include|include_once)\s*\(?\s*(?:__DIR__\s*\.\s*|dirname\s*\(\s*__FILE__\s*\)\s*\.\s*)?['"]([^'"]+)['"]""",
        "catch": r"\bcatch\b(?:\s*\([^)]{0,160}\))?\s*\{\s*\}",
        "rescue": r"(?m)\brescue[ \t]*=>[ \t]*nil\b|\brescue[ \t]+nil\b|^[ \t]*rescue\b[^\n]*\n(?:[ \t]*nil\b[ \t]*\n)?[ \t]*end\b",
        "jsh": r"\b(fetch|axios(?:\.(?:get|post|put|patch|delete|head|options|request|create))?)\s*\(",
        "jsh_cfg": r"\b([A-Za-z_]\w*)\s*=\s*\{",
        "jso": r"(?:^|[{,\s])(?:timeout|signal)\b(?:\s*:(?!\s*(?:undefined\b|null\b|0(?![.\w])))|[,}\s]|$)",
        "go_h": r"\bhttp\.(Get|Post|PostForm|Head)\s*\(",
        "go_c": r"\bhttp\.Client\s*\{",
        "go_lhs": r"[ \t]*(?:var[ \t]+)?([A-Za-z_]\w*)[ \t]*:?=[ \t]*&?[ \t]*$",
        "tvar": r"\b([A-Za-z_]\w*)\.Timeout[ \t]*=",
        "go_ig": r"(?m)^[ \t]*(?:[A-Za-z_]\w*[ \t]*,[ \t]*)?_[ \t]*:?=[ \t]*([A-Za-z_][\w.]*)[ \t]*\(",
        "go_e": r"(?m)^[ \t]*(?:[A-Za-z_]\w*[ \t]*,[ \t]*)?(err|[A-Za-z_]\w*Err)[ \t]*:?=[ \t]*([A-Za-z_][\w.]*)[ \t]*\([^\n]*(?:[ \t]*\n){1,3}[ \t]*_[ \t]*=[ \t]*\1\b",
    }.items()
}
_SIMP = {"csharp": ("cs_u", "cs_using"), "rust": ("rs_m", "rs_use"), "php": ("ph_r", "php_req")}
_META = {
    "cycle": ("circular_dependency", "architecture", "Break cycle via interface."),
    "inv": ("layer_inversion", "architecture", "Invert via interface."),
    "god": ("god_module", "architecture", "Split cohesive modules."),
    "timeout": ("missing_http_timeout", "architecture", "Set finite timeout/signal."),
    "swallow": ("swallowed_exception", "error_handling", "Log or propagate errors."),
}
_FKEYS = "rule_id vulnerability_type category severity title title_zh file_path line_start line_end symbol_name summary domain_metrics remediation".split()


def _ln(nls: list[int], p: int) -> int:
    return bisect_left(nls, p) + 1


def _layer_of(rel: str) -> tuple[str, int] | None:
    for pt in PurePosixPath(rel).parent.parts:
        k = pt.lower()
        b = f"{k[:-3]}y" if k.endswith("ies") else k[:-1] if len(k) > 3 and k.endswith("s") else ""
        if hit := k if k in _LAYER_RANK else b if b in _LAYER_RANK else "":
            return k, _LAYER_RANK[hit]
    return None


def _mask(text: str, lang: str, *, keep_str: bool) -> str:
    rx = _MASKS[1 if lang in {"ruby", "php"} else 2 if lang == "rust" else 0]
    return rx.sub(
        lambda m: m[1] if keep_str and m[1] else '""' * bool(m[1]) + "\n" * m[0].count("\n"),
        text,
    )


def _cmap(masked: str) -> dict[int, int]:
    cmap, stk = dict[int, int](), list[tuple[str, int]]()
    for m in _BRACKETS.finditer(masked):
        if (ch := m.group(0)) in _BR_PAIR:
            stk.append((_BR_PAIR[ch], m.start()))
        elif stk and stk[-1][0] == ch:
            cmap[stk.pop()[1]] = m.start()
    return cmap


def _top_text(s: str, oi: int, cm: dict[int, int]) -> str:
    if (end := cm.get(oi)) is None:
        return s[oi + 1 : oi + 400]
    out, i, seg = list[str](), oi + 1, oi + 1
    while i < end:
        if s[i] in _BR_PAIR and i in cm:
            out.append(s[seg:i])
            i = seg = cm[i] + 1
            continue
        i += 1
    return " ".join([*out, s[seg:end]])


def _arg_spans(s: str, oi: int, cm: dict[int, int]) -> list[tuple[int, int]]:
    out, i, st, end = list[tuple[int, int]](), oi + 1, oi + 1, cm.get(oi, -1)
    while i <= end:
        if i == end or s[i] == ",":
            a = st
            while a < i and s[a].isspace():
                a += 1
            if a < i or out:
                out.append((a, i))
            st = i + 1
        elif s[i] in _BR_PAIR and i in cm:
            i = cm[i]
        i += 1
    return out


def _extract_imps(clean: str, lang: str) -> tuple[list[tuple[str, int, str]], str | None]:
    def _braces(spec: str, sep: str) -> list[str]:
        if "{" not in spec:
            return [spec.split(" as ")[0].strip()]
        head, rest = spec.split("{", 1)
        pfx = head.rstrip(sep + " ")
        items = (it.split(" as ")[0].strip() for it in rest.rsplit("}", 1)[0].split(","))
        return [f"{pfx}{sep}{c}" if pfx else c for c in items if c and c != "*"]

    imps, nls = list[tuple[str, int, str]](), [m.start() for m in _R["nl"].finditer(clean)]
    nm = _R["ns"].search(clean) if lang in {"java", "csharp", "php"} else None
    ns = nm.group(1).strip("\\") if nm else None
    alt = (_SIMP[lang],) if lang in _SIMP else ()
    for rk, kd in (("js_i", "js_rel"), ("js_r", "js_rel")) if lang in _JS_LANGS else alt:
        imps.extend((m[1], _ln(nls, m.start()), kd) for m in _R[rk].finditer(clean))
    if lang == "go":
        for m in _R["go_i"].finditer(clean):
            if m.group(2):
                imps.append((m.group(2), _ln(nls, m.start()), "go_pkg"))
                continue
            for s in re.finditer(r'"([^"]+)"', m.group(1)):
                imps.append((s.group(1), _ln(nls, m.start(1) + s.start()), "go_pkg"))
    elif lang == "java":
        for m in _R["jv_i"].finditer(clean):
            sp = m.group(1)
            kd = "java_pkg" if sp.endswith(".*") else "java_imp"
            imps.append((sp.removesuffix(".*"), _ln(nls, m.start()), kd))
    elif lang == "ruby":
        for m in _R["rb"].finditer(clean):
            kd = "rb_rel" if m.group(1) == "require_relative" else "rb_req"
            imps.append((m.group(2), _ln(nls, m.start()), kd))
    elif lang in {"rust", "php"}:
        rk, sep, kd = ("rs_u", "::", "rs_use") if lang == "rust" else ("ph_u", "\\", "php_use")
        for m in _R[rk].finditer(clean):
            ln, raw = _ln(nls, m.start()), re.sub(r"\s+", " ", m.group(1)).strip("\\")
            imps.extend((sp, ln, kd) for sp in _braces(raw, sep))
    return imps, ns


def _scan_py(
    rel: str, text: str, need_imps: bool, emit: Callable[..., None]
) -> list[tuple[str, int, str]]:
    def _ok_v(v: ast.expr | None) -> bool:
        return v is not None and not (isinstance(v, ast.Constant) and v.value is None)

    try:
        tree = ast.parse(text, filename=rel)
    except (SyntaxError, RecursionError, ValueError):
        return []
    imps, uo_calls = list[tuple[str, int, str]](), list[tuple[int, int]]()
    has_uo, stk = False, list[ast.AST]([tree])
    while stk:
        n = stk.pop()
        if isinstance(n, ast.If) and _qp._py_is_type_checking(n):
            stk.extend(reversed(n.orelse))
            continue
        stk.extend(reversed(list(ast.iter_child_nodes(n))))
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            if isinstance(n, ast.ImportFrom) and n.module == "urllib.request":
                has_uo |= any(a.name == "urlopen" for a in n.names)
            if need_imps:
                b = (n.module or "") if isinstance(n, ast.ImportFrom) else ""
                k = f"py_rel:{n.level}" if isinstance(n, ast.ImportFrom) and n.level else "py_abs"
                if b:
                    imps.append((b, n.lineno, k))
                px = f"{b}." if b else ""
                imps.extend((f"{px}{a.name}", n.lineno, k) for a in n.names if a.name != "*")
        elif isinstance(n, ast.ExceptHandler) and _qp._py_is_swallowed_except(n):
            try:
                lbl = ast.unparse(n.type) if n.type else "bare except"
            except RecursionError:
                lbl = "complex except"
            sv = "high" if n.type is None else "medium"
            emit("swallow", rel, n.lineno, n.end_lineno or n.lineno, sv, lbl)
        elif isinstance(n, ast.Call) and not any(kw.arg is None for kw in n.keywords):
            parts, cur = list[str](), n.func
            while isinstance(cur, ast.Attribute):
                parts.append(cur.attr)
                cur = cur.value
            dot = ".".join(reversed([*parts, cur.id])) if isinstance(cur, ast.Name) else ""
            rh = dot.startswith(("requests.", "httpx.")) and dot.split(".", 1)[1] in _PY_HTTP
            if rh or dot in {"urllib.request.urlopen", "urlopen"}:
                tkw = next((kw.value for kw in n.keywords if kw.arg == "timeout"), None)
                u_ok = dot.endswith("urlopen") and len(n.args) >= 3 and _ok_v(n.args[2])
                if not _ok_v(tkw) and not u_ok:
                    if dot == "urlopen":
                        uo_calls.append((n.lineno, n.end_lineno or n.lineno))
                    else:
                        emit("timeout", rel, n.lineno, n.end_lineno or n.lineno, "medium", dot)
    for ls, le in uo_calls if has_uo else ():
        emit("timeout", rel, ls, le, "medium", "urlopen")
    return imps


def _scan_text_smells(rel: str, lang: str, text: str, emit: Callable[..., None]) -> None:
    masked = _mask(text, lang, keep_str=False)
    nls = [m.start() for m in _R["nl"].finditer(masked)]
    if lang == "ruby" or lang in _JS_LANGS | {"java", "csharp", "php"}:
        sw = "rescue" if lang == "ruby" else "catch"
        for m in _R[sw].finditer(masked):
            emit("swallow", rel, _ln(nls, m.start()), _ln(nls, m.end()), "medium", sw)
    if lang in _JS_LANGS and "axios.defaults.timeout" not in masked:
        if matches := list(_R["jsh"].finditer(masked)):
            cmap, cfg = _cmap(masked), dict[str, bool]()
            for cm in _R["jsh_cfg"].finditer(masked):
                if (oi := cm.end() - 1) in cmap:
                    cfg[cm.group(1)] = bool(_R["jso"].search(_top_text(masked, oi, cmap)))
            for m in matches:
                api, spans = m.group(1), _arg_spans(masked, m.end() - 1, cmap)
                idx, ok = _JS_IDX.get(api.rsplit(".", 1)[-1], 1), False
                if idx < len(spans):
                    st, en = spans[idx]
                    if masked[st] == "{":
                        top = _top_text(masked, st, cmap)
                        ok = "..." in top or bool(_R["jso"].search(top))
                    else:
                        ok = True
                        tok = masked[st : min(en, st + 129)].rstrip()
                        if len(tok) <= 128 and tok.isidentifier():
                            ok = cfg.get(tok, tok not in {"undefined", "null"})
                if (api != "fetch" or spans) and not ok:
                    emit("timeout", rel, ln := _ln(nls, m.start()), ln, "medium", api)
    elif lang == "go":
        t_vars = set(_R["tvar"].findall(masked)) if ".Timeout" in masked else set()
        for m in _R["go_h"].finditer(masked):
            emit("timeout", rel, ln := _ln(nls, m.start()), ln, "medium", f"http.{m.group(1)}")
        cmap = _cmap(masked) if "http.Client" in masked else {}
        for m in _R["go_c"].finditer(masked) if "http.Client" in masked else ():
            top = _top_text(masked, m.end() - 1, cmap)
            has_t = re.search(r"\bTimeout\s*:(?!\s*0(?![.\w]))", top)
            ls = masked.rfind("\n", max(0, m.start() - 120), m.start()) + 1
            lm = _R["go_lhs"].match(masked[ls : m.start()])
            if not has_t and (not lm or lm.group(1) not in t_vars):
                emit("timeout", rel, ln := _ln(nls, m.start()), ln, "medium", "http.Client")
        for rx, grp in ((_R["go_ig"], 1), (_R["go_e"], 2)):
            for m in rx.finditer(masked):
                p, _, t = (api := m.group(grp)).rpartition(".")
                go_ok = t in _qc._GO_ERR_PKGS.get(p, ()) or t in _qc._GO_ERR_METHODS or t in _GO_W
                if p not in _GO_TRIV and go_ok:
                    ln = _ln(nls, m.start() if grp == 1 else m.end() - 1)
                    emit("swallow", rel, ln, ln, "medium", f"|{api}")


def _find_sccs_iterative(adj: dict[str, set[str]]) -> list[list[str]]:
    """Iterative Tarjan SCC avoiding recursion limits on deep graphs."""
    idx_cnt, stk, on_stack = 0, list[str](), set[str]()
    indices, low, sccs = dict[str, int](), dict[str, int](), list[list[str]]()
    frames: list[tuple[str, list[str], int]] = []
    for start in sorted(adj):
        if start not in indices:
            frames.append((start, [], -1))
        while frames:
            v, nbrs, i = frames[-1]
            if i == -1:
                indices[v] = low[v] = idx_cnt
                idx_cnt += 1
                stk.append(v)
                on_stack.add(v)
                nbrs, i = sorted(adj.get(v, ())), 0
            if i < len(nbrs):
                frames[-1] = (v, nbrs, i + 1)
                if (w := nbrs[i]) not in indices:
                    frames.append((w, [], -1))
                elif w in on_stack and indices[w] < low[v]:
                    low[v] = indices[w]
                continue
            frames.pop()
            if frames and low[v] < low[frames[-1][0]]:
                low[frames[-1][0]] = low[v]
            if low[v] == indices[v]:
                comp: list[str] = []
                while (m := stk.pop()) != v:
                    on_stack.remove(m)
                    comp.append(m)
                on_stack.remove(v)
                if comp:
                    sccs.append(sorted([*comp, v]))
    return sccs


def _shortest_cycle_in_scc(scc: list[str], adj: dict[str, set[str]]) -> list[str] | None:
    scc_set, start = set(scc), scc[0]
    parent = {n: start for n in sorted(adj.get(start, ())) if n in scc_set and n != start}
    queue = deque(parent)
    while queue:
        cur = queue.popleft()
        for nxt in sorted(adj.get(cur, ())):
            if nxt == start:
                path = [cur]
                while path[-1] != start:
                    path.append(parent[path[-1]])
                return [*reversed(path), start]
            if nxt in scc_set and nxt not in parent:
                parent[nxt] = cur
                queue.append(nxt)
    return None


def _rust_path(rel: str, spec: str, fset: set[str]) -> str | None:
    p, segs = PurePosixPath(rel), spec.split("::")
    d, is_mod = p.parent, p.name in {"lib.rs", "main.rs", "mod.rs"}
    bdir: str | None = None
    if "::" in spec and segs[0] == "crate":
        segs, top = segs[1:], rel.split("/")[0] if "/" in rel else ""
        sub = f"{rel.partition('/src/')[0]}/src" if "/src/" in rel else ""
        has_top = bool(top and (f"{top}/lib.rs" in fset or f"{top}/main.rs" in fset))
        bdir = sub or (top if has_top else "src" if any(f.startswith("src/") for f in fset) else "")
    elif "::" not in spec or segs[0] in {"super", "self"}:
        d = d if is_mod else d / p.stem
        while "::" in spec and segs and segs[0] in {"super", "self"}:
            if segs.pop(0) == "super":
                d = d.parent
    else:
        return None
    bdir = ("" if d.as_posix() == "." else d.as_posix()) if bdir is None else bdir
    for k in range(len(segs), 0, -1):
        pfx = _norm(f"{bdir}/{'/'.join(segs[:k])}" if bdir else "/".join(segs[:k]))
        if hit := next((c for c in (f"{pfx}.rs", f"{pfx}/mod.rs") if c in fset), None):
            return hit
    return None


def _detect_architecture_smells(
    sources: list[_qm._SourceFile], root: Path, state: _qm._AnalysisState
) -> int:
    """Detect cyclic deps, layer inversions, god modules, missing timeouts, and swallows."""
    qa = _qm._qa_attr
    ts_sfx = qa("_TS_IMPORT_EXTS", _qc._TS_IMPORT_EXTS) + qa("_TS_INDEX_FILES", _qc._TS_INDEX_FILES)
    make_fn: Callable[..., dict[str, Any]] = qa("_make_finding", _qm._make_finding)
    start_count = len(state.findings)
    seen = {(str(x["rule_id"]), str(x["file_path"]), int(x["line_start"])) for x in state.findings}

    def _emit(k: str, fp: str, ls: int, le: int, sev: str = "medium", info: Any = "") -> None:
        vt, cat, rem = _META[k]
        if (rid := f"qual-{vt.replace('_', '-')}", fp, ls) in seen:
            return
        seen.add((rid, fp, ls))
        if k == "swallow":
            raw = info.lstrip("|")
            t, tz, sm = f"Swallowed ({raw})", f"静默吞掉异常 ({raw})", f"`{raw}` suppressed."
            m: dict[str, Any] = {"exception_type": raw}
            if info[:1] == "|":
                m["resource_api"] = raw
        elif k == "timeout":
            t, tz = f"Missing timeout ({info})", f"HTTP 缺少超时 ({info})"
            sm, m = f"`{info}()` lacks timeout.", {"http_client": info}
        else:
            t, tz, sm, m = info
        vals: tuple[Any, ...] = (rid, vt, cat, sev, t, tz, fp, ls, le, None, sm, m, rem)
        state.findings.append(make_fn(**dict(zip(_FKEYS, vals, strict=True))))

    fset, fqcn, py_mods = set[str](), dict[tuple[str, str], str](), set[str]()
    by_base: dict[str, list[str]] = defaultdict(list)
    ns_files: dict[tuple[str, str], list[str]] = defaultdict(list)
    imp_map: dict[str, list[tuple[str, int, str]]] = {}
    langs: dict[str, str] = {}

    def _suf(suf: str, *, lc: bool = False) -> str | None:
        for x in by_base.get(suf.rsplit("/", 1)[-1].lower(), ()):
            if (k := x.lower() if lc else x) == suf or k.endswith("/" + suf):
                return x
        return None

    for src in sources:
        fset.add(rel := src.rel_path.replace("\\", "/"))
        lg, p = src.language.lower().strip(), PurePosixPath(rel)
        by_base[p.name.lower()].append(rel)
        lg = {"c_sharp": "csharp", "cs": "csharp", "c#": "csharp", "": "unknown"}.get(lg, lg)
        langs[rel] = lang = _EXT_LANG.get(p.suffix.lower(), "unknown") if lg == "unknown" else lg
        imps, txt = list(src.imports), src.text
        if lang == "python":
            pts = p.with_suffix("").parts
            py_mods.add(".".join(pts[:-1] if pts[-1] == "__init__" else pts))
            py_h = ("except", "requests", "httpx", "urlopen")
            if txt and (not imps or any(w in txt for w in py_h)):
                imps = _scan_py(rel, txt, not imps, _emit) or imps
        elif lang != "unknown" and txt:
            if not imps:
                imps, ns = _extract_imps(_mask(txt, lang, keep_str=True), lang)
                if ns:
                    ns_files[(lang, ns)].append(rel)
                    if lang in {"java", "php"}:
                        fqcn[(lang, f"{ns}{'.' if lang == 'java' else chr(92)}{p.stem}")] = rel
            if lang != "rust":
                _scan_text_smells(rel, lang, txt, _emit)
        imp_map[rel] = imps
    for r in (k for k, v in langs.items() if v == "python"):
        imps = imp_map[r]
        subs = {(ln, x.rpartition(".")[0]) for x, ln, k in imps if k == "py_abs" and x in py_mods}
        if subs:
            imp_map[r] = [x for x in imps if x[2] != "py_abs" or (x[1], x[0]) not in subs]
    sf_cls = _qm._SourceFile
    g_in = [sf_cls(r, langs[r], "", [], imp_map[r]) for r in fset if langs[r] in _GRAPH_LANGS]
    adj, edge_line = qa("_build_dependency_graph", _qd._build_dependency_graph)(g_in, root)
    fan_out, fan_in = {sf: set(dfs) for sf, dfs in adj.items()}, defaultdict(set)
    for sf, dfs in adj.items():
        for df in dfs:
            fan_in[df].add(sf)

    def _rec(sf: str, df: str, ln: int, ld: str | None = None, *, pkg_only: bool = False) -> None:
        if sf != df:
            adj[sf].add(df)
            edge_line.setdefault((sf, df), ln)
            fan_out.setdefault(sf, set()).add(ld or df)
            if not pkg_only:
                fan_in[df].add(sf)

    def _add_ns(rel: str, ln: int, lg: str, sp: str) -> None:
        for idx, fp2 in enumerate(sorted(ns_files.get((lg, sp), ()))):
            _rec(rel, fp2, ln, f"{lg}:{sp}", pkg_only=(idx > 0))

    for rel, imps in imp_map.items():
        cur_dir = PurePosixPath(rel).parent
        for spec, line, kind in imps:
            cands: tuple[str, ...] = ()
            tgt: str | None = None
            if kind == "js_rel" and not spec.startswith("."):
                cands = tuple(_norm(spec.lstrip("@~/")) + e for e in ts_sfx)
            elif kind == "java_imp":
                pc, out = spec.replace(".", "/") + ".java", spec.rsplit(".", 1)[0]
                tgt = fqcn.get(("java", spec)) or _suf(pc) or fqcn.get(("java", out))
            elif kind == "php_use":
                pc = spec.replace("\\", "/") + ".php"
                tgt = fqcn.get(("php", spec)) or _suf(pc) or _suf(pc.lower(), lc=True)
                if not tgt:
                    _add_ns(rel, line, "php", spec)
            elif kind in {"java_pkg", "cs_using"}:
                _add_ns(rel, line, "java" if kind == "java_pkg" else "csharp", spec)
            elif kind in {"rb_rel", "rb_req"}:
                rb = _norm((cur_dir / spec).as_posix() if kind == "rb_rel" else spec)
                rc = rb if rb.endswith(".rb") else f"{rb}.rb"
                tgt = rc if rc in fset else (_suf(rc) if kind == "rb_req" else None)
            elif kind == "php_req":
                cands = (_norm((cur_dir / (cs := spec.lstrip("/"))).as_posix()), _norm(cs))
            elif kind == "rs_use":
                tgt = _rust_path(rel, spec, fset)
            if tgt := tgt or next((c for c in cands if c in fset), None):
                _rec(rel, tgt, line)
    for sf in sorted(adj):
        if sl := _layer_of(sf):
            for df in sorted(adj[sf]):
                if (dl := _layer_of(df)) and sl[1] > dl[1]:
                    ln = edge_line.get((sf, df), 1)
                    sv = "high" if sl[1] >= 2 and dl[1] == 0 else "medium"
                    s0, d0 = sl[0], dl[0]
                    t, tz = f"Layer inversion: {s0}/ -> {d0}/", f"架构分层倒置：{s0}/ -> {d0}/"
                    dm = {"source_layer": s0, "target_layer": d0, "target_file": df}
                    _emit("inv", sf, ln, ln, sv, (t, tz, f"`{sf}` -> `{df}`.", dm))
    for scc in _find_sccs_iterative(adj)[: qa("_MAX_CYCLE_FINDINGS", _qc._MAX_CYCLE_FINDINGS)]:
        if (cycle := _shortest_cycle_in_scc(scc, adj)) and len(cycle) >= 3:
            clen, ln = len(cycle) - 1, edge_line.get((cycle[0], cycle[1]), 1)
            sv = "high" if clen >= 3 else "medium"
            t, tz = f"Circular dep ({clen}): {cycle[0]}", f"循环依赖（{clen} 个模块）：{cycle[0]}"
            dm = {"cycle_path": cycle, "cycle_length": clen, "scc_size": len(scc)}
            _emit("cycle", cycle[0], ln, ln, sv, (t, tz, f"Cycle: {' -> '.join(cycle)}.", dm))
    for rel in sorted(fset):
        fo, fi = len(fan_out.get(rel, ())), len(fan_in.get(rel, ()))
        if fo >= _FAN_OUT or fi >= _FAN_IN:
            sv = "high" if fo >= 25 or fi >= 30 else "medium"
            t, tz = f"God module {rel} (out={fo}, in={fi})", f"上帝模块 {rel} ({fo}/{fi})"
            dm = {"fan_out": fo, "fan_in": fi}
            _emit("god", rel, 1, 1, sv, (t, tz, f"out={fo}, in={fi}.", dm))
    return len(state.findings) - start_count
