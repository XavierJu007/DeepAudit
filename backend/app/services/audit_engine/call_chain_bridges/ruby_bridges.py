"""Ruby on Rails enterprise call-graph bridges (duck-typed, strictly acyclic)."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from typing import Protocol

    class _RubyBridgeGraph(Protocol):
        @property
        def symbols(self) -> Mapping[str, Any]: ...
        @property
        def by_file(self) -> Mapping[str, Sequence[str]]: ...
        @property
        def methods_by_class(self) -> Mapping[str, Mapping[str, Sequence[str]]]: ...
        def _find_preferred_symbol(self, from_file: str, name: str) -> str | None: ...
        def _enclosing_symbol(self, file_path: str, line: int) -> Any: ...


_Filter = tuple[str, str, int, str, frozenset[str] | None, frozenset[str]]
_Cb = tuple[str, str, int, str, frozenset[str] | None]
_RbFile = tuple[str, list[Any], list[str], list[str]]
_PLURAL = ("index", "show", "new", "create", "edit", "update", "destroy")
_IRREG = {"person": "people", "child": "children", "status": "statuses", "index": "indices"}
_OPT_KEYS = frozenset("only except on to module controller action".split())
_SKIP_M = frozenset("initialize new call to_s to_h inspect render redirect_to params raise".split())
_VERBS = frozenset("get post put patch delete match root".split())
_SCOPES = frozenset("namespace scope controller member collection".split())

# Quantifier-free O(N) lexer; all regexes are anchored or lookbehind-guarded for O(N) worst-case.
_R, _C, _M = re.compile, r"[A-Z][A-Za-z0-9_]*(?:::[A-Z][A-Za-z0-9_]*)*", r"(?![\w!?])"
_P, _V = rf"(?<![\w:])(?:::)?({_C})", r"(?<![\w@:.])(@?[a-z_]\w*)"
_CR = "create!?|find_or_create_by!?|first_or_create!?"
_KV = r"(?:^|[\s,(])(?:([A-Za-z_]\w*)\s*:|:([A-Za-z_]\w*)\s*=>)"
_LEX_RE, _HEAD_RE = _R(r"""\\.|#\{|["'`#{}\n]"""), _R(r"^([a-z_]+)(?![A-Za-z0-9_?:=])")
_INHERIT_RE, _CONST_RE = _R(rf"^\s*class\s+({_C})\s*<\s*(?:::)?({_C})\b"), _R(rf"^(?:::)?({_C})$")
_BLK_RE = _R(r"(?:\bdo(?:\s*\|[^|\n]*\|)?|\{)$|^(?:if|unless|case|begin|class|module|def)\b")
_AR_CB_RE = _R(
    r"^(?:(?:before|after|around)_(?:validation|save|create|update|destroy)|"
    r"after_(?:(?:create|update|destroy|save)_)?commit|after_rollback|skip_callback)$"
)
_ARROW_RE = _R(r"""=>\s*['"](/?[A-Za-z0-9_/]+#[A-Za-z_]\w*[!?]?)['"]""")
_OPT_RE, _CUT_RE = _R(_KV), _R(rf"{_KV}|=>|\sdo(?:\s|\||$)|\{{")
_SYM_RE = _R(r"""(?::([A-Za-z_]\w*[!?]?)|['"]([^'"\n]+)['"])""")
_LEAD_RE = _R(rf"""(?::([A-Za-z_]\w*[!?]?)|['"]([^'"\n]+)['"]|{_P})""")
_ID_RE = _R(rf"(?<![\w@:.])([a-z_]\w*[!?]?){_M}")
_AUTH_RE = _R(
    r"(?i)(?:authenticate|authorize|require_auth|require_login|require_admin|require_role|"
    r"verify_jwt|verify_token|check_permission|ensure_authenticated|ensure_logged_in|logged_in)"
)
_JOB_RE = _R(
    rf"(?:{_P}|\b(self\.class))(?:\.set\s*\([^()\n]{{0,120}}\))?\."
    rf"(perform_later|perform_async|perform_in|perform_at){_M}"
)
_AR_CLS_RE = _R(rf"{_P}\.({_CR}|update!?|destroy(?:_all)?){_M}")
_AR_ASN_RE = _R(rf"{_V}\s*=\s*{_P}\.(new|build|find(?:_by!?)?|first|last|take|where|{_CR}){_M}")
_AR_INS_RE = _R(rf"{_V}\.(save!?|update(?:!?|_attribute)|destroy!?|(?:in)?valid\?|validate!?){_M}")


def _plur(w: str) -> str:
    if not (w := w.strip().lower()) or w in _IRREG or w.endswith("s"):
        return _IRREG.get(w, w)
    if len(w) > 1 and w[-1] == "y" and w[-2] not in "aeiou":
        return f"{w[:-1]}ies"
    return f"{w}es" if w.endswith(("x", "z", "ch", "sh")) else f"{w}s"


class _RubyIndex:
    def __init__(self) -> None:
        self.fqn: dict[str, str] = {}
        self.by_fqn: dict[str, str] = {}
        self.max_ns: int = 0
        self.methods: dict[str, dict[str, str]] = defaultdict(dict)
        self.owner_of: dict[str, str] = {}
        self.priv: dict[str, set[str]] = defaultdict(set)
        self.super_of: dict[str, str] = {}
        self.concerns: set[str] = set()
        self.mixins: dict[str, list[tuple[str, str, int]]] = defaultdict(list)
        self.filters: dict[tuple[str, bool], list[_Filter]] = defaultdict(list)
        self.cbs: dict[tuple[str, bool], list[_Cb]] = defaultdict(list)
        self.skip_cbs: dict[str, set[str]] = defaultdict(set)
        self.routed: set[str] = set()

    def resolve_const(self, raw: str, scope: str = "") -> str | None:
        if not (clean := raw.strip().lstrip(":").replace(".", "::").strip()):
            return None
        parts = scope.split("::") if scope and not raw.strip().startswith("::") else []
        for d in range(len(parts), 0, -1):
            if hit := self.by_fqn.get(f"{'::'.join(parts[:d])}::{clean}".lower()):
                return hit
        return self.by_fqn.get(clean.lower())

    def resolve_ctrl(self, path: str, mods: Sequence[str], sing: bool = False) -> str | None:
        if not self.by_fqn or not (segs := [s for s in path.strip().strip("/").split("/") if s]):
            return None
        pfx: Sequence[str] = () if path.strip().startswith("/") else mods
        if len(pfx) + len(segs) - 1 > self.max_ns:
            return None
        for cand in (_plur(segs[-1]), segs[-1]) if sing else (segs[-1],):
            parts = (*pfx, *segs[:-1], cand)
            ps = ["".join(x[:1].upper() + x[1:] for x in p.split("_") if x) for p in parts]
            ps[-1] = ps[-1] if ps[-1].endswith("Controller") else f"{ps[-1]}Controller"
            if hit := self.by_fqn.get("::".join(ps).lower()):
                return hit
        return None

    def concern_tree(self, cid: str) -> list[str]:
        out, seen, stk = [], {cid}, [(cid, False)] if self.concerns and cid in self.mixins else []
        while stk:
            cur, emit = stk.pop()
            if emit:
                out.append(cur)
            else:
                for _v, t, _ in reversed(self.mixins.get(cur, ())):
                    if t in self.concerns and t not in seen:
                        seen.add(t)
                        stk.extend(((t, True), (t, False)))
        return out

    def resolve_method(self, cid: str, name: str) -> str | None:
        seen, stk = set(), [(cid, False)]
        while stk:
            cur, own = stk.pop()
            if own and (mid := self.methods.get(cur, {}).get(name)):
                return mid
            if not own and cur not in seen:
                seen.add(cur)
                if p := self.super_of.get(cur):
                    stk.append((p, False))
                stk.extend((t, False) for v, t, _ in self.mixins.get(cur, ()) if v == "include")
                stk.append((cur, True))
                stk.extend((t, False) for v, t, _ in self.mixins.get(cur, ()) if v == "prepend")
        return None


def _edge(g: Any, s: str, d: str, k: str, ln: int, det: str, cf: float = 0.90, **kw: Any) -> bool:
    if s == d:
        return False
    if callable(fn := getattr(g, "add_bridge_edge", None)):
        return bool(fn(s, d, k, ln, confidence=cf, detail=det, **kw))
    up, mwm = getattr(g, "_upgrade_or_add_edge", None), getattr(g, "_route_middleware", None)
    if not callable(up) or not up(s, d, k, ln, confidence=cf, detail=det):
        return False
    if kw.get("record_middleware", k == "middleware") and mwm is not None and d not in mwm[s]:
        mwm[s].append(d)
    return True


def _lex_ruby(src: str) -> tuple[str, str]:
    if "=begin" in src:
        in_b, ls = False, src.split("\n")
        for i, s in enumerate(ls):
            if in_b or s == "=begin" or s.startswith(("=begin ", "=begin\t")):
                in_b, ls[i] = not (in_b and (s == "=end" or s.startswith(("=end ", "=end\t")))), ""
        src = "\n".join(ls)
    n, pos, q = len(src), 0, None
    nc, cd, istk = list[str](), list[str](), list[str]()
    while pos < n:
        m = _LEX_RE.search(src, pos)
        seg = src[pos : n if m is None else m.start()]
        nc.append(seg)
        cd.append(seg if q is None else " " * len(seg))
        if m is None:
            break
        nt, ct, tok, pos = m[0], m[0], m[0], m.end()
        if q is not None:
            if tok == "#{" and q in {'"', "`"}:
                istk.append(q)
                ct, q = "  ", None
            elif tok == q:
                q = None
            elif tok != "\n":
                ct = " " * len(tok)
        elif tok == "#":
            pos = n if (nl := src.find("\n", m.start())) < 0 else nl
            nt = ct = " " * (pos - m.start())
        elif tok in {'"', "'", "`"}:
            q = tok
        elif istk and tok == "{":
            istk.append("")
        elif istk and tok == "}" and (top := istk.pop()):
            q, ct = top, " "
        nc.append(nt)
        cd.append(ct)
    return "".join(nc), "".join(cd)


def _opts(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for km in _OPT_RE.finditer(text):
        key, s = km[1] or km[2], text[km.end() : km.end() + 512].lstrip()
        if key not in _OPT_KEYS or key in out or not s:
            continue
        if s[0] == "[":
            out[key] = [m[1] or m[2] for m in _SYM_RE.finditer(s[1:].split("]", 1)[0])]
        elif s[0] == "%" and len(s) > 2 and s[1] in "iIwW":
            out[key] = s[3:].split(s[2].translate(str.maketrans("[({<", "])}>")), 1)[0].split()
        elif m := _SYM_RE.match(s):
            out[key] = [m[1] or m[2]]
    return out


def _lead(text: str) -> list[str]:
    head = text[: cm.start()] if (cm := _CUT_RE.search(text)) else text
    return [m.group(1) or m.group(2) or m.group(3) for m in _LEAD_RE.finditer(head)]


def _inline_body(st: str) -> tuple[str, str]:
    if "{" in st and st.endswith("}") and not st.startswith("{"):
        return st[: (b := st.find("{")) + 1].strip(), st[b + 1 : -1]
    if st.endswith(" end") and " do " in st:
        return st[: (d := st.find(" do ")) + 3].strip(), st[d + 4 : -4]
    return "", ""


def _build_index(g: Any, files: list[_RbFile]) -> _RubyIndex:
    idx, sraw, pend = _RubyIndex(), [], []

    def _cur(rem: list[tuple[int, int, str]], ac: list[tuple[int, int, str]], ln: int) -> str:
        while rem and rem[-1][0] <= ln:
            ac.append(rem.pop())
        while ac and -ac[-1][1] < ln:
            ac.pop()
        return ac[-1][2] if ac else ""

    def _rec(cid: str, rel: str, ln: int, kw: str, rest: str, inc: bool) -> None:
        if kw.endswith(("before_action", "before_filter")):
            fk = "skip" if kw[0] == "s" else "prepend" if kw[0] == "p" else "before"
            op, names = _opts(rest), _lead(rest)
            os_ = frozenset(op["only"]) if "only" in op else None
            es = frozenset(op.get("except", ()))
            for fn in names[::-1] if fk == "prepend" else names:
                idx.filters[cid, inc].append((fk, fn, ln, rel, os_, es))
        elif _AR_CB_RE.match(kw) and (names := _lead(rest)):
            if kw == "skip_callback":
                idx.skip_cbs[cid].add(names[2] if len(names) >= 3 else names[-1])
            else:
                on_s = frozenset(v) if (v := _opts(rest).get("on")) is not None else None
                idx.cbs[cid, inc].extend((kw, cb, ln, rel, on_s) for cb in names)

    for rel, syms, nc_l, _cd in files:
        lctrs = [s for s in syms if s.kind in {"class", "module"} and not s.name.endswith(".rb")]
        lctrs = [s for s in lctrs if not s.symbol_id.endswith(":module")]
        if not lctrs:
            continue
        pmap, ms_map = dict[str, str](), defaultdict[int, list[str]](list)
        for s in lctrs:
            cid = s.symbol_id
            fqn = (s.qualified_name or s.name).strip().lstrip(":").replace(".", "::")
            idx.fqn[cid], pmap[s.name], pmap[fqn] = fqn, cid, cid
            idx.by_fqn.setdefault(fqn.lower(), cid)
            idx.max_ns = max(idx.max_ns, fqn.count("::"))
            hdr = nc_l[s.line_start - 1] if 0 < s.line_start <= len(nc_l) else s.signature
            if im := _INHERIT_RE.match(hdr) or _INHERIT_RE.match(s.signature):
                sraw.append((cid, im.group(2)))
            for mn, mids in g.methods_by_class.get(cid, {}).items():
                if mids:
                    idx.methods[cid].setdefault(mn, mids[0])
                    idx.owner_of.setdefault(mids[0], cid)
        cr = sorted(((c.line_start, -c.line_end, c.symbol_id) for c in lctrs), reverse=True)
        meths = [s for s in syms if s.kind in {"method", "function"}]
        meths.sort(key=lambda m: m.line_start)
        rem, ac = cr.copy(), cr[:0]
        for s in meths:
            ms_map[s.line_start].append(mname := s.name.removeprefix("self."))
            if not s.is_declaration:
                pn = (s.parent_name or "").strip().lstrip(":").replace(".", "::")
                if oc := _cur(rem, ac, s.line_start) or pmap.get(s.parent_name) or pmap.get(pn):
                    idx.methods[oc].setdefault(mname, s.symbol_id)
                    idx.owner_of[s.symbol_id] = oc
        mr, m_end, ac = [(m.line_start, m.line_end) for m in reversed(meths)], 0, cr[:0]
        vis: dict[str, bool] = {}
        inc_d: dict[str, int] = defaultdict(int)
        for ln, line in enumerate(nc_l, 1):
            while mr and mr[-1][0] <= ln:
                m_end = max(m_end, mr.pop()[1])
            if not (cid := _cur(cr, ac, ln)) or not (st := line.strip()):
                continue
            hm = _HEAD_RE.match(st)
            kw, rest = (hm.group(1), st[hm.end() :].strip()) if hm else ("", "")
            if kw in {"private", "protected", "public"}:
                if rest.startswith("def ") and kw != "public":
                    tok = re.split(r"[(;\s]", rest[4:].lstrip(), maxsplit=1)[0]
                    idx.priv[cid].add(tok.removeprefix("self."))
                elif ln > m_end and not rest:
                    vis[cid] = kw != "public"
                elif ln > m_end and kw != "public" and rest.startswith(":"):
                    idx.priv[cid].update(_lead(rest))
            elif ln <= m_end:
                if vis.get(cid) and ln in ms_map:
                    idx.priv[cid].update(ms_map[ln])
            elif inc_d[cid] > 0 and (st in {"end", "}"} or st.startswith(("end ", "end;", "}"))):
                inc_d[cid] -= 1
            elif inc_d[cid] == 0 and kw == "included" and rest[:2] in {"do", "{"}:
                _, sb = _inline_body(st)
                inc_d[cid] = 0 if sb else 1
                for sub in sb.split(";"):
                    if sh := _HEAD_RE.match(ss := sub.strip()):
                        _rec(cid, rel, ln, sh.group(1), ss[sh.end() :].strip(), True)
            else:
                if inc_d[cid] > 0 and _BLK_RE.search(st) and not st.endswith((" end", ";end", "}")):
                    inc_d[cid] += 1
                if kw == "extend" and rest.lstrip(":").startswith("ActiveSupport::Concern"):
                    idx.concerns.add(cid)
                elif kw in {"include", "prepend"}:
                    for rm in rest.split(","):
                        if cm := _CONST_RE.fullmatch(rm.strip()):
                            pend.append((cid, kw, cm.group(1), ln))
                elif kw:
                    _rec(cid, rel, ln, kw, rest, inc_d[cid] > 0)
    for cid, praw in sraw:
        if (pid := idx.resolve_const(praw, idx.fqn[cid].rpartition("::")[0])) and pid != cid:
            idx.super_of[cid] = pid
    for cid, verb, rm, ln in pend:
        if (tid := idx.resolve_const(rm, idx.fqn[cid].rpartition("::")[0])) and tid != cid:
            idx.mixins[cid].append((verb, tid, ln))
    return idx


def _process_routes(g: Any, idx: _RubyIndex, rel: str, syms: list[Any], nc_l: list[str]) -> None:
    fb, mods = next((s for s in syms if s.kind in {"module", "route"}), None), list[str]()
    stk: list[tuple[int, str | None]] = [(0, None)]

    def _link(vb: str, cp: str, acts: Sequence[str], ln: int, sg: bool = False) -> None:
        if cid := idx.resolve_ctrl(cp, mods, sg):
            src, fqn = g._enclosing_symbol(rel, ln) or fb, idx.fqn[cid]
            for a in acts:
                if mid := idx.resolve_method(cid, a):
                    g.symbols[mid].is_entrypoint = True
                    idx.routed.add(mid)
                    if src is not None:
                        det = f"rails_route:{vb}:{fqn}#{a}"
                        _edge(g, src.symbol_id, mid, "direct", ln, det, 0.92)

    def _step(st: str, ln: int, ctrl: str | None) -> tuple[list[str], str | None] | None:
        kw = hm.group(1) if (hm := _HEAD_RE.match(st)) else ""
        op = bool(_BLK_RE.search(st)) and not st.endswith((" end", ";end", "}"))
        if kw not in _VERBS and kw not in _SCOPES and kw not in {"resources", "resource"}:
            return ([], ctrl) if op else None
        rest, o = (st[hm.end() :].strip() if hm else ""), _opts(st)
        ld, arg = (xs := _lead(rest)), (xs[0] if xs else "")
        mo, co, ao = (o[k][0] if o.get(k) else "" for k in ("module", "controller", "action"))
        add_m = [p for p in mo.strip("/").split("/") if p]
        if kw in _SCOPES:
            if not op:
                return None
            if kw == "namespace":
                return ([p for p in (mo or arg).strip("/").split("/") if p], ctrl)
            if kw == "scope":
                return (add_m, co or ctrl)
            return ([], (arg or ctrl) if kw == "controller" else ctrl)
        if kw in {"resources", "resource"}:
            sing, os_ = kw == "resource", (set(o["only"]) if "only" in o else None)
            es, base = set(o.get("except", ())), (_PLURAL[1:] if sing else _PLURAL)
            acts = [a for a in base if (os_ is None or a in os_) and a not in es]
            prev = len(mods)
            mods.extend(add_m)
            for rn in ld:
                _link(kw, co or rn, acts, ln, sing and not co)
            del mods[prev:]
            return (add_m, co or (_plur(arg) if sing else arg) if arg else ctrl) if op else None
        to_s = o["to"][0] if o.get("to") else (am[1] if (am := _ARROW_RE.search(rest)) else "")
        if "#" in to_s or "#" in arg:
            c, a = (to_s if "#" in to_s else arg).split("#", 1)
            _link(kw, c, (a,), ln)
        elif co and ao:
            _link(kw, co, (ao,), ln)
        elif kw != "root" and (ao or (arg and "/" not in arg)) and ctrl:
            _link(kw, ctrl, (ao or arg,), ln)
        elif kw != "root" and "/" in (t := arg.strip("/")) and ":" not in t:
            c, a = t.rsplit("/", 1)
            _link(kw, c, (a,), ln)
        return ([], ctrl) if op and kw != "root" else None

    def _exec(st: str, ln: int, depth: int = 0) -> None:
        if depth < 8 and (ib := _inline_body(st))[0]:
            prev, pushed = len(mods), _step(ib[0], ln, stk[-1][1])
            stk.append((prev, pushed[1] if pushed else stk[-1][1]))
            mods.extend(pushed[0] if pushed else ())
            for s in (x.strip() for x in ib[1].split(";") if x.strip()):
                _exec(s, ln, depth + 1)
            del mods[stk.pop()[0] :]
        elif (pushed := _step(st, ln, stk[-1][1])) is not None and depth == 0:
            stk.append((len(mods), pushed[1]))
            mods.extend(pushed[0])

    i, tot = 0, len(nc_l)
    while i < tot:
        ln, j, cont, i = i + 1, nc_l[i].strip(), 0, i + 1
        while cont < 8 and i < tot and j.endswith((",", "\\")):
            j, i, cont = j.rstrip("\\") + " " + nc_l[i].strip(), i + 1, cont + 1
        if j in {"end", "}"} or j.startswith(("end ", "end;", "}")):
            if len(stk) > 1:
                del mods[stk.pop()[0] :]
        elif j:
            _exec(j, ln)


def _apply_bridges_core(g: Any, idx: _RubyIndex, files: list[_RbFile]) -> None:
    def _eval_filters(seq: Sequence[_Filter], mn: str | None = None) -> list[_Filter]:
        prep: dict[str, _Filter] = {}
        post: dict[str, _Filter] = {}
        for d in seq:
            if mn is None or ((d[4] is None or mn in d[4]) and mn not in d[5]):
                prep.pop(d[1], None)
                post.pop(d[1], None)
                if d[0] != "skip":
                    (prep if d[0] == "prepend" else post)[d[1]] = d
        return [*reversed(prep.values()), *post.values()]

    cbf = {rel: cd_l for rel, _s, _n, cd_l in files}
    cm_all = {mn for c in idx.concerns for mn in idx.methods.get(c, ()) if mn not in _SKIP_M}
    for cid, mix in idx.mixins.items():
        own = idx.methods.get(cid, {})
        for verb, tid, ln in mix:
            if tid in idx.concerns:
                tfqn = idx.fqn[tid]
                _edge(g, cid, tid, "polymorphic_impl", ln, f"rails_concern_{verb}:{tfqn}")
                for mn, tmid in idx.methods.get(tid, {}).items() if verb == "prepend" else ():
                    if mn not in _SKIP_M and (omid := own.get(mn)):
                        det = f"rails_concern_prepend:{tfqn}#{mn}"
                        _edge(g, omid, tmid, "polymorphic_impl", ln, det)
        cmeths: dict[str, tuple[str, str]] | None = None
        for mid in own.values() if cm_all else ():
            sym, seen, s_i = g.symbols[mid], set(), max(0, g.symbols[mid].line_start - 1)
            for ln, line in enumerate(
                cbf.get(sym.file_path, ())[s_i : max(s_i, sym.line_end)], s_i + 1
            ):
                for im in _ID_RE.finditer(line):
                    if (cal := im[1]) in cm_all and cal not in own and cal not in seen:
                        if cmeths is None:
                            cmeths = {}
                            for tid in idx.concern_tree(cid):
                                for mn, tmid in idx.methods.get(tid, {}).items():
                                    if mn not in _SKIP_M:
                                        cmeths.setdefault(mn, (tmid, idx.fqn[tid]))
                        if cal in cmeths:
                            seen.add(cal)
                            det = f"rails_concern_method:{cmeths[cal][1]}#{cal}"
                            _edge(g, mid, cmeths[cal][0], "polymorphic_impl", ln, det, 0.88)
    gfn, find = getattr(g, "add_bridge_guard", None), g._find_preferred_symbol
    known = {s.name.removeprefix("self.") for s in g.symbols.values()}
    live_f: dict[tuple[str, bool], list[_Filter]] = {}
    for k, fs in idx.filters.items():
        if lv := [d for d in fs if d[1] in known or (callable(gfn) and _AUTH_RE.search(d[1]))]:
            live_f[k] = lv
    cbs_by_m: dict[str, list[tuple[_Cb, str]]] = defaultdict(list)
    act = {k[0] for k in (*live_f, *idx.cbs)} | set(idx.skip_cbs)
    act |= {c for c, ms in idx.mixins.items() if any(t in idx.concerns for _, t, _ in ms)}
    act |= {c for c in idx.fqn if "Controller" in g.symbols[c].signature}
    na: dict[str, str] = {}
    for c in idx.super_of if (live_f or idx.cbs) else ():
        if c not in na:
            path, cur = {c: None}, idx.super_of.get(c, "")
            while cur and cur not in na and cur not in act and cur not in path:
                path[cur], cur = None, idx.super_of.get(cur, "")
            na.update(dict.fromkeys(path, cur if cur in act else na.get(cur, "")))
    for cid in idx.fqn if (live_f or idx.cbs) else ():
        if (csym := g.symbols[cid]).kind != "class":
            continue
        ch, cur = {cid: None}, na.get(cid, "")
        while cur and cur not in ch and len(ch) < 64:
            ch[cur], cur = None, na.get(cur, "")
        chain = list(reversed(ch))
        keys = [k for a in chain for k in (*((c, True) for c in idx.concern_tree(a)), (a, False))]
        decls = [f for k in keys for f in live_f.get(k, ())]
        skipped = {s for a in chain for s in idx.skip_cbs.get(a, ())}
        for k in keys:
            for cb in idx.cbs.get(k, ()):
                if cb[1] not in skipped and (cmid := idx.resolve_method(cid, cb[1])):
                    cbs_by_m[cid].append((cb, cmid))
                    _edge(g, cid, cmid, "callback", cb[2], f"rails_ar_callback:{cb[0]}:{cb[1]}")
        if not decls or not idx.methods.get(cid):
            continue
        is_c = csym.name.endswith("Controller") or bool(idx.filters.get((cid, False)))
        if not (is_c or any("Controller" in g.symbols[a].signature for a in chain)):
            continue
        tcache: dict[str, tuple[str | None, bool]] = {}
        killed, fp, comp_r = set[str](), csym.file_path, decls[:0]
        for d in reversed(decls):
            if (fn := d[1]) in killed:
                continue
            if d[4] is None and not d[5]:
                killed.add(fn)
                if d[0] == "skip":
                    continue
            if fn not in tcache:
                t = (idx.resolve_method(cid, fn) or find(fp, fn)) if fn in known else None
                tcache[fn] = (t, bool(callable(gfn) and _AUTH_RE.search(fn)))
            if tcache[fn][0] or tcache[fn][1]:
                comp_r.append(d)
        if not (comp := comp_r[::-1]):
            continue
        fnames, priv = {d[1] for d in decls if d[0] != "skip"}, idx.priv.get(cid, set())
        ba = None if any(d[4] is not None or d[5] for d in comp) else _eval_filters(comp)
        for mn, amid in idx.methods.get(cid, {}).items():
            if mn == "initialize" or (amid not in idx.routed and (mn in priv or mn in fnames)):
                continue
            asym = g.symbols[amid]
            for fk, fn, ln, rel, _o, _e in _eval_filters(comp, mn) if ba is None else ba:
                if tgt := tcache[fn][0]:
                    det = f"rails_{'prepend_' if fk == 'prepend' else ''}before_action:{fn}"
                    _edge(g, amid, tgt, "middleware", ln, det, record_middleware=True)
                if tcache[fn][1] and callable(gfn):
                    kw = {"kind": "auth_check", "file_path": rel, "line": ln}
                    gfn(amid, **kw, symbol=asym.qualified_name, detail=f"{fk}_before_action :{fn}")
    op_map = {"d": "destroy", "v": "validate", "i": "validate", "u": "update"}

    def _matches(cb: _Cb, op: str) -> bool:
        ph = "commit" if (p := cb[0].split("_", 1)[1]) == "rollback" else p
        if op == "validate":
            return ph == "validation"
        ops = {op} if op != "save" else {"create", "update"}
        ex = set() if op == "destroy" else {"save", "save_commit"}
        cph = {"commit"} if op == "destroy" else {"validation", "commit"}
        hit_d = ph in (ex | ops | {f"{x}_commit" for x in ops})
        return hit_d or (ph in cph and (cb[4] is None or bool(cb[4] & ops)))

    def _scan_asn(line: str, dst: dict[str, tuple[str, str]], iv_only: bool = False) -> None:
        for am in _AR_ASN_RE.finditer(line):
            v, mr, ct = am.groups()
            if (not iv_only or v[0] == "@") and (mc := idx.resolve_const(mr)) and mc in cbs_by_m:
                dst[v] = (mc, "create" if ct in {"new", "build"} else "update")

    for rel, syms, _nc, cd_l in files:
        for ln, line in enumerate(cd_l, 1):
            if "perform_" not in line or (caller := g._enclosing_symbol(rel, ln)) is None:
                continue
            oc = idx.owner_of.get(caller.symbol_id)
            sc = idx.fqn[oc] if oc else (caller.parent_name or "").replace(".", "::")
            for jm in _JOB_RE.finditer(line):
                jc = oc if jm.group(2) else idx.resolve_const(jm.group(1) or "", sc)
                if jc and (pm := idx.resolve_method(jc, "perform")):
                    det = f"rails_job:{idx.fqn[jc]}.{jm.group(3)}->perform"
                    cf = 0.90 if jm.group(1) else 0.88
                    _edge(g, caller.symbol_id, pm, "async_task", ln, det, cf, upgrade_direct=True)
        if not cbs_by_m:
            continue
        ivars: dict[str, dict[str, tuple[str, str]]] = defaultdict(dict)
        meths = [s for s in syms if s.kind in {"method", "function"} and not s.is_declaration]
        for sym in meths:
            dst_iv = ivars[idx.owner_of.get(sym.symbol_id, sym.parent_name or "")]
            for line in cd_l[(s_i := max(0, sym.line_start - 1)) : max(s_i, sym.line_end)]:
                if "@" in line and "=" in line:
                    _scan_asn(line, dst_iv, True)
        for sym in meths:
            oc, s_i = idx.owner_of.get(sym.symbol_id), max(0, sym.line_start - 1)
            lt, seen = dict(ivars.get(oc or sym.parent_name or "", {})), set()
            for ln, line in enumerate(cd_l[s_i : max(s_i, sym.line_end)], s_i + 1):
                if "." not in line:
                    continue
                if "=" in line:
                    _scan_asn(line, lt)
                trigs: list[tuple[str, str]] = []
                for cm in _AR_CLS_RE.finditer(line):
                    if (mc := idx.resolve_const(cm[1])) and mc in cbs_by_m and (m := cm[2]):
                        op = "create" if "create" in m else "destroy" if m[0] == "d" else "update"
                        trigs.append((mc, op))
                for im in _AR_INS_RE.finditer(line):
                    v, m = im.groups()
                    if hit := (oc, "save") if v == "self" and oc and oc in cbs_by_m else lt.get(v):
                        trigs.append((hit[0], op_map.get(m[0], hit[1])))
                for mc, op in trigs:
                    for cb, cmid in cbs_by_m[mc]:
                        if cmid != sym.symbol_id and (cb[0], cmid) not in seen and _matches(cb, op):
                            seen.add((cb[0], cmid))
                            det = f"rails_ar_{cb[0]}:{idx.fqn[mc]}#{cb[1]}"
                            _edge(g, sym.symbol_id, cmid, "callback", ln, det, 0.88)


def apply_ruby_bridges(
    graph: _RubyBridgeGraph,
    *,
    file_lines: Mapping[str, Sequence[str]],
    syms_by_file: Mapping[str, Sequence[Any]],
) -> None:
    """Apply Ruby on Rails call-graph bridges onto a duck-typed ``CallSupergraph``."""
    files: list[_RbFile] = []
    rd, gs = getattr(graph, "_read_lines", None), graph.symbols
    for rel in dict.fromkeys([*file_lines, *syms_by_file, *graph.by_file]):
        xs = syms_by_file.get(rel) or graph.by_file.get(rel, ())
        syms = [gs[x] if isinstance(x, str) else x for x in xs if not isinstance(x, str) or x in gs]
        if (syms and syms[0].language != "ruby") or (not syms and not rel.lower().endswith(".rb")):
            continue
        raw = file_lines.get(rel)
        ls = list(raw) if raw is not None else (list(rd(rel) or ()) if callable(rd) else [])
        if ls or syms:
            nc, cd = _lex_ruby("\n".join(ls)) if ls else ("", "")
            files.append((rel, syms, nc.split("\n") if ls else [], cd.split("\n") if ls else []))
    if files:
        idx = _build_index(graph, files)
        for rel, syms, nc_l, _cd in files:
            if rel.lower().endswith("routes.rb") or any(".routes.draw" in s for s in nc_l[:30]):
                _process_routes(graph, idx, rel, syms, nc_l)
        _apply_bridges_core(graph, idx, files)
