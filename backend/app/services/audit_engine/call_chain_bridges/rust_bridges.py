"""Rust enterprise call-graph bridges (Axum, Actix-web, Rocket, Tower, Tokio, Traits)."""

from __future__ import annotations

import re
from bisect import bisect_left as _bll
from bisect import bisect_right as _bl
from collections import defaultdict
from typing import TYPE_CHECKING, Any, NamedTuple

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from typing import Protocol

    class _RustBridgeGraph(Protocol):
        @property
        def symbols(self) -> Mapping[str, Any]: ...
        @property
        def by_file(self) -> Mapping[str, Sequence[str]]: ...
        @property
        def classes_by_name(self) -> Mapping[str, Sequence[str]]: ...
        @property
        def methods_by_class(self) -> Mapping[str, Mapping[str, Sequence[str]]]: ...
        @property
        def out_edges(self) -> Mapping[str, Sequence[Any]]: ...
        @property
        def _di_field_types(self) -> Mapping[tuple[str, str], Sequence[str]]: ...
        def _find_preferred_symbol(self, from_file: str, name: str, /) -> str | None: ...
        def _enclosing_symbol(self, file_path: str, line: int, /) -> Any: ...
        def _resolve_type_ids(self, fp: str, tn: str, lf: str, /) -> list[str]: ...


class _Ctx(NamedTuple):
    rel: str
    syms: list[Any]
    src: str
    pairs: dict[int, int]
    lines: list[int]
    fns: list[Any]
    fn_ls: list[int]


_re, _FN_K, _DK = re.compile, frozenset({"function", "method"}), frozenset({"direct", "di_binding"})
_SKIP = frozenset(
    "if else match for while loop return new default clone into from unwrap expect ok err Ok Err "
    "to_string to_owned len push pop get set insert remove iter map filter collect join format "
    "println dbg info warn error Some None Vec String Box Arc Router App Command ServiceBuilder "
    "Extension State Data spawn spawn_blocking spawn_local".split()
)
_STATE_LAYERS = frozenset({"Extension", "State", "Data", "AddExtensionLayer"})
_STD_TRAITS = frozenset(
    "Clone Copy Debug Display Default Drop Eq PartialEq Ord PartialOrd Hash Send Sync Sized From "
    "Into TryFrom TryInto AsRef AsMut Deref DerefMut Iterator Future Error Serialize Deserialize".split()
)
_MW_METH = ("call", "from_request_parts", "from_request", "layer", "new_transform", "handle", "new")
_WRAPPERS = frozenset("Box Arc Rc Pin RefCell Mutex RwLock Option Result State Data".split())
_TOKIO_RV = frozenset("rt runtime handle join_set set tasks local".split())

_LEX_RE = _re(
    r"//[^\n]*|/\*|b?r(#*)\""
    r'|b?"[^"\\]*(?:\\[\s\S][^"\\]*)*"?|\'(?:[^\'\\\n]|\\[^\n]{1,10})\'|[(){}\[\]]'
)
_ATTR_RE = _re(r"#\[(?:(?:actix_web|rocket)::)?(?:get|post|put|patch|delete|head|options|route)\(")
_VERB_RE = _re(r"\b(?:axum::routing::)?(?:get|post|put|patch|delete|head|options|trace|any)\s*\(")
_ROCKET_RE = _re(r"\b(?:rocket::)?routes!\s*([\[\(\{])")
_TOKIO_RE = _re(
    r"\b(?:tokio::(?:task::)?(spawn(?:_blocking|_local)?)"
    r"|(\w+)\.(spawn(?:_blocking)?)|(spawn(?:_blocking|_local)?))\s*\("
)
_CALL_RE = _re(r"(?<!::)\b(?:([A-Za-z_]\w*(?:::[A-Za-z_]\w*)*)::)?([A-Za-z_]\w*)\s*\(")
_METHOD_RE = _re(r"\b(self\.\w+|[A-Za-z_]\w*)\.([A-Za-z_]\w*)\s*\(")
_UFCS_RE = _re(r"<\s*([A-Za-z_][\w:]*)\s+as\s+([A-Za-z_][\w:]*)\s*>\s*::\s*([A-Za-z_]\w*)\s*\(")
_CHAIN_RE = _re(r"\.\s*([A-Za-z_]\w*)(?:\s*::<[^>{;]{0,128}>)?\s*(\()?")
_WEB_RE = _re(
    r"\b(?:(?P<a>(?:axum::)?Router::new\s*\(\s*\)|(?:actix_web::)?App::new\s*\(\s*\)"
    r"|(?:actix_web::)?web::(?:scope|resource)\s*\(|(?:tower::)?ServiceBuilder::new\s*\(\s*\))"
    r"|(?P<v>\w+)\s*\.\s*(?:route|nest|merge|layer|route_layer|service|wrap)\s*\()"
)
_LHS_RE = _re(r"\b(?:let\s+(?:mut )?(\w+)(?:\s*:[^=;]{1,80})?\s*=|(\w+)\s*=)\s*$")
_PATH_RE, _IDENT_RE = _re(r"^[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*$"), _re(r"^[A-Za-z_]\w*$")
_REF_RE, _ANGLE_RE = _re(r"^(?:&\s*(?:'\w+\s+)?(?:mut\s+)?)+"), _re(r"<[^<>]*>")
_RT_RE = _re(
    r"\b(?:let\s+(?:mut )?(\w+)(?:\s*:[^=;]{1,64})?=[^;\n]{0,64}|(\w+)\s*:[^,;)\n]{0,36})"
    r"(?:Runtime|Handle|JoinSet|LocalSet)\b"
)
_LET_RE = _re(r"\blet\s+(?:mut\s+)?(\w+)\s*:([^=;\n]{1,96})=")
_LET_VAL_RE = _re(r"\blet\s+(?:mut\s+)?(\w+)\s*=([^;\n]{1,120})")
_FLD_RE = _re(r"^[ \t]*(?:pub(?:\([^)\n]{1,24}\))?[ \t]+)?(\w+)[ \t]*:([^,}\n]{1,96})", re.M)
_EXT_RE = _re(r"^(?:\w+::)*(?:State|Data|Extension|Query|Path|Json|Form)\(\s*(?:mut )?(\w+)\s*\)$")
_IMPL_RE = _re(r"^\s*(?:\w+::)*(\w+)\s+for\s+(?:&\s*(?:'\w+\s+)?(?:mut\s+)?)?(?:\w+::)*(\w+)\b")


def _uniq(dst: list[Any], items: Sequence[Any], cap: int = 256) -> None:
    for it in items:
        if it not in dst and len(dst) < cap:
            dst.append(it)


def _strip(name: str) -> str:
    return (name[:i] if (i := name.find("<")) >= 0 else name).strip().rsplit("::", 1)[-1].strip()


def _lex(src: str) -> tuple[str, dict[int, int], list[int]]:
    n, out, pairs, pos, stk = len(src), [], {}, 0, defaultdict[str, list[int]](list)
    while m := _LEX_RE.search(src, pos):
        s, e, tok = m.start(), m.end(), m.group(0)
        out.append(src[pos:s])
        if tok[0] == "/":
            e = (n if (ei := src.find("*/", e)) < 0 else ei + 2) if tok == "/*" else e
            out.append(re.sub(r"[^\n]", " ", src[s:e]))
        elif m.group(1) is not None:
            e = n if (ei := src.find('"' + m.group(1), e)) < 0 else ei + 1 + len(m.group(1))
            out.append(re.sub(r"[^\n]", " ", src[s:e]))
        elif tok[0] in '"b' and any(ch in tok for ch in "({["):
            out.append(re.sub(r'[^\n"]', " ", tok))
        else:
            out.append(tok)
            if tok in "({[":
                stk[tok].append(s)
            elif (op := {")": "(", "}": "{", "]": "["}.get(tok)) and stk[op]:
                pairs[stk[op].pop()] = s
        pos = e
    clean = "".join([*out, src[pos:]])
    return clean, pairs, [0, *(nm.end() for nm in re.finditer(r"\n", clean))]


def _split(text: str, *, angles: bool = False) -> list[str]:
    parts, d, ang, in_s, esc, start = [], 0, 0, False, False, 0
    for i, ch in enumerate(text):
        if in_s:
            in_s, esc = (True, False) if esc else (ch != '"', ch == "\\")
        elif ch == '"':
            in_s = True
        elif ch == "," and d == 0 and (not angles or ang == 0):
            if it := text[start:i].strip():
                parts.append(it)
            start = i + 1
        else:
            d = max(0, d + (ch in "([{") - (ch in ")]}"))
            if angles and ch in "<>" and not (ch == ">" and i > 0 and text[i - 1] == "="):
                ang = max(0, ang + (1 if ch == "<" else -1))
    return [*parts, tail] if (tail := text[start:].strip()) else parts


def _chain(src: str, pos: int, lim: int, pairs: dict[int, int]) -> tuple[list[Any], int]:
    calls: list[tuple[str, int, int, int]] = []
    while pos < lim:
        while pos < lim and src[pos] in " \t\r\n?":
            pos += 1
        if not (m := _CHAIN_RE.match(src, pos, lim)):
            break
        if not m.group(2):
            if m.group(1) != "await":
                break
            pos = m.end()
            continue
        if (cp := pairs.get(op := m.end() - 1)) is None or cp >= lim:
            return [*calls, (m.group(1), m.start(1), op, lim)], lim
        calls.append((m.group(1), m.start(1), op, cp))
        pos = cp + 1
    return calls, pos


class _Bridges:
    def __init__(self, g: _RustBridgeGraph, files: list[_Ctx]) -> None:
        self.g, self.files, self._d = g, files, 0
        self._cap = max(1, int(getattr(g, "_max_impls_per_interface", 8) or 8))
        self.fn_h: dict[str, list[str]] = defaultdict(list)
        self.pend: list[tuple[str, str, list[tuple[str, str]], int]] = []
        self.lsb: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
        self.lr: dict[tuple[str, str], tuple[list[str], list[str]]] = {}
        self._rc: dict[tuple[str, str, bool], str | None] = {}

    def _unwrap(self, raw: str) -> tuple[str, bool]:
        t, tobj = raw.strip(), False
        for _ in range(8):
            t = _REF_RE.sub("", t).removeprefix("mut ").strip()
            if t.startswith(("dyn ", "impl ")):
                tobj, t = True, t.split(None, 1)[1].strip()
            elif (lt := t.find("<")) > 0 and _strip(t[:lt]) in _WRAPPERS:
                t = t[lt + 1 :].strip()
            else:
                break
        return _strip(t.split("+", 1)[0]).split(",", 1)[0].rstrip("> "), tobj

    def _bounds(self, hdr: str) -> dict[str, list[str]]:
        out: dict[str, list[str]] = defaultdict(list)
        pre, wm = hdr.split("(", 1)[0], re.search(r"\bwhere\b", hdr)
        raw = (pre[pre.find("<") + 1 : pre.rfind(">")] if "<" in pre and ">" in pre else "") + ","
        raw = _ANGLE_RE.sub("", _ANGLE_RE.sub("", raw + (hdr[wm.end() :] if wm else "")))
        for tp, rhs in re.findall(r"\b(\w+)\s*:([^,;{)=]+)", raw):
            for p in rhs.split("+"):
                if (t := _strip(p))[:1].isupper() and t not in _STD_TRAITS:
                    _uniq(out[tp], [t])
        return out

    def _span(self, ls: list[int], n: int, s: int, e: int) -> tuple[int, int]:
        lo = ls[i] if 0 <= (i := max(0, s - 1)) < len(ls) else n
        return lo, max(lo, ls[e] if 0 <= e < len(ls) else (0 if e < 0 else n))

    def edge(self, s: str, d: str, k: str, ln: int, det: str, cf: float = 0.88, **kw: Any) -> None:
        if s == d:
            return
        g: Any = self.g
        lno = max(1, ln)
        if callable(fn := getattr(g, "add_bridge_edge", None)):
            fn(s, d, k, lno, confidence=cf, detail=det, **kw)
        elif callable(ug := getattr(g, "_upgrade_or_add_edge", None)):
            txt = f"{det} [approximate]" if kw.get("approximate") and det else det
            if ug(s, d, k, lno, confidence=cf, detail=txt) and hasattr(g, "_route_middleware"):
                if kw.get("record_middleware", k == "middleware"):
                    _uniq(g._route_middleware[s], [d])

    def _encl(self, c: _Ctx, ln: int) -> Any:
        i = _bl(c.fn_ls, ln)
        if cs := [s for s in c.fns[max(0, i - 16) : i] if s.line_end >= ln]:
            return min(cs, key=lambda s: s.line_end - s.line_start)
        return self.g._enclosing_symbol(c.rel, ln)

    def _tids(self, rel: str, tn: str) -> list[str]:
        cids = self.g._resolve_type_ids(rel, tn, "rust") or self.g.classes_by_name.get(tn, ())
        return [c for c in cids if self.g.symbols[c].language == "rust"]

    def _meth(self, cids: Sequence[str], names: Sequence[str]) -> str | None:
        for cid in cids:
            for mn in names:
                for mid in self.g.methods_by_class.get(cid, {}).get(mn, ()):
                    if not self.g.symbols[mid].is_declaration:
                        return mid
        return None

    def resolve(self, rel: str, expr: str, *, mw: bool = False) -> str | None:
        if (ck := (rel, expr, mw)) not in self._rc:
            self._rc[ck] = self._res(rel, expr, mw)
        return self._rc[ck]

    def _res(self, rel: str, expr: str, mw: bool) -> str | None:
        g, s = self.g, expr.strip().lstrip("&").strip()
        head = "" if not s or s[0] in "'\"|" else re.split(r"[({<]", s, maxsplit=1)[0].rstrip(":")
        if not _PATH_RE.match(head := head.strip()):
            return None
        parts, leaf = head.split("::"), head.rsplit("::", 1)[-1]
        if mw:
            tn = parts[-2] if len(parts) >= 2 and parts[-2][:1].isupper() else leaf
            if tn[:1].isupper() and tn not in _STATE_LAYERS:
                tids = self._tids(rel, tn)
                return self._meth(tids, _MW_METH) or (tids[0] if tids else None)
        if leaf in _SKIP:
            return None
        if len(parts) >= 2:
            if parts[-2][:1].isupper() and (mid := self._meth(self._tids(rel, parts[-2]), (leaf,))):
                return mid
            fn = getattr(g, "_resolve_rust_module_target", None)
            if callable(fn) and isinstance(hit := fn(rel, "::".join(parts[:-1]), leaf), str):
                return hit
            tail = "/".join(p for p in parts[:-1] if p not in {"crate", "self", "super"})
            sufs = (f"/{tail}.rs", f"/{tail}/mod.rs", f"{tail}.rs", f"{tail}/mod.rs")
            for f in [rel] if not tail else [f for f in g.by_file if f.endswith(sufs)][:1]:
                for x in g.by_file.get(f, ()):
                    if g.symbols[x].name == leaf and g.symbols[x].kind in _FN_K:
                        return x
        if (cand := g._find_preferred_symbol(rel, leaf)) and g.symbols[cand].language == "rust":
            return cand if g.symbols[cand].kind in _FN_K or mw else None
        return None

    def mw_items(self, expr: str, eid: str, tag: str, d: int = 0) -> list[tuple[str, str]]:
        if d > 8 or not (s := expr.strip()):
            return []
        if "ServiceBuilder::new" in s:
            lp = _lex(s)[1]
            cp = lp.get(s.find("(", s.find("ServiceBuilder::new")), -1)
            out: list[tuple[str, str]] = []
            for m, _, a, b in _chain(s, cp + 1, len(s), lp)[0] if cp >= 0 else ():
                if m in {"layer", "option_layer", "layer_fn"} and len(out) < 32:
                    _uniq(out, self.mw_items(s[a + 1 : b], eid, "tower_layer", d + 1), 32)
            return out
        if _PATH_RE.match(s) and (hit := self.lsb.get((eid, s)) or self.lsb.get(("", s))):
            return list(hit)
        if (op := s.find("(")) > 0:
            hc = s[:op].split("<", 1)[0].rstrip(":").strip()
            if (leaf := hc.rsplit("::", 1)[-1]) in _STATE_LAYERS:
                return []
            if leaf in {"from_fn", "from_fn_with_state"}:
                args = _split(s[op + 1 : -1 if s.endswith(")") else None])
                return [(args[i].strip(), tag)] if len(args) > (i := int(leaf != "from_fn")) else []
            return [(hc, tag)]
        return [(s, tag)] if _PATH_RE.match(s) and _strip(s) not in _STATE_LAYERS else []

    def att(self, rel: str, hs: Sequence[str], mws: Sequence[tuple[str, str]], ln: int) -> None:
        for e, t in list(dict.fromkeys(mws))[:32] if hs else ():
            if mid := self.resolve(rel, e, mw=True):
                det = f"{t}:{e.rsplit('::', 1)[-1]}"
                for h in hs[:256]:
                    self.edge(h, mid, "middleware", ln, det, 0.9, record_middleware=True)

    def lnk(self, encl: Any, dst: str, ln: int, det: str, ep: bool = True) -> None:
        if ep:
            self.g.symbols[dst].is_entrypoint = True
        if encl is not None and encl.symbol_id != dst:
            self.edge(encl.symbol_id, dst, "direct", ln, det, 0.92 if ep else 0.88)

    def axum(self, c: _Ctx, cs_in: list[Any], encl: Any, st: Any) -> tuple[list[str], list[str]]:
        ch, cs = list(st[0]), list(st[1])
        if self._d > 32:
            return ch, cs
        self._d += 1
        rel, src, eid, lc_n = c.rel, c.src, encl.symbol_id if encl else "", 0
        for m, ms, op, cp in cs_in:
            ln, inn = _bl(c.lines, ms), src[op + 1 : cp]
            if m == "route" and len(args := _split(inn)) >= 2:
                mr, add, lp = args[1], [], _lex(args[1])[1]
                for vm in _VERB_RE.finditer(mr):
                    if (vc := lp.get(vm.end() - 1)) is not None:
                        ref = mr[vm.end() : min(vc, vm.end() + 256)].strip()
                        if (h := self.resolve(rel, ref)) and h not in add:
                            self.lnk(encl, h, ln, f"axum_route:{ref}")
                            add.append(h)
                _uniq(ch, add)
                for lm in list(re.finditer(r"\.(?:route_layer|layer)\s*\(", mr))[:32]:
                    if (lc := lp.get(lm.end() - 1)) is not None:
                        self.att(rel, add, self.mw_items(mr[lm.end() : lc], eid, "axum_layer"), ln)
            elif m in {"nest", "merge", "nest_service"}:
                off = src.find("Router::new", op + 1, min(cp, op + 256))
                if off >= 0 and (scp := c.pairs.get(src.find("(", off, cp), -1)) >= 0:
                    nh, ns = self.axum(c, _chain(src, scp + 1, cp, c.pairs)[0], encl, ([], []))
                    _uniq(ch, nh)
                    _uniq(cs, ns)
                elif args := _split(inn):
                    sub = (args[1] if m != "merge" and len(args) >= 2 else args[0]).strip()
                    if _PATH_RE.match(sub) and (hit := self.lr.get((eid, sub))):
                        _uniq(ch, hit[0])
                        _uniq(cs, hit[1])
                    elif sfn := self.resolve(rel, sub):
                        self.lnk(encl, sfn, ln, f"axum_{m}:{sub.split('(', 1)[0].strip()}", False)
                        _uniq(cs, [sfn])
            elif m in {"layer", "route_layer"} and lc_n < 32:
                lc_n += 1
                mws = self.mw_items(inn, eid, "axum_layer")
                self.att(rel, ch, mws, ln)
                self.pend.extend((rel, sfn, list(mws), ln) for sfn in cs if mws)
        self._d -= 1
        return ch, cs

    def actix(self, c: _Ctx, cs: list[Any], encl: Any, inh: list[Any]) -> list[str]:
        if self._d > 32:
            return []
        self._d += 1
        rel, src, eid, mws = c.rel, c.src, encl.symbol_id if encl else "", [*inh]
        found, direct, wln = list[str](), list[str](), _bl(c.lines, cs[0][1]) if cs else 1
        for m, _, a, b in cs:
            if m == "wrap" and len(mws) < 32:
                _uniq(mws, self.mw_items(src[a + 1 : b], eid, "actix_wrap"), 32)
        for m, ms, op, cp in cs:
            ln, hs = _bl(c.lines, ms), []
            if m == "service":
                off = src.find("web::", op + 1, min(cp, op + 256))
                if off >= 0 and (scp := c.pairs.get(src.find("(", off, cp), -1)) >= 0:
                    _uniq(found, self.actix(c, _chain(src, scp + 1, cp, c.pairs)[0], encl, mws))
                elif args := _split(src[op + 1 : cp]):
                    if h := self.resolve(rel, a0 := args[0].strip()):
                        hs.append((h, f"actix_service:{a0}"))
            elif m == "route" and (args := _split(src[op + 1 : cp])):
                rx, lp = args[-1], _lex(args[-1])[1]
                for tm in re.finditer(r"\.to\s*\(", rx):
                    if (tc := lp.get((e := tm.end()) - 1)) is not None:
                        if h := self.resolve(rel, hr := rx[e : min(tc, e + 256)].strip()):
                            hs.append((h, f"actix_route:{hr}"))
            elif m == "configure" and (args := _split(src[op + 1 : cp])):
                if cfn := self.resolve(rel, args[0]):
                    self.lnk(encl, cfn, ln, f"actix_configure:{args[0].strip()}", False)
                    self.pend.append((rel, cfn, list(mws), ln))
            for h, det in hs:
                if h not in direct:
                    self.lnk(encl, h, ln, det)
                    _uniq(direct, [h])
                _uniq(found, [h])
        self.att(rel, direct, mws, wln)
        self._d -= 1
        return found

    def web(self) -> None:
        for c in self.files:
            rel, src, pairs, skip, rskip, cl = c.rel, c.src, c.pairs, 0, 0, c.src.splitlines()
            for s in c.fns:
                pre = "\n".join(cl[max(0, s.line_start - 7) : max(0, s.line_start - 1)])
                pre = pre.rsplit("}", 1)[-1].rsplit(";", 1)[-1]
                blob = "\n".join([*(str(d) for d in getattr(s, "decorators", ())), pre])
                if _ATTR_RE.search(blob):
                    s.is_entrypoint = True
                    for wm in re.finditer(r'\bwrap\s*=\s*"([A-Za-z_][\w:]*)"', blob):
                        self.att(rel, [s.symbol_id], [(wm.group(1), "actix_wrap")], s.line_start)
            self.lsb, self.lr = defaultdict(list), {}
            for m in _WEB_RE.finditer(src):
                if m.start() < skip:
                    continue
                encl = self._encl(c, _bl(c.lines, m.start()))
                eid, tok, v = encl.symbol_id if encl else "", m.group("a"), m.group("v")
                lm = _LHS_RE.search(src[max(0, m.start() - 120) : m.start()].rstrip())
                lhs, key = (lm.group(1) or lm.group(2)) if lm else None, (eid, v or "")
                cfg = bool(encl and "ServiceConfig" in getattr(encl, "signature", ""))
                st = pairs.get(m.end() - 1, -1) + 1 if tok and "web::" in tok else m.end()
                if not tok:
                    st = src.find(".", m.start(), m.end()) if key in self.lr or cfg else -1
                if st <= 0:
                    continue
                calls, end = _chain(src, st, len(src), pairs)
                skip, hs = max(skip, end), list[str]()
                if tok and "ServiceBuilder" in tok:
                    mws: list[tuple[str, str]] = []
                    for mn, ms, op, cp in calls:
                        inn, cln = src[op + 1 : cp], _bl(c.lines, ms)
                        if mn in {"layer", "option_layer", "layer_fn"} and len(mws) < 32:
                            _uniq(mws, self.mw_items(inn, eid, "tower_layer"), 32)
                        elif mn in {"service", "service_fn"}:
                            if t := self.resolve(rel, inn, mw=(mn == "service")):
                                self.lnk(encl, t, cln, f"tower_service:{_strip(inn)}", False)
                                self.att(rel, [t], mws, cln)
                    if lhs and mws:
                        self.lsb[(eid, lhs)] = mws
                elif (tok and "Router" in tok) or (not tok and key in self.lr):
                    hs, subs = self.axum(c, calls, encl, self.lr[key] if not tok else ([], []))
                    if tv := (lhs or (v if not tok else None)):
                        self.lr[(eid, tv)] = (hs, subs)
                else:
                    hs = self.actix(c, calls, encl, [])
                if encl and hs and (not tok or "Router" in tok):
                    _uniq(self.fn_h[eid], hs)
            for rm in _ROCKET_RE.finditer(src):
                if rm.start() >= rskip and (cd := pairs.get(rm.end() - 1)) is not None:
                    rskip, encl = cd, self._encl(c, ln := _bl(c.lines, rm.start()))
                    for raw in _split(src[rm.end() : cd]):
                        if h := self.resolve(rel, raw):
                            self.lnk(encl, h, ln, f"rocket_route:{raw.strip()}")
        for rel, fn_id, mws, ln in self.pend:
            self.att(rel, self.fn_h.get(fn_id, ()), mws, ln)

    def tokio(self) -> None:
        g, oe_idx = self.g, dict[str, tuple[list[int], list[str]]]()
        for c in self.files:
            if "spawn" not in (src := c.src):
                continue
            rel, ls, ps, has_tk = c.rel, c.lines, c.pairs, bool(re.search(r"\buse\s+tokio::", src))
            rts = _TOKIO_RV | {dm.group(1) or dm.group(2) for dm in _RT_RE.finditer(src)}
            lvals: dict[str, list[tuple[int, str]]] = defaultdict(list)
            for lm in _LET_VAL_RE.finditer(src):
                lvals[lm.group(1)].append((lm.start(), lm.group(2)))
            seen_sp: dict[tuple[str, str], int] = {}
            for m in _TOKIO_RE.finditer(src):
                qf, rv, mf, bf = m.groups()
                if (bf and not has_tk) or (rv and rv not in rts) or not (cp := ps.get(m.end() - 1)):
                    continue
                ln, inn = _bl(ls, m.start()), src[m.end() : min(cp, m.end() + 256)].strip()
                if not inn or (caller := self._encl(c, ln)) is None:
                    continue
                cid, nm = caller.symbol_id, qf or mf or bf or ""
                tag = "tokio_spawn_blocking" if "blocking" in nm else "tokio_spawn"
                tgts: list[tuple[str, int, str, bool]] = []
                if inn.startswith(("async", "move", "|")):
                    if cp <= seen_sp.get(sk := (cid, tag), 0):
                        continue
                    seen_sp[sk] = cp
                    if (ix := oe_idx.get(cid)) is None:
                        oe = g.out_edges.get(cid, ())
                        es = sorted((e.line, e.dst_id) for e in oe if e.edge_kind in _DK)
                        ix = oe_idx[cid] = ([x[0] for x in es], [x[1] for x in es])
                    for i in range(_bll(ix[0], _bl(ls, m.end() - 1)), _bl(ix[0], _bl(ls, cp))):
                        tgts.append((ix[1][i], ix[0][i], g.symbols[ix[1][i]].name, True))
                    for cm in _CALL_RE.finditer(src, m.end(), cp):
                        q, fn = cm.groups()
                        if fn not in _SKIP and (d := self.resolve(rel, f"{q}::{fn}" if q else fn)):
                            tgts.append((d, _bl(ls, cm.start()), fn, True))
                elif d := self.resolve(rel, inn):
                    tgts.append((d, ln, g.symbols[d].name, False))
                elif _IDENT_RE.match(inn):
                    c0 = self._span(ls, len(src), caller.line_start, caller.line_end)[0]
                    for off, rhs in lvals.get(inn, ())[-4:]:
                        if c0 <= off < m.start() and (d := self.resolve(rel, rhs)):
                            tgts.append((d, ln, g.symbols[d].name, True))
                seen: set[str] = set()
                for did, cl, lbl, ap in tgts:
                    if did != cid and did not in seen:
                        seen.add(did)
                        det, kw = f"{tag}:{lbl}", {"approximate": ap, "upgrade_direct": True}
                        self.edge(cid, did, "async_task", cl, det, 0.84 if ap else 0.9, **kw)

    def _tr(self, sid: str, impls: Any, mn: str, ln: int, pfx: str, cf: float = 0.88) -> None:
        for sn, im in impls[: self._cap]:
            if (mid := im.get(mn)) and mid not in self._via:
                self.edge(sid, mid, "polymorphic_impl", ln, f"{pfx}->{sn}", cf)

    def traits(self) -> None:
        g, seen_p, self._via = self.g, set[tuple[str, str]](), set[str]()
        timpls: dict[str, list[tuple[str, dict[str, str]]]] = defaultdict(list)
        tmid_impls: dict[str, set[str]] = defaultdict(set)
        ftraits: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
        for c in self.files:
            src, ls, n = c.src, c.lines, len(c.src)
            for s in (x for x in c.syms if x.kind == "struct"):
                lo, hi = self._span(ls, n, s.line_start, s.line_end)
                for fn, rt in _FLD_RE.findall(src[lo:hi]):
                    lt, is_t = self._unwrap(rt)
                    if is_t and lt not in _STD_TRAITS:
                        _uniq(ftraits[s.name][fn], [lt])
            for m in re.finditer(r"\bimpl\b", src):
                if (ob := src.find("{", m.end(), m.end() + 512)) < 0 or ";" in src[m.end() : ob]:
                    continue
                hdr = src[m.end() : ob]
                for _ in range(4):
                    hdr = _ANGLE_RE.sub("", hdr)
                if not (im_m := _IMPL_RE.match(hdr)) or (tn := im_m.group(1)) in _STD_TRAITS:
                    continue
                sn, lo_l, hi_l = im_m.group(2), _bl(ls, ob), _bl(ls, c.pairs.get(ob, n - 1))
                tc, sc = (next(iter(self._tids(c.rel, x)), None) for x in (tn, sn))
                sl = c.fns[_bll(c.fn_ls, lo_l) : _bl(c.fn_ls, hi_l)]
                im = {s.name: s.symbol_id for s in sl if not s.is_declaration}
                for mn, ms in g.methods_by_class.get(sc, {}).items() if not im and sc else ():
                    if lv := [x for x in ms if not g.symbols[x].is_declaration]:
                        im[mn] = lv[0]
                if not im:
                    continue
                if (k := (tn, sc or sn)) not in seen_p:
                    seen_p.add(k)
                    timpls[tn].append((sn, im))
                for mn, tmids in g.methods_by_class.get(tc, {}).items() if tc else ():
                    if mid := im.get(mn):
                        det, ln = f"rust_trait_impl:{tn}::{mn}->{sn}", g.symbols[mid].line_start
                        for tmid in tmids:
                            tmid_impls[tmid].add(mid)
                            self.edge(tmid, mid, "polymorphic_impl", ln, det)
        di_by_tid: dict[str, list[tuple[str, Sequence[str]]]] = defaultdict(list)
        for (tid, fn), fts in g._di_field_types.items() if timpls else ():
            di_by_tid[tid].append((fn, fts))
        for c in self.files if timpls else ():
            src, ls, n = c.src, c.lines, len(c.src)
            for s in (x for x in c.fns if not x.is_declaration):
                lo, hi = self._span(ls, n, s.line_start, s.line_end)
                if (bo := src.find("{", lo, min(hi, lo + 512))) < 0:
                    continue
                hdr, sid = src[lo:bo], s.symbol_id
                gb, rb = self._bounds(hdr), list(_LET_RE.findall(src[bo:hi]))
                if (po := hdr.find("(")) >= 0 and (pc := c.pairs.get(lo + po)) and pc <= bo:
                    for pt in (p for p in _split(src[lo + po + 1 : pc], angles=True) if ":" in p):
                        lc, rt = pt.split(":", 1)
                        em = _EXT_RE.match(lc := lc.strip())
                        pn = em.group(1) if em else lc.removeprefix("mut ").strip()
                        if pn != "self" and _IDENT_RE.match(pn):
                            rb.append((pn, rt))
                vtr: dict[str, list[str]] = defaultdict(list)
                for vn, rt in rb:
                    lt = self._unwrap(rt)[0]
                    _uniq(vtr[vn], [t for t in gb.get(lt, [lt]) if t in timpls])
                otr: dict[str, list[str]] = defaultdict(list)
                if sp := s.parent_name:
                    for fn, trs in ftraits.get(sp, {}).items():
                        _uniq(otr[fn], [t for t in trs if t in timpls])
                    for cid in g._resolve_type_ids(c.rel, sp, "rust"):
                        for fn, fts in di_by_tid.get(cid, ()):
                            _uniq(otr[fn], [t for t in fts if t in timpls])
                edges = getattr(g, "out_edges", {}).get(sid, ())
                self._via = {m for e in edges for m in tmid_impls.get(e.dst_id, ())}
                for mm in _METHOD_RE.finditer(src, bo, hi) if vtr or otr else ():
                    rv, mn = mm.groups()
                    if mn not in _SKIP:
                        ln = _bl(ls, mm.start())
                        for tr in otr.get(rv[5:], ()) if rv[:5] == "self." else vtr.get(rv, ()):
                            self._tr(sid, timpls[tr], mn, ln, f"rust_trait_dispatch:{tr}::{mn}")
                for um in _UFCS_RE.finditer(src, bo, hi) if src.find(" as ", bo, hi) >= 0 else ():
                    sn, tn, mn = _strip(um.group(1)), _strip(um.group(2)), um.group(3)
                    ln, det = _bl(ls, um.start()), f"rust_ufcs:{sn}::{mn}"
                    for csn, im in timpls.get(tn, ()):
                        if csn == sn and (mid := im.get(mn)):
                            self.edge(sid, mid, "polymorphic_impl", ln, det, 0.92)
                for cm in _CALL_RE.finditer(src, bo, hi):
                    q, mn = cm.groups()
                    if q and mn not in _SKIP and (tn := _strip(q)) in timpls:
                        pfx = f"rust_trait_ufcs:{tn}::{mn}"
                        self._tr(sid, timpls[tn], mn, _bl(ls, cm.start()), pfx, 0.86)


def apply_rust_bridges(
    graph: _RustBridgeGraph,
    *,
    file_lines: Mapping[str, Sequence[str]],
    syms_by_file: Mapping[str, Sequence[Any]],
) -> None:
    """Apply Rust web, Tower middleware, Tokio async, and trait-impl dispatch bridges."""
    files, rd = list[_Ctx](), getattr(graph, "_read_lines", None)
    for rel in dict.fromkeys([*file_lines, *syms_by_file, *graph.by_file]):
        if not rel.endswith(".rs"):
            continue
        if not (rl := file_lines.get(rel) or (rd(rel) if callable(rd) else None)):
            continue
        rs = syms_by_file.get(rel)
        ids = rs if (rs and isinstance(rs[0], str)) else ([] if rs else graph.by_file.get(rel, ()))
        syms = [graph.symbols[s] for s in ids if s in graph.symbols] if not rs or ids else list(rs)
        fns = sorted((s for s in syms if s.kind in _FN_K), key=lambda s: s.line_start)
        files.append(_Ctx(rel, syms, *_lex("\n".join(rl)), fns, [s.line_start for s in fns]))
    if files:
        for fn in ((b := _Bridges(graph, files)).web, b.tokio, b.traits):
            fn()
