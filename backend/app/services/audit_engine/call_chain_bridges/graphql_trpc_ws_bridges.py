"""GraphQL, tRPC, WebSocket/Socket.IO/STOMP, and Next.js App Router call-chain bridges."""

from __future__ import annotations

import bisect
import heapq
import posixpath
import re
from collections import defaultdict
from typing import TYPE_CHECKING, Any, Literal, NamedTuple

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from typing import Protocol

    _E = Literal["middleware", "event_topic", "async_task", "callback", "rpc_call"]

    class _ProtocolBridgeGraph(Protocol):
        @property
        def symbols(self) -> Mapping[str, Any]: ...
        @property
        def by_file(self) -> Mapping[str, Sequence[str]]: ...
        @property
        def by_name(self) -> Mapping[str, Sequence[str]]: ...
        @property
        def classes_by_name(self) -> Mapping[str, Sequence[str]]: ...
        @property
        def methods_by_class(self) -> Mapping[str, Mapping[str, Sequence[str]]]: ...
        @property
        def imports_by_file(self) -> Mapping[str, Sequence[tuple[Any, Any, Any, Any]]]: ...
        def _find_preferred_symbol(self, from_file: str, name: str) -> str | None: ...
        def add_bridge_edge(
            self, s: str, d: str, k: _E, ln: int, /, *, detail: str, upgrade_direct: bool
        ) -> bool: ...
        def add_bridge_guard(
            self, symbol_id: str, *, kind: str, file_path: str, line: int, detail: str = ...
        ) -> None: ...

    _G = _ProtocolBridgeGraph


_SdlMap = dict[tuple[str, str], list[tuple[str, int, tuple[str, ...]]]]
_JS_K = "js typescript javascript tsx jsx vue .ts .tsx .js .jsx .mjs .cjs".split()
_FAMS = {**dict.fromkeys(_JS_K, "js"), **dict.fromkeys(("python", "py", ".py"), "py")}
_FAMS |= dict.fromkeys("jvm java kotlin .java .kt .kts".split(), "jvm")
_GQL_AUTH = frozenset("auth requiresauth authenticated hasrole requiresrole authorize".split())
_WS_RECVS = frozenset("io socket ws wss wsServer socketServer nsp stompClient".split())
_WS_SKIP = frozenset("disconnect disconnecting close error ping pong drain end finish".split())
_NEST_REGS = frozenset("on once use router createTRPCRouter query mutation subscription".split())
_CALLABLE = frozenset(("function", "method", "route"))
_SKIP = frozenset(
    "if for while switch catch return throw new typeof await async function console log warn "
    "error Promise Array Object JSON Map Set require import get set on once emit use query "
    "mutation subscription input middleware router createTRPCRouter next send json".split()
)
_R = {
    k: re.compile(v)
    for k, v in {
        "qual": r"^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$",
        "id": r"[A-Za-z_$][\w$]*",
        "entry": r"""^(?:async[ \t]+)?(?:['"]([A-Za-z_$][\w$]*)['"]|([A-Za-z_$][\w$]*))[ \t]*(:|\(|$)""",
        "dot": r"\.[ \t\r\n]*([A-Za-z_]\w*)[ \t\r\n]*\(",
        "hof": r"([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)[ \t]*(\()?",
        "gql_root": r"\b(?:extend\s+)?type\s+(Query|Mutation|Subscription)\b[^{;\n]{0,160}\{",
        "sdl_fld": r"\b([A-Za-z_]\w*)\s*:[ \t]*[A-Za-z_][A-Za-z0-9_! \t]{0,63}((?:[ \t]*@[A-Za-z_]\w*)*)",
        "gql_res": r"\bresolvers\b(?:[ \t]*:[ \t]*[^=:\n{]{1,60}|[ \t]*)[=:][ \t]*\{",
        "straw": r"@strawberry\.(field|mutation|subscription)\b",
        "straw_p": r"\bpermission_classes\s*=\s*\[([^\]]{1,240})\]",
        "gr_cls": r"\bclass\s+([A-Za-z_]\w*)\s*\([^)\n]{0,160}\b(ObjectType|Mutation)\b",
        "jvm_gql": r"@(QueryMapping|MutationMapping|SubscriptionMapping|SchemaMapping)\b",
        "tname": r'\btypeName\s*=\s*"(Query|Mutation|Subscription)"',
        "trpc_d": r"\b(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$.]*)",
        "trpc_r": r"\b(?:createTRPCRouter|router)\s*\(",
        "ws_c": r"\b([A-Za-z_$][\w$]*)\.(on|once|use)\s*\(",
        "ws_a": r"^(?:async\s+)?(?:function(?:\s+[A-Za-z_$][\w$]*)?\s*\(\s*|\(\s*)?([A-Za-z_$][\w$]*)",
        "emit": r"\.emit\s*\(",
        "nsub": r"""@SubscribeMessage\s*\(\s*(['"`])([^'"`\n]{1,120})\1""",
        "ngrd": r"@(UseGuards|UsePipes)\s*\(([^)\n]{1,200})\)",
        "stmp": r"@(MessageMapping|SubscribeMapping)\b",
        "usrv": r"""^\s*['"]use server['"](?:\s*;\s*|\s*)$""",
        "nverb": r"\bexport\s+(?:(?:async\s+)?function|(const|let|var))\s+(GET|POST|PUT|DELETE|PATCH)\b",
        "nact": r"\b(?:(?:action|formAction)\s*=\s*\{|(?:useActionState|useFormState)\s*\()\s*([A-Za-z_$][\w$]*)",
        "call": r"\b([A-Za-z_$][\w$]*)[ \t]*\(",
    }.items()
}


def _edge(g: _G, s: str, d: str, k: _E, ln: int, det: str) -> None:
    if s != d:
        g.add_bridge_edge(s, d, k, max(1, ln), detail=det, upgrade_direct=k == "async_task")


def _grd(g: _G, sid: str, k: str, rel: str, ln: int, det: str) -> None:
    g.add_bridge_guard(sid, kind=k, file_path=rel, line=max(1, ln), detail=det)


def _lskip(t: str, i: int, lim: int) -> int:
    while i < lim and t[i] in " \t\r\n":
        i += 1
    return i


def _mw(s: str) -> str:
    a = s.strip().split("(", 1)[0].strip()
    return a if _R["qual"].match(a) else ""


def _scan(src: str, hc: bool = False) -> tuple[str, dict[int, int], dict[int, int], list[int]]:
    starts = [0, *(i + 1 for i, c in enumerate(src) if c == "\n")]
    n, out, pairs, quotes, i = len(src), [], {}, {}, 0
    stks: dict[str, list[int]] = {"(": [], "{": [], "[": []}
    cmap = {")": "(", "}": "{", "]": "["}
    while i < n:
        ch = src[i]
        if ch in "\"'`":
            st = 3 if hc and ch != "`" and src[i : i + 3] == ch * 3 else 1
            q0, dl, i = i, ch * st, i + st
            while i < n and src[i : i + st] != dl:
                i += 2 if src[i] == "\\" and i + 1 < n else 1
            i = min(n, i + st)
            quotes[q0] = pairs[q0] = i - 1
            out.append(src[q0:i])
        elif (hc and ch == "#") or (not hc and src[i : i + 2] in {"//", "/*"}):
            blk = not hc and src[i + 1] == "*"
            j = src.find("*/" if blk else "\n", i + 2 if blk else i)
            out.append(re.sub(r"[^\n]", " ", src[i : (i := n if j < 0 else j + (2 if blk else 0))]))
        else:
            if ch in stks:
                stks[ch].append(i)
            elif ch in cmap and stks[cmap[ch]]:
                pairs[stks[cmap[ch]].pop()] = i
            out.append(ch)
            i += 1
    return "".join(out), pairs, quotes, starts


def _res(g: _G, rel: str, expr: str, fam: str) -> str | None:
    if not (head := _mw(expr)) or (leaf := head.rsplit(".", 1)[-1]) in _SKIP:
        return None
    sm = g.symbols
    raw = [i for i in g.by_name.get(leaf, ()) if (s := sm.get(i)) and not s.is_declaration]
    cands = [i for i in raw if sm[i].kind in _CALLABLE and _FAMS.get(sm[i].family) == fam]
    if not cands:
        return None
    imp = {r for _, _, _, r in g.imports_by_file.get(rel, ()) if r}
    if hit := next((i for b in ({rel}, imp) for i in cands if sm[i].file_path in b), None):
        return hit
    return pref if (pref := g._find_preferred_symbol(rel, leaf)) in cands else cands[0]


def _mw_cls(g: _G, sid: str, rel: str, ln: int, name: str, fam: str, meth: str, det: str) -> None:
    dst = _res(g, rel, name, fam)
    if cids := g.classes_by_name.get(name):
        mids = g.methods_by_class.get(cids[0], {}).get(meth, ())
        dst = mids[0] if mids else (cids[0] if fam == "py" else dst)
    if dst:
        _edge(g, sid, dst, "middleware", ln, det)


class _Ctx(NamedTuple):
    rel: str
    syms: list[Any]
    clean: str
    clines: list[str]
    pairs: dict[int, int]
    quotes: dict[int, int]
    starts: list[int]
    sidx: tuple[list[int], list[str | None]]

    @classmethod
    def build(cls, rel: str, syms: list[Any], src: str, hc: bool) -> _Ctx:
        cl, ps, qs, st = _scan(src, hc=hc)
        opn: dict[int, list[tuple[int, int, str]]] = defaultdict(list)
        end_m: dict[int, list[str]] = defaultdict(list)
        cont = {"class", "interface", "struct", "module"}
        for s in (x for x in syms if x.line_start <= x.line_end):
            sid = str(s.symbol_id)
            opn[s.line_start].append((int(s.kind in cont), s.line_end - s.line_start, sid))
            end_m[s.line_end + 1].append(sid)
        hp, act = list[tuple[int, int, str]](), set[str]()
        ls, vals = list[int](), list[str | None]()
        for ln in sorted({*opn, *end_m}):
            act.difference_update(end_m.get(ln, ()))
            for item in opn.get(ln, ()):
                act.add(item[2])
                heapq.heappush(hp, item)
            while hp and hp[0][2] not in act:
                heapq.heappop(hp)
            ls.append(ln)
            vals.append(hp[0][2] if hp else None)
        return cls(rel, syms, cl, cl.splitlines(), ps, qs, st, (ls, vals))

    def fns(self) -> list[Any]:
        return [s for s in self.syms if not s.is_declaration and s.kind in {"function", "method"}]

    def encl(self, pos: int, is_ln: bool = False) -> tuple[str | None, int]:
        ln = pos if is_ln else bisect.bisect_right(self.starts, pos)
        idx = bisect.bisect_right(self.sidx[0], ln) - 1
        return (self.sidx[1][idx] if idx >= 0 else None), ln

    def spans(self, o: int, c: int) -> list[tuple[int, int]]:
        t, p, res, seg, i = self.clean, self.pairs, list[tuple[int, int]](), o + 1, o + 1
        while i < c:
            if t[i] in "([{\"'`":
                i = (end + 1) if ((end := p.get(i)) is not None and end < c) else c
            elif t[i] == ",":
                if _lskip(t, seg, i) < i:
                    res.append((seg, i))
                seg = i = i + 1
            else:
                i += 1
        return [*res, (seg, c)] if _lskip(t, seg, c) < c else res

    def dec(self, sym: Any) -> str:
        hdr, bal = list[str](), 0
        for line in reversed(self.clines[max(0, sym.line_start - 10) : max(0, sym.line_start - 1)]):
            if st := line.strip():
                nb = bal + st.count(")") - st.count("(")
                if bal == 0 and nb <= 0 and not st.startswith("@"):
                    break
                bal = max(0, nb)
                hdr.append(line)
        return "\n".join([*map(str, sym.decorators), *reversed(hdr), sym.signature])

    def entries(self, bo: int, bc: int) -> list[tuple[str, int, int, int, bool]]:
        out: list[tuple[str, int, int, int, bool]] = []
        for s0, s1 in self.spans(bo, bc):
            k0 = _lskip(self.clean, s0, s1)
            if m := _R["entry"].match(self.clean[k0 : min(s1, k0 + 96)]):
                k, sep = m.group(1) or m.group(2), m.group(3)
                v0, ln = (k0 + m.end() if sep == ":" else k0), bisect.bisect_right(self.starts, k0)
                out.append((k, v0, s1, ln, sep == "("))
        return out

    def chain(self, pos: int, lim: int) -> list[tuple[str, int, int, int]]:
        calls: list[tuple[str, int, int, int]] = []
        while (m := _R["dot"].match(self.clean, _lskip(self.clean, pos, lim), lim)) is not None:
            if (cp := self.pairs.get(m.end() - 1)) is None or cp >= lim:
                break
            calls.append((m.group(1), m.end(), cp, bisect.bisect_right(self.starts, m.start(1))))
            pos = cp + 1
        return calls

    def handlers(
        self, g: _G, s: int, e: int, encl: str | None, direct: str | None = None
    ) -> list[str]:
        t, p = self.clean, self.pairs
        if e - s <= 128 and _R["qual"].match(ht := t[s:e].strip()):
            return [r] if (r := _res(g, self.rel, ht, "js")) else []
        if direct:
            return [direct]
        ok_f = {self.rel} | {r for _, _, _, r in g.imports_by_file.get(self.rel, ()) if r}
        i, lim, out = _lskip(t, s, e), e, []
        po = t.find("(", i, min(lim, i + 40))
        has_p = po >= 0 and "=>" not in t[i:po] and "=" not in t[i:po]
        i = ((cp + 1) if (cp := p.get(po)) and cp < lim else lim) if has_p else i
        ar, bo = t.find("=>", i, min(lim, i + 64)), t.find("{", i, min(lim, i + 64))
        ok_a, ok_b = ar >= 0 and (bo < 0 or ar < bo), has_p and bo >= 0 and "=" not in t[i:bo]
        if not (ok_a or ok_b):
            return []
        i = _lskip(t, ar + 2, lim) if ok_a else bo
        if i < lim and t[i] == "{" and (bc := p.get(i)):
            i, lim = i + 1, min(bc, lim)
        while i < lim:
            if t[i] in "\"'`":
                i = (p.get(i) or lim) + 1
            elif t[i : i + 2] == "=>":
                j = _lskip(t, i + 2, lim)
                i = ((p.get(j) or lim) + 1) if j < lim and t[j] == "{" else i + 2
            elif (t[i].isalpha() or t[i] in "_$") and (cm := _R["hof"].match(t, i, lim)):
                if cm.group(2) and cm.group(1).rsplit(".", 1)[-1] in _NEST_REGS:
                    i = (p.get(cm.end() - 1) or lim) + 1
                else:
                    sid = _res(g, self.rel, cm.group(1), "js") if cm.group(2) else None
                    if sid and sid != encl and sid not in out and g.symbols[sid].file_path in ok_f:
                        out.append(sid)
                    i = cm.end()
            else:
                i += 1
        return out


def _parse_sdl(sdl: str, rel: str, bln: int, idx: _SdlMap, nidx: _SdlMap) -> None:
    clean, pairs, quotes, starts = _scan(sdl, hc=True)

    def _blk(s: str, ps: dict[int, int], chs: str, off: int = 0) -> str:
        res, i, n = [], 0, len(s)
        while i < n:
            end = min(n, ps.get(i + off, n + off - 1) - off + 1) if s[i] in chs else i + 1
            res.append(re.sub(r"[^\n]", " ", s[i:end]) if s[i] in chs else s[i])
            i = end
        return "".join(res)

    text, last_end = _blk(clean, quotes, "\"'`"), 0
    for m in _R["gql_root"].finditer(text):
        op, bo = m.group(1), m.end() - 1
        if m.start() < last_end or (bc := pairs.get(bo)) is None:
            continue
        last_end = bc + 1
        body = _blk(text[bo + 1 : bc], pairs, "(", bo + 1).replace("[", " ").replace("]", " ")
        for fm in _R["sdl_fld"].finditer(body):
            fn, fln = fm.group(1), bln + bisect.bisect_right(starts, bo + 1 + fm.start(1)) - 1
            ent = (rel, fln, tuple(d[1:] for d in fm.group(2).split() if d[0] == "@"))
            idx[(op, fn)].append(ent)
            nidx[(op, fn.replace("_", "").lower())].append(ent)


def _wire_graphql(
    g: _G, js_f: list[_Ctx], py_f: list[_Ctx], jvm_f: list[_Ctx], idx: _SdlMap, nidx: _SdlMap
) -> None:
    seen_g = set[tuple[str, str]]()

    def _op(h: str) -> str:
        return next((x for x in ("Subscription", "Mutation") if x.lower() in h.lower()), "Query")

    def _link(sid: str, op: str, f: str, encl: str | None = None, ln: int = 0) -> None:
        sym = g.symbols[sid]
        sym.is_entrypoint = True
        for sf, sl, dirs in idx.get((op, f)) or nidx.get((op, f.replace("_", "").lower())) or ():
            for d in (x for x in dirs if x.lower() in _GQL_AUTH):
                if (sid, det := f"graphql_directive:@{d}") not in seen_g:
                    seen_g.add((sid, det))
                    _grd(g, sid, "auth_check", sf, sl, det)
        if encl:
            _edge(g, encl, sid, "rpc_call", ln or sym.line_start, f"graphql:{op}.{f}")

    for c in js_f:
        t, p, seen = c.clean, c.pairs, set[int]()
        sbl = {(s.name, s.line_start): str(s.symbol_id) for s in c.syms if not s.is_declaration}
        for m in _R["gql_res"].finditer(t):
            ro, rc = m.end() - 1, p.get(m.end() - 1)
            if rc is None or ro in seen:
                continue
            seen.add(ro)
            encl = c.encl(m.start())[0]
            for op, v0, v1, _, _ in c.entries(ro, rc):
                bo = _lskip(t, v0, v1)
                if op in {"Query", "Mutation", "Subscription"} and bo < v1 and t[bo] == "{":
                    if (bc := p.get(bo)) is not None and bo not in seen:
                        seen.add(bo)
                        for f, a, b, ln, _ in c.entries(bo, bc):
                            d = sbl.get((f, ln)) or sbl.get((f, ln + 1))
                            for sid in c.handlers(g, a, b, encl, d):
                                _link(sid, op, f, encl, ln)
    for c in py_f:
        gr = dict(_R["gr_cls"].findall(c.clean)) if "graphene" in c.clean else {}
        for sym in c.fns():
            blob, par, sid = c.dec(sym), sym.parent_name or "", str(sym.symbol_id)
            if sm := _R["straw"].search(blob):
                _link(sid, _op(sm.group(1) + par), sym.name)
                for rp in pm.group(1).split(",") if (pm := _R["straw_p"].search(blob)) else ():
                    if pn := _mw(rp).rsplit(".", 1)[-1]:
                        det, ln = f"strawberry_permission:{pn}", sym.line_start
                        _grd(g, sid, "auth_check", c.rel, ln, det)
                        _mw_cls(g, sid, c.rel, ln, pn, "py", "has_permission", det)
            elif gr.get(par) == "ObjectType" and sym.name.startswith("resolve_"):
                _link(sid, _op(par), sym.name[8:])
    for jc, sym in ((c, s) for c in jvm_f for s in c.fns()):
        if gm := _R["jvm_gql"].search(blob := jc.dec(sym)):
            ann, aft = gm.group(1), blob[gm.end() :].lstrip()
            args = aft[1 : aft.find(")")] if aft.startswith("(") and ")" in aft else ""
            tm = _R["tname"].search(args)
            if ann != "SchemaMapping" or tm:
                op = tm.group(1) if ann == "SchemaMapping" and tm else ann[:-7]
                _link(str(sym.symbol_id), op, sym.name)


def _wire_trpc(g: _G, js_f: list[_Ctx]) -> None:
    pdefs: dict[str, tuple[str, list[tuple[str, str]]]] = {}
    for c in js_f:
        t = c.clean
        for m in _R["trpc_d"].finditer(t):
            lhs, rhs = m.groups()
            cp = _lskip(t, m.end(), len(t))
            k = rhs.rfind(".") if cp < len(t) and t[cp] == "(" else -1
            rhs, cp = (rhs[:k], m.start(2) + k) if k > 0 else (rhs, cp)
            ch = c.chain(cp, len(t))
            mws = [(c.rel, a) for mt, x, y, _ in ch if mt == "use" and (a := _mw(t[x:y]))]
            if rhs.endswith(".procedure") or (mws and "procedure" in (lhs + rhs).lower()):
                pdefs[lhs] = (rhs.rsplit(".", 1)[-1], mws[:16])
    for c in js_f:
        t, p, seen_b = c.clean, c.pairs, set[int]()
        sbl = {(s.name, s.line_start): str(s.symbol_id) for s in c.syms if not s.is_declaration}
        for rm in _R["trpc_r"].finditer(t):
            ep = p.get(rm.end() - 1)
            bo = _lskip(t, rm.end(), ep) if ep is not None else -1
            if ep is None or bo >= ep or t[bo] != "{" or (bc := p.get(bo)) is None:
                continue
            encl, stk = c.encl(rm.start())[0], [(bo, bc)]
            while stk:
                co, cc = stk.pop()
                if co in seen_b:
                    continue
                seen_b.add(co)
                for key, v0, v1, ln, is_m in c.entries(co, cc):
                    if is_m or (i := _lskip(t, v0, v1)) >= v1:
                        continue
                    if t[i] == "{" and (sc := p.get(i)) and sc < v1:
                        stk.append((i, sc))
                        continue
                    if not (bm := _R["hof"].match(t, i, v1)):
                        continue
                    rb, k = bm.group(1), bm.group(1).rfind(".") if bm.group(2) else -1
                    base, cpos = (rb[:k], bm.start(1) + k) if k > 0 else (rb, bm.end(1))
                    leaf = base.rsplit(".", 1)[-1]
                    ok = base.endswith(".procedure") or leaf in pdefs or "procedure" in leaf.lower()
                    if not ok:
                        continue
                    imws, has_in, pk, hs_t = list[tuple[str, str]](), False, "", None
                    for meth, a0, a1, mln in c.chain(cpos, v1):
                        if meth == "use" and len(imws) < 16 and (arg := _mw(t[a0:a1])):
                            imws.append((c.rel, arg))
                        elif meth == "input":
                            has_in = True
                        elif meth in {"query", "mutation", "subscription"}:
                            pk, hs_t = meth, (a0, a1, mln)
                    if hs_t is None:
                        continue
                    grps, vis, cur = list[list[tuple[str, str]]](), set[str](), leaf
                    while cur in pdefs and cur not in vis and len(vis) < 16:
                        vis.add(cur)
                        cur, pmw = pdefs[cur]
                        grps.append(pmw)
                    all_mw = list(dict.fromkeys([*(x for gr in reversed(grps) for x in gr), *imws]))
                    hln = hs_t[2]
                    for hid in c.handlers(g, hs_t[0], hs_t[1], encl, sbl.get((key, ln))):
                        g.symbols[hid].is_entrypoint = True
                        if encl:
                            _edge(g, encl, hid, "rpc_call", hln, f"trpc:{pk}:{key}")
                        if has_in:
                            _grd(g, hid, "sanitizer", c.rel, hln, f"trpc_input:{key}")
                        for mf, mx in all_mw:
                            if mw := _res(g, mf, mx, "js") or _res(g, c.rel, mx, "js"):
                                det = f"trpc_mw:{mx.rsplit('.', 1)[-1]}"
                                _edge(g, hid, mw, "middleware", hln, det)


def _wire_ws_stomp(g: _G, js_f: list[_Ctx], jvm_f: list[_Ctx]) -> None:
    ws_s: dict[str, dict[str, None]] = defaultdict(dict)
    ws_e: dict[tuple[str, str], int] = {}

    def _uq(s: str) -> str:
        s = s.strip()
        return s[1:-1].strip() if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'`" else ""

    for c in js_f:
        t, p, ws_v, mws, hs = c.clean, c.pairs, set(_WS_RECVS), list[str](), dict[str, int]()
        for m in _R["ws_c"].finditer(t):
            recv, meth = m.groups()
            if recv not in ws_v or (cp := p.get(m.end() - 1)) is None:
                continue
            args = c.spans(m.end() - 1, cp)
            if meth == "use":
                if args and len(mws) < 32 and (mw := _mw(t[args[0][0] : args[0][1]])):
                    mws.append(mw)
            elif len(args) >= 2 and (ev := _uq(t[args[0][0] : args[0][1]])) and ev not in _WS_SKIP:
                a1s, a1e = args[1]
                if ev == "connection":
                    pm = _R["ws_a"].match(t[a1s : min(a1e, a1s + 80)].strip())
                    if pm and pm.group(1) not in _SKIP:
                        ws_v.add(pm.group(1))
                    if a1e - a1s > 128 or not _R["qual"].match(t[a1s:a1e].strip()):
                        continue
                encl, ln = c.encl(m.start())
                for hid in c.handlers(g, a1s, a1e, encl):
                    g.symbols[hid].is_entrypoint = True
                    ws_s[ev][hid] = None
                    hs.setdefault(hid, ln)
                    if encl:
                        _edge(g, encl, hid, "event_topic", ln, f"ws_event:{ev}")
        mwids = [(m, i) for m in dict.fromkeys(mws) if (i := _res(g, c.rel, m, "js"))][:32]
        for hid, ln in hs.items():
            for mw, mwid in mwids:
                _edge(g, hid, mwid, "middleware", ln, f"socketio_mw:{mw.rsplit('.', 1)[-1]}")
        for em in _R["emit"].finditer(t):
            pfx = t[max(0, em.start() - 48) : em.start()]
            if not (set(_R["id"].findall(pfx)) & ws_v) or (cp := p.get(em.end() - 1)) is None:
                continue
            args, (cid, ln) = c.spans(em.end() - 1, cp), c.encl(em.start())
            if args and cid and (ev := _uq(t[args[0][0] : args[0][1]])):
                ws_e.setdefault((cid, ev), ln)
        cg = {s.name: _R["ngrd"].findall(c.dec(s)) for s in c.syms if s.kind == "class"}
        for sym in c.fns():
            if sm := _R["nsub"].search(mb := c.dec(sym)):
                sym.is_entrypoint, sid, ln = True, str(sym.symbol_id), sym.line_start
                ws_s[sm.group(2).strip()][sid] = None
                for gk, grp in [*cg.get(sym.parent_name or "", ()), *_R["ngrd"].findall(mb)]:
                    k = "auth_check" if gk == "UseGuards" else "sanitizer"
                    for gn in (x.rsplit(".", 1)[-1] for tok in grp.split(",") if (x := _mw(tok))):
                        det = f"nest_ws_{gk}:{gn}"
                        _grd(g, sid, k, c.rel, ln, det)
                        _mw_cls(g, sid, c.rel, ln, gn, "js", "canActivate", det)
    for sym in (s for c in jvm_f for s in c.fns() if _R["stmp"].search(c.dec(s))):
        sym.is_entrypoint = True
    for (cid, key), ln in ws_e.items():
        for dst in list(ws_s.get(key, ()))[:8]:
            _edge(g, cid, dst, "event_topic", ln, f"ws_emit:{key}")


def _wire_nextjs(g: _G, js_f: list[_Ctx]) -> None:
    acts: dict[str, dict[str, str]] = defaultdict(dict)
    inl: dict[str, dict[str, str]] = defaultdict(dict)
    for c in js_f:
        t, cl = c.clean, c.clines
        sby = {s.name: s for s in c.syms if not s.is_declaration and s.kind in _CALLABLE}
        p = c.rel.replace("\\", "/").strip("/").split("/")
        is_rt = len(p) >= 2 and "app" in p[:-1] and posixpath.splitext(p[-1])[0] == "route"
        for m in _R["nverb"].finditer(t) if is_rt else ():
            is_v, verb, ln = m.group(1), m.group(2), bisect.bisect_right(c.starts, m.start())
            if vs := sby.get(verb):
                vs.is_entrypoint = True
            if not is_v or (eq := t.find("=", m.end(), min(len(t), m.end() + 72))) < 0:
                continue
            pos, lim, mws = eq + 1, len(t), list[str]()
            while len(mws) < 8:
                hm = _R["hof"].match(t, pos := _lskip(t, pos, lim), lim)
                if not (hm and hm.group(2)) or hm.group(1) in {"async", "function"}:
                    break
                cp = c.pairs.get(hm.end() - 1)
                if not (cp and cp < lim and (sp := c.spans(hm.end() - 1, cp))):
                    break
                mws.append(hm.group(1))
                pos, lim = sp[0] if len(sp) > 1 and t[_lskip(t, *sp[-1])] == "{" else sp[-1]
            vsid = str(vs.symbol_id) if vs else None
            for hid in c.handlers(g, pos, lim, vsid) if mws else ():
                g.symbols[hid].is_entrypoint = True
                if vsid:
                    _edge(g, vsid, hid, "callback", ln, f"next_route:{verb}")
                for mw in mws:
                    if mwid := _res(g, c.rel, mw, "js"):
                        det = f"next_route_mw:{mw.rsplit('.', 1)[-1]}"
                        _edge(g, hid, mwid, "middleware", ln, det)
        f_srv = bool(_R["usrv"].match(next((ln for ln in cl[:20] if ln.strip()), "")))
        for sym in c.fns():
            decl = cl[sym.line_start - 1] if 0 < sym.line_start <= len(cl) else ""
            if not re.search(r"\basync\b", sym.signature + "\n" + decl):
                continue
            is_f = f_srv and sym.parent_name is None and bool(re.search(r"\bexport\b", decl))
            lo = max(0, sym.line_start)
            fst = next((b for b in cl[lo : max(lo, min(sym.line_end, lo + 3))] if b.strip()), "")
            if is_f or _R["usrv"].match(fst):
                sym.is_entrypoint, sid = True, str(sym.symbol_id)
                (acts if is_f else inl)[c.rel][sym.name] = sid
                if not is_f and sym.parent_name is None:
                    acts[c.rel][sym.name] = sid
    for c in js_f if (acts or inl) else ():
        lmap = dict(inl.get(c.rel, {}))
        for mod, imp, alias, res in g.imports_by_file.get(c.rel, ()):
            cm = str(mod or "").strip().lstrip("@~/").lstrip("./")
            tf = res or next((f for f in acts if cm and f.rsplit(".", 1)[0].endswith(cm)), None)
            if tf in acts and imp and str(imp) in acts[tf]:
                lmap[str(alias or imp)] = acts[tf][str(imp)]
        for ln, ltxt in enumerate(c.clines, 1) if lmap else ():
            if not (st := ltxt.lstrip()).startswith(("import ", "export ")):
                is_fn = st.startswith(("function ", "async function "))
                for pat in (_R["nact"],) if is_fn else (_R["nact"], _R["call"]):
                    for idn in pat.findall(ltxt):
                        if (asid := lmap.get(idn)) and (cid := c.encl(ln, True)[0]):
                            det = f"next_server_action:{g.symbols[asid].name}"
                            _edge(g, cid, asid, "async_task", ln, det)


def apply_graphql_trpc_ws_bridges(
    graph: _ProtocolBridgeGraph,
    *,
    file_lines: Mapping[str, Sequence[str]],
    syms_by_file: Mapping[str, Sequence[Any]],
) -> None:
    """Wire GraphQL SDL/resolvers, tRPC routers, WebSocket/Socket.IO/STOMP, and Next.js bridges."""
    if not (all_files := list(dict.fromkeys([*file_lines, *syms_by_file, *graph.by_file]))):
        return
    sdl: tuple[_SdlMap, _SdlMap] = (defaultdict(list), defaultdict(list))
    by_l: dict[str, list[_Ctx]] = {"js": [], "py": [], "jvm": []}
    rdr, smap = getattr(graph, "_read_lines", None), graph.symbols
    for rel in all_files:
        raw_l = file_lines[rel] if rel in file_lines else (rdr(rel) if callable(rdr) else ())
        if not raw_l:
            continue
        src, ext = "\n".join(raw_l), posixpath.splitext(rel)[1].lower()
        rs = syms_by_file.get(rel) or graph.by_file.get(rel, ())
        syms = [x for s in rs if (x := smap.get(s) if isinstance(s, str) else s)]
        if ext in {".graphql", ".gql", ".graphqls"}:
            _parse_sdl(src, rel, 1, *sdl)
            continue
        if not (fam := _FAMS.get(syms[0].language if syms else "") or _FAMS.get(ext)):
            continue
        ctx = _Ctx.build(rel, syms, src, fam == "py")
        by_l[fam].append(ctx)
        for q0, q1 in ctx.quotes.items() if fam == "js" else ():
            if ctx.clean[q0] == "`" and _R["gql_root"].search(inner := ctx.clean[q0 + 1 : q1]):
                _parse_sdl(inner, rel, bisect.bisect_right(ctx.starts, q0), *sdl)
    _wire_graphql(graph, by_l["js"], by_l["py"], by_l["jvm"], *sdl)
    _wire_trpc(graph, by_l["js"])
    _wire_ws_stomp(graph, by_l["js"], by_l["jvm"])
    _wire_nextjs(graph, by_l["js"])


__all__ = ["apply_graphql_trpc_ws_bridges"]
