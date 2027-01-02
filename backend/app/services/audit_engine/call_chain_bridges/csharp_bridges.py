"""C# / ASP.NET Core call-graph bridges (duck-typed, strictly acyclic)."""

from __future__ import annotations

import re
from bisect import bisect_right
from collections import defaultdict
from collections.abc import Mapping, MutableMapping, Sequence
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from typing import Protocol

    class _CSharpBridgeGraph(Protocol):
        @property
        def symbols(self) -> Mapping[str, Any]: ...
        @property
        def by_file(self) -> Mapping[str, Sequence[str]]: ...
        @property
        def classes_by_name(self) -> Mapping[str, Sequence[str]]: ...
        @property
        def methods_by_class(self) -> Mapping[str, Mapping[str, Sequence[str]]]: ...
        @property
        def class_impls(self) -> Mapping[str, list[str]]: ...
        @property
        def _di_field_types(self) -> MutableMapping[tuple[str, str], list[str]]: ...
        def _find_preferred_symbol(self, from_file: str, name: str) -> str | None: ...
        def _enclosing_symbol(self, file_path: str, line: int) -> Any: ...
        def _resolve_type_ids(self, fp: str, tn: str, lf: str, /) -> list[str]: ...


_rc = re.compile
_VarMap = Mapping[str, Sequence[str]]
_Route = tuple[str, int, str, list[tuple[str, str]], tuple[list[str], int, str], list[str]]
# Quantifier-free lexer for O(N) comment blanking.
_TOK_RE, _NL_RE = _rc(r'//|/\*|\*/|@\$"|@"|\\|\n|["\']'), _rc(r"\n")
_ARG_TOK_RE, _CTOR_RE = _rc(r'[\\"\'(),\[\]{}<>\n]'), _rc(r"\b(\w+)\s*=\s*(\w+)\s*(?:;|\?\?)")
_ROUTE_RE = _rc(r'(?:\[|,)\s*Route\w{0,9}\s*\(\s*"([^"\n]{0,200})"\s*\)')
_HTTP_P = r"(?:\[|,)\s*Http(Get|Post|Put|Delete|Patch|Head|Options)\w{0,9}(?:\(([^)\n]{0,200})\))?"
_CTRL_RE = _rc(r"(?:\[|,)\s*(?:Api)?Controller\b|:[^:\{\n]{0,200}\bController(?:Base)?\b")
_NON_ACT_RE, _ANON_RE = _rc(r"(?:\[|,)\s*NonAction\b"), _rc(r"(?:\[|,)\s*AllowAnonymous\b")
_AUTH_RE = _rc(r"(?:\[|,)\s*Authorize\w{0,9}\s*(?:\(([^)\[\n]{0,200})\))?")
_FLT_P = r"(?:\[|,)\s*(?:Service|Type)Filter\w{0,9}(?:\(\s*typeof\(\s*([\w.]{1,120})\s*\)\s*\)|<\s*([\w.]{1,120})\s*>)"
_HTTP_RE, _FLT_RE = _rc(_HTTP_P), _rc(_FLT_P)
_MAP_RE = _rc(r"\b(\w+)\.(Map(?:Get|Post|Put|Delete|Patch|Methods|Group))\s*\(")
_REQ_AUTH_RE = _rc(r"\.RequireAuthorization\s*(?:\(([^)\n]{0,200})\))?")
_EP_FLT_RE = _rc(r"\.AddEndpointFilter<\s*([\w.]{1,120})\s*>\s*\(")
_USE_MW_RE = _rc(r"\.UseMiddleware<\s*([\w.]{1,120})\s*>\s*\(")
_DI_REG_RE = _rc(r"\.(?:Try)?Add(?:Keyed)?(Scoped|Transient|Singleton|DbContext\w{0,7})([<(])")
_NEW_RE = _rc(r"\bnew\s+([A-Za-z_]\w*(?:\.\w+){0,4})(?:<[^<>\n]{0,120}>)?\s*[({]")
_MT_H_RE = _rc(r"\bI(Request|Notification)Handler<")
_MT_CALL_RE = _rc(r"\b(\w+)\.(Send|Publish)(?:<[^<>\n]{0,120}>)?\s*\(")
_DBSET_RE = _rc(r"\bI?DbSet<\s*([\w.]{1,120})\s*>\s+([A-Za-z_]\w*)\b")
_EF_RE = _rc(r"\b(\w+)\.(?:(Database)|(\w+)|Set<\s*([\w.]{1,120})\s*>\(\))\.(\w+)\s*\(")
_CALL_RE = _rc(r"\b(?:(\w+)\.)?([A-Za-z_]\w*)(?:<[^<>\n]{0,120}>)?\s*\(")
_FLD_P = r"^[ \t]*(?:private|protected|public|internal)\s+(?:readonly\s+|static\s+)*([\w.]{1,80}(?:<[^<>\n]{0,80}>)?)\??\s+(\w+)\s*(?:[;=]|\{\s*get\b)"
_LP = r"^[ \t]*(?:var|([\w.]{1,80}(?:<[^<>\n]{0,80}>)?)\??)\s+(\w+)\s*=(?:\s*new\s+([\w.]{1,80}))?"
_FIELD_RE, _LDECL_RE = _rc(_FLD_P, re.M), _rc(_LP, re.M)
_PCTOR_RE = _rc(r"\b(?:class|record|struct)\s+\w+(?:<[^<>\n]{0,80}>)?\(([^)\n]{1,300})\)")
_DBCTX_RE = _rc(r":[^:\{\n]{0,200}\b(?:Identity|App|Application)?DbContext\b")
_TMPL_RE, _ATTR_STRIP_RE = _rc(r'\bTemplate\s*=\s*"([^"\n]{0,200})"'), _rc(r"\[[^\[\]\n]{0,120}\]")

_MT_TYPES = frozenset("IMediator ISender Mediator IPublisher".split())
_MT_NAMES = frozenset("mediator _mediator sender _sender publisher _publisher".split())
_SC = "ToString Equals GetHashCode GetType Dispose DisposeAsync ConfigureAwait LogInformation LogWarning LogError LogDebug WriteLine Clear Contains Count Any ToList ToArray OrderBy Join Split Trim Format Ok BadRequest NotFound NoContent Created Unauthorized Forbid StatusCode Json Content Redirect"
_ST = "string int long short byte bool float double decimal object void var dynamic Guid DateTime TimeSpan CancellationToken Task ValueTask IActionResult ActionResult IResult HttpContext HttpRequest HttpResponse ILogger IConfiguration IOptions"
_EF_S = "FromSqlInterpolated ExecuteSqlInterpolated ExecuteSqlInterpolatedAsync ExecuteSql ExecuteSqlAsync"
_EF_Q = "Add AddAsync AddRange Update Remove Find FindAsync FirstOrDefault FirstOrDefaultAsync SingleOrDefault SingleOrDefaultAsync AnyAsync CountAsync ToListAsync Where Include AsNoTracking ExecuteDelete ExecuteDeleteAsync ExecuteUpdate ExecuteUpdateAsync"
_EF_D = "SaveChanges SaveChangesAsync Add AddAsync Update Remove Find FindAsync"
_MW_S = "InvokeAsync Invoke OnActionExecutionAsync OnActionExecuting OnAuthorizationAsync OnAuthorization HandleRequirementAsync HandleAsync"
_SKIP_CALLS, _SKIP_TYPES = frozenset(_SC.split()), frozenset(_ST.split())
_EF_RAW = frozenset(("FromSqlRaw", "ExecuteSqlRaw", "ExecuteSqlRawAsync"))
_EF_SAFE, _EF_DIRECT = frozenset(_EF_S.split()), frozenset(_EF_D.split())
_EF_OPS, _MW_METHS = _EF_RAW | _EF_SAFE | frozenset(_EF_Q.split()), _MW_S.split()
_VERBS = {f"Map{v}": v.upper() for v in "Get Post Put Delete Patch".split()}
_VERBS["MapMethods"] = "METHODS"


def _push(xs: list[str], v: str, lim: int = 0) -> bool:
    if v in xs or (lim and len(xs) >= lim):
        return False
    xs.append(v)
    return True


def _strip_comments(source: str) -> str:
    """Blank comments preserving offsets and newlines in O(N)."""
    n, out, seg, c0, skip, st = len(source), list[str](), 0, 0, 0, 0
    for m in _TOK_RE.finditer(source):
        if (pos := m.start()) < skip:
            continue
        tok = m.group(0)
        if st == 0 and tok in ("//", "/*"):
            out.append(source[seg:pos])
            c0, st = pos, 1 if tok == "//" else 2
        elif st == 0 and tok in ('@"', '@$"', '"', "'"):
            st = 4 if len(tok) > 1 else (3 if tok == '"' else 5)
        elif st == 1 and tok == "\n":
            out.append(" " * (pos - c0))
            seg, st = pos, 0
        elif st == 2 and tok == "*/":
            out.append("\n".join(" " * len(p) for p in source[c0 : m.end()].split("\n")))
            seg, st = m.end(), 0
        elif st in (3, 5) and (tok == "\\" or tok in ("\n", '"' if st == 3 else "'")):
            skip, st = (pos + 2, st) if tok == "\\" else (skip, 0)
        elif st == 4 and tok == '"':
            skip, st = (pos + 2, 4) if pos + 1 < n and source[pos + 1] == '"' else (skip, 0)
    tail = source[c0:] if st in (1, 2) else source[seg:]
    out.append("\n".join(" " * len(p) for p in tail.split("\n")) if st in (1, 2) else tail)
    return "".join(out)


def _scan_args(text: str, i0: int, och: str, cch: str, cap: int = 256) -> tuple[list[str], int]:
    lim = min(len(text), i0 + cap)
    if i0 < 0 or i0 >= lim or text[i0] != och or text.find(cch, i0 + 1, lim) < 0:
        return [], -1
    parts, s0, depth, ang, q, skip = list[str](), i0 + 1, 1, 0, "", 0
    op, cl = ("([{<", ")]}>") if och == "<" else ("([{", ")]}")
    for m in _ARG_TOK_RE.finditer(text, i0 + 1, lim):
        if (i := m.start()) < skip:
            continue
        ch = m.group(0)
        if q:
            skip, q = (i + 2, q) if ch == "\\" else (skip, "" if ch == q else q)
        elif ch in ('"', "'"):
            q = ch
        elif ch == cch and depth == 1:
            return ([*parts, t] if (t := text[s0:i].strip()) else parts), i
        elif ch == "," and depth == 1 and ang == 0:
            if t := text[s0:i].strip():
                parts.append(t)
            s0 = i + 1
        elif och == "<" and ch == "\n":
            break
        else:
            depth += 1 if ch in op else (-1 if ch in cl and depth > 1 else 0)
            if och != "<":
                ang += 1 if ch == "<" else (-1 if ch == ">" and ang and text[i - 1] != "=" else 0)
    return ([*parts, t] if (t := text[s0:lim].strip()) else parts), -1


def _strip_type(raw: str) -> str:
    s = raw.strip().removeprefix("global::")
    s = (s[:a] if (a := s.find("<")) >= 0 else s).rstrip("?[] ").strip().rsplit(".", 1)[-1]
    return s if re.fullmatch(r"[A-Za-z_]\w*", s) else ""


def _parse_params(text: str, from_sig: bool = False) -> list[tuple[str, str]]:
    if from_sig:
        po, pc = text.find("("), text.rfind(")")
        text = text[po + 1 : pc] if 0 <= po < pc else ""
    clean, out = _ATTR_STRIP_RE.sub("", text), list[tuple[str, str]]()
    mods = {"this", "ref", "out", "in", "params", "scoped"}
    for p in _scan_args(f"({clean})", 0, "(", ")", len(clean) + 2)[0]:
        ts = [t for t in p.split("=", 1)[0].split() if t not in mods]
        if len(ts) >= 2 and re.fullmatch(r"[A-Za-z_]\w*", pn := ts[-1].rstrip(")")):
            out.append((pn, ts[-2]))
    return out


def _quoted_route(arg: str, named_ok: bool = False) -> str:
    if (s := arg.lstrip()).startswith(('"', '@"')):
        return s[i + 1 : j] if (j := s.find('"', (i := s.find('"')) + 1)) > i else ""
    return m.group(1) if named_ok and (m := _TMPL_RE.search(s)) else ""


def _join_route(pre: str, suf: str, abs_ov: bool = True) -> str:
    if abs_ov and (s := suf.strip()).startswith(("~/", "/")):
        return "/" + s.lstrip("~/")
    p, sc = pre.strip().strip("/"), suf.strip().lstrip("~/").strip("/")
    return f"/{p}/{sc}" if p and sc else f"/{p or sc}"


def _attr_blob(sym: Any, lines: Sequence[str]) -> tuple[str, int]:
    above, below, ln0 = list[str](), list[str](), int(sym.line_start)
    fln = ln0
    for i in range(min(ln0 - 2, len(lines) - 1), max(-1, ln0 - 16), -1):
        if (st := lines[i].strip()).startswith("[") and len(above) < 8:
            above.append(lines[i][:2048])
            fln = i + 1
        elif st:
            break
    for ln in lines[max(0, ln0 - 1) : max(0, min(int(sym.line_end), fln + 10))]:
        below.append(ln[:2048])
        if (st := ln.strip()) and not st.startswith("["):
            break
    decs = " ".join(str(d) for d in getattr(sym, "decorators", ()))
    return "\n".join(filter(None, (decs, *reversed(above), *below, sym.signature))), fln


class _Ctx:
    def __init__(self, graph: _CSharpBridgeGraph) -> None:
        self.g = graph
        self.lim = max(1, int(getattr(graph, "_max_impls_per_interface", 8) or 8))
        self.di: dict[str, list[str]] = defaultdict(list)
        self.dbctx: set[str] = set()
        self.dbsets: dict[str, dict[str, str]] = defaultdict(dict)
        self.mt: dict[tuple[bool, str], list[str]] = defaultdict(list)
        self.fields: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
        self.gmw: dict[tuple[str, str], int] = {}
        self.eps: dict[str, None] = {}
        self.meta_seen: dict[str, set[tuple[tuple[str, Any], ...]]] = defaultdict(set)
        self.guard_seen: set[tuple[str, str, int, str]] = set()

    def _gmap(self, attr: str) -> MutableMapping[str, Any] | None:
        if isinstance(cur := getattr(self.g, attr, None), MutableMapping):
            return cur
        gd = getattr(self.g, "__dict__", None)
        return gd.setdefault(attr, {}) if isinstance(gd, dict) else None

    def impl_meths(self, cid: str, mn: str) -> list[str]:
        ms = self.g.methods_by_class.get(cid, {}).get(mn, ())
        return [m for m in ms if not self.g.symbols[m].is_declaration]

    def edge(
        self, s: str, d: str, k: str, ln: int, dt: str, c: float = 0.88, u: bool = False
    ) -> bool:
        if s == d or s not in self.g.symbols or d not in self.g.symbols:
            return False
        mw, ln, kw = k == "middleware", max(1, ln), {"confidence": c, "detail": dt}
        if callable(fn := getattr(self.g, "add_bridge_edge", None)):
            return bool(fn(s, d, k, ln, upgrade_direct=u, record_middleware=mw, **kw))
        ok = False
        if callable(up := getattr(self.g, "_upgrade_or_add_edge", None)):
            ok = bool(up(s, d, k, ln, **kw))
        elif callable(raw := getattr(self.g, "_add_edge", None)):
            ok = bool(raw(SimpleNamespace(src_id=s, dst_id=d, edge_kind=k, line=ln, **kw)))
        if ok and mw and (rm := self._gmap("_route_middleware")) is not None:
            _push(rm.setdefault(s, []), d)
        return ok

    def guard(self, sid: str, kind: str, rel: str, ln: int, det: str) -> None:
        if (sym := self.g.symbols.get(sid)) is None:
            return
        lno, d = max(1, int(ln or sym.line_start)), det[:160]
        if (gk := (sid, kind, lno, d)) in self.guard_seen:
            return
        self.guard_seen.add(gk)
        if callable(fn := getattr(self.g, "add_bridge_guard", None)):
            fn(sid, kind=kind, file_path=rel, line=lno, symbol=sym.qualified_name, detail=det)
        elif (gm := self._gmap("_bridge_guards")) is not None:
            r = {"file_path": rel or sym.file_path, "line": lno, "symbol": sym.qualified_name}
            gm.setdefault(sid, []).append(r | {"kind": kind, "detail": d})

    def meta(self, bkt: str, item: dict[str, Any]) -> None:
        m = self._gmap("_bridge_metadata")
        if m is not None and (key := tuple(item.items())) not in (seen := self.meta_seen[bkt]):
            seen.add(key)
            m.setdefault(bkt, []).append(item)

    def rtypes(self, rel: str, tn: str) -> list[str]:
        if not (c := _strip_type(tn)) or c in _SKIP_TYPES:
            return []
        if res := self.g._resolve_type_ids(rel, c, "csharp"):
            return list(res)
        cs = self.g.classes_by_name.get(c, ())
        return [x for x in cs if self.g.symbols[x].language == "csharp"][:4]

    def rec_field(self, cid: str, fn: str, tn: str) -> None:
        if (c := _strip_type(tn)) and c not in _SKIP_TYPES:
            _push(self.fields[cid][fn], c)
            if c in self.g.classes_by_name:
                _push(self.g._di_field_types.setdefault((cid, fn), []), c)

    def resolve_mw(self, rel: str, tn: str) -> str | None:
        for cid in self.rtypes(rel, tn):
            return next((m for mn in _MW_METHS for m in self.impl_meths(cid, mn)), cid)
        return None

    def resolve_meths(self, rel: str, rts: Sequence[str], fn: str) -> list[tuple[str, str, float]]:
        out: list[tuple[str, str, float]] = []
        for rt in rts:
            if not (tn := _strip_type(rt)) or tn in _SKIP_TYPES:
                continue
            bound = self.di.get(tn)
            cf0 = 0.92 if bound else 0.88
            for t in bound[: self.lim] if bound else [tn]:
                for cid in self.rtypes(rel, t):
                    cands = [(cid, m, cf0) for m in self.impl_meths(cid, fn)]
                    subs = () if (cands or bound) else self.g.class_impls.get(cid, ())[: self.lim]
                    for sub in subs:
                        cands.extend((sub, m, 0.82) for m in self.impl_meths(sub, fn))
                    out.extend(cands[: self.lim])
        return out

    def resolve_call(self, rel: str, expr: str, sv: _VarMap) -> str | None:
        head = expr.strip().split("(", 1)[0].strip()
        if not head or "=>" in expr or not re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", head):
            return None
        if (leaf := head.rsplit(".", 1)[-1]) in _SKIP_CALLS:
            return None
        if "." in head:
            r = head.rsplit(".", 2)[-2]
            if hits := self.resolve_meths(rel, list(sv.get(r, ())) or [r], leaf):
                return hits[0][1]
        cand = self.g._find_preferred_symbol(rel, leaf)
        return cand if cand and self.g.symbols[cand].language == "csharp" else None

    def rec_route(self, tid: str, spec: _Route) -> None:
        rel, ln, ctrl, vps, (auths, aln, anon), flts = spec
        (sym := self.g.symbols[tid]).is_entrypoint = True
        self.eps[tid] = None
        ast = "allow_anonymous" if anon else ("authorized" if auths else "none")
        for gk, gd in [("allow_anonymous", anon)] if anon else [("auth_check", a) for a in auths]:
            self.guard(tid, gk, rel, aln, gd)
        tag = "aspnet_filter" if ctrl else "endpoint_filter"
        for flt in dict.fromkeys(flts):
            if fid := self.resolve_mw(rel, flt):
                self.edge(tid, fid, "middleware", aln, f"{tag}:{flt}", 0.9)
        b = {"file_path": rel, "line": ln, "symbol_id": tid, "symbol": sym.qualified_name}
        for v, p in vps:
            row = b | {"controller": ctrl, "method": v, "path": p, "auth": ast}
            self.meta("aspnet_routes", row)


def _extract_di_and_mw(ctx: _Ctx, rel: str, cleaned: str, nls: Sequence[int]) -> None:
    for m in _USE_MW_RE.finditer(cleaned):
        if mw_t := _strip_type(m.group(1)):
            ctx.gmw.setdefault((mw_t, rel), bisect_right(nls, m.start()) + 1)
    for m in _DI_REG_RE.finditer(cleaned):
        life, delim, ln = m.group(1), m.group(2), bisect_right(nls, m.start()) + 1
        raw_t, ca = _scan_args(cleaned, m.end() - 1, delim, ">" if delim == "<" else ")")
        if delim == "<":
            targs = [t for a in raw_t if (t := _strip_type(a))]
            if life.startswith("DbContext"):
                ctx.dbctx.update(targs)
            if len(targs) == 1 and ca > 0 and (pi := cleaned.find("(", ca + 1, ca + 6)) >= 0:
                _, cp = _scan_args(cleaned, pi, "(", ")", 512)
                seg = cleaned[pi + 1 : cp if cp > pi else min(len(cleaned), pi + 256)]
                if (nm := _NEW_RE.search(seg)) and (c := _strip_type(nm.group(1))) != targs[0]:
                    targs.append(c)
        else:
            targs = [_strip_type(a[7:].rstrip(") ")) for a in raw_t[:2] if a.startswith("typeof(")]
        if len(targs) < 2 or not (iface := targs[0]) or not (impl := targs[1]) or iface == impl:
            continue
        _push(ctx.di[iface], impl)
        r = {"interface": iface, "implementation": impl, "lifetime": life, "file_path": rel}
        ctx.meta("aspnet_di_bindings", r | {"line": ln})
        det = f"aspnet_di:{life}:{iface}->{impl}"
        for iid in ctx.rtypes(rel, iface)[: ctx.lim]:
            for imp_id in ctx.rtypes(rel, impl)[: ctx.lim]:
                if iid != imp_id and isinstance(ctx.g.class_impls, MutableMapping):
                    _push(ctx.g.class_impls.setdefault(iid, []), imp_id, ctx.lim)
                for mn, imids in ctx.g.methods_by_class.get(iid, {}).items():
                    for smid in () if mn in _SKIP_CALLS else ctx.impl_meths(imp_id, mn)[: ctx.lim]:
                        for imid in imids[: ctx.lim]:
                            ctx.edge(imid, smid, "di_binding", ln, det, 0.92)


def _wire_body(ctx: _Ctx, caller: str, rel: str, chunk: str, bln: int, sv: _VarMap) -> list[str]:
    linked, lv = list[str](), {k: list(v) for k, v in sv.items()}
    offs = [m.start() for m in _NL_RE.finditer(chunk)]
    for t1, vn, t2 in _LDECL_RE.findall(chunk):
        if ts := [c for t in (t1, t2) if (c := _strip_type(t))]:
            lv[vn] = list(dict.fromkeys(ts))

    def _db(rts: Sequence[str]) -> str:
        exp = [b for rt in rts for b in (*ctx.di.get(_strip_type(rt), ()), rt)]
        return next((t for t in exp if t in ctx.dbctx), "")

    def _ef(ln: int, db: str, ent: str, op: str, r: bool = False, p: bool = False) -> None:
        a = {"file_path": rel, "line": ln, "symbol_id": caller or None, "dbcontext": db}
        b = {"entity": ent, "operation": op, "raw_sql": r, "parameterized": p}
        ctx.meta("ef_core_dispatch", a | b)

    for m in _MT_CALL_RE.finditer(chunk) if ctx.mt else ():
        recv, is_s = m.group(1), m.group(2) == "Send"
        rts = [_strip_type(t) for t in lv.get(recv, [])]
        if not (any(t in _MT_TYPES for t in rts) or (not rts and recv.lower() in _MT_NAMES)):
            continue
        if not (args := _scan_args(chunk, m.end() - 1, "(", ")")[0]):
            continue
        ln, nm = bln + bisect_right(offs, m.start()), _NEW_RE.search(a0 := args[0].strip())
        reqs = [_strip_type(nm.group(1))] if nm else (lv.get(a0, []) if a0.isidentifier() else [])
        ek, tag = ("di_binding", "mediatr_send") if is_s else ("event_topic", "mediatr_publish")
        for rt in reqs:
            for hid in ctx.mt.get((is_s, rt), ())[: ctx.lim]:
                hs = ctx.g.symbols[hid]
                det = f"{tag}:{rt}->{hs.parent_name or hs.name}.Handle"
                if not caller or ctx.edge(caller, hid, ek, ln, det, 0.92 if is_s else 0.88):
                    _push(linked, hid)

    ef_lines: set[int] = set()
    for m in _EF_RE.finditer(chunk) if (ctx.dbctx and lv) else ():
        recv, is_db, prop, set_ent, op = m.groups()
        if not (db_t := _db(lv.get(recv, []))) or (not is_db and op not in _EF_OPS):
            continue
        ef_lines.add(ln := bln + bisect_right(offs, m.start()))
        ent = _strip_type(set_ent or "") or ctx.dbsets.get(db_t, {}).get(prop or "", prop or "")
        is_raw, is_par = op in _EF_RAW, op in _EF_SAFE
        if is_raw and len(args := _scan_args(chunk, m.end() - 1, "(", ")")[0]) >= 2:
            a0 = args[0].strip().removeprefix("@")
            if a0.startswith('"') and a0.endswith('"') and '"' not in a0[1:-1].replace('\\"', ""):
                is_raw, is_par = False, True
        if is_par and caller:
            ctx.guard(caller, "sanitizer", rel, ln, f"ef_parameterized:{op}")
        _ef(ln, db_t, ent, op, is_raw, is_par)
        det = f"ef_dbcontext:{db_t}.{ent or 'Database'}.{op}"
        for dcid in ctx.rtypes(rel, db_t)[: ctx.lim]:
            if caller and ctx.edge(caller, dcid, "di_binding", ln, det):
                _push(linked, dcid)

    for m in _CALL_RE.finditer(chunk) if lv else ():
        recv, callee = m.group(1), m.group(2)
        if not recv or callee in _SKIP_CALLS or callee in {"Send", "Publish"}:
            continue
        if not (rts := lv.get(recv, [])) or (ln := bln + bisect_right(offs, m.start())) in ef_lines:
            continue
        hits = 0
        for oid, mid, cf in ctx.resolve_meths(rel, rts, callee):
            det = f"cs_di:{recv}->{ctx.g.symbols[oid].name}.{callee}"
            if not caller or ctx.edge(caller, mid, "di_binding", ln, det, cf, True):
                hits += 1
                _push(linked, mid)
        if callee in _EF_DIRECT and (db_t := _db(rts)):
            _ef(ln, db_t, "", callee)
            for dcid in () if (hits or not caller) else ctx.rtypes(rel, db_t)[: ctx.lim]:
                ctx.edge(caller, dcid, "di_binding", ln, f"ef_dbcontext:{db_t}.{callee}", 0.86)
    return linked


def _apply_controllers(ctx: _Ctx, rel: str, syms: Sequence[Any], lines: Sequence[str]) -> None:
    for cn in syms:
        if cn.kind != "class":
            continue
        cb, cln = _attr_blob(cn, lines)
        c_rm = _ROUTE_RE.search(cb)
        stem = cn.name[:-10] if cn.name.endswith("Controller") else cn.name
        c_pre = re.sub(r"\[controller\]", stem.lower(), c_rm.group(1) if c_rm else "", flags=re.I)
        is_ctrl = bool(_CTRL_RE.search(cb) or c_rm or cn.name.endswith("Controller"))
        c_auth, c_anon = _AUTH_RE.search(cb), bool(_ANON_RE.search(cb))
        c_flts = [f for a, b in _FLT_RE.findall(cb) if (f := _strip_type(a or b))]
        mids = [m for ml in ctx.g.methods_by_class.get(cn.symbol_id, {}).values() for m in ml]
        for mid in mids:
            ms = ctx.g.symbols[mid]
            if ms.is_declaration or ms.name == cn.name:
                continue
            mb, mln = _attr_blob(ms, lines)
            if _NON_ACT_RE.search(mb):
                continue
            hms, m_rm = list(_HTTP_RE.finditer(mb)), _ROUTE_RE.search(mb)
            if (not hms and not m_rm) or (not is_ctrl and not hms):
                continue
            cn.is_entrypoint = True
            ma, man = _AUTH_RE.search(mb), bool(_ANON_RE.search(mb))
            ea, ef = (m0 := man or (c_anon and ma is None)), None if m0 else (ma or c_auth)
            ovr = " (overrides class [Authorize])" if c_auth else ""
            anon = f"[AllowAnonymous]{ovr}" if ea else ""
            sa = (ef.group(1) or "").strip() if ef else ""
            auths = [f"[Authorize({sa})]" if sa else "[Authorize]"] if ef else []
            mt, act = m_rm.group(1) if m_rm else "", ms.name.lower()
            vps: list[tuple[str, str]] = []
            for h in hms:
                rp = _join_route(c_pre, _quoted_route(h.group(2) or "", True) or mt)
                vps.append((h.group(1).upper(), re.sub(r"\[action\]", act, rp, flags=re.I)))
            if not vps:
                vps = [("ANY", re.sub(r"\[action\]", act, _join_route(c_pre, mt), flags=re.I))]
            flts = [*c_flts, *(f for a, b in _FLT_RE.findall(mb) if (f := _strip_type(a or b)))]
            auth_t = (auths, mln if (ea or ma) else cln, anon)
            ctx.rec_route(mid, (rel, ms.line_start, cn.name, vps, auth_t, flts))


def _apply_minimal_api(ctx: _Ctx, rel: str, cleaned: str, nls: Sequence[int]) -> None:
    groups: dict[str, tuple[str, bool, list[str], list[str]]] = {}
    for m in _MAP_RE.finditer(cleaned):
        recv, meth, op = m.group(1), m.group(2), m.end() - 1
        if meth != "MapGroup" and cleaned.find(",", op + 1, min(len(cleaned), op + 512)) < 0:
            continue
        args, cp = _scan_args(cleaned, op, "(", ")", 512)
        if cp < 0 or not args:
            continue
        ln, seg = bisect_right(nls, m.start()) + 1, _quoted_route(args[0])
        semi = cleaned.find(";", cp, min(len(cleaned), cp + 512))
        tail = cleaned[cp + 1 : semi if semi >= 0 else min(len(cleaned), cp + 256)]
        ca = [f"RequireAuthorization({s.strip()})" for s in _REQ_AUTH_RE.findall(tail)]
        can = ".AllowAnonymous(" in tail
        cf = [f for raw in _EP_FLT_RE.findall(tail) if (f := _strip_type(raw))]
        p0, an0, a0, f0 = groups.get(recv, ("", False, [], []))
        gp = p0 if len(p0) > 512 else _join_route(p0, seg, False)
        if meth == "MapGroup":
            nl = cleaned.rfind("\n", ls := max(0, m.start() - 120), m.start())
            pre = cleaned[nl + 1 if nl >= 0 else ls : m.start()].rstrip()
            if pre.endswith("=") and (toks := pre[:-1].split()) and toks[-1].isidentifier():
                gan = True if can else (False if ca else an0)
                ga = [] if can else (list(dict.fromkeys([*a0, *ca]))[:16] if ca else a0)
                gf = list(dict.fromkeys([*f0, *cf]))[:16] if cf else f0
                groups[toks[-1]] = (gp, gan, ga, gf)
            continue
        if len(args) <= (hi := 2 if meth == "MapMethods" else 1):
            continue
        h_arg, verb = args[hi].strip(), _VERBS.get(meth, "ANY")
        eid = encl.symbol_id if (encl := ctx.g._enclosing_symbol(rel, ln)) else ""
        det, targets = f"minimal_api:{verb} {gp}", list[str]()
        if "=>" in h_arg:
            pp, body = h_arg.split("=>", 1)
            lvars = {pn: [ct] for pn, pt in _parse_params(pp, True) if (ct := _strip_type(pt))}
            targets.extend(_wire_body(ctx, eid, rel, body, ln, lvars))
            for cm in () if targets else _CALL_RE.finditer(body):
                ex = f"{cm.group(1)}.{cm.group(2)}" if cm.group(1) else cm.group(2)
                if (tid := ctx.resolve_call(rel, ex, lvars)) and _push(targets, tid) and eid:
                    ctx.edge(eid, tid, "direct", ln, det)
            if not targets and eid:
                targets.append(eid)
        elif hid := ctx.resolve_call(rel, h_arg, {}):
            targets.append(hid)
            if eid:
                ctx.edge(eid, hid, "direct", ln, det, 0.92)
        ea, ovr = can or (an0 and not ca), " (overrides group RequireAuthorization)" if a0 else ""
        auth_t = ([] if ea else [*a0, *ca], ln, f"AllowAnonymous(){ovr}" if ea else "")
        for tid in dict.fromkeys(targets):
            ctx.rec_route(tid, (rel, ln, "", [(verb, gp)], auth_t, [*f0, *cf] if cf else f0))


def apply_csharp_bridges(
    graph: _CSharpBridgeGraph,
    *,
    file_lines: Mapping[str, Sequence[str]],
    syms_by_file: Mapping[str, Sequence[object]],
) -> None:
    """Apply ASP.NET Core, DI, MediatR, Minimal API, and EF Core call-graph bridges."""
    ctx, smap = _Ctx(graph), defaultdict[str, list[str]](list)
    cs_files: list[tuple[str, list[Any], str, list[str], list[int]]] = []
    for rel in dict.fromkeys((*file_lines, *syms_by_file, *graph.by_file)):
        raw, syms = syms_by_file.get(rel) or graph.by_file.get(rel, ()), list[Any]()
        for it in raw:
            if (s := graph.symbols.get(it) if isinstance(it, str) else it) is not None:
                syms.append(s)
        if not rel.endswith(".cs") and not any(s.language == "csharp" for s in syms):
            continue
        rd = getattr(graph, "_read_lines", None)
        if lines := file_lines.get(rel) or (rd(rel) if callable(rd) else ()):
            cl = _strip_comments("\n".join(lines))
            nls = [m.start() for m in _NL_RE.finditer(cl)]
            cs_files.append((rel, syms, cl, cl.splitlines(), nls))
    if not cs_files:
        return

    for rel, syms, cleaned, clines, nls in cs_files:
        _extract_di_and_mw(ctx, rel, cleaned, nls)
        for cn in syms:
            if cn.kind not in {"class", "struct", "interface"}:
                continue
            cid, s0 = cn.symbol_id, max(0, cn.line_start - 1)
            hdr = " ".join(clines[s0 : max(0, cn.line_start + 3)]) + " " + cn.signature
            btxt = "\n".join(clines[s0 : max(0, cn.line_end)])
            if (ci := hdr.find(":")) >= 0:
                bases = hdr[ci + 1 :].split("{", 1)[0].split(" where ", 1)[0]
                for bt in _scan_args(f"({bases})", 0, "(", ")", min(len(bases) + 2, 256))[0]:
                    for bid in (x for x in ctx.rtypes(rel, bt) if x != cid):
                        _push(smap[cid], bid)
            if _DBCTX_RE.search(hdr):
                ctx.dbctx.add(cn.name)
                ctx.dbsets[cn.name].update({p: _strip_type(e) for e, p in _DBSET_RE.findall(btxt)})
            for hm in _MT_H_RE.finditer(hdr):
                ta = _scan_args(hdr, hm.end() - 1, "<", ">")[0]
                if ta and (rt := _strip_type(ta[0])):
                    for hmid in ctx.impl_meths(cid, "Handle"):
                        _push(ctx.mt[(hm.group(1) == "Request", rt)], hmid)
            for pn, pt in _parse_params(pm.group(1)) if (pm := _PCTOR_RE.search(hdr)) else ():
                ctx.rec_field(cid, pn, pt)
            for ft, fn in _FIELD_RE.findall(btxt):
                ctx.rec_field(cid, fn, ft)
            for ctor_id in graph.methods_by_class.get(cid, {}).get(cn.name, ()):
                cs = graph.symbols[ctor_id]
                for pn, pt in (pmap := dict(_parse_params(cs.signature, True))).items():
                    ctx.rec_field(cid, pn, pt)
                cb = "\n".join(clines[max(0, cs.line_start - 1) : max(0, cs.line_end)])
                for fn, rhs in _CTOR_RE.findall(cb):
                    if rhs in pmap:
                        ctx.rec_field(cid, fn, pmap[rhs])

    for rel, syms, cleaned, clines, nls in cs_files:
        _apply_controllers(ctx, rel, syms, clines)
        _apply_minimal_api(ctx, rel, cleaned, nls)
    for (mw_t, mw_rel), mw_ln in ctx.gmw.items():
        if mw_tid := ctx.resolve_mw(mw_rel, mw_t):
            for ep_id in list(ctx.eps)[:40]:
                ctx.edge(ep_id, mw_tid, "middleware", mw_ln, f"aspnet_middleware:{mw_t}", 0.84)
    for bid, subs in graph.class_impls.items():
        for sid in subs:
            _push(smap[sid], bid)
    for (kcid, fn), ts in graph._di_field_types.items():
        ctx.fields[kcid][fn].extend(t for t in ts if t not in ctx.fields[kcid][fn])
    for rel, syms, _cleaned, clines, _nls in cs_files:
        lcls = {s.name: s.symbol_id for s in syms if s.kind in {"class", "struct"}}
        for sym in syms:
            if sym.kind not in {"method", "function"} or sym.is_declaration:
                continue
            sv: dict[str, list[str]] = defaultdict(list)
            if ocid := lcls.get(sym.parent_name or ""):
                for ck in (ocid, *smap.get(ocid, ())):
                    for fn, ts in ctx.fields.get(ck, {}).items():
                        sv[fn].extend(t for t in ts if t not in sv[fn])
            for pn, pt in _parse_params(sym.signature, True):
                if ct := _strip_type(pt):
                    sv[pn] = [ct]
            chunk = "\n".join(clines[max(0, sym.line_start - 1) : max(0, sym.line_end)])
            if chunk.strip():
                _wire_body(ctx, sym.symbol_id, rel, chunk, sym.line_start, sv)
