"""Deterministic linear-time route extractors for C#, Ruby/Rails, Rust, and GraphQL."""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from . import models_and_scoring as _ms
from .models_and_scoring import _RawRoute

_PC, _CG = _ms._PUBLIC_COMMENT_RE, _ms._classify_guard_symbol
_DD, _JP = _ms._dedupe, _ms._join_paths

_MODERN_LANG_SUFFIXES = frozenset({".cs", ".rb", ".rs", ".graphql", ".gql"})
_NON_WS = re.compile(r"\S")
_MASK_S = re.compile(
    r'//[^\n]*+|/\*[^*]*+(?:\*(?!/)[^*]*+)*+(?:\*/|$)|@"(?:""|[^"])*+(?:"|$)'
    r'|r#"(?:[^"]|"(?!#))*+(?:"#|$)|"(?:\\[\s\S]|[^"\\])*+(?:"|$)|\'[^\'\\]\'|\'\\.\''
)
_MASK_G = re.compile(
    r'#[^\n]*+|"""(?:[^"]|"(?!"")|""(?!"))*+(?:"""|$)|"(?:\\[\s\S]|[^"\\])*+(?:"|$)'
)
_RB_AUTH = re.compile(
    r"(?i)(?:^|_)(?:authenticated?|require_(?:auth|login|user|admin|role|perm)|authorize[d]?|ensure_(?:auth|login|logged_in|admin)|verify_authorized|policy_scope)"
)
_RB_SYM = re.compile(r"""(?::(\w+[!?]?)|["']([^"']+)["'])""")
_RB_FLT = re.compile(r"\b(only|except)\s*:\s*(\[[^\]]*\]|%i\[[^\]]*\]|:\w+)")
_RB_OPT = re.compile(r"""\b(controller|action|module|path)\s*:\s*(?::(\w+)|["']([^"']+)["'])""")
_RB_ROUTE = re.compile(r"^\s*(namespace|resources?|get|post|put|patch|delete|root|scope)\b(.*)$")
_RB_DO, _RB_END = re.compile(r"\bdo(?:\s*\|[^|]*\|)?\s*$"), re.compile(r"^\s*end\b")
_RB_OPEN = re.compile(r"^\s*(?:class|module|def|if|unless|case|while|until|begin)\b")
_RB_P_S = "GET::index,POST::create,GET:/id:show,PATCH:/id:update,PUT:/id:update,DELETE:/id:destroy"
_RB_PLU = [(a, b.replace("/", ":"), c) for a, b, c in (x.split(":") for x in _RB_P_S.split(","))]
_RB_SNG = [(m, "", a) for m, _, a in _RB_PLU if a != "index" and m != "PUT"]
_RS_ATTR = re.compile(
    r"#\[\s*(?:(?:actix_web|rocket)::)?(get|post|put|patch|delete|head|options|protect|has_roles|has_permissions)\s*\("
)
_RS_EXT_E = re.compile(r"\b(AdminUser|AdminGuard|AdminClaims|RoleGuard|PermissionGuard)\b")
_RS_EXT_A = re.compile(
    r"\b(AuthUser|Claims|JwtClaims|CurrentUser|AuthenticatedUser|Identity|BearerAuth|TypedHeader\s*<\s*Authorization)\b"
)
_RS_MW_E = re.compile(
    r"(?i)\b(RoleGuard|PermissionGuard|AdminGuard|admin_guard|require_roles?|require_admin|require_permission|authorize|rbac|policy)\b"
)
_RS_MW_A = re.compile(
    r"(?i)\b(AuthLayer|AuthMiddleware|RequireAuth|JwtLayer|JwtAuth|BearerAuth|HttpAuthentication|Authentication|auth_middleware|auth_layer|require_auth|check_auth|verify_(?:token|jwt))\b"
)
_GQL_ID = re.compile(r"[A-Za-z_]\w*")
_GQL_RS, _GQL_RT = re.compile(r"[^\[\]! \t\r\n]"), re.compile(r"[A-Za-z_]\w*[\[\]!]*")
_GQL_METH = {"Query": "QUERY", "Mutation": "POST", "Subscription": "SUBSCRIPTION"}
_GQL_PUB = frozenset("public allowanonymous skipauth unauthenticated".split())
_GQL_EXP_S = "requiresrole requirerole hasrole requirespermission requirepermission haspermission adminonly rbac"
_GQL_EXP = frozenset(_GQL_EXP_S.split())
_GQL_AUTH = frozenset("authenticated loginrequired requireauth isauthenticated".split())
_RC_B = list[tuple[str, frozenset[str] | None, frozenset[str] | None, bool]]
_L = list[str] | None


@dataclass
class _RailsControllerInfo:
    key: str
    parent: str = ""
    before: _RC_B = field(default_factory=list)
    authz: dict[str, list[str]] = field(default_factory=dict)
    pub: set[str] = field(default_factory=set)
    val: dict[str, bool] = field(default_factory=dict)


def _rt(
    m: str, p: str, r: str, ln: int, h: str, fw: str, dg: _L = None, ig: _L = None, pb: _L = None
) -> _RawRoute:
    return _RawRoute(m, p, r, ln, h, fw, list(dg or ()), list(ig or ()), list(pb or ()))


def _dmap(t: str, op: str, cl: str) -> dict[int, int]:
    st, p = list[int](), dict[int, int]()
    for i, ch in enumerate(t):
        st.append(i) if ch == op else (p.__setitem__(st.pop(), i) if ch == cl and st else None)
    return p


def _lstarts(t: str) -> list[int]:
    return [0, *(m.end() for m in re.finditer("\n", t))]


def _mask(text: str, gql: bool = False) -> str:
    def _sub(m: re.Match[str]) -> str:
        t = m.group(0)
        if t.startswith(("//", "/*", "#")) or (gql and t.startswith('"""')):
            return re.sub(r"[^\n]", " ", t)
        k = 3 if t.startswith('r#"') else (2 if t.startswith('@"') else 1)
        e = 2 if k == 3 and t.endswith('"#') else (1 if len(t) > k and t[-1] == t[k - 1] else 0)
        return t[:k] + re.sub(r"[^\n]", " ", t[k : len(t) - e]) + (t[len(t) - e :] if e else "")

    return (_MASK_G if gql else _MASK_S).sub(_sub, text)


def _unq(raw: str) -> str | None:
    s = raw.strip()
    if s.startswith('@"') and s.endswith('"') and len(s) >= 3:
        return s[2:-1].replace('""', '"')
    if s.startswith('r#"') and s.endswith('"#') and len(s) >= 5:
        return s[3:-2]
    ok = len(s) >= 2 and s[0] == s[-1] == '"' and '"' not in s[1:-1].replace('\\"', "")
    return s[1:-1].replace('\\"', '"').replace("\\\\", "\\") if ok else None


def _pub(lines: list[str], lo: int, hi: int, cache: dict[int, bool]) -> bool:
    for ln in range(max(1, lo - 1), min(len(lines), hi) + 1):
        if ln not in cache:
            line = lines[ln - 1]
            cache[ln] = ("#" in line or "//" in line or "/*" in line) and bool(_PC.search(line))
        if cache[ln]:
            return True
    return False


def _cs_auth(name: str, args: str) -> tuple[list[str], list[str]]:
    sn = name.rsplit(".", 1)[-1].removesuffix("Attribute")
    if sn == "AllowAnonymous":
        return [], ["AllowAnonymous"]
    if sn == "Authorize":
        c = " ".join(args.split())[:512]
        # Avoid bare "Authorize" so plain [Authorize] stays authenticated_only.
        rp = c and re.search(r"\b(?:Roles|Policy)\s*=", c, re.I)
        return [f"Authorize({c[:60]})" if rp else "AuthorizeAttribute"], []
    return ([sn], []) if _CG(sn) else ([], [])


def _extract_csharp(rel: str, text: str) -> list[_RawRoute]:
    rl, mt, routes, pc = text.splitlines(), _mask(text), list[_RawRoute](), dict[int, bool]()
    pend: list[tuple[str, str, int]] = []
    stk: list[tuple[int, str, str, list[str], list[str]]] = []
    dep = 0
    for ln, (raw, code) in enumerate(zip(rl, mt.splitlines(), strict=True), 1):
        pos = len(code) - len(code.lstrip())
        ms = code.rstrip()
        while (
            pos < len(ms)
            and ms[pos] == "["
            and 0 <= (cl := ms.find("]", pos, pos + 512)) - pos < 512
        ):
            d, st0 = 0, pos + 1
            for j in range(pos + 1, cl + 1):
                ch = ms[j] if j < cl else ","
                d = max(0, d + (ch == "(") - (ch == ")"))
                if ch == "," and d == 0:
                    an, _, aa = raw[st0:j].strip().partition("(")
                    if an:
                        nm = an.strip().rsplit(".", 1)[-1].removesuffix("Attribute")
                        pend.append((nm, aa.rstrip(")"), ln))
                    st0 = j + 1
            pos = cl + 1
            while pos < len(ms) and ms[pos] in " \t":
                pos += 1
        ms = ms[pos:]
        cm = re.search(r"\bclass\s+(\w+)\b", ms)
        if cm and not ms[: cm.start()].rstrip().endswith(":"):
            base, cg, cp = "", list[str](), list[str]()
            for an, aa, _ in pend:
                g, p = ([], []) if an == "Route" else _cs_auth(an, aa)
                base = (_unq(aa.split(",", 1)[0]) or base) if an == "Route" else base
                cg, cp = cg + g, cp + p
            stk.append((dep, cm.group(1), base, cg, cp))
            pend = []
        elif stk and pend and (mm := re.search(r"\b(\w+)\s*\(", ms)):
            if not ms.startswith(("if ", "for ", "while ")):
                mn, mg, mp = mm.group(1), list[str](), list(stk[-1][4])
                maps: list[tuple[str, str, bool, int]] = []
                for an, aa, aln in pend:
                    vm = re.match(r"^Http(Get|Post|Put|Delete|Patch|Head|Options)$", an)
                    if vm or an == "Route":
                        sub = _unq(aa.split(",", 1)[0]) if aa.strip() else ""
                        maps.append((vm[1].upper() if vm else "ANY", sub or "", sub is None, aln))
                    else:
                        g, p = _cs_auth(an, aa)
                        mg, mp = mg + g, mp + p
                if maps:
                    _, cn, base, cg, _ = stk[-1]
                    ct = cn.removesuffix("Controller").lower()
                    pm = mp + (["comment:public"] if _pub(rl, maps[0][3], ln, pc) else [])
                    ctx = "\n".join(rl[ln - 1 : ln + 2])
                    val = bool(re.search(r"\b(?:FromBody|Required|ModelState\.IsValid)\b", ctx))
                    for meth, sub, dyn, aln in maps:
                        rep = sub.replace("[controller]", ct).replace("[action]", mn)
                        b0 = base.replace("[controller]", ct).replace("[action]", mn)
                        pfx = "" if rep.startswith(("/", "~/")) else b0
                        fp = "<dynamic>" if dyn else _JP(pfx, rep.removeprefix("~/"))
                        rt = _rt(meth, fp, rel, aln, f"{cn}.{mn}", "aspnetcore", mg, cg, pm)
                        rt.has_input_validation, rt.is_dynamic = val, dyn
                        routes.append(rt)
            pend = []
        elif ms and not re.match(r"(?:public|private|protected|internal|async|static)", ms):
            pend = []
        dep += ms.count("{") - ms.count("}")
        while stk and dep <= stk[-1][0] and "}" in ms:
            stk.pop()
    st, pr = _lstarts(text), _dmap(mt, "(", ")")
    grps: dict[str, tuple[str, list[str], list[str]]] = {}
    for mm in re.finditer(r"\b(\w+)\.(Map(?:Get|Post|Put|Delete|Patch|Group))\s*\(", mt):
        if (ci := pr.get(mm.end() - 1, -1)) == -1:
            continue
        owner, call, args = mm.group(1), mm.group(2), text[mm.end() : ci].split(",", 1)
        rp, tail = _unq(args[0]), mt[ci + 1 : min(len(mt), ci + 240)].split(";", 1)[0]
        cg, cp = list[str](), list[str]()
        for cm in re.finditer(r"\.(RequireAuthorization|AllowAnonymous)\s*\(([^)]*)\)", tail):
            at = text[ci + 1 + cm.start(2) : ci + 1 + cm.end(2)].strip()
            if cm.group(1) == "AllowAnonymous":
                cp.append("AllowAnonymous")
            else:
                cg.append(f"Authorize(Policy={at[:50]})" if at else "RequireAuthorization")
        gp, gg, gu = grps.get(owner, ("", [], []))
        if call == "MapGroup":
            lhs = text[max(0, mm.start() - 120) : mm.start()].rstrip()
            if lhs.endswith("=") and not lhs.endswith(("==", "!=", "<=", ">=")):
                ps = lhs[:-1].split()
                if len(ps) >= 2 and ps[-1].isidentifier():
                    pf = "" if rp is None else _JP(gp, rp)
                    grps[ps[-1]] = ("" if pf == "/" else pf, _DD(gg + cg), _DD(gu + cp))
            continue
        inl, dg, pub = args[1] if len(args) > 1 else "", list(cg), _DD(gu + cp)
        for im in re.finditer(r"\[\s*(Authorize|AllowAnonymous)\b", inl):
            g, p = _cs_auth(im.group(1), inl[im.end() : im.end() + 80])
            dg, pub = dg + g, pub + p
        ln, hs = bisect.bisect_right(st, mm.start()), inl.strip()
        pub += ["comment:public"] if _pub(rl, ln, ln, pc) else []
        hnd = hs if "=>" not in hs and re.fullmatch(r"\w+(?:\.\w+)*", hs) else "<lambda>"
        fp, dyn = ("<dynamic>" if rp is None else _JP(gp, rp or "/")), rp is None
        val, mt0 = bool(re.search(r"\b(?:FromBody|Required)\b", inl)), call[3:].upper()
        routes.append(_RawRoute(mt0, fp, rel, ln, hnd, "aspnetcore", dg, list(gg), pub, val, dyn))
    return routes


def _rb_strip(line: str) -> str:
    q, i = "", 0 if "#" in line else len(line)
    while i < len(line):
        c = line[i]
        if not q and c == "#":
            return line[:i]
        esc = bool(q == '"' and c == "\\")
        q = ("" if not esc and c == q else q) if q else (c if c in {'"', "'"} else "")
        i += 2 if esc else 1
    return line


def _rb_key(n: str) -> str:
    p = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", n)
    ps = [re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", x).lower() for x in p.split("::")]
    return "/".join(x for x in ([*ps[:-1], ps[-1].removesuffix("_controller")] if ps else []) if x)


def _rb_syms(expr: str) -> frozenset[str]:
    s = expr.strip()
    if s.startswith("%i[") and s.endswith("]"):
        return frozenset(s[3:-1].split())
    return frozenset(a or b for a, b in _RB_SYM.findall(s) if a or b)


def _extract_rails_ctrl(text: str) -> dict[str, _RailsControllerInfo]:
    ctrls, pc = dict[str, _RailsControllerInfo](), dict[int, bool]()
    mods, blks, lines = list[str](), list[str](), text.splitlines()
    cc: _RailsControllerInfo | None = None
    ca = ""
    for ln, raw in enumerate(lines, 1):
        if not (code := _rb_strip(raw).strip()):
            continue
        if mm := re.match(r"^\s*module\s+(\w+)\b", code):
            mods.append(mm.group(1))
            blks.append("m")
        elif cm := re.match(r"^\s*class\s+([\w:]+)(?:\s*<\s*([\w:]+))?", code):
            n, par = cm.group(1), cm.group(2) or ""
            full = "::".join([*mods, n]) if "::" not in n else n
            if is_c := n.endswith("Controller") or "Controller" in par:
                cc = ctrls.setdefault(k := _rb_key(full), _RailsControllerInfo(k, _rb_key(par)))
            blks.append("c" if is_c else "o")
        elif cc and not ca and (bm := re.match(r"^\s*(skip_|prepend_)?before_action\b(.*)", code)):
            rest, skip = bm.group(2), bm.group(1) == "skip_"
            flt = {m.group(1): _rb_syms(m.group(2)) for m in _RB_FLT.finditer(rest)}
            head = re.split(r"\b(?:only|except|if|unless)\s*:", rest, maxsplit=1)[0]
            for a, b in _RB_SYM.findall(head):
                if (cb := a or b) and (_RB_AUTH.search(cb) or _CG(cb)):
                    cc.before.append((cb, flt.get("only"), flt.get("except"), skip))
        elif cc and not ca and (dm := re.match(r"^\s*def\s+(\w+[!?=]?)", code)):
            dn = dm.group(1)
            cc.pub.add(dn) if _pub(lines, ln, ln, pc) else None
            if not re.search(r"(?:;|\s)end$", code):
                ca = dn
                blks.append("a")
        else:
            if cc and ca:
                acts = re.findall(r"\b(authorize!|authorize|policy_scope|require_admin)\b", code)
                cc.authz.setdefault(ca, []).extend(acts)
                if re.search(r"\bparams\.require\b|\.permit\s*\(", code):
                    cc.val[ca] = True
            if (_RB_OPEN.match(code) or _RB_DO.search(code)) and not re.search(
                r"(?:;|\s)end$", code
            ):
                blks.append("o")
            elif _RB_END.match(code) and blks:
                pop = blks.pop()
                ca, cc = ("" if pop == "a" else ca), (None if pop == "c" else cc)
                mods.pop() if pop == "m" and mods else None
    return ctrls


def _extract_rails_routes(rel: str, text: str) -> list[_RawRoute]:
    if PurePosixPath(rel).name != "routes.rb":
        return []
    routes, pc, lines = list[_RawRoute](), dict[int, bool](), text.splitlines()
    # Stack frame: (kind, pref_no_ns, pref_with_ns, mod, last_res)
    stk: list[tuple[str, str, str, str, str]] = []
    for ln, raw in enumerate(lines, 1):
        if not (code := _rb_strip(raw).strip()):
            continue
        if _RB_END.match(code):
            stk.pop() if stk else None
            continue
        op = bool(_RB_DO.search(code))
        if stk:
            _, _, p_ns, mod, lr = stk[-1]
            pref = "" if p_ns == "/" else p_ns
        else:
            pref, mod, lr = "", "", ""
        pub = ["comment:public"] if _pub(lines, ln, ln, pc) else []
        if code in {"member do", "collection do"}:
            base_p = stk[-1][1] if stk else ""
            ps = ":id" if code.startswith("m") else ""
            np = _JP(base_p, ps) if ps else base_p
            stk.append((code.split()[0], np, np, mod, lr))
            continue
        if not (rm := _RB_ROUTE.match(code)):
            if op or _RB_OPEN.match(code):
                stk.append(("o", pref, pref, mod, lr))
            continue
        v, rest = rm.group(1), rm.group(2)
        opts = {m.group(1): m.group(2) or m.group(3) for m in _RB_OPT.finditer(rest)}
        ld = re.match(r"""^\s*(?::(\w+)|["']([^"']+)["'])""", rest)
        lv = (ld.group(1) or ld.group(2)) if ld else ""
        if v == "namespace" and op and lv:
            np, nm = _JP(pref, lv), f"{mod}/{lv}".strip("/")
            stk.append((v, np, np, nm, lr))
        elif v == "scope" and op:
            ps, ms = opts.get("path", lv), opts.get("module", "")
            np = _JP(pref, ps) if ps else pref
            nm = f"{mod}/{ms}".strip("/") if ms else mod
            stk.append((v, np, np, nm, lr))
        elif v in {"resources", "resource"} and lv:
            flt = {m.group(1): _rb_syms(m.group(2)) for m in _RB_FLT.finditer(rest)}
            rp, ctrl = opts.get("path", lv), opts.get("controller", lv)
            ctrl = f"{mod}/{ctrl}" if mod and "/" not in ctrl else ctrl
            for meth, sub, act in _RB_PLU if v == "resources" else _RB_SNG:
                ok = flt.get("only") is None or act in flt["only"]
                if ok and act not in flt.get("except", frozenset()):
                    p = _JP(_JP(pref, rp), sub)
                    routes.append(_rt(meth, p, rel, ln, f"{ctrl}#{act}", "rails", None, None, pub))
            if op:
                sg = lv[:-3] + "y" if lv.endswith("ies") and len(lv) > 3 else lv.removesuffix("s")
                np = _JP(pref, rp) if rp else pref
                ns = f":{sg}_id" if v == "resources" else ""
                nw = _JP(np, ns) if ns else np
                stk.append((v, np, nw, mod, lv))
        elif sub := ("/" if v == "root" else lv):
            tm = re.search(r"""(?:\bto\s*:\s*|=>\s*)["']([^"']+)["']""", rest)
            tgt = tm.group(1) if tm else sub.strip("/")
            c, a = tgt.split("#", 1) if "#" in tgt else (lr, tgt)
            cs, mt0 = c.strip("/"), "GET" if v == "root" else v.upper()
            c, p = (f"{mod}/{cs}" if mod and cs and "/" not in cs else cs), _JP(pref, sub)
            routes.append(_rt(mt0, p, rel, ln, f"{c}#{a}", "rails", None, None, pub))
    return routes


def _apply_rails_controller_hints(
    routes: list[_RawRoute], controllers: dict[str, _RailsControllerInfo]
) -> None:
    for r in routes:
        if r.framework != "rails" or "#" not in r.handler:
            continue
        ck, act = r.handler.split("#", 1)
        if (info := controllers.get(ck)) is None:
            continue
        chain, seen = list[_RailsControllerInfo](), set[str]()
        cur: _RailsControllerInfo | None = info
        while cur and cur.key not in seen and len(chain) < 6:
            seen.add(cur.key)
            chain.append(cur)
            cur = controllers.get(cur.parent) if cur.parent else None
        dg, ig = dict[str, str](), dict[str, str]()
        for idx, c in enumerate(reversed(chain)):
            for cb, only, exc, skip in c.before:
                if (only is None or act in only) and (exc is None or act not in exc):
                    if skip:
                        dg.pop(cb, None), ig.pop(cb, None)
                    else:
                        (dg if idx == len(chain) - 1 and only is not None else ig)[cb] = cb
        r.direct_guards.extend(list(dg.values()) + info.authz.get(act, []))
        r.inherited_guards.extend(ig.values())
        r.public_markers.append("comment:public") if act in info.pub else None
        r.has_input_validation = r.has_input_validation or bool(info.val.get(act))


def _rs_mw(expr: str) -> list[str]:
    c = " ".join(expr.split())[:100]
    if me := _RS_MW_E.search(c):
        return [me[1]] if _CG(me[1]) == "explicit_authz" else [f"require_admin:{me[1]}"]
    return [ma[1]] if (ma := _RS_MW_A.search(c)) else []


def _extract_rust(rel: str, text: str) -> list[_RawRoute]:
    st, lines, m = _lstarts(text), text.splitlines(), _mask(text)
    br, pr = _dmap(m, "{", "}"), _dmap(m, "(", ")")
    hmap: dict[str, tuple[list[str], bool]] = {}
    for fm in re.finditer(r"\bfn\s+(\w+)\b", m):
        p = m.find("(", fm.end(), min(len(m), fm.end() + 120))
        if p == -1 or (cp := pr.get(p, -1)) == -1:
            continue
        ptxt, lim = text[p : cp + 1], min(len(m), cp + 512)
        gs = [f"require_admin:{x}" for x in _RS_EXT_E.findall(ptxt)]
        gs += [f"extractor:{x.split('<', 1)[0].strip()}" for x in _RS_EXT_A.findall(ptxt)]
        val = bool(re.search(r"\b(?:Json|Valid|Query|Path)\s*<|\.validate\s*\(", ptxt))
        bi, si = m.find("{", cp + 1, lim), m.find(";", cp + 1, lim)
        if bi != -1 and (si == -1 or bi < si) and (be := br.get(bi, -1)) != -1:
            body = text[bi : be + 1]
            gs += re.findall(r"\b(require_admin|require_role|authorize)\s*\(", body)
            val = val or bool(re.search(r"\.validate\s*\(", body))
        hmap[fm.group(1)] = (_DD(gs), val)
    routes, by_h = list[_RawRoute](), dict[str, list[_RawRoute]]()
    pc, cur_end, offs, lgs = dict[int, bool](), -1, list[int](), list[list[str]]()
    for rm in re.finditer(r"\.route\s*\(", m):
        if (cp := pr.get(rm.end() - 1, -1)) == -1:
            continue
        args = text[rm.end() : cp].split(",", 1)
        if len(args) < 2:
            continue
        if cp >= cur_end:
            semi = m.find(";", cp + 1)
            cur_end, offs, lgs = (len(m) if semi == -1 else semi), [], []
            for lm in re.finditer(r"\.(?:route_layer|layer)\s*\(", m[cp + 1 : cur_end]):
                lp = cp + 1 + lm.end() - 1
                l_end = pr.get(lp, -1)
                if l_end != -1 and (g := _rs_mw(text[lp + 1 : l_end])):
                    offs.append(cp + 1 + lm.start())
                    lgs.append(g)
        rp = _unq(args[0])
        ly = [g for b in lgs[bisect.bisect_right(offs, cp) :] for g in b]
        ln = bisect.bisect_right(st, rm.start())
        pub = ["comment:public"] if _pub(lines, ln, ln, pc) else []
        fp = "<dynamic>" if rp is None else _JP("", rp or "/")
        for mm in re.finditer(
            r"\b(?:routing::)?(get|post|put|patch|delete|any)\s*\(\s*([\w:]+)", args[1]
        ):
            hn, mt0 = mm.group(2), ("ANY" if mm.group(1) == "any" else mm.group(1).upper())
            hd, hv = hmap.get(hn.rsplit("::", 1)[-1], ([], False))
            rt = _rt(mt0, fp, rel, ln, hn, "axum", hd, ly, pub)
            rt.has_input_validation, rt.is_dynamic = hv, rp is None
            routes.append(rt)
    is_rk = bool(re.search(r"\brocket::|#\[launch\]|\broutes!\s*\[", text))
    is_ax = bool(re.search(r"\bactix_web\b|\bHttpResponse\b|\bweb::", text))
    _gr = {"protect", "has_roles", "has_permissions"}
    for am in _RS_ATTR.finditer(m):
        kind = am.group(1)
        if kind in _gr or (cp := pr.get(am.end() - 1, -1)) == -1:
            continue
        araw, rp = text[am.end() : cp], _unq(text[am.end() : cp].split(",", 1)[0])
        fw = (
            "rocket" if (is_rk and not is_ax) or "data =" in araw or "format =" in araw else "actix"
        )
        gs = [g for w in re.findall(r'\bwrap\s*=\s*"([^"]+)"', araw) for g in _rs_mw(w)]
        fn_m = re.search(r"\bfn\s+(\w+)\b", m[cp + 1 : min(len(m), cp + 512)])
        hn, hv = (fn_m.group(1), False) if fn_m else ("<handler>", False)
        if fn_m:
            inter = text[cp + 1 : cp + 1 + fn_m.start()]
            gs += [f"require_role:{p[1]}" for p in _RS_ATTR.finditer(inter) if p[1] in _gr]
            hi = hmap.get(hn, ([], False))
            gs, hv = gs + hi[0], hi[1]
        ln = bisect.bisect_right(st, am.start())
        pub = ["comment:public"] if _pub(lines, ln, ln, pc) else []
        fp = "<dynamic>" if rp is None else _JP("", rp or "/")
        r = _RawRoute(kind.upper(), fp, rel, ln, hn, fw, _DD(gs), [], pub, hv, rp is None)
        routes.append(r)
        by_h.setdefault(hn, []).append(r) if hn != "<handler>" else None
    for tm in re.finditer(r"\bweb::scope\s*\(", m) if by_h else ():
        if (cp := pr.get(tm.end() - 1, -1)) == -1:
            continue
        end = m.find(";", cp + 1, min(len(m), cp + 1024))
        tail = text[cp + 1 : min(len(m), end if end != -1 else cp + 1024)]
        hits = [
            r
            for s in re.findall(r"\.service\s*\(\s*([\w:]+)", tail)
            for r in by_h.get(s.rsplit("::", 1)[-1], ())
        ]
        if hits:
            rp = _unq(text[tm.end() : cp])
            gs = [g for w in re.findall(r"\.wrap\s*\(([^)]*)\)", tail) for g in _rs_mw(w)]
            for r in hits:
                r.path = _JP(rp, r.path) if rp and not r.is_dynamic else r.path
                r.inherited_guards.extend(gs)
    return routes


def _gql_dirs(raw: str, m: str, pr: dict[int, int], off: int) -> tuple[list[str], list[str]]:
    gs, pub, i = list[str](), list[str](), 0
    while (at := m.find("@", i)) != -1:
        if not (im := _GQL_ID.match(m, at + 1)):
            i = at + 1
            continue
        dn, dl, end, da = im.group(0), im.group(0).lower(), im.end(), ""
        nw = _NON_WS.search(m, end, min(len(m), end + 64))
        if nw and m[nw.start()] == "(" and (cp := pr.get(off + nw.start(), -1)) != -1:
            da, end = " ".join(raw[nw.start() + 1 : cp - off].split())[:60], cp - off + 1
        if dl in _GQL_PUB:
            pub.append(f"@{dn}")
        elif dl in _GQL_EXP:
            gs.append(f"@{dn}({da})" if da else f"@{dn}")
        elif dl == "auth":
            pat = r"\b(?:roles?|permissions?|scopes?|admin|policy|requires)\s*:"
            rq = da and re.search(pat, da, re.I)
            gs.append(f"requires_role:@auth({da[:40]})" if rq else "@auth")
        elif dl in _GQL_AUTH:
            gs.append(f"@{dn}")
        i = end
    return gs, pub


def _extract_graphql(rel: str, text: str) -> list[_RawRoute]:
    st, m, routes = _lstarts(text), _mask(text, gql=True), list[_RawRoute]()
    br, pr = _dmap(m, "{", "}"), _dmap(m, "(", ")")
    for tm in re.finditer(r"\b(?:extend\s+)?type\s+(Query|Mutation|Subscription)\b", m):
        bi = m.find("{", tm.end(), min(len(m), tm.end() + 512))
        if bi == -1 or (ci := br.get(bi, -1)) == -1:
            continue
        tn, i = tm.group(1), bi + 1
        tg, tp = _gql_dirs(text[tm.end() : bi], m[tm.end() : bi], pr, tm.end())
        while i < ci and (fm := _GQL_ID.search(m, i, ci)):
            nw = _NON_WS.search(m, fm.end(), ci)
            pos = nw.start() if nw else ci
            if pos < ci and m[pos] == "(":
                if (cp := pr.get(pos, -1)) == -1 or cp >= ci:
                    break
                pos = nw.start() if (nw := _NON_WS.search(m, cp + 1, ci)) else ci
            if pos >= ci or m[pos] != ":":
                i = fm.end()
                continue
            nw0 = _GQL_RS.search(m, pos + 1, ci)
            rtm = _GQL_RT.match(m, nw0.start(), ci) if nw0 else None
            ds = pos = rtm.end() if rtm else pos + 1
            while (nw := _NON_WS.search(m, pos, ci)) and m[nw.start()] == "@":
                if not (dm := _GQL_ID.match(m, nw.start() + 1)):
                    pos = nw.start() + 1
                    while pos < ci and not m[pos].isspace() and m[pos] not in "@({}":
                        pos += 1
                    continue
                pos, n2 = dm.end(), _NON_WS.search(m, dm.end(), ci)
                c2 = pr.get(n2.start(), -1) if n2 and m[n2.start()] == "(" else -1
                pos = c2 + 1 if 0 <= c2 < ci else pos
            fg, fp = _gql_dirs(text[ds:pos], m[ds:pos], pr, ds)
            fn, ln = fm.group(0), bisect.bisect_right(st, fm.start())
            gp, hd, mt0 = f"/graphql/{tn.lower()}/{fn}", f"{tn}.{fn}", _GQL_METH[tn]
            routes.append(_rt(mt0, gp, rel, ln, hd, "graphql", fg, tg, tp + fp))
            i = max(pos, fm.end())
    return routes


def _extract_modern_lang_routes(
    rel_path: str, text: str, suffix: str
) -> tuple[list[_RawRoute], dict[str, _RailsControllerInfo]]:
    if suffix == ".cs":
        return _extract_csharp(rel_path, text), {}
    if suffix == ".rb" and PurePosixPath(rel_path).name == "routes.rb":
        return _extract_rails_routes(rel_path, text), {}
    if suffix == ".rb":
        return [], _extract_rails_ctrl(text)
    if suffix == ".rs":
        return _extract_rust(rel_path, text), {}
    return (_extract_graphql(rel_path, text), {}) if suffix in {".graphql", ".gql"} else ([], {})
