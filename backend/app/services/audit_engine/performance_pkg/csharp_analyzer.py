"""Linear-time C# performance bottleneck analyzer."""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass
from typing import Any, NamedTuple

from .findings import (
    _blocking_async_finding,
    _loop_string_concat_finding,
    _make_finding,
    _n_plus_one_finding,
    _unbounded_query_finding,
)

# Linear-time regexes (zero nested quantifiers; every string/comment branch ends with |\Z).
_LEX_RE = re.compile(
    r"//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|\"\"\"+[\s\S]*?(?:\"\"\"|\Z)"
    r'|(?:\$@|@\$|@)"(?:""|[^"])*(?:"|\Z)|\$?"(?:\\[\s\S]|[^"\\\n])*(?:"|\Z)'
    r"|'(?:\\[\s\S]|[^'\\\n])*(?:'|\Z)"
)
_INTERP_RE = re.compile(r"\{\{|\}\}|\{[^{}]*\}|[^{}]+")
_STRUCT_RE = re.compile(r"[{}();]")
_ATTR_RE = re.compile(r"\[[^\[\]]*\]")
_PREFIX_RE = re.compile(
    r"\s*(?:await\s+)?(foreach|for|while|if|using|lock|fixed|switch|catch|do|else|try|finally)\b(\s*\()?"
)
_SYNC_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\.GetAwaiter\s*\(\s*\)\s*\.GetResult\s*\("), ".GetAwaiter().GetResult()"),
    (re.compile(r"(?:\.Wait|Task\.WaitAll|Task\.WaitAny)\s*\("), ""),
    (re.compile(r"\.Result\b(?!\s*(?:\(|=(?!=)))"), ".Result"),
)
_EF_ASYNC_RE = re.compile(
    r"\.(FirstOrDefaultAsync|FirstAsync|FindAsync|SingleOrDefaultAsync|SingleAsync"
    r"|LastOrDefaultAsync|LastAsync|ToListAsync|ToArrayAsync|ToDictionaryAsync"
    r"|CountAsync|LongCountAsync|AnyAsync|AllAsync|ExecuteSqlRawAsync)\s*\("
)
_EF_SYNC_RE = re.compile(r"\.(ToList|ToArray|First(?:OrDefault)?|Single(?:OrDefault)?|Find)\s*\(")
_DB_RECV_RE = re.compile(
    r"^(?:_)?(?:db|ctx|context|dbcontext|datacontext|ef|repo|repository|store|session|uow"
    r"|unitofwork|entities|database|query|queryable|dbset)$"
    r"|(?:DbContext|DataContext|Context|Repository|Repo|DbSet|Queryable)$",
    re.I,
)
_STR_D = re.compile(r"\b(?:System\.)?[Ss]tring\??\s+([A-Za-z_@]\w*)")
_NUM_D = re.compile(r"\b(?:int|long|short|byte|uint|ulong|float|double|decimal|bool)\??\s+(\w+)")
_DB_D = re.compile(r"\b(?:\w*(?:DbContext|Repository)|(?:I?DbSet|IQueryable)<[^<>]*>)\s+(\w+)")
_NDB_D = re.compile(r"\b(?:(?:I?List|IEnumerable|HashSet|Dictionary)<[^<>]*>|\w+\[\])\s+(\w+)")
_VAR_RE = re.compile(r"\bvar\s+([A-Za-z_@]\w*)\s*=(?!=)")
_HTTP_RE = re.compile(r"\b(?:new\s+(?:[\w.]+\.)?HttpClient\b|HttpClient\s+\w+\s*=\s*new\s*\()")
_PLUS_EQ_RE = re.compile(r"\+=(?!=)")
_LHS_RE = re.compile(r"([A-Za-z_@][\w.@]*)\s*$")
_STR_RHS_RE = re.compile(r'"|string\.(?:Format|Concat)\s*\(|[Ss]tring\.Empty|\.ToString\s*\(')
_NUM_LIT_RE = re.compile(r"^\s*[-+]?\d+(?:\.\d+)?[fFdDmMuUlL]*\s*$")
_EVENT_RE = re.compile(r"=>|\bdelegate\b|\bnew\s+\w*EventHandler\b")
_PREM_RE = re.compile(r"\.(?:ToList|ToArray)\s*\(\s*\)\s*\.Where\s*\(")
_AWAIT_W_RE = re.compile(r"\s*\)\s*\.Where\s*\(")
_TOLIST_RE = re.compile(r"\.ToListAsync\s*\(")
_TAKE_RE = re.compile(r"\.(?:Take|TakeLast)\s*\(")
_SQL_BND_RE = re.compile(r"\b(?:TOP\s+\d+|LIMIT\s+\d+|FETCH\s+(?:FIRST|NEXT))\b", re.I)
_ASYNC_ARW_RE = re.compile(r"\basync\s*(?:\([^()]*\)|[A-Za-z_@]\w*)\s*=>")
_LINE_PAREN_RE = re.compile(r"[\n()]")
_DECL = (
    (_STR_D, "str", "nstr"),
    (_NUM_D, "nstr", "str"),
    (_DB_D, "db", "ndb"),
    (_NDB_D, "ndb", "db"),
)

_LOOP_KW = frozenset(("foreach", "for", "while"))
_PAREN_CTRL = _LOOP_KW | frozenset(("if", "using", "lock", "fixed", "switch", "catch"))
_CTRL_KW = _PAREN_CTRL | frozenset(("else", "do", "try", "finally"))
_MODS = frozenset(
    "public private protected internal static sealed abstract partial readonly ref file new "
    "unsafe virtual override extern async volatile required const using".split()
)
_NDB_INIT = ("new List", "new HashSet", "new Dictionary", "[")


class _Ctx(NamedTuple):
    rel: str
    src: str
    clean: str
    starts: list[int]
    pmap: dict[int, int]
    findings: list[dict[str, Any]]

    def line(self, off: int) -> int:
        return bisect.bisect_right(self.starts, max(0, off))


@dataclass
class _Scope:
    kind: str
    name: str | None
    is_async: bool
    in_method: bool
    loop_depth: int
    paren_depth: int
    vb: dict[str, set[str]]

    def spawn(self, k: str, n: str | None, a: bool, m: bool, d: int, pd: int) -> _Scope:
        copy = k in {"type", "method", "lambda", "static_ctor"}
        nvb = {key: set(v) for key, v in self.vb.items()} if copy else self.vb
        return _Scope(k, n, a, m, d, pd, nvb)


def _http_finding(rel: str, ln: int, sym: str | None, in_loop: bool) -> dict[str, Any]:
    w, wz = ("loop", "循环") if in_loop else ("method", "方法")
    return _make_finding(
        rule_id="perf-httpclient-instantiation",
        vulnerability_type="httpclient_socket_exhaustion",
        category="io",
        severity="high",
        title=f"Direct new HttpClient() instantiation inside {w} (socket exhaustion)",
        title_zh=f"{wz}内直接实例化 new HttpClient()（套接字耗尽风险）",
        file_path=rel,
        line_start=ln,
        line_end=ln,
        symbol_name=sym,
        summary=f"Instantiating 'new HttpClient()' in {w} '{sym or '<anonymous>'}' exhausts sockets.",
        bottleneck_kind="socket_exhaustion",
        complexity_before="O(requests) sockets stuck in TIME_WAIT",
        complexity_after="O(1) pooled HttpMessageHandler via IHttpClientFactory",
        expected_gain="Eliminates ephemeral port exhaustion and honors DNS lifetimes.",
        remediation="Inject IHttpClientFactory (AddHttpClient) or reuse a static HttpClient.",
        extra_metrics={"in_loop": in_loop},
    )


def _premature_finding(rel: str, s: int, e: int, sym: str | None, detail: str) -> dict[str, Any]:
    return _make_finding(
        rule_id="perf-premature-materialization",
        vulnerability_type="premature_materialization",
        category="database",
        severity="medium",
        title=f"Premature materialization before filtering ({detail})",
        title_zh=f"过滤前提前物化集合导致全量加载（{detail}）",
        file_path=rel,
        line_start=s,
        line_end=e,
        symbol_name=sym,
        summary=f"Query '{detail}' materializes rows into memory before .Where(...).",
        bottleneck_kind="premature_materialization",
        complexity_before="O(total_rows) fetched before in-memory filter",
        complexity_after="O(matching_rows) filtered in SQL via IQueryable",
        expected_gain="Pushes predicates into SQL WHERE, cutting transfer size and GC pressure.",
        remediation="Apply .Where(...) before .ToList() / .ToListAsync() so filtering runs in SQL.",
    )


def _strip_comments_and_mask_strings(source: str) -> str:
    """Strip C# comments and mask string/char contents in O(N), preserving length & newlines."""

    def _interp(pm: re.Match[str]) -> str:
        p = pm.group(0)
        if p in {"{{", "}}"}:
            return "  "
        return f" {p[1:-1]} " if p[0] == "{" and p[-1] == "}" else re.sub(r"[^\n]", " ", p)

    def _repl(m: re.Match[str]) -> str:
        t = m.group(0)
        if t.startswith(("//", "/*")):
            return re.sub(r"[^\n]", " ", t)
        if t.startswith(('$"', '$@"', '@$"')):
            pre = t.find('"') + 1
            cl = len(t) > pre and t[-1] == '"'
            body = _INTERP_RE.sub(_interp, t[pre : -1 if cl else len(t)])
            return t[:pre] + body + ('"' if cl else "")
        qi = 0 if t.startswith('"""') or '"' not in t[:2] else t.find('"')
        q = t[qi]
        cl = t.endswith('"""') if t.startswith('"""') else (len(t) > qi + 1 and t[-1] == q)
        inner = re.sub(r"[^\n]", " ", t[qi + 1 : -1 if cl else len(t)])
        return t[: qi + 1] + inner + (q if cl else "")

    return _LEX_RE.sub(_repl, source)


def _record_decls(text: str, sc: _Scope) -> None:
    if not text.strip():
        return
    vb = sc.vb
    for rx, ak, dk in _DECL:
        for m in rx.finditer(text):
            n = m.group(1).lstrip("@")
            vb[ak].add(n)
            vb[dk].discard(n)
    if "var " in text or "var\t" in text:
        for m in _VAR_RE.finditer(text):
            n, rhs = m.group(1).lstrip("@"), text[m.end() : m.end() + 120].strip()
            if _STR_RHS_RE.search(rhs):
                vb["str"].add(n)
                vb["nstr"].discard(n)
            elif _NUM_LIT_RE.match(rhs) or rhs.startswith((*_NDB_INIT[:3], "new StringBuilder")):
                vb["nstr"].add(n)
                vb["str"].discard(n)
            if rhs.startswith(_NDB_INIT) or ".ToList(" in rhs or ".ToArray(" in rhs:
                vb["ndb"].add(n)
    eq = text.find("=") if _TAKE_RE.search(text) else -1
    if eq > 0 and text[eq - 1] not in "=!<>+-*/%&|^" and text[eq + 1 : eq + 2] not in "=>":
        if toks := text[:eq].split():
            vb["bnd"].add(toks[-1].rsplit(".", 1)[-1].lstrip("@"))


def _peel_prefixes(
    clean: str, start: int, end: int, pmap: dict[int, int]
) -> tuple[int, int, list[tuple[int, int]], bool]:
    pos, extra, spans, saw_do = start, 0, [], False
    while (m := _PREFIX_RE.match(clean, pos, end)) is not None:
        w, has_lp = m.group(1), m.group(2) is not None
        if w in _PAREN_CTRL:
            cl = pmap.get(m.end() - 1) if has_lp else None
            if cl is not None and cl < end:
                spans.append((m.end(), cl))
                extra += int(w in _LOOP_KW)
                pos = cl + 1
                continue
            if w != "catch":
                break
        elif w == "do":
            saw_do, extra = True, extra + 1
        pos = m.end(1)
    return pos, extra, spans, saw_do


def _classify_header(header: str, p: _Scope) -> tuple[str, str | None, bool, bool]:
    s = _ATTR_RE.sub("", header).strip()
    if not s:
        return "block", p.name, p.is_async, p.in_method
    if s.endswith("=>"):
        return "lambda", p.name, p.is_async or bool(re.search(r"\basync\b", s)), True
    words = s.split()
    if words[0] == "namespace":
        return "namespace", None, False, False
    idx = next((i for i, w in enumerate(words) if w not in _MODS), len(words))
    if idx < len(words) and words[idx] in {"class", "struct", "interface", "enum", "record"}:
        raw = words[idx + 1] if idx + 1 < len(words) else ""
        return "type", raw.split("(")[0].split("<")[0].split(":")[0] or None, False, False
    if idx == len(words) - 1 and words[idx] in {"get", "set", "init", "add", "remove"}:
        return "method", words[idx], False, True
    if re.search(r"\bnew\b", s) or "=" in s or s.startswith(("return ", "yield ", "throw ")):
        return "init", p.name, p.is_async, p.in_method
    sig = re.split(r"\bwhere\b|:", s, maxsplit=1)[0].strip()
    if (lp := sig.find("(")) != -1 and sig.endswith(")"):
        btoks = sig[:lp].split()
        mname = btoks[-1].split("<", 1)[0].rsplit(".", 1)[-1].lstrip("@") if btoks else ""
        if mname and mname not in _CTRL_KW:
            if btoks[:-1] == ["static"] and p.kind == "type" and p.name in {None, mname}:
                return "static_ctor", mname, False, False
            return "method", mname, "async" in btoks[:-1], True
    return "block", p.name, p.is_async, p.in_method


def _chain_root(clean: str, dot: int, lo: int, pmap: dict[int, int], cache: dict[int, str]) -> str:
    trail, cur, root = [], dot, ""
    while cur > lo:
        if cur in cache:
            root = cache[cur]
            break
        trail.append(cur)
        j = cur - 1
        while j >= lo and clean[j].isspace():
            j -= 1
        j = pmap.get(j, lo - 1) - 1 if j >= lo and clean[j] == ")" else j
        j = clean.rfind("<", lo, j) - 1 if j >= lo and clean[j] == ">" else j
        ws = max(lo, j - 63)
        if j < lo or (lm := _LHS_RE.search(clean[ws : j + 1])) is None:
            break
        root, j = lm.group(1).split(".", 1)[0].lstrip("@"), ws + lm.start() - 1
        while j >= lo and clean[j].isspace():
            j -= 1
        if j < lo or clean[j] != ".":
            break
        cur = j
    for pos in trail:
        cache[pos] = root
    return root


def _check_segment(ctx: _Ctx, start: int, end: int, sc: _Scope, extra: int = 0) -> None:
    if not (seg := ctx.clean[start:end] if start < end else "").strip():
        return
    depth, fn, out, rel = sc.loop_depth + extra, sc.name, ctx.findings, ctx.rel
    ln_of, vb = ctx.line, sc.vb
    cache: dict[int, str] = {}
    a_ranges = [(start, end)]
    if not sc.is_async:
        a_ranges = [(start + am.end(), end)] if (am := _ASYNC_ARW_RE.search(seg)) else []
    for a_s, a_e in a_ranges:
        aseg = ctx.clean[a_s:a_e]
        for rx, lbl in _SYNC_RULES:
            for m in rx.finditer(aseg):
                desc = lbl or f"{m.group(0).rstrip('( \t\r\n')}()"
                s_l, e_l = ln_of(a_s + m.start()), ln_of(a_s + m.end())
                out.append(_blocking_async_finding(rel, s_l, e_l, fn, desc))
    if sc.in_method or depth >= 1:
        seen: set[int] = set()
        for m in _HTTP_RE.finditer(seg):
            if (ln := ln_of(start + m.start())) not in seen:
                seen.add(ln)
                out.append(_http_finding(rel, ln, fn, depth >= 1))
    n1_tolist: set[int] = set()
    if depth >= 1:
        has_w, seen_n1, seen_cc = ".Where(" in seg, set(), set()
        for m in _EF_ASYNC_RE.finditer(seg):
            abs_s, meth = start + m.start(), m.group(1)
            if meth == "ToListAsync":
                n1_tolist.add(abs_s)
            ln = ln_of(abs_s)
            out.append(_n_plus_one_finding(rel, ln, ln, fn, f".{meth}()", depth))
        for m in _EF_SYNC_RE.finditer(seg):
            abs_d, meth = start + m.start(), m.group(1)
            root = _chain_root(ctx.clean, abs_d, start, ctx.pmap, cache)
            if root and (root in vb["db"] or (root not in vb["ndb"] and _DB_RECV_RE.search(root))):
                desc = f"{root}.Where(...).{meth}()" if has_w else f"{root}.{meth}()"
                ln = ln_of(abs_d)
                if (ln, desc) not in seen_n1:
                    seen_n1.add((ln, desc))
                    out.append(_n_plus_one_finding(rel, ln, ln, fn, desc, depth))
        if "+=" in seg:
            for m in _PLUS_EQ_RE.finditer(seg):
                if (lm := _LHS_RE.search(seg[max(0, m.start() - 64) : m.start()])) is None:
                    continue
                lhs, ln = lm.group(1), ln_of(start + m.start())
                if (ln, lhs) in seen_cc:
                    continue
                rhs, tail = seg[m.end() : m.end() + 120], lhs.rsplit(".", 1)[-1].lstrip("@")
                if tail in vb["nstr"] or _EVENT_RE.search(rhs) or _NUM_LIT_RE.match(rhs):
                    continue
                if tail in vb["str"] or _STR_RHS_RE.search(rhs):
                    seen_cc.add((ln, lhs))
                    out.append(_loop_string_concat_finding(rel, ln, ln, fn, lhs))
    for m in _PREM_RE.finditer(seg):
        s_l, e_l = ln_of(start + m.start()), ln_of(start + m.end())
        out.append(_premature_finding(rel, s_l, e_l, fn, ".ToList().Where(...)"))
    if "ToListAsync" in seg:
        take_pos = ft.start() if (ft := _TAKE_RE.search(seg)) is not None else len(seg)
        sql_bnd = "FromSql" in seg and bool(_SQL_BND_RE.search(ctx.src[start:end]))
        for m in _TOLIST_RE.finditer(seg):
            abs_d, cl = start + m.start(), ctx.pmap.get(start + m.end() - 1)
            aw = _AWAIT_W_RE.match(ctx.clean, cl + 1, end) if cl is not None else None
            if aw is not None:
                s_l, e_l = ln_of(abs_d), ln_of(aw.end())
                out.append(_premature_finding(rel, s_l, e_l, fn, "(await ...ToListAsync()).Where"))
                continue
            if abs_d not in n1_tolist and take_pos >= m.start() and not sql_bnd:
                if _chain_root(ctx.clean, abs_d, start, ctx.pmap, cache) not in vb["bnd"]:
                    ln = ln_of(abs_d)
                    out.append(_unbounded_query_finding(rel, ln, ln, fn, "ToListAsync()"))


def _analyze_csharp(rel_path: str, source: str) -> list[dict[str, Any]]:
    """Analyze C# source for sync-over-async, N+1, HttpClient, concat, and unbounded queries."""
    if not source or not source.strip():
        return []
    clean = _strip_comments_and_mask_strings(source)
    starts, pmap, pst = [0], {}, []
    for lm in _LINE_PAREN_RE.finditer(clean):
        ch, idx = lm.group(0), lm.start()
        if ch == "\n":
            starts.append(idx + 1)
        elif ch == "(":
            pst.append(idx)
        elif pst:
            op = pst.pop()
            pmap[op], pmap[idx] = idx, op
    ctx = _Ctx(rel_path, source, clean, starts, pmap, [])
    init_vb: dict[str, set[str]] = {k: set() for k in ("str", "nstr", "db", "ndb", "bnd")}
    stack: list[_Scope] = [_Scope("root", None, False, False, 0, 0, init_vb)]
    p_depth, seg_s, expect_do = 0, 0, False

    def _eval(s: int, e: int, sc: _Scope, ex: int = 0) -> None:
        if s < e:
            _record_decls(clean[s:e], sc)
            _check_segment(ctx, s, e, sc, ex)

    def _run_stmt(s_s: int, s_e: int) -> None:
        nonlocal expect_do
        if not (text := clean[s_s:s_e].strip() if s_s < s_e else ""):
            return
        cur = stack[-1]
        if expect_do:
            expect_do = False
            if text.startswith("while"):
                lp = clean.find("(", s_s, s_e)
                if (rp := pmap.get(lp) if lp != -1 else None) is not None and rp < s_e:
                    _check_segment(ctx, lp + 1, rp, cur)
                return
        if (arrow := clean.find("=>", s_s, s_e)) != -1:
            lhs = _ATTR_RE.sub("", clean[s_s:arrow]).strip()
            skip = ("return ", "await ", "throw ", "yield ")
            is_loc = lhs.endswith(")") and not lhs.startswith(skip)
            if "=" not in lhs and (cur.kind == "type" or is_loc):
                ids = re.findall(r"[A-Za-z_@]\w*", lhs.split("(", 1)[0])
                mname = ids[-1].lstrip("@") if ids else cur.name
                is_a = bool(re.search(r"\basync\b", lhs))
                esc = cur.spawn("method", mname, is_a, True, 0, cur.paren_depth)
                _record_decls(lhs, esc)
                _check_segment(ctx, arrow + 2, s_e, esc)
                return
        b_s, extra, spans, _ = _peel_prefixes(clean, s_s, s_e, pmap)
        for sp_s, sp_e in spans:
            _eval(sp_s, sp_e, cur)
        _eval(b_s, s_e, cur, extra)

    for m in _STRUCT_RE.finditer(clean):
        ch, pos, c = m.group(0), m.start(), stack[-1]
        if ch in "()":
            p_depth = p_depth + 1 if ch == "(" else max(0, p_depth - 1)
        elif ch == ";":
            if p_depth == c.paren_depth:
                _run_stmt(seg_s, pos)
                seg_s = pos + 1
        elif ch == "{":
            expect_do = False
            if seg_s == pos:
                stack.append(
                    _Scope("block", c.name, c.is_async, c.in_method, c.loop_depth, p_depth, c.vb)
                )
                seg_s = pos + 1
                continue
            b_s, extra, spans, saw_do = _peel_prefixes(clean, seg_s, pos, pmap)
            for sp_s, sp_e in spans:
                _eval(sp_s, sp_e, c)
            rem = clean[b_s:pos]
            kind, name, is_a, in_m = _classify_header(rem, c)
            if kind == "init":
                _eval(b_s, pos, c, extra)
            elif c.kind == "type" and kind == "block":
                _record_decls(rem, c)
            kind = "do_loop" if saw_do and extra > 0 else kind
            reset = kind in {"namespace", "type", "method", "static_ctor"}
            child = c.spawn(kind, name, is_a, in_m, 0 if reset else c.loop_depth + extra, p_depth)
            _record_decls(rem, child)
            stack.append(child)
            seg_s = pos + 1
        else:
            if p_depth == c.paren_depth and seg_s < pos:
                _run_stmt(seg_s, pos)
            expect_do = stack.pop().kind == "do_loop" if len(stack) > 1 else False
            seg_s = pos + 1
    if seg_s < len(clean):
        _run_stmt(seg_s, len(clean))
    return ctx.findings
