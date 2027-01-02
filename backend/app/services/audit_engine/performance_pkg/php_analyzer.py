"""Linear-time PHP performance bottleneck analyzer (Eloquent, PDO, MySQLi, I/O, ReDoS)."""

from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass
from typing import Any

from .findings import (
    _io_in_loop_finding,
    _make_finding,
    _n_plus_one_finding,
    _redos_finding,
    _unbounded_query_finding,
)
from .patterns_and_files import _has_redos_pattern, _is_unbounded_sql_literal

_LEX_RE = re.compile(
    r"""(?P<dq>"[^"\\]*(?:\\.[^"\\]*)*(?:"|\Z))|(?P<sq>'[^'\\]*(?:\\.[^'\\]*)*(?:'|\Z))"""
    r"""|(?P<block>/\*[^*]*(?:\*(?!/)[^*]*)*(?:\*/|\Z))|(?P<line>//[^\n]*)|(?P<hash>\#(?!\[)[^\n]*)"""
    r"""|(?P<hd><<<[ \t]*(?:'(?P<hd_sq>[A-Za-z_]\w*)'|"(?P<hd_dq>[A-Za-z_]\w*)"|(?P<hd_b>[A-Za-z_]\w*))[ \t]*\r?\n)"""
)
_TOK_RE = re.compile(
    r"(?P<op>\?->|->|::|\.=|=>|==|!=|<=|>=|=)|(?P<var>\$[A-Za-z_]\w*)"
    r'|(?P<ident>\\?[A-Za-z_]\w*(?:\\[A-Za-z_]\w*)*)|(?P<num>\d+)|(?P<str>")|(?P<punct>[{}():;,\[\]])'
)
_DQ_ESC, _SQ_ESC = re.compile(r'\\([\\"nrt$])'), re.compile(r"\\([\\'])")
_DQ_MAP = {"\\": "\\", '"': '"', "n": "\n", "r": "\r", "t": "\t", "$": "$"}
_PCRE_PAIRS = {"(": ")", "[": "]", "{": "}", "<": ">"}
_LHS_RE = re.compile(r"(\$[A-Za-z_]\w*(?:(?:->|\?->)[A-Za-z_]\w*|\[[^\]\n]{0,32}\])*)\s*$")

_NON_MODELS = set(
    "arr str config env session cookie cache request input route app log event gate auth validator "
    "view response redirect storage file carbon datetime collection helper utils json math redis "
    "queue mail http url hash crypt lang trans blade schema migration factory assert self static parent".split()
)
_NON_DB = set(
    "request req response res cache session config cfg env collection items list arr array rows "
    "results data client http guzzle container app map set str string carbon date cookie header validator log".split()
)
_DB_DIRECT = {"select", "selectone", "insert", "update", "delete", "statement", "unprepared"}
_ELQ_DIRECT = set(
    "find findorfail first firstorfail firstwhere create firstorcreate updateorcreate destroy count exists".split()
)
_QB_M = set(
    "query where wherein wherenot wherenotin wherenull wherenotnull wherehas with withcount select "
    "orderby orderbydesc groupby latest oldest join leftjoin rightjoin limit take from table".split()
)
_ELQ_TERM = set(
    "get first firstorfail find findorfail value pluck count exists doesntexist update delete "
    "forcedelete paginate simplepaginate cursorpaginate insert insertgetid upsert sum avg min max".split()
)
_BOUND = set(
    "limit take forpage paginate simplepaginate cursorpaginate first firstorfail find findorfail "
    "chunk chunkbyid cursor lazy lazybyid".split()
)
_PDO_SQL = {"query", "prepare", "execute_query", "multi_query", "real_query", "select", "selectone"}
_PDO_DB = _PDO_SQL | set(
    "exec execute insert update delete find findby findoneby findbyid findorfail first get table".split()
)
_PROC_DB = set(
    "mysqli_query mysqli_prepare mysqli_execute_query mysqli_multi_query mysqli_real_query "
    "pg_query pg_query_params pg_prepare mysql_query".split()
)
_PROC_STMT = {"mysqli_execute", "mysqli_stmt_execute", "pg_execute"}
_LOOP_IO = {
    **dict.fromkeys(("curl_exec", "fsockopen", "pfsockopen", "stream_socket_client"), "network"),
    **dict.fromkeys(("file_put_contents", "fopen", "readfile"), "file"),
    **dict.fromkeys(
        ("exec", "shell_exec", "system", "passthru", "proc_open", "popen"), "subprocess"
    ),
}
_HTTP_M = {"get", "post", "put", "patch", "delete", "head", "send"}
_PREG_F = set(
    "preg_match preg_match_all preg_replace preg_replace_callback preg_split preg_grep preg_filter".split()
)
_UNIQUE = {"id", "uuid", "email", "slug", "username", "pk", "code", "token"}
_REL_SKIP = tuple("get set to as is has make build create parse format render send".split())
_DB_RECV_RE = re.compile(
    r"(?:^|_)(?:pdo|db|dbh|conn(?:ection)?|mysqli|sqlite|sql|entity_?manager|repo(?:sitory)?|dao|database|model)$"
    r"|^em$|(?<=[a-z])(?:Pdo|Db|Dbh|Conn|Connection|Mysqli|Sqlite|EntityManager|Repo|Repository|Dao|Database|Model)$"
)
_STMT_RE = re.compile(r"(?:^|_)(?:stmt|statement)$|^sth$|^prepared$|(?<=[a-z])(?:Stmt|Statement)$")
_QB_RE = re.compile(r"(?:^|_)(?:query|qb|query_?builder|builder)$|(?<=[a-z])(?:Query|Builder)$")
_URL_VAR_RE = re.compile(r"(?:url|uri|endpoint|webhook|href|api_?url|remote)", re.I)
_URL_SCHEME_RE = re.compile(r"(?:https?|ftps?)://", re.I)
_Tok = tuple[str, str, int, int]
_Link = tuple[str, int, int | None, int | None]


@dataclass
class _Ctx:
    rel: str
    toks: list[_Tok]
    strs: dict[int, str]
    mp: dict[int, int]
    lns: list[int]
    vars: dict[str, str]
    out: list[dict[str, Any]]
    fn: str | None = None
    depth: int = 0

    def ln(self, off: int) -> int:
        return bisect_right(self.lns, off)

    def n1(self, s: int, e: int, d: str) -> None:
        self.out.append(_n_plus_one_finding(self.rel, s, e, self.fn, d, self.depth))

    def unb(self, s: int, e: int, d: str) -> None:
        self.out.append(_unbounded_query_finding(self.rel, s, e, self.fn, d))

    def io(self, s: int, e: int, d: str, k: str) -> None:
        self.out.append(_io_in_loop_finding(self.rel, s, e, self.fn, d, k))

    def args(self, op: int, cp: int) -> list[tuple[int, int]]:
        res, cur, k = [], op + 1, op + 1
        while k < cp:
            tk = self.toks[k][1]
            if tk in {"(", "[", "{"} and k in self.mp:
                k = self.mp[k] + 1
                continue
            if tk == ",":
                res.append((cur, k))
                cur = k + 1
            k += 1
        return [*res, (cur, cp)] if cur < cp else res

    def text(self, s: int, e: int) -> str | None:
        parts, tot = [], 0
        for k, t, off, _ in self.toks[s : min(e, s + 32)]:
            v = self.strs.get(off) if k == "str" else self.vars.get(t) if k == "var" else None
            if v is not None:
                parts.append(v)
                if (tot := tot + len(v)) > 2048:
                    break
        return "".join(parts) if parts else None

    def chain(self, si: int) -> list[_Link]:
        links, toks, n, k = [], self.toks, len(self.toks), si + 1
        while k + 1 < n and toks[k][1] in {"::", "->", "?->"} and toks[k + 1][0] == "ident":
            name, off, nxt = toks[k + 1][1], toks[k + 1][2], k + 2
            is_c = nxt < n and toks[nxt][1] == "("
            cp = self.mp.get(nxt) if is_c else None
            links.append((name, off, nxt if cp else None, cp))
            if is_c and cp is None:
                break
            k = cp + 1 if cp is not None else nxt
        return links

    def check_get(self, links: list[_Link], calls: list[str], s: int, e: int, d: str) -> None:
        if "get" not in calls or any(m in _BOUND for m in calls):
            return
        for name, _, op, cp in links:
            if name.lower() == "where" and op is not None and cp is not None:
                al = self.args(op, cp)
                col = self.text(*al[0]) if len(al) in {2, 3} else None
                if col and col.strip().strip("`\"'").rsplit(".", 1)[-1].lower() in _UNIQUE:
                    if len(al) == 2 or (self.text(*al[1]) or "").strip() == "=":
                        return
        self.unb(s, e, d)

    def check_sql(self, op: int, cp: int, idx: int, s: int, e: int, d: str) -> None:
        al = self.args(op, cp)
        sql = self.text(*al[idx]) if idx < len(al) else None
        if sql and len(sql) <= 2048:
            up = sql.upper()
            if (
                "SELECT" in up
                and "FROM" in up
                and up.count("SELECT") <= 8
                and up.count("WHERE") <= 8
            ):
                if _is_unbounded_sql_literal(sql):
                    self.unb(s, e, d)


def _lex_php(source: str) -> tuple[str, dict[int, str]]:
    """Strip PHP comments and mask string interiors in O(N), preserving offsets and newlines."""
    out: list[str] = []
    strs: dict[int, str] = {}
    pos, n = 0, len(source)
    _bl = re.compile(r"[^\n]").sub

    while pos < n and (m := _LEX_RE.search(source, pos)) is not None:
        s, e, kind = m.start(), m.end(), m.lastgroup or ""
        if s > pos:
            out.append(source[pos:s])
        if kind in {"block", "line", "hash"}:
            seg = source[s:e]
            out.append(" " * len(seg) if "\n" not in seg else _bl(" ", seg))
            pos = e
            continue
        if kind in {"dq", "sq"}:
            raw, q = source[s:e], '"' if kind == "dq" else "'"
            body = raw[1:-1] if len(raw) >= 2 and raw.endswith(q) else raw[1:]
            strs[s] = (
                _DQ_ESC.sub(lambda x: _DQ_MAP[x.group(1)], body)
                if kind == "dq"
                else _SQ_ESC.sub(r"\1", body)
            )
            end_pos = e
        else:
            hd = m.group("hd_sq") or m.group("hd_dq") or m.group("hd_b") or ""
            cm = re.compile(rf"(?m)^[ \t]*{re.escape(hd)}(?=[;,\)\s]|$)").search(source, e)
            end_pos, body = (cm.end(), source[e : cm.start()]) if cm else (n, source[e:n])
            strs[s] = body if m.group("hd_sq") else _DQ_ESC.sub(lambda x: _DQ_MAP[x.group(1)], body)
        seg = source[s + 1 : end_pos]
        out.append('"' + (" " * len(seg) if "\n" not in seg else _bl(" ", seg)))
        pos = end_pos
    if pos < n:
        out.append(source[pos:])
    return "".join(out), strs


def _extract_pcre(raw_pat: str) -> str:
    s = raw_pat.lstrip()
    if len(s) < 2 or s[0].isalnum() or s[0] in {"\\", " ", "\t", "\n", "\r"}:
        return s
    close_d, idx = _PCRE_PAIRS.get(s[0], s[0]), len(s) - 1
    while idx > 0 and s[idx].isascii() and s[idx].isalpha():
        idx -= 1
    if idx <= 0 or s[idx] != close_d:
        return s
    bs = len(s[:idx]) - len(s[:idx].rstrip("\\"))
    return s if bs % 2 == 1 else s[1:idx]


def _check_static(ctx: _Ctx, idx: int) -> None:
    if not (links := ctx.chain(idx)):
        return
    cls = ctx.toks[idx][1].rsplit("\\", 1)[-1]
    cls_l, ln, end = cls.lower(), ctx.ln(ctx.toks[idx][2]), ctx.ln(links[-1][1])
    calls = [n.lower() for n, _, op, _ in links if op is not None]
    fn0, _, op0, cp0 = links[0]
    f0 = fn0.lower()
    if cls_l == "db" and op0 is not None and cp0 is not None:
        if f0 in _DB_DIRECT:
            if ctx.depth >= 1:
                ctx.n1(ln, end, f"{cls}::{fn0}")
            if f0 in {"select", "selectone"}:
                ctx.check_sql(op0, cp0, 0, ln, end, f"{cls}::{fn0}")
        elif f0 in {"table", "query"}:
            if ctx.depth >= 1 and (t := next((m for m in calls[1:] if m in _ELQ_TERM), None)):
                ctx.n1(ln, end, f"{cls}::{fn0}()->{t}")
            ctx.check_get(links, calls, ln, end, f"{cls}::{fn0}()->get()")
    elif cls_l == "http" and ctx.depth >= 1:
        if nm := next((m for m in calls if m in _HTTP_M), None):
            ctx.io(ln, end, f"{cls}::{nm}", "network")
    elif cls and cls[0].isupper() and cls_l not in _NON_MODELS:
        if f0 == "all" and op0 is not None:
            ctx.unb(ln, end, f"{cls}::all()")
            if ctx.depth >= 1:
                ctx.n1(ln, end, f"{cls}::all")
            return
        t = next((m for m in calls[1:] if m in _ELQ_TERM), None)
        is_d, is_b = op0 is not None and f0 in _ELQ_DIRECT, f0 in _QB_M
        if ctx.depth >= 1 and (is_d or (is_b and t)):
            ctx.n1(ln, end, f"{cls}::{fn0}" if is_d else f"{cls}::{fn0}()->{t}")
        if is_b:
            ctx.check_get(links, calls, ln, end, f"{cls}::...->get()")


def _check_instance(ctx: _Ctx, idx: int) -> None:
    links, pi, parts = ctx.chain(idx), 0, [ctx.toks[idx][1]]
    while pi < len(links) and links[pi][2] is None:
        parts.append(links[pi][0])
        pi += 1
    if not (clinks := links[pi:]):
        return
    recv, tail = "->".join(parts), parts[-1].lstrip("$")
    ln, end = ctx.ln(ctx.toks[idx][2]), ctx.ln(clinks[-1][1])
    calls = [n.lower() for n, _, op, _ in clinks if op is not None]
    fn0, _, op0, cp0 = clinks[0]
    f0, has_qb = fn0.lower(), any(m in _QB_M for m in calls)
    if _DB_RECV_RE.search(tail):
        if f0 in _PDO_SQL and op0 is not None and cp0 is not None:
            ctx.check_sql(op0, cp0, 0, ln, end, f"{recv}->{fn0}")
        if ctx.depth >= 1 and (f0 in _PDO_DB or (has_qb and any(m in _ELQ_TERM for m in calls))):
            ctx.n1(ln, end, f"{recv}->{fn0}")
        if has_qb:
            ctx.check_get(clinks, calls, ln, end, f"{recv}->...->get()")
    elif _STMT_RE.search(tail) and ctx.depth >= 1 and f0 == "execute":
        ctx.n1(ln, end, f"{recv}->execute")
    elif (_QB_RE.search(tail) or has_qb) and tail.lower() not in _NON_DB:
        if ctx.depth >= 1 and (t := next((m for m in calls if m in _ELQ_TERM), None)):
            ctx.n1(ln, end, f"{recv}->{t}")
        ctx.check_get(clinks, calls, ln, end, f"{recv}->...->get()")
    elif ctx.depth >= 1 and len(clinks) >= 2 and tail.lower() not in _NON_DB:
        c1 = clinks[1][0]
        if op0 is not None and cp0 == op0 + 1 and not f0.startswith(_REL_SKIP):
            if c1.lower() in {"get", "first", "firstorfail", "count", "exists"}:
                ctx.n1(ln, end, f"{recv}->{fn0}()->{c1}")


def _check_func(ctx: _Ctx, idx: int) -> None:
    if (cp := ctx.mp.get(idx + 1)) is None:
        return
    fname, al = ctx.toks[idx][1].lstrip("\\").lower(), ctx.args(idx + 1, cp)
    ln, end = ctx.ln(ctx.toks[idx][2]), ctx.ln(ctx.toks[cp][2])
    if fname in _PROC_DB:
        if ctx.depth >= 1:
            ctx.n1(ln, end, fname)
        si = 0 if fname == "mysql_query" or (fname == "pg_query" and len(al) == 1) else 1
        ctx.check_sql(idx + 1, cp, si, ln, end, fname)
    elif fname in _PROC_STMT and ctx.depth >= 1:
        ctx.n1(ln, end, fname)
    elif ctx.depth >= 1 and fname in _LOOP_IO:
        ctx.io(ln, end, fname, _LOOP_IO[fname])
    elif ctx.depth >= 1 and fname == "file_get_contents":
        a0, a1 = al[0] if al else (0, 0)
        sub = ctx.toks[a0 : min(a1, a0 + 16)]
        net = bool(al) and (
            bool(_URL_SCHEME_RE.search(ctx.text(a0, a1) or ""))
            or any(t[0] == "var" and _URL_VAR_RE.search(t[1]) for t in sub)
        )
        ctx.io(ln, end, fname, "network" if net else "file")
    elif fname in _PREG_F and al:
        a0, a1 = al[0]
        ft = ctx.toks[a0] if a0 < a1 else None
        pats: list[str] = []
        if ft and (ft[1] == "[" or (ft[0] == "ident" and ft[1].lower() == "array")):
            for tk, tx, of, _ in ctx.toks[a0 : min(a1, a0 + 128)]:
                if tk in {"str", "var"}:
                    pats.append(ctx.strs.get(of, "") if tk == "str" else ctx.vars.get(tx, ""))
        elif r := ctx.text(a0, a1):
            pats.append(r)
        if any(_has_redos_pattern(_extract_pcre(p)) for p in pats if p):
            ctx.out.append(_redos_finding(ctx.rel, ln, end, ctx.fn, fname))


def _analyze_php(rel_path: str, source: str) -> list[dict[str, Any]]:
    """Analyze PHP source code for performance bottlenecks in linear time."""
    if not source or not source.strip():
        return []
    masked, strs = _lex_php(source)
    toks: list[_Tok] = [
        (m.lastgroup or "", m.group(), m.start(), m.end()) for m in _TOK_RE.finditer(masked)
    ]
    if not toks:
        return []
    mp: dict[int, int] = {}
    b_stk: list[tuple[str, int]] = []
    for idx, tk in enumerate(toks):
        if tk[1] in {"(", "[", "{"}:
            b_stk.append((_PCRE_PAIRS[tk[1]], idx))
        elif tk[1] in {")", "]", "}"} and b_stk and b_stk[-1][0] == tk[1]:
            mp[b_stk.pop()[1]] = idx
    lns = [0] + [m.start() + 1 for m in re.finditer("\n", source)]
    ctx = _Ctx(rel_path, toks, strs, mp, lns, {}, [])
    stk: list[tuple[str, bool, str | None, int]] = []
    lp_starts: dict[int, bool] = {}
    pend_fn: str | None = None
    exp_dw, pd, n = False, 0, len(toks)

    for i, (kind, text, off, _) in enumerate(toks):
        prev, was_do = toks[i - 1][1] if i > 0 else "", exp_dw
        exp_dw = False
        if i in lp_starts:
            is_do = lp_starts[i]
            if text == "{" or (text == ":" and not is_do):
                tag = "do" if is_do else ("alt" if text == ":" else "brace")
                stk.append((tag, True, None, ctx.depth))
                ctx.depth += 1
                continue
            if text == ";" and not is_do:
                continue
            stk.append(("single", True, None, ctx.depth))
            ctx.depth += 1
        if kind == "punct":
            if text in {"(", ")"}:
                pd = pd + 1 if text == "(" else max(0, pd - 1)
            elif text == "{":
                stk.append(
                    ("fn" if pend_fn else "brace", False, ctx.fn if pend_fn else None, ctx.depth)
                )
                if pend_fn is not None:
                    ctx.fn, pend_fn, ctx.depth, ctx.vars = pend_fn, None, 0, {}
            elif (text == "}" and stk) or (text == ";" and pd == 0):
                if text == "}":
                    sk, is_l, sfn, sd = stk.pop()
                    if sk == "fn":
                        ctx.fn, ctx.depth, ctx.vars = sfn, sd, {}
                    elif is_l:
                        ctx.depth, exp_dw = max(0, ctx.depth - 1), sk == "do"
                else:
                    pend_fn = None
                while stk and stk[-1][0] == "single":
                    stk.pop()
                    ctx.depth = max(0, ctx.depth - 1)
            continue
        if kind == "ident" and prev not in {"->", "?->", "::"}:
            low = text.lower()
            if low == "function":
                if i + 2 < n and toks[i + 1][0] == "ident" and toks[i + 2][1] == "(":
                    pend_fn = toks[i + 1][1]
                continue
            if low in {"for", "foreach", "while"}:
                if not (low == "while" and was_do) and i + 1 in mp and toks[i + 1][1] == "(":
                    lp_starts[mp[i + 1] + 1] = False
                continue
            if low == "do":
                lp_starts[i + 1] = True
                continue
            if low in {"endfor", "endforeach", "endwhile"}:
                while stk:
                    sk, is_l, _, _ = stk.pop()
                    ctx.depth = max(0, ctx.depth - 1) if is_l else ctx.depth
                    if sk == "alt":
                        break
                continue
        if kind == "var" and i + 2 < n and toks[i + 1][1] == "=":
            if toks[i + 2][0] == "str" and len(v := strs.get(toks[i + 2][2], "")) <= 2048:
                ctx.vars[text] = v
            else:
                ctx.vars.pop(text, None)
        if kind == "op" and text == ".=" and ctx.depth >= 1:
            m = _LHS_RE.search(masked[max(0, off - 64) : off])
            t, ln = m.group(1) if m else "$str", ctx.ln(off)
            ctx.out.append(
                _make_finding(
                    rule_id="perf-loop-string-concat",
                    vulnerability_type="loop_string_concat",
                    category="algorithmic",
                    severity="medium",
                    title=f"String concatenation inside loop ({t} .= ...)",
                    title_zh=f"循环内字符串拼接（{t} .= ...）",
                    file_path=rel_path,
                    line_start=ln,
                    line_end=ln,
                    symbol_name=ctx.fn,
                    summary=f"Repeated string concatenation into '{t}' inside a loop causes quadratic copying.",
                    bottleneck_kind="quadratic_string_concat",
                    complexity_before="O(N^2)",
                    complexity_after="O(N)",
                    expected_gain="Avoids repeated allocations and copying on large iterations.",
                    remediation="Accumulate fragments in an array ($parts[] = ...) and join once with implode() after the loop.",
                )
            )
        elif i + 1 < n and prev not in {"::", "->", "?->"}:
            nxt = toks[i + 1][1]
            if kind == "ident" and i + 2 < n and nxt == "::":
                _check_static(ctx, i)
            elif kind == "var" and i + 2 < n and nxt in {"->", "?->"}:
                _check_instance(ctx, i)
            elif kind == "ident" and nxt == "(" and prev not in {"function", "new"}:
                _check_func(ctx, i)
    return ctx.out
