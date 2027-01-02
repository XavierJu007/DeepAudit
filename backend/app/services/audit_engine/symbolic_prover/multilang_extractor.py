"""Bounded multi-language structural guard and transform extractor."""

from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass, field, replace
from typing import Any, Literal

from .models import _NEGATE_CMP, ConstraintPredicate, PathConstraintSet
from .regex_engine import _split_top_level_alt_spans

_ID = r"(?<![A-Za-z0-9_$])[A-Za-z_$]\w*"
_REC = rf"({_ID}|(?<=\)))"
_STR = (
    r'(?:@"[^"]*(?:""[^"]*)*"|"""[^"]*(?:"(?!"")[^"]*)*"""|'
    r'r#"[^"]*(?:"(?!#)[^"]*)*"#|r"[^"]*"|`[^`]*`|'
    r'(?<!\\)"[^"\\]*(?:\\.[^"\\]*)*"|(?<!\\)\'[^\'\\]*(?:\\.[^\'\\]*)*\')'
)
_RX = r"(?<![A-Za-z0-9_$\\])/([^/\\\n]*(?:\\.[^/\\\n]*)*)/([a-zA-Z]*)"
_PHP_RX = (
    r'(?:"/([^/"\\\n]*(?:\\.[^/"\\\n]*)*)/([a-zA-Z]*)"|'
    r"'/([^/'\\\n]*(?:\\.[^/'\\\n]*)*)/([a-zA-Z]*)')"
)
_KT_O = (
    r"(?:RegexOption\.[A-Z_]+(?:\s*(?:\||,)\s*RegexOption\.[A-Z_]+)*|"
    r"setOf\(\s*RegexOption\.[A-Z_]+(?:\s*,\s*RegexOption\.[A-Z_]+)*\s*\))"
)
_CS_O = r"RegexOptions\.[A-Za-z_]+(?:\s*\|\s*RegexOptions\.[A-Za-z_]+)*"
_JV_O = r"Pattern\.[A-Z_]+(?:\s*\|\s*Pattern\.[A-Z_]+)*"
_UNESC = {"\\": "\\", '"': '"', "'": "'", "n": "\n", "r": "\r", "t": "\t", "0": "\x00"}
_FLAGS: dict[str, tuple[tuple[str, str], ...]] = {
    "csharp": (("IgnoreCase", "i"), ("Multiline", "m"), ("Singleline", "s")),
    "kotlin": (("IGNORE_CASE", "i"), ("MULTILINE", "m"), ("DOT_MATCHES_ALL", "s")),
    "java": (("CASE_INSENSITIVE", "i"), ("MULTILINE", "m"), ("DOTALL", "s")),
    "ruby": (("i", "i"), ("m", "s")),
}


def _sp_re(methods: str, go_fn: str, php_fn: str) -> re.Pattern[str]:
    return re.compile(
        rf"{_REC}\.(?:{methods})\(\s*({_STR})(?:\s*,\s*StringComparison\.([A-Za-z_]+))?\s*\)|"
        rf"\bstrings\.{go_fn}\(\s*([A-Za-z_]\w*)\s*,\s*({_STR})\s*\)|"
        rf"\b{php_fn}\(\s*(\$[A-Za-z_]\w*)\s*,\s*({_STR})\s*\)"
    )


_MULTILANG_LEN_RE = re.compile(
    rf"(?:\blen\(\s*([A-Za-z_$]\w*)\s*\)|({_ID})\.(?:[Ll]ength(?:\(\))?|len\(\))|"
    r"\bstrlen\(\s*(\$[A-Za-z_]\w*)\s*\))\s*(<=|>=|<|>|===|==)\s*(-?\d+)"
)
_MULTILANG_STARTS_RE = _sp_re(r"[Ss]tart(?:sWith|s_with|_with\?)", "HasPrefix", "str_starts_with")
_MULTILANG_ENDS_RE = _sp_re(r"[Ee]ndsWith|ends_with|end_with\?", "HasSuffix", "str_ends_with")
_MULTILANG_INCLUDES_RE = _sp_re(r"includes|[Cc]ontains|include\?", "Contains", "str_contains")
_MULTILANG_REPLACE_RE = re.compile(
    rf"{_REC}\.(replaceAll|replaceFirst|replace_all|replace|Replace|replacen|gsub!?|sub!?)"
    rf"\(\s*({_STR})\s*,\s*({_STR})(?:\s*,\s*(-?\d+))?\s*\)|"
    rf"\bstrings\.(Replace(?:All)?)\(\s*([A-Za-z_]\w*)\s*,\s*({_STR})\s*,\s*({_STR})"
    rf"(?:\s*,\s*(-?\d+))?\s*\)|\bstr_replace\(\s*({_STR})\s*,\s*({_STR})\s*,\s*(\$[A-Za-z_]\w*)\s*\)"
)
_REGEX_REPLACE_RE = re.compile(
    rf"\bpreg_replace\(\s*{_PHP_RX}\s*,\s*({_STR})\s*,\s*(\$[A-Za-z_]\w*)(?:\s*,\s*(-?\d+))?\s*\)|"
    rf"{_REC}\.(gsub!?|sub!?)\(\s*{_RX}\s*,\s*({_STR})\s*\)|"
    rf"{_REC}\.replace\(\s*Regex\(\s*({_STR})(?:\s*,\s*({_KT_O}))?\s*\)\s*,\s*({_STR})\s*\)|"
    rf"{_REC}\.replace\(\s*{_RX}\s*,\s*({_STR})\s*\)|"
    rf"\b(?:System\.Text\.RegularExpressions\.)?Regex\.Replace\(\s*([A-Za-z_]\w*)\s*,\s*"
    rf"({_STR})\s*,\s*({_STR})(?:\s*,\s*({_CS_O}))?\s*\)"
)
_JS_REGEX_TEST_RE = re.compile(rf"{_RX}\.test\(\s*([A-Za-z_$]\w*)\s*\)")
_JAVA_PATTERN_MATCHES_RE = re.compile(
    rf"\bPattern\.matches\(\s*({_STR})\s*,\s*([A-Za-z_]\w*)\s*\)|"
    rf"\bPattern\.compile\(\s*({_STR})(?:\s*,\s*({_JV_O}))?\s*\)\.matcher\(\s*([A-Za-z_]\w*)\s*\)"
    rf"\.(matches|find)\(\s*\)|{_REC}\.matches\(\s*({_STR})\s*\)"
)
_GO_REGEX_MATCH_RE = re.compile(rf"\bregexp\.MatchString\(\s*({_STR})\s*,\s*([A-Za-z_]\w*)\s*\)")
_PHP_PREG_MATCH_RE = re.compile(rf"\bpreg_match\(\s*{_PHP_RX}\s*,\s*(\$[A-Za-z_]\w*)")
_CS_REGEX_RE = re.compile(
    rf"\b(?:System\.Text\.RegularExpressions\.)?Regex\.IsMatch\(\s*([A-Za-z_]\w*)\s*,\s*({_STR})"
    rf"(?:\s*,\s*({_CS_O}))?(?:\s*,\s*TimeSpan\.[A-Za-z_]+\([^()\n]{{1,32}}\))?\s*\)|"
    rf"\bnew\s+(?:System\.Text\.RegularExpressions\.)?Regex\(\s*({_STR})(?:\s*,\s*({_CS_O}))?\s*\)"
    rf"\.IsMatch\(\s*([A-Za-z_]\w*)\s*\)"
)
_CS_URI_RE = re.compile(
    r"\b(?:System\.)?Uri\.TryCreate\(\s*([A-Za-z_]\w*)\s*,\s*UriKind\."
    r"(Absolute|RelativeOrAbsolute|Relative)\s*,\s*out\s+(?:[A-Za-z_]\w*\??\s+)?[A-Za-z_]\w*\s*\)"
)
_RUBY_REGEX_RE = re.compile(
    rf"{_REC}\.(match\??)\(\s*(?:{_RX}|({_STR}))\s*\)|{_RX}\.(match\??)\(\s*([A-Za-z_]\w*)\s*\)|"
    rf"\bRegexp\.new\(\s*({_STR})\s*\)\.(match\??)\(\s*([A-Za-z_]\w*)\s*\)|"
    rf"\b([A-Za-z_]\w*)\s*(=~|!~)\s*{_RX}|(?:^|(?<=[\s(!&|])){_RX}\s*(=~|!~)\s*([A-Za-z_]\w*)"
)
_RUST_REGEX_RE = re.compile(
    rf"\bRegex::new\(\s*({_STR})\s*\)(?:\?|\.(?:unwrap\(\s*\)|expect\(\s*{_STR}\s*\)))?"
    rf"\.is_match\(\s*&?\s*([A-Za-z_]\w*)(?:\.as_str\(\s*\))?\s*\)"
)
_KOTLIN_REGEX_RE = re.compile(
    rf"{_REC}\.(matches|contains)\(\s*(?:Regex\(\s*({_STR})(?:\s*,\s*({_KT_O}))?\s*\)|"
    rf"({_STR})\.toRegex\(\s*\))\s*\)|(?:\bRegex\(\s*({_STR})(?:\s*,\s*({_KT_O}))?\s*\)|"
    rf"({_STR})\.toRegex\(\s*\))\.(matches|containsMatchIn)\(\s*([A-Za-z_]\w*)\s*\)"
)
_COMPILED_RE_DECL_RE = re.compile(
    rf"\b(?:let\s+(?:mut\s+)?|static\s+|const\s+)([A-Za-z_]\w*)(?:\s*:[^=\n]{{1,64}})?\s*=\s*"
    rf"(?:Lazy::new\(\s*\|\|\s*)?Regex::new\(\s*({_STR})\s*\)|"
    rf"\b(?:var|(?:static\s+)?(?:readonly\s+)?Regex)\s+([A-Za-z_]\w*)\s*=\s*"
    rf"new\s+(?:System\.Text\.RegularExpressions\.)?Regex\(\s*({_STR})(?:\s*,\s*({_CS_O}))?\s*\)|"
    rf"\b(?:val|var)\s+([A-Za-z_]\w*)\s*=\s*Regex\(\s*({_STR})(?:\s*,\s*({_KT_O}))?\s*\)|"
    rf"\b([A-Za-z_]\w*)\s*:?=\s*regexp\.(?:Must)?Compile\(\s*({_STR})\s*\)|"
    rf"\b(?:(?:final\s+)?Pattern|var)\s+([A-Za-z_]\w*)\s*=\s*Pattern\.compile\(\s*({_STR})"
    rf"(?:\s*,\s*({_JV_O}))?\s*\)|\b([A-Za-z_]\w*)\s*=\s*(?:{_RX}|Regexp\.new\(\s*({_STR})\s*\))"
)
_COMPILED_RE_USE_RE = re.compile(
    r"\b([A-Za-z_]\w*)\.is_match\(\s*&?\s*([A-Za-z_]\w*)(?:\.as_str\(\s*\))?\s*\)|"
    r"\b([A-Za-z_]\w*)\.(?:IsMatch|MatchString)\(\s*([A-Za-z_]\w*)\s*\)|"
    r"\b([A-Za-z_]\w*)\.matcher\(\s*([A-Za-z_]\w*)\s*\)\.(matches|find)\(\s*\)|"
    r"\b([A-Za-z_]\w*)\.(matches|containsMatchIn|match\??)\(\s*([A-Za-z_]\w*)\s*\)"
)
_MULTILANG_INT_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*([*+\-%])\s*([A-Za-z_]\w*|\d+)\b"
)
_MULTILANG_INT_CMP_RE = re.compile(r"\b([A-Za-z_]\w*)\s*(<=|>=|<|>|==)\s*(-?\d+)\b")


@dataclass(slots=True)
class _State:
    code: str
    lang: str
    preds: list[tuple[int, ConstraintPredicate]] = field(default_factory=list)
    trans: list[tuple[int, ConstraintPredicate]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    spans: list[tuple[int, int]] = field(default_factory=list)
    has_unsupported: bool = False

    def pred(
        self, pos: int, k: str, v: str, val: Any, op: str = "", fl: str = "", neg: bool = False
    ) -> None:
        raw = self.code[pos : pos + 64]
        self.preds.append((pos, ConstraintPredicate("", k, v, val, op, fl, neg, raw)))

    def tr(self, pos: int, k: str, v: str, old: str, new: str) -> None:
        raw = f"{v}.replace({old!r}, {new!r})"
        self.trans.append((pos, ConstraintPredicate("", k, v, {"old": old, "new": new}, raw=raw)))


def _dec(lit: str) -> str:
    if lit.startswith('@"'):
        return lit[2:-1].replace('""', '"')
    if lit.startswith(('"""', 'r#"')):
        return lit[3 : -3 if lit.startswith('"""') else -2]
    if lit.startswith(('r"', "`")):
        return lit[2 if lit.startswith('r"') else 1 : -1]
    return re.sub(r"\\(.)", lambda m: _UNESC.get(m.group(1), m.group(0)), lit[1:-1])


def _slash(pat: str) -> str:
    return re.sub(r"\\(.)", lambda m: "/" if m.group(1) == "/" else m.group(0), pat)


def _lit_branch(b: str) -> str | None:
    out, i, n = [], 0, len(b)
    while i < n:
        if b[i] == "\\":
            if i + 1 >= n or b[i + 1] in "dDwWsSbBAZzPpKkGgRX123456789":
                return None
            out.append(_UNESC.get(b[i + 1], b[i + 1]))
            i += 2
        elif b[i] in ".^$*+?{}[]()|":
            return None
        else:
            out.append(b[i])
            i += 1
    return "".join(out) or None


def _replace_lits(pat: str) -> list[str] | None:
    if not pat:
        return None
    if len(pat) >= 3 and pat[0] == "[" and pat[-1] == "]" and not pat.startswith("[^"):
        chars: list[str] = []
        i, end = 1, len(pat) - 1
        while i < end and len(chars) <= 8:
            ch = pat[i]
            if ch == "\\":
                if i + 1 >= end or pat[i + 1] in "dDwWsS":
                    return None
                ch, i = _UNESC.get(pat[i + 1], pat[i + 1]), i + 2
            elif ch == "-" and chars and i + 1 < end:
                return None
            else:
                i += 1
            chars.append(ch)
        return chars if 0 < len(chars) <= 8 else None
    spans = _split_top_level_alt_spans(pat, 0, len(pat))
    br = [pat] if spans is None else ([pat[s:e] for s, e in spans] if len(spans) <= 6 else [])
    lits = [_lit_branch(b) for b in br]
    return [x for x in lits if x is not None] if lits and all(lits) else None


def _flags(opts: str | None, flv: str) -> str:
    return "".join(fl for tok, fl in _FLAGS[flv] if tok in opts) if opts else ""


def _skip_ws(code: str, i: int) -> int:
    while i >= 0 and code[i] in " \t":
        i -= 1
    return i


def _rec(code: str, rec: str, start: int) -> tuple[str, int] | None:
    if rec not in {"", ")"}:
        return rec, start
    i = start - 1 if rec == "" else start
    for step in range(16):
        if (i := _skip_ws(code, i)) < 0:
            return None
        if code[i] == ")":
            depth, steps, i = 1, 0, i - 1
            while i >= 0 and depth > 0 and steps < 512:
                depth += 1 if code[i] == ")" else (-1 if code[i] == "(" else 0)
                i, steps = i - 1, steps + 1
            if depth != 0:
                return None
            i = _skip_ws(code, i)
        elif step == 0 or not (code[i].isalnum() or code[i] in "_$"):
            return None
        e_id = i + 1
        while i >= 0 and (code[i].isalnum() or code[i] in "_$"):
            i -= 1
        ident = code[i + 1 : e_id]
        if not ident or ident[0].isdigit() or ident in {"Regex", "Pattern", "Regexp"}:
            return None
        if (i := _skip_ws(code, i)) < 0 or code[i] != ".":
            return ident, e_id - len(ident)
        i -= 1
    return None


_TAIL_NEG_RE = re.compile(
    r"^(?:===?\s*(?:false|False|nil|None)|is\s+(?:False|None)|!==?\s*(?:true|True))\b"
)


def _has_tail_neg(code: str, end: int) -> bool:
    return bool(_TAIL_NEG_RE.match(code[end : end + 24].lstrip(" \t")))


def _is_neg(code: str, start: int, end: int, *, allow_not: bool = False) -> bool:
    tail_neg = _has_tail_neg(code, end)
    i = _skip_ws(code, start - 1)
    if i >= 0 and code[i] == "(":
        tail = code[end:].lstrip(" \t")
        if tail.startswith(")"):
            i = _skip_ws(code, i - 1)
        elif tail_neg and ")" in tail[:28]:
            i = _skip_ws(code, i - 1)
        else:
            return tail_neg
    pref_neg = False
    if i >= 0 and code[i] == "!":
        bangs = 0
        while i >= 0 and code[i] == "!":
            bangs, i = bangs + 1, i - 1
        pref_neg = (i < 0 or not (code[i].isalnum() or code[i] == "_")) and (bangs % 2) == 1
    elif allow_not and i >= 2 and code[i - 2 : i + 1] == "not":
        b = i - 3
        no_id = b < 0 or not (code[b].isalnum() or code[b] == "_")
        pref_neg = no_id and code[i + 1 : start].strip() in {"", "("}
    return pref_neg ^ tail_neg


def _add_rx(
    st: _State,
    m: re.Match[str],
    flv: str,
    v: str,
    pat: str,
    fl: str = "",
    pos: int | None = None,
    neg: bool | None = None,
    mode: str = "search",
) -> None:
    p = m.start() if pos is None else pos
    is_neg = _is_neg(st.code, p, m.end(), allow_not=(flv == "ruby")) if neg is None else neg
    spans = _split_top_level_alt_spans(pat, 0, len(pat))
    m_off = "m" not in fl and "(?m)" not in pat and spans is None
    az, ed = (
        pat.startswith("\\A") and pat.endswith("\\z") and m_off,
        pat.endswith("$") and not pat.endswith("\\$"),
    )
    if flv == "ruby":
        anc = any(
            pat[s] == "^" or (pat[e - 1] == "$" and pat[e - 2 : e] != "\\$")
            for s, e in (spans or [(0, len(pat))])
            if s < e
        )
        fl = fl + "m" if (not az and anc and "m" not in fl) else fl
    if flv in {"java", "kotlin"} and mode == "matches":
        kind = "regex_fullmatch" if (not ed and m_off) else "regex_match"
    elif flv in {"js", "go", "rust"}:
        full = pat.startswith(("^", "\\A")) and (pat.endswith("\\z") or ed) and m_off
        kind = "regex_fullmatch" if full else "regex_search"
    elif flv == "php":
        full = az or (pat.startswith("^") and ed and "D" in fl and m_off)
        kind = "regex_fullmatch" if full else "regex_search"
    else:
        kind = "regex_fullmatch" if (az and "m" not in fl) else "regex_search"
    st.pred(p, kind, v, pat, fl=fl, neg=is_neg)


def _extract_string_guards(st: _State) -> None:
    lmap = {"<=": "len_le", "<": "len_lt", ">=": "len_ge", ">": "len_gt", "==": "len_eq"}
    ruby, c = st.lang in {"ruby", "rb"}, st.code
    for m in _MULTILANG_LEN_RE.finditer(c) if ("." in c or "len" in c) else ():
        g = m.group
        v, op, bound = g(1) or g(2) or g(3), ("==" if g(4) == "===" else g(4)), int(g(5))
        pneg = False
        if _is_neg(c, m.start(), m.end(), allow_not=ruby):
            op = _NEGATE_CMP[op]
            pneg, op = (True, "==") if op == "!=" else (False, op)
        st.pred(m.start(), lmap[op], v, bound, op=op, neg=pneg)
    s_guards = (
        (_MULTILANG_STARTS_RE, "prefix"),
        (_MULTILANG_ENDS_RE, "suffix"),
        (_MULTILANG_INCLUDES_RE, "contains"),
    )
    for rx, base in s_guards:
        for m in rx.finditer(c):
            g = m.group
            res = _rec(c, g(1), m.start()) if g(1) is not None else (g(4) or g(6), m.start())
            if res is None or not (val := _dec(g(2) if g(1) is not None else (g(5) or g(7)))):
                continue
            v, pos = res
            neg = _is_neg(c, pos, m.end(), allow_not=ruby)
            if g(3) and "IgnoreCase" in g(3):
                e = "".join(f"\\{ch}" if ch in r"\.^$*+?{}[]()|" else ch for ch in val)
                pat = f"^{e}" if base == "prefix" else (f"{e}$" if base == "suffix" else e)
                st.pred(pos, "regex_search", v, pat, fl="iD" if base == "suffix" else "i", neg=neg)
            else:
                st.pred(pos, f"not_{base}" if neg else base, v, val)
    sch = r"[a-zA-Z][a-zA-Z0-9+.-]*:"
    for m in _CS_URI_RE.finditer(c) if "TryCreate" in c else ():
        v, uk, neg = m.group(1), m.group(2), _is_neg(c, m.start(), m.end())
        if uk == "Absolute":
            st.pred(m.start(), "regex_fullmatch", v, rf"^{sch}[^\s\x00]+$", neg=neg)
        elif uk == "Relative":
            st.pred(m.start(), "regex_search", v, rf"^{sch}", neg=not neg)
        elif not neg:
            st.pred(m.start(), "not_contains", v, "\x00")


def _emit_rx_rep(st: _State, pos: int, kind: str, v: str, pat: str, new: str) -> None:
    if (lits := _replace_lits(pat)) is None:
        st.has_unsupported = True
        st.notes.append("non-literal regex replacement pattern cannot be precisely lowered")
        return
    for lit in lits:
        st.tr(pos, kind, v, lit, new)


def _extract_replacements(st: _State) -> None:
    c, is_js = st.code, st.lang in {"js", "javascript", "ts", "typescript"}
    lit_k = (".replace", ".Replace", ".gsub", ".sub", "strings.Replace", "str_replace")
    for m in _MULTILANG_REPLACE_RE.finditer(c) if any(k in c for k in lit_k) else ():
        g, pos = m.group, m.start()
        if g(1) is not None:
            if (res := _rec(c, g(1), pos)) is None:
                continue
            v, pos = res
            fn, old_s, new, cnt = g(2), _dec(g(3)), _dec(g(4)), g(5)
        elif g(6):
            fn, v, old_s, new, cnt = g(6), g(7), _dec(g(8)), _dec(g(9)), g(10)
        else:
            fn, v, old_s, new, cnt = "str_replace", g(13), _dec(g(11)), _dec(g(12)), None
        if fn in {"replacen", "Replace"} and cnt == "0":
            continue
        if fn in {"replaceAll", "replaceFirst"} and not is_js:
            rk = "replace_once" if fn == "replaceFirst" else "replace_all"
            _emit_rx_rep(st, pos, rk, v, old_s, new)
            continue
        m_once = fn in {"sub", "sub!", "replaceFirst"} or (fn == "replace" and is_js)
        once = m_once or (fn in {"replacen", "Replace"} and cnt == "1")
        if old_s:
            st.tr(pos, "replace_once" if once else "replace_all", v, old_s, new)
    rx_k = ("preg_replace", ".gsub", ".sub", ".replace(", "Regex.Replace")
    for m in _REGEX_REPLACE_RE.finditer(c) if any(k in c for k in rx_k) else ():
        st.spans.append(m.span())
        g, pos = m.group, m.start()
        if g(6) is not None:
            if g(7) == "0":
                continue
            pat, fl, new, v = _slash(g(1) or g(3) or ""), g(2) or g(4) or "", _dec(g(5)), g(6)
            kind = "replace_once" if g(7) == "1" else "replace_all"
            if fl:
                st.notes.append(f"preg_replace flags={fl!r} approximated as literal replace")
        elif g(21) is not None:
            v, pat, new, kind = g(21), _dec(g(22)), _dec(g(23)), "replace_all"
        else:
            rec = g(8) if g(8) is not None else (g(13) if g(13) is not None else g(17))
            if (res := _rec(c, rec, pos)) is None:
                continue
            v, pos = res
            if g(8) is not None:
                pat, new = _slash(g(10)), _dec(g(12))
                kind = "replace_once" if g(9) in {"sub", "sub!"} else "replace_all"
            elif g(13) is not None:
                pat, new, kind = _dec(g(14)), _dec(g(16)), "replace_all"
            else:
                pat, new = _slash(g(18)), _dec(g(20))
                kind = "replace_all" if "g" in (g(19) or "") else "replace_once"
        _emit_rx_rep(st, pos, kind, v, pat, new)


def _extract_regex_guards(st: _State) -> None:
    compiled: dict[str, tuple[str, str, str]] = {}
    c, ruby = st.code, st.lang in {"ruby", "rb"}

    def _scan(rx: re.Pattern[str], *kws: str) -> list[re.Match[str]]:
        if not any(k in c for k in kws):
            return []
        ms = list(rx.finditer(c))
        st.spans.extend(m.span() for m in ms)
        return ms

    if "=" in c and any(k in c for k in ("Regex", "regexp", "Pattern", "Regexp", "/")):
        cs = ((1, 2, 0, "rust"), (3, 4, 5, "csharp"), (6, 7, 8, "kotlin")) + (
            (9, 10, 0, "go"),
            (11, 12, 13, "java"),
        )
        for m in _COMPILED_RE_DECL_RE.finditer(c):
            g = m.group
            if g(14):
                sl = g(15) is not None
                pat = _slash(g(15)) if sl else _dec(g(17))
                compiled[g(14)] = (pat, _flags(g(16), "ruby") if sl else "", "ruby")
                continue
            for vg, pg, og, flv in cs:
                if g(vg):
                    compiled[g(vg)] = (_dec(g(pg)), _flags(g(og) if og else None, flv), flv)
                    break
    for m in _scan(_JS_REGEX_TEST_RE, ".test("):
        _add_rx(st, m, "js", m.group(3), _slash(m.group(1)), m.group(2))
    for m in _scan(_GO_REGEX_MATCH_RE, "regexp.MatchString"):
        _add_rx(st, m, "go", m.group(2), _dec(m.group(1)))
    for m in _scan(_RUST_REGEX_RE, "Regex::new"):
        _add_rx(st, m, "rust", m.group(2), _dec(m.group(1)))
    for m in _scan(_PHP_PREG_MATCH_RE, "preg_match"):
        pat, fl = _slash(m.group(1) or m.group(3) or ""), m.group(2) or m.group(4) or ""
        _add_rx(st, m, "php", m.group(5), pat, fl)
    for m in _scan(_CS_REGEX_RE, "IsMatch("):
        g = m.group
        _add_rx(st, m, "csharp", g(1) or g(6), _dec(g(2) or g(4)), _flags(g(3) or g(5), "csharp"))
    for m in _scan(_JAVA_PATTERN_MATCHES_RE, "Pattern.", ".matches("):
        g, pos = m.group, m.start()
        if g(1) or g(3):
            pat, fl = _dec(g(1) or g(3)), _flags(g(4), "java") if g(3) else ""
            _add_rx(st, m, "java", g(5) or g(2), pat, fl, pos, None, g(6) or "matches")
        elif (res := _rec(c, g(7), pos)) and res[0] != "Pattern":
            _add_rx(st, m, "java", res[0], _dec(g(8)), "", res[1], None, "matches")
    for m in _scan(_RUBY_REGEX_RE, ".match", "=~", "!~"):
        g, pos, op_neg = m.group, m.start(), False
        if g(1) is not None:
            if (res := _rec(c, g(1), pos)) is None:
                continue
            v, pos = res
            pat = _slash(g(3)) if g(3) is not None else _dec(g(5))
            fl = _flags(g(4), "ruby") if g(3) is not None else ""
        elif g(10) is not None:
            pat, fl, v = _dec(g(10)), "", g(12)
        else:
            si, fi = (6, 7) if g(6) is not None else ((15, 16) if g(13) is not None else (17, 18))
            pat, fl, v = _slash(g(si)), _flags(g(fi), "ruby"), g(9) or g(13) or g(20)
            op_neg = g(14) == "!~" or g(19) == "!~"
        _add_rx(st, m, "ruby", v, pat, fl, pos, _is_neg(c, pos, m.end(), allow_not=True) ^ op_neg)
    for m in _scan(_KOTLIN_REGEX_RE, "Regex(", ".toRegex("):
        g, pos = m.group, m.start()
        if g(1) is not None:
            if (res := _rec(c, g(1), pos)) is None:
                continue
            v, pos, fn, pat, opts = res[0], res[1], g(2), _dec(g(3) or g(5)), g(4)
        else:
            pat, opts, fn, v = _dec(g(6) or g(8)), g(7), g(9), g(10)
        mode = "matches" if fn == "matches" else "search"
        _add_rx(st, m, "kotlin", v, pat, _flags(opts, "kotlin"), pos, None, mode)
    use_k = (".is_match(", ".IsMatch(", ".MatchString(", ".match", ".containsMatchIn(")
    merged_spans: list[tuple[int, int]] = []
    for os, ue in sorted(st.spans):
        if merged_spans and os <= merged_spans[-1][1]:
            merged_spans[-1] = (merged_spans[-1][0], max(merged_spans[-1][1], ue))
        else:
            merged_spans.append((os, ue))
    span_starts = [sp[0] for sp in merged_spans]
    for m in _COMPILED_RE_USE_RE.finditer(c) if any(k in c for k in use_k) else ():
        s, e = m.span()
        idx = bisect_right(span_starts, e - 1)
        if idx > 0 and merged_spans[idx - 1][1] > s:
            continue
        g = m.group
        if g(1) or g(3) or g(5):
            rn, v, mode, exp = g(1) or g(3) or g(5), g(2) or g(4) or g(6), g(7) or "search", True
        else:
            rn, fn_k, v = g(8), g(9), g(10)
            if fn_k != "containsMatchIn" and rn not in compiled and v in compiled:
                v, rn = rn, v
            mode = "matches" if fn_k == "matches" else "search"
            kt = fn_k == "containsMatchIn" or (
                fn_k == "matches" and st.lang in {"kotlin", "kt", "kts"}
            )
            exp = kt or (fn_k != "matches" and ruby)
        if rn in compiled:
            pat, fl, flv = compiled[rn]
            _add_rx(st, m, flv, v, pat, fl, None, _is_neg(c, s, e, allow_not=ruby), mode)
        elif exp:
            st.has_unsupported = True
            st.notes.append(f"unresolved compiled regex {rn!r} on {v!r}")


def _extract_multilang_constraints(
    code: str, *, language: str, var_name: str | None
) -> PathConstraintSet:
    st = _State(code, (language or "").strip().lower())
    _extract_string_guards(st)
    _extract_replacements(st)
    _extract_regex_guards(st)
    st.preds.sort(key=lambda item: item[0])
    st.trans.sort(key=lambda item: item[0])
    preds = [replace(p, pred_id=f"p{i}_{p.kind}") for i, (_, p) in enumerate(st.preds, 1)]
    n = len(preds) + 1
    trans = [replace(t, pred_id=f"p{i}_{t.kind}") for i, (_, t) in enumerate(st.trans, n)]
    counter = len(preds) + len(trans)
    primary = var_name or next((x.var for x in (*preds, *trans) if x.var), "x")
    num_vars: list[str] = []
    seen_num: set[str] = set()
    ssa: dict[str, int] = {}

    def _cp(k: str, v: str, val: Any, op: str = "", raw: str = "") -> ConstraintPredicate:
        nonlocal counter
        counter += 1
        return ConstraintPredicate(f"p{counter}_{k}", k, v, val, op=op, raw=raw)

    def _reg(vn: str) -> str:
        if vn not in seen_num:
            seen_num.add(vn)
            num_vars.append(vn)
        return vn

    def _ssa(name: str, write: bool = False) -> str:
        ver = (ssa[name] + 1 if name in ssa else 0) if write else ssa.setdefault(name, 0)
        ssa[name] = ver
        return name if ver == 0 else f"{name}__ssa{ver}"

    assigns = list(_MULTILANG_INT_ASSIGN_RE.finditer(code))
    cmps = list(_MULTILANG_INT_CMP_RE.finditer(code))
    assigned, has_str_p = {m.group(1) for m in assigns}, bool(preds)
    items = [*((m.start(), "a", m) for m in assigns), *((m.start(), "c", m) for m in cmps)]
    for _, tag, m in sorted(items, key=lambda x: x[0]):
        if tag == "a":
            d, lhs, op, r = m.group(1), m.group(2), m.group(3), m.group(4)
            ls, ds = _reg(_ssa(lhs)), _reg(_ssa(d, True))
            r_v: int | str = int(r) if r.isdigit() else _reg(_ssa(r))
            r_d: dict[str, Any] = {"t": "const" if isinstance(r_v, int) else "var", "v": r_v}
            expr = {"t": "bin", "op": op, "l": {"t": "var", "v": ls}, "r": r_d}
            trans.append(_cp("int_expr_assign", ds, expr, raw=f"{ds} = {ls} {op} {r}"))
        elif m.group(1) in assigned or not has_str_p:
            vs, op, num = _reg(_ssa(m.group(1))), m.group(2), int(m.group(3))
            preds.append(_cp("int_cmp", vs, num, op=op, raw=f"{vs} {op} {num}"))

    has_str = any(p.kind != "int_cmp" for p in preds) or any(
        t.kind.startswith("replace_") for t in trans
    )
    vt: Literal["string", "int", "mixed"] = (
        "mixed" if has_str and num_vars else ("int" if num_vars else "string")
    )
    st.notes.append("non-Python extraction used bounded structural patterns")
    return PathConstraintSet(
        primary, vt, language, preds, trans, num_vars, st.has_unsupported, st.notes
    )
