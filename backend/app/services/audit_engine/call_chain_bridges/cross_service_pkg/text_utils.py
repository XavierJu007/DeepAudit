"""Comment-stripping, annotation parsing, and string/route utilities."""

from __future__ import annotations

import re

from . import _csb_attr
from .constants import (
    _PATH_VAR_RE,
    _SPRING_METHOD_MAP,
    _SPRING_METHOD_MAP_RE,
    _SPRING_REQ_MAP_RE,
    _SPRING_REQ_VERB_RE,
)


def strip_comments_preserve_lines(text: str, style: str = "c") -> str:
    """Strip comments while preserving line numbers and quoted string literals.

    Supported styles:
    - ``"c"``: ``//`` line comments and ``/* ... */`` block comments (Java/Kotlin/Go/JS/TS/Proto)
    - ``"hash"``: ``#`` comments (Python)
    - ``"yaml"``: ``#`` YAML comments (at start-of-line or preceded by whitespace outside quotes)
    """
    if not text:
        return ""
    if style == "c":
        return _csb_attr("_strip_c_comments", _strip_c_comments)(text)
    strip_hash = _csb_attr("_strip_hash_comments", _strip_hash_comments)
    if style == "yaml":
        return strip_hash(text, yaml_mode=True)
    return strip_hash(text, yaml_mode=False)


def _strip_c_comments(text: str) -> str:
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    i += 1
                    out.append(text[i])
                elif c == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch == "`":
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                i += 1
                if c == "`":
                    break
            continue
        if ch == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                out.append("  ")
                i += 2
                while i < n and text[i] != "\n":
                    out.append(" ")
                    i += 1
                continue
            if nxt == "*":
                out.append("  ")
                i += 2
                while i < n:
                    if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                        out.append("  ")
                        i += 2
                        break
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_hash_comments(text: str, *, yaml_mode: bool) -> str:
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if not yaml_mode and ch in ('"', "'") and text[i : i + 3] in ('"""', "'''"):
            delim = text[i : i + 3]
            out.append(delim)
            i += 3
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    out.append(text[i : i + 2])
                    i += 2
                    continue
                if text[i : i + 3] == delim:
                    out.append(delim)
                    i += 3
                    break
                out.append(text[i])
                i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and not (yaml_mode and quote == "'") and i + 1 < n:
                    i += 1
                    out.append(text[i])
                elif c == quote:
                    if yaml_mode and quote == "'" and i + 1 < n and text[i + 1] == "'":
                        i += 1
                        out.append(text[i])
                    else:
                        i += 1
                        break
                i += 1
            continue
        if ch == "#":
            if not yaml_mode or i == 0 or text[i - 1] in (" ", "\t", "\n", "\r"):
                while i < n and text[i] != "\n":
                    out.append(" ")
                    i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_attr_str(args_text: str | None, *keys: str, allow_positional: bool = True) -> str:
    if not args_text:
        return ""
    for key in keys:
        m = re.search(
            rf"""\b{re.escape(key)}\s*=\s*(?:\{{\s*)?["']([^"']*)["']""",
            args_text,
        )
        if m:
            return m.group(1).strip()
    if allow_positional:
        stripped = args_text.strip()
        if stripped.startswith(("{", '"', "'")):
            m = re.search(r"""["']([^"']*)["']""", stripped)
            if m:
                return m.group(1).strip()
        elif "=" not in stripped:
            m = re.search(r"""["']([^"']*)["']""", stripped)
            if m:
                return m.group(1).strip()
    return ""


def _extract_attr_list(
    args_text: str | None,
    *keys: str,
    consts: dict[str, str] | None = None,
) -> list[str]:
    if not args_text:
        return []
    consts = consts or {}
    out: list[str] = []

    def _collect_from_chunk(chunk: str) -> None:
        for lit in re.findall(r"""["']([^"'\n]{1,120})["']""", chunk):
            cleaned = lit.strip()
            if cleaned and cleaned not in out:
                out.append(cleaned)
        cleaned_no_lits = re.sub(r"""["'][^"'\n]*["']""", " ", chunk)
        for ident in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", cleaned_no_lits):
            val = consts.get(ident)
            if val and val not in out:
                out.append(val)

    for key in keys:
        m = re.search(
            rf"\b{re.escape(key)}\s*=\s*(\{{[^}}]*\}}|\[[^\]]*\]|\"[^\"]*\"|'[^']*'|[A-Za-z_][A-Za-z0-9_.]*)",
            args_text,
            re.S,
        )
        if m:
            _collect_from_chunk(m.group(1))
    if not out and "=" not in args_text:
        _collect_from_chunk(args_text)
    return out


def _join_http_path(prefix: str, subpath: str) -> str:
    parts: list[str] = []
    for seg in (prefix, subpath):
        cleaned = (seg or "").strip().strip("/")
        if cleaned:
            parts.append(cleaned)
    return "/" + "/".join(parts) if parts else "/"


def _canonicalize_route_path(path: str) -> str:
    norm = _csb_attr("_join_http_path", _join_http_path)("", path)
    return _PATH_VAR_RE.sub("{}", norm).rstrip("/") or "/"


def _header_chunk(clean_lines: list[str], line_start: int, line_end: int) -> str:
    lo = max(0, line_start - 4)
    hi = min(len(clean_lines), max(line_start + 5, min(line_end, line_start + 8)))
    buf: list[str] = []
    for idx in range(lo, hi):
        line = clean_lines[idx]
        buf.append(line)
        if idx + 1 >= line_start and ("{" in line or ";" in line):
            break
    return "\n".join(buf)


def _extract_spring_route(header: str) -> tuple[str, str] | None:
    extract_attr_str = _csb_attr("_extract_attr_str", _extract_attr_str)
    m_meth = _SPRING_METHOD_MAP_RE.search(header)
    if m_meth:
        method = _SPRING_METHOD_MAP[m_meth.group("ann")]
        sub = extract_attr_str(m_meth.group("args"), "value", "path")
        return method, sub
    m_req = _SPRING_REQ_MAP_RE.search(header)
    if m_req:
        args = m_req.group("args") or ""
        sub = extract_attr_str(args, "value", "path")
        verb_m = _SPRING_REQ_VERB_RE.search(args)
        method = verb_m.group(1) if verb_m else "ANY"
        return method, sub
    return None


def _extract_balanced_block(
    text: str, open_idx: int, open_ch: str, close_ch: str
) -> tuple[str, int]:
    depth = 0
    n = len(text)
    for idx in range(open_idx, n):
        ch = text[idx]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : idx], idx
    return text[open_idx + 1 :], n - 1


def _split_top_level_args(text: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    quote: str | None = None
    escaped = False
    for ch in text:
        if quote is not None:
            buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in ('"', "'", "`"):
            quote = ch
            buf.append(ch)
            continue
        if ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _resolve_string_expr(expr: str, consts: dict[str, str]) -> str:
    s = expr.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'", "`"):
        return s[1:-1].strip()
    leaf = s.rsplit(".", 1)[-1].strip()
    return consts.get(leaf, "")


def _camel_to_snake(name: str) -> str:
    step1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", step1).lower()


def _lowercase_first(name: str) -> str:
    return name[:1].lower() + name[1:] if name else ""
