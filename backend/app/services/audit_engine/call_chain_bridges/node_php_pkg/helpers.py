"""Shared duck-typed graph, text parsing, and monkeypatch-forwarding helpers."""

from __future__ import annotations

import re
import sys
from typing import TYPE_CHECKING, Any, TypeVar, cast

from .constants import (
    _SKIP_CALLEE_NAMES,
    _TS_CALL_SITE_RE,
    _USE_SERVER_LINE_RE,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from typing import Protocol

    class _PhpBridgeGraph(Protocol):
        symbols: Mapping[str, Any]
        classes_by_name: Mapping[str, Sequence[str]]
        methods_by_class: Mapping[str, Mapping[str, Sequence[str]]]
        imports_by_file: Mapping[
            str, Sequence[tuple[str | None, str | None, str | None, str | None]]
        ]


_FACADE_MODULE = (
    f"{__package__.rsplit('.', 1)[0]}.node_php_bridges"
    if __package__ and "." in __package__
    else "app.services.audit_engine.call_chain_bridges.node_php_bridges"
)
_T = TypeVar("_T")


def _np_attr(name: str, default: _T) -> _T:  # noqa: UP047  # mypy targets Python 3.11
    """Resolve *name* via the facade module so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return cast(_T, getattr(facade, name))
    return default


def _add_edge(
    graph: Any,
    src_id: str,
    dst_id: str,
    edge_kind: str,
    line: int,
    *,
    confidence: float = 0.85,
    detail: str = "",
    evidence: str = "",
    approximate: bool = False,
    upgrade_direct: bool = False,
    record_middleware: bool | None = None,
) -> bool:
    if src_id == dst_id:
        return False
    add_bridge = getattr(graph, "add_bridge_edge", None)
    if callable(add_bridge):
        return bool(
            add_bridge(
                src_id,
                dst_id,
                edge_kind,
                line,
                confidence=confidence,
                detail=detail,
                evidence=evidence,
                approximate=approximate,
                upgrade_direct=upgrade_direct,
                record_middleware=record_middleware,
            )
        )
    rendered = detail
    if evidence and evidence not in rendered:
        rendered = f"{rendered} ({evidence})" if rendered else evidence
    if approximate and "[approximate]" not in rendered:
        rendered = f"{rendered} [approximate]" if rendered else "[approximate]"
    upgrade = getattr(graph, "_upgrade_or_add_edge", None)
    if callable(upgrade):
        added = bool(
            upgrade(
                src_id,
                dst_id,
                edge_kind,
                line,
                confidence=confidence,
                detail=rendered,
            )
        )
        should_record_mw = (
            edge_kind == "middleware" if record_middleware is None else record_middleware
        )
        if added and should_record_mw and hasattr(graph, "_route_middleware"):
            mw_list = graph._route_middleware[src_id]
            if dst_id not in mw_list:
                mw_list.append(dst_id)
        return added
    return False


def _add_guard(
    graph: Any,
    symbol_id: str,
    *,
    kind: str,
    file_path: str,
    line: int,
    symbol: str = "",
    detail: str = "",
) -> None:
    fn = getattr(graph, "add_bridge_guard", None)
    if callable(fn):
        fn(
            symbol_id,
            kind=kind,
            file_path=file_path,
            line=line,
            symbol=symbol,
            detail=detail,
        )


def _record_metadata(graph: Any, bucket: str, item: dict[str, Any]) -> None:
    meta = getattr(graph, "_bridge_metadata", None)
    if meta is None:
        meta = {}
        try:
            graph._bridge_metadata = meta
        except AttributeError:
            return
    entries = meta.setdefault(bucket, [])
    if item not in entries:
        entries.append(item)


def _file_symbols(graph: Any, syms_by_file: dict[str, list[Any]], rel: str) -> list[Any]:
    raw = syms_by_file.get(rel)
    if raw:
        if isinstance(raw[0], str):
            return [graph.symbols[sid] for sid in raw if sid in graph.symbols]
        return list(raw)
    return [graph.symbols[sid] for sid in graph.by_file.get(rel, ()) if sid in graph.symbols]


def _get_lines(graph: Any, file_lines: dict[str, list[str]], rel: str) -> list[str]:
    lines = file_lines.get(rel)
    if lines is not None:
        return lines
    reader = getattr(graph, "_read_lines", None)
    if callable(reader):
        raw = reader(rel)
        return list(raw) if raw else []
    return []


def _extract_balanced_parens(text: str, open_idx: int) -> tuple[str, int]:
    """Extract content inside balanced ``(...)`` starting at ``open_idx``; returns ``(inner, close_idx)``."""
    depth = 0
    in_quote: str | None = None
    escaped = False
    buf: list[str] = []
    close_idx = open_idx
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if in_quote is not None:
            if depth >= 1:
                buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in {"'", '"', "`"}:
            in_quote = ch
            if depth >= 1:
                buf.append(ch)
            continue
        if ch == "(":
            depth += 1
            if depth == 1:
                continue
        elif ch == ")":
            depth -= 1
            if depth == 0:
                close_idx = idx
                break
        if depth >= 1:
            buf.append(ch)
    return "".join(buf), close_idx


def _split_top_level_args(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    in_quote: str | None = None
    escaped = False
    buf: list[str] = []
    for ch in text:
        if in_quote is not None:
            buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in {"'", '"', "`"}:
            in_quote = ch
            buf.append(ch)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _strip_php_type(name: str) -> str:
    cleaned = name.strip().lstrip("?\\")
    return cleaned.rsplit("\\", 1)[-1].strip()


def _strip_quotes(raw: str) -> str:
    s = raw.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in {"'", '"', "`"}:
        return s[1:-1]
    return s


def _is_static_php_string_expr(expr: str) -> bool:
    """Return True iff ``expr`` is a single static PHP string literal without interpolation or concat."""
    s = expr.strip()
    if len(s) < 2 or s[0] not in {"'", '"'} or s[-1] != s[0]:
        return False
    quote = s[0]
    escaped = False
    for idx in range(1, len(s) - 1):
        ch = s[idx]
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == quote:
            # Closing quote appeared before the end -> concatenation or multiple tokens.
            return False
        if quote == '"' and ch == "$":
            nxt = s[idx + 1] if idx + 1 < len(s) - 1 else ""
            if nxt.isalpha() or nxt in {"_", "{"}:
                return False
        if quote == '"' and ch == "{" and idx + 1 < len(s) - 1 and s[idx + 1] == "$":
            return False
    return True


def _resolve_php_class_id(graph: _PhpBridgeGraph, from_file: str, raw_name: str) -> str | None:
    strip_php_type = _np_attr("_strip_php_type", _strip_php_type)
    clean = strip_php_type(raw_name)
    if not clean:
        return None
    imported = {res for _, _, _, res in graph.imports_by_file.get(from_file, ()) if res}
    cands = [
        cid for cid in graph.classes_by_name.get(clean, ()) if graph.symbols[cid].language == "php"
    ]
    if not cands:
        # ThinkPHP convention: route 'user/search' may target `User` or `UserController`.
        lower_targets = {clean.lower(), f"{clean.lower()}controller"}
        cands = [
            cid
            for cname, cids in graph.classes_by_name.items()
            if cname.lower() in lower_targets
            for cid in cids
            if graph.symbols[cid].language == "php"
        ]
    if not cands:
        return None
    for cid in cands:
        if graph.symbols[cid].file_path == from_file:
            return cid
    for cid in cands:
        if graph.symbols[cid].file_path in imported:
            return cid
    return cands[0]


def _resolve_php_method_id(
    graph: _PhpBridgeGraph,
    from_file: str,
    raw_class: str,
    method_name: str,
    *,
    fallback_methods: tuple[str, ...] = (),
) -> str | None:
    resolve_php_class_id = _np_attr("_resolve_php_class_id", _resolve_php_class_id)
    cid = resolve_php_class_id(graph, from_file, raw_class)
    if cid is None:
        return None
    methods = graph.methods_by_class.get(cid, {})
    for mname in (method_name, *fallback_methods):
        mids = methods.get(mname, ())
        if mids:
            return mids[0]
        # PHP method names are case-insensitive.
        for existing_name, existing_mids in methods.items():
            if existing_name.lower() == mname.lower() and existing_mids:
                return existing_mids[0]
    return None


def _file_has_top_level_use_server(lines: list[str]) -> bool:
    use_server_re = _np_attr("_USE_SERVER_LINE_RE", _USE_SERVER_LINE_RE)
    in_block_comment = False
    for raw in lines[:30]:
        line = raw.strip()
        if not line:
            continue
        if in_block_comment:
            if "*/" in line:
                in_block_comment = False
            continue
        if line.startswith("//"):
            continue
        if line.startswith("/*"):
            if "*/" not in line[2:]:
                in_block_comment = True
            continue
        return bool(use_server_re.match(raw))
    return False


def _symbol_has_inline_use_server(lines: list[str], sym: Any) -> bool:
    use_server_re = _np_attr("_USE_SERVER_LINE_RE", _USE_SERVER_LINE_RE)
    start = max(0, sym.line_start - 1)
    end = min(len(lines), sym.line_end, sym.line_start + 5)
    for idx in range(start, end):
        if use_server_re.match(lines[idx]):
            return True
    return False


def _wildcard_event_matches(pattern: str, topic: str) -> bool:
    if pattern == "**":
        return True
    p_parts = pattern.split(".")
    t_parts = topic.split(".")
    pn = len(p_parts)
    tn = len(t_parts)
    pi = 0
    ti = 0
    star_pi = -1
    star_ti = -1

    while ti < tn:
        if pi < pn and p_parts[pi] == "**":
            if "\n" in t_parts[ti]:
                return False
            first_empty = t_parts[ti] == ""
            ti += 1
            if first_empty:
                if ti >= tn or "\n" in t_parts[ti]:
                    return False
                ti += 1
            pi += 1
            star_pi = pi
            star_ti = ti
        elif pi < pn and (
            (p_parts[pi] == "*" and t_parts[ti] != "")
            or (p_parts[pi] not in {"*", "**"} and p_parts[pi] == t_parts[ti])
        ):
            pi += 1
            ti += 1
        elif star_pi != -1:
            if "\n" in t_parts[star_ti]:
                return False
            star_ti += 1
            ti = star_ti
            pi = star_pi
        else:
            return False
    return pi == pn


def _decorator_blob(sym: Any, lines: list[str], lookback: int = 4) -> str:
    decs = " ".join(str(d) for d in sym.decorators)
    prefix_lines: list[str] = []
    idx = min(sym.line_start - 2, len(lines) - 1)
    steps = 0
    while idx >= 0 and steps < lookback:
        stripped = lines[idx].strip()
        if not stripped or stripped.startswith("//"):
            idx -= 1
            continue
        if stripped.startswith("@"):
            prefix_lines.append(lines[idx])
            idx -= 1
            steps += 1
            continue
        break
    prefix_lines.reverse()
    cur_line = lines[sym.line_start - 1] if 0 < sym.line_start <= len(lines) else ""
    return "\n".join(filter(None, [decs, *prefix_lines, cur_line, sym.signature]))


def _extract_inline_callback_targets(
    graph: Any,
    rel: str,
    body_text: str,
    caller_id: str | None,
) -> list[str]:
    call_site_re = _np_attr("_TS_CALL_SITE_RE", _TS_CALL_SITE_RE)
    skip_names = _np_attr("_SKIP_CALLEE_NAMES", _SKIP_CALLEE_NAMES)
    targets: list[str] = []
    imported = {res for _, _, _, res in graph.imports_by_file.get(rel, ()) if res}
    for m in call_site_re.finditer(body_text):
        callee = m.group(2)
        if callee in skip_names:
            continue
        cand = graph._find_preferred_symbol(rel, callee)
        if not cand or cand == caller_id:
            continue
        csym = graph.symbols[cand]
        if csym.kind not in {"function", "method"} or csym.family != "javascript":
            continue
        if csym.file_path == rel or csym.file_path in imported:
            if cand not in targets:
                targets.append(cand)
    return targets


def _parse_php_string_list(text: str) -> list[str]:
    return [m.group(2) for m in re.finditer(r"""(['"])([^'"]+)\1""", text)]


def _parse_php_middleware_targets(raw: str) -> list[tuple[str, bool]]:
    """Return ``[(token, is_class_ref), ...]`` from a PHP middleware argument expression."""
    strip_php_type = _np_attr("_strip_php_type", _strip_php_type)
    parse_php_string_list = _np_attr("_parse_php_string_list", _parse_php_string_list)
    out: list[tuple[str, bool]] = []
    for cls_m in re.finditer(r"\\?([A-Za-z_\\][\w\\]*)::class\b", raw):
        out.append((strip_php_type(cls_m.group(1)), True))
    for str_val in parse_php_string_list(raw):
        tok = str_val.strip()
        if tok:
            out.append((tok, False))
    return out
