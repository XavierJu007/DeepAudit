"""Entry point wiring TypeScript/Node.js and PHP enterprise call-chain bridges."""

from __future__ import annotations

import posixpath
from typing import Any

from .helpers import _file_symbols, _get_lines, _np_attr
from .php_bridges import _apply_php_bridges
from .ts_bridges import _apply_ts_node_bridges


def apply_node_php_bridges(
    graph: Any,
    *,
    file_lines: dict[str, list[str]],
    syms_by_file: dict[str, list[Any]],
) -> None:
    """Wire TypeScript/Node.js (Next.js, NestJS, Bull/BullMQ) and PHP (ThinkPHP, Laravel) bridges."""
    file_symbols = _np_attr("_file_symbols", _file_symbols)
    get_lines = _np_attr("_get_lines", _get_lines)
    apply_ts = _np_attr("_apply_ts_node_bridges", _apply_ts_node_bridges)
    apply_php = _np_attr("_apply_php_bridges", _apply_php_bridges)

    max_impls = max(1, int(getattr(graph, "_max_impls_per_interface", 8) or 8))
    all_files = list(
        dict.fromkeys([*file_lines.keys(), *syms_by_file.keys(), *graph.by_file.keys()])
    )

    ts_files: list[tuple[str, list[Any], list[str]]] = []
    php_files: list[tuple[str, list[Any], list[str]]] = []

    for rel in all_files:
        syms = file_symbols(graph, syms_by_file, rel)
        if syms:
            lang = syms[0].language
        else:
            ext = posixpath.splitext(rel)[1].lower()
            if ext in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}:
                lang = "typescript"
            elif ext == ".php":
                lang = "php"
            else:
                continue
        if lang in {"typescript", "javascript"}:
            lines = get_lines(graph, file_lines, rel)
            if lines:
                ts_files.append((rel, syms, lines))
        elif lang == "php":
            lines = get_lines(graph, file_lines, rel)
            if lines:
                php_files.append((rel, syms, lines))

    apply_ts(graph, ts_files, max_impls=max_impls)
    apply_php(graph, php_files, max_impls=max_impls)
