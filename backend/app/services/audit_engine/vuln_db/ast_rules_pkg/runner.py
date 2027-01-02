"""Orchestration entrypoint for Tree-sitter structural AST security rules."""

from __future__ import annotations

from typing import Any

from . import _ar_attr
from .common import (
    _canonical_lang,
    _get_thread_parser,
    _parser_name_for,
    _safe_rel_path,
)
from .constants import AST_SUPPORTED_LANGUAGES
from .csharp_scanner import _scan_csharp
from .jvm_scanners import _scan_java_kotlin
from .php_ruby_scanners import _scan_php, _scan_ruby
from .python_js_scanners import _scan_js_ts, _scan_python
from .systems_scanners import _scan_c_cpp, _scan_go, _scan_rust


def scan_file_with_ast_rules(
    file_path: str,
    source: str,
    language: str,
) -> list[dict[str, Any]]:
    """Run Tree-sitter structural AST security rules on a single source file."""
    canonical_lang = _ar_attr("_canonical_lang", _canonical_lang)
    supported_languages = _ar_attr("AST_SUPPORTED_LANGUAGES", AST_SUPPORTED_LANGUAGES)
    safe_rel_path = _ar_attr("_safe_rel_path", _safe_rel_path)
    parser_name_for = _ar_attr("_parser_name_for", _parser_name_for)
    get_thread_parser = _ar_attr("_get_thread_parser", _get_thread_parser)

    lang = canonical_lang(language)
    if not source or lang not in supported_languages:
        return []
    rel_path = safe_rel_path(file_path)
    if not rel_path:
        return []
    parser_name = parser_name_for(lang, rel_path)
    if not parser_name:
        return []
    parser = get_thread_parser(parser_name)
    if parser is None:
        return []

    source_bytes = source.encode("utf-8", errors="ignore")
    try:
        tree = parser.parse(source_bytes)
    except Exception:
        return []

    root = tree.root_node
    lines = source.splitlines()
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()

    if lang == "python":
        _ar_attr("_scan_python", _scan_python)(root, source_bytes, rel_path, lines, findings, seen)
    elif lang in {"javascript", "typescript"}:
        _ar_attr("_scan_js_ts", _scan_js_ts)(root, source_bytes, rel_path, lines, findings, seen)
    elif lang in {"java", "kotlin"}:
        _ar_attr("_scan_java_kotlin", _scan_java_kotlin)(
            root, source_bytes, lang, rel_path, lines, findings, seen
        )
    elif lang == "go":
        _ar_attr("_scan_go", _scan_go)(root, source_bytes, rel_path, lines, findings, seen)
    elif lang == "php":
        _ar_attr("_scan_php", _scan_php)(root, source_bytes, rel_path, lines, findings, seen)
    elif lang in {"c", "cpp"}:
        _ar_attr("_scan_c_cpp", _scan_c_cpp)(
            root, source_bytes, lang, rel_path, lines, findings, seen
        )
    elif lang == "rust":
        _ar_attr("_scan_rust", _scan_rust)(root, source_bytes, rel_path, lines, findings, seen)
    elif lang == "csharp":
        _ar_attr("_scan_csharp", _scan_csharp)(root, source_bytes, rel_path, lines, findings, seen)
    elif lang == "ruby":
        _ar_attr("_scan_ruby", _scan_ruby)(root, source_bytes, rel_path, lines, findings, seen)

    return findings
