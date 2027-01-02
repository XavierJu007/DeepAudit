"""Offline source code scanner combining AST, semantic, template, headless, and regex rules."""

from __future__ import annotations

import re
from collections.abc import Callable, Collection
from pathlib import Path
from typing import Any

from ..ast_rules import scan_file_with_ast_rules
from ..iac_secrets import redact_secret_text
from ..semantic_rules import scan_semantic_rules
from ..store import OfflineVulnDbStore
from .common import _MAX_CODE_FILE_BYTES, _MAX_SNIPPET_CHARS, _scan_attr
from .source_discovery import (
    _TEMPLATE_LANGS,
    _blank_template_comments,
    _is_single_line_comment,
    _iter_source_files,
)

_HEADLESS_BROWSER_LANGS: frozenset[str] = frozenset({"python", "javascript", "typescript", "go"})
_TEMPLATE_LINE_PATTERNS: tuple[tuple[dict[str, Any], re.Pattern[str]], ...] = (
    (
        {
            "pattern_id": "template-xss-safe-filter",
            "title": "Unescaped template output via |safe filter",
            "title_zh": "模板使用 |safe 过滤器未转义输出 (XSS)",
            "cwe_id": "CWE-79",
            "severity": "high",
            "category": "xss",
            "remediation": (
                "Remove |safe from dynamic template expressions or sanitize HTML strictly "
                "with an allowlist sanitizer before rendering."
            ),
        },
        re.compile(r"\{\{[^}]*\|\s*safe\b|\|\s*safe\s*\}\}"),
    ),
    (
        {
            "pattern_id": "template-xss-markup-call",
            "title": "Unescaped template HTML via Markup/mark_safe",
            "title_zh": "模板使用 Markup/mark_safe 绕过转义 (XSS)",
            "cwe_id": "CWE-79",
            "severity": "high",
            "category": "xss",
            "remediation": (
                "Avoid marking untrusted data as safe HTML with Markup()/mark_safe(); rely on "
                "template autoescaping or sanitize with an explicit allowlist."
            ),
        },
        re.compile(r"\b(?:Markup|mark_safe)\s*\("),
    ),
)
_TEMPLATE_UNQUOTED_ATTR_META: dict[str, Any] = {
    "pattern_id": "template-xss-unquoted-macro-attr",
    "title": "Unquoted HTML attribute interpolation in template or macro",
    "title_zh": "模板/宏中 HTML 属性值未加引号插值 (XSS)",
    "cwe_id": "CWE-79",
    "severity": "medium",
    "category": "xss",
    "remediation": (
        "Always wrap template or macro attribute interpolations in double quotes "
        "and validate URL/event-handler attributes against a safe allowlist."
    ),
}
_HTML_OPEN_TAG_RE = re.compile(r"<[A-Za-z][A-Za-z0-9:-]*\b[^>]*>")
_UNQUOTED_JINJA_ATTR_RE = re.compile(r"\s[A-Za-z_:][A-Za-z0-9_.:-]*\s*=\s*\{\{")

_HEADLESS_NAV_META: dict[str, Any] = {
    "pattern_id": "headless-browser-unvalidated-url-scheme",
    "title": "Headless browser navigation without HTTP(S) scheme allowlist",
    "title_zh": "无头浏览器导航缺少 HTTP(S) 协议白名单校验（存在 file:// 本地文件读取风险）",
    "cwe_id": "CWE-22",
    "severity": "high",
    "category": "path_traversal",
    "remediation": (
        "Parse the target URL and restrict its scheme strictly to {'http', 'https'} "
        "(CWE-22/CWE-200) before headless browser navigation; block file://, data:, "
        "and internal network addresses."
    ),
}
_HEADLESS_NAV_RE = re.compile(
    r"\b(?:\w*page\.(?:goto|Goto|Navigate)|driver\.get|fetch_page|fetchPage|FetchPage)\s*\("
)
_FUNC_DEF_PREFIX_RE = re.compile(r"\b(?:def|function)\s+$|\bfunc\s+(?:\([^)]*\)\s+)?$")
_STATIC_HTTP_ARG_RE = re.compile(r"""^\s*['"`]https?://[^'"`{}$%]+['"`]\s*[,)]""")
_SCHEME_ALLOWLIST_RE = re.compile(
    r"""
    (?:
        \b(?:scheme|protocol)\b[\s\S]{0,50}['"]https?:?['"][\s\S]{0,30}['"]https?:?['"]
      | \b(?:startswith|startsWith|HasPrefix)\s*\([^)]*['"]https?://['"][\s\S]{0,40}['"]https?://['"]
      | \^https\?://
      | \[\s*['"]https?:?['"]\s*,\s*['"]https?:?['"]\s*\]\s*\.\s*(?:includes|has|contains)
      | \bcase\s+['"]http['"]\s*,\s*['"]https['"]\s*:
      | \b(?:allowed_schemes|ALLOWED_SCHEMES|allow_schemes)\b
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)
_HEADLESS_GUARD_LOOKBACK_LINES = 25
_FILE_URI_DENYLIST_META: dict[str, Any] = {
    "pattern_id": "incomplete-file-uri-denylist",
    "title": "Incomplete file:// URL denylist instead of HTTP(S) scheme allowlist",
    "title_zh": "不完整的 file:// URL 黑名单校验（应使用严格 HTTP/HTTPS 协议白名单）",
    "cwe_id": "CWE-22",
    "severity": "high",
    "category": "path_traversal",
    "remediation": (
        "Replace literal file:// regex or prefix denylists with a strict parsed URL scheme "
        "allowlist permitting only {'http', 'https'} after stripping whitespace and expanding "
        "templates; denylists for ^file:// are bypassed by file:/, casing, whitespace, "
        "template rendering, or wrapper schemes like source:file://."
    ),
}
_FILE_URI_DENYLIST_RE = re.compile(
    r"""
    (?:
        \b(?:re\.(?:search|match|fullmatch|compile)|RegExp|regexp\.(?:MustCompile|Compile|MatchString))
            \s*\(\s*(?:[rRbBuU]{1,2})?['"`]\^(?:\\s[*+])?file://
      | /\^(?:\\s[*+])?file:\\/\\//
      | \.(?:startswith|startsWith|HasPrefix)\s*\([^)\n]{0,120}['"`]file://
      | \bstrings\.HasPrefix\s*\([^;\n]{0,120}['"`]file://
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)

_CompiledPatternsMap = dict[str, list[tuple[dict[str, Any], list[re.Pattern[str]]]]]
_CompiledCache = dict[
    tuple[tuple[str, bool, tuple[str, ...], tuple[str, ...]], ...],
    _CompiledPatternsMap,
]

_COMPILED_PATTERNS_CACHE: _CompiledCache = {}
_MAX_COMPILED_CACHE_ENTRIES = 8


def _get_compiled_patterns_by_lang(
    patterns: list[dict[str, Any]],
) -> _CompiledPatternsMap:
    cache: _CompiledCache = _scan_attr("_COMPILED_PATTERNS_CACHE", _COMPILED_PATTERNS_CACHE)
    max_entries: int = _scan_attr("_MAX_COMPILED_CACHE_ENTRIES", _MAX_COMPILED_CACHE_ENTRIES)
    cache_key = tuple(
        (
            str(p.get("id") or ""),
            bool(p.get("knowledge_only")),
            tuple(str(s) for s in (p.get("sinks") or ())),
            tuple(str(lang).lower() for lang in (p.get("languages") or ())),
        )
        for p in patterns
    )
    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    compiled_by_lang: dict[str, list[tuple[dict[str, Any], list[re.Pattern[str]]]]] = {}
    for pattern in patterns:
        if pattern.get("knowledge_only"):
            continue
        compiled_sinks: list[re.Pattern[str]] = []
        for raw_regex in pattern.get("sinks", []):
            try:
                compiled_sinks.append(re.compile(raw_regex))
            except re.error:
                continue
        if not compiled_sinks:
            continue
        for lang in pattern.get("languages", []):
            lang_key = str(lang).lower()
            compiled_by_lang.setdefault(lang_key, []).append((pattern, compiled_sinks))

    if len(cache) >= max_entries:
        cache.clear()
    cache[cache_key] = compiled_by_lang
    return compiled_by_lang


def _scan_template_file(
    rel_posix: str,
    text: str,
    hits: list[dict[str, Any]],
    seen_cwe: set[tuple[str, int, str]],
    redact_fn: Callable[[str], str],
    max_snippet_chars: int,
) -> None:
    blank_fn: Callable[[str], str] = _scan_attr(
        "_blank_template_comments", _blank_template_comments
    )
    line_patterns: tuple[tuple[dict[str, Any], re.Pattern[str]], ...] = _scan_attr(
        "_TEMPLATE_LINE_PATTERNS", _TEMPLATE_LINE_PATTERNS
    )
    open_tag_re: re.Pattern[str] = _scan_attr("_HTML_OPEN_TAG_RE", _HTML_OPEN_TAG_RE)
    unquoted_attr_re: re.Pattern[str] = _scan_attr(
        "_UNQUOTED_JINJA_ATTR_RE", _UNQUOTED_JINJA_ATTR_RE
    )
    unquoted_meta: dict[str, Any] = _scan_attr(
        "_TEMPLATE_UNQUOTED_ATTR_META", _TEMPLATE_UNQUOTED_ATTR_META
    )

    blanked_text = blank_fn(text)
    for lineno, line in enumerate(blanked_text.splitlines(), start=1):
        if not line.strip():
            continue
        for meta, regex in line_patterns:
            dedup_key = (rel_posix, lineno, meta["cwe_id"])
            if dedup_key in seen_cwe:
                continue
            if regex.search(line):
                seen_cwe.add(dedup_key)
                hits.append(
                    {
                        **meta,
                        "file_path": rel_posix,
                        "line": lineno,
                        "snippet": redact_fn(line.strip())[:max_snippet_chars],
                        "engine": "regex",
                    }
                )
    text_lines = blanked_text.splitlines()
    for tag_m in open_tag_re.finditer(blanked_text):
        tag_text = tag_m.group(0)
        for attr_m in unquoted_attr_re.finditer(tag_text):
            lineno = blanked_text.count("\n", 0, tag_m.start() + attr_m.start()) + 1
            dedup_key = (rel_posix, lineno, unquoted_meta["cwe_id"])
            if dedup_key in seen_cwe:
                continue
            seen_cwe.add(dedup_key)
            snippet_line = text_lines[lineno - 1] if 0 < lineno <= len(text_lines) else ""
            hits.append(
                {
                    **unquoted_meta,
                    "file_path": rel_posix,
                    "line": lineno,
                    "snippet": redact_fn(snippet_line.strip())[:max_snippet_chars],
                    "engine": "regex",
                }
            )


def _scan_headless_browser_lines(
    rel_posix: str,
    lang: str,
    lines: list[str],
    hits: list[dict[str, Any]],
    seen_cwe: set[tuple[str, int, str]],
    comment_fn: Callable[[str, str], bool],
    redact_fn: Callable[[str], str],
    max_snippet_chars: int,
) -> None:
    nav_meta: dict[str, Any] = _scan_attr("_HEADLESS_NAV_META", _HEADLESS_NAV_META)
    nav_re: re.Pattern[str] = _scan_attr("_HEADLESS_NAV_RE", _HEADLESS_NAV_RE)
    func_def_re: re.Pattern[str] = _scan_attr("_FUNC_DEF_PREFIX_RE", _FUNC_DEF_PREFIX_RE)
    static_http_re: re.Pattern[str] = _scan_attr("_STATIC_HTTP_ARG_RE", _STATIC_HTTP_ARG_RE)
    scheme_allow_re: re.Pattern[str] = _scan_attr("_SCHEME_ALLOWLIST_RE", _SCHEME_ALLOWLIST_RE)
    lookback_lines: int = _scan_attr(
        "_HEADLESS_GUARD_LOOKBACK_LINES", _HEADLESS_GUARD_LOOKBACK_LINES
    )
    denylist_meta: dict[str, Any] = _scan_attr("_FILE_URI_DENYLIST_META", _FILE_URI_DENYLIST_META)
    denylist_re: re.Pattern[str] = _scan_attr("_FILE_URI_DENYLIST_RE", _FILE_URI_DENYLIST_RE)

    for lineno, line in enumerate(lines, start=1):
        if comment_fn(lang, line):
            continue
        dedup_key = (rel_posix, lineno, nav_meta["cwe_id"])
        if dedup_key in seen_cwe:
            continue
        if denylist_re.search(line) and not scheme_allow_re.search(line):
            seen_cwe.add(dedup_key)
            hits.append(
                {
                    **denylist_meta,
                    "file_path": rel_posix,
                    "line": lineno,
                    "snippet": redact_fn(line.strip())[:max_snippet_chars],
                    "engine": "regex",
                }
            )
            continue
        for nav_m in nav_re.finditer(line):
            if func_def_re.search(line[: nav_m.start()]):
                continue
            if static_http_re.match(line[nav_m.end() :]):
                continue
            guard_window = "\n".join(lines[max(0, lineno - 1 - lookback_lines) : lineno])
            if scheme_allow_re.search(guard_window):
                continue
            seen_cwe.add(dedup_key)
            hits.append(
                {
                    **nav_meta,
                    "file_path": rel_posix,
                    "line": lineno,
                    "snippet": redact_fn(line.strip())[:max_snippet_chars],
                    "engine": "regex",
                }
            )
            break


def scan_code_with_offline_db(
    project_root: Path,
    *,
    exclude_patterns: Collection[str] | None = None,
    target_files: Collection[str] | None = None,
    store: OfflineVulnDbStore | None = None,
    max_files: int = 600,
) -> list[dict[str, Any]]:
    """Scan source files using Tree-sitter AST rules plus pre-compiled offline sink regexes."""
    root = Path(project_root).resolve(strict=True)
    if not root.is_dir():
        return []
    store_cls: type[OfflineVulnDbStore] = _scan_attr("OfflineVulnDbStore", OfflineVulnDbStore)
    active_store = store if store is not None else store_cls()
    get_compiled_fn: Callable[[list[dict[str, Any]]], _CompiledPatternsMap] = _scan_attr(
        "_get_compiled_patterns_by_lang", _get_compiled_patterns_by_lang
    )
    compiled_by_lang = get_compiled_fn(active_store.all_patterns())

    iter_files_fn = _scan_attr("_iter_source_files", _iter_source_files)
    ast_scan_fn: Callable[[str, str, str], list[dict[str, Any]]] = _scan_attr(
        "scan_file_with_ast_rules", scan_file_with_ast_rules
    )
    semantic_scan_fn = _scan_attr("scan_semantic_rules", scan_semantic_rules)
    redact_fn: Callable[[str], str] = _scan_attr("redact_secret_text", redact_secret_text)
    comment_fn: Callable[[str, str], bool] = _scan_attr(
        "_is_single_line_comment", _is_single_line_comment
    )
    max_code_bytes: int = _scan_attr("_MAX_CODE_FILE_BYTES", _MAX_CODE_FILE_BYTES)
    max_snippet_chars: int = _scan_attr("_MAX_SNIPPET_CHARS", _MAX_SNIPPET_CHARS)
    template_langs: frozenset[str] = _scan_attr("_TEMPLATE_LANGS", _TEMPLATE_LANGS)
    headless_langs: frozenset[str] = _scan_attr("_HEADLESS_BROWSER_LANGS", _HEADLESS_BROWSER_LANGS)

    hits: list[dict[str, Any]] = []
    seen_cwe: set[tuple[str, int, str]] = set()
    files: list[tuple[str, Path, str]] = iter_files_fn(
        root,
        exclude_patterns=exclude_patterns,
        target_files=target_files,
        max_files=max(1, max_files),
    )

    for rel_posix, target, lang in files:
        try:
            if target.stat().st_size > max_code_bytes:
                continue
            raw_bytes = target.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw_bytes[:4096]:
            continue
        text = raw_bytes.decode("utf-8", errors="ignore")

        if lang in template_langs:
            _scan_template_file(rel_posix, text, hits, seen_cwe, redact_fn, max_snippet_chars)
            continue

        # 1. Tree-sitter structural AST rules take priority per (file_path, line, cwe_id).
        for ast_hit in ast_scan_fn(rel_posix, text, lang):
            dedup_key = (
                ast_hit["file_path"],
                int(ast_hit["line"]),
                str(ast_hit.get("cwe_id") or ast_hit["pattern_id"]),
            )
            if dedup_key in seen_cwe:
                continue
            seen_cwe.add(dedup_key)
            ast_hit["snippet"] = redact_fn(str(ast_hit.get("snippet") or ""))[:max_snippet_chars]
            hits.append(ast_hit)

        # 2. High-precision semantic protocol/authz/deser rules run before raw regexes.
        for sem_hit in semantic_scan_fn(rel_posix, text, lang, skip_tests=True):
            dedup_key = (
                sem_hit["file_path"],
                int(sem_hit["line"]),
                str(sem_hit.get("cwe_id") or sem_hit["pattern_id"]),
            )
            if dedup_key in seen_cwe:
                continue
            seen_cwe.add(dedup_key)
            hits.append(sem_hit)

        lines = text.splitlines()
        # 3. Pre-compiled YAML regex patterns fill coverage gaps across all sinks.
        patterns = compiled_by_lang.get(lang)
        if patterns:
            for lineno, line in enumerate(lines, start=1):
                if comment_fn(lang, line):
                    continue
                for pattern, regexes in patterns:
                    dedup_key = (rel_posix, lineno, str(pattern.get("cwe_id") or pattern["id"]))
                    if dedup_key in seen_cwe:
                        continue
                    if any(regex.search(line) for regex in regexes):
                        seen_cwe.add(dedup_key)
                        hits.append(
                            {
                                "pattern_id": pattern["id"],
                                "title": pattern["title"],
                                "title_zh": pattern.get("title_zh", ""),
                                "cwe_id": pattern["cwe_id"],
                                "severity": pattern["severity"],
                                "category": pattern.get("category", ""),
                                "file_path": rel_posix,
                                "line": lineno,
                                "snippet": redact_fn(line.strip())[:max_snippet_chars],
                                "remediation": pattern.get("remediation", ""),
                                "engine": "regex",
                            }
                        )

        # 3. Built-in headless browser navigation and incomplete file:// denylist checks.
        if lang in headless_langs:
            _scan_headless_browser_lines(
                rel_posix,
                lang,
                lines,
                hits,
                seen_cwe,
                comment_fn,
                redact_fn,
                max_snippet_chars,
            )

    return hits
