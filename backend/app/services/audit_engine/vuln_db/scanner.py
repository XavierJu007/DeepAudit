"""Deterministic zero-Docker offline code pattern and dependency CVE scanners."""

from __future__ import annotations

import fnmatch
import json
import os
import re
import tomllib
from collections.abc import Collection
from pathlib import Path
from typing import Any

import yaml
from defusedxml import ElementTree as SafeET

from .ast_rules import scan_file_with_ast_rules
from .iac_secrets import redact_secret_text
from .semantic_rules import scan_semantic_rules
from .store import OfflineVulnDbStore

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        "target",
        "coverage",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)
_TEST_DIR_PARTS: frozenset[str] = frozenset(
    {"test", "tests", "__tests__", "spec", "specs", "fixtures", "mocks", "testdata"}
)
_TEST_FILE_RE = re.compile(
    r"(?:^test_.*\.py$|_test\.(?:py|go)$|\.(?:test|spec)\.(?:[cm]?[jt]sx?)$|Tests?\.java$)",
    re.IGNORECASE,
)
_EXT_TO_LANG: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".vue": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".go": "go",
    ".php": "php",
    ".phtml": "php",
    ".cs": "csharp",
    ".cshtml": "csharp",
    ".razor": "csharp",
    ".rb": "ruby",
    ".erb": "ruby",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".hxx": "cpp",
    ".html": "html",
    ".jinja": "jinja",
    ".jinja2": "jinja",
    ".j2": "jinja",
}
_TEMPLATE_LANGS: frozenset[str] = frozenset({"jinja", "html"})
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
_TEMPLATE_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->|\{#[\s\S]*?#\}")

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
_MAX_CODE_FILE_BYTES = 512 * 1024
_MAX_MANIFEST_BYTES = 8 * 1024 * 1024
_MAX_SNIPPET_CHARS = 240

_VERSION_TOKEN_RE = re.compile(
    r"^(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-._]?(dev|alpha|a|beta|b|rc|pre|c|snapshot|milestone|m)\.?(\d+)?)?(?:[-._]?(post|rev|r)\.?(\d+))?(?:[-+]([0-9A-Za-z._-]+))?$",
    re.IGNORECASE,
)
_PRE_RANK: dict[str, int] = {
    "dev": -4,
    "snapshot": -3,
    "alpha": -2,
    "a": -2,
    "milestone": -2,
    "m": -2,
    "beta": -1,
    "b": -1,
    "rc": 0,
    "pre": 0,
    "c": 0,
}

_REQ_PIN_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9._+!-]+)"
)
_GO_MOD_REQ_RE = re.compile(r"^\s*([^\s]+)\s+(v?[0-9][^\s]*)\s*(?://.*)?$")
_MAVEN_PROP_RE = re.compile(r"\$\{([^}]+)\}")
_YARN_HEADER_RE = re.compile(r'^"?([^"\s@][^"]*?)@[^":,]+')
_YARN_VERSION_RE = re.compile(r'^\s+version(?:\s+"([^"]+)"|:\s*"?([^"\s]+)"?)')
_PNPM_KEY_RE = re.compile(r"^/?((?:@[^/]+/)?[^@(]+)@([^(:]+)")


def _normalize_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def _normalize_pkg(ecosystem: str, name: str) -> str:
    if ecosystem.lower() == "pypi":
        return _normalize_pypi(name)
    return name.strip().lower()


def _parse_extra_segments(text: str) -> tuple[tuple[int, int | str], ...]:
    """Split suffix tokens into typed comparable tuples preserving numeric/chronological order."""
    if not text:
        return ()
    parts: list[tuple[int, int | str]] = []
    for tok in re.split(r"[._-]+", text):
        if not tok:
            continue
        if tok.isdigit():
            parts.append((0, int(tok)))
        else:
            for chunk in re.findall(r"\d+|[a-z]+", tok.lower()):
                if chunk.isdigit():
                    parts.append((0, int(chunk)))
                else:
                    parts.append((1, chunk))
    return tuple(parts)


_GO_PRERELEASE_PSEUDO_RE = re.compile(r"^0\.(\d{14})(?:-[0-9a-f]+)?$", re.IGNORECASE)
_EXTRA_PRE_RE = re.compile(
    r"^(dev|snapshot|alpha|a|milestone|m|beta|b|rc|pre|c)(?:\.?(\d+))?(?:[._-](.+))?$",
    re.IGNORECASE,
)


def _parse_version(
    raw: str,
) -> tuple[
    int,
    tuple[int, ...],
    int,
    int,
    tuple[tuple[int, int | str], ...],
    int,
    int,
    tuple[tuple[int, int | str], ...],
] | None:
    """Parse SemVer / PEP440 / Maven / Go pseudo-version strings into a comparable tuple."""
    text = raw.strip()
    if not text:
        return None
    if text[0] in {"v", "V"} and len(text) > 1 and text[1].isdigit():
        text = text[1:]
    # Strip build metadata (+...) before parsing core components
    text = text.split("+", 1)[0].strip()
    match = _VERSION_TOKEN_RE.match(text)
    if not match:
        # Fallback: extract leading dotted numeric sequence if concrete (e.g. 2.13.4.Final)
        lead = re.match(r"^(\d+(?:\.\d+)*)(?:[.-](?:final|release|ga))?$", text, re.IGNORECASE)
        if not lead:
            return None
        nums = tuple(int(p) for p in lead.group(1).split("."))
        return (0, nums, 1, 0, (), 0, 0, ())

    epoch = int(match.group(1)) if match.group(1) else 0
    release = tuple(int(p) for p in match.group(2).split("."))
    pre_label = (match.group(3) or "").lower()
    pre_num = int(match.group(4)) if match.group(4) else 0
    post_label = match.group(5)
    post_num = int(match.group(6)) if match.group(6) else 0
    extra = match.group(7) or ""

    post_flag = 1 if post_label else 0
    pre_sub: tuple[tuple[int, int | str], ...] = ()
    extra_sub: tuple[tuple[int, int | str], ...] = ()

    if pre_label:
        # Pre-release sorts before final release (phase=0 vs final phase=1)
        phase = 0
        pre_rank = _PRE_RANK.get(pre_label, -1)
        pre_sub = ((0, pre_num), *_parse_extra_segments(extra))
    elif extra and _GO_PRERELEASE_PSEUDO_RE.match(extra):
        phase = 0
        pre_rank = -5
        pre_sub = _parse_extra_segments(extra)
    elif extra and (epre := _EXTRA_PRE_RE.match(extra)):
        phase = 0
        pre_rank = _PRE_RANK.get(epre.group(1).lower(), -1)
        ep_num = int(epre.group(2)) if epre.group(2) else 0
        ep_rest = epre.group(3) or ""
        pre_sub = ((0, ep_num), *_parse_extra_segments(ep_rest))
    else:
        phase = 1
        pre_rank = 0
        extra_sub = _parse_extra_segments(extra)

    return (epoch, release, phase, pre_rank, pre_sub, post_flag, post_num, extra_sub)


def compare_versions(version_a: str, version_b: str) -> int | None:
    """Compare two version strings: returns -1, 0, 1, or None if unparseable."""
    parsed_a = _parse_version(version_a)
    parsed_b = _parse_version(version_b)
    if parsed_a is None or parsed_b is None:
        return None
    epoch_a, rel_a, phase_a, pre_rank_a, psub_a, post_f_a, post_a, ex_a = parsed_a
    epoch_b, rel_b, phase_b, pre_rank_b, psub_b, post_f_b, post_b, ex_b = parsed_b
    max_len = max(len(rel_a), len(rel_b))
    padded_a = rel_a + (0,) * (max_len - len(rel_a))
    padded_b = rel_b + (0,) * (max_len - len(rel_b))
    key_a = (epoch_a, padded_a, phase_a, pre_rank_a, psub_a, post_f_a, post_a, ex_a)
    key_b = (epoch_b, padded_b, phase_b, pre_rank_b, psub_b, post_f_b, post_b, ex_b)
    if key_a < key_b:
        return -1
    if key_a > key_b:
        return 1
    return 0


def is_version_affected(version: str, affected_ranges: list[Any]) -> bool:
    """Return True if ``version`` falls inside any affected range entry."""
    if not affected_ranges:
        return False
    if _parse_version(version) is None:
        return False
    for item in affected_ranges:
        if not isinstance(item, dict):
            continue
        introduced = str(item.get("introduced") or "0")
        if introduced != "0":
            cmp_intro = compare_versions(version, introduced)
            if cmp_intro is None or cmp_intro < 0:
                continue
        fixed = item.get("fixed")
        if fixed:
            cmp_fixed = compare_versions(version, str(fixed))
            if cmp_fixed is not None and cmp_fixed < 0:
                return True
            continue
        last_affected = item.get("last_affected")
        if last_affected:
            cmp_last = compare_versions(version, str(last_affected))
            if cmp_last is not None and cmp_last <= 0:
                return True
            continue
        return True
    return False


def _is_excluded(rel_posix: str, name: str, patterns: tuple[str, ...]) -> bool:
    for pattern in patterns:
        if fnmatch.fnmatch(rel_posix, pattern) or fnmatch.fnmatch(name, pattern):
            return True
    return False


def _is_test_path(rel_posix: str) -> bool:
    parts = Path(rel_posix).parts
    if any(part.lower() in _TEST_DIR_PARTS for part in parts[:-1]):
        return True
    return bool(_TEST_FILE_RE.search(parts[-1])) if parts else False


def _is_single_line_comment(lang: str, line: str) -> bool:
    stripped = line.lstrip()
    if not stripped:
        return True
    if lang == "python":
        return stripped.startswith("#")
    if lang == "php":
        return stripped.startswith(("//", "#", "/*", "*/", "* "))
    if lang in _TEMPLATE_LANGS:
        return stripped.startswith(("{#", "<!--"))
    return stripped.startswith(("//", "/*", "*/", "* "))


def _blank_template_comments(text: str) -> str:
    return _TEMPLATE_COMMENT_RE.sub(
        lambda m: re.sub(r"[^\n]", " ", m.group(0)),
        text,
    )


def _iter_source_files(
    root: Path,
    *,
    exclude_patterns: Collection[str] | None,
    target_files: Collection[str] | None,
    max_files: int,
) -> list[tuple[str, Path, str]]:
    normalized_excludes = tuple(
        pat.strip().rstrip("/") for pat in (exclude_patterns or ()) if pat and pat.strip()
    )
    results: list[tuple[str, Path, str]] = []

    if target_files is not None:
        for raw_rel in target_files:
            if len(results) >= max_files:
                break
            rel = str(raw_rel).replace("\\", "/").lstrip("/")
            if not rel or ".." in Path(rel).parts or "\x00" in rel:
                continue
            if any(part in _SKIP_DIRS for part in Path(rel).parts):
                continue
            if _is_test_path(rel):
                continue
            candidate = root / rel
            if candidate.is_symlink():
                try:
                    resolved = candidate.resolve(strict=True)
                except OSError:
                    continue
                if not resolved.is_relative_to(root) or not resolved.is_file():
                    continue
                target = resolved
            else:
                try:
                    resolved = candidate.resolve(strict=True)
                except OSError:
                    continue
                if not resolved.is_relative_to(root) or not resolved.is_file():
                    continue
                target = resolved
            lang = _EXT_TO_LANG.get(target.suffix.lower())
            if not lang or _is_excluded(rel, target.name, normalized_excludes):
                continue
            results.append((rel, target, lang))
        return results

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(dirpath)
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in _SKIP_DIRS or dirname.lower() in _TEST_DIR_PARTS:
                continue
            child = current / dirname
            if child.is_symlink():
                continue
            rel_dir = child.relative_to(root).as_posix()
            if _is_excluded(rel_dir, dirname, normalized_excludes):
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            if len(results) >= max_files:
                return results
            fpath = current / filename
            rel_posix = fpath.relative_to(root).as_posix()
            if _is_excluded(rel_posix, filename, normalized_excludes) or _is_test_path(rel_posix):
                continue
            if fpath.is_symlink():
                try:
                    resolved = fpath.resolve(strict=True)
                except OSError:
                    continue
                if not resolved.is_relative_to(root) or not resolved.is_file():
                    continue
                target = resolved
            elif fpath.is_file():
                target = fpath
            else:
                continue
            lang = (
                _EXT_TO_LANG.get(filename[filename.rfind(".") :].lower())
                if "." in filename
                else None
            )
            if not lang:
                continue
            results.append((rel_posix, target, lang))

    return results


_COMPILED_PATTERNS_CACHE: dict[
    tuple[tuple[str, bool, tuple[str, ...], tuple[str, ...]], ...],
    dict[str, list[tuple[dict[str, Any], list[re.Pattern[str]]]]],
] = {}
_MAX_COMPILED_CACHE_ENTRIES = 8


def _get_compiled_patterns_by_lang(
    patterns: list[dict[str, Any]],
) -> dict[str, list[tuple[dict[str, Any], list[re.Pattern[str]]]]]:
    cache_key = tuple(
        (
            str(p.get("id") or ""),
            bool(p.get("knowledge_only")),
            tuple(str(s) for s in (p.get("sinks") or ())),
            tuple(str(lang).lower() for lang in (p.get("languages") or ())),
        )
        for p in patterns
    )
    cached = _COMPILED_PATTERNS_CACHE.get(cache_key)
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

    if len(_COMPILED_PATTERNS_CACHE) >= _MAX_COMPILED_CACHE_ENTRIES:
        _COMPILED_PATTERNS_CACHE.clear()
    _COMPILED_PATTERNS_CACHE[cache_key] = compiled_by_lang
    return compiled_by_lang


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
    active_store = store if store is not None else OfflineVulnDbStore()
    compiled_by_lang = _get_compiled_patterns_by_lang(active_store.all_patterns())

    hits: list[dict[str, Any]] = []
    seen_cwe: set[tuple[str, int, str]] = set()
    files = _iter_source_files(
        root,
        exclude_patterns=exclude_patterns,
        target_files=target_files,
        max_files=max(1, max_files),
    )

    for rel_posix, target, lang in files:
        try:
            if target.stat().st_size > _MAX_CODE_FILE_BYTES:
                continue
            raw_bytes = target.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw_bytes[:4096]:
            continue
        text = raw_bytes.decode("utf-8", errors="ignore")

        if lang in _TEMPLATE_LANGS:
            blanked_text = _blank_template_comments(text)
            for lineno, line in enumerate(blanked_text.splitlines(), start=1):
                if not line.strip():
                    continue
                for meta, regex in _TEMPLATE_LINE_PATTERNS:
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
                                "snippet": redact_secret_text(line.strip())[:_MAX_SNIPPET_CHARS],
                                "engine": "regex",
                            }
                        )
            text_lines = blanked_text.splitlines()
            for tag_m in _HTML_OPEN_TAG_RE.finditer(blanked_text):
                tag_text = tag_m.group(0)
                for attr_m in _UNQUOTED_JINJA_ATTR_RE.finditer(tag_text):
                    lineno = blanked_text.count("\n", 0, tag_m.start() + attr_m.start()) + 1
                    dedup_key = (rel_posix, lineno, _TEMPLATE_UNQUOTED_ATTR_META["cwe_id"])
                    if dedup_key in seen_cwe:
                        continue
                    seen_cwe.add(dedup_key)
                    snippet_line = text_lines[lineno - 1] if 0 < lineno <= len(text_lines) else ""
                    hits.append(
                        {
                            **_TEMPLATE_UNQUOTED_ATTR_META,
                            "file_path": rel_posix,
                            "line": lineno,
                            "snippet": redact_secret_text(snippet_line.strip())[
                                :_MAX_SNIPPET_CHARS
                            ],
                            "engine": "regex",
                        }
                    )
            continue

        # 1. Tree-sitter structural AST rules take priority per (file_path, line, cwe_id).
        for ast_hit in scan_file_with_ast_rules(rel_posix, text, lang):
            dedup_key = (
                ast_hit["file_path"],
                int(ast_hit["line"]),
                str(ast_hit.get("cwe_id") or ast_hit["pattern_id"]),
            )
            if dedup_key in seen_cwe:
                continue
            seen_cwe.add(dedup_key)
            ast_hit["snippet"] = redact_secret_text(str(ast_hit.get("snippet") or ""))[
                :_MAX_SNIPPET_CHARS
            ]
            hits.append(ast_hit)

        # 2. High-precision semantic protocol/authz/deser rules run before raw regexes.
        for sem_hit in scan_semantic_rules(rel_posix, text, lang, skip_tests=True):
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
                if _is_single_line_comment(lang, line):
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
                                "snippet": redact_secret_text(line.strip())[:_MAX_SNIPPET_CHARS],
                                "remediation": pattern.get("remediation", ""),
                                "engine": "regex",
                            }
                        )

        # 3. Built-in headless browser navigation and incomplete file:// denylist checks.
        if lang in _HEADLESS_BROWSER_LANGS:
            for lineno, line in enumerate(lines, start=1):
                if _is_single_line_comment(lang, line):
                    continue
                dedup_key = (rel_posix, lineno, _HEADLESS_NAV_META["cwe_id"])
                if dedup_key in seen_cwe:
                    continue
                if _FILE_URI_DENYLIST_RE.search(line) and not _SCHEME_ALLOWLIST_RE.search(line):
                    seen_cwe.add(dedup_key)
                    hits.append(
                        {
                            **_FILE_URI_DENYLIST_META,
                            "file_path": rel_posix,
                            "line": lineno,
                            "snippet": redact_secret_text(line.strip())[:_MAX_SNIPPET_CHARS],
                            "engine": "regex",
                        }
                    )
                    continue
                for nav_m in _HEADLESS_NAV_RE.finditer(line):
                    if _FUNC_DEF_PREFIX_RE.search(line[: nav_m.start()]):
                        continue
                    if _STATIC_HTTP_ARG_RE.match(line[nav_m.end() :]):
                        continue
                    guard_window = "\n".join(
                        lines[max(0, lineno - 1 - _HEADLESS_GUARD_LOOKBACK_LINES) : lineno]
                    )
                    if _SCHEME_ALLOWLIST_RE.search(guard_window):
                        continue
                    seen_cwe.add(dedup_key)
                    hits.append(
                        {
                            **_HEADLESS_NAV_META,
                            "file_path": rel_posix,
                            "line": lineno,
                            "snippet": redact_secret_text(line.strip())[:_MAX_SNIPPET_CHARS],
                            "engine": "regex",
                        }
                    )
                    break

    return hits


def _parse_requirements_txt(text: str) -> list[tuple[str, str, str]]:
    deps: list[tuple[str, str, str]] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = _REQ_PIN_RE.match(line)
        if match:
            deps.append(("PyPI", match.group(1), match.group(2)))
    return deps


def _parse_pyproject_toml(text: str) -> list[tuple[str, str, str]]:
    deps: list[tuple[str, str, str]] = []
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return deps
    raw_project = doc.get("project")
    project: dict[str, Any] = raw_project if isinstance(raw_project, dict) else {}
    raw_specs: list[Any] = []
    if isinstance(project.get("dependencies"), list):
        raw_specs.extend(project["dependencies"])
    opt = project.get("optional-dependencies")
    if isinstance(opt, dict):
        for group_list in opt.values():
            if isinstance(group_list, list):
                raw_specs.extend(group_list)
    for spec in raw_specs:
        if isinstance(spec, str):
            line = spec.split(";", 1)[0].strip()
            match = _REQ_PIN_RE.match(line)
            if match:
                deps.append(("PyPI", match.group(1), match.group(2)))

    poetry_deps = (
        doc.get("tool", {}).get("poetry", {}).get("dependencies")
        if isinstance(doc.get("tool"), dict)
        else None
    )
    if isinstance(poetry_deps, dict):
        for pkg, spec in poetry_deps.items():
            if pkg.lower() == "python":
                continue
            ver = ""
            if isinstance(spec, str):
                ver = spec.strip()
            elif isinstance(spec, dict) and isinstance(spec.get("version"), str):
                ver = spec["version"].strip()
            if ver.startswith("=="):
                ver = ver[2:].strip()
            elif ver.startswith("="):
                ver = ver[1:].strip()
            if _parse_version(ver) is None:
                continue
            deps.append(("PyPI", pkg, ver))
    return deps


def _parse_package_lock_json(text: str) -> list[tuple[str, str, str]]:
    deps: list[tuple[str, str, str]] = []
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return deps
    if not isinstance(doc, dict):
        return deps

    packages = doc.get("packages")
    if isinstance(packages, dict):
        for pkg_path, meta in packages.items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            ver = meta.get("version")
            if not isinstance(ver, str) or not ver.strip():
                continue
            idx = pkg_path.rfind("node_modules/")
            if idx == -1:
                continue
            pkg_name = pkg_path[idx + len("node_modules/") :].strip()
            if pkg_name:
                deps.append(("npm", pkg_name, ver.strip()))

    def walk_v1(node: dict[str, Any]) -> None:
        raw_deps = node.get("dependencies")
        if not isinstance(raw_deps, dict):
            return
        for pkg_name, meta in raw_deps.items():
            if not isinstance(meta, dict):
                continue
            ver = meta.get("version")
            if (
                isinstance(ver, str)
                and ver.strip()
                and not ver.startswith(("file:", "git+", "http"))
            ):
                deps.append(("npm", pkg_name, ver.strip()))
            walk_v1(meta)

    if not packages:
        walk_v1(doc)
    return deps


def _parse_pnpm_lock_yaml(text: str) -> list[tuple[str, str, str]]:
    deps: list[tuple[str, str, str]] = []
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return deps
    if not isinstance(doc, dict):
        return deps
    packages = doc.get("packages")
    if not isinstance(packages, dict):
        return deps
    for raw_key in packages:
        if not isinstance(raw_key, str):
            continue
        match = _PNPM_KEY_RE.match(raw_key.strip())
        if match:
            deps.append(("npm", match.group(1), match.group(2)))
    return deps


def _parse_yarn_lock(text: str) -> list[tuple[str, str, str]]:
    deps: list[tuple[str, str, str]] = []
    current_pkg: str | None = None
    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if not raw_line[0].isspace():
            header_first = raw_line.split(",", 1)[0].strip()
            # Handle Yarn Berry '@scope/pkg@npm:^1.0.0:' and classic '"pkg@^1.0.0":'
            header_first = header_first.rstrip(":").strip('"')
            if header_first.startswith("@"):
                at_idx = header_first.find("@", 1)
                current_pkg = header_first[:at_idx] if at_idx > 1 else None
            else:
                match = _YARN_HEADER_RE.match(header_first)
                current_pkg = match.group(1) if match else header_first.split("@", 1)[0]
            continue
        if current_pkg:
            vm = _YARN_VERSION_RE.match(raw_line)
            if vm:
                ver = (vm.group(1) or vm.group(2) or "").strip()
                if ver:
                    deps.append(("npm", current_pkg, ver))
                current_pkg = None
    return deps


def _parse_go_mod(text: str) -> list[tuple[str, str, str]]:
    deps: list[tuple[str, str, str]] = []
    in_require = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require:
            if line == ")":
                in_require = False
                continue
            match = _GO_MOD_REQ_RE.match(line)
            if match:
                deps.append(("Go", match.group(1), match.group(2)))
        elif line.startswith("require "):
            rest = line[len("require ") :].strip()
            match = _GO_MOD_REQ_RE.match(rest)
            if match:
                deps.append(("Go", match.group(1), match.group(2)))
    return deps


def _strip_xml_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _parse_pom_xml(text: str) -> list[tuple[str, str, str]]:
    deps: list[tuple[str, str, str]] = []
    try:
        root = SafeET.fromstring(text)
    except Exception:
        return deps

    props: dict[str, str] = {}
    for elem in root.iter():
        if _strip_xml_ns(elem.tag) == "properties":
            for child in elem:
                val = (child.text or "").strip()
                if val:
                    props[_strip_xml_ns(child.tag)] = val

    def resolve_prop(val: str) -> str:
        return _MAVEN_PROP_RE.sub(lambda m: props.get(m.group(1), m.group(0)), val).strip()

    for elem in root.iter():
        if _strip_xml_ns(elem.tag) != "dependency":
            continue
        fields: dict[str, str] = {}
        for child in elem:
            fields[_strip_xml_ns(child.tag)] = (child.text or "").strip()
        group_id = resolve_prop(fields.get("groupId", ""))
        artifact_id = resolve_prop(fields.get("artifactId", ""))
        version = resolve_prop(fields.get("version", ""))
        if group_id and artifact_id and version and "${" not in version:
            deps.append(("Maven", f"{group_id}:{artifact_id}", version))
    return deps


def _parse_cargo_lock(text: str) -> list[tuple[str, str, str]]:
    deps: list[tuple[str, str, str]] = []
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return deps
    packages = doc.get("package")
    if isinstance(packages, list):
        for pkg in packages:
            if not isinstance(pkg, dict):
                continue
            name = pkg.get("name")
            ver = pkg.get("version")
            if isinstance(name, str) and isinstance(ver, str) and name.strip() and ver.strip():
                deps.append(("crates.io", name.strip(), ver.strip()))
    return deps


def _parse_composer_lock(text: str) -> list[tuple[str, str, str]]:
    deps: list[tuple[str, str, str]] = []
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return deps
    if not isinstance(doc, dict):
        return deps
    for section in ("packages", "packages-dev"):
        entries = doc.get(section)
        if not isinstance(entries, list):
            continue
        for pkg in entries:
            if not isinstance(pkg, dict):
                continue
            name = pkg.get("name")
            ver = pkg.get("version")
            if isinstance(name, str) and isinstance(ver, str) and name.strip() and ver.strip():
                deps.append(("Packagist", name.strip(), ver.strip()))
    return deps


_MANIFEST_PARSERS = {
    "requirements.txt": _parse_requirements_txt,
    "pyproject.toml": _parse_pyproject_toml,
    "package-lock.json": _parse_package_lock_json,
    "pnpm-lock.yaml": _parse_pnpm_lock_yaml,
    "yarn.lock": _parse_yarn_lock,
    "go.mod": _parse_go_mod,
    "pom.xml": _parse_pom_xml,
    "Cargo.lock": _parse_cargo_lock,
    "composer.lock": _parse_composer_lock,
}


def scan_dependencies_offline(
    project_root: Path,
    *,
    store: OfflineVulnDbStore | None = None,
) -> list[dict[str, Any]]:
    """Parse supported dependency manifests/lockfiles and match offline CVEs/OSV advisories."""
    root = Path(project_root).resolve(strict=True)
    if not root.is_dir():
        return []
    active_store = store if store is not None else OfflineVulnDbStore()

    cve_index: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for cve in active_store.all_cves():
        eco = cve.get("ecosystem", "")
        pkg = cve.get("package", "")
        key = (eco.lower(), _normalize_pkg(eco, pkg))
        cve_index.setdefault(key, []).append(cve)

    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str, str]] = set()

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = [
            d for d in sorted(dirnames) if d not in _SKIP_DIRS and not (current / d).is_symlink()
        ]
        for filename in sorted(filenames):
            parser = _MANIFEST_PARSERS.get(filename)
            if parser is None:
                continue
            fpath = current / filename
            rel_posix = fpath.relative_to(root).as_posix()
            if fpath.is_symlink():
                try:
                    target = fpath.resolve(strict=True)
                except OSError:
                    continue
                if not target.is_relative_to(root) or not target.is_file():
                    continue
            elif fpath.is_file():
                target = fpath
            else:
                continue
            try:
                if target.stat().st_size > _MAX_MANIFEST_BYTES:
                    continue
                content = target.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for eco, pkg, version in parser(content):
                matches = cve_index.get((eco.lower(), _normalize_pkg(eco, pkg)))
                if not matches:
                    continue
                for cve in matches:
                    if not is_version_affected(version, cve.get("affected_ranges", [])):
                        continue
                    dedup = (cve["id"], eco, pkg, rel_posix, version)
                    if dedup in seen:
                        continue
                    seen.add(dedup)
                    findings.append(
                        {
                            "id": cve["id"],
                            "ecosystem": eco,
                            "package": pkg,
                            "installed_version": version,
                            "fixed_version": cve.get("fixed_version", ""),
                            "severity": cve["severity"],
                            "cvss": cve.get("cvss"),
                            "cwe_ids": list(cve.get("cwe_ids", [])),
                            "manifest_path": rel_posix,
                            "summary": cve.get("summary", ""),
                            "remediation": cve.get("remediation", ""),
                        }
                    )

    return findings
