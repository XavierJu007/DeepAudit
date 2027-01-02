"""Decomposed semantic vulnerability rule packs and shared helpers for ShadowLens v32."""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path
from typing import Any, cast

from ..iac_secrets import redact_secret_text

_FACADE_MODULE = "app.services.audit_engine.vuln_db.semantic_rules"


def _sr_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the facade module so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default

_MAX_SNIPPET_CHARS = 240

_TEST_DIR_PARTS: frozenset[str] = frozenset(
    {"test", "tests", "__tests__", "spec", "specs", "fixtures", "mocks", "testdata"}
)

_TEST_FILE_RE = re.compile(
    r"(?:^test_.*\.py$|_test\.(?:py|go|rb)$|_spec\.rb$|\.(?:test|spec)\.(?:[cm]?[jt]sx?)$|Tests?\.(?:java|cs)$)",
    re.IGNORECASE,
)

_SEMANTIC_LANGS: frozenset[str] = frozenset(
    {
        "python",
        "javascript",
        "typescript",
        "java",
        "kotlin",
        "go",
        "php",
        "csharp",
        "ruby",
        "rust",
        "c",
        "cpp",
    }
)

_LANG_ALIASES: dict[str, str] = {
    "cs": "csharp",
    "c#": "csharp",
    "dotnet": "csharp",
    "rs": "rust",
    "rb": "ruby",
    "rails": "ruby",
    "kt": "kotlin",
    "kts": "kotlin",
    "h": "c",
    "cc": "cpp",
    "cxx": "cpp",
    "hpp": "cpp",
}

_TENANT_CONTEXT_RE = re.compile(
    r"\b(?:tenant_id|tenantId|TenantID|org_id|orgId|OrgID|organization_id|organizationId|"
    r"workspace_id|workspaceId|current_tenant|TenantContext|owner_id|ownerId)\b|@Tenant\b"
)

_PATH_ALLOWLIST_GUARD_RE = re.compile(
    r"""
    (?:
        \b(?:ALLOWED_KIDS|ALLOWED_KEYS|key_?map|keyMap|keys_by_kid|kid_map)\b
      | \b(?:commonpath|is_relative_to|fullmatch)\s*\(
      | \.(?:basename|Base)\s*\([^)\n]*\bkid\b
      | \b(?:startswith|startsWith|HasPrefix)\s*\([^)\n]*(?:os\.sep|path\.sep|filepath\.Separator|["']/["'])
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)

_SQL_PARAM_MARKER_RE = re.compile(r"(?:\$\d+|\?|%s|%\([a-zA-Z_]\w*\)s|:[a-zA-Z_]\w*)")

_SQL_VERB_RE = re.compile(r"\b(?:SELECT|UPDATE|DELETE|INSERT)\b", re.IGNORECASE)

_FUNC_DECL_RE = re.compile(
    r"^\s*(?:(?:export|public|private|protected|internal|static|async|override|virtual|abstract|sealed|partial|pub|unsafe|default|suspend|inline)\s+)*"
    r"(?:def\s+(?:self\.)?|function\s+|func\s+|fun\s+|fn\s+)([A-Za-z_]\w*[?!]?)"
    r"|^\s*(?:(?:public|private|protected|internal|static|async|virtual|override|abstract|sealed|partial|new|unsafe|readonly|extern)\s+)+"
    r"[A-Za-z_][\w.<>\[\]?]*(?:,\s*[\w.<>\[\]?]+)*\s+([A-Za-z_]\w*)(?:<[^<>()\n]+>)?\s*\("
)

_JWT_SECRET_ASSIGN_RE = re.compile(
    r"""
    \b(?P<name>[A-Za-z_]*jwt[A-Za-z_]*secret[A-Za-z_]*|JWT_SECRET(?:_KEY)?|JWT_SIGNING_KEY)\b
    \s*[:=]\s*
    (?:
        (?:os\.getenv|os\.environ\.get|getenv|env\.get)\s*\([^,\n]+,\s*(?P<lit1>["'][^"']+["'])
      | (?:process\.env\.\w+|os\.getenv\([^)\n]+\))\s*(?:\|\||\?\?|\bor\b)\s*(?P<lit2>["'][^"']+["'])
      | (?P<lit3>["'][^"']+["'])
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)

_JWT_CALL_SECRET_RE = re.compile(
    r"\bjwt\.(?:encode|decode|sign|verify)\s*\(",
    re.IGNORECASE,
)

def _is_test_path(rel_posix: str) -> bool:
    parts = _sr_attr("Path", Path)(rel_posix.replace("\\", "/")).parts
    if any(part.lower() in _sr_attr("_TEST_DIR_PARTS", _TEST_DIR_PARTS) for part in parts[:-1]):
        return True
    return bool(_sr_attr("_TEST_FILE_RE", _TEST_FILE_RE).search(parts[-1])) if parts else False

def _blank_span(buf: list[str], start: int, end: int) -> None:
    for idx in range(start, min(end, len(buf))):
        if buf[idx] != "\n":
            buf[idx] = " "

def _blank_comments(text: str, lang: str) -> str:
    """Replace comments (and Python docstrings) with spaces while preserving line numbers."""
    buf = list(text)
    n = len(text)
    i = 0
    quote: str | None = None
    triple = False
    is_python = lang == "python"
    is_php = lang == "php"
    is_go = lang == "go"
    is_csharp = lang == "csharp"
    is_ruby = lang == "ruby"
    is_rust = lang == "rust"
    is_cpp = lang == "cpp"
    verbatim = False
    interp_stack: list[tuple[str, int]] = []
    brace_depth = 0

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if quote is not None:
            if verbatim:
                if ch == '"' and nxt == '"':
                    i += 2
                    continue
                if ch == '"':
                    quote = None
                    verbatim = False
                i += 1
                continue
            if (quote != "`" or is_ruby) and ch == "\\":
                i += 2
                continue
            if is_ruby and quote in {'"', "`"} and ch == "#" and nxt == "{":
                interp_stack.append((quote, brace_depth))
                quote = None
                brace_depth = 0
                i += 2
                continue
            if triple:
                if text[i : i + 3] == quote * 3:
                    quote = None
                    triple = False
                    i += 3
                    continue
            elif ch == quote:
                quote = None
            i += 1
            continue

        if is_ruby and interp_stack:
            if ch == "{":
                brace_depth += 1
                i += 1
                continue
            if ch == "}":
                if brace_depth == 0:
                    quote, brace_depth = interp_stack.pop()
                else:
                    brace_depth -= 1
                i += 1
                continue

        if (is_python or is_php or is_ruby) and ch == "#":
            end = text.find("\n", i)
            end = n if end == -1 else end
            _sr_attr("_blank_span", _blank_span)(buf, i, end)
            i = end
            continue

        if not is_python and not is_ruby:
            if ch == "/" and nxt == "/":
                end = text.find("\n", i)
                end = n if end == -1 else end
                _sr_attr("_blank_span", _blank_span)(buf, i, end)
                i = end
                continue
            if ch == "/" and nxt == "*":
                end = text.find("*/", i + 2)
                end = n if end == -1 else end + 2
                _sr_attr("_blank_span", _blank_span)(buf, i, end)
                i = end
                continue

        if is_csharp and ch == "@":
            if nxt == '"':
                quote = '"'
                verbatim = True
                triple = False
                i += 2
                continue
            if nxt == "$" and i + 2 < n and text[i + 2] == '"':
                quote = '"'
                verbatim = True
                triple = False
                i += 3
                continue

        if ch in {"'", '"'}:
            if is_cpp and ch == "'" and i > 0 and text[i - 1].isdigit() and nxt.isdigit():
                i += 1
                continue
            if is_rust and ch == "'":
                # Skip Rust lifetime annotations like 'a / 'static so they don't eat code.
                if i + 2 < n and text[i + 2] == "'":
                    i += 3
                    continue
                if i + 3 < n and text[i + 1] == "\\" and text[i + 3] == "'":
                    i += 4
                    continue
                i += 1
                continue
            if is_python and text[i : i + 3] == ch * 3:
                quote = ch
                triple = True
                i += 3
                continue
            quote = ch
            triple = False
            i += 1
            continue

        if ch == "`" and (is_go or is_ruby or lang in {"javascript", "typescript"}):
            quote = "`"
            triple = False
            i += 1
            continue

        i += 1

    if is_python:
        try:
            tree = _sr_attr("ast", ast).parse(text)
        except SyntaxError:
            return "".join(buf)
        raw_lines = text.splitlines(keepends=True)
        line_starts: list[int] = [0]
        for ln in raw_lines:
            line_starts.append(line_starts[-1] + len(ln))

        def _node_offset(lineno: int, col_bytes: int) -> int:
            raw_ln = raw_lines[lineno - 1]
            prefix = raw_ln.encode("utf-8")[:col_bytes].decode("utf-8", errors="ignore")
            return line_starts[lineno - 1] + len(prefix)

        for node in _sr_attr("ast", ast).walk(tree):
            if (
                isinstance(node, _sr_attr("ast", ast).Expr)
                and isinstance(node.value, _sr_attr("ast", ast).Constant)
                and isinstance(node.value.value, str)
                and node.end_lineno is not None
                and node.end_col_offset is not None
            ):
                s = _node_offset(node.lineno, node.col_offset)
                e = _node_offset(node.end_lineno, node.end_col_offset)
                _sr_attr("_blank_span", _blank_span)(buf, s, e)

    return "".join(buf)

def _extract_balanced_parens(text: str, open_idx: int) -> tuple[str, int]:
    """Return contents inside balanced (...) starting at open_idx and index of ')'."""
    if open_idx >= len(text) or text[open_idx] != "(":
        return "", open_idx
    depth = 0
    quote: str | None = None
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if quote is not None:
            if quote != "`" and ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i], i
        i += 1
    return text[open_idx + 1 :], n - 1

def _split_top_level_args(arg_str: str) -> list[str]:
    """Split call argument text on top-level commas."""
    parts: list[str] = []
    depth = 0
    quote: str | None = None
    start = 0
    i = 0
    n = len(arg_str)
    while i < n:
        ch = arg_str[i]
        if quote is not None:
            if quote != "`" and ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
        elif ch in {"(", "[", "{"}:
            depth += 1
        elif ch in {")", "]", "}"}:
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append(arg_str[start:i].strip())
            start = i + 1
        i += 1
    tail = arg_str[start:].strip()
    if tail:
        parts.append(tail)
    return parts

def _is_static_literal_expr(expr: str, lang: str) -> bool:
    """Return True if expr is purely static string literal(s) with no dynamic interpolation."""
    s = expr.strip()
    if not s:
        return True
    # Allow safe concatenation of static literals via '+'
    parts: list[str] = []
    depth = 0
    quote: str | None = None
    start = 0
    i = 0
    while i < len(s):
        ch = s[i]
        if quote is not None:
            if quote != "`" and ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
        elif ch in {"(", "[", "{"}:
            depth += 1
        elif ch in {")", "]", "}"}:
            depth = max(0, depth - 1)
        elif ch == "+" and depth == 0:
            parts.append(s[start:i].strip())
            start = i + 1
        i += 1
    parts.append(s[start:].strip())

    for part in parts:
        p = part.strip()
        if not p:
            return False
        if p.startswith(("f'", 'f"', "F'", 'F"', "rf'", 'rf"', "fr'", 'fr"')):
            if "{" in p:
                return False
            p = p.lstrip("fFrRbBuU")
        if lang == "csharp":
            if p.startswith(('$@"', '@$"', '$"')):
                if "{" in p:
                    return False
                p = p.lstrip("$@")
            elif p.startswith('@"'):
                p = p[1:]
        if p[0] == "`" and p[-1] == "`":
            if "${" in p and lang in {"javascript", "typescript"}:
                return False
            if "#{" in p and lang == "ruby":
                return False
            continue
        if p[0] in {"'", '"'} and p[-1] == p[0] and len(p) >= 2:
            inner = p[1:-1]
            if lang == "kotlin" and ("$" in inner):
                return False
            if lang == "php" and p[0] == '"' and "$" in inner:
                return False
            if lang == "ruby" and p[0] == '"' and "#{" in inner:
                return False
            continue
        return False
    return True

def _line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1

def _find_enclosing_window(
    lines: list[str], lineno: int, lang: str, *, max_before: int = 25, max_after: int = 35
) -> tuple[int, int]:
    """Return 0-based (start, end_exclusive) bounds approximating the enclosing function."""
    idx = max(0, min(lineno - 1, len(lines) - 1))
    start = max(0, idx - max_before)
    end = min(len(lines), idx + max_after)

    if lang == "python":
        def_indent: int | None = None
        for i in range(idx, max(-1, idx - 80), -1):
            m = _sr_attr("re", re).match(r"^(\s*)(?:async\s+)?def\s+\w+\s*\(", lines[i])
            if m:
                start = i
                def_indent = len(m.group(1))
                break
        if def_indent is not None:
            for i in range(idx + 1, min(len(lines), start + 120)):
                raw = lines[i]
                if not raw.strip():
                    continue
                cur_indent = len(raw) - len(raw.lstrip())
                if cur_indent <= def_indent and _sr_attr("re", re).match(
                    r"^(?:async\s+)?def\s+|^class\s+|^@", raw.lstrip()
                ):
                    end = i
                    break
        return start, end

    for i in range(idx, max(-1, idx - 80), -1):
        if _sr_attr("_FUNC_DECL_RE", _FUNC_DECL_RE).match(lines[i]):
            start = i
            break
    for i in range(idx + 1, min(len(lines), start + 120)):
        if _sr_attr("_FUNC_DECL_RE", _FUNC_DECL_RE).match(lines[i]):
            end = i
            break
    return start, end

def _redact_literal_secret(line: str) -> str:
    """Redact inline quoted secret literals before applying global secret redaction."""
    redacted = _sr_attr("_JWT_SECRET_ASSIGN_RE", _JWT_SECRET_ASSIGN_RE).sub(
        lambda m: m.group(0).replace(
            m.group("lit1") or m.group("lit2") or m.group("lit3"), '"<redacted>"'
        ),
        line,
    )
    m = _sr_attr("_JWT_CALL_SECRET_RE", _JWT_CALL_SECRET_RE).search(redacted)
    if m:
        args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(redacted, m.end() - 1)
        args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
        if len(args) >= 2:
            key_arg = args[1]
            if _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(key_arg, "python") and len(key_arg) >= 4:
                redacted = redacted.replace(key_arg, '"<redacted>"', 1)
            else:
                fb_m = _sr_attr("re", re).search(r"""(?:\|\||\?\?|\bor\b)\s*(["'][^"']+["'])""", key_arg)
                if fb_m:
                    redacted = redacted.replace(fb_m.group(1), '"<redacted>"', 1)
    return cast(str, _sr_attr("redact_secret_text", redact_secret_text)(redacted))

def _emit(
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
    *,
    rule_id: str,
    title: str,
    title_zh: str,
    description: str,
    cwe_id: str,
    severity: str,
    category: str,
    language: str,
    confidence: str,
    file_path: str,
    line: int,
    orig_lines: list[str],
    remediation: str,
    redact_secret: bool = False,
) -> None:
    if line < 1 or line > len(orig_lines):
        return
    dedup_key = (file_path, line, cwe_id)
    if dedup_key in seen:
        return
    seen.add(dedup_key)
    raw = orig_lines[line - 1].strip()
    snippet = _sr_attr("_redact_literal_secret", _redact_literal_secret)(raw) if redact_secret else _sr_attr("redact_secret_text", redact_secret_text)(raw)
    snippet = snippet[:_sr_attr("_MAX_SNIPPET_CHARS", _MAX_SNIPPET_CHARS)]
    out.append(
        {
            "pattern_id": rule_id,
            "rule_id": rule_id,
            "title": title,
            "title_zh": title_zh,
            "description": description,
            "cwe_id": cwe_id,
            "cwe": cwe_id,
            "severity": severity,
            "category": category,
            "language": language,
            "confidence": confidence,
            "file_path": file_path,
            "line": line,
            "snippet": snippet,
            "evidence": snippet,
            "remediation": remediation,
            "engine": "semantic",
        }
    )
