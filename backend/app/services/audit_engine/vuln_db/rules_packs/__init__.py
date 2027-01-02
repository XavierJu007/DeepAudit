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
    \b(?P<name>[A-Za-z_]{0,24}jwt[A-Za-z_]{0,24}secret[A-Za-z_]{0,24}|JWT_SECRET(?:_KEY)?|JWT_SIGNING_KEY)\b
    \s*[:=]\s*
    (?:
        (?:os\.getenv|os\.environ\.get|getenv|env\.get)\s*\([^,\n]+,\s*(?P<lit1>["'][^"'\n]+["'])
      | (?:process\.env\.\w+|os\.getenv\([^)\n]+\))\s*(?:\|\||\?\?|\bor\b)\s*(?P<lit2>["'][^"'\n]+["'])
      | (?P<lit3>["'][^"'\n]+["'])
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)

_JWT_CALL_SECRET_RE = re.compile(
    r"\bjwt\.(?:encode|decode|sign|verify)\s*\(",
    re.IGNORECASE,
)

_MAX_BALANCED_PAREN_SCAN = 1024
_MAX_UNCLOSED_PAREN_SLICE = 256
_PAREN_TOK_RE = re.compile(r"""['"`()\\]""")
_ARG_SPLIT_TOK_RE = re.compile(r"""['"`()\[\]{},\\]""")
_STATIC_LIT_TOK_RE = re.compile(r"""['"`()\[\]{}+\\]""")
_PY_DEF_RE = re.compile(r"^(\s*)(?:async\s+)?def\s+\w+\s*\(")
_PY_BLOCK_END_RE = re.compile(r"^(?:async\s+)?def\s+|^class\s+|^@")
_ALT2_ONLY_KEYWORDS: frozenset[str] = frozenset({"new", "readonly", "extern"})
_FUNC_DECL_KEYWORDS: frozenset[str] = frozenset(
    "def function func fun fn export public private protected internal static async "
    "override virtual abstract sealed partial pub unsafe default suspend inline new "
    "readonly extern".split()
)
_QUOTE_ESC_RE: dict[str, re.Pattern[str]] = {
    '"': re.compile(r'[\\"]'),
    "'": re.compile(r"[\\']"),
    "`": re.compile(r"[\\`]"),
}
_QUOTE_RUBY_RE: dict[str, re.Pattern[str]] = {
    '"': re.compile(r'[\\"#]'),
    "`": re.compile(r"[\\`#]"),
}
_CODE_TOK_RE: dict[str, re.Pattern[str]] = {
    "python": re.compile(r"""[#'"]"""),
    "ruby": re.compile(r"""[#'"`]"""),
    "ruby_interp": re.compile(r"""[#'"`{}]"""),
    "csharp": re.compile(r"""[/@'"]"""),
    "php": re.compile(r"""[#/'"]"""),
    "bt": re.compile(r"""[/'`"]"""),
    "default": re.compile(r"""[/'"]"""),
}


def _is_test_path(rel_posix: str) -> bool:
    parts = _sr_attr("Path", Path)(rel_posix.replace("\\", "/")).parts
    if any(part.lower() in _sr_attr("_TEST_DIR_PARTS", _TEST_DIR_PARTS) for part in parts[:-1]):
        return True
    return bool(_sr_attr("_TEST_FILE_RE", _TEST_FILE_RE).search(parts[-1])) if parts else False


def _blank_span(buf: list[str], start: int, end: int) -> None:
    stop = min(end, len(buf))
    if stop <= start:
        return
    if "\n" not in buf[start:stop]:
        buf[start:stop] = [" "] * (stop - start)
        return
    for idx in range(start, stop):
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
    blank_span = _sr_attr("_blank_span", _blank_span)
    code_tok_re = _CODE_TOK_RE.get(
        lang
        if lang in _CODE_TOK_RE
        else ("bt" if lang in {"go", "javascript", "typescript"} else "default"),
        _CODE_TOK_RE["default"],
    )
    ruby_interp_re = _CODE_TOK_RE["ruby_interp"]

    while i < n:
        if quote is not None:
            if verbatim:
                pos = text.find('"', i)
                if pos == -1:
                    break
                if pos + 1 < n and text[pos + 1] == '"':
                    i = pos + 2
                    continue
                quote = None
                verbatim = False
                i = pos + 1
                continue
            if quote == "`" and is_go:
                pos = text.find("`", i)
                if pos == -1:
                    break
                quote = None
                i = pos + 1
                continue
            q_re = (
                _QUOTE_RUBY_RE[quote]
                if (is_ruby and quote in _QUOTE_RUBY_RE)
                else _QUOTE_ESC_RE[quote]
            )
            qm = q_re.search(text, i)
            if qm is None:
                break
            i = qm.start()
            ch = text[i]
            nxt = text[i + 1] if i + 1 < n else ""
            if ch == "\\":
                i += 2
                continue
            if is_ruby and ch == "#":
                if nxt == "{":
                    interp_stack.append((quote, brace_depth))
                    quote = None
                    brace_depth = 0
                    i += 2
                    continue
                i += 1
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

        cm = (ruby_interp_re if (is_ruby and interp_stack) else code_tok_re).search(text, i)
        if cm is None:
            break
        i = cm.start()
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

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
            blank_span(buf, i, end)
            i = end
            continue

        if not is_python and not is_ruby:
            if ch == "/" and nxt == "/":
                end = text.find("\n", i)
                end = n if end == -1 else end
                blank_span(buf, i, end)
                i = end
                continue
            if ch == "/" and nxt == "*":
                end = text.find("*/", i + 2)
                end = n if end == -1 else end + 2
                blank_span(buf, i, end)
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
        ast_mod = _sr_attr("ast", ast)
        try:
            tree = ast_mod.parse(text)
        except (SyntaxError, ValueError, RecursionError):
            return "".join(buf)
        raw_lines = text.splitlines(keepends=True)
        line_starts: list[int] = [0]
        for ln in raw_lines:
            line_starts.append(line_starts[-1] + len(ln))

        def _node_offset(lineno: int, col_bytes: int) -> int:
            raw_ln = raw_lines[lineno - 1]
            prefix = raw_ln.encode("utf-8", errors="surrogatepass")[:col_bytes].decode(
                "utf-8", errors="ignore"
            )
            return line_starts[lineno - 1] + len(prefix)

        for node in ast_mod.walk(tree):
            if (
                isinstance(node, ast_mod.Expr)
                and isinstance(node.value, ast_mod.Constant)
                and isinstance(node.value.value, str)
                and node.end_lineno is not None
                and node.end_col_offset is not None
            ):
                s = _node_offset(node.lineno, node.col_offset)
                e = _node_offset(node.end_lineno, node.end_col_offset)
                blank_span(buf, s, e)

    return "".join(buf)


def _extract_balanced_parens(text: str, open_idx: int) -> tuple[str, int]:
    """Return contents inside balanced (...) starting at open_idx and index of ')'."""
    n = len(text)
    if open_idx < 0 or open_idx >= n or text[open_idx] != "(":
        return "", open_idx
    limit = min(n, open_idx + _MAX_BALANCED_PAREN_SCAN)
    first_close = text.find(")", open_idx + 1, limit)
    if first_close == -1:
        unclosed_end = min(n, open_idx + _MAX_UNCLOSED_PAREN_SLICE)
        return text[open_idx + 1 : unclosed_end], unclosed_end - 1
    fast = text[open_idx + 1 : first_close]
    if "(" not in fast and "'" not in fast and '"' not in fast and "`" not in fast:
        return fast, first_close

    depth = 0
    quote: str | None = None
    skip_until = open_idx
    for m in _PAREN_TOK_RE.finditer(text, open_idx, limit):
        pos = m.start()
        if pos < skip_until:
            continue
        ch = text[pos]
        if quote is not None:
            if quote != "`" and ch == "\\":
                skip_until = pos + 2
                continue
            if ch == quote:
                quote = None
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : pos], pos
    return text[open_idx + 1 : limit], limit - 1


def _split_top_level_args(arg_str: str) -> list[str]:
    """Split call argument text on top-level commas."""
    if "," not in arg_str:
        only = arg_str.strip()
        return [only] if only else []
    parts: list[str] = []
    depth = 0
    quote: str | None = None
    start = 0
    skip_until = 0
    for m in _ARG_SPLIT_TOK_RE.finditer(arg_str):
        pos = m.start()
        if pos < skip_until:
            continue
        ch = arg_str[pos]
        if quote is not None:
            if quote != "`" and ch == "\\":
                skip_until = pos + 2
                continue
            if ch == quote:
                quote = None
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
        elif ch in {"(", "[", "{"}:
            depth += 1
        elif ch in {")", "]", "}"}:
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append(arg_str[start:pos].strip())
            start = pos + 1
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
    if "+" not in s:
        parts = [s]
    else:
        parts = []
        depth = 0
        quote: str | None = None
        start = 0
        skip_until = 0
        for m in _STATIC_LIT_TOK_RE.finditer(s):
            pos = m.start()
            if pos < skip_until:
                continue
            ch = s[pos]
            if quote is not None:
                if quote != "`" and ch == "\\":
                    skip_until = pos + 2
                    continue
                if ch == quote:
                    quote = None
                continue
            if ch in {"'", '"', "`"}:
                quote = ch
            elif ch in {"(", "[", "{"}:
                depth += 1
            elif ch in {")", "]", "}"}:
                depth = max(0, depth - 1)
            elif ch == "+" and depth == 0:
                parts.append(s[start:pos].strip())
                start = pos + 1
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
        if len(p) >= 2 and p[0] == "`" and p[-1] == "`":
            if "${" in p and lang in {"javascript", "typescript"}:
                return False
            if "#{" in p and lang == "ruby":
                return False
            continue
        if len(p) >= 2 and p[0] in {"'", '"'} and p[-1] == p[0]:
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
    if not lines:
        return 0, 0
    idx = max(0, min(lineno - 1, len(lines) - 1))
    start = max(0, idx - max_before)
    end = min(len(lines), idx + max_after)

    if lang == "python":
        re_mod = _sr_attr("re", re)
        use_fast = re_mod is re
        def_indent: int | None = None
        for i in range(idx, max(-1, idx - 80), -1):
            ln = lines[i]
            if use_fast and "def " not in ln:
                continue
            m = (
                _PY_DEF_RE.match(ln)
                if use_fast
                else re_mod.match(r"^(\s*)(?:async\s+)?def\s+\w+\s*\(", ln)
            )
            if m:
                start = i
                def_indent = len(m.group(1))
                break
        if def_indent is not None and max_after > 0:
            for i in range(idx + 1, min(len(lines), start + 120)):
                raw = lines[i]
                stripped = raw.lstrip()
                if not stripped:
                    continue
                cur_indent = len(raw) - len(stripped)
                if cur_indent <= def_indent:
                    hit = (
                        _PY_BLOCK_END_RE.match(stripped)
                        if use_fast
                        else re_mod.match(r"^(?:async\s+)?def\s+|^class\s+|^@", stripped)
                    )
                    if hit:
                        end = i
                        break
        return start, end

    func_decl_re = _sr_attr("_FUNC_DECL_RE", _FUNC_DECL_RE)
    fast_decl = func_decl_re is _FUNC_DECL_RE
    for i in range(idx, max(-1, idx - 80), -1):
        ln = lines[i]
        if fast_decl:
            s = ln.lstrip()
            if not s or (first := s.split(None, 1)[0]) not in _FUNC_DECL_KEYWORDS:
                continue
            if first in _ALT2_ONLY_KEYWORDS and (
                (p := s.find("(")) == -1 or len(s[:p].split()) < 3
            ):
                continue
        if func_decl_re.match(ln):
            start = i
            break
    if max_after > 0:
        for i in range(idx + 1, min(len(lines), start + 120)):
            ln = lines[i]
            if fast_decl:
                s = ln.lstrip()
                if not s or (first := s.split(None, 1)[0]) not in _FUNC_DECL_KEYWORDS:
                    continue
                if first in _ALT2_ONLY_KEYWORDS and (
                    (p := s.find("(")) == -1 or len(s[:p].split()) < 3
                ):
                    continue
            if func_decl_re.match(ln):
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
        args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
            redacted, m.end() - 1
        )
        args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
        if len(args) >= 2:
            key_arg = args[1]
            if (
                _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(key_arg, "python")
                and len(key_arg) >= 4
            ):
                redacted = redacted.replace(key_arg, '"<redacted>"', 1)
            else:
                fb_m = _sr_attr("re", re).search(
                    r"""(?:\|\||\?\?|\bor\b)\s*(["'][^"']+["'])""", key_arg
                )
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
    snippet = (
        _sr_attr("_redact_literal_secret", _redact_literal_secret)(raw)
        if redact_secret
        else _sr_attr("redact_secret_text", redact_secret_text)(raw)
    )
    snippet = snippet[: _sr_attr("_MAX_SNIPPET_CHARS", _MAX_SNIPPET_CHARS)]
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
