"""Frontend file discovery, comment stripping, Vue SFC slicing, and scope indexing."""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from app.services.audit_engine.scale_scheduler import prioritize_repo_files

from .constants import (
    _CLASS_DECL_RE,
    _CLASS_METHOD_RE,
    _CONST_FUNC_RE,
    _FRONTEND_SUFFIXES,
    _FUNC_DECL_RE,
    _JS_CONTROL_KEYWORDS,
    _MAX_FILE_BYTES,
    _MAX_SNIPPET_LEN,
    _SKIP_DIRS,
    _TEST_FILE_RE,
    _VUE_COMPONENT_NAME_RE,
    _VUE_SCRIPT_RE,
    _VUE_TEMPLATE_RE,
)


def _empty_report() -> dict[str, Any]:
    return {
        "api_calls": [],
        "client_guards": [],
        "dom_sinks": [],
        "frontend_only_authz_gaps": [],
        "stored_dom_xss_candidates": [],
        "client_sinks": [],
        "summary": {
            "files_scanned": 0,
            "api_calls": 0,
            "client_guards": 0,
            "dom_sinks": 0,
            "frontend_only_authz_gaps": 0,
            "stored_dom_xss_candidates": 0,
            "client_sinks": 0,
            "postmessage_origin_missing": 0,
            "prototype_pollution_sink": 0,
        },
    }


def _sanitize_snippet(text: str, root: Path) -> str:
    clean = " ".join(text.split())
    for candidate in (str(root), str(root.resolve(strict=False))):
        if candidate and candidate in clean:
            clean = clean.replace(candidate, "<repo>")
    return clean[:_MAX_SNIPPET_LEN]


def _is_test_file(name: str) -> bool:
    return bool(_TEST_FILE_RE.match(name))


def _dedupe(items: Sequence[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        clean = item.strip()
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
    return out


def _collect_frontend_files(repo_root: Path, max_files: int) -> list[tuple[str, Path]]:
    root = repo_root.resolve()
    if not root.is_dir() or max_files <= 0:
        return []
    collected: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d not in _SKIP_DIRS and not (Path(dirpath) / d).is_symlink()
        )
        for fname in sorted(filenames):
            if _is_test_file(fname):
                continue
            if PurePosixPath(fname).suffix.lower() not in _FRONTEND_SUFFIXES:
                continue
            full = Path(dirpath) / fname
            try:
                if full.is_symlink():
                    resolved = full.resolve()
                    if not resolved.is_relative_to(root) or not resolved.is_file():
                        continue
                    size = resolved.stat().st_size
                else:
                    st = full.lstat()
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    size = st.st_size
                if size > _MAX_FILE_BYTES:
                    continue
                rel = full.relative_to(root).as_posix()
            except OSError:
                continue
            collected.append((rel, full))
    return prioritize_repo_files(collected, max_files=max_files)


def _strip_html_comments(text: str) -> str:
    return re.sub(
        r"<!--.*?-->",
        lambda m: re.sub(r"[^\n]", " ", m.group(0)),
        text,
        flags=re.S,
    )


def _strip_js_comments(text: str) -> str:
    """Replace JS/TS comments with spaces while preserving line numbers.

    Single/double-quoted string state resets on unescaped newlines so prose
    apostrophes inside JSX never swallow subsequent lines.
    """
    out: list[str] = []
    n = len(text)
    i = 0
    quote: str | None = None
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == quote or (ch == "\n" and quote in {"'", '"'}):
                quote = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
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


def _mask_non_match_sections(text: str, spans: list[tuple[int, int]]) -> str:
    if not spans:
        return re.sub(r"[^\n]", " ", text)
    chars = [c if c == "\n" else " " for c in text]
    for start, end in spans:
        for idx in range(start, end):
            chars[idx] = text[idx]
    return "".join(chars)


def _prepare_vue_sections(raw_text: str) -> tuple[str, str, str]:
    """Return (template_text, script_text, combined_text) preserving line numbers."""
    template_spans = [(m.start(1), m.end(1)) for m in _VUE_TEMPLATE_RE.finditer(raw_text)]
    script_spans = [(m.start(1), m.end(1)) for m in _VUE_SCRIPT_RE.finditer(raw_text)]
    template_masked = _mask_non_match_sections(raw_text, template_spans)
    script_masked = _mask_non_match_sections(raw_text, script_spans)
    template_clean = _strip_html_comments(template_masked)
    script_clean = _strip_js_comments(script_masked)
    chars = list(re.sub(r"[^\n]", " ", raw_text))
    for start, end in template_spans:
        chars[start:end] = list(template_clean[start:end])
    for start, end in script_spans:
        chars[start:end] = list(script_clean[start:end])
    return template_clean, script_clean, "".join(chars)


def _line_no(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _match_balanced(text: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    """Return index right after matching ``close_ch``, or len(text) if unclosed."""
    n = len(text)
    if open_idx >= n or text[open_idx] != open_ch:
        return open_idx
    depth = 0
    quote: str | None = None
    i = open_idx
    while i < n:
        ch = text[i]
        if quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote or (ch == "\n" and quote in {"'", '"'}):
                quote = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
            i += 1
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def _split_top_level_args(arg_str: str) -> list[str]:
    args: list[str] = []
    start = 0
    paren = brace = bracket = 0
    quote: str | None = None
    i = 0
    n = len(arg_str)
    while i < n:
        ch = arg_str[i]
        if quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote or (ch == "\n" and quote in {"'", '"'}):
                quote = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
        elif ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace = max(0, brace - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == "," and paren == 0 and brace == 0 and bracket == 0:
            args.append(arg_str[start:i].strip())
            start = i + 1
        i += 1
    tail = arg_str[start:].strip()
    if tail:
        args.append(tail)
    return args


def _build_scope_index(
    rel_path: str, script_text: str, is_vue: bool
) -> tuple[list[tuple[str, str]], str]:
    """Return per-line ``(enclosing, enclosing_component)`` list and default component."""
    stem = PurePosixPath(rel_path).stem
    default_comp = stem if (is_vue or (stem and stem[0].isupper())) else ""
    if is_vue:
        name_match = _VUE_COMPONENT_NAME_RE.search(script_text)
        if name_match:
            default_comp = name_match.group(1)

    lines = script_text.splitlines()
    scopes: list[tuple[str, str]] = []
    # Stack entries: (entry_brace_depth, name, is_component)
    stack: list[tuple[int, str, bool]] = []
    depth = 0
    pending: tuple[str, bool] | None = None

    for line in lines:
        if pending is None:
            m = _FUNC_DECL_RE.match(line) or _CONST_FUNC_RE.match(line)
            if m:
                name = m.group(1)
                if name not in _JS_CONTROL_KEYWORDS:
                    pending = (name, name[0].isupper())
            elif (m := _CLASS_DECL_RE.match(line)) is not None:
                name = m.group(1)
                pending = (name, name[0].isupper())
            elif stack and stack[-1][2] and (m := _CLASS_METHOD_RE.match(line)) is not None:
                mname = m.group(1)
                if mname not in _JS_CONTROL_KEYWORDS and mname != "constructor":
                    pending = (mname, False)

        # Count braces on this line (skipping inline string literals)
        line_entered = False
        quote: str | None = None
        i = 0
        while i < len(line):
            ch = line[i]
            if quote is not None:
                if ch == "\\" and i + 1 < len(line):
                    i += 2
                    continue
                if ch == quote:
                    quote = None
                i += 1
                continue
            if ch in {"'", '"', "`"}:
                quote = ch
            elif ch == "{":
                depth += 1
                if pending is not None and not line_entered:
                    stack.append((depth, pending[0], pending[1]))
                    line_entered = True
                    pending = None
            elif ch == "}":
                while stack and stack[-1][0] >= depth:
                    stack.pop()
                depth = max(0, depth - 1)
            i += 1

        # Single-line arrow without braces (e.g., const load = () => api.get('/x'))
        if pending is not None and "=>" in line and "{" not in line:
            enc_name = pending[0]
            enc_comp = (
                pending[0]
                if pending[1]
                else (next((n for _, n, is_c in reversed(stack) if is_c), default_comp))
            )
            scopes.append((enc_name, enc_comp or enc_name))
            pending = None
            continue

        enc_name = stack[-1][1] if stack else (default_comp or stem)
        enc_comp = next((n for _, n, is_c in reversed(stack) if is_c), default_comp)
        scopes.append((enc_name, enc_comp))

    return scopes, default_comp


def _scope_at(
    scopes: list[tuple[str, str]], line: int, default_comp: str, stem: str
) -> tuple[str, str]:
    if 1 <= line <= len(scopes):
        return scopes[line - 1]
    fallback = default_comp or stem
    return fallback, default_comp
