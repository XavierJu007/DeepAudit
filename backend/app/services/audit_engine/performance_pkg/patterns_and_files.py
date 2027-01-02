"""ReDoS detection, unbounded SQL heuristics, string helpers, and file discovery."""

from __future__ import annotations

import os
from pathlib import Path, PurePosixPath

from app.services.audit_engine.ast_context import _normalize_rel
from app.services.audit_engine.scale_scheduler import prioritize_repo_files

from .constants import (
    _MAX_FILE_BYTES,
    _SKIP_DIRS,
    _SKIP_FILE_RE,
    _SOURCE_SUFFIXES,
    _SQL_AGG_ONLY_RE,
    _SQL_BOUND_RE,
    _SQL_SELECT_FROM_RE,
    _SQL_UNIQUE_WHERE_RE,
)


def _read_quantifier(pattern: str, idx: int) -> tuple[bool, int]:
    """Return (is_unbounded_or_multi, next_idx) if pattern[idx] starts a quantifier."""
    n = len(pattern)
    if idx >= n:
        return False, idx
    ch = pattern[idx]
    if ch in {"+", "*"}:
        end = idx + 1
        if end < n and pattern[end] in {"?", "+"}:
            end += 1
        return True, end
    if ch == "{":
        j = idx + 1
        while j < n and pattern[j].isdigit():
            j += 1
        if j == idx + 1:
            return False, idx
        low = int(pattern[idx + 1 : j])
        if j < n and pattern[j] == "}":
            end = j + 1
            if end < n and pattern[end] in {"?", "+"}:
                end += 1
            return low >= 2, end
        if j < n and pattern[j] == ",":
            k = j + 1
            while k < n and pattern[k].isdigit():
                k += 1
            if k < n and pattern[k] == "}":
                high_str = pattern[j + 1 : k]
                end = k + 1
                if end < n and pattern[end] in {"?", "+"}:
                    end += 1
                if not high_str:
                    return True, end
                return int(high_str) >= 2, end
    return False, idx


def _has_redos_pattern(pattern: str) -> bool:
    """Detect nested unbounded/multi quantifiers in O(len(pattern)) time."""
    if not pattern or len(pattern) > 2048:
        return False
    # Stack entries: [has_inner_unbounded_quantifier]
    stack: list[bool] = [False]
    i = 0
    n = len(pattern)
    in_char_class = False

    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            is_q, nxt = _read_quantifier(pattern, i)
            if is_q:
                stack[-1] = True
                i = nxt
            continue
        if in_char_class:
            if ch == "]":
                in_char_class = False
                is_q, nxt = _read_quantifier(pattern, i + 1)
                if is_q:
                    stack[-1] = True
                    i = nxt
                    continue
            i += 1
            continue
        if ch == "[":
            in_char_class = True
            i += 1
            if i < n and pattern[i] == "^":
                i += 1
            if i < n and pattern[i] == "]":
                i += 1
            continue
        if ch == "(":
            # Skip non-capturing / lookaround / flag group prefix so '?' isn't misread.
            i += 1
            if i < n and pattern[i] == "?":
                if i + 1 < n and pattern[i + 1] == ":":
                    i += 2
                elif i + 1 < n and pattern[i + 1] in {"=", "!"}:
                    i += 2
                elif i + 2 < n and pattern[i + 1] == "<" and pattern[i + 2] in {"=", "!"}:
                    i += 3
                elif i + 1 < n and pattern[i + 1] == "P" and i + 2 < n and pattern[i + 2] == "<":
                    end_gt = pattern.find(">", i + 3)
                    i = end_gt + 1 if end_gt != -1 else i + 3
                elif i + 1 < n and pattern[i + 1] == "<":
                    end_gt = pattern.find(">", i + 2)
                    i = end_gt + 1 if end_gt != -1 else i + 2
                else:
                    # Inline flags like (?i) or (?i:...)
                    end_colon = pattern.find(":", i + 1)
                    end_paren = pattern.find(")", i + 1)
                    if end_colon != -1 and (end_paren == -1 or end_colon < end_paren):
                        i = end_colon + 1
            stack.append(False)
            continue
        if ch == ")":
            inner_quant = stack.pop() if len(stack) > 1 else False
            is_q, nxt = _read_quantifier(pattern, i + 1)
            if inner_quant and is_q:
                return True
            if inner_quant or is_q:
                stack[-1] = True
            i = nxt if is_q else i + 1
            continue
        is_q, nxt = _read_quantifier(pattern, i + 1)
        if is_q:
            stack[-1] = True
            i = nxt
            continue
        i += 1
    return False


# ---------------------------------------------------------------------------
# Unbounded raw SQL helper
# ---------------------------------------------------------------------------


def _is_unbounded_sql_literal(sql: str) -> bool:
    if not sql or "SELECT" not in sql.upper() or "FROM" not in sql.upper():
        return False
    m = _SQL_SELECT_FROM_RE.search(sql)
    if not m:
        return False
    select_list = m.group(1).strip()
    if _SQL_AGG_ONLY_RE.match(select_list):
        return False
    if _SQL_BOUND_RE.search(sql):
        return False
    if _SQL_UNIQUE_WHERE_RE.search(sql):
        return False
    return True


def _strip_quotes(raw: str) -> str:
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {"'", '"', "`"}:
        return raw[1:-1]
    return raw


def _last_ident(dotted: str) -> str:
    return dotted.rsplit(".", 1)[-1] if "." in dotted else dotted


def _receiver_of(dotted: str) -> str:
    return dotted.rsplit(".", 1)[0] if "." in dotted else ""


# ---------------------------------------------------------------------------
# File discovery (skips test/vendor/minified/symlinks, enforces size cap)
# ---------------------------------------------------------------------------


def _is_minified(suffix: str, text: str) -> bool:
    if suffix not in {".js", ".mjs", ".cjs"}:
        return False
    if len(text) <= 1000:
        return False
    line_count = text.count("\n") + 1
    return line_count <= 5 and (len(text) / line_count) > 400


def _iter_source_files(project_root: Path, max_files: int) -> list[tuple[str, Path]]:
    if max_files <= 0 or not project_root.is_dir():
        return []
    root_resolved = project_root.resolve()
    files: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(project_root, topdown=True, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in _SKIP_DIRS]
        cur = Path(dirpath)
        for fname in sorted(filenames):
            if _SKIP_FILE_RE.search(fname):
                continue
            suffix = PurePosixPath(fname).suffix.lower()
            if suffix not in _SOURCE_SUFFIXES:
                continue
            fpath = cur / fname
            if fpath.is_symlink():
                continue
            resolved = fpath.resolve()
            if not resolved.is_relative_to(root_resolved):
                continue
            rel = _normalize_rel(resolved.relative_to(root_resolved).as_posix())
            if not rel:
                continue
            files.append((rel, resolved))
    return prioritize_repo_files(files, max_files=max_files)


def _read_source_file(path: Path) -> str | None:
    try:
        with path.open("rb") as fh:
            raw = fh.read(_MAX_FILE_BYTES + 1)
    except OSError:
        return None
    if len(raw) > _MAX_FILE_BYTES or b"\x00" in raw:
        return None
    text = raw.decode("utf-8", errors="replace")
    if _is_minified(path.suffix.lower(), text):
        return None
    return text
