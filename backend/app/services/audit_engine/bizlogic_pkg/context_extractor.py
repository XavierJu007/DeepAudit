"""Safe file reading, route helpers, and handler context extraction."""

from __future__ import annotations

import re
import stat
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from .constants import (
    _CAMEL_SPLIT_RE,
    _DECORATOR_OR_COMMENT_RE,
    _INFRA_PUBLIC_SEGMENTS,
    _MAX_HANDLER_LINES,
    _MAX_SOURCE_BYTES,
    _OBJECT_ID_NAME_RE,
    _PATH_PARAM_RE,
    _PUBLIC_SEGMENTS,
    _PUBLIC_SUFFIXES,
    _QUERY_ID_RE,
)

_BRACE_HANDLER_DEF_TMPL = r"(?:\bfunction\s+{name}\b|\b{name}\s*=\s*(?:async\s*)?\(|\bfunc\s+(?:\([^)]*\)\s*)?{name}\s*\()"
_ROUTE_REG_CALL_RE = re.compile(
    r"^\s*[A-Za-z_][\w.]*\.\s*(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|Any|Handle|HandleFunc|"
    r"Get|Post|Put|Patch|Delete|Head|Options|get|post|put|patch|delete|head|options|all)\s*\("
)


def _safe_rel(raw: str | None, root: Path) -> str:
    if not raw:
        return ""
    text = str(raw).replace("\\", "/").strip()
    if not text or "\x00" in text:
        return ""
    root_posix = str(root).replace("\\", "/").rstrip("/")
    resolved_posix = str(root.resolve(strict=False)).replace("\\", "/").rstrip("/")
    for prefix in (resolved_posix, root_posix):
        if prefix and text.startswith(prefix + "/"):
            text = text[len(prefix) + 1 :]
            break
    if text.startswith("/workspace/"):
        text = text[len("/workspace/") :]
    if PureWindowsPath(text).drive:
        return ""
    parsed = PurePosixPath(text)
    if parsed.is_absolute():
        return ""
    parts = [p for p in parsed.parts if p not in ("", ".")]
    if not parts or ".." in parts:
        return ""
    return "/".join(parts)


def _sanitize_text(value: Any, root: Path) -> str:
    text = str(value or "")
    for candidate in (str(root), str(root.resolve(strict=False))):
        if candidate and candidate in text:
            text = text.replace(candidate, "<repo>")
    return text


def _is_public_route(route: dict[str, Any]) -> bool:
    if str(route.get("guard_status") or "") == "public_declared":
        return True
    path = str(route.get("path") or "").strip().lower().rstrip("/")
    if not path or path == "/":
        return False
    segments = [seg for seg in path.split("/") if seg]
    if any(seg in _PUBLIC_SEGMENTS for seg in segments):
        return True
    return any(path.endswith(suffix) for suffix in _PUBLIC_SUFFIXES)


def _tokenize_identifier(text: str) -> list[str]:
    if not text:
        return []
    expanded = _CAMEL_SPLIT_RE.sub(" ", text)
    return [tok.lower() for tok in re.findall(r"[A-Za-z0-9]+", expanded) if tok]


def _read_lines_safe(
    root: Path,
    root_resolved: Path,
    rel_path: str,
    cache: dict[str, list[str] | None],
) -> list[str] | None:
    if rel_path in cache:
        return cache[rel_path]
    if not rel_path:
        cache[rel_path] = None
        return None
    target = root / rel_path
    try:
        resolved = target.resolve(strict=True)
        if not resolved.is_relative_to(root_resolved):
            cache[rel_path] = None
            return None
        st = resolved.stat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_SOURCE_BYTES:
            cache[rel_path] = None
            return None
        lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = None
    cache[rel_path] = lines
    return lines


def _collect_attached_pre_lines(lines: list[str], start_idx: int) -> list[str]:
    """Collect immediately attached decorator/annotation/comment lines above ``start_idx``."""
    collected: list[str] = []
    idx = start_idx - 1
    steps = 0
    while idx >= 0 and steps < 8:
        raw = lines[idx]
        if not _DECORATOR_OR_COMMENT_RE.match(raw):
            break
        collected.append(raw)
        idx -= 1
        steps += 1
    collected.reverse()
    return collected


def _find_python_handler_bounds(
    lines: list[str], line_no: int, handler: str
) -> tuple[int, int, int] | None:
    """Return (def_idx, body_start_idx, end_idx_exclusive) for Python handler."""
    n = len(lines)
    idx = max(0, min(line_no - 1, n - 1))
    def_idx: int | None = None
    for probe in range(idx, min(n, idx + 15)):
        stripped = lines[probe].lstrip()
        if stripped.startswith(("def ", "async def ")):
            def_idx = probe
            break
        if (
            probe > idx
            and stripped
            and not stripped.startswith(("@", "#"))
            and not stripped.endswith((",", "(", ")", "\\"))
        ):
            # Stop if we walked into non-decorator executable code without finding def.
            if stripped.startswith(("class ", "return ", "if ", "for ", "while ")):
                break
    if def_idx is None and handler and re.match(r"^[A-Za-z_]\w*$", handler):
        pat = re.compile(rf"^\s*(?:async\s+)?def\s+{re.escape(handler)}\s*\(")
        for probe, text in enumerate(lines):
            if pat.match(text):
                def_idx = probe
                break
    if def_idx is None:
        return None

    def_indent = len(lines[def_idx]) - len(lines[def_idx].lstrip(" \t"))
    # Locate end of signature line (handling multi-line signatures).
    sig_end = def_idx
    paren_depth = 0
    for probe in range(def_idx, min(n, def_idx + 15)):
        text = lines[probe]
        paren_depth += text.count("(") - text.count(")")
        sig_end = probe
        code_part = text.split("#", 1)[0].rstrip()
        if paren_depth <= 0 and code_part.endswith(":"):
            break

    # Handle single-line def like `def foo(id): return db.get(id)`.
    body_start = sig_end + 1
    end_idx = body_start
    limit = min(n, body_start + _MAX_HANDLER_LINES)
    while end_idx < limit:
        raw = lines[end_idx]
        stripped = raw.strip()
        if not stripped:
            end_idx += 1
            continue
        indent = len(raw) - len(raw.lstrip(" \t"))
        if indent <= def_indent:
            break
        end_idx += 1
    return def_idx, body_start, end_idx


def _scan_code_braces(line: str, in_block_comment: bool) -> tuple[list[tuple[int, str]], bool]:
    """Yield ``(col, '{' | '}')`` outside strings and comments, returning updated block-comment state."""
    braces: list[tuple[int, str]] = []
    i = 0
    n = len(line)
    in_str: str | None = None
    while i < n:
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ""
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_str is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == "/" and nxt == "/":
            break
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch in {'"', "'", "`"}:
            in_str = ch
            i += 1
            continue
        if ch in {"{", "}"}:
            braces.append((i, ch))
        i += 1
    return braces, in_block_comment


def _is_handler_open_brace(line: str, col: int) -> bool:
    """Return True if ``line[col] == '{'`` opens a handler/method body rather than a literal/destructure."""
    before = line[:col].rstrip()
    if not before:
        return True
    if before.endswith(("(", ",", "=", ":", "[", "return", "?")):
        return False
    return True


def _is_named_handler_ident(handler: str) -> str:
    """Return the trailing identifier for a named handler reference, or ``''``."""
    ident = handler.rsplit(".", 1)[-1] if handler else ""
    return ident if re.match(r"^[A-Za-z_$][\w$]*$", ident) else ""


def _find_brace_handler_bounds(
    lines: list[str], line_no: int, handler: str
) -> tuple[int, int, int, int] | None:
    """Return ``(sig_start_idx, open_brace_idx, open_brace_col, end_idx_exclusive)``."""
    n = len(lines)
    idx = max(0, min(line_no - 1, n - 1))

    def _locate_open_from(start_idx: int, *, max_lines: int = 15) -> tuple[int, int] | None:
        in_block = False
        ann_paren_depth = 0
        for probe in range(start_idx, min(n, start_idx + max_lines)):
            text = lines[probe]
            stripped = text.lstrip()
            if ann_paren_depth > 0:
                ann_paren_depth += text.count("(") - text.count(")")
                continue
            if stripped.startswith("@"):
                ann_paren_depth = text.count("(") - text.count(")")
                continue
            braces, in_block = _scan_code_braces(text, in_block)
            for col, ch in braces:
                if ch == "{" and _is_handler_open_brace(text, col):
                    return probe, col
        return None

    handler_ident = _is_named_handler_ident(handler)
    found = _locate_open_from(idx, max_lines=1)
    if found is None and handler_ident:
        pat = re.compile(_BRACE_HANDLER_DEF_TMPL.format(name=re.escape(handler_ident)))
        for probe, text in enumerate(lines):
            if text.lstrip().startswith(("//", "/*", "*")):
                continue
            if pat.search(text):
                located = _locate_open_from(probe)
                if located is not None:
                    idx = probe
                    found = located
                    break
        if found is None and _ROUTE_REG_CALL_RE.match(lines[idx]):
            return None
    if found is None:
        found = _locate_open_from(idx)
    if found is None:
        return None

    open_idx, open_col = found
    depth = 0
    started = False
    in_block = False
    end_idx = open_idx + 1
    limit = min(n, open_idx + _MAX_HANDLER_LINES)
    for probe in range(open_idx, limit):
        text = lines[probe]
        braces, in_block = _scan_code_braces(text, in_block)
        for col, ch in braces:
            if probe == open_idx and col < open_col:
                continue
            if ch == "{":
                depth += 1
                started = True
            elif ch == "}":
                depth -= 1
                if started and depth <= 0:
                    return idx, open_idx, open_col, probe + 1
        end_idx = probe + 1
    return idx, open_idx, open_col, end_idx


def _strip_comments_for_guard_check(text: str, suffix: str) -> str:
    """Strip single-line/block comments so TODO comments never masquerade as real checks."""
    if not text:
        return ""
    if suffix == ".py":
        cleaned_lines = [line.split("#", 1)[0] for line in text.splitlines()]
        return "\n".join(cleaned_lines)
    no_block = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    cleaned_lines = [re.sub(r"//.*$", "", line) for line in no_block.splitlines()]
    return "\n".join(cleaned_lines)


def _extract_handler_context(
    lines: list[str],
    line_no: int,
    handler: str,
    rel_path: str,
    code_index: Any = None,
) -> tuple[str, str] | None:
    """Return ``(header_and_decorators, body_only)`` for the route handler."""
    n = len(lines)
    if n == 0:
        return "", ""
    clamped = max(1, min(line_no, n))
    suffix = PurePosixPath(rel_path).suffix.lower()

    # Check CodeIndex outline first when available and tight.
    sym_bounds: tuple[int, int] | None = None
    if code_index is not None and hasattr(code_index, "get_file_outline"):
        try:
            outline = code_index.get_file_outline(rel_path)
        except Exception:
            outline = ()
        candidates = []
        for sym in outline:
            if sym.kind in {"class", "interface", "struct", "module"}:
                continue
            if sym.line_start <= clamped <= sym.line_end or (
                clamped <= sym.line_start <= clamped + 10
            ):
                name_match = bool(handler and sym.name == handler)
                candidates.append((not name_match, abs(sym.line_start - clamped), sym))
        if candidates:
            candidates.sort(
                key=lambda item: (item[0], item[1], item[2].line_end - item[2].line_start)
            )
            chosen = candidates[0][2]
            sym_bounds = (
                max(0, chosen.line_start - 1),
                min(n, min(chosen.line_end, chosen.line_start + _MAX_HANDLER_LINES)),
            )

    if suffix == ".py":
        py_bounds = _find_python_handler_bounds(lines, clamped, handler)
        if py_bounds is not None:
            def_idx, body_start, end_idx = py_bounds
            if sym_bounds is not None and sym_bounds[0] == def_idx:
                end_idx = max(end_idx, sym_bounds[1])
            pre_lines = _collect_attached_pre_lines(lines, min(clamped - 1, def_idx))
            header_lines = pre_lines + lines[min(clamped - 1, def_idx) : body_start]
            body_lines = list(lines[body_start:end_idx])
            # Single-line def inline body after ':'
            if not body_lines and body_start > 0:
                sig_line = lines[body_start - 1]
                colon_pos = sig_line.rfind(":")
                if colon_pos != -1 and sig_line[colon_pos + 1 :].strip():
                    body_lines = [sig_line[colon_pos + 1 :]]
            return (
                _strip_comments_for_guard_check("\n".join(header_lines), suffix),
                _strip_comments_for_guard_check("\n".join(body_lines), suffix),
            )
    else:
        brace_bounds = _find_brace_handler_bounds(lines, clamped, handler)
        if brace_bounds is not None:
            sig_start, open_idx, open_col, end_idx = brace_bounds
            if sym_bounds is not None and abs(sym_bounds[0] - sig_start) <= 3:
                end_idx = max(end_idx, sym_bounds[1])
            pre_lines = _collect_attached_pre_lines(lines, sig_start)
            if sig_start <= clamped - 1 <= open_idx:
                header_lines = pre_lines + lines[sig_start : open_idx + 1]
            else:
                header_lines = [lines[clamped - 1]] + pre_lines + lines[sig_start : open_idx + 1]
            open_line = lines[open_idx]
            tail_on_open = open_line[open_col + 1 :] if open_col >= 0 else ""
            body_lines = ([tail_on_open] if tail_on_open.strip() else []) + lines[
                open_idx + 1 : end_idx
            ]
            return (
                _strip_comments_for_guard_check("\n".join(header_lines), suffix),
                _strip_comments_for_guard_check("\n".join(body_lines), suffix),
            )
        if _is_named_handler_ident(handler) and _ROUTE_REG_CALL_RE.match(lines[clamped - 1]):
            return None

    # Generic fallback window when language/syntax is unconventional.
    start_idx = clamped - 1
    pre_lines = _collect_attached_pre_lines(lines, start_idx)
    end_idx = min(n, start_idx + 25)
    header = _strip_comments_for_guard_check("\n".join(pre_lines + [lines[start_idx]]), suffix)
    body = _strip_comments_for_guard_check("\n".join(lines[start_idx + 1 : end_idx]), suffix)
    return header, body


def _extract_object_id_params(path: str, header: str, body: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()

    def _add(name: str) -> None:
        clean = name.strip()
        if not clean or clean.lower() in seen:
            return
        if _OBJECT_ID_NAME_RE.match(clean):
            seen.add(clean.lower())
            found.append(clean)

    for match in _PATH_PARAM_RE.finditer(path):
        raw = next((g for g in match.groups() if g), "")
        _add(raw)

    if not found:
        for match in _QUERY_ID_RE.finditer(f"{header}\n{body}"):
            raw = next((g for g in match.groups() if g), "")
            _add(raw)
    return found


def _is_infra_public_route(route: dict[str, Any]) -> bool:
    path = str(route.get("path") or "").strip().lower().rstrip("/")
    if not path or path == "/":
        return False
    segments = [seg for seg in path.split("/") if seg]
    return any(seg in _INFRA_PUBLIC_SEGMENTS for seg in segments)
