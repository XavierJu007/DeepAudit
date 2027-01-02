"""Source snippet anchoring to in-memory text and disk files."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from .common import (
    _IDENT_RE,
    _bare_symbol,
    _is_comment_line,
    _norm_ws,
    _resolve_safe_path,
    _split_lines,
)

if TYPE_CHECKING:
    from ..blackboard.hard_gate import _Source


def _build_code_context(lines: list[str], start: int, end: int, context_lines: int) -> str:
    pad = max(0, context_lines)
    ctx_start = max(1, start - pad)
    ctx_end = min(len(lines), end + pad)
    payload = {
        "start_line": ctx_start,
        "end_line": ctx_end,
        "highlight_start": start,
        "highlight_end": end,
        "lines": [
            {
                "line": ln,
                "text": lines[ln - 1],
                "highlighted": start <= ln <= end,
            }
            for ln in range(ctx_start, ctx_end + 1)
        ],
    }
    return json.dumps(payload, ensure_ascii=False)


def _build_hard_gate_source(resolved: Path, text: str, lines: list[str]) -> _Source:
    from pygments.lexers import get_lexer_for_filename  # type: ignore[import-untyped]
    from pygments.lexers.html import HtmlLexer  # type: ignore[import-untyped]
    from pygments.lexers.php import PhpLexer  # type: ignore[import-untyped]
    from pygments.lexers.special import TextLexer  # type: ignore[import-untyped]
    from pygments.util import ClassNotFound  # type: ignore[import-untyped]

    from ..blackboard.hard_gate import _lex_lines, _Source

    is_vue = resolved.suffix.lower() == ".vue"
    try:
        lexer = get_lexer_for_filename(resolved.name.lower() if is_vue else resolved.name)
        if isinstance(lexer, PhpLexer):
            lexer = PhpLexer(startinline=True)
    except ClassNotFound:
        lexer = HtmlLexer() if is_vue else TextLexer()
    return _Source(resolved, lines, lexer, _lex_lines(text, lexer))


def _find_snippet_ws(
    lines: list[str],
    snippet: str,
    *,
    preferred_line: int | None = None,
) -> tuple[int, int] | None:
    snip_lines = [_norm_ws(line) for line in _split_lines(snippet)]
    while snip_lines and not snip_lines[0]:
        snip_lines.pop(0)
    while snip_lines and not snip_lines[-1]:
        snip_lines.pop()
    if not snip_lines:
        return None
    width = len(snip_lines)
    if width > len(lines):
        return None
    norm_lines = [_norm_ws(line) for line in lines]
    matches: list[tuple[int, int]] = []
    for i in range(len(norm_lines) - width + 1):
        if norm_lines[i : i + width] == snip_lines:
            matches.append((i + 1, i + width))
    if not matches:
        return None
    if preferred_line is None or len(matches) == 1:
        return matches[0]
    return min(matches, key=lambda span: abs(span[0] - preferred_line))


def _find_symbol_line(
    lines: list[str],
    symbol_name: str,
    suffix: str,
    *,
    preferred_line: int | None = None,
) -> int | None:
    bare = _bare_symbol(symbol_name)
    if not bare or not re.fullmatch(r"[A-Za-z_$][\w$?!]*", bare):
        return None
    escaped = re.escape(bare)
    def_re = re.compile(
        rf"\b(?:def|async\s+def|function|func|class|interface|struct|trait|module|enum|record)\s+(?:self\.)?{escaped}\b"
        rf"|^\s*(?:const|let|var)\s+{escaped}\s*="
    )
    use_re = re.compile(rf"\b{escaped}\b")
    def_hits: list[int] = []
    use_hits: list[int] = []
    for idx, line in enumerate(lines, start=1):
        if _is_comment_line(line, suffix):
            continue
        if def_re.search(line):
            def_hits.append(idx)
        elif use_re.search(line):
            use_hits.append(idx)
    candidates = def_hits or use_hits
    if not candidates:
        return None
    if preferred_line is None or len(candidates) == 1:
        return candidates[0]
    return min(candidates, key=lambda ln: abs(ln - preferred_line))


@dataclass
class GroundingResult:
    file_path: str
    line_start: int | None
    line_end: int | None
    code_snippet: str | None
    code_context: str | None
    grounding_status: Literal["grounded", "reanchored", "ungrounded"]
    anchor_note: str | None = None


def anchor_finding_in_memory(
    file_path: str,
    source_text: str,
    line_start: int | None,
    line_end: int | None = None,
    code_snippet: str | None = None,
    *,
    symbol_name: str | None = None,
    context_lines: int = 5,
) -> GroundingResult:
    """Anchor a finding location/snippet to in-memory source lines with ±context_lines payload."""
    from ..blackboard.hard_gate import _is_config_file, _match_snippet

    normalized_text = (source_text or "").replace("\r\n", "\n").replace("\r", "\n")
    lines = _split_lines(normalized_text)
    if not lines:
        return GroundingResult(
            file_path=file_path,
            line_start=line_start,
            line_end=line_end,
            code_snippet=code_snippet,
            code_context=None,
            grounding_status="ungrounded",
            anchor_note="empty_file",
        )

    virtual_path = Path(file_path.replace("\\", "/"))
    total = len(lines)
    start = line_start
    end = start if line_end is None else line_end
    range_valid = start is not None and end is not None and 1 <= start <= end <= total
    snippet_clean = (code_snippet or "").strip()
    is_config = _is_config_file(virtual_path)
    suffix = virtual_path.suffix.lower()

    def _result(
        m_start: int,
        m_end: int,
        status: Literal["grounded", "reanchored"],
        note: str | None = None,
    ) -> GroundingResult:
        return GroundingResult(
            file_path=file_path,
            line_start=m_start,
            line_end=m_end,
            code_snippet="\n".join(lines[m_start - 1 : m_end]),
            code_context=_build_code_context(lines, m_start, m_end, context_lines),
            grounding_status=status,
            anchor_note=note,
        )

    if snippet_clean:
        source = _build_hard_gate_source(virtual_path, normalized_text, lines)
        # 1. Exact range check first.
        if range_valid and start is not None and end is not None:
            matched = _match_snippet(code_snippet or "", source, start - 1, end)
            if matched is not None and (not is_config or snippet_clean in matched.code_snippet):
                return _result(matched.line_start, matched.line_end, "grounded")

        # 2. Drift recovery: exact normalized-whitespace window match across the file.
        ws_match = _find_snippet_ws(lines, code_snippet or "", preferred_line=start)
        if ws_match is not None:
            m_start, m_end = ws_match
            if is_config:
                if snippet_clean in "\n".join(lines[m_start - 1 : m_end]):
                    return _result(
                        m_start,
                        m_end,
                        "reanchored",
                        f"reanchored_from_{start}_{end}_to_{m_start}_{m_end}",
                    )
            else:
                verified = _match_snippet(code_snippet or "", source, m_start - 1, m_end)
                if verified is not None:
                    return _result(
                        verified.line_start,
                        verified.line_end,
                        "reanchored",
                        f"reanchored_from_{start}_{end}_to_{verified.line_start}_{verified.line_end}",
                    )

        # 3. Lexical drift search (handles operator spacing & trimmed comments).
        if not is_config:
            windows: list[tuple[int, int]] = []
            if start is not None:
                lo = max(0, min(start - 1, total - 1) - 30)
                hi = min(total, max(end or start, 1) + 30)
                windows.append((lo, hi))
            if total <= 800:
                windows.append((0, total))
            else:
                # Probe candidate lines sharing the longest non-trivial token in the snippet.
                tokens = sorted(
                    {t for t in _IDENT_RE.findall(snippet_clean) if len(t) >= 3},
                    key=len,
                    reverse=True,
                )
                if tokens:
                    anchor_tok = tokens[0]
                    span = max(1, len(_split_lines(snippet_clean)))
                    for idx, line in enumerate(lines):
                        if anchor_tok in line:
                            windows.append((max(0, idx - 2), min(total, idx + span + 2)))
                            if len(windows) > 25:
                                break
            for lo, hi in windows:
                matched = _match_snippet(code_snippet or "", source, lo, hi)
                if matched is not None:
                    return _result(
                        matched.line_start,
                        matched.line_end,
                        "reanchored",
                        f"reanchored_from_{start}_{end}_to_{matched.line_start}_{matched.line_end}",
                    )

        # 4. Fallback to symbol_name when snippet fails.
        if symbol_name:
            sym_line = _find_symbol_line(lines, symbol_name, suffix, preferred_line=start)
            if sym_line is not None:
                return _result(
                    sym_line, sym_line, "reanchored", f"reanchored_by_symbol:{symbol_name}"
                )

        return GroundingResult(
            file_path=file_path,
            line_start=line_start,
            line_end=line_end,
            code_snippet=code_snippet,
            code_context=None,
            grounding_status="ungrounded",
            anchor_note="snippet_not_found" if range_valid else "line_out_of_range",
        )

    # No snippet provided.
    if range_valid and start is not None and end is not None:
        if symbol_name:
            bare = _bare_symbol(symbol_name)
            range_text = "\n".join(lines[start - 1 : end])
            if bare and not re.search(rf"\b{re.escape(bare)}\b", range_text):
                sym_line = _find_symbol_line(lines, symbol_name, suffix, preferred_line=start)
                if sym_line is not None:
                    return _result(
                        sym_line, sym_line, "reanchored", f"reanchored_by_symbol:{symbol_name}"
                    )
        return _result(start, end, "grounded")

    if symbol_name:
        sym_line = _find_symbol_line(lines, symbol_name, suffix, preferred_line=start)
        if sym_line is not None:
            return _result(sym_line, sym_line, "reanchored", f"reanchored_by_symbol:{symbol_name}")

    return GroundingResult(
        file_path=file_path,
        line_start=line_start,
        line_end=line_end,
        code_snippet=code_snippet,
        code_context=None,
        grounding_status="ungrounded",
        anchor_note="missing_line_and_snippet" if start is None else "line_out_of_range",
    )


def anchor_finding_to_disk(
    project_root: Path,
    file_path: str,
    line_start: int | None,
    line_end: int | None = None,
    code_snippet: str | None = None,
    symbol_name: str | None = None,
    context_lines: int = 5,
) -> GroundingResult:
    """Anchor a finding location/snippet to disk lines with ±context_lines payload."""
    resolved, rel, err = _resolve_safe_path(project_root, file_path)
    if err or resolved is None or rel is None:
        return GroundingResult(
            file_path=file_path,
            line_start=line_start,
            line_end=line_end,
            code_snippet=code_snippet,
            code_context=None,
            grounding_status="ungrounded",
            anchor_note=err or "file_missing",
        )
    try:
        raw = resolved.read_bytes()
    except OSError:
        return GroundingResult(
            file_path=rel,
            line_start=line_start,
            line_end=line_end,
            code_snippet=code_snippet,
            code_context=None,
            grounding_status="ungrounded",
            anchor_note="read_error",
        )
    if b"\x00" in raw[:8192]:
        return GroundingResult(
            file_path=rel,
            line_start=line_start,
            line_end=line_end,
            code_snippet=code_snippet,
            code_context=None,
            grounding_status="ungrounded",
            anchor_note="binary_file",
        )
    text = raw.decode("utf-8-sig", errors="replace")
    return anchor_finding_in_memory(
        rel,
        text,
        line_start,
        line_end,
        code_snippet=code_snippet,
        symbol_name=symbol_name,
        context_lines=context_lines,
    )
