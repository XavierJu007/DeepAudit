"""Indentation-aware fuzzy unified diff parsing and application helpers."""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from app.services.patch_verification_service import (
    _BENIGN_DIFF_METADATA,
    _FORBIDDEN_PATCH_HEADERS,
    _HUNK_HEADER_RE,
    MAX_PATCH_BYTES,
    _safe_resolve_under_root,
    _validate_patch_rel_path,
)
from app.utils.redaction import redact_secrets

from . import _pv_attr
from .diff_normalization import (
    _BARE_HUNK_HEADER_RE,
    _is_hunk_header_line,
    _normalize_space_change,
)


def _normalize_fuzzy_line(line: str) -> str:
    normalized: str = _pv_attr('re', re).sub('[ \\t]+', ' ', line.rstrip('\r\n')).rstrip()
    return normalized


def _leading_ws(line: str) -> str:
    return line[: len(line) - len(line.lstrip(" \t"))]


def _adjust_added_indent(line: str, *, hunk_indent: str, file_indent: str) -> str:
    if not line.strip() or file_indent == hunk_indent:
        return line
    if hunk_indent and line.startswith(hunk_indent):
        return file_indent + line[len(hunk_indent) :]
    if set(hunk_indent) <= {" "} and set(file_indent) <= {" "}:
        delta = len(file_indent) - len(hunk_indent)
        if delta > 0:
            return (" " * delta) + line
        if delta < 0 and line.startswith(" " * (-delta)):
            return line[-delta:]
    if not hunk_indent:
        return file_indent + line
    return line


def _find_subsequence_matches(
    haystack: Sequence[str],
    needle: Sequence[str],
    *,
    start: int = 0,
) -> list[int]:
    if not needle:
        return []
    end = len(haystack) - len(needle)
    if end < start:
        return []
    return [pos for pos in range(start, end + 1) if haystack[pos : pos + len(needle)] == list(needle)]


def _parse_raw_diff_entries(copy_root: Path, fix_diff: str) -> list[dict[str, Any]]:
    """Parse unified diff entries with strict path, symlink, binary, and metadata validation."""
    if not isinstance(fix_diff, str) or not fix_diff.strip():
        raise ValueError('Patch is empty')
    if len(fix_diff.encode('utf-8')) > _pv_attr('MAX_PATCH_BYTES', MAX_PATCH_BYTES):
        raise ValueError('Patch exceeds maximum allowed size')
    raw_lines = fix_diff.replace('\r\n', '\n').replace('\r', '\n').split('\n')
    if raw_lines and raw_lines[-1] == '':
        raw_lines.pop()
    entries: list[dict[str, Any]] = []
    seen_targets: set[str] = set()
    idx = 0
    total = len(raw_lines)
    while idx < total:
        line = raw_lines[idx]
        if not line:
            idx += 1
            continue
        if any(line.startswith(prefix) for prefix in _pv_attr('_FORBIDDEN_PATCH_HEADERS', _FORBIDDEN_PATCH_HEADERS)):
            raise ValueError('Binary diffs, renames, and copies are not supported')
        if line.startswith('diff --git '):
            parts = line.split()
            if len(parts) != 4:
                raise ValueError('Malformed diff --git header')
            _pv_attr('_validate_patch_rel_path', _validate_patch_rel_path)(parts[2], strip_prefix='a/')
            _pv_attr('_validate_patch_rel_path', _validate_patch_rel_path)(parts[3], strip_prefix='b/')
            idx += 1
            while idx < total and (not raw_lines[idx].startswith('--- ')):
                meta = raw_lines[idx]
                if any(meta.startswith(prefix) for prefix in _pv_attr('_FORBIDDEN_PATCH_HEADERS', _FORBIDDEN_PATCH_HEADERS)):
                    raise ValueError('Binary diffs, renames, and copies are not supported')
                if '120000' in meta and 'mode' in meta:
                    raise ValueError('Symlink mode changes are forbidden in patches')
                if not any(meta.startswith(prefix) for prefix in _pv_attr('_BENIGN_DIFF_METADATA', _BENIGN_DIFF_METADATA)):
                    raise ValueError('Unexpected diff metadata header')
                idx += 1
            if idx >= total:
                raise ValueError('Incomplete diff header: missing file markers')
            line = raw_lines[idx]
        if not line.startswith('--- '):
            raise ValueError('Malformed unified diff header')
        old_path = _pv_attr('_validate_patch_rel_path', _validate_patch_rel_path)(line[4:], strip_prefix='a/')
        idx += 1
        if idx >= total or not raw_lines[idx].startswith('+++ '):
            raise ValueError('Malformed unified diff header: missing +++ line')
        new_path = _pv_attr('_validate_patch_rel_path', _validate_patch_rel_path)(raw_lines[idx][4:], strip_prefix='b/')
        idx += 1
        if old_path is None and new_path is None:
            raise ValueError('Patch entry cannot have /dev/null as both source and target')
        if old_path is not None and new_path is not None and (old_path != new_path):
            raise ValueError('File renames are not supported in patches')
        target = new_path if new_path is not None else old_path
        assert target is not None
        if target in seen_targets:
            raise ValueError('Duplicate target file entry in patch')
        seen_targets.add(target)
        if old_path is not None:
            _pv_attr('_safe_resolve_under_root', _safe_resolve_under_root)(copy_root, old_path)
        if new_path is not None:
            _pv_attr('_safe_resolve_under_root', _safe_resolve_under_root)(copy_root, new_path)
        hunks: list[list[tuple[str, str]]] = []
        while idx < total and _pv_attr('_is_hunk_header_line', _is_hunk_header_line)(raw_lines[idx]):
            header_raw = raw_lines[idx]
            if not _pv_attr('_HUNK_HEADER_RE', _HUNK_HEADER_RE).match(header_raw) and (not _pv_attr('_BARE_HUNK_HEADER_RE', _BARE_HUNK_HEADER_RE).match(header_raw)):
                raise ValueError('Malformed unified diff hunk header')
            idx += 1
            body: list[tuple[str, str]] = []
            while idx < total:
                cur = raw_lines[idx]
                if _pv_attr('_is_hunk_header_line', _is_hunk_header_line)(cur) or cur.startswith('diff --git ') or (cur.startswith('--- ') and idx + 1 < total and raw_lines[idx + 1].startswith('+++ ')):
                    break
                if any(cur.startswith(prefix) for prefix in _pv_attr('_FORBIDDEN_PATCH_HEADERS', _FORBIDDEN_PATCH_HEADERS)):
                    raise ValueError('Binary diffs, renames, and copies are not supported')
                if cur.startswith('\\ No newline at end of file'):
                    idx += 1
                    continue
                if cur == '':
                    body.append((' ', ''))
                    idx += 1
                    continue
                if cur[0] in {' ', '+', '-'}:
                    body.append((cur[0], cur[1:]))
                    idx += 1
                    continue
                raise ValueError('Malformed unified diff hunk body')
            while body and body[-1] == (' ', ''):
                body.pop()
            hunks.append(body)
        if not hunks:
            raise ValueError('File patch contains no hunks')
        entries.append({'old_path': old_path, 'new_path': new_path, 'hunks': hunks})
    if not entries:
        raise ValueError('No valid unified diff hunks found')
    return entries


def _read_target_file_raw(copy_root: Path, rel_path: str) -> tuple[Path, list[str], str, bool]:
    target = _pv_attr('_safe_resolve_under_root', _safe_resolve_under_root)(copy_root, rel_path)
    if not target.exists() or not target.is_file():
        raise ValueError('Target file does not exist')
    raw_bytes = target.read_bytes()
    if b'\x00' in raw_bytes:
        raise ValueError('Binary target files cannot be patched')
    crlf_count = raw_bytes.count(b'\r\n')
    lf_count = raw_bytes.count(b'\n')
    eol = '\r\n' if crlf_count > 0 and crlf_count * 2 >= lf_count else '\n'
    text = raw_bytes.decode('utf-8').replace('\r\n', '\n').replace('\r', '\n')
    has_trailing_nl = text.endswith('\n')
    lines = text.split('\n')
    if has_trailing_nl:
        lines.pop()
    elif text == '':
        lines = []
    return (target, lines, eol, has_trailing_nl)


def _removed_block_is_unique(orig_lines: Sequence[str], removed_lines: Sequence[str]) -> bool:
    """Reject empty, duplicate, or internal-whitespace-colliding removal anchors."""
    non_empty = [ln for ln in removed_lines if ln.strip()]
    if not non_empty:
        return False
    norm_orig = [_pv_attr('_normalize_space_change', _normalize_space_change)(ln).strip() for ln in orig_lines]
    norm_rem = [_pv_attr('_normalize_space_change', _normalize_space_change)(ln).strip() for ln in removed_lines]
    if len(_pv_attr('_find_subsequence_matches', _find_subsequence_matches)(norm_orig, norm_rem, start=0)) != 1:
        return False
    if len(non_empty) == 1:
        single = _pv_attr('_normalize_space_change', _normalize_space_change)(non_empty[0]).strip()
        if sum(1 for ln in norm_orig if ln == single) != 1:
            return False
    return True


def _rewrite_hunk_lines_with_indent(orig_lines: Sequence[str], match_start: int, hunk_body: Sequence[tuple[str, str]], *, adjust_indent: bool) -> list[str]:
    if not adjust_indent:
        return [text for tag, text in hunk_body if tag in {' ', '+'}]
    old_offset = 0
    fallback_pair: tuple[str, str] | None = None
    out: list[str] = []
    last_pair: tuple[str, str] | None = None
    for tag, text in hunk_body:
        if tag in {' ', '-'} and match_start + old_offset < len(orig_lines):
            src_line = orig_lines[match_start + old_offset]
            if text.strip() and src_line.strip():
                pair: tuple[str, str] | None = (_pv_attr('_leading_ws', _leading_ws)(text), _pv_attr('_leading_ws', _leading_ws)(src_line))
                last_pair = pair
                if fallback_pair is None:
                    fallback_pair = pair
            old_offset += 1
            if tag == ' ':
                out.append(src_line)
        elif tag == '+':
            pair = last_pair or fallback_pair
            if pair is not None:
                out.append(_pv_attr('_adjust_added_indent', _adjust_added_indent)(text, hunk_indent=pair[0], file_indent=pair[1]))
            else:
                out.append(text)
    return out


def _removed_runs_are_unique(orig_lines: Sequence[str], hunk_body: Sequence[tuple[str, str]]) -> bool:
    """Require every contiguous non-empty run of ``-`` lines in a hunk to match uniquely."""
    runs: list[list[str]] = []
    current: list[str] = []
    for tag, text in hunk_body:
        if tag == '-':
            current.append(text)
        elif current:
            runs.append(current)
            current = []
    if current:
        runs.append(current)
    non_empty_runs = [run for run in runs if any(ln.strip() for ln in run)]
    if not non_empty_runs:
        return False
    return all(_pv_attr('_removed_block_is_unique', _removed_block_is_unique)(orig_lines, run) for run in non_empty_runs)


def _match_and_apply_fuzzy_hunk(orig_lines: Sequence[str], hunk_body: Sequence[tuple[str, str]], *, search_floor: int) -> tuple[int, int, list[str], str]:
    old_lines = [text for tag, text in hunk_body if tag in {' ', '-'}]
    removed_lines = [text for tag, text in hunk_body if tag == '-']
    if not old_lines:
        raise ValueError('Hunk has no context or removal lines to anchor')
    rstrip_orig = [ln.rstrip(' \t\r') for ln in orig_lines]
    rstrip_old = [ln.rstrip(' \t\r') for ln in old_lines]
    hits = _pv_attr('_find_subsequence_matches', _find_subsequence_matches)(rstrip_orig, rstrip_old, start=search_floor)
    if len(hits) > 1:
        raise ValueError('Fuzzy hunk context matches multiple locations ambiguously')
    if len(hits) == 1:
        start = hits[0]
        new_slice = [text for tag, text in hunk_body if tag in {' ', '+'}]
        return (start, start + len(old_lines), new_slice, 'trailing-ws/eol')
    if not removed_lines and any((tag == '+' for tag, _ in hunk_body)):
        ne_orig_pairs = [(i, ln.rstrip(' \t\r')) for i, ln in enumerate(orig_lines) if i >= search_floor and ln.strip()]
        ne_old_exact = [ln.rstrip(' \t\r') for ln in old_lines if ln.strip()]
        if len(ne_old_exact) >= 2:
            ne_hits = _pv_attr('_find_subsequence_matches', _find_subsequence_matches)([ln for _, ln in ne_orig_pairs], ne_old_exact, start=0)
            if len(ne_hits) > 1:
                raise ValueError('Fuzzy hunk context matches multiple locations ambiguously')
            if len(ne_hits) == 1:
                p0 = ne_hits[0]
                start = ne_orig_pairs[p0][0]
                end = ne_orig_pairs[p0 + len(ne_old_exact) - 1][0] + 1
                new_slice = [text for tag, text in hunk_body if tag in {' ', '+'}]
                return (start, end, new_slice, 'pure-insert-blank-line')
    if not _pv_attr('_removed_runs_are_unique', _removed_runs_are_unique)(orig_lines, hunk_body):
        raise ValueError('Fuzzy fallback rejected: removed block does not match uniquely')
    norm_orig = [_pv_attr('_normalize_fuzzy_line', _normalize_fuzzy_line)(ln) for ln in orig_lines]
    norm_old = [_pv_attr('_normalize_fuzzy_line', _normalize_fuzzy_line)(ln) for ln in old_lines]
    hits = _pv_attr('_find_subsequence_matches', _find_subsequence_matches)(norm_orig, norm_old, start=search_floor)
    if len(hits) > 1:
        raise ValueError('Fuzzy hunk context matches multiple locations ambiguously')
    if len(hits) == 1:
        start = hits[0]
        return (start, start + len(old_lines), _pv_attr('_rewrite_hunk_lines_with_indent', _rewrite_hunk_lines_with_indent)(orig_lines, start, hunk_body, adjust_indent=False), 'space-change')
    strip_orig = [_pv_attr('_normalize_space_change', _normalize_space_change)(ln).strip() for ln in orig_lines]
    strip_old = [_pv_attr('_normalize_space_change', _normalize_space_change)(ln).strip() for ln in old_lines]
    hits = _pv_attr('_find_subsequence_matches', _find_subsequence_matches)(strip_orig, strip_old, start=search_floor)
    if len(hits) > 1:
        raise ValueError('Fuzzy hunk context matches multiple locations ambiguously')
    if len(hits) == 1:
        start = hits[0]
        return (start, start + len(old_lines), _pv_attr('_rewrite_hunk_lines_with_indent', _rewrite_hunk_lines_with_indent)(orig_lines, start, hunk_body, adjust_indent=True), 'indent-offset')
    ne_orig_pairs = [(i, ln) for i, ln in enumerate(orig_lines) if i >= search_floor and ln.strip()]
    ne_old_strip = [_pv_attr('_normalize_space_change', _normalize_space_change)(ln).strip() for ln in old_lines if ln.strip()]
    if ne_old_strip:
        ne_orig_strip = [_pv_attr('_normalize_space_change', _normalize_space_change)(ln).strip() for _i, ln in ne_orig_pairs]
        ne_hits = _pv_attr('_find_subsequence_matches', _find_subsequence_matches)(ne_orig_strip, ne_old_strip, start=0)
        if len(ne_hits) > 1:
            raise ValueError('Fuzzy hunk context matches multiple locations ambiguously')
        if len(ne_hits) == 1:
            p0 = ne_hits[0]
            start = ne_orig_pairs[p0][0]
            end = ne_orig_pairs[p0 + len(ne_old_strip) - 1][0] + 1
            first_old_ne = next(ln for ln in old_lines if ln.strip())
            first_file_ne = ne_orig_pairs[p0][1]
            h_ind, f_ind = (_pv_attr('_leading_ws', _leading_ws)(first_old_ne), _pv_attr('_leading_ws', _leading_ws)(first_file_ne))
            new_slice = []
            for tag, text in hunk_body:
                if tag in {' ', '+'}:
                    new_slice.append(_pv_attr('_adjust_added_indent', _adjust_added_indent)(text, hunk_indent=h_ind, file_indent=f_ind))
            return (start, end, new_slice, 'blank-line-insensitive')
    change_indices = [i for i, (tag, _text) in enumerate(hunk_body) if tag in {'-', '+'}]
    if not change_indices:
        raise ValueError('Hunk context does not match target file')
    core_body = hunk_body[change_indices[0]:change_indices[-1] + 1]
    core_old = [text for tag, text in core_body if tag in {' ', '-'}]
    core_removed_ne = [ln.strip() for ln in removed_lines if ln.strip()]
    is_nontrivial = len(core_removed_ne) >= 2 or (len(core_removed_ne) == 1 and len(core_removed_ne[0]) >= 16)
    if core_old and is_nontrivial:
        core_norm_old = [_pv_attr('_normalize_fuzzy_line', _normalize_fuzzy_line)(ln) for ln in core_old]
        core_hits = _pv_attr('_find_subsequence_matches', _find_subsequence_matches)(norm_orig, core_norm_old, start=search_floor)
        if len(core_hits) > 1:
            raise ValueError('Fuzzy core edit span matches multiple locations ambiguously')
        if len(core_hits) == 1:
            start = core_hits[0]
            return (start, start + len(core_old), _pv_attr('_rewrite_hunk_lines_with_indent', _rewrite_hunk_lines_with_indent)(orig_lines, start, core_body, adjust_indent=False), 'core-edit-span')
        core_strip_old = [_pv_attr('_normalize_space_change', _normalize_space_change)(ln).strip() for ln in core_old]
        core_hits = _pv_attr('_find_subsequence_matches', _find_subsequence_matches)(strip_orig, core_strip_old, start=search_floor)
        if len(core_hits) > 1:
            raise ValueError('Fuzzy core edit span matches multiple locations ambiguously')
        if len(core_hits) == 1:
            start = core_hits[0]
            return (start, start + len(core_old), _pv_attr('_rewrite_hunk_lines_with_indent', _rewrite_hunk_lines_with_indent)(orig_lines, start, core_body, adjust_indent=True), 'core-edit-span-indent')
    raise ValueError('Hunk context does not match target file')


def _try_fuzzy_unified_diff_apply(copy_root: Path, fix_diff: str) -> tuple[bool, str]:
    """Deterministically apply a unified diff with unique fuzzy hunk anchoring (all-or-nothing)."""
    try:
        entries = _pv_attr('_parse_raw_diff_entries', _parse_raw_diff_entries)(copy_root, fix_diff)
    except (UnicodeDecodeError, ValueError) as exc:
        return (False, _pv_attr('redact_secrets', redact_secrets)(str(exc))[:240])
    staged_writes: list[tuple[Path, bytes]] = []
    staged_deletes: list[Path] = []
    modes_used: list[str] = []
    try:
        for entry in entries:
            old_path: str | None = entry['old_path']
            new_path: str | None = entry['new_path']
            hunks: list[list[tuple[str, str]]] = entry['hunks']
            if old_path is None:
                assert new_path is not None
                target = _pv_attr('_safe_resolve_under_root', _safe_resolve_under_root)(copy_root, new_path)
                if target.exists():
                    raise ValueError('New-file target already exists')
                new_lines: list[str] = []
                for hunk_body in hunks:
                    if any((tag in {' ', '-'} for tag, _ in hunk_body)):
                        raise ValueError('New-file patch cannot contain context or removal lines')
                    new_lines.extend((text for tag, text in hunk_body if tag == '+'))
                payload = '\n'.join(new_lines) + '\n' if new_lines else ''
                staged_writes.append((target, payload.encode('utf-8')))
                modes_used.append('new-file')
                continue
            target, orig_lines, eol, has_trailing_nl = _pv_attr('_read_target_file_raw', _read_target_file_raw)(copy_root, old_path)
            if new_path is None:
                floor = 0
                for hunk_body in hunks:
                    _s, end, _rep, mode = _pv_attr('_match_and_apply_fuzzy_hunk', _match_and_apply_fuzzy_hunk)(orig_lines, hunk_body, search_floor=floor)
                    floor = end
                    modes_used.append(mode)
                staged_deletes.append(target)
                continue
            updated_lines: list[str] = []
            cursor = 0
            for hunk_body in hunks:
                start, end, replacement, mode = _pv_attr('_match_and_apply_fuzzy_hunk', _match_and_apply_fuzzy_hunk)(orig_lines, hunk_body, search_floor=cursor)
                updated_lines.extend(orig_lines[cursor:start])
                updated_lines.extend(replacement)
                cursor = end
                modes_used.append(mode)
            updated_lines.extend(orig_lines[cursor:])
            rendered = eol.join(updated_lines)
            if rendered and has_trailing_nl:
                rendered += eol
            elif not rendered and has_trailing_nl:
                rendered = eol
            staged_writes.append((target, rendered.encode('utf-8')))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return (False, _pv_attr('redact_secrets', redact_secrets)(str(exc))[:240])
    for target, data in staged_writes:
        target.parent.mkdir(parents=True, exist_ok=True)
        _pv_attr('_safe_resolve_under_root', _safe_resolve_under_root)(copy_root, target.relative_to(copy_root).as_posix())
        target.write_bytes(data)
    for target in staged_deletes:
        _pv_attr('_safe_resolve_under_root', _safe_resolve_under_root)(copy_root, target.relative_to(copy_root).as_posix())
        target.unlink(missing_ok=True)
    mode_summary = ','.join(sorted(set(modes_used))) or 'fuzzy'
    return (True, f'Patch applied cleanly (fuzzy:{mode_summary}) to {len(entries)} file(s)')
