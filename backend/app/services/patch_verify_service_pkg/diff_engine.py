"""Strict unified diff parsing, path confinement, atomic application, and bundling."""

from __future__ import annotations

import os
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from app.utils.redaction import redact_secrets

from . import _pvs_attr
from .constants_and_validators import (
    _BENIGN_DIFF_METADATA,
    _CANON_BARE_HUNK_RE,
    _CANON_DIFF_FENCE_RE,
    _DRIVE_LETTER_RE,
    _FORBIDDEN_PATCH_HEADERS,
    _HUNK_HEADER_RE,
    MAX_PATCH_BYTES,
    _has_control_chars,
    _sanitize_header_id,
)


@dataclass
class _Hunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    lines: list[tuple[str, str]]
    old_trailing_nl: bool
    new_trailing_nl: bool


@dataclass
class _FilePatch:
    old_path: str | None
    new_path: str | None
    hunks: list[_Hunk]

    @property
    def target_path(self) -> str:
        if self.new_path is not None:
            return self.new_path
        if self.old_path is not None:
            return self.old_path
        raise ValueError("File patch must specify old_path or new_path")


def _validate_patch_rel_path(raw: str, *, strip_prefix: str | None) -> str | None:
    if "\x00" in raw:
        raise ValueError("Patch contains an invalid file path")
    cleaned = raw.split("\t", 1)[0].strip()
    if cleaned == "/dev/null":
        return None
    if not cleaned or _has_control_chars(cleaned) or "\\" in cleaned:
        raise ValueError("Patch contains an invalid file path")
    if strip_prefix and cleaned.startswith(strip_prefix):
        cleaned = cleaned[len(strip_prefix) :]
    if not cleaned or cleaned.startswith("/") or _DRIVE_LETTER_RE.match(cleaned):
        raise ValueError("Patch contains a non-relative file path")
    posix = PurePosixPath(cleaned)
    if (
        posix.is_absolute()
        or ".." in posix.parts
        or any(part.casefold() == ".git" for part in posix.parts)
        or not posix.parts
    ):
        raise ValueError("Patch path escapes workspace root or targets forbidden path")
    return posix.as_posix()


def _parse_unified_diff(patch_text: str) -> list[_FilePatch]:
    if not isinstance(patch_text, str) or not patch_text.strip():
        raise ValueError("Patch is empty")
    if "\x00" in patch_text:
        raise ValueError("Patch must not contain NUL bytes")
    if len(patch_text.encode("utf-8")) > MAX_PATCH_BYTES:
        raise ValueError("Patch exceeds maximum allowed size")

    validate_rel = _pvs_attr("_validate_patch_rel_path", _validate_patch_rel_path)

    raw_lines = patch_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if raw_lines and raw_lines[-1] == "":
        raw_lines.pop()

    file_patches: list[_FilePatch] = []
    seen_targets: set[str] = set()
    idx = 0
    total = len(raw_lines)

    while idx < total:
        line = raw_lines[idx]
        if not line:
            idx += 1
            continue

        if any(line.startswith(prefix) for prefix in _FORBIDDEN_PATCH_HEADERS):
            raise ValueError("Binary diffs, renames, and copies are not supported")

        if line.startswith("diff --git "):
            parts = line.split()
            if len(parts) != 4:
                raise ValueError("Malformed diff --git header")
            validate_rel(parts[2], strip_prefix="a/")
            validate_rel(parts[3], strip_prefix="b/")
            idx += 1
            while idx < total and not raw_lines[idx].startswith("--- "):
                meta = raw_lines[idx]
                if any(meta.startswith(prefix) for prefix in _FORBIDDEN_PATCH_HEADERS):
                    raise ValueError("Binary diffs, renames, and copies are not supported")
                if "120000" in meta and "mode" in meta:
                    raise ValueError("Symlink mode changes are forbidden in patches")
                if not any(meta.startswith(prefix) for prefix in _BENIGN_DIFF_METADATA):
                    raise ValueError("Unexpected diff metadata header")
                idx += 1
            if idx >= total:
                raise ValueError("Incomplete diff header: missing file markers")
            line = raw_lines[idx]

        if not line.startswith("--- "):
            raise ValueError("Malformed unified diff header")
        old_path = validate_rel(line[4:], strip_prefix="a/")
        idx += 1
        if idx >= total or not raw_lines[idx].startswith("+++ "):
            raise ValueError("Malformed unified diff header: missing +++ line")
        new_path = validate_rel(raw_lines[idx][4:], strip_prefix="b/")
        idx += 1

        if old_path is None and new_path is None:
            raise ValueError("Patch entry cannot have /dev/null as both source and target")
        if old_path is not None and new_path is not None and old_path != new_path:
            raise ValueError("File renames are not supported in patches")

        target = new_path if new_path is not None else old_path
        assert target is not None
        target_key = target.casefold()
        if target_key in seen_targets:
            raise ValueError("Duplicate target file entry in patch")
        seen_targets.add(target_key)

        hunks: list[_Hunk] = []
        while idx < total and raw_lines[idx].startswith("@@ "):
            match = _HUNK_HEADER_RE.match(raw_lines[idx])
            if not match:
                raise ValueError("Malformed unified diff hunk header")
            old_start = int(match.group(1))
            old_count = int(match.group(2)) if match.group(2) is not None else 1
            new_start = int(match.group(3))
            new_count = int(match.group(4)) if match.group(4) is not None else 1
            idx += 1

            hunk_lines: list[tuple[str, str]] = []
            seen_old = 0
            seen_new = 0
            old_trailing_nl = True
            new_trailing_nl = True
            last_tag: str | None = None

            while idx < total and (seen_old < old_count or seen_new < new_count):
                hline = raw_lines[idx]
                if hline.startswith("\\ No newline at end of file"):
                    if last_tag == "-":
                        old_trailing_nl = False
                    elif last_tag == "+":
                        new_trailing_nl = False
                    elif last_tag == " ":
                        old_trailing_nl = False
                        new_trailing_nl = False
                    idx += 1
                    continue
                if not hline or hline[0] not in {" ", "+", "-"}:
                    raise ValueError("Malformed unified diff hunk body")
                tag = hline[0]
                text = hline[1:]
                hunk_lines.append((tag, text))
                last_tag = tag
                if tag in {" ", "-"}:
                    seen_old += 1
                if tag in {" ", "+"}:
                    seen_new += 1
                idx += 1

            if idx < total and raw_lines[idx].startswith("\\ No newline at end of file"):
                if last_tag == "-":
                    old_trailing_nl = False
                elif last_tag == "+":
                    new_trailing_nl = False
                elif last_tag == " ":
                    old_trailing_nl = False
                    new_trailing_nl = False
                idx += 1

            if seen_old != old_count or seen_new != new_count:
                raise ValueError("Hunk line counts do not match header")

            hunks.append(
                _Hunk(
                    old_start=old_start,
                    old_count=old_count,
                    new_start=new_start,
                    new_count=new_count,
                    lines=hunk_lines,
                    old_trailing_nl=old_trailing_nl,
                    new_trailing_nl=new_trailing_nl,
                )
            )

        if not hunks:
            raise ValueError("File patch contains no hunks")
        file_patches.append(_FilePatch(old_path=old_path, new_path=new_path, hunks=hunks))

    if not file_patches:
        raise ValueError("No valid unified diff hunks found")
    return file_patches


def _safe_resolve_under_root(root_resolved: Path, rel_posix: str) -> Path:
    parts = PurePosixPath(rel_posix).parts
    if not parts or ".." in parts:
        raise ValueError("Patch path escapes workspace root")
    current = root_resolved
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise ValueError("Patch path traverses or targets a symlink")
    resolved = current.resolve(strict=False)
    if not resolved.is_relative_to(root_resolved) or resolved == root_resolved:
        raise ValueError("Patch path escapes workspace root")
    return resolved


def _apply_hunks_to_lines(
    original_lines: list[str],
    original_trailing_nl: bool,
    hunks: list[_Hunk],
) -> tuple[list[str], bool]:
    result: list[str] = []
    cursor = 0
    trailing_nl = original_trailing_nl

    for hunk in hunks:
        start_idx = 0 if (hunk.old_start == 0 and hunk.old_count == 0) else hunk.old_start - 1
        if start_idx < cursor or start_idx > len(original_lines):
            raise ValueError("Hunk offset is out of range or overlaps a previous hunk")
        result.extend(original_lines[cursor:start_idx])

        pos = start_idx
        for tag, text in hunk.lines:
            if tag == " ":
                if pos >= len(original_lines) or original_lines[pos] != text:
                    raise ValueError("Hunk context line does not match target file")
                result.append(text)
                pos += 1
            elif tag == "-":
                if pos >= len(original_lines) or original_lines[pos] != text:
                    raise ValueError("Hunk removal line does not match target file")
                pos += 1
            elif tag == "+":
                result.append(text)

        if pos == len(original_lines):
            trailing_nl = hunk.new_trailing_nl
        cursor = pos

    result.extend(original_lines[cursor:])
    return result, trailing_nl


def _rel_casefold_key(root_resolved: Path, path: Path) -> str:
    return path.relative_to(root_resolved).as_posix().casefold()


def apply_unified_patch_strict(workspace_dir: Path, patch_text: str) -> tuple[bool, str]:
    """Strictly parse and apply a unified diff inside workspace_dir without shell/git calls.

    All file patches and hunks are validated and applied in memory before writing to disk,
    so failures never partially modify workspace_dir.
    """
    try:
        root_resolved = Path(workspace_dir).resolve(strict=True)
    except OSError:
        return False, "Workspace directory does not exist"

    parse_diff = _pvs_attr("_parse_unified_diff", _parse_unified_diff)
    safe_resolve = _pvs_attr("_safe_resolve_under_root", _safe_resolve_under_root)
    apply_hunks = _pvs_attr("_apply_hunks_to_lines", _apply_hunks_to_lines)

    try:
        if isinstance(patch_text, str) and "\x00" in patch_text:
            raise ValueError("Patch must not contain NUL bytes")
        file_patches = parse_diff(patch_text)
        planned_writes: list[tuple[Path, str | None, bytes | None, int | None]] = []
        planned_files: set[str] = set()
        planned_dirs: set[str] = set()
        planned_deletions: set[str] = set()

        for fpatch in file_patches:
            target = safe_resolve(root_resolved, fpatch.target_path)
            target_key = _rel_casefold_key(root_resolved, target)
            ancestors: list[Path] = []
            cur = target.parent
            while cur != root_resolved and cur != cur.parent:
                ancestors.append(cur)
                cur = cur.parent
            anc_keys = [_rel_casefold_key(root_resolved, anc) for anc in ancestors]

            if fpatch.old_path is None:
                # Creating a new file: validate ancestor non-directory & intra-patch collisions.
                for anc, anc_key in reversed(list(zip(ancestors, anc_keys, strict=True))):
                    if anc_key in planned_files:
                        raise ValueError("Patch parent path collides with a patched file")
                    if anc.exists() and not anc.is_dir() and anc_key not in planned_deletions:
                        raise ValueError(
                            "Patch parent path collides with an existing non-directory"
                        )
                if target_key in planned_dirs:
                    raise ValueError("Patch target path collides with a required parent directory")
                if target.exists() and target_key not in planned_deletions:
                    raise ValueError("Target file already exists for new-file patch")
                new_lines, new_trailing_nl = apply_hunks([], False, fpatch.hunks)
                content = "\n".join(new_lines) + ("\n" if (new_lines and new_trailing_nl) else "")
                planned_dirs.update(anc_keys)
                planned_files.add(target_key)
                planned_writes.append((target, content, None, None))
                continue

            if any(anc_key in planned_files for anc_key in anc_keys):
                raise ValueError("Patch parent path collides with a patched file")
            if target_key in planned_dirs:
                raise ValueError("Patch target path collides with a required parent directory")
            if not target.exists() or not target.is_file():
                raise ValueError("Target file does not exist")

            orig_mode = stat.S_IMODE(target.lstat().st_mode)
            raw_bytes = target.read_bytes()
            if b"\x00" in raw_bytes:
                raise ValueError("Binary target files cannot be patched")
            original_text = raw_bytes.decode("utf-8")
            line_sep = "\r\n" if "\r\n" in original_text else "\n"
            normalized = original_text.replace("\r\n", "\n")
            orig_trailing_nl = normalized.endswith("\n")
            orig_lines = normalized.split("\n")
            if orig_trailing_nl:
                orig_lines.pop()
            elif normalized == "":
                orig_lines = []

            updated_lines, updated_trailing_nl = apply_hunks(
                orig_lines, orig_trailing_nl, fpatch.hunks
            )

            if fpatch.new_path is None:
                if updated_lines:
                    raise ValueError("Delete-file patch did not remove full file content")
                planned_dirs.update(anc_keys)
                planned_deletions.add(target_key)
                planned_writes.append((target, None, raw_bytes, orig_mode))
            else:
                content = line_sep.join(updated_lines) + (
                    line_sep if (updated_lines and updated_trailing_nl) else ""
                )
                planned_dirs.update(anc_keys)
                planned_files.add(target_key)
                planned_writes.append((target, content, raw_bytes, orig_mode))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return False, redact_secrets(str(exc))[:240]

    undo_log: list[tuple[str, Path, bytes | None, int | None]] = []
    try:
        for target, planned_content, saved_bytes, saved_mode in planned_writes:
            if planned_content is None:
                target.unlink()
                undo_log.append(("restore", target, saved_bytes, saved_mode))
                continue

            missing_dirs: list[Path] = []
            cur = target.parent
            while cur != root_resolved and cur != cur.parent and not cur.exists():
                missing_dirs.append(cur)
                cur = cur.parent
            for missing_dir in reversed(missing_dirs):
                missing_dir.mkdir()
                undo_log.append(("rmdir", missing_dir, None, None))

            if saved_bytes is None:
                if not target.exists():
                    undo_log.append(("unlink", target, None, None))
            else:
                undo_log.append(("restore", target, saved_bytes, saved_mode))
            target.write_text(planned_content, encoding="utf-8")
    except OSError as exc:
        for op, path, undo_bytes, undo_mode in reversed(undo_log):
            try:
                if op == "unlink":
                    path.unlink(missing_ok=True)
                elif op == "rmdir":
                    path.rmdir()
                elif op == "restore" and undo_bytes is not None:
                    path.write_bytes(undo_bytes)
                    if undo_mode is not None:
                        os.chmod(path, undo_mode)
            except OSError:
                pass
        return False, redact_secrets(f"Failed to apply patch: {exc}")[:240]

    return True, f"Applied patch to {len(planned_writes)} file(s)"


def canonicalize_unified_diff_hunks(patch_text: str) -> str:
    """Recompute hunk line counts and normalize blank hunk lines while keeping strict safety checks.

    Fails closed with ``ValueError`` on oversized input, forbidden headers (binary, rename,
    copy, symlink mode), path traversal, non-relative or ``.git`` paths, duplicate targets,
    or malformed headers/bodies, and validates the canonical result via ``_parse_unified_diff``.
    """
    if not isinstance(patch_text, str) or not patch_text.strip():
        raise ValueError("Patch is empty")
    if "\x00" in patch_text:
        raise ValueError("Patch must not contain NUL bytes")
    text = patch_text
    fence_match = _CANON_DIFF_FENCE_RE.match(text)
    if fence_match:
        text = fence_match.group(1)
    if not text.strip():
        raise ValueError("Patch is empty")
    if len(text.encode("utf-8")) > MAX_PATCH_BYTES:
        raise ValueError("Patch exceeds maximum allowed size")

    validate_rel = _pvs_attr("_validate_patch_rel_path", _validate_patch_rel_path)
    parse_diff = _pvs_attr("_parse_unified_diff", _parse_unified_diff)

    raw_lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    while raw_lines and raw_lines[0] == "":
        raw_lines.pop(0)
    while raw_lines and raw_lines[-1] == "":
        raw_lines.pop()

    out_lines: list[str] = []
    seen_targets: set[str] = set()
    idx = 0
    total = len(raw_lines)

    while idx < total:
        line = raw_lines[idx]
        if not line:
            idx += 1
            continue
        if any(line.startswith(prefix) for prefix in _FORBIDDEN_PATCH_HEADERS):
            raise ValueError("Binary diffs, renames, and copies are not supported")

        if line.startswith("diff --git "):
            parts = line.split()
            if len(parts) != 4:
                raise ValueError("Malformed diff --git header")
            validate_rel(parts[2], strip_prefix="a/")
            validate_rel(parts[3], strip_prefix="b/")
            out_lines.append(line)
            idx += 1
            while idx < total and not raw_lines[idx].startswith("--- "):
                meta = raw_lines[idx]
                if any(meta.startswith(prefix) for prefix in _FORBIDDEN_PATCH_HEADERS):
                    raise ValueError("Binary diffs, renames, and copies are not supported")
                if "120000" in meta and "mode" in meta:
                    raise ValueError("Symlink mode changes are forbidden in patches")
                if not any(meta.startswith(prefix) for prefix in _BENIGN_DIFF_METADATA):
                    raise ValueError("Unexpected diff metadata header")
                out_lines.append(meta)
                idx += 1
            if idx >= total:
                raise ValueError("Incomplete diff header: missing file markers")
            line = raw_lines[idx]

        if not line.startswith("--- "):
            raise ValueError("Malformed unified diff header")
        old_header = line
        old_path = validate_rel(line[4:], strip_prefix="a/")
        idx += 1
        if idx >= total or not raw_lines[idx].startswith("+++ "):
            raise ValueError("Malformed unified diff header: missing +++ line")
        new_header = raw_lines[idx]
        new_path = validate_rel(raw_lines[idx][4:], strip_prefix="b/")
        idx += 1

        if old_path is None and new_path is None:
            raise ValueError("Patch entry cannot have /dev/null as both source and target")
        if old_path is not None and new_path is not None and old_path != new_path:
            raise ValueError("File renames are not supported in patches")
        target = new_path if new_path is not None else old_path
        assert target is not None
        target_key = target.casefold()
        if target_key in seen_targets:
            raise ValueError("Duplicate target file entry in patch")
        seen_targets.add(target_key)

        out_lines.append(old_header)
        out_lines.append(new_header)

        hunk_count = 0
        cumulative_delta = 0
        while idx < total and (raw_lines[idx].startswith("@@ ") or raw_lines[idx].strip() == "@@"):
            header_line = raw_lines[idx]
            hmatch = _HUNK_HEADER_RE.match(header_line)
            if hmatch:
                old_start = int(hmatch.group(1))
                new_start_hint = int(hmatch.group(3))
                after = header_line[hmatch.end() :]
                section_suffix = after if after.startswith(" ") else ""
            else:
                bmatch = _CANON_BARE_HUNK_RE.match(header_line)
                if not bmatch:
                    raise ValueError("Malformed unified diff hunk header")
                old_start = 0 if old_path is None else 1
                new_start_hint = 0 if new_path is None else 1
                section_suffix = bmatch.group("suffix") or ""
            idx += 1

            raw_body: list[str] = []
            while idx < total:
                cur = raw_lines[idx]
                if (
                    cur.startswith("@@ ")
                    or cur.strip() == "@@"
                    or cur.startswith("diff --git ")
                    or (
                        cur.startswith("--- ")
                        and idx + 1 < total
                        and raw_lines[idx + 1].startswith("+++ ")
                    )
                ):
                    break
                if any(cur.startswith(prefix) for prefix in _FORBIDDEN_PATCH_HEADERS):
                    raise ValueError("Binary diffs, renames, and copies are not supported")
                if (
                    cur == ""
                    or cur[0] in {" ", "+", "-"}
                    or cur.startswith("\\ No newline at end of file")
                ):
                    raw_body.append(cur)
                    idx += 1
                    continue
                raise ValueError("Malformed unified diff hunk body")

            while raw_body and raw_body[-1] == "":
                raw_body.pop()

            norm_body: list[str] = []
            old_count = 0
            new_count = 0
            for bline in raw_body:
                if bline.startswith("\\ No newline at end of file"):
                    norm_body.append(bline)
                    continue
                if bline == "":
                    norm_body.append(" ")
                    old_count += 1
                    new_count += 1
                    continue
                tag = bline[0]
                norm_body.append(bline)
                if tag in {" ", "-"}:
                    old_count += 1
                if tag in {" ", "+"}:
                    new_count += 1

            if old_path is None:
                old_start = 0
                new_start = 1 if new_count > 0 else 0
            elif new_path is None:
                new_start = 0
            else:
                new_start = (
                    new_start_hint
                    if hunk_count == 0
                    else max(1 if new_count > 0 else 0, old_start + cumulative_delta)
                )
            cumulative_delta += new_count - old_count
            out_lines.append(
                f"@@ -{old_start},{old_count} +{new_start},{new_count} @@{section_suffix}"
            )
            out_lines.extend(norm_body)
            hunk_count += 1

        if hunk_count == 0:
            raise ValueError("File patch contains no hunks")

    canonical = "\n".join(out_lines) + "\n"
    parse_diff(canonical)
    return canonical


def build_unified_patch_bundle(patches: Sequence[tuple[str, str]]) -> str:
    """Validate every patch for path confinement and emit a git-apply-compatible .patch bundle."""
    sanitize_id = _pvs_attr("_sanitize_header_id", _sanitize_header_id)
    parse_diff = _pvs_attr("_parse_unified_diff", _parse_unified_diff)
    sections: list[str] = []
    for finding_id, patch_text in patches:
        safe_id = sanitize_id(finding_id)
        parse_diff(patch_text)
        body = patch_text.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")
        sections.append(f"# ShadowLens Finding: {safe_id}\n{body}\n")
    return "\n".join(sections)
