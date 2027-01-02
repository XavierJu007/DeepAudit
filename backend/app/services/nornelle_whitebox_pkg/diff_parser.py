"""Unified diff parser (1:1 port of Nornelle v700_diff_cone.go)."""

from __future__ import annotations

import posixpath
import re
from pathlib import PurePosixPath
from typing import Any

from .models_and_cache import _MAX_UNIFIED_DIFF_BYTES
from .sanitization import _WINDOWS_ABS_RE

_UNIFIED_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _unquote_diff_path(raw: str) -> str:
    s = raw.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1]
        s = bytes(s, "utf-8").decode("unicode_escape", errors="replace")
    return s.strip()


def _normalize_diff_path(raw: str) -> str:
    s = _unquote_diff_path(raw)
    if not s or s == "/dev/null":
        return ""
    s = s.replace("\\", "/")
    if s.startswith(("a/", "b/")):
        s = s[2:]
    s = s.removeprefix("./").lstrip("/")
    if "\x00" in s or _WINDOWS_ABS_RE.match(s):
        return ""
    cleaned = posixpath.normpath(s)
    if cleaned in {".", "..", "/"} or cleaned.startswith("../"):
        return ""
    if ".." in PurePosixPath(cleaned).parts:
        return ""
    return cleaned


def _parse_diff_git_header(line: str) -> tuple[str, str]:
    rest = line.removeprefix("diff --git ").strip()
    fields = rest.split()
    if len(fields) < 2:
        return "", ""
    return _normalize_diff_path(fields[0]), _normalize_diff_path(fields[-1])


def _parse_unified_header_path(rest: str) -> str:
    s = rest.strip()
    tab = s.find("\t")
    if tab >= 0:
        s = s[:tab]
    return _unquote_diff_path(s)


def _parse_unified_hunk_header(line: str) -> dict[str, Any] | None:
    match = _UNIFIED_HUNK_HEADER_RE.match(line)
    if not match:
        return None
    old_start = int(match.group(1))
    old_count = int(match.group(2)) if match.group(2) is not None else 1
    new_start = int(match.group(3))
    new_count = int(match.group(4)) if match.group(4) is not None else 1
    return {
        "old_start": old_start,
        "old_count": old_count,
        "new_start": new_start,
        "new_count": new_count,
        "added_lines": [],
        "removed_lines": [],
        "anchor_lines": [],
    }


def parse_unified_diff(unified_diff: str) -> list[dict[str, Any]]:
    if len(unified_diff) > _MAX_UNIFIED_DIFF_BYTES:
        raise ValueError(f"unified diff exceeds {_MAX_UNIFIED_DIFF_BYTES} bytes")
    if len(unified_diff) > _MAX_UNIFIED_DIFF_BYTES // 4:
        byte_len = len(unified_diff.encode("utf-8"))
        if byte_len > _MAX_UNIFIED_DIFF_BYTES:
            raise ValueError(f"unified diff exceeds {_MAX_UNIFIED_DIFF_BYTES} bytes")
    if not unified_diff.strip():
        return []

    raw_lines = unified_diff.split("\n")
    files: list[dict[str, Any]] = []
    cur_file: dict[str, Any] | None = None
    cur_hunk: dict[str, Any] | None = None
    old_line = 0
    new_line = 0
    old_rem = 0
    new_rem = 0
    in_hunk = False

    def flush_file() -> None:
        nonlocal cur_file, cur_hunk, in_hunk
        if cur_file is None:
            return
        if cur_hunk is not None:
            cur_file["hunks"].append(cur_hunk)
            cur_hunk = None
        if not cur_file["path"]:
            cur_file["path"] = cur_file["new_path"] or cur_file["old_path"]
        if cur_file["path"]:
            files.append(cur_file)
        cur_file = None
        in_hunk = False

    def ensure_file() -> dict[str, Any]:
        nonlocal cur_file
        if cur_file is None:
            cur_file = {
                "old_path": "",
                "new_path": "",
                "path": "",
                "deleted": False,
                "added": False,
                "hunks": [],
            }
        return cur_file

    for i, raw_line in enumerate(raw_lines):
        line = raw_line.rstrip("\r")

        if line.startswith("diff --git "):
            flush_file()
            f = ensure_file()
            old_p, new_p = _parse_diff_git_header(line)
            f["old_path"] = old_p
            f["new_path"] = new_p
            f["path"] = new_p or old_p
            continue

        if line.startswith("--- ") and not in_hunk:
            p = _parse_unified_header_path(line[4:])
            if cur_file is not None and cur_file["hunks"]:
                flush_file()
            f = ensure_file()
            if p == "/dev/null":
                f["added"] = True
                f["old_path"] = ""
            else:
                f["old_path"] = _normalize_diff_path(p)
                if not f["path"]:
                    f["path"] = f["old_path"]
            continue

        if line.startswith("+++ ") and not in_hunk:
            p = _parse_unified_header_path(line[4:])
            f = ensure_file()
            if p == "/dev/null":
                f["deleted"] = True
                f["new_path"] = ""
                if f["old_path"]:
                    f["path"] = f["old_path"]
            else:
                f["new_path"] = _normalize_diff_path(p)
                f["path"] = f["new_path"]
            continue

        if not in_hunk:
            if line.startswith("rename from "):
                f = ensure_file()
                f["old_path"] = _normalize_diff_path(line[len("rename from ") :])
                continue
            if line.startswith("rename to "):
                f = ensure_file()
                f["new_path"] = _normalize_diff_path(line[len("rename to ") :])
                f["path"] = f["new_path"]
                continue

        if line.startswith("@@ "):
            hunk = _parse_unified_hunk_header(line)
            if hunk is None:
                continue
            f = ensure_file()
            if cur_hunk is not None:
                f["hunks"].append(cur_hunk)
            cur_hunk = hunk
            old_line = hunk["old_start"]
            new_line = hunk["new_start"]
            old_rem = hunk["old_count"]
            new_rem = hunk["new_count"]
            in_hunk = True
            continue

        if not in_hunk or cur_hunk is None:
            continue

        # Handle next file header immediately after a hunk without misclassifying deleted "-- " lines.
        if line.startswith("--- "):
            hunk_finished = old_rem <= 0 and new_rem <= 0
            header_followed_by_plus = (
                old_rem == cur_hunk["old_count"]
                and new_rem == cur_hunk["new_count"]
                and i + 1 < len(raw_lines)
                and raw_lines[i + 1].rstrip("\r").startswith("+++ ")
            )
            if hunk_finished or header_followed_by_plus:
                flush_file()
                f = ensure_file()
                p = _parse_unified_header_path(line[4:])
                if p == "/dev/null":
                    f["added"] = True
                else:
                    f["old_path"] = _normalize_diff_path(p)
                    f["path"] = f["old_path"]
                continue

        if not line:
            old_line += 1
            new_line += 1
            if old_rem > 0:
                old_rem -= 1
            if new_rem > 0:
                new_rem -= 1
            continue

        prefix = line[0]
        if prefix == "+":
            if new_line > 0:
                cur_hunk["added_lines"].append(new_line)
            new_line += 1
            if new_rem > 0:
                new_rem -= 1
        elif prefix == "-":
            if old_line > 0:
                cur_hunk["removed_lines"].append(old_line)
            if new_line > 0:
                cur_hunk["anchor_lines"].append(new_line)
            old_line += 1
            if old_rem > 0:
                old_rem -= 1
        elif prefix == " ":
            old_line += 1
            new_line += 1
            if old_rem > 0:
                old_rem -= 1
            if new_rem > 0:
                new_rem -= 1
        elif prefix == "\\":
            continue
        else:
            in_hunk = False

    flush_file()
    return files
