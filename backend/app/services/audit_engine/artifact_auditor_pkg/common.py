"""Shared finding helpers, artifact classification, and archive/file safety guards."""

from __future__ import annotations

import hashlib
import os
import re
import stat
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any, BinaryIO

from . import _aa_attr
from .constants import (
    _JVM_ARCHIVE_EXTS,
    _MIN_RATIO_CHECK_BYTES,
    _READ_CHUNK_BYTES,
    _VERSION_CORE_RE,
    _WINDOWS_DRIVE_RE,
    MAX_COMPRESSION_RATIO,
    MAX_ENTRY_BYTES,
)


def _make_finding(
    *,
    artifact_path: str,
    artifact_kind: str,
    rule_id: str,
    severity: str,
    cwe_id: str,
    title: str,
    detail: str,
    indicator: str,
    line_start: int = 0,
) -> dict[str, Any]:
    raw_id = f"{artifact_path}|{rule_id}|{indicator}|{line_start}"
    digest = hashlib.sha256(raw_id.encode("utf-8", errors="replace")).hexdigest()[:12]
    return {
        "finding_id": f"ART-{digest}",
        "artifact_path": artifact_path,
        "artifact_kind": artifact_kind,
        "rule_id": rule_id,
        "severity": severity,
        "cwe_id": cwe_id,
        "title": title,
        "detail": detail,
        "indicator": indicator,
        "line_start": line_start,
    }


def _classify_artifact(path: Path) -> str | None:
    lower = path.name.lower()
    if lower in {"dockerfile", "containerfile"} or lower.endswith(
        (".dockerfile", ".containerfile")
    ):
        return "dockerfile"
    if lower.startswith(("dockerfile.", "containerfile.")) and not lower.endswith(
        (".md", ".txt", ".dockerignore")
    ):
        return "dockerfile"
    suffix = path.suffix.lower()
    jvm_exts: frozenset[str] = _aa_attr("_JVM_ARCHIVE_EXTS", _JVM_ARCHIVE_EXTS)
    if suffix in jvm_exts or suffix == ".class":
        return "jvm"
    if suffix in {".whl", ".pyc"}:
        return "python"
    if suffix == ".wasm":
        return "wasm"
    return None


def _is_safe_zip_member(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0xFFFF
    if stat.S_ISLNK(mode):
        return False
    name = info.filename.replace("\\", "/")
    win_drive_re: re.Pattern[str] = _aa_attr("_WINDOWS_DRIVE_RE", _WINDOWS_DRIVE_RE)
    if not name or "\x00" in name or name.startswith("/") or win_drive_re.match(name):
        return False
    return ".." not in name.split("/")


def _check_compression_ratio(info: zipfile.ZipInfo) -> bool:
    max_entry_bytes: int = _aa_attr("MAX_ENTRY_BYTES", MAX_ENTRY_BYTES)
    min_ratio_bytes: int = _aa_attr("_MIN_RATIO_CHECK_BYTES", _MIN_RATIO_CHECK_BYTES)
    max_ratio: float = _aa_attr("MAX_COMPRESSION_RATIO", MAX_COMPRESSION_RATIO)
    if info.file_size > max_entry_bytes:
        return False
    if info.file_size > min_ratio_bytes:
        if info.compress_size <= 0:
            return False
        if (info.file_size / info.compress_size) > max_ratio:
            return False
    return True


def _read_zip_entry(
    zf: zipfile.ZipFile, info: zipfile.ZipInfo, remaining_budget: int
) -> bytes | None:
    """Read up to min(MAX_ENTRY_BYTES, remaining_budget) bytes; return None if limit exceeded."""
    max_entry_bytes: int = _aa_attr("MAX_ENTRY_BYTES", MAX_ENTRY_BYTES)
    min_ratio_bytes: int = _aa_attr("_MIN_RATIO_CHECK_BYTES", _MIN_RATIO_CHECK_BYTES)
    max_ratio: float = _aa_attr("MAX_COMPRESSION_RATIO", MAX_COMPRESSION_RATIO)
    read_chunk_bytes: int = _aa_attr("_READ_CHUNK_BYTES", _READ_CHUNK_BYTES)
    limit = min(max_entry_bytes, remaining_budget)
    if limit < 0 or info.file_size < 0 or info.file_size > limit:
        return None
    chunks: list[bytes] = []
    total = 0
    with zf.open(info, "r") as stream:
        while True:
            chunk = stream.read(min(read_chunk_bytes, limit - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > limit or total > info.file_size:
                return None
            if total > min_ratio_bytes and info.compress_type != zipfile.ZIP_STORED:
                if info.compress_size <= 0 or (total / info.compress_size) > max_ratio:
                    return None
            chunks.append(chunk)
    return b"".join(chunks)


def _open_regular_nofollow(path: Path) -> BinaryIO:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not_regular_file")
        return os.fdopen(fd, "rb")
    except Exception:
        os.close(fd)
        raise


def _read_regular_bytes(path: Path, max_bytes: int) -> bytes | None:
    open_nofollow: Callable[[Path], BinaryIO] = _aa_attr(
        "_open_regular_nofollow", _open_regular_nofollow
    )
    with open_nofollow(path) as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        return None
    return data


def _parse_version_core(raw: str) -> tuple[int, int, int] | None:
    version_re: re.Pattern[str] = _aa_attr("_VERSION_CORE_RE", _VERSION_CORE_RE)
    match = version_re.match(raw.strip())
    if not match:
        return None
    major = int(match.group(1))
    minor = int(match.group(2) or 0)
    patch = int(match.group(3) or 0)
    return (major, minor, patch)


def _dedupe_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, int]] = set()
    for item in findings:
        key = (item["artifact_path"], item["rule_id"], item["indicator"], item["line_start"])
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    return deduped
