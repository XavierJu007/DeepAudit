"""Python .pyc bytecode token and .whl archive scanners (never invokes marshal.loads)."""

from __future__ import annotations

import re
import struct
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import Any, BinaryIO

from app.utils.redaction import redact_secrets

from . import _aa_attr
from .common import (
    _check_compression_ratio,
    _is_safe_zip_member,
    _make_finding,
    _open_regular_nofollow,
    _read_zip_entry,
)
from .constants import (
    _PY_PTH_EXEC_RE,
    _PY_SETUP_HOOK_RE,
    _PY_SUSPICIOUS_HOOK_RE,
    _PYC_KNOWN_MAGICS,
    _PYC_TOKEN_RE,
    MAX_ENTRIES,
    MAX_TOTAL_UNCOMPRESSED,
)


def _scan_pyc_bytes(data: bytes, *, artifact_path: str, entry_label: str) -> list[dict[str, Any]]:
    """Safely extract printable identifier tokens from .pyc bytes without marshal.loads."""
    known_magics: dict[int, str] = _aa_attr("_PYC_KNOWN_MAGICS", _PYC_KNOWN_MAGICS)
    token_re: re.Pattern[bytes] = _aa_attr("_PYC_TOKEN_RE", _PYC_TOKEN_RE)
    make_finding: Callable[..., dict[str, Any]] = _aa_attr("_make_finding", _make_finding)

    if len(data) < 8:
        return []
    magic_num = struct.unpack_from("<H", data, 0)[0]
    if data[2:4] != b"\r\n":
        return []
    if magic_num in known_magics or 3390 <= magic_num <= 3999:
        header_len = 16
    elif 3000 <= magic_num < 3390:
        header_len = 12
    else:
        return []
    if len(data) <= header_len:
        return []

    payload = data[header_len:]
    tokens = {tok.decode("ascii", errors="ignore") for tok in token_re.findall(payload)}
    findings: list[dict[str, Any]] = []

    checks: tuple[tuple[bool, str, str, str, str, str, str], ...] = (
        (
            "os.system" in tokens or ("os" in tokens and "system" in tokens),
            "os.system",
            "PY-PYC-CMD-001",
            "high",
            "CWE-78",
            "Bytecode references os.system",
            f"{entry_label} contains os.system tokens.",
        ),
        (
            any(tok == "subprocess" or tok.startswith("subprocess.") for tok in tokens),
            "subprocess",
            "PY-PYC-CMD-002",
            "high",
            "CWE-78",
            "Bytecode references subprocess",
            f"{entry_label} contains subprocess tokens.",
        ),
        (
            "eval" in tokens,
            "eval",
            "PY-PYC-EXEC-001",
            "high",
            "CWE-95",
            "Bytecode references eval",
            f"{entry_label} contains eval token.",
        ),
        (
            "exec" in tokens,
            "exec",
            "PY-PYC-EXEC-002",
            "high",
            "CWE-95",
            "Bytecode references exec",
            f"{entry_label} contains exec token.",
        ),
        (
            "pickle.loads" in tokens or ("pickle" in tokens and "loads" in tokens),
            "pickle.loads",
            "PY-PYC-DESER-001",
            "high",
            "CWE-502",
            "Bytecode references pickle.loads",
            f"{entry_label} contains pickle.loads tokens.",
        ),
        (
            "yaml.load" in tokens or ("yaml" in tokens and "load" in tokens),
            "yaml.load",
            "PY-PYC-DESER-002",
            "high",
            "CWE-502",
            "Bytecode references yaml.load",
            f"{entry_label} contains yaml.load tokens.",
        ),
    )

    for matched, indicator, rule_id, severity, cwe_id, title, detail in checks:
        if matched:
            findings.append(
                make_finding(
                    artifact_path=artifact_path,
                    artifact_kind="python",
                    rule_id=rule_id,
                    severity=severity,
                    cwe_id=cwe_id,
                    title=title,
                    detail=detail,
                    indicator=indicator,
                    line_start=0,
                )
            )
    return findings


def _scan_wheel_archive(path: Path, rel_path: str) -> tuple[list[dict[str, Any]], int]:
    open_nofollow: Callable[[Path], BinaryIO] = _aa_attr(
        "_open_regular_nofollow", _open_regular_nofollow
    )
    max_entries: int = _aa_attr("MAX_ENTRIES", MAX_ENTRIES)
    max_total_uncompressed: int = _aa_attr("MAX_TOTAL_UNCOMPRESSED", MAX_TOTAL_UNCOMPRESSED)
    is_safe_zip_member: Callable[[zipfile.ZipInfo], bool] = _aa_attr(
        "_is_safe_zip_member", _is_safe_zip_member
    )
    check_ratio: Callable[[zipfile.ZipInfo], bool] = _aa_attr(
        "_check_compression_ratio", _check_compression_ratio
    )
    read_zip_entry: Callable[[zipfile.ZipFile, zipfile.ZipInfo, int], bytes | None] = _aa_attr(
        "_read_zip_entry", _read_zip_entry
    )
    scan_pyc: Callable[..., list[dict[str, Any]]] = _aa_attr("_scan_pyc_bytes", _scan_pyc_bytes)
    pth_exec_re: re.Pattern[str] = _aa_attr("_PY_PTH_EXEC_RE", _PY_PTH_EXEC_RE)
    suspicious_hook_re: re.Pattern[str] = _aa_attr("_PY_SUSPICIOUS_HOOK_RE", _PY_SUSPICIOUS_HOOK_RE)
    setup_hook_re: re.Pattern[str] = _aa_attr("_PY_SETUP_HOOK_RE", _PY_SETUP_HOOK_RE)
    redact_fn: Callable[..., str] = _aa_attr("redact_secrets", redact_secrets)
    make_finding: Callable[..., dict[str, Any]] = _aa_attr("_make_finding", _make_finding)

    findings: list[dict[str, Any]] = []
    skipped = 0
    total_read = 0
    aborted_streams = 0
    try:
        with open_nofollow(path) as fh, zipfile.ZipFile(fh, "r") as zf:
            infos = zf.infolist()
            if len(infos) > max_entries:
                return [], 1
            for info in infos:
                if info.is_dir():
                    continue
                if not is_safe_zip_member(info) or not check_ratio(info):
                    skipped += 1
                    continue
                norm = info.filename.replace("\\", "/")
                lower = norm.lower()
                basename = lower.rsplit("/", 1)[-1]
                is_metadata = lower.endswith(".dist-info/metadata")
                is_entry_points = lower.endswith(".dist-info/entry_points.txt")
                is_pth = lower.endswith(".pth")
                is_setup = basename == "setup.py"
                is_pyc = lower.endswith(".pyc")
                if not (is_metadata or is_entry_points or is_pth or is_setup or is_pyc):
                    continue
                remaining = max_total_uncompressed - total_read
                if remaining <= 0:
                    skipped += 1
                    break
                payload = read_zip_entry(zf, info, remaining)
                if payload is None:
                    skipped += 1
                    if info.file_size <= remaining:
                        aborted_streams += 1
                        if aborted_streams >= 16:
                            break
                    continue
                total_read += len(payload)

                if is_pyc:
                    findings.extend(scan_pyc(payload, artifact_path=rel_path, entry_label=norm))
                elif is_pth:
                    text = payload.decode("utf-8", errors="replace")
                    for line_no, raw_line in enumerate(text.splitlines(), start=1):
                        stripped = raw_line.strip()
                        if not stripped or stripped.startswith("#"):
                            continue
                        if pth_exec_re.match(raw_line) or suspicious_hook_re.search(stripped):
                            safe_line = redact_fn(stripped[:160])
                            is_exec = bool(suspicious_hook_re.search(stripped))
                            findings.append(
                                make_finding(
                                    artifact_path=rel_path,
                                    artifact_kind="python",
                                    rule_id="PY-PTH-EXEC-001",
                                    severity="critical" if is_exec else "high",
                                    cwe_id="CWE-94",
                                    title="Executable or risky .pth startup hook",
                                    detail=(
                                        f"{norm}:{line_no} executes code during Python "
                                        f"site startup: {safe_line}"
                                    ),
                                    indicator=safe_line,
                                    line_start=line_no,
                                )
                            )
                elif is_setup:
                    text = payload.decode("utf-8", errors="replace")
                    for line_no, raw_line in enumerate(text.splitlines(), start=1):
                        stripped = raw_line.strip()
                        if not stripped or stripped.startswith("#"):
                            continue
                        match = setup_hook_re.search(stripped)
                        if match:
                            safe_ind = redact_fn(match.group(0))
                            safe_line = redact_fn(stripped[:160])
                            findings.append(
                                make_finding(
                                    artifact_path=rel_path,
                                    artifact_kind="python",
                                    rule_id="PY-SETUP-HOOK-001",
                                    severity="high",
                                    cwe_id="CWE-94",
                                    title="Suspicious setup.py hook or execution call",
                                    detail=(
                                        f"{norm}:{line_no} contains suspicious pattern: {safe_line}"
                                    ),
                                    indicator=safe_ind,
                                    line_start=line_no,
                                )
                            )
                elif is_entry_points:
                    text = payload.decode("utf-8", errors="replace")
                    for line_no, raw_line in enumerate(text.splitlines(), start=1):
                        stripped = raw_line.strip()
                        if not stripped or stripped.startswith(("#", "[")):
                            continue
                        match = suspicious_hook_re.search(stripped)
                        if match:
                            safe_ind = redact_fn(match.group(0))
                            safe_line = redact_fn(stripped[:160])
                            findings.append(
                                make_finding(
                                    artifact_path=rel_path,
                                    artifact_kind="python",
                                    rule_id="PY-ENTRYPOINT-001",
                                    severity="high",
                                    cwe_id="CWE-94",
                                    title="Suspicious wheel entry point target",
                                    detail=f"{norm}:{line_no} references risky target: {safe_line}",
                                    indicator=safe_ind,
                                    line_start=line_no,
                                )
                            )
                elif is_metadata:
                    text = payload.decode("utf-8", errors="replace")
                    for line_no, raw_line in enumerate(text.splitlines(), start=1):
                        if ":" not in raw_line or raw_line.startswith(" "):
                            continue
                        key, val = raw_line.split(":", 1)
                        val_clean = val.strip()
                        redacted_val = redact_fn(val_clean)
                        if val_clean and redacted_val != val_clean:
                            safe_key = redact_fn(key.strip())
                            findings.append(
                                make_finding(
                                    artifact_path=rel_path,
                                    artifact_kind="python",
                                    rule_id="PY-METADATA-SECRET-001",
                                    severity="high",
                                    cwe_id="CWE-798",
                                    title="Credential detected in wheel METADATA",
                                    detail=(
                                        f"{norm}:{line_no} header {safe_key} contains redacted "
                                        f"credential material: {redacted_val[:120]}"
                                    ),
                                    indicator=f"{safe_key}=[REDACTED]",
                                    line_start=line_no,
                                )
                            )
    except (
        OSError,
        zipfile.BadZipFile,
        zlib.error,
        RuntimeError,
        EOFError,
        struct.error,
        ValueError,
        OverflowError,
    ):
        return findings, skipped + 1
    return findings, skipped
