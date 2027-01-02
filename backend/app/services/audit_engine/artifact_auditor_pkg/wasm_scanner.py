"""WebAssembly binary section parser and host/WASI import capability scanner."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from . import _aa_attr
from .common import _make_finding
from .constants import (
    _WASM_EXEC_IMPORTS,
    _WASM_MAGIC,
    _WASM_WASI_CAP_IMPORTS,
    _WASM_WASI_FS_IMPORTS,
    _WASM_WASI_NET_IMPORTS,
)


def _read_leb128_u32(data: bytes, pos: int, end: int) -> tuple[int, int] | None:
    value = 0
    shift = 0
    while pos < end:
        byte = data[pos]
        pos += 1
        if shift == 28 and byte > 0x0F:
            return None
        value |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return value, pos
        shift += 7
        if shift > 28:
            return None
    return None


def _read_wasm_name(data: bytes, pos: int, end: int) -> tuple[str, int] | None:
    read_leb128: Callable[[bytes, int, int], tuple[int, int] | None] = _aa_attr(
        "_read_leb128_u32", _read_leb128_u32
    )
    res = read_leb128(data, pos, end)
    if res is None:
        return None
    length, pos = res
    if pos + length > end:
        return None
    name = data[pos : pos + length].decode("utf-8", errors="replace")
    return name, pos + length


def _skip_wasm_limits(data: bytes, pos: int, end: int) -> int | None:
    read_leb128: Callable[[bytes, int, int], tuple[int, int] | None] = _aa_attr(
        "_read_leb128_u32", _read_leb128_u32
    )
    if pos >= end:
        return None
    flags = data[pos]
    pos += 1
    min_res = read_leb128(data, pos, end)
    if min_res is None:
        return None
    _, pos = min_res
    if flags & 0x01:
        max_res = read_leb128(data, pos, end)
        if max_res is None:
            return None
        _, pos = max_res
    return pos


def _parse_wasm_binary(data: bytes) -> dict[str, Any] | None:
    wasm_magic: bytes = _aa_attr("_WASM_MAGIC", _WASM_MAGIC)
    read_leb128: Callable[[bytes, int, int], tuple[int, int] | None] = _aa_attr(
        "_read_leb128_u32", _read_leb128_u32
    )
    read_name: Callable[[bytes, int, int], tuple[str, int] | None] = _aa_attr(
        "_read_wasm_name", _read_wasm_name
    )
    skip_limits: Callable[[bytes, int, int], int | None] = _aa_attr(
        "_skip_wasm_limits", _skip_wasm_limits
    )

    size = len(data)
    if size < 8 or data[:8] != wasm_magic:
        return None

    pos = 8
    imports: list[tuple[str, str, int]] = []
    exports: list[tuple[str, int]] = []
    custom_sections: list[str] = []

    while pos < size:
        section_id = data[pos]
        pos += 1
        sec_len_res = read_leb128(data, pos, size)
        if sec_len_res is None:
            return None
        sec_len, pos = sec_len_res
        sec_end = pos + sec_len
        if sec_end > size:
            return None

        if section_id == 0:  # Custom section
            name_res = read_name(data, pos, sec_end)
            if name_res is not None:
                custom_sections.append(name_res[0])
        elif section_id == 2:  # Import section
            cnt_res = read_leb128(data, pos, sec_end)
            if cnt_res is None:
                return None
            count, cur = cnt_res
            if count > sec_end - cur:
                return None
            for _ in range(count):
                mod_res = read_name(data, cur, sec_end)
                if mod_res is None:
                    return None
                module_name, cur = mod_res
                field_res = read_name(data, cur, sec_end)
                if field_res is None:
                    return None
                field_name, cur = field_res
                if cur >= sec_end:
                    return None
                kind = data[cur]
                cur += 1
                if kind == 0x00:  # func
                    idx_res = read_leb128(data, cur, sec_end)
                    if idx_res is None:
                        return None
                    _, cur = idx_res
                elif kind == 0x01:  # table
                    if cur >= sec_end:
                        return None
                    cur += 1  # elemtype
                    next_cur = skip_limits(data, cur, sec_end)
                    if next_cur is None:
                        return None
                    cur = next_cur
                elif kind == 0x02:  # memory
                    next_cur = skip_limits(data, cur, sec_end)
                    if next_cur is None:
                        return None
                    cur = next_cur
                elif kind == 0x03:  # global
                    if cur + 2 > sec_end:
                        return None
                    cur += 2
                elif kind == 0x04:  # tag
                    if cur >= sec_end:
                        return None
                    cur += 1
                    idx_res = read_leb128(data, cur, sec_end)
                    if idx_res is None:
                        return None
                    _, cur = idx_res
                else:
                    return None
                imports.append((module_name, field_name, kind))
        elif section_id == 7:  # Export section
            cnt_res = read_leb128(data, pos, sec_end)
            if cnt_res is None:
                return None
            count, cur = cnt_res
            if count > sec_end - cur:
                return None
            for _ in range(count):
                name_res = read_name(data, cur, sec_end)
                if name_res is None:
                    return None
                exp_name, cur = name_res
                if cur >= sec_end:
                    return None
                kind = data[cur]
                cur += 1
                idx_res = read_leb128(data, cur, sec_end)
                if idx_res is None:
                    return None
                _, cur = idx_res
                exports.append((exp_name, kind))

        pos = sec_end

    return {
        "imports": imports,
        "exports": exports,
        "custom_sections": custom_sections,
    }


def _scan_wasm_bytes(data: bytes, *, artifact_path: str) -> list[dict[str, Any]]:
    parse_wasm: Callable[[bytes], dict[str, Any] | None] = _aa_attr(
        "_parse_wasm_binary", _parse_wasm_binary
    )
    exec_imports: frozenset[str] = _aa_attr("_WASM_EXEC_IMPORTS", _WASM_EXEC_IMPORTS)
    wasi_fs_imports: frozenset[str] = _aa_attr("_WASM_WASI_FS_IMPORTS", _WASM_WASI_FS_IMPORTS)
    wasi_net_imports: frozenset[str] = _aa_attr("_WASM_WASI_NET_IMPORTS", _WASM_WASI_NET_IMPORTS)
    wasi_cap_imports: frozenset[str] = _aa_attr("_WASM_WASI_CAP_IMPORTS", _WASM_WASI_CAP_IMPORTS)
    make_finding: Callable[..., dict[str, Any]] = _aa_attr("_make_finding", _make_finding)

    parsed = parse_wasm(data)
    if parsed is None:
        return []
    findings: list[dict[str, Any]] = []
    for module_name, field_name, _kind in parsed["imports"]:
        indicator = f"{module_name}.{field_name}"
        mod_lower = module_name.lower()
        field_lower = field_name.lower()
        if field_lower in exec_imports:
            findings.append(
                make_finding(
                    artifact_path=artifact_path,
                    artifact_kind="wasm",
                    rule_id="WASM-IMPORT-EXEC-001",
                    severity="high",
                    cwe_id="CWE-94",
                    title="High-risk host execution import in WASM module",
                    detail=f"WASM module imports host function {indicator}.",
                    indicator=indicator,
                    line_start=0,
                )
            )
        elif mod_lower.startswith("wasi_"):
            if field_lower in wasi_fs_imports:
                findings.append(
                    make_finding(
                        artifact_path=artifact_path,
                        artifact_kind="wasm",
                        rule_id="WASM-WASI-FS-001",
                        severity="medium",
                        cwe_id="CWE-732",
                        title="WASI filesystem capability import",
                        detail=f"WASM module requests filesystem capability via {indicator}.",
                        indicator=indicator,
                        line_start=0,
                    )
                )
            elif field_lower in wasi_net_imports:
                findings.append(
                    make_finding(
                        artifact_path=artifact_path,
                        artifact_kind="wasm",
                        rule_id="WASM-WASI-NET-001",
                        severity="medium",
                        cwe_id="CWE-284",
                        title="WASI network capability import",
                        detail=f"WASM module requests network capability via {indicator}.",
                        indicator=indicator,
                        line_start=0,
                    )
                )
            elif field_lower in wasi_cap_imports:
                findings.append(
                    make_finding(
                        artifact_path=artifact_path,
                        artifact_kind="wasm",
                        rule_id="WASM-WASI-CAP-001",
                        severity="low",
                        cwe_id="CWE-250",
                        title="WASI host capability import",
                        detail=f"WASM module imports WASI capability {indicator}.",
                        indicator=indicator,
                        line_start=0,
                    )
                )
    return findings
