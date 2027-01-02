"""JVM classfile constant-pool parser and JAR/WAR/EAR manifest/SCA scanners."""

from __future__ import annotations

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
    _parse_version_core,
    _read_zip_entry,
)
from .constants import (
    _CP_FIXED_SIZES,
    _JVM_MAGIC,
    _JVM_METHODREF_RULES,
    _JVM_UTF8_RULES,
    MAX_ENTRIES,
    MAX_TOTAL_UNCOMPRESSED,
)


def _check_jvm_coordinate_version(
    *,
    artifact_path: str,
    entry_name: str,
    coordinate: str,
    version_raw: str,
    line_start: int,
) -> list[dict[str, Any]]:
    parse_version: Callable[[str], tuple[int, int, int] | None] = _aa_attr(
        "_parse_version_core", _parse_version_core
    )
    redact_fn: Callable[..., str] = _aa_attr("redact_secrets", redact_secrets)
    make_finding: Callable[..., dict[str, Any]] = _aa_attr("_make_finding", _make_finding)

    coord = coordinate.lower().strip()
    ver = parse_version(version_raw)
    if ver is None:
        return []
    safe_ver = redact_fn(version_raw.strip())
    safe_coord = redact_fn(coordinate.strip())
    indicator = f"{safe_coord}:{safe_ver}"
    findings: list[dict[str, Any]] = []

    if (
        "log4j-core" in coord
        or "org.apache.logging.log4j" in coord
        or coord in {"log4j", "apache log4j core"}
    ) and (2, 0, 0) <= ver <= (2, 14, 1):
        findings.append(
            make_finding(
                artifact_path=artifact_path,
                artifact_kind="jvm",
                rule_id="JVM-SCA-LOG4J",
                severity="critical",
                cwe_id="CWE-917",
                title="Vulnerable Log4j version (2.0–2.14.1)",
                detail=(
                    f"{entry_name} declares {safe_coord} version {safe_ver} "
                    "in the Log4Shell vulnerable range."
                ),
                indicator=indicator,
                line_start=line_start,
            )
        )
    elif "fastjson" in coord and ver < (1, 2, 83):
        findings.append(
            make_finding(
                artifact_path=artifact_path,
                artifact_kind="jvm",
                rule_id="JVM-SCA-FASTJSON",
                severity="critical",
                cwe_id="CWE-502",
                title="Vulnerable Fastjson version (<1.2.83)",
                detail=(
                    f"{entry_name} declares {safe_coord} version {safe_ver} "
                    "prior to Fastjson 1.2.83."
                ),
                indicator=indicator,
                line_start=line_start,
            )
        )
    elif "commons-collections4" in coord and ver[0] == 4 and ver[1] == 0:
        findings.append(
            make_finding(
                artifact_path=artifact_path,
                artifact_kind="jvm",
                rule_id="JVM-SCA-CC",
                severity="high",
                cwe_id="CWE-502",
                title="Risky Commons Collections 4.0 version",
                detail=(
                    f"{entry_name} declares {safe_coord} version {safe_ver}, "
                    "associated with deserialization gadget chains."
                ),
                indicator=indicator,
                line_start=line_start,
            )
        )
    elif (
        "commons-collections" in coord
        and "commons-collections4" not in coord
        and (ver[0] == 3 or (ver[0] == 4 and ver[1] == 0))
    ):
        findings.append(
            make_finding(
                artifact_path=artifact_path,
                artifact_kind="jvm",
                rule_id="JVM-SCA-CC",
                severity="high",
                cwe_id="CWE-502",
                title="Risky Commons Collections version (3.x/4.0)",
                detail=(
                    f"{entry_name} declares {safe_coord} version {safe_ver}, "
                    "associated with deserialization gadget chains."
                ),
                indicator=indicator,
                line_start=line_start,
            )
        )
    elif ("spring-core" in coord or "org.springframework:spring-core" in coord) and (
        (5, 3, 0) <= ver <= (5, 3, 17)
    ):
        findings.append(
            make_finding(
                artifact_path=artifact_path,
                artifact_kind="jvm",
                rule_id="JVM-SCA-SPRING",
                severity="critical",
                cwe_id="CWE-94",
                title="Vulnerable Spring Core version (5.3.0–5.3.17)",
                detail=(
                    f"{entry_name} declares {safe_coord} version {safe_ver} "
                    "in the Spring4Shell vulnerable range."
                ),
                indicator=indicator,
                line_start=line_start,
            )
        )
    return findings


def _parse_jvm_classfile(data: bytes) -> dict[str, Any] | None:
    """Parse JVM classfile header and constant pool (tags 1..20) with strict bounds checks."""
    jvm_magic: bytes = _aa_attr("_JVM_MAGIC", _JVM_MAGIC)
    cp_fixed_sizes: dict[int, tuple[int, int]] = _aa_attr("_CP_FIXED_SIZES", _CP_FIXED_SIZES)

    size = len(data)
    if size < 10 or data[:4] != jvm_magic:
        return None
    minor_version, major_version, cp_count = struct.unpack_from(">HHH", data, 4)
    if cp_count < 1:
        return None

    pos = 10
    idx = 1
    utf8_pool: dict[int, str] = {}
    class_refs: dict[int, int] = {}
    nat_refs: dict[int, tuple[int, int]] = {}
    method_refs: list[tuple[int, int]] = []

    while idx < cp_count:
        if pos >= size:
            return None
        tag = data[pos]
        pos += 1
        if tag == 1:  # CONSTANT_Utf8
            if pos + 2 > size:
                return None
            length = struct.unpack_from(">H", data, pos)[0]
            pos += 2
            if pos + length > size:
                return None
            raw = data[pos : pos + length].replace(b"\xc0\x80", b"\x00")
            utf8_pool[idx] = raw.decode("utf-8", errors="replace")
            pos += length
            idx += 1
            continue

        fixed = cp_fixed_sizes.get(tag)
        if fixed is None:
            return None
        entry_len, slot_step = fixed
        if pos + entry_len > size or idx + slot_step > cp_count:
            return None

        if tag == 7:  # CONSTANT_Class
            class_refs[idx] = struct.unpack_from(">H", data, pos)[0]
        elif tag in {10, 11}:  # CONSTANT_Methodref / CONSTANT_InterfaceMethodref
            cls_idx, nat_idx = struct.unpack_from(">HH", data, pos)
            method_refs.append((cls_idx, nat_idx))
        elif tag == 12:  # CONSTANT_NameAndType
            name_idx, desc_idx = struct.unpack_from(">HH", data, pos)
            nat_refs[idx] = (name_idx, desc_idx)

        pos += entry_len
        idx += slot_step

    this_class_name = ""
    if pos + 4 <= size:
        _access_flags, this_class_idx = struct.unpack_from(">HH", data, pos)
        name_idx = class_refs.get(this_class_idx)
        if name_idx is not None:
            this_class_name = utf8_pool.get(name_idx, "")

    resolved_methods: list[tuple[str, str]] = []
    for cls_idx, nat_idx in method_refs:
        cls_name = utf8_pool.get(class_refs.get(cls_idx, -1), "")
        nat = nat_refs.get(nat_idx)
        method_name = utf8_pool.get(nat[0], "") if nat is not None else ""
        if cls_name and method_name:
            resolved_methods.append((cls_name, method_name))

    return {
        "minor_version": minor_version,
        "major_version": major_version,
        "this_class": this_class_name,
        "utf8_strings": list(utf8_pool.values()),
        "resolved_methods": resolved_methods,
    }


def _scan_jvm_class_bytes(
    data: bytes,
    *,
    artifact_path: str,
    entry_label: str,
) -> list[dict[str, Any]]:
    parse_classfile: Callable[[bytes], dict[str, Any] | None] = _aa_attr(
        "_parse_jvm_classfile", _parse_jvm_classfile
    )
    methodref_rules: tuple[tuple[str, str, str, str, str, str, str, str], ...] = _aa_attr(
        "_JVM_METHODREF_RULES", _JVM_METHODREF_RULES
    )
    utf8_rules: tuple[tuple[str, str, str, str, str, str], ...] = _aa_attr(
        "_JVM_UTF8_RULES", _JVM_UTF8_RULES
    )
    make_finding: Callable[..., dict[str, Any]] = _aa_attr("_make_finding", _make_finding)

    parsed = parse_classfile(data)
    if parsed is None:
        return []
    findings: list[dict[str, Any]] = []
    seen_rules: set[tuple[str, str]] = set()
    class_ctx = parsed["this_class"] or entry_label
    version_note = f" (classfile {parsed['major_version']}.{parsed['minor_version']})"

    for cls_name, method_name in parsed["resolved_methods"]:
        for (
            owner_pat,
            method_pat,
            indicator,
            rule_id,
            severity,
            cwe_id,
            title,
            detail,
        ) in methodref_rules:
            if owner_pat in cls_name and method_name == method_pat:
                key = (rule_id, indicator)
                if key not in seen_rules:
                    seen_rules.add(key)
                    findings.append(
                        make_finding(
                            artifact_path=artifact_path,
                            artifact_kind="jvm",
                            rule_id=rule_id,
                            severity=severity,
                            cwe_id=cwe_id,
                            title=title,
                            detail=(
                                f"{class_ctx}{version_note}: {detail} ({cls_name}.{method_name})"
                            ),
                            indicator=indicator,
                            line_start=0,
                        )
                    )

    for text in parsed["utf8_strings"]:
        for needle, rule_id, severity, cwe_id, title, detail in utf8_rules:
            if needle in text:
                key = (rule_id, needle)
                if key not in seen_rules:
                    seen_rules.add(key)
                    findings.append(
                        make_finding(
                            artifact_path=artifact_path,
                            artifact_kind="jvm",
                            rule_id=rule_id,
                            severity=severity,
                            cwe_id=cwe_id,
                            title=title,
                            detail=f"{class_ctx}{version_note}: {detail} (entry {entry_label})",
                            indicator=needle,
                            line_start=0,
                        )
                    )

    return findings


def _scan_jvm_manifest(data: bytes, *, artifact_path: str, entry_name: str) -> list[dict[str, Any]]:
    check_coord: Callable[..., list[dict[str, Any]]] = _aa_attr(
        "_check_jvm_coordinate_version", _check_jvm_coordinate_version
    )
    text = data.decode("utf-8", errors="replace")
    headers: list[tuple[int, str, str]] = []
    cur_line = 0
    cur_key = ""
    cur_val = ""
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        if raw_line.startswith(" ") and cur_key:
            cur_val += raw_line[1:]
            continue
        if cur_key:
            headers.append((cur_line, cur_key, cur_val.strip()))
            cur_key = ""
            cur_val = ""
        if ":" in raw_line:
            key, val = raw_line.split(":", 1)
            cur_line = line_no
            cur_key = key.strip()
            cur_val = val.strip()
    if cur_key:
        headers.append((cur_line, cur_key, cur_val.strip()))

    header_map = {k.lower(): (ln, v) for ln, k, v in headers}
    version_entry = (
        header_map.get("implementation-version")
        or header_map.get("bundle-version")
        or header_map.get("specification-version")
    )
    findings: list[dict[str, Any]] = []
    if version_entry is not None:
        v_line, version_val = version_entry
        for coord_key in (
            "implementation-title",
            "bundle-symbolicname",
            "bundle-name",
            "automatic-module-name",
            "specification-title",
        ):
            entry = header_map.get(coord_key)
            if entry is not None:
                c_line, coord_val = entry
                findings.extend(
                    check_coord(
                        artifact_path=artifact_path,
                        entry_name=entry_name,
                        coordinate=coord_val,
                        version_raw=version_val,
                        line_start=min(c_line, v_line),
                    )
                )
    return findings


def _scan_jvm_pom_properties(
    data: bytes, *, artifact_path: str, entry_name: str
) -> list[dict[str, Any]]:
    check_coord: Callable[..., list[dict[str, Any]]] = _aa_attr(
        "_check_jvm_coordinate_version", _check_jvm_coordinate_version
    )
    text = data.decode("utf-8", errors="replace")
    props: dict[str, tuple[int, str]] = {}
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", "!")):
            continue
        if "=" in stripped:
            key, val = stripped.split("=", 1)
            props[key.strip().lower()] = (line_no, val.strip())
    group_id = props.get("groupid", (1, ""))[1]
    artifact_id = props.get("artifactid", (1, ""))[1]
    version_line, version_val = props.get("version", (1, ""))
    if not version_val or not (group_id or artifact_id):
        return []
    coordinate = f"{group_id}:{artifact_id}".strip(":")
    return check_coord(
        artifact_path=artifact_path,
        entry_name=entry_name,
        coordinate=coordinate,
        version_raw=version_val,
        line_start=version_line,
    )


def _scan_jvm_archive(path: Path, rel_path: str) -> tuple[list[dict[str, Any]], int]:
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
    scan_class: Callable[..., list[dict[str, Any]]] = _aa_attr(
        "_scan_jvm_class_bytes", _scan_jvm_class_bytes
    )
    scan_manifest: Callable[..., list[dict[str, Any]]] = _aa_attr(
        "_scan_jvm_manifest", _scan_jvm_manifest
    )
    scan_pom_props: Callable[..., list[dict[str, Any]]] = _aa_attr(
        "_scan_jvm_pom_properties", _scan_jvm_pom_properties
    )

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
                is_class = lower.endswith(".class")
                is_manifest = lower == "meta-inf/manifest.mf"
                is_pom_props = (
                    lower.startswith("meta-inf/maven/")
                    and lower.endswith("/pom.properties")
                    and len(lower.split("/")) >= 4
                )
                if not (is_class or is_manifest or is_pom_props):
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
                if is_class:
                    findings.extend(scan_class(payload, artifact_path=rel_path, entry_label=norm))
                elif is_manifest:
                    findings.extend(scan_manifest(payload, artifact_path=rel_path, entry_name=norm))
                elif is_pom_props:
                    findings.extend(
                        scan_pom_props(payload, artifact_path=rel_path, entry_name=norm)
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
