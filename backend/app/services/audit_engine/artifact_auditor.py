"""Offline compiled artifact and container layer auditor.

Safely inspects JVM (``.jar``/``.war``/``.ear``/``.class``), Python (``.whl``/``.pyc``),
WebAssembly (``.wasm``), and container (``Dockerfile``/``Containerfile``) artifacts using
pure Python stdlib parsing with strict archive-safety guards.

Never executes untrusted artifacts and never calls ``marshal.loads``, ``pickle.loads``,
``exec``, ``eval``, or ``importlib`` on scanned files.
"""

from __future__ import annotations

import hashlib
import os
import re
import shlex
import stat
import struct
import zipfile
import zlib
from pathlib import Path
from typing import Any, BinaryIO

from app.utils.redaction import redact_secrets

# Archive and file safety limits.
MAX_ARCHIVE_BYTES = 32 * 1024 * 1024  # 32 MB
MAX_ENTRIES = 4096
MAX_ENTRY_BYTES = 4 * 1024 * 1024  # 4 MB
MAX_TOTAL_UNCOMPRESSED = 64 * 1024 * 1024  # 64 MB
MAX_COMPRESSION_RATIO = 100.0
_MIN_RATIO_CHECK_BYTES = 1024
_READ_CHUNK_BYTES = 64 * 1024

_SKIP_DIRS = frozenset({".git", ".hg", ".svn", "node_modules"})
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_JVM_ARCHIVE_EXTS = frozenset({".jar", ".war", ".ear"})
_JVM_MAGIC = b"\xca\xfe\xba\xbe"
_WASM_MAGIC = b"\x00asm\x01\x00\x00\x00"

# JVMS §4.4 constant pool entry byte lengths after the 1-byte tag (excluding variable tag 1).
_CP_FIXED_SIZES: dict[int, tuple[int, int]] = {
    3: (4, 1),  # CONSTANT_Integer
    4: (4, 1),  # CONSTANT_Float
    5: (8, 2),  # CONSTANT_Long (occupies 2 constant pool slots)
    6: (8, 2),  # CONSTANT_Double (occupies 2 constant pool slots)
    7: (2, 1),  # CONSTANT_Class
    8: (2, 1),  # CONSTANT_String
    9: (4, 1),  # CONSTANT_Fieldref
    10: (4, 1),  # CONSTANT_Methodref
    11: (4, 1),  # CONSTANT_InterfaceMethodref
    12: (4, 1),  # CONSTANT_NameAndType
    15: (3, 1),  # CONSTANT_MethodHandle
    16: (2, 1),  # CONSTANT_MethodType
    17: (4, 1),  # CONSTANT_Dynamic
    18: (4, 1),  # CONSTANT_InvokeDynamic
    19: (2, 1),  # CONSTANT_Module
    20: (2, 1),  # CONSTANT_Package
}

# JVM classfile sink and gadget rules evaluated against UTF-8 pool strings and resolved methodrefs.
_JVM_UTF8_RULES: tuple[tuple[str, str, str, str, str, str], ...] = (
    ("ObjectInputStream", "JVM-DESER-001", "high", "CWE-502", "Unsafe Java deserialization API reference", "Class references ObjectInputStream."),
    ("InitialContext", "JVM-JNDI-001", "critical", "CWE-917", "JNDI InitialContext reference", "Class references InitialContext, which may enable JNDI injection."),
    ("ProcessBuilder", "JVM-CMD-001", "high", "CWE-78", "OS command execution API reference", "Class references ProcessBuilder."),
    ("Runtime.getRuntime", "JVM-CMD-002", "high", "CWE-78", "Runtime.getRuntime execution reference", "Class references Runtime.getRuntime."),
    ("ScriptEngineManager", "JVM-EXEC-001", "high", "CWE-94", "Dynamic script engine reference", "Class references ScriptEngineManager."),
    ("SpelExpressionParser", "JVM-EL-001", "high", "CWE-917", "Spring EL expression parser reference", "Class references SpelExpressionParser."),
    ("ExpressionParser", "JVM-EL-001", "high", "CWE-917", "Expression parser reference", "Class references ExpressionParser."),
    ("TemplatesImpl", "JVM-GADGET-001", "high", "CWE-502", "Deserialization gadget class reference", "Class references TemplatesImpl."),
    ("JSON.parseObject", "JVM-DESER-002", "high", "CWE-502", "Fastjson parseObject reference", "Class references JSON.parseObject."),
    ("org/apache/commons/collections", "JVM-GADGET-002", "medium", "CWE-502", "Commons Collections class reference", "Class references org/apache/commons/collections."),
    ("org/apache/logging/log4j", "JVM-GADGET-003", "medium", "CWE-917", "Log4j class reference", "Class references org/apache/logging/log4j."),
)

# Resolved (class_suffix_or_substring, method_name) -> rule tuple.
_JVM_METHODREF_RULES: tuple[tuple[str, str, str, str, str, str, str, str], ...] = (
    ("ObjectInputStream", "readObject", "readObject", "JVM-DESER-001", "high", "CWE-502", "Java ObjectInputStream.readObject call", "Invokes ObjectInputStream.readObject."),
    ("InitialContext", "lookup", "InitialContext.lookup", "JVM-JNDI-001", "critical", "CWE-917", "JNDI InitialContext.lookup call", "Invokes JNDI lookup on InitialContext."),
    ("InitialDirContext", "lookup", "InitialDirContext.lookup", "JVM-JNDI-001", "critical", "CWE-917", "JNDI InitialDirContext.lookup call", "Invokes JNDI lookup on InitialDirContext."),
    ("javax/naming/Context", "lookup", "Context.lookup", "JVM-JNDI-001", "critical", "CWE-917", "JNDI Context.lookup call", "Invokes javax/naming/Context.lookup."),
    ("java/lang/Runtime", "getRuntime", "Runtime.getRuntime", "JVM-CMD-002", "high", "CWE-78", "Runtime.getRuntime invocation", "Invokes java/lang/Runtime.getRuntime."),
    ("fastjson/JSON", "parseObject", "JSON.parseObject", "JVM-DESER-002", "high", "CWE-502", "Fastjson JSON.parseObject invocation", "Invokes Fastjson JSON.parseObject."),
)

_PYC_TOKEN_RE = re.compile(rb"[A-Za-z_][A-Za-z0-9_.]*")
_PYC_KNOWN_MAGICS: dict[int, str] = {
    3394: "3.7",
    3413: "3.8",
    3425: "3.9",
    3439: "3.10",
    3495: "3.11",
    3531: "3.12",
    3571: "3.13",
    3627: "3.14",
}

_PY_PTH_EXEC_RE = re.compile(r"^\s*import(?:\s+|\t)", re.IGNORECASE)
_PY_SUSPICIOUS_HOOK_RE = re.compile(
    r"\b(?:os\.system|subprocess\.(?:Popen|run|call|check_output|check_call)|"
    r"subprocess|eval\s*\(|exec\s*\(|__import__\s*\(|pickle\.loads|yaml\.load|"
    r"base64\.b64decode|urllib\.request\.urlopen|curl|wget)\b"
)
_PY_SETUP_HOOK_RE = re.compile(
    r"\b(?:cmdclass|os\.system|subprocess|eval\s*\(|exec\s*\(|__import__\s*\(|"
    r"pickle\.loads|yaml\.load|base64\.b64decode|urllib\.request\.urlopen)\b"
)

_WASM_EXEC_IMPORTS = frozenset(
    {"eval", "exec", "system", "popen", "spawn", "execve", "shell", "dlopen", "run_command", "child_process"}
)
_WASM_WASI_FS_IMPORTS = frozenset(
    {"path_open", "path_create_directory", "path_unlink_file", "path_remove_directory", "path_rename", "path_symlink"}
)
_WASM_WASI_NET_IMPORTS = frozenset(
    {"sock_accept", "sock_recv", "sock_send", "sock_open", "sock_connect"}
)
_WASM_WASI_CAP_IMPORTS = frozenset(
    {"fd_write", "fd_read", "proc_exit", "environ_get", "environ_sizes_get", "args_get"}
)

_DOCKER_SENSITIVE_PORTS: dict[int, str] = {
    22: "high",
    2375: "critical",
    2376: "high",
    3306: "medium",
    5432: "medium",
    6379: "medium",
    9200: "medium",
    27017: "medium",
}
_DOCKER_ADD_URL_RE = re.compile(r"^ADD\s+(?:--\S+\s+)*[\"']?https?://", re.IGNORECASE)
_DOCKER_PIPE_SH_RE = re.compile(
    r"\b(?:curl|wget)\b[^|;\n]*\|\s*(?:sudo\s+)?(?:/usr/bin/|/bin/)?(?:ba|a|da|z)?sh\b",
    re.IGNORECASE,
)
_DOCKER_PRIVILEGED_RE = re.compile(r"(?:^|\s)--privileged(?:\s|=|$)", re.IGNORECASE)
_DOCKER_SECRET_KEY_RE = re.compile(
    r"(?:SECRET|PASSWORD|PASSWD|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|CREDENTIAL|AUTH[_-]?KEY)",
    re.IGNORECASE,
)
_DOCKER_VAR_REF_RE = re.compile(r"^\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)$")
_VERSION_CORE_RE = re.compile(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?")
_SEVERITIES = ("critical", "high", "medium", "low")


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
    if lower in {"dockerfile", "containerfile"} or lower.endswith((".dockerfile", ".containerfile")):
        return "dockerfile"
    if lower.startswith(("dockerfile.", "containerfile.")) and not lower.endswith(
        (".md", ".txt", ".dockerignore")
    ):
        return "dockerfile"
    suffix = path.suffix.lower()
    if suffix in _JVM_ARCHIVE_EXTS or suffix == ".class":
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
    if not name or "\x00" in name or name.startswith("/") or _WINDOWS_DRIVE_RE.match(name):
        return False
    return ".." not in name.split("/")


def _check_compression_ratio(info: zipfile.ZipInfo) -> bool:
    if info.file_size > MAX_ENTRY_BYTES:
        return False
    if info.file_size > _MIN_RATIO_CHECK_BYTES:
        if info.compress_size <= 0:
            return False
        if (info.file_size / info.compress_size) > MAX_COMPRESSION_RATIO:
            return False
    return True


def _read_zip_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo, remaining_budget: int) -> bytes | None:
    """Read up to min(MAX_ENTRY_BYTES, remaining_budget) bytes; return None if limit exceeded."""
    limit = min(MAX_ENTRY_BYTES, remaining_budget)
    if limit < 0 or info.file_size > limit:
        return None
    chunks: list[bytes] = []
    total = 0
    with zf.open(info, "r") as stream:
        while True:
            chunk = stream.read(min(_READ_CHUNK_BYTES, limit - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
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
    with _open_regular_nofollow(path) as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        return None
    return data


def _parse_version_core(raw: str) -> tuple[int, int, int] | None:
    match = _VERSION_CORE_RE.match(raw.strip())
    if not match:
        return None
    major = int(match.group(1))
    minor = int(match.group(2) or 0)
    patch = int(match.group(3) or 0)
    return (major, minor, patch)


def _check_jvm_coordinate_version(
    *,
    artifact_path: str,
    entry_name: str,
    coordinate: str,
    version_raw: str,
    line_start: int,
) -> list[dict[str, Any]]:
    coord = coordinate.lower().strip()
    ver = _parse_version_core(version_raw)
    if ver is None:
        return []
    safe_ver = redact_secrets(version_raw.strip())
    safe_coord = redact_secrets(coordinate.strip())
    indicator = f"{safe_coord}:{safe_ver}"
    findings: list[dict[str, Any]] = []

    if (
        "log4j-core" in coord
        or "org.apache.logging.log4j" in coord
        or coord in {"log4j", "apache log4j core"}
    ) and (2, 0, 0) <= ver <= (2, 14, 1):
        findings.append(
            _make_finding(
                artifact_path=artifact_path,
                artifact_kind="jvm",
                rule_id="JVM-SCA-LOG4J",
                severity="critical",
                cwe_id="CWE-917",
                title="Vulnerable Log4j version (2.0–2.14.1)",
                detail=f"{entry_name} declares {safe_coord} version {safe_ver} in the Log4Shell vulnerable range.",
                indicator=indicator,
                line_start=line_start,
            )
        )
    elif "fastjson" in coord and ver < (1, 2, 83):
        findings.append(
            _make_finding(
                artifact_path=artifact_path,
                artifact_kind="jvm",
                rule_id="JVM-SCA-FASTJSON",
                severity="critical",
                cwe_id="CWE-502",
                title="Vulnerable Fastjson version (<1.2.83)",
                detail=f"{entry_name} declares {safe_coord} version {safe_ver} prior to Fastjson 1.2.83.",
                indicator=indicator,
                line_start=line_start,
            )
        )
    elif "commons-collections4" in coord and ver[0] == 4 and ver[1] == 0:
        findings.append(
            _make_finding(
                artifact_path=artifact_path,
                artifact_kind="jvm",
                rule_id="JVM-SCA-CC",
                severity="high",
                cwe_id="CWE-502",
                title="Risky Commons Collections 4.0 version",
                detail=f"{entry_name} declares {safe_coord} version {safe_ver}, associated with deserialization gadget chains.",
                indicator=indicator,
                line_start=line_start,
            )
        )
    elif "commons-collections" in coord and "commons-collections4" not in coord and (
        ver[0] == 3 or (ver[0] == 4 and ver[1] == 0)
    ):
        findings.append(
            _make_finding(
                artifact_path=artifact_path,
                artifact_kind="jvm",
                rule_id="JVM-SCA-CC",
                severity="high",
                cwe_id="CWE-502",
                title="Risky Commons Collections version (3.x/4.0)",
                detail=f"{entry_name} declares {safe_coord} version {safe_ver}, associated with deserialization gadget chains.",
                indicator=indicator,
                line_start=line_start,
            )
        )
    elif ("spring-core" in coord or "org.springframework:spring-core" in coord) and (
        (5, 3, 0) <= ver <= (5, 3, 17)
    ):
        findings.append(
            _make_finding(
                artifact_path=artifact_path,
                artifact_kind="jvm",
                rule_id="JVM-SCA-SPRING",
                severity="critical",
                cwe_id="CWE-94",
                title="Vulnerable Spring Core version (5.3.0–5.3.17)",
                detail=f"{entry_name} declares {safe_coord} version {safe_ver} in the Spring4Shell vulnerable range.",
                indicator=indicator,
                line_start=line_start,
            )
        )
    return findings


def _parse_jvm_classfile(data: bytes) -> dict[str, Any] | None:
    """Parse JVM classfile header and constant pool (tags 1..20) with strict bounds checks."""
    size = len(data)
    if size < 10 or data[:4] != _JVM_MAGIC:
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

        fixed = _CP_FIXED_SIZES.get(tag)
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
    parsed = _parse_jvm_classfile(data)
    if parsed is None:
        return []
    findings: list[dict[str, Any]] = []
    seen_rules: set[tuple[str, str]] = set()
    class_ctx = parsed["this_class"] or entry_label
    version_note = f" (classfile {parsed['major_version']}.{parsed['minor_version']})"

    for cls_name, method_name in parsed["resolved_methods"]:
        for owner_pat, method_pat, indicator, rule_id, severity, cwe_id, title, detail in _JVM_METHODREF_RULES:
            if owner_pat in cls_name and method_name == method_pat:
                key = (rule_id, indicator)
                if key not in seen_rules:
                    seen_rules.add(key)
                    findings.append(
                        _make_finding(
                            artifact_path=artifact_path,
                            artifact_kind="jvm",
                            rule_id=rule_id,
                            severity=severity,
                            cwe_id=cwe_id,
                            title=title,
                            detail=f"{class_ctx}{version_note}: {detail} ({cls_name}.{method_name})",
                            indicator=indicator,
                            line_start=0,
                        )
                    )

    for text in parsed["utf8_strings"]:
        for needle, rule_id, severity, cwe_id, title, detail in _JVM_UTF8_RULES:
            if needle in text:
                key = (rule_id, needle)
                if key not in seen_rules:
                    seen_rules.add(key)
                    findings.append(
                        _make_finding(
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
                    _check_jvm_coordinate_version(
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
    return _check_jvm_coordinate_version(
        artifact_path=artifact_path,
        entry_name=entry_name,
        coordinate=coordinate,
        version_raw=version_val,
        line_start=version_line,
    )


def _scan_jvm_archive(path: Path, rel_path: str) -> tuple[list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    skipped = 0
    total_read = 0
    try:
        with _open_regular_nofollow(path) as fh, zipfile.ZipFile(fh, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ENTRIES:
                return [], 1
            for info in infos:
                if info.is_dir():
                    continue
                if not _is_safe_zip_member(info) or not _check_compression_ratio(info):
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
                remaining = MAX_TOTAL_UNCOMPRESSED - total_read
                if remaining <= 0:
                    skipped += 1
                    break
                payload = _read_zip_entry(zf, info, remaining)
                if payload is None:
                    skipped += 1
                    continue
                total_read += len(payload)
                if is_class:
                    findings.extend(
                        _scan_jvm_class_bytes(payload, artifact_path=rel_path, entry_label=norm)
                    )
                elif is_manifest:
                    findings.extend(
                        _scan_jvm_manifest(payload, artifact_path=rel_path, entry_name=norm)
                    )
                elif is_pom_props:
                    findings.extend(
                        _scan_jvm_pom_properties(payload, artifact_path=rel_path, entry_name=norm)
                    )
    except (OSError, zipfile.BadZipFile, zlib.error, RuntimeError):
        return findings, skipped + 1
    return findings, skipped


def _scan_pyc_bytes(data: bytes, *, artifact_path: str, entry_label: str) -> list[dict[str, Any]]:
    """Safely extract printable identifier tokens from .pyc bytes without marshal.loads."""
    if len(data) < 8:
        return []
    magic_num = struct.unpack_from("<H", data, 0)[0]
    if data[2:4] != b"\r\n":
        return []
    if magic_num in _PYC_KNOWN_MAGICS or 3390 <= magic_num <= 3999:
        header_len = 16
    elif 3000 <= magic_num < 3390:
        header_len = 12
    else:
        return []
    if len(data) <= header_len:
        return []

    payload = data[header_len:]
    tokens = {tok.decode("ascii", errors="ignore") for tok in _PYC_TOKEN_RE.findall(payload)}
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
                _make_finding(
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
    findings: list[dict[str, Any]] = []
    skipped = 0
    total_read = 0
    try:
        with _open_regular_nofollow(path) as fh, zipfile.ZipFile(fh, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ENTRIES:
                return [], 1
            for info in infos:
                if info.is_dir():
                    continue
                if not _is_safe_zip_member(info) or not _check_compression_ratio(info):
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
                remaining = MAX_TOTAL_UNCOMPRESSED - total_read
                if remaining <= 0:
                    skipped += 1
                    break
                payload = _read_zip_entry(zf, info, remaining)
                if payload is None:
                    skipped += 1
                    continue
                total_read += len(payload)

                if is_pyc:
                    findings.extend(
                        _scan_pyc_bytes(payload, artifact_path=rel_path, entry_label=norm)
                    )
                elif is_pth:
                    text = payload.decode("utf-8", errors="replace")
                    for line_no, raw_line in enumerate(text.splitlines(), start=1):
                        stripped = raw_line.strip()
                        if not stripped or stripped.startswith("#"):
                            continue
                        if _PY_PTH_EXEC_RE.match(raw_line) or _PY_SUSPICIOUS_HOOK_RE.search(stripped):
                            safe_line = redact_secrets(stripped[:160])
                            is_exec = bool(_PY_SUSPICIOUS_HOOK_RE.search(stripped))
                            findings.append(
                                _make_finding(
                                    artifact_path=rel_path,
                                    artifact_kind="python",
                                    rule_id="PY-PTH-EXEC-001",
                                    severity="critical" if is_exec else "high",
                                    cwe_id="CWE-94",
                                    title="Executable or risky .pth startup hook",
                                    detail=f"{norm}:{line_no} executes code during Python site startup: {safe_line}",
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
                        match = _PY_SETUP_HOOK_RE.search(stripped)
                        if match:
                            safe_ind = redact_secrets(match.group(0))
                            safe_line = redact_secrets(stripped[:160])
                            findings.append(
                                _make_finding(
                                    artifact_path=rel_path,
                                    artifact_kind="python",
                                    rule_id="PY-SETUP-HOOK-001",
                                    severity="high",
                                    cwe_id="CWE-94",
                                    title="Suspicious setup.py hook or execution call",
                                    detail=f"{norm}:{line_no} contains suspicious pattern: {safe_line}",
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
                        match = _PY_SUSPICIOUS_HOOK_RE.search(stripped)
                        if match:
                            safe_ind = redact_secrets(match.group(0))
                            safe_line = redact_secrets(stripped[:160])
                            findings.append(
                                _make_finding(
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
                        redacted_val = redact_secrets(val_clean)
                        if val_clean and redacted_val != val_clean:
                            safe_key = redact_secrets(key.strip())
                            findings.append(
                                _make_finding(
                                    artifact_path=rel_path,
                                    artifact_kind="python",
                                    rule_id="PY-METADATA-SECRET-001",
                                    severity="high",
                                    cwe_id="CWE-798",
                                    title="Credential detected in wheel METADATA",
                                    detail=f"{norm}:{line_no} header {safe_key} contains redacted credential material: {redacted_val[:120]}",
                                    indicator=f"{safe_key}=[REDACTED]",
                                    line_start=line_no,
                                )
                            )
    except (OSError, zipfile.BadZipFile, zlib.error, RuntimeError):
        return findings, skipped + 1
    return findings, skipped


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
    res = _read_leb128_u32(data, pos, end)
    if res is None:
        return None
    length, pos = res
    if pos + length > end:
        return None
    name = data[pos : pos + length].decode("utf-8", errors="replace")
    return name, pos + length


def _skip_wasm_limits(data: bytes, pos: int, end: int) -> int | None:
    if pos >= end:
        return None
    flags = data[pos]
    pos += 1
    min_res = _read_leb128_u32(data, pos, end)
    if min_res is None:
        return None
    _, pos = min_res
    if flags & 0x01:
        max_res = _read_leb128_u32(data, pos, end)
        if max_res is None:
            return None
        _, pos = max_res
    return pos


def _parse_wasm_binary(data: bytes) -> dict[str, Any] | None:
    size = len(data)
    if size < 8 or data[:8] != _WASM_MAGIC:
        return None

    pos = 8
    imports: list[tuple[str, str, int]] = []
    exports: list[tuple[str, int]] = []
    custom_sections: list[str] = []

    while pos < size:
        section_id = data[pos]
        pos += 1
        sec_len_res = _read_leb128_u32(data, pos, size)
        if sec_len_res is None:
            return None
        sec_len, pos = sec_len_res
        sec_end = pos + sec_len
        if sec_end > size:
            return None

        if section_id == 0:  # Custom section
            name_res = _read_wasm_name(data, pos, sec_end)
            if name_res is not None:
                custom_sections.append(name_res[0])
        elif section_id == 2:  # Import section
            cnt_res = _read_leb128_u32(data, pos, sec_end)
            if cnt_res is None:
                return None
            count, cur = cnt_res
            if count > sec_end - cur:
                return None
            for _ in range(count):
                mod_res = _read_wasm_name(data, cur, sec_end)
                if mod_res is None:
                    return None
                module_name, cur = mod_res
                field_res = _read_wasm_name(data, cur, sec_end)
                if field_res is None:
                    return None
                field_name, cur = field_res
                if cur >= sec_end:
                    return None
                kind = data[cur]
                cur += 1
                if kind == 0x00:  # func
                    idx_res = _read_leb128_u32(data, cur, sec_end)
                    if idx_res is None:
                        return None
                    _, cur = idx_res
                elif kind == 0x01:  # table
                    if cur >= sec_end:
                        return None
                    cur += 1  # elemtype
                    next_cur = _skip_wasm_limits(data, cur, sec_end)
                    if next_cur is None:
                        return None
                    cur = next_cur
                elif kind == 0x02:  # memory
                    next_cur = _skip_wasm_limits(data, cur, sec_end)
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
                    idx_res = _read_leb128_u32(data, cur, sec_end)
                    if idx_res is None:
                        return None
                    _, cur = idx_res
                else:
                    return None
                imports.append((module_name, field_name, kind))
        elif section_id == 7:  # Export section
            cnt_res = _read_leb128_u32(data, pos, sec_end)
            if cnt_res is None:
                return None
            count, cur = cnt_res
            if count > sec_end - cur:
                return None
            for _ in range(count):
                name_res = _read_wasm_name(data, cur, sec_end)
                if name_res is None:
                    return None
                exp_name, cur = name_res
                if cur >= sec_end:
                    return None
                kind = data[cur]
                cur += 1
                idx_res = _read_leb128_u32(data, cur, sec_end)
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
    parsed = _parse_wasm_binary(data)
    if parsed is None:
        return []
    findings: list[dict[str, Any]] = []
    for module_name, field_name, _kind in parsed["imports"]:
        indicator = f"{module_name}.{field_name}"
        mod_lower = module_name.lower()
        field_lower = field_name.lower()
        if field_lower in _WASM_EXEC_IMPORTS:
            findings.append(
                _make_finding(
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
            if field_lower in _WASM_WASI_FS_IMPORTS:
                findings.append(
                    _make_finding(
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
            elif field_lower in _WASM_WASI_NET_IMPORTS:
                findings.append(
                    _make_finding(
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
            elif field_lower in _WASM_WASI_CAP_IMPORTS:
                findings.append(
                    _make_finding(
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


def _join_dockerfile_instructions(text: str) -> list[tuple[int, str]]:
    instructions: list[tuple[int, str]] = []
    start_line = 0
    buf: list[str] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not buf:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = line_no
        elif stripped.startswith("#"):
            continue
        if raw_line.rstrip().endswith("\\"):
            buf.append(raw_line.rstrip()[:-1].strip())
        else:
            buf.append(stripped)
            joined = " ".join(part for part in buf if part).strip()
            if joined:
                instructions.append((start_line, joined))
            buf = []
    if buf:
        joined = " ".join(part for part in buf if part).strip()
        if joined:
            instructions.append((start_line, joined))
    return instructions


def _strip_matching_quotes(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


def _extract_env_arg_pairs(instr_upper: str, rest: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    try:
        tokens = shlex.split(rest)
    except ValueError:
        tokens = rest.split()
    if not tokens:
        return pairs
    if instr_upper == "ARG":
        for tok in tokens:
            if "=" in tok:
                key, val = tok.split("=", 1)
                pairs.append((key.strip(), _strip_matching_quotes(val.strip())))
        return pairs
    if "=" in tokens[0]:
        for tok in tokens:
            if "=" in tok:
                key, val = tok.split("=", 1)
                pairs.append((key.strip(), _strip_matching_quotes(val.strip())))
    else:
        parts = rest.split(None, 1)
        if len(parts) == 2:
            pairs.append((parts[0].strip(), _strip_matching_quotes(parts[1].strip())))
    return pairs


def _is_root_user(user_spec: str) -> bool:
    principal = user_spec.strip().split(":", 1)[0].strip().lower()
    return principal in {"root", "0"}


def _scan_dockerfile(data: bytes, *, artifact_path: str) -> list[dict[str, Any]]:
    text = data.decode("utf-8", errors="replace")
    instructions = _join_dockerfile_instructions(text)
    findings: list[dict[str, Any]] = []

    stage_users: dict[str, str | None] = {}
    has_from = False
    current_stage_alias: str | None = None
    current_stage_line = 1
    current_stage_user: str | None = None
    current_stage_user_line = 1

    for line_no, line in instructions:
        parts = line.split(None, 1)
        instr = parts[0].upper()
        rest = parts[1].strip() if len(parts) > 1 else ""

        if instr == "FROM":
            if has_from and current_stage_alias:
                stage_users[current_stage_alias] = current_stage_user
            has_from = True
            current_stage_line = line_no
            from_tokens = rest.split()
            base_image = ""
            alias: str | None = None
            idx = 0
            while idx < len(from_tokens):
                tok = from_tokens[idx]
                if tok.startswith("--"):
                    idx += 1
                    continue
                if not base_image:
                    base_image = tok.lower()
                elif tok.upper() == "AS" and idx + 1 < len(from_tokens):
                    alias = from_tokens[idx + 1].lower()
                    break
                idx += 1
            current_stage_alias = alias
            current_stage_user = stage_users.get(base_image)
            current_stage_user_line = line_no
            continue

        if instr == "USER" and rest:
            current_stage_user = rest.split()[0]
            current_stage_user_line = line_no
            continue

        if instr == "ADD" and _DOCKER_ADD_URL_RE.match(line):
            url_match = re.search(r"https?://\S+", rest, re.IGNORECASE)
            indicator = redact_secrets(url_match.group(0).strip("\"'") if url_match else "ADD http(s)://")
            findings.append(
                _make_finding(
                    artifact_path=artifact_path,
                    artifact_kind="dockerfile",
                    rule_id="DOCKER-ADD-URL-001",
                    severity="high",
                    cwe_id="CWE-829",
                    title="Remote URL fetched via Dockerfile ADD",
                    detail=f"Line {line_no} uses ADD with a remote URL without integrity verification: {indicator}",
                    indicator=indicator,
                    line_start=line_no,
                )
            )

        if instr == "RUN" and (pipe_match := _DOCKER_PIPE_SH_RE.search(rest)):
            safe_ind = redact_secrets(pipe_match.group(0)[:120])
            findings.append(
                _make_finding(
                    artifact_path=artifact_path,
                    artifact_kind="dockerfile",
                    rule_id="DOCKER-PIPE-SH-001",
                    severity="high",
                    cwe_id="CWE-829",
                    title="Unverified download piped to shell",
                    detail=f"Line {line_no} pipes remote download output directly into a shell.",
                    indicator=safe_ind,
                    line_start=line_no,
                )
            )

        if _DOCKER_PRIVILEGED_RE.search(line):
            findings.append(
                _make_finding(
                    artifact_path=artifact_path,
                    artifact_kind="dockerfile",
                    rule_id="DOCKER-PRIV-001",
                    severity="critical",
                    cwe_id="CWE-250",
                    title="Container --privileged flag used",
                    detail=f"Line {line_no} references --privileged mode, bypassing container isolation.",
                    indicator="--privileged",
                    line_start=line_no,
                )
            )

        if instr == "EXPOSE" and rest:
            for tok in rest.split():
                port_str = tok.split("/", 1)[0]
                if port_str.isdigit():
                    port = int(port_str)
                    severity = _DOCKER_SENSITIVE_PORTS.get(port)
                    if severity is not None:
                        findings.append(
                            _make_finding(
                                artifact_path=artifact_path,
                                artifact_kind="dockerfile",
                                rule_id="DOCKER-EXPOSE-001",
                                severity=severity,
                                cwe_id="CWE-200",
                                title=f"Sensitive port exposed ({port})",
                                detail=f"Line {line_no} exposes sensitive port {port}.",
                                indicator=f"EXPOSE {port}",
                                line_start=line_no,
                            )
                        )

        if instr in {"ENV", "ARG"} and rest:
            for key, raw_val in _extract_env_arg_pairs(instr, rest):
                if not raw_val or _DOCKER_VAR_REF_RE.match(raw_val) or raw_val == "[REDACTED]":
                    continue
                key_is_secret = bool(_DOCKER_SECRET_KEY_RE.search(key))
                val_has_secret = redact_secrets(raw_val) != raw_val
                if key_is_secret or val_has_secret:
                    redacted_val = (
                        redact_secrets(raw_val, raw_val)
                        if key_is_secret
                        else redact_secrets(raw_val)
                    )
                    redacted_pair = f"{key}={redacted_val}"
                    findings.append(
                        _make_finding(
                            artifact_path=artifact_path,
                            artifact_kind="dockerfile",
                            rule_id="DOCKER-SECRET-001",
                            severity="high",
                            cwe_id="CWE-798",
                            title=f"Hardcoded secret in Dockerfile {instr}",
                            detail=f"Line {line_no} sets {instr} {redacted_pair}.",
                            indicator=redacted_pair,
                            line_start=line_no,
                        )
                    )

    if has_from:
        if current_stage_user is None:
            findings.append(
                _make_finding(
                    artifact_path=artifact_path,
                    artifact_kind="dockerfile",
                    rule_id="DOCKER-USER-ROOT-001",
                    severity="high",
                    cwe_id="CWE-250",
                    title="Container defaults to root user (missing USER)",
                    detail=f"Final build stage starting at line {current_stage_line} has no non-root USER instruction.",
                    indicator="missing USER",
                    line_start=current_stage_line,
                )
            )
        elif _is_root_user(current_stage_user):
            findings.append(
                _make_finding(
                    artifact_path=artifact_path,
                    artifact_kind="dockerfile",
                    rule_id="DOCKER-USER-ROOT-001",
                    severity="high",
                    cwe_id="CWE-250",
                    title="Container runs as root user",
                    detail=f"Final build stage sets USER {current_stage_user} at line {current_stage_user_line}.",
                    indicator=f"USER {current_stage_user}",
                    line_start=current_stage_user_line,
                )
            )

    return findings


def _dedupe_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, int]] = set()
    for item in findings:
        key = (item["artifact_path"], item["rule_id"], item["indicator"], item["line_start"])
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    return deduped


def audit_compiled_artifacts(repo_root: Path, *, max_artifacts: int = 100) -> dict[str, Any]:
    """Audit compiled artifacts and container layers under ``repo_root``.

    Returns summary statistics, scanned relative artifact paths, and deduplicated findings.
    """
    by_kind: dict[str, int] = {"jvm": 0, "python": 0, "wasm": 0, "dockerfile": 0}
    scanned: list[str] = []
    findings: list[dict[str, Any]] = []
    skipped_safety = 0

    root = Path(repo_root)
    if max_artifacts <= 0 or not root.exists() or not root.is_dir():
        return {
            "summary": {
                "artifacts_scanned": 0,
                "by_kind": by_kind,
                "findings_count": 0,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "skipped_safety": 0,
            },
            "artifacts_scanned": [],
            "findings": [],
        }

    resolved_root = root.resolve(strict=True)
    candidates: list[tuple[str, Path, str, int]] = []

    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        cur_dir = Path(dirpath)
        for fname in sorted(filenames):
            fpath = cur_dir / fname
            kind = _classify_artifact(fpath)
            if kind is None:
                continue
            try:
                st = os.lstat(fpath)
            except OSError:
                skipped_safety += 1
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                skipped_safety += 1
                continue
            try:
                resolved_file = fpath.resolve(strict=True)
                rel_path = resolved_file.relative_to(resolved_root).as_posix()
            except (OSError, ValueError):
                skipped_safety += 1
                continue
            candidates.append((rel_path, resolved_file, kind, st.st_size))

    candidates.sort(key=lambda item: item[0])

    for rel_path, fpath, kind, file_size in candidates:
        if len(scanned) >= max_artifacts:
            break
        suffix = fpath.suffix.lower()
        size_limit = MAX_ARCHIVE_BYTES if (suffix in _JVM_ARCHIVE_EXTS or suffix in {".whl", ".wasm"}) else MAX_ENTRY_BYTES
        if file_size > size_limit:
            skipped_safety += 1
            continue

        artifact_findings: list[dict[str, Any]] = []
        if kind == "jvm" and suffix in _JVM_ARCHIVE_EXTS:
            artifact_findings, extra_skipped = _scan_jvm_archive(fpath, rel_path)
            skipped_safety += extra_skipped
        elif kind == "jvm" and suffix == ".class":
            try:
                raw = _read_regular_bytes(fpath, size_limit)
            except OSError:
                skipped_safety += 1
                continue
            if raw is None:
                skipped_safety += 1
                continue
            artifact_findings = _scan_jvm_class_bytes(raw, artifact_path=rel_path, entry_label=rel_path)
        elif kind == "python" and suffix == ".whl":
            artifact_findings, extra_skipped = _scan_wheel_archive(fpath, rel_path)
            skipped_safety += extra_skipped
        elif kind == "python" and suffix == ".pyc":
            try:
                raw = _read_regular_bytes(fpath, size_limit)
            except OSError:
                skipped_safety += 1
                continue
            if raw is None:
                skipped_safety += 1
                continue
            artifact_findings = _scan_pyc_bytes(raw, artifact_path=rel_path, entry_label=rel_path)
        elif kind == "wasm":
            try:
                raw = _read_regular_bytes(fpath, size_limit)
            except OSError:
                skipped_safety += 1
                continue
            if raw is None:
                skipped_safety += 1
                continue
            artifact_findings = _scan_wasm_bytes(raw, artifact_path=rel_path)
        elif kind == "dockerfile":
            try:
                raw = _read_regular_bytes(fpath, size_limit)
            except OSError:
                skipped_safety += 1
                continue
            if raw is None:
                skipped_safety += 1
                continue
            artifact_findings = _scan_dockerfile(raw, artifact_path=rel_path)

        scanned.append(rel_path)
        by_kind[kind] += 1
        findings.extend(artifact_findings)

    deduped = _dedupe_findings(findings)
    counts = dict.fromkeys(_SEVERITIES, 0)
    for item in deduped:
        sev = item.get("severity", "low")
        if sev in counts:
            counts[sev] += 1

    return {
        "summary": {
            "artifacts_scanned": len(scanned),
            "by_kind": by_kind,
            "findings_count": len(deduped),
            "critical": counts["critical"],
            "high": counts["high"],
            "medium": counts["medium"],
            "low": counts["low"],
            "skipped_safety": skipped_safety,
        },
        "artifacts_scanned": scanned,
        "findings": deduped,
    }
