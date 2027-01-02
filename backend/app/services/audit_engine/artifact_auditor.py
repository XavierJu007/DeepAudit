"""Offline compiled artifact and container layer auditor.

Safely inspects JVM (``.jar``/``.war``/``.ear``/``.class``), Python (``.whl``/``.pyc``),
WebAssembly (``.wasm``), and container (``Dockerfile``/``Containerfile``) artifacts using
pure Python stdlib parsing with strict archive-safety guards.

Never executes untrusted artifacts and never calls ``marshal.loads``, ``pickle.loads``,
``exec``, ``eval``, or ``importlib`` on scanned files.

Implementation lives in ``artifact_auditor_pkg/``; this module is a thin
backward-compatible facade re-exporting the public API and internal helpers.
"""

from __future__ import annotations

import hashlib as hashlib
import os as os
import re as re
import shlex as shlex
import stat as stat
import struct as struct
import zipfile as zipfile
import zlib as zlib
from pathlib import Path as Path
from typing import Any as Any
from typing import BinaryIO as BinaryIO

from app.utils.redaction import redact_secrets as redact_secrets

from .artifact_auditor_pkg import _aa_attr as _aa_attr
from .artifact_auditor_pkg.common import _check_compression_ratio as _check_compression_ratio
from .artifact_auditor_pkg.common import _classify_artifact as _classify_artifact
from .artifact_auditor_pkg.common import _dedupe_findings as _dedupe_findings
from .artifact_auditor_pkg.common import _is_safe_zip_member as _is_safe_zip_member
from .artifact_auditor_pkg.common import _make_finding as _make_finding
from .artifact_auditor_pkg.common import _open_regular_nofollow as _open_regular_nofollow
from .artifact_auditor_pkg.common import _parse_version_core as _parse_version_core
from .artifact_auditor_pkg.common import _read_regular_bytes as _read_regular_bytes
from .artifact_auditor_pkg.common import _read_zip_entry as _read_zip_entry
from .artifact_auditor_pkg.constants import _CP_FIXED_SIZES as _CP_FIXED_SIZES
from .artifact_auditor_pkg.constants import _DOCKER_ADD_URL_RE as _DOCKER_ADD_URL_RE
from .artifact_auditor_pkg.constants import _DOCKER_PIPE_SH_RE as _DOCKER_PIPE_SH_RE
from .artifact_auditor_pkg.constants import _DOCKER_PRIVILEGED_RE as _DOCKER_PRIVILEGED_RE
from .artifact_auditor_pkg.constants import _DOCKER_SECRET_KEY_RE as _DOCKER_SECRET_KEY_RE
from .artifact_auditor_pkg.constants import _DOCKER_SENSITIVE_PORTS as _DOCKER_SENSITIVE_PORTS
from .artifact_auditor_pkg.constants import _DOCKER_VAR_REF_RE as _DOCKER_VAR_REF_RE
from .artifact_auditor_pkg.constants import _JVM_ARCHIVE_EXTS as _JVM_ARCHIVE_EXTS
from .artifact_auditor_pkg.constants import _JVM_MAGIC as _JVM_MAGIC
from .artifact_auditor_pkg.constants import _JVM_METHODREF_RULES as _JVM_METHODREF_RULES
from .artifact_auditor_pkg.constants import _JVM_UTF8_RULES as _JVM_UTF8_RULES
from .artifact_auditor_pkg.constants import _MIN_RATIO_CHECK_BYTES as _MIN_RATIO_CHECK_BYTES
from .artifact_auditor_pkg.constants import _PY_PTH_EXEC_RE as _PY_PTH_EXEC_RE
from .artifact_auditor_pkg.constants import _PY_SETUP_HOOK_RE as _PY_SETUP_HOOK_RE
from .artifact_auditor_pkg.constants import _PY_SUSPICIOUS_HOOK_RE as _PY_SUSPICIOUS_HOOK_RE
from .artifact_auditor_pkg.constants import _PYC_KNOWN_MAGICS as _PYC_KNOWN_MAGICS
from .artifact_auditor_pkg.constants import _PYC_TOKEN_RE as _PYC_TOKEN_RE
from .artifact_auditor_pkg.constants import _READ_CHUNK_BYTES as _READ_CHUNK_BYTES
from .artifact_auditor_pkg.constants import _SEVERITIES as _SEVERITIES
from .artifact_auditor_pkg.constants import _SKIP_DIRS as _SKIP_DIRS
from .artifact_auditor_pkg.constants import _VERSION_CORE_RE as _VERSION_CORE_RE
from .artifact_auditor_pkg.constants import _WASM_EXEC_IMPORTS as _WASM_EXEC_IMPORTS
from .artifact_auditor_pkg.constants import _WASM_MAGIC as _WASM_MAGIC
from .artifact_auditor_pkg.constants import _WASM_WASI_CAP_IMPORTS as _WASM_WASI_CAP_IMPORTS
from .artifact_auditor_pkg.constants import _WASM_WASI_FS_IMPORTS as _WASM_WASI_FS_IMPORTS
from .artifact_auditor_pkg.constants import _WASM_WASI_NET_IMPORTS as _WASM_WASI_NET_IMPORTS
from .artifact_auditor_pkg.constants import _WINDOWS_DRIVE_RE as _WINDOWS_DRIVE_RE
from .artifact_auditor_pkg.constants import MAX_ARCHIVE_BYTES as MAX_ARCHIVE_BYTES
from .artifact_auditor_pkg.constants import MAX_COMPRESSION_RATIO as MAX_COMPRESSION_RATIO
from .artifact_auditor_pkg.constants import MAX_ENTRIES as MAX_ENTRIES
from .artifact_auditor_pkg.constants import MAX_ENTRY_BYTES as MAX_ENTRY_BYTES
from .artifact_auditor_pkg.constants import MAX_TOTAL_UNCOMPRESSED as MAX_TOTAL_UNCOMPRESSED
from .artifact_auditor_pkg.dockerfile_scanner import (
    _extract_env_arg_pairs as _extract_env_arg_pairs,
)
from .artifact_auditor_pkg.dockerfile_scanner import _is_root_user as _is_root_user
from .artifact_auditor_pkg.dockerfile_scanner import (
    _join_dockerfile_instructions as _join_dockerfile_instructions,
)
from .artifact_auditor_pkg.dockerfile_scanner import _scan_dockerfile as _scan_dockerfile
from .artifact_auditor_pkg.dockerfile_scanner import (
    _strip_matching_quotes as _strip_matching_quotes,
)
from .artifact_auditor_pkg.jvm_scanner import (
    _check_jvm_coordinate_version as _check_jvm_coordinate_version,
)
from .artifact_auditor_pkg.jvm_scanner import _parse_jvm_classfile as _parse_jvm_classfile
from .artifact_auditor_pkg.jvm_scanner import _scan_jvm_archive as _scan_jvm_archive
from .artifact_auditor_pkg.jvm_scanner import _scan_jvm_class_bytes as _scan_jvm_class_bytes
from .artifact_auditor_pkg.jvm_scanner import _scan_jvm_manifest as _scan_jvm_manifest
from .artifact_auditor_pkg.jvm_scanner import _scan_jvm_pom_properties as _scan_jvm_pom_properties
from .artifact_auditor_pkg.python_scanner import _scan_pyc_bytes as _scan_pyc_bytes
from .artifact_auditor_pkg.python_scanner import _scan_wheel_archive as _scan_wheel_archive
from .artifact_auditor_pkg.runner import audit_compiled_artifacts as audit_compiled_artifacts
from .artifact_auditor_pkg.wasm_scanner import _parse_wasm_binary as _parse_wasm_binary
from .artifact_auditor_pkg.wasm_scanner import _read_leb128_u32 as _read_leb128_u32
from .artifact_auditor_pkg.wasm_scanner import _read_wasm_name as _read_wasm_name
from .artifact_auditor_pkg.wasm_scanner import _scan_wasm_bytes as _scan_wasm_bytes
from .artifact_auditor_pkg.wasm_scanner import _skip_wasm_limits as _skip_wasm_limits

__all__ = [
    "MAX_ARCHIVE_BYTES",
    "MAX_ENTRIES",
    "MAX_ENTRY_BYTES",
    "MAX_TOTAL_UNCOMPRESSED",
    "MAX_COMPRESSION_RATIO",
    "audit_compiled_artifacts",
    "redact_secrets",
    "_aa_attr",
    "_MIN_RATIO_CHECK_BYTES",
    "_READ_CHUNK_BYTES",
    "_SKIP_DIRS",
    "_WINDOWS_DRIVE_RE",
    "_JVM_ARCHIVE_EXTS",
    "_JVM_MAGIC",
    "_WASM_MAGIC",
    "_CP_FIXED_SIZES",
    "_JVM_UTF8_RULES",
    "_JVM_METHODREF_RULES",
    "_PYC_TOKEN_RE",
    "_PYC_KNOWN_MAGICS",
    "_PY_PTH_EXEC_RE",
    "_PY_SUSPICIOUS_HOOK_RE",
    "_PY_SETUP_HOOK_RE",
    "_WASM_EXEC_IMPORTS",
    "_WASM_WASI_FS_IMPORTS",
    "_WASM_WASI_NET_IMPORTS",
    "_WASM_WASI_CAP_IMPORTS",
    "_DOCKER_SENSITIVE_PORTS",
    "_DOCKER_ADD_URL_RE",
    "_DOCKER_PIPE_SH_RE",
    "_DOCKER_PRIVILEGED_RE",
    "_DOCKER_SECRET_KEY_RE",
    "_DOCKER_VAR_REF_RE",
    "_VERSION_CORE_RE",
    "_SEVERITIES",
    "_make_finding",
    "_classify_artifact",
    "_is_safe_zip_member",
    "_check_compression_ratio",
    "_read_zip_entry",
    "_open_regular_nofollow",
    "_read_regular_bytes",
    "_parse_version_core",
    "_check_jvm_coordinate_version",
    "_parse_jvm_classfile",
    "_scan_jvm_class_bytes",
    "_scan_jvm_manifest",
    "_scan_jvm_pom_properties",
    "_scan_jvm_archive",
    "_scan_pyc_bytes",
    "_scan_wheel_archive",
    "_read_leb128_u32",
    "_read_wasm_name",
    "_skip_wasm_limits",
    "_parse_wasm_binary",
    "_scan_wasm_bytes",
    "_join_dockerfile_instructions",
    "_strip_matching_quotes",
    "_extract_env_arg_pairs",
    "_is_root_user",
    "_scan_dockerfile",
    "_dedupe_findings",
]
