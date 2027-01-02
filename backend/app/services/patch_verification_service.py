"""Isolated patch verification service using strict unified diffs and hardened Docker runs."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import re
import shutil
import stat
import tempfile
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

import docker
import docker.errors
import requests.exceptions
from docker.types import Ulimit
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.patch_verification import PatchVerificationRun, ProjectTestProfile
from app.models.user import User
from app.services.audit_engine.sandbox.analysis_cache import compute_source_tree_hash
from app.services.audit_engine.sandbox.client import create_docker_client
from app.services.audit_log_service import record_audit_event
from app.utils.redaction import redact_secrets

logger = logging.getLogger(__name__)

OUTCOME_TESTS_PASSED = "TESTS_PASSED"
OUTCOME_REGRESSION_DETECTED = "REGRESSION_DETECTED"
OUTCOME_TIMED_OUT = "TIMED_OUT"
OUTCOME_SANDBOX_UNAVAILABLE = "SANDBOX_UNAVAILABLE"
OUTCOME_PATCH_NOT_APPLICABLE = "PATCH_NOT_APPLICABLE"
OUTCOME_NO_TEST_PROFILE = "NO_TEST_PROFILE"
OUTCOME_PATCH_APPLIED_NO_TESTS = "PATCH_APPLIED_NO_TESTS"
OUTCOME_VERIFIED_FIX = "VERIFIED_FIX"
OUTCOME_FIX_INCOMPLETE = "FIX_INCOMPLETE"
OUTCOME_POC_NOT_REPRODUCED = "POC_NOT_REPRODUCED"

POC_BEFORE_VULNERABLE = "BEFORE_VULNERABLE"
POC_AFTER_BLOCKED = "AFTER_BLOCKED"

VALID_OUTCOMES = frozenset(
    {
        OUTCOME_TESTS_PASSED,
        OUTCOME_REGRESSION_DETECTED,
        OUTCOME_TIMED_OUT,
        OUTCOME_SANDBOX_UNAVAILABLE,
        OUTCOME_PATCH_NOT_APPLICABLE,
        OUTCOME_NO_TEST_PROFILE,
        OUTCOME_PATCH_APPLIED_NO_TESTS,
        OUTCOME_VERIFIED_FIX,
        OUTCOME_FIX_INCOMPLETE,
        OUTCOME_POC_NOT_REPRODUCED,
    }
)

_POC_RUNTIMES: dict[str, tuple[str, str, list[str]]] = {
    "python": ("python:3.12-slim-bookworm", "poc.py", ["python3", "/shadowlens_poc/poc.py"]),
    "python3": ("python:3.12-slim-bookworm", "poc.py", ["python3", "/shadowlens_poc/poc.py"]),
    "node": ("node:20-slim", "poc.js", ["node", "/shadowlens_poc/poc.js"]),
    "javascript": ("node:20-slim", "poc.js", ["node", "/shadowlens_poc/poc.js"]),
    "js": ("node:20-slim", "poc.js", ["node", "/shadowlens_poc/poc.js"]),
    "sh": ("python:3.12-slim-bookworm", "poc.sh", ["sh", "/shadowlens_poc/poc.sh"]),
    "go": ("golang:1.22-alpine", "poc.go", ["go", "run", "/shadowlens_poc/poc.go"]),
}

_VULN_CONFIRMED_MARKER = "SHADOWLENS_VULN_CONFIRMED"
_BLOCKED_MARKER = "SHADOWLENS_BLOCKED"


@dataclass
class DualProofResult:
    """Result payload from a four-phase PoC + patch dual-proof verification run."""

    outcome: str
    verification_mode: str = "dual_proof"
    poc_before_outcome: str | None = None
    poc_after_outcome: str | None = None
    poc_before_excerpt: str | None = None
    poc_after_excerpt: str | None = None
    exit_code: int | None = None
    duration_ms: int = 0
    summary: str = ""
    stdout_excerpt: str = ""
    stderr_excerpt: str = ""
    source_tree_hash: str | None = None
    patch_sha256: str | None = None


MAX_ARGV_LEN = 32
MAX_ARG_CHARS = 256
MAX_PATCH_BYTES = 2 * 1024 * 1024
MAX_LOG_BYTES = 16 * 1024
MAX_RAW_LOG_READ_BYTES = 1024 * 1024
TRUNCATION_SUFFIX = "\n...[truncated]"

DEFAULT_TIMEOUT_SECONDS = 120
MIN_TIMEOUT_SECONDS = 5
MAX_TIMEOUT_SECONDS = 600
_PATCH_VERIFY_MAX_NOFILE = 1024
_PATCH_VERIFY_MAX_FSIZE_BYTES = 134_217_728  # 128 MiB


def _verification_ulimits() -> list[Ulimit]:
    return [
        Ulimit(name="core", soft=0, hard=0),
        Ulimit(name="nofile", soft=_PATCH_VERIFY_MAX_NOFILE, hard=_PATCH_VERIFY_MAX_NOFILE),
        Ulimit(
            name="fsize",
            soft=_PATCH_VERIFY_MAX_FSIZE_BYTES,
            hard=_PATCH_VERIFY_MAX_FSIZE_BYTES,
        ),
    ]


BUILTIN_TEST_PRESETS: dict[str, dict[str, Any]] = {
    "python-pytest": {
        "docker_image": "python:3.12-slim-bookworm",
        "command_argv": ["pytest", "-q"],
        "description": "Python pytest suite",
    },
    "node-vitest": {
        "docker_image": "node:20-slim",
        "command_argv": ["npx", "vitest", "run"],
        "description": "Node.js Vitest suite",
    },
    "go-test": {
        "docker_image": "golang:1.22-alpine",
        "command_argv": ["go", "test", "./..."],
        "description": "Go test suite",
    },
    "java-maven": {
        "docker_image": "maven:3.9-eclipse-temurin-21",
        "command_argv": ["mvn", "-q", "test"],
        "description": "Java Maven test suite",
    },
}

_FORBIDDEN_SHELL_BASENAMES = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ash",
        "ksh",
        "csh",
        "tcsh",
        "fish",
        "cmd",
        "cmd.exe",
        "powershell",
        "pwsh",
        "env",
        "busybox",
        "xargs",
        "find",
        "awk",
        "gawk",
        "mawk",
        "nawk",
        "perl",
        "ruby",
    }
)

_FORBIDDEN_EVAL_FLAGS = frozenset({"-c", "/c", "-command", "-e", "--eval", "--print"})
_FORBIDDEN_EVAL_PREFIXES = ("-c=", "/c=", "/c:", "-command=", "-e=", "--eval=", "--print=")
_FORBIDDEN_SHELL_TOKENS = (";", "&&", "||", "|", "`", "$(", ">", "<")

_PY_EXEC_RE = re.compile(r"^(?:python(?:\d+(?:\.\d+)*)?|pypy\d*)$")
_NODE_EXEC_RE = re.compile(r"^(?:node|nodejs|deno|bun)$")
_PY_SHORT_EVAL_RE = re.compile(r"^-[a-z]*c")
_NODE_SHORT_EVAL_RE = re.compile(r"^-[a-z]*[ep]")

_BUILTIN_ALLOWED_DOCKER_IMAGES: frozenset[str] = frozenset(
    {
        *(cfg["docker_image"] for cfg in BUILTIN_TEST_PRESETS.values()),
        *(rt[0] for rt in _POC_RUNTIMES.values()),
        "python:3.12-slim",
    }
)
_ALLOWED_SANDBOX_IMAGE_RES = (
    re.compile(r"^deepaudit/sandbox(?:-[a-z0-9-]+)?(?::[A-Za-z0-9][A-Za-z0-9._-]{0,127})?$"),
    re.compile(
        r"^ghcr\.io/lintsinghua/deepaudit-sandbox(?::[A-Za-z0-9][A-Za-z0-9._-]{0,127})?$"
    ),
    re.compile(r"^shadowlens/sandbox-builder(?::[A-Za-z0-9][A-Za-z0-9._-]{0,127})?$"),
)

_DOCKER_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$")
_DRIVE_LETTER_RE = re.compile(r"^[A-Za-z]:")
_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?$")

_FORBIDDEN_PATCH_HEADERS = (
    "GIT binary patch",
    "Binary files ",
    "rename from ",
    "rename to ",
    "copy from ",
    "copy to ",
    "similarity index ",
)

_BENIGN_DIFF_METADATA = (
    "index ",
    "old mode ",
    "new mode ",
    "new file mode ",
    "deleted file mode ",
)


def list_builtin_presets() -> list[dict[str, Any]]:
    """Return detached copies of built-in test runner presets."""
    return [
        {
            "preset": name,
            "docker_image": cfg["docker_image"],
            "command_argv": list(cfg["command_argv"]),
            "description": cfg["description"],
        }
        for name, cfg in BUILTIN_TEST_PRESETS.items()
    ]


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _is_allowed_docker_image(image: str) -> bool:
    if image in _BUILTIN_ALLOWED_DOCKER_IMAGES:
        return True
    if any(pattern.fullmatch(image) for pattern in _ALLOWED_SANDBOX_IMAGE_RES):
        return True
    configured_sandbox = (getattr(settings, "SANDBOX_IMAGE", "") or "").strip()
    if configured_sandbox and image == configured_sandbox:
        return True
    extra_raw = os.getenv("SHADOWLENS_PATCH_VERIFY_ALLOWED_IMAGES", "")
    if extra_raw:
        allowed_extra = {
            item.strip()
            for item in extra_raw.split(",")
            if item.strip() and _DOCKER_IMAGE_RE.fullmatch(item.strip())
        }
        if image in allowed_extra:
            return True
    return False


def validate_docker_image(image: str) -> str:
    """Validate a Docker image reference against syntax rules and the strict image allowlist."""
    if not isinstance(image, str):
        raise ValueError("Docker image must be a string")
    cleaned = image.strip()
    if not cleaned or _has_control_chars(cleaned) or any(ch.isspace() for ch in cleaned):
        raise ValueError("Docker image contains invalid characters")
    if not _DOCKER_IMAGE_RE.fullmatch(cleaned):
        raise ValueError("Docker image format is invalid")
    if not _is_allowed_docker_image(cleaned):
        raise ValueError("Docker image is not in the allowed patch verification allowlist")
    return cleaned


def validate_command_argv(argv: Any) -> list[str]:
    """Validate an allowlisted command argv array, rejecting shell wrappers and injection tokens."""
    if not isinstance(argv, list) or not argv:
        raise ValueError("command_argv must be a non-empty list of strings")
    if len(argv) > MAX_ARGV_LEN:
        raise ValueError(f"command_argv exceeds maximum length of {MAX_ARGV_LEN}")

    validated: list[str] = []
    exec_basename = ""
    for index, token in enumerate(argv):
        if not isinstance(token, str) or not token:
            raise ValueError("command_argv entries must be non-empty strings")
        if len(token) > MAX_ARG_CHARS:
            raise ValueError(f"command_argv entry exceeds {MAX_ARG_CHARS} characters")
        if _has_control_chars(token):
            raise ValueError("command_argv entries must not contain control characters")

        if index == 0:
            if any(ch.isspace() for ch in token) or token.startswith("-"):
                raise ValueError(
                    "command_argv executable must not start with '-' or contain spaces"
                )
            basename = token.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()
            normalized_base = basename[:-4] if basename.endswith(".exe") else basename
            if (
                not basename
                or basename in _FORBIDDEN_SHELL_BASENAMES
                or normalized_base in _FORBIDDEN_SHELL_BASENAMES
            ):
                raise ValueError("Shell wrapper executables are forbidden in command_argv")
            exec_basename = normalized_base

        lowered = token.lower()
        if lowered in _FORBIDDEN_EVAL_FLAGS or lowered.startswith(_FORBIDDEN_EVAL_PREFIXES):
            raise ValueError("Inline evaluation flags are forbidden in command_argv")

        if index > 0:
            if _PY_EXEC_RE.fullmatch(exec_basename) and _PY_SHORT_EVAL_RE.match(lowered):
                raise ValueError("Inline evaluation flags are forbidden in command_argv")
            if _NODE_EXEC_RE.fullmatch(exec_basename) and (
                _NODE_SHORT_EVAL_RE.match(lowered)
                or (exec_basename == "deno" and lowered == "eval")
            ):
                raise ValueError("Inline evaluation flags are forbidden in command_argv")

        if any(bad in token for bad in _FORBIDDEN_SHELL_TOKENS):
            raise ValueError("Shell chaining or subshell tokens are forbidden in command_argv")

        validated.append(token)
    return validated


def validate_working_subdir(subdir: str | None) -> str:
    """Validate a safe relative POSIX working directory path."""
    if subdir is None or not str(subdir).strip():
        return "."
    if not isinstance(subdir, str):
        raise ValueError("working_subdir must be a string")
    value = subdir.strip()
    if _has_control_chars(value) or "\\" in value:
        raise ValueError("working_subdir contains forbidden characters")
    if value.startswith("/") or _DRIVE_LETTER_RE.match(value):
        raise ValueError("working_subdir must be a relative POSIX path")
    posix = PurePosixPath(value)
    if posix.is_absolute() or ".." in posix.parts:
        raise ValueError("working_subdir must not escape workspace root")
    normalized = posix.as_posix()
    return "." if normalized in {"", "."} else normalized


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
        assert self.new_path is not None or self.old_path is not None
        return self.new_path if self.new_path is not None else self.old_path  # type: ignore[return-value]


def _validate_patch_rel_path(raw: str, *, strip_prefix: str | None) -> str | None:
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
    if posix.is_absolute() or ".." in posix.parts or ".git" in posix.parts or not posix.parts:
        raise ValueError("Patch path escapes workspace root or targets forbidden path")
    return posix.as_posix()


def _parse_unified_diff(patch_text: str) -> list[_FilePatch]:
    if not isinstance(patch_text, str) or not patch_text.strip():
        raise ValueError("Patch is empty")
    if len(patch_text.encode("utf-8")) > MAX_PATCH_BYTES:
        raise ValueError("Patch exceeds maximum allowed size")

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
            _validate_patch_rel_path(parts[2], strip_prefix="a/")
            _validate_patch_rel_path(parts[3], strip_prefix="b/")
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
        old_path = _validate_patch_rel_path(line[4:], strip_prefix="a/")
        idx += 1
        if idx >= total or not raw_lines[idx].startswith("+++ "):
            raise ValueError("Malformed unified diff header: missing +++ line")
        new_path = _validate_patch_rel_path(raw_lines[idx][4:], strip_prefix="b/")
        idx += 1

        if old_path is None and new_path is None:
            raise ValueError("Patch entry cannot have /dev/null as both source and target")
        if old_path is not None and new_path is not None and old_path != new_path:
            raise ValueError("File renames are not supported in patches")

        target = new_path if new_path is not None else old_path
        assert target is not None
        if target in seen_targets:
            raise ValueError("Duplicate target file entry in patch")
        seen_targets.add(target)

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


def apply_unified_patch_strict(workspace_dir: Path, patch_text: str) -> tuple[bool, str]:
    """Strictly parse and apply a unified diff inside workspace_dir without shell/git calls.

    All file patches and hunks are validated and applied in memory before writing to disk,
    so failures never partially modify workspace_dir.
    """
    try:
        root_resolved = Path(workspace_dir).resolve(strict=True)
    except OSError:
        return False, "Workspace directory does not exist"

    try:
        file_patches = _parse_unified_diff(patch_text)
        planned_writes: list[tuple[Path, str | None]] = []

        for fpatch in file_patches:
            target = _safe_resolve_under_root(root_resolved, fpatch.target_path)

            if fpatch.old_path is None:
                # Creating a new file
                if target.exists():
                    raise ValueError("Target file already exists for new-file patch")
                new_lines, new_trailing_nl = _apply_hunks_to_lines([], False, fpatch.hunks)
                content = "\n".join(new_lines) + ("\n" if (new_lines and new_trailing_nl) else "")
                planned_writes.append((target, content))
                continue

            if not target.exists() or not target.is_file():
                raise ValueError("Target file does not exist")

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

            updated_lines, updated_trailing_nl = _apply_hunks_to_lines(
                orig_lines, orig_trailing_nl, fpatch.hunks
            )

            if fpatch.new_path is None:
                if updated_lines:
                    raise ValueError("Delete-file patch did not remove full file content")
                planned_writes.append((target, None))
            else:
                content = line_sep.join(updated_lines) + (
                    line_sep if (updated_lines and updated_trailing_nl) else ""
                )
                planned_writes.append((target, content))
    except (UnicodeDecodeError, ValueError) as exc:
        return False, redact_secrets(str(exc))[:240]

    for target, content in planned_writes:
        if content is None:
            target.unlink()
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
    return True, f"Applied patch to {len(planned_writes)} file(s)"


def _chmod_workspace_copy(workspace_copy: Path) -> None:
    """Make an isolated temp workspace copy readable/writable by container uid 65534."""
    for dirpath, dirnames, filenames in os.walk(workspace_copy, followlinks=False):
        current = Path(dirpath)
        if not current.is_symlink():
            os.chmod(current, 0o777)
        for dirname in list(dirnames):
            child = current / dirname
            if child.is_symlink():
                dirnames.remove(dirname)
        for filename in filenames:
            fpath = current / filename
            if fpath.is_symlink():
                continue
            try:
                mode = stat.S_IMODE(fpath.stat().st_mode)
                exec_bits = 0o111 if (mode & 0o100) else 0
                os.chmod(fpath, 0o666 | exec_bits)
            except OSError:
                continue


def _truncate_and_redact_log(raw: bytes | str | None) -> str:
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        text = raw[:MAX_RAW_LOG_READ_BYTES].decode("utf-8", errors="replace")
    else:
        text = raw[:MAX_RAW_LOG_READ_BYTES]
    cleaned = redact_secrets(text)
    encoded = cleaned.encode("utf-8")
    if len(encoded) <= MAX_LOG_BYTES:
        return cleaned
    budget = MAX_LOG_BYTES - len(TRUNCATION_SUFFIX.encode("utf-8"))
    clipped = encoded[:budget].decode("utf-8", errors="ignore")
    return f"{clipped}{TRUNCATION_SUFFIX}"


def _is_wait_timeout_error(exc: Exception) -> bool:
    if isinstance(exc, (TimeoutError, requests.exceptions.Timeout)):
        return True
    if isinstance(exc, requests.exceptions.ConnectionError):
        msg = str(exc).lower()
        return "timed out" in msg or "timeout" in msg
    return False


def _execute_in_temp_workspace(
    *,
    project_id: str,
    source_root: Path,
    patch_text: str,
    docker_image: str | None,
    command_argv: list[str] | None,
    working_subdir: str,
    timeout_seconds: int,
    network_disabled: bool,
    has_profile_or_preset: bool,
    docker_client_factory: Callable[[], Any],
) -> tuple[str, int | None, int, str, str, str]:
    """Copy source to an isolated tempdir, apply patch, and execute allowlisted command in Docker."""
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="shadowlens-pv-") as tmp_root:
        workspace_copy = Path(tmp_root) / "workspace"
        _copy_workspace(source_root, workspace_copy)

        applied, patch_msg = apply_unified_patch_strict(workspace_copy, patch_text)
        duration_ms = int((time.monotonic() - started) * 1000)
        if not applied:
            return (
                OUTCOME_PATCH_NOT_APPLICABLE,
                None,
                duration_ms,
                f"Patch could not be applied: {patch_msg}",
                "",
                "",
            )

        if not has_profile_or_preset:
            return (
                OUTCOME_NO_TEST_PROFILE,
                None,
                duration_ms,
                "Patch applied cleanly, but no enabled test profile or preset is configured",
                "",
                "",
            )

        if not command_argv:
            return (
                OUTCOME_PATCH_APPLIED_NO_TESTS,
                None,
                duration_ms,
                "Patch applied cleanly, but profile defines no test command",
                "",
                "",
            )

        assert docker_image is not None
        docker_image = validate_docker_image(docker_image)
        copy_root = workspace_copy.resolve(strict=True)
        if working_subdir == ".":
            container_workdir = "/workspace"
        else:
            try:
                host_workdir = _safe_resolve_under_root(copy_root, working_subdir)
            except ValueError as exc:
                duration_ms = int((time.monotonic() - started) * 1000)
                return (
                    OUTCOME_REGRESSION_DETECTED,
                    None,
                    duration_ms,
                    f"Invalid working directory: {redact_secrets(str(exc))}",
                    "",
                    "",
                )
            if not host_workdir.is_dir():
                duration_ms = int((time.monotonic() - started) * 1000)
                return (
                    OUTCOME_REGRESSION_DETECTED,
                    None,
                    duration_ms,
                    "Configured working_subdir does not exist in workspace",
                    "",
                    "",
                )
            container_workdir = f"/workspace/{working_subdir}"

        _chmod_workspace_copy(workspace_copy)

        client: Any = None
        container: Any = None
        container_name = f"shadowlens-patch-verify-{uuid.uuid4().hex[:16]}"
        del network_disabled  # Networking is unconditionally disabled for verification containers.
        run_kwargs: dict[str, Any] = {
            "image": docker_image,
            "entrypoint": [],
            "command": command_argv,
            "name": container_name,
            "detach": True,
            "init": True,
            "read_only": True,
            "ipc_mode": "private",
            "privileged": False,
            "devices": [],
            "network_mode": "none",
            "user": "65534:65534",
            "mem_limit": "1g",
            "memswap_limit": "1g",
            "nano_cpus": 2_000_000_000,
            "pids_limit": 256,
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "ulimits": _verification_ulimits(),
            "working_dir": container_workdir,
            "volumes": {str(copy_root): {"bind": "/workspace", "mode": "rw"}},
            "tmpfs": {"/tmp": "size=128m,rw,nosuid,nodev,mode=1777"},
            "environment": {
                "HOME": "/tmp",
                "PYTHONDONTWRITEBYTECODE": "1",
                "XDG_CACHE_HOME": "/tmp",
            },
            "labels": {
                "shadowlens.managed": "true",
                "shadowlens.purpose": "patch-verify",
                "shadowlens.project_id": project_id,
            },
        }

        try:
            try:
                client = docker_client_factory()
                container = _start_local_verification_container(client, run_kwargs)
            except (
                docker.errors.ImageNotFound,
                docker.errors.DockerException,
                requests.exceptions.RequestException,
                OSError,
            ) as exc:
                duration_ms = int((time.monotonic() - started) * 1000)
                return (
                    OUTCOME_SANDBOX_UNAVAILABLE,
                    None,
                    duration_ms,
                    f"Docker sandbox unavailable: {redact_secrets(str(exc))[:200]}",
                    "",
                    "",
                )

            try:
                wait_result = container.wait(timeout=timeout_seconds)
            except Exception as exc:
                stdout_excerpt = _truncate_and_redact_log(
                    _safe_container_logs(container, stdout=True)
                )
                stderr_excerpt = _truncate_and_redact_log(
                    _safe_container_logs(container, stdout=False)
                )
                duration_ms = int((time.monotonic() - started) * 1000)
                if _is_wait_timeout_error(exc):
                    return (
                        OUTCOME_TIMED_OUT,
                        None,
                        duration_ms,
                        f"Verification timed out after {timeout_seconds}s",
                        stdout_excerpt,
                        stderr_excerpt,
                    )
                return (
                    OUTCOME_SANDBOX_UNAVAILABLE,
                    None,
                    duration_ms,
                    f"Docker sandbox error while waiting: {redact_secrets(str(exc))[:200]}",
                    stdout_excerpt,
                    stderr_excerpt,
                )

            exit_code = (
                int(wait_result.get("StatusCode", -1)) if isinstance(wait_result, dict) else -1
            )
            stdout_excerpt = _truncate_and_redact_log(_safe_container_logs(container, stdout=True))
            stderr_excerpt = _truncate_and_redact_log(_safe_container_logs(container, stdout=False))
            duration_ms = int((time.monotonic() - started) * 1000)

            if exit_code == 0:
                return (
                    OUTCOME_TESTS_PASSED,
                    exit_code,
                    duration_ms,
                    "Patch applied and test suite exited 0",
                    stdout_excerpt,
                    stderr_excerpt,
                )
            return (
                OUTCOME_REGRESSION_DETECTED,
                exit_code,
                duration_ms,
                f"Test suite exited with status {exit_code}",
                stdout_excerpt,
                stderr_excerpt,
            )
        finally:
            if container is not None:
                _remove_verification_container(container, container_name, "patch verification")
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass


def _start_local_verification_container(client: Any, run_kwargs: dict[str, Any]) -> Any:
    """Verify the allowlisted image exists locally and start the container without auto-pull."""
    image = run_kwargs["image"]
    images_api = getattr(client, "images", None)
    if images_api is not None and callable(getattr(images_api, "get", None)):
        images_api.get(image)
    if isinstance(client, docker.DockerClient):
        container = client.containers.create(**run_kwargs)
        try:
            container.start()
        except Exception:
            _remove_verification_container(
                container, str(run_kwargs.get("name") or ""), "patch verification"
            )
            raise
        return container
    return client.containers.run(**run_kwargs)


def _remove_verification_container(container: Any, container_name: str, kind: str) -> None:
    try:
        try:
            container.remove(force=True, v=True)
        except TypeError:
            container.remove(force=True)
    except Exception as exc:
        logger.warning(
            "Failed to remove %s container %s: %s",
            kind,
            container_name,
            redact_secrets(str(exc)),
        )


def _safe_container_logs(container: Any, *, stdout: bool) -> bytes:
    try:
        data = container.logs(stdout=stdout, stderr=not stdout, tail=2000)
        return data if isinstance(data, bytes) else str(data).encode("utf-8", errors="replace")
    except Exception:
        return b""


def _resolve_execution_spec(
    profile: ProjectTestProfile | None,
    preset: str | None,
) -> tuple[bool, str | None, str | None, list[str] | None, str, int, bool]:
    """Resolve (has_profile_or_preset, profile_name, image, argv, subdir, timeout, network_disabled)."""
    if profile is not None and profile.enabled:
        raw_argv = list(profile.command_argv) if profile.command_argv is not None else None
        subdir = validate_working_subdir(profile.working_subdir)
        timeout = max(
            MIN_TIMEOUT_SECONDS,
            min(MAX_TIMEOUT_SECONDS, int(profile.timeout_seconds or DEFAULT_TIMEOUT_SECONDS)),
        )
        # Always enforce network_disabled=True regardless of persisted profile flags.
        network_disabled = True
        if not raw_argv:
            return True, profile.name, None, None, subdir, timeout, network_disabled
        image = validate_docker_image(profile.docker_image)
        argv = validate_command_argv(raw_argv)
        return True, profile.name, image, argv, subdir, timeout, network_disabled

    if preset is not None:
        preset_cfg = BUILTIN_TEST_PRESETS.get(preset)
        if preset_cfg is None:
            raise ValueError("Unknown test preset")
        raw_argv = (
            list(preset_cfg["command_argv"]) if preset_cfg.get("command_argv") is not None else None
        )
        if not raw_argv:
            return True, preset, None, None, ".", DEFAULT_TIMEOUT_SECONDS, True
        image = validate_docker_image(preset_cfg["docker_image"])
        argv = validate_command_argv(raw_argv)
        return True, preset, image, argv, ".", DEFAULT_TIMEOUT_SECONDS, True

    return False, None, None, None, ".", DEFAULT_TIMEOUT_SECONDS, True


async def run_patch_verification(
    db: AsyncSession,
    *,
    project_id: str,
    workspace_dir: Path,
    patch_text: str,
    actor: User | None = None,
    profile: ProjectTestProfile | None = None,
    preset: str | None = None,
    finding_kind: str | None = None,
    finding_id: str | None = None,
    task_id: str | None = None,
    docker_client_factory: Callable[[], Any] = create_docker_client,
    ip_address: str | None = None,
) -> PatchVerificationRun:
    """Verify a unified patch in an isolated copy and hardened Docker container, persisting the run."""
    (
        has_profile_or_preset,
        profile_name,
        docker_image,
        command_argv,
        working_subdir,
        timeout_seconds,
        network_disabled,
    ) = _resolve_execution_spec(profile, preset)

    source_root = Path(workspace_dir)
    source_tree_hash = await asyncio.to_thread(compute_source_tree_hash, source_root)
    patch_sha256 = hashlib.sha256(patch_text.encode("utf-8")).hexdigest()

    (
        outcome,
        exit_code,
        duration_ms,
        summary,
        stdout_excerpt,
        stderr_excerpt,
    ) = await asyncio.to_thread(
        _execute_in_temp_workspace,
        project_id=project_id,
        source_root=source_root,
        patch_text=patch_text,
        docker_image=docker_image,
        command_argv=command_argv,
        working_subdir=working_subdir,
        timeout_seconds=timeout_seconds,
        network_disabled=network_disabled,
        has_profile_or_preset=has_profile_or_preset,
        docker_client_factory=docker_client_factory,
    )

    run = PatchVerificationRun(
        id=str(uuid.uuid4()),
        project_id=project_id,
        finding_kind=finding_kind,
        finding_id=finding_id,
        task_id=task_id,
        profile_id=profile.id if (profile is not None and profile.enabled) else None,
        profile_name=profile_name,
        actor_id=actor.id if actor is not None else None,
        source_tree_hash=source_tree_hash,
        patch_sha256=patch_sha256,
        outcome=outcome,
        exit_code=exit_code,
        duration_ms=duration_ms,
        summary=redact_secrets(summary)[:512],
        stdout_excerpt=stdout_excerpt,
        stderr_excerpt=stderr_excerpt,
    )
    db.add(run)
    await db.flush()

    audit_status = (
        "success"
        if outcome
        in {OUTCOME_TESTS_PASSED, OUTCOME_NO_TEST_PROFILE, OUTCOME_PATCH_APPLIED_NO_TESTS}
        else "failure"
    )
    await record_audit_event(
        db,
        action="patch.verify",
        resource_type="project",
        resource_id=project_id,
        actor=actor,
        status=audit_status,
        ip_address=ip_address,
        summary=f"Patch verification finished with outcome {outcome}",
        details={
            "run_id": run.id,
            "profile_id": run.profile_id,
            "profile_name": profile_name,
            "finding_kind": finding_kind,
            "finding_id": finding_id,
            "task_id": task_id,
            "source_tree_hash": source_tree_hash,
            "patch_sha256": patch_sha256,
            "outcome": outcome,
            "exit_code": exit_code,
            "duration_ms": duration_ms,
        },
        commit=False,
    )
    await db.commit()
    await db.refresh(run)
    return run


def _combine_excerpts(stdout: str, stderr: str) -> str:
    parts = [part for part in (stdout, stderr) if part]
    if not parts:
        return ""
    return _truncate_and_redact_log("\n".join(parts))


def _sanitize_header_id(finding_id: str) -> str:
    cleaned = str(finding_id or "").strip()
    if not cleaned or _has_control_chars(cleaned):
        raise ValueError("Invalid finding identifier in patch bundle")
    return cleaned


_CANON_DIFF_FENCE_RE = re.compile(
    r"^\s*```(?:diff|patch)?\s*\r?\n(.*?)\r?\n```\s*$",
    re.IGNORECASE | re.DOTALL,
)
_CANON_BARE_HUNK_RE = re.compile(r"^@@(?:\s+@@(?P<suffix>\s.*)?)?\s*$")


def canonicalize_unified_diff_hunks(patch_text: str) -> str:
    """Recompute hunk line counts and normalize blank hunk lines while keeping strict safety checks.

    Fails closed with ``ValueError`` on oversized input, forbidden headers (binary, rename,
    copy, symlink mode), path traversal, non-relative or ``.git`` paths, duplicate targets,
    or malformed headers/bodies, and validates the canonical result via ``_parse_unified_diff``.
    """
    if not isinstance(patch_text, str) or not patch_text.strip():
        raise ValueError("Patch is empty")
    text = patch_text
    fence_match = _CANON_DIFF_FENCE_RE.match(text)
    if fence_match:
        text = fence_match.group(1)
    if not text.strip():
        raise ValueError("Patch is empty")
    if len(text.encode("utf-8")) > MAX_PATCH_BYTES:
        raise ValueError("Patch exceeds maximum allowed size")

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
            _validate_patch_rel_path(parts[2], strip_prefix="a/")
            _validate_patch_rel_path(parts[3], strip_prefix="b/")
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
        old_path = _validate_patch_rel_path(line[4:], strip_prefix="a/")
        idx += 1
        if idx >= total or not raw_lines[idx].startswith("+++ "):
            raise ValueError("Malformed unified diff header: missing +++ line")
        new_header = raw_lines[idx]
        new_path = _validate_patch_rel_path(raw_lines[idx][4:], strip_prefix="b/")
        idx += 1

        if old_path is None and new_path is None:
            raise ValueError("Patch entry cannot have /dev/null as both source and target")
        if old_path is not None and new_path is not None and old_path != new_path:
            raise ValueError("File renames are not supported in patches")
        target = new_path if new_path is not None else old_path
        assert target is not None
        if target in seen_targets:
            raise ValueError("Duplicate target file entry in patch")
        seen_targets.add(target)

        out_lines.append(old_header)
        out_lines.append(new_header)

        hunk_count = 0
        cumulative_delta = 0
        while idx < total and (
            raw_lines[idx].startswith("@@ ") or raw_lines[idx].strip() == "@@"
        ):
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
    _parse_unified_diff(canonical)
    return canonical


def build_unified_patch_bundle(patches: Sequence[tuple[str, str]]) -> str:
    """Validate every patch for path confinement and emit a git-apply-compatible .patch bundle."""
    sections: list[str] = []
    for finding_id, patch_text in patches:
        safe_id = _sanitize_header_id(finding_id)
        _parse_unified_diff(patch_text)
        body = patch_text.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")
        sections.append(f"# ShadowLens Finding: {safe_id}\n{body}\n")
    return "\n".join(sections)


def _resolve_dual_proof_test_spec(
    test_profile: dict[str, Any] | None,
    default_timeout: int,
) -> tuple[str | None, list[str] | None, str, int]:
    """Validate optional unit-test profile for phase 4; network is always disabled."""
    if not test_profile:
        return None, None, ".", default_timeout
    preset_key = test_profile.get("preset")
    preset_cfg = BUILTIN_TEST_PRESETS.get(preset_key) if preset_key else None
    if preset_key and preset_cfg is None:
        raise ValueError("Unknown test preset")

    raw_argv = test_profile.get("command_argv")
    if raw_argv is None and preset_cfg is not None:
        raw_argv = list(preset_cfg["command_argv"])
    subdir = validate_working_subdir(test_profile.get("working_subdir"))
    raw_timeout = test_profile.get("timeout_seconds")
    timeout = max(
        MIN_TIMEOUT_SECONDS,
        min(MAX_TIMEOUT_SECONDS, int(raw_timeout if raw_timeout is not None else default_timeout)),
    )
    if not raw_argv:
        return None, None, subdir, timeout

    raw_image = test_profile.get("docker_image")
    if (raw_image is None or not str(raw_image).strip()) and preset_cfg is not None:
        raw_image = preset_cfg["docker_image"]
    image = validate_docker_image(str(raw_image or ""))
    argv = validate_command_argv(list(raw_argv))
    return image, argv, subdir, timeout


def _validate_extra_ro_volumes(
    extra_ro_volumes: Mapping[str, str] | None,
    existing_volumes: Mapping[str, dict[str, str]],
) -> dict[str, dict[str, str]]:
    """Validate optional read-only extra volume mounts without colliding with sandbox mounts."""
    if not extra_ro_volumes:
        return {}
    reserved_targets = ("/workspace", "/tmp", "/shadowlens_poc")
    seen_targets = {spec["bind"] for spec in existing_volumes.values()}
    validated: dict[str, dict[str, str]] = {}
    for source_spec, bind_target in extra_ro_volumes.items():
        if (
            not isinstance(source_spec, str)
            or not source_spec
            or _has_control_chars(source_spec)
            or ":" in source_spec
        ):
            raise ValueError("Invalid read-only volume source")
        if source_spec in existing_volumes or source_spec in validated:
            raise ValueError(f"Duplicate volume source: {source_spec}")
        if (
            not isinstance(bind_target, str)
            or not bind_target
            or _has_control_chars(bind_target)
            or ":" in bind_target
            or not bind_target.startswith("/")
        ):
            raise ValueError("Read-only volume bind target must be a safe absolute path")
        posix = PurePosixPath(bind_target)
        if not posix.is_absolute() or ".." in posix.parts:
            raise ValueError("Read-only volume bind target must not traverse directories")
        norm_target = posix.as_posix()
        if norm_target == "/":
            raise ValueError("Read-only volume bind target must not be '/'")
        if any(
            norm_target == reserved or norm_target.startswith(f"{reserved}/")
            for reserved in reserved_targets
        ):
            raise ValueError(f"Read-only volume bind target collides with reserved path: {norm_target}")
        if norm_target in seen_targets:
            raise ValueError(f"Duplicate volume bind target: {norm_target}")
        seen_targets.add(norm_target)
        validated[source_spec] = {"bind": norm_target, "mode": "ro"}
    return validated


def _run_isolated_container(
    *,
    image: str,
    command_argv: list[str],
    workspace_copy: Path,
    working_subdir: str,
    timeout_seconds: int,
    docker_client_factory: Callable[[], Any],
    purpose: str,
    project_id: str | None = None,
    poc_dir: Path | None = None,
    extra_ro_volumes: Mapping[str, str] | None = None,
    extra_env: Mapping[str, str] | None = None,
    workspace_mount_path: str = "/workspace",
    mount_work_tmpfs: bool = False,
) -> tuple[str, int | None, int, str, str, str]:
    """Execute command_argv in a strictly isolated container with networking unconditionally off."""
    started = time.monotonic()
    image = validate_docker_image(image)
    if workspace_mount_path not in {"/workspace", "/work"}:
        raise ValueError(f"Unsupported workspace_mount_path: {workspace_mount_path!r}")
    copy_root = workspace_copy.resolve(strict=True)
    if working_subdir == ".":
        container_workdir = workspace_mount_path
    else:
        try:
            host_workdir = _safe_resolve_under_root(copy_root, working_subdir)
        except ValueError as exc:
            duration_ms = int((time.monotonic() - started) * 1000)
            return (
                "error",
                None,
                duration_ms,
                f"Invalid working directory: {redact_secrets(str(exc))}",
                "",
                "",
            )
        if not host_workdir.is_dir():
            duration_ms = int((time.monotonic() - started) * 1000)
            return (
                "error",
                None,
                duration_ms,
                "Configured working_subdir does not exist in workspace",
                "",
                "",
            )
        container_workdir = f"{workspace_mount_path}/{working_subdir}"

    volumes: dict[str, dict[str, str]] = {
        str(copy_root): {"bind": workspace_mount_path, "mode": "rw"}
    }
    if poc_dir is not None:
        volumes[str(poc_dir.resolve(strict=True))] = {"bind": "/shadowlens_poc", "mode": "ro"}
    volumes.update(_validate_extra_ro_volumes(extra_ro_volumes, volumes))

    environment: dict[str, str] = {
        "HOME": "/tmp",
        "PYTHONDONTWRITEBYTECODE": "1",
        "XDG_CACHE_HOME": "/tmp",
        "GOPATH": "/tmp/gopath",
        "GOMODCACHE": "/tmp/gomodcache",
        "GOCACHE": "/tmp/gocache",
        "GOTOOLCHAIN": "local",
    }
    if extra_env:
        for key, val in extra_env.items():
            if not isinstance(key, str) or not key or _has_control_chars(key):
                continue
            if not isinstance(val, str) or _has_control_chars(val):
                continue
            environment[key] = val

    labels = {"shadowlens.managed": "true", "shadowlens.purpose": purpose}
    if project_id:
        labels["shadowlens.project_id"] = project_id

    tmpfs = {"/tmp": "size=512m,rw,nosuid,nodev,mode=1777"}
    if mount_work_tmpfs and workspace_mount_path == "/workspace":
        tmpfs["/work"] = "size=256m,rw,nosuid,nodev,mode=1777"

    container_name = f"shadowlens-dual-proof-{uuid.uuid4().hex[:16]}"
    run_kwargs: dict[str, Any] = {
        "image": image,
        "entrypoint": [],
        "command": command_argv,
        "name": container_name,
        "detach": True,
        "init": True,
        "read_only": True,
        "ipc_mode": "private",
        "privileged": False,
        "devices": [],
        "network_mode": "none",
        "user": "65534:65534",
        "mem_limit": "1g",
        "memswap_limit": "1g",
        "nano_cpus": 2_000_000_000,
        "pids_limit": 256,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "ulimits": _verification_ulimits(),
        "working_dir": container_workdir,
        "volumes": volumes,
        "tmpfs": tmpfs,
        "environment": environment,
        "labels": labels,
    }

    client: Any = None
    container: Any = None
    try:
        try:
            client = docker_client_factory()
            container = _start_local_verification_container(client, run_kwargs)
        except (
            docker.errors.ImageNotFound,
            docker.errors.DockerException,
            requests.exceptions.RequestException,
            OSError,
        ) as exc:
            duration_ms = int((time.monotonic() - started) * 1000)
            return (
                "unavailable",
                None,
                duration_ms,
                f"Docker sandbox unavailable: {redact_secrets(str(exc))[:200]}",
                "",
                "",
            )

        try:
            wait_result = container.wait(timeout=timeout_seconds)
        except Exception as exc:
            stdout_excerpt = _truncate_and_redact_log(_safe_container_logs(container, stdout=True))
            stderr_excerpt = _truncate_and_redact_log(_safe_container_logs(container, stdout=False))
            duration_ms = int((time.monotonic() - started) * 1000)
            if _is_wait_timeout_error(exc):
                return (
                    "timed_out",
                    None,
                    duration_ms,
                    f"Verification timed out after {timeout_seconds}s",
                    stdout_excerpt,
                    stderr_excerpt,
                )
            return (
                "unavailable",
                None,
                duration_ms,
                f"Docker sandbox error while waiting: {redact_secrets(str(exc))[:200]}",
                stdout_excerpt,
                stderr_excerpt,
            )

        exit_code = int(wait_result.get("StatusCode", -1)) if isinstance(wait_result, dict) else -1
        stdout_excerpt = _truncate_and_redact_log(_safe_container_logs(container, stdout=True))
        stderr_excerpt = _truncate_and_redact_log(_safe_container_logs(container, stdout=False))
        duration_ms = int((time.monotonic() - started) * 1000)
        return "ok", exit_code, duration_ms, "", stdout_excerpt, stderr_excerpt
    finally:
        if container is not None:
            _remove_verification_container(container, container_name, "dual-proof")
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def _copy_workspace(source_root: Path, dest_dir: Path) -> None:
    """Copy regular files and directories only, skipping .git, symlinks, FIFOs, sockets, and devices."""
    root = Path(source_root).resolve(strict=True)
    dest_dir.mkdir(parents=True, exist_ok=True)
    for folder, dirs, files, dir_fd in os.fwalk(root, follow_symlinks=False):
        rel = Path(folder).relative_to(root)
        target_dir = dest_dir if rel == Path(".") else dest_dir / rel
        target_dir.mkdir(parents=True, exist_ok=True)
        kept_dirs: list[str] = []
        for dirname in dirs:
            if dirname == ".git":
                continue
            try:
                dmeta = os.stat(dirname, dir_fd=dir_fd, follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISDIR(dmeta.st_mode):
                kept_dirs.append(dirname)
        dirs[:] = kept_dirs
        for filename in files:
            if filename == ".git":
                continue
            try:
                meta = os.stat(filename, dir_fd=dir_fd, follow_symlinks=False)
            except OSError:
                continue
            if not stat.S_ISREG(meta.st_mode):
                continue
            try:
                fd = os.open(
                    filename,
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                    dir_fd=dir_fd,
                )
            except OSError:
                continue
            with os.fdopen(fd, "rb") as src:
                fmeta = os.fstat(fd)
                if not stat.S_ISREG(fmeta.st_mode):
                    continue
                dst_path = target_dir / filename
                with dst_path.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                mode = stat.S_IMODE(fmeta.st_mode)
                exec_bits = 0o111 if (mode & 0o100) else 0
                os.chmod(dst_path, 0o644 | exec_bits)


def run_dual_proof_verification(
    workspace_dir: Path,
    patch_text: str,
    poc_script: str,
    poc_language: str = "python",
    *,
    test_profile: dict[str, Any] | None = None,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    docker_image: str | None = None,
    docker_client_factory: Callable[[], Any] = create_docker_client,
) -> DualProofResult:
    """Run four-phase PoC + patch dual-proof verification inside isolated Docker containers."""
    lang_key = (poc_language or "").strip().lower()
    runtime = _POC_RUNTIMES.get(lang_key)
    if runtime is None:
        raise ValueError(f"Unsupported PoC language: {poc_language}")
    if not isinstance(poc_script, str) or not poc_script.strip():
        raise ValueError("PoC script is empty")
    if len(poc_script.encode("utf-8")) > MAX_PATCH_BYTES:
        raise ValueError("PoC script exceeds maximum allowed size")

    default_image, poc_filename, poc_argv = runtime
    poc_image = validate_docker_image(docker_image) if docker_image else default_image
    clamped_timeout = max(MIN_TIMEOUT_SECONDS, min(MAX_TIMEOUT_SECONDS, int(timeout_seconds)))
    test_image, test_argv, test_subdir, test_timeout = _resolve_dual_proof_test_spec(
        test_profile, clamped_timeout
    )

    source_root = Path(workspace_dir)
    source_tree_hash = compute_source_tree_hash(source_root)
    patch_sha256 = hashlib.sha256(patch_text.encode("utf-8")).hexdigest()
    started = time.monotonic()

    with tempfile.TemporaryDirectory(prefix="shadowlens-dp-") as tmp_root:
        tmp_path = Path(tmp_root)
        poc_dir = tmp_path / "poc"
        poc_dir.mkdir(mode=0o755)
        poc_file = poc_dir / poc_filename
        poc_file.write_text(poc_script, encoding="utf-8")
        os.chmod(poc_dir, 0o755)
        os.chmod(poc_file, 0o644)

        # Phase 1: execute PoC against unmodified workspace copy.
        before_copy = tmp_path / "before"
        _copy_workspace(source_root, before_copy)
        _chmod_workspace_copy(before_copy)
        b_status, b_exit, _b_ms, b_msg, b_stdout, b_stderr = _run_isolated_container(
            image=poc_image,
            command_argv=poc_argv,
            workspace_copy=before_copy,
            working_subdir=".",
            timeout_seconds=clamped_timeout,
            docker_client_factory=docker_client_factory,
            purpose="dual-proof-before",
            poc_dir=poc_dir,
        )
        before_excerpt = _combine_excerpts(b_stdout, b_stderr)
        if b_status != "ok":
            outcome = OUTCOME_TIMED_OUT if b_status == "timed_out" else OUTCOME_SANDBOX_UNAVAILABLE
            return DualProofResult(
                outcome=outcome,
                poc_before_excerpt=before_excerpt,
                exit_code=b_exit,
                duration_ms=int((time.monotonic() - started) * 1000),
                summary=redact_secrets(b_msg)[:512],
                stdout_excerpt=b_stdout,
                stderr_excerpt=b_stderr,
                source_tree_hash=source_tree_hash,
                patch_sha256=patch_sha256,
            )

        before_combined = f"{b_stdout}\n{b_stderr}"
        before_reproduced = (_VULN_CONFIRMED_MARKER in before_combined) or (
            b_exit == 0 and _BLOCKED_MARKER not in before_combined
        )
        if not before_reproduced:
            return DualProofResult(
                outcome=OUTCOME_POC_NOT_REPRODUCED,
                poc_before_outcome=OUTCOME_POC_NOT_REPRODUCED,
                poc_before_excerpt=before_excerpt,
                exit_code=b_exit,
                duration_ms=int((time.monotonic() - started) * 1000),
                summary="PoC did not reproduce vulnerability on unmodified source",
                stdout_excerpt=b_stdout,
                stderr_excerpt=b_stderr,
                source_tree_hash=source_tree_hash,
                patch_sha256=patch_sha256,
            )

        # Phase 2: strictly apply patch to a clean workspace copy.
        after_copy = tmp_path / "after"
        _copy_workspace(source_root, after_copy)
        applied, patch_msg = apply_unified_patch_strict(after_copy, patch_text)
        if not applied:
            return DualProofResult(
                outcome=OUTCOME_PATCH_NOT_APPLICABLE,
                poc_before_outcome=POC_BEFORE_VULNERABLE,
                poc_before_excerpt=before_excerpt,
                exit_code=None,
                duration_ms=int((time.monotonic() - started) * 1000),
                summary=f"Patch could not be applied: {patch_msg}",
                source_tree_hash=source_tree_hash,
                patch_sha256=patch_sha256,
            )

        # Phase 3: run exact same PoC on patched copy.
        _chmod_workspace_copy(after_copy)
        a_status, a_exit, _a_ms, a_msg, a_stdout, a_stderr = _run_isolated_container(
            image=poc_image,
            command_argv=poc_argv,
            workspace_copy=after_copy,
            working_subdir=".",
            timeout_seconds=clamped_timeout,
            docker_client_factory=docker_client_factory,
            purpose="dual-proof-after",
            poc_dir=poc_dir,
        )
        after_excerpt = _combine_excerpts(a_stdout, a_stderr)
        if a_status != "ok":
            outcome = OUTCOME_TIMED_OUT if a_status == "timed_out" else OUTCOME_SANDBOX_UNAVAILABLE
            return DualProofResult(
                outcome=outcome,
                poc_before_outcome=POC_BEFORE_VULNERABLE,
                poc_before_excerpt=before_excerpt,
                poc_after_excerpt=after_excerpt,
                exit_code=a_exit,
                duration_ms=int((time.monotonic() - started) * 1000),
                summary=redact_secrets(a_msg)[:512],
                stdout_excerpt=a_stdout,
                stderr_excerpt=a_stderr,
                source_tree_hash=source_tree_hash,
                patch_sha256=patch_sha256,
            )

        after_combined = f"{a_stdout}\n{a_stderr}"
        after_blocked = (a_exit != 0) or (
            _BLOCKED_MARKER in after_combined and _VULN_CONFIRMED_MARKER not in after_combined
        )
        if not after_blocked:
            return DualProofResult(
                outcome=OUTCOME_FIX_INCOMPLETE,
                poc_before_outcome=POC_BEFORE_VULNERABLE,
                poc_after_outcome=OUTCOME_FIX_INCOMPLETE,
                poc_before_excerpt=before_excerpt,
                poc_after_excerpt=after_excerpt,
                exit_code=a_exit,
                duration_ms=int((time.monotonic() - started) * 1000),
                summary="Patch applied, but PoC still succeeded on patched source",
                stdout_excerpt=a_stdout,
                stderr_excerpt=a_stderr,
                source_tree_hash=source_tree_hash,
                patch_sha256=patch_sha256,
            )

        # Phase 4: run optional unit tests on a clean patched copy.
        if test_image and test_argv:
            test_copy = tmp_path / "tests"
            _copy_workspace(source_root, test_copy)
            t_applied, t_patch_msg = apply_unified_patch_strict(test_copy, patch_text)
            if not t_applied:
                return DualProofResult(
                    outcome=OUTCOME_PATCH_NOT_APPLICABLE,
                    poc_before_outcome=POC_BEFORE_VULNERABLE,
                    poc_after_outcome=POC_AFTER_BLOCKED,
                    poc_before_excerpt=before_excerpt,
                    poc_after_excerpt=after_excerpt,
                    exit_code=None,
                    duration_ms=int((time.monotonic() - started) * 1000),
                    summary=f"Patch could not be applied for tests: {t_patch_msg}",
                    source_tree_hash=source_tree_hash,
                    patch_sha256=patch_sha256,
                )
            _chmod_workspace_copy(test_copy)
            t_status, t_exit, _t_ms, t_msg, t_stdout, t_stderr = _run_isolated_container(
                image=test_image,
                command_argv=test_argv,
                workspace_copy=test_copy,
                working_subdir=test_subdir,
                timeout_seconds=test_timeout,
                docker_client_factory=docker_client_factory,
                purpose="dual-proof-tests",
            )
            if t_status == "timed_out":
                return DualProofResult(
                    outcome=OUTCOME_TIMED_OUT,
                    poc_before_outcome=POC_BEFORE_VULNERABLE,
                    poc_after_outcome=POC_AFTER_BLOCKED,
                    poc_before_excerpt=before_excerpt,
                    poc_after_excerpt=after_excerpt,
                    exit_code=t_exit,
                    duration_ms=int((time.monotonic() - started) * 1000),
                    summary=redact_secrets(t_msg)[:512],
                    stdout_excerpt=t_stdout,
                    stderr_excerpt=t_stderr,
                    source_tree_hash=source_tree_hash,
                    patch_sha256=patch_sha256,
                )
            if t_status == "unavailable":
                return DualProofResult(
                    outcome=OUTCOME_SANDBOX_UNAVAILABLE,
                    poc_before_outcome=POC_BEFORE_VULNERABLE,
                    poc_after_outcome=POC_AFTER_BLOCKED,
                    poc_before_excerpt=before_excerpt,
                    poc_after_excerpt=after_excerpt,
                    exit_code=t_exit,
                    duration_ms=int((time.monotonic() - started) * 1000),
                    summary=redact_secrets(t_msg)[:512],
                    stdout_excerpt=t_stdout,
                    stderr_excerpt=t_stderr,
                    source_tree_hash=source_tree_hash,
                    patch_sha256=patch_sha256,
                )
            if t_status != "ok" or t_exit != 0:
                return DualProofResult(
                    outcome=OUTCOME_REGRESSION_DETECTED,
                    poc_before_outcome=POC_BEFORE_VULNERABLE,
                    poc_after_outcome=POC_AFTER_BLOCKED,
                    poc_before_excerpt=before_excerpt,
                    poc_after_excerpt=after_excerpt,
                    exit_code=t_exit,
                    duration_ms=int((time.monotonic() - started) * 1000),
                    summary=redact_secrets(t_msg or f"PoC blocked, but test suite exited {t_exit}")[
                        :512
                    ],
                    stdout_excerpt=t_stdout,
                    stderr_excerpt=t_stderr,
                    source_tree_hash=source_tree_hash,
                    patch_sha256=patch_sha256,
                )
            return DualProofResult(
                outcome=OUTCOME_VERIFIED_FIX,
                poc_before_outcome=POC_BEFORE_VULNERABLE,
                poc_after_outcome=POC_AFTER_BLOCKED,
                poc_before_excerpt=before_excerpt,
                poc_after_excerpt=after_excerpt,
                exit_code=t_exit,
                duration_ms=int((time.monotonic() - started) * 1000),
                summary="PoC reproduced before patch, blocked after patch, and test suite passed",
                stdout_excerpt=t_stdout,
                stderr_excerpt=t_stderr,
                source_tree_hash=source_tree_hash,
                patch_sha256=patch_sha256,
            )

        return DualProofResult(
            outcome=OUTCOME_VERIFIED_FIX,
            poc_before_outcome=POC_BEFORE_VULNERABLE,
            poc_after_outcome=POC_AFTER_BLOCKED,
            poc_before_excerpt=before_excerpt,
            poc_after_excerpt=after_excerpt,
            exit_code=a_exit,
            duration_ms=int((time.monotonic() - started) * 1000),
            summary="PoC reproduced before patch and blocked after patch",
            stdout_excerpt=a_stdout,
            stderr_excerpt=a_stderr,
            source_tree_hash=source_tree_hash,
            patch_sha256=patch_sha256,
        )


async def persist_dual_proof_verification(
    db: AsyncSession,
    *,
    project_id: str,
    workspace_dir: Path,
    patch_text: str,
    poc_script: str,
    poc_language: str = "python",
    actor: User | None = None,
    profile: ProjectTestProfile | None = None,
    preset: str | None = None,
    finding_kind: str | None = None,
    finding_id: str | None = None,
    task_id: str | None = None,
    docker_client_factory: Callable[[], Any] = create_docker_client,
    ip_address: str | None = None,
) -> PatchVerificationRun:
    """Execute dual-proof verification in a worker thread, persist the run, and log an audit event."""
    test_profile: dict[str, Any] | None = None
    profile_name: str | None = None
    timeout_seconds = DEFAULT_TIMEOUT_SECONDS
    if profile is not None and profile.enabled:
        profile_name = profile.name
        timeout_seconds = int(profile.timeout_seconds or DEFAULT_TIMEOUT_SECONDS)
        test_profile = {
            "docker_image": profile.docker_image,
            "command_argv": list(profile.command_argv) if profile.command_argv is not None else [],
            "working_subdir": profile.working_subdir,
            "timeout_seconds": timeout_seconds,
            "network_disabled": True,
        }
    elif preset is not None:
        preset_cfg = BUILTIN_TEST_PRESETS.get(preset)
        if preset_cfg is None:
            raise ValueError("Unknown test preset")
        profile_name = preset
        test_profile = {
            "preset": preset,
            "docker_image": preset_cfg["docker_image"],
            "command_argv": list(preset_cfg["command_argv"]),
            "working_subdir": ".",
            "timeout_seconds": DEFAULT_TIMEOUT_SECONDS,
            "network_disabled": True,
        }

    result = await asyncio.to_thread(
        run_dual_proof_verification,
        Path(workspace_dir),
        patch_text,
        poc_script,
        poc_language,
        test_profile=test_profile,
        timeout_seconds=timeout_seconds,
        docker_client_factory=docker_client_factory,
    )

    run = PatchVerificationRun(
        id=str(uuid.uuid4()),
        project_id=project_id,
        finding_kind=finding_kind,
        finding_id=finding_id,
        task_id=task_id,
        profile_id=profile.id if (profile is not None and profile.enabled) else None,
        profile_name=profile_name,
        actor_id=actor.id if actor is not None else None,
        source_tree_hash=result.source_tree_hash,
        patch_sha256=result.patch_sha256,
        verification_mode=result.verification_mode,
        poc_before_outcome=result.poc_before_outcome,
        poc_after_outcome=result.poc_after_outcome,
        poc_before_excerpt=result.poc_before_excerpt,
        poc_after_excerpt=result.poc_after_excerpt,
        outcome=result.outcome,
        exit_code=result.exit_code,
        duration_ms=result.duration_ms,
        summary=redact_secrets(result.summary)[:512],
        stdout_excerpt=result.stdout_excerpt,
        stderr_excerpt=result.stderr_excerpt,
    )
    db.add(run)
    await db.flush()

    await record_audit_event(
        db,
        action="patch.verify_dual_proof",
        resource_type="project",
        resource_id=project_id,
        actor=actor,
        status="success" if result.outcome == OUTCOME_VERIFIED_FIX else "failure",
        ip_address=ip_address,
        summary=f"Dual-proof verification finished with outcome {result.outcome}",
        details={
            "run_id": run.id,
            "profile_id": run.profile_id,
            "profile_name": profile_name,
            "finding_kind": finding_kind,
            "finding_id": finding_id,
            "task_id": task_id,
            "poc_language": poc_language,
            "poc_before_outcome": result.poc_before_outcome,
            "poc_after_outcome": result.poc_after_outcome,
            "source_tree_hash": result.source_tree_hash,
            "patch_sha256": result.patch_sha256,
            "outcome": result.outcome,
            "exit_code": result.exit_code,
            "duration_ms": result.duration_ms,
        },
        commit=False,
    )
    await db.commit()
    await db.refresh(run)
    return run
