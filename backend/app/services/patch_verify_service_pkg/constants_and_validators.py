"""Outcome constants, presets, result models, and input validators for patch verification."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from app.core.config import settings

from . import _pvs_attr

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

_CANON_DIFF_FENCE_RE = re.compile(
    r"^\s*```(?:diff|patch)?\s*\r?\n(.*?)\r?\n```\s*$",
    re.IGNORECASE | re.DOTALL,
)
_CANON_BARE_HUNK_RE = re.compile(r"^@@(?:\s+@@(?P<suffix>\s.*)?)?\s*$")


def list_builtin_presets() -> list[dict[str, Any]]:
    """Return detached copies of built-in test runner presets."""
    presets = _pvs_attr("BUILTIN_TEST_PRESETS", BUILTIN_TEST_PRESETS)
    return [
        {
            "preset": name,
            "docker_image": cfg["docker_image"],
            "command_argv": list(cfg["command_argv"]),
            "description": cfg["description"],
        }
        for name, cfg in presets.items()
    ]


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _sanitize_header_id(finding_id: str) -> str:
    cleaned = str(finding_id or "").strip()
    if not cleaned or _has_control_chars(cleaned):
        raise ValueError("Invalid finding identifier in patch bundle")
    return cleaned


def _is_allowed_docker_image(image: str) -> bool:
    if image in _BUILTIN_ALLOWED_DOCKER_IMAGES:
        return True
    if any(pattern.fullmatch(image) for pattern in _ALLOWED_SANDBOX_IMAGE_RES):
        return True
    active_settings = _pvs_attr("settings", settings)
    configured_sandbox = (getattr(active_settings, "SANDBOX_IMAGE", "") or "").strip()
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
    if not _pvs_attr("_is_allowed_docker_image", _is_allowed_docker_image)(cleaned):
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
