"""Shared constants, result dataclass, and normalization helpers for coverage fuzzing."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from ..native_live_verifier import NATIVE_SANDBOX_IMAGE

ENGINE_LIBFUZZER = "libfuzzer"
ENGINE_PYTHON_GRAMMAR = "python_grammar"
PYTHON_ISOLATED_IMAGE = NATIVE_SANDBOX_IMAGE

MAX_FUZZ_TIME_S = 15.0
MAX_FUZZ_RUNS = 200_000
MAX_FUZZ_LEN = 4096
MAX_FUZZ_SEEDS = 32
MAX_PYTHON_ITERS = 1000
MAX_PYTHON_OUTPUT_BYTES = 128 * 1024
MAX_PREVIEW_CHARS = 512

_VALID_C_CPP_LANGS = frozenset({"c", "cpp", "c++", "cc", "cxx"})
_CPP_ALIASES = frozenset({"cpp", "c++", "cc", "cxx"})
_VALID_SINK_KINDS = frozenset({"sqli", "cmdi", "path", "xss", "json", "regex", "generic"})
_HEX_RE = re.compile(r"^[0-9a-fA-F]*$")


@dataclass(frozen=True)
class FuzzProofResult:
    """Structured result for coverage-guided libFuzzer or isolated Python grammar fuzzing."""

    verified: bool
    tier: str
    engine: str
    sanitizer: str | None = None
    error_type: str | None = None
    crash_input_hex: str | None = None
    crash_input_preview: str | None = None
    minimized_len: int | None = None
    executions: int = 0
    coverage_edges: int = 0
    crash_frames: list[str] = field(default_factory=list)
    elapsed_ms: float = 0.0
    image: str = ""
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "tier": self.tier,
            "engine": self.engine,
            "sanitizer": self.sanitizer,
            "error_type": self.error_type,
            "crash_input_hex": self.crash_input_hex,
            "crash_input_preview": self.crash_input_preview,
            "minimized_len": self.minimized_len,
            "executions": self.executions,
            "coverage_edges": self.coverage_edges,
            "crash_frames": list(self.crash_frames),
            "elapsed_ms": self.elapsed_ms,
            "image": self.image,
            "error": self.error,
        }


def _encode_seed_corpus(seed_corpus: Sequence[str | bytes] | None, max_len: int) -> list[str]:
    if not seed_corpus:
        return []
    encoded: list[str] = []
    for item in list(seed_corpus)[:MAX_FUZZ_SEEDS]:
        if isinstance(item, (bytes, bytearray)):
            encoded.append(f"hex:{bytes(item)[:max_len].hex()}")
        else:
            encoded.append(str(item)[:max_len])
    return encoded


def _clean_hex(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    stripped = raw.strip()[: MAX_FUZZ_LEN * 2]
    if not _HEX_RE.match(stripped):
        return None
    return stripped.lower()


def _safe_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return default


def _safe_opt_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return None
