"""Coverage-guided Clang libFuzzer + ASan/UBSan container runner."""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from typing import Any

from ..native_live_verifier import (
    MAX_ERROR_LEN,
    NATIVE_PROBE_COMMAND,
    NATIVE_SANDBOX_IMAGE,
    NOT_VERIFIED,
    TIER_A_LIVE_VERIFIED,
    _clamp_float,
    _clamp_int,
    _parse_last_json_object,
    _run_ephemeral_container,
    _sanitize_frames,
    _sanitize_text,
    _validate_source,
)
from .models import (
    _CPP_ALIASES,
    _VALID_C_CPP_LANGS,
    ENGINE_LIBFUZZER,
    MAX_FUZZ_LEN,
    MAX_FUZZ_RUNS,
    MAX_FUZZ_TIME_S,
    MAX_PREVIEW_CHARS,
    FuzzProofResult,
    _clean_hex,
    _encode_seed_corpus,
    _safe_int,
    _safe_opt_int,
)


def run_libfuzzer_c_cpp(
    harness_source: str,
    *,
    language: str = "c",
    seed_corpus: Sequence[str | bytes] | None = None,
    max_time_s: int | float = 6,
    max_runs: int = 50_000,
    max_len: int = 1024,
    minimize: bool = True,
    std: str | None = None,
    timeout_s: float = 30.0,
    docker_client_factory: Callable[[], Any] | None = None,
) -> FuzzProofResult:
    """Run coverage-guided Clang libFuzzer + ASan/UBSan inside ``sandbox-native``."""
    _validate_source(harness_source, field_name="harness_source")
    lang = str(language or "c").strip().lower()
    if lang not in _VALID_C_CPP_LANGS:
        raise ValueError(f"Unsupported C/C++ language: {language}")
    norm_lang = "cpp" if lang in _CPP_ALIASES else "c"

    bounded_time = _clamp_float(max_time_s, default=6.0, low=0.5, high=MAX_FUZZ_TIME_S)
    bounded_runs = _clamp_int(max_runs, default=50_000, low=1, high=MAX_FUZZ_RUNS)
    bounded_len = _clamp_int(max_len, default=1024, low=1, high=MAX_FUZZ_LEN)
    bounded_timeout = _clamp_float(timeout_s, default=30.0, low=2.0, high=90.0)

    job: dict[str, Any] = {
        "mode": "libfuzzer_c_cpp",
        "source_code": harness_source,
        "language": norm_lang,
        "seeds": _encode_seed_corpus(seed_corpus, bounded_len),
        "max_time_s": bounded_time,
        "max_runs": bounded_runs,
        "max_len": bounded_len,
        "minimize": bool(minimize),
        "compile_timeout_s": min(30.0, max(5.0, bounded_timeout)),
    }
    if std:
        job["std"] = str(std).strip().lower()

    started = time.monotonic()
    stdout_text, stderr_text, run_error = _run_ephemeral_container(
        image=NATIVE_SANDBOX_IMAGE,
        command=NATIVE_PROBE_COMMAND,
        job=job,
        wait_timeout_s=max(bounded_timeout, bounded_time + 20.0),
        role="native_libfuzzer_verifier",
        mem_limit="512m",
        pids_limit=128,
        tmpfs={"/tmp": "rw,exec,nosuid,nodev,mode=1777,size=128m"},
        environment={
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUNBUFFERED": "1",
            "TMPDIR": "/tmp",
        },
        docker_client_factory=docker_client_factory,
    )
    wall_ms = round((time.monotonic() - started) * 1000.0, 2)

    if run_error is not None:
        return FuzzProofResult(
            verified=False,
            tier=NOT_VERIFIED,
            engine=ENGINE_LIBFUZZER,
            elapsed_ms=wall_ms,
            image=NATIVE_SANDBOX_IMAGE,
            error=run_error,
        )

    parsed = _parse_last_json_object(stdout_text)
    if parsed is None:
        return FuzzProofResult(
            verified=False,
            tier=NOT_VERIFIED,
            engine=ENGINE_LIBFUZZER,
            elapsed_ms=wall_ms,
            image=NATIVE_SANDBOX_IMAGE,
            error=_sanitize_text(
                stderr_text
                or ("unparseable_probe_output" if stdout_text.strip() else "empty_probe_output"),
                MAX_ERROR_LEN,
            ),
        )

    triggered = bool(parsed.get("triggered", False))
    err_raw = parsed.get("error") or parsed.get("compile_error")
    err_msg = _sanitize_text(err_raw, MAX_ERROR_LEN) if err_raw else None
    if parsed.get("error") == "compile_failed" and parsed.get("compile_error"):
        err_msg = _sanitize_text(f"compile_failed: {parsed['compile_error']}", MAX_ERROR_LEN)

    preview_raw = parsed.get("crash_input_preview")
    preview = _sanitize_text(preview_raw, MAX_PREVIEW_CHARS) if preview_raw is not None else None

    return FuzzProofResult(
        verified=triggered,
        tier=TIER_A_LIVE_VERIFIED if triggered else NOT_VERIFIED,
        engine=ENGINE_LIBFUZZER,
        sanitizer=_sanitize_text(parsed["sanitizer"], 64) if parsed.get("sanitizer") else None,
        error_type=_sanitize_text(parsed["error_type"], 128) if parsed.get("error_type") else None,
        crash_input_hex=_clean_hex(parsed.get("crash_input_hex")) if triggered else None,
        crash_input_preview=preview if triggered else None,
        minimized_len=_safe_opt_int(parsed.get("minimized_len")) if triggered else None,
        executions=_safe_int(parsed.get("executions")),
        coverage_edges=_safe_int(parsed.get("coverage_edges")),
        crash_frames=_sanitize_frames(parsed.get("crash_frames")),
        elapsed_ms=wall_ms,
        image=NATIVE_SANDBOX_IMAGE,
        error=err_msg,
    )
