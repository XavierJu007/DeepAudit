"""Isolated Python grammar fuzzer container runner."""

from __future__ import annotations

import ast
import inspect
import textwrap
import time
from collections.abc import Callable
from typing import Any

from ..native_live_verifier import (
    MAX_ERROR_LEN,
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
    _VALID_SINK_KINDS,
    ENGINE_PYTHON_GRAMMAR,
    MAX_PREVIEW_CHARS,
    MAX_PYTHON_ITERS,
    MAX_PYTHON_OUTPUT_BYTES,
    PYTHON_ISOLATED_IMAGE,
    FuzzProofResult,
    _clean_hex,
    _safe_int,
    _safe_opt_int,
)
from .python_worker import _PYTHON_GRAMMAR_WORKER


def _extract_python_source(code_or_validator: str | Callable[..., Any]) -> tuple[str, str | None]:
    if isinstance(code_or_validator, str):
        _validate_source(code_or_validator, field_name="code_or_validator")
        return code_or_validator, None
    if callable(code_or_validator):
        source = textwrap.dedent(inspect.getsource(code_or_validator))
        _validate_source(source, field_name="code_or_validator")
        return source, getattr(code_or_validator, "__name__", None)
    raise TypeError("code_or_validator must be Python source code or a callable")


def run_python_grammar_fuzzer(
    code_or_validator: str | Callable[..., Any],
    *,
    func_name: str | None = None,
    sink_kind: str = "generic",
    max_iters: int = 300,
    timeout_s: float = 4.0,
    docker_client_factory: Callable[[], Any] | None = None,
) -> FuzzProofResult:
    """Run grammar-aware fuzzing inside an ephemeral hardened ``sandbox-native`` container."""
    source, inferred_name = _extract_python_source(code_or_validator)
    target_name = func_name if func_name is not None else inferred_name
    norm_sink = str(sink_kind or "generic").strip().lower()
    if norm_sink not in _VALID_SINK_KINDS:
        raise ValueError(f"Unsupported sink_kind: {sink_kind}")

    bounded_iters = _clamp_int(max_iters, default=300, low=1, high=MAX_PYTHON_ITERS)
    bounded_timeout = _clamp_float(timeout_s, default=4.0, low=0.2, high=15.0)

    try:
        ast.parse(source, filename="<fuzz_target>")
    except SyntaxError as exc:
        return FuzzProofResult(
            verified=False,
            tier=NOT_VERIFIED,
            engine=ENGINE_PYTHON_GRAMMAR,
            image=PYTHON_ISOLATED_IMAGE,
            error=_sanitize_text(f"syntax_error: {exc}", MAX_ERROR_LEN),
        )

    job = {
        "source": source,
        "func_name": target_name,
        "sink_kind": norm_sink,
        "max_iters": bounded_iters,
        "per_input_timeout_s": min(0.25, max(0.05, bounded_timeout / 4.0)),
    }

    started = time.monotonic()
    stdout_text, stderr_text, run_error = _run_ephemeral_container(
        image=NATIVE_SANDBOX_IMAGE,
        command=["python3", "-I", "-S", "-c", _PYTHON_GRAMMAR_WORKER],
        job=job,
        wait_timeout_s=bounded_timeout + 5.0,
        role="python_grammar_fuzzer",
        mem_limit="384m",
        pids_limit=64,
        tmpfs={"/tmp": "rw,noexec,nosuid,nodev,mode=1777,size=64m"},
        environment={
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUNBUFFERED": "1",
            "HOME": "/tmp",
            "TMPDIR": "/tmp",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        },
        docker_client_factory=docker_client_factory,
    )
    elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)

    # Outer container timeout/failure is never proof of a target vulnerability.
    if run_error is not None:
        return FuzzProofResult(
            verified=False,
            tier=NOT_VERIFIED,
            engine=ENGINE_PYTHON_GRAMMAR,
            elapsed_ms=elapsed_ms,
            image=PYTHON_ISOLATED_IMAGE,
            error=run_error,
        )

    bounded_stdout = (stdout_text or "")[:MAX_PYTHON_OUTPUT_BYTES]
    bounded_stderr = (stderr_text or "")[:MAX_PYTHON_OUTPUT_BYTES]
    parsed = _parse_last_json_object(bounded_stdout)
    if parsed is None:
        return FuzzProofResult(
            verified=False,
            tier=NOT_VERIFIED,
            engine=ENGINE_PYTHON_GRAMMAR,
            elapsed_ms=elapsed_ms,
            image=PYTHON_ISOLATED_IMAGE,
            error=_sanitize_text(bounded_stderr or "worker_failed", MAX_ERROR_LEN),
        )

    triggered = bool(parsed.get("triggered", False))
    err_raw = parsed.get("error")
    preview_raw = parsed.get("crash_input_preview")
    preview = _sanitize_text(preview_raw, MAX_PREVIEW_CHARS) if preview_raw is not None else None

    return FuzzProofResult(
        verified=triggered,
        tier=TIER_A_LIVE_VERIFIED if triggered else NOT_VERIFIED,
        engine=ENGINE_PYTHON_GRAMMAR,
        sanitizer=_sanitize_text(parsed["sanitizer"], 64) if parsed.get("sanitizer") else None,
        error_type=_sanitize_text(parsed["error_type"], 128) if parsed.get("error_type") else None,
        crash_input_hex=_clean_hex(parsed.get("crash_input_hex")) if triggered else None,
        crash_input_preview=preview if triggered else None,
        minimized_len=_safe_opt_int(parsed.get("minimized_len")) if triggered else None,
        executions=_safe_int(parsed.get("executions")),
        coverage_edges=_safe_int(parsed.get("coverage_edges")),
        crash_frames=_sanitize_frames(parsed.get("crash_frames")),
        elapsed_ms=elapsed_ms,
        image=PYTHON_ISOLATED_IMAGE,
        error=_sanitize_text(err_raw, MAX_ERROR_LEN) if err_raw else None,
    )
