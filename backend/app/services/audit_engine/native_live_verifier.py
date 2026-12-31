"""Sandboxed live verifiers for C/C++ ASan/UBSan, Rust panics, Go -race, and ReDoS.

Dispatches newline-terminated JSON jobs over Docker ``attach_socket`` stdin to
ephemeral, network-isolated (``network_mode="none"``), read-only containers with
all Linux capabilities dropped, ``no-new-privileges:true``, bounded resources,
and ``shadowlens.managed=true`` labels for deterministic cleanup.
"""

from __future__ import annotations

import json
import logging
import math
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from docker.errors import DockerException, NotFound  # type: ignore[import-untyped]

from app.utils.redaction import redact_secrets

from .sandbox.client import create_docker_client
from .sandbox.models import SandboxProfile

logger = logging.getLogger(__name__)

NATIVE_SANDBOX_IMAGE = SandboxProfile.NATIVE.image
GO_SANDBOX_IMAGE = SandboxProfile.JVM_GO.image
NATIVE_PROBE_COMMAND = ("python3", "/opt/shadowlens/native_probe.py")

TIER_A_LIVE_VERIFIED = "tier_a_live_verified"
NOT_VERIFIED = "not_verified"

MAX_JOB_BYTES = 256 * 1024
MAX_SOURCE_BYTES = 128 * 1024
MAX_GO_MOD_BYTES = 16 * 1024
MAX_STDOUT_BYTES = 128 * 1024
MAX_PREVIEW_LEN = 2048
MAX_ERROR_LEN = 512
MAX_FRAMES = 20
MAX_ITERS = 64
MAX_PATTERN_LEN = 4096
MAX_PUMP_LEN = 256
MAX_LENGTHS = 12
MAX_REDOS_LEN = 20_000

_VALID_C_CPP_LANGS = frozenset({"c", "cpp", "c++", "cc", "cxx"})
_VALID_INPUT_MODES = frozenset({"stdin", "argv"})
_VALID_MATCH_FUNCS = frozenset({"search", "match", "fullmatch"})
_DEFAULT_GO_MOD = "module shadowlens.local/racecheck\n\ngo 1.22\n"

_UNIX_USER_PATH_RE = re.compile(r"(?:/Users|/home)/[^/\s'\"(),]+(?:/[^\s'\"(),]*)?")
_RUN_USER_PATH_RE = re.compile(r"/run/user/\d+(?:/[^\s'\"(),]*)?")
_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:\\Users\\[^\\\s'\"(),]+(?:\\[^\s'\"(),]*)?", re.I)

_GO_RACE_BANNER = "WARNING: DATA RACE"
_GO_RACE_FRAME_RE = re.compile(
    r"^\s*(?:WARNING:\s+DATA\s+RACE|"
    r"(?:Read|Write|Previous\s+(?:read|write))\s+at\s+0x[0-9a-fA-F]+.*|"
    r"goroutine\s+\d+.*|"
    r".+\.go:\d+(?:\s+\+0x[0-9a-fA-F]+)?)$"
)

_REDOS_CHILD_CODE = r"""
import json, re, sys, time
job = json.loads(sys.stdin.read())
regex = re.compile(job["pattern"])
fn = getattr(regex, job["match_func"])
candidate = job["candidate"]
t0 = time.perf_counter()
fn(candidate)
elapsed_ms = (time.perf_counter() - t0) * 1000.0
sys.stdout.write(json.dumps({"elapsed_ms": elapsed_ms}) + "\n")
"""

_GO_RACE_DRIVER_CODE = r"""
import json, os, secrets, shutil, subprocess, sys, tempfile
from pathlib import Path

MAX_JOB_BYTES = 256 * 1024
MAX_OUTPUT = 16384

def emit(payload):
    sys.stdout.write(json.dumps(payload, ensure_ascii=True) + "\n")
    sys.stdout.flush()

raw = sys.stdin.buffer.readline(MAX_JOB_BYTES + 1)
if not raw.strip() or len(raw) > MAX_JOB_BYTES:
    emit({"mode": "go_race", "race_detected": False, "exit_code": None, "stdout": "", "stderr": "", "error": "invalid_job"})
    raise SystemExit(1)

try:
    job = json.loads(raw.rstrip(b"\r\n").decode("utf-8"))
except Exception as exc:
    emit({"mode": "go_race", "race_detected": False, "exit_code": None, "stdout": "", "stderr": "", "error": f"invalid_json:{exc}"})
    raise SystemExit(1)

go_test_source = job.get("go_test_source")
go_mod = job.get("go_mod") or "module shadowlens.local/racecheck\n\ngo 1.22\n"
timeout_s = max(1.0, min(float(job.get("timeout_s") or 30.0), 120.0))

go_bin = shutil.which("go")
if not go_bin:
    emit({"mode": "go_race", "race_detected": False, "exit_code": None, "stdout": "", "stderr": "", "error": "go_toolchain_missing: go binary not found in image"})
    raise SystemExit(1)

cc_bin = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
if not cc_bin:
    ver = ""
    try:
        vproc = subprocess.run([go_bin, "version"], capture_output=True, text=True, timeout=5, check=False)
        ver = (vproc.stdout or vproc.stderr).strip()
    except Exception:
        pass
    emit({
        "mode": "go_race",
        "race_detected": False,
        "exit_code": None,
        "stdout": ver[:MAX_OUTPUT],
        "stderr": "",
        "error": "cgo_compiler_missing: go test -race requires CGO_ENABLED=1 and a C compiler (gcc/cc/clang), none installed in deepaudit/sandbox-jvm-go:latest",
    })
    raise SystemExit(1)

workdir = Path(tempfile.mkdtemp(prefix=f"sl_go_{secrets.token_hex(8)}_", dir="/tmp"))
os.chmod(workdir, 0o700)
try:
    (workdir / "go.mod").write_text(go_mod, encoding="utf-8")
    (workdir / "target_test.go").write_text(go_test_source, encoding="utf-8")
    env = dict(os.environ)
    env["CGO_ENABLED"] = "1"
    env["CC"] = cc_bin
    env["GOMAXPROCS"] = "2"
    env["GOCACHE"] = "/tmp/go-build"
    env["GOMODCACHE"] = "/tmp/go-mod"
    env["GOPATH"] = "/tmp/go"
    env["TMPDIR"] = "/tmp"
    try:
        proc = subprocess.run(
            [go_bin, "test", "-race", "-v", "./..."],
            cwd=str(workdir),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        emit({"mode": "go_race", "race_detected": False, "exit_code": None, "stdout": "", "stderr": "", "error": "go_race_timeout"})
        raise SystemExit(1)
    stdout = proc.stdout or ""
    stderr = proc.stderr or ""
    combined = f"{stdout}\n{stderr}"
    emit({
        "mode": "go_race",
        "race_detected": "WARNING: DATA RACE" in combined,
        "exit_code": proc.returncode,
        "stdout": stdout[:MAX_OUTPUT],
        "stderr": stderr[:MAX_OUTPUT],
        "error": None,
    })
finally:
    shutil.rmtree(workdir, ignore_errors=True)
"""


@dataclass(frozen=True)
class NativeProofResult:
    """Structured result for live native sanitizer, Rust panic, Go race, or ReDoS checks."""

    verified: bool
    tier: str
    mode: str
    sanitizer: str | None = None
    error_type: str | None = None
    crash_frames: list[str] = field(default_factory=list)
    witness_input: str | None = None
    timing_curve: dict[str, Any] | None = None
    stdout_preview: str = ""
    stderr_preview: str = ""
    elapsed_ms: float = 0.0
    image: str = ""
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "tier": self.tier,
            "mode": self.mode,
            "sanitizer": self.sanitizer,
            "error_type": self.error_type,
            "crash_frames": list(self.crash_frames),
            "witness_input": self.witness_input,
            "timing_curve": dict(self.timing_curve) if self.timing_curve is not None else None,
            "stdout_preview": self.stdout_preview,
            "stderr_preview": self.stderr_preview,
            "elapsed_ms": self.elapsed_ms,
            "image": self.image,
            "error": self.error,
        }


def _sanitize_text(text: Any, max_len: int = MAX_PREVIEW_LEN) -> str:
    cleaned = redact_secrets(str(text) if text is not None else "")
    home_str = str(Path.home())
    if len(home_str) > 1:
        cleaned = cleaned.replace(home_str, "[HOST_PATH]")
    cleaned = _UNIX_USER_PATH_RE.sub("[HOST_PATH]", cleaned)
    cleaned = _RUN_USER_PATH_RE.sub("[HOST_PATH]", cleaned)
    cleaned = _WIN_USER_PATH_RE.sub("[HOST_PATH]", cleaned)
    return cleaned[:max_len]


def _clamp_float(value: Any, default: float, low: float, high: float) -> float:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return default
    if math.isnan(num) or math.isinf(num):
        return default
    return max(low, min(num, high))


def _clamp_int(value: Any, default: int, low: int, high: int) -> int:
    try:
        num = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(num, high))


def _decode_bounded_logs(raw_logs: Any) -> str:
    if isinstance(raw_logs, (bytes, bytearray)):
        return raw_logs[:MAX_STDOUT_BYTES].decode("utf-8", errors="replace")
    if isinstance(raw_logs, str):
        return raw_logs[:MAX_STDOUT_BYTES]
    return ""


def _parse_last_json_object(text: str) -> dict[str, Any] | None:
    for line in reversed(text.splitlines()):
        stripped = line.strip()
        if not stripped.startswith("{"):
            continue
        try:
            parsed = json.loads(stripped)
        except ValueError:
            continue
        if isinstance(parsed, dict):
            return parsed
    return None


def _sanitize_frames(raw_frames: Any) -> list[str]:
    if not isinstance(raw_frames, (list, tuple)):
        return []
    return [_sanitize_text(item, MAX_ERROR_LEN) for item in list(raw_frames)[:MAX_FRAMES]]


def _send_job_stdin(container: Any, job_bytes: bytes) -> None:
    sock = container.attach_socket(params={"stdin": 1, "stream": 1})
    try:
        transport = getattr(sock, "_sock", sock)
        transport.sendall(job_bytes)
        if hasattr(transport, "shutdown"):
            with suppress(OSError):
                transport.shutdown(socket.SHUT_WR)
    finally:
        with suppress(Exception):
            sock.close()


def _create_client(
    docker_client_factory: Callable[[], Any] | None,
    timeout_seconds: int,
) -> Any:
    if docker_client_factory is not None:
        return docker_client_factory()
    return create_docker_client(timeout=timeout_seconds)


def _run_ephemeral_container(
    *,
    image: str,
    command: Sequence[str],
    job: Mapping[str, Any],
    wait_timeout_s: float,
    role: str,
    mem_limit: str,
    pids_limit: int,
    tmpfs: dict[str, str],
    environment: dict[str, str],
    docker_client_factory: Callable[[], Any] | None = None,
) -> tuple[str, str, str | None]:
    encoded = json.dumps(job, ensure_ascii=True).encode("utf-8")
    if len(encoded) > MAX_JOB_BYTES:
        raise ValueError("probe_job_exceeds_256kib")
    job_bytes = encoded + b"\n"
    wait_timeout = max(1, int(math.ceil(wait_timeout_s)))

    engine = None
    container = None
    try:
        engine = _create_client(docker_client_factory, timeout_seconds=wait_timeout + 5)
        container = engine.containers.create(
            image,
            command=list(command),
            network_mode="none",
            read_only=True,
            cap_drop=["ALL"],
            security_opt=["no-new-privileges:true"],
            privileged=False,
            devices=[],
            ipc_mode="private",
            mem_limit=mem_limit,
            memswap_limit=mem_limit,
            pids_limit=pids_limit,
            user="sandbox",
            tmpfs=tmpfs,
            environment=environment,
            stdin_open=True,
            detach=True,
            auto_remove=False,
            labels={
                "shadowlens.managed": "true",
                "deepaudit.managed": "true",
                "deepaudit.ephemeral": "true",
                "shadowlens.role": role,
            },
        )
        container.start()
        _send_job_stdin(container, job_bytes)
        container.wait(timeout=wait_timeout)
        stdout_text = _decode_bounded_logs(container.logs(stdout=True, stderr=False))
        stderr_text = _decode_bounded_logs(container.logs(stdout=False, stderr=True))
        return stdout_text, stderr_text, None
    except Exception as exc:
        return "", "", _sanitize_text(str(exc), MAX_ERROR_LEN)
    finally:
        if container is not None:
            try:
                container.remove(force=True)
            except (NotFound, DockerException, OSError, TimeoutError, RuntimeError):
                logger.debug(
                    "Ignoring error while removing native verifier container",
                    exc_info=True,
                )
        if engine is not None:
            with suppress(Exception):
                engine.close()


def _native_result_from_probe(
    *,
    mode: str,
    image: str,
    stdout_text: str,
    stderr_text: str,
    run_error: str | None,
    elapsed_ms: float,
) -> NativeProofResult:
    if run_error is not None:
        return NativeProofResult(
            verified=False,
            tier=NOT_VERIFIED,
            mode=mode,
            stderr_preview=_sanitize_text(stderr_text),
            stdout_preview=_sanitize_text(stdout_text),
            elapsed_ms=elapsed_ms,
            image=image,
            error=run_error,
        )

    parsed = _parse_last_json_object(stdout_text)
    if parsed is None:
        return NativeProofResult(
            verified=False,
            tier=NOT_VERIFIED,
            mode=mode,
            stdout_preview=_sanitize_text(stdout_text),
            stderr_preview=_sanitize_text(stderr_text),
            elapsed_ms=elapsed_ms,
            image=image,
            error="unparseable_probe_output" if stdout_text.strip() else "empty_probe_output",
        )

    triggered = bool(parsed.get("triggered", False))
    probe_stdout = parsed.get("stdout") if "stdout" in parsed else stdout_text
    probe_stderr = parsed.get("stderr") if "stderr" in parsed else stderr_text
    err_raw = parsed.get("error") or parsed.get("compile_error")
    err_msg = _sanitize_text(err_raw, MAX_ERROR_LEN) if err_raw else None
    if parsed.get("error") == "compile_failed" and parsed.get("compile_error"):
        err_msg = _sanitize_text(f"compile_failed: {parsed['compile_error']}", MAX_ERROR_LEN)

    witness_raw = parsed.get("trigger_input")
    return NativeProofResult(
        verified=triggered,
        tier=TIER_A_LIVE_VERIFIED if triggered else NOT_VERIFIED,
        mode=mode,
        sanitizer=_sanitize_text(parsed["sanitizer"], 64) if parsed.get("sanitizer") else None,
        error_type=_sanitize_text(parsed["error_type"], 128) if parsed.get("error_type") else None,
        crash_frames=_sanitize_frames(parsed.get("stack_frames")),
        witness_input=_sanitize_text(witness_raw, MAX_ERROR_LEN) if witness_raw is not None else None,
        stdout_preview=_sanitize_text(probe_stdout),
        stderr_preview=_sanitize_text(probe_stderr),
        elapsed_ms=elapsed_ms,
        image=image,
        error=err_msg,
    )


def _run_native_probe(
    job: Mapping[str, Any],
    *,
    timeout_s: float,
    role: str,
    docker_client_factory: Callable[[], Any] | None = None,
) -> tuple[str, str, str | None, float]:
    started = time.monotonic()
    stdout_text, stderr_text, run_error = _run_ephemeral_container(
        image=NATIVE_SANDBOX_IMAGE,
        command=NATIVE_PROBE_COMMAND,
        job=job,
        wait_timeout_s=timeout_s,
        role=role,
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
    elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
    return stdout_text, stderr_text, run_error, elapsed_ms


def _validate_source(source_code: str, field_name: str = "source_code") -> str:
    if not isinstance(source_code, str) or not source_code.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    if len(source_code.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise ValueError(f"{field_name} exceeds {MAX_SOURCE_BYTES} bytes")
    return source_code


def _validate_input_mode(input_mode: str) -> str:
    normalized = str(input_mode or "stdin").strip().lower()
    if normalized not in _VALID_INPUT_MODES:
        raise ValueError(f"Unsupported input_mode: {input_mode}")
    return normalized


def verify_c_cpp_memory_safety(
    source_code: str,
    *,
    language: str = "c",
    seeds: Sequence[str] | None = None,
    input_mode: str = "stdin",
    args: Sequence[str] | None = None,
    max_iters: int = 64,
    std: str | None = None,
    timeout_s: float = 20.0,
    docker_client_factory: Callable[[], Any] | None = None,
) -> NativeProofResult:
    """Compile and run C/C++ source with ASan+UBSan inside sandbox-native."""
    _validate_source(source_code)
    lang = str(language or "c").strip().lower()
    if lang not in _VALID_C_CPP_LANGS:
        raise ValueError(f"Unsupported C/C++ language: {language}")
    mode_input = _validate_input_mode(input_mode)
    bounded_timeout = _clamp_float(timeout_s, default=20.0, low=1.0, high=60.0)
    bounded_iters = _clamp_int(max_iters, default=64, low=1, high=MAX_ITERS)

    job: dict[str, Any] = {
        "mode": "c_cpp_asan",
        "source": source_code,
        "language": lang,
        "input_mode": mode_input,
        "seeds": [str(item) for item in seeds] if seeds is not None else [],
        "args": [str(item) for item in args] if args is not None else [],
        "max_iters": bounded_iters,
        "compile_timeout_s": min(45.0, max(5.0, bounded_timeout)),
        "total_timeout_s": bounded_timeout,
    }
    if std:
        job["std"] = str(std).strip().lower()

    stdout_text, stderr_text, run_error, elapsed_ms = _run_native_probe(
        job,
        timeout_s=bounded_timeout + 20.0,
        role="native_c_cpp_verifier",
        docker_client_factory=docker_client_factory,
    )
    return _native_result_from_probe(
        mode="c_cpp_asan",
        image=NATIVE_SANDBOX_IMAGE,
        stdout_text=stdout_text,
        stderr_text=stderr_text,
        run_error=run_error,
        elapsed_ms=elapsed_ms,
    )


def verify_rust_safety(
    source_code: str,
    *,
    seeds: Sequence[str] | None = None,
    input_mode: str = "stdin",
    args: Sequence[str] | None = None,
    timeout_s: float = 20.0,
    docker_client_factory: Callable[[], Any] | None = None,
) -> NativeProofResult:
    """Compile and run Rust source with overflow checks and backtraces inside sandbox-native."""
    _validate_source(source_code)
    mode_input = _validate_input_mode(input_mode)
    bounded_timeout = _clamp_float(timeout_s, default=20.0, low=1.0, high=60.0)

    job: dict[str, Any] = {
        "mode": "rust_check",
        "source": source_code,
        "input_mode": mode_input,
        "seeds": [str(item) for item in seeds] if seeds is not None else [],
        "args": [str(item) for item in args] if args is not None else [],
        "compile_timeout_s": min(45.0, max(5.0, bounded_timeout)),
        "total_timeout_s": bounded_timeout,
    }
    stdout_text, stderr_text, run_error, elapsed_ms = _run_native_probe(
        job,
        timeout_s=bounded_timeout + 25.0,
        role="native_rust_verifier",
        docker_client_factory=docker_client_factory,
    )
    return _native_result_from_probe(
        mode="rust_check",
        image=NATIVE_SANDBOX_IMAGE,
        stdout_text=stdout_text,
        stderr_text=stderr_text,
        run_error=run_error,
        elapsed_ms=elapsed_ms,
    )


def _is_monotonic_growth(timings_ms: Sequence[float | None]) -> bool:
    numeric = [
        float(val) for val in timings_ms if isinstance(val, (int, float)) and not isinstance(val, bool)
    ]
    if len(numeric) < 2:
        return False
    return numeric[-1] > numeric[0] and all(b >= a for a, b in zip(numeric, numeric[1:], strict=False))


def _compute_growth_ratio(
    lengths: Sequence[int],
    timings_ms: Sequence[float | None],
    timed_out_at: int | None,
    per_length_timeout_s: float,
) -> float:
    growth_ratio = 1.0
    prev_ms: float | None = None
    for idx, current_ms in enumerate(timings_ms):
        if current_ms is None:
            if idx < len(lengths) and timed_out_at == lengths[idx]:
                timeout_ms = per_length_timeout_s * 1000.0
                base_ms = max(prev_ms, 0.05) if prev_ms is not None else 0.05
                growth_ratio = max(growth_ratio, timeout_ms / base_ms)
            break
        if prev_ms is not None:
            growth_ratio = max(growth_ratio, current_ms / max(prev_ms, 0.05))
        prev_ms = current_ms
    return round(growth_ratio, 3)


def _run_redos_subprocess(
    *,
    pattern: str,
    pump: str,
    prefix: str,
    suffix: str,
    lengths: list[int],
    match_func: str,
    per_length_timeout_s: float,
    total_timeout_s: float,
) -> dict[str, Any]:
    workdir = Path(tempfile.mkdtemp(prefix="sl_redos_"))
    try:
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": str(workdir),
            "TMPDIR": str(workdir),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        }
        timings_ms: list[float | None] = []
        timed_out_at: int | None = None
        deadline = time.monotonic() + total_timeout_s

        for length in lengths:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out_at = length
                timings_ms.append(None)
                break
            candidate = f"{prefix}{pump * length}{suffix}"
            child_job = json.dumps(
                {"pattern": pattern, "match_func": match_func, "candidate": candidate}
            )
            try:
                proc = subprocess.run(
                    [sys.executable, "-I", "-c", _REDOS_CHILD_CODE],
                    cwd=str(workdir),
                    env=env,
                    input=child_job,
                    capture_output=True,
                    text=True,
                    timeout=min(per_length_timeout_s, remaining),
                    check=False,
                )
            except subprocess.TimeoutExpired:
                timed_out_at = length
                timings_ms.append(None)
                break
            if proc.returncode != 0:
                raise RuntimeError(
                    f"redos_worker_failed:{_sanitize_text(proc.stderr or proc.stdout, 200)}"
                )
            payload = json.loads((proc.stdout or "").strip().splitlines()[-1])
            timings_ms.append(round(float(payload["elapsed_ms"]), 3))

        growth_ratio = _compute_growth_ratio(lengths, timings_ms, timed_out_at, per_length_timeout_s)
        numeric = [val for val in timings_ms if val is not None]
        catastrophic = timed_out_at is not None
        if not catastrophic and len(numeric) >= 2:
            overall_ratio = numeric[-1] / max(numeric[0], 0.1)
            if (numeric[-1] >= 20.0 and growth_ratio >= 4.0) or (
                numeric[-1] >= 50.0 and overall_ratio >= 20.0
            ):
                catastrophic = True

        return {
            "mode": "redos_probe",
            "lengths": lengths,
            "timings_ms": timings_ms,
            "timed_out_at": timed_out_at,
            "growth_ratio": growth_ratio,
            "catastrophic": catastrophic,
            "triggered": catastrophic,
            "error": None,
        }
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def verify_redos_backtracking(
    pattern: str,
    *,
    pump: str = "a",
    prefix: str = "",
    suffix: str = "!",
    lengths: Sequence[int] = (14, 18, 22, 26),
    match_func: str = "match",
    per_length_timeout_s: float = 1.0,
    total_timeout_s: float = 12.0,
    docker_client_factory: Callable[[], Any] | None = None,
    use_docker: bool = True,
) -> NativeProofResult:
    """Measure regex backtracking growth and confirm catastrophic superlinear blowup."""
    if not isinstance(pattern, str) or not pattern:
        raise ValueError("pattern must be a non-empty string")
    if len(pattern) > MAX_PATTERN_LEN:
        raise ValueError(f"pattern exceeds {MAX_PATTERN_LEN} characters")
    try:
        re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"Invalid regex pattern: {exc}") from exc

    norm_pump = str(pump)[:MAX_PUMP_LEN]
    if not norm_pump:
        raise ValueError("pump must be non-empty")
    norm_prefix = str(prefix)[:MAX_PUMP_LEN]
    norm_suffix = str(suffix)[:MAX_PUMP_LEN]
    norm_func = str(match_func or "match").strip().lower()
    if norm_func not in _VALID_MATCH_FUNCS:
        raise ValueError(f"Unsupported match_func: {match_func}")

    norm_lengths = sorted(
        {
            _clamp_int(item, default=0, low=1, high=MAX_REDOS_LEN)
            for item in list(lengths)[:MAX_LENGTHS]
        }
    )
    norm_lengths = [item for item in norm_lengths if item > 0]
    if not norm_lengths:
        raise ValueError("lengths must contain at least one positive integer")

    per_timeout = _clamp_float(per_length_timeout_s, default=1.0, low=0.05, high=5.0)
    total_timeout = _clamp_float(total_timeout_s, default=12.0, low=0.5, high=45.0)

    started = time.monotonic()
    image = NATIVE_SANDBOX_IMAGE if use_docker else "local-subprocess"
    stdout_text = ""
    stderr_text = ""
    run_error: str | None = None
    parsed: dict[str, Any] | None = None

    if use_docker:
        job = {
            "mode": "redos_probe",
            "pattern": pattern,
            "pump": norm_pump,
            "prefix": norm_prefix,
            "suffix": norm_suffix,
            "lengths": norm_lengths,
            "match_func": norm_func,
            "per_length_timeout_s": per_timeout,
            "total_timeout_s": total_timeout,
        }
        stdout_text, stderr_text, run_error, elapsed_ms = _run_native_probe(
            job,
            timeout_s=total_timeout + 5.0,
            role="native_redos_verifier",
            docker_client_factory=docker_client_factory,
        )
        if run_error is None:
            parsed = _parse_last_json_object(stdout_text)
    else:
        try:
            parsed = _run_redos_subprocess(
                pattern=pattern,
                pump=norm_pump,
                prefix=norm_prefix,
                suffix=norm_suffix,
                lengths=norm_lengths,
                match_func=norm_func,
                per_length_timeout_s=per_timeout,
                total_timeout_s=total_timeout,
            )
            stdout_text = json.dumps(parsed, ensure_ascii=True)
        except Exception as exc:
            run_error = _sanitize_text(str(exc), MAX_ERROR_LEN)
        elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)

    if run_error is not None or parsed is None:
        return NativeProofResult(
            verified=False,
            tier=NOT_VERIFIED,
            mode="redos_probe",
            stdout_preview=_sanitize_text(stdout_text),
            stderr_preview=_sanitize_text(stderr_text),
            elapsed_ms=elapsed_ms,
            image=image,
            error=run_error or ("unparseable_probe_output" if stdout_text.strip() else "empty_probe_output"),
        )

    if parsed.get("error"):
        return NativeProofResult(
            verified=False,
            tier=NOT_VERIFIED,
            mode="redos_probe",
            stdout_preview=_sanitize_text(stdout_text),
            stderr_preview=_sanitize_text(stderr_text),
            elapsed_ms=elapsed_ms,
            image=image,
            error=_sanitize_text(parsed["error"], MAX_ERROR_LEN),
        )

    curve_lengths = [int(item) for item in list(parsed.get("lengths") or norm_lengths)]
    raw_timings = list(parsed.get("timings_ms") or [])
    timings_ms: list[float | None] = [
        round(float(val), 3)
        if isinstance(val, (int, float)) and not isinstance(val, bool)
        else None
        for val in raw_timings
    ]
    timed_out_at_raw = parsed.get("timed_out_at")
    timed_out_at = (
        int(timed_out_at_raw)
        if isinstance(timed_out_at_raw, int) and not isinstance(timed_out_at_raw, bool)
        else None
    )
    raw_ratio = parsed.get("growth_ratio")
    growth_ratio = (
        round(float(raw_ratio), 3)
        if isinstance(raw_ratio, (int, float)) and not isinstance(raw_ratio, bool)
        else _compute_growth_ratio(curve_lengths, timings_ms, timed_out_at, per_timeout)
    )
    numeric = [val for val in timings_ms if val is not None]
    max_ms = max(numeric) if numeric else 0.0
    catastrophic = (
        bool(parsed.get("catastrophic", False))
        or (growth_ratio >= 4.0 and max_ms >= 120.0)
        or (timed_out_at is not None and _is_monotonic_growth(timings_ms))
    )
    timing_curve: dict[str, Any] = {
        "lengths": curve_lengths,
        "timings_ms": timings_ms,
        "timed_out_at": timed_out_at,
        "growth_ratio": growth_ratio,
        "catastrophic": catastrophic,
    }
    witness_len = timed_out_at if timed_out_at is not None else curve_lengths[-1]
    witness = _sanitize_text(f"{norm_prefix}{norm_pump * witness_len}{norm_suffix}", MAX_ERROR_LEN)

    return NativeProofResult(
        verified=catastrophic,
        tier=TIER_A_LIVE_VERIFIED if catastrophic else NOT_VERIFIED,
        mode="redos_probe",
        sanitizer="redos_timing" if catastrophic else None,
        error_type="catastrophic-backtracking" if catastrophic else None,
        witness_input=witness if catastrophic else None,
        timing_curve=timing_curve,
        stdout_preview=_sanitize_text(stdout_text),
        stderr_preview=_sanitize_text(stderr_text),
        elapsed_ms=elapsed_ms,
        image=image,
        error=None,
    )


def _extract_go_race_frames(combined_text: str) -> list[str]:
    frames: list[str] = []
    for line in combined_text.splitlines():
        if _GO_RACE_FRAME_RE.match(line):
            frames.append(_sanitize_text(line.strip(), MAX_ERROR_LEN))
            if len(frames) >= MAX_FRAMES:
                break
    return frames


def verify_go_data_race(
    go_test_source: str,
    *,
    go_mod: str | None = None,
    timeout_s: float = 30.0,
    docker_client_factory: Callable[[], Any] | None = None,
) -> NativeProofResult:
    """Run ``go test -race -v ./...`` inside an isolated ``sandbox-jvm-go`` container."""
    _validate_source(go_test_source, field_name="go_test_source")
    mod_content = _DEFAULT_GO_MOD if go_mod is None else go_mod
    if not isinstance(mod_content, str) or not mod_content.strip():
        raise ValueError("go_mod must be a non-empty string when provided")
    if len(mod_content.encode("utf-8")) > MAX_GO_MOD_BYTES:
        raise ValueError(f"go_mod exceeds {MAX_GO_MOD_BYTES} bytes")

    bounded_timeout = _clamp_float(timeout_s, default=30.0, low=1.0, high=120.0)
    job = {
        "go_test_source": go_test_source,
        "go_mod": mod_content,
        "timeout_s": bounded_timeout,
    }
    started = time.monotonic()
    stdout_text, stderr_text, run_error = _run_ephemeral_container(
        image=GO_SANDBOX_IMAGE,
        command=("python3", "-c", _GO_RACE_DRIVER_CODE),
        job=job,
        wait_timeout_s=bounded_timeout + 15.0,
        role="native_go_race_verifier",
        mem_limit="1g",
        pids_limit=256,
        tmpfs={
            "/tmp": "rw,exec,nosuid,nodev,mode=1777,size=256m",
            "/home/sandbox": "rw,exec,nosuid,nodev,mode=0700,uid=1000,gid=1000,size=128m",
        },
        environment={
            "PATH": "/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin",
            "HOME": "/home/sandbox",
            "GOPATH": "/tmp/go",
            "GOCACHE": "/tmp/go-build",
            "GOMODCACHE": "/tmp/go-mod",
            "GOMAXPROCS": "2",
            "CGO_ENABLED": "1",
            "TMPDIR": "/tmp",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUNBUFFERED": "1",
        },
        docker_client_factory=docker_client_factory,
    )
    elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)

    if run_error is not None:
        return NativeProofResult(
            verified=False,
            tier=NOT_VERIFIED,
            mode="go_race",
            stdout_preview=_sanitize_text(stdout_text),
            stderr_preview=_sanitize_text(stderr_text),
            elapsed_ms=elapsed_ms,
            image=GO_SANDBOX_IMAGE,
            error=run_error,
        )

    parsed = _parse_last_json_object(stdout_text)
    if parsed is not None:
        go_stdout = str(parsed.get("stdout") or "")
        go_stderr = str(parsed.get("stderr") or "")
        err_msg = _sanitize_text(parsed["error"], MAX_ERROR_LEN) if parsed.get("error") else None
        combined = f"{go_stdout}\n{go_stderr}"
        race_detected = bool(parsed.get("race_detected", False)) or (_GO_RACE_BANNER in combined)
    else:
        go_stdout = stdout_text
        go_stderr = stderr_text
        err_msg = None
        combined = f"{go_stdout}\n{go_stderr}"
        race_detected = _GO_RACE_BANNER in combined

    frames = _extract_go_race_frames(combined) if race_detected else []
    return NativeProofResult(
        verified=race_detected,
        tier=TIER_A_LIVE_VERIFIED if race_detected else NOT_VERIFIED,
        mode="go_race",
        sanitizer="go_race" if race_detected else None,
        error_type="data-race" if race_detected else None,
        crash_frames=frames,
        stdout_preview=_sanitize_text(go_stdout),
        stderr_preview=_sanitize_text(go_stderr),
        elapsed_ms=elapsed_ms,
        image=GO_SANDBOX_IMAGE,
        error=err_msg,
    )
