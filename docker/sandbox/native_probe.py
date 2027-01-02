#!/usr/bin/env python3
"""Isolated native sanitizer, Rust panic, and ReDoS probe for deepaudit/sandbox-native.

Reads ONE newline-terminated JSON job (<= 256 KiB) from stdin via
``sys.stdin.buffer.readline`` (never ``sys.stdin.read()``, because Docker Desktop
``attach_socket`` + ``SHUT_WR`` does not reliably deliver EOF) and writes ONE
JSON result line to stdout.

Supported modes:
- ``c_cpp_asan``: compiles C/C++ ``source`` in ``/tmp/sl_native_<rand>`` with
  ASan/UBSan and runs seed plus bounded deterministic mutations.
  Input fields: ``source``, ``language`` ("c" | "cpp"), ``std`` (allowlisted),
  ``args`` (list[str]), ``seeds`` (list[str]), ``input_mode`` ("stdin" | "argv"),
  ``max_iters`` (1..64), ``compile_timeout_s``, ``run_timeout_s``, ``total_timeout_s``.
- ``rust_check``: compiles Rust ``source`` in ``/tmp/sl_native_<rand>`` with
  ``rustc`` (binary or ``--test``) and detects panics, OOB, integer overflow, or aborts.
  Input fields: ``source``, ``args``, ``seeds``, ``input_mode``,
  ``compile_timeout_s``, ``run_timeout_s``, ``total_timeout_s``.
- ``redos_probe``: evaluates regex ``pattern`` against ``prefix + pump * n + suffix``
  for each ``n`` in ``lengths`` in an isolated Python subprocess with a hard timeout.
  Input fields: ``pattern``, ``pump``, ``prefix``, ``suffix``, ``lengths``,
  ``match_func`` ("search" | "match" | "fullmatch"), ``per_length_timeout_s``,
  ``total_timeout_s``.
- ``libfuzzer_c_cpp``: compiles C/C++ ``source_code`` with Clang libFuzzer + ASan/UBSan
  in ``/tmp/sl_native_<rand>``, runs coverage-guided fuzzing with optional seed corpus,
  and optionally minimizes any discovered crash artifact.
  Input fields: ``source_code``, ``language`` ("c" | "cpp"), ``seeds`` (list[str],
  UTF-8 or ``"hex:<bytes>"``), ``max_time_s`` (<= 15), ``max_runs`` (<= 200000),
  ``max_len`` (<= 4096), ``minimize`` (bool, default True), ``std`` (allowlisted).
"""

from __future__ import annotations

import json
import os
import re
import secrets
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

MAX_JOB_BYTES = 256 * 1024
MAX_SOURCE_BYTES = 128 * 1024
MAX_ITERS = 64
MAX_ARGS = 16
MAX_ARG_LEN = 1024
MAX_SEEDS = 16
MAX_SEED_LEN = 8192
MAX_FRAMES = 20
MAX_OUTPUT_LEN = 4096
MAX_PIPE_CAPTURE_BYTES = 256 * 1024
_PIPE_HEAD_BYTES = 64 * 1024
_PIPE_TAIL_BYTES = MAX_PIPE_CAPTURE_BYTES - _PIPE_HEAD_BYTES
MAX_SUMMARY_LEN = 512
MAX_PATTERN_LEN = 4096
MAX_LENGTHS = 12
MAX_REDOS_LEN = 20_000
MAX_PUMP_LEN = 256
MAX_FUZZ_TIME_S = 15.0
MAX_FUZZ_RUNS = 200_000
MAX_FUZZ_LEN = 4096
MAX_FUZZ_SEEDS = 32
MAX_MINIMIZE_TIME_S = 3
MAX_CRASH_PREVIEW_BYTES = 256
WORK_ROOT = "/tmp"
WORK_PREFIX = "sl_native_"

VALID_MODES = frozenset({"c_cpp_asan", "rust_check", "redos_probe", "libfuzzer_c_cpp"})
VALID_INPUT_MODES = frozenset({"stdin", "argv"})
VALID_MATCH_FUNCS = frozenset({"search", "match", "fullmatch"})
C_STDS = frozenset({"c89", "c99", "c11", "c17"})
CPP_STDS = frozenset({"c++11", "c++14", "c++17", "c++20", "c++23"})
CPP_ALIASES = frozenset({"cpp", "c++", "cc", "cxx"})
ASAN_EXIT_CODE = 77
UBSAN_EXIT_CODE = 78

_ASAN_ERROR_RE = re.compile(
    r"ERROR:\s+(?:AddressSanitizer|LeakSanitizer|UndefinedBehaviorSanitizer):\s*([^\n]+)"
)
_UBSAN_RUNTIME_RE = re.compile(r"(runtime error:\s*[^\n]+)")
_FRAME_RE = re.compile(r"^\s*#\d+\s+0x[0-9a-fA-F]+.*$")
_LF_STATS_EXEC_RE = re.compile(r"stat::number_of_executed_units:\s*(\d+)")
_LF_ITER_RE = re.compile(r"^#(\d+)\s+(?:INITED|NEW|REDUCE|PULSE|DONE|RELOAD)\b", re.M)
_LF_COV_RE = re.compile(r"\bcov:\s*(\d+)")
_LF_ERROR_RE = re.compile(r"ERROR:\s+libFuzzer:\s*([^\n]+)")
_ARTIFACT_PREFIXES: tuple[str, ...] = ("crash-", "oom-", "timeout-")
_RUST_FRAME_RE = re.compile(r"^\s*(?:\d+:\s+.*|at\s+\S+:\d+(?::\d+)?)$")
_RUST_PANIC_RE = re.compile(r"thread\s+'[^']*'\s+panicked at\s+([^\n]+)")
_RUST_ERR_KINDS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("index-out-of-bounds", re.compile(r"index out of bounds", re.I)),
    (
        "integer-overflow",
        re.compile(r"attempt to (?:add|subtract|multiply|divide|negate|shift).*overflow", re.I),
    ),
    (
        "divide-by-zero",
        re.compile(
            r"attempt to (?:divide by zero|calculate the remainder with a divisor of zero)", re.I
        ),
    ),
    ("null-or-unaligned", re.compile(r"misaligned pointer|null pointer dereference", re.I)),
    ("out-of-memory", re.compile(r"memory allocation of \d+ bytes failed", re.I)),
)

_DEFAULT_MUTATION_CORPUS: tuple[str, ...] = (
    "A" * 64,
    "A" * 256,
    "A" * 1024,
    "A" * 4096,
    "-1",
    "0",
    "2147483647",
    "2147483648",
    "4294967296",
    "%s%s%s%s",
    "../../../etc/passwd",
    "\n" * 64,
    " " * 128,
    "1" * 64,
    "",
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


def _truncate(value: Any, limit: int = MAX_OUTPUT_LEN) -> str:
    text = str(value) if value is not None else ""
    return text[:limit]


class _BoundedCapture:
    """Keep bounded head + tail bytes from a child pipe without unbounded RAM growth."""

    def __init__(
        self,
        *,
        head_limit: int = _PIPE_HEAD_BYTES,
        tail_limit: int = _PIPE_TAIL_BYTES,
    ) -> None:
        self._head_limit = head_limit
        self._tail_limit = tail_limit
        self._head = bytearray()
        self._tail = bytearray()
        self.truncated = False

    def append(self, chunk: bytes) -> None:
        if not chunk:
            return
        if len(self._head) < self._head_limit:
            take = min(len(chunk), self._head_limit - len(self._head))
            self._head.extend(chunk[:take])
            chunk = chunk[take:]
        if not chunk:
            return
        if self._tail_limit <= 0:
            self.truncated = True
            return
        if len(chunk) >= self._tail_limit:
            self.truncated = True
            self._tail = bytearray(chunk[-self._tail_limit :])
            return
        overflow = len(self._tail) + len(chunk) - self._tail_limit
        if overflow > 0:
            self.truncated = True
            del self._tail[:overflow]
        self._tail.extend(chunk)

    def getbytes(self) -> bytes:
        if not self.truncated:
            return bytes(self._head) + bytes(self._tail)
        return bytes(self._head) + b"\n...[truncated]...\n" + bytes(self._tail)


def _kill_process_group(proc: subprocess.Popen[Any]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        try:
            proc.kill()
        except OSError:
            pass


def _close_stream(sel: selectors.BaseSelector, stream: Any) -> None:
    if stream is None:
        return
    try:
        sel.unregister(stream)
    except (KeyError, ValueError):
        pass
    try:
        stream.close()
    except OSError:
        pass


def _run_bounded(
    cmd: list[str],
    *,
    cwd: str,
    env: dict[str, str],
    timeout: float,
    input_data: str | bytes | None = None,
    text: bool = True,
    max_capture_bytes: int = MAX_PIPE_CAPTURE_BYTES,
) -> subprocess.CompletedProcess[Any]:
    """Run an untrusted command with bounded pipe capture and SIGKILL on timeout."""
    head_limit = min(_PIPE_HEAD_BYTES, max_capture_bytes // 4)
    tail_limit = max(0, max_capture_bytes - head_limit)
    out_cap = _BoundedCapture(head_limit=head_limit, tail_limit=tail_limit)
    err_cap = _BoundedCapture(head_limit=head_limit, tail_limit=tail_limit)

    stdin_bytes: bytes | None = None
    if input_data is not None:
        stdin_bytes = input_data.encode("utf-8") if isinstance(input_data, str) else bytes(input_data)

    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=False,
        start_new_session=True,
    )
    sel = selectors.DefaultSelector()
    stdin_offset = 0
    stdin_view = memoryview(stdin_bytes) if stdin_bytes is not None else None
    deadline = time.monotonic() + max(0.05, float(timeout))
    exited_at: float | None = None

    def _finish_bytes(raw: bytes) -> str | bytes:
        return raw.decode("utf-8", errors="replace") if text else raw

    try:
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, data=("out", out_cap))
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stderr, selectors.EVENT_READ, data=("err", err_cap))
        if proc.stdin is not None:
            if not stdin_bytes:
                proc.stdin.close()
            else:
                os.set_blocking(proc.stdin.fileno(), False)
                sel.register(proc.stdin, selectors.EVENT_WRITE, data=("in", None))

        while sel.get_map():
            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                _kill_process_group(proc)
                # Bounded post-kill drain so detached setsid() grandchildren cannot hang us.
                drain_end = time.monotonic() + 0.2
                while sel.get_map() and time.monotonic() < drain_end:
                    for key, _ in sel.select(timeout=0.05):
                        kind, cap = key.data
                        if kind in ("out", "err") and cap is not None:
                            try:
                                chunk = os.read(key.fileobj.fileno(), 65536)  # type: ignore[union-attr]
                            except (BlockingIOError, OSError):
                                chunk = b""
                            if chunk:
                                cap.append(chunk)
                            else:
                                _close_stream(sel, key.fileobj)
                        else:
                            _close_stream(sel, key.fileobj)
                for key in list(sel.get_map().values()):
                    _close_stream(sel, key.fileobj)
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass
                exc = subprocess.TimeoutExpired(
                    cmd,
                    timeout,
                    output=_finish_bytes(out_cap.getbytes()),
                    stderr=_finish_bytes(err_cap.getbytes()),
                )
                raise exc

            if exited_at is None and proc.poll() is not None:
                exited_at = now
            if exited_at is not None and (now - exited_at) >= 0.25:
                break

            wait_s = min(remaining, 0.05 if exited_at is not None else 0.1)
            for key, _ in sel.select(timeout=wait_s):
                kind, cap = key.data
                if kind == "in" and stdin_view is not None:
                    try:
                        written = os.write(
                            key.fileobj.fileno(),  # type: ignore[union-attr]
                            stdin_view[stdin_offset : stdin_offset + 65536],
                        )
                        stdin_offset += written
                        if stdin_offset >= len(stdin_view):
                            _close_stream(sel, key.fileobj)
                    except BlockingIOError:
                        continue
                    except OSError:
                        _close_stream(sel, key.fileobj)
                elif cap is not None:
                    try:
                        chunk = os.read(key.fileobj.fileno(), 65536)  # type: ignore[union-attr]
                    except BlockingIOError:
                        continue
                    except OSError:
                        _close_stream(sel, key.fileobj)
                        continue
                    if not chunk:
                        _close_stream(sel, key.fileobj)
                    else:
                        cap.append(chunk)

        for key in list(sel.get_map().values()):
            _close_stream(sel, key.fileobj)

        wait_rem = max(0.05, deadline - time.monotonic())
        try:
            returncode = proc.wait(timeout=wait_rem)
        except subprocess.TimeoutExpired:
            _kill_process_group(proc)
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass
            raise subprocess.TimeoutExpired(
                cmd,
                timeout,
                output=_finish_bytes(out_cap.getbytes()),
                stderr=_finish_bytes(err_cap.getbytes()),
            ) from None
    finally:
        for key in list(sel.get_map().values()):
            _close_stream(sel, key.fileobj)
        sel.close()

    return subprocess.CompletedProcess(
        cmd,
        returncode,
        _finish_bytes(out_cap.getbytes()),
        _finish_bytes(err_cap.getbytes()),
    )


def _clamp_float(value: Any, default: float, low: float, high: float) -> float:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return default
    if num != num:
        return default
    return max(low, min(num, high))


def _clamp_int(value: Any, default: int, low: int, high: int) -> int:
    try:
        num = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(num, high))


def _signal_name(exit_code: int) -> str | None:
    if exit_code >= 0:
        return None
    sig = -exit_code
    try:
        return signal.Signals(sig).name
    except ValueError:
        return f"SIG{sig}"


def _make_workdir() -> Path:
    root = Path(WORK_ROOT)
    name = f"{WORK_PREFIX}{secrets.token_hex(8)}"
    workdir = Path(tempfile.mkdtemp(prefix=name, dir=str(root)))
    os.chmod(workdir, 0o700)
    return workdir


def _isolated_env(workdir: Path, *, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(workdir),
        "TMPDIR": str(workdir),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    if extra:
        env.update(extra)
    return env


def _normalize_args(raw_args: Any) -> list[str]:
    if not isinstance(raw_args, list):
        return []
    return [str(arg).replace("\x00", "")[:MAX_ARG_LEN] for arg in raw_args[:MAX_ARGS]]


def _normalize_seeds(raw_seeds: Any) -> list[str]:
    if not isinstance(raw_seeds, list) or not raw_seeds:
        return [""]
    return [str(seed)[:MAX_SEED_LEN] for seed in raw_seeds[:MAX_SEEDS]]


def _build_inputs(seeds: list[str], max_iters: int) -> list[str]:
    inputs: list[str] = []
    seen: set[str] = set()

    def _add(val: str) -> None:
        clipped = val[:MAX_SEED_LEN]
        if len(inputs) < max_iters and clipped not in seen:
            seen.add(clipped)
            inputs.append(clipped)

    for seed in seeds:
        _add(seed)
    if len(inputs) >= max_iters:
        return inputs

    base = seeds[0] if seeds else ""
    for item in _DEFAULT_MUTATION_CORPUS:
        _add(item)
    if base:
        for repeat in (2, 4, 8, 16, 64):
            _add(base * repeat)
        for pad in (32, 128, 512, 2048):
            _add(base + ("A" * pad))
        if len(base) > 1:
            _add(base[: len(base) // 2])
    return inputs or [""]


def _normalize_asan_type(detail: str) -> str:
    low = detail.strip().lower()
    if "double-free" in low:
        return "double-free"
    if "free on address which was not malloc" in low or "bad-free" in low:
        return "bad-free"
    token = detail.strip().split()[0] if detail.strip() else "address-sanitizer"
    return token.rstrip(":")


def _parse_sanitizer_output(
    stderr: str, exit_code: int
) -> tuple[str | None, str | None, str | None, list[str]]:
    frames = [line.strip() for line in stderr.splitlines() if _FRAME_RE.match(line)][:MAX_FRAMES]

    asan_match = _ASAN_ERROR_RE.search(stderr)
    if asan_match:
        detail = asan_match.group(1).strip()
        summary_line = f"ERROR: AddressSanitizer: {detail}"
        summary_match = re.search(r"SUMMARY:\s*([^\n]+)", stderr)
        if summary_match:
            summary_line = summary_match.group(1).strip()
        return "asan", _normalize_asan_type(detail), _truncate(summary_line, MAX_SUMMARY_LEN), frames

    ubsan_match = _UBSAN_RUNTIME_RE.search(stderr)
    if ubsan_match:
        runtime_line = ubsan_match.group(1).strip()
        parts = runtime_line.split(":", 2)
        error_type = f"runtime error: {parts[1].strip()}" if len(parts) >= 2 else "runtime error:"
        return (
            "ubsan",
            _truncate(error_type, 128),
            _truncate(runtime_line, MAX_SUMMARY_LEN),
            frames,
        )

    sig = _signal_name(exit_code)
    if sig is not None:
        return "signal", sig, f"terminated by {sig}", frames
    if exit_code == ASAN_EXIT_CODE:
        return "asan", "address-sanitizer", f"sanitizer exited with code {exit_code}", frames
    if exit_code == UBSAN_EXIT_CODE:
        return "ubsan", "runtime error:", f"ubsan exited with code {exit_code}", frames
    return None, None, None, []


def _parse_rust_output(
    stderr: str, stdout: str, exit_code: int
) -> tuple[str | None, str | None, str | None, list[str]]:
    combined = f"{stderr}\n{stdout}"
    frames = [line.strip() for line in stderr.splitlines() if _RUST_FRAME_RE.match(line)][
        :MAX_FRAMES
    ]

    panic_match = _RUST_PANIC_RE.search(combined)
    if panic_match:
        summary = panic_match.group(0).strip()
        error_type = "panic"
        for label, pattern in _RUST_ERR_KINDS:
            if pattern.search(combined):
                error_type = label
                break
        return "rust_panic", error_type, _truncate(summary, MAX_SUMMARY_LEN), frames

    for label, pattern in _RUST_ERR_KINDS:
        if pattern.search(combined):
            return "rust_panic", label, _truncate(label, MAX_SUMMARY_LEN), frames

    sig = _signal_name(exit_code)
    if sig is not None:
        return "signal", sig, f"terminated by {sig}", frames
    return None, None, None, []


def _emit_error(mode: str, message: str) -> dict[str, Any]:
    return {
        "mode": _truncate(mode, 64),
        "triggered": False,
        "error": _truncate(message, MAX_SUMMARY_LEN),
    }


def _select_c_cpp_compiler(is_cpp: bool) -> str:
    candidates = ("clang++", "g++") if is_cpp else ("clang", "gcc")
    for name in candidates:
        if shutil.which(name):
            return name
    raise RuntimeError(f"no_compiler_available:{'/'.join(candidates)}")


def _run_c_cpp_asan(job: dict[str, Any]) -> dict[str, Any]:
    source = job.get("source")
    if not isinstance(source, str) or not source.strip():
        raise ValueError("missing_source")
    if len(source.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise ValueError("source_too_large")

    lang = str(job.get("language") or "c").strip().lower()
    is_cpp = lang in CPP_ALIASES
    suffix = ".cpp" if is_cpp else ".c"
    std = str(job.get("std") or "").strip().lower()
    allowed_stds = CPP_STDS if is_cpp else C_STDS
    if std and std not in allowed_stds:
        raise ValueError(f"unsupported_std:{std}")

    input_mode = str(job.get("input_mode") or "stdin").strip().lower()
    if input_mode not in VALID_INPUT_MODES:
        raise ValueError(f"unsupported_input_mode:{input_mode}")

    args = _normalize_args(job.get("args"))
    seeds = _normalize_seeds(job.get("seeds"))
    max_iters = _clamp_int(job.get("max_iters"), default=16, low=1, high=MAX_ITERS)
    compile_timeout_s = _clamp_float(job.get("compile_timeout_s"), default=20.0, low=1.0, high=45.0)
    run_timeout_s = _clamp_float(job.get("run_timeout_s"), default=2.0, low=0.1, high=15.0)
    total_timeout_s = _clamp_float(job.get("total_timeout_s"), default=20.0, low=0.5, high=60.0)

    compiler = _select_c_cpp_compiler(is_cpp)
    workdir = _make_workdir()
    try:
        src_path = workdir / f"target{suffix}"
        bin_path = workdir / "target"
        src_path.write_text(source, encoding="utf-8")

        compile_cmd = [
            compiler,
            "-O1",
            "-g",
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=undefined",
            "-fno-omit-frame-pointer",
        ]
        if std:
            compile_cmd.append(f"-std={std}")
        compile_cmd.extend(["-o", str(bin_path), str(src_path)])

        compile_proc = _run_bounded(
            compile_cmd,
            cwd=str(workdir),
            env=_isolated_env(workdir),
            timeout=compile_timeout_s,
            text=True,
        )
        if compile_proc.returncode != 0 or not bin_path.is_file():
            return {
                "mode": "c_cpp_asan",
                "compiled": False,
                "compiler": compiler,
                "compile_error": _truncate(compile_proc.stderr or compile_proc.stdout),
                "triggered": False,
                "sanitizer": None,
                "error_type": None,
                "summary": None,
                "stack_frames": [],
                "iterations_run": 0,
                "trigger_input": None,
                "exit_code": compile_proc.returncode,
                "stdout": "",
                "stderr": "",
                "error": "compile_failed",
            }

        run_env = _isolated_env(
            workdir,
            extra={
                "ASAN_OPTIONS": (
                    f"detect_leaks=0:symbolize=1:abort_on_error=0:halt_on_error=1:"
                    f"exitcode={ASAN_EXIT_CODE}"
                ),
                "UBSAN_OPTIONS": f"print_stacktrace=1:halt_on_error=1:exitcode={UBSAN_EXIT_CODE}",
            },
        )
        inputs = _build_inputs(seeds, max_iters)
        deadline = time.monotonic() + total_timeout_s
        iterations_run = 0
        last_stdout = ""
        last_stderr = ""
        last_exit: int | None = None

        for payload in inputs:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            cmd = [str(bin_path), *args]
            stdin_data: str | None = payload
            if input_mode == "argv":
                if "\x00" in payload:
                    continue
                cmd.append(payload)
                stdin_data = ""
            iterations_run += 1
            try:
                proc = _run_bounded(
                    cmd,
                    cwd=str(workdir),
                    env=run_env,
                    input_data=stdin_data,
                    timeout=min(run_timeout_s, remaining),
                    text=True,
                )
            except subprocess.TimeoutExpired:
                last_exit = None
                continue

            last_exit = proc.returncode
            last_stdout = proc.stdout or ""
            last_stderr = proc.stderr or ""
            sanitizer, error_type, summary, frames = _parse_sanitizer_output(
                last_stderr, proc.returncode
            )
            if sanitizer is not None:
                return {
                    "mode": "c_cpp_asan",
                    "compiled": True,
                    "compiler": compiler,
                    "compile_error": None,
                    "triggered": True,
                    "sanitizer": sanitizer,
                    "error_type": error_type,
                    "summary": summary,
                    "stack_frames": frames,
                    "iterations_run": iterations_run,
                    "trigger_input": _truncate(payload, MAX_SUMMARY_LEN),
                    "exit_code": proc.returncode,
                    "stdout": _truncate(last_stdout),
                    "stderr": _truncate(last_stderr),
                    "error": None,
                }

        return {
            "mode": "c_cpp_asan",
            "compiled": True,
            "compiler": compiler,
            "compile_error": None,
            "triggered": False,
            "sanitizer": None,
            "error_type": None,
            "summary": None,
            "stack_frames": [],
            "iterations_run": iterations_run,
            "trigger_input": None,
            "exit_code": last_exit,
            "stdout": _truncate(last_stdout),
            "stderr": _truncate(last_stderr),
            "error": None,
        }
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _run_rust_check(job: dict[str, Any]) -> dict[str, Any]:
    source = job.get("source")
    if not isinstance(source, str) or not source.strip():
        raise ValueError("missing_source")
    if len(source.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise ValueError("source_too_large")

    input_mode = str(job.get("input_mode") or "stdin").strip().lower()
    if input_mode not in VALID_INPUT_MODES:
        raise ValueError(f"unsupported_input_mode:{input_mode}")

    if not shutil.which("rustc"):
        raise RuntimeError("no_compiler_available:rustc")

    args = _normalize_args(job.get("args"))
    seeds = _normalize_seeds(job.get("seeds"))
    compile_timeout_s = _clamp_float(job.get("compile_timeout_s"), default=25.0, low=1.0, high=45.0)
    run_timeout_s = _clamp_float(job.get("run_timeout_s"), default=3.0, low=0.1, high=15.0)
    total_timeout_s = _clamp_float(job.get("total_timeout_s"), default=20.0, low=0.5, high=60.0)

    has_main = bool(re.search(r"\bfn\s+main\s*\(", source))
    has_test = bool(re.search(r"#\[\s*test\s*\]", source))
    is_test_mode = not has_main and has_test

    workdir = _make_workdir()
    try:
        src_path = workdir / "target.rs"
        bin_path = workdir / "target"
        src_path.write_text(source, encoding="utf-8")

        compile_cmd = [
            "rustc",
            "-C",
            "debuginfo=2",
            "-C",
            "overflow-checks=yes",
        ]
        if is_test_mode:
            compile_cmd.append("--test")
        compile_cmd.extend(["-o", str(bin_path), str(src_path)])

        compile_proc = _run_bounded(
            compile_cmd,
            cwd=str(workdir),
            env=_isolated_env(workdir),
            timeout=compile_timeout_s,
            text=True,
        )
        if compile_proc.returncode != 0 or not bin_path.is_file():
            return {
                "mode": "rust_check",
                "compiled": False,
                "compiler": "rustc",
                "compile_error": _truncate(compile_proc.stderr or compile_proc.stdout),
                "triggered": False,
                "sanitizer": None,
                "error_type": None,
                "summary": None,
                "stack_frames": [],
                "iterations_run": 0,
                "trigger_input": None,
                "exit_code": compile_proc.returncode,
                "stdout": "",
                "stderr": "",
                "error": "compile_failed",
            }

        run_env = _isolated_env(workdir, extra={"RUST_BACKTRACE": "1"})
        inputs = [""] if is_test_mode else seeds
        deadline = time.monotonic() + total_timeout_s
        iterations_run = 0
        last_stdout = ""
        last_stderr = ""
        last_exit: int | None = None

        for payload in inputs:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            cmd = [str(bin_path), *args]
            stdin_data: str | None = payload
            if not is_test_mode and input_mode == "argv":
                if "\x00" in payload:
                    continue
                cmd.append(payload)
                stdin_data = ""
            iterations_run += 1
            try:
                proc = _run_bounded(
                    cmd,
                    cwd=str(workdir),
                    env=run_env,
                    input_data=stdin_data,
                    timeout=min(run_timeout_s, remaining),
                    text=True,
                )
            except subprocess.TimeoutExpired:
                last_exit = None
                continue

            last_exit = proc.returncode
            last_stdout = proc.stdout or ""
            last_stderr = proc.stderr or ""
            sanitizer, error_type, summary, frames = _parse_rust_output(
                last_stderr, last_stdout, proc.returncode
            )
            if sanitizer is not None:
                return {
                    "mode": "rust_check",
                    "compiled": True,
                    "compiler": "rustc",
                    "compile_error": None,
                    "triggered": True,
                    "sanitizer": sanitizer,
                    "error_type": error_type,
                    "summary": summary,
                    "stack_frames": frames,
                    "iterations_run": iterations_run,
                    "trigger_input": None if is_test_mode else _truncate(payload, MAX_SUMMARY_LEN),
                    "exit_code": proc.returncode,
                    "stdout": _truncate(last_stdout),
                    "stderr": _truncate(last_stderr),
                    "error": None,
                }

        return {
            "mode": "rust_check",
            "compiled": True,
            "compiler": "rustc",
            "compile_error": None,
            "triggered": False,
            "sanitizer": None,
            "error_type": None,
            "summary": None,
            "stack_frames": [],
            "iterations_run": iterations_run,
            "trigger_input": None,
            "exit_code": last_exit,
            "stdout": _truncate(last_stdout),
            "stderr": _truncate(last_stderr),
            "error": None,
        }
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _decode_fuzz_seed(raw_seed: Any, max_len: int) -> bytes:
    if isinstance(raw_seed, str):
        if raw_seed.startswith("hex:"):
            try:
                data = bytes.fromhex(raw_seed[4:].strip())
            except ValueError as exc:
                raise ValueError("invalid_hex_seed") from exc
        else:
            data = raw_seed.encode("utf-8", errors="replace")
    else:
        data = str(raw_seed).encode("utf-8", errors="replace")
    return data[:max_len]


def _safe_ascii_preview(data: bytes, max_bytes: int = MAX_CRASH_PREVIEW_BYTES) -> str:
    clipped = data[:max_bytes]
    parts: list[str] = []
    for byte in clipped:
        if byte == 0x5C:
            parts.append("\\\\")
        elif 32 <= byte <= 126:
            parts.append(chr(byte))
        elif byte == 0x0A:
            parts.append("\\n")
        elif byte == 0x0D:
            parts.append("\\r")
        elif byte == 0x09:
            parts.append("\\t")
        else:
            parts.append(f"\\x{byte:02x}")
    if len(data) > max_bytes:
        parts.append("...")
    return "".join(parts)


def _decode_proc_stream(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", errors="replace")
    return value


def _parse_libfuzzer_stats(stderr: str) -> tuple[int, int]:
    executions = 0
    for match in _LF_STATS_EXEC_RE.finditer(stderr):
        executions = max(executions, int(match.group(1)))
    for match in _LF_ITER_RE.finditer(stderr):
        executions = max(executions, int(match.group(1)))
    coverage_edges = 0
    for match in _LF_COV_RE.finditer(stderr):
        coverage_edges = max(coverage_edges, int(match.group(1)))
    return executions, coverage_edges


def _find_crash_artifact(workdir: Path) -> Path | None:
    for prefix in _ARTIFACT_PREFIXES:
        matches = sorted(
            path
            for path in workdir.iterdir()
            if path.is_file() and path.name.startswith(prefix)
        )
        if matches:
            return matches[0]
    return None


def _parse_libfuzzer_failure(
    stderr: str, exit_code: int, artifact: Path | None
) -> tuple[str | None, str | None, list[str]]:
    sanitizer, error_type, _summary, frames = _parse_sanitizer_output(stderr, exit_code)
    if sanitizer in ("asan", "ubsan"):
        return sanitizer, error_type, frames

    if artifact is not None:
        if artifact.name.startswith("oom-"):
            return "libfuzzer", "out-of-memory", frames
        if artifact.name.startswith("timeout-"):
            return "libfuzzer", "timeout", frames

    if sanitizer == "signal":
        return sanitizer, error_type, frames

    lf_match = _LF_ERROR_RE.search(stderr)
    if lf_match:
        detail = lf_match.group(1).strip().lower()
        if "out-of-memory" in detail:
            err_kind = "out-of-memory"
        elif "timeout" in detail:
            err_kind = "timeout"
        elif "deadly signal" in detail:
            err_kind = "deadly-signal"
        else:
            err_kind = _truncate(detail.split("(")[0].strip() or "crash", 128)
        return "libfuzzer", err_kind, frames

    if artifact is not None:
        return "libfuzzer", "crash", frames
    return None, None, frames


def _run_libfuzzer_c_cpp(job: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    source = job.get("source_code")
    if not isinstance(source, str) or not source.strip():
        raise ValueError("missing_source_code")
    if len(source.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise ValueError("source_too_large")

    lang = str(job.get("language") or "c").strip().lower()
    is_cpp = lang in CPP_ALIASES
    suffix = ".cpp" if is_cpp else ".c"
    std = str(job.get("std") or "").strip().lower()
    allowed_stds = CPP_STDS if is_cpp else C_STDS
    if std and std not in allowed_stds:
        raise ValueError(f"unsupported_std:{std}")

    compiler = "clang++" if is_cpp else "clang"
    if not shutil.which(compiler):
        raise RuntimeError(f"no_compiler_available:{compiler}")

    max_time_s = _clamp_float(job.get("max_time_s"), default=6.0, low=0.5, high=MAX_FUZZ_TIME_S)
    max_time_int = max(1, int(round(max_time_s)))
    max_runs = _clamp_int(job.get("max_runs"), default=50_000, low=1, high=MAX_FUZZ_RUNS)
    max_len = _clamp_int(job.get("max_len"), default=1024, low=1, high=MAX_FUZZ_LEN)
    minimize = bool(job.get("minimize", True))
    compile_timeout_s = _clamp_float(job.get("compile_timeout_s"), default=20.0, low=1.0, high=30.0)

    raw_seeds = job.get("seeds")
    decoded_seeds: list[bytes] = []
    if isinstance(raw_seeds, list):
        for item in raw_seeds[:MAX_FUZZ_SEEDS]:
            decoded_seeds.append(_decode_fuzz_seed(item, max_len))

    workdir = _make_workdir()
    try:
        src_path = workdir / f"fuzz_target{suffix}"
        bin_path = workdir / "fuzz_bin"
        corpus_dir = workdir / "corpus"
        corpus_dir.mkdir(mode=0o700, exist_ok=True)
        src_path.write_text(source, encoding="utf-8")

        for idx, seed_bytes in enumerate(decoded_seeds):
            (corpus_dir / f"seed_{idx}").write_bytes(seed_bytes)

        compile_cmd = [
            compiler,
            "-O1",
            "-g",
            "-fsanitize=fuzzer,address,undefined",
            "-fno-sanitize-recover=undefined",
            "-fno-omit-frame-pointer",
        ]
        if std:
            compile_cmd.append(f"-std={std}")
        compile_cmd.extend(["-o", str(bin_path), str(src_path)])

        compile_proc = _run_bounded(
            compile_cmd,
            cwd=str(workdir),
            env=_isolated_env(workdir),
            timeout=compile_timeout_s,
            text=True,
        )
        if compile_proc.returncode != 0 or not bin_path.is_file():
            return {
                "mode": "libfuzzer_c_cpp",
                "compiled": False,
                "compiler": compiler,
                "compile_error": _truncate(compile_proc.stderr or compile_proc.stdout),
                "triggered": False,
                "sanitizer": None,
                "error_type": None,
                "crash_input_hex": None,
                "crash_input_preview": None,
                "minimized_len": None,
                "original_len": None,
                "executions": 0,
                "coverage_edges": 0,
                "crash_frames": [],
                "stdout_preview": "",
                "stderr_preview": "",
                "elapsed_ms": round((time.monotonic() - started) * 1000.0, 2),
                "error": "compile_failed",
            }

        run_env = _isolated_env(
            workdir,
            extra={
                "ASAN_OPTIONS": f"detect_leaks=0:exitcode={ASAN_EXIT_CODE}",
                "UBSAN_OPTIONS": f"print_stacktrace=1:halt_on_error=1:exitcode={UBSAN_EXIT_CODE}",
            },
        )
        fuzz_cmd = [
            str(bin_path),
            f"-artifact_prefix={workdir}/",
            f"-max_total_time={max_time_int}",
            f"-runs={max_runs}",
            f"-max_len={max_len}",
            "-use_value_profile=1",
            "-print_final_stats=1",
            str(corpus_dir),
        ]
        try:
            run_proc = _run_bounded(
                fuzz_cmd,
                cwd=str(workdir),
                env=run_env,
                timeout=max_time_int + 10.0,
                text=False,
            )
            stdout_text = _decode_proc_stream(run_proc.stdout)
            stderr_text = _decode_proc_stream(run_proc.stderr)
            exit_code = run_proc.returncode
        except subprocess.TimeoutExpired as exc:
            stdout_text = _decode_proc_stream(exc.stdout)
            stderr_text = _decode_proc_stream(exc.stderr)
            exit_code = -signal.SIGKILL

        executions, coverage_edges = _parse_libfuzzer_stats(stderr_text)
        crash_artifact = _find_crash_artifact(workdir)
        sanitizer, error_type, frames = _parse_libfuzzer_failure(
            stderr_text, exit_code, crash_artifact
        )
        triggered = crash_artifact is not None or sanitizer is not None

        original_len: int | None = None
        minimized_len: int | None = None
        crash_input_hex: str | None = None
        crash_input_preview: str | None = None

        if crash_artifact is not None:
            original_bytes = crash_artifact.read_bytes()
            original_len = len(original_bytes)
            final_bytes = original_bytes
            if minimize:
                min_path = workdir / "min_crash"
                min_cmd = [
                    str(bin_path),
                    "-minimize_crash=1",
                    f"-exact_artifact_path={min_path}",
                    f"-max_total_time={MAX_MINIMIZE_TIME_S}",
                    str(crash_artifact),
                ]
                try:
                    _run_bounded(
                        min_cmd,
                        cwd=str(workdir),
                        env=run_env,
                        timeout=MAX_MINIMIZE_TIME_S + 4.0,
                        text=False,
                    )
                except subprocess.TimeoutExpired:
                    pass
                if min_path.is_file():
                    candidate_bytes = min_path.read_bytes()
                    if len(candidate_bytes) <= original_len:
                        final_bytes = candidate_bytes
            minimized_len = len(final_bytes)
            crash_input_hex = final_bytes[:MAX_FUZZ_LEN].hex()
            crash_input_preview = _safe_ascii_preview(final_bytes)

        if triggered and executions == 0:
            executions = 1

        return {
            "mode": "libfuzzer_c_cpp",
            "compiled": True,
            "compiler": compiler,
            "compile_error": None,
            "triggered": triggered,
            "sanitizer": sanitizer,
            "error_type": error_type,
            "crash_input_hex": crash_input_hex,
            "crash_input_preview": crash_input_preview,
            "minimized_len": minimized_len,
            "original_len": original_len,
            "executions": executions,
            "coverage_edges": coverage_edges,
            "crash_frames": frames,
            "stdout_preview": _truncate(stdout_text),
            "stderr_preview": _truncate(stderr_text),
            "elapsed_ms": round((time.monotonic() - started) * 1000.0, 2),
            "error": None,
        }
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _run_redos_probe(job: dict[str, Any]) -> dict[str, Any]:
    pattern = job.get("pattern")
    if not isinstance(pattern, str) or not pattern:
        raise ValueError("missing_pattern")
    if len(pattern) > MAX_PATTERN_LEN:
        raise ValueError("pattern_too_large")
    try:
        re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"invalid_regex:{exc}") from exc

    pump = str(job.get("pump") if job.get("pump") is not None else "a")[:MAX_PUMP_LEN]
    if not pump:
        raise ValueError("empty_pump")
    prefix = str(job.get("prefix") or "")[:MAX_PUMP_LEN]
    suffix = str(job.get("suffix") if job.get("suffix") is not None else "!")[:MAX_PUMP_LEN]

    match_func = str(job.get("match_func") or "search").strip().lower()
    if match_func not in VALID_MATCH_FUNCS:
        raise ValueError(f"unsupported_match_func:{match_func}")

    raw_lengths = job.get("lengths")
    if isinstance(raw_lengths, list) and raw_lengths:
        lengths = sorted(
            {
                _clamp_int(item, default=0, low=1, high=MAX_REDOS_LEN)
                for item in raw_lengths[:MAX_LENGTHS]
            }
        )
        lengths = [length for length in lengths if length > 0]
    else:
        lengths = [14, 18, 22, 26]

    per_timeout_s = _clamp_float(job.get("per_length_timeout_s"), default=1.0, low=0.05, high=5.0)
    total_timeout_s = _clamp_float(job.get("total_timeout_s"), default=15.0, low=0.5, high=45.0)

    workdir = _make_workdir()
    try:
        env = _isolated_env(workdir)
        timings_ms: list[float | None] = []
        timed_out_at: int | None = None
        deadline = time.monotonic() + total_timeout_s

        for length in lengths:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out_at = length
                timings_ms.append(None)
                break
            timeout_s = min(per_timeout_s, remaining)
            candidate = f"{prefix}{pump * length}{suffix}"
            child_job = json.dumps(
                {"pattern": pattern, "match_func": match_func, "candidate": candidate}
            )
            try:
                proc = _run_bounded(
                    [sys.executable, "-I", "-c", _REDOS_CHILD_CODE],
                    cwd=str(workdir),
                    env=env,
                    input_data=child_job,
                    timeout=timeout_s,
                    text=True,
                )
            except subprocess.TimeoutExpired:
                timed_out_at = length
                timings_ms.append(None)
                break
            if proc.returncode != 0:
                raise RuntimeError(
                    f"redos_worker_failed:{_truncate(proc.stderr or proc.stdout, 200)}"
                )
            payload = json.loads((proc.stdout or "").strip().splitlines()[-1])
            timings_ms.append(round(float(payload["elapsed_ms"]), 3))

        growth_ratio = 1.0
        prev_ms: float | None = None
        for idx, current_ms in enumerate(timings_ms):
            if current_ms is None:
                if timed_out_at == lengths[idx]:
                    timeout_ms = per_timeout_s * 1000.0
                    base_ms = max(prev_ms, 0.05) if prev_ms is not None else 0.05
                    growth_ratio = max(growth_ratio, timeout_ms / base_ms)
                break
            if prev_ms is not None:
                growth_ratio = max(growth_ratio, current_ms / max(prev_ms, 0.05))
            prev_ms = current_ms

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
            "growth_ratio": round(growth_ratio, 3),
            "catastrophic": catastrophic,
            "triggered": catastrophic,
            "error": None,
        }
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _load_job(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_JOB_BYTES:
        raise ValueError("job_too_large")
    if not raw.strip():
        raise ValueError("empty_job")
    job = json.loads(raw.decode("utf-8"))
    if not isinstance(job, dict):
        raise ValueError("invalid_job_object")
    mode = str(job.get("mode") or "").strip().lower()
    if mode not in VALID_MODES:
        raise ValueError(f"unsupported_mode:{mode}")
    job["mode"] = mode
    return job


def main() -> int:
    mode = ""
    try:
        raw = sys.stdin.buffer.readline(MAX_JOB_BYTES + 1)
        job = _load_job(raw.rstrip(b"\r\n"))
        mode = job["mode"]
        if mode == "c_cpp_asan":
            result = _run_c_cpp_asan(job)
        elif mode == "rust_check":
            result = _run_rust_check(job)
        elif mode == "libfuzzer_c_cpp":
            result = _run_libfuzzer_c_cpp(job)
        else:
            result = _run_redos_probe(job)
    except Exception as exc:
        result = _emit_error(mode, str(exc))
        sys.stdout.write(json.dumps(result, ensure_ascii=True) + "\n")
        sys.stdout.flush()
        return 1
    sys.stdout.write(json.dumps(result, ensure_ascii=True) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
