"""Coverage-guided libFuzzer C/C++ runner and isolated Python grammar fuzzer.

Dispatches ``libfuzzer_c_cpp`` jobs to ephemeral, network-isolated, read-only
``deepaudit/sandbox-native:latest`` containers via the hardened runner in
``native_live_verifier.py``. Runs Python grammar fuzzing strictly inside an
ephemeral, network-isolated, read-only ``python3 -I -S`` container with safe
sink mocks, resource limits, and hard wall-clock timeouts (never calling
``eval`` or ``exec`` on the host).
"""

from __future__ import annotations

import ast
import inspect
import re
import textwrap
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from .native_live_verifier import (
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

_C_KEYWORDS = frozenset(
    {
        "if",
        "else",
        "for",
        "while",
        "do",
        "switch",
        "case",
        "return",
        "sizeof",
        "typedef",
        "struct",
        "union",
        "enum",
        "main",
        "LLVMFuzzerTestOneInput",
    }
)

# Matches common C/C++ fuzzable entry signatures:
#   (const uint8_t *data, size_t len)
#   (const unsigned char *data, size_t len)
#   (const char *data, size_t len) / (const char *data, int len)
#   (char *data, size_t len)
#   (const char *str) / (char *str)
_C_FUNC_SIG_RE = re.compile(
    r"(?:^|\n)[ \t]*(?:(?:static|inline|extern|__attribute__\s*\(\([^)]*\)\))\s+)*"
    r"(?:const\s+)?(?:unsigned\s+|signed\s+)?[A-Za-z_][A-Za-z0-9_]*[\s\*]+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*\(([^()]*)\)\s*(?=\{)",
    re.MULTILINE,
)

_LEN_PARAM_RE = re.compile(
    r"^(?:const\s+)?(?:size_t|ssize_t|int|unsigned(?:\s+int)?|uint32_t|int32_t|uint64_t|long)"
    r"(?:\s+[A-Za-z_][A-Za-z0-9_]*)?$"
)
_BYTE_PTR_RE = re.compile(
    r"^(const\s+)?(?:uint8_t|unsigned\s+char|signed\s+char|char|void)\s*\*\s*(?:const\s+)?(?:[A-Za-z_][A-Za-z0-9_]*)?$"
)
_CHAR_PTR_RE = re.compile(
    r"^(const\s+)?char\s*\*\s*(?:const\s+)?(?:[A-Za-z_][A-Za-z0-9_]*)?$"
)

_PYTHON_GRAMMAR_WORKER = r"""
import ast
import inspect
import io
import json
import posixpath
import re
import resource
import signal
import sys
import time
import traceback
import types

_MAX_JOB_BYTES = 256 * 1024
_MAX_PREVIEW = 512
_PER_INPUT_TIMEOUT_S = 0.25

_real_stdout_write = sys.stdout.write
_real_stdout_flush = sys.stdout.flush


def _emit(payload):
    line = json.dumps(payload, ensure_ascii=True) + "\n"
    _real_stdout_write(line)
    _real_stdout_flush()


class _SinkViolation(Exception):
    def __init__(self, error_type, detail):
        super().__init__(detail)
        self.error_type = error_type
        self.detail = detail


class _InputHang(Exception):
    pass


def _alarm_handler(_signum, _frame):
    raise _InputHang("per_input_timeout")


def _safe_preview(value, max_len=_MAX_PREVIEW):
    if isinstance(value, bytes):
        text = value.decode("latin1", errors="replace")
    else:
        text = str(value)
    out = []
    for ch in text[:max_len]:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif 32 <= code <= 126:
            out.append(ch)
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        else:
            out.append(f"\\x{code:02x}")
    if len(text) > max_len:
        out.append("...")
    return "".join(out)


def _apply_limits():
    try:
        resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
    except Exception:
        pass
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    except Exception:
        pass
    if sys.platform.startswith("linux"):
        try:
            mem_bytes = 256 * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
        except Exception:
            pass


_GRAMMAR_CORPUS = {
    "sqli": [
        "' OR '1'='1",
        "admin'-- ",
        "1' UNION SELECT 1,2--",
        "'; drop table probe;--",
        "\" OR \"\"=\"",
        "1 OR 1=1",
        "x'/**/OR/**/1=1--",
        "\\';--",
    ],
    "cmdi": [
        "$(marker)",
        "`marker`",
        "a; marker",
        "a | marker",
        "a && marker",
        "a || marker",
        "a\nmarker",
        "a\r\nmarker",
        "--option=probe",
    ],
    "path": [
        "../safe_probe",
        "../../etc/hostname",
        "a/../../secret.txt",
        "..\\..\\secret.txt",
        "..%2f..%2fsecret",
        "foo\x00.txt",
        "/etc/hostname",
        "C:\\Windows\\win.ini",
        "....//secret",
    ],
    "xss": [
        "<img src=x onerror=probe>",
        "<ScRiPt>probe</ScRiPt>",
        "javascript:probe",
        "\" onmouseover=\"probe",
        "' onfocus='probe",
        "<svg/onload=probe>",
        "data:text/html,<svg>",
    ],
    "json": [
        "",
        "{",
        "[",
        "null",
        "\"\\u0000\"",
        "[" * 120 + "]" * 120,
        "{\"a\":" * 80 + "1" + "}" * 80,
        "{\"a\": 1e309}",
        "{\"a\": NaN}",
        "{\"a\": Infinity}",
        "{\"a\": -0}",
        "{\"__proto__\": {\"polluted\": true}}",
    ],
    "regex": [
        "a" * 28 + "!",
        "a" * 34 + "!",
        "a" * 40 + "!",
        "(" * 50,
        "[a-z" * 10,
        "\\" * 31,
        "ab" * 20 + "X",
    ],
    "generic": [
        "",
        "0",
        "-1",
        "2147483647",
        "2147483648",
        "-2147483648",
        "9" * 64,
        "1e309",
        "NaN",
        "Infinity",
        "A" * 512,
        "A" * 2048,
        "%s%s%s%s%n",
        "{0.__class__}",
        "\x00",
        "\xff\xfe",
        "[]",
        "{}",
        "true",
        "false",
    ],
}

_SQLI_BREAKOUT_RE = re.compile(
    r"(?:'\s*(?:or|and|union)\b|;\s*(?:drop|select|delete|update|insert)\b|--|/\*|\"\s*or\s*\")",
    re.I,
)
_CMDI_BREAKOUT_RE = re.compile(r"(?:\$\(|`[^`]*`|[;|&\r\n])")
_PATH_BREAKOUT_RE = re.compile(r"(?:\.\.[\\/]|%2e%2e|%2f|\x00|^[\\/]|[A-Za-z]:\\)", re.I)
_XSS_BREAKOUT_RE = re.compile(
    r"(?:<\s*(?:script|img|svg|iframe)\b|\bon[a-z]+\s*=|javascript:|data:text/html)",
    re.I,
)


def _check_sink_text(kind, text):
    s = str(text)
    if kind == "sqli" and _SQLI_BREAKOUT_RE.search(s):
        raise _SinkViolation("sqli-escape", f"unescaped SQL syntax in {kind} sink")
    if kind == "cmdi" and _CMDI_BREAKOUT_RE.search(s):
        raise _SinkViolation("cmdi-escape", f"unescaped shell metacharacter in {kind} sink")
    if kind == "path" and _PATH_BREAKOUT_RE.search(s):
        raise _SinkViolation("path-traversal-escape", f"traversal token in {kind} sink")
    if kind == "xss" and _XSS_BREAKOUT_RE.search(s):
        raise _SinkViolation("xss-escape", f"unescaped HTML/JS token in {kind} sink")


def _install_safe_mocks():
    def _make_blocked_cmd(force_shell=False):
        def _blocked_cmd(cmd, *args, **kwargs):
            if isinstance(cmd, (list, tuple)):
                shell = force_shell or bool(kwargs.get("shell", False))
                if shell:
                    _check_sink_text("cmdi", " ".join(str(x) for x in cmd))
                else:
                    for item in cmd[1:]:
                        token = str(item)
                        if token == "--":
                            break
                        if token.startswith("-") and "probe" in token:
                            raise _SinkViolation(
                                "cmdi-escape", "argument injection token passed to command"
                            )
            else:
                _check_sink_text("cmdi", cmd)
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")
        return _blocked_cmd

    _blocked_shell_cmd = _make_blocked_cmd(force_shell=True)
    _blocked_proc_cmd = _make_blocked_cmd(force_shell=False)

    class _MockCursor:
        def execute(self, sql, params=None):
            _check_sink_text("sqli", sql)
            return self

        def executemany(self, sql, seq):
            _check_sink_text("sqli", sql)
            return self

        def fetchone(self):
            return None

        def fetchall(self):
            return []

    class _MockConnection:
        def cursor(self):
            return _MockCursor()

        def execute(self, sql, params=None):
            _check_sink_text("sqli", sql)
            return _MockCursor()

        def commit(self):
            return None

        def close(self):
            return None

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def _mock_open(path, *args, **kwargs):
        _check_sink_text("path", path)
        return io.StringIO("")

    def _mock_norm_abs(path):
        return posixpath.normpath(posixpath.join("/sandbox", str(path)))

    mock_path = types.SimpleNamespace(
        normpath=posixpath.normpath,
        basename=posixpath.basename,
        dirname=posixpath.dirname,
        join=posixpath.join,
        isabs=posixpath.isabs,
        splitext=posixpath.splitext,
        split=posixpath.split,
        commonpath=posixpath.commonpath,
        sep=posixpath.sep,
        altsep="\\",
        pardir="..",
        curdir=".",
        abspath=_mock_norm_abs,
        realpath=_mock_norm_abs,
        exists=lambda _p: False,
        isfile=lambda _p: False,
        isdir=lambda _p: False,
    )

    def _blocked_fs(path, *args, **kwargs):
        _check_sink_text("path", path)
        raise _SinkViolation("path-access-blocked", f"filesystem call blocked: {path}")

    mock_os = types.ModuleType("os")
    mock_os.path = mock_path
    mock_os.sep = posixpath.sep
    mock_os.altsep = "\\"
    mock_os.environ = {}
    mock_os.system = _blocked_shell_cmd
    mock_os.popen = _blocked_shell_cmd
    mock_os.execv = _blocked_proc_cmd
    mock_os.execl = _blocked_proc_cmd
    mock_os.execvp = _blocked_proc_cmd
    mock_os.execve = _blocked_proc_cmd
    mock_os.spawnv = _blocked_proc_cmd
    mock_os.open = _blocked_fs
    mock_os.remove = _blocked_fs
    mock_os.unlink = _blocked_fs
    mock_os.rmdir = _blocked_fs
    mock_os.rename = _blocked_fs
    mock_os.mkdir = _blocked_fs
    mock_os.makedirs = _blocked_fs
    mock_os.listdir = _blocked_fs
    mock_os.scandir = _blocked_fs
    mock_os.walk = _blocked_fs
    mock_os.stat = _blocked_fs
    mock_os.getcwd = lambda: "/sandbox"

    mock_subprocess = types.ModuleType("subprocess")
    mock_subprocess.run = _blocked_proc_cmd
    mock_subprocess.Popen = _blocked_proc_cmd
    mock_subprocess.call = _blocked_proc_cmd
    mock_subprocess.check_call = _blocked_proc_cmd
    mock_subprocess.check_output = _blocked_proc_cmd
    mock_subprocess.PIPE = -1
    mock_subprocess.STDOUT = -2
    mock_subprocess.DEVNULL = -3

    mock_sqlite3 = types.ModuleType("sqlite3")
    mock_sqlite3.connect = lambda *_a, **_kw: _MockConnection()

    mock_shutil = types.ModuleType("shutil")
    mock_shutil.rmtree = _blocked_fs
    mock_shutil.copy = _blocked_fs
    mock_shutil.copytree = _blocked_fs
    mock_shutil.move = _blocked_fs

    mock_socket = types.ModuleType("socket")
    mock_socket.socket = lambda *_a, **_kw: (_ for _ in ()).throw(
        _SinkViolation("network-blocked", "socket creation blocked")
    )

    mock_io = types.ModuleType("io")
    mock_io.StringIO = io.StringIO
    mock_io.BytesIO = io.BytesIO
    mock_io.open = _mock_open

    sys.modules["os"] = mock_os
    sys.modules["subprocess"] = mock_subprocess
    sys.modules["sqlite3"] = mock_sqlite3
    sys.modules["shutil"] = mock_shutil
    sys.modules["socket"] = mock_socket
    sys.modules["io"] = mock_io
    return _mock_open


def _build_corpus(sink_kind, max_iters):
    ordered = []
    seen = set()

    def _add(val):
        if len(ordered) < max_iters and val not in seen:
            seen.add(val)
            ordered.append(val)

    primary = _GRAMMAR_CORPUS.get(sink_kind, [])
    for item in primary:
        _add(item)
    for key in ("sqli", "cmdi", "path", "xss", "json", "regex", "generic"):
        if key == sink_kind:
            continue
        for item in _GRAMMAR_CORPUS[key]:
            _add(item)

    # Deterministic length/mutation expansion up to max_iters.
    seeds = list(primary) or list(_GRAMMAR_CORPUS["generic"])
    idx = 0
    while len(ordered) < max_iters and idx < max_iters * 4:
        base = seeds[idx % len(seeds)]
        variant = idx // len(seeds)
        if variant == 0:
            cand = "prefix_" + base
        elif variant == 1:
            cand = base + "_suffix"
        elif variant == 2:
            cand = base.upper()
        elif variant == 3:
            cand = base.lower()
        elif variant == 4:
            cand = f" {base} "
        elif variant == 5:
            cand = base.replace("'", "''")
        elif variant == 6:
            cand = base.replace("/", "\\")
        elif variant == 7:
            cand = base * 2
        elif variant == 8:
            cand = base + "\x00"
        elif variant == 9:
            cand = f"{base}\n{base}"
        elif variant == 10:
            cand = "0" * (idx % 32 + 1) + base
        elif variant == 11:
            cand = base + ("A" * ((variant + 1) * 16))
        else:
            cand = f"{variant}:{base}:{idx}"
        _add(cand)
        idx += 1
    return ordered[:max_iters]


def _check_return_oracle(sink_kind, payload, result):
    if sink_kind not in ("sqli", "cmdi", "path", "xss"):
        return
    if result is True:
        if sink_kind == "sqli" and _SQLI_BREAKOUT_RE.search(payload):
            raise _SinkViolation("sqli-escape", "validator accepted SQL injection token")
        if sink_kind == "cmdi" and _CMDI_BREAKOUT_RE.search(payload):
            raise _SinkViolation("cmdi-escape", "validator accepted command injection token")
        if sink_kind == "path" and _PATH_BREAKOUT_RE.search(payload):
            raise _SinkViolation("path-traversal-escape", "validator accepted traversal token")
        if sink_kind == "xss" and _XSS_BREAKOUT_RE.search(payload):
            raise _SinkViolation("xss-escape", "validator accepted XSS token")
    elif isinstance(result, str) and payload and payload in result:
        _check_sink_text(sink_kind, result)


def _select_target(namespace, func_name):
    if func_name:
        target = namespace.get(func_name)
        if callable(target):
            return target
        raise ValueError(f"target_function_not_found:{func_name}")
    for name, obj in namespace.items():
        if name.startswith("_"):
            continue
        if isinstance(obj, types.FunctionType) and obj.__code__.co_filename == "<fuzz_target>":
            return obj
    raise ValueError("no_callable_target_found")


def main():
    started = time.monotonic()
    _apply_limits()
    raw = sys.stdin.buffer.readline(_MAX_JOB_BYTES + 1)
    if not raw.strip() or len(raw) > _MAX_JOB_BYTES:
        _emit({"triggered": False, "error": "invalid_job", "executions": 0, "coverage_edges": 0})
        return 1
    job = json.loads(raw.rstrip(b"\r\n").decode("utf-8"))
    source = job["source"]
    func_name = job.get("func_name")
    sink_kind = job.get("sink_kind") or "generic"
    max_iters = max(1, min(int(job.get("max_iters") or 300), 1000))
    per_input_timeout = max(0.05, min(float(job.get("per_input_timeout_s") or _PER_INPUT_TIMEOUT_S), 1.0))

    # Install mocks and redirect stdout/stderr before executing target code.
    mock_open = _install_safe_mocks()
    captured = io.StringIO()
    sys.stdout = captured
    sys.stderr = captured

    safe_builtins = dict(__builtins__ if isinstance(__builtins__, dict) else __builtins__.__dict__)
    safe_builtins["open"] = mock_open
    namespace = {"__name__": "__fuzz_target__", "__builtins__": safe_builtins}

    try:
        code_obj = compile(source, "<fuzz_target>", "exec")
        exec(code_obj, namespace)
        target = _select_target(namespace, func_name)
    except Exception as exc:
        _emit(
            {
                "triggered": False,
                "sanitizer": None,
                "error_type": None,
                "crash_input_hex": None,
                "crash_input_preview": None,
                "minimized_len": None,
                "executions": 0,
                "coverage_edges": 0,
                "crash_frames": [],
                "elapsed_ms": round((time.monotonic() - started) * 1000.0, 2),
                "error": f"load_failed:{type(exc).__name__}:{str(exc)[:256]}",
            }
        )
        return 0

    if (
        inspect.iscoroutinefunction(target)
        or inspect.isasyncgenfunction(target)
        or inspect.isgeneratorfunction(target)
    ):
        _emit(
            {
                "triggered": False,
                "sanitizer": None,
                "error_type": None,
                "crash_input_hex": None,
                "crash_input_preview": None,
                "minimized_len": None,
                "executions": 0,
                "coverage_edges": 0,
                "crash_frames": [],
                "elapsed_ms": round((time.monotonic() - started) * 1000.0, 2),
                "error": "incompatible_signature:async_or_generator",
            }
        )
        return 0
    try:
        inspect.signature(target).bind("")
    except (ValueError, TypeError) as exc:
        _emit(
            {
                "triggered": False,
                "sanitizer": None,
                "error_type": None,
                "crash_input_hex": None,
                "crash_input_preview": None,
                "minimized_len": None,
                "executions": 0,
                "coverage_edges": 0,
                "crash_frames": [],
                "elapsed_ms": round((time.monotonic() - started) * 1000.0, 2),
                "error": f"incompatible_signature:{type(exc).__name__}:{str(exc)[:200]}",
            }
        )
        return 0

    corpus = _build_corpus(sink_kind, max_iters)
    covered_lines = set()

    def _trace(frame, event, _arg):
        if frame.f_code.co_filename == "<fuzz_target>" and event == "line":
            covered_lines.add((frame.f_code.co_firstlineno, frame.f_lineno))
        return _trace

    signal.signal(signal.SIGALRM, _alarm_handler)
    executions = 0
    for payload in corpus:
        executions += 1
        signal.setitimer(signal.ITIMER_REAL, per_input_timeout)
        sys.settrace(_trace)
        try:
            result = target(payload)
            _check_return_oracle(sink_kind, payload, result)
        except _SinkViolation as exc:
            sys.settrace(None)
            signal.setitimer(signal.ITIMER_REAL, 0)
            frames = [f"{exc.error_type}: {exc.detail}"]
            raw_bytes = payload.encode("utf-8", errors="replace")
            _emit(
                {
                    "triggered": True,
                    "sanitizer": "python_sink_oracle",
                    "error_type": exc.error_type,
                    "crash_input_hex": raw_bytes[:512].hex(),
                    "crash_input_preview": _safe_preview(payload),
                    "minimized_len": len(raw_bytes),
                    "executions": executions,
                    "coverage_edges": len(covered_lines),
                    "crash_frames": frames,
                    "elapsed_ms": round((time.monotonic() - started) * 1000.0, 2),
                    "error": None,
                }
            )
            return 0
        except _InputHang:
            sys.settrace(None)
            signal.setitimer(signal.ITIMER_REAL, 0)
            raw_bytes = payload.encode("utf-8", errors="replace")
            _emit(
                {
                    "triggered": True,
                    "sanitizer": "python_hang_watchdog",
                    "error_type": "algorithmic-hang",
                    "crash_input_hex": raw_bytes[:512].hex(),
                    "crash_input_preview": _safe_preview(payload),
                    "minimized_len": len(raw_bytes),
                    "executions": executions,
                    "coverage_edges": len(covered_lines),
                    "crash_frames": [f"Input exceeded {per_input_timeout:.2f}s"],
                    "elapsed_ms": round((time.monotonic() - started) * 1000.0, 2),
                    "error": None,
                }
            )
            return 0
        except ValueError:
            # Validators commonly raise ValueError to reject malformed input.
            continue
        except Exception as exc:
            sys.settrace(None)
            signal.setitimer(signal.ITIMER_REAL, 0)
            tb_lines = [
                line.strip()
                for line in traceback.format_exc().splitlines()
                if line.strip()
            ][-10:]
            raw_bytes = payload.encode("utf-8", errors="replace")
            _emit(
                {
                    "triggered": True,
                    "sanitizer": "python_exception",
                    "error_type": type(exc).__name__,
                    "crash_input_hex": raw_bytes[:512].hex(),
                    "crash_input_preview": _safe_preview(payload),
                    "minimized_len": len(raw_bytes),
                    "executions": executions,
                    "coverage_edges": len(covered_lines),
                    "crash_frames": tb_lines,
                    "elapsed_ms": round((time.monotonic() - started) * 1000.0, 2),
                    "error": None,
                }
            )
            return 0
        finally:
            sys.settrace(None)
            signal.setitimer(signal.ITIMER_REAL, 0)

    _emit(
        {
            "triggered": False,
            "sanitizer": None,
            "error_type": None,
            "crash_input_hex": None,
            "crash_input_preview": None,
            "minimized_len": None,
            "executions": executions,
            "coverage_edges": len(covered_lines),
            "crash_frames": [],
            "elapsed_ms": round((time.monotonic() - started) * 1000.0, 2),
            "error": None,
        }
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
"""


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


_MUT_PTR_CAST_BY_KIND: dict[str, str] = {
    "mut_uint8_len": "",
    "mut_uchar_len": "(unsigned char *)",
    "mut_schar_len": "(signed char *)",
    "mut_void_len": "(void *)",
    "mut_char_len": "(char *)",
}


def _classify_c_signature(param_list: str) -> str | None:
    stripped = param_list.strip()
    if not stripped or stripped == "void":
        return None
    parts = [part.strip() for part in stripped.split(",")]
    if len(parts) == 2:
        first, second = parts
        if _BYTE_PTR_RE.match(first) and _LEN_PARAM_RE.match(second):
            if first.startswith("const "):
                if re.match(r"^const\s+(?:uint8_t|unsigned\s+char)\s*\*", first):
                    return "const_bytes_len"
                if re.match(r"^const\s+signed\s+char\s*\*", first):
                    return "const_schar_len"
                if re.match(r"^const\s+void\s*\*", first):
                    return "const_void_len"
                return "const_char_len"
            if re.match(r"^uint8_t\s*\*", first):
                return "mut_uint8_len"
            if re.match(r"^unsigned\s+char\s*\*", first):
                return "mut_uchar_len"
            if re.match(r"^signed\s+char\s*\*", first):
                return "mut_schar_len"
            if re.match(r"^void\s*\*", first):
                return "mut_void_len"
            return "mut_char_len"
    if len(parts) == 3:
        first, second, third = parts
        if (
            first.startswith("const ")
            and _CHAR_PTR_RE.match(first)
            and _CHAR_PTR_RE.match(second)
            and not second.startswith("const ")
            and _LEN_PARAM_RE.match(third)
        ):
            return "c_str_out_buf"
    if len(parts) == 1 and _CHAR_PTR_RE.match(parts[0]):
        return "c_str"
    return None


def synthesize_c_libfuzzer_harness(
    source_code: str,
    *,
    target_func: str | None = None,
) -> str:
    """Wrap a C/C++ target function into a valid ``LLVMFuzzerTestOneInput`` harness."""
    _validate_source(source_code)
    if re.search(r"\bLLVMFuzzerTestOneInput\s*\(", source_code):
        return source_code

    matched_name: str | None = None
    matched_kind: str | None = None
    for match in _C_FUNC_SIG_RE.finditer(source_code):
        name = match.group(1)
        if name in _C_KEYWORDS:
            continue
        if target_func is not None and name != target_func:
            continue
        kind = _classify_c_signature(match.group(2))
        if kind is not None:
            matched_name = name
            matched_kind = kind
            break

    if matched_name is None or matched_kind is None:
        if target_func is not None:
            raise ValueError(
                f"Target function '{target_func}' not found or has unsupported signature"
            )
        raise ValueError("No compatible C/C++ target function found for libFuzzer harness")

    if matched_kind == "const_bytes_len":
        body = f"    {matched_name}(data, size);\n    return 0;"
    elif matched_kind == "const_schar_len":
        body = f"    {matched_name}((const signed char *)data, size);\n    return 0;"
    elif matched_kind == "const_void_len":
        body = f"    {matched_name}((const void *)data, size);\n    return 0;"
    elif matched_kind == "const_char_len":
        body = f"    {matched_name}((const char *)data, size);\n    return 0;"
    elif matched_kind in _MUT_PTR_CAST_BY_KIND:
        cast = _MUT_PTR_CAST_BY_KIND[matched_kind]
        body = (
            "    uint8_t *buf = (uint8_t *)malloc(size > 0 ? size : 1);\n"
            "    if (!buf) return 0;\n"
            "    if (size > 0) memcpy(buf, data, size);\n"
            f"    {matched_name}({cast}buf, size);\n"
            "    free(buf);\n"
            "    return 0;"
        )
    elif matched_kind == "c_str_out_buf":
        body = (
            "    char *buf = (char *)malloc(size + 1);\n"
            "    if (!buf) return 0;\n"
            "    if (size > 0) memcpy(buf, data, size);\n"
            "    buf[size] = '\\0';\n"
            "    char out[256];\n"
            f"    {matched_name}(buf, out, sizeof(out));\n"
            "    free(buf);\n"
            "    return 0;"
        )
    else:
        body = (
            "    char *buf = (char *)malloc(size + 1);\n"
            "    if (!buf) return 0;\n"
            "    if (size > 0) memcpy(buf, data, size);\n"
            "    buf[size] = '\\0';\n"
            f"    {matched_name}(buf);\n"
            "    free(buf);\n"
            "    return 0;"
        )

    headers = (
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n\n"
    )
    wrapper = (
        "\n\n#ifdef __cplusplus\n"
        'extern "C"\n'
        "#endif\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        f"{body}\n"
        "}\n"
    )
    return headers + source_code.rstrip() + wrapper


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
                stderr_text or ("unparseable_probe_output" if stdout_text.strip() else "empty_probe_output"),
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
