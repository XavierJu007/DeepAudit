"""Embedded isolated Python grammar fuzzer worker script."""

from __future__ import annotations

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
