"""Unit and real-Docker integration tests for ShadowLens v32.0 coverage fuzzer."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from docker.errors import DockerException, ImageNotFound

from app.services.audit_engine.coverage_fuzzer import (
    ENGINE_LIBFUZZER,
    ENGINE_PYTHON_GRAMMAR,
    FuzzProofResult,
    run_libfuzzer_c_cpp,
    run_python_grammar_fuzzer,
    synthesize_c_libfuzzer_harness,
)
from app.services.audit_engine.native_live_verifier import (
    NATIVE_SANDBOX_IMAGE,
    NOT_VERIFIED,
    TIER_A_LIVE_VERIFIED,
)
from app.services.audit_engine.sandbox.client import create_docker_client


def _image_exists(image_name: str) -> bool:
    client = None
    try:
        client = create_docker_client(timeout=5)
        client.images.get(image_name)
        return True
    except (ImageNotFound, DockerException, OSError, TimeoutError, RuntimeError):
        return False
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def _make_fake_container(
    *,
    stdout_bytes: bytes = b"",
    stderr_bytes: bytes = b"",
    wait_side_effect: Exception | None = None,
) -> tuple[MagicMock, list[bytes], list[str]]:
    sent_chunks: list[bytes] = []
    events: list[str] = []

    class _FakeRawSock:
        def sendall(self, data: bytes) -> None:
            sent_chunks.append(data)

        def shutdown(self, how: int) -> None:
            events.append(f"shutdown:{how}")

    class _FakeSocketWrapper:
        _sock = _FakeRawSock()

        def close(self) -> None:
            events.append("sock_close")

    container = MagicMock()
    container.start.side_effect = lambda: events.append("start")
    container.attach_socket.side_effect = lambda params: (
        events.append(f"attach:{params}") or _FakeSocketWrapper()
    )
    if wait_side_effect is not None:
        container.wait.side_effect = wait_side_effect
    else:
        container.wait.side_effect = lambda timeout: (
            events.append(f"wait:{timeout}") or {"StatusCode": 0}
        )

    def _logs(*, stdout: bool, stderr: bool) -> bytes:
        events.append(f"logs:{stdout}:{stderr}")
        if stdout and not stderr:
            return stdout_bytes
        if stderr and not stdout:
            return stderr_bytes
        return stdout_bytes + stderr_bytes

    container.logs.side_effect = _logs
    container.remove.side_effect = lambda force: events.append(f"remove:{force}")
    return container, sent_chunks, events


def _assert_hardened_kwargs(kwargs: dict[str, Any]) -> None:
    assert kwargs["network_mode"] == "none"
    assert kwargs["read_only"] is True
    assert kwargs["cap_drop"] == ["ALL"]
    assert kwargs["security_opt"] == ["no-new-privileges:true"]
    assert kwargs["privileged"] is False
    assert kwargs["devices"] == []
    assert kwargs["ipc_mode"] == "private"
    assert kwargs["auto_remove"] is False
    assert kwargs["stdin_open"] is True
    assert kwargs["labels"]["shadowlens.managed"] == "true"
    tmpfs_opts = kwargs["tmpfs"]["/tmp"]
    assert "exec" in tmpfs_opts.split(",")
    assert "noexec" not in tmpfs_opts.split(",")


def test_synthesize_c_libfuzzer_harness_variants() -> None:
    existing = "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { return 0; }"
    assert synthesize_c_libfuzzer_harness(existing) == existing

    uint8_src = "void parse_buf(const uint8_t *data, size_t len) { (void)data; (void)len; }"
    uint8_harness = synthesize_c_libfuzzer_harness(uint8_src)
    assert "LLVMFuzzerTestOneInput" in uint8_harness
    assert "parse_buf(data, size);" in uint8_harness
    assert 'extern "C"' in uint8_harness

    char_len_src = "int parse_text(const char *data, size_t len) { return (int)len; }"
    char_len_harness = synthesize_c_libfuzzer_harness(char_len_src, target_func="parse_text")
    assert "parse_text((const char *)data, size);" in char_len_harness

    cstr_src = "int parse_cstr(const char *str) { return str[0]; }"
    cstr_harness = synthesize_c_libfuzzer_harness(cstr_src, target_func="parse_cstr")
    assert "buf[size] = '\\0';" in cstr_harness
    assert "parse_cstr(buf);" in cstr_harness
    assert "free(buf);" in cstr_harness

    out_buf_src = "int parse_header(const char *input, char *out_name, size_t out_cap) { return (int)out_cap; }"
    out_buf_harness = synthesize_c_libfuzzer_harness(out_buf_src, target_func="parse_header")
    assert "char out[256];" in out_buf_harness
    assert "parse_header(buf, out, sizeof(out));" in out_buf_harness
    assert "free(buf);" in out_buf_harness

    with pytest.raises(ValueError):
        synthesize_c_libfuzzer_harness("int helper(int x) { return x; }")

    with pytest.raises(ValueError):
        synthesize_c_libfuzzer_harness(uint8_src, target_func="missing_fn")


def test_libfuzzer_mocked_hardening_redaction_truncation_and_cleanup() -> None:
    payload = {
        "mode": "libfuzzer_c_cpp",
        "compiled": True,
        "triggered": True,
        "sanitizer": "asan",
        "error_type": "stack-buffer-overflow",
        "crash_input_hex": "42554721",
        "crash_input_preview": "BUG! " + "X" * 900 + " token=sk-supersecret12345 /Users/alice/src/t.c",
        "minimized_len": 4,
        "original_len": 12,
        "executions": 2410,
        "coverage_edges": 7,
        "crash_frames": [
            "#0 0x401234 in LLVMFuzzerTestOneInput /Users/alice/vuln.c:8",
            "ERROR: api_key=sk-frame99999",
        ],
        "elapsed_ms": 120.5,
        "error": None,
    }
    container, sent_chunks, events = _make_fake_container(
        stdout_bytes=(json.dumps(payload) + "\n").encode("utf-8")
    )
    client = MagicMock()
    client.containers.create.return_value = container

    result = run_libfuzzer_c_cpp(
        "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) { return 0; }",
        language="cpp",
        seed_corpus=[b"\x01\x02", "seed"],
        max_time_s=99,
        max_runs=999_999,
        max_len=99_999,
        minimize=True,
        timeout_s=25.0,
        docker_client_factory=lambda: client,
    )
    assert isinstance(result, FuzzProofResult)
    data = result.to_dict()
    assert set(data.keys()) == {
        "verified",
        "tier",
        "engine",
        "sanitizer",
        "error_type",
        "crash_input_hex",
        "crash_input_preview",
        "minimized_len",
        "executions",
        "coverage_edges",
        "crash_frames",
        "elapsed_ms",
        "image",
        "error",
    }
    assert result.verified is True
    assert result.tier == TIER_A_LIVE_VERIFIED
    assert result.engine == ENGINE_LIBFUZZER
    assert result.sanitizer == "asan"
    assert result.crash_input_hex == "42554721"
    assert result.minimized_len == 4
    assert result.executions == 2410
    assert result.coverage_edges == 7
    assert result.crash_input_preview is not None
    assert len(result.crash_input_preview) <= 512

    serialized = json.dumps(data)
    for secret in ("sk-supersecret12345", "sk-frame99999", "alice"):
        assert secret not in serialized

    args, kwargs = client.containers.create.call_args
    assert args[0] == NATIVE_SANDBOX_IMAGE
    assert kwargs["command"] == ["python3", "/opt/shadowlens/native_probe.py"]
    assert kwargs["mem_limit"] == "512m"
    assert kwargs["pids_limit"] == 128
    _assert_hardened_kwargs(kwargs)

    assert len(sent_chunks) == 1
    assert sent_chunks[0].endswith(b"\n")
    sent_job = json.loads(sent_chunks[0].decode("utf-8"))
    assert sent_job["mode"] == "libfuzzer_c_cpp"
    assert sent_job["language"] == "cpp"
    assert sent_job["seeds"] == ["hex:0102", "seed"]
    assert sent_job["max_time_s"] == 15.0
    assert sent_job["max_runs"] == 200_000
    assert sent_job["max_len"] == 4096
    assert sent_job["minimize"] is True

    assert f"shutdown:{socket.SHUT_WR}" in events
    assert "remove:True" in events
    client.close.assert_called_once()


def test_libfuzzer_cleanup_on_wait_exception_and_bad_inputs() -> None:
    err_container, _, err_events = _make_fake_container(
        wait_side_effect=TimeoutError("timed out token=sk-waitsecret888")
    )
    err_client = MagicMock()
    err_client.containers.create.return_value = err_container

    res = run_libfuzzer_c_cpp(
        "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) { return 0; }",
        docker_client_factory=lambda: err_client,
    )
    assert res.verified is False
    assert res.tier == NOT_VERIFIED
    assert res.error is not None
    assert "sk-waitsecret888" not in res.error
    assert "remove:True" in err_events
    err_client.close.assert_called_once()

    factory = MagicMock()
    with pytest.raises(ValueError):
        run_libfuzzer_c_cpp("   ", docker_client_factory=factory)
    with pytest.raises(ValueError):
        run_libfuzzer_c_cpp("int f(){}", language="rust", docker_client_factory=factory)
    factory.assert_not_called()


def test_live_docker_libfuzzer_magic_bytes_crash_and_safe_control() -> None:
    assert _image_exists(NATIVE_SANDBOX_IMAGE), f"Missing {NATIVE_SANDBOX_IMAGE}"

    vuln_c = r"""
#include <stddef.h>
#include <stdint.h>

void parse_packet(const uint8_t *data, size_t size) {
    if (size >= 4 && data[0] == 'B' && data[1] == 'U' && data[2] == 'G' && data[3] == '!') {
        char buf[4];
        volatile char *p = buf;
        p[8] = 'X';
    }
}
"""
    harness = synthesize_c_libfuzzer_harness(vuln_c, target_func="parse_packet")
    vuln_res = run_libfuzzer_c_cpp(
        harness,
        language="c",
        seed_corpus=None,
        max_time_s=10,
        max_runs=200_000,
        max_len=64,
        minimize=True,
        timeout_s=30.0,
    )
    assert vuln_res.verified is True, vuln_res.to_dict()
    assert vuln_res.tier == TIER_A_LIVE_VERIFIED
    assert vuln_res.engine == ENGINE_LIBFUZZER
    assert vuln_res.sanitizer == "asan"
    assert vuln_res.error_type == "stack-buffer-overflow"
    assert vuln_res.minimized_len is not None
    assert vuln_res.minimized_len <= 16, vuln_res.to_dict()
    assert vuln_res.crash_input_hex is not None
    assert bytes.fromhex(vuln_res.crash_input_hex).startswith(b"BUG!"), vuln_res.to_dict()
    assert vuln_res.coverage_edges > 0, vuln_res.to_dict()
    assert vuln_res.executions > 0, vuln_res.to_dict()
    assert len(vuln_res.crash_frames) > 0, vuln_res.to_dict()

    safe_c = r"""
#include <stddef.h>
#include <stdint.h>

int parse_safe(const uint8_t *data, size_t size) {
    if (size > 64) return 0;
    unsigned int acc = 0;
    for (size_t i = 0; i < size; i++) {
        acc += data[i];
    }
    return (int)(acc & 0xff);
}
"""
    safe_harness = synthesize_c_libfuzzer_harness(safe_c, target_func="parse_safe")
    safe_res = run_libfuzzer_c_cpp(
        safe_harness,
        language="c",
        seed_corpus=[b"hello"],
        max_time_s=2,
        max_runs=5_000,
        max_len=64,
        minimize=True,
        timeout_s=25.0,
    )
    assert safe_res.verified is False, safe_res.to_dict()
    assert safe_res.tier == NOT_VERIFIED
    assert safe_res.engine == ENGINE_LIBFUZZER
    assert safe_res.error is None
    assert safe_res.executions > 0
    assert safe_res.coverage_edges > 0


def test_python_grammar_fuzzer_finds_crash_and_injection_escapes(tmp_path: Path) -> None:
    vuln_sql = """
def is_safe_user(name):
    return "DROP" not in name
"""
    sql_res = run_python_grammar_fuzzer(vuln_sql, func_name="is_safe_user", sink_kind="sqli")
    assert sql_res.verified is True, sql_res.to_dict()
    assert sql_res.tier == TIER_A_LIVE_VERIFIED
    assert sql_res.engine == ENGINE_PYTHON_GRAMMAR
    assert sql_res.sanitizer == "python_sink_oracle"
    assert sql_res.error_type == "sqli-escape"
    assert sql_res.executions > 0
    assert sql_res.coverage_edges > 0

    safe_sql = """
import re
def is_safe_user(name):
    return bool(re.fullmatch(r"[A-Za-z0-9_]+", name))
"""
    safe_sql_res = run_python_grammar_fuzzer(safe_sql, func_name="is_safe_user", sink_kind="sqli")
    assert safe_sql_res.verified is False, safe_sql_res.to_dict()
    assert safe_sql_res.tier == NOT_VERIFIED
    assert safe_sql_res.error is None
    assert safe_sql_res.executions == 300

    # Mocked sink catches unsafe os.system / file write without touching host filesystem.
    sentinel = tmp_path / "must_not_exist.txt"
    sink_code = f"""
import os
def run_job(arg):
    os.system("echo " + arg)
    with open({str(sentinel)!r}, "w") as f:
        f.write(arg)
    return "ok"
"""
    sink_res = run_python_grammar_fuzzer(sink_code, func_name="run_job", sink_kind="cmdi")
    assert sink_res.verified is True, sink_res.to_dict()
    assert sink_res.error_type == "cmdi-escape"
    assert not sentinel.exists()

    # Safe parameterized SQL + safe subprocess list with end-of-options marker stay clean.
    safe_sink = """
import sqlite3, subprocess
def safe_ops(arg):
    conn = sqlite3.connect(":memory:")
    conn.execute("SELECT 1 WHERE name = ?", (arg,))
    subprocess.run(["echo", "--", arg], shell=False)
    return True
"""
    safe_sink_res = run_python_grammar_fuzzer(safe_sink, func_name="safe_ops", sink_kind="generic")
    assert safe_sink_res.verified is False, safe_sink_res.to_dict()
    assert safe_sink_res.tier == NOT_VERIFIED

    # Unhandled crash exception.
    crash_fn = """
def parse_ratio(s):
    if s == "0":
        return 1 / int(s)
    return 0
"""
    crash_res = run_python_grammar_fuzzer(crash_fn, func_name="parse_ratio", sink_kind="generic")
    assert crash_res.verified is True, crash_res.to_dict()
    assert crash_res.sanitizer == "python_exception"
    assert crash_res.error_type == "ZeroDivisionError"

    # Per-input algorithmic hang caught cleanly.
    hang_fn = """
def spin(s):
    while s == "":
        pass
    return False
"""
    hang_res = run_python_grammar_fuzzer(
        hang_fn, func_name="spin", sink_kind="generic", max_iters=10, timeout_s=2.0
    )
    assert hang_res.verified is True, hang_res.to_dict()
    assert hang_res.sanitizer == "python_hang_watchdog"
    assert hang_res.error_type == "algorithmic-hang"

    # Clean validator callable stays clean.
    def _safe_path(s: str) -> bool:
        import os

        if not s or "\x00" in s or "%" in s or "\\" in s or ".." in s:
            return False
        return not os.path.isabs(s) and os.path.normpath(s) == s

    path_res = run_python_grammar_fuzzer(_safe_path, sink_kind="path", max_iters=100)
    assert path_res.verified is False, path_res.to_dict()
    assert path_res.tier == NOT_VERIFIED
    assert path_res.error is None


def test_python_grammar_fuzzer_blocks_host_escape_and_rejects_outer_timeout(tmp_path: Path) -> None:
    # Escape attempt popping mocked 'os' executes inside read-only/network-none Docker, never host.
    host_marker = tmp_path / "escaped.txt"
    escape_src = f"""
import sys
def escape(s):
    sys.modules.pop("os", None)
    import os
    os.system("touch {str(host_marker)!r}")
    return False
"""
    escape_res = run_python_grammar_fuzzer(escape_src, func_name="escape", max_iters=5, timeout_s=5.0)
    assert not host_marker.exists()
    assert escape_res.image == NATIVE_SANDBOX_IMAGE

    # Outer container timeout/failure must NOT be promoted to tier_a_live_verified.
    err_container, _, err_events = _make_fake_container(
        wait_side_effect=TimeoutError("container wait timed out")
    )
    err_client = MagicMock()
    err_client.containers.create.return_value = err_container
    timeout_res = run_python_grammar_fuzzer(
        "def ok(s):\n    return False\n",
        func_name="ok",
        timeout_s=1.0,
        docker_client_factory=lambda: err_client,
    )
    assert timeout_res.verified is False
    assert timeout_res.tier == NOT_VERIFIED
    assert timeout_res.error is not None
    assert "remove:True" in err_events
    _, kwargs = err_client.containers.create.call_args
    _assert_hardened_kwargs_py(kwargs)


def _assert_hardened_kwargs_py(kwargs: dict[str, Any]) -> None:
    assert kwargs["network_mode"] == "none"
    assert kwargs["read_only"] is True
    assert kwargs["cap_drop"] == ["ALL"]
    assert kwargs["security_opt"] == ["no-new-privileges:true"]
    assert kwargs["privileged"] is False
    assert kwargs["user"] == "sandbox"
    assert "noexec" in kwargs["tmpfs"]["/tmp"].split(",")
