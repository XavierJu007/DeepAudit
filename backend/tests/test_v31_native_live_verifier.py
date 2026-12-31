"""Unit and real-Docker integration tests for ShadowLens v31.0 native live verifier."""

from __future__ import annotations

import json
import socket
from typing import Any
from unittest.mock import MagicMock

import pytest
from docker.errors import DockerException, ImageNotFound

from app.services.audit_engine.native_live_verifier import (
    GO_SANDBOX_IMAGE,
    NATIVE_SANDBOX_IMAGE,
    NOT_VERIFIED,
    TIER_A_LIVE_VERIFIED,
    NativeProofResult,
    verify_c_cpp_memory_safety,
    verify_go_data_race,
    verify_redos_backtracking,
    verify_rust_safety,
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


def _assert_hardened_kwargs(kwargs: dict[str, Any], *, expected_tmpfs_exec: str = "/tmp") -> None:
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
    tmpfs_opts = kwargs["tmpfs"][expected_tmpfs_exec]
    assert "exec" in tmpfs_opts.split(",")
    assert "noexec" not in tmpfs_opts.split(",")


def test_c_cpp_asan_mocked_hardening_redaction_and_truncation() -> None:
    long_output = "X" * 5000 + " token=sk-supersecret12345 /Users/alice/secret/main.c"
    payload = {
        "mode": "c_cpp_asan",
        "compiled": True,
        "triggered": True,
        "sanitizer": "asan",
        "error_type": "stack-buffer-overflow",
        "stack_frames": [
            "#0 0x401234 in main /Users/alice/src/vuln.c:5",
            "#1 0x7f0000 in __libc_start_main",
        ],
        "trigger_input": "A" * 64 + " api_key=sk-trigger99999",
        "stdout": long_output,
        "stderr": "ERROR: AddressSanitizer: stack-buffer-overflow token=sk-stderr77777",
        "error": None,
    }
    container, sent_chunks, events = _make_fake_container(
        stdout_bytes=(json.dumps(payload) + "\n").encode("utf-8")
    )
    client = MagicMock()
    client.containers.create.return_value = container

    result = verify_c_cpp_memory_safety(
        "int main(){return 0;}",
        language="c",
        seeds=["AAAA"],
        input_mode="argv",
        args=["--flag"],
        max_iters=8,
        timeout_s=15.0,
        docker_client_factory=lambda: client,
    )
    assert isinstance(result, NativeProofResult)
    assert result.verified is True
    assert result.tier == TIER_A_LIVE_VERIFIED
    assert result.mode == "c_cpp_asan"
    assert result.sanitizer == "asan"
    assert result.error_type == "stack-buffer-overflow"
    assert result.image == NATIVE_SANDBOX_IMAGE
    assert len(result.crash_frames) == 2
    assert len(result.stdout_preview) <= 2048
    assert result.to_dict()["tier"] == TIER_A_LIVE_VERIFIED

    serialized = json.dumps(result.to_dict())
    for secret in ("sk-supersecret12345", "sk-trigger99999", "sk-stderr77777", "alice"):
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
    assert sent_job["mode"] == "c_cpp_asan"
    assert sent_job["input_mode"] == "argv"
    assert sent_job["args"] == ["--flag"]
    assert sent_job["seeds"] == ["AAAA"]
    assert sent_job["max_iters"] == 8

    assert f"shutdown:{socket.SHUT_WR}" in events
    assert "remove:True" in events
    client.close.assert_called_once()


def test_c_cpp_ubsan_and_rust_parsing_plus_cleanup_on_failure() -> None:
    ubsan_payload = {
        "mode": "c_cpp_asan",
        "compiled": True,
        "triggered": True,
        "sanitizer": "ubsan",
        "error_type": "runtime error: signed integer overflow",
        "stack_frames": ["#0 0x1234 in main"],
        "trigger_input": "2147483647",
        "stdout": "",
        "stderr": "target.c:4:12: runtime error: signed integer overflow",
        "error": None,
    }
    c_container, _, c_events = _make_fake_container(
        stdout_bytes=(json.dumps(ubsan_payload) + "\n").encode("utf-8")
    )
    c_client = MagicMock()
    c_client.containers.create.return_value = c_container
    ubsan_res = verify_c_cpp_memory_safety(
        "int main(){return 0;}", docker_client_factory=lambda: c_client
    )
    assert ubsan_res.verified is True
    assert ubsan_res.sanitizer == "ubsan"
    assert "signed integer overflow" in (ubsan_res.error_type or "")
    assert "remove:True" in c_events

    rust_payload = {
        "mode": "rust_check",
        "compiled": True,
        "triggered": True,
        "sanitizer": "rust_panic",
        "error_type": "index-out-of-bounds",
        "stack_frames": ["0: rust_begin_unwind"],
        "trigger_input": "",
        "stdout": "",
        "stderr": "thread 'main' panicked at index out of bounds",
        "error": None,
    }
    r_container, r_sent, r_events = _make_fake_container(
        stdout_bytes=(json.dumps(rust_payload) + "\n").encode("utf-8")
    )
    r_client = MagicMock()
    r_client.containers.create.return_value = r_container
    rust_res = verify_rust_safety("fn main() {}", docker_client_factory=lambda: r_client)
    assert rust_res.verified is True
    assert rust_res.tier == TIER_A_LIVE_VERIFIED
    assert rust_res.sanitizer == "rust_panic"
    assert rust_res.error_type == "index-out-of-bounds"
    assert json.loads(r_sent[0].decode("utf-8"))["mode"] == "rust_check"
    assert "remove:True" in r_events

    err_container, _, err_events = _make_fake_container(
        wait_side_effect=TimeoutError("container timed out token=sk-errsecret123")
    )
    err_client = MagicMock()
    err_client.containers.create.return_value = err_container
    err_res = verify_rust_safety("fn main() {}", docker_client_factory=lambda: err_client)
    assert err_res.verified is False
    assert err_res.tier == NOT_VERIFIED
    assert err_res.error is not None
    assert "sk-errsecret123" not in err_res.error
    assert "remove:True" in err_events
    err_client.close.assert_called_once()


def test_redos_mocked_curve_and_subprocess_fallback() -> None:
    mock_probe = {
        "mode": "redos_probe",
        "lengths": [14, 18, 22, 26],
        "timings_ms": [0.5, 8.0, 140.0, None],
        "timed_out_at": 26,
        "growth_ratio": 17.5,
        "catastrophic": False,
        "triggered": False,
        "error": None,
    }
    container, sent, events = _make_fake_container(
        stdout_bytes=(json.dumps(mock_probe) + "\n").encode("utf-8")
    )
    client = MagicMock()
    client.containers.create.return_value = container

    res = verify_redos_backtracking(
        r"(a+)+$",
        docker_client_factory=lambda: client,
        use_docker=True,
    )
    assert res.verified is True
    assert res.tier == TIER_A_LIVE_VERIFIED
    assert res.sanitizer == "redos_timing"
    assert res.timing_curve is not None
    assert res.timing_curve["catastrophic"] is True
    assert res.timing_curve["timed_out_at"] == 26
    assert res.timing_curve["growth_ratio"] == 17.5
    assert json.loads(sent[0].decode("utf-8"))["match_func"] == "match"
    assert "remove:True" in events

    sub_vuln = verify_redos_backtracking(
        r"(a+)+$",
        pump="a",
        prefix="",
        suffix="!",
        lengths=(14, 18, 22, 26),
        per_length_timeout_s=0.6,
        total_timeout_s=6.0,
        use_docker=False,
    )
    assert sub_vuln.verified is True
    assert sub_vuln.tier == TIER_A_LIVE_VERIFIED
    assert sub_vuln.image == "local-subprocess"
    assert sub_vuln.timing_curve is not None
    assert sub_vuln.timing_curve["catastrophic"] is True

    sub_safe = verify_redos_backtracking(
        r"^a+$",
        pump="a",
        prefix="",
        suffix="!",
        lengths=(14, 18, 22, 26),
        per_length_timeout_s=0.6,
        total_timeout_s=6.0,
        use_docker=False,
    )
    assert sub_safe.verified is False
    assert sub_safe.tier == NOT_VERIFIED
    assert sub_safe.timing_curve is not None
    assert sub_safe.timing_curve["catastrophic"] is False


def test_go_race_mocked_parsing_and_hardening() -> None:
    race_output = "\n".join(
        [
            "=== RUN   TestRace",
            "==================",
            "WARNING: DATA RACE",
            "Write at 0x00c00001c0b8 by goroutine 7:",
            "  shadowlens.local/racecheck.TestRace.func1()",
            "      /tmp/sl_go_abc/target_test.go:10 +0x3c",
            "Previous read at 0x00c00001c0b8 by goroutine 8:",
            "  shadowlens.local/racecheck.TestRace.func2()",
            "      /tmp/sl_go_abc/target_test.go:14 +0x30",
            "==================",
        ]
    )
    driver_json = {
        "mode": "go_race",
        "race_detected": True,
        "exit_code": 66,
        "stdout": race_output,
        "stderr": "",
        "error": None,
    }
    container, sent, events = _make_fake_container(
        stdout_bytes=(json.dumps(driver_json) + "\n").encode("utf-8")
    )
    client = MagicMock()
    client.containers.create.return_value = container

    res = verify_go_data_race(
        "package racecheck\nimport \"testing\"\nfunc TestRace(t *testing.T) {}\n",
        docker_client_factory=lambda: client,
    )
    assert res.verified is True
    assert res.tier == TIER_A_LIVE_VERIFIED
    assert res.mode == "go_race"
    assert res.sanitizer == "go_race"
    assert res.error_type == "data-race"
    assert res.image == GO_SANDBOX_IMAGE
    assert any("WARNING: DATA RACE" in frame for frame in res.crash_frames)
    assert any("target_test.go:10" in frame for frame in res.crash_frames)

    args, kwargs = client.containers.create.call_args
    assert args[0] == GO_SANDBOX_IMAGE
    assert kwargs["mem_limit"] == "1g"
    assert kwargs["pids_limit"] == 256
    assert kwargs["environment"]["GOMAXPROCS"] == "2"
    _assert_hardened_kwargs(kwargs, expected_tmpfs_exec="/tmp")
    assert "exec" in kwargs["tmpfs"]["/home/sandbox"].split(",")
    assert sent[0].endswith(b"\n")
    assert "remove:True" in events


def test_input_validation_rejects_bad_args_before_docker() -> None:
    factory = MagicMock()
    with pytest.raises(ValueError):
        verify_c_cpp_memory_safety("   ", docker_client_factory=factory)
    with pytest.raises(ValueError):
        verify_c_cpp_memory_safety("int main(){}", language="java", docker_client_factory=factory)
    with pytest.raises(ValueError):
        verify_rust_safety("", docker_client_factory=factory)
    with pytest.raises(ValueError):
        verify_rust_safety("fn main(){}", input_mode="env", docker_client_factory=factory)
    with pytest.raises(ValueError):
        verify_redos_backtracking("(unclosed", docker_client_factory=factory)
    with pytest.raises(ValueError):
        verify_redos_backtracking("^a+$", lengths=(), docker_client_factory=factory)
    with pytest.raises(ValueError):
        verify_go_data_race("", docker_client_factory=factory)
    factory.assert_not_called()


def test_live_docker_c_asan_stack_overflow_and_safe_control() -> None:
    assert _image_exists(NATIVE_SANDBOX_IMAGE), f"Missing {NATIVE_SANDBOX_IMAGE}"

    vuln_c = r"""
#include <string.h>
int main(int argc, char **argv) {
    char buf[8];
    if (argc > 1) {
        strcpy(buf, argv[1]);
    }
    return buf[0];
}
"""
    vuln_res = verify_c_cpp_memory_safety(
        vuln_c,
        language="c",
        input_mode="argv",
        seeds=["A" * 32],
        timeout_s=20.0,
    )
    assert vuln_res.verified is True, vuln_res.to_dict()
    assert vuln_res.tier == TIER_A_LIVE_VERIFIED
    assert vuln_res.sanitizer == "asan"
    assert vuln_res.error_type == "stack-buffer-overflow"
    assert len(vuln_res.crash_frames) > 0

    safe_c = r"""
#include <stdio.h>
int main(int argc, char **argv) {
    char buf[8];
    const char *src = (argc > 1) ? argv[1] : "";
    snprintf(buf, sizeof(buf), "%s", src);
    return 0;
}
"""
    safe_res = verify_c_cpp_memory_safety(
        safe_c,
        language="c",
        input_mode="argv",
        seeds=["A" * 64],
        max_iters=8,
        timeout_s=20.0,
    )
    assert safe_res.verified is False, safe_res.to_dict()
    assert safe_res.tier == NOT_VERIFIED
    assert safe_res.error is None


def test_live_docker_c_ubsan_signed_integer_overflow() -> None:
    assert _image_exists(NATIVE_SANDBOX_IMAGE), f"Missing {NATIVE_SANDBOX_IMAGE}"

    ubsan_c = r"""
#include <limits.h>
#include <stdlib.h>
int main(int argc, char **argv) {
    int delta = (argc > 1) ? atoi(argv[1]) : 1;
    volatile int x = INT_MAX;
    volatile int y = x + delta;
    return y == 0 ? 1 : 0;
}
"""
    res = verify_c_cpp_memory_safety(
        ubsan_c,
        language="c",
        input_mode="argv",
        seeds=["1"],
        max_iters=4,
        timeout_s=20.0,
    )
    assert res.verified is True, res.to_dict()
    assert res.tier == TIER_A_LIVE_VERIFIED
    assert res.sanitizer == "ubsan"
    assert "signed integer overflow" in (res.error_type or "")


def test_live_docker_rust_oob_panic() -> None:
    assert _image_exists(NATIVE_SANDBOX_IMAGE), f"Missing {NATIVE_SANDBOX_IMAGE}"

    rust_src = r"""
fn main() {
    let arr = [10, 20, 30];
    let idx: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(10);
    println!("{}", arr[idx]);
}
"""
    res = verify_rust_safety(
        rust_src,
        input_mode="argv",
        seeds=["10"],
        timeout_s=25.0,
    )
    assert res.verified is True, res.to_dict()
    assert res.tier == TIER_A_LIVE_VERIFIED
    assert res.sanitizer == "rust_panic"
    assert res.error_type == "index-out-of-bounds"


def test_live_docker_redos_catastrophic_and_linear_control() -> None:
    assert _image_exists(NATIVE_SANDBOX_IMAGE), f"Missing {NATIVE_SANDBOX_IMAGE}"

    vuln_res = verify_redos_backtracking(
        r"(a+)+$",
        pump="a",
        prefix="",
        suffix="!",
        lengths=(14, 18, 22, 26),
        match_func="match",
        per_length_timeout_s=1.0,
        total_timeout_s=12.0,
        use_docker=True,
    )
    assert vuln_res.verified is True, vuln_res.to_dict()
    assert vuln_res.tier == TIER_A_LIVE_VERIFIED
    assert vuln_res.timing_curve is not None
    assert vuln_res.timing_curve["catastrophic"] is True
    assert vuln_res.timing_curve["lengths"] == [14, 18, 22, 26]

    safe_res = verify_redos_backtracking(
        r"^a+$",
        pump="a",
        prefix="",
        suffix="!",
        lengths=(14, 18, 22, 26),
        match_func="match",
        per_length_timeout_s=1.0,
        total_timeout_s=12.0,
        use_docker=True,
    )
    assert safe_res.verified is False, safe_res.to_dict()
    assert safe_res.tier == NOT_VERIFIED
    assert safe_res.timing_curve is not None
    assert safe_res.timing_curve["catastrophic"] is False


def test_live_docker_go_race_data_race_and_mutex_control() -> None:
    assert _image_exists(GO_SANDBOX_IMAGE), f"Missing {GO_SANDBOX_IMAGE}"

    go_race_test = r"""
package racecheck

import (
	"sync"
	"testing"
)

func TestDataRace(t *testing.T) {
	var wg sync.WaitGroup
	counter := 0
	wg.Add(2)
	go func() {
		defer wg.Done()
		counter++
	}()
	go func() {
		defer wg.Done()
		counter++
	}()
	wg.Wait()
	if counter < 0 {
		t.Fatalf("unexpected %d", counter)
	}
}
"""
    vuln_res = verify_go_data_race(go_race_test, timeout_s=30.0)
    assert vuln_res.mode == "go_race"
    assert vuln_res.image == GO_SANDBOX_IMAGE
    assert vuln_res.error is None, vuln_res.to_dict()
    assert vuln_res.verified is True, vuln_res.to_dict()
    assert vuln_res.tier == TIER_A_LIVE_VERIFIED
    assert vuln_res.sanitizer == "go_race"
    assert vuln_res.error_type == "data-race"
    assert len(vuln_res.crash_frames) > 0, vuln_res.to_dict()
    assert any("WARNING: DATA RACE" in frame for frame in vuln_res.crash_frames)
    combined_preview = f"{vuln_res.stdout_preview}\n{vuln_res.stderr_preview}"
    assert combined_preview.strip()
    assert "WARNING: DATA RACE" in combined_preview

    go_safe_test = r"""
package racecheck

import (
	"sync"
	"testing"
)

func TestDataRaceSafe(t *testing.T) {
	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		counter int
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		mu.Lock()
		counter++
		mu.Unlock()
	}()
	go func() {
		defer wg.Done()
		mu.Lock()
		counter++
		mu.Unlock()
	}()
	wg.Wait()
	if counter != 2 {
		t.Fatalf("unexpected %d", counter)
	}
}
"""
    safe_res = verify_go_data_race(go_safe_test, timeout_s=30.0)
    assert safe_res.mode == "go_race"
    assert safe_res.image == GO_SANDBOX_IMAGE
    assert safe_res.error is None, safe_res.to_dict()
    assert safe_res.verified is False, safe_res.to_dict()
    assert safe_res.tier == NOT_VERIFIED
    assert safe_res.sanitizer is None
    assert safe_res.error_type is None
    assert safe_res.crash_frames == []
    assert "PASS" in safe_res.stdout_preview, safe_res.to_dict()
