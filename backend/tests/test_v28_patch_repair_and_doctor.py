"""Tests for v28 sandbox web runtime doctor checks and bounded 1-round LLM patch repair."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import docker.errors
import pytest
from docker.errors import ImageNotFound

from app.services import runtime_doctor
from app.services.audit_engine import patch_auto_verifier as pav_mod
from app.services.audit_engine.patch_auto_verifier import (
    PATCH_APPLY_ERROR,
    PATCH_FAILED,
    PATCH_INCONCLUSIVE,
    PATCH_VERIFIED,
    auto_verify_top_patches,
    repair_failed_patch_with_llm,
    verify_finding_patch_script_red_blue,
)
from app.services.audit_engine.sandbox.models import SandboxProfile

_VULN_PY = (
    "def build_query(user_input: str) -> str:\n"
    '    return f"SELECT * FROM users WHERE name = \'{user_input}\'"\n'
)

_FIX_DIFF = (
    "--- a/vuln.py\n"
    "+++ b/vuln.py\n"
    "@@ -1,2 +1,2 @@\n"
    " def build_query(user_input: str) -> str:\n"
    '-    return f"SELECT * FROM users WHERE name = \'{user_input}\'"\n'
    '+    return "SELECT * FROM users WHERE name = ?"\n'
)

_INEFFECTIVE_DIFF = (
    "--- a/vuln.py\n"
    "+++ b/vuln.py\n"
    "@@ -1,2 +1,3 @@\n"
    " def build_query(user_input: str) -> str:\n"
    "+    # comment only, still vulnerable\n"
    '     return f"SELECT * FROM users WHERE name = \'{user_input}\'"\n'
)

_BROKEN_CONTEXT_DIFF = (
    "--- a/vuln.py\n"
    "+++ b/vuln.py\n"
    "@@ -1,2 +1,2 @@\n"
    " def nonexistent_func():\n"
    "-    return 1\n"
    "+    return 2\n"
)

_POC_SCRIPT = (
    "import os\n"
    "from pathlib import Path\n"
    "assert Path(os.environ['TARGET_ROOT']).is_dir()\n"
    "from vuln import build_query\n"
    "q = build_query(\"admin' OR '1'='1\")\n"
    "assert \"OR '1'='1\" in q, 'exploit blocked'\n"
    "print('VULN_CONFIRMED')\n"
)


def _local_test_runner(
    cmd: list[str], *, cwd: Path, env: dict[str, str], timeout: int
) -> tuple[int, str, str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


# ---------------------------------------------------------------------------
# 1. PATCH_FAILED -> PATCH_VERIFIED via 1-round repair
# ---------------------------------------------------------------------------


def test_patch_failed_repaired_to_verified_in_one_round(tmp_path: Path) -> None:
    vuln_file = tmp_path / "vuln.py"
    vuln_file.write_text(_VULN_PY + '# api_key = "sk-testsecretvalue1234567890"\n', encoding="utf-8")

    captured: list[dict[str, Any]] = []

    def _repair_fn(**kwargs: Any) -> str:
        captured.append(kwargs)
        return f"Here is the repaired patch:\n```diff\n{_FIX_DIFF}```\n"

    finding = {
        "finding_id": "F-V28-FAILED",
        "severity": "high",
        "verification_tier": "tier_b_script",
        "fix_diff": _INEFFECTIVE_DIFF,
        "poc_script": _POC_SCRIPT,
    }
    outcome = verify_finding_patch_script_red_blue(
        finding,
        tmp_path,
        timeout_seconds=15,
        runner=_local_test_runner,
        repair_fn=_repair_fn,
    )

    assert len(captured) == 1
    assert "vuln.py" in captured[0]["target_files"]
    assert "sk-testsecretvalue1234567890" not in captured[0]["target_files"]["vuln.py"]
    assert "VULN_CONFIRMED" in captured[0]["failure_output"]
    assert outcome.patch_status == PATCH_VERIFIED
    assert outcome.before_exploit_succeeded is True
    assert outcome.after_exploit_blocked is True
    assert outcome.repaired is True
    assert outcome.applied_diff == _FIX_DIFF
    assert outcome.applied_diff_sha256 == hashlib.sha256(_FIX_DIFF.encode("utf-8")).hexdigest()
    assert "1-round LLM patch repair" in outcome.summary_excerpt
    # Source tree remains completely untouched.
    assert "sk-testsecretvalue1234567890" in vuln_file.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 2. PATCH_APPLY_ERROR -> PATCH_VERIFIED via 1-round repair (and llm_service methods)
# ---------------------------------------------------------------------------


def test_patch_apply_error_repaired_to_verified_in_one_round(tmp_path: Path) -> None:
    (tmp_path / "vuln.py").write_text(_VULN_PY, encoding="utf-8")
    calls: list[Any] = []

    class _FakeCompleteLLM:
        async def complete(self, messages: list[dict[str, str]]) -> dict[str, str]:
            calls.append(messages)
            return {"content": f"```diff\n{_FIX_DIFF}```"}

    finding = {
        "finding_id": "F-V28-APPLY",
        "severity": "critical",
        "verification_tier": "tier_b_script",
        "fix_diff": _BROKEN_CONTEXT_DIFF,
        "poc_script": _POC_SCRIPT,
    }
    outcome = verify_finding_patch_script_red_blue(
        finding,
        tmp_path,
        timeout_seconds=15,
        runner=_local_test_runner,
        llm_service=_FakeCompleteLLM(),
    )

    assert len(calls) == 1
    assert outcome.patch_status == PATCH_VERIFIED
    assert outcome.repaired is True
    assert outcome.applied_diff_sha256 == hashlib.sha256(_FIX_DIFF.encode("utf-8")).hexdigest()
    assert "1-round LLM patch repair" in outcome.summary_excerpt


@pytest.mark.parametrize("method_name", ["chat", "generate"])
def test_repair_failed_patch_supports_chat_and_generate_llm_service(
    tmp_path: Path, method_name: str
) -> None:
    (tmp_path / "vuln.py").write_text(_VULN_PY, encoding="utf-8")
    seen: list[Any] = []

    class _Service:
        pass

    async def _impl(arg: Any) -> str:
        seen.append(arg)
        return f"```patch\n{_FIX_DIFF}```"

    svc = _Service()
    setattr(svc, method_name, _impl)

    repaired = repair_failed_patch_with_llm(
        _INEFFECTIVE_DIFF,
        "PoC still reproduced",
        tmp_path,
        failure_output="VULN_CONFIRMED",
        llm_service=svc,
    )
    assert len(seen) == 1
    assert repaired == _FIX_DIFF


# ---------------------------------------------------------------------------
# 3. Max-1-round cap & max_repair_rounds=0
# ---------------------------------------------------------------------------


def test_repair_stops_after_exactly_one_round_even_when_requested_higher(tmp_path: Path) -> None:
    (tmp_path / "vuln.py").write_text(_VULN_PY, encoding="utf-8")
    second_bad_diff = (
        "--- a/vuln.py\n"
        "+++ b/vuln.py\n"
        "@@ -1,2 +1,3 @@\n"
        " def build_query(user_input: str) -> str:\n"
        "+    # still not fixed\n"
        '     return f"SELECT * FROM users WHERE name = \'{user_input}\'"\n'
    )
    calls = {"count": 0}

    def _still_bad_repair(**_kwargs: Any) -> str:
        calls["count"] += 1
        return second_bad_diff

    finding = {
        "finding_id": "F-V28-CAP",
        "fix_diff": _INEFFECTIVE_DIFF,
        "poc_script": _POC_SCRIPT,
    }
    outcome = verify_finding_patch_script_red_blue(
        finding,
        tmp_path,
        timeout_seconds=15,
        runner=_local_test_runner,
        repair_fn=_still_bad_repair,
        max_repair_rounds=5,
    )

    assert calls["count"] == 1
    assert outcome.patch_status == PATCH_FAILED
    assert outcome.repaired is True
    assert outcome.applied_diff is None
    assert "1-round LLM patch repair" in outcome.summary_excerpt

    zero_calls = {"count": 0}

    def _never_called(**_kwargs: Any) -> str:
        zero_calls["count"] += 1
        return _FIX_DIFF

    zero_outcome = verify_finding_patch_script_red_blue(
        finding,
        tmp_path,
        timeout_seconds=15,
        runner=_local_test_runner,
        repair_fn=_never_called,
        max_repair_rounds=0,
    )
    assert zero_calls["count"] == 0
    assert zero_outcome.patch_status == PATCH_FAILED
    assert zero_outcome.repaired is False


def test_repair_repaired_flag_reflects_whether_retry_diff_applied(tmp_path: Path) -> None:
    (tmp_path / "vuln.py").write_text(_VULN_PY, encoding="utf-8")
    finding = {
        "finding_id": "F-V28-RETRY-FLAGS",
        "fix_diff": _INEFFECTIVE_DIFF,
        "poc_script": _POC_SCRIPT,
    }

    # Case A: retry diff fails to apply -> PATCH_APPLY_ERROR with repaired=False.
    apply_err = verify_finding_patch_script_red_blue(
        finding,
        tmp_path,
        timeout_seconds=15,
        runner=_local_test_runner,
        repair_fn=lambda **_kw: _BROKEN_CONTEXT_DIFF,
    )
    assert apply_err.patch_status == PATCH_APPLY_ERROR
    assert apply_err.repaired is False
    assert apply_err.applied_diff is None

    # Case B: retry diff applies cleanly onto blue_retry but Blue times out ->
    # PATCH_INCONCLUSIVE with repaired=True (and applied_diff kept None).
    run_count = {"n": 0}

    def _timeout_on_retry_runner(
        cmd: list[str], *, cwd: Path, env: dict[str, str], timeout: int
    ) -> tuple[int, str, str]:
        run_count["n"] += 1
        if run_count["n"] == 3:
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)
        return _local_test_runner(cmd, cwd=cwd, env=env, timeout=timeout)

    inconc = verify_finding_patch_script_red_blue(
        finding,
        tmp_path,
        timeout_seconds=15,
        runner=_timeout_on_retry_runner,
        repair_fn=lambda **_kw: _FIX_DIFF,
    )
    assert run_count["n"] == 3
    assert inconc.patch_status == PATCH_INCONCLUSIVE
    assert inconc.repaired is True
    assert inconc.applied_diff is None


# ---------------------------------------------------------------------------
# 4. Symlink refusal, byte cap, traversal refusal, and zero host subprocess.run PoC
# ---------------------------------------------------------------------------


def test_repair_refuses_symlink_and_traversal_targets(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside_secret.py"
    outside.write_text('SECRET = "super_secret_outside_value"\n', encoding="utf-8")
    link = repo / "vuln.py"
    link.symlink_to(outside)

    called = {"count": 0}

    def _repair_spy(**_kwargs: Any) -> str:
        called["count"] += 1
        return _FIX_DIFF

    assert (
        repair_failed_patch_with_llm(
            _BROKEN_CONTEXT_DIFF,
            "apply failed",
            repo,
            repair_fn=_repair_spy,
        )
        is None
    )
    assert called["count"] == 0

    traversal_diff = (
        "--- a/../outside_secret.py\n"
        "+++ b/../outside_secret.py\n"
        "@@ -1,1 +1,1 @@\n"
        '-SECRET = "x"\n'
        '+SECRET = "y"\n'
    )
    assert (
        repair_failed_patch_with_llm(
            traversal_diff,
            "apply failed",
            repo,
            repair_fn=_repair_spy,
        )
        is None
    )
    assert called["count"] == 0


def test_repair_caps_target_file_bytes_and_redacts(tmp_path: Path) -> None:
    huge = 'TOKEN = "sk-abcdefghijklmnop123456"\n' + ("x = 1\n" * 20_000)
    (tmp_path / "vuln.py").write_text(huge, encoding="utf-8")
    captured: dict[str, Any] = {}

    def _repair_fn(**kwargs: Any) -> str:
        captured.update(kwargs)
        return _FIX_DIFF

    repair_failed_patch_with_llm(
        _INEFFECTIVE_DIFF,
        "failed with api_key=sk-failuresecret999999",
        tmp_path,
        failure_output="Authorization: Bearer super_secret_bearer_token",
        repair_fn=_repair_fn,
    )
    content = captured["target_files"]["vuln.py"]
    assert "sk-abcdefghijklmnop123456" not in content
    assert "...[truncated]" in content
    assert len(content.encode("utf-8")) <= 64 * 1024 + 64
    assert "sk-failuresecret999999" not in captured["failure_summary"]
    assert "super_secret_bearer_token" not in captured["failure_output"]


def test_repair_rerun_uses_isolated_container_never_host_subprocess(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "vuln.py").write_text(_VULN_PY, encoding="utf-8")
    real_subprocess_run = subprocess.run
    container_calls: list[dict[str, Any]] = []

    def _forbid_poc_subprocess(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        if isinstance(cmd, list) and cmd and os.path.basename(str(cmd[0])) == "git":
            return real_subprocess_run(cmd, *args, **kwargs)
        raise AssertionError(f"Host subprocess.run must never execute PoC scripts: {cmd!r}")

    def _fake_container(**kwargs: Any) -> tuple[str, int, int, str, str, str]:
        container_calls.append(kwargs)
        if len(container_calls) in {1, 2}:
            return "ok", 0, 5, "", "VULN_CONFIRMED\n", ""
        return "ok", 1, 5, "", "", "AssertionError: exploit blocked\n"

    monkeypatch.setattr(pav_mod.subprocess, "run", _forbid_poc_subprocess)
    monkeypatch.setattr(pav_mod, "_run_isolated_container", _fake_container)

    finding = {
        "finding_id": "F-V28-ISO-REPAIR",
        "fix_diff": _INEFFECTIVE_DIFF,
        "poc_script": _POC_SCRIPT,
    }
    outcome = verify_finding_patch_script_red_blue(
        finding,
        tmp_path,
        timeout_seconds=15,
        repair_fn=lambda **_kw: _FIX_DIFF,
    )

    assert len(container_calls) == 3  # red, initial blue (fails), repaired blue (verified)
    assert outcome.patch_status == PATCH_VERIFIED
    assert outcome.repaired is True
    assert outcome.applied_diff_sha256 == hashlib.sha256(_FIX_DIFF.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# 5. llm_service=None & PATCH_INCONCLUSIVE make zero repair attempts
# ---------------------------------------------------------------------------


def test_no_llm_service_and_inconclusive_skip_repair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "vuln.py").write_text(_VULN_PY, encoding="utf-8")
    finding = {
        "finding_id": "F-V28-NONE",
        "severity": "high",
        "verification_tier": "tier_b_script",
        "fix_diff": _INEFFECTIVE_DIFF,
        "poc_script": _POC_SCRIPT,
    }

    spy = MagicMock(return_value=_FIX_DIFF)
    monkeypatch.setattr(pav_mod, "repair_failed_patch_with_llm", spy)

    outcomes = auto_verify_top_patches(
        [finding],
        tmp_path,
        max_auto=3,
        allow_script_red_blue=True,
        timeout_seconds=15,
        runner=_local_test_runner,
    )
    assert outcomes["F-V28-NONE"].patch_status == PATCH_FAILED
    assert spy.call_count == 0

    # Even with repair_fn supplied, PATCH_INCONCLUSIVE (e.g. Docker unavailable) must not trigger repair.
    def _no_docker(*_args: Any, **_kwargs: Any) -> Any:
        raise docker.errors.DockerException("offline")

    monkeypatch.setattr(pav_mod, "create_docker_client", _no_docker)
    repair_calls = {"count": 0}
    inconc = verify_finding_patch_script_red_blue(
        finding,
        tmp_path,
        timeout_seconds=15,
        repair_fn=lambda **_kw: (repair_calls.__setitem__("count", repair_calls["count"] + 1) or _FIX_DIFF),
    )
    assert inconc.patch_status == PATCH_INCONCLUSIVE
    assert repair_calls["count"] == 0


def test_auto_verify_top_patches_forwards_repair_fn(tmp_path: Path) -> None:
    (tmp_path / "vuln.py").write_text(_VULN_PY, encoding="utf-8")
    calls = {"count": 0}

    def _repair_fn(**_kw: Any) -> str:
        calls["count"] += 1
        return _FIX_DIFF

    outcomes = auto_verify_top_patches(
        [
            {
                "finding_id": "F-V28-FWD",
                "severity": "high",
                "verification_tier": "tier_b_script",
                "fix_diff": _BROKEN_CONTEXT_DIFF,
                "poc_script": _POC_SCRIPT,
            }
        ],
        tmp_path,
        max_auto=3,
        allow_script_red_blue=True,
        timeout_seconds=15,
        runner=_local_test_runner,
        repair_fn=_repair_fn,
        max_repair_rounds=1,
    )
    assert calls["count"] == 1
    assert outcomes["F-V28-FWD"].patch_status == PATCH_VERIFIED
    assert outcomes["F-V28-FWD"].repaired is True


# ---------------------------------------------------------------------------
# 6. runtime_doctor: sandbox_web_runtimes & llm_provider_summary
# ---------------------------------------------------------------------------


def test_runtime_doctor_web_runtimes_and_llm_summary_mocked_docker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHADOWLENS_ANALYSIS_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.delenv("SANDBOX_IMAGE", raising=False)
    monkeypatch.setenv("LLM_PROVIDER", "deepseek")
    monkeypatch.setenv("LLM_MODEL", "deepseek-chat")
    monkeypatch.setenv("LLM_API_KEY", "sk-topsecret-llm-key-999999")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-deepseek-secret-888888")
    monkeypatch.setenv("LLM_BASE_URL", "https://user:pass@relay.internal.example/v1")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-secret-777777")
    monkeypatch.setenv("MODEL_ALLOWED_ENDPOINTS", "https://relay.internal.example")
    monkeypatch.setenv("ALLOW_CUSTOM_MODEL_ENDPOINTS", "true")

    fake_client = MagicMock()
    fake_client.ping.return_value = True
    fake_client.info.return_value = {"ServerVersion": "27.2.0", "NCPU": 4}
    fake_client.images.get.side_effect = lambda name: (
        SimpleNamespace(attrs={"Size": 400_000_000})
        if name == SandboxProfile.BASE.image
        else (_ for _ in ()).throw(ImageNotFound(name))
    )
    fake_client.containers.run.return_value = json.dumps(
        {
            "fastapi": True,
            "uvicorn": True,
            "flask": True,
            "starlette": True,
            "httpx": True,
            "node": True,
        }
    ).encode("utf-8")

    monkeypatch.setattr(runtime_doctor, "create_docker_client", lambda timeout=5: fake_client)
    monkeypatch.setattr(runtime_doctor.shutil, "which", lambda _tool: None)

    health = runtime_doctor.collect_runtime_health()
    web = health["sandbox_web_runtimes"]
    assert web["image"] == "deepaudit/sandbox-base:latest"
    assert web["status"] == "ready"
    assert web["image_present"] is True
    assert web["missing"] == []
    assert web["runtimes"] == {
        "fastapi": True,
        "uvicorn": True,
        "flask": True,
        "starlette": True,
        "httpx": True,
        "node": True,
    }
    fake_client.images.pull.assert_not_called()

    llm_summary = health["llm_provider_summary"]
    assert llm_summary["provider"] == "deepseek"
    assert llm_summary["model"] == "deepseek-chat"
    assert llm_summary["model_configured"] is True
    assert llm_summary["api_key_configured"] is True
    assert llm_summary["custom_endpoint_configured"] is True
    assert llm_summary["allow_custom_endpoints"] is True
    assert llm_summary["endpoint_allowlist_configured"] is True
    assert "deepseek" in llm_summary["configured_provider_keys"]
    assert "openai" in llm_summary["configured_provider_keys"]

    serialized = json.dumps(health)
    for secret in (
        "sk-topsecret-llm-key-999999",
        "sk-deepseek-secret-888888",
        "sk-openai-secret-777777",
        "user:pass",
        "relay.internal.example",
    ):
        assert secret not in serialized


def test_runtime_doctor_web_runtimes_degraded_and_missing_docker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHADOWLENS_ANALYSIS_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.delenv("SANDBOX_IMAGE", raising=False)
    monkeypatch.setattr(runtime_doctor.shutil, "which", lambda _tool: None)

    # Case A: image present, flask/starlette missing -> degraded.
    degraded_client = MagicMock()
    degraded_client.ping.return_value = True
    degraded_client.info.return_value = {"ServerVersion": "27.2.0"}
    degraded_client.images.get.side_effect = lambda name: (
        SimpleNamespace(attrs={"Size": 300_000_000})
        if name == "deepaudit/sandbox-base:latest"
        else (_ for _ in ()).throw(ImageNotFound(name))
    )
    degraded_client.containers.run.return_value = json.dumps(
        {
            "fastapi": True,
            "uvicorn": True,
            "flask": False,
            "starlette": False,
            "httpx": True,
            "node": True,
        }
    ).encode("utf-8")
    monkeypatch.setattr(runtime_doctor, "create_docker_client", lambda timeout=5: degraded_client)
    degraded_health = runtime_doctor.collect_runtime_health()
    assert degraded_health["sandbox_web_runtimes"]["status"] == "degraded"
    assert degraded_health["sandbox_web_runtimes"]["missing"] == ["flask", "starlette"]
    degraded_client.images.pull.assert_not_called()

    # Case B: image missing -> unavailable without pull or container run.
    missing_img_client = MagicMock()
    missing_img_client.ping.return_value = True
    missing_img_client.info.return_value = {"ServerVersion": "27.2.0"}
    missing_img_client.images.get.side_effect = ImageNotFound("missing")
    monkeypatch.setattr(
        runtime_doctor, "create_docker_client", lambda timeout=5: missing_img_client
    )
    missing_health = runtime_doctor.collect_runtime_health()
    assert missing_health["sandbox_web_runtimes"]["status"] == "unavailable"
    assert missing_health["sandbox_web_runtimes"]["image_present"] is False
    assert missing_health["sandbox_web_runtimes"]["error"] == "image_not_found"
    missing_img_client.containers.run.assert_not_called()
    missing_img_client.images.pull.assert_not_called()

    # Case C: Docker daemon unreachable -> unavailable fallback.
    def _boom(timeout: int = 5) -> Any:
        raise docker.errors.DockerException("daemon unreachable unix:///Users/alice/docker.sock")

    monkeypatch.setattr(runtime_doctor, "create_docker_client", _boom)
    offline_health = runtime_doctor.collect_runtime_health()
    assert offline_health["sandbox_web_runtimes"]["status"] == "unavailable"
    assert offline_health["sandbox_web_runtimes"]["image_present"] is False
    assert offline_health["sandbox_web_runtimes"]["error"] == "docker_unavailable"
    assert "alice" not in json.dumps(offline_health)


def test_runtime_doctor_web_runtimes_detached_lifecycle_and_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHADOWLENS_ANALYSIS_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.delenv("SANDBOX_IMAGE", raising=False)
    monkeypatch.setattr(runtime_doctor.shutil, "which", lambda _tool: None)

    events: list[str] = []
    container = MagicMock()
    container.wait.side_effect = lambda timeout: (events.append(f"wait:{timeout}") or {"StatusCode": 0})
    container.logs.side_effect = lambda stdout, stderr: (
        events.append(f"logs:{stdout}:{stderr}")
        or json.dumps(
            {
                "fastapi": True,
                "uvicorn": True,
                "flask": True,
                "starlette": True,
                "httpx": True,
                "node": True,
            }
        ).encode("utf-8")
    )
    container.remove.side_effect = lambda force: events.append(f"remove:{force}")

    client = MagicMock()
    client.ping.return_value = True
    client.info.return_value = {"ServerVersion": "27.2.0"}
    client.images.get.side_effect = lambda name: (
        SimpleNamespace(attrs={"Size": 300_000_000})
        if name == "deepaudit/sandbox-base:latest"
        else (_ for _ in ()).throw(ImageNotFound(name))
    )
    client.containers.run.return_value = container
    monkeypatch.setattr(runtime_doctor, "create_docker_client", lambda timeout=5: client)

    health = runtime_doctor.collect_runtime_health()
    assert health["sandbox_web_runtimes"]["status"] == "ready"
    assert health["sandbox_web_runtimes"]["error"] is None
    assert events == ["wait:5", "logs:True:False", "remove:True"]
    kwargs = client.containers.run.call_args.kwargs
    assert kwargs["detach"] is True
    assert "remove" not in kwargs
    assert kwargs["labels"] == {
        "shadowlens.managed": "true",
        "shadowlens.purpose": "runtime-doctor-web-probe",
    }

    # Cleanup runs even when wait() raises, and NotFound from remove() is ignored.
    err_events: list[str] = []
    failing_container = MagicMock()
    failing_container.wait.side_effect = docker.errors.DockerException("wait timeout")
    failing_container.remove.side_effect = lambda force: (
        err_events.append(f"remove:{force}")
        or (_ for _ in ()).throw(docker.errors.NotFound("already gone"))
    )
    err_client = MagicMock()
    err_client.images.get.return_value = SimpleNamespace(attrs={"Size": 1})
    err_client.containers.run.return_value = failing_container
    res = runtime_doctor._probe_sandbox_web_runtimes(err_client, known_base_image_present=True)
    assert res["status"] == "unavailable"
    assert res["image_present"] is True
    assert res["error"] == "wait timeout"
    assert err_events == ["remove:True"]

    # Non-zero exit code reports unavailable and still removes container.
    exit_container = MagicMock()
    exit_container.wait.return_value = {"StatusCode": 124}
    exit_client = MagicMock()
    exit_client.containers.run.return_value = exit_container
    exit_res = runtime_doctor._probe_sandbox_web_runtimes(exit_client, known_base_image_present=True)
    assert exit_res["status"] == "unavailable"
    assert exit_res["error"] == "probe_exit_124"
    exit_container.logs.assert_not_called()
    exit_container.remove.assert_called_once_with(force=True)

    # None return from containers.run maps cleanly to probe_unavailable.
    none_client = MagicMock()
    none_client.containers.run.return_value = None
    none_res = runtime_doctor._probe_sandbox_web_runtimes(none_client, known_base_image_present=True)
    assert none_res["status"] == "unavailable"
    assert none_res["image_present"] is True
    assert none_res["error"] == "probe_unavailable"
