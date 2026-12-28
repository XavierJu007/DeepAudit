"""ShadowLens v18 tests: new/deleted-file mode headers and Go offline patch verifier cache."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import docker.errors
import pytest

from app.services import patch_verification_service as pvs
from app.services.audit_engine import patch_auto_verifier as pav


def _make_fake_docker_client(
    *,
    exit_code: int = 0,
    stdout: bytes = b"",
    stderr: bytes = b"",
    volume_attrs: dict[str, Any] | None = None,
    volume_error: Exception | None = None,
    include_volumes_attr: bool = True,
) -> tuple[Any, MagicMock]:
    container = MagicMock()
    container.wait.return_value = {"StatusCode": exit_code}
    container.logs.side_effect = lambda *, stdout=True, stderr=False, tail=2000: (
        stdout_bytes if stdout else stderr_bytes
    )
    stdout_bytes = stdout
    stderr_bytes = stderr

    client = MagicMock()
    client.containers.run.return_value = container
    if not include_volumes_attr:
        del client.volumes
    elif volume_error is not None:
        client.volumes.get.side_effect = volume_error
    elif volume_attrs is not None:
        vol = MagicMock()
        vol.attrs = volume_attrs
        client.volumes.get.return_value = vol
    else:
        client.volumes.get.side_effect = docker.errors.NotFound("not found")
    return client, container


# ---------------------------------------------------------------------------
# 1. New-file and deleted-file mode header normalization + real git apply
# ---------------------------------------------------------------------------


def test_normalize_and_git_apply_new_go_file_without_git_header(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "plugin" / "http-getter").mkdir(parents=True)
    target_existing = repo / "plugin" / "http-getter" / "getter.go"
    target_existing.write_text(
        "package httpgetter\n\nfunc Fetch(url string) error {\n\treturn nil\n}\n",
        encoding="utf-8",
    )

    raw_diff = (
        "--- a/plugin/http-getter/getter.go\n"
        "+++ b/plugin/http-getter/getter.go\n"
        "@@ -3,3 +3,6 @@\n"
        " func Fetch(url string) error {\n"
        "+\tif err := ValidateURL(url); err != nil {\n"
        "+\t\treturn err\n"
        "+\t}\n"
        " \treturn nil\n"
        " }\n"
        "--- /dev/null\n"
        "+++ b/plugin/http-getter/validate.go\n"
        "@@ -0,0 +1,5 @@\n"
        "+package httpgetter\n"
        "+\n"
        "+func ValidateURL(url string) error {\n"
        "+\treturn nil\n"
        "+}\n"
    )

    normalized = pav._normalize_unified_diff_for_workspace(repo, raw_diff)
    assert "diff --git a/plugin/http-getter/validate.go b/plugin/http-getter/validate.go\nnew file mode 100644\n--- /dev/null\n" in normalized
    parsed = pvs._parse_unified_diff(normalized)
    assert len(parsed) == 2

    ok, msg = pav._validate_and_apply_git_patch(
        repo, tmp_path / "fix.patch", raw_diff, timeout_seconds=15, tmp_home=tmp_path
    )
    assert ok, msg
    assert "ValidateURL(url)" in target_existing.read_text(encoding="utf-8")
    new_file = repo / "plugin" / "http-getter" / "validate.go"
    assert new_file.is_file()
    assert "func ValidateURL(url string) error" in new_file.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "header_prefix",
    [
        "diff --git a/plugin/http-getter/validate.go b/plugin/http-getter/validate.go\n",
        (
            "diff --git a/plugin/http-getter/validate.go b/plugin/http-getter/validate.go\n"
            "index 0000000..1111111\n"
        ),
        (
            "diff --git a/plugin/http-getter/validate.go b/plugin/http-getter/validate.go\n"
            "new file mode 100644\n"
        ),
    ],
)
def test_normalize_and_git_apply_new_file_with_git_header(
    tmp_path: Path, header_prefix: str
) -> None:
    repo = tmp_path / "repo"
    (repo / "plugin" / "http-getter").mkdir(parents=True)

    raw_diff = (
        f"{header_prefix}"
        "--- /dev/null\n"
        "+++ b/plugin/http-getter/validate.go\n"
        "@@ -0,0 +1,3 @@\n"
        "+package httpgetter\n"
        "+\n"
        "+var OK = true\n"
    )

    normalized = pav._normalize_unified_diff_for_workspace(repo, raw_diff)
    assert normalized.count("new file mode 100644") == 1
    assert pvs._parse_unified_diff(normalized)[0].old_path is None

    ok, msg = pav._validate_and_apply_git_patch(
        repo, tmp_path / "fix.patch", raw_diff, timeout_seconds=15, tmp_home=tmp_path
    )
    assert ok, msg
    assert (repo / "plugin" / "http-getter" / "validate.go").read_text(encoding="utf-8") == (
        "package httpgetter\n\nvar OK = true\n"
    )


@pytest.mark.parametrize("with_git_header", [False, True])
def test_normalize_and_git_apply_deleted_file_without_mode_header(
    tmp_path: Path, with_git_header: bool
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    obsolete = repo / "obsolete.go"
    obsolete.write_text("package main\n\nvar Old = 1\n", encoding="utf-8")

    prefix = "diff --git a/obsolete.go b/obsolete.go\n" if with_git_header else ""
    raw_diff = (
        f"{prefix}"
        "--- a/obsolete.go\n"
        "+++ /dev/null\n"
        "@@ -1,3 +0,0 @@\n"
        "-package main\n"
        "-\n"
        "-var Old = 1\n"
    )

    normalized = pav._normalize_unified_diff_for_workspace(repo, raw_diff)
    assert "deleted file mode 100644\n--- a/obsolete.go\n+++ /dev/null\n" in normalized
    assert normalized.count("deleted file mode 100644") == 1
    assert pvs._parse_unified_diff(normalized)[0].new_path is None

    ok, msg = pav._validate_and_apply_git_patch(
        repo, tmp_path / "del.patch", raw_diff, timeout_seconds=15, tmp_home=tmp_path
    )
    assert ok, msg
    assert not obsolete.exists()


def test_normalize_preserves_existing_deleted_mode_and_rejects_symlink_mode(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "old.go").write_text("package main\n", encoding="utf-8")

    del_diff = (
        "diff --git a/old.go b/old.go\n"
        "deleted file mode 100755\n"
        "--- a/old.go\n"
        "+++ /dev/null\n"
        "@@ -1,1 +0,0 @@\n"
        "-package main\n"
    )
    normalized = pav._normalize_unified_diff_for_workspace(repo, del_diff)
    assert normalized.count("deleted file mode ") == 1
    assert "deleted file mode 100755" in normalized

    symlink_diff = (
        "diff --git a/link b/link\n"
        "new file mode 120000\n"
        "--- /dev/null\n"
        "+++ b/link\n"
        "@@ -0,0 +1,1 @@\n"
        "+/etc/passwd\n"
    )
    with pytest.raises(ValueError, match="Symlink"):
        pav._normalize_unified_diff_for_workspace(repo, symlink_diff)


# ---------------------------------------------------------------------------
# 2. _run_isolated_container writable Go env, 512m tmpfs, extra_ro_volumes
# ---------------------------------------------------------------------------


def test_run_isolated_container_go_env_tmpfs_and_extra_ro_volumes(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    client, container = _make_fake_docker_client(exit_code=0)

    status, code, _dur, _msg, _out, _err = pvs._run_isolated_container(
        image="golang:1.22-alpine",
        command_argv=["go", "test", "./..."],
        workspace_copy=repo,
        working_subdir=".",
        timeout_seconds=30,
        docker_client_factory=lambda: client,
        purpose="test-go",
        extra_ro_volumes={"shadowlens-base-go": "/go-base"},
        extra_env={
            "GOPROXY": "file:///go-base/cache/download,off",
            "GOSUMDB": "off",
            "": "ignored",
        },
    )

    assert status == "ok" and code == 0
    kwargs = client.containers.run.call_args.kwargs
    assert kwargs["tmpfs"] == {"/tmp": "size=512m,rw,nosuid,nodev,mode=1777"}
    assert kwargs["environment"]["GOPATH"] == "/tmp/gopath"
    assert kwargs["environment"]["GOMODCACHE"] == "/tmp/gomodcache"
    assert kwargs["environment"]["GOCACHE"] == "/tmp/gocache"
    assert kwargs["environment"]["GOTOOLCHAIN"] == "local"
    assert kwargs["environment"]["GOPROXY"] == "file:///go-base/cache/download,off"
    assert kwargs["environment"]["GOSUMDB"] == "off"
    assert "" not in kwargs["environment"]
    assert kwargs["volumes"]["shadowlens-base-go"] == {"bind": "/go-base", "mode": "ro"}
    container.remove.assert_called_once_with(force=True, v=True)


@pytest.mark.parametrize(
    "bad_volumes",
    [
        {"vol-a": "/workspace"},
        {"vol-a": "/workspace/sub"},
        {"vol-a": "/tmp"},
        {"vol-a": "/tmp/cache"},
        {"vol-a": "/shadowlens_poc"},
        {"vol-a": "relative/path"},
        {"vol-a": "/go/../workspace"},
        {"vol-a": "/go-base:rw"},
        {"vol-a": "/"},
        {"vol-a": "/go\nbase"},
        {"vol:bad": "/go-base"},
        {"vol-a": "/go-base", "vol-b": "/go-base"},
    ],
)
def test_run_isolated_container_rejects_invalid_extra_ro_volumes(
    tmp_path: Path, bad_volumes: dict[str, str]
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    client, _ = _make_fake_docker_client(exit_code=0)

    with pytest.raises(ValueError):
        pvs._run_isolated_container(
            image="golang:1.22-alpine",
            command_argv=["go", "test", "./..."],
            workspace_copy=repo,
            working_subdir=".",
            timeout_seconds=30,
            docker_client_factory=lambda: client,
            purpose="test-invalid-vol",
            extra_ro_volumes=bad_volumes,
        )
    client.containers.run.assert_not_called()


# ---------------------------------------------------------------------------
# 3. Prewarmed shadowlens-base-go mounting & offline marker classification
# ---------------------------------------------------------------------------


def test_run_tests_mounts_prewarmed_go_base_volume_ro(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    inspect_client, _ = _make_fake_docker_client(
        volume_attrs={"Labels": {"shadowlens.prewarm_base": "true"}}
    )
    run_client, _ = _make_fake_docker_client(exit_code=0)
    clients = iter([inspect_client, run_client])

    status, exit_code, _msg, _out, _err = pav._run_tests(
        repo,
        docker_image="golang:1.22-alpine",
        command_argv=["go", "test", "./..."],
        timeout_seconds=30,
        sandbox_runner=None,
        docker_client_factory=lambda: next(clients),
        language="go",
    )

    assert status == "ok" and exit_code == 0
    inspect_client.volumes.get.assert_called_once_with("shadowlens-base-go")
    inspect_client.close.assert_called_once()
    run_kwargs = run_client.containers.run.call_args.kwargs
    assert run_kwargs["volumes"]["shadowlens-base-go"] == {"bind": "/go-base", "mode": "ro"}
    assert run_kwargs["environment"]["GOPROXY"] == "file:///go-base/cache/download,off"
    assert run_kwargs["environment"]["GOSUMDB"] == "off"
    assert run_kwargs["environment"]["GOMODCACHE"] == "/tmp/gomodcache"


@pytest.mark.parametrize(
    "factory_kwargs",
    [
        {"volume_attrs": {"Labels": {"shadowlens.prewarm_base": "yes"}}},
        {
            "volume_attrs": {
                "Labels": {"shadowlens.prewarm_base": "true", "shadowlens.managed": "true"}
            }
        },
        {"volume_error": docker.errors.NotFound("missing")},
        {"volume_error": docker.errors.DockerException("boom")},
        {"include_volumes_attr": False},
    ],
)
def test_run_tests_skips_untrusted_or_missing_go_volume_and_sets_goproxy_off(
    tmp_path: Path, factory_kwargs: dict[str, Any]
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    inspect_client, _ = _make_fake_docker_client(**factory_kwargs)
    run_client, _ = _make_fake_docker_client(exit_code=0)
    clients = iter([inspect_client, run_client])

    status, exit_code, _msg, _out, _err = pav._run_tests(
        repo,
        docker_image="golang:1.22-alpine",
        command_argv=["go", "test", "./..."],
        timeout_seconds=30,
        sandbox_runner=None,
        docker_client_factory=lambda: next(clients),
        language="go",
    )

    assert status == "ok" and exit_code == 0
    inspect_client.close.assert_called_once()
    run_kwargs = run_client.containers.run.call_args.kwargs
    assert "shadowlens-base-go" not in run_kwargs["volumes"]
    assert run_kwargs["environment"]["GOPROXY"] == "off"
    assert run_kwargs["environment"]["GOSUMDB"] == "off"


def test_run_tests_non_go_does_not_probe_go_volume(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    run_client, _ = _make_fake_docker_client(exit_code=0)

    status, exit_code, _msg, _out, _err = pav._run_tests(
        repo,
        docker_image="python:3.12-slim-bookworm",
        command_argv=["pytest", "-q"],
        timeout_seconds=30,
        sandbox_runner=None,
        docker_client_factory=lambda: run_client,
        language="python",
    )

    assert status == "ok" and exit_code == 0
    run_client.volumes.get.assert_not_called()
    assert "shadowlens-base-go" not in run_client.containers.run.call_args.kwargs["volumes"]


@pytest.mark.parametrize(
    ("stdout", "stderr", "expected"),
    [
        ("", "go: github.com/pkg/errors@v0.9.1: module lookup disabled by GOPROXY=off", True),
        ("", "dial tcp: lookup proxy.golang.org on 127.0.0.11:53: no such host", True),
        ("Get https://proxy.golang.org/...: network is unreachable", "", True),
        ("", "disabled by GOPROXY=off", True),
        ("--- FAIL: TestHandler (0.00s)\n", "dial tcp: no such host", False),
        ("FAIL\texample.com/app\t0.02s\n", "module lookup disabled", False),
        ("", "syntax error: unexpected }\nmodule lookup disabled", False),
        ("", "./main.go:10:2: undefined: missingFn\ndisabled by GOPROXY=off", False),
        ("", "cannot use x (variable of type int) as string\nno such host", False),
        ("FAIL\texample.com/app [build failed]\n", "no such host", False),
        ("", "compilation failed\ndial tcp", False),
        ("", "type mismatch\nnetwork is unreachable", False),
        ("", "exit status 1", False),
    ],
)
def test_is_go_offline_module_unavailable(stdout: str, stderr: str, expected: bool) -> None:
    assert pav._is_go_offline_module_unavailable(stdout, stderr) is expected


# ---------------------------------------------------------------------------
# 4. End-to-end verify_single_finding_patch Go offline skip vs real failure
# ---------------------------------------------------------------------------


def _make_go_repo(tmp_path: Path) -> tuple[Path, dict[str, Any]]:
    repo = tmp_path / "go-repo"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/demo\n\ngo 1.22\n", encoding="utf-8")
    (repo / "main.go").write_text(
        "package main\n\nfunc Handle(in string) string {\n\treturn in\n}\n",
        encoding="utf-8",
    )
    (repo / "main_test.go").write_text(
        "package main\n\nimport \"testing\"\n\nfunc TestHandle(t *testing.T) {}\n",
        encoding="utf-8",
    )
    finding = {
        "finding_id": "go-1",
        "severity": "high",
        "verification_tier": "tier_a_live_verified",
        "file_path": "main.go",
        "fix_diff": (
            "--- a/main.go\n"
            "+++ b/main.go\n"
            "@@ -3,3 +3,3 @@\n"
            " func Handle(in string) string {\n"
            "-\treturn in\n"
            "+\treturn sanitize(in)\n"
            " }\n"
            "--- /dev/null\n"
            "+++ b/sanitize.go\n"
            "@@ -0,0 +1,3 @@\n"
            "+package main\n"
            "+\n"
            "+func sanitize(in string) string { return in }\n"
        ),
    }
    return repo, finding


def test_verify_single_finding_patch_go_offline_proceeds_to_poc_and_verifies(
    tmp_path: Path,
) -> None:
    repo, finding = _make_go_repo(tmp_path)
    poc_phases: list[str] = []

    def fake_sandbox(_ws: Path, _cmd: list[str], *, image: str, timeout_seconds: int) -> tuple[int, str, str]:
        assert "golang" in image
        return (
            1,
            "",
            "go: github.com/ext/lib@v1.0.0: module lookup disabled by GOPROXY=off\n",
        )

    def fake_poc(ws: Path, *, phase: str) -> bool:
        poc_phases.append(phase)
        assert (ws / "sanitize.go").is_file()
        return False  # blocked after patch

    outcome = pav.verify_single_finding_patch(
        finding,
        repo,
        sandbox_runner=fake_sandbox,
        poc_runner=fake_poc,
    )

    assert outcome.patch_status == pav.PATCH_VERIFIED
    assert outcome.language == "go"
    assert outcome.tests_passed is None
    assert outcome.before_exploit_succeeded is True
    assert outcome.after_exploit_blocked is True
    assert poc_phases == ["after"]
    assert "external modules unavailable in offline test container" in outcome.summary_excerpt


@pytest.mark.parametrize(
    ("stdout", "stderr", "test_command"),
    [
        ("--- FAIL: TestHandle (0.00s)\n", "dial tcp: no such host\n", None),
        ("", "./main.go:4:9: undefined: sanitize\n", None),
        ("", "module lookup disabled by GOPROXY=off\n", ["go", "test", "./..."]),
    ],
)
def test_verify_single_finding_patch_go_real_failure_or_custom_cmd_fails(
    tmp_path: Path, stdout: str, stderr: str, test_command: list[str] | None
) -> None:
    repo, finding = _make_go_repo(tmp_path)
    poc_called = False

    def fake_sandbox(_ws: Path, _cmd: list[str], *, image: str, timeout_seconds: int) -> tuple[int, str, str]:
        return (1, stdout, stderr)

    def fake_poc(_ws: Path, *, phase: str) -> bool:
        nonlocal poc_called
        poc_called = True
        return False

    outcome = pav.verify_single_finding_patch(
        finding,
        repo,
        test_command=test_command,
        sandbox_runner=fake_sandbox,
        poc_runner=fake_poc,
    )

    assert outcome.patch_status == pav.PATCH_TESTS_FAILED
    assert outcome.tests_passed is False
    assert outcome.language == "go"
    assert poc_called is False
