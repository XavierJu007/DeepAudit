"""Wave 19b Shard 4: deterministic branch-coverage tests for patch_verify & copilot_service.

Targets:
- app/services/audit_engine/patch_verify/diff_normalization.py
- app/services/audit_engine/patch_verify/fuzzy_apply.py
- app/services/audit_engine/patch_verify/runner.py
- app/services/audit_engine/copilot_service.py
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from uuid import uuid4

import docker.errors
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.base import Base
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    AuditBlackboardNote,
    CriticVerdict,
    FindingStatus,
    VerificationTier,
)
from app.models.project import Project
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.audit_engine import copilot_service, patch_auto_verifier, verifier_live_session
from app.services.audit_engine.patch_verify import diff_normalization as dn
from app.services.audit_engine.patch_verify import fuzzy_apply as fa
from app.services.audit_engine.patch_verify import runner as pv_runner
from app.services.audit_engine.prompt_defense import wrap_untrusted_code
from app.services.audit_engine.sandbox.manager import SandboxProtocol
from app.services.audit_engine.sandbox.models import ExecResult, SandboxSpec
from app.services.audit_engine.verifier_live_session import RunnableAppSpec
from app.services.llm import LLMError, LLMService
from app.services.llm.types import FatalLLMError
from app.services.patch_verification_service import MAX_PATCH_BYTES, _parse_unified_diff

# ---------------------------------------------------------------------------
# Shared test helpers
# ---------------------------------------------------------------------------


class _FakeDockerVolume:
    def __init__(self, attrs: Any) -> None:
        self.attrs = attrs


class _FakeVolumesAPI:
    def __init__(self, result: Any = None, exc: Exception | None = None) -> None:
        self._result = result
        self._exc = exc

    def get(self, name: str) -> Any:
        del name
        if self._exc is not None:
            raise self._exc
        return self._result


class _FakeImagesAPI:
    def __init__(self, exc: Exception | None = None) -> None:
        self._exc = exc

    def get(self, name: str) -> Any:
        del name
        if self._exc is not None:
            raise self._exc
        return object()


class _FakeDockerClient:
    def __init__(
        self,
        *,
        volume_result: Any = None,
        volume_exc: Exception | None = None,
        image_exc: Exception | None = None,
        close_exc: Exception | None = None,
    ) -> None:
        self.volumes = _FakeVolumesAPI(volume_result, volume_exc)
        self.images = _FakeImagesAPI(image_exc)
        self._close_exc = close_exc
        self.closed = False

    def close(self) -> None:
        self.closed = True
        if self._close_exc is not None:
            raise self._close_exc


class _FakeSessions:
    def __init__(
        self,
        *,
        roles: list[str],
        secrets: list[str] | None = None,
        headers_by_role: dict[str, dict[str, str]] | None = None,
        cookies_by_role: dict[str, dict[str, str]] | None = None,
    ) -> None:
        self._roles = roles
        self._secrets = secrets or []
        self._headers = headers_by_role or {}
        self._cookies = cookies_by_role or {}

    def available_roles(self) -> list[str]:
        return list(self._roles)

    def secret_values(self) -> list[str]:
        return list(self._secrets)

    def as_headers(self, role: str) -> dict[str, str]:
        return dict(self._headers.get(role, {}))

    def as_cookies(self, role: str) -> dict[str, str]:
        return dict(self._cookies.get(role, {}))


class _FakeLLMService:
    def __init__(self, responses: Sequence[dict[str, Any] | Exception]) -> None:
        self._responses: list[dict[str, Any] | Exception] = list(responses)
        self.calls: list[dict[str, Any]] = []

    async def chat_completion(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        tool_choice: str | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        self.calls.append(
            {
                "messages": list(messages),
                "tools": tools,
                "tool_choice": tool_choice,
                "kwargs": kwargs,
            }
        )
        if not self._responses:
            return {"content": "fallback answer", "tool_calls": []}
        nxt = self._responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt


class _FakeSandbox:
    def __init__(
        self,
        spec: SandboxSpec,
        workspace_root: Path,
        *,
        stdout: str = "ok\n",
        stderr: str = "",
        exit_code: int = 0,
        exec_exc: Exception | None = None,
    ) -> None:
        self.spec = spec
        self.workspace_root = workspace_root
        self.image = spec.image
        self.image_digest = "sha256:deadbeef"
        self.network_mode = spec.network_mode
        self._stdout = stdout
        self._stderr = stderr
        self._exit_code = exit_code
        self._exec_exc = exec_exc
        self.written: dict[str, str] = {}

    async def __aenter__(self) -> _FakeSandbox:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    async def write_work_file(self, rel_path: str, content: str | bytes) -> None:
        self.written[rel_path] = content.decode("utf-8") if isinstance(content, bytes) else content

    async def exec(
        self,
        cmd: list[str],
        workdir: str = "/workspace",
        timeout: float = 30.0,
        env: dict[str, str] | None = None,
        max_output_bytes: int = 512_000,
    ) -> ExecResult:
        del cmd, workdir, timeout, env, max_output_bytes
        if self._exec_exc is not None:
            raise self._exec_exc
        return ExecResult(
            exit_code=self._exit_code,
            stdout=self._stdout,
            stderr=self._stderr,
            duration_ms=5,
            timed_out=False,
            truncated=False,
        )


@asynccontextmanager
async def _in_memory_db() -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    try:
        yield factory
    finally:
        await engine.dispose()


async def _seed_task(
    db: AsyncSession,
    *,
    audit_plan: dict[str, Any] | None = None,
    repo_stats: dict[str, Any] | None = None,
) -> tuple[User, Project, AgentTask]:
    user = User(
        id=str(uuid4()),
        email=f"u-{uuid4().hex[:8]}@example.test",
        hashed_password="x",
        full_name="Tester",
        role="member",
        is_active=True,
    )
    project = Project(
        id=str(uuid4()),
        name="Test Project",
        source_type="zip",
        owner_id=user.id,
        is_active=True,
    )
    task = AgentTask(
        id=str(uuid4()),
        project_id=project.id,
        created_by=user.id,
        status=AgentTaskStatus.COMPLETED,
        engine_mode="deep",
        audit_plan=audit_plan,
        repo_stats=repo_stats,
    )
    db.add_all([user, project, task])
    await db.commit()
    return user, project, task


def _simple_py_diff() -> str:
    return (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def check(x: str) -> bool:\n"
        "-    return True\n"
        "+    return x == 'safe'\n"
    )


# ===========================================================================
# 1. diff_normalization.py coverage
# ===========================================================================


def test_dn_go_prewarm_volume_and_offline_classifier() -> None:
    valid_client = _FakeDockerClient(
        volume_result=_FakeDockerVolume({"Labels": {"shadowlens.prewarm_base": "true"}}),
        close_exc=RuntimeError("close ignored"),
    )
    assert dn._find_go_prewarm_base_volume(lambda: valid_client) == "shadowlens-base-go"
    assert valid_client.closed is True

    managed_client = _FakeDockerClient(
        volume_result=_FakeDockerVolume(
            {"Labels": {"shadowlens.prewarm_base": "true", "shadowlens.managed": "true"}}
        )
    )
    assert dn._find_go_prewarm_base_volume(lambda: managed_client) is None

    bad_attrs_client = _FakeDockerClient(volume_result=_FakeDockerVolume("not-a-dict"))
    assert dn._find_go_prewarm_base_volume(lambda: bad_attrs_client) is None

    err_client = _FakeDockerClient(volume_exc=docker.errors.DockerException("no daemon"))
    assert dn._find_go_prewarm_base_volume(lambda: err_client) is None

    assert dn._is_go_offline_module_unavailable("", "lookup proxy.golang.org: no such host") is True
    assert (
        dn._is_go_offline_module_unavailable("--- FAIL: TestX", "disabled by GOPROXY=off") is False
    )
    assert dn._is_go_offline_module_unavailable("PASS", "") is False


def test_dn_fence_detection_and_fix_diff_resolution() -> None:
    raw = "```diff\n--- a/x.py\n+++ b/x.py\n@@ -1 +1 @@\n-a\n+b\n```"
    stripped = dn._strip_single_diff_fence(raw)
    assert stripped.startswith("--- a/x.py")
    assert dn._looks_like_unified_diff(stripped) is True
    assert dn._strip_single_diff_fence("plain text") == "plain text"
    assert dn._looks_like_unified_diff("just prose") is False

    assert dn._resolve_unified_fix_diff({"fix_diff": raw}) == stripped
    assert dn._resolve_unified_fix_diff({"fix_diff": "use param", "fix_code": raw}) == stripped
    assert dn._resolve_unified_fix_diff({"fix_diff": "use param", "fix_code": "x = 1"}) == (
        "use param"
    )
    assert dn._resolve_unified_fix_diff({}) is None


def test_dn_read_target_file_lines_and_anchor_hunk_lines(tmp_path: Path) -> None:
    empty_file = tmp_path / "empty.py"
    empty_file.write_bytes(b"")
    assert dn._read_target_file_lines(tmp_path, "empty.py") == []

    no_nl = tmp_path / "nonl.py"
    no_nl.write_bytes(b"line1\r\nline2")
    assert dn._read_target_file_lines(tmp_path, "nonl.py") == ["line1", "line2"]

    bin_file = tmp_path / "bin.dat"
    bin_file.write_bytes(b"abc\x00def")
    with pytest.raises(ValueError, match="Binary target files"):
        dn._read_target_file_lines(tmp_path, "bin.dat")

    with pytest.raises(ValueError, match="does not exist"):
        dn._read_target_file_lines(tmp_path, "missing.py")

    with pytest.raises(ValueError, match="no context"):
        dn._anchor_hunk_lines(["a"], [], search_floor=0, hint_old_start=1)

    with pytest.raises(ValueError, match="does not match"):
        dn._anchor_hunk_lines(["a"], ["a", "b"], search_floor=0, hint_old_start=1)

    with pytest.raises(ValueError, match="does not match"):
        dn._anchor_hunk_lines(["a", "b"], ["z"], search_floor=0, hint_old_start=1)

    dup_lines = ["target", "mid1", "mid2", "mid3", "target"]
    with pytest.raises(ValueError, match="Bare hunk context matches multiple"):
        dn._anchor_hunk_lines(dup_lines, ["target"], search_floor=0, hint_old_start=None)

    with pytest.raises(ValueError, match="matches multiple locations ambiguously"):
        dn._anchor_hunk_lines(dup_lines, ["target"], search_floor=0, hint_old_start=3)

    assert dn._anchor_hunk_lines(dup_lines, ["target"], search_floor=0, hint_old_start=5) == 4
    assert (
        dn._anchor_hunk_lines(
            ["  x   =   1"], ["  x = 1"], search_floor=0, hint_old_start=1, ignore_space_change=True
        )
        == 0
    )


def test_dn_normalize_unified_diff_errors_and_features(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x = 1\n\ny = 2\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("z = 3\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Patch is empty"):
        dn._normalize_unified_diff_for_workspace(tmp_path, "   ")

    with pytest.raises(ValueError, match="maximum allowed size"):
        dn._normalize_unified_diff_for_workspace(tmp_path, "a" * (MAX_PATCH_BYTES + 1))

    with pytest.raises(ValueError, match="Binary diffs"):
        dn._normalize_unified_diff_for_workspace(tmp_path, "Binary files a/x and b/x differ\n")

    with pytest.raises(ValueError, match="Malformed diff --git header"):
        dn._normalize_unified_diff_for_workspace(tmp_path, "diff --git a/a.py\n")

    with pytest.raises(ValueError, match="Binary diffs"):
        dn._normalize_unified_diff_for_workspace(
            tmp_path, "diff --git a/a.py b/a.py\nrename from a.py\n--- a/a.py\n+++ b/a.py\n"
        )

    with pytest.raises(ValueError, match="Symlink mode"):
        dn._normalize_unified_diff_for_workspace(
            tmp_path, "diff --git a/a.py b/a.py\nnew file mode 120000\n--- a/a.py\n+++ b/a.py\n"
        )

    with pytest.raises(ValueError, match="Unexpected diff metadata"):
        dn._normalize_unified_diff_for_workspace(
            tmp_path, "diff --git a/a.py b/a.py\ncustom meta: 1\n--- a/a.py\n+++ b/a.py\n"
        )

    with pytest.raises(ValueError, match="Incomplete diff header"):
        dn._normalize_unified_diff_for_workspace(
            tmp_path, "diff --git a/a.py b/a.py\nindex 111..222 100644\n"
        )

    with pytest.raises(ValueError, match="Malformed unified diff header"):
        dn._normalize_unified_diff_for_workspace(tmp_path, "not a header\n")

    with pytest.raises(ValueError, match="missing \\+\\+\\+ line"):
        dn._normalize_unified_diff_for_workspace(tmp_path, "--- a/a.py\n@@ -1 +1 @@\n")

    with pytest.raises(ValueError, match="/dev/null as both"):
        dn._normalize_unified_diff_for_workspace(tmp_path, "--- /dev/null\n+++ /dev/null\n")

    with pytest.raises(ValueError, match="File renames are not supported"):
        dn._normalize_unified_diff_for_workspace(tmp_path, "--- a/a.py\n+++ b/b.py\n")

    with pytest.raises(ValueError, match="Duplicate target file"):
        dn._normalize_unified_diff_for_workspace(
            tmp_path,
            "--- a/a.py\n+++ b/a.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n"
            "--- a/a.py\n+++ b/a.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 3\n",
        )

    with pytest.raises(ValueError, match="Malformed unified diff hunk header"):
        dn._normalize_unified_diff_for_workspace(tmp_path, "--- a/a.py\n+++ b/a.py\n@@ bad @@\n")

    with pytest.raises(ValueError, match="Binary diffs"):
        dn._normalize_unified_diff_for_workspace(
            tmp_path, "--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-x = 1\nGIT binary patch\n"
        )

    with pytest.raises(ValueError, match="Malformed unified diff hunk body"):
        dn._normalize_unified_diff_for_workspace(
            tmp_path, "--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n?badline\n"
        )

    with pytest.raises(ValueError, match="New-file patch cannot contain context"):
        dn._normalize_unified_diff_for_workspace(
            tmp_path, "--- /dev/null\n+++ b/new.py\n@@ -0,0 +1,1 @@\n-old\n+new\n"
        )

    with pytest.raises(ValueError, match="contains no hunks"):
        dn._normalize_unified_diff_for_workspace(tmp_path, "--- a/a.py\n+++ b/a.py\n")

    # Multi-file diff with blank separator, two hunks on a.py, bare @@ @@ section suffix,
    # interior blank line, trailing blank line inside hunk, no-newline marker, deleted & new file.
    (tmp_path / "a.py").write_text("x = 1\n\ny = 2\nw = 4\n", encoding="utf-8")
    rich_diff = (
        "\n"
        "diff --git a/a.py b/a.py\n"
        "index 111..222 100644\n"
        "--- a/a.py\n"
        "+++ b/a.py\n"
        "@@ @@ section_a\n"
        "-x = 1\n"
        "+x = 10\n"
        "\n"
        " y = 2\n"
        "@@ -4,1 +4,1 @@\n"
        "-w = 4\n"
        "+w = 40\n"
        "\\ No newline at end of file\n"
        "\n"
        "diff --git a/b.py b/b.py\n"
        "--- a/b.py\n"
        "+++ /dev/null\n"
        "@@ -1 +0,0 @@\n"
        "-z = 3\n"
        "--- /dev/null\n"
        "+++ b/c.py\n"
        "@@ -0,0 +1,1 @@\n"
        "+created = True\n"
    )
    normalized = dn._normalize_unified_diff_for_workspace(tmp_path, rich_diff)
    assert "deleted file mode 100644" in normalized
    assert "new file mode 100644" in normalized
    assert "@@ -1,3 +1,3 @@ section_a" in normalized
    assert "@@ -4,1 +4,1 @@" in normalized
    assert "\\ No newline at end of file" in normalized


def test_dn_session_secrets_scrubbing_and_role_resolution() -> None:
    assert dn._collect_session_secrets(None) == []
    assert dn._collect_session_secrets(object()) == []

    sessions = _FakeSessions(
        roles=["admin", "user_b", "member"],
        secrets=["ab", "Bearer tok+val/123=", "plain_secret_99"],
        headers_by_role={"admin": {"Authorization": "Bearer adm"}, "user_b": {"X-Role": "b"}},
        cookies_by_role={"member": {"sid": "m1"}},
    )
    collected = dn._collect_session_secrets(sessions)
    assert "tok+val/123=" in collected
    assert "ab" not in collected

    scrubbed = dn._scrub_text_with_sessions(
        "raw=plain_secret_99 enc=tok%2Bval%2F123%3D short=ab",
        ["ab", *collected],
    )
    assert "plain_secret_99" not in scrubbed
    assert "tok%2Bval%2F123%3D" not in scrubbed
    assert "[REDACTED]" in scrubbed

    assert dn._resolve_patch_session_auth({}, None) == (None, {}, {})
    assert dn._resolve_patch_session_auth({}, _FakeSessions(roles=[])) == (None, {}, {})
    assert dn._resolve_patch_session_auth({}, sessions, role="unauth") == ("unauth", {}, {})
    assert dn._resolve_patch_session_auth({}, sessions, role="admin") == (
        "admin",
        {"Authorization": "Bearer adm"},
        {},
    )
    assert dn._resolve_patch_session_auth({"required_role": "unauth"}, sessions) == (
        "unauth",
        {},
        {},
    )
    assert dn._resolve_patch_session_auth({"auth_role": "user_b"}, sessions) == (
        "user_b",
        {"X-Role": "b"},
        {},
    )
    assert dn._resolve_patch_session_auth(
        {"title": "Unauthenticated info leak", "attack_preconditions": ["no auth"]},
        sessions,
    ) == ("unauth", {}, {})
    # Direct haystack match where matched role IS present in available_set
    assert dn._resolve_patch_session_auth({"title": "Admin panel SSRF"}, sessions) == (
        "admin",
        {"Authorization": "Bearer adm"},
        {},
    )
    # Matches user_a pattern, falls back to user_b (first available in ("user_b", "member", "admin"))
    role_fb, hdrs_fb, _ = dn._resolve_patch_session_auth(
        {"title": "IDOR by regular user"}, sessions
    )
    assert role_fb == "user_b"
    assert hdrs_fb == {"X-Role": "b"}

    # Matches user_a pattern when only member is available
    member_only = _FakeSessions(roles=["member"], cookies_by_role={"member": {"sid": "m1"}})
    assert dn._resolve_patch_session_auth(
        {"title": "BOLA for authenticated user"}, member_only
    ) == (
        "member",
        {},
        {"sid": "m1"},
    )

    # No pattern match -> falls back to default order or available[0]
    custom_only = _FakeSessions(roles=["custom_role"])
    assert dn._resolve_patch_session_auth({"title": "SQL injection"}, custom_only) == (
        "custom_role",
        {},
        {},
    )
    unauth_only = _FakeSessions(roles=["unauth"])
    assert dn._resolve_patch_session_auth({"title": "SQL injection"}, unauth_only) == (
        "unauth",
        {},
        {},
    )


def test_dn_outcome_to_dict_copy_repo_bounded_and_unique_removed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outcome = dn.PatchVerificationOutcome(
        finding_id="f1",
        patch_status=dn.PATCH_VERIFIED,
        before_exploit_succeeded=True,
        after_exploit_blocked=True,
        tests_passed=True,
        duration_ms=12,
        summary_excerpt="ok",
        language="python",
        applied_diff="diff",
        applied_diff_sha256="abc",
        repaired=True,
    )
    as_dict = outcome.to_dict()
    assert as_dict["finding_id"] == "f1"
    assert as_dict["repaired"] is True

    src = tmp_path / "src"
    src.mkdir()
    (src / ".git").write_text("gitdir: ../fake\n", encoding="utf-8")
    (src / "__pycache__").mkdir()
    (src / "__pycache__" / "junk.pyc").write_bytes(b"123")
    sub = src / "pkg"
    sub.mkdir()
    run_sh = sub / "run.sh"
    run_sh.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    os.chmod(run_sh, 0o755)
    (src / "link.py").symlink_to(run_sh)

    dst = tmp_path / "dst"
    dn._copy_repo_bounded(src, dst)
    assert (dst / "pkg" / "run.sh").is_file()
    assert not (dst / ".git").exists()
    assert not (dst / "__pycache__").exists()
    assert not (dst / "link.py").exists()
    assert stat.S_IMODE((dst / "pkg" / "run.sh").stat().st_mode) & 0o111

    with pytest.raises(ValueError, match="files"):
        dn._copy_repo_bounded(src, tmp_path / "dst_files", max_files=0)
    with pytest.raises(ValueError, match="bytes"):
        dn._copy_repo_bounded(src, tmp_path / "dst_bytes", max_bytes=1)

    # Simulate OSError in os.stat (dir & file), os.open, and non-regular fstat via facade os proxy
    (src / "err_dir").mkdir()
    (src / "stat_err.py").write_text("a\n", encoding="utf-8")
    (src / "open_err.py").write_text("b\n", encoding="utf-8")
    (src / "toctou.py").write_text("c\n", encoding="utf-8")

    real_os = os

    class _FaultyOS:
        O_RDONLY = real_os.O_RDONLY
        O_NOFOLLOW = real_os.O_NOFOLLOW
        O_NONBLOCK = real_os.O_NONBLOCK

        def __init__(self) -> None:
            self._toctou_fd: int | None = None

        def fwalk(self, *args: Any, **kwargs: Any) -> Any:
            return real_os.fwalk(*args, **kwargs)

        def stat(self, path: Any, **kwargs: Any) -> Any:
            if str(path) in {"err_dir", "stat_err.py"}:
                raise OSError("simulated stat failure")
            return real_os.stat(path, **kwargs)

        def open(self, path: Any, flags: int, **kwargs: Any) -> int:
            if str(path) == "open_err.py":
                raise OSError("simulated open failure")
            fd = real_os.open(path, flags, **kwargs)
            if str(path) == "toctou.py":
                self._toctou_fd = fd
            return fd

        def fdopen(self, fd: int, mode: str) -> Any:
            return real_os.fdopen(fd, mode)

        def fstat(self, fd: int) -> Any:
            res = real_os.fstat(fd)
            if fd == self._toctou_fd:
                return SimpleNamespace(st_mode=stat.S_IFLNK)
            return res

        def chmod(self, path: Any, mode: int) -> None:
            real_os.chmod(path, mode)

    monkeypatch.setattr(patch_auto_verifier, "os", _FaultyOS())
    dst_fault = tmp_path / "dst_fault"
    dn._copy_repo_bounded(src, dst_fault)
    assert not (dst_fault / "stat_err.py").exists()
    assert not (dst_fault / "open_err.py").exists()
    assert not (dst_fault / "toctou.py").exists()
    assert (dst_fault / "pkg" / "run.sh").is_file()
    monkeypatch.undo()

    # _all_removed_lines_match_uniquely
    repo = tmp_path / "u_repo"
    repo.mkdir()
    (repo / "dup.py").write_text("x = 1\nx = 1\nuniq = 2\n", encoding="utf-8")
    new_patches = _parse_unified_diff("--- /dev/null\n+++ b/new.py\n@@ -0,0 +1,1 @@\n+a = 1\n")
    assert dn._all_removed_lines_match_uniquely(repo, new_patches) is True

    missing_patches = _parse_unified_diff("--- a/nope.py\n+++ b/nope.py\n@@ -1,1 +1,1 @@\n-a\n+b\n")
    assert dn._all_removed_lines_match_uniquely(repo, missing_patches) is False

    add_only = _parse_unified_diff("--- a/dup.py\n+++ b/dup.py\n@@ -1,1 +1,2 @@\n x = 1\n+y = 2\n")
    assert dn._all_removed_lines_match_uniquely(repo, add_only) is False

    dup_rem = _parse_unified_diff("--- a/dup.py\n+++ b/dup.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 9\n")
    assert dn._all_removed_lines_match_uniquely(repo, dup_rem) is False

    uniq_rem = _parse_unified_diff(
        "--- a/dup.py\n+++ b/dup.py\n@@ -3,1 +3,1 @@\n-uniq = 2\n+uniq = 3\n"
    )
    assert dn._all_removed_lines_match_uniquely(repo, uniq_rem) is True


def test_dn_run_awaitable_sync_outside_loop() -> None:
    async def _val() -> int:
        return 41 + 1

    assert dn._run_awaitable_sync(_val()) == 42


async def test_dn_run_awaitable_sync_inside_running_loop() -> None:
    async def _val() -> str:
        return "threaded"

    assert dn._run_awaitable_sync(_val()) == "threaded"


# ===========================================================================
# 2. fuzzy_apply.py coverage
# ===========================================================================


def test_fa_indent_helpers_and_subsequence_matching() -> None:
    assert fa._normalize_fuzzy_line("  a\t  b  \r\n") == " a b"
    assert fa._leading_ws(" \t foo") == " \t "

    assert fa._adjust_added_indent("   ", hunk_indent="  ", file_indent="    ") == "   "
    assert fa._adjust_added_indent("  x", hunk_indent="  ", file_indent="  ") == "  x"
    assert fa._adjust_added_indent("    x", hunk_indent="  ", file_indent="      ") == "        x"
    # Space-only delta > 0 when line doesn't start with hunk_indent
    assert fa._adjust_added_indent("  x", hunk_indent="    ", file_indent="      ") == "    x"
    # Space-only delta < 0 when line starts with -delta spaces
    assert fa._adjust_added_indent("  x", hunk_indent="    ", file_indent="  ") == "x"
    # Space-only delta < 0 when line does NOT start with -delta spaces -> returns unchanged
    assert fa._adjust_added_indent("  x", hunk_indent="    ", file_indent="") == "  x"
    # Empty hunk_indent with tab file_indent
    assert fa._adjust_added_indent("x", hunk_indent="", file_indent="\t") == "\tx"
    # Mixed tab hunk_indent that line does not start with -> unchanged
    assert fa._adjust_added_indent("  x", hunk_indent="\t", file_indent="  ") == "  x"

    assert fa._find_subsequence_matches(["a", "b"], []) == []
    assert fa._find_subsequence_matches(["a"], ["a", "b"], start=0) == []
    assert fa._find_subsequence_matches(["a", "b", "a"], ["a"], start=1) == [2]


def test_fa_parse_raw_diff_entries_validation_and_parsing(tmp_path: Path) -> None:
    (tmp_path / "f.py").write_text("a = 1\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Patch is empty"):
        fa._parse_raw_diff_entries(tmp_path, "  ")
    with pytest.raises(ValueError, match="maximum allowed size"):
        fa._parse_raw_diff_entries(tmp_path, "x" * (MAX_PATCH_BYTES + 1))
    with pytest.raises(ValueError, match="Binary diffs"):
        fa._parse_raw_diff_entries(tmp_path, "Binary files a/f.py b/f.py differ\n")
    with pytest.raises(ValueError, match="Malformed diff --git header"):
        fa._parse_raw_diff_entries(tmp_path, "diff --git a/f.py\n")
    with pytest.raises(ValueError, match="Binary diffs"):
        fa._parse_raw_diff_entries(
            tmp_path, "diff --git a/f.py b/f.py\ncopy from f.py\n--- a/f.py\n+++ b/f.py\n"
        )
    with pytest.raises(ValueError, match="Symlink mode"):
        fa._parse_raw_diff_entries(
            tmp_path, "diff --git a/f.py b/f.py\nold mode 120000\n--- a/f.py\n+++ b/f.py\n"
        )
    with pytest.raises(ValueError, match="Unexpected diff metadata"):
        fa._parse_raw_diff_entries(
            tmp_path, "diff --git a/f.py b/f.py\nbogus meta\n--- a/f.py\n+++ b/f.py\n"
        )
    with pytest.raises(ValueError, match="Incomplete diff header"):
        fa._parse_raw_diff_entries(tmp_path, "diff --git a/f.py b/f.py\nindex 1..2 100644\n")
    with pytest.raises(ValueError, match="Malformed unified diff header"):
        fa._parse_raw_diff_entries(tmp_path, "garbage\n")
    with pytest.raises(ValueError, match="missing \\+\\+\\+ line"):
        fa._parse_raw_diff_entries(tmp_path, "--- a/f.py\n@@ -1 +1 @@\n")
    with pytest.raises(ValueError, match="/dev/null as both"):
        fa._parse_raw_diff_entries(tmp_path, "--- /dev/null\n+++ /dev/null\n")
    with pytest.raises(ValueError, match="File renames are not supported"):
        fa._parse_raw_diff_entries(tmp_path, "--- a/f.py\n+++ b/g.py\n")
    with pytest.raises(ValueError, match="Duplicate target file"):
        fa._parse_raw_diff_entries(
            tmp_path,
            "--- a/f.py\n+++ b/f.py\n@@\n-a = 1\n+a = 2\n"
            "--- a/f.py\n+++ b/f.py\n@@\n-a = 1\n+a = 3\n",
        )
    with pytest.raises(ValueError, match="Malformed unified diff hunk header"):
        fa._parse_raw_diff_entries(tmp_path, "--- a/f.py\n+++ b/f.py\n@@ invalid @@\n")
    with pytest.raises(ValueError, match="Binary diffs"):
        fa._parse_raw_diff_entries(
            tmp_path, "--- a/f.py\n+++ b/f.py\n@@\n-a = 1\nGIT binary patch\n"
        )
    with pytest.raises(ValueError, match="Malformed unified diff hunk body"):
        fa._parse_raw_diff_entries(tmp_path, "--- a/f.py\n+++ b/f.py\n@@\n!bad\n")
    with pytest.raises(ValueError, match="contains no hunks"):
        fa._parse_raw_diff_entries(tmp_path, "--- a/f.py\n+++ b/f.py\n")

    valid_diff = (
        "\n"
        "diff --git a/f.py b/f.py\n"
        "index 111..222 100644\n"
        "--- a/f.py\n"
        "+++ b/f.py\n"
        "@@ -1,1 +1,1 @@\n"
        "-a = 1\n"
        "\n"
        "+a = 2\n"
        "\\ No newline at end of file\n"
        "\n"
    )
    entries = fa._parse_raw_diff_entries(tmp_path, valid_diff)
    assert len(entries) == 1
    assert entries[0]["old_path"] == "f.py"
    assert ("-", "a = 1") in entries[0]["hunks"][0]


def test_fa_read_raw_unique_runs_and_rewrite(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="does not exist"):
        fa._read_target_file_raw(tmp_path, "missing.py")

    bin_f = tmp_path / "b.bin"
    bin_f.write_bytes(b"hi\x00")
    with pytest.raises(ValueError, match="Binary target files"):
        fa._read_target_file_raw(tmp_path, "b.bin")

    empty_f = tmp_path / "e.py"
    empty_f.write_bytes(b"")
    _, e_lines, e_eol, e_nl = fa._read_target_file_raw(tmp_path, "e.py")
    assert e_lines == []
    assert e_eol == "\n"
    assert e_nl is False

    crlf_f = tmp_path / "crlf.py"
    crlf_f.write_bytes(b"a = 1\r\nb = 2")
    _, c_lines, c_eol, c_nl = fa._read_target_file_raw(tmp_path, "crlf.py")
    assert c_lines == ["a = 1", "b = 2"]
    assert c_eol == "\r\n"
    assert c_nl is False

    assert fa._removed_block_is_unique(["x = 1"], ["   "]) is False
    # 2-line block matches once as a pair, but the single non-empty line appears twice!
    assert fa._removed_block_is_unique(["top", "", "dup()", "mid", "dup()"], ["", "dup()"]) is False
    assert fa._removed_block_is_unique(["a()", "b()"], ["a()"]) is True

    assert fa._removed_runs_are_unique(["x = 1"], [("+", "y = 2")]) is False
    assert (
        fa._removed_runs_are_unique(
            ["first()", "keep()", "second()"],
            [("-", "first()"), (" ", "keep()"), ("-", "second()")],
        )
        is True
    )

    # _rewrite_hunk_lines_with_indent: adjust_indent=False & True (including leading '+' before anchor)
    body = [("+", "pre()"), (" ", "  ctx()"), ("-", "  old()"), ("+", "  new()")]
    assert fa._rewrite_hunk_lines_with_indent(
        ["    ctx()", "    old()"], 0, body, adjust_indent=False
    ) == [
        "pre()",
        "  ctx()",
        "  new()",
    ]
    assert fa._rewrite_hunk_lines_with_indent(
        ["    ctx()", "    old()"], 0, body, adjust_indent=True
    ) == [
        "pre()",
        "    ctx()",
        "    new()",
    ]


def test_fa_match_and_apply_fuzzy_hunk_all_modes() -> None:
    # No old lines
    with pytest.raises(ValueError, match="no context"):
        fa._match_and_apply_fuzzy_hunk(["a"], [("+", "b")], search_floor=0)

    # trailing-ws/eol ambiguous vs unique
    with pytest.raises(ValueError, match="ambiguously"):
        fa._match_and_apply_fuzzy_hunk(["a  ", "a"], [("-", "a"), ("+", "b")], search_floor=0)
    s, e, rep, mode = fa._match_and_apply_fuzzy_hunk(
        ["a   ", "c"], [("-", "a"), ("+", "b")], search_floor=0
    )
    assert (s, e, rep, mode) == (0, 1, ["b"], "trailing-ws/eol")

    # pure-insert-blank-line unique vs ambiguous
    pure_ins = [(" ", "def f():"), (" ", "    x = 1"), ("+", "    y = 2")]
    _, _, _, ins_mode = fa._match_and_apply_fuzzy_hunk(
        ["def f():", "", "    x = 1"], pure_ins, search_floor=0
    )
    assert ins_mode == "pure-insert-blank-line"
    with pytest.raises(ValueError, match="ambiguously"):
        fa._match_and_apply_fuzzy_hunk(
            ["def f():", "", "    x = 1", "def f():", "", "    x = 1"],
            pure_ins,
            search_floor=0,
        )

    # space-change unique & ambiguous
    _, _, _, sc_mode = fa._match_and_apply_fuzzy_hunk(
        ["def f():", "    val  =  compute(1)"],
        [(" ", "def f():"), ("-", "    val = compute(1)"), ("+", "    val = safe(1)")],
        search_floor=0,
    )
    assert sc_mode == "space-change"

    # space-change ambiguous: same context+removed block appears twice except removed is unique ->
    # test ambiguous context via patched _removed_runs_are_unique or 2 space-change hits
    with pytest.raises(ValueError, match="removed block does not match uniquely"):
        fa._match_and_apply_fuzzy_hunk(
            ["    a  =  1", "    a  =  1"],
            [("-", "    a = 1"), ("+", "    a = 2")],
            search_floor=0,
        )

    # indent-offset unique
    _, _, ind_rep, ind_mode = fa._match_and_apply_fuzzy_hunk(
        ["    def f():", "        secret = raw_call()"],
        [(" ", "def f():"), ("-", "    secret = raw_call()"), ("+", "    secret = safe_call()")],
        search_floor=0,
    )
    assert ind_mode == "indent-offset"
    assert ind_rep == ["    def f():", "        secret = safe_call()"]

    # blank-line-insensitive unique
    _, _, _, bli_mode = fa._match_and_apply_fuzzy_hunk(
        ["def g():", "", "    return danger_call()"],
        [(" ", "def g():"), ("-", "    return danger_call()"), ("+", "    return safe_call()")],
        search_floor=0,
    )
    assert bli_mode == "blank-line-insensitive"

    # core-edit-span (mismatched outer context, unique >=16 char removed line)
    _, _, _, core_mode = fa._match_and_apply_fuzzy_hunk(
        ["# unrelated header", "    execute_raw_sql_query(user_input)"],
        [
            (" ", "# stale context"),
            ("-", "    execute_raw_sql_query(user_input)"),
            ("+", "    execute_safe_query(user_input)"),
        ],
        search_floor=0,
    )
    assert core_mode == "core-edit-span"

    # core-edit-span-indent (mismatched outer context AND 0-indent hunk vs indented file)
    _, _, core_ind_rep, core_ind_mode = fa._match_and_apply_fuzzy_hunk(
        ["# unrelated header", "        execute_raw_sql_query(user_input)"],
        [
            (" ", "# stale context"),
            ("-", "execute_raw_sql_query(user_input)"),
            ("+", "execute_safe_query(user_input)"),
        ],
        search_floor=0,
    )
    assert core_ind_mode == "core-edit-span-indent"
    assert core_ind_rep == ["        execute_safe_query(user_input)"]

    # completely unmatched hunk
    with pytest.raises(ValueError, match="does not match target file"):
        fa._match_and_apply_fuzzy_hunk(
            ["only_line = 1", "execute_raw_sql_query(user_input)"],
            [
                (" ", "stale_ctx"),
                ("-", "execute_raw_sql_query(user_input)"),
                (" ", "missing_inner_ctx"),
                ("+", "fixed()"),
            ],
            search_floor=0,
        )


def test_fa_ambiguous_fuzzy_branches_with_monkeypatch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(patch_auto_verifier, "_removed_runs_are_unique", lambda _o, _h: True)

    # Ambiguous space-change
    with pytest.raises(ValueError, match="ambiguously"):
        fa._match_and_apply_fuzzy_hunk(
            ["a  =  1", "a  =  1"], [("-", "a = 1"), ("+", "a = 2")], search_floor=0
        )

    # Ambiguous indent-offset
    with pytest.raises(ValueError, match="ambiguously"):
        fa._match_and_apply_fuzzy_hunk(
            ["    a = 1", "    a = 1"], [("-", "a = 1"), ("+", "a = 2")], search_floor=0
        )

    # Ambiguous blank-line-insensitive
    with pytest.raises(ValueError, match="ambiguously"):
        fa._match_and_apply_fuzzy_hunk(
            ["a = 1", "", "b = 2", "a = 1", "", "b = 2"],
            [(" ", "a = 1"), ("-", "b = 2"), ("+", "b = 3")],
            search_floor=0,
        )

    # No change indices (context-only mismatch)
    with pytest.raises(ValueError, match="does not match target file"):
        fa._match_and_apply_fuzzy_hunk(["x = 1"], [(" ", "y = 2")], search_floor=0)

    # Ambiguous core-edit-span
    with pytest.raises(ValueError, match="core edit span matches multiple"):
        fa._match_and_apply_fuzzy_hunk(
            ["execute_raw_sql_query(user_input)", "execute_raw_sql_query(user_input)"],
            [
                (" ", "stale_ctx"),
                ("-", "execute_raw_sql_query(user_input)"),
                ("+", "fixed()"),
            ],
            search_floor=0,
        )

    # Ambiguous core-edit-span-indent
    with pytest.raises(ValueError, match="core edit span matches multiple"):
        fa._match_and_apply_fuzzy_hunk(
            ["    execute_raw_sql_query(user_input)", "    execute_raw_sql_query(user_input)"],
            [
                (" ", "stale_ctx"),
                ("-", "execute_raw_sql_query(user_input)"),
                ("+", "fixed()"),
            ],
            search_floor=0,
        )


def test_fa_try_fuzzy_apply_new_delete_and_empty_render(tmp_path: Path) -> None:
    # Parse error returns (False, msg)
    ok_bad, msg_bad = fa._try_fuzzy_unified_diff_apply(tmp_path, "")
    assert ok_bad is False
    assert "empty" in msg_bad.lower()

    # New-file creation
    new_diff = "--- /dev/null\n+++ b/nested/created.py\n@@ -0,0 +1,2 @@\n+x = 1\n+y = 2\n"
    ok_new, msg_new = fa._try_fuzzy_unified_diff_apply(tmp_path, new_diff)
    assert ok_new is True
    assert "fuzzy:new-file" in msg_new
    assert (tmp_path / "nested" / "created.py").read_text(encoding="utf-8") == "x = 1\ny = 2\n"

    # New-file already exists -> rejected
    ok_dup, msg_dup = fa._try_fuzzy_unified_diff_apply(tmp_path, new_diff)
    assert ok_dup is False
    assert "already exists" in msg_dup

    # New-file with removal line -> rejected
    bad_new = "--- /dev/null\n+++ b/nested/bad.py\n@@ -0,0 +1,1 @@\n-old\n+new\n"
    ok_bn, msg_bn = fa._try_fuzzy_unified_diff_apply(tmp_path, bad_new)
    assert ok_bn is False
    assert "cannot contain context or removal" in msg_bn

    # Delete-file patch
    (tmp_path / "obsolete.py").write_text("legacy = 1\n", encoding="utf-8")
    del_diff = "--- a/obsolete.py\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-legacy = 1\n"
    ok_del, _ = fa._try_fuzzy_unified_diff_apply(tmp_path, del_diff)
    assert ok_del is True
    assert not (tmp_path / "obsolete.py").exists()

    # Modify file normally preserving trailing newline
    (tmp_path / "editme.py").write_text("val = old_call()\n", encoding="utf-8")
    edit_diff = (
        "--- a/editme.py\n+++ b/editme.py\n@@ -1,1 +1,1 @@\n-val = old_call()\n+val = safe_call()\n"
    )
    ok_edit, _ = fa._try_fuzzy_unified_diff_apply(tmp_path, edit_diff)
    assert ok_edit is True
    assert (tmp_path / "editme.py").read_text(encoding="utf-8") == "val = safe_call()\n"

    # Modify file removing all lines when file had trailing newline -> writes single EOL
    (tmp_path / "clearme.py").write_text("only_line = 1\n", encoding="utf-8")
    clear_diff = "--- a/clearme.py\n+++ b/clearme.py\n@@ -1,1 +0,0 @@\n-only_line = 1\n"
    ok_clr, _ = fa._try_fuzzy_unified_diff_apply(tmp_path, clear_diff)
    assert ok_clr is True
    assert (tmp_path / "clearme.py").read_bytes() == b"\n"


# ===========================================================================
# 3. runner.py coverage
# ===========================================================================


def test_runner_validate_and_apply_git_patch_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert pv_runner._is_non_retryable_patch_error("Path traversal detected") is True
    assert pv_runner._is_non_retryable_patch_error("Hunk context mismatch") is False

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "app.py").write_text("def check(x: str) -> bool:\n    return True\n", encoding="utf-8")
    patch_file = tmp_path / "p.patch"

    # Non-retryable error returns immediately
    ok_nr, msg_nr = pv_runner._validate_and_apply_git_patch(
        ws,
        patch_file,
        "--- a/../escape.py\n+++ b/../escape.py\n@@ -1 +1 @@\n-a\n+b\n",
        timeout_seconds=10,
        tmp_home=tmp_path,
    )
    assert ok_nr is False
    assert msg_nr

    # Normalized diff without trailing newline gets '\n' appended and applies cleanly
    real_norm = dn._normalize_unified_diff_for_workspace
    monkeypatch.setattr(
        patch_auto_verifier,
        "_normalize_unified_diff_for_workspace",
        lambda root, diff, **kw: real_norm(root, diff, **kw).rstrip("\n"),
    )
    ok_clean, msg_clean = pv_runner._validate_and_apply_git_patch(
        ws, patch_file, _simple_py_diff(), timeout_seconds=10, tmp_home=tmp_path
    )
    assert ok_clean is True
    assert "Patch applied cleanly" in msg_clean
    monkeypatch.undo()

    # Space-change fallback succeeds when exact context differs only in spaces
    (ws / "spaced.py").write_text("def f() -> int:\n    x   =   1\n", encoding="utf-8")
    spaced_diff = (
        "--- a/spaced.py\n"
        "+++ b/spaced.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def f() -> int:\n"
        "-    x = 1\n"
        "+    x = 2\n"
    )
    ok_sp, msg_sp = pv_runner._validate_and_apply_git_patch(
        ws, patch_file, spaced_diff, timeout_seconds=10, tmp_home=tmp_path
    )
    assert ok_sp is True
    assert "ignore-space-change" in msg_sp

    # Retryable normalization ValueError (0-indent hunk vs indented file) falls back to fuzzy apply
    (ws / "ind.py").write_text(
        "def outer() -> int:\n        secret = raw_call()\n", encoding="utf-8"
    )
    ind_diff = (
        "--- a/ind.py\n"
        "+++ b/ind.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def outer() -> int:\n"
        "-secret = raw_call()\n"
        "+secret = safe_call()\n"
    )
    ok_ind, msg_ind = pv_runner._validate_and_apply_git_patch(
        ws, patch_file, ind_diff, timeout_seconds=10, tmp_home=tmp_path
    )
    assert ok_ind is True
    assert "fuzzy:" in msg_ind

    ok_nomatch, msg_nomatch = pv_runner._validate_and_apply_git_patch(
        ws,
        patch_file,
        "--- a/ind.py\n+++ b/ind.py\n@@ -1,1 +1,1 @@\n-totally_missing_line()\n+fixed()\n",
        timeout_seconds=10,
        tmp_home=tmp_path,
    )
    assert ok_nomatch is False
    assert "does not match" in msg_nomatch

    # Reset file and test git apply TimeoutExpired, OSError, check-pass/apply-fail,
    # non-unique whitespace rejection, fuzzy recovery after git failure, and space-apply fail.
    (ws / "app.py").write_text("def check(x: str) -> bool:\n    return True\n", encoding="utf-8")
    monkeypatch.setattr(
        patch_auto_verifier, "_try_fuzzy_unified_diff_apply", lambda _r, _d: (False, "fuzzy off")
    )

    class _TimeoutSubprocess:
        TimeoutExpired = subprocess.TimeoutExpired

        def run(self, *args: Any, **kwargs: Any) -> Any:
            raise subprocess.TimeoutExpired(cmd="git", timeout=5)

    monkeypatch.setattr(patch_auto_verifier, "subprocess", _TimeoutSubprocess())
    ok_to, msg_to = pv_runner._validate_and_apply_git_patch(
        ws, patch_file, _simple_py_diff(), timeout_seconds=10, tmp_home=tmp_path
    )
    assert ok_to is False
    assert "timed out" in msg_to

    class _OSErrorSubprocess:
        TimeoutExpired = subprocess.TimeoutExpired

        def run(self, *args: Any, **kwargs: Any) -> Any:
            raise OSError("git missing")

    monkeypatch.setattr(patch_auto_verifier, "subprocess", _OSErrorSubprocess())
    ok_os, msg_os = pv_runner._validate_and_apply_git_patch(
        ws, patch_file, _simple_py_diff(), timeout_seconds=10, tmp_home=tmp_path
    )
    assert ok_os is False
    assert "unavailable" in msg_os

    # First call (--check) returns 0, second call (apply) returns 1 -> returns apply_err immediately
    call_idx = {"n": 0}

    class _CheckOkApplyFailSubprocess:
        TimeoutExpired = subprocess.TimeoutExpired

        def run(self, *args: Any, **kwargs: Any) -> Any:
            call_idx["n"] += 1
            if call_idx["n"] == 1:
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            return SimpleNamespace(returncode=1, stdout="", stderr="apply failed on write")

    monkeypatch.setattr(patch_auto_verifier, "subprocess", _CheckOkApplyFailSubprocess())
    ok_af, msg_af = pv_runner._validate_and_apply_git_patch(
        ws, patch_file, _simple_py_diff(), timeout_seconds=10, tmp_home=tmp_path
    )
    assert ok_af is False
    assert "apply failed on write" in msg_af

    # Exact check fails, space-change check passes, space-change apply fails
    seq = [1, 0, 1]

    class _SpaceApplyFailSubprocess:
        TimeoutExpired = subprocess.TimeoutExpired

        def run(self, *args: Any, **kwargs: Any) -> Any:
            rc = seq.pop(0) if seq else 1
            return SimpleNamespace(returncode=rc, stdout="", stderr=f"err-{rc}")

    monkeypatch.setattr(patch_auto_verifier, "subprocess", _SpaceApplyFailSubprocess())
    ok_sf, msg_sf = pv_runner._validate_and_apply_git_patch(
        ws, patch_file, _simple_py_diff(), timeout_seconds=10, tmp_home=tmp_path
    )
    assert ok_sf is False
    assert "err-1" in msg_sf

    # Whitespace fallback rejected when removed lines not unique; fuzzy recovery returns True
    monkeypatch.setattr(
        patch_auto_verifier, "_all_removed_lines_match_uniquely", lambda _r, _p: False
    )
    monkeypatch.setattr(
        patch_auto_verifier,
        "_try_fuzzy_unified_diff_apply",
        lambda _r, _d: (True, "Patch applied cleanly (fuzzy:indent-offset) to 1 file(s)"),
    )
    ok_frec, msg_frec = pv_runner._validate_and_apply_git_patch(
        ws, patch_file, _simple_py_diff(), timeout_seconds=10, tmp_home=tmp_path
    )
    assert ok_frec is True
    assert "fuzzy:indent-offset" in msg_frec


def test_runner_language_detection_and_node_tests(tmp_path: Path) -> None:
    # Empty repo -> None
    empty = tmp_path / "empty"
    empty.mkdir()
    assert pv_runner._detect_language_and_test_spec(empty, {}, None) == (None, None, None, False)

    # Java repo with pom.xml and src/test/*.java
    java_repo = tmp_path / "java_repo"
    (java_repo / "src" / "test").mkdir(parents=True)
    (java_repo / "pom.xml").write_text("<project/>", encoding="utf-8")
    (java_repo / "src" / "test" / "AppTest.java").write_text("class AppTest {}", encoding="utf-8")
    lang, img, cmd, has_tests = pv_runner._detect_language_and_test_spec(
        java_repo, {"file_path": "src/main/App.java"}, None
    )
    assert lang == "java"
    assert img is not None and "maven" in img
    assert cmd == ["mvn", "test", "-o"]
    assert has_tests is True

    # Node repo with explicit test script
    node_repo = tmp_path / "node_repo"
    node_repo.mkdir()
    (node_repo / "package.json").write_text(
        json.dumps({"scripts": {"test": "vitest run"}}), encoding="utf-8"
    )
    n_lang, _, n_cmd, n_has = pv_runner._detect_language_and_test_spec(
        node_repo, {"file_path": "src/index.ts"}, None
    )
    assert n_lang == "node"
    assert n_cmd == ["npm", "test"]
    assert n_has is True

    # Node repo with "no test specified" falls back to *.spec.ts
    (node_repo / "package.json").write_text(
        json.dumps({"scripts": {"test": 'echo "Error: no test specified" && exit 1'}}),
        encoding="utf-8",
    )
    assert pv_runner._has_node_tests(node_repo) is False
    (node_repo / "app.spec.ts").write_text("test('ok', () => {})", encoding="utf-8")
    assert pv_runner._has_node_tests(node_repo) is True

    # Malformed package.json falls back cleanly to file scan
    (node_repo / "package.json").write_text("{bad json", encoding="utf-8")
    assert pv_runner._has_node_tests(node_repo) is True

    # Go repo with go.mod and *_test.go
    go_repo = tmp_path / "go_repo"
    go_repo.mkdir()
    (go_repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
    (go_repo / "main_test.go").write_text("package main\n", encoding="utf-8")
    g_lang, _, g_cmd, g_has = pv_runner._detect_language_and_test_spec(
        go_repo, {"file_path": "main.go"}, None
    )
    assert g_lang == "go"
    assert g_cmd == ["go", "test", "./..."]
    assert g_has is True

    # Python repo detected via fallback marker without matching file_hint
    py_repo = tmp_path / "py_repo"
    py_repo.mkdir()
    (py_repo / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
    p_lang, _, p_cmd, p_has = pv_runner._detect_language_and_test_spec(py_repo, {}, None)
    assert p_lang == "python"
    assert p_cmd == ["pytest", "-q"]
    assert p_has is False

    # Custom test command overrides
    c_lang, c_img, c_cmd, c_has = pv_runner._detect_language_and_test_spec(
        empty, {}, ["pytest", "-q"]
    )
    assert c_lang is None
    assert c_img == "python:3.12-slim-bookworm"
    assert c_cmd == ["pytest", "-q"]
    assert c_has is True


def test_runner_invoke_poc_runner_and_run_tests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sessions = _FakeSessions(
        roles=["admin"],
        headers_by_role={"admin": {"Authorization": "Bearer secret"}},
        cookies_by_role={"admin": {"sid": "s1"}},
    )
    seen: dict[str, Any] = {}

    def _full_poc(
        ws: Path,
        *,
        phase: str,
        sessions: Any,
        headers: dict[str, str],
        cookies: dict[str, str],
        role: str,
    ) -> bool:
        seen.update(
            ws=ws, phase=phase, sessions=sessions, headers=headers, cookies=cookies, role=role
        )
        return True

    assert (
        pv_runner._invoke_poc_runner(
            _full_poc,
            tmp_path,
            "before",
            sessions=sessions,
            auth_role="admin",
            auth_headers={"Authorization": "Bearer secret"},
            auth_cookies={"sid": "s1"},
        )
        is True
    )
    assert seen["role"] == "admin"
    assert seen["cookies"] == {"sid": "s1"}

    # 2-arg positional poc_runner
    assert pv_runner._invoke_poc_runner(lambda ws, ph: ph == "after", tmp_path, "after") is True
    # 1-arg positional poc_runner
    assert pv_runner._invoke_poc_runner(lambda ws: ws == tmp_path, tmp_path, "before") is True

    # _run_tests with sandbox_runner variants
    assert pv_runner._run_tests(
        tmp_path,
        docker_image="python:3.12-slim-bookworm",
        command_argv=["pytest"],
        timeout_seconds=10,
        sandbox_runner=lambda *_a, **_kw: {"exit_code": 0, "stdout": "ok", "stderr": ""},
        docker_client_factory=None,
    ) == ("ok", 0, "", "ok", "")

    assert pv_runner._run_tests(
        tmp_path,
        docker_image="python:3.12-slim-bookworm",
        command_argv=["pytest"],
        timeout_seconds=10,
        sandbox_runner=lambda *_a, **_kw: (1, "out", "err"),
        docker_client_factory=None,
    ) == ("ok", 1, "", "out", "err")

    def _raise_timeout(*_a: Any, **_kw: Any) -> Any:
        raise TimeoutError("slow")

    st_to, ec_to, msg_to, _, _ = pv_runner._run_tests(
        tmp_path,
        docker_image="python:3.12-slim-bookworm",
        command_argv=["pytest"],
        timeout_seconds=10,
        sandbox_runner=_raise_timeout,
        docker_client_factory=None,
    )
    assert (st_to, ec_to) == ("timed_out", None)
    assert "timed out" in msg_to

    def _raise_err(*_a: Any, **_kw: Any) -> Any:
        raise RuntimeError("runner crashed")

    st_err, _, msg_err, _, _ = pv_runner._run_tests(
        tmp_path,
        docker_image="python:3.12-slim-bookworm",
        command_argv=["pytest"],
        timeout_seconds=10,
        sandbox_runner=_raise_err,
        docker_client_factory=None,
    )
    assert st_err == "unavailable"
    assert "runner crashed" in msg_err

    st_bad, _, msg_bad, _, _ = pv_runner._run_tests(
        tmp_path,
        docker_image="python:3.12-slim-bookworm",
        command_argv=["pytest"],
        timeout_seconds=10,
        sandbox_runner=lambda *_a, **_kw: 999,
        docker_client_factory=None,
    )
    assert st_bad == "unavailable"
    assert "unsupported result shape" in msg_bad

    # Docker container path for Go (with and without prewarm volume)
    captured_container: list[dict[str, Any]] = []
    monkeypatch.setattr(patch_auto_verifier, "_chmod_workspace_copy", lambda _p: None)

    def _fake_container(**kw: Any) -> tuple[str, int | None, int, str, str, str]:
        captured_container.append(kw)
        return ("ok", 0, 10, "", "PASS", "")

    monkeypatch.setattr(patch_auto_verifier, "_run_isolated_container", _fake_container)
    monkeypatch.setattr(
        patch_auto_verifier, "_find_go_prewarm_base_volume", lambda _f: "shadowlens-base-go"
    )
    res_go = pv_runner._run_tests(
        tmp_path,
        docker_image="golang:1.22-alpine",
        command_argv=["go", "test", "./..."],
        timeout_seconds=15,
        sandbox_runner=None,
        docker_client_factory=lambda: _FakeDockerClient(),
        language="go",
    )
    assert res_go == ("ok", 0, "", "PASS", "")
    assert captured_container[-1]["extra_ro_volumes"] == {"shadowlens-base-go": "/go-base"}
    assert "file:///go-base/cache/download,off" == captured_container[-1]["extra_env"]["GOPROXY"]

    monkeypatch.setattr(patch_auto_verifier, "_find_go_prewarm_base_volume", lambda _f: None)
    pv_runner._run_tests(
        tmp_path,
        docker_image="golang:1.22-alpine",
        command_argv=["go", "test", "./..."],
        timeout_seconds=15,
        sandbox_runner=None,
        docker_client_factory=lambda: _FakeDockerClient(),
        language="go",
    )
    assert captured_container[-1]["extra_ro_volumes"] is None
    assert captured_container[-1]["extra_env"] == {"GOPROXY": "off", "GOSUMDB": "off"}


def test_runner_verify_single_finding_patch_edge_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def check(x: str) -> bool:\n    return True\n", encoding="utf-8")
    (repo / "test_app.py").write_text("def test_ok() -> None:\n    assert True\n", encoding="utf-8")
    finding: dict[str, Any] = {
        "finding_id": "f-1",
        "file_path": "app.py",
        "fix_diff": _simple_py_diff(),
    }

    # No unified diff -> PATCH_SKIPPED
    out_nodiff = pv_runner.verify_single_finding_patch({"finding_id": "f-0"}, repo)
    assert out_nodiff.patch_status == dn.PATCH_SKIPPED

    # Missing repo_root -> PATCH_SKIPPED
    out_missing = pv_runner.verify_single_finding_patch(finding, tmp_path / "nonexistent")
    assert out_missing.patch_status == dn.PATCH_SKIPPED
    assert "does not exist" in out_missing.summary_excerpt

    # _copy_repo_bounded error -> PATCH_SKIPPED
    monkeypatch.setattr(
        patch_auto_verifier,
        "_copy_repo_bounded",
        lambda *_a, **_kw: (_ for _ in ()).throw(ValueError("too many files")),
    )
    out_copy = pv_runner.verify_single_finding_patch(finding, repo)
    assert out_copy.patch_status == dn.PATCH_SKIPPED
    assert "Workspace copy skipped" in out_copy.summary_excerpt
    monkeypatch.undo()

    # before PoC raises -> fail closed PATCH_FAILED
    def _boom_before(_ws: Path, _phase: str) -> bool:
        raise RuntimeError("poc crash")

    out_before_err = pv_runner.verify_single_finding_patch(
        finding, repo, poc_runner=_boom_before, known_live_confirmed=False
    )
    assert out_before_err.patch_status == dn.PATCH_FAILED
    assert out_before_err.before_exploit_succeeded is False
    assert "Baseline PoC execution failed" in out_before_err.summary_excerpt

    # before PoC returns False -> PATCH_FAILED
    out_before_false = pv_runner.verify_single_finding_patch(
        finding, repo, poc_runner=lambda _ws, _ph: False, known_live_confirmed=False
    )
    assert out_before_false.patch_status == dn.PATCH_FAILED
    assert "did not reproduce" in out_before_false.summary_excerpt

    # 1-shot LLM diff repair branches: raises, returns bad diff, returns good diff
    bad_diff_finding: dict[str, Any] = {
        "finding_id": "f-rep",
        "file_path": "app.py",
        "fix_diff": "--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-nonexistent_line()\n+fixed()\n",
    }
    monkeypatch.setattr(
        patch_auto_verifier,
        "repair_patch_diff_once",
        lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("llm timeout")),
    )
    out_rep_exc = pv_runner.verify_single_finding_patch(
        bad_diff_finding, repo, known_live_confirmed=True, llm_service=object()
    )
    assert out_rep_exc.patch_status == dn.PATCH_APPLY_ERROR
    assert "1-shot LLM diff repair failed" in out_rep_exc.summary_excerpt

    monkeypatch.setattr(
        patch_auto_verifier,
        "repair_patch_diff_once",
        lambda *_a, **_kw: (
            "--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-still_wrong()\n+fixed()\n"
        ),
    )
    out_rep_rej = pv_runner.verify_single_finding_patch(
        bad_diff_finding, repo, known_live_confirmed=True, llm_service=object()
    )
    assert out_rep_rej.patch_status == dn.PATCH_APPLY_ERROR
    assert "1-shot LLM diff repair rejected" in out_rep_rej.summary_excerpt

    monkeypatch.setattr(
        patch_auto_verifier, "repair_patch_diff_once", lambda *_a, **_kw: _simple_py_diff()
    )
    out_rep_ok = pv_runner.verify_single_finding_patch(
        bad_diff_finding,
        repo,
        poc_runner=lambda _ws, _ph: False,
        known_live_confirmed=True,
        sandbox_runner=lambda *_a, **_kw: (0, "1 passed", ""),
        llm_service=object(),
    )
    assert out_rep_ok.patch_status == dn.PATCH_VERIFIED
    assert out_rep_ok.repaired is True
    assert out_rep_ok.tests_passed is True
    monkeypatch.undo()

    # Tests fail -> PATCH_TESTS_FAILED
    out_tfail = pv_runner.verify_single_finding_patch(
        finding,
        repo,
        poc_runner=lambda _ws, _ph: False,
        known_live_confirmed=True,
        sandbox_runner=lambda *_a, **_kw: (1, "", "AssertionError: boom"),
    )
    assert out_tfail.patch_status == dn.PATCH_TESTS_FAILED
    assert out_tfail.tests_passed is False

    # Go offline module unavailable -> tests_passed=None, plus no poc_runner -> PATCH_SKIPPED
    go_repo = tmp_path / "go_single"
    go_repo.mkdir()
    (go_repo / "go.mod").write_text("module ex\n", encoding="utf-8")
    (go_repo / "main.go").write_text("package main\nfunc f() int { return 1 }\n", encoding="utf-8")
    (go_repo / "main_test.go").write_text("package main\n", encoding="utf-8")
    go_finding = {
        "finding_id": "f-go",
        "file_path": "main.go",
        "fix_diff": "--- a/main.go\n+++ b/main.go\n@@ -2,1 +2,1 @@\n-func f() int { return 1 }\n+func f() int { return 2 }\n",
    }
    out_go_skip = pv_runner.verify_single_finding_patch(
        go_finding,
        go_repo,
        poc_runner=None,
        known_live_confirmed=True,
        sandbox_runner=lambda *_a, **_kw: (1, "", "disabled by GOPROXY=off"),
    )
    assert out_go_skip.patch_status == dn.PATCH_SKIPPED
    assert out_go_skip.tests_passed is None
    assert "No poc_runner provided" in out_go_skip.summary_excerpt

    # Repo without tests + after PoC still succeeds -> PATCH_STILL_VULNERABLE
    notest_repo = tmp_path / "notest"
    notest_repo.mkdir()
    (notest_repo / "app.py").write_text(
        "def check(x: str) -> bool:\n    return True\n", encoding="utf-8"
    )
    out_still = pv_runner.verify_single_finding_patch(
        finding,
        notest_repo,
        poc_runner=lambda _ws, _ph: True,
        known_live_confirmed=True,
    )
    assert out_still.patch_status == dn.PATCH_STILL_VULNERABLE
    assert out_still.after_exploit_blocked is False

    # Invalid test_command -> PATCH_FAILED
    out_bad_cmd = pv_runner.verify_single_finding_patch(
        finding,
        repo,
        poc_runner=lambda _ws, _ph: False,
        known_live_confirmed=True,
        test_command=["sh", "-c", "id"],
    )
    assert out_bad_cmd.patch_status == dn.PATCH_FAILED
    assert "Invalid test command" in out_bad_cmd.summary_excerpt

    # Test sandbox unavailable -> PATCH_FAILED
    out_sb_err = pv_runner.verify_single_finding_patch(
        finding,
        repo,
        poc_runner=lambda _ws, _ph: False,
        known_live_confirmed=True,
        sandbox_runner=lambda *_a, **_kw: (_ for _ in ()).throw(TimeoutError("t")),
    )
    assert out_sb_err.patch_status == dn.PATCH_FAILED
    assert out_sb_err.tests_passed is None

    # pytest exit code 5 (0 tests collected) -> tests_passed=None, still PATCH_VERIFIED
    out_exit5 = pv_runner.verify_single_finding_patch(
        finding,
        repo,
        poc_runner=lambda _ws, _ph: False,
        known_live_confirmed=True,
        sandbox_runner=lambda *_a, **_kw: (5, "no tests ran", ""),
    )
    assert out_exit5.patch_status == dn.PATCH_VERIFIED
    assert out_exit5.tests_passed is None
    assert "pytest collected 0 tests" in out_exit5.summary_excerpt

    # after PoC raises -> PATCH_FAILED
    def _boom_after(_ws: Path, phase: str) -> bool:
        if phase == "after":
            raise RuntimeError("after crash")
        return True

    out_after_err = pv_runner.verify_single_finding_patch(
        finding,
        repo,
        poc_runner=_boom_after,
        known_live_confirmed=True,
        sandbox_runner=lambda *_a, **_kw: (0, "ok", ""),
    )
    assert out_after_err.patch_status == dn.PATCH_FAILED
    assert "Patched PoC execution failed" in out_after_err.summary_excerpt


def test_runner_prepare_poc_script_and_syntax_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert pv_runner._prepare_poc_script(None) is None
    assert pv_runner._prepare_poc_script("   ") is None
    assert pv_runner._prepare_poc_script("```python\n   \n```") is None

    assert pv_runner._prepare_poc_script("#!/usr/bin/env bash\necho ok") == (
        "#!/usr/bin/env bash\necho ok",
        ".sh",
        ["bash"],
    )
    assert pv_runner._prepare_poc_script("#!/bin/sh\necho ok") == (
        "#!/bin/sh\necho ok",
        ".sh",
        ["sh"],
    )
    assert pv_runner._prepare_poc_script("#!/usr/bin/env python3\nprint(1)") == (
        "#!/usr/bin/env python3\nprint(1)",
        ".py",
        [sys.executable],
    )
    assert pv_runner._prepare_poc_script("```bash\necho ok\n```") == ("echo ok", ".sh", ["bash"])
    assert pv_runner._prepare_poc_script("```sh\necho ok\n```") == ("echo ok", ".sh", ["sh"])
    assert pv_runner._prepare_poc_script("```python\nprint(1)\n```") == (
        "print(1)",
        ".py",
        [sys.executable],
    )
    # Invalid Python syntax matching shell start -> sh
    assert pv_runner._prepare_poc_script("curl -sf http://127.0.0.1:8080 && echo ok") == (
        "curl -sf http://127.0.0.1:8080 && echo ok",
        ".sh",
        ["sh"],
    )
    # Invalid Python syntax not matching shell -> py
    assert pv_runner._prepare_poc_script("def broken(:") == (
        "def broken(:",
        ".py",
        [sys.executable],
    )
    # Valid Python AST that also matches shell start ('set -1' parses as BinOp) -> sh
    assert pv_runner._prepare_poc_script("set -1") == ("set -1", ".sh", ["sh"])
    # Valid Python script -> py
    assert pv_runner._prepare_poc_script("import os\nprint(os.name)") == (
        "import os\nprint(os.name)",
        ".py",
        [sys.executable],
    )

    # _collect_modified_rel_paths skips invalid traversal entries
    rels = pv_runner._collect_modified_rel_paths("+++ b/../evil.py\n+++ b/ok.py\n+++ b/ok.py\n")
    assert rels == ["ok.py"]

    # _check_patched_syntax: traversal, missing file, py ok/bad, js ok/fail/timeout
    env = pv_runner._scrubbed_script_env(tmp_path, tmp_path)
    ok_esc, msg_esc = pv_runner._check_patched_syntax(
        tmp_path, ["../escape.py"], env=env, timeout_seconds=10
    )
    assert ok_esc is False
    assert msg_esc

    (tmp_path / "good.py").write_text("x = 1\n", encoding="utf-8")
    assert pv_runner._check_patched_syntax(
        tmp_path, ["deleted.py", "good.py"], env=env, timeout_seconds=10
    ) == (True, "")

    (tmp_path / "bad.py").write_text("def broken(:\n", encoding="utf-8")
    ok_py, msg_py = pv_runner._check_patched_syntax(
        tmp_path, ["bad.py"], env=env, timeout_seconds=10
    )
    assert ok_py is False
    assert "Python syntax check failed" in msg_py

    (tmp_path / "app.js").write_text("const x = 1;\n", encoding="utf-8")
    monkeypatch.setattr(patch_auto_verifier.shutil, "which", lambda _name: "/usr/bin/node")

    class _JsOkSubprocess:
        TimeoutExpired = subprocess.TimeoutExpired

        def run(self, *args: Any, **kwargs: Any) -> Any:
            return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(patch_auto_verifier, "subprocess", _JsOkSubprocess())
    assert pv_runner._check_patched_syntax(tmp_path, ["app.js"], env=env, timeout_seconds=10) == (
        True,
        "",
    )

    class _JsFailSubprocess:
        TimeoutExpired = subprocess.TimeoutExpired

        def run(self, *args: Any, **kwargs: Any) -> Any:
            return SimpleNamespace(returncode=1, stdout="", stderr="SyntaxError: unexpected token")

    monkeypatch.setattr(patch_auto_verifier, "subprocess", _JsFailSubprocess())
    ok_jsf, msg_jsf = pv_runner._check_patched_syntax(
        tmp_path, ["app.js"], env=env, timeout_seconds=10
    )
    assert ok_jsf is False
    assert "JS syntax check failed" in msg_jsf

    class _JsTimeoutSubprocess:
        TimeoutExpired = subprocess.TimeoutExpired

        def run(self, *args: Any, **kwargs: Any) -> Any:
            raise subprocess.TimeoutExpired(cmd="node", timeout=5)

    monkeypatch.setattr(patch_auto_verifier, "subprocess", _JsTimeoutSubprocess())
    ok_jst, msg_jst = pv_runner._check_patched_syntax(
        tmp_path, ["app.js"], env=env, timeout_seconds=10
    )
    assert ok_jst is False
    assert "JS syntax check failed" in msg_jst


def test_runner_diff_rebuilders_and_script_detectors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "src"
    dst = tmp_path / "dst"
    src.mkdir()
    dst.mkdir()

    # _build_exact_workspace_diff edge cases
    assert pv_runner._build_exact_workspace_diff(src, dst, "no paths") is None
    assert pv_runner._build_exact_workspace_diff(tmp_path / "missing", dst, "+++ b/a.py\n") is None

    # Symlink rejected
    outside = tmp_path / "outside.py"
    outside.write_text("x = 1\n", encoding="utf-8")
    (src / "sym.py").symlink_to(outside)
    assert pv_runner._build_exact_workspace_diff(src, dst, "+++ b/sym.py\n") is None

    # Neither exists -> None
    assert pv_runner._build_exact_workspace_diff(src, dst, "+++ b/absent.py\n") is None

    # Binary file -> None
    (src / "bin.py").write_bytes(b"\x00abc")
    (dst / "bin.py").write_bytes(b"def")
    assert pv_runner._build_exact_workspace_diff(src, dst, "+++ b/bin.py\n") is None

    # Invalid UTF-8 -> None
    (src / "badutf.py").write_bytes(b"\xff\xfe")
    (dst / "badutf.py").write_bytes(b"ok\n")
    assert pv_runner._build_exact_workspace_diff(src, dst, "+++ b/badutf.py\n") is None

    # Unchanged file -> None
    (src / "same.py").write_text("x = 1\n", encoding="utf-8")
    (dst / "same.py").write_text("x = 1\n", encoding="utf-8")
    assert pv_runner._build_exact_workspace_diff(src, dst, "+++ b/same.py\n") is None

    # Valid change, then _parse_unified_diff failure -> None
    (src / "mod.py").write_text("x = 1\n", encoding="utf-8")
    (dst / "mod.py").write_text("x = 2\n", encoding="utf-8")
    exact = pv_runner._build_exact_workspace_diff(src, dst, "+++ b/mod.py\n")
    assert exact is not None and "-x = 1" in exact and "+x = 2" in exact

    monkeypatch.setattr(
        patch_auto_verifier,
        "_parse_unified_diff",
        lambda _t: (_ for _ in ()).throw(ValueError("bad rendered")),
    )
    assert pv_runner._build_exact_workspace_diff(src, dst, "+++ b/mod.py\n") is None
    monkeypatch.undo()

    # _passes_git_apply_check edge cases
    assert pv_runner._passes_git_apply_check(tmp_path / "nope", exact) is False

    class _FailGitSubprocess:
        TimeoutExpired = subprocess.TimeoutExpired

        def run(self, *args: Any, **kwargs: Any) -> Any:
            raise OSError("no git")

    monkeypatch.setattr(patch_auto_verifier, "subprocess", _FailGitSubprocess())
    real_unlink = os.unlink
    monkeypatch.setattr(
        patch_auto_verifier.os,
        "unlink",
        lambda p: (_ for _ in ()).throw(OSError("unlink fail")),
    )
    assert pv_runner._passes_git_apply_check(src, exact) is False
    monkeypatch.undo()
    # Verify real unlink works on our workspace
    _ = real_unlink

    # _build_clean_applied_diff with source_root when candidate fails git apply -> exact diff fallback
    monkeypatch.setattr(patch_auto_verifier, "_passes_git_apply_check", lambda _r, _t: False)
    rebuilt = pv_runner._build_clean_applied_diff(dst, exact, source_root=src)
    assert rebuilt is not None and "+x = 2" in rebuilt
    monkeypatch.undo()

    # _build_clean_applied_diff with source_root=None (valid and invalid)
    assert pv_runner._build_clean_applied_diff(dst, exact, source_root=None) is not None
    assert pv_runner._build_clean_applied_diff(dst, "not a diff", source_root=None) is None

    # _script_is_non_asserting
    assert pv_runner._script_is_non_asserting("# only comments\n  # more") is True
    assert pv_runner._script_is_non_asserting("print('hello')") is True
    assert pv_runner._script_is_non_asserting("assert 1 == 1") is False

    # _detect_loopback_port, _wrap_loopback_start_command, _build_loopback_bootstrap_script
    assert (
        pv_runner._detect_loopback_port("client = TestClient(app)\nhttp://127.0.0.1:8000") is None
    )
    poc_with_callback = (
        "CB_PORT = 18081\n"
        "HTTPServer(('127.0.0.1', 18082), H)\n"
        "sock.bind(('127.0.0.1', CB_PORT))\n"
        "url1 = 'http://127.0.0.1:18081/cb'\n"
        "url2 = 'http://127.0.0.1:18082/cb'\n"
        "url3 = 'http://127.0.0.1:18080/target'\n"
    )
    assert pv_runner._detect_loopback_port(poc_with_callback) == 18080
    assert pv_runner._detect_loopback_port("print('no urls')") is None

    assert pv_runner._wrap_loopback_start_command("   ") == ""
    assert pv_runner._wrap_loopback_start_command("uvicorn app:app") == "exec uvicorn app:app"
    assert pv_runner._wrap_loopback_start_command("PORT=80 uvicorn app:app") == (
        "PORT=80 uvicorn app:app"
    )
    assert pv_runner._wrap_loopback_start_command("cd /workspace && uvicorn app:app") == (
        "cd /workspace && uvicorn app:app"
    )

    spec = RunnableAppSpec(
        framework="fastapi",
        language="python",
        entrypoint="app.py",
        start_command="uvicorn app:app --port 18080",
        port=18080,
        health_paths=("health", "/"),
    )
    bootstrap = pv_runner._build_loopback_bootstrap_script(
        spec, poc_exec_argv=["python3", "/shadowlens_poc/poc.py"]
    )
    assert "exec uvicorn app:app --port 18080" in bootstrap
    assert "http://127.0.0.1:18080/health" in bootstrap


def test_runner_red_blue_runtime_and_exec_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # _resolve_red_blue_runtime: python found, shell found, close raises, fallback on error
    py_client = _FakeDockerClient(close_exc=RuntimeError("close boom"))
    img_py, interp_py = pv_runner._resolve_red_blue_python_runtime(lambda: py_client)
    assert img_py == pv_runner._RED_BLUE_SANDBOX_IMAGE
    assert interp_py == [pv_runner._RED_BLUE_SANDBOX_PYTHON]

    sh_client = _FakeDockerClient()
    img_sh, interp_sh = pv_runner._resolve_red_blue_runtime("shell", ["sh"], lambda: sh_client)
    assert img_sh == pv_runner._RED_BLUE_SANDBOX_IMAGE
    assert interp_sh == ["sh"]

    err_client = _FakeDockerClient(image_exc=docker.errors.ImageNotFound("missing"))
    img_fb, interp_fb = pv_runner._resolve_red_blue_runtime(
        "python", ["python"], lambda: err_client
    )
    assert img_fb == "python:3.12-slim-bookworm"
    assert interp_fb == ["python3"]

    env = pv_runner._scrubbed_script_env(tmp_path, tmp_path)

    # runner raises OSError & TimeoutError
    def _runner_oserror(*_a: Any, **_kw: Any) -> tuple[int, str, str]:
        raise OSError("exec failed")

    assert (
        pv_runner._exec_red_blue_script(
            ["python3", "poc.py"], cwd=tmp_path, env=env, timeout_seconds=5, runner=_runner_oserror
        )[0]
        == "error"
    )

    def _runner_timeout(*_a: Any, **_kw: Any) -> tuple[int, str, str]:
        raise TimeoutError("slow")

    assert (
        pv_runner._exec_red_blue_script(
            ["python3", "poc.py"], cwd=tmp_path, env=env, timeout_seconds=5, runner=_runner_timeout
        )[0]
        == "timed_out"
    )

    # sandbox_runner all shapes & exceptions
    assert (
        pv_runner._exec_red_blue_script(
            ["python3", "poc.py"],
            cwd=tmp_path,
            env=env,
            timeout_seconds=5,
            runner=None,
            sandbox_runner=lambda *_a, **_kw: (_ for _ in ()).throw(TimeoutError("t")),
        )[0]
        == "timed_out"
    )

    assert (
        pv_runner._exec_red_blue_script(
            ["python3", "poc.py"],
            cwd=tmp_path,
            env=env,
            timeout_seconds=5,
            runner=None,
            sandbox_runner=lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("boom")),
        )[0]
        == "unavailable"
    )

    assert (
        pv_runner._exec_red_blue_script(
            ["python3", "poc.py"],
            cwd=tmp_path,
            env=env,
            timeout_seconds=5,
            runner=None,
            sandbox_runner=lambda *_a, **_kw: {"status": "unavailable"},
        )[0]
        == "unavailable"
    )

    assert pv_runner._exec_red_blue_script(
        ["python3", "poc.py"],
        cwd=tmp_path,
        env=env,
        timeout_seconds=5,
        runner=None,
        sandbox_runner=lambda *_a, **_kw: {"status": "timed_out", "stdout": "partial"},
    ) == ("timed_out", -1, "partial", "Script timed out after 5s")

    assert pv_runner._exec_red_blue_script(
        ["python3", "poc.py"],
        cwd=tmp_path,
        env=env,
        timeout_seconds=5,
        runner=None,
        sandbox_runner=lambda *_a, **_kw: {"status": "error", "stdout": "", "message": "bad"},
    ) == ("error", -1, "", "bad")

    assert pv_runner._exec_red_blue_script(
        ["python3", "poc.py"],
        cwd=tmp_path,
        env=env,
        timeout_seconds=5,
        runner=None,
        sandbox_runner=lambda *_a, **_kw: {
            "status": "ok",
            "exit_code": 0,
            "stdout": "hi",
            "stderr": "",
        },
    ) == ("ok", 0, "hi", "")

    assert pv_runner._exec_red_blue_script(
        ["python3", "poc.py"],
        cwd=tmp_path,
        env=env,
        timeout_seconds=5,
        runner=None,
        sandbox_runner=lambda *_a, **_kw: (0, "tuple_out", ""),
    ) == ("ok", 0, "tuple_out", "")

    assert (
        pv_runner._exec_red_blue_script(
            ["python3", "poc.py"],
            cwd=tmp_path,
            env=env,
            timeout_seconds=5,
            runner=None,
            sandbox_runner=lambda *_a, **_kw: "bad-shape",
        )[0]
        == "unavailable"
    )

    # Container path: chmod OSError, timed_out, error, unavailable, ok
    monkeypatch.setattr(
        patch_auto_verifier,
        "_chmod_workspace_copy",
        lambda _p: (_ for _ in ()).throw(OSError("chmod denied")),
    )
    assert (
        pv_runner._exec_red_blue_script(
            ["python3", "poc.py"], cwd=tmp_path, env=env, timeout_seconds=5, runner=None
        )[0]
        == "unavailable"
    )

    monkeypatch.setattr(patch_auto_verifier, "_chmod_workspace_copy", lambda _p: None)
    for st, expected in (
        ("timed_out", "timed_out"),
        ("error", "error"),
        ("unavailable", "unavailable"),
        ("ok", "ok"),
    ):

        def _run_st(_st: str = st, **_kw: Any) -> tuple[str, int | None, int, str, str, str]:
            return (_st, 0, 5, "msg", "out", "err")

        monkeypatch.setattr(patch_auto_verifier, "_run_isolated_container", _run_st)
        assert (
            pv_runner._exec_red_blue_script(
                ["python3", "poc.py"],
                cwd=tmp_path,
                env=env,
                timeout_seconds=5,
                runner=None,
                docker_client_factory=lambda: _FakeDockerClient(),
            )[0]
            == expected
        )


def test_runner_verify_script_red_blue_and_auto_verify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def check(x: str) -> bool:\n    return True\n", encoding="utf-8")

    # Skipped branches: no diff, no poc_script, missing project_root, copy failure
    assert (
        pv_runner.verify_finding_patch_script_red_blue({"finding_id": "1"}, repo).patch_status
        == dn.PATCH_SKIPPED
    )
    assert (
        pv_runner.verify_finding_patch_script_red_blue(
            {"finding_id": "1", "fix_diff": _simple_py_diff()}, repo
        ).patch_status
        == dn.PATCH_SKIPPED
    )
    assert (
        pv_runner.verify_finding_patch_script_red_blue(
            {"finding_id": "1", "fix_diff": _simple_py_diff(), "poc_script": "print(1)"},
            tmp_path / "no_repo",
        ).patch_status
        == dn.PATCH_SKIPPED
    )

    monkeypatch.setattr(
        patch_auto_verifier,
        "_copy_repo_bounded",
        lambda *_a, **_kw: (_ for _ in ()).throw(OSError("copy err")),
    )
    assert (
        pv_runner.verify_finding_patch_script_red_blue(
            {"finding_id": "1", "fix_diff": _simple_py_diff(), "poc_script": "print(1)"},
            repo,
        ).patch_status
        == dn.PATCH_SKIPPED
    )
    monkeypatch.undo()

    # Loopback bootstrap path when runner=None & sandbox_runner=None
    captured_cmds: list[list[str]] = []
    monkeypatch.setattr(
        verifier_live_session,
        "detect_runnable_http_app",
        lambda _root, port=18080: RunnableAppSpec(
            framework="fastapi",
            language="python",
            entrypoint="app.py",
            start_command="uvicorn app:app --port 18080",
            port=port,
        ),
    )
    monkeypatch.setattr(patch_auto_verifier, "_chmod_workspace_copy", lambda _p: None)
    rb_calls = {"n": 0}

    def _fake_rb_container(**kw: Any) -> tuple[str, int | None, int, str, str, str]:
        captured_cmds.append(list(kw["command_argv"]))
        rb_calls["n"] += 1
        if rb_calls["n"] == 1:
            return ("ok", 0, 5, "", "VULN_CONFIRMED", "")
        return ("ok", 1, 5, "", "VULN_MITIGATED", "")

    monkeypatch.setattr(patch_auto_verifier, "_run_isolated_container", _fake_rb_container)
    loopback_finding = {
        "finding_id": "lb-1",
        "fix_diff": _simple_py_diff(),
        "poc_script": "import urllib.request\nprint('http://127.0.0.1:18080/ping')\nprint('VULN_CONFIRMED')\n",
    }
    lb_out = pv_runner.verify_finding_patch_script_red_blue(
        loopback_finding, repo, docker_client_factory=lambda: _FakeDockerClient()
    )
    assert lb_out.patch_status == dn.PATCH_VERIFIED
    assert captured_cmds[0] == ["sh", "/shadowlens_poc/_rb_bootstrap.sh"]
    monkeypatch.undo()

    base_finding = {
        "finding_id": "rb-1",
        "fix_diff": _simple_py_diff(),
        "poc_script": "import sys\nprint('VULN_CONFIRMED')\nsys.exit(0)\n",
    }

    # Red timed_out -> PATCH_INCONCLUSIVE
    out_rto = pv_runner.verify_finding_patch_script_red_blue(
        base_finding,
        repo,
        sandbox_runner=lambda *_a, **_kw: {"status": "timed_out", "stdout": ""},
    )
    assert out_rto.patch_status == dn.PATCH_INCONCLUSIVE
    assert "Red phase timed out" in out_rto.summary_excerpt

    # Red reports VULN_MITIGATED without VULN_CONFIRMED -> PATCH_INCONCLUSIVE
    out_rmit = pv_runner.verify_finding_patch_script_red_blue(
        base_finding,
        repo,
        runner=lambda *_a, **_kw: (0, "VULN_MITIGATED", ""),
    )
    assert out_rmit.patch_status == dn.PATCH_INCONCLUSIVE
    assert "before patch was applied" in out_rmit.summary_excerpt

    # Red unavailable & Red non-zero exit -> PATCH_INCONCLUSIVE
    out_runav = pv_runner.verify_finding_patch_script_red_blue(
        base_finding, repo, sandbox_runner=lambda *_a, **_kw: {"status": "unavailable"}
    )
    assert out_runav.patch_status == dn.PATCH_INCONCLUSIVE

    out_rexit = pv_runner.verify_finding_patch_script_red_blue(
        base_finding, repo, runner=lambda *_a, **_kw: (2, "", "failed to connect")
    )
    assert out_rexit.patch_status == dn.PATCH_INCONCLUSIVE
    assert "did not reproduce" in out_rexit.summary_excerpt

    # Blue apply error & Blue patched syntax error -> PATCH_APPLY_ERROR / PATCH_FAILED
    out_bapply = pv_runner.verify_finding_patch_script_red_blue(
        {
            "finding_id": "rb-apply",
            "fix_diff": "--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-missing()\n+fixed()\n",
            "poc_script": "print('VULN_CONFIRMED')\n",
        },
        repo,
        runner=lambda *_a, **_kw: (0, "VULN_CONFIRMED", ""),
        max_repair_rounds=0,
    )
    assert out_bapply.patch_status == dn.PATCH_APPLY_ERROR

    out_bsyncheck = pv_runner.verify_finding_patch_script_red_blue(
        {
            "finding_id": "rb-synchk",
            "fix_diff": (
                "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n"
                " def check(x: str) -> bool:\n-    return True\n+    def broken(:\n"
            ),
            "poc_script": "print('VULN_CONFIRMED')\n",
        },
        repo,
        runner=lambda *_a, **_kw: (0, "VULN_CONFIRMED", ""),
        max_repair_rounds=0,
    )
    assert out_bsyncheck.patch_status == dn.PATCH_FAILED
    assert "Python syntax check failed" in out_bsyncheck.summary_excerpt

    # Non-asserting PoC: HTTP 200 -> 403 shift verifies; generic output shift is inconclusive
    non_assert_finding = {
        "finding_id": "rb-na",
        "fix_diff": _simple_py_diff(),
        "poc_script": "print('probe')\n",
    }
    na_http_n = {"n": 0}

    def _na_http_runner(*_a: Any, **_kw: Any) -> tuple[int, str, str]:
        na_http_n["n"] += 1
        return (
            (0, "HTTP/1.1 200 OK\nbody", "")
            if na_http_n["n"] == 1
            else (0, "HTTP/1.1 403 Forbidden\n", "")
        )

    out_na_ver = pv_runner.verify_finding_patch_script_red_blue(
        non_assert_finding, repo, runner=_na_http_runner
    )
    assert out_na_ver.patch_status == dn.PATCH_VERIFIED
    assert "shifted from 200 to 403" in out_na_ver.summary_excerpt

    na_diff_n = {"n": 0}

    def _na_diff_runner(*_a: Any, **_kw: Any) -> tuple[int, str, str]:
        na_diff_n["n"] += 1
        return (0, "old_out", "") if na_diff_n["n"] == 1 else (0, "new_out", "")

    out_na_inc = pv_runner.verify_finding_patch_script_red_blue(
        non_assert_finding, repo, runner=_na_diff_runner
    )
    assert out_na_inc.patch_status == dn.PATCH_INCONCLUSIVE
    assert "Non-asserting PoC" in out_na_inc.summary_excerpt

    # Blue unavailable, timed_out, error, loopback bootstrap exit 125
    for blue_resp, expected_status, expected_msg in (
        ({"status": "unavailable"}, dn.PATCH_INCONCLUSIVE, "Isolated sandbox runner unavailable"),
        ({"status": "timed_out", "stdout": ""}, dn.PATCH_INCONCLUSIVE, "Blue phase timed out"),
        ({"status": "error", "message": "blue boom"}, dn.PATCH_INCONCLUSIVE, "blue boom"),
        (
            {"status": "ok", "exit_code": 125, "stdout": "", "stderr": "Loopback app exited early"},
            dn.PATCH_FAILED,
            "failed to start during Blue phase",
        ),
    ):
        phase_n = {"n": 0}

        def _sb(
            *_a: Any, _resp: dict[str, Any] = blue_resp, _c: dict[str, int] = phase_n, **_kw: Any
        ) -> dict[str, Any]:
            _c["n"] += 1
            if _c["n"] == 1:
                return {"status": "ok", "exit_code": 0, "stdout": "VULN_CONFIRMED", "stderr": ""}
            return _resp

        res = pv_runner.verify_finding_patch_script_red_blue(base_finding, repo, sandbox_runner=_sb)
        assert res.patch_status == expected_status
        assert expected_msg in res.summary_excerpt

    # Blue exit != 0 with SyntaxError when red did not emit VULN_CONFIRMED
    no_marker_finding = {
        "finding_id": "rb-syn",
        "fix_diff": _simple_py_diff(),
        "poc_script": "import sys\nsys.exit(0)\n",
    }
    syn_calls = {"n": 0}

    def _syn_runner(*_a: Any, **_kw: Any) -> tuple[int, str, str]:
        syn_calls["n"] += 1
        if syn_calls["n"] == 1:
            return (0, "ok", "")
        return (1, "", "SyntaxError: invalid syntax")

    out_bsyn = pv_runner.verify_finding_patch_script_red_blue(
        no_marker_finding, repo, runner=_syn_runner
    )
    assert out_bsyn.patch_status == dn.PATCH_FAILED
    assert "syntax error during Blue phase" in out_bsyn.summary_excerpt

    # Repair branches: repair_fn raises, returns None, retry copy raises, and succeeds!
    out_rexc = pv_runner.verify_finding_patch_script_red_blue(
        base_finding,
        repo,
        runner=lambda *_a, **_kw: (0, "VULN_CONFIRMED", ""),
        repair_fn=lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("llm down")),
        max_repair_rounds=1,
    )
    assert out_rexc.patch_status == dn.PATCH_FAILED
    assert "1-round LLM patch repair failed" in out_rexc.summary_excerpt

    out_rnone = pv_runner.verify_finding_patch_script_red_blue(
        base_finding,
        repo,
        runner=lambda *_a, **_kw: (0, "VULN_CONFIRMED", ""),
        repair_fn=lambda *_a, **_kw: None,
        max_repair_rounds=1,
    )
    assert out_rnone.patch_status == dn.PATCH_FAILED

    repaired_diff = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def check(x: str) -> bool:\n"
        "-    return True\n"
        "+    return x == 'repaired'\n"
    )
    real_copy = dn._copy_repo_bounded
    copy_calls = {"n": 0}

    def _fail_third_copy(src_p: Path, dst_p: Path) -> None:
        copy_calls["n"] += 1
        if copy_calls["n"] == 3:
            raise OSError("disk full")
        real_copy(src_p, dst_p)

    monkeypatch.setattr(patch_auto_verifier, "_copy_repo_bounded", _fail_third_copy)
    out_rcopy = pv_runner.verify_finding_patch_script_red_blue(
        base_finding,
        repo,
        runner=lambda *_a, **_kw: (0, "VULN_CONFIRMED", ""),
        repair_fn=lambda *_a, **_kw: repaired_diff,
        max_repair_rounds=1,
    )
    assert out_rcopy.patch_status == dn.PATCH_FAILED
    assert "repair workspace copy skipped" in out_rcopy.summary_excerpt
    monkeypatch.undo()

    rep_ok_n = {"n": 0}

    def _repair_succeeds_runner(*_a: Any, **_kw: Any) -> tuple[int, str, str]:
        rep_ok_n["n"] += 1
        # 1=red(vuln), 2=blue1(still vuln), 3=blue2(mitigated after repair)
        return (0, "VULN_CONFIRMED", "") if rep_ok_n["n"] <= 2 else (1, "VULN_MITIGATED", "")

    out_rok = pv_runner.verify_finding_patch_script_red_blue(
        base_finding,
        repo,
        runner=_repair_succeeds_runner,
        repair_fn=lambda *_a, **_kw: repaired_diff,
        max_repair_rounds=1,
    )
    assert out_rok.patch_status == dn.PATCH_VERIFIED
    assert out_rok.repaired is True

    # auto_verify_top_patches: max_auto=0, filters, deduplication, and HTTP poc_runner_factory path
    assert pv_runner.auto_verify_top_patches([base_finding], repo, max_auto=0) == {}

    dup_findings: list[dict[str, Any]] = [
        {
            "finding_id": "skip-low",
            "severity": "low",
            "verification_tier": "tier_a_live_verified",
            "fix_diff": _simple_py_diff(),
        },
        {
            "finding_id": "skip-tierb-nopoc",
            "severity": "high",
            "verification_tier": "tier_b_script",
            "fix_diff": _simple_py_diff(),
            "poc_script": "",
        },
        {
            "finding_id": "dup-1",
            "severity": "critical",
            "verification_tier": "tier_a_live_verified",
            "fix_diff": _simple_py_diff(),
            "poc_script": "import sys\nprint('VULN_CONFIRMED')\nsys.exit(0)\n",
        },
        {
            "finding_id": "dup-1",
            "severity": "critical",
            "verification_tier": "tier_a_live_verified",
            "fix_diff": _simple_py_diff(),
            "poc_script": "import sys\nprint('VULN_CONFIRMED')\nsys.exit(0)\n",
        },
        {
            "finding_id": "extra-2",
            "severity": "medium",
            "verification_tier": "tier_a_poc",
            "fix_diff": _simple_py_diff(),
            "poc_script": "import sys\nprint('VULN_CONFIRMED')\nsys.exit(0)\n",
        },
        {
            "finding_id": "extra-3",
            "severity": "medium",
            "verification_tier": "tier_a_poc",
            "fix_diff": _simple_py_diff(),
            "poc_script": "import sys\nprint('VULN_CONFIRMED')\nsys.exit(0)\n",
        },
    ]
    rb_flip = {"n": 0}

    def _flip_runner(*_a: Any, **_kw: Any) -> tuple[int, str, str]:
        rb_flip["n"] += 1
        return (0, "VULN_CONFIRMED", "") if rb_flip["n"] % 2 == 1 else (1, "VULN_MITIGATED", "")

    outcomes = pv_runner.auto_verify_top_patches(
        dup_findings, repo, max_auto=2, allow_script_red_blue=True, runner=_flip_runner
    )
    assert list(outcomes.keys()) == ["dup-1", "extra-2"]
    assert outcomes["dup-1"].patch_status == dn.PATCH_VERIFIED
    assert outcomes["extra-2"].patch_status == dn.PATCH_VERIFIED

    # HTTP poc_runner_factory dispatch path with llm_service forwarded
    http_outcomes = pv_runner.auto_verify_top_patches(
        [dup_findings[2]],
        repo,
        max_auto=2,
        poc_runner_factory=lambda _f: lambda _ws, _ph: False,
        llm_service=object(),
    )
    assert http_outcomes["dup-1"].patch_status == dn.PATCH_VERIFIED


# ===========================================================================
# 4. copilot_service.py coverage
# ===========================================================================


def test_copilot_path_language_and_serialization_helpers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert copilot_service.detect_source_language("Dockerfile") == "dockerfile"
    assert copilot_service.detect_source_language("Dockerfile.prod") == "dockerfile"
    assert copilot_service.detect_source_language("Makefile") == "makefile"
    assert copilot_service.detect_source_language("src/app.py") == "python"
    assert copilot_service.detect_source_language("config/settings.yml") == "yaml"
    assert copilot_service.detect_source_language("notes.customext") == "text"

    with pytest.raises(ValueError, match="must be a string"):
        copilot_service.normalize_repo_rel_path(cast(str, 123))
    with pytest.raises(ValueError, match="Invalid file path"):
        copilot_service.normalize_repo_rel_path("a\x00b.py")
    with pytest.raises(ValueError, match="Absolute paths"):
        copilot_service.normalize_repo_rel_path("/etc/passwd")
    with pytest.raises(ValueError, match="Path traversal"):
        copilot_service.normalize_repo_rel_path("../secret.py")
    with pytest.raises(ValueError, match="Invalid repository-relative path"):
        copilot_service.normalize_repo_rel_path("./.")
    assert copilot_service.normalize_repo_rel_path("app\\routes.py") == "app/routes.py"

    # resolve_confined_file & read_source_file_lines
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "sub").mkdir()
    inside = ws / "ok.py"
    inside.write_text("x = 1\ny = 2\n", encoding="utf-8")
    outside = tmp_path / "outside.py"
    outside.write_text("secret\n", encoding="utf-8")
    (ws / "sym_out.py").symlink_to(outside)
    (ws / "sym_in.py").symlink_to(inside)

    with pytest.raises(ValueError, match="Symlink escapes"):
        copilot_service.resolve_confined_file(ws, "sym_out.py")
    with pytest.raises(ValueError, match="Symlinks are not permitted"):
        copilot_service.resolve_confined_file(ws, "sym_in.py")
    with pytest.raises(FileNotFoundError):
        copilot_service.resolve_confined_file(ws, "missing.py")
    with pytest.raises(ValueError, match="not a regular file"):
        copilot_service.resolve_confined_file(ws, "sub")

    (ws / "bin.dat").write_bytes(b"abc\x00def")
    with pytest.raises(ValueError, match="Binary files"):
        copilot_service.read_source_file_lines(ws, "bin.dat")

    monkeypatch.setattr(copilot_service, "MAX_FILE_BYTES", 4)
    with pytest.raises(ValueError, match="size limit"):
        copilot_service.read_source_file_lines(ws, "ok.py")
    monkeypatch.undo()

    # _extract_cited_locations_from_text ignores missing paths
    cited = copilot_service._extract_cited_locations_from_text(
        "See ok.py:1-2 and missing/no_file.py:9", ws, []
    )
    assert cited == [{"file_path": "ok.py", "line_start": 1, "line_end": 2}]

    # _increment_task_finding_counters for all severities
    dummy_task = AgentTask(
        id="t1",
        project_id="p1",
        created_by="u1",
        status=AgentTaskStatus.COMPLETED,
    )
    for sev in ("critical", "high", "medium", "low", "info"):
        copilot_service._increment_task_finding_counters(dummy_task, sev)
    assert dummy_task.findings_count == 5
    assert dummy_task.critical_count == 1
    assert dummy_task.high_count == 1
    assert dummy_task.medium_count == 1
    assert dummy_task.low_count == 1

    # _clip_tool_text & _serialize_tool_output
    assert copilot_service._clip_tool_text("short", 10) == "short"
    assert copilot_service._clip_tool_text("0123456789abcdefghij123", 10) == "0123456789"
    assert "[truncated]" in copilot_service._clip_tool_text("a" * 50, 30)

    # List trimming branch
    list_json = copilot_service._serialize_tool_output(
        {"matches": [{"file_path": f"f{i}.py", "line": i} for i in range(20)]}, max_chars=180
    )
    list_data = json.loads(list_json)
    assert list_data["truncated"] is True
    assert len(list_data["matches"]) < 20

    # Fenced string binary-search clipping preserves closing fence tag
    fenced = wrap_untrusted_code("line_content_" * 80, label="read_code:ok.py", file_path="ok.py")
    fenced_json = copilot_service._serialize_tool_output({"content": fenced}, max_chars=320)
    fenced_data = json.loads(fenced_json)
    assert fenced_data["content"].endswith(">")
    assert "</UNTRUSTED_CODE_" in fenced_data["content"]

    # Plain string binary-search clipping
    plain_json = copilot_service._serialize_tool_output({"message": "z" * 400}, max_chars=120)
    plain_data = json.loads(plain_json)
    assert "[truncated]" in plain_data["message"]

    # Unshrinkable payload -> budget error JSON
    budget_json = copilot_service._serialize_tool_output(
        {"unhandled_blob": "x" * 300}, max_chars=80
    )
    assert json.loads(budget_json) == {"error": "Tool output exceeded budget", "truncated": True}


async def test_copilot_build_llm_service_history_and_context_digest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with _in_memory_db() as session_factory:
        async with session_factory() as db:
            user, _, task = await _seed_task(
                db,
                audit_plan={
                    "copilot_threads": [
                        {
                            "id": "m1",
                            "thread_id": "inferred-thread",
                            "role": "user",
                            "content": "hi",
                        }
                    ],
                    "role_models": {"copilot": {"model": "gpt-4o-mini", "provider": "openai"}},
                },
                repo_stats={
                    "languages": {"python": 10},
                    "project_map": {"system_overview": "FastAPI security microservice"},
                },
            )
            # Corrupt UserConfig JSON triggers both except branches cleanly
            cfg = UserConfig(
                id=str(uuid4()),
                user_id=user.id,
                llm_config="{not-json",
                other_config="{also-bad",
            )
            db.add(cfg)
            await db.commit()

            # get_copilot_history falls back to messages[-1]["thread_id"]
            hist = copilot_service.get_copilot_history(task)
            assert hist["thread_id"] == "inferred-thread"

            # build_copilot_llm_service invokes _construct_role_llm_service when copilot spec present
            captured_spec: dict[str, Any] = {}
            fake_role_llm = cast(LLMService, _FakeLLMService([]))

            def _fake_construct(_primary: LLMService, spec: dict[str, Any]) -> LLMService:
                captured_spec.update(spec)
                return fake_role_llm

            monkeypatch.setattr(copilot_service, "_construct_role_llm_service", _fake_construct)
            resolved = await copilot_service.build_copilot_llm_service(
                db, user_id=user.id, task=task
            )
            assert resolved is fake_role_llm
            assert captured_spec["model"] == "gpt-4o-mini"

            # Valid UserConfig with roleModels and no copilot override returns primary LLMService
            cfg.llm_config = json.dumps({"roleModels": {"hunter": {"model": "gpt-4o"}}})
            cfg.other_config = json.dumps({})
            task.audit_plan = {}
            await db.commit()
            primary_resolved = await copilot_service.build_copilot_llm_service(
                db, user_id=user.id, task=task
            )
            assert isinstance(primary_resolved, LLMService)

            # _build_context_digest includes repo_stats, findings, notes, focused finding & excerpt
            finding = AgentFinding(
                id=str(uuid4()),
                task_id=task.id,
                vulnerability_type="command_injection",
                severity="high",
                title="OS cmd injection",
                description="Shell sink",
                file_path="app.py",
                line_start=3,
                line_end=3,
                code_snippet="os.system(cmd)",
                verification_tier=VerificationTier.UNVERIFIED,
            )
            rejected = AgentFinding(
                id=str(uuid4()),
                task_id=task.id,
                vulnerability_type="xss",
                severity="low",
                title="FP item",
                critic_verdict=CriticVerdict.REJECTED_FP,
            )
            note = AuditBlackboardNote(
                id=str(uuid4()),
                task_id=task.id,
                note_type="defense",
                note_key="csrf",
                payload={"enabled": True},
            )
            digest = copilot_service._build_context_digest(
                task=task,
                findings=[finding, rejected],
                notes=[note],
                focused_finding=finding,
                focused_excerpt="3: os.system(cmd)",
                focused_file_path="app.py",
            )
            assert "FastAPI security microservice" in digest
            assert "OS cmd injection" in digest
            assert "FP item" not in digest
            assert "Blackboard Notes" in digest
            assert "Focused Finding Context" in digest
            assert "Focused Source (app.py)" in digest


async def test_copilot_handle_propose_finding_all_branches(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "vuln.py").write_text(
        "import os\n\ndef run(cmd: str) -> int:\n    return os.system(cmd)\n",
        encoding="utf-8",
    )
    (ws / "other.py").write_text("def helper() -> int:\n    return 1\n", encoding="utf-8")

    async with _in_memory_db() as session_factory:
        async with session_factory() as db:
            _, _, task = await _seed_task(db)

            # Invalid evidence_chain shapes
            res_empty, ref_empty, _ = await copilot_service._handle_propose_finding(
                db, task=task, workspace_root=ws, args={"evidence_chain": []}
            )
            assert res_empty["promoted"] is False and ref_empty is None

            res_nondict, _, _ = await copilot_service._handle_propose_finding(
                db, task=task, workspace_root=ws, args={"evidence_chain": ["bad"]}
            )
            assert res_nondict["promoted"] is False

            res_badstep, _, _ = await copilot_service._handle_propose_finding(
                db,
                task=task,
                workspace_root=ws,
                args={"evidence_chain": [{"line_start": "not-an-int"}]},
            )
            assert res_badstep["promoted"] is False

            # Invalid primary location
            res_badloc, _, _ = await copilot_service._handle_propose_finding(
                db,
                task=task,
                workspace_root=ws,
                args={
                    "file_path": "../escape.py",
                    "line_start": 1,
                    "line_end": 1,
                    "evidence_chain": [
                        {
                            "step": 1,
                            "role": "sink",
                            "file_path": "vuln.py",
                            "line_start": 4,
                            "line_end": 4,
                            "code_snippet": "return os.system(cmd)",
                            "explanation": "sink",
                        }
                    ],
                },
            )
            assert res_badloc["promoted"] is False

            # HardGate rejection when snippet does not match target file
            res_hg_fail, ref_hg_fail, sum_hg_fail = await copilot_service._handle_propose_finding(
                db,
                task=task,
                workspace_root=ws,
                args={
                    "title": "Fabricated finding",
                    "vulnerability_type": "command_injection",
                    "severity": "high",
                    "file_path": "vuln.py",
                    "line_start": 4,
                    "line_end": 4,
                    "summary": "bad",
                    "evidence_chain": [
                        {
                            "step": 1,
                            "role": "sink",
                            "file_path": "vuln.py",
                            "line_start": 4,
                            "line_end": 4,
                            "code_snippet": "totally_fabricated_code()",
                            "explanation": "fake",
                        }
                    ],
                },
            )
            assert res_hg_fail["promoted"] is False
            assert ref_hg_fail is None
            assert "HardGate" in sum_hg_fail

            # Valid finding with unknown severity normalized to 'medium' and slightly shifted line
            # (line 3 instead of 4 -> HardGate repairs to line 4!)
            valid_args: dict[str, Any] = {
                "title": "Command Injection in run",
                "vulnerability_type": "command_injection",
                "severity": "unknown_level",
                "file_path": "vuln.py",
                "line_start": 4,
                "line_end": 4,
                "summary": "Untrusted cmd passed to os.system",
                "evidence_chain": [
                    {
                        "step": 1,
                        "role": "sink",
                        "file_path": "vuln.py",
                        "line_start": 3,
                        "line_end": 3,
                        "code_snippet": "return os.system(cmd)",
                        "explanation": "Command execution sink",
                    }
                ],
            }
            res_ok, ref_ok, _ = await copilot_service._handle_propose_finding(
                db, task=task, workspace_root=ws, args=valid_args
            )
            assert res_ok["promoted"] is True
            assert ref_ok is not None
            assert ref_ok["severity"] == "medium"
            assert task.findings_count == 1
            assert task.medium_count == 1

            # Calling again triggers duplicate branch without double-counting
            res_dup, ref_dup, _ = await copilot_service._handle_propose_finding(
                db, task=task, workspace_root=ws, args=valid_args
            )
            assert res_dup["promoted"] is True
            assert res_dup["duplicate"] is True
            assert ref_dup is not None and ref_dup["id"] == ref_ok["id"]
            assert task.findings_count == 1

            # Non-security quality finding whose primary file differs from evidence step file
            # covers fallback primary_snippet = repaired_steps[0]["code_snippet"]
            quality_args: dict[str, Any] = {
                "title": "Dead helper code quality issue",
                "vulnerability_type": "dead_code",
                "severity": "low",
                "file_path": "other.py",
                "line_start": 1,
                "line_end": 2,
                "summary": "Unused helper function",
                "remediation_guide": "Remove unused helper",
                "evidence_chain": [
                    {
                        "step": 1,
                        "role": "sink",
                        "file_path": "vuln.py",
                        "line_start": 4,
                        "line_end": 4,
                        "code_snippet": "return os.system(cmd)",
                        "explanation": "Referenced from vuln.py",
                    }
                ],
            }
            res_q, ref_q, _ = await copilot_service._handle_propose_finding(
                db, task=task, workspace_root=ws, args=quality_args
            )
            assert res_q["promoted"] is True
            assert ref_q is not None
            stored_q = (
                await db.execute(select(AgentFinding).where(AgentFinding.id == ref_q["id"]))
            ).scalar_one()
            assert stored_q.code_snippet == "    return os.system(cmd)"


async def test_copilot_ask_all_tools_and_validation_branches(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "app.py").write_text(
        "import os\n\ndef entry(cmd: str) -> int:\n    return run_cmd(cmd)\n\n"
        "def run_cmd(cmd: str) -> int:\n    return os.system(cmd)\n",
        encoding="utf-8",
    )
    (ws / "empty.py").write_text("", encoding="utf-8")

    async with _in_memory_db() as session_factory:
        async with session_factory() as db:
            _, _, task = await _seed_task(
                db,
                audit_plan={
                    "copilot_threads": [
                        {"id": "h1", "thread_id": "t1", "role": "user", "content": "prev q"},
                        {"id": "h2", "thread_id": "t1", "role": "assistant", "content": "prev a"},
                    ],
                    "copilot_active_thread_id": "t1",
                },
            )
            existing_finding = AgentFinding(
                id=str(uuid4()),
                task_id=task.id,
                vulnerability_type="command_injection",
                severity="high",
                title="Existing finding",
                file_path="app.py",
                line_start=7,
                line_end=7,
                code_snippet="return os.system(cmd)",
                status=FindingStatus.NEW,
            )
            db.add(existing_finding)
            await db.commit()

            # Turn 1 exercises every tool validation & execution branch
            tool_calls_batch = [
                {"id": "c1", "function": {"name": "read_code", "arguments": "{bad-json"}},
                {"id": "c2", "function": {"name": "read_code", "arguments": 123}},
                {
                    "id": "c3",
                    "function": {
                        "name": "read_code",
                        "arguments": {"file_path": "app.py", "start_line": True},
                    },
                },
                {
                    "id": "c4",
                    "function": {
                        "name": "read_code",
                        "arguments": {"file_path": "missing.py"},
                    },
                },
                {
                    "id": "c5",
                    "function": {
                        "name": "read_code",
                        "arguments": {"file_path": "app.py", "start_line": 1, "end_line": 7},
                    },
                },
                {"id": "c6", "function": {"name": "search_code", "arguments": {"query": ""}}},
                {
                    "id": "c7",
                    "function": {
                        "name": "search_code",
                        "arguments": {"query": "system", "max_results": True},
                    },
                },
                {
                    "id": "c8",
                    "function": {
                        "name": "search_code",
                        "arguments": {"query": "[unclosed", "is_regex": True},
                    },
                },
                {
                    "id": "c9",
                    "function": {
                        "name": "search_code",
                        "arguments": {"query": r"os\.system", "is_regex": True, "max_results": 1},
                    },
                },
                {
                    "id": "c9b",
                    "function": {
                        "name": "search_code",
                        "arguments": {"query": "run_cmd", "is_regex": False, "max_results": 10},
                    },
                },
                {"id": "c10", "function": {"name": "trace_call_chain", "arguments": {}}},
                {
                    "id": "c11",
                    "function": {
                        "name": "trace_call_chain",
                        "arguments": {"symbol_name": "run_cmd", "max_hops": True},
                    },
                },
                {
                    "id": "c12",
                    "function": {
                        "name": "trace_call_chain",
                        "arguments": {
                            "symbol_name": "run_cmd",
                            "file_path": "app.py",
                            "direction": "incoming",
                        },
                    },
                },
                {
                    "id": "c13",
                    "function": {
                        "name": "trace_call_chain",
                        "arguments": {
                            "symbol_name": "entry",
                            "file_path": "app.py",
                            "direction": "outgoing",
                        },
                    },
                },
                {
                    "id": "c14",
                    "function": {
                        "name": "sandbox_verify",
                        "arguments": {"script_content": "print(1)", "timeout": True},
                    },
                },
                {
                    "id": "c15",
                    "function": {
                        "name": "sandbox_verify",
                        "arguments": {"script_content": "print(1)", "timeout": float("inf")},
                    },
                },
                {
                    "id": "c16",
                    "function": {
                        "name": "sandbox_verify",
                        "arguments": {"script_content": "print('ok')", "timeout": 5},
                    },
                },
                {
                    "id": "c17",
                    "function": {
                        "name": "propose_finding",
                        "arguments": {
                            "title": "Copilot-found Command Injection",
                            "vulnerability_type": "command_injection",
                            "severity": "critical",
                            "file_path": "app.py",
                            "line_start": 7,
                            "line_end": 7,
                            "summary": "os.system receives cmd",
                            "evidence_chain": [
                                {
                                    "step": 1,
                                    "role": "sink",
                                    "file_path": "app.py",
                                    "line_start": 7,
                                    "line_end": 7,
                                    "code_snippet": "return os.system(cmd)",
                                    "explanation": "Direct command execution",
                                }
                            ],
                        },
                    },
                },
                {"id": "c18", "function": {"name": "unknown_tool", "arguments": {}}},
            ]
            fake_llm = _FakeLLMService(
                [
                    {"content": "", "tool_calls": tool_calls_batch},
                    {"content": "Confirmed command injection at app.py:7.", "tool_calls": []},
                ]
            )

            def _ok_sandbox_factory(spec: SandboxSpec, root: Path) -> SandboxProtocol:
                return cast(
                    SandboxProtocol,
                    _FakeSandbox(spec, root, stdout="VULN_OK\n", stderr="warn\n", exit_code=0),
                )

            result = await copilot_service.ask_copilot(
                db,
                task=task,
                workspace_root=ws,
                llm_service=cast(LLMService, fake_llm),
                question="Analyze app.py",
                finding_id=existing_finding.id,
                file_path="app.py",
                line_start=3,
                line_end=7,
                allow_sandbox=True,
                promote_findings=True,
                sandbox_factory=_ok_sandbox_factory,
            )
            assert result["answer"] == "Confirmed command injection at app.py:7."
            assert len(result["tool_calls"]) == 19
            assert len(result["promoted_findings"]) == 1
            assert any(c["file_path"] == "app.py" for c in result["cited_locations"])

            # Verify sandbox disabled, sandbox runtime error, and promotion disabled branches
            disabled_llm = _FakeLLMService(
                [
                    {
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "d1",
                                "function": {
                                    "name": "sandbox_verify",
                                    "arguments": {"script_content": "print(1)"},
                                },
                            },
                            {
                                "id": "d2",
                                "function": {
                                    "name": "propose_finding",
                                    "arguments": {"title": "x"},
                                },
                            },
                        ],
                    },
                    {"content": "Done without sandbox or promotion.", "tool_calls": []},
                ]
            )
            res_dis = await copilot_service.ask_copilot(
                db,
                task=task,
                workspace_root=ws,
                llm_service=cast(LLMService, disabled_llm),
                question="Check disabled tools",
                allow_sandbox=False,
                promote_findings=False,
            )
            assert [t["summary"] for t in res_dis["tool_calls"]] == [
                "Sandbox disabled",
                "Promotion disabled",
            ]

            # Sandbox factory raising an error is caught and returned as tool error
            sb_err_llm = _FakeLLMService(
                [
                    {
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "e1",
                                "function": {
                                    "name": "sandbox_verify",
                                    "arguments": {"script_content": "print(1)"},
                                },
                            }
                        ],
                    },
                    {"content": "Handled sandbox error.", "tool_calls": []},
                ]
            )

            def _failing_sandbox_factory(spec: SandboxSpec, root: Path) -> SandboxProtocol:
                return cast(
                    SandboxProtocol,
                    _FakeSandbox(spec, root, exec_exc=RuntimeError("docker unreachable")),
                )

            res_sbe = await copilot_service.ask_copilot(
                db,
                task=task,
                workspace_root=ws,
                llm_service=cast(LLMService, sb_err_llm),
                question="Run failing sandbox",
                allow_sandbox=True,
                promote_findings=False,
                sandbox_factory=_failing_sandbox_factory,
            )
            assert "Sandbox error:" in res_sbe["tool_calls"][0]["summary"]


async def test_copilot_ask_llm_errors_fallback_and_turn_cap(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "app.py").write_text("x = 1\n", encoding="utf-8")

    async with _in_memory_db() as session_factory:
        async with session_factory() as db:
            _, _, task = await _seed_task(db)

            # 1) FatalLLMError -> 502
            with pytest.raises(copilot_service.CopilotUnavailableError) as exc_fatal:
                await copilot_service.ask_copilot(
                    db,
                    task=task,
                    workspace_root=ws,
                    llm_service=cast(LLMService, _FakeLLMService([FatalLLMError("bad api key")])),
                    question="hi",
                )
            assert exc_fatal.value.status_code == 502

            # 2) Native tool calling unavailable -> retries with tools=None and succeeds
            fallback_llm = _FakeLLMService(
                [
                    LLMError("Native tool calling is unavailable for this model"),
                    {"content": "Plain text answer.", "tool_calls": []},
                ]
            )
            res_fb = await copilot_service.ask_copilot(
                db,
                task=task,
                workspace_root=ws,
                llm_service=cast(LLMService, fallback_llm),
                question="hi",
            )
            assert res_fb["answer"] == "Plain text answer."
            assert fallback_llm.calls[1]["tools"] is None

            # 3) Generic LLMError -> 503
            with pytest.raises(copilot_service.CopilotUnavailableError) as exc_llm:
                await copilot_service.ask_copilot(
                    db,
                    task=task,
                    workspace_root=ws,
                    llm_service=cast(LLMService, _FakeLLMService([LLMError("rate limited")])),
                    question="hi",
                )
            assert exc_llm.value.status_code == 503

            # 4) Generic Exception -> 503
            with pytest.raises(copilot_service.CopilotUnavailableError) as exc_gen:
                await copilot_service.ask_copilot(
                    db,
                    task=task,
                    workspace_root=ws,
                    llm_service=cast(LLMService, _FakeLLMService([RuntimeError("network down")])),
                    question="hi",
                )
            assert exc_gen.value.status_code == 503

            # 5) Empty answer -> 502
            with pytest.raises(copilot_service.CopilotUnavailableError) as exc_empty:
                await copilot_service.ask_copilot(
                    db,
                    task=task,
                    workspace_root=ws,
                    llm_service=cast(LLMService, _FakeLLMService([{"content": "   "}])),
                    question="hi",
                )
            assert exc_empty.value.status_code == 502

            # 6) Exhaust MAX_COPILOT_TURNS tool loop -> finalization call succeeds
            loop_call: dict[str, Any] = {
                "content": "",
                "tool_calls": [
                    {
                        "id": "loop",
                        "function": {"name": "read_code", "arguments": {"file_path": "app.py"}},
                    }
                ],
            }
            cap_ok_llm = _FakeLLMService(
                [loop_call for _ in range(copilot_service.MAX_COPILOT_TURNS)]
                + [{"content": "Finalized after turn cap.", "tool_calls": []}]
            )
            res_cap = await copilot_service.ask_copilot(
                db,
                task=task,
                workspace_root=ws,
                llm_service=cast(LLMService, cap_ok_llm),
                question="loop test",
            )
            assert res_cap["answer"] == "Finalized after turn cap."

            # 7) Exhaust MAX_COPILOT_TURNS -> finalization call raises -> 503
            cap_err_llm = _FakeLLMService(
                [loop_call for _ in range(copilot_service.MAX_COPILOT_TURNS)]
                + [RuntimeError("finalization failed")]
            )
            with pytest.raises(copilot_service.CopilotUnavailableError) as exc_cap:
                await copilot_service.ask_copilot(
                    db,
                    task=task,
                    workspace_root=ws,
                    llm_service=cast(LLMService, cap_err_llm),
                    question="loop fail test",
                )
            assert exc_cap.value.status_code == 503
