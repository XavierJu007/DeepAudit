"""Regression tests for ShadowLens v33.0 Wave 2 (w2-fix-2): patch verification, archive, scanner, storage, retention, FP memory, and suppression store."""

from __future__ import annotations

import io
import os
import shutil
import struct
import subprocess
import sys
import threading
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import docker
import docker.errors
import httpx
import pytest
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.base import Base
from app.models import (
    AgentFinding,
    AgentTask,
    AuditTask,
    FindingReview,
    Project,
    RepoIndexSnapshot,
    User,
)
from app.models.patch_verification import ProjectTestProfile
from app.services import archive, code_stats, scanner, zip_storage
from app.services.audit_engine.patch_verify import runner as pv_runner
from app.services.audit_engine.sandbox.analysis_cache import AnalysisCacheManager
from app.services.audit_engine.semantic_cache import SemanticCache
from app.services.fp_memory_service import annotate_findings_with_fp_memory, build_fp_memory_fields
from app.services.patch_verification_service import (
    OUTCOME_POC_NOT_REPRODUCED,
    OUTCOME_SANDBOX_UNAVAILABLE,
    OUTCOME_TESTS_PASSED,
    _execute_in_temp_workspace,
    _run_isolated_container,
    _start_local_verification_container,
    run_dual_proof_verification,
    run_patch_verification,
    validate_command_argv,
    validate_docker_image,
)
from app.services.retention_service import execute_retention
from app.services.suppression_store import (
    _PROJECT_LOCKS,
    delete_suppression,
    list_suppressions,
    upsert_suppression,
)
from app.utils import git_transport

_SIMPLE_DIFF = (
    "--- a/app.py\n"
    "+++ b/app.py\n"
    "@@ -1,2 +1,2 @@\n"
    " def check(x):\n"
    "-    return True\n"
    "+    return x == 'ok'\n"
)


async def _make_db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")

    @event.listens_for(engine.sync_engine, "connect")
    def _fk_on(conn, _):
        conn.execute("PRAGMA foreign_keys=ON")

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    return engine, async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


# ---------------------------------------------------------------------------
# 1. P0: patch_verification_service (network=none, image allowlist, no pull,
#        entrypoint=[], validate_command_argv tightening)
# ---------------------------------------------------------------------------


class TestPatchVerificationHardening:
    @pytest.mark.asyncio
    async def test_network_always_disabled_and_entrypoint_cleared(self, tmp_path: Path):
        ws = tmp_path / "ws"
        ws.mkdir()
        (ws / "app.py").write_text("def check(x):\n    return True\n", encoding="utf-8")

        fake_container = MagicMock()
        fake_container.wait.return_value = {"StatusCode": 0}
        fake_container.logs.return_value = b"ok"
        fake_client = MagicMock()
        fake_client.containers.run.return_value = fake_container

        # Direct internal helper ignores network_disabled=False.
        outcome, exit_code, *_ = _execute_in_temp_workspace(
            project_id="p-net",
            source_root=ws,
            patch_text=_SIMPLE_DIFF,
            docker_image="python:3.12-slim-bookworm",
            command_argv=["pytest", "-q"],
            working_subdir=".",
            timeout_seconds=10,
            network_disabled=False,
            has_profile_or_preset=True,
            docker_client_factory=lambda: fake_client,
        )
        assert outcome == OUTCOME_TESTS_PASSED and exit_code == 0
        run_kwargs = fake_client.containers.run.call_args.kwargs
        assert run_kwargs["network_mode"] == "none"
        assert run_kwargs["entrypoint"] == [""]
        fake_client.images.get.assert_called_once_with("python:3.12-slim-bookworm")

        # Full service path ignores persisted profile.network_disabled=False.
        engine, sessions = await _make_db()
        try:
            async with sessions() as db:
                owner = User(id="u1", email="u1@example.test", hashed_password="x", role="member")
                proj = Project(id="p1", name="P1", owner_id="u1", source_type="zip")
                prof = ProjectTestProfile(
                    id="prof-net-false",
                    project_id="p1",
                    name="net-false",
                    docker_image="python:3.12-slim-bookworm",
                    command_argv=["pytest", "-q"],
                    working_subdir=".",
                    timeout_seconds=30,
                    network_disabled=False,
                    enabled=True,
                )
                db.add_all([owner, proj])
                await db.flush()
                db.add(prof)
                await db.commit()

                fake_client.reset_mock()
                fake_client.containers.run.return_value = fake_container
                run = await run_patch_verification(
                    db,
                    project_id="p1",
                    workspace_dir=ws,
                    patch_text=_SIMPLE_DIFF,
                    actor=owner,
                    profile=prof,
                    docker_client_factory=lambda: fake_client,
                )
                assert run.outcome == OUTCOME_TESTS_PASSED
                kwargs = fake_client.containers.run.call_args.kwargs
                assert kwargs["network_mode"] == "none"
                assert kwargs["entrypoint"] == [""]
        finally:
            await engine.dispose()

    def test_docker_image_allowlist_and_env_opt_in(self, monkeypatch: pytest.MonkeyPatch):
        for ok_img in (
            "python:3.12-slim-bookworm",
            "python:3.12-slim",
            "node:20-slim",
            "golang:1.22-alpine",
            "maven:3.9-eclipse-temurin-21",
            "deepaudit/sandbox:latest",
            "deepaudit/sandbox-base:latest",
            "deepaudit/sandbox-jvm-go:latest",
            "ghcr.io/lintsinghua/deepaudit-sandbox:latest",
            "shadowlens/sandbox-builder:latest",
        ):
            assert validate_docker_image(ok_img) == ok_img

        for bad_img in (
            "attacker/evil:latest",
            "attacker.example:5000/payload:latest",
            "127.0.0.1:5000/evil:latest",
            "alpine:latest",
            "busybox:latest",
            "ubuntu:24.04",
            "python:latest",
            "python:3.12-slim-bookworm@sha256:deadbeef",
        ):
            with pytest.raises(ValueError, match="allowlist"):
                validate_docker_image(bad_img)

        monkeypatch.setenv(
            "SHADOWLENS_PATCH_VERIFY_ALLOWED_IMAGES",
            "registry.corp.internal/py-test:3.12, registry.corp.internal/go:1.22",
        )
        assert (
            validate_docker_image("registry.corp.internal/py-test:3.12")
            == "registry.corp.internal/py-test:3.12"
        )
        with pytest.raises(ValueError, match="allowlist"):
            validate_docker_image("attacker/evil:latest")

    def test_no_auto_pull_when_image_missing_locally_and_blocks_unallowlisted_direct_call(
        self, tmp_path: Path
    ):
        ws = tmp_path / "ws"
        ws.mkdir()
        (ws / "app.py").write_text("def check(x):\n    return True\n", encoding="utf-8")

        fake_client = MagicMock()
        fake_client.images.get.side_effect = docker.errors.ImageNotFound("not local")

        outcome, *_ = _execute_in_temp_workspace(
            project_id="p-nopull",
            source_root=ws,
            patch_text=_SIMPLE_DIFF,
            docker_image="python:3.12-slim-bookworm",
            command_argv=["pytest", "-q"],
            working_subdir=".",
            timeout_seconds=10,
            network_disabled=True,
            has_profile_or_preset=True,
            docker_client_factory=lambda: fake_client,
        )
        assert outcome == OUTCOME_SANDBOX_UNAVAILABLE
        fake_client.images.get.assert_called_once_with("python:3.12-slim-bookworm")
        fake_client.containers.run.assert_not_called()
        fake_client.images.pull.assert_not_called()

        fake_client.reset_mock()
        fake_client.images.get.side_effect = docker.errors.ImageNotFound("not local")
        status, *_ = _run_isolated_container(
            image="python:3.12-slim-bookworm",
            command_argv=["python3", "/shadowlens_poc/poc.py"],
            workspace_copy=ws,
            working_subdir=".",
            timeout_seconds=10,
            docker_client_factory=lambda: fake_client,
            purpose="dual-proof-before",
        )
        assert status == "unavailable"
        fake_client.containers.run.assert_not_called()
        fake_client.images.pull.assert_not_called()

        # Direct call with unallowlisted image fails closed before touching Docker.
        fake_client.reset_mock()
        with pytest.raises(ValueError, match="allowlist"):
            _run_isolated_container(
                image="attacker/evil:latest",
                command_argv=["pytest", "-q"],
                workspace_copy=ws,
                working_subdir=".",
                timeout_seconds=10,
                docker_client_factory=lambda: fake_client,
                purpose="evil",
            )
        fake_client.images.get.assert_not_called()

        # Real docker.DockerClient subclass uses containers.create + start (never containers.run).
        class _FakeRealDockerClient(docker.DockerClient):
            def __init__(self) -> None:
                self._images = MagicMock()
                self._containers = MagicMock()

            @property
            def images(self):
                return self._images

            @property
            def containers(self):
                return self._containers

        real_like = _FakeRealDockerClient()
        created_container = MagicMock()
        real_like.containers.create.return_value = created_container
        res = _start_local_verification_container(
            real_like,
            {"image": "python:3.12-slim-bookworm", "command": ["pytest", "-q"], "entrypoint": []},
        )
        assert res is created_container
        real_like.images.get.assert_called_once_with("python:3.12-slim-bookworm")
        real_like.containers.create.assert_called_once()
        created_container.start.assert_called_once_with()
        real_like.containers.run.assert_not_called()

    @pytest.mark.parametrize(
        "argv",
        [
            ["python3", "-c__import__('os').system('id')"],
            ["python3", "-Ic", "import os"],
            ["python3", "-ucprint(1)"],
            ["python3.12", "-Bcimport os"],
            ["python", "-c=print(1)"],
            ["python3.exe", "-cprint(1)"],
            ["node", "-eprocess.exit(1)"],
            ["node", "-e=1+1"],
            ["node", "-pe", "1+1"],
            ["node", "-p1+1"],
            ["node", "--print=1+1"],
            ["nodejs", "-econsole.log(1)"],
            ["deno", "eval", "console.log(1)"],
            ["busybox", "sh"],
            ["/bin/busybox", "sh"],
            ["xargs", "id"],
            ["find", ".", "-exec", "id", ";"],
            ["awk", "BEGIN{print 1}"],
            ["perl", "script.pl"],
            ["ruby", "script.rb"],
        ],
    )
    def test_validate_command_argv_blocks_bypasses(self, argv: list[str]):
        with pytest.raises(ValueError):
            validate_command_argv(argv)

    @pytest.mark.parametrize(
        "argv",
        [
            ["go", "test", "-count=1", "-cover", "./..."],
            ["pytest", "-q", "--cov=app", "--color=no"],
            ["python3", "-m", "unittest", "discover", "-s", "."],
            ["npx", "vitest", "run"],
            ["mvn", "-q", "test"],
            ["node", "--test", "tests/unit.test.js"],
        ],
    )
    def test_validate_command_argv_preserves_legit_runners(self, argv: list[str]):
        assert validate_command_argv(argv) == argv


# ---------------------------------------------------------------------------
# 2. P1: Dual-proof false-positive OUTCOME_VERIFIED_FIX on exit-0 + BLOCKED
# ---------------------------------------------------------------------------


def test_dual_proof_rejects_exit0_blocked_marker_in_phase1(tmp_path: Path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "app.py").write_text("def check(x):\n    return x == 'ok'\n", encoding="utf-8")

    noop_diff = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,3 @@\n"
        " def check(x):\n"
        "+    # harmless comment\n"
        "     return x == 'ok'\n"
    )
    marker_poc = (
        "import sys\n"
        "print('SHADOWLENS_BLOCKED')\n"
        "sys.exit(0)\n"
    )

    calls: list[dict[str, Any]] = []

    class _FakeContainer:
        def wait(self, timeout=None):
            return {"StatusCode": 0}

        def logs(self, stdout=True, stderr=False, tail=2000):
            return b"SHADOWLENS_BLOCKED\n" if stdout else b""

        def remove(self, force=False, **_kwargs):
            pass

    class _FakeClient:
        class containers:
            @staticmethod
            def run(**kwargs):
                calls.append(kwargs)
                return _FakeContainer()

        def close(self):
            pass

    res = run_dual_proof_verification(
        ws,
        noop_diff,
        marker_poc,
        "python",
        docker_client_factory=_FakeClient,
    )
    assert res.outcome == OUTCOME_POC_NOT_REPRODUCED
    assert res.poc_before_outcome == OUTCOME_POC_NOT_REPRODUCED
    assert res.poc_after_outcome is None
    assert len(calls) == 1


# ---------------------------------------------------------------------------
# 3. P1: patch_verify/runner.py loopback exec & exit-125 Blue misclassification
# ---------------------------------------------------------------------------


class TestPatchVerifyRunnerLoopbackFixes:
    def test_loopback_bootstrap_preserves_env_prefix_and_cd_and_runs_in_posix_sh(
        self, tmp_path: Path
    ):
        # Plain uvicorn invocation preserves `exec` (back-compat).
        uvicorn_spec = SimpleNamespace(
            port=18080,
            start_command="uvicorn backend.app:app --host 127.0.0.1 --port 18080",
            health_paths=("/health",),
        )
        uvicorn_script = pv_runner._build_loopback_bootstrap_script(
            uvicorn_spec, poc_exec_argv=["python3", "/shadowlens_poc/poc.py"]
        )
        assert "exec uvicorn backend.app:app --host 127.0.0.1 --port 18080" in uvicorn_script

        # Inline env assignment (Node/Go) and `cd ... &&` (subdir Flask) must NOT prepend `exec`.
        for raw_cmd in (
            "PORT=18100 HOST=127.0.0.1 node server.js",
            "PORT=18200 HOST=127.0.0.1 go run .",
            "cd 'backend' && flask --app app:app run --host 127.0.0.1 --port 18090",
        ):
            spec = SimpleNamespace(port=18100, start_command=raw_cmd, health_paths=("/health",))
            script = pv_runner._build_loopback_bootstrap_script(
                spec, poc_exec_argv=["sh", "/shadowlens_poc/poc.sh"]
            )
            assert f"exec {raw_cmd}" not in script
            assert pv_runner.shlex.quote(raw_cmd) in script

        # Execute real POSIX /bin/sh with inline env and `cd &&` start commands!
        sub = tmp_path / "subdir"
        sub.mkdir()
        (sub / "srv.py").write_text(
            "import os, sys, http.server\n"
            "assert os.environ.get('MY_FLAG') == 'yes'\n"
            "port = int(os.environ['PORT'])\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def do_GET(self):\n"
            "        self.send_response(200); self.end_headers(); self.wfile.write(b'ok')\n"
            "    def log_message(self, *a): pass\n"
            "http.server.HTTPServer(('127.0.0.1', port), H).serve_forever()\n",
            encoding="utf-8",
        )
        # Pick an ephemeral free port.
        import socket

        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]

        py = sys.executable
        for cmd in (
            f"MY_FLAG=yes PORT={port} HOST=127.0.0.1 {py} {sub / 'srv.py'}",
            f"cd '{sub}' && MY_FLAG=yes PORT={port} {py} srv.py",
        ):
            spec = SimpleNamespace(port=port, start_command=cmd, health_paths=("/health",))
            script = pv_runner._build_loopback_bootstrap_script(
                spec,
                poc_exec_argv=[
                    py,
                    "-c",
                    f"import urllib.request; assert urllib.request.urlopen('http://127.0.0.1:{port}/health').read() == b'ok'; print('POC_OK')",
                ],
            )
            # Keep current PATH so curl/python3 are found on macOS.
            script = script.replace(
                f"export PATH={pv_runner.shlex.quote(pv_runner._RED_BLUE_PATH)}",
                f"export PATH={pv_runner.shlex.quote(os.environ.get('PATH', '/usr/bin:/bin'))}",
            )
            proc = subprocess.run(
                [shutil.which("sh") or "/bin/sh", "-c", script],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            assert proc.returncode == 0, (proc.stdout, proc.stderr)
            assert "POC_OK" in proc.stdout

    @pytest.mark.parametrize(
        "stderr_msg",
        [
            "Loopback app exited early\nImportError: cannot import name 'missing_sym'\n",
            "Loopback app failed readiness check\nRuntimeError: broken middleware\n",
        ],
    )
    def test_blue_exit_125_loopback_bootstrap_failure_is_patch_failed_not_verified(
        self, tmp_path: Path, stderr_msg: str
    ):
        (tmp_path / "app.py").write_text("def check(x):\n    return True\n", encoding="utf-8")
        poc = "print('VULN_CONFIRMED')\n"

        responses = iter(
            [
                (0, "VULN_CONFIRMED\n", ""),  # Red phase reproduces
                (125, "", stderr_msg),  # Blue phase loopback server crashed!
            ]
        )

        outcome = pv_runner.verify_finding_patch_script_red_blue(
            {"finding_id": "F-LOOP-125", "fix_diff": _SIMPLE_DIFF, "poc_script": poc},
            tmp_path,
            timeout_seconds=15,
            runner=lambda *_a, **_kw: next(responses),
            max_repair_rounds=0,
        )
        assert outcome.patch_status == pv_runner.PATCH_FAILED
        assert outcome.before_exploit_succeeded is True
        assert outcome.after_exploit_blocked is None
        assert outcome.tests_passed is False
        assert "failed to start" in outcome.summary_excerpt.lower()

    def test_blue_exit_125_triggers_repair_round_with_startup_log(self, tmp_path: Path):
        (tmp_path / "app.py").write_text("def check(x):\n    return True\n", encoding="utf-8")
        poc = "print('VULN_CONFIRMED')\n"
        captured_repair: list[dict[str, Any]] = []

        responses = iter(
            [
                (0, "VULN_CONFIRMED\n", ""),
                (125, "", "Loopback app exited early\nNameError: name 'bad' is not defined\n"),
                (1, "VULN_MITIGATED\n", ""),
            ]
        )

        repaired_diff = (
            "--- a/app.py\n"
            "+++ b/app.py\n"
            "@@ -1,2 +1,2 @@\n"
            " def check(x):\n"
            "-    return True\n"
            "+    return x == 'safe'\n"
        )

        def _repair(**kwargs: Any) -> str:
            captured_repair.append(kwargs)
            return repaired_diff

        outcome = pv_runner.verify_finding_patch_script_red_blue(
            {"finding_id": "F-LOOP-REPAIR", "fix_diff": _SIMPLE_DIFF, "poc_script": poc},
            tmp_path,
            timeout_seconds=15,
            runner=lambda *_a, **_kw: next(responses),
            repair_fn=_repair,
        )
        assert len(captured_repair) == 1
        assert "NameError: name 'bad' is not defined" in captured_repair[0]["failure_output"]
        assert outcome.patch_status == pv_runner.PATCH_VERIFIED
        assert outcome.repaired is True


# ---------------------------------------------------------------------------
# 4. P1: archive.py extract_zip compression-ratio bomb with spoofed file_size
# ---------------------------------------------------------------------------


def test_extract_zip_blocks_spoofed_file_size_compression_ratio_bomb(tmp_path: Path):
    # 2 MiB of zeros compresses to ~2 KB (~1000:1 ratio, far above default 200:1).
    payload = b"\x00" * (2 * 1024 * 1024)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bomb.txt", payload)
    raw = bytearray(buf.getvalue())

    # 1) Spoofed ZipInfo (file_size=100, real compress_size ~2 KB) whose decompressed stream
    #    actually emits 2 MiB: header-only validate_zip passes, extract_zip MUST enforce ratio
    #    on actual decompressed bytes and raise ArchiveError with zero partial extraction.
    with zipfile.ZipFile(io.BytesIO(raw), "r") as real_zf:
        real_info = real_zf.infolist()[0]
        assert real_info.compress_size < 10_000

        spoofed_info = zipfile.ZipInfo(real_info.filename)
        spoofed_info.compress_size = real_info.compress_size
        spoofed_info.file_size = 100
        spoofed_info.flag_bits = 0
        spoofed_info.external_attr = real_info.external_attr

        class _SpoofedStreamZip:
            def infolist(self):
                return [spoofed_info]

            def open(self, _entry):
                return io.BytesIO(payload)

        spoofed_zf = _SpoofedStreamZip()
        assert len(archive.validate_zip(spoofed_zf)) == 1
        dest = tmp_path / "extracted"
        with pytest.raises(archive.ArchiveError, match="compression ratio"):
            archive.extract_zip(spoofed_zf, str(dest))
        assert list(dest.iterdir()) == []

    # 2) Binary-patched real ZIP with spoofed central-directory file_size=100 also never extracts.
    cd_idx = raw.index(b"PK\x01\x02")
    struct.pack_into("<I", raw, cd_idx + 24, 100)
    dest_bin = tmp_path / "extracted_bin"
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        assert len(archive.validate_zip(zf)) == 1
        with pytest.raises((archive.ArchiveError, zipfile.BadZipFile)):
            archive.extract_zip(zf, str(dest_bin))
    assert list(dest_bin.iterdir()) == []

    # 3) Normal archive still extracts cleanly.
    ok_buf = io.BytesIO()
    with zipfile.ZipFile(ok_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("src/main.py", "print('hello world')\n")
    ok_dest = tmp_path / "ok_extracted"
    with zipfile.ZipFile(ok_buf, "r") as zf:
        archive.extract_zip(zf, str(ok_dest))
    assert (ok_dest / "src" / "main.py").read_text(encoding="utf-8") == "print('hello world')\n"


# ---------------------------------------------------------------------------
# 5. P1: scanner.py diff_base before max_analyze_files + bounded streaming/SSH
# ---------------------------------------------------------------------------


class TestScannerFixes:
    @pytest.mark.asyncio
    async def test_scan_repo_task_applies_diff_base_before_max_analyze_files(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, public_git_dns
    ):
        repo = tmp_path / "git_repo"
        repo.mkdir()
        subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "t@example.test"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True)
        for i in range(6):
            (repo / f"f{i}.py").write_text(f"val = {i}\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-m", "base"], cwd=repo, check=True, capture_output=True)
        base_sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=repo, text=True
        ).strip()

        # Modify f5.py (index 5, well past maxAnalyzeFiles=2!).
        (repo / "f5.py").write_text("val = 'changed_vuln'\n", encoding="utf-8")
        subprocess.run(["git", "add", "f5.py"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-m", "pr"], cwd=repo, check=True, capture_output=True)

        engine, sessions = await _make_db()
        try:
            async with sessions() as db:
                owner = User(id="u-diff", email="u@example.test", hashed_password="x", role="member")
                proj = Project(
                    id="p-diff",
                    name="DiffProj",
                    owner_id="u-diff",
                    source_type="repository",
                    repository_type="github",
                    repository_url="https://github.com/org/repo",
                    default_branch="main",
                )
                task = AuditTask(
                    id="t-diff-1",
                    project_id="p-diff",
                    created_by="u-diff",
                    task_type="repository",
                    branch_name="main",
                    diff_base=base_sha,
                    status="pending",
                )
                db.add_all([owner, proj])
                await db.flush()
                db.add(task)
                await db.commit()

            all_files = [
                {"path": f"f{i}.py", "url": f"https://raw.githubusercontent.com/org/repo/main/f{i}.py"}
                for i in range(6)
            ]
            monkeypatch.setattr(scanner, "get_github_files", AsyncMock(return_value=all_files))

            analyzed_codes: list[str] = []
            llm = AsyncMock()

            async def _fake_analyze(code: str, _lang: str, **_kw: Any):
                analyzed_codes.append(code)
                return {"issues": [], "quality_score": 95}

            llm.analyze_code.side_effect = _fake_analyze
            monkeypatch.setattr(scanner, "LLMService", lambda **_kw: llm)

            await scanner.scan_repo_task(
                "t-diff-1",
                sessions,
                {"otherConfig": {"maxAnalyzeFiles": 2, "llmGapMs": 0}},
                repo_root=repo,
            )

            async with sessions() as db:
                done = await db.get(AuditTask, "t-diff-1")
                assert done is not None
                assert done.status == "completed"
                assert done.total_files == 1
                assert done.scanned_files == 1
            assert analyzed_codes == ["val = 'changed_vuln'\n"]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_fetch_file_content_streams_aborts_oversized_and_redacts_logs(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ):
        monkeypatch.setattr(scanner.settings, "MAX_FILE_SIZE_BYTES", 1024)
        chunks_yielded = 0

        class _InfiniteChunkStream(httpx.AsyncByteStream):
            async def __aiter__(self):
                nonlocal chunks_yielded
                for _ in range(100):
                    chunks_yielded += 1
                    yield b"A" * 512

        def _respond(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/huge-stream":
                return httpx.Response(200, stream=_InfiniteChunkStream(), request=request)
            if request.url.path == "/huge-cl":
                return httpx.Response(
                    200,
                    headers={"Content-Length": "9999999"},
                    content=b"ignored",
                    request=request,
                )
            if request.url.path == "/err":
                raise httpx.ConnectError("boom token=sk-SuperSecretToken1234567890")
            return httpx.Response(200, content=b"print(1)\n", request=request)

        monkeypatch.setattr(
            git_transport, "GitHTTPTransport", lambda **kw: httpx.MockTransport(_respond)
        )

        # Streaming aborts as soon as bytes exceed 1024 (at 3rd chunk = 1536 bytes), never reading all 100 chunks.
        with pytest.raises(scanner.FileTooLargeError):
            await scanner.fetch_file_content("https://git.example/huge-stream")
        assert chunks_yielded <= 3

        # Uncompressed Content-Length > limit aborts immediately.
        with pytest.raises(scanner.FileTooLargeError):
            await scanner.fetch_file_content("https://git.example/huge-cl")

        # Normal file succeeds cleanly.
        assert await scanner.fetch_file_content("https://git.example/ok.py") == "print(1)\n"

        # Error logging redacts secrets in URL and exception message.
        assert (
            await scanner.fetch_file_content(
                "https://git.example/err?access_token=ghp_SecretUrlToken999999999"
            )
            is None
        )
        out = capsys.readouterr().out
        assert "sk-SuperSecretToken1234567890" not in out
        assert "ghp_SecretUrlToken999999999" not in out

    @pytest.mark.asyncio
    async def test_scan_repo_task_skips_oversized_http_file_and_bounds_ssh_checkout(
        self, monkeypatch: pytest.MonkeyPatch, public_git_dns
    ):
        monkeypatch.setattr(scanner.settings, "MAX_FILE_SIZE_BYTES", 64)
        engine, sessions = await _make_db()
        try:
            async with sessions() as db:
                owner = User(id="u-mem", email="m@example.test", hashed_password="x", role="member")
                proj_http = Project(
                    id="p-gl",
                    name="GL",
                    owner_id="u-mem",
                    source_type="repository",
                    repository_type="gitlab",
                    repository_url="https://gitlab.com/org/repo",
                    default_branch="main",
                )
                proj_ssh = Project(
                    id="p-ssh",
                    name="SSH",
                    owner_id="u-mem",
                    source_type="repository",
                    repository_type="github",
                    repository_url="git@github.com:org/repo.git",
                    default_branch="main",
                )
                t_http = AuditTask(
                    id="t-gl",
                    project_id="p-gl",
                    created_by="u-mem",
                    task_type="repository",
                    branch_name="main",
                    status="pending",
                )
                t_ssh = AuditTask(
                    id="t-ssh",
                    project_id="p-ssh",
                    created_by="u-mem",
                    task_type="repository",
                    branch_name="main",
                    status="pending",
                )
                db.add_all([owner, proj_http, proj_ssh, t_http, t_ssh])
                await db.commit()

            # 1) HTTP GitLab scan skips oversized file cleanly instead of failing task.
            monkeypatch.setattr(
                scanner,
                "get_gitlab_files",
                AsyncMock(
                    return_value=[
                        {"path": "huge.py", "url": "https://gitlab.com/raw/huge.py"},
                        {"path": "ok.py", "url": "https://gitlab.com/raw/ok.py"},
                    ]
                ),
            )

            def _http_resp(request: httpx.Request) -> httpx.Response:
                if request.url.path.endswith("huge.py"):
                    return httpx.Response(200, content=b"x" * 1024, request=request)
                return httpx.Response(200, content=b"print(1)\n", request=request)

            monkeypatch.setattr(
                git_transport, "GitHTTPTransport", lambda **kw: httpx.MockTransport(_http_resp)
            )
            llm = AsyncMock()
            llm.analyze_code.return_value = {"issues": [], "quality_score": 100}
            monkeypatch.setattr(scanner, "LLMService", lambda **_kw: llm)

            await scanner.scan_repo_task("t-gl", sessions, {"otherConfig": {"llmGapMs": 0}})
            async with sessions() as db:
                row = await db.get(AuditTask, "t-gl")
                assert row is not None
                assert row.status == "completed"
                assert row.scanned_files == 1

            # 2) Non-Gitblit SSH scan always passes max_file_size=settings.MAX_FILE_SIZE_BYTES.
            ssh_spy = MagicMock(return_value=[{"path": "small.py", "content": "x = 1\n"}])
            monkeypatch.setattr(scanner.GitSSHOperations, "get_repo_files_via_ssh", ssh_spy)
            monkeypatch.setattr(
                "app.core.encryption.decrypt_sensitive_data", lambda v: v
            )
            await scanner.scan_repo_task(
                "t-ssh",
                sessions,
                {"otherConfig": {"sshPrivateKey": "FAKE-KEY", "llmGapMs": 0}},
            )
            ssh_spy.assert_called_once()
            assert ssh_spy.call_args.kwargs["max_file_size"] == 64
        finally:
            await engine.dispose()


# ---------------------------------------------------------------------------
# 6. P1: zip_storage.py async offloading of copy
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_save_project_zip_offloads_copy_off_event_loop_and_invalidates_code_stats(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(zip_storage.settings, "ZIP_STORAGE_PATH", str(tmp_path / "zips"))
    src = tmp_path / "payload.zip"
    src.write_bytes(b"PK\x05\x06" + b"\x00" * 18)

    # Seed stale code_stats cache entry for project.
    code_stats._cache_put(
        ("proj-offload", 1, 1),
        {"available": True, "total_lines": 999, "by_language": []},
    )
    assert code_stats.get_cached_project_code_stats("proj-offload") is not None

    loop_thread_id = threading.get_ident()
    copy_thread_ids: list[int] = []
    real_copyfileobj = shutil.copyfileobj

    def _spy_copyfileobj(fsrc, fdst, *args, **kwargs):
        copy_thread_ids.append(threading.get_ident())
        return real_copyfileobj(fsrc, fdst, *args, **kwargs)

    monkeypatch.setattr(zip_storage.shutil, "copyfileobj", _spy_copyfileobj)

    meta = await zip_storage.save_project_zip(
        "proj-offload", str(src), "payload.zip", owner_id="u1"
    )
    assert meta["file_size"] == src.stat().st_size
    assert len(copy_thread_ids) == 1
    assert copy_thread_ids[0] != loop_thread_id
    assert code_stats.get_cached_project_code_stats("proj-offload") is None


# ---------------------------------------------------------------------------
# 7. P1: retention_service.py orphan cleanup + offloaded blocking I/O
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_execute_retention_cleans_orphans_and_offloads_blocking_purges(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(zip_storage.settings, "ZIP_STORAGE_PATH", str(tmp_path / "zips"))
    monkeypatch.setenv("SHADOWLENS_SUPPRESSION_DIR", str(tmp_path / "suppressions"))
    monkeypatch.setenv("SHADOWLENS_INDEX_CACHE_DIR", str(tmp_path / "index_cache"))
    monkeypatch.setenv("SHADOWLENS_ANALYSIS_CACHE_DIR", str(tmp_path / "analysis_cache"))
    monkeypatch.setenv("SHADOWLENS_SEMANTIC_CACHE_DIR", str(tmp_path / "semantic_cache"))

    index_cache_dir = tmp_path / "index_cache"
    index_cache_dir.mkdir()
    expired_idx_db = index_cache_dir / "expired_proj.sqlite"
    expired_idx_db.write_bytes(b"sqlite-expired")
    shared_idx_db = index_cache_dir / "shared_proj.sqlite"
    shared_idx_db.write_bytes(b"sqlite-shared")

    # Seed suppression, code_stats, analysis cache, and semantic cache for expired + active projects.
    upsert_suppression("proj-exp", fingerprint="fp-exp", status="false_positive", reason="old")
    upsert_suppression("proj-keep", fingerprint="fp-keep", status="false_positive", reason="keep")
    code_stats._cache_put(("proj-exp", 1, 1), {"available": True, "total_lines": 10, "by_language": []})
    code_stats._cache_put(("proj-keep", 1, 1), {"available": True, "total_lines": 20, "by_language": []})

    ac_mgr = AnalysisCacheManager()
    ac_mgr.store_bytes(
        engine="semgrep",
        engine_version="1.0",
        source_tree_hash="a" * 64,
        payload=b"{}",
        filename="out.json",
        query_pack_hash="b" * 64,
        project_id="proj-exp",
    )
    ac_mgr.store_bytes(
        engine="semgrep",
        engine_version="1.0",
        source_tree_hash="c" * 64,
        payload=b"{}",
        filename="out.json",
        query_pack_hash="d" * 64,
        project_id="proj-keep",
    )

    sem_cache = SemanticCache()
    sem_cache.put_summary(
        "a.py::f",
        "h1",
        {"ok": True},
        project_key="proj-exp",
    )
    sem_cache.put_summary(
        "b.py::g",
        "h2",
        {"ok": True},
        project_key="proj-keep",
    )

    engine, sessions = await _make_db()
    now = datetime.now(UTC)
    old_ts = now - timedelta(days=120)
    recent_ts = now - timedelta(days=2)

    try:
        async with sessions() as db:
            owner = User(
                id="u-ret",
                email="ret@example.test",
                hashed_password="x",
                role="admin",
                is_superuser=True,
            )
            db.add(owner)
            await db.flush()
            db.add_all(
                [
                    Project(
                        id="proj-keep",
                        name="Keep",
                        owner_id="u-ret",
                        is_active=True,
                        created_at=old_ts,
                        updated_at=old_ts,
                    ),
                    Project(
                        id="proj-exp",
                        name="Expired",
                        owner_id="u-ret",
                        is_active=False,
                        created_at=old_ts,
                        updated_at=old_ts,
                    ),
                ]
            )
            await db.flush()
            db.add_all(
                [
                    AuditTask(
                        id="at-exp",
                        project_id="proj-keep",
                        created_by="u-ret",
                        task_type="repository",
                        status="completed",
                        created_at=old_ts,
                        completed_at=old_ts,
                    ),
                    AuditTask(
                        id="at-keep",
                        project_id="proj-keep",
                        created_by="u-ret",
                        task_type="repository",
                        status="completed",
                        created_at=recent_ts,
                        completed_at=recent_ts,
                    ),
                    AgentTask(
                        id="ag-exp",
                        project_id="proj-keep",
                        created_by="u-ret",
                        status="completed",
                        created_at=old_ts,
                        updated_at=old_ts,
                        completed_at=old_ts,
                    ),
                    RepoIndexSnapshot(
                        id="snap-exp",
                        project_id="proj-exp",
                        repo_fingerprint="fp-exp",
                        tree_sha256="1" * 64,
                        index_db_path=str(expired_idx_db),
                    ),
                    RepoIndexSnapshot(
                        id="snap-shared-exp",
                        project_id="proj-exp",
                        repo_fingerprint="fp-shared",
                        tree_sha256="2" * 64,
                        index_db_path=str(shared_idx_db),
                    ),
                    RepoIndexSnapshot(
                        id="snap-shared-keep",
                        project_id="proj-keep",
                        repo_fingerprint="fp-shared",
                        tree_sha256="2" * 64,
                        index_db_path=str(shared_idx_db),
                    ),
                    FindingReview(
                        id="rev-at-exp",
                        finding_kind="audit_issue",
                        finding_id="iss-1",
                        task_id="at-exp",
                        project_id="proj-keep",
                        to_status="false_positive",
                    ),
                    FindingReview(
                        id="rev-ag-exp",
                        finding_kind="agent_finding",
                        finding_id="af-1",
                        task_id="ag-exp",
                        project_id="proj-keep",
                        to_status="false_positive",
                    ),
                    FindingReview(
                        id="rev-proj-exp",
                        finding_kind="agent_finding",
                        finding_id="af-orphan",
                        task_id="already-gone-task",
                        project_id="proj-exp",
                        to_status="false_positive",
                    ),
                    FindingReview(
                        id="rev-keep",
                        finding_kind="audit_issue",
                        finding_id="iss-keep",
                        task_id="at-keep",
                        project_id="proj-keep",
                        to_status="false_positive",
                    ),
                ]
            )
            await db.commit()

            loop_thread_id = threading.get_ident()
            purge_thread_ids: list[int] = []
            real_purge = SemanticCache.purge

            def _spy_purge(self, *args, **kwargs):
                purge_thread_ids.append(threading.get_ident())
                return real_purge(self, *args, **kwargs)

            monkeypatch.setattr(SemanticCache, "purge", _spy_purge)

            res = await execute_retention(
                db,
                task_days=90,
                recycle_bin_days=30,
                audit_log_days=180,
                actor=owner,
            )

        assert res["deleted"] == {
            "audit_tasks": 1,
            "agent_tasks": 1,
            "recycle_bin_projects": 1,
            "audit_logs": 0,
        }
        assert res["analysis_cache_deleted_entries"] >= 1
        assert res["semantic_cache_deleted_entries"] >= 1
        assert purge_thread_ids and all(tid != loop_thread_id for tid in purge_thread_ids)

        # Orphaned FindingReviews removed; active review preserved.
        async with sessions() as db:
            remaining_reviews = set((await db.scalars(select(FindingReview.id))).all())
            assert remaining_reviews == {"rev-keep"}

        # Per-project disk/cache artifacts cleaned for proj-exp, preserved for proj-keep.
        assert list_suppressions("proj-exp") == []
        assert len(list_suppressions("proj-keep")) == 1
        assert code_stats.get_cached_project_code_stats("proj-exp") is None
        assert code_stats.get_cached_project_code_stats("proj-keep") is not None
        assert not expired_idx_db.exists()
        assert shared_idx_db.exists()
        assert sem_cache.get_summary("a.py::f", "h1") is None
        assert sem_cache.get_summary("b.py::g", "h2") == {"ok": True}
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# 8. P1: fp_memory_service.py confirm/reopen overrides remember_fp=True
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_fp_memory_confirm_reopen_overrides_remember_fp_and_expired_latest_does_not_fallback():
    engine, sessions = await _make_db()
    now = datetime.now(UTC)
    try:
        async with sessions() as db:
            owner = User(id="u-fp", email="fp@example.test", hashed_password="x", role="member")
            proj = Project(id="p-fp", name="FP", owner_id="u-fp", source_type="zip")
            task = AgentTask(
                id="at-fp", project_id="p-fp", created_by="u-fp", status="completed"
            )
            f_confirm = AgentFinding(
                id="f-confirm",
                task_id="at-fp",
                vulnerability_type="sql_injection",
                severity="high",
                title="SQLi A",
                file_path="a.py",
                line_start=10,
                code_snippet="cur.execute(q)",
            )
            f_expired_latest = AgentFinding(
                id="f-exp-latest",
                task_id="at-fp",
                vulnerability_type="xss",
                severity="medium",
                title="XSS B",
                file_path="b.py",
                line_start=20,
                code_snippet="return html",
            )
            db.add_all([owner, proj, task, f_confirm, f_expired_latest])
            await db.commit()

            fp_fields_a = build_fp_memory_fields(
                finding_item=f_confirm,
                to_status="false_positive",
                remember_fp=True,
                memory_days=365,
                tree_hash="tree-1",
            )
            db.add(
                FindingReview(
                    id="rev-a-1",
                    finding_kind="agent_finding",
                    finding_id=f_confirm.id,
                    task_id=task.id,
                    project_id=proj.id,
                    to_status="false_positive",
                    created_at=now - timedelta(hours=2),
                    **fp_fields_a,
                )
            )
            await db.commit()

            # Initially annotated with historical FP memory.
            ann1 = await annotate_findings_with_fp_memory(db, proj.id, [f_confirm], "tree-1")
            assert f_confirm.id in ann1
            assert ann1[f_confirm.id]["historical_review"]["to_status"] == "false_positive"

            # Reviewer B confirms/reopens the finding -> overrides earlier remember_fp=True!
            confirm_fields = build_fp_memory_fields(
                finding_item=f_confirm,
                to_status="confirmed",
                remember_fp=False,
                tree_hash="tree-1",
            )
            db.add(
                FindingReview(
                    id="rev-a-2",
                    finding_kind="agent_finding",
                    finding_id=f_confirm.id,
                    task_id=task.id,
                    project_id=proj.id,
                    to_status="confirmed",
                    created_at=now - timedelta(hours=1),
                    **confirm_fields,
                )
            )

            # Finding B: older 365-day FP memory superseded by newer expired FP memory -> no fallback!
            fp_b_old = build_fp_memory_fields(
                finding_item=f_expired_latest,
                to_status="false_positive",
                remember_fp=True,
                memory_days=365,
                tree_hash="tree-1",
            )
            fp_b_new = build_fp_memory_fields(
                finding_item=f_expired_latest,
                to_status="false_positive",
                remember_fp=True,
                memory_days=1,
                tree_hash="tree-1",
            )
            fp_b_new["memory_expires_at"] = now - timedelta(minutes=5)
            db.add_all(
                [
                    FindingReview(
                        id="rev-b-old",
                        finding_kind="agent_finding",
                        finding_id=f_expired_latest.id,
                        task_id=task.id,
                        project_id=proj.id,
                        to_status="false_positive",
                        created_at=now - timedelta(days=5),
                        **fp_b_old,
                    ),
                    FindingReview(
                        id="rev-b-new-expired",
                        finding_kind="agent_finding",
                        finding_id=f_expired_latest.id,
                        task_id=task.id,
                        project_id=proj.id,
                        to_status="false_positive",
                        created_at=now - timedelta(hours=1),
                        **fp_b_new,
                    ),
                ]
            )
            await db.commit()

            ann2 = await annotate_findings_with_fp_memory(
                db, proj.id, [f_confirm, f_expired_latest], "tree-1"
            )
            assert ann2 == {}
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# 9. P1: suppression_store.py cross-process flock & case-aliasing isolation
# ---------------------------------------------------------------------------


class TestSuppressionStoreHardening:
    def test_case_insensitive_project_id_isolation_and_bounded_lock_table(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setenv("SHADOWLENS_SUPPRESSION_DIR", str(tmp_path / "suppressions"))

        r_upper = upsert_suppression(
            "ProjA",
            fingerprint="fp-shared",
            status="false_positive",
            reason="upper project rule",
        )
        r_lower = upsert_suppression(
            "proja",
            fingerprint="fp-shared",
            status="accepted_risk",
            reason="lower project rule",
        )

        upper_list = list_suppressions("ProjA")
        lower_list = list_suppressions("proja")
        assert len(upper_list) == 1 and upper_list[0]["id"] == r_upper["id"]
        assert upper_list[0]["reason"] == "upper project rule"
        assert len(lower_list) == 1 and lower_list[0]["id"] == r_lower["id"]
        assert lower_list[0]["reason"] == "lower project rule"

        # Cross-case delete must fail and leave the other project untouched.
        assert delete_suppression("proja", r_upper["id"]) is False
        assert len(list_suppressions("ProjA")) == 1
        assert delete_suppression("ProjA", r_lower["id"]) is False
        assert len(list_suppressions("proja")) == 1

        # Ref-counted lock table has zero leaked entries once operations return.
        assert _PROJECT_LOCKS == {}

    def test_multiprocess_concurrent_upserts_preserve_all_rules(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        supp_dir = tmp_path / "suppressions"
        monkeypatch.setenv("SHADOWLENS_SUPPRESSION_DIR", str(supp_dir))
        backend_dir = Path(__file__).resolve().parents[1]

        worker_code = (
            "import sys\n"
            "from app.services.suppression_store import upsert_suppression\n"
            "worker_id = int(sys.argv[1])\n"
            "for i in range(6):\n"
            "    upsert_suppression(\n"
            "        'proj-mp',\n"
            "        fingerprint=f'fp-{worker_id}-{i}',\n"
            "        status='false_positive',\n"
            "        reason=f'w{worker_id}-{i}',\n"
            "    )\n"
        )
        env = {
            **os.environ,
            "SHADOWLENS_SUPPRESSION_DIR": str(supp_dir),
            "PYTHONPATH": str(backend_dir),
        }
        procs = [
            subprocess.Popen([sys.executable, "-c", worker_code, str(wid)], env=env)
            for wid in range(4)
        ]
        for proc in procs:
            assert proc.wait(timeout=30) == 0

        rules = list_suppressions("proj-mp")
        assert len(rules) == 24
        assert {r["fingerprint"] for r in rules} == {
            f"fp-{w}-{i}" for w in range(4) for i in range(6)
        }
