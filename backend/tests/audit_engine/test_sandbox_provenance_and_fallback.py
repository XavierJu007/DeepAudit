"""Unit and LIVE Docker integration tests for sandbox provenance & host static SAST fallback."""

from __future__ import annotations

import ast
import io
import json
import subprocess
import sys
from contextlib import AsyncExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from docker.errors import DockerException, ImageNotFound

from app.services.audit_engine.agents import orchestrator as orchestrator_mod
from app.services.audit_engine.agents import prompts
from app.services.audit_engine.agents.assignments import _SandboxEvidence, assignment_tools
from app.services.audit_engine.agents.orchestrator import AuditOrchestrator
from app.services.audit_engine.blackboard import (
    AuditBlackboard,
    CandidateFinding,
    EvidenceStep,
    HardGateValidator,
)
from app.services.audit_engine.intelligence import CodeIndex, CodeIntelligenceService, LSPBridge
from app.services.audit_engine.pipeline import AuditPipelineConfig
from app.services.audit_engine.runtime import ContextManager
from app.services.audit_engine.sandbox import (
    ExecResult,
    PersistentSandbox,
    SandboxProfile,
    SandboxProtocol,
    SandboxSpec,
)
from app.services.audit_engine.sandbox.client import create_docker_client
from app.services.audit_engine.sandbox.manager import _resolve_image_digest
from app.services.audit_engine.sast import BaselineSastRunner
from app.services.audit_engine.sast import local_fallback as lf
from app.services.audit_engine.tools import AuditToolContext
from app.services.audit_engine.tools.sandbox import SandboxExecArgs, SandboxHttpArgs
from app.services.patch_verification_service import (
    OUTCOME_VERIFIED_FIX,
    POC_AFTER_BLOCKED,
    POC_BEFORE_VULNERABLE,
    run_dual_proof_verification,
)

SAMPLE_FIX_DIFF = (
    "--- a/app.py\n"
    "+++ b/app.py\n"
    "@@ -12,5 +12,4 @@\n"
    "     def query_by_department(self, department: str):\n"
    "         cur = self.conn.cursor()\n"
    "-        sql = f\"SELECT id, name, department FROM users WHERE department = '{department}'\"\n"
    "-        cur.execute(sql)\n"
    '+        cur.execute("SELECT id, name, department FROM users WHERE department = ?", (department,))\n'
    "         return cur.fetchall()\n"
)

VULNERABLE_APP_PY = """\
import sqlite3
import subprocess


class UserRepo:
    def __init__(self, dsn: str = ":memory:"):
        self.conn = sqlite3.connect(dsn)
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT, department TEXT)"
        )

    def query_by_department(self, department: str):
        cur = self.conn.cursor()
        sql = f"SELECT id, name, department FROM users WHERE department = '{department}'"
        cur.execute(sql)
        return cur.fetchall()


def run_admin_diagnostic(user_cmd: str) -> bytes:
    return subprocess.check_output(user_cmd, shell=True)
"""

LIVE_POC_PY = """\
import sys
sys.path.insert(0, "/workspace")

from app import UserRepo

repo = UserRepo()
repo.conn.execute("INSERT INTO users VALUES (1, 'alice', 'sales')")
repo.conn.execute("INSERT INTO users VALUES (2, 'bob', 'executive')")
rows = repo.query_by_department("' OR '1'='1")
if len(rows) >= 2:
    print("SHADOWLENS_VULN_CONFIRMED leaked_rows=", len(rows))
    sys.exit(0)
print("SHADOWLENS_BLOCKED rows=", len(rows))
sys.exit(1)
"""


def _make_finding(
    finding_id: str = "f-prov-1",
    *,
    line_start: int = 14,
    line_end: int = 15,
    vuln_type: str = "sql_injection",
) -> CandidateFinding:
    return CandidateFinding(
        finding_id=finding_id,
        author_agent_id="hunter-1",
        title=f"SQL injection in query_by_department ({finding_id})",
        vulnerability_type=vuln_type,
        cwe_id="CWE-89",
        severity="high",
        file_path="app.py",
        line_start=line_start,
        line_end=line_end,
        symbol_name="query_by_department",
        summary="Unsanitized department string interpolated into SQL query.",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="source",
                file_path="app.py",
                line_start=12,
                line_end=12,
                symbol="query_by_department",
                code_snippet="def query_by_department(self, department: str):",
                explanation="Untrusted department argument enters repository query.",
            ),
            EvidenceStep(
                step=2,
                role="sink",
                file_path="app.py",
                line_start=line_start,
                line_end=line_end,
                symbol="query_by_department",
                code_snippet="cur.execute(sql)",
                explanation="Raw interpolated SQL string executed.",
            ),
        ],
        hard_gate_passed=True,
        critic_verdict="accepted",
    )


def _make_verifier_ctx(
    repo_root: Path,
    board_dir: Path,
    sandbox: SandboxProtocol | None,
) -> tuple[AuditToolContext, CodeIndex]:
    index = CodeIndex(repo_root)
    index.build()
    intelligence = CodeIntelligenceService(
        index, sandbox, lsp=LSPBridge(sandbox, primary_languages=[])
    )
    ctx = AuditToolContext(
        task_id="task-prov-test",
        agent_id="verifier-1",
        role="verifier",
        project_root=repo_root,
        intelligence=intelligence,
        blackboard=AuditBlackboard("task-prov-test", board_dir),
        hard_gate=HardGateValidator(repo_root),
        sandbox=sandbox,
    )
    return ctx, index


def _verifier_context(finding_ids: list[str]) -> ContextManager:
    return ContextManager(
        prompts.VERIFIER_SYSTEM_PROMPT,
        json.dumps({"finding_ids": finding_ids}),
    )


# ---------------------------------------------------------------------------
# 1. PersistentSandbox read-only provenance attributes
# ---------------------------------------------------------------------------


def test_persistent_sandbox_readonly_attributes_and_digest_resolution(tmp_path: Path):
    spec = SandboxSpec(task_id="prov-attrs", image="deepaudit/sandbox-base:latest")
    client = MagicMock()
    sandbox = PersistentSandbox(spec, client=client)

    assert sandbox.image == "deepaudit/sandbox-base:latest"
    assert sandbox.image_digest is None
    assert sandbox.network_mode == "none"
    assert isinstance(sandbox, SandboxProtocol)

    with pytest.raises(AttributeError):
        sandbox.image = "other:latest"  # type: ignore[misc]
    with pytest.raises(AttributeError):
        sandbox.image_digest = "sha256:bad"  # type: ignore[misc]
    with pytest.raises(AttributeError):
        sandbox.network_mode = "bridge"  # type: ignore[misc]

    # 1. Prefers first non-empty RepoDigest
    c_repo = SimpleNamespace(
        image=SimpleNamespace(
            attrs={
                "RepoDigests": ["ghcr.io/lintsinghua/deepaudit-sandbox@sha256:f1bb2d3594bd14a85266"]
            },
            id="sha256:11112222333344445555666677778888",
        ),
        attrs={},
    )
    assert (
        _resolve_image_digest(c_repo)
        == "ghcr.io/lintsinghua/deepaudit-sandbox@sha256:f1bb2d3594bd14a85266"
    )

    # 2. Falls back to short image.id when RepoDigests is empty
    c_id = SimpleNamespace(
        image=SimpleNamespace(
            attrs={"RepoDigests": []},
            id="sha256:abcdef0123456789abcdef0123456789",
        ),
        attrs={},
    )
    assert _resolve_image_digest(c_id) == "sha256:abcdef012345"

    # 3. Falls back to container.attrs["Image"] when container.image fails
    class _BrokenImageContainer:
        attrs = {"Image": "sha256:99887766554433221100"}

        @property
        def image(self):
            raise DockerException("inspect failed")

    assert _resolve_image_digest(_BrokenImageContainer()) == "sha256:998877665544"

    # 4. MagicMock container never crashes or leaks MagicMock repr
    assert _resolve_image_digest(MagicMock()) is None


# ---------------------------------------------------------------------------
# 2. _SandboxEvidence.provenance_summary() and Tier A/B vs Tier C invariants
# ---------------------------------------------------------------------------


def test_sandbox_evidence_provenance_summary_bounds_and_fields():
    fake_sandbox = SimpleNamespace(
        image="deepaudit/sandbox-base:latest",
        image_digest="ghcr.io/lintsinghua/deepaudit-sandbox@sha256:deadbeef",
        network_mode="none",
    )
    evidence = _SandboxEvidence(context=None, sandbox=fake_sandbox)

    # Record 12 distinct commands plus one oversized command to verify last-10 cap & truncation.
    for idx in range(12):
        evidence.record_exec(
            SandboxExecArgs(command=["python3", "-c", f"print({idx})"]),
            {"exit_code": 0, "stdout": f"{idx}\n", "stderr": "", "timed_out": False},
        )
    long_arg = "x" * 400
    evidence.record_exec(
        SandboxExecArgs(command=["python3", "-c", long_arg]),
        {"exit_code": 1, "stdout": "ERR\n", "stderr": "", "timed_out": False},
    )

    summary = evidence.provenance_summary()
    assert set(summary) == {"image", "image_digest", "exit_code", "network_mode", "commands_run"}
    assert summary["image"] == "deepaudit/sandbox-base:latest"
    assert summary["image_digest"] == "ghcr.io/lintsinghua/deepaudit-sandbox@sha256:deadbeef"
    assert summary["exit_code"] == 1
    assert summary["network_mode"] == "none"
    assert len(summary["commands_run"]) == 10
    assert summary["commands_run"][0] == "python3 -c print(3)"
    assert summary["commands_run"][-1].endswith("...")
    assert len(summary["commands_run"][-1]) <= 240

    # HTTP probe updates commands_run and exit_code cleanly.
    evidence.record_http(
        SandboxHttpArgs(method="GET", path="/api/users?id=1", port=8000),
        {"status": 200, "body": "ok"},
    )
    after_http = evidence.provenance_summary()
    assert after_http["exit_code"] == 0
    assert after_http["commands_run"][-1] == "GET http://127.0.0.1:8000/api/users?id=1"
    assert len(after_http["commands_run"]) == 10

    # Mock sandbox without attributes degrades honestly without crashing.
    minimal = _SandboxEvidence(context=None, sandbox=SimpleNamespace()).provenance_summary()
    assert minimal == {
        "image": None,
        "image_digest": None,
        "exit_code": None,
        "network_mode": "unknown",
        "commands_run": [],
    }


async def test_verifier_populates_provenance_for_tier_a_b_and_none_for_tier_c(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(VULNERABLE_APP_PY, encoding="utf-8")

    sandbox = AsyncMock(spec=SandboxProtocol)
    sandbox.spec = SandboxSpec(task_id="task-prov", image="deepaudit/sandbox-base:latest")
    sandbox.image = "deepaudit/sandbox-base:latest"
    sandbox.image_digest = "ghcr.io/lintsinghua/deepaudit-sandbox@sha256:1234567890ab"
    sandbox.network_mode = "none"
    sandbox.exec = AsyncMock(
        side_effect=[
            ExecResult(
                exit_code=0,
                stdout="SHADOWLENS_VULN_CONFIRMED leaked_rows=2\n",
                stderr="",
                duration_ms=7,
                timed_out=False,
                truncated=False,
            ),
            ExecResult(
                exit_code=0,
                stdout='{"status": 200, "headers": {}, "body": "leaked"}\n',
                stderr="",
                duration_ms=4,
                timed_out=False,
                truncated=False,
            ),
        ]
    )

    ctx, index = _make_verifier_ctx(repo, tmp_path / "board", sandbox)
    try:
        await ctx.blackboard.add_finding(_make_finding("f-tier-b", line_start=14, line_end=15))
        await ctx.blackboard.add_finding(
            _make_finding("f-tier-a", line_start=15, line_end=16, vuln_type="sqli_http")
        )
        await ctx.blackboard.add_finding(
            _make_finding("f-tier-c", line_start=20, line_end=20, vuln_type="command_injection")
        )
        tools = {
            t.name: t
            for t in assignment_tools(
                ctx,
                None,
                ["f-tier-b", "f-tier-a", "f-tier-c"],
                allow_sandbox=True,
                context=_verifier_context(["f-tier-b", "f-tier-a", "f-tier-c"]),
            )
        }

        # Execute script -> submit tier_b_script
        res_exec = await tools["sandbox_exec"].run(
            {
                "script_language": "python",
                "script_content": "print('SHADOWLENS_VULN_CONFIRMED')\n",
                "script_name": "repro_sqli",
            }
        )
        assert not res_exec.is_error
        sub_b = await tools["submit_artifact"].run(
            {
                "artifact_type": "verification_record",
                "payload": {
                    "finding_id": "f-tier-b",
                    "verification_tier": "tier_b_script",
                    "verification_status": "confirmed",
                    "remediation_guide": "Use parameterized queries.",
                    "fix_diff": SAMPLE_FIX_DIFF,
                },
            }
        )
        assert not sub_b.is_error
        stored_b = await ctx.blackboard.get_finding("f-tier-b")
        assert stored_b is not None and stored_b.verification_artifact is not None
        assert stored_b.verification_artifact["not_executed"] is False
        prov_b = stored_b.verification_artifact["sandbox_provenance"]
        assert prov_b == {
            "image": "deepaudit/sandbox-base:latest",
            "image_digest": "ghcr.io/lintsinghua/deepaudit-sandbox@sha256:1234567890ab",
            "exit_code": 0,
            "network_mode": "none",
            "commands_run": ["python /work/repro_sqli"],
        }

        # Execute loopback HTTP probe -> submit tier_a_poc
        res_http = await tools["sandbox_http"].run(
            {"method": "GET", "path": "/report?dept=x", "port": 5000}
        )
        assert not res_http.is_error
        sub_a = await tools["submit_artifact"].run(
            {
                "artifact_type": "verification_record",
                "payload": {
                    "finding_id": "f-tier-a",
                    "verification_tier": "tier_a_poc",
                    "verification_status": "confirmed",
                    "reproduction_steps": ["Probe http://127.0.0.1:5000/report?dept=x"],
                    "remediation_guide": "Use parameterized queries.",
                    "fix_diff": SAMPLE_FIX_DIFF,
                },
            }
        )
        assert not sub_a.is_error
        stored_a = await ctx.blackboard.get_finding("f-tier-a")
        assert stored_a is not None and stored_a.verification_artifact is not None
        assert stored_a.verification_artifact["not_executed"] is False
        prov_a = stored_a.verification_artifact["sandbox_provenance"]
        assert prov_a["image"] == "deepaudit/sandbox-base:latest"
        assert prov_a["image_digest"] == "ghcr.io/lintsinghua/deepaudit-sandbox@sha256:1234567890ab"
        assert prov_a["exit_code"] == 0
        assert prov_a["network_mode"] == "none"
        assert "GET http://127.0.0.1:5000/report?dept=x" in prov_a["commands_run"]

        # Submit tier_c_static even after sandbox ran -> strictly not_executed=True, provenance=None, poc_output=None
        sub_c = await tools["submit_artifact"].run(
            {
                "artifact_type": "verification_record",
                "payload": {
                    "finding_id": "f-tier-c",
                    "verification_tier": "tier_c_static",
                    "verification_status": "confirmed",
                    "reproduction_steps": ["Inspect app.py:14 manually."],
                    "expected_observation": "SQL structure changes with department input.",
                    "remediation_guide": "Use parameterized queries.",
                    "fix_diff": SAMPLE_FIX_DIFF,
                },
            }
        )
        assert not sub_c.is_error and sub_c.terminal
        stored_c = await ctx.blackboard.get_finding("f-tier-c")
        assert stored_c is not None
        assert stored_c.poc_output is None
        assert stored_c.verification_artifact is not None
        assert stored_c.verification_artifact["not_executed"] is True
        assert stored_c.verification_artifact["sandbox_provenance"] is None
    finally:
        index.close()


# ---------------------------------------------------------------------------
# 3. Host read-only SAST fallback (local_fallback.py) & orchestrator hook
# ---------------------------------------------------------------------------


async def test_local_fallback_disabled_by_default_is_strict_noop(tmp_path: Path, monkeypatch):
    (tmp_path / "app.py").write_text(VULNERABLE_APP_PY, encoding="utf-8")
    which_mock = MagicMock(side_effect=AssertionError("Must not probe PATH when disabled"))
    popen_mock = MagicMock(side_effect=AssertionError("Must not spawn subprocess when disabled"))
    monkeypatch.setattr(subprocess, "Popen", popen_mock)

    for raw in (None, "", "false", "0", "no", "FALSE"):
        env = {} if raw is None else {lf.HOST_SAST_FALLBACK_ENV: raw}
        assert lf.is_host_sast_fallback_enabled(env) is False
        report = await lf.run_host_static_fallback(tmp_path, env=env, which=which_mock)
        assert report.source == "host_static_fallback"
        assert report.signals == []
        assert report.tools_executed == []
        assert "host_static_fallback" in report.tools_skipped

    for raw in ("true", "1", "yes", "TRUE", " Yes "):
        assert lf.is_host_sast_fallback_enabled({lf.HOST_SAST_FALLBACK_ENV: raw}) is True


def test_local_fallback_probes_only_allowlisted_scanners_and_has_no_shell_calls():
    probed: list[str] = []

    def fake_which(name: str) -> str | None:
        probed.append(name)
        return {
            "semgrep": "/usr/local/bin/semgrep",
            "sg": "/usr/local/bin/sg",
            "bandit": "/usr/local/bin/bandit",
        }.get(name)

    found = lf.probe_host_scanners(which=fake_which)
    assert probed == ["semgrep", "ast-grep", "sg", "gitleaks", "bandit"]
    assert found == {
        "semgrep": "/usr/local/bin/semgrep",
        "ast-grep": "/usr/local/bin/sg",
        "bandit": "/usr/local/bin/bandit",
    }

    # Static AST audit of local_fallback.py: never shell=True, os.system, or create_subprocess_shell.
    source_path = Path(lf.__file__)
    tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            callee = ast.unparse(node.func)
            assert not callee.endswith(("os.system", "create_subprocess_shell", "popen")), (
                f"Forbidden shell call {callee}"
            )
            for kw in node.keywords:
                if kw.arg == "shell":
                    assert isinstance(kw.value, ast.Constant) and kw.value.value is False


async def test_local_fallback_path_confinement_shell_false_and_cluster_prefix(
    tmp_path: Path, monkeypatch
):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text("import os\nos.system('id')\n", encoding="utf-8")

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(VULNERABLE_APP_PY, encoding="utf-8")
    (repo / "escape_file.py").symlink_to(outside / "secret.py")
    (repo / "escape_dir").symlink_to(outside)

    rules_dir = tmp_path / "semgrep_rules" / "python"
    rules_dir.mkdir(parents=True)
    (rules_dir / "sqli.yml").write_text("rules: []\n", encoding="utf-8")

    popen_calls: list[tuple[list[str], dict]] = []

    class _FakeProc:
        def __init__(self, stdout_bytes: bytes, stderr_bytes: bytes = b"", rc: int = 0):
            self.pid = 99999
            self.stdout = io.BytesIO(stdout_bytes)
            self.stderr = io.BytesIO(stderr_bytes)
            self._rc = rc

        def wait(self, timeout=None):
            return self._rc

    def fake_popen(argv, **kwargs):
        assert kwargs.get("shell") is False
        assert isinstance(argv, list)
        assert Path(kwargs["cwd"]) == repo.resolve()
        # Escaping symlinks must never be passed as scan targets (only allowed under --exclude).
        if "--" in argv:
            targets = argv[argv.index("--") + 1 :]
            assert "escape_file.py" not in targets
            assert "escape_dir" not in targets
        popen_calls.append((argv, kwargs))

        exe = Path(argv[0]).name
        if exe == "bandit":
            payload = {
                "results": [
                    {
                        "filename": str(repo.resolve() / "app.py"),
                        "test_id": "B608",
                        "line_number": 14,
                        "line_range": [14, 15],
                        "issue_cwe": {"id": 89},
                        "issue_severity": "MEDIUM",
                        "issue_text": f"SQL string built in {repo.resolve() / 'app.py'}",
                        "code": "sql = f'SELECT ...'",
                    },
                    {
                        # Out-of-root path returned by scanner MUST be dropped.
                        "filename": str(outside.resolve() / "secret.py"),
                        "test_id": "B605",
                        "line_number": 2,
                        "line_range": [2],
                        "issue_cwe": {"id": 78},
                        "issue_severity": "HIGH",
                        "issue_text": "Escaped file finding",
                        "code": "os.system('id')",
                    },
                    {
                        # Escaping symlink relative path MUST be dropped.
                        "filename": "escape_file.py",
                        "test_id": "B605",
                        "line_number": 2,
                        "line_range": [2],
                        "issue_cwe": {"id": 78},
                        "issue_severity": "HIGH",
                        "issue_text": "Symlink escape finding",
                        "code": "os.system('id')",
                    },
                ]
            }
            return _FakeProc(json.dumps(payload).encode(), rc=1)
        if exe == "semgrep":
            payload = {
                "results": [
                    {
                        "check_id": "python.lang.security.audit.subprocess-shell-true",
                        "path": "app.py",
                        "start": {"line": 20},
                        "end": {"line": 20},
                        "extra": {
                            "metadata": {"cwe": ["CWE-78"]},
                            "message": "subprocess call with shell=True",
                            "severity": "ERROR",
                            "lines": "subprocess.check_output(user_cmd, shell=True)",
                        },
                    }
                ],
                "errors": [],
            }
            return _FakeProc(json.dumps(payload).encode(), rc=0)
        if exe == "gitleaks":
            report_idx = argv.index("--report-path") + 1
            Path(argv[report_idx]).write_text("[]", encoding="utf-8")
            return _FakeProc(b"", rc=0)
        raise AssertionError(f"Unexpected scanner {argv}")

    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    report = await lf.run_host_static_fallback(
        repo,
        env={
            lf.HOST_SAST_FALLBACK_ENV: "true",
            lf.HOST_SEMGREP_RULES_ENV: str(tmp_path / "semgrep_rules"),
        },
        which=lambda name: (
            f"/usr/local/bin/{name}" if name in {"bandit", "semgrep", "gitleaks"} else None
        ),
    )

    assert report.source == "host_static_fallback"
    assert report.errors == []
    assert report.tools_executed == ["bandit", "gitleaks", "semgrep"]
    assert "ast-grep" in report.tools_skipped
    assert len(popen_calls) == 3
    assert len(report.signals) == 2
    assert {s.file_path for s in report.signals} == {"app.py"}
    assert all(s.cluster_key.startswith("host_static_fallback:") for s in report.signals)
    # Host absolute root path must never leak into file_path or message.
    assert all(str(repo.resolve()) not in s.message for s in report.signals)
    assert all(str(outside.resolve()) not in s.file_path for s in report.signals)


def test_local_fallback_exec_enforces_timeout_and_output_bounds(tmp_path: Path):
    bounded = lf._exec_readonly_argv(
        [sys.executable, "-c", "print('A' * 50000)"],
        cwd=tmp_path,
        timeout=5.0,
        max_output_bytes=64,
    )
    assert bounded.exit_code == 0
    assert bounded.truncated is True
    assert bounded.timed_out is False
    assert len(bounded.stdout.encode()) == 64

    timed = lf._exec_readonly_argv(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        cwd=tmp_path,
        timeout=0.15,
        max_output_bytes=1024,
    )
    assert timed.timed_out is True
    assert timed.exit_code == 124


async def test_orchestrator_host_fallback_hook_never_enables_dynamic_tiers(
    tmp_path: Path, monkeypatch
):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(VULNERABLE_APP_PY, encoding="utf-8")

    mock_signal = lf.make_signal(
        "bandit",
        "B608",
        "app.py",
        14,
        15,
        "Possible SQL injection vector through string-based query construction.",
        "MEDIUM",
        cwe="CWE-89",
    )
    mock_signal = mock_signal.model_copy(
        update={"cluster_key": f"host_static_fallback:{mock_signal.cluster_key}"}
    )

    fallback_mock = AsyncMock(
        return_value=lf.BaselineScanReport(
            signals=[mock_signal],
            tools_executed=["bandit"],
            tools_skipped={"semgrep": "not found"},
            errors=[],
            duration_ms=12,
            source="host_static_fallback",
        )
    )
    monkeypatch.setattr(orchestrator_mod, "run_host_static_fallback", fallback_mock)
    monkeypatch.setenv(lf.HOST_SAST_FALLBACK_ENV, "true")

    cfg = AuditPipelineConfig(
        task_id="task-host-fallback",
        project_root=repo,
        use_sandbox=False,
        use_offline_vuln_db=True,
        enable_llm_summaries=False,
    )
    orch = AuditOrchestrator(cfg, MagicMock())
    orch.board = AuditBlackboard(cfg.task_id, tmp_path / "board")

    scratch = tmp_path / "scratch"
    scratch.mkdir()

    async with AsyncExitStack() as stack:
        await orch._baseline(stack, scratch)

        fallback_mock.assert_awaited_once()
        assert orch.sandbox is None
        assert orch.repo_stats["baseline_scan_source"] == "host_static_fallback"
        assert orch.repo_stats["baseline_sast"]["source"] == "host_static_fallback"
        assert orch.repo_stats["baseline_sast"]["tools_executed"] == ["bandit"]
        assert any("host static SAST fallback" in w for w in orch.warnings)

        snap = await orch.board.to_snapshot()
        host_sigs = [
            s
            for s in snap["signals"].values()
            if s["cluster_key"].startswith("host_static_fallback:")
        ]
        assert len(host_sigs) == 1
        assert host_sigs[0]["file_path"] == "app.py"

        # HARD SECURITY INVARIANT: even with host fallback enabled, verifier NEVER gets
        # sandbox_exec/sandbox_http or tier_a_poc/tier_b_script!
        await orch.board.add_finding(_make_finding("f-no-dyn"))
        v_ctx = AuditToolContext(
            task_id=cfg.task_id,
            agent_id="verifier-1",
            role="verifier",
            project_root=repo,
            intelligence=orch.intelligence,
            blackboard=orch.board,
            hard_gate=orch.hard_gate,
            sandbox=orch.sandbox,
        )
        v_tools = {
            t.name: t
            for t in assignment_tools(
                v_ctx,
                None,
                ["f-no-dyn"],
                allow_sandbox=True,
                context=_verifier_context(["f-no-dyn"]),
            )
        }
        assert "sandbox_exec" not in v_tools
        assert "sandbox_http" not in v_tools

        for forbidden_tier in ("tier_a_poc", "tier_b_script"):
            denied = await v_tools["submit_artifact"].run(
                {
                    "artifact_type": "verification_record",
                    "payload": {
                        "finding_id": "f-no-dyn",
                        "verification_tier": forbidden_tier,
                        "verification_status": "confirmed",
                        "remediation_guide": "Bind parameters.",
                        "fix_diff": SAMPLE_FIX_DIFF,
                    },
                }
            )
            assert denied.is_error

    # When SHADOWLENS_ALLOW_HOST_SAST_FALLBACK=false, orchestrator skips host fallback completely.
    fallback_mock.reset_mock()
    monkeypatch.setenv(lf.HOST_SAST_FALLBACK_ENV, "false")
    cfg_off = AuditPipelineConfig(
        task_id="task-host-fallback-off",
        project_root=repo,
        use_sandbox=False,
        use_offline_vuln_db=False,
        enable_llm_summaries=False,
    )
    orch_off = AuditOrchestrator(cfg_off, MagicMock())
    orch_off.board = AuditBlackboard(cfg_off.task_id, tmp_path / "board_off")
    scratch_off = tmp_path / "scratch_off"
    scratch_off.mkdir()
    async with AsyncExitStack() as stack_off:
        await orch_off._baseline(stack_off, scratch_off)
        fallback_mock.assert_not_awaited()
        assert "baseline_scan_source" not in orch_off.repo_stats
        assert orch_off.repo_stats["baseline_sast"]["skipped_reason"] == "No task sandbox"


# ---------------------------------------------------------------------------
# 4. LIVE Docker integration test (deepaudit/sandbox-base:latest)
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def live_docker_client():
    try:
        client = create_docker_client()
    except DockerException as exc:
        pytest.skip(f"Docker daemon unavailable: {exc}")
    try:
        try:
            client.images.get(SandboxProfile.BASE.image)
        except ImageNotFound:
            pytest.skip(f"Image {SandboxProfile.BASE.image} not present locally")
        yield client
    finally:
        client.close()


async def test_live_docker_isolation_sast_provenance_and_dual_proof(
    tmp_path: Path, live_docker_client
):
    fixture_dir = tmp_path / "vuln_py_fixture"
    fixture_dir.mkdir()
    (fixture_dir / "app.py").write_text(VULNERABLE_APP_PY, encoding="utf-8")

    task_id = f"live-prov-{uuid4().hex[:12]}"
    spec = SandboxSpec(
        task_id=task_id,
        profile=SandboxProfile.BASE,
        image="deepaudit/sandbox-base:latest",
    )

    async with PersistentSandbox(spec, fixture_dir, client=live_docker_client) as sandbox:
        # 1. Verify non-root sandbox user
        who = await sandbox.exec(["whoami"])
        assert who.exit_code == 0 and who.stdout.strip() == "sandbox"
        uid = await sandbox.exec(["id", "-u"])
        assert uid.exit_code == 0 and uid.stdout.strip() == "1000"

        # 2. Verify --network none isolation & provenance metadata
        assert sandbox.image == "deepaudit/sandbox-base:latest"
        assert sandbox.network_mode == "none"
        assert sandbox.image_digest is not None and "sha256:" in sandbox.image_digest

        net_probe = await sandbox.exec(
            [
                "python3",
                "-c",
                "import socket; socket.create_connection(('1.1.1.1', 80), timeout=2)",
            ],
            timeout=10,
        )
        assert net_probe.exit_code != 0

        # 3. Run real BaselineSastRunner (semgrep + bandit) inside the live sandbox
        sast_report = await BaselineSastRunner(sandbox).run()
        assert sast_report.errors == []
        assert sast_report.source == "sandbox"
        assert {"semgrep", "bandit"} <= set(sast_report.tools_executed)
        assert any(s.file_path == "app.py" for s in sast_report.signals), sast_report.signals
        assert any(
            s.file_path == "app.py" and s.cwe_id in {"CWE-89", "CWE-78"}
            for s in sast_report.signals
        ), sast_report.signals

        # 4. Run real Tier A/B dynamic verification via Verifier tools and confirm provenance
        ctx, index = _make_verifier_ctx(fixture_dir, tmp_path / "board", sandbox)
        try:
            await ctx.blackboard.add_finding(
                _make_finding("f-live-tier-a", line_start=14, line_end=15)
            )
            await ctx.blackboard.add_finding(
                _make_finding(
                    "f-live-tier-c", line_start=20, line_end=20, vuln_type="command_injection"
                )
            )
            tools = {
                t.name: t
                for t in assignment_tools(
                    ctx,
                    None,
                    ["f-live-tier-a", "f-live-tier-c"],
                    allow_sandbox=True,
                    context=_verifier_context(["f-live-tier-a", "f-live-tier-c"]),
                )
            }
            exec_res = await tools["sandbox_exec"].run(
                {
                    "script_language": "python",
                    "script_content": LIVE_POC_PY,
                    "script_name": "poc_sqli",
                }
            )
            assert not exec_res.is_error
            exec_payload = json.loads(exec_res.content)
            assert exec_payload["exit_code"] == 0
            assert "SHADOWLENS_VULN_CONFIRMED" in exec_payload["stdout"]

            sub_a = await tools["submit_artifact"].run(
                {
                    "artifact_type": "verification_record",
                    "payload": {
                        "finding_id": "f-live-tier-a",
                        "verification_tier": "tier_a_poc",
                        "verification_status": "confirmed",
                        "reproduction_steps": [
                            "Execute /work/poc_sqli.py importing UserRepo from /workspace/app.py"
                        ],
                        "remediation_guide": "Parameterize SQL queries with '?' placeholders.",
                        "fix_diff": SAMPLE_FIX_DIFF,
                    },
                }
            )
            assert not sub_a.is_error
            stored_a = await ctx.blackboard.get_finding("f-live-tier-a")
            assert stored_a is not None
            assert stored_a.poc_output is not None
            assert "SHADOWLENS_VULN_CONFIRMED" in stored_a.poc_output
            art_a = stored_a.verification_artifact
            assert art_a is not None and art_a["not_executed"] is False
            prov = art_a["sandbox_provenance"]
            assert prov is not None
            assert prov["image"] == "deepaudit/sandbox-base:latest"
            assert prov["image_digest"] == sandbox.image_digest
            assert prov["network_mode"] == "none"
            assert prov["exit_code"] == 0
            assert "python /work/poc_sqli" in prov["commands_run"]

            # Confirm tier_c_static stays strictly unexecuted with sandbox_provenance=None
            sub_c = await tools["submit_artifact"].run(
                {
                    "artifact_type": "verification_record",
                    "payload": {
                        "finding_id": "f-live-tier-c",
                        "verification_tier": "tier_c_static",
                        "verification_status": "confirmed",
                        "reproduction_steps": ["Inspect app.py:14."],
                        "expected_observation": "SQL string concatenation enables tautology.",
                        "remediation_guide": "Parameterize SQL queries.",
                        "fix_diff": SAMPLE_FIX_DIFF,
                    },
                }
            )
            assert not sub_c.is_error and sub_c.terminal
            stored_c = await ctx.blackboard.get_finding("f-live-tier-c")
            assert stored_c is not None
            assert stored_c.poc_output is None
            assert stored_c.verification_artifact is not None
            assert stored_c.verification_artifact["not_executed"] is True
            assert stored_c.verification_artifact["sandbox_provenance"] is None
        finally:
            index.close()

    # 5. Run real Dual-Proof verification (before/after fix diff) inside isolated Docker
    dp_result = run_dual_proof_verification(
        fixture_dir,
        SAMPLE_FIX_DIFF,
        LIVE_POC_PY,
        "python",
        docker_image="deepaudit/sandbox-base:latest",
    )
    assert dp_result.outcome == OUTCOME_VERIFIED_FIX, dp_result
    assert dp_result.poc_before_outcome == POC_BEFORE_VULNERABLE
    assert dp_result.poc_after_outcome == POC_AFTER_BLOCKED
    assert dp_result.exit_code == 1
    assert dp_result.poc_before_excerpt is not None
    assert "SHADOWLENS_VULN_CONFIRMED" in dp_result.poc_before_excerpt
    assert dp_result.poc_after_excerpt is not None
    assert "SHADOWLENS_BLOCKED" in dp_result.poc_after_excerpt
