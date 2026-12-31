"""Integration tests for v27 orchestrator wiring and patch-status reporting."""

from __future__ import annotations

import csv
import io
import json
import re
import subprocess
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from jinja2 import Template

from app.services.audit_engine.agents import orchestrator as orch_mod
from app.services.audit_engine.agents.orchestrator import AuditOrchestrator
from app.services.audit_engine.agents.prompts import VERIFIER_SYSTEM_PROMPT
from app.services.audit_engine.blackboard import AuditBlackboard, AuditSlice, CandidateFinding
from app.services.audit_engine.pipeline import AuditPipelineConfig
from app.services.audit_engine.verifier_live_session import RunnableAppSpec
from app.services.deliverable_bundle import build_deliverable_zip, build_findings_csv
from app.services.html_report_generator import generate_interactive_html_report
from app.services.report_generator import ReportGenerator


class _DummyLLM:
    config = SimpleNamespace(provider="openai", model="stub")


def _make_orch(tmp_path: Path, **cfg_overrides: Any) -> AuditOrchestrator:
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    cfg = AuditPipelineConfig(
        project_root=repo,
        task_id=cfg_overrides.pop("task_id", "v27-task"),
        use_sandbox=cfg_overrides.pop("use_sandbox", True),
        verification_level=cfg_overrides.pop("verification_level", "sandbox"),
        **cfg_overrides,
    )
    orch = AuditOrchestrator(cfg, _DummyLLM())  # type: ignore[arg-type]
    orch.task_dir = tmp_path / ".task"
    orch.task_dir.mkdir(exist_ok=True)
    orch.board = AuditBlackboard(cfg.task_id, orch.task_dir)
    orch.status = "running"
    return orch


def _assert_offline_csp_safe(doc: str) -> None:
    assert not re.search(r"<script[^>]+src=", doc, re.IGNORECASE)
    assert not re.search(r"<link[^>]+href=", doc, re.IGNORECASE)
    assert not re.search(r"<img[^>]+src=", doc, re.IGNORECASE)
    assert "@import" not in doc.lower()
    assert "http://" not in doc.lower()
    assert "https://" not in doc.lower()
    scripts = re.findall(r"<script\b[^>]*>(.*?)</script>", doc, re.DOTALL | re.IGNORECASE)
    assert len(scripts) == 2
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert forbidden not in scripts[-1]


# ---------------------------------------------------------------------------
# 1. Adaptive Dual-Critic & small security repo batching
# ---------------------------------------------------------------------------


def test_adaptive_dual_critic_and_small_repo_batching(tmp_path: Path) -> None:
    orch = _make_orch(tmp_path, dual_critic_high_severity=True, audit_domain="security")

    # Direct SQLi with deterministic Phase-0 grounding skips redundant Skeptic pass.
    assert (
        orch._should_use_dual_critic(
            {
                "severity": "high",
                "vulnerability_type": "sql_injection",
                "cwe_id": "CWE-89",
                "sast_signal_ids": ["sig-sql-1"],
            }
        )
        is False
    )
    # IDOR/Authz always keeps Skeptic pass even when anchored.
    assert (
        orch._should_use_dual_critic(
            {
                "severity": "high",
                "vulnerability_type": "idor",
                "cwe_id": "CWE-639",
                "sast_signal_ids": ["sig-idor-1"],
            }
        )
        is True
    )
    # Unanchored high SQLi keeps Skeptic pass.
    assert (
        orch._should_use_dual_critic(
            {"severity": "high", "vulnerability_type": "sql_injection", "cwe_id": "CWE-89"}
        )
        is True
    )
    # Non-security domain skips Skeptic pass.
    assert (
        orch._should_use_dual_critic(
            {"severity": "critical", "issue_domain": "quality", "title": "Huge function"}
        )
        is False
    )

    orch_disabled = _make_orch(tmp_path, dual_critic_high_severity=False, audit_domain="security")
    assert orch_disabled._should_use_dual_critic({"severity": "critical", "cwe_id": "CWE-639"}) is False

    # Small security repo flag
    orch.repo_stats = {"indexed_files": 8}
    assert orch._is_small_security_repo() is True
    orch.repo_stats = {"indexed_files": 50}
    assert orch._is_small_security_repo() is False
    orch.repo_stats = {}
    orch.slices = [SimpleNamespace(slice_id="s1"), SimpleNamespace(slice_id="s2")]  # type: ignore[list-item]
    assert orch._is_small_security_repo() is True

    orch_quality = _make_orch(tmp_path, audit_domain="quality")
    orch_quality.repo_stats = {"indexed_files": 4}
    assert orch_quality._is_small_security_repo() is False


def test_adaptive_dual_critic_enriches_from_call_chains_and_offline_hits(tmp_path: Path) -> None:
    orch = _make_orch(tmp_path, dual_critic_high_severity=True, audit_domain="security")
    orch.call_chains = [
        SimpleNamespace(
            chain_id="cc-sqli-1",
            sink_file="backend/repositories/user_repo.py",
            files=["backend/app.py", "backend/repositories/user_repo.py"],
            cwe_id="CWE-89",
        ),
        SimpleNamespace(
            chain_id="cc-idor-1",
            sink_file="backend/services/doc_service.py",
            files=["backend/app.py", "backend/services/doc_service.py"],
            cwe_id="CWE-639",
        ),
    ]
    orch.recon_model = {
        "offline_hits": [
            {"file_path": "backend/utils/http_client.py", "cwe_id": "CWE-918"},
        ]
    }
    assert (
        orch._should_use_dual_critic(
            {
                "severity": "high",
                "vulnerability_type": "sql_injection",
                "cwe_id": "CWE-89",
                "file_path": "backend/repositories/user_repo.py",
            }
        )
        is False
    )
    assert (
        orch._should_use_dual_critic(
            {
                "severity": "high",
                "vulnerability_type": "ssrf",
                "cwe_id": "CWE-918",
                "file_path": "backend/utils/http_client.py",
            }
        )
        is False
    )
    assert (
        orch._should_use_dual_critic(
            {
                "severity": "high",
                "vulnerability_type": "idor",
                "cwe_id": "CWE-639",
                "file_path": "backend/services/doc_service.py",
            }
        )
        is True
    )


@pytest.mark.asyncio
async def test_hunter_task_attaches_coalesced_coverage_instruction(tmp_path: Path) -> None:
    orch = _make_orch(tmp_path, audit_domain="security")
    coalesced = AuditSlice(
        slice_id="s-coalesced",
        slice_type="entrypoint_module",
        title="Security review: backend",
        priority="P0",
        target_files=["a.py", "b.py"],
        entry_points=["Focus (entrypoint_module): Open Redirect check"],
    )
    task, _, _ = await orch._build_hunter_task({"signals": {}}, coalesced)
    assert "coalesced_coverage_instruction" in task
    assert "Focus (...)" in task["coalesced_coverage_instruction"]

    small = AuditSlice(
        slice_id="s-small",
        slice_type="entrypoint_module",
        title="Single endpoint",
        priority="P0",
        target_files=["a.py", "b.py"],
        entry_points=["a.py:1 GET /items"],
    )
    small_task, _, _ = await orch._build_hunter_task({"signals": {}}, small)
    assert "coalesced_coverage_instruction" not in small_task


# ---------------------------------------------------------------------------
# 2. SharedVerifierAppSession lifecycle, prompt injection & cleanup
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_shared_verifier_session_injects_context_promotes_and_cleans_up(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[str] = []

    class _FakeSandbox:
        async def exec(self, cmd: str, timeout: float = 15.0, **_kw: Any) -> dict[str, Any]:
            events.append(f"exec:{cmd[:20]}")
            if "curl" in cmd and "127.0.0.1:18080/api/items" in cmd:
                return {
                    "exit_code": 0,
                    "stdout": 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[{"id":1}]',
                    "stderr": "",
                }
            return {"exit_code": 0, "stdout": "ok", "stderr": ""}

        async def close(self) -> None:
            events.append("sandbox_close")
            raise RuntimeError("close failure must not skip app stop")

    class _FakeSession:
        def __init__(self, sandbox: Any, spec: RunnableAppSpec) -> None:
            self.sandbox = sandbox
            self.spec = spec
            self.session_id = "sess-v27-test01"
            self.ready = False
            self.error: str | None = None
            self.base_url = f"http://127.0.0.1:{spec.port}"
            self.framework = spec.framework
            self.routes_hint = spec.routes_hint

        def start(self) -> bool:
            events.append("session_start")
            # Confirm loop-bound proxy executes async sandbox.exec cleanly from worker thread.
            res = self.sandbox.exec("echo ping", timeout=5.0)
            assert res["exit_code"] == 0
            self.ready = True
            return True

        def stop(self) -> None:
            events.append("session_stop")
            self.ready = False

    spec = RunnableAppSpec(
        framework="fastapi",
        language="python",
        entrypoint="app.py",
        start_command="uvicorn app:app --host 127.0.0.1 --port 18080",
        port=18080,
        routes_hint=("/health", "/api/items"),
    )
    monkeypatch.setattr(orch_mod, "detect_runnable_http_app", lambda _root: spec)
    monkeypatch.setattr(orch_mod, "SharedVerifierAppSession", _FakeSession)

    orch = _make_orch(tmp_path, audit_domain="security")
    orch.sandbox = _FakeSandbox()
    orch._owns_sandbox = True
    orch.shared_context_prefix = ""

    await orch._ensure_verification_sandbox()
    assert orch._shared_live_app is not None
    assert orch._shared_live_app.ready is True
    assert orch.repo_stats["shared_live_app"] == {
        "status": "ready",
        "base_url": "http://127.0.0.1:18080",
        "framework": "fastapi",
        "entrypoint": "app.py",
        "routes_hint": ["/health", "/api/items"],
    }

    cand = CandidateFinding(
        finding_id="f-http-1",
        author_agent_id="h1",
        title="Unauth Item Leak",
        vulnerability_type="broken_access_control",
        cwe_id="CWE-862",
        severity="high",
        file_path="app.py",
        line_start=10,
        line_end=12,
        critic_verdict="accepted",
        verification_tier="tier_c_static",
        evidence_chain=[
            {
                "step": 1,
                "role": "sink",
                "file_path": "app.py",
                "line_start": 10,
                "line_end": 12,
                "code_snippet": "return items",
                "explanation": "No auth check",
            }
        ],
    )
    await orch.board.add_finding(cand)

    captured: dict[str, Any] = {}

    async def _fake_agent(role: Any, name: str, system: str, task: dict[str, Any], **_kw: Any) -> None:
        captured["system"] = system
        captured["task"] = task
        live_c = await orch.board.get_finding("f-http-1")
        assert live_c is not None
        live_c.verification_tier = "tier_a_poc"
        live_c.verification_status = "confirmed"
        live_c.poc_script = (
            "curl -i -sS -X GET -H 'Authorization: Bearer ghp_SecretLiveToken123456' "
            "'http://127.0.0.1:18080/api/items'"
        )
        live_c.poc_output = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[{\"id\":1}]"
        async with orch.board._lock:
            orch.board._state.findings["f-http-1"] = live_c

    monkeypatch.setattr(orch, "_agent", _fake_agent)
    monkeypatch.setattr(orch, "_detect_auth_bootstrap", lambda _f: _async_none())

    try:
        updated = await orch._review_one(cand.model_dump(), verify=True, candidate_tests={})
    finally:
        await orch._release_owned_sandbox()

    assert captured["system"] == VERIFIER_SYSTEM_PROMPT
    assert captured["task"]["SHARED_TARGET_URL"] == "http://127.0.0.1:18080"
    assert captured["task"]["shared_live_app"]["framework"] == "fastapi"
    assert captured["task"]["shared_live_app"]["routes_hint"] == ["/health", "/api/items"]
    assert "submit_artifact" in captured["task"]["verifier_output_limit_guard"]

    assert updated is not None
    assert updated["verification_tier"] == "tier_a_live_verified"
    assert updated["verification_status"] == "live_confirmed"
    art = updated["verification_artifact"]
    assert art["shared_live_verified"] is True
    assert art["shared_live_proof"] == {
        "method": "GET",
        "url": "http://127.0.0.1:18080/api/items",
        "status_code": 200,
        "response_excerpt": 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[{"id":1}]',
        "session_id": "sess-v27-test01",
        "port": 18080,
    }
    assert "curl" in art["curl_command"]
    assert "GET /api/items HTTP/1.1" in art["burp_request"]
    assert "HTTP/1.1 200" in art["burp_response"]
    assert "ghp_SecretLiveToken123456" not in json.dumps(art)
    assert "[REDACTED]" in art["curl_command"]

    # Guaranteed stop before sandbox close even when close() raises
    assert "session_stop" in events
    assert "sandbox_close" in events
    assert events.index("session_stop") < events.index("sandbox_close")
    assert orch._shared_live_app is None


async def _async_none() -> None:
    return None


@pytest.mark.asyncio
async def test_promote_shared_live_http_rejects_spoofed_output_without_matching_probe(
    tmp_path: Path,
) -> None:
    orch = _make_orch(tmp_path, audit_domain="security")
    spec = RunnableAppSpec(
        framework="fastapi",
        language="python",
        entrypoint="app.py",
        start_command="uvicorn app:app --host 127.0.0.1 --port 18080",
        port=18080,
    )
    probe_calls: list[str] = []

    class _ProbeSandbox:
        def exec(self, cmd: str, timeout: float = 15.0, **_kw: Any) -> dict[str, Any]:
            probe_calls.append(cmd)
            return {
                "exit_code": 0,
                "stdout": "HTTP/1.1 404 Not Found\r\n\r\nnot found",
                "stderr": "",
            }

    fake_app = SimpleNamespace(
        sandbox=_ProbeSandbox(),
        spec=spec,
        session_id="sess-spoof-check",
        base_url="http://127.0.0.1:18080",
        ready=True,
    )

    spoof_wrong_port = CandidateFinding(
        finding_id="f-spoof-port",
        author_agent_id="h1",
        title="Spoofed port prose",
        vulnerability_type="broken_access_control",
        cwe_id="CWE-862",
        severity="high",
        file_path="app.py",
        line_start=1,
        line_end=2,
        critic_verdict="accepted",
        verification_tier="tier_a_poc",
        verification_status="confirmed",
        poc_output="http://127.0.0.1:8000/x HTTP 200",
    )
    spoof_wrong_status = CandidateFinding(
        finding_id="f-spoof-status",
        author_agent_id="h1",
        title="Spoofed status prose",
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="high",
        file_path="other.py",
        line_start=20,
        line_end=22,
        critic_verdict="accepted",
        verification_tier="tier_a_poc",
        verification_status="confirmed",
        poc_script="curl -sS 'http://127.0.0.1:18080/x'",
        poc_output="HTTP/1.1 200 OK\r\n\r\nfake body",
    )
    await orch.board.add_finding(spoof_wrong_port)
    await orch.board.add_finding(spoof_wrong_status)

    assert await orch._promote_shared_live_http_finding("f-spoof-port", fake_app) is None  # type: ignore[arg-type]
    assert probe_calls == []
    stored_port = await orch.board.get_finding("f-spoof-port")
    assert stored_port is not None and stored_port.verification_tier == "tier_a_poc"

    assert await orch._promote_shared_live_http_finding("f-spoof-status", fake_app) is None  # type: ignore[arg-type]
    assert len(probe_calls) == 1
    assert "--noproxy" in probe_calls[0] and "--max-redirs" in probe_calls[0]
    stored_status = await orch.board.get_finding("f-spoof-status")
    assert stored_status is not None and stored_status.verification_tier == "tier_a_poc"
    assert stored_status.verification_status == "confirmed"


@pytest.mark.asyncio
async def test_shared_verifier_session_startup_failure_is_non_fatal_and_skipped_for_quality(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stop_called = False

    class _FailingSession:
        def __init__(self, _sandbox: Any, _spec: RunnableAppSpec) -> None:
            self.ready = False
            self.error = "port refused"

        def start(self) -> bool:
            return False

        def stop(self) -> None:
            nonlocal stop_called
            stop_called = True

    spec = RunnableAppSpec(
        framework="flask",
        language="python",
        entrypoint="app.py",
        start_command="flask --app app:app run --host 127.0.0.1 --port 18080",
        port=18080,
    )
    monkeypatch.setattr(orch_mod, "detect_runnable_http_app", lambda _root: spec)
    monkeypatch.setattr(orch_mod, "SharedVerifierAppSession", _FailingSession)

    orch = _make_orch(tmp_path, audit_domain="security")
    orch.sandbox = SimpleNamespace(exec=lambda *_a, **_kw: {"exit_code": 0, "stdout": "", "stderr": ""})
    assert await orch._ensure_verification_sandbox() is orch.sandbox
    assert orch._shared_live_app is None
    assert orch.repo_stats["shared_live_app"]["status"] == "unavailable"
    assert stop_called is True

    detect_calls = 0

    def _detect_should_not_run(_root: Path) -> None:
        nonlocal detect_calls
        detect_calls += 1

    monkeypatch.setattr(orch_mod, "detect_runnable_http_app", _detect_should_not_run)
    orch_q = _make_orch(tmp_path, audit_domain="quality")
    orch_q.sandbox = SimpleNamespace(exec=lambda *_a, **_kw: {"exit_code": 0, "stdout": "", "stderr": ""})
    await orch_q._ensure_verification_sandbox()
    assert detect_calls == 0


# ---------------------------------------------------------------------------
# 3. Auto Red+Blue patch verification & surfacing across HTML / PDF / CSV / ZIP
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_auto_red_blue_patch_verification_surfaces_in_all_reports(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orch = _make_orch(tmp_path, audit_domain="security", use_sandbox=True)
    real_auto_verify = orch_mod.auto_verify_top_patches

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

    captured_factory: dict[str, Any] = {}

    def _auto_verify_with_runner(*args: Any, **kwargs: Any) -> Any:
        captured_factory["docker_client_factory"] = kwargs.get("docker_client_factory")
        kwargs["runner"] = _local_test_runner
        return real_auto_verify(*args, **kwargs)

    monkeypatch.setattr(orch_mod, "auto_verify_top_patches", _auto_verify_with_runner)
    repo = orch.root
    (repo / "calc.py").write_text(
        "def is_admin(token: str) -> bool:\n"
        "    return True\n",
        encoding="utf-8",
    )
    (repo / "calc_bad.py").write_text(
        "def is_staff(token: str) -> bool:\n"
        "    return True\n",
        encoding="utf-8",
    )
    good_diff = (
        "--- a/calc.py\n"
        "+++ b/calc.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def is_admin(token: str) -> bool:\n"
        "-    return True\n"
        "+    return token == 'valid-admin'\n"
    )
    bad_diff = (
        "--- a/calc_bad.py\n"
        "+++ b/calc_bad.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def is_staff(token: str) -> bool:\n"
        "-    return True\n"
        "+    return bool(token)\n"
    )
    poc_script = (
        "import calc\n"
        "if calc.is_admin('attacker'):\n"
        "    print('VULN_CONFIRMED')\n"
        "else:\n"
        "    print('VULN_MITIGATED')\n"
    )
    bad_poc_script = (
        "import calc_bad\n"
        "if calc_bad.is_staff('attacker'):\n"
        "    print('VULN_CONFIRMED')\n"
        "else:\n"
        "    print('VULN_MITIGATED')\n"
    )
    f_verified = CandidateFinding(
        finding_id="f-rb-ok",
        author_agent_id="h1",
        title="Auth bypass fixed",
        vulnerability_type="broken_access_control",
        cwe_id="CWE-287",
        severity="high",
        file_path="calc.py",
        line_start=1,
        line_end=2,
        critic_verdict="accepted",
        verification_tier="tier_b_script",
        fix_diff=good_diff,
        poc_script=poc_script,
    )
    f_failed = CandidateFinding(
        finding_id="f-rb-fail",
        author_agent_id="h1",
        title="=FORMULA_TITLE sk-proj-V27SecretToken999999",
        vulnerability_type="broken_access_control",
        cwe_id="CWE-287",
        severity="medium",
        file_path="calc_bad.py",
        line_start=1,
        line_end=2,
        critic_verdict="accepted",
        verification_tier="tier_b_script",
        fix_diff=bad_diff,
        poc_script=bad_poc_script,
    )
    await orch.board.add_finding(f_verified)
    await orch.board.add_finding(f_failed)

    # No live_verification staging configured; Red+Blue fallback runs via isolated runner factory.
    await orch._run_auto_patch_verification()
    assert captured_factory["docker_client_factory"] is orch_mod.create_docker_client
    pv = orch.repo_stats["patch_verification"]
    assert pv["f-rb-ok"]["patch_status"] == "patch_verified"
    assert pv["f-rb-fail"]["patch_status"] == "patch_failed"

    stored_ok = await orch.board.get_finding("f-rb-ok")
    assert stored_ok is not None
    assert stored_ok.verification_artifact is not None
    assert stored_ok.verification_artifact["patch_status"] == "patch_verified"

    task = {
        "id": "v27-report-task",
        "project_name": "V27 Demo",
        "engine_version": "v2",
        "engine_mode": "standard",
        "status": "completed",
        "generated_at": "2026-12-30T12:00:00+00:00",
    }
    report_findings = [
        f_verified.model_dump(),
        f_failed.model_dump(),
        {
            "id": "f-apply-err",
            "title": "Apply error patch",
            "severity": "low",
            "issue_domain": "security",
            "file_path": "calc.py",
            "line_start": 1,
            "verification_tier": "tier_c_static",
            "patch_status": "patch_apply_error",
        },
        {
            "id": "f-inconc",
            "title": "Inconclusive patch",
            "severity": "low",
            "issue_domain": "security",
            "file_path": "calc.py",
            "line_start": 1,
            "verification_tier": "tier_c_static",
            "finding_metadata": {"patch_verification": {"patch_status": "inconclusive"}},
        },
    ]

    # HTML v2 badges + offline CSP + redaction
    html_doc = generate_interactive_html_report(
        task,
        report_findings,
        repo_stats=orch.repo_stats,
        audit_domain="security",
        locale="en-US",
    )
    _assert_offline_csp_safe(html_doc)
    assert "patch-badge patch-verified" in html_doc
    assert "patch-badge patch-failed" in html_doc
    assert "patch_verified" in html_doc
    assert "patch_failed" in html_doc
    assert "patch_apply_error" in html_doc
    assert "inconclusive" in html_doc
    assert "sk-proj-V27SecretToken999999" not in html_doc

    # PDF v2 Jinja2 template badge
    pdf_ctx = ReportGenerator._build_agent_publication_context(
        task,
        report_findings,
        project="V27 Demo",
        repo_stats=orch.repo_stats,
        locale="en-US",
        audit_domain="security",
    )
    pdf_html = Template(ReportGenerator._PUBLICATION_TEMPLATE).render(**pdf_ctx)
    assert "patch-badge patch-verified" in pdf_html
    assert "patch-badge patch-failed" in pdf_html
    assert "patch_apply_error" in pdf_html
    assert "inconclusive" in pdf_html
    assert "sk-proj-V27SecretToken999999" not in pdf_html

    # CSV patch_status column + formula injection neutralization + redaction
    csv_bytes = build_findings_csv(report_findings, repo_stats=orch.repo_stats, locale="en-US")
    assert csv_bytes.startswith(b"\xef\xbb\xbf")
    assert b"sk-proj-V27SecretToken999999" not in csv_bytes
    rows = list(csv.reader(io.StringIO(csv_bytes.decode("utf-8-sig"))))
    assert rows[0][15] == "patch_status"
    assert rows[1][15] == "patch_verified"
    assert rows[2][15] == "patch_failed"
    assert rows[2][4].startswith("'=FORMULA_TITLE")
    assert rows[3][15] == "patch_apply_error"
    assert rows[4][15] == "inconclusive"

    # Deliverable ZIP 06_remediation_tracker.csv & 07_fixes.patch header comment
    bundle = build_deliverable_zip(
        task=task,
        project_name="V27 Demo",
        active_findings=report_findings,
        repo_stats=orch.repo_stats,
        audit_domain="security",
        locale="en-US",
    )
    with zipfile.ZipFile(io.BytesIO(bundle)) as zf:
        csv_in_zip = zf.read("06_remediation_tracker.csv").decode("utf-8-sig")
        assert "patch_status" in csv_in_zip
        assert "patch_verified" in csv_in_zip
        patch_in_zip = zf.read("07_fixes.patch").decode("utf-8")
        assert "# Verified patches: 1 | Unverified patches: 1" in patch_in_zip
        assert "# Finding: f-rb-ok | Patch Status: verified (patch_verified)" in patch_in_zip
        assert "# Finding: f-rb-fail | Patch Status: unverified (patch_failed)" in patch_in_zip


@pytest.mark.asyncio
async def test_auto_red_blue_skipped_without_host_exec_when_sandbox_disabled(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orch = _make_orch(tmp_path, audit_domain="security", use_sandbox=False)
    (orch.root / "calc.py").write_text("def ok():\n    return True\n", encoding="utf-8")
    cand = CandidateFinding(
        finding_id="f-no-sb",
        author_agent_id="h1",
        title="Needs sandbox",
        vulnerability_type="broken_access_control",
        cwe_id="CWE-287",
        severity="high",
        file_path="calc.py",
        line_start=1,
        line_end=2,
        critic_verdict="accepted",
        verification_tier="tier_b_script",
        fix_diff=(
            "--- a/calc.py\n+++ b/calc.py\n@@ -1,2 +1,2 @@\n def ok():\n-    return True\n+    return False\n"
        ),
        poc_script="print('VULN_CONFIRMED')\n",
    )
    await orch.board.add_finding(cand)

    def _forbid_call(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("auto_verify_top_patches must not run when sandbox is disabled")

    monkeypatch.setattr(orch_mod, "auto_verify_top_patches", _forbid_call)
    await orch._run_auto_patch_verification()
    assert "patch_verification" not in orch.repo_stats


@pytest.mark.asyncio
async def test_tier_a_poc_enters_script_red_blue_and_proxy_exec_detached(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import asyncio

    # _LoopBoundSandboxProxy exposes exec_detached iff underlying sandbox defines it.
    loop = asyncio.get_running_loop()

    class _SyncOnlySandbox:
        async def exec(self, cmd: str, timeout: float = 15.0) -> dict[str, Any]:
            return {"exit_code": 0, "stdout": cmd, "stderr": ""}

    class _DetachedAsyncSandbox(_SyncOnlySandbox):
        async def exec_detached(
            self,
            cmd: list[str] | str,
            workdir: str = "/workspace",
            env: dict[str, str] | None = None,
        ) -> str:
            return f"id:{workdir}:{env}"

    proxy_legacy = orch_mod._LoopBoundSandboxProxy(_SyncOnlySandbox(), loop)
    assert not hasattr(proxy_legacy, "exec_detached")
    proxy_det = orch_mod._LoopBoundSandboxProxy(_DetachedAsyncSandbox(), loop)
    assert callable(getattr(proxy_det, "exec_detached", None))
    assert (
        await asyncio.to_thread(
            proxy_det.exec_detached, "echo hi", workdir="/workspace", env={"PORT": "18080"}
        )
        == "id:/workspace:{'PORT': '18080'}"
    )

    # tier_a_poc findings must enter script Red+Blue patch verification end-to-end.
    orch = _make_orch(tmp_path, audit_domain="security", use_sandbox=True)
    real_auto_verify = orch_mod.auto_verify_top_patches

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

    monkeypatch.setattr(
        orch_mod,
        "auto_verify_top_patches",
        lambda *args, **kwargs: real_auto_verify(*args, runner=_local_test_runner, **kwargs),
    )
    (orch.root / "vuln.py").write_text("def check(x):\n    return True\n", encoding="utf-8")
    cand = CandidateFinding(
        finding_id="f-tier-a-poc",
        author_agent_id="h1",
        title="Tier A PoC finding",
        vulnerability_type="broken_access_control",
        cwe_id="CWE-287",
        severity="high",
        file_path="vuln.py",
        line_start=1,
        line_end=2,
        critic_verdict="accepted",
        verification_tier="tier_a_poc",
        fix_diff=(
            "--- a/vuln.py\n+++ b/vuln.py\n@@ -1,2 +1,2 @@\n"
            " def check(x):\n-    return True\n+    return x == 'ok'\n"
        ),
        poc_script=(
            "import vuln\n"
            "print('VULN_CONFIRMED' if vuln.check('bad') else 'VULN_MITIGATED')\n"
        ),
    )
    await orch.board.add_finding(cand)
    await orch._run_auto_patch_verification()
    assert orch.repo_stats["patch_verification"]["f-tier-a-poc"]["patch_status"] == "patch_verified"
