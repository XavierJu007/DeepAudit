"""End-to-end orchestrator routing tests for v23 audit_domain (security/quality/performance/all)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app.services.audit_engine.agents.orchestrator import AuditOrchestrator
from app.services.audit_engine.agents.prompts import (
    PERFORMANCE_CRITIC_SYSTEM_PROMPT,
    PERFORMANCE_HUNTER_SYSTEM_PROMPT,
    QUALITY_CRITIC_SYSTEM_PROMPT,
    QUALITY_HUNTER_SYSTEM_PROMPT,
    select_critic_prompt,
    select_hunter_prompt,
)
from app.services.audit_engine.blackboard import AuditBlackboard, CandidateFinding
from app.services.audit_engine.grounding import evaluate_balanced_fp_gate
from app.services.audit_engine.recon_model import build_recon_model


def _build_fixture_repo(root: Path) -> None:
    (root / "service.py").write_text(
        """\
import time

async def slow_handler(items, db):
    time.sleep(0.2)
    out = []
    for item in items:
        row = db.execute("SELECT * FROM users WHERE id = ?", (item,)).fetchone()
        out.append(row)
    try:
        return out
    except Exception:
        pass
""",
        encoding="utf-8",
    )


def test_recon_model_domain_scoping(tmp_path: Path) -> None:
    _build_fixture_repo(tmp_path)
    sec = build_recon_model(tmp_path, audit_domain="security")
    assert not sec.get("quality_hotspots")
    assert not sec.get("performance_hotspots")

    qual = build_recon_model(tmp_path, audit_domain="quality")
    assert qual.get("quality_hotspots")
    assert not qual.get("performance_hotspots")
    assert qual["quality_hotspots"]["findings"]

    perf = build_recon_model(tmp_path, audit_domain="performance")
    assert perf.get("performance_hotspots")
    assert not perf.get("quality_hotspots")
    assert perf["performance_hotspots"]["findings"]

    both = build_recon_model(tmp_path, audit_domain="all")
    assert both.get("quality_hotspots")
    assert both.get("performance_hotspots")


def test_prompt_selectors_and_fp_gate_domain_behavior() -> None:
    assert select_hunter_prompt("quality", "injection") == QUALITY_HUNTER_SYSTEM_PROMPT
    assert select_critic_prompt("quality") == QUALITY_CRITIC_SYSTEM_PROMPT
    assert select_hunter_prompt("performance", "auth") == PERFORMANCE_HUNTER_SYSTEM_PROMPT
    assert select_critic_prompt("performance") == PERFORMANCE_CRITIC_SYSTEM_PROMPT

    q_dec = evaluate_balanced_fp_gate(
        file_path="service.py",
        severity="medium",
        reachability="unreachable_or_guarded",
        grounding_status="grounded",
        critic_verdict="accepted",
        issue_type="quality",
    )
    assert q_dec.verdict == "accepted"

    p_dec = evaluate_balanced_fp_gate(
        file_path="service.py",
        severity="high",
        reachability="internal_unproven",
        grounding_status="grounded",
        critic_verdict="accepted",
        issue_type="performance",
    )
    assert p_dec.verdict == "accepted"

    s_dec = evaluate_balanced_fp_gate(
        file_path="service.py",
        severity="high",
        reachability="unreachable_or_guarded",
        grounding_status="grounded",
        critic_verdict="accepted",
        issue_type="security",
    )
    assert s_dec.verdict == "rejected_fp"


@pytest.mark.asyncio
@pytest.mark.parametrize("domain", ["quality", "performance"])
async def test_phase45_skips_docker_for_quality_and_performance(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    domain: str,
) -> None:
    def _boom(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Docker stack must NEVER be launched in quality/performance mode")

    monkeypatch.setattr(
        "app.services.audit_engine.agents.orchestrator.ManagedLiveStack",
        _boom,
    )
    orch = object.__new__(AuditOrchestrator)
    orch.cancel = asyncio.Event()
    orch.status = "running"
    orch.root = tmp_path
    orch.audit_domain = domain
    orch.repo_stats = {}
    orch.sandbox = object()
    orch._baseline_had_sandbox = True
    orch.config = SimpleNamespace(
        audit_domain=domain,
        live_verification={"mode": "managed_stack", "trigger_severities": ["critical", "high"]},
        auto_dual_proof=True,
    )
    orch.board = AuditBlackboard(f"t-{domain}", tmp_path)
    await orch.board.add_finding(
        CandidateFinding(
            finding_id=f"f-{domain}",
            author_agent_id="hunter-1",
            title=f"{domain} finding",
            vulnerability_type="n_plus_one_query" if domain == "performance" else "swallowed_exception",
            issue_domain=domain,  # type: ignore[arg-type]
            severity="high",
            file_path="service.py",
            line_start=4,
            line_end=6,
            summary="Real issue",
            remediation_guide="Fix it",
        )
    )
    await orch._run_blind_live_reproduction()
    await orch._run_auto_dual_proof()
    await orch._run_auto_patch_verification()
    assert orch.repo_stats["blind_live_reproduction"]["mode"] == "skipped"
    assert orch.repo_stats["blind_live_reproduction"]["attempted"] == 0
    assert "dual_proof_summary" not in orch.repo_stats
    assert "patch_verification" not in orch.repo_stats


@pytest.mark.asyncio
async def test_all_domain_filters_phase45_strictly_to_security_findings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_ids: list[str] = []

    async def _fake_repro(cand: Any, **kwargs: Any) -> Any:
        seen_ids.append(cand.finding_id)
        from app.services.audit_engine.blind_reproducer import BlindReproResult

        return BlindReproResult(verdict="env_error", mode="managed_stack", error="stub")

    class _FakeStack:
        runtime_credentials: dict[str, str] = {}
        runtime_notes = ""
        base_url = "http://app:8000"

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def start(self) -> None:
            pass

        async def close(self) -> None:
            pass

    monkeypatch.setattr("app.services.audit_engine.agents.orchestrator.ManagedLiveStack", _FakeStack)
    monkeypatch.setattr(
        "app.services.audit_engine.agents.orchestrator.detect_stack_blueprint",
        lambda *a, **kw: SimpleNamespace(language="python"),
    )
    monkeypatch.setattr(
        "app.services.audit_engine.agents.orchestrator.extract_route_matrix",
        lambda *a, **kw: {"routes": []},
    )
    monkeypatch.setattr(
        "app.services.audit_engine.agents.orchestrator.probe_live_authz_matrix",
        lambda *a, **kw: {"findings": []},
    )
    monkeypatch.setattr(
        "app.services.audit_engine.agents.orchestrator.provision_multirole_sessions",
        lambda *a, **kw: None,
    )
    monkeypatch.setattr(
        "app.services.audit_engine.agents.orchestrator.run_blind_reproduction_for_finding",
        _fake_repro,
    )

    orch = object.__new__(AuditOrchestrator)
    orch.cancel = asyncio.Event()
    orch.status = "running"
    orch.root = tmp_path
    orch.audit_domain = "all"
    orch.repo_stats = {}
    orch.gateway = SimpleNamespace(for_role=lambda role: None)
    orch.config = SimpleNamespace(
        task_id="t-all",
        project_id="p-all",
        audit_domain="all",
        output_language="zh-CN",
        live_verification={"mode": "managed_stack", "trigger_severities": ["critical", "high"]},
        reproducer_llm=object(),
        fallback_reproducer_llm=None,
    )
    orch.board = AuditBlackboard("t-all", tmp_path)
    orch._event = lambda *a, **kw: asyncio.sleep(0)  # type: ignore[assignment]
    orch._warn = lambda *a, **kw: asyncio.sleep(0)  # type: ignore[assignment]
    orch._refresh_live_confirmation_gate = lambda *a, **kw: None  # type: ignore[assignment]

    for fid, dom, vtype in [
        ("f-sec", "security", "sql_injection"),
        ("f-qual", "quality", "resource_leak"),
        ("f-perf", "performance", "n_plus_one_query"),
    ]:
        await orch.board.add_finding(
            CandidateFinding(
                finding_id=fid,
                author_agent_id="hunter-1",
                title=f"{dom} finding",
                vulnerability_type=vtype,
                issue_domain=dom,  # type: ignore[arg-type]
                severity="high",
                file_path="service.py",
                line_start=4,
                line_end=6,
                summary="Real issue",
                remediation_guide="Fix it",
            )
        )

    await orch._run_blind_live_reproduction()
    assert seen_ids == ["f-sec"]


def test_finding_input_and_hard_gate_accept_non_security_without_evidence_chain(
    tmp_path: Path,
) -> None:
    from pydantic import ValidationError

    from app.services.audit_engine.blackboard.hard_gate import HardGateValidator
    from app.services.audit_engine.tools.submissions import FindingInput

    (tmp_path / "svc.py").write_text(
        "def f():\n    try:\n        return 1\n    except Exception:\n        pass\n",
        encoding="utf-8",
    )
    q_in = FindingInput.model_validate(
        {
            "finding_id": "q-no-chain",
            "title": "Swallowed exception",
            "vulnerability_type": "swallowed_exception",
            "issue_domain": "quality",
            "severity": "medium",
            "file_path": "svc.py",
            "line_start": 4,
            "summary": "Exception silently ignored.",
            "remediation_guide": "Log or re-raise the exception.",
            "evidence_chain": [],
        }
    )
    assert q_in.evidence_chain == []

    p_in = FindingInput.model_validate(
        {
            "finding_id": "p-no-chain",
            "title": "N+1 query",
            "vulnerability_type": "n_plus_one_query",
            "issue_domain": "performance",
            "severity": "high",
            "file_path": "svc.py",
            "line_start": 1,
            "summary": "Query executed inside loop.",
            "remediation_guide": "Batch load records before the loop.",
            "evidence_chain": [],
        }
    )
    assert p_in.evidence_chain == []

    with pytest.raises(ValidationError):
        FindingInput.model_validate(
            {
                "finding_id": "s-no-chain",
                "title": "SQL injection",
                "vulnerability_type": "sql_injection",
                "issue_domain": "security",
                "severity": "high",
                "file_path": "svc.py",
                "line_start": 1,
                "summary": "Unsanitized SQL.",
                "evidence_chain": [],
            }
        )

    # HardGateValidator seeded with audit_domain="quality" passes omitted issue_domain.
    hg_qual = HardGateValidator(tmp_path, audit_domain="quality")
    omitted_cand = CandidateFinding(
        finding_id="q-omitted",
        author_agent_id="hunter-1",
        title="Maintenance hotspot",
        vulnerability_type="other",
        severity="medium",
        file_path="svc.py",
        line_start=4,
        summary="Silently drops errors hiding real bugs.",
        remediation_guide="Log with traceback or re-raise.",
        evidence_chain=[],
    )
    passed, errors, _ = hg_qual.validate_aligned(omitted_cand)
    assert passed is True, errors
    assert omitted_cand.issue_domain == "quality"

    hg_sec = HardGateValidator(tmp_path, audit_domain="security")
    sec_cand = CandidateFinding(
        finding_id="s-empty",
        author_agent_id="hunter-1",
        title="SQLi",
        vulnerability_type="sql_injection",
        severity="high",
        file_path="svc.py",
        line_start=1,
        summary="Bad SQL",
        evidence_chain=[],
    )
    sec_passed, sec_errors, _ = hg_sec.validate_aligned(sec_cand)
    assert sec_passed is False
    assert any("Evidence chain is empty" in e for e in sec_errors)


@pytest.mark.asyncio
async def test_assignments_accepts_empty_chain_for_quality_and_blocks_security(
    tmp_path: Path,
) -> None:
    from app.services.audit_engine.agents.assignments import _AssignedSubmission
    from app.services.audit_engine.blackboard import AuditSlice
    from app.services.audit_engine.blackboard.hard_gate import HardGateValidator
    from app.services.audit_engine.tools import AuditToolContext
    from app.services.audit_engine.tools.submissions import FindingInput, HunterSubmission

    (tmp_path / "svc.py").write_text("def f():\n    pass\n", encoding="utf-8")
    board = AuditBlackboard("t-assign", tmp_path)
    sl = AuditSlice(
        slice_id="s-1",
        title="svc",
        slice_type="business_logic",
        priority="P1",
        target_files=["svc.py"],
    )
    ctx_q = AuditToolContext(
        task_id="t-assign",
        agent_id="hunter-1",
        role="hunter",
        project_root=tmp_path,
        intelligence=SimpleNamespace(),  # type: ignore[arg-type]
        blackboard=board,
        hard_gate=HardGateValidator(tmp_path, audit_domain="quality"),
        in_scope_files={"svc.py"},
    )
    tool_q = _AssignedSubmission(ctx_q, sl, set())
    q_sub = HunterSubmission(
        artifact_type="candidate_finding",
        payload=FindingInput(
            finding_id="q-1",
            title="Empty function",
            vulnerability_type="code_smell",
            issue_domain="quality",
            severity="low",
            file_path="svc.py",
            line_start=1,
            summary="No-op function left in code.",
            remediation_guide="Remove or implement.",
            evidence_chain=[],
        ),
    )
    res_q = await tool_q.execute(q_sub)
    assert res_q.is_error is False, res_q.content

    ctx_s = AuditToolContext(
        task_id="t-assign",
        agent_id="hunter-2",
        role="hunter",
        project_root=tmp_path,
        intelligence=SimpleNamespace(),  # type: ignore[arg-type]
        blackboard=board,
        hard_gate=HardGateValidator(tmp_path, audit_domain="security"),
        in_scope_files={"svc.py"},
    )
    tool_s = _AssignedSubmission(ctx_s, sl, set())
    s_sub = HunterSubmission(
        artifact_type="candidate_finding",
        payload=FindingInput(
            finding_id="s-1",
            title="Missing chain",
            vulnerability_type="other",
            severity="high",
            file_path="svc.py",
            line_start=1,
            summary="Claimed vuln without chain.",
            evidence_chain=[],
        ),
    )
    res_s = await tool_s.execute(s_sub)
    assert res_s.is_error is True
    assert '"incomplete_chain"' in res_s.content


def test_slice_memory_partitions_fingerprints_by_audit_domain(tmp_path: Path) -> None:
    from app.services.audit_engine.slice_memory import (
        compute_auth_route_config_fingerprint,
        compute_slice_fingerprint,
    )

    f = tmp_path / "svc.py"
    f.write_text("x = 1\n", encoding="utf-8")
    hashes = {"svc.py": "abc123"}
    cfg_sec = compute_auth_route_config_fingerprint(
        tmp_path, {}, hashes, audit_profile="standard", audit_domain="security"
    )
    cfg_qual = compute_auth_route_config_fingerprint(
        tmp_path, {}, hashes, audit_profile="standard", audit_domain="quality"
    )
    assert cfg_sec != cfg_qual
    fp_sec = compute_slice_fingerprint(["svc.py"], hashes, {}, cfg_sec, audit_domain="security")
    fp_qual = compute_slice_fingerprint(["svc.py"], hashes, {}, cfg_qual, audit_domain="quality")
    fp_perf = compute_slice_fingerprint(["svc.py"], hashes, {}, cfg_sec, audit_domain="performance")
    assert len({fp_sec, fp_qual, fp_perf}) == 3


def test_dual_critic_restricted_to_security_findings() -> None:
    orch = object.__new__(AuditOrchestrator)
    orch.audit_domain = "all"
    orch.config = SimpleNamespace(dual_critic_high_severity=True, audit_domain="all")
    assert orch._should_use_dual_critic({"severity": "high", "issue_domain": "security"}) is True
    assert orch._should_use_dual_critic({"severity": "high", "issue_domain": "quality"}) is False
    assert (
        orch._should_use_dual_critic({"severity": "critical", "issue_domain": "performance"})
        is False
    )


def test_go_module_prefix_reads_bounded_prefix(tmp_path: Path) -> None:
    from app.services.audit_engine.quality_analyzer import _read_go_module_prefix

    (tmp_path / "go.mod").write_bytes(b"module example.com/bounded\n" + b"a" * 500_000)
    assert _read_go_module_prefix(tmp_path) == "example.com/bounded"
