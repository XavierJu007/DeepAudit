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
