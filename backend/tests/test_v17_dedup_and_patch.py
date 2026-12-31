"""ShadowLens v17 tests: root-cause dedup, truth SAST wiring, dual-critic retry & patch verify mode."""

from __future__ import annotations

import asyncio
import json
from contextlib import AsyncExitStack
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app.services.audit_engine import framework_truth as ft_mod
from app.services.audit_engine.agents import orchestrator as orch_mod
from app.services.audit_engine.agents.budget import AuditGateway
from app.services.audit_engine.agents.orchestrator import AuditOrchestrator
from app.services.audit_engine.agents.prompts import CRITIC_SYSTEM_PROMPT
from app.services.audit_engine.blackboard import (
    AuditBlackboard,
    CandidateFinding,
    EvidenceStep,
    SastSignal,
)
from app.services.audit_engine.blackboard.store import _normalized_kind
from app.services.audit_engine.blind_reproducer import BlindReproResult
from app.services.audit_engine.patch_auto_verifier import (
    PATCH_FAILED,
    PATCH_VERIFIED,
    _validate_and_apply_git_patch,
)
from app.services.audit_engine.pipeline import AgentTreeNodeRecord, AuditPipelineConfig
from app.services.audit_engine.runtime import TaskEventBus, TokenBudget
from app.services.audit_engine.sandbox.live_stack_deployer import StackBlueprint
from app.services.llm import LLMConfig, LLMProvider, LLMService


def _ev(
    file_path: str,
    line: int,
    *,
    step: int = 1,
    role: str = "sink",
    snippet: str = "dangerous(x)",
    explanation: str = "Unsanitized input reaches sink.",
) -> EvidenceStep:
    return EvidenceStep(
        step=step,
        role=role,
        file_path=file_path,
        line_start=line,
        line_end=line,
        symbol=None,
        code_snippet=snippet,
        explanation=explanation,
    )


def _cand(
    finding_id: str,
    *,
    vulnerability_type: str,
    cwe_id: str | None = "CWE-89",
    file_path: str = "src/SysReportMapper.xml",
    line_start: int = 68,
    symbol_name: str | None = None,
    title: str = "Report SQLi",
    evidence_chain: list[EvidenceStep] | None = None,
    verification_tier: str = "unverified",
    verification_status: str | None = None,
    critic_verdict: str | None = None,
    blind_repro: dict[str, Any] | None = None,
    verification_artifact: dict[str, Any] | None = None,
    poc_script: str | None = None,
) -> CandidateFinding:
    return CandidateFinding(
        finding_id=finding_id,
        author_agent_id="hunter-1",
        title=title,
        vulnerability_type=vulnerability_type,
        cwe_id=cwe_id,
        severity="high",
        file_path=file_path,
        line_start=line_start,
        line_end=line_start,
        symbol_name=symbol_name,
        evidence_chain=evidence_chain
        if evidence_chain is not None
        else [_ev(file_path, line_start)],
        verification_tier=verification_tier,
        verification_status=verification_status,
        critic_verdict=critic_verdict,
        blind_repro=blind_repro,
        verification_artifact=verification_artifact,
        poc_script=poc_script,
    )


# ---------------------------------------------------------------------------
# 1. Root-cause dedup & legacy snapshot compatibility (blackboard/store.py)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ruoyi_round4_parenthetical_and_alias_pairs_deduplicate(tmp_path: Path) -> None:
    board = AuditBlackboard("t-v17-dedup", tmp_path)

    # Pair 1: SysReportMapper.xml:68 (2nd-order SQLi parenthetical variance)
    sqli_a = _cand(
        "sqli-a",
        vulnerability_type="SQL Injection (second-order, MyBatis ${} interpolation)",
        cwe_id="CWE-89",
        file_path="ruoyi-system/src/main/resources/mapper/SysReportMapper.xml",
        line_start=68,
        symbol_name=None,
    )
    sqli_b = _cand(
        "sqli-b",
        vulnerability_type="SQL Injection (2nd-order, ORDER BY)",
        cwe_id="CWE-89",
        file_path="ruoyi-system/src/main/resources/mapper/SysReportMapper.xml",
        line_start=68,
        symbol_name=None,
        evidence_chain=[
            _ev(
                "ruoyi-system/src/main/java/SysReportController.java",
                22,
                step=1,
                role="source",
                snippet="req.getParameter('orderBy')",
            ),
            _ev(
                "ruoyi-system/src/main/resources/mapper/SysReportMapper.xml",
                68,
                step=2,
                role="sink",
                snippet="ORDER BY ${orderBy}",
            ),
        ],
    )
    res_a = await board.add_finding(sqli_a)
    res_b = await board.add_finding(sqli_b)
    assert res_b.finding_id == res_a.finding_id == "sqli-a"
    assert len(res_b.evidence_chain) == 2

    # Pair 2: view.html:46 (stored XSS variance)
    xss_a = _cand(
        "xss-a",
        vulnerability_type="XSS (Stored)",
        cwe_id="CWE-79",
        file_path="ruoyi-admin/src/main/resources/templates/view.html",
        line_start=46,
        symbol_name=None,
        title="Stored XSS in view.html",
    )
    xss_b = _cand(
        "xss-b",
        vulnerability_type="Stored Cross-Site Scripting (XSS)",
        cwe_id="CWE-79",
        file_path="ruoyi-admin/src/main/resources/templates/view.html",
        line_start=46,
        symbol_name=None,
        title="View template stored XSS",
    )
    res_xa = await board.add_finding(xss_a)
    res_xb = await board.add_finding(xss_b)
    assert res_xb.finding_id == res_xa.finding_id == "xss-a"

    # Full-width parentheticals also strip cleanly.
    sqli_fw = _cand(
        "sqli-fw",
        vulnerability_type="SQL Injection（二阶，ORDER BY）",
        cwe_id="CWE-89",
        file_path="ruoyi-system/src/main/resources/mapper/SysReportMapper.xml",
        line_start=68,
        symbol_name=None,
    )
    assert (await board.add_finding(sqli_fw)).finding_id == "sqli-a"

    snap = await board.to_snapshot()
    assert set(snap["findings"].keys()) == {"sqli-a", "xss-a"}


@pytest.mark.parametrize(
    ("vuln_type", "expected"),
    [
        ("second_order_sqli", "sql_injection"),
        ("second_order_sql_injection", "sql_injection"),
        ("2nd_order_sql_injection", "sql_injection"),
        ("2nd-order SQLi", "sql_injection"),
        ("SQL Injection (2nd-order, ORDER BY)", "sql_injection"),
        ("stored_xss", "xss"),
        ("dom_xss", "xss"),
        ("dom_based_xss", "xss"),
        ("dom_cross_site_scripting", "xss"),
        ("reflected_xss", "xss"),
        ("reflected_cross_site_scripting", "xss"),
        ("stored_cross_site_scripting", "xss"),
        ("XSS (Stored)", "xss"),
        ("xss_stored", "xss"),
        ("improper_cert_validation", "tls_verification"),
        ("ssl_verification_disabled", "tls_verification"),
        ("tls_verification_disabled", "tls_verification"),
        ("insecure_tls", "tls_verification"),
        ("permissive_cors", "cors_misconfiguration"),
        ("cors_misconfiguration", "cors_misconfiguration"),
        ("wildcard_cors", "cors_misconfiguration"),
        ("idor_insecure_direct_object_reference", "idor"),
        # Must remain distinct for existing v13 tests.
        ("sql_injection_http", "sql_injection_http"),
    ],
)
def test_normalized_kind_aliases_and_preserves_sql_injection_http(
    vuln_type: str, expected: str
) -> None:
    finding = _cand("f", vulnerability_type=vuln_type)
    assert _normalized_kind(finding) == expected


@pytest.mark.asyncio
async def test_add_finding_never_downgrades_live_verified_or_confirmed(tmp_path: Path) -> None:
    board = AuditBlackboard("t-v17-nodowngrade", tmp_path)
    verified = _cand(
        "f-live",
        vulnerability_type="XSS (Stored)",
        cwe_id="CWE-79",
        file_path="view.html",
        line_start=46,
        verification_tier="tier_a_live_verified",
        verification_status="live_confirmed",
        poc_script="GET /view?id=1",
        blind_repro={"verdict": "live_reproduced"},
        verification_artifact={"kind": "live_http", "not_executed": False},
    )
    await board.add_finding(verified)

    # Richer evidence chain collides on exact fingerprint with lower verification tier/status.
    richer_unverified = _cand(
        "f-dup-rich",
        vulnerability_type="Stored Cross-Site Scripting (XSS)",
        cwe_id="CWE-79",
        file_path="view.html",
        line_start=46,
        verification_tier="tier_c_static",
        verification_status="pending",
        evidence_chain=[
            _ev("controller.java", 10, step=1, role="source", snippet="body = req.body"),
            _ev("view.html", 46, step=2, role="sink", snippet="[(${body})]"),
        ],
    )
    merged = await board.add_finding(richer_unverified)
    assert merged.finding_id == "f-live"
    assert len(merged.evidence_chain) == 2
    assert merged.verification_tier == "tier_a_live_verified"
    assert merged.verification_status == "live_confirmed"
    assert merged.poc_script == "GET /view?id=1"
    assert merged.blind_repro == {"verdict": "live_reproduced"}
    assert merged.verification_artifact == {"kind": "live_http", "not_executed": False}

    # Same tier with confirmed status must not downgrade to pending.
    confirmed = _cand(
        "f-conf",
        vulnerability_type="SQL Injection",
        cwe_id="CWE-89",
        file_path="dao.py",
        line_start=12,
        verification_tier="tier_c_static",
        verification_status="confirmed",
    )
    await board.add_finding(confirmed)
    richer_pending = _cand(
        "f-conf-dup",
        vulnerability_type="SQL Injection (second-order)",
        cwe_id="CWE-89",
        file_path="dao.py",
        line_start=12,
        verification_tier="tier_c_static",
        verification_status="pending",
        evidence_chain=[
            _ev("api.py", 5, step=1, role="source", snippet="q = req.args['q']"),
            _ev("dao.py", 12, step=2, role="sink", snippet="db.execute(q)"),
        ],
    )
    merged_conf = await board.add_finding(richer_pending)
    assert merged_conf.finding_id == "f-conf"
    assert merged_conf.verification_status == "confirmed"


@pytest.mark.asyncio
async def test_from_snapshot_loads_pre_v17_duplicate_findings_without_error(tmp_path: Path) -> None:
    legacy_snapshot = {
        "version": 1,
        "task_id": "legacy-ruoyi",
        "findings": {
            "f-old-rejected": _cand(
                "f-old-rejected",
                vulnerability_type="SQL Injection (second-order, MyBatis ${} interpolation)",
                cwe_id="CWE-89",
                file_path="SysReportMapper.xml",
                line_start=68,
                critic_verdict="rejected_fp",
            ).model_dump(mode="json"),
            "f-old-verified": _cand(
                "f-old-verified",
                vulnerability_type="SQL Injection (2nd-order, ORDER BY)",
                cwe_id="CWE-89",
                file_path="SysReportMapper.xml",
                line_start=68,
                verification_tier="tier_a_live_verified",
                verification_status="live_confirmed",
                critic_verdict="accepted",
            ).model_dump(mode="json"),
        },
    }
    board = await AuditBlackboard.from_snapshot(legacy_snapshot, tmp_path)
    # Both legacy records load cleanly; future additions map to the verified non-rejected entry.
    assert set((await board.to_snapshot())["findings"].keys()) == {
        "f-old-rejected",
        "f-old-verified",
    }
    dup = _cand(
        "f-new-dup",
        vulnerability_type="second_order_sqli",
        cwe_id="CWE-89",
        file_path="SysReportMapper.xml",
        line_start=68,
    )
    assert (await board.add_finding(dup)).finding_id == "f-old-verified"

    # Structural key mismatch still fails closed.
    bad_snapshot = {
        "version": 1,
        "task_id": "bad",
        "findings": {"wrong-key": dup.model_dump(mode="json")},
    }
    with pytest.raises(ValueError, match="inconsistent finding IDs"):
        await AuditBlackboard.from_snapshot(bad_snapshot, tmp_path)


# ---------------------------------------------------------------------------
# 2. emit_truth_sast_signals wiring in orchestrator._baseline
# ---------------------------------------------------------------------------


def _make_baseline_orch(
    tmp_path: Path, *, target_files: list[str] | None = None
) -> AuditOrchestrator:
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    (repo / "server.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
    (repo / "other.go").write_text("package main\nfunc helper() {}\n", encoding="utf-8")
    cfg = AuditPipelineConfig(
        project_root=repo,
        task_id="t-v17-truth",
        use_sandbox=False,
        use_offline_vuln_db=False,
        enable_project_security_memory=False,
        target_files=target_files,
    )
    orch = AuditOrchestrator.__new__(AuditOrchestrator)
    orch.config = cfg
    orch.audit_domain = "security"
    orch.root = repo
    orch.task_dir = tmp_path / "task"
    orch.task_dir.mkdir(exist_ok=True)
    orch.board = AuditBlackboard(cfg.task_id, orch.task_dir)
    orch.cancel = asyncio.Event()
    orch.bus = TaskEventBus(cfg.task_id)
    orch.repo_stats = {}
    orch.warnings = []
    orch.p0_signals = set()
    orch.in_scope_files = None
    orch._effective_target_files = target_files
    orch.sandbox = None
    orch._owns_sandbox = False
    orch._baseline_had_sandbox = False
    orch.taint_ready = False
    orch.recon_model = None
    orch.baseline_completed = False
    orch._diff_scope = None
    orch.call_chains = []
    orch.phase = "baseline"
    orch.engine_overrides = {}
    orch.external_pack = SimpleNamespace(external_rules=lambda: [])

    async def _noop(*_a: Any, **_kw: Any) -> None:
        return None

    orch._sync_phase0_ux_stats = lambda: None
    orch._run_wave14b_analyzers = _noop
    orch._hydrate_project_security_memory = _noop
    orch._refresh_call_chains_and_summaries = _noop
    orch._save_orchestrator_checkpoint = _noop
    return orch


@pytest.mark.asyncio
async def test_baseline_wires_emit_truth_sast_signals_and_p0_priority(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    emitted = [
        SastSignal(
            signal_id="truth-echo-cors",
            tool_name="framework_truth",
            rule_id="truth-echo.cors.permissive_default",
            cwe_id="CWE-942",
            severity="high",
            file_path="server.go",
            line_start=1,
            line_end=1,
            message="Wildcard CORS AllowOrigins=['*']",
            cluster_key="CWE-942:server.go",
        ),
        SastSignal(
            signal_id="truth-crit",
            tool_name="framework_truth",
            rule_id="truth-critical",
            cwe_id="CWE-306",
            severity="critical",
            file_path="server.go",
            line_start=2,
            line_end=2,
            message="Unauth admin route",
            cluster_key="CWE-306:server.go",
        ),
        SastSignal(
            signal_id="truth-med",
            tool_name="framework_truth",
            rule_id="truth-medium",
            cwe_id="CWE-200",
            severity="medium",
            file_path="server.go",
            line_start=1,
            line_end=1,
            message="Medium notice",
            cluster_key="CWE-200:server.go",
        ),
        SastSignal(
            signal_id="truth-oos",
            tool_name="framework_truth",
            rule_id="truth-oos",
            cwe_id="CWE-942",
            severity="high",
            file_path="other.go",
            line_start=1,
            line_end=1,
            message="Out of scope signal",
            cluster_key="CWE-942:other.go",
        ),
    ]
    fake_truth = SimpleNamespace(to_public_dict=lambda: {"feature_flags": {}})
    monkeypatch.setattr(orch_mod, "extract_framework_truth", lambda _root: fake_truth)
    monkeypatch.setattr(ft_mod, "emit_truth_sast_signals", lambda _t: emitted, raising=False)

    scratch = tmp_path / "scratch"
    scratch.mkdir()
    orch = _make_baseline_orch(tmp_path, target_files=["server.go"])
    async with AsyncExitStack() as stack:
        await orch._baseline(stack, scratch)

    snap = await orch.board.to_snapshot()
    assert set(snap["signals"].keys()) == {"truth-echo-cors", "truth-crit", "truth-med"}
    assert orch.p0_signals == {"truth-echo-cors", "truth-crit"}


@pytest.mark.asyncio
async def test_baseline_handles_missing_emit_truth_sast_signals_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_truth = SimpleNamespace(to_public_dict=lambda: {"feature_flags": {}})
    monkeypatch.setattr(orch_mod, "extract_framework_truth", lambda _root: fake_truth)
    monkeypatch.delattr(ft_mod, "emit_truth_sast_signals", raising=False)

    scratch = tmp_path / "scratch"
    scratch.mkdir()
    orch = _make_baseline_orch(tmp_path)
    async with AsyncExitStack() as stack:
        await orch._baseline(stack, scratch)

    assert (await orch.board.to_snapshot())["signals"] == {}
    assert orch.p0_signals == set()


# ---------------------------------------------------------------------------
# 3. Dual-Critic transient retry before setting self.partial = True
# ---------------------------------------------------------------------------


class _ScriptedCriticLLM(LLMService):
    def __init__(self, script) -> None:
        self._config = LLMConfig(
            provider=LLMProvider.OPENAI,
            api_key="test-key",
            model="gpt-4o-mini",
            timeout=10,
            max_tokens=2048,
        )
        self._user_config = {}
        self.script = script
        self.call_count = 0

    async def chat_completion_stream(self, messages, **options):
        self.call_count += 1
        call_no = self.call_count
        response = self.script(call_no, messages)
        yield response


def _make_dual_critic_orch(tmp_path: Path, llm: LLMService) -> AuditOrchestrator:
    cfg = AuditPipelineConfig(
        project_root=tmp_path,
        task_id="t-v17-dual",
        dual_critic_high_severity=True,
    )
    orch = AuditOrchestrator.__new__(AuditOrchestrator)
    orch.config = cfg
    orch.root = tmp_path
    orch.task_dir = tmp_path / "task"
    orch.task_dir.mkdir(exist_ok=True)
    orch.board = AuditBlackboard(cfg.task_id, orch.task_dir)
    orch.cancel = asyncio.Event()
    orch.budget = TokenBudget(hard_token_cap=100_000)
    orch.gateway = AuditGateway(llm, orch.budget, cancel_event=orch.cancel)
    orch.bus = TaskEventBus(cfg.task_id)
    orch.root_node = AgentTreeNodeRecord(agent_id="orchestrator", role="orchestrator", name="root")
    orch.nodes = {"orchestrator": orch.root_node}
    orch.phase = "review"
    orch.partial = False
    orch.budget_limited = False
    orch.repo_stats = {}
    orch.warnings = []
    orch.intelligence = None
    orch.hard_gate = None
    orch.sandbox = None
    orch.custom_rules = None
    orch.taint_backend = None
    orch.taint_ready = False
    orch.in_scope_files = None
    orch.call_supergraph = None
    orch.tool_memo = None
    orch._secondary_critic_llm = None
    orch._localize_prompt = lambda p: p
    orch._gateway_for_adaptive_role = lambda *_a, **_kw: orch.gateway
    orch._should_arbitrate = lambda *_a, **_kw: (False, "")

    async def _warn(msg: str) -> None:
        orch.warnings.append(msg)

    orch._warn = _warn
    return orch


def _no_tool_done() -> dict[str, Any]:
    return {
        "type": "done",
        "content": "no tool call",
        "finish_reason": "stop",
        "tool_calls": [],
        "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7},
    }


def _submit_critic_done(finding_id: str, verdict: str = "accepted") -> dict[str, Any]:
    return {
        "type": "done",
        "content": "",
        "finish_reason": "tool_calls",
        "tool_calls": [
            {
                "id": "call-critic-1",
                "type": "function",
                "function": {
                    "name": "submit_artifact",
                    "arguments": json.dumps(
                        {
                            "artifact_type": "critic_review",
                            "payload": {
                                "finding_id": finding_id,
                                "verdict": verdict,
                                "confidence": 0.9,
                                "reasoning": "Verified on retry.",
                                "caller_checked": True,
                                "defense_checked": True,
                                "reachability": "external_proven",
                            },
                        }
                    ),
                },
            }
        ],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
    }


@pytest.mark.asyncio
async def test_dual_critic_retries_once_and_avoids_partial_on_recovery(tmp_path: Path) -> None:
    orch_ref: list[AuditOrchestrator] = []

    def _script(_call_no: int, _messages: list[dict[str, Any]]) -> dict[str, Any]:
        # Both initial critics exhaust retries without submitting critic_review.
        # Only once the fresh critic-retry-* node starts do we return a verdict.
        if orch_ref and any(aid.startswith("critic-retry-") for aid in orch_ref[0].nodes):
            return _submit_critic_done("f-dc-1", verdict="accepted")
        return _no_tool_done()

    llm = _ScriptedCriticLLM(_script)
    orch = _make_dual_critic_orch(tmp_path, llm)
    orch_ref.append(orch)
    cand = _cand("f-dc-1", vulnerability_type="sql_injection", file_path="app.py", line_start=10)
    await orch.board.add_finding(cand)
    snap = await orch.board.to_snapshot()

    updated = await orch._run_dual_critic(
        cand.model_dump(),
        {"finding": cand.model_dump()},
        snap,
        CRITIC_SYSTEM_PROMPT,
    )
    retry_nodes = [aid for aid in orch.nodes if aid.startswith("critic-retry-")]
    assert len(retry_nodes) == 1
    assert orch.partial is False
    assert updated is not None
    assert updated["critic_verdict"] == "accepted"


@pytest.mark.asyncio
async def test_dual_critic_double_fail_marks_partial_true(tmp_path: Path) -> None:
    llm = _ScriptedCriticLLM(lambda _call_no, _msgs: _no_tool_done())
    orch = _make_dual_critic_orch(tmp_path, llm)
    cand = _cand("f-dc-2", vulnerability_type="sql_injection", file_path="app.py", line_start=12)
    await orch.board.add_finding(cand)
    snap = await orch.board.to_snapshot()

    updated = await orch._run_dual_critic(
        cand.model_dump(),
        {"finding": cand.model_dump()},
        snap,
        CRITIC_SYSTEM_PROMPT,
    )
    retry_nodes = [aid for aid in orch.nodes if aid.startswith("critic-retry-")]
    assert len(retry_nodes) == 1
    assert updated is None
    assert orch.partial is True
    assert any("retry failed without verdict" in w for w in orch.warnings)


@pytest.mark.asyncio
async def test_dual_critic_skips_retry_when_cancelled_or_budget_limited(tmp_path: Path) -> None:
    for mode in ("cancel", "budget"):
        llm = _ScriptedCriticLLM(lambda _call_no, _msgs: _no_tool_done())
        orch = _make_dual_critic_orch(tmp_path, llm)
        if mode == "cancel":
            orch.cancel.set()
        else:
            orch.budget_limited = True
        cand = _cand(
            f"f-{mode}", vulnerability_type="sql_injection", file_path="app.py", line_start=5
        )
        await orch.board.add_finding(cand)
        snap = await orch.board.to_snapshot()

        res = await orch._run_dual_critic(
            cand.model_dump(),
            {"finding": cand.model_dump()},
            snap,
            CRITIC_SYSTEM_PROMPT,
        )
        assert res is None
        assert llm.call_count == 0
        assert orch.partial is False


# ---------------------------------------------------------------------------
# 4. patch_verify_mode=True forwarding in _run_auto_patch_verification
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("accepts_patch_verify_mode", [True, False])
async def test_auto_patch_verification_forwards_patch_verify_mode_by_signature(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    accepts_patch_verify_mode: bool,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    diff = "--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-VALUE = 1\n+VALUE = 2\n"
    seen: dict[str, Any] = {}

    class _FakeStack:
        def __init__(self, blueprint, project_root, *, task_id, allow_dependency_cache=False, **kw):
            self.base_url = "http://app:8000"
            self.runtime_credentials = {}
            self.runtime_notes = ""

        async def start(self) -> None:
            pass

        async def close(self) -> None:
            pass

    if accepts_patch_verify_mode:

        async def _fake_repro(
            finding_dict,
            *,
            transport,
            llm_service,
            config,
            project_root,
            runtime_credentials,
            runtime_notes,
            output_language,
            sessions,
            patch_verify_mode=False,
        ):
            seen["patch_verify_mode"] = patch_verify_mode
            return BlindReproResult(
                verdict="unreproducible_likely_fp",
                mode="managed_stack",
                evidence_summary="Patch blocked exploit",
                http_transcript=[{"status_code": 403}],
            )
    else:

        async def _fake_repro(
            finding_dict,
            *,
            transport,
            llm_service,
            config,
            project_root,
            runtime_credentials,
            runtime_notes,
            output_language,
            sessions,
        ):
            seen["called_without_kwarg"] = True
            return BlindReproResult(
                verdict="unreproducible_likely_fp",
                mode="managed_stack",
                evidence_summary="Patch blocked exploit",
                http_transcript=[{"status_code": 403}],
            )

    monkeypatch.setattr(
        orch_mod,
        "detect_stack_blueprint",
        lambda _root, **_kw: StackBlueprint(language="python", framework="fastapi"),
    )
    monkeypatch.setattr(orch_mod, "ManagedLiveStack", _FakeStack)
    monkeypatch.setattr(orch_mod, "provision_multirole_sessions", lambda *_a, **_kw: None)
    monkeypatch.setattr(orch_mod, "run_blind_reproduction_for_finding", _fake_repro)

    orch = AuditOrchestrator.__new__(AuditOrchestrator)
    orch.config = AuditPipelineConfig(project_root=repo, task_id="t-v17-pvm")
    orch.root = repo
    orch.cancel = asyncio.Event()
    orch.status = "completed"
    orch.phase = "verification"
    orch.repo_stats = {"blind_live_reproduction": {"mode": "managed_stack", "live_reproduced": 1}}
    orch.warnings = []
    orch.bus = TaskEventBus("t-v17-pvm")
    orch.board = AuditBlackboard("t-v17-pvm", tmp_path)
    orch.sandbox = None
    orch._baseline_had_sandbox = True
    orch.framework_truth = SimpleNamespace(frameworks=["fastapi"])
    orch._raw_route_matrix = {"routes": []}
    orch._live_cfg_last = SimpleNamespace(
        mode="managed_stack",
        max_steps_per_finding=6,
        enable_enrichment_retry=True,
        allow_dependency_cache=False,
        role_credentials=None,
        model_copy=lambda *, update: SimpleNamespace(
            mode="managed_stack",
            max_steps_per_finding=update["max_steps_per_finding"],
            enable_enrichment_retry=update["enable_enrichment_retry"],
            allow_dependency_cache=False,
            role_credentials=None,
        ),
    )
    orch._live_sessions = None
    orch._repro_llm = object()
    await orch.board.add_finding(
        CandidateFinding(
            finding_id="f-pv-1",
            author_agent_id="h1",
            title="Live confirmed bug",
            vulnerability_type="broken_access_control",
            severity="high",
            critic_verdict="accepted",
            verification_tier="tier_a_live_verified",
            file_path="app.py",
            fix_diff=diff,
        )
    )

    await orch._run_auto_patch_verification()
    if accepts_patch_verify_mode:
        assert seen == {"patch_verify_mode": True}
    else:
        assert seen == {"called_without_kwarg": True}


# ---------------------------------------------------------------------------
# 5. Safe unique-whitespace git apply fallback (patch_auto_verifier.py)
# ---------------------------------------------------------------------------


def test_patch_apply_unique_whitespace_fallback_accepts_unique_drift(tmp_path: Path) -> None:
    # Indentation drift: 4 spaces in file vs 2 spaces in diff.
    ws_indent = tmp_path / "ws_indent"
    ws_indent.mkdir()
    (ws_indent / "app.py").write_text(
        "def handler():\n    secret_query = raw_sql\n    return secret_query\n",
        encoding="utf-8",
    )
    diff_indent = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,3 +1,3 @@\n"
        " def handler():\n"
        "-  secret_query = raw_sql\n"
        "+  secret_query = safe_sql\n"
        "   return secret_query\n"
    )
    ok, msg = _validate_and_apply_git_patch(
        ws_indent,
        tmp_path / "indent.patch",
        diff_indent,
        timeout_seconds=10,
        tmp_home=tmp_path,
    )
    assert ok is True, msg
    assert "ignore-space-change" in msg
    assert "safe_sql" in (ws_indent / "app.py").read_text(encoding="utf-8")

    # Tab vs 4-space drift on unique removed line.
    ws_tab = tmp_path / "ws_tab"
    ws_tab.mkdir()
    (ws_tab / "app.py").write_text(
        "def handler():\n\tunique_call = bad()\n\treturn unique_call\n",
        encoding="utf-8",
    )
    diff_tab = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,3 +1,3 @@\n"
        " def handler():\n"
        "-    unique_call = bad()\n"
        "+    unique_call = good()\n"
        "     return unique_call\n"
    )
    ok_tab, msg_tab = _validate_and_apply_git_patch(
        ws_tab,
        tmp_path / "tab.patch",
        diff_tab,
        timeout_seconds=10,
        tmp_home=tmp_path,
    )
    assert ok_tab is True, msg_tab
    assert "good()" in (ws_tab / "app.py").read_text(encoding="utf-8")

    # CRLF file vs LF diff on unique removed line.
    ws_crlf = tmp_path / "ws_crlf"
    ws_crlf.mkdir()
    (ws_crlf / "app.py").write_bytes(
        b"def handler():\r\n    crlf_target = old()\r\n    return crlf_target\r\n"
    )
    diff_crlf = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,3 +1,3 @@\n"
        " def handler():\n"
        "-    crlf_target = old()\n"
        "+    crlf_target = new()\n"
        "     return crlf_target\n"
    )
    ok_crlf, msg_crlf = _validate_and_apply_git_patch(
        ws_crlf,
        tmp_path / "crlf.patch",
        diff_crlf,
        timeout_seconds=10,
        tmp_home=tmp_path,
    )
    assert ok_crlf is True, msg_crlf
    assert "new()" in (ws_crlf / "app.py").read_text(encoding="utf-8")


def test_patch_apply_unique_whitespace_fallback_rejects_ambiguous_or_unsafe(
    tmp_path: Path,
) -> None:
    # Duplicate removed line with indentation drift must be rejected.
    ws_dup = tmp_path / "ws_dup"
    ws_dup.mkdir()
    orig_dup = "def a():\n    x = 1\ndef b():\n    x = 1\n"
    (ws_dup / "app.py").write_text(orig_dup, encoding="utf-8")
    diff_dup = "--- a/app.py\n+++ b/app.py\n@@ -2,1 +2,1 @@\n-  x = 1\n+  x = 2\n"
    ok_dup, _msg_dup = _validate_and_apply_git_patch(
        ws_dup,
        tmp_path / "dup.patch",
        diff_dup,
        timeout_seconds=10,
        tmp_home=tmp_path,
    )
    assert ok_dup is False
    assert (ws_dup / "app.py").read_text(encoding="utf-8") == orig_dup

    # Blank removed line with indentation drift must be rejected.
    ws_blank = tmp_path / "ws_blank"
    ws_blank.mkdir()
    orig_blank = "def a():\n    \n    return 1\n"
    (ws_blank / "app.py").write_text(orig_blank, encoding="utf-8")
    diff_blank = "--- a/app.py\n+++ b/app.py\n@@ -1,3 +1,2 @@\n def a():\n-  \n   return 1\n"
    ok_blank, _msg_blank = _validate_and_apply_git_patch(
        ws_blank,
        tmp_path / "blank.patch",
        diff_blank,
        timeout_seconds=10,
        tmp_home=tmp_path,
    )
    assert ok_blank is False
    assert (ws_blank / "app.py").read_text(encoding="utf-8") == orig_blank

    # Pure insertion hunk with whitespace drift (no `-` anchor line) must be rejected.
    ws_ins = tmp_path / "ws_ins"
    ws_ins.mkdir()
    orig_ins = "def a():\n    return 1\n"
    (ws_ins / "app.py").write_text(orig_ins, encoding="utf-8")
    diff_ins = "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,3 @@\n def a():\n+  log()\n   return 1\n"
    ok_ins, _msg_ins = _validate_and_apply_git_patch(
        ws_ins,
        tmp_path / "ins.patch",
        diff_ins,
        timeout_seconds=10,
        tmp_home=tmp_path,
    )
    assert ok_ins is False
    assert (ws_ins / "app.py").read_text(encoding="utf-8") == orig_ins

    # Path traversal remains strictly rejected.
    diff_trav = "--- a/../escape.py\n+++ b/../escape.py\n@@ -1,1 +1,1 @@\n-a\n+b\n"
    ok_trav, _msg_trav = _validate_and_apply_git_patch(
        ws_dup,
        tmp_path / "trav.patch",
        diff_trav,
        timeout_seconds=10,
        tmp_home=tmp_path,
    )
    assert ok_trav is False


# ---------------------------------------------------------------------------
# 6. GPT-6.1 v17 audit regression tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_seed_offline_signals_uses_real_browser_rule_and_preserves_sandbox_baseline_stats(
    tmp_path: Path,
) -> None:
    orch = _make_baseline_orch(tmp_path)
    orch.config = AuditPipelineConfig(
        project_root=orch.root,
        task_id="t-v17-sandbox-seed",
        use_sandbox=True,
        use_offline_vuln_db=True,
    )
    orch._baseline_had_sandbox = True
    orch.repo_stats["baseline_sast"] = {
        "tools_executed": ["semgrep"],
        "tools_skipped": ["codeql"],
        "errors": [],
        "duration_ms": 432,
    }
    orch.recon_model = {
        "offline_hits": [
            {
                "pattern_id": "headless-browser-unvalidated-url-scheme",
                "file_path": "app/browser.py",
                "line": 15,
                "cwe_id": "CWE-22",
                "severity": "high",
                "title": "Headless browser navigation without HTTP(S) scheme allowlist",
                "snippet": "page.goto(url)",
            },
            {
                "pattern_id": "browser-file-uri-scheme",
                "file_path": "app/legacy.py",
                "line": 10,
                "cwe_id": "CWE-22",
                "severity": "high",
                "title": "Obsolete non-existent rule ID",
                "snippet": "page.goto(url)",
            },
        ]
    }

    added = await orch._seed_offline_signals(builtin_sinks=[])
    assert added == 1
    signals = (await orch.board.to_snapshot())["signals"]
    assert [s["rule_id"] for s in signals.values()] == ["headless-browser-unvalidated-url-scheme"]
    assert orch.repo_stats["baseline_sast"] == {
        "tools_executed": ["semgrep", "offline_vuln_db"],
        "tools_skipped": ["codeql"],
        "errors": [],
        "duration_ms": 432,
    }
    assert "skipped_reason" not in orch.repo_stats["baseline_sast"]

    # Adding another supplemental hit must not duplicate "offline_vuln_db" in tools_executed.
    orch.recon_model["offline_hits"].append(
        {
            "pattern_id": "template-xss-safe-filter",
            "file_path": "templates/index.html",
            "line": 8,
            "cwe_id": "CWE-79",
            "severity": "high",
            "title": "Unsafe template filter",
            "snippet": "{{ body | safe }}",
        }
    )
    assert await orch._seed_offline_signals(builtin_sinks=[]) == 1
    assert orch.repo_stats["baseline_sast"]["tools_executed"] == ["semgrep", "offline_vuln_db"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("statuses", "expected_status", "expected_after_blocked"),
    [
        ([401], PATCH_FAILED, None),
        ([404], PATCH_FAILED, None),
        ([429], PATCH_FAILED, None),
        ([401, 500], PATCH_FAILED, None),
        ([404, 429, 503], PATCH_FAILED, None),
        ([200, 401], PATCH_VERIFIED, True),
        ([403], PATCH_VERIFIED, True),
    ],
)
async def test_auto_patch_verification_rejects_401_404_429_5xx_unreproducible(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    statuses: list[int],
    expected_status: str,
    expected_after_blocked: bool | None,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    diff = "--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-VALUE = 1\n+VALUE = 2\n"

    class _FakeStack:
        def __init__(self, blueprint, project_root, *, task_id, **_kw):
            self.base_url = "http://app:8000"
            self.runtime_credentials = {}
            self.runtime_notes = ""

        async def start(self) -> None:
            pass

        async def close(self) -> None:
            pass

    async def _fake_repro(_finding_dict, **_kwargs):
        return BlindReproResult(
            verdict="unreproducible_likely_fp",
            mode="managed_stack",
            evidence_summary="Observed status after patch",
            http_transcript=[{"status_code": code} for code in statuses],
        )

    monkeypatch.setattr(
        orch_mod,
        "detect_stack_blueprint",
        lambda _root, **_kw: StackBlueprint(language="python", framework="fastapi"),
    )
    monkeypatch.setattr(orch_mod, "ManagedLiveStack", _FakeStack)
    monkeypatch.setattr(orch_mod, "provision_multirole_sessions", lambda *_a, **_kw: None)
    monkeypatch.setattr(orch_mod, "run_blind_reproduction_for_finding", _fake_repro)

    orch = AuditOrchestrator.__new__(AuditOrchestrator)
    orch.config = AuditPipelineConfig(project_root=repo, task_id="t-v17-status-guard")
    orch.root = repo
    orch.cancel = asyncio.Event()
    orch.status = "completed"
    orch.phase = "verification"
    orch.repo_stats = {"blind_live_reproduction": {"mode": "managed_stack", "live_reproduced": 1}}
    orch.warnings = []
    orch.bus = TaskEventBus("t-v17-status-guard")
    orch.board = AuditBlackboard("t-v17-status-guard", tmp_path)
    orch.sandbox = None
    orch._baseline_had_sandbox = True
    orch.framework_truth = SimpleNamespace(frameworks=["fastapi"])
    orch._raw_route_matrix = {"routes": []}
    orch._live_cfg_last = SimpleNamespace(
        mode="managed_stack",
        max_steps_per_finding=6,
        enable_enrichment_retry=True,
        allow_dependency_cache=False,
        role_credentials=None,
        model_copy=lambda *, update: SimpleNamespace(
            mode="managed_stack",
            max_steps_per_finding=update["max_steps_per_finding"],
            enable_enrichment_retry=update["enable_enrichment_retry"],
            allow_dependency_cache=False,
            role_credentials=None,
        ),
    )
    orch._live_sessions = None
    orch._repro_llm = object()
    await orch.board.add_finding(
        CandidateFinding(
            finding_id="f-guard-1",
            author_agent_id="h1",
            title="Live confirmed bug",
            vulnerability_type="broken_access_control",
            severity="high",
            critic_verdict="accepted",
            verification_tier="tier_a_live_verified",
            file_path="app.py",
            fix_diff=diff,
        )
    )

    await orch._run_auto_patch_verification()
    out = orch.repo_stats["patch_verification"]["f-guard-1"]
    assert out["patch_status"] == expected_status
    assert out["after_exploit_blocked"] is expected_after_blocked


def test_patch_apply_rejects_internal_whitespace_collision(tmp_path: Path) -> None:
    ws = tmp_path / "ws_internal_ws"
    ws.mkdir()
    orig = "def a():\n    foo = 1\ndef b():\n    foo  =  1\n    return foo\n"
    (ws / "app.py").write_text(orig, encoding="utf-8")
    # Context line uses drifted spacing so _validate_and_apply_git_patch enters ignore_space_change.
    diff = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -3,3 +3,3 @@\n"
        " def b():\n"
        "-    foo = 1\n"
        "+    foo = 2\n"
        "     return  foo\n"
    )
    ok, _msg = _validate_and_apply_git_patch(
        ws,
        tmp_path / "internal_ws.patch",
        diff,
        timeout_seconds=10,
        tmp_home=tmp_path,
    )
    assert ok is False
    assert (ws / "app.py").read_text(encoding="utf-8") == orig


@pytest.mark.asyncio
async def test_normalized_kind_separates_generic_bare_paren_types_by_cwe(tmp_path: Path) -> None:
    sqli = _cand(
        "f-inj-sql",
        vulnerability_type="Injection (SQL)",
        cwe_id="CWE-89",
        file_path="app.py",
        line_start=20,
        symbol_name="run_query",
        title="SQL injection",
    )
    cmdi = _cand(
        "f-inj-cmd",
        vulnerability_type="Injection (Command)",
        cwe_id="CWE-78",
        file_path="app.py",
        line_start=20,
        symbol_name="run_query",
        title="Command injection",
    )
    sqli_dup = _cand(
        "f-inj-sql-dup",
        vulnerability_type="Injection (SQL, second-order)",
        cwe_id="CWE-89",
        file_path="app.py",
        line_start=20,
        symbol_name="run_query",
        title="Second-order SQL injection",
    )
    assert _normalized_kind(sqli) == "cwe-89"
    assert _normalized_kind(cmdi) == "cwe-78"
    assert (
        _normalized_kind(
            _cand(
                "f-bypass-auth",
                vulnerability_type="Bypass (Auth)",
                cwe_id="CWE-862",
            )
        )
        == "cwe-862"
    )
    assert (
        _normalized_kind(
            _cand(
                "f-sql-paren",
                vulnerability_type="SQL Injection (second-order)",
                cwe_id="CWE-89",
            )
        )
        == "sql_injection"
    )
    assert (
        _normalized_kind(
            _cand(
                "f-xss-paren",
                vulnerability_type="XSS (Stored)",
                cwe_id="CWE-79",
            )
        )
        == "xss"
    )

    board = AuditBlackboard("t-v17-generic-cwe", tmp_path)
    saved_sql = await board.add_finding(sqli)
    saved_cmd = await board.add_finding(cmdi)
    saved_sql_dup = await board.add_finding(sqli_dup)
    assert saved_sql.finding_id == "f-inj-sql"
    assert saved_cmd.finding_id == "f-inj-cmd"
    assert saved_sql_dup.finding_id == "f-inj-sql"
    assert set((await board.to_snapshot())["findings"].keys()) == {"f-inj-sql", "f-inj-cmd"}


@pytest.mark.asyncio
async def test_add_finding_equal_tier_preserves_missing_verification_artifacts(
    tmp_path: Path,
) -> None:
    board = AuditBlackboard("t-v17-eq-tier", tmp_path)
    existing = _cand(
        "f-eq-1",
        vulnerability_type="XSS (Stored)",
        cwe_id="CWE-79",
        file_path="view.html",
        line_start=46,
        verification_tier="tier_a_live_verified",
        verification_status="live_confirmed",
        poc_script="GET /view?id=1",
        blind_repro={"verdict": "live_reproduced"},
        verification_artifact={"kind": "live_http"},
    ).model_copy(
        update={
            "poc_output": "HTTP 200 <script>alert(1)</script>",
            "reproduction_steps": ["Send GET /view?id=1"],
            "expected_observation": "Payload reflected unescaped",
        }
    )
    await board.add_finding(existing)

    # Replacement omits / blanks all artifact fields and uses a non-preserved status.
    replacement = _cand(
        "f-eq-1-dup",
        vulnerability_type="Stored Cross-Site Scripting (XSS)",
        cwe_id="CWE-79",
        file_path="view.html",
        line_start=46,
        verification_tier="tier_a_live_verified",
        verification_status="pending",
        poc_script="   ",
        blind_repro={},
        verification_artifact=None,
        evidence_chain=[
            _ev("controller.java", 10, step=1, role="source", snippet="body = req.body"),
            _ev("view.html", 46, step=2, role="sink", snippet="[(${body})]"),
        ],
    )
    merged = await board.add_finding(replacement)
    assert merged.finding_id == "f-eq-1"
    assert merged.verification_status == "live_confirmed"
    assert merged.poc_script == "GET /view?id=1"
    assert merged.poc_output == "HTTP 200 <script>alert(1)</script>"
    assert merged.reproduction_steps == ["Send GET /view?id=1"]
    assert merged.expected_observation == "Payload reflected unescaped"
    assert merged.verification_artifact == {"kind": "live_http"}
    assert merged.blind_repro == {"verdict": "live_reproduced"}

    # Equal tier + preserved status still keeps existing non-empty fields missing in replacement,
    # while letting explicit non-empty replacement values win.
    replacement_2 = _cand(
        "f-eq-1-dup-2",
        vulnerability_type="Stored Cross-Site Scripting (XSS)",
        cwe_id="CWE-79",
        file_path="view.html",
        line_start=46,
        verification_tier="tier_a_live_verified",
        verification_status="live_confirmed",
        poc_script="GET /view?id=2",
        evidence_chain=[
            _ev("filter.java", 5, step=1, role="source", snippet="raw = filter(req)"),
            _ev("controller.java", 10, step=2, role="propagator", snippet="body = raw"),
            _ev("view.html", 46, step=3, role="sink", snippet="[(${body})]"),
        ],
    )
    merged_2 = await board.add_finding(replacement_2)
    assert merged_2.poc_script == "GET /view?id=2"
    assert merged_2.poc_output == "HTTP 200 <script>alert(1)</script>"
    assert merged_2.reproduction_steps == ["Send GET /view?id=1"]
    assert merged_2.expected_observation == "Payload reflected unescaped"
    assert merged_2.verification_artifact == {"kind": "live_http"}
    assert merged_2.blind_repro == {"verdict": "live_reproduced"}
