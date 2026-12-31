"""Tests for ShadowLens v14 Wave 14A zero-tolerance gates across hard gate, attack chains, and slicer."""

from __future__ import annotations

import sys
import types
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.services.audit_engine.agents.slicer import (
    MAX_UTILITY_DEMO_SLICES_STANDARD,
    RiskWeightedSlicer,
)
from app.services.audit_engine.attack_chain_composer import (
    compose_attack_chains,
    is_chain_live_confirmed,
)
from app.services.audit_engine.blackboard import (
    CandidateFinding,
    EvidenceStep,
    HardGateValidator,
    SastSignal,
)
from app.services.audit_engine.intelligence import CodeIndex


def _make_disk_finding(
    tmp_path: Path,
    *,
    finding_id: str = "f-1",
    rel_path: str = "app/config.py",
    code: str = "ALLOW_OVERWRITE = False\n",
) -> CandidateFinding:
    target = tmp_path / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(code, encoding="utf-8")
    first_line = code.splitlines()[0]
    return CandidateFinding(
        finding_id=finding_id,
        author_agent_id="hunter-1",
        title="Default overwrite enabled",
        vulnerability_type="misconfiguration",
        cwe_id="CWE-73",
        severity="high",
        file_path=rel_path,
        line_start=1,
        line_end=1,
        symbol_name=None,
        summary="Claims ALLOW_OVERWRITE is true by default.",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="sink",
                file_path=rel_path,
                line_start=1,
                line_end=1,
                symbol=None,
                code_snippet=first_line,
                explanation="Config line",
            )
        ],
    )


def _make_chain_finding(finding_id: str, **overrides) -> dict:
    base = {
        "finding_id": finding_id,
        "author_agent_id": "hunter-1",
        "title": f"Finding {finding_id}",
        "vulnerability_type": "sql_injection",
        "cwe_id": "CWE-89",
        "severity": "high",
        "file_path": f"mod_a/{finding_id}.py",
        "line_start": 10,
        "line_end": 12,
        "symbol_name": "run",
        "summary": "Touches sys_job table",
        "hard_gate_passed": True,
        "critic_verdict": "accepted",
        "verification_tier": "tier_c_static",
        "verification_status": "static_reviewed",
        "evidence_chain": [],
    }
    base.update(overrides)
    return base


def _signal(signal_id: str, file_path: str, severity: str = "medium") -> SastSignal:
    return SastSignal(
        signal_id=signal_id,
        tool_name="semgrep",
        rule_id="rule-1",
        cwe_id="CWE-79",
        severity=severity,
        file_path=file_path,
        line_start=1,
        line_end=1,
        message="signal",
        cluster_key=f"CWE-79:{file_path}",
    )


# ---------------------------------------------------------------------------
# 1. HardGateValidator + optional framework_truth hook
# ---------------------------------------------------------------------------


def test_hard_gate_default_unchanged_without_framework_truth(tmp_path: Path):
    finding = _make_disk_finding(tmp_path)
    passed, errors, _ = HardGateValidator(tmp_path).validate_aligned(finding)
    assert passed is True
    assert errors == []
    assert finding.hard_gate_passed is True
    assert finding.hard_gate_errors == []


def test_hard_gate_blocks_framework_truth_conflicts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    finding = _make_disk_finding(tmp_path)
    sentinel_truth = object()
    seen_args: list[tuple[object, object]] = []

    fake_mod = types.ModuleType("app.services.audit_engine.framework_truth")

    def fake_check(cand, truth):
        seen_args.append((cand, truth))
        return [
            SimpleNamespace(
                code="default_disabled_high_claim",
                severity="high",
                message="ALLOW_OVERWRITE defaults to false",
                file_path="app/config.py",
                line_start=1,
                expected_summary="false",
            )
        ]

    fake_mod.check_finding_against_truth = fake_check
    monkeypatch.setitem(sys.modules, "app.services.audit_engine.framework_truth", fake_mod)

    gate = HardGateValidator(tmp_path, framework_truth=sentinel_truth)
    passed, errors, _ = gate.validate_aligned(finding)
    assert seen_args == [(finding, sentinel_truth)]
    assert passed is False
    assert finding.hard_gate_passed is False
    assert len(errors) == 1
    assert "app/config.py:1" in errors[0]
    assert "default_disabled_high_claim" in errors[0]
    assert "ALLOW_OVERWRITE defaults to false" in errors[0]
    assert finding.hard_gate_errors == errors

    # Empty conflicts list keeps finding passing.
    fake_mod.check_finding_against_truth = lambda _cand, _truth: []
    passed_ok, errors_ok, _ = gate.validate_aligned(finding)
    assert passed_ok is True
    assert errors_ok == []


def test_hard_gate_ignores_missing_framework_truth_module_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    finding = _make_disk_finding(tmp_path)
    monkeypatch.setitem(sys.modules, "app.services.audit_engine.framework_truth", None)
    passed, errors, _ = HardGateValidator(tmp_path, framework_truth=object()).validate_aligned(
        finding
    )
    assert passed is True
    assert errors == []

    # Unrelated ImportError inside framework_truth must NOT be swallowed.
    broken_mod = types.ModuleType("app.services.audit_engine.framework_truth")

    def broken_check(_cand, _truth):
        raise ModuleNotFoundError("No module named 'some_real_dep'", name="some_real_dep")

    broken_mod.check_finding_against_truth = broken_check
    monkeypatch.setitem(sys.modules, "app.services.audit_engine.framework_truth", broken_mod)
    with pytest.raises(ModuleNotFoundError, match="some_real_dep"):
        HardGateValidator(tmp_path, framework_truth=object()).validate_aligned(finding)


# ---------------------------------------------------------------------------
# 2. AttackChainComposer Zero-Tolerance Live Confirmation
# ---------------------------------------------------------------------------


def test_is_chain_live_confirmed_strict_contract():
    assert (
        is_chain_live_confirmed({"live_verified": True, "verification_status": "confirmed"}) is True
    )
    assert (
        is_chain_live_confirmed({"live_verified": False, "verification_status": "confirmed"})
        is False
    )
    assert (
        is_chain_live_confirmed({"live_verified": True, "verification_status": "static_hypothesis"})
        is False
    )
    assert (
        is_chain_live_confirmed({"live_verified": 1, "verification_status": "confirmed"}) is False
    )
    assert is_chain_live_confirmed({"verification_status": "confirmed"}) is False


def test_compose_attack_chains_never_marks_static_chains_confirmed():
    sqli = _make_chain_finding(
        "f-sqli",
        cwe_id="CWE-89",
        vulnerability_type="sql_injection",
        file_path="mod_jobs/mapper.py",
        verification_tier="tier_a_poc",
        verification_status="confirmed",
    )
    rce = _make_chain_finding(
        "f-rce",
        cwe_id="CWE-78",
        vulnerability_type="command_injection",
        file_path="mod_jobs/runner.py",
        verification_tier="tier_b_script",
        verification_status="confirmed",
    )
    chains = compose_attack_chains([sqli, rce], output_language="en-US")
    assert len(chains) == 1
    chain = chains[0]
    assert chain["chain_confidence"] == "confirmed"
    assert chain["verification_status"] == "static_hypothesis"
    assert chain["live_verified"] is False
    assert chain["confidence"] == "hypothesis"
    assert is_chain_live_confirmed(chain) is False


def test_compose_attack_chains_excludes_unreproducible_and_truth_contradicted():
    valid_rce = _make_chain_finding(
        "f-rce",
        cwe_id="CWE-78",
        vulnerability_type="command_injection",
        file_path="mod_jobs/runner.py",
    )
    unrepro = _make_chain_finding(
        "f-unrepro",
        cwe_id="CWE-89",
        vulnerability_type="sql_injection",
        file_path="mod_jobs/a.py",
        verification_tier="unreproducible",
    )
    meta_conflict = _make_chain_finding(
        "f-conflict",
        cwe_id="CWE-89",
        vulnerability_type="sql_injection",
        file_path="mod_jobs/b.py",
        finding_metadata={"truth_conflicts": [{"code": "credential_mismatch"}]},
    )
    flag_contradicted = _make_chain_finding(
        "f-contradicted",
        cwe_id="CWE-89",
        vulnerability_type="sql_injection",
        file_path="mod_jobs/c.py",
        truth_contradicted=True,
    )
    rejected = _make_chain_finding(
        "f-fp",
        cwe_id="CWE-89",
        vulnerability_type="sql_injection",
        file_path="mod_jobs/d.py",
        critic_verdict="rejected_fp",
    )
    empty_conflict_ok = _make_chain_finding(
        "f-clean",
        cwe_id="CWE-89",
        vulnerability_type="sql_injection",
        file_path="mod_jobs/e.py",
        finding_metadata={"truth_conflicts": []},
    )

    chains = compose_attack_chains(
        [valid_rce, unrepro, meta_conflict, flag_contradicted, rejected, empty_conflict_ok]
    )
    assert len(chains) == 1
    assert chains[0]["finding_ids"] == ["f-clean", "f-rce"]


def test_compose_attack_chains_excludes_low_info_from_high_critical_and_preserves_valid_2hop():
    # High auth -> low sqli -> high rce (3-hop Critical contains low -> MUST be excluded),
    # and MUST NOT suppress valid 2-hop High auth -> High rce (Critical).
    auth = _make_chain_finding(
        "f-auth",
        cwe_id="CWE-287",
        vulnerability_type="auth_bypass",
        severity="high",
        file_path="mod_jobs/auth.py",
    )
    low_sqli = _make_chain_finding(
        "f-low-sqli",
        cwe_id="CWE-89",
        vulnerability_type="sql_injection",
        severity="low",
        file_path="mod_jobs/sql.py",
    )
    info_leak = _make_chain_finding(
        "f-info",
        cwe_id="CWE-200",
        vulnerability_type="info_leak",
        severity="info",
        file_path="mod_jobs/info.py",
    )
    rce = _make_chain_finding(
        "f-rce",
        cwe_id="CWE-78",
        vulnerability_type="command_injection",
        severity="high",
        file_path="mod_jobs/rce.py",
    )
    chains = compose_attack_chains([auth, low_sqli, info_leak, rce], output_language="en-US")
    assert chains
    for chain in chains:
        if chain["composite_severity"] in {"high", "critical"}:
            assert all(step["severity"] not in {"low", "info"} for step in chain["steps"])
        assert chain["verification_status"] == "static_hypothesis"
        assert chain["live_verified"] is False
        assert chain["confidence"] == "hypothesis"
    assert any(c["finding_ids"] == ["f-auth", "f-rce"] for c in chains)

    # Low auth_bypass + low file_write would inflate to High -> MUST be excluded.
    low_auth = _make_chain_finding(
        "f-la",
        cwe_id="CWE-287",
        vulnerability_type="auth_bypass",
        severity="low",
        file_path="mod_low/auth.py",
    )
    low_write = _make_chain_finding(
        "f-lw",
        cwe_id="CWE-434",
        vulnerability_type="file_upload",
        severity="low",
        file_path="mod_low/upload.py",
    )
    assert compose_attack_chains([low_auth, low_write]) == []

    # Candidate low-severity info_leak -> auth_bypass stays low (not High/Critical) -> allowed.
    cand_info = _make_chain_finding(
        "f-ci",
        cwe_id="CWE-200",
        vulnerability_type="info_leak",
        severity="info",
        file_path="mod_a/info.py",
        summary="no shared asset A",
        hard_gate_passed=False,
    )
    cand_auth = _make_chain_finding(
        "f-ca",
        cwe_id="CWE-287",
        vulnerability_type="auth_bypass",
        severity="low",
        file_path="mod_b/auth.py",
        summary="no shared asset B",
        hard_gate_passed=False,
    )
    low_chains = compose_attack_chains([cand_info, cand_auth])
    assert len(low_chains) == 1
    assert low_chains[0]["composite_severity"] == "low"
    assert low_chains[0]["verification_status"] == "static_hypothesis"
    assert low_chains[0]["live_verified"] is False


# ---------------------------------------------------------------------------
# 3. RiskWeightedSlicer truth_anomalies boost + utility/demo cap
# ---------------------------------------------------------------------------


def test_slicer_boosts_truth_anomalies_and_caps_pure_utility_in_standard_only(tmp_path: Path):
    files = {
        "mod_cfg/config/security.py": "ALLOW_OVERWRITE = False\n",
        "src/api/orders.py": "def orders_handler(request):\n    return request\n",
        "src/utils/a/helper.py": "def fmt_a(x):\n    return str(x)\n",
        "mod_u1/utils/helper.py": "def fmt_b(x):\n    return str(x)\n",
        "mod_d2/demo/sample.py": "def run_demo(x):\n    return x\n",
        "mod_e3/example/sample.py": "def run_example(x):\n    return x\n",
        "mod_u4/common/Md5Utils.java": "class Md5Utils {}\n",
    }
    for rel, content in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    # Medium signals give pure utility files P1 slices (matching RuoYi utility noise),
    # while src/api/orders.py is an entrypoint P1 slice and mod_cfg/config/security.py is a truth anomaly.
    signals = [
        _signal("sig-ua", "src/utils/a/helper.py", "medium"),
        _signal("sig-ub", "mod_u1/utils/helper.py", "medium"),
        _signal("sig-dc", "mod_d2/demo/sample.py", "medium"),
        _signal("sig-ed", "mod_e3/example/sample.py", "medium"),
        _signal("sig-md5", "mod_u4/common/Md5Utils.java", "medium"),
    ]

    with CodeIndex(tmp_path) as index:
        index.build()
        std_slices = RiskWeightedSlicer("standard").plan(
            index,
            signals,
            truth_anomalies=["mod_cfg/config/security.py"],
        )
        # Truth anomaly slice is promoted to P0 and sorted first.
        assert std_slices[0].priority == "P0"
        assert "mod_cfg/config/security.py" in std_slices[0].target_files

        # Entrypoint slice stays unpolluted by sibling src/utils and precedes all pure utility/demo slices.
        entry_idx = next(
            i for i, s in enumerate(std_slices) if "src/api/orders.py" in s.target_files
        )
        assert "src/utils/a/helper.py" not in std_slices[entry_idx].target_files
        util_indices = [
            i
            for i, s in enumerate(std_slices)
            if any(
                p in s.target_files
                for p in (
                    "src/utils/a/helper.py",
                    "mod_u1/utils/helper.py",
                    "mod_d2/demo/sample.py",
                    "mod_e3/example/sample.py",
                    "mod_u4/common/Md5Utils.java",
                )
            )
        ]
        assert len(util_indices) == 5
        assert entry_idx < min(util_indices)

        # Standard mode caps active pure utility/demo slices.
        util_slices = [std_slices[i] for i in util_indices]
        active_util = [s for s in util_slices if s.status == "pending"]
        skipped_util = [s for s in util_slices if s.status == "skipped_scope"]
        assert len(active_util) == MAX_UTILITY_DEMO_SLICES_STANDARD
        assert len(skipped_util) == len(util_slices) - MAX_UTILITY_DEMO_SLICES_STANDARD

        # Deep mode retains full coverage without capping utility/demo slices.
        deep_slices = RiskWeightedSlicer("deep").plan(
            index,
            signals,
            truth_anomalies=["mod_cfg/config/security.py"],
        )
        assert all(s.status == "pending" for s in deep_slices)


def test_slicer_does_not_cap_utility_when_no_attack_surface_or_when_high_risk(tmp_path: Path):
    for i in range(4):
        p = tmp_path / f"mod_u{i}/utils/helper.py"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f"def helper_{i}(x):\n    return x\n", encoding="utf-8")
    signals = [_signal(f"sig-{i}", f"mod_u{i}/utils/helper.py", "medium") for i in range(4)]

    with CodeIndex(tmp_path) as index:
        index.build()
        slices = RiskWeightedSlicer("standard").plan(index, signals)
        assert len(slices) == 4
        assert all(s.status == "pending" for s in slices)

    # Adding an entrypoint plus upgrading one utility file to high severity preserves the high-risk utility.
    api = tmp_path / "src/api/main.py"
    api.parent.mkdir(parents=True, exist_ok=True)
    api.write_text("def orders_handler(request):\n    return request\n", encoding="utf-8")
    signals_with_high = [*signals[:-1], _signal("sig-3-hi", "mod_u3/utils/helper.py", "high")]

    with CodeIndex(tmp_path) as index:
        index.build()
        slices = RiskWeightedSlicer("standard").plan(index, signals_with_high)
        by_file = {p: s for s in slices for p in s.target_files}
        assert by_file["mod_u3/utils/helper.py"].priority == "P0"
        assert by_file["mod_u3/utils/helper.py"].status == "pending"
        assert by_file["src/api/main.py"].status == "pending"
        low_util_statuses = [by_file[f"mod_u{i}/utils/helper.py"].status for i in range(3)]
        assert low_util_statuses.count("pending") == MAX_UTILITY_DEMO_SLICES_STANDARD
        assert low_util_statuses.count("skipped_scope") == 1
