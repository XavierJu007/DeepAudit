"""Unit tests for v23 multi-domain core support (security, quality, performance, all)."""

from __future__ import annotations

import sys
import types
from pathlib import Path

import pytest

from app.services.audit_engine.agents import prompts
from app.services.audit_engine.agents.slicer import RiskWeightedSlicer, _recon_priorities
from app.services.audit_engine.audit_domain import (
    classify_finding_domain,
    domain_includes,
    infer_domain_from_prompt_template,
    normalize_audit_domain,
    normalize_issue_domain,
)
from app.services.audit_engine.blackboard.hard_gate import HardGateValidator
from app.services.audit_engine.blackboard.models import CandidateFinding, EvidenceStep
from app.services.audit_engine.grounding import (
    CrossFileContext,
    evaluate_balanced_fp_gate,
)
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.recon_model import build_recon_model, format_recon_prompt_context
from app.services.init_templates import SYSTEM_PROMPT_TEMPLATES


class TestAuditDomainTaxonomy:
    def test_normalization_and_inclusion(self) -> None:
        assert normalize_audit_domain("QUALITY") == "quality"
        assert normalize_audit_domain("  performance ") == "performance"
        assert normalize_audit_domain("all") == "all"
        assert normalize_audit_domain("invalid") == "security"
        assert normalize_audit_domain(None, default="all") == "all"

        assert normalize_issue_domain("Quality") == "quality"
        assert normalize_issue_domain("all") == "security"
        assert normalize_issue_domain(123, default="performance") == "performance"

        assert domain_includes("security", "security") is True
        assert domain_includes("security", "quality") is False
        assert domain_includes("security", "performance") is False
        assert domain_includes("quality", "quality") is True
        assert domain_includes("quality", "performance") is False
        assert domain_includes("performance", "performance") is True
        assert domain_includes("all", "security") is True
        assert domain_includes("all", "quality") is True
        assert domain_includes("all", "performance") is True

    def test_infer_domain_from_builtin_templates(self) -> None:
        expected = {
            "默认代码审计": "all",
            "安全专项审计": "security",
            "性能优化审计": "performance",
            "代码质量审计": "quality",
        }
        seen = set()
        for tpl in SYSTEM_PROMPT_TEMPLATES:
            name = tpl["name"]
            want = expected[name]
            seen.add(name)
            assert infer_domain_from_prompt_template(name, tpl["content_zh"]) == want
            assert infer_domain_from_prompt_template(None, tpl["content_zh"]) == want
            assert infer_domain_from_prompt_template(None, tpl["content_en"]) == want
        assert seen == set(expected)

        assert infer_domain_from_prompt_template("Code Quality Review") == "quality"
        assert infer_domain_from_prompt_template("Performance Optimization") == "performance"
        assert infer_domain_from_prompt_template("Security Audit") == "security"
        assert infer_domain_from_prompt_template("", "") == "security"
        assert infer_domain_from_prompt_template("Custom Internal Checklist", "Check logs") == (
            "security"
        )

    def test_classify_finding_domain(self) -> None:
        assert classify_finding_domain({"issue_domain": "quality", "vulnerability_type": "sqli"}) == "quality"
        assert classify_finding_domain({"issue_domain": "security", "vulnerability_type": "god_class"}) == "security"
        assert classify_finding_domain({"vulnerability_type": "high_cyclomatic_complexity"}) == "quality"
        assert classify_finding_domain({"vulnerability_type": "n_plus_one_query"}) == "performance"
        assert classify_finding_domain({"vulnerability_type": "redos_pattern"}) == "performance"
        assert classify_finding_domain({"vulnerability_type": "sql_injection"}) == "security"
        assert classify_finding_domain({"vulnerability_type": "custom_issue"}, default_domain="quality") == "quality"

        implicit_perf = CandidateFinding(
            finding_id="f-1",
            author_agent_id="a-1",
            title="N+1 query",
            vulnerability_type="n_plus_one_query",
            severity="medium",
        )
        assert implicit_perf.issue_domain == "security"
        assert implicit_perf.domain_metrics is None
        assert classify_finding_domain(implicit_perf) == "performance"

        explicit_sec = CandidateFinding(
            finding_id="f-2",
            author_agent_id="a-1",
            title="SQLi",
            vulnerability_type="n_plus_one_query",
            issue_domain="security",
            severity="high",
        )
        assert classify_finding_domain(explicit_sec) == "security"


class TestHardGateDomainAwareness:
    def test_security_still_requires_evidence_chain(self, tmp_path: Path) -> None:
        target = tmp_path / "app.py"
        target.write_text("def run(x):\n    return eval(x)\n", encoding="utf-8")

        finding = CandidateFinding(
            finding_id="sec-1",
            author_agent_id="h-1",
            title="Eval injection",
            vulnerability_type="code_eval",
            severity="high",
            file_path="app.py",
            line_start=2,
            line_end=2,
            summary="Untrusted input passed to eval.",
            remediation_guide="Replace eval with safe dispatch map.",
        )
        passed, errors, _ = HardGateValidator(tmp_path).validate(finding)
        assert passed is False
        assert "Evidence chain is empty" in errors

    def test_quality_and_performance_skip_taint_chain_but_require_grounding_and_fix(
        self, tmp_path: Path
    ) -> None:
        target = tmp_path / "service.py"
        target.write_text(
            "def load_all(db, ids):\n    return [db.get(i) for i in ids]\n",
            encoding="utf-8",
        )

        # Valid quality finding with line_end omitted and fix_diff only.
        qual = CandidateFinding(
            finding_id="q-1",
            author_agent_id="h-1",
            title="Complex helper",
            vulnerability_type="high_cyclomatic_complexity",
            issue_domain="quality",
            domain_metrics={"cyclomatic_complexity": 16},
            severity="medium",
            file_path="service.py",
            line_start=1,
            summary="Function exceeds complexity budget and mixes IO with orchestration.",
            fix_diff="--- a/service.py\n+++ b/service.py\n@@ -1,1 +1,1 @@\n-def load_all(db, ids):\n+def load_all(db, ids):  # split helper",
        )
        passed, errors, _ = HardGateValidator(tmp_path).validate(qual)
        assert passed is True
        assert errors == []
        assert qual.grounding_status == "grounded"
        assert qual.code_context is not None

        # Valid performance finding with remediation_guide only (no CWE/taint/HTTP).
        perf = CandidateFinding(
            finding_id="p-1",
            author_agent_id="h-1",
            title="N+1 query in loop",
            vulnerability_type="n_plus_one_query",
            issue_domain="performance",
            domain_metrics={
                "bottleneck_kind": "db_round_trip",
                "complexity_before": "O(N) queries",
                "complexity_after": "O(1) batched query",
                "expected_gain": "reduces N round-trips to 1",
            },
            severity="high",
            file_path="service.py",
            line_start=2,
            line_end=2,
            summary="Executes one DB query per ID in a list comprehension.",
            remediation_guide="Batch lookups with db.get_many(ids).",
        )
        passed_p, errors_p, _ = HardGateValidator(tmp_path).validate(perf)
        assert passed_p is True
        assert errors_p == []

        # Missing summary and remediation/fix_diff fail.
        missing_fields = CandidateFinding(
            finding_id="q-2",
            author_agent_id="h-1",
            title="Bad",
            vulnerability_type="duplicate_code",
            issue_domain="quality",
            severity="low",
            file_path="service.py",
            line_start=1,
            line_end=1,
            summary="   ",
        )
        passed_m, errors_m, _ = HardGateValidator(tmp_path).validate(missing_fields)
        assert passed_m is False
        assert any("Summary/diagnosis" in err for err in errors_m)
        assert any("remediation_guide or fix_diff" in err for err in errors_m)

        # Invalid line_start fails.
        bad_line = CandidateFinding(
            finding_id="p-2",
            author_agent_id="h-1",
            title="OOB line",
            vulnerability_type="io_in_loop",
            issue_domain="performance",
            severity="medium",
            file_path="service.py",
            line_start=99,
            line_end=99,
            summary="Out of range.",
            remediation_guide="Fix line.",
        )
        passed_b, errors_b, _ = HardGateValidator(tmp_path).validate(bad_line)
        assert passed_b is False
        assert any("Primary location" in err for err in errors_b)
        assert bad_line.grounding_status == "ungrounded"

        # If evidence_chain IS supplied on quality/performance, fabricated snippets are still rejected.
        bad_snip = CandidateFinding(
            finding_id="q-3",
            author_agent_id="h-1",
            title="Fabricated snippet",
            vulnerability_type="resource_leak",
            issue_domain="quality",
            severity="medium",
            file_path="service.py",
            line_start=1,
            line_end=2,
            summary="Unclosed resource.",
            remediation_guide="Use context manager.",
            evidence_chain=[
                EvidenceStep(
                    step=1,
                    role="sink",
                    file_path="service.py",
                    line_start=1,
                    line_end=2,
                    code_snippet="completely_fake_call()",
                    explanation="fake",
                )
            ],
        )
        passed_s, errors_s, _ = HardGateValidator(tmp_path).validate(bad_snip)
        assert passed_s is False
        assert any("snippet does not match" in err for err in errors_s)


class TestBalancedFPGateDomains:
    def test_quality_and_performance_not_rejected_by_security_heuristics(self) -> None:
        test_ctx = CrossFileContext(file_path="tests/test_helper.py", is_test_or_dead_file=True)

        for domain in ("quality", "performance"):
            decision = evaluate_balanced_fp_gate(
                file_path="tests/test_helper.py",
                severity="high",
                reachability="unreachable_or_guarded",
                grounding_status="grounded",
                cross_file_ctx=test_ctx,
                issue_type=domain,
                vulnerability_type="sql_injection",
            )
            assert decision.verdict == "accepted"
            assert decision.status == "open"

            ungrounded = evaluate_balanced_fp_gate(
                file_path="app/svc.py",
                severity="high",
                grounding_status="ungrounded",
                issue_type=domain,
            )
            assert ungrounded.verdict == "needs_review"
            assert ungrounded.status == "needs_review"

            critic_rejected = evaluate_balanced_fp_gate(
                file_path="app/svc.py",
                severity="medium",
                critic_verdict="rejected_fp",
                counter_evidence=["app/svc.py:4 bounded loop of length 3"],
                issue_type=domain,
            )
            assert critic_rejected.verdict == "rejected_fp"
            assert critic_rejected.status == "false_positive"

    def test_security_fp_gate_unchanged(self) -> None:
        test_ctx = CrossFileContext(file_path="tests/test_auth.py", is_test_or_dead_file=True)
        sec_test = evaluate_balanced_fp_gate(
            file_path="tests/test_auth.py",
            severity="high",
            cross_file_ctx=test_ctx,
            issue_type="security",
        )
        assert sec_test.verdict == "rejected_fp"

        sec_guarded = evaluate_balanced_fp_gate(
            file_path="app/auth.py",
            severity="high",
            reachability="unreachable_or_guarded",
            issue_type="security",
        )
        assert sec_guarded.verdict == "rejected_fp"


class TestPromptSelection:
    def test_select_prompts_by_domain(self) -> None:
        assert (
            prompts.select_hunter_prompt("security", "entrypoint_module")
            is prompts.HUNTER_SYSTEM_PROMPTS["entrypoint_module"]
        )
        assert prompts.select_critic_prompt("security") is prompts.CRITIC_SYSTEM_PROMPT

        assert prompts.select_hunter_prompt("quality", "entrypoint_module") is (
            prompts.QUALITY_HUNTER_SYSTEM_PROMPT
        )
        assert prompts.select_critic_prompt("quality") is prompts.QUALITY_CRITIC_SYSTEM_PROMPT
        assert "nitpick" in prompts.QUALITY_CRITIC_SYSTEM_PROMPT.lower()

        assert prompts.select_hunter_prompt("performance", "entrypoint_module") is (
            prompts.PERFORMANCE_HUNTER_SYSTEM_PROMPT
        )
        assert prompts.select_critic_prompt("performance") is (
            prompts.PERFORMANCE_CRITIC_SYSTEM_PROMPT
        )
        assert "bottleneck_kind" in prompts.PERFORMANCE_CRITIC_SYSTEM_PROMPT

        all_hunter = prompts.select_hunter_prompt("all", "entrypoint_module")
        assert all_hunter.startswith(prompts.HUNTER_SYSTEM_PROMPTS["entrypoint_module"])
        assert prompts.ALL_DOMAIN_HUNTER_ADDENDUM in all_hunter

        all_critic = prompts.select_critic_prompt("all")
        assert all_critic.startswith(prompts.CRITIC_SYSTEM_PROMPT)
        assert "Multi-Domain Critic Evaluation" in all_critic

    def test_apply_prompt_template_guidance_domain_wording(self) -> None:
        sec = prompts.apply_prompt_template_guidance(
            prompts.HUNTER_SYSTEM_PROMPTS["entrypoint_module"], "Focus here", "Security"
        )
        assert "evidence_chain, HardGate" in sec

        qual = prompts.apply_prompt_template_guidance(
            prompts.QUALITY_HUNTER_SYSTEM_PROMPT,
            "Focus maintainability",
            "代码质量审计",
            audit_domain="quality",
        )
        assert "summary, remediation/fix_diff, HardGate" in qual
        assert "evidence_chain" not in qual.split("## Preset Audit Prompt Template", 1)[1]


class TestReconLazyHooksAndFormatting:
    def test_security_default_omits_non_security_hotspots(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / "app.py").write_text("def hello():\n    return 'ok'\n", encoding="utf-8")

        fake_q = types.ModuleType("app.services.audit_engine.quality_analyzer")
        called = {"q": 0, "p": 0}

        def _q(root: Path, *, max_files: int = 500):
            called["q"] += 1
            return {"hotspots": {"app.py": 88.0}}

        def _p(root: Path, *, max_files: int = 500):
            called["p"] += 1
            return {"hotspots": {"app.py": 72.0}}

        fake_q.analyze_code_quality = _q  # type: ignore[attr-defined]
        fake_p = types.ModuleType("app.services.audit_engine.performance_analyzer")
        fake_p.analyze_performance_hotspots = _p  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "app.services.audit_engine.quality_analyzer", fake_q)
        monkeypatch.setitem(sys.modules, "app.services.audit_engine.performance_analyzer", fake_p)

        sec_recon = build_recon_model(tmp_path)
        assert called == {"q": 0, "p": 0}
        assert "quality_hotspots" not in sec_recon
        assert "performance_hotspots" not in sec_recon
        sec_ctx = format_recon_prompt_context(sec_recon)
        assert "Code Quality Hotspots" not in sec_ctx
        assert "Performance Hotspots" not in sec_ctx

        all_recon = build_recon_model(tmp_path, audit_domain="all")
        assert called == {"q": 1, "p": 1}
        assert all_recon["quality_hotspots"]["hotspots"] == {"app.py": 88.0}
        assert all_recon["performance_hotspots"]["hotspots"] == {"app.py": 72.0}

    def test_missing_analyzer_modules_gracefully_return_empty_dict(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
        monkeypatch.setitem(sys.modules, "app.services.audit_engine.quality_analyzer", None)
        monkeypatch.setitem(sys.modules, "app.services.audit_engine.performance_analyzer", None)

        recon = build_recon_model(tmp_path, audit_domain="all")
        assert recon["quality_hotspots"] == {}
        assert recon["performance_hotspots"] == {}

    def test_recon_filtering_and_prompt_formatting(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / "pkg").mkdir()
        (tmp_path / "pkg" / "hot.py").write_text("x = 1\n", encoding="utf-8")
        (tmp_path / "pkg" / "skip.py").write_text("y = 2\n", encoding="utf-8")

        fake_q = types.ModuleType("app.services.audit_engine.quality_analyzer")
        fake_q.analyze_code_quality = lambda root, *, max_files=500: {  # type: ignore[attr-defined]
            "hotspots": {"pkg/hot.py": 91.5, "pkg/skip.py": 50.0},
            "metrics_summary": {
                "files_scanned": 2,
                "total_findings": 3,
                "max_cyclomatic_complexity": 18,
                "max_cognitive_complexity": 24,
                "clone_cluster_count": 1,
                "circular_dependency_count": 0,
            },
            "findings": [
                {"file_path": "pkg/hot.py", "rule_id": "qual-cc"},
                {"file_path": "pkg/skip.py", "rule_id": "qual-cc"},
            ],
        }
        fake_p = types.ModuleType("app.services.audit_engine.performance_analyzer")
        fake_p.analyze_performance_hotspots = lambda root, *, max_files=500: {  # type: ignore[attr-defined]
            "hotspots": {"pkg/hot.py": 77.2},
            "metrics_summary": {
                "files_scanned": 2,
                "total_findings": 1,
                "n_plus_one_count": 1,
                "blocking_async_count": 0,
                "redos_count": 0,
                "quadratic_count": 0,
            },
            "findings": [{"file_path": "pkg/hot.py", "rule_id": "perf-n-plus-one"}],
        }
        monkeypatch.setitem(sys.modules, "app.services.audit_engine.quality_analyzer", fake_q)
        monkeypatch.setitem(sys.modules, "app.services.audit_engine.performance_analyzer", fake_p)

        recon = build_recon_model(
            tmp_path, exclude_patterns=["pkg/skip.py"], audit_domain="all"
        )
        assert list(recon["quality_hotspots"]["hotspots"]) == ["pkg/hot.py"]
        assert len(recon["quality_hotspots"]["findings"]) == 1

        ctx = format_recon_prompt_context(recon, target_files=["pkg/hot.py"])
        assert "### Code Quality Hotspots" in ctx
        assert "Max CC: 18" in ctx
        assert "pkg/hot.py (score 91.5)" in ctx
        assert "### Performance Hotspots" in ctx
        assert "N+1: 1" in ctx
        assert "pkg/hot.py (score 77.2)" in ctx


class TestSlicerHotspotBoosting:
    def test_recon_priorities_respect_audit_domain(self) -> None:
        valid = {"a.py", "b.py", "c.py", "d.py"}
        recon = {
            "quality_hotspots": {"hotspots": {"a.py": 85.0, "b.py": 35.0}},
            "performance_hotspots": {"hotspots": {"c.py": 72.0, "d.py": 20.0}},
        }

        sec_p0, sec_p1, _ = _recon_priorities(recon, valid, audit_domain="security")
        assert sec_p0 == set()
        assert sec_p1 == set()

        q_p0, q_p1, _ = _recon_priorities(recon, valid, audit_domain="quality")
        assert q_p0 == {"a.py"}
        assert q_p1 == {"b.py"}

        p_p0, p_p1, _ = _recon_priorities(recon, valid, audit_domain="performance")
        assert p_p0 == {"c.py"}
        assert p_p1 == {"d.py"}

        all_p0, all_p1, _ = _recon_priorities(recon, valid, audit_domain="all")
        assert all_p0 == {"a.py", "c.py"}
        assert all_p1 == {"b.py", "d.py"}

    def test_risk_weighted_slicer_boosts_hotspot_slices(self, tmp_path: Path) -> None:
        # Use 5 files so non-security micro-repo single-slice coalescing (<=4 files) doesn't merge priorities.
        for name in ("hot_q.py", "warm_p.py", "cold.py", "extra_1.py", "extra_2.py"):
            (tmp_path / name).write_text(f"def {name[:-3]}():\n    return 1\n", encoding="utf-8")

        with CodeIndex(tmp_path) as index:
            index.build()
            recon = {
                "quality_hotspots": {"hotspots": {"hot_q.py": 90.0}},
                "performance_hotspots": {"hotspots": {"warm_p.py": 40.0}},
            }

            sec_slices = RiskWeightedSlicer("deep").plan(index, [], recon_model=recon)
            sec_prio = {f: s.priority for s in sec_slices for f in s.target_files}
            assert sec_prio["hot_q.py"] == "P2"
            assert sec_prio["warm_p.py"] == "P2"

            all_slices = RiskWeightedSlicer("deep", audit_domain="all").plan(
                index, [], recon_model=recon
            )
            all_prio = {f: s.priority for s in all_slices for f in s.target_files}
            assert all_prio["hot_q.py"] == "P0"
            assert all_prio["warm_p.py"] == "P1"
            assert all_prio["cold.py"] == "P2"

            override_slices = RiskWeightedSlicer("deep", audit_domain="security").plan(
                index, [], recon_model=recon, audit_domain="performance"
            )
            override_prio = {f: s.priority for s in override_slices for f in s.target_files}
            assert override_prio["hot_q.py"] == "P2"
            assert override_prio["warm_p.py"] == "P1"
