"""Unit tests for v13.1 Hunter/Verifier deduplication & RuoYi 7176001c FP closure."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from app.services.audit_engine.agents.orchestrator import (
    _collect_related_candidates,
    _is_verification_complete,
)
from app.services.audit_engine.agents.prompts import (
    CRITIC_SKEPTIC_ADDENDUM,
    CRITIC_SYSTEM_PROMPT,
)
from app.services.audit_engine.agents.slicer import (
    RiskWeightedSlicer,
    _disambiguate_slice_titles,
)
from app.services.audit_engine.blackboard import (
    AuditBlackboard,
    AuditSlice,
    CandidateFinding,
    EvidenceStep,
    canonical_cwe,
)
from app.services.audit_engine.tools.submissions import SubmitArtifactTool


def _ev(path: str, line: int, role: str = "sink", symbol: str = "sinkFn") -> EvidenceStep:
    return EvidenceStep(
        step=1,
        role=role,
        file_path=path,
        line_start=line,
        line_end=line,
        symbol=symbol,
        code_snippet="doDangerous(x);",
        explanation="reaches sink",
    )


def _cand(
    fid: str,
    *,
    title: str = "Issue",
    vuln_type: str = "code_injection",
    cwe_id: str | None = "CWE-94",
    file_path: str = "src/A.java",
    line_start: int = 30,
    symbol_name: str | None = "A.run",
    sink_path: str | None = None,
    sink_line: int | None = None,
) -> CandidateFinding:
    chain = [_ev(file_path, line_start, role="source", symbol="entry")]
    if sink_path:
        chain.append(
            EvidenceStep(
                step=2,
                role="sink",
                file_path=sink_path,
                line_start=sink_line or line_start,
                line_end=sink_line or line_start,
                symbol="invokeMethod",
                code_snippet="invokeMethod(target);",
                explanation="reflects method",
            )
        )
    else:
        chain[0] = _ev(file_path, line_start, role="sink", symbol="run")
    return CandidateFinding(
        finding_id=fid,
        author_agent_id="hunter-1",
        title=title,
        vulnerability_type=vuln_type,
        cwe_id=cwe_id,
        severity="medium",
        file_path=file_path,
        line_start=line_start,
        line_end=line_start,
        symbol_name=symbol_name,
        evidence_chain=chain,
    )


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        ("confirmed", True),
        ("inconclusive", True),
        ("needs_review", True),
        ("static_reviewed", True),
        ("live_confirmed", True),
        ("unreproducible", True),
        ("report_incomplete", True),
        ("rejected_fp", True),
        ("  INCONCLUSIVE ", True),
        (None, False),
        ("", False),
        ("pending", False),
        ("unverified", False),
    ],
)
def test_is_verification_complete_stops_resume_loops(status, expected):
    assert _is_verification_complete({"verification_status": status}) is expected


def test_collect_related_candidates_includes_same_sink_and_same_cwe():
    assigned = {
        "finding_id": "quartz-init",
        "file_path": "ruoyi-quartz/SysJobServiceImpl.java",
        "line_start": 40,
        "cwe_id": None,
        "title": "Startup load lacks whitelist (CWE-94)",
        "evidence_chain": [
            {"file_path": "ruoyi-quartz/SysJobServiceImpl.java", "line_start": 40},
            {"file_path": "ruoyi-quartz/JobInvokeUtil.java", "line_start": 53},
        ],
    }
    same_sink_other_file = {
        "finding_id": "quartz-invoke",
        "file_path": "ruoyi-quartz/SysJobController.java",
        "line_start": 141,
        "symbol_name": "addSave",
        "cwe_id": "CWE-94",
        "vulnerability_type": "rce",
        "title": "Job invokeTarget RCE",
        "critic_verdict": "downgraded",
        "evidence_chain": [
            {"file_path": "ruoyi-quartz/SysJobController.java", "line_start": 141},
            {"file_path": "ruoyi-quartz/JobInvokeUtil.java", "line_start": 58},
        ],
    }
    same_cwe_other_file = {
        "finding_id": "other-rce",
        "file_path": "other/Expr.java",
        "line_start": 12,
        "symbol_name": "eval",
        "cwe_id": "cwe-94",
        "vulnerability_type": "expression_injection",
        "title": "Eval",
        "critic_verdict": None,
        "evidence_chain": [{"file_path": "other/Expr.java", "line_start": 12}],
    }
    rejected = {
        "finding_id": "already-fp",
        "file_path": "ruoyi-quartz/SysJobServiceImpl.java",
        "line_start": 40,
        "cwe_id": "CWE-94",
        "critic_verdict": "rejected_fp",
        "evidence_chain": [],
    }
    unrelated = {
        "finding_id": "md5-weak",
        "file_path": "common/Md5Utils.java",
        "line_start": 17,
        "cwe_id": "CWE-327",
        "critic_verdict": "accepted",
        "evidence_chain": [{"file_path": "common/Md5Utils.java", "line_start": 17}],
    }
    related = _collect_related_candidates(
        [assigned, same_sink_other_file, same_cwe_other_file, rejected, unrelated],
        assigned_ids=["quartz-init"],
        files={"ruoyi-quartz/SysJobServiceImpl.java"},
        assigned_findings=[assigned],
    )
    assert [r["finding_id"] for r in related] == ["quartz-invoke", "other-rce"]


async def test_blackboard_canonical_cwe_symbol_and_cross_file_sink_dedup(tmp_path):
    assert canonical_cwe(None, "Missing @RequiresPermissions (CWE-862)") == "CWE-862"
    assert canonical_cwe("cwe-94", "Other") == "CWE-94"
    assert canonical_cwe(None, "No CWE here") is None

    board = AuditBlackboard("t-v131", tmp_path)
    first = _cand(
        "f1",
        title="Missing authz (CWE-862)",
        vuln_type="missing_authorization",
        cwe_id=None,
        file_path="SysMenuController.java",
        line_start=198,
        symbol_name="com.ruoyi.web.controller.system.SysMenuController#menuTreeData()",
    )
    second = _cand(
        "f2",
        title="Broken access control",
        vuln_type="broken_access_control",
        cwe_id="CWE-862",
        file_path="SysMenuController.java",
        line_start=198,
        symbol_name="SysMenuController.menuTreeData",
    )
    stored1 = await board.add_finding(first)
    stored2 = await board.add_finding(second)
    assert stored2.finding_id == stored1.finding_id

    # Cross-file same terminal sink should be flagged as possible_duplicate_of.
    job_a = _cand(
        "quartz-a",
        title="Quartz invokeTarget RCE",
        vuln_type="rce",
        cwe_id="CWE-94",
        file_path="ruoyi-quartz/SysJobController.java",
        line_start=141,
        symbol_name="SysJobController.addSave",
        sink_path="ruoyi-quartz/JobInvokeUtil.java",
        sink_line=53,
    )
    job_b = _cand(
        "quartz-b",
        title="Scheduler init invokeTarget (CWE-94)",
        vuln_type="reflection_injection",
        cwe_id=None,
        file_path="ruoyi-quartz/SysJobServiceImpl.java",
        line_start=40,
        symbol_name="SysJobServiceImpl.init",
        sink_path="ruoyi-quartz/JobInvokeUtil.java",
        sink_line=58,
    )
    await board.add_finding(job_a)
    assert await board.possible_duplicate_of(job_b) == "quartz-a"


async def test_submit_candidate_autofills_cwe_from_title(tmp_path):
    board = AuditBlackboard("t-autofill", tmp_path)

    class _FakeGate:
        def validate_aligned(self, finding):
            finding.hard_gate_passed = True
            return True, [], {}

    ctx = SimpleNamespace(
        role="hunter",
        agent_id="hunter-1",
        blackboard=board,
        hard_gate=_FakeGate(),
        includes_file=lambda _p: True,
        project_root=tmp_path,
    )
    tool = SubmitArtifactTool(ctx)
    payload = tool.args_model.model_validate(
        {
            "artifact_type": "candidate_finding",
            "payload": {
                "finding_id": "menu-authz",
                "title": "SysMenuController missing authz (CWE-862)",
                "vulnerability_type": "missing_authorization",
                "cwe_id": None,
                "severity": "low",
                "file_path": "SysMenuController.java",
                "line_start": 198,
                "line_end": 202,
                "symbol_name": "SysMenuController.menuTreeData",
                "evidence_chain": [
                    {
                        "step": 1,
                        "role": "sink",
                        "file_path": "SysMenuController.java",
                        "line_start": 198,
                        "line_end": 202,
                        "symbol": "menuTreeData",
                        "code_snippet": "return menuService.menuTreeData(userId);",
                        "explanation": "no permission check",
                    }
                ],
            },
        }
    )
    res = await tool.execute(payload)
    assert not res.is_error
    stored = await board.get_finding("menu-authz")
    assert stored is not None
    assert stored.cwe_id == "CWE-862"


def test_slicer_prunes_subset_call_chains_and_disambiguates_titles(tmp_path: Path):
    files = [
        "src/DemoOperateController.java",
        "src/ExcelUtil.java",
        "src/ReflectUtils.java",
        "src/SysJobController.java",
        "src/ISysJobService.java",
        "src/SysJobServiceImpl.java",
        "src/ScheduleUtils.java",
        "src/JobInvokeUtil.java",
    ]
    for rel in files:
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("class X {}\n", encoding="utf-8")

    class _FakeIndex:
        repo_root = tmp_path

        def get_repo_map(self, max_depth=0, top_risk_limit=0):
            return SimpleNamespace(
                total_symbols=10,
                frameworks=(),
                languages=("java",),
                high_risk_files=[
                    SimpleNamespace(
                        file_path=rel,
                        risk_score=0.2,
                        risk_tags=(),
                        is_test=False,
                    )
                    for rel in files
                ],
            )

        def file_paths(self):
            return set(files)

        def list_entrypoints(self, limit=0):
            return []

        def mybatis_mapper_interfaces(self):
            return []

    call_chains = [
        {
            "chain_id": "c-demo-2f",
            "hop_count": 3,
            "cwe_id": "CWE-94",
            "entrypoint_file": "src/DemoOperateController.java",
            "entrypoint_label": "importData",
            "files": ["src/DemoOperateController.java", "src/ExcelUtil.java"],
        },
        {
            "chain_id": "c-demo-3f",
            "hop_count": 4,
            "cwe_id": "CWE-94",
            "entrypoint_file": "src/DemoOperateController.java",
            "entrypoint_label": "importData",
            "files": [
                "src/DemoOperateController.java",
                "src/ExcelUtil.java",
                "src/ReflectUtils.java",
            ],
        },
        {
            "chain_id": "c-job-3f",
            "hop_count": 3,
            "cwe_id": "CWE-94",
            "entrypoint_file": "src/SysJobController.java",
            "entrypoint_label": "addSave",
            "files": [
                "src/SysJobController.java",
                "src/ISysJobService.java",
                "src/SysJobServiceImpl.java",
            ],
        },
        {
            "chain_id": "c-job-5f",
            "hop_count": 5,
            "cwe_id": "CWE-94",
            "entrypoint_file": "src/SysJobController.java",
            "entrypoint_label": "addSave",
            "files": [
                "src/SysJobController.java",
                "src/ISysJobService.java",
                "src/SysJobServiceImpl.java",
                "src/ScheduleUtils.java",
                "src/JobInvokeUtil.java",
            ],
        },
    ]
    slicer = RiskWeightedSlicer(audit_profile="standard")
    slices = slicer.plan(_FakeIndex(), [], call_chains=call_chains)
    chain_slices = [s for s in slices if s.slice_type == "call_chain"]
    # Only the 2 supersets survive (2f subset of 3f, 3f subset of 5f are pruned).
    assert len(chain_slices) == 2
    titles = [s.title for s in slices]
    assert len(titles) == len(set(titles))
    assert any("DemoOperateController -> ReflectUtils" in s.title for s in chain_slices)
    assert any("SysJobController -> JobInvokeUtil" in s.title for s in chain_slices)


def test_disambiguate_slice_titles_handles_identical_chunks():
    slices = [
        AuditSlice(
            slice_id="s1",
            slice_type="sink_family",
            title="Related sinks: ruoyi-common",
            priority="P1",
            target_files=["a/CookieUtils.java", "a/IpUtils.java", "a/LogUtils.java"],
        ),
        AuditSlice(
            slice_id="s2",
            slice_type="sink_family",
            title="Related sinks: ruoyi-common",
            priority="P2",
            target_files=["a/Md5Utils.java", "a/UUID.java"],
        ),
    ]
    _disambiguate_slice_titles(slices)
    assert slices[0].title == "Related sinks: ruoyi-common [1/2: CookieUtils, IpUtils…]"
    assert slices[1].title == "Related sinks: ruoyi-common [2/2: Md5Utils, UUID]"


def test_prompts_encode_four_ruoyi_fp_rules():
    for text in (CRITIC_SYSTEM_PROMPT, CRITIC_SKEPTIC_ADDENDUM):
        low = text.lower()
        assert "zero-caller" in low
        assert "allowoverwrite" in low
        assert "whitelist" in low
        assert "second-order" in low
