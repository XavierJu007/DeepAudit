"""Tests for ShadowLens v24 engine speedup, tiered critic batching, and non-security fast path."""

from __future__ import annotations

from contextlib import AsyncExitStack
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from app.services.audit_engine.agents.orchestrator import (
    AuditOrchestrator,
    _should_fast_path_verifier,
)
from app.services.audit_engine.agents.prompts import (
    ARCHITECT_ALL_SYSTEM_PROMPT,
    ARCHITECT_PERFORMANCE_SYSTEM_PROMPT,
    ARCHITECT_QUALITY_SYSTEM_PROMPT,
    ARCHITECT_SYSTEM_PROMPT,
    select_architect_prompt,
)
from app.services.audit_engine.agents.slicer import RiskWeightedSlicer
from app.services.audit_engine.blackboard import AuditBlackboard, CandidateFinding
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.pipeline import AgentTreeNodeRecord, AuditPipelineConfig
from app.services.audit_engine.recon_model import build_recon_model
from app.services.audit_engine.review_batcher import (
    effective_finding_domain,
    group_findings_for_critic,
)
from app.services.audit_engine.runtime import ModelRole
from app.services.llm.types import FatalLLMError


class _StubLLM:
    def __init__(self) -> None:
        self._user_config: dict = {"llmConfig": {"llmModel": "stub-model"}}
        self._masking_scope = None
        self.adapter_factory = None


def _make_orchestrator(
    tmp_path: Path,
    *,
    audit_domain: str = "security",
    use_sandbox: bool = False,
    enable_verifier: bool = True,
    enable_hybrid_joern: bool = False,
    streaming_pipeline: bool = False,
    output_language: str | None = "en-US",
    dual_critic_high_severity: bool = False,
) -> AuditOrchestrator:
    config = AuditPipelineConfig(
        task_id=f"v24-{audit_domain}",
        project_root=tmp_path,
        audit_profile="deep",
        audit_domain=audit_domain,
        use_sandbox=use_sandbox,
        enable_verifier=enable_verifier,
        enable_hybrid_joern=enable_hybrid_joern,
        streaming_pipeline=streaming_pipeline,
        output_language=output_language,
        dual_critic_high_severity=dual_critic_high_severity,
        max_concurrency=2,
        enable_project_security_memory=False,
    )
    orch = AuditOrchestrator(config, _StubLLM())  # type: ignore[arg-type]
    orch.board = AuditBlackboard(config.task_id, tmp_path)
    orch.task_dir = tmp_path / ".audit_task"
    orch.task_dir.mkdir(exist_ok=True)
    return orch


def _finding(
    finding_id: str,
    *,
    severity: str = "high",
    file_path: str = "app/a.py",
    slice_id: str = "slice-1",
    line_start: int = 1,
    issue_domain: str | None = None,
    vulnerability_type: str = "sql_injection",
    critic_verdict: str | None = None,
    verification_status: str | None = None,
    hard_gate_passed: bool = True,
) -> CandidateFinding:
    data: dict = {
        "finding_id": finding_id,
        "author_agent_id": "hunter-1",
        "slice_id": slice_id,
        "title": f"Finding {finding_id}",
        "vulnerability_type": vulnerability_type,
        "severity": severity,
        "file_path": file_path,
        "line_start": line_start,
        "line_end": line_start + 2,
        "summary": f"Summary for {finding_id}",
        "remediation_guide": "Fix it",
        "hard_gate_passed": hard_gate_passed,
        "critic_verdict": critic_verdict,
        "verification_status": verification_status,
    }
    if issue_domain is not None:
        data["issue_domain"] = issue_domain
    return CandidateFinding(**data)


def _write_micro_repo(root: Path, count: int = 3) -> None:
    files = {
        "main.py": (
            "import time\n\n"
            "async def handler(items, db):\n"
            "    time.sleep(0.1)\n"
            "    out = []\n"
            "    for item in items:\n"
            "        out.append(db.execute('SELECT * FROM t WHERE id = ?', (item,)).fetchone())\n"
            "    return out\n"
        ),
        "api/views.py": (
            "def list_users(db):\n"
            "    try:\n"
            "        return db.query('SELECT * FROM users')\n"
            "    except Exception:\n"
            "        pass\n"
        ),
        "lib/util.py": (
            "def nested(items):\n"
            "    out = []\n"
            "    for a in items:\n"
            "        for b in items:\n"
            "            if a == b:\n"
            "                out.append(a)\n"
            "    return out\n"
        ),
        "svc/worker.py": "def run_job(x):\n    return x + 1\n",
        "svc/cache.py": "CACHE = {}\ndef put(k, v):\n    CACHE[k] = v\n",
        "db/repo.py": "def fetch_all(conn):\n    return conn.execute('SELECT 1').fetchall()\n",
        "pkg/extra1.py": "def extra1(x):\n    return x\n",
    }
    for rel, content in list(files.items())[:count]:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


# ---------------------------------------------------------------------------
# 1. Domain-aware Architect prompts
# ---------------------------------------------------------------------------


def test_select_architect_prompt_per_domain() -> None:
    assert select_architect_prompt("security") == ARCHITECT_SYSTEM_PROMPT
    assert select_architect_prompt("unknown") == ARCHITECT_SYSTEM_PROMPT
    assert select_architect_prompt(None) == ARCHITECT_SYSTEM_PROMPT

    qual = select_architect_prompt("quality")
    assert qual == ARCHITECT_QUALITY_SYSTEM_PROMPT
    assert "quality_hotspots" in qual
    assert "Do NOT map security defenses" in qual
    assert "record_taint_spec" not in qual

    perf = select_architect_prompt("performance")
    assert perf == ARCHITECT_PERFORMANCE_SYSTEM_PROMPT
    assert "performance_hotspots" in perf
    assert "Do NOT map security defenses" in perf
    assert "record_taint_spec" not in perf

    all_prompt = select_architect_prompt("all")
    assert all_prompt == ARCHITECT_ALL_SYSTEM_PROMPT
    assert all_prompt.startswith(ARCHITECT_SYSTEM_PROMPT)
    assert "quality_hotspots" in all_prompt
    assert "performance_hotspots" in all_prompt


# ---------------------------------------------------------------------------
# 2. _baseline() skips security Phase 0/1 engines on quality/performance
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("domain", ["quality", "performance"])
async def test_baseline_skips_security_engines_for_non_security_domains(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    domain: str,
) -> None:
    _write_micro_repo(tmp_path, count=3)

    def _forbid(*args, **kwargs):
        raise AssertionError(f"Security step must not run for {domain} domain")

    monkeypatch.setattr(
        "app.services.audit_engine.agents.orchestrator.PersistentSandbox", _forbid
    )
    monkeypatch.setattr(
        "app.services.audit_engine.agents.orchestrator.SandboxImageRouter", _forbid
    )
    monkeypatch.setattr(
        "app.services.audit_engine.agents.orchestrator.run_host_static_fallback", _forbid
    )
    monkeypatch.setattr(
        "app.services.audit_engine.agents.orchestrator.extract_framework_truth", _forbid
    )
    monkeypatch.setattr(
        "app.services.audit_engine.agents.orchestrator.run_hybrid_joern_enrichment", _forbid
    )

    orch = _make_orchestrator(
        tmp_path,
        audit_domain=domain,
        use_sandbox=True,
        enable_hybrid_joern=True,
    )
    monkeypatch.setattr(orch, "_baseline_scans", _forbid)
    monkeypatch.setattr(orch, "_run_wave14b_analyzers", _forbid)
    monkeypatch.setattr(orch, "_refresh_call_chains_and_summaries", _forbid)

    scratch = tmp_path / ".scratch"
    scratch.mkdir()
    async with AsyncExitStack() as stack:
        await orch._baseline(stack, scratch)
        await orch._maybe_run_hybrid_joern()

    assert orch.sandbox is None
    assert orch.framework_truth is None
    assert orch.repo_stats["baseline_sast"] == {
        "tools_executed": [],
        "skipped_reason": f"Skipped security SAST for {domain} domain",
    }
    assert "coverage_ledger" in orch.repo_stats
    assert orch.call_supergraph is not None
    assert orch.recon_model is not None
    assert orch.repo_stats.get(f"{domain}_hotspots")
    assert orch.hard_gate.framework_truth is None
    assert orch.hard_gate.audit_domain == domain
    assert orch.shared_context_prefix
    assert orch.baseline_completed is True


# ---------------------------------------------------------------------------
# 3. _architect() prompt selection + micro-repo fast-path + slicer coalescing
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("domain", "expected_title_prefix"),
    [
        ("quality", "Code quality review: "),
        ("performance", "Performance review: "),
    ],
)
async def test_architect_micro_repo_fast_path_skips_llm(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    domain: str,
    expected_title_prefix: str,
) -> None:
    _write_micro_repo(tmp_path, count=3)
    orch = _make_orchestrator(tmp_path, audit_domain=domain)
    scratch = tmp_path / ".scratch"
    scratch.mkdir()
    async with AsyncExitStack() as stack:
        await orch._baseline(stack, scratch)
        called = False

        async def _fake_agent(*args, **kwargs):
            nonlocal called
            called = True

        monkeypatch.setattr(orch, "_agent", _fake_agent)
        saver = AsyncMock()
        monkeypatch.setattr(orch, "_save_orchestrator_checkpoint", saver)

        await orch._architect()

    assert not called
    assert orch.architect_completed is True
    assert orch.repo_stats["architect_fast_path"] == {
        "reason": "micro_repo_non_security",
        "indexed_files": 3,
    }
    assert 1 <= len(orch.slices) <= 2
    assert all(s.title.startswith(expected_title_prefix) for s in orch.slices)
    assert {f for s in orch.slices for f in s.target_files} == {
        "main.py",
        "api/views.py",
        "lib/util.py",
    }
    saver.assert_awaited_once_with("phase", "architect_complete")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("domain", "expected_prompt", "forbidden_task"),
    [
        ("quality", ARCHITECT_QUALITY_SYSTEM_PROMPT, "external inputs and defenses"),
        ("performance", ARCHITECT_PERFORMANCE_SYSTEM_PROMPT, "external inputs and defenses"),
        ("security", ARCHITECT_SYSTEM_PROMPT, None),
    ],
)
async def test_architect_uses_domain_prompt_and_task_text(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    domain: str,
    expected_prompt: str,
    forbidden_task: str | None,
) -> None:
    _write_micro_repo(tmp_path, count=7)
    orch = _make_orchestrator(tmp_path, audit_domain=domain, output_language=None)
    scratch = tmp_path / ".scratch"
    scratch.mkdir()
    captured: dict = {}

    async def _fake_agent(role, name, prompt, task, **kwargs):
        captured["role"] = role
        captured["prompt"] = prompt
        captured["task"] = task

    async with AsyncExitStack() as stack:
        await orch._baseline(stack, scratch)
        monkeypatch.setattr(orch, "_agent", _fake_agent)
        monkeypatch.setattr(orch, "_save_orchestrator_checkpoint", AsyncMock())
        await orch._architect()

    assert captured["role"] == ModelRole.ARCHITECT
    assert captured["prompt"] == expected_prompt
    if forbidden_task:
        assert forbidden_task not in captured["task"]["task"]
    else:
        assert "external inputs and defenses" in captured["task"]["task"]
    assert "architect_fast_path" not in orch.repo_stats


def test_slicer_coalesces_micro_repos_with_domain_titles(tmp_path: Path) -> None:
    _write_micro_repo(tmp_path, count=5)
    db = tmp_path / "idx.sqlite"
    with CodeIndex(tmp_path, db) as index:
        index.build()
        recon = build_recon_model(tmp_path, code_index=index, audit_domain="all")
        for domain, prefix in [
            ("quality", "Code quality review: "),
            ("performance", "Performance review: "),
        ]:
            slices = RiskWeightedSlicer("deep", audit_domain=domain).plan(
                index, [], recon_model=recon
            )
            assert 1 <= len(slices) <= 2
            seen: list[str] = []
            for sl in slices:
                assert sl.title.startswith(prefix)
                assert "SAST review" not in sl.title
                assert "Related sinks" not in sl.title
                assert "Entrypoints in" not in sl.title
                seen.extend(sl.target_files)
            assert len(seen) == len(set(seen)) == 5

    # Mixed-priority <=4 files and <=1000 LOC coalesce into 1 unified slice.
    tiny = tmp_path / "tiny"
    (tiny / "app").mkdir(parents=True)
    (tiny / "web").mkdir(parents=True)
    (tiny / "app" / "svc.py").write_text("def a():\n    return 1\n", encoding="utf-8")
    (tiny / "app" / "rep.py").write_text("def b():\n    return 2\n", encoding="utf-8")
    (tiny / "web" / "cli.ts").write_text("export const c = 3;\n", encoding="utf-8")
    tiny_db = tmp_path / "tiny.sqlite"
    with CodeIndex(tiny, tiny_db) as tiny_idx:
        tiny_idx.build()
        tiny_recon = {
            "quality_hotspots": {"hotspots": {"app/svc.py": 80.0, "web/cli.ts": 10.0}},
            "performance_hotspots": {"hotspots": {"app/svc.py": 80.0, "web/cli.ts": 10.0}},
        }
        for domain in ("quality", "performance"):
            tiny_slices = RiskWeightedSlicer("deep", audit_domain=domain).plan(
                tiny_idx, [], recon_model=tiny_recon
            )
            assert len(tiny_slices) == 1
            assert tiny_slices[0].priority == "P0"
            assert tiny_slices[0].target_files == ["app/rep.py", "app/svc.py", "web/cli.ts"]


# ---------------------------------------------------------------------------
# 4. Verifier fast-path across all 3 sites
# ---------------------------------------------------------------------------


def test_should_fast_path_verifier_predicate() -> None:
    assert _should_fast_path_verifier(
        {"severity": "high", "issue_domain": "quality", "critic_verdict": "accepted"},
        audit_domain="security",
    )
    assert _should_fast_path_verifier(
        {"severity": "critical", "issue_domain": "performance", "critic_verdict": "downgraded"},
        audit_domain="all",
    )
    assert _should_fast_path_verifier(
        {"severity": "high", "critic_verdict": "accepted"},
        audit_domain="quality",
    )
    assert _should_fast_path_verifier(
        {
            "severity": "high",
            "vulnerability_type": "n_plus_one_query",
            "critic_verdict": "accepted",
        },
        audit_domain="all",
    )
    assert not _should_fast_path_verifier(
        {
            "severity": "high",
            "issue_domain": "security",
            "vulnerability_type": "n_plus_one_query",
            "critic_verdict": "accepted",
        },
        audit_domain="quality",
    )
    assert not _should_fast_path_verifier(
        {"severity": "high", "issue_domain": "quality", "critic_verdict": "rejected_fp"},
        audit_domain="quality",
    )
    assert not _should_fast_path_verifier(
        {
            "severity": "high",
            "issue_domain": "quality",
            "critic_verdict": "accepted",
            "verification_status": "static_reviewed",
        },
        audit_domain="quality",
    )
    assert _should_fast_path_verifier(
        {"severity": "low", "issue_domain": "security", "critic_verdict": "accepted"},
        audit_domain="security",
    )
    assert not _should_fast_path_verifier(
        {"severity": "high", "issue_domain": "security", "critic_verdict": "accepted"},
        audit_domain="security",
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("domain", ["quality", "performance"])
async def test_verifier_fast_path_review_and_review_one_skip_sandbox(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    domain: str,
) -> None:
    orch = _make_orchestrator(tmp_path, audit_domain=domain, use_sandbox=True)
    f1 = _finding(
        f"{domain}-1",
        severity="high",
        issue_domain=domain,
        vulnerability_type="swallowed_exception" if domain == "quality" else "n_plus_one_query",
        critic_verdict="accepted",
    )
    f2 = _finding(
        f"{domain}-2",
        severity="critical",
        line_start=10,
        issue_domain=domain,
        vulnerability_type="resource_leak" if domain == "quality" else "blocking_io_in_async",
        critic_verdict="downgraded",
    )
    await orch.board.add_finding(f1)
    await orch.board.add_finding(f2)

    ensure_sandbox = AsyncMock(side_effect=AssertionError("Sandbox must not start"))
    agent_mock = AsyncMock(side_effect=AssertionError("Verifier LLM must not run"))
    monkeypatch.setattr(orch, "_ensure_verification_sandbox", ensure_sandbox)
    monkeypatch.setattr(orch, "_agent", agent_mock)
    monkeypatch.setattr(orch, "_save_orchestrator_checkpoint", AsyncMock())

    # Site 1: _review(verify=True)
    await orch._review(verify=True)
    snap = await orch.board.to_snapshot()
    for fid in (f1.finding_id, f2.finding_id):
        assert snap["findings"][fid]["verification_tier"] == "tier_c_static"
        assert snap["findings"][fid]["verification_status"] == "static_reviewed"
        assert snap["findings"][fid]["expected_observation"]
        assert snap["findings"][fid]["poc_output"] is None

    # Site 2: _review_one(..., verify=True)
    f3 = _finding(
        f"{domain}-3",
        severity="high",
        line_start=20,
        issue_domain=domain,
        critic_verdict="accepted",
    )
    await orch.board.add_finding(f3)
    res = await orch._review_one(f3.model_dump(), verify=True, candidate_tests={})
    assert res is not None
    assert res["verification_tier"] == "tier_c_static"
    assert res["verification_status"] == "static_reviewed"
    assert res["expected_observation"]
    ensure_sandbox.assert_not_awaited()
    agent_mock.assert_not_awaited()


# ---------------------------------------------------------------------------
# 5. Tiered Critic batching (batch + streaming) & fallback & budgets
# ---------------------------------------------------------------------------


def test_group_findings_for_critic_tiered_by_domain_and_slice() -> None:
    assert effective_finding_domain(
        {"issue_domain": "quality", "vulnerability_type": "sql_injection"},
        audit_domain="security",
    ) == "quality"
    assert effective_finding_domain(
        {"vulnerability_type": "n_plus_one_query"},
        audit_domain="all",
    ) == "performance"

    # Quality/Performance batch ALL severities (including critical/high) by slice_id up to 6.
    perf_findings = [
        {
            "finding_id": f"P{i}",
            "severity": "critical" if i % 2 == 0 else "high",
            "slice_id": "s-perf",
            "file_path": f"svc/f{i}.py",
            "issue_domain": "performance",
        }
        for i in range(7)
    ]
    perf_batches = group_findings_for_critic(
        perf_findings,
        dual_critic_high_severity=True,
        max_batch_size=6,
        audit_domain="performance",
    )
    assert [len(b) for b in perf_batches] == [6, 1]

    # Security isolates critical/high singletons and batches med/low/info by slice_id up to 6.
    sec_findings = [
        {"finding_id": "SC1", "severity": "critical", "slice_id": "s-sec", "file_path": "a.py"},
        {"finding_id": "SH1", "severity": "high", "slice_id": "s-sec", "file_path": "a.py"},
        *[
            {
                "finding_id": f"SM{i}",
                "severity": "medium",
                "slice_id": "s-sec",
                "file_path": f"m{i}.py",
            }
            for i in range(7)
        ],
        {"finding_id": "SL1", "severity": "low", "slice_id": "", "file_path": "./z.py"},
        {"finding_id": "SI1", "severity": "info", "slice_id": "", "file_path": "z.py"},
    ]
    sec_batches = group_findings_for_critic(
        sec_findings,
        dual_critic_high_severity=False,
        max_batch_size=6,
        audit_domain="security",
    )
    id_batches = [[f["finding_id"] for f in b] for b in sec_batches]
    assert ["SC1"] in id_batches
    assert ["SH1"] in id_batches
    assert ["SM0", "SM1", "SM2", "SM3", "SM4", "SM5"] in id_batches
    assert ["SM6"] in id_batches
    assert ["SL1", "SI1"] in id_batches

    # Explicit security finding in a quality run stays isolated when high/critical.
    mixed = [
        {
            "finding_id": "X-SEC",
            "severity": "high",
            "slice_id": "s1",
            "file_path": "a.py",
            "issue_domain": "security",
        },
        {
            "finding_id": "X-Q1",
            "severity": "high",
            "slice_id": "s1",
            "file_path": "a.py",
            "issue_domain": "quality",
        },
        {
            "finding_id": "X-Q2",
            "severity": "critical",
            "slice_id": "s1",
            "file_path": "b.py",
            "issue_domain": "quality",
        },
    ]
    mixed_batches = [
        [f["finding_id"] for f in b]
        for b in group_findings_for_critic(mixed, max_batch_size=6, audit_domain="quality")
    ]
    assert ["X-SEC"] in mixed_batches
    assert ["X-Q1", "X-Q2"] in mixed_batches


@pytest.mark.asyncio
async def test_hunters_streaming_critic_batches_and_fast_paths_verifier(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _write_micro_repo(tmp_path, count=2)
    orch = _make_orchestrator(
        tmp_path,
        audit_domain="quality",
        use_sandbox=True,
        enable_verifier=True,
        streaming_pipeline=True,
    )
    scratch = tmp_path / ".scratch"
    scratch.mkdir()
    async with AsyncExitStack() as stack:
        await orch._baseline(stack, scratch)
        from app.services.audit_engine.blackboard import AuditSlice

        s1 = AuditSlice(
            slice_id="s-q1",
            slice_type="entrypoint_module",
            title="Code quality review: root",
            priority="P0",
            target_files=["main.py"],
        )
        s2 = AuditSlice(
            slice_id="s-q2",
            slice_type="entrypoint_module",
            title="Code quality review: api",
            priority="P1",
            target_files=["api/views.py"],
        )
        orch.slices = [s1, s2]
        await orch.board.add_slice(s1)
        await orch.board.add_slice(s2)

        batch_calls: list[list[str]] = []
        single_calls: list[str] = []

        async def _fake_try_reuse(sl):
            return False

        async def _fake_build_task(snap, sl):
            return {}, 10, 0

        async def _fake_agent(role, name, prompt, task, **kwargs):
            sl = kwargs.get("slice_")
            if sl is not None and sl.slice_id == "s-q1":
                for i in range(3):
                    await orch.board.add_finding(
                        _finding(
                            f"q1-{i}",
                            severity="high",
                            file_path="main.py",
                            slice_id="s-q1",
                            line_start=1 + i * 20,
                            issue_domain="quality",
                            vulnerability_type="swallowed_exception",
                        )
                    )
                sl.status = "completed"
                await orch.board.add_slice(sl)
            elif sl is not None and sl.slice_id == "s-q2":
                await orch.board.add_finding(
                    _finding(
                        "q2-0",
                        severity="high",
                        file_path="api/views.py",
                        slice_id="s-q2",
                        issue_domain="quality",
                        vulnerability_type="resource_leak",
                    )
                )
                sl.status = "completed"
                await orch.board.add_slice(sl)

        async def _fake_batch(batch, *, candidate_tests):
            batch_calls.append([f["finding_id"] for f in batch])
            out = []
            for f in batch:
                async with orch.board._lock:
                    cand = orch.board._state.findings[f["finding_id"]]
                    cand.critic_verdict = "accepted"
                    out.append(cand.model_dump())
            return out

        async def _fake_one(finding, *, verify, candidate_tests):
            assert not verify
            single_calls.append(finding["finding_id"])
            async with orch.board._lock:
                cand = orch.board._state.findings[finding["finding_id"]]
                cand.critic_verdict = "accepted"
                return cand.model_dump()

        ensure_sandbox = AsyncMock(side_effect=AssertionError("Sandbox must not start"))
        monkeypatch.setattr(orch, "_try_reuse_slice_from_memory", _fake_try_reuse)
        monkeypatch.setattr(orch, "_build_hunter_task", _fake_build_task)
        monkeypatch.setattr(orch, "_agent", _fake_agent)
        monkeypatch.setattr(orch, "_review_critic_batch", _fake_batch)
        monkeypatch.setattr(orch, "_review_one", _fake_one)
        monkeypatch.setattr(orch, "_ensure_verification_sandbox", ensure_sandbox)
        monkeypatch.setattr(orch, "_save_orchestrator_checkpoint", AsyncMock())

        await orch._hunters(streaming=True)

    assert batch_calls == [["q1-0", "q1-1", "q1-2"]]
    assert single_calls == ["q2-0"]
    ensure_sandbox.assert_not_awaited()
    snap = await orch.board.to_snapshot()
    for fid in ("q1-0", "q1-1", "q1-2", "q2-0"):
        assert snap["findings"][fid]["verification_tier"] == "tier_c_static"
        assert snap["findings"][fid]["verification_status"] == "static_reviewed"


@pytest.mark.asyncio
async def test_review_critic_batch_fallback_on_partial_failure_and_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orch = _make_orchestrator(tmp_path, audit_domain="quality")
    f1 = _finding("f1", severity="high", slice_id="s1", line_start=1, issue_domain="quality")
    f2 = _finding("f2", severity="high", slice_id="s1", line_start=21, issue_domain="quality")
    await orch.board.add_finding(f1)
    await orch.board.add_finding(f2)

    captured_iters: list[int] = []
    fallback_ids: list[str] = []

    async def _partial_agent(role, name, prompt, task, **kwargs):
        captured_iters.append(kwargs["iterations"])
        async with orch.board._lock:
            orch.board._state.findings["f1"].critic_verdict = "accepted"

    async def _fake_review_one(finding, *, verify, candidate_tests):
        fallback_ids.append(finding["finding_id"])
        async with orch.board._lock:
            cand = orch.board._state.findings[finding["finding_id"]]
            cand.critic_verdict = "accepted"
            return cand.model_dump()

    monkeypatch.setattr(orch, "_agent", _partial_agent)
    monkeypatch.setattr(orch, "_review_one", _fake_review_one)
    monkeypatch.setattr(orch, "_should_arbitrate", lambda u, s: (False, ""))

    res = await orch._review_critic_batch([f1.model_dump(), f2.model_dump()], candidate_tests={})
    assert captured_iters == [12]  # max(12, 4 * 2) for quality
    assert fallback_ids == ["f2"]
    assert [r["critic_verdict"] for r in res] == ["accepted", "accepted"]

    # Recoverable timeout triggers fallback for every unreviewed finding in the batch.
    f3 = _finding("f3", severity="high", slice_id="s2", line_start=41, issue_domain="quality")
    f4 = _finding("f4", severity="high", slice_id="s2", line_start=61, issue_domain="quality")
    await orch.board.add_finding(f3)
    await orch.board.add_finding(f4)
    fallback_ids.clear()

    async def _timeout_agent(role, name, prompt, task, **kwargs):
        raise TimeoutError("critic batch timed out")

    monkeypatch.setattr(orch, "_agent", _timeout_agent)
    monkeypatch.setattr(orch, "_warn", AsyncMock())
    res2 = await orch._review_critic_batch([f3.model_dump(), f4.model_dump()], candidate_tests={})
    assert fallback_ids == ["f3", "f4"]
    assert [r["critic_verdict"] for r in res2] == ["accepted", "accepted"]

    # max_iterations node status with zero verdicts triggers fallback for all findings.
    f5 = _finding("f5", severity="high", slice_id="s3", line_start=81, issue_domain="quality")
    f6 = _finding("f6", severity="high", slice_id="s3", line_start=101, issue_domain="quality")
    await orch.board.add_finding(f5)
    await orch.board.add_finding(f6)
    fallback_ids.clear()

    async def _max_iter_agent(role, name, prompt, task, **kwargs):
        node = AgentTreeNodeRecord(
            agent_id="critic-max", role="critic", name="critic", status="max_iterations"
        )
        orch.nodes[node.agent_id] = node

    monkeypatch.setattr(orch, "_agent", _max_iter_agent)
    res3 = await orch._review_critic_batch([f5.model_dump(), f6.model_dump()], candidate_tests={})
    assert fallback_ids == ["f5", "f6"]
    assert [r["critic_verdict"] for r in res3] == ["accepted", "accepted"]

    # FatalLLMError must propagate instead of silently falling back.
    f7 = _finding("f7", severity="high", slice_id="s4", line_start=121, issue_domain="quality")
    f8 = _finding("f8", severity="high", slice_id="s4", line_start=141, issue_domain="quality")
    await orch.board.add_finding(f7)
    await orch.board.add_finding(f8)

    async def _fatal_agent(role, name, prompt, task, **kwargs):
        raise FatalLLMError("401 unauthorized")

    monkeypatch.setattr(orch, "_agent", _fatal_agent)
    with pytest.raises(FatalLLMError):
        await orch._review_critic_batch([f7.model_dump(), f8.model_dump()], candidate_tests={})


def test_critic_iteration_budgets_by_domain(tmp_path: Path) -> None:
    qual = _make_orchestrator(tmp_path, audit_domain="quality")
    perf = _make_orchestrator(tmp_path, audit_domain="performance")
    sec = _make_orchestrator(tmp_path, audit_domain="security")
    all_dom = _make_orchestrator(tmp_path, audit_domain="all")

    assert qual._critic_iteration_budget(["a"]) == 12
    assert qual._critic_iteration_budget(["a", "b", "c", "d"]) == 16
    assert perf._critic_iteration_budget(["a", "b", "c", "d", "e", "f"]) == 24
    assert sec._critic_iteration_budget(["a"]) == 30
    assert sec._critic_iteration_budget(["a", "b", "c", "d"]) == 60
    assert all_dom._critic_iteration_budget(["a", "b", "c"]) == 45
