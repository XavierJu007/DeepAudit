"""Wave 3A tests: Impact Cone v2, incremental diff audit, regression APIs, and stage wiring."""

from __future__ import annotations

import inspect
import subprocess
from collections import defaultdict
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.endpoints import agent_tasks
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import AgentFinding, AgentTask, AgentTaskStatus
from app.models.project import Project
from app.models.user import User
from app.models.v31_intelligence import AuditRegressionSnapshot
from app.services.audit_engine.agents.orchestrator import AuditOrchestrator
from app.services.audit_engine.agents.stages.live_verify_stage import (
    _classify_blind_oast_vuln_kind,
    _classify_native_verifier_kind,
    run_native_live_verification_for_finding,
    run_oast_live_verification_for_finding,
)
from app.services.audit_engine.agents.stages.phase0_recon import Phase0ReconMixin
from app.services.audit_engine.blackboard import AuditBlackboard, AuditSlice, CandidateFinding
from app.services.audit_engine.impact_cone import compute_impact_cone
from app.services.audit_engine.incremental_audit import (
    compare_task_findings_regression,
    compute_changed_files_from_git,
    compute_changed_files_from_trees,
    partition_incremental_slices,
    persist_regression_snapshot,
)
from app.services.audit_engine.native_live_verifier import NativeProofResult
from app.services.audit_engine.oast_canary_server import OastProofArtifact
from app.services.audit_engine.pipeline import AuditPipelineConfig
from app.services.audit_engine.sanitizer_bypass_prover import SanitizerProof
from app.services.llm.tiered_routing import KVCacheSavingsTracker, select_funnel_stage


def _sym(sid: str, name: str, file_path: str, line_start: int = 1, line_end: int = 10, kind: str = "function"):
    return SimpleNamespace(
        symbol_id=sid,
        name=name,
        qualified_name=name,
        file_path=file_path,
        line_start=line_start,
        line_end=line_end,
        kind=kind,
    )


def _edge(src: str, dst: str):
    return SimpleNamespace(src_id=src, dst_id=dst)


def _make_supergraph(symbols: list[Any], edges: list[tuple[str, str]] = ()):
    sym_map = {s.symbol_id: s for s in symbols}
    by_file: dict[str, list[str]] = defaultdict(list)
    for s in symbols:
        by_file[s.file_path].append(s.symbol_id)
    in_edges: dict[str, list[Any]] = defaultdict(list)
    out_edges: dict[str, list[Any]] = defaultdict(list)
    for src, dst in edges:
        e = _edge(src, dst)
        out_edges[src].append(e)
        in_edges[dst].append(e)
    return SimpleNamespace(
        symbols=sym_map,
        by_file=dict(by_file),
        in_edges=dict(in_edges),
        out_edges=dict(out_edges),
    )


# ---------------------------------------------------------------------------
# Impact Cone v2
# ---------------------------------------------------------------------------


def test_impact_cone_traverses_dispatch_and_closure_hops_and_truncates() -> None:
    sig = inspect.signature(compute_impact_cone)
    assert sig.parameters["max_files"].default == 500

    symbols = [
        _sym("ctrl", "handle", "app/controller.py", 1, 20),
        _sym("iface", "run", "app/interface.py", 1, 5),
        _sym("impl", "exec_sql", "app/impl_di.py", 1, 15),
        _sym("sink", "raw_query", "app/db_sink.py", 1, 10),
    ]
    sg = _make_supergraph(symbols, edges=[("ctrl", "iface")])
    v2_chain = {
        "chain_id": "ic-v2-1",
        "source_symbol_id": "ctrl",
        "sink_symbol_id": "sink",
        "hops": [{"symbol_id": "ctrl", "file_path": "app/controller.py"}],
        "dispatch_hops": [
            {
                "src_id": "iface",
                "dst_id": "impl",
                "edge_kind": "di_injection",
                "dst_file": "app/impl_di.py",
            }
        ],
        "closure_hops": [
            {
                "kind": "lambda",
                "file": "app/callback.py",
                "line": 12,
                "enclosing_symbol": "dispatch_cb",
                "captured_vars": ["payload"],
            }
        ],
    }
    diff_scope = SimpleNamespace(
        diff_base="main",
        changed_files=["app/controller.py"],
        changed_lines={"app/controller.py": [(1, 10)]},
    )
    cone = compute_impact_cone(diff_scope, sg, chains=[v2_chain])
    assert "app/impl_di.py" in cone.impacted_files
    assert "app/callback.py" in cone.impacted_files
    assert "app/db_sink.py" in cone.impacted_files
    assert cone.truncated_count == 0
    assert cone.to_dict()["truncated_count"] == 0
    assert len(cone.impacted_chains) == 1

    # Verify truncation reports truncated_count accurately.
    many_syms = [_sym("seed", "root", "f0.py")]
    many_edges: list[tuple[str, str]] = []
    for i in range(1, 10):
        many_syms.append(_sym(f"s{i}", f"fn{i}", f"f{i}.py"))
        many_edges.append(("seed", f"s{i}"))
    sg_many = _make_supergraph(many_syms, many_edges)
    limited = compute_impact_cone(
        SimpleNamespace(diff_base="main", changed_files=["f0.py"], changed_lines={}),
        sg_many,
        max_files=4,
    )
    assert len(limited.impacted_files) == 4
    assert limited.truncated_count == 6
    assert limited.to_dict()["truncated_count"] == 6


# ---------------------------------------------------------------------------
# Incremental diff audit & DB persistence
# ---------------------------------------------------------------------------


def test_compute_changed_files_from_trees_and_git(tmp_path: Path) -> None:
    changed = compute_changed_files_from_trees(
        {"a.py": "1", "b.py": "2", "c.py": "3"},
        {"a.py": "1", "b.py": "9", "d.py": "4"},
    )
    assert changed == ["b.py", "c.py", "d.py"]

    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    (repo / "keep.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "mod.py").write_text("y = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "base"], cwd=repo, check=True, capture_output=True)
    base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    (repo / "mod.py").write_text("y = 2\n", encoding="utf-8")
    (repo / "added.py").write_text("z = 3\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "target"], cwd=repo, check=True, capture_output=True)

    assert compute_changed_files_from_git(repo, base_sha, "HEAD") == ["added.py", "mod.py"]
    with pytest.raises(ValueError):
        compute_changed_files_from_git(repo, "--all", "HEAD")


def test_partition_incremental_slices_and_fail_safe() -> None:
    s_hit = AuditSlice(slice_id="s-hit", slice_type="entrypoint_module", title="hit", priority="P0", target_files=["a.py"])
    s_clean = AuditSlice(slice_id="s-clean", slice_type="entrypoint_module", title="clean", priority="P1", target_files=["b.py"])
    s_empty_ok = AuditSlice(slice_id="s-zero", slice_type="entrypoint_module", title="zero", priority="P2", target_files=["c.py"])
    s_no_base = AuditSlice(slice_id="s-missing", slice_type="entrypoint_module", title="missing", priority="P2", target_files=["d.py"])
    s_empty_targets = AuditSlice(slice_id="s-notarget", slice_type="entrypoint_module", title="notarget", priority="P2", target_files=[])

    baseline = {
        "s-hit": [{"finding_id": "f-hit", "title": "old hit"}],
        "s-clean": [{"finding_id": "f-clean", "title": "inherited"}],
        "s-zero": [],
    }
    impacted, reusable, inherited = partition_incremental_slices(
        [s_hit, s_clean, s_empty_ok, s_no_base, s_empty_targets],
        ["a.py"],
        baseline,
    )
    assert [s.slice_id for s in impacted] == ["s-hit", "s-missing", "s-notarget"]
    assert [s.slice_id for s in reusable] == ["s-clean", "s-zero"]
    assert len(inherited) == 1
    assert inherited[0]["finding_id"] == "f-clean"
    assert inherited[0]["inherited_from_slice_id"] == "s-clean"


def test_compare_task_findings_regression_contract_and_classifications() -> None:
    base = [
        {"fingerprint": "fp-persisted", "id": "b1", "title": "SQLi", "vulnerability_type": "sqli", "severity": "high", "cwe_id": "CWE-89", "file_path": "a.py", "line_start": 10, "verification_tier": "tier_a_live_verified", "status": "open"},
        {"fingerprint": "fp-fixed", "id": "b2", "title": "XSS", "vulnerability_type": "xss", "severity": "medium", "cwe_id": "CWE-79", "file_path": "b.py", "line_start": 20, "verification_tier": "tier_b_script", "status": "open", "finding_metadata": {"patch_verification": {"patch_status": "patch_verified"}}},
        {"fingerprint": "fp-reopen-closed", "id": "b3", "title": "SSRF", "vulnerability_type": "ssrf", "severity": "high", "cwe_id": "CWE-918", "file_path": "c.py", "line_start": 30, "verification_tier": "unverified", "status": "resolved"},
    ]
    target = [
        {"fingerprint": "fp-persisted", "id": "t1", "title": "SQLi", "vulnerability_type": "sqli", "severity": "high", "cwe_id": "CWE-89", "file_path": "a.py", "line_start": 10, "verification_tier": "tier_a_live_verified", "status": "open", "inherited_from_task_id": "task-base"},
        {"fingerprint": "fp-new", "id": "t2", "title": "CMDi", "vulnerability_type": "cmdi", "severity": "critical", "cwe_id": "CWE-78", "file_path": "d.py", "line_start": 40, "verification_tier": "tier_a_poc", "status": "open"},
        {"fingerprint": "fp-reopen-closed", "id": "t3", "title": "SSRF", "vulnerability_type": "ssrf", "severity": "high", "cwe_id": "CWE-918", "file_path": "c.py", "line_start": 30, "verification_tier": "unverified", "status": "open"},
        {"fingerprint": "fp-reopen-prior", "id": "t4", "title": "Path Traversal", "vulnerability_type": "path_traversal", "severity": "low", "cwe_id": "CWE-22", "file_path": "e.py", "line_start": 5, "verification_tier": "tier_c_static", "status": "open"},
    ]
    res = compare_task_findings_regression(
        base,
        target,
        project_id="proj-1",
        base_task_id="task-base",
        target_task_id="task-target",
        prior_fixed_fingerprints=["fp-reopen-prior"],
        reused_slices=3,
        impacted_slices=2,
    )
    assert set(res.keys()) == {
        "project_id",
        "base_task_id",
        "target_task_id",
        "snapshot_id",
        "summary",
        "new",
        "fixed",
        "persisted",
        "reopened",
    }
    assert res["summary"] == {
        "new_count": 1,
        "fixed_count": 1,
        "persisted_count": 1,
        "reopened_count": 2,
        "verified_patch_count": 1,
        "reused_slices": 3,
        "impacted_slices": 2,
        "by_severity": {"critical": 1, "high": 2, "medium": 0, "low": 1, "info": 0},
        "by_cwe": {"CWE-22": 1, "CWE-78": 1, "CWE-89": 1, "CWE-918": 1},
    }
    expected_item_keys = {
        "fingerprint",
        "id",
        "title",
        "vulnerability_type",
        "severity",
        "cwe_id",
        "file_path",
        "line_start",
        "verification_tier",
        "status",
        "has_verified_patch",
        "inherited_from_task_id",
    }
    for bucket in ("new", "fixed", "persisted", "reopened"):
        for item in res[bucket]:
            assert set(item.keys()) == expected_item_keys
    assert res["persisted"][0]["inherited_from_task_id"] == "task-base"


@pytest.mark.asyncio
async def test_persist_regression_snapshot_and_rest_routes() -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    async with session_factory() as db:
        owner = User(id="u-owner", email="owner@example.com", hashed_password="x", role="user", is_active=True)
        other = User(id="u-other", email="other@example.com", hashed_password="x", role="user", is_active=True)
        proj = Project(id="proj-a", name="Proj A", owner_id=owner.id, source_type="local")
        proj_b = Project(id="proj-b", name="Proj B", owner_id=other.id, source_type="local")
        t_base = AgentTask(id="task-base", project_id=proj.id, created_by=owner.id, status=AgentTaskStatus.COMPLETED)
        t_target = AgentTask(
            id="task-target",
            project_id=proj.id,
            created_by=owner.id,
            status=AgentTaskStatus.COMPLETED,
            repo_stats={"incremental_summary": {"reusable_slices": 4, "impacted_slices": 1}},
        )
        t_other_proj = AgentTask(id="task-other-proj", project_id=proj_b.id, created_by=other.id, status=AgentTaskStatus.COMPLETED)
        db.add_all([owner, other, proj, proj_b, t_base, t_target, t_other_proj])
        db.add_all(
            [
                AgentFinding(
                    id="f-b1",
                    task_id=t_base.id,
                    vulnerability_type="sqli",
                    severity="high",
                    title="SQLi",
                    cwe_id="CWE-89",
                    file_path="a.py",
                    line_start=10,
                    fingerprint="fp-sqli",
                    status="open",
                ),
                AgentFinding(
                    id="f-b2",
                    task_id=t_base.id,
                    vulnerability_type="xss",
                    severity="medium",
                    title="XSS",
                    cwe_id="CWE-79",
                    file_path="b.py",
                    line_start=20,
                    fingerprint="fp-xss",
                    status="open",
                ),
                AgentFinding(
                    id="f-t1",
                    task_id=t_target.id,
                    vulnerability_type="sqli",
                    severity="high",
                    title="SQLi",
                    cwe_id="CWE-89",
                    file_path="a.py",
                    line_start=10,
                    fingerprint="fp-sqli",
                    status="open",
                ),
                AgentFinding(
                    id="f-t2",
                    task_id=t_target.id,
                    vulnerability_type="cmdi",
                    severity="critical",
                    title="CMDi",
                    cwe_id="CWE-78",
                    file_path="c.py",
                    line_start=30,
                    fingerprint="fp-cmdi",
                    status="open",
                ),
            ]
        )
        await db.commit()

        # Direct DB helper test
        direct = compare_task_findings_regression([], [], project_id=proj.id, base_task_id=t_base.id, target_task_id=t_target.id)
        direct_snap = await persist_regression_snapshot(
            db,
            project_id=proj.id,
            base_task_id=t_base.id,
            target_task_id=t_target.id,
            diff_result=direct,
        )
        assert isinstance(direct_snap, AuditRegressionSnapshot)
        assert direct_snap.id

    active_user = {"user": owner}

    async def _override_db():
        async with session_factory() as s:
            yield s

    app = FastAPI()
    app.include_router(agent_tasks.router, prefix="/api/v1/agent-tasks")
    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[deps.get_current_user] = lambda: active_user["user"]

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Compare endpoint creates snapshot when persist=true and returns exact pinned contract
        resp = await client.get("/api/v1/agent-tasks/task-target/compare/task-base?persist=true")
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["project_id"] == "proj-a"
        assert data["base_task_id"] == "task-base"
        assert data["target_task_id"] == "task-target"
        assert data["snapshot_id"] is not None
        assert data["summary"]["new_count"] == 1
        assert data["summary"]["fixed_count"] == 1
        assert data["summary"]["persisted_count"] == 1
        assert data["summary"]["reused_slices"] == 4
        assert data["summary"]["impacted_slices"] == 1

        # Regressions list route MUST match before /{task_id}
        list_resp = await client.get("/api/v1/agent-tasks/projects/proj-a/regressions")
        assert list_resp.status_code == 200, list_resp.text
        listing = list_resp.json()
        assert listing["project_id"] == "proj-a"
        assert listing["total"] == 2
        assert len(listing["items"]) == 2
        item = listing["items"][0]
        assert set(item.keys()) == {
            "id",
            "base_task_id",
            "target_task_id",
            "new_count",
            "fixed_count",
            "persisted_count",
            "reopened_count",
            "verified_patch_count",
            "summary",
            "created_at",
        }
        assert item["id"] == data["snapshot_id"]

        # Cross-project baseline returns 404
        cross_resp = await client.get("/api/v1/agent-tasks/task-target/compare/task-other-proj")
        assert cross_resp.status_code == 404

        # Unauthorized user receives 403
        active_user["user"] = other
        unauth_list = await client.get("/api/v1/agent-tasks/projects/proj-a/regressions")
        assert unauth_list.status_code in {403, 404}
        unauth_cmp = await client.get("/api/v1/agent-tasks/task-target/compare/task-base")
        assert unauth_cmp.status_code in {403, 404}

    await engine.dispose()


# ---------------------------------------------------------------------------
# Stage wiring tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_phase0_incremental_index_cache_and_v2_call_chains_routing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "sample_repo"
    repo.mkdir()
    (repo / "a.py").write_text("def entry(req):\n    return helper(req)\n", encoding="utf-8")
    (repo / "b.py").write_text("def helper(x):\n    return x\n", encoding="utf-8")
    cache_dir = tmp_path / "idx_cache"
    monkeypatch.setenv("SHADOWLENS_INDEX_CACHE_DIR", str(cache_dir))
    monkeypatch.setenv("SHADOWLENS_INCREMENTAL_INDEX", "1")

    from app.services.audit_engine.agents.stages.phase0_recon import _open_incremental_index

    repo_map_1, db_path_1, stats_1 = _open_incremental_index(
        repo, exclude_patterns=(), target_files=None, cancel_check=lambda: False
    )
    assert repo_map_1.indexed_files == 2
    assert db_path_1.exists()
    assert stats_1 is not None
    assert set(stats_1.keys()) == {
        "hit_ratio",
        "reused_files",
        "reparsed_files",
        "removed_files",
        "elapsed_ms",
        "total_files",
    }
    assert stats_1["reparsed_files"] == 2

    _repo_map_2, _db_path_2, stats_2 = _open_incremental_index(
        repo, exclude_patterns=(), target_files=None, cancel_check=lambda: False
    )
    assert stats_2 is not None
    assert stats_2["reused_files"] == 2
    assert stats_2["reparsed_files"] == 0
    assert stats_2["hit_ratio"] == 1.0

    # Verify v2 interproc_taint additive fields propagate through call_chains (NEVER fullstack_seeds)
    captured: dict[str, Any] = {}

    class _DummySlicer:
        def plan(self, _sigs, _slices, **kwargs):
            captured.update(kwargs)
            return []

    class _DummyIndex:
        async def read_in_thread(self, fn, *args, **kwargs):
            return fn(*args, **kwargs)

    class _DummyBoard:
        def __init__(self) -> None:
            self.artifacts = SimpleNamespace()

        async def to_snapshot(self):
            return {"signals": {}, "slices": {}}

    host = Phase0ReconMixin()
    host.root = repo
    host.call_supergraph = SimpleNamespace()
    host.call_chains = []
    host.repo_stats = {}
    host.slicer = _DummySlicer()
    host.index = _DummyIndex()
    host.board = _DummyBoard()
    host.p0_signals = set()
    host.in_scope_files = None
    host._effective_target_files = None
    host.recon_model = None
    host.coverage_ledger = None
    host.framework_truth = None
    host._second_order_seeds = []
    host._business_logic_seeds = []
    host._fullstack_seeds = []
    host.audit_domain = "security"
    host.budget_limited = False
    host.task_dir = tmp_path
    host._warn = AsyncMock()

    fake_report = {
        "summary": {"total_chains": 1},
        "chains": [
            {
                "chain_id": "ip-1",
                "files": ["a.py", "b.py"],
                "hop_count": 2,
                "severity": "high",
                "cwe_id": "CWE-89",
                "sanitized": False,
                "entry_point": "entry",
                "access_path": "req.user.id",
                "dispatch_hops": [{"src_id": "a:entry", "dst_id": "b:helper", "edge_kind": "di_injection"}],
                "closure_hops": [{"kind": "lambda", "file": "a.py", "line": 2}],
                "step_locations": [{"file_path": "a.py", "line": 1}],
            }
        ],
        "sanitized_paths": [],
    }
    monkeypatch.setattr(
        "app.services.audit_engine.interproc_taint.build_interprocedural_taint_report",
        lambda *_a, **_kw: fake_report,
    )
    monkeypatch.setattr(
        AuditBlackboard,
        "from_snapshot",
        AsyncMock(return_value=_DummyBoard()),
    )

    await host._run_interproc_taint_analysis()
    await host._plan_slices({"signals": {}, "slices": {}})

    assert captured["fullstack_seeds"] == []
    assert len(captured["call_chains"]) == 1
    chain_arg = captured["call_chains"][0]
    assert chain_arg["chain_id"] == "interproc-0"
    assert chain_arg["access_path"] == "req.user.id"
    assert chain_arg["dispatch_hops"][0]["edge_kind"] == "di_injection"
    assert chain_arg["closure_hops"][0]["kind"] == "lambda"
    assert chain_arg["step_locations"][0]["file_path"] == "a.py"


@pytest.mark.asyncio
async def test_critic_stage_records_symbolic_proof_and_unsat_guarded_downgrade(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = AuditPipelineConfig(task_id="t-critic", project_root=tmp_path)
    llm = SimpleNamespace()
    orch = AuditOrchestrator(cfg, llm)
    orch.board = AuditBlackboard("t-critic", tmp_path)

    cand = CandidateFinding(
        finding_id="f-sym-1",
        author_agent_id="hunter-0",
        title="SQL Injection in query",
        vulnerability_type="sqli",
        cwe_id="CWE-89",
        severity="high",
        file_path="app/db.py",
        line_start=12,
        code_context="def query(x):\n    if x in ('a', 'b'):\n        return x\n",
        critic_verdict="accepted",
        critic_reasoning="Critic cited allowlist validation check.",
    )
    await orch.board.add_finding(cand)

    fake_sym = {
        "status": "unsat_guarded",
        "solver": "z3",
        "unsat_core": ["x in ('a', 'b')"],
        "witness_input": None,
        "reason": "Input constrained to static allowlist.",
    }
    fake_proof = SanitizerProof(
        verdict="sound",
        sink_kind="sqli",
        function_name="query",
        file_path="app/db.py",
        line=12,
        static_assessment={"classification": "strong"},
        surviving_payloads=[],
        tested_payloads_count=1,
        confidence=0.95,
        reasoning="Allowlist blocks SQL metacharacters.",
        symbolic_proof=fake_sym,
    )
    monkeypatch.setattr(
        "app.services.audit_engine.sanitizer_bypass_prover.prove_sanitizer_strength",
        lambda *_a, **_kw: fake_proof,
    )

    updated = await orch._apply_sanitizer_proof(cand.model_dump())
    assert updated["verification_artifact"]["symbolic_proof"]["status"] == "unsat_guarded"
    assert updated["verification_artifact"]["symbolic_proof"]["unsat_core"] == ["x in ('a', 'b')"]
    # Never deleted; FP downgrade evidence explicitly recorded.
    assert await orch.board.get_finding("f-sym-1") is not None
    assert any(
        item.get("kind") == "symbolic_proof" and item.get("status") == "unsat_guarded"
        for item in updated["counter_evidence"]
    )
    assert "[Symbolic Proof: unsat_guarded]" in (updated["critic_reasoning"] or "")

    # Fallback direct prove_code_path_constraints when no sanitizer keyword is cited.
    cand2 = CandidateFinding(
        finding_id="f-sym-2",
        author_agent_id="hunter-0",
        title="Path traversal check",
        vulnerability_type="path_traversal",
        cwe_id="CWE-22",
        severity="medium",
        file_path="app/files.py",
        line_start=5,
        code_context="def read(p):\n    return p\n",
        critic_verdict="accepted",
        critic_reasoning="Needs review.",
    )
    await orch.board.add_finding(cand2)
    monkeypatch.setattr(
        "app.services.audit_engine.symbolic_constraint_prover.prove_code_path_constraints",
        lambda *_a, **_kw: SimpleNamespace(
            to_dict=lambda: {"status": "sat_bypass_proven", "solver": "python_fallback", "unsat_core": []}
        ),
    )
    updated2 = await orch._apply_sanitizer_proof(cand2.model_dump())
    assert updated2["verification_artifact"]["symbolic_proof"]["status"] == "sat_bypass_proven"


@pytest.mark.asyncio
async def test_live_verify_stage_oast_and_native_verifier_routing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ssrf = CandidateFinding(
        finding_id="f-ssrf",
        author_agent_id="h",
        title="Blind SSRF in webhook",
        vulnerability_type="ssrf",
        cwe_id="CWE-918",
        severity="high",
        file_path="app/webhook.py",
    )
    xxe = CandidateFinding(
        finding_id="f-xxe",
        author_agent_id="h",
        title="Blind XXE DTD fetch",
        vulnerability_type="xxe",
        cwe_id="CWE-611",
        severity="high",
        file_path="app/xml.java",
    )
    jndi = CandidateFinding(
        finding_id="f-jndi",
        author_agent_id="h",
        title="JNDI lookup injection",
        vulnerability_type="jndi_injection",
        severity="critical",
        file_path="app/Log.java",
    )
    assert _classify_blind_oast_vuln_kind(ssrf) == "blind_ssrf"
    assert _classify_blind_oast_vuln_kind(xxe) == "blind_xxe"
    assert _classify_blind_oast_vuln_kind(jndi) == "blind_jndi"

    monkeypatch.setattr(
        "app.services.audit_engine.oast_canary_server.verify_blind_finding_with_oast",
        lambda vuln_kind, _fn, **_kw: OastProofArtifact(
            verified=True,
            tier="tier_a_live_verified",
            vuln_kind=vuln_kind,
            token="oast-0123456789ab",
            protocols_observed=["http"],
            events=[{"protocol": "http"}],
            hit_count=1,
        ),
    )
    oast_res = await run_oast_live_verification_for_finding(ssrf, trigger_fn=lambda _urls: None)
    assert oast_res is not None and oast_res["verified"] is True
    assert ssrf.verification_tier == "tier_a_live_verified"
    assert ssrf.verification_status == "live_confirmed"
    assert ssrf.verification_artifact["oast_proof"]["token"] == "oast-0123456789ab"

    # Native C/C++, Rust, Go race, ReDoS
    c_file = tmp_path / "vuln.c"
    c_file.write_text("#include <stdio.h>\nint main(){return 0;}\n", encoding="utf-8")
    rs_file = tmp_path / "main.rs"
    rs_file.write_text("fn main() { let _x = 1u8 + 255u8; }\n", encoding="utf-8")
    go_file = tmp_path / "race_test.go"
    go_file.write_text("package main\nfunc TestRace(t *testing.T){}\n", encoding="utf-8")

    c_cand = CandidateFinding(
        finding_id="f-c", author_agent_id="h", title="Heap buffer overflow",
        vulnerability_type="buffer_overflow", cwe_id="CWE-122", severity="high", file_path="vuln.c",
    )
    rs_cand = CandidateFinding(
        finding_id="f-rs", author_agent_id="h", title="Integer overflow panic",
        vulnerability_type="integer_overflow", cwe_id="CWE-190", severity="high", file_path="main.rs",
    )
    go_cand = CandidateFinding(
        finding_id="f-go", author_agent_id="h", title="Concurrent map data race",
        vulnerability_type="data_race", cwe_id="CWE-362", severity="high", file_path="race_test.go",
    )
    redos_cand = CandidateFinding(
        finding_id="f-redos", author_agent_id="h", title="ReDoS catastrophic backtracking",
        vulnerability_type="redos", cwe_id="CWE-1333", severity="medium", file_path="app/re.py",
        code_context='pattern = re.compile(r"(a+)+$")',
    )
    assert _classify_native_verifier_kind(c_cand) == "c_cpp_asan"
    assert _classify_native_verifier_kind(rs_cand) == "rust_safety"
    assert _classify_native_verifier_kind(go_cand) == "go_race"
    assert _classify_native_verifier_kind(redos_cand) == "redos"

    monkeypatch.setattr(
        "app.services.audit_engine.native_live_verifier.verify_c_cpp_memory_safety",
        lambda *_a, **_kw: NativeProofResult(verified=True, tier="tier_a_live_verified", mode="c_cpp_asan", sanitizer="asan"),
    )
    monkeypatch.setattr(
        "app.services.audit_engine.native_live_verifier.verify_rust_safety",
        lambda *_a, **_kw: NativeProofResult(verified=False, tier="not_verified", mode="rust_check"),
    )
    monkeypatch.setattr(
        "app.services.audit_engine.native_live_verifier.verify_go_data_race",
        lambda *_a, **_kw: NativeProofResult(verified=True, tier="tier_a_live_verified", mode="go_race", sanitizer="tsan"),
    )
    monkeypatch.setattr(
        "app.services.audit_engine.native_live_verifier.verify_redos_backtracking",
        lambda *_a, **_kw: NativeProofResult(verified=True, tier="tier_a_live_verified", mode="redos_probe", sanitizer="redos_timing"),
    )

    key_c, proof_c = await run_native_live_verification_for_finding(c_cand, project_root=tmp_path)
    assert key_c == "native_crash_proof" and proof_c["verified"] is True
    assert c_cand.verification_tier == "tier_a_live_verified"

    key_rs, proof_rs = await run_native_live_verification_for_finding(rs_cand, project_root=tmp_path)
    assert key_rs == "native_crash_proof" and proof_rs["verified"] is False
    assert rs_cand.verification_tier == "unverified"

    key_go, proof_go = await run_native_live_verification_for_finding(go_cand, project_root=tmp_path)
    assert key_go == "native_crash_proof" and proof_go["verified"] is True
    assert go_cand.verification_tier == "tier_a_live_verified"

    key_re, proof_re = await run_native_live_verification_for_finding(redos_cand, project_root=tmp_path, use_docker=False)
    assert key_re == "redos_proof" and proof_re["verified"] is True
    assert redos_cand.verification_tier == "tier_a_live_verified"


@pytest.mark.asyncio
async def test_hunter_stage_funnel_telemetry_and_incremental_slice_reuse(
    tmp_path: Path,
) -> None:
    low_slice = {"priority": "P2", "slice_type": "entrypoint_module", "signal_ids": []}
    high_slice = {"priority": "P0", "slice_type": "entrypoint_module", "signal_ids": []}
    flagged_slice = {"priority": "P2", "slice_type": "entrypoint_module", "screen_flagged": True}

    assert select_funnel_stage(low_slice, total_indexed_files=50, has_fast_model=True) == "deep_audit"
    assert select_funnel_stage(low_slice, total_indexed_files=150, has_fast_model=False) == "deep_audit"
    assert select_funnel_stage(low_slice, total_indexed_files=150, has_fast_model=True) == "screen_fast"
    assert select_funnel_stage(high_slice, total_indexed_files=150, has_fast_model=True) == "deep_audit"
    assert select_funnel_stage(flagged_slice, total_indexed_files=150, has_fast_model=True) == "deep_audit"

    cfg = AuditPipelineConfig(task_id="t-hunt", project_root=tmp_path, enable_project_security_memory=False)
    fast_llm = SimpleNamespace(name="fast")
    deep_llm = SimpleNamespace(name="deep")
    orch = AuditOrchestrator(cfg, deep_llm)
    orch._tier_llms = {"hunter_fast": fast_llm}
    orch._kv_cache_tracker = KVCacheSavingsTracker()
    orch.board = AuditBlackboard("t-hunt", tmp_path)
    orch.repo_stats = {
        "indexed_files": 200,
        "impact_cone": {"impacted_files": ["changed.py"]},
    }
    s_impacted = AuditSlice(slice_id="s-imp", slice_type="entrypoint_module", title="imp", priority="P2", target_files=["changed.py"])
    s_reused = AuditSlice(slice_id="s-reuse", slice_type="entrypoint_module", title="reuse", priority="P2", target_files=["untouched.py"])
    orch.slices = [s_impacted, s_reused]
    await orch.board.add_slice(s_impacted)
    await orch.board.add_slice(s_reused)
    orch._baseline_findings_by_slice = {
        "s-imp": [],
        "s-reuse": [
            {
                "finding_id": "f-inh-1",
                "author_agent_id": "old-hunter",
                "title": "Inherited Issue",
                "vulnerability_type": "xss",
                "severity": "medium",
                "file_path": "untouched.py",
                "line_start": 3,
                "inherited_from_task_id": "task-prev",
            }
        ],
    }

    calls: list[tuple[str, str | None]] = []

    async def _fake_agent(_role, name, _prompt, task, *, slice_=None, gateway_override=None, **_kw):
        calls.append((name, task.get("funnel_stage")))
        assert slice_ is not None
        if len(calls) == 1:
            slice_.status = "completed"
            slice_.findings_count = 1
        else:
            slice_.status = "completed"

    orch._agent = _fake_agent  # type: ignore[method-assign]
    orch._build_hunter_task = AsyncMock(return_value=({"slice": {}}, 6, 0))  # type: ignore[method-assign]
    orch._record_slice_to_memory = AsyncMock()  # type: ignore[method-assign]
    orch._event = AsyncMock()  # type: ignore[method-assign]

    await orch._hunters(streaming=False)

    assert orch.repo_stats["incremental_summary"] == {
        "impacted_slices": 1,
        "reusable_slices": 1,
        "inherited_findings": 1,
        "impacted_files_count": 1,
    }
    assert orch.repo_stats["funnel_telemetry"]["screen_fast"] == 1
    assert orch.repo_stats["funnel_telemetry"]["escalated"] == 1
    assert calls == [("imp", "screen_fast"), ("imp (deep escalation)", "deep_audit")]
    inh = await orch.board.get_finding("f-inh-1")
    assert inh is not None
    assert inh.verification_artifact["inherited_from_task_id"] == "task-prev"
