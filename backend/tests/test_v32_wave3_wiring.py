"""End-to-end wiring tests for ShadowLens v32.0 Wave 3A stage and deliverable integrations."""

from __future__ import annotations

import asyncio
import re
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app.services.audit_engine import artifact_auditor, coverage_fuzzer
from app.services.audit_engine.agents.stages.hunter_stage import (
    HunterStageMixin,
    _resolve_slice_semantic_cache_path,
)
from app.services.audit_engine.agents.stages.live_verify_stage import (
    run_coverage_fuzz_verification_for_finding,
    run_topology_verification_for_finding,
)
from app.services.audit_engine.agents.stages.phase0_recon import Phase0ReconMixin
from app.services.audit_engine.blackboard import AuditBlackboard, AuditSlice, CandidateFinding
from app.services.audit_engine.sandbox import microservice_topology
from app.services.audit_engine.sandbox.microservice_topology import (
    ServiceNodeSpec,
    TopologyProofResult,
)
from app.services.html_report_generator import (
    HTML_REPORT_CSP,
    generate_interactive_html_report,
)
from app.services.nornelle_whitebox import enrich_verifypack_payload
from app.services.sarif_export import export_task_sarif

_FAKE_SECRET = "sk-ant-api03-TESTSECRETVALUE1234567890"


class _Phase0Stub(Phase0ReconMixin):
    def __init__(self, root: Path) -> None:
        self.root = root
        self.repo_stats: dict[str, Any] = {}
        self.warnings: list[str] = []

    async def _warn(self, message: str) -> None:
        self.warnings.append(message)


class _HunterStub(HunterStageMixin):
    def __init__(self, root: Path, task_dir: Path, board: AuditBlackboard, slice_: AuditSlice) -> None:
        self.root = root
        self.task_dir = task_dir
        self.board = board
        self.slices = [slice_]
        self.repo_stats: dict[str, Any] = {"indexed_files": 1}
        self.warnings: list[str] = []
        self.events: list[tuple[str, str, dict[str, Any]]] = []
        self.agent_calls = 0
        self.config = SimpleNamespace(
            audit_profile="standard",
            enable_verifier=False,
            max_concurrency=1,
            force_full_reaudit=False,
            role_models=None,
            target_vulnerabilities=None,
            output_language="en",
            max_hunter_iterations=None,
            audit_temperature=0.0,
        )
        self.audit_domain = "security"
        self.cancel = asyncio.Event()
        self.budget_limited = False
        self.gateway = SimpleNamespace(fatal_error=None)
        self.slots = asyncio.Semaphore(1)
        self._streaming_active = False
        self._streaming_critic_locks: dict[str, asyncio.Lock] = {}
        self.coverage_ledger = None
        self.call_supergraph = None
        self.call_chains: list[Any] = []
        self.compositional_summaries: dict[str, Any] = {}
        self.slice_checkpoints: dict[str, Any] = {}
        self.on_checkpoint = None
        self._checkpoint_warning_count = 0
        self.shared_context_prefix = ""
        self.recon_model = None
        self.framework_truth = None
        self.steering_directives: list[Any] = []
        self.external_pack = SimpleNamespace(
            resolve_prompt=lambda _key, base: SimpleNamespace(content=base, is_external=False)
        )
        self.index = SimpleNamespace(file_paths=lambda: list(slice_.target_files))

    async def _warn(self, message: str) -> None:
        self.warnings.append(message)

    async def _event(self, kind: str, message: str, **payload: Any) -> None:
        self.events.append((kind, message, payload))

    async def _save_orchestrator_checkpoint(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    async def _save_slice_state(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    async def _try_reuse_slice_from_memory(self, _slice: AuditSlice) -> bool:
        return False

    async def _record_slice_to_memory(self, _slice: AuditSlice) -> None:
        return None

    def _localize_prompt(self, text: str) -> str:
        return text

    def _prompt_template_meta(self) -> None:
        return None

    def _norm_rel_path(self, raw: Any) -> str:
        return str(raw or "").replace("\\", "/").lstrip("./")

    def _gateway_for_adaptive_role(self, *_args: Any, **_kwargs: Any) -> Any:
        llm = SimpleNamespace(config=SimpleNamespace(model="test-model-v32"))
        return SimpleNamespace(for_role=lambda _role: llm)

    async def _agent(self, _role: Any, _name: str, _sys: str, _task: Any, **kwargs: Any) -> None:
        self.agent_calls += 1
        slice_: AuditSlice = kwargs["slice_"]
        cand = CandidateFinding(
            finding_id=f"f-{slice_.slice_id}",
            slice_id=slice_.slice_id,
            author_agent_id="hunter-test",
            title="SQL Injection in handler",
            vulnerability_type="sqli",
            cwe_id="CWE-89",
            severity="high",
            file_path="app/handler.py",
            line_start=4,
            line_end=5,
            summary="Untrusted input concatenated into SQL.",
        )
        await self.board.add_finding(cand)
        slice_.status = "completed"
        slice_.findings_count = 1
        await self.board.add_slice(slice_)


def _make_finding(**overrides: Any) -> CandidateFinding:
    base: dict[str, Any] = {
        "finding_id": "f-w3-1",
        "slice_id": "slice-1",
        "author_agent_id": "hunter-1",
        "title": "Test finding",
        "vulnerability_type": "sqli",
        "cwe_id": "CWE-89",
        "severity": "high",
        "file_path": "app/query.py",
        "line_start": 10,
        "line_end": 12,
        "summary": "Dynamic SQL string construction.",
        "verification_tier": "unverified",
        "verification_status": "pending",
    }
    base.update(overrides)
    return CandidateFinding(**base)


@pytest.mark.asyncio
async def test_phase0_artifact_audit_skips_empty_and_attaches_findings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    (empty_dir / "app.py").write_text("print('ok')\n", encoding="utf-8")

    stub_empty = _Phase0Stub(empty_dir)
    await stub_empty._run_artifact_audit()
    assert "artifact_audit" not in stub_empty.repo_stats
    assert stub_empty.warnings == []

    art_dir = tmp_path / "with_dockerfile"
    art_dir.mkdir()
    (art_dir / "Dockerfile").write_text(
        "FROM python:latest\nUSER root\nRUN curl -fsSL https://example.com/install.sh | sh\n",
        encoding="utf-8",
    )
    stub_art = _Phase0Stub(art_dir)
    stub_art.board = AuditBlackboard("task-art-promo", tmp_path / "board-art")
    await stub_art._run_artifact_audit()
    audit = stub_art.repo_stats.get("artifact_audit")
    assert isinstance(audit, dict)
    assert audit["summary"]["artifacts_scanned"] >= 1
    assert audit["summary"]["findings_count"] >= 1
    assert audit["artifacts_scanned"] == ["Dockerfile"]
    assert len(audit["findings"]) == audit["summary"]["findings_count"]
    # High/critical deterministic artifact findings are promoted to the blackboard.
    board_snap = await stub_art.board.to_snapshot()
    promoted = list((board_snap.get("findings") or {}).values())
    assert promoted, "Expected Dockerfile critical/high artifact findings promoted to board"
    assert all(f["critic_verdict"] == "accepted" for f in promoted)
    assert all(f["verification_tier"] == "tier_c_static" for f in promoted)
    assert all(f["verification_status"] == "confirmed" for f in promoted)

    def _boom(_root: Path) -> dict[str, Any]:
        raise RuntimeError("artifact parser failed")

    monkeypatch.setattr(artifact_auditor, "audit_compiled_artifacts", _boom)
    stub_err = _Phase0Stub(art_dir)
    await stub_err._run_artifact_audit()
    assert "artifact_audit" not in stub_err.repo_stats
    assert len(stub_err.warnings) == 1
    assert "Artifact audit skipped" in stub_err.warnings[0]


@pytest.mark.asyncio
async def test_blackboard_deduplicates_same_file_line_and_cwe_across_labels(
    tmp_path: Path,
) -> None:
    board = AuditBlackboard("task-dedup-v32", tmp_path / "board-dedup")
    first = await board.add_finding(
        _make_finding(
            finding_id="f-eval-1",
            vulnerability_type="Second-Order Code Injection / eval RCE",
            cwe_id="CWE-94",
            file_path="backend/controllers/templates.py",
            line_start=50,
            line_end=52,
        )
    )
    second = await board.add_finding(
        _make_finding(
            finding_id="f-eval-2",
            vulnerability_type="Code Injection (Second-order eval)",
            cwe_id="CWE-94",
            file_path="backend/controllers/templates.py",
            line_start=51,
            line_end=52,
        )
    )
    assert second.finding_id == first.finding_id
    snap = await board.to_snapshot()
    assert len(snap["findings"]) == 1

    # Distinct CWE at the same line must remain separate.
    third = await board.add_finding(
        _make_finding(
            finding_id="f-auth-1",
            vulnerability_type="Missing Authentication",
            cwe_id="CWE-306",
            file_path="backend/controllers/templates.py",
            line_start=50,
            line_end=52,
        )
    )
    assert third.finding_id != first.finding_id
    snap2 = await board.to_snapshot()
    assert len(snap2["findings"]) == 2


def test_bundle_patch_reanchors_offsets_and_deduplicates_conflicting_hunks(
    tmp_path: Path,
) -> None:
    import subprocess

    from app.api.v1.endpoints.agent_tasks_routes.exports_and_streams import (
        _build_bundle_patch_text,
    )

    target = tmp_path / "service.ts"
    prefix = "".join(f"// line {i}\n" for i in range(1, 17))
    target.write_text(
        prefix
        + "  ping(host: string) {\n"
        + "    exec(`ping ${host}`);\n"
        + "  }\n",
        encoding="utf-8",
    )
    snippet_rel_diff = (
        "--- a/service.ts\n"
        "+++ b/service.ts\n"
        "@@ -1,3 +1,4 @@\n"
        "   ping(host: string) {\n"
        "-    exec(`ping ${host}`);\n"
        "+    validateHost(host);\n"
        "+    execFile('ping', [host]);\n"
        "   }\n"
    )
    active = [
        {"finding_id": "f1", "fix_diff": snippet_rel_diff},
        {"finding_id": "f2", "fix_diff": snippet_rel_diff},
    ]
    bundle_patch = _build_bundle_patch_text(active, workspace_root=tmp_path)
    assert bundle_patch.strip()
    assert "@@ -1,3" not in bundle_patch, bundle_patch
    assert bundle_patch.count("--- a/service.ts") == 1, bundle_patch
    patch_file = tmp_path / "fixes.patch"
    patch_file.write_text(bundle_patch, encoding="utf-8")
    proc = subprocess.run(
        ["git", "apply", "--check", str(patch_file)],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


@pytest.mark.asyncio
async def test_shared_live_http_url_strips_braces_and_artifact_exempt_from_fp_gate(
    tmp_path: Path,
) -> None:
    import urllib.parse

    from app.services.audit_engine.agents.stages.live_verify_stage import (
        LiveVerifyStageMixin,
        _safe_url_port,
    )
    from app.services.audit_engine.agents.stages.patch_stage import PatchStageMixin

    assert _safe_url_port(urllib.parse.urlsplit("http://127.0.0.1:18080}/api/foo")) is None
    assert _safe_url_port(urllib.parse.urlsplit("http://127.0.0.1:18080/api/foo")) == 18080
    candidates = LiveVerifyStageMixin._extract_shared_live_http_candidates(
        'curl -sS "http://127.0.0.1:18080}/api/ping"',
        '{"url": "http://127.0.0.1:18080}"}',
        None,
        port=18080,
        base_url="http://127.0.0.1:18080",
    )
    assert all("}" not in u for _, u, _, _ in candidates)

    # Deterministic compiled-artifact findings must not be downgraded by Balanced FP Gate.
    board = AuditBlackboard("task-art-fp-exempt", tmp_path / "board-art-exempt")
    art_finding = _make_finding(
        finding_id="artifact-jar-1",
        severity="critical",
        file_path="java-svc/lib/legacy-helper.jar",
        line_start=1,
        line_end=1,
        critic_verdict="accepted",
        verification_tier="tier_c_static",
        verification_status="confirmed",
        verification_artifact={"deterministic_artifact_finding": True},
    )
    await board.add_finding(art_finding)

    class _PatchStub(PatchStageMixin):
        pass

    stub = _PatchStub()
    stub.root = tmp_path
    stub.board = board
    stub.status = "completed"
    stub.audit_domain = "security"
    stub.recon_model = None
    stub.repo_stats = {}
    stub._refresh_live_confirmation_gate = lambda *_a, **_kw: None
    stub.config = SimpleNamespace(audit_profile="standard", audit_domain="security", output_language="zh-CN")
    await stub._postprocess_findings()
    snap = await board.to_snapshot()
    stored = snap["findings"]["artifact-jar-1"]
    assert stored["severity"] == "critical"
    assert stored["critic_verdict"] == "accepted"


@pytest.mark.asyncio
async def test_blind_repro_retry_jitters_temperature_and_caps_reasoning_loop() -> None:
    from app.services.audit_engine.blind_repro.verdict_and_enrichment import _invoke_llm_with_retry

    class _LoopErr(RuntimeError):
        status_code = 502
        error_type = "reasoning_loop"

    temps: list[float] = []

    class _FakeLLM:
        async def chat_completion(self, *, temperature: float, **_kwargs: Any) -> Any:
            temps.append(temperature)
            raise _LoopErr("Stream reasoning_loop error: 重复同一段 (502)")

    with pytest.raises(_LoopErr):
        await _invoke_llm_with_retry(
            _FakeLLM(),
            messages=[{"role": "user", "content": "hi"}],
            temperature=0.0,
            max_tokens=100,
            max_attempts=4,
            base_delay=0.001,
        )
    assert len(temps) == 2
    assert temps[0] == 0.0
    assert temps[1] > 0.0


@pytest.mark.asyncio
async def test_hunter_slice_semantic_cache_isolation_and_hit_reuse(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Default under pytest without explicit cache dir/path stays isolated (disabled).
    monkeypatch.delenv("SHADOWLENS_SLICE_CACHE_DIR", raising=False)
    monkeypatch.delenv("SHADOWLENS_SLICE_CACHE_PATH", raising=False)
    monkeypatch.delenv("SHADOWLENS_SLICE_SEMANTIC_CACHE", raising=False)
    assert _resolve_slice_semantic_cache_path() == (None, False)

    # Explicit disable overrides cache dir.
    cache_dir = tmp_path / "sem_cache"
    monkeypatch.setenv("SHADOWLENS_SLICE_CACHE_DIR", str(cache_dir))
    monkeypatch.setenv("SHADOWLENS_SLICE_SEMANTIC_CACHE", "0")
    assert _resolve_slice_semantic_cache_path() == (None, False)

    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    handler = repo / "app" / "handler.py"
    handler.write_text(
        "def run_query(user_input):\n"
        "    return 'SELECT * FROM users WHERE name=' + user_input\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("SHADOWLENS_SLICE_SEMANTIC_CACHE", "1")
    monkeypatch.setenv("SHADOWLENS_SLICE_CACHE_DIR", str(cache_dir))

    slice_1 = AuditSlice(
        slice_id="s-1",
        slice_type="entrypoint_module",
        title="Handler slice",
        priority="P1",
        target_files=["app/handler.py"],
        entry_points=["run_query"],
    )
    board_1 = AuditBlackboard("task1", tmp_path / "task1")
    await board_1.add_slice(slice_1)
    stub_1 = _HunterStub(repo, tmp_path / "task1", board_1, slice_1)
    await stub_1._hunters(streaming=False)
    assert stub_1.agent_calls == 1
    assert stub_1.repo_stats["slice_semantic_cache"] == {
        "hits": 0,
        "misses": 1,
        "hit_ratio": 0.0,
        "enabled": True,
    }
    assert (cache_dir / "slice_semantic_cache.sqlite3").exists()

    # Comment/whitespace-only change should still hit the semantic cache in a fresh task!
    handler.write_text(
        "# harmless comment added\n"
        "def run_query(user_input):   \n"
        "    return 'SELECT * FROM users WHERE name=' + user_input\n",
        encoding="utf-8",
    )
    slice_2 = AuditSlice(
        slice_id="s-2",
        slice_type="entrypoint_module",
        title="Handler slice",
        priority="P1",
        target_files=["app/handler.py"],
        entry_points=["run_query"],
    )
    board_2 = AuditBlackboard("task2", tmp_path / "task2")
    await board_2.add_slice(slice_2)
    stub_2 = _HunterStub(repo, tmp_path / "task2", board_2, slice_2)
    await stub_2._hunters(streaming=False)
    assert stub_2.agent_calls == 0
    assert slice_2.status == "completed"
    assert slice_2.findings_count == 1
    assert stub_2.repo_stats["slice_semantic_cache"] == {
        "hits": 1,
        "misses": 0,
        "hit_ratio": 1.0,
        "enabled": True,
    }
    snap_2 = await board_2.to_snapshot()
    reused_findings = list(snap_2["findings"].values())
    assert len(reused_findings) == 1
    assert reused_findings[0]["slice_id"] == "s-2"
    assert reused_findings[0]["verification_artifact"]["slice_semantic_cache_hit"] is True


@pytest.mark.asyncio
async def test_live_verify_coverage_fuzz_python_and_c_promotion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Real isolated Python grammar fuzzer triggering a sink violation.
    py_finding = _make_finding(
        finding_id="f-pyfuzz",
        vulnerability_type="sqli",
        file_path="app/search.py",
        verification_artifact={
            "fuzz_python_source": (
                "def search(q):\n"
                "    import sqlite3\n"
                "    conn = sqlite3.connect(':memory:')\n"
                "    conn.execute('SELECT * FROM items WHERE name = ' + str(q))\n"
            ),
            "fuzz_target_func": "search",
            "fuzz_sink_kind": "sqli",
        },
    )
    py_proof = await run_coverage_fuzz_verification_for_finding(
        py_finding,
        use_docker=True,
        max_iters=40,
        timeout_s=5.0,
    )
    assert py_proof is not None
    assert py_proof["verified"] is True
    assert py_proof["engine"] == "python_grammar"
    assert py_finding.verification_tier == "tier_a_live_verified"
    assert py_finding.verification_status == "live_confirmed"
    assert py_finding.verification_artifact is not None
    assert py_finding.verification_artifact["fuzz_proof"]["verified"] is True

    # C/C++ libFuzzer path synthesizes harness and promotes verified hit.
    captured: dict[str, Any] = {}

    def _fake_libfuzzer(harness_source: str, **kwargs: Any) -> coverage_fuzzer.FuzzProofResult:
        captured["harness"] = harness_source
        captured["kwargs"] = kwargs
        return coverage_fuzzer.FuzzProofResult(
            verified=True,
            tier="tier_a_live_verified",
            engine="libfuzzer",
            sanitizer="asan",
            error_type="heap-buffer-overflow",
            crash_input_preview="AAAA",
            minimized_len=4,
            executions=1234,
            coverage_edges=42,
        )

    monkeypatch.setattr(coverage_fuzzer, "run_libfuzzer_c_cpp", _fake_libfuzzer)
    c_finding = _make_finding(
        finding_id="f-cfuzz",
        vulnerability_type="buffer_overflow",
        cwe_id="CWE-787",
        file_path="src/parser.c",
        verification_artifact={
            "native_harness": "int parse(const uint8_t *data, size_t len) { return len > 0; }\n"
        },
    )
    c_proof = await run_coverage_fuzz_verification_for_finding(c_finding, use_docker=True)
    assert c_proof is not None
    assert c_proof["verified"] is True
    assert "LLVMFuzzerTestOneInput" in captured["harness"]
    assert c_finding.verification_tier == "tier_a_live_verified"
    assert c_finding.verification_artifact is not None
    assert c_finding.verification_artifact["fuzz_proof"]["sanitizer"] == "asan"

    # Unsupported extension cleanly returns None.
    md_finding = _make_finding(finding_id="f-md", file_path="README.md")
    assert await run_coverage_fuzz_verification_for_finding(md_finding, use_docker=False) is None


@pytest.mark.asyncio
async def test_live_verify_topology_scenarios_and_non_fatal_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def _make_fake(scenario_name: str, *, verified: bool = True):
        def _fn(topo: Any, **kwargs: Any) -> TopologyProofResult:
            calls.append(scenario_name)
            return TopologyProofResult(
                verified=verified,
                tier="tier_a_live_verified" if verified else "not_verified",
                scenario=scenario_name,
                services_started=["gateway", "backend"],
                evidence={"marker": "hit", "kwargs_keys": sorted(kwargs)},
                observations=[f"Verified {scenario_name}"],
                network_isolated=True,
                elapsed_ms=55.0,
            )

        return _fn

    monkeypatch.setattr(
        microservice_topology,
        "verify_concurrent_toctou_race",
        _make_fake("concurrent_toctou_race"),
    )
    monkeypatch.setattr(
        microservice_topology,
        "verify_cross_service_ssrf",
        _make_fake("cross_service_ssrf"),
    )
    monkeypatch.setattr(
        microservice_topology,
        "verify_second_order_db_worker_chain",
        _make_fake("second_order_db_worker"),
    )

    dummy_topo = object()
    for scen, kw in (
        ("concurrent_toctou_race", {"target_service": "backend", "path": "/redeem"}),
        (
            "cross_service_ssrf",
            {
                "gateway_service": "gateway",
                "request_path": "/fetch",
                "target_param": "url",
                "internal_url": "http://backend:8080/secret",
                "canary_marker": "SECRET",
            },
        ),
        (
            "second_order_db_worker",
            {
                "ingest_service": "gateway",
                "ingest_path": "/submit",
                "ingest_body": {"x": 1},
                "trigger_service": "backend",
                "trigger_path": "/run",
                "expected_marker": "PWNED",
            },
        ),
    ):
        cand = _make_finding(
            finding_id=f"f-{scen}",
            verification_artifact={"topology_spec": {"scenario": scen, "kwargs": kw}},
        )
        proof = await run_topology_verification_for_finding(cand, topology=dummy_topo)
        assert proof is not None
        assert proof["verified"] is True
        assert proof["scenario"] == scen
        assert cand.verification_tier == "tier_a_live_verified"
        assert cand.verification_status == "live_confirmed"

    assert calls == [
        "concurrent_toctou_race",
        "cross_service_ssrf",
        "second_order_db_worker",
    ]

    # When no topology is passed and no nodes exist, returns None cleanly.
    no_spec = _make_finding(finding_id="f-nospec")
    assert await run_topology_verification_for_finding(no_spec, topology=dummy_topo) is None

    # ManagedMicroserviceTopology context manager path + non-fatal error handling.
    class _DummyManagedTopo:
        def __init__(self, nodes: Any, **_kw: Any) -> None:
            self.nodes = nodes

        def __enter__(self) -> _DummyManagedTopo:
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

    monkeypatch.setattr(microservice_topology, "ManagedMicroserviceTopology", _DummyManagedTopo)
    node = ServiceNodeSpec(name="backend", role="backend")
    cand_managed = _make_finding(finding_id="f-managed")
    managed_proof = await run_topology_verification_for_finding(
        cand_managed,
        nodes=[node],
        scenario="toctou",
        scenario_kwargs={"target_service": "backend", "path": "/claim"},
    )
    assert managed_proof is not None and managed_proof["verified"] is True

    def _boom(*_a: Any, **_kw: Any) -> TopologyProofResult:
        raise RuntimeError("docker unavailable")

    monkeypatch.setattr(microservice_topology, "verify_cross_service_ssrf", _boom)
    cand_err = _make_finding(finding_id="f-err")
    assert (
        await run_topology_verification_for_finding(
            cand_err,
            topology=dummy_topo,
            scenario="cross_service_ssrf",
            scenario_kwargs={},
        )
        is None
    )


def test_nornelle_sarif_and_html_report_propagate_v32_proofs_with_csp_escaping(
    tmp_path: Path,
) -> None:
    xss_preview = "<script>alert('fuzz')</script>"
    xss_evidence = '<img src=x onerror="alert(1)">'
    fuzz_proof = {
        "verified": True,
        "engine": "libfuzzer",
        "sanitizer": "asan",
        "error_type": "heap-buffer-overflow<b>",
        "crash_input_preview": f"{xss_preview} key={_FAKE_SECRET}",
        "minimized_len": 12,
        "executions": 9876,
        "coverage_edges": 144,
        "elapsed_ms": 420.5,
    }
    topology_proof = {
        "verified": True,
        "scenario": "cross_service_ssrf<svg>",
        "services_started": ["gateway", "backend<script>"],
        "network_isolated": True,
        "evidence": {"preview": f"{xss_evidence} token={_FAKE_SECRET}", "status": 200},
        "observations": ["Internal canary echoed"],
        "elapsed_ms": 310.0,
    }
    artifact_audit = {
        "summary": {"artifacts_scanned": 2, "findings_count": 1},
        "findings": [{"rule_id": "DOCKER-001", "note": f"/workspace/Dockerfile {_FAKE_SECRET}"}],
    }

    finding_dict: dict[str, Any] = {
        "id": "f-v32-1",
        "title": "Cross-service parser overflow & SSRF",
        "severity": "critical",
        "issue_domain": "security",
        "vulnerability_type": "ssrf",
        "cwe_id": "CWE-918",
        "file_path": "src/parser.c",
        "line_start": 40,
        "line_end": 45,
        "verification_tier": "tier_a_live_verified",
        "verification_artifact": {
            "fuzz_proof": fuzz_proof,
            "topology_proof": topology_proof,
            "artifact_audit": artifact_audit,
        },
    }

    # 1. Nornelle v29 VerifyPack additive compatibility + redaction.
    base_pack = {"verifypack_id": "vp-29", "status": "confirmed"}
    enriched = enrich_verifypack_payload(finding_dict, base_pack)
    assert enriched["verifypack_id"] == "vp-29"
    assert enriched["status"] == "confirmed"
    assert enriched["fuzz_proof"]["engine"] == "libfuzzer"
    assert enriched["topology_proof"]["scenario"] == "cross_service_ssrf<svg>"
    assert enriched["artifact_audit"]["summary"]["artifacts_scanned"] == 2
    assert _FAKE_SECRET not in str(enriched)
    assert "/workspace/" not in str(enriched)

    # 2. SARIF export includes redacted fuzz_proof & topology_proof in properties.
    plain_finding = {
        "id": "f-plain",
        "title": "Plain finding",
        "severity": "low",
        "issue_domain": "security",
        "vulnerability_type": "info",
        "file_path": "app/plain.py",
        "line_start": 1,
    }
    sarif = export_task_sarif({"id": "t-v32"}, [finding_dict, plain_finding], kind="agent")
    results = sarif["runs"][0]["results"]
    props_with = results[0]["properties"]
    assert props_with["fuzz_proof"]["engine"] == "libfuzzer"
    assert props_with["topology_proof"]["network_isolated"] is True
    assert _FAKE_SECRET not in str(sarif)
    props_plain = results[1]["properties"]
    assert "fuzz_proof" not in props_plain
    assert "topology_proof" not in props_plain

    # 3. HTML report renders Strict-CSP escaped cards and passes node --check.
    html = generate_interactive_html_report(
        {"id": "t-v32", "status": "completed", "repo_stats": {}},
        [finding_dict],
        locale="en",
    )
    assert HTML_REPORT_CSP in html
    assert "proof-fuzz" in html
    assert "proof-topology" in html
    assert "libfuzzer" in html
    assert "heap-buffer-overflow&lt;b&gt;" in html
    assert "9876" in html
    assert "144" in html
    assert "cross_service_ssrf&lt;svg&gt;" in html
    assert "backend&lt;script&gt;" in html
    assert "Network Isolated" in html
    assert xss_preview not in html
    assert xss_evidence not in html
    assert _FAKE_SECRET not in html

    node_bin = shutil.which("node")
    if node_bin:
        scripts = re.findall(
            r"<script(?:\s+[^>]*)?>(.*?)</script>",
            html,
            flags=re.DOTALL | re.IGNORECASE,
        )
        js_scripts = [s for s in scripts if s.strip() and not s.strip().startswith("{")]
        assert js_scripts, "Expected inline JS script block in HTML report"
        for idx, code in enumerate(js_scripts):
            tmp_js = tmp_path / f"sl_v32_report_check_{idx}.js"
            tmp_js.write_text(code, encoding="utf-8")
            proc = subprocess.run(
                [node_bin, "--check", str(tmp_js)],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0, f"node --check failed: {proc.stderr}"


def test_litellm_adapter_disables_hidden_sdk_and_litellm_retries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import litellm
    import openai

    from app.services.llm.adapters.litellm_adapter import LiteLLMAdapter
    from app.services.llm.types import LLMConfig, LLMMessage, LLMProvider, LLMRequest

    captured: dict[str, Any] = {}

    class _FakeAsyncOpenAI:
        def __init__(self, **kwargs: Any) -> None:
            captured.update(kwargs)

    monkeypatch.setattr(openai, "AsyncOpenAI", _FakeAsyncOpenAI)
    monkeypatch.setattr(litellm.secret_managers.main, "get_secret_bool", lambda _k: False)

    cfg = LLMConfig(
        provider=LLMProvider.OPENAI_COMPATIBLE,
        api_key="test-key",
        model="nvidia-spark/qwen4-35b-a3b",
        base_url="https://api.openai.com/v1",
    )
    adapter = LiteLLMAdapter(cfg)
    adapter._request_client()
    assert captured["max_retries"] == 0

    req = LLMRequest(messages=[LLMMessage(role="user", content="ping")])
    kwargs = adapter._request_kwargs(req)
    assert kwargs["num_retries"] == 0


@pytest.mark.asyncio
async def test_litellm_non_streaming_reasoning_loop_classified_and_skips_inner_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import litellm

    from app.services.llm.adapters.litellm_adapter import LiteLLMAdapter
    from app.services.llm.types import LLMConfig, LLMError, LLMMessage, LLMProvider, LLMRequest

    calls = 0

    async def _fake_acompletion(**_kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        err = litellm.exceptions.APIError(
            status_code=502,
            message="Bad Gateway",
            llm_provider="openai",
            model="qwen4",
        )
        err.body = {"error": {"message": "模型的推理陷入了循环，重复同一段 14 行的内容"}}  # type: ignore[attr-defined]
        raise err

    cfg = LLMConfig(
        provider=LLMProvider.OPENAI_COMPATIBLE,
        api_key="test-key",
        model="nvidia-spark/qwen4-35b-a3b",
        base_url="https://api.openai.com/v1",
    )
    adapter = LiteLLMAdapter(cfg)
    monkeypatch.setattr(adapter, "_request_client", lambda: object())
    monkeypatch.setattr(litellm, "acompletion", _fake_acompletion)

    req = LLMRequest(messages=[LLMMessage(role="user", content="ping")])
    with pytest.raises(LLMError) as exc_info:
        await adapter.complete(req)

    assert calls == 1
    assert getattr(exc_info.value, "error_type", None) == "reasoning_loop"
    assert "复读循环" in str(exc_info.value)


@pytest.mark.asyncio
async def test_blind_repro_retry_detects_reasoning_loop_in_api_response() -> None:
    from app.services.audit_engine.blind_repro.verdict_and_enrichment import _invoke_llm_with_retry
    from app.services.llm.types import LLMError, LLMProvider

    temps: list[float] = []

    class _FakeLLM:
        async def chat_completion(self, *, temperature: float, **_kwargs: Any) -> Any:
            temps.append(temperature)
            raise LLMError(
                "LiteLLM (openai_compatible) API调用失败: API服务异常 (502)",
                LLMProvider.OPENAI_COMPATIBLE,
                502,
                api_response="模型推理重复同一段内容被网关中止",
            )

    with pytest.raises(LLMError):
        await _invoke_llm_with_retry(
            _FakeLLM(),
            messages=[{"role": "user", "content": "hi"}],
            temperature=0.0,
            max_tokens=100,
            max_attempts=4,
            base_delay=0.001,
        )
    assert len(temps) == 2
    assert temps[0] == 0.0
    assert temps[1] > 0.0


@pytest.mark.asyncio
async def test_blind_repro_prefers_chat_completion_stream_and_maps_done() -> None:
    from app.services.audit_engine.blind_repro.verdict_and_enrichment import _invoke_llm_with_retry

    class _StreamLLM:
        def __init__(self) -> None:
            self.non_stream_called = False
            self.stream_kwargs: dict[str, Any] = {}

        async def chat_completion(self, **_kwargs: Any) -> Any:
            self.non_stream_called = True
            raise AssertionError("chat_completion should not be called when stream is available")

        async def chat_completion_stream(self, **kwargs: Any):
            self.stream_kwargs = kwargs
            yield {"type": "reasoning", "content": "thinking..."}
            yield {"type": "token", "content": "ok"}
            yield {
                "type": "done",
                "content": "final payload",
                "finish_reason": "tool_calls",
                "usage": {"total_tokens": 42},
                "tool_calls": [{"id": "c1", "function": {"name": "blind_http_request", "arguments": "{}"}}],
                "reasoning_content": "thinking...",
            }

    llm = _StreamLLM()
    res = await _invoke_llm_with_retry(
        llm,
        messages=[{"role": "user", "content": "probe"}],
        temperature=0.0,
        max_tokens=4096,
        max_attempts=2,
        base_delay=0.001,
    )
    assert not llm.non_stream_called
    assert llm.stream_kwargs["max_tokens"] == 4096
    assert res == {
        "content": "final payload",
        "finish_reason": "tool_calls",
        "usage": {"total_tokens": 42},
        "tool_calls": [{"id": "c1", "function": {"name": "blind_http_request", "arguments": "{}"}}],
        "reasoning_content": "thinking...",
    }


@pytest.mark.asyncio
async def test_blind_repro_stream_reasoning_loop_error_jitters_and_caps() -> None:
    from app.services.audit_engine.blind_repro.verdict_and_enrichment import _invoke_llm_with_retry
    from app.services.llm.types import LLMError

    temps: list[float] = []

    class _LoopStreamLLM:
        async def chat_completion_stream(self, *, temperature: float, **_kwargs: Any):
            temps.append(temperature)
            yield {
                "type": "error",
                "error_type": "reasoning_loop",
                "status_code": 502,
                "user_message": "模型推理陷入复读循环被网关中止",
                "error": "重复同一段内容",
                "api_response": "重复同一段内容",
            }

    with pytest.raises(LLMError) as exc_info:
        await _invoke_llm_with_retry(
            _LoopStreamLLM(),
            messages=[{"role": "user", "content": "hi"}],
            temperature=0.0,
            max_tokens=4096,
            max_attempts=4,
            base_delay=0.001,
        )
    assert getattr(exc_info.value, "error_type", None) == "reasoning_loop"
    assert len(temps) == 2
    assert temps[0] == 0.0
    assert temps[1] > 0.0


@pytest.mark.asyncio
async def test_blackboard_does_not_merge_distinct_empty_symbol_findings_within_3_lines(
    tmp_path: Path,
) -> None:
    board = AuditBlackboard("t-empty-sym", tmp_path / "b")
    f1 = CandidateFinding(
        finding_id="sql-1",
        slice_id="s-1",
        author_agent_id="hunter-1",
        title="SQL injection at query A",
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="high",
        file_path="app/service.py",
        line_start=100,
        line_end=100,
        symbol_name="",
    )
    f2 = CandidateFinding(
        finding_id="sql-2",
        slice_id="s-1",
        author_agent_id="hunter-2",
        title="SQL injection at query B",
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="high",
        file_path="app/service.py",
        line_start=103,
        line_end=103,
        symbol_name="",
    )
    res1 = await board.add_finding(f1)
    res2 = await board.add_finding(f2)
    assert res1.finding_id != res2.finding_id
    snap = await board.to_snapshot()
    assert len(snap["findings"]) == 2


@pytest.mark.asyncio
async def test_phase0_artifact_promotion_preserves_distinct_locations_for_same_rule(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import app.services.audit_engine.artifact_auditor as art_mod
    from app.services.audit_engine.agents.stages.phase0_recon import Phase0ReconMixin

    class _Stub(Phase0ReconMixin):
        def __init__(self) -> None:
            self.root = tmp_path
            self.board = AuditBlackboard("t-art", tmp_path / "t-art")
            self.repo_stats: dict[str, Any] = {}
            self.events: list[str] = []

        async def _event(self, *_args: Any, **_kwargs: Any) -> None:
            return None

        async def _warn(self, msg: str) -> None:
            self.events.append(msg)

    monkeypatch.setattr(
        art_mod,
        "audit_compiled_artifacts",
        lambda _root: {
            "enabled": True,
            "summary": {"total": 2},
            "findings": [
                {
                    "artifact_path": "Dockerfile",
                    "rule_id": "DOCKER-PIPE-SH-001",
                    "severity": "high",
                    "line_start": 4,
                    "indicator": "curl https://a | sh",
                    "title": "Pipe to shell A",
                },
                {
                    "artifact_path": "Dockerfile",
                    "rule_id": "DOCKER-PIPE-SH-001",
                    "severity": "high",
                    "line_start": 12,
                    "indicator": "wget https://b | sh",
                    "title": "Pipe to shell B",
                },
            ],
        },
    )

    stub = _Stub()
    await stub._run_artifact_audit()
    snap = await stub.board.to_snapshot()
    assert len(snap["findings"]) == 2


@pytest.mark.asyncio
async def test_modern_protocol_ws_probe_skips_malformed_explicit_port(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import app.services.audit_engine.agents.stages.live_verify_stage as lvs

    ws_called = False

    async def _fake_ws_probe(_url: str, **_kwargs: Any) -> dict[str, Any]:
        nonlocal ws_called
        ws_called = True
        return {"ok": True}

    monkeypatch.setattr(lvs, "probe_websocket_live", _fake_ws_probe)

    class _BadPortTransport:
        base_url = "http://127.0.0.1:bad"

    report = await lvs._run_modern_protocol_live_probes(
        tmp_path,
        {"modern_protocols": {"websocket": {"endpoints": [{"target": "/ws"}]}}},
        _BadPortTransport(),
        mode="managed_stack",
    )
    assert report is not None
    assert report["websocket"] == []
    assert not ws_called
