"""Wave 8 parity tests for orchestrator, CLI, and quality_analyzer facade forwarding."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app.cli import shadowlens_cli
from app.services.audit_engine import quality_analyzer
from app.services.audit_engine.agents import orchestrator as orch_mod
from app.services.audit_engine.agents.stages.hunter.ensemble import HunterEnsembleMixin
from app.services.audit_engine.agents.stages.hunter.slice_pool import HunterSlicePoolMixin
from app.services.audit_engine.agents.stages.hunter.task_and_joern import HunterTaskAndJoernMixin
from app.services.audit_engine.agents.stages.live_verify import (
    blind_repro_runners,
    blind_repro_stage,
    helpers_and_transports,
    protocol_and_browser,
    sandbox_and_gate,
    shared_http_promotion,
)
from app.services.audit_engine.blackboard import AuditSlice, CandidateFinding, EvidenceStep
from app.services.audit_engine.quality_pkg import ts_lang_analyzer
from app.services.audit_engine.runtime import ModelRole


def _make_finding(
    finding_id: str = "f1",
    *,
    severity: str = "high",
    file_path: str = "app.py",
    verification_tier: str = "tier_a_poc",
    verification_status: str = "confirmed",
    poc_script: str = "",
    poc_output: str = "",
    evidence_chain: list[EvidenceStep] | None = None,
) -> CandidateFinding:
    return CandidateFinding(
        finding_id=finding_id,
        slice_id="s1",
        author_agent_id="hunter-1",
        title=f"Finding {finding_id}",
        vulnerability_type="ssrf",
        cwe_id="CWE-918",
        severity=severity,
        file_path=file_path,
        line_start=10,
        line_end=10,
        poc_script=poc_script,
        poc_output=poc_output,
        verification_tier=verification_tier,
        verification_status=verification_status,
        evidence_chain=evidence_chain
        if evidence_chain is not None
        else [
            EvidenceStep(
                step=1,
                role="sink",
                file_path=file_path,
                line_start=10,
                line_end=10,
                code_snippet="requests.get(url)",
                explanation="Observed sink",
            )
        ],
    )


class _StubBoard:
    def __init__(self, findings: list[CandidateFinding] | None = None) -> None:
        self._lock = asyncio.Lock()
        stored = {f.finding_id: f for f in (findings or [])}
        self._state = SimpleNamespace(findings=stored)
        self.added_slices: list[AuditSlice] = []
        self.added_findings: list[CandidateFinding] = []
        self.artifacts = SimpleNamespace()

    async def to_snapshot(self) -> dict[str, Any]:
        return {
            "task_id": "t1",
            "findings": {fid: f.model_dump() for fid, f in self._state.findings.items()},
            "signals": {},
            "slices": {},
        }

    async def get_finding(self, finding_id: str) -> CandidateFinding | None:
        return self._state.findings.get(finding_id)

    async def add_slice(self, slice_: AuditSlice) -> None:
        self.added_slices.append(slice_)

    async def add_finding(self, cand: CandidateFinding) -> CandidateFinding:
        self._state.findings[cand.finding_id] = cand
        self.added_findings.append(cand)
        return cand

    async def render_prompt_digest(self, *, relevant_files: list[str] | None = None) -> str:
        return "digest"


def _make_slice(slice_id: str = "s1", target_files: list[str] | None = None) -> AuditSlice:
    return AuditSlice(
        slice_id=slice_id,
        slice_type="entrypoint_module",
        title=f"Slice {slice_id}",
        priority="P1",
        target_files=target_files or ["app.py"],
        entry_points=["GET /demo"],
        signal_ids=[],
    )


# ---------------------------------------------------------------------------
# live_verify/ -> orchestrator monkeypatch propagation
# ---------------------------------------------------------------------------


def test_live_verify_blind_repro_runners_honor_orchestrator_patches(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cand = _make_finding("f-env", severity="high")
    board = _StubBoard([cand])
    warnings: list[str] = []
    events: list[tuple[str, str]] = []

    class _Host:
        def __init__(self) -> None:
            self.board = board
            self.root = tmp_path
            self.cancel = asyncio.Event()
            self.config = SimpleNamespace(output_language="en")
            self.repo_stats: dict[str, Any] = {}

        async def _warn(self, text: str) -> None:
            warnings.append(text)

        async def _event(self, kind: str, message: str, **payload: Any) -> None:
            events.append((kind, message))

    applied: list[tuple[str, Any]] = []
    built_results: list[dict[str, Any]] = []
    direct_calls: list[str] = []

    def _fake_repro_cls(**kwargs: Any) -> SimpleNamespace:
        built_results.append(kwargs)
        return SimpleNamespace(
            verdict=kwargs["verdict"],
            mode=kwargs["mode"],
            error=kwargs.get("error"),
            enrichment_used=False,
            evidence_summary="direct-hit",
            missing_info=[],
            http_transcript=[],
        )

    def _fake_apply(finding: CandidateFinding, res: Any) -> None:
        applied.append((finding.finding_id, res.verdict))

    def _fake_direct(finding: CandidateFinding, ev: Any, *, mode: str, target_origin: Any) -> Any:
        direct_calls.append(f"{finding.finding_id}:{mode}:{target_origin}")
        return _fake_repro_cls(verdict="live_reproduced", mode=mode)

    monkeypatch.setattr(orch_mod, "BlindReproResult", _fake_repro_cls)
    monkeypatch.setattr(orch_mod, "apply_blind_repro_to_candidate", _fake_apply)
    monkeypatch.setattr(orch_mod, "build_direct_pass_repro_result", _fake_direct)

    host = _Host()
    live_cfg = SimpleNamespace(mode="managed_stack")
    summary: dict[str, Any] = {
        "attempted": 0,
        "live_reproduced": 0,
        "direct_pass_confirmed": 0,
        "env_error": 0,
        "skipped": 0,
        "enriched_retries": 0,
    }
    asyncio.run(
        blind_repro_runners._record_env_error_for_all(host, [cand], live_cfg, summary, "boom")  # type: ignore[arg-type]
    )
    assert applied == [("f-env", "env_error")]
    assert built_results[0]["error"] == "boom"

    applied.clear()
    asyncio.run(
        blind_repro_runners._execute_against_transport(
            host,  # type: ignore[arg-type]
            [cand],
            live_cfg,
            summary,
            [],
            repro_llm=object(),
            fallback_repro_llm=None,
            prior_lessons=[],
            transport=SimpleNamespace(base_url="http://127.0.0.1:9999"),
            direct_pass_by_id={"f-env": {"evidence": "ok"}},
        )
    )
    assert direct_calls == ["f-env:managed_stack:http://127.0.0.1:9999"]
    assert applied == [("f-env", "live_reproduced")]
    assert summary["direct_pass_confirmed"] == 1


def test_live_verify_blind_repro_stage_honors_orchestrator_patches(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    mediums = [
        _make_finding(
            f"m{i}",
            severity="medium",
            poc_script="GET /items HTTP/1.1",
            verification_tier="tier_c_static",
        )
        for i in range(3)
    ]
    board = _StubBoard(mediums)
    seen: dict[str, Any] = {"distilled": None, "transport_wrapped": False, "jar_created": 0}

    class _FakeJar:
        def __init__(self) -> None:
            seen["jar_created"] += 1

        def to_public_dict(self) -> dict[str, Any]:
            return {"patched": True}

    class _FakeStack:
        runtime_credentials: dict[str, str] = {}
        runtime_notes = None

        def __init__(self, blueprint: Any, root: Path, **kwargs: Any) -> None:
            self.blueprint = blueprint

        async def start(self) -> None:
            return None

        async def close(self) -> None:
            return None

    class _FakeTransport:
        base_url = "http://127.0.0.1:8080"

        def __init__(self, stack: Any) -> None:
            seen["transport_wrapped"] = isinstance(stack, _FakeStack)

    async def _fake_run_repro(cand: CandidateFinding, **kwargs: Any) -> SimpleNamespace:
        return SimpleNamespace(
            verdict="report_incomplete",
            error=None,
            evidence_summary="ok",
            missing_info=[],
            http_transcript=[],
            enrichment_used=False,
        )

    def _fake_load_lessons(path: Any) -> list[dict[str, Any]]:
        seen["loaded_lessons"] = True
        return [{"failure_category": "auth"}]

    def _fake_distill(records: list[dict[str, Any]], *, storage_path: Any) -> dict[str, int]:
        seen["distilled"] = [r["finding_id"] for r in records]
        return {"total_lessons": 7}

    async def _fake_proto(*args: Any, **kwargs: Any) -> None:
        return None

    monkeypatch.setattr(orch_mod, "_MAX_MEDIUM_BLIND_REPRO_FINDINGS", 1)
    monkeypatch.setattr(orch_mod, "load_repro_lessons", _fake_load_lessons)
    monkeypatch.setattr(orch_mod, "MultiRoleSessionJar", _FakeJar)
    monkeypatch.setattr(orch_mod, "ManagedStackHttpTransport", _FakeTransport)
    monkeypatch.setattr(orch_mod, "distill_repro_failure_lessons", _fake_distill)
    monkeypatch.setattr(orch_mod, "detect_stack_blueprint", lambda *a, **kw: {"kind": "stub"})
    monkeypatch.setattr(orch_mod, "ManagedLiveStack", _FakeStack)
    monkeypatch.setattr(orch_mod, "provision_multirole_sessions", lambda *a, **kw: None)
    monkeypatch.setattr(orch_mod, "extract_route_matrix", lambda *a, **kw: {})
    monkeypatch.setattr(orch_mod, "_run_modern_protocol_live_probes", _fake_proto)
    monkeypatch.setattr(orch_mod, "run_blind_reproduction_for_finding", _fake_run_repro)
    monkeypatch.setattr(orch_mod, "apply_blind_repro_to_candidate", lambda *a, **kw: None)

    class _Stage(blind_repro_stage.BlindReproStageMixin):
        def __init__(self) -> None:
            self.board = board
            self.root = tmp_path
            self.cancel = asyncio.Event()
            self.status = "running"
            self.audit_domain = "security"
            self.repo_stats: dict[str, Any] = {}
            self.config = SimpleNamespace(
                task_id="t1",
                project_id="p1",
                audit_domain="security",
                output_language="en",
                live_verification={"mode": "managed_stack", "trigger_severities": ["medium"]},
                reproducer_llm=object(),
            )
            self.gateway = SimpleNamespace(for_role=lambda _role: object())

        async def _warn(self, text: str) -> None:
            return None

        async def _event(self, kind: str, message: str, **payload: Any) -> None:
            return None

    stage = _Stage()
    asyncio.run(stage._run_blind_live_reproduction())
    assert seen["loaded_lessons"] is True
    assert seen["jar_created"] == 1
    assert seen["transport_wrapped"] is True
    assert seen["distilled"] == ["m0"]
    assert stage.repo_stats["blind_live_reproduction"]["distilled_lessons"] == 7
    assert stage.repo_stats["blind_live_reproduction"]["sessions"] == {"patched": True}


def test_live_verify_protocol_sandbox_shared_http_and_direct_pass_honor_orchestrator_patches(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # 1. protocol_and_browser.py
    calls: list[str] = []

    async def _fake_gql(base_url: str, **kwargs: Any) -> dict[str, Any]:
        calls.append("graphql")
        return {"ok": True}

    async def _fake_ws(ws_url: str, **kwargs: Any) -> dict[str, Any]:
        calls.append("ws")
        return {"ok": True}

    async def _fake_grpc(host: str, port: int, **kwargs: Any) -> dict[str, Any]:
        calls.append("grpc")
        return {"ok": True}

    async def _fake_mcp(root: Path, cmd: list[str], **kwargs: Any) -> dict[str, Any]:
        calls.append("mcp")
        return {"ok": True}

    monkeypatch.setattr(orch_mod, "probe_graphql_live", _fake_gql)
    monkeypatch.setattr(orch_mod, "probe_websocket_live", _fake_ws)
    monkeypatch.setattr(orch_mod, "probe_grpc_reflection_live", _fake_grpc)
    monkeypatch.setattr(orch_mod, "probe_mcp_sandbox_live", _fake_mcp)

    report = asyncio.run(
        protocol_and_browser._run_modern_protocol_live_probes(
            tmp_path,
            {
                "routes": [{"path": "/graphql"}],
                "modern_protocols": {
                    "graphql": {"schemas": ["s.graphql"]},
                    "websocket": {"endpoints": [{"target": "/ws"}]},
                    "grpc": {"services": ["Svc"]},
                    "ai_mcp": {"mcp_servers": [{"file_path": "srv.py"}]},
                },
            },
            SimpleNamespace(base_url="http://127.0.0.1:8000"),
            mode="managed_stack",
        )
    )
    assert report is not None
    assert calls == ["graphql", "ws", "grpc", "mcp"]

    # 2. sandbox_and_gate.py
    monkeypatch.setattr(orch_mod, "_VERIFIER_BASE_ITERATIONS", 31)
    monkeypatch.setattr(orch_mod, "_VERIFIER_HIGH_MULTIHOP_ITERATIONS", 47)
    monkeypatch.setattr(orch_mod, "_VERIFIER_EXTENSION_ITERATIONS", 9)
    gate = sandbox_and_gate.SandboxAndGateMixin()
    assert gate._verifier_iteration_budget({"severity": "low", "evidence_chain": []}) == (31, 9)
    assert gate._verifier_iteration_budget(
        {
            "severity": "high",
            "evidence_chain": [
                {"file_path": "a.py"},
                {"file_path": "b.py"},
                {"file_path": "c.py"},
            ],
        }
    ) == (47, 9)

    # 3. shared_http_promotion.py
    monkeypatch.setattr(orch_mod, "_SHARED_ALLOWED_METHODS", frozenset({"TRACE"}))
    monkeypatch.setattr(
        orch_mod, "_SHARED_CURL_METHOD_RE", re.compile(r"VERB=(\w+)")
    )
    monkeypatch.setattr(
        orch_mod, "_SHARED_CURL_HEADER_RE", re.compile(r"HDR='([^']*)'|HDR=\"([^\"]*)\"")
    )
    monkeypatch.setattr(
        orch_mod, "_SHARED_CURL_DATA_RE", re.compile(r"BODY='([^']*)'|BODY=\"([^\"]*)\"")
    )
    monkeypatch.setattr(
        orch_mod,
        "_SHARED_RAW_HTTP_REQ_RE",
        re.compile(r"(?m)^RAW\s+(TRACE)\s+(\S+)$"),
    )
    cands = shared_http_promotion.SharedHttpPromotionMixin._extract_shared_live_http_candidates(
        "curl VERB=TRACE HDR='X-Test: 1' BODY='k=v' http://127.0.0.1:8080/p\nRAW TRACE /r",
        "",
        None,
        port=8080,
        base_url="http://127.0.0.1:8080",
    )
    assert ("TRACE", "http://127.0.0.1:8080/p", {"X-Test": "1"}, "k=v") in cands
    assert ("TRACE", "http://127.0.0.1:8080/r", {}, None) in cands

    monkeypatch.setattr(orch_mod, "_SHARED_HTTP_STATUS_RE", re.compile(r"CUSTOM_OUT=(\d{3})"))
    monkeypatch.setattr(orch_mod, "_SHARED_LABEL_STATUS_RE", re.compile(r"$^"))
    monkeypatch.setattr(orch_mod, "_SHARED_JSON_STATUS_RE", re.compile(r"$^"))
    monkeypatch.setattr(
        orch_mod, "_SHARED_RESPONSE_STATUS_LINE_RE", re.compile(r"^CUSTOM_RESP=(\d{3})")
    )
    monkeypatch.setattr(
        orch_mod,
        "build_burp_and_curl_evidence",
        lambda *a, **kw: {"patched_evidence": kw["status_code"]},
    )
    finding = _make_finding(
        "f-shared",
        poc_script="curl VERB=TRACE http://127.0.0.1:8080/p",
        poc_output="CUSTOM_OUT=200",
    )
    promo_board = _StubBoard([finding])

    class _Promo(shared_http_promotion.SharedHttpPromotionMixin):
        board = promo_board  # type: ignore[assignment]

    fake_sandbox = SimpleNamespace(exec=lambda cmd, timeout=8.0: (0, "CUSTOM_RESP=200\n", ""))
    shared_app = SimpleNamespace(
        ready=True,
        sandbox=fake_sandbox,
        spec=SimpleNamespace(port=8080),
        base_url="http://127.0.0.1:8080",
        session_id="sess-1",
    )
    promoted = asyncio.run(
        _Promo()._promote_shared_live_http_finding("f-shared", shared_app)  # type: ignore[arg-type]
    )
    assert promoted is not None
    assert promoted["verification_artifact"]["patched_evidence"] == 200

    # 4. helpers_and_transports.py
    monkeypatch.setattr(
        orch_mod,
        "extract_confirmed_authz_direct_pass",
        lambda report, *, findings: [{"matched_finding_ids": ["f-authz"], "marker": "patched"}],
    )
    indexed = helpers_and_transports._index_direct_pass_evidence({"ok": True}, [])
    assert indexed["f-authz"]["marker"] == "patched"


# ---------------------------------------------------------------------------
# hunter/ -> orchestrator monkeypatch propagation
# ---------------------------------------------------------------------------


def test_hunter_ensemble_honors_orchestrator_patches(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen: list[str] = []

    def _fake_build_passes(base_llm: Any, *args: Any, **kwargs: Any) -> list[dict[str, Any]]:
        seen.append("build")
        return [
            {
                "pass_index": 1,
                "label": "p1",
                "provider": "stub",
                "model": "m1",
                "temperature": 0.0,
                "perspective_hint": "",
                "llm_service": base_llm,
            }
        ]

    def _fake_order(slices: list[AuditSlice], pass_idx: int) -> list[AuditSlice]:
        seen.append(f"order:{pass_idx}")
        return list(slices)

    def _fake_merge(outcomes: list[Any], **kwargs: Any) -> tuple[list[CandidateFinding], dict[str, Any]]:
        seen.append("merge")
        return [], {
            "raw_candidates_total": 0,
            "merged_candidates_total": 0,
            "unanimous_count": 0,
            "majority_count": 0,
            "single_pass_count": 0,
        }

    monkeypatch.setattr(orch_mod, "build_ensemble_pass_llms", _fake_build_passes)
    monkeypatch.setattr(orch_mod, "order_slices_for_pass", _fake_order)
    monkeypatch.setattr(orch_mod, "merge_ensemble_pass_findings", _fake_merge)

    class _Ens(HunterEnsembleMixin):
        def __init__(self) -> None:
            self._ensemble_state: dict[str, Any] = {}
            self.board = _StubBoard()
            self.task_dir = tmp_path
            self.slices = [_make_slice()]
            self.gateway = SimpleNamespace(llm_service=object(), service=object())
            self.config = SimpleNamespace(
                ensemble_pass_llms=None,
                ensemble_config={"execution_mode": "sequential"},
                role_models={},
                audit_temperature=0.0,
                output_language="en",
            )
            self.cancel = asyncio.Event()
            self.budget_limited = False
            self.partial = False
            self.status = "running"
            self.nodes: dict[str, Any] = {}
            self.repo_stats: dict[str, Any] = {}
            self.on_checkpoint = None
            self.budget = SimpleNamespace(usage_for=lambda _aid: SimpleNamespace(total_tokens=0))
            self.coverage_ledger = None
            self.slicer = SimpleNamespace(variants=lambda *a: [])

        async def _event(self, kind: str, message: str, **payload: Any) -> None:
            return None

        async def _pool(self, items: Any, work: Any) -> None:
            for item in items:
                await work(item)

        async def _build_hunter_task(self, *args: Any, **kwargs: Any) -> tuple[dict[str, Any], int, int]:
            return {}, 1, 0

        def _resolve_hunter_prompt(self, slice_type: str, base_prompt: str) -> Any:
            return SimpleNamespace(content=base_prompt, is_external=False)

        def _localize_prompt(self, prompt: str, *, include_template: bool = True) -> str:
            return prompt

        async def _agent(self, *args: Any, slice_: AuditSlice | None = None, **kwargs: Any) -> None:
            if slice_ is not None:
                slice_.status = "completed"

    asyncio.run(_Ens()._run_ensemble_hunters())
    assert seen == ["build", "order:1", "merge"]


def test_hunter_slice_pool_honors_orchestrator_patches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {"grouped": False, "tier_called": False, "full_saves": 0, "slice_saves": 0}
    f1 = _make_finding("f1")
    f1.hard_gate_passed = True
    f1.critic_verdict = None
    board = _StubBoard([f1])

    def _fake_group(ready: list[dict[str, Any]], **kwargs: Any) -> list[list[dict[str, Any]]]:
        seen["grouped"] = True
        return [ready]

    def _fake_tier(slice_view: dict[str, Any], **kwargs: Any) -> tuple[str, Any]:
        seen["tier_called"] = True
        return "deep", kwargs["default_gateway"]

    monkeypatch.setattr(orch_mod, "group_findings_for_critic", _fake_group)
    monkeypatch.setattr(orch_mod, "select_hunter_tier", _fake_tier)
    monkeypatch.setattr(orch_mod, "_FULL_SLICE_INTERVAL", 2)

    class _Pool(HunterSlicePoolMixin):
        def __init__(self) -> None:
            self.board = board
            self.slices = [_make_slice(f"s{i}") for i in range(1, 5)]
            self.config = SimpleNamespace(
                audit_profile="standard",
                enable_verifier=False,
                max_concurrency=1,
                force_full_reaudit=False,
                role_models={},
            )
            self._streaming_active = True
            self._streaming_critic_locks: dict[str, asyncio.Lock] = {}
            self.audit_domain = "security"
            self.call_chains: list[Any] = []
            self.repo_stats: dict[str, Any] = {}
            self.slice_checkpoints: dict[str, Any] = {}
            self.coverage_ledger = None
            self.cancel = asyncio.Event()
            self.budget_limited = False
            self.gateway = SimpleNamespace(fatal_error=None)
            self.slots = asyncio.Semaphore(1)
            self.on_checkpoint = object()
            self.warnings: list[str] = []
            self._checkpoint_warning_count = 0
            self._owns_sandbox = False
            self.taint_ready = True
            self.phase = "hunting"
            self.on_state_sync = None

        async def _init_slice_semantic_cache(self) -> tuple[Any, bool, bool]:
            return None, False, False

        def _is_small_security_repo(self) -> bool:
            return True

        async def _try_reuse_slice_from_memory(self, slice_: AuditSlice) -> bool:
            return False

        async def _record_slice_to_memory(self, slice_: AuditSlice) -> None:
            return None

        async def _build_hunter_task(self, *args: Any, **kwargs: Any) -> tuple[dict[str, Any], int, int]:
            return {}, 1, 0

        def _resolve_hunter_prompt(self, slice_type: str, base_prompt: str) -> Any:
            return SimpleNamespace(content=base_prompt, is_external=False)

        def _localize_prompt(self, prompt: str, *, include_template: bool = True) -> str:
            return prompt

        def _gateway_for_adaptive_role(self, role: ModelRole, **kwargs: Any) -> Any:
            return self.gateway

        async def _agent(self, *args: Any, slice_: AuditSlice | None = None, **kwargs: Any) -> None:
            if slice_ is not None:
                slice_.status = "completed"

        async def _pool(self, items: Any, work: Any) -> None:
            for item in items:
                await work(item)

        async def _save_orchestrator_checkpoint(self, kind: str, name: str) -> None:
            if kind == "slice":
                seen["full_saves"] += 1

        async def _save_slice_state(self, slice_: AuditSlice) -> None:
            seen["slice_saves"] += 1

        async def _review_one(self, finding: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
            return {**finding, "critic_verdict": "accepted"}

        async def _event(self, kind: str, message: str, **payload: Any) -> None:
            return None

        async def _stop_shared_live_app(self) -> None:
            return None

    asyncio.run(_Pool()._hunters(streaming=True))
    assert seen["grouped"] is True
    assert seen["tier_called"] is True
    # 4 slices with interval=2 -> full saves on completed in {1, 2, 4}, slice save on #3
    assert seen["full_saves"] == 3
    assert seen["slice_saves"] == 1


def test_hunter_task_and_joern_honors_orchestrator_patches(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        orch_mod,
        "build_slice_prefetch_packet",
        lambda *args, **kwargs: {"sentinel": "patched_prefetch"},
    )
    monkeypatch.setattr(
        orch_mod,
        "_STANDARD_EXTERNAL_HUNTER_ROLES",
        ("custom_fallback_role",),
    )
    sentinel_joern = object()
    monkeypatch.setattr(orch_mod, "_DEFAULT_RUN_HYBRID_JOERN_ENRICHMENT", sentinel_joern)
    monkeypatch.setattr(orch_mod, "run_hybrid_joern_enrichment", sentinel_joern)
    monkeypatch.setattr(orch_mod, "PersistentSandbox", object)
    chosen_llm = object()
    monkeypatch.setattr(orch_mod, "select_adaptive_role_llm", lambda *args, **kwargs: chosen_llm)

    class _TaskHost(HunterTaskAndJoernMixin):
        def __init__(self) -> None:
            self.config = SimpleNamespace(
                audit_profile="standard",
                target_vulnerabilities=None,
                output_language="en",
                max_hunter_iterations=None,
                use_sandbox=True,
                enable_hybrid_joern=True,
                engine_mode="standard",
                hybrid_joern_top_n=2,
                task_id="t1",
                exclude_patterns=(),
            )
            self.board = _StubBoard()
            self.shared_context_prefix = ""
            self.recon_model = None
            self.call_supergraph = None
            self.call_chains = []
            self.compositional_summaries = {}
            self.framework_truth = None
            self.root = tmp_path
            self.steering_directives = []
            self.audit_domain = "security"
            self.cancel = asyncio.Event()
            self.budget_limited = False
            self.sandbox = None
            self._owns_sandbox = True
            self.repo_stats: dict[str, Any] = {}
            self.budget = SimpleNamespace()
            self.gateway = SimpleNamespace(
                service=object(),
                _overrides={},
                for_role=lambda _role: None,
            )
            self.external_pack = SimpleNamespace(
                resolve_prompt=lambda key, base: SimpleNamespace(
                    content=key, is_external=(key == "hunter.custom_fallback_role")
                )
            )

        async def _packet(self, items: Any, *, max_inline_chars: int = 0) -> Any:
            return items

        def _prompt_template_meta(self) -> None:
            return None

        def _taint_engine_skipped(self) -> bool:
            return False

        def _norm_rel_path(self, value: str | None) -> str:
            return (value or "").replace("\\", "/").lstrip("./")

    host = _TaskHost()
    task, _iters, _ext = asyncio.run(host._build_hunter_task({"signals": {}}, _make_slice()))
    assert task["prefetch_packet"] == {"sentinel": "patched_prefetch"}

    resolved = host._resolve_hunter_prompt("weird_role", "base")
    assert resolved.is_external is True
    assert resolved.content == "hunter.custom_fallback_role"

    asyncio.run(host._maybe_run_hybrid_joern())
    assert host.repo_stats["hybrid_joern"]["fallback_reason"] == "mocked_sandbox"

    gw = host._gateway_for_adaptive_role(ModelRole.HUNTER)
    assert gw.for_role(ModelRole.HUNTER) is chosen_llm


# ---------------------------------------------------------------------------
# CLI sibling dispatch & quality_analyzer._node_text forwarding
# ---------------------------------------------------------------------------


def test_cli_sibling_dispatch_honors_facade_monkeypatches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def _fake_patches(args: Any, *, transport: Any = None, verified_only: bool = False) -> int:
        calls.append(f"patches:{args.task_id}:{verified_only}")
        return 11

    def _fake_instant(args: Any, *, transport: Any = None) -> int:
        calls.append(f"instant:{args.file}")
        return 22

    def _fake_audit(args: Any, *, transport: Any = None, sleep_fn: Any = None) -> int:
        calls.append(f"audit:{args.project_id}")
        return 33

    monkeypatch.setattr(shadowlens_cli, "_run_patches", _fake_patches)
    monkeypatch.setattr(shadowlens_cli, "_run_instant", _fake_instant)
    monkeypatch.setattr(shadowlens_cli, "_run_audit", _fake_audit)

    assert shadowlens_cli.main(["export-patch", "--task-id", "t9", "--verified-only"]) == 11
    assert shadowlens_cli.main(["scan", "--file", "demo.py"]) == 22
    assert shadowlens_cli.main(["scan", "--project-id", "p9"]) == 33
    assert calls == ["patches:t9:True", "instant:demo.py", "audit:p9"]


def test_quality_analyzer_node_text_monkeypatch_propagates_to_java_base_type(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        quality_analyzer,
        "_node_text",
        lambda _node: "java.sql.PreparedStatement<String>",
    )
    assert ts_lang_analyzer._java_base_type(object()) == "PreparedStatement"
