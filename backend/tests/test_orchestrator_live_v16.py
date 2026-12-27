"""Tests for ShadowLens v16 orchestrator login-first sessions & real patch auto-verification."""

from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app.services.audit_engine.agents import orchestrator as orch_mod
from app.services.audit_engine.agents.orchestrator import AuditOrchestrator
from app.services.audit_engine.blackboard import AuditBlackboard, CandidateFinding
from app.services.audit_engine.blind_reproducer import BlindReproResult, LiveVerificationConfig
from app.services.audit_engine.live_authz_prober import MultiRoleSessionJar
from app.services.audit_engine.patch_auto_verifier import (
    PATCH_FAILED,
    PATCH_SKIPPED,
    PATCH_STILL_VULNERABLE,
    PATCH_VERIFIED,
    auto_verify_top_patches,
    verify_single_finding_patch,
)
from app.services.audit_engine.pipeline import AuditPipelineConfig
from app.services.audit_engine.runtime import TaskEventBus
from app.services.audit_engine.sandbox.live_stack_deployer import StackBlueprint
from app.services.llm import LLMService
from app.services.llm import types as llm_types
from app.services.llm.factory import LLMFactory
from app.services.llm.types import LLMConfig, LLMProvider


class _StubLLM:
    pass


def _make_orch(
    tmp_path: Path,
    *,
    task_id: str = "t-v16",
    live_verification: dict[str, Any] | None = None,
    reproducer_llm: Any = None,
) -> AuditOrchestrator:
    cfg = AuditPipelineConfig(
        project_root=tmp_path,
        task_id=task_id,
        live_verification=live_verification,
        reproducer_llm=reproducer_llm or _StubLLM(),
    )
    orch = AuditOrchestrator.__new__(AuditOrchestrator)
    orch.config = cfg
    orch.root = tmp_path
    orch.cancel = asyncio.Event()
    orch.status = "completed"
    orch.phase = "verification"
    orch.repo_stats = {}
    orch.warnings = []
    orch.bus = TaskEventBus(task_id)
    orch.root_node = SimpleNamespace(agent_id="orchestrator")
    orch.board = AuditBlackboard(task_id, tmp_path)
    orch.sandbox = None
    orch._baseline_had_sandbox = True
    orch.framework_truth = SimpleNamespace(frameworks=["fastapi"])
    orch._raw_route_matrix = {"routes": [{"method": "POST", "path": "/api/auth/login"}]}
    orch._live_cfg_last = None
    orch._live_sessions = None
    orch._repro_llm = None
    orch.recon_model = None
    return orch


def _write_patchable_repo(tmp_path: Path) -> tuple[Path, str]:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    diff = "--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-VALUE = 1\n+VALUE = 2\n"
    return repo, diff


def _make_finding_dict(
    finding_id: str,
    fix_diff: str,
    *,
    severity: str = "high",
    tier: str = "tier_a_live_verified",
) -> dict[str, Any]:
    return {
        "finding_id": finding_id,
        "author_agent_id": "hunter-1",
        "title": f"Finding {finding_id}",
        "vulnerability_type": "broken_access_control",
        "severity": severity,
        "critic_verdict": "accepted",
        "verification_tier": tier,
        "file_path": "app.py",
        "fix_diff": fix_diff,
    }


@pytest.mark.asyncio
async def test_login_first_candidate_sorting_and_fallback_jar_refresh(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    call_order: list[str] = []
    seen_sessions: list[Any] = []
    harvested_token = "Bearer super-secret-harvested-token-999"

    class _FakeStack:
        def __init__(self, blueprint, project_root, *, task_id, allow_dependency_cache=False, **kw):
            self.base_url = "http://app:8000"
            self.runtime_credentials = {}
            self.runtime_notes = ""

        async def start(self) -> None:
            pass

        async def close(self) -> None:
            pass

    def _failing_provision(*_args, **_kwargs):
        raise RuntimeError("DB seeding failed")

    async def _fake_repro(cand, *, sessions=None, **_kwargs):
        call_order.append(cand.finding_id)
        seen_sessions.append(sessions)
        if cand.finding_id == "f-high-poc-login":
            sessions.set_session(
                "user_a",
                headers={"Authorization": harvested_token},
                username="alice",
            )
            sessions.add_redaction_secret("super-secret-harvested-token-999")
        return BlindReproResult(
            verdict="live_reproduced",
            mode="managed_stack",
            evidence_summary="Reproduced against live endpoint",
            previous_verification_tier=cand.verification_tier,
            resulting_verification_tier="tier_a_live_verified",
        )

    monkeypatch.setattr(
        orch_mod,
        "detect_stack_blueprint",
        lambda _root, **_kw: StackBlueprint(language="python", framework="fastapi"),
    )
    monkeypatch.setattr(orch_mod, "ManagedLiveStack", _FakeStack)
    monkeypatch.setattr(orch_mod, "provision_multirole_sessions", _failing_provision)
    monkeypatch.setattr(
        orch_mod,
        "probe_live_authz_matrix",
        lambda *_a, **_kw: {"findings": [], "routes_probed": 0},
    )
    monkeypatch.setattr(orch_mod, "run_blind_reproduction_for_finding", _fake_repro)

    orch = _make_orch(
        tmp_path,
        live_verification={
            "mode": "managed_stack",
            "trigger_severities": ["critical", "high", "medium"],
        },
    )
    candidates = [
        CandidateFinding(
            finding_id="f-crit-bare",
            author_agent_id="h1",
            title="Critical bare",
            vulnerability_type="sqli",
            severity="critical",
            file_path="a.py",
            critic_verdict="accepted",
            verification_tier="tier_c_static",
        ),
        CandidateFinding(
            finding_id="f-high-bare-a",
            author_agent_id="h1",
            title="High bare A",
            vulnerability_type="xss",
            severity="high",
            file_path="b.py",
            critic_verdict="accepted",
            verification_tier="tier_c_static",
        ),
        CandidateFinding(
            finding_id="f-high-only-path",
            author_agent_id="h1",
            title="Only login path",
            vulnerability_type="xss",
            severity="high",
            file_path="c.py",
            summary="GET /login renders banner",
            critic_verdict="accepted",
            verification_tier="tier_c_static",
        ),
        CandidateFinding(
            finding_id="f-high-only-cred",
            author_agent_id="h1",
            title="Only credential word",
            vulnerability_type="info_disclosure",
            severity="high",
            file_path="d.py",
            summary="Config exposes password field",
            critic_verdict="accepted",
            verification_tier="tier_c_static",
        ),
        CandidateFinding(
            finding_id="f-high-poc-login",
            author_agent_id="h1",
            title="High PoC login",
            vulnerability_type="idor",
            severity="high",
            file_path="e.py",
            poc_script="POST /api/auth/login {'username':'alice','password':'pw'}",
            critic_verdict="accepted",
            verification_tier="tier_c_static",
        ),
        CandidateFinding(
            finding_id="f-high-artifact-login",
            author_agent_id="h1",
            title="High artifact login",
            vulnerability_type="idor",
            severity="high",
            file_path="f.py",
            verification_artifact={"steps": ["POST /auth/token", "capture access_token"]},
            critic_verdict="accepted",
            verification_tier="tier_c_static",
        ),
        CandidateFinding(
            finding_id="f-med-summary-login",
            author_agent_id="h1",
            title="Medium summary login",
            vulnerability_type="csrf",
            severity="medium",
            file_path="g.py",
            summary="Authenticate via /signin to obtain a session cookie.",
            critic_verdict="accepted",
            verification_tier="tier_c_static",
        ),
    ]
    for cand in candidates:
        await orch.board.add_finding(cand)

    await orch._run_blind_live_reproduction()

    assert call_order == [
        "f-high-artifact-login",
        "f-high-poc-login",
        "f-med-summary-login",
        "f-crit-bare",
        "f-high-bare-a",
        "f-high-only-cred",
        "f-high-only-path",
    ]
    assert isinstance(orch._live_sessions, MultiRoleSessionJar)
    assert all(s is orch._live_sessions for s in seen_sessions)
    assert orch._live_cfg_last is not None
    assert orch._live_cfg_last.mode == "managed_stack"
    assert orch._raw_route_matrix == {"routes": [{"method": "POST", "path": "/api/auth/login"}]}

    sessions_pub = orch.repo_stats["blind_live_reproduction"]["sessions"]
    assert "user_a" in sessions_pub["roles"]
    assert sessions_pub["sessions"]["user_a"]["header_names"] == ["Authorization"]
    assert "super-secret-harvested-token-999" not in json.dumps(orch.repo_stats)


@pytest.mark.asyncio
async def test_external_staging_provisions_role_credentials_via_loop_adapter(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}
    outer_loop = asyncio.get_running_loop()

    class _FakeStagingTransport:
        def __init__(self, staging_url: str, *, allow_private_staging: bool = False):
            self.base_url = staging_url

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_exc):
            return None

        async def probe_http(self, method: str, path: str, **_kw):
            assert asyncio.get_running_loop() is outer_loop
            seen["probe_call"] = (method, path)
            return {"status_code": 200, "headers": {}, "body_preview": "ok"}

    def _fake_provision(adapter, truth, route_matrix, **kwargs):
        seen["is_external"] = getattr(adapter, "is_external_staging", False)
        seen["seed_accounts"] = kwargs.get("seed_accounts")
        seen["role_credentials"] = kwargs.get("role_credentials")
        res = adapter._probe_http_sync("POST", "/api/auth/login", body={"username": "u"})
        seen["probe_status"] = res["status_code"]
        jar = MultiRoleSessionJar()
        jar.set_session("user_a", cookies={"sid": "staging-secret-cookie"}, username="alice")
        jar.add_redaction_secret("staging-secret-cookie")
        return jar

    async def _fake_repro(cand, *, sessions=None, **_kwargs):
        seen["repro_roles"] = sessions.available_roles()
        return BlindReproResult(
            verdict="live_reproduced",
            mode="external_staging",
            evidence_summary="Confirmed on staging",
            previous_verification_tier=cand.verification_tier,
            resulting_verification_tier="tier_a_live_verified",
        )

    role_creds = {"user_a": {"username": "alice", "password": "staging-secret-password"}}
    ext_cfg = SimpleNamespace(
        mode="external_staging",
        staging_url="https://staging.example.com",
        allow_private_staging=False,
        trigger_severities=["high"],
        allow_dependency_cache=False,
        max_steps_per_finding=6,
        enable_enrichment_retry=True,
        role_credentials=role_creds,
    )

    monkeypatch.setattr(
        orch_mod, "deserialize_live_verification_from_storage", lambda _raw: ext_cfg
    )
    monkeypatch.setattr(orch_mod, "ExternalStagingHttpTransport", _FakeStagingTransport)
    monkeypatch.setattr(orch_mod, "provision_multirole_sessions", _fake_provision)
    monkeypatch.setattr(orch_mod, "run_blind_reproduction_for_finding", _fake_repro)

    orch = _make_orch(
        tmp_path,
        live_verification={
            "mode": "external_staging",
            "staging_url": "https://staging.example.com",
        },
    )
    await orch.board.add_finding(
        CandidateFinding(
            finding_id="f-ext-1",
            author_agent_id="h1",
            title="Staging IDOR",
            vulnerability_type="idor",
            severity="high",
            critic_verdict="accepted",
            verification_tier="tier_c_static",
        )
    )

    await orch._run_blind_live_reproduction()

    assert seen["is_external"] is True
    assert seen["seed_accounts"] is False
    assert seen["role_credentials"] == role_creds
    assert seen["probe_call"] == ("POST", "/api/auth/login")
    assert seen["probe_status"] == 200
    assert seen["repro_roles"] == ["user_a"]
    pub = orch.repo_stats["blind_live_reproduction"]["sessions"]
    assert pub["roles"] == ["user_a"]
    assert "staging-secret-cookie" not in json.dumps(orch.repo_stats)
    assert "staging-secret-password" not in json.dumps(orch.repo_stats)


def test_auto_verify_top_patches_poc_runner_factory_and_backwards_compat(tmp_path: Path) -> None:
    repo, diff = _write_patchable_repo(tmp_path)
    findings = [
        _make_finding_dict("f-1", diff, severity="critical"),
        _make_finding_dict("f-2", diff, severity="high"),
        _make_finding_dict("f-3", diff, severity="high"),
    ]

    # Backwards compatible default without runner -> PATCH_SKIPPED
    skipped = auto_verify_top_patches(findings[:1], repo)
    assert skipped["f-1"].patch_status == PATCH_SKIPPED

    # Explicit poc_runner takes precedence over poc_runner_factory
    factory_called = {"count": 0}

    def _unused_factory(_finding):
        factory_called["count"] += 1
        return lambda *_a, **_kw: True

    explicit_res = auto_verify_top_patches(
        findings[:1],
        repo,
        poc_runner=lambda *_a, **_kw: False,
        poc_runner_factory=_unused_factory,
    )
    assert explicit_res["f-1"].patch_status == PATCH_VERIFIED
    assert factory_called["count"] == 0

    # Per-finding factory dispatch: blocked, still vulnerable, raised exception
    seen_ids: list[str] = []

    def _factory(finding):
        fid = finding["finding_id"]
        seen_ids.append(fid)

        def _runner(_workspace: Path, phase: str = "after", **_kw) -> bool:
            assert phase == "after"
            if fid == "f-1":
                return False
            if fid == "f-2":
                return True
            raise RuntimeError("boom")

        return _runner

    outcomes = auto_verify_top_patches(findings, repo, max_auto=3, poc_runner_factory=_factory)
    assert seen_ids == ["f-1", "f-2", "f-3"]
    assert outcomes["f-1"].patch_status == PATCH_VERIFIED
    assert outcomes["f-2"].patch_status == PATCH_STILL_VULNERABLE
    assert outcomes["f-3"].patch_status == PATCH_FAILED

    # known_live_confirmed=False triggers before phase and fails closed if before raises
    before_phases: list[str] = []

    def _before_failing_runner(_workspace: Path, phase: str = "after", **_kw) -> bool:
        before_phases.append(phase)
        raise RuntimeError("baseline failed")

    res_before = verify_single_finding_patch(
        findings[0],
        repo,
        poc_runner=_before_failing_runner,
        known_live_confirmed=False,
    )
    assert before_phases == ["before"]
    assert res_before.patch_status == PATCH_FAILED


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("verdict", "expected_status", "expected_after_blocked"),
    [
        ("unreproducible_likely_fp", PATCH_VERIFIED, True),
        ("live_reproduced", PATCH_STILL_VULNERABLE, False),
        ("env_error", PATCH_FAILED, None),
        ("report_incomplete", PATCH_FAILED, None),
        ("skipped", PATCH_FAILED, None),
        ("not_reproduced", PATCH_FAILED, None),
    ],
)
async def test_orchestrator_auto_patch_verification_verdict_mapping(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    verdict: str,
    expected_status: str,
    expected_after_blocked: bool | None,
) -> None:
    repo, diff = _write_patchable_repo(tmp_path)
    events: dict[str, Any] = {"closed": 0}

    class _FakeStack:
        def __init__(
            self,
            blueprint,
            project_root,
            *,
            task_id,
            allow_dependency_cache=False,
            framework_truth=None,
        ):
            events["task_id"] = task_id
            events["allow_dependency_cache"] = allow_dependency_cache
            events["framework_truth"] = framework_truth
            events["patched_value"] = (Path(project_root) / "app.py").read_text(encoding="utf-8")
            self.base_url = "http://patched:8000"
            self.runtime_credentials = {}
            self.runtime_notes = "patched"

        async def start(self) -> None:
            events["started"] = True

        async def close(self) -> None:
            events["closed"] += 1

    async def _fake_repro(_finding, *, config, sessions=None, **_kwargs):
        events["max_steps"] = config.max_steps_per_finding
        events["enrichment_retry"] = config.enable_enrichment_retry
        events["sessions"] = sessions
        return SimpleNamespace(
            verdict=verdict,
            error="probe error" if verdict == "env_error" else None,
            evidence_summary=f"result={verdict}",
        )

    monkeypatch.setattr(
        orch_mod,
        "detect_stack_blueprint",
        lambda _root, **_kw: StackBlueprint(language="python", framework="fastapi"),
    )
    monkeypatch.setattr(orch_mod, "ManagedLiveStack", _FakeStack)
    monkeypatch.setattr(
        orch_mod,
        "provision_multirole_sessions",
        lambda *_a, **_kw: MultiRoleSessionJar(),
    )
    monkeypatch.setattr(orch_mod, "run_blind_reproduction_for_finding", _fake_repro)

    orch = _make_orch(tmp_path)
    orch.root = repo
    orch._live_cfg_last = LiveVerificationConfig(
        mode="managed_stack",
        allow_dependency_cache=True,
        max_steps_per_finding=12,
        enable_enrichment_retry=True,
    )
    orch.repo_stats["blind_live_reproduction"] = {"mode": "managed_stack", "attempted": 1}
    await orch.board.add_finding(
        CandidateFinding.model_validate(_make_finding_dict("f-pv-1", diff))
    )

    await orch._run_auto_patch_verification()

    assert events["closed"] == 1
    assert events["task_id"] == "t-v16-pv-f-pv-1"
    assert events["allow_dependency_cache"] is True
    assert events["framework_truth"] is orch.framework_truth
    assert events["patched_value"] == "VALUE = 2\n"
    assert events["max_steps"] == 6
    assert events["enrichment_retry"] is False

    out = orch.repo_stats["patch_verification"]["f-pv-1"]
    assert out["patch_status"] == expected_status
    assert out["after_exploit_blocked"] is expected_after_blocked
    assert out["finding_id"] == "f-pv-1"


@pytest.mark.asyncio
async def test_orchestrator_auto_patch_verification_skips_external_staging_and_missing_cfg(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _must_not_run(*_a, **_kw):
        raise AssertionError("auto_verify_top_patches must not run")

    monkeypatch.setattr(orch_mod, "auto_verify_top_patches", _must_not_run)

    repo, diff = _write_patchable_repo(tmp_path)
    orch = _make_orch(tmp_path)
    orch.root = repo
    orch.repo_stats["blind_live_reproduction"] = {"mode": "external_staging", "attempted": 1}
    orch._live_cfg_last = LiveVerificationConfig(
        mode="external_staging",
        staging_url="http://127.0.0.1:9999",
        allow_private_staging=True,
    )
    await orch.board.add_finding(CandidateFinding.model_validate(_make_finding_dict("f-ext", diff)))
    await orch._run_auto_patch_verification()
    assert "patch_verification" not in orch.repo_stats

    orch._live_cfg_last = None
    orch.config.live_verification = None
    orch.repo_stats["blind_live_reproduction"] = {"mode": "managed_stack", "attempted": 1}
    await orch._run_auto_patch_verification()
    assert "patch_verification" not in orch.repo_stats


@pytest.mark.asyncio
async def test_orchestrator_auto_patch_replays_login_recipes_max_auto_3_and_closes_on_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo, diff = _write_patchable_repo(tmp_path)
    seen: dict[str, Any] = {"stack_starts": 0, "stack_closes": 0, "provision_calls": []}

    class _PriorSessionsWithReplay(MultiRoleSessionJar):
        def replay_login_recipes(self, stack: Any) -> MultiRoleSessionJar:
            seen["replayed_against_stack"] = stack
            replayed = MultiRoleSessionJar()
            replayed.set_session("user_a", cookies={"sid": "REPLAYED_USER_A"}, username="alice")
            replayed.set_session("admin", cookies={"sid": "REPLAYED_ADMIN"}, username="root")
            replayed.add_redaction_secret("REPLAYED_ADMIN")
            return replayed

    prior = _PriorSessionsWithReplay()
    prior.set_session("user_a", cookies={"sid": "STALE_DEAD_COOKIE"}, username="alice")
    prior.set_session("admin", cookies={"sid": "STALE_DEAD_ADMIN"}, username="root")

    class _FakeStack:
        def __init__(self, blueprint, project_root, *, task_id, **_kw):
            self.task_id = task_id
            self.base_url = "http://patched:8000"
            self.runtime_credentials = {}
            self.runtime_notes = ""

        async def start(self) -> None:
            seen["stack_starts"] += 1
            if "f-4" in self.task_id or "f-fail-start" in self.task_id:
                raise RuntimeError("start boom")

        async def close(self) -> None:
            seen["stack_closes"] += 1

    def _fake_provision(stack, truth, route_matrix, **kwargs):
        seen["provision_calls"].append(kwargs)
        fresh = MultiRoleSessionJar()
        fresh.set_session("user_a", cookies={"sid": "FRESH_PROVISIONED_COOKIE"}, username="alice")
        return fresh

    async def _fake_repro(finding, *, sessions=None, **_kwargs):
        seen["repro_finding_ids"] = seen.get("repro_finding_ids", []) + [finding["finding_id"]]
        seen["user_a_cookie"] = sessions.as_cookies("user_a").get("sid")
        seen["admin_cookie"] = sessions.as_cookies("admin").get("sid")
        return BlindReproResult(
            verdict="unreproducible_likely_fp",
            mode="managed_stack",
            evidence_summary="403 Forbidden after patch",
            http_transcript=[{"method": "GET", "path": "/secret", "status_code": 403}],
        )

    role_creds = {"admin": {"username": "root", "password": "pw-secret"}}
    live_cfg = SimpleNamespace(
        mode="managed_stack",
        allow_dependency_cache=False,
        max_steps_per_finding=8,
        enable_enrichment_retry=True,
        role_credentials=role_creds,
        model_copy=lambda *, update: SimpleNamespace(
            mode="managed_stack",
            allow_dependency_cache=False,
            max_steps_per_finding=update["max_steps_per_finding"],
            enable_enrichment_retry=update["enable_enrichment_retry"],
            role_credentials=role_creds,
        ),
    )

    monkeypatch.setattr(
        orch_mod,
        "detect_stack_blueprint",
        lambda _root, **_kw: StackBlueprint(language="python", framework="fastapi"),
    )
    monkeypatch.setattr(orch_mod, "ManagedLiveStack", _FakeStack)
    monkeypatch.setattr(orch_mod, "provision_multirole_sessions", _fake_provision)
    monkeypatch.setattr(orch_mod, "run_blind_reproduction_for_finding", _fake_repro)

    orch = _make_orch(tmp_path)
    orch.root = repo
    orch._live_cfg_last = live_cfg
    orch._live_sessions = prior
    orch.repo_stats["blind_live_reproduction"] = {"mode": "managed_stack", "attempted": 4}
    for idx, fid in enumerate(("f-1", "f-2", "f-3", "f-4"), start=1):
        fd = _make_finding_dict(fid, diff, severity="critical")
        fd["line_start"] = idx
        fd["vulnerability_type"] = f"vuln_type_{idx}"
        await orch.board.add_finding(CandidateFinding.model_validate(fd))

    await orch._run_auto_patch_verification()

    # max_auto=3 caps verification at top 3 findings
    assert list(orch.repo_stats["patch_verification"].keys()) == ["f-1", "f-2", "f-3"]
    assert seen["stack_starts"] == 3
    assert seen["stack_closes"] == 3
    assert seen["user_a_cookie"] == "FRESH_PROVISIONED_COOKIE"
    assert seen["admin_cookie"] == "REPLAYED_ADMIN"
    assert "STALE_DEAD" not in str(seen["user_a_cookie"])
    assert "STALE_DEAD" not in str(seen["admin_cookie"])
    assert all(call.get("role_credentials") == role_creds for call in seen["provision_calls"])
    assert all(isinstance(call.get("project_root"), Path) for call in seen["provision_calls"])

    # Verify stack.close() still runs when stack.start() raises and records PATCH_FAILED
    orch2 = _make_orch(tmp_path, task_id="t-v16-fail")
    orch2.root = repo
    orch2._live_cfg_last = LiveVerificationConfig(mode="managed_stack")
    orch2.repo_stats["blind_live_reproduction"] = {"mode": "managed_stack", "attempted": 1}
    await orch2.board.add_finding(
        CandidateFinding.model_validate(_make_finding_dict("f-fail-start", diff))
    )
    await orch2._run_auto_patch_verification()
    assert seen["stack_starts"] == 4
    assert seen["stack_closes"] == 4
    assert orch2.repo_stats["patch_verification"]["f-fail-start"]["patch_status"] == PATCH_FAILED


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("transcript", "expected_status", "expected_after_blocked"),
    [
        ([{"status_code": 500}], PATCH_FAILED, None),
        ([{"status_code": 500}, {"status_code": 503}], PATCH_FAILED, None),
        ([{"status_code": 200}, {"status_code": 500}], PATCH_VERIFIED, True),
        ([{"status_code": 403}], PATCH_VERIFIED, True),
        ([], PATCH_VERIFIED, True),
        ([{"status_code": 0}, {"status_code": 500}], PATCH_VERIFIED, True),
    ],
)
async def test_orchestrator_auto_patch_rejects_all_5xx_unreproducible(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    transcript: list[dict[str, Any]],
    expected_status: str,
    expected_after_blocked: bool | None,
) -> None:
    repo, diff = _write_patchable_repo(tmp_path)

    class _FakeStack:
        def __init__(self, blueprint, project_root, *, task_id, **_kw):
            self.base_url = "http://patched:8000"
            self.runtime_credentials = {}
            self.runtime_notes = ""

        async def start(self) -> None:
            pass

        async def close(self) -> None:
            pass

    async def _fake_repro(_finding, **_kwargs):
        return SimpleNamespace(
            verdict="unreproducible_likely_fp",
            error=None,
            evidence_summary="after patch",
            http_transcript=transcript,
        )

    monkeypatch.setattr(
        orch_mod,
        "detect_stack_blueprint",
        lambda _root, **_kw: StackBlueprint(language="python", framework="fastapi"),
    )
    monkeypatch.setattr(orch_mod, "ManagedLiveStack", _FakeStack)
    monkeypatch.setattr(
        orch_mod,
        "provision_multirole_sessions",
        lambda *_a, **_kw: MultiRoleSessionJar(),
    )
    monkeypatch.setattr(orch_mod, "run_blind_reproduction_for_finding", _fake_repro)

    orch = _make_orch(tmp_path)
    orch.root = repo
    orch._live_cfg_last = LiveVerificationConfig(mode="managed_stack")
    orch.repo_stats["blind_live_reproduction"] = {"mode": "managed_stack", "attempted": 1}
    await orch.board.add_finding(CandidateFinding.model_validate(_make_finding_dict("f-5xx", diff)))

    await orch._run_auto_patch_verification()

    out = orch.repo_stats["patch_verification"]["f-5xx"]
    assert out["patch_status"] == expected_status
    assert out["after_exploit_blocked"] is expected_after_blocked


@pytest.mark.asyncio
async def test_orchestrator_auto_patch_uses_fresh_uncached_worker_loop_llm_and_closes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hits: list[str] = []

    class _OpenAIStubHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            if length:
                self.rfile.read(length)
            hits.append(self.path)
            payload = json.dumps(
                {
                    "id": "chatcmpl-worker-loop",
                    "object": "chat.completion",
                    "created": 1700000000,
                    "model": "test-model",
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": "worker-ok"},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7},
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _OpenAIStubHandler)
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}/v1"
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    monkeypatch.setattr(
        llm_types,
        "_runtime_allowed_endpoints_set",
        llm_types._runtime_allowed_endpoints_set | {base_url},
    )

    cfg = LLMConfig(
        provider=LLMProvider.OPENAI_COMPATIBLE,
        api_key="sk-test-local-1234",
        model="test-model",
        base_url=base_url,
        timeout=10,
    )
    LLMFactory.clear_cache()
    main_adapter = LLMFactory.create_adapter(cfg, use_cache=True)
    main_loop = asyncio.get_running_loop()
    task_factory_calls = 0

    def _task_cached_factory(_cfg: LLMConfig):
        nonlocal task_factory_calls
        task_factory_calls += 1
        return main_adapter

    main_llm = LLMService(user_config={"llmConfig": {}})
    main_llm._config = cfg
    main_llm.adapter_factory = _task_cached_factory

    repo, diff = _write_patchable_repo(tmp_path)
    seen: dict[str, Any] = {"created_adapters": []}
    real_create_adapter = LLMFactory.create_adapter

    def _tracking_create_adapter(config: LLMConfig, *, use_cache: bool = True):
        adapter = real_create_adapter(config, use_cache=use_cache)
        seen["created_adapters"].append((use_cache, adapter))
        return adapter

    monkeypatch.setattr(
        LLMFactory,
        "create_adapter",
        classmethod(
            lambda _cls, c, *, use_cache=True: _tracking_create_adapter(c, use_cache=use_cache)
        ),
    )

    class _FakeStack:
        def __init__(self, blueprint, project_root, *, task_id, **_kw):
            self.base_url = "http://patched:8000"
            self.runtime_credentials = {}
            self.runtime_notes = ""

        async def start(self) -> None:
            pass

        async def close(self) -> None:
            pass

    async def _real_llm_repro(_finding, *, llm_service, **_kwargs):
        seen["worker_loop_is_distinct"] = asyncio.get_running_loop() is not main_loop
        seen["llm_is_fresh"] = llm_service is not main_llm
        resp = await llm_service.chat_completion(
            messages=[{"role": "user", "content": "ping"}],
            max_tokens=16,
        )
        seen["llm_reply"] = resp["content"]
        return BlindReproResult(
            verdict="unreproducible_likely_fp",
            mode="managed_stack",
            evidence_summary="403 after patch",
            http_transcript=[{"status_code": 403}],
        )

    monkeypatch.setattr(
        orch_mod,
        "detect_stack_blueprint",
        lambda _root, **_kw: StackBlueprint(language="python", framework="fastapi"),
    )
    monkeypatch.setattr(orch_mod, "ManagedLiveStack", _FakeStack)
    monkeypatch.setattr(
        orch_mod,
        "provision_multirole_sessions",
        lambda *_a, **_kw: MultiRoleSessionJar(),
    )
    monkeypatch.setattr(orch_mod, "run_blind_reproduction_for_finding", _real_llm_repro)

    try:
        # Warm main_adapter on the main event loop first so it is loop-bound.
        _ = main_adapter.client

        orch = _make_orch(tmp_path, reproducer_llm=main_llm)
        orch.root = repo
        orch._repro_llm = main_llm
        orch._live_cfg_last = LiveVerificationConfig(mode="managed_stack")
        orch.repo_stats["blind_live_reproduction"] = {"mode": "managed_stack", "attempted": 1}
        await orch.board.add_finding(
            CandidateFinding.model_validate(_make_finding_dict("f-worker-llm", diff))
        )

        await orch._run_auto_patch_verification()

        assert seen["worker_loop_is_distinct"] is True
        assert seen["llm_is_fresh"] is True
        assert seen["llm_reply"] == "worker-ok"
        assert task_factory_calls == 0
        assert hits == ["/v1/chat/completions"]
        assert len(seen["created_adapters"]) == 1
        used_cache, worker_adapter = seen["created_adapters"][0]
        assert used_cache is False
        assert worker_adapter is not main_adapter
        assert worker_adapter._client is None
        assert orch.repo_stats["patch_verification"]["f-worker-llm"]["patch_status"] == (
            PATCH_VERIFIED
        )
    finally:
        await main_adapter.close()
        LLMFactory.clear_cache()
        server.shutdown()
        server.server_close()
