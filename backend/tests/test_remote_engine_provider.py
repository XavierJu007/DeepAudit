"""Contract and integration tests for ShadowLens Control Plane Protocol v1."""

from __future__ import annotations

import asyncio
import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from pydantic import ValidationError

from app.services.audit_engine import (
    AuditPipelineConfig,
    AuditPipelineResult,
    persistence,
)
from app.services.audit_engine.extensions import (
    BuiltinAuditEngineProvider,
    RemoteAuditEngineProvider,
    RemoteAuditSubmitRequest,
    RemoteEngineAuthError,
    RemoteEngineClient,
    RemoteEngineSettings,
    get_audit_engine_provider,
)
from app.services.audit_engine.pipeline import AuditCoverage, AuditUsage
from app.services.audit_engine.runtime.events import TaskEventBus
from app.services.audit_engine.runtime.gateway import is_recoverable_error

REPO_ROOT = Path(__file__).resolve().parents[2]
STUB_APP_PATH = REPO_ROOT / "examples" / "sidecar-engine-stub" / "app.py"


def _load_sidecar_stub_module():
    spec = importlib.util.spec_from_file_location("shadowlens_sidecar_stub_test", STUB_APP_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _make_sample_workspace(tmp_path: Path) -> Path:
    app_dir = tmp_path / "app"
    app_dir.mkdir(parents=True, exist_ok=True)
    (app_dir / "calc.py").write_text(
        "def calculate(expr: str):\n"
        "    # Unsafe dynamic evaluation for test fixture\n"
        "    return eval(expr)\n",
        encoding="utf-8",
    )
    return tmp_path


async def test_factory_defaults_to_builtin_when_env_unset(monkeypatch, tmp_path):
    monkeypatch.delenv("SHADOWLENS_REMOTE_ENGINE_URL", raising=False)
    monkeypatch.delenv("SHADOWLENS_REMOTE_ENGINE_TOKEN", raising=False)

    called = {}

    async def fake_builtin(config, llm_service, **kwargs):
        called["task_id"] = config.task_id
        called["llm_service"] = llm_service
        return AuditPipelineResult(
            task_id=config.task_id,
            phase="reporting",
            status="completed",
            repo_stats={},
            blackboard_notes={},
            slices=[],
            signals=[],
            findings=[],
            agent_nodes=[],
            coverage=AuditCoverage(),
            usage=AuditUsage(),
            warnings=[],
        )

    provider = get_audit_engine_provider()
    assert isinstance(provider, BuiltinAuditEngineProvider)

    delegating = get_audit_engine_provider(builtin_runner=fake_builtin)
    assert isinstance(delegating, BuiltinAuditEngineProvider)
    cfg = AuditPipelineConfig(project_root=tmp_path, task_id="task-builtin-1")
    result = await delegating.run(cfg, llm_service="dummy-llm")  # type: ignore[arg-type]
    assert result.status == "completed"
    assert called == {"task_id": "task-builtin-1", "llm_service": "dummy-llm"}


def test_factory_selects_remote_provider_from_env(monkeypatch):
    monkeypatch.setenv("SHADOWLENS_REMOTE_ENGINE_URL", "http://sidecar.internal:9000/")
    monkeypatch.setenv("SHADOWLENS_REMOTE_ENGINE_TOKEN", "super-secret-token")
    monkeypatch.setenv("SHADOWLENS_REMOTE_VERIFY_HARDGATE", "false")

    provider = get_audit_engine_provider()
    assert isinstance(provider, RemoteAuditEngineProvider)
    assert provider.settings.engine_url == "http://sidecar.internal:9000"
    assert provider.settings.verify_hardgate is False
    assert "super-secret-token" not in repr(provider.settings)


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "ftp://sidecar:9000",
        "http://",
        "http://sidecar:9000?foo=bar",
        "http://sidecar:9000#frag",
        "http://sidecar:9000 /bad",
    ],
)
def test_settings_reject_invalid_remote_urls(bad_url):
    with pytest.raises(ValidationError):
        RemoteEngineSettings(engine_url=bad_url)


def test_submit_request_forbids_engine_url_injection():
    with pytest.raises(ValidationError):
        RemoteAuditSubmitRequest(
            task_id="t1",
            workspace_path="/tmp/workspace",
            engine_url="http://169.254.169.254",  # type: ignore[call-arg]
        )


async def test_sidecar_stub_rejects_bad_and_missing_bearer_tokens(tmp_path):
    stub_mod = _load_sidecar_stub_module()
    stub_app = stub_mod.create_app(auth_token="correct-horse-battery-staple")
    transport = httpx.ASGITransport(app=stub_app)

    for bad_token in ("", "wrong-token"):
        settings = RemoteEngineSettings(
            engine_url="http://sidecar.test",
            engine_token=bad_token,
        )
        async with RemoteEngineClient(settings, transport=transport) as client:
            with pytest.raises(RemoteEngineAuthError) as exc_info:
                await client.health()
            assert exc_info.value.status_code == 401
            assert not is_recoverable_error(exc_info.value)

            req = RemoteAuditSubmitRequest(task_id="t-auth", workspace_path=str(tmp_path))
            with pytest.raises(RemoteEngineAuthError) as submit_exc:
                await client.submit_audit(req)
            assert submit_exc.value.status_code == 401


async def test_end_to_end_asgi_remote_audit_streams_sse_and_verifies_hardgate(tmp_path):
    workspace = _make_sample_workspace(tmp_path)
    stub_mod = _load_sidecar_stub_module()
    stub_app = stub_mod.create_app(auth_token="e2e-token")
    transport = httpx.ASGITransport(app=stub_app)

    settings = RemoteEngineSettings(
        engine_url="http://sidecar.test",
        engine_token="e2e-token",
        verify_hardgate=True,
    )

    # 1. Verify /v1/health directly against ASGI stub
    async with RemoteEngineClient(settings, transport=transport) as client:
        health = await client.health()
    assert health.status == "ok"
    assert health.protocol_version == "v1"
    assert health.engine_name == "shadowlens-sidecar-stub"

    # 2. Run full provider lifecycle with live TaskEventBus + sync/checkpoint hooks
    bus = TaskEventBus("task-e2e-1")
    subscriber = bus.subscribe()
    call_order: list[str] = []
    synced_snapshots: list[AuditPipelineResult] = []
    checkpoints: list[dict] = []

    async def on_sync(snapshot: AuditPipelineResult) -> None:
        call_order.append("sync")
        synced_snapshots.append(snapshot)

    async def on_checkpoint(record: dict) -> None:
        call_order.append("checkpoint")
        checkpoints.append(record)

    provider = get_audit_engine_provider(settings, transport=transport)
    assert isinstance(provider, RemoteAuditEngineProvider)

    config = AuditPipelineConfig(
        project_root=workspace,
        task_id="task-e2e-1",
        run_id="run-e2e-1",
        audit_profile="quick",
    )
    result = await provider.run(
        config,
        llm_service=None,  # type: ignore[arg-type]
        event_bus=bus,
        on_state_sync=on_sync,
        on_checkpoint=on_checkpoint,
    )

    # Drain live SSE events relayed into TaskEventBus
    events = []
    while not subscriber.empty():
        events.append(subscriber.get_nowait())

    event_types = [ev.event_type for ev in events]
    assert "progress" in event_types
    assert "artifact_submitted" in event_types
    assert event_types[-1] == "task_complete"
    assert all(ev.task_id == "task-e2e-1" for ev in events)
    assert [ev.sequence for ev in events] == list(range(1, len(events) + 1))

    # Verify phase_start frame serializes cleanly for frontend useAgentAuditState
    sse_frames = [persistence.runtime_event_to_sse_dict(ev) for ev in events]
    assert any(
        frame["event_type"] == "phase_start" and frame["phase"] == "hunting" for frame in sse_frames
    )
    assert any(frame["event_type"] == "finding_new" for frame in sse_frames)

    # Verify sync -> checkpoint persisted before terminal return
    assert call_order == ["sync", "checkpoint"]
    assert len(synced_snapshots) == 1
    assert checkpoints[0]["checkpoint_type"] == "final"
    assert checkpoints[0]["findings_count"] == 1

    # Verify strict AuditPipelineResult mapping & local HardGate validation
    assert isinstance(result, AuditPipelineResult)
    assert result.task_id == "task-e2e-1"
    assert result.status == "completed"
    assert result.security_score == 85.0
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.file_path == "app/calc.py"
    assert finding.line_start == 3
    assert finding.hard_gate_passed is True
    assert finding.hard_gate_errors == []


async def test_hardgate_flags_hallucinated_and_traversal_remote_findings(tmp_path):
    workspace = _make_sample_workspace(tmp_path)
    stub_mod = _load_sidecar_stub_module()
    hallucinated_findings = [
        {
            "finding_id": "fake-snippet-1",
            "author_agent_id": "remote-stub",
            "title": "Fabricated code snippet",
            "vulnerability_type": "command_injection",
            "severity": "critical",
            "file_path": "app/calc.py",
            "line_start": 3,
            "line_end": 3,
            "evidence_chain": [
                {
                    "step": 1,
                    "role": "sink",
                    "file_path": "app/calc.py",
                    "line_start": 3,
                    "line_end": 3,
                    "code_snippet": "os.system(untrusted_cmd)",
                    "explanation": "Hallucinated snippet not present in file.",
                }
            ],
            "hard_gate_passed": True,
        },
        {
            "finding_id": "fake-escape-2",
            "author_agent_id": "remote-stub",
            "title": "Path escape attempt",
            "vulnerability_type": "path_traversal",
            "severity": "high",
            "file_path": "../../etc/passwd",
            "line_start": 1,
            "line_end": 1,
            "evidence_chain": [
                {
                    "step": 1,
                    "role": "sink",
                    "file_path": "../../etc/passwd",
                    "line_start": 1,
                    "line_end": 1,
                    "code_snippet": "root:x:0:0",
                    "explanation": "Attempts to reference path outside project_root.",
                }
            ],
            "hard_gate_passed": True,
        },
    ]
    stub_app = stub_mod.create_app(auth_token="hg-token", extra_findings=hallucinated_findings)
    transport = httpx.ASGITransport(app=stub_app)

    # With SHADOWLENS_REMOTE_VERIFY_HARDGATE=True: genuine finding passes, fake ones fail
    verified_provider = RemoteAuditEngineProvider(
        RemoteEngineSettings(
            engine_url="http://sidecar.test",
            engine_token="hg-token",
            verify_hardgate=True,
        ),
        transport=transport,
    )
    cfg = AuditPipelineConfig(project_root=workspace, task_id="task-hg-1")
    verified_result = await verified_provider.run(cfg, llm_service=None)  # type: ignore[arg-type]

    by_id = {f.finding_id: f for f in verified_result.findings}
    assert by_id["stub-001"].hard_gate_passed is True
    assert by_id["fake-snippet-1"].hard_gate_passed is False
    assert by_id["fake-snippet-1"].hard_gate_errors
    assert by_id["fake-escape-2"].hard_gate_passed is False
    assert by_id["fake-escape-2"].hard_gate_errors
    assert any("fake-snippet-1" in w for w in verified_result.warnings)
    assert any("fake-escape-2" in w for w in verified_result.warnings)

    # With SHADOWLENS_REMOTE_VERIFY_HARDGATE=False: local HardGate check is skipped
    unverified_provider = RemoteAuditEngineProvider(
        RemoteEngineSettings(
            engine_url="http://sidecar.test",
            engine_token="hg-token",
            verify_hardgate=False,
        ),
        transport=transport,
    )
    unverified_result = await unverified_provider.run(cfg, llm_service=None)  # type: ignore[arg-type]
    unverified_by_id = {f.finding_id: f for f in unverified_result.findings}
    assert unverified_by_id["fake-snippet-1"].hard_gate_passed is True


async def test_cancellation_propagates_to_sidecar_cancel_endpoint(tmp_path):
    workspace = _make_sample_workspace(tmp_path)
    stub_mod = _load_sidecar_stub_module()
    stub_app = stub_mod.create_app(auth_token="cancel-token", step_delay_seconds=2.0)
    transport = httpx.ASGITransport(app=stub_app)

    provider = RemoteAuditEngineProvider(
        RemoteEngineSettings(
            engine_url="http://sidecar.test",
            engine_token="cancel-token",
        ),
        transport=transport,
    )
    cancel_event = asyncio.Event()
    bus = TaskEventBus("task-cancel-1")
    subscriber = bus.subscribe()
    checkpoints: list[dict] = []

    async def on_checkpoint(record: dict) -> None:
        checkpoints.append(record)

    config = AuditPipelineConfig(project_root=workspace, task_id="task-cancel-1")
    run_task = asyncio.create_task(
        provider.run(
            config,
            llm_service=None,  # type: ignore[arg-type]
            event_bus=bus,
            cancel_event=cancel_event,
            on_checkpoint=on_checkpoint,
        )
    )

    # Wait until the sidecar has registered the run and started streaming, then cancel
    for _ in range(50):
        if stub_app.state.runs:
            break
        await asyncio.sleep(0.02)
    assert len(stub_app.state.runs) == 1
    await asyncio.sleep(0.05)
    cancel_event.set()

    result = await asyncio.wait_for(run_task, timeout=1.0)
    assert result.status == "cancelled"
    run_state = next(iter(stub_app.state.runs.values()))
    assert run_state.cancelled is True
    assert checkpoints and checkpoints[-1]["status"] == "cancelled"

    events = []
    while not subscriber.empty():
        events.append(subscriber.get_nowait())
    assert events[-1].event_type == "task_complete"
    assert events[-1].payload["status"] == "cancelled"


def test_extensions_package_does_not_eagerly_import_pack_loader():
    backend_dir = REPO_ROOT / "backend"
    code = (
        "import sys; "
        "import app.services.audit_engine.extensions as ext; "
        "assert 'app.services.audit_engine.extensions.pack_loader' not in sys.modules; "
        "assert hasattr(ext, 'get_audit_engine_provider')"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(backend_dir),
        env={
            **os.environ,
            "SECRET_KEY": os.environ.get("SECRET_KEY", "test-secret-key-" + "0" * 32),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_persistence_markdown_report_uses_shadowlens_branding():
    fake_task = SimpleNamespace(
        id="task-brand-1",
        engine_version="v2",
        engine_mode="standard",
        target_files=None,
        status="completed",
        security_score=95.0,
        slices_completed=1,
        slices_total=1,
        signals_triaged=0,
        signals_total=0,
        error_message=None,
    )
    zh_report = persistence.build_markdown_report(fake_task, "DemoRepo", [], locale="zh")
    en_report = persistence.build_markdown_report(fake_task, "DemoRepo", [], locale="en")
    assert zh_report.startswith("# ShadowLens 安全审计报告 — DemoRepo")
    assert en_report.startswith("# ShadowLens Security Audit Report — DemoRepo")
