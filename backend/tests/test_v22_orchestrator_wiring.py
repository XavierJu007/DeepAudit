"""Integration tests for v21/v22 thin orchestrator wiring."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app.services.audit_engine.agents.orchestrator import (
    _append_repro_lesson_hints,
    _index_direct_pass_evidence,
    _LoopBoundRepairLLM,
    _ManagedToHttpxTransport,
    _resolve_fallback_repro_llm,
)
from app.services.audit_engine.blackboard import CandidateFinding
from app.services.audit_engine.blind_reproducer import (
    apply_blind_repro_to_candidate,
    build_direct_pass_repro_result,
)
from app.services.audit_engine.protocol_probes import probe_graphql_live
from app.services.audit_engine.rule_distiller import (
    distill_repro_failure_lessons,
    load_repro_lessons,
)


class _FakeAsyncLLM:
    def __init__(self, content: str) -> None:
        self.content = content
        self.calls = 0

    async def chat_completion(self, messages: list[dict[str, Any]], **kwargs: Any) -> dict[str, str]:
        await asyncio.sleep(0)
        self.calls += 1
        return {"content": self.content}


class _FakeSyncLLM:
    def __init__(self, content: str) -> None:
        self.content = content
        self.calls = 0

    def chat_completion(self, messages: list[dict[str, Any]], **kwargs: Any) -> dict[str, str]:
        self.calls += 1
        return {"content": self.content}


class _FakeManagedTransport:
    base_url = "http://app:8000"

    def __init__(self) -> None:
        self.requests: list[tuple[str, str, Any]] = []

    async def probe_http(
        self,
        *,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: Any = None,
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        self.requests.append((method, path, body))
        if isinstance(body, list):
            return {
                "status_code": 200,
                "headers": {"content-type": "application/json"},
                "body": json.dumps([{"data": {"__typename": "Query"}} for _ in body]),
            }
        q = str((body or {}).get("query") or "") if isinstance(body, dict) else ""
        if "__schema" in q:
            return {
                "status_code": 200,
                "headers": {"content-type": "application/json"},
                "body": json.dumps({"data": {"__schema": {"types": [{"name": "Query"}]}}}),
            }
        if "a1:" in q:
            return {
                "status_code": 200,
                "headers": {"content-type": "application/json"},
                "body": json.dumps(
                    {"data": {f"a{i}": "Query" for i in range(1, 6)}}
                ),
            }
        return {
            "status_code": 200,
            "headers": {"content-type": "application/json"},
            "body": json.dumps({"data": {"secret": "exposed"}}),
        }


def test_direct_pass_indexing_and_llm_bypass() -> None:
    finding = CandidateFinding(
        finding_id="f-authz-1",
        author_agent_id="hunter-1",
        title="Missing auth on /api/admin/users",
        severity="high",
        vulnerability_type="broken_access_control",
        description="Missing authorization guard on admin users endpoint.",
        file_path="app/routes/admin.py",
        line_start=10,
        line_end=15,
        route_path="/api/admin/users",
        endpoint="/api/admin/users",
        method="GET",
        verification_tier="tier_c_static",
    )
    probe_report = {
        "findings": [
            {
                "verdict": "confirmed_unauth_exposure",
                "method": "GET",
                "path": "/api/admin/users",
                "probed_path": "/api/admin/users",
                "reason": "Anonymous request returned 200 JSON user list",
                "evidence": [
                    {
                        "role": "anonymous",
                        "method": "GET",
                        "path": "/api/admin/users",
                        "status_code": 200,
                        "body_preview": '[{"id": 1, "email": "admin@example.test"}]',
                    }
                ],
                "counter_evidence": [],
            }
        ]
    }
    indexed = _index_direct_pass_evidence(probe_report, [finding])
    assert "f-authz-1" in indexed

    res = build_direct_pass_repro_result(
        finding,
        indexed["f-authz-1"],
        mode="managed_stack",
        target_origin="http://app:8000",
    )
    assert res is not None
    assert res.verdict == "live_reproduced"
    apply_blind_repro_to_candidate(finding, res)
    assert res.resulting_verification_tier == "tier_a_live_verified"
    assert finding.verification_tier == "tier_a_live_verified"


@pytest.mark.asyncio
async def test_loop_bound_repair_llm_bridges_async_and_sync_from_worker_thread() -> None:
    loop = asyncio.get_running_loop()
    async_llm = _FakeAsyncLLM("--- a/x.py\n+++ b/x.py\n")
    adapter = _LoopBoundRepairLLM(async_llm, loop)
    out = await asyncio.to_thread(adapter.chat_completion, [{"role": "user", "content": "fix"}])
    assert out == {"content": "--- a/x.py\n+++ b/x.py\n"}
    assert async_llm.calls == 1

    sync_llm = _FakeSyncLLM("sync-ok")
    sync_adapter = _LoopBoundRepairLLM(sync_llm, loop)
    out_sync = await asyncio.to_thread(
        sync_adapter.chat_completion, [{"role": "user", "content": "fix"}]
    )
    assert out_sync == {"content": "sync-ok"}
    assert sync_llm.calls == 1


@pytest.mark.asyncio
async def test_managed_to_httpx_transport_bridges_graphql_probe() -> None:
    managed = _FakeManagedTransport()
    bridge = _ManagedToHttpxTransport(managed)
    res = await probe_graphql_live(
        managed.base_url,
        endpoint="/graphql",
        transport=bridge,
        timeout_s=5.0,
    )
    assert res["introspection_enabled"] is True
    assert res["batch_allowed"] is True
    assert managed.requests


def test_fallback_repro_llm_skips_identical_endpoint() -> None:
    primary = SimpleNamespace(
        config=SimpleNamespace(provider="openai_compatible", model="qwen4", base_url="http://a/v1")
    )
    same = SimpleNamespace(
        config=SimpleNamespace(provider="openai_compatible", model="qwen4", base_url="http://a/v1/")
    )
    alt = SimpleNamespace(
        config=SimpleNamespace(provider="openai_compatible", model="backup-1", base_url="http://b/v1")
    )

    class _GW:
        def __init__(self, mapping: dict[Any, Any]) -> None:
            self._m = mapping

        def for_role(self, role: Any) -> Any:
            return self._m.get(role)

    from app.services.audit_engine.runtime import ModelRole

    gw = _GW({ModelRole.CRITIC: same, ModelRole.HUNTER: alt})
    chosen = _resolve_fallback_repro_llm(SimpleNamespace(), gw, primary_llm=primary)
    assert chosen is alt


def test_failure_lesson_distillation_and_redacted_feedback(tmp_path: Path) -> None:
    lessons_file = tmp_path / "lessons.json"
    distilled = distill_repro_failure_lessons(
        [
            {
                "finding_id": "f-1",
                "vulnerability_type": "idor",
                "verdict": "env_error",
                "error": "502 Bad Gateway with Authorization: Bearer supersecret_tok_12345",
            },
            {
                "finding_id": "f-2",
                "vulnerability_type": "sql_injection",
                "verdict": "report_incomplete",
                "missing_info": ["exact CSRF header X-CSRF-Token: secretcsrf999"],
            },
        ],
        storage_path=lessons_file,
    )
    assert distilled["total_lessons"] >= 2
    loaded = load_repro_lessons(lessons_file)
    hints = _append_repro_lesson_hints("Existing note", loaded)
    assert hints is not None
    assert "Prior repro failure hints:" in hints
    assert "supersecret_tok_12345" not in hints
    assert "secretcsrf999" not in hints


@pytest.mark.asyncio
async def test_external_staging_modern_protocol_probes_enforce_ssrf_boundary() -> None:
    from app.services.audit_engine.agents.orchestrator import _run_modern_protocol_live_probes
    from app.services.audit_engine.blind_reproducer import ExternalStagingHttpTransport

    called_requests: list[tuple[str, str]] = []

    transport = ExternalStagingHttpTransport(
        "http://93.184.216.34:8080",
        allow_private_staging=False,
    )

    async def _fake_request(
        *, method: str, path: str, headers: Any = None, body: Any = None, timeout: float = 10.0
    ) -> dict[str, Any]:
        called_requests.append((method, path))
        return {
            "status_code": 200,
            "headers": {"content-type": "application/json"},
            "body_preview": json.dumps({"data": {"__typename": "Query"}}),
        }

    transport.probe_http = _fake_request  # type: ignore[method-assign]
    matrix = {
        "routes": [{"path": "/graphql"}],
        "modern_protocols": {
            "graphql": {"schemas": ["schema.graphql"], "resolvers": []},
            "websocket": {"endpoints": [{"target": "/ws"}]},
            "grpc": {"services": ["svc.Echo"], "servers": [{"file_path": "srv.py"}]},
            "ai_mcp": {"mcp_servers": []},
        },
    }
    report = await _run_modern_protocol_live_probes(
        Path("."), matrix, transport, mode="external_staging"
    )
    await transport.close()
    assert report is not None
    # GraphQL MUST route through ExternalStagingHttpTransport.request
    assert called_requests
    assert all(p == "/graphql" for _, p in called_requests)
    # Direct unpinned WS/gRPC sockets MUST be skipped in external_staging mode
    assert report["websocket"] == []
    assert report["grpc"] is None


@pytest.mark.asyncio
async def test_graphql_live_probe_enforces_response_byte_cap() -> None:
    import httpx

    from app.services.audit_engine.protocol_probes import _MAX_GQL_RESPONSE_BYTES

    class _OversizedStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"A" * (_MAX_GQL_RESPONSE_BYTES + 1024)

    class _OversizedTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, stream=_OversizedStream(), request=request)

    res = await probe_graphql_live(
        "http://127.0.0.1:9999",
        endpoint="/graphql",
        transport=_OversizedTransport(),
        timeout_s=5.0,
    )
    assert res["error"]
    assert "bytes limit" in res["error"]


def test_repaired_patch_outcome_carries_applied_diff_and_digest(tmp_path: Path) -> None:
    import hashlib

    from app.services.audit_engine.patch_auto_verifier import verify_single_finding_patch

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def f():\n    return 1\n", encoding="utf-8")

    class _RepairLLM:
        def chat_completion(self, messages: Any, **kw: Any) -> dict[str, str]:
            return {
                "content": (
                    "--- a/app.py\n"
                    "+++ b/app.py\n"
                    "@@ -1,2 +1,2 @@\n"
                    " def f():\n"
                    "-    return 1\n"
                    "+    return 2\n"
                )
            }

    def _poc(copy_root: Path, phase: str) -> bool:
        return "return 1" in (copy_root / "app.py").read_text(encoding="utf-8")

    out = verify_single_finding_patch(
        {
            "finding_id": "f-rep",
            "file_path": "app.py",
            "fix_diff": "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n-    return 999\n+    return 2\n",
        },
        repo,
        poc_runner=_poc,
        llm_service=_RepairLLM(),
        known_live_confirmed=True,
    )
    assert out.patch_status == "patch_verified"
    assert out.repaired is True
    assert out.applied_diff is not None
    assert "-    return 1" in out.applied_diff
    assert out.applied_diff_sha256 == hashlib.sha256(out.applied_diff.encode("utf-8")).hexdigest()


def test_constant_time_compare_does_not_kill_dataflow_taint() -> None:
    from app.services.audit_engine.taint_flow_multilang import analyze_function_taint

    src = """\
def handle(user_input, expected):
    if hmac.compare_digest(user_input, expected):
        cursor.execute("SELECT * FROM t WHERE k='" + user_input + "'")
"""
    res = analyze_function_taint("python", src, ["user_input", "expected"])
    assert "user_input" in res.tainted_params_to_sink, (
        f"Expected user_input taint to survive compare_digest, got {res}"
    )
    assert "constant_time_compare" in res.sanitizers
