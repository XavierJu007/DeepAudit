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
