"""Regression tests for v24+v25 group/gpt-6.1-sol audit and live E2E findings."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from app.api.v1.endpoints import automation as automation_ep
from app.models.agent_task import AgentFinding, AgentTask, CriticVerdict, FindingStatus
from app.services.finding_diff import compute_finding_fingerprint
from app.services.outbound_notify import (
    build_pinned_public_transport,
    validate_outbound_webhook_url,
)
from app.services.pr_review_service import (
    build_pr_review_plan,
    is_trusted_pr_api_base,
    publish_pr_review,
)


def test_is_trusted_pr_api_base_blocks_arbitrary_origin(monkeypatch):
    monkeypatch.delenv("SHADOWLENS_TRUSTED_PR_API_BASES", raising=False)
    assert is_trusted_pr_api_base("https://api.github.com", "github") is True
    assert is_trusted_pr_api_base("https://gitlab.com/api/v4", "gitlab") is True
    assert is_trusted_pr_api_base("https://evil.example/api", "github") is False
    assert is_trusted_pr_api_base("http://api.github.com", "github") is False
    monkeypatch.setenv("SHADOWLENS_TRUSTED_PR_API_BASES", "https://git.corp.example/api/v4")
    assert is_trusted_pr_api_base("https://git.corp.example/api/v4", "gitlab") is True


def test_validate_outbound_url_resolve_dns_false_for_dry_run():
    # Fake-IP / offline preview skips DNS while still blocking http and private literals.
    assert (
        validate_outbound_webhook_url(
            "https://api.github.com",
            resolver=lambda _h, _p: [(2, 1, 6, "", ("198.18.56.21", 443))],
            resolve_dns=False,
        )
        == "https://api.github.com"
    )
    with pytest.raises(ValueError, match="https://"):
        validate_outbound_webhook_url("http://api.github.com", resolve_dns=False)
    with pytest.raises(ValueError, match="IP address"):
        validate_outbound_webhook_url("https://127.0.0.1/hook", resolve_dns=False)


@pytest.mark.asyncio
async def test_pinned_transport_rejects_rebind_to_private_ip_at_connect():
    calls = {"n": 0}

    def rebinding_resolver(_host, _port):
        calls["n"] += 1
        return [(2, 1, 6, "", ("10.0.0.5", 443))]

    transport = build_pinned_public_transport(resolver=rebinding_resolver)
    with pytest.raises(ValueError, match="disallowed IP"):
        await transport._pool._network_backend.connect_tcp("rebind.example", 443)
    assert calls["n"] == 1


def test_pr_review_plan_uses_structural_fp_ignores_stale_meta_and_excludes_rejected_fp():
    finding_active = AgentFinding(
        id="f-active",
        task_id="t-1",
        vulnerability_type="sql_injection",
        severity="high",
        title="SQLi in query",
        file_path="app/db.py",
        line_start=12,
        code_snippet="cur.execute(q)",
        status=FindingStatus.CONFIRMED,
        fingerprint="blackboard-hash-mismatch",
        # Stale metadata suppression must NOT hide finding when live map lacks its structural fp.
        finding_metadata={"suppression": {"active": True, "reason": "expired"}},
    )
    finding_suppressed_by_fp = AgentFinding(
        id="f-sup",
        task_id="t-1",
        vulnerability_type="xss",
        severity="high",
        title="Reflected XSS",
        file_path="app/views.py",
        line_start=20,
        code_snippet="return raw_html",
        status=FindingStatus.CONFIRMED,
        fingerprint="another-blackboard-hash",
    )
    finding_rejected_fp_human_confirmed = AgentFinding(
        id="f-rej",
        task_id="t-1",
        vulnerability_type="ssrf",
        severity="critical",
        title="SSRF rejected by Critic",
        file_path="app/http.py",
        line_start=5,
        code_snippet="requests.get(url)",
        status=FindingStatus.CONFIRMED,
        critic_verdict=CriticVerdict.REJECTED_FP,
    )
    sup_structural_fp = compute_finding_fingerprint(finding_suppressed_by_fp)
    plan = build_pr_review_plan(
        [finding_active, finding_suppressed_by_fp, finding_rejected_fp_human_confirmed],
        suppressed_fingerprints={sup_structural_fp},
        only_new=False,
    )
    assert [f["id"] for f in plan["active_findings"]] == ["f-active"]
    assert plan["suppressed_count"] == 2


@pytest.mark.asyncio
async def test_publish_pr_review_dry_run_skips_dns_and_gitlab_uses_diff_refs():
    plan = {
        "commit_status": "failure",
        "summary_markdown": "Summary",
        "inline_comments": [
            {"path": "app/main.py", "line": 10, "body": "Fix this"},
        ],
    }
    # dry_run succeeds even when DNS returns fake-IP 198.18.x.x.
    preview = await publish_pr_review(
        plan,
        provider="github",
        repo="org/repo",
        pr_number=1,
        dry_run=True,
        resolver=lambda _h, _p: [(2, 1, 6, "", ("198.18.56.21", 443))],
    )
    assert preview["dry_run"] is True
    assert preview["inline_comments_count"] == 1

    # GitLab live publish fetches diff_refs and attaches base_sha/start_sha/head_sha/old_path.
    seen: list[tuple[str, str, dict | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode()) if request.content else None
        seen.append((request.method, str(request.url), body))
        if request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "diff_refs": {
                        "base_sha": "aaa111",
                        "start_sha": "bbb222",
                        "head_sha": "ccc333",
                    }
                },
            )
        return httpx.Response(201, json={"id": "disc-1"})

    await publish_pr_review(
        plan,
        provider="gitlab",
        repo="group/proj",
        pr_number=9,
        token="glpat-secret",
        dry_run=False,
        transport=httpx.MockTransport(handler),
        resolver=lambda _h, _p: [(2, 1, 6, "", ("93.184.216.34", 443))],
    )
    inline_post = next(b for m, _u, b in seen if m == "POST" and b and "position" in b)
    assert inline_post["position"]["base_sha"] == "aaa111"
    assert inline_post["position"]["start_sha"] == "bbb222"
    assert inline_post["position"]["head_sha"] == "ccc333"
    assert inline_post["position"]["old_path"] == "app/main.py"
    assert inline_post["position"]["new_path"] == "app/main.py"


@pytest.mark.asyncio
async def test_automation_blocks_custom_untrusted_pr_api_base(monkeypatch):
    monkeypatch.delenv("SHADOWLENS_TRUSTED_PR_API_BASES", raising=False)
    task = AgentTask(id="t-1", project_id="p-1", created_by="u-1", audit_plan={})
    db = AsyncMock()
    db.get.return_value = task
    db.scalars.return_value = SimpleNamespace(all=lambda: [])
    db.scalar.return_value = None
    req = SimpleNamespace(client=SimpleNamespace(host="127.0.0.1"), headers={})
    payload = automation_ep.PRReviewRequest(
        provider="github",
        repo="org/repo",
        pr_number=1,
        dry_run=False,
        api_base="https://attacker.example/api",
    )
    with patch.object(automation_ep, "require_project_permission", new=AsyncMock()):
        with pytest.raises(Exception) as exc_info:
            await automation_ep.create_task_pr_review(
                "t-1",
                payload,
                req,
                db=db,
                current_user=SimpleNamespace(id="u-1", is_superuser=True),
            )
    assert getattr(exc_info.value, "status_code", None) == 400


@pytest.mark.asyncio
async def test_read_artifact_reports_truncation_next_offset_and_eof():
    from app.services.audit_engine.runtime.context import ArtifactPage, ContextManager

    big = "".join(f"line-{i}\n" for i in range(150))

    async def read_fn(_aid: str, offset: int, limit: int) -> str:
        return big[offset : offset + limit]

    ctx = ContextManager("sys", "task", read_artifact=read_fn)
    page = await ctx.artifact_reader.execute(ArtifactPage(artifact_id="a1", offset=0, limit=6000))
    assert "truncated after 120 lines" in page.content
    expected_next = len("".join(f"line-{i}\n" for i in range(120)))
    assert f"offset={expected_next}" in page.content

    tail = await ctx.artifact_reader.execute(
        ArtifactPage(artifact_id="a1", offset=expected_next, limit=6000)
    )
    assert "line-120\n" in tail.content and "line-149\n" in tail.content
    assert "truncated" not in tail.content

    eof = await ctx.artifact_reader.execute(
        ArtifactPage(artifact_id="a1", offset=len(big) + 50, limit=6000)
    )
    assert "end of artifact" in eof.content


@pytest.mark.asyncio
async def test_orchestrator_packet_inline_threshold_avoids_critic_spill():
    from app.services.audit_engine.agents.orchestrator import AuditOrchestrator

    stub = SimpleNamespace(
        board=SimpleNamespace(
            artifacts=SimpleNamespace(
                store_output=AsyncMock(
                    return_value=SimpleNamespace(artifact_id="art-1", total_lines=300, preview="p")
                )
            )
        )
    )
    batch = [{"finding_id": f"Q-{i}", "summary": "x" * 200} for i in range(6)]
    inline = await AuditOrchestrator._packet(stub, batch, max_inline_chars=24000)
    assert inline is batch
    stub.board.artifacts.store_output.assert_not_awaited()

    spilled = await AuditOrchestrator._packet(stub, batch)
    assert spilled["artifact_id"] == "art-1"
    stub.board.artifacts.store_output.assert_awaited_once()

