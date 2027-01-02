"""Regression tests for ShadowLens v33.0 Wave 2 (w2-fix-5: w1-core-5 & w1-core-6 P1 fixes)."""

from __future__ import annotations

import asyncio
import json
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from app.services import nornelle_stream_hub as hub_mod
from app.services import outbound_notify
from app.services.html_report.diff_and_charts import _render_call_chain_dag
from app.services.html_report.styles_and_scripts import build_compliance_matrix, infer_cwe
from app.services.html_report_generator import generate_interactive_html_report
from app.services.ide_diagnostics_exporter import (
    _parse_unified_diff_to_changes,
    _safe_rel_path,
    export_ide_diagnostics,
)
from app.services.nornelle_stream_hub import (
    NornelleStreamASGIApp,
    NornelleStreamHub,
    nornelle_stream_hub,
)
from app.services.pr_review_service import (
    build_pr_review_plan,
    is_trusted_pr_api_base,
    publish_pr_review,
)
from app.services.sarif_export import _safe_sarif_rel_path, export_task_sarif
from app.services.sbom_service import generate_cyclonedx_sbom


def _public_resolver(_host: str, _port: int) -> list[tuple[Any, ...]]:
    return [(2, 1, 6, "", ("93.184.216.34", 443))]


# ---------------------------------------------------------------------------
# w1-core-5 P1-1: is_trusted_pr_api_base & publish_pr_review allowlist
# ---------------------------------------------------------------------------


def test_is_trusted_pr_api_base_blocks_path_query_fragment_and_normalizes_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SHADOWLENS_TRUSTED_PR_API_BASES", raising=False)

    # Legitimate defaults (including default port 443 and trailing slash).
    assert is_trusted_pr_api_base("https://api.github.com", "github") is True
    assert is_trusted_pr_api_base("https://api.github.com/", "github") is True
    assert is_trusted_pr_api_base("https://api.github.com:443", "github") is True
    assert is_trusted_pr_api_base("https://gitlab.com/api/v4", "gitlab") is True
    assert is_trusted_pr_api_base("https://gitlab.com:443/api/v4/", "gitlab") is True

    # Path / query / fragment / traversal injection bypasses MUST fail.
    for bad in (
        "https://api.github.com/repos/victim-org/victim-repo/issues/1/comments#",
        "https://api.github.com/user/keys#",
        "https://api.github.com/gists?",
        "https://api.github.com#",
        "https://api.github.com?",
        "https://api.github.com/repos/victim/repo",
        "https://api.github.com//",
        "https://api.github.com/..",
        "https://api.github.com:8443",
        "https://gitlab.com",
        "https://gitlab.com/api/v4/projects/1/notes#",
        "https://gitlab.com/api/v4/extra",
        "https://gitlab.com/api/v4/../v3",
    ):
        provider = "gitlab" if "gitlab.com" in bad else "github"
        assert is_trusted_pr_api_base(bad, provider) is False, f"Should reject {bad!r}"

    # Operator allowlist matches exact normalized (host, port, path).
    monkeypatch.setenv("SHADOWLENS_TRUSTED_PR_API_BASES", "https://git.corp.example/api/v4")
    assert is_trusted_pr_api_base("https://git.corp.example/api/v4", "gitlab") is True
    assert is_trusted_pr_api_base("https://git.corp.example:443/api/v4/", "gitlab") is True
    assert is_trusted_pr_api_base("https://git.corp.example/api/v4/projects/1#", "gitlab") is False
    assert is_trusted_pr_api_base("https://git.corp.example", "gitlab") is False


@pytest.mark.asyncio
async def test_publish_pr_review_enforces_allowlist_and_offloads_dns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SHADOWLENS_TRUSTED_PR_API_BASES", raising=False)
    plan = build_pr_review_plan([])

    resolver_called = False
    http_called = False

    def fail_resolver(_host: str, _port: int) -> list[tuple[Any, ...]]:
        nonlocal resolver_called
        resolver_called = True
        return _public_resolver(_host, _port)

    def fail_http(_req: httpx.Request) -> httpx.Response:
        nonlocal http_called
        http_called = True
        return httpx.Response(201, json={})

    # Direct caller with untrusted api_base or fragment bypass is rejected before DNS/HTTP.
    for bad_base in (
        "https://attacker.example",
        "https://api.github.com/user/keys#",
        "https://api.github.com/repos/victim/repo",
    ):
        with pytest.raises(ValueError):
            await publish_pr_review(
                plan,
                provider="github",
                repo="org/repo",
                pr_number=1,
                token="ghp_secret_tok_123456",
                api_base=bad_base,
                dry_run=False,
                transport=httpx.MockTransport(fail_http),
                resolver=fail_resolver,
            )
    assert resolver_called is False
    assert http_called is False

    # Dry-run rejects query/fragment injection on api_base too.
    with pytest.raises(ValueError, match="query or fragment"):
        await publish_pr_review(
            plan,
            provider="github",
            repo="org/repo",
            pr_number=1,
            api_base="https://api.github.com/user/keys#",
            dry_run=True,
        )

    # Live publish runs DNS resolution in a worker thread, not on the asyncio event loop thread.
    loop_tid = threading.get_ident()
    resolver_tids: list[int] = []

    def tracking_resolver(host: str, port: int) -> list[tuple[Any, ...]]:
        resolver_tids.append(threading.get_ident())
        return _public_resolver(host, port)

    res = await publish_pr_review(
        plan,
        provider="github",
        repo="org/repo",
        pr_number=7,
        token="ghp_live_token_999999",
        dry_run=False,
        transport=httpx.MockTransport(lambda _r: httpx.Response(201, json={"id": 1})),
        resolver=tracking_resolver,
    )
    assert res["posted"] is True
    assert resolver_tids and resolver_tids[0] != loop_tid


# ---------------------------------------------------------------------------
# w1-core-5 P1-2: NornelleStreamHub.snapshot_status() tenant scoping
# ---------------------------------------------------------------------------


def test_snapshot_status_tenant_scoping() -> None:
    hub = NornelleStreamHub()
    s_a = hub.register_session(user_id="user-a", is_superuser=False, transport="ndjson")
    s_b = hub.register_session(user_id="user-b", is_superuser=False, transport="grpc")
    hub.record_verifypack_writeback(
        project_id="proj-a",
        task_id="task-a",
        finding_id="find-a",
        status="confirmed",
        promoted_tier="tier_a",
    )
    hub.record_verifypack_writeback(
        project_id="proj-b",
        task_id="task-b",
        finding_id="find-b",
        status="confirmed",
        promoted_tier="tier_a",
    )

    # Non-admin user-a with access only to proj-a sees only own session and proj-a events.
    snap_a = hub.snapshot_status(
        viewer_user_id="user-a",
        allowed_project_ids={"proj-a"},
        is_admin=False,
    )
    assert snap_a["active_connections"] == 1
    assert [s["session_id"] for s in snap_a["sessions"]] == [s_a.session_id]
    assert all(ev["project_id"] == "proj-a" for ev in snap_a["recent_events"])
    assert len(snap_a["recent_events"]) == 1

    # Outsider sees no sessions and no events.
    snap_outsider = hub.snapshot_status(
        viewer_user_id="user-outsider",
        allowed_project_ids=set(),
        is_admin=False,
    )
    assert snap_outsider["active_connections"] == 0
    assert snap_outsider["sessions"] == []
    assert snap_outsider["recent_events"] == []

    # Fail-closed when is_admin=False and scoping sets are omitted.
    snap_closed = hub.snapshot_status(is_admin=False)
    assert snap_closed["active_connections"] == 0
    assert snap_closed["sessions"] == []
    assert snap_closed["recent_events"] == []

    # Admin and legacy unscoped calls receive full hub visibility.
    snap_admin = hub.snapshot_status(viewer_user_id="admin-1", allowed_project_ids=set(), is_admin=True)
    assert snap_admin["active_connections"] == 2
    assert {s["session_id"] for s in snap_admin["sessions"]} == {s_a.session_id, s_b.session_id}
    assert len(snap_admin["recent_events"]) == 2

    snap_legacy = hub.snapshot_status()
    assert snap_legacy["active_connections"] == 2
    assert len(snap_legacy["recent_events"]) == 2


# ---------------------------------------------------------------------------
# w1-core-5 P1-3: Writer-failure deadlock & bounded concurrent whitebox RPCs
# ---------------------------------------------------------------------------


class _DummySessionCtx:
    async def __aenter__(self) -> object:
        return object()

    async def __aexit__(self, *_exc: Any) -> None:
        return None


@pytest.mark.asyncio
async def test_nornelle_stream_writer_failure_does_not_deadlock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    nornelle_stream_hub.reset_for_tests()
    fake_user = SimpleNamespace(id="user-deadlock", is_superuser=False, role="user", is_active=True)

    async def fake_get_user(*_args: Any, **_kwargs: Any) -> Any:
        return fake_user

    monkeypatch.setattr(hub_mod, "AsyncSessionLocal", lambda: _DummySessionCtx())
    monkeypatch.setattr(hub_mod, "get_current_user", fake_get_user)

    body_writes = 0

    async def failing_send(event: dict[str, Any]) -> None:
        nonlocal body_writes
        if event["type"] == "http.response.body":
            body_writes += 1
            if body_writes >= 2:
                raise OSError("broken pipe")

    chunk = b'{"kind":"heartbeat"}\n' * 300
    delivered = False

    async def receive() -> dict[str, Any]:
        nonlocal delivered
        if not delivered:
            delivered = True
            return {"type": "http.request", "body": chunk, "more_body": True}
        await asyncio.sleep(30)
        return {"type": "http.disconnect"}

    scope = {
        "type": "http",
        "method": "POST",
        "headers": [
            (b"authorization", b"Bearer test-token"),
            (b"content-type", b"application/x-ndjson"),
        ],
    }
    app = NornelleStreamASGIApp(transport="ndjson")
    await asyncio.wait_for(app(scope, receive, failing_send), timeout=2.0)
    assert nornelle_stream_hub.snapshot_status()["active_connections"] == 0


@pytest.mark.asyncio
async def test_nornelle_stream_bounds_concurrent_whitebox_rpcs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    nornelle_stream_hub.reset_for_tests()
    fake_user = SimpleNamespace(id="user-rpc", is_superuser=False, role="user", is_active=True)

    async def fake_get_user(*_args: Any, **_kwargs: Any) -> Any:
        return fake_user

    monkeypatch.setattr(hub_mod, "AsyncSessionLocal", lambda: _DummySessionCtx())
    monkeypatch.setattr(hub_mod, "get_current_user", fake_get_user)

    release_gate = asyncio.Event()
    started_two = asyncio.Event()
    active_count = 0
    peak_count = 0

    async def fake_handle_rpc(
        self: NornelleStreamASGIApp,
        _session: Any,
        _kind: str,
        msg: dict[str, Any],
        enqueue: Any,
    ) -> None:
        nonlocal active_count, peak_count
        active_count += 1
        peak_count = max(peak_count, active_count)
        if active_count >= 2:
            started_two.set()
        try:
            await release_gate.wait()
            await enqueue(
                {
                    "kind": "reverse_slice_response",
                    "id": msg.get("id"),
                    "project_id": msg.get("project_id"),
                    "payload": {"ok": True},
                }
            )
        finally:
            active_count -= 1

    monkeypatch.setattr(NornelleStreamASGIApp, "_handle_whitebox_rpc", fake_handle_rpc)

    sent_frames: list[dict[str, Any]] = []

    async def send(event: dict[str, Any]) -> None:
        if event["type"] == "http.response.body" and event.get("body"):
            for line in event["body"].splitlines():
                if line.strip():
                    sent_frames.append(json.loads(line.decode("utf-8")))

    req_lines = "".join(
        json.dumps(
            {
                "kind": "reverse_slice_request",
                "id": f"req-{i}",
                "project_id": "proj-1",
                "payload": {},
            }
        )
        + "\n"
        for i in range(5)
    ).encode("utf-8")

    chunks = [
        {"type": "http.request", "body": req_lines, "more_body": False},
    ]

    async def receive() -> dict[str, Any]:
        if chunks:
            return chunks.pop(0)
        return {"type": "http.disconnect"}

    scope = {
        "type": "http",
        "method": "POST",
        "headers": [
            (b"authorization", b"Bearer test-token"),
            (b"content-type", b"application/x-ndjson"),
        ],
    }
    app = NornelleStreamASGIApp(transport="ndjson", max_concurrent_rpcs=2)

    async def _release_soon() -> None:
        await asyncio.wait_for(started_two.wait(), timeout=2.0)
        release_gate.set()

    releaser = asyncio.create_task(_release_soon())
    try:
        await asyncio.wait_for(app(scope, receive, send), timeout=3.0)
    finally:
        await releaser

    assert peak_count <= 2
    errors = [f for f in sent_frames if f.get("kind") == "error"]
    responses = [f for f in sent_frames if f.get("kind") == "reverse_slice_response"]
    assert len(responses) == 2
    assert len(errors) == 3
    assert all("too many concurrent whitebox requests" in e["error"] for e in errors)
    assert {e["id"] for e in errors} == {"req-2", "req-3", "req-4"}


# ---------------------------------------------------------------------------
# w1-core-5 P1-4 & P1-5: outbound_notify DNS lock/event-loop & JSON redaction
# ---------------------------------------------------------------------------


def test_update_alert_channel_does_not_hold_store_lock_during_dns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHADOWLENS_ALERT_CHANNELS_DIR", str(tmp_path))
    ch = outbound_notify.create_alert_channel(
        "proj-lock",
        name="Ops",
        provider="generic",
        url="https://hooks.example/initial",
        resolver=_public_resolver,
    )

    lock_was_free_during_dns = False

    def probing_resolver(host: str, port: int) -> list[tuple[Any, ...]]:
        nonlocal lock_was_free_during_dns
        acquired = outbound_notify._STORE_LOCK.acquire(blocking=False)
        if acquired:
            lock_was_free_during_dns = True
            outbound_notify._STORE_LOCK.release()
        return _public_resolver(host, port)

    updated = outbound_notify.update_alert_channel(
        "proj-lock",
        ch["id"],
        updates={"url": "https://hooks.example/updated"},
        resolver=probing_resolver,
    )
    assert updated is not None
    assert updated["url"] == "https://hooks.example/updated"
    assert lock_was_free_during_dns is True

    # Nonexistent channel returns None without invoking DNS resolution.
    dns_calls = 0

    def counting_resolver(host: str, port: int) -> list[tuple[Any, ...]]:
        nonlocal dns_calls
        dns_calls += 1
        return _public_resolver(host, port)

    missing = outbound_notify.update_alert_channel(
        "proj-lock",
        "nonexistent-id",
        updates={"url": "https://hooks.example/never"},
        resolver=counting_resolver,
    )
    assert missing is None
    assert dns_calls == 0


@pytest.mark.asyncio
async def test_send_alert_channel_offloads_dns_and_preserves_summary_with_sensitive_keys() -> None:
    loop_tid = threading.get_ident()
    resolver_tids: list[int] = []

    def tracking_resolver(host: str, port: int) -> list[tuple[Any, ...]]:
        resolver_tids.append(threading.get_ident())
        return _public_resolver(host, port)

    captured_body: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_body.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    # Direct unit test on _redact_summary_payload (sensitive key + quote/backslash secret).
    raw_secret = 'sec"ret\\value123'
    redacted = outbound_notify._redact_summary_payload(
        {
            "task_id": "t1",
            "task_name": "Auth audit",
            "findings_count": 4,
            "critical_count": 1,
            "extra": {
                "api_key": "abc-raw-key",
                "note": f"leaked {raw_secret} here",
                "items": ["ok", f"nested {raw_secret}"],
            },
        },
        raw_secret,
        "https://hooks.example/bot?token=querytok",
    )
    assert redacted["task_id"] == "t1"
    assert redacted["task_name"] == "Auth audit"
    assert redacted["findings_count"] == 4
    assert redacted["critical_count"] == 1
    assert redacted["extra"]["api_key"] == "[REDACTED]"
    assert redacted["extra"]["note"] == "leaked [REDACTED] here"
    assert redacted["extra"]["items"] == ["ok", "nested [REDACTED]"]

    # End-to-end send_alert_channel must NOT wipe summary to {} and must offload DNS.
    channel = {
        "id": "ch-1",
        "project_id": "proj-1",
        "provider": "generic",
        "url": "https://hooks.example/alert?token=supersecretquerytok",
        "encrypted_secret": None,
    }
    res = await outbound_notify.send_alert_channel(
        channel,
        {
            "task_id": "task-99",
            "task_name": "Payment Audit",
            "status": "completed",
            "findings_count": 2,
            "critical_count": 1,
            "high_count": 1,
            "extra": {"api_key": "raw-internal-key", "secret": "raw-hmac"},
        },
        transport=httpx.MockTransport(handler),
        resolver=tracking_resolver,
    )
    assert res["sent"] is True
    assert resolver_tids and resolver_tids[0] != loop_tid
    assert len(captured_body) == 1
    sent_payload = captured_body[0]
    assert "Payment Audit" in sent_payload["title"]
    assert "task-99" in sent_payload["summary"]
    assert sent_payload["task"]["task_id"] == "task-99"
    assert sent_payload["task"]["extra"]["api_key"] == "[REDACTED]"
    assert "raw-internal-key" not in json.dumps(sent_payload)


# ---------------------------------------------------------------------------
# w1-core-6 F-01: Abs-path & ..-collapse bypass in IDE & SARIF exporters
# ---------------------------------------------------------------------------


def test_safe_path_rejects_posix_abs_and_dotdot_collapse() -> None:
    malicious_paths = (
        "/etc/passwd",
        "///etc/shadow",
        "/a/../../etc/passwd",
        "/Users/dev/.bashrc",
        "/workspace//etc/passwd",
        "/workspace/../etc/passwd",
        "/workspace/a/../../etc/passwd",
        "/workspace/C:/Windows/System32",
        "\\etc\\passwd",
        "a/../../etc/passwd",
    )
    for bad in malicious_paths:
        assert _safe_rel_path(bad) == "", f"IDE _safe_rel_path accepted {bad!r}"
        assert _safe_sarif_rel_path(bad) == "", f"SARIF _safe_sarif_rel_path accepted {bad!r}"

    assert _safe_rel_path("/workspace/app/repo.py") == "app/repo.py"
    assert _safe_sarif_rel_path("/workspace/app/repo.py") == "app/repo.py"
    assert _safe_rel_path("./src/app.py") == "src/app.py"
    assert _safe_sarif_rel_path("./src/app.py") == "src/app.py"

    # End-to-end LSP QuickFix must drop absolute/escaped patch targets.
    for evil_header in (
        "+++ /etc/cron.d/pwn",
        "+++ b//etc/cron.d/pwn",
        "+++ /a/../../etc/passwd",
    ):
        evil_diff = f"--- a/app/safe.py\n{evil_header}\n@@ -1,1 +1,1 @@\n-old\n+pwned\n"
        doc = export_ide_diagnostics(
            [
                {
                    "id": "f-evil",
                    "title": "Evil patch",
                    "severity": "high",
                    "file_path": "app/safe.py",
                    "line_start": 1,
                    "finding_metadata": {
                        "patch_verification": {
                            "patch_status": "patch_verified",
                            "applied_diff": evil_diff,
                        }
                    },
                }
            ],
            format="lsp",
        )
        assert doc["code_actions"] == [], f"Emitted QuickFix for {evil_header!r}"


# ---------------------------------------------------------------------------
# w1-core-6 F-02: CycloneDX VEX not falsely certifying Rust/PHP/Kotlin CVEs
# ---------------------------------------------------------------------------


def test_cyclonedx_vex_does_not_falsely_certify_rust_php_kotlin_or_unscanned_ecosystems(
    tmp_path: Path,
) -> None:
    # 1. PHP app with a frontend JS file + vulnerable composer.lock (CVE-2021-3129).
    php_proj = tmp_path / "php_app"
    php_proj.mkdir()
    (php_proj / "index.php").write_text("<?php echo 'hello'; ?>\n", encoding="utf-8")
    (php_proj / "assets").mkdir()
    (php_proj / "assets" / "app.js").write_text("console.log('ui');\n", encoding="utf-8")
    (php_proj / "composer.lock").write_text(
        json.dumps({"packages": [{"name": "facade/ignition", "version": "1.0.0"}]}),
        encoding="utf-8",
    )
    php_bom = generate_cyclonedx_sbom(php_proj, "PHP App", include_reachability=True)
    php_vulns = {v["id"]: v for v in php_bom["vulnerabilities"]}
    assert "CVE-2021-3129" in php_vulns
    assert php_vulns["CVE-2021-3129"]["analysis"]["state"] == "in_triage"
    assert "justification" not in php_vulns["CVE-2021-3129"]["analysis"]

    # 2. Rust repo with a helper Python script + vulnerable Cargo.lock (CVE-2024-41957).
    rust_proj = tmp_path / "rust_app"
    (rust_proj / "src").mkdir(parents=True)
    (rust_proj / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
    (rust_proj / "helper.py").write_text("print('build')\n", encoding="utf-8")
    (rust_proj / "Cargo.lock").write_text(
        '[[package]]\nname = "git2"\nversion = "0.1.0"\n',
        encoding="utf-8",
    )
    rust_bom = generate_cyclonedx_sbom(rust_proj, "Rust App", include_reachability=True)
    rust_vulns = {v["id"]: v for v in rust_bom["vulnerabilities"]}
    assert "CVE-2024-41957" in rust_vulns
    assert rust_vulns["CVE-2024-41957"]["analysis"]["state"] == "in_triage"
    assert "justification" not in rust_vulns["CVE-2024-41957"]["analysis"]

    # 3. Kotlin + Maven project with JS file (no .java): must NOT certify Log4Shell not_affected.
    kt_proj = tmp_path / "kotlin_app"
    (kt_proj / "src").mkdir(parents=True)
    (kt_proj / "src" / "Main.kt").write_text("fun main() {}\n", encoding="utf-8")
    (kt_proj / "app.js").write_text("console.log('ui');\n", encoding="utf-8")
    (kt_proj / "pom.xml").write_text(
        "<project><dependencies>"
        "<dependency><groupId>org.apache.logging.log4j</groupId>"
        "<artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>"
        "</dependencies></project>",
        encoding="utf-8",
    )
    kt_bom = generate_cyclonedx_sbom(kt_proj, "Kotlin App", include_reachability=True)
    kt_vulns = {v["id"]: v for v in kt_bom["vulnerabilities"]}
    assert "CVE-2021-44228" in kt_vulns
    assert kt_vulns["CVE-2021-44228"]["analysis"]["state"] == "in_triage"

    # 4. Python requirements.txt with ONLY JS source files (zero .py): must stay in_triage.
    py_no_src = tmp_path / "py_js_only"
    py_no_src.mkdir()
    (py_no_src / "requirements.txt").write_text("paramiko==3.3.0\n", encoding="utf-8")
    (py_no_src / "ui.js").write_text("console.log('ui');\n", encoding="utf-8")
    py_no_src_bom = generate_cyclonedx_sbom(py_no_src, "PyJS", include_reachability=True)
    py_no_src_vulns = {v["id"]: v for v in py_no_src_bom["vulnerabilities"]}
    assert "CVE-2023-48795" in py_no_src_vulns
    assert py_no_src_vulns["CVE-2023-48795"]["analysis"]["state"] == "in_triage"

    # 5. Python repo WITH .py production file not importing paramiko -> still certifies not_affected.
    (py_no_src / "app.py").write_text("import json\nprint(json.dumps({}))\n", encoding="utf-8")
    py_with_src_bom = generate_cyclonedx_sbom(py_no_src, "PyWithSrc", include_reachability=True)
    py_with_src_vulns = {v["id"]: v for v in py_with_src_bom["vulnerabilities"]}
    assert py_with_src_vulns["CVE-2023-48795"]["analysis"]["state"] == "not_affected"
    assert py_with_src_vulns["CVE-2023-48795"]["analysis"]["justification"] == "code_not_reachable"


# ---------------------------------------------------------------------------
# w1-core-6 F-03: Dict-keyed credential redaction & call-chain SVG aria-label
# ---------------------------------------------------------------------------


def test_sarif_and_html_redact_dict_keyed_credentials_and_svg_aria_label() -> None:
    leaks = {
        "password": "MyDbPassword!99",
        "secret": "internal-hmac-secret-value",
        "api_key": "custom-internal-api-key-val",
        "cookie": "sessionid=abc123def456",
        "authorization": "CustomScheme raw-cred-value",
        "hdr_key": "header-internal-secret-999",
        "chain_secret": "sk-proj-CallChainSecret999888777",
    }
    oast_canary = "oast-canary-0123456789abcdef"

    finding = {
        "id": "f-cred",
        "title": "Cross-service SSRF",
        "severity": "critical",
        "issue_domain": "security",
        "vulnerability_type": "ssrf",
        "cwe_id": "CWE-918",
        "file_path": "app/proxy.py",
        "line_start": 10,
        "verification_artifact": {
            "oast_proof": {
                "verified": True,
                "token": oast_canary,
                "protocols_observed": ["http"],
                "events": [],
                "hit_count": 1,
            },
            "topology_proof": {
                "verified": True,
                "scenario": "ssrf_mesh",
                "services_started": ["api", "db"],
                "network_isolated": True,
                "evidence": {
                    "password": leaks["password"],
                    "secret": leaks["secret"],
                    "api_key": leaks["api_key"],
                    "cookie": leaks["cookie"],
                    "authorization": leaks["authorization"],
                    "headers": {
                        "X-Api-Key": leaks["hdr_key"],
                        "Host": "internal.svc",
                    },
                },
                "observations": ["reached internal service"],
                "elapsed_ms": 50.0,
            },
        },
    }

    sarif = export_task_sarif({"id": "t-cred"}, [finding], kind="agent")
    sarif_raw = json.dumps(sarif)
    for label, val in leaks.items():
        assert val not in sarif_raw, f"SARIF leaked {label}"
    props = sarif["runs"][0]["results"][0]["properties"]
    assert props["oast_proof"]["token"] == oast_canary
    assert props["topology_proof"]["evidence"]["headers"]["Host"] == "internal.svc"

    call_chain = {
        "entrypoint_label": f"POST /hook?k={leaks['chain_secret']}",
        "entrypoint_file": "app/routes.py",
        "sink_label": "exec",
        "sink_file": "app/proxy.py",
        "sink_line": 10,
    }
    svg = _render_call_chain_dag(call_chain, 0)
    assert leaks["chain_secret"] not in svg
    assert 'aria-label="Call chain 1:' in svg

    html = generate_interactive_html_report(
        {"id": "t-cred", "status": "completed", "repo_stats": {"call_chains": [call_chain]}},
        [finding],
        locale="en",
    )
    for label, val in leaks.items():
        assert val not in html, f"HTML report leaked {label}"
    assert oast_canary in html


# ---------------------------------------------------------------------------
# w1-core-6 F-04: _parse_unified_diff_to_changes blank lines & multi-file diffs
# ---------------------------------------------------------------------------


def test_parse_unified_diff_blank_context_lines_and_multifile_boundaries() -> None:
    # Two-file diff where app/first.py has a blank context line with stripped space.
    patch_blank_ctx = (
        "--- a/app/first.py\n"
        "+++ b/app/first.py\n"
        "@@ -1,4 +1,4 @@\n"
        " def f():\n"
        "\n"
        "-    return 1\n"
        "+    return 2\n"
        " # end\n"
        "--- a/app/second.py\n"
        "+++ b/app/second.py\n"
        "@@ -1,1 +1,1 @@\n"
        "-x = 1\n"
        "+x = 2\n"
    )
    changes = _parse_unified_diff_to_changes(patch_blank_ctx, fallback_rel_path="app/first.py")
    assert set(changes.keys()) == {"file:///app/first.py", "file:///app/second.py"}
    assert changes["file:///app/first.py"] == [
        {
            "range": {"start": {"line": 2, "character": 0}, "end": {"line": 3, "character": 0}},
            "newText": "    return 2\n",
        }
    ]
    assert changes["file:///app/second.py"] == [
        {
            "range": {"start": {"line": 0, "character": 0}, "end": {"line": 1, "character": 0}},
            "newText": "x = 2\n",
        }
    ]

    # Off-by-1 hunk header count in file 1 must not swallow file 2's --- / +++ headers.
    patch_off_by_one = (
        "--- a/app/first.py\n"
        "+++ b/app/first.py\n"
        "@@ -1,3 +1,3 @@\n"
        "-old_a()\n"
        "+new_a()\n"
        "--- a/app/second.py\n"
        "+++ b/app/second.py\n"
        "@@ -5,1 +5,1 @@\n"
        "--- deleted sql comment\n"
        "+-- updated sql comment\n"
    )
    changes2 = _parse_unified_diff_to_changes(patch_off_by_one, fallback_rel_path="app/first.py")
    assert set(changes2.keys()) == {"file:///app/first.py", "file:///app/second.py"}
    assert "++ b/app/second.py" not in json.dumps(changes2["file:///app/first.py"])
    assert changes2["file:///app/second.py"] == [
        {
            "range": {"start": {"line": 4, "character": 0}, "end": {"line": 5, "character": 0}},
            "newText": "-- updated sql comment\n",
        }
    ]


# ---------------------------------------------------------------------------
# w1-core-6 F-05: infer_cwe word boundaries & build_compliance_matrix domain filter
# ---------------------------------------------------------------------------


def test_infer_cwe_word_boundaries_and_compliance_matrix_domain_filter() -> None:
    # False substring matches MUST return None.
    for non_match in (
        {"vulnerability_type": "resource_leak"},
        {"vulnerability_type": "unclosed_resource"},
        {"vulnerability_type": "brute_force"},
        {"vulnerability_type": "weak_tls", "title": "Do not enforce TLS 1.3"},
        {"title": "Missing check in source file"},
        {"title": "User selfie avatar resizing"},
        {"title": "Unused Python decorators"},
    ):
        assert infer_cwe(non_match) is None, f"False CWE match for {non_match!r}"

    # Genuine security patterns MUST still resolve accurately.
    assert infer_cwe({"vulnerability_type": "rce"}) == "CWE-94"
    assert infer_cwe({"vulnerability_type": "remote_rce"}) == "CWE-94"
    assert infer_cwe({"title": "RCE via template eval"}) == "CWE-94"
    assert infer_cwe({"vulnerability_type": "php_lfi"}) == "CWE-22"
    assert infer_cwe({"vulnerability_type": "insecure_deserialization"}) == "CWE-502"
    assert infer_cwe({"vulnerability_type": "weak_cryptography"}) == "CWE-327"
    assert infer_cwe({"vulnerability_type": "hardcoded_secrets"}) == "CWE-798"
    assert infer_cwe({"vulnerability_type": "exposed_credentials"}) == "CWE-798"

    # build_compliance_matrix excludes quality/performance findings from OWASP & CWE Top 25.
    findings = [
        {
            "id": "q1",
            "issue_domain": "quality",
            "title": "High cyclomatic complexity in upload_handler",
            "severity": "medium",
        },
        {
            "id": "p1",
            "issue_domain": "performance",
            "vulnerability_type": "n_plus_one",
            "severity": "high",
        },
        {
            "id": "s1",
            "issue_domain": "security",
            "cwe_id": "CWE-89",
            "severity": "critical",
        },
    ]
    matrix = build_compliance_matrix(findings)
    assert matrix["severity_counts"] == {
        "critical": 1,
        "high": 1,
        "medium": 1,
        "low": 0,
        "info": 0,
    }
    assert matrix["owasp_counts"]["A03:2021"] == 1
    assert matrix["owasp_counts"]["A04:2021"] == 0
    assert matrix["owasp_counts"].get("A00:2021", 0) == 0
    assert sum(matrix["owasp_counts"].values()) == 1
    assert [(h["cwe_id"], h["count"]) for h in matrix["cwe_top25_hits"]] == [("CWE-89", 1)]
