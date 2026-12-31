"""Tests for ShadowLens v30.0 sandboxed browser profile and live verifier."""

from __future__ import annotations

import json
import socket
import time
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from docker.errors import DockerException, ImageNotFound

from app.services import runtime_doctor
from app.services.audit_engine import browser_live_verifier
from app.services.audit_engine.browser_live_verifier import (
    BROWSER_SANDBOX_IMAGE,
    BrowserLiveProof,
    build_browser_probe_job,
    is_browser_sandbox_available,
    is_browser_verifiable_finding,
    run_browser_live_verification,
)
from app.services.audit_engine.sandbox.client import create_docker_client
from app.services.audit_engine.sandbox.models import SandboxProfile
from app.services.audit_engine.sandbox.router import SandboxImageRouter


def test_sandbox_profile_browser_router_and_runtime_doctor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert SandboxProfile.BROWSER.value == "browser"
    assert SandboxProfile.BROWSER.image == "deepaudit/sandbox-browser:latest"
    assert BROWSER_SANDBOX_IMAGE == "deepaudit/sandbox-browser:latest"

    monkeypatch.delenv("SANDBOX_IMAGE", raising=False)
    monkeypatch.setenv("SHADOWLENS_ANALYSIS_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr(runtime_doctor.shutil, "which", lambda _tool: None)

    # Router selects local browser image when available.
    present_client = MagicMock()
    present_client.images.get.return_value = SimpleNamespace(attrs={"Size": 123})
    selected = SandboxImageRouter(client=present_client).route([], "browser")
    assert selected.profile is SandboxProfile.BROWSER
    assert selected.image == "deepaudit/sandbox-browser:latest"
    assert selected.degraded is False
    present_client.images.get.assert_called_once_with("deepaudit/sandbox-browser:latest")

    # Router falls back cleanly without recommending a nonexistent GHCR image.
    missing_client = MagicMock()
    missing_client.images.get.side_effect = ImageNotFound("missing")
    fallback = SandboxImageRouter(client=missing_client).route([], "browser")
    assert fallback.profile is SandboxProfile.BASE
    assert fallback.requested_profile is SandboxProfile.BROWSER
    assert fallback.actual_profile is SandboxProfile.BASE
    assert fallback.degraded is True
    assert fallback.published_image is None
    assert fallback.build_command == "bash docker/sandbox/build.sh browser"
    missing_client.images.get.assert_called_once_with("deepaudit/sandbox-browser:latest")

    # Runtime doctor surfaces browser profile with build command and no published image.
    doctor_client = MagicMock()
    doctor_client.ping.return_value = True
    doctor_client.info.return_value = {"ServerVersion": "27.2.0"}

    def _get_image(name: str) -> SimpleNamespace:
        if name == SandboxProfile.BROWSER.image:
            return SimpleNamespace(attrs={"Size": 650_000_000})
        raise ImageNotFound(name)

    doctor_client.images.get.side_effect = _get_image
    monkeypatch.setattr(runtime_doctor, "create_docker_client", lambda timeout=5: doctor_client)
    health = runtime_doctor.collect_runtime_health()
    by_profile = {item["profile"]: item for item in health["sandbox_profiles"]}
    assert "browser" in by_profile
    browser_entry = by_profile["browser"]
    assert browser_entry["image"] == "deepaudit/sandbox-browser:latest"
    assert browser_entry["published_image"] is None
    assert browser_entry["build_command"] == "bash docker/sandbox/build.sh browser"
    assert browser_entry["status"] == "READY"
    assert browser_entry["size_bytes"] == 650_000_000


def test_is_browser_sandbox_available_handles_missing_and_errors() -> None:
    ok_client = MagicMock()
    ok_client.images.get.return_value = SimpleNamespace(id="sha256:abc")
    assert is_browser_sandbox_available(client=ok_client) is True
    ok_client.images.get.assert_called_once_with("deepaudit/sandbox-browser:latest")
    ok_client.close.assert_not_called()

    missing_client = MagicMock()
    missing_client.images.get.side_effect = ImageNotFound("missing")
    assert is_browser_sandbox_available(client=missing_client) is False

    err_client = MagicMock()
    err_client.images.get.side_effect = DockerException("daemon down")
    assert is_browser_sandbox_available(client=err_client) is False


@pytest.mark.parametrize(
    ("finding", "expected"),
    [
        ({"title": "DOM-XSS in hash parser"}, True),
        ({"title": "Reflected XSS on /search", "vuln_type": "xss"}, True),
        ({"title": "Stored XSS in comments", "cwe_id": "CWE-79"}, True),
        ({"title": "Insecure postMessage handler"}, True),
        ({"title": "Missing CSRF protection on /transfer"}, True),
        ({"title": "State change without token", "cwe": "CWE-352"}, True),
        ({"title": "Open javascript: redirect in next parameter"}, True),
        ({"title": "SQL Injection in /login", "cwe": "CWE-89"}, False),
        ({"title": "Remote Code Execution via pickle.loads", "cwe": "CWE-502"}, False),
        ({"title": "OS Command Injection in ping endpoint", "cwe": "CWE-78"}, False),
        ({"title": "Path traversal in file download", "cwe": "CWE-22"}, False),
        ({"title": "Hardcoded JWT secret", "vuln_type": "secret"}, False),
    ],
)
def test_is_browser_verifiable_finding(finding: dict[str, object], expected: bool) -> None:
    assert is_browser_verifiable_finding(finding) is expected


def test_build_browser_probe_job_origin_lock_and_canary() -> None:
    job = build_browser_probe_job(
        {
            "title": "Reflected XSS in /search",
            "path": "/search",
            "param": "q",
        },
        target_base_url="http://app:8080",
    )
    assert job["mode"] == "reflected_xss"
    assert job["canary"].startswith("slc_")
    assert job["target_url"].startswith("http://app:8080/search?q=")
    assert job["canary"] in job["payload"]

    dom_job = build_browser_probe_job(
        {"title": "DOM XSS", "endpoint": "/dom"},
        target_base_url="http://app:8080",
        canary="slc_fixed",
    )
    assert dom_job["mode"] == "dom_xss"
    assert dom_job["canary"] == "slc_fixed"
    assert dom_job["target_url"].startswith("http://app:8080/dom#")
    assert "window.__slCanary('slc_fixed')" in dom_job["target_url"]

    stored_job = build_browser_probe_job(
        {
            "title": "Stored XSS",
            "path": "/comments",
            "setup_requests": [{"method": "POST", "url": "/api/comments", "json": {"body": "x"}}],
        },
        target_base_url="http://app:8080",
        canary="slc_stored",
    )
    assert stored_job["mode"] == "stored_xss"
    assert stored_job["setup_requests"][0]["url"] == "http://app:8080/api/comments"

    pm_job = build_browser_probe_job(
        {"title": "Insecure postMessage listener", "path": "/widget"},
        target_base_url="http://app:8080",
        canary="slc_pm",
    )
    assert pm_job["mode"] == "postmessage"
    assert pm_job["postmessage_payload"]["canary"] == "slc_pm"

    csrf_job = build_browser_probe_job(
        {
            "title": "Missing CSRF token",
            "path": "/settings",
            "csrf_form": {"action": "/api/email", "method": "POST", "fields": {"email": "a@b.test"}},
        },
        target_base_url="http://app:8080",
    )
    assert csrf_job["mode"] == "csrf"
    assert csrf_job["payload"] == ""
    assert csrf_job["csrf_form"]["action"] == "http://app:8080/api/email"

    # Cross-origin, scheme-relative, non-http, and traversal inputs must be rejected.
    for bad_target in (
        "http://evil.example/xss",
        "https://app:8080/xss",
        "http://app:9090/xss",
        "//evil.example/xss",
        "javascript:alert(1)",
        "/../../etc/passwd",
        "/%2e%2e/secret",
        "/ok\\..\\secret",
    ):
        with pytest.raises(ValueError):
            build_browser_probe_job(
                {"title": "Reflected XSS", "url": bad_target},
                target_base_url="http://app:8080",
            )

    with pytest.raises(ValueError):
        build_browser_probe_job(
            {
                "title": "Stored XSS",
                "url": "/comments",
                "setup_requests": [{"method": "POST", "url": "http://evil.example/collect"}],
            },
            target_base_url="http://app:8080",
        )

    with pytest.raises(ValueError):
        build_browser_probe_job(
            {
                "title": "CSRF",
                "url": "/settings",
                "csrf_form": {"action": "http://evil.example/steal", "method": "POST"},
            },
            target_base_url="http://app:8080",
        )


def _make_fake_container(
    *,
    logs_bytes: bytes = b"",
    wait_side_effect: Exception | None = None,
) -> tuple[MagicMock, list[bytes], list[str]]:
    sent_chunks: list[bytes] = []
    events: list[str] = []

    class _FakeRawSock:
        def sendall(self, data: bytes) -> None:
            sent_chunks.append(data)

        def shutdown(self, how: int) -> None:
            events.append(f"shutdown:{how}")

    class _FakeSocketWrapper:
        _sock = _FakeRawSock()

        def close(self) -> None:
            events.append("sock_close")

    container = MagicMock()
    container.start.side_effect = lambda: events.append("start")
    container.attach_socket.side_effect = lambda params: (
        events.append(f"attach:{params}") or _FakeSocketWrapper()
    )
    if wait_side_effect is not None:
        container.wait.side_effect = wait_side_effect
    else:
        container.wait.side_effect = lambda timeout: (
            events.append(f"wait:{timeout}") or {"StatusCode": 0}
        )
    container.logs.side_effect = lambda stdout, stderr: (
        events.append(f"logs:{stdout}:{stderr}") or logs_bytes
    )
    container.remove.side_effect = lambda force: events.append(f"remove:{force}")
    return container, sent_chunks, events


def test_run_browser_live_verification_security_flags_and_confirmed_proof() -> None:
    payload = {
        "confirmed": True,
        "mode": "dom_xss",
        "evidence_kind": "canary_js_execution",
        "canary_triggered": True,
        "dialog_messages": ["token=sk-secretvalue12345"],
        "console_hits": ["/Users/alice/private/app.py"],
        "dom_matches": [],
        "final_status": 200,
        "error": None,
    }
    container, sent_chunks, events = _make_fake_container(
        logs_bytes=(json.dumps(payload) + "\n").encode("utf-8")
    )
    client = MagicMock()
    client.containers.create.return_value = container

    proof = run_browser_live_verification(
        {"title": "DOM XSS", "path": "/dom"},
        network_name="sl-internal-run-1",
        target_base_url="http://app:8080",
        task_id="task-42",
        run_id="run-99",
        timeout_seconds=20,
        client=client,
    )
    assert isinstance(proof, BrowserLiveProof)
    assert proof.confirmed is True
    assert proof.mode == "dom_xss"
    assert proof.verification_tier == "tier_a_live_verified"
    assert proof.duration_ms >= 0.0
    assert proof.to_dict()["verification_tier"] == "tier_a_live_verified"

    # Secrets and host paths are redacted.
    serialized = json.dumps(proof.to_dict())
    assert "sk-secretvalue12345" not in serialized
    assert "alice" not in serialized

    # Verify container creation security invariants.
    args, kwargs = client.containers.create.call_args
    assert args[0] == "deepaudit/sandbox-browser:latest"
    assert kwargs["command"] == ["python", "/opt/shadowlens/browser_probe.py"]
    assert kwargs["network"] == "sl-internal-run-1"
    assert kwargs["cap_drop"] == ["ALL"]
    assert kwargs["security_opt"] == ["no-new-privileges:true"]
    assert kwargs["privileged"] is False
    assert kwargs["devices"] == []
    assert kwargs["ipc_mode"] == "private"
    assert kwargs["mem_limit"] == "1024m"
    assert kwargs["pids_limit"] == 256
    assert kwargs["user"] == "sandbox"
    assert kwargs["read_only"] is True
    assert kwargs["auto_remove"] is False
    assert kwargs["stdin_open"] is True
    assert kwargs["labels"] == {
        "shadowlens.managed": "true",
        "deepaudit.managed": "true",
        "deepaudit.ephemeral": "true",
        "deepaudit.task_id": "task-42",
        "deepaudit.run_id": "run-99",
        "shadowlens.role": "browser_verifier",
    }

    # Verify stdin JSON job was sent without shell interpolation and container was removed.
    assert len(sent_chunks) == 1
    sent_job = json.loads(sent_chunks[0].decode("utf-8"))
    assert sent_job["mode"] == "dom_xss"
    assert sent_job["target_url"].startswith("http://app:8080/dom#")
    assert events == [
        "start",
        "attach:{'stdin': 1, 'stream': 1}",
        f"shutdown:{socket.SHUT_WR}",
        "sock_close",
        "wait:20",
        "logs:True:False",
        "remove:True",
    ]


def test_run_browser_live_verification_removes_container_on_timeout_and_rejects_unsafe_net() -> None:
    container, _, events = _make_fake_container(wait_side_effect=TimeoutError("timed out"))
    client = MagicMock()
    client.containers.create.return_value = container

    proof = run_browser_live_verification(
        {"title": "Reflected XSS", "path": "/search"},
        network_name="sl-internal-timeout",
        target_base_url="http://app:8080",
        task_id="task-1",
        run_id="run-1",
        timeout_seconds=5,
        client=client,
    )
    assert proof.confirmed is False
    assert proof.verification_tier == "unverified"
    assert "timed out" in proof.evidence_summary
    assert "remove:True" in events

    # Refuses host/bridge/none/empty networks before touching Docker.
    for unsafe_net in ("", "host", "bridge", "none"):
        fresh_client = MagicMock()
        with pytest.raises(ValueError):
            run_browser_live_verification(
                {"title": "Reflected XSS", "path": "/search"},
                network_name=unsafe_net,
                target_base_url="http://app:8080",
                task_id="task-1",
                run_id="run-1",
                client=fresh_client,
            )
        fresh_client.containers.create.assert_not_called()


def test_run_browser_live_verification_handles_create_exception_and_empty_output() -> None:
    boom_client = MagicMock()
    boom_client.containers.create.side_effect = DockerException(
        "boom at unix:///Users/alice/docker.sock token=sk-secret99999"
    )
    proof = run_browser_live_verification(
        {"title": "Stored XSS", "path": "/comments"},
        network_name="sl-internal-err",
        target_base_url="http://app:8080",
        task_id="task-2",
        run_id="run-2",
        client=boom_client,
    )
    assert proof.confirmed is False
    assert proof.verification_tier == "unverified"
    assert "alice" not in proof.evidence_summary
    assert "sk-secret99999" not in proof.evidence_summary

    empty_container, _, events = _make_fake_container(logs_bytes=b"")
    empty_client = MagicMock()
    empty_client.containers.create.return_value = empty_container
    empty_proof = run_browser_live_verification(
        {"title": "DOM XSS", "path": "/dom"},
        network_name="sl-internal-empty",
        target_base_url="http://app:8080",
        task_id="task-3",
        run_id="run-3",
        client=empty_client,
    )
    assert empty_proof.confirmed is False
    assert empty_proof.probe_output["error"] == "empty_probe_output"
    assert "remove:True" in events


_LIVE_TARGET_SERVER_CODE = r"""
import html, json, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

COMMENTS = []

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _send_html(self, body, status=200):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/dom":
            self._send_html(
                "<!doctype html><html><body><div id='out'></div>"
                "<script>document.getElementById('out').innerHTML = decodeURIComponent(location.hash.slice(1));</script>"
                "</body></html>"
            )
            return
        if parsed.path == "/comments":
            rendered = "".join(f"<div class='c'>{c}</div>" for c in COMMENTS)
            self._send_html(f"<!doctype html><html><body>{rendered}</body></html>")
            return
        if parsed.path == "/safe":
            q = urllib.parse.parse_qs(parsed.query).get("q", [""])[0]
            self._send_html(f"<!doctype html><html><body>{html.escape(q)}</body></html>")
            return
        self._send_html("<!doctype html><html><body>ok</body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        try:
            body = str(json.loads(raw).get("body") or "")
        except ValueError:
            body = raw
        COMMENTS.append(body)
        resp = json.dumps({"stored": True}).encode("utf-8")
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
"""


@pytest.mark.skipif(
    not is_browser_sandbox_available(),
    reason="deepaudit/sandbox-browser:latest is not built locally",
)
def test_live_docker_dom_and_stored_xss_on_internal_network() -> None:
    assert browser_live_verifier.BROWSER_SANDBOX_IMAGE == "deepaudit/sandbox-browser:latest"
    suffix = uuid.uuid4().hex[:10]
    net_name = f"sl-browser-test-{suffix}"
    target_name = f"sl-browser-target-{suffix}"
    labels = {
        "shadowlens.managed": "true",
        "deepaudit.managed": "true",
        "deepaudit.ephemeral": "true",
        "deepaudit.task_id": f"task-{suffix}",
        "deepaudit.run_id": f"run-{suffix}",
    }

    client = create_docker_client(timeout=30)
    network = None
    target = None
    try:
        network = client.networks.create(net_name, driver="bridge", internal=True, labels=labels)
        target = client.containers.run(
            "python:3.12-slim-bookworm",
            command=["python", "-c", _LIVE_TARGET_SERVER_CODE],
            name=target_name,
            network=net_name,
            detach=True,
            cap_drop=["ALL"],
            security_opt=["no-new-privileges:true"],
            labels=labels,
        )
        ready = False
        for _ in range(30):
            rc, _ = target.exec_run(
                [
                    "python",
                    "-c",
                    "import socket; s=socket.create_connection(('127.0.0.1', 8080), 1); s.close()",
                ]
            )
            if rc == 0:
                ready = True
                break
            time.sleep(0.2)
        assert ready, "Ephemeral HTTP target server failed to listen on :8080"

        base_url = f"http://{target_name}:8080"
        dom_proof = run_browser_live_verification(
            {"title": "DOM XSS", "path": "/dom"},
            network_name=net_name,
            target_base_url=base_url,
            task_id=f"task-{suffix}",
            run_id=f"run-{suffix}",
            timeout_seconds=30,
            client=client,
        )
        assert dom_proof.confirmed is True, dom_proof.to_dict()
        assert dom_proof.verification_tier == "tier_a_live_verified"
        assert dom_proof.probe_output["canary_triggered"] is True

        stored_canary = f"slc_{uuid.uuid4().hex[:8]}"
        stored_proof = run_browser_live_verification(
            {
                "title": "Stored XSS",
                "path": "/comments",
                "payload": f"<img src=x onerror=\"window.__slCanary('{stored_canary}')\">",
                "setup_requests": [
                    {
                        "method": "POST",
                        "url": "/comments",
                        "json": {
                            "body": f"<img src=x onerror=\"window.__slCanary('{stored_canary}')\">"
                        },
                    }
                ],
            },
            network_name=net_name,
            target_base_url=base_url,
            task_id=f"task-{suffix}",
            run_id=f"run-{suffix}",
            timeout_seconds=30,
            client=client,
        )
        assert stored_proof.confirmed is True, stored_proof.to_dict()
        assert stored_proof.verification_tier == "tier_a_live_verified"
        assert stored_proof.probe_output["canary_triggered"] is True

        safe_proof = run_browser_live_verification(
            {"title": "Reflected XSS", "path": "/safe", "param": "q"},
            network_name=net_name,
            target_base_url=base_url,
            task_id=f"task-{suffix}",
            run_id=f"run-{suffix}",
            timeout_seconds=30,
            client=client,
        )
        assert safe_proof.confirmed is False, safe_proof.to_dict()
        assert safe_proof.verification_tier == "unverified"
    finally:
        if target is not None:
            try:
                target.remove(force=True)
            except Exception:
                pass
        if network is not None:
            try:
                network.remove()
            except Exception:
                pass
        client.close()
