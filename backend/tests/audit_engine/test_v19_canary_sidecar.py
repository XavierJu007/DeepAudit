"""Unit tests for ShadowLens v19 Workstream 3: isolated HTTP canary sidecar & SSRF oracle."""

from __future__ import annotations

import asyncio
import http.client
import json
import threading
import urllib.parse
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from app.services.audit_engine.blind_reproducer import (
    ManagedStackHttpTransport,
    _run_single_blind_attempt,
    validate_live_repro_verdict,
)
from app.services.audit_engine.sandbox import live_stack_deployer as lsd
from app.services.audit_engine.sandbox.live_stack_deployer import (
    DEFAULT_CANARY_PORT,
    ManagedLiveStack,
    StackBlueprint,
)


def _start_ephemeral_canary_server(hits_path: Path):
    """Execute the production _CANARY_SERVER_SCRIPT on an ephemeral loopback port."""
    namespace: dict[str, Any] = {"__name__": "shadowlens_canary_test"}
    exec(compile(lsd._CANARY_SERVER_SCRIPT, "<_CANARY_SERVER_SCRIPT>", "exec"), namespace)
    namespace["HITS_PATH"] = str(hits_path)
    namespace["_hit_count"] = 0
    server = namespace["ThreadingHTTPServer"](("127.0.0.1", 0), namespace["_CanaryHandler"])
    server.daemon_threads = True
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, port, namespace


def _request(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, data
    finally:
        conn.close()


def _make_mock_docker_client(*, canary_ping_ok: bool = True, canary_start_raises: bool = False):
    client = MagicMock()
    net = MagicMock()
    net.name = "shadowlens-net-canary-test"
    default_bridge = MagicMock()
    default_bridge.name = "bridge"

    created_containers: list[tuple[dict[str, Any], MagicMock]] = []

    def fake_create_network(**kwargs):
        net.name = kwargs["name"]
        return net

    def fake_get_network(name):
        return net if name == net.name else default_bridge

    def fake_container_create(**kwargs):
        container = MagicMock()
        container.name = kwargs["name"]
        container.id = f"cid-{len(created_containers)}"
        role = (kwargs.get("labels") or {}).get("shadowlens.role")
        container.attrs = {"NetworkSettings": {"Networks": {"bridge": {}}}}

        if role == "canary":
            if canary_start_raises:
                container.start.side_effect = RuntimeError("docker start boom")
            if canary_ping_ok:
                container.exec_run.return_value = MagicMock(
                    exit_code=0,
                    output=b"SHADOWLENS_CANARY_OK\n",
                )
            else:
                container.exec_run.return_value = MagicMock(
                    exit_code=1,
                    output=b"connection refused",
                )
        elif role == "probe":
            probe_json = json.dumps(
                {
                    "status_code": 200,
                    "headers": {"Content-Type": "text/plain"},
                    "set_cookies": [],
                    "body_preview": "ok",
                    "duration_ms": 5,
                    "error": None,
                }
            ).encode("utf-8")
            container.exec_run.return_value = MagicMock(exit_code=0, output=(probe_json, b""))

        def fake_reload():
            return None

        container.reload.side_effect = fake_reload

        def fake_connect(c, aliases=None):
            c.attrs = {"NetworkSettings": {"Networks": {net.name: {"Aliases": aliases}}}}

        net.connect.side_effect = fake_connect
        created_containers.append((kwargs, container))
        return container

    client.networks.create.side_effect = fake_create_network
    client.networks.get.side_effect = fake_get_network
    client.containers.create.side_effect = fake_container_create
    return client, net, created_containers


def test_canary_script_endpoints_head_body_drain_and_no_secret_logging(tmp_path: Path):
    hits_path = tmp_path / "canary_hits.jsonl"
    server, thread, port, _ = _start_ephemeral_canary_server(hits_path)
    try:
        # Health endpoints return OK text and MUST NOT log hits.
        for health_path in ("/ping", "/health"):
            status, hdrs, body = _request(port, "GET", health_path)
            assert status == 200
            assert "text/plain" in hdrs["content-type"]
            assert body == b"SHADOWLENS_CANARY_OK"
        assert not hits_path.exists()

        # PNG, GIF, SVG, JSON, default text responses.
        status, hdrs, body = _request(
            port,
            "GET",
            "/sl_canary_abc.png?src=avatar",
            headers={
                "Authorization": "Bearer super-secret-jwt",
                "Cookie": "session=ultra-secret-cookie",
                "User-Agent": "SSRFClient/1.0",
            },
        )
        assert status == 200
        assert hdrs["content-type"] == "image/png"
        assert hdrs["x-shadowlens-canary"] == "ok"
        assert body.startswith(b"\x89PNG\r\n\x1a\n")

        # HEAD returns headers + Content-Length with empty body.
        status, hdrs, body = _request(port, "HEAD", "/sl_canary_head.png")
        assert status == 200
        assert hdrs["content-type"] == "image/png"
        assert int(hdrs["content-length"]) > 0
        assert body == b""

        status, hdrs, body = _request(port, "GET", "/sl_canary_abc.gif")
        assert status == 200
        assert hdrs["content-type"] == "image/gif"
        assert body.startswith(b"GIF89a")

        status, hdrs, body = _request(port, "GET", "/sl_canary_abc.svg")
        assert status == 200
        assert hdrs["content-type"] == "image/svg+xml"
        assert body.startswith(b"<svg ")

        status, hdrs, body = _request(port, "GET", "/sl_canary_abc.json")
        assert status == 200
        assert hdrs["content-type"] == "application/json"
        assert json.loads(body.decode("utf-8")) == {
            "canary": "SHADOWLENS_CANARY_OK",
            "path": "/sl_canary_abc.json",
        }

        status, hdrs, body = _request(port, "GET", "/sl_canary_abc?q=1")
        assert status == 200
        assert hdrs["content-type"] == "text/plain"
        assert body == b"SHADOWLENS_CANARY_OK:/sl_canary_abc"

        # POST and PUT drain body and record content_length + method.
        payload = b'{"event":"callback"}'
        status, _, body = _request(
            port,
            "POST",
            "/sl_canary_post",
            headers={"Content-Type": "application/json"},
            body=payload,
        )
        assert status == 200
        assert body == b"SHADOWLENS_CANARY_OK:/sl_canary_post"

        status, _, body = _request(port, "PUT", "/sl_canary_put", body=b"hello")
        assert status == 200
        assert body == b"SHADOWLENS_CANARY_OK:/sl_canary_put"

        # Hit log file must NEVER be served over HTTP.
        status, hdrs, body = _request(port, "GET", "/tmp/canary_hits.jsonl")
        assert status == 200
        assert hdrs["content-type"] == "text/plain"
        assert body == b"SHADOWLENS_CANARY_OK:/tmp/canary_hits.jsonl"
        assert b"sl_canary_abc.png" not in body

        raw_log = hits_path.read_text(encoding="utf-8")
        assert "super-secret-jwt" not in raw_log
        assert "ultra-secret-cookie" not in raw_log
        assert "authorization" not in raw_log.lower()
        assert "cookie" not in raw_log.lower()

        entries = [json.loads(line) for line in raw_log.splitlines() if line.strip()]
        assert all(
            set(entry.keys()) == {"method", "path", "query", "user_agent", "content_length", "ts"}
            for entry in entries
        )
        assert any(
            e["method"] == "GET"
            and e["path"] == "/sl_canary_abc.png"
            and e["query"] == "src=avatar"
            and e["user_agent"] == "SSRFClient/1.0"
            for e in entries
        )
        assert any(
            e["method"] == "POST"
            and e["path"] == "/sl_canary_post"
            and e["content_length"] == len(payload)
            for e in entries
        )
        assert any(
            e["method"] == "PUT" and e["path"] == "/sl_canary_put" and e["content_length"] == 5
            for e in entries
        )
        assert not any(e["path"] in ("/ping", "/health") for e in entries)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_canary_script_caps_hit_log_at_500_lines(tmp_path: Path):
    hits_path = tmp_path / "canary_hits.jsonl"
    namespace: dict[str, Any] = {"__name__": "shadowlens_canary_cap_test"}
    exec(compile(lsd._CANARY_SERVER_SCRIPT, "<_CANARY_SERVER_SCRIPT>", "exec"), namespace)
    namespace["HITS_PATH"] = str(hits_path)
    namespace["_hit_count"] = 0
    record = namespace["_record_hit"]
    for i in range(520):
        record("GET", f"/tok_{i}", "", "ua", 0)
    lines = [ln for ln in hits_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 500


def test_managed_live_stack_canary_hardening_order_and_read_hits(tmp_path: Path):
    client, net, created = _make_mock_docker_client()
    bp = StackBlueprint(
        language="python",
        framework="fastapi",
        run_cmd=["python3", "-m", "uvicorn", "app:app"],
    )
    stack = ManagedLiveStack(bp, tmp_path, task_id="task-canary", stack_id="ws3", client=client)

    assert stack.canary_url is None
    assert stack.read_canary_hits("sl_canary_1") == []

    # Simulate _start_sync ordering with stubbed app startup and readiness check.
    app_container = MagicMock()
    start_order: list[str] = []
    orig_probe = stack._start_probe_container
    orig_canary = stack._start_canary_sidecar

    def wrap_probe(c):
        start_order.append("probe")
        return orig_probe(c)

    def wrap_canary(c):
        start_order.append("canary")
        return orig_canary(c)

    def fake_py_app(c):
        start_order.append("app")
        return app_container

    stack._start_probe_container = wrap_probe  # type: ignore[method-assign]
    stack._start_canary_sidecar = wrap_canary  # type: ignore[method-assign]
    stack._start_python_app = fake_py_app  # type: ignore[method-assign]
    stack._wait_app_ready_sync = lambda: None  # type: ignore[method-assign]

    stack._start_sync()
    assert start_order == ["probe", "canary", "app"]
    assert stack.canary_url == f"http://canary:{DEFAULT_CANARY_PORT}"

    canary_kwargs, canary_container = next(
        (kw, c) for kw, c in created if kw["labels"]["shadowlens.role"] == "canary"
    )
    assert canary_kwargs["cap_drop"] == ["ALL"]
    assert canary_kwargs["security_opt"] == ["no-new-privileges:true"]
    assert canary_kwargs["read_only"] is True
    assert canary_kwargs["user"] == "65534:65534"
    assert canary_kwargs["mem_limit"] == "64m"
    assert canary_kwargs["memswap_limit"] == "64m"
    assert canary_kwargs["pids_limit"] == 32
    assert canary_kwargs["tmpfs"] == {"/tmp": "rw,nosuid,nodev,mode=1777,size=8m"}
    assert "ports" not in canary_kwargs
    assert "mounts" not in canary_kwargs
    assert canary_kwargs["command"] == ["python3", "-I", "-c", lsd._CANARY_SERVER_SCRIPT]
    assert any(
        call.args == (canary_container,) and call.kwargs == {"aliases": ["canary"]}
        for call in net.connect.call_args_list
    )

    # Verify read_canary_hits skips malformed lines and filters token in path+query.
    jsonl = "\n".join(
        [
            "not-valid-json",
            json.dumps({"method": "GET", "path": "/sl_canary_other", "query": ""}),
            json.dumps({"method": "GET", "path": "/hit", "query": "t=sl_canary_match"}),
            json.dumps({"method": "POST", "path": "/sl_canary_match.png", "query": ""}),
            json.dumps(["not", "a", "dict"]),
            "",
        ]
    ).encode("utf-8")
    canary_container.exec_run.return_value = MagicMock(exit_code=0, output=(jsonl, b""))

    hits = stack.read_canary_hits("sl_canary_match")
    assert len(hits) == 2
    assert hits[0]["query"] == "t=sl_canary_match"
    assert hits[1]["path"] == "/sl_canary_match.png"
    canary_container.exec_run.assert_called_with(
        ["sh", "-c", "cat /tmp/canary_hits.jsonl 2>/dev/null || true"],
        user="65534:65534",
        demux=True,
    )

    async_hits = asyncio.run(stack.aread_canary_hits("sl_canary_match"))
    assert async_hits == hits

    # Non-zero exit code returns [].
    canary_container.exec_run.return_value = MagicMock(exit_code=1, output=(b"err", b""))
    assert stack.read_canary_hits("sl_canary_match") == []

    # Teardown removes canary container and clears canary_url.
    stack._close_sync()
    assert stack.canary_url is None
    canary_container.remove.assert_called_once_with(force=True, v=True)


def test_canary_sidecar_failure_does_not_abort_stack_start(tmp_path: Path):
    client, _, created = _make_mock_docker_client(canary_start_raises=True)
    bp = StackBlueprint(language="python", framework="fastapi", run_cmd=["python3", "app.py"])
    stack = ManagedLiveStack(bp, tmp_path, task_id="task-fail", stack_id="ws3f", client=client)
    stack._start_python_app = lambda _c: MagicMock()  # type: ignore[method-assign]
    stack._wait_app_ready_sync = lambda: None  # type: ignore[method-assign]

    stack._start_sync()
    assert stack.started is True
    assert stack.canary_url is None
    canary_container = next(c for kw, c in created if kw["labels"]["shadowlens.role"] == "canary")
    canary_container.remove.assert_called_once_with(force=True, v=True)
    assert canary_container not in stack._containers


def test_managed_transport_blocks_canary_origin_and_delegates_hit_reads():
    stack = MagicMock()
    stack.base_url = "http://app:8080"
    stack.canary_url = f"http://canary:{DEFAULT_CANARY_PORT}"

    async def fake_aread(token=None):
        return [{"method": "GET", "path": f"/{token}", "query": ""}]

    stack.aread_canary_hits = fake_aread
    transport = ManagedStackHttpTransport(stack)

    assert transport.canary_url == "http://canary:8088"
    resp = asyncio.run(transport.probe_http("GET", "http://canary:8088/ping"))
    assert resp["status_code"] == 0
    assert "Off-origin URL blocked" in str(resp["error"])
    stack.probe_http.assert_not_called()

    hits = asyncio.run(transport.read_canary_hits(token="sl_canary_99"))
    assert hits == [{"method": "GET", "path": "/sl_canary_99", "query": ""}]

    # Stack without aread_canary_hits returns [].
    bare_transport = ManagedStackHttpTransport(object())  # type: ignore[arg-type]
    assert bare_transport.canary_url is None
    assert asyncio.run(bare_transport.read_canary_hits(token="x")) == []


def test_validate_live_repro_verdict_rule_3b():
    token = "sl_canary_deadbeef"
    generic_400_step = {
        "step": 1,
        "status_code": 400,
        "headers": {"Content-Type": "text/plain"},
        "set_cookies": [],
        "body_preview": "bad request",
        "error": None,
        "canary_hits": [{"method": "GET", "path": f"/{token}.png", "query": ""}],
    }
    verdict, reason = validate_live_repro_verdict(
        "live_reproduced",
        [generic_400_step],
        "Target fetched the internal canary URL as confirmed by callback hit.",
        canary_token=token,
    )
    assert verdict == "live_reproduced"
    assert reason is None

    # Query-string match also promotes on generic 200.
    query_step = {
        "step": 1,
        "status_code": 200,
        "headers": {},
        "set_cookies": [],
        "body_preview": "ok",
        "error": None,
        "canary_hits": [{"method": "GET", "path": None, "query": f"cb={token}"}],
    }
    verdict, reason = validate_live_repro_verdict(
        "live_reproduced",
        [query_step],
        "Canary callback recorded via query string.",
        canary_token=token,
    )
    assert verdict == "live_reproduced"
    assert reason is None

    # Mismatched token does NOT promote generic 400.
    wrong_token_step = {
        **generic_400_step,
        "canary_hits": [{"method": "GET", "path": "/sl_canary_other.png", "query": ""}],
    }
    verdict, reason = validate_live_repro_verdict(
        "live_reproduced",
        [wrong_token_step],
        "Claiming reproduction from unrelated canary hit.",
        canary_token=token,
    )
    assert verdict == "report_incomplete"
    assert reason is not None

    # Token-correlated canary hit promotes even when the triggering request timed out
    # (app contacted the isolated canary sidecar and then hung).
    failed_step = {
        **generic_400_step,
        "status_code": 0,
        "error": "TimeoutError: timed out",
    }
    verdict, reason = validate_live_repro_verdict(
        "live_reproduced",
        [failed_step],
        "Target fetched isolated canary before timing out.",
        canary_token=token,
    )
    assert verdict == "live_reproduced"
    assert reason is None

    # Without a matching canary hit, timed-out steps MUST still be downgraded.
    no_hit_failed = {**failed_step, "canary_hits": []}
    verdict, reason = validate_live_repro_verdict(
        "live_reproduced",
        [no_hit_failed],
        "Claiming reproduction without any successful HTTP response.",
        canary_token=token,
    )
    assert verdict == "report_incomplete"
    assert reason is not None


def test_run_single_blind_attempt_injects_canary_instructions_and_attaches_hits():
    token = "sl_canary_feed1234"
    recorded_messages: list[list[dict[str, Any]]] = []
    canary_url = f"http://canary:{DEFAULT_CANARY_PORT}"
    expected_hits = [
        {"method": "GET", "path": f"/{token}.png", "query": "", "user_agent": "Java/17"}
    ]

    class FakeTransport:
        base_url = "http://app:8080"

        @property
        def canary_url(self) -> str:
            return canary_url

        async def probe_http(self, **kwargs):
            return {
                "status_code": 400,
                "headers": {"Content-Type": "text/plain"},
                "set_cookies": [],
                "body_preview": "invalid image",
                "duration_ms": 12,
                "error": None,
            }

        async def read_canary_hits(self, token: str | None = None):
            assert token == "sl_canary_feed1234"
            return expected_hits

    class FakeLLM:
        def __init__(self):
            self.calls = 0

        async def chat_completion(self, *, messages, **kwargs):
            self.calls += 1
            recorded_messages.append(list(messages))
            if self.calls == 1:
                return {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "function": {
                                "name": "blind_http_request",
                                "arguments": json.dumps(
                                    {
                                        "method": "GET",
                                        "path": f"/fetch?url={urllib.parse.quote(f'{canary_url}/{token}.png')}",
                                    }
                                ),
                            },
                        }
                    ],
                }
            return {
                "content": "",
                "tool_calls": [
                    {
                        "id": "call_2",
                        "function": {
                            "name": "submit_blind_verdict",
                            "arguments": json.dumps(
                                {
                                    "verdict": "live_reproduced",
                                    "evidence_summary": f"App requested {canary_url}/{token}.png per canary_hits.",
                                    "missing_info": [],
                                }
                            ),
                        },
                    }
                ],
            }

    verdict, _, _, downgrade_reason, transcript = asyncio.run(
        _run_single_blind_attempt(
            blind_brief={"title": "SSRF via image fetcher", "endpoint": "/fetch"},
            transport=FakeTransport(),
            llm_service=FakeLLM(),
            max_steps=3,
            canary_token=token,
        )
    )

    assert verdict == "live_reproduced"
    assert downgrade_reason is None
    assert len(transcript) == 1
    assert transcript[0]["canary_hits"] == [
        {**h, "token_matched": True} for h in expected_hits
    ]

    # Verify initial prompt includes canary instructions.
    user_prompt = recorded_messages[0][1]["content"]
    assert f"Internal OOB/SSRF Canary Server: {canary_url}" in user_prompt
    assert f"{canary_url}/{token}.png" in user_prompt
    assert f"{canary_url}/{token}.gif" in user_prompt
    assert f"{canary_url}/{token}.svg" in user_prompt
    assert f"{canary_url}/{token}.json" in user_prompt
    assert "canary_hits" in user_prompt

    # Verify tool_observation passed back to LLM includes canary_hits.
    tool_msg = next(m for m in recorded_messages[1] if m["role"] == "tool")
    obs = json.loads(tool_msg["content"])
    assert obs["canary_hits"] == [
        {**h, "token_matched": True} for h in expected_hits
    ]


def test_run_single_blind_attempt_no_canary_and_reader_error_tolerance():
    seen_prompts: list[str] = []

    class NoCanaryTransport:
        base_url = "http://app:8080"
        canary_url = None

        async def probe_http(self, **kwargs):
            return {
                "status_code": 200,
                "headers": {},
                "set_cookies": [],
                "body_preview": "ok",
                "duration_ms": 1,
                "error": None,
            }

    class FailingReaderTransport:
        base_url = "http://app:8080"
        canary_url = "http://canary:8088"

        async def probe_http(self, **kwargs):
            return {
                "status_code": 200,
                "headers": {},
                "set_cookies": [],
                "body_preview": "ok",
                "duration_ms": 1,
                "error": None,
            }

        async def read_canary_hits(self, token: str | None = None):
            raise RuntimeError("docker exec failed")

    class OneShotLLM:
        def __init__(self):
            self.calls = 0

        async def chat_completion(self, *, messages, **kwargs):
            self.calls += 1
            if self.calls == 1:
                seen_prompts.append(messages[1]["content"])
                return {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "function": {
                                "name": "blind_http_request",
                                "arguments": json.dumps({"method": "GET", "path": "/"}),
                            },
                        }
                    ],
                }
            return {
                "content": "",
                "tool_calls": [
                    {
                        "id": "call_2",
                        "function": {
                            "name": "submit_blind_verdict",
                            "arguments": json.dumps(
                                {
                                    "verdict": "report_incomplete",
                                    "evidence_summary": "No observable issue.",
                                    "missing_info": [],
                                }
                            ),
                        },
                    }
                ],
            }

    verdict, _, _, _, transcript = asyncio.run(
        _run_single_blind_attempt(
            blind_brief={"title": "No canary"},
            transport=NoCanaryTransport(),
            llm_service=OneShotLLM(),
            max_steps=2,
            canary_token="sl_canary_none",
        )
    )
    assert verdict == "report_incomplete"
    assert "Internal OOB/SSRF Canary Server" not in seen_prompts[0]
    assert "canary_hits" not in transcript[0]

    verdict, _, _, _, transcript = asyncio.run(
        _run_single_blind_attempt(
            blind_brief={"title": "Reader error"},
            transport=FailingReaderTransport(),
            llm_service=OneShotLLM(),
            max_steps=2,
            canary_token="sl_canary_err",
        )
    )
    assert verdict == "report_incomplete"
    assert "canary_hits" not in transcript[0]


@pytest.mark.parametrize("verdict_in", ["report_incomplete", "unreproducible_likely_fp"])
def test_rule_3b_does_not_override_non_reproduced_verdicts(verdict_in: str):
    token = "sl_canary_nooverride"
    step = {
        "step": 1,
        "status_code": 200,
        "headers": {},
        "set_cookies": [],
        "body_preview": "ok",
        "error": None,
        "canary_hits": [{"method": "GET", "path": f"/{token}", "query": ""}],
    }
    verdict, reason = validate_live_repro_verdict(
        verdict_in,
        [step],
        "Concrete non-reproduced summary.",
        canary_token=token,
    )
    assert verdict == verdict_in
    assert reason is None


def test_rule_3b_promotes_canary_hit_even_when_app_request_timed_out():
    token = "sl_canary_timeout_hit"
    timed_out_step = {
        "step": 1,
        "status_code": 0,
        "headers": {},
        "set_cookies": [],
        "body_preview": "",
        "error": "Probe timed out after 10.0s",
        "canary_hits": [{"method": "GET", "path": f"/{token}.png", "query": ""}],
    }
    verdict, reason = validate_live_repro_verdict(
        "live_reproduced",
        [timed_out_step],
        "Target fetched canary PNG then hung until timeout.",
        canary_token=token,
    )
    assert verdict == "live_reproduced"
    assert reason is None


@pytest.mark.asyncio
async def test_canary_hits_are_redacted_and_refreshed_before_final_verdict():
    from app.services.audit_engine.blind_reproducer import (
        redact_transcript_entry,
    )

    token = "sl_canary_delayed"
    leaked_secret = "SUPER_SESSION_TOKEN_ABC987"
    reads = 0

    class DelayedCanaryTransport:
        base_url = "http://app:8080"
        canary_url = "http://canary:8088"

        async def probe_http(self, **_kw):
            return {
                "status_code": 202,
                "headers": {"Content-Type": "application/json"},
                "set_cookies": [],
                "body_preview": '{"queued": true}',
                "duration_ms": 12,
                "error": None,
            }

        async def read_canary_hits(self, token=None):
            nonlocal reads
            reads += 1
            if reads < 2:
                return []
            return [
                {
                    "method": "GET",
                    "path": f"/{token}.png",
                    "query": f"api_key={leaked_secret}&sid=xyz",
                    "user_agent": f"Bearer {leaked_secret}",
                }
            ]

    class TwoTurnLLM:
        def __init__(self):
            self.n = 0

        async def chat_completion(self, **_kw):
            self.n += 1
            if self.n == 1:
                return {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "c1",
                            "function": {
                                "name": "blind_http_request",
                                "arguments": json.dumps(
                                    {"method": "POST", "path": "/webhook"}
                                ),
                            },
                        }
                    ],
                }
            return {
                "content": "",
                "tool_calls": [
                    {
                        "id": "c2",
                        "function": {
                            "name": "submit_blind_verdict",
                            "arguments": json.dumps(
                                {
                                    "verdict": "live_reproduced",
                                    "evidence_summary": "Async webhook hit isolated canary.",
                                    "missing_info": [],
                                }
                            ),
                        },
                    }
                ],
            }

    verdict, _, _, _, transcript = await _run_single_blind_attempt(
        blind_brief={"title": "Async SSRF"},
        transport=DelayedCanaryTransport(),
        llm_service=TwoTurnLLM(),
        max_steps=3,
        canary_token=token,
        session_secrets=[leaked_secret],
    )
    assert reads == 2
    assert verdict == "live_reproduced"
    dumped = json.dumps(transcript)
    assert leaked_secret not in dumped
    assert token in dumped
    re_redacted = redact_transcript_entry(transcript[0], extra_secrets=[leaked_secret])
    assert leaked_secret not in json.dumps(re_redacted)


def test_same_origin_locks_allow_relative_ssrf_query_and_block_off_origin():
    import base64
    import subprocess
    import sys

    from app.services.audit_engine.blind_reproducer import _lock_same_origin_url
    from app.services.audit_engine.sandbox.live_stack_deployer import (
        _PROBE_SCRIPT,
        _validate_and_lock_probe_url,
    )

    allowed_paths = [
        "/o/get/image?url=http://canary:8088/sl_tok.png",
        "o/get/image?url=http://canary:8088/sl_tok.png",
        "/proxy#http://canary:8088/frag",
    ]
    for path in allowed_paths:
        expected = "http://app:8080" + (path if path.startswith("/") else "/" + path)
        u1, e1 = _validate_and_lock_probe_url("http://app:8080", path)
        u2, e2 = _lock_same_origin_url("http://app:8080", path)
        assert (u1, e1) == (expected, None)
        assert (u2, e2) == (expected, None)

    blocked_paths = [
        "http://canary:8088/ping",
        "http://canary:8088?url=http://app:8080/",
        "https://app:8080/health",
        "//canary:8088/ping",
        "\\canary:8088/ping",
        "http:canary:8088/ping",
        "file:///etc/passwd",
        "gopher://redis:6379/_INFO",
        "http://app:8080@canary:8088/ping",
    ]
    for bad in blocked_paths:
        u1, e1 = _validate_and_lock_probe_url("http://app:8080", bad)
        u2, e2 = _lock_same_origin_url("http://app:8080", bad)
        assert u1 is None and e1 is not None
        assert u2 is None and e2 is not None

    assert 'path_head = raw_path.split("?", 1)[0].split("#", 1)[0]' in _PROBE_SCRIPT
    # Exercise _PROBE_SCRIPT directly on an off-origin URL (never hits network).
    off_payload = base64.b64encode(
        json.dumps({"base_url": "http://app:8080", "method": "GET", "path": "http://canary:8088/ping"}).encode("utf-8")
    ).decode("ascii")
    proc = subprocess.run(
        [sys.executable, "-c", _PROBE_SCRIPT, off_payload],
        text=True,
        capture_output=True,
        check=True,
    )
    out = json.loads(proc.stdout)
    assert out["status_code"] == 0 and "Off-origin URL blocked" in out["error"]

    # Exercise _PROBE_SCRIPT on a relative SSRF URL against a closed localhost port:
    # must bypass the off-origin gate and reach urllib (connection error, not Off-origin).
    rel_payload = base64.b64encode(
        json.dumps(
            {
                "base_url": "http://127.0.0.1:1",
                "method": "GET",
                "path": "/o/get/image?url=http://canary:8088/sl_tok.png",
                "timeout": 1.0,
            }
        ).encode("utf-8")
    ).decode("ascii")
    proc_rel = subprocess.run(
        [sys.executable, "-c", _PROBE_SCRIPT, rel_payload],
        text=True,
        capture_output=True,
        check=True,
    )
    out_rel = json.loads(proc_rel.stdout)
    assert out_rel["status_code"] == 0
    assert "Off-origin" not in str(out_rel.get("error") or "")


def test_rule_3b_preserves_token_match_after_query_redaction():
    from app.services.audit_engine.blind_reproducer import (
        _redact_canary_hits,
        redact_transcript_entry,
    )

    token = "sl_canary_qparam_9f8e7d"
    redacted_hits = _redact_canary_hits(
        [{"method": "GET", "path": "/cb", "query": f"token={token}"}],
        extra_secrets=[],
        canary_token=token,
    )
    assert token not in redacted_hits[0]["query"]
    assert redacted_hits[0]["token_matched"] is True

    step = {
        "step": 1,
        "status_code": 0,
        "headers": {},
        "set_cookies": [],
        "body_preview": "",
        "error": "timeout",
        "canary_hits": redacted_hits,
    }
    step_reredacted = redact_transcript_entry(step)
    assert step_reredacted["canary_hits"][0]["token_matched"] is True
    assert token not in json.dumps(step_reredacted)

    verdict, reason = validate_live_repro_verdict(
        "live_reproduced",
        [step_reredacted],
        "Target hit isolated canary via token query param.",
        canary_token=token,
    )
    assert verdict == "live_reproduced"
    assert reason is None
