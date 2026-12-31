"""Wave 14C tests: multi-role blind reproduction, composite chain live verification, and auto patch verification."""

from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from app.models.agent_task import VerificationTier
from app.services.audit_engine.blackboard import CandidateFinding
from app.services.audit_engine.blind_reproducer import (
    ExternalStagingHttpTransport,
    LiveVerificationConfig,
    run_blind_reproduction_for_finding,
    run_composite_chain_live_verification,
)
from app.services.audit_engine.patch_auto_verifier import (
    PATCH_APPLY_ERROR,
    PATCH_FAILED,
    PATCH_SKIPPED,
    PATCH_STILL_VULNERABLE,
    PATCH_TESTS_FAILED,
    PATCH_VERIFIED,
    PatchVerificationOutcome,
    auto_verify_top_patches,
    verify_single_finding_patch,
)


class _FakeSessionJar:
    """Minimal duck-typed MultiRoleSessionJar for tests."""

    def __init__(self, role_data: dict[str, dict[str, Any]]) -> None:
        self._roles = dict(role_data)

    def get_session(self, role: str) -> dict[str, Any] | None:
        return self._roles.get(role)

    def available_roles(self) -> list[str]:
        return list(self._roles.keys())

    def as_headers(self, role: str) -> dict[str, str]:
        return dict((self._roles.get(role) or {}).get("headers") or {})

    def as_cookies(self, role: str) -> dict[str, str]:
        return dict((self._roles.get(role) or {}).get("cookies") or {})

    def secret_values(self) -> list[str]:
        out: list[str] = []
        for entry in self._roles.values():
            for v in (entry.get("headers") or {}).values():
                if v:
                    out.append(str(v))
            for v in (entry.get("cookies") or {}).values():
                if v:
                    out.append(str(v))
        return out


class _ChainLoopbackHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        qs = parse_qs(parsed.query)
        auth = self.headers.get("Authorization", "")
        cookie = self.headers.get("Cookie", "")
        csrf = self.headers.get("X-CSRF-Token", "")

        if parsed.path == "/api/me/profile":
            if auth == "Bearer jwt_user_a_SECRET_998877" and "sid=cookie_a_SECRET_1122" in cookie:
                self._send_json(
                    200,
                    {
                        "user": "alice",
                        "echo_token": "jwt_user_a_SECRET_998877",
                        "secret_note": "PRIVATE_PROFILE_DATA_4455",
                    },
                )
            else:
                self._send_json(401, {"error": "unauthorized"})
            return

        if parsed.path == "/api/chain/stage2":
            order_id = (qs.get("order_id") or [""])[0]
            if (
                order_id == "ORD-7741"
                and "JSESSIONID=chain_sess_SECRET_667788" in cookie
                and csrf == "csrf_chain_SECRET_334455"
            ):
                self._send_json(
                    200,
                    {"order_id": order_id, "leaked_payload": "CHAIN_EXPLOIT_CONFIRMED_9900"},
                )
            else:
                self._send_json(403, {"error": "missing chained state"})
            return

        if parsed.path == "/api/orders/ORD-8822":
            if auth == "Bearer jwt_user_b_SECRET_556677":
                self._send_json(200, {"owner": "alice", "order_id": "ORD-8822", "idor": "EXPOSED"})
            else:
                self._send_json(401, {"error": "wrong user"})
            return

        if parsed.path == "/api/bare-200":
            self._send_json(200, {"status": "ok"})
            return

        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        auth = self.headers.get("Authorization", "")
        if parsed.path == "/api/chain/stage1":
            self._send_json(
                200,
                {
                    "data": {
                        "order_id": "ORD-7741",
                        "csrf_token": "csrf_chain_SECRET_334455",
                    }
                },
                headers={
                    "Set-Cookie": "JSESSIONID=chain_sess_SECRET_667788; Path=/; HttpOnly",
                },
            )
            return

        if parsed.path == "/api/orders":
            if auth == "Bearer jwt_user_a_SECRET_998877":
                self._send_json(
                    200,
                    {"data": {"order_id": "ORD-8822"}},
                    headers={"Set-Cookie": "JSESSIONID=sess_user_a_SECRET_9911; Path=/"},
                )
            else:
                self._send_json(401, {"error": "unauthorized"})
            return

        self._send_json(404, {"error": "not found"})


@pytest.fixture
def chain_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ChainLoopbackHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()


class _ScriptedLLM:
    def __init__(self, turns: list[dict[str, Any]]) -> None:
        self._turns = list(turns)
        self.calls: list[dict[str, Any]] = []

    async def chat_completion(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        **_kwargs: Any,
    ) -> dict[str, Any]:
        self.calls.append({"messages": list(messages), "tools": tools})
        return self._turns.pop(0)


# ============ 1. Multi-Role Session Injection & Redaction in blind_reproducer ============


@pytest.mark.asyncio
async def test_blind_reproduction_uses_multirole_sessions_and_scrubs_secrets(
    chain_server: str,
) -> None:
    jar = _FakeSessionJar(
        {
            "user_a": {
                "headers": {"Authorization": "Bearer jwt_user_a_SECRET_998877"},
                "cookies": {"sid": "cookie_a_SECRET_1122"},
            },
            "admin": {
                "headers": {"Authorization": "Bearer jwt_admin_SECRET_000000"},
                "cookies": {},
            },
        }
    )
    finding = CandidateFinding(
        finding_id="f-session-1",
        author_agent_id="hunter-1",
        title="Authenticated profile leak",
        vulnerability_type="info_leak",
        severity="high",
        file_path="app/profile.py",
        line_start=10,
        summary="Authenticated GET /api/me/profile leaks PRIVATE_PROFILE_DATA_4455.",
        poc_script="GET /api/me/profile",
        verification_tier=VerificationTier.TIER_C_STATIC,
    )
    llm = _ScriptedLLM(
        [
            {
                "tool_calls": [
                    {
                        "id": "c1",
                        "function": {
                            "name": "blind_http_request",
                            "arguments": json.dumps(
                                {"method": "GET", "path": "/api/me/profile", "role": "user_a"}
                            ),
                        },
                    }
                ]
            },
            {
                "tool_calls": [
                    {
                        "id": "c2",
                        "function": {
                            "name": "submit_blind_verdict",
                            "arguments": json.dumps(
                                {
                                    "verdict": "live_reproduced",
                                    "evidence_summary": (
                                        "GET /api/me/profile as user_a returned 200 with "
                                        "PRIVATE_PROFILE_DATA_4455 and jwt_user_a_SECRET_998877"
                                    ),
                                }
                            ),
                        },
                    }
                ]
            },
        ]
    )
    cfg = LiveVerificationConfig(
        mode="external_staging",
        staging_url=chain_server,
        allow_private_staging=True,
        enable_enrichment_retry=False,
    )
    async with ExternalStagingHttpTransport(chain_server, allow_private_staging=True) as tr:
        res = await run_blind_reproduction_for_finding(
            finding, transport=tr, llm_service=llm, config=cfg, sessions=jar
        )

    assert res.verdict == "live_reproduced"
    dumped_result = json.dumps(res.to_public_dict())
    dumped_prompts = json.dumps(llm.calls)
    for secret in (
        "jwt_user_a_SECRET_998877",
        "cookie_a_SECRET_1122",
        "jwt_admin_SECRET_000000",
    ):
        assert secret not in dumped_result
        assert secret not in dumped_prompts
    # Role name itself IS safely preserved for auditability.
    assert res.http_transcript[0]["request"]["role"] == "user_a"
    # Tool schema exposes role choices only when sessions is supplied.
    role_prop = llm.calls[0]["tools"][0]["function"]["parameters"]["properties"]["role"]
    assert set(role_prop["enum"]) == {"user_a", "admin", "unauth"}


# ============ 2. Composite Attack Chain Live Verification ============


@pytest.mark.asyncio
async def test_composite_chain_live_verification_threads_state_and_promotes(
    chain_server: str,
) -> None:
    chain = {
        "chain_id": "comp-001",
        "verification_status": "static_hypothesis",
        "live_verified": False,
        "confidence": "hypothesis",
        "steps": [
            {"step": 1, "finding_id": "f-stage1"},
            {"step": 2, "finding_id": "f-stage2"},
        ],
    }
    findings = {
        "f-stage1": {
            "finding_id": "f-stage1",
            "vulnerability_type": "auth_bypass",
            "poc_script": "POST /api/chain/stage1",
            "expected_observation": "ORD-7741",
        },
        "f-stage2": {
            "finding_id": "f-stage2",
            "vulnerability_type": "info_leak",
            "poc_script": "GET /api/chain/stage2?order_id={{order_id}}",
            "expected_observation": "CHAIN_EXPLOIT_CONFIRMED_9900",
        },
    }
    async with ExternalStagingHttpTransport(chain_server, allow_private_staging=True) as tr:
        verified = await run_composite_chain_live_verification(chain, findings, tr)

    # Original input chain is never mutated.
    assert chain["live_verified"] is False
    assert chain["verification_status"] == "static_hypothesis"

    assert verified["live_verified"] is True
    assert verified["verification_status"] == "confirmed"
    assert verified["confidence"] == "confirmed"
    ev = verified["live_chain_evidence"]
    assert ev["steps_verified"] == 2
    assert "order_id" in ev["propagated_keys"]
    assert "csrf_token" in ev["propagated_keys"]
    # Captured secrets MUST be scrubbed from live_chain_evidence.
    dumped = json.dumps(ev)
    assert "chain_sess_SECRET_667788" not in dumped
    assert "csrf_chain_SECRET_334455" not in dumped


@pytest.mark.asyncio
async def test_composite_chain_explicit_role_switch_between_users(
    chain_server: str,
) -> None:
    jar = _FakeSessionJar(
        {
            "user_a": {"headers": {"Authorization": "Bearer jwt_user_a_SECRET_998877"}},
            "user_b": {"headers": {"Authorization": "Bearer jwt_user_b_SECRET_556677"}},
        }
    )
    chain = {
        "chain_id": "comp-idor",
        "verification_status": "static_hypothesis",
        "live_verified": False,
        "confidence": "hypothesis",
        "steps": [
            {"step": 1, "finding_id": "f-create", "role": "user_a"},
            {"step": 2, "finding_id": "f-read", "role": "user_b"},
        ],
    }
    findings = {
        "f-create": {
            "finding_id": "f-create",
            "poc_script": "POST /api/orders",
            "expected_observation": "ORD-8822",
        },
        "f-read": {
            "finding_id": "f-read",
            "poc_script": "GET /api/orders/{{order_id}}",
            "expected_observation": "EXPOSED",
        },
    }
    async with ExternalStagingHttpTransport(chain_server, allow_private_staging=True) as tr:
        verified = await run_composite_chain_live_verification(chain, findings, tr, sessions=jar)

    assert verified["live_verified"] is True
    assert verified["verification_status"] == "confirmed"
    dumped = json.dumps(verified["live_chain_evidence"])
    for sec in (
        "jwt_user_a_SECRET_998877",
        "jwt_user_b_SECRET_556677",
        "sess_user_a_SECRET_9911",
    ):
        assert sec not in dumped


@pytest.mark.asyncio
async def test_composite_chain_rejects_bare_200_and_partial_failure(
    chain_server: str,
) -> None:
    chain_bare = {
        "chain_id": "comp-bare",
        "verification_status": "static_hypothesis",
        "live_verified": False,
        "confidence": "hypothesis",
        "steps": [{"step": 1, "finding_id": "f-bare"}],
    }
    findings_bare = {
        "f-bare": {
            "finding_id": "f-bare",
            "poc_script": "GET /api/bare-200",
            "expected_observation": "status ok",
        }
    }
    async with ExternalStagingHttpTransport(chain_server, allow_private_staging=True) as tr:
        res_bare = await run_composite_chain_live_verification(chain_bare, findings_bare, tr)
    assert res_bare["live_verified"] is False
    assert res_bare["verification_status"] == "static_hypothesis"

    # Step 1 succeeds, step 2 hits 403 -> unreproducible, never confirmed.
    chain_fail = {
        "chain_id": "comp-fail",
        "verification_status": "static_hypothesis",
        "live_verified": False,
        "confidence": "hypothesis",
        "steps": [
            {"step": 1, "finding_id": "f-stage1"},
            {"step": 2, "finding_id": "f-missing"},
        ],
    }
    findings_fail = {
        "f-stage1": {
            "finding_id": "f-stage1",
            "poc_script": "POST /api/chain/stage1",
            "expected_observation": "ORD-7741",
        },
        "f-missing": {
            "finding_id": "f-missing",
            "poc_script": "GET /api/does-not-exist",
            "expected_observation": "secret",
        },
    }
    async with ExternalStagingHttpTransport(chain_server, allow_private_staging=True) as tr:
        res_fail = await run_composite_chain_live_verification(chain_fail, findings_fail, tr)
    assert res_fail["live_verified"] is False
    assert res_fail["verification_status"] == "unreproducible"

    # Mismatching expected observation stays static_hypothesis (never promoted).
    findings_mismatch = {
        "f-stage1": {
            "finding_id": "f-stage1",
            "poc_script": "POST /api/chain/stage1",
            "expected_observation": "NEVER_PRESENT_TOKEN_XYZ",
        }
    }
    chain_mismatch = {
        "chain_id": "comp-mismatch",
        "verification_status": "static_hypothesis",
        "live_verified": False,
        "confidence": "hypothesis",
        "steps": [{"step": 1, "finding_id": "f-stage1"}],
    }
    async with ExternalStagingHttpTransport(chain_server, allow_private_staging=True) as tr:
        res_mismatch = await run_composite_chain_live_verification(
            chain_mismatch, findings_mismatch, tr
        )
    assert res_mismatch["live_verified"] is False
    assert res_mismatch["verification_status"] == "static_hypothesis"


@pytest.mark.asyncio
async def test_composite_chain_live_verification_with_llm_service(chain_server: str) -> None:
    chain = {
        "chain_id": "comp-llm",
        "verification_status": "static_hypothesis",
        "live_verified": False,
        "confidence": "hypothesis",
        "steps": [
            {"step": 1, "finding_id": "f-stage1"},
            {"step": 2, "finding_id": "f-stage2"},
        ],
    }
    findings = {
        "f-stage1": {
            "finding_id": "f-stage1",
            "title": "Stage 1 producer",
            "vulnerability_type": "auth_bypass",
            "poc_script": "POST /api/chain/stage1",
            "expected_observation": "Returns ORD-7741 and session",
        },
        "f-stage2": {
            "finding_id": "f-stage2",
            "title": "Stage 2 consumer",
            "vulnerability_type": "info_leak",
            "poc_script": "GET /api/chain/stage2?order_id={{order_id}}",
            "expected_observation": "Returns CHAIN_EXPLOIT_CONFIRMED_9900",
        },
    }
    llm = _ScriptedLLM(
        [
            {
                "content": json.dumps(
                    {"action": "http", "method": "POST", "path": "/api/chain/stage1"}
                )
            },
            {
                "content": json.dumps(
                    {
                        "action": "verdict",
                        "verdict": "live_reproduced",
                        "evidence_summary": "Stage 1 returned order ORD-7741 and session cookie",
                    }
                )
            },
            {
                "content": json.dumps(
                    {
                        "action": "http",
                        "method": "GET",
                        "path": "/api/chain/stage2?order_id={{order_id}}",
                    }
                )
            },
            {
                "content": json.dumps(
                    {
                        "action": "verdict",
                        "verdict": "live_reproduced",
                        "evidence_summary": (
                            "Stage 2 returned CHAIN_EXPLOIT_CONFIRMED_9900 using chained state"
                        ),
                    }
                )
            },
        ]
    )
    async with ExternalStagingHttpTransport(chain_server, allow_private_staging=True) as tr:
        verified = await run_composite_chain_live_verification(chain, findings, tr, llm_service=llm)

    assert verified["live_verified"] is True
    assert verified["verification_status"] == "confirmed"
    assert verified["confidence"] == "confirmed"
    dumped_ev = json.dumps(verified["live_chain_evidence"])
    dumped_prompts = json.dumps(llm.calls)
    for sec in ("chain_sess_SECRET_667788", "csrf_chain_SECRET_334455"):
        assert sec not in dumped_ev
        assert sec not in dumped_prompts


# ============ 3. Automated Patch Verification (patch_auto_verifier.py) ============

_VALID_PATCH = """--- a/app.py
+++ b/app.py
@@ -1,2 +1,2 @@
 def is_vulnerable():
-    return True
+    return False
"""

_BAD_TRAVERSAL_PATCH = """--- a/../escape.py
+++ b/../escape.py
@@ -1 +1 @@
-a
+b
"""

_SYMLINK_MODE_PATCH = """diff --git a/link.py b/link.py
new file mode 120000
--- /dev/null
+++ b/link.py
@@ -0,0 +1 @@
+/etc/passwd
"""


def _make_sample_py_repo(root: Path, *, with_tests: bool = True) -> None:
    (root / "app.py").write_text("def is_vulnerable():\n    return True\n", encoding="utf-8")
    (root / ".git").mkdir()
    (root / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    (root / "node_modules").mkdir()
    (root / "node_modules" / "skip.js").write_text("ignored", encoding="utf-8")
    (root / "__pycache__").mkdir()
    (root / "__pycache__" / "skip.pyc").write_bytes(b"\x00\x01")
    if with_tests:
        (root / "tests").mkdir()
        (root / "tests" / "test_app.py").write_text(
            "def test_ok():\n    assert True\n", encoding="utf-8"
        )


def test_verify_single_finding_patch_verified_and_excludes_junk(tmp_path: Path) -> None:
    _make_sample_py_repo(tmp_path, with_tests=True)
    seen_workspaces: list[tuple[bool, bool, bool]] = []

    def fake_sandbox(workspace: Path, argv: list[str], *, image: str, timeout_seconds: int):
        seen_workspaces.append(
            (
                (workspace / ".git").exists(),
                (workspace / "node_modules").exists(),
                (workspace / "__pycache__").exists(),
            )
        )
        assert argv == ["pytest", "-q"]
        assert "python" in image
        assert timeout_seconds == 60
        assert "return False" in (workspace / "app.py").read_text(encoding="utf-8")
        return (0, "1 passed", "")

    def poc_runner(workspace: Path, phase: str) -> bool:
        assert phase == "after"
        return "return True" in (workspace / "app.py").read_text(encoding="utf-8")

    outcome = verify_single_finding_patch(
        {
            "finding_id": "f-py-1",
            "severity": "critical",
            "verification_tier": "tier_a_live_verified",
            "file_path": "app.py",
            "fix_diff": _VALID_PATCH,
        },
        tmp_path,
        poc_runner=poc_runner,
        timeout_seconds=60,
        sandbox_runner=fake_sandbox,
    )
    assert isinstance(outcome, PatchVerificationOutcome)
    assert outcome.patch_status == PATCH_VERIFIED
    assert outcome.before_exploit_succeeded is True
    assert outcome.after_exploit_blocked is True
    assert outcome.tests_passed is True
    assert outcome.language == "python"
    assert seen_workspaces == [(False, False, False)]
    # Original repo file is NEVER mutated.
    assert "return True" in (tmp_path / "app.py").read_text(encoding="utf-8")
    assert outcome.to_dict()["patch_status"] == PATCH_VERIFIED


def test_verify_single_finding_patch_zero_tests_still_verifies(tmp_path: Path) -> None:
    _make_sample_py_repo(tmp_path, with_tests=False)

    def poc_runner(workspace: Path, phase: str) -> bool:
        content = (workspace / "app.py").read_text(encoding="utf-8")
        return "return True" in content

    outcome = verify_single_finding_patch(
        {
            "finding_id": "f-notest",
            "severity": "high",
            "verification_tier": "tier_c_static",
            "file_path": "app.py",
            "fix_diff": _VALID_PATCH,
        },
        tmp_path,
        poc_runner=poc_runner,
    )
    assert outcome.patch_status == PATCH_VERIFIED
    assert outcome.before_exploit_succeeded is True
    assert outcome.after_exploit_blocked is True
    assert outcome.tests_passed is None
    assert "no tests" in outcome.summary_excerpt.lower()


def test_verify_single_finding_patch_rejects_traversal_symlink_failures(tmp_path: Path) -> None:
    _make_sample_py_repo(tmp_path, with_tests=True)
    outside = tmp_path.parent / f"outside-{os.getpid()}.py"
    outside.write_text("return True\n", encoding="utf-8")
    try:
        link_path = tmp_path / "sym.py"
        link_path.symlink_to(outside)
    except OSError:
        link_path = None

    # 1. Path traversal diff
    res_trav = verify_single_finding_patch(
        {"finding_id": "f-trav", "fix_diff": _BAD_TRAVERSAL_PATCH},
        tmp_path,
    )
    assert res_trav.patch_status == PATCH_APPLY_ERROR

    # 2. Symlink mode diff
    res_sym_mode = verify_single_finding_patch(
        {"finding_id": "f-sym-mode", "fix_diff": _SYMLINK_MODE_PATCH},
        tmp_path,
    )
    assert res_sym_mode.patch_status == PATCH_APPLY_ERROR

    # 3. Existing symlink file is never copied or overwritten
    if link_path is not None:
        sym_patch = "--- a/sym.py\n+++ b/sym.py\n@@ -1 +1 @@\n-return True\n+return False\n"
        res_sym = verify_single_finding_patch(
            {"finding_id": "f-sym", "fix_diff": sym_patch},
            tmp_path,
        )
        assert res_sym.patch_status == PATCH_APPLY_ERROR
        assert outside.read_text(encoding="utf-8") == "return True\n"
        outside.unlink(missing_ok=True)

    # 4. Tests failed
    res_tests_fail = verify_single_finding_patch(
        {
            "finding_id": "f-tf",
            "verification_tier": "tier_a_live_verified",
            "fix_diff": _VALID_PATCH,
        },
        tmp_path,
        sandbox_runner=lambda *_a, **_kw: (1, "", "AssertionError: boom"),
        poc_runner=lambda _ws: False,
    )
    assert res_tests_fail.patch_status == PATCH_TESTS_FAILED
    assert res_tests_fail.tests_passed is False

    # 5. Still vulnerable after patch
    res_still = verify_single_finding_patch(
        {
            "finding_id": "f-sv",
            "verification_tier": "tier_a_live_verified",
            "fix_diff": _VALID_PATCH,
        },
        tmp_path,
        sandbox_runner=lambda *_a, **_kw: (0, "ok", ""),
        poc_runner=lambda _ws: True,
    )
    assert res_still.patch_status == PATCH_STILL_VULNERABLE
    assert res_still.after_exploit_blocked is False

    # 6. No poc_runner -> skipped (never falsely patch_verified)
    res_no_poc = verify_single_finding_patch(
        {
            "finding_id": "f-np",
            "verification_tier": "tier_a_live_verified",
            "fix_diff": _VALID_PATCH,
        },
        tmp_path,
        sandbox_runner=lambda *_a, **_kw: (0, "ok", ""),
    )
    assert res_no_poc.patch_status == PATCH_SKIPPED
    assert res_no_poc.after_exploit_blocked is None

    # 7. Baseline PoC does not reproduce on unpatched code
    res_no_repro = verify_single_finding_patch(
        {
            "finding_id": "f-nr",
            "verification_tier": "tier_c_static",
            "fix_diff": _VALID_PATCH,
        },
        tmp_path,
        poc_runner=lambda _ws, phase: False,
    )
    assert res_no_repro.patch_status == PATCH_FAILED
    assert res_no_repro.before_exploit_succeeded is False


def test_verify_single_finding_patch_real_docker_path_uses_hardened_flags(tmp_path: Path) -> None:
    _make_sample_py_repo(tmp_path, with_tests=True)
    captured_run_kwargs: dict[str, Any] = {}

    class _FakeContainer:
        def wait(self, timeout: int):
            return {"StatusCode": 0}

        def logs(self, stdout: bool = True, stderr: bool = False, tail: int = 2000):
            return b"1 passed" if stdout else b""

        def remove(self, force: bool = True, v: bool = True):
            return None

    class _FakeClient:
        def __init__(self) -> None:
            self.containers = SimpleNamespace(run=self._run)

        def _run(self, **kwargs: Any):
            captured_run_kwargs.update(kwargs)
            return _FakeContainer()

        def close(self) -> None:
            return None

    outcome = verify_single_finding_patch(
        {
            "finding_id": "f-docker",
            "verification_tier": "tier_a_live_verified",
            "file_path": "app.py",
            "fix_diff": _VALID_PATCH,
        },
        tmp_path,
        poc_runner=lambda ws: "return True" in (ws / "app.py").read_text(encoding="utf-8"),
        docker_client_factory=_FakeClient,
    )
    assert outcome.patch_status == PATCH_VERIFIED
    assert captured_run_kwargs["cap_drop"] == ["ALL"]
    assert captured_run_kwargs["security_opt"] == ["no-new-privileges:true"]
    assert captured_run_kwargs["network_mode"] == "none"
    assert captured_run_kwargs["read_only"] is True
    assert captured_run_kwargs["privileged"] is False
    assert captured_run_kwargs["user"] == "65534:65534"
    assert "/tmp" in captured_run_kwargs["tmpfs"]


def test_auto_verify_top_patches_selects_top_confirmed_high_critical(tmp_path: Path) -> None:
    _make_sample_py_repo(tmp_path, with_tests=False)
    findings = [
        {
            "finding_id": "f-low",
            "severity": "low",
            "verification_tier": "tier_a_live_verified",
            "fix_diff": _VALID_PATCH,
        },
        {
            "finding_id": "f-static-crit",
            "severity": "critical",
            "verification_tier": "tier_c_static",
            "fix_diff": _VALID_PATCH,
        },
        {
            "finding_id": "f-no-diff",
            "severity": "critical",
            "verification_tier": "tier_a_live_verified",
            "fix_diff": "",
        },
        {
            "finding_id": "f-crit-a",
            "severity": "critical",
            "verification_tier": "tier_a_live_verified",
            "fix_diff": _VALID_PATCH,
        },
        {
            "finding_id": "f-crit-poc",
            "severity": "critical",
            "verification_tier": "tier_a_poc",
            "fix_diff": _VALID_PATCH,
        },
        {
            "finding_id": "f-high-live",
            "severity": "high",
            "verification_tier": "tier_a_live_verified",
            "fix_diff": _VALID_PATCH,
        },
    ]

    outcomes = auto_verify_top_patches(
        findings,
        tmp_path,
        max_auto=2,
        poc_runner=lambda ws: "return True" in (ws / "app.py").read_text(encoding="utf-8"),
    )
    assert list(outcomes.keys()) == ["f-crit-a", "f-crit-poc"]
    assert all(o.patch_status == PATCH_VERIFIED for o in outcomes.values())
