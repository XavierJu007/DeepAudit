"""Regression tests for ShadowLens v33.0 Wave 2 prover, reproducer, and truth-layer fixes."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import shutil
import subprocess
import sys
import threading
from contextlib import suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import docker.models.containers as docker_containers
import pytest

from app.services.audit_engine import browser_live_verifier, protocol_probes
from app.services.audit_engine.blackboard.models import CandidateFinding
from app.services.audit_engine.blind_repro.chain_runner import (
    run_composite_chain_live_verification,
)
from app.services.audit_engine.blind_repro.config_and_redaction import (
    redact_transcript_entry,
    validate_staging_url,
)
from app.services.audit_engine.blind_repro.session_runner import (
    _run_single_blind_attempt,
    run_blind_reproduction_for_finding,
)
from app.services.audit_engine.blind_repro.transports import ExternalStagingHttpTransport
from app.services.audit_engine.blind_reproducer import LiveVerificationConfig
from app.services.audit_engine.coverage_fuzzer import (
    _PYTHON_GRAMMAR_WORKER,
    synthesize_c_libfuzzer_harness,
)
from app.services.audit_engine.framework_truth import (
    check_finding_against_truth,
    extract_framework_truth,
)
from app.services.audit_engine.grounding import ensure_remediation_and_diff
from app.services.audit_engine.oast_canary_server import OastSession
from app.services.audit_engine.symbolic_constraint_prover import prove_code_path_constraints


def _write(root: Path, rel_path: str, content: str) -> Path:
    path = root / rel_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


class _ScriptedLLM:
    def __init__(self, turns: list[dict[str, Any]]) -> None:
        self._turns = list(turns)
        self.calls: list[dict[str, Any]] = []

    async def chat_completion(
        self,
        *,
        messages: list[dict[str, Any]],
        temperature: float = 0.0,
        max_tokens: int = 1024,
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        self.calls.append({"messages": list(messages), "tools": tools})
        if not self._turns:
            return {
                "content": json.dumps(
                    {
                        "action": "verdict",
                        "verdict": "report_incomplete",
                        "evidence_summary": "No turns left",
                    }
                )
            }
        return self._turns.pop(0)


class _StaticRoleJar:
    def __init__(self, roles: dict[str, dict[str, Any]]) -> None:
        self._roles = roles

    def available_roles(self) -> list[str]:
        return list(self._roles.keys())

    def get_session(self, role: str) -> dict[str, Any] | None:
        return self._roles.get(role)

    def as_headers(self, role: str) -> dict[str, str]:
        return dict((self._roles.get(role) or {}).get("headers") or {})

    def as_cookies(self, role: str) -> dict[str, str]:
        return dict((self._roles.get(role) or {}).get("cookies") or {})

    def secret_values(self) -> list[str]:
        vals: list[str] = []
        for entry in self._roles.values():
            for mapping in (entry.get("headers") or {}, entry.get("cookies") or {}):
                vals.extend(str(v) for v in mapping.values() if v)
        return vals


# ===========================================================================
# 1. w1-eng-3: SSRF CGNAT 100.64.0.0/10 & Alibaba Cloud metadata 100.100.100.200
# ===========================================================================


def test_blind_repro_blocks_cgnat_and_alibaba_metadata_ssrf() -> None:
    # Alibaba Cloud metadata must be blocked even when allow_private_staging=True.
    for allow_private in (False, True):
        with pytest.raises(ValueError, match="metadata|link-local"):
            validate_staging_url(
                "http://100.100.100.200/latest/meta-data",
                allow_private_staging=allow_private,
            )
        with pytest.raises(ValueError, match="metadata|link-local"):
            validate_staging_url(
                "http://[::ffff:100.100.100.200]/latest/meta-data",
                allow_private_staging=allow_private,
            )

    # RFC 6598 Shared Address Space (100.64.0.0/10) must be blocked by default.
    with pytest.raises(ValueError, match="private/loopback"):
        validate_staging_url("http://100.64.0.1/api", allow_private_staging=False)

    # DNS resolution into 100.64.0.0/10 must also be blocked when allow_private_staging=False.
    def _cgnat_resolver(_host: str, port: Any, *_args: Any, **_kwargs: Any) -> list[Any]:
        return [(2, 1, 6, "", ("100.127.255.254", int(port or 80)))]

    with pytest.raises(ValueError, match="private/loopback"):
        validate_staging_url(
            "https://staging.example.test/api",
            allow_private_staging=False,
            resolver=_cgnat_resolver,
        )

    # Explicit private opt-in permits non-metadata CGNAT staging hosts.
    assert (
        validate_staging_url("http://100.64.0.1/api", allow_private_staging=True)
        == "http://100.64.0.1/api"
    )


# ===========================================================================
# 2. w1-eng-3: Enriched PoC, Set-Cookie header, and JSON body_preview redaction
# ===========================================================================


@pytest.mark.asyncio
async def test_blind_repro_redacts_enriched_poc_set_cookie_and_json_preview(
    tmp_path: Path,
) -> None:
    _write(tmp_path, "application.yml", "api:\n  key: placeholder\n")

    class _MockTransport:
        base_url = "http://127.0.0.1:18080"

        async def probe_http(self, **_kw: Any) -> dict[str, Any]:
            return {
                "status_code": 401,
                "headers": {"Set-Cookie": "JSESSIONID=raw_cookie_secret_12345; Path=/; HttpOnly"},
                "set_cookies": ["JSESSIONID=raw_cookie_secret_12345; Path=/; HttpOnly"],
                "body_preview": '{"error":"missing auth"}',
                "duration_ms": 5,
                "error": None,
            }

    staging_pw = "StagingPassSecret99!"
    enriched_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.sig1234567890"
    llm = _ScriptedLLM(
        [
            {
                "content": json.dumps(
                    {
                        "action": "http",
                        "method": "GET",
                        "path": "/api/protected",
                    }
                )
            },
            {
                "content": json.dumps(
                    {
                        "action": "verdict",
                        "verdict": "report_incomplete",
                        "evidence_summary": "Need session cookie",
                        "missing_info": ["login credentials"],
                    }
                )
            },
            # Enrichment output tries to embed staging password, api_key, and JWT.
            {
                "content": json.dumps(
                    {
                        "poc_script": (
                            f"POST /login password={staging_pw} "
                            f"api_key=sk-enrich-secret-9999 Bearer {enriched_jwt}"
                        ),
                        "reproduction_steps": [
                            f"Authenticate with {staging_pw}",
                            f"Send Bearer {enriched_jwt}",
                        ],
                        "expected_observation": f"Token {enriched_jwt} with {staging_pw}",
                    }
                )
            },
            {
                "content": json.dumps(
                    {
                        "action": "verdict",
                        "verdict": "report_incomplete",
                        "evidence_summary": "Still missing creds",
                        "missing_info": ["valid user"],
                    }
                )
            },
        ]
    )
    cfg = LiveVerificationConfig(
        mode="external_staging",
        staging_url="http://127.0.0.1:18080",
        allow_private_staging=True,
        enable_enrichment_retry=True,
        staging_credentials={"username": "admin", "password": staging_pw},
    )
    res = await run_blind_reproduction_for_finding(
        {"title": "Auth check", "file_path": "application.yml", "severity": "high"},
        transport=_MockTransport(),  # type: ignore[arg-type]
        llm_service=llm,
        config=cfg,
        project_root=tmp_path,
        sessions=None,
    )
    enriched_blob = json.dumps(
        {
            "poc": res.enriched_poc_script,
            "steps": res.enriched_reproduction_steps,
            "expected": res.enriched_expected_observation,
        }
    )
    assert staging_pw not in enriched_blob
    assert "sk-enrich-secret-9999" not in enriched_blob
    assert enriched_jwt not in enriched_blob

    # Raw Set-Cookie header must never reach the LLM even when session_secrets is empty.
    llm_no_secrets = _ScriptedLLM(
        [
            {"content": json.dumps({"action": "http", "method": "GET", "path": "/api/login"})},
            {
                "content": json.dumps(
                    {
                        "action": "verdict",
                        "verdict": "report_incomplete",
                        "evidence_summary": "Observed 401",
                    }
                )
            },
        ]
    )
    await _run_single_blind_attempt(
        blind_brief={"title": "Session leak test"},
        transport=_MockTransport(),  # type: ignore[arg-type]
        llm_service=llm_no_secrets,
        max_steps=2,
        canary_token="sl_canary_ck",
        sessions=None,
        session_secrets=(),
    )
    obs_text = json.dumps(llm_no_secrets.calls[1]["messages"])
    assert "raw_cookie_secret_12345" not in obs_text

    # redact_transcript_entry must redact JSON-valued sensitive keys containing spaces.
    entry = {
        "step": 1,
        "request": {"method": "GET", "path": "/api/me"},
        "status_code": 200,
        "body_preview": json.dumps(
            {
                "x_csrf_token": "csrf secret with spaces 123",
                "private_key": "priv key with spaces 456",
                "safe_field": "ok",
            }
        ),
    }
    redacted = redact_transcript_entry(entry)
    assert "csrf secret with spaces 123" not in redacted["body_preview"]
    assert "priv key with spaces 456" not in redacted["body_preview"]
    assert '"safe_field": "ok"' in redacted["body_preview"]


# ===========================================================================
# 3. w1-eng-3: Composite chain isolates cookies/headers across explicit role switches
# ===========================================================================


@pytest.mark.asyncio
async def test_composite_chain_isolates_auth_across_role_switches_and_unauth() -> None:
    recorded: list[dict[str, str]] = []

    class _CookieFirstHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, payload: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:  # noqa: N802
            auth = self.headers.get("Authorization", "")
            recorded.append({"path": self.path, "auth": auth, "cookie": self.headers.get("Cookie", "")})
            if self.path == "/api/orders" and auth == "Bearer jwt_user_a_SECRET":
                self._send(
                    200,
                    {"data": {"order_id": "ORD-101"}, "token": "tok_user_a_SECRET"},
                    {"Set-Cookie": "JSESSIONID=sess_user_a_SECRET; Path=/; HttpOnly"},
                )
                return
            self._send(401, {"error": "unauthorized"})

        def do_GET(self) -> None:  # noqa: N802
            cookie = self.headers.get("Cookie", "")
            auth = self.headers.get("Authorization", "")
            recorded.append({"path": self.path, "auth": auth, "cookie": cookie})
            # Cookie takes precedence: leaked user_a cookie would falsely authenticate as user_a!
            if "JSESSIONID=sess_user_a_SECRET" in cookie or auth in {
                "Bearer jwt_user_a_SECRET",
                "Bearer tok_user_a_SECRET",
            }:
                self._send(200, {"order_id": "ORD-101", "secret": "USER_A_DATA"})
                return
            if auth == "Bearer jwt_user_b_SECRET":
                self._send(403, {"error": "forbidden_cross_account"})
                return
            self._send(401, {"error": "unauthenticated"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), _CookieFirstHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{port}"
        jar = _StaticRoleJar(
            {
                "user_a": {"headers": {"Authorization": "Bearer jwt_user_a_SECRET"}},
                "user_b": {"headers": {"Authorization": "Bearer jwt_user_b_SECRET"}},
            }
        )
        chain = {
            "chain_id": "comp-role-switch",
            "steps": [
                {"step": 1, "finding_id": "f-create", "role": "user_a"},
                {"step": 2, "finding_id": "f-idor", "role": "user_b"},
            ],
        }
        findings = {
            "f-create": {
                "finding_id": "f-create",
                "poc_script": "POST /api/orders",
                "expected_observation": "ORD-101",
            },
            "f-idor": {
                "finding_id": "f-idor",
                "poc_script": "GET /api/orders/{{order_id}}",
                "expected_observation": "USER_A_DATA",
            },
        }
        async with ExternalStagingHttpTransport(base_url, allow_private_staging=True) as tr:
            # Deterministic branch: user_b must NOT inherit user_a's Set-Cookie or JSON token.
            res_det = await run_composite_chain_live_verification(chain, findings, tr, sessions=jar)
            assert res_det["live_verified"] is False
            assert res_det["verification_status"] == "unreproducible"
            assert recorded[-1]["path"] == "/api/orders/ORD-101"
            assert recorded[-1]["cookie"] == ""
            assert recorded[-1]["auth"] == "Bearer jwt_user_b_SECRET"

            # LLM branch with explicit role="unauth" on step 2 must send NO prior cookie or token.
            recorded.clear()
            unauth_chain = {
                "chain_id": "comp-llm-unauth",
                "steps": [
                    {"step": 1, "finding_id": "f-create", "role": "user_a"},
                    {"step": 2, "finding_id": "f-idor", "role": "unauth"},
                ],
            }
            llm = _ScriptedLLM(
                [
                    {"content": json.dumps({"action": "http", "method": "POST", "path": "/api/orders"})},
                    {
                        "content": json.dumps(
                            {
                                "action": "verdict",
                                "verdict": "live_reproduced",
                                "evidence_summary": "Created ORD-101",
                            }
                        )
                    },
                    {
                        "content": json.dumps(
                            {"action": "http", "method": "GET", "path": "/api/orders/{{order_id}}"}
                        )
                    },
                    {
                        "content": json.dumps(
                            {
                                "action": "verdict",
                                "verdict": "unreproducible_likely_fp",
                                "evidence_summary": "Got 401 unauthenticated",
                            }
                        )
                    },
                ]
            )
            res_llm = await run_composite_chain_live_verification(
                unauth_chain, findings, tr, sessions=jar, llm_service=llm
            )
            assert res_llm["live_verified"] is False
            assert res_llm["verification_status"] == "unreproducible"
            assert recorded[-1]["path"] == "/api/orders/ORD-101"
            assert recorded[-1]["cookie"] == ""
            assert recorded[-1]["auth"] == ""

            # LLM branch: explicit role switch user_a -> user_b on step 2 must NOT leak user_a cookie/token.
            recorded.clear()
            llm_switch = _ScriptedLLM(
                [
                    {"content": json.dumps({"action": "http", "method": "POST", "path": "/api/orders"})},
                    {
                        "content": json.dumps(
                            {
                                "action": "verdict",
                                "verdict": "live_reproduced",
                                "evidence_summary": "Created ORD-101",
                            }
                        )
                    },
                    {
                        "content": json.dumps(
                            {
                                "action": "http",
                                "method": "GET",
                                "path": "/api/orders/{{order_id}}",
                                "role": "user_b",
                            }
                        )
                    },
                    {
                        "content": json.dumps(
                            {
                                "action": "verdict",
                                "verdict": "unreproducible_likely_fp",
                                "evidence_summary": "Got 403 forbidden as user_b",
                            }
                        )
                    },
                ]
            )
            res_llm_switch = await run_composite_chain_live_verification(
                chain, findings, tr, sessions=jar, llm_service=llm_switch
            )
            assert res_llm_switch["live_verified"] is False
            assert recorded[-1]["path"] == "/api/orders/ORD-101"
            assert recorded[-1]["cookie"] == ""
            assert recorded[-1]["auth"] == "Bearer jwt_user_b_SECRET"

            # Within a single user_a step, passing role="unauth" in blind_http_request must not leak user_a auth.
            recorded.clear()
            within_step_chain = {
                "chain_id": "comp-llm-within-step",
                "steps": [{"step": 1, "finding_id": "f-create", "role": "user_a"}],
            }
            llm_within = _ScriptedLLM(
                [
                    {"content": json.dumps({"action": "http", "method": "POST", "path": "/api/orders"})},
                    {
                        "content": json.dumps(
                            {
                                "action": "http",
                                "method": "GET",
                                "path": "/api/orders/ORD-101",
                                "role": "unauth",
                            }
                        )
                    },
                    {
                        "content": json.dumps(
                            {
                                "action": "verdict",
                                "verdict": "unreproducible_likely_fp",
                                "evidence_summary": "Unauth request got 401",
                            }
                        )
                    },
                ]
            )
            await run_composite_chain_live_verification(
                within_step_chain, findings, tr, sessions=jar, llm_service=llm_within
            )
            assert recorded[-1]["path"] == "/api/orders/ORD-101"
            assert recorded[-1]["cookie"] == ""
            assert recorded[-1]["auth"] == ""
    finally:
        server.shutdown()
        server.server_close()


# ===========================================================================
# 4. w1-eng-10: browser_live_verifier accepts CandidateFinding & Mapping
# ===========================================================================


def test_browser_live_verifier_accepts_candidate_finding_model(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cand = CandidateFinding(
        finding_id="f-xss-1",
        author_agent_id="hunter",
        title="Reflected XSS in /search",
        vulnerability_type="xss",
        cwe_id="CWE-79",
        severity="high",
        verification_artifact={
            "path": "/search",
            "param": "q",
            "headers": {"X-Probe": "1"},
        },
    )
    non_browser = CandidateFinding(
        finding_id="f-sqli-1",
        author_agent_id="hunter",
        title="SQL injection",
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="high",
    )

    assert browser_live_verifier.is_browser_verifiable_finding(cand) is True
    assert browser_live_verifier.is_browser_verifiable_finding(non_browser) is False
    ns_finding = SimpleNamespace(
        title="DOM XSS", cwe_id="CWE-79", verification_artifact={"path": "/dom"}
    )
    assert browser_live_verifier.is_browser_verifiable_finding(ns_finding) is True
    assert (
        browser_live_verifier.build_browser_probe_job(
            ns_finding, target_base_url="http://app:8080", canary="slc_ns"
        )["mode"]
        == "dom_xss"
    )

    job = browser_live_verifier.build_browser_probe_job(
        cand, target_base_url="http://app:8080", canary="slc_model1"
    )
    assert job["mode"] == "reflected_xss"
    assert job["target_url"].startswith("http://app:8080/search?q=")
    assert "slc_model1" in job["target_url"]
    assert job["headers"] == {"X-Probe": "1"}

    fake_container = MagicMock()
    fake_container.wait.return_value = {"StatusCode": 0}
    fake_container.logs.return_value = (
        json.dumps({"confirmed": True, "mode": "reflected_xss", "evidence_kind": "canary_call"})
        + "\n"
    ).encode("utf-8")
    fake_client = MagicMock()
    fake_client.containers.create.return_value = fake_container
    monkeypatch.setattr(browser_live_verifier, "_send_job_stdin", lambda *_a, **_kw: None)

    proof = browser_live_verifier.run_browser_live_verification(
        cand,
        network_name="isolated_stack_net",
        target_base_url="http://app:8080",
        task_id="t1",
        run_id="r1",
        client=fake_client,
    )
    assert proof.confirmed is True
    assert proof.verification_tier == "tier_a_live_verified"


# ===========================================================================
# 5. w1-eng-10: OastSession.start preserves DNS aliases with docker-py
# ===========================================================================


def test_oast_session_start_preserves_docker_py_dns_aliases() -> None:
    captured_create_kwargs: list[dict[str, Any]] = []
    fake_net = MagicMock()
    fake_net.attrs = {"Internal": True}
    fake_container = MagicMock()
    fake_container.attrs = {
        "NetworkSettings": {"Networks": {"isolated-oast-net": {"IPAddress": "172.30.0.5"}}}
    }
    fake_exec = MagicMock(exit_code=0, output=(b"OK\n", b""))
    fake_container.exec_run.return_value = fake_exec

    fake_client = MagicMock()
    fake_client.networks.get.return_value = fake_net
    fake_client.api.create_endpoint_config.side_effect = lambda **kw: {
        "Aliases": list(kw.get("aliases") or [])
    }

    def _create_container(image: str, **kwargs: Any) -> MagicMock:
        captured_create_kwargs.append({"image": image, **kwargs})
        return fake_container

    fake_client.containers.create.side_effect = _create_container

    session = OastSession(
        network_name="isolated-oast-net",
        container_alias="oast",
        docker_client_factory=lambda: fake_client,
    )
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr("app.services.audit_engine.oast_canary_server._stream_file_into_container", lambda *_a: None)
        session.start()

    assert len(captured_create_kwargs) == 1
    kw = dict(captured_create_kwargs[0])
    # Feed the exact kwargs passed by OastSession.start() into real docker-py _create_container_args!
    docker_args = docker_containers._create_container_args({"version": "1.41", **kw})
    assert docker_args["networking_config"] == {
        "EndpointsConfig": {"isolated-oast-net": {"Aliases": ["oast"]}}
    }


# ===========================================================================
# 6. w1-eng-10: symbolic_constraint_prover regex alt, numeric SSA, SSRF parity
# ===========================================================================


@pytest.mark.parametrize("force_fallback", [False, True])
def test_symbolic_prover_regex_alt_numeric_ssa_and_ssrf_parity(force_fallback: bool) -> None:
    # 1. Top-level regex alternation with outer anchors must NOT collapse to ^(?:...|...)$.
    js_alt = prove_code_path_constraints(
        "const ok = (s) => /^[a-z]+|[0-9]+$/.test(s);",
        "command_injection",
        language="javascript",
        force_fallback=force_fallback,
    )
    assert js_alt.status == "sat_bypass_proven"
    assert isinstance(js_alt.witness_input, str)
    assert re.search(r"^[a-z]+|[0-9]+$", js_alt.witness_input)

    go_alt = prove_code_path_constraints(
        'ok, _ := regexp.MatchString("^[a-z]+|[0-9]+$", s)',
        "command_injection",
        language="go",
        force_fallback=force_fallback,
    )
    assert go_alt.status == "sat_bypass_proven"

    php_alt = prove_code_path_constraints(
        'return preg_match("/^[a-z]+|[0-9]+$/D", $s) === 1;',
        "command_injection",
        language="php",
        force_fallback=force_fallback,
    )
    assert php_alt.status == "sat_bypass_proven"

    # Both branches anchored (or grouped alternation) stays strictly guarded.
    both_anchored = prove_code_path_constraints(
        "const ok = (s) => /^[a-z]+$|^[0-9]+$/.test(s);",
        "command_injection",
        language="javascript",
        force_fallback=force_fallback,
    )
    assert both_anchored.status == "unsat_guarded"

    grouped_alt = prove_code_path_constraints(
        "const ok = (s) => /^(?:[a-z]+|[0-9]+)$/.test(s);",
        "command_injection",
        language="javascript",
        force_fallback=force_fallback,
    )
    assert grouped_alt.status == "unsat_guarded"

    # 2. Numeric SSA reassignment (x = x - 100 and x -= 100).
    reassign_code = (
        "def apply_fee(amount: int) -> int:\n"
        "    if amount <= 0:\n"
        "        raise ValueError()\n"
        "    amount = amount - 100\n"
        "    return amount\n"
    )
    res_ssa = prove_code_path_constraints(
        reassign_code, "negative_amount", force_fallback=force_fallback
    )
    assert res_ssa.status == "sat_bypass_proven"
    assert isinstance(res_ssa.witness_input, dict)
    assert 0 < res_ssa.witness_input["amount"] < 100

    aug_code = (
        "def apply_fee_aug(amount: int) -> int:\n"
        "    if amount <= 0:\n"
        "        raise ValueError()\n"
        "    amount -= 100\n"
        "    return amount\n"
    )
    res_aug = prove_code_path_constraints(
        aug_code, "negative_amount", force_fallback=force_fallback
    )
    assert res_aug.status == "sat_bypass_proven"
    assert isinstance(res_aug.witness_input, dict)
    assert 0 < res_aug.witness_input["amount"] < 100

    guarded_reassign = (
        "def safe_fee(amount: int) -> int:\n"
        "    if amount < 100:\n"
        "        raise ValueError()\n"
        "    amount = amount - 100\n"
        "    return amount\n"
    )
    res_safe_ssa = prove_code_path_constraints(
        guarded_reassign, "negative_amount", force_fallback=force_fallback
    )
    assert res_safe_ssa.status == "unsat_guarded"

    # 3. SSRF fallback parity for decimal IPv4 and bare localhost.
    digits_ssrf = prove_code_path_constraints(
        'import re\ndef ok(h: str) -> bool:\n    return bool(re.fullmatch(r"^[0-9]+$", h))\n',
        "ssrf",
        force_fallback=force_fallback,
    )
    assert digits_ssrf.status == "sat_bypass_proven"
    assert digits_ssrf.witness_input == "2130706433"

    alpha_ssrf = prove_code_path_constraints(
        'import re\ndef ok(h: str) -> bool:\n    return bool(re.fullmatch(r"^[a-z]+$", h))\n',
        "ssrf",
        force_fallback=force_fallback,
    )
    assert alpha_ssrf.status == "sat_bypass_proven"
    assert alpha_ssrf.witness_input == "localhost"

    hex_upper_ssrf = prove_code_path_constraints(
        'import re\ndef ok(h: str) -> bool:\n    return bool(re.fullmatch(r"^[A-F]+$", h))\n',
        "ssrf",
        force_fallback=force_fallback,
    )
    assert hex_upper_ssrf.status == "unsat_guarded"


# ===========================================================================
# 7. w1-eng-10: coverage_fuzzer C/C++ harness pointer types & Python signature check
# ===========================================================================


def test_coverage_fuzzer_c_harness_pointer_types_and_python_signature_check() -> None:
    u8_harness = synthesize_c_libfuzzer_harness(
        "void parse_u8(uint8_t *data, size_t len) { (void)data; (void)len; }",
        target_func="parse_u8",
    )
    assert "parse_u8(buf, size);" in u8_harness
    assert "(char *)buf" not in u8_harness

    uc_harness = synthesize_c_libfuzzer_harness(
        "void parse_uc(unsigned char *data, size_t len) { (void)data; (void)len; }",
        target_func="parse_uc",
    )
    assert "parse_uc((unsigned char *)buf, size);" in uc_harness

    csc_harness = synthesize_c_libfuzzer_harness(
        "void parse_csc(const signed char *data, size_t len) { (void)data; (void)len; }",
        target_func="parse_csc",
    )
    assert "parse_csc((const signed char *)data, size);" in csc_harness

    clangxx = shutil.which("clang++")
    if clangxx:
        for harness in (u8_harness, uc_harness, csc_harness):
            proc = subprocess.run(
                [clangxx, "-fsyntax-only", "-x", "c++", "-"],
                input=harness,
                text=True,
                capture_output=True,
                check=False,
            )
            assert proc.returncode == 0, proc.stderr

    # Python grammar worker must reject multi-arg, 0-arg, and async targets instead of TypeError FP.
    for bad_src in (
        "def handle(req, user_id):\n    return req + user_id\n",
        "def ping():\n    return 'pong'\n",
        "async def ahandle(x):\n    return x\n",
    ):
        job = json.dumps(
            {
                "source": bad_src,
                "func_name": None,
                "sink_kind": "generic",
                "max_iters": 10,
                "per_input_timeout_s": 0.1,
            }
        ).encode("utf-8") + b"\n"
        proc = subprocess.run(
            [sys.executable, "-I", "-S", "-c", _PYTHON_GRAMMAR_WORKER],
            input=job,
            capture_output=True,
            check=False,
            timeout=5,
        )
        assert proc.returncode == 0, proc.stderr
        out = json.loads(proc.stdout.decode("utf-8").strip().splitlines()[-1])
        assert out["triggered"] is False
        assert str(out["error"]).startswith("incompatible_signature:")

    # Valid 1-arg buggy function still triggers as expected.
    crash_job = json.dumps(
        {
            "source": "def crash(s):\n    return 1 / 0 if s == '' else s\n",
            "func_name": "crash",
            "sink_kind": "generic",
            "max_iters": 5,
            "per_input_timeout_s": 0.1,
        }
    ).encode("utf-8") + b"\n"
    crash_proc = subprocess.run(
        [sys.executable, "-I", "-S", "-c", _PYTHON_GRAMMAR_WORKER],
        input=crash_job,
        capture_output=True,
        check=False,
        timeout=5,
    )
    assert crash_proc.returncode == 0
    crash_out = json.loads(crash_proc.stdout.decode("utf-8").strip().splitlines()[-1])
    assert crash_out["triggered"] is True
    assert crash_out["error_type"] == "ZeroDivisionError"


# ===========================================================================
# 8. w1-eng-11: grounding diff --git passthrough & fence stripping
# ===========================================================================


def test_grounding_preserves_diff_git_and_fenced_diffs() -> None:
    git_diff = (
        "diff --git a/app.py b/app.py\n"
        "index 1111111..2222222 100644\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,2 @@\n"
        "-return eval(x)\n"
        "+return ast.literal_eval(x)"
    )
    _, out_diff = ensure_remediation_and_diff(
        "app.py", 1, 2, "return eval(x)", "Use literal_eval", git_diff
    )
    assert out_diff == git_diff
    assert not out_diff.startswith("--- a/app.py\n+++ b/app.py\ndiff --git")

    fenced = f"```diff\n{git_diff}\n```"
    _, out_fenced = ensure_remediation_and_diff(
        "app.py", 1, 2, "return eval(x)", "Use literal_eval", fenced
    )
    assert out_fenced == git_diff


# ===========================================================================
# 9. w1-eng-11: framework_truth non-auth session middleware, sub-routers, generic cred scope
# ===========================================================================


def test_framework_truth_avoids_false_hard_gate_rejections(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "py/app.py",
        """from fastapi import FastAPI
from starlette.middleware.sessions import SessionMiddleware
app = FastAPI()
app.add_middleware(SessionMiddleware, secret_key="cookie-secret")
""",
    )
    _write(
        tmp_path,
        "go/routes.go",
        """package main
import (
    "github.com/gin-gonic/gin"
    "github.com/gin-contrib/sessions"
)
func Setup(adminSub *gin.RouterGroup) {
    r := gin.New()
    r.Use(sessions.Sessions("mysid", nil))
    adminGroup := r.Group("/admin")
    adminGroup.Use(AuthMiddleware())
    adminSub.Use(AuthMiddleware())
}
""",
    )
    _write(
        tmp_path,
        "js/routes.js",
        """const express = require('express');
const session = require('express-session');
const app = express();
const router = express.Router();
app.use(session({ secret: 's' }));
router.use(requireAuth);
""",
    )
    _write(
        tmp_path,
        "src/main/resources/application.yml",
        """spring:
  datasource:
    username: db_app
    password: RealDbPassword!42
""",
    )

    table = extract_framework_truth(tmp_path)

    # None of SessionMiddleware, express-session, sessions.Sessions, router.use, or adminGroup.Use
    # should create a global /** auth_required=True rule.
    global_auth = [
        r for r in table.filter_rules if r.auth_required and r.pattern.strip() in ("/**", "/*", "*")
    ]
    assert global_auth == [], f"Unexpected catch-all auth rules: {global_auth}"
    assert any(
        r.framework == "gin" and r.pattern == "/admin/**" and r.auth_required
        for r in table.filter_rules
    )

    unauth_export = {
        "title": "Unauthenticated data export",
        "severity": "high",
        "file_path": "go/routes.go",
        "summary": "GET /api/export returns all records without authentication.",
    }
    assert check_finding_against_truth(unauth_export, table) == []

    # Unrelated login PoC must NOT falsely trigger credential_mismatch against spring.datasource.password.
    login_poc = {
        "title": "Authentication bypass in user login",
        "severity": "high",
        "file_path": "py/auth.py",
        "summary": "Allows login bypass on /login",
        "poc_script": '{"username": "victim", "password": "wrong"}',
    }
    assert check_finding_against_truth(login_poc, table) == []

    # Finding scoped directly to application.yml or mentioning datasource STILL triggers conflict.
    db_finding = {
        "title": "Weak spring.datasource password",
        "severity": "high",
        "file_path": "src/main/resources/application.yml",
        "summary": "Datasource uses password=wrong_guess",
    }
    db_conflicts = check_finding_against_truth(db_finding, table)
    assert any(c.code == "credential_mismatch" for c in db_conflicts)


# ===========================================================================
# 10. w1-eng-11: protocol_probes WebSocket StreamWriter socket cleanup
# ===========================================================================


@pytest.mark.asyncio
async def test_protocol_probes_ws_closes_writer_on_timeout_incomplete_and_cancel() -> None:
    created_writers: list[asyncio.StreamWriter] = []
    mode = "stall"

    async def _handle_conn(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.read(512)
            if mode == "stall":
                await asyncio.sleep(5.0)
            elif mode == "eof":
                writer.write(b"HTTP/1.1 101 Switching Protocols\r\n")
                await writer.drain()
                writer.close()
            elif mode == "accept_then_stall":
                key_line = b""
                # Never reached unless needed; handled below via real accept
                _ = key_line
        except Exception:
            pass
        finally:
            with suppress(Exception):
                writer.close()

    server = await asyncio.start_server(_handle_conn, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    orig_open_conn = asyncio.open_connection

    async def _tracked_open_connection(*args: Any, **kwargs: Any) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        r, w = await orig_open_conn(*args, **kwargs)
        created_writers.append(w)
        return r, w

    try:
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(asyncio, "open_connection", _tracked_open_connection)

            # 1) Handshake read timeout closes writer.
            mode = "stall"
            with pytest.raises(TimeoutError):
                await protocol_probes._ws_handshake("ws", "127.0.0.1", port, "/ws", None, 0.1)
            assert len(created_writers) == 1
            assert created_writers[-1].is_closing() is True

            # 2) Handshake premature EOF (IncompleteReadError) closes writer.
            mode = "eof"
            with pytest.raises(asyncio.IncompleteReadError):
                await protocol_probes._ws_handshake("ws", "127.0.0.1", port, "/ws", None, 1.0)
            assert len(created_writers) == 2
            assert created_writers[-1].is_closing() is True

            # 3) Cancellation during _ws_handshake closes writer.
            mode = "stall"
            task = asyncio.create_task(
                protocol_probes._ws_handshake("ws", "127.0.0.1", port, "/ws", None, 5.0)
            )
            await asyncio.sleep(0.05)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert len(created_writers) == 3
            assert created_writers[-1].is_closing() is True
    finally:
        server.close()
        await server.wait_closed()

    # 4) Cancellation inside probe_websocket_live after 101 handshake still closes writer.
    ws_writers: list[asyncio.StreamWriter] = []

    async def _accept_and_stall(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            req = await reader.readuntil(b"\r\n\r\n")
            key_match = re.search(rb"Sec-WebSocket-Key:\s*([^\r\n]+)", req, re.I)
            assert key_match is not None
            key = key_match.group(1).decode("ascii").strip()
            accept = base64.b64encode(
                hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
            ).decode("ascii")
            writer.write(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
            )
            await writer.drain()
            await asyncio.sleep(5.0)
        except Exception:
            pass
        finally:
            with suppress(Exception):
                writer.close()

    ws_server = await asyncio.start_server(_accept_and_stall, "127.0.0.1", 0)
    ws_port = ws_server.sockets[0].getsockname()[1]

    async def _tracked_ws_conn(*args: Any, **kwargs: Any) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        r, w = await orig_open_conn(*args, **kwargs)
        ws_writers.append(w)
        return r, w

    try:
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(asyncio, "open_connection", _tracked_ws_conn)
            probe_task = asyncio.create_task(
                protocol_probes.probe_websocket_live(
                    f"ws://127.0.0.1:{ws_port}/ws",
                    probe_message="ping",
                    timeout_s=5.0,
                )
            )
            await asyncio.sleep(0.08)
            probe_task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await probe_task
            assert len(ws_writers) == 1
            assert ws_writers[0].is_closing() is True
    finally:
        ws_server.close()
        await ws_server.wait_closed()
