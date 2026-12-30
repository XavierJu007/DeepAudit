"""ShadowLens v21 tests: jwt_forge, blind_http_burst, composite chain, direct-pass, failover."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
from typing import Any

import pytest

from app.models.agent_task import VerificationTier
from app.services.audit_engine.blackboard.models import CandidateFinding
from app.services.audit_engine.blind_reproducer import (
    ExternalStagingHttpTransport,
    LiveVerificationConfig,
    ManagedStackHttpTransport,
    _build_blind_tools_schema,
    _chat_completion_with_retry,
    _run_single_blind_attempt,
    apply_blind_repro_to_candidate,
    build_direct_pass_repro_result,
    execute_blind_http_burst,
    redact_transcript_entry,
    run_blind_reproduction_for_finding,
    run_composite_chain_live_verification,
)
from app.services.audit_engine.jwt_forge import (
    build_jwt_probe_variants,
    decode_jwt_unverified,
    forge_alg_none_jwt,
    forge_hs256_jwt,
    require_managed_target_context,
)
from app.services.llm.types import LLMError


@pytest.fixture
def fake_sleep(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    delays: list[float] = []

    async def _sleep(seconds: float) -> None:
        delays.append(seconds)

    monkeypatch.setattr(asyncio, "sleep", _sleep)
    return delays


class _FakeManagedStack:
    def __init__(
        self,
        base_url: str = "http://127.0.0.1:18888",
        handler: Any = None,
    ) -> None:
        self.base_url = base_url
        self._handler = handler
        self.requests: list[dict[str, Any]] = []

    async def probe_http(
        self,
        *,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        body: Any = None,
        cookies: dict[str, str] | None = None,
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        rec = {
            "method": method,
            "path": path,
            "headers": dict(headers or {}),
            "params": dict(params or {}),
            "body": body,
            "cookies": dict(cookies or {}),
            "timeout": timeout,
        }
        self.requests.append(rec)
        if self._handler is not None:
            res = self._handler(rec)
            return await res if asyncio.iscoroutine(res) else res
        return {
            "status_code": 200,
            "headers": {},
            "set_cookies": [],
            "body_preview": '{"ok": true}',
            "duration_ms": 5,
            "error": None,
        }


class _RequestOnlyTransport:
    base_url = "http://127.0.0.1:19999"

    def __init__(self, handler: Any) -> None:
        self._handler = handler

    async def request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        json_body: Any = None,
    ) -> dict[str, Any]:
        res = self._handler(method, path, headers, cookies, json_body)
        return await res if asyncio.iscoroutine(res) else res


class _ScriptedLLM:
    def __init__(self, outcomes: list[Any]) -> None:
        self._outcomes = list(outcomes)
        self.calls: list[dict[str, Any]] = []

    async def chat_completion(
        self,
        *,
        messages: list[dict[str, Any]],
        temperature: float,
        max_tokens: int,
        tools: list[dict[str, Any]] | None = None,
    ) -> Any:
        self.calls.append(
            {
                "messages": list(messages),
                "temperature": temperature,
                "max_tokens": max_tokens,
                "tools": tools,
            }
        )
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


# ============ 1. jwt_forge.py ============


def test_jwt_forge_alg_none_hs256_decode_and_variants() -> None:
    require_managed_target_context(True)
    with pytest.raises(PermissionError):
        require_managed_target_context(False)

    claims = {"sub": "user_a", "role": "user"}
    for alg_var in ("none", "None", "NONE"):
        tok = forge_alg_none_jwt(claims, header_extra={"kid": "test-1"}, alg=alg_var)
        parts = tok.split(".")
        assert len(parts) == 3
        assert parts[2] == ""
        decoded = decode_jwt_unverified(tok)
        assert decoded["header"] == {"typ": "JWT", "alg": alg_var, "kid": "test-1"}
        assert decoded["payload"] == claims
        assert decoded["signature"] == ""

    with pytest.raises(ValueError):
        forge_alg_none_jwt(claims, alg="HS256")

    # HS256 weak secret & RS256->HS256 PEM confusion & kid injection
    pem = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----\n"
    tok_pem = forge_hs256_jwt(claims, pem, header_extra={"kid": "../../dev/null"})
    h_b64, p_b64, s_b64 = tok_pem.split(".")
    expected_sig = (
        base64.urlsafe_b64encode(
            hmac.new(
                pem.encode("utf-8"),
                f"{h_b64}.{p_b64}".encode("ascii"),
                hashlib.sha256,
            ).digest()
        )
        .rstrip(b"=")
        .decode("ascii")
    )
    assert s_b64 == expected_sig
    dec_pem = decode_jwt_unverified(tok_pem)
    assert dec_pem["header"]["alg"] == "HS256"
    assert dec_pem["header"]["kid"] == "../../dev/null"

    # Reject malformed JWTs
    for bad in ("not-a-jwt", "a.b", "a.b.c.d", "!!!.@@@."):
        with pytest.raises(ValueError):
            decode_jwt_unverified(bad)

    # Probe variants are bounded and labeled
    sample = forge_hs256_jwt({"sub": "alice", "role": "viewer"}, "orig")
    variants = build_jwt_probe_variants(
        sample,
        public_key_pem=pem.encode("utf-8"),
        weak_secrets=("secret", "secret", "changeme"),
        claim_overrides={"role": "admin"},
        max_variants=20,
    )
    labels = [v["label"] for v in variants]
    assert {"alg_none", "alg_None", "alg_NONE", "rs256_to_hs256_pem"} <= set(labels)
    assert any(v["attack_class"] == "weak_secret" for v in variants)
    assert any(v["attack_class"] == "kid_injection" for v in variants)
    assert all(v["claims"]["role"] == "admin" for v in variants)
    assert len([v for v in variants if v["attack_class"] == "weak_secret"]) == 2

    capped = build_jwt_probe_variants(sample, weak_secrets=("a", "b", "c"), max_variants=2)
    assert len(capped) == 2


# ============ 2. blind_http_burst ============


@pytest.mark.asyncio
async def test_execute_blind_http_burst_detects_toctou_race_and_redacts() -> None:
    in_flight = 0
    peak_in_flight = 0
    redeemed = 0
    gate = asyncio.Event()

    async def _handler(
        method: str,
        path: str,
        _headers: Any,
        _cookies: Any,
        _json_body: Any,
    ) -> dict[str, Any]:
        nonlocal in_flight, peak_in_flight, redeemed
        assert method == "POST"
        assert path == "/api/coupons/redeem"
        in_flight += 1
        peak_in_flight = max(peak_in_flight, in_flight)
        if in_flight >= 4:
            gate.set()
        await asyncio.wait_for(gate.wait(), timeout=2.0)
        redeemed += 1
        tx_id = redeemed
        await asyncio.sleep(0.005 * tx_id)
        in_flight -= 1
        if tx_id <= 3:
            return {
                "status_code": 200,
                "headers": {"Authorization": "Bearer TOP_SECRET_HDR_111"},
                "body_preview": json.dumps(
                    {"redeemed": True, "tx_id": f"TX-{tx_id}", "token": "TOP_SECRET_TOK_222"}
                ),
                "duration_ms": 10 * tx_id,
                "error": None,
            }
        return {
            "status_code": 409,
            "headers": {},
            "body_preview": '{"error":"already_redeemed"}',
            "duration_ms": 50,
            "error": None,
        }

    tr = _RequestOnlyTransport(_handler)
    summary = await execute_blind_http_burst(
        tr,
        method="POST",
        path="/api/coupons/redeem",
        concurrency=5,
        body={"code": "SAVE50"},
        extra_secrets=("TOP_SECRET_TOK_222",),
    )
    assert peak_in_flight >= 4
    assert summary["error"] is None
    assert summary["burst_count"] == 5
    assert summary["status_histogram"] == {"200": 3, "409": 2}
    assert summary["success_count"] == 3
    assert summary["distinct_success_count"] == 3
    assert summary["distinct_body_count"] == 4
    assert summary["error_count"] == 0
    assert summary["latency_ms"]["spread_ms"] > 0
    dumped = json.dumps(summary)
    assert "TOP_SECRET_HDR_111" not in dumped
    assert "TOP_SECRET_TOK_222" not in dumped

    # Transcript redaction also scrubs burst_summary recursively
    entry = {
        "step": 1,
        "tool": "blind_http_burst",
        "request": {"method": "POST", "path": "/api/coupons/redeem"},
        "status_code": 200,
        "burst_summary": {
            "samples": [
                {"body_preview": "token=LEAKED_BURST_SECRET_999", "headers": {"X-Api-Key": "k_999"}}
            ]
        },
    }
    red = redact_transcript_entry(entry, extra_secrets=("LEAKED_BURST_SECRET_999",))
    red_dump = json.dumps(red)
    assert "LEAKED_BURST_SECRET_999" not in red_dump
    assert "k_999" not in red_dump


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "path", "concurrency"),
    [
        ("DELETE", "/api/orders/1", 3),
        ("POST", "/api/logout", 3),
        ("POST", "/api/auth/./logout", 3),
        ("POST", "/api/auth/reset-password", 3),
        ("POST", "/api/password-reset", 3),
        ("GET", "http://evil.example/api/steal", 3),
        ("POST", "/api/coupons/redeem", 0),
        ("POST", "/api/coupons/redeem", 21),
        ("POST", "/api/coupons/redeem", True),
    ],
)
async def test_execute_blind_http_burst_blocks_unsafe_inputs(
    method: str,
    path: str,
    concurrency: Any,
) -> None:
    stack = _FakeManagedStack()
    tr = ManagedStackHttpTransport(stack)  # type: ignore[arg-type]
    res = await execute_blind_http_burst(tr, method=method, path=path, concurrency=concurrency)
    assert res["error"]
    assert res["burst_count"] == 0
    assert stack.requests == []


@pytest.mark.asyncio
async def test_blind_attempt_exposes_burst_and_jwt_forge_strictly_on_managed_stack() -> None:
    assert [t["function"]["name"] for t in _build_blind_tools_schema([])] == [
        "blind_http_request",
        "submit_blind_verdict",
    ]
    assert [
        t["function"]["name"]
        for t in _build_blind_tools_schema([], allow_burst=True, allow_jwt_forge=True)
    ] == [
        "blind_http_request",
        "submit_blind_verdict",
        "blind_http_burst",
        "blind_jwt_forge",
    ]

    # ManagedStackHttpTransport: jwt_forge + burst succeed in single blind attempt
    count = 0

    def _managed_handler(_req: dict[str, Any]) -> dict[str, Any]:
        nonlocal count
        count += 1
        return {
            "status_code": 200,
            "headers": {},
            "set_cookies": [],
            "body_preview": json.dumps({"redeemed": True, "tx": f"TXN-{count}"}),
            "duration_ms": 12 + count,
            "error": None,
        }

    managed_tr = ManagedStackHttpTransport(_FakeManagedStack(handler=_managed_handler))  # type: ignore[arg-type]
    sample_jwt = forge_hs256_jwt({"sub": "alice", "role": "user"}, "weak_orig")
    llm_managed = _ScriptedLLM(
        [
            {
                "tool_calls": [
                    {
                        "id": "f1",
                        "function": {
                            "name": "blind_jwt_forge",
                            "arguments": json.dumps(
                                {
                                    "mode": "alg_none",
                                    "sample_token": sample_jwt,
                                    "claims": {"sub": "alice", "role": "admin"},
                                    "alg": "None",
                                }
                            ),
                        },
                    }
                ]
            },
            {
                "tool_calls": [
                    {
                        "id": "b1",
                        "function": {
                            "name": "blind_http_burst",
                            "arguments": json.dumps(
                                {
                                    "method": "POST",
                                    "path": "/api/coupon/redeem",
                                    "concurrency": 3,
                                    "body": {"code": "RACE"},
                                }
                            ),
                        },
                    }
                ]
            },
            {
                "tool_calls": [
                    {
                        "id": "v1",
                        "function": {
                            "name": "submit_blind_verdict",
                            "arguments": json.dumps(
                                {
                                    "verdict": "live_reproduced",
                                    "evidence_summary": "Burst returned 3 distinct 200 successes: TXN-1, TXN-2, TXN-3",
                                }
                            ),
                        },
                    }
                ]
            },
        ]
    )
    verdict, _summary, _missing, downgrade, transcript = await _run_single_blind_attempt(
        blind_brief={"title": "Coupon double spend + JWT alg:none"},
        transport=managed_tr,
        llm_service=llm_managed,
        max_steps=3,
        canary_token="sl_canary_v21",
        vulnerability_type="coupon_race",
    )
    assert verdict == "live_reproduced", downgrade
    tool_names = {t["function"]["name"] for t in llm_managed.calls[0]["tools"]}
    assert tool_names == {
        "blind_http_request",
        "submit_blind_verdict",
        "blind_http_burst",
        "blind_jwt_forge",
    }
    forge_obs = json.loads(llm_managed.calls[1]["messages"][-1]["content"])
    assert forge_obs["mode"] == "alg_none"
    assert decode_jwt_unverified(forge_obs["token"])["header"]["alg"] == "None"
    assert transcript[0]["tool"] == "blind_http_burst"
    assert transcript[0]["burst_summary"]["distinct_success_count"] == 3

    # ExternalStagingHttpTransport: jwt_forge is excluded from schema AND refused if called
    ext_tr = ExternalStagingHttpTransport("http://127.0.0.1:19000", allow_private_staging=True)
    llm_ext = _ScriptedLLM(
        [
            {
                "tool_calls": [
                    {
                        "id": "ef1",
                        "function": {
                            "name": "blind_jwt_forge",
                            "arguments": json.dumps({"mode": "alg_none", "claims": {"sub": "x"}}),
                        },
                    }
                ]
            },
            {
                "tool_calls": [
                    {
                        "id": "ev1",
                        "function": {
                            "name": "submit_blind_verdict",
                            "arguments": json.dumps(
                                {
                                    "verdict": "report_incomplete",
                                    "evidence_summary": "jwt forge blocked on external target",
                                }
                            ),
                        },
                    }
                ]
            },
        ]
    )
    verdict_ext, _, _, _, _ = await _run_single_blind_attempt(
        blind_brief={"title": "Auth bypass"},
        transport=ext_tr,
        llm_service=llm_ext,
        max_steps=2,
        canary_token="sl_canary_ext",
        vulnerability_type="auth_bypass",
    )
    assert verdict_ext == "report_incomplete"
    assert {t["function"]["name"] for t in llm_ext.calls[0]["tools"]} == {
        "blind_http_request",
        "submit_blind_verdict",
    }
    ext_obs = json.loads(llm_ext.calls[1]["messages"][-1]["content"])
    assert "ManagedStackHttpTransport" in ext_obs["error"]


# ============ 3. Composite chain runtime state + regex + forge_jwt ============


@pytest.mark.asyncio
async def test_composite_chain_regex_header_extraction_and_forge_jwt_step() -> None:
    sample_jwt = forge_hs256_jwt({"sub": "bob", "role": "user"}, "orig_key_123")

    def _handler(req: dict[str, Any]) -> dict[str, Any]:
        if req["path"] == "/api/login":
            return {
                "status_code": 200,
                "headers": {
                    "Authorization": f"Bearer {sample_jwt}",
                    "X-Flow-Tag": "ticket=TKT-7788",
                },
                "set_cookies": ["sid=SESS_CHAIN_999; Path=/"],
                "body_preview": '{"meta":{"id":"OBJ-42"},"html":"<span>nonce=NONCE-5566</span>"}',
                "duration_ms": 5,
                "error": None,
            }
        if req["path"] == "/api/admin/OBJ-42":
            auth = req["headers"].get("Authorization", "")
            assert auth.startswith("Bearer ")
            tok = auth.split(" ", 1)[1]
            decoded = decode_jwt_unverified(tok)
            if (
                decoded["header"]["alg"] == "none"
                and decoded["payload"]["role"] == "admin"
                and req["headers"].get("X-Ticket") == "TKT-7788"
                and req["body"] == {"nonce": "NONCE-5566"}
            ):
                return {
                    "status_code": 200,
                    "headers": {},
                    "set_cookies": [],
                    "body_preview": '{"secret":"CHAIN_FORGED_OK_321"}',
                    "duration_ms": 7,
                    "error": None,
                }
            return {
                "status_code": 403,
                "headers": {},
                "set_cookies": [],
                "body_preview": '{"error":"denied"}',
                "duration_ms": 4,
                "error": None,
            }
        return {
            "status_code": 404,
            "headers": {},
            "set_cookies": [],
            "body_preview": "",
            "duration_ms": 2,
            "error": None,
        }

    managed_tr = ManagedStackHttpTransport(_FakeManagedStack(handler=_handler))  # type: ignore[arg-type]
    chain = {
        "chain_id": "comp-jwt-1",
        "verification_status": "static_hypothesis",
        "live_verified": False,
        "confidence": "hypothesis",
        "steps": [
            {
                "step": 1,
                "finding_id": "f-login",
                "extract": {"obj_id": "meta.id"},
                "extract_regex": {
                    "nonce": r"nonce=([A-Z0-9-]+)",
                    "ticket": r"ticket=([A-Z0-9-]+)",
                    "bad_pattern": r"[unclosed",
                },
            },
            {
                "step": 2,
                "finding_id": "f-forge",
                "action": "forge_jwt",
                "variant": "alg_none",
                "sample_token": "{{auth_token}}",
                "claims": {"sub": "bob", "role": "admin"},
                "output_var": "forged_admin_jwt",
                "set_auth_header": True,
            },
            {"step": 3, "finding_id": "f-admin"},
        ],
    }
    findings = {
        "f-login": {
            "finding_id": "f-login",
            "poc_script": "POST /api/login",
            "expected_observation": "OBJ-42",
        },
        "f-admin": {
            "finding_id": "f-admin",
            "method": "POST",
            "path": "/api/admin/{{obj_id}}",
            "headers": {"X-Ticket": "{{ticket}}"},
            "body": {"nonce": "{{nonce}}"},
            "expected_observation": "CHAIN_FORGED_OK_321",
        },
    }
    verified = await run_composite_chain_live_verification(chain, findings, managed_tr)
    assert verified["live_verified"] is True
    assert verified["verification_status"] == "confirmed"
    ev = verified["live_chain_evidence"]
    assert ev["steps_verified"] == 3
    assert {"obj_id", "nonce", "ticket", "auth_token", "forged_admin_jwt"} <= set(
        ev["propagated_keys"]
    )
    dumped = json.dumps(ev)
    assert sample_jwt not in dumped
    assert "SESS_CHAIN_999" not in dumped

    # Offline forge_jwt step alone must NEVER fake live_verified=True
    forge_only_chain = {
        "chain_id": "comp-forge-only",
        "steps": [{"step": 1, "action": "forge_jwt", "variant": "alg_none", "claims": {"sub": "a"}}],
    }
    res_only = await run_composite_chain_live_verification(forge_only_chain, {}, managed_tr)
    assert res_only["live_verified"] is False
    assert res_only["verification_status"] == "static_hypothesis"

    # ExternalStagingHttpTransport refuses forge_jwt step
    ext_tr = ExternalStagingHttpTransport("http://127.0.0.1:19000", allow_private_staging=True)
    res_ext = await run_composite_chain_live_verification(forge_only_chain, {}, ext_tr)
    assert res_ext["live_verified"] is False
    assert res_ext["live_chain_evidence"]["step_results"][0]["verdict"] == "env_error"


# ============ 4. build_direct_pass_repro_result ============


def test_build_direct_pass_repro_result_accepts_confirmed_and_rejects_unverified() -> None:
    cand = CandidateFinding(
        finding_id="f-authz-1",
        author_agent_id="authz-prober",
        title="Horizontal IDOR on /api/orders/{id}",
        vulnerability_type="idor",
        severity="high",
        file_path="app/orders.py",
        line_start=42,
        summary="user_b accessed user_a order",
        verification_tier=VerificationTier.TIER_C_STATIC,
    )
    native_authz = {
        "verdict": "confirmed_horizontal_idor",
        "method": "GET",
        "probed_path": "/api/orders/101",
        "reason": "user_b read user_a order 101",
        "evidence": [
            {
                "role": "user_b",
                "method": "GET",
                "path": "/api/orders/101",
                "status_code": 200,
                "headers": {"Authorization": "Bearer REAL_USER_B_JWT_999"},
                "body_preview": '{"owner":"user_a","order_id":101,"total":999}',
                "duration_ms": 18,
                "error": None,
            }
        ],
        "counter_evidence": [
            {
                "role": "unauth",
                "method": "GET",
                "path": "/api/orders/101",
                "status_code": 401,
                "body_preview": '{"error":"unauthorized"}',
                "duration_ms": 8,
                "error": None,
            }
        ],
    }
    res = build_direct_pass_repro_result(
        cand,
        native_authz,
        target_origin="http://127.0.0.1:18080",
        extra_secrets=("REAL_USER_B_JWT_999",),
    )
    assert res is not None
    assert res.verdict == "live_reproduced"
    assert res.attempts == 0
    assert res.duration_ms == 26
    assert "REAL_USER_B_JWT_999" not in json.dumps(res.to_public_dict())

    apply_blind_repro_to_candidate(cand, res)
    assert cand.verification_tier == VerificationTier.TIER_A_LIVE_VERIFIED
    assert cand.verification_status == "live_confirmed"

    # Flat direct_pass_evidence shape also accepted
    flat_ev = {
        "verdict": "confirmed_bypass",
        "method": "GET",
        "path": "/api/admin/stats",
        "role": "user_a",
        "status_code": 200,
        "baseline_status_code": 403,
        "response_snippet": '{"users": 42}',
    }
    res_flat = build_direct_pass_repro_result({"title": "Bypass"}, flat_ev)
    assert res_flat is not None
    assert res_flat.verdict == "live_reproduced"
    assert "baseline HTTP 403" in res_flat.evidence_summary

    # Non-confirmed / error / 403 / empty evidence must return None
    assert build_direct_pass_repro_result(cand, {"verdict": "confirmed_guarded", "status_code": 403}) is None
    assert build_direct_pass_repro_result(cand, {"verdict": "confirmed_unauth_exposure", "status_code": 403, "body_preview": "no"}) is None
    assert build_direct_pass_repro_result(cand, {"verdict": "unauth_leak", "status_code": 200, "error": "timeout", "body_preview": "x"}) is None
    assert build_direct_pass_repro_result(cand, {"verdict": "confirmed_idor", "status_code": 200, "body_preview": ""}) is None


# ============ 5. Secondary-model failover on transient LLM exhaustion ============


@pytest.mark.asyncio
async def test_chat_completion_failover_on_transient_exhaustion_only(
    fake_sleep: list[float],
) -> None:
    primary_502 = _ScriptedLLM(
        [
            LLMError("Bad Gateway", status_code=502),
            LLMError("Service Unavailable", status_code=503),
            LLMError("Gateway Timeout", status_code=504),
            LLMError("Rate Limited", status_code=429),
        ]
    )
    fallback_ok = _ScriptedLLM([{"content": "fallback_recovered"}])
    res = await _chat_completion_with_retry(
        primary_502,
        messages=[{"role": "user", "content": "test"}],
        temperature=0.0,
        max_tokens=128,
        fallback_llm_service=fallback_ok,
    )
    assert res == {"content": "fallback_recovered"}
    assert len(primary_502.calls) == 4
    assert len(fallback_ok.calls) == 1

    # Permanent 401 must NOT fail over
    fake_sleep.clear()
    primary_401 = _ScriptedLLM([LLMError("Unauthorized", status_code=401)])
    fallback_unused = _ScriptedLLM([{"content": "must_not_run"}])
    with pytest.raises(LLMError):
        await _chat_completion_with_retry(
            primary_401,
            messages=[{"role": "user", "content": "test"}],
            temperature=0.0,
            max_tokens=128,
            fallback_llm_service=fallback_unused,
        )
    assert len(primary_401.calls) == 1
    assert len(fallback_unused.calls) == 0

    # End-to-end run_blind_reproduction_for_finding threads fallback_llm_service
    fake_sleep.clear()
    primary_exhaust = _ScriptedLLM([RuntimeError("502 Bad Gateway")] * 4)
    fallback_verdict = _ScriptedLLM(
        [
            {
                "content": json.dumps(
                    {
                        "action": "verdict",
                        "verdict": "report_incomplete",
                        "evidence_summary": "Fallback model answered cleanly",
                        "missing_info": ["route"],
                    }
                )
            }
        ]
    )
    cfg = LiveVerificationConfig(
        mode="managed_stack",
        enable_enrichment_retry=False,
        max_steps_per_finding=2,
    )
    tr = ManagedStackHttpTransport(_FakeManagedStack())  # type: ignore[arg-type]
    repro = await run_blind_reproduction_for_finding(
        {"title": "Test failover", "vulnerability_type": "other"},
        transport=tr,
        llm_service=primary_exhaust,
        fallback_llm_service=fallback_verdict,
        config=cfg,
    )
    assert repro.verdict == "report_incomplete"
    assert repro.evidence_summary == "Fallback model answered cleanly"
    assert len(primary_exhaust.calls) == 4
    assert len(fallback_verdict.calls) == 1


@pytest.mark.asyncio
async def test_execute_blind_http_burst_delegates_to_barrier_burst_transport() -> None:
    calls: list[dict[str, Any]] = []

    class _BarrierStack(_FakeManagedStack):
        async def probe_http_burst(
            self,
            method: str,
            path: str,
            *,
            concurrency: int = 5,
            headers: dict[str, str] | None = None,
            params: dict[str, Any] | None = None,
            body: Any = None,
            cookies: dict[str, str] | None = None,
            timeout: float = 10.0,
        ) -> list[dict[str, Any]]:
            calls.append({"method": method, "path": path, "concurrency": concurrency})
            return [
                {
                    "status_code": 200,
                    "headers": {},
                    "set_cookies": [],
                    "body_preview": '{"redeemed": true}',
                    "duration_ms": 12,
                    "error": None,
                }
                for _ in range(concurrency)
            ]

    stack = _BarrierStack()
    transport = ManagedStackHttpTransport(stack)  # type: ignore[arg-type]
    summary = await execute_blind_http_burst(
        transport, method="POST", path="/api/coupon/redeem", concurrency=6
    )
    assert len(calls) == 1
    assert calls[0] == {"method": "POST", "path": "/api/coupon/redeem", "concurrency": 6}
    assert stack.requests == []
    assert summary["success_count"] == 6

    blocked = await execute_blind_http_burst(
        transport, method="DELETE", path="/api/coupon/redeem", concurrency=4
    )
    assert blocked.get("error")
    assert len(calls) == 1
