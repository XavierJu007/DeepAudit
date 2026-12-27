"""ShadowLens v17 tests: authz probe validation/self-profile FP filters & patch_verify_mode."""

from __future__ import annotations

import inspect
import json
from pathlib import Path
from typing import Any

import pytest

from app.models.agent_task import VerificationTier
from app.services.audit_engine.blackboard import CandidateFinding
from app.services.audit_engine.blind_reproducer import (
    _PATCH_VERIFY_MODE_RULE,
    LiveVerificationConfig,
    _run_single_blind_attempt,
    run_blind_reproduction_for_finding,
    validate_live_repro_verdict,
)
from app.services.audit_engine.live_authz_prober import (
    MultiRoleSessionJar,
    _is_accessible,
    _is_business_error_or_validation_failure,
    _is_privileged_route,
    probe_live_authz_matrix,
)


def _make_jar() -> MultiRoleSessionJar:
    jar = MultiRoleSessionJar()
    jar.set_session(
        "user_a",
        headers={"Authorization": "Bearer tok_v17_user_a_123456"},
        user_id="1001",
        username="alice",
    )
    jar.set_session(
        "user_b",
        headers={"Authorization": "Bearer tok_v17_user_b_654321"},
        user_id="2002",
        username="bob",
    )
    jar.set_session(
        "admin",
        headers={"Authorization": "Bearer tok_v17_admin_999999"},
        user_id="1",
        username="admin",
    )
    return jar


def _role_for_headers(headers: dict[str, str] | None, jar: MultiRoleSessionJar) -> str:
    auth = (headers or {}).get("Authorization", "")
    for role in ("admin", "user_a", "user_b"):
        if auth and auth == jar.as_headers(role).get("Authorization"):
            return role
    return "unauth"


# ---------------------------------------------------------------------------
# 1. Business-error & validation-failure filtering
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        '{"code":500,"msg":"Required request parameter \'templateKey\' for method parameter type String is not present"}',
        '{"code":500,"msg":"登录账号不能为空"}',
        '{"code":500,"msg":"Current request is not a multipart request"}',
        '{"code":500,"msg":"用户不存在"}',
        '{"status":"400","message":"bad request"}',
        '{"errcode":422,"detail":"Validation failed for field"}',
        '{"error_code":"404","error":"resource not found"}',
        '{"code":502,"msg":"upstream error"}',
        '{"code":503,"msg":"service unavailable"}',
        '{"code":405,"msg":"method not allowed"}',
        '{"code":409,"msg":"conflict"}',
        '{"success":false,"data":null}',
        '{"ok":false}',
        '{"code":0,"success":false,"msg":"参数错误"}',
        '{"code":false,"msg":"参数错误"}',
        '{"msg":"Invalid parameter value"}',
        '{"message":"Missing required field"}',
    ],
)
def test_business_error_responses_rejected_as_inaccessible(body: str) -> None:
    resp = {
        "status_code": 200,
        "headers": {"Content-Type": "application/json"},
        "body_preview": body,
    }
    assert _is_business_error_or_validation_failure(resp) is True
    assert _is_accessible(resp) is False


@pytest.mark.parametrize(
    "body",
    [
        '{"code":0,"msg":"操作成功"}',
        '{"code":200,"rows":[{"userId":1,"userName":"admin"}]}',
        "true",
        '{"ok":true}',
        '{"success":true,"data":{"id":42}}',
        '{"code":200,"data":[{"note":"not found in cache"}]}',
        '{"code":200,"msg":"User not found"}',
        '{"code":0,"msg":"参数错误"}',
        '{"code":"200","msg":"not found"}',
        '{"id":1,"status":500}',
    ],
)
def test_genuine_success_responses_remain_accessible(body: str) -> None:
    resp = {
        "status_code": 200,
        "headers": {"Content-Type": "application/json"},
        "body_preview": body,
    }
    assert _is_business_error_or_validation_failure(resp) is False
    assert _is_accessible(resp) is True


def test_business_error_helper_ignores_non_2xx_and_transport_errors() -> None:
    assert (
        _is_business_error_or_validation_failure(
            {"status_code": 500, "body_preview": '{"code":500,"msg":"boom"}'}
        )
        is False
    )
    assert (
        _is_business_error_or_validation_failure(
            {"status_code": 200, "error": "timeout", "body_preview": '{"code":500}'}
        )
        is False
    )
    assert (
        _is_business_error_or_validation_failure(
            {"status_code": 200, "body_preview": "<html>not found</html>"}
        )
        is False
    )


def test_probe_matrix_ruoyi_code_500_validation_becomes_inconclusive() -> None:
    jar = _make_jar()

    def _transport(method, path, *, headers=None, cookies=None, json_body=None):
        role = _role_for_headers(headers, jar)
        if path == "/system/user/add":
            if role == "unauth":
                return {"status_code": 302, "headers": {"Location": "/login"}, "body_preview": ""}
            return {
                "status_code": 200,
                "headers": {"Content-Type": "application/json"},
                "body_preview": '{"code":500,"msg":"登录账号不能为空"}',
            }
        if path == "/system/template/export":
            # Validation fires even before auth check
            return {
                "status_code": 200,
                "headers": {"Content-Type": "application/json"},
                "body_preview": (
                    '{"code":500,"msg":"Required request parameter \'templateKey\' is not present"}'
                ),
            }
        if path == "/api/users/1001":
            if role == "unauth":
                return {"status_code": 302, "headers": {"Location": "/login"}, "body_preview": ""}
            return {
                "status_code": 200,
                "headers": {"Content-Type": "application/json"},
                "body_preview": '{"code":500,"msg":"用户不存在"}',
            }
        if path == "/system/role/add":
            if role == "unauth":
                return {"status_code": 302, "headers": {"Location": "/login"}, "body_preview": ""}
            if role in {"user_a", "user_b"}:
                return {
                    "status_code": 200,
                    "headers": {"Content-Type": "application/json"},
                    "body_preview": '{"code":500,"msg":"没有权限，请联系管理员授权"}',
                }
            return {
                "status_code": 200,
                "headers": {"Content-Type": "application/json"},
                "body_preview": '{"code":0,"msg":"操作成功"}',
            }
        if path == "/system/dept/delete":
            if role == "unauth":
                return {"status_code": 302, "headers": {"Location": "/login"}, "body_preview": ""}
            return {
                "status_code": 200,
                "headers": {"Content-Type": "application/json"},
                "body_preview": '{"code":0,"msg":"操作成功"}',
            }
        return {"status_code": 404, "headers": {}, "body_preview": "not found"}

    routes = [
        {"method": "POST", "path": "/system/user/add", "guard_status": "explicit_authz"},
        {"method": "POST", "path": "/system/template/export", "guard_status": "explicit_authz"},
        {"method": "GET", "path": "/api/users/{id}", "guard_status": "authenticated_only"},
        {"method": "POST", "path": "/system/role/add", "guard_status": "explicit_authz"},
        {"method": "POST", "path": "/system/dept/delete", "guard_status": "explicit_authz"},
    ]
    res = probe_live_authz_matrix(routes, _transport, jar, allow_mutations=True)
    by_path = {
        rec["path"]: rec
        for rec in (
            res["findings"]
            + res["guarded_routes"]
            + res["skipped_routes"]
            + res["inconclusive_routes"]
        )
    }

    assert by_path["/system/user/add"]["verdict"] == "inconclusive"
    assert by_path["/system/template/export"]["verdict"] == "inconclusive"
    assert by_path["/api/users/{id}"]["verdict"] == "inconclusive"
    assert by_path["/system/role/add"]["verdict"] == "confirmed_guarded"
    assert by_path["/system/dept/delete"]["verdict"] == "confirmed_vertical_privesc"
    assert res["summary"]["confirmed_vertical_privesc"] == 1
    assert res["summary"]["confirmed_horizontal_idor"] == 0


# ---------------------------------------------------------------------------
# 2. Self-profile route classification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/system/user/profile/update", False),
        ("/system/user/profile/resetPwd", False),
        ("/system/user/profile/updateAvatar", False),
        ("/api/self/account", False),
        ("/api/my/tokens", False),
        ("/system/user/add", True),
        ("/system/admin/profile", True),
        ("/manage/my/users", True),
        ("/system/profile/settings", True),
        ("/api/me/settings", True),
        ("/system/role/profile", True),
        ("/system/perm/me", True),
        ("/system/permission/profile", True),
        ("/system/config/profile", True),
    ],
)
def test_self_profile_route_privilege_classification(path: str, expected: bool) -> None:
    route = {"method": "POST", "path": path, "guard_status": "authenticated_only"}
    assert _is_privileged_route(route, path) is expected


def test_explicit_admin_guard_overrides_self_profile_exemption() -> None:
    admin_me = {
        "method": "GET",
        "path": "/me",
        "guard_status": "explicit_authz",
        "guards": ["@PreAuthorize(\"hasRole('ADMIN')\")"],
    }
    assert _is_privileged_route(admin_me, "/me") is True

    jar = _make_jar()

    def _transport(method, path, *, headers=None, cookies=None, json_body=None):
        role = _role_for_headers(headers, jar)
        if role == "unauth":
            return {"status_code": 401, "headers": {}, "body_preview": ""}
        return {
            "status_code": 200,
            "headers": {"Content-Type": "application/json"},
            "body_preview": '{"user":"admin","role":"ADMIN"}',
        }

    res = probe_live_authz_matrix([admin_me], _transport, jar)
    assert res["summary"]["confirmed_vertical_privesc"] == 1
    assert res["findings"][0]["path"] == "/me"


@pytest.mark.parametrize("err_status", [400, 405, 409, 422, 500, 502, 503])
def test_probe_matrix_non_auth_http_error_is_inconclusive(err_status: int) -> None:
    jar = _make_jar()

    def _transport(method, path, *, headers=None, cookies=None, json_body=None):
        role = _role_for_headers(headers, jar)
        if role == "unauth":
            return {"status_code": 401, "headers": {}, "body_preview": ""}
        return {"status_code": err_status, "headers": {}, "body_preview": "error"}

    routes = [
        {"method": "POST", "path": "/api/action", "guard_status": "authenticated_only"},
        {"method": "GET", "path": "/api/orders/{id}", "guard_status": "authenticated_only"},
    ]
    res = probe_live_authz_matrix(routes, _transport, jar, allow_mutations=True)
    by_path = {
        rec["path"]: rec
        for rec in (
            res["findings"]
            + res["guarded_routes"]
            + res["skipped_routes"]
            + res["inconclusive_routes"]
        )
    }
    assert by_path["/api/action"]["verdict"] == "inconclusive"
    assert by_path["/api/orders/{id}"]["verdict"] == "inconclusive"
    assert res["summary"]["confirmed_guarded"] == 0


def test_probe_matrix_guarded_http_500_denial_and_404_stay_guarded() -> None:
    jar = _make_jar()

    def _transport(method, path, *, headers=None, cookies=None, json_body=None):
        role = _role_for_headers(headers, jar)
        if role == "unauth":
            return {"status_code": 401, "headers": {}, "body_preview": ""}
        if path == "/api/denied500":
            return {
                "status_code": 500,
                "headers": {"Content-Type": "application/json"},
                "body_preview": '{"msg":"Access Denied"}',
            }
        return {"status_code": 404, "headers": {}, "body_preview": "not found"}

    routes = [
        {"method": "GET", "path": "/api/denied500", "guard_status": "authenticated_only"},
        {"method": "GET", "path": "/api/missing_auth", "guard_status": "authenticated_only"},
    ]
    res = probe_live_authz_matrix(routes, _transport, jar)
    by_path = {
        rec["path"]: rec
        for rec in (
            res["findings"]
            + res["guarded_routes"]
            + res["skipped_routes"]
            + res["inconclusive_routes"]
        )
    }
    assert by_path["/api/denied500"]["verdict"] == "confirmed_guarded"
    assert by_path["/api/missing_auth"]["verdict"] == "confirmed_guarded"


def test_self_profile_routes_avoid_vertical_privesc_but_still_check_unauth_and_idor() -> None:
    jar = _make_jar()

    def _transport(method, path, *, headers=None, cookies=None, json_body=None):
        role = _role_for_headers(headers, jar)
        if path == "/system/user/profile/update":
            if role == "unauth":
                return {"status_code": 302, "headers": {"Location": "/login"}, "body_preview": ""}
            return {
                "status_code": 200,
                "headers": {"Content-Type": "application/json"},
                "body_preview": '{"code":0,"msg":"操作成功"}',
            }
        if path == "/system/user/profile/open":
            return {
                "status_code": 200,
                "headers": {"Content-Type": "application/json"},
                "body_preview": '{"code":0,"data":{"email":"alice@example.com"}}',
            }
        if path == "/system/user/profile/1001":
            if role == "unauth":
                return {"status_code": 401, "headers": {}, "body_preview": ""}
            return {
                "status_code": 200,
                "headers": {"Content-Type": "application/json"},
                "body_preview": '{"id":1001,"owner":"alice","email":"alice@example.com"}',
            }
        if path in {"/system/user/add", "/system/admin/profile"}:
            if role == "unauth":
                return {"status_code": 302, "headers": {"Location": "/login"}, "body_preview": ""}
            return {
                "status_code": 200,
                "headers": {"Content-Type": "application/json"},
                "body_preview": '{"code":0,"msg":"操作成功"}',
            }
        return {"status_code": 404, "headers": {}, "body_preview": "not found"}

    routes = [
        {
            "method": "POST",
            "path": "/system/user/profile/update",
            "guard_status": "authenticated_only",
        },
        {
            "method": "GET",
            "path": "/system/user/profile/open",
            "guard_status": "authenticated_only",
        },
        {
            "method": "GET",
            "path": "/system/user/profile/{id}",
            "guard_status": "authenticated_only",
        },
        {"method": "POST", "path": "/system/user/add", "guard_status": "authenticated_only"},
        {"method": "POST", "path": "/system/admin/profile", "guard_status": "authenticated_only"},
    ]
    res = probe_live_authz_matrix(routes, _transport, jar, allow_mutations=True)
    by_path = {
        rec["path"]: rec
        for rec in (
            res["findings"]
            + res["guarded_routes"]
            + res["skipped_routes"]
            + res["inconclusive_routes"]
        )
    }

    assert by_path["/system/user/profile/update"]["verdict"] == "confirmed_guarded"
    assert by_path["/system/user/profile/open"]["verdict"] == "confirmed_unauth_exposure"
    assert by_path["/system/user/profile/{id}"]["verdict"] == "confirmed_horizontal_idor"
    assert by_path["/system/user/add"]["verdict"] == "confirmed_vertical_privesc"
    assert by_path["/system/admin/profile"]["verdict"] == "confirmed_vertical_privesc"


# ---------------------------------------------------------------------------
# 3. blind_reproducer patch_verify_mode & validate_live_repro_verdict guards
# ---------------------------------------------------------------------------


class _FakeTransport:
    base_url = "http://patched.local:8080"

    def __init__(self, resp: dict[str, Any]) -> None:
        self._resp = resp

    async def probe_http(self, **_kwargs: Any) -> dict[str, Any]:
        return dict(self._resp)


class _RecordingLLM:
    def __init__(self, turns: list[dict[str, Any]]) -> None:
        self._turns = list(turns)
        self.system_prompts: list[str] = []

    async def chat_completion(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        **_kwargs: Any,
    ) -> dict[str, Any]:
        self.system_prompts.append(messages[0]["content"])
        return self._turns.pop(0)


def test_patch_verify_mode_is_keyword_only_with_false_default() -> None:
    for fn in (run_blind_reproduction_for_finding, _run_single_blind_attempt):
        param = inspect.signature(fn).parameters["patch_verify_mode"]
        assert param.kind is inspect.Parameter.KEYWORD_ONLY
        assert param.default is False


def test_patch_verify_mode_rule_requires_payload_specific_rejection() -> None:
    assert "same endpoint, HTTP method, and role" in _PATCH_VERIFY_MODE_RULE
    assert "payload-specific validation or sanitization rejection" in _PATCH_VERIFY_MODE_RULE
    for excluded in ("malformed JSON", "CSRF", "429", "401", "404"):
        assert excluded in _PATCH_VERIFY_MODE_RULE
    assert "report_incomplete" in _PATCH_VERIFY_MODE_RULE


@pytest.mark.asyncio
async def test_patch_verify_mode_prompt_injection_and_default_unchanged(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("def upload(): pass\n", encoding="utf-8")
    finding = CandidateFinding(
        finding_id="f-v17-patch",
        author_agent_id="hunter-1",
        title="Second-order malicious filename upload",
        vulnerability_type="path_traversal",
        severity="high",
        file_path="app.py",
        line_start=1,
        summary="POST /api/upload saves attacker filename",
        verification_tier=VerificationTier.TIER_A_LIVE_VERIFIED,
    )
    cfg = LiveVerificationConfig(
        mode="external_staging",
        staging_url="http://127.0.0.1:8080",
        allow_private_staging=True,
        enable_enrichment_retry=True,
    )
    tr = _FakeTransport(
        {
            "status_code": 422,
            "headers": {"Content-Type": "application/json"},
            "set_cookies": [],
            "body_preview": '{"error":"invalid filename"}',
            "duration_ms": 5,
            "error": None,
        }
    )

    # Default (False): PATCH VERIFICATION MODE rule is NOT appended.
    llm_default = _RecordingLLM(
        [
            {"content": json.dumps({"action": "http", "method": "POST", "path": "/api/upload"})},
            {
                "content": json.dumps(
                    {
                        "action": "verdict",
                        "verdict": "unreproducible_likely_fp",
                        "evidence_summary": "HTTP 422 invalid filename rejected upload",
                    }
                )
            },
        ]
    )
    res_default = await run_blind_reproduction_for_finding(
        finding,
        transport=tr,
        llm_service=llm_default,
        config=cfg,
    )
    assert res_default.verdict == "unreproducible_likely_fp"
    assert all("PATCH VERIFICATION MODE:" not in p for p in llm_default.system_prompts)

    # patch_verify_mode=True: exact rule appended on BOTH attempt #1 and enrichment retry attempt #2.
    llm_patch = _RecordingLLM(
        [
            {"content": json.dumps({"action": "http", "method": "POST", "path": "/api/upload"})},
            {
                "content": json.dumps(
                    {
                        "action": "verdict",
                        "verdict": "report_incomplete",
                        "evidence_summary": "Need parameter name",
                        "missing_info": ["filename field"],
                    }
                )
            },
            # Enrichment call
            {
                "content": json.dumps(
                    {
                        "poc_script": "POST /api/upload with filename=../x",
                        "reproduction_steps": ["Send multipart upload with filename=../x"],
                        "expected_observation": "Filename rejected or sanitized",
                    }
                )
            },
            # Attempt #2
            {"content": json.dumps({"action": "http", "method": "POST", "path": "/api/upload"})},
            {
                "content": json.dumps(
                    {
                        "action": "verdict",
                        "verdict": "unreproducible_likely_fp",
                        "evidence_summary": "HTTP 422 invalid filename blocked Stage-1 upload",
                    }
                )
            },
        ]
    )
    res_patch = await run_blind_reproduction_for_finding(
        finding,
        transport=tr,
        llm_service=llm_patch,
        config=cfg,
        project_root=tmp_path,
        patch_verify_mode=True,
    )
    assert res_patch.verdict == "unreproducible_likely_fp"
    assert res_patch.attempts == 2
    assert res_patch.enrichment_used is True
    # Calls 0 & 1 are attempt #1; call 2 is enrichment; calls 3 & 4 are attempt #2.
    assert _PATCH_VERIFY_MODE_RULE in llm_patch.system_prompts[0]
    assert _PATCH_VERIFY_MODE_RULE in llm_patch.system_prompts[1]
    assert "PATCH VERIFICATION MODE:" not in llm_patch.system_prompts[2]
    assert _PATCH_VERIFY_MODE_RULE in llm_patch.system_prompts[3]
    assert _PATCH_VERIFY_MODE_RULE in llm_patch.system_prompts[4]


def test_validate_live_repro_verdict_guards_preserved() -> None:
    # No valid HTTP responses -> env_error
    assert (
        validate_live_repro_verdict(
            "unreproducible_likely_fp",
            [{"status_code": 0, "error": "connection refused"}],
            "Server unreachable",
        )[0]
        == "env_error"
    )
    # Empty summary -> report_incomplete
    assert (
        validate_live_repro_verdict(
            "unreproducible_likely_fp",
            [{"status_code": 422, "body_preview": '{"error":"bad filename"}', "error": None}],
            "   ",
        )[0]
        == "report_incomplete"
    )
    # Valid 400/403/422 + concrete summary -> accepted
    for code in (400, 403, 422):
        assert validate_live_repro_verdict(
            "unreproducible_likely_fp",
            [{"status_code": code, "body_preview": '{"error":"blocked"}', "error": None}],
            f"HTTP {code} blocked exploit payload",
        ) == ("unreproducible_likely_fp", None)
    # Bare 200 live_reproduced -> still downgraded
    assert (
        validate_live_repro_verdict(
            "live_reproduced",
            [{"status_code": 200, "body_preview": '{"status":"ok"}', "error": None}],
            "HTTP 200 confirmed exploit",
        )[0]
        == "report_incomplete"
    )
    # Single 401/404/500 cannot substantiate live_reproduced
    for code in (401, 404, 500):
        assert (
            validate_live_repro_verdict(
                "live_reproduced",
                [{"status_code": code, "body_preview": "error", "error": None}],
                f"HTTP {code} proved vulnerability",
            )[0]
            == "report_incomplete"
        )
