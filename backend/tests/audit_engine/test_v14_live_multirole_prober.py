"""Unit and loopback HTTP tests for ShadowLens v14 live multi-role authz prober & deployer extensions."""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import re
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest
from docker.errors import NotFound

from app.services.audit_engine.blind_reproducer import ExternalStagingHttpTransport
from app.services.audit_engine.framework_truth import ConfigFact, FrameworkTruthTable
from app.services.audit_engine.live_authz_prober import (
    MultiRoleSessionJar,
    _classify_response_guard,
    probe_live_authz_matrix,
)
from app.services.audit_engine.sandbox.live_stack_deployer import (
    DEFAULT_BASE_SANDBOX_IMAGE,
    DEFAULT_BUILDER_SANDBOX_IMAGE,
    DEFAULT_JVM_GO_SANDBOX_IMAGE,
    MANAGED_GO_DEPS_VOLUME,
    MANAGED_M2_CACHE_VOLUME,
    MANAGED_NODE_DEPS_VOLUME,
    MANAGED_PY_DEPS_VOLUME,
    ManagedLiveStack,
    StackBlueprint,
    StackDependencyError,
    detect_stack_blueprint,
    provision_multirole_sessions,
)


def _fake_jwt(tag: str) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    pay = base64.urlsafe_b64encode(json.dumps({"sub": tag}).encode()).decode().rstrip("=")
    sig = f"sig_{tag}_9f8e7d6c5b4a3210"
    return f"{hdr}.{pay}.{sig}"


def _build_jar_with_secrets() -> tuple[MultiRoleSessionJar, list[str]]:
    admin_jwt = _fake_jwt("admin_role")
    user_a_jwt = _fake_jwt("user_a_role")
    user_b_jwt = _fake_jwt("user_b_role")
    admin_cookie = "adm_sess_super_secret_98765"
    user_a_cookie = "ua_sess_super_secret_11111"
    user_b_cookie = "ub_sess_super_secret_22222"
    raw_password = "EphemPassword!SuperSecret42"

    jar = MultiRoleSessionJar()
    jar.set_session(
        "user_b",
        headers={"Authorization": f"Bearer {user_b_jwt}"},
        cookies={"JSESSIONID": user_b_cookie},
        user_id="2002",
        username="bob_user",
    )
    jar.set_session(
        "admin",
        headers={"Authorization": f"Bearer {admin_jwt}"},
        cookies={"JSESSIONID": admin_cookie},
        user_id="1000",
        username="root_admin",
    )
    jar.set_session(
        "user_a",
        headers={"Authorization": f"Bearer {user_a_jwt}"},
        cookies={"JSESSIONID": user_a_cookie},
        user_id="1001",
        username="alice_user",
    )
    jar.add_redaction_secret(raw_password)
    secrets = [
        admin_jwt,
        user_a_jwt,
        user_b_jwt,
        admin_cookie,
        user_a_cookie,
        user_b_cookie,
        raw_password,
    ]
    return jar, secrets


# ---------------------------------------------------------------------------
# 1. MultiRoleSessionJar & Redaction Tests
# ---------------------------------------------------------------------------


def test_session_jar_ordering_accessors_and_strict_redaction():
    jar, raw_secrets = _build_jar_with_secrets()
    assert jar.available_roles() == ["user_a", "user_b", "admin"]
    assert jar.get_session("user_a")["user_id"] == "1001"
    assert jar.get_session("missing") is None
    assert "Authorization" in jar.as_headers("admin")
    assert "JSESSIONID" in jar.as_cookies("user_b")
    assert jar.as_headers("unauth") == {}
    assert jar.as_cookies("unauth") == {}

    tracked = jar.secret_values()
    for secret in raw_secrets:
        assert secret in tracked

    public_json = json.dumps(jar.to_public_dict())
    repr_text = repr(jar)
    for secret in raw_secrets:
        assert secret not in public_json
        assert secret not in repr_text
    assert "bob_user" not in public_json
    assert "alice_user" not in public_json
    pub = jar.to_public_dict()
    assert pub["roles"] == ["user_a", "user_b", "admin"]
    assert pub["sessions"]["admin"]["header_names"] == ["Authorization"]
    assert pub["sessions"]["admin"]["cookie_names"] == ["JSESSIONID"]
    assert pub["sessions"]["admin"]["has_user_id"] is True
    assert pub["sessions"]["admin"]["has_username"] is True


def test_session_jar_rejects_invalid_role_and_crlf():
    jar = MultiRoleSessionJar()
    with pytest.raises(ValueError, match="Invalid role"):
        jar.set_session("bad role/name")
    with pytest.raises(ValueError, match="Control character"):
        jar.set_session("user_a", headers={"X-Test": "ok\r\nInjected: 1"})
    with pytest.raises(ValueError, match="Control character"):
        jar.set_session("user_a", cookies={"sid": "abc\x00def"})


# ---------------------------------------------------------------------------
# 2. probe_live_authz_matrix Verdict & Transport Compatibility Tests
# ---------------------------------------------------------------------------


def _role_from_headers(headers: dict[str, str] | None, jar: MultiRoleSessionJar) -> str:
    auth = (headers or {}).get("Authorization", "")
    for role in ("admin", "user_a", "user_b"):
        if auth and auth == jar.as_headers(role).get("Authorization"):
            return role
    return "unauth"


def test_probe_live_authz_matrix_all_verdicts_and_secret_scrubbing():
    jar, raw_secrets = _build_jar_with_secrets()
    raw_password = raw_secrets[-1]

    class _SyncTransport:
        def __init__(self) -> None:
            self.calls: list[tuple[str, str, str, Any]] = []

        def request(
            self,
            method: str,
            path: str,
            *,
            headers: dict[str, str] | None = None,
            cookies: dict[str, str] | None = None,
            json_body: Any = None,
        ) -> dict[str, Any]:
            role = _role_from_headers(headers, jar)
            self.calls.append((method, path, role, json_body))
            if path == "/api/public/leak":
                # Deliberately echo secrets & password to prove redaction scrubs everything!
                return {
                    "status_code": 200,
                    "headers": {"Content-Type": "application/json"},
                    "set_cookies": ["leak_cookie=secret_setcookie_value_999; Path=/; HttpOnly"],
                    "body_preview": json.dumps(
                        {
                            "items": ["secret_record"],
                            "password": raw_password,
                            "token": raw_secrets[0],
                            "cookie_echo": raw_secrets[4],
                        }
                    ),
                }
            if path == "/api/admin/export":
                if role == "unauth":
                    return {"status_code": 401, "headers": {}, "body_preview": '{"msg":"login"}'}
                return {
                    "status_code": 200,
                    "headers": {"Content-Type": "application/json"},
                    "body_preview": json.dumps({"export": ["all_users"], "count": 42}),
                }
            if path == "/api/admin/strict":
                if role == "unauth":
                    return {
                        "status_code": 302,
                        "headers": {"Location": "/login?next=/api/admin/strict"},
                        "body_preview": "",
                    }
                if role in {"user_a", "user_b"}:
                    return {"status_code": 403, "headers": {}, "body_preview": "forbidden"}
                return {
                    "status_code": 200,
                    "headers": {"Content-Type": "application/json"},
                    "body_preview": json.dumps({"settings": {"mode": "strict"}}),
                }
            if path == "/system/user/list":
                # RuoYi-style HTTP 200 JSON auth error codes!
                if role == "unauth":
                    return {
                        "status_code": 200,
                        "headers": {"Content-Type": "application/json"},
                        "body_preview": json.dumps(
                            {"code": 401, "msg": "认证失败，无法访问系统资源"}
                        ),
                    }
                if role in {"user_a", "user_b"}:
                    return {
                        "status_code": 200,
                        "headers": {"Content-Type": "application/json"},
                        "body_preview": json.dumps(
                            {"code": 403, "msg": "没有权限，请联系管理员授权"}
                        ),
                    }
                return {
                    "status_code": 200,
                    "headers": {"Content-Type": "application/json"},
                    "body_preview": json.dumps({"code": 200, "rows": [{"userId": 1}]}),
                }
            if path == "/api/orders/1001":
                if role == "unauth":
                    return {"status_code": 401, "headers": {}, "body_preview": ""}
                return {
                    "status_code": 200,
                    "headers": {"Content-Type": "application/json"},
                    "body_preview": json.dumps({"id": 1001, "owner": "alice_user", "total": 199}),
                }
            if path == "/api/profile/1001":
                # Properly isolated: returns 403 to user_b
                if role == "unauth":
                    return {"status_code": 401, "headers": {}, "body_preview": ""}
                if role == "user_b":
                    return {"status_code": 403, "headers": {}, "body_preview": ""}
                return {
                    "status_code": 200,
                    "headers": {"Content-Type": "application/json"},
                    "body_preview": json.dumps({"id": 1001, "owner": "alice_user"}),
                }
            if path == "/api/me/1001":
                # Properly scoped to caller session (user_b gets user_b's own data, NOT IDOR!)
                if role == "unauth":
                    return {"status_code": 401, "headers": {}, "body_preview": ""}
                if role == "user_b":
                    return {
                        "status_code": 200,
                        "headers": {"Content-Type": "application/json"},
                        "body_preview": json.dumps({"id": 2002, "owner": "bob_user"}),
                    }
                return {
                    "status_code": 200,
                    "headers": {"Content-Type": "application/json"},
                    "body_preview": json.dumps({"id": 1001, "owner": "alice_user"}),
                }
            if path == "/health":
                return {"status_code": 200, "headers": {}, "body_preview": '{"status":"ok"}'}
            if path == "/html/protected":
                if role == "unauth":
                    return {
                        "status_code": 200,
                        "headers": {"Content-Type": "text/html"},
                        "body_preview": '<html><body><h1>Sign in</h1><input type="password" name="pw"></body></html>',
                    }
                return {
                    "status_code": 200,
                    "headers": {"Content-Type": "application/json"},
                    "body_preview": '{"dashboard":"secret"}',
                }
            if path == "/api/hidden":
                if role == "unauth":
                    return {"status_code": 404, "headers": {}, "body_preview": "not found"}
                return {"status_code": 200, "headers": {}, "body_preview": '{"secret":true}'}
            if path == "/api/missing":
                return {"status_code": 404, "headers": {}, "body_preview": "not found"}
            if path == "/":
                return {
                    "status_code": 200,
                    "headers": {"Content-Type": "text/html"},
                    "body_preview": "<h1>Welcome</h1>",
                }
            return {"status_code": 500, "headers": {}, "body_preview": "unexpected"}

    route_matrix = {
        "routes": [
            {
                "method": "GET",
                "path": "/api/public/leak",
                "guard_status": "missing_guard",
                "risk_score": 90,
            },
            {
                "method": "GET",
                "path": "/api/admin/export",
                "guard_status": "explicit_authz",
                "guards": ["@PreAuthorize(\"hasRole('ADMIN')\")"],
            },
            {
                "method": "GET",
                "path": "/api/admin/strict",
                "guard_status": "explicit_authz",
                "guards": ["require_admin"],
            },
            {
                "method": "GET",
                "path": "/system/user/list",
                "guard_status": "explicit_authz",
                "guards": ['@RequiresPermissions("system:user:list")'],
            },
            {"method": "GET", "path": "/api/orders/{id}", "guard_status": "authenticated_only"},
            {"method": "GET", "path": "/api/profile/{id}", "guard_status": "authenticated_only"},
            {"method": "GET", "path": "/api/me/{id}", "guard_status": "authenticated_only"},
            {"method": "GET", "path": "/health", "guard_status": "public_declared"},
            {"method": "GET", "path": "/html/protected", "guard_status": "authenticated_only"},
            {"method": "GET", "path": "/api/hidden", "guard_status": "authenticated_only"},
            {"method": "GET", "path": "/api/missing", "guard_status": "unknown"},
            {"method": "GET", "path": "/", "guard_status": "unknown"},
            {"method": "POST", "path": "/api/orders/create", "guard_status": "missing_guard"},
            {"method": "DELETE", "path": "/api/orders/999", "guard_status": "missing_guard"},
            # Duplicate route should be deduped.
            {"method": "GET", "path": "/health", "guard_status": "public_declared"},
        ]
    }
    transport = _SyncTransport()
    result = probe_live_authz_matrix(route_matrix, transport, jar, allow_mutations=False)

    assert result["mutations_allowed"] is False
    assert result["routes_probed"] == 12
    # Confirm mutations were NEVER sent.
    assert all(m == "GET" for m, _, _, _ in transport.calls)

    by_path = {
        rec["path"]: rec
        for rec in (
            result["findings"]
            + result["guarded_routes"]
            + result["skipped_routes"]
            + result["inconclusive_routes"]
        )
    }
    assert by_path["/api/public/leak"]["verdict"] == "confirmed_unauth_exposure"
    assert by_path["/api/admin/export"]["verdict"] == "confirmed_vertical_privesc"
    assert by_path["/api/orders/{id}"]["verdict"] == "confirmed_horizontal_idor"
    assert by_path["/api/admin/strict"]["verdict"] == "confirmed_guarded"
    assert by_path["/system/user/list"]["verdict"] == "confirmed_guarded"
    assert by_path["/api/profile/{id}"]["verdict"] == "confirmed_guarded"
    assert by_path["/api/me/{id}"]["verdict"] == "confirmed_guarded"
    assert by_path["/health"]["verdict"] == "confirmed_guarded"
    assert by_path["/html/protected"]["verdict"] == "confirmed_guarded"
    assert by_path["/api/hidden"]["verdict"] == "confirmed_guarded"
    assert by_path["/api/missing"]["verdict"] == "inconclusive"
    assert by_path["/"]["verdict"] == "inconclusive"
    assert by_path["/api/orders/create"]["verdict"] == "skipped_mutation_readonly"
    assert by_path["/api/orders/999"]["verdict"] == "skipped_mutation_readonly"

    assert result["summary"]["confirmed_unauth_exposure"] == 1
    assert result["summary"]["confirmed_vertical_privesc"] == 1
    assert result["summary"]["confirmed_horizontal_idor"] == 1
    assert result["summary"]["skipped_mutation_readonly"] == 2
    assert result["summary"]["findings_count"] == 3

    # Verify strict secret redaction across entire returned payload!
    dumped = json.dumps(result, ensure_ascii=False)
    for secret in raw_secrets:
        assert secret not in dumped, f"Leaked secret in result: {secret[:8]}"
    assert "secret_setcookie_value_999" not in dumped
    assert "Bearer " not in dumped


def test_probe_live_authz_matrix_ruoyi_json_500_no_permission_and_mutations_allowed():
    jar, raw_secrets = _build_jar_with_secrets()
    seen_bodies: list[tuple[str, Any]] = []

    class _AsyncProbeTransport:
        async def probe_http(
            self,
            method: str,
            path: str,
            headers: dict[str, str] | None = None,
            params: dict[str, Any] | None = None,
            body: Any = None,
            cookies: dict[str, str] | None = None,
            timeout: float = 10.0,
        ) -> dict[str, Any]:
            role = _role_from_headers(headers, jar)
            seen_bodies.append((method, body))
            if path == "/system/dept/add":
                if role == "unauth":
                    return {
                        "status_code": 200,
                        "headers": {},
                        "body_preview": '{"code":301,"msg":"用户未登录"}',
                    }
                if role in {"user_a", "user_b"}:
                    return {
                        "status_code": 200,
                        "headers": {},
                        "body_preview": '{"code":500,"msg":"没有权限，请联系管理员授权"}',
                    }
                return {
                    "status_code": 200,
                    "headers": {},
                    "body_preview": '{"code":0,"msg":"操作成功"}',
                }
            return {"status_code": 200, "headers": {}, "body_preview": '{"ok":true}'}

    result = probe_live_authz_matrix(
        [{"method": "POST", "path": "/system/dept/add", "guard_status": "explicit_authz"}],
        _AsyncProbeTransport(),
        jar,
        allow_mutations=True,
    )
    assert result["mutations_allowed"] is True
    assert result["summary"]["confirmed_guarded"] == 1
    assert any(
        m == "POST" and isinstance(b, dict) and b.get("_shadowlens_canary") == "noop"
        for m, b in seen_bodies
    )
    dumped = json.dumps(result, ensure_ascii=False)
    for secret in raw_secrets:
        assert secret not in dumped


def test_classify_response_guard_and_probe_html_403_page_controls():
    ruoyi_unauth_html = (
        '<!DOCTYPE html>\r\n<html lang="zh">\r\n<head>\r\n'
        "    <title>RuoYi - 403</title>\r\n</head>\r\n"
        '<body class="gray-bg">\r\n'
        '    <div class="middle-box text-center">\r\n'
        "        <h1>403</h1>\r\n"
        '        <h3 class="font-bold">您没有访问权限！</h3>\r\n'
        '        <div class="error-desc">对不起，您没有访问权限，请不要进行非法操作！</div>\r\n'
        "    </div>\r\n</body>\r\n</html>"
    )
    # Positive controls: HTTP 200 HTML 403 / unauth error pages.
    assert _classify_response_guard(
        {
            "status_code": 200,
            "headers": {"Content-Type": "text/html;charset=UTF-8"},
            "body_preview": ruoyi_unauth_html,
        }
    ) == (True, "html_forbidden_page")
    assert _classify_response_guard(
        {
            "status_code": 200,
            "headers": {},
            "body_preview": "<html><body><h1>403 Forbidden</h1></body></html>",
        }
    ) == (True, "html_forbidden_page")
    assert _classify_response_guard(
        {
            "status_code": 200,
            "headers": {"Content-Type": "text/html"},
            "body_preview": "<html><body><div>Access Denied</div></body></html>",
        }
    ) == (True, "html_forbidden_page")
    assert _classify_response_guard(
        {
            "status_code": 200,
            "headers": {"Content-Type": "text/html"},
            "body_preview": "<html><body><p>Permission Denied.</p></body></html>",
        }
    ) == (True, "html_forbidden_page")
    assert _classify_response_guard(
        {
            "status_code": 200,
            "headers": {"Content-Type": "text/html"},
            "body_preview": "<html><body><p>Unauthorized</p></body></html>",
        }
    ) == (True, "html_forbidden_page")
    assert _classify_response_guard(
        {
            "status_code": 200,
            "headers": {"Content-Type": "text/html"},
            "body_preview": "<div>Template error/unauth rendered</div>",
        }
    ) == (True, "html_forbidden_page")
    assert _classify_response_guard(
        {
            "status_code": 200,
            "headers": {"Content-Type": "text/html"},
            "body_preview": "<html><body><div>无访问权限</div></body></html>",
        }
    ) == (True, "html_forbidden_page")

    # Negative controls: normal HTML docs/pages and JSON payloads must NOT be guarded.
    assert _classify_response_guard(
        {
            "status_code": 200,
            "headers": {"Content-Type": "text/html"},
            "body_preview": (
                "<!DOCTYPE html><html><head><title>API Docs</title></head>"
                "<body><h1>API Docs</h1><p>This endpoint returns forbidden when role lacks admin.</p>"
                "<p>If you see Access Denied in logs, check your role mapping.</p>"
                "<span>forbidden</span></body></html>"
            ),
        }
    ) == (False, None)
    assert _classify_response_guard(
        {
            "status_code": 200,
            "headers": {"Content-Type": "text/html"},
            "body_preview": '<html><body><pre>{"user": "admin"}</pre></body></html>',
        }
    ) == (False, None)
    assert _classify_response_guard(
        {
            "status_code": 200,
            "headers": {"Content-Type": "application/json"},
            "body_preview": '{"user": "admin", "note": "您没有访问权限 is documented here"}',
        }
    ) == (False, None)
    assert _classify_response_guard(
        {
            "status_code": 200,
            "headers": {"Content-Type": "text/html"},
            "body_preview": '{"user": "admin", "note": "error/unauth"}',
        }
    ) == (False, None)

    # End-to-end matrix check: RuoYi HTML 403 -> confirmed_guarded, real data -> confirmed_vertical_privesc.
    jar, raw_secrets = _build_jar_with_secrets()

    def _transport(method, path, *, headers=None, cookies=None, json_body=None):
        role = _role_from_headers(headers, jar)
        if role == "unauth":
            return {"status_code": 302, "headers": {"Location": "/login"}, "body_preview": ""}
        if path == "/system/user/list":
            if role in {"user_a", "user_b"}:
                return {
                    "status_code": 200,
                    "headers": {"Content-Type": "text/html;charset=UTF-8"},
                    "body_preview": ruoyi_unauth_html,
                }
            return {
                "status_code": 200,
                "headers": {"Content-Type": "application/json"},
                "body_preview": '{"code":0,"rows":[{"user":"admin"}]}',
            }
        if path == "/system/config/leak":
            return {
                "status_code": 200,
                "headers": {"Content-Type": "application/json"},
                "body_preview": '{"user":"admin","note":"forbidden docs"}',
            }
        return {"status_code": 404, "headers": {}, "body_preview": ""}

    res = probe_live_authz_matrix(
        [
            {"method": "POST", "path": "/system/user/list", "guard_status": "explicit_authz"},
            {"method": "GET", "path": "/system/config/leak", "guard_status": "authenticated_only"},
        ],
        _transport,
        jar,
        allow_mutations=True,
    )
    assert res["summary"]["confirmed_guarded"] == 1
    assert res["summary"]["confirmed_vertical_privesc"] == 1
    assert res["guarded_routes"][0]["path"] == "/system/user/list"
    assert res["guarded_routes"][0]["evidence"][1]["guard_reason"] == "html_forbidden_page"
    assert res["findings"][0]["path"] == "/system/config/leak"
    dumped = json.dumps(res, ensure_ascii=False)
    for secret in raw_secrets:
        assert secret not in dumped


async def test_probe_live_authz_matrix_async_transport_inside_running_loop_and_external_staging_readonly():
    jar, _ = _build_jar_with_secrets()

    async def _async_callable(method, path, *, headers=None, cookies=None, json_body=None):
        if method != "GET":
            return {"status_code": 200, "headers": {}, "body_preview": '{"mutated":true}'}
        return {"status_code": 401, "headers": {}, "body_preview": "unauthorized"}

    res = probe_live_authz_matrix(
        [{"method": "GET", "path": "/api/secret", "guard_status": "authenticated_only"}],
        _async_callable,
        jar,
        max_routes=5,
    )
    assert res["summary"]["confirmed_guarded"] == 1

    # Even if allow_mutations=True, ExternalStagingHttpTransport must stay strictly read-only.
    ext = ExternalStagingHttpTransport(
        "https://staging.example.com",
        resolver=lambda *_a, **_kw: [(2, 1, 6, "", ("93.184.216.34", 443))],
    )
    called_ext = False

    async def _boom(**_kw):
        nonlocal called_ext
        called_ext = True
        return {"status_code": 200, "headers": {}, "body_preview": "{}"}

    ext.probe_http = _boom  # type: ignore[method-assign]
    ext_res = probe_live_authz_matrix(
        [{"method": "DELETE", "path": "/api/users/1"}],
        ext,
        jar,
        allow_mutations=True,
    )
    assert ext_res["mutations_allowed"] is False
    assert ext_res["summary"]["skipped_mutation_readonly"] == 1
    assert called_ext is False


def test_probe_live_authz_matrix_real_loopback_http():
    jar = MultiRoleSessionJar()
    tok_a = "tok_alice_loopback_secret_12345"
    tok_b = "tok_bob_loopback_secret_67890"
    jar.set_session(
        "user_a", headers={"Authorization": f"Bearer {tok_a}"}, user_id="101", username="alice"
    )
    jar.set_session(
        "user_b", headers={"Authorization": f"Bearer {tok_b}"}, user_id="202", username="bob"
    )

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            auth = self.headers.get("Authorization", "")
            if self.path == "/api/items/101":
                if not auth:
                    self.send_response(401)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"id":101,"owner":"alice","secret_note":"only-alice"}')
                return
            self.send_response(404)
            self.end_headers()

    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        import urllib.error
        import urllib.request

        def _http_call(method, path, *, headers=None, cookies=None, json_body=None):
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}{path}",
                headers=headers or {},
                method=method,
            )
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return {
                        "status_code": resp.status,
                        "headers": dict(resp.headers.items()),
                        "body_preview": resp.read().decode("utf-8"),
                    }
            except urllib.error.HTTPError as exc:
                return {
                    "status_code": exc.code,
                    "headers": dict(exc.headers.items()) if exc.headers else {},
                    "body_preview": exc.read().decode("utf-8"),
                }

        res = probe_live_authz_matrix(
            [{"method": "GET", "path": "/api/items/{id}", "guard_status": "authenticated_only"}],
            _http_call,
            jar,
        )
        assert res["summary"]["confirmed_horizontal_idor"] == 1
        dumped = json.dumps(res)
        assert tok_a not in dumped
        assert tok_b not in dumped
    finally:
        server.shutdown()
        server.server_close()


def test_probe_live_authz_matrix_respects_max_routes():
    routes = [{"method": "GET", "path": f"/api/r/{i}"} for i in range(10)]
    calls = 0

    def _call(method, path, **_kw):
        nonlocal calls
        calls += 1
        return {"status_code": 401, "headers": {}, "body_preview": ""}

    res = probe_live_authz_matrix(routes, _call, MultiRoleSessionJar(), max_routes=3)
    assert res["routes_probed"] == 3
    assert res["summary"]["total_routes_input"] == 10
    assert res["summary"]["routes_evaluated"] == 3
    assert calls == 3


# ---------------------------------------------------------------------------
# 3. Non-Invasive Isolated Runtime Config Injection Tests
# ---------------------------------------------------------------------------


def _make_mock_docker_client():
    client = MagicMock()
    created_calls: list[dict[str, Any]] = []
    mock_net = MagicMock()
    mock_net.name = "shadowlens-net-test"
    client.networks.create.return_value = mock_net
    client.volumes.create.side_effect = lambda name, labels: SimpleNamespace(
        name=name, remove=MagicMock()
    )
    client.volumes.get.side_effect = None

    def _create_container(**kwargs):
        created_calls.append(kwargs)
        c = MagicMock()
        c.name = kwargs["name"]
        c.attrs = {
            "Config": {"Labels": kwargs.get("labels") or {}},
            "NetworkSettings": {"Networks": {}},
        }
        c.put_archive.return_value = True
        c.status = "running"
        return c

    client.containers.create.side_effect = _create_container
    return client, created_calls


def test_ruoyi_captcha_disabled_jvm_flag_injected_without_mutating_repo(tmp_path: Path):
    repo = tmp_path / "ruoyi-app"
    cfg_dir = repo / "ruoyi-admin" / "src" / "main" / "resources"
    cfg_dir.mkdir(parents=True)
    yml = cfg_dir / "application.yml"
    original_yml = "ruoyi:\n  name: RuoYi\nshiro:\n  user:\n    captchaEnabled: true\n"
    yml.write_text(original_yml, encoding="utf-8")
    (repo / "pom.xml").write_text(
        "<project><groupId>com.ruoyi</groupId></project>", encoding="utf-8"
    )
    jar_file = tmp_path / "app.jar"
    jar_file.write_bytes(b"PK\x03\x04fakejar")

    truth = FrameworkTruthTable(
        frameworks=["shiro", "spring_boot"],
        config_facts=[
            ConfigFact(
                key="shiro.user.captchaEnabled",
                value_masked="true",
                value_hash="abc",
                is_secret=False,
                file_path="application.yml",
                line_start=5,
                framework="shiro",
                raw_bool=True,
            )
        ],
    )
    bp = detect_stack_blueprint(repo, framework_truth=truth)
    assert bp is not None
    assert "-Dshiro.user.captchaEnabled=false" in bp.runtime_jvm_args
    assert "-Dshiro.captchaEnabled=false" not in bp.runtime_jvm_args

    client, created = _make_mock_docker_client()
    stack = ManagedLiveStack(
        bp,
        repo,
        task_id="task-v14-ruoyi",
        stack_id="v14-ry",
        client=client,
        prebuilt_jar_path=jar_file,
    )
    stack._create_internal_network(client)
    stack._start_java_app(client)

    app_call = next(c for c in created if c["name"].endswith("-app"))
    cmd = app_call["command"]
    assert "-Dshiro.user.captchaEnabled=false" in cmd
    # Must appear BEFORE -jar so JVM treats it as a system property.
    assert cmd.index("-Dshiro.user.captchaEnabled=false") < cmd.index("-jar")
    # Preserve all Docker hardening invariants.
    assert app_call["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in app_call["security_opt"]
    assert app_call["read_only"] is True
    assert app_call["tmpfs"]["/home/ruoyi/logs"] == "rw,nosuid,nodev,mode=1777,size=64m"
    # Repo file strictly untouched!
    assert yml.read_text(encoding="utf-8") == original_yml

    # Also verify task-scoped Maven cache naming & no --mysql-native-password=ON in MySQL sidecar.
    expected_digest = hashlib.sha256(b"task-v14-ruoyi").hexdigest()[:16]
    assert stack._managed_m2_cache_volume_name() == f"{MANAGED_M2_CACHE_VOLUME}-{expected_digest}"


def test_java_truth_table_captcha_false_does_not_inject_flag(tmp_path: Path):
    repo = tmp_path / "java-app"
    repo.mkdir()
    (repo / "pom.xml").write_text(
        "<project><artifactId>demo</artifactId></project>", encoding="utf-8"
    )
    truth = {
        "frameworks": ["shiro"],
        "config_facts": [
            {
                "key": "shiro.captchaEnabled",
                "raw_bool": False,
                "value_masked": "false",
                "framework": "shiro",
            }
        ],
    }
    bp = detect_stack_blueprint(repo, framework_truth=truth)
    assert bp is not None
    assert "-Dshiro.captchaEnabled=false" not in bp.runtime_jvm_args
    assert "-Dshiro.user.captchaEnabled=false" not in bp.runtime_jvm_args


def test_python_django_fastapi_node_go_runtime_overrides_and_extra_env_precedence(tmp_path: Path):
    repo = tmp_path / "app"
    repo.mkdir()
    client, created = _make_mock_docker_client()

    # Django
    dj_bp = StackBlueprint(
        language="python", framework="django", run_cmd=["python3", "manage.py", "runserver"]
    )
    dj_truth = {
        "frameworks": ["django"],
        "feature_flags": {"captcha.enabled": {"enabled": True, "framework": "django"}},
    }
    dj_stack = ManagedLiveStack(
        dj_bp,
        repo,
        task_id="t-dj",
        stack_id="s-dj",
        client=client,
        framework_truth=dj_truth,
        extra_env={"CAPTCHA_TEST_MODE": "custom"},
    )
    dj_stack._create_internal_network(client)
    dj_stack._upload_project_source = MagicMock()  # type: ignore[method-assign]
    dj_stack._start_python_app(client)
    dj_env = created[-1]["environment"]
    assert dj_env["DJANGO_ALLOWED_HOSTS"] == "*"
    assert dj_env["DJANGO_CAPTCHA_ENABLED"] == "0"
    assert dj_env["CAPTCHA_TEST_MODE"] == "custom"  # explicit extra_env wins

    # FastAPI, Express/Node, Go
    for bp, fw, expected_key in [
        (StackBlueprint(language="python", framework="fastapi"), "fastapi", "CAPTCHA_ENABLED"),
        (StackBlueprint(language="node", framework="express"), "express", "CAPTCHA_ENABLED"),
        (StackBlueprint(language="go", framework="gin"), "gin", "CAPTCHA_ENABLED"),
    ]:
        s = ManagedLiveStack(
            bp,
            repo,
            task_id=f"t-{fw}",
            stack_id=f"s-{fw}",
            client=client,
            framework_truth={
                "frameworks": [fw],
                "feature_flags": {"captchaEnabled": {"enabled": True, "framework": fw}},
            },
        )
        assert s._runtime_env_overrides[expected_key] == "false"


# ---------------------------------------------------------------------------
# 4. provision_multirole_sessions Tests (MySQL seeding, HTTP bootstrap, safety)
# ---------------------------------------------------------------------------


def test_provision_multirole_sessions_ruoyi_mysql_seed_uses_demux_and_hides_secrets(tmp_path: Path):
    mysql_c = MagicMock()
    mysql_c.attrs = {
        "Config": {"Labels": {"shadowlens.managed": "true", "shadowlens.role": "mysql"}},
    }
    exec_calls: list[dict[str, Any]] = []
    executed_sql: list[str] = []
    seeded_users: dict[str, tuple[str, str, str]] = {}  # username -> (pw_hash, salt, role_id)
    role_assignments: list[tuple[str, str]] = []
    next_uid = 100
    lowpriv_rid = "105"

    def _exec_run(cmd, **kwargs):
        nonlocal next_uid
        exec_calls.append({"cmd": cmd, **kwargs})
        assert kwargs.get("demux") is True
        env = kwargs.get("environment") or {}
        sql = base64.b64decode(env["SL_SQL_B64"]).decode("utf-8")
        executed_sql.append(sql)
        if sql.startswith("SHOW TABLES"):
            return SimpleNamespace(
                exit_code=0,
                output=(b"sys_user\nsys_user_role\nsys_role\nsys_role_menu\nsys_menu\n", b""),
            )
        if "SELECT role_id, role_key" in sql:
            return SimpleNamespace(exit_code=0, output=(b"1\tadmin\n2\tcommon\n", b""))
        if sql.startswith("SELECT COUNT(*) FROM sys_role_menu WHERE role_id = 1;"):
            return SimpleNamespace(exit_code=0, output=(b"0\n", b""))
        if sql.startswith("INSERT IGNORE INTO sys_role_menu (role_id, menu_id)"):
            return SimpleNamespace(exit_code=0, output=(b"", b""))
        if sql.startswith("INSERT INTO sys_role "):
            assert "'5'" in sql  # self-only data_scope
            return SimpleNamespace(exit_code=0, output=(f"{lowpriv_rid}\n".encode(), b""))
        if "INSERT INTO sys_user " in sql:
            m = re.search(r"VALUES \('([^']+)', '[^']+', '00', '([^']+)', '([^']+)'", sql)
            assert m is not None
            uname, pwh, salt = m.group(1), m.group(2), m.group(3)
            seeded_users[uname] = (pwh, salt, "")
            next_uid += 1
            return SimpleNamespace(exit_code=0, output=(f"{next_uid}\n".encode(), b""))
        if "INSERT INTO sys_user_role" in sql:
            m = re.search(r"VALUES \((\d+), (\d+)\)", sql)
            assert m is not None
            role_assignments.append((m.group(1), m.group(2)))
            return SimpleNamespace(exit_code=0, output=(b"", b""))
        return SimpleNamespace(exit_code=1, output=(b"", b"unexpected sql"))

    mysql_c.exec_run.side_effect = _exec_run

    bp = StackBlueprint(language="java", framework="ruoyi_spring_boot", is_ruoyi=True, db_name="ry")
    stack = SimpleNamespace(
        blueprint=bp,
        _containers=[mysql_c],
        _db_password="db_root_ephemeral_pw_xyz",
    )

    def _probe_sync(method, path, headers=None, body=None, timeout=8.0):
        if method == "POST" and path == "/login" and isinstance(body, str):
            import urllib.parse

            form = urllib.parse.parse_qs(body)
            uname = form.get("username", [""])[0]
            pw = form.get("password", [""])[0]
            # Mirror RuoYi UserConstants USERNAME_MAX_LENGTH=20 / PASSWORD_MAX_LENGTH=20.
            assert 2 <= len(uname) <= 20
            assert 5 <= len(pw) <= 20
            if uname in seeded_users:
                expected_hash, salt, _ = seeded_users[uname]
                actual_hash = hashlib.md5(f"{uname}{pw}{salt}".encode()).hexdigest()
                if actual_hash == expected_hash:
                    return {
                        "status_code": 200,
                        "headers": {"Content-Type": "application/json"},
                        "set_cookies": [f"JSESSIONID=sid_{uname}_secret_999; Path=/; HttpOnly"],
                        "body_preview": '{"code":0,"msg":"操作成功"}',
                        "error": None,
                    }
        return {
            "status_code": 401,
            "headers": {},
            "set_cookies": [],
            "body_preview": "",
            "error": None,
        }

    stack._probe_http_sync = _probe_sync
    jar = provision_multirole_sessions(stack, seed_accounts=True)

    assert jar.available_roles() == ["user_a", "user_b", "admin"]
    assert len(seeded_users) == 3
    # Admin gets all sys_menu grants when role_id=1 has 0 rows (without mutating user_id=1);
    # user_a/user_b get the newly created 0-menu low-privilege role (not broad role_id=2).
    assert any(
        "INSERT IGNORE INTO sys_role_menu (role_id, menu_id) SELECT 1, menu_id FROM sys_menu;" in s
        for s in executed_sql
    )
    assert not any(
        "user_id = 1" in s.lower() or "update sys_user" in s.lower() for s in executed_sql
    )
    assert [rid for _, rid in role_assignments] == ["1", lowpriv_rid, lowpriv_rid]
    # Verify DB password was passed via MYSQL_PWD env, never on CLI argv.
    for call in exec_calls:
        assert "db_root_ephemeral_pw_xyz" not in " ".join(call["cmd"])
        assert call["environment"]["MYSQL_PWD"] == "db_root_ephemeral_pw_xyz"

    # Zero secret leaks in public dict or notes.
    pub_json = json.dumps(jar.to_public_dict(), ensure_ascii=False)
    assert "db_root_ephemeral_pw_xyz" not in pub_json
    for secret in jar.secret_values():
        assert secret not in pub_json
    assert "JSESSIONID" in pub_json


def test_provision_multirole_sessions_http_register_and_login_async_probe():
    users: dict[str, tuple[str, int]] = {}
    uid_seq = 500

    class _AsyncStack:
        blueprint = StackBlueprint(language="python", framework="fastapi")

        async def probe_http(self, method, path, headers=None, body=None, timeout=8.0):
            nonlocal uid_seq
            if method == "POST" and path == "/api/auth/register" and isinstance(body, dict):
                uid_seq += 1
                users[body["username"]] = (body["password"], uid_seq)
                return {
                    "status_code": 201,
                    "headers": {"Content-Type": "application/json"},
                    "set_cookies": [],
                    "body_preview": json.dumps({"id": uid_seq}),
                    "error": None,
                }
            if method == "POST" and path == "/api/auth/login" and isinstance(body, dict):
                entry = users.get(body.get("username", ""))
                if entry and entry[0] == body.get("password"):
                    return {
                        "status_code": 200,
                        "headers": {"Content-Type": "application/json"},
                        "set_cookies": [],
                        "body_preview": json.dumps(
                            {"access_token": _fake_jwt(body["username"]), "user_id": entry[1]}
                        ),
                        "error": None,
                    }
            return {
                "status_code": 401,
                "headers": {},
                "set_cookies": [],
                "body_preview": "",
                "error": None,
            }

    routes = {
        "routes": [
            {"method": "POST", "path": "/api/auth/register"},
            {"method": "POST", "path": "/api/auth/login"},
        ]
    }
    jar = provision_multirole_sessions(_AsyncStack(), route_matrix=routes, seed_accounts=True)
    assert jar.available_roles() == ["user_a", "user_b"]
    assert "admin" in jar.skipped_roles
    assert jar.get_session("user_a")["user_id"] == 501
    assert jar.get_session("user_b")["user_id"] == 502
    pub_json = json.dumps(jar.to_public_dict())
    for secret in jar.secret_values():
        assert secret not in pub_json


def test_provision_multirole_sessions_refuses_db_seed_on_external_staging_and_no_schema():
    mysql_c = MagicMock()
    mysql_c.attrs = {
        "Config": {"Labels": {"shadowlens.managed": "true", "shadowlens.role": "mysql"}}
    }

    ext_stack = SimpleNamespace(
        mode="external_staging",
        blueprint=StackBlueprint(language="java", framework="ruoyi_spring_boot", is_ruoyi=True),
        _containers=[mysql_c],
        _db_password="never_used_password",
        _probe_http_sync=lambda *_a, **_kw: {
            "status_code": 404,
            "headers": {},
            "set_cookies": [],
            "body_preview": "",
            "error": None,
        },
    )
    jar = provision_multirole_sessions(ext_stack, seed_accounts=True)
    mysql_c.exec_run.assert_not_called()
    assert jar.available_roles() == []
    assert any("External staging" in n for n in jar.notes)
    assert set(jar.skipped_roles) == {"admin", "user_a", "user_b"}


# ---------------------------------------------------------------------------
# 5. v14.1 Python Entrypoint Detection & Isolated Dependency Builder Stages
# ---------------------------------------------------------------------------


def test_python_entrypoint_detection_root_package_factory_and_launchers(tmp_path: Path):
    # 1. Root Flask server.py with non-default attr name.
    r1 = tmp_path / "flask_root"
    r1.mkdir()
    (r1 / "requirements.txt").write_text("flask>=3.0\n", encoding="utf-8")
    (r1 / "server.py").write_text(
        "from flask import Flask\napplication = Flask(__name__)\n",
        encoding="utf-8",
    )
    bp1 = detect_stack_blueprint(r1)
    assert bp1 is not None and bp1.framework == "flask"
    assert bp1.run_cmd[:6] == ["python3", "-m", "flask", "--app", "server:application", "run"]

    # 2. 1-level package Flask app (e.g. mypkg/flask_app.py) ignoring tests/app.py & setup.py.
    r2 = tmp_path / "flask_pkg"
    (r2 / "mypkg").mkdir(parents=True)
    (r2 / "tests").mkdir(parents=True)
    (r2 / "requirements.txt").write_text("flask~=2.3\n", encoding="utf-8")
    (r2 / "setup.py").write_text(
        "from flask import Flask\napp = Flask(__name__)\n", encoding="utf-8"
    )
    (r2 / "tests" / "app.py").write_text(
        "from flask import Flask\napp = Flask(__name__)\n", encoding="utf-8"
    )
    (r2 / "mypkg" / "flask_app.py").write_text(
        'from flask import Flask\napp = Flask(__name__, static_url_path="")\n',
        encoding="utf-8",
    )
    bp2 = detect_stack_blueprint(r2)
    assert bp2 is not None and bp2.framework == "flask"
    assert bp2.run_cmd[:6] == ["python3", "-m", "flask", "--app", "mypkg.flask_app", "run"]

    # 3. Root named launcher calling uvicorn.run("svc.api:app", ...).
    r3 = tmp_path / "uvicorn_launcher"
    r3.mkdir()
    (r3 / "requirements.txt").write_text("fastapi\nuvicorn\n", encoding="utf-8")
    (r3 / "run_api.py").write_text(
        'import uvicorn\nif __name__ == "__main__":\n    uvicorn.run("svc.api:app", port=8000)\n',
        encoding="utf-8",
    )
    bp3 = detect_stack_blueprint(r3)
    assert bp3 is not None and bp3.framework == "fastapi"
    assert bp3.run_cmd[:4] == ["python3", "-m", "uvicorn", "svc.api:app"]
    assert "--factory" not in bp3.run_cmd

    # 4. FastAPI create_app() factory without module-level app -> --factory.
    r4 = tmp_path / "fastapi_factory"
    (r4 / "api").mkdir(parents=True)
    (r4 / "requirements.txt").write_text("fastapi\nuvicorn\n", encoding="utf-8")
    (r4 / "api" / "factory.py").write_text(
        "from fastapi import FastAPI\n\ndef create_app():\n    app = FastAPI()\n    return app\n",
        encoding="utf-8",
    )
    bp4 = detect_stack_blueprint(r4)
    assert bp4 is not None and bp4.framework == "fastapi"
    assert bp4.run_cmd[:5] == ["python3", "-m", "uvicorn", "api.factory:create_app", "--factory"]

    # 5. Root wsgi.py with Flask app.run() launcher.
    r5 = tmp_path / "flask_run"
    r5.mkdir()
    (r5 / "requirements.txt").write_text("flask\n", encoding="utf-8")
    (r5 / "wsgi.py").write_text(
        'from mylib import app\nif __name__ == "__main__":\n    app.run(host="0.0.0.0")\n',
        encoding="utf-8",
    )
    bp5 = detect_stack_blueprint(r5)
    assert bp5 is not None and bp5.framework == "flask"
    assert bp5.run_cmd[:6] == ["python3", "-m", "flask", "--app", "wsgi", "run"]

    # 6. Fallback to app.main:app when no entrypoint pattern matches.
    r6 = tmp_path / "fallback"
    r6.mkdir()
    (r6 / "requirements.txt").write_text("fastapi\nuvicorn\n", encoding="utf-8")
    bp6 = detect_stack_blueprint(r6)
    assert bp6 is not None and bp6.run_cmd[:4] == ["python3", "-m", "uvicorn", "app.main:app"]


def _make_builder_mock_docker(*, probe_outputs: dict[str, tuple[int, str]] | None = None):
    client = MagicMock()
    created_containers: list[tuple[dict[str, Any], MagicMock]] = []
    created_volumes: list[tuple[dict[str, Any], MagicMock]] = []
    mock_net = MagicMock()
    mock_net.name = "shadowlens-net-builder"
    client.networks.create.return_value = mock_net
    client.images.get.side_effect = lambda name: SimpleNamespace(id=f"img-{name}")
    client.volumes.get.side_effect = NotFound("missing")

    def _create_vol(*, name: str, labels: dict[str, str]):
        vol = MagicMock()
        vol.name = name
        vol.attrs = {"Name": name, "Labels": dict(labels)}
        created_volumes.append(({"name": name, "labels": dict(labels)}, vol))
        return vol

    client.volumes.create.side_effect = _create_vol

    def _create_ctr(**kwargs):
        role = (kwargs.get("labels") or {}).get("shadowlens.role", "")
        c = MagicMock()
        c.name = kwargs["name"]
        c.attrs = {
            "Config": {"Labels": kwargs.get("labels") or {}},
            "NetworkSettings": {"Networks": {}},
        }
        c.put_archive.return_value = True
        rc, out = (probe_outputs or {}).get(role, (0, "[]"))
        c.wait.return_value = {"StatusCode": rc}
        c.logs.return_value = out.encode("utf-8")
        created_containers.append((kwargs, c))
        return c

    client.containers.create.side_effect = _create_ctr
    return client, created_containers, created_volumes, mock_net


async def test_python_deps_builder_hardening_mount_and_volume_cleanup(tmp_path: Path):
    repo = tmp_path / "py-flask"
    repo.mkdir()
    (repo / "requirements.txt").write_text("Flask~=3.0\n", encoding="utf-8")
    (repo / "app.py").write_text(
        "from flask import Flask\napp = Flask(__name__)\n", encoding="utf-8"
    )
    bp = detect_stack_blueprint(repo)
    assert bp is not None and bp.framework == "flask"

    # Offline mode rejects missing dependency crisply without launching builder.
    off_client, off_ctrs, off_vols, _ = _make_builder_mock_docker(
        probe_outputs={"py-probe": (0, '["flask"]')}
    )
    off_stack = ManagedLiveStack(
        bp, repo, task_id="task-py-off", stack_id="pyoff", client=off_client
    )
    off_stack._create_internal_network(off_client)
    with pytest.raises(StackDependencyError) as exc_info:
        off_stack._start_python_app(off_client)
    assert exc_info.value.reason == "dependency_cache_disabled"
    assert all(kw["labels"]["shadowlens.role"] != "py-deps-build" for kw, _ in off_ctrs)
    assert off_vols == []

    # Builder enabled: installs into task-scoped volume, mounts /deps:ro, cleans up on close().
    client, ctrs, vols, _ = _make_builder_mock_docker(probe_outputs={"py-probe": (0, '["flask"]')})
    stack = ManagedLiveStack(
        bp,
        repo,
        task_id="task-py-build",
        stack_id="pybld",
        client=client,
        allow_dependency_cache=True,
    )
    stack._create_internal_network(client)
    stack._start_python_app(client)

    expected_vol = f"{MANAGED_PY_DEPS_VOLUME}-{hashlib.sha256(b'task-py-build').hexdigest()[:16]}"
    vol_map = {kw["name"]: (kw, v) for kw, v in vols}
    assert expected_vol in vol_map
    assert vol_map[expected_vol][0]["labels"]["shadowlens.managed"] == "true"
    assert vol_map[expected_vol][0]["labels"]["shadowlens.task_id"] == "task-py-build"
    assert vol_map[expected_vol][0]["labels"]["deepaudit.ephemeral"] == "true"

    builder_kw, builder_c = next(
        (kw, c) for kw, c in ctrs if kw["labels"]["shadowlens.role"] == "py-deps-build"
    )
    assert builder_kw["cap_drop"] == ["ALL"]
    assert builder_kw["security_opt"] == ["no-new-privileges:true"]
    assert builder_kw["read_only"] is True
    assert builder_kw["network_mode"] == "bridge"
    assert builder_kw["nano_cpus"] == 2_000_000_000
    assert "--target /deps/pkg -r /src/requirements.txt" in builder_kw["command"][-1]
    builder_c.remove.assert_called_once_with(force=True, v=True)

    app_kw = next(kw for kw, _ in ctrs if kw["labels"]["shadowlens.role"] == "app")
    assert app_kw["network_mode"].startswith("shadowlens-net-")  # attached strictly to internal network
    assert "/deps/pkg" in app_kw["environment"]["PYTHONPATH"]
    deps_mounts = [m for m in app_kw["mounts"] if m["Target"] == "/deps"]
    assert len(deps_mounts) == 1
    assert deps_mounts[0]["Source"] == expected_vol
    assert deps_mounts[0]["ReadOnly"] is True

    # close() deletes the task-scoped py-deps volume cleanly.
    await stack.close()
    vol_map[expected_vol][1].remove.assert_called_once_with(force=True)

    # Probe returns [] (packages already in image) -> NO builder spawned, NO deps volume created.
    noop_client, noop_ctrs, noop_vols, _ = _make_builder_mock_docker(
        probe_outputs={"py-probe": (0, "[]")}
    )
    noop_stack = ManagedLiveStack(
        bp, repo, task_id="task-py-noop", stack_id="pynoop", client=noop_client
    )
    noop_stack._create_internal_network(noop_client)
    noop_stack._start_python_app(noop_client)
    assert all(kw["labels"]["shadowlens.role"] != "py-deps-build" for kw, _ in noop_ctrs)
    assert all(not kw["name"].startswith(MANAGED_PY_DEPS_VOLUME) for kw, _ in noop_vols)


async def test_go_deps_builder_cgo_check_hardening_and_volume_cleanup(tmp_path: Path):
    # 1. go-sqlite3 requiring CGO when image lacks gcc -> crisp missing_cgo_compiler diagnostic.
    cgo_repo = tmp_path / "go-cgo"
    cgo_repo.mkdir()
    (cgo_repo / "go.mod").write_text(
        "module example.com/cgo\n\ngo 1.21\n\nrequire github.com/mattn/go-sqlite3 v1.14.9\n",
        encoding="utf-8",
    )
    (cgo_repo / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
    cgo_bp = detect_stack_blueprint(cgo_repo)
    assert cgo_bp is not None

    cgo_client, cgo_ctrs, cgo_vols, _ = _make_builder_mock_docker(
        probe_outputs={"go-cgo-probe-0": (1, ""), "go-cgo-probe-1": (1, "")}
    )
    cgo_stack = ManagedLiveStack(
        cgo_bp,
        cgo_repo,
        task_id="task-go-cgo",
        stack_id="gocgo",
        client=cgo_client,
        allow_dependency_cache=True,
    )
    cgo_stack._create_internal_network(cgo_client)
    with pytest.raises(StackDependencyError) as exc_info:
        cgo_stack._start_go_app(cgo_client)
    assert exc_info.value.reason == "missing_cgo_compiler"
    assert exc_info.value.to_dict()["details"]["checked_images"] == [
        DEFAULT_BUILDER_SANDBOX_IMAGE,
        DEFAULT_JVM_GO_SANDBOX_IMAGE,
    ]
    assert all(kw["labels"]["shadowlens.role"] != "go-build" for kw, _ in cgo_ctrs)
    assert cgo_vols == []

    # 2. Pure-Go external require -> builder compiles into /out/bin/server, runtime zero-egress.
    repo = tmp_path / "go-ext"
    repo.mkdir()
    (repo / "go.mod").write_text(
        "module example.com/ginapp\n\ngo 1.21\n\nrequire github.com/gin-gonic/gin v1.10.0\n",
        encoding="utf-8",
    )
    (repo / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
    bp = detect_stack_blueprint(repo)
    assert bp is not None

    client, ctrs, vols, _ = _make_builder_mock_docker()
    stack = ManagedLiveStack(
        bp,
        repo,
        task_id="task-go-build",
        stack_id="gobld",
        client=client,
        allow_dependency_cache=True,
    )
    stack._create_internal_network(client)
    stack._start_go_app(client)

    expected_vol = f"{MANAGED_GO_DEPS_VOLUME}-{hashlib.sha256(b'task-go-build').hexdigest()[:16]}"
    vol_map = {kw["name"]: (kw, v) for kw, v in vols}
    assert expected_vol in vol_map
    assert vol_map[expected_vol][0]["labels"]["shadowlens.managed"] == "true"
    assert vol_map[expected_vol][0]["labels"]["shadowlens.task_id"] == "task-go-build"
    assert vol_map[expected_vol][0]["labels"]["deepaudit.ephemeral"] == "true"

    builder_kw, builder_c = next(
        (kw, c) for kw, c in ctrs if kw["labels"]["shadowlens.role"] == "go-build"
    )
    assert builder_kw["cap_drop"] == ["ALL"]
    assert builder_kw["security_opt"] == ["no-new-privileges:true"]
    assert builder_kw["read_only"] is True
    assert builder_kw["network_mode"] == "bridge"
    assert builder_kw["environment"]["GOMODCACHE"] == "/gomodcache/cache"
    assert builder_kw["environment"]["CGO_ENABLED"] == "0"
    builder_c.remove.assert_called_once_with(force=True, v=True)

    app_kw = next(kw for kw, _ in ctrs if kw["labels"]["shadowlens.role"] == "app")
    assert app_kw["network_mode"].startswith("shadowlens-net-")
    assert app_kw["environment"]["GOPROXY"] == "off"
    assert "/opt/sl-bin/bin/server" in app_kw["command"][-1]
    bin_mounts = [m for m in app_kw["mounts"] if m["Target"] == "/opt/sl-bin"]
    assert len(bin_mounts) == 1 and bin_mounts[0]["ReadOnly"] is True

    await stack.close()
    vol_map[expected_vol][1].remove.assert_called_once_with(force=True)

    # 3. Cross-task volume name isolation.
    other = ManagedLiveStack(bp, repo, task_id="task-go-other", client=client)
    assert other._managed_go_deps_volume_name() != expected_vol


async def test_node_missing_npm_diagnostic_and_npm_builder_cleanup(tmp_path: Path):
    repo = tmp_path / "node-app"
    repo.mkdir()
    (repo / "package.json").write_text(
        json.dumps({"name": "demo", "main": "server.js", "dependencies": {"express": "^4.19.0"}}),
        encoding="utf-8",
    )
    (repo / "server.js").write_text("console.log('hi');\n", encoding="utf-8")
    bp = detect_stack_blueprint(repo)
    assert bp is not None and bp.language == "node"

    # Case 1: NO locally cached image includes npm -> crisp structured diagnostic.
    no_npm_client, no_npm_ctrs, no_npm_vols, _ = _make_builder_mock_docker(
        probe_outputs={f"npm-probe-{i}": (1, "") for i in range(5)}
    )
    s1 = ManagedLiveStack(
        bp, repo, task_id="task-node-nonpm", stack_id="nnonpm", client=no_npm_client
    )
    s1._create_internal_network(no_npm_client)
    with pytest.raises(StackDependencyError) as exc_info:
        s1._start_node_app(no_npm_client)
    assert exc_info.value.reason == "missing_npm_in_sandbox_image"
    assert exc_info.value.to_dict()["details"]["checked_images"]
    assert no_npm_vols == []
    assert all(kw["labels"]["shadowlens.role"] != "node-deps-build" for kw, _ in no_npm_ctrs)

    # Case 2: A local image DOES have npm -> builder installs into volume, mounts NODE_PATH, cleans up.
    npm_client, npm_ctrs, npm_vols, _ = _make_builder_mock_docker(
        probe_outputs={"npm-probe-0": (1, ""), "npm-probe-1": (1, ""), "npm-probe-2": (0, "")}
    )
    s2 = ManagedLiveStack(
        bp,
        repo,
        task_id="task-node-npm",
        stack_id="nnpm",
        client=npm_client,
        allow_dependency_cache=True,
    )
    s2._create_internal_network(npm_client)
    s2._start_node_app(npm_client)

    expected_vol = f"{MANAGED_NODE_DEPS_VOLUME}-{hashlib.sha256(b'task-node-npm').hexdigest()[:16]}"
    vol_map = {kw["name"]: (kw, v) for kw, v in npm_vols}
    assert expected_vol in vol_map
    assert vol_map[expected_vol][0]["labels"]["shadowlens.managed"] == "true"
    assert vol_map[expected_vol][0]["labels"]["shadowlens.task_id"] == "task-node-npm"

    b_kw, b_c = next(
        (kw, c) for kw, c in npm_ctrs if kw["labels"]["shadowlens.role"] == "node-deps-build"
    )
    assert b_kw["image"] == "deepaudit/sandbox-deep:latest"
    assert b_kw["cap_drop"] == ["ALL"]
    assert "--ignore-scripts" in b_kw["command"][-1]
    assert b_kw["network_mode"] == "bridge"
    b_c.remove.assert_called_once_with(force=True, v=True)

    app_kw = next(kw for kw, _ in npm_ctrs if kw["labels"]["shadowlens.role"] == "app")
    assert app_kw["environment"]["NODE_PATH"] == "/deps/node_modules"
    deps_mounts = [m for m in app_kw["mounts"] if m["Target"] == "/deps"]
    assert len(deps_mounts) == 1 and deps_mounts[0]["ReadOnly"] is True

    await s2.close()
    vol_map[expected_vol][1].remove.assert_called_once_with(force=True)


async def test_node_builder_prefers_sandbox_builder_image_and_keeps_minimal_runtime(
    tmp_path: Path,
):
    repo = tmp_path / "node-builder-pref"
    repo.mkdir()
    (repo / "package.json").write_text(
        json.dumps({"name": "demo", "main": "server.js", "dependencies": {"express": "^4.19.0"}}),
        encoding="utf-8",
    )
    (repo / "server.js").write_text("console.log('hi');\n", encoding="utf-8")
    bp = detect_stack_blueprint(repo)
    assert bp is not None and bp.image == DEFAULT_BASE_SANDBOX_IMAGE

    client, ctrs, vols, _ = _make_builder_mock_docker(probe_outputs={"npm-probe-0": (0, "")})
    stack = ManagedLiveStack(
        bp,
        repo,
        task_id="task-node-builder-pref",
        stack_id="nbldpref",
        client=client,
        allow_dependency_cache=True,
    )
    stack._create_internal_network(client)
    stack._start_node_app(client)

    # Builder image must be probed FIRST and used strictly for build stage.
    probe_kw, _ = next(
        (kw, c) for kw, c in ctrs if kw["labels"]["shadowlens.role"] == "npm-probe-0"
    )
    assert probe_kw["image"] == DEFAULT_BUILDER_SANDBOX_IMAGE
    b_kw, b_c = next(
        (kw, c) for kw, c in ctrs if kw["labels"]["shadowlens.role"] == "node-deps-build"
    )
    assert b_kw["image"] == DEFAULT_BUILDER_SANDBOX_IMAGE
    assert b_kw["cap_drop"] == ["ALL"]
    assert b_kw["security_opt"] == ["no-new-privileges:true"]
    assert b_kw["read_only"] is True
    assert b_kw["user"] == "65534:65534"
    assert b_kw["network_mode"] == "bridge"
    b_c.remove.assert_called_once_with(force=True, v=True)

    # Runtime container MUST remain on minimal base image with zero bridge network_mode.
    app_kw = next(kw for kw, _ in ctrs if kw["labels"]["shadowlens.role"] == "app")
    assert app_kw["image"] == DEFAULT_BASE_SANDBOX_IMAGE
    assert app_kw["image"] != DEFAULT_BUILDER_SANDBOX_IMAGE
    assert app_kw["network_mode"].startswith("shadowlens-net-")
    assert app_kw["cap_drop"] == ["ALL"]
    assert app_kw["security_opt"] == ["no-new-privileges:true"]
    assert app_kw["read_only"] is True
    assert app_kw["user"] == "65534:65534"

    expected_vol = (
        f"{MANAGED_NODE_DEPS_VOLUME}-{hashlib.sha256(b'task-node-builder-pref').hexdigest()[:16]}"
    )
    vol_map = {kw["name"]: v for kw, v in vols}
    await stack.close()
    vol_map[expected_vol].remove.assert_called_once_with(force=True)


async def test_go_cgo_builder_prefers_sandbox_builder_image_and_keeps_minimal_runtime(
    tmp_path: Path,
):
    repo = tmp_path / "go-cgo-builder-pref"
    repo.mkdir()
    (repo / "go.mod").write_text(
        "module example.com/cgoapp\n\ngo 1.21\n\nrequire github.com/mattn/go-sqlite3 v1.14.9\n",
        encoding="utf-8",
    )
    (repo / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
    bp = detect_stack_blueprint(repo)
    assert bp is not None and bp.image == DEFAULT_JVM_GO_SANDBOX_IMAGE

    client, ctrs, vols, _ = _make_builder_mock_docker(probe_outputs={"go-cgo-probe-0": (0, "")})
    stack = ManagedLiveStack(
        bp,
        repo,
        task_id="task-go-cgo-builder-pref",
        stack_id="gcgopref",
        client=client,
        allow_dependency_cache=True,
    )
    stack._create_internal_network(client)
    stack._start_go_app(client)

    probe_kw, _ = next(
        (kw, c) for kw, c in ctrs if kw["labels"]["shadowlens.role"] == "go-cgo-probe-0"
    )
    assert probe_kw["image"] == DEFAULT_BUILDER_SANDBOX_IMAGE
    assert "command -v go" in probe_kw["command"][-1]
    assert "command -v gcc" in probe_kw["command"][-1]
    b_kw, b_c = next((kw, c) for kw, c in ctrs if kw["labels"]["shadowlens.role"] == "go-build")
    assert b_kw["image"] == DEFAULT_BUILDER_SANDBOX_IMAGE
    assert b_kw["environment"]["CGO_ENABLED"] == "1"
    assert b_kw["cap_drop"] == ["ALL"]
    assert b_kw["security_opt"] == ["no-new-privileges:true"]
    assert b_kw["read_only"] is True
    assert b_kw["user"] == "65534:65534"
    assert b_kw["network_mode"] == "bridge"
    b_c.remove.assert_called_once_with(force=True, v=True)

    app_kw = next(kw for kw, _ in ctrs if kw["labels"]["shadowlens.role"] == "app")
    assert app_kw["image"] == DEFAULT_JVM_GO_SANDBOX_IMAGE
    assert app_kw["image"] != DEFAULT_BUILDER_SANDBOX_IMAGE
    assert app_kw["network_mode"].startswith("shadowlens-net-")
    assert app_kw["environment"]["GOPROXY"] == "off"
    assert app_kw["cap_drop"] == ["ALL"]
    assert app_kw["security_opt"] == ["no-new-privileges:true"]
    assert app_kw["read_only"] is True
    assert app_kw["user"] == "65534:65534"

    expected_vol = (
        f"{MANAGED_GO_DEPS_VOLUME}-{hashlib.sha256(b'task-go-cgo-builder-pref').hexdigest()[:16]}"
    )
    vol_map = {kw["name"]: v for kw, v in vols}
    await stack.close()
    vol_map[expected_vol].remove.assert_called_once_with(force=True)


async def test_maven_builder_inits_writable_subdirs_and_preserves_error_diagnostics(tmp_path: Path):
    repo = tmp_path / "maven-app"
    repo.mkdir()
    (repo / "pom.xml").write_text(
        "<project><artifactId>demo</artifactId></project>", encoding="utf-8"
    )
    bp = StackBlueprint(
        language="java",
        framework="java_maven",
        app_port=8080,
        health_paths=["/health"],
        build_cmd=["mvn", "-B", "-q", "-DskipTests", "package"],
        run_cmd=["java", "-jar", "/workspace/app.jar", "--server.port=8080"],
    )

    # 1. Success path: initializes /out/dist and /m2/repo owned by 65534:65534 and runs /workspace/dist/app.jar.
    client, ctrs, vols, _ = _make_builder_mock_docker()
    stack = ManagedLiveStack(
        bp,
        repo,
        task_id="task-mvn-perms",
        stack_id="mvnperms",
        client=client,
        allow_dependency_cache=True,
    )
    stack._create_internal_network(client)
    stack._start_java_app(client)

    b_kw, b_c = next((kw, c) for kw, c in ctrs if kw["labels"]["shadowlens.role"] == "maven-build")
    assert "-Dmaven.repo.local=/m2/repo" in b_kw["command"][-1]
    assert "/out/dist/app.jar" in b_kw["command"][-1]
    put_dests = [call.args[0] for call in b_c.put_archive.call_args_list]
    assert "/src" in put_dests and "/out" in put_dests and "/m2" in put_dests
    for call in b_c.put_archive.call_args_list:
        if call.args[0] in {"/out", "/m2"}:
            import io
            import tarfile

            with tarfile.open(fileobj=io.BytesIO(call.args[1]), mode="r:") as tf:
                members = tf.getmembers()
                assert len(members) == 1
                assert members[0].isdir()
                assert members[0].uid == 65534 and members[0].gid == 65534
                assert members[0].name == ("dist" if call.args[0] == "/out" else "repo")

    app_kw = next(kw for kw, _ in ctrs if kw["labels"]["shadowlens.role"] == "app")
    assert "/workspace/dist/app.jar" in app_kw["command"]

    expected_m2 = f"{MANAGED_M2_CACHE_VOLUME}-{hashlib.sha256(b'task-mvn-perms').hexdigest()[:16]}"
    vol_map = {kw["name"]: v for kw, v in vols}
    await stack.close()
    vol_map[expected_m2].remove.assert_called_once_with(force=True)

    # 2. Failure path: prioritizes [ERROR] / Caused by lines before trailing stack frames.
    fail_logs = "\n".join(
        [
            "[ERROR] Could not create local repository at /m2",
            "Caused by: java.nio.file.AccessDeniedException: /m2/org",
            *[f"    at org.apache.maven.Frame{i}(Frame{i}.java:{i})" for i in range(40)],
        ]
    )
    f_client, _, _, _ = _make_builder_mock_docker(probe_outputs={"maven-build": (2, fail_logs)})
    f_stack = ManagedLiveStack(
        bp,
        repo,
        task_id="task-mvn-fail",
        stack_id="mvnfail",
        client=f_client,
        allow_dependency_cache=True,
    )
    f_stack._create_internal_network(f_client)
    with pytest.raises(RuntimeError, match=r"AccessDeniedException: /m2/org"):
        f_stack._start_java_app(f_client)


# ---------------------------------------------------------------------------
# 6. Wave 2 Security & Hygiene Regressions (H1, M2, L1, L2, M13)
# ---------------------------------------------------------------------------


def test_h1_create_hardened_container_fails_closed_on_reload_disconnect_or_leftover_bridge(
    tmp_path: Path,
):
    from docker.errors import DockerException

    bp = StackBlueprint(language="python", framework="fastapi")

    def _base_client(*, reload_seq: list[Any], disconnect_exc: Exception | None = None):
        client = MagicMock()
        net = MagicMock()
        net.name = "shadowlens-net-h1"
        client.networks.create.return_value = net
        bridge_net = MagicMock()
        if disconnect_exc is not None:
            bridge_net.disconnect.side_effect = disconnect_exc
        client.networks.get.return_value = bridge_net

        ctr = MagicMock()
        ctr.name = "shadowlens-h1-app"
        ctr.attrs = {"NetworkSettings": {"Networks": {"bridge": {"NetworkID": "b1"}}}}
        step = {"idx": 0}

        def _reload():
            idx = step["idx"]
            step["idx"] += 1
            item = reload_seq[idx]
            if isinstance(item, Exception):
                raise item
            ctr.attrs = {"NetworkSettings": {"Networks": item}}

        ctr.reload.side_effect = _reload
        client.containers.create.return_value = ctr
        return client, net, bridge_net, ctr

    # 1. Pre-connect reload() failure removes container and raises.
    c1, _, _, ctr1 = _base_client(reload_seq=[DockerException("reload boom")])
    s1 = ManagedLiveStack(bp, tmp_path, task_id="t-h1-1", stack_id="h1-1", client=c1)
    s1._create_internal_network(c1)
    with pytest.raises(DockerException, match="reload boom"):
        s1._create_hardened_container(c1, role="app", image="img", command=["true"], alias="app")
    ctr1.remove.assert_called_once_with(force=True, v=True)
    assert s1._containers == []

    # 2. disconnect() failure removes container and raises (never connects while bridged).
    c2, net2, bridge2, ctr2 = _base_client(
        reload_seq=[{"bridge": {"NetworkID": "b1"}}],
        disconnect_exc=DockerException("disconnect denied"),
    )
    s2 = ManagedLiveStack(bp, tmp_path, task_id="t-h1-2", stack_id="h1-2", client=c2)
    s2._create_internal_network(c2)
    with pytest.raises(DockerException, match="disconnect denied"):
        s2._create_hardened_container(c2, role="app", image="img", command=["true"], alias="app")
    bridge2.disconnect.assert_called_once_with(ctr2, force=True)
    net2.connect.assert_not_called()
    ctr2.remove.assert_called_once_with(force=True, v=True)
    assert s2._containers == []

    # 3. Post-connect reload shows bridge still attached alongside internal network -> fail closed.
    c3, _, _, ctr3 = _base_client(
        reload_seq=[
            {"bridge": {"NetworkID": "b1"}},
            {"bridge": {"NetworkID": "b1"}, "shadowlens-net-h1": {"NetworkID": "i1"}},
        ]
    )
    s3 = ManagedLiveStack(bp, tmp_path, task_id="t-h1-3", stack_id="h1-3", client=c3)
    s3._create_internal_network(c3)
    with pytest.raises(RuntimeError, match="unexpected networks"):
        s3._create_hardened_container(c3, role="app", image="img", command=["true"], alias="app")
    ctr3.remove.assert_called_once_with(force=True, v=True)
    assert s3._containers == []

    # 4. Real Docker happy path: post-connect Networks contains ONLY {self._network.name}.
    c4, _, _, ctr4 = _base_client(
        reload_seq=[
            {"bridge": {"NetworkID": "b1"}},
            {"shadowlens-net-h1": {"NetworkID": "i1"}},
        ]
    )
    s4 = ManagedLiveStack(bp, tmp_path, task_id="t-h1-4", stack_id="h1-4", client=c4)
    s4._create_internal_network(c4)
    created = s4._create_hardened_container(
        c4, role="app", image="img", command=["true"], alias="app"
    )
    assert created is ctr4
    ctr4.remove.assert_not_called()
    assert s4._containers == [ctr4]

    # 5. Mock compatibility: empty Networks: {} passes cleanly.
    c5, _, _, ctr5 = _base_client(reload_seq=[{}, {}])
    s5 = ManagedLiveStack(bp, tmp_path, task_id="t-h1-5", stack_id="h1-5", client=c5)
    s5._create_internal_network(c5)
    assert (
        s5._create_hardened_container(c5, role="app", image="img", command=["true"], alias="app")
        is ctr5
    )


def test_m2_close_sync_logs_warnings_and_stays_non_throwing(tmp_path: Path, caplog):
    import logging

    from docker.errors import DockerException

    bp = StackBlueprint(language="python", framework="fastapi")
    client = MagicMock()
    stack = ManagedLiveStack(bp, tmp_path, task_id="t-m2", stack_id="m2-log", client=client)

    bad_c = MagicMock()
    bad_c.name = "ctr-boom"
    bad_c.remove.side_effect = DockerException("container busy")
    gone_c = MagicMock()
    gone_c.name = "ctr-gone"
    gone_c.remove.side_effect = NotFound("already removed")
    bad_v = MagicMock()
    bad_v.name = "vol-boom"
    bad_v.remove.side_effect = DockerException("volume in use")
    bad_n = MagicMock()
    bad_n.name = "net-boom"
    bad_n.remove.side_effect = DockerException("network active")

    stack._containers = [gone_c, bad_c]
    stack._ephemeral_volumes = [bad_v]
    stack._network = bad_n

    with caplog.at_level(logging.WARNING):
        stack._close_sync()

    bad_c.remove.assert_called_once_with(force=True, v=True)
    gone_c.remove.assert_called_once_with(force=True, v=True)
    bad_v.remove.assert_called_once_with(force=True)
    bad_n.remove.assert_called_once_with()
    assert "container busy" in caplog.text
    assert "volume in use" in caplog.text
    assert "network active" in caplog.text
    assert "already removed" not in caplog.text


def test_l1_existing_dep_and_m2_volumes_reject_mismatched_ownership_labels(tmp_path: Path):
    bp = StackBlueprint(language="java", framework="java_maven")
    client = MagicMock()
    stack = ManagedLiveStack(bp, tmp_path, task_id="task-owner-a", stack_id="own-a", client=client)

    for bad_labels in (
        {},
        {"shadowlens.managed": "false", "shadowlens.task_id": "task-owner-a"},
        {"shadowlens.managed": "true", "shadowlens.task_id": "task-owner-b"},
        {"shadowlens.managed": "true"},
    ):
        bad_vol = SimpleNamespace(name="existing-vol", attrs={"Labels": bad_labels})
        client.volumes.get.return_value = bad_vol
        with pytest.raises(RuntimeError, match="mismatched ownership labels"):
            stack._create_or_get_dep_volume(
                client, prefix=MANAGED_PY_DEPS_VOLUME, role="py-deps-cache"
            )
        with pytest.raises(RuntimeError, match="mismatched ownership labels"):
            stack._ensure_managed_m2_cache_volume(client)

    # Matching labels are accepted; deterministic task-scoped naming preserved.
    good_labels = {"shadowlens.managed": "true", "shadowlens.task_id": "task-owner-a"}
    expected_m2 = stack._managed_m2_cache_volume_name()
    assert (
        expected_m2
        == f"{MANAGED_M2_CACHE_VOLUME}-{hashlib.sha256(b'task-owner-a').hexdigest()[:16]}"
    )
    good_vol = SimpleNamespace(name=expected_m2, attrs={"Labels": good_labels})
    client.volumes.get.return_value = good_vol
    assert stack._ensure_managed_m2_cache_volume(client) == expected_m2
    assert stack._ephemeral_volumes == [good_vol]

    good_dep = SimpleNamespace(
        name=stack._managed_py_deps_volume_name(), attrs={"Labels": good_labels}
    )
    client.volumes.get.return_value = good_dep
    assert (
        stack._create_or_get_dep_volume(client, prefix=MANAGED_PY_DEPS_VOLUME, role="py-deps-cache")
        is good_dep
    )
    assert good_dep in stack._ephemeral_volumes


@pytest.mark.parametrize("bad_url", ["http://app:notaport/health", "http://app:99999/health"])
async def test_l2_validate_and_probe_url_returns_structured_error_for_invalid_port(
    tmp_path: Path, bad_url: str
):
    from app.services.audit_engine.sandbox.live_stack_deployer import _validate_and_lock_probe_url

    locked, err = _validate_and_lock_probe_url("http://app:8080", bad_url)
    assert locked is None and err is not None and "port" in err.lower()

    stack = ManagedLiveStack(
        StackBlueprint(language="python", framework="fastapi"),
        tmp_path,
        task_id="t-l2",
        client=MagicMock(),
    )
    stack._probe_container = MagicMock()
    res = await stack.probe_http("GET", bad_url)
    assert res["status_code"] == 0
    assert res["error"] and "port" in res["error"].lower()
    stack._probe_container.exec_run.assert_not_called()


def test_m13_deployer_provision_multirole_sessions_delegates_lazily_with_project_root(
    tmp_path: Path, monkeypatch
):
    from app.services.audit_engine import live_authz_prober

    captured: dict[str, Any] = {}
    sentinel = MultiRoleSessionJar()

    def _fake_impl(
        stack,
        truth_table=None,
        route_matrix=None,
        *,
        seed_accounts=True,
        project_root=None,
        role_credentials=None,
    ):
        captured["stack"] = stack
        captured["truth_table"] = truth_table
        captured["route_matrix"] = route_matrix
        captured["seed_accounts"] = seed_accounts
        captured["project_root"] = project_root
        captured["role_credentials"] = role_credentials
        return sentinel

    monkeypatch.setattr(live_authz_prober, "provision_multirole_sessions", _fake_impl)
    fake_stack = object()
    fake_truth = {"frameworks": ["express"]}
    fake_routes = {"routes": [{"method": "POST", "path": "/api/users/login"}]}
    fake_role_creds = {"admin": {"username": "admin", "headers": {"X-Test": "1"}}}
    out = provision_multirole_sessions(
        fake_stack,
        fake_truth,
        fake_routes,
        seed_accounts=False,
        project_root=tmp_path,
        role_credentials=fake_role_creds,
    )
    assert out is sentinel
    assert captured == {
        "stack": fake_stack,
        "truth_table": fake_truth,
        "route_matrix": fake_routes,
        "seed_accounts": False,
        "project_root": tmp_path,
        "role_credentials": fake_role_creds,
    }
