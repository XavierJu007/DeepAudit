"""Comprehensive unit & integration tests for ShadowLens v15 multi-role live auth & patch verification."""

from __future__ import annotations

import base64
import json
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app.models.agent_task import VerificationTier
from app.services.audit_engine.blackboard import CandidateFinding
from app.services.audit_engine.blind_reproducer import (
    ExternalStagingHttpTransport,
    LiveVerificationConfig,
    run_blind_reproduction_for_finding,
    run_composite_chain_live_verification,
    run_single_finding_blind_reproduction,
)
from app.services.audit_engine.live_authz_prober import (
    MultiRoleSessionJar,
    probe_live_authz_matrix,
    provision_multirole_sessions,
)
from app.services.audit_engine.patch_auto_verifier import (
    PATCH_APPLY_ERROR,
    PATCH_SKIPPED,
    PATCH_VERIFIED,
    _looks_like_unified_diff,
    _normalize_unified_diff_for_workspace,
    auto_verify_top_patches,
    verify_single_finding_patch,
)


def _fake_jwt(sub: str, role: str = "user") -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    pay = (
        base64.urlsafe_b64encode(json.dumps({"sub": sub, "role": role}).encode())
        .decode()
        .rstrip("=")
    )
    return f"{hdr}.{pay}.sig_{sub}_{role}_91a2b3c4"


class _LoopbackStack:
    """Loopback HTTP stack mimicking ManagedLiveStack interface without Docker."""

    def __init__(self, base_url: str, project_root: Path, *, mode: str = "managed_stack") -> None:
        self.base_url = base_url.rstrip("/")
        self._project_root = project_root
        self.mode = mode
        self.blueprint = SimpleNamespace(
            language="generic", framework="http", is_ruoyi=False, db_name="app"
        )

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
        url = f"{self.base_url}{path}"
        if params:
            url = f"{url}?{urllib.parse.urlencode(params)}"
        req_headers = dict(headers or {})
        if cookies:
            cookie_hdr = "; ".join(f"{k}={v}" for k, v in cookies.items())
            req_headers["Cookie"] = (
                f"{req_headers['Cookie']}; {cookie_hdr}" if "Cookie" in req_headers else cookie_hdr
            )
        data: bytes | None = None
        if body is not None:
            if isinstance(body, (dict, list)):
                data = json.dumps(body).encode("utf-8")
                req_headers.setdefault("Content-Type", "application/json")
            else:
                data = str(body).encode("utf-8")

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, hdrs, newurl):  # noqa: ARG002
                return None

        opener = urllib.request.build_opener(_NoRedirect)
        req = urllib.request.Request(url, data=data, headers=req_headers, method=method.upper())
        try:
            with opener.open(req, timeout=timeout) as resp:
                resp_headers = dict(resp.headers.items())
                set_cookies = resp.headers.get_all("Set-Cookie") or []
                return {
                    "status_code": resp.status,
                    "headers": resp_headers,
                    "set_cookies": list(set_cookies),
                    "body_preview": resp.read().decode("utf-8", errors="replace"),
                    "error": None,
                }
        except urllib.error.HTTPError as exc:
            resp_headers = dict(exc.headers.items()) if exc.headers else {}
            set_cookies = exc.headers.get_all("Set-Cookie") if exc.headers else []
            return {
                "status_code": exc.code,
                "headers": resp_headers,
                "set_cookies": list(set_cookies or []),
                "body_preview": exc.read().decode("utf-8", errors="replace"),
                "error": None,
            }


def _start_server(handler_cls: type[BaseHTTPRequestHandler]):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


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


# ---------------------------------------------------------------------------
# 1. Spring Boot H2 data.sql session-cookie app (admin + member, zero leaks)
# ---------------------------------------------------------------------------


def test_spring_boot_h2_data_sql_session_cookie_login_and_zero_leak(tmp_path: Path) -> None:
    admin_pw = "Spr1ngAdm!H2Pass#9"
    mem1_pw = "M3mberOne!Pass#4"
    mem2_pw = "M3mberTwo!Pass#7"
    res_dir = tmp_path / "src" / "main" / "resources"
    res_dir.mkdir(parents=True)
    (res_dir / "data.sql").write_text(
        f"""
        -- Seed demo accounts for H2
        INSERT INTO app_users (username, email, password, roles) VALUES
          ('ops_boss', 'ops@acme.test', '{{noop}}{admin_pw}', 'ROLE_ADMIN'),
          ('member_one', 'm1@acme.test', '{mem1_pw}', 'ROLE_MEMBER'),
          ('member_two', 'm2@acme.test', '{mem2_pw}', 'ROLE_USER'),
          ('hashed_skip', 'h@acme.test', '$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy', 'ROLE_ADMIN');
        """,
        encoding="utf-8",
    )
    # Ignored directory containing decoy seed file must never be scanned.
    ignored_dir = tmp_path / "target" / "classes"
    ignored_dir.mkdir(parents=True)
    (ignored_dir / "data.sql").write_text(
        "INSERT INTO users (username, password, role) VALUES ('decoy_adm', 'DecoySecret999', 'admin');",
        encoding="utf-8",
    )

    valid_accounts = {
        "ops_boss": (admin_pw, "admin", "1"),
        "member_one": (mem1_pw, "member", "2"),
        "member_two": (mem2_pw, "member", "3"),
    }
    sessions_db: dict[str, tuple[str, str]] = {}

    class _SpringHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            ctype = self.headers.get("Content-Type", "")
            if self.path == "/session/login" and "application/x-www-form-urlencoded" in ctype:
                form = urllib.parse.parse_qs(raw)
                uname = (form.get("username") or [""])[0]
                pw = (form.get("password") or [""])[0]
                entry = valid_accounts.get(uname)
                if entry and entry[0] == pw:
                    sid = f"JSESS_{uname}_COOKIE_SECRET_8821"
                    sessions_db[sid] = (entry[1], entry[2])
                    # Classic Spring Security 302 redirect to dashboard with JSESSIONID cookie.
                    self.send_response(302)
                    self.send_header("Location", "/dashboard")
                    self.send_header("Set-Cookie", f"JSESSIONID={sid}; Path=/; HttpOnly")
                    self.end_headers()
                    return
                self.send_response(302)
                self.send_header("Location", "/session/login?error=true")
                self.end_headers()
                return
            self.send_response(404)
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            cookie = self.headers.get("Cookie", "")
            role = None
            for sid, (r, _uid) in sessions_db.items():
                if f"JSESSIONID={sid}" in cookie:
                    role = r
                    break
            if self.path == "/api/admin/metrics":
                if role is None:
                    self.send_response(401)
                    self.end_headers()
                    return
                if role != "admin":
                    self.send_response(403)
                    self.end_headers()
                    return
                body = b'{"metrics":{"users":3}}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

    server, base_url = _start_server(_SpringHandler)
    try:
        stack = _LoopbackStack(base_url, tmp_path)
        route_matrix = {
            "routes": [
                {"method": "POST", "path": "/session/login"},
                {"method": "GET", "path": "/api/admin/metrics", "guard_status": "explicit_authz"},
            ]
        }
        jar = provision_multirole_sessions(stack, route_matrix=route_matrix, seed_accounts=True)

        assert jar.available_roles() == ["user_a", "user_b", "admin"]
        assert "JSESSIONID" in jar.as_cookies("admin")
        assert "JSESSIONID" in jar.as_cookies("user_a")
        assert "JSESSIONID" in jar.as_cookies("user_b")

        pub = jar.to_public_dict()
        dumped_pub = json.dumps(pub, ensure_ascii=False)
        for secret in (
            admin_pw,
            mem1_pw,
            mem2_pw,
            "DecoySecret999",
            "ops_boss",
            "member_one",
            "member_two",
            *jar.secret_values(),
        ):
            assert secret not in dumped_pub, f"Leaked secret in public dict: {secret!r}"
        assert "DecoySecret999" not in jar.secret_values()

        # Verify live authz matrix sees /api/admin/metrics guarded using provisioned cookies.
        report = probe_live_authz_matrix(route_matrix, stack, jar)
        assert report["summary"]["confirmed_guarded"] == 1
        dumped_report = json.dumps(report, ensure_ascii=False)
        for secret in (admin_pw, mem1_pw, mem2_pw, *jar.secret_values()):
            assert secret not in dumped_report
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# 2. Express seed.js JWT app (nested/flat token extraction)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "token_shape",
    ["token", "access_token", "jwt", "user.token", "data.token", "data.access_token"],
)
def test_express_seed_js_jwt_token_extraction_shapes(tmp_path: Path, token_shape: str) -> None:
    admin_pw = "ExpAdm!Seed#2026"
    user1_pw = "ExpMem1!Seed#2026"
    user2_pw = "ExpMem2!Seed#2026"
    db_dir = tmp_path / "backend" / "database"
    db_dir.mkdir(parents=True)
    (db_dir / "seed.js").write_text(
        f"""
        const bcrypt = require('bcrypt');
        const ADMIN_SECRET = '{admin_pw}';
        module.exports = async function seed() {{
          return [
            {{ email: 'root@svc.test', username: 'svc_root', password: ADMIN_SECRET, role: 'owner' }},
            {{ email: 'u1@svc.test', username: 'u1', password: await bcrypt.hash('{user1_pw}', 10), role: 'member' }},
            {{ email: 'u2@svc.test', username: 'u2', password: bcrypt.hashSync('{user2_pw}', 10), role: 'user' }},
          ];
        }};
        """,
        encoding="utf-8",
    )
    # Ignored node_modules seed decoy.
    nm_dir = tmp_path / "node_modules" / "pkg"
    nm_dir.mkdir(parents=True)
    (nm_dir / "seed.js").write_text(
        "const decoy = { email: 'x@y.test', password: 'NodeModulesPassword!', role: 'admin' };",
        encoding="utf-8",
    )

    accounts = {
        "root@svc.test": (admin_pw, "admin", 10),
        "u1@svc.test": (user1_pw, "member", 21),
        "u2@svc.test": (user2_pw, "member", 22),
    }

    def _wrap_token(tok: str, uid: int) -> dict[str, Any]:
        if token_shape == "token":
            return {"token": tok, "id": uid}
        if token_shape == "access_token":
            return {"access_token": tok, "user_id": uid}
        if token_shape == "jwt":
            return {"jwt": tok, "userId": uid}
        if token_shape == "user.token":
            return {"user": {"token": tok, "id": uid}}
        if token_shape == "data.token":
            return {"code": 200, "data": {"token": tok, "id": uid}}
        return {"code": 0, "data": {"access_token": tok, "user_id": uid}}

    class _ExpressHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            if self.path == "/api/v1/auth/signin":
                payload = json.loads(raw or "{}")
                email = payload.get("email")
                pw = payload.get("password")
                entry = accounts.get(email)
                if entry and entry[0] == pw:
                    tok = _fake_jwt(email.split("@")[0], entry[1])
                    body = json.dumps(_wrap_token(tok, entry[2])).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(401)
                self.end_headers()
                return
            self.send_response(404)
            self.end_headers()

    server, base_url = _start_server(_ExpressHandler)
    try:
        stack = _LoopbackStack(base_url, tmp_path)
        routes = [{"method": "POST", "path": "/api/v1/auth/signin"}]
        jar = provision_multirole_sessions(stack, route_matrix=routes, seed_accounts=True)

        assert jar.available_roles() == ["user_a", "user_b", "admin"]
        assert jar.as_headers("admin")["Authorization"].startswith("Bearer eyJ")
        assert jar.get_session("admin")["user_id"] == 10
        assert jar.get_session("user_a")["user_id"] == 21
        assert jar.get_session("user_b")["user_id"] == 22

        dumped_pub = json.dumps(jar.to_public_dict(), ensure_ascii=False)
        for secret in (admin_pw, user1_pw, user2_pw, "NodeModulesPassword!", *jar.secret_values()):
            assert secret not in dumped_pub
    finally:
        server.shutdown()
        server.server_close()


def test_python_seed_py_ast_account_discovery(tmp_path: Path) -> None:
    admin_pw = "PyAdm!Seed#42"
    member_pw = "PyMem!Seed#42"
    (tmp_path / "seed.py").write_text(
        f"""
ADMIN_PWD = "{admin_pw}"
def seed(db):
    db.add(User(email="admin@py.test", password=hash_password(ADMIN_PWD), is_admin=True))
    db.add({{"username": "alice", "email": "alice@py.test", "password": "{member_pw}", "role": "user"}})
""",
        encoding="utf-8",
    )
    users = {
        "admin@py.test": (admin_pw, "admin", 1),
        "alice@py.test": (member_pw, "user", 2),
    }

    class _PyHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8") if length else ""
            if self.path == "/auth/login":
                data = json.loads(raw or "{}")
                entry = users.get(data.get("email", ""))
                if entry and entry[0] == data.get("password"):
                    tok = _fake_jwt(entry[1], entry[1])
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"access_token": tok, "id": entry[2]}).encode())
                    return
                self.send_response(401)
                self.end_headers()
                return
            self.send_response(404)
            self.end_headers()

    server, base_url = _start_server(_PyHandler)
    try:
        jar = provision_multirole_sessions(
            _LoopbackStack(base_url, tmp_path),
            route_matrix=[{"method": "POST", "path": "/auth/login"}],
        )
        assert jar.available_roles() == ["user_a", "admin"]
        dumped_pub = json.dumps(jar.to_public_dict())
        for secret in (admin_pw, member_pw, *jar.secret_values()):
            assert secret not in dumped_pub
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# 3. Go Gin nested {"user":{"email","password","username"}} register + login
# ---------------------------------------------------------------------------


def test_go_gin_nested_user_register_and_login_flow(tmp_path: Path) -> None:
    users: dict[str, tuple[str, str, int]] = {}
    seq = 300

    class _GinHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            nonlocal seq
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            payload = json.loads(raw or "{}")
            nested = payload.get("user")
            if self.path == "/api/users":
                if not isinstance(nested, dict) or not {"email", "password", "username"}.issubset(
                    nested
                ):
                    self.send_response(422)
                    self.end_headers()
                    return
                seq += 1
                users[nested["email"]] = (nested["username"], nested["password"], seq)
                # Return user without token so provisioning exercises login flow too.
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(
                    json.dumps(
                        {
                            "user": {
                                "id": seq,
                                "username": nested["username"],
                                "email": nested["email"],
                            }
                        }
                    ).encode("utf-8")
                )
                return
            if self.path == "/api/users/login":
                if not isinstance(nested, dict) or not {"email", "password"}.issubset(nested):
                    self.send_response(422)
                    self.end_headers()
                    return
                rec = users.get(nested["email"])
                if rec and rec[1] == nested["password"]:
                    tok = _fake_jwt(rec[0], "user")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(
                        json.dumps(
                            {"user": {"id": rec[2], "username": rec[0], "token": tok}}
                        ).encode("utf-8")
                    )
                    return
                self.send_response(401)
                self.end_headers()
                return
            self.send_response(404)
            self.end_headers()

    server, base_url = _start_server(_GinHandler)
    try:
        stack = _LoopbackStack(base_url, tmp_path)
        routes = [
            {"method": "POST", "path": "/api/users"},
            {"method": "POST", "path": "/api/users/login"},
        ]
        jar = provision_multirole_sessions(stack, route_matrix=routes, seed_accounts=True)

        assert jar.available_roles() == ["user_a", "user_b"]
        assert "admin" in jar.skipped_roles
        assert jar.get_session("user_a")["user_id"] == 301
        assert jar.get_session("user_b")["user_id"] == 302
        assert jar.as_headers("user_a")["Authorization"].startswith("Bearer eyJ")

        dumped_pub = json.dumps(jar.to_public_dict())
        for secret in jar.secret_values():
            assert secret not in dumped_pub
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# 4. external_staging strictly refuses DB & workspace seed-file inspection
# ---------------------------------------------------------------------------


def test_external_staging_strictly_refuses_seed_inspection_and_registration(tmp_path: Path) -> None:
    seed_pw = "NeverInspectMe!999"
    (tmp_path / "data.sql").write_text(
        f"INSERT INTO users (username, password, role) VALUES ('adm', '{seed_pw}', 'admin');",
        encoding="utf-8",
    )
    requests_seen: list[tuple[str, str]] = []

    class _StagingStack:
        mode = "external_staging"
        _project_root = tmp_path

        def probe_http(self, method: str, path: str, **_kw: Any) -> dict[str, Any]:
            requests_seen.append((method, path))
            return {"status_code": 404, "headers": {}, "set_cookies": [], "body_preview": ""}

    jar = provision_multirole_sessions(
        _StagingStack(),
        route_matrix=[
            {"method": "POST", "path": "/register"},
            {"method": "POST", "path": "/login"},
        ],
        seed_accounts=True,
        project_root=tmp_path,
    )
    assert jar.available_roles() == []
    assert requests_seen == []
    assert seed_pw not in jar.secret_values()
    assert set(jar.skipped_roles) == {"admin", "user_a", "user_b"}
    assert any("external staging" in note.lower() for note in jar.notes)


# ---------------------------------------------------------------------------
# 5. blind_reproducer + patch_auto_verifier session injection & fix_code diff
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_blind_reproducer_auto_injects_session_for_auth_finding_and_respects_unauth(
    tmp_path: Path,
) -> None:
    user_jwt = _fake_jwt("member_a", "user")
    user_cookie = "sid_member_a_SECRET_7766"
    seen_requests: list[tuple[str, str, str]] = []

    class _AuthHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            auth = self.headers.get("Authorization", "")
            cookie = self.headers.get("Cookie", "")
            seen_requests.append((self.path, auth, cookie))
            if self.path == "/api/orders/101":
                if auth == f"Bearer {user_jwt}" and f"sid={user_cookie}" in cookie:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(
                        json.dumps(
                            {
                                "order_id": 101,
                                "owner": "alice",
                                "leaked_marker": "AUTH_ORDER_LEAK_4411",
                                "echo_cookie": user_cookie,
                            }
                        ).encode("utf-8")
                    )
                    return
                self.send_response(401)
                self.end_headers()
                return
            if self.path == "/api/admin/public-leak":
                if auth or cookie:
                    self.send_response(403)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"exposed":"UNAUTH_ADMIN_DUMP_5522"}')
                return
            self.send_response(404)
            self.end_headers()

    server, base_url = _start_server(_AuthHandler)
    try:
        jar = MultiRoleSessionJar()
        jar.set_session(
            "user_a",
            headers={"Authorization": f"Bearer {user_jwt}"},
            cookies={"sid": user_cookie},
            user_id="101",
            username="alice",
        )
        jar.set_session(
            "admin",
            headers={"Authorization": f"Bearer {_fake_jwt('root', 'admin')}"},
            user_id="1",
            username="root",
        )
        cfg = LiveVerificationConfig(
            mode="external_staging",
            staging_url=base_url,
            allow_private_staging=True,
            enable_enrichment_retry=False,
        )

        # Case A: Authenticated IDOR finding where LLM omits `role` -> auto-injects user_a session.
        idor_finding = CandidateFinding(
            finding_id="f-auto-auth",
            author_agent_id="h1",
            title="IDOR allows unauthorized access to another user's order",
            vulnerability_type="idor",
            severity="high",
            summary="Logged-in member accesses /api/orders/101 exposing AUTH_ORDER_LEAK_4411.",
            verification_tier=VerificationTier.TIER_C_STATIC,
        )
        llm_idor = _ScriptedLLM(
            [
                {
                    "tool_calls": [
                        {
                            "id": "t1",
                            "function": {
                                "name": "blind_http_request",
                                "arguments": json.dumps(
                                    {"method": "GET", "path": "/api/orders/101"}
                                ),
                            },
                        }
                    ]
                },
                {
                    "tool_calls": [
                        {
                            "id": "t2",
                            "function": {
                                "name": "submit_blind_verdict",
                                "arguments": json.dumps(
                                    {
                                        "verdict": "live_reproduced",
                                        "evidence_summary": f"Returned AUTH_ORDER_LEAK_4411 with {user_cookie}",
                                    }
                                ),
                            },
                        }
                    ]
                },
            ]
        )
        async with ExternalStagingHttpTransport(base_url, allow_private_staging=True) as tr:
            res_idor = await run_blind_reproduction_for_finding(
                idor_finding, transport=tr, llm_service=llm_idor, config=cfg, sessions=jar
            )
        assert res_idor.verdict == "live_reproduced"
        assert res_idor.http_transcript[0]["request"]["role"] == "user_a"
        dumped_idor = json.dumps(res_idor.to_public_dict())
        assert user_jwt not in dumped_idor
        assert user_cookie not in dumped_idor

        # Case B: Unauthenticated finding mentioning "admin" -> must NOT auto-attach admin creds.
        unauth_finding = CandidateFinding(
            finding_id="f-unauth-admin",
            author_agent_id="h1",
            title="Unauthenticated access to /api/admin/public-leak",
            vulnerability_type="broken_access_control",
            severity="critical",
            summary="Unauthenticated caller reads UNAUTH_ADMIN_DUMP_5522 without login.",
            verification_tier=VerificationTier.TIER_C_STATIC,
        )
        llm_unauth = _ScriptedLLM(
            [
                {
                    "tool_calls": [
                        {
                            "id": "u1",
                            "function": {
                                "name": "blind_http_request",
                                "arguments": json.dumps(
                                    {"method": "GET", "path": "/api/admin/public-leak"}
                                ),
                            },
                        }
                    ]
                },
                {
                    "tool_calls": [
                        {
                            "id": "u2",
                            "function": {
                                "name": "submit_blind_verdict",
                                "arguments": json.dumps(
                                    {
                                        "verdict": "live_reproduced",
                                        "evidence_summary": "Returned UNAUTH_ADMIN_DUMP_5522",
                                    }
                                ),
                            },
                        }
                    ]
                },
            ]
        )
        async with ExternalStagingHttpTransport(base_url, allow_private_staging=True) as tr:
            res_unauth = await run_blind_reproduction_for_finding(
                unauth_finding, transport=tr, llm_service=llm_unauth, config=cfg, sessions=jar
            )
        assert res_unauth.verdict == "live_reproduced"
        assert "role" not in res_unauth.http_transcript[0]["request"]
        assert seen_requests[-1] == ("/api/admin/public-leak", "", "")

        # Case C: High-level run_single_finding_blind_reproduction forwards sessions too.
        llm_hl = _ScriptedLLM(
            [
                {
                    "tool_calls": [
                        {
                            "id": "h1",
                            "function": {
                                "name": "blind_http_request",
                                "arguments": json.dumps(
                                    {"method": "GET", "path": "/api/orders/101"}
                                ),
                            },
                        }
                    ]
                },
                {
                    "tool_calls": [
                        {
                            "id": "h2",
                            "function": {
                                "name": "submit_blind_verdict",
                                "arguments": json.dumps(
                                    {
                                        "verdict": "live_reproduced",
                                        "evidence_summary": "Returned AUTH_ORDER_LEAK_4411",
                                    }
                                ),
                            },
                        }
                    ]
                },
            ]
        )
        res_hl = await run_single_finding_blind_reproduction(
            idor_finding,
            config=cfg,
            llm_service=llm_hl,
            task_id="t-hl",
            project_root=tmp_path,
            sessions=jar,
        )
        assert res_hl.verdict == "live_reproduced"
        assert user_jwt not in json.dumps(res_hl.to_public_dict())

        # Case D: Composite chain respects session jar on authenticated step.
        chain = {
            "chain_id": "comp-v15",
            "verification_status": "static_hypothesis",
            "live_verified": False,
            "steps": [{"step": 1, "finding_id": "f-order", "role": "user_a"}],
        }
        chain_findings = {
            "f-order": {
                "finding_id": "f-order",
                "poc_script": "GET /api/orders/101",
                "expected_observation": "AUTH_ORDER_LEAK_4411",
            }
        }
        async with ExternalStagingHttpTransport(base_url, allow_private_staging=True) as tr:
            verified_chain = await run_composite_chain_live_verification(
                chain, chain_findings, tr, sessions=jar
            )
        assert verified_chain["live_verified"] is True
        dumped_chain = json.dumps(verified_chain["live_chain_evidence"])
        assert user_jwt not in dumped_chain
        assert user_cookie not in dumped_chain
    finally:
        server.shutdown()
        server.server_close()


_PATCH_DIFF = """--- a/app.py
+++ b/app.py
@@ -1,2 +1,2 @@
 def check_access(is_owner):
-    return True
+    return bool(is_owner)
"""


def test_patch_auto_verifier_accepts_fix_code_diff_injects_session_and_scrubs_secrets(
    tmp_path: Path,
) -> None:
    (tmp_path / "app.py").write_text(
        "def check_access(is_owner):\n    return True\n", encoding="utf-8"
    )
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_app.py").write_text(
        "def test_ok():\n    assert True\n", encoding="utf-8"
    )

    secret_jwt = _fake_jwt("alice_patch", "member")
    secret_cookie = "JSESS_PATCH_SECRET_3399"
    jar = MultiRoleSessionJar()
    jar.set_session(
        "user_a",
        headers={"Authorization": f"Bearer {secret_jwt}"},
        cookies={"JSESSIONID": secret_cookie},
        user_id="42",
        username="alice",
    )

    seen_auth: list[tuple[str, str | None, dict[str, str], dict[str, str]]] = []

    def _poc_runner(
        workspace: Path,
        phase: str,
        *,
        role: str,
        headers: dict[str, str],
        cookies: dict[str, str],
    ) -> bool:
        seen_auth.append((phase, role, dict(headers), dict(cookies)))
        # Exploit succeeds when vulnerable code returns True and caller holds user_a auth.
        code = (workspace / "app.py").read_text(encoding="utf-8")
        has_auth = (
            headers.get("Authorization") == f"Bearer {secret_jwt}"
            and cookies.get("JSESSIONID") == secret_cookie
        )
        return has_auth and ("return True" in code)

    # 1. Unified diff stored ONLY in fenced `fix_code` while `fix_diff` is empty.
    finding_fenced_fix_code = {
        "finding_id": "f-fix-code",
        "severity": "high",
        "verification_tier": "tier_a_live_verified",
        "title": "Authenticated IDOR in check_access",
        "file_path": "app.py",
        "fix_diff": "",
        "fix_code": f"```diff\n{_PATCH_DIFF}```",
    }
    outcome = verify_single_finding_patch(
        finding_fenced_fix_code,
        tmp_path,
        poc_runner=_poc_runner,
        sandbox_runner=lambda *_a, **_kw: (0, "1 passed", ""),
        sessions=jar,
    )
    assert outcome.patch_status == PATCH_VERIFIED
    assert outcome.after_exploit_blocked is True
    assert outcome.tests_passed is True
    assert seen_auth == [
        (
            "after",
            "user_a",
            {"Authorization": f"Bearer {secret_jwt}"},
            {"JSESSIONID": secret_cookie},
        )
    ]
    # Original repo file is strictly untouched.
    assert "return True" in (tmp_path / "app.py").read_text(encoding="utf-8")

    # 2. auto_verify_top_patches selects findings whose unified diff is in `fix_code`.
    outcomes = auto_verify_top_patches(
        [
            finding_fenced_fix_code,
            {
                "finding_id": "f-non-diff",
                "severity": "critical",
                "verification_tier": "tier_a_live_verified",
                "fix_diff": None,
                "fix_code": "return bool(is_owner)",
            },
            {
                "finding_id": "f-fix-diff",
                "severity": "critical",
                "verification_tier": "tier_a_live_verified",
                "title": "Authenticated IDOR via fix_diff",
                "fix_diff": _PATCH_DIFF,
            },
        ],
        tmp_path,
        max_auto=5,
        poc_runner=_poc_runner,
        sandbox_runner=lambda *_a, **_kw: (0, "1 passed", ""),
        sessions=jar,
    )
    assert set(outcomes) == {"f-fix-diff", "f-fix-code"}
    assert outcomes["f-fix-diff"].patch_status == PATCH_VERIFIED
    assert outcomes["f-fix-code"].patch_status == PATCH_VERIFIED

    # 3. Non-diff snippet in `fix_code` cleanly skips without PATCH_APPLY_ERROR.
    skip_out = verify_single_finding_patch(
        {"finding_id": "f-snip", "fix_diff": "", "fix_code": "return bool(is_owner)"},
        tmp_path,
    )
    assert skip_out.patch_status == PATCH_SKIPPED

    # 4. Path-traversal diff inside `fix_code` is strictly rejected with PATCH_APPLY_ERROR.
    bad_out = verify_single_finding_patch(
        {
            "finding_id": "f-trav-fc",
            "fix_diff": "",
            "fix_code": "--- a/../evil.py\n+++ b/../evil.py\n@@ -1 +1 @@\n-a\n+b\n",
        },
        tmp_path,
    )
    assert bad_out.patch_status == PATCH_APPLY_ERROR

    # 5. Session secrets leaked inside poc_runner exception are scrubbed from summary_excerpt.
    def _leaky_poc(_ws: Path, phase: str, **_kw: Any) -> bool:
        raise RuntimeError(f"boom auth={secret_jwt} cookie={secret_cookie}")

    leak_out = verify_single_finding_patch(
        finding_fenced_fix_code,
        tmp_path,
        poc_runner=_leaky_poc,
        sandbox_runner=lambda *_a, **_kw: (0, "ok", ""),
        sessions=jar,
    )
    assert secret_jwt not in leak_out.summary_excerpt
    assert secret_cookie not in leak_out.summary_excerpt


# ---------------------------------------------------------------------------
# 6. Wave 4: Unified-diff normalizer & JS env-fallback / API prefix fallbacks
# ---------------------------------------------------------------------------


def test_patch_normalizer_bare_hunk_single_and_multifile(tmp_path: Path) -> None:
    (tmp_path / "helpers").mkdir()
    (tmp_path / "helpers" / "storage.js").write_text(
        "const fs = require('fs');\n"
        "const path = require('path');\n"
        "\n"
        "function readFile(root, name) {\n"
        "  const target = path.join(root, name);\n"
        "  return fs.readFileSync(target);\n"
        "}\n"
        "\n"
        "module.exports = { readFile };\n",
        encoding="utf-8",
    )
    (tmp_path / "server.js").write_text(
        "const express = require('express');\n"
        "const app = express();\n"
        "app.use(helmet({ contentSecurityPolicy: false }));\n"
        "module.exports = app;\n",
        encoding="utf-8",
    )
    bare_multifile_diff = (
        "--- a/helpers/storage.js\n"
        "+++ b/helpers/storage.js\n"
        "@@\n"
        " const fs = require('fs');\n"
        "+const assert = require('assert');\n"
        "@@\n"
        " function readFile(root, name) {\n"
        "   const target = path.join(root, name);\n"
        "+  assert(target.startsWith(root));\n"
        "   return fs.readFileSync(target);\n"
        " }\n"
        "--- a/server.js\n"
        "+++ b/server.js\n"
        "@@\n"
        "-app.use(helmet({ contentSecurityPolicy: false }));\n"
        "+app.use(helmet());\n"
    )
    assert _looks_like_unified_diff(bare_multifile_diff) is True

    normalized = _normalize_unified_diff_for_workspace(tmp_path, bare_multifile_diff)
    assert "diff --git a/helpers/storage.js b/helpers/storage.js" in normalized
    assert "diff --git a/server.js b/server.js" in normalized
    assert "@@ -1,1 +1,2 @@" in normalized
    assert "@@ -4,4 +5,5 @@" in normalized
    assert "@@ -3,1 +3,1 @@" in normalized

    outcome = verify_single_finding_patch(
        {
            "finding_id": "f-bare-multi",
            "severity": "high",
            "verification_tier": "tier_a_live_verified",
            "file_path": "helpers/storage.js",
            "fix_diff": "",
            "fix_code": bare_multifile_diff,
        },
        tmp_path,
        poc_runner=lambda ws, phase="after": (
            "assert(" not in (ws / "helpers" / "storage.js").read_text()
        ),
        sandbox_runner=lambda *_a, **_kw: (0, "ok", ""),
    )
    assert outcome.patch_status == PATCH_VERIFIED
    assert outcome.after_exploit_blocked is True
    # Source workspace remains untouched.
    assert "assert(" not in (tmp_path / "helpers" / "storage.js").read_text(encoding="utf-8")


def test_patch_normalizer_headerless_off_by_n_sequential_hunks(tmp_path: Path) -> None:
    src = tmp_path / "Service.java"
    src.write_text(
        "class Service {\n"
        '    private final String a = "1";\n'
        "\n"
        "    String first(String x) {\n"
        "        return x.trim();\n"
        "    }\n"
        "\n"
        "    String second(String y) {\n"
        "        return y;\n"
        "    }\n"
        "\n"
        "    String third(String z) {\n"
        "        return z;\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    # Intentionally omit `diff --git` and shift hunk headers/counts off by N.
    skewed_diff = (
        "--- a/Service.java\n"
        "+++ b/Service.java\n"
        "@@ -99,1 +99,1 @@\n"
        "     String first(String x) {\n"
        "-        return x.trim();\n"
        "+        String clean = x.trim();\n"
        "+        return clean;\n"
        "     }\n"
        "@@ -7,2 +8,3 @@\n"
        "     String second(String y) {\n"
        "-        return y;\n"
        '+        if (y == null) return "";\n'
        "+        return y.trim();\n"
        "     }\n"
    )
    normalized = _normalize_unified_diff_for_workspace(tmp_path, skewed_diff)
    assert normalized.startswith("diff --git a/Service.java b/Service.java\n")
    assert "@@ -4,3 +4,4 @@" in normalized
    # Second hunk starts at old line 8; shifted by +1 from hunk 1 -> new line 9, 3 old -> 4 new.
    assert "@@ -8,3 +9,4 @@" in normalized

    outcome = verify_single_finding_patch(
        {
            "finding_id": "f-skewed",
            "severity": "high",
            "verification_tier": "tier_a_live_verified",
            "file_path": "Service.java",
            "fix_diff": skewed_diff,
        },
        tmp_path,
        poc_runner=lambda ws, phase="after": (
            "if (y == null)" not in (ws / "Service.java").read_text()
        ),
        sandbox_runner=lambda *_a, **_kw: (0, "ok", ""),
    )
    assert outcome.patch_status == PATCH_VERIFIED


def test_patch_normalizer_fails_closed_on_unmatched_empty_ambiguous_and_security(
    tmp_path: Path,
) -> None:
    (tmp_path / "dup.py").write_text(
        "x = 1\ny = 2\nx = 1\ny = 2\n",
        encoding="utf-8",
    )
    # 1. Unmatched context fails closed with PATCH_APPLY_ERROR.
    unmatched = "--- a/dup.py\n+++ b/dup.py\n@@\n-missing_line()\n+fixed_line()\n"
    out_unmatched = verify_single_finding_patch(
        {"finding_id": "f-unmatch", "fix_diff": unmatched},
        tmp_path,
    )
    assert out_unmatched.patch_status == PATCH_APPLY_ERROR

    # 2. Empty old lines (pure insertion with no context) fails closed.
    empty_old = "--- a/dup.py\n+++ b/dup.py\n@@\n+added = 1\n"
    out_empty = verify_single_finding_patch(
        {"finding_id": "f-empty-old", "fix_diff": empty_old},
        tmp_path,
    )
    assert out_empty.patch_status == PATCH_APPLY_ERROR

    # 3. Ambiguous bare hunk context fails closed.
    ambig = "--- a/dup.py\n+++ b/dup.py\n@@\n x = 1\n-y = 2\n+y = 3\n"
    out_ambig = verify_single_finding_patch(
        {"finding_id": "f-ambig", "fix_diff": ambig},
        tmp_path,
    )
    assert out_ambig.patch_status == PATCH_APPLY_ERROR

    # 4. Path traversal & symlink mode stay blocked.
    trav = "--- a/../evil.py\n+++ b/../evil.py\n@@\n-x = 1\n+x = 2\n"
    assert (
        verify_single_finding_patch({"finding_id": "f-t", "fix_diff": trav}, tmp_path).patch_status
        == PATCH_APPLY_ERROR
    )
    sym_mode = "diff --git a/dup.py b/dup.py\nnew mode 120000\n--- a/dup.py\n+++ b/dup.py\n@@\n-x = 1\n+x = 2\n"
    assert (
        verify_single_finding_patch(
            {"finding_id": "f-sm", "fix_diff": sym_mode}, tmp_path
        ).patch_status
        == PATCH_APPLY_ERROR
    )


def test_js_env_fallback_seed_extraction_and_auth_prefix_fallback(tmp_path: Path) -> None:
    admin_pw = "JsEnvOr!Fallback#91"
    member_pw = "JsNullish?Fallback#42"
    inline_pw = "JsInline!Fallback#77"
    db_dir = tmp_path / "backend" / "database"
    db_dir.mkdir(parents=True)
    (db_dir / "seed.js").write_text(
        f"""
        const bcrypt = require("bcryptjs");
        const adminPass = process.env.SEED_ADMIN_PASSWORD || "{admin_pw}";
        let memberPass = (process.env.SEED_MEMBER_PASSWORD ?? (process.env.ALT_PW || "{member_pw}"));
        const users = [
          {{ username: "boss", email: "boss@app.local", password: await bcrypt.hash(adminPass, 10), role: "admin" }},
          {{ username: "alice", email: "alice@app.local", password: bcrypt.hashSync(memberPass, 10), role: "member" }},
          {{ username: "bob", email: "bob@app.local", password: process.env.BOB_PW ?? "{inline_pw}", role: "member" }},
        ];
        """,
        encoding="utf-8",
    )
    creds = {
        "boss@app.local": (admin_pw, "admin", 1),
        "alice@app.local": (member_pw, "member", 2),
        "bob@app.local": (inline_pw, "member", 3),
    }
    seen_paths: list[str] = []

    class _PrefixedAuthHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            seen_paths.append(self.path)
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8") if length else "{}"
            # Unprefixed /login returns 404; mounted at /api/auth/login!
            if self.path != "/api/auth/login":
                self.send_response(404)
                self.end_headers()
                return
            payload = json.loads(raw or "{}")
            entry = creds.get(payload.get("email", ""))
            if entry and entry[0] == payload.get("password"):
                tok = _fake_jwt(payload["email"].split("@")[0], entry[1])
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"token": tok, "id": entry[2]}).encode("utf-8"))
                return
            self.send_response(401)
            self.end_headers()

    server, base_url = _start_server(_PrefixedAuthHandler)
    try:
        stack = _LoopbackStack(base_url, tmp_path)
        # route_matrix only reports unprefixed /login (router mounted under /api/auth).
        jar = provision_multirole_sessions(
            stack,
            route_matrix={"routes": [{"method": "POST", "path": "/login"}]},
            seed_accounts=True,
        )
        assert jar.available_roles() == ["user_a", "user_b", "admin"]
        assert "/login" in seen_paths
        assert "/api/auth/login" in seen_paths
        assert seen_paths.index("/login") < seen_paths.index("/api/auth/login")
        for pw in (admin_pw, member_pw, inline_pw):
            assert pw in jar.secret_values()
        pub_dump = json.dumps(jar.to_public_dict(), ensure_ascii=False)
        for secret in (
            admin_pw,
            member_pw,
            inline_pw,
            "boss",
            "alice",
            "bob",
            *jar.secret_values(),
        ):
            assert secret not in pub_dump
    finally:
        server.shutdown()
        server.server_close()


def test_realworld_api_users_fallback_without_route_matrix(tmp_path: Path) -> None:
    users: dict[str, tuple[str, str, int]] = {}
    next_id = 500

    class _RealWorldHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            nonlocal next_id
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8") if length else "{}"
            payload = json.loads(raw or "{}")
            nested = payload.get("user")
            if self.path == "/api/users":
                if not isinstance(nested, dict) or not {"email", "password", "username"}.issubset(
                    nested
                ):
                    self.send_response(422)
                    self.end_headers()
                    return
                next_id += 1
                users[nested["email"]] = (nested["username"], nested["password"], next_id)
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(
                    json.dumps(
                        {
                            "user": {
                                "id": next_id,
                                "email": nested["email"],
                                "username": nested["username"],
                            }
                        }
                    ).encode("utf-8")
                )
                return
            if self.path == "/api/users/login":
                if not isinstance(nested, dict) or not {"email", "password"}.issubset(nested):
                    self.send_response(422)
                    self.end_headers()
                    return
                rec = users.get(nested["email"])
                if rec and rec[1] == nested["password"]:
                    tok = _fake_jwt(rec[0], "user")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(
                        json.dumps(
                            {"user": {"id": rec[2], "username": rec[0], "token": tok}}
                        ).encode("utf-8")
                    )
                    return
                self.send_response(401)
                self.end_headers()
                return
            self.send_response(404)
            self.end_headers()

    server, base_url = _start_server(_RealWorldHandler)
    try:
        stack = _LoopbackStack(base_url, tmp_path)
        # Empty route_matrix must still discover RealWorld /api/users + /api/users/login fallbacks.
        jar = provision_multirole_sessions(stack, route_matrix={"routes": []}, seed_accounts=True)
        assert jar.available_roles() == ["user_a", "user_b"]
        assert "admin" in jar.skipped_roles
        assert jar.get_session("user_a")["user_id"] == 501
        assert jar.get_session("user_b")["user_id"] == 502
        pub_dump = json.dumps(jar.to_public_dict(), ensure_ascii=False)
        for secret in jar.secret_values():
            assert secret not in pub_dump
    finally:
        server.shutdown()
        server.server_close()
