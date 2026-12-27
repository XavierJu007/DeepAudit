"""ShadowLens v16 tests: double-redaction fix, role_credentials, generic SQL seeding, and session harvesting."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock
from uuid import uuid4

import bcrypt
import httpx
import pytest
from fastapi import FastAPI
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.endpoints import agent_tasks
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import AgentFinding, AgentTask, AgentTaskStatus, VerificationTier
from app.models.project import Project
from app.models.user import User
from app.services.audit_engine import live_authz_prober
from app.services.audit_engine.blackboard import CandidateFinding
from app.services.audit_engine.blind_reproducer import (
    BlindReproResult,
    ExternalStagingHttpTransport,
    LiveVerificationConfig,
    RoleCredentialSpec,
    _harvest_session_from_step,
    _redact_text_secrets,
    apply_blind_repro_to_finding_row,
    deserialize_live_verification_from_storage,
    redact_blind_repro_payload,
    redact_secret_value,
    redact_transcript_entry,
    run_blind_reproduction_for_finding,
    run_single_finding_blind_reproduction,
    sanitize_live_verification_for_response,
    serialize_live_verification_for_storage,
    strip_live_verification_secrets,
)
from app.services.audit_engine.live_authz_prober import (
    LoopBoundStackAdapter,
    MultiRoleSessionJar,
    _redact_text,
    _seed_generic_sql_accounts,
    provision_multirole_sessions,
)
from app.utils.redaction import redact_secrets


def _fake_jwt(sub: str) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    pay = base64.urlsafe_b64encode(json.dumps({"sub": sub}).encode()).decode().rstrip("=")
    return f"{hdr}.{pay}.sig_{sub}_v16_9f8e7d"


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


def _start_server(handler_cls: type[BaseHTTPRequestHandler]):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


# ============ 1. Double-Redaction Fix & Idempotence ============


@pytest.mark.parametrize(
    "placeholder",
    [
        "[REDACTED]",
        "[REDACTED len=9]",
        "ses...[REDACTED len=22]",
        "...[REDACTED len=4]",
        "Bearer eyJ...[REDACTED len=36]",
        "Bearer [REDACTED len=6]",
        "Token abc...[REDACTED]",
    ],
)
def test_redact_secret_value_is_idempotent_on_placeholders(placeholder: str) -> None:
    assert redact_secret_value(placeholder) == placeholder


@pytest.mark.parametrize(
    "real_secret",
    [
        "REDACTED",
        "my_REDACTED_secret_token_99",
        "Bearer fake_REDACTED_jwt_12345",
        "prefix[REDACTED]suffix",
        "abc...[REDACTED]extra",
    ],
)
def test_redact_secret_value_still_redacts_real_secrets_containing_redacted(
    real_secret: str,
) -> None:
    redacted = redact_secret_value(real_secret)
    assert redacted != real_secret
    assert "[REDACTED" in redacted
    # Second pass must be idempotent.
    assert redact_secret_value(redacted) == redacted


def test_redact_text_secrets_and_payload_idempotence() -> None:
    # Fresh JSON-like text must never split `[REDACTED len=N]` into `[REDACTED] len=N]`.
    once = _redact_text_secrets('{"token":"secret123","note":"ok"}')
    assert "secret123" not in once
    assert "len=" not in once
    assert once == '{"token":[REDACTED],"note":"ok"}'
    assert _redact_text_secrets(once) == once

    # Pre-redacted placeholders must not double-wrap.
    for sample in (
        '{"token":[REDACTED len=9]}',
        '"token":"[REDACTED len=9]"',
        "Bearer eyJ...[REDACTED len=36]",
        '\\"token\\":[REDACTED] len=9]] len=9]] len=9]]',
    ):
        r1 = _redact_text_secrets(sample)
        r2 = _redact_text_secrets(r1)
        assert r1 == r2, f"Not idempotent for {sample!r}: {r1!r} -> {r2!r}"
        assert r1.count("len=9]") <= sample.count("len=9]")

    # live_authz_prober._redact_text idempotence too.
    for sample in (
        '{"token":"raw_secret_xyz_123"}',
        '{"token":[REDACTED len=9]}',
        "token=ses...[REDACTED len=22]",
        "Bearer eyJ...[REDACTED len=36]",
    ):
        p1 = _redact_text(sample, ("raw_secret_xyz_123",))
        p2 = _redact_text(p1, ("raw_secret_xyz_123",))
        assert "raw_secret_xyz_123" not in p1
        assert p1 == p2

    # Full payload idempotence including role_credentials stripping.
    payload = {
        "verdict": "live_reproduced",
        "evidence_summary": 'POST /api/login returned {"token":"super_tok_98765"}',
        "error": "token=[REDACTED len=9]",
        "downgrade_reason": "password=my_secret_pass_1234",
        "role_credentials": {"admin": {"username": "root", "password": "pw"}},
        "role_credentials_encrypted": "gAAAAABfake",
        "http_transcript": [
            {
                "step": 1,
                "request": {
                    "method": "POST",
                    "path": "/api/login?token=query_tok_12345",
                    "headers": {
                        "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.abcdef",
                        "X-Session-Token": "sess_tok_abcdefghij",
                    },
                    "cookies": {"sid": "cookie_val_99887766"},
                    "body": {"username": "admin", "password": "my_secret_pass_1234"},
                },
                "status_code": 200,
                "headers": {"Set-Cookie": "sid=cookie_val_99887766; Path=/; HttpOnly"},
                "set_cookies": ["sid=cookie_val_99887766; Path=/; HttpOnly"],
                "body_preview": '{"token":"super_tok_98765","note":"ok"}',
                "error": None,
            }
        ],
    }
    first = redact_blind_repro_payload(payload, extra_secrets=("my_secret_pass_1234",))
    second = redact_blind_repro_payload(first, extra_secrets=("my_secret_pass_1234",))
    assert first == second
    dumped = json.dumps(first)
    for leaked in (
        "super_tok_98765",
        "my_secret_pass_1234",
        "query_tok_12345",
        "sess_tok_abcdefghij",
        "cookie_val_99887766",
        "gAAAAABfake",
    ):
        assert leaked not in dumped
    assert "role_credentials" not in first
    assert "role_credentials_encrypted" not in first
    assert "len=9]]" not in dumped


# ============ 2. RoleCredentialSpec Validation & Fernet Storage ============


def test_role_credential_spec_validation_and_fernet_roundtrip() -> None:
    # Reject invalid role key.
    with pytest.raises(ValidationError, match="Unsupported role key"):
        LiveVerificationConfig(
            mode="managed_stack",
            role_credentials={"superadmin": {"username": "a", "password": "pw"}},  # type: ignore[arg-type]
        )

    # Require at least one of password, headers, or cookies.
    with pytest.raises(ValidationError, match="at least one"):
        RoleCredentialSpec(username="alice")

    # Reject CRLF/null in headers, cookies, password, username.
    with pytest.raises(ValidationError, match="Control character"):
        RoleCredentialSpec(headers={"X-Auth": "ok\r\nEvil: 1"})
    with pytest.raises(ValidationError, match="Control character"):
        RoleCredentialSpec(cookies={"sid": "abc\x00def"})
    with pytest.raises(ValidationError, match="Control character"):
        RoleCredentialSpec(username="bad\nuser", password="pw")
    with pytest.raises(ValidationError, match="Control character"):
        RoleCredentialSpec(username="user", password="bad\rpw")

    # Enforce key-count and length bounds.
    with pytest.raises(ValidationError, match="at most 32"):
        RoleCredentialSpec(headers={f"H-{i}": "v" for i in range(33)})
    with pytest.raises(ValidationError, match="maximum length"):
        RoleCredentialSpec(username="u", password="x" * 4097)

    # Valid Fernet serialize/deserialize/sanitize round-trip.
    cfg = LiveVerificationConfig(
        mode="external_staging",
        staging_url="http://127.0.0.1:8080",
        allow_private_staging=True,
        role_credentials={
            "user_a": RoleCredentialSpec(
                username="alice",
                password="AliceSecretPassword!1",
            ),
            "admin": RoleCredentialSpec(
                headers={"Authorization": "Bearer AdminPreissuedToken!99"},
                cookies={"sid": "AdminCookieSecret!77"},
            ),
        },
    )
    stored = serialize_live_verification_for_storage(cfg)
    assert stored is not None
    assert stored["has_role_credentials"] is True
    assert stored["configured_roles"] == ["admin", "user_a"]
    assert "role_credentials" not in stored
    enc = stored["role_credentials_encrypted"]
    assert isinstance(enc, str) and enc.startswith("gAAAAA")
    stored_json = json.dumps(stored)
    for secret in ("AliceSecretPassword!1", "AdminPreissuedToken!99", "AdminCookieSecret!77"):
        assert secret not in stored_json

    # Re-serializing without new plaintext preserves ciphertext and configured_roles.
    reserialized = serialize_live_verification_for_storage(stored)
    assert reserialized is not None
    assert reserialized["role_credentials_encrypted"] == enc
    assert reserialized["has_role_credentials"] is True
    assert reserialized["configured_roles"] == ["admin", "user_a"]

    # Decrypt in memory.
    restored = deserialize_live_verification_from_storage(stored)
    assert restored.role_credentials is not None
    assert restored.role_credentials["user_a"].password == "AliceSecretPassword!1"
    assert restored.role_credentials["admin"].cookies == {"sid": "AdminCookieSecret!77"}

    # Sanitize and strip remove both plaintext and ciphertext.
    sanitized = sanitize_live_verification_for_response(stored)
    assert sanitized is not None
    assert sanitized["has_role_credentials"] is True
    assert sanitized["configured_roles"] == ["admin", "user_a"]
    assert "role_credentials" not in sanitized
    assert "role_credentials_encrypted" not in sanitized

    stripped = strip_live_verification_secrets(
        {"live_verification": stored, "nested": {"role_credentials_encrypted": enc}}
    )
    assert stripped is not None
    assert "role_credentials_encrypted" not in json.dumps(stripped)
    assert stripped["live_verification"]["configured_roles"] == ["admin", "user_a"]


# ============ 3. Priority 0 role_credentials & Generic SQL Seeding ============


def test_provision_multirole_sessions_priority0_both_modes_and_recipe_recording() -> None:
    admin_pw = "AdmPrio0!Pass#1"
    user_a_hdr = "Bearer PreissuedUserAToken!22"
    user_a_cookie = "ua_pre_cookie_secret_33"
    seen_logins: list[dict[str, Any]] = []

    class _LoginHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8") if length else "{}"
            payload = json.loads(raw)
            seen_logins.append({"path": self.path, "payload": payload})
            if self.path == "/api/login" and payload.get("username") == "ops_admin":
                if payload.get("password") == admin_pw:
                    body = json.dumps({"session_id": f"sess_{len(seen_logins)}_abcdef12"}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Set-Cookie", f"AUTH=ck_{len(seen_logins)}_xyz987; Path=/")
                    self.end_headers()
                    self.wfile.write(body)
                    return
            self.send_response(401)
            self.end_headers()

    server, base_url = _start_server(_LoginHandler)
    try:
        # Plain dict + RoleCredentialSpec on external_staging!
        ext_transport = ExternalStagingHttpTransport(base_url, allow_private_staging=True)
        role_creds = {
            "admin": RoleCredentialSpec(username="ops_admin", password=admin_pw),
            "user_a": {"headers": {"Authorization": user_a_hdr}, "cookies": {"sid": user_a_cookie}},
        }
        jar = provision_multirole_sessions(
            ext_transport,
            route_matrix={"routes": [{"method": "POST", "path": "/api/login"}]},
            seed_accounts=True,
            role_credentials=role_creds,
        )
        assert jar.available_roles() == ["user_a", "admin"]
        assert jar.as_headers("admin")["X-Session-Token"] == "sess_1_abcdef12"
        assert jar.as_cookies("admin")["AUTH"] == "ck_1_xyz987"
        assert jar.as_headers("user_a")["Authorization"] == user_a_hdr
        assert jar.as_cookies("user_a")["sid"] == user_a_cookie
        assert "user_b" in jar.skipped_roles

        # Login recipe stored strictly in memory (hidden from repr & to_public_dict).
        recipes = jar.get_login_recipes()
        assert "admin" in recipes
        assert recipes["admin"]["path"] == "/api/login"
        assert recipes["admin"]["body"]["password"] == admin_pw
        # Mutating returned copy must not affect internal recipe.
        recipes["admin"]["path"] = "/mutated"
        assert jar.get_login_recipes()["admin"]["path"] == "/api/login"

        pub_dump = json.dumps(jar.to_public_dict())
        for secret in (admin_pw, user_a_hdr, user_a_cookie, "sess_1_abcdef12", "ck_1_xyz987"):
            assert secret not in pub_dump
            assert secret not in repr(jar)

        # Replaying recipe against fresh stack obtains brand-new session (never stale cookies).
        replayed = jar.replay_login_recipes(ext_transport)
        assert replayed.available_roles() == ["admin"]
        assert replayed.as_cookies("admin")["AUTH"] == "ck_2_xyz987"
        assert replayed.as_cookies("admin")["AUTH"] != jar.as_cookies("admin")["AUTH"]
        assert replayed.as_headers("admin")["X-Session-Token"] == "sess_2_abcdef12"
    finally:
        server.shutdown()
        server.server_close()


def test_generic_sql_seeding_postgres_bcrypt_and_mysql_pbkdf2_and_ambiguous_skips() -> None:
    # 1. PostgreSQL `users` table with bcrypt sample hash.
    pg_sample = bcrypt.hashpw(b"sample", bcrypt.gensalt(rounds=4, prefix=b"2b")).decode()
    pg_inserted: list[tuple[str, str]] = []
    pg_c = MagicMock()

    def _pg_exec(cmd, **kwargs):
        assert kwargs["environment"]["PGPASSWORD"] == "pg_secret"
        assert "pg_secret" not in " ".join(cmd)
        sql = base64.b64decode(kwargs["environment"]["SL_SQL_B64"]).decode()
        if "pg_tables" in sql:
            return SimpleNamespace(exit_code=0, output=(b"users\n", b""))
        if "information_schema.columns" in sql:
            cols = "\n".join(
                [
                    "id\tNO\tnextval('users_id_seq')\tNO\tinteger",
                    "username\tNO\t\tNO\tcharacter varying",
                    "email\tNO\t\tNO\tcharacter varying",
                    "password_hash\tNO\t\tNO\tcharacter varying",
                    "role\tNO\t'user'\tNO\tcharacter varying",
                ]
            )
            return SimpleNamespace(exit_code=0, output=(cols.encode(), b""))
        if sql.startswith("SELECT password_hash, role FROM users"):
            return SimpleNamespace(
                exit_code=0, output=(f"{pg_sample}\tadmin\n{pg_sample}\tmember\n".encode(), b"")
            )
        if sql.startswith("INSERT INTO users"):
            m = re.search(r"VALUES \('([^']+)', '[^']+', '([^']+)', '([^']+)'\)", sql)
            assert m is not None
            pg_inserted.append((m.group(1), m.group(2)))
            assert m.group(3) in {"admin", "member"}
            return SimpleNamespace(exit_code=0, output=(f"{10 + len(pg_inserted)}\n".encode(), b""))
        return SimpleNamespace(exit_code=1, output=(b"", b"unexpected"))

    pg_c.exec_run.side_effect = _pg_exec
    pg_creds = {"admin": ("sl_adm_1", "AdmPgPass!1"), "user_a": ("sl_ua_1", "UserPgPass!2")}
    pg_ids, pg_notes = _seed_generic_sql_accounts("postgres", pg_c, "appdb", "pg_secret", pg_creds)
    assert set(pg_ids) == {"admin", "user_a"}
    assert bcrypt.checkpw(b"AdmPgPass!1", pg_inserted[0][1].encode())
    assert bcrypt.checkpw(b"UserPgPass!2", pg_inserted[1][1].encode())
    assert any("bcrypt" in n for n in pg_notes)

    # 1b. PHP/Laravel `$2y$` bcrypt sample hash produces valid `$2y$` hash (no ValueError).
    pg_2y_sample = "$2y$" + pg_sample[4:]
    pg_2y_inserted: list[str] = []
    pg2y_c = MagicMock()

    def _pg2y_exec(cmd, **kwargs):
        sql = base64.b64decode(kwargs["environment"]["SL_SQL_B64"]).decode()
        if "pg_tables" in sql:
            return SimpleNamespace(exit_code=0, output=(b"users\n", b""))
        if "information_schema.columns" in sql:
            cols = (
                "id\tNO\tnextval('s')\tNO\tinteger\n"
                "username\tNO\t\tNO\tvarchar\n"
                "password_hash\tNO\t\tNO\tvarchar\n"
            )
            return SimpleNamespace(exit_code=0, output=(cols.encode(), b""))
        if sql.startswith("SELECT password_hash FROM users"):
            return SimpleNamespace(exit_code=0, output=(pg_2y_sample.encode(), b""))
        if sql.startswith("INSERT INTO users"):
            m = re.search(r"VALUES \('[^']+', '([^']+)'\)", sql)
            assert m is not None
            pg_2y_inserted.append(m.group(1))
            return SimpleNamespace(exit_code=0, output=(b"99\n", b""))
        return SimpleNamespace(exit_code=1, output=(b"", b"unexpected"))

    pg2y_c.exec_run.side_effect = _pg2y_exec
    ids_2y, _ = _seed_generic_sql_accounts(
        "postgres", pg2y_c, "appdb", "pg_secret", {"user_a": ("sl_ua_2y", "TwoYPass!5")}
    )
    assert ids_2y == {"user_a": "99"}
    assert pg_2y_inserted[0].startswith("$2y$")
    assert bcrypt.checkpw(b"TwoYPass!5", ("$2b$" + pg_2y_inserted[0][4:]).encode())

    # 2. MySQL `portal_user` with pbkdf2_sha256$<iters>$<salt>$<hexhash>.
    sample_dk = hashlib.pbkdf2_hmac("sha256", b"x", b"somesalt", 10000).hex()
    mysql_sample = f"pbkdf2_sha256$10000$somesalt${sample_dk}"
    mysql_inserted: list[tuple[str, str]] = []
    my_c = MagicMock()

    def _my_exec(cmd, **kwargs):
        assert kwargs["environment"]["MYSQL_PWD"] == "my_secret"
        sql = base64.b64decode(kwargs["environment"]["SL_SQL_B64"]).decode()
        if sql == "SHOW TABLES;":
            return SimpleNamespace(exit_code=0, output=(b"portal_user\n", b""))
        if "INFORMATION_SCHEMA.COLUMNS" in sql:
            cols = "\n".join(
                [
                    "id\tNO\t\tauto_increment\tint",
                    "username\tNO\t\t\tvarchar",
                    "password\tNO\t\t\tvarchar",
                ]
            )
            return SimpleNamespace(exit_code=0, output=(cols.encode(), b""))
        if sql.startswith("SELECT password FROM portal_user"):
            return SimpleNamespace(exit_code=0, output=(mysql_sample.encode(), b""))
        if sql.startswith("INSERT INTO portal_user"):
            m = re.search(r"VALUES \('([^']+)', '([^']+)'\)", sql)
            assert m is not None
            mysql_inserted.append((m.group(1), m.group(2)))
            return SimpleNamespace(exit_code=0, output=(b"42\n", b""))
        return SimpleNamespace(exit_code=1, output=(b"", b"unexpected"))

    my_c.exec_run.side_effect = _my_exec
    my_ids, my_notes = _seed_generic_sql_accounts(
        "mysql", my_c, "portal", "my_secret", {"user_a": ("sl_ua_2", "Pbkdf2Pass!9")}
    )
    assert my_ids == {"user_a": "42"}
    _, iters_s, salt_s, digest_hex = mysql_inserted[0][1].split("$")
    assert (
        hashlib.pbkdf2_hmac("sha256", b"Pbkdf2Pass!9", salt_s.encode(), int(iters_s)).hex()
        == digest_hex
    )
    assert any("pbkdf2_sha256" in n for n in my_notes)

    # 3. Ambiguous salted hex MD5 must skip cleanly without inserting garbage.
    amb_c = MagicMock()
    amb_hash = hashlib.md5(b"something").hexdigest()

    def _amb_exec(cmd, **kwargs):
        sql = base64.b64decode(kwargs["environment"]["SL_SQL_B64"]).decode()
        assert not sql.startswith("INSERT")
        if sql == "SHOW TABLES;":
            return SimpleNamespace(exit_code=0, output=(b"users\n", b""))
        if "INFORMATION_SCHEMA.COLUMNS" in sql:
            cols = "id\tNO\t\tauto_increment\tint\nusername\tNO\t\t\tvarchar\npassword\tNO\t\t\tvarchar\nsalt\tNO\t\t\tvarchar\n"
            return SimpleNamespace(exit_code=0, output=(cols.encode(), b""))
        return SimpleNamespace(exit_code=0, output=(amb_hash.encode(), b""))

    amb_c.exec_run.side_effect = _amb_exec
    amb_ids, amb_notes = _seed_generic_sql_accounts(
        "mysql", amb_c, "app", "pw", {"user_a": ("sl_ua_3", "SomePass!3")}
    )
    assert amb_ids == {}
    assert any("ambiguous" in n.lower() for n in amb_notes)

    # 4. Unsupported required NOT NULL column without default skips cleanly.
    req_c = MagicMock()

    def _req_exec(cmd, **kwargs):
        sql = base64.b64decode(kwargs["environment"]["SL_SQL_B64"]).decode()
        assert not sql.startswith("INSERT")
        if "pg_tables" in sql:
            return SimpleNamespace(exit_code=0, output=(b"accounts\n", b""))
        if "information_schema.columns" in sql:
            cols = (
                "id\tNO\tnextval('s')\tNO\tinteger\n"
                "email\tNO\t\tNO\tvarchar\n"
                "password_hash\tNO\t\tNO\tvarchar\n"
                "tenant_code\tNO\t\tNO\tvarchar\n"
            )
            return SimpleNamespace(exit_code=0, output=(cols.encode(), b""))
        return SimpleNamespace(exit_code=0, output=(pg_sample.encode(), b""))

    req_c.exec_run.side_effect = _req_exec
    req_ids, req_notes = _seed_generic_sql_accounts(
        "postgres", req_c, "app", "pw", {"user_a": ("sl_ua_4", "SomePass!4")}
    )
    assert req_ids == {}
    assert any("tenant_code" in n for n in req_notes)


# ============ 4. Cross-Finding Session Harvesting & Replay ============


@pytest.mark.asyncio
async def test_session_harvesting_across_findings_and_recipe_replay() -> None:
    bob_pw = "BobHarvestPass!88"
    adm_pw = "AdmHarvestPass!99"
    token_seq = 0

    class _HarvestHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            nonlocal token_seq
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            if self.path == "/api/auth/login":
                u, p = payload.get("username"), payload.get("password")
                if (u == "bob" and p == bob_pw) or (u == "admin" and p == adm_pw):
                    token_seq += 1
                    tok = f"harvest_tok_{u}_{token_seq}_secret99"
                    ck = f"harvest_ck_{u}_{token_seq}_secret88"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Set-Cookie", f"SESSION={ck}; Path=/; HttpOnly")
                    self.end_headers()
                    self.wfile.write(json.dumps({"data": {"access_token": tok}}).encode())
                    return
            self.send_response(401)
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/api/orders/me":
                auth = self.headers.get("Authorization", "")
                xsess = self.headers.get("X-Session-Token", "")
                if auth.startswith("Bearer harvest_tok_bob_") and xsess.startswith(
                    "harvest_tok_bob_"
                ):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"order":"ORDER_HARVEST_OK_771"}')
                    return
            self.send_response(401)
            self.end_headers()

    server, base_url = _start_server(_HarvestHandler)
    try:
        jar = MultiRoleSessionJar()
        cfg = LiveVerificationConfig(
            mode="external_staging",
            staging_url=base_url,
            allow_private_staging=True,
            enable_enrichment_retry=False,
        )
        finding_login = CandidateFinding(
            finding_id="f-login",
            author_agent_id="h1",
            title="Login exposes session token",
            vulnerability_type="broken_auth",
            severity="high",
            summary="POST /api/auth/login returns token used as X-Session-Token.",
            poc_script="POST /api/auth/login with X-Session-Token usage",
            verification_tier=VerificationTier.TIER_C_STATIC,
        )
        llm_1 = _ScriptedLLM(
            [
                {
                    "tool_calls": [
                        {
                            "id": "c1",
                            "function": {
                                "name": "blind_http_request",
                                "arguments": json.dumps(
                                    {
                                        "method": "POST",
                                        "path": "/api/auth/login",
                                        "body": {"username": "bob", "password": bob_pw},
                                    }
                                ),
                            },
                        }
                    ]
                },
                # Duplicate login with same username must NOT clobber user_b.
                {
                    "tool_calls": [
                        {
                            "id": "c2",
                            "function": {
                                "name": "blind_http_request",
                                "arguments": json.dumps(
                                    {
                                        "method": "POST",
                                        "path": "/api/auth/login",
                                        "body": {"username": "bob", "password": bob_pw},
                                    }
                                ),
                            },
                        }
                    ]
                },
                # Admin login goes into "admin" slot.
                {
                    "tool_calls": [
                        {
                            "id": "c3",
                            "function": {
                                "name": "blind_http_request",
                                "arguments": json.dumps(
                                    {
                                        "method": "POST",
                                        "path": "/api/auth/login",
                                        "body": {"username": "admin", "password": adm_pw},
                                    }
                                ),
                            },
                        }
                    ]
                },
                {
                    "tool_calls": [
                        {
                            "id": "c4",
                            "function": {
                                "name": "submit_blind_verdict",
                                "arguments": json.dumps(
                                    {
                                        "verdict": "report_incomplete",
                                        "evidence_summary": "Captured login response",
                                    }
                                ),
                            },
                        }
                    ]
                },
            ]
        )
        async with ExternalStagingHttpTransport(base_url, allow_private_staging=True) as tr:
            res_1 = await run_blind_reproduction_for_finding(
                finding_login, transport=tr, llm_service=llm_1, config=cfg, sessions=jar
            )

        assert jar.available_roles() == ["user_a", "admin"]
        assert jar.as_headers("user_a")["X-Session-Token"] == "harvest_tok_bob_1_secret99"
        assert jar.as_headers("user_a")["Authorization"] == "Bearer harvest_tok_bob_1_secret99"
        assert jar.as_cookies("user_a")["SESSION"] == "harvest_ck_bob_1_secret88"
        assert jar.get_session("admin")["username"] == "admin"

        # Harvested secrets MUST be scrubbed from LLM observations AND final transcript.
        obs_msg = json.dumps(llm_1.calls[1]["messages"])
        pub_res_1 = json.dumps(res_1.to_public_dict())
        for secret in (
            bob_pw,
            adm_pw,
            "harvest_tok_bob_1_secret99",
            "harvest_ck_bob_1_secret88",
            "harvest_tok_admin_3_secret99",
        ):
            assert secret not in pub_res_1
        assert "harvest_tok_bob_1_secret99" not in obs_msg
        assert "harvest_ck_bob_1_secret88" not in obs_msg

        # Second finding automatically reuses harvested user_a session!
        finding_orders = CandidateFinding(
            finding_id="f-orders",
            author_agent_id="h1",
            title="Authenticated IDOR on orders",
            vulnerability_type="idor",
            severity="high",
            summary="Logged-in user accesses /api/orders/me returning ORDER_HARVEST_OK_771.",
            verification_tier=VerificationTier.TIER_C_STATIC,
        )
        llm_2 = _ScriptedLLM(
            [
                {
                    "tool_calls": [
                        {
                            "id": "d1",
                            "function": {
                                "name": "blind_http_request",
                                "arguments": json.dumps(
                                    {"method": "GET", "path": "/api/orders/me"}
                                ),
                            },
                        }
                    ]
                },
                {
                    "tool_calls": [
                        {
                            "id": "d2",
                            "function": {
                                "name": "submit_blind_verdict",
                                "arguments": json.dumps(
                                    {
                                        "verdict": "live_reproduced",
                                        "evidence_summary": "Returned ORDER_HARVEST_OK_771",
                                    }
                                ),
                            },
                        }
                    ]
                },
            ]
        )
        async with ExternalStagingHttpTransport(base_url, allow_private_staging=True) as tr:
            res_2 = await run_blind_reproduction_for_finding(
                finding_orders, transport=tr, llm_service=llm_2, config=cfg, sessions=jar
            )
        assert res_2.verdict == "live_reproduced"
        assert res_2.http_transcript[0]["request"]["role"] == "user_a"

        # Replay recorded login recipes against fresh transport yields fresh tokens.
        fresh_tr = ExternalStagingHttpTransport(base_url, allow_private_staging=True)
        replayed = jar.replay_login_recipes(fresh_tr)
        assert replayed.available_roles() == ["user_a", "admin"]
        assert replayed.as_cookies("user_a")["SESSION"] != jar.as_cookies("user_a")["SESSION"]

        # Failed replay marks role skipped without leaking secrets.
        dead_stack = SimpleNamespace(
            _probe_http_sync=lambda *_a, **_kw: {
                "status_code": 401,
                "headers": {},
                "set_cookies": [],
                "body_preview": "",
                "error": None,
            }
        )
        failed = jar.replay_login_recipes(dead_stack)
        assert failed.available_roles() == []
        assert set(failed.skipped_roles) == {"user_a", "admin"}
        assert bob_pw not in json.dumps(failed.to_public_dict())
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.asyncio
async def test_run_single_finding_forwards_role_credentials_external_staging(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def _fake_provision(stack, truth_table=None, route_matrix=None, **kwargs):
        captured["kwargs"] = kwargs
        jar = MultiRoleSessionJar()
        jar.set_session("user_a", headers={"Authorization": "Bearer fake_tok_v16_12345"})
        return jar

    monkeypatch.setattr(live_authz_prober, "provision_multirole_sessions", _fake_provision)
    cfg = LiveVerificationConfig(
        mode="external_staging",
        staging_url="http://127.0.0.1:9999",
        allow_private_staging=True,
        enable_enrichment_retry=False,
        role_credentials={"user_a": RoleCredentialSpec(username="alice", password="pw1")},
    )
    llm = _ScriptedLLM(
        [
            {
                "content": json.dumps(
                    {
                        "action": "verdict",
                        "verdict": "report_incomplete",
                        "evidence_summary": "Done",
                    }
                )
            }
        ]
    )
    res = await run_single_finding_blind_reproduction(
        {"title": "Test", "vulnerability_type": "idor", "severity": "high"},
        config=cfg,
        llm_service=llm,
        task_id="t-v16",
    )
    assert res.verdict == "report_incomplete"
    assert captured["kwargs"]["seed_accounts"] is False
    assert "user_a" in captured["kwargs"]["role_credentials"]


# ============ 5. agent_tasks.py role_credentials Preservation & Override ============


@pytest.mark.asyncio
async def test_agent_tasks_blind_reproduce_preserves_and_overrides_role_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert (
        agent_tasks.provision_multirole_sessions is live_authz_prober.provision_multirole_sessions
    )

    db_path = tmp_path / "v16_agent_tasks.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    user_id = str(uuid4())
    project_id = str(uuid4())
    task_id = str(uuid4())
    finding_id = str(uuid4())

    stored_live = serialize_live_verification_for_storage(
        LiveVerificationConfig(
            mode="external_staging",
            staging_url="http://127.0.0.1:8080",
            allow_private_staging=True,
            role_credentials={
                "admin": RoleCredentialSpec(username="stored_admin", password="StoredPassword!1")
            },
        )
    )
    assert stored_live is not None

    async with session_factory() as session:
        user = User(
            id=user_id,
            email="v16@example.com",
            hashed_password="x",
            is_active=True,
            is_superuser=True,
        )
        project = Project(
            id=project_id,
            name="v16-proj",
            owner_id=user_id,
            repository_type="other",
        )
        task = AgentTask(
            id=task_id,
            project_id=project_id,
            name="v16-task",
            status=AgentTaskStatus.COMPLETED,
            created_by=user_id,
            agent_config={"live_verification": stored_live},
        )
        finding = AgentFinding(
            id=finding_id,
            task_id=task_id,
            title="Test Finding",
            vulnerability_type="idor",
            severity="high",
            file_path="app.py",
            line_start=1,
            description="desc",
            verification_tier=VerificationTier.TIER_C_STATIC,
        )
        session.add_all([user, project, task, finding])
        await session.commit()

    captured_configs: list[LiveVerificationConfig] = []

    async def _fake_repro(_finding, *, config, **_kw):
        captured_configs.append(config)
        return BlindReproResult(
            verdict="report_incomplete",
            mode=config.mode,
            target_origin=config.staging_url,
            evidence_summary="mocked",
        )

    async def _fake_load_bundle(*_a, **_kw):
        return {"llmConfig": {}, "otherConfig": {}}

    async def _fake_audit_event(*_a, **_kw):
        return None

    monkeypatch.setattr(agent_tasks, "run_single_finding_blind_reproduction", _fake_repro)
    monkeypatch.setattr(agent_tasks, "_load_user_config_bundle", _fake_load_bundle)
    monkeypatch.setattr(agent_tasks, "record_audit_event", _fake_audit_event)
    monkeypatch.setattr(agent_tasks, "async_session_factory", session_factory)

    app = FastAPI()
    app.include_router(agent_tasks.router, prefix="/api/v1/agent-tasks")

    async def _override_db():
        async with session_factory() as s:
            yield s

    async def _override_user():
        return SimpleNamespace(id=user_id, email="v16@example.com", is_superuser=True, role="admin")

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[deps.get_current_user] = _override_user

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            # 1. Re-run without role_credentials preserves stored role_credentials.
            r1 = await client.post(
                f"/api/v1/agent-tasks/{task_id}/findings/{finding_id}/blind-reproduce",
                json={"max_steps_per_finding": 4},
            )
            assert r1.status_code == 200, r1.text
            assert captured_configs[-1].role_credentials is not None
            assert captured_configs[-1].role_credentials["admin"].username == "stored_admin"

            # 2. Override role_credentials explicitly replaces stored credentials.
            r2 = await client.post(
                f"/api/v1/agent-tasks/{task_id}/findings/{finding_id}/blind-reproduce",
                json={
                    "role_credentials": {
                        "user_a": {"username": "override_user", "password": "OverridePassword!2"}
                    }
                },
            )
            assert r2.status_code == 200, r2.text
            assert list(captured_configs[-1].role_credentials.keys()) == ["user_a"]
            assert captured_configs[-1].role_credentials["user_a"].username == "override_user"

            # 3. Changing staging_url without new role_credentials MUST clear stored credentials.
            r3 = await client.post(
                f"/api/v1/agent-tasks/{task_id}/findings/{finding_id}/blind-reproduce",
                json={"staging_url": "http://127.0.0.1:8081"},
            )
            assert r3.status_code == 200, r3.text
            assert captured_configs[-1].role_credentials is None

            # 4. Control characters in role_credentials headers rejected.
            r4 = await client.post(
                f"/api/v1/agent-tasks/{task_id}/findings/{finding_id}/blind-reproduce",
                json={"role_credentials": {"admin": {"headers": {"X-Bad": "val\r\nInjected: 1"}}}},
            )
            assert r4.status_code == 422
    finally:
        await engine.dispose()


# ============ 6. v16 Audit Regression Tests ============


@pytest.mark.asyncio
async def test_loop_bound_stack_adapter_real_tcp_and_owning_loop(tmp_path: Path) -> None:
    assert agent_tasks.LoopBoundStackAdapter is live_authz_prober.LoopBoundStackAdapter
    alice_pw = "LoopAlicePass!42"
    seen_auth_on_get: list[str] = []

    class _LoopHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8") if length else "{}"
            try:
                payload = json.loads(raw) if raw.strip() else {}
            except ValueError:
                self.send_response(400)
                self.end_headers()
                return
            if (
                self.path == "/api/login"
                and payload.get("username") == "alice"
                and payload.get("password") == alice_pw
            ):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Set-Cookie", "sid=loop_ck_99; Path=/")
                self.end_headers()
                self.wfile.write(json.dumps({"access_token": "loop_tok_88"}).encode())
                return
            self.send_response(401)
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/api/profile":
                auth = self.headers.get("Authorization", "")
                seen_auth_on_get.append(auth)
                if auth == "Bearer loop_tok_88":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"profile":"ALICE_LOOP_OK_321"}')
                    return
            self.send_response(401)
            self.end_headers()

    server, base_url = _start_server(_LoopHandler)
    db_path = tmp_path / "v16_chain_loop.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
    try:
        # 1. Prove LoopBoundStackAdapter executes probe_http on the owning event loop.
        owning_loop = asyncio.get_running_loop()
        observed_loops: list[asyncio.AbstractEventLoop] = []

        class _LoopSpyTransport:
            async def probe_http(self, **kwargs: Any) -> dict[str, Any]:
                observed_loops.append(asyncio.get_running_loop())
                return {
                    "status_code": 200,
                    "headers": {},
                    "set_cookies": ["sid=spy_ck_1; Path=/"],
                    "body_preview": '{"access_token":"spy_tok_1"}',
                    "error": None,
                }

        spy_adapter = LoopBoundStackAdapter(_LoopSpyTransport(), owning_loop)
        assert spy_adapter.mode == "external_staging"
        assert spy_adapter.is_external_staging is True
        spy_jar = await asyncio.to_thread(
            provision_multirole_sessions,
            spy_adapter,
            None,
            {"routes": [{"method": "POST", "path": "/api/login"}]},
            seed_accounts=False,
            role_credentials={"user_a": RoleCredentialSpec(username="alice", password=alice_pw)},
        )
        assert observed_loops and all(lp is owning_loop for lp in observed_loops)
        assert spy_jar.available_roles() == ["user_a"]

        # 2. Real TCP loopback through async with ExternalStagingHttpTransport (no ReadError).
        cfg = LiveVerificationConfig(
            mode="external_staging",
            staging_url=base_url,
            allow_private_staging=True,
            enable_enrichment_retry=False,
            role_credentials={"user_a": RoleCredentialSpec(username="alice", password=alice_pw)},
        )
        llm = _ScriptedLLM(
            [
                {
                    "tool_calls": [
                        {
                            "id": "lp1",
                            "function": {
                                "name": "blind_http_request",
                                "arguments": json.dumps({"method": "GET", "path": "/api/profile"}),
                            },
                        }
                    ]
                },
                {
                    "tool_calls": [
                        {
                            "id": "lp2",
                            "function": {
                                "name": "submit_blind_verdict",
                                "arguments": json.dumps(
                                    {
                                        "verdict": "live_reproduced",
                                        "evidence_summary": "Returned ALICE_LOOP_OK_321",
                                    }
                                ),
                            },
                        }
                    ]
                },
            ]
        )
        res = await run_single_finding_blind_reproduction(
            {
                "title": "Profile leak",
                "vulnerability_type": "idor",
                "severity": "high",
                "summary": "Authenticated GET /api/profile returns ALICE_LOOP_OK_321",
            },
            config=cfg,
            llm_service=llm,
            task_id="t-loop",
        )
        assert res.verdict == "live_reproduced"
        assert "Bearer loop_tok_88" in seen_auth_on_get
        assert res.has_role_credentials is True
        assert res.configured_roles == ["user_a"]

        # 3. Real TCP loopback through agent_tasks verify-live chain endpoint.
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
        user_id, project_id, task_id, finding_id = (
            str(uuid4()),
            str(uuid4()),
            str(uuid4()),
            str(uuid4()),
        )
        stored_live = serialize_live_verification_for_storage(cfg)
        async with session_factory() as session:
            session.add_all(
                [
                    User(
                        id=user_id,
                        email="loop@example.com",
                        hashed_password="x",
                        is_active=True,
                        is_superuser=True,
                    ),
                    Project(
                        id=project_id,
                        name="loop-proj",
                        owner_id=user_id,
                        repository_type="other",
                    ),
                    AgentTask(
                        id=task_id,
                        project_id=project_id,
                        name="loop-task",
                        status=AgentTaskStatus.COMPLETED,
                        created_by=user_id,
                        agent_config={"live_verification": stored_live},
                        attack_surface_summary={
                            "composed_attack_chains": [
                                {
                                    "chain_id": "ch-1",
                                    "title": "Authenticated profile read",
                                    "steps": [
                                        {
                                            "step": 1,
                                            "finding_id": finding_id,
                                            "role": "user_a",
                                        }
                                    ],
                                }
                            ]
                        },
                    ),
                    AgentFinding(
                        id=finding_id,
                        task_id=task_id,
                        title="Profile leak",
                        vulnerability_type="idor",
                        severity="high",
                        file_path="app.py",
                        line_start=1,
                        description="GET /api/profile returns ALICE_LOOP_OK_321",
                        poc_code="GET /api/profile",
                        has_poc=True,
                        verification_tier=VerificationTier.TIER_C_STATIC,
                    ),
                ]
            )
            await session.commit()

        app = FastAPI()
        app.include_router(agent_tasks.router, prefix="/api/v1/agent-tasks")

        async def _override_db():
            async with session_factory() as s:
                yield s

        async def _override_user():
            return SimpleNamespace(
                id=user_id, email="loop@example.com", is_superuser=True, role="admin"
            )

        app.dependency_overrides[get_db] = _override_db
        app.dependency_overrides[deps.get_current_user] = _override_user
        seen_auth_on_get.clear()
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            resp = await client.post(f"/api/v1/agent-tasks/{task_id}/chains/ch-1/verify-live")
        assert resp.status_code == 200, resp.text
        assert "Bearer loop_tok_88" in seen_auth_on_get
    finally:
        await engine.dispose()
        server.shutdown()
        server.server_close()


def test_redaction_boundary_leaks_and_auth_header_brackets() -> None:
    exact_cases = [
        ("Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("Authorization: Bearer [REDACTED]", "Authorization: [REDACTED]"),
        ("Authorization: Bearer [REDACTED len=9]", "Authorization: [REDACTED]"),
        ('["Authorization: Bearer [REDACTED]"]', '["Authorization: [REDACTED]"]'),
        ("[Authorization: Bearer [REDACTED]]", "[Authorization: [REDACTED]]"),
        ("Authorization: Bearer [REDACTED]realSecret999", "Authorization: [REDACTED]"),
        ("Authorization: Bearer foo[REDACTED len=9]bar", "Authorization: [REDACTED]"),
        ("token=[REDACTED]realSecret999", "token=[REDACTED]"),
        ("password=abc...[REDACTED]myRealPass", "password=[REDACTED]"),
        ("token=foo[REDACTED len=9]", "token=[REDACTED]"),
        ("token=foo[REDACTED len=9]bar", "token=[REDACTED]"),
        ("token=mySecretWith[REDACTED]Inside", "token=[REDACTED]"),
        ('{"token":"[REDACTED]realSecret999"}', '{"token":[REDACTED]}'),
        ("password=[REDACTED]myRealPass", "password=[REDACTED]"),
    ]
    leaked_markers = ("realSecret999", "myRealPass", "mySecretWith", "Inside")
    extra = ("myRealPass", "realSecret999")

    for raw, expected in exact_cases:
        r1 = redact_secrets(raw)
        assert r1 == expected, f"redact_secrets({raw!r}) = {r1!r}, expected {expected!r}"
        assert redact_secrets(r1) == r1

        b1 = _redact_text_secrets(raw)
        assert b1 == expected, f"_redact_text_secrets({raw!r}) = {b1!r}, expected {expected!r}"
        assert _redact_text_secrets(b1) == b1

        be1 = _redact_text_secrets(raw, extra)
        assert be1 == expected, f"_redact_text_secrets+extra({raw!r}) = {be1!r}"
        assert _redact_text_secrets(be1, extra) == be1

        p1 = _redact_text(raw)
        assert p1 == expected, f"_redact_text({raw!r}) = {p1!r}, expected {expected!r}"
        assert _redact_text(p1) == p1

        pe1 = _redact_text(raw, extra)
        assert pe1 == expected, f"_redact_text+extra({raw!r}) = {pe1!r}"
        assert _redact_text(pe1, extra) == pe1

        for marker in leaked_markers:
            assert marker not in r1 and marker not in b1 and marker not in be1
            assert marker not in p1 and marker not in pe1


def test_redact_transcript_entry_redacts_list_and_json_array_bodies() -> None:
    list_entry = {
        "step": 1,
        "request": {
            "method": "POST",
            "path": "/api/batch",
            "headers": {},
            "cookies": {},
            "params": {},
            "body": [
                {"password": "superSecretListPassword123", "token": "tok_list_987654"},
                [{"api_key": "nestedKeySecret456"}],
                "password=inlineListSecret789",
            ],
        },
        "status_code": 200,
        "headers": {},
        "set_cookies": [],
        "body_preview": "ok",
        "error": None,
    }
    red1 = redact_transcript_entry(list_entry, extra_secrets=("superSecretListPassword123",))
    red2 = redact_transcript_entry(red1, extra_secrets=("superSecretListPassword123",))
    assert red1 == red2
    dumped = json.dumps(red1)
    for secret in (
        "superSecretListPassword123",
        "tok_list_987654",
        "nestedKeySecret456",
        "inlineListSecret789",
    ):
        assert secret not in dumped

    json_str_entry = {
        **list_entry,
        "request": {
            **list_entry["request"],
            "body": '[{"password":"superSecretListPassword123","token":"tok_list_987654"}]',
        },
    }
    sred1 = redact_transcript_entry(json_str_entry)
    sred2 = redact_transcript_entry(sred1)
    assert sred1 == sred2
    assert isinstance(sred1["request"]["body"], str)
    assert "superSecretListPassword123" not in sred1["request"]["body"]
    assert "tok_list_987654" not in sred1["request"]["body"]


def test_harvest_session_from_step_never_fills_admin_for_non_admin() -> None:
    def _resp(tok: str) -> dict[str, Any]:
        return {
            "status_code": 200,
            "headers": {},
            "set_cookies": [],
            "body_preview": json.dumps({"access_token": tok}),
            "error": None,
        }

    jar = MultiRoleSessionJar()
    _harvest_session_from_step(
        jar,
        method="POST",
        path="/api/login",
        req_headers={"Content-Type": "application/json"},
        req_body={"username": "alice", "password": "pw_alice_111"},
        resp=_resp("tok_alice_111"),
    )
    _harvest_session_from_step(
        jar,
        method="POST",
        path="/api/login",
        req_headers={"Content-Type": "application/json"},
        req_body={"username": "bob", "password": "pw_bob_222"},
        resp=_resp("tok_bob_222"),
    )
    assert set(jar.available_roles()) == {"user_a", "user_b"}

    # Third non-admin user must NEVER spill into "admin", while secrets are still tracked.
    _harvest_session_from_step(
        jar,
        method="POST",
        path="/api/login",
        req_headers={"Content-Type": "application/json"},
        req_body={"username": "charlie", "password": "pw_charlie_333"},
        resp=_resp("tok_charlie_333"),
    )
    assert jar.get_session("admin") is None
    assert "pw_charlie_333" in jar.secret_values()
    assert "tok_charlie_333" in jar.secret_values()

    # Explicit effective_role="admin" fills admin even without admin username hint.
    _harvest_session_from_step(
        jar,
        method="POST",
        path="/api/login",
        req_headers={"Content-Type": "application/json"},
        req_body={"username": "ops_lead", "password": "pw_ops_444"},
        resp=_resp("tok_ops_444"),
        effective_role="admin",
    )
    assert jar.get_session("admin") is not None
    assert jar.get_session("admin")["username"] == "ops_lead"

    # Explicit effective_role="user_b" on an empty jar places the session directly in user_b.
    jar2 = MultiRoleSessionJar()
    _harvest_session_from_step(
        jar2,
        method="POST",
        path="/api/login",
        req_headers={"Content-Type": "application/json"},
        req_body={"username": "bob", "password": "pw_bob_555"},
        resp=_resp("tok_bob_555"),
        effective_role="user_b",
    )
    assert jar2.available_roles() == ["user_b"]
    assert jar2.get_session("user_a") is None

    # Admin username heuristic still fills admin without explicit effective_role.
    _harvest_session_from_step(
        jar2,
        method="POST",
        path="/api/login",
        req_headers={"Content-Type": "application/json"},
        req_body={"username": "root", "password": "pw_root_666"},
        resp=_resp("tok_root_666"),
    )
    assert jar2.get_session("admin") is not None
    assert jar2.get_session("admin")["username"] == "root"


def test_record_login_recipe_strips_sensitive_headers() -> None:
    jar = MultiRoleSessionJar()
    jar.record_login_recipe(
        "user_a",
        method="POST",
        path="/api/login",
        headers={
            "Cookie": "stale_sid=old_cookie_value",
            "Set-Cookie": "stale_set=1",
            "Authorization": "Bearer stale_jwt_123",
            "Proxy-Authorization": "Basic stale_basic_456",
            "Host": "staging.internal:8443",
            "X-CSRF-Token": "stale_csrf_999",
            "X-API-Key": "stale_key_888",
            "X-Custom-Tenant": "acme",
        },
        body={"username": "alice", "password": "alice_login_pw"},
        content_type="application/json",
        username="alice",
    )
    stored = jar.get_login_recipes()["user_a"]
    assert stored["headers"] == {"X-Custom-Tenant": "acme"}

    tracked_secrets = jar.secret_values()
    for secret in (
        "stale_sid=old_cookie_value",
        "stale_jwt_123",
        "stale_basic_456",
        "stale_csrf_999",
        "stale_key_888",
    ):
        assert secret in tracked_secrets
    assert "staging.internal:8443" not in tracked_secrets

    sent_headers: list[dict[str, str]] = []

    def _probe(_method, _path, headers=None, **_kw):
        sent_headers.append(dict(headers or {}))
        return {
            "status_code": 200,
            "headers": {},
            "set_cookies": ["sid=fresh_ck_1; Path=/"],
            "body_preview": '{"access_token":"fresh_tok_1"}',
            "error": None,
        }

    replayed = jar.replay_login_recipes(SimpleNamespace(_probe_http_sync=_probe))
    assert replayed.available_roles() == ["user_a"]
    assert sent_headers == [{"X-Custom-Tenant": "acme", "Content-Type": "application/json"}]


@pytest.mark.asyncio
async def test_blind_repro_result_populates_has_role_credentials_and_configured_roles() -> None:
    default_res = BlindReproResult(verdict="skipped")
    assert default_res.has_role_credentials is False
    assert default_res.configured_roles == []

    class _MockTransport:
        base_url = "http://127.0.0.1:9999"

        async def probe_http(self, **_kw: Any) -> dict[str, Any]:
            return {
                "status_code": 403,
                "headers": {},
                "set_cookies": [],
                "body_preview": '{"error":"forbidden"}',
                "error": None,
            }

    cfg = LiveVerificationConfig(
        mode="external_staging",
        staging_url="http://127.0.0.1:9999",
        allow_private_staging=True,
        enable_enrichment_retry=False,
        role_credentials={
            "user_a": RoleCredentialSpec(username="alice", password="SecretUserAPw!1"),
            "admin": RoleCredentialSpec(username="root", password="SecretAdminPw!2"),
        },
    )
    llm = _ScriptedLLM(
        [
            {
                "tool_calls": [
                    {
                        "id": "r1",
                        "function": {
                            "name": "blind_http_request",
                            "arguments": json.dumps({"method": "GET", "path": "/api/admin"}),
                        },
                    }
                ]
            },
            {
                "tool_calls": [
                    {
                        "id": "r2",
                        "function": {
                            "name": "submit_blind_verdict",
                            "arguments": json.dumps(
                                {
                                    "verdict": "unreproducible_likely_fp",
                                    "evidence_summary": "Returned HTTP 403 forbidden",
                                }
                            ),
                        },
                    }
                ]
            },
        ]
    )
    result = await run_blind_reproduction_for_finding(
        {"title": "Admin check", "vulnerability_type": "idor", "severity": "high"},
        transport=_MockTransport(),
        llm_service=llm,
        config=cfg,
    )
    assert result.has_role_credentials is True
    assert result.configured_roles == ["admin", "user_a"]
    pub = result.to_public_dict()
    assert pub["has_role_credentials"] is True
    assert pub["configured_roles"] == ["admin", "user_a"]
    dumped = json.dumps(pub)
    assert "SecretUserAPw!1" not in dumped
    assert "SecretAdminPw!2" not in dumped

    row = SimpleNamespace(
        verification_tier=VerificationTier.TIER_C_STATIC,
        status="new",
        is_verified=False,
        poc_code=None,
        has_poc=False,
        poc_steps=None,
        poc_output=None,
        verified_at=None,
        finding_metadata={},
        verification_result={},
    )
    apply_blind_repro_to_finding_row(row, result)
    assert row.finding_metadata["blind_repro"]["has_role_credentials"] is True
    assert row.finding_metadata["blind_repro"]["configured_roles"] == ["admin", "user_a"]
    assert row.verification_result["blind_repro"]["has_role_credentials"] is True
    assert row.verification_result["blind_repro"]["configured_roles"] == ["admin", "user_a"]


def test_harvest_session_occupied_explicit_role_does_not_spill_into_other_role() -> None:
    jar = MultiRoleSessionJar()
    jar.set_session("user_a", headers={"Authorization": "Bearer existing_a"}, username="alice")
    new_secrets = _harvest_session_from_step(
        jar,
        method="POST",
        path="/api/auth/login",
        req_headers={"Content-Type": "application/json"},
        req_body={"username": "charlie", "password": "CharliePassword!99"},
        resp={
            "status_code": 200,
            "headers": {},
            "set_cookies": ["sid=charlie_cookie_SECRET_42; Path=/; HttpOnly"],
            "body_preview": json.dumps({"token": "charlie_tok_SECRET_42"}),
        },
        effective_role="user_a",
    )
    assert jar.get_session("user_a")["username"] == "alice"
    assert jar.get_session("user_b") is None
    assert jar.get_session("admin") is None
    assert "charlie_tok_SECRET_42" in new_secrets
    assert "charlie_cookie_SECRET_42" in new_secrets
    assert "CharliePassword!99" in new_secrets
