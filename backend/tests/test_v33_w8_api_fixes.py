"""ShadowLens v33.0 Wave 8 API fixes regression tests (`w8-fix-api`).

Covers:
1. `research_workbench.py` P1-1: IPv6 `%zone` rejection + embedded IPv4 cloud metadata checks.
2. `research_workbench.py` P1-2: `_PinnedReplayTransport` non-mutating requests, `sni_hostname`
   hygiene, same-origin redirect Authorization/cookies, and disabled keep-alive TLS pooling.
3. `database.py` + `config.py` P1-3: `roleModels` alias canonicalization before schema validation,
   merging validated/canonicalized user_config while preserving valid extra keys, and `llmApiKey`
   defense-in-depth encryption/decryption.
4. `config.py` (`w8-rev-3` P1 support): `asyncio.to_thread` offload of `preview_masking`.
5. `core/config.py` P2-1: `Settings.assemble_db_connection` IPv6 bracketed and bare host support.
6. `nornelle_bridge.py` P2-2: `ValueError` -> HTTP 422 on reverse-slice, diff-cone, and call-graph.
"""

from __future__ import annotations

import asyncio
import json
import socket
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.api import api_router
from app.api.v1.endpoints import config as config_ep
from app.api.v1.endpoints import database as database_ep
from app.api.v1.endpoints import research_workbench
from app.core import encryption
from app.core.config import Settings
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import AgentFinding, AgentTask
from app.models.project import Project
from app.models.user import User
from app.models.user_config import UserConfig
from app.services import nornelle_whitebox
from app.services.audit_engine.pipeline import merge_role_models


async def _make_db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    return engine, session_factory


def _build_app(session_factory, *, active_user_holder: dict[str, User]) -> FastAPI:
    app = FastAPI()
    app.include_router(api_router, prefix="/api/v1")

    async def override_db():
        async with session_factory() as db:
            yield db

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[deps.get_current_user] = lambda: active_user_holder["user"]
    return app


# ---------------------------------------------------------------------------
# 1. research_workbench.py P1-1: IPv6 %zone & Embedded IPv4 Cloud Metadata
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw_ip",
    [
        "fd00:ec2::254%lo0",
        "fd00:ec2::254%eth0",
        "fe80::1%en0",
        "::1%lo0",
        "fd00:ec2::254%25lo0",
    ],
)
def test_p1_1_normalize_replay_ip_rejects_ipv6_zone_ids(raw_ip: str):
    with pytest.raises(ValueError, match="zone"):
        research_workbench._normalize_replay_ip(raw_ip)


@pytest.mark.parametrize(
    "target_url",
    [
        "http://[fd00:ec2::254%lo0]/latest/meta-data/",
        "http://[fd00:ec2::254%eth0]/latest/meta-data/",
        "http://[fd00:ec2::254%25lo0]/latest/meta-data/",
        "http://[fe80::1%en0]/",
        "http://[::1%lo0]/",
        "http://[64:ff9b::169.254.169.254]/latest/meta-data/",
        "http://[64:ff9b::a9fe:a9fe]/latest/meta-data/",
        "http://[64:ff9b:1::169.254.169.254]/latest/meta-data/",
        "http://[::169.254.169.254]/latest/meta-data/",
        "http://[::a9fe:a9fe]/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[::ffff:0:169.254.169.254]/latest/meta-data/",
        "http://[2002:a9fe:a9fe::1]/latest/meta-data/",
        "http://[64:ff9b::100.100.100.200]/latest/meta-data/",
        "http://[::169.254.170.2]/v2/credentials",
    ],
)
@pytest.mark.parametrize("allow_private", [False, True])
def test_p1_1_validate_replay_url_blocks_ipv6_zone_and_embedded_metadata(
    target_url: str, allow_private: bool
):
    with pytest.raises(research_workbench._ReplaySSRFBlockedError):
        research_workbench._validate_and_resolve_replay_url_sync(
            target_url,
            allow_private=allow_private,
            resolve_dns=False,
        )


def test_p1_1_validate_replay_url_blocks_embedded_private_ipv4_for_non_admin_and_dns_zone(
    monkeypatch: pytest.MonkeyPatch,
):
    # NAT64 & IPv4-compatible wrapping private IPv4 blocked for non-admin
    for url in ("http://[64:ff9b::10.0.0.1]/admin", "http://[::10.0.0.1]/admin"):
        with pytest.raises(research_workbench._ReplaySSRFBlockedError):
            research_workbench._validate_and_resolve_replay_url_sync(
                url, allow_private=False, resolve_dns=False
            )

    # DNS returning IPv6 with zone ID or NAT64 cloud metadata is blocked even with allow_private=True
    for bad_addr in ("fd00:ec2::254%lo0", "64:ff9b::169.254.169.254", "::169.254.169.254"):
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, _addr=bad_addr, **kw: [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (_addr, port, 0, 0))
            ],
        )
        with pytest.raises(research_workbench._ReplaySSRFBlockedError):
            research_workbench._validate_and_resolve_replay_url_sync(
                "https://tricky.example.com/", allow_private=True, resolve_dns=True
            )

    # Normal loopback [::1] remains allowed for allow_private=True
    assert research_workbench._validate_and_resolve_replay_url_sync(
        "http://[::1]:8080/health", allow_private=True, resolve_dns=False
    ) == ["::1"]


async def test_p1_1_replay_endpoint_returns_403_for_admin_on_zone_and_nat64_metadata(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setenv("SHADOWLENS_ALLOW_PRIVATE_STAGING", "1")
    monkeypatch.setattr(research_workbench, "_http_replay_transport", None)
    engine, sessions = await _make_db()
    try:
        admin = User(id="u-adm-p1", email="adm-p1@test.dev", hashed_password="x", role="admin")
        proj = Project(id="p-p1", name="P1", source_type="zip", owner_id=admin.id)
        task = AgentTask(id="t-p1", project_id=proj.id, created_by=admin.id, status="completed")
        finding = AgentFinding(
            id="f-p1",
            task_id=task.id,
            vulnerability_type="ssrf",
            severity="high",
            title="SSRF",
            file_path="app.py",
        )
        async with sessions() as db:
            db.add_all([admin, proj, task, finding])
            await db.commit()

        app = _build_app(sessions, active_user_holder={"user": admin})
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            for url in (
                "http://[fd00:ec2::254%lo0]/latest/meta-data/",
                "http://[64:ff9b::169.254.169.254]/latest/meta-data/",
                "http://[::169.254.169.254]/latest/meta-data/",
            ):
                resp = await client.post(
                    f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/replay",
                    json={"mode": "http_target", "method": "GET", "url": url},
                )
                assert resp.status_code == 403, (url, resp.status_code, resp.text)
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# 2. research_workbench.py P1-2: _PinnedReplayTransport
# ---------------------------------------------------------------------------


def test_p1_2_pinned_transport_disables_keepalive_pool():
    transport = research_workbench._PinnedReplayTransport(allow_private=False)
    assert isinstance(transport._inner, httpx.AsyncHTTPTransport)
    assert transport._inner._pool._max_keepalive_connections == 0


async def test_p1_2_pinned_transport_preserves_same_origin_auth_and_cookies_without_mutation(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )
    seen: list[httpx.Request] = []

    class _CaptureTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            seen.append(request)
            if request.url.path == "/start":
                return httpx.Response(
                    302,
                    headers={
                        "Location": "https://site-a.com/next",
                        "Set-Cookie": "sid=abc123; Domain=site-a.com; Path=/",
                    },
                )
            return httpx.Response(200, text="ok")

    transport = research_workbench._PinnedReplayTransport(allow_private=False)
    # Keep _owns_inner=True so DNS pinning & SNI logic runs exactly as in production.
    transport._inner = _CaptureTransport()

    async with httpx.AsyncClient(transport=transport, follow_redirects=True) as client:
        resp = await client.get(
            "https://site-a.com/start",
            headers={"Authorization": "Bearer secret-token"},
        )

    assert resp.status_code == 200
    assert len(seen) == 2

    # Both hops were pinned to 93.184.216.34 with SNI + Host preserved
    assert seen[0].url == httpx.URL("https://93.184.216.34/start")
    assert seen[0].headers["host"] == "site-a.com"
    assert seen[0].extensions["sni_hostname"] == "site-a.com"
    assert seen[0].headers["authorization"] == "Bearer secret-token"

    # Same-origin redirect retained Authorization AND domain-scoped Cookie
    assert seen[1].url == httpx.URL("https://93.184.216.34/next")
    assert seen[1].headers["host"] == "site-a.com"
    assert seen[1].extensions["sni_hostname"] == "site-a.com"
    assert seen[1].headers["authorization"] == "Bearer secret-token"
    assert "sid=abc123" in seen[1].headers.get("cookie", "")

    # Outer httpx request/response objects retained logical hostname (not mutated to IP)
    assert resp.request.url == httpx.URL("https://site-a.com/next")
    assert "sni_hostname" not in resp.request.extensions


async def test_p1_2_pinned_transport_strips_sni_on_literal_ip_and_non_https_and_isolates_cross_host(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )
    seen: list[httpx.Request] = []

    class _RedirectMatrixTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            seen.append(request)
            if request.url.path == "/to-ip":
                return httpx.Response(302, headers={"Location": "https://8.8.8.8/ip-hop"})
            if request.url.path == "/to-http":
                return httpx.Response(302, headers={"Location": "http://site-a.com/plain"})
            if request.url.path == "/to-site-b":
                return httpx.Response(302, headers={"Location": "https://site-b.com/other"})
            return httpx.Response(200, text="done")

    transport = research_workbench._PinnedReplayTransport(allow_private=False)
    transport._inner = _RedirectMatrixTransport()

    async with httpx.AsyncClient(transport=transport, follow_redirects=True) as client:
        # 1. HTTPS domain -> literal IP redirect must NOT leak stale sni_hostname
        r1 = await client.get("https://site-a.com/to-ip")
        assert r1.status_code == 200
        assert seen[0].extensions.get("sni_hostname") == "site-a.com"
        assert seen[1].url == httpx.URL("https://8.8.8.8/ip-hop")
        assert "sni_hostname" not in seen[1].extensions

        seen.clear()
        # 2. HTTPS domain -> HTTP domain redirect must NOT carry sni_hostname
        r2 = await client.get("https://site-a.com/to-http")
        assert r2.status_code == 200
        assert seen[1].url == httpx.URL("http://93.184.216.34/plain")
        assert "sni_hostname" not in seen[1].extensions

        seen.clear()
        # 3. HTTPS site-a -> HTTPS site-b sharing the same IP updates Host/SNI & strips Authorization
        r3 = await client.get(
            "https://site-a.com/to-site-b",
            headers={"Authorization": "Bearer only-for-a"},
        )
        assert r3.status_code == 200
        assert seen[0].headers["host"] == "site-a.com"
        assert seen[0].extensions["sni_hostname"] == "site-a.com"
        assert seen[0].headers["authorization"] == "Bearer only-for-a"
        assert seen[1].url == httpx.URL("https://93.184.216.34/other")
        assert seen[1].headers["host"] == "site-b.com"
        assert seen[1].extensions["sni_hostname"] == "site-b.com"
        assert "authorization" not in {k.lower() for k in seen[1].headers}

    # 4. Direct call with pre-existing sni_hostname on literal IP / HTTP also strips sni_hostname
    seen.clear()
    req_literal = httpx.Request(
        "GET", "https://8.8.8.8/direct", extensions={"sni_hostname": "stale.example.com"}
    )
    await transport.handle_async_request(req_literal)
    assert "sni_hostname" not in seen[-1].extensions
    assert req_literal.extensions["sni_hostname"] == "stale.example.com"  # not mutated in place

    req_http = httpx.Request(
        "POST",
        "http://site-a.com/post",
        content=b"k=v",
        extensions={"sni_hostname": "stale.example.com"},
    )
    await transport.handle_async_request(req_http)
    assert "sni_hostname" not in seen[-1].extensions
    assert seen[-1].read() == b"k=v"


# ---------------------------------------------------------------------------
# 3. database.py + config.py P1-3: roleModels Alias Canonicalization & Encryption
# ---------------------------------------------------------------------------


async def test_p1_3_database_import_canonicalizes_role_models_and_rejects_untrusted_alias_urls():
    engine, sessions = await _make_db()
    try:
        user = User(id="u-p13", email="p13@test.dev", hashed_password="x")
        async with sessions() as db:
            db.add(user)
            await db.commit()

        app = _build_app(sessions, active_user_holder={"user": user})
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # 1. Untrusted base_url / llmBaseUrl alias MUST fail import validation with 400
            for hunter_spec in (
                {
                    "provider": "openai",
                    "base_url": "http://169.254.169.254/latest/meta-data",
                    "llmApiKey": "sk-must-not-persist",
                },
                {
                    "provider": "openai",
                    "llmBaseUrl": "http://169.254.169.254/latest/meta-data",
                    "llmApiKey": "sk-must-not-persist",
                },
                {
                    "provider": "openai",
                    "baseUrl": "",
                    "base_url": "http://169.254.169.254/latest/meta-data",
                    "llmApiKey": "sk-must-not-persist",
                },
            ):
                bad_backup = {
                    "data": {
                        "version": "2.0",
                        "user": {"id": user.id},
                        "user_config": {
                            "llm_config": {"roleModels": {"hunter": hunter_spec}},
                            "other_config": {},
                        },
                    }
                }
                resp = await client.post(
                    "/api/v1/database/import",
                    files={"file": ("bad.json", json.dumps(bad_backup).encode(), "application/json")},
                )
                assert resp.status_code == 400, (hunter_spec, resp.status_code, resp.text)

            # 2. Valid aliases are canonicalized, validated, encrypted, and extra other_config keys preserved
            alias_backup = {
                "data": {
                    "version": "2.0",
                    "user": {"id": user.id},
                    "user_config": {
                        "llm_config": {
                            "llmProvider": "openai",
                            "roleModels": {
                                "hunter": {
                                    "llmProvider": "deepseek",
                                    "llmModel": "deepseek-chat",
                                    "llmBaseUrl": "https://api.deepseek.com",
                                    "llmApiKey": "sk-alias-role-secret",
                                    "reasoning_effort": "high",
                                },
                                "critic": {
                                    "provider": "openai",
                                    "model": "gpt-4o",
                                    "base_url": "https://api.openai.com/v1",
                                    "api_key": "sk-snake-role-secret",
                                    "llmReasoningEffort": "medium",
                                },
                            },
                        },
                        "other_config": {
                            "sshPrivateKey": "-----BEGIN RSA PRIVATE KEY-----\nPRIVATE_BODY",
                            "sshPublicKey": "ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB test@shadowlens",
                            "embedding_config": {
                                "provider": "openai",
                                "base_url": "https://api.openai.com/v1",
                                "api_key": "sk-emb-secret",
                            },
                        },
                    },
                }
            }
            ok_resp = await client.post(
                "/api/v1/database/import",
                files={"file": ("ok.json", json.dumps(alias_backup).encode(), "application/json")},
            )
            assert ok_resp.status_code == 200, ok_resp.text

            async with sessions() as db:
                row = await db.scalar(select(UserConfig).where(UserConfig.user_id == user.id))
                assert row is not None
                assert "sk-alias-role-secret" not in row.llm_config
                assert "sk-snake-role-secret" not in row.llm_config
                assert "PRIVATE_BODY" not in row.other_config
                assert "sk-emb-secret" not in row.other_config

                stored_llm = json.loads(row.llm_config)
                hunter = stored_llm["roleModels"]["hunter"]
                assert set(hunter.keys()) == {
                    "provider",
                    "model",
                    "baseUrl",
                    "apiKey",
                    "reasoningEffort",
                }
                assert hunter["provider"] == "deepseek"
                assert hunter["model"] == "deepseek-chat"
                assert hunter["baseUrl"] == "https://api.deepseek.com"
                assert hunter["reasoningEffort"] == "high"
                assert encryption.encryption_service.is_encrypted(hunter["apiKey"])
                assert encryption.decrypt_sensitive_data(hunter["apiKey"]) == "sk-alias-role-secret"

                critic = stored_llm["roleModels"]["critic"]
                assert "api_key" not in critic
                assert "base_url" not in critic
                assert "llmReasoningEffort" not in critic
                assert critic["reasoningEffort"] == "medium"
                assert encryption.decrypt_sensitive_data(critic["apiKey"]) == "sk-snake-role-secret"

                stored_other = json.loads(row.other_config)
                assert stored_other["sshPublicKey"] == "ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB test@shadowlens"
                assert encryption.encryption_service.is_encrypted(stored_other["sshPrivateKey"])
                assert (
                    encryption.decrypt_sensitive_data(stored_other["embedding_config"]["api_key"])
                    == "sk-emb-secret"
                )

            # Runtime consumer still resolves decrypted roleModels cleanly via /config/me
            me_cfg = (await client.get("/api/v1/config/me")).json()
            resolved = merge_role_models(me_cfg["llmConfig"]["roleModels"])
            assert resolved["hunter"]["apiKey"] == "sk-alias-role-secret"
            assert resolved["critic"]["apiKey"] == "sk-snake-role-secret"
    finally:
        await engine.dispose()


def test_p1_3_defense_in_depth_helpers_encrypt_and_decrypt_llm_api_key():
    raw_roles = {"hunter": {"provider": "openai", "llmApiKey": "sk-legacy-llmapikey"}}
    protected = database_ep._protect_role_models_for_import({"roleModels": raw_roles})
    enc_imp = protected["roleModels"]["hunter"]["llmApiKey"]
    assert enc_imp != "sk-legacy-llmapikey"
    assert encryption.encryption_service.is_encrypted(enc_imp)
    assert encryption.decrypt_sensitive_data(enc_imp) == "sk-legacy-llmapikey"

    enc_cfg = config_ep._encrypt_role_models(raw_roles)
    assert enc_cfg["hunter"]["llmApiKey"] != "sk-legacy-llmapikey"
    assert encryption.encryption_service.is_encrypted(enc_cfg["hunter"]["llmApiKey"])
    dec_cfg = config_ep._decrypt_role_models(enc_cfg)
    assert dec_cfg["hunter"]["llmApiKey"] == "sk-legacy-llmapikey"


# ---------------------------------------------------------------------------
# 4. config.py:1079 (w8-rev-3 P1 support): preview_masking to_thread offload
# ---------------------------------------------------------------------------


async def test_config_masking_preview_offloads_to_thread(monkeypatch: pytest.MonkeyPatch):
    engine, sessions = await _make_db()
    try:
        user = User(id="u-mask", email="mask@test.dev", hashed_password="x")
        async with sessions() as db:
            db.add(user)
            await db.commit()

        offloaded_funcs: list[object] = []
        orig_to_thread = asyncio.to_thread

        async def spy_to_thread(func, *args, **kwargs):
            offloaded_funcs.append(func)
            return await orig_to_thread(func, *args, **kwargs)

        monkeypatch.setattr(config_ep.asyncio, "to_thread", spy_to_thread)

        app = _build_app(sessions, active_user_holder={"user": user})
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.post(
                "/api/v1/config/masking-preview",
                json={"text": "token = sk-1234567890abcdef1234567890abcdef"},
            )
            assert resp.status_code == 200, resp.text
            assert resp.headers.get("cache-control") == "no-store"
            assert config_ep.preview_masking in offloaded_funcs
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# 5. core/config.py P2-1: Settings.assemble_db_connection IPv6 Handling
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("server", "expected_host", "expected_port", "expected_netloc"),
    [
        ("[::1]", "::1", None, "@[::1]/deepaudit"),
        ("[::1]:5432", "::1", 5432, "@[::1]:5432/deepaudit"),
        ("::1", "::1", None, "@[::1]/deepaudit"),
        ("2001:db8::1", "2001:db8::1", None, "@[2001:db8::1]/deepaudit"),
        ("[2001:db8::1]:5433", "2001:db8::1", 5433, "@[2001:db8::1]:5433/deepaudit"),
        ("db.internal:5433", "db.internal", 5433, "@db.internal:5433/deepaudit"),
        ("db", "db", None, "@db/deepaudit"),
    ],
)
def test_p2_1_settings_assemble_db_connection_ipv6(
    server: str, expected_host: str, expected_port: int | None, expected_netloc: str
):
    s = Settings(
        SECRET_KEY="a" * 32,
        DATABASE_URL=None,
        POSTGRES_SERVER=server,
        POSTGRES_USER="postgres",
        POSTGRES_PASSWORD="secret",
        POSTGRES_DB="deepaudit",
        _env_file=None,
    )
    assert s.DATABASE_URL is not None
    assert "[[" not in s.DATABASE_URL
    assert "[:]:" not in s.DATABASE_URL
    assert expected_netloc in s.DATABASE_URL
    parsed = make_url(s.DATABASE_URL)
    assert parsed.host == expected_host
    assert parsed.port == expected_port


# ---------------------------------------------------------------------------
# 6. nornelle_bridge.py P2-2: ValueError -> HTTP 422 on Whitebox Endpoints
# ---------------------------------------------------------------------------


async def test_p2_2_nornelle_bridge_translates_whitebox_value_error_to_422(
    monkeypatch: pytest.MonkeyPatch,
):
    engine, sessions = await _make_db()
    try:
        owner = User(id="u-nb", email="nb@test.dev", hashed_password="x", role="member")
        proj = Project(
            id="p-nb",
            name="NBRepo",
            source_type="repository",
            repository_url="https://github.com/example/repo.git",
            owner_id=owner.id,
        )
        async with sessions() as db:
            db.add_all([owner, proj])
            await db.commit()

        monkeypatch.setattr(
            nornelle_whitebox,
            "compute_project_reverse_slice_with_meta",
            AsyncMock(side_effect=ValueError("Invalid branch name")),
        )
        monkeypatch.setattr(
            nornelle_whitebox,
            "compute_project_diff_cone_with_meta",
            AsyncMock(side_effect=ValueError("unified diff exceeds 2097152 bytes")),
        )
        monkeypatch.setattr(
            nornelle_whitebox,
            "export_project_call_graph",
            AsyncMock(side_effect=ValueError("Invalid or unauthorized repository URL")),
        )

        app = _build_app(sessions, active_user_holder={"user": owner})
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            r_slice = await client.post(
                f"/api/v1/projects/{proj.id}/reverse-slice",
                json={"route_path": "/api/items", "branch": "bad..branch"},
            )
            assert r_slice.status_code == 422, r_slice.text
            assert r_slice.json()["detail"] == "Invalid branch name"

            r_diff = await client.post(
                f"/api/v1/projects/{proj.id}/diff-cone",
                json={"unified_diff": "diff --git a/x.py b/x.py\n+x=1\n", "branch": "bad..branch"},
            )
            assert r_diff.status_code == 422, r_diff.text
            assert r_diff.json()["detail"] == "unified diff exceeds 2097152 bytes"

            r_graph = await client.get(
                f"/api/v1/projects/{proj.id}/call-graph?branch=bad..branch"
            )
            assert r_graph.status_code == 422, r_graph.text
            assert r_graph.json()["detail"] == "Invalid or unauthorized repository URL"
    finally:
        await engine.dispose()


async def test_p2_2_nornelle_bridge_real_snapshot_validation_returns_422():
    """End-to-end check against real whitebox branch validation (no mocked service)."""
    engine, sessions = await _make_db()
    try:
        owner = User(id="u-nb-real", email="nbr@test.dev", hashed_password="x", role="member")
        proj = Project(
            id="p-nb-real",
            name="NBReal",
            source_type="repository",
            repository_url="https://github.com/example/repo.git",
            owner_id=owner.id,
        )
        async with sessions() as db:
            db.add_all([owner, proj])
            await db.commit()

        app = _build_app(sessions, active_user_holder={"user": owner})
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            r_slice = await client.post(
                f"/api/v1/projects/{proj.id}/reverse-slice",
                json={"route_path": "/api/items", "branch": "bad..branch"},
            )
            assert r_slice.status_code == 422, r_slice.text
            assert "Invalid branch name" in r_slice.json()["detail"]

            r_diff = await client.post(
                f"/api/v1/projects/{proj.id}/diff-cone",
                json={"unified_diff": "diff --git a/x.py b/x.py\n+x=1\n", "branch": "bad..branch"},
            )
            assert r_diff.status_code == 422, r_diff.text
            assert "Invalid branch name" in r_diff.json()["detail"]

            r_graph = await client.get(
                f"/api/v1/projects/{proj.id}/call-graph?branch=bad..branch"
            )
            assert r_graph.status_code == 422, r_graph.text
            assert "Invalid branch name" in r_graph.json()["detail"]
    finally:
        await engine.dispose()
