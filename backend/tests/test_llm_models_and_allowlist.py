"""Tests for remote LLM model discovery and admin-managed endpoint allowlists."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api.v1.endpoints import config as api
from app.core.config import settings
from app.db.base import Base
from app.models.system_setting import SystemSetting
from app.models.user import User
from app.services.llm import allowlist_store, model_discovery
from app.services.llm.service import LLMService
from app.services.llm.types import (
    DEFAULT_BASE_URLS,
    LLMConfig,
    LLMProvider,
    custom_endpoints_enabled,
    get_runtime_allowed_endpoints,
    is_allowlisted_endpoint,
    normalize_allowlist_endpoint,
    set_runtime_allowed_endpoints,
    trusted_model_endpoint,
    validate_outbound_endpoint_ip,
)


@pytest.fixture
async def db_session_factory():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        yield factory
    finally:
        await engine.dispose()


@pytest.fixture(autouse=True)
def reset_llm_settings(monkeypatch):
    monkeypatch.setattr(settings, "MODEL_ALLOWED_ENDPOINTS", "")
    monkeypatch.setattr(settings, "ALLOW_CUSTOM_MODEL_ENDPOINTS", True)
    monkeypatch.setattr(settings, "LLM_BASE_URL", None)
    monkeypatch.setattr(settings, "OPENAI_BASE_URL", None)
    monkeypatch.setattr(settings, "LLM_API_KEY", None)
    monkeypatch.setattr(settings, "OPENAI_API_KEY", None)
    set_runtime_allowed_endpoints(())
    yield
    set_runtime_allowed_endpoints(())


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://relay.example.com/v1/", "https://relay.example.com/v1"),
        ("  http://192.168.1.50:3000/v1  ", "http://192.168.1.50:3000/v1"),
        ("http://host.docker.internal:11434/v1/", "http://host.docker.internal:11434/v1"),
    ],
)
def test_normalize_allowlist_endpoint_accepts_valid_urls(raw, expected):
    assert normalize_allowlist_endpoint(raw) == expected


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "*",
        "https://*.example.com/v1",
        "file:///etc/passwd",
        "ftp://relay.example.com/v1",
        "https://user:pass@relay.example.com/v1",
        "https://relay.example.com/v1?a=1",
        "https://relay.example.com/v1#frag",
        "https://relay.example.com/v1\\evil",
        "https://relay.example.com/v1\t",
        "https://relay.example.com:0/v1",
        "https://relay.example.com/" + "a" * 520,
    ],
)
def test_normalize_allowlist_endpoint_rejects_invalid_urls(bad_url):
    with pytest.raises(ValueError):
        normalize_allowlist_endpoint(bad_url)


def test_allowlist_rejects_over_100_entries():
    urls = [f"https://relay-{i}.example.com/v1" for i in range(101)]
    with pytest.raises(ValueError, match="100"):
        set_runtime_allowed_endpoints(urls)
    with pytest.raises(ValidationError, match="100"):
        api.EndpointAllowlistUpdateRequest(endpoints=urls)


async def test_allowlist_persistence_ssrf_and_secret_isolation(db_session_factory, monkeypatch):
    lan_url = "http://192.168.1.50:3000/v1"
    monkeypatch.setattr(settings, "LLM_API_KEY", "super-secret-env-key")
    monkeypatch.setattr(settings, "OPENAI_API_KEY", "super-secret-openai-key")

    # Initially blocked by SSRF policy.
    with pytest.raises(ValueError, match="未获部署者授权"):
        trusted_model_endpoint(lan_url)

    async with db_session_factory() as db:
        admin = User(
            id="admin-1",
            email="admin@example.com",
            hashed_password="x",
            full_name="Admin",
            role="admin",
            is_active=True,
            is_superuser=True,
        )
        db.add(admin)
        await db.commit()

        resp = await api.update_endpoint_allowlist(
            api.EndpointAllowlistUpdateRequest(endpoints=[lan_url + "/", lan_url]),
            db=db,
            current_user=admin,
        )
        assert resp.endpoints == [lan_url]
        assert resp.canManage is True
        assert resp.allowCustomEndpoints is True

        # Exact normalized match succeeds; path pivot is still rejected.
        assert is_allowlisted_endpoint(lan_url + "/")
        assert trusted_model_endpoint(lan_url + "/") == lan_url
        assert api.LLMConfigSchema(llmBaseUrl=lan_url).llmBaseUrl == lan_url
        validate_outbound_endpoint_ip(lan_url)
        assert custom_endpoints_enabled() is True
        with pytest.raises(ValueError, match="未获部署者授权"):
            trusted_model_endpoint(lan_url + "/extra")

        # UI-allowlisted endpoints must NEVER inherit server .env API keys.
        cfg = LLMService({"llmConfig": {"llmProvider": "openai_compatible", "llmBaseUrl": lan_url}}).config
        assert cfg.api_key == ""
        cfg_openai = LLMService({"llmConfig": {"llmProvider": "openai", "llmBaseUrl": lan_url}}).config
        assert cfg_openai.api_key == ""

        # Simulate process restart: clear memory cache and reload from DB.
        set_runtime_allowed_endpoints(())
        assert get_runtime_allowed_endpoints() == []
        loaded = await allowlist_store.load_runtime_allowed_endpoints(db)
        assert loaded == [lan_url]
        assert get_runtime_allowed_endpoints() == [lan_url]
        assert trusted_model_endpoint(lan_url) == lan_url

        # Verify DB row directly.
        row = await db.get(SystemSetting, allowlist_store.MODEL_ENDPOINT_ALLOWLIST_KEY)
        assert row is not None and json.loads(row.value) == [lan_url]


async def test_allowlist_get_reports_can_manage_for_non_admin(db_session_factory, monkeypatch):
    monkeypatch.setattr(settings, "MODEL_ALLOWED_ENDPOINTS", "http://env-relay.local:8000/v1, *")
    member = SimpleNamespace(id="user-1", role="member", is_superuser=False, is_active=True)
    async with db_session_factory() as db:
        await allowlist_store.save_runtime_allowed_endpoints(
            db, ["http://10.0.0.5:8080/v1"], updated_by=None, commit=True
        )
        resp = await api.get_endpoint_allowlist(db=db, current_user=member)
        assert resp.canManage is False
        assert resp.endpoints == ["http://10.0.0.5:8080/v1"]
        assert resp.envEndpoints == ["http://env-relay.local:8000/v1"]


async def test_allowlist_put_enforces_admin_rbac():
    from fastapi import HTTPException

    from app.api import deps

    member = SimpleNamespace(id="user-1", role="member", is_superuser=False, is_active=True)
    with pytest.raises(HTTPException) as exc:
        await deps.get_current_admin(current_user=member)
    assert exc.value.status_code == 403


def _mock_transport_client(handler):
    transport = httpx.MockTransport(handler)
    return httpx.AsyncClient(transport=transport, follow_redirects=False)


async def test_fetch_models_openai_compat_and_v1_fallback(monkeypatch):
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        assert request.headers.get("authorization") == "Bearer sk-user-test"
        if request.url.path == "/models":
            return httpx.Response(404, json={"error": "not found"})
        if request.url.path == "/v1/models":
            return httpx.Response(
                200,
                json={"data": [{"id": "gpt-6.2-astra"}, {"id": "bad model!"}, {"id": "gpt-6.2-astra"}, {"id": "qwen4-max"}]},
            )
        return httpx.Response(500)

    relay = "http://192.168.1.99:4000"
    set_runtime_allowed_endpoints([relay])
    monkeypatch.setattr(
        model_discovery,
        "model_http_client",
        lambda base_url, timeout: _mock_transport_client(handler),
    )

    cfg = LLMConfig(LLMProvider.OPENAI_COMPATIBLE, "sk-user-test", "gpt-6.2-astra", base_url=relay)
    res = await model_discovery.fetch_provider_models(cfg)
    assert res.success is True
    assert res.source == "remote"
    assert res.models == ["gpt-6.2-astra", "qwen4-max"]
    assert calls == [f"{relay}/models", f"{relay}/v1/models"]


async def test_fetch_models_claude_headers(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("x-api-key") == "sk-ant-test"
        assert request.headers.get("anthropic-version") == "2023-06-01"
        assert "authorization" not in {k.lower() for k in request.headers.keys()}
        return httpx.Response(200, json={"data": [{"id": "claude-sonnet-5-5"}, {"id": "claude-opus-5-5"}]})

    monkeypatch.setattr(
        model_discovery,
        "model_http_client",
        lambda base_url, timeout: _mock_transport_client(handler),
    )

    cfg = LLMConfig(LLMProvider.CLAUDE, "sk-ant-test", "claude-sonnet-5-5")
    res = await model_discovery.fetch_provider_models(cfg)
    assert res.success is True
    assert res.models == ["claude-sonnet-5-5", "claude-opus-5-5"]


async def test_fetch_models_gemini_header_no_query_key_and_filters(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        assert "key=" not in str(request.url)
        assert request.headers.get("x-goog-api-key") == "gem-test-key"
        return httpx.Response(
            200,
            json={
                "models": [
                    {"name": "models/gemini-4-carbon", "supportedGenerationMethods": ["generateContent"]},
                    {"name": "models/text-embedding-004", "supportedGenerationMethods": ["embedContent"]},
                ]
            },
        )

    monkeypatch.setattr(
        model_discovery,
        "model_http_client",
        lambda base_url, timeout: _mock_transport_client(handler),
    )

    cfg = LLMConfig(LLMProvider.GEMINI, "gem-test-key", "gemini-4-carbon")
    res = await model_discovery.fetch_provider_models(cfg)
    assert res.success is True
    assert res.models == ["gemini-4-carbon"]


async def test_fetch_models_ollama_tags_fallback_without_api_key(monkeypatch):
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        if request.url.path == "/v1/models":
            return httpx.Response(404, text="not found")
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "deepseek-v4:latest"}, {"name": "qwen3:8b"}]})
        return httpx.Response(500)

    monkeypatch.setattr(
        model_discovery,
        "model_http_client",
        lambda base_url, timeout: _mock_transport_client(handler),
    )

    cfg = LLMConfig(
        LLMProvider.OLLAMA,
        "",
        "deepseek-v4",
        base_url=DEFAULT_BASE_URLS[LLMProvider.OLLAMA],
    )
    res = await model_discovery.fetch_provider_models(cfg)
    assert res.success is True
    assert res.models == ["deepseek-v4:latest", "qwen3:8b"]
    assert calls == ["http://localhost:11434/v1/models", "http://localhost:11434/api/tags"]


async def test_fetch_models_baidu_returns_catalog_fallback():
    cfg = LLMConfig(LLMProvider.BAIDU, "ak:sk", "ernie-4.5")
    res = await model_discovery.fetch_provider_models(cfg)
    assert res.success is True
    assert res.source == "catalog"
    assert "ernie-4.5" in res.models


async def test_fetch_models_sanitizes_secrets_and_rejects_unallowlisted_endpoint(monkeypatch):
    secret = "sk-very-secret-token-value-12345"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text=f"Invalid token {secret}")

    monkeypatch.setattr(
        model_discovery,
        "model_http_client",
        lambda base_url, timeout: _mock_transport_client(handler),
    )

    cfg = LLMConfig(LLMProvider.OPENAI, secret, "gpt-6.2-astra")
    res = await model_discovery.fetch_provider_models(cfg)
    assert res.success is False
    assert secret not in res.message

    # Unallowlisted HTTP LAN URL fails validation before making any HTTP call.
    with pytest.raises(ValidationError, match="未获部署者授权"):
        api.LLMModelsFetchRequest(
            provider="openai_compatible",
            apiKey="sk-test",
            baseUrl="http://192.168.1.77:3000/v1",
        )


async def test_fetch_models_endpoint_never_leaks_env_key_to_custom_relay(monkeypatch):
    monkeypatch.setattr(settings, "LLM_API_KEY", "env-secret-must-not-leak")
    monkeypatch.setattr(settings, "OPENAI_API_KEY", "openai-env-secret")
    lan_url = "http://192.168.1.77:3000/v1"
    set_runtime_allowed_endpoints([lan_url])

    db = AsyncMock()
    db.execute.return_value = MagicMock()
    db.execute.return_value.scalar_one_or_none.return_value = None

    mock_fetch = AsyncMock(
        return_value=model_discovery.ModelDiscoveryResult(
            success=False, models=[], source="remote", message="API Key 未配置，请先填写 API Key"
        )
    )
    monkeypatch.setattr(api, "fetch_provider_models", mock_fetch)

    await api.fetch_llm_models_endpoint(
        api.LLMModelsFetchRequest(provider="openai", apiKey="", baseUrl=lan_url),
        db=db,
        current_user=SimpleNamespace(id="u1"),
    )
    passed_cfg: LLMConfig = mock_fetch.await_args.args[0]
    assert passed_cfg.api_key == ""


async def test_fetch_models_rejects_redirect(monkeypatch):
    async def reject_redirect(response: httpx.Response):
        if response.has_redirect_location:
            raise httpx.HTTPStatusError(
                "Model endpoint returned a redirect", request=response.request, response=response
            )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data"})

    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        model_discovery,
        "model_http_client",
        lambda base_url, timeout: httpx.AsyncClient(
            transport=transport, follow_redirects=False, event_hooks={"response": [reject_redirect]}
        ),
    )

    cfg = LLMConfig(LLMProvider.OPENAI, "sk-test", "gpt-6.2-astra")
    res = await model_discovery.fetch_provider_models(cfg)
    assert res.success is False
    assert "重定向" in res.message
