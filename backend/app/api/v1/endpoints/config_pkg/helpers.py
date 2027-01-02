"""Helper functions for encryption, defaults, merging, and metadata in config endpoints."""

from typing import Any

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.encryption import (
    SENSITIVE_LLM_FIELDS,
    SENSITIVE_OTHER_FIELDS,
    decrypt_config,
    decrypt_sensitive_data,
    encrypt_config,
    encrypt_sensitive_data,
)
from app.db.session import get_db
from app.services.llm.allowlist_store import load_runtime_allowed_endpoints
from app.services.llm.service import LLMService, _clean_api_key
from app.services.llm.types import (
    LLMProvider,
    custom_endpoints_enabled,
    explicit_endpoints,
    get_runtime_allowed_endpoints,
)
from app.services.masking import default_masking_config_dict, resolve_effective_policy

from . import _cfg_attr
from .schemas import _ROLE_MODEL_API_KEY_FIELDS, ROLE_MODEL_KEYS, RoleRoutingSchema


async def _refresh_runtime_allowed_endpoints(db: AsyncSession = Depends(get_db)) -> None:
    """Refresh runtime endpoint allowlist from DB before Pydantic body validators run."""
    await _cfg_attr("load_runtime_allowed_endpoints", load_runtime_allowed_endpoints)(db)


def _encrypt_role_models(role_models: Any) -> Any:
    if not isinstance(role_models, dict):
        return role_models
    encrypt_fn = _cfg_attr("encrypt_sensitive_data", encrypt_sensitive_data)
    encrypted: dict[str, Any] = {}
    for role, spec in role_models.items():
        if not isinstance(spec, dict):
            encrypted[role] = spec
            continue
        copied = dict(spec)
        for key_field in _ROLE_MODEL_API_KEY_FIELDS:
            raw = copied.get(key_field)
            if isinstance(raw, str) and raw.strip():
                copied[key_field] = encrypt_fn(raw.strip())
        encrypted[role] = copied
    return encrypted


def _decrypt_role_models(role_models: Any) -> Any:
    if not isinstance(role_models, dict):
        return role_models
    decrypt_fn = _cfg_attr("decrypt_sensitive_data", decrypt_sensitive_data)
    decrypted: dict[str, Any] = {}
    for role, spec in role_models.items():
        if not isinstance(spec, dict):
            decrypted[role] = spec
            continue
        copied = dict(spec)
        for key_field in _ROLE_MODEL_API_KEY_FIELDS:
            raw = copied.get(key_field)
            if isinstance(raw, str) and raw:
                copied[key_field] = decrypt_fn(raw)
        decrypted[role] = copied
    return decrypted


def _encrypt_llm_payload(payload: dict[str, Any]) -> dict[str, Any]:
    encrypted: dict[str, Any] = _cfg_attr("encrypt_config", encrypt_config)(
        payload, SENSITIVE_LLM_FIELDS
    )
    if "roleModels" in encrypted and isinstance(encrypted["roleModels"], dict):
        encrypted["roleModels"] = _cfg_attr("_encrypt_role_models", _encrypt_role_models)(
            encrypted["roleModels"]
        )
    return encrypted


def _decrypt_llm_payload(payload: dict[str, Any]) -> dict[str, Any]:
    decrypted: dict[str, Any] = _cfg_attr("decrypt_config", decrypt_config)(
        payload, SENSITIVE_LLM_FIELDS
    )
    if "roleModels" in decrypted and isinstance(decrypted["roleModels"], dict):
        decrypted["roleModels"] = _cfg_attr("_decrypt_role_models", _decrypt_role_models)(
            decrypted["roleModels"]
        )
    return decrypted


def get_default_config() -> dict[str, dict[str, Any]]:
    """获取系统默认配置"""
    cfg = _cfg_attr("settings", settings)
    return {
        "llmConfig": {
            "llmProvider": cfg.LLM_PROVIDER,
            **dict.fromkeys(SENSITIVE_LLM_FIELDS, ""),
            "llmModel": cfg.LLM_MODEL or "",
            "llmBaseUrl": cfg.LLM_BASE_URL or "",
            "llmTimeout": cfg.LLM_TIMEOUT * 1000,  # 转换为毫秒
            "llmTemperature": cfg.LLM_TEMPERATURE,
            "llmTopP": cfg.LLM_TOP_P,
            "llmMaxTokens": cfg.LLM_MAX_TOKENS,
            "llmContextWindow": None,
            "llmReasoningEffort": cfg.LLM_REASONING_EFFORT or "",
            "roleRouting": RoleRoutingSchema().model_dump(),
            "roleModels": {},
            "dualCriticHighSeverity": True,
            "enableProjectSecurityMemory": True,
            "maxCostUsd": getattr(cfg, "SHADOWLENS_DEFAULT_MAX_COST_USD", None),
            "maxRetries": getattr(cfg, "SHADOWLENS_DEFAULT_MAX_RETRIES", 1),
            # Agent超时配置（秒）
            "llmFirstTokenTimeout": getattr(cfg, "LLM_FIRST_TOKEN_TIMEOUT", 300),
            "llmStreamTimeout": getattr(cfg, "LLM_STREAM_TIMEOUT", 180),
            "agentTimeout": cfg.AGENT_TIMEOUT_SECONDS,
            "subAgentTimeout": getattr(cfg, "SUB_AGENT_TIMEOUT_SECONDS", 0),
            "toolTimeout": getattr(cfg, "TOOL_TIMEOUT_SECONDS", 60),
            # 平台专用配置
            "ollamaBaseUrl": cfg.OLLAMA_BASE_URL or "http://localhost:11434/v1",
        },
        "otherConfig": {
            **dict.fromkeys(SENSITIVE_OTHER_FIELDS, ""),
            "maxAnalyzeFiles": cfg.MAX_ANALYZE_FILES,
            "llmConcurrency": cfg.LLM_CONCURRENCY,
            "llmGapMs": cfg.LLM_GAP_MS,
            "outputLanguage": cfg.OUTPUT_LANGUAGE,
            "maskingConfig": default_masking_config_dict(),
        },
    }


def _masking_enforcement(
    llm_config: dict[str, Any], other_config: dict[str, Any]
) -> dict[str, Any]:
    cfg = _cfg_attr("settings", settings)
    base_url = (llm_config.get("llmBaseUrl") or "").strip()
    if not base_url:
        provider = (llm_config.get("llmProvider") or cfg.LLM_PROVIDER).strip().lower()
        if provider == LLMProvider.OLLAMA.value:
            base_url = (llm_config.get("ollamaBaseUrl") or cfg.OLLAMA_BASE_URL or "").strip()
    _policy, enforcement, _forced = resolve_effective_policy(
        other_config.get("maskingConfig"), base_url=base_url or None
    )
    result: dict[str, Any] = enforcement.model_dump(by_alias=True)
    return result


def _env_metadata(llm_config: dict[str, Any]) -> dict[str, Any]:
    cfg = _cfg_attr("settings", settings)
    llm_service = _cfg_attr("LLMService", LLMService)
    try:
        provider = llm_service._parse_provider(llm_config.get("llmProvider") or cfg.LLM_PROVIDER)
        has_env_key = provider == LLMProvider.OLLAMA or bool(llm_service.env_api_key(provider))
    except ValueError:
        # A legacy row with an unknown provider must still be editable.
        has_env_key = False
    return {
        "hasEnvApiKey": has_env_key,
        "envProvider": cfg.LLM_PROVIDER,
        "allowCustomEndpoints": custom_endpoints_enabled(),
        "allowedEndpoints": get_runtime_allowed_endpoints(),
        "envAllowedEndpoints": sorted(explicit_endpoints() - {"*"}),
    }


def _merge_llm_defaults(defaults: dict[str, Any], saved: dict[str, Any]) -> dict[str, Any]:
    cfg = _cfg_attr("settings", settings)
    llm_service = _cfg_attr("LLMService", LLMService)
    merged = {**defaults, **saved}
    if saved.get("llmTopP") in (None, ""):
        merged["llmTopP"] = defaults["llmTopP"]
    if saved.get("llmContextWindow") in (None, ""):
        merged["llmContextWindow"] = defaults["llmContextWindow"]
    default_routing = defaults.get("roleRouting") or RoleRoutingSchema().model_dump()
    saved_routing = saved.get("roleRouting")
    if isinstance(saved_routing, dict):
        merged["roleRouting"] = {
            role: {**default_routing[role], **saved_routing[role]}
            if isinstance(saved_routing.get(role), dict)
            else dict(default_routing[role])
            for role in default_routing
        }
    else:
        merged["roleRouting"] = {role: dict(cfg_item) for role, cfg_item in default_routing.items()}
    saved_role_models = saved.get("roleModels")
    if isinstance(saved_role_models, dict):
        merged["roleModels"] = {
            role: dict(cfg_item)
            for role, cfg_item in saved_role_models.items()
            if role in ROLE_MODEL_KEYS and isinstance(cfg_item, dict)
        }
    else:
        merged["roleModels"] = {}
    if saved.get("dualCriticHighSeverity") is None:
        merged["dualCriticHighSeverity"] = defaults["dualCriticHighSeverity"]
    else:
        merged["dualCriticHighSeverity"] = bool(saved["dualCriticHighSeverity"])
    if saved.get("enableProjectSecurityMemory") is None:
        merged["enableProjectSecurityMemory"] = defaults["enableProjectSecurityMemory"]
    else:
        merged["enableProjectSecurityMemory"] = bool(saved["enableProjectSecurityMemory"])
    if saved.get("maxRetries") is None:
        merged["maxRetries"] = defaults["maxRetries"]
    provider = merged.get("llmProvider") or cfg.LLM_PROVIDER
    try:
        same_provider = llm_service._parse_provider(provider) == llm_service._parse_provider(
            cfg.LLM_PROVIDER
        )
    except ValueError:
        same_provider = False
    if not same_provider:
        merged["llmBaseUrl"] = saved.get("llmBaseUrl") or ""
        merged["llmModel"] = saved.get("llmModel") or ""
    return merged


def _resolve_effective_llm_config(
    saved_llm_config: dict[str, Any],
    *,
    provider_name: str,
    api_key: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    reasoning_effort: str | None = None,
    top_p_set: bool = False,
    top_p: float | None = None,
    custom_headers: str | None = None,
) -> tuple[LLMProvider, dict[str, Any]]:
    cfg = _cfg_attr("settings", settings)
    llm_service = _cfg_attr("LLMService", LLMService)
    provider: LLMProvider = llm_service._parse_provider(provider_name)
    effective = saved_llm_config.copy()
    saved_provider = effective.get("llmProvider") or cfg.LLM_PROVIDER
    try:
        same_provider = provider == llm_service._parse_provider(saved_provider)
    except ValueError:
        same_provider = False
    if not same_provider:
        for field in ("llmApiKey", "llmModel", "llmBaseUrl", "llmCustomHeaders"):
            effective.pop(field, None)
    effective["llmProvider"] = provider.value
    if _clean_api_key(api_key):
        effective["llmApiKey"] = api_key
    if top_p_set:
        effective["llmTopP"] = top_p
    for field, value in (
        ("llmModel", model),
        ("llmBaseUrl", base_url),
        ("llmReasoningEffort", reasoning_effort),
        ("llmCustomHeaders", custom_headers),
    ):
        if value is not None:
            effective[field] = value
    return provider, effective
