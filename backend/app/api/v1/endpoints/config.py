"""
用户配置API端点
"""

import asyncio
import json
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, field_validator
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.api import deps
from app.core.config import OptionalTopP, settings
from app.core.encryption import (
    SENSITIVE_LLM_FIELDS,
    SENSITIVE_OTHER_FIELDS,
    decrypt_config,
    decrypt_sensitive_data,
    encrypt_config,
    encrypt_sensitive_data,
    without_embedding_key,
    without_ssh_key,
)
from app.core.permissions import is_system_admin
from app.db.session import get_db
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.audit_log_service import record_audit_event
from app.services.llm.allowlist_store import (
    MODEL_ENDPOINT_ALLOWLIST_KEY,
    load_runtime_allowed_endpoints,
    save_runtime_allowed_endpoints,
)
from app.services.llm.factory import NATIVE_ONLY_PROVIDERS, LLMFactory
from app.services.llm.model_discovery import fetch_provider_models
from app.services.llm.service import LLMService, _clean_api_key
from app.services.llm.types import (
    DEFAULT_BASE_URLS,
    MAX_RUNTIME_ALLOWED_ENDPOINTS,
    LLMMessage,
    LLMProvider,
    LLMRequest,
    custom_endpoints_enabled,
    explicit_endpoints,
    get_runtime_allowed_endpoints,
    llm_error_status,
    normalize_allowlist_endpoint,
    parse_custom_headers,
    sanitized_llm_detail,
    set_runtime_allowed_endpoints,
    trusted_model_endpoint,
    validate_model_name,
)
from app.services.masking import (
    MaskingPolicy,
    default_masking_config_dict,
    preview_masking,
    resolve_effective_policy,
)

router = APIRouter()


async def _refresh_runtime_allowed_endpoints(db: AsyncSession = Depends(get_db)) -> None:
    """Refresh runtime endpoint allowlist from DB before Pydantic body validators run."""
    await load_runtime_allowed_endpoints(db)

ReasoningEffort = Literal["", "none", "low", "medium", "high", "xhigh", "max"]
OptionalContextWindow = Annotated[
    int | None,
    Field(ge=1),
    BeforeValidator(lambda value: None if value == "" else value),
]
_VALID_REASONING_EFFORTS = frozenset({"", "none", "low", "medium", "high", "xhigh", "max"})
ROLE_MODEL_KEYS: tuple[str, ...] = (
    "architect",
    "hunter",
    "critic",
    "critic_secondary",
    "verifier",
    "copilot",
)


_ROLE_MODEL_API_KEY_FIELDS: tuple[str, ...] = ("apiKey", "api_key", "llmApiKey")


def _encrypt_role_models(role_models: Any) -> Any:
    if not isinstance(role_models, dict):
        return role_models
    encrypted: dict[str, Any] = {}
    for role, spec in role_models.items():
        if not isinstance(spec, dict):
            encrypted[role] = spec
            continue
        copied = dict(spec)
        for key_field in _ROLE_MODEL_API_KEY_FIELDS:
            raw = copied.get(key_field)
            if isinstance(raw, str) and raw.strip():
                copied[key_field] = encrypt_sensitive_data(raw.strip())
        encrypted[role] = copied
    return encrypted


def _decrypt_role_models(role_models: Any) -> Any:
    if not isinstance(role_models, dict):
        return role_models
    decrypted: dict[str, Any] = {}
    for role, spec in role_models.items():
        if not isinstance(spec, dict):
            decrypted[role] = spec
            continue
        copied = dict(spec)
        for key_field in _ROLE_MODEL_API_KEY_FIELDS:
            raw = copied.get(key_field)
            if isinstance(raw, str) and raw:
                copied[key_field] = decrypt_sensitive_data(raw)
        decrypted[role] = copied
    return decrypted


def _encrypt_llm_payload(payload: dict[str, Any]) -> dict[str, Any]:
    encrypted = encrypt_config(payload, SENSITIVE_LLM_FIELDS)
    if "roleModels" in encrypted and isinstance(encrypted["roleModels"], dict):
        encrypted["roleModels"] = _encrypt_role_models(encrypted["roleModels"])
    return encrypted


def _decrypt_llm_payload(payload: dict[str, Any]) -> dict[str, Any]:
    decrypted = decrypt_config(payload, SENSITIVE_LLM_FIELDS)
    if "roleModels" in decrypted and isinstance(decrypted["roleModels"], dict):
        decrypted["roleModels"] = _decrypt_role_models(decrypted["roleModels"])
    return decrypted


def _header_string(value: Any) -> Any:
    headers = parse_custom_headers(value)
    return json.dumps(headers, ensure_ascii=False) if isinstance(value, dict) else value


class RoleModelOverrideSchema(BaseModel):
    """Per-role model and reasoning effort override (empty string inherits global default)."""

    model: str = ""
    reasoningEffort: ReasoningEffort = ""

    @field_validator("model")
    @classmethod
    def check_model(cls, value: str) -> str:
        cleaned = (value or "").strip()
        return validate_model_name(cleaned) if cleaned else ""


class RoleRoutingSchema(BaseModel):
    """Optional role-tiered routing overrides for Agent v2 roles."""

    architect: RoleModelOverrideSchema = Field(default_factory=RoleModelOverrideSchema)
    hunter: RoleModelOverrideSchema = Field(default_factory=RoleModelOverrideSchema)
    critic: RoleModelOverrideSchema = Field(default_factory=RoleModelOverrideSchema)
    verifier: RoleModelOverrideSchema = Field(default_factory=RoleModelOverrideSchema)


class LLMConfigSchema(BaseModel):
    """LLM配置Schema"""

    llmProvider: str | None = None
    llmApiKey: str | None = None
    llmModel: str | None = None
    llmBaseUrl: str | None = None
    llmTimeout: int | None = None
    llmTemperature: float | None = None
    llmTopP: OptionalTopP = None
    llmMaxTokens: int | None = None
    llmContextWindow: OptionalContextWindow = None
    llmCustomHeaders: str | None = None
    llmReasoningEffort: ReasoningEffort | None = None
    roleRouting: RoleRoutingSchema | None = None
    roleModels: dict[str, dict[str, Any]] | None = None
    dualCriticHighSeverity: bool = True
    enableProjectSecurityMemory: bool = True
    maxCostUsd: float | None = Field(default=None, ge=0, le=10000)
    maxRetries: int = Field(default=1, ge=0, le=5)

    _check_headers = field_validator("llmCustomHeaders", mode="before")(_header_string)

    @field_validator("llmProvider")
    @classmethod
    def validate_provider(cls, value: str | None) -> str | None:
        return LLMService._parse_provider(value).value if value else value

    @field_validator("roleModels")
    @classmethod
    def validate_role_models(
        cls, value: dict[str, dict[str, Any]] | None
    ) -> dict[str, dict[str, Any]] | None:
        if value is None:
            return None
        cleaned: dict[str, dict[str, Any]] = {}
        for role, raw_spec in value.items():
            role_key = str(role or "").strip()
            if role_key not in ROLE_MODEL_KEYS:
                raise ValueError(f"不支持的角色模型路由键: {role_key}")
            if raw_spec is None:
                continue
            if not isinstance(raw_spec, dict):
                raise ValueError(f"角色 {role_key} 的模型配置必须是对象")
            entry: dict[str, Any] = {}
            if "provider" in raw_spec:
                provider = str(raw_spec.get("provider") or "").strip()
                entry["provider"] = LLMService._parse_provider(provider).value if provider else ""
            if "model" in raw_spec:
                model = str(raw_spec.get("model") or "").strip()
                entry["model"] = validate_model_name(model) if model else ""
            if "baseUrl" in raw_spec:
                base_url = str(raw_spec.get("baseUrl") or "").strip()
                entry["baseUrl"] = (trusted_model_endpoint(base_url) or "") if base_url else ""
            if "apiKey" in raw_spec:
                raw_key = raw_spec.get("apiKey")
                entry["apiKey"] = str(raw_key).strip() if raw_key is not None else ""
            if "reasoningEffort" in raw_spec:
                effort = str(raw_spec.get("reasoningEffort") or "").strip()
                if effort not in _VALID_REASONING_EFFORTS:
                    raise ValueError(f"无效的推理强度: {effort}")
                entry["reasoningEffort"] = effort
            cleaned[role_key] = entry
        return cleaned

    # Agent超时配置
    llmFirstTokenTimeout: int | None = None  # 首Token超时（秒）
    llmStreamTimeout: int | None = None  # 流式超时（秒）
    agentTimeout: int | None = None  # Agent总超时（秒）
    subAgentTimeout: int | None = None  # 子Agent超时（秒）
    toolTimeout: int | None = None  # 工具执行超时（秒）

    # 平台专用配置
    geminiApiKey: str | None = None
    openaiApiKey: str | None = None
    openrouterApiKey: str | None = None
    siliconflowApiKey: str | None = None
    xaiApiKey: str | None = None
    mistralApiKey: str | None = None
    groqApiKey: str | None = None
    togetherApiKey: str | None = None
    fireworksApiKey: str | None = None
    azureApiKey: str | None = None
    claudeApiKey: str | None = None
    qwenApiKey: str | None = None
    deepseekApiKey: str | None = None
    zhipuApiKey: str | None = None
    moonshotApiKey: str | None = None
    baiduApiKey: str | None = None
    minimaxApiKey: str | None = None
    doubaoApiKey: str | None = None
    ollamaBaseUrl: str | None = None

    _check_endpoint = field_validator("llmBaseUrl", "ollamaBaseUrl")(trusted_model_endpoint)


def _validate_masking_config(value: dict[str, Any] | None) -> dict[str, Any] | None:
    if value is None:
        return None
    return MaskingPolicy.model_validate(value).to_config_dict()


class OtherConfigSchema(BaseModel):
    """其他配置Schema"""

    githubToken: str | None = None
    gitlabToken: str | None = None
    giteaToken: str | None = None
    bitbucketToken: str | None = None
    gitblitToken: str | None = None
    maxAnalyzeFiles: int | None = None
    llmConcurrency: int | None = None
    llmGapMs: int | None = None
    outputLanguage: str | None = None
    maskingConfig: dict[str, Any] | None = None

    _check_masking = field_validator("maskingConfig")(_validate_masking_config)


class UserConfigRequest(BaseModel):
    """用户配置请求"""

    llmConfig: LLMConfigSchema | None = None
    otherConfig: OtherConfigSchema | None = None


class UserConfigResponse(BaseModel):
    """用户配置响应"""

    id: str
    user_id: str
    llmConfig: dict
    otherConfig: dict
    created_at: str
    updated_at: str | None = None
    hasEnvApiKey: bool = False
    envProvider: str = ""
    allowCustomEndpoints: bool = True
    allowedEndpoints: list[str] = Field(default_factory=list)
    envAllowedEndpoints: list[str] = Field(default_factory=list)
    maskingEnforcement: dict[str, Any] = {}

    model_config = ConfigDict(from_attributes=True)


def get_default_config() -> dict:
    """获取系统默认配置"""
    return {
        "llmConfig": {
            "llmProvider": settings.LLM_PROVIDER,
            **dict.fromkeys(SENSITIVE_LLM_FIELDS, ""),
            "llmModel": settings.LLM_MODEL or "",
            "llmBaseUrl": settings.LLM_BASE_URL or "",
            "llmTimeout": settings.LLM_TIMEOUT * 1000,  # 转换为毫秒
            "llmTemperature": settings.LLM_TEMPERATURE,
            "llmTopP": settings.LLM_TOP_P,
            "llmMaxTokens": settings.LLM_MAX_TOKENS,
            "llmContextWindow": None,
            "llmReasoningEffort": settings.LLM_REASONING_EFFORT or "",
            "roleRouting": RoleRoutingSchema().model_dump(),
            "roleModels": {},
            "dualCriticHighSeverity": True,
            "enableProjectSecurityMemory": True,
            "maxCostUsd": getattr(settings, "SHADOWLENS_DEFAULT_MAX_COST_USD", None),
            "maxRetries": getattr(settings, "SHADOWLENS_DEFAULT_MAX_RETRIES", 1),
            # Agent超时配置（秒）
            "llmFirstTokenTimeout": getattr(settings, "LLM_FIRST_TOKEN_TIMEOUT", 300),
            "llmStreamTimeout": getattr(settings, "LLM_STREAM_TIMEOUT", 180),
            "agentTimeout": settings.AGENT_TIMEOUT_SECONDS,
            "subAgentTimeout": getattr(settings, "SUB_AGENT_TIMEOUT_SECONDS", 0),
            "toolTimeout": getattr(settings, "TOOL_TIMEOUT_SECONDS", 60),
            # 平台专用配置
            "ollamaBaseUrl": settings.OLLAMA_BASE_URL or "http://localhost:11434/v1",
        },
        "otherConfig": {
            **dict.fromkeys(SENSITIVE_OTHER_FIELDS, ""),
            "maxAnalyzeFiles": settings.MAX_ANALYZE_FILES,
            "llmConcurrency": settings.LLM_CONCURRENCY,
            "llmGapMs": settings.LLM_GAP_MS,
            "outputLanguage": settings.OUTPUT_LANGUAGE,
            "maskingConfig": default_masking_config_dict(),
        },
    }


def _masking_enforcement(llm_config: dict, other_config: dict) -> dict[str, Any]:
    base_url = (llm_config.get("llmBaseUrl") or "").strip()
    if not base_url:
        provider = (llm_config.get("llmProvider") or settings.LLM_PROVIDER).strip().lower()
        if provider == LLMProvider.OLLAMA.value:
            base_url = (llm_config.get("ollamaBaseUrl") or settings.OLLAMA_BASE_URL or "").strip()
    _policy, enforcement, _forced = resolve_effective_policy(
        other_config.get("maskingConfig"), base_url=base_url or None
    )
    return enforcement.model_dump(by_alias=True)


def _env_metadata(llm_config: dict) -> dict:
    try:
        provider = LLMService._parse_provider(
            llm_config.get("llmProvider") or settings.LLM_PROVIDER
        )
        has_env_key = provider == LLMProvider.OLLAMA or bool(LLMService.env_api_key(provider))
    except ValueError:
        # A legacy row with an unknown provider must still be editable.
        has_env_key = False
    return {
        "hasEnvApiKey": has_env_key,
        "envProvider": settings.LLM_PROVIDER,
        "allowCustomEndpoints": custom_endpoints_enabled(),
        "allowedEndpoints": get_runtime_allowed_endpoints(),
        "envAllowedEndpoints": sorted(explicit_endpoints() - {"*"}),
    }


def _merge_llm_defaults(defaults: dict, saved: dict) -> dict:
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
        merged["roleRouting"] = {role: dict(cfg) for role, cfg in default_routing.items()}
    saved_role_models = saved.get("roleModels")
    if isinstance(saved_role_models, dict):
        merged["roleModels"] = {
            role: dict(cfg)
            for role, cfg in saved_role_models.items()
            if role in ROLE_MODEL_KEYS and isinstance(cfg, dict)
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
    provider = merged.get("llmProvider") or settings.LLM_PROVIDER
    try:
        same_provider = LLMService._parse_provider(provider) == LLMService._parse_provider(
            settings.LLM_PROVIDER
        )
    except ValueError:
        same_provider = False
    if not same_provider:
        merged["llmBaseUrl"] = saved.get("llmBaseUrl") or ""
        merged["llmModel"] = saved.get("llmModel") or ""
    return merged


@router.get("/defaults")
async def get_default_config_endpoint() -> Any:
    """获取系统默认配置（无需认证）"""
    return {
        **get_default_config(),
        "publicRegistrationEnabled": settings.PUBLIC_REGISTRATION_ENABLED,
        "appName": settings.PROJECT_NAME,
        "license": settings.SHADOWLENS_LICENSE_SPDX,
        "sourceRepoUrl": settings.SHADOWLENS_SOURCE_REPO_URL,
        "upstreamRepoUrl": settings.SHADOWLENS_UPSTREAM_REPO_URL,
    }


@router.get("/me", response_model=UserConfigResponse)
async def get_my_config(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """获取当前用户的配置（合并用户配置和系统默认配置）"""
    result = await db.execute(select(UserConfig).where(UserConfig.user_id == current_user.id))
    config = result.scalar_one_or_none()

    # 获取系统默认配置
    default_config = get_default_config()

    if not config:
        print(f"[Config] 用户 {current_user.id} 没有保存的配置，返回默认配置")
        # 返回系统默认配置
        return UserConfigResponse(
            id="",
            user_id=current_user.id,
            llmConfig=default_config["llmConfig"],
            otherConfig=default_config["otherConfig"],
            created_at="",
            maskingEnforcement=_masking_enforcement(
                default_config["llmConfig"], default_config["otherConfig"]
            ),
            **_env_metadata(default_config["llmConfig"]),
        )

    # 合并用户配置和默认配置（用户配置优先）
    user_llm_config = json.loads(config.llm_config) if config.llm_config else {}
    user_other_config = json.loads(config.other_config) if config.other_config else {}

    # 解密敏感字段
    user_llm_config = _decrypt_llm_payload(user_llm_config)
    user_other_config = decrypt_config(user_other_config, SENSITIVE_OTHER_FIELDS)

    merged_llm_config = _merge_llm_defaults(default_config["llmConfig"], user_llm_config)
    merged_other_config = {
        **default_config["otherConfig"],
        **without_ssh_key(without_embedding_key(user_other_config)),
    }

    return UserConfigResponse(
        id=config.id,
        user_id=config.user_id,
        llmConfig=merged_llm_config,
        **_env_metadata(merged_llm_config),
        otherConfig=merged_other_config,
        maskingEnforcement=_masking_enforcement(merged_llm_config, merged_other_config),
        created_at=config.created_at.isoformat() if config.created_at else "",
        updated_at=config.updated_at.isoformat() if config.updated_at else None,
    )


@router.put(
    "/me",
    response_model=UserConfigResponse,
    dependencies=[Depends(_refresh_runtime_allowed_endpoints)],
)
async def update_my_config(
    config_in: UserConfigRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """更新当前用户的配置"""
    result = await db.execute(select(UserConfig).where(UserConfig.user_id == current_user.id))
    config = result.scalar_one_or_none()

    # 准备要保存的配置数据（加密敏感字段）
    llm_data = (
        config_in.llmConfig.model_dump(exclude_none=True, exclude_unset=True)
        if config_in.llmConfig
        else {}
    )
    other_data = (
        config_in.otherConfig.model_dump(exclude_none=True) if config_in.otherConfig else {}
    )

    # 加密敏感字段
    llm_data_encrypted = _encrypt_llm_payload(llm_data)
    other_data_encrypted = encrypt_config(other_data, SENSITIVE_OTHER_FIELDS)

    if not config:
        # 创建新配置
        config = UserConfig(
            user_id=current_user.id,
            llm_config=json.dumps(llm_data_encrypted),
            other_config=json.dumps(other_data_encrypted),
        )
        db.add(config)
    else:
        # 更新现有配置
        if config_in.llmConfig:
            existing_llm = json.loads(config.llm_config) if config.llm_config else {}
            # 先解密现有数据，再合并新数据，最后加密
            existing_llm = _decrypt_llm_payload(existing_llm)
            if (
                "llmTopP" in config_in.llmConfig.model_fields_set
                and config_in.llmConfig.llmTopP is None
            ):
                existing_llm.pop("llmTopP", None)
            if (
                "llmContextWindow" in config_in.llmConfig.model_fields_set
                and config_in.llmConfig.llmContextWindow is None
            ):
                existing_llm.pop("llmContextWindow", None)
            if (
                "maxCostUsd" in config_in.llmConfig.model_fields_set
                and config_in.llmConfig.maxCostUsd is None
            ):
                existing_llm.pop("maxCostUsd", None)
            if (
                "roleModels" in config_in.llmConfig.model_fields_set
                and config_in.llmConfig.roleModels is None
            ):
                existing_llm.pop("roleModels", None)
            existing_llm.update(llm_data)  # 使用未加密的新数据合并
            config.llm_config = json.dumps(_encrypt_llm_payload(existing_llm))

        if config_in.otherConfig:
            existing_other = json.loads(config.other_config) if config.other_config else {}
            # 先解密现有数据，再合并新数据，最后加密
            existing_other = decrypt_config(existing_other, SENSITIVE_OTHER_FIELDS)
            existing_other.update(other_data)  # 使用未加密的新数据合并
            config.other_config = json.dumps(encrypt_config(existing_other, SENSITIVE_OTHER_FIELDS))

    await db.flush()

    # 获取系统默认配置并合并（与 get_my_config 保持一致）
    default_config = get_default_config()
    raw_llm_config = json.loads(config.llm_config) if config.llm_config else {}
    raw_other_config = json.loads(config.other_config) if config.other_config else {}
    updated_sections = [
        name
        for name, section in (
            ("llmConfig", config_in.llmConfig),
            ("otherConfig", config_in.otherConfig),
        )
        if section is not None
    ]
    masking_raw = raw_other_config.get("maskingConfig")
    masking_enabled = (
        bool(masking_raw.get("enabled", True)) if isinstance(masking_raw, dict) else None
    )
    await record_audit_event(
        db,
        action="config.update",
        resource_type="user_config",
        resource_id=config.id,
        actor=current_user,
        status="success",
        summary="更新用户配置",
        details={
            "updated_sections": updated_sections,
            "provider": raw_llm_config.get("llmProvider")
            or default_config["llmConfig"].get("llmProvider"),
            "model": raw_llm_config.get("llmModel") or default_config["llmConfig"].get("llmModel"),
            "masking_enabled": masking_enabled,
        },
        commit=False,
    )
    await db.commit()
    await db.refresh(config)

    # 解密后返回给前端
    user_llm_config = _decrypt_llm_payload(raw_llm_config)
    user_other_config = decrypt_config(raw_other_config, SENSITIVE_OTHER_FIELDS)

    merged_llm_config = _merge_llm_defaults(default_config["llmConfig"], user_llm_config)
    merged_other_config = {
        **default_config["otherConfig"],
        **without_ssh_key(without_embedding_key(user_other_config)),
    }

    return UserConfigResponse(
        id=config.id,
        user_id=config.user_id,
        llmConfig=merged_llm_config,
        **_env_metadata(merged_llm_config),
        otherConfig=merged_other_config,
        maskingEnforcement=_masking_enforcement(merged_llm_config, merged_other_config),
        created_at=config.created_at.isoformat() if config.created_at else "",
        updated_at=config.updated_at.isoformat() if config.updated_at else None,
    )


@router.delete("/me")
async def delete_my_config(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """删除当前用户的配置（恢复为默认）"""
    result = await db.execute(select(UserConfig).where(UserConfig.user_id == current_user.id))
    config = result.scalar_one_or_none()

    if config:
        await db.delete(config)
        await db.commit()

    return {"message": "配置已删除"}


class LLMTestRequest(BaseModel):
    """LLM测试请求"""

    provider: str
    apiKey: str | None = ""
    model: str | None = None
    baseUrl: str | None = None
    reasoningEffort: ReasoningEffort | None = None
    topP: OptionalTopP = None
    customHeaders: str | None = None

    _check_headers = field_validator("customHeaders", mode="before")(_header_string)

    _check_endpoint = field_validator("baseUrl")(trusted_model_endpoint)


class LLMTestResponse(BaseModel):
    """LLM测试响应"""

    success: bool
    message: str
    model: str | None = None
    response: str | None = None
    # 调试信息
    debug: dict | None = None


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
    provider = LLMService._parse_provider(provider_name)
    effective = saved_llm_config.copy()
    saved_provider = effective.get("llmProvider") or settings.LLM_PROVIDER
    try:
        same_provider = provider == LLMService._parse_provider(saved_provider)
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


class LLMModelsFetchRequest(BaseModel):
    """Fetch available models from a provider endpoint."""

    provider: str
    apiKey: str | None = ""
    baseUrl: str | None = None
    customHeaders: str | None = None

    _check_headers = field_validator("customHeaders", mode="before")(_header_string)
    _check_endpoint = field_validator("baseUrl")(trusted_model_endpoint)


class LLMModelsFetchResponse(BaseModel):
    success: bool
    models: list[str] = Field(default_factory=list)
    model_metadata: dict[str, dict[str, Any]] = Field(default_factory=dict)
    source: Literal["remote", "catalog"] = "remote"
    message: str
    endpoint: str | None = None


class EndpointAllowlistResponse(BaseModel):
    endpoints: list[str] = Field(default_factory=list)
    envEndpoints: list[str] = Field(default_factory=list)
    allowCustomEndpoints: bool = True
    canManage: bool = False


class EndpointAllowlistUpdateRequest(BaseModel):
    endpoints: list[str] = Field(default_factory=list)

    @field_validator("endpoints")
    @classmethod
    def validate_endpoints(cls, values: list[str]) -> list[str]:
        deduped: list[str] = []
        seen: set[str] = set()
        for raw in values:
            normalized = normalize_allowlist_endpoint(raw)
            if normalized not in seen:
                seen.add(normalized)
                deduped.append(normalized)
        if len(deduped) > MAX_RUNTIME_ALLOWED_ENDPOINTS:
            raise ValueError(f"白名单地址数量不能超过 {MAX_RUNTIME_ALLOWED_ENDPOINTS} 个")
        return deduped


@router.post(
    "/fetch-models",
    response_model=LLMModelsFetchResponse,
    dependencies=[Depends(_refresh_runtime_allowed_endpoints)],
)
async def fetch_llm_models_endpoint(
    request: LLMModelsFetchRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """拉取指定 LLM 提供商与端点的可用模型列表"""
    result = await db.execute(select(UserConfig).where(UserConfig.user_id == current_user.id))
    user_config_record = result.scalar_one_or_none()
    saved_llm_config = {}
    if user_config_record and user_config_record.llm_config:
        saved_llm_config = _decrypt_llm_payload(json.loads(user_config_record.llm_config))

    try:
        _provider, effective = _resolve_effective_llm_config(
            saved_llm_config,
            provider_name=request.provider,
            api_key=request.apiKey,
            base_url=request.baseUrl,
            custom_headers=request.customHeaders,
        )
    except ValueError:
        return LLMModelsFetchResponse(
            success=False, message=f"不支持的LLM提供商: {request.provider}"
        )

    config = LLMService({"llmConfig": effective}).config
    discovery = await fetch_provider_models(config)
    return LLMModelsFetchResponse(
        success=discovery.success,
        models=discovery.models,
        model_metadata=discovery.model_metadata,
        source=discovery.source,
        message=discovery.message,
        endpoint=discovery.endpoint,
    )


@router.get("/endpoint-allowlist", response_model=EndpointAllowlistResponse)
async def get_endpoint_allowlist(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """读取当前模型服务端点白名单（.env 固定项与管理员 UI 配置项）"""
    endpoints = await load_runtime_allowed_endpoints(db)
    return EndpointAllowlistResponse(
        endpoints=endpoints,
        envEndpoints=sorted(explicit_endpoints() - {"*"}),
        allowCustomEndpoints=custom_endpoints_enabled(),
        canManage=is_system_admin(current_user),
    )


@router.put("/endpoint-allowlist", response_model=EndpointAllowlistResponse)
async def update_endpoint_allowlist(
    payload: EndpointAllowlistUpdateRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_admin),
) -> Any:
    """更新运行时模型服务端点白名单（仅系统管理员）"""
    normalized = await save_runtime_allowed_endpoints(
        db, payload.endpoints, updated_by=current_user.id, commit=False
    )
    await record_audit_event(
        db,
        action="config.endpoint_allowlist.update",
        resource_type="system_setting",
        resource_id=MODEL_ENDPOINT_ALLOWLIST_KEY,
        actor=current_user,
        status="success",
        summary="更新模型服务端点白名单",
        details={"count": len(normalized), "endpoints": normalized},
        commit=False,
    )
    await db.commit()
    set_runtime_allowed_endpoints(normalized)
    LLMFactory.clear_cache()
    return EndpointAllowlistResponse(
        endpoints=normalized,
        envEndpoints=sorted(explicit_endpoints() - {"*"}),
        allowCustomEndpoints=custom_endpoints_enabled(),
        canManage=True,
    )


@router.post(
    "/test-llm",
    response_model=LLMTestResponse,
    dependencies=[Depends(_refresh_runtime_allowed_endpoints)],
)
async def test_llm_connection(
    request: LLMTestRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """测试LLM连接是否正常"""
    import time

    start_time = time.time()

    # 获取用户保存的配置
    result = await db.execute(select(UserConfig).where(UserConfig.user_id == current_user.id))
    user_config_record = result.scalar_one_or_none()

    # 解析用户配置
    saved_llm_config = {}
    saved_other_config = {}
    if user_config_record:
        if user_config_record.llm_config:
            saved_llm_config = _decrypt_llm_payload(json.loads(user_config_record.llm_config))
        if user_config_record.other_config:
            saved_other_config = decrypt_config(
                json.loads(user_config_record.other_config), SENSITIVE_OTHER_FIELDS
            )

    # 从保存的配置中获取参数（用于调试显示）
    saved_timeout_ms = saved_llm_config.get("llmTimeout", settings.LLM_TIMEOUT * 1000)
    saved_temperature = saved_llm_config.get("llmTemperature", settings.LLM_TEMPERATURE)
    saved_max_tokens = saved_llm_config.get("llmMaxTokens", settings.LLM_MAX_TOKENS)
    saved_concurrency = saved_other_config.get("llmConcurrency", settings.LLM_CONCURRENCY)
    saved_gap_ms = saved_other_config.get("llmGapMs", settings.LLM_GAP_MS)
    saved_max_files = saved_other_config.get("maxAnalyzeFiles", settings.MAX_ANALYZE_FILES)
    saved_output_lang = saved_other_config.get("outputLanguage", settings.OUTPUT_LANGUAGE)

    debug_info: dict[str, Any] = {
        "provider": request.provider,
        "model_requested": request.model,
        "base_url_requested": request.baseUrl,
        "api_key_length": len(request.apiKey) if request.apiKey else 0,
        # 用户保存的配置参数
        "saved_config": {
            "timeout_ms": saved_timeout_ms,
            "temperature": saved_temperature,
            "max_tokens": saved_max_tokens,
            "concurrency": saved_concurrency,
            "gap_ms": saved_gap_ms,
            "max_analyze_files": saved_max_files,
            "output_language": saved_output_lang,
        },
    }

    secrets: tuple[str | None, ...] = (request.apiKey,)
    try:
        try:
            provider, effective = _resolve_effective_llm_config(
                saved_llm_config,
                provider_name=request.provider,
                api_key=request.apiKey,
                model=request.model,
                base_url=request.baseUrl,
                reasoning_effort=request.reasoningEffort,
                top_p_set="topP" in request.model_fields_set,
                top_p=request.topP,
                custom_headers=request.customHeaders,
            )
        except ValueError:
            debug_info["error_type"] = "unsupported_provider"
            return LLMTestResponse(
                success=False, message=f"不支持的LLM提供商: {request.provider}", debug=debug_info
            )
        config = LLMService({"llmConfig": effective}).config
        secrets = (config.api_key, *config.custom_headers.values())
        model = config.model
        test_max_tokens = config.max_tokens
        adapter = LLMFactory._instantiate_adapter(config)
        debug_info.update(
            model_used=model,
            base_url_used=config.base_url or DEFAULT_BASE_URLS[provider],
            is_native_adapter=provider in NATIVE_ONLY_PROVIDERS,
            adapter_type=type(adapter).__name__,
            test_params={
                "timeout": config.timeout,
                "temperature": config.temperature,
                "max_tokens": test_max_tokens,
            },
        )
        if hasattr(adapter, "_litellm_model"):
            debug_info["litellm_model"] = adapter._litellm_model
        test_request = LLMRequest(
            messages=[LLMMessage(role="user", content="Say 'Hello' in one word.")],
            temperature=config.temperature,
            top_p=config.top_p,
            max_tokens=test_max_tokens,
            reasoning_effort=config.reasoning_effort,
            custom_headers=config.custom_headers,
        )

        print("[LLM Test] 发送测试请求...")
        try:
            response = await adapter.complete(test_request)
        finally:
            await adapter.close()

        elapsed_time = time.time() - start_time
        debug_info["elapsed_time_ms"] = round(elapsed_time * 1000, 2)

        # 验证响应内容
        if response and response.finish_reason == "length":
            debug_info["finish_reason"] = "length"
            return LLMTestResponse(
                success=True,
                model=model,
                debug=debug_info,
                message=f"连接成功，模型达到 {test_max_tokens} tokens 输出上限",
            )
        if not response or not response.content:
            debug_info["error_type"] = "empty_response"
            debug_info["raw_response"] = str(response) if response else None
            print(f"[LLM Test] 空响应: {response}")
            return LLMTestResponse(
                success=False, message="LLM 返回空响应，请检查 API Key 和配置", debug=debug_info
            )

        debug_info["response_length"] = len(response.content)
        debug_info["usage"] = {
            "prompt_tokens": getattr(response, "prompt_tokens", None),
            "completion_tokens": getattr(response, "completion_tokens", None),
            "total_tokens": getattr(response, "total_tokens", None),
        }

        print(f"[LLM Test] 成功! 响应: {response.content[:50]}... 耗时: {elapsed_time:.2f}s")

        return LLMTestResponse(
            success=True,
            message=f"连接成功 ({elapsed_time:.2f}s)",
            model=model,
            response=response.content[:100] if response.content else None,
            debug=debug_info,
        )

    except Exception as e:
        elapsed_time = time.time() - start_time
        error_msg = sanitized_llm_detail(str(e), *secrets)
        error_type = type(e).__name__
        detail = sanitized_llm_detail(getattr(e, "api_response", None), *secrets)
        status = llm_error_status(e)

        debug_info["elapsed_time_ms"] = round(elapsed_time * 1000, 2)
        debug_info["error_type"] = error_type
        debug_info["error_message"] = error_msg

        # 提取 LLMError 中的 api_response
        if detail:
            debug_info["api_response"] = detail
        if hasattr(e, "status_code") and e.status_code:
            debug_info["status_code"] = e.status_code

        print(f"[LLM Test] 失败: {error_type}: {error_msg}")

        # 提供更友好的错误信息
        friendly_message = error_msg

        # 优先检查余额不足（因为某些 API 用 429 表示余额不足）
        if status == 402 or (status is None and "402" in error_msg):
            friendly_message = "账户余额不足或配额已用尽，请充值后重试"
            debug_info["error_category"] = "insufficient_balance"
        elif status == 401 or (status is None and "401" in error_msg):
            friendly_message = "API Key 无效或已过期，请检查后重试"
            debug_info["error_category"] = "auth_invalid_key"
        elif status == 403 or (status is None and "403" in error_msg):
            friendly_message = "无权访问该模型，请检查 API Key 权限"
            debug_info["error_category"] = "permission_denied"
        elif status == 429 or (status is None and "429" in error_msg):
            friendly_message = "API 请求频率超限，请稍后重试"
            debug_info["error_category"] = "rate_limit"
        elif "authentication" in error_msg.lower():
            friendly_message = "认证失败，请检查 API Key 是否正确"
            debug_info["error_category"] = "auth_failed"
        elif "timeout" in error_msg.lower():
            friendly_message = "连接超时，请检查网络或 API 地址是否正确"
            debug_info["error_category"] = "timeout"
        elif "connection" in error_msg.lower() or "connect" in error_msg.lower():
            friendly_message = "无法连接到 API 服务，请检查网络或 API 地址"
            debug_info["error_category"] = "connection"
        elif "rate" in error_msg.lower() and "limit" in error_msg.lower():
            friendly_message = "API 请求频率超限，请稍后重试"
            debug_info["error_category"] = "rate_limit"
        elif "model" in error_msg.lower() and (
            "not found" in error_msg.lower() or "does not exist" in error_msg.lower()
        ):
            friendly_message = f"模型 '{debug_info.get('model_used', 'unknown')}' 不存在或无权访问"
            debug_info["error_category"] = "model_not_found"
        else:
            debug_info["error_category"] = "unknown"

        if detail and detail not in friendly_message:
            friendly_message += f"（上游返回: {detail}）"
        return LLMTestResponse(success=False, message=friendly_message, debug=debug_info)


_MAX_MASKING_PREVIEW_BYTES = 32 * 1024


class MaskingPreviewRequest(BaseModel):
    """脱敏预览请求"""

    text: str
    maskingConfig: dict[str, Any] | None = None

    _check_masking = field_validator("maskingConfig")(_validate_masking_config)


@router.post("/masking-preview")
async def preview_masking_endpoint(
    payload: MaskingPreviewRequest,
    response: Response,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """执行本地脱敏与回环还原预览（不调用外部 LLM，不记录输入文本）"""
    response.headers["Cache-Control"] = "no-store"
    if len(payload.text.encode("utf-8")) > _MAX_MASKING_PREVIEW_BYTES:
        raise HTTPException(
            status_code=413,
            detail="预览文本不能超过 32 KB",
            headers={"Cache-Control": "no-store"},
        )

    if payload.maskingConfig is not None:
        raw_cfg: dict[str, Any] | None = payload.maskingConfig
    else:
        result = await db.execute(select(UserConfig).where(UserConfig.user_id == current_user.id))
        config = result.scalar_one_or_none()
        saved_other = json.loads(config.other_config) if config and config.other_config else {}
        raw_cfg = saved_other.get("maskingConfig")

    preview = await asyncio.to_thread(preview_masking, payload.text, raw_cfg)
    return preview.model_dump(by_alias=True)


@router.get("/llm-providers")
async def get_llm_providers() -> Any:
    """获取支持的LLM提供商列表"""
    catalog = {
        LLMProvider.OPENAI: ("OpenAI", "international"),
        LLMProvider.CLAUDE: ("Anthropic Claude", "international"),
        LLMProvider.GEMINI: ("Google Gemini", "international"),
        LLMProvider.XAI: ("xAI", "international"),
        LLMProvider.MISTRAL: ("Mistral AI", "international"),
        LLMProvider.AZURE: ("Azure OpenAI / AI Foundry", "international"),
        LLMProvider.OPENROUTER: ("OpenRouter", "aggregator"),
        LLMProvider.SILICONFLOW: ("SiliconFlow", "aggregator"),
        LLMProvider.GROQ: ("Groq", "aggregator"),
        LLMProvider.TOGETHER: ("Together AI", "aggregator"),
        LLMProvider.FIREWORKS: ("Fireworks AI", "aggregator"),
        LLMProvider.DEEPSEEK: ("DeepSeek", "china"),
        LLMProvider.QWEN: ("Qwen", "china"),
        LLMProvider.ZHIPU: ("Zhipu AI", "china"),
        LLMProvider.MOONSHOT: ("Moonshot AI", "china"),
        LLMProvider.BAIDU: ("Baidu", "china"),
        LLMProvider.MINIMAX: ("MiniMax", "china"),
        LLMProvider.DOUBAO: ("Doubao", "china"),
        LLMProvider.OLLAMA: ("Ollama", "local"),
        LLMProvider.OPENAI_COMPATIBLE: ("Custom OpenAI-compatible relay", "custom"),
    }
    return {
        "providers": [
            {
                "id": provider.value,
                "name": name,
                "category": category,
                "adapter": "native" if provider in NATIVE_ONLY_PROVIDERS else "litellm",
                "defaultModel": LLMFactory.get_default_model(provider),
                "models": LLMFactory.get_available_models(provider),
                "defaultBaseUrl": DEFAULT_BASE_URLS[provider],
                "requiresApiKey": provider != LLMProvider.OLLAMA,
                "requiresBaseUrl": provider in {LLMProvider.OPENAI_COMPATIBLE, LLMProvider.AZURE},
                "supportsReasoningEffort": provider not in NATIVE_ONLY_PROVIDERS,
            }
            for provider, (name, category) in catalog.items()
        ]
    }
