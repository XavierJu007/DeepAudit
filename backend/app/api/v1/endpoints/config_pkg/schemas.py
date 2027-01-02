"""Pydantic schemas and constants for user configuration endpoints."""

import json
from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, field_validator

from app.core.config import OptionalTopP
from app.services.llm.service import LLMService
from app.services.llm.types import (
    MAX_RUNTIME_ALLOWED_ENDPOINTS,
    normalize_allowlist_endpoint,
    parse_custom_headers,
    trusted_model_endpoint,
    validate_model_name,
)
from app.services.masking import MaskingPolicy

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
_MAX_MASKING_PREVIEW_BYTES = 32 * 1024


def _header_string(value: Any) -> Any:
    headers = parse_custom_headers(value)
    return json.dumps(headers, ensure_ascii=False) if isinstance(value, dict) else value


def _validate_masking_config(value: dict[str, Any] | None) -> dict[str, Any] | None:
    if value is None:
        return None
    return MaskingPolicy.model_validate(value).to_config_dict()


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
    llmConfig: dict[str, Any]
    otherConfig: dict[str, Any]
    created_at: str
    updated_at: str | None = None
    hasEnvApiKey: bool = False
    envProvider: str = ""
    allowCustomEndpoints: bool = True
    allowedEndpoints: list[str] = Field(default_factory=list)
    envAllowedEndpoints: list[str] = Field(default_factory=list)
    maskingEnforcement: dict[str, Any] = {}

    model_config = ConfigDict(from_attributes=True)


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
    debug: dict[str, Any] | None = None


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


class MaskingPreviewRequest(BaseModel):
    """脱敏预览请求"""

    text: str
    maskingConfig: dict[str, Any] | None = None

    _check_masking = field_validator("maskingConfig")(_validate_masking_config)
