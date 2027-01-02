"""LLM connection test route."""

import json
import time
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.api import deps
from app.core.config import settings
from app.core.encryption import SENSITIVE_OTHER_FIELDS, decrypt_config
from app.db.session import get_db
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.llm.factory import NATIVE_ONLY_PROVIDERS, LLMFactory
from app.services.llm.service import LLMService
from app.services.llm.types import (
    DEFAULT_BASE_URLS,
    LLMMessage,
    LLMRequest,
    llm_error_status,
    sanitized_llm_detail,
)

from . import _cfg_attr
from .helpers import (
    _decrypt_llm_payload,
    _refresh_runtime_allowed_endpoints,
    _resolve_effective_llm_config,
)
from .schemas import LLMTestRequest, LLMTestResponse

router = APIRouter()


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
    cfg = _cfg_attr("settings", settings)
    start_time = time.time()

    # 获取用户保存的配置
    result = await db.execute(select(UserConfig).where(UserConfig.user_id == current_user.id))
    user_config_record = result.scalar_one_or_none()

    # 解析用户配置
    saved_llm_config = {}
    saved_other_config = {}
    if user_config_record:
        if user_config_record.llm_config:
            saved_llm_config = _cfg_attr("_decrypt_llm_payload", _decrypt_llm_payload)(
                json.loads(user_config_record.llm_config)
            )
        if user_config_record.other_config:
            saved_other_config = _cfg_attr("decrypt_config", decrypt_config)(
                json.loads(user_config_record.other_config), SENSITIVE_OTHER_FIELDS
            )

    # 从保存的配置中获取参数（用于调试显示）
    saved_timeout_ms = saved_llm_config.get("llmTimeout", cfg.LLM_TIMEOUT * 1000)
    saved_temperature = saved_llm_config.get("llmTemperature", cfg.LLM_TEMPERATURE)
    saved_max_tokens = saved_llm_config.get("llmMaxTokens", cfg.LLM_MAX_TOKENS)
    saved_concurrency = saved_other_config.get("llmConcurrency", cfg.LLM_CONCURRENCY)
    saved_gap_ms = saved_other_config.get("llmGapMs", cfg.LLM_GAP_MS)
    saved_max_files = saved_other_config.get("maxAnalyzeFiles", cfg.MAX_ANALYZE_FILES)
    saved_output_lang = saved_other_config.get("outputLanguage", cfg.OUTPUT_LANGUAGE)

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
            provider, effective = _cfg_attr(
                "_resolve_effective_llm_config", _resolve_effective_llm_config
            )(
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
        config = _cfg_attr("LLMService", LLMService)({"llmConfig": effective}).config
        secrets = (config.api_key, *config.custom_headers.values())
        model = config.model
        test_max_tokens = config.max_tokens
        adapter = _cfg_attr("LLMFactory", LLMFactory)._instantiate_adapter(config)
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
