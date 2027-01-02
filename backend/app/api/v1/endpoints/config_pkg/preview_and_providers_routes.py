"""Masking preview and LLM providers catalog routes."""

import asyncio
import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.api import deps
from app.db.session import get_db
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.llm.factory import NATIVE_ONLY_PROVIDERS, LLMFactory
from app.services.llm.types import DEFAULT_BASE_URLS, LLMProvider
from app.services.masking import preview_masking

from . import _cfg_attr
from .schemas import _MAX_MASKING_PREVIEW_BYTES, MaskingPreviewRequest

router = APIRouter()


@router.post("/masking-preview")
async def preview_masking_endpoint(
    payload: MaskingPreviewRequest,
    response: Response,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """执行本地脱敏与回环还原预览（不调用外部 LLM，不记录输入文本）"""
    response.headers["Cache-Control"] = "no-store"
    max_bytes = _cfg_attr("_MAX_MASKING_PREVIEW_BYTES", _MAX_MASKING_PREVIEW_BYTES)
    if len(payload.text.encode("utf-8")) > max_bytes:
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

    asyncio_mod = _cfg_attr("asyncio", asyncio)
    preview_fn = _cfg_attr("preview_masking", preview_masking)
    preview = await asyncio_mod.to_thread(preview_fn, payload.text, raw_cfg)
    return preview.model_dump(by_alias=True)


@router.get("/llm-providers")
async def get_llm_providers() -> Any:
    """获取支持的LLM提供商列表"""
    factory = _cfg_attr("LLMFactory", LLMFactory)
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
                "defaultModel": factory.get_default_model(provider),
                "models": factory.get_available_models(provider),
                "defaultBaseUrl": DEFAULT_BASE_URLS[provider],
                "requiresApiKey": provider != LLMProvider.OLLAMA,
                "requiresBaseUrl": provider in {LLMProvider.OPENAI_COMPATIBLE, LLMProvider.AZURE},
                "supportsReasoningEffort": provider not in NATIVE_ONLY_PROVIDERS,
            }
            for provider, (name, category) in catalog.items()
        ]
    }
