"""Model discovery and runtime endpoint allowlist routes."""

import json
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.api import deps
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
from app.services.llm.factory import LLMFactory
from app.services.llm.model_discovery import fetch_provider_models
from app.services.llm.service import LLMService
from app.services.llm.types import (
    custom_endpoints_enabled,
    explicit_endpoints,
    set_runtime_allowed_endpoints,
)

from . import _cfg_attr
from .helpers import (
    _decrypt_llm_payload,
    _refresh_runtime_allowed_endpoints,
    _resolve_effective_llm_config,
)
from .schemas import (
    EndpointAllowlistResponse,
    EndpointAllowlistUpdateRequest,
    LLMModelsFetchRequest,
    LLMModelsFetchResponse,
)

router = APIRouter()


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
        saved_llm_config = _cfg_attr("_decrypt_llm_payload", _decrypt_llm_payload)(
            json.loads(user_config_record.llm_config)
        )

    try:
        _provider, effective = _cfg_attr(
            "_resolve_effective_llm_config", _resolve_effective_llm_config
        )(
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

    config = _cfg_attr("LLMService", LLMService)({"llmConfig": effective}).config
    discovery = await _cfg_attr("fetch_provider_models", fetch_provider_models)(config)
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
    endpoints = await _cfg_attr("load_runtime_allowed_endpoints", load_runtime_allowed_endpoints)(
        db
    )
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
    normalized = await _cfg_attr("save_runtime_allowed_endpoints", save_runtime_allowed_endpoints)(
        db, payload.endpoints, updated_by=current_user.id, commit=False
    )
    await _cfg_attr("record_audit_event", record_audit_event)(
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
    _cfg_attr("set_runtime_allowed_endpoints", set_runtime_allowed_endpoints)(normalized)
    _cfg_attr("LLMFactory", LLMFactory).clear_cache()
    return EndpointAllowlistResponse(
        endpoints=normalized,
        envEndpoints=sorted(explicit_endpoints() - {"*"}),
        allowCustomEndpoints=custom_endpoints_enabled(),
        canManage=True,
    )
