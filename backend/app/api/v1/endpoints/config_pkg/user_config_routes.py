"""User config CRUD and system defaults routes."""

import json
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.api import deps
from app.core.config import settings
from app.core.encryption import (
    SENSITIVE_OTHER_FIELDS,
    decrypt_config,
    encrypt_config,
    without_embedding_key,
    without_ssh_key,
)
from app.db.session import get_db
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.audit_log_service import record_audit_event

from . import _cfg_attr
from .helpers import (
    _decrypt_llm_payload,
    _encrypt_llm_payload,
    _env_metadata,
    _masking_enforcement,
    _merge_llm_defaults,
    _refresh_runtime_allowed_endpoints,
    get_default_config,
)
from .schemas import UserConfigRequest, UserConfigResponse

router = APIRouter()


@router.get("/defaults")
async def get_default_config_endpoint() -> Any:
    """获取系统默认配置（无需认证）"""
    cfg = _cfg_attr("settings", settings)
    default_cfg = _cfg_attr("get_default_config", get_default_config)()
    return {
        **default_cfg,
        "publicRegistrationEnabled": cfg.PUBLIC_REGISTRATION_ENABLED,
        "appName": cfg.PROJECT_NAME,
        "license": cfg.SHADOWLENS_LICENSE_SPDX,
        "sourceRepoUrl": cfg.SHADOWLENS_SOURCE_REPO_URL,
        "upstreamRepoUrl": cfg.SHADOWLENS_UPSTREAM_REPO_URL,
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
    default_config = _cfg_attr("get_default_config", get_default_config)()

    if not config:
        print(f"[Config] 用户 {current_user.id} 没有保存的配置，返回默认配置")
        # 返回系统默认配置
        return UserConfigResponse(
            id="",
            user_id=current_user.id,
            llmConfig=default_config["llmConfig"],
            otherConfig=default_config["otherConfig"],
            created_at="",
            maskingEnforcement=_cfg_attr("_masking_enforcement", _masking_enforcement)(
                default_config["llmConfig"], default_config["otherConfig"]
            ),
            **_cfg_attr("_env_metadata", _env_metadata)(default_config["llmConfig"]),
        )

    # 合并用户配置和默认配置（用户配置优先）
    user_llm_config = json.loads(config.llm_config) if config.llm_config else {}
    user_other_config = json.loads(config.other_config) if config.other_config else {}

    # 解密敏感字段
    user_llm_config = _cfg_attr("_decrypt_llm_payload", _decrypt_llm_payload)(user_llm_config)
    user_other_config = _cfg_attr("decrypt_config", decrypt_config)(
        user_other_config, SENSITIVE_OTHER_FIELDS
    )

    merged_llm_config = _cfg_attr("_merge_llm_defaults", _merge_llm_defaults)(
        default_config["llmConfig"], user_llm_config
    )
    merged_other_config = {
        **default_config["otherConfig"],
        **without_ssh_key(without_embedding_key(user_other_config)),
    }

    return UserConfigResponse(
        id=config.id,
        user_id=config.user_id,
        llmConfig=merged_llm_config,
        **_cfg_attr("_env_metadata", _env_metadata)(merged_llm_config),
        otherConfig=merged_other_config,
        maskingEnforcement=_cfg_attr("_masking_enforcement", _masking_enforcement)(
            merged_llm_config, merged_other_config
        ),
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
    encrypt_llm = _cfg_attr("_encrypt_llm_payload", _encrypt_llm_payload)
    decrypt_llm = _cfg_attr("_decrypt_llm_payload", _decrypt_llm_payload)
    encrypt_cfg = _cfg_attr("encrypt_config", encrypt_config)
    decrypt_cfg = _cfg_attr("decrypt_config", decrypt_config)
    llm_data_encrypted = encrypt_llm(llm_data)
    other_data_encrypted = encrypt_cfg(other_data, SENSITIVE_OTHER_FIELDS)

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
            existing_llm = decrypt_llm(existing_llm)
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
            config.llm_config = json.dumps(encrypt_llm(existing_llm))

        if config_in.otherConfig:
            existing_other = json.loads(config.other_config) if config.other_config else {}
            # 先解密现有数据，再合并新数据，最后加密
            existing_other = decrypt_cfg(existing_other, SENSITIVE_OTHER_FIELDS)
            existing_other.update(other_data)  # 使用未加密的新数据合并
            config.other_config = json.dumps(encrypt_cfg(existing_other, SENSITIVE_OTHER_FIELDS))

    await db.flush()

    # 获取系统默认配置并合并（与 get_my_config 保持一致）
    default_config = _cfg_attr("get_default_config", get_default_config)()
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
    await _cfg_attr("record_audit_event", record_audit_event)(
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
    user_llm_config = decrypt_llm(raw_llm_config)
    user_other_config = decrypt_cfg(raw_other_config, SENSITIVE_OTHER_FIELDS)

    merged_llm_config = _cfg_attr("_merge_llm_defaults", _merge_llm_defaults)(
        default_config["llmConfig"], user_llm_config
    )
    merged_other_config = {
        **default_config["otherConfig"],
        **without_ssh_key(without_embedding_key(user_other_config)),
    }

    return UserConfigResponse(
        id=config.id,
        user_id=config.user_id,
        llmConfig=merged_llm_config,
        **_cfg_attr("_env_metadata", _env_metadata)(merged_llm_config),
        otherConfig=merged_other_config,
        maskingEnforcement=_cfg_attr("_masking_enforcement", _masking_enforcement)(
            merged_llm_config, merged_other_config
        ),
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
