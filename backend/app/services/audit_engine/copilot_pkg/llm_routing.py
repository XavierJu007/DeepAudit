"""Copilot LLM role routing and persisted thread history helpers."""

from __future__ import annotations

import json
from typing import Any, cast

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.encryption import (
    SENSITIVE_LLM_FIELDS,
    SENSITIVE_OTHER_FIELDS,
    decrypt_config,
)
from app.models.agent_task import AgentTask
from app.models.user_config import UserConfig
from app.services.llm import LLMService
from app.services.llm.allowlist_store import load_runtime_allowed_endpoints

from ..persistence import _decrypt_role_models
from ..pipeline import _construct_role_llm_service, merge_role_models
from . import _copilot_attr
from .constants import MAX_COPILOT_HISTORY_MESSAGES


async def build_copilot_llm_service(
    db: AsyncSession,
    *,
    user_id: str,
    task: AgentTask,
) -> LLMService:
    """Resolve the user's Copilot LLMService (applying `copilot` role override over primary LLM)."""
    load_endpoints = _copilot_attr("load_runtime_allowed_endpoints", load_runtime_allowed_endpoints)
    decrypt_cfg = _copilot_attr("decrypt_config", decrypt_config)
    decrypt_roles = _copilot_attr("_decrypt_role_models", _decrypt_role_models)
    llm_service_cls = _copilot_attr("LLMService", LLMService)
    merge_roles = _copilot_attr("merge_role_models", merge_role_models)
    construct_role = _copilot_attr("_construct_role_llm_service", _construct_role_llm_service)

    await load_endpoints(db)
    row = (
        await db.execute(select(UserConfig).where(UserConfig.user_id == user_id))
    ).scalar_one_or_none()
    llm_cfg: dict[str, Any] = {}
    other_cfg: dict[str, Any] = {}
    if row is not None:
        try:
            llm_cfg = decrypt_cfg(json.loads(row.llm_config or "{}"), SENSITIVE_LLM_FIELDS)
            if isinstance(llm_cfg.get("roleModels"), dict):
                llm_cfg["roleModels"] = decrypt_roles(llm_cfg["roleModels"])
        except Exception:
            llm_cfg = {}
        try:
            other_cfg = decrypt_cfg(json.loads(row.other_config or "{}"), SENSITIVE_OTHER_FIELDS)
        except Exception:
            other_cfg = {}

    user_bundle = {"llmConfig": llm_cfg, "otherConfig": other_cfg}
    primary_llm: LLMService = llm_service_cls(user_config=user_bundle)

    user_role_models = (
        llm_cfg.get("roleModels") if isinstance(llm_cfg.get("roleModels"), dict) else None
    )
    plan = task.audit_plan if isinstance(task.audit_plan, dict) else {}
    task_role_models = (
        decrypt_roles(plan.get("role_models"))
        if isinstance(plan.get("role_models"), dict)
        else None
    )
    merged = merge_roles(user_role_models, task_role_models)
    copilot_spec = merged.get("copilot")
    if copilot_spec and any(
        copilot_spec.get(field)
        for field in ("model", "provider", "baseUrl", "apiKey", "reasoningEffort")
    ):
        return cast(LLMService, construct_role(primary_llm, copilot_spec))
    return primary_llm


def get_copilot_history(task: AgentTask) -> dict[str, Any]:
    """Return persisted Copilot message history from task.audit_plan."""
    max_history = _copilot_attr("MAX_COPILOT_HISTORY_MESSAGES", MAX_COPILOT_HISTORY_MESSAGES)
    plan = task.audit_plan if isinstance(task.audit_plan, dict) else {}
    raw_messages = plan.get("copilot_threads")
    messages = (
        [dict(item) for item in raw_messages if isinstance(item, dict)]
        if isinstance(raw_messages, list)
        else []
    )
    thread_id = plan.get("copilot_active_thread_id")
    if not thread_id and messages:
        thread_id = messages[-1].get("thread_id")
    return {
        "task_id": task.id,
        "thread_id": thread_id,
        "messages": messages[-max_history:],
    }


__all__ = [
    "build_copilot_llm_service",
    "get_copilot_history",
]
