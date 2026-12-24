"""Persistence helpers for admin-managed runtime model endpoint allowlists."""

from __future__ import annotations

import json
import logging

from sqlalchemy import select
from sqlalchemy.exc import OperationalError, ProgrammingError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.system_setting import SystemSetting
from app.services.llm.types import (
    MAX_RUNTIME_ALLOWED_ENDPOINTS,
    get_runtime_allowed_endpoints,
    normalize_allowlist_endpoint,
    set_runtime_allowed_endpoints,
)

logger = logging.getLogger(__name__)

MODEL_ENDPOINT_ALLOWLIST_KEY = "model_allowed_endpoints"


def _is_missing_table_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    return (
        "system_settings" in msg
        and (
            "no such table" in msg
            or "does not exist" in msg
            or "undefinedtable" in msg
        )
    )


async def load_runtime_allowed_endpoints(db: AsyncSession) -> list[str]:
    """Load persisted allowlist entries from DB and refresh the in-memory cache."""
    try:
        result = await db.execute(
            select(SystemSetting).where(SystemSetting.key == MODEL_ENDPOINT_ALLOWLIST_KEY)
        )
        row = result.scalar_one_or_none()
    except (OperationalError, ProgrammingError) as exc:
        if _is_missing_table_error(exc):
            logger.warning("system_settings table is missing; keeping in-memory allowlist")
            return get_runtime_allowed_endpoints()
        raise

    if not isinstance(row, SystemSetting):
        return set_runtime_allowed_endpoints(())

    try:
        raw = json.loads(row.value or "[]")
    except (TypeError, ValueError):
        logger.warning("Invalid JSON in system_settings[%s]; resetting to empty", MODEL_ENDPOINT_ALLOWLIST_KEY)
        return set_runtime_allowed_endpoints(())

    if not isinstance(raw, list):
        return set_runtime_allowed_endpoints(())

    valid: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str):
            continue
        try:
            normalized = normalize_allowlist_endpoint(item)
        except ValueError:
            logger.warning("Skipping malformed allowlist entry in system_settings")
            continue
        if normalized not in seen:
            seen.add(normalized)
            valid.append(normalized)
        if len(valid) >= MAX_RUNTIME_ALLOWED_ENDPOINTS:
            break

    return set_runtime_allowed_endpoints(valid)


async def save_runtime_allowed_endpoints(
    db: AsyncSession,
    endpoints: list[str],
    *,
    updated_by: str | None = None,
    commit: bool = True,
) -> list[str]:
    """Validate, persist, and (when commit=True) publish the runtime endpoint allowlist."""
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in endpoints:
        item = normalize_allowlist_endpoint(raw)
        if item not in seen:
            seen.add(item)
            normalized.append(item)
    if len(normalized) > MAX_RUNTIME_ALLOWED_ENDPOINTS:
        raise ValueError(f"白名单地址数量不能超过 {MAX_RUNTIME_ALLOWED_ENDPOINTS} 个")

    result = await db.execute(
        select(SystemSetting).where(SystemSetting.key == MODEL_ENDPOINT_ALLOWLIST_KEY)
    )
    row = result.scalar_one_or_none()
    serialized = json.dumps(normalized, ensure_ascii=False)
    if isinstance(row, SystemSetting):
        row.value = serialized
        row.updated_by = updated_by
    else:
        db.add(
            SystemSetting(
                key=MODEL_ENDPOINT_ALLOWLIST_KEY,
                value=serialized,
                updated_by=updated_by,
            )
        )

    if commit:
        await db.commit()
        return set_runtime_allowed_endpoints(normalized)
    await db.flush()
    return normalized
