"""Agent task backup serialization and scoped restore helpers."""

import json
from datetime import datetime
from typing import Any
from uuid import NAMESPACE_URL, uuid4, uuid5

from fastapi import HTTPException
from sqlalchemy import DateTime, insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent_task import AgentFinding, AgentTask, AuditSastSignal, AuditSlice
from app.models.project import Project
from app.services.zip_storage import is_valid_project_id

from .schemas import _AgentRow


def _export_agent_row(row: _AgentRow) -> dict[str, Any]:
    values = {column.key: getattr(row, column.key) for column in row.__table__.columns}
    return {
        key: value.isoformat() if isinstance(value, datetime) else value
        for key, value in values.items()
    }


def _restore_timestamp(value: Any) -> datetime | None:
    if value is None:
        return None
    try:
        return datetime.fromisoformat(value)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="备份中的时间格式无效") from None


def _remapped_backup_id(table: str, parent_id: str, row_id: str) -> str:
    return str(uuid5(NAMESPACE_URL, json.dumps([table, parent_id, row_id])))


def _validate_agent_id(row_id: Any, detail: str = "无效的 Agent 记录 ID") -> str:
    if not isinstance(row_id, str) or not is_valid_project_id(row_id) or len(row_id) > 36:
        raise HTTPException(status_code=400, detail=detail)
    return row_id


async def _restore_agent_row(
    db: AsyncSession,
    model: type[_AgentRow],
    record: dict[str, Any],
    parent_field: str,
    parent_id: str,
    **foreign_keys: Any,
) -> tuple[str, bool]:
    """Merge by ID within a parent. A collision in another parent gets its own stable ID."""
    row_id = record.get("id")
    if row_id is None:
        row_id = str(uuid4())
    else:
        row_id = _validate_agent_id(row_id)
    existing = await db.get(model, row_id)
    if existing is not None and getattr(existing, parent_field) != parent_id:
        row_id = _remapped_backup_id(model.__tablename__, parent_id, row_id)
        existing = await db.get(model, row_id)
        if existing is not None and getattr(existing, parent_field) != parent_id:
            raise HTTPException(status_code=409, detail="Agent 记录 ID 冲突")
    if existing is not None:
        return row_id, False

    # Only scoped IDs supplied by the importer can become foreign keys.
    values: dict[str, Any] = {"id": row_id, parent_field: parent_id, **foreign_keys}
    for column in model.__table__.columns:
        if column.primary_key or column.foreign_keys or column.key in values:
            continue
        if column.key not in record:
            if not column.nullable and column.default is None and column.server_default is None:
                raise HTTPException(status_code=400, detail=f"备份中缺少必填字段 {column.key}")
            continue
        value = record[column.key]
        if value is None and not column.nullable:
            raise HTTPException(status_code=400, detail=f"备份中的字段 {column.key} 不能为空")
        values[column.key] = (
            _restore_timestamp(value) if isinstance(column.type, DateTime) else value
        )
    # A Core INSERT preserves explicit NULLs, including unlimited task budgets with ORM defaults.
    await db.execute(insert(model).values(**values))
    return row_id, True


async def _owned_import_project(db: AsyncSession, project_id: str, owner_id: str) -> Project:
    project = await db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=400, detail="找不到 Agent 任务所属的项目")
    if project.owner_id != owner_id:
        raise HTTPException(status_code=403, detail="无权向此项目导入 Agent 数据")
    return project


async def _resolve_import_task_id(
    db: AsyncSession,
    original_id: str,
    task_ids: dict[str, str],
    owner_id: str,
    missing_detail: str,
) -> str:
    task_id = task_ids.get(original_id)
    if task_id is None:
        task = await db.get(AgentTask, original_id)
        if task is None:
            raise HTTPException(status_code=400, detail=missing_detail)
        await _owned_import_project(db, task.project_id, owner_id)
        task_id = task_ids[original_id] = task.id
    return task_id


async def _resolve_scoped_target_id(
    db: AsyncSession,
    model: type[AuditSlice | AuditSastSignal | AgentFinding],
    raw_ref_id: Any,
    remapped_ids: dict[str, str],
    task_id: str,
) -> str | None:
    if raw_ref_id is None:
        return None
    ref_id = _validate_agent_id(raw_ref_id)
    target = await db.get(model, remapped_ids.get(ref_id, ref_id))
    if not isinstance(target, (AuditSlice, AuditSastSignal, AgentFinding)):
        return None
    if target.task_id != task_id:
        raise HTTPException(status_code=403, detail="无权关联其他任务的数据")
    return target.id


async def _import_agent_records(
    db: AsyncSession, data: dict[str, Any], project_ids: dict[str, str], owner_id: str
) -> dict[str, int]:
    for section, parent in (
        ("agent_tasks", "project_id"),
        ("audit_slices", "task_id"),
        ("audit_sast_signals", "task_id"),
        ("agent_findings", "task_id"),
    ):
        rows = data.get(section, [])
        if not isinstance(rows, list) or any(
            not isinstance(row, dict)
            or not isinstance((parent_id := row.get(parent)), str)
            or not is_valid_project_id(parent_id)
            for row in rows
        ):
            raise HTTPException(status_code=400, detail=f"无效的备份记录 {section}")

    counts = {
        "agent_tasks": 0,
        "audit_slices": 0,
        "audit_sast_signals": 0,
        "agent_findings": 0,
    }
    task_ids: dict[str, str] = {}
    for record in data.get("agent_tasks", []):
        project_id = record["project_id"]
        project = await _owned_import_project(db, project_ids.get(project_id, project_id), owner_id)
        task_id, inserted = await _restore_agent_row(
            db,
            AgentTask,
            record,
            "project_id",
            project.id,
            created_by=owner_id,
        )
        original_id = record.get("id")
        if original_id is not None and task_ids.setdefault(original_id, task_id) != task_id:
            raise HTTPException(status_code=400, detail="备份中的 Agent 任务 ID 重复")
        counts["agent_tasks"] += inserted

    slice_ids: dict[str, str] = {}
    for record in data.get("audit_slices", []):
        task_id = await _resolve_import_task_id(
            db, record["task_id"], task_ids, owner_id, "找不到审计切片所属的任务"
        )
        slice_id, inserted = await _restore_agent_row(db, AuditSlice, record, "task_id", task_id)
        original_id = record.get("id")
        if original_id is not None and slice_ids.setdefault(original_id, slice_id) != slice_id:
            raise HTTPException(status_code=400, detail="备份中的审计切片 ID 重复")
        counts["audit_slices"] += inserted

    signal_ids: dict[str, str] = {}
    pending_signal_links: list[tuple[str, str, Any, bool]] = []
    for record in data.get("audit_sast_signals", []):
        task_id = await _resolve_import_task_id(
            db, record["task_id"], task_ids, owner_id, "找不到 SAST 信号所属的任务"
        )
        signal_id, inserted = await _restore_agent_row(
            db,
            AuditSastSignal,
            record,
            "task_id",
            task_id,
            linked_finding_id=None,
        )
        original_id = record.get("id")
        if original_id is not None and signal_ids.setdefault(original_id, signal_id) != signal_id:
            raise HTTPException(status_code=400, detail="备份中的 SAST 信号 ID 重复")
        if record.get("linked_finding_id") is not None:
            pending_signal_links.append((signal_id, task_id, record["linked_finding_id"], inserted))
        counts["audit_sast_signals"] += inserted

    finding_ids: dict[str, str] = {}
    for record in data.get("agent_findings", []):
        task_id = await _resolve_import_task_id(
            db, record["task_id"], task_ids, owner_id, "找不到 Agent 发现所属的任务"
        )
        links: dict[str, str] = {}
        for field, model, id_map in (
            ("slice_id", AuditSlice, slice_ids),
            ("signal_id", AuditSastSignal, signal_ids),
        ):
            target_id = await _resolve_scoped_target_id(
                db, model, record.get(field), id_map, task_id
            )
            if target_id is not None:
                links[field] = target_id
        finding_id, inserted = await _restore_agent_row(
            db, AgentFinding, record, "task_id", task_id, **links
        )
        original_id = record.get("id")
        if (
            original_id is not None
            and finding_ids.setdefault(original_id, finding_id) != finding_id
        ):
            raise HTTPException(status_code=400, detail="备份中的 Agent 发现 ID 重复")
        counts["agent_findings"] += inserted

    updated_signals = False
    for signal_id, task_id, raw_finding_id, inserted in pending_signal_links:
        target_id = await _resolve_scoped_target_id(
            db, AgentFinding, raw_finding_id, finding_ids, task_id
        )
        if inserted and target_id is not None:
            signal = await db.get(AuditSastSignal, signal_id)
            if signal is not None:
                signal.linked_finding_id = target_id
                updated_signals = True
    if updated_signals:
        await db.flush()

    return counts


__all__ = [
    "_export_agent_row",
    "_import_agent_records",
    "_owned_import_project",
    "_remapped_backup_id",
    "_resolve_import_task_id",
    "_resolve_scoped_target_id",
    "_restore_agent_row",
    "_restore_timestamp",
    "_validate_agent_id",
]
