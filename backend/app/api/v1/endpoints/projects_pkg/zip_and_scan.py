"""Project scan trigger and ZIP archive upload/info/delete handlers."""

from __future__ import annotations

import asyncio
import json
import os
import uuid
from typing import Any, BinaryIO

from fastapi import BackgroundTasks, Depends, File, HTTPException, UploadFile
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.api import deps
from app.core.encryption import SENSITIVE_LLM_FIELDS, SENSITIVE_OTHER_FIELDS, decrypt_config
from app.core.permissions import ProjectPermission, require_project_permission
from app.db.session import AsyncSessionLocal, get_db
from app.models.audit import AuditTask
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.archive import MAX_ARCHIVE_BYTES
from app.services.audit_log_service import record_audit_event
from app.services.code_stats import _invalidate_cached_code_stats
from app.services.llm.allowlist_store import load_runtime_allowed_endpoints
from app.services.scanner import scan_repo_task
from app.services.zip_storage import (
    delete_project_zip,
    get_project_zip_meta,
    is_valid_project_id,
    save_project_zip,
)

from . import _pj_attr
from .schemas import ScanRequest, ZipFileMetaResponse, _OptionalRequest, _require_git_url


async def scan_project(
    id: str,
    background_tasks: BackgroundTasks,
    scan_request: ScanRequest | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Start a scan task.
    """
    project, _ = await _pj_attr("require_project_permission", require_project_permission)(
        db, id, current_user, ProjectPermission.SCAN, detail="无权扫描此项目"
    )

    if project.source_type == "repository":
        await _pj_attr("_require_git_url", _require_git_url)(
            project.repository_url, project.repository_type
        )

    if scan_request:
        from app.api.v1.endpoints.scan import validate_prompt_and_rule_access

        await validate_prompt_and_rule_access(
            db,
            current_user,
            prompt_template_id=scan_request.prompt_template_id,
            rule_set_id=scan_request.rule_set_id,
        )

    await _pj_attr("load_runtime_allowed_endpoints", load_runtime_allowed_endpoints)(db)

    json_mod = _pj_attr("json", json)

    # 获取分支和排除模式
    branch_name = scan_request.branch_name if scan_request else None
    exclude_patterns = scan_request.exclude_patterns if scan_request else None

    # Create Task Record
    task = AuditTask(
        project_id=project.id,
        created_by=current_user.id,
        task_type="repository",
        status="pending",
        branch_name=branch_name or project.default_branch or "main",
        diff_base=(scan_request.diff_base.strip() or None)
        if scan_request and scan_request.diff_base
        else None,
        exclude_patterns=json_mod.dumps(exclude_patterns or []),
        scan_config=json_mod.dumps(scan_request.model_dump()) if scan_request else "{}",
    )
    db.add(task)
    await db.flush()
    await _pj_attr("record_audit_event", record_audit_event)(
        db,
        action="task.create",
        resource_type="audit_task",
        resource_id=task.id,
        actor=current_user,
        status="success",
        summary=f"创建扫描任务: {project.name}",
        details={
            "project_id": project.id,
            "task_type": task.task_type,
            "branch_name": task.branch_name,
        },
        commit=False,
    )
    await db.commit()
    await db.refresh(task)

    # 获取用户配置（包含解密敏感字段）
    result = await db.execute(select(UserConfig).where(UserConfig.user_id == current_user.id))
    config = result.scalar_one_or_none()
    user_config: dict[str, Any] = {}
    if config:
        decrypt_cfg = _pj_attr("decrypt_config", decrypt_config)
        llm_fields = _pj_attr("SENSITIVE_LLM_FIELDS", SENSITIVE_LLM_FIELDS)
        other_fields = _pj_attr("SENSITIVE_OTHER_FIELDS", SENSITIVE_OTHER_FIELDS)
        llm_config = json_mod.loads(config.llm_config) if config.llm_config else {}
        other_config = json_mod.loads(config.other_config) if config.other_config else {}
        # 解密敏感字段
        llm_config = decrypt_cfg(llm_config, llm_fields)
        other_config = decrypt_cfg(other_config, other_fields)
        user_config = {
            "llmConfig": llm_config,
            "otherConfig": other_config,
        }

    # 将扫描配置注入到 user_config 中，以便 scan_repo_task 使用
    if scan_request:
        user_config["scan_config"] = {
            "file_paths": scan_request.file_paths or [],
            "exclude_patterns": scan_request.exclude_patterns or [],
            "diff_base": (scan_request.diff_base.strip() or None)
            if scan_request.diff_base
            else None,
            "rule_set_id": scan_request.rule_set_id,
            "prompt_template_id": scan_request.prompt_template_id,
        }
    # Trigger Background Task
    background_tasks.add_task(
        _pj_attr("scan_repo_task", scan_repo_task),
        task.id,
        _pj_attr("AsyncSessionLocal", AsyncSessionLocal),
        user_config,
    )

    return {"task_id": task.id, "status": "started"}


async def get_project_zip_info(
    id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    获取项目ZIP文件信息
    """
    project, _ = await _pj_attr("require_project_permission", require_project_permission)(
        db, id, current_user, ProjectPermission.VIEW, detail="无权查看此项目"
    )

    # 获取元数据
    meta = await _pj_attr("get_project_zip_meta", get_project_zip_meta)(
        id, owner_id=project.owner_id
    )
    if meta:
        return {
            "has_file": True,
            "original_filename": meta.get("original_filename"),
            "file_size": meta.get("file_size"),
            "uploaded_at": meta.get("uploaded_at"),
        }

    return {"has_file": False}


def _open_temp_zip_writer(path: str) -> BinaryIO:
    """Open a temporary archive path for synchronous binary streaming writes."""
    return open(path, "wb")


def _cleanup_temp_zip(path: str) -> None:
    """Remove a temporary uploaded archive file if it exists."""
    os_mod = _pj_attr("os", os)
    if os_mod.path.exists(path):
        os_mod.remove(path)


async def upload_project_zip(
    id: str,
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
    request: _OptionalRequest = None,
) -> Any:
    """
    上传或更新项目ZIP文件
    """
    if not _pj_attr("is_valid_project_id", is_valid_project_id)(id):
        raise HTTPException(status_code=400, detail="无效的项目 ID")
    project, _ = await _pj_attr("require_project_permission", require_project_permission)(
        db,
        id,
        current_user,
        ProjectPermission.MANAGE_SOURCE,
        for_update=True,
        detail="无权操作此项目",
    )

    # 检查项目类型
    if project.source_type != "zip":
        raise HTTPException(status_code=400, detail="仅ZIP类型项目可以上传ZIP文件")

    # 验证文件类型
    filename = file.filename or ""
    if not filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="请上传ZIP格式文件")

    max_archive_bytes = _pj_attr("MAX_ARCHIVE_BYTES", MAX_ARCHIVE_BYTES)
    if request is not None:
        raw_content_length = request.headers.get("content-length")
        if raw_content_length:
            try:
                if int(raw_content_length) > max_archive_bytes:
                    raise HTTPException(status_code=400, detail="文件大小不能超过500MB")
            except ValueError:
                pass

    # 保存到临时文件（流式分块限制大小，超限立即中断并删除）
    temp_file_id = str(_pj_attr("uuid", uuid).uuid4())
    temp_file_path = f"/tmp/{temp_file_id}.zip"
    upload_chunk_bytes = 1024 * 1024

    asyncio_mod = _pj_attr("asyncio", asyncio)
    os_mod = _pj_attr("os", os)
    open_writer_fn = _pj_attr("_open_temp_zip_writer", _open_temp_zip_writer)
    cleanup_fn = _pj_attr("_cleanup_temp_zip", _cleanup_temp_zip)

    try:
        total_bytes = 0
        buffer = await asyncio_mod.to_thread(open_writer_fn, temp_file_path)
        try:
            while True:
                chunk = await file.read(upload_chunk_bytes)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > max_archive_bytes:
                    raise HTTPException(status_code=400, detail="文件大小不能超过500MB")
                await asyncio_mod.to_thread(buffer.write, chunk)
        finally:
            await asyncio_mod.to_thread(buffer.close)

        # 检查文件大小
        file_size = await asyncio_mod.to_thread(os_mod.path.getsize, temp_file_path)
        if file_size > max_archive_bytes:
            raise HTTPException(status_code=400, detail="文件大小不能超过500MB")

        # 保存到持久化存储
        meta = await _pj_attr("save_project_zip", save_project_zip)(
            id, temp_file_path, filename, owner_id=project.owner_id
        )
        _pj_attr("_invalidate_cached_code_stats", _invalidate_cached_code_stats)(id)

        return {
            "message": "ZIP文件上传成功",
            "original_filename": meta["original_filename"],
            "file_size": meta["file_size"],
            "uploaded_at": meta["uploaded_at"],
        }
    finally:
        # 清理临时文件
        await asyncio_mod.to_thread(cleanup_fn, temp_file_path)


async def delete_project_zip_file(
    id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    删除项目ZIP文件
    """
    await _pj_attr("require_project_permission", require_project_permission)(
        db, id, current_user, ProjectPermission.MANAGE_SOURCE, detail="无权操作此项目"
    )

    deleted = await _pj_attr("delete_project_zip", delete_project_zip)(id)
    _pj_attr("_invalidate_cached_code_stats", _invalidate_cached_code_stats)(id)

    if deleted:
        return {"message": "ZIP文件已删除"}
    return {"message": "没有找到ZIP文件"}


__all__ = [
    "ScanRequest",
    "ZipFileMetaResponse",
    "_cleanup_temp_zip",
    "_open_temp_zip_writer",
    "delete_project_zip_file",
    "get_project_zip_info",
    "scan_project",
    "upload_project_zip",
]
