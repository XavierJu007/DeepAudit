"""Database import endpoint handler."""

import json
from typing import Any, NoReturn

from cryptography.fernet import InvalidToken
from fastapi import Depends, File, HTTPException, UploadFile
from sqlalchemy.exc import DataError, IntegrityError, StatementError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.api import deps
from app.core.encryption import (
    SENSITIVE_LLM_FIELDS,
    SENSITIVE_OTHER_FIELDS,
    encrypt_config,
    protect_embedding_key,
    protect_ssh_key,
)
from app.db.session import get_db
from app.models.analysis import InstantAnalysis
from app.models.audit import AuditIssue, AuditTask
from app.models.project import Project
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.llm.allowlist_store import load_runtime_allowed_endpoints
from app.services.zip_storage import (
    is_valid_project_id,
    stage_project_zip_deletions,
    zip_id_aliases_existing_files,
)

from . import _db_attr
from .agent_backup import _import_agent_records, _remapped_backup_id, _restore_timestamp
from .import_validation import (
    _protect_role_models_for_import,
    _validate_import_programming_languages,
    _validate_import_repository_url,
    _validate_imported_user_config,
)
from .schemas import _IMPORT_CHUNK_BYTES, MAX_IMPORT_BYTES


def _reject_json_constant(token: str) -> NoReturn:
    raise json.JSONDecodeError(f"Invalid JSON constant: {token}", "", 0)


async def import_database(
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    从 JSON 文件导入数据
    注意：导入会合并数据，不会删除现有数据
    """
    try:
        # 流式分块读取并限制最大大小，避免大文件上传触发 OOM
        max_import_bytes = _db_attr("MAX_IMPORT_BYTES", MAX_IMPORT_BYTES)
        chunk_bytes = _db_attr("_IMPORT_CHUNK_BYTES", _IMPORT_CHUNK_BYTES)
        zip_alias_check = _db_attr("zip_id_aliases_existing_files", zip_id_aliases_existing_files)
        chunks: list[bytes] = []
        total_read = 0
        while chunk := await file.read(chunk_bytes):
            total_read += len(chunk)
            if total_read > max_import_bytes:
                raise HTTPException(status_code=413, detail="导入文件大小不能超过 50MB")
            chunks.append(chunk)
        content = b"".join(chunks)
        import_data = json.loads(content.decode("utf-8"), parse_constant=_reject_json_constant)

        if not isinstance(import_data, dict) or not isinstance(import_data.get("data"), dict):
            raise HTTPException(status_code=400, detail="无效的导入文件格式")

        data = import_data["data"]
        if data.get("version", "1.0") not in ("1.0", "1.0.0", "2.0"):
            raise HTTPException(status_code=400, detail="不支持的备份版本")

        # 验证用户ID（只能导入自己的数据）
        user_data = data.get("user")
        if user_data is not None and not isinstance(user_data, dict):
            raise HTTPException(status_code=400, detail="无效的导入文件格式")
        if (user_data or {}).get("id") != current_user.id:
            raise HTTPException(status_code=403, detail="只能导入自己的数据")

        for section in ("projects", "tasks", "issues", "instant_analyses"):
            if section in data:
                rows = data[section]
                if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
                    raise HTTPException(status_code=400, detail=f"无效的备份记录 {section}")

        user_config = data.get("user_config")
        if user_config is not None and not isinstance(user_config, dict):
            raise HTTPException(status_code=400, detail="备份中的用户配置无效")

        imported_count = {
            "projects": 0,
            "tasks": 0,
            "issues": 0,
            "analyses": 0,
            "config": 0,
        }

        # 1. 导入项目（跳过已存在的）
        new_projects = []
        remapped_ids: dict[str, str] = {}
        if "projects" in data:
            for p_data in data["projects"]:
                original_id = p_data.get("id")
                if original_id is not None and not is_valid_project_id(original_id):
                    raise HTTPException(status_code=400, detail="无效的项目 ID")
                project_id = remapped_ids.get(original_id, original_id)
                existing = await db.get(Project, project_id) if project_id is not None else None
                if project_id and (
                    (existing is None and zip_alias_check(project_id))
                    or (
                        data.get("version") == "2.0"
                        and existing is not None
                        and existing.owner_id != current_user.id
                    )
                ):
                    project_id = _remapped_backup_id("projects", current_user.id, original_id)
                    remapped_ids[original_id] = project_id
                    existing = await db.get(Project, project_id)
                    if (existing is not None and existing.owner_id != current_user.id) or (
                        existing is None and zip_alias_check(project_id)
                    ):
                        raise HTTPException(status_code=409, detail="导入项目 ID 冲突")
                if not existing:
                    source_type = p_data.get("source_type", "repository")
                    repo_type = p_data.get("repository_type")
                    repo_url = _validate_import_repository_url(
                        p_data.get("repository_url"), repo_type
                    )
                    prog_langs = _validate_import_programming_languages(
                        p_data.get("programming_languages", [])
                    )
                    project = Project(
                        id=project_id,
                        name=p_data.get("name"),
                        description=p_data.get("description"),
                        source_type=source_type,
                        repository_url=repo_url,
                        repository_type=repo_type,
                        default_branch=p_data.get("default_branch"),
                        programming_languages=json.dumps(prog_langs),
                        owner_id=current_user.id,
                        created_at=_restore_timestamp(p_data.get("created_at")),
                        updated_at=_restore_timestamp(p_data.get("updated_at")),
                        is_active=p_data.get("is_active", True)
                        if "is_active" in p_data
                        else (p_data.get("status") != "inactive" if "status" in p_data else True),
                    )
                    db.add(project)
                    new_projects.append(project)
                    imported_count["projects"] += 1

        await db.flush()

        # 2. 导入任务（需要先有项目）
        if "tasks" in data:
            for t_data in data["tasks"]:
                task_id = t_data.get("id")
                if task_id is not None and not is_valid_project_id(task_id):
                    raise HTTPException(status_code=400, detail="无效的任务 ID")
                existing_task = await db.get(AuditTask, task_id) if task_id is not None else None
                if not existing_task:
                    # 检查项目是否存在
                    original_id = t_data.get("project_id")
                    if not isinstance(original_id, str) or not original_id.strip():
                        raise HTTPException(status_code=400, detail="无效的任务项目 ID")
                    task_project = await db.get(Project, remapped_ids.get(original_id, original_id))
                    if task_project and task_project.owner_id != current_user.id:
                        raise HTTPException(status_code=403, detail="无权向此项目导入任务")
                    if task_project:
                        task = AuditTask(
                            id=task_id,
                            project_id=task_project.id,
                            created_by=current_user.id,
                            task_type=t_data.get("task_type"),
                            status=t_data.get("status", "pending"),
                            branch_name=t_data.get("branch_name"),
                            exclude_patterns=json.dumps(t_data.get("exclude_patterns", [])),
                            scan_config=json.dumps(t_data.get("scan_config", {})),
                            total_files=t_data.get("total_files", 0),
                            scanned_files=t_data.get("scanned_files", 0),
                            total_lines=t_data.get("total_lines", 0),
                            issues_count=t_data.get("issues_count", 0),
                            quality_score=t_data.get("quality_score", 0.0),
                        )
                        db.add(task)
                        imported_count["tasks"] += 1

        await db.flush()

        # 3. 导入问题（需要先有任务）
        if "issues" in data:
            for i_data in data["issues"]:
                issue_id = i_data.get("id")
                if issue_id is not None and not is_valid_project_id(issue_id):
                    raise HTTPException(status_code=400, detail="无效的问题 ID")
                existing_issue = (
                    await db.get(AuditIssue, issue_id) if issue_id is not None else None
                )
                if not existing_issue:
                    # 检查任务是否存在
                    issue_task_id = i_data.get("task_id")
                    if not isinstance(issue_task_id, str) or not issue_task_id.strip():
                        raise HTTPException(status_code=400, detail="无效的问题任务 ID")
                    issue_task = await db.get(AuditTask, issue_task_id)
                    if issue_task:
                        issue_project = await db.get(Project, issue_task.project_id)
                        if (
                            issue_task.created_by != current_user.id
                            or not issue_project
                            or issue_project.owner_id != current_user.id
                        ):
                            raise HTTPException(status_code=403, detail="无权向此任务导入问题")
                        issue = AuditIssue(
                            id=issue_id,
                            task_id=issue_task_id,
                            file_path=i_data.get("file_path"),
                            line_number=i_data.get("line_number"),
                            column_number=i_data.get("column_number"),
                            issue_type=i_data.get("issue_type"),
                            severity=i_data.get("severity"),
                            title=i_data.get("title"),
                            message=i_data.get("message"),
                            description=i_data.get("description"),
                            suggestion=i_data.get("suggestion"),
                            code_snippet=i_data.get("code_snippet"),
                            ai_explanation=i_data.get("ai_explanation"),
                            status=i_data.get("status", "open"),
                        )
                        db.add(issue)
                        imported_count["issues"] += 1

        await db.flush()

        imported_count.update(await _import_agent_records(db, data, remapped_ids, current_user.id))

        # 4. 导入即时分析
        if "instant_analyses" in data:
            for a_data in data["instant_analyses"]:
                analysis_id = a_data.get("id")
                if analysis_id is not None and not is_valid_project_id(analysis_id):
                    raise HTTPException(status_code=400, detail="无效的即时分析 ID")
                existing_analysis = (
                    await db.get(InstantAnalysis, analysis_id) if analysis_id is not None else None
                )
                if not existing_analysis:
                    analysis = InstantAnalysis(
                        id=analysis_id,
                        user_id=current_user.id,
                        language=a_data.get("language"),
                        code_content="",
                        analysis_result=json.dumps(a_data.get("analysis_result", {})),
                        issues_count=a_data.get("issues_count", 0),
                        quality_score=a_data.get("quality_score", 0.0),
                        analysis_time=a_data.get("analysis_time", 0.0),
                        created_at=_restore_timestamp(a_data.get("created_at")),
                    )
                    db.add(analysis)
                    imported_count["analyses"] += 1

        await db.flush()

        # 5. 导入用户配置（合并）
        if user_config:
            await load_runtime_allowed_endpoints(db)
            config_result = await db.execute(
                select(UserConfig).where(UserConfig.user_id == current_user.id)
            )
            config = config_result.scalar_one_or_none()

            if not config:
                config = UserConfig(user_id=current_user.id)
                db.add(config)
            existing_llm = json.loads(config.llm_config or "{}")
            existing_other = json.loads(config.other_config or "{}")
            incoming_llm = user_config.get("llm_config", {})
            incoming_other = user_config.get("other_config", {})
            if not isinstance(incoming_llm, dict) or not isinstance(incoming_other, dict):
                raise HTTPException(status_code=400, detail="备份中的用户配置无效")
            validated_llm, validated_other = _validate_imported_user_config(
                incoming_llm, incoming_other
            )
            existing_llm.update(validated_llm)
            saved = existing_other.get("embedding_config") or {}
            incoming = validated_other.get("embedding_config")
            if (
                isinstance(incoming, dict)
                and "api_key" not in incoming
                and incoming.get("provider") == saved.get("provider")
                and incoming.get("base_url") == saved.get("base_url")
                and saved.get("api_key")
            ):
                validated_other["embedding_config"] = {**incoming, "api_key": saved["api_key"]}
            existing_other.update(validated_other)
            protected_llm = _protect_role_models_for_import(
                encrypt_config(existing_llm, SENSITIVE_LLM_FIELDS, accept_encrypted=True)
            )
            protected_other = encrypt_config(
                protect_ssh_key(protect_embedding_key(existing_other)),
                SENSITIVE_OTHER_FIELDS,
                accept_encrypted=True,
            )
            config.llm_config = json.dumps(protected_llm)
            config.other_config = json.dumps(protected_other)

            imported_count["config"] = 1

        # The flushed inserts reserve these IDs. The backup contains no ZIP bytes.
        with stage_project_zip_deletions(project.id for project in new_projects):
            await db.commit()

        return {"message": "数据导入成功", "imported": imported_count}

    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        await db.rollback()
        raise HTTPException(status_code=400, detail="无效的 JSON 文件格式") from None
    except (IntegrityError, DataError, StatementError):
        await db.rollback()
        raise HTTPException(status_code=400, detail="备份记录字段缺失或类型无效") from None
    except InvalidToken:
        await db.rollback()
        raise HTTPException(
            status_code=400, detail="无法解密备份中的凭据，请检查加密密钥"
        ) from None
    except HTTPException:
        await db.rollback()
        raise
    except Exception:
        await db.rollback()
        raise HTTPException(status_code=500, detail="导入数据失败") from None


__all__ = ["import_database"]
