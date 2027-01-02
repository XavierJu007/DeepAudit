"""Background repository scan task orchestration."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractAsyncContextManager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

# isort: split
from app.core.config import settings
from app.core.permissions import ProjectPermission, user_has_project_permission_by_id
from app.models.audit import AuditTask
from app.models.project import Project
from app.services.audit_engine.workspace_loader import cleanup_workspace, load_project_workspace
from app.services.git_ssh_service import GitSSHOperations
from app.services.llm.service import LLMService
from app.utils.async_utils import prepare_in_thread
from app.utils.git_transport import validate_git_url
from app.utils.redaction import redact_secrets
from app.utils.repo_utils import bitbucket_auth_header, repository_token

from . import _sc_attr
from .control_and_config import (
    MAX_CONSECUTIVE_FAILURES,
    FileTooLargeError,
    ScanInputError,
    _read_local_file,
    _repo_issue_fields,
    get_analysis_config,
    logger,
    record_scan_failure,
    task_control,
)
from .file_scan_runner import run_file_scan
from .issue_pipeline import analyze_scan_file
from .provider_http import _check_bitbucket_api_url, fetch_file_content
from .provider_repos import (
    get_bitbucket_files,
    get_gitblit_files,
    get_gitea_files,
    get_github_files,
    get_gitlab_files,
)


async def scan_repo_task(
    task_id: str,
    db_session_factory: Callable[[], AbstractAsyncContextManager[AsyncSession]],
    user_config: dict[str, Any] | None = None,
    *,
    repo_root: Path | None = None,
) -> None:
    """
    后台仓库扫描任务

    Args:
        task_id: 任务ID
        db_session_factory: 数据库会话工厂
        user_config: 用户配置字典（包含llmConfig和otherConfig）
    """
    audit_task_cls = _sc_attr("AuditTask", AuditTask)
    project_cls = _sc_attr("Project", Project)
    ctrl = _sc_attr("task_control", task_control)
    check_permission = _sc_attr(
        "user_has_project_permission_by_id", user_has_project_permission_by_id
    )
    project_perm = _sc_attr("ProjectPermission", ProjectPermission)
    llm_service_cls = _sc_attr("LLMService", LLMService)
    validate_url = _sc_attr("validate_git_url", validate_git_url)
    repo_token = _sc_attr("repository_token", repository_token)
    ssh_ops = _sc_attr("GitSSHOperations", GitSSHOperations)
    prep_thread = _sc_attr("prepare_in_thread", prepare_in_thread)
    cfg = _sc_attr("settings", settings)
    analysis_cfg_fn = _sc_attr("get_analysis_config", get_analysis_config)
    load_workspace = _sc_attr("load_project_workspace", load_project_workspace)
    cleanup_ws = _sc_attr("cleanup_workspace", cleanup_workspace)
    log = _sc_attr("logger", logger)
    redact = _sc_attr("redact_secrets", redact_secrets)
    read_local = _sc_attr("_read_local_file", _read_local_file)
    check_bb_url = _sc_attr("_check_bitbucket_api_url", _check_bitbucket_api_url)
    bb_auth_header = _sc_attr("bitbucket_auth_header", bitbucket_auth_header)
    fetch_content = _sc_attr("fetch_file_content", fetch_file_content)
    file_scanner = _sc_attr("run_file_scan", run_file_scan)
    analyze_fn = _sc_attr("analyze_scan_file", analyze_scan_file)
    issue_fields_fn = _sc_attr("_repo_issue_fields", _repo_issue_fields)
    max_failures = _sc_attr("MAX_CONSECUTIVE_FAILURES", MAX_CONSECUTIVE_FAILURES)
    record_failure = _sc_attr("record_scan_failure", record_scan_failure)

    async with db_session_factory() as db:
        task = await db.get(audit_task_cls, task_id, with_for_update=True)
        if not task or task.status != "pending":
            return

        ctrl.start_task(task_id)
        staged_workspace_id: str | None = None
        try:
            # 1. 更新状态为运行中
            task.status = "running"
            task.started_at = datetime.now(UTC)
            await db.commit()

            # 2. 获取项目信息并重新验证任务创建者的权限
            project = await db.get(project_cls, task.project_id)
            if not project:
                raise Exception("项目不存在")

            allowed, is_admin = await check_permission(
                db, project, task.created_by, project_perm.SCAN
            )
            if not allowed:
                raise ScanInputError("无权扫描此项目")

            llm_service = llm_service_cls(user_config=user_config or {})

            # 检查项目类型 - 仅支持仓库类型项目
            source_type = getattr(project, "source_type", "repository")
            if source_type == "zip":
                raise Exception("ZIP类型项目请使用ZIP上传扫描接口")

            if not project.repository_url:
                raise Exception("仓库地址不存在")

            repo_url = project.repository_url
            branch = task.branch_name or project.default_branch or "main"
            repo_type = project.repository_type or "other"
            if not await asyncio.to_thread(validate_url, repo_url, repo_type):
                raise ScanInputError("无效或未获授权的仓库 URL")

            # 解析任务的排除模式
            task_exclude_patterns: list[str] = []
            if task.exclude_patterns:
                try:
                    task_exclude_patterns = json.loads(task.exclude_patterns)
                except Exception:
                    pass

            print(
                f"🚀 开始扫描项目: {task.project_id}, 分支: {branch}, 类型: {repo_type}, 来源: {source_type}"
            )
            if task_exclude_patterns:
                print(f"📋 排除模式: {task_exclude_patterns}")

            # 3. 获取文件列表
            user_other_config = (user_config or {}).get("otherConfig", {})
            token = repo_token(repo_type, user_other_config, is_superuser=is_admin)

            # 获取SSH私钥（如果配置了）
            ssh_private_key: str | None = None
            if "sshPrivateKey" in user_other_config:
                from app.core.encryption import decrypt_sensitive_data

                ssh_private_key = decrypt_sensitive_data(user_other_config["sshPrivateKey"])

            files: Sequence[Mapping[str, Any]] = []

            # 检查是否为SSH URL
            is_ssh_url = ssh_ops.is_ssh_url(repo_url)

            if is_ssh_url:
                # 使用SSH方式获取文件
                if not ssh_private_key:
                    raise Exception("仓库使用SSH URL，但未配置SSH密钥。请先生成并配置SSH密钥。")

                print(f"🔐 使用SSH方式访问仓库: {repo_url}")
                try:
                    files_with_content = await prep_thread(
                        ssh_ops.get_repo_files_via_ssh,
                        repo_url,
                        ssh_private_key,
                        branch,
                        task_exclude_patterns,
                        max_file_size=cfg.MAX_FILE_SIZE_BYTES,
                        cancel_check=lambda: ctrl.is_cancelled(task_id),
                    )
                    # 转换为统一格式
                    files = [
                        {"path": f["path"], "content": f["content"]} for f in files_with_content
                    ]
                    actual_branch = branch
                    print(f"✅ 通过SSH成功获取 {len(files)} 个文件")
                except Exception as e:
                    raise Exception(f"SSH方式获取仓库文件失败: {str(e)}") from e
            else:
                # 使用API方式获取文件（原有逻辑）
                # 构建分支尝试顺序（分支降级机制）
                branches_to_try = [branch]
                requested_branch = json.loads(task.scan_config or "{}").get("branch_name")
                if not requested_branch:
                    for candidate in (project.default_branch, "main", "master"):
                        if candidate and candidate not in branches_to_try:
                            branches_to_try.append(candidate)

                actual_branch = branch  # 实际使用的分支
                last_error = None

                gh_files = _sc_attr("get_github_files", get_github_files)
                gl_files = _sc_attr("get_gitlab_files", get_gitlab_files)
                gt_files = _sc_attr("get_gitea_files", get_gitea_files)
                bb_files = _sc_attr("get_bitbucket_files", get_bitbucket_files)
                gb_files = _sc_attr("get_gitblit_files", get_gitblit_files)

                for try_branch in branches_to_try:
                    try:
                        print(f"🔄 尝试获取分支 {try_branch} 的文件列表...")
                        if repo_type == "github":
                            files = await gh_files(
                                repo_url, try_branch, token, task_exclude_patterns
                            )
                        elif repo_type == "gitlab":
                            files = await gl_files(
                                repo_url, try_branch, token, task_exclude_patterns
                            )
                        elif repo_type == "gitea":
                            files = await gt_files(
                                repo_url, try_branch, token, task_exclude_patterns
                            )
                        elif repo_type == "bitbucket":
                            files = await bb_files(
                                repo_url, try_branch, token, task_exclude_patterns
                            )
                        elif repo_type == "gitblit":
                            files = await gb_files(
                                repo_url,
                                try_branch,
                                token,
                                task_exclude_patterns,
                                cancel_check=lambda: ctrl.is_cancelled(task_id),
                            )
                        else:
                            raise Exception(
                                "不支持的仓库类型，仅支持 GitHub、GitLab、Gitea、Bitbucket 和 Gitblit 仓库"
                            )

                        if not files:
                            raise ScanInputError(f"分支 {try_branch} 中没有符合扫描条件的文件")
                        actual_branch = try_branch
                        break
                    except ScanInputError:
                        # 分支存在但文件列表不完整：不降级到其他分支，直接让扫描失败
                        raise
                    except Exception as e:
                        last_error = str(e)
                        print(f"⚠️ 获取分支 {try_branch} 失败: {last_error[:100]}")
                        if not isinstance(e, FileNotFoundError):
                            break

                if not files:
                    error_msg = "无法获取仓库文件，所有分支尝试均失败"
                    if last_error:
                        if "404" in last_error or "Not Found" in last_error:
                            error_msg = f"仓库或分支不存在: {branch}"
                        elif "401" in last_error or "403" in last_error:
                            error_msg = "无访问权限，请检查 Token 配置"
                        else:
                            error_msg = f"获取文件失败: {last_error[:100]}"
                    raise ScanInputError(
                        error_msg
                        if "获取文件失败:" not in error_msg
                        else "无法读取仓库，请检查仓库类型、受信任来源与访问权限"
                    )

            task.branch_name = actual_branch
            print(f"✅ 成功获取分支 {actual_branch} 的文件列表")

            # 获取分析配置（优先使用用户配置）
            analysis_config = analysis_cfg_fn(user_config)
            max_analyze_files = analysis_config["max_analyze_files"]
            scan_config = (user_config or {}).get("scan_config", {})

            # 限制文件数量
            # 如果指定了特定文件，则只分析这些文件
            target_files = scan_config.get("file_paths", [])
            if target_files:
                print(f"🎯 指定分析 {len(target_files)} 个文件")
                files = [f for f in files if f["path"] in target_files]
                if not files:
                    raise ScanInputError("分支中未找到选定的文件")
            elif max_analyze_files > 0 and not getattr(task, "diff_base", None):
                files = files[:max_analyze_files]

            task.total_files = len(files)
            await db.commit()

            if repo_root is None and getattr(task, "diff_base", None):
                workspace_id = f"scan-{task_id}"
                try:
                    staged = await load_workspace(
                        project,
                        task_id,
                        workspace_id=workspace_id,
                        branch_name=actual_branch,
                        github_token=repo_token("github", user_other_config, is_superuser=is_admin),
                        gitlab_token=repo_token("gitlab", user_other_config, is_superuser=is_admin),
                        gitea_token=repo_token("gitea", user_other_config, is_superuser=is_admin),
                        bitbucket_token=repo_token(
                            "bitbucket", user_other_config, is_superuser=is_admin
                        ),
                        gitblit_token=repo_token(
                            "gitblit", user_other_config, is_superuser=is_admin
                        ),
                        ssh_private_key=ssh_private_key,
                        cancel_check=lambda: ctrl.is_cancelled(task_id),
                        # Force shallow git clone (not .git-less zip archive) for GitHub/GitLab.
                        with_fingerprint=True,
                    )
                    staged_path = staged[0] if isinstance(staged, tuple) else staged
                    if staged_path and Path(staged_path).exists():
                        staged_workspace_id = workspace_id
                        repo_root = Path(staged_path)
                    else:
                        cleanup_ws(workspace_id)
                except asyncio.CancelledError:
                    cleanup_ws(workspace_id)
                    raise
                except Exception as exc:
                    cleanup_ws(workspace_id)
                    log.warning(
                        "Failed to stage git workspace for diff_base scan %s: %s",
                        task_id,
                        redact(str(exc))[:200],
                    )

            async def load_content(file_info: Mapping[str, Any]) -> str | None:
                limit = _sc_attr("settings", settings).MAX_FILE_SIZE_BYTES
                if repo_root is not None:
                    found_local, local_content = await asyncio.to_thread(
                        read_local, repo_root, file_info["path"], limit
                    )
                    if found_local:
                        if local_content is None:
                            print(f"⚠️ 文件太大，跳过: {file_info['path']}")
                        return local_content

                content: str | None
                if is_ssh_url or repo_type == "gitblit":
                    content = file_info["content"]
                else:
                    headers: dict[str, str] = {}
                    file_token = file_info.get("token") or token
                    if repo_type == "gitlab" and file_token:
                        headers["PRIVATE-TOKEN"] = file_token
                    elif repo_type == "gitea" and file_token:
                        headers["Authorization"] = f"token {file_token}"
                    elif repo_type == "github" and token:
                        headers["Authorization"] = f"Bearer {token}"
                    elif repo_type == "bitbucket" and token:
                        check_bb_url(file_info["url"])
                        headers["Authorization"] = bb_auth_header(token)
                    try:
                        content = await fetch_content(file_info["url"], headers)
                    except FileTooLargeError:
                        print(f"⚠️ 文件太大，跳过: {file_info['path']}")
                        return None

                if content is None:
                    raise ValueError("无法下载文件")
                if len(content) > limit or len(content.encode("utf-8")) > limit:
                    print(f"⚠️ 文件太大，跳过: {file_info['path']}")
                    return None
                return content

            await file_scanner(
                db,
                task,
                files,
                analysis_config,
                llm_service,
                scan_config,
                load_content=load_content,
                analyze_file=analyze_fn,
                issue_fields=issue_fields_fn,
                max_consecutive_failures=max_failures,
                repo_root=repo_root,
            )

        except asyncio.CancelledError:
            if not ctrl.is_cancelled(task_id):
                raise
        except Exception as e:
            print(f"❌ 扫描失败: {e}")
            await db.rollback()
            await db.refresh(task, with_for_update=True)
            if task.status == "cancelled" or ctrl.is_cancelled(task_id):
                return
            record_failure(
                task, str(e) if isinstance(e, ScanInputError) else f"扫描中止（{type(e).__name__}）"
            )
            task.status = "failed"
            task.completed_at = datetime.now(UTC)
            await db.commit()
        finally:
            if staged_workspace_id:
                cleanup_ws(staged_workspace_id)
            ctrl.cleanup_task(task_id)
