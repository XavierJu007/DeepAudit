"""Project source file listing and Git repository branch inspection handlers."""

from __future__ import annotations

import json
import zipfile
from typing import Any

from fastapi import Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.core.config import settings
from app.core.encryption import decrypt_sensitive_data
from app.core.permissions import ProjectPermission, is_system_admin, require_project_permission
from app.db.session import get_db
from app.models.user import User
from app.services.git_ssh_service import GitSSHOperations
from app.services.scanner import (
    get_bitbucket_branches,
    get_bitbucket_files,
    get_gitblit_branches,
    get_gitblit_files,
    get_gitea_branches,
    get_gitea_files,
    get_github_branches,
    get_github_files,
    get_gitlab_branches,
    get_gitlab_files,
    is_text_file,
    should_exclude,
)
from app.services.zip_storage import open_project_zip
from app.utils.async_utils import prepare_in_thread
from app.utils.redaction import redact_secrets
from app.utils.repo_utils import repository_token

from . import _pj_attr
from .schemas import _load_user_other_config, _require_git_url


async def get_project_files(
    id: str,
    branch: str | None = None,
    exclude_patterns: str | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Get list of files in the project.
    可选参数:
    - branch: 指定仓库分支（仅对仓库类型项目有效）
    - exclude_patterns: JSON 格式的排除模式数组，如 ["node_modules/**", "*.log"]
    """
    project, _ = await _pj_attr("require_project_permission", require_project_permission)(
        db, id, current_user, ProjectPermission.VIEW, detail="无权查看此项目"
    )

    json_mod = _pj_attr("json", json)
    redact_fn = _pj_attr("redact_secrets", redact_secrets)

    # 解析排除模式
    parsed_exclude_patterns: list[str] = []
    if exclude_patterns:
        try:
            raw_patterns = json_mod.loads(exclude_patterns)
        except json.JSONDecodeError:
            raw_patterns = []
        if not isinstance(raw_patterns, list) or not all(
            isinstance(item, str) for item in raw_patterns
        ):
            raise HTTPException(status_code=400, detail="exclude_patterns 必须为字符串数组")
        parsed_exclude_patterns = raw_patterns

    files: list[dict[str, Any]] = []

    if project.source_type == "zip":
        # Handle ZIP project
        should_exclude_fn = _pj_attr("should_exclude", should_exclude)
        is_text_fn = _pj_attr("is_text_file", is_text_file)
        open_zip_fn = _pj_attr("open_project_zip", open_project_zip)
        zipfile_mod = _pj_attr("zipfile", zipfile)
        try:
            async with open_zip_fn(id, project.owner_id) as archive:
                with zipfile_mod.ZipFile(archive) as zip_ref:
                    for file_info in zip_ref.infolist():
                        name = file_info.filename
                        if (
                            not file_info.is_dir()
                            and not should_exclude_fn(name, parsed_exclude_patterns)
                            and is_text_fn(name)
                        ):
                            files.append({"path": name, "size": file_info.file_size})
        except FileNotFoundError:
            return []
        except (ValueError, zipfile.BadZipFile):
            raise HTTPException(status_code=400, detail="ZIP 文件无效或包含不安全内容") from None
        except Exception as e:
            print(f"Error reading zip file: {redact_fn(str(e))}")
            raise HTTPException(status_code=500, detail="无法读取项目文件") from None

    elif project.source_type == "repository":
        # Handle Repository project
        if not project.repository_url:
            return []
        await _pj_attr("_require_git_url", _require_git_url)(
            project.repository_url, project.repository_type
        )

        other_config = await _load_user_other_config(db, current_user.id)
        ssh_private_key = None
        if other_config.get("sshPrivateKey"):
            ssh_private_key = _pj_attr("decrypt_sensitive_data", decrypt_sensitive_data)(
                other_config["sshPrivateKey"]
            )

        # 检查是否为SSH URL
        git_ssh_cls = _pj_attr("GitSSHOperations", GitSSHOperations)
        is_ssh_url = git_ssh_cls.is_ssh_url(project.repository_url)
        repo_type = project.repository_type or "other"
        target_branch = branch or project.default_branch or "main"

        try:
            if is_ssh_url:
                # 使用SSH方式获取文件列表
                if not ssh_private_key:
                    raise HTTPException(
                        status_code=400,
                        detail="仓库使用SSH URL，但未配置SSH密钥。请先在设置中生成SSH密钥。",
                    )

                print(f"🔐 使用SSH方式获取文件列表: {project.repository_url}")
                settings_obj = _pj_attr("settings", settings)
                files_with_content = await _pj_attr("prepare_in_thread", prepare_in_thread)(
                    git_ssh_cls.get_repo_files_via_ssh,
                    project.repository_url,
                    ssh_private_key,
                    target_branch,
                    parsed_exclude_patterns,
                    max_file_size=(
                        settings_obj.MAX_FILE_SIZE_BYTES if repo_type == "gitblit" else None
                    ),
                )
                files = [
                    {
                        "path": f["path"],
                        "size": f["size"] if repo_type == "gitblit" else len(f["content"]),
                    }
                    for f in files_with_content
                ]
            else:
                # 使用API方式获取文件列表
                is_super = bool(_pj_attr("is_system_admin", is_system_admin)(current_user))
                token = _pj_attr("repository_token", repository_token)(
                    repo_type, other_config, is_superuser=is_super
                )
                scanner_token: Any = token

                if repo_type == "gitblit":
                    gitblit_files = await _pj_attr("get_gitblit_files", get_gitblit_files)(
                        project.repository_url,
                        target_branch,
                        scanner_token,
                        parsed_exclude_patterns,
                    )
                    files = [{"path": f["path"], "size": f["size"]} for f in gitblit_files]
                else:
                    provider_fetchers: dict[str, tuple[Any, Any]] = {
                        "github": (
                            _pj_attr("get_github_files", get_github_files),
                            scanner_token,
                        ),
                        "gitlab": (
                            _pj_attr("get_gitlab_files", get_gitlab_files),
                            scanner_token,
                        ),
                        "gitea": (
                            _pj_attr("get_gitea_files", get_gitea_files),
                            scanner_token,
                        ),
                        "bitbucket": (
                            _pj_attr("get_bitbucket_files", get_bitbucket_files),
                            token,
                        ),
                    }
                    fetcher_entry = provider_fetchers.get(repo_type)
                    if fetcher_entry is None:
                        raise HTTPException(status_code=400, detail="不支持的仓库类型")
                    fetcher, auth_token = fetcher_entry
                    repo_files = await fetcher(
                        project.repository_url,
                        target_branch,
                        auth_token,
                        parsed_exclude_patterns,
                    )
                    files = [{"path": f["path"], "size": 0} for f in repo_files]
        except HTTPException:
            raise
        except Exception as e:
            print(f"Error fetching repo files: {redact_fn(str(e))}")
            raise HTTPException(status_code=500, detail="无法获取仓库文件") from None

    return files


async def get_project_branches(
    id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    获取项目仓库的分支列表
    """
    project, _ = await _pj_attr("require_project_permission", require_project_permission)(
        db, id, current_user, ProjectPermission.VIEW, detail="无权查看此项目"
    )

    # 检查是否为仓库类型项目
    if project.source_type != "repository":
        raise HTTPException(status_code=400, detail="仅仓库类型项目支持获取分支")

    if not project.repository_url:
        raise HTTPException(status_code=400, detail="项目未配置仓库地址")
    await _pj_attr("_require_git_url", _require_git_url)(
        project.repository_url, project.repository_type
    )

    other_config = await _load_user_other_config(db, current_user.id)

    repo_type = project.repository_type or "other"
    is_super = bool(_pj_attr("is_system_admin", is_system_admin)(current_user))
    token = _pj_attr("repository_token", repository_token)(
        repo_type, other_config, is_superuser=is_super
    )
    scanner_token: Any = token

    # 详细日志
    print(f"[Branch] 项目: {project.name}, 类型: {repo_type}")

    try:
        provider_branches: dict[str, tuple[Any, Any, str | None]] = {
            "github": (
                _pj_attr("get_github_branches", get_github_branches),
                scanner_token,
                "[Branch] 警告: GitHub Token 未配置，可能会遇到 API 限制",
            ),
            "gitlab": (
                _pj_attr("get_gitlab_branches", get_gitlab_branches),
                scanner_token,
                "[Branch] 警告: GitLab Token 未配置，可能无法访问私有仓库",
            ),
            "gitea": (
                _pj_attr("get_gitea_branches", get_gitea_branches),
                scanner_token,
                "[Branch] 警告: Gitea Token 未配置，可能无法访问私有仓库",
            ),
            "bitbucket": (
                _pj_attr("get_bitbucket_branches", get_bitbucket_branches),
                token,
                None,
            ),
        }
        if repo_type in provider_branches:
            fetcher, auth_token, missing_warning = provider_branches[repo_type]
            if not token and missing_warning:
                print(missing_warning)
            branches = await fetcher(project.repository_url, auth_token)
        elif repo_type == "gitblit":
            git_ssh_cls = _pj_attr("GitSSHOperations", GitSSHOperations)
            get_gitblit_fn = _pj_attr("get_gitblit_branches", get_gitblit_branches)
            if git_ssh_cls.is_ssh_url(project.repository_url):
                key = _pj_attr("decrypt_sensitive_data", decrypt_sensitive_data)(
                    other_config.get("sshPrivateKey", "")
                )
                branches = await get_gitblit_fn(project.repository_url, ssh_private_key=key)
            else:
                branches = await get_gitblit_fn(project.repository_url, scanner_token)
        else:
            # 对于其他类型，返回默认分支
            print(f"[Branch] 仓库类型 '{repo_type}' 不支持获取分支，返回默认分支")
            branches = [project.default_branch or "main"]

        print(f"[Branch] 成功获取 {len(branches)} 个分支")

        # 将默认分支放在第一位
        default_branch = project.default_branch or "main"
        if default_branch in branches:
            branches.remove(default_branch)
            branches.insert(0, default_branch)

        return {"branches": branches, "default_branch": default_branch}

    except Exception as e:
        error_msg = _pj_attr("redact_secrets", redact_secrets)(str(e))
        print(f"[Branch] 获取分支列表失败: {error_msg}")
        # 返回默认分支作为后备
        return {
            "branches": [project.default_branch or "main"],
            "default_branch": project.default_branch or "main",
            "error": "获取分支列表失败，已回退到默认分支",
        }


__all__ = ["get_project_branches", "get_project_files"]
