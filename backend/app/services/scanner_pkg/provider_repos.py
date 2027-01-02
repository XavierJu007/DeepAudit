"""Repository branch and file listing across GitHub, GitLab, Gitea, Bitbucket, and Gitblit."""

from __future__ import annotations

import asyncio
import subprocess
import tempfile
from collections.abc import Callable
from typing import Any
from urllib.parse import quote, urlparse

from app.core.config import settings
from app.services.git_ssh_service import (
    CheckoutFile,
    GitSSHOperations,
    is_valid_branch_name,
    read_checkout_files,
    run_git_clone,
    run_git_remote,
    ssh_key_environment,
)
from app.utils.async_utils import prepare_in_thread
from app.utils.file_extensions import is_text_file
from app.utils.git_transport import gitblit_http_remote, validate_git_url
from app.utils.repo_utils import parse_repository_url

from . import _sc_attr
from .control_and_config import ListingTruncatedError, ScanInputError, should_exclude
from .provider_http import (
    _bitbucket_repository_api,
    _bitbucket_values,
    fetch_all_pages,
    gitea_api,
    github_api,
    gitlab_api,
)


async def get_bitbucket_branches(repo_url: str, token: str | None = None) -> list[str]:
    repo_api = _sc_attr("_bitbucket_repository_api", _bitbucket_repository_api)(repo_url)
    url = f"{repo_api}/refs/branches?pagelen=100"
    values = await _sc_attr("_bitbucket_values", _bitbucket_values)(url, token)
    return [branch["name"] for branch in values]


async def get_bitbucket_files(
    repo_url: str,
    branch: str,
    token: str | None = None,
    exclude_patterns: list[str] | None = None,
) -> list[dict[str, str]]:
    repo_api = _sc_attr("_bitbucket_repository_api", _bitbucket_repository_api)(repo_url)
    source = f"{repo_api}/src/{quote(branch, safe='')}/"
    entries = await _sc_attr("_bitbucket_values", _bitbucket_values)(
        f"{source}?max_depth=10&pagelen=100", token
    )
    check_text = _sc_attr("is_text_file", is_text_file)
    check_exclude = _sc_attr("should_exclude", should_exclude)
    max_size = _sc_attr("settings", settings).MAX_FILE_SIZE_BYTES
    return [
        {"path": item["path"], "url": source + quote(item["path"])}
        for item in entries
        if item.get("type") == "commit_file"
        and check_text(item["path"])
        and not check_exclude(item["path"], exclude_patterns)
        and (not isinstance(item.get("size"), int) or item["size"] <= max_size)
    ]


async def get_github_branches(repo_url: str, token: str | None = None) -> list[str]:
    """获取GitHub仓库分支列表"""
    repo_info = _sc_attr("parse_repository_url", parse_repository_url)(repo_url, "github")
    owner, repo = repo_info["owner"], repo_info["repo"]

    branches_url = f"https://api.github.com/repos/{owner}/{repo}/branches"
    branches_data = await _sc_attr("fetch_all_pages", fetch_all_pages)(
        _sc_attr("github_api", github_api), branches_url, token
    )

    return [b["name"] for b in branches_data]


async def get_gitea_branches(repo_url: str, token: str | None = None) -> list[str]:
    """获取Gitea仓库分支列表"""
    repo_info = _sc_attr("parse_repository_url", parse_repository_url)(repo_url, "gitea")
    base_url = repo_info["base_url"]  # This is {base}/api/v1
    owner, repo = repo_info["owner"], repo_info["repo"]

    branches_url = f"{base_url}/repos/{owner}/{repo}/branches"
    branches_data = await _sc_attr("fetch_all_pages", fetch_all_pages)(
        _sc_attr("gitea_api", gitea_api), branches_url, token, per_page_param="limit", per_page=50
    )

    return [b["name"] for b in branches_data]


async def get_gitlab_branches(repo_url: str, token: str | None = None) -> list[str]:
    """获取GitLab仓库分支列表"""
    parsed = urlparse(repo_url)

    extracted_token = token
    if parsed.username:
        if parsed.username == "oauth2" and parsed.password:
            extracted_token = parsed.password
        elif parsed.username and not parsed.password:
            extracted_token = parsed.username

    repo_info = _sc_attr("parse_repository_url", parse_repository_url)(repo_url, "gitlab")
    base_url = repo_info["base_url"]
    project_path = quote(repo_info["project_path"], safe="")

    branches_url = f"{base_url}/projects/{project_path}/repository/branches"
    branches_data = await _sc_attr("fetch_all_pages", fetch_all_pages)(
        _sc_attr("gitlab_api", gitlab_api), branches_url, extracted_token
    )

    return [b["name"] for b in branches_data]


async def get_gitblit_branches(
    repo_url: str, token: str | None = None, *, ssh_private_key: str | None = None
) -> list[str]:
    ssh_ops = _sc_attr("GitSSHOperations", GitSSHOperations)
    validate_url = _sc_attr("validate_git_url", validate_git_url)
    ssh_key_env = _sc_attr("ssh_key_environment", ssh_key_environment)
    git_remote = _sc_attr("run_git_remote", run_git_remote)
    http_remote = _sc_attr("gitblit_http_remote", gitblit_http_remote)

    def list_heads() -> subprocess.CompletedProcess[str]:
        command = ["git", "ls-remote", "--heads"]
        if ssh_ops.is_ssh_url(repo_url):
            if not ssh_private_key:
                raise ValueError("请先配置 SSH 密钥")
            if not validate_url(repo_url, "gitblit"):
                raise ValueError("无效或未获授权的 Gitblit 仓库 URL")
            with ssh_key_env(ssh_private_key) as env:
                proc: subprocess.CompletedProcess[str] = git_remote(
                    command, repo_url, env=env, timeout=30
                )
                return proc
        clone_url, env = http_remote(repo_url, token)
        proc = git_remote(command, clone_url, env=env, timeout=30)
        return proc

    try:
        result = await asyncio.to_thread(list_heads)
    except subprocess.TimeoutExpired:
        raise ValueError("读取 Gitblit 分支超时") from None
    if result.returncode:
        raise ValueError("无法读取 Gitblit 分支，请检查仓库地址与访问权限")
    prefix = "refs/heads/"
    refs = (line.partition("\t")[2] for line in result.stdout.splitlines())
    return [ref[len(prefix) :] for ref in refs if ref.startswith(prefix)]


async def get_gitblit_files(
    repo_url: str,
    branch: str,
    token: str | None = None,
    exclude_patterns: list[str] | None = None,
    *,
    cancel_check: Callable[[], bool] | None = None,
) -> list[CheckoutFile]:
    if not _sc_attr("is_valid_branch_name", is_valid_branch_name)(branch):
        raise ScanInputError("无效的 Gitblit 分支名")

    http_remote = _sc_attr("gitblit_http_remote", gitblit_http_remote)
    git_clone = _sc_attr("run_git_clone", run_git_clone)
    read_files = _sc_attr("read_checkout_files", read_checkout_files)
    max_file_size = _sc_attr("settings", settings).MAX_FILE_SIZE_BYTES

    def clone_and_read(*, cancel_check: Callable[[], bool] | None = None) -> list[CheckoutFile]:
        clone_url, env = http_remote(repo_url, token)
        with tempfile.TemporaryDirectory(prefix="deepaudit_gitblit_") as directory:
            result = git_clone(
                ["git", "clone", "--depth", "1", "--branch", branch, "--", clone_url, directory],
                env=env,
                timeout=120,
                cancel_check=cancel_check,
            )
            if result.returncode:
                if "Remote branch" in result.stderr and "not found" in result.stderr:
                    raise FileNotFoundError("Gitblit 分支不存在")
                raise ScanInputError("无法克隆 Gitblit 仓库，请检查仓库地址与访问权限")
            return read_files(
                directory,
                exclude_patterns,
                max_file_size=max_file_size,
                cancel_check=cancel_check,
            )

    try:
        files: list[CheckoutFile] = await _sc_attr("prepare_in_thread", prepare_in_thread)(
            clone_and_read, cancel_check=cancel_check
        )
        return files
    except subprocess.TimeoutExpired:
        raise ScanInputError("克隆 Gitblit 仓库超时") from None


async def get_github_files(
    repo_url: str,
    branch: str,
    token: str | None = None,
    exclude_patterns: list[str] | None = None,
) -> list[dict[str, str]]:
    """获取GitHub仓库文件列表"""
    repo_info = _sc_attr("parse_repository_url", parse_repository_url)(repo_url, "github")
    owner, repo = repo_info["owner"], repo_info["repo"]
    gh_api = _sc_attr("github_api", github_api)
    check_text = _sc_attr("is_text_file", is_text_file)
    check_exclude = _sc_attr("should_exclude", should_exclude)
    max_size = _sc_attr("settings", settings).MAX_FILE_SIZE_BYTES

    # 获取仓库文件树
    tree_base = f"https://api.github.com/repos/{owner}/{repo}/git/trees"
    tree_data = await gh_api(f"{tree_base}/{quote(branch, safe='')}?recursive=1", token)
    entries = tree_data["tree"]
    if tree_data.get("truncated"):
        entries = []
        pending = [("", tree_data["sha"])]
        while pending:
            prefix, sha = pending.pop()
            try:
                subtree = await gh_api(f"{tree_base}/{quote(sha, safe='')}", token)
            except FileNotFoundError as exc:
                raise ListingTruncatedError("无法取得完整的文件树") from exc
            if subtree.get("truncated"):
                raise ListingTruncatedError(f"GitHub 目录列表不完整: {prefix or '/'}")
            for entry in subtree["tree"]:
                path = prefix + entry["path"]
                if entry["type"] == "tree":
                    if not check_exclude(path + "/", exclude_patterns):
                        pending.append((path + "/", entry["sha"]))
                else:
                    entries.append({**entry, "path": path})

    files: list[dict[str, str]] = []
    for item in entries:
        if (
            item.get("type") == "blob"
            and check_text(item["path"])
            and not check_exclude(item["path"], exclude_patterns)
        ):
            size = item.get("size", 0)
            if size <= max_size:
                files.append(
                    {
                        "path": item["path"],
                        "url": f"https://raw.githubusercontent.com/{owner}/{repo}/{quote(branch, safe='')}/{quote(item['path'])}",
                    }
                )

    return files


async def get_gitlab_files(
    repo_url: str,
    branch: str,
    token: str | None = None,
    exclude_patterns: list[str] | None = None,
) -> list[dict[str, Any]]:
    """获取GitLab仓库文件列表"""
    parsed = urlparse(repo_url)

    # 从URL中提取token（如果存在）
    extracted_token = token
    if parsed.username:
        if parsed.username == "oauth2" and parsed.password:
            extracted_token = parsed.password
        elif parsed.username and not parsed.password:
            extracted_token = parsed.username

    # 解析项目路径
    repo_info = _sc_attr("parse_repository_url", parse_repository_url)(repo_url, "gitlab")
    base_url = repo_info["base_url"]  # {base}/api/v4
    project_path = quote(repo_info["project_path"], safe="")

    # 获取仓库文件树
    tree_url = (
        f"{base_url}/projects/{project_path}/repository/tree?ref={quote(branch)}&recursive=true"
    )
    tree_data = await _sc_attr("fetch_all_pages", fetch_all_pages)(
        _sc_attr("gitlab_api", gitlab_api), tree_url, extracted_token
    )
    check_text = _sc_attr("is_text_file", is_text_file)
    check_exclude = _sc_attr("should_exclude", should_exclude)

    files: list[dict[str, Any]] = []
    for item in tree_data:
        if (
            item.get("type") == "blob"
            and check_text(item["path"])
            and not check_exclude(item["path"], exclude_patterns)
        ):
            files.append(
                {
                    "path": item["path"],
                    "url": f"{base_url}/projects/{project_path}/repository/files/{quote(item['path'], safe='')}/raw?ref={quote(branch)}",
                    "token": extracted_token,
                }
            )

    return files


async def get_gitea_files(
    repo_url: str,
    branch: str,
    token: str | None = None,
    exclude_patterns: list[str] | None = None,
) -> list[dict[str, Any]]:
    """获取Gitea仓库文件列表"""
    repo_info = _sc_attr("parse_repository_url", parse_repository_url)(repo_url, "gitea")
    base_url = repo_info["base_url"]
    owner, repo = repo_info["owner"], repo_info["repo"]
    gt_api = _sc_attr("gitea_api", gitea_api)
    check_text = _sc_attr("is_text_file", is_text_file)
    check_exclude = _sc_attr("should_exclude", should_exclude)
    max_size = _sc_attr("settings", settings).MAX_FILE_SIZE_BYTES

    # Gitea tree API: GET /repos/{owner}/{repo}/git/trees/{sha}?recursive=1
    # 可以直接使用分支名作为sha
    tree_base = f"{base_url}/repos/{owner}/{repo}/git/trees"
    tree_data = await gt_api(f"{tree_base}/{quote(branch, safe='')}?recursive=1", token)
    entries = list(tree_data["tree"] or [])
    if tree_data.get("truncated"):
        tree_url = f"{tree_base}/{quote(tree_data['sha'], safe='')}?recursive=1"
        expected = tree_data["total_count"]
        page = 1
        while tree_data.get("truncated"):
            page += 1
            try:
                tree_data = await gt_api(f"{tree_url}&page={page}", token)
            except FileNotFoundError as exc:
                raise ListingTruncatedError("无法取得完整的文件树") from exc
            batch = tree_data["tree"]
            if not batch or tree_data.get("page") != page or len(entries) >= expected:
                raise ListingTruncatedError("Gitea 文件树分页不完整")
            entries.extend(batch)
        if len(entries) != expected:
            raise ListingTruncatedError("Gitea 文件树条目数量不一致")

    files: list[dict[str, Any]] = []
    for item in entries:
        # Gitea API returns 'type': 'blob' for files
        if (
            item.get("type") == "blob"
            and check_text(item["path"])
            and not check_exclude(item["path"], exclude_patterns)
            and (not isinstance(item.get("size"), int) or item["size"] <= max_size)
        ):
            # 使用API raw endpoint: GET /repos/{owner}/{repo}/raw/{filepath}?ref={branch}
            files.append(
                {
                    "path": item["path"],
                    "url": f"{base_url}/repos/{owner}/{repo}/raw/{quote(item['path'])}?ref={quote(branch)}",
                    "token": token,  # 传递token以便fetch_file_content使用
                }
            )

    return files
