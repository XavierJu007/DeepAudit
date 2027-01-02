"""
仓库扫描服务 - 支持 GitHub、GitLab、Gitea、Bitbucket 和 Gitblit 仓库扫描
"""

import asyncio
import inspect
import json
import logging
import math
import subprocess
import tempfile
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote, urljoin, urlparse

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

# isort: split
from app.core.config import settings
from app.core.permissions import ProjectPermission, user_has_project_permission_by_id
from app.models.audit import AuditIssue, AuditTask, source_position
from app.models.project import Project
from app.services.audit_engine.grounding import (
    RepoSymbolIndex,
    anchor_finding_in_memory,
    anchor_finding_to_disk,
    build_cross_file_context,
    build_cross_file_context_in_memory,
    ensure_remediation_and_diff,
    evaluate_balanced_fp_gate,
)
from app.services.audit_engine.recon_model import build_recon_model, format_recon_prompt_context
from app.services.audit_engine.runtime.gateway import estimate_usage_cost_usd
from app.services.audit_engine.workspace_loader import (
    cleanup_workspace,
    load_project_workspace,
    resolve_git_commit_sha,
    resolve_git_diff_scope,
)
from app.services.git_ssh_service import (
    CheckoutFile,
    GitSSHOperations,
    is_valid_branch_name,
    read_checkout_files,
    run_git_clone,
    run_git_remote,
    ssh_key_environment,
)
from app.services.llm.service import LLMService, OutputLimitError
from app.services.llm.types import FatalLLMError
from app.utils.async_utils import prepare_in_thread
from app.utils.file_extensions import (
    TEXT_EXTENSIONS as TEXT_EXTENSIONS,
)
from app.utils.file_extensions import (
    get_language_from_path,
    is_text_file,
)
from app.utils.git_transport import git_http_client, gitblit_http_remote, validate_git_url
from app.utils.redaction import redact_secrets
from app.utils.repo_utils import (
    bitbucket_api_base,
    bitbucket_auth_header,
    parse_repository_url,
    repository_token,
    trusted_repository_origin,
)

logger = logging.getLogger(__name__)
_REAL_ASYNC_CLIENT = httpx.AsyncClient
_ScanOneResult = tuple[list[str], dict[str, Any], list[dict[str, Any]], dict[str, int]]


class FileTooLargeError(ValueError):
    """Raised when a streamed remote file exceeds the configured byte limit."""


def get_analysis_config(user_config: dict[str, Any] | None = None) -> dict[str, Any]:
    """
    获取分析配置参数（优先使用用户配置，然后使用系统配置）

    Returns:
        包含以下字段的字典:
        - max_analyze_files: 最大分析文件数
        - llm_concurrency: LLM 并发数
        - llm_gap_ms: LLM 请求间隔（毫秒）
    """
    other_config = {
        k: v for k, v in (user_config or {}).get("otherConfig", {}).items() if v is not None
    }

    return {
        "max_analyze_files": other_config.get("maxAnalyzeFiles", settings.MAX_ANALYZE_FILES),
        "llm_concurrency": other_config.get("llmConcurrency", settings.LLM_CONCURRENCY),
        "llm_gap_ms": other_config.get("llmGapMs", settings.LLM_GAP_MS),
    }


# 排除的目录和文件模式
EXCLUDE_PATTERNS = [
    "node_modules/",
    "vendor/",
    "dist/",
    "build/",
    ".git/",
    "__pycache__/",
    ".pytest_cache/",
    "coverage/",
    ".nyc_output/",
    ".vscode/",
    ".idea/",
    ".vs/",
    "target/",
    "out/",
    "__MACOSX/",
    ".DS_Store",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    ".min.js",
    ".min.css",
]


def should_exclude(path: str, exclude_patterns: list[str] | None = None) -> bool:
    """检查是否应该排除该文件"""
    all_patterns = EXCLUDE_PATTERNS + (exclude_patterns or [])
    # 源映射按文件后缀判断，包目录和文件名都可能含有 ".mapper"。
    return path.endswith(".map") or any(pattern in path for pattern in all_patterns)


class TaskControlManager:
    """任务控制管理器 - 用于取消运行中的任务"""

    def __init__(self) -> None:
        self._cancel_events: dict[str, asyncio.Event] = {}
        self._active_tasks: set[str] = set()

    def start_task(self, task_id: str) -> None:
        self._active_tasks.add(task_id)

    def is_active(self, task_id: str) -> bool:
        return task_id in self._active_tasks

    def cancel_task(self, task_id: str) -> None:
        """取消任务"""
        self._cancel_events.setdefault(task_id, asyncio.Event()).set()
        print(f"🛑 任务 {task_id} 已标记为取消")

    def is_cancelled(self, task_id: str) -> bool:
        """检查任务是否被取消"""
        event = self._cancel_events.get(task_id)
        return event is not None and event.is_set()

    async def wait_cancelled(self, task_id: str) -> None:
        await self._cancel_events.setdefault(task_id, asyncio.Event()).wait()

    def cleanup_task(self, task_id: str) -> None:
        """清理已完成任务的控制状态"""
        self._cancel_events.pop(task_id, None)
        self._active_tasks.discard(task_id)


# 全局任务控制器
task_control = TaskControlManager()


async def github_api(url: str, token: str | None = None) -> Any:
    """调用GitHub API"""
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    async with git_http_client(timeout=30) as client:
        response = await client.get(url, headers=headers)
        if response.status_code == 403:
            raise Exception("GitHub API 403：请配置 GITHUB_TOKEN 或确认仓库权限/频率限制")
        if response.status_code == 404:
            raise FileNotFoundError("GitHub API 404")
        if response.status_code != 200:
            raise Exception(f"GitHub API {response.status_code}: {url}")
        return response.json()


async def gitea_api(url: str, token: str | None = None) -> Any:
    """调用Gitea API"""
    trusted_repository_origin(url, "gitea")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"token {token}"

    async with git_http_client(timeout=30) as client:
        response = await client.get(url, headers=headers)
        if response.status_code == 401:
            raise Exception("Gitea API 401：请配置 GITEA_TOKEN 或确认仓库权限")
        if response.status_code == 403:
            raise Exception("Gitea API 403：请确认仓库权限/频率限制")
        if response.status_code == 404:
            raise FileNotFoundError("Gitea API 404")
        if response.status_code != 200:
            raise Exception(f"Gitea API {response.status_code}: {url}")
        return response.json()


async def gitlab_api(url: str, token: str | None = None) -> Any:
    """调用GitLab API"""
    trusted_repository_origin(url, "gitlab")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["PRIVATE-TOKEN"] = token

    async with git_http_client(timeout=30) as client:
        response = await client.get(url, headers=headers)
        if response.status_code == 401:
            raise Exception("GitLab API 401：请配置 GITLAB_TOKEN 或确认仓库权限")
        if response.status_code == 403:
            raise Exception("GitLab API 403：请确认仓库权限/频率限制")
        if response.status_code == 404:
            raise FileNotFoundError("GitLab API 404")
        if response.status_code != 200:
            raise Exception(f"GitLab API {response.status_code}: {url}")
        return response.json()


class ScanInputError(ValueError):
    """Actionable scanner error suitable for the task owner."""


class ListingTruncatedError(ScanInputError):
    """列表超过页数上限、结果不完整。

    单独的类型让扫描能区分它和"分支不存在"：后者可以降级到其他分支，
    而前者说明分支存在只是太大，换分支会扫描错误的代码。
    """


MAX_LIST_PAGES = 500


async def fetch_all_pages(
    api_func: Callable[..., Awaitable[Any]],
    url: str,
    token: str | None = None,
    per_page_param: str = "per_page",
    per_page: int = 100,
    max_pages: int = MAX_LIST_PAGES,
) -> list[Any]:
    """逐页请求列表接口，直到返回空页（GitHub/GitLab/Gitea 列表接口每次只返回一页）

    达到 max_pages 后仍有数据时抛出异常，而不是返回不完整的列表。
    """
    items: list[Any] = []
    sep = "&" if "?" in url else "?"
    previous = None

    for page in range(1, max_pages + 2):
        try:
            data = await api_func(f"{url}{sep}{per_page_param}={per_page}&page={page}", token)
        except FileNotFoundError as exc:
            if page == 1:
                raise
            raise ListingTruncatedError("无法取得后续分页，列表不完整") from exc
        if not isinstance(data, list) or data == previous:
            raise ListingTruncatedError("分页响应无效，无法取得完整列表")
        if not data:
            return items
        if page > max_pages:
            break
        items.extend(data)
        previous = data

    raise ListingTruncatedError(f"列表超过 {max_pages} 页（每页 {per_page} 条），结果不完整")


def _check_bitbucket_api_url(url: str) -> None:
    base = httpx.URL(bitbucket_api_base())
    try:
        target = httpx.URL(url)
    except httpx.InvalidURL:
        raise ValueError("无效的 Bitbucket API 地址") from None
    if (
        target.scheme != base.scheme
        or target.netloc != base.netloc
        or target.userinfo
        or target.fragment
        or not target.path.startswith(base.path + "/")
    ):
        raise ValueError("Bitbucket API 地址与配置的来源不匹配")


async def bitbucket_api(url: str, token: str | None = None) -> Any:
    _check_bitbucket_api_url(url)
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = bitbucket_auth_header(token)
    async with git_http_client(timeout=30) as client:
        try:
            response = await client.get(url, headers=headers)
        except httpx.RequestError:
            raise ScanInputError("无法连接 Bitbucket API，请检查仓库来源和网络连接") from None
    if response.status_code == 404:
        raise FileNotFoundError("Bitbucket API 404")
    if response.status_code in (401, 403):
        raise RuntimeError(
            f"Bitbucket API {response.status_code}：请检查令牌、仓库权限或请求频率限制"
        )
    if response.status_code != 200:
        raise RuntimeError(f"Bitbucket API {response.status_code}")
    return response.json()


async def _bitbucket_values(url: str, token: str | None) -> list[dict]:
    items = []
    seen = set()
    for _ in range(MAX_LIST_PAGES):
        if url in seen:
            raise ListingTruncatedError("Bitbucket 分页链接重复，列表不完整")
        seen.add(url)
        try:
            page = await bitbucket_api(url, token)
        except FileNotFoundError as exc:
            if len(seen) == 1:
                raise
            raise ListingTruncatedError("无法取得 Bitbucket 后续分页，列表不完整") from exc
        if not isinstance(page, dict) or not isinstance(page.get("values"), list):
            raise ListingTruncatedError("Bitbucket 分页响应无效")
        items.extend(page["values"])
        next_url = page.get("next")
        if next_url is None:
            return items
        if not isinstance(next_url, str) or not next_url.strip():
            raise ListingTruncatedError("Bitbucket 分页链接无效")
        url = urljoin(url, next_url)
        _check_bitbucket_api_url(url)
    raise ListingTruncatedError(f"Bitbucket 列表超过 {MAX_LIST_PAGES} 页，结果不完整")


def _bitbucket_repository_api(repo_url: str) -> str:
    repo = parse_repository_url(repo_url, "bitbucket")
    return f"{repo['base_url']}/repositories/{repo['project_path']}"


async def get_bitbucket_branches(repo_url: str, token: str | None = None) -> list[str]:
    url = f"{_bitbucket_repository_api(repo_url)}/refs/branches?pagelen=100"
    return [branch["name"] for branch in await _bitbucket_values(url, token)]


async def get_bitbucket_files(
    repo_url: str,
    branch: str,
    token: str | None = None,
    exclude_patterns: list[str] | None = None,
) -> list[dict[str, str]]:
    source = f"{_bitbucket_repository_api(repo_url)}/src/{quote(branch, safe='')}/"
    entries = await _bitbucket_values(f"{source}?max_depth=10&pagelen=100", token)
    return [
        {"path": item["path"], "url": source + quote(item["path"])}
        for item in entries
        if item.get("type") == "commit_file"
        and is_text_file(item["path"])
        and not should_exclude(item["path"], exclude_patterns)
        and (not isinstance(item.get("size"), int) or item["size"] <= settings.MAX_FILE_SIZE_BYTES)
    ]


async def fetch_file_content(
    url: str,
    headers: dict[str, str] | None = None,
    *,
    max_bytes: int | None = None,
) -> str | None:
    """获取文件内容（流式限流，超过上限即中断以防止内存溢出）"""
    limit = settings.MAX_FILE_SIZE_BYTES if max_bytes is None else max_bytes
    async with git_http_client(timeout=30) as client:
        try:
            if isinstance(client, _REAL_ASYNC_CLIENT):
                async with client.stream("GET", url, headers=headers or {}) as response:
                    if response.status_code != 200:
                        return None
                    if limit > 0 and not response.headers.get("content-encoding"):
                        raw_length = response.headers.get("content-length")
                        if raw_length is not None:
                            try:
                                parsed_length = int(raw_length)
                            except ValueError:
                                parsed_length = None
                            if parsed_length is not None and parsed_length > limit:
                                raise FileTooLargeError("Remote file exceeds size limit")
                    buf = bytearray()
                    async for chunk in response.aiter_bytes():
                        buf.extend(chunk)
                        if limit > 0 and len(buf) > limit:
                            raise FileTooLargeError("Remote file exceeds size limit")
                    encoding = response.encoding or "utf-8"
                    return bytes(buf).decode(encoding, errors="replace")
            response = await client.get(url, headers=headers or {})
            if response.status_code == 200:
                text = response.text
                if limit > 0 and (len(text) > limit or len(text.encode("utf-8")) > limit):
                    raise FileTooLargeError("Remote file exceeds size limit")
                return text
        except FileTooLargeError:
            raise
        except Exception as e:
            print(f"获取文件内容失败: {redact_secrets(url)}, 错误: {redact_secrets(str(e))}")
    return None


async def get_github_branches(repo_url: str, token: str | None = None) -> list[str]:
    """获取GitHub仓库分支列表"""
    repo_info = parse_repository_url(repo_url, "github")
    owner, repo = repo_info["owner"], repo_info["repo"]

    branches_url = f"https://api.github.com/repos/{owner}/{repo}/branches"
    branches_data = await fetch_all_pages(github_api, branches_url, token)

    return [b["name"] for b in branches_data]


async def get_gitea_branches(repo_url: str, token: str | None = None) -> list[str]:
    """获取Gitea仓库分支列表"""
    repo_info = parse_repository_url(repo_url, "gitea")
    base_url = repo_info["base_url"]  # This is {base}/api/v1
    owner, repo = repo_info["owner"], repo_info["repo"]

    branches_url = f"{base_url}/repos/{owner}/{repo}/branches"
    branches_data = await fetch_all_pages(
        gitea_api, branches_url, token, per_page_param="limit", per_page=50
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

    repo_info = parse_repository_url(repo_url, "gitlab")
    base_url = repo_info["base_url"]
    project_path = quote(repo_info["project_path"], safe="")

    branches_url = f"{base_url}/projects/{project_path}/repository/branches"
    branches_data = await fetch_all_pages(gitlab_api, branches_url, extracted_token)

    return [b["name"] for b in branches_data]


async def get_gitblit_branches(
    repo_url: str, token: str | None = None, *, ssh_private_key: str | None = None
) -> list[str]:
    def list_heads() -> subprocess.CompletedProcess[str]:
        command = ["git", "ls-remote", "--heads"]
        if GitSSHOperations.is_ssh_url(repo_url):
            if not ssh_private_key:
                raise ValueError("请先配置 SSH 密钥")
            if not validate_git_url(repo_url, "gitblit"):
                raise ValueError("无效或未获授权的 Gitblit 仓库 URL")
            with ssh_key_environment(ssh_private_key) as env:
                proc: subprocess.CompletedProcess[str] = run_git_remote(
                    command, repo_url, env=env, timeout=30
                )
                return proc
        clone_url, env = gitblit_http_remote(repo_url, token)
        proc = run_git_remote(command, clone_url, env=env, timeout=30)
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
    if not is_valid_branch_name(branch):
        raise ScanInputError("无效的 Gitblit 分支名")

    def clone_and_read(*, cancel_check: Callable[[], bool] | None = None) -> list[CheckoutFile]:
        clone_url, env = gitblit_http_remote(repo_url, token)
        with tempfile.TemporaryDirectory(prefix="deepaudit_gitblit_") as directory:
            result = run_git_clone(
                ["git", "clone", "--depth", "1", "--branch", branch, "--", clone_url, directory],
                env=env,
                timeout=120,
                cancel_check=cancel_check,
            )
            if result.returncode:
                if "Remote branch" in result.stderr and "not found" in result.stderr:
                    raise FileNotFoundError("Gitblit 分支不存在")
                raise ScanInputError("无法克隆 Gitblit 仓库，请检查仓库地址与访问权限")
            return read_checkout_files(
                directory,
                exclude_patterns,
                max_file_size=settings.MAX_FILE_SIZE_BYTES,
                cancel_check=cancel_check,
            )

    try:
        files: list[CheckoutFile] = await prepare_in_thread(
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
    # 解析仓库URL
    repo_info = parse_repository_url(repo_url, "github")
    owner, repo = repo_info["owner"], repo_info["repo"]

    # 获取仓库文件树
    tree_base = f"https://api.github.com/repos/{owner}/{repo}/git/trees"
    tree_data = await github_api(f"{tree_base}/{quote(branch, safe='')}?recursive=1", token)
    entries = tree_data["tree"]
    if tree_data.get("truncated"):
        entries = []
        pending = [("", tree_data["sha"])]
        while pending:
            prefix, sha = pending.pop()
            try:
                subtree = await github_api(f"{tree_base}/{quote(sha, safe='')}", token)
            except FileNotFoundError as exc:
                raise ListingTruncatedError("无法取得完整的文件树") from exc
            if subtree.get("truncated"):
                raise ListingTruncatedError(f"GitHub 目录列表不完整: {prefix or '/'}")
            for entry in subtree["tree"]:
                path = prefix + entry["path"]
                if entry["type"] == "tree":
                    if not should_exclude(path + "/", exclude_patterns):
                        pending.append((path + "/", entry["sha"]))
                else:
                    entries.append({**entry, "path": path})

    files = []
    for item in entries:
        if (
            item.get("type") == "blob"
            and is_text_file(item["path"])
            and not should_exclude(item["path"], exclude_patterns)
        ):
            size = item.get("size", 0)
            if size <= settings.MAX_FILE_SIZE_BYTES:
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
    repo_info = parse_repository_url(repo_url, "gitlab")
    base_url = repo_info["base_url"]  # {base}/api/v4
    project_path = quote(repo_info["project_path"], safe="")

    # 获取仓库文件树
    tree_url = (
        f"{base_url}/projects/{project_path}/repository/tree?ref={quote(branch)}&recursive=true"
    )
    tree_data = await fetch_all_pages(gitlab_api, tree_url, extracted_token)

    files: list[dict[str, Any]] = []
    for item in tree_data:
        if (
            item.get("type") == "blob"
            and is_text_file(item["path"])
            and not should_exclude(item["path"], exclude_patterns)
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
    repo_info = parse_repository_url(repo_url, "gitea")
    base_url = repo_info["base_url"]
    owner, repo = repo_info["owner"], repo_info["repo"]

    # Gitea tree API: GET /repos/{owner}/{repo}/git/trees/{sha}?recursive=1
    # 可以直接使用分支名作为sha
    tree_base = f"{base_url}/repos/{owner}/{repo}/git/trees"
    tree_data = await gitea_api(f"{tree_base}/{quote(branch, safe='')}?recursive=1", token)
    entries = list(tree_data["tree"] or [])
    if tree_data.get("truncated"):
        tree_url = f"{tree_base}/{quote(tree_data['sha'], safe='')}?recursive=1"
        expected = tree_data["total_count"]
        page = 1
        while tree_data.get("truncated"):
            page += 1
            try:
                tree_data = await gitea_api(f"{tree_url}&page={page}", token)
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
            and is_text_file(item["path"])
            and not should_exclude(item["path"], exclude_patterns)
            and (
                not isinstance(item.get("size"), int)
                or item["size"] <= settings.MAX_FILE_SIZE_BYTES
            )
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


def record_scan_failure(task: AuditTask, reason: str) -> None:
    try:
        config = json.loads(task.scan_config or "{}")
    except (ValueError, TypeError):
        config = {}
    config = config if isinstance(config, dict) else {}
    task.scan_config = json.dumps({**config, "failure": reason}, ensure_ascii=False)


def _merge_scan_config_json(raw: str | None, updates: dict[str, Any]) -> str:
    try:
        config = json.loads(raw or "{}")
    except (ValueError, TypeError):
        config = {}
    config = config if isinstance(config, dict) else {}
    return json.dumps({**config, **updates}, ensure_ascii=False)


def build_file_audit_prompt_with_recon(
    cross_file_context: str | None,
    recon_model: dict[str, Any] | None,
    file_path: str,
    *,
    max_chars: int = 1800,
) -> str | None:
    """Append compact Phase 0 recon context targeted to file_path onto cross-file context."""
    base = (cross_file_context or "").strip()
    recon_block = (
        format_recon_prompt_context(
            recon_model,
            target_files=[file_path],
            max_chars=max_chars,
        ).strip()
        if recon_model
        else ""
    )
    if base and recon_block:
        return f"{base}\n\n{recon_block}"
    return base or recon_block or None


def scan_quality(result: Mapping[str, Any]) -> float | None:
    raw_score = result.get("quality_score")
    if raw_score is None:
        return None
    score = float(raw_score)
    if not math.isfinite(score) or not 0 <= score <= 100:
        raise ValueError("无效质量评分")
    return score


def _accepts_kwarg(fn: Any, name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
        if param.name == name and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


def _merge_usage(a: Mapping[str, Any] | None, b: Mapping[str, Any] | None) -> dict[str, int]:
    merged = {"prompt_tokens": 0, "completion_tokens": 0, "cached_tokens": 0, "total_tokens": 0}
    for part in (a, b):
        if not isinstance(part, dict):
            continue
        for key in merged:
            merged[key] += int(part.get(key) or 0)
    merged["total_tokens"] = max(
        merged["total_tokens"], merged["prompt_tokens"] + merged["completion_tokens"]
    )
    return merged


def _read_local_file(root: Path, rel_path: str, limit: int) -> tuple[bool, str | None]:
    """Read a regular file strictly inside root, respecting limit. Returns (found, content)."""
    if not rel_path or "\x00" in rel_path:
        return False, None
    root_resolved = root.resolve(strict=False)
    candidate = (root / rel_path).resolve(strict=False)
    if not candidate.is_relative_to(root_resolved) or not candidate.is_file():
        return False, None
    if candidate.stat().st_size > limit:
        return True, None
    raw = candidate.read_bytes()
    if len(raw) > limit:
        return True, None
    text = raw.decode("utf-8", errors="replace")
    if len(text) > limit or len(text.encode("utf-8")) > limit:
        return True, None
    return True, text


def _service_provenance(
    service: Any,
    task: AuditTask,
    *,
    commit_sha: str | None = None,
    diff_info: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], str]:
    model = ""
    provider = ""
    masking_enabled = True
    try:
        cfg = getattr(service, "config", None)
        if cfg is not None:
            model = str(getattr(cfg, "model", "") or "")
            prov = getattr(cfg, "provider", None)
            provider = str(getattr(prov, "value", prov) or "")
    except Exception:
        pass
    resolver = getattr(service, "_resolve_masking", None)
    if callable(resolver) and not inspect.iscoroutinefunction(resolver):
        try:
            policy, _forced = resolver()
            masking_enabled = bool(getattr(policy, "enabled", True))
        except Exception:
            pass
    provenance: dict[str, Any] = {
        "core_version": settings.SHADOWLENS_CORE_VERSION,
        "commit_sha": commit_sha,
        "branch_name": getattr(task, "branch_name", None),
        "diff_base": getattr(task, "diff_base", None),
        "model": model or None,
        "provider": provider or None,
        "masking_enabled": masking_enabled,
        "policy_version": "v1",
    }
    if diff_info is not None:
        provenance["diff_scope"] = diff_info
    return provenance, model


async def analyze_scan_file(
    service: LLMService,
    content: str,
    language: str,
    scan_config: Mapping[str, Any] | None = None,
    db: AsyncSession | None = None,
    *,
    request: Callable[..., Awaitable[dict[str, Any]]] | None = None,
    cross_file_context: str | None = None,
) -> dict[str, Any]:
    """Batch scans supply a paced request with any custom rules already loaded."""

    async def analyze(text: str) -> dict[str, Any]:
        if request is not None:
            if cross_file_context and _accepts_kwarg(request, "cross_file_context"):
                return await request(text, language, cross_file_context=cross_file_context)
            return await request(text, language)
        if scan_config and (
            scan_config.get("rule_set_id") or scan_config.get("prompt_template_id")
        ):
            if cross_file_context and _accepts_kwarg(
                service.analyze_code_with_rules, "cross_file_context"
            ):
                return await service.analyze_code_with_rules(
                    text,
                    language,
                    rule_set_id=scan_config.get("rule_set_id"),
                    prompt_template_id=scan_config.get("prompt_template_id"),
                    db_session=db,
                    cross_file_context=cross_file_context,
                )
            return await service.analyze_code_with_rules(
                text,
                language,
                rule_set_id=scan_config.get("rule_set_id"),
                prompt_template_id=scan_config.get("prompt_template_id"),
                db_session=db,
            )
        if cross_file_context and _accepts_kwarg(service.analyze_code, "cross_file_context"):
            return await service.analyze_code(text, language, cross_file_context=cross_file_context)
        return await service.analyze_code(text, language)

    try:
        return await analyze(content)
    except OutputLimitError:
        lines = content.split("\n")
        midpoint = len(lines) // 2
        if not midpoint:
            raise
        # Retry each half once within the user's existing token limit.
        first = await analyze("\n".join(lines[:midpoint]))
        second = await analyze("\n".join(lines[midpoint:]))
        for issue in first["issues"]:
            issue["line"] = source_position(issue.get("line"), midpoint)
        for issue in second["issues"]:
            line = source_position(issue.get("line"), len(lines) - midpoint)
            issue["line"] = line + midpoint if line else None
        scores = [score for part in (first, second) if (score := scan_quality(part)) is not None]
        merged: dict[str, Any] = {"issues": first["issues"] + second["issues"]}
        if first.get("_usage") or second.get("_usage"):
            merged["_usage"] = _merge_usage(first.get("_usage"), second.get("_usage"))
        if scores:
            merged["quality_score"] = sum(scores) / len(scores)
        return merged


MAX_CONSECUTIVE_FAILURES = 5


class _ScanCancelled(Exception):
    pass


@dataclass(frozen=True)
class _ScanTotals:
    files: int = 0
    lines: int = 0
    issues: int = 0
    score_sum: float = 0
    scored_files: int = 0
    tokens_prompt: int = 0
    tokens_completion: int = 0
    tokens_cached: int = 0
    tokens_used: int = 0

    def with_file(
        self,
        lines: int,
        issues: int,
        score: float | None,
        usage: Mapping[str, Any] | None = None,
    ) -> "_ScanTotals":
        u = _merge_usage(usage, None)
        return _ScanTotals(
            files=self.files + 1,
            lines=self.lines + lines,
            issues=self.issues + issues,
            score_sum=self.score_sum + (score or 0),
            scored_files=self.scored_files + (score is not None),
            tokens_prompt=self.tokens_prompt + u["prompt_tokens"],
            tokens_completion=self.tokens_completion + u["completion_tokens"],
            tokens_cached=self.tokens_cached + u["cached_tokens"],
            tokens_used=self.tokens_used + u["total_tokens"],
        )

    def update_task(self, task: AuditTask, *, model: str = "", duration_ms: int = 0) -> None:
        task.scanned_files = self.files
        task.total_lines = self.lines
        task.issues_count = self.issues
        task.quality_score = self.score_sum / self.scored_files if self.scored_files else 100.0
        task.tokens_prompt = self.tokens_prompt
        task.tokens_completion = self.tokens_completion
        task.tokens_cached = self.tokens_cached
        task.tokens_used = self.tokens_used
        task.duration_ms = max(0, int(duration_ms))
        if model and self.tokens_used > 0:
            task.estimated_cost_usd = estimate_usage_cost_usd(
                model, self.tokens_prompt, self.tokens_completion, self.tokens_cached
            )


def _normalize_counter_evidence(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(item).strip() for item in raw if str(item).strip()]
    if isinstance(raw, str) and raw.strip():
        return [raw.strip()]
    return []


async def _process_issue_quality(
    issue: dict[str, Any],
    *,
    path: str,
    lines: list[str],
    repo_root: Path | None,
    cross_file_ctx: Any,
    service: Any,
    check_before_review: Callable[[], Awaitable[None]],
    issue_fields: Callable[[dict[str, Any], list[str], int | None], dict[str, Any]],
) -> tuple[dict[str, Any], dict[str, int]]:
    line = source_position(issue.get("line"), len(lines))
    raw_end = source_position(issue.get("line_end"), len(lines))
    line_end = max(line, raw_end) if (line is not None and raw_end is not None) else line
    raw_snippet = issue.get("code_snippet")
    has_raw_snippet = isinstance(raw_snippet, str) and len(raw_snippet.strip()) >= 5

    # Step 1: Ground line range, snippet, and ±5 line context.
    if repo_root is not None:
        grounded = anchor_finding_to_disk(
            repo_root,
            path,
            line,
            line_end,
            code_snippet=raw_snippet if has_raw_snippet else None,
            context_lines=5,
        )
    elif lines:
        grounded = anchor_finding_in_memory(
            path,
            "\n".join(lines),
            line,
            line_end,
            code_snippet=raw_snippet if has_raw_snippet else None,
            context_lines=5,
        )
    else:
        grounded = None

    if grounded is not None:
        line = grounded.line_start if grounded.line_start is not None else line
        line_end = grounded.line_end if grounded.line_end is not None else line_end
        grounding_status = grounded.grounding_status
        code_context = grounded.code_context
        grounded_snippet = (
            grounded.code_snippet
            if has_raw_snippet and grounded.grounding_status in {"grounded", "reanchored"}
            else None
        )
    else:
        grounding_status = "ungrounded"
        code_context = None
        grounded_snippet = None

    issue_type = str(issue.get("type") or "maintainability")
    raw_severity = issue.get("severity", "low")
    severity = str(raw_severity).strip().lower() if raw_severity is not None else "low"
    reachability = str(issue.get("reachability") or "").strip().lower() or None
    if reachability not in {"external_proven", "internal_unproven", "unreachable_or_guarded"}:
        reachability = None
    counter_evidence = _normalize_counter_evidence(issue.get("counter_evidence"))
    suggestion = issue.get("suggestion")
    fix_code = issue.get("fix_code")
    critic_verdict: str | None = None
    caller_checked = bool(cross_file_ctx and cross_file_ctx.callers)
    defense_checked = bool(cross_file_ctx and cross_file_ctx.defenses)
    review_usage = {
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "cached_tokens": 0,
        "total_tokens": 0,
    }

    # Step 2: 2nd-pass Critic FP check for high/critical security findings.
    review_fn = getattr(service, "review_issue_with_context", None)
    needs_second_pass = (
        issue_type.strip().lower() == "security"
        and severity in {"critical", "high"}
        and (reachability != "external_proven" or bool(cross_file_ctx and cross_file_ctx.defenses))
    )
    if needs_second_pass and inspect.iscoroutinefunction(review_fn):
        await check_before_review()
        snippet_for_review = grounded_snippet or (
            raw_snippet
            if has_raw_snippet
            else ("\n".join(lines[max(0, (line or 1) - 3) : (line or 1) + 2]) if line else "")
        )
        ctx_block = cross_file_ctx.to_prompt_block() if cross_file_ctx is not None else ""
        review = await review_fn(
            file_path=path,
            issue={**issue, "line": line, "line_end": line_end},
            code_snippet=snippet_for_review,
            cross_file_context=ctx_block,
        )
        if isinstance(review, dict):
            review_usage = _merge_usage(review.get("_usage"), None)
            critic_verdict = str(review.get("verdict") or "").strip().lower() or None
            rev_reach = str(review.get("reachability") or "").strip().lower()
            if rev_reach in {"external_proven", "internal_unproven", "unreachable_or_guarded"}:
                reachability = rev_reach
            counter_evidence.extend(_normalize_counter_evidence(review.get("counter_evidence")))
            if review.get("suggestion"):
                suggestion = review["suggestion"]
            if review.get("fix_code"):
                fix_code = review["fix_code"]
            caller_checked = True
            defense_checked = True

    # Step 3: Balanced traceable FP gate (Decision D2).
    decision = evaluate_balanced_fp_gate(
        file_path=path,
        severity=severity,
        reachability=reachability,
        counter_evidence=counter_evidence,
        grounding_status=grounding_status,
        cross_file_ctx=cross_file_ctx,
        critic_verdict=critic_verdict,
        caller_checked=caller_checked,
        defense_checked=defense_checked,
        issue_type=issue_type,
    )

    # Step 4: Guaranteed remediation + unified diff (Decision D3).
    fields = issue_fields(issue, lines, line)
    if grounded_snippet:
        fields["code_snippet"] = grounded_snippet
    vuln_snippet = fields.get("code_snippet")
    final_suggestion, final_diff = ensure_remediation_and_diff(
        path,
        line,
        line_end,
        vuln_snippet,
        suggestion,
        fix_code,
        vulnerability_type=issue_type,
    )
    raw_conf = issue.get("confidence")
    confidence = (
        float(raw_conf)
        if isinstance(raw_conf, (int, float)) and not isinstance(raw_conf, bool)
        else None
    )
    return (
        {
            "file_path": path,
            "line_number": line,
            "line_end": line_end,
            "column_number": source_position(issue.get("column")),
            "issue_type": issue_type,
            "severity": None if raw_severity is None else decision.severity,
            "title": issue.get("title", "Issue"),
            "suggestion": final_suggestion,
            "fix_code": final_diff,
            "code_context": code_context,
            "counter_evidence": list(dict.fromkeys([*decision.counter_evidence, *decision.notes]))
            or None,
            "grounding_status": grounding_status,
            "confidence": confidence,
            "status": decision.status,
            **fields,
        },
        review_usage,
    )


async def _save_scan_file(
    db: AsyncSession,
    task: AuditTask,
    totals: _ScanTotals,
    path: str,
    lines: list[str],
    result: Mapping[str, Any],
    processed_issues: list[dict[str, Any]],
    review_usage: dict[str, int],
    *,
    model: str,
    duration_ms: int,
    commit_sha: str | None,
    provenance: dict[str, Any],
    total_files: int | None = None,
) -> _ScanTotals:
    for row_data in processed_issues:
        db.add(AuditIssue(task_id=task.id, **row_data))
    total_usage = _merge_usage(result.get("_usage"), review_usage)
    updated = totals.with_file(len(lines), len(processed_issues), scan_quality(result), total_usage)
    updated.update_task(task, model=model, duration_ms=duration_ms)
    if total_files is not None:
        task.total_files = total_files
    if commit_sha:
        task.commit_sha = commit_sha
    task.provenance = provenance
    await db.commit()
    return updated


async def run_file_scan(
    db: AsyncSession,
    task: AuditTask,
    files: Sequence[Mapping[str, Any]],
    analysis_config: Mapping[str, Any],
    service: LLMService,
    scan_config: Mapping[str, Any],
    *,
    load_content: Callable[[Any], Awaitable[str | None]],
    analyze_file: Callable[..., Awaitable[dict[str, Any]]],
    issue_fields: Callable[[dict[str, Any], list[str], int | None], dict[str, Any]],
    max_consecutive_failures: int | None = None,
    repo_root: Path | None = None,
) -> None:
    """Keep a bounded window of file jobs. Only the coordinator commits their results."""
    try:
        concurrency = max(1, min(int(analysis_config.get("llm_concurrency") or 1), 16))
    except (TypeError, ValueError, OverflowError):
        concurrency = 1
    gap = max(0, analysis_config["llm_gap_ms"]) / 1000
    task_id = task.id
    started_mono = time.monotonic()
    print(
        f"📊 任务 {task_id}: {len(files)} 个文件 (max_analyze_files={analysis_config['max_analyze_files']}, "
        f"llm_concurrency={concurrency}, llm_gap_ms={analysis_config['llm_gap_ms']})"
    )

    # P1-01 / P1-02: Build full-repo index BEFORE diff filtering so cross-file callers/defenses stay visible.
    repo_index: RepoSymbolIndex | None = None
    recon_model: dict[str, Any] | None = None
    recon_summary: dict[str, Any] | None = None
    commit_sha: str | None = None
    diff_info: dict[str, Any] | None = None
    filtered_total_files: int | None = None
    if repo_root is not None and repo_root.exists():
        commit_sha = await asyncio.to_thread(resolve_git_commit_sha, repo_root)
        repo_index = RepoSymbolIndex(repo_root)
        await asyncio.to_thread(repo_index.build)
        raw_excludes = getattr(task, "exclude_patterns", None)
        exclude_patterns: list[str] | None = None
        if isinstance(raw_excludes, str) and raw_excludes.strip():
            try:
                parsed = json.loads(raw_excludes)
                if isinstance(parsed, list):
                    exclude_patterns = [str(p) for p in parsed]
            except ValueError:
                exclude_patterns = None
        recon_model = await asyncio.to_thread(
            build_recon_model,
            repo_root,
            exclude_patterns=exclude_patterns,
        )
        recon_summary = {
            **recon_model["summary"],
            "languages": recon_model["languages"],
            "frameworks": recon_model["frameworks"],
        }
        diff_base = getattr(task, "diff_base", None)
        if diff_base:
            diff_scope = await asyncio.to_thread(resolve_git_diff_scope, repo_root, diff_base)
            diff_info = {
                "diff_base": diff_scope.diff_base,
                "commit_sha": diff_scope.commit_sha,
                "changed_files": diff_scope.changed_files,
                "warning": diff_scope.warning,
            }
            if diff_scope.changed_files or diff_scope.warning is None:
                changed_set = set(diff_scope.changed_files)
                files = [f for f in files if f["path"] in changed_set]
                filtered_total_files = len(files)
    else:
        if repo_root is None:
            preloaded = {
                f["path"]: f["content"]
                for f in files
                if isinstance(f.get("content"), str) and f["content"].strip()
            }
            repo_index = await asyncio.to_thread(RepoSymbolIndex.from_file_map, preloaded)
        if getattr(task, "diff_base", None):
            diff_info = {
                "diff_base": task.diff_base,
                "warning": "diff_base requires a local git checkout; scanned configured file list",
            }

    max_analyze_files = int(analysis_config.get("max_analyze_files") or 0)
    if (
        not (scan_config or {}).get("file_paths")
        and max_analyze_files > 0
        and len(files) > max_analyze_files
    ):
        files = files[:max_analyze_files]
        filtered_total_files = len(files)

    provenance, model_name = _service_provenance(
        service, task, commit_sha=commit_sha, diff_info=diff_info
    )
    if recon_summary is not None:
        provenance["recon_summary"] = recon_summary
    # Persist provenance and recon_summary inside _save_scan_file / final commit so we never leave
    # task dirty across autoflushed status checks while LLM calls are in flight.

    analyze: Callable[..., Awaitable[dict[str, Any]]] = service.analyze_code
    if scan_config.get("rule_set_id") or scan_config.get("prompt_template_id"):
        analyze = await service.prepare_code_analysis(
            db, scan_config.get("rule_set_id"), scan_config.get("prompt_template_id")
        )

    db_lock = asyncio.Lock()
    start_lock = asyncio.Lock()
    index_lock = asyncio.Lock()
    clock = asyncio.get_running_loop().time
    next_start = 0.0
    fatal_error: FatalLLMError | None = None
    stopping = False

    def elapsed_ms() -> int:
        return max(0, int((time.monotonic() - started_mono) * 1000))

    def check_status() -> None:
        if stopping or task_control.is_cancelled(task_id) or task.status == "cancelled":
            raise _ScanCancelled
        if fatal_error is not None:
            raise fatal_error

    async def refresh_status(*, for_update: bool = False) -> None:
        await db.refresh(task, attribute_names=["status"], with_for_update=for_update)
        check_status()

    async def request(
        code: str, language: str, *, cross_file_context: str | None = None
    ) -> dict[str, Any]:
        nonlocal next_start
        async with start_lock:
            delay = next_start - clock()
            if delay > 0:
                await asyncio.sleep(delay)
            async with db_lock:
                await refresh_status()
            next_start = clock() + gap
        if cross_file_context and _accepts_kwarg(analyze, "cross_file_context"):
            return await analyze(code, language, cross_file_context=cross_file_context)
        return await analyze(code, language)

    async def check_before_review() -> None:
        async with db_lock:
            await refresh_status()

    async def scan_one(file_info: Mapping[str, Any]) -> _ScanOneResult | None:
        nonlocal fatal_error
        async with db_lock:
            await refresh_status()
        content = await load_content(file_info)
        if content is None:
            return None
        if not content.strip():
            print(f"⚠️ 文件内容为空，跳过: {file_info['path']}")
            return None
        async with db_lock:
            await refresh_status()
        cross_file_ctx = None
        cross_file_prompt = None
        if repo_root is not None and repo_index is not None:
            cross_file_ctx = await asyncio.to_thread(
                build_cross_file_context,
                repo_root,
                file_info["path"],
                content,
                index=repo_index,
            )
            if (
                cross_file_ctx.callers
                or cross_file_ctx.defenses
                or cross_file_ctx.is_test_or_dead_file
            ):
                prompt_block = cross_file_ctx.to_prompt_block()
                cross_file_prompt = prompt_block or None
        elif repo_root is None and repo_index is not None:
            norm_path = (
                file_info["path"].replace("\\", "/").removeprefix("/workspace/").lstrip("./")
            )
            async with index_lock:
                if norm_path not in repo_index.files:
                    await asyncio.to_thread(repo_index.add_file, file_info["path"], content)
                cross_file_ctx = await asyncio.to_thread(
                    build_cross_file_context_in_memory,
                    file_info["path"],
                    content,
                    index=repo_index,
                )
            if (
                cross_file_ctx.callers
                or cross_file_ctx.defenses
                or cross_file_ctx.is_test_or_dead_file
            ):
                prompt_block = cross_file_ctx.to_prompt_block()
                cross_file_prompt = prompt_block or None
        cross_file_prompt = build_file_audit_prompt_with_recon(
            cross_file_prompt,
            recon_model,
            file_info["path"],
            max_chars=1800,
        )
        try:
            extra = (
                {"cross_file_context": cross_file_prompt}
                if cross_file_prompt and _accepts_kwarg(analyze_file, "cross_file_context")
                else {}
            )
            result = await analyze_file(
                service,
                content,
                get_language_from_path(file_info["path"]),
                request=request,
                **extra,
            )
            lines = content.split("\n")
            processed_issues: list[dict[str, Any]] = []
            review_usage = {
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "cached_tokens": 0,
                "total_tokens": 0,
            }
            for raw_issue in result.get("issues", []):
                row_data, item_usage = await _process_issue_quality(
                    raw_issue,
                    path=file_info["path"],
                    lines=lines,
                    repo_root=repo_root,
                    cross_file_ctx=cross_file_ctx,
                    service=service,
                    check_before_review=check_before_review,
                    issue_fields=issue_fields,
                )
                processed_issues.append(row_data)
                review_usage = _merge_usage(review_usage, item_usage)
        except FatalLLMError as exc:
            fatal_error = exc
            raise
        return lines, result, processed_issues, review_usage

    remaining = iter(files)
    pending: dict[asyncio.Task[_ScanOneResult | None], str] = {}
    finished: asyncio.Queue[asyncio.Task[Any]] = asyncio.Queue(maxsize=concurrency + 1)
    cancellation = asyncio.create_task(task_control.wait_cancelled(task_id))
    cancellation.add_done_callback(finished.put_nowait)

    def start_next() -> None:
        file_info = next(remaining, None)
        if file_info is not None:
            job = asyncio.create_task(scan_one(file_info))
            pending[job] = file_info["path"]
            job.add_done_callback(finished.put_nowait)

    totals = _ScanTotals()
    failed_files = consecutive_failures = 0
    last_error = ""
    try:
        for _ in range(min(concurrency, len(files))):
            start_next()
        while pending:
            job = await finished.get()
            if job is cancellation:
                return
            async with db_lock:
                path = pending.pop(job)
                try:
                    outcome: _ScanOneResult | None = job.result()
                    await refresh_status(for_update=outcome is not None)
                    if outcome is not None:
                        lines, result, processed_issues, review_usage = outcome
                        if recon_summary is not None:
                            task.scan_config = _merge_scan_config_json(
                                task.scan_config, {"recon_summary": recon_summary}
                            )
                        totals = await _save_scan_file(
                            db,
                            task,
                            totals,
                            path,
                            lines,
                            result,
                            processed_issues,
                            review_usage,
                            model=model_name,
                            duration_ms=elapsed_ms(),
                            commit_sha=commit_sha,
                            provenance=provenance,
                            total_files=filtered_total_files,
                        )
                        consecutive_failures = 0
                        print(f"📈 任务 {task_id}: 进度 {totals.files}/{len(files)} ({path})")
                except (_ScanCancelled, FatalLLMError):
                    raise
                except Exception as exc:
                    await db.rollback()
                    await db.refresh(task)
                    check_status()
                    failed_files += 1
                    last_error = (
                        str(exc) if isinstance(exc, OutputLimitError) else type(exc).__name__
                    )
                    consecutive_failures = (
                        0 if isinstance(exc, OutputLimitError) else consecutive_failures + 1
                    )
                    print(f"❌ 分析文件失败 ({path}): {exc}")
                    if (
                        max_consecutive_failures
                        and consecutive_failures >= max_consecutive_failures
                    ):
                        raise ScanInputError(
                            f"连续 {consecutive_failures} 个文件分析失败，最近一次错误为 {last_error}"
                        ) from exc
                check_status()
                start_next()

        async with db_lock:
            await db.refresh(task, with_for_update=True)
            check_status()
            totals.update_task(task, model=model_name, duration_ms=elapsed_ms())
            if filtered_total_files is not None:
                task.total_files = filtered_total_files
            if commit_sha:
                task.commit_sha = commit_sha
            task.provenance = provenance
            if recon_summary is not None:
                task.scan_config = _merge_scan_config_json(
                    task.scan_config, {"recon_summary": recon_summary}
                )
            if failed_files:
                record_scan_failure(
                    task, f"{failed_files} 个文件分析失败，最近一次错误为 {last_error}"
                )
                if not totals.files:
                    task.quality_score = 0
            task.status = "failed" if failed_files else "completed"
            task.completed_at = datetime.now(UTC)
            await db.commit()
    except _ScanCancelled:
        return
    except FatalLLMError as exc:
        raise ScanInputError(str(exc)) from exc
    finally:
        # Let any status query finish before cancelling and joining the remaining I/O.
        stopping = True
        cancellation.cancel()
        async with db_lock:
            for job in pending:
                job.cancel()
        await asyncio.gather(cancellation, *pending, return_exceptions=True)


def _repo_issue_fields(issue: dict[str, Any], lines: list[str], line: int | None) -> dict[str, Any]:
    snippet = issue.get("code_snippet")
    if not snippet or len(snippet.strip()) < 5:
        snippet = "\n".join(lines[max(0, line - 3) : line + 2]) if line else ""
    return {
        "message": issue.get("description") or issue.get("title", "Issue"),
        "code_snippet": snippet,
        "ai_explanation": issue.get("ai_explanation"),
    }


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
    async with db_session_factory() as db:
        task = await db.get(AuditTask, task_id, with_for_update=True)
        if not task or task.status != "pending":
            return

        task_control.start_task(task_id)
        staged_workspace_id: str | None = None
        try:
            # 1. 更新状态为运行中
            task.status = "running"
            task.started_at = datetime.now(UTC)
            await db.commit()

            # 2. 获取项目信息并重新验证任务创建者的权限
            project = await db.get(Project, task.project_id)
            if not project:
                raise Exception("项目不存在")

            allowed, is_admin = await user_has_project_permission_by_id(
                db, project, task.created_by, ProjectPermission.SCAN
            )
            if not allowed:
                raise ScanInputError("无权扫描此项目")

            llm_service = LLMService(user_config=user_config or {})

            # 检查项目类型 - 仅支持仓库类型项目
            source_type = getattr(project, "source_type", "repository")
            if source_type == "zip":
                raise Exception("ZIP类型项目请使用ZIP上传扫描接口")

            if not project.repository_url:
                raise Exception("仓库地址不存在")

            repo_url = project.repository_url
            branch = task.branch_name or project.default_branch or "main"
            repo_type = project.repository_type or "other"
            if not await asyncio.to_thread(validate_git_url, repo_url, repo_type):
                raise ScanInputError("无效或未获授权的仓库 URL")

            # 解析任务的排除模式
            import json as json_module

            task_exclude_patterns: list[str] = []
            if task.exclude_patterns:
                try:
                    task_exclude_patterns = json_module.loads(task.exclude_patterns)
                except Exception:
                    pass

            print(
                f"🚀 开始扫描项目: {task.project_id}, 分支: {branch}, 类型: {repo_type}, 来源: {source_type}"
            )
            if task_exclude_patterns:
                print(f"📋 排除模式: {task_exclude_patterns}")

            # 3. 获取文件列表
            user_other_config = (user_config or {}).get("otherConfig", {})
            token = repository_token(repo_type, user_other_config, is_superuser=is_admin)

            # 获取SSH私钥（如果配置了）
            ssh_private_key: str | None = None
            if "sshPrivateKey" in user_other_config:
                from app.core.encryption import decrypt_sensitive_data

                ssh_private_key = decrypt_sensitive_data(user_other_config["sshPrivateKey"])

            files: Sequence[Mapping[str, Any]] = []

            # 检查是否为SSH URL
            is_ssh_url = GitSSHOperations.is_ssh_url(repo_url)

            if is_ssh_url:
                # 使用SSH方式获取文件
                if not ssh_private_key:
                    raise Exception("仓库使用SSH URL，但未配置SSH密钥。请先生成并配置SSH密钥。")

                print(f"🔐 使用SSH方式访问仓库: {repo_url}")
                try:
                    files_with_content = await prepare_in_thread(
                        GitSSHOperations.get_repo_files_via_ssh,
                        repo_url,
                        ssh_private_key,
                        branch,
                        task_exclude_patterns,
                        max_file_size=settings.MAX_FILE_SIZE_BYTES,
                        cancel_check=lambda: task_control.is_cancelled(task_id),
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

                for try_branch in branches_to_try:
                    try:
                        print(f"🔄 尝试获取分支 {try_branch} 的文件列表...")
                        if repo_type == "github":
                            files = await get_github_files(
                                repo_url, try_branch, token, task_exclude_patterns
                            )
                        elif repo_type == "gitlab":
                            files = await get_gitlab_files(
                                repo_url, try_branch, token, task_exclude_patterns
                            )
                        elif repo_type == "gitea":
                            files = await get_gitea_files(
                                repo_url, try_branch, token, task_exclude_patterns
                            )
                        elif repo_type == "bitbucket":
                            files = await get_bitbucket_files(
                                repo_url, try_branch, token, task_exclude_patterns
                            )
                        elif repo_type == "gitblit":
                            files = await get_gitblit_files(
                                repo_url,
                                try_branch,
                                token,
                                task_exclude_patterns,
                                cancel_check=lambda: task_control.is_cancelled(task_id),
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
            analysis_config = get_analysis_config(user_config)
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
                    staged = await load_project_workspace(
                        project,
                        task_id,
                        workspace_id=workspace_id,
                        branch_name=actual_branch,
                        github_token=repository_token(
                            "github", user_other_config, is_superuser=is_admin
                        ),
                        gitlab_token=repository_token(
                            "gitlab", user_other_config, is_superuser=is_admin
                        ),
                        gitea_token=repository_token(
                            "gitea", user_other_config, is_superuser=is_admin
                        ),
                        bitbucket_token=repository_token(
                            "bitbucket", user_other_config, is_superuser=is_admin
                        ),
                        gitblit_token=repository_token(
                            "gitblit", user_other_config, is_superuser=is_admin
                        ),
                        ssh_private_key=ssh_private_key,
                        cancel_check=lambda: task_control.is_cancelled(task_id),
                        # Force shallow git clone (not .git-less zip archive) for GitHub/GitLab.
                        with_fingerprint=True,
                    )
                    staged_path = staged[0] if isinstance(staged, tuple) else staged
                    if staged_path and Path(staged_path).exists():
                        staged_workspace_id = workspace_id
                        repo_root = Path(staged_path)
                    else:
                        cleanup_workspace(workspace_id)
                except asyncio.CancelledError:
                    cleanup_workspace(workspace_id)
                    raise
                except Exception as exc:
                    cleanup_workspace(workspace_id)
                    logger.warning(
                        "Failed to stage git workspace for diff_base scan %s: %s",
                        task_id,
                        redact_secrets(str(exc))[:200],
                    )

            async def load_content(file_info: Mapping[str, Any]) -> str | None:
                limit = settings.MAX_FILE_SIZE_BYTES
                if repo_root is not None:
                    found_local, local_content = await asyncio.to_thread(
                        _read_local_file, repo_root, file_info["path"], limit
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
                        _check_bitbucket_api_url(file_info["url"])
                        headers["Authorization"] = bitbucket_auth_header(token)
                    try:
                        content = await fetch_file_content(file_info["url"], headers)
                    except FileTooLargeError:
                        print(f"⚠️ 文件太大，跳过: {file_info['path']}")
                        return None

                if content is None:
                    raise ValueError("无法下载文件")
                if len(content) > limit or len(content.encode("utf-8")) > limit:
                    print(f"⚠️ 文件太大，跳过: {file_info['path']}")
                    return None
                return content

            await run_file_scan(
                db,
                task,
                files,
                analysis_config,
                llm_service,
                scan_config,
                load_content=load_content,
                analyze_file=analyze_scan_file,
                issue_fields=_repo_issue_fields,
                max_consecutive_failures=MAX_CONSECUTIVE_FAILURES,
                repo_root=repo_root,
            )

        except asyncio.CancelledError:
            if not task_control.is_cancelled(task_id):
                raise
        except Exception as e:
            print(f"❌ 扫描失败: {e}")
            await db.rollback()
            await db.refresh(task, with_for_update=True)
            if task.status == "cancelled" or task_control.is_cancelled(task_id):
                return
            record_scan_failure(
                task, str(e) if isinstance(e, ScanInputError) else f"扫描中止（{type(e).__name__}）"
            )
            task.status = "failed"
            task.completed_at = datetime.now(UTC)
            await db.commit()
        finally:
            if staged_workspace_id:
                cleanup_workspace(staged_workspace_id)
            task_control.cleanup_task(task_id)
