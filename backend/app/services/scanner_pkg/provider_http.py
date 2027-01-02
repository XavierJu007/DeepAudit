"""Low-level HTTP API clients, pagination, and bounded streaming file fetches."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urljoin

import httpx

# isort: split
from app.core.config import settings
from app.utils.git_transport import git_http_client
from app.utils.redaction import redact_secrets
from app.utils.repo_utils import (
    bitbucket_api_base,
    bitbucket_auth_header,
    parse_repository_url,
    trusted_repository_origin,
)

from . import _sc_attr
from .control_and_config import (
    _REAL_ASYNC_CLIENT,
    MAX_LIST_PAGES,
    FileTooLargeError,
    ListingTruncatedError,
    ScanInputError,
)


async def github_api(url: str, token: str | None = None) -> Any:
    """调用GitHub API"""
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    http_client = _sc_attr("git_http_client", git_http_client)
    async with http_client(timeout=30) as client:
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
    _sc_attr("trusted_repository_origin", trusted_repository_origin)(url, "gitea")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"token {token}"

    http_client = _sc_attr("git_http_client", git_http_client)
    async with http_client(timeout=30) as client:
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
    _sc_attr("trusted_repository_origin", trusted_repository_origin)(url, "gitlab")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["PRIVATE-TOKEN"] = token

    http_client = _sc_attr("git_http_client", git_http_client)
    async with http_client(timeout=30) as client:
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
    base = httpx.URL(_sc_attr("bitbucket_api_base", bitbucket_api_base)())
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
    _sc_attr("_check_bitbucket_api_url", _check_bitbucket_api_url)(url)
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = _sc_attr("bitbucket_auth_header", bitbucket_auth_header)(token)
    http_client = _sc_attr("git_http_client", git_http_client)
    async with http_client(timeout=30) as client:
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


async def _bitbucket_values(url: str, token: str | None) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    max_pages = _sc_attr("MAX_LIST_PAGES", MAX_LIST_PAGES)
    bb_api = _sc_attr("bitbucket_api", bitbucket_api)
    check_url = _sc_attr("_check_bitbucket_api_url", _check_bitbucket_api_url)
    for _ in range(max_pages):
        if url in seen:
            raise ListingTruncatedError("Bitbucket 分页链接重复，列表不完整")
        seen.add(url)
        try:
            page = await bb_api(url, token)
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
        check_url(url)
    raise ListingTruncatedError(f"Bitbucket 列表超过 {max_pages} 页，结果不完整")


def _bitbucket_repository_api(repo_url: str) -> str:
    repo = _sc_attr("parse_repository_url", parse_repository_url)(repo_url, "bitbucket")
    return f"{repo['base_url']}/repositories/{repo['project_path']}"


async def fetch_file_content(
    url: str,
    headers: dict[str, str] | None = None,
    *,
    max_bytes: int | None = None,
) -> str | None:
    """获取文件内容（流式限流，超过上限即中断以防止内存溢出）"""
    cfg = _sc_attr("settings", settings)
    limit = cfg.MAX_FILE_SIZE_BYTES if max_bytes is None else max_bytes
    http_client = _sc_attr("git_http_client", git_http_client)
    real_async_client: type[Any] = _sc_attr("_REAL_ASYNC_CLIENT", _REAL_ASYNC_CLIENT)
    redact = _sc_attr("redact_secrets", redact_secrets)
    async with http_client(timeout=30) as client:
        try:
            if isinstance(client, real_async_client):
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
                text: str = response.text
                if limit > 0 and (len(text) > limit or len(text.encode("utf-8")) > limit):
                    raise FileTooLargeError("Remote file exceeds size limit")
                return text
        except FileTooLargeError:
            raise
        except Exception as e:
            print(f"获取文件内容失败: {redact(url)}, 错误: {redact(str(e))}")
    return None
