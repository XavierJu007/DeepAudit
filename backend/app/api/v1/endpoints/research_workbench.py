"""Interactive researcher workbench REST endpoints (Wave 11B)."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import socket
import tempfile
import uuid
import zipfile
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import docker.errors
import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.core.encryption import (
    SENSITIVE_OTHER_FIELDS,
    decrypt_config,
    decrypt_sensitive_data,
)
from app.core.permissions import (
    ProjectPermission,
    accessible_projects_filter,
    get_project_effective_role,
    has_project_permission,
    is_system_admin,
)
from app.db.session import get_db
from app.models.agent_task import AgentFinding, AgentTask, CriticVerdict
from app.models.project import Project
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.archive import ArchiveError, extract_zip
from app.services.audit_engine.blind_reproducer import is_private_staging_env_allowed
from app.services.audit_engine.copilot_service import (
    MAX_SOURCE_PREVIEW_LINES,
    CopilotUnavailableError,
    ask_copilot,
    build_copilot_llm_service,
    detect_source_language,
    get_copilot_history,
    normalize_repo_rel_path,
    read_source_file_lines,
)
from app.services.audit_engine.poc_replay_service import (
    DEFAULT_HTTP_TIMEOUT_SECONDS,
    DEFAULT_SANDBOX_TIMEOUT_SECONDS,
    build_regression_pack,
    redact_http_headers,
    replay_http_target,
    replay_in_sandbox,
    validate_http_replay_request,
)
from app.services.audit_engine.poc_template_synthesizer import classify_poc_format
from app.services.audit_engine.variant_sweeper import (
    VariantMatch,
    derive_variant_pattern,
    sweep_workspace_variants,
)
from app.services.audit_engine.workspace_loader import (
    _WORKSPACE_ROOT,
    cleanup_workspace,
    load_project_workspace,
)
from app.services.audit_log_service import record_audit_event
from app.services.zip_storage import open_project_zip
from app.utils.git_transport import validate_git_url
from app.utils.redaction import redact_secrets
from app.utils.repo_utils import repository_token

router = APIRouter()
MAX_SIBLING_PROJECTS = 20

# Optional test hook for injecting httpx.MockTransport without monkeypatching httpx globally.
_http_replay_transport: httpx.AsyncBaseTransport | None = None

_CLOUD_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
    }
)
_LOCAL_REPLAY_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".home.arpa",
)
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_UNICODE_DOTS: tuple[str, ...] = ("\u3002", "\uff0e", "\uff61")
_EMBEDDED_IPV4_PREFIXES: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("64:ff9b::/96"),
    ipaddress.IPv6Network("64:ff9b:1::/48"),
    ipaddress.IPv6Network("::/96"),
    ipaddress.IPv6Network("::ffff:0:0:0/96"),
)


class _ReplaySSRFBlockedError(Exception):
    """Raised when an HTTP replay target or redirect hop violates SSRF policy."""


def _normalize_replay_ip(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if "%" in raw:
        raise ValueError("IPv6 zone identifiers are not allowed")
    ip = ipaddress.ip_address(raw)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def _embedded_ipv4_addresses(ip: ipaddress.IPv6Address) -> tuple[ipaddress.IPv4Address, ...]:
    embedded: list[ipaddress.IPv4Address] = []
    if ip.ipv4_mapped is not None:
        embedded.append(ip.ipv4_mapped)
    if any(ip in net for net in _EMBEDDED_IPV4_PREFIXES):
        embedded.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    if ip.sixtofour is not None:
        embedded.append(ip.sixtofour)
    if ip.teredo is not None:
        embedded.extend(ip.teredo)
    return tuple(embedded)


def _is_cloud_metadata_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if str(ip).lower() in _CLOUD_METADATA_HOSTS:
        return True
    if isinstance(ip, ipaddress.IPv6Address):
        return any(str(v4) in _CLOUD_METADATA_HOSTS for v4 in _embedded_ipv4_addresses(ip))
    return False


def _is_non_public_replay_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and any(
        _is_non_public_replay_ip(v4) for v4 in _embedded_ipv4_addresses(ip)
    ):
        return True
    return (
        (isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NETWORK)
        or (isinstance(ip, ipaddress.IPv6Address) and ip.is_site_local)
        or not ip.is_global
        or ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def _validate_and_resolve_replay_url_sync(
    url: str,
    *,
    allow_private: bool,
    resolve_dns: bool = True,
) -> list[str]:
    """Validate replay target URL against SSRF policy and return validated IP addresses."""
    if "\\" in url or any(ord(ch) <= 32 or ord(ch) == 127 for ch in url):
        raise ValueError("目标 URL 包含非法字符")
    parsed = urlsplit(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("目标 URL 必须是有效的 http:// 或 https:// 地址")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("目标 URL 不允许包含内嵌凭据")
    raw_port = parsed.port
    if raw_port is not None and raw_port == 0:
        raise ValueError("目标 URL 端口无效")
    raw_host = parsed.hostname.strip()
    if "%" in raw_host:
        raise _ReplaySSRFBlockedError("目标 URL 不允许包含 IPv6 区域标识符")
    if any(dot in raw_host for dot in _UNICODE_DOTS):
        raise _ReplaySSRFBlockedError("目标 URL 主机名包含非法 Unicode 分隔符")
    raw_lower = raw_host.lower().rstrip(".")
    if not raw_lower:
        raise ValueError("目标 URL 必须是有效的 http:// 或 https:// 地址")
    if ":" in raw_lower:
        host = raw_lower
    else:
        try:
            host = raw_lower.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            raise ValueError("目标 URL 主机名格式无效") from None
        if not host:
            raise ValueError("目标 URL 必须是有效的 http:// 或 https:// 地址")

    if host in _CLOUD_METADATA_HOSTS:
        raise _ReplaySSRFBlockedError("禁止访问云元数据服务地址")

    try:
        literal_ip = _normalize_replay_ip(host)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if raw_lower != host:
            raise _ReplaySSRFBlockedError("目标 URL 不允许使用非规范 IP 字面量")
        if _is_cloud_metadata_ip(literal_ip):
            raise _ReplaySSRFBlockedError("禁止访问云元数据服务地址")
        if _is_non_public_replay_ip(literal_ip) and not allow_private:
            raise _ReplaySSRFBlockedError(
                "仅系统管理员或启用 SHADOWLENS_ALLOW_PRIVATE_STAGING=1 的服务实例允许重放本地、内网、链路本地或 CGNAT 目标"
            )
        return [str(literal_ip)]

    if ":" not in host:
        try:
            socket.inet_aton(host)
        except OSError:
            pass
        else:
            raise _ReplaySSRFBlockedError("目标 URL 不允许使用非规范 IPv4 字面量")

    if (
        host in {"localhost", "localhost.localdomain"} or host.endswith(_LOCAL_REPLAY_SUFFIXES)
    ) and not allow_private:
        raise _ReplaySSRFBlockedError(
            "仅系统管理员或启用 SHADOWLENS_ALLOW_PRIVATE_STAGING=1 的服务实例允许重放本地或内网目标"
        )

    if not resolve_dns:
        return []

    port = raw_port if raw_port is not None else (443 if scheme == "https" else 80)
    try:
        records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"无法解析目标主机: {host}") from exc

    resolved_ips: list[str] = []
    for record in records:
        sockaddr = record[4]
        raw_ip = sockaddr[0] if sockaddr else None
        if not isinstance(raw_ip, str) or not raw_ip:
            continue
        if "%" in raw_ip:
            raise _ReplaySSRFBlockedError("目标域名解析到包含区域标识符的 IPv6 地址，已拒绝访问")
        try:
            ip = _normalize_replay_ip(raw_ip)
        except ValueError:
            continue
        ip_str = str(ip)
        if _is_cloud_metadata_ip(ip):
            raise _ReplaySSRFBlockedError("禁止访问云元数据服务地址")
        if _is_non_public_replay_ip(ip) and not allow_private:
            raise _ReplaySSRFBlockedError(
                "目标域名解析到受限的本地、内网、链路本地或 CGNAT 地址，已拒绝访问"
            )
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)
    if not resolved_ips:
        raise ValueError(f"无法解析目标主机: {host}")
    return resolved_ips


class _PinnedReplayTransport(httpx.AsyncBaseTransport):
    """SSRF-enforcing, DNS-pinning transport that validates every hop including redirects."""

    def __init__(
        self,
        *,
        allow_private: bool,
        inner: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._allow_private = allow_private
        self._owns_inner = inner is None
        self._inner: httpx.AsyncBaseTransport = (
            inner
            if inner is not None
            else httpx.AsyncHTTPTransport(limits=httpx.Limits(max_keepalive_connections=0))
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        raw_url = str(request.url)
        resolved_ips = await asyncio.to_thread(
            _validate_and_resolve_replay_url_sync,
            raw_url,
            allow_private=self._allow_private,
            resolve_dns=self._owns_inner,
        )
        orig_host = (request.url.host or "").strip().lower().rstrip(".")
        try:
            ipaddress.ip_address(orig_host)
            is_literal = True
        except ValueError:
            is_literal = False

        target_url = request.url
        headers = request.headers.copy()
        extensions = dict(request.extensions)
        if self._owns_inner and resolved_ips and not is_literal:
            pinned_ip = resolved_ips[0]
            if "host" not in headers:
                headers["Host"] = request.url.netloc.decode("ascii")
            if request.url.scheme == "https":
                extensions["sni_hostname"] = orig_host.encode("idna").decode("ascii")
            else:
                extensions.pop("sni_hostname", None)
            target_url = request.url.copy_with(host=pinned_ip)
        elif is_literal or request.url.scheme != "https":
            extensions.pop("sni_hostname", None)

        pinned_request = httpx.Request(
            request.method,
            target_url,
            headers=headers,
            stream=request.stream,
            extensions=extensions,
        )
        return await self._inner.handle_async_request(pinned_request)

    async def aclose(self) -> None:
        if self._owns_inner:
            await self._inner.aclose()


# ============ Request & Response Schemas ============


class SourceFileLineResponse(BaseModel):
    line_no: int
    text: str
    highlighted: bool = False


class SourceFileFindingRefResponse(BaseModel):
    finding_id: str
    title: str
    severity: str
    line_start: int
    line_end: int | None = None


class SourceFileResponse(BaseModel):
    file_path: str
    language: str
    total_lines: int
    start_line: int
    end_line: int
    lines: list[SourceFileLineResponse] = Field(default_factory=list)
    finding_refs: list[SourceFileFindingRefResponse] = Field(default_factory=list)


class CopilotAskRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=4000)
    finding_id: str | None = Field(default=None, max_length=64)
    file_path: str | None = Field(default=None, max_length=500)
    line_start: int | None = Field(default=None, ge=1)
    line_end: int | None = Field(default=None, ge=1)
    allow_sandbox: bool = True
    promote_findings: bool = True
    thread_id: str | None = Field(default=None, max_length=64)


class CopilotToolCallSummary(BaseModel):
    name: str
    summary: str


class CopilotCitedLocation(BaseModel):
    file_path: str
    line_start: int | None = None
    line_end: int | None = None


class CopilotPromotedFinding(BaseModel):
    id: str
    title: str
    severity: str
    file_path: str
    line_start: int | None = None
    line_end: int | None = None


class CopilotAskResponse(BaseModel):
    thread_id: str
    answer: str
    tool_calls: list[CopilotToolCallSummary] = Field(default_factory=list)
    cited_locations: list[CopilotCitedLocation] = Field(default_factory=list)
    promoted_findings: list[CopilotPromotedFinding] = Field(default_factory=list)
    created_at: str


class CopilotHistoryResponse(BaseModel):
    task_id: str
    thread_id: str | None = None
    messages: list[dict[str, Any]] = Field(default_factory=list)


class VariantSweepRequest(BaseModel):
    include_sibling_projects: bool = False
    custom_pattern: str | None = Field(default=None, max_length=256)
    max_matches: int = Field(default=50, ge=1, le=200)


class VariantSweepMatchResponse(BaseModel):
    project_id: str
    project_name: str
    file_path: str
    line_start: int
    line_end: int
    snippet: str
    score: float


class VariantSweepResponse(BaseModel):
    pattern_used: str
    engine: Literal["ast_grep", "regex_index"]
    matches: list[VariantSweepMatchResponse] = Field(default_factory=list)
    promoted_count: int = 0


class FindingReplayRequest(BaseModel):
    mode: Literal["sandbox", "http_target"]
    script_content: str | None = Field(default=None, max_length=512_000)
    script_language: str = Field(default="python", max_length=32)
    method: str = Field(default="GET", max_length=16)
    url: str | None = Field(default=None, max_length=4096)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = Field(default=None, max_length=512_000)
    baseline_body: str | None = Field(default=None, max_length=512_000)
    follow_redirects: bool = False


class RegressionPackRequest(BaseModel):
    verify_in_sandbox: bool = False


class RegressionPackResponse(BaseModel):
    finding_id: str
    language: str
    test_filename: str
    test_code: str
    fix_diff: str
    pr_markdown: str
    dual_proof_result: dict[str, Any] | None = None
    dual_proof_skipped_reason: str | None = None


# ============ Authorization & Workspace Helpers ============


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


async def _get_authorized_task(
    db: AsyncSession,
    task_id: str,
    current_user: User,
    *,
    permissions: Sequence[ProjectPermission] = (ProjectPermission.VIEW,),
    detail: str = "无权访问此任务",
) -> tuple[AgentTask, Project]:
    task = await db.get(AgentTask, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="任务不存在")
    project = await db.get(Project, task.project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="项目不存在")
    role = await get_project_effective_role(db, project, current_user)
    if role is None or not any(has_project_permission(role, perm) for perm in permissions):
        raise HTTPException(status_code=403, detail=detail)
    return task, project


async def _get_task_finding(
    db: AsyncSession,
    task_id: str,
    finding_id: str,
) -> AgentFinding:
    finding = (
        await db.execute(
            select(AgentFinding).where(
                AgentFinding.id == finding_id,
                AgentFinding.task_id == task_id,
            )
        )
    ).scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=404, detail="漏洞发现不存在")
    return finding


def _unwrap_single_root(base_path: str | Path) -> Path:
    base = Path(base_path)
    items = os.listdir(base)
    real_items = [item for item in items if item not in {"__MACOSX", ".DS_Store"}]
    if ".git" not in items and len(real_items) == 1:
        single_item = base / real_items[0]
        if not single_item.is_symlink() and single_item.is_dir():
            return single_item
    return base


def _extract_archive_file(archive_file: Any, dest_dir: str) -> Path:
    with zipfile.ZipFile(archive_file, "r") as zf:
        extract_zip(zf, dest_dir)
    return _unwrap_single_root(dest_dir)


def _find_existing_task_workspace(task: AgentTask | None) -> Path | None:
    if task is None:
        return None
    plan = task.audit_plan if isinstance(task.audit_plan, dict) else {}
    candidates = [plan.get("run_id"), task.id]
    try:
        base_root = _WORKSPACE_ROOT.resolve(strict=False)
    except OSError:
        return None
    for raw_key in candidates:
        if not isinstance(raw_key, str) or not raw_key.strip():
            continue
        key = raw_key.strip()
        if "/" in key or "\\" in key or ".." in key or "\x00" in key:
            continue
        candidate = _WORKSPACE_ROOT / key
        if candidate.is_symlink() or not candidate.is_dir():
            continue
        resolved = candidate.resolve(strict=False)
        if not resolved.is_relative_to(base_root):
            continue
        try:
            if os.listdir(resolved):
                return _unwrap_single_root(resolved)
        except OSError:
            continue
    return None


@asynccontextmanager
async def open_project_workspace(
    db: AsyncSession,
    project: Project,
    current_user: User,
    *,
    task: AgentTask | None = None,
) -> AsyncIterator[Path]:
    """Reuse an active materialized task workspace or extract a temporary read-only copy."""
    existing = _find_existing_task_workspace(task)
    if existing is not None:
        yield existing
        return

    if project.source_type == "zip":
        try:
            with tempfile.TemporaryDirectory(prefix="shadowlens-rw-src-") as src_tmp:
                async with open_project_zip(project.id, project.owner_id) as archive:
                    workspace_dir = await asyncio.to_thread(_extract_archive_file, archive, src_tmp)
                yield workspace_dir
                return
        except FileNotFoundError:
            raise HTTPException(status_code=404, detail="项目 ZIP 文件不存在") from None
        except (ArchiveError, zipfile.BadZipFile, ValueError) as exc:
            raise HTTPException(
                status_code=400,
                detail=f"ZIP 文件无效或包含不安全内容: {redact_secrets(str(exc))[:160]}",
            ) from None

    if project.source_type == "repository" and project.repository_url:
        if not await asyncio.to_thread(
            validate_git_url, project.repository_url, project.repository_type
        ):
            raise HTTPException(status_code=400, detail="无效或未获授权的仓库 URL")

        config_row = (
            await db.execute(select(UserConfig).where(UserConfig.user_id == current_user.id))
        ).scalar_one_or_none()
        other_config: dict[str, Any] = {}
        ssh_private_key: str | None = None
        if config_row and config_row.other_config:
            other_config = decrypt_config(
                json.loads(config_row.other_config), SENSITIVE_OTHER_FIELDS
            )
            if other_config.get("sshPrivateKey"):
                ssh_private_key = decrypt_sensitive_data(other_config["sshPrivateKey"])

        repo_type = project.repository_type or "other"
        is_super = is_system_admin(current_user)
        workspace_id = f"rw-{uuid.uuid4().hex}"
        try:
            workspace_path = await load_project_workspace(
                project,
                workspace_id,
                branch_name=task.branch_name if task is not None else project.default_branch,
                github_token=repository_token("github", other_config, is_superuser=is_super)
                if repo_type == "github"
                else None,
                gitlab_token=repository_token("gitlab", other_config, is_superuser=is_super)
                if repo_type == "gitlab"
                else None,
                gitea_token=repository_token("gitea", other_config, is_superuser=is_super)
                if repo_type == "gitea"
                else None,
                bitbucket_token=repository_token("bitbucket", other_config, is_superuser=is_super)
                if repo_type == "bitbucket"
                else None,
                gitblit_token=repository_token("gitblit", other_config, is_superuser=is_super)
                if repo_type == "gitblit"
                else None,
                ssh_private_key=ssh_private_key,
                workspace_id=workspace_id,
            )
            yield Path(workspace_path[0] if isinstance(workspace_path, tuple) else workspace_path)
            return
        except RuntimeError as exc:
            detail = redact_secrets(str(exc)).replace(workspace_id, "<workspace>")[:200]
            if "/tmp/" in detail:
                detail = "无法拉取仓库源码"
            raise HTTPException(status_code=502, detail=detail) from None
        finally:
            await asyncio.to_thread(cleanup_workspace, workspace_id)

    raise HTTPException(status_code=400, detail="项目未配置可访问的源码")


# ============ Endpoints ============


@router.get("/{task_id}/source-file", response_model=SourceFileResponse)
async def get_task_source_file(
    task_id: str,
    path: str = Query(..., description="Repository-relative source file path"),
    start: int = Query(1, ge=1),
    end: int | None = Query(None, ge=1),
    highlight_start: int | None = Query(None, ge=1),
    highlight_end: int | None = Query(None, ge=1),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """Read a strictly confined repository source window with finding line highlights."""
    task, project = await _get_authorized_task(
        db, task_id, current_user, permissions=(ProjectPermission.VIEW,)
    )
    try:
        rel_path = normalize_repo_rel_path(path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    if end is not None and end < start:
        raise HTTPException(status_code=400, detail="end 行号必须大于或等于 start 行号")
    if (
        highlight_start is not None
        and highlight_end is not None
        and highlight_end < highlight_start
    ):
        raise HTTPException(status_code=400, detail="highlight_end 必须大于或等于 highlight_start")

    async with open_project_workspace(db, project, current_user, task=task) as workspace_root:
        try:
            normalized_path, all_lines = await asyncio.to_thread(
                read_source_file_lines, workspace_root, rel_path
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        except FileNotFoundError:
            raise HTTPException(status_code=404, detail=f"文件不存在: {rel_path}") from None

    findings = list(
        (
            await db.execute(
                select(AgentFinding).where(
                    AgentFinding.task_id == task_id,
                    AgentFinding.critic_verdict.is_(None)
                    | (AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP),
                )
            )
        )
        .scalars()
        .all()
    )

    finding_refs: list[dict[str, Any]] = []
    highlighted_lines: set[int] = set()
    if highlight_start is not None:
        h_end = highlight_end or highlight_start
        highlighted_lines.update(range(highlight_start, min(h_end, highlight_start + 500) + 1))

    for finding in findings:
        matched_ranges: list[tuple[int, int]] = []
        if finding.file_path:
            try:
                f_rel = normalize_repo_rel_path(finding.file_path.removeprefix("/workspace/"))
            except ValueError:
                f_rel = ""
            if f_rel == normalized_path and finding.line_start:
                matched_ranges.append(
                    (int(finding.line_start), int(finding.line_end or finding.line_start))
                )
        if isinstance(finding.evidence_chain, list):
            for step in finding.evidence_chain:
                if not isinstance(step, dict) or not step.get("file_path"):
                    continue
                try:
                    s_rel = normalize_repo_rel_path(
                        str(step["file_path"]).removeprefix("/workspace/")
                    )
                except ValueError:
                    continue
                if s_rel == normalized_path and step.get("line_start"):
                    s_start = int(step["line_start"])
                    s_end = int(step.get("line_end") or s_start)
                    matched_ranges.append((s_start, s_end))

        if matched_ranges:
            primary_start, primary_end = matched_ranges[0]
            finding_refs.append(
                {
                    "finding_id": finding.id,
                    "title": finding.title,
                    "severity": finding.severity,
                    "line_start": primary_start,
                    "line_end": primary_end,
                }
            )
            for r_start, r_end in matched_ranges:
                highlighted_lines.update(range(r_start, min(r_end, r_start + 500) + 1))

    total_lines = len(all_lines)
    requested_end = end if end is not None else start + 199
    clamped_end = min(requested_end, start + MAX_SOURCE_PREVIEW_LINES - 1)
    effective_end = min(total_lines, clamped_end) if total_lines > 0 else 0

    lines_payload = [
        {
            "line_no": line_no,
            "text": all_lines[line_no - 1],
            "highlighted": line_no in highlighted_lines,
        }
        for line_no in range(start, effective_end + 1)
        if 1 <= line_no <= total_lines
    ]

    return {
        "file_path": normalized_path,
        "language": detect_source_language(normalized_path),
        "total_lines": total_lines,
        "start_line": start,
        "end_line": effective_end,
        "lines": lines_payload,
        "finding_refs": finding_refs,
    }


@router.post("/{task_id}/copilot/ask", response_model=CopilotAskResponse)
async def copilot_ask(
    task_id: str,
    payload: CopilotAskRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """Ask the grounded Audit Copilot a question with optional sandbox and HardGate promotion."""
    task, project = await _get_authorized_task(
        db,
        task_id,
        current_user,
        permissions=(ProjectPermission.SCAN, ProjectPermission.TRIAGE),
        detail="无权使用此任务的 Copilot 研判功能",
    )
    if payload.file_path:
        try:
            normalize_repo_rel_path(payload.file_path)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
    if (
        payload.line_start is not None
        and payload.line_end is not None
        and payload.line_end < payload.line_start
    ):
        raise HTTPException(status_code=400, detail="line_end 必须大于或等于 line_start")

    llm_service = await build_copilot_llm_service(db, user_id=current_user.id, task=task)

    async with open_project_workspace(db, project, current_user, task=task) as workspace_root:
        try:
            return await ask_copilot(
                db,
                task=task,
                workspace_root=workspace_root,
                llm_service=llm_service,
                question=payload.question,
                finding_id=payload.finding_id,
                file_path=payload.file_path,
                line_start=payload.line_start,
                line_end=payload.line_end,
                allow_sandbox=payload.allow_sandbox,
                promote_findings=payload.promote_findings,
                thread_id=payload.thread_id,
            )
        except CopilotUnavailableError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from None
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=f"文件不存在: {exc}") from None


@router.get("/{task_id}/copilot/history", response_model=CopilotHistoryResponse)
async def copilot_history(
    task_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """Return persisted Audit Copilot conversation history for a task."""
    task, _ = await _get_authorized_task(
        db, task_id, current_user, permissions=(ProjectPermission.VIEW,)
    )
    return get_copilot_history(task)


@router.post("/{task_id}/findings/{finding_id}/variant-sweep", response_model=VariantSweepResponse)
async def finding_variant_sweep(
    task_id: str,
    finding_id: str,
    payload: VariantSweepRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """Sweep the current repository and optionally authorized sibling projects for variant bugs."""
    task, project = await _get_authorized_task(
        db,
        task_id,
        current_user,
        permissions=(ProjectPermission.VIEW, ProjectPermission.SCAN),
        detail="无权对此任务执行变体狩猎",
    )
    finding = await _get_task_finding(db, task_id, finding_id)

    try:
        pattern_used, is_ast_grep = derive_variant_pattern(finding, payload.custom_pattern)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    all_matches: list[VariantMatch] = []
    engine_used: Literal["ast_grep", "regex_index"] = "regex_index"

    async with open_project_workspace(db, project, current_user, task=task) as workspace_root:
        engine_name, primary_matches = await asyncio.to_thread(
            sweep_workspace_variants,
            workspace_root,
            pattern=pattern_used,
            is_ast_grep_pattern=is_ast_grep,
            project_id=project.id,
            project_name=project.name,
            origin_project_id=project.id,
            origin_file_path=finding.file_path,
            origin_line_start=finding.line_start,
            origin_line_end=finding.line_end,
            max_matches=payload.max_matches,
        )
        engine_used = "ast_grep" if engine_name == "ast_grep" else "regex_index"
        all_matches.extend(primary_matches)

    if payload.include_sibling_projects:
        sibling_rows = list(
            (
                await db.execute(
                    select(Project)
                    .where(
                        accessible_projects_filter(current_user),
                        Project.id != project.id,
                        Project.is_active.is_(True),
                    )
                    .order_by(Project.updated_at.desc(), Project.id.asc())
                    .limit(MAX_SIBLING_PROJECTS)
                )
            )
            .scalars()
            .all()
        )
        for sibling in sibling_rows:
            sib_role = await get_project_effective_role(db, sibling, current_user)
            if not has_project_permission(sib_role, ProjectPermission.VIEW):
                continue
            try:
                async with open_project_workspace(db, sibling, current_user) as sib_root:
                    _, sib_matches = await asyncio.to_thread(
                        sweep_workspace_variants,
                        sib_root,
                        pattern=pattern_used,
                        is_ast_grep_pattern=is_ast_grep,
                        project_id=sibling.id,
                        project_name=sibling.name,
                        origin_project_id=project.id,
                        origin_file_path=finding.file_path,
                        origin_line_start=finding.line_start,
                        origin_line_end=finding.line_end,
                        max_matches=payload.max_matches,
                    )
                    all_matches.extend(sib_matches)
            except HTTPException:
                # Skip sibling projects without uploaded ZIP or inaccessible repository cleanly.
                continue

    all_matches.sort(
        key=lambda m: (
            -m.score,
            m.project_id != project.id,
            m.file_path,
            m.line_start,
        )
    )
    return {
        "pattern_used": pattern_used,
        "engine": engine_used,
        "matches": [m.to_dict() for m in all_matches[: payload.max_matches]],
        "promoted_count": 0,
    }


@router.post("/{task_id}/findings/{finding_id}/replay")
async def replay_finding_poc(
    task_id: str,
    finding_id: str,
    payload: FindingReplayRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Replay a finding's PoC in an isolated `--network none` sandbox or against an authorized HTTP target."""
    task, project = await _get_authorized_task(
        db,
        task_id,
        current_user,
        permissions=(ProjectPermission.SCAN, ProjectPermission.TRIAGE),
        detail="无权执行漏洞重放验证",
    )
    finding = await _get_task_finding(db, task_id, finding_id)
    ip_address = _client_ip(request)

    if payload.mode == "sandbox":
        script = (payload.script_content or "").strip()
        if not script:
            candidate_poc = (finding.poc_code or "").strip()
            if candidate_poc and classify_poc_format(candidate_poc) == "script":
                script = candidate_poc
            else:
                raise HTTPException(
                    status_code=400,
                    detail="请提供可执行的 script_content（静态 curl/HTTP 模板不能直接作为沙箱脚本运行）",
                )

        async with open_project_workspace(db, project, current_user, task=task) as workspace_root:
            try:
                result = await replay_in_sandbox(
                    workspace_root,
                    task_id=task.id,
                    finding_id=finding.id,
                    script_content=script,
                    script_language=payload.script_language,
                    timeout_seconds=DEFAULT_SANDBOX_TIMEOUT_SECONDS,
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from None
            except (docker.errors.DockerException, OSError) as exc:
                raise HTTPException(
                    status_code=503,
                    detail=f"Docker 沙箱不可用: {redact_secrets(str(exc))[:200]}",
                ) from None

        await record_audit_event(
            db,
            action="finding.replay_sandbox",
            resource_type="agent_finding",
            resource_id=finding.id,
            actor=current_user,
            status="success" if result["ok"] else "failure",
            ip_address=ip_address,
            summary=f"Sandbox replay for finding {finding.id[:8]} exited with {result['exit_code']}",
            details={
                "task_id": task.id,
                "project_id": project.id,
                "finding_id": finding.id,
                "script_language": payload.script_language,
                "exit_code": result["exit_code"],
                "elapsed_ms": result["elapsed_ms"],
                "network_mode": (result.get("sandbox_provenance") or {}).get("network_mode"),
            },
            commit=True,
        )
        return result

    try:
        cleaned_method, cleaned_url, cleaned_headers = validate_http_replay_request(
            payload.method, payload.url, payload.headers
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    allow_private_target = is_system_admin(current_user) or is_private_staging_env_allowed()
    try:
        await asyncio.to_thread(
            _validate_and_resolve_replay_url_sync,
            cleaned_url,
            allow_private=allow_private_target,
            resolve_dns=_http_replay_transport is None,
        )
    except _ReplaySSRFBlockedError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    redacted_headers = redact_http_headers(cleaned_headers)
    safe_url = redact_secrets(cleaned_url)
    await record_audit_event(
        db,
        action="finding.replay_http_target",
        resource_type="agent_finding",
        resource_id=finding.id,
        actor=current_user,
        status="success",
        ip_address=ip_address,
        summary=f"Authorized HTTP target replay {cleaned_method} {safe_url}",
        details={
            "task_id": task.id,
            "project_id": project.id,
            "finding_id": finding.id,
            "method": cleaned_method,
            "url": safe_url,
            "headers": redacted_headers,
            "follow_redirects": bool(payload.follow_redirects),
            "has_body": payload.body is not None,
            "body_bytes": len(payload.body.encode("utf-8")) if payload.body is not None else 0,
            "has_baseline_body": payload.baseline_body is not None,
        },
        commit=True,
    )

    transport = _PinnedReplayTransport(
        allow_private=allow_private_target,
        inner=_http_replay_transport,
    )
    try:
        result = await replay_http_target(
            method=cleaned_method,
            url=cleaned_url,
            headers=cleaned_headers,
            body=payload.body,
            baseline_body=payload.baseline_body,
            follow_redirects=payload.follow_redirects,
            timeout_seconds=DEFAULT_HTTP_TIMEOUT_SECONDS,
            transport=transport,
        )
    except _ReplaySSRFBlockedError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail=f"HTTP 目标请求失败: {redact_secrets(str(exc))[:200]}",
        ) from None
    finally:
        await transport.aclose()

    result["headers"] = redact_http_headers(result.get("headers") or {})
    if isinstance(result.get("body"), str):
        result["body"] = redact_secrets(result["body"])
    if isinstance(result.get("diff"), str):
        result["diff"] = redact_secrets(result["diff"])
    return result


@router.post(
    "/{task_id}/findings/{finding_id}/regression-pack", response_model=RegressionPackResponse
)
async def generate_finding_regression_pack(
    task_id: str,
    finding_id: str,
    payload: RegressionPackRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """Generate a grounded regression test, unified fix_diff, PR markdown, and optional Dual-Proof."""
    task, project = await _get_authorized_task(
        db,
        task_id,
        current_user,
        permissions=(ProjectPermission.SCAN, ProjectPermission.TRIAGE),
        detail="无权生成漏洞回归补丁包",
    )
    finding = await _get_task_finding(db, task_id, finding_id)

    try:
        async with open_project_workspace(db, project, current_user, task=task) as workspace_root:
            return await build_regression_pack(
                finding,
                workspace_root,
                verify_in_sandbox=payload.verify_in_sandbox,
            )
    except HTTPException:
        if payload.verify_in_sandbox:
            raise
        return await build_regression_pack(
            finding,
            None,
            verify_in_sandbox=False,
        )
