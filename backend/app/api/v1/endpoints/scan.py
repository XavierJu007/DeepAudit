import asyncio
import inspect
import json
import os
import re
import shutil
import tempfile
import zipfile
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    UploadFile,
)
from pydantic import BaseModel, ConfigDict
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.api import deps
from app.core.config import settings
from app.core.encryption import SENSITIVE_LLM_FIELDS, SENSITIVE_OTHER_FIELDS, decrypt_config
from app.core.permissions import (
    ProjectPermission,
    require_project_permission,
    user_has_project_permission_by_id,
)
from app.db.session import AsyncSessionLocal, get_db
from app.models.analysis import InstantAnalysis
from app.models.audit import AuditTask
from app.models.audit_rule import AuditRuleSet
from app.models.project import Project
from app.models.prompt_template import PromptTemplate
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.archive import MAX_ARCHIVE_BYTES, ArchiveError, extract_zip
from app.services.audit_engine.workspace_loader import _strip_untrusted_git_metadata
from app.services.llm.allowlist_store import load_runtime_allowed_endpoints
from app.services.llm.service import LLMService
from app.services.llm.types import sanitized_llm_detail
from app.services.scanner import (
    ScanInputError,
    analyze_scan_file,
    get_analysis_config,
    is_text_file,
    record_scan_failure,
    run_file_scan,
    should_exclude,
    task_control,
)
from app.services.zip_storage import is_valid_project_id, load_project_zip, save_project_zip
from app.utils.async_utils import prepare_in_thread

router = APIRouter()


def _extract_llm_secrets(user_config: dict[str, Any]) -> list[str]:
    llm_cfg = user_config.get("llmConfig") if isinstance(user_config, dict) else None
    if not isinstance(llm_cfg, dict):
        return []
    secrets: list[str] = []
    for field in SENSITIVE_LLM_FIELDS:
        val = llm_cfg.get(field)
        if isinstance(val, str) and val.strip():
            secrets.append(val)
    return secrets


async def validate_prompt_and_rule_access(
    db: AsyncSession,
    current_user: User,
    *,
    prompt_template_id: str | None = None,
    rule_set_id: str | None = None,
) -> None:
    """Enforce ownership and active status for user-selected prompt templates and rule sets."""
    if prompt_template_id:
        template_id = str(prompt_template_id).strip()
        if template_id:
            template = await db.get(PromptTemplate, template_id)
            if template is None or not template.is_active:
                raise HTTPException(status_code=404, detail="提示词模板不存在或未启用")
            if not template.is_system and template.created_by != current_user.id:
                raise HTTPException(status_code=403, detail="无权使用此提示词模板")
    if rule_set_id:
        rs_id = str(rule_set_id).strip()
        if rs_id:
            rule_set = await db.get(AuditRuleSet, rs_id)
            if rule_set is None or not rule_set.is_active:
                raise HTTPException(status_code=404, detail="审计规则集不存在或未启用")
            if not rule_set.is_system and rule_set.created_by != current_user.id:
                raise HTTPException(status_code=403, detail="无权使用此审计规则集")


def normalize_path(path: str) -> str:
    r"""
    统一路径分隔符为正斜杠，确保跨平台兼容性
    Windows 使用反斜杠 (\)，Unix/Mac 使用正斜杠 (/)
    统一转换为正斜杠以保证一致性
    """
    return path.replace("\\", "/")


def _read_zip_text(path: Path, *, cancel_check: Callable[[], bool]) -> str:
    if cancel_check():
        raise asyncio.CancelledError
    return path.read_text(errors="replace")


def _zip_issue_fields(
    issue: dict[str, Any], _lines: list[str], _line: int | None
) -> dict[str, Any]:
    return {
        "message": issue.get("title", "Issue"),
        "description": issue.get("description"),
        "code_snippet": issue.get("code_snippet"),
        "ai_explanation": json.dumps(issue["xai"]) if issue.get("xai") else None,
    }


async def process_zip_task(
    task_id: str,
    file_path: str,
    db_session_factory: Callable[[], AbstractAsyncContextManager[AsyncSession]],
    user_config: dict[str, Any] | None = None,
) -> None:
    """后台ZIP文件处理任务"""
    async with db_session_factory() as db:
        task = await db.get(AuditTask, task_id, with_for_update=True)
        if not task or task.status != "pending":
            return

        task_control.start_task(task_id)
        extract_dir = None
        try:
            task.status = "running"
            task.started_at = datetime.now(UTC)
            await db.commit()

            # A queued task may outlive its creator's access or the original attachment.
            project = await db.get(Project, task.project_id, with_for_update={"read": True})
            if project is None:
                raise ScanInputError("无权读取此项目的 ZIP 文件")
            allowed, _ = await user_has_project_permission_by_id(
                db, project, task.created_by, ProjectPermission.SCAN
            )
            if not allowed:
                raise ScanInputError("无权读取此项目的 ZIP 文件")
            stored_zip_path = await load_project_zip(project.id, owner_id=project.owner_id)
            if not stored_zip_path:
                raise ScanInputError("项目没有已存储的 ZIP 文件")

            llm_service = LLMService(user_config=user_config or {})
            extract_dir = Path(tempfile.mkdtemp(prefix="deepaudit-zip-"))

            with zipfile.ZipFile(stored_zip_path, "r") as zip_ref:
                await prepare_in_thread(
                    extract_zip,
                    zip_ref,
                    str(extract_dir),
                    cancel_check=lambda: task_control.is_cancelled(task_id),
                )
            await asyncio.to_thread(_strip_untrusted_git_metadata, extract_dir)

            # 获取用户自定义排除模式
            scan_config = (user_config or {}).get("scan_config", {})
            custom_exclude_patterns = scan_config.get("exclude_patterns", [])

            # Find files
            files_to_scan = []
            for root, dirs, files in os.walk(extract_dir):
                # 排除常见非代码目录
                dirs[:] = [
                    d
                    for d in dirs
                    if d not in ["node_modules", "__pycache__", ".git", "dist", "build", "vendor"]
                ]

                for file in files:
                    full_path = Path(root) / file
                    # 统一使用正斜杠，确保跨平台兼容性
                    rel_path = normalize_path(str(full_path.relative_to(extract_dir)))

                    # 检查文件类型和排除规则（包含用户自定义排除模式）
                    if is_text_file(rel_path) and not should_exclude(
                        rel_path, custom_exclude_patterns
                    ):
                        try:
                            if full_path.stat().st_size <= settings.MAX_FILE_SIZE_BYTES:
                                files_to_scan.append({"path": rel_path, "source": full_path})
                        except Exception:
                            pass

            # 获取分析配置（优先使用用户配置）
            analysis_config = get_analysis_config(user_config)
            max_analyze_files = analysis_config["max_analyze_files"]

            # 限制文件数量
            # 如果指定了特定文件，则只分析这些文件
            target_files = scan_config.get("file_paths", [])
            if target_files:
                # 统一目标文件路径的分隔符，确保匹配一致性
                normalized_targets = {normalize_path(p) for p in target_files}
                print(f"🎯 ZIP任务: 指定分析 {len(normalized_targets)} 个文件")
                files_to_scan = [f for f in files_to_scan if f["path"] in normalized_targets]
            elif max_analyze_files > 0:
                files_to_scan = files_to_scan[:max_analyze_files]

            if not files_to_scan:
                raise ScanInputError("压缩包中没有符合扫描条件的文件")
            task.total_files = len(files_to_scan)
            await db.commit()

            async def load_content(file_info: dict[str, Any]) -> str:
                content: str = await prepare_in_thread(_read_zip_text, file_info["source"])
                return content

            await run_file_scan(
                db,
                task,
                files_to_scan,
                analysis_config,
                llm_service,
                scan_config,
                load_content=load_content,
                analyze_file=analyze_scan_file,
                issue_fields=_zip_issue_fields,
                repo_root=extract_dir,
            )

        except asyncio.CancelledError:
            if not task_control.is_cancelled(task_id):
                raise
        except Exception as e:
            print(f"❌ ZIP扫描失败: {e}")
            await db.rollback()
            await db.refresh(task, with_for_update=True)
            if task.status == "cancelled" or task_control.is_cancelled(task_id):
                return
            record_scan_failure(
                task,
                str(e)
                if isinstance(e, (ArchiveError, ScanInputError))
                else f"ZIP 扫描中止（{type(e).__name__}）",
            )
            task.status = "failed"
            task.completed_at = datetime.now(UTC)
            await db.commit()
        finally:
            task_control.cleanup_task(task_id)
            # Cleanup - 只清理解压目录，不删除源ZIP文件（已持久化存储）
            if extract_dir is not None and extract_dir.exists():
                shutil.rmtree(extract_dir)


@router.post("/upload-zip")
async def scan_zip(
    background_tasks: BackgroundTasks,
    project_id: str = Form(...),
    file: UploadFile = File(...),
    scan_config: str | None = Form(None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Upload and scan a ZIP file.
    上传ZIP文件并启动扫描，同时将ZIP文件保存到持久化存储
    """
    if not is_valid_project_id(project_id):
        raise HTTPException(status_code=400, detail="无效的项目 ID")
    project, _ = await require_project_permission(
        db,
        project_id,
        current_user,
        ProjectPermission.MANAGE_SOURCE,
        for_update=True,
        detail="无权操作此项目",
    )

    # Validate file
    filename = file.filename or ""
    if not filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="请上传ZIP格式文件")

    # Parse & validate scan_config before saving/creating DB rows
    parsed_scan_config: dict[str, Any] = {}
    if scan_config:
        try:
            loaded = json.loads(scan_config)
        except json.JSONDecodeError:
            loaded = {}
        if not isinstance(loaded, dict):
            raise HTTPException(status_code=400, detail="无效的 scan_config 格式，必须为 JSON 对象")
        parsed_scan_config = loaded

    await validate_prompt_and_rule_access(
        db,
        current_user,
        prompt_template_id=parsed_scan_config.get("prompt_template_id"),
        rule_set_id=parsed_scan_config.get("rule_set_id"),
    )

    with tempfile.TemporaryDirectory(prefix="deepaudit-upload-") as upload_dir:
        upload_path = Path(upload_dir) / "upload.zip"
        received = 0
        with upload_path.open("wb") as buffer:
            while chunk := await file.read(64 * 1024):
                received += len(chunk)
                if received > MAX_ARCHIVE_BYTES:
                    raise HTTPException(status_code=400, detail="文件大小不能超过500MB")
                buffer.write(chunk)
        await save_project_zip(
            project_id, str(upload_path), filename, owner_id=project.owner_id
        )

    stored_zip_path = await load_project_zip(project_id, owner_id=project.owner_id)
    if stored_zip_path is None:
        raise HTTPException(status_code=500, detail="无法读取已保存的ZIP文件")

    # Create Task
    task = AuditTask(
        project_id=project_id,
        created_by=current_user.id,
        task_type="zip_upload",
        status="pending",
        scan_config=json.dumps(parsed_scan_config, ensure_ascii=False),
    )
    db.add(task)
    await db.commit()
    await db.refresh(task)

    # 获取用户配置
    user_config = await get_user_config_dict(db, current_user.id)

    # 将扫描配置注入到 user_config 中（包括规则集、提示词模板和排除模式）
    if parsed_scan_config:
        user_config["scan_config"] = {
            "file_paths": parsed_scan_config.get("file_paths", []),
            "exclude_patterns": parsed_scan_config.get("exclude_patterns", []),
            "rule_set_id": parsed_scan_config.get("rule_set_id"),
            "prompt_template_id": parsed_scan_config.get("prompt_template_id"),
        }

    # Trigger Background Task - 使用持久化存储的文件路径
    background_tasks.add_task(
        process_zip_task, task.id, stored_zip_path, AsyncSessionLocal, user_config
    )

    return {"task_id": task.id, "status": "queued"}


class ScanRequest(BaseModel):
    file_paths: list[str] | None = None
    full_scan: bool = True
    exclude_patterns: list[str] | None = None
    rule_set_id: str | None = None
    prompt_template_id: str | None = None


@router.post("/scan-stored-zip")
async def scan_stored_zip(
    project_id: str,
    background_tasks: BackgroundTasks,
    scan_request: ScanRequest | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    使用已存储的ZIP文件启动扫描（无需重新上传）
    """
    project, _ = await require_project_permission(
        db, project_id, current_user, ProjectPermission.SCAN, detail="无权操作此项目"
    )

    # 检查是否有存储的ZIP文件
    stored_zip_path = await load_project_zip(project_id, owner_id=project.owner_id)
    if not stored_zip_path:
        raise HTTPException(status_code=400, detail="项目没有已存储的ZIP文件，请先上传")

    if scan_request:
        await validate_prompt_and_rule_access(
            db,
            current_user,
            prompt_template_id=scan_request.prompt_template_id,
            rule_set_id=scan_request.rule_set_id,
        )

    # Create Task
    task = AuditTask(
        project_id=project_id,
        created_by=current_user.id,
        task_type="zip_upload",
        status="pending",
        scan_config=json.dumps(scan_request.model_dump()) if scan_request else "{}",
    )
    db.add(task)
    await db.commit()
    await db.refresh(task)

    # 获取用户配置
    user_config = await get_user_config_dict(db, current_user.id)

    # 将扫描配置注入到 user_config 中（包括规则集、提示词模板和排除模式）
    if scan_request:
        user_config["scan_config"] = {
            "file_paths": scan_request.file_paths or [],
            "exclude_patterns": scan_request.exclude_patterns or [],
            "rule_set_id": scan_request.rule_set_id,
            "prompt_template_id": scan_request.prompt_template_id,
        }

    # Trigger Background Task
    background_tasks.add_task(
        process_zip_task, task.id, stored_zip_path, AsyncSessionLocal, user_config
    )

    return {"task_id": task.id, "status": "queued"}


class InstantAnalysisRequest(BaseModel):
    code: str
    language: str
    prompt_template_id: str | None = None
    audit_domain: Literal["security", "quality", "performance", "all"] = "security"


_INSTANT_LANG_SPECS: dict[str, tuple[str, str]] = {
    "python": ("snippet.py", "python"),
    "py": ("snippet.py", "python"),
    "javascript": ("snippet.js", "javascript"),
    "js": ("snippet.js", "javascript"),
    "jsx": ("snippet.jsx", "javascript"),
    "mjs": ("snippet.mjs", "javascript"),
    "cjs": ("snippet.cjs", "javascript"),
    "typescript": ("snippet.ts", "typescript"),
    "ts": ("snippet.ts", "typescript"),
    "tsx": ("snippet.tsx", "typescript"),
    "java": ("Snippet.java", "java"),
    "kotlin": ("Snippet.kt", "kotlin"),
    "kt": ("Snippet.kt", "kotlin"),
    "go": ("snippet.go", "go"),
    "golang": ("snippet.go", "go"),
    "php": ("snippet.php", "php"),
}

_INSTANT_DOMAIN_GUIDANCE: dict[str, str] = {
    "security": "Focus on security vulnerabilities (injection, auth, SSRF, deserialization, secrets, access control).",
    "quality": "Focus on code quality and maintainability (complexity, nesting, clones, swallowed exceptions, unclosed resources, structure).",
    "performance": "Focus on performance bottlenecks (N+1 queries, blocking I/O in async, regex/ReDoS, unbounded queries, lock contention, algorithmic complexity).",
    "all": "Cover security vulnerabilities, code quality/maintainability issues, and performance bottlenecks.",
}

_MAX_GUIDANCE_FINDINGS = 15


def _resolve_instant_language(language: str) -> tuple[str, str]:
    norm = (language or "").strip().lower()
    return _INSTANT_LANG_SPECS.get(norm, ("snippet.txt", norm))


def _normalize_deterministic_finding(
    item: dict[str, Any], *, issue_domain: str, engine: str
) -> dict[str, Any]:
    line_start = int(item.get("line_start") or item.get("line") or 1)
    line_end = int(item.get("line_end") or line_start)
    description = str(item.get("summary") or item.get("description") or "")
    out: dict[str, Any] = {
        "rule_id": item.get("rule_id") or item.get("pattern_id") or "",
        "issue_domain": issue_domain,
        "category": item.get("category") or "",
        "severity": str(item.get("severity") or "medium").lower(),
        "title": item.get("title") or "",
        "title_zh": item.get("title_zh") or item.get("title") or "",
        "description": description,
        "file_path": item.get("file_path") or "",
        "line": line_start,
        "line_start": line_start,
        "line_end": max(line_start, line_end),
        "remediation": item.get("remediation") or "",
        "engine": engine,
    }
    if item.get("cwe_id"):
        out["cwe_id"] = item["cwe_id"]
    if item.get("snippet"):
        out["code_snippet"] = item["snippet"]
    if item.get("symbol_name"):
        out["symbol_name"] = item["symbol_name"]
    if item.get("vulnerability_type"):
        out["vulnerability_type"] = item["vulnerability_type"]
    if item.get("domain_metrics"):
        out["domain_metrics"] = item["domain_metrics"]
    return out


def _run_deterministic_instant_analysis(
    code: str, language: str, audit_domain: str
) -> list[dict[str, Any]]:
    if not code or not code.strip():
        return []
    filename, semantic_lang = _resolve_instant_language(language)
    findings: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="shadowlens-instant-") as tmpdir:
        tmp_root = Path(tmpdir)
        (tmp_root / filename).write_text(code, encoding="utf-8")

        if audit_domain in {"security", "all"}:
            from app.services.audit_engine.vuln_db.semantic_rules import scan_semantic_rules

            for hit in scan_semantic_rules(filename, code, semantic_lang, skip_tests=False):
                findings.append(
                    _normalize_deterministic_finding(
                        hit, issue_domain="security", engine="semantic"
                    )
                )

        if audit_domain in {"quality", "all"}:
            from app.services.audit_engine.quality_analyzer import analyze_code_quality

            qual = analyze_code_quality(tmp_root, max_files=1)
            for hit in qual.get("findings") or ():
                findings.append(
                    _normalize_deterministic_finding(
                        hit, issue_domain="quality", engine="quality_ast"
                    )
                )

        if audit_domain in {"performance", "all"}:
            from app.services.audit_engine.performance_analyzer import analyze_performance_hotspots

            perf = analyze_performance_hotspots(tmp_root, max_files=1)
            for hit in perf.get("findings") or ():
                findings.append(
                    _normalize_deterministic_finding(
                        hit, issue_domain="performance", engine="performance_ast"
                    )
                )

    return findings


def _build_instant_guidance_context(
    audit_domain: str, deterministic_findings: list[dict[str, Any]]
) -> str:
    lines = [
        f"Audit Domain: {audit_domain}",
        _INSTANT_DOMAIN_GUIDANCE.get(audit_domain, _INSTANT_DOMAIN_GUIDANCE["security"]),
    ]
    if deterministic_findings:
        lines.append(
            f"Deterministic AST/Semantic Pre-Analysis Findings ({len(deterministic_findings)} total):"
        )
        for item in deterministic_findings[:_MAX_GUIDANCE_FINDINGS]:
            summary = item["description"].replace("\n", " ")[:140]
            lines.append(
                f"- [{item['issue_domain']}|{item['severity']}|{item['rule_id']}] "
                f"L{item['line_start']}: {item['title']} — {summary}"
            )
        lines.append(
            "Verify, contextualize, and expand on these findings without dropping valid issues or reporting false positives."
        )
    return "\n".join(lines)


class InstantAnalysisResponse(BaseModel):
    id: str
    user_id: str
    language: str
    issues_count: int
    quality_score: float
    analysis_time: float
    analysis_result: str  # JSON字符串，包含完整的分析结果
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


async def get_user_config_dict(db: AsyncSession, user_id: str) -> dict:
    """获取用户配置字典（包含解密敏感字段）"""
    await load_runtime_allowed_endpoints(db)
    result = await db.execute(select(UserConfig).where(UserConfig.user_id == user_id))
    config = result.scalar_one_or_none()
    if not config:
        return {}

    # 解析配置
    llm_config = json.loads(config.llm_config) if config.llm_config else {}
    other_config = json.loads(config.other_config) if config.other_config else {}

    # 解密敏感字段
    llm_config = decrypt_config(llm_config, SENSITIVE_LLM_FIELDS)
    other_config = decrypt_config(other_config, SENSITIVE_OTHER_FIELDS)

    return {
        "llmConfig": llm_config,
        "otherConfig": other_config,
    }


@router.post("/instant")
async def instant_analysis(
    req: InstantAnalysisRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Perform instant code analysis.
    """
    await validate_prompt_and_rule_access(
        db,
        current_user,
        prompt_template_id=req.prompt_template_id,
    )

    # 获取用户配置
    user_config = await get_user_config_dict(db, current_user.id)

    # 创建使用用户配置的LLM服务实例
    llm_service = LLMService(user_config=user_config)

    start_time = datetime.now(UTC)

    deterministic_findings = await asyncio.to_thread(
        _run_deterministic_instant_analysis, req.code, req.language, req.audit_domain
    )
    guidance_context = _build_instant_guidance_context(req.audit_domain, deterministic_findings)

    try:
        # 如果指定了提示词模板，使用自定义分析
        # 统一使用 analyze_code_with_rules，会自动使用默认模板
        result = await llm_service.analyze_code_with_rules(
            req.code,
            req.language,
            prompt_template_id=req.prompt_template_id,
            db_session=db,
            use_default_template=True,  # 没有指定模板时使用数据库中的默认模板
            cross_file_context=guidance_context,
        )
    except Exception as e:
        # 分析失败，返回脱敏后的错误信息（保持既有错误契约，不掩盖鉴权/配置/LLM 故障）
        safe_msg = sanitized_llm_detail(str(e), *_extract_llm_secrets(user_config))
        raise HTTPException(status_code=500, detail=f"代码分析失败: {safe_msg}") from e

    end_time = datetime.now(UTC)
    duration = (end_time - start_time).total_seconds()

    enriched_result = {
        **result,
        "audit_domain": req.audit_domain,
        "deterministic_findings": deterministic_findings,
    }

    # Save record
    analysis = InstantAnalysis(
        user_id=current_user.id,
        language=req.language,
        code_content="",  # Do not persist code for privacy
        analysis_result=json.dumps(enriched_result),
        issues_count=len(result.get("issues", [])) + len(deterministic_findings),
        quality_score=result.get("quality_score", 0),
        analysis_time=duration,
    )
    db.add(analysis)
    await db.commit()
    await db.refresh(analysis)

    # Return result with analysis ID for export functionality
    return {**enriched_result, "analysis_id": analysis.id, "analysis_time": duration}


@router.get("/instant/history", response_model=list[InstantAnalysisResponse])
async def get_instant_analysis_history(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
    limit: int = Query(20, ge=1, le=200),
) -> Any:
    """
    Get user's instant analysis history.
    """
    result = await db.execute(
        select(InstantAnalysis)
        .where(InstantAnalysis.user_id == current_user.id)
        .order_by(InstantAnalysis.created_at.desc())
        .limit(limit)
    )
    return result.scalars().all()


@router.delete("/instant/history/{analysis_id}")
async def delete_instant_analysis(
    analysis_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Delete a specific instant analysis record.
    """
    result = await db.execute(
        select(InstantAnalysis)
        .where(InstantAnalysis.id == analysis_id)
        .where(InstantAnalysis.user_id == current_user.id)
    )
    analysis = result.scalar_one_or_none()

    if not analysis:
        raise HTTPException(status_code=404, detail="分析记录不存在")

    await db.delete(analysis)
    await db.commit()

    return {"message": "删除成功"}


@router.delete("/instant/history")
async def delete_all_instant_analyses(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Delete all instant analysis records for current user.
    """
    from sqlalchemy import delete

    await db.execute(delete(InstantAnalysis).where(InstantAnalysis.user_id == current_user.id))
    await db.commit()

    return {"message": "已清空所有历史记录"}


@router.get("/instant/history/{analysis_id}/report/pdf")
async def export_instant_report_pdf(
    analysis_id: str,
    locale: str = "zh",
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Export instant analysis report as PDF by analysis ID.
    """
    from fastapi.responses import Response

    from app.services.report_generator import ReportGenerator

    # 获取即时分析记录
    result = await db.execute(
        select(InstantAnalysis)
        .where(InstantAnalysis.id == analysis_id)
        .where(InstantAnalysis.user_id == current_user.id)
    )
    analysis = result.scalar_one_or_none()

    if not analysis:
        raise HTTPException(status_code=404, detail="分析记录不存在")

    # 解析分析结果
    try:
        analysis_result = json.loads(analysis.analysis_result) if analysis.analysis_result else {}
    except json.JSONDecodeError:
        analysis_result = {}

    # 生成 PDF（兼容并行分支中尚未合并的 audit_domain 参数）
    pdf_kwargs: dict[str, Any] = {"locale": locale}
    if "audit_domain" in inspect.signature(ReportGenerator.generate_instant_report).parameters:
        pdf_kwargs["audit_domain"] = analysis_result.get("audit_domain") or "security"
    pdf_bytes = ReportGenerator.generate_instant_report(
        analysis_result, analysis.language, analysis.analysis_time, **pdf_kwargs
    )

    # 返回 PDF 文件（对 language 与 id 做安全净化，防止 Content-Disposition 注入或编码崩溃）
    safe_lang = (
        re.sub(r"[^A-Za-z0-9_.-]+", "_", (analysis.language or "unknown").strip()).strip("._")[:32]
        or "unknown"
    )
    safe_id = (
        re.sub(r"[^A-Za-z0-9_.-]+", "_", (analysis.id or "")[:8]).strip("._") or "report"
    )
    filename = f"instant-analysis-{safe_lang}-{safe_id}.pdf"
    encoded_filename = quote(filename, safe="")
    disposition = (
        f'attachment; filename="{filename}"'
        if encoded_filename == filename
        else f"attachment; filename*=UTF-8''{encoded_filename}"
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": disposition},
    )
