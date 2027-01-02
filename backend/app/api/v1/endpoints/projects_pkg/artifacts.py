"""Project route-matrix, code-stats, and CycloneDX SBOM export handlers."""

from __future__ import annotations

import asyncio
import uuid
import zipfile
from pathlib import Path
from typing import Any, cast

from fastapi import Depends, HTTPException
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.api import deps
from app.core.permissions import ProjectPermission, require_project_permission
from app.db.session import get_db
from app.models.agent_task import AgentTask
from app.models.user import User
from app.services.audit_engine.route_matrix import (
    empty_route_matrix,
    extract_route_matrix,
    extract_route_matrix_from_zip,
)
from app.services.audit_engine.workspace_loader import cleanup_workspace, load_project_workspace
from app.services.code_stats import compute_code_stats_from_zip
from app.services.sbom_service import (
    build_empty_cyclonedx_sbom,
    generate_cyclonedx_sbom,
    safe_sbom_filename,
)
from app.services.zip_storage import open_project_zip
from app.utils.redaction import redact_secrets

from . import _pj_attr
from .schemas import (
    _load_user_other_config,
    _repo_workspace_credentials,
    _require_git_url,
)


async def get_project_route_matrix(
    id: str,
    branch: str | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """Extract deterministic Route x Authz matrix for a ZIP or repository project."""
    project, _ = await _pj_attr("require_project_permission", require_project_permission)(
        db, id, current_user, ProjectPermission.VIEW, detail="无权查看此项目"
    )

    asyncio_mod = _pj_attr("asyncio", asyncio)
    redact_fn = _pj_attr("redact_secrets", redact_secrets)
    empty_matrix_fn = _pj_attr("empty_route_matrix", empty_route_matrix)

    if project.source_type == "zip":
        open_zip_fn = _pj_attr("open_project_zip", open_project_zip)
        extract_zip_matrix_fn = _pj_attr(
            "extract_route_matrix_from_zip", extract_route_matrix_from_zip
        )
        try:
            async with open_zip_fn(id, project.owner_id) as archive:
                matrix = await asyncio_mod.to_thread(extract_zip_matrix_fn, archive)
        except FileNotFoundError:
            matrix = empty_matrix_fn()
        except (ValueError, zipfile.BadZipFile) as exc:
            raise HTTPException(
                status_code=400,
                detail=f"ZIP 文件无效或包含不安全内容: {redact_fn(str(exc))[:160]}",
            ) from None
        except Exception as exc:
            print(f"Error extracting route matrix from zip: {redact_fn(str(exc))}")
            raise HTTPException(status_code=500, detail="无法提取项目路由矩阵") from None
        return {"project_id": id, "source_type": project.source_type, **matrix}

    if project.source_type == "repository":
        if not project.repository_url:
            return {
                "project_id": id,
                "source_type": project.source_type,
                **empty_matrix_fn(),
            }
        await _pj_attr("_require_git_url", _require_git_url)(
            project.repository_url, project.repository_type
        )

        other_config = await _load_user_other_config(db, current_user.id)
        loader_creds = _repo_workspace_credentials(project, current_user, other_config)
        workspace_id = f"route-matrix-{_pj_attr('uuid', uuid).uuid4().hex}"
        load_ws_fn = _pj_attr("load_project_workspace", load_project_workspace)
        cleanup_ws_fn = _pj_attr("cleanup_workspace", cleanup_workspace)
        extract_matrix_fn = _pj_attr("extract_route_matrix", extract_route_matrix)
        try:
            workspace_path = await load_ws_fn(
                project,
                workspace_id,
                branch_name=branch,
                workspace_id=workspace_id,
                **loader_creds,
            )
            workspace_dir = (
                workspace_path[0] if isinstance(workspace_path, tuple) else workspace_path
            )
            matrix = await asyncio_mod.to_thread(extract_matrix_fn, Path(workspace_dir))
        except HTTPException:
            raise
        except RuntimeError as exc:
            detail = redact_fn(str(exc)).replace(workspace_id, "<workspace>")[:200]
            if "/tmp/" in detail:
                detail = "无法拉取仓库以提取路由矩阵"
            raise HTTPException(status_code=502, detail=detail) from None
        except Exception as exc:
            print(f"Error extracting route matrix from repository: {redact_fn(str(exc))}")
            raise HTTPException(status_code=502, detail="无法拉取仓库以提取路由矩阵") from None
        finally:
            await asyncio_mod.to_thread(cleanup_ws_fn, workspace_id)

        return {"project_id": id, "source_type": project.source_type, **matrix}

    return {"project_id": id, "source_type": project.source_type, **empty_matrix_fn()}


def _extract_task_code_stats(attack_surface_summary: Any, repo_stats: Any) -> dict[str, Any] | None:
    """Extract cached code volume stats from task summary or repo stats payloads."""
    for container in (attack_surface_summary, repo_stats):
        if not isinstance(container, dict):
            continue
        cs = container.get("code_stats")
        if isinstance(cs, dict) and cs and cs.get("available") is not False:
            return {"available": True, **cs}
    return None


async def get_project_code_stats(
    id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """Return deterministic code volume (LOC) statistics for a project."""
    project, _ = await _pj_attr("require_project_permission", require_project_permission)(
        db, id, current_user, ProjectPermission.VIEW, detail="无权查看此项目"
    )

    asyncio_mod = _pj_attr("asyncio", asyncio)
    redact_fn = _pj_attr("redact_secrets", redact_secrets)

    if project.source_type == "zip":
        open_zip_fn = _pj_attr("open_project_zip", open_project_zip)
        compute_stats_fn = _pj_attr("compute_code_stats_from_zip", compute_code_stats_from_zip)
        try:
            async with open_zip_fn(project.id, project.owner_id) as archive:
                return await asyncio_mod.to_thread(
                    compute_stats_fn,
                    archive,
                    cache_key=project.id,
                )
        except FileNotFoundError:
            return {"available": False, "reason": "zip_missing"}
        except (ValueError, zipfile.BadZipFile) as exc:
            raise HTTPException(
                status_code=400,
                detail=f"ZIP 文件无效或包含不安全内容: {redact_fn(str(exc))[:160]}",
            ) from None
        except Exception as exc:
            print(f"Error computing code stats from zip: {redact_fn(str(exc))}")
            raise HTTPException(status_code=500, detail="无法统计项目代码量") from None

    rows = await db.execute(
        select(AgentTask.attack_surface_summary, AgentTask.repo_stats)
        .where(AgentTask.project_id == project.id)
        .order_by(AgentTask.created_at.desc(), AgentTask.id.desc())
        .limit(20)
    )
    extract_fn = _pj_attr("_extract_task_code_stats", _extract_task_code_stats)
    for attack_surface_summary, repo_stats in rows:
        stats = extract_fn(attack_surface_summary, repo_stats)
        if stats is not None:
            return stats
    return {"available": False, "reason": "not_analyzed"}


def _sbom_json_response(bom: dict[str, Any], project_name: str) -> JSONResponse:
    """Wrap a CycloneDX SBOM document in an attachment JSONResponse with count headers."""
    safe_name = _pj_attr("safe_sbom_filename", safe_sbom_filename)(project_name)
    return JSONResponse(
        content=bom,
        media_type="application/vnd.cyclonedx+json",
        headers={
            "Content-Disposition": f'attachment; filename="shadowlens-{safe_name}-sbom.cdx.json"',
            "X-SBOM-Components": str(len(bom.get("components", []))),
            "X-SBOM-Vulnerabilities": str(len(bom.get("vulnerabilities", []))),
        },
    )


async def get_project_sbom(
    id: str,
    branch: str | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> JSONResponse:
    """Export deterministic CycloneDX 1.5 JSON SBOM + VEX for a project."""
    project, _ = await _pj_attr("require_project_permission", require_project_permission)(
        db, id, current_user, ProjectPermission.VIEW, detail="无权查看此项目"
    )

    empty_sbom_fn = _pj_attr("build_empty_cyclonedx_sbom", build_empty_cyclonedx_sbom)
    sbom_resp_fn = _pj_attr("_sbom_json_response", _sbom_json_response)

    if project.source_type not in {"zip", "repository"}:
        return cast(JSONResponse, sbom_resp_fn(empty_sbom_fn(project.name), project.name))

    if project.source_type == "repository":
        if not project.repository_url:
            return cast(JSONResponse, sbom_resp_fn(empty_sbom_fn(project.name), project.name))
        await _pj_attr("_require_git_url", _require_git_url)(
            project.repository_url, project.repository_type
        )
        other_config = await _load_user_other_config(db, current_user.id)
        loader_kwargs: dict[str, Any] = {
            "branch_name": branch,
            **_repo_workspace_credentials(project, current_user, other_config),
        }
    else:
        loader_kwargs = {}

    asyncio_mod = _pj_attr("asyncio", asyncio)
    redact_fn = _pj_attr("redact_secrets", redact_secrets)
    load_ws_fn = _pj_attr("load_project_workspace", load_project_workspace)
    cleanup_ws_fn = _pj_attr("cleanup_workspace", cleanup_workspace)
    gen_sbom_fn = _pj_attr("generate_cyclonedx_sbom", generate_cyclonedx_sbom)

    workspace_id = f"sbom-{_pj_attr('uuid', uuid).uuid4().hex}"
    try:
        try:
            workspace_path = await load_ws_fn(
                project,
                workspace_id,
                workspace_id=workspace_id,
                **loader_kwargs,
            )
        except RuntimeError as exc:
            if project.source_type == "zip" and "项目 ZIP 文件不存在" in str(exc):
                return cast(JSONResponse, sbom_resp_fn(empty_sbom_fn(project.name), project.name))
            detail = redact_fn(str(exc)).replace(workspace_id, "<workspace>")[:200]
            if project.source_type == "zip":
                raise HTTPException(
                    status_code=400, detail=detail or "无法解压项目文件以生成 SBOM"
                ) from None
            if "/tmp/" in detail:
                detail = "无法拉取仓库以生成 SBOM"
            raise HTTPException(status_code=502, detail=detail) from None
        workspace_dir = workspace_path[0] if isinstance(workspace_path, tuple) else workspace_path
        bom = await asyncio_mod.to_thread(gen_sbom_fn, Path(workspace_dir), project.name)
    except HTTPException:
        raise
    except Exception as exc:
        print(f"Error generating SBOM for project: {redact_fn(str(exc))}")
        status_code = 400 if project.source_type == "zip" else 502
        msg = "无法生成项目 SBOM"
        raise HTTPException(status_code=status_code, detail=msg) from None
    finally:
        await asyncio_mod.to_thread(cleanup_ws_fn, workspace_id)

    return cast(JSONResponse, sbom_resp_fn(bom, project.name))


__all__ = [
    "_extract_task_code_stats",
    "_sbom_json_response",
    "get_project_code_stats",
    "get_project_route_matrix",
    "get_project_sbom",
]
