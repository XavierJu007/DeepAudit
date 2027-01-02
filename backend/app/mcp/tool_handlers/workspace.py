"""ZIP archive workspace lifecycle, path sanitization, and task resolution helpers."""

from __future__ import annotations

import asyncio
import os
import shutil
import tempfile
import zipfile
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import asynccontextmanager
from pathlib import Path, PurePosixPath
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.permissions import ProjectPermission
from app.mcp.protocol import INVALID_PARAMS, NOT_FOUND, MCPError, sanitize_mcp_text
from app.models.agent_task import AgentTask
from app.models.project import Project
from app.models.user import User
from app.services.archive import ArchiveError, extract_zip
from app.services.finding_diff import normalize_rel_path
from app.services.nornelle_whitebox import _PRESERVED_SOURCE_ROOTS
from app.services.zip_storage import open_project_zip
from app.utils.async_utils import prepare_in_thread, run_joined_in_thread

from . import _mt_attr
from .common import _require_permission, _safe_rel_path, _str_field


def _unwrap_single_root(base_path: str | Path) -> Path:
    base = Path(base_path)
    items = os.listdir(base)
    real_items = [item for item in items if item not in {"__MACOSX", ".DS_Store"}]
    if ".git" not in items and len(real_items) == 1:
        single_item = base / real_items[0]
        if (
            not single_item.is_symlink()
            and single_item.is_dir()
            and single_item.name.lower() not in _PRESERVED_SOURCE_ROOTS
        ):
            return single_item
    return base


def _extract_archive_file(
    archive_file: Any,
    dest_dir: str,
    *,
    cancel_check: Callable[[], bool] | None = None,
) -> Path:
    extract_zip_fn = _mt_attr("extract_zip", extract_zip)
    unwrap_fn = _mt_attr("_unwrap_single_root", _unwrap_single_root)
    with zipfile.ZipFile(archive_file, "r") as zf:
        extract_zip_fn(zf, dest_dir, cancel_check=cancel_check)
    return unwrap_fn(dest_dir)


def _root_variants(roots: tuple[Path, ...]) -> list[str]:
    variants: list[str] = []
    seen: set[str] = set()
    for root in roots:
        for candidate in (root.resolve(strict=False), root):
            for raw in (str(candidate), str(candidate).replace("\\", "/")):
                cleaned = raw.rstrip("/\\")
                if len(cleaned) > 1 and cleaned not in seen:
                    seen.add(cleaned)
                    variants.append(cleaned)
    variants.sort(key=len, reverse=True)
    return variants


def _strip_roots_text(text: str, roots: tuple[Path, ...]) -> str:
    cleaned = text
    for variant in _root_variants(roots):
        if variant in cleaned:
            cleaned = cleaned.replace(variant + "/", "").replace(variant + "\\", "")
            cleaned = cleaned.replace(variant, "[WORKSPACE]")
    return cleaned


def _strip_roots_dict(mapping: Mapping[str, Any], roots: tuple[Path, ...]) -> dict[str, Any]:
    if not roots:
        return dict(mapping)
    return {
        _strip_roots_text(str(k), roots): _strip_roots_recursive(v, roots)
        for k, v in mapping.items()
    }


def _strip_roots_recursive(value: Any, roots: tuple[Path, ...]) -> Any:
    if not roots:
        return value
    if isinstance(value, dict):
        return _strip_roots_dict(value, roots)
    if isinstance(value, list):
        return [_strip_roots_recursive(item, roots) for item in value]
    if isinstance(value, str):
        return _strip_roots_text(value, roots)
    return value


def _rel_path_from_roots(path: str | None, roots: tuple[Path, ...] = ()) -> str:
    if not path:
        return ""
    stripped = _strip_roots_text(str(path), roots)
    if stripped.startswith("[WORKSPACE]/"):
        stripped = stripped.removeprefix("[WORKSPACE]/")
    return _safe_rel_path(stripped)


def _validate_rel_filter_path(path: str | None) -> str | None:
    if path is None:
        return None
    normalized = path.replace("\\", "/").strip()
    if not normalized or "\x00" in normalized:
        raise MCPError(INVALID_PARAMS, "Parameter 'file_path' must be a valid relative path.")
    parsed = PurePosixPath(normalized)
    if parsed.is_absolute() or ":" in normalized.split("/", 1)[0] or ".." in parsed.parts:
        raise MCPError(INVALID_PARAMS, "Parameter 'file_path' must be a repo-relative POSIX path.")
    clean = normalize_rel_path(normalized)
    if not clean or clean in {".", ".."} or clean.startswith("../"):
        raise MCPError(INVALID_PARAMS, "Parameter 'file_path' must be a repo-relative POSIX path.")
    return clean


@asynccontextmanager
async def _open_zip_workspace(
    project: Project,
) -> AsyncIterator[tuple[Path, tuple[Path, ...]] | None]:
    if project.source_type != "zip":
        yield None
        return
    tempfile_mod = _mt_attr("tempfile", tempfile)
    open_zip_fn = _mt_attr("open_project_zip", open_project_zip)
    extract_archive_fn = _mt_attr("_extract_archive_file", _extract_archive_file)
    prepare_fn = _mt_attr("prepare_in_thread", prepare_in_thread)
    run_joined_fn = _mt_attr("run_joined_in_thread", run_joined_in_thread)
    shutil_mod = _mt_attr("shutil", shutil)

    src_tmp = await asyncio.to_thread(tempfile_mod.mkdtemp, prefix="shadowlens-mcp-src-")
    tmp_path = Path(src_tmp)
    workspace_dir: Path | None = None
    try:
        try:
            async with open_zip_fn(_str_field(project.id), _str_field(project.owner_id)) as archive:
                workspace_dir = await prepare_fn(extract_archive_fn, archive, src_tmp)
        except FileNotFoundError:
            workspace_dir = None
        except (ArchiveError, zipfile.BadZipFile, ValueError) as exc:
            raise MCPError(
                INVALID_PARAMS,
                sanitize_mcp_text(f"Project ZIP archive is invalid: {exc}"),
            ) from None
        if workspace_dir is None:
            yield None
        else:
            yield workspace_dir, (workspace_dir, tmp_path)
    finally:
        await run_joined_fn(shutil_mod.rmtree, src_tmp, True)


async def _resolve_project_and_v2_task(
    db: AsyncSession,
    current_user: User,
    project_id: str | None,
    task_id: str | None,
) -> tuple[Project, AgentTask | None]:
    if not project_id and not task_id:
        raise MCPError(INVALID_PARAMS, "Provide either 'project_id' or 'task_id'.")

    require_perm = _mt_attr("_require_permission", _require_permission)
    if project_id is not None:
        project = await require_perm(db, project_id, current_user, ProjectPermission.VIEW)
        if task_id is not None:
            task = await db.get(AgentTask, task_id)
            if task is None or task.project_id != project.id:
                raise MCPError(NOT_FOUND, f"Agent task not found in project: {task_id}")
            return project, task
        stmt = (
            select(AgentTask)
            .where(AgentTask.project_id == project.id, AgentTask.engine_version == "v2")
            .order_by(AgentTask.created_at.desc(), AgentTask.id.desc())
            .limit(1)
        )
        task = (await db.execute(stmt)).scalars().first()
        return project, task

    assert task_id is not None
    task = await db.get(AgentTask, task_id)
    if task is None:
        raise MCPError(NOT_FOUND, f"Agent task not found: {task_id}")
    project = await require_perm(db, _str_field(task.project_id), current_user, ProjectPermission.VIEW)
    return project, task
