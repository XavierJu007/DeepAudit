"""Async public project-level whitebox APIs (no circular imports with nornelle_stream_hub)."""

from __future__ import annotations

import asyncio
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.project import Project
from app.models.user import User

from . import _wb_attr
from .diff_cone_and_graph import compute_diff_cone_from_snapshot, export_call_graph_from_snapshot
from .models_and_cache import DiffConeRequestModel, ReverseSliceRequestModel
from .reverse_slice import compute_reverse_slice_from_snapshot
from .snapshot_builder import _get_or_build_project_snapshot


async def compute_project_reverse_slice_with_meta(
    db: AsyncSession,
    project: Project,
    current_user: User,
    request: ReverseSliceRequestModel | dict[str, Any],
    *,
    source: str = "shadowlens_stream",
) -> tuple[dict[str, Any], bool]:
    req = (
        request
        if isinstance(request, ReverseSliceRequestModel)
        else ReverseSliceRequestModel.model_validate(request)
    )
    get_snap_fn = _wb_attr("_get_or_build_project_snapshot", _get_or_build_project_snapshot)
    slice_fn = _wb_attr("compute_reverse_slice_from_snapshot", compute_reverse_slice_from_snapshot)
    snapshot, cache_hit = await get_snap_fn(db, project, current_user, branch=req.branch)
    result: dict[str, Any] = await asyncio.to_thread(slice_fn, snapshot, req, source=source)
    return result, bool(cache_hit)


async def compute_project_reverse_slice(
    db: AsyncSession,
    project: Project,
    current_user: User,
    request: ReverseSliceRequestModel | dict[str, Any],
    *,
    source: str = "shadowlens_stream",
) -> dict[str, Any]:
    with_meta_fn = _wb_attr(
        "compute_project_reverse_slice_with_meta", compute_project_reverse_slice_with_meta
    )
    pair: tuple[dict[str, Any], bool] = await with_meta_fn(
        db, project, current_user, request, source=source
    )
    return pair[0]


async def compute_project_diff_cone_with_meta(
    db: AsyncSession,
    project: Project,
    current_user: User,
    request: DiffConeRequestModel | dict[str, Any],
) -> tuple[dict[str, Any], bool]:
    req = (
        request
        if isinstance(request, DiffConeRequestModel)
        else DiffConeRequestModel.model_validate(request)
    )
    get_snap_fn = _wb_attr("_get_or_build_project_snapshot", _get_or_build_project_snapshot)
    cone_fn = _wb_attr("compute_diff_cone_from_snapshot", compute_diff_cone_from_snapshot)
    snapshot, cache_hit = await get_snap_fn(db, project, current_user, branch=req.branch)
    result: dict[str, Any] = await asyncio.to_thread(cone_fn, snapshot, req)
    return result, bool(cache_hit)


async def compute_project_diff_cone(
    db: AsyncSession,
    project: Project,
    current_user: User,
    request: DiffConeRequestModel | dict[str, Any],
) -> dict[str, Any]:
    with_meta_fn = _wb_attr(
        "compute_project_diff_cone_with_meta", compute_project_diff_cone_with_meta
    )
    pair: tuple[dict[str, Any], bool] = await with_meta_fn(db, project, current_user, request)
    return pair[0]


async def export_project_call_graph(
    db: AsyncSession,
    project: Project,
    current_user: User,
    *,
    branch: str | None = None,
    max_symbols: int = 4000,
    max_edges: int = 12000,
) -> dict[str, Any]:
    get_snap_fn = _wb_attr("_get_or_build_project_snapshot", _get_or_build_project_snapshot)
    export_fn = _wb_attr("export_call_graph_from_snapshot", export_call_graph_from_snapshot)
    snapshot, _ = await get_snap_fn(db, project, current_user, branch=branch)
    graph: dict[str, Any] = await asyncio.to_thread(
        export_fn,
        snapshot,
        max_symbols=max_symbols,
        max_edges=max_edges,
    )
    return graph
