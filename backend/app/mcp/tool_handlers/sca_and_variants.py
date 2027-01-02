"""MCP handlers for Reachable SCA dependency classification and cross-project variant sweep."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.permissions import (
    ProjectPermission,
    accessible_projects_filter,
    require_project_permission,
)
from app.mcp.protocol import (
    INVALID_PARAMS,
    NOT_FOUND,
    UNTRUSTED_DATA_NOTICE,
    MCPError,
    sanitize_mcp_text,
)
from app.models.agent_task import AgentFinding, AgentTask
from app.models.project import Project
from app.models.user import User
from app.services.finding_diff import normalize_severity
from app.utils.async_utils import run_joined_in_thread

from . import _mt_attr
from .common import (
    _opt_int_field,
    _opt_str_field,
    _optional_bool,
    _optional_int,
    _optional_str,
    _optional_str_list,
    _require_permission,
    _str_field,
)
from .specs import _MAX_VARIANT_SIBLING_PROJECTS, _REACHABILITY_RANK, _SEVERITY_RANK
from .workspace import (
    _open_zip_workspace,
    _rel_path_from_roots,
    _resolve_project_and_v2_task,
    _strip_roots_text,
)


def _normalize_sca_entry(item: dict[str, Any], roots: tuple[Path, ...] = ()) -> dict[str, Any]:
    reachability = str(item.get("reachability") or "unreachable").strip().lower()
    if reachability not in _REACHABILITY_RANK:
        reachability = "unreachable"
    raw_evidence = item.get("reachability_evidence")
    evidence = (
        [_strip_roots_text(str(ref), roots) for ref in raw_evidence if str(ref).strip()]
        if isinstance(raw_evidence, list)
        else []
    )
    return {
        "id": str(item.get("id") or ""),
        "ecosystem": str(item.get("ecosystem") or ""),
        "package": str(item.get("package") or ""),
        "installed_version": str(item.get("installed_version") or ""),
        "fixed_version": str(item.get("fixed_version") or ""),
        "severity": normalize_severity(item.get("severity")),
        "cvss": item.get("cvss"),
        "cwe_ids": list(item.get("cwe_ids") or ()),
        "manifest_path": _rel_path_from_roots(item.get("manifest_path"), roots),
        "summary": _strip_roots_text(str(item.get("summary") or ""), roots),
        "remediation": _strip_roots_text(str(item.get("remediation") or ""), roots),
        "reachability": reachability,
        "reachability_evidence": evidence,
        "reachability_reason": _strip_roots_text(str(item.get("reachability_reason") or ""), roots),
    }


def _live_reachable_sca_sync(
    workspace_dir: Path,
    roots: tuple[Path, ...],
) -> list[dict[str, Any]]:
    from app.services.audit_engine.call_chain_engine import CallSupergraph
    from app.services.audit_engine.intelligence.indexer import CodeIndex
    from app.services.audit_engine.reachable_sca import classify_cve_reachability
    from app.services.audit_engine.vuln_db.scanner import scan_dependencies_offline
    from app.services.audit_engine.vuln_db.store import OfflineVulnDbStore

    raw_cves = scan_dependencies_offline(workspace_dir, store=OfflineVulnDbStore())
    if not raw_cves:
        return []

    with CodeIndex(workspace_dir) as code_index:
        code_index.build()
        graph = CallSupergraph.from_code_index(code_index)
        classified = classify_cve_reachability(
            workspace_dir,
            raw_cves,
            code_index=code_index,
            call_supergraph=graph,
        )

    normalized = [_normalize_sca_entry(item, roots) for item in classified]
    normalized.sort(
        key=lambda item: (
            -_REACHABILITY_RANK.get(item["reachability"], 0),
            _SEVERITY_RANK.get(item["severity"], 5),
            -(float(item["cvss"]) if isinstance(item.get("cvss"), (int, float)) else 0.0),
            item["id"],
        )
    )
    return normalized


async def _exec_shadowlens_reachable_sca(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    project_id = _optional_str(args, "project_id")
    task_id = _optional_str(args, "task_id")
    reachability_filter = _optional_str(args, "reachability", max_len=32)
    if reachability_filter is not None:
        reachability_filter = reachability_filter.lower()
        if reachability_filter not in _REACHABILITY_RANK:
            raise MCPError(INVALID_PARAMS, f"Invalid reachability filter: {reachability_filter}")
    live_refresh = _optional_bool(args, "live_refresh", default=False)
    limit = _optional_int(args, "limit", default=50, minimum=1, maximum=100, clamp_max=True)

    project, task = await _mt_attr("_resolve_project_and_v2_task", _resolve_project_and_v2_task)(
        db, current_user, project_id, task_id
    )
    raw_repo_stats = task.repo_stats if task is not None else None
    repo_stats: dict[str, Any] = raw_repo_stats if isinstance(raw_repo_stats, dict) else {}
    raw_recon = repo_stats.get("recon_model")
    recon_model: dict[str, Any] | None = raw_recon if isinstance(raw_recon, dict) else None
    raw_dep_cves = recon_model.get("dependency_cves") if recon_model is not None else None
    persisted_cves: list[Any] | None = raw_dep_cves if isinstance(raw_dep_cves, list) else None

    source = "persisted_recon"
    source_available = True
    reason: str | None = None
    all_cves: list[dict[str, Any]] = []

    if not live_refresh and persisted_cves is not None:
        all_cves = [_normalize_sca_entry(item) for item in persisted_cves if isinstance(item, dict)]
    else:
        source = "live_zip_refresh"
        open_ws = _mt_attr("_open_zip_workspace", _open_zip_workspace)
        live_sca_fn = _mt_attr("_live_reachable_sca_sync", _live_reachable_sca_sync)
        run_joined_fn = _mt_attr("run_joined_in_thread", run_joined_in_thread)
        async with open_ws(project) as opened:
            if opened is None:
                source = "unavailable"
                source_available = False
                reason = (
                    "Project ZIP archive is not available for live Reachable SCA refresh."
                    if project.source_type == "zip"
                    else (
                        "Live Reachable SCA refresh requires a ZIP archive "
                        f"(project source_type='{project.source_type}')."
                    )
                )
            else:
                workspace_dir, roots = opened
                try:
                    all_cves = await run_joined_fn(live_sca_fn, workspace_dir, roots)
                except Exception as exc:
                    raise MCPError(
                        -32603,
                        sanitize_mcp_text(
                            _strip_roots_text(f"Failed to run Reachable SCA: {exc}", roots)
                        ),
                    ) from None

    summary = {
        "total": len(all_cves),
        "reachable": sum(1 for item in all_cves if item["reachability"] == "reachable"),
        "imported_only": sum(1 for item in all_cves if item["reachability"] == "imported_only"),
        "unreachable": sum(1 for item in all_cves if item["reachability"] == "unreachable"),
    }
    filtered = (
        [item for item in all_cves if item["reachability"] == reachability_filter]
        if reachability_filter is not None
        else all_cves
    )
    returned_cves = filtered[:limit]

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "project_id": project.id,
        "task_id": task.id if task is not None else None,
        "source": source,
        "source_available": source_available,
        "reason": reason,
        "summary": summary,
        "returned": len(returned_cves),
        "cves": returned_cves,
    }


async def _exec_shadowlens_variant_sweep(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    from app.services.audit_engine.variant_sweeper import (
        derive_variant_pattern,
        sweep_workspace_variants,
        validate_custom_pattern,
    )

    project_id = _optional_str(args, "project_id")
    finding_id = _optional_str(args, "finding_id")
    custom_pattern = _optional_str(args, "pattern", max_len=256)
    target_project_ids = _optional_str_list(
        args, "target_project_ids", max_items=_MAX_VARIANT_SIBLING_PROJECTS
    )
    include_sibling_projects = _optional_bool(args, "include_sibling_projects", default=False)
    max_matches = _optional_int(args, "max_matches", default=50, minimum=1, maximum=100)

    if not finding_id and not custom_pattern:
        raise MCPError(INVALID_PARAMS, "Provide either 'finding_id' or 'pattern'.")
    if not finding_id and not project_id and not target_project_ids:
        raise MCPError(
            INVALID_PARAMS,
            "Provide 'project_id' or 'target_project_ids' when 'finding_id' is omitted.",
        )

    require_perm = _mt_attr("_require_permission", _require_permission)
    req_proj_perm = _mt_attr("require_project_permission", require_project_permission)
    open_ws = _mt_attr("_open_zip_workspace", _open_zip_workspace)
    run_joined_fn = _mt_attr("run_joined_in_thread", run_joined_in_thread)

    origin_project: Project | None = None
    origin_file_path: str | None = None
    origin_line_start: int | None = None
    origin_line_end: int | None = None

    if project_id is not None:
        origin_project = await require_perm(db, project_id, current_user, ProjectPermission.VIEW)

    if finding_id is not None:
        row = (
            await db.execute(
                select(AgentFinding, AgentTask.project_id)
                .join(AgentTask, AgentTask.id == AgentFinding.task_id)
                .where(AgentFinding.id == finding_id)
            )
        ).first()
        if row is None:
            raise MCPError(NOT_FOUND, f"Finding not found: {finding_id}")
        finding, finding_project_id = row
        if origin_project is not None and finding_project_id != origin_project.id:
            raise MCPError(NOT_FOUND, f"Finding not found in project: {finding_id}")
        if origin_project is None:
            origin_project = await require_perm(
                db, finding_project_id, current_user, ProjectPermission.VIEW
            )
        try:
            pattern_used, is_ast_grep = derive_variant_pattern(finding, custom_pattern)
        except ValueError as exc:
            raise MCPError(INVALID_PARAMS, str(exc)) from None
        origin_file_path = _opt_str_field(finding.file_path)
        origin_line_start = _opt_int_field(finding.line_start)
        origin_line_end = _opt_int_field(finding.line_end)
    else:
        assert custom_pattern is not None
        try:
            pattern_used, is_ast_grep = validate_custom_pattern(custom_pattern)
        except ValueError as exc:
            raise MCPError(INVALID_PARAMS, str(exc)) from None

    target_projects: list[Project] = []
    seen_targets: set[str] = set()

    if target_project_ids is not None:
        for tid in target_project_ids:
            proj = await require_perm(db, tid, current_user, ProjectPermission.VIEW)
            proj_id = _str_field(proj.id)
            if proj_id not in seen_targets:
                seen_targets.add(proj_id)
                target_projects.append(proj)
    elif origin_project is not None:
        seen_targets.add(_str_field(origin_project.id))
        target_projects.append(origin_project)

    if include_sibling_projects:
        sibling_filters = [
            accessible_projects_filter(current_user, scope="all"),
            Project.is_active.is_(True),
        ]
        if seen_targets:
            sibling_filters.append(Project.id.not_in(seen_targets))
        sibling_rows = (
            (
                await db.execute(
                    select(Project)
                    .where(*sibling_filters)
                    .order_by(Project.updated_at.desc(), Project.id.asc())
                    .limit(_MAX_VARIANT_SIBLING_PROJECTS)
                )
            )
            .scalars()
            .all()
        )
        for sibling in sibling_rows:
            try:
                verified, _ = await req_proj_perm(
                    db, _str_field(sibling.id), current_user, ProjectPermission.VIEW
                )
            except HTTPException:
                continue
            verified_id = _str_field(verified.id)
            if verified_id not in seen_targets:
                seen_targets.add(verified_id)
                target_projects.append(verified)

    origin_project_id = _str_field(origin_project.id) if origin_project is not None else ""
    all_matches: list[dict[str, Any]] = []
    scanned_projects: list[str] = []
    skipped_projects: list[str] = []
    engine_used = "regex_index"

    for target in target_projects:
        target_id = _str_field(target.id)
        async with open_ws(target) as opened:
            if opened is None:
                skipped_projects.append(target_id)
                continue
            workspace_dir, roots = opened
            try:
                engine_name, raw_matches = await run_joined_fn(
                    sweep_workspace_variants,
                    workspace_dir,
                    pattern=pattern_used,
                    is_ast_grep_pattern=is_ast_grep,
                    project_id=target_id,
                    project_name=_str_field(target.name),
                    origin_project_id=origin_project_id,
                    origin_file_path=origin_file_path,
                    origin_line_start=origin_line_start,
                    origin_line_end=origin_line_end,
                    max_matches=max_matches,
                )
            except Exception as exc:
                raise MCPError(
                    -32603,
                    sanitize_mcp_text(_strip_roots_text(f"Variant sweep failed: {exc}", roots)),
                ) from None
            scanned_projects.append(target_id)
            if engine_name == "ast_grep":
                engine_used = "ast_grep"
            for match in raw_matches:
                all_matches.append(
                    {
                        "project_id": match.project_id,
                        "project_name": match.project_name,
                        "file_path": _rel_path_from_roots(match.file_path, roots),
                        "line_start": match.line_start,
                        "line_end": match.line_end,
                        "snippet": _strip_roots_text(match.snippet, roots),
                        "score": match.score,
                    }
                )

    all_matches.sort(
        key=lambda item: (
            -float(item["score"]),
            item["project_id"] != origin_project_id,
            item["file_path"],
            int(item["line_start"]),
        )
    )
    capped = all_matches[:max_matches]

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "origin_project_id": origin_project_id or None,
        "finding_id": finding_id,
        "pattern_used": pattern_used,
        "engine": engine_used,
        "projects_scanned": scanned_projects,
        "projects_skipped": skipped_projects,
        "total_matches": len(all_matches),
        "returned": len(capped),
        "matches": capped,
    }
