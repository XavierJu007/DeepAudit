"""Core read-only MCP query handlers: projects, findings, evidence, route matrix, health."""

from __future__ import annotations

import asyncio
import json
import uuid
from pathlib import Path
from typing import Any

from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.encryption import SENSITIVE_OTHER_FIELDS, decrypt_config, decrypt_sensitive_data
from app.core.permissions import (
    ProjectPermission,
    accessible_projects_filter,
    is_system_admin,
    resolve_project_role,
)
from app.mcp.protocol import (
    INVALID_PARAMS,
    NOT_FOUND,
    UNTRUSTED_DATA_NOTICE,
    MCPError,
    sanitize_mcp_text,
)
from app.models.agent_task import AgentFinding, AgentTask
from app.models.audit import AuditIssue, AuditTask
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.finding_diff import normalize_severity
from app.services.runtime_doctor import collect_runtime_health
from app.services.zip_storage import open_project_zip
from app.utils.async_utils import run_joined_in_thread
from app.utils.git_transport import validate_git_url
from app.utils.repo_utils import repository_token

from . import _mt_attr
from .common import (
    _anchor_snippet,
    _build_remediation_diff,
    _extract_url_secrets,
    _opt_int_field,
    _opt_str_field,
    _optional_int,
    _optional_str,
    _require_permission,
    _require_str,
    _safe_normalize_agent,
    _safe_normalize_audit,
    _safe_rel_path,
    _str_field,
    _strip_url_userinfo,
    _timestamp_key,
)
from .specs import _SEVERITY_RANK, _VALID_FINDING_KINDS
from .workspace import _strip_roots_text


async def _exec_list_projects(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    limit = _optional_int(args, "limit", default=50, minimum=1, maximum=200)
    search = _optional_str(args, "search", max_len=200)

    filters = [
        accessible_projects_filter(current_user, scope="all"),
        Project.is_active.is_(True),
    ]
    if search:
        escaped = search.replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_")
        pattern = f"%{escaped}%"
        filters.append(Project.name.ilike(pattern, escape="\\"))

    total = int(await db.scalar(select(func.count(Project.id)).where(*filters)) or 0)
    projects = (
        (
            await db.execute(
                select(Project)
                .where(*filters)
                .order_by(Project.created_at.desc(), Project.id.desc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )

    member_roles: dict[str, str] = {}
    shared_ids = [p.id for p in projects if p.owner_id != current_user.id]
    if shared_ids and not is_system_admin(current_user):
        rows = await db.execute(
            select(ProjectMember.project_id, ProjectMember.role).where(
                ProjectMember.project_id.in_(shared_ids),
                ProjectMember.user_id == current_user.id,
            )
        )
        for member_row in rows:
            member_roles[_str_field(member_row[0])] = _str_field(member_row[1])

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "total": total,
        "projects": [
            {
                "id": p.id,
                "name": p.name,
                "description": p.description,
                "source_type": p.source_type,
                "repository_type": p.repository_type,
                "repository_url": _strip_url_userinfo(_opt_str_field(p.repository_url)),
                "default_branch": p.default_branch,
                "current_user_role": resolve_project_role(
                    p, current_user, member_roles.get(_str_field(p.id))
                ),
                "created_at": p.created_at.isoformat() if p.created_at else None,
                "updated_at": p.updated_at.isoformat() if p.updated_at else None,
            }
            for p in projects
        ],
    }


async def _exec_get_project_findings(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    project_id = _require_str(args, "project_id")
    severity = _optional_str(args, "severity", max_len=32)
    status = _optional_str(args, "status", max_len=64)
    limit = _optional_int(args, "limit", default=50, minimum=1, maximum=100, clamp_max=True)

    await _mt_attr("_require_permission", _require_permission)(
        db, project_id, current_user, ProjectPermission.VIEW
    )

    norm_severity = severity.lower() if severity else None
    if norm_severity and norm_severity not in _SEVERITY_RANK:
        raise MCPError(INVALID_PARAMS, f"Invalid severity filter: {severity}")
    norm_status = status.lower() if status else None

    agent_filters = [AgentTask.project_id == project_id]
    audit_filters = [AuditTask.project_id == project_id]
    if norm_severity:
        agent_filters.append(func.lower(AgentFinding.severity) == norm_severity)
        audit_filters.append(func.lower(AuditIssue.severity) == norm_severity)
    if norm_status:
        agent_filters.append(func.lower(AgentFinding.status) == norm_status)
        audit_filters.append(func.lower(AuditIssue.status) == norm_status)

    agent_total = int(
        await db.scalar(
            select(func.count(AgentFinding.id))
            .join(AgentTask, AgentTask.id == AgentFinding.task_id)
            .where(*agent_filters)
        )
        or 0
    )
    audit_total = int(
        await db.scalar(
            select(func.count(AuditIssue.id))
            .join(AuditTask, AuditTask.id == AuditIssue.task_id)
            .where(*audit_filters)
        )
        or 0
    )

    agent_sev_rank = case(
        (func.lower(AgentFinding.severity) == "critical", 1),
        (func.lower(AgentFinding.severity) == "high", 2),
        (func.lower(AgentFinding.severity) == "medium", 3),
        (func.lower(AgentFinding.severity) == "low", 4),
        else_=5,
    )
    audit_sev_rank = case(
        (func.lower(AuditIssue.severity) == "critical", 1),
        (func.lower(AuditIssue.severity) == "high", 2),
        (func.lower(AuditIssue.severity) == "medium", 3),
        (func.lower(AuditIssue.severity) == "low", 4),
        else_=5,
    )

    agent_rows = (
        (
            await db.execute(
                select(AgentFinding)
                .join(AgentTask, AgentTask.id == AgentFinding.task_id)
                .where(*agent_filters)
                .order_by(agent_sev_rank, AgentFinding.created_at.desc(), AgentFinding.id.desc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    audit_rows = (
        (
            await db.execute(
                select(AuditIssue)
                .join(AuditTask, AuditTask.id == AuditIssue.task_id)
                .where(*audit_filters)
                .order_by(audit_sev_rank, AuditIssue.created_at.desc(), AuditIssue.id.desc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )

    combined: list[tuple[tuple[int, float, str], dict[str, Any]]] = []
    for finding in agent_rows:
        norm = _safe_normalize_agent(finding)
        sev = normalize_severity(norm["severity"])
        combined.append(
            (
                (_SEVERITY_RANK.get(sev, 5), -_timestamp_key(finding.created_at), _str_field(finding.id)),
                {
                    "finding_kind": "agent_finding",
                    "id": finding.id,
                    "task_id": finding.task_id,
                    "project_id": project_id,
                    "title": norm["title"],
                    "severity": sev,
                    "category": norm["category"],
                    "cwe_id": norm["cwe_id"],
                    "status": finding.status,
                    "file_path": norm["file_path"],
                    "line_start": finding.line_start,
                    "line_end": finding.line_end,
                    "grounding_status": norm["grounding_status"],
                    "critic_verdict": finding.critic_verdict,
                    "created_at": finding.created_at.isoformat() if finding.created_at else None,
                },
            )
        )
    for issue in audit_rows:
        norm = _safe_normalize_audit(issue)
        sev = normalize_severity(norm["severity"])
        combined.append(
            (
                (_SEVERITY_RANK.get(sev, 5), -_timestamp_key(issue.created_at), _str_field(issue.id)),
                {
                    "finding_kind": "audit_issue",
                    "id": issue.id,
                    "task_id": issue.task_id,
                    "project_id": project_id,
                    "title": norm["title"],
                    "severity": sev,
                    "category": norm["category"],
                    "cwe_id": norm["cwe_id"],
                    "status": issue.status,
                    "file_path": norm["file_path"],
                    "line_start": issue.line_number,
                    "line_end": issue.line_end,
                    "grounding_status": issue.grounding_status,
                    "critic_verdict": None,
                    "created_at": issue.created_at.isoformat() if issue.created_at else None,
                },
            )
        )

    combined.sort(key=lambda item: item[0])
    findings = [item[1] for item in combined[:limit]]
    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "project_id": project_id,
        "total": agent_total + audit_total,
        "returned": len(findings),
        "findings": findings,
    }


async def _exec_get_finding_evidence(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    finding_kind = _require_str(args, "finding_kind")
    if finding_kind not in _VALID_FINDING_KINDS:
        raise MCPError(INVALID_PARAMS, f"Invalid finding_kind: {finding_kind}")
    finding_id = _require_str(args, "finding_id")
    require_perm = _mt_attr("_require_permission", _require_permission)

    if finding_kind == "agent_finding":
        agent_row = (
            await db.execute(
                select(AgentFinding, AgentTask.project_id)
                .join(AgentTask, AgentTask.id == AgentFinding.task_id)
                .where(AgentFinding.id == finding_id)
            )
        ).first()
        if agent_row is None:
            raise MCPError(NOT_FOUND, f"Finding not found: {finding_id}")
        finding, project_id = agent_row
        await require_perm(db, project_id, current_user, ProjectPermission.VIEW)

        rel_path = _safe_rel_path(_opt_str_field(finding.file_path))
        meta: dict[str, Any] = (
            finding.finding_metadata if isinstance(finding.finding_metadata, dict) else {}
        )
        snippet = _opt_str_field(finding.code_snippet)
        fix_code = _opt_str_field(finding.fix_code)
        return {
            "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
            "finding_kind": "agent_finding",
            "id": finding.id,
            "task_id": finding.task_id,
            "project_id": project_id,
            "title": finding.title,
            "severity": normalize_severity(_opt_str_field(finding.severity)),
            "original_severity": finding.original_severity,
            "category": finding.vulnerability_type,
            "cwe_id": finding.cwe_id,
            "status": finding.status,
            "description": finding.description,
            "file_path": rel_path,
            "line_start": finding.line_start,
            "line_end": finding.line_end,
            "source": finding.source,
            "sink": finding.sink,
            "dataflow_path": finding.dataflow_path,
            "evidence_chain": finding.evidence_chain,
            "counter_evidence": finding.counter_evidence,
            "grounding_status": meta.get("grounding_status"),
            "hard_gate_passed": finding.hard_gate_passed,
            "critic_verdict": finding.critic_verdict,
            "critic_confidence": finding.critic_confidence,
            "critic_reasoning": finding.critic_reasoning,
            "attack_preconditions": finding.attack_preconditions,
            "verification_tier": finding.verification_tier,
            "is_verified": bool(finding.is_verified),
            "code_snippet": finding.code_snippet,
            "anchored_code_snippet": _anchor_snippet(snippet, _opt_int_field(finding.line_start)),
            "code_context": finding.code_context,
            "suggestion": finding.suggestion,
            "remediation": finding.fix_description or finding.suggestion,
            "fix_code": finding.fix_code,
            "diff": _build_remediation_diff(rel_path, snippet, fix_code),
            "ai_explanation": finding.ai_explanation,
            "references": finding.references,
            "created_at": finding.created_at.isoformat() if finding.created_at else None,
        }

    audit_row = (
        await db.execute(
            select(AuditIssue, AuditTask.project_id)
            .join(AuditTask, AuditTask.id == AuditIssue.task_id)
            .where(AuditIssue.id == finding_id)
        )
    ).first()
    if audit_row is None:
        raise MCPError(NOT_FOUND, f"Issue not found: {finding_id}")
    issue, project_id = audit_row
    await require_perm(db, project_id, current_user, ProjectPermission.VIEW)

    rel_path = _safe_rel_path(_opt_str_field(issue.file_path))
    issue_snippet = _opt_str_field(issue.code_snippet)
    issue_fix_code = _opt_str_field(issue.fix_code)
    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "finding_kind": "audit_issue",
        "id": issue.id,
        "task_id": issue.task_id,
        "project_id": project_id,
        "title": issue.title or issue.message or issue.issue_type,
        "severity": normalize_severity(_opt_str_field(issue.severity)),
        "category": issue.issue_type,
        "cwe_id": None,
        "status": issue.status,
        "description": issue.description or issue.message,
        "file_path": rel_path,
        "line_start": issue.line_number,
        "line_end": issue.line_end,
        "evidence_chain": None,
        "counter_evidence": issue.counter_evidence,
        "grounding_status": issue.grounding_status,
        "confidence": issue.confidence,
        "code_snippet": issue.code_snippet,
        "anchored_code_snippet": _anchor_snippet(
            issue_snippet, _opt_int_field(issue.line_number)
        ),
        "code_context": issue.code_context,
        "suggestion": issue.suggestion,
        "remediation": issue.suggestion,
        "fix_code": issue.fix_code,
        "diff": _build_remediation_diff(rel_path, issue_snippet, issue_fix_code),
        "ai_explanation": issue.ai_explanation,
        "created_at": issue.created_at.isoformat() if issue.created_at else None,
    }


async def _exec_get_route_matrix(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    from app.services.audit_engine import route_matrix as route_matrix_svc

    project_id = _require_str(args, "project_id")
    project = await _mt_attr("_require_permission", _require_permission)(
        db, project_id, current_user, ProjectPermission.VIEW
    )
    run_joined_fn = _mt_attr("run_joined_in_thread", run_joined_in_thread)

    matrix: dict[str, Any]
    if project.source_type == "zip":
        open_zip_fn = _mt_attr("open_project_zip", open_project_zip)
        try:
            async with open_zip_fn(project_id, _str_field(project.owner_id)) as archive:
                matrix = await run_joined_fn(
                    route_matrix_svc.extract_route_matrix_from_zip, archive
                )
        except FileNotFoundError:
            matrix = route_matrix_svc.empty_route_matrix()
        except Exception as exc:
            raise MCPError(
                -32603, sanitize_mcp_text(f"Failed to analyze project archive: {exc}")
            ) from None
    elif project.source_type == "repository":
        repo_url = _opt_str_field(project.repository_url)
        repo_type_opt = _opt_str_field(project.repository_type)
        if not repo_url:
            matrix = route_matrix_svc.empty_route_matrix()
        else:
            validate_url_fn = _mt_attr("validate_git_url", validate_git_url)
            if not await asyncio.to_thread(validate_url_fn, repo_url, repo_type_opt):
                raise MCPError(INVALID_PARAMS, "Invalid or disallowed repository URL.")

            from app.services.audit_engine.workspace_loader import (
                _WORKSPACE_ROOT,
                cleanup_workspace,
                load_project_workspace,
            )

            config = await db.scalar(
                select(UserConfig).where(UserConfig.user_id == current_user.id)
            )
            other_config: dict[str, Any] = {}
            ssh_private_key: str | None = None
            raw_other_config = _opt_str_field(config.other_config) if config is not None else None
            if raw_other_config:
                other_config = decrypt_config(
                    json.loads(raw_other_config), SENSITIVE_OTHER_FIELDS
                )
                if other_config.get("sshPrivateKey"):
                    ssh_private_key = decrypt_sensitive_data(other_config["sshPrivateKey"])

            repo_type = repo_type_opt or "other"
            is_admin = is_system_admin(current_user)
            temp_id = f"mcp-rm-{uuid.uuid4().hex}"
            github_token = (
                repository_token("github", other_config, is_superuser=is_admin)
                if repo_type == "github"
                else None
            )
            gitlab_token = (
                repository_token("gitlab", other_config, is_superuser=is_admin)
                if repo_type == "gitlab"
                else None
            )
            gitea_token = (
                repository_token("gitea", other_config, is_superuser=is_admin)
                if repo_type == "gitea"
                else None
            )
            bitbucket_token = (
                repository_token("bitbucket", other_config, is_superuser=is_admin)
                if repo_type == "bitbucket"
                else None
            )
            gitblit_token = (
                repository_token("gitblit", other_config, is_superuser=is_admin)
                if repo_type == "gitblit"
                else None
            )
            active_secrets: list[str] = _extract_url_secrets(repo_url)
            for tok in (
                github_token,
                gitlab_token,
                gitea_token,
                bitbucket_token,
                gitblit_token,
                ssh_private_key,
            ):
                if tok:
                    active_secrets.append(tok)
                    if ":" in tok:
                        active_secrets.extend(part for part in tok.split(":", 1) if part)
            workspace_path: Path | None = None
            try:
                staged = await load_project_workspace(
                    project,
                    temp_id,
                    branch_name=_opt_str_field(project.default_branch) or "main",
                    github_token=github_token,
                    gitlab_token=gitlab_token,
                    gitea_token=gitea_token,
                    bitbucket_token=bitbucket_token,
                    gitblit_token=gitblit_token,
                    ssh_private_key=ssh_private_key,
                )
                workspace_path = Path(staged[0] if isinstance(staged, tuple) else staged)
                matrix = await run_joined_fn(
                    route_matrix_svc.extract_route_matrix, workspace_path
                )
            except Exception as exc:
                roots: tuple[Path, ...] = (_WORKSPACE_ROOT / temp_id, _WORKSPACE_ROOT)
                if workspace_path is not None:
                    roots = (workspace_path, *roots)
                raw_detail = _strip_roots_text(str(exc), roots).replace(temp_id, "[WORKSPACE]")
                detail = sanitize_mcp_text(
                    f"Failed to analyze repository: {raw_detail}", *active_secrets
                )
                if "/tmp/" in detail:
                    detail = "Failed to analyze repository."
                raise MCPError(-32603, detail) from None
            finally:
                await run_joined_fn(cleanup_workspace, temp_id)
    else:
        matrix = route_matrix_svc.empty_route_matrix()

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "project_id": project_id,
        "source_type": project.source_type,
        **matrix,
    }


async def _exec_get_engine_health() -> dict[str, Any]:
    health_fn = _mt_attr("collect_runtime_health", collect_runtime_health)
    health = await asyncio.to_thread(health_fn)
    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        **health,
    }
