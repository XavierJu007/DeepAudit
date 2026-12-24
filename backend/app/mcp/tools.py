"""Read-mostly ShadowLens MCP tools (exact allowlist of 7 tools)."""

from __future__ import annotations

import asyncio
import difflib
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import HTTPException
from sqlalchemy import case, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.encryption import SENSITIVE_OTHER_FIELDS, decrypt_config, decrypt_sensitive_data
from app.core.permissions import (
    ProjectPermission,
    accessible_projects_filter,
    is_system_admin,
    require_project_permission,
    resolve_project_role,
)
from app.mcp.protocol import (
    CONFLICT,
    INVALID_PARAMS,
    NOT_FOUND,
    PERMISSION_DENIED,
    UNTRUSTED_DATA_NOTICE,
    MCPError,
    build_tool_response,
    sanitize_mcp_payload,
    sanitize_mcp_text,
)
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    CriticVerdict,
    FindingStatus,
)
from app.models.audit import AuditIssue, AuditTask
from app.models.finding_review import FindingReview
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.audit_log_service import record_audit_event
from app.services.finding_diff import (
    compute_task_diff,
    normalize_agent_finding,
    normalize_audit_issue,
    normalize_rel_path,
    normalize_severity,
)
from app.services.runtime_doctor import collect_runtime_health
from app.services.zip_storage import open_project_zip
from app.utils.git_transport import validate_git_url
from app.utils.repo_utils import repository_token

_VALID_FINDING_KINDS = ("agent_finding", "audit_issue")
_VALID_DIFF_KINDS = ("agent", "audit")

_AGENT_FINDING_STATUSES = frozenset(
    {
        FindingStatus.NEW,
        FindingStatus.ANALYZING,
        FindingStatus.NEEDS_REVIEW,
        FindingStatus.CONFIRMED,
        FindingStatus.VERIFIED,
        FindingStatus.FALSE_POSITIVE,
        FindingStatus.ACCEPTED_RISK,
        FindingStatus.FIXED,
        FindingStatus.WONT_FIX,
        FindingStatus.CLOSED,
        FindingStatus.DUPLICATE,
        "ignored",
        "rejected_fp",
    }
)
_AUDIT_ISSUE_STATUSES = frozenset(
    {
        "open",
        "needs_review",
        "confirmed",
        "suspicious",
        "false_positive",
        "accepted_risk",
        "resolved",
        "closed",
    }
)
_EXCLUDED_AGENT_STATUSES = (FindingStatus.FALSE_POSITIVE, "rejected_fp")
_SEVERITY_RANK = {
    "critical": 1,
    "high": 2,
    "medium": 3,
    "low": 4,
    "info": 5,
}

TOOL_SPECS: tuple[dict[str, Any], ...] = (
    {
        "name": "list_projects",
        "description": "List active ShadowLens projects visible to the authenticated user.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                "search": {"type": "string", "maxLength": 200},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "get_project_findings",
        "description": (
            "Return redacted summaries of AgentFinding and AuditIssue records for a project."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_id": {"type": "string", "minLength": 1},
                "severity": {
                    "type": "string",
                    "enum": ["critical", "high", "medium", "low", "info"],
                },
                "status": {"type": "string", "minLength": 1, "maxLength": 64},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 50},
            },
            "required": ["project_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "get_finding_evidence",
        "description": (
            "Return redacted evidence, remediation, unified diff, and anchored code snippet "
            "for a single finding."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "finding_kind": {"type": "string", "enum": list(_VALID_FINDING_KINDS)},
                "finding_id": {"type": "string", "minLength": 1},
            },
            "required": ["finding_kind", "finding_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "get_route_matrix",
        "description": (
            "Extract the deterministic Route x Authz matrix for an authorized project."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_id": {"type": "string", "minLength": 1},
            },
            "required": ["project_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "get_task_diff",
        "description": (
            "Compare findings between a task and a baseline task inside the same project."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_id": {"type": "string", "minLength": 1},
                "task_id": {"type": "string", "minLength": 1},
                "baseline_task_id": {"type": "string", "minLength": 1},
                "kind": {"type": "string", "enum": list(_VALID_DIFF_KINDS), "default": "agent"},
            },
            "required": ["project_id", "task_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "get_engine_health",
        "description": (
            "Return redacted Engine Doctor runtime health diagnostics (no host paths or sockets)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "submit_finding_review",
        "description": (
            "Transition a finding's triage status with optimistic concurrency locking "
            "(requires project TRIAGE permission)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "finding_kind": {"type": "string", "enum": list(_VALID_FINDING_KINDS)},
                "finding_id": {"type": "string", "minLength": 1},
                "to_status": {"type": "string", "minLength": 1, "maxLength": 64},
                "expected_status": {"type": "string", "minLength": 1, "maxLength": 64},
                "note": {"type": "string", "maxLength": 2000},
            },
            "required": ["finding_kind", "finding_id", "to_status", "expected_status"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": False},
    },
)


def list_tool_specs() -> list[dict[str, Any]]:
    """Return the exact list of advertised MCP tool specifications."""
    return [dict(spec) for spec in TOOL_SPECS]


def _translate_http_error(exc: HTTPException) -> MCPError:
    detail = str(exc.detail) if exc.detail is not None else "Request failed"
    if exc.status_code == 404:
        return MCPError(NOT_FOUND, detail)
    if exc.status_code in (401, 403):
        return MCPError(PERMISSION_DENIED, detail)
    if exc.status_code == 409:
        return MCPError(CONFLICT, detail)
    if exc.status_code in (400, 422):
        return MCPError(INVALID_PARAMS, detail)
    return MCPError(-32603, detail)


async def _require_permission(
    db: AsyncSession,
    project_id: str,
    current_user: User,
    permission: ProjectPermission,
) -> Project:
    try:
        project, _ = await require_project_permission(db, project_id, current_user, permission)
    except HTTPException as exc:
        raise _translate_http_error(exc) from None
    return project


def _require_str(args: dict[str, Any], key: str, *, max_len: int | None = None) -> str:
    value = args.get(key)
    if not isinstance(value, str) or not value.strip():
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' must be a non-empty string.")
    text = value.strip()
    if max_len is not None and len(text) > max_len:
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' exceeds max length {max_len}.")
    return text


def _optional_str(args: dict[str, Any], key: str, *, max_len: int | None = None) -> str | None:
    if key not in args or args[key] is None:
        return None
    value = args[key]
    if not isinstance(value, str):
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' must be a string.")
    text = value.strip()
    if max_len is not None and len(text) > max_len:
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' exceeds max length {max_len}.")
    return text or None


def _optional_int(
    args: dict[str, Any],
    key: str,
    *,
    default: int,
    minimum: int,
    maximum: int,
    clamp_max: bool = False,
) -> int:
    if key not in args or args[key] is None:
        return default
    value = args[key]
    if type(value) is not int:
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' must be an integer.")
    if value < minimum:
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' must be >= {minimum}.")
    if value > maximum:
        if clamp_max:
            return maximum
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' must be <= {maximum}.")
    return value


def _timestamp_key(value: Any) -> float:
    if not isinstance(value, datetime):
        return 0.0
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC).timestamp()
    return value.astimezone(UTC).timestamp()


def _anchor_snippet(code_snippet: str | None, line_start: int | None) -> str | None:
    if not code_snippet:
        return None
    lines = code_snippet.splitlines()
    if not lines:
        return None
    start = line_start if isinstance(line_start, int) and line_start > 0 else 1
    return "\n".join(f"L{start + idx}: {line}" for idx, line in enumerate(lines))


def _safe_rel_path(path: str | None) -> str:
    if not path:
        return ""
    return normalize_rel_path(sanitize_mcp_text(str(path)))


def _safe_normalize_agent(finding: AgentFinding) -> dict[str, Any]:
    summary = normalize_agent_finding(finding)
    summary["file_path"] = _safe_rel_path(finding.file_path)
    return summary


def _safe_normalize_audit(issue: AuditIssue) -> dict[str, Any]:
    summary = normalize_audit_issue(issue)
    summary["file_path"] = _safe_rel_path(issue.file_path)
    return summary


def _build_remediation_diff(
    file_path: str, code_snippet: str | None, fix_code: str | None
) -> str | None:
    if not code_snippet or not fix_code:
        return None
    rel = file_path or "target"
    diff_lines = list(
        difflib.unified_diff(
            code_snippet.splitlines(),
            fix_code.splitlines(),
            fromfile=f"a/{rel}",
            tofile=f"b/{rel}",
            lineterm="",
        )
    )
    return "\n".join(diff_lines) if diff_lines else None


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
        member_roles = dict(iter(rows))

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
                "repository_url": p.repository_url,
                "default_branch": p.default_branch,
                "current_user_role": resolve_project_role(p, current_user, member_roles.get(p.id)),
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

    await _require_permission(db, project_id, current_user, ProjectPermission.VIEW)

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
    for row in agent_rows:
        norm = _safe_normalize_agent(row)
        sev = normalize_severity(norm["severity"])
        combined.append(
            (
                (_SEVERITY_RANK.get(sev, 5), -_timestamp_key(row.created_at), row.id),
                {
                    "finding_kind": "agent_finding",
                    "id": row.id,
                    "task_id": row.task_id,
                    "project_id": project_id,
                    "title": norm["title"],
                    "severity": sev,
                    "category": norm["category"],
                    "cwe_id": norm["cwe_id"],
                    "status": row.status,
                    "file_path": norm["file_path"],
                    "line_start": row.line_start,
                    "line_end": row.line_end,
                    "grounding_status": norm["grounding_status"],
                    "critic_verdict": row.critic_verdict,
                    "created_at": row.created_at.isoformat() if row.created_at else None,
                },
            )
        )
    for row in audit_rows:
        norm = _safe_normalize_audit(row)
        sev = normalize_severity(norm["severity"])
        combined.append(
            (
                (_SEVERITY_RANK.get(sev, 5), -_timestamp_key(row.created_at), row.id),
                {
                    "finding_kind": "audit_issue",
                    "id": row.id,
                    "task_id": row.task_id,
                    "project_id": project_id,
                    "title": norm["title"],
                    "severity": sev,
                    "category": norm["category"],
                    "cwe_id": norm["cwe_id"],
                    "status": row.status,
                    "file_path": norm["file_path"],
                    "line_start": row.line_number,
                    "line_end": row.line_end,
                    "grounding_status": row.grounding_status,
                    "critic_verdict": None,
                    "created_at": row.created_at.isoformat() if row.created_at else None,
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

    if finding_kind == "agent_finding":
        row = (
            await db.execute(
                select(AgentFinding, AgentTask.project_id)
                .join(AgentTask, AgentTask.id == AgentFinding.task_id)
                .where(AgentFinding.id == finding_id)
            )
        ).first()
        if row is None:
            raise MCPError(NOT_FOUND, f"Finding not found: {finding_id}")
        finding, project_id = row
        await _require_permission(db, project_id, current_user, ProjectPermission.VIEW)

        rel_path = _safe_rel_path(finding.file_path)
        meta = finding.finding_metadata if isinstance(finding.finding_metadata, dict) else {}
        return {
            "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
            "finding_kind": "agent_finding",
            "id": finding.id,
            "task_id": finding.task_id,
            "project_id": project_id,
            "title": finding.title,
            "severity": normalize_severity(finding.severity),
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
            "anchored_code_snippet": _anchor_snippet(finding.code_snippet, finding.line_start),
            "code_context": finding.code_context,
            "suggestion": finding.suggestion,
            "remediation": finding.fix_description or finding.suggestion,
            "fix_code": finding.fix_code,
            "diff": _build_remediation_diff(rel_path, finding.code_snippet, finding.fix_code),
            "ai_explanation": finding.ai_explanation,
            "references": finding.references,
            "created_at": finding.created_at.isoformat() if finding.created_at else None,
        }

    row = (
        await db.execute(
            select(AuditIssue, AuditTask.project_id)
            .join(AuditTask, AuditTask.id == AuditIssue.task_id)
            .where(AuditIssue.id == finding_id)
        )
    ).first()
    if row is None:
        raise MCPError(NOT_FOUND, f"Issue not found: {finding_id}")
    issue, project_id = row
    await _require_permission(db, project_id, current_user, ProjectPermission.VIEW)

    rel_path = _safe_rel_path(issue.file_path)
    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "finding_kind": "audit_issue",
        "id": issue.id,
        "task_id": issue.task_id,
        "project_id": project_id,
        "title": issue.title or issue.message or issue.issue_type,
        "severity": normalize_severity(issue.severity),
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
        "anchored_code_snippet": _anchor_snippet(issue.code_snippet, issue.line_number),
        "code_context": issue.code_context,
        "suggestion": issue.suggestion,
        "remediation": issue.suggestion,
        "fix_code": issue.fix_code,
        "diff": _build_remediation_diff(rel_path, issue.code_snippet, issue.fix_code),
        "ai_explanation": issue.ai_explanation,
        "created_at": issue.created_at.isoformat() if issue.created_at else None,
    }


async def _exec_get_route_matrix(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    from app.services.audit_engine import route_matrix as route_matrix_svc

    project_id = _require_str(args, "project_id")
    project = await _require_permission(db, project_id, current_user, ProjectPermission.VIEW)

    matrix: dict[str, Any]
    if project.source_type == "zip":
        try:
            async with open_project_zip(project_id, project.owner_id) as archive:
                matrix = await asyncio.to_thread(
                    route_matrix_svc.extract_route_matrix_from_zip, archive
                )
        except FileNotFoundError:
            matrix = route_matrix_svc.empty_route_matrix()
        except Exception as exc:
            raise MCPError(
                -32603, sanitize_mcp_text(f"Failed to analyze project archive: {exc}")
            ) from None
    elif project.source_type == "repository":
        if not project.repository_url:
            matrix = route_matrix_svc.empty_route_matrix()
        else:
            if not await asyncio.to_thread(
                validate_git_url, project.repository_url, project.repository_type
            ):
                raise MCPError(INVALID_PARAMS, "Invalid or disallowed repository URL.")

            from app.services.audit_engine.workspace_loader import (
                cleanup_workspace,
                load_project_workspace,
            )

            config = await db.scalar(
                select(UserConfig).where(UserConfig.user_id == current_user.id)
            )
            other_config: dict[str, Any] = {}
            ssh_private_key: str | None = None
            if config and config.other_config:
                other_config = decrypt_config(
                    json.loads(config.other_config), SENSITIVE_OTHER_FIELDS
                )
                if other_config.get("sshPrivateKey"):
                    ssh_private_key = decrypt_sensitive_data(other_config["sshPrivateKey"])

            repo_type = project.repository_type or "other"
            is_admin = is_system_admin(current_user)
            temp_id = f"mcp-rm-{uuid.uuid4().hex}"
            try:
                staged = await load_project_workspace(
                    project,
                    temp_id,
                    branch_name=project.default_branch or "main",
                    github_token=(
                        repository_token("github", other_config, is_superuser=is_admin)
                        if repo_type == "github"
                        else None
                    ),
                    gitlab_token=(
                        repository_token("gitlab", other_config, is_superuser=is_admin)
                        if repo_type == "gitlab"
                        else None
                    ),
                    gitea_token=(
                        repository_token("gitea", other_config, is_superuser=is_admin)
                        if repo_type == "gitea"
                        else None
                    ),
                    bitbucket_token=(
                        repository_token("bitbucket", other_config, is_superuser=is_admin)
                        if repo_type == "bitbucket"
                        else None
                    ),
                    gitblit_token=(
                        repository_token("gitblit", other_config, is_superuser=is_admin)
                        if repo_type == "gitblit"
                        else None
                    ),
                    ssh_private_key=ssh_private_key,
                )
                workspace_path = Path(staged[0] if isinstance(staged, tuple) else staged)
                matrix = await asyncio.to_thread(
                    route_matrix_svc.extract_route_matrix, workspace_path
                )
            except Exception as exc:
                raise MCPError(
                    -32603, sanitize_mcp_text(f"Failed to analyze repository: {exc}")
                ) from None
            finally:
                await asyncio.to_thread(cleanup_workspace, temp_id)
    else:
        matrix = route_matrix_svc.empty_route_matrix()

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "project_id": project_id,
        "source_type": project.source_type,
        **matrix,
    }


async def _exec_get_task_diff(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    project_id = _require_str(args, "project_id")
    task_id = _require_str(args, "task_id")
    baseline_task_id = _optional_str(args, "baseline_task_id")
    kind = _optional_str(args, "kind") or "agent"
    if kind not in _VALID_DIFF_KINDS:
        raise MCPError(INVALID_PARAMS, f"Invalid diff kind: {kind}")

    await _require_permission(db, project_id, current_user, ProjectPermission.VIEW)

    if kind == "agent":
        task = await db.get(AgentTask, task_id)
        if task is None or task.project_id != project_id:
            raise MCPError(NOT_FOUND, f"Agent task not found in project: {task_id}")
        if baseline_task_id is not None:
            baseline_task = await db.get(AgentTask, baseline_task_id)
            if baseline_task is None or baseline_task.project_id != project_id:
                raise MCPError(NOT_FOUND, f"Baseline task not found in project: {baseline_task_id}")
        else:
            baseline_stmt = select(AgentTask).where(
                AgentTask.project_id == project_id,
                AgentTask.status == AgentTaskStatus.COMPLETED,
                AgentTask.id != task.id,
            )
            if task.created_at is not None:
                baseline_stmt = baseline_stmt.where(AgentTask.created_at <= task.created_at)
            baseline_stmt = baseline_stmt.order_by(
                AgentTask.created_at.desc(), AgentTask.id.desc()
            ).limit(1)
            baseline_task = (await db.execute(baseline_stmt)).scalars().first()

        def _active_stmt(target_task_id: str):
            return select(AgentFinding).where(
                AgentFinding.task_id == target_task_id,
                AgentFinding.critic_verdict.is_(None)
                | (AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP),
                AgentFinding.status.is_(None)
                | AgentFinding.status.not_in(_EXCLUDED_AGENT_STATUSES),
            )

        current_items = (await db.execute(_active_stmt(task.id))).scalars().all()
        baseline_items = (
            (await db.execute(_active_stmt(baseline_task.id))).scalars().all()
            if baseline_task is not None
            else []
        )
        diff = compute_task_diff(
            [_safe_normalize_agent(item) for item in baseline_items],
            [_safe_normalize_agent(item) for item in current_items],
            baseline_task_id=baseline_task.id if baseline_task is not None else None,
            current_task_id=task.id,
        )
    else:
        task = await db.get(AuditTask, task_id)
        if task is None or task.project_id != project_id:
            raise MCPError(NOT_FOUND, f"Audit task not found in project: {task_id}")
        if baseline_task_id is not None:
            baseline_task = await db.get(AuditTask, baseline_task_id)
            if baseline_task is None or baseline_task.project_id != project_id:
                raise MCPError(NOT_FOUND, f"Baseline task not found in project: {baseline_task_id}")
        else:
            baseline_stmt = select(AuditTask).where(
                AuditTask.project_id == project_id,
                AuditTask.status == "completed",
                AuditTask.id != task.id,
            )
            if task.created_at is not None:
                baseline_stmt = baseline_stmt.where(AuditTask.created_at <= task.created_at)
            baseline_stmt = baseline_stmt.order_by(
                AuditTask.created_at.desc(), AuditTask.id.desc()
            ).limit(1)
            baseline_task = (await db.execute(baseline_stmt)).scalars().first()

        current_items = (
            (await db.execute(select(AuditIssue).where(AuditIssue.task_id == task.id)))
            .scalars()
            .all()
        )
        baseline_items = (
            (await db.execute(select(AuditIssue).where(AuditIssue.task_id == baseline_task.id)))
            .scalars()
            .all()
            if baseline_task is not None
            else []
        )
        diff = compute_task_diff(
            [_safe_normalize_audit(item) for item in baseline_items],
            [_safe_normalize_audit(item) for item in current_items],
            baseline_task_id=baseline_task.id if baseline_task is not None else None,
            current_task_id=task.id,
        )

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "project_id": project_id,
        "kind": kind,
        **diff,
    }


async def _exec_get_engine_health() -> dict[str, Any]:
    health = await asyncio.to_thread(collect_runtime_health)
    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        **health,
    }


async def _exec_submit_finding_review(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    finding_kind = _require_str(args, "finding_kind")
    if finding_kind not in _VALID_FINDING_KINDS:
        raise MCPError(INVALID_PARAMS, f"Invalid finding_kind: {finding_kind}")
    finding_id = _require_str(args, "finding_id")
    to_status = _require_str(args, "to_status", max_len=64)
    expected_status = _require_str(args, "expected_status", max_len=64)
    note = _optional_str(args, "note", max_len=2000)

    valid_statuses = (
        _AGENT_FINDING_STATUSES if finding_kind == "agent_finding" else _AUDIT_ISSUE_STATUSES
    )
    if to_status not in valid_statuses:
        raise MCPError(
            INVALID_PARAMS,
            f"Invalid status '{to_status}' for {finding_kind}.",
        )

    now = datetime.now(UTC)
    if finding_kind == "agent_finding":
        row = (
            await db.execute(
                select(AgentFinding, AgentTask)
                .join(AgentTask, AgentTask.id == AgentFinding.task_id)
                .where(AgentFinding.id == finding_id)
            )
        ).first()
        if row is None:
            raise MCPError(NOT_FOUND, f"Finding not found: {finding_id}")
        finding, task = row
        await _require_permission(db, task.project_id, current_user, ProjectPermission.TRIAGE)

        if finding.status != expected_status:
            raise MCPError(
                CONFLICT,
                f"Status conflict: expected '{expected_status}', current is '{finding.status}'.",
                {"expected_status": expected_status, "current_status": finding.status},
            )

        update_values: dict[str, Any] = {"status": to_status}
        if to_status in {FindingStatus.CONFIRMED, FindingStatus.VERIFIED}:
            update_values["is_verified"] = True
            if finding.verified_at is None:
                update_values["verified_at"] = now
        elif to_status in {FindingStatus.FALSE_POSITIVE, "rejected_fp"}:
            update_values["is_verified"] = False

        res = await db.execute(
            update(AgentFinding)
            .where(AgentFinding.id == finding_id, AgentFinding.status == expected_status)
            .values(**update_values)
        )
        if res.rowcount != 1:
            current_status = await db.scalar(
                select(AgentFinding.status).where(AgentFinding.id == finding_id)
            )
            raise MCPError(
                CONFLICT,
                f"Status conflict: expected '{expected_status}', current is '{current_status}'.",
                {"expected_status": expected_status, "current_status": current_status},
            )

        all_findings = (
            (await db.execute(select(AgentFinding).where(AgentFinding.task_id == task.id)))
            .scalars()
            .all()
        )
        task.false_positive_count = sum(
            1
            for item in all_findings
            if item.status in {FindingStatus.FALSE_POSITIVE, "rejected_fp"}
            or item.critic_verdict == CriticVerdict.REJECTED_FP
        )
        task.verified_count = sum(
            1
            for item in all_findings
            if item.is_verified and item.critic_verdict != CriticVerdict.REJECTED_FP
        )
        project_id = task.project_id
        task_id = task.id
    else:
        row = (
            await db.execute(
                select(AuditIssue, AuditTask)
                .join(AuditTask, AuditTask.id == AuditIssue.task_id)
                .where(AuditIssue.id == finding_id)
            )
        ).first()
        if row is None:
            raise MCPError(NOT_FOUND, f"Issue not found: {finding_id}")
        issue, task = row
        await _require_permission(db, task.project_id, current_user, ProjectPermission.TRIAGE)

        if issue.status != expected_status:
            raise MCPError(
                CONFLICT,
                f"Status conflict: expected '{expected_status}', current is '{issue.status}'.",
                {"expected_status": expected_status, "current_status": issue.status},
            )

        update_values = {"status": to_status}
        if to_status == "resolved":
            update_values["resolved_by"] = current_user.id
            update_values["resolved_at"] = now

        res = await db.execute(
            update(AuditIssue)
            .where(AuditIssue.id == finding_id, AuditIssue.status == expected_status)
            .values(**update_values)
        )
        if res.rowcount != 1:
            current_status = await db.scalar(
                select(AuditIssue.status).where(AuditIssue.id == finding_id)
            )
            raise MCPError(
                CONFLICT,
                f"Status conflict: expected '{expected_status}', current is '{current_status}'.",
                {"expected_status": expected_status, "current_status": current_status},
            )

        project_id = task.project_id
        task_id = task.id

    review = FindingReview(
        finding_kind=finding_kind,
        finding_id=finding_id,
        task_id=task_id,
        project_id=project_id,
        reviewer_id=current_user.id,
        from_status=expected_status,
        to_status=to_status,
        note=note,
    )
    db.add(review)
    await db.flush()
    await record_audit_event(
        db,
        action="finding.review",
        resource_type=finding_kind,
        resource_id=finding_id,
        actor=current_user,
        status="success",
        summary=f"Review {finding_kind} {finding_id}: {expected_status} -> {to_status}",
        details={
            "task_id": task_id,
            "project_id": project_id,
            "from_status": expected_status,
            "to_status": to_status,
            "has_note": bool(note),
            "via": "mcp",
        },
        commit=False,
    )
    await db.commit()
    await db.refresh(review)

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "review_id": review.id,
        "finding_kind": finding_kind,
        "finding_id": finding_id,
        "task_id": task_id,
        "project_id": project_id,
        "from_status": expected_status,
        "to_status": to_status,
        "note": note,
        "created_at": review.created_at.isoformat() if review.created_at else None,
    }


async def execute_tool_payload(
    name: str,
    arguments: dict[str, Any] | None,
    db: AsyncSession,
    current_user: User,
) -> dict[str, Any]:
    """Execute one of the 7 allowlisted tools and return its sanitized dict payload."""
    if arguments is None:
        args: dict[str, Any] = {}
    elif isinstance(arguments, dict):
        args = arguments
    else:
        raise MCPError(INVALID_PARAMS, "Tool arguments must be a JSON object.")

    if name == "list_projects":
        payload = await _exec_list_projects(args, db, current_user)
    elif name == "get_project_findings":
        payload = await _exec_get_project_findings(args, db, current_user)
    elif name == "get_finding_evidence":
        payload = await _exec_get_finding_evidence(args, db, current_user)
    elif name == "get_route_matrix":
        payload = await _exec_get_route_matrix(args, db, current_user)
    elif name == "get_task_diff":
        payload = await _exec_get_task_diff(args, db, current_user)
    elif name == "get_engine_health":
        payload = await _exec_get_engine_health()
    elif name == "submit_finding_review":
        payload = await _exec_submit_finding_review(args, db, current_user)
    else:
        raise MCPError(INVALID_PARAMS, f"Unknown tool: {name}")

    return sanitize_mcp_payload(payload)


async def call_tool(
    name: str,
    arguments: dict[str, Any] | None,
    db: AsyncSession,
    current_user: User,
) -> dict[str, Any]:
    """Execute a tool and wrap its sanitized payload into an MCP tools/call result."""
    payload = await execute_tool_payload(name, arguments, db, current_user)
    return build_tool_response(payload)
