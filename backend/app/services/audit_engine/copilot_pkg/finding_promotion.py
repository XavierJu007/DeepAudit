"""HardGate validation and finding promotion helpers for Audit Copilot."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    FindingStatus,
    VerificationTier,
)

from ..blackboard.hard_gate import HardGateValidator
from ..blackboard.models import CandidateFinding, EvidenceStep
from . import _copilot_attr
from .constants import _EVIDENCE_ROLE_MAP, _VALID_SEVERITIES
from .source_files import normalize_repo_rel_path


def _increment_task_finding_counters(task: AgentTask, severity: str) -> None:
    task.findings_count = int(task.findings_count or 0) + 1
    sev = severity.lower()
    if sev == "critical":
        task.critical_count = int(task.critical_count or 0) + 1
    elif sev == "high":
        task.high_count = int(task.high_count or 0) + 1
    elif sev == "medium":
        task.medium_count = int(task.medium_count or 0) + 1
    elif sev == "low":
        task.low_count = int(task.low_count or 0) + 1


async def _handle_propose_finding(
    db: AsyncSession,
    *,
    task: AgentTask,
    workspace_root: Path,
    args: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any] | None, str]:
    """Validate a Copilot-proposed candidate via HardGateValidator before persisting."""
    normalize_fn = _copilot_attr("normalize_repo_rel_path", normalize_repo_rel_path)
    validator_cls = _copilot_attr("HardGateValidator", HardGateValidator)
    inc_counters = _copilot_attr(
        "_increment_task_finding_counters", _increment_task_finding_counters
    )

    raw_chain = args.get("evidence_chain")
    if not isinstance(raw_chain, list) or not raw_chain:
        err = ["evidence_chain must be a non-empty list of grounded source steps"]
        return (
            {"promoted": False, "hard_gate_passed": False, "errors": err},
            None,
            f"Rejected: {err[0]}",
        )

    steps: list[EvidenceStep] = []
    for idx, item in enumerate(raw_chain, start=1):
        if not isinstance(item, dict):
            err = [f"evidence_chain[{idx}] must be an object"]
            return (
                {"promoted": False, "hard_gate_passed": False, "errors": err},
                None,
                f"Rejected: {err[0]}",
            )
        role_raw = str(item.get("role") or "sink").strip().lower()
        role = _EVIDENCE_ROLE_MAP.get(role_raw, "sink")
        try:
            line_start = int(item.get("line_start") or 0)
            line_end = int(item.get("line_end") or line_start)
            step_num = int(item.get("step") or idx)
            steps.append(
                EvidenceStep(
                    step=step_num,
                    role=role,
                    file_path=str(item.get("file_path") or "").strip(),
                    line_start=line_start,
                    line_end=line_end,
                    symbol=str(item["symbol"]).strip() if item.get("symbol") else None,
                    code_snippet=str(item.get("code_snippet") or ""),
                    explanation=str(item.get("explanation") or "Grounded evidence step"),
                )
            )
        except Exception as exc:
            msg = f"Invalid evidence step {idx}: {exc}"
            return (
                {"promoted": False, "hard_gate_passed": False, "errors": [msg]},
                None,
                f"Rejected: {msg}",
            )

    severity = str(args.get("severity") or "medium").strip().lower()
    if severity not in _VALID_SEVERITIES:
        severity = "medium"

    try:
        file_path = normalize_fn(str(args.get("file_path") or ""))
        line_start = int(args.get("line_start") or 0)
        line_end = int(args.get("line_end") or line_start)
    except Exception as exc:
        msg = f"Invalid primary finding location: {exc}"
        return (
            {"promoted": False, "hard_gate_passed": False, "errors": [msg]},
            None,
            f"Rejected: {msg}",
        )

    candidate = CandidateFinding(
        finding_id=f"copilot-{uuid4().hex[:12]}",
        author_agent_id="copilot",
        title=str(args.get("title") or "Copilot Finding").strip()[:500],
        vulnerability_type=str(args.get("vulnerability_type") or "other").strip()[:100],
        cwe_id=str(args["cwe_id"]).strip()[:32] if args.get("cwe_id") else None,
        severity=severity,
        file_path=file_path,
        line_start=line_start,
        line_end=line_end,
        symbol_name=str(args["symbol_name"]).strip()[:255] if args.get("symbol_name") else None,
        summary=str(args.get("summary") or "").strip(),
        evidence_chain=steps,
        remediation_guide=str(args["remediation_guide"]).strip()
        if args.get("remediation_guide")
        else None,
        fix_diff=str(args["fix_diff"]).strip() if args.get("fix_diff") else None,
    )

    validator = validator_cls(workspace_root)
    passed, errors, repairs = await asyncio.to_thread(validator.validate_aligned, candidate)
    if not passed:
        summary = f"Rejected by HardGate: {'; '.join(errors)[:240]}"
        return (
            {"promoted": False, "hard_gate_passed": False, "errors": errors},
            None,
            summary,
        )

    repaired_steps: list[dict[str, Any]] = []
    primary_snippet = ""
    for step in candidate.evidence_chain:
        step_dict = step.model_dump()
        if step.step in repairs:
            match = repairs[step.step]
            step_dict["line_start"] = match.line_start
            step_dict["line_end"] = match.line_end
            step_dict["code_snippet"] = match.code_snippet
        repaired_steps.append(step_dict)
        if (
            not primary_snippet
            and step_dict["file_path"].replace("\\", "/").lstrip("./") == file_path
        ):
            primary_snippet = step_dict["code_snippet"]

    if not primary_snippet and repaired_steps:
        primary_snippet = repaired_steps[0]["code_snippet"]

    finding = AgentFinding(
        id=str(uuid4()),
        task_id=task.id,
        vulnerability_type=candidate.vulnerability_type,
        severity=candidate.severity,
        title=candidate.title,
        description=candidate.summary,
        file_path=file_path,
        line_start=candidate.line_start,
        line_end=candidate.line_end,
        function_name=candidate.symbol_name,
        code_snippet=primary_snippet,
        code_context=candidate.code_context,
        evidence_chain=repaired_steps,
        hard_gate_passed=True,
        status=FindingStatus.NEW,
        is_verified=False,
        has_poc=False,
        poc_code=None,
        poc_output=None,
        verification_tier=VerificationTier.UNVERIFIED,
        cwe_id=candidate.cwe_id,
        suggestion=candidate.remediation_guide,
        fix_code=candidate.fix_diff,
        finding_metadata={
            "source": "copilot",
            "author_agent_id": "copilot",
            "grounding_status": candidate.grounding_status,
            "hard_gate_errors": [],
        },
    )
    finding.fingerprint = finding.generate_fingerprint()

    existing = (
        await db.execute(
            select(AgentFinding).where(
                AgentFinding.task_id == task.id,
                AgentFinding.fingerprint == finding.fingerprint,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        promoted_ref = {
            "id": existing.id,
            "title": existing.title,
            "severity": existing.severity,
            "file_path": existing.file_path or file_path,
            "line_start": existing.line_start,
            "line_end": existing.line_end,
        }
        return (
            {"promoted": True, "duplicate": True, "finding_id": existing.id},
            promoted_ref,
            f"Already present as finding {existing.id[:8]} ({existing.file_path}:{existing.line_start})",
        )

    db.add(finding)
    inc_counters(task, finding.severity)
    await db.flush()

    promoted_ref = {
        "id": finding.id,
        "title": finding.title,
        "severity": finding.severity,
        "file_path": finding.file_path or file_path,
        "line_start": finding.line_start,
        "line_end": finding.line_end,
    }
    return (
        {"promoted": True, "hard_gate_passed": True, "finding_id": finding.id},
        promoted_ref,
        f"Promoted verified finding {finding.id[:8]} ({file_path}:{finding.line_start})",
    )


__all__ = [
    "_handle_propose_finding",
    "_increment_task_finding_counters",
]
