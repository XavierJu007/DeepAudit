"""Transactional finding, slice, node, note, and task snapshot synchronization."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

# isort: split
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    AgentTreeNode,
    AuditSastSignal,
    AuditSlice,
    CriticVerdict,
    FindingStatus,
    VerificationTier,
)
from app.services.finding_diff import compute_finding_fingerprint
from app.services.nornelle_stream_hub import publish_nornelle_event_sync_or_async
from app.services.suppression_store import get_active_suppression_map
from app.utils.redaction import redact_secrets

from ..agents.prompts import is_chinese_output, normalize_output_language
from ..blind_reproducer import (
    redact_blind_repro_payload,
)
from ..pipeline import (
    AuditPipelineResult,
)
from . import _ps_attr
from .events_and_artifacts import (
    _add_checkpoint,
    _sync_notes,
    _write_node,
    _write_slice,
)
from .helpers import (
    _STATUS_MAP,
    _checkpoint_task,
    _clamp,
    _clean_pg_value,
    _collect_interruption_reasons,
    _dispatch_task_alerts_safely,
    _format_partial_error_message,
    _is_candidate_verified,
    compute_verification_breakdown,
    normalize_audit_domain,
    normalize_issue_domain,
)


async def sync_pipeline_state(
    session_factory: Callable[[], AbstractAsyncContextManager[AsyncSession]],
    task_id: str,
    snapshot: AuditPipelineResult,
    *,
    checkpoint: dict[str, Any] | None = None,
    run_id: str | None = None,
) -> None:
    """Synchronize an AuditPipelineResult phase snapshot into PostgreSQL tables."""
    sampled_at = _ps_attr("datetime", datetime).now(UTC)
    async with session_factory() as db:
        task = await _ps_attr("_checkpoint_task", _checkpoint_task)(
            db, task_id, run_id, snapshot.status
        )
        if task is None:
            return
        prev_status = task.status
        active_suppressions = get_active_suppression_map(task.project_id) if task.project_id else {}

        # 1. Upsert slices and maintain slice_key -> DB UUID map
        existing_slices = {
            row.slice_key: row
            for row in (await db.execute(select(AuditSlice).where(AuditSlice.task_id == task_id)))
            .scalars()
            .all()
        }
        slice_id_map: dict[str, str] = {}
        for s in snapshot.slices:
            key = _ps_attr("_clamp", _clamp)(s.slice_id, 255)
            slice_row = _ps_attr("_write_slice", _write_slice)(
                db, task_id, s, existing_slices.get(key)
            )
            existing_slices[key] = slice_row
            slice_id_map[s.slice_id] = slice_row.id
        # The planner can merge provisional Architect slices after their first durable write.
        current_slice_ids = set(slice_id_map.values())
        obsolete = [
            row.id
            for row in existing_slices.values()
            if row.status == "pending" and row.id not in current_slice_ids
        ]
        if obsolete:
            await db.execute(delete(AuditSlice).where(AuditSlice.id.in_(obsolete)))

        # 2. Upsert SAST signals and maintain signal_id -> DB UUID map
        existing_signals = {
            (row.raw_metadata or {}).get("signal_id", row.id): row
            for row in (
                await db.execute(select(AuditSastSignal).where(AuditSastSignal.task_id == task_id))
            )
            .scalars()
            .all()
        }
        signal_id_map: dict[str, str] = {}
        for sig in snapshot.signals:
            sig_row = existing_signals.get(sig.signal_id)
            if sig_row is None:
                sig_row = AuditSastSignal(
                    id=str(uuid4()),
                    task_id=task_id,
                    tool_name=_ps_attr("_clamp", _clamp)(sig.tool_name, 100) or "sast",
                    rule_id=_ps_attr("_clamp", _clamp)(sig.rule_id, 255) or "unknown",
                    severity=_ps_attr("_clamp", _clamp)(sig.severity, 20) or "medium",
                    file_path=_ps_attr("_clamp", _clamp)(sig.file_path, 500) or "",
                    message=_ps_attr("_clean_pg_value", _clean_pg_value)(sig.message) or "",
                )
                db.add(sig_row)
                existing_signals[sig.signal_id] = sig_row
            sig_row.cwe_id = _ps_attr("_clamp", _clamp)(sig.cwe_id, 32)
            sig_row.severity = _ps_attr("_clamp", _clamp)(sig.severity, 20) or "medium"
            sig_row.line_start = sig.line_start
            sig_row.line_end = sig.line_end
            sig_row.message = _ps_attr("_clean_pg_value", _clean_pg_value)(sig.message) or ""
            sig_row.snippet = _ps_attr("_clean_pg_value", _clean_pg_value)(sig.snippet)
            sig_row.cluster_key = _ps_attr("_clamp", _clamp)(sig.cluster_key, 500)
            sig_row.triage_status = _ps_attr("_clamp", _clamp)(sig.triage_status, 32) or "pending"
            sig_row.raw_metadata = _ps_attr("_clean_pg_value", _clean_pg_value)(
                {"signal_id": sig.signal_id, "linked_candidate_id": sig.linked_finding_id}
            )
            signal_id_map[sig.signal_id] = sig_row.id

        await db.flush()

        # 3. Upsert findings (preserving accepted, downgraded, unreviewed, and rejected_fp)
        repo_stats_payload = _ps_attr("_clean_pg_value", _clean_pg_value)(
            dict(snapshot.repo_stats or {})
        )
        gate_dict = (
            repo_stats_payload.get("live_confirmation_gate")
            if isinstance(repo_stats_payload.get("live_confirmation_gate"), dict)
            else None
        )
        gate_states = (
            gate_dict.get("finding_states")
            if gate_dict and isinstance(gate_dict.get("finding_states"), dict)
            else {}
        )
        gate_is_verified = (
            gate_dict.get("finding_is_verified")
            if gate_dict and isinstance(gate_dict.get("finding_is_verified"), dict)
            else {}
        )
        patch_verification_map = (
            repo_stats_payload.get("patch_verification")
            if isinstance(repo_stats_payload.get("patch_verification"), dict)
            else {}
        )
        persisted_verified_count = 0
        suppressed_candidate_ids: set[str] = set()
        active_candidate_entries: list[tuple[str, str]] = []
        existing_findings = {
            (row.finding_metadata or {}).get("candidate_id", row.id): row
            for row in (
                await db.execute(select(AgentFinding).where(AgentFinding.task_id == task_id))
            )
            .scalars()
            .all()
        }
        finding_id_map: dict[str, str] = {}
        new_finding_events: list[dict[str, Any]] = []
        untitled_fallback = (
            "未命名漏洞发现"
            if is_chinese_output((task.audit_plan or {}).get("output_language"))
            else "Untitled finding"
        )
        for cand in snapshot.findings:
            row = existing_findings.get(cand.finding_id)
            is_new_finding = row is None
            prev_title = row.title if row is not None else None
            prev_description = row.description if row is not None else None
            prev_meta = (
                row.finding_metadata
                if row is not None and isinstance(row.finding_metadata, dict)
                else {}
            )
            if row is None:
                row = AgentFinding(
                    id=str(uuid4()),
                    task_id=task_id,
                    vulnerability_type=_ps_attr("_clamp", _clamp)(cand.vulnerability_type, 100)
                    or "other",
                    severity=_ps_attr("_clamp", _clamp)(cand.severity.lower(), 20) or "medium",
                    title=_ps_attr("_clamp", _clamp)(cand.title, 500) or untitled_fallback,
                )
                db.add(row)
                existing_findings[cand.finding_id] = row

            chain_dicts = _ps_attr("_clean_pg_value", _clean_pg_value)(
                [step.model_dump() for step in cand.evidence_chain]
            )
            primary_snippet = chain_dicts[-1].get("code_snippet") if chain_dicts else None
            preconditions = (
                "\n".join(cand.attack_preconditions)
                if isinstance(cand.attack_preconditions, list)
                else cand.attack_preconditions
            )
            tier = cand.verification_tier
            if cand.critic_verdict == CriticVerdict.REJECTED_FP:
                is_verified = False
                confirmation_state: str | None = "rejected_fp" if gate_dict is not None else None
            else:
                if cand.finding_id in gate_is_verified:
                    is_verified = bool(gate_is_verified[cand.finding_id])
                else:
                    is_verified = _ps_attr("_is_candidate_verified", _is_candidate_verified)(cand)
                if cand.finding_id in gate_states:
                    confirmation_state = str(gate_states[cand.finding_id])
                elif gate_dict is not None:
                    confirmation_state = "confirmed" if is_verified else "needs_review"
                else:
                    confirmation_state = None
            human_triaged = {
                FindingStatus.FIXED,
                FindingStatus.WONT_FIX,
                FindingStatus.ACCEPTED_RISK,
                FindingStatus.CLOSED,
                FindingStatus.CONFIRMED,
            }
            if row.status in human_triaged:
                status = row.status
            elif cand.critic_verdict == CriticVerdict.REJECTED_FP:
                status = FindingStatus.FALSE_POSITIVE
            elif (
                tier == VerificationTier.UNREPRODUCIBLE
                or cand.verification_status
                in {
                    "unreproducible",
                    "report_incomplete",
                }
                or confirmation_state == "needs_review"
            ):
                status = FindingStatus.NEEDS_REVIEW
            elif is_verified:
                status = FindingStatus.VERIFIED
            elif (
                cand.critic_verdict == CriticVerdict.DOWNGRADED
                or cand.reachability == "internal_unproven"
            ):
                status = FindingStatus.NEEDS_REVIEW
            else:
                status = FindingStatus.NEW

            row.vulnerability_type = (
                _ps_attr("_clamp", _clamp)(cand.vulnerability_type, 100) or "other"
            )
            row.severity = _ps_attr("_clamp", _clamp)(cand.severity.lower(), 20) or "medium"
            row.original_severity = _ps_attr("_clamp", _clamp)(
                (cand.original_severity or cand.severity).lower(), 20
            )
            row.title = _ps_attr("_clamp", _clamp)(cand.title, 500) or untitled_fallback
            row.description = _ps_attr("_clean_pg_value", _clean_pg_value)(
                cand.summary or cand.title
            )
            row.file_path = _ps_attr("_clamp", _clamp)(cand.file_path, 500)
            row.line_start = cand.line_start
            row.line_end = cand.line_end
            row.function_name = _ps_attr("_clamp", _clamp)(cand.symbol_name, 255)
            row.code_snippet = _ps_attr("_clean_pg_value", _clean_pg_value)(primary_snippet)
            row.code_context = _ps_attr("_clean_pg_value", _clean_pg_value)(cand.code_context)
            row.cwe_id = _ps_attr("_clamp", _clamp)(cand.cwe_id, 32)
            row.evidence_chain = chain_dicts
            row.dataflow_path = (
                [
                    {
                        "step": s["step"],
                        "role": s["role"],
                        "file_path": s["file_path"],
                        "line_start": s["line_start"],
                        "line_end": s["line_end"],
                        "symbol": s.get("symbol"),
                        "explanation": s.get("explanation"),
                    }
                    for s in chain_dicts
                ]
                if chain_dicts
                else None
            )
            row.hard_gate_passed = cand.hard_gate_passed
            row.critic_verdict = _ps_attr("_clamp", _clamp)(cand.critic_verdict, 32)
            row.critic_confidence = cand.critic_confidence
            row.critic_reasoning = _ps_attr("_clean_pg_value", _clean_pg_value)(
                cand.critic_reasoning
            )
            row.counter_evidence = _ps_attr("_clean_pg_value", _clean_pg_value)(
                list(cand.counter_evidence)
            )
            row.attack_preconditions = (
                _ps_attr("_clean_pg_value", _clean_pg_value)(preconditions) or None
            )
            row.verification_tier = (
                _ps_attr("_clamp", _clamp)(cand.verification_tier, 32)
                or VerificationTier.UNVERIFIED
            )
            row.is_verified = is_verified
            row.status = _ps_attr("_clamp", _clamp)(status, 30) or FindingStatus.NEW
            row.has_poc = bool(cand.poc_script)
            row.poc_code = _ps_attr("_clean_pg_value", _clean_pg_value)(cand.poc_script)
            row.poc_output = (
                None
                if row.verification_tier == VerificationTier.TIER_C_STATIC
                else _ps_attr("_clean_pg_value", _clean_pg_value)(cand.poc_output)
            )
            row.poc_steps = (
                _ps_attr("_clean_pg_value", _clean_pg_value)(list(cand.reproduction_steps))
                if cand.reproduction_steps
                else None
            )
            row.suggestion = _ps_attr("_clean_pg_value", _clean_pg_value)(cand.remediation_guide)
            row.fix_description = _ps_attr("_clean_pg_value", _clean_pg_value)(
                cand.remediation_guide
            )
            row.fix_code = _ps_attr("_clean_pg_value", _clean_pg_value)(cand.fix_diff)
            row.slice_id = slice_id_map.get(cand.slice_id) if cand.slice_id else None
            row.signal_id = signal_id_map.get(cand.signal_id) if cand.signal_id else None
            row.fingerprint = _ps_attr("_clamp", _clamp)(
                cand.fingerprint or row.generate_fingerprint(), 64
            )
            framework_caveat = row.verification_tier == VerificationTier.TIER_B_SCRIPT
            safe_blind_repro = (
                redact_blind_repro_payload(cand.blind_repro)
                if isinstance(cand.blind_repro, dict)
                else None
            )
            next_meta: dict[str, Any] = {
                "candidate_id": cand.finding_id,
                "author_agent_id": cand.author_agent_id,
                "verification_status": cand.verification_status,
                "hard_gate_errors": list(cand.hard_gate_errors),
                "grounding_status": cand.grounding_status,
                "reachability": cand.reachability,
                "caller_checked": cand.caller_checked,
                "defense_checked": cand.defense_checked,
                "framework_caveat": framework_caveat,
            }
            if confirmation_state is not None:
                next_meta["confirmation_state"] = confirmation_state
            if cand.verification_artifact is not None:
                next_meta["verification_artifact"] = cand.verification_artifact
            if cand.expected_observation is not None:
                next_meta["expected_observation"] = cand.expected_observation
            if safe_blind_repro is not None:
                next_meta["blind_repro"] = safe_blind_repro
            if isinstance(cand.ensemble_meta, dict):
                next_meta["ensemble_meta"] = cand.ensemble_meta
            elif isinstance(prev_meta.get("ensemble_meta"), dict):
                next_meta["ensemble_meta"] = prev_meta["ensemble_meta"]
            raw_issue_domain = getattr(cand, "issue_domain", None)
            if raw_issue_domain is not None:
                next_meta["issue_domain"] = _ps_attr(
                    "normalize_issue_domain", normalize_issue_domain
                )(raw_issue_domain)
            else:
                next_meta["issue_domain"] = _ps_attr(
                    "normalize_issue_domain", normalize_issue_domain
                )(prev_meta.get("issue_domain"))
            raw_domain_metrics = getattr(cand, "domain_metrics", None)
            if isinstance(raw_domain_metrics, dict):
                next_meta["domain_metrics"] = raw_domain_metrics
            elif isinstance(prev_meta.get("domain_metrics"), dict):
                next_meta["domain_metrics"] = prev_meta["domain_metrics"]
            pv_entry = patch_verification_map.get(cand.finding_id)
            if pv_entry is None and row.id:
                pv_entry = patch_verification_map.get(row.id)
            if not isinstance(pv_entry, dict) and isinstance(cand.verification_artifact, dict):
                art_pv = cand.verification_artifact.get("patch_verification")
                if isinstance(art_pv, dict):
                    pv_entry = art_pv
            effective_pv = (
                pv_entry
                if isinstance(pv_entry, dict)
                else (
                    prev_meta.get("patch_verification")
                    if isinstance(prev_meta.get("patch_verification"), dict)
                    else None
                )
            )
            if effective_pv is not None:
                next_meta["patch_verification"] = effective_pv
                pv_status = str(effective_pv.get("patch_status") or "").strip()
                if pv_status:
                    next_meta["patch_status"] = pv_status
                pv_summary = effective_pv.get("summary_excerpt")
                if pv_summary is None:
                    pv_summary = effective_pv.get("patch_summary")
                if isinstance(pv_summary, str) and pv_summary.strip():
                    next_meta["patch_summary"] = pv_summary.strip()
                if "repaired" in effective_pv or "patch_repaired" in effective_pv:
                    next_meta["patch_repaired"] = bool(
                        effective_pv.get("repaired")
                        if "repaired" in effective_pv
                        else effective_pv.get("patch_repaired")
                    )
                pv_sha = effective_pv.get("applied_diff_sha256")
                if isinstance(pv_sha, str) and pv_sha.strip():
                    next_meta["applied_diff_sha256"] = pv_sha.strip()
            cached_translations = prev_meta.get("translations")
            if (
                isinstance(cached_translations, dict)
                and cached_translations
                and prev_title == row.title
                and prev_description == row.description
            ):
                next_meta["translations"] = cached_translations
            cand_fp = compute_finding_fingerprint(
                {
                    "file_path": row.file_path,
                    "vulnerability_type": row.vulnerability_type,
                    "cwe_id": row.cwe_id,
                    "code_snippet": row.code_snippet,
                    "title": row.title,
                    "description": row.description,
                }
            )
            supp_rule = active_suppressions.get(cand_fp) if active_suppressions else None
            if supp_rule is not None:
                next_meta["suppression"] = {"active": True, **supp_rule}
                if cand.critic_verdict != CriticVerdict.REJECTED_FP:
                    suppressed_candidate_ids.add(cand.finding_id)
            elif cand.critic_verdict != CriticVerdict.REJECTED_FP:
                active_candidate_entries.append((cand_fp, str(row.severity or "").lower()))
            row.finding_metadata = _ps_attr("_clean_pg_value", _clean_pg_value)(next_meta)

            prev_vr = (
                dict(row.verification_result) if isinstance(row.verification_result, dict) else {}
            )
            prev_vr.update(
                {
                    "verification_tier": row.verification_tier,
                    "verification_status": cand.verification_status,
                    "framework_caveat": framework_caveat,
                }
            )
            if safe_blind_repro is not None:
                prev_vr["blind_repro"] = safe_blind_repro
            if isinstance(pv_entry, dict):
                prev_vr["patch_verification"] = pv_entry
            row.verification_result = _ps_attr("_clean_pg_value", _clean_pg_value)(prev_vr)

            if is_verified and row.verified_at is None:
                row.verified_at = _ps_attr("datetime", datetime).now(UTC)
            if row.is_verified and cand.finding_id not in suppressed_candidate_ids:
                persisted_verified_count += 1
            if is_new_finding and cand.critic_verdict != CriticVerdict.REJECTED_FP:
                new_finding_events.append(
                    {
                        "task_id": task_id,
                        "finding_id": row.id,
                        "title": redact_secrets(row.title or "")[:200],
                        "severity": row.severity,
                        "vulnerability_type": row.vulnerability_type,
                        "file_path": row.file_path,
                        "verification_tier": row.verification_tier,
                    }
                )
            finding_id_map[cand.finding_id] = row.id

        # Link triaged signals to persisted finding IDs
        for sig in snapshot.signals:
            if sig.linked_finding_id and sig.linked_finding_id in finding_id_map:
                sig_row = existing_signals.get(sig.signal_id)
                if sig_row is not None:
                    sig_row.linked_finding_id = finding_id_map[sig.linked_finding_id]

        # 4. Sync blackboard notes
        notes = snapshot.blackboard_notes or {}
        defenses_map = notes.get("defense_primitives") or notes.get("defenses") or {}
        delta = ((checkpoint or {}).get("metadata") or {}).get("blackboard_delta")
        await _ps_attr("_sync_notes", _sync_notes)(db, task_id, notes, delta)

        # 5. Upsert AgentTreeNodes
        existing_nodes = {
            row.agent_id: row
            for row in (
                await db.execute(select(AgentTreeNode).where(AgentTreeNode.task_id == task_id))
            )
            .scalars()
            .all()
        }
        for node in snapshot.agent_nodes:
            aid = _ps_attr("_clamp", _clamp)(node.agent_id, 50) or node.agent_id[:50]
            _ps_attr("_write_node", _write_node)(
                db,
                task_id,
                node,
                existing_nodes.get(aid),
                slice_id_map.get(node.slice_id) if node.slice_id is not None else None,
            )
            if node.agent_id == "orchestrator":
                plan = task.audit_plan or {}
                task.audit_plan = {
                    **plan,
                    "active_duration_ms": max(
                        int(plan.get("active_duration_ms") or 0), int(node.duration_ms or 0)
                    ),
                    # The active total includes this sample. Interpolate only time after it.
                    "run_started_at": sampled_at.isoformat()
                    if snapshot.status == "running"
                    else plan.get("run_started_at"),
                }

        # 6. Update AgentTask aggregates
        non_rejected_findings = [
            f for f in snapshot.findings if f.critic_verdict != CriticVerdict.REJECTED_FP
        ]
        active_findings = [
            f for f in non_rejected_findings if f.finding_id not in suppressed_candidate_ids
        ]
        suppressed_count = len(non_rejected_findings) - len(active_findings)
        rejected_findings = [
            f for f in snapshot.findings if f.critic_verdict == CriticVerdict.REJECTED_FP
        ]
        analyzed_files = {
            path for s in snapshot.slices if s.status == "completed" for path in s.target_files
        }
        files_with_findings = {f.file_path for f in active_findings if f.file_path}

        zh = normalize_output_language((task.audit_plan or {}).get("output_language")) != "en-US"
        interruption_reasons = (
            _ps_attr("_collect_interruption_reasons", _collect_interruption_reasons)(
                snapshot, zh=zh
            )
            if snapshot.status in {"partial", "budget_exhausted", "failed", "timed_out"}
            else []
        )
        task.status = _STATUS_MAP.get(snapshot.status, AgentTaskStatus.RUNNING)
        task.current_phase = snapshot.phase
        task.current_step = f"阶段: {snapshot.phase}"
        if snapshot.slices:
            skipped_scope_count = sum(1 for s in snapshot.slices if s.status == "skipped_scope")
            if skipped_scope_count or "slices_skipped_scope" in repo_stats_payload:
                repo_stats_payload["slices_skipped_scope"] = skipped_scope_count
        breakdown = _ps_attr("compute_verification_breakdown", compute_verification_breakdown)(
            active_findings
        )
        raw_telemetry = repo_stats_payload.get("stage_telemetry")
        telemetry_dict = dict(raw_telemetry) if isinstance(raw_telemetry, dict) else {}
        raw_existing_vb = telemetry_dict.get("verification_breakdown")
        existing_vb = dict(raw_existing_vb) if isinstance(raw_existing_vb, dict) else {}
        merged_vb = {**existing_vb, **breakdown}
        telemetry_dict["verification_breakdown"] = merged_vb
        repo_stats_payload["stage_telemetry"] = telemetry_dict
        task.repo_stats = repo_stats_payload
        summary_payload: dict[str, Any] = {
            "languages": (snapshot.repo_stats or {}).get("languages", {}),
            "entrypoints_count": sum(len(s.entry_points) for s in snapshot.slices),
            "defenses_count": len(defenses_map),
            "warnings": _ps_attr("_clean_pg_value", _clean_pg_value)(list(snapshot.warnings)),
            "active_findings_count": len(active_findings),
            "suppressed_count": suppressed_count,
        }
        if interruption_reasons:
            summary_payload["interruption_reasons"] = _ps_attr("_clean_pg_value", _clean_pg_value)(
                interruption_reasons
            )
        recon_model = (
            repo_stats_payload.get("recon_model")
            if isinstance(repo_stats_payload.get("recon_model"), dict)
            else None
        )
        if recon_model is not None:
            for hotspot_key in ("quality_hotspots", "performance_hotspots"):
                hotspot_val = recon_model.get(hotspot_key)
                if (
                    hotspot_key not in repo_stats_payload
                    and isinstance(hotspot_val, dict)
                    and hotspot_val
                ):
                    repo_stats_payload[hotspot_key] = hotspot_val
        for mirror_key in (
            "code_stats",
            "framework_truth",
            "second_order_bridges",
            "business_logic_hypotheses",
            "gadget_reachability",
            "fullstack_gaps",
            "live_authz_probe",
            "live_confirmation_gate",
            "quality_hotspots",
            "performance_hotspots",
        ):
            if mirror_key in repo_stats_payload and repo_stats_payload[mirror_key] is not None:
                summary_payload[mirror_key] = _ps_attr("_clean_pg_value", _clean_pg_value)(
                    repo_stats_payload[mirror_key]
                )
        task.attack_surface_summary = summary_payload
        task.total_files = int((snapshot.repo_stats or {}).get("total_files", 0) or 0)
        task.indexed_files = task.total_files
        task.analyzed_files = len(analyzed_files)
        task.files_with_findings = len(files_with_findings)
        task.slices_total = snapshot.coverage.slices_total
        task.slices_completed = snapshot.coverage.slices_completed
        task.signals_total = snapshot.coverage.signals_total
        task.signals_triaged = snapshot.coverage.signals_triaged

        task.findings_count = len(active_findings)
        task.verified_count = persisted_verified_count
        task.false_positive_count = len(rejected_findings)
        task.findings_rejected_fp = len(rejected_findings)
        task.critical_count = sum(1 for f in active_findings if f.severity.lower() == "critical")
        task.high_count = sum(1 for f in active_findings if f.severity.lower() == "high")
        task.medium_count = sum(1 for f in active_findings if f.severity.lower() == "medium")
        task.low_count = sum(1 for f in active_findings if f.severity.lower() == "low")

        task.total_iterations = sum(n.iterations for n in snapshot.agent_nodes)
        task.tool_calls_count = sum(n.tool_calls for n in snapshot.agent_nodes)
        task.tokens_prompt = snapshot.usage.prompt_tokens
        task.tokens_completion = snapshot.usage.completion_tokens
        task.tokens_cached = snapshot.usage.cached_tokens
        task.tokens_used = snapshot.usage.total_tokens
        task.estimated_cost_usd = snapshot.usage.cost_usd
        if snapshot.security_score is not None:
            task.security_score = float(snapshot.security_score)
            task.quality_score = float(snapshot.security_score)
        else:
            task.security_score = None
        if snapshot.error:
            task.error_message = _ps_attr("_clean_pg_value", _clean_pg_value)(
                redact_secrets(str(snapshot.error))
            )
        elif snapshot.status == "budget_exhausted":
            cost_used = snapshot.usage.cost_usd or 0.0
            if task.max_cost_usd is not None and cost_used >= task.max_cost_usd:
                task.error_message = (
                    f"费用预算已耗尽（已消耗 ${cost_used:.4f} / ${task.max_cost_usd:.4f}，"
                    f"Token {task.tokens_used:,}），已完成 {task.slices_completed}/{task.slices_total} 个切片；"
                    "可点击断点续跑继续审计。"
                    if zh
                    else f"Cost budget exhausted (${cost_used:.4f} / ${task.max_cost_usd:.4f}, "
                    f"{task.tokens_used:,} tokens), completed {task.slices_completed}/{task.slices_total} slices. "
                    "Click Resume to continue from the latest checkpoint."
                )
            else:
                budget_cap = f" / {task.token_budget:,}" if task.token_budget else ""
                task.error_message = (
                    f"Token 预算已耗尽（已消耗 {task.tokens_used:,}{budget_cap}），"
                    f"已完成 {task.slices_completed}/{task.slices_total} 个切片；"
                    "可点击断点续跑继续审计。"
                    if zh
                    else f"Token budget exhausted ({task.tokens_used:,}{budget_cap} tokens), "
                    f"completed {task.slices_completed}/{task.slices_total} slices. "
                    "Click Resume to continue from the latest checkpoint."
                )
        elif snapshot.status == "partial":
            task.error_message = _ps_attr("_clean_pg_value", _clean_pg_value)(
                _ps_attr("_format_partial_error_message", _format_partial_error_message)(
                    snapshot, interruption_reasons, zh=zh
                )
            )
        else:
            task.error_message = None
        if (
            task.status
            in {
                AgentTaskStatus.COMPLETED,
                AgentTaskStatus.PARTIAL,
                AgentTaskStatus.FAILED,
                AgentTaskStatus.CANCELLED,
            }
            and task.completed_at is None
        ):
            task.completed_at = _ps_attr("datetime", datetime).now(UTC)

        alert_dispatch_info: tuple[str, str, dict[str, Any]] | None = None
        if (
            task.status
            in {
                AgentTaskStatus.COMPLETED,
                AgentTaskStatus.PARTIAL,
                AgentTaskStatus.FAILED,
            }
            and prev_status != task.status
            and task.project_id
        ):
            prior_task_id = await db.scalar(
                select(AgentTask.id)
                .where(
                    AgentTask.project_id == task.project_id,
                    AgentTask.status == AgentTaskStatus.COMPLETED,
                    AgentTask.id != task.id,
                )
                .order_by(AgentTask.created_at.desc(), AgentTask.id.desc())
                .limit(1)
            )
            if prior_task_id is not None:
                prior_rows = (
                    await db.execute(
                        select(
                            AgentFinding.file_path,
                            AgentFinding.vulnerability_type,
                            AgentFinding.cwe_id,
                            AgentFinding.code_snippet,
                            AgentFinding.title,
                            AgentFinding.description,
                        ).where(
                            AgentFinding.task_id == prior_task_id,
                            AgentFinding.critic_verdict.is_(None)
                            | (AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP),
                        )
                    )
                ).all()
                prior_fps = {
                    compute_finding_fingerprint(
                        {
                            "file_path": pr.file_path,
                            "vulnerability_type": pr.vulnerability_type,
                            "cwe_id": pr.cwe_id,
                            "code_snippet": pr.code_snippet,
                            "title": pr.title,
                            "description": pr.description,
                        }
                    )
                    for pr in prior_rows
                }
                new_entries = [
                    (fp, sev) for fp, sev in active_candidate_entries if fp not in prior_fps
                ]
            else:
                new_entries = list(active_candidate_entries)
            new_findings_count = len(new_entries)
            new_critical_high_count = sum(
                1 for _, sev in new_entries if sev in {"critical", "high"}
            )
            alert_event = (
                "audit_failed" if task.status == AgentTaskStatus.FAILED else "audit_completed"
            )
            alert_dispatch_info = (
                task.project_id,
                alert_event,
                {
                    "task_id": task.id,
                    "task_name": task.name or task.id,
                    "status": task.status,
                    "audit_domain": _ps_attr("normalize_audit_domain", normalize_audit_domain)(
                        (task.audit_plan or {}).get("audit_domain")
                    ),
                    "findings_count": len(active_findings),
                    "active_findings_count": len(active_findings),
                    "suppressed_count": suppressed_count,
                    "critical_count": task.critical_count,
                    "high_count": task.high_count,
                    "medium_count": task.medium_count,
                    "low_count": task.low_count,
                    "new_findings_count": new_findings_count,
                    "new_critical_high_count": new_critical_high_count,
                    "error_message": task.error_message,
                },
            )

        terminal_status_event: tuple[str, dict[str, Any]] | None = None
        if (
            task.status in {AgentTaskStatus.COMPLETED, AgentTaskStatus.FAILED}
            and prev_status != task.status
            and task.project_id
        ):
            terminal_status_event = (
                task.project_id,
                {
                    "task_id": task.id,
                    "task_name": task.name or task.id,
                    "previous_status": prev_status,
                    "status": task.status,
                    "findings_count": len(active_findings),
                    "critical_count": task.critical_count,
                    "high_count": task.high_count,
                    "medium_count": task.medium_count,
                    "low_count": task.low_count,
                    "error_message": redact_secrets(task.error_message)[:500]
                    if task.error_message
                    else None,
                },
            )
        stream_project_id = task.project_id
        if checkpoint is not None:
            await _ps_attr("_add_checkpoint", _add_checkpoint)(db, task, checkpoint)
        await db.commit()
    if stream_project_id:
        for finding_summary in new_finding_events:
            _ps_attr("publish_nornelle_event_sync_or_async", publish_nornelle_event_sync_or_async)(
                stream_project_id, "finding_discovered", finding_summary
            )
    if terminal_status_event is not None:
        proj_id, status_payload = terminal_status_event
        _ps_attr("publish_nornelle_event_sync_or_async", publish_nornelle_event_sync_or_async)(
            proj_id, "task_status_changed", status_payload
        )
    if alert_dispatch_info is not None:
        proj_id, alert_event, alert_summary = alert_dispatch_info
        await _ps_attr("_dispatch_task_alerts_safely", _dispatch_task_alerts_safely)(
            proj_id, alert_summary, event=alert_event
        )
        if (
            alert_event == "audit_completed"
            and int(alert_summary.get("new_critical_high_count") or 0) > 0
        ):
            await _ps_attr("_dispatch_task_alerts_safely", _dispatch_task_alerts_safely)(
                proj_id, alert_summary, event="new_critical_high"
            )
