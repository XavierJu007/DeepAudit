"""DeepAudit Agent v2 Audit Tasks REST & SSE API (with read-only legacy v1 compatibility)."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps as deps
from app.db.session import async_session_factory as async_session_factory
from app.db.session import get_db as get_db
from app.services.audit_engine.blind_reproducer import (
    ExternalStagingHttpTransport as ExternalStagingHttpTransport,
)
from app.services.audit_engine.blind_reproducer import (
    ManagedStackHttpTransport as ManagedStackHttpTransport,
)
from app.services.audit_engine.blind_reproducer import (
    run_composite_chain_live_verification as run_composite_chain_live_verification,
)
from app.services.audit_engine.blind_reproducer import (
    run_single_finding_blind_reproduction as run_single_finding_blind_reproduction,
)
from app.services.audit_engine.live_authz_prober import (
    LoopBoundStackAdapter as LoopBoundStackAdapter,
)
from app.services.audit_engine.live_authz_prober import (
    provision_multirole_sessions as provision_multirole_sessions,
)
from app.services.audit_engine.patch_auto_verifier import (
    verify_single_finding_patch as verify_single_finding_patch,
)
from app.services.audit_engine.persistence import (
    _cancel_events as _cancel_events,
)
from app.services.audit_engine.persistence import (
    _load_user_config_bundle as _load_user_config_bundle,
)
from app.services.audit_engine.persistence import (
    _running_asyncio_tasks as _running_asyncio_tasks,
)
from app.services.audit_engine.project_security_memory import (
    ProjectSecurityMemory as ProjectSecurityMemory,
)
from app.services.audit_engine.sandbox import (
    ManagedLiveStack as ManagedLiveStack,
)
from app.services.audit_engine.sandbox import (
    detect_stack_blueprint as detect_stack_blueprint,
)
from app.services.audit_engine.workspace_loader import (
    cleanup_workspace as cleanup_workspace,
)
from app.services.audit_engine.workspace_loader import (
    load_project_workspace as load_project_workspace,
)
from app.services.audit_engine.workspace_loader import (
    validate_branch_name as validate_branch_name,
)
from app.services.audit_engine.workspace_loader import (
    validate_git_url as validate_git_url,
)
from app.services.audit_log_service import record_audit_event as record_audit_event
from app.services.git_ssh_service import run_git_clone as run_git_clone
from app.services.llm import LLMService as LLMService
from app.services.llm.allowlist_store import load_runtime_allowed_endpoints
from app.services.nornelle_stream_hub import (
    nornelle_stream_hub as nornelle_stream_hub,
)
from app.services.nornelle_stream_hub import (
    publish_nornelle_event_sync_or_async as publish_nornelle_event_sync_or_async,
)

from .agent_tasks_routes import _at_attr as _at_attr
from .agent_tasks_routes.exports_and_streams import (
    _build_bundle_patch_text as _build_bundle_patch_text,
)
from .agent_tasks_routes.exports_and_streams import (
    _build_bundle_workspace_artifacts as _build_bundle_workspace_artifacts,
)
from .agent_tasks_routes.exports_and_streams import (
    _partition_report_finding_dicts as _partition_report_finding_dicts,
)
from .agent_tasks_routes.exports_and_streams import (
    _reanchor_patch_to_workspace as _reanchor_patch_to_workspace,
)
from .agent_tasks_routes.exports_and_streams import _replay_event_history as _replay_event_history
from .agent_tasks_routes.exports_and_streams import _try_build_bundle_sbom as _try_build_bundle_sbom
from .agent_tasks_routes.exports_and_streams import export_agent_events as export_agent_events
from .agent_tasks_routes.exports_and_streams import (
    export_agent_task_sarif as export_agent_task_sarif,
)
from .agent_tasks_routes.exports_and_streams import generate_audit_report as generate_audit_report
from .agent_tasks_routes.exports_and_streams import get_agent_checkpoint as get_agent_checkpoint
from .agent_tasks_routes.exports_and_streams import get_agent_task_summary as get_agent_task_summary
from .agent_tasks_routes.exports_and_streams import get_agent_tree as get_agent_tree
from .agent_tasks_routes.exports_and_streams import list_agent_blackboard as list_agent_blackboard
from .agent_tasks_routes.exports_and_streams import list_agent_checkpoints as list_agent_checkpoints
from .agent_tasks_routes.exports_and_streams import list_agent_events as list_agent_events
from .agent_tasks_routes.exports_and_streams import list_agent_signals as list_agent_signals
from .agent_tasks_routes.exports_and_streams import list_agent_slices as list_agent_slices
from .agent_tasks_routes.exports_and_streams import stream_agent_events as stream_agent_events
from .agent_tasks_routes.findings_and_diff import (
    _EXCLUDED_AGENT_STATUSES as _EXCLUDED_AGENT_STATUSES,
)
from .agent_tasks_routes.findings_and_diff import (
    _active_agent_findings_stmt as _active_agent_findings_stmt,
)
from .agent_tasks_routes.findings_and_diff import (
    _filter_findings_preserving_suppressed as _filter_findings_preserving_suppressed,
)
from .agent_tasks_routes.findings_and_diff import (
    _non_rejected_agent_findings_stmt as _non_rejected_agent_findings_stmt,
)
from .agent_tasks_routes.findings_and_diff import (
    _sarif_content_disposition as _sarif_content_disposition,
)
from .agent_tasks_routes.findings_and_diff import compare_agent_tasks as compare_agent_tasks
from .agent_tasks_routes.findings_and_diff import get_agent_finding as get_agent_finding
from .agent_tasks_routes.findings_and_diff import get_agent_task_diff as get_agent_task_diff
from .agent_tasks_routes.findings_and_diff import (
    get_task_security_memory as get_task_security_memory,
)
from .agent_tasks_routes.findings_and_diff import (
    list_agent_finding_reviews as list_agent_finding_reviews,
)
from .agent_tasks_routes.findings_and_diff import list_agent_findings as list_agent_findings
from .agent_tasks_routes.findings_and_diff import (
    list_project_regressions as list_project_regressions,
)
from .agent_tasks_routes.findings_and_diff import localize_agent_findings as localize_agent_findings
from .agent_tasks_routes.findings_and_diff import update_agent_finding as update_agent_finding
from .agent_tasks_routes.lifecycle import _DRIVE_PREFIX_RE as _DRIVE_PREFIX_RE
from .agent_tasks_routes.lifecycle import _EVENT_REPLAY_BATCH_SIZE as _EVENT_REPLAY_BATCH_SIZE
from .agent_tasks_routes.lifecycle import _REPO_ROOT as _REPO_ROOT
from .agent_tasks_routes.lifecycle import _TERMINAL_TASK_STATUSES as _TERMINAL_TASK_STATUSES
from .agent_tasks_routes.lifecycle import _VALID_FINDING_STATUSES as _VALID_FINDING_STATUSES
from .agent_tasks_routes.lifecycle import _VALID_REASONING_EFFORTS as _VALID_REASONING_EFFORTS
from .agent_tasks_routes.lifecycle import AgentEventResponse as AgentEventResponse
from .agent_tasks_routes.lifecycle import AgentFindingResponse as AgentFindingResponse
from .agent_tasks_routes.lifecycle import AgentTaskCreate as AgentTaskCreate
from .agent_tasks_routes.lifecycle import AgentTaskResponse as AgentTaskResponse
from .agent_tasks_routes.lifecycle import AgentTaskResumeRequest as AgentTaskResumeRequest
from .agent_tasks_routes.lifecycle import AgentTreeNodeResponse as AgentTreeNodeResponse
from .agent_tasks_routes.lifecycle import AgentTreeResponse as AgentTreeResponse
from .agent_tasks_routes.lifecycle import AuditBlackboardNoteResponse as AuditBlackboardNoteResponse
from .agent_tasks_routes.lifecycle import AuditSastSignalResponse as AuditSastSignalResponse
from .agent_tasks_routes.lifecycle import AuditSliceResponse as AuditSliceResponse
from .agent_tasks_routes.lifecycle import BlindReproduceRequest as BlindReproduceRequest
from .agent_tasks_routes.lifecycle import BlindReproduceResponse as BlindReproduceResponse
from .agent_tasks_routes.lifecycle import ChainVerifyLiveRequest as ChainVerifyLiveRequest
from .agent_tasks_routes.lifecycle import CheckpointDetailResponse as CheckpointDetailResponse
from .agent_tasks_routes.lifecycle import CheckpointResponse as CheckpointResponse
from .agent_tasks_routes.lifecycle import DistillRuleRequest as DistillRuleRequest
from .agent_tasks_routes.lifecycle import ExpandSlicesRequest as ExpandSlicesRequest
from .agent_tasks_routes.lifecycle import ExpandSlicesResponse as ExpandSlicesResponse
from .agent_tasks_routes.lifecycle import FindingLocalizeRequest as FindingLocalizeRequest
from .agent_tasks_routes.lifecycle import FindingLocalizeResponse as FindingLocalizeResponse
from .agent_tasks_routes.lifecycle import FindingReviewResponse as FindingReviewResponse
from .agent_tasks_routes.lifecycle import FindingUpdateRequest as FindingUpdateRequest
from .agent_tasks_routes.lifecycle import TaskControlEventResponse as TaskControlEventResponse
from .agent_tasks_routes.lifecycle import TaskControlRequest as TaskControlRequest
from .agent_tasks_routes.lifecycle import TaskSummaryResponse as TaskSummaryResponse
from .agent_tasks_routes.lifecycle import VerifyPatchRequest as VerifyPatchRequest
from .agent_tasks_routes.lifecycle import _build_tree_response as _build_tree_response
from .agent_tasks_routes.lifecycle import _encrypt_task_role_models as _encrypt_task_role_models
from .agent_tasks_routes.lifecycle import _execute_agent_task as _execute_agent_task
from .agent_tasks_routes.lifecycle import _finding_row_to_dict as _finding_row_to_dict
from .agent_tasks_routes.lifecycle import _get_authorized_task as _get_authorized_task
from .agent_tasks_routes.lifecycle import _get_project_root as _get_project_root
from .agent_tasks_routes.lifecycle import _infer_audit_domain as _infer_audit_domain
from .agent_tasks_routes.lifecycle import _normalize_expand_file_path as _normalize_expand_file_path
from .agent_tasks_routes.lifecycle import (
    _require_private_staging_allowed as _require_private_staging_allowed,
)
from .agent_tasks_routes.lifecycle import _run_agent_task as _run_agent_task
from .agent_tasks_routes.lifecycle import _scheduled_run_id as _scheduled_run_id
from .agent_tasks_routes.lifecycle import _serialize_event as _serialize_event
from .agent_tasks_routes.lifecycle import _serialize_finding as _serialize_finding
from .agent_tasks_routes.lifecycle import _stage_task_workspace as _stage_task_workspace
from .agent_tasks_routes.lifecycle import _task_responses as _task_responses
from .agent_tasks_routes.lifecycle import _task_tree_hash as _task_tree_hash
from .agent_tasks_routes.lifecycle import _validate_task_role_models as _validate_task_role_models
from .agent_tasks_routes.lifecycle import cancel_agent_task as cancel_agent_task
from .agent_tasks_routes.lifecycle import create_agent_task as create_agent_task
from .agent_tasks_routes.lifecycle import create_agent_task_control as create_agent_task_control
from .agent_tasks_routes.lifecycle import delete_agent_task as delete_agent_task
from .agent_tasks_routes.lifecycle import expand_agent_task_slices as expand_agent_task_slices
from .agent_tasks_routes.lifecycle import get_agent_task as get_agent_task
from .agent_tasks_routes.lifecycle import list_agent_task_controls as list_agent_task_controls
from .agent_tasks_routes.lifecycle import list_agent_tasks as list_agent_tasks
from .agent_tasks_routes.lifecycle import logger as logger
from .agent_tasks_routes.lifecycle import resume_agent_task as resume_agent_task
from .agent_tasks_routes.lifecycle import start_agent_task as start_agent_task
from .agent_tasks_routes.verification_and_patches import (
    _apply_patch_verification_outcome as _apply_patch_verification_outcome,
)
from .agent_tasks_routes.verification_and_patches import (
    _background_verify_finding_patch as _background_verify_finding_patch,
)
from .agent_tasks_routes.verification_and_patches import (
    blind_reproduce_agent_finding as blind_reproduce_agent_finding,
)
from .agent_tasks_routes.verification_and_patches import (
    distill_agent_finding_rule as distill_agent_finding_rule,
)
from .agent_tasks_routes.verification_and_patches import (
    verify_agent_finding_patch as verify_agent_finding_patch,
)
from .agent_tasks_routes.verification_and_patches import (
    verify_composite_chain_live as verify_composite_chain_live,
)


async def _refresh_runtime_allowed_endpoints(db: AsyncSession = Depends(get_db)) -> None:
    """Refresh runtime endpoint allowlist from DB before AgentTaskCreate body validation."""
    await load_runtime_allowed_endpoints(db)


# Register routes in exact pre-split order (do not reorder).
router = APIRouter()
router.add_api_route(
    "/",
    create_agent_task,
    methods=["POST"],
    response_model=AgentTaskResponse,
    dependencies=[Depends(_refresh_runtime_allowed_endpoints)],
)
router.add_api_route("/", list_agent_tasks, methods=["GET"], response_model=list[AgentTaskResponse])
router.add_api_route("/projects/{project_id}/regressions", list_project_regressions, methods=["GET"])
router.add_api_route("/{task_id}", get_agent_task, methods=["GET"], response_model=AgentTaskResponse)
router.add_api_route("/{task_id}/start", start_agent_task, methods=["POST"])
router.add_api_route("/{task_id}/resume", resume_agent_task, methods=["POST"])
router.add_api_route("/{task_id}/expand-slices", expand_agent_task_slices, methods=["POST"], response_model=ExpandSlicesResponse)
router.add_api_route("/{task_id}/cancel", cancel_agent_task, methods=["POST"])
router.add_api_route("/{task_id}/control", create_agent_task_control, methods=["POST"], response_model=TaskControlEventResponse)
router.add_api_route("/{task_id}/control", list_agent_task_controls, methods=["GET"], response_model=list[TaskControlEventResponse])
router.add_api_route("/{task_id}", delete_agent_task, methods=["DELETE"])
router.add_api_route("/{task_id}/findings", list_agent_findings, methods=["GET"], response_model=list[AgentFindingResponse])
router.add_api_route("/{task_id}/findings/localize", localize_agent_findings, methods=["POST"], response_model=FindingLocalizeResponse)
router.add_api_route("/{task_id}/findings/{finding_id}", get_agent_finding, methods=["GET"], response_model=AgentFindingResponse)
router.add_api_route("/{task_id}/findings/{finding_id}", update_agent_finding, methods=["PATCH"], response_model=AgentFindingResponse)
router.add_api_route("/{task_id}/findings/{finding_id}/blind-reproduce", blind_reproduce_agent_finding, methods=["POST"], response_model=BlindReproduceResponse)
router.add_api_route("/{task_id}/findings/{finding_id}/verify-patch", verify_agent_finding_patch, methods=["POST"])
router.add_api_route("/{task_id}/chains/{chain_id}/verify-live", verify_composite_chain_live, methods=["POST"])
router.add_api_route("/{task_id}/findings/{finding_id}/distill-rule", distill_agent_finding_rule, methods=["POST"])
router.add_api_route("/{task_id}/security-memory", get_task_security_memory, methods=["GET"])
router.add_api_route("/{task_id}/findings/{finding_id}/reviews", list_agent_finding_reviews, methods=["GET"], response_model=list[FindingReviewResponse])
router.add_api_route("/{task_id}/slices", list_agent_slices, methods=["GET"], response_model=list[AuditSliceResponse])
router.add_api_route("/{task_id}/signals", list_agent_signals, methods=["GET"], response_model=list[AuditSastSignalResponse])
router.add_api_route("/{task_id}/blackboard", list_agent_blackboard, methods=["GET"], response_model=list[AuditBlackboardNoteResponse])
router.add_api_route("/{task_id}/agent-tree", get_agent_tree, methods=["GET"], response_model=AgentTreeResponse)
router.add_api_route("/{task_id}/tree", get_agent_tree, methods=["GET"], response_model=AgentTreeResponse)
router.add_api_route("/{task_id}/events/list", list_agent_events, methods=["GET"], response_model=list[AgentEventResponse])
router.add_api_route("/{task_id}/events/export", export_agent_events, methods=["GET"])
router.add_api_route("/{task_id}/stream", stream_agent_events, methods=["GET"])
router.add_api_route("/{task_id}/events", stream_agent_events, methods=["GET"])
router.add_api_route("/{task_id}/summary", get_agent_task_summary, methods=["GET"], response_model=TaskSummaryResponse)
router.add_api_route("/{task_id}/checkpoints", list_agent_checkpoints, methods=["GET"], response_model=list[CheckpointResponse])
router.add_api_route("/{task_id}/checkpoints/{checkpoint_id}", get_agent_checkpoint, methods=["GET"], response_model=CheckpointDetailResponse)
router.add_api_route("/{task_id}/diff", get_agent_task_diff, methods=["GET"])
router.add_api_route("/{task_id}/compare/{baseline_task_id}", compare_agent_tasks, methods=["GET"])
router.add_api_route("/{task_id}/export/sarif", export_agent_task_sarif, methods=["GET"], responses={200: {"content": {"application/sarif+json": {}}}})
router.add_api_route("/{task_id}/export", generate_audit_report, methods=["GET"])
router.add_api_route("/{task_id}/report", generate_audit_report, methods=["GET"])

__all__ = [
    "AgentEventResponse", "AgentFindingResponse", "AgentTaskCreate", "AgentTaskResponse",
    "AgentTaskResumeRequest", "AgentTreeNodeResponse", "AgentTreeResponse",
    "AuditBlackboardNoteResponse", "AuditSastSignalResponse", "AuditSliceResponse",
    "BlindReproduceRequest", "BlindReproduceResponse", "ChainVerifyLiveRequest",
    "CheckpointDetailResponse", "CheckpointResponse", "DistillRuleRequest",
    "ExpandSlicesRequest", "ExpandSlicesResponse", "ExternalStagingHttpTransport",
    "FindingLocalizeRequest", "FindingLocalizeResponse", "FindingReviewResponse",
    "FindingUpdateRequest", "LLMService", "LoopBoundStackAdapter", "ManagedLiveStack",
    "ManagedStackHttpTransport", "ProjectSecurityMemory", "TaskControlEventResponse", "TaskControlRequest",
    "TaskSummaryResponse", "VerifyPatchRequest", "_DRIVE_PREFIX_RE",
    "_EVENT_REPLAY_BATCH_SIZE", "_EXCLUDED_AGENT_STATUSES", "_REPO_ROOT",
    "_TERMINAL_TASK_STATUSES", "_VALID_FINDING_STATUSES", "_VALID_REASONING_EFFORTS",
    "_active_agent_findings_stmt", "_apply_patch_verification_outcome", "_at_attr",
    "_background_verify_finding_patch", "_build_bundle_patch_text",
    "_build_bundle_workspace_artifacts", "_build_tree_response", "_cancel_events",
    "_encrypt_task_role_models", "_execute_agent_task", "_filter_findings_preserving_suppressed",
    "_finding_row_to_dict", "_get_authorized_task", "_get_project_root", "_infer_audit_domain",
    "_load_user_config_bundle", "_non_rejected_agent_findings_stmt",
    "_normalize_expand_file_path", "_partition_report_finding_dicts",
    "_reanchor_patch_to_workspace", "_replay_event_history", "_require_private_staging_allowed",
    "_run_agent_task", "_running_asyncio_tasks", "_sarif_content_disposition",
    "_scheduled_run_id", "_serialize_event", "_serialize_finding", "_stage_task_workspace",
    "_task_responses", "_task_tree_hash", "_try_build_bundle_sbom", "_validate_task_role_models",
    "async_session_factory", "blind_reproduce_agent_finding", "cancel_agent_task",
    "cleanup_workspace", "compare_agent_tasks", "create_agent_task",
    "create_agent_task_control", "delete_agent_task", "deps", "detect_stack_blueprint",
    "distill_agent_finding_rule", "expand_agent_task_slices", "export_agent_events",
    "export_agent_task_sarif", "generate_audit_report", "get_agent_checkpoint",
    "get_agent_finding", "get_agent_task", "get_agent_task_diff", "get_agent_task_summary",
    "get_agent_tree", "get_db", "get_task_security_memory", "list_agent_blackboard",
    "list_agent_checkpoints", "list_agent_events", "list_agent_finding_reviews",
    "list_agent_findings", "list_agent_signals", "list_agent_slices",
    "list_agent_task_controls", "list_agent_tasks", "list_project_regressions", "load_project_workspace",
    "localize_agent_findings", "logger", "nornelle_stream_hub", "provision_multirole_sessions",
    "publish_nornelle_event_sync_or_async", "record_audit_event", "resume_agent_task",
    "router", "run_composite_chain_live_verification", "run_git_clone",
    "run_single_finding_blind_reproduction", "start_agent_task", "stream_agent_events",
    "update_agent_finding", "validate_branch_name", "validate_git_url",
    "verify_agent_finding_patch", "verify_composite_chain_live", "verify_single_finding_patch",
]
