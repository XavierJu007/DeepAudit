"""Task-local runtime registry, DB persistence bridge, and report builders facade (v32)."""

from __future__ import annotations

import asyncio as asyncio
import json as json
import logging as logging
import os as os
import re as re
from collections import defaultdict as defaultdict
from collections import deque as deque
from collections.abc import AsyncIterator as AsyncIterator
from collections.abc import Callable as Callable
from collections.abc import Sequence as Sequence
from contextlib import asynccontextmanager as asynccontextmanager
from datetime import UTC as UTC
from datetime import datetime as datetime
from functools import partial as partial
from pathlib import Path as Path
from typing import Any as Any
from typing import Literal as Literal
from uuid import uuid4 as uuid4

from sqlalchemy import and_ as and_
from sqlalchemy import delete as delete
from sqlalchemy import func as func
from sqlalchemy import insert as insert
from sqlalchemy import literal as literal
from sqlalchemy import or_ as or_
from sqlalchemy import select as select
from sqlalchemy import update as update
from sqlalchemy.ext.asyncio import AsyncSession as AsyncSession

from app.core.config import settings as settings
from app.core.encryption import SENSITIVE_LLM_FIELDS as SENSITIVE_LLM_FIELDS
from app.core.encryption import SENSITIVE_OTHER_FIELDS as SENSITIVE_OTHER_FIELDS
from app.core.encryption import decrypt_config as decrypt_config
from app.core.encryption import decrypt_sensitive_data as decrypt_sensitive_data
from app.core.encryption import encrypt_sensitive_data as encrypt_sensitive_data
from app.core.permissions import ProjectPermission as ProjectPermission
from app.core.permissions import (
    user_has_project_permission_by_id as user_has_project_permission_by_id,
)
from app.models.agent_task import AgentCheckpoint as AgentCheckpoint
from app.models.agent_task import AgentEvent as AgentEvent
from app.models.agent_task import AgentFinding as AgentFinding
from app.models.agent_task import AgentTask as AgentTask
from app.models.agent_task import AgentTaskStatus as AgentTaskStatus
from app.models.agent_task import AgentTreeNode as AgentTreeNode
from app.models.agent_task import AuditBlackboardNote as AuditBlackboardNote
from app.models.agent_task import AuditSastSignal as AuditSastSignal
from app.models.agent_task import AuditSlice as AuditSlice
from app.models.agent_task import CriticVerdict as CriticVerdict
from app.models.agent_task import FindingStatus as FindingStatus
from app.models.agent_task import VerificationTier as VerificationTier
from app.models.project import Project as Project
from app.models.prompt_template import PromptTemplate as PromptTemplate
from app.models.user_config import UserConfig as UserConfig
from app.services.finding_diff import compute_finding_fingerprint as compute_finding_fingerprint
from app.services.finding_localization_service import (
    localized_finding_attr as localized_finding_attr,
)
from app.services.git_ssh_service import GitSSHOperations as GitSSHOperations
from app.services.llm import LLMError as LLMError
from app.services.llm import LLMService as LLMService
from app.services.llm.allowlist_store import (
    load_runtime_allowed_endpoints as load_runtime_allowed_endpoints,
)
from app.services.llm.factory import LLMFactory as LLMFactory
from app.services.llm.types import FatalLLMError as FatalLLMError
from app.services.masking import resolve_effective_policy as resolve_effective_policy
from app.services.nornelle_stream_hub import (
    publish_nornelle_event_sync_or_async as publish_nornelle_event_sync_or_async,
)
from app.services.report_locale import ReportLocale as ReportLocale
from app.services.suppression_store import get_active_suppression_map as get_active_suppression_map
from app.utils.redaction import redact_log_value as redact_log_value
from app.utils.redaction import redact_secrets as redact_secrets
from app.utils.repo_utils import repository_token as repository_token

from .agents.budget import AuditTokenBudget as AuditTokenBudget
from .agents.prompts import is_chinese_output as is_chinese_output
from .agents.prompts import normalize_output_language as normalize_output_language
from .audit_domain import classify_finding_domain as classify_finding_domain
from .blackboard import models as board_models
from .blackboard.store import apply_blackboard_delta as apply_blackboard_delta
from .blind_reproducer import redact_blind_repro_payload as redact_blind_repro_payload
from .blind_reproducer import (
    sanitize_live_verification_for_response as sanitize_live_verification_for_response,
)
from .blind_reproducer import strip_live_verification_secrets as strip_live_verification_secrets
from .ensemble import decrypt_ensemble_config as decrypt_ensemble_config
from .ensemble import sanitize_ensemble_config as sanitize_ensemble_config
from .extensions import get_audit_engine_provider as get_audit_engine_provider
from .persistence_store import _ps_attr as _ps_attr
from .persistence_store.events_and_artifacts import _activity_log_query as _activity_log_query
from .persistence_store.events_and_artifacts import _add_checkpoint as _add_checkpoint
from .persistence_store.events_and_artifacts import _backticks as _backticks
from .persistence_store.events_and_artifacts import _checkpoint_node as _checkpoint_node
from .persistence_store.events_and_artifacts import _log_inline as _log_inline
from .persistence_store.events_and_artifacts import _markdown_log_event as _markdown_log_event
from .persistence_store.events_and_artifacts import (
    _partition_report_findings as _partition_report_findings,
)
from .persistence_store.events_and_artifacts import _sync_notes as _sync_notes
from .persistence_store.events_and_artifacts import _write_node as _write_node
from .persistence_store.events_and_artifacts import _write_slice as _write_slice
from .persistence_store.events_and_artifacts import build_json_report as build_json_report
from .persistence_store.events_and_artifacts import build_markdown_report as build_markdown_report
from .persistence_store.events_and_artifacts import persist_runtime_event as persist_runtime_event
from .persistence_store.events_and_artifacts import stream_activity_log as stream_activity_log
from .persistence_store.findings_store import sync_pipeline_state as sync_pipeline_state
from .persistence_store.helpers import _DOMAIN_REPORT_TITLES as _DOMAIN_REPORT_TITLES
from .persistence_store.helpers import _EVENT_EXPORT_BATCH_SIZE as _EVENT_EXPORT_BATCH_SIZE
from .persistence_store.helpers import _INTERRUPTED_AGENT_STATUSES as _INTERRUPTED_AGENT_STATUSES
from .persistence_store.helpers import _LIVE_CHECKPOINT_TYPES as _LIVE_CHECKPOINT_TYPES
from .persistence_store.helpers import _LIVE_ONLY_EVENTS as _LIVE_ONLY_EVENTS
from .persistence_store.helpers import (
    _MAX_INTERRUPTION_REASON_CHARS as _MAX_INTERRUPTION_REASON_CHARS,
)
from .persistence_store.helpers import _PRESENCE_LOCK as _PRESENCE_LOCK
from .persistence_store.helpers import _ROLE_LABELS as _ROLE_LABELS
from .persistence_store.helpers import _STATUS_MAP as _STATUS_MAP
from .persistence_store.helpers import _TERMINAL_EVENTS as _TERMINAL_EVENTS
from .persistence_store.helpers import _VALID_AUDIT_DOMAINS as _VALID_AUDIT_DOMAINS
from .persistence_store.helpers import _VALID_ISSUE_DOMAINS as _VALID_ISSUE_DOMAINS
from .persistence_store.helpers import _authorized_worker_project as _authorized_worker_project
from .persistence_store.helpers import _cancel_events as _cancel_events
from .persistence_store.helpers import _checkpoint_task as _checkpoint_task
from .persistence_store.helpers import _claim_run as _claim_run
from .persistence_store.helpers import _clamp as _clamp
from .persistence_store.helpers import _clean_pg_value as _clean_pg_value
from .persistence_store.helpers import (
    _collect_interruption_reasons as _collect_interruption_reasons,
)
from .persistence_store.helpers import _decrypt_role_models as _decrypt_role_models
from .persistence_store.helpers import _dispatch_task_alerts_safely as _dispatch_task_alerts_safely
from .persistence_store.helpers import _encrypt_role_models as _encrypt_role_models
from .persistence_store.helpers import (
    _format_partial_error_message as _format_partial_error_message,
)
from .persistence_store.helpers import (
    _humanize_interruption_reason as _humanize_interruption_reason,
)
from .persistence_store.helpers import _InactiveRun as _InactiveRun
from .persistence_store.helpers import _is_candidate_verified as _is_candidate_verified
from .persistence_store.helpers import _keep_committed_progress as _keep_committed_progress
from .persistence_store.helpers import _load_user_config_bundle as _load_user_config_bundle
from .persistence_store.helpers import _lock_task_row as _lock_task_row
from .persistence_store.helpers import _process_nonce as _process_nonce
from .persistence_store.helpers import _run_match as _run_match
from .persistence_store.helpers import _running_asyncio_tasks as _running_asyncio_tasks
from .persistence_store.helpers import _should_auto_resume_partial as _should_auto_resume_partial
from .persistence_store.helpers import _task_buses as _task_buses
from .persistence_store.helpers import (
    compute_verification_breakdown as compute_verification_breakdown,
)
from .persistence_store.helpers import extract_domain_hotspots as extract_domain_hotspots
from .persistence_store.helpers import get_task_bus as get_task_bus
from .persistence_store.helpers import is_task_cancelled as is_task_cancelled
from .persistence_store.helpers import locked_run_task as locked_run_task
from .persistence_store.helpers import logger as logger
from .persistence_store.helpers import normalize_audit_domain as normalize_audit_domain
from .persistence_store.helpers import normalize_issue_domain as normalize_issue_domain
from .persistence_store.helpers import request_task_cancel as request_task_cancel
from .persistence_store.helpers import runtime_event_to_sse_dict as runtime_event_to_sse_dict
from .persistence_store.helpers import sanitize_agent_config as sanitize_agent_config
from .persistence_store.helpers import task_timeout_seconds as task_timeout_seconds
from .persistence_store.helpers import worker_identity as worker_identity
from .persistence_store.helpers import worker_instance_id as worker_instance_id
from .persistence_store.helpers import worker_presence as worker_presence
from .persistence_store.task_state import _last_write_budget as _last_write_budget
from .persistence_store.task_state import _pin_source as _pin_source
from .persistence_store.task_state import _state_from_tables as _state_from_tables
from .persistence_store.task_state import load_resume_state as load_resume_state
from .persistence_store.task_state import persist_checkpoint as persist_checkpoint
from .persistence_store.task_state import run_v2_task_worker as run_v2_task_worker
from .pipeline import AgentTreeNodeRecord as AgentTreeNodeRecord
from .pipeline import AuditPipelineConfig as AuditPipelineConfig
from .pipeline import AuditPipelineResult as AuditPipelineResult
from .pipeline import _compact_agent_checkpoint as _compact_agent_checkpoint
from .pipeline import build_ensemble_pass_llms as build_ensemble_pass_llms
from .pipeline import build_role_llm_overrides as build_role_llm_overrides
from .pipeline import build_role_llm_service as build_role_llm_service
from .pipeline import merge_role_models as merge_role_models
from .pipeline import run_standalone_audit as run_standalone_audit
from .pipeline import sanitize_role_models as sanitize_role_models
from .runtime import RuntimeEvent as RuntimeEvent
from .runtime import TaskEventBus as TaskEventBus
from .runtime.gateway import is_recoverable_error as is_recoverable_error
from .workspace_loader import cleanup_workspace as cleanup_workspace
from .workspace_loader import load_project_workspace as load_project_workspace
from .workspace_loader import resolve_git_commit_sha as resolve_git_commit_sha
from .workspace_loader import workspace_fingerprint as workspace_fingerprint

__all__ = [
    "_DOMAIN_REPORT_TITLES",
    "_EVENT_EXPORT_BATCH_SIZE",
    "_INTERRUPTED_AGENT_STATUSES",
    "_InactiveRun",
    "_LIVE_CHECKPOINT_TYPES",
    "_LIVE_ONLY_EVENTS",
    "_MAX_INTERRUPTION_REASON_CHARS",
    "_PRESENCE_LOCK",
    "_ROLE_LABELS",
    "_STATUS_MAP",
    "_TERMINAL_EVENTS",
    "_VALID_AUDIT_DOMAINS",
    "_VALID_ISSUE_DOMAINS",
    "_activity_log_query",
    "_add_checkpoint",
    "_authorized_worker_project",
    "_backticks",
    "_cancel_events",
    "_checkpoint_node",
    "_checkpoint_task",
    "_claim_run",
    "_clamp",
    "_clean_pg_value",
    "_collect_interruption_reasons",
    "_decrypt_role_models",
    "_dispatch_task_alerts_safely",
    "_encrypt_role_models",
    "_format_partial_error_message",
    "_humanize_interruption_reason",
    "_is_candidate_verified",
    "_keep_committed_progress",
    "_last_write_budget",
    "_load_user_config_bundle",
    "_lock_task_row",
    "_log_inline",
    "_markdown_log_event",
    "_partition_report_findings",
    "_pin_source",
    "_process_nonce",
    "_ps_attr",
    "_run_match",
    "_running_asyncio_tasks",
    "_should_auto_resume_partial",
    "_state_from_tables",
    "_sync_notes",
    "_task_buses",
    "_write_node",
    "_write_slice",
    "board_models",
    "build_json_report",
    "build_markdown_report",
    "compute_verification_breakdown",
    "extract_domain_hotspots",
    "get_task_bus",
    "is_task_cancelled",
    "load_resume_state",
    "locked_run_task",
    "logger",
    "normalize_audit_domain",
    "normalize_issue_domain",
    "persist_checkpoint",
    "persist_runtime_event",
    "request_task_cancel",
    "run_v2_task_worker",
    "runtime_event_to_sse_dict",
    "sanitize_agent_config",
    "stream_activity_log",
    "sync_pipeline_state",
    "task_timeout_seconds",
    "worker_identity",
    "worker_instance_id",
    "worker_presence",
]
