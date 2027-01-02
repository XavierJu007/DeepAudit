"""Grounded interactive Audit Copilot service backed by CodeIndex, CallSupergraph, sandbox, and HardGate.

Implementation lives in ``copilot_pkg/``; this module is a thin backward-compatible
facade re-exporting the public API, internal helpers, and monkeypatchable collaborators.
"""

from __future__ import annotations

from app.core.encryption import (
    SENSITIVE_LLM_FIELDS as SENSITIVE_LLM_FIELDS,
)
from app.core.encryption import (
    SENSITIVE_OTHER_FIELDS as SENSITIVE_OTHER_FIELDS,
)
from app.core.encryption import (
    decrypt_config as decrypt_config,
)
from app.models.agent_task import (
    AgentFinding as AgentFinding,
)
from app.models.agent_task import (
    AgentTask as AgentTask,
)
from app.models.agent_task import (
    AuditBlackboardNote as AuditBlackboardNote,
)
from app.models.agent_task import (
    CriticVerdict as CriticVerdict,
)
from app.models.agent_task import (
    FindingStatus as FindingStatus,
)
from app.models.agent_task import (
    VerificationTier as VerificationTier,
)
from app.models.user_config import UserConfig as UserConfig
from app.services.llm import LLMError as LLMError
from app.services.llm import LLMService as LLMService
from app.services.llm.allowlist_store import (
    load_runtime_allowed_endpoints as load_runtime_allowed_endpoints,
)
from app.services.llm.types import FatalLLMError as FatalLLMError
from app.services.llm.types import sanitized_llm_detail as sanitized_llm_detail
from app.utils.redaction import redact_secrets as redact_secrets

from .blackboard.hard_gate import HardGateValidator as HardGateValidator
from .blackboard.models import CandidateFinding as CandidateFinding
from .blackboard.models import EvidenceStep as EvidenceStep
from .call_chain_engine import CallSupergraph as CallSupergraph
from .copilot_pkg import _copilot_attr as _copilot_attr
from .copilot_pkg.constants import (
    _CITED_LOC_RE as _CITED_LOC_RE,
)
from .copilot_pkg.constants import (
    _DRIVE_PREFIX_RE as _DRIVE_PREFIX_RE,
)
from .copilot_pkg.constants import (
    _EVIDENCE_ROLE_MAP as _EVIDENCE_ROLE_MAP,
)
from .copilot_pkg.constants import (
    _EXTRA_LANGUAGE_BY_SUFFIX as _EXTRA_LANGUAGE_BY_SUFFIX,
)
from .copilot_pkg.constants import (
    _FENCED_BLOCK_RE as _FENCED_BLOCK_RE,
)
from .copilot_pkg.constants import (
    _MAX_FENCED_INNER_CHARS as _MAX_FENCED_INNER_CHARS,
)
from .copilot_pkg.constants import (
    _MAX_TOOL_OUTPUT_CHARS as _MAX_TOOL_OUTPUT_CHARS,
)
from .copilot_pkg.constants import (
    _VALID_SEVERITIES as _VALID_SEVERITIES,
)
from .copilot_pkg.constants import (
    MAX_COPILOT_HISTORY_MESSAGES as MAX_COPILOT_HISTORY_MESSAGES,
)
from .copilot_pkg.constants import (
    MAX_COPILOT_TURNS as MAX_COPILOT_TURNS,
)
from .copilot_pkg.constants import (
    MAX_SOURCE_PREVIEW_LINES as MAX_SOURCE_PREVIEW_LINES,
)
from .copilot_pkg.constants import (
    CopilotUnavailableError as CopilotUnavailableError,
)
from .copilot_pkg.context_and_tools import (
    _build_context_digest as _build_context_digest,
)
from .copilot_pkg.context_and_tools import (
    _clip_tool_text as _clip_tool_text,
)
from .copilot_pkg.context_and_tools import (
    _copilot_tools_schema as _copilot_tools_schema,
)
from .copilot_pkg.context_and_tools import (
    _serialize_tool_output as _serialize_tool_output,
)
from .copilot_pkg.finding_promotion import (
    _handle_propose_finding as _handle_propose_finding,
)
from .copilot_pkg.finding_promotion import (
    _increment_task_finding_counters as _increment_task_finding_counters,
)
from .copilot_pkg.llm_routing import (
    build_copilot_llm_service as build_copilot_llm_service,
)
from .copilot_pkg.llm_routing import (
    get_copilot_history as get_copilot_history,
)
from .copilot_pkg.orchestrator import ask_copilot as ask_copilot
from .copilot_pkg.source_files import (
    _extract_cited_locations_from_text as _extract_cited_locations_from_text,
)
from .copilot_pkg.source_files import (
    detect_source_language as detect_source_language,
)
from .copilot_pkg.source_files import (
    normalize_repo_rel_path as normalize_repo_rel_path,
)
from .copilot_pkg.source_files import (
    read_source_file_lines as read_source_file_lines,
)
from .copilot_pkg.source_files import (
    resolve_confined_file as resolve_confined_file,
)
from .copilot_pkg.tool_executor import CopilotToolExecutor as CopilotToolExecutor
from .intelligence.indexer import MAX_FILE_BYTES as MAX_FILE_BYTES
from .intelligence.indexer import CodeIndex as CodeIndex
from .intelligence.languages import LANGUAGE_BY_SUFFIX as LANGUAGE_BY_SUFFIX
from .persistence import _decrypt_role_models as _decrypt_role_models
from .pipeline import _construct_role_llm_service as _construct_role_llm_service
from .pipeline import merge_role_models as merge_role_models
from .poc_replay_service import replay_in_sandbox as replay_in_sandbox
from .prompt_defense import generate_fence_nonce as generate_fence_nonce
from .prompt_defense import wrap_untrusted_code as wrap_untrusted_code
from .sandbox.manager import SandboxProtocol as SandboxProtocol
from .sandbox.models import SandboxSpec as SandboxSpec
from .variant_sweeper import _iter_source_files as _iter_source_files
from .variant_sweeper import _read_text_file as _read_text_file
from .variant_sweeper import validate_custom_pattern as validate_custom_pattern

__all__ = [
    "MAX_COPILOT_HISTORY_MESSAGES",
    "MAX_COPILOT_TURNS",
    "MAX_FILE_BYTES",
    "MAX_SOURCE_PREVIEW_LINES",
    "LANGUAGE_BY_SUFFIX",
    "SENSITIVE_LLM_FIELDS",
    "SENSITIVE_OTHER_FIELDS",
    "AgentFinding",
    "AgentTask",
    "AuditBlackboardNote",
    "CallSupergraph",
    "CandidateFinding",
    "CodeIndex",
    "CopilotToolExecutor",
    "CopilotUnavailableError",
    "CriticVerdict",
    "EvidenceStep",
    "FatalLLMError",
    "FindingStatus",
    "HardGateValidator",
    "LLMError",
    "LLMService",
    "SandboxProtocol",
    "SandboxSpec",
    "UserConfig",
    "VerificationTier",
    "ask_copilot",
    "build_copilot_llm_service",
    "decrypt_config",
    "detect_source_language",
    "generate_fence_nonce",
    "get_copilot_history",
    "load_runtime_allowed_endpoints",
    "merge_role_models",
    "normalize_repo_rel_path",
    "read_source_file_lines",
    "redact_secrets",
    "replay_in_sandbox",
    "resolve_confined_file",
    "sanitized_llm_detail",
    "validate_custom_pattern",
    "wrap_untrusted_code",
    "_CITED_LOC_RE",
    "_DRIVE_PREFIX_RE",
    "_EVIDENCE_ROLE_MAP",
    "_EXTRA_LANGUAGE_BY_SUFFIX",
    "_FENCED_BLOCK_RE",
    "_MAX_FENCED_INNER_CHARS",
    "_MAX_TOOL_OUTPUT_CHARS",
    "_VALID_SEVERITIES",
    "_build_context_digest",
    "_clip_tool_text",
    "_construct_role_llm_service",
    "_copilot_attr",
    "_copilot_tools_schema",
    "_decrypt_role_models",
    "_extract_cited_locations_from_text",
    "_handle_propose_finding",
    "_increment_task_finding_counters",
    "_iter_source_files",
    "_read_text_file",
    "_serialize_tool_output",
]
