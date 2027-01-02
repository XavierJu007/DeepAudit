"""Hunter execution, ensemble passes, hybrid Joern enrichment, and tiered KV-cache routing.

Thin backward-compatible facade over ``agents/stages/hunter/``.
"""

from __future__ import annotations

import asyncio as asyncio
import hashlib as hashlib
import json as json
import os as os
from collections import defaultdict as defaultdict
from collections.abc import Awaitable as Awaitable
from collections.abc import Callable as Callable
from collections.abc import Iterable as Iterable
from collections.abc import Mapping as Mapping
from copy import deepcopy as deepcopy
from itertools import chain as chain
from itertools import islice as islice
from pathlib import Path as Path
from pathlib import PurePosixPath as PurePosixPath
from time import monotonic as monotonic
from typing import Any as Any

from app.services.llm.tiered_routing import select_funnel_stage as select_funnel_stage
from app.services.llm.tiered_routing import select_hunter_tier as select_hunter_tier

from ...audit_domain import normalize_audit_domain as normalize_audit_domain
from ...blackboard import AuditBlackboard as AuditBlackboard
from ...blackboard import AuditSlice as AuditSlice
from ...blackboard import CandidateFinding as CandidateFinding
from ...blackboard.artifacts import MAX_INLINE_CHARS as MAX_INLINE_CHARS
from ...blackboard.artifacts import MAX_INLINE_LINES as MAX_INLINE_LINES
from ...blackboard.store import blackboard_delta as blackboard_delta
from ...ensemble import EnsemblePassOutcome as EnsemblePassOutcome
from ...ensemble import merge_ensemble_pass_findings as merge_ensemble_pass_findings
from ...ensemble import order_slices_for_pass as order_slices_for_pass
from ...evidence_prefetch import ToolResultMemo as ToolResultMemo
from ...evidence_prefetch import build_slice_prefetch_packet as build_slice_prefetch_packet
from ...extensions.pack_loader import redact_checkpoint_history as redact_checkpoint_history
from ...intelligence._detection import TEST_PATH as TEST_PATH
from ...intelligence.backends import ProjectTaintSpec as ProjectTaintSpec
from ...intelligence.hybrid_joern import (
    run_hybrid_joern_enrichment as run_hybrid_joern_enrichment,
)
from ...pipeline import AgentTreeNodeRecord as AgentTreeNodeRecord
from ...pipeline import _compact_agent_checkpoint as _compact_agent_checkpoint
from ...pipeline import build_ensemble_pass_llms as build_ensemble_pass_llms
from ...pipeline import select_adaptive_role_llm as select_adaptive_role_llm
from ...recon_model import format_recon_prompt_context as format_recon_prompt_context
from ...review_batcher import group_findings_for_critic as group_findings_for_critic
from ...runtime import AgentConfig as AgentConfig
from ...runtime import AgentRunner as AgentRunner
from ...runtime import ContextManager as ContextManager
from ...runtime import ModelRole as ModelRole
from ...runtime.gateway import is_context_poisoning_error as is_context_poisoning_error
from ...runtime.gateway import is_recoverable_error as is_recoverable_error
from ...runtime.loop import blackboard_arguments as blackboard_arguments
from ...sandbox import PersistentSandbox as PersistentSandbox
from ...tools import AuditToolContext as AuditToolContext
from ..assignments import _AssignedSubmission as _AssignedSubmission
from ..assignments import assignment_tools as assignment_tools
from ..budget import AuditGateway as AuditGateway
from ..prompts import QUICK_REVIEW_SYSTEM_PROMPT as QUICK_REVIEW_SYSTEM_PROMPT
from ..prompts import is_chinese_output as is_chinese_output
from ..prompts import select_hunter_prompt as select_hunter_prompt
from . import _DEFAULT_PERSISTENT_SANDBOX as _DEFAULT_PERSISTENT_SANDBOX
from . import _MAX_POISONING_IN_NODE_RETRIES as _MAX_POISONING_IN_NODE_RETRIES
from . import _MAX_POISONING_TOTAL_RETRIES as _MAX_POISONING_TOTAL_RETRIES
from . import _VERIFIER_OUTPUT_LIMIT_GUARD as _VERIFIER_OUTPUT_LIMIT_GUARD
from . import _VERIFIER_OUTPUT_LIMIT_GUARD_ZH as _VERIFIER_OUTPUT_LIMIT_GUARD_ZH
from . import _add_reused_finding as _add_reused_finding
from . import _candidate_test_files as _candidate_test_files
from . import _extract_recon_routes as _extract_recon_routes
from . import (
    _is_recoverable_ephemeral_sandbox_checkpoint as _is_recoverable_ephemeral_sandbox_checkpoint,
)
from . import _is_recoverable_poisoning_checkpoint as _is_recoverable_poisoning_checkpoint
from . import _is_verification_complete as _is_verification_complete
from . import _orch_attr as _orch_attr
from . import _sanitize_ux_value as _sanitize_ux_value
from . import _should_fast_path_verifier as _should_fast_path_verifier
from .hunter import _hs_attr as _hs_attr
from .hunter import _resolve_stage_attr as _resolve_stage_attr
from .hunter.agent_runner import AgentRunnerMixin
from .hunter.contracts import (
    _DEFAULT_RUN_HYBRID_JOERN_ENRICHMENT as _DEFAULT_RUN_HYBRID_JOERN_ENRICHMENT,
)
from .hunter.contracts import _FULL_SLICE_INTERVAL as _FULL_SLICE_INTERVAL
from .hunter.contracts import (
    _MAX_SEMANTIC_CACHE_FILE_BYTES as _MAX_SEMANTIC_CACHE_FILE_BYTES,
)
from .hunter.contracts import (
    _STANDARD_EXTERNAL_HUNTER_ROLES as _STANDARD_EXTERNAL_HUNTER_ROLES,
)
from .hunter.contracts import _extract_model_id as _extract_model_id
from .hunter.contracts import (
    _resolve_slice_semantic_cache_path as _resolve_slice_semantic_cache_path,
)
from .hunter.ensemble import HunterEnsembleMixin
from .hunter.semantic_cache import SliceSemanticCacheMixin
from .hunter.slice_pool import HunterSlicePoolMixin
from .hunter.task_and_joern import HunterTaskAndJoernMixin


class HunterStageMixin(
    AgentRunnerMixin,
    SliceSemanticCacheMixin,
    HunterTaskAndJoernMixin,
    HunterSlicePoolMixin,
    HunterEnsembleMixin,
):
    """Agent runner wrapper, slice hunter pool, ensemble passes, hybrid Joern, and tier routing."""


__all__ = [
    "AgentConfig",
    "AgentRunner",
    "AgentTreeNodeRecord",
    "Any",
    "AuditBlackboard",
    "AuditGateway",
    "AuditSlice",
    "AuditToolContext",
    "Awaitable",
    "Callable",
    "CandidateFinding",
    "ContextManager",
    "EnsemblePassOutcome",
    "HunterStageMixin",
    "Iterable",
    "MAX_INLINE_CHARS",
    "MAX_INLINE_LINES",
    "Mapping",
    "ModelRole",
    "Path",
    "PersistentSandbox",
    "ProjectTaintSpec",
    "PurePosixPath",
    "QUICK_REVIEW_SYSTEM_PROMPT",
    "TEST_PATH",
    "ToolResultMemo",
    "_AssignedSubmission",
    "_DEFAULT_PERSISTENT_SANDBOX",
    "_DEFAULT_RUN_HYBRID_JOERN_ENRICHMENT",
    "_FULL_SLICE_INTERVAL",
    "_MAX_POISONING_IN_NODE_RETRIES",
    "_MAX_POISONING_TOTAL_RETRIES",
    "_MAX_SEMANTIC_CACHE_FILE_BYTES",
    "_STANDARD_EXTERNAL_HUNTER_ROLES",
    "_VERIFIER_OUTPUT_LIMIT_GUARD",
    "_VERIFIER_OUTPUT_LIMIT_GUARD_ZH",
    "_add_reused_finding",
    "_candidate_test_files",
    "_compact_agent_checkpoint",
    "_extract_model_id",
    "_extract_recon_routes",
    "_hs_attr",
    "_is_recoverable_ephemeral_sandbox_checkpoint",
    "_is_recoverable_poisoning_checkpoint",
    "_is_verification_complete",
    "_orch_attr",
    "_resolve_slice_semantic_cache_path",
    "_resolve_stage_attr",
    "_sanitize_ux_value",
    "_should_fast_path_verifier",
    "assignment_tools",
    "asyncio",
    "blackboard_arguments",
    "blackboard_delta",
    "build_ensemble_pass_llms",
    "build_slice_prefetch_packet",
    "chain",
    "deepcopy",
    "defaultdict",
    "format_recon_prompt_context",
    "group_findings_for_critic",
    "hashlib",
    "is_chinese_output",
    "is_context_poisoning_error",
    "is_recoverable_error",
    "islice",
    "json",
    "merge_ensemble_pass_findings",
    "monotonic",
    "normalize_audit_domain",
    "order_slices_for_pass",
    "os",
    "redact_checkpoint_history",
    "run_hybrid_joern_enrichment",
    "select_adaptive_role_llm",
    "select_funnel_stage",
    "select_hunter_prompt",
    "select_hunter_tier",
]
