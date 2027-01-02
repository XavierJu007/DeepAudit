"""Critic review, batching, adaptive dual-critic execution, and arbitration.

Thin backward-compatible facade over ``agents/stages/critic/``.
"""

from __future__ import annotations

import asyncio as asyncio
import json as json
import re as re
from collections import defaultdict as defaultdict
from collections.abc import Iterable as Iterable
from collections.abc import Mapping as Mapping
from collections.abc import Sequence as Sequence
from pathlib import PurePosixPath as PurePosixPath
from typing import Any as Any
from typing import Literal as Literal

from app.services.llm.types import FatalLLMError as FatalLLMError
from app.utils.redaction import redact_secrets as redact_secrets

from ...audit_domain import normalize_audit_domain as normalize_audit_domain
from ...blackboard import AuditBlackboard as AuditBlackboard
from ...blackboard import CandidateFinding as CandidateFinding
from ...blackboard.artifacts import MAX_INLINE_CHARS as MAX_INLINE_CHARS
from ...blackboard.artifacts import MAX_INLINE_LINES as MAX_INLINE_LINES
from ...framework_truth import format_truth_prompt_digest as format_truth_prompt_digest
from ...intelligence._detection import TEST_PATH as TEST_PATH
from ...pipeline import AgentTreeNodeRecord as AgentTreeNodeRecord
from ...pipeline import _compact_agent_checkpoint as _compact_agent_checkpoint
from ...review_batcher import effective_finding_domain as effective_finding_domain
from ...review_batcher import group_findings_for_critic as group_findings_for_critic
from ...review_batcher import (
    should_use_adaptive_dual_critic as should_use_adaptive_dual_critic,
)
from ...runtime import AgentConfig as AgentConfig
from ...runtime import AgentRunner as AgentRunner
from ...runtime import ContextManager as ContextManager
from ...runtime import ModelRole as ModelRole
from ...runtime.gateway import is_recoverable_error as is_recoverable_error
from ...runtime.tool_protocol import BaseAuditTool as BaseAuditTool
from ...runtime.tool_protocol import ToolExecutionResult as ToolExecutionResult
from ...tools import AuditToolContext as AuditToolContext
from ...tools._base import NonEmpty as NonEmpty
from ...tools._base import ToolArgs as ToolArgs
from ...tools.source import CodeSearchTool as CodeSearchTool
from ...tools.source import ReadCodeTool as ReadCodeTool
from ...tools.source import SymbolNavTool as SymbolNavTool
from ...tools.source import TraceCallChainTool as TraceCallChainTool
from ..assignments import assignment_tools as assignment_tools
from ..budget import AuditGateway as AuditGateway
from ..prompts import CRITIC_SKEPTIC_ADDENDUM as CRITIC_SKEPTIC_ADDENDUM
from ..prompts import VERIFIER_SYSTEM_PROMPT as VERIFIER_SYSTEM_PROMPT
from ..prompts import is_chinese_output as is_chinese_output
from ..prompts import select_critic_prompt as select_critic_prompt
from . import _FAILED_ATTEMPTS as _FAILED_ATTEMPTS
from . import _REACHABILITY_RANK as _REACHABILITY_RANK
from . import _SEVERITY_RANK as _SEVERITY_RANK
from . import _SEVERITY_STEP_DOWN as _SEVERITY_STEP_DOWN
from . import _VERIFIER_OUTPUT_LIMIT_GUARD as _VERIFIER_OUTPUT_LIMIT_GUARD
from . import _VERIFIER_OUTPUT_LIMIT_GUARD_ZH as _VERIFIER_OUTPUT_LIMIT_GUARD_ZH
from . import _candidate_test_files as _candidate_test_files
from . import _collect_related_candidates as _collect_related_candidates
from . import _is_verification_complete as _is_verification_complete
from . import _orch_attr as _orch_attr
from . import _sanitize_ux_value as _sanitize_ux_value
from . import _should_fast_path_verifier as _should_fast_path_verifier
from .contracts import _StageHostMixin as _StageHostMixin
from .critic import _cs_attr as _cs_attr
from .critic import _resolve_critic_attr as _resolve_critic_attr
from .critic.arbitration import CriticArbitrationMixin as CriticArbitrationMixin
from .critic.contracts import (
    _ARBITER_SYSTEM_PROMPT as _ARBITER_SYSTEM_PROMPT,
)
from .critic.contracts import (
    _EXT_TO_LANG as _EXT_TO_LANG,
)
from .critic.contracts import (
    _MAX_ARBITRATIONS as _MAX_ARBITRATIONS,
)
from .critic.contracts import (
    _MAX_DUAL_CRITIC_ARBITRATIONS as _MAX_DUAL_CRITIC_ARBITRATIONS,
)
from .critic.contracts import (
    _SANITIZER_CLAIM_RE as _SANITIZER_CLAIM_RE,
)
from .critic.contracts import (
    _SANITIZER_CLAIM_ZH_RE as _SANITIZER_CLAIM_ZH_RE,
)
from .critic.contracts import (
    _ArbiterDecisionArgs as _ArbiterDecisionArgs,
)
from .critic.contracts import (
    _ArbiterDecisionTool as _ArbiterDecisionTool,
)
from .critic.contracts import (
    _CriticHostMixin as _CriticHostMixin,
)
from .critic.contracts import (
    _extract_sanitizer_proof_inputs as _extract_sanitizer_proof_inputs,
)
from .critic.contracts import (
    _lower_severity as _lower_severity,
)
from .critic.contracts import (
    _merge_counter_evidence as _merge_counter_evidence,
)
from .critic.contracts import (
    _references_sanitizer_claim as _references_sanitizer_claim,
)
from .critic.dual_critic import DualCriticMixin as DualCriticMixin
from .critic.prompt_and_proof import (
    CriticPromptAndProofMixin as CriticPromptAndProofMixin,
)
from .critic.review_runner import CriticReviewRunnerMixin as CriticReviewRunnerMixin


class CriticStageMixin(
    CriticPromptAndProofMixin,
    CriticArbitrationMixin,
    DualCriticMixin,
    CriticReviewRunnerMixin,
):
    """Single/batch Critic review, dual-critic consensus, arbitration, and prompt guards."""


__all__ = [
    "AgentConfig",
    "AgentRunner",
    "AgentTreeNodeRecord",
    "Any",
    "AuditBlackboard",
    "AuditGateway",
    "AuditToolContext",
    "BaseAuditTool",
    "CRITIC_SKEPTIC_ADDENDUM",
    "CandidateFinding",
    "CodeSearchTool",
    "ContextManager",
    "CriticArbitrationMixin",
    "CriticPromptAndProofMixin",
    "CriticReviewRunnerMixin",
    "CriticStageMixin",
    "DualCriticMixin",
    "FatalLLMError",
    "Iterable",
    "Literal",
    "MAX_INLINE_CHARS",
    "MAX_INLINE_LINES",
    "Mapping",
    "ModelRole",
    "NonEmpty",
    "PurePosixPath",
    "ReadCodeTool",
    "Sequence",
    "SymbolNavTool",
    "TEST_PATH",
    "ToolArgs",
    "ToolExecutionResult",
    "TraceCallChainTool",
    "VERIFIER_SYSTEM_PROMPT",
    "_ARBITER_SYSTEM_PROMPT",
    "_ArbiterDecisionArgs",
    "_ArbiterDecisionTool",
    "_CriticHostMixin",
    "_EXT_TO_LANG",
    "_FAILED_ATTEMPTS",
    "_MAX_ARBITRATIONS",
    "_MAX_DUAL_CRITIC_ARBITRATIONS",
    "_REACHABILITY_RANK",
    "_SANITIZER_CLAIM_RE",
    "_SANITIZER_CLAIM_ZH_RE",
    "_SEVERITY_RANK",
    "_SEVERITY_STEP_DOWN",
    "_StageHostMixin",
    "_VERIFIER_OUTPUT_LIMIT_GUARD",
    "_VERIFIER_OUTPUT_LIMIT_GUARD_ZH",
    "_candidate_test_files",
    "_collect_related_candidates",
    "_compact_agent_checkpoint",
    "_cs_attr",
    "_extract_sanitizer_proof_inputs",
    "_is_verification_complete",
    "_lower_severity",
    "_merge_counter_evidence",
    "_orch_attr",
    "_references_sanitizer_claim",
    "_resolve_critic_attr",
    "_sanitize_ux_value",
    "_should_fast_path_verifier",
    "assignment_tools",
    "asyncio",
    "defaultdict",
    "effective_finding_domain",
    "format_truth_prompt_digest",
    "group_findings_for_critic",
    "is_chinese_output",
    "is_recoverable_error",
    "json",
    "normalize_audit_domain",
    "re",
    "redact_secrets",
    "select_critic_prompt",
    "should_use_adaptive_dual_critic",
]
