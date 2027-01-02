"""Phase 0 reconnaissance, parallel DAG execution, taint ingestion, and slice planning.

Thin backward-compatible facade over ``agents/stages/phase0/``.
"""

from __future__ import annotations

import asyncio as asyncio
import hashlib as hashlib
import json as json
import os as os
import re as re
from collections import defaultdict as defaultdict
from collections.abc import Mapping as Mapping
from collections.abc import Sequence as Sequence
from contextlib import AsyncExitStack as AsyncExitStack
from dataclasses import asdict as asdict
from pathlib import Path as Path
from typing import Any as Any

from docker.errors import DockerException as DockerException

from app.services.code_stats import compute_code_stats as compute_code_stats
from app.services.llm.prompt_cache import build_stable_shared_prefix as build_stable_shared_prefix
from app.utils.async_utils import prepare_in_thread as prepare_in_thread

from ...blackboard import AuditBlackboard as AuditBlackboard
from ...blackboard import AuditSlice as AuditSlice
from ...blackboard import CandidateFinding as CandidateFinding
from ...blackboard import CustomTaintSpec as CustomTaintSpec
from ...blackboard import HardGateValidator as HardGateValidator
from ...blackboard import SastSignal as SastSignal
from ...business_logic_analyzer import (
    analyze_business_logic_anomalies as analyze_business_logic_anomalies,
)
from ...business_logic_analyzer import (
    build_business_logic_slice_seeds as build_business_logic_slice_seeds,
)
from ...call_chain_engine import CallSupergraph as CallSupergraph
from ...call_chain_engine import TracedCallChain as TracedCallChain
from ...call_chain_engine import _merge_llm_summary as _merge_llm_summary
from ...coverage_ledger import build_coverage_ledger as build_coverage_ledger
from ...framework_truth import extract_framework_truth as extract_framework_truth
from ...framework_truth import format_truth_prompt_digest as format_truth_prompt_digest
from ...fullstack_analyzer import analyze_fullstack_gaps as analyze_fullstack_gaps
from ...fullstack_analyzer import build_fullstack_slice_seeds as build_fullstack_slice_seeds
from ...grounding import expand_diff_with_callers as expand_diff_with_callers
from ...impact_cone import compute_impact_cone as compute_impact_cone
from ...intelligence import CodeIndex as CodeIndex
from ...intelligence import CodeIntelligenceService as CodeIntelligenceService
from ...intelligence import LSPBridge as LSPBridge
from ...intelligence._detection import TEST_PATH as TEST_PATH
from ...intelligence.backends import ProjectTaintSpec as ProjectTaintSpec
from ...intelligence.backends import TaintBackendResult as TaintBackendResult
from ...intelligence.backends import create_taint_backend as create_taint_backend
from ...phase0_scheduler import Phase0BatchResult as Phase0BatchResult
from ...phase0_scheduler import run_phase0_dag as run_phase0_dag
from ...reachable_sca import analyze_gadget_reachability as analyze_gadget_reachability
from ...recon_model import build_recon_model as build_recon_model
from ...recon_model import format_recon_prompt_context as format_recon_prompt_context
from ...repo_snapshot import IncrementalSnapshotCache as IncrementalSnapshotCache
from ...repo_snapshot import build_repo_snapshot as build_repo_snapshot
from ...route_matrix import extract_route_matrix as extract_route_matrix
from ...runtime import ModelRole as ModelRole
from ...sandbox import PersistentSandbox as PersistentSandbox
from ...sandbox import SandboxImageRouter as SandboxImageRouter
from ...sandbox import SandboxSpec as SandboxSpec
from ...sast import BaselineSastRunner as BaselineSastRunner
from ...sast import CustomRuleRunner as CustomRuleRunner
from ...sast.local_fallback import (
    is_host_sast_fallback_enabled as is_host_sast_fallback_enabled,
)
from ...sast.local_fallback import (
    run_host_static_fallback as run_host_static_fallback,
)
from ...second_order_bridge import build_second_order_bridges as build_second_order_bridges
from ...semantic_cache import SemanticCache as SemanticCache
from ...workspace_loader import DiffScope as DiffScope
from ...workspace_loader import resolve_git_diff_scope as resolve_git_diff_scope
from ..prompts import select_architect_prompt as select_architect_prompt
from ..slicer import MAX_VARIANT_SLICES as MAX_VARIANT_SLICES
from . import _HIGH_SEVERITIES as _HIGH_SEVERITIES
from . import _extract_truth_anomalies as _extract_truth_anomalies
from . import _orch_attr as _orch_attr
from . import _sanitize_ux_value as _sanitize_ux_value
from .contracts import _StageHostMixin as _StageHostMixin
from .phase0 import _p0_attr as _p0_attr
from .phase0 import _resolve_phase0_attr as _resolve_phase0_attr
from .phase0.analyzers import Phase0AnalyzersMixin
from .phase0.architect_and_slicing import Phase0ArchitectAndSlicingMixin
from .phase0.baseline import Phase0BaselineMixin
from .phase0.call_chains import Phase0CallChainsMixin
from .phase0.indexing_and_sast import Phase0SastAndTaintMixin
from .phase0.indexing_and_sast import _build_index as _build_index
from .phase0.indexing_and_sast import _open_incremental_index as _open_incremental_index


class Phase0ReconMixin(
    Phase0BaselineMixin,
    Phase0SastAndTaintMixin,
    Phase0AnalyzersMixin,
    Phase0CallChainsMixin,
    Phase0ArchitectAndSlicingMixin,
):
    """Phase 0 baseline indexing, DAG analyzers, taint ingestion, Architect, and slicing."""


__all__ = [
    "Any",
    "AsyncExitStack",
    "AuditBlackboard",
    "AuditSlice",
    "BaselineSastRunner",
    "CallSupergraph",
    "CandidateFinding",
    "CodeIndex",
    "CodeIntelligenceService",
    "CustomRuleRunner",
    "CustomTaintSpec",
    "DiffScope",
    "DockerException",
    "HardGateValidator",
    "IncrementalSnapshotCache",
    "LSPBridge",
    "MAX_VARIANT_SLICES",
    "Mapping",
    "ModelRole",
    "Path",
    "PersistentSandbox",
    "Phase0BatchResult",
    "Phase0ReconMixin",
    "ProjectTaintSpec",
    "SastSignal",
    "SandboxImageRouter",
    "SandboxSpec",
    "SemanticCache",
    "Sequence",
    "TEST_PATH",
    "TaintBackendResult",
    "TracedCallChain",
    "_HIGH_SEVERITIES",
    "_StageHostMixin",
    "_build_index",
    "_extract_truth_anomalies",
    "_merge_llm_summary",
    "_open_incremental_index",
    "_orch_attr",
    "_p0_attr",
    "_resolve_phase0_attr",
    "_sanitize_ux_value",
    "analyze_business_logic_anomalies",
    "analyze_fullstack_gaps",
    "analyze_gadget_reachability",
    "asdict",
    "asyncio",
    "build_business_logic_slice_seeds",
    "build_coverage_ledger",
    "build_fullstack_slice_seeds",
    "build_recon_model",
    "build_repo_snapshot",
    "build_second_order_bridges",
    "build_stable_shared_prefix",
    "compute_code_stats",
    "compute_impact_cone",
    "create_taint_backend",
    "defaultdict",
    "expand_diff_with_callers",
    "extract_framework_truth",
    "extract_route_matrix",
    "format_recon_prompt_context",
    "format_truth_prompt_digest",
    "hashlib",
    "is_host_sast_fallback_enabled",
    "json",
    "os",
    "prepare_in_thread",
    "re",
    "resolve_git_diff_scope",
    "run_host_static_fallback",
    "run_phase0_dag",
    "select_architect_prompt",
]
