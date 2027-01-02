"""Blackboard snapshots, checkpoint persistence/restore, and cross-run security memory.

Thin backward-compatible facade over ``agents/stages/memory_checkpoint_pkg/``.
"""

from __future__ import annotations

import asyncio as asyncio
import hashlib as hashlib
import logging as logging
import statistics as statistics
from collections import defaultdict as defaultdict
from collections.abc import Iterable as Iterable
from collections.abc import Mapping as Mapping
from collections.abc import Sequence as Sequence
from copy import deepcopy as deepcopy
from datetime import UTC as UTC
from datetime import datetime as datetime
from pathlib import Path as Path
from time import monotonic as monotonic
from typing import Any as Any
from typing import cast as cast

from ...blackboard import AuditBlackboard as AuditBlackboard
from ...blackboard import AuditSlice as AuditSlice
from ...blackboard import CandidateFinding as CandidateFinding
from ...blackboard import DefensePrimitive as DefensePrimitive
from ...blackboard import FunctionSummary as FunctionSummary
from ...call_chain_engine import CompositionalSummaryRecord as CompositionalSummaryRecord
from ...grounding import _resolve_safe_path as _resolve_safe_path
from ...pipeline import AgentTreeNodeRecord as AgentTreeNodeRecord
from ...pipeline import AuditCoverage as AuditCoverage
from ...pipeline import AuditPipelineResult as AuditPipelineResult
from ...pipeline import AuditStatus as AuditStatus
from ...pipeline import AuditUsage as AuditUsage
from ...pipeline import _compact_agent_checkpoint as _compact_agent_checkpoint
from ...project_security_memory import ProjectSecurityMemory as ProjectSecurityMemory
from . import _add_reused_finding as _add_reused_finding
from . import _append_reasoning_notes as _append_reasoning_notes
from . import _items_from_collection as _items_from_collection
from . import _orch_attr as _orch_attr
from . import _sanitize_ux_string as _sanitize_ux_string
from . import _sanitize_ux_value as _sanitize_ux_value
from .contracts import _StageHostMixin as _StageHostMixin
from .memory_checkpoint_pkg import _mc_attr as _mc_attr
from .memory_checkpoint_pkg import _resolve_mc_attr as _resolve_mc_attr
from .memory_checkpoint_pkg.checkpoint_state import (
    CheckpointStateMixin as CheckpointStateMixin,
)
from .memory_checkpoint_pkg.contracts import (
    _MemoryCheckpointHostMixin as _MemoryCheckpointHostMixin,
)
from .memory_checkpoint_pkg.helpers import (
    _SLICE_MEMORY_REVIEW_FIELDS as _SLICE_MEMORY_REVIEW_FIELDS,
)
from .memory_checkpoint_pkg.helpers import (
    _compute_file_hashes as _compute_file_hashes,
)
from .memory_checkpoint_pkg.helpers import (
    _strip_review_fields_for_slice_memory as _strip_review_fields_for_slice_memory,
)
from .memory_checkpoint_pkg.project_memory import (
    ProjectMemoryMixin as ProjectMemoryMixin,
)
from .memory_checkpoint_pkg.slice_memory_ops import (
    SliceMemoryMixin as SliceMemoryMixin,
)
from .memory_checkpoint_pkg.telemetry_and_ux import (
    TelemetryAndUxMixin as TelemetryAndUxMixin,
)

logger = logging.getLogger(__name__)


class MemoryCheckpointMixin(
    CheckpointStateMixin,
    ProjectMemoryMixin,
    SliceMemoryMixin,
    TelemetryAndUxMixin,
):
    """Snapshot/sync/checkpoint management, stage telemetry, and project/slice security memory."""


__all__ = [
    "AgentTreeNodeRecord",
    "Any",
    "AuditBlackboard",
    "AuditCoverage",
    "AuditPipelineResult",
    "AuditSlice",
    "AuditStatus",
    "AuditUsage",
    "CandidateFinding",
    "CheckpointStateMixin",
    "CompositionalSummaryRecord",
    "DefensePrimitive",
    "FunctionSummary",
    "Iterable",
    "Mapping",
    "MemoryCheckpointMixin",
    "Path",
    "ProjectMemoryMixin",
    "ProjectSecurityMemory",
    "Sequence",
    "SliceMemoryMixin",
    "TelemetryAndUxMixin",
    "UTC",
    "_MemoryCheckpointHostMixin",
    "_SLICE_MEMORY_REVIEW_FIELDS",
    "_StageHostMixin",
    "_add_reused_finding",
    "_append_reasoning_notes",
    "_compact_agent_checkpoint",
    "_compute_file_hashes",
    "_items_from_collection",
    "_mc_attr",
    "_orch_attr",
    "_resolve_mc_attr",
    "_resolve_safe_path",
    "_sanitize_ux_string",
    "_sanitize_ux_value",
    "_strip_review_fields_for_slice_memory",
    "asyncio",
    "cast",
    "datetime",
    "deepcopy",
    "defaultdict",
    "hashlib",
    "logger",
    "logging",
    "monotonic",
    "statistics",
]
