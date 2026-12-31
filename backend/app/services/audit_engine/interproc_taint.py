"""Bottom-up Tarjan SCC inter-procedural multi-language taint analysis.

Builds function-level parameter taint summaries in reverse topological SCC order
(callees before callers, with a bounded 2-pass fixed point on recursive SCCs)
using ``taint_flow_multilang`` plus AST-level parameter-forwarding and
per-edge sanitizer tracking across all 8 language families:
python, javascript/typescript, java/kotlin, csharp, go, php, c/cpp, rust.

Separates reachable multi-hop flows into:
- ``chains``: unsanitized (or weak-bypassable-guard-only) source-to-sink chains
- ``sanitized_paths``: paths blocked by a proven strong sanitizer
"""

from __future__ import annotations

from .interproc import _it_attr
from .interproc.ast_extractors import (
    _build_callee_signature,
    _extract_param_names,
    _extract_params_from_ast,
    _FunctionFlowWalker,
    _map_callee_return,
    _merge_entry_flows,
)
from .interproc.chain_propagator import (
    _build_step_locations,
    _make_chain_id,
    _select_roots,
    _trace_chains,
    build_interprocedural_taint_report,
)
from .interproc.models import (
    _ALL_DOMAIN_SANITIZERS,
    _ALLOWLIST_COND_RE,
    _C_TYPES_RE,
    _CALL_NODE_TYPES,
    _CALLABLE_KINDS,
    _COMMON_SINK_LABELS,
    _EXTRA_CSHARP_SINKS,
    _EXTRA_GO_SINKS,
    _EXTRA_JVM_SINKS,
    _FUNC_DECL_TYPES,
    _IMPLICIT_SOURCE,
    _LANG_SINK_TABLES,
    _MAX_SCC_PASSES,
    _MAX_SNIPPET_LEN,
    _NON_KILLING_SAN_LABELS,
    _PATH_CONTAINMENT_COND_RE,
    _SEVERITY_BY_SINK,
    _SEVERITY_RANK,
    _SINK_DOMAIN_SANITIZERS,
    _SINK_KIND_BY_LANG,
    _SKIP_PARAM_NAMES,
    _WINDOWS_DRIVE_RE,
    FunctionTaintSummary,
    InterprocTaintChain,
    _build_lang_sink_kind_map,
    _canonical_sink_kind,
    _dedup_dicts,
    _EdgeTarget,
    _field_excluded,
    _FieldEdge,
    _FlowValue,
    _FuncMeta,
    _line_snippet,
    _normalize_rel_path,
    _propagate_field,
    _sanitizer_applies_to_sink,
    _scrub_snippet,
)
from .interproc.summary_builder import _compute_reverse_topo_sccs, _summarize_function
from .interproc_dispatch import DispatchResolver
from .sanitizer_semantics import assess_sanitizer
from .taint_flow_multilang import (
    _find_body_node,
    _normalize_lang,
    _parse_fragment,
    analyze_function_taint,
)

__all__ = [
    "FunctionTaintSummary", "InterprocTaintChain", "build_interprocedural_taint_report",
    "_it_attr", "_CALLABLE_KINDS", "_IMPLICIT_SOURCE", "_MAX_SCC_PASSES", "_MAX_SNIPPET_LEN",
    "_CALL_NODE_TYPES", "_FUNC_DECL_TYPES", "_SKIP_PARAM_NAMES", "_C_TYPES_RE",
    "_WINDOWS_DRIVE_RE", "_ALLOWLIST_COND_RE", "_PATH_CONTAINMENT_COND_RE", "_SEVERITY_BY_SINK",
    "_SEVERITY_RANK", "_EXTRA_JVM_SINKS", "_EXTRA_GO_SINKS", "_EXTRA_CSHARP_SINKS",
    "_ALL_DOMAIN_SANITIZERS", "_SINK_DOMAIN_SANITIZERS", "_NON_KILLING_SAN_LABELS",
    "_LANG_SINK_TABLES", "_COMMON_SINK_LABELS", "_build_lang_sink_kind_map",
    "_SINK_KIND_BY_LANG", "_FlowValue", "_FieldEdge", "_EdgeTarget", "_FuncMeta",
    "_sanitizer_applies_to_sink", "_canonical_sink_kind", "_normalize_rel_path",
    "_scrub_snippet", "_line_snippet", "_extract_params_from_ast", "_extract_param_names",
    "_build_callee_signature", "_compute_reverse_topo_sccs", "_FunctionFlowWalker",
    "_dedup_dicts", "_merge_entry_flows", "_map_callee_return", "_field_excluded",
    "_propagate_field", "_build_step_locations", "_summarize_function", "_select_roots",
    "_make_chain_id", "_trace_chains", "DispatchResolver", "analyze_function_taint",
    "assess_sanitizer", "_normalize_lang", "_parse_fragment", "_find_body_node",
]
