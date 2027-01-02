"""Memory-cached deterministic whitebox engine facade for Nornelle live integration.

Provides:
- Thread-safe LRU+TTL index cache (`WhiteboxIndexCache`) per `(project_id, fingerprint)`
- Reverse-slice lookup compatible with Nornelle `ReverseSliceRequest` / `ReverseSliceResult`
- Unified diff parser & bidirectional diff-cone compatible with `v700_diff_cone.go`
- Call-graph export compatible with Nornelle `DiffCallGraph`

Implementation lives in ``nornelle_whitebox_pkg/``; this module is a thin
backward-compatible facade re-exporting public APIs, internal helpers, and
collaborator bindings for monkeypatch compatibility.
"""

from __future__ import annotations

import time

from app.core.encryption import (
    SENSITIVE_OTHER_FIELDS,
    decrypt_config,
    decrypt_sensitive_data,
)
from app.core.permissions import is_system_admin
from app.services.archive import extract_zip
from app.services.audit_engine.call_chain_engine import (
    _AUTH_GUARD_RE,
    _SAFE_SINK_LINE_RE,
    CallSupergraph,
    _extract_guards_from_lines,
)
from app.services.audit_engine.intelligence.indexer import CodeIndex
from app.services.audit_engine.route_matrix import extract_route_matrix
from app.services.audit_engine.workspace_loader import (
    cleanup_workspace,
    load_project_workspace,
    validate_branch_name,
    workspace_fingerprint,
)
from app.services.zip_storage import open_project_zip
from app.utils.git_transport import validate_git_url
from app.utils.redaction import redact_secrets
from app.utils.repo_utils import repository_token

from .nornelle_whitebox_pkg import _wb_attr
from .nornelle_whitebox_pkg.diff_cone_and_graph import (
    _bounded_bfs,
    _line_overlaps_hunks,
    _range_overlaps_hunk,
    _symbol_overlaps_hunks,
    compute_diff_cone_from_snapshot,
    export_call_graph_from_snapshot,
)
from .nornelle_whitebox_pkg.diff_parser import (
    _UNIFIED_HUNK_HEADER_RE,
    _normalize_diff_path,
    _parse_diff_git_header,
    _parse_unified_header_path,
    _parse_unified_hunk_header,
    _unquote_diff_path,
    parse_unified_diff,
)
from .nornelle_whitebox_pkg.models_and_cache import (
    _HASH_CHUNK_BYTES,
    _MAX_CACHED_FILE_BYTES,
    _MAX_CACHED_FILES,
    _MAX_GUARDS,
    _MAX_SINKS_PER_SNAPSHOT,
    _MAX_SLICE_NODES,
    _MAX_SNIPPET_CHARS,
    _MAX_TOTAL_CACHED_BYTES,
    _MAX_UNIFIED_DIFF_BYTES,
    _PRESERVED_SOURCE_ROOTS,
    _SEVERITY_RANK,
    _WAF_HEADER_KEYS,
    DiffConeRequestModel,
    ReverseSliceRequestModel,
    WhiteboxIndexCache,
    WhiteboxSnapshot,
    _whitebox_cache,
    clear_whitebox_cache,
    get_whitebox_cache_stats,
)
from .nornelle_whitebox_pkg.project_api import (
    compute_project_diff_cone,
    compute_project_diff_cone_with_meta,
    compute_project_reverse_slice,
    compute_project_reverse_slice_with_meta,
    export_project_call_graph,
)
from .nornelle_whitebox_pkg.reverse_slice import (
    _GUARD_FN_RE,
    _IGNORE_PATH_TOKENS,
    _PARAM_SEG_ANGLE_RE,
    _PARAM_SEG_BRACKET_RE,
    _PARAM_SEG_CURLY_RE,
    _UUID_RE,
    _fallback_match_symbol,
    _format_sink_label,
    _is_param_segment,
    _make_slice_node,
    _match_route,
    _match_segments,
    _param_hits_in_symbol,
    _path_variants,
    compute_reverse_slice_from_snapshot,
)
from .nornelle_whitebox_pkg.sanitization import (
    _TMP_DEEPAUDIT_RE,
    _WINDOWS_ABS_RE,
    _dedupe_scrubbed,
    _extract_v31_field,
    _normalize_http_path,
    _normalize_interproc_chain_hint,
    _root_variants,
    _sanitize_dispatch_hops,
    _sanitize_step_locations,
    _scrub_text,
    _scrub_value,
    _snippet_from_lines,
    _strip_host_paths,
    _to_repo_rel_posix,
    enrich_verifypack_payload,
)
from .nornelle_whitebox_pkg.snapshot_builder import (
    _COMMENT_PREFIXES,
    _EXTRA_SINK_PATTERNS,
    _FILE_WRITE_RE,
    _SINK_KIND_MAP,
    _build_zip_snapshot_sync,
    _collect_interproc_taint_hints,
    _empty_snapshot,
    _extract_sinks,
    _get_or_build_project_snapshot,
    _hash_stream_sha256,
    _load_bounded_file_lines,
    _load_user_repo_credentials,
    _resolve_route_symbol_id,
    _unwrap_single_root,
    build_snapshot_from_directory,
)

__all__ = [
    "time",
    "SENSITIVE_OTHER_FIELDS",
    "decrypt_config",
    "decrypt_sensitive_data",
    "is_system_admin",
    "extract_zip",
    "_AUTH_GUARD_RE",
    "_SAFE_SINK_LINE_RE",
    "CallSupergraph",
    "_extract_guards_from_lines",
    "CodeIndex",
    "extract_route_matrix",
    "cleanup_workspace",
    "load_project_workspace",
    "validate_branch_name",
    "workspace_fingerprint",
    "open_project_zip",
    "validate_git_url",
    "redact_secrets",
    "repository_token",
    "_wb_attr",
    "_MAX_UNIFIED_DIFF_BYTES",
    "_MAX_SLICE_NODES",
    "_MAX_SNIPPET_CHARS",
    "_MAX_GUARDS",
    "_MAX_SINKS_PER_SNAPSHOT",
    "_MAX_CACHED_FILES",
    "_MAX_CACHED_FILE_BYTES",
    "_MAX_TOTAL_CACHED_BYTES",
    "_HASH_CHUNK_BYTES",
    "_UNIFIED_HUNK_HEADER_RE",
    "_TMP_DEEPAUDIT_RE",
    "_WINDOWS_ABS_RE",
    "_PARAM_SEG_CURLY_RE",
    "_PARAM_SEG_ANGLE_RE",
    "_PARAM_SEG_BRACKET_RE",
    "_IGNORE_PATH_TOKENS",
    "_UUID_RE",
    "_COMMENT_PREFIXES",
    "_SEVERITY_RANK",
    "_SINK_KIND_MAP",
    "_FILE_WRITE_RE",
    "_EXTRA_SINK_PATTERNS",
    "_GUARD_FN_RE",
    "_WAF_HEADER_KEYS",
    "_PRESERVED_SOURCE_ROOTS",
    "ReverseSliceRequestModel",
    "DiffConeRequestModel",
    "WhiteboxSnapshot",
    "WhiteboxIndexCache",
    "_whitebox_cache",
    "get_whitebox_cache_stats",
    "clear_whitebox_cache",
    "_root_variants",
    "_strip_host_paths",
    "_to_repo_rel_posix",
    "_scrub_text",
    "_snippet_from_lines",
    "_dedupe_scrubbed",
    "_normalize_http_path",
    "_scrub_value",
    "_extract_v31_field",
    "_sanitize_step_locations",
    "_sanitize_dispatch_hops",
    "_normalize_interproc_chain_hint",
    "enrich_verifypack_payload",
    "_empty_snapshot",
    "_load_bounded_file_lines",
    "_extract_sinks",
    "_resolve_route_symbol_id",
    "_collect_interproc_taint_hints",
    "build_snapshot_from_directory",
    "_unwrap_single_root",
    "_hash_stream_sha256",
    "_build_zip_snapshot_sync",
    "_load_user_repo_credentials",
    "_get_or_build_project_snapshot",
    "_unquote_diff_path",
    "_normalize_diff_path",
    "_parse_diff_git_header",
    "_parse_unified_header_path",
    "_parse_unified_hunk_header",
    "parse_unified_diff",
    "_path_variants",
    "_is_param_segment",
    "_match_segments",
    "_match_route",
    "_param_hits_in_symbol",
    "_fallback_match_symbol",
    "_format_sink_label",
    "_make_slice_node",
    "compute_reverse_slice_from_snapshot",
    "_range_overlaps_hunk",
    "_symbol_overlaps_hunks",
    "_line_overlaps_hunks",
    "_bounded_bfs",
    "compute_diff_cone_from_snapshot",
    "export_call_graph_from_snapshot",
    "compute_project_reverse_slice_with_meta",
    "compute_project_reverse_slice",
    "compute_project_diff_cone_with_meta",
    "compute_project_diff_cone",
    "export_project_call_graph",
]
