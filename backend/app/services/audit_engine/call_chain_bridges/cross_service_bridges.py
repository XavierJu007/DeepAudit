"""Cross-service RPC, message-queue, and container/K8s manifest call-chain bridges.

Strictly stdlib-only with zero imports outside ``call_chain_bridges/`` so
``audit_engine`` retains its Tarjan zero-cycle architecture invariant.

Implementation lives in ``cross_service_pkg/``; this module is a thin
backward-compatible facade re-exporting all public and internal symbols.
"""

from __future__ import annotations

import importlib
import re
from collections.abc import Callable
from typing import Any

_PKG_BASE = (
    f"{__package__}.cross_service_pkg"
    if __package__
    else "app.services.audit_engine.call_chain_bridges.cross_service_pkg"
)

_pkg_init = importlib.import_module(_PKG_BASE)
_constants = importlib.import_module(f"{_PKG_BASE}.constants")
_text_utils = importlib.import_module(f"{_PKG_BASE}.text_utils")
_repo_graph = importlib.import_module(f"{_PKG_BASE}.repo_graph")
_spring_dubbo = importlib.import_module(f"{_PKG_BASE}.spring_dubbo")
_grpc_bridges = importlib.import_module(f"{_PKG_BASE}.grpc_bridges")
_mq_bridges = importlib.import_module(f"{_PKG_BASE}.mq_bridges")
_infra_manifests = importlib.import_module(f"{_PKG_BASE}.infra_manifests")
_orchestrator = importlib.import_module(f"{_PKG_BASE}.orchestrator")

_csb_attr: Callable[..., Any] = _pkg_init._csb_attr

MAX_WALK_FILES: int = _constants.MAX_WALK_FILES
MAX_PROTO_FILES: int = _constants.MAX_PROTO_FILES
MAX_MANIFEST_FILES: int = _constants.MAX_MANIFEST_FILES
MAX_FILE_BYTES: int = _constants.MAX_FILE_BYTES
MAX_EDGES_PER_FAMILY: int = _constants.MAX_EDGES_PER_FAMILY
MAX_INFRA_FINDINGS: int = _constants.MAX_INFRA_FINDINGS

_SKIP_DIRS: frozenset[str] = _constants._SKIP_DIRS
_TEST_PATH_RE: re.Pattern[str] = _constants._TEST_PATH_RE
_WALK_TOKEN_SPLIT_RE: re.Pattern[str] = _constants._WALK_TOKEN_SPLIT_RE
_WALK_ENTRYPOINT_STEMS: frozenset[str] = _constants._WALK_ENTRYPOINT_STEMS
_WALK_CRITICAL_TOKENS: frozenset[str] = _constants._WALK_CRITICAL_TOKENS
_WALK_SURFACE_TOKENS: frozenset[str] = _constants._WALK_SURFACE_TOKENS
_SENSITIVE_INTERNAL_PORTS: frozenset[int] = _constants._SENSITIVE_INTERNAL_PORTS
_SPRING_METHOD_MAP: dict[str, str] = _constants._SPRING_METHOD_MAP
_FEIGN_CLIENT_RE: re.Pattern[str] = _constants._FEIGN_CLIENT_RE
_SPRING_CTRL_RE: re.Pattern[str] = _constants._SPRING_CTRL_RE
_SPRING_REQ_MAP_RE: re.Pattern[str] = _constants._SPRING_REQ_MAP_RE
_SPRING_METHOD_MAP_RE: re.Pattern[str] = _constants._SPRING_METHOD_MAP_RE
_SPRING_REQ_VERB_RE: re.Pattern[str] = _constants._SPRING_REQ_VERB_RE
_PATH_VAR_RE: re.Pattern[str] = _constants._PATH_VAR_RE
_DUBBO_SERVICE_RE: re.Pattern[str] = _constants._DUBBO_SERVICE_RE
_DUBBO_REF_RE: re.Pattern[str] = _constants._DUBBO_REF_RE
_DUBBO_IMPORT_RE: re.Pattern[str] = _constants._DUBBO_IMPORT_RE
_JAVA_IMPLEMENTS_RE: re.Pattern[str] = _constants._JAVA_IMPLEMENTS_RE
_PROTO_PACKAGE_RE: re.Pattern[str] = _constants._PROTO_PACKAGE_RE
_PROTO_SERVICE_RE: re.Pattern[str] = _constants._PROTO_SERVICE_RE
_PROTO_RPC_RE: re.Pattern[str] = _constants._PROTO_RPC_RE
_KAFKA_LISTENER_RE: re.Pattern[str] = _constants._KAFKA_LISTENER_RE
_RABBIT_LISTENER_RE: re.Pattern[str] = _constants._RABBIT_LISTENER_RE
_JAVA_CONST_STR_RE: re.Pattern[str] = _constants._JAVA_CONST_STR_RE
_PY_CONST_STR_RE: re.Pattern[str] = _constants._PY_CONST_STR_RE
_GO_CONST_STR_RE: re.Pattern[str] = _constants._GO_CONST_STR_RE
_JS_CONST_STR_RE: re.Pattern[str] = _constants._JS_CONST_STR_RE
_NON_MQ_SEND_RECEIVERS: frozenset[str] = _constants._NON_MQ_SEND_RECEIVERS
_COMPOSE_FILE_RE: re.Pattern[str] = _constants._COMPOSE_FILE_RE
_K8S_PATH_RE: re.Pattern[str] = _constants._K8S_PATH_RE
_COMPOSE_PRIV_RE: re.Pattern[str] = _constants._COMPOSE_PRIV_RE
_COMPOSE_HOST_NET_RE: re.Pattern[str] = _constants._COMPOSE_HOST_NET_RE
_K8S_PRIV_RE: re.Pattern[str] = _constants._K8S_PRIV_RE
_K8S_HOST_NET_RE: re.Pattern[str] = _constants._K8S_HOST_NET_RE
_K8S_HOST_PORT_RE: re.Pattern[str] = _constants._K8S_HOST_PORT_RE
_K8S_KIND_RE: re.Pattern[str] = _constants._K8S_KIND_RE
_K8S_API_VERSION_RE: re.Pattern[str] = _constants._K8S_API_VERSION_RE
_K8S_SVC_TYPE_RE: re.Pattern[str] = _constants._K8S_SVC_TYPE_RE
_K8S_SVC_PORT_RE: re.Pattern[str] = _constants._K8S_SVC_PORT_RE
_K8S_INLINE_WILDCARD_VERBS_RE: re.Pattern[str] = _constants._K8S_INLINE_WILDCARD_VERBS_RE
_K8S_VERBS_HEADER_RE: re.Pattern[str] = _constants._K8S_VERBS_HEADER_RE
_K8S_WILDCARD_ITEM_RE: re.Pattern[str] = _constants._K8S_WILDCARD_ITEM_RE
_K8S_CLUSTER_ADMIN_RE: re.Pattern[str] = _constants._K8S_CLUSTER_ADMIN_RE
_LOOPBACK_HOSTS: frozenset[str] = _constants._LOOPBACK_HOSTS

strip_comments_preserve_lines: Callable[..., str] = _text_utils.strip_comments_preserve_lines
_strip_c_comments: Callable[..., str] = _text_utils._strip_c_comments
_strip_hash_comments: Callable[..., str] = _text_utils._strip_hash_comments
_extract_attr_str: Callable[..., str] = _text_utils._extract_attr_str
_extract_attr_list: Callable[..., list[str]] = _text_utils._extract_attr_list
_join_http_path: Callable[..., str] = _text_utils._join_http_path
_canonicalize_route_path: Callable[..., str] = _text_utils._canonicalize_route_path
_header_chunk: Callable[..., str] = _text_utils._header_chunk
_extract_spring_route: Callable[..., tuple[str, str] | None] = _text_utils._extract_spring_route
_extract_balanced_block: Callable[..., tuple[str, int]] = _text_utils._extract_balanced_block
_split_top_level_args: Callable[..., list[str]] = _text_utils._split_top_level_args
_resolve_string_expr: Callable[..., str] = _text_utils._resolve_string_expr
_camel_to_snake: Callable[..., str] = _text_utils._camel_to_snake
_lowercase_first: Callable[..., str] = _text_utils._lowercase_first

_safe_rel: Callable[..., str] = _repo_graph._safe_rel
_walk_priority_key: Callable[..., tuple[int, str]] = _repo_graph._walk_priority_key
_walk_repo_files: Callable[..., list[Any]] = _repo_graph._walk_repo_files
_read_bounded_text: Callable[..., str] = _repo_graph._read_bounded_text
_add_edge: Callable[..., bool] = _repo_graph._add_edge
_record_metadata: Callable[..., None] = _repo_graph._record_metadata
_file_symbols: Callable[..., list[Any]] = _repo_graph._file_symbols
_get_lines: Callable[..., list[str]] = _repo_graph._get_lines

_apply_spring_feign_bridges: Callable[..., int] = _spring_dubbo._apply_spring_feign_bridges
_apply_dubbo_bridges: Callable[..., int] = _spring_dubbo._apply_dubbo_bridges

parse_proto_services: Callable[..., list[dict[str, Any]]] = _grpc_bridges.parse_proto_services
_apply_grpc_proto_bridges: Callable[..., int] = _grpc_bridges._apply_grpc_proto_bridges

_extract_file_consts: Callable[..., dict[str, str]] = _mq_bridges._extract_file_consts
_apply_mq_bridges: Callable[..., int] = _mq_bridges._apply_mq_bridges

_extract_exposed_compose_port: Callable[..., int | None] = (
    _infra_manifests._extract_exposed_compose_port
)
_scan_compose_manifest: Callable[..., list[dict[str, Any]]] = (
    _infra_manifests._scan_compose_manifest
)
_scan_k8s_manifest: Callable[..., list[dict[str, Any]]] = _infra_manifests._scan_k8s_manifest
scan_infra_manifests: Callable[..., list[dict[str, Any]]] = (
    _infra_manifests.scan_infra_manifests
)

apply_cross_service_bridges: Callable[..., dict[str, Any]] = (
    _orchestrator.apply_cross_service_bridges
)

__all__ = [
    "apply_cross_service_bridges",
    "parse_proto_services",
    "scan_infra_manifests",
    "strip_comments_preserve_lines",
]
