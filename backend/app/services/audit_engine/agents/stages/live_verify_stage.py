"""Shared live app, sandbox lifecycle, modern protocol probes, blind repro, and dual-proof.

Thin backward-compatible facade over ``agents/stages/live_verify/``.
"""

from __future__ import annotations

import asyncio as asyncio
import inspect as inspect
import json as json
import logging as logging
import os as os
import re as re
import shlex as shlex
import urllib.parse
from collections.abc import Mapping as Mapping
from collections.abc import Sequence as Sequence
from pathlib import Path as Path
from pathlib import PurePosixPath as PurePosixPath
from typing import Any as Any

import httpx as httpx
from docker.errors import DockerException as DockerException  # type: ignore[import-untyped]

from app.utils.redaction import redact_secrets as redact_secrets

from ...attack_chain_composer import is_chain_live_confirmed as is_chain_live_confirmed
from ...audit_domain import classify_finding_domain as classify_finding_domain
from ...audit_domain import normalize_audit_domain as normalize_audit_domain
from ...blackboard import CandidateFinding as CandidateFinding
from ...blind_reproducer import BlindReproResult as BlindReproResult
from ...blind_reproducer import ExternalStagingHttpTransport as ExternalStagingHttpTransport
from ...blind_reproducer import ManagedStackHttpTransport as ManagedStackHttpTransport
from ...blind_reproducer import apply_blind_repro_to_candidate as apply_blind_repro_to_candidate
from ...blind_reproducer import build_direct_pass_repro_result as build_direct_pass_repro_result
from ...blind_reproducer import (
    deserialize_live_verification_from_storage as deserialize_live_verification_from_storage,
)
from ...blind_reproducer import (
    run_blind_reproduction_for_finding as run_blind_reproduction_for_finding,
)
from ...blind_reproducer import (
    run_composite_chain_live_verification as run_composite_chain_live_verification,
)
from ...live_authz_prober import MultiRoleSessionJar as MultiRoleSessionJar
from ...live_authz_prober import (
    extract_confirmed_authz_direct_pass as extract_confirmed_authz_direct_pass,
)
from ...live_authz_prober import probe_live_authz_matrix as probe_live_authz_matrix
from ...live_authz_prober import provision_multirole_sessions as provision_multirole_sessions
from ...protocol_probes import probe_graphql_live as probe_graphql_live
from ...protocol_probes import probe_grpc_reflection_live as probe_grpc_reflection_live
from ...protocol_probes import probe_mcp_sandbox_live as probe_mcp_sandbox_live
from ...protocol_probes import probe_websocket_live as probe_websocket_live
from ...route_matrix import extract_route_matrix as extract_route_matrix
from ...rule_distiller import distill_repro_failure_lessons as distill_repro_failure_lessons
from ...rule_distiller import load_repro_lessons as load_repro_lessons
from ...runtime import ModelRole as ModelRole
from ...sandbox import ManagedLiveStack as ManagedLiveStack
from ...sandbox import PersistentSandbox as PersistentSandbox
from ...sandbox import SandboxImageRouter as SandboxImageRouter
from ...sandbox import SandboxSpec as SandboxSpec
from ...sandbox import detect_stack_blueprint as detect_stack_blueprint
from ...verifier_live_session import SharedVerifierAppSession as SharedVerifierAppSession
from ...verifier_live_session import build_burp_and_curl_evidence as build_burp_and_curl_evidence
from ...verifier_live_session import detect_runnable_http_app as detect_runnable_http_app
from . import _DYNAMIC_TIERS as _DYNAMIC_TIERS
from . import _HIGH_SEVERITIES as _HIGH_SEVERITIES
from . import _SEVERITY_RANK as _SEVERITY_RANK
from . import _evaluate_finding_confirmation as _evaluate_finding_confirmation
from . import _extract_recon_routes as _extract_recon_routes
from . import _LoopBoundSandboxProxy as _LoopBoundSandboxProxy
from . import _orch_attr as _orch_attr
from . import _project_repro_lessons_path as _project_repro_lessons_path
from . import _sanitize_ux_value as _sanitize_ux_value
from .live_verify import _lv_attr as _lv_attr
from .live_verify.blind_repro_stage import BlindReproStageMixin
from .live_verify.fuzz_and_topology import (
    _TOPOLOGY_SCENARIO_ALIASES as _TOPOLOGY_SCENARIO_ALIASES,
)
from .live_verify.fuzz_and_topology import (
    _extract_python_fuzz_source as _extract_python_fuzz_source,
)
from .live_verify.fuzz_and_topology import (
    _infer_fuzz_sink_kind as _infer_fuzz_sink_kind,
)
from .live_verify.fuzz_and_topology import (
    run_coverage_fuzz_verification_for_finding as run_coverage_fuzz_verification_for_finding,
)
from .live_verify.fuzz_and_topology import (
    run_topology_verification_for_finding as run_topology_verification_for_finding,
)
from .live_verify.helpers_and_transports import (
    _C_CPP_SUFFIXES as _C_CPP_SUFFIXES,
)
from .live_verify.helpers_and_transports import (
    _CWE_PREFIX_RE as _CWE_PREFIX_RE,
)
from .live_verify.helpers_and_transports import (
    _HTTP_ROUTE_HINT_RE as _HTTP_ROUTE_HINT_RE,
)
from .live_verify.helpers_and_transports import (
    _LOGIN_CRED_RE as _LOGIN_CRED_RE,
)
from .live_verify.helpers_and_transports import (
    _LOGIN_ENDPOINT_RE as _LOGIN_ENDPOINT_RE,
)
from .live_verify.helpers_and_transports import (
    _MAX_MEDIUM_BLIND_REPRO_FINDINGS as _MAX_MEDIUM_BLIND_REPRO_FINDINGS,
)
from .live_verify.helpers_and_transports import (
    _MAX_NATIVE_HARNESS_BYTES as _MAX_NATIVE_HARNESS_BYTES,
)
from .live_verify.helpers_and_transports import (
    _NON_HTTP_STATIC_CWES as _NON_HTTP_STATIC_CWES,
)
from .live_verify.helpers_and_transports import (
    _NON_HTTP_STATIC_TYPES as _NON_HTTP_STATIC_TYPES,
)
from .live_verify.helpers_and_transports import (
    _SHARED_ALLOWED_METHODS as _SHARED_ALLOWED_METHODS,
)
from .live_verify.helpers_and_transports import (
    _SHARED_CURL_DATA_RE as _SHARED_CURL_DATA_RE,
)
from .live_verify.helpers_and_transports import (
    _SHARED_CURL_HEADER_RE as _SHARED_CURL_HEADER_RE,
)
from .live_verify.helpers_and_transports import (
    _SHARED_CURL_METHOD_RE as _SHARED_CURL_METHOD_RE,
)
from .live_verify.helpers_and_transports import (
    _SHARED_HTTP_STATUS_RE as _SHARED_HTTP_STATUS_RE,
)
from .live_verify.helpers_and_transports import (
    _SHARED_JSON_STATUS_RE as _SHARED_JSON_STATUS_RE,
)
from .live_verify.helpers_and_transports import (
    _SHARED_LABEL_STATUS_RE as _SHARED_LABEL_STATUS_RE,
)
from .live_verify.helpers_and_transports import (
    _SHARED_RAW_HTTP_REQ_RE as _SHARED_RAW_HTTP_REQ_RE,
)
from .live_verify.helpers_and_transports import (
    _SHARED_RESPONSE_STATUS_LINE_RE as _SHARED_RESPONSE_STATUS_LINE_RE,
)
from .live_verify.helpers_and_transports import (
    _VERIFIER_BASE_ITERATIONS as _VERIFIER_BASE_ITERATIONS,
)
from .live_verify.helpers_and_transports import (
    _VERIFIER_EXTENSION_ITERATIONS as _VERIFIER_EXTENSION_ITERATIONS,
)
from .live_verify.helpers_and_transports import (
    _VERIFIER_HIGH_MULTIHOP_ITERATIONS as _VERIFIER_HIGH_MULTIHOP_ITERATIONS,
)
from .live_verify.helpers_and_transports import (
    _append_repro_lesson_hints as _append_repro_lesson_hints,
)
from .live_verify.helpers_and_transports import (
    _finding_file_path as _finding_file_path,
)
from .live_verify.helpers_and_transports import (
    _finding_text_blob as _finding_text_blob,
)
from .live_verify.helpers_and_transports import (
    _index_direct_pass_evidence as _index_direct_pass_evidence,
)
from .live_verify.helpers_and_transports import (
    _is_http_reproducible_medium as _is_http_reproducible_medium,
)
from .live_verify.helpers_and_transports import (
    _is_login_first_candidate as _is_login_first_candidate,
)
from .live_verify.helpers_and_transports import (
    _llm_endpoint_identity as _llm_endpoint_identity,
)
from .live_verify.helpers_and_transports import (
    _LoopBoundStackAdapter as _LoopBoundStackAdapter,
)
from .live_verify.helpers_and_transports import (
    _ManagedToHttpxTransport as _ManagedToHttpxTransport,
)
from .live_verify.helpers_and_transports import (
    _resolve_fallback_repro_llm as _resolve_fallback_repro_llm,
)
from .live_verify.helpers_and_transports import (
    _safe_url_port as _safe_url_port,
)
from .live_verify.helpers_and_transports import (
    _try_url_port as _try_url_port,
)
from .live_verify.native_and_oast import (
    _CCPP_MEM_HINT_RE as _CCPP_MEM_HINT_RE,
)
from .live_verify.native_and_oast import (
    _GO_RACE_HINT_RE as _GO_RACE_HINT_RE,
)
from .live_verify.native_and_oast import (
    _REDOS_HINT_RE as _REDOS_HINT_RE,
)
from .live_verify.native_and_oast import (
    _REGEX_LITERAL_RE as _REGEX_LITERAL_RE,
)
from .live_verify.native_and_oast import (
    _RUST_SAFETY_HINT_RE as _RUST_SAFETY_HINT_RE,
)
from .live_verify.native_and_oast import (
    _build_oast_http_trigger as _build_oast_http_trigger,
)
from .live_verify.native_and_oast import (
    _classify_blind_oast_vuln_kind as _classify_blind_oast_vuln_kind,
)
from .live_verify.native_and_oast import (
    _classify_native_verifier_kind as _classify_native_verifier_kind,
)
from .live_verify.native_and_oast import (
    _extract_native_source_harness as _extract_native_source_harness,
)
from .live_verify.native_and_oast import (
    _extract_redos_pattern as _extract_redos_pattern,
)
from .live_verify.native_and_oast import (
    run_native_live_verification_for_finding as run_native_live_verification_for_finding,
)
from .live_verify.native_and_oast import (
    run_oast_live_verification_for_finding as run_oast_live_verification_for_finding,
)
from .live_verify.protocol_and_browser import (
    _BROWSER_COPY_ARTIFACT_KEYS as _BROWSER_COPY_ARTIFACT_KEYS,
)
from .live_verify.protocol_and_browser import (
    _BROWSER_RAW_HTTP_LINE_RE as _BROWSER_RAW_HTTP_LINE_RE,
)
from .live_verify.protocol_and_browser import (
    _BROWSER_ROUTE_KEYS as _BROWSER_ROUTE_KEYS,
)
from .live_verify.protocol_and_browser import (
    _BROWSER_URL_RE as _BROWSER_URL_RE,
)
from .live_verify.protocol_and_browser import (
    _BrowserFindingMapping as _BrowserFindingMapping,
)
from .live_verify.protocol_and_browser import (
    _build_browser_finding_payload as _build_browser_finding_payload,
)
from .live_verify.protocol_and_browser import (
    _extract_route_and_param_from_text as _extract_route_and_param_from_text,
)
from .live_verify.protocol_and_browser import (
    _run_modern_protocol_live_probes as _run_modern_protocol_live_probes,
)
from .live_verify.sandbox_and_gate import SandboxAndGateMixin
from .live_verify.shared_http_promotion import SharedHttpPromotionMixin

logger = logging.getLogger("app.services.audit_engine.agents.orchestrator")


class LiveVerifyStageMixin(
    SandboxAndGateMixin,
    SharedHttpPromotionMixin,
    BlindReproStageMixin,
):
    """Sandbox and live-app session lifecycle, blind reproduction, protocol probes, and dual-proof."""


__all__ = [
    "Any",
    "BlindReproResult",
    "CandidateFinding",
    "DockerException",
    "ExternalStagingHttpTransport",
    "LiveVerifyStageMixin",
    "ManagedLiveStack",
    "ManagedStackHttpTransport",
    "Mapping",
    "ModelRole",
    "MultiRoleSessionJar",
    "Path",
    "PersistentSandbox",
    "PurePosixPath",
    "SandboxImageRouter",
    "SandboxSpec",
    "Sequence",
    "SharedVerifierAppSession",
    "_BROWSER_COPY_ARTIFACT_KEYS",
    "_BROWSER_RAW_HTTP_LINE_RE",
    "_BROWSER_ROUTE_KEYS",
    "_BROWSER_URL_RE",
    "_BrowserFindingMapping",
    "_CCPP_MEM_HINT_RE",
    "_CWE_PREFIX_RE",
    "_C_CPP_SUFFIXES",
    "_DYNAMIC_TIERS",
    "_GO_RACE_HINT_RE",
    "_HIGH_SEVERITIES",
    "_HTTP_ROUTE_HINT_RE",
    "_LOGIN_CRED_RE",
    "_LOGIN_ENDPOINT_RE",
    "_LoopBoundSandboxProxy",
    "_LoopBoundStackAdapter",
    "_MAX_MEDIUM_BLIND_REPRO_FINDINGS",
    "_MAX_NATIVE_HARNESS_BYTES",
    "_ManagedToHttpxTransport",
    "_NON_HTTP_STATIC_CWES",
    "_NON_HTTP_STATIC_TYPES",
    "_REDOS_HINT_RE",
    "_REGEX_LITERAL_RE",
    "_RUST_SAFETY_HINT_RE",
    "_SEVERITY_RANK",
    "_SHARED_ALLOWED_METHODS",
    "_SHARED_CURL_DATA_RE",
    "_SHARED_CURL_HEADER_RE",
    "_SHARED_CURL_METHOD_RE",
    "_SHARED_HTTP_STATUS_RE",
    "_SHARED_JSON_STATUS_RE",
    "_SHARED_LABEL_STATUS_RE",
    "_SHARED_RAW_HTTP_REQ_RE",
    "_SHARED_RESPONSE_STATUS_LINE_RE",
    "_TOPOLOGY_SCENARIO_ALIASES",
    "_VERIFIER_BASE_ITERATIONS",
    "_VERIFIER_EXTENSION_ITERATIONS",
    "_VERIFIER_HIGH_MULTIHOP_ITERATIONS",
    "_append_repro_lesson_hints",
    "_build_browser_finding_payload",
    "_build_oast_http_trigger",
    "_classify_blind_oast_vuln_kind",
    "_classify_native_verifier_kind",
    "_evaluate_finding_confirmation",
    "_extract_native_source_harness",
    "_extract_python_fuzz_source",
    "_extract_recon_routes",
    "_extract_redos_pattern",
    "_extract_route_and_param_from_text",
    "_finding_file_path",
    "_finding_text_blob",
    "_index_direct_pass_evidence",
    "_infer_fuzz_sink_kind",
    "_is_http_reproducible_medium",
    "_is_login_first_candidate",
    "_llm_endpoint_identity",
    "_lv_attr",
    "_orch_attr",
    "_project_repro_lessons_path",
    "_resolve_fallback_repro_llm",
    "_run_modern_protocol_live_probes",
    "_safe_url_port",
    "_sanitize_ux_value",
    "_try_url_port",
    "apply_blind_repro_to_candidate",
    "asyncio",
    "build_burp_and_curl_evidence",
    "build_direct_pass_repro_result",
    "classify_finding_domain",
    "deserialize_live_verification_from_storage",
    "detect_runnable_http_app",
    "detect_stack_blueprint",
    "distill_repro_failure_lessons",
    "extract_confirmed_authz_direct_pass",
    "extract_route_matrix",
    "httpx",
    "inspect",
    "is_chain_live_confirmed",
    "json",
    "load_repro_lessons",
    "logger",
    "logging",
    "normalize_audit_domain",
    "os",
    "probe_graphql_live",
    "probe_grpc_reflection_live",
    "probe_live_authz_matrix",
    "probe_mcp_sandbox_live",
    "probe_websocket_live",
    "provision_multirole_sessions",
    "re",
    "redact_secrets",
    "run_blind_reproduction_for_finding",
    "run_composite_chain_live_verification",
    "run_coverage_fuzz_verification_for_finding",
    "run_native_live_verification_for_finding",
    "run_oast_live_verification_for_finding",
    "run_topology_verification_for_finding",
    "shlex",
    "urllib",
]
