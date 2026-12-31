"""Zero-Source Blind Reproducer Oracle for ShadowLens v13.

Independently validates audit findings against a running target (either an isolated
``ManagedLiveStack`` Docker deployment or a user-configured ``external_staging`` URL)
using strictly report-facing information with zero repository source access and only
two constrained actions: locked same-origin HTTP requests and final verdict submission.

Security & Checkpoint #5 invariants:
- Strict staging URL validation: HTTP(S) only, rejects userinfo tricks, unconditionally
  blocks cloud metadata / link-local IPs, rejects private/loopback IPs unless
  ``allow_private_staging=True`` or ``SHADOWLENS_ALLOW_PRIVATE_STAGING`` is truthy,
  and resolves DNS fail-closed.
- Fernet encryption at rest for ``staging_credentials`` via ``encrypt_sensitive_data``;
  credentials are never stored plaintext, never logged, and never returned in responses.
- Strict zero-source blind brief strips host paths, repo file paths, line numbers,
  evidence_chain snippets, and internal blackboard notes.
- Deterministic observable-effect oracle (``validate_live_repro_verdict``) prevents
  bare HTTP 200 or hallucinated LLM claims from promoting a finding to
  ``tier_a_live_verified``.
- Bounded 1-shot source-aware report enrichment (fenced with ``prompt_defense.py``)
  only enriches ``poc_script`` / ``reproduction_steps`` and NEVER promotes a finding
  directly; only clean blind attempt #2 succeeding promotes to ``tier_a_live_verified``.
"""

from __future__ import annotations

import asyncio as asyncio
import socket as socket

import httpx as httpx

from app.core.encryption import decrypt_sensitive_data as decrypt_sensitive_data
from app.core.encryption import encrypt_sensitive_data as encrypt_sensitive_data
from app.models.agent_task import FindingStatus as FindingStatus
from app.models.agent_task import VerificationTier as VerificationTier
from app.utils.redaction import redact_secrets as redact_secrets

from .blackboard.models import CandidateFinding as CandidateFinding
from .blind_repro import _br_attr as _br_attr
from .blind_repro.chain_runner import _CHAIN_CURL_DATA_RE as _CHAIN_CURL_DATA_RE
from .blind_repro.chain_runner import _CHAIN_CURL_HEADER_RE as _CHAIN_CURL_HEADER_RE
from .blind_repro.chain_runner import _CHAIN_CURL_METHOD_RE as _CHAIN_CURL_METHOD_RE
from .blind_repro.chain_runner import _CHAIN_CURL_URL_RE as _CHAIN_CURL_URL_RE
from .blind_repro.chain_runner import _CHAIN_HTTP_LINE_RE as _CHAIN_HTTP_LINE_RE
from .blind_repro.chain_runner import (
    _parse_deterministic_step_request as _parse_deterministic_step_request,
)
from .blind_repro.chain_runner import _scrub_chain_evidence as _scrub_chain_evidence
from .blind_repro.chain_runner import (
    run_composite_chain_live_verification as run_composite_chain_live_verification,
)
from .blind_repro.chain_runner import (
    run_single_finding_blind_reproduction as run_single_finding_blind_reproduction,
)
from .blind_repro.config_and_redaction import _ALLOWED_HTTP_METHODS as _ALLOWED_HTTP_METHODS
from .blind_repro.config_and_redaction import (
    _ALLOWED_ROLE_CREDENTIAL_KEYS as _ALLOWED_ROLE_CREDENTIAL_KEYS,
)
from .blind_repro.config_and_redaction import (
    _ALREADY_REDACTED_VALUE_RE as _ALREADY_REDACTED_VALUE_RE,
)
from .blind_repro.config_and_redaction import _AUTH_SCHEME_RE as _AUTH_SCHEME_RE
from .blind_repro.config_and_redaction import (
    _BURST_ALLOWED_HTTP_METHODS as _BURST_ALLOWED_HTTP_METHODS,
)
from .blind_repro.config_and_redaction import _BURST_FORBIDDEN_PATH_RE as _BURST_FORBIDDEN_PATH_RE
from .blind_repro.config_and_redaction import (
    _DIRECT_PASS_AUTHZ_VERDICTS as _DIRECT_PASS_AUTHZ_VERDICTS,
)
from .blind_repro.config_and_redaction import _DRIVE_PREFIX_RE as _DRIVE_PREFIX_RE
from .blind_repro.config_and_redaction import _FILE_WITH_LINE_RE as _FILE_WITH_LINE_RE
from .blind_repro.config_and_redaction import _GENERIC_BARE_BODY_RE as _GENERIC_BARE_BODY_RE
from .blind_repro.config_and_redaction import _GENERIC_EVIDENCE_WORDS as _GENERIC_EVIDENCE_WORDS
from .blind_repro.config_and_redaction import _HARVEST_ADMIN_USER_RE as _HARVEST_ADMIN_USER_RE
from .blind_repro.config_and_redaction import _HARVEST_LOGIN_PATH_RE as _HARVEST_LOGIN_PATH_RE
from .blind_repro.config_and_redaction import (
    _HIGH_RISK_INJECTION_TYPES as _HIGH_RISK_INJECTION_TYPES,
)
from .blind_repro.config_and_redaction import _HOST_PATH_RE as _HOST_PATH_RE
from .blind_repro.config_and_redaction import _IGNORED_UNTRUSTED_INFRA as _IGNORED_UNTRUSTED_INFRA
from .blind_repro.config_and_redaction import _LINE_REF_RE as _LINE_REF_RE
from .blind_repro.config_and_redaction import _MAX_BODY_PREVIEW_CHARS as _MAX_BODY_PREVIEW_CHARS
from .blind_repro.config_and_redaction import _MAX_BURST_CONCURRENCY as _MAX_BURST_CONCURRENCY
from .blind_repro.config_and_redaction import _MAX_ENRICH_FILE_BYTES as _MAX_ENRICH_FILE_BYTES
from .blind_repro.config_and_redaction import _MAX_ENRICH_FILES as _MAX_ENRICH_FILES
from .blind_repro.config_and_redaction import _MAX_RESPONSE_BYTES as _MAX_RESPONSE_BYTES
from .blind_repro.config_and_redaction import _MAX_STAGING_CRED_KEYS as _MAX_STAGING_CRED_KEYS
from .blind_repro.config_and_redaction import (
    _MAX_STAGING_CRED_VAL_CHARS as _MAX_STAGING_CRED_VAL_CHARS,
)
from .blind_repro.config_and_redaction import _METADATA_HOSTS as _METADATA_HOSTS
from .blind_repro.config_and_redaction import _RACE_VULN_TYPE_RE as _RACE_VULN_TYPE_RE
from .blind_repro.config_and_redaction import _REDACTED_LEN_NORM_RE as _REDACTED_LEN_NORM_RE
from .blind_repro.config_and_redaction import _SENSITIVE_KEY_RE as _SENSITIVE_KEY_RE
from .blind_repro.config_and_redaction import _SENSITIVE_KV_TEXT_RE as _SENSITIVE_KV_TEXT_RE
from .blind_repro.config_and_redaction import _SKIP_SCAN_DIRS as _SKIP_SCAN_DIRS
from .blind_repro.config_and_redaction import _SOURCE_FILE_LINE_RE as _SOURCE_FILE_LINE_RE
from .blind_repro.config_and_redaction import _TRUTHY_ENV as _TRUTHY_ENV
from .blind_repro.config_and_redaction import _URI_SCHEME_RE as _URI_SCHEME_RE
from .blind_repro.config_and_redaction import LiveVerificationConfig as LiveVerificationConfig
from .blind_repro.config_and_redaction import RoleCredentialSpec as RoleCredentialSpec
from .blind_repro.config_and_redaction import _check_ip_allowed as _check_ip_allowed
from .blind_repro.config_and_redaction import (
    _collect_forbidden_source_literals as _collect_forbidden_source_literals,
)
from .blind_repro.config_and_redaction import _extract_attr as _extract_attr
from .blind_repro.config_and_redaction import _parse_json_object as _parse_json_object
from .blind_repro.config_and_redaction import _redact_canary_hits as _redact_canary_hits
from .blind_repro.config_and_redaction import _redact_cookie_string as _redact_cookie_string
from .blind_repro.config_and_redaction import _redact_json_value as _redact_json_value
from .blind_repro.config_and_redaction import _redact_mapping as _redact_mapping
from .blind_repro.config_and_redaction import _redact_text_secrets as _redact_text_secrets
from .blind_repro.config_and_redaction import (
    _resolve_and_validate_staging_url as _resolve_and_validate_staging_url,
)
from .blind_repro.config_and_redaction import _scrub_extra_secrets as _scrub_extra_secrets
from .blind_repro.config_and_redaction import _strip_source_leaks as _strip_source_leaks
from .blind_repro.config_and_redaction import _validate_kv_dict as _validate_kv_dict
from .blind_repro.config_and_redaction import build_blind_finding_brief as build_blind_finding_brief
from .blind_repro.config_and_redaction import (
    deserialize_live_verification_from_storage as deserialize_live_verification_from_storage,
)
from .blind_repro.config_and_redaction import (
    is_private_staging_env_allowed as is_private_staging_env_allowed,
)
from .blind_repro.config_and_redaction import logger as logger
from .blind_repro.config_and_redaction import (
    redact_blind_repro_payload as redact_blind_repro_payload,
)
from .blind_repro.config_and_redaction import redact_secret_value as redact_secret_value
from .blind_repro.config_and_redaction import redact_transcript_entry as redact_transcript_entry
from .blind_repro.config_and_redaction import (
    sanitize_live_verification_for_response as sanitize_live_verification_for_response,
)
from .blind_repro.config_and_redaction import (
    serialize_live_verification_for_storage as serialize_live_verification_for_storage,
)
from .blind_repro.config_and_redaction import (
    strip_live_verification_secrets as strip_live_verification_secrets,
)
from .blind_repro.config_and_redaction import validate_staging_url as validate_staging_url
from .blind_repro.session_runner import _BLIND_BURST_TOOL_SCHEMA as _BLIND_BURST_TOOL_SCHEMA
from .blind_repro.session_runner import _BLIND_JWT_FORGE_TOOL_SCHEMA as _BLIND_JWT_FORGE_TOOL_SCHEMA
from .blind_repro.session_runner import _BLIND_TOOLS_SCHEMA as _BLIND_TOOLS_SCHEMA
from .blind_repro.session_runner import _PATCH_VERIFY_MODE_RULE as _PATCH_VERIFY_MODE_RULE
from .blind_repro.session_runner import _ROLE_HINT_PATTERNS as _ROLE_HINT_PATTERNS
from .blind_repro.session_runner import _apply_session_to_request as _apply_session_to_request
from .blind_repro.session_runner import _build_blind_tools_schema as _build_blind_tools_schema
from .blind_repro.session_runner import (
    _collect_role_credential_secrets as _collect_role_credential_secrets,
)
from .blind_repro.session_runner import _collect_session_secrets as _collect_session_secrets
from .blind_repro.session_runner import (
    _extract_action_from_llm_turn as _extract_action_from_llm_turn,
)
from .blind_repro.session_runner import _handle_blind_jwt_forge_tool as _handle_blind_jwt_forge_tool
from .blind_repro.session_runner import _harvest_session_from_step as _harvest_session_from_step
from .blind_repro.session_runner import _infer_suggested_role as _infer_suggested_role
from .blind_repro.session_runner import _is_managed_stack_transport as _is_managed_stack_transport
from .blind_repro.session_runner import _is_race_vuln_type as _is_race_vuln_type
from .blind_repro.session_runner import (
    _parse_login_request_identity as _parse_login_request_identity,
)
from .blind_repro.session_runner import _resolve_session_roles as _resolve_session_roles
from .blind_repro.session_runner import _run_single_blind_attempt as _run_single_blind_attempt
from .blind_repro.session_runner import (
    run_blind_reproduction_for_finding as run_blind_reproduction_for_finding,
)
from .blind_repro.transports import _CHAIN_CSRF_KEY_RE as _CHAIN_CSRF_KEY_RE
from .blind_repro.transports import _CHAIN_ID_KEY_RE as _CHAIN_ID_KEY_RE
from .blind_repro.transports import _CHAIN_PATH_KEY_RE as _CHAIN_PATH_KEY_RE
from .blind_repro.transports import _CHAIN_TEMPLATE_RE as _CHAIN_TEMPLATE_RE
from .blind_repro.transports import _CHAIN_TOKEN_KEY_RE as _CHAIN_TOKEN_KEY_RE
from .blind_repro.transports import BlindHttpTransport as BlindHttpTransport
from .blind_repro.transports import ExternalStagingHttpTransport as ExternalStagingHttpTransport
from .blind_repro.transports import ManagedStackHttpTransport as ManagedStackHttpTransport
from .blind_repro.transports import _ChainStateTransport as _ChainStateTransport
from .blind_repro.transports import _dispatch_chain_http as _dispatch_chain_http
from .blind_repro.transports import _extract_json_dot_path as _extract_json_dot_path
from .blind_repro.transports import _extract_runtime_state as _extract_runtime_state
from .blind_repro.transports import _http_error_result as _http_error_result
from .blind_repro.transports import _lock_same_origin_url as _lock_same_origin_url
from .blind_repro.transports import (
    _merge_chain_state_into_request as _merge_chain_state_into_request,
)
from .blind_repro.transports import _substitute_chain_state as _substitute_chain_state
from .blind_repro.transports import _update_chain_state as _update_chain_state
from .blind_repro.transports import execute_blind_http_burst as execute_blind_http_burst
from .blind_repro.verdict_and_enrichment import _PERMANENT_LLM_ERROR_RE as _PERMANENT_LLM_ERROR_RE
from .blind_repro.verdict_and_enrichment import (
    _PERMANENT_LLM_STATUS_CODES as _PERMANENT_LLM_STATUS_CODES,
)
from .blind_repro.verdict_and_enrichment import _TRANSIENT_LLM_ERROR_RE as _TRANSIENT_LLM_ERROR_RE
from .blind_repro.verdict_and_enrichment import (
    _TRANSIENT_LLM_STATUS_CODES as _TRANSIENT_LLM_STATUS_CODES,
)
from .blind_repro.verdict_and_enrichment import BlindReproResult as BlindReproResult
from .blind_repro.verdict_and_enrichment import (
    _chat_completion_with_retry as _chat_completion_with_retry,
)
from .blind_repro.verdict_and_enrichment import (
    _collect_enrichment_files as _collect_enrichment_files,
)
from .blind_repro.verdict_and_enrichment import (
    _extract_llm_error_status as _extract_llm_error_status,
)
from .blind_repro.verdict_and_enrichment import _extract_salient_tokens as _extract_salient_tokens
from .blind_repro.verdict_and_enrichment import _invoke_llm_with_retry as _invoke_llm_with_retry
from .blind_repro.verdict_and_enrichment import _is_auth_or_route_config as _is_auth_or_route_config
from .blind_repro.verdict_and_enrichment import (
    _is_transient_blind_llm_error as _is_transient_blind_llm_error,
)
from .blind_repro.verdict_and_enrichment import _resolve_confined_file as _resolve_confined_file
from .blind_repro.verdict_and_enrichment import (
    _response_search_haystack as _response_search_haystack,
)
from .blind_repro.verdict_and_enrichment import (
    apply_blind_repro_to_candidate as apply_blind_repro_to_candidate,
)
from .blind_repro.verdict_and_enrichment import (
    apply_blind_repro_to_finding_row as apply_blind_repro_to_finding_row,
)
from .blind_repro.verdict_and_enrichment import (
    build_direct_pass_repro_result as build_direct_pass_repro_result,
)
from .blind_repro.verdict_and_enrichment import (
    enrich_finding_report_for_repro as enrich_finding_report_for_repro,
)
from .blind_repro.verdict_and_enrichment import (
    resolve_blind_repro_transition as resolve_blind_repro_transition,
)
from .blind_repro.verdict_and_enrichment import (
    validate_live_repro_verdict as validate_live_repro_verdict,
)
from .prompt_defense import generate_fence_nonce as generate_fence_nonce
from .prompt_defense import wrap_untrusted_code as wrap_untrusted_code
from .runtime.gateway import is_context_poisoning_error as is_context_poisoning_error
from .sandbox import ManagedLiveStack as ManagedLiveStack
from .sandbox import detect_stack_blueprint as detect_stack_blueprint

__all__ = [
    "BlindHttpTransport",
    "BlindReproResult",
    "ExternalStagingHttpTransport",
    "LiveVerificationConfig",
    "ManagedStackHttpTransport",
    "RoleCredentialSpec",
    "apply_blind_repro_to_candidate",
    "apply_blind_repro_to_finding_row",
    "build_blind_finding_brief",
    "build_direct_pass_repro_result",
    "deserialize_live_verification_from_storage",
    "enrich_finding_report_for_repro",
    "execute_blind_http_burst",
    "is_private_staging_env_allowed",
    "redact_blind_repro_payload",
    "redact_secret_value",
    "redact_transcript_entry",
    "resolve_blind_repro_transition",
    "run_blind_reproduction_for_finding",
    "run_composite_chain_live_verification",
    "run_single_finding_blind_reproduction",
    "sanitize_live_verification_for_response",
    "serialize_live_verification_for_storage",
    "strip_live_verification_secrets",
    "validate_live_repro_verdict",
    "validate_staging_url",
]
