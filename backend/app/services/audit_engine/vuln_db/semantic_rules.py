"""High-precision multi-language semantic security rules with negative controls."""

from __future__ import annotations

import ast as ast
import re as re
from pathlib import Path as Path
from typing import Any as Any

from .iac_secrets import redact_secret_text as redact_secret_text
from .rules_packs import _FUNC_DECL_RE as _FUNC_DECL_RE
from .rules_packs import _JWT_CALL_SECRET_RE as _JWT_CALL_SECRET_RE
from .rules_packs import _JWT_SECRET_ASSIGN_RE as _JWT_SECRET_ASSIGN_RE
from .rules_packs import _LANG_ALIASES as _LANG_ALIASES
from .rules_packs import _MAX_SNIPPET_CHARS as _MAX_SNIPPET_CHARS
from .rules_packs import _PATH_ALLOWLIST_GUARD_RE as _PATH_ALLOWLIST_GUARD_RE
from .rules_packs import _SEMANTIC_LANGS as _SEMANTIC_LANGS
from .rules_packs import _SQL_PARAM_MARKER_RE as _SQL_PARAM_MARKER_RE
from .rules_packs import _SQL_VERB_RE as _SQL_VERB_RE
from .rules_packs import _TENANT_CONTEXT_RE as _TENANT_CONTEXT_RE
from .rules_packs import _TEST_DIR_PARTS as _TEST_DIR_PARTS
from .rules_packs import _TEST_FILE_RE as _TEST_FILE_RE
from .rules_packs import _blank_comments as _blank_comments
from .rules_packs import _blank_span as _blank_span
from .rules_packs import _emit as _emit
from .rules_packs import _extract_balanced_parens as _extract_balanced_parens
from .rules_packs import _find_enclosing_window as _find_enclosing_window
from .rules_packs import _is_static_literal_expr as _is_static_literal_expr
from .rules_packs import _is_test_path as _is_test_path
from .rules_packs import _line_of_offset as _line_of_offset
from .rules_packs import _redact_literal_secret as _redact_literal_secret
from .rules_packs import _split_top_level_args as _split_top_level_args
from .rules_packs import _sr_attr as _sr_attr
from .rules_packs.auth_and_logic import _DIRECT_REDIRECT_RE as _DIRECT_REDIRECT_RE
from .rules_packs.auth_and_logic import _DRF_ALL_FIELDS_RE as _DRF_ALL_FIELDS_RE
from .rules_packs.auth_and_logic import _DTO_SUFFIX_RE as _DTO_SUFFIX_RE
from .rules_packs.auth_and_logic import _ENTITY_CLASS_RE as _ENTITY_CLASS_RE
from .rules_packs.auth_and_logic import _JS_MASS_ASSIGN_RE as _JS_MASS_ASSIGN_RE
from .rules_packs.auth_and_logic import _OAUTH_AUTH_URL_RE as _OAUTH_AUTH_URL_RE
from .rules_packs.auth_and_logic import _OAUTH_CALLBACK_NAME_RE as _OAUTH_CALLBACK_NAME_RE
from .rules_packs.auth_and_logic import _OAUTH_CTX_RE as _OAUTH_CTX_RE
from .rules_packs.auth_and_logic import _OAUTH_EXCHANGE_RE as _OAUTH_EXCHANGE_RE
from .rules_packs.auth_and_logic import _OAUTH_STATE_VALIDATED_RE as _OAUTH_STATE_VALIDATED_RE
from .rules_packs.auth_and_logic import _POST_FETCH_TENANT_CHECK_RE as _POST_FETCH_TENANT_CHECK_RE
from .rules_packs.auth_and_logic import _RAW_SQL_SCOPED_TARGET_RE as _RAW_SQL_SCOPED_TARGET_RE
from .rules_packs.auth_and_logic import _REDIRECT_ALLOWLIST_RE as _REDIRECT_ALLOWLIST_RE
from .rules_packs.auth_and_logic import _REDIRECT_URI_CHECK_RE as _REDIRECT_URI_CHECK_RE
from .rules_packs.auth_and_logic import _SAML_CONTEXT_RE as _SAML_CONTEXT_RE
from .rules_packs.auth_and_logic import _SAML_DISABLED_RE as _SAML_DISABLED_RE
from .rules_packs.auth_and_logic import _SAML_STRICT_FALSE_RE as _SAML_STRICT_FALSE_RE
from .rules_packs.auth_and_logic import _SAML_STUB_VALIDATE_RE as _SAML_STUB_VALIDATE_RE
from .rules_packs.auth_and_logic import _SENSITIVE_FIELD_RE as _SENSITIVE_FIELD_RE
from .rules_packs.auth_and_logic import _SENSITIVE_MODEL_RE as _SENSITIVE_MODEL_RE
from .rules_packs.auth_and_logic import _TENANT_SCOPE_FILTER_RE as _TENANT_SCOPE_FILTER_RE
from .rules_packs.auth_and_logic import _TENANT_SELF_MODEL_RE as _TENANT_SELF_MODEL_RE
from .rules_packs.auth_and_logic import _scan_mass_assignment as _scan_mass_assignment
from .rules_packs.auth_and_logic import _scan_multi_tenant as _scan_multi_tenant
from .rules_packs.auth_and_logic import _scan_oauth as _scan_oauth
from .rules_packs.auth_and_logic import _scan_saml as _scan_saml
from .rules_packs.deser_and_rce import _AGENT_FETCH_CTX_RE as _AGENT_FETCH_CTX_RE
from .rules_packs.deser_and_rce import _FASTJSON_SAFE_RE as _FASTJSON_SAFE_RE
from .rules_packs.deser_and_rce import _FREEMARKER_CONTEXT_RE as _FREEMARKER_CONTEXT_RE
from .rules_packs.deser_and_rce import _FREEMARKER_SAFE_RESOLVER_RE as _FREEMARKER_SAFE_RESOLVER_RE
from .rules_packs.deser_and_rce import _JAVA_DESER_RULES as _JAVA_DESER_RULES
from .rules_packs.deser_and_rce import _JINJA_CONTEXT_RE as _JINJA_CONTEXT_RE
from .rules_packs.deser_and_rce import _JS_TPL_SINK_RE as _JS_TPL_SINK_RE
from .rules_packs.deser_and_rce import _LLM_HTML_SANITIZE_RE as _LLM_HTML_SANITIZE_RE
from .rules_packs.deser_and_rce import _LLM_PROMPT_SANITIZE_RE as _LLM_PROMPT_SANITIZE_RE
from .rules_packs.deser_and_rce import _LLM_PROMPT_USER_VAR_RE as _LLM_PROMPT_USER_VAR_RE
from .rules_packs.deser_and_rce import _LLM_SOURCE_EXPR_RE as _LLM_SOURCE_EXPR_RE
from .rules_packs.deser_and_rce import _LLM_VAR_NAME_RE as _LLM_VAR_NAME_RE
from .rules_packs.deser_and_rce import _MCP_RESOURCE_CTX_RE as _MCP_RESOURCE_CTX_RE
from .rules_packs.deser_and_rce import _MCP_TOOL_CTX_RE as _MCP_TOOL_CTX_RE
from .rules_packs.deser_and_rce import _MVEL_SINK_RE as _MVEL_SINK_RE
from .rules_packs.deser_and_rce import _OGNL_SINK_RE as _OGNL_SINK_RE
from .rules_packs.deser_and_rce import _RAG_FILTER_RE as _RAG_FILTER_RE
from .rules_packs.deser_and_rce import _RAG_VECTOR_CALL_RE as _RAG_VECTOR_CALL_RE
from .rules_packs.deser_and_rce import _SSRF_GUARD_RE as _SSRF_GUARD_RE
from .rules_packs.deser_and_rce import _scan_deser_and_templates as _scan_deser_and_templates
from .rules_packs.deser_and_rce import _scan_mcp_and_llm as _scan_mcp_and_llm
from .rules_packs.dotnet_ruby_rust_native import (
    scan_dotnet_ruby_rust_rules as scan_dotnet_ruby_rust_rules,
)
from .rules_packs.memory_and_crypto import _ALG_NONE_REJECT_RE as _ALG_NONE_REJECT_RE
from .rules_packs.memory_and_crypto import _AUTH_TOKEN_CTX_RE as _AUTH_TOKEN_CTX_RE
from .rules_packs.memory_and_crypto import _CSPRNG_SAFE_RE as _CSPRNG_SAFE_RE
from .rules_packs.memory_and_crypto import _GO_MATH_RAND_IMPORT_RE as _GO_MATH_RAND_IMPORT_RE
from .rules_packs.memory_and_crypto import _HS_ALG_RE as _HS_ALG_RE
from .rules_packs.memory_and_crypto import _JWT_ALG_NONE_RE as _JWT_ALG_NONE_RE
from .rules_packs.memory_and_crypto import _KID_ASSIGN_RE as _KID_ASSIGN_RE
from .rules_packs.memory_and_crypto import _KID_INLINE_RE as _KID_INLINE_RE
from .rules_packs.memory_and_crypto import _PATH_SINK_RE as _PATH_SINK_RE
from .rules_packs.memory_and_crypto import _PROTO_GUARD_RE as _PROTO_GUARD_RE
from .rules_packs.memory_and_crypto import _PUBLIC_KEY_VAR_RE as _PUBLIC_KEY_VAR_RE
from .rules_packs.memory_and_crypto import _SAFE_ASYM_ALG_RE as _SAFE_ASYM_ALG_RE
from .rules_packs.memory_and_crypto import _SQL_CALL_RE as _SQL_CALL_RE
from .rules_packs.memory_and_crypto import _UNSAFE_RAW_PTR_GUARD_RE as _UNSAFE_RAW_PTR_GUARD_RE
from .rules_packs.memory_and_crypto import _WEAK_RANDOM_PATTERNS as _WEAK_RANDOM_PATTERNS
from .rules_packs.memory_and_crypto import _scan_deep_lang_sinks as _scan_deep_lang_sinks
from .rules_packs.memory_and_crypto import _scan_jwt as _scan_jwt
from .rules_packs.memory_and_crypto import _scan_weak_random_tokens as _scan_weak_random_tokens
from .rules_packs.modern_frameworks_rce_auth import (
    scan_modern_frameworks_rules as scan_modern_frameworks_rules,
)
from .rules_packs.web_injection import _CSHARP_CERT_ALWAYS_TRUE_RE as _CSHARP_CERT_ALWAYS_TRUE_RE
from .rules_packs.web_injection import _CSHARP_CERT_CALLBACK_RE as _CSHARP_CERT_CALLBACK_RE
from .rules_packs.web_injection import _CSHARP_CERT_VALIDATED_RE as _CSHARP_CERT_VALIDATED_RE
from .rules_packs.web_injection import _CSHARP_HTML_SAFE_RE as _CSHARP_HTML_SAFE_RE
from .rules_packs.web_injection import _CSHARP_PUBLIC_ACTION_RE as _CSHARP_PUBLIC_ACTION_RE
from .rules_packs.web_injection import _CSHARP_SENSITIVE_ACTION_RE as _CSHARP_SENSITIVE_ACTION_RE
from .rules_packs.web_injection import _CSHARP_SQL_DYN_RE as _CSHARP_SQL_DYN_RE
from .rules_packs.web_injection import _CSHARP_SQL_PARAM_RE as _CSHARP_SQL_PARAM_RE
from .rules_packs.web_injection import _GRAPHQL_AUTH_GUARD_RE as _GRAPHQL_AUTH_GUARD_RE
from .rules_packs.web_injection import _GRAPHQL_CTX_RE as _GRAPHQL_CTX_RE
from .rules_packs.web_injection import _GRAPHQL_DEV_GATE_RE as _GRAPHQL_DEV_GATE_RE
from .rules_packs.web_injection import _GRAPHQL_LIMIT_RE as _GRAPHQL_LIMIT_RE
from .rules_packs.web_injection import _GRAPHQL_MUTATION_WRITE_RE as _GRAPHQL_MUTATION_WRITE_RE
from .rules_packs.web_injection import _scan_csharp as _scan_csharp
from .rules_packs.web_injection import _scan_graphql as _scan_graphql


def _append_dedup(
    hits: list[dict[str, Any]],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    for hit in hits:
        key = (
            str(hit.get("file_path") or ""),
            int(hit.get("line") or 0),
            str(hit.get("cwe_id") or hit.get("pattern_id") or ""),
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(hit)


def scan_semantic_rules(
    file_path: str,
    text: str,
    lang: str,
    *,
    skip_tests: bool = True,
) -> list[dict[str, Any]]:
    """Run high-precision semantic vulnerability rules against a single source file."""
    raw_lang = str(lang or "").lower()
    norm_lang = _sr_attr("_LANG_ALIASES", _LANG_ALIASES).get(raw_lang, raw_lang)
    if not norm_lang and file_path.lower().endswith(".cs"):
        norm_lang = "csharp"
    if not norm_lang and file_path.lower().endswith(".rs"):
        norm_lang = "rust"
    if norm_lang not in _sr_attr("_SEMANTIC_LANGS", _SEMANTIC_LANGS) or not text:
        return []
    if skip_tests and _sr_attr("_is_test_path", _is_test_path)(file_path):
        return []

    clean = _sr_attr("_blank_comments", _blank_comments)(text, norm_lang)
    if not clean.strip():
        return []
    clean_lines = clean.splitlines()
    orig_lines = text.splitlines()
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()

    _sr_attr("_scan_jwt", _scan_jwt)(
        file_path, clean, clean_lines, orig_lines, norm_lang, out, seen
    )
    _sr_attr("_scan_oauth", _scan_oauth)(
        file_path, clean, clean_lines, orig_lines, norm_lang, out, seen
    )
    _sr_attr("_scan_saml", _scan_saml)(
        file_path, clean, clean_lines, orig_lines, norm_lang, out, seen
    )
    _sr_attr("_scan_weak_random_tokens", _scan_weak_random_tokens)(
        file_path, clean, clean_lines, orig_lines, norm_lang, out, seen
    )
    _sr_attr("_scan_multi_tenant", _scan_multi_tenant)(
        file_path, clean, clean_lines, orig_lines, norm_lang, out, seen
    )
    _sr_attr("_scan_mass_assignment", _scan_mass_assignment)(
        file_path, clean, clean_lines, orig_lines, norm_lang, out, seen
    )
    _sr_attr("_scan_deser_and_templates", _scan_deser_and_templates)(
        file_path, clean, clean_lines, orig_lines, norm_lang, out, seen
    )
    _sr_attr("_scan_csharp", _scan_csharp)(
        file_path, clean, clean_lines, orig_lines, norm_lang, out, seen
    )
    _sr_attr("_scan_graphql", _scan_graphql)(
        file_path, clean, clean_lines, orig_lines, norm_lang, out, seen
    )
    _sr_attr("_scan_mcp_and_llm", _scan_mcp_and_llm)(
        file_path, clean, clean_lines, orig_lines, norm_lang, out, seen
    )
    _sr_attr("_scan_deep_lang_sinks", _scan_deep_lang_sinks)(
        file_path, clean, clean_lines, orig_lines, norm_lang, out, seen
    )
    _append_dedup(
        _sr_attr("scan_modern_frameworks_rules", scan_modern_frameworks_rules)(
            file_path, norm_lang, text, orig_lines, clean
        ),
        out,
        seen,
    )
    _append_dedup(
        _sr_attr("scan_dotnet_ruby_rust_rules", scan_dotnet_ruby_rust_rules)(
            file_path, norm_lang, text, orig_lines, clean
        ),
        out,
        seen,
    )

    return out
