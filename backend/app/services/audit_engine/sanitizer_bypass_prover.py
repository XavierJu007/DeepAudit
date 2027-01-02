"""Concrete sandboxed + structural sanitizer strength prover for ShadowLens audit_engine.

Thin backward-compatible facade over ``app.services.audit_engine.sanitizer_prover_pkg``.
"""

from __future__ import annotations

import ast as ast
import json as json
import os as os
import posixpath as posixpath
import re as re
import shlex as shlex
import subprocess as subprocess
import sys as sys
import tempfile as tempfile
import unicodedata as unicodedata
from dataclasses import dataclass as dataclass
from pathlib import Path as Path
from typing import Any as Any
from typing import Literal as Literal

from app.utils.redaction import redact_secrets as redact_secrets

from .sanitizer_prover_pkg import _sbp_attr as _sbp_attr
from .sanitizer_prover_pkg.ast_validator import _ALLOWED_AST_NODES as _ALLOWED_AST_NODES
from .sanitizer_prover_pkg.ast_validator import (
    _ALLOWED_EXCEPTION_NAMES as _ALLOWED_EXCEPTION_NAMES,
)
from .sanitizer_prover_pkg.ast_validator import _ALLOWED_IMPORTS as _ALLOWED_IMPORTS
from .sanitizer_prover_pkg.ast_validator import _BLOCKED_ATTRS as _BLOCKED_ATTRS
from .sanitizer_prover_pkg.ast_validator import _BLOCKED_CALL_NAMES as _BLOCKED_CALL_NAMES
from .sanitizer_prover_pkg.ast_validator import _SAFE_BARE_MODULES as _SAFE_BARE_MODULES
from .sanitizer_prover_pkg.ast_validator import _SAFE_BUILTIN_NAMES as _SAFE_BUILTIN_NAMES
from .sanitizer_prover_pkg.ast_validator import _SAFE_MODULE_EXPORTS as _SAFE_MODULE_EXPORTS
from .sanitizer_prover_pkg.ast_validator import _SAFE_OS_PATH_ATTRS as _SAFE_OS_PATH_ATTRS
from .sanitizer_prover_pkg.ast_validator import _SAFE_PATHLIB_ATTRS as _SAFE_PATHLIB_ATTRS
from .sanitizer_prover_pkg.ast_validator import (
    _SAFE_URLLIB_PARSE_ATTRS as _SAFE_URLLIB_PARSE_ATTRS,
)
from .sanitizer_prover_pkg.ast_validator import _extract_free_vars as _extract_free_vars
from .sanitizer_prover_pkg.ast_validator import _prepare_python_target as _prepare_python_target
from .sanitizer_prover_pkg.ast_validator import _SafeASTValidator as _SafeASTValidator
from .sanitizer_prover_pkg.concrete_sandbox import _CHILD_RUNNER_SCRIPT as _CHILD_RUNNER_SCRIPT
from .sanitizer_prover_pkg.concrete_sandbox import _check_probe_survival as _check_probe_survival
from .sanitizer_prover_pkg.concrete_sandbox import (
    _has_unescaped_sql_quote as _has_unescaped_sql_quote,
)
from .sanitizer_prover_pkg.concrete_sandbox import _run_concrete_probes as _run_concrete_probes
from .sanitizer_prover_pkg.concrete_sandbox import (
    _strip_single_quoted_posix as _strip_single_quoted_posix,
)
from .sanitizer_prover_pkg.concrete_sandbox import _strip_sql_comments as _strip_sql_comments
from .sanitizer_prover_pkg.concrete_sandbox import urllib as urllib
from .sanitizer_prover_pkg.models import _CONCRETE_TIMEOUT_SEC as _CONCRETE_TIMEOUT_SEC
from .sanitizer_prover_pkg.models import _HOST_PATH_RE as _HOST_PATH_RE
from .sanitizer_prover_pkg.models import _MAX_FIELD_CHARS as _MAX_FIELD_CHARS
from .sanitizer_prover_pkg.models import _MAX_REASONING_CHARS as _MAX_REASONING_CHARS
from .sanitizer_prover_pkg.models import _MAX_STDOUT_BYTES as _MAX_STDOUT_BYTES
from .sanitizer_prover_pkg.models import _MAX_SURVIVING_PAYLOADS as _MAX_SURVIVING_PAYLOADS
from .sanitizer_prover_pkg.models import _PYTHON_LANGS as _PYTHON_LANGS
from .sanitizer_prover_pkg.models import _SINK_KIND_ALIASES as _SINK_KIND_ALIASES
from .sanitizer_prover_pkg.models import SanitizerProof as SanitizerProof
from .sanitizer_prover_pkg.models import Verdict as Verdict
from .sanitizer_prover_pkg.models import _is_python_candidate as _is_python_candidate
from .sanitizer_prover_pkg.models import _normalize_sink_kind as _normalize_sink_kind
from .sanitizer_prover_pkg.models import _redact_and_cap as _redact_and_cap
from .sanitizer_prover_pkg.probes import _BENIGN_PROBES as _BENIGN_PROBES
from .sanitizer_prover_pkg.probes import _PROBE_CATALOG as _PROBE_CATALOG
from .sanitizer_prover_pkg.probes import _Probe as _Probe
from .sanitizer_prover_pkg.prover import prove_sanitizer_strength as prove_sanitizer_strength
from .sanitizer_prover_pkg.structural import _STRUCT_BLACKLIST_RE as _STRUCT_BLACKLIST_RE
from .sanitizer_prover_pkg.structural import _STRUCT_CMD_CONCAT_RE as _STRUCT_CMD_CONCAT_RE
from .sanitizer_prover_pkg.structural import _STRUCT_GO_UNANCHORED_RE as _STRUCT_GO_UNANCHORED_RE
from .sanitizer_prover_pkg.structural import _STRUCT_JAVA_FIND_RE as _STRUCT_JAVA_FIND_RE
from .sanitizer_prover_pkg.structural import (
    _STRUCT_JS_MULTILINE_REGEX_RE as _STRUCT_JS_MULTILINE_REGEX_RE,
)
from .sanitizer_prover_pkg.structural import (
    _STRUCT_JS_UNANCHORED_TEST_RE as _STRUCT_JS_UNANCHORED_TEST_RE,
)
from .sanitizer_prover_pkg.structural import (
    _STRUCT_OPEN_REDIRECT_SLASH_RE as _STRUCT_OPEN_REDIRECT_SLASH_RE,
)
from .sanitizer_prover_pkg.structural import (
    _STRUCT_PHP_PREG_DOLLAR_RE as _STRUCT_PHP_PREG_DOLLAR_RE,
)
from .sanitizer_prover_pkg.structural import (
    _STRUCT_PREFIX_NO_SEP_RE as _STRUCT_PREFIX_NO_SEP_RE,
)
from .sanitizer_prover_pkg.structural import (
    _STRUCT_SINGLE_REPLACE_RE as _STRUCT_SINGLE_REPLACE_RE,
)
from .sanitizer_prover_pkg.structural import _STRUCT_SQL_CONCAT_RE as _STRUCT_SQL_CONCAT_RE
from .sanitizer_prover_pkg.structural import (
    _STRUCT_SSRF_HARDENING_RE as _STRUCT_SSRF_HARDENING_RE,
)
from .sanitizer_prover_pkg.structural import (
    _STRUCT_SSRF_NO_IP_DNS_RE as _STRUCT_SSRF_NO_IP_DNS_RE,
)
from .sanitizer_prover_pkg.structural import (
    _STRUCT_SSTI_DANGEROUS_RE as _STRUCT_SSTI_DANGEROUS_RE,
)
from .sanitizer_prover_pkg.structural import _safe_static_dict as _safe_static_dict
from .sanitizer_prover_pkg.structural import _structural_findings as _structural_findings
from .sanitizer_semantics import assess_sanitizer as assess_sanitizer
from .symbolic_constraint_prover import (
    prove_code_path_constraints as prove_code_path_constraints,
)

__all__ = [
    "SanitizerProof",
    "prove_sanitizer_strength",
]
