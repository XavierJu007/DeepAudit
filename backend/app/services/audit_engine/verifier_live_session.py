"""Lightweight live HTTP app detection, shared sandbox app session, and PoC evidence formatting.

Implementation lives in ``verifier_live_pkg/``; this module is a thin
backward-compatible facade re-exporting the public API and internal helpers.
"""

from __future__ import annotations

import logging

from app.utils.redaction import redact_secrets as redact_secrets

from .verifier_live_pkg.discovery import (
    _build_health_paths as _build_health_paths,
)
from .verifier_live_pkg.discovery import (
    _dedup_routes as _dedup_routes,
)
from .verifier_live_pkg.discovery import (
    _detect_go_app as _detect_go_app,
)
from .verifier_live_pkg.discovery import (
    _detect_node_express_app as _detect_node_express_app,
)
from .verifier_live_pkg.discovery import (
    _detect_python_app as _detect_python_app,
)
from .verifier_live_pkg.discovery import (
    _has_main_guard as _has_main_guard,
)
from .verifier_live_pkg.discovery import (
    _is_test_filename as _is_test_filename,
)
from .verifier_live_pkg.discovery import (
    _iter_candidate_files as _iter_candidate_files,
)
from .verifier_live_pkg.discovery import (
    _module_expr_for_python as _module_expr_for_python,
)
from .verifier_live_pkg.discovery import (
    _python_call_name as _python_call_name,
)
from .verifier_live_pkg.discovery import (
    _read_package_json_main as _read_package_json_main,
)
from .verifier_live_pkg.discovery import (
    detect_runnable_http_app as detect_runnable_http_app,
)
from .verifier_live_pkg.evidence import (
    _redact_header_pair as _redact_header_pair,
)
from .verifier_live_pkg.evidence import (
    _redact_text_preserving_at_poc as _redact_text_preserving_at_poc,
)
from .verifier_live_pkg.evidence import (
    _sanitize_header_part as _sanitize_header_part,
)
from .verifier_live_pkg.evidence import (
    _split_url_for_http as _split_url_for_http,
)
from .verifier_live_pkg.evidence import (
    build_burp_and_curl_evidence as build_burp_and_curl_evidence,
)
from .verifier_live_pkg.models import (
    _EXCLUDED_DIRS as _EXCLUDED_DIRS,
)
from .verifier_live_pkg.models import (
    _EXPRESS_IMPORT_RE as _EXPRESS_IMPORT_RE,
)
from .verifier_live_pkg.models import (
    _EXPRESS_LISTEN_RE as _EXPRESS_LISTEN_RE,
)
from .verifier_live_pkg.models import (
    _EXPRESS_ROUTE_RE as _EXPRESS_ROUTE_RE,
)
from .verifier_live_pkg.models import (
    _GO_COMMENT_RE as _GO_COMMENT_RE,
)
from .verifier_live_pkg.models import (
    _GO_FUNC_MAIN_RE as _GO_FUNC_MAIN_RE,
)
from .verifier_live_pkg.models import (
    _GO_GIN_RE as _GO_GIN_RE,
)
from .verifier_live_pkg.models import (
    _GO_NET_HTTP_RE as _GO_NET_HTTP_RE,
)
from .verifier_live_pkg.models import (
    _GO_PACKAGE_MAIN_RE as _GO_PACKAGE_MAIN_RE,
)
from .verifier_live_pkg.models import (
    _GO_ROUTE_RE as _GO_ROUTE_RE,
)
from .verifier_live_pkg.models import (
    _HTTP_DECORATOR_METHODS as _HTTP_DECORATOR_METHODS,
)
from .verifier_live_pkg.models import (
    _HTTP_STATUS_CODE_RE as _HTTP_STATUS_CODE_RE,
)
from .verifier_live_pkg.models import (
    _JS_COMMENT_RE as _JS_COMMENT_RE,
)
from .verifier_live_pkg.models import (
    _JS_EXTS as _JS_EXTS,
)
from .verifier_live_pkg.models import (
    _MAX_FILE_BYTES as _MAX_FILE_BYTES,
)
from .verifier_live_pkg.models import (
    _MAX_SCAN_DEPTH as _MAX_SCAN_DEPTH,
)
from .verifier_live_pkg.models import (
    _MAX_SCAN_FILES as _MAX_SCAN_FILES,
)
from .verifier_live_pkg.models import (
    _PREFERRED_FILENAMES as _PREFERRED_FILENAMES,
)
from .verifier_live_pkg.models import (
    _TOKEN_USERINFO_PREFIX_RE as _TOKEN_USERINFO_PREFIX_RE,
)
from .verifier_live_pkg.models import (
    _URL_USERINFO_RE as _URL_USERINFO_RE,
)
from .verifier_live_pkg.models import (
    DEFAULT_LIVE_APP_PORT as DEFAULT_LIVE_APP_PORT,
)
from .verifier_live_pkg.models import (
    DEFAULT_LOG_PATH as DEFAULT_LOG_PATH,
)
from .verifier_live_pkg.models import (
    DEFAULT_PID_PATH as DEFAULT_PID_PATH,
)
from .verifier_live_pkg.models import (
    RunnableAppSpec as RunnableAppSpec,
)
from .verifier_live_pkg.session import (
    SharedVerifierAppSession as SharedVerifierAppSession,
)
from .verifier_live_pkg.session import (
    _pid_cmdline_tokens as _pid_cmdline_tokens,
)
from .verifier_live_pkg.session import (
    _run_awaitable_if_needed as _run_awaitable_if_needed,
)
from .verifier_live_pkg.session import (
    _unpack_exec_result as _unpack_exec_result,
)

logger = logging.getLogger(__name__)

__all__ = [
    "DEFAULT_LIVE_APP_PORT",
    "DEFAULT_LOG_PATH",
    "DEFAULT_PID_PATH",
    "RunnableAppSpec",
    "SharedVerifierAppSession",
    "build_burp_and_curl_evidence",
    "detect_runnable_http_app",
]
