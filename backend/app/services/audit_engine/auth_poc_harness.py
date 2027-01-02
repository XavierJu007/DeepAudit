"""Tier A++ authentication bootstrap detection and 2-step authenticated PoC synthesis.

Strictly stdlib-only (zero imports from other ``audit_engine`` modules) so the
module graph stays acyclic.

Detects repository and finding-level authentication mechanisms across:
- Spring Security (``SecurityFilterChain`` / ``WebSecurityConfigurerAdapter`` / ``@PreAuthorize``)
- Apache Shiro (``ShiroFilterFactoryBean`` / ``@RequiresPermissions`` / ``SecurityUtils``)
- FastAPI ``Depends`` / ``OAuth2PasswordBearer`` / ``HTTPBearer``
- JWT HS256 / RS256 (PyJWT, python-jose, jsonwebtoken, JJWT, auth0/java-jwt, golang-jwt)
- Express Passport / ``express-session`` / ``cookie-session``
- Go Gin / Echo auth middleware

Never hardcodes real credentials, never leaks host absolute paths, and never
fabricates dynamic execution outputs.
"""

from __future__ import annotations

from .auth_poc_pkg.bootstrap_helpers import (
    _build_loopback_snippet as _build_loopback_snippet,
)
from .auth_poc_pkg.bootstrap_helpers import (
    _extract_finding_target_path as _extract_finding_target_path,
)
from .auth_poc_pkg.bootstrap_helpers import (
    _infer_local_start_hint as _infer_local_start_hint,
)
from .auth_poc_pkg.bootstrap_helpers import (
    _resolve_requires_auth as _resolve_requires_auth,
)
from .auth_poc_pkg.constants import (
    _CODE_SUFFIXES as _CODE_SUFFIXES,
)
from .auth_poc_pkg.constants import (
    _EXPRESS_FRAMEWORK_RE as _EXPRESS_FRAMEWORK_RE,
)
from .auth_poc_pkg.constants import (
    _EXPRESS_JSON_LOGIN_HINT_RE as _EXPRESS_JSON_LOGIN_HINT_RE,
)
from .auth_poc_pkg.constants import (
    _EXPRESS_PASSPORT_RE as _EXPRESS_PASSPORT_RE,
)
from .auth_poc_pkg.constants import (
    _EXPRESS_SESSION_RE as _EXPRESS_SESSION_RE,
)
from .auth_poc_pkg.constants import (
    _FASTAPI_APP_FILE_RE as _FASTAPI_APP_FILE_RE,
)
from .auth_poc_pkg.constants import (
    _FASTAPI_AUTH_RE as _FASTAPI_AUTH_RE,
)
from .auth_poc_pkg.constants import (
    _FASTAPI_FRAMEWORK_RE as _FASTAPI_FRAMEWORK_RE,
)
from .auth_poc_pkg.constants import (
    _FINDING_AUTH_GUARD_RE as _FINDING_AUTH_GUARD_RE,
)
from .auth_poc_pkg.constants import (
    _GO_AUTH_MW_RE as _GO_AUTH_MW_RE,
)
from .auth_poc_pkg.constants import (
    _GO_ECHO_RE as _GO_ECHO_RE,
)
from .auth_poc_pkg.constants import (
    _GO_GIN_RE as _GO_GIN_RE,
)
from .auth_poc_pkg.constants import (
    _JWT_ALG_RE as _JWT_ALG_RE,
)
from .auth_poc_pkg.constants import (
    _JWT_BARE_ALG_RE as _JWT_BARE_ALG_RE,
)
from .auth_poc_pkg.constants import (
    _JWT_LIB_RE as _JWT_LIB_RE,
)
from .auth_poc_pkg.constants import (
    _LOGIN_ENDPOINT_PATTERNS as _LOGIN_ENDPOINT_PATTERNS,
)
from .auth_poc_pkg.constants import (
    _MANIFEST_NAMES as _MANIFEST_NAMES,
)
from .auth_poc_pkg.constants import (
    _PRIORITY_FILE_RE as _PRIORITY_FILE_RE,
)
from .auth_poc_pkg.constants import (
    _PROTECTED_GUARD_STATUSES as _PROTECTED_GUARD_STATUSES,
)
from .auth_poc_pkg.constants import (
    _PUBLIC_GUARD_STATUSES as _PUBLIC_GUARD_STATUSES,
)
from .auth_poc_pkg.constants import (
    _PUBLIC_MARKER_RE as _PUBLIC_MARKER_RE,
)
from .auth_poc_pkg.constants import (
    _PUBLIC_PATH_RE as _PUBLIC_PATH_RE,
)
from .auth_poc_pkg.constants import (
    _SESSION_COOKIE_NAME_RE as _SESSION_COOKIE_NAME_RE,
)
from .auth_poc_pkg.constants import (
    _SHIRO_RE as _SHIRO_RE,
)
from .auth_poc_pkg.constants import (
    _SKIP_DIRS as _SKIP_DIRS,
)
from .auth_poc_pkg.constants import (
    _SPRING_CLASS_PREFIX_RE as _SPRING_CLASS_PREFIX_RE,
)
from .auth_poc_pkg.constants import (
    _SPRING_SECURITY_RE as _SPRING_SECURITY_RE,
)
from .auth_poc_pkg.constants import (
    _TEST_PATH_RE as _TEST_PATH_RE,
)
from .auth_poc_pkg.constants import (
    MAX_FILE_BYTES as MAX_FILE_BYTES,
)
from .auth_poc_pkg.constants import (
    MAX_SCAN_FILES as MAX_SCAN_FILES,
)
from .auth_poc_pkg.detector import (
    detect_auth_bootstrap as detect_auth_bootstrap,
)
from .auth_poc_pkg.poc_builder import (
    build_authenticated_poc_steps as build_authenticated_poc_steps,
)
from .auth_poc_pkg.text_and_paths import (
    _collect_repo_files as _collect_repo_files,
)
from .auth_poc_pkg.text_and_paths import (
    _finding_snippets_blob as _finding_snippets_blob,
)
from .auth_poc_pkg.text_and_paths import (
    _finding_to_dict as _finding_to_dict,
)
from .auth_poc_pkg.text_and_paths import (
    _join_route as _join_route,
)
from .auth_poc_pkg.text_and_paths import (
    _normalize_endpoint as _normalize_endpoint,
)
from .auth_poc_pkg.text_and_paths import (
    _read_bounded as _read_bounded,
)
from .auth_poc_pkg.text_and_paths import (
    _safe_rel as _safe_rel,
)
from .auth_poc_pkg.text_and_paths import (
    _strip_c_comments as _strip_c_comments,
)
from .auth_poc_pkg.text_and_paths import (
    _strip_comments as _strip_comments,
)
from .auth_poc_pkg.text_and_paths import (
    _strip_py_comments as _strip_py_comments,
)

__all__ = [
    "build_authenticated_poc_steps",
    "detect_auth_bootstrap",
]
