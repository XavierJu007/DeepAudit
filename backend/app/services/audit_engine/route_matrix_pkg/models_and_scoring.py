"""Shared route data models, guard classification, scoring, and TS comment helpers."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from app.services.audit_engine.ast_context import _node_line, _node_text, _walk_ts
from app.services.audit_engine.protocol_modeling import empty_modern_protocols

_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ANY"})
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_EXPLICIT_AUTHZ_RE = re.compile(
    r"require_project_permission|get_current_admin_user|get_admin_user|current_admin"
    r"|get_current_superuser|require_superuser|is_superuser|is_admin|admin_only|AdminOnly"
    r"|require_?admin|admin_?middleware|require_?roles?|roles?_required|RolesGuard"
    r"|has_?role|hasRole|hasAnyRole|has_?authority|hasAuthority|hasAnyAuthority"
    r"|has_?permission|hasPermission|permission_?required|PermissionRequired|PermissionsGuard"
    r"|require_?permissions?|require_?scope|scopes?_required|SecurityScopes"
    r"|require_?owner(?:ship)?|check_?owner(?:ship)?|check_?permissions?|check_?roles?"
    r"|check_?tenant|require_?tenant|enforce_?policy|\bauthorize\b|\bpolicy\b|\brbac\b|\bacl\b"
    r"|PreAuthorize|PostAuthorize|\bSecured\b|RolesAllowed|RoleMiddleware|IsAdminUser"
    r"|\broles\s*\(|requires_?scope|requires_?role|requires_?permission",
    re.I,
)
_AUTHENTICATED_RE = re.compile(
    r"get_current_user|get_current_active_user|current_user|login_required|jwt_required"
    r"|requires_?auth|require_?auth|require_?login|require_?session|require_?user"
    r"|require_?token|verify_?token|VerifyToken|verify_?jwt|VerifyJWT|\bauthenticate\b"
    r"|is_?authenticated|IsAuthenticated|AuthGuard|JwtAuthGuard|PassportAuthGuard"
    r"|AuthMiddleware|JWTMiddleware|JwtMiddleware|SessionMiddleware|BearerAuth|HTTPBearer"
    r"|auth_?required|authMiddleware|check_?auth|ensure_?auth|ensureAuthenticated"
    r"|withAuth|getServerSession|getSession|require_?api_?key|verify_?api_?key"
    r"|expressjwt|jwt_?auth|token_?required|\bjwt\b|\bprotect\b|\bSecurity\b",
    re.I,
)
_PUBLIC_SYMBOL_RE = re.compile(
    r"^(?:@)?(?:public|public_route|public_endpoint|public_api|AllowAny|allow_any"
    r"|AnonymousAllowed|PermitAll|permitAll|skip_?auth|SkipAuth|no_?auth|NoAuth"
    r"|unauthenticated|IS_PUBLIC)$",
    re.I,
)
_PUBLIC_COMMENT_RE = re.compile(
    r"(?:#|//|/\*)\s*(?:@?public|allow[-_\s]?anonymous|no[-_\s]?auth|unauthenticated)\b",
    re.I,
)
_PUBLIC_SEGMENTS = frozenset(
    {
        "login",
        "signin",
        "sign-in",
        "logout",
        "signout",
        "sign-out",
        "register",
        "signup",
        "sign-up",
        "health",
        "healthz",
        "ready",
        "readyz",
        "live",
        "livez",
        "ping",
        "docs",
        "redoc",
        "openapi.json",
        "openapi.yaml",
        "swagger",
        "swagger-ui",
        "favicon.ico",
        "robots.txt",
        ".well-known",
    }
)
_PUBLIC_SUFFIXES = (
    "/auth/token",
    "/auth/refresh",
    "/oauth/callback",
    "/forgot-password",
    "/reset-password",
    "/verify-email",
)
_SENSITIVE_PATH_RE = re.compile(
    r"(?:^|/)(?:admin|api|internal|private|manage|users?|roles?|permissions?|settings?"
    r"|config|billing|payments?|orders?|projects?|tasks?|secrets?|keys?|tokens?|exports?"
    r"|delete|exec|run|upload|webhooks?)(?:/|$)",
    re.I,
)
_HIGH_RISK_PATH_RE = re.compile(
    r"(?:^|/)(?:admin|internal|roles?|permissions?|users?|keys?|tokens?|secrets?"
    r"|config|settings?|billing|payments?|delete|exports?|exec|run|upload)(?:/|$)",
    re.I,
)
_DYNAMIC_SEG_RE = re.compile(r"^(?::[^/]+|\{[^/]+\}|<[^>]+>|\[[^\]]+\])$")
_NAMESPACE_SEGS = frozenset({"api", "admin", "internal", "rest", "public", "private"})
_VERSION_SEG_RE = re.compile(r"^v\d+$", re.I)


@dataclass
class _RawRoute:
    method: str
    path: str
    file_path: str
    line: int
    handler: str
    framework: str
    direct_guards: list[str] = field(default_factory=list)
    inherited_guards: list[str] = field(default_factory=list)
    public_markers: list[str] = field(default_factory=list)
    has_input_validation: bool = False
    is_dynamic: bool = False
    router_var: str = ""
    raw_subpath: str = ""
    go_pkg_dir: str = ""
    go_fn_kind: str = ""
    go_enclosing_fn: str = ""
    go_param_index: int = -1


@dataclass
class _PyRouterDef:
    var_name: str
    prefix: str = ""
    guards: list[str] = field(default_factory=list)


@dataclass
class _PyIncludeEdge:
    importer_file: str
    parent_var: str
    target_file: str
    target_var: str
    prefix: str
    guards: list[str]


@dataclass
class _GoGroupInfo:
    prefix: str
    guards: list[str] = field(default_factory=list)
    origin_param_index: int = -1
    use_hooks: list[tuple[int, list[str]]] = field(default_factory=list)


@dataclass
class _GoGroupMountEdge:
    pkg_dir: str
    callee_kind: str
    callee_name: str
    arg_index: int
    prefix: str = ""
    guards: list[str] = field(default_factory=list)
    source_fn_kind: str = ""
    source_fn_name: str = ""
    source_param_index: int = -1


def empty_route_matrix() -> dict[str, Any]:
    """Return an empty route matrix matching the API contract."""
    return {
        "files_scanned": 0,
        "frameworks": [],
        "routes": [],
        "summary": {
            "total_routes": 0,
            "explicit_authz": 0,
            "authenticated_only": 0,
            "public_declared": 0,
            "missing_guard": 0,
            "router_inherited": 0,
            "unknown": 0,
            "anomalies": 0,
        },
        "modern_protocols": empty_modern_protocols(),
    }


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        clean = item.strip()
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
    return out


def _join_paths(prefix: str, subpath: str) -> str:
    parts = [p.strip("/") for p in (prefix, subpath) if p and p.strip("/")]
    if not parts:
        return "/"
    return "/" + "/".join(parts)


def _normalize_group_prefix(path: str) -> str:
    if not path or path == "<dynamic>":
        return ""
    segments = [seg for seg in path.split("/") if seg]
    if not segments:
        return "/"
    norm = ["{param}" if _DYNAMIC_SEG_RE.match(seg) else seg.lower() for seg in segments]
    prefix: list[str] = []
    for idx, seg in enumerate(norm):
        if seg == "{param}":
            break
        prefix.append(seg)
        if len(prefix) >= 3:
            break
        if idx == 0 and seg not in _NAMESPACE_SEGS and not _VERSION_SEG_RE.match(seg):
            break
        if len(prefix) == 2 and not _VERSION_SEG_RE.match(seg) and seg != "api":
            break
    if not prefix:
        return "/" + norm[0]
    return "/" + "/".join(prefix)


def _is_public_path(path: str) -> bool:
    low = path.lower().rstrip("/")
    if not low or low == "/":
        return False
    segments = [seg for seg in low.split("/") if seg]
    if any(seg in _PUBLIC_SEGMENTS for seg in segments):
        return True
    return any(low.endswith(suffix) for suffix in _PUBLIC_SUFFIXES)


def _classify_guard_symbol(name: str) -> str | None:
    if not name:
        return None
    if _EXPLICIT_AUTHZ_RE.search(name):
        return "explicit_authz"
    if _AUTHENTICATED_RE.search(name):
        return "authenticated_only"
    return None


def _is_public_symbol(name: str) -> bool:
    tail = name.strip().split(".")[-1].rstrip("()")
    return bool(_PUBLIC_SYMBOL_RE.match(tail))


def _has_public_comment(lines: list[str], start_line: int, end_line: int) -> bool:
    lo = max(1, start_line - 1)
    hi = min(len(lines), end_line)
    for lineno in range(lo, hi + 1):
        if _PUBLIC_COMMENT_RE.search(lines[lineno - 1]):
            return True
    return False


def _ts_collect_comments(root: Any) -> dict[int, str]:
    comments: dict[int, str] = {}
    for node in _walk_ts(root):
        if node.type == "comment":
            ln = _node_line(node)
            comments[ln] = (comments.get(ln, "") + " " + _node_text(node)).strip()
    return comments


def _ts_has_public_comment(comments: dict[int, str], start_line: int, end_line: int) -> bool:
    for ln in range(max(1, start_line - 1), end_line + 1):
        txt = comments.get(ln, "")
        if txt and _PUBLIC_COMMENT_RE.search(txt):
            return True
    return False


def _recommended_action(guard_status: str, anomaly: bool, method: str) -> str:
    if anomaly:
        return "Add explicit authorization matching protected sibling routes on this resource."
    if guard_status == "explicit_authz":
        return "Verify object-level ownership/tenant scoping inside handler."
    if guard_status == "router_inherited":
        return "Confirm inherited router/class guard enforces required role or permission."
    if guard_status == "authenticated_only":
        if method in _STATE_CHANGING_METHODS:
            return "Add explicit role/permission/ownership check beyond authentication."
        return "Confirm authentication-only access is sufficient for this read endpoint."
    if guard_status == "public_declared":
        return "Confirm endpoint is intentionally public and rate-limited."
    if guard_status == "missing_guard":
        return "Add explicit authentication and authorization guards immediately."
    return "Inspect dynamic/ambiguous registration and verify intended access control."


def _compute_risk_score(
    guard_status: str,
    method: str,
    path: str,
    has_input_validation: bool,
    anomaly: bool,
) -> int:
    base = {
        "explicit_authz": 10,
        "router_inherited": 20,
        "authenticated_only": 30,
        "public_declared": 5,
        "unknown": 40,
        "missing_guard": 65,
    }.get(guard_status, 40)
    if method in _STATE_CHANGING_METHODS:
        if guard_status in {"missing_guard", "unknown"}:
            base += 15
        elif guard_status in {"authenticated_only", "router_inherited"}:
            base += 5
    if _HIGH_RISK_PATH_RE.search(path):
        if guard_status in {"missing_guard", "unknown"}:
            base += 15
        elif guard_status == "authenticated_only":
            base += 5
    if (
        not has_input_validation
        and method in {"POST", "PUT", "PATCH"}
        and guard_status != "public_declared"
    ):
        base += 5
    if anomaly:
        base = max(base + 10, 75)
    return max(0, min(100, base))


def _finalize_routes(raw_routes: list[_RawRoute]) -> list[dict[str, Any]]:
    # First-pass guard status before sibling anomaly analysis.
    prelim: list[tuple[_RawRoute, str, list[str]]] = []
    for r in raw_routes:
        direct = _dedupe(r.direct_guards)
        inherited = _dedupe(r.inherited_guards)
        pub = _dedupe(r.public_markers)
        if pub:
            status = "public_declared"
            guards = pub
        elif any(_classify_guard_symbol(g) == "explicit_authz" for g in direct):
            status = "explicit_authz"
            guards = direct
        elif direct:
            status = "authenticated_only"
            guards = direct
        elif inherited:
            status = "router_inherited"
            guards = inherited
        elif not r.is_dynamic and _is_public_path(r.path):
            status = "public_declared"
            guards = ["public_path"]
        elif r.is_dynamic:
            status = "unknown"
            guards = []
        elif r.method in _STATE_CHANGING_METHODS or _SENSITIVE_PATH_RE.search(r.path):
            status = "missing_guard"
            guards = []
        else:
            status = "_unclassified_static"
            guards = []
        prelim.append((r, status, guards))

    # Group by (framework, normalized resource prefix) for sibling anomaly detection.
    groups: dict[tuple[str, str], list[int]] = {}
    for idx, (r, _, _) in enumerate(prelim):
        prefix = _normalize_group_prefix(r.path)
        if not prefix:
            prefix = f"file:{r.file_path}"
        groups.setdefault((r.framework, prefix), []).append(idx)

    protected_statuses = frozenset({"explicit_authz", "authenticated_only", "router_inherited"})
    results: list[dict[str, Any]] = []
    for idx, (r, status, guards) in enumerate(prelim):
        prefix = _normalize_group_prefix(r.path) or f"file:{r.file_path}"
        sibling_indices = groups[(r.framework, prefix)]
        protected_siblings = [
            (prelim[j][0], prelim[j][2])
            for j in sibling_indices
            if j != idx and prelim[j][1] in protected_statuses
        ]
        if status == "_unclassified_static":
            status = "missing_guard" if protected_siblings else "unknown"

        anomaly = False
        anomaly_reason: str | None = None
        if status == "missing_guard" and protected_siblings:
            anomaly = True
            guard_examples = _dedupe([g for _, gs in protected_siblings for g in gs])[:3]
            sample = ", ".join(guard_examples) if guard_examples else "auth guards"
            anomaly_reason = (
                f"{len(protected_siblings)} sibling route(s) under {prefix} use {sample}, "
                "but this route has no detected guard"
            )

        risk_score = _compute_risk_score(status, r.method, r.path, r.has_input_validation, anomaly)
        results.append(
            {
                "method": r.method,
                "path": r.path,
                "file_path": r.file_path,
                "line": r.line,
                "handler": r.handler,
                "framework": r.framework,
                "guard_status": status,
                "guards": guards,
                "has_input_validation": r.has_input_validation,
                "risk_score": risk_score,
                "anomaly": anomaly,
                "anomaly_reason": anomaly_reason,
                "recommended_action": _recommended_action(status, anomaly, r.method),
            }
        )
    results.sort(
        key=lambda item: (
            -int(item["risk_score"]),
            item["file_path"],
            int(item["line"]),
            item["method"],
            item["path"],
        )
    )
    return results
