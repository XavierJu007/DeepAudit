"""Shared constants and regex definitions for business logic static analysis."""

from __future__ import annotations

import re

_MAX_SOURCE_BYTES = 2 * 1024 * 1024
_MAX_MODEL_SCAN_FILES = 500
_MAX_HANDLER_LINES = 120
_PROTECTED_GUARD_STATUSES = frozenset({"explicit_authz", "authenticated_only", "router_inherited"})
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1}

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
        "captcha",
        "captchaimage",
        "metrics",
        "docs",
        "redoc",
        "openapi.json",
        "openapi.yaml",
        "swagger",
        "swagger-ui",
        "favicon.ico",
        "robots.txt",
        ".well-known",
        "public",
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

_SENSITIVE_READ_PATH_RE = re.compile(
    r"(?:^|/)(?:admin|internal|private|manage|users?|accounts?|profiles?|orders?|invoices?|"
    r"payments?|billing|roles?|permissions?|settings?|config|configs?|secrets?|keys?|tokens?|"
    r"exports?|reports?|audit|logs?|tenants?|orgs?|organizations?|customers?|members?|records?|"
    r"wallets?|transfers?|withdrawals?|documents?|files?|projects?|tasks?)(?:/|$)",
    re.I,
)
_PRIVILEGED_PATH_RE = re.compile(
    r"(?:^|/)(?:admin|internal|roles?|permissions?|secrets?|keys?|config|billing|payments?|"
    r"withdraw|transfer|refund|grant)(?:/|$)",
    re.I,
)

# Path parameter forms: {id}, {userId}, <int:order_id>, :accountId, [id]
_PATH_PARAM_RE = re.compile(
    r"(?:\{([A-Za-z_][A-Za-z0-9_]*)(?::[^}]*)?\}|"
    r"<(?:[A-Za-z_][A-Za-z0-9_]*:)?([A-Za-z_][A-Za-z0-9_]*)>|"
    r"(?:^|/)(?::([A-Za-z_][A-Za-z0-9_]*))|"
    r"\[([A-Za-z_][A-Za-z0-9_]*)\])"
)
_OBJECT_ID_NAME_RE = re.compile(
    r"^(?:id|uid|oid|pid|uuid|guid|pk|"
    r"(?:user|order|account|customer|member|profile|invoice|payment|bill|doc|document|"
    r"file|record|item|ticket|project|task|report|wallet|card|tx|transaction|note|"
    r"message|comment|post|resource|entity|object|target|owner|org|tenant|team|group|"
    r"sub|subscription|session|key|secret|job|run|workflow|request|application)"
    r"(?:_?(?:id|uid|uuid|no|num|number|key|pk))?|"
    r"[a-z][a-z0-9_]*(?:_id|Id|ID|_uid|Uid|_uuid|Uuid|_pk|Pk))$",
    re.I,
)
_QUERY_ID_RE = re.compile(
    r"""(?:\.(?:args|query|query_params|GET)\s*(?:\.\s*get\s*\(\s*|\[\s*)["']([A-Za-z_][A-Za-z0-9_]*)["']"""
    r"""|\.(?:Query|DefaultQuery|QueryParam)\s*\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']"""
    r"""|@(?:RequestParam|QueryParam|Query)\s*\([^)]*["']([A-Za-z_][A-Za-z0-9_]*)["']"""
    r"""|\breq\.query\.([A-Za-z_][A-Za-z0-9_]*)"""
    r"""|\b([a-z][a-z0-9_]*(?:_id|Id|ID)|user_id|order_id|account_id|invoice_id|record_id)\s*:\s*(?:int|str|UUID|Optional|Query))""",
)

# Inline authentication / authorization signals inside a handler body or attached decorators.
_INLINE_AUTH_GUARD_RE = re.compile(
    r"\b(?:get_current_user|get_current_active_user|get_current_admin_user|current_user|"
    r"require_auth|require_login|require_user|require_role|require_roles|require_permission|"
    r"require_permissions|require_admin|require_superuser|require_project_permission|"
    r"login_required|permission_required|roles_required|verify_token|verify_jwt|"
    r"is_authenticated|check_auth|check_permission|check_role|ensure_authenticated|"
    r"AuthUtil|SecurityUtils|SecurityContextHolder|PreAuthorize|PostAuthorize|"
    r"RolesAllowed|Secured|UseGuards|AuthGuard|RolesGuard|Gate::authorize|"
    r"has_role|hasRole|has_permission|hasPermission|hasAuthority|hasAnyAuthority|"
    r"StatusUnauthorized|StatusForbidden)\b"
    r"|HTTPException\s*\([^)]*(?:401|403)"
    r"|status_code\s*=\s*(?:401|403)"
    r"|\.status\s*\(\s*(?:401|403)\s*\)",
    re.I,
)

# Ownership / tenant check signals in handler body.
_OWNERSHIP_CHECK_RE = re.compile(
    r"\b(?:current_user|currentUser|getLoginUser|getUserId|get_user_id|getCurrentUser|"
    r"owner|owner_id|ownerId|tenant|tenant_id|tenantId|principal|subject|AuthUtil|"
    r"SecurityUtils|SecurityContext|SecurityContextHolder|belongs_to|belongsTo|"
    r"is_owner|isOwner|check_owner|checkOwner|verify_owner|verifyOwner|assert_owner|"
    r"assertOwner|require_owner|requireOwner|check_tenant|checkTenant|require_tenant|"
    r"requireTenant|authorize_resource|can_access|canAccess|has_access|hasAccess|"
    r"created_by|createdBy|account_owner|resource_owner)\b"
    r"|\b(?:user_id|userId|owner_id|ownerId|account_id|accountId|tenant_id|tenantId|"
    r"org_id|orgId|member_id|memberId)\s*(?:==|!=|===|!==|\.equals\s*\()"
    r"|\b(?:req|request|ctx|session)\.user\b"
    r"|\bc\.Get\s*\(\s*[\"'](?:user|user_id|userId|uid|tenant|tenant_id|principal)[\"']",
    re.I,
)

# Explicit admin / ownership / resource-scoped dependency or annotation in signature/guards.
_STRONG_SCOPE_GUARD_RE = re.compile(
    r"(?:require_owner|check_owner|verify_owner|require_tenant|check_tenant|"
    r"require_project_permission|require_admin|get_current_admin|get_admin_user|"
    r"current_admin|is_admin|is_superuser|require_superuser|admin_only|AdminOnly|"
    r"IsAdminUser|hasRole\s*\([^)]*ADMIN|hasAuthority\s*\([^)]*admin|"
    r"principal\.id|authentication\.name|checkOwner|checkPermission|hasPermission)",
    re.I,
)

# Explicit role / permission guard inside handler or attached decorators.
_ROLE_PERM_GUARD_RE = re.compile(
    r"\b(?:PreAuthorize|PostAuthorize|Secured|RolesAllowed|RolesGuard|PermissionsGuard|"
    r"require_role|require_roles|require_permission|require_permissions|require_admin|"
    r"require_superuser|require_project_permission|permission_required|roles_required|"
    r"has_role|hasRole|hasAnyRole|has_permission|hasPermission|has_authority|hasAuthority|"
    r"hasAnyAuthority|check_role|checkRole|check_permission|checkPermission|checkPermi|"
    r"AuthUtil\.checkRole|AuthUtil\.checkPermi|is_admin|isAdmin|is_superuser|isSuperuser|"
    r"admin_only|AdminOnly|IsAdminUser|RoleMiddleware|authorize|enforce_policy)\b"
    r"|\.(?:role|roles|permissions|authorities)\s*(?:==|!=|===|!==|\bin\b|\.includes\s*\(|\.contains\s*\()",
    re.I,
)

# Workflow state-machine / precondition check guard (excluding bare status assignments).
_WORKFLOW_STATE_CHECK_RE = re.compile(
    r"\b(?:status|state|stage|phase)\s*(?:==|!=|===|!==|\bnot\s+in\b|\bin\b)"
    r"|\b(?:getStatus|getState)\s*\(\s*\)\s*(?:==|!=|\.equals\s*\()"
    r"|\.(?:status|state)\s*\.equals\s*\("
    r"|\.equals\s*\([^)]*(?:status|state|getStatus|getState)"
    r"|\bif\b[^\n]*(?:\.(?:status|state|is_approved|isApproved|is_paid|isPaid|is_refunded|"
    r"isRefunded|is_locked|isLocked|is_disabled|isDisabled|balance)\b|"
    r"\b(?:already_approved|already_paid|already_refunded|insufficient|can_transition|"
    r"allowed_transitions|valid_states)\b|\b(?:amount|balance)\s*[<>]=?)"
    r"|\b(?:assert|require|check)\b[^\n]*(?:status|state|balance|transition)"
    r"|\b(?:can_transition|validate_state|validateState|check_state|checkState|"
    r"check_status|checkStatus|verify_state|verifyState|transition_to|transitionTo|"
    r"allowed_transitions|with_for_update|select_for_update|optimistic_lock|"
    r"idempotency_key|idempotencyKey)\b"
    r"|\bSELECT\b[^\n]*\bFOR\s+UPDATE\b",
    re.I,
)

_WORKFLOW_ACTIONS = frozenset(
    {
        "approve",
        "reject",
        "pay",
        "refund",
        "reset",
        "export",
        "delete",
        "disable",
        "grant",
        "role",
        "withdraw",
        "transfer",
    }
)
_HIGH_RISK_WORKFLOW_ACTIONS = frozenset(
    {"approve", "pay", "refund", "delete", "grant", "role", "withdraw", "transfer"}
)
_ROLE_MUTATION_VERBS = frozenset(
    {"grant", "assign", "set", "update", "change", "revoke", "add", "remove", "bind", "promote"}
)
_CAMEL_SPLIT_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_DECORATOR_OR_COMMENT_RE = re.compile(r"^\s*(?:@|#|//|/\*|\*|\]|\s*$)")

_MODEL_SCAN_SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        "target",
        "vendor",
        "coverage",
        "test",
        "tests",
        "__tests__",
        "fixtures",
    }
)
_MODEL_SOURCE_SUFFIXES = frozenset({".py", ".java", ".go", ".ts", ".tsx", ".js", ".jsx", ".mjs"})
_INFRA_PUBLIC_SEGMENTS = frozenset(
    {
        "health",
        "healthz",
        "ready",
        "readyz",
        "live",
        "livez",
        "ping",
        "metrics",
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

_SLICE_PRIORITY_BY_SEVERITY = {"critical": "P0", "high": "P0", "medium": "P1", "low": "P2"}
_PRIORITY_RANK = {"P0": 0, "P1": 1, "P2": 2}
_CHECKLIST_TEMPLATES = {
    "sibling_missing_authz": (
        "Verify authentication and authorization guards on {route} match protected sibling routes."
    ),
    "horizontal_idor_candidate": (
        "Verify object-ID ownership and tenant isolation checks on {route}."
    ),
    "workflow_guard_missing": (
        "Verify role/permission and workflow precondition checks before executing {route}."
    ),
    "mass_assignment_candidate": (
        "Verify HTTP body binding on {route} uses a strict DTO/allowlist and blocks sensitive fields."
    ),
    "race_condition_toctou": (
        "Verify check-then-act logic on {route} uses row locking, optimistic locking, mutex, or atomic conditional UPDATE."
    ),
    "state_machine_skip": (
        "Verify terminal state transition on {route} checks the prior state in an application guard or WHERE clause."
    ),
    "numeric_tampering": (
        "Verify numeric/billing inputs on {route} use server-side catalog lookups or strict positive bounds checks."
    ),
}
