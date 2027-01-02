"""Deterministic Business Logic, IDOR, and Sibling Missing-Authz differential analyzer.

Performs zero-LLM static differential analysis over Route x Authz Matrix routes and
safely inspected local handler source snippets under ``root``:
1. ``sibling_missing_authz``: peer-controller auth/authz ratio differential.
2. ``horizontal_idor_candidate``: object-ID route/query parameter without ownership/tenant check.
3. ``workflow_guard_missing``: sensitive state-transition action lacking role/permission or state guard.
4. ``mass_assignment_candidate``: HTTP body/form bound directly to Entity/Model exposing sensitive fields.
5. ``race_condition_toctou``: resource check-then-act missing locking or atomic conditional update.
6. ``state_machine_skip``: terminal state transition lacking prior-state guard/WHERE check.
7. ``numeric_tampering``: client-controlled numeric/billing field lacking catalog lookup or bounds check.
"""

from __future__ import annotations

import os
import re
import stat
from collections import defaultdict
from collections.abc import Callable
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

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

# 4. Mass assignment detector patterns.
_SENSITIVE_FIELD_NAMES = (
    r"roles?|is_admin|isAdmin|is_superuser|isSuperuser|is_staff|isStaff|"
    r"status|balance|price|permissions?|authorities|tenant_id|tenantId|"
    r"org_id|orgId|owner_id|ownerId|verified|is_verified|isVerified|"
    r"credits?|plan|tier|discount|amount"
)
_SENSITIVE_FIELD_RE = re.compile(rf"\b(?:{_SENSITIVE_FIELD_NAMES})\b", re.I)
_DTO_TYPE_RE = re.compile(
    r"(?:DTO|Dto|Request|Req|Input|Command|Cmd|Payload|Param|Params|VO|Vo|Query|Filter|Response|Resp|Res)$"
)
_NON_MODEL_TYPES = frozenset(
    {
        "String",
        "Integer",
        "Long",
        "Double",
        "Float",
        "Boolean",
        "Object",
        "List",
        "Set",
        "Map",
        "HashMap",
        "ArrayList",
        "JsonNode",
        "ObjectNode",
        "UUID",
        "BigDecimal",
        "MultipartFile",
    }
)
_MASS_ASSIGN_ALLOWLIST_RE = re.compile(
    r"\b(?:setAllowedFields|setDisallowedFields|InitBinder|ALLOWED_FIELDS|ALLOWLIST|"
    r"allowed_fields|allowlist|editable_fields|SAFE_FIELDS|updatable_fields)\b"
    r"|\b(?:model_dump|dict)\s*\([^)]*(?:include|exclude)\s*="
    r"|\b(?:whitelist\s*:\s*true)\b"
    r"|\.\s*(?:Select|Omit)\s*\(\s*[\"']"
    r"|\b(?:_|lodash)?\.?\s*(?:pick|omit)\s*\(\s*req\.body\b"
    r"|\b(?:Pick|Omit)\s*<",
)
_JAVA_REQUEST_BODY_RE = re.compile(
    r"@(?:RequestBody|ModelAttribute)\b(?:\s*@\w+(?:\([^)]*\))?)*\s+"
    r"(?:final\s+)?([A-Z][A-Za-z0-9_]*)(?:<[^>]*>)?\s+([A-Za-z_][A-Za-z0-9_]*)"
)
_JAVA_BEAN_COPY_RE = re.compile(
    r"BeanUtils\.copyProperties\s*\(\s*([A-Za-z_][\w.]*)\s*,\s*([A-Za-z_][\w.]*)\s*\)"
)
_PY_MODEL_UNPACK_RE = re.compile(
    r"\b([A-Z][A-Za-z0-9_]*)\s*\(\s*\*\*\s*"
    r"((?:payload|body|data|req|form|request\.(?:json|data|POST|get_json\(\)))(?:\.(?:dict|model_dump)\s*\([^)]*\))?)"
)
_PY_ORM_UNPACK_RE = re.compile(
    r"\.objects\.(?:create|update|update_or_create|get_or_create)\s*\(\s*\*\*\s*"
    r"(?:payload|body|data|req|form|request\.(?:data|POST|json|get_json\(\)))"
)
_PY_SETATTR_LOOP_RE = re.compile(
    r"for\s+([A-Za-z_]\w*)\s*,\s*[A-Za-z_]\w*\s+in\s+"
    r"(?:payload|body|data|req|request\.(?:json|data|POST|get_json\(\)))"
    r"[\s\S]{0,160}?setattr\s*\(\s*[A-Za-z_][\w.]*\s*,\s*\1\b"
)
_PY_FILTER_ALLOWLIST_RE = re.compile(
    r"\bif\s+[A-Za-z_]\w*\s+in\s+[A-Za-z_][\w.]*"
    r"|\bfor\s+[A-Za-z_]\w*\s*,\s*[A-Za-z_]\w*\s+in\s+[^{]*if\s+[A-Za-z_]\w*\s+in\b"
    r"|\bfields\s*=\s*[\[(]"
)
_PY_MODEL_FORM_REF_RE = re.compile(r"\b([A-Z][A-Za-z0-9_]*(?:Form|Serializer))\s*\(")
_GO_BIND_RE = re.compile(
    r"(?:(?:c|ctx)\.(?:ShouldBindJSON|ShouldBind|BindJSON|Bind|ShouldBindBodyWith)"
    r"|json\.NewDecoder\s*\(\s*r\.Body\s*\)\.Decode"
    r"|json\.Unmarshal\s*\([^,]+)"
    r"\s*\(\s*&([A-Za-z_][A-Za-z0-9_]*)"
)
_GO_VAR_TYPE_RE = r"(?:var\s+{var}\s+\*?(?:[A-Za-z_]\w*\.)?([A-Za-z_][A-Za-z0-9_]*)|{var}\s*:=\s*&?(?:[A-Za-z_]\w*\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\{{)"
_GO_INLINE_STRUCT_RE = r"var\s+{var}\s+struct\s*\{{([^}}]*)\}}"
_NODE_MODEL_BODY_RE = re.compile(
    r"\b(?:([A-Z][A-Za-z0-9_]*)\.(?:create|update|insert|insertMany|updateOne|updateMany|"
    r"findByIdAndUpdate|findOneAndUpdate|upsert|build|save)|"
    r"(?:this\.)?[A-Za-z_]\w*(?:Repo|Repository|Model)\.(?:create|save|update|merge))"
    r"\s*\(\s*(?:[^,\n]+,\s*)?(?:req\.body|\{\s*\.\.\.req\.body\b)"
)
_NODE_OBJ_ASSIGN_RE = re.compile(
    r"Object\.assign\s*\(\s*([A-Za-z_][\w.]*)\s*,\s*(?:req\.body|\{\s*\.\.\.req\.body\b)"
)
_NODE_SPREAD_ASSIGN_RE = re.compile(
    r"\.(?:create|save|update|merge|findOneAndUpdate|updateOne)\s*\(\s*"
    r"\{\s*\.\.\.[A-Za-z_][\w.]*\s*,\s*\.\.\.(?:req\.body|body|dto|payload)\b"
)
_NEST_BODY_RE = re.compile(r"@Body\s*\(\s*\)\s+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([^\n,)=]+)")
_PERSIST_CALL_RE = (
    r"\.(?:save|saveAndFlush|Save|update|updateById|Updates|Update|insert|insertSelective|"
    r"Create|upsert|persist|merge|create|modify)\s*\(\s*&?\b{var}\b"
)
_GO_WRITE_CALL_RE = re.compile(r"\.(?:Create|Save|Updates|Update|Insert|Exec)\s*\(")
_NODE_WRITE_CALL_RE = re.compile(
    r"\.(?:save|update|create|merge|insert|upsert|updateOne|findOneAndUpdate)\s*\("
)

# 5. Race condition / TOCTOU detector patterns.
_RACE_RESOURCE_NAMES = (
    r"balance|quota|coupons?|vouchers?|promo|stock|inventory|points?|credits?|"
    r"rewards?|wallet|funds|allowance|seats?|tickets?|limit|tokens?|gift_?card|"
    r"redemption|redeem"
)
_RACE_RESOURCE_RE = re.compile(
    rf"\b(?:{_RACE_RESOURCE_NAMES})\b"
    r"|\b(?:get|set)(?:Balance|Stock|Quota|Points|Credit|Credits|Inventory|Seats|Used|Redeemed|Claimed)\b",
    re.I,
)
_RACE_NUMERIC_FIELD_NAMES = (
    r"balance|quota|stock|inventory|points?|credits?|wallet|funds|allowance|"
    r"seats?|tickets?|limit|remaining|available"
)
_RACE_FLAG_FIELD_NAMES = (
    r"used|is_used|isUsed|redeemed|is_redeemed|isRedeemed|claimed|is_claimed|"
    r"isClaimed|consumed"
)
_RACE_CHECK_RE = re.compile(
    rf"\bif\b[^\n]*(?:\b(?:{_RACE_NUMERIC_FIELD_NAMES})\b[^\n]*(?:>=|<=|>|<|==|!=|===|!==|\.compareTo\s*\()"
    rf"|(?:>=|<=|>|<)\s*[\w.]*\b(?:{_RACE_NUMERIC_FIELD_NAMES})\b)"
    rf"|\b(?:getBalance|getStock|getQuota|getPoints|getCredit|getCredits|getInventory|getSeats)\s*\([^)]*\)\s*(?:\.compareTo\s*\(|>=|<=|>|<|==|!=)"
    rf"|\b(?:{_RACE_NUMERIC_FIELD_NAMES})\.compareTo\s*\("
    rf"|\bif\b[^\n]*\b(?:{_RACE_FLAG_FIELD_NAMES}|already_used|already_redeemed|already_claimed)\b"
    rf"|\bif\b[^\n]*(?:isUsed|isRedeemed|isClaimed)\s*\(\s*\)"
    rf"|\bif\b[^\n]*(?:coupon|voucher|promo|gift_?card|token)\b[^\n]*(?:status|expired|exists|==\s*(?:None|null|nil)|!=\s*(?:None|null|nil))",
    re.I,
)
_RACE_ACT_RE = re.compile(
    rf"\b(?:{_RACE_NUMERIC_FIELD_NAMES}|uses?|usage|count)\s*(?:-=|\+=|=(?!=))"
    rf"|\b(?:{_RACE_FLAG_FIELD_NAMES})\s*=\s*(?:True|true|1|[\"'](?:used|redeemed|claimed|consumed|spent)[\"'])"
    rf"|\.(?:setBalance|setStock|setQuota|setPoints|setCredits|setUsed|setRedeemed|setClaimed|"
    r"deduct|debit|withdraw|redeem|consume|decrement|increment)\s*\("
    rf"|\bUPDATE\s+[A-Za-z_][\w.`\"']*\s+SET\b",
    re.I,
)
_RACE_DELETE_ACT_RE = re.compile(r"\.(?:delete|remove|Delete)\s*\(")
_RACE_LOCK_RE = re.compile(
    r"\bFOR\s+UPDATE\b"
    r"|\bPESSIMISTIC_WRITE\b"
    r"|\bselect_for_update\b"
    r"|\bwith_for_update\b"
    r"|@Version\b"
    r"|@Lock\b"
    r"|\bsynchronized\b"
    r"|\bSETNX\b"
    r"|\bSetNX\b"
    r"|\bnx\s*=\s*True\b"
    r"|\b(?:ReentrantLock|RLock|Mutex|RWMutex|Redlock|redlock|distributed_lock|"
    r"acquire_lock|with_lock|advisory_lock|pg_advisory_xact_lock)\b"
    r"|\b(?:threading|asyncio|redis)\.(?:Lock|RLock|lock)\b"
    r"|\.(?:Lock|RLock|acquire)\s*\(\s*\)",
)
_RACE_ATOMIC_SQL_RE = re.compile(
    rf"\bUPDATE\b(?:(?!\b(?:SELECT|UPDATE|DELETE|INSERT)\b)[^;])*\bWHERE\b"
    rf"(?:(?!\b(?:SELECT|UPDATE|DELETE|INSERT)\b)[^;])*\b"
    rf"(?:{_RACE_NUMERIC_FIELD_NAMES}|{_RACE_FLAG_FIELD_NAMES}|version)\s*(?:>=|<=|>|<|=)",
    re.I | re.S,
)
_RACE_ORM_ATOMIC_RE = re.compile(
    rf"(?:\.filter|\.where|\.Where)\s*\([^)]*(?:{_RACE_NUMERIC_FIELD_NAMES}|{_RACE_FLAG_FIELD_NAMES}|version)"
    r"(?:__(?:gte|lte|gt|lt|exact)\s*=|\s*(?:>=|<=|>|<|==|=|is_\(\s*False\s*\)))"
    r"[^)]*\)\s*(?:\.\s*values\s*\([^)]*\))?\s*\.\s*(?:update|Update|Updates)\s*\("
    rf"|\bupdate\s*\([^)]*\)\s*\.where\s*\([^)]*(?:{_RACE_NUMERIC_FIELD_NAMES}|{_RACE_FLAG_FIELD_NAMES}|version)\s*(?:>=|<=|>|<|==|is_\(\s*False\s*\))",
    re.I,
)
_RACE_DOC_ATOMIC_RE = re.compile(
    rf"(?:updateOne|updateMany|findOneAndUpdate)\s*\(\s*\{{[^}}]*\b(?:{_RACE_NUMERIC_FIELD_NAMES}|{_RACE_FLAG_FIELD_NAMES}|version)\s*:\s*(?:\{{\s*\$(?:gte|gt|lte|lt|eq)|false|0)",
    re.I,
)
_ENTITY_REF_RE = re.compile(r"\b([A-Z][A-Za-z0-9_]{2,})\b")

# 6. State machine skip detector patterns.
_TERMINAL_STATES = r"paid|approved|completed|verified|refunded|shipped|settled|activated"
_STATE_FIELD_NAMES = (
    r"status|state|order_status|orderStatus|payment_status|paymentStatus|"
    r"approval_status|approvalStatus|verify_status|verifyStatus|tx_status|txStatus"
)
_TERMINAL_VAL_EXPR = rf"(?:[\"'](?:{_TERMINAL_STATES})[\"']|(?:[A-Za-z_][\w.]*\.)?(?:PAID|APPROVED|COMPLETED|VERIFIED|REFUNDED|SHIPPED|SETTLED|ACTIVATED)\b)"
_STATE_ASSIGN_RE = re.compile(
    rf"\b(?:{_STATE_FIELD_NAMES})\s*=(?!=)\s*{_TERMINAL_VAL_EXPR}"
    rf"|\.(?:setStatus|setState|setOrderStatus|setPaymentStatus|setApprovalStatus)\s*\(\s*{_TERMINAL_VAL_EXPR}",
    re.I,
)
_STATE_SQL_UPDATE_RE = re.compile(
    rf"\bUPDATE\b(?:(?!\b(?:SELECT|UPDATE|DELETE|INSERT)\b)[^;])*\bSET\b"
    rf"(?:(?!\b(?:SELECT|UPDATE|DELETE|INSERT)\b)[^;])*\b"
    rf"(?:{_STATE_FIELD_NAMES})\s*=\s*[\"'](?:{_TERMINAL_STATES})[\"']"
    rf"(?:(?!\b(?:SELECT|UPDATE|DELETE|INSERT)\b)[^;])*",
    re.I | re.S,
)
_STATE_SQL_WHERE_GUARD_RE = re.compile(
    rf"\bUPDATE\b(?:(?!\b(?:SELECT|UPDATE|DELETE|INSERT)\b)[^;])+?\bSET\b"
    rf"(?:(?!\b(?:SELECT|UPDATE|DELETE|INSERT)\b)[^;])+?\b(?:{_STATE_FIELD_NAMES})\s*=(?!=)"
    rf"(?:(?!\b(?:SELECT|UPDATE|DELETE|INSERT)\b)[^;])+?\bWHERE\b"
    rf"(?:\s+(?:NOT\s+)?|(?:(?!\b(?:SELECT|UPDATE|DELETE|INSERT)\b)[^;])+?\b(?:AND|OR)(?:\s+NOT)?\s+)"
    rf"\(*\s*(?:[A-Za-z_]\w*\.)?(?:{_STATE_FIELD_NAMES})\s*(?:=(?!=)|!=|<>|\bIN\b|\bNOT\s+IN\b)",
    re.I | re.S,
)
_STATE_ORM_WRITE_RE = re.compile(
    rf"\.(?:update|Updates|Update|updateOne|updateMany|findOneAndUpdate|findByIdAndUpdate)\s*\("
    rf"[\s\S]{{0,180}}?[\"']?(?:{_STATE_FIELD_NAMES})[\"']?\s*(?:[:=,])\s*[\"']?(?:{_TERMINAL_STATES})[\"']?",
    re.I,
)
_STATE_IMPERATIVE_GUARD_RE = re.compile(
    rf"\bif\b[^\n]*\b(?:{_STATE_FIELD_NAMES})\s*(?:==|!=|===|!==|\bin\b|\bnot\s+in\b|\.equals\s*\()"
    rf"|\b(?:getStatus|getState|getOrderStatus|getPaymentStatus)\s*\(\s*\)\s*(?:==|!=|\.equals\s*\()"
    rf"|\.(?:status|state)\s*\.equals\s*\("
    rf"|\.equals\s*\([^)]*(?:status|state|getStatus|getState)"
    rf"|\bswitch\s*\([^)]*(?:status|state|getStatus|getState)"
    rf"|\bmatch\s+[^\n]*(?:status|state)\s*:"
    rf"|\b(?:can_transition|canTransition|validate_transition|validateTransition|"
    r"validate_state|validateState|check_state|checkState|check_status|checkStatus|"
    r"allowed_transitions|ALLOWED_TRANSITIONS|STATE_TRANSITIONS|valid_states|VALID_STATES|"
    r"transition_to|transitionTo|assert_state|assertState|ensure_state|ensureState)\b",
    re.I,
)
_STATE_ORM_WHERE_GUARD_RE = re.compile(
    rf"(?:\.filter|\.exclude|\.where|\.Where|\.andWhere)\s*\([^)]*\b(?:{_STATE_FIELD_NAMES})(?:__(?:in|exact|ne))?\s*(?:=|!=|<>|==|\.in_\(|\.notin_\(|\bIN\b|\bNOT\s+IN\b)"
    rf"|\bwhere\s*:\s*\{{[^}}]*\b(?:{_STATE_FIELD_NAMES})\b",
    re.I,
)
_STATE_MONGO_CALL_RE = re.compile(
    r"(?:updateOne|updateMany|findOneAndUpdate)\s*\(\s*\{([^}]*)\}",
    re.I,
)
_TERMINAL_NAME_EXTRACT_RE = re.compile(rf"\b({_TERMINAL_STATES})\b", re.I)

# 7. Numeric tampering detector patterns.
_NUMERIC_FIELD_NAMES = (
    r"unit_?price|unitPrice|price|amount|quantity|qty|discount|total|fee|rate|subtotal|tax|tip|cost"
)
_CATALOG_SENSITIVE_FIELDS = frozenset(
    {"price", "unit_price", "unitprice", "discount", "total", "fee", "rate", "subtotal", "cost"}
)
_NUMERIC_INPUT_RE = re.compile(
    rf"(?:request\.(?:json|get_json\(\)|data|POST|GET|args|form|values)(?:\.get\s*\(\s*|\[\s*)[\"']({_NUMERIC_FIELD_NAMES})[\"']"
    rf"|request\.getParameter\s*\(\s*[\"']({_NUMERIC_FIELD_NAMES})[\"']"
    rf"|(?:c|ctx)\.(?:Query|DefaultQuery|PostForm|QueryParam|FormValue)\s*\(\s*[\"']({_NUMERIC_FIELD_NAMES})[\"']"
    rf"|r\.(?:FormValue|URL\.Query\(\)\.Get)\s*\(\s*[\"']({_NUMERIC_FIELD_NAMES})[\"']"
    rf"|req\.(?:body|query)\.({_NUMERIC_FIELD_NAMES})\b"
    rf"|\b(?:payload|body|data|req|dto|input|cmd|form|params|orderReq|order_req)\.(?:({_NUMERIC_FIELD_NAMES})\b|(get(?:UnitPrice|Price|Amount|Quantity|Qty|Discount|Total|Fee|Rate|Subtotal|Tax|Tip|Cost))\s*\())",
    re.I,
)
_NUMERIC_SIG_PARAM_RE = re.compile(
    rf"(?:@(?:RequestParam|PathVariable)\s*(?:\([^)]*\))?\s*(?:BigDecimal|Double|Float|Integer|Long|int|double|float|long)\s+({_NUMERIC_FIELD_NAMES})\b"
    rf"|\b({_NUMERIC_FIELD_NAMES})\s*:\s*(?:int|float|Decimal|str|Query|Body|Form)\b)",
    re.I,
)
_NUMERIC_DESTRUCTURE_RE = re.compile(r"(?:const|let|var)\s*\{([^}]+)\}\s*=\s*req\.(?:body|query)\b")
_NUMERIC_NAME_RE = re.compile(rf"^\s*({_NUMERIC_FIELD_NAMES})\s*$", re.I)
_NUMERIC_BOUNDS_PATTERN = (
    r"(?<![=!<>-])(?:<=|<|>=|>)\s*(?:(?:0(?:\.0*[1-9]?\d*)?|1)\b|"
    r"Decimal\s*\(\s*[\"']0(?:\.0*[1-9]?\d*)?[\"']\s*\)|BigDecimal\.ZERO\b)"
)
_NUMERIC_NEG_CONST_CHECK_RE = (
    r"\b(?:0(?:\.0*[1-9]?\d*)?|1|Decimal\s*\(\s*[\"']0(?:\.0*[1-9]?\d*)?[\"']\s*\)|BigDecimal\.ZERO)\s*"
    r"(?:<=|<|>=|>)\s*[\w.]*\b{var}\b"
)
_NUMERIC_USE_OP_RE = (
    r"(?:(?<!/)\*(?!\*)|/(?!/)|\+|-|\+=|-=|\.(?:multiply|add|subtract|divide)\s*\()"
)
_NUMERIC_BILLING_CALL_RE = re.compile(
    r"\b(?:charge|pay|bill|transfer|withdraw|refund|debit|credit|checkout|"
    r"createOrder|create_order|place_order|placeOrder|invoice|createPayment|"
    r"paymentIntent|stripe|save|saveAndFlush|create|insert|update|Updates|Create|Save|execute)\s*\(",
    re.I,
)
_NUMERIC_VALIDATOR_RE = re.compile(
    r"@(?:Positive|PositiveOrZero|DecimalMin|Min)\s*\("
    r"|binding\s*:\s*[\"'][^\"']*\b(?:gt=0|gte=0|min=[01])\b"
    r"|Field\s*\([^)]*\b(?:gt|ge)\s*=\s*0"
    r"|\.(?:positive|nonnegative)\s*\("
    r"|\bmin\s*\(\s*(?:0|1)\s*\)"
    r"|\.IsPositive\s*\(\s*\)"
    r"|\.IsNegative\s*\(\s*\)"
    r"|\.signum\s*\(\s*\)\s*(?:<=|<|>=|>)"
    r"|\.compareTo\s*\(\s*BigDecimal\.ZERO\s*\)\s*(?:<=|<|>=|>)"
    r"|\.LessThanOrEqual\s*\(|\.LessThan\s*\(",
)
_CATALOG_LOOKUP_RE = re.compile(
    r"\b(?:product|item|sku|catalog|plan|tariff|pricing|price_?list|coupon|discount)"
    r"(?:_?(?:repo|repository|service|svc|dao|mapper|model|db))?"
    r"\s*\.\s*(?:findById|find_by_id|findOne|findUnique|find_one|get|getById|get_by_id|lookup|fetch|objects\.get|First)\s*\("
    r"|\b(?:db|session|tx)\.(?:query|get|First|Find|find)\s*\(\s*&?(?:Product|Item|Sku|Catalog|Plan|Pricing)\b"
    r"|\bSELECT\b[^;]*\bFROM\s+[`\"']?(?:products?|items?|skus?|catalog|plans?|pricing|coupons?|discounts?)[`\"']?",
    re.I,
)
_SERVER_PRICE_REF_RE = re.compile(
    r"\b(?:product|item|sku|catalog|plan|tariff|pricing)\.(?:price|unit_price|unitPrice|cost|rate|fee|discount|getPrice|getUnitPrice|getRate)\b",
    re.I,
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


def _safe_rel(raw: str | None, root: Path) -> str:
    if not raw:
        return ""
    text = str(raw).replace("\\", "/").strip()
    if not text or "\x00" in text:
        return ""
    root_posix = str(root).replace("\\", "/").rstrip("/")
    resolved_posix = str(root.resolve(strict=False)).replace("\\", "/").rstrip("/")
    for prefix in (resolved_posix, root_posix):
        if prefix and text.startswith(prefix + "/"):
            text = text[len(prefix) + 1 :]
            break
    if text.startswith("/workspace/"):
        text = text[len("/workspace/") :]
    if PureWindowsPath(text).drive:
        return ""
    parsed = PurePosixPath(text)
    if parsed.is_absolute():
        return ""
    parts = [p for p in parsed.parts if p not in ("", ".")]
    if not parts or ".." in parts:
        return ""
    return "/".join(parts)


def _sanitize_text(value: Any, root: Path) -> str:
    text = str(value or "")
    for candidate in (str(root), str(root.resolve(strict=False))):
        if candidate and candidate in text:
            text = text.replace(candidate, "<repo>")
    return text


def _is_public_route(route: dict[str, Any]) -> bool:
    if str(route.get("guard_status") or "") == "public_declared":
        return True
    path = str(route.get("path") or "").strip().lower().rstrip("/")
    if not path or path == "/":
        return False
    segments = [seg for seg in path.split("/") if seg]
    if any(seg in _PUBLIC_SEGMENTS for seg in segments):
        return True
    return any(path.endswith(suffix) for suffix in _PUBLIC_SUFFIXES)


def _tokenize_identifier(text: str) -> list[str]:
    if not text:
        return []
    expanded = _CAMEL_SPLIT_RE.sub(" ", text)
    return [tok.lower() for tok in re.findall(r"[A-Za-z0-9]+", expanded) if tok]


def _read_lines_safe(
    root: Path,
    root_resolved: Path,
    rel_path: str,
    cache: dict[str, list[str] | None],
) -> list[str] | None:
    if rel_path in cache:
        return cache[rel_path]
    if not rel_path:
        cache[rel_path] = None
        return None
    target = root / rel_path
    try:
        resolved = target.resolve(strict=True)
        if not resolved.is_relative_to(root_resolved):
            cache[rel_path] = None
            return None
        st = resolved.stat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_SOURCE_BYTES:
            cache[rel_path] = None
            return None
        lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = None
    cache[rel_path] = lines
    return lines


def _collect_attached_pre_lines(lines: list[str], start_idx: int) -> list[str]:
    """Collect immediately attached decorator/annotation/comment lines above ``start_idx``."""
    collected: list[str] = []
    idx = start_idx - 1
    steps = 0
    while idx >= 0 and steps < 8:
        raw = lines[idx]
        if not _DECORATOR_OR_COMMENT_RE.match(raw):
            break
        collected.append(raw)
        idx -= 1
        steps += 1
    collected.reverse()
    return collected


def _find_python_handler_bounds(
    lines: list[str], line_no: int, handler: str
) -> tuple[int, int, int] | None:
    """Return (def_idx, body_start_idx, end_idx_exclusive) for Python handler."""
    n = len(lines)
    idx = max(0, min(line_no - 1, n - 1))
    def_idx: int | None = None
    for probe in range(idx, min(n, idx + 15)):
        stripped = lines[probe].lstrip()
        if stripped.startswith(("def ", "async def ")):
            def_idx = probe
            break
        if (
            probe > idx
            and stripped
            and not stripped.startswith(("@", "#"))
            and not stripped.endswith((",", "(", ")", "\\"))
        ):
            # Stop if we walked into non-decorator executable code without finding def.
            if stripped.startswith(("class ", "return ", "if ", "for ", "while ")):
                break
    if def_idx is None and handler and re.match(r"^[A-Za-z_]\w*$", handler):
        pat = re.compile(rf"^\s*(?:async\s+)?def\s+{re.escape(handler)}\s*\(")
        for probe, text in enumerate(lines):
            if pat.match(text):
                def_idx = probe
                break
    if def_idx is None:
        return None

    def_indent = len(lines[def_idx]) - len(lines[def_idx].lstrip(" \t"))
    # Locate end of signature line (handling multi-line signatures).
    sig_end = def_idx
    paren_depth = 0
    for probe in range(def_idx, min(n, def_idx + 15)):
        text = lines[probe]
        paren_depth += text.count("(") - text.count(")")
        sig_end = probe
        code_part = text.split("#", 1)[0].rstrip()
        if paren_depth <= 0 and code_part.endswith(":"):
            break

    # Handle single-line def like `def foo(id): return db.get(id)`.
    body_start = sig_end + 1
    end_idx = body_start
    limit = min(n, body_start + _MAX_HANDLER_LINES)
    while end_idx < limit:
        raw = lines[end_idx]
        stripped = raw.strip()
        if not stripped:
            end_idx += 1
            continue
        indent = len(raw) - len(raw.lstrip(" \t"))
        if indent <= def_indent:
            break
        end_idx += 1
    return def_idx, body_start, end_idx


def _scan_code_braces(line: str, in_block_comment: bool) -> tuple[list[tuple[int, str]], bool]:
    """Yield ``(col, '{' | '}')`` outside strings and comments, returning updated block-comment state."""
    braces: list[tuple[int, str]] = []
    i = 0
    n = len(line)
    in_str: str | None = None
    while i < n:
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ""
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_str is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == "/" and nxt == "/":
            break
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch in {'"', "'", "`"}:
            in_str = ch
            i += 1
            continue
        if ch in {"{", "}"}:
            braces.append((i, ch))
        i += 1
    return braces, in_block_comment


def _is_handler_open_brace(line: str, col: int) -> bool:
    """Return True if ``line[col] == '{'`` opens a handler/method body rather than a literal/destructure."""
    before = line[:col].rstrip()
    if not before:
        return True
    if before.endswith(("(", ",", "=", ":", "[", "return", "?")):
        return False
    return True


_BRACE_HANDLER_DEF_TMPL = r"(?:\bfunction\s+{name}\b|\b{name}\s*=\s*(?:async\s*)?\(|\bfunc\s+(?:\([^)]*\)\s*)?{name}\s*\()"
_ROUTE_REG_CALL_RE = re.compile(
    r"^\s*[A-Za-z_][\w.]*\.\s*(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|Any|Handle|HandleFunc|"
    r"Get|Post|Put|Patch|Delete|Head|Options|get|post|put|patch|delete|head|options|all)\s*\("
)


def _is_named_handler_ident(handler: str) -> str:
    """Return the trailing identifier for a named handler reference, or ``''``."""
    ident = handler.rsplit(".", 1)[-1] if handler else ""
    return ident if re.match(r"^[A-Za-z_$][\w$]*$", ident) else ""


def _find_brace_handler_bounds(
    lines: list[str], line_no: int, handler: str
) -> tuple[int, int, int, int] | None:
    """Return ``(sig_start_idx, open_brace_idx, open_brace_col, end_idx_exclusive)``."""
    n = len(lines)
    idx = max(0, min(line_no - 1, n - 1))

    def _locate_open_from(start_idx: int, *, max_lines: int = 15) -> tuple[int, int] | None:
        in_block = False
        ann_paren_depth = 0
        for probe in range(start_idx, min(n, start_idx + max_lines)):
            text = lines[probe]
            stripped = text.lstrip()
            if ann_paren_depth > 0:
                ann_paren_depth += text.count("(") - text.count(")")
                continue
            if stripped.startswith("@"):
                ann_paren_depth = text.count("(") - text.count(")")
                continue
            braces, in_block = _scan_code_braces(text, in_block)
            for col, ch in braces:
                if ch == "{" and _is_handler_open_brace(text, col):
                    return probe, col
        return None

    handler_ident = _is_named_handler_ident(handler)
    found = _locate_open_from(idx, max_lines=1)
    if found is None and handler_ident:
        pat = re.compile(_BRACE_HANDLER_DEF_TMPL.format(name=re.escape(handler_ident)))
        for probe, text in enumerate(lines):
            if text.lstrip().startswith(("//", "/*", "*")):
                continue
            if pat.search(text):
                located = _locate_open_from(probe)
                if located is not None:
                    idx = probe
                    found = located
                    break
        if found is None and _ROUTE_REG_CALL_RE.match(lines[idx]):
            return None
    if found is None:
        found = _locate_open_from(idx)
    if found is None:
        return None

    open_idx, open_col = found
    depth = 0
    started = False
    in_block = False
    end_idx = open_idx + 1
    limit = min(n, open_idx + _MAX_HANDLER_LINES)
    for probe in range(open_idx, limit):
        text = lines[probe]
        braces, in_block = _scan_code_braces(text, in_block)
        for col, ch in braces:
            if probe == open_idx and col < open_col:
                continue
            if ch == "{":
                depth += 1
                started = True
            elif ch == "}":
                depth -= 1
                if started and depth <= 0:
                    return idx, open_idx, open_col, probe + 1
        end_idx = probe + 1
    return idx, open_idx, open_col, end_idx


def _strip_comments_for_guard_check(text: str, suffix: str) -> str:
    """Strip single-line/block comments so TODO comments never masquerade as real checks."""
    if not text:
        return ""
    if suffix == ".py":
        cleaned_lines = [line.split("#", 1)[0] for line in text.splitlines()]
        return "\n".join(cleaned_lines)
    no_block = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    cleaned_lines = [re.sub(r"//.*$", "", line) for line in no_block.splitlines()]
    return "\n".join(cleaned_lines)


def _extract_handler_context(
    lines: list[str],
    line_no: int,
    handler: str,
    rel_path: str,
    code_index: Any = None,
) -> tuple[str, str] | None:
    """Return ``(header_and_decorators, body_only)`` for the route handler."""
    n = len(lines)
    if n == 0:
        return "", ""
    clamped = max(1, min(line_no, n))
    suffix = PurePosixPath(rel_path).suffix.lower()

    # Check CodeIndex outline first when available and tight.
    sym_bounds: tuple[int, int] | None = None
    if code_index is not None and hasattr(code_index, "get_file_outline"):
        try:
            outline = code_index.get_file_outline(rel_path)
        except Exception:
            outline = ()
        candidates = []
        for sym in outline:
            if sym.kind in {"class", "interface", "struct", "module"}:
                continue
            if sym.line_start <= clamped <= sym.line_end or (
                clamped <= sym.line_start <= clamped + 10
            ):
                name_match = bool(handler and sym.name == handler)
                candidates.append((not name_match, abs(sym.line_start - clamped), sym))
        if candidates:
            candidates.sort(
                key=lambda item: (item[0], item[1], item[2].line_end - item[2].line_start)
            )
            chosen = candidates[0][2]
            sym_bounds = (
                max(0, chosen.line_start - 1),
                min(n, min(chosen.line_end, chosen.line_start + _MAX_HANDLER_LINES)),
            )

    if suffix == ".py":
        py_bounds = _find_python_handler_bounds(lines, clamped, handler)
        if py_bounds is not None:
            def_idx, body_start, end_idx = py_bounds
            if sym_bounds is not None and sym_bounds[0] == def_idx:
                end_idx = max(end_idx, sym_bounds[1])
            pre_lines = _collect_attached_pre_lines(lines, min(clamped - 1, def_idx))
            header_lines = pre_lines + lines[min(clamped - 1, def_idx) : body_start]
            body_lines = list(lines[body_start:end_idx])
            # Single-line def inline body after ':'
            if not body_lines and body_start > 0:
                sig_line = lines[body_start - 1]
                colon_pos = sig_line.rfind(":")
                if colon_pos != -1 and sig_line[colon_pos + 1 :].strip():
                    body_lines = [sig_line[colon_pos + 1 :]]
            return (
                _strip_comments_for_guard_check("\n".join(header_lines), suffix),
                _strip_comments_for_guard_check("\n".join(body_lines), suffix),
            )
    else:
        brace_bounds = _find_brace_handler_bounds(lines, clamped, handler)
        if brace_bounds is not None:
            sig_start, open_idx, open_col, end_idx = brace_bounds
            if sym_bounds is not None and abs(sym_bounds[0] - sig_start) <= 3:
                end_idx = max(end_idx, sym_bounds[1])
            pre_lines = _collect_attached_pre_lines(lines, sig_start)
            if sig_start <= clamped - 1 <= open_idx:
                header_lines = pre_lines + lines[sig_start : open_idx + 1]
            else:
                header_lines = [lines[clamped - 1]] + pre_lines + lines[sig_start : open_idx + 1]
            open_line = lines[open_idx]
            tail_on_open = open_line[open_col + 1 :] if open_col >= 0 else ""
            body_lines = ([tail_on_open] if tail_on_open.strip() else []) + lines[
                open_idx + 1 : end_idx
            ]
            return (
                _strip_comments_for_guard_check("\n".join(header_lines), suffix),
                _strip_comments_for_guard_check("\n".join(body_lines), suffix),
            )
        if _is_named_handler_ident(handler) and _ROUTE_REG_CALL_RE.match(lines[clamped - 1]):
            return None

    # Generic fallback window when language/syntax is unconventional.
    start_idx = clamped - 1
    pre_lines = _collect_attached_pre_lines(lines, start_idx)
    end_idx = min(n, start_idx + 25)
    header = _strip_comments_for_guard_check("\n".join(pre_lines + [lines[start_idx]]), suffix)
    body = _strip_comments_for_guard_check("\n".join(lines[start_idx + 1 : end_idx]), suffix)
    return header, body


def _extract_object_id_params(path: str, header: str, body: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()

    def _add(name: str) -> None:
        clean = name.strip()
        if not clean or clean.lower() in seen:
            return
        if _OBJECT_ID_NAME_RE.match(clean):
            seen.add(clean.lower())
            found.append(clean)

    for match in _PATH_PARAM_RE.finditer(path):
        raw = next((g for g in match.groups() if g), "")
        _add(raw)

    if not found:
        for match in _QUERY_ID_RE.finditer(f"{header}\n{body}"):
            raw = next((g for g in match.groups() if g), "")
            _add(raw)
    return found


def _is_infra_public_route(route: dict[str, Any]) -> bool:
    path = str(route.get("path") or "").strip().lower().rstrip("/")
    if not path or path == "/":
        return False
    segments = [seg for seg in path.split("/") if seg]
    return any(seg in _INFRA_PUBLIC_SEGMENTS for seg in segments)


def _extract_brace_block(lines: list[str], start_idx: int, max_lines: int = 120) -> list[str]:
    in_block = False
    depth = 0
    started = False
    collected: list[str] = []
    limit = min(len(lines), start_idx + max_lines)
    for idx in range(start_idx, limit):
        line = lines[idx]
        collected.append(line)
        braces, in_block = _scan_code_braces(line, in_block)
        for _col, ch in braces:
            if ch == "{":
                depth += 1
                started = True
            elif ch == "}":
                depth -= 1
                if started and depth <= 0:
                    return collected
    return collected


def _inspect_model_in_lines(
    model_name: str, lines: list[str], suffix: str
) -> dict[str, Any] | None:
    """Inspect a class/struct/interface definition in ``lines`` for sensitive fields & guards."""
    if not model_name or not lines:
        return None
    escaped = re.escape(model_name)
    if suffix == ".java":
        pat = re.compile(rf"\bclass\s+{escaped}\b")
        for idx, line in enumerate(lines):
            if not pat.search(line):
                continue
            block_lines = _extract_brace_block(lines, idx)
            block_text = "\n".join(block_lines)
            class_ignored: set[str] = set()
            for m in re.finditer(r"@JsonIgnoreProperties\s*\(([^)]*)\)", block_text):
                for name in re.findall(r"""["']([A-Za-z_]\w*)["']""", m.group(1)):
                    class_ignored.add(name.lower())
            unprotected: list[str] = []
            protected: list[str] = []
            for j, bline in enumerate(block_lines[1:], 1):
                field_m = re.match(
                    r"^\s*(?:private|protected|public)\s+(?:final\s+)?[A-Za-z0-9_<>,.\[\]\s?]+\s+([A-Za-z_]\w*)\s*(?:=|;)",
                    bline,
                )
                if not field_m:
                    continue
                fname = field_m.group(1)
                if not _SENSITIVE_FIELD_RE.fullmatch(fname):
                    continue
                pre = "\n".join(block_lines[max(0, j - 3) : j])
                is_guarded = (
                    fname.lower() in class_ignored
                    or bool(re.search(r"@JsonIgnore\b", pre))
                    or bool(re.search(r"@JsonProperty\s*\([^)]*READ_ONLY", pre))
                )
                (protected if is_guarded else unprotected).append(fname)
            return {
                "found": True,
                "unprotected": unprotected,
                "protected": protected,
                "has_version": "@Version" in block_text,
                "block_text": block_text,
            }
        return None

    if suffix == ".go":
        pat = re.compile(rf"\btype\s+{escaped}\s+struct\s*\{{")
        for idx, line in enumerate(lines):
            if not pat.search(line):
                continue
            block_lines = _extract_brace_block(lines, idx)
            unprotected = []
            protected = []
            for bline in block_lines[1:]:
                fm = re.match(r"^\s*([A-Z][A-Za-z0-9_]*)\s+[^`]+(`[^`]*`)?", bline)
                if not fm:
                    continue
                fname, tag = fm.group(1), fm.group(2) or ""
                if not _SENSITIVE_FIELD_RE.fullmatch(fname):
                    continue
                is_guarded = bool(re.search(r'json:"-(?:,[^"]*)?"', tag))
                (protected if is_guarded else unprotected).append(fname)
            block_text = "\n".join(block_lines)
            return {
                "found": True,
                "unprotected": unprotected,
                "protected": protected,
                "has_version": False,
                "block_text": block_text,
            }
        return None

    if suffix == ".py":
        pat = re.compile(rf"^(\s*)class\s+{escaped}\b[^:]*:")
        for idx, line in enumerate(lines):
            m = pat.match(line)
            if not m:
                continue
            base_indent = len(m.group(1))
            block_lines = [line]
            for probe in range(idx + 1, min(len(lines), idx + 120)):
                raw = lines[probe]
                stripped = raw.strip()
                if not stripped:
                    block_lines.append(raw)
                    continue
                if len(raw) - len(raw.lstrip(" \t")) <= base_indent:
                    break
                block_lines.append(raw)
            block_text = "\n".join(block_lines)
            fields_all = bool(re.search(r"""\bfields\s*=\s*["']__all__["']""", block_text))
            explicit_fields_m = re.search(r"\bfields\s*=\s*[\[(]([^\])]+)[\])]", block_text)
            explicit_fields = (
                {
                    n.lower()
                    for n in re.findall(r"""["']([A-Za-z_]\w*)["']""", explicit_fields_m.group(1))
                }
                if explicit_fields_m
                else None
            )
            ro_m = re.search(
                r"\b(?:read_only_fields|exclude)\s*=\s*[\[(]([^\])]+)[\])]", block_text
            )
            ro_fields = (
                {n.lower() for n in re.findall(r"""["']([A-Za-z_]\w*)["']""", ro_m.group(1))}
                if ro_m
                else set()
            )
            unprotected = []
            protected = []
            for bline in block_lines[1:]:
                fm = re.match(r"^\s*([a-zA-Z_]\w*)\s*(?::|=)", bline)
                if not fm:
                    continue
                fname = fm.group(1)
                if not _SENSITIVE_FIELD_RE.fullmatch(fname):
                    continue
                low = fname.lower()
                is_guarded = low in ro_fields or (
                    explicit_fields is not None and low not in explicit_fields
                )
                (protected if is_guarded else unprotected).append(fname)
            return {
                "found": True,
                "unprotected": unprotected,
                "protected": protected,
                "fields_all": fields_all,
                "has_explicit_fields": explicit_fields is not None,
                "has_version": False,
                "block_text": block_text,
            }
        return None

    # TS / JS class or interface.
    pat = re.compile(rf"\b(?:class|interface)\s+{escaped}\b")
    for idx, line in enumerate(lines):
        if not pat.search(line):
            continue
        block_lines = _extract_brace_block(lines, idx)
        block_text = "\n".join(block_lines)
        unprotected = []
        protected = []
        for j, bline in enumerate(block_lines[1:], 1):
            fm = re.match(
                r"^\s*(?:(?:public|private|protected|readonly)\s+)*([A-Za-z_]\w*)\s*[?!]?\s*:",
                bline,
            )
            if not fm:
                continue
            fname = fm.group(1)
            if not _SENSITIVE_FIELD_RE.fullmatch(fname):
                continue
            pre = "\n".join(block_lines[max(0, j - 3) : j])
            is_guarded = bool(re.search(r"@Exclude\s*\(", pre))
            (protected if is_guarded else unprotected).append(fname)
        return {
            "found": True,
            "unprotected": unprotected,
            "protected": protected,
            "has_version": False,
            "block_text": block_text,
        }
    return None


def _make_model_lookup(
    root_path: Path,
    root_resolved: Path,
    file_cache: dict[str, list[str] | None],
) -> Callable[[str, str, list[str] | None], dict[str, Any] | None]:
    repo_files_cache: list[str] | None = None
    result_cache: dict[tuple[str, str], dict[str, Any] | None] = {}

    def _list_repo_files() -> list[str]:
        nonlocal repo_files_cache
        if repo_files_cache is not None:
            return repo_files_cache
        collected: list[str] = []
        if root_path.is_dir():
            for dirpath, dirnames, filenames in os.walk(root_path, topdown=True, followlinks=False):
                dirnames[:] = [d for d in sorted(dirnames) if d not in _MODEL_SCAN_SKIP_DIRS]
                cur = Path(dirpath)
                for fname in sorted(filenames):
                    if PurePosixPath(fname).suffix.lower() not in _MODEL_SOURCE_SUFFIXES:
                        continue
                    fpath = cur / fname
                    if fpath.is_symlink():
                        continue
                    rel = _safe_rel(fpath.relative_to(root_path).as_posix(), root_path)
                    if rel:
                        collected.append(rel)
                    if len(collected) >= _MAX_MODEL_SCAN_FILES:
                        repo_files_cache = collected
                        return collected
        repo_files_cache = collected
        return collected

    def _lookup(
        model_name: str, current_rel: str, current_lines: list[str] | None
    ) -> dict[str, Any] | None:
        key = (current_rel, model_name)
        if key in result_cache:
            return result_cache[key]
        cur_suffix = PurePosixPath(current_rel).suffix.lower()
        if current_lines:
            local = _inspect_model_in_lines(model_name, current_lines, cur_suffix)
            if local is not None:
                result_cache[key] = local
                return local
        # Prefer files in matching language suffix whose stem matches model_name first.
        target_low = model_name.lower()
        if cur_suffix in {".ts", ".tsx", ".js", ".jsx", ".mjs"}:
            compat_suffixes = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs"})
        else:
            compat_suffixes = frozenset({cur_suffix})
        candidates = [
            p for p in _list_repo_files() if PurePosixPath(p).suffix.lower() in compat_suffixes
        ]
        ordered = sorted(
            candidates,
            key=lambda p: (
                PurePosixPath(p).stem.lower() != target_low,
                PurePosixPath(p).suffix.lower() != cur_suffix,
                p,
            ),
        )
        for rel in ordered:
            if rel == current_rel:
                continue
            lines = _read_lines_safe(root_path, root_resolved, rel, file_cache)
            if not lines:
                continue
            info = _inspect_model_in_lines(model_name, lines, PurePosixPath(rel).suffix.lower())
            if info is not None:
                result_cache[key] = info
                return info
        result_cache[key] = None
        return None

    return _lookup


def _is_dto_or_non_model(type_name: str) -> bool:
    clean = type_name.strip().lstrip("*").split(".")[-1]
    if not clean or clean in _NON_MODEL_TYPES:
        return True
    return bool(_DTO_TYPE_RE.search(clean))


def _detect_mass_assignment(
    route: dict[str, Any],
    header_text: str,
    body_text: str,
    same_file_lines: list[str] | None,
    model_lookup: Callable[[str, str, list[str] | None], dict[str, Any] | None],
) -> tuple[str, str] | None:
    if route["method"] not in _STATE_CHANGING_METHODS and route["method"] != "ANY":
        return None
    if _is_infra_public_route(route):
        return None
    combined = f"{header_text}\n{body_text}"
    if _MASS_ASSIGN_ALLOWLIST_RE.search(combined):
        return None
    rel = route["file_path"]
    suffix = PurePosixPath(rel).suffix.lower()

    def _check_model(
        type_name: str, binding_desc: str, *, require_fields_if_found: bool = True
    ) -> tuple[str, str] | None:
        clean_type = type_name.strip().lstrip("*").split(".")[-1]
        info = model_lookup(clean_type, rel, same_file_lines)
        if info is not None:
            if require_fields_if_found and not info["unprotected"]:
                return None
            fields_label = ", ".join(info["unprotected"][:4])
            detail = (
                f"exposing unprotected sensitive field(s) [{fields_label}]"
                if fields_label
                else "without allowlist/DTO protection"
            )
            return (
                "high",
                f"Mass assignment risk on {route['method']} {route['path']} ({rel}:{route['line']}): "
                f"{binding_desc} {detail}.",
            )
        return (
            "high",
            f"Mass assignment candidate on {route['method']} {route['path']} ({rel}:{route['line']}): "
            f"{binding_desc} without DTO/allowlist or field-level read-only guards.",
        )

    if suffix == ".java":
        for m in _JAVA_REQUEST_BODY_RE.finditer(header_text):
            type_name, var_name = m.group(1), m.group(2)
            if _is_dto_or_non_model(type_name):
                continue
            direct_persist = re.search(_PERSIST_CALL_RE.format(var=re.escape(var_name)), body_text)
            bean_copy = any(
                cm.group(1) == var_name for cm in _JAVA_BEAN_COPY_RE.finditer(body_text)
            )
            if not direct_persist and not bean_copy:
                continue
            res = _check_model(
                type_name, f"@RequestBody {type_name} {var_name} bound directly to persistence"
            )
            if res is not None:
                return res
        return None

    if suffix == ".py":
        for m in _PY_MODEL_UNPACK_RE.finditer(body_text):
            model_name, source = m.group(1), m.group(2)
            if _is_dto_or_non_model(model_name):
                continue
            res = _check_model(
                model_name, f"{model_name}(**{source}) unpacks request payload directly"
            )
            if res is not None:
                return res
        if _PY_ORM_UNPACK_RE.search(body_text):
            return (
                "high",
                f"Mass assignment candidate on {route['method']} {route['path']} ({rel}:{route['line']}): "
                "ORM create/update unpacks request payload directly without allowlist.",
            )
        if _PY_SETATTR_LOOP_RE.search(body_text) and not _PY_FILTER_ALLOWLIST_RE.search(body_text):
            return (
                "high",
                f"Mass assignment candidate on {route['method']} {route['path']} ({rel}:{route['line']}): "
                "setattr loop applies request keys directly without an allowlist.",
            )
        for m in _PY_MODEL_FORM_REF_RE.finditer(body_text):
            form_name = m.group(1)
            info = model_lookup(form_name, rel, same_file_lines)
            if info and info.get("fields_all") and not info.get("has_explicit_fields"):
                return (
                    "high",
                    f"Mass assignment risk on {route['method']} {route['path']} ({rel}:{route['line']}): "
                    f"{form_name} uses fields='__all__' without explicit allowlist.",
                )
        return None

    if suffix == ".go":
        for m in _GO_BIND_RE.finditer(body_text):
            var_name = m.group(1)
            inline_m = re.search(
                _GO_INLINE_STRUCT_RE.format(var=re.escape(var_name)), body_text, re.S
            )
            if inline_m:
                struct_body = inline_m.group(1)
                exposed = []
                for sline in struct_body.splitlines():
                    fm = re.match(r"^\s*([A-Z][A-Za-z0-9_]*)\s+[^`]+(`[^`]*`)?", sline)
                    if fm and _SENSITIVE_FIELD_RE.fullmatch(fm.group(1)):
                        if not re.search(r'json:"-(?:,[^"]*)?"', fm.group(2) or ""):
                            exposed.append(fm.group(1))
                if not exposed:
                    continue
                return (
                    "high",
                    f"Mass assignment risk on {route['method']} {route['path']} ({rel}:{route['line']}): "
                    f"inline struct bound via JSON exposes sensitive field(s) [{', '.join(exposed[:4])}].",
                )
            type_m = re.search(_GO_VAR_TYPE_RE.format(var=re.escape(var_name)), body_text)
            type_name = (type_m.group(1) or type_m.group(2)) if type_m else ""
            if type_name and _is_dto_or_non_model(type_name):
                continue
            if not _GO_WRITE_CALL_RE.search(body_text) and not type_name:
                continue
            if type_name:
                res = _check_model(
                    type_name, f"JSON/body bound directly to {type_name} (&{var_name})"
                )
                if res is not None:
                    return res
            elif re.search(_PERSIST_CALL_RE.format(var=re.escape(var_name)), body_text):
                return (
                    "high",
                    f"Mass assignment candidate on {route['method']} {route['path']} ({rel}:{route['line']}): "
                    f"request body bound directly to '&{var_name}' and persisted without DTO/allowlist.",
                )
        return None

    # Node / TS (Express / NestJS)
    model_body_m = _NODE_MODEL_BODY_RE.search(body_text)
    if model_body_m:
        model_name = model_body_m.group(1)
        if model_name:
            res = _check_model(model_name, f"{model_name} persists req.body directly")
            if res is not None:
                return res
        else:
            return (
                "high",
                f"Mass assignment candidate on {route['method']} {route['path']} ({rel}:{route['line']}): "
                "repository/model writes req.body directly without DTO/Pick/omit allowlist.",
            )
    if _NODE_OBJ_ASSIGN_RE.search(body_text):
        return (
            "high",
            f"Mass assignment candidate on {route['method']} {route['path']} ({rel}:{route['line']}): "
            "Object.assign merges req.body directly into entity without allowlist.",
        )
    if _NODE_SPREAD_ASSIGN_RE.search(body_text):
        return (
            "high",
            f"Mass assignment candidate on {route['method']} {route['path']} ({rel}:{route['line']}): "
            "spread of req.body passed directly to persistence call without allowlist.",
        )
    for m in _NEST_BODY_RE.finditer(header_text):
        var_name, raw_type = m.group(1), m.group(2).strip()
        if re.search(r"\b(?:Pick|Omit)\s*<", raw_type):
            continue
        partial_m = re.match(r"Partial\s*<\s*([A-Za-z_][A-Za-z0-9_]*)\s*>", raw_type)
        type_name = partial_m.group(1) if partial_m else raw_type.split("<", 1)[0].strip()
        if (
            not type_name
            or type_name.lower() in {"any", "object", "unknown", "record"}
            or _is_dto_or_non_model(type_name)
        ):
            continue
        if not _NODE_WRITE_CALL_RE.search(body_text) and not partial_m:
            continue
        if re.search(
            _PERSIST_CALL_RE.format(var=re.escape(var_name)), body_text
        ) or _NODE_WRITE_CALL_RE.search(body_text):
            res = _check_model(type_name, f"@Body() {var_name}: {raw_type} persisted directly")
            if res is not None:
                return res
    return None


def _detect_race_condition_toctou(
    route: dict[str, Any],
    header_text: str,
    body_text: str,
    same_file_lines: list[str] | None,
    model_lookup: Callable[[str, str, list[str] | None], dict[str, Any] | None],
) -> tuple[str, str] | None:
    if not _RACE_RESOURCE_RE.search(body_text):
        return None
    check_m = _RACE_CHECK_RE.search(body_text)
    if not check_m:
        return None
    act_m = _RACE_ACT_RE.search(body_text)
    if act_m is None:
        # Allow delete/remove of a coupon/voucher/token after existence/state check.
        if re.search(r"\b(?:coupon|voucher|promo|gift_?card|token)\b", body_text, re.I):
            act_m = _RACE_DELETE_ACT_RE.search(body_text)
    if act_m is None:
        return None
    # Require check before last matching act.
    all_acts = list(_RACE_ACT_RE.finditer(body_text))
    if not all_acts and act_m is not None:
        all_acts = [act_m]
    if check_m.start() >= all_acts[-1].end():
        return None
    combined = f"{header_text}\n{body_text}"
    if (
        _RACE_LOCK_RE.search(combined)
        or _RACE_ATOMIC_SQL_RE.search(body_text)
        or _RACE_ORM_ATOMIC_RE.search(body_text)
        or _RACE_DOC_ATOMIC_RE.search(body_text)
    ):
        return None
    # Check referenced Entity definitions for optimistic locking (@Version).
    rel = route["file_path"]
    if PurePosixPath(rel).suffix.lower() == ".java":
        seen_entities: set[str] = set()
        for em in _ENTITY_REF_RE.finditer(body_text):
            ename = em.group(1)
            if ename in seen_entities or _is_dto_or_non_model(ename):
                continue
            seen_entities.add(ename)
            info = model_lookup(ename, rel, same_file_lines)
            if info and info.get("has_version"):
                return None
    return (
        "high",
        f"TOCTOU race condition candidate on {route['method']} {route['path']} "
        f"({rel}:{route['line']}): check-then-act on resource lacks locking "
        "(FOR UPDATE / select_for_update / PESSIMISTIC_WRITE / @Version / Mutex / atomic UPDATE).",
    )


def _mongo_filter_has_state_guard(body_text: str) -> bool:
    for m in _STATE_MONGO_CALL_RE.finditer(body_text):
        if re.search(rf"\b(?:{_STATE_FIELD_NAMES})\b", m.group(1), re.I):
            return True
    return False


def _detect_state_machine_skip(
    route: dict[str, Any],
    header_text: str,
    body_text: str,
) -> tuple[str, str] | None:
    combined = f"{header_text}\n{body_text}"
    # 1. Check SQL UPDATE statements (including Java @Update annotations in header_text).
    for sql_m in _STATE_SQL_UPDATE_RE.finditer(combined):
        stmt = sql_m.group(0)
        if _STATE_SQL_WHERE_GUARD_RE.search(stmt):
            continue
        state_m = _TERMINAL_NAME_EXTRACT_RE.search(stmt)
        target = state_m.group(1).lower() if state_m else "terminal"
        if _STATE_IMPERATIVE_GUARD_RE.search(body_text):
            # Allow imperative guard in body before SQL call (skip if SQL is pure annotation without body guard).
            guard_m = _STATE_IMPERATIVE_GUARD_RE.search(body_text)
            if guard_m and (
                sql_m.start() < len(header_text)
                or guard_m.start() < sql_m.start() - len(header_text) - 1
            ):
                continue
        return (
            "high",
            f"State machine skip candidate on {route['method']} {route['path']} "
            f"({route['file_path']}:{route['line']}): SQL UPDATE transitions to '{target}' "
            "without checking prior state in guard or WHERE clause.",
        )

    # 2. Check imperative assignment / setter / ORM update in body_text.
    write_m: re.Match[str] | None = None
    target = ""
    for line in body_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("if ", "if(", "elif ", "when ", "case ")):
            continue
        am = _STATE_ASSIGN_RE.search(line)
        if am:
            # Find position in body_text.
            pos = body_text.find(line)
            write_m = am
            sm = _TERMINAL_NAME_EXTRACT_RE.search(am.group(0))
            target = sm.group(1).lower() if sm else "terminal"
            write_pos = pos
            break
    else:
        write_pos = -1

    if write_m is None:
        orm_m = _STATE_ORM_WRITE_RE.search(body_text)
        if orm_m:
            write_m = orm_m
            write_pos = orm_m.start()
            sm = _TERMINAL_NAME_EXTRACT_RE.search(orm_m.group(0))
            target = sm.group(1).lower() if sm else "terminal"

    if write_m is None:
        return None

    # Suppress if SQL WHERE / ORM WHERE / Mongo filter checks prior state.
    if (
        _STATE_SQL_WHERE_GUARD_RE.search(body_text)
        or _STATE_ORM_WHERE_GUARD_RE.search(body_text)
        or _mongo_filter_has_state_guard(body_text)
    ):
        return None

    guard_m = _STATE_IMPERATIVE_GUARD_RE.search(body_text)
    if guard_m and guard_m.start() < write_pos:
        return None

    return (
        "high",
        f"State machine skip candidate on {route['method']} {route['path']} "
        f"({route['file_path']}:{route['line']}): transitions state to '{target}' "
        "without checking prior/current state in a guard or WHERE clause.",
    )


def _field_has_bounds_check(var_name: str, combined: str, body_text: str) -> bool:
    escaped = re.escape(var_name)
    # Direct comparison against 0/1/Decimal('0')/BigDecimal.ZERO.
    direct_re = re.compile(
        rf"\b{escaped}\s*(?:\(\s*\))?\s*(?:{_NUMERIC_BOUNDS_PATTERN}|\.compareTo\s*\(\s*BigDecimal\.ZERO\s*\)\s*(?:<=|<|>=|>)|\.signum\s*\(\s*\)\s*(?:<=|<|>=|>)|\.IsPositive\s*\(|\.IsNegative\s*\(|\.LessThanOrEqual\s*\(|\.LessThan\s*\()",
        re.I,
    )
    if direct_re.search(body_text):
        return True
    rev_re = re.compile(_NUMERIC_NEG_CONST_CHECK_RE.format(var=escaped), re.I)
    if rev_re.search(body_text):
        return True
    # Inline signature/decorator validator attached near the field name.
    sig_val_re = re.compile(
        rf"(?:@(?:Positive|PositiveOrZero|DecimalMin|Min)\s*\([^\n]*\n?\s*[^\n]*\b{escaped}\b"
        rf"|\b{escaped}\b[^\n]{{0,60}}(?:Field\s*\([^)]*\b(?:gt|ge)\s*=\s*0|gt=0|gte=0|min=[01]|\.positive\s*\(|\.nonnegative\s*\(|Query\([^)]*\b(?:gt|ge)\s*=\s*0|Body\([^)]*\b(?:gt|ge)\s*=\s*0))",
        re.I,
    )
    return bool(sig_val_re.search(combined))


def _model_field_has_validator(
    var_name: str,
    header_text: str,
    body_text: str,
    rel: str,
    same_file_lines: list[str] | None,
    model_lookup: Callable[[str, str, list[str] | None], dict[str, Any] | None],
) -> bool:
    # Look for DTO/Model type names declared in header_text or body_text (e.g., payload: OrderReq, var req OrderReq).
    type_names = set(
        re.findall(
            r"(?::\s*|@RequestBody\s+(?:final\s+)?|var\s+\w+\s+\*?(?:\w+\.)?)([A-Z][A-Za-z0-9_]*)",
            f"{header_text}\n{body_text}",
        )
    )
    for tname in sorted(type_names):
        if tname in _NON_MODEL_TYPES:
            continue
        info = model_lookup(tname, rel, same_file_lines)
        if not info:
            continue
        block = info.get("block_text") or ""
        for line in block.splitlines():
            if re.search(
                rf"\b{re.escape(var_name)}\b", line, re.I
            ) and _NUMERIC_VALIDATOR_RE.search(line):
                return True
        if re.search(
            rf"@(?:Positive|PositiveOrZero|DecimalMin|Min)\b[\s\S]{{0,80}}?\b{re.escape(var_name)}\b",
            block,
            re.I,
        ):
            return True
    return False


def _detect_numeric_tampering(
    route: dict[str, Any],
    header_text: str,
    body_text: str,
    same_file_lines: list[str] | None,
    model_lookup: Callable[[str, str, list[str] | None], dict[str, Any] | None],
) -> tuple[str, str] | None:
    if not body_text:
        return None
    rel = route["file_path"]
    combined = f"{header_text}\n{body_text}"
    fields: dict[str, str] = {}
    getter_names: dict[str, set[str]] = {}

    for m in _NUMERIC_INPUT_RE.finditer(body_text):
        raw = next((g for g in m.groups() if g), "")
        if not raw:
            continue
        if raw.startswith("get") and len(raw) > 3:
            norm = raw[3:]
            key = norm[:1].lower() + norm[1:]
            getter_names.setdefault(key.lower(), set()).add(raw)
        else:
            key = raw
        fields.setdefault(key.lower(), key)

    for m in _NUMERIC_SIG_PARAM_RE.finditer(header_text):
        raw = next((g for g in m.groups() if g), "")
        if raw:
            fields.setdefault(raw.lower(), raw)

    for m in _NUMERIC_DESTRUCTURE_RE.finditer(body_text):
        for part in m.group(1).split(","):
            lhs = part.split(":", 1)[0].split("=", 1)[0].strip()
            nm = _NUMERIC_NAME_RE.match(lhs)
            if nm:
                name = nm.group(1)
                fields.setdefault(name.lower(), name)

    if not fields:
        return None

    has_catalog_lookup = bool(_CATALOG_LOOKUP_RE.search(body_text))
    has_server_price = bool(_SERVER_PRICE_REF_RE.search(body_text))
    has_billing_call = bool(_NUMERIC_BILLING_CALL_RE.search(body_text))

    # Build simple alias map: local_var = payload.price -> check bounds on local_var too.
    aliases: dict[str, set[str]] = {
        k: {v, *getter_names.get(k, ())} for k, v in fields.items()
    }
    for low_key, orig_name in fields.items():
        for am in re.finditer(
            rf"\b([A-Za-z_]\w*)\s*=(?!=)\s*[^\n;]*\b(?:{re.escape(orig_name)}|get{re.escape(orig_name[:1].upper() + orig_name[1:])})\b",
            body_text,
            re.I,
        ):
            aliases[low_key].add(am.group(1))

    flagged: list[str] = []
    for low_key, orig_name in sorted(fields.items()):
        names = aliases[low_key]
        # Must be used in arithmetic, billing/write call, or value assignment (not just read/logged).
        used = False
        for nm in names:
            esc = re.escape(nm)
            if re.search(
                rf"\b{esc}\b\s*(?:\(\s*\))?\s*{_NUMERIC_USE_OP_RE}|{_NUMERIC_USE_OP_RE}\s*[\w.]*\b{esc}\b",
                body_text,
            ):
                used = True
                break
            if has_billing_call and re.search(
                r"\b(?:charge|pay|bill|transfer|withdraw|refund|debit|credit|checkout|"
                r"createOrder|create_order|place_order|placeOrder|invoice|createPayment|"
                rf"paymentIntent|stripe|save|saveAndFlush|create|insert|update|Updates|Create|Save|execute)\s*\([^;\n]*\b{esc}\b",
                body_text,
                re.I,
            ):
                used = True
                break
            if re.search(
                rf"(?:\.\s*(?:total|amount|price|balance|subtotal|fee|discount|charge)\s*=(?!=)|\.\s*set(?:Total|Amount|Price|Balance|Subtotal|Fee|Discount|Charge)\s*\()[^\n;]*\b{esc}\b",
                body_text,
                re.I,
            ):
                used = True
                break
        if not used:
            continue

        # Check server-side catalog validation / comparison for price-like fields.
        if low_key in _CATALOG_SENSITIVE_FIELDS and has_catalog_lookup and has_server_price:
            # If handler explicitly compares client field against server price or ignores client field, suppress.
            if any(
                re.search(
                    rf"\b{re.escape(nm)}\b\s*(?:\(\s*\))?\s*(?:==|!=|===|!==|\.compareTo\s*\(|\.equals\s*\()\s*[^\n]*(?:product|item|sku|catalog|plan|tariff|pricing)",
                    body_text,
                    re.I,
                )
                or re.search(
                    rf"(?:product|item|sku|catalog|plan|tariff|pricing)\.(?:price|unit_price|unitPrice|cost|rate|fee|discount|getPrice|getUnitPrice|getRate)\s*(?:\(\s*\))?\s*(?:==|!=|===|!==|\.compareTo\s*\(|\.equals\s*\()\s*[^\n]*\b{re.escape(nm)}\b",
                    body_text,
                    re.I,
                )
                for nm in names
            ):
                continue

        # Check positive / non-negative bounds check.
        if any(_field_has_bounds_check(nm, combined, body_text) for nm in names):
            continue
        if _model_field_has_validator(
            orig_name, header_text, body_text, rel, same_file_lines, model_lookup
        ):
            continue

        flagged.append(orig_name)

    if not flagged:
        return None
    fields_label = ", ".join(flagged[:4])
    return (
        "high",
        f"Numeric tampering candidate on {route['method']} {route['path']} ({rel}:{route['line']}): "
        f"client-controlled [{fields_label}] used in arithmetic/billing/write without "
        "server-side catalog validation or positive bounds check.",
    )


def _matched_workflow_action(method: str, path: str, handler: str) -> str | None:
    path_tokens: list[str] = []
    for seg in path.split("/"):
        if not seg or seg.startswith(("{", ":", "<", "[")):
            continue
        path_tokens.extend(_tokenize_identifier(seg))
    handler_tokens = _tokenize_identifier(handler)
    all_tokens = path_tokens + handler_tokens
    token_set = set(all_tokens)

    # Prefer non-'role' explicit transition verbs first.
    for tok in all_tokens:
        if tok in _WORKFLOW_ACTIONS and tok != "role":
            return tok
    if "role" in token_set or "roles" in token_set:
        if method in _STATE_CHANGING_METHODS or bool(token_set & _ROLE_MUTATION_VERBS):
            return "role"
    return None


def analyze_business_logic_anomalies(
    root: Path,
    routes: list[dict[str, Any]],
    code_index: Any = None,
    *,
    max_anomalies: int = 40,
) -> list[dict[str, Any]]:
    """Deterministically detect Business Logic / IDOR / Sibling Missing-Authz anomalies."""
    if not routes or max_anomalies <= 0:
        return []

    root_path = Path(root)
    root_resolved = root_path.resolve(strict=False)
    file_cache: dict[str, list[str] | None] = {}

    # Normalize in-scope routes and group by controller/router file.
    normalized_routes: list[dict[str, Any]] = []
    by_file: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for raw in routes:
        if not isinstance(raw, dict):
            continue
        rel = _safe_rel(raw.get("file_path"), root_path)
        if not rel:
            continue
        item = {
            "method": str(raw.get("method") or "ANY").upper(),
            "path": _sanitize_text(raw.get("path") or "/", root_path)[:180],
            "file_path": rel,
            "line": max(1, int(raw.get("line") or 1)),
            "handler": str(raw.get("handler") or ""),
            "guard_status": str(raw.get("guard_status") or "unknown"),
            "guards": [str(g) for g in (raw.get("guards") or ()) if g],
        }
        normalized_routes.append(item)
        by_file[rel].append(item)

    anomalies: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, int, str, str]] = set()

    def _emit(
        *,
        kind: str,
        severity: str,
        route: dict[str, Any],
        peer_protected_ratio: float | None,
        evidence: str,
        cwe_id: str,
    ) -> None:
        key = (kind, route["file_path"], route["line"], route["method"], route["path"])
        if key in seen_keys:
            return
        seen_keys.add(key)
        anomalies.append(
            {
                "anomaly_id": "",
                "kind": kind,
                "severity": severity,
                "method": route["method"],
                "path": route["path"],
                "file_path": route["file_path"],
                "line": route["line"],
                "peer_protected_ratio": peer_protected_ratio,
                "evidence": _sanitize_text(evidence, root_path)[:280],
                "cwe_id": cwe_id,
            }
        )

    # Pre-extract handler context per route when source file is readable under root.
    route_contexts: dict[tuple[str, int, str, str], tuple[str, str] | None] = {}
    for route in normalized_routes:
        rkey = (route["file_path"], route["line"], route["method"], route["path"])
        lines = _read_lines_safe(root_path, root_resolved, route["file_path"], file_cache)
        if lines is None:
            route_contexts[rkey] = None
        else:
            route_contexts[rkey] = _extract_handler_context(
                lines, route["line"], route["handler"], route["file_path"], code_index
            )
    model_lookup = _make_model_lookup(root_path, root_resolved, file_cache)

    # 1. Sibling Missing Authz differential analysis (grouped by file_path).
    for rel_path, file_routes in by_file.items():
        total = len(file_routes)
        if total < 3:
            continue
        protected_count = sum(
            1 for r in file_routes if r["guard_status"] in _PROTECTED_GUARD_STATUSES
        )
        ratio = protected_count / total
        if ratio < 0.6:
            continue
        rounded_ratio = round(ratio, 3)

        for route in file_routes:
            if route["guard_status"] in _PROTECTED_GUARD_STATUSES or _is_public_route(route):
                continue
            rkey = (route["file_path"], route["line"], route["method"], route["path"])
            ctx = route_contexts.get(rkey)
            if ctx is not None:
                header_text, body_text = ctx
                if _INLINE_AUTH_GUARD_RE.search(f"{header_text}\n{body_text}"):
                    continue

            is_mutating = route["method"] in _STATE_CHANGING_METHODS
            is_sensitive_read = bool(
                _SENSITIVE_READ_PATH_RE.search(route["path"])
                or _PATH_PARAM_RE.search(route["path"])
            )
            if not is_mutating and not is_sensitive_read:
                continue

            severity = (
                "high" if is_mutating or _PRIVILEGED_PATH_RE.search(route["path"]) else "medium"
            )
            _emit(
                kind="sibling_missing_authz",
                severity=severity,
                route=route,
                peer_protected_ratio=rounded_ratio,
                evidence=(
                    f"{protected_count}/{total} sibling routes in {rel_path} enforce auth/authz "
                    f"({ratio:.0%}), but {route['method']} {route['path']} has "
                    f"guard_status={route['guard_status']} without detected authorization."
                ),
                cwe_id="CWE-862",
            )

    # 2. Horizontal IDOR candidate & 3. Workflow guard missing & 4-7 deep business logic.
    for route in normalized_routes:
        rkey = (route["file_path"], route["line"], route["method"], route["path"])
        ctx = route_contexts.get(rkey)
        same_file_lines = file_cache.get(route["file_path"])

        # Detector 4: mass_assignment_candidate (still inspects /register & /signup).
        if ctx is not None:
            header_text, body_text = ctx
            mass_hit = _detect_mass_assignment(
                route, header_text, body_text, same_file_lines, model_lookup
            )
            if mass_hit is not None:
                sev, ev = mass_hit
                _emit(
                    kind="mass_assignment_candidate",
                    severity=sev,
                    route=route,
                    peer_protected_ratio=None,
                    evidence=ev,
                    cwe_id="CWE-915",
                )

        if _is_public_route(route):
            continue
        guard_blob = " ".join(route["guards"])

        # Detector 2: horizontal_idor_candidate (requires readable handler source to avoid noise).
        if ctx is not None:
            header_text, body_text = ctx
            id_params = _extract_object_id_params(route["path"], header_text, body_text)
            if id_params:
                has_strong_scope = bool(
                    _STRONG_SCOPE_GUARD_RE.search(guard_blob)
                    or _STRONG_SCOPE_GUARD_RE.search(header_text)
                )
                has_body_owner_check = bool(_OWNERSHIP_CHECK_RE.search(body_text))
                if not has_strong_scope and not has_body_owner_check:
                    is_high = (
                        route["method"] in _STATE_CHANGING_METHODS
                        or route["guard_status"] not in _PROTECTED_GUARD_STATUSES
                    )
                    params_label = ", ".join(id_params[:3])
                    _emit(
                        kind="horizontal_idor_candidate",
                        severity="high" if is_high else "medium",
                        route=route,
                        peer_protected_ratio=None,
                        evidence=(
                            f"Route {route['method']} {route['path']} accepts object-ID parameter(s) "
                            f"[{params_label}], but handler body at {route['file_path']}:{route['line']} "
                            "lacks detected ownership/tenant scoping checks."
                        ),
                        cwe_id="CWE-639",
                    )

        # Detector 3: workflow_guard_missing.
        action = _matched_workflow_action(route["method"], route["path"], route["handler"])
        if action:
            has_explicit_role = route["guard_status"] == "explicit_authz" or bool(
                _ROLE_PERM_GUARD_RE.search(guard_blob)
            )
            has_state_check = False
            if ctx is not None:
                header_text, body_text = ctx
                combined = f"{header_text}\n{body_text}"
                if _ROLE_PERM_GUARD_RE.search(combined):
                    has_explicit_role = True
                if _WORKFLOW_STATE_CHECK_RE.search(body_text):
                    has_state_check = True

            is_authenticated = route["guard_status"] in _PROTECTED_GUARD_STATUSES
            # Explicit role/perm guard OR (authenticated + workflow state-check guard) suppresses.
            is_guarded = has_explicit_role or (is_authenticated and has_state_check)
            if not is_guarded:
                is_high = action in _HIGH_RISK_WORKFLOW_ACTIONS or not is_authenticated
                _emit(
                    kind="workflow_guard_missing",
                    severity="high" if is_high else "medium",
                    route=route,
                    peer_protected_ratio=None,
                    evidence=(
                        f"Sensitive workflow action '{action}' on {route['method']} {route['path']} "
                        f"({route['file_path']}:{route['line']}, guard_status={route['guard_status']}) "
                        "lacks explicit role/permission or workflow state-check guard."
                    ),
                    cwe_id="CWE-841",
                )

        # Detectors 5-7 require readable handler source.
        if ctx is not None:
            header_text, body_text = ctx
            for kind, cwe_id, result in (
                (
                    "race_condition_toctou",
                    "CWE-362",
                    _detect_race_condition_toctou(
                        route, header_text, body_text, same_file_lines, model_lookup
                    ),
                ),
                (
                    "state_machine_skip",
                    "CWE-841",
                    _detect_state_machine_skip(route, header_text, body_text),
                ),
                (
                    "numeric_tampering",
                    "CWE-840",
                    _detect_numeric_tampering(
                        route, header_text, body_text, same_file_lines, model_lookup
                    ),
                ),
            ):
                if result is not None:
                    sev, ev = result
                    _emit(
                        kind=kind,
                        severity=sev,
                        route=route,
                        peer_protected_ratio=None,
                        evidence=ev,
                        cwe_id=cwe_id,
                    )

    anomalies.sort(
        key=lambda item: (
            -_SEVERITY_RANK.get(item["severity"], 0),
            item["kind"],
            item["file_path"],
            item["line"],
            item["method"],
            item["path"],
        )
    )
    bounded = anomalies[:max_anomalies]
    for idx, item in enumerate(bounded, 1):
        item["anomaly_id"] = f"bla-{idx:03d}"
    return bounded


def build_business_logic_slice_seeds(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Emit deterministic ``business_logic`` slice seeds from an analyzer/recon report dict."""
    if not isinstance(report, dict):
        return []
    raw_anomalies = (
        report.get("business_logic_anomalies")
        if "business_logic_anomalies" in report
        else report.get("anomalies")
    )
    if not isinstance(raw_anomalies, (list, tuple)):
        return []

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in raw_anomalies:
        if not isinstance(item, dict):
            continue
        file_path = str(item.get("file_path") or "").replace("\\", "/").strip()
        if not file_path:
            continue
        grouped[file_path].append(item)

    seeds: list[dict[str, Any]] = []
    for file_path in sorted(grouped):
        items = grouped[file_path]
        kinds = sorted({str(it.get("kind") or "unknown") for it in items})
        best_priority = min(
            (
                _SLICE_PRIORITY_BY_SEVERITY.get(str(it.get("severity") or "").lower(), "P2")
                for it in items
            ),
            key=lambda p: _PRIORITY_RANK.get(p, 9),
        )
        entry_points = sorted(
            {
                f"{str(it.get('method') or 'ANY').upper()} {str(it.get('path') or '/')}"
                for it in items
            }
        )
        checklist_items: list[str] = []
        seen_checks: set[str] = set()
        for it in sorted(
            items,
            key=lambda x: (
                str(x.get("kind") or ""),
                str(x.get("method") or "ANY").upper(),
                str(x.get("path") or "/"),
                int(x.get("line") or 0),
            ),
        ):
            kind = str(it.get("kind") or "")
            route_label = f"{str(it.get('method') or 'ANY').upper()} {str(it.get('path') or '/')}"
            template = _CHECKLIST_TEMPLATES.get(
                kind,
                "Review business logic invariants and authorization controls on {route}.",
            )
            text = template.format(route=route_label)
            if text not in seen_checks:
                seen_checks.add(text)
                checklist_items.append(text)
        seeds.append(
            {
                "slice_type": "business_logic",
                "title": f"Business logic review: {file_path} ({', '.join(kinds)})",
                "priority": best_priority,
                "target_files": [file_path],
                "entry_points": entry_points,
                "checklist": checklist_items,
            }
        )

    seeds.sort(key=lambda s: (_PRIORITY_RANK.get(s["priority"], 9), s["target_files"][0]))
    return seeds


__all__ = ["analyze_business_logic_anomalies", "build_business_logic_slice_seeds"]
