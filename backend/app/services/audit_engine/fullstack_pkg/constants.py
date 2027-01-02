"""Regex patterns, constants, and ranking tables for the fullstack analyzer."""

from __future__ import annotations

import re

_FRONTEND_SUFFIXES = frozenset({".ts", ".tsx", ".js", ".jsx", ".vue", ".mjs"})
_SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "dist",
        "build",
        ".next",
        ".nuxt",
        ".output",
        ".vite",
        "coverage",
        "out",
        "target",
        "vendor",
        "__pycache__",
        ".venv",
        "venv",
        "__MACOSX",
        "test",
        "tests",
        "__tests__",
        "spec",
        "specs",
        "e2e",
        "cypress",
        "playwright",
        "fixtures",
        "storybook-static",
        "__mocks__",
    }
)
_TEST_FILE_RE = re.compile(
    r"(?:^test_.*|.*_test\.[cm]?[jt]sx?$|.*\.(?:test|spec)\.[cm]?[jt]sx?$"
    r"|.*\.(?:test|spec)\.vue$|.*\.stories\.[jt]sx?$)"
)
_MAX_FILE_BYTES = 2 * 1024 * 1024
_MAX_SNIPPET_LEN = 220

_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_DYNAMIC_SEG_RE = re.compile(r"^(?:\{[^/]*\}|:[^/]+|<[^>]+>|\[[^\]]+\])$")
_VERSION_SEG_RE = re.compile(r"^v\d+$", re.I)
_STATIC_ASSET_EXT_RE = re.compile(
    r"\.(?:png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|css|scss|less|map)$", re.I
)
_ORIGIN_PREFIX_RE = re.compile(r"^https?://[^/?#]+", re.I)
_HIGH_RISK_PATH_RE = re.compile(
    r"(?:^|/)(?:admin|internal|roles?|permissions?|users?|keys?|tokens?|secrets?"
    r"|config|settings?|billing|payments?|delete|exports?|exec|run|upload|grant|refund|transfer)(?:/|$)",
    re.I,
)
_PUBLIC_PATH_SEGMENTS = frozenset(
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
        "ping",
        "captcha",
        "docs",
        "openapi.json",
        "public",
    }
)

_UNGUARDED_STATUSES = frozenset(
    {
        "",
        "none",
        "no_guard",
        "no_explicit_guard",
        "missing_guard",
        "missing_authz",
        "unauthenticated",
        "unguarded",
    }
)
_EXPLICIT_AUTHZ_GUARD_RE = re.compile(
    r"require_project_permission|get_current_admin|get_admin_user|current_admin"
    r"|get_current_superuser|require_superuser|is_superuser|is_admin|admin_only|AdminOnly"
    r"|require_?admin|admin_?middleware|require_?roles?|roles?_required|RolesGuard"
    r"|has_?role|hasRole|hasAnyRole|has_?authority|hasAuthority|hasAnyAuthority"
    r"|has_?permission|hasPermission|permission_?required|PermissionRequired|PermissionsGuard"
    r"|require_?permissions?|require_?scope|scopes?_required|SecurityScopes"
    r"|require_?owner(?:ship)?|check_?owner(?:ship)?|check_?permissions?|check_?roles?"
    r"|check_?tenant|require_?tenant|enforce_?policy|\bauthorize\b|\brbac\b|\bacl\b"
    r"|PreAuthorize|PostAuthorize|\bSecured\b|RolesAllowed|RoleMiddleware|IsAdminUser",
    re.I,
)

# Vue SFC sections
_VUE_TEMPLATE_RE = re.compile(r"<template\b[^>]*>(.*?)</template>", re.I | re.S)
_VUE_SCRIPT_RE = re.compile(r"<script\b[^>]*>(.*?)</script>", re.I | re.S)
_VUE_COMPONENT_NAME_RE = re.compile(
    r"\b(?:defineComponent\s*\(\s*\{|export\s+default\s*\{)[^}]{0,240}\bname\s*:\s*['\"]([A-Za-z_]\w*)['\"]",
    re.S,
)

# Function / component declaration extraction for enclosing scope tracking
_FUNC_DECL_RE = re.compile(
    r"^[ \t]*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\("
)
_CONST_FUNC_RE = re.compile(
    r"^[ \t]*(?:export\s+(?:default\s+)?)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)"
    r"(?:\s*:\s*[^=]+)?\s*=\s*(?:React\.(?:memo|forwardRef)\s*\(\s*|memo\s*\(\s*|forwardRef\s*\(\s*)?"
    r"(?:async\s*)?(?:function\s*(?:[A-Za-z_$][\w$]*)?\s*\(|\([^)]*\)\s*(?::[^=]+)?=>|[A-Za-z_$][\w$]*\s*=>)"
)
_CLASS_DECL_RE = re.compile(
    r"^[ \t]*(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)\b"
)
_CLASS_METHOD_RE = re.compile(
    r"^[ \t]+(?:(?:public|private|protected|static|async|override|get|set)\s+)*"
    r"([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\([^;]*\)\s*(?::[^{;]+)?\{"
)
_JS_CONTROL_KEYWORDS = frozenset(
    {
        "if",
        "else",
        "for",
        "while",
        "do",
        "switch",
        "case",
        "try",
        "catch",
        "finally",
        "return",
        "throw",
        "new",
        "typeof",
        "await",
        "async",
        "const",
        "let",
        "var",
        "function",
        "true",
        "false",
        "null",
        "undefined",
        "this",
        "super",
        "void",
        "in",
        "of",
        "as",
        "from",
        "import",
        "export",
        "default",
        "window",
        "document",
        "globalThis",
        "console",
        "Math",
        "JSON",
        "Object",
        "Array",
        "String",
        "Number",
        "Boolean",
        "Promise",
        "Error",
        "Date",
        "RegExp",
        "Map",
        "Set",
        "URL",
        "URLSearchParams",
        "encodeURIComponent",
        "decodeURIComponent",
        "parseInt",
        "parseFloat",
        "React",
        "__html",
        "props",
        "state",
        "value",
        "err",
        "error",
        "event",
        "evt",
        "e",
        "item",
        "row",
        "idx",
        "index",
        "key",
        "el",
    }
)

# API call patterns
_FETCH_CALL_RE = re.compile(r"(?<![A-Za-z0-9_$.])(?:(?:window|globalThis)\.)?(fetch)\s*\(")
_CLIENT_METHOD_CALL_RE = re.compile(
    r"(?<![A-Za-z0-9_$])(\$?axios|\$?api(?:Client)?|\$?http(?:Client)?|client|request|service|fetcher|alova)"
    r"\s*\.\s*(get|post|put|patch|delete|head|options|request)\s*(?:<[^>]*>)?\s*\(",
    re.I,
)
_OBJ_REQUEST_CALL_RE = re.compile(
    r"(?<![A-Za-z0-9_$.])(request|\$?axios)\s*\(\s*\{",
    re.I,
)
_URL_PROP_RE = re.compile(r"\burl\s*:\s*")
_METHOD_PROP_RE = re.compile(
    r"""\bmethod\s*:\s*['"`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['"`]""",
    re.I,
)
_IDENT_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\b")
_ASSIGN_LHS_RE = re.compile(
    r"(?:(?:const|let|var)\s+(?:\{\s*([^}]+?)\s*\}|\[\s*([^\]]+?)\s*\]|([A-Za-z_$][\w$]*))"
    r"|([A-Za-z_$][\w$]*(?:\.(?:value|[A-Za-z_$][\w$]*))?))\s*=\s*(?:await\s*)?$"
)
_SETTER_CALL_RE = re.compile(r"\b(set[A-Z][A-Za-z0-9_]*)\s*\(")
_THEN_CALLBACK_ASSIGN_RE = re.compile(
    r"\.then\s*\(\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*(?:\{([^}]{0,260})\}|([^;\n]{1,180}))"
)
_VAR_ASSIGN_LINE_RE = re.compile(
    r"(?:(?:const|let|var)\s+(?:\{\s*([^}]+?)\s*\}|([A-Za-z_$][\w$]*))"
    r"|([A-Za-z_$][\w$]*)(?:\.value)?)\s*=\s*([^\n;]+)"
)
_STATE_SETTER_ARG_RE = re.compile(r"\b(set[A-Z][A-Za-z0-9_]*)\s*\(([^)\n]+)\)")
_USE_STATE_RE = re.compile(
    r"\[\s*([A-Za-z_$][\w$]*)\s*,\s*(set[A-Z][A-Za-z0-9_]*)\s*\]\s*=\s*(?:React\.)?useState"
)

# Client-side guard patterns
_JSX_GUARD_RE = re.compile(r"<(ProtectedRoute|RequireAuth)\b([^>]*)>(.*?)</\1>", re.S)
_JSX_GUARD_SELF_RE = re.compile(r"<(ProtectedRoute|RequireAuth)\b([^>]*)/?>")
_JSX_COMP_TAG_RE = re.compile(r"<([A-Z][A-Za-z0-9_]*)\b")
_JSX_ROLE_PROP_RE = re.compile(
    r"\b(?:roles?|permissions?|perms?|scopes?|adminOnly|isAdmin|allowedRoles|requiredRole)\b", re.I
)
_ROUTER_BEFORE_EACH_RE = re.compile(r"\brouter\.beforeEach\s*\(")
_META_ROLES_RE = re.compile(
    r"\bmeta\s*:\s*\{([^{}]*\b(?:roles?|permissions?|perms?|requiresAuth|requireAuth|admin)\b[^{}]*)\}",
    re.I | re.S,
)
_ROUTE_COMP_RE = re.compile(
    r"\bcomponent\s*:\s*(?:\(\s*\)\s*=>\s*import\s*\(\s*['\"][^'\"]*?/([A-Za-z0-9_-]+)(?:\.[A-Za-z]+)?['\"]\s*\)|([A-Z][A-Za-z0-9_]*))"
)
_ROUTE_PATH_RE = re.compile(r"""\bpath\s*:\s*['"]([^'"]+)['"]""")
_VUE_VIF_GUARD_RE = re.compile(
    r"""\bv-(?:if|else-if|show)\s*=\s*["']([^"']*(?:hasRole|hasAnyRole|hasPermi|hasPermission|checkRole|checkPermission|isAdmin|canAccess)[^"']*)["']""",
    re.I,
)
_VUE_DIRECTIVE_GUARD_RE = re.compile(r"\b(v-hasPermi|v-hasRole)\b(?:\s*=\s*[\"']([^\"']*)[\"'])?")
_ROLE_CALL_RE = re.compile(
    r"\b(hasRole|hasAnyRole|hasPermission|hasPermi|checkRole|checkPermission)\s*\(([^)\n]{0,80})\)"
)
_IS_ADMIN_RE = re.compile(r"(?<![A-Za-z0-9_$])(?:(?:user|currentUser|auth|session)\.)?(isAdmin)\b")
_USE_AUTH_RE = re.compile(r"\b(useAuth|usePermission|useRole)\s*\(")

# DOM / execution / postMessage / prototype sinks
_REACT_DANGER_RE = re.compile(
    r"\bdangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*([^}]+)\}\s*\}",
    re.S,
)
_VUE_VHTML_RE = re.compile(r"""\bv-html\s*=\s*["']([^"']+)["']""")
_INNER_OUTER_HTML_RE = re.compile(r"\.(innerHTML|outerHTML)\s*\+?=\s*([^\n;]+)")
_DOC_WRITE_RE = re.compile(r"\bdocument\.write(?:ln)?\s*\(([^;\n]+)\)")
_EVAL_RE = re.compile(r"(?<![A-Za-z0-9_$.])eval\s*\(")
_NEW_FUNC_RE = re.compile(r"\bnew\s+Function\s*\(")
_POSTMSG_LISTENER_RE = re.compile(
    r"(?:(?:window|globalThis|self)\.)?addEventListener\s*\(\s*['\"]message['\"]\s*,\s*",
)
_ONMESSAGE_RE = re.compile(r"\b(?:window|globalThis|self)\.onmessage\s*=\s*")
_ORIGIN_CHECK_RE = re.compile(
    r"(?:\.origin\s*(?:===|!==|==|!=)"
    r"|(?:===|!==|==|!=)\s*[A-Za-z_$][\w$]*\.origin\b"
    r"|\.\s*(?:includes|has|indexOf|startsWith|endsWith)\s*\([^)]*\.origin\b"
    r"|\b(?:verifyOrigin|validateOrigin|checkOrigin|isAllowedOrigin|isValidOrigin|originCheck)\b)",
    re.I,
)
_PROTO_SINK_RE = re.compile(
    r"(?:\b__proto__\b|\[\s*['\"]__proto__['\"]\s*\]"
    r"|\bconstructor\s*\.\s*prototype\b"
    r"|\[\s*['\"]constructor['\"]\s*\]\s*\[\s*['\"]prototype['\"]\s*\])"
)
_PROTO_GUARD_LINE_RE = re.compile(
    r"(?:(?:===|!==|==|!=)\s*['\"](?:__proto__|constructor|prototype)['\"]"
    r"|['\"](?:__proto__|constructor|prototype)['\"]\s*(?:===|!==|==|!=)"
    r"|\[[^\]]*['\"]__proto__['\"][^\]]*\]\s*\.\s*(?:includes|has|indexOf)\s*\()"
)
_SANITIZER_RE = re.compile(
    r"\b(DOMPurify\.sanitize|createDOMPurify|sanitizeHtml|sanitize_html|escapeHtml|escape_html"
    r"|he\.encode|xss|sanitize)\s*\(",
    re.I,
)
_SANITIZER_ASSIGN_RE = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^\n;]+)")
_STATIC_STRING_ONLY_RE = re.compile(r"""^\s*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`[^`$]*`)\s*$""")
_PRIORITY_RANK = {"P0": 0, "P1": 1, "P2": 2}
_SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
