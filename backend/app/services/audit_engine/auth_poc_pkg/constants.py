"""Shared regex patterns, file-collection limits, and auth mechanism markers."""

from __future__ import annotations

import re

MAX_SCAN_FILES = 400
MAX_FILE_BYTES = 256 * 1024

_SKIP_DIRS = frozenset(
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
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".next",
        ".nuxt",
    }
)
_TEST_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|specs?|testdata|fixtures)(?:/|$)"
    r"|(?:^|/)test_[^/]+\.py$"
    r"|_test\.(?:py|go)$"
    r"|Tests?\.(?:java|kt)$"
    r"|\.(?:test|spec)\.[cm]?[jt]sx?$",
    re.I,
)
_CODE_SUFFIXES = frozenset(
    {".py", ".java", ".kt", ".kts", ".go", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}
)
_MANIFEST_NAMES = frozenset(
    {"pom.xml", "build.gradle", "build.gradle.kts", "package.json", "pyproject.toml", "go.mod"}
)
_PRIORITY_FILE_RE = re.compile(
    r"(?:security|auth|shiro|jwt|token|login|passport|session|guard|middleware|config|main|app|server|router|routes)",
    re.I,
)

# --- Mechanism detection patterns (evaluated on comment-stripped text) ---
_SPRING_SECURITY_RE = re.compile(
    r"\b(?:WebSecurityConfigurerAdapter|SecurityFilterChain|EnableWebSecurity|HttpSecurity|"
    r"UsernamePasswordAuthenticationFilter|SecurityContextHolder|OncePerRequestFilter|"
    r"spring-boot-starter-security|spring-security-web)\b"
    r"|@(?:PreAuthorize|PostAuthorize|Secured|RolesAllowed|EnableGlobalMethodSecurity|EnableMethodSecurity)\b"
)
_SHIRO_RE = re.compile(
    r"\b(?:ShiroFilterFactoryBean|DefaultWebSecurityManager|AuthorizingRealm|"
    r"SecurityUtils\.getSubject|org\.apache\.shiro|shiro-spring|shiro-web)\b"
    r"|@(?:RequiresPermissions|RequiresRoles|RequiresAuthentication|RequiresUser)\b"
)
_FASTAPI_AUTH_RE = re.compile(
    r"\b(?:OAuth2PasswordBearer|OAuth2PasswordRequestForm|HTTPBearer|APIKeyHeader|APIKeyCookie)\b"
    r"|\b(?:Depends|Security)\s*\(\s*(?:get_current_user|get_current_active_user|"
    r"get_current_admin|require_auth|require_user|require_role|require_admin|verify_token|"
    r"authenticate|auth_required|current_user|oauth2_scheme)\b"
)
_FASTAPI_FRAMEWORK_RE = re.compile(
    r"\b(?:from\s+fastapi\b|import\s+fastapi\b|FastAPI\s*\(|APIRouter\s*\()"
)
_JWT_LIB_RE = re.compile(
    r"\b(?:jsonwebtoken|pyjwt|python-jose|jose\.jwt|jwt\.encode|jwt\.decode|jwt\.sign|jwt\.verify|"
    r"Jwts\.(?:builder|parser|parserBuilder)|JWT\.(?:create|require)|"
    r"golang-jwt|jwt\.NewWithClaims|jwt\.Parse(?:WithClaims)?|echojwt|express-jwt|passport-jwt|"
    r"JwtAuthenticationFilter|JwtTokenProvider|JwtService)\b"
)
_JWT_ALG_RE = re.compile(
    r"""(?:\bSignatureAlgorithm\.|\bSigningMethod|algorithms?\s*[:=]\s*[\[\(\s]*["']?|alg["']?\s*[:=]\s*["']?)(HS256|HS384|HS512|RS256|RS384|RS512|ES256)\b"""
)
_JWT_BARE_ALG_RE = re.compile(r"""["'](HS256|HS384|HS512|RS256|RS384|RS512|ES256)["']""")
_EXPRESS_PASSPORT_RE = re.compile(
    r"\b(?:passport\.authenticate|passport\.initialize|passport\.session|passport\.use|"
    r"passport-local|passport-jwt|req\.isAuthenticated\s*\()\b"
)
_EXPRESS_SESSION_RE = re.compile(
    r"""\b(?:express-session|cookie-session)\b|\bsession\s*\(\s*\{[^}]*\b(?:secret|cookie|resave)\b""",
    re.S,
)
_EXPRESS_FRAMEWORK_RE = re.compile(
    r"""\b(?:require\s*\(\s*['"]express['"]\s*\)|from\s+['"]express['"]|express\s*\(\s*\))"""
)
_GO_GIN_RE = re.compile(
    r"\b(?:github\.com/gin-gonic/gin|gin\.Context|gin\.Engine|gin\.Default|gin\.New)\b"
)
_GO_ECHO_RE = re.compile(r"\b(?:github\.com/labstack/echo|echo\.Context|echo\.New|echojwt)\b")
_GO_AUTH_MW_RE = re.compile(
    r"\b(?:Use\s*\([^)]*(?:Auth|JWT|Jwt|Session|Token|Bearer|Login|RBAC|Permission|RequireAuth|echojwt)[^)]*\)|"
    r"AuthMiddleware|JWTMiddleware|JwtMiddleware|RequireAuth|AuthRequired|"
    r"echojwt\.(?:JWT|WithConfig)|c\.GetHeader\s*\(\s*\"Authorization\"|"
    r"Header\.Get\s*\(\s*\"Authorization\")"
)

# --- Explicit auth guard vs public route markers ---
_FINDING_AUTH_GUARD_RE = re.compile(
    r"@(?:PreAuthorize|PostAuthorize|Secured|RolesAllowed|RequiresPermissions|RequiresRoles|"
    r"RequiresAuthentication|RequiresUser|UseGuards|login_required|permission_required)\b"
    r"|\b(?:OAuth2PasswordBearer|HTTPBearer|Depends\s*\(\s*(?:get_current|require_auth|require_role|"
    r"require_admin|verify_token|current_user|auth)|passport\.authenticate|req\.isAuthenticated|"
    r"SecurityContextHolder|SecurityUtils\.getSubject|AuthMiddleware|JWTMiddleware|JwtMiddleware|"
    r"JwtAuthGuard|AuthGuard|RequireAuth|AuthRequired|IsAuthenticated|IsAdminUser|echojwt)\b",
    re.I,
)
_PUBLIC_MARKER_RE = re.compile(
    r"@(?:PermitAll|Anonymous|AnonymousAllowed|Public)\b"
    r"|\b(?:permitAll\s*\(\s*\)|AllowAny|allow_any|public_route|public_endpoint|no_auth|skip_auth|unauthenticated)\b",
    re.I,
)
_PUBLIC_PATH_RE = re.compile(
    r"^(?:/api(?:/v\d+)?)?/(?:login|signin|sign-in|register|signup|sign-up|health|healthz|ready|readyz|live|ping|public(?:/.*)?|docs|openapi\.json)$",
    re.I,
)
_PROTECTED_GUARD_STATUSES = frozenset({"explicit_authz", "authenticated_only", "router_inherited"})
_PUBLIC_GUARD_STATUSES = frozenset({"public", "unprotected"})

# --- Login endpoint extraction patterns ---
_LOGIN_ENDPOINT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"""OAuth2PasswordBearer\s*\([^)]*tokenUrl\s*=\s*["']([^"'\s]+)["']"""),
    re.compile(r"""\.(?:loginProcessingUrl|loginPage|setLoginUrl)\s*\(\s*["']([^"'\s]+)["']"""),
    re.compile(
        r"""@(?:PostMapping|RequestMapping)\s*\(\s*(?:(?:value|path)\s*=\s*)?["']([^"']*(?:login|signin|auth/token|oauth/token|token)[^"']*)["']""",
        re.I,
    ),
    re.compile(
        r"""@[\w.]+\.(?:post|route)\s*\(\s*["']([^"']*(?:login|signin|token|session)[^"']*)["']""",
        re.I,
    ),
    re.compile(
        r"""\.(?:post|POST|Post)\s*\(\s*["'`]([^"'`]*(?:login|signin|token|session)[^"'`]*)["'`]""",
        re.I,
    ),
)
_SPRING_CLASS_PREFIX_RE = re.compile(
    r"""@RequestMapping\s*\(\s*(?:(?:value|path)\s*=\s*)?["']([^"']+)["'][^)]*\)(?:\s*@[A-Za-z_]\w*(?:\s*\([^)]*\))?)*\s*(?:public\s+|protected\s+)?(?:abstract\s+)?class\b""",
    re.S,
)
_SESSION_COOKIE_NAME_RE = re.compile(
    r"""(?:SimpleCookie\s*\(\s*["']([A-Za-z0-9_.-]+)["']|session\s*\(\s*\{[^}]*\bname\s*:\s*["']([A-Za-z0-9_.-]+)["'])""",
    re.S,
)
_FASTAPI_APP_FILE_RE = re.compile(r"\b(?:app|application)\s*=\s*FastAPI\s*\(")
_EXPRESS_JSON_LOGIN_HINT_RE = re.compile(
    r"express\.json|bodyParser\.json|@RequestBody|ShouldBindJSON|c\.Bind"
)
