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

import os
import posixpath
import re
from pathlib import Path, PurePosixPath
from typing import Any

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


def _strip_comments(text: str, *, suffix: str) -> str:
    """Strip comments while preserving line count and string literals."""
    if not text:
        return ""
    if suffix == ".py":
        return _strip_py_comments(text)
    if suffix in {".xml"}:
        return re.sub(r"<!--.*?-->", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    return _strip_c_comments(text)


def _strip_c_comments(text: str) -> str:
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    i += 1
                    out.append(text[i])
                elif c == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch == "`":
            out.append(ch)
            i += 1
            while i < n:
                out.append(text[i])
                i += 1
                if text[i - 1] == "`":
                    break
            continue
        if ch == "/" and i + 1 < n:
            if text[i + 1] == "/":
                i += 2
                while i < n and text[i] != "\n":
                    i += 1
                continue
            if text[i + 1] == "*":
                i += 2
                while i < n:
                    if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                        i += 2
                        break
                    if text[i] == "\n":
                        out.append("\n")
                    i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_py_comments(text: str) -> str:
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            if text[i : i + 3] in ('"""', "'''"):
                delim = text[i : i + 3]
                out.append(delim)
                i += 3
                while i < n:
                    if text[i] == "\\" and i + 1 < n:
                        out.append(text[i : i + 2])
                        i += 2
                        continue
                    if text[i : i + 3] == delim:
                        out.append(delim)
                        i += 3
                        break
                    out.append(text[i])
                    i += 1
                continue
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    i += 1
                    out.append(text[i])
                elif c == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _safe_rel(raw: str | Path | None, root: Path | None) -> str:
    if not raw:
        return ""
    text = str(raw).replace("\\", "/").strip()
    if not text or "\x00" in text:
        return ""
    if root is not None:
        for base in (str(root.resolve(strict=False)), str(root)):
            base_p = base.replace("\\", "/").rstrip("/")
            if base_p and text.startswith(base_p + "/"):
                text = text[len(base_p) + 1 :]
                break
    if text.startswith("/workspace/"):
        text = text[len("/workspace/") :]
    parsed = PurePosixPath(text)
    if parsed.is_absolute():
        return ""
    parts = [p for p in parsed.parts if p not in ("", ".")]
    if not parts or ".." in parts:
        return ""
    return "/".join(parts)


def _normalize_endpoint(path: str) -> str:
    cleaned = (path or "").strip()
    if not cleaned:
        return "/login"
    if cleaned.startswith(("http://", "https://")):
        idx = cleaned.find("/", cleaned.find("://") + 3)
        cleaned = cleaned[idx:] if idx >= 0 else "/login"
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    return re.sub(r"/{2,}", "/", cleaned)


def _join_route(prefix: str, subpath: str) -> str:
    parts = [seg.strip().strip("/") for seg in (prefix, subpath) if seg and seg.strip().strip("/")]
    return "/" + "/".join(parts) if parts else "/login"


def _collect_repo_files(root: Path) -> list[tuple[str, Path]]:
    resolved = root.resolve(strict=False)
    if not resolved.is_dir():
        return []
    priority: list[tuple[str, Path]] = []
    regular: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(resolved, topdown=True, followlinks=False):
        current = Path(dirpath)
        kept: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in _SKIP_DIRS:
                continue
            child = current / dirname
            if child.is_symlink():
                continue
            rel_dir = _safe_rel(child.relative_to(resolved).as_posix(), resolved)
            if rel_dir and _TEST_PATH_RE.search(rel_dir + "/"):
                continue
            kept.append(dirname)
        dirnames[:] = kept

        for filename in sorted(filenames):
            fpath = current / filename
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel = _safe_rel(fpath.relative_to(resolved).as_posix(), resolved)
            if not rel or _TEST_PATH_RE.search(rel):
                continue
            low_name = filename.lower()
            suffix = posixpath.splitext(low_name)[1]
            if suffix not in _CODE_SUFFIXES and low_name not in _MANIFEST_NAMES:
                continue
            if low_name in _MANIFEST_NAMES or _PRIORITY_FILE_RE.search(rel):
                priority.append((rel, fpath))
            elif len(regular) < MAX_SCAN_FILES:
                regular.append((rel, fpath))
    return [*priority, *regular][:MAX_SCAN_FILES]


def _read_bounded(path: Path) -> str:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _finding_to_dict(finding: Any) -> dict[str, Any] | None:
    if finding is None:
        return None
    if isinstance(finding, dict):
        return finding
    if hasattr(finding, "model_dump"):
        dumped = finding.model_dump()
        return dumped if isinstance(dumped, dict) else None
    return None


def _finding_snippets_blob(fdict: dict[str, Any] | None) -> str:
    if not fdict:
        return ""
    parts: list[str] = []
    for step in fdict.get("evidence_chain") or ():
        if isinstance(step, dict):
            if step.get("code_snippet"):
                parts.append(str(step["code_snippet"]))
        else:
            snip = getattr(step, "code_snippet", None)
            if snip:
                parts.append(str(snip))
    if fdict.get("code_context"):
        parts.append(str(fdict["code_context"]))
    return "\n".join(parts)


def _infer_local_start_hint(
    mechanism: str,
    manifests: set[str],
    fastapi_module: str | None,
    express_entry: str | None,
    go_entry: str | None,
) -> tuple[str, int]:
    if mechanism.startswith(("spring_", "apache_shiro")):
        if "build.gradle" in manifests or "build.gradle.kts" in manifests:
            return "./gradlew bootRun --args='--server.address=127.0.0.1 --server.port=8080'", 8080
        if "pom.xml" in manifests:
            return (
                "mvn spring-boot:run -Dspring-boot.run.arguments='--server.address=127.0.0.1 --server.port=8080'",
                8080,
            )
        return "java -jar target/app.jar --server.address=127.0.0.1 --server.port=8080", 8080
    if mechanism.startswith("fastapi"):
        mod = fastapi_module or "app.main"
        return f"uvicorn {mod}:app --host 127.0.0.1 --port 8000", 8000
    if mechanism.startswith("express"):
        if express_entry:
            return f"HOST=127.0.0.1 PORT=3000 node {express_entry}", 3000
        return "HOST=127.0.0.1 PORT=3000 npm start", 3000
    if mechanism.startswith("go_"):
        target = go_entry or "."
        return f"HOST=127.0.0.1 PORT=8080 go run {target}", 8080
    # Generic JWT fallback: infer from manifests
    if "pom.xml" in manifests:
        return (
            "mvn spring-boot:run -Dspring-boot.run.arguments='--server.address=127.0.0.1 --server.port=8080'",
            8080,
        )
    if "package.json" in manifests:
        return "HOST=127.0.0.1 PORT=3000 npm start", 3000
    if "go.mod" in manifests:
        return f"HOST=127.0.0.1 PORT=8080 go run {go_entry or '.'}", 8080
    if fastapi_module:
        return f"uvicorn {fastapi_module}:app --host 127.0.0.1 --port 8000", 8000
    return "uvicorn main:app --host 127.0.0.1 --port 8000", 8000


def _build_loopback_snippet(
    *,
    port: int,
    login_endpoint: str,
    login_content_type: str,
    auth_kind: str,
    cookie_or_header: str,
    target_path: str = "/api/<TARGET_ENDPOINT>",
    target_method: str = "GET",
) -> str:
    base = f"http://127.0.0.1:{port}"
    if login_content_type == "application/x-www-form-urlencoded":
        data_flag = "-H 'Content-Type: application/x-www-form-urlencoded' --data 'username=<TEST_USER>&password=<TEST_PASS>'"
    else:
        data_flag = """-H 'Content-Type: application/json' --data-raw '{"username":"<TEST_USER>","password":"<TEST_PASS>"}'"""

    if auth_kind == "cookie":
        return (
            f"# Step 1: Acquire loopback session cookie\n"
            f"curl -sS -c /tmp/auth_cookies.txt -X POST '{base}{login_endpoint}' {data_flag}\n"
            f"# Step 2: Replay authenticated loopback request\n"
            f"curl -i -sS -b /tmp/auth_cookies.txt -X {target_method} '{base}{target_path}'"
        )
    return (
        f"# Step 1: Acquire loopback bearer token\n"
        f"TOKEN=$(curl -sS -X POST '{base}{login_endpoint}' {data_flag} | "
        f"python3 -c \"import json,sys; d=json.load(sys.stdin); print(d.get('access_token') or d.get('token') or '<TOKEN>')\")\n"
        f"# Step 2: Replay authenticated loopback request ({cookie_or_header})\n"
        f"curl -i -sS -X {target_method} '{base}{target_path}' -H \"Authorization: Bearer ${{TOKEN}}\""
    )


def _extract_finding_target_path(
    fdict: dict[str, Any] | None,
    route_entry: dict[str, Any] | None,
) -> tuple[str, str]:
    if route_entry and route_entry.get("path"):
        return str(route_entry.get("method") or "GET").upper(), str(route_entry["path"])
    if not fdict:
        return "GET", "/api/<TARGET_ENDPOINT>"
    blob = _finding_snippets_blob(fdict)
    m = re.search(
        r"""(?:@(?:Get|Post|Put|Delete|Patch)Mapping|@(?:app|router)\.(?:get|post|put|delete|patch)|\.(?:GET|POST|PUT|DELETE|PATCH|get|post))\s*\(\s*["'](/[^"']*)["']""",
        blob,
    )
    if m:
        return "GET", m.group(1)
    return "GET", "/api/<TARGET_ENDPOINT>"


def _resolve_requires_auth(
    *,
    fdict: dict[str, Any] | None,
    recon_model: dict[str, Any] | None,
    route_entry: dict[str, Any] | None,
    root: Path | None,
) -> bool:
    if fdict is None and route_entry is None:
        return True

    blob = _finding_snippets_blob(fdict)
    has_explicit_guard = bool(_FINDING_AUTH_GUARD_RE.search(blob))
    has_public_marker = bool(_PUBLIC_MARKER_RE.search(blob))

    if route_entry is not None:
        gstatus = str(route_entry.get("guard_status") or "").strip().lower()
        rpath = str(route_entry.get("path") or "").strip()
        if rpath and _PUBLIC_PATH_RE.match(rpath) and not has_explicit_guard:
            return False
        if gstatus in _PROTECTED_GUARD_STATUSES:
            return True
        if gstatus in _PUBLIC_GUARD_STATUSES and not has_explicit_guard:
            return False

    if has_explicit_guard:
        return True
    if has_public_marker:
        return False

    # Cross-check recon_model route_anomalies (e.g., explicitly unprotected route for this finding).
    if fdict and isinstance(recon_model, dict):
        f_rel = _safe_rel(fdict.get("file_path"), root)
        f_sym = str(fdict.get("symbol_name") or "").strip()
        for anom in recon_model.get("route_anomalies") or ():
            if not isinstance(anom, dict):
                continue
            a_rel = _safe_rel(anom.get("file_path"), root)
            a_handler = str(anom.get("handler") or "").strip()
            a_status = str(anom.get("guard_status") or "").strip().lower()
            if f_rel and a_rel == f_rel and (not f_sym or not a_handler or a_handler == f_sym):
                if a_status in _PUBLIC_GUARD_STATUSES:
                    return False

    # Check if finding path itself is a known public route.
    _m, target_path = _extract_finding_target_path(fdict, route_entry)
    if target_path != "/api/<TARGET_ENDPOINT>" and _PUBLIC_PATH_RE.match(target_path):
        return False

    return True


def detect_auth_bootstrap(
    root: Path | None,
    recon_model: dict[str, Any] | None = None,
    finding: dict[str, Any] | Any | None = None,
    *,
    route_entry: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Detect repository/finding auth mechanism and build a Tier A++ loopback auth recipe.

    Returns ``None`` when no authentication mechanism is detected in the repository,
    ``recon_model``, ``route_entry``, or ``finding``.
    """
    fdict = _finding_to_dict(finding)
    repo_root = Path(root) if root is not None else None

    scores: dict[str, int] = {
        "spring_security": 0,
        "apache_shiro": 0,
        "fastapi_oauth2": 0,
        "jwt": 0,
        "express_passport": 0,
        "express_session": 0,
        "go_gin_auth": 0,
        "go_echo_auth": 0,
    }
    evidence: list[str] = []
    manifests: set[str] = set()
    jwt_algorithm: str | None = None
    login_candidates: list[tuple[int, str, str]] = []  # (priority, path, content_type)
    cookie_name: str | None = None
    fastapi_module: str | None = None
    express_entry: str | None = None
    go_entry: str | None = None
    uses_passport_jwt = False

    def _add_evidence(ref: str) -> None:
        if ref and ref not in evidence and len(evidence) < 8:
            evidence.append(ref)

    def _scan_text(rel: str, clean: str, *, suffix: str) -> None:
        nonlocal \
            jwt_algorithm, \
            cookie_name, \
            fastapi_module, \
            express_entry, \
            go_entry, \
            uses_passport_jwt
        if not clean:
            return
        low_name = posixpath.basename(rel).lower()
        if low_name in _MANIFEST_NAMES:
            manifests.add(low_name)

        if suffix == ".py" and fastapi_module is None and _FASTAPI_APP_FILE_RE.search(clean):
            mod = rel[:-3].replace("/", ".")
            if mod.endswith(".__init__"):
                mod = mod[: -len(".__init__")]
            fastapi_module = mod
        if suffix in {".js", ".ts", ".mjs", ".cjs"} and express_entry is None:
            if _EXPRESS_FRAMEWORK_RE.search(clean) and re.search(r"\.listen\s*\(", clean):
                express_entry = rel
        if suffix == ".go" and go_entry is None and re.search(r"\bfunc\s+main\s*\(", clean):
            d = posixpath.dirname(rel)
            go_entry = f"./{d}" if d else "."

        if m := _SHIRO_RE.search(clean):
            scores["apache_shiro"] += 7
            _add_evidence(f"{rel}:{clean.count(chr(10), 0, m.start()) + 1}")
        if m := _SPRING_SECURITY_RE.search(clean):
            scores["spring_security"] += 6
            _add_evidence(f"{rel}:{clean.count(chr(10), 0, m.start()) + 1}")
        if m := _FASTAPI_AUTH_RE.search(clean):
            bonus = (
                7
                if (_FASTAPI_FRAMEWORK_RE.search(clean) or "OAuth2PasswordBearer" in m.group(0))
                else 4
            )
            scores["fastapi_oauth2"] += bonus
            _add_evidence(f"{rel}:{clean.count(chr(10), 0, m.start()) + 1}")
        if m := _JWT_LIB_RE.search(clean):
            scores["jwt"] += 3
            _add_evidence(f"{rel}:{clean.count(chr(10), 0, m.start()) + 1}")
            if "passport-jwt" in m.group(0).lower() or "ExtractJwt" in clean:
                uses_passport_jwt = True
            if jwt_algorithm is None:
                alg_m = _JWT_ALG_RE.search(clean) or _JWT_BARE_ALG_RE.search(clean)
                if alg_m:
                    jwt_algorithm = alg_m.group(1).upper()
        if m := _EXPRESS_PASSPORT_RE.search(clean):
            scores["express_passport"] += 6
            _add_evidence(f"{rel}:{clean.count(chr(10), 0, m.start()) + 1}")
        if m := _EXPRESS_SESSION_RE.search(clean):
            scores["express_session"] += 5
            _add_evidence(f"{rel}:{clean.count(chr(10), 0, m.start()) + 1}")
        if _GO_AUTH_MW_RE.search(clean):
            if _GO_GIN_RE.search(clean):
                scores["go_gin_auth"] += 6
                gm = _GO_AUTH_MW_RE.search(clean)
                if gm:
                    _add_evidence(f"{rel}:{clean.count(chr(10), 0, gm.start()) + 1}")
            elif _GO_ECHO_RE.search(clean):
                scores["go_echo_auth"] += 6
                gm = _GO_AUTH_MW_RE.search(clean)
                if gm:
                    _add_evidence(f"{rel}:{clean.count(chr(10), 0, gm.start()) + 1}")

        if cookie_name is None:
            cm = _SESSION_COOKIE_NAME_RE.search(clean)
            if cm:
                cookie_name = cm.group(1) or cm.group(2)

        # Extract candidate login endpoints.
        cls_prefix = ""
        if suffix in {".java", ".kt"}:
            cp = _SPRING_CLASS_PREFIX_RE.search(clean)
            if cp:
                cls_prefix = cp.group(1).strip()
        for prio, pat in enumerate(_LOGIN_ENDPOINT_PATTERNS):
            for lm in pat.finditer(clean):
                raw_ep = lm.group(1).strip()
                if not raw_ep:
                    continue
                if prio == 2 and cls_prefix and not raw_ep.startswith(cls_prefix):
                    ep = _join_route(cls_prefix, raw_ep)
                else:
                    ep = _normalize_endpoint(raw_ep)
                if prio == 0:
                    ct = "application/x-www-form-urlencoded"
                elif prio == 1:
                    ct = "application/x-www-form-urlencoded"
                elif _EXPRESS_JSON_LOGIN_HINT_RE.search(clean) or "json" in clean.lower():
                    ct = "application/json"
                else:
                    ct = "application/json"
                login_candidates.append((prio, ep, ct))

    # 1. Scan repo files (bounded, comment-stripped).
    if repo_root is not None and repo_root.is_dir():
        for rel, fpath in _collect_repo_files(repo_root):
            raw = _read_bounded(fpath)
            if not raw:
                continue
            suffix = posixpath.splitext(rel.lower())[1]
            clean = _strip_comments(raw, suffix=suffix)
            _scan_text(rel, clean, suffix=suffix)

    # 2. Scan finding snippets directly (allows detection even when root is None).
    finding_blob = _finding_snippets_blob(fdict)
    if finding_blob:
        f_rel = _safe_rel(fdict.get("file_path") if fdict else "", repo_root) or "finding"
        f_suffix = posixpath.splitext(f_rel.lower())[1] or ".py"
        _scan_text(f_rel, _strip_comments(finding_blob, suffix=f_suffix), suffix=f_suffix)

    # 3. Incorporate recon_model frameworks/defenses and route_entry guards as hints.
    if isinstance(recon_model, dict):
        fws = {str(fw).lower() for fw in (recon_model.get("frameworks") or ())}
        for defense in recon_model.get("defenses") or ():
            if not isinstance(defense, dict):
                continue
            blob_d = f"{defense.get('category', '')} {defense.get('name', '')} {defense.get('scope', '')}"
            if _SHIRO_RE.search(blob_d):
                scores["apache_shiro"] += 3
            elif _SPRING_SECURITY_RE.search(blob_d):
                scores["spring_security"] += 3
            elif _FASTAPI_AUTH_RE.search(blob_d) or (
                "fastapi" in fws and defense.get("category") in _PROTECTED_GUARD_STATUSES
            ):
                scores["fastapi_oauth2"] += 2
            elif _EXPRESS_PASSPORT_RE.search(blob_d):
                scores["express_passport"] += 3
            elif _JWT_LIB_RE.search(blob_d):
                scores["jwt"] += 2

        for ep in recon_model.get("entrypoints") or ():
            if not isinstance(ep, dict):
                continue
            sym = str(ep.get("symbol") or "")
            lm = re.match(r"^POST\s+(/\S*(?:login|signin|token|session)\S*)$", sym, re.I)
            if lm:
                login_candidates.append((2, _normalize_endpoint(lm.group(1)), "application/json"))

    if route_entry is not None:
        gstatus = str(route_entry.get("guard_status") or "").strip().lower()
        fw = str(route_entry.get("framework") or "").strip().lower()
        guards_blob = " ".join(str(g) for g in (route_entry.get("guards") or ()))
        if gstatus in _PROTECTED_GUARD_STATUSES or _FINDING_AUTH_GUARD_RE.search(guards_blob):
            if "spring" in fw or "shiro" in guards_blob.lower():
                scores["apache_shiro" if "shiro" in guards_blob.lower() else "spring_security"] += 3
            elif "fastapi" in fw:
                scores["fastapi_oauth2"] += 3
            elif "express" in fw or "nest" in fw:
                scores["express_passport" if "passport" in guards_blob.lower() else "jwt"] += 3
            elif "gin" in fw:
                scores["go_gin_auth"] += 3
            elif "echo" in fw:
                scores["go_echo_auth"] += 3
            else:
                scores["jwt"] += 2

    best_mech, best_score = max(scores.items(), key=lambda kv: kv[1])
    if best_score <= 0:
        return None

    # Refine mechanism name & cookie/header format.
    mechanism = best_mech
    if best_mech == "spring_security" and scores["jwt"] > 0:
        mechanism = "spring_security_jwt"
    elif best_mech == "jwt":
        if jwt_algorithm == "HS256":
            mechanism = "jwt_hs256"
        elif jwt_algorithm == "RS256":
            mechanism = "jwt_rs256"
        else:
            mechanism = f"jwt_{jwt_algorithm.lower()}" if jwt_algorithm else "jwt"

    if mechanism in {"spring_security", "apache_shiro"}:
        auth_kind = "cookie"
        cname = cookie_name or "JSESSIONID"
        cookie_or_header = f"Cookie: {cname}=<SESSION>"
        default_login = "/login"
        default_ct = "application/x-www-form-urlencoded"
    elif mechanism in {"express_session"} or (
        mechanism == "express_passport" and not uses_passport_jwt and scores["jwt"] == 0
    ):
        auth_kind = "cookie"
        cname = cookie_name or "connect.sid"
        cookie_or_header = f"Cookie: {cname}=<SESSION>"
        default_login = "/login"
        default_ct = "application/json"
    else:
        auth_kind = "bearer"
        cookie_or_header = "Authorization: Bearer <TOKEN>"
        if mechanism == "fastapi_oauth2":
            default_login = "/token"
            default_ct = "application/x-www-form-urlencoded"
        else:
            default_login = "/api/auth/login"
            default_ct = "application/json"

    if login_candidates:
        login_candidates.sort(key=lambda item: (item[0], len(item[1]), item[1]))
        login_endpoint = login_candidates[0][1]
        login_content_type = (
            "application/x-www-form-urlencoded"
            if mechanism == "fastapi_oauth2" and login_candidates[0][0] == 0
            else (
                "application/x-www-form-urlencoded"
                if mechanism in {"spring_security", "apache_shiro"}
                else login_candidates[0][2]
            )
        )
    else:
        login_endpoint = default_login
        login_content_type = default_ct

    local_start_hint, port = _infer_local_start_hint(
        mechanism, manifests, fastapi_module, express_entry, go_entry
    )
    target_method, target_path = _extract_finding_target_path(fdict, route_entry)
    loopback_verify_snippet = _build_loopback_snippet(
        port=port,
        login_endpoint=login_endpoint,
        login_content_type=login_content_type,
        auth_kind=auth_kind,
        cookie_or_header=cookie_or_header,
        target_path=target_path,
        target_method=target_method,
    )
    requires_auth = _resolve_requires_auth(
        fdict=fdict,
        recon_model=recon_model,
        route_entry=route_entry,
        root=repo_root,
    )

    return {
        "mechanism": mechanism,
        "login_endpoint": login_endpoint,
        "login_method": "POST",
        "login_content_type": login_content_type,
        "cookie_or_header": cookie_or_header,
        "auth_kind": auth_kind,
        "jwt_algorithm": jwt_algorithm,
        "local_start_hint": local_start_hint,
        "loopback_verify_snippet": loopback_verify_snippet,
        "requires_auth": requires_auth,
        "evidence": evidence,
    }


def build_authenticated_poc_steps(
    *,
    method: str,
    target_uri: str,
    auth_bootstrap: dict[str, Any],
    content_type: str | None = None,
    body_str: str = "",
    params: tuple[str, ...] = (),
    zh: bool = False,
) -> dict[str, Any]:
    """Build 2-step authenticated static curl & Burp Repeater templates (never executed).

    Step 1 acquires an authenticated token or session cookie from ``login_endpoint``.
    Step 2 replays the exploit request carrying ``Authorization: Bearer <TOKEN>`` or
    ``Cookie: <SESSION>``.
    """
    mechanism = str(auth_bootstrap.get("mechanism") or "authenticated")
    login_endpoint = _normalize_endpoint(str(auth_bootstrap.get("login_endpoint") or "/login"))
    login_ct = str(auth_bootstrap.get("login_content_type") or "application/json")
    auth_kind = str(auth_bootstrap.get("auth_kind") or "").lower()
    raw_header = str(auth_bootstrap.get("cookie_or_header") or "").strip()

    if not auth_kind:
        auth_kind = "cookie" if raw_header.lower().startswith("cookie:") else "bearer"
    if not raw_header:
        raw_header = (
            "Cookie: <SESSION>" if auth_kind == "cookie" else "Authorization: Bearer <TOKEN>"
        )

    if login_ct == "application/x-www-form-urlencoded":
        login_body = "username=<TEST_USER>&password=<TEST_PASS>"
        login_data_flag = f"  --data '{login_body}'"
    else:
        login_ct = "application/json"
        login_body = '{"username": "<TEST_USER>", "password": "<TEST_PASS>"}'
        login_data_flag = f"  --data-raw '{login_body}'"

    step1_curl_lines = [
        f"curl -i -sS -X POST 'http://<TARGET_HOST>{login_endpoint}' \\",
        f"  -H 'Content-Type: {login_ct}' \\",
        login_data_flag,
    ]
    step1_curl = "\n".join(step1_curl_lines)

    upper_method = method.upper()
    step2_curl_lines = [f"curl -i -sS -X {upper_method} 'http://<TARGET_HOST>{target_uri}' \\"]
    if content_type:
        step2_curl_lines.append(f"  -H 'Content-Type: {content_type}' \\")
    if body_str:
        step2_curl_lines.append(f"  -H '{raw_header}' \\")
        if content_type == "application/json":
            step2_curl_lines.append(f"  --data-raw '{body_str}'")
        else:
            step2_curl_lines.append(f"  --data '{body_str}'")
    else:
        step2_curl_lines.append(f"  -H '{raw_header}'")
    step2_curl = "\n".join(step2_curl_lines)

    step1_http_lines = [
        f"POST {login_endpoint} HTTP/1.1",
        "Host: <TARGET_HOST>",
        f"Content-Type: {login_ct}",
        "",
        login_body,
    ]
    step1_http = "\n".join(step1_http_lines)

    step2_http_lines = [
        f"{upper_method} {target_uri} HTTP/1.1",
        "Host: <TARGET_HOST>",
        raw_header,
    ]
    if content_type:
        step2_http_lines.append(f"Content-Type: {content_type}")
    if body_str:
        step2_http_lines.append("")
        step2_http_lines.append(body_str)
    step2_http = "\n".join(step2_http_lines)

    poc_script = (
        "# Static Verification Request Template (Not Executed)\n"
        f"# Step 1: Login / Token Acquisition ({mechanism}) - curl\n"
        f"{step1_curl}\n\n"
        "# Step 2: Authenticated Verification Request - curl\n"
        f"{step2_curl}\n\n"
        f"# Burp Repeater (HTTP/1.1) - Step 1: Login ({mechanism})\n"
        f"{step1_http}\n\n"
        "# Burp Repeater (HTTP/1.1) - Step 2: Authenticated Verification Request\n"
        f"{step2_http}"
    )

    param_desc = ", ".join(params) if params else "<PARAM_VALUE>"
    token_label = "<SESSION>" if auth_kind == "cookie" else "<TOKEN>"
    if zh:
        reproduction_steps = [
            (
                f"步骤 1（身份认证，{mechanism}）：在授权测试环境中将 <TARGET_HOST> 及 <TEST_USER>/<TEST_PASS> "
                f"替换为测试账号，向 POST {login_endpoint} 发送登录请求并提取 {token_label}（{raw_header}）。"
            ),
            (
                f"步骤 2（携带认证凭据触发目标接口）：使用 curl 或 Burp Repeater 携带 {raw_header} "
                f"向 {upper_method} {target_uri.split('?', 1)[0]} 发送请求，并将受控测试值填入参数 {param_desc}（<PARAM_VALUE>）。"
            ),
        ]
    else:
        reproduction_steps = [
            (
                f"Step 1 (Authenticate via {mechanism}): In an authorized test environment, replace "
                f"<TARGET_HOST> and <TEST_USER>/<TEST_PASS>, send POST {login_endpoint}, and capture "
                f"{token_label} for '{raw_header}'."
            ),
            (
                f"Step 2 (Send Authenticated Request): Replay {upper_method} {target_uri.split('?', 1)[0]} "
                f"via curl or Burp Repeater with '{raw_header}' and a controlled test value for "
                f"{param_desc} (<PARAM_VALUE>)."
            ),
        ]

    return {
        "poc_script": poc_script,
        "step1_curl": step1_curl,
        "step2_curl": step2_curl,
        "step1_http_raw": step1_http,
        "step2_http_raw": step2_http,
        "reproduction_steps": reproduction_steps,
        "auth_header_or_cookie": raw_header,
    }


__all__ = [
    "build_authenticated_poc_steps",
    "detect_auth_bootstrap",
]
