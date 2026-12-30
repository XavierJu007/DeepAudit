"""High-precision multi-language semantic security rules with negative controls."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

from .iac_secrets import redact_secret_text

_MAX_SNIPPET_CHARS = 240
_TEST_DIR_PARTS: frozenset[str] = frozenset(
    {"test", "tests", "__tests__", "spec", "specs", "fixtures", "mocks", "testdata"}
)
_TEST_FILE_RE = re.compile(
    r"(?:^test_.*\.py$|_test\.(?:py|go)$|\.(?:test|spec)\.(?:[cm]?[jt]sx?)$|Tests?\.java$)",
    re.IGNORECASE,
)
_SEMANTIC_LANGS: frozenset[str] = frozenset(
    {"python", "javascript", "typescript", "java", "kotlin", "go", "php"}
)

_SENSITIVE_FIELD_RE = re.compile(
    r"\b(?:role|roles|isAdmin|is_admin|is_staff|isSuperuser|is_superuser|balance|credits|"
    r"tenant_id|tenantId|org_id|orgId|organization_id|organizationId|owner_id|ownerId|"
    r"permissions|scopes|plan|tier|verified|price|amount)\b"
)
_SENSITIVE_MODEL_RE = re.compile(
    r"^(?:User|Account|Member|Profile|Organization|Tenant|Workspace|Subscription|Wallet|"
    r"Order|Invoice|Payment|Role|Permission)s?$",
    re.IGNORECASE,
)
_TENANT_CONTEXT_RE = re.compile(
    r"\b(?:tenant_id|tenantId|TenantID|org_id|orgId|OrgID|organization_id|organizationId|"
    r"workspace_id|workspaceId|current_tenant|TenantContext|owner_id|ownerId)\b|@Tenant\b"
)
_TENANT_SCOPE_FILTER_RE = re.compile(
    r"\b(?:tenant_id|tenantId|TenantID|org_id|orgId|OrgID|organization_id|organizationId|"
    r"workspace_id|workspaceId|owner_id|ownerId|user_id|userId|created_by|createdBy|"
    r"account_id|accountId)\b|\b(?:tenant|org|owner)\s*[:=]"
)
_TENANT_SELF_MODEL_RE = re.compile(
    r"^(?:Tenant|Tenants|Organization|Organizations|Org|Orgs|Workspace|Workspaces)$",
    re.IGNORECASE,
)
_SAML_CONTEXT_RE = re.compile(
    r"\bsaml\w*|\b(?:onelogin|pysaml2|opensaml|SAMLResponse|AuthnRequest|wantAssertionsSigned|"
    r"wantMessagesSigned|AssertionConsumerService)\b",
    re.IGNORECASE,
)
_JINJA_CONTEXT_RE = re.compile(
    r"\b(?:jinja2|SandboxedEnvironment|ImmutableSandboxedEnvironment|select_autoescape|"
    r"render_template_string|from_string|Environment|flask)\b"
)
_FREEMARKER_CONTEXT_RE = re.compile(
    r"\bfreemarker\b|TemplateClassResolver|StringTemplateLoader|new\s+StringReader\s*\("
)
_FREEMARKER_SAFE_RESOLVER_RE = re.compile(
    r"TemplateClassResolver\.(?:SAFER_RESOLVER|ALLOWS_NOTHING_RESOLVER)\b"
)
_FASTJSON_SAFE_RE = re.compile(
    r"\bsetSafeMode\s*\(\s*true\s*\)|\bsafeMode\s*=\s*true\b|"
    r"\bsetAutoTypeSupport\s*\(\s*false\s*\)|\bFeature\.DisableSpecialKeyDetect\b"
)
_PUBLIC_KEY_VAR_RE = re.compile(
    r"\b(?:\w*pub(?:lic)?_?key\w*|rsa_?pub\w*|x509\w*|jwks?_?key\w*|PUBLIC_KEY|PUB_KEY|pem_?pub\w*)\b",
    re.IGNORECASE,
)
_HS_ALG_RE = re.compile(r"""["']HS(?:256|384|512)["']|SigningMethodHMAC|Algorithm\.HMAC""")
_SAFE_ASYM_ALG_RE = re.compile(
    r"""algorithms?\s*["']?\s*[:=]\s*[\[(][^\]\)\n]*["'](?:RS|ES|PS|Ed)(?:256|384|512|DSA)["']"""
)
_AUTH_TOKEN_CTX_RE = re.compile(
    r"\b(?:token|reset|otp|pin|code|invite|nonce|secret|session|verify|verification|"
    r"magic\s+link|auth|password|passwd|csrf|api\s+key|apikey|salt|recovery)\b",
    re.IGNORECASE,
)
_CSPRNG_SAFE_RE = re.compile(
    r"\b(?:secrets\.|SystemRandom|crypto\.randomBytes|crypto\.randomUUID|"
    r"crypto\.getRandomValues|SecureRandom|random_bytes|random_int|uuid4|"
    r"openssl_random_pseudo_bytes|crypto/rand)\b"
)
_OAUTH_CTX_RE = re.compile(
    r"\b(?:oauth\d*|authorization_code|access_token|token_url|fetch_token|"
    r"exchange_code|code_verifier|response_type\s*=\s*code|authorize_access_token)\b",
    re.IGNORECASE,
)
_OAUTH_STATE_VALIDATED_RE = re.compile(
    r"""
    (?:
        \b(?:verify_state|validate_state|check_state|state_valid|authorize_access_token)\b
      | \b(?:compare_digest|timingSafeEqual|MessageDigest\.isEqual)\s*\([^)\n]*\bstate\b
      | \b(?:session|cookies?|cache|store|redis|expected|saved|stored)\b[^;\n]{0,60}\bstate\b
        [^;\n]{0,40}(?:!=|!==|==|===|\.equals|compare_digest|timingSafeEqual)
      | \bstate\b[^;\n]{0,40}(?:!=|!==|==|===|\.equals|compare_digest|timingSafeEqual)
        [^;\n]{0,60}\b(?:session|cookies?|cache|store|redis|expected|saved|stored)\b
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)
_REDIRECT_ALLOWLIST_RE = re.compile(
    r"""
    (?:
        \b(?:ALLOWED_REDIRECT_URIS|ALLOWED_REDIRECTS|ALLOWED_HOSTS|ALLOW_HOSTS|
           allowed_redirect_uris|allowedRedirects|allowed_hosts|allowedHosts|
           redirectAllowlist|allowlist|whitelist)\b
      | \.(?:has|contains|includes)\s*\(\s*(?:redirect_?uri|redirectUri|parsed\.(?:origin|hostname|host))\b
      | \b(?:redirect_?uri|redirectUri|parsed\.(?:netloc|hostname|host|origin)|u\.Host)\s+in\s+[A-Z_a-z]\w*
      | \b(?:urlparse|urlsplit|new\s+URL|url\.Parse)\b[\s\S]{0,160}
        \b(?:netloc|hostname|host|origin|Host)\b[^;\n]{0,40}(?:==|===|!=|!==|\bin\b|\.equals|\.has|\.includes)
    )
    """,
    re.VERBOSE,
)
_PATH_ALLOWLIST_GUARD_RE = re.compile(
    r"""
    (?:
        \b(?:ALLOWED_KIDS|ALLOWED_KEYS|key_?map|keyMap|keys_by_kid|kid_map)\b
      | \b(?:commonpath|is_relative_to|fullmatch)\s*\(
      | \.(?:basename|Base)\s*\([^)\n]*\bkid\b
      | \b(?:startswith|startsWith|HasPrefix)\s*\([^)\n]*(?:os\.sep|path\.sep|filepath\.Separator|["']/["'])
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)
_SQL_PARAM_MARKER_RE = re.compile(r"(?:\$\d+|\?|%s|%\([a-zA-Z_]\w*\)s|:[a-zA-Z_]\w*)")
_FUNC_DECL_RE = re.compile(
    r"^\s*(?:(?:export|public|private|protected|static|async|override|fun|def|func|function)\s+)*"
    r"(?:def|async\s+def|function|func|fun)\s+([A-Za-z_]\w*)"
    r"|^\s*(?:public|private|protected)\s+(?:static\s+)?(?:async\s+)?[\w<>\[\],?\s]+\s+([A-Za-z_]\w*)\s*\("
)
_JWT_SECRET_ASSIGN_RE = re.compile(
    r"""
    \b(?P<name>[A-Za-z_]*jwt[A-Za-z_]*secret[A-Za-z_]*|JWT_SECRET(?:_KEY)?|JWT_SIGNING_KEY)\b
    \s*[:=]\s*
    (?:
        (?:os\.getenv|os\.environ\.get|getenv|env\.get)\s*\([^,\n]+,\s*(?P<lit1>["'][^"']+["'])
      | (?:process\.env\.\w+|os\.getenv\([^)\n]+\))\s*(?:\|\||\?\?|\bor\b)\s*(?P<lit2>["'][^"']+["'])
      | (?P<lit3>["'][^"']+["'])
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)
_JWT_CALL_SECRET_RE = re.compile(
    r"\bjwt\.(?:encode|decode|sign|verify)\s*\(",
    re.IGNORECASE,
)
_JWT_ALG_NONE_RE = re.compile(
    r"""
    (?:
        \balgorithms?\s*["']?\s*[:=]\s*[\[(][^\]\)\n]*["']none["']
      | \balg["']?\s*[:=]\s*["']none["']
      | \bSigningMethodNone\b
      | \bAlgorithm\.none\s*\(\s*\)
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)
_ALG_NONE_REJECT_RE = re.compile(
    r"""
    (?:
        \b(?:if|unless|assert)\b[^;\n]*["']none["']
      | (?:==|===|!=|!==|\.equals(?:IgnoreCase)?\s*\()\s*["']none["']
      | \b(?:DISALLOWED|FORBIDDEN|DENY|BLOCKED|REJECT|INVALID|UNSUPPORTED)\w*
      | \b(?:raise|throw)\b
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)
_KID_ASSIGN_RE = re.compile(
    r"""
    (?:(?:const|let|var|final|val|String)\s+)?
    (?P<var>[A-Za-z_]\w*)
    \s*(?::=|=)\s*
    [^;\n]*
    (?:
        \[["']kid["']\]
      | \.get\s*\(\s*["']kid["']
      | \.header\.kid\b
      | \.Header\[["']kid["']\]
      | \.getKeyId\s*\(\s*\)
      | \bgetHeader\s*\(\s*["']kid["']
    )
    """,
    re.VERBOSE,
)
_KID_INLINE_RE = re.compile(
    r"""(?:\[["']kid["']\]|\.get\s*\(\s*["']kid["']|\.header\.kid\b|\.Header\[["']kid["']\]|\.getKeyId\s*\(\s*\))"""
)
_PATH_SINK_RE = re.compile(
    r"\b(?:open|os\.path\.join|Path|readFile|readFileSync|path\.join|new\s+File|"
    r"Files\.read\w*|os\.ReadFile|ioutil\.ReadFile|file_get_contents)\s*\("
)
_SQL_VERB_RE = re.compile(r"\b(?:SELECT|UPDATE|DELETE|INSERT)\b", re.IGNORECASE)
_SQL_CALL_RE = re.compile(
    r"\b(?:execute|executemany|query|raw|Query|QueryRow|QueryContext|Exec|ExecContext|"
    r"createNativeQuery|prepareStatement|mysqli_query)\s*\("
)
_OAUTH_CALLBACK_NAME_RE = re.compile(r"\b(?:oauth|sso|oidc)?_?callback\b", re.IGNORECASE)
_OAUTH_EXCHANGE_RE = re.compile(
    r"\b(?:fetch_token|exchange_code|authorization_code|token_url|access_token|oauth_token|"
    r"getToken|Exchange|grant_type)\b",
    re.IGNORECASE,
)
_OAUTH_AUTH_URL_RE = re.compile(r"""response_type\s*=\s*code(?![^"'`\n]{0,200}\bstate=)""")
_REDIRECT_URI_CHECK_RE = re.compile(
    r"""
    (?:
        \b(redirect_?uri|redirectUri|callback_?url|callbackUrl)\b
            \.(?:startswith|startsWith|includes|contains|indexOf)\s*\(
      | \bstrings\.HasPrefix\s*\([^;\n]*\b(redirect_?uri|redirectUri|callback_?url|callbackUrl)\b
      | ["'][^"']+["']\s+in\s+\b(redirect_?uri|redirectUri|callback_?url|callbackUrl)\b
    )
    """,
    re.VERBOSE,
)
_DIRECT_REDIRECT_RE = re.compile(
    r"""\b(?:redirect|sendRedirect|RedirectResponse|http\.Redirect)\s*\((?P<args>[^;\n]+)\)"""
)
_SAML_DISABLED_RE = re.compile(
    r"""
    (?:
        ["']?(?:want_?assertions_?signed|wantAssertionsSigned|want_?messages_?signed|
               wantMessagesSigned|signature_?verification|validate_?signature|
               validateSignature|verify_?signature)["']?\s*[:=]\s*false\b
      | \bset(?:WantAssertionsSigned|AuthnRequestsSigned)\s*\(\s*false\s*\)
      | \b(?:skipSignatureValidation|ignoreSignature|disableSignatureVerification)\s*[:=]\s*true\b
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)
_SAML_STRICT_FALSE_RE = re.compile(r"""["']?strict["']?\s*[:=]\s*false\b""", re.IGNORECASE)
_SAML_STUB_VALIDATE_RE = re.compile(
    r"\b(?:def\s+validate_signature|validateSignature\s*\([^)]*\))\b[^;\n]*\breturn\s+(?:True|true)\b"
)
_WEAK_RANDOM_PATTERNS: dict[str, re.Pattern[str]] = {
    "python": re.compile(
        r"\brandom\.(?:random|randint|randrange|choice|choices|getrandbits|sample)\s*\("
    ),
    "javascript": re.compile(r"\bMath\.random\s*\("),
    "typescript": re.compile(r"\bMath\.random\s*\("),
    "java": re.compile(
        r"\b(?:new\s+(?:java\.util\.)?Random\s*\(|ThreadLocalRandom\.current\s*\(\))"
    ),
    "kotlin": re.compile(
        r"\b(?:(?:java\.util\.)?Random\s*\(|kotlin\.random\.Random\.|ThreadLocalRandom\.current\s*\(\))"
    ),
    "php": re.compile(r"\b(?:rand|mt_rand|uniqid|str_shuffle)\s*\("),
}
_GO_MATH_RAND_IMPORT_RE = re.compile(r"""(?:(?P<alias>[A-Za-z_]\w*)\s+)?["']math/rand(?:/v2)?["']""")
_RAW_SQL_SCOPED_TARGET_RE = re.compile(
    r"""\b(?:UPDATE|DELETE\s+FROM|SELECT\b[^;\n"']+\bFROM)\s+[`"'\[\\]*([A-Za-z_]\w*)[`"'\]\\]*\s+.*?\bWHERE\b(?P<where>[^;\n]+)""",
    re.IGNORECASE,
)
_POST_FETCH_TENANT_CHECK_RE = re.compile(
    r"\b(?:\w+\.)?(?:tenant_id|tenantId|org_id|orgId|organization_id|organizationId|"
    r"workspace_id|workspaceId|owner_id|ownerId|user_id|userId)\s*(?:!=|!==|==|===|\.equals)"
    r"|\b(?:assert_tenant|check_tenant|require_owner|verify_ownership|ensure_tenant)\w*\s*\(",
    re.IGNORECASE,
)
_ENTITY_CLASS_RE = re.compile(
    r"@Entity\b(?:\s*@\w+(?:\([^)]*\))?|\s)*\s*(?:public\s+|final\s+|open\s+|data\s+)*class\s+([A-Za-z_]\w*)"
)
_DTO_SUFFIX_RE = re.compile(r"(?:DTO|Dto|Request|Req|Command|Cmd|Form|Input|Payload|View)$")
_DRF_ALL_FIELDS_RE = re.compile(r"""\bfields\s*=\s*["']__all__["']""")
_JS_MASS_ASSIGN_RE = re.compile(
    r"""
    (?:
        \b(?P<model>[A-Za-z_]\w*)\.(?:create|update|findByIdAndUpdate|findOneAndUpdate)\s*\(
      | \bdata\s*:\s*(?:\{\s*\.\.\.\s*req\.body\b|req\.body\b)
      | \bObject\.assign\s*\(\s*(?P<target>[A-Za-z_]\w*)\s*,\s*req\.body\b
      | \{\s*\.\.\.\s*(?P<spread_target>[A-Za-z_]\w*)\s*,\s*\.\.\.\s*req\.body\b
    )
    """,
    re.VERBOSE,
)
_JAVA_DESER_RULES: tuple[tuple[str, str, str, str, str, str, re.Pattern[str]], ...] = (
    (
        "sem-java-jackson-json-type-info-class",
        "Jackson @JsonTypeInfo allows arbitrary class deserialization",
        "Jackson @JsonTypeInfo 使用 Id.CLASS/MINIMAL_CLASS 可导致反序列化 RCE",
        "CWE-502",
        "critical",
        "deserialization",
        re.compile(
            r"@JsonTypeInfo\s*\([^)]*\buse\s*=\s*(?:JsonTypeInfo\.)?Id\.(?:CLASS|MINIMAL_CLASS)\b"
        ),
    ),
    (
        "sem-java-fastjson-autotype-enabled",
        "Fastjson autoType enabled globally or per call",
        "Fastjson 启用 autoType 可导致远程代码执行",
        "CWE-502",
        "critical",
        "deserialization",
        re.compile(r"\bsetAutoTypeSupport\s*\(\s*true\s*\)|\bFeature\.SupportAutoType\b"),
    ),
)
_OGNL_SINK_RE = re.compile(r"\b(?:Ognl\.(?:getValue|setValue)|OgnlUtil\.\w+|new\s+OgnlUtil)\s*\(")
_MVEL_SINK_RE = re.compile(
    r"\bMVEL\.(?:eval|executeExpression|evalToString|evalToBoolean|evalToObject)\s*\("
)
_JS_TPL_SINK_RE = re.compile(
    r"\b(?:ejs\.render|Handlebars\.compile|handlebars\.compile|pug\.render|"
    r"nunjucks\.renderString|lodash\.template|_\.template)\s*\("
)


def _is_test_path(rel_posix: str) -> bool:
    parts = Path(rel_posix.replace("\\", "/")).parts
    if any(part.lower() in _TEST_DIR_PARTS for part in parts[:-1]):
        return True
    return bool(_TEST_FILE_RE.search(parts[-1])) if parts else False


def _blank_span(buf: list[str], start: int, end: int) -> None:
    for idx in range(start, min(end, len(buf))):
        if buf[idx] != "\n":
            buf[idx] = " "


def _blank_comments(text: str, lang: str) -> str:
    """Replace comments (and Python docstrings) with spaces while preserving line numbers."""
    buf = list(text)
    n = len(text)
    i = 0
    quote: str | None = None
    triple = False
    is_python = lang == "python"
    is_php = lang == "php"
    is_go = lang == "go"

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if quote is not None:
            if quote != "`" and ch == "\\":
                i += 2
                continue
            if triple:
                if text[i : i + 3] == quote * 3:
                    quote = None
                    triple = False
                    i += 3
                    continue
            elif ch == quote:
                quote = None
            i += 1
            continue

        if is_python and ch == "#":
            end = text.find("\n", i)
            end = n if end == -1 else end
            _blank_span(buf, i, end)
            i = end
            continue

        if not is_python:
            if ch == "/" and nxt == "/":
                end = text.find("\n", i)
                end = n if end == -1 else end
                _blank_span(buf, i, end)
                i = end
                continue
            if ch == "/" and nxt == "*":
                end = text.find("*/", i + 2)
                end = n if end == -1 else end + 2
                _blank_span(buf, i, end)
                i = end
                continue
            if is_php and ch == "#":
                end = text.find("\n", i)
                end = n if end == -1 else end
                _blank_span(buf, i, end)
                i = end
                continue

        if ch in {"'", '"'}:
            if is_python and text[i : i + 3] == ch * 3:
                quote = ch
                triple = True
                i += 3
                continue
            quote = ch
            triple = False
            i += 1
            continue

        if ch == "`" and (is_go or lang in {"javascript", "typescript"}):
            quote = "`"
            triple = False
            i += 1
            continue

        i += 1

    if is_python:
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return "".join(buf)
        raw_lines = text.splitlines(keepends=True)
        line_starts: list[int] = [0]
        for ln in raw_lines:
            line_starts.append(line_starts[-1] + len(ln))

        def _node_offset(lineno: int, col_bytes: int) -> int:
            raw_ln = raw_lines[lineno - 1]
            prefix = raw_ln.encode("utf-8")[:col_bytes].decode("utf-8", errors="ignore")
            return line_starts[lineno - 1] + len(prefix)

        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Expr)
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
                and node.end_lineno is not None
                and node.end_col_offset is not None
            ):
                s = _node_offset(node.lineno, node.col_offset)
                e = _node_offset(node.end_lineno, node.end_col_offset)
                _blank_span(buf, s, e)

    return "".join(buf)


def _extract_balanced_parens(text: str, open_idx: int) -> tuple[str, int]:
    """Return contents inside balanced (...) starting at open_idx and index of ')'."""
    if open_idx >= len(text) or text[open_idx] != "(":
        return "", open_idx
    depth = 0
    quote: str | None = None
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if quote is not None:
            if quote != "`" and ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i], i
        i += 1
    return text[open_idx + 1 :], n - 1


def _split_top_level_args(arg_str: str) -> list[str]:
    """Split call argument text on top-level commas."""
    parts: list[str] = []
    depth = 0
    quote: str | None = None
    start = 0
    i = 0
    n = len(arg_str)
    while i < n:
        ch = arg_str[i]
        if quote is not None:
            if quote != "`" and ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
        elif ch in {"(", "[", "{"}:
            depth += 1
        elif ch in {")", "]", "}"}:
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append(arg_str[start:i].strip())
            start = i + 1
        i += 1
    tail = arg_str[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _is_static_literal_expr(expr: str, lang: str) -> bool:
    """Return True if expr is purely static string literal(s) with no dynamic interpolation."""
    s = expr.strip()
    if not s:
        return True
    # Allow safe concatenation of static literals via '+'
    parts: list[str] = []
    depth = 0
    quote: str | None = None
    start = 0
    i = 0
    while i < len(s):
        ch = s[i]
        if quote is not None:
            if quote != "`" and ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
        elif ch in {"(", "[", "{"}:
            depth += 1
        elif ch in {")", "]", "}"}:
            depth = max(0, depth - 1)
        elif ch == "+" and depth == 0:
            parts.append(s[start:i].strip())
            start = i + 1
        i += 1
    parts.append(s[start:].strip())

    for part in parts:
        p = part.strip()
        if not p:
            return False
        if p.startswith(("f'", 'f"', "F'", 'F"', "rf'", 'rf"', "fr'", 'fr"')):
            if "{" in p:
                return False
            p = p.lstrip("fFrRbBuU")
        if p[0] == "`" and p[-1] == "`":
            if "${" in p and lang in {"javascript", "typescript"}:
                return False
            continue
        if p[0] in {"'", '"'} and p[-1] == p[0] and len(p) >= 2:
            inner = p[1:-1]
            if lang == "kotlin" and ("$" in inner):
                return False
            if lang == "php" and p[0] == '"' and "$" in inner:
                return False
            continue
        return False
    return True


def _line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _find_enclosing_window(
    lines: list[str], lineno: int, lang: str, *, max_before: int = 25, max_after: int = 35
) -> tuple[int, int]:
    """Return 0-based (start, end_exclusive) bounds approximating the enclosing function."""
    idx = max(0, min(lineno - 1, len(lines) - 1))
    start = max(0, idx - max_before)
    end = min(len(lines), idx + max_after)

    if lang == "python":
        def_indent: int | None = None
        for i in range(idx, max(-1, idx - 80), -1):
            m = re.match(r"^(\s*)(?:async\s+)?def\s+\w+\s*\(", lines[i])
            if m:
                start = i
                def_indent = len(m.group(1))
                break
        if def_indent is not None:
            for i in range(idx + 1, min(len(lines), start + 120)):
                raw = lines[i]
                if not raw.strip():
                    continue
                cur_indent = len(raw) - len(raw.lstrip())
                if cur_indent <= def_indent and re.match(
                    r"^(?:async\s+)?def\s+|^class\s+|^@", raw.lstrip()
                ):
                    end = i
                    break
        return start, end

    for i in range(idx, max(-1, idx - 80), -1):
        if _FUNC_DECL_RE.match(lines[i]):
            start = i
            break
    for i in range(idx + 1, min(len(lines), start + 120)):
        if _FUNC_DECL_RE.match(lines[i]):
            end = i
            break
    return start, end


def _redact_literal_secret(line: str) -> str:
    """Redact inline quoted secret literals before applying global secret redaction."""
    redacted = _JWT_SECRET_ASSIGN_RE.sub(
        lambda m: m.group(0).replace(
            m.group("lit1") or m.group("lit2") or m.group("lit3"), '"<redacted>"'
        ),
        line,
    )
    m = _JWT_CALL_SECRET_RE.search(redacted)
    if m:
        args_str, _ = _extract_balanced_parens(redacted, m.end() - 1)
        args = _split_top_level_args(args_str)
        if len(args) >= 2:
            key_arg = args[1]
            if _is_static_literal_expr(key_arg, "python") and len(key_arg) >= 4:
                redacted = redacted.replace(key_arg, '"<redacted>"', 1)
            else:
                fb_m = re.search(r"""(?:\|\||\?\?|\bor\b)\s*(["'][^"']+["'])""", key_arg)
                if fb_m:
                    redacted = redacted.replace(fb_m.group(1), '"<redacted>"', 1)
    return redact_secret_text(redacted)


def _emit(
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
    *,
    rule_id: str,
    title: str,
    title_zh: str,
    description: str,
    cwe_id: str,
    severity: str,
    category: str,
    language: str,
    confidence: str,
    file_path: str,
    line: int,
    orig_lines: list[str],
    remediation: str,
    redact_secret: bool = False,
) -> None:
    if line < 1 or line > len(orig_lines):
        return
    dedup_key = (file_path, line, cwe_id)
    if dedup_key in seen:
        return
    seen.add(dedup_key)
    raw = orig_lines[line - 1].strip()
    snippet = _redact_literal_secret(raw) if redact_secret else redact_secret_text(raw)
    snippet = snippet[:_MAX_SNIPPET_CHARS]
    out.append(
        {
            "pattern_id": rule_id,
            "rule_id": rule_id,
            "title": title,
            "title_zh": title_zh,
            "description": description,
            "cwe_id": cwe_id,
            "cwe": cwe_id,
            "severity": severity,
            "category": category,
            "language": language,
            "confidence": confidence,
            "file_path": file_path,
            "line": line,
            "snippet": snippet,
            "evidence": snippet,
            "remediation": remediation,
            "engine": "semantic",
        }
    )


def _scan_jwt(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    # 1. alg: none / algorithms=["none"] / SigningMethodNone
    for m in _JWT_ALG_NONE_RE.finditer(clean):
        lineno = _line_of_offset(clean, m.start())
        line_txt = clean_lines[lineno - 1]
        if _ALG_NONE_REJECT_RE.search(line_txt) and "SigningMethodNone" not in m.group(0):
            continue
        _emit(
            out,
            seen,
            rule_id="sem-jwt-alg-none",
            title="JWT accepts unsigned 'none' algorithm",
            title_zh="JWT 允许未签名 none 算法绕过认证",
            description=(
                "JWT configuration permits the unsigned 'none' algorithm, allowing attackers "
                "to forge arbitrary claims without a signing key."
            ),
            cwe_id="CWE-347",
            severity="critical",
            category="auth",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation=(
                "Reject alg='none' explicitly and pin verification to an allowlist of strong "
                "signing algorithms (e.g. RS256, ES256)."
            ),
        )

    # 2. Signature verification disabled / unverified parsing
    for m in re.finditer(
        r"""verify_signature["']?\s*[:=]\s*False\b|\bjwt\.decode\s*\([^;\n]*\bverify\s*=\s*False\b|\bignoreExpiration\s*:\s*true\b""",
        clean,
    ):
        lineno = _line_of_offset(clean, m.start())
        _emit(
            out,
            seen,
            rule_id="sem-jwt-verify-disabled",
            title="JWT signature or expiration verification disabled",
            title_zh="JWT 签名或过期校验被禁用",
            description=(
                "JWT decoding disables signature or expiration verification, allowing forged "
                "or expired tokens to be accepted."
            ),
            cwe_id="CWE-347",
            severity="critical",
            category="auth",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation=(
                "Keep verify_signature and expiration checks enabled and verify tokens with an "
                "explicit algorithm allowlist."
            ),
        )

    for m in re.finditer(r"\b(?:ParseUnverified|parseClaimsJwt)\s*\(", clean):
        lineno = _line_of_offset(clean, m.start())
        ws, we = _find_enclosing_window(clean_lines, lineno, lang, max_before=5, max_after=20)
        window = "\n".join(clean_lines[ws:we])
        if "ParseUnverified" in m.group(0) and re.search(
            r"\bjwt\.WithValidMethods\b|\b\w+\.Method\.\(\*jwt\.SigningMethod(?:RSA|ECDSA|Ed25519)\)",
            window,
        ):
            continue
        _emit(
            out,
            seen,
            rule_id="sem-jwt-verify-disabled",
            title="JWT parsed without signature verification",
            title_zh="JWT 未验签解析声明",
            description=(
                f"{m.group(0).rstrip('(')} parses JWT claims without verifying the cryptographic "
                "signature."
            ),
            cwe_id="CWE-347",
            severity="critical",
            category="auth",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation=(
                "Use verified parsing APIs (e.g. parseClaimsJws in JJWT, jwt.ParseWithClaims "
                "with jwt.WithValidMethods in Go)."
            ),
        )

    if lang in {"javascript", "typescript"}:
        for m in re.finditer(r"\bjwt\.decode\s*\(", clean):
            lineno = _line_of_offset(clean, m.start())
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            ws, we = _find_enclosing_window(clean_lines, lineno, lang, max_before=10, max_after=20)
            window = "\n".join(clean_lines[ws:we])
            if re.search(r"\bcomplete\s*:\s*true\b", args_str) and re.search(
                r"\bjwt\.verify\s*\(", window
            ):
                continue
            _emit(
                out,
                seen,
                rule_id="sem-jwt-verify-disabled",
                title="JS/TS jwt.decode() used without jwt.verify()",
                title_zh="JS/TS 使用 jwt.decode() 而未调用 jwt.verify() 验签",
                description=(
                    "jwt.decode() only Base64-decodes token claims without verifying the signature "
                    "and no jwt.verify() call appears in the enclosing function."
                ),
                cwe_id="CWE-347",
                severity="critical",
                category="auth",
                language=lang,
                confidence="medium",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation=(
                    "Replace jwt.decode() with jwt.verify(token, key, { algorithms: ['RS256'] }) "
                    "for any trust decision."
                ),
            )

    # 3. RS256 -> HS256 algorithm confusion & hardcoded weak secrets
    for m in _JWT_CALL_SECRET_RE.finditer(clean):
        lineno = _line_of_offset(clean, m.start())
        args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
        args = _split_top_level_args(args_str)
        call_text = f"{m.group(0)}{args_str})"
        if len(args) >= 2:
            key_arg = args[1]
            # Public key passed with HS* or without explicit algorithm allowlist
            if _PUBLIC_KEY_VAR_RE.search(key_arg) and not _SAFE_ASYM_ALG_RE.search(call_text):
                if _HS_ALG_RE.search(call_text) or not re.search(
                    r"\balgorithms?\b", call_text
                ):
                    _emit(
                        out,
                        seen,
                        rule_id="sem-jwt-alg-confusion",
                        title="JWT RS256/HS256 algorithm confusion risk",
                        title_zh="JWT 公钥传入对称算法或缺少算法白名单（算法混淆）",
                        description=(
                            "A public key is passed to JWT verification/signing with an HMAC "
                            "algorithm or without an explicit asymmetric algorithm allowlist."
                        ),
                        cwe_id="CWE-347",
                        severity="critical",
                        category="auth",
                        language=lang,
                        confidence="high",
                        file_path=file_path,
                        line=lineno,
                        orig_lines=orig_lines,
                        remediation=(
                            "Pin verification explicitly to the expected asymmetric algorithm "
                            "(e.g. algorithms=['RS256']) and never accept HS* with a public key."
                        ),
                    )
            # Hardcoded literal secret directly in jwt.encode/decode/sign/verify
            if (
                _is_static_literal_expr(key_arg, lang)
                and not re.search(r"BEGIN\s+(?:RSA\s+)?PUBLIC\s+KEY", key_arg)
                and len(key_arg.strip("\"'` ")) >= 3
            ):
                _emit(
                    out,
                    seen,
                    rule_id="sem-jwt-hardcoded-secret",
                    title="Hardcoded JWT signing or verification secret",
                    title_zh="JWT 使用硬编码密钥签名或验签",
                    description=(
                        "A hardcoded literal secret is passed directly to a JWT signing or "
                        "verification call, enabling token forgery."
                    ),
                    cwe_id="CWE-798",
                    severity="critical",
                    category="auth",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation=(
                        "Load high-entropy JWT signing secrets from a secrets manager or "
                        "environment variable and fail closed if unset."
                    ),
                    redact_secret=True,
                )

    for m in _JWT_SECRET_ASSIGN_RE.finditer(clean):
        lit = (m.group("lit1") or m.group("lit2") or m.group("lit3") or "").strip("\"'")
        if len(lit) < 3 or lit.lower() in {"changeme_disabled"}:
            continue
        lineno = _line_of_offset(clean, m.start())
        _emit(
            out,
            seen,
            rule_id="sem-jwt-hardcoded-secret",
            title="Hardcoded or fallback weak JWT secret",
            title_zh="JWT 密钥存在硬编码或默认回退值",
            description=(
                "A JWT secret variable is assigned a hardcoded literal or fallback default value."
            ),
            cwe_id="CWE-798",
            severity="high",
            category="auth",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation=(
                "Remove hardcoded JWT secret fallbacks and fail startup when the secret env var "
                "is missing or too short."
            ),
            redact_secret=True,
        )

    if lang == "go":
        for m in re.finditer(r"\bjwt\.Parse(?:WithClaims)?\s*\(", clean):
            lineno = _line_of_offset(clean, m.start())
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            ws, we = _find_enclosing_window(clean_lines, lineno, lang, max_before=10, max_after=25)
            window = args_str + "\n" + "\n".join(clean_lines[ws:we])
            if re.search(
                r"\bjwt\.WithValidMethods\b|\b\w+\.Method\.\(\*jwt\.SigningMethod(?:RSA|ECDSA|Ed25519)\)|"
                r"\bSigningMethod(?:RSA|ECDSA)\b",
                window,
            ):
                continue
            if "func(" in args_str or "func (" in args_str:
                _emit(
                    out,
                    seen,
                    rule_id="sem-jwt-alg-confusion",
                    title="Go JWT keyfunc missing signing algorithm validation",
                    title_zh="Go JWT keyfunc 未校验签名算法",
                    description=(
                        "Go jwt.Parse/ParseWithClaims supplies a key callback without restricting "
                        "accepted signing methods via jwt.WithValidMethods or a token.Method check."
                    ),
                    cwe_id="CWE-347",
                    severity="high",
                    category="auth",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation=(
                        "Pass jwt.WithValidMethods([]string{\"RS256\"}) and assert token.Method "
                        "inside the keyfunc."
                    ),
                )

    # 4. JWT kid header passed into file path or SQL query
    kid_vars: list[tuple[str, int]] = []
    for m in _KID_ASSIGN_RE.finditer(clean):
        var_name = m.group("var")
        if var_name and var_name not in {"if", "return"}:
            kid_vars.append((var_name, _line_of_offset(clean, m.start())))

    for lineno, line_txt in enumerate(clean_lines, start=1):
        inline_kid = bool(_KID_INLINE_RE.search(line_txt))
        active_vars: list[str] = []
        if not inline_kid:
            for var_name, assign_line in kid_vars:
                if assign_line < lineno <= assign_line + 35 and re.search(
                    rf"\b{re.escape(var_name)}\b", line_txt
                ):
                    active_vars.append(var_name)
        if not inline_kid and not active_vars:
            continue

        ws, we = _find_enclosing_window(clean_lines, lineno, lang, max_before=15, max_after=3)
        guard_window = "\n".join(clean_lines[ws:lineno])

        if _PATH_SINK_RE.search(line_txt) and not _PATH_ALLOWLIST_GUARD_RE.search(guard_window):
            _emit(
                out,
                seen,
                rule_id="sem-jwt-kid-path-traversal",
                title="JWT 'kid' header used in filesystem path without allowlist",
                title_zh="JWT kid 头未经白名单校验直接拼接文件路径",
                description=(
                    "Untrusted JWT 'kid' header value reaches a filesystem path operation without "
                    "an allowlist or canonical directory containment check."
                ),
                cwe_id="CWE-22",
                severity="critical",
                category="path_traversal",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation=(
                    "Look up keys strictly from an in-memory map keyed by allowlisted kid values "
                    "instead of constructing file paths from the JWT header."
                ),
            )

        if _SQL_CALL_RE.search(line_txt) and _SQL_VERB_RE.search(line_txt):
            call_m = _SQL_CALL_RE.search(line_txt)
            assert call_m is not None
            args_str, _ = _extract_balanced_parens(line_txt, call_m.end() - 1)
            args = _split_top_level_args(args_str)
            # Parameterized queries pass kid as a separate parameter alongside placeholder
            if len(args) >= 2 and _SQL_PARAM_MARKER_RE.search(args[0]) and all(
                not re.search(rf"\b{re.escape(v)}\b", args[0]) for v in active_vars
            ):
                continue
            if re.search(r"""f["']|`[^`]*\$\{|["']\s*(?:\+|\.|%)|\b(?:fmt\.Sprintf|\.format\s*\()""", args_str):
                _emit(
                    out,
                    seen,
                    rule_id="sem-jwt-kid-sqli",
                    title="JWT 'kid' header interpolated into SQL query",
                    title_zh="JWT kid 头拼接到 SQL 查询中存在注入风险",
                    description=(
                        "Untrusted JWT 'kid' header value is dynamically interpolated into a SQL "
                        "statement instead of bound as a query parameter."
                    ),
                    cwe_id="CWE-89",
                    severity="critical",
                    category="sql_injection",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation=(
                        "Use parameterized queries when looking up signing keys by kid and "
                        "validate kid against an expected format."
                    ),
                )


def _scan_oauth(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    has_oauth_ctx = bool(_OAUTH_CTX_RE.search(clean))
    if not has_oauth_ctx:
        return

    # 1. Missing or unvalidated state in OAuth callback handler
    for lineno, line_txt in enumerate(clean_lines, start=1):
        decl_m = _FUNC_DECL_RE.match(line_txt)
        if not decl_m:
            continue
        func_name = decl_m.group(1) or decl_m.group(2) or ""
        if not _OAUTH_CALLBACK_NAME_RE.search(func_name):
            continue
        ws, we = _find_enclosing_window(clean_lines, lineno, lang, max_before=0, max_after=60)
        body = "\n".join(clean_lines[ws:we])
        if not _OAUTH_EXCHANGE_RE.search(body):
            continue
        if _OAUTH_STATE_VALIDATED_RE.search(body):
            continue
        _emit(
            out,
            seen,
            rule_id="sem-oauth-state-missing",
            title="OAuth2 callback missing or unvalidated 'state' parameter",
            title_zh="OAuth2 回调处理器缺少或未校验 state 防 CSRF 参数",
            description=(
                f"OAuth2 callback '{func_name}' exchanges an authorization code without comparing "
                "the callback 'state' parameter against a stored per-session value."
            ),
            cwe_id="CWE-352",
            severity="high",
            category="auth",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation=(
                "Generate a cryptographically random state value per authorization request, store "
                "it in the user session, and verify it with constant-time comparison on callback."
            ),
        )

    # Authorization URL missing state=
    for m in _OAUTH_AUTH_URL_RE.finditer(clean):
        lineno = _line_of_offset(clean, m.start())
        ctx = "\n".join(clean_lines[max(0, lineno - 1) : min(len(clean_lines), lineno + 3)])
        if re.search(r"""["']state["']\s*:|\bstate=""", ctx):
            continue
        _emit(
            out,
            seen,
            rule_id="sem-oauth-state-missing",
            title="OAuth2 authorization URL omits 'state' parameter",
            title_zh="OAuth2 授权 URL 缺少 state 防 CSRF 参数",
            description=(
                "OAuth2 authorization request with response_type=code omits a CSRF 'state' "
                "parameter."
            ),
            cwe_id="CWE-352",
            severity="high",
            category="auth",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation="Attach a per-session random 'state' parameter and verify it on callback.",
        )

    # 2. Loose redirect_uri prefix/substring check
    for m in _REDIRECT_URI_CHECK_RE.finditer(clean):
        lineno = _line_of_offset(clean, m.start())
        _emit(
            out,
            seen,
            rule_id="sem-oauth-redirect-uri-unsafe",
            title="OAuth2 redirect_uri validated with loose prefix/substring check",
            title_zh="OAuth2 redirect_uri 使用宽松前缀或子串校验可被绕过",
            description=(
                "Validating redirect_uri with startswith/includes/contains allows bypasses such "
                "as https://trusted.example.com.evil.test."
            ),
            cwe_id="CWE-601",
            severity="high",
            category="auth",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation=(
                "Validate redirect_uri by exact match against an allowlist of registered URIs "
                "or parsed exact scheme+origin+path."
            ),
        )

    # 3. Direct redirect(redirect_uri) without allowlist
    for m in _DIRECT_REDIRECT_RE.finditer(clean):
        args_str = m.group("args")
        if not re.search(r"\b(?:redirect_?uri|redirectUri|callback_?url|callbackUrl)\b", args_str):
            continue
        lineno = _line_of_offset(clean, m.start())
        ws, _ = _find_enclosing_window(clean_lines, lineno, lang, max_before=30, max_after=1)
        window = "\n".join(clean_lines[ws:lineno])
        if _REDIRECT_ALLOWLIST_RE.search(window):
            continue
        _emit(
            out,
            seen,
            rule_id="sem-oauth-redirect-uri-unsafe",
            title="OAuth2 redirect uses unvalidated redirect_uri without allowlist",
            title_zh="OAuth2 重定向使用未经白名单校验的 redirect_uri",
            description=(
                "Redirect target comes from redirect_uri without an allowlist check or parsed "
                "origin validation in the enclosing handler."
            ),
            cwe_id="CWE-601",
            severity="high",
            category="auth",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation=(
                "Verify redirect_uri against a strict allowlist of registered origins/URIs "
                "before issuing a redirect."
            ),
        )


def _scan_saml(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    if not _SAML_CONTEXT_RE.search(clean):
        return

    for m in _SAML_DISABLED_RE.finditer(clean):
        lineno = _line_of_offset(clean, m.start())
        _emit(
            out,
            seen,
            rule_id="sem-saml-signature-disabled",
            title="SAML signature verification disabled",
            title_zh="SAML 签名校验被禁用",
            description=(
                "SAML configuration disables assertion/message signature verification, enabling "
                "forged SSO assertions."
            ),
            cwe_id="CWE-347",
            severity="critical",
            category="auth",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation=(
                "Require signed SAML assertions (wantAssertionsSigned=true) and enable strict "
                "signature verification."
            ),
        )

    for m in _SAML_STRICT_FALSE_RE.finditer(clean):
        lineno = _line_of_offset(clean, m.start())
        _emit(
            out,
            seen,
            rule_id="sem-saml-signature-disabled",
            title="SAML strict validation mode disabled",
            title_zh="SAML strict 严格校验模式被关闭",
            description="SAML strict mode is disabled, weakening signature and assertion checks.",
            cwe_id="CWE-347",
            severity="critical",
            category="auth",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation="Set strict=true in production SAML configuration.",
        )

    for m in _SAML_STUB_VALIDATE_RE.finditer(clean):
        lineno = _line_of_offset(clean, m.start())
        _emit(
            out,
            seen,
            rule_id="sem-saml-signature-disabled",
            title="SAML validateSignature unconditionally returns true",
            title_zh="SAML validateSignature 恒返回 true 跳过验签",
            description="SAML signature validation helper unconditionally succeeds.",
            cwe_id="CWE-347",
            severity="critical",
            category="auth",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation="Perform cryptographic XML signature validation using the IdP certificate.",
        )

    # XXE-capable XML parsers in SAML code
    if lang == "python":
        for m in re.finditer(
            r"\b(?:(?:xml\.etree\.)?ElementTree|ET|minidom|xml\.sax)\.(?:fromstring|parse)\s*\("
            r"|\blxml\.etree\.(?:fromstring|parse|XMLParser)\s*\(",
            clean,
        ):
            lineno = _line_of_offset(clean, m.start())
            if "defusedxml" in clean:
                line_txt = clean_lines[lineno - 1]
                if "defusedxml" in line_txt:
                    continue
            if "lxml" in m.group(0):
                ws, we = _find_enclosing_window(clean_lines, lineno, lang, max_before=5, max_after=5)
                if re.search(r"resolve_entities\s*=\s*False", "\n".join(clean_lines[ws:we])):
                    continue
            _emit(
                out,
                seen,
                rule_id="sem-saml-xxe-parser",
                title="XXE-capable XML parser used in SAML handler",
                title_zh="SAML 代码使用未禁用外部实体的 XML 解析器 (XXE)",
                description=(
                    "Standard XML parser processes SAML XML without disabling DTDs/external "
                    "entities (use defusedxml or lxml with resolve_entities=False)."
                ),
                cwe_id="CWE-611",
                severity="critical",
                category="xxe",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation=(
                    "Use defusedxml.ElementTree/lxml or configure resolve_entities=False, "
                    "no_network=True, and dtd_validation=False."
                ),
            )
    elif lang in {"java", "kotlin"}:
        for m in re.finditer(
            r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory)"
            r"\.newInstance\s*\(",
            clean,
        ):
            lineno = _line_of_offset(clean, m.start())
            ws, we = _find_enclosing_window(clean_lines, lineno, lang, max_before=2, max_after=25)
            window = "\n".join(clean_lines[ws:we])
            if re.search(
                r"disallow-doctype-decl|SUPPORT_DTD|IS_SUPPORTING_EXTERNAL_ENTITIES", window
            ):
                continue
            _emit(
                out,
                seen,
                rule_id="sem-saml-xxe-parser",
                title="Java XML factory in SAML code lacks DTD/XXE hardening",
                title_zh="SAML Java XML 解析工厂未禁用 DTD/外部实体 (XXE)",
                description=(
                    "XML parser factory in SAML code does not disable doctype declarations or "
                    "external entities."
                ),
                cwe_id="CWE-611",
                severity="critical",
                category="xxe",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation=(
                    "Set http://apache.org/xml/features/disallow-doctype-decl=true and disable "
                    "external-general-entities / external-parameter-entities."
                ),
            )
    elif lang in {"javascript", "typescript"}:
        for m in re.finditer(r"\b(?:noent|dtdload)\s*:\s*true\b", clean):
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-saml-xxe-parser",
                title="XML entity/DTD expansion enabled in SAML code",
                title_zh="SAML XML 解析启用外部实体或 DTD 加载 (XXE)",
                description="XML parser enables external entity substitution (noent/dtdload=true).",
                cwe_id="CWE-611",
                severity="critical",
                category="xxe",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Set noent: false and dtdload: false when parsing SAML XML.",
            )
    elif lang == "php":
        for m in re.finditer(r"\b(?:LIBXML_NOENT|LIBXML_DTDLOAD)\b", clean):
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-saml-xxe-parser",
                title="PHP SAML XML parser enables external entities/DTD",
                title_zh="PHP SAML XML 解析启用 LIBXML_NOENT/DTDLOAD (XXE)",
                description="PHP libxml flags enable external entity or DTD resolution in SAML.",
                cwe_id="CWE-611",
                severity="critical",
                category="xxe",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Remove LIBXML_NOENT and LIBXML_DTDLOAD flags when parsing SAML XML.",
            )


def _scan_weak_random_tokens(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    pattern: re.Pattern[str] | None = None
    if lang == "go":
        aliases = [
            alias if (alias := m.group("alias")) and alias != "import" else "rand"
            for m in _GO_MATH_RAND_IMPORT_RE.finditer(clean)
        ]
        if not aliases:
            return
        alias_alt = "|".join(re.escape(a) for a in dict.fromkeys(aliases))
        pattern = re.compile(
            rf"\b(?:{alias_alt})\.(?:Int|Intn|Int63|Int63n|Uint64|Read|Float64|Perm)\s*\("
        )
    else:
        pattern = _WEAK_RANDOM_PATTERNS.get(lang)
    if pattern is None:
        return

    for m in pattern.finditer(clean):
        lineno = _line_of_offset(clean, m.start())
        line_txt = clean_lines[lineno - 1]
        if _CSPRNG_SAFE_RE.search(line_txt):
            continue
        ctx_start = max(0, lineno - 3)
        ctx_end = min(len(clean_lines), lineno + 2)
        context_lines = [
            ln
            for idx, ln in enumerate(clean_lines[ctx_start:ctx_end], start=ctx_start + 1)
            if idx == lineno or not _CSPRNG_SAFE_RE.search(ln)
        ]
        ws, _ = _find_enclosing_window(clean_lines, lineno, lang, max_before=20, max_after=0)
        func_header = clean_lines[ws] if ws < len(clean_lines) else ""
        # Split camelCase and snake_case so reset_token / makeOtp match word boundaries.
        ctx_words = re.sub(
            r"([a-z0-9])([A-Z])",
            r"\1 \2",
            "\n".join((*context_lines, func_header)),
        ).replace("_", " ")
        if not _AUTH_TOKEN_CTX_RE.search(ctx_words):
            continue
        _emit(
            out,
            seen,
            rule_id="sem-weak-auth-token-random",
            title="Weak PRNG used to generate auth/reset token or OTP",
            title_zh="使用非密码学安全随机数生成认证/重置令牌或验证码",
            description=(
                "A predictable non-cryptographic PRNG is used in a password-reset, OTP, invite, "
                "or authentication token generation context."
            ),
            cwe_id="CWE-330",
            severity="high",
            category="crypto",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation=(
                "Use a CSPRNG: secrets.token_urlsafe / secrets.choice (Python), "
                "crypto.randomBytes (Node.js), crypto/rand (Go), SecureRandom (Java), "
                "random_bytes / random_int (PHP)."
            ),
        )


def _scan_multi_tenant(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    if not _TENANT_CONTEXT_RE.search(clean):
        return

    def _is_scoped(lineno: int, stmt_text: str, *, include_prev: bool = False) -> bool:
        if _TENANT_SCOPE_FILTER_RE.search(stmt_text):
            return True
        if include_prev and lineno >= 2:
            prev_txt = "\n".join(clean_lines[max(0, lineno - 3) : lineno - 1])
            if _TENANT_SCOPE_FILTER_RE.search(prev_txt):
                return True
        post_txt = "\n".join(clean_lines[lineno : min(len(clean_lines), lineno + 6)])
        return bool(_POST_FETCH_TENANT_CHECK_RE.search(post_txt))

    def _flag_tenant(lineno: int, desc: str) -> None:
        _emit(
            out,
            seen,
            rule_id="sem-missing-tenant-scope",
            title="Database query in multi-tenant file missing tenant/org scope",
            title_zh="多租户上下文中的数据库查询缺少租户/组织隔离条件",
            description=desc,
            cwe_id="CWE-639",
            severity="high",
            category="authz",
            language=lang,
            confidence="medium",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation=(
                "Include tenant_id/org_id/owner_id from the authenticated session directly in the "
                "query predicate (or enforce an ownership check before returning/mutating)."
            ),
        )

    if lang == "python":
        for m in re.finditer(
            r"\b(?P<model>[A-Za-z_]\w*)\.objects\.(?:get|filter)\s*\(", clean
        ):
            model = m.group("model")
            if _TENANT_SELF_MODEL_RE.match(model):
                continue
            lineno = _line_of_offset(clean, m.start())
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            if not re.search(r"\b(?:id|pk)\s*=", args_str):
                continue
            tail = "\n".join(clean_lines[lineno - 1 : min(len(clean_lines), lineno + 2)])
            if _is_scoped(lineno, args_str + " " + tail):
                continue
            _flag_tenant(
                lineno,
                f"ORM lookup on '{model}' filters by id/pk without tenant/org/owner scoping.",
            )
        for m in re.finditer(
            r"\bsession\.query\s*\(\s*(?P<model>[A-Za-z_]\w*)\s*\)\s*\.filter(?:_by)?\s*\(",
            clean,
        ):
            model = m.group("model")
            if _TENANT_SELF_MODEL_RE.match(model):
                continue
            lineno = _line_of_offset(clean, m.start())
            args_str, close_idx = _extract_balanced_parens(clean, m.end() - 1)
            if not re.search(r"\bid\b", args_str):
                continue
            chain = clean[close_idx : min(len(clean), close_idx + 120)].split("\n", 2)[0]
            if _is_scoped(lineno, args_str + " " + chain):
                continue
            _flag_tenant(
                lineno,
                f"SQLAlchemy query on '{model}' filters by id without tenant/org/owner scoping.",
            )

    elif lang in {"javascript", "typescript"}:
        for m in re.finditer(
            r"\b(?P<model>[A-Za-z_]\w*)\.(?:findById|findByIdAndUpdate|findByIdAndDelete|findByIdAndRemove)\s*\(",
            clean,
        ):
            model = m.group("model")
            if _TENANT_SELF_MODEL_RE.match(model):
                continue
            lineno = _line_of_offset(clean, m.start())
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            if _is_scoped(lineno, args_str):
                continue
            _flag_tenant(
                lineno,
                f"{model}.{m.group(0).split('.')[-1].rstrip('(')}() queries by ID alone in a "
                "multi-tenant file without tenant/org/owner scoping.",
            )
        for m in re.finditer(
            r"\b(?P<model>[A-Za-z_]\w*)\.(?:update|delete|destroy|findUnique)\s*\(",
            clean,
        ):
            model = m.group("model")
            if _TENANT_SELF_MODEL_RE.match(model):
                continue
            lineno = _line_of_offset(clean, m.start())
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            if not re.search(r"\bwhere\s*:\s*\{[^}]*\bid\b", args_str):
                continue
            if _is_scoped(lineno, args_str):
                continue
            _flag_tenant(
                lineno,
                f"{model} query scopes 'where' by id without tenant/org/owner isolation.",
            )

    elif lang in {"java", "kotlin"}:
        for m in re.finditer(
            r"\b(?P<repo>[A-Za-z_]\w*(?:Repository|Repo))\.(?:findById|deleteById)\s*\(",
            clean,
        ):
            repo = m.group("repo")
            base_name = re.sub(r"(?:Repository|Repo)$", "", repo)
            if _TENANT_SELF_MODEL_RE.match(base_name):
                continue
            lineno = _line_of_offset(clean, m.start())
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            if _is_scoped(lineno, args_str):
                continue
            _flag_tenant(
                lineno,
                f"{repo} invokes findById/deleteById in a multi-tenant file without tenant/org "
                "scoping.",
            )

    elif lang == "go":
        for m in re.finditer(r"""\b(?:db|tx)\.Where\s*\(\s*["']\s*id\s*=""", clean):
            lineno = _line_of_offset(clean, m.start())
            stmt = "\n".join(clean_lines[max(0, lineno - 1) : min(len(clean_lines), lineno + 2)])
            if _is_scoped(lineno, stmt, include_prev=True):
                continue
            _flag_tenant(
                lineno,
                "GORM query filters by id without tenant_id/org_id/owner_id scoping.",
            )

    # Raw SQL UPDATE/DELETE/SELECT ... WHERE id = ... across all languages
    for m in _RAW_SQL_SCOPED_TARGET_RE.finditer(clean):
        table = m.group(1)
        if _TENANT_SELF_MODEL_RE.match(table):
            continue
        where_clause = m.group("where")
        if not re.search(r"\bid\s*=", where_clause, re.IGNORECASE):
            continue
        lineno = _line_of_offset(clean, m.start())
        if _is_scoped(lineno, where_clause):
            continue
        _flag_tenant(
            lineno,
            f"Raw SQL on table '{table}' filters by id without tenant_id/org_id/owner_id scope.",
        )


def _scan_mass_assignment(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    if lang in {"java", "kotlin"}:
        # 1. BeanUtils.copyProperties(src, dst) without ignoreProperties covering sensitive fields
        for m in re.finditer(r"\bBeanUtils\.copyProperties\s*\(", clean):
            lineno = _line_of_offset(clean, m.start())
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            args = _split_top_level_args(args_str)
            if len(args) >= 3 and _SENSITIVE_FIELD_RE.search(",".join(args[2:])):
                continue
            _emit(
                out,
                seen,
                rule_id="sem-mass-assignment-spring",
                title="BeanUtils.copyProperties may mass-assign sensitive fields",
                title_zh="BeanUtils.copyProperties 未排除敏感字段存在批量赋值风险",
                description=(
                    "BeanUtils.copyProperties copies matching properties indiscriminately without "
                    "ignoring privileged fields such as role, admin flags, or tenantId."
                ),
                cwe_id="CWE-915",
                severity="high",
                category="mass_assignment",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation=(
                    "Copy only explicitly allowlisted fields from the DTO to the entity instead of "
                    "using BeanUtils.copyProperties."
                ),
            )

        # 2. @RequestBody directly binding JPA @Entity class
        entity_classes = set(_ENTITY_CLASS_RE.findall(clean))
        for m in re.finditer(r"@RequestBody\s+(?:@\w+(?:\([^)]*\))?\s+)*([A-Za-z_]\w*)\s+\w+", clean):
            param_type = m.group(1)
            if _DTO_SUFFIX_RE.search(param_type):
                continue
            if param_type not in entity_classes and not param_type.endswith("Entity"):
                continue
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-mass-assignment-spring",
                title="Spring @RequestBody binds directly to JPA @Entity",
                title_zh="Spring @RequestBody 直接绑定 JPA @Entity 实体存在批量赋值风险",
                description=(
                    f"Controller parameter binds untrusted JSON directly to entity '{param_type}' "
                    "instead of an allowlisted request DTO."
                ),
                cwe_id="CWE-915",
                severity="high",
                category="mass_assignment",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation=(
                    "Accept a dedicated request DTO containing only user-editable fields and map "
                    "them explicitly onto the entity."
                ),
            )

        # 3. @ModelAttribute without InitBinder allowedFields
        if not re.search(r"\bsetAllowedFields\s*\(", clean):
            for m in re.finditer(r"@ModelAttribute\b", clean):
                lineno = _line_of_offset(clean, m.start())
                _emit(
                    out,
                    seen,
                    rule_id="sem-mass-assignment-spring",
                    title="Spring @ModelAttribute lacks setAllowedFields restriction",
                    title_zh="Spring @ModelAttribute 缺少 setAllowedFields 字段白名单限制",
                    description=(
                        "@ModelAttribute binds request parameters directly without an "
                        "@InitBinder calling WebDataBinder.setAllowedFields()."
                    ),
                    cwe_id="CWE-915",
                    severity="high",
                    category="mass_assignment",
                    language=lang,
                    confidence="medium",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation=(
                        "Bind to a dedicated form DTO or configure binder.setAllowedFields(...) "
                        "inside an @InitBinder method."
                    ),
                )

    elif lang == "python":
        if re.search(r"\b(?:ModelSerializer|HyperlinkedModelSerializer|serializers\.)", clean):
            for m in _DRF_ALL_FIELDS_RE.finditer(clean):
                lineno = _line_of_offset(clean, m.start())
                meta_window = "\n".join(
                    clean_lines[max(0, lineno - 3) : min(len(clean_lines), lineno + 6)]
                )
                ro_m = re.search(r"\bread_only_fields\s*=\s*[\[(]([^\]\)]*)[\])]", meta_window)
                if ro_m and _SENSITIVE_FIELD_RE.search(ro_m.group(1)):
                    continue
                _emit(
                    out,
                    seen,
                    rule_id="sem-mass-assignment-drf",
                    title="DRF Serializer exposes fields = '__all__' (mass assignment)",
                    title_zh="DRF Serializer 使用 fields = '__all__' 存在批量赋值风险",
                    description=(
                        "Using fields = '__all__' without protecting sensitive fields in "
                        "read_only_fields lets clients overwrite privileged model attributes."
                    ),
                    cwe_id="CWE-915",
                    severity="high",
                    category="mass_assignment",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation=(
                        "Declare an explicit allowlist in Meta.fields or mark privileged fields "
                        "in Meta.read_only_fields."
                    ),
                )

    elif lang in {"javascript", "typescript"}:
        has_sensitive_ctx = bool(_SENSITIVE_FIELD_RE.search(clean))
        for m in _JS_MASS_ASSIGN_RE.finditer(clean):
            lineno = _line_of_offset(clean, m.start())
            line_txt = clean_lines[lineno - 1]
            model_or_target = m.group("model") or m.group("target") or m.group("spread_target") or ""
            is_model_call = bool(m.group("model"))
            if is_model_call:
                args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
                if not re.search(r"\breq\.body\b", args_str):
                    continue
                if re.search(r"\b(?:pick|_\.pick)\s*\(", args_str):
                    continue
                if not (has_sensitive_ctx or _SENSITIVE_MODEL_RE.search(model_or_target)):
                    continue
            else:
                if re.search(r"\b(?:pick|_\.pick)\s*\(", line_txt):
                    continue
                if not (
                    has_sensitive_ctx
                    or _SENSITIVE_MODEL_RE.search(model_or_target)
                    or re.search(
                        r"\.(?:user|account|member|profile|tenant|organization|wallet|subscription)\.",
                        line_txt,
                        re.IGNORECASE,
                    )
                ):
                    continue
            _emit(
                out,
                seen,
                rule_id="sem-mass-assignment-js",
                title="Unfiltered req.body mass assignment into model or user object",
                title_zh="未经字段白名单过滤直接将 req.body 批量赋值给模型或用户对象",
                description=(
                    "Request body properties are passed directly into create/update/Object.assign/"
                    "object spread where privileged fields (e.g. role, isAdmin, balance, tenant_id) "
                    "can be overwritten."
                ),
                cwe_id="CWE-915",
                severity="high",
                category="mass_assignment",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation=(
                    "Destructure or pick only explicitly allowlisted editable fields from req.body "
                    "before creating or updating records."
                ),
            )


def _scan_deser_and_templates(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    if lang in {"java", "kotlin"}:
        # Jackson enableDefaultTyping / activateDefaultTyping
        for m in re.finditer(r"\b(?:enableDefaultTyping|activateDefaultTyping)\s*\(", clean):
            lineno = _line_of_offset(clean, m.start())
            if "activateDefaultTyping" in m.group(0):
                args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
                ws, _ = _find_enclosing_window(clean_lines, lineno, lang, max_before=15, max_after=1)
                window = args_str + "\n" + "\n".join(clean_lines[ws:lineno])
                unsafe_ptv = bool(
                    re.search(r"LaissezFaireSubTypeValidator|allowIfBaseType\s*\(\s*Object\.class", window)
                )
                safe_ptv = bool(
                    re.search(
                        r"BasicPolymorphicTypeValidator|allowIfSubType\s*\(\s*[\"']",
                        window,
                    )
                )
                if safe_ptv and not unsafe_ptv:
                    continue
            _emit(
                out,
                seen,
                rule_id="sem-java-jackson-default-typing",
                title="Jackson unsafe polymorphic default typing enabled",
                title_zh="Jackson 启用不安全的默认多态类型反序列化",
                description=(
                    "ObjectMapper enables default typing without a restrictive "
                    "BasicPolymorphicTypeValidator allowlist, enabling gadget-chain RCE."
                ),
                cwe_id="CWE-502",
                severity="critical",
                category="deserialization",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation=(
                    "Disable default typing or restrict subtypes strictly with "
                    "BasicPolymorphicTypeValidator allowIfSubType on trusted DTO packages."
                ),
            )

        for rule_id, title, title_zh, cwe_id, severity, category, rx in _JAVA_DESER_RULES:
            for m in rx.finditer(clean):
                lineno = _line_of_offset(clean, m.start())
                _emit(
                    out,
                    seen,
                    rule_id=rule_id,
                    title=title,
                    title_zh=title_zh,
                    description=title,
                    cwe_id=cwe_id,
                    severity=severity,
                    category=category,
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation=(
                        "Use explicit type allowlists (@JsonSubTypes with Id.NAME or Fastjson "
                        "safeMode=true / Fastjson2)."
                    ),
                )

        # Fastjson JSON.parseObject / JSON.parse without safeMode
        is_fastjson2_only = "com.alibaba.fastjson2." in clean and "com.alibaba.fastjson." not in clean
        if not is_fastjson2_only and not _FASTJSON_SAFE_RE.search(clean):
            for m in re.finditer(r"\bJSON\.parse(?:Object|Array)?\s*\(", clean):
                args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
                args = _split_top_level_args(args_str)
                if args and _is_static_literal_expr(args[0], lang):
                    continue
                lineno = _line_of_offset(clean, m.start())
                _emit(
                    out,
                    seen,
                    rule_id="sem-java-fastjson-autotype",
                    title="Fastjson JSON.parse/parseObject without safeMode",
                    title_zh="Fastjson parseObject/parse 未开启 safeMode 存在反序列化风险",
                    description=(
                        "Fastjson deserialization is invoked without safeMode=true, "
                        "autoTypeSupport=false, or DisableSpecialKeyDetect."
                    ),
                    cwe_id="CWE-502",
                    severity="high",
                    category="deserialization",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation=(
                        "Enable ParserConfig.getGlobalInstance().setSafeMode(true) or migrate to "
                        "Jackson / Fastjson2 without SupportAutoType."
                    ),
                )

        # SpEL parseExpression without SimpleEvaluationContext
        if re.search(r"\b(?:SpelExpressionParser|ExpressionParser)\b", clean):
            for m in re.finditer(r"\.parseExpression\s*\(", clean):
                args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
                args = _split_top_level_args(args_str)
                if args and _is_static_literal_expr(args[0], lang):
                    continue
                lineno = _line_of_offset(clean, m.start())
                ws, we = _find_enclosing_window(clean_lines, lineno, lang, max_before=10, max_after=15)
                window = "\n".join(clean_lines[ws:we])
                if "SimpleEvaluationContext" in window and "StandardEvaluationContext" not in window:
                    continue
                _emit(
                    out,
                    seen,
                    rule_id="sem-java-spel-injection",
                    title="SpEL expression parsed without SimpleEvaluationContext",
                    title_zh="SpEL 动态表达式未使用 SimpleEvaluationContext 存在 RCE 风险",
                    description=(
                        "SpelExpressionParser evaluates a dynamic expression without restricting "
                        "execution to SimpleEvaluationContext."
                    ),
                    cwe_id="CWE-917",
                    severity="critical",
                    category="expression_injection",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation=(
                        "Never pass untrusted input to SpEL; if required, evaluate against "
                        "SimpleEvaluationContext.forReadOnlyDataBinding()."
                    ),
                )

        for rule_id, title, title_zh, rx in (
            (
                "sem-java-ognl-injection",
                "OGNL dynamic expression evaluation (RCE risk)",
                "OGNL 动态表达式求值存在远程代码执行风险",
                _OGNL_SINK_RE,
            ),
            (
                "sem-java-mvel-injection",
                "MVEL dynamic expression evaluation (RCE risk)",
                "MVEL 动态表达式求值存在远程代码执行风险",
                _MVEL_SINK_RE,
            ),
        ):
            for m in rx.finditer(clean):
                args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
                args = _split_top_level_args(args_str)
                if args and _is_static_literal_expr(args[0], lang):
                    continue
                lineno = _line_of_offset(clean, m.start())
                _emit(
                    out,
                    seen,
                    rule_id=rule_id,
                    title=title,
                    title_zh=title_zh,
                    description=title,
                    cwe_id="CWE-917",
                    severity="critical",
                    category="expression_injection",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation=(
                        "Avoid evaluating dynamic OGNL/MVEL expressions from external input; use "
                        "a restricted data-only expression language or explicit allowlist."
                    ),
                )

        # FreeMarker Template(StringReader) & missing safer resolver
        if _FREEMARKER_CONTEXT_RE.search(clean) and not _FREEMARKER_SAFE_RESOLVER_RE.search(clean):
            found_dynamic_tpl = False
            for m in re.finditer(r"\bnew\s+Template\s*\(", clean):
                args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
                sr_m = re.search(r"\bnew\s+StringReader\s*\(", args_str)
                if not sr_m:
                    continue
                sr_args, _ = _extract_balanced_parens(args_str, sr_m.end() - 1)
                if _is_static_literal_expr(sr_args, lang):
                    continue
                found_dynamic_tpl = True
                lineno = _line_of_offset(clean, m.start())
                _emit(
                    out,
                    seen,
                    rule_id="sem-freemarker-ssti",
                    title="FreeMarker compiles dynamic StringReader template without safe resolver",
                    title_zh="FreeMarker 使用 StringReader 编译动态模板且缺少安全解析器 (SSTI)",
                    description=(
                        "FreeMarker builds a template from a dynamic StringReader without "
                        "configuring TemplateClassResolver.SAFER_RESOLVER or "
                        "ALLOWS_NOTHING_RESOLVER."
                    ),
                    cwe_id="CWE-1336",
                    severity="critical",
                    category="ssti",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation=(
                        "Avoid compiling untrusted strings as FreeMarker templates and set "
                        "cfg.setNewBuiltinClassResolver(TemplateClassResolver.ALLOWS_NOTHING_RESOLVER)."
                    ),
                )
            if not found_dynamic_tpl and re.search(r"\bfreemarker\b", clean):
                for m in re.finditer(r"\bnew\s+Configuration\s*\(", clean):
                    lineno = _line_of_offset(clean, m.start())
                    _emit(
                        out,
                        seen,
                        rule_id="sem-freemarker-resolver-missing",
                        title="FreeMarker Configuration missing SAFER/ALLOWS_NOTHING class resolver",
                        title_zh="FreeMarker Configuration 未配置 SAFER_RESOLVER/ALLOWS_NOTHING_RESOLVER",
                        description=(
                            "FreeMarker Configuration does not restrict the ?new built-in with "
                            "TemplateClassResolver.SAFER_RESOLVER or ALLOWS_NOTHING_RESOLVER."
                        ),
                        cwe_id="CWE-1336",
                        severity="medium",
                        category="ssti",
                        language=lang,
                        confidence="high",
                        file_path=file_path,
                        line=lineno,
                        orig_lines=orig_lines,
                        remediation=(
                            "Call cfg.setNewBuiltinClassResolver("
                            "TemplateClassResolver.ALLOWS_NOTHING_RESOLVER)."
                        ),
                    )

    elif lang == "python" and _JINJA_CONTEXT_RE.search(clean):
        sandbox_vars = set(
            re.findall(
                r"\b([A-Za-z_]\w*)\s*=\s*(?:jinja2\.sandbox\.)?(?:Immutable)?SandboxedEnvironment\s*\(",
                clean,
            )
        )
        for m in re.finditer(r"\b(?:jinja2\.)?Template\s*\(|\b([A-Za-z_]\w*)\.from_string\s*\(", clean):
            receiver = m.group(1) or ""
            if receiver and receiver in sandbox_vars:
                continue
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            args = _split_top_level_args(args_str)
            if not args or _is_static_literal_expr(args[0], lang):
                continue
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-jinja2-ssti",
                title="Jinja2 renders dynamic template string (SSTI)",
                title_zh="Jinja2 动态编译用户模板字符串存在 SSTI 风险",
                description=(
                    "Jinja2 Template()/from_string() receives a dynamic expression without "
                    "SandboxedEnvironment."
                ),
                cwe_id="CWE-1336",
                severity="critical",
                category="ssti",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation=(
                    "Render static template files with context variables instead of passing "
                    "untrusted input to Template()/from_string(); otherwise use "
                    "jinja2.sandbox.SandboxedEnvironment."
                ),
            )

        for m in re.finditer(r"\bautoescape\s*=\s*False\b", clean):
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-jinja2-autoescape-false",
                title="Jinja2 autoescape disabled",
                title_zh="Jinja2 模板引擎关闭 autoescape 自动转义 (XSS)",
                description="Jinja2 Environment/Template disables automatic HTML escaping.",
                cwe_id="CWE-79",
                severity="high",
                category="xss",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Enable autoescape=True or autoescape=select_autoescape(['html', 'xml']).",
            )

    elif lang in {"javascript", "typescript"}:
        for m in _JS_TPL_SINK_RE.finditer(clean):
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            args = _split_top_level_args(args_str)
            if not args or _is_static_literal_expr(args[0], lang):
                continue
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-js-template-ssti",
                title="JavaScript template engine compiles dynamic template string (SSTI)",
                title_zh="JS/TS 模板引擎编译动态模板字符串存在 SSTI 风险",
                description=(
                    f"{m.group(0).rstrip('(')} compiles a dynamically constructed template string."
                ),
                cwe_id="CWE-1336",
                severity="high",
                category="ssti",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation=(
                    "Pass static template strings/files and supply untrusted values strictly as "
                    "template data variables."
                ),
            )
        if re.search(r"\b(?:nunjucks|swig|twig)\b", clean):
            for m in re.finditer(r"\bautoescape\s*:\s*false\b", clean):
                lineno = _line_of_offset(clean, m.start())
                _emit(
                    out,
                    seen,
                    rule_id="sem-js-template-autoescape-false",
                    title="JavaScript template autoescape disabled",
                    title_zh="JS/TS 模板引擎关闭 autoescape 自动转义 (XSS)",
                    description="Template engine configuration sets autoescape: false.",
                    cwe_id="CWE-79",
                    severity="high",
                    category="xss",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation="Keep autoescape enabled (autoescape: true).",
                )


def scan_semantic_rules(
    file_path: str,
    text: str,
    lang: str,
    *,
    skip_tests: bool = True,
) -> list[dict[str, Any]]:
    """Run high-precision semantic vulnerability rules against a single source file."""
    norm_lang = str(lang or "").lower()
    if norm_lang not in _SEMANTIC_LANGS or not text:
        return []
    if skip_tests and _is_test_path(file_path):
        return []

    clean = _blank_comments(text, norm_lang)
    clean_lines = clean.splitlines()
    orig_lines = text.splitlines()
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()

    _scan_jwt(file_path, clean, clean_lines, orig_lines, norm_lang, out, seen)
    _scan_oauth(file_path, clean, clean_lines, orig_lines, norm_lang, out, seen)
    _scan_saml(file_path, clean, clean_lines, orig_lines, norm_lang, out, seen)
    _scan_weak_random_tokens(file_path, clean, clean_lines, orig_lines, norm_lang, out, seen)
    _scan_multi_tenant(file_path, clean, clean_lines, orig_lines, norm_lang, out, seen)
    _scan_mass_assignment(file_path, clean, clean_lines, orig_lines, norm_lang, out, seen)
    _scan_deser_and_templates(file_path, clean, clean_lines, orig_lines, norm_lang, out, seen)

    return out
