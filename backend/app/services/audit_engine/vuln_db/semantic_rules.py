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
    r"(?:^test_.*\.py$|_test\.(?:py|go)$|\.(?:test|spec)\.(?:[cm]?[jt]sx?)$|Tests?\.(?:java|cs)$)",
    re.IGNORECASE,
)
_SEMANTIC_LANGS: frozenset[str] = frozenset(
    {"python", "javascript", "typescript", "java", "kotlin", "go", "php", "csharp", "rust"}
)
_LANG_ALIASES: dict[str, str] = {"cs": "csharp", "c#": "csharp", "dotnet": "csharp", "rs": "rust"}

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
    r"^\s*(?:(?:export|public|private|protected|internal|static|async|override|virtual|pub|unsafe|fun|def|func|fn|function)\s+)*"
    r"(?:def|async\s+def|function|func|fun|fn)\s+([A-Za-z_]\w*)"
    r"|^\s*(?:public|private|protected|internal)\s+(?:static\s+)?(?:async\s+)?(?:virtual\s+|override\s+)?[\w<>\[\],?\s]+\s+([A-Za-z_]\w*)\s*\("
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
    is_csharp = lang == "csharp"
    is_rust = lang == "rust"
    verbatim = False

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if quote is not None:
            if verbatim:
                if ch == '"' and nxt == '"':
                    i += 2
                    continue
                if ch == '"':
                    quote = None
                    verbatim = False
                i += 1
                continue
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

        if is_csharp and ch == "@" and nxt == '"':
            quote = '"'
            verbatim = True
            triple = False
            i += 2
            continue

        if ch in {"'", '"'}:
            if is_rust and ch == "'":
                # Skip Rust lifetime annotations like 'a / 'static so they don't eat code.
                if i + 2 < n and text[i + 2] == "'":
                    i += 3
                    continue
                if i + 3 < n and text[i + 1] == "\\" and text[i + 3] == "'":
                    i += 4
                    continue
                i += 1
                continue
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
        if lang == "csharp":
            if p.startswith(('$@"', '@$"', '$"')):
                if "{" in p:
                    return False
                p = p.lstrip("$@")
            elif p.startswith('@"'):
                p = p[1:]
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


_CSHARP_SENSITIVE_ACTION_RE = re.compile(
    r"(?:admin|delete|remove|role|permission|grant|promote|privilege|billing|auditlog|manageusers)",
    re.IGNORECASE,
)
_CSHARP_PUBLIC_ACTION_RE = re.compile(
    r"(?:login|signin|signup|register|health|ping|public|token|refresh|logout|callback|forgot|webhook)",
    re.IGNORECASE,
)
_CSHARP_SQL_DYN_RE = re.compile(
    r"""(?:\$[@]?"|@\$"|string\.Format\s*\(|["'][^"']*["']\s*\+|\+\s*["'])"""
)
_CSHARP_SQL_PARAM_RE = re.compile(r"(?:@[A-Za-z_]\w*|\{\d+\})")
_CSHARP_HTML_SAFE_RE = re.compile(
    r"\b(?:HtmlEncoder|WebUtility\.HtmlEncode|HttpUtility\.HtmlEncode|Sanitize\w*)\b"
)
_CSHARP_CERT_CALLBACK_RE = re.compile(
    r"\b(?:ServerCertificateCustomValidationCallback|ServerCertificateValidationCallback)\s*=\s*"
)
_CSHARP_CERT_ALWAYS_TRUE_RE = re.compile(
    r"""(?:=>\s*true\b|=>\s*\{\s*return\s+true\s*;?\s*\}|\breturn\s+true\s*;|DangerousAcceptAnyServerCertificateValidator)"""
)
_CSHARP_CERT_VALIDATED_RE = re.compile(
    r"\b(?:SslPolicyErrors\.None|Thumbprint|GetCertHashString|Verify\s*\(|chain\.Build)\b"
)

_GRAPHQL_CTX_RE = re.compile(
    r"\b(?:ApolloServer|createYoga|strawberry|graphene|GraphQLHTTP|graphql\.NewSchema|"
    r"GraphQL|graphiql|MutationMapping|QueryMapping|resolvers|buildSchema|makeExecutableSchema|"
    r"type\s+Mutation)\b",
    re.IGNORECASE,
)
_GRAPHQL_DEV_GATE_RE = re.compile(
    r"""(?:\bNODE_ENV\b[^,\n]{0,40}(?:production|prod|development|dev)|\bDEBUG\b|\bisDev\b|\bis_dev\b|\bENVIRONMENT\b|\bAPP_ENV\b|\benv\s*==)""",
    re.IGNORECASE,
)
_GRAPHQL_LIMIT_RE = re.compile(
    r"\b(?:depthLimit|depth_limit|maxDepth|max_depth|QueryDepthLimiter|complexityLimit|"
    r"complexity_limit|costLimit|cost_limit|createComplexityLimitRule|QueryComplexity|"
    r"MaxDepth|query_cost|MaxComplexity|DepthLimit|max_query_depth|validation_rules\s*=.*Depth)\b"
)
_GRAPHQL_AUTH_GUARD_RE = re.compile(
    r"\b(?:isAuthenticated|requireAuth|require_auth|current_user|login_required|"
    r"PreAuthorize|Authorized|Authorize|AuthenticationError|Unauthorized|PermissionDenied|"
    r"PermissionError|Forbidden|hasPermission|check_auth|verify_token|get_current_user|"
    r"if\s+not\s+(?:ctx|context|info\.context|user)\b|if\s*\(\s*!(?:ctx|context|user)\b|"
    r"context\.user|ctx\.user|info\.context\.get\(\s*[\"']user)\b",
    re.IGNORECASE,
)
_GRAPHQL_MUTATION_WRITE_RE = re.compile(
    r"\b(?:delete|destroy|remove|update|create|insert|drop|grant|promote|setRole|execute|save|mutate|transfer|refund)\b",
    re.IGNORECASE,
)

_MCP_TOOL_CTX_RE = re.compile(
    r"""(?:\b(?:mcp|server|fastmcp)\.(?:tool|registerTool)\b|@tool\b|\bCallToolRequestSchema\b|\btools/call\b|\bFastMCP\b|\bMcpServer\b)""",
    re.IGNORECASE,
)
_MCP_RESOURCE_CTX_RE = re.compile(
    r"""(?:\b(?:mcp|server|fastmcp)\.(?:resource|registerResource)\b|\bReadResourceRequestSchema\b|\bresources/read\b|\bread_resource\b)""",
    re.IGNORECASE,
)
_AGENT_FETCH_CTX_RE = re.compile(
    r"""(?:\b(?:mcp|server|fastmcp)\.tool\b|@tool\b|\b(?:fetch_url|web_fetch|browse_url|scrape_url|agent_fetch|AgentExecutor)\b)""",
    re.IGNORECASE,
)
_SSRF_GUARD_RE = re.compile(
    r"\b(?:is_private|is_loopback|is_link_local|is_global|is_multicast|is_reserved|"
    r"ipaddress\.ip_address|ALLOWED_HOSTS|allowed_hosts|ALLOWED_DOMAINS|allowed_domains|"
    r"validate_url|validateUrl|ssrf_guard|ssrfGuard|is_safe_url|isSafeUrl|169\.254)\b",
    re.IGNORECASE,
)
_LLM_VAR_NAME_RE = re.compile(
    r"\b(?:llm_output|llm_response|model_output|ai_response|ai_output|generated_code|"
    r"generated_sql|chat_response|assistant_msg|assistant_message|completion_text|"
    r"completion|llm_reply|llm_sql|model_reply|llm_html|generated_html|"
    r"llmOutput|llmResponse|modelOutput|aiResponse|aiOutput|generatedCode|"
    r"generatedSql|chatResponse|assistantMsg|assistantMessage|completionText|llmHtml)\b",
    re.IGNORECASE,
)
_LLM_SOURCE_EXPR_RE = re.compile(
    r"(?:choices\[0\]\.message\.content|response\.choices|content\[0\]\.text|"
    r"chat\.completions\.create|messages\.create|generate_content|"
    r"llm\.(?:invoke|predict|generate|complete)|model\.generate)\b",
    re.IGNORECASE,
)
_LLM_PROMPT_USER_VAR_RE = re.compile(
    r"\b(?:user_input|user_message|user_prompt|user_query|user_text|prompt_input|"
    r"question|query|req\.body|req\.query|request\.json|request\.args|raw_input|"
    r"userInput|userMessage|userPrompt)\b"
)
_LLM_PROMPT_SANITIZE_RE = re.compile(
    r"\b(?:sanitize_prompt|escape_xml|wrap_untrusted|quote_user_input|neutralize_prompt|"
    r"strip_control|delimit_untrusted)\b|<user_data>|<untrusted_input>|<user_input>"
)
_LLM_HTML_SANITIZE_RE = re.compile(
    r"\b(?:DOMPurify\.sanitize|bleach\.clean|nh3\.clean|sanitizeHtml|html\.escape|"
    r"HtmlEncoder|escapeHtml|markupsafe\.escape)\b"
)
_RAG_VECTOR_CALL_RE = re.compile(
    r"\b(?:similarity_search(?:_with_score)?|as_retriever|vector_store\.search|"
    r"qdrant\.search|collection\.query|index\.query|pinecone\w*\.query|"
    r"weaviate\w*\.query|milvus\w*\.search)\s*\("
)
_RAG_FILTER_RE = re.compile(
    r"\b(?:filter|where|metadata_filter|namespace|tenant_id|tenantId|org_id|orgId|workspace_id|workspaceId)\s*[:=]"
)
_UNSAFE_RAW_PTR_GUARD_RE = re.compile(
    r"(?:\.is_null\s*\(\s*\)|ptr::null\w*\s*\(\s*\)|NonNull|\.as_ref\s*\(\s*\)|\.as_mut\s*\(\s*\))"
)
_PROTO_GUARD_RE = re.compile(
    r"""(?:\b__proto__\b|\bconstructor\b|\bprototype\b)[\s\S]{0,80}(?:===|==|!==|!=|\bincludes\b|\bhas\b|\bcontinue\b|\breturn\b|\bthrow\b)|\bObject\.create\s*\(\s*null\s*\)"""
)


def _scan_csharp(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    if lang != "csharp":
        return

    # 1. BinaryFormatter
    for m in re.finditer(r"\bnew\s+(?:System\.Runtime\.Serialization\.Formatters\.Binary\.)?BinaryFormatter\s*\(", clean):
        lineno = _line_of_offset(clean, m.start())
        _emit(
            out,
            seen,
            rule_id="sem-csharp-binary-formatter",
            title="C# BinaryFormatter unsafe deserialization",
            title_zh="C# 使用 BinaryFormatter 不安全反序列化可导致 RCE",
            description="BinaryFormatter can execute arbitrary code when deserializing untrusted input.",
            cwe_id="CWE-502",
            severity="critical",
            category="deserialization",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation="Replace BinaryFormatter with System.Text.Json.JsonSerializer and explicit DTO types.",
        )

    # 2. Legacy unsafe .NET serializers
    for m in re.finditer(
        r"\bnew\s+(?:LosFormatter|NetDataContractSerializer|SoapFormatter|ObjectStateFormatter)\s*\(",
        clean,
    ):
        lineno = _line_of_offset(clean, m.start())
        _emit(
            out,
            seen,
            rule_id="sem-csharp-legacy-deserializer",
            title="C# legacy unsafe polymorphic deserializer used",
            title_zh="C# 使用 LosFormatter/NetDataContractSerializer 等危险反序列化器",
            description=f"{m.group(0).strip()} allows arbitrary type instantiation on untrusted payloads.",
            cwe_id="CWE-502",
            severity="critical",
            category="deserialization",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation="Migrate to System.Text.Json or strongly typed schema-validated serializers.",
        )

    # 3. Newtonsoft TypeNameHandling.All|Auto|Objects|Arrays
    for m in re.finditer(r"\bTypeNameHandling\.(?:All|Auto|Objects|Arrays)\b", clean):
        lineno = _line_of_offset(clean, m.start())
        ws, we = _find_enclosing_window(clean_lines, lineno, lang, max_before=6, max_after=6)
        window = "\n".join(clean_lines[ws:we])
        if "SerializationBinder" in window and "BindToType" in clean:
            continue
        _emit(
            out,
            seen,
            rule_id="sem-csharp-newtonsoft-typename-handling",
            title="Newtonsoft.Json unsafe TypeNameHandling configuration",
            title_zh="Newtonsoft.Json 启用 TypeNameHandling.All/Auto 存在反序列化 RCE 风险",
            description=f"{m.group(0)} enables arbitrary .NET type resolution during JSON deserialization.",
            cwe_id="CWE-502",
            severity="critical",
            category="deserialization",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation="Set TypeNameHandling = TypeNameHandling.None or enforce a strict allowlisting ISerializationBinder.",
        )

    # 4. SqlCommand concat / interpolation
    for m in re.finditer(r"\bnew\s+SqlCommand\s*\(", clean):
        args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
        args = _split_top_level_args(args_str)
        if not args or _is_static_literal_expr(args[0], lang):
            continue
        if _CSHARP_SQL_DYN_RE.search(args[0]) and _SQL_VERB_RE.search(args[0]):
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-csharp-sql-command-injection",
                title="C# SqlCommand builds SQL via interpolation or concatenation",
                title_zh="C# SqlCommand 字符串拼接/插值构造 SQL 存在注入风险",
                description="SqlCommand receives a dynamically formatted SQL string instead of parameterized placeholders.",
                cwe_id="CWE-89",
                severity="critical",
                category="sql_injection",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Use static SQL with @param placeholders and cmd.Parameters.Add(\"@param\", ...).",
            )
    for m in re.finditer(r"\.CommandText\s*=\s*([^;\n]+);", clean):
        rhs = m.group(1).strip()
        if not _is_static_literal_expr(rhs, lang) and _CSHARP_SQL_DYN_RE.search(rhs) and _SQL_VERB_RE.search(rhs):
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-csharp-sql-command-injection",
                title="C# CommandText assigned dynamically constructed SQL",
                title_zh="C# CommandText 动态拼接 SQL 存在注入风险",
                description="CommandText uses string interpolation/concatenation instead of bound SQL parameters.",
                cwe_id="CWE-89",
                severity="critical",
                category="sql_injection",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Use parameterized SQL commands via SqlParameter.",
            )

    # 5. EF Core FromSqlRaw / ExecuteSqlRaw concat / interpolation
    for m in re.finditer(r"\.\s*(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync)\s*\(", clean):
        args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
        args = _split_top_level_args(args_str)
        if not args or _is_static_literal_expr(args[0], lang):
            continue
        if _CSHARP_SQL_DYN_RE.search(args[0]):
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-csharp-ef-fromsqlraw-injection",
                title="EF Core FromSqlRaw/ExecuteSqlRaw interpolates untrusted SQL",
                title_zh="EF Core FromSqlRaw/ExecuteSqlRaw 动态插值存在 SQL 注入风险",
                description="FromSqlRaw/ExecuteSqlRaw builds SQL dynamically rather than binding parameters via FromSqlInterpolated or {0} placeholders.",
                cwe_id="CWE-89",
                severity="critical",
                category="sql_injection",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Use FromSqlInterpolated/FromSql or pass a constant SQL string with positional parameters.",
            )

    # 6. XmlDocument / XmlTextReader XXE
    for m in re.finditer(r"\bnew\s+(XmlDocument|XmlTextReader)\s*(?:\(|(?=\{))", clean):
        cls = m.group(1)
        lineno = _line_of_offset(clean, m.start())
        ws, we = _find_enclosing_window(clean_lines, lineno, lang, max_before=2, max_after=12)
        window = "\n".join(clean_lines[ws:we])
        if cls == "XmlDocument":
            # In modern .NET (4.5.2+ / .NET Core / .NET 5+), XmlDocument.XmlResolver defaults to null.
            # Require explicit non-null resolver assignment rather than flagging unconfigured constructors.
            has_unsafe_resolver = bool(
                re.search(r"\bXmlResolver\s*=\s*(?!null\b)\S", window)
            )
            if not has_unsafe_resolver:
                continue
        else:
            has_prohibit = bool(re.search(r"\bDtdProcessing\s*=\s*DtdProcessing\.Prohibit\b", window))
            has_null_resolver = bool(re.search(r"\bXmlResolver\s*=\s*null\b", window))
            has_parse = bool(re.search(r"\bDtdProcessing\s*=\s*DtdProcessing\.Parse\b", window))
            if has_prohibit and has_null_resolver and not has_parse:
                continue
        _emit(
            out,
            seen,
            rule_id="sem-csharp-xxe-xml-parser",
            title=f"C# {cls} lacks explicit XXE hardening",
            title_zh=f"C# {cls} 未禁用 DTD/外部实体解析 (XXE)",
            description=f"{cls} is constructed without DtdProcessing.Prohibit and XmlResolver = null.",
            cwe_id="CWE-611",
            severity="high",
            category="xxe",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation="Set DtdProcessing = DtdProcessing.Prohibit and XmlResolver = null (prefer XmlReader.Create with hardened XmlReaderSettings).",
        )

    # 7. Process.Start shell injection
    for m in re.finditer(r"\bProcess\.Start\s*\(", clean):
        args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
        args = _split_top_level_args(args_str)
        if not args or _is_static_literal_expr(args_str, lang):
            continue
        is_shell = bool(re.search(r"""(?i)["'](?:cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|bash|sh)["']""", args[0]))
        has_dynamic_arg = len(args) >= 2 and not _is_static_literal_expr(args[1], lang)
        if is_shell and has_dynamic_arg:
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-csharp-process-shell-injection",
                title="C# Process.Start invokes shell with dynamic arguments",
                title_zh="C# Process.Start 调用 shell 并拼接动态参数存在命令注入风险",
                description="Process.Start launches cmd/powershell/sh with dynamic command arguments.",
                cwe_id="CWE-78",
                severity="critical",
                category="command_injection",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Avoid invoking a shell; set UseShellExecute = false and pass fixed executables with ArgumentList.Add().",
            )
    for m in re.finditer(r"\bnew\s+ProcessStartInfo\b", clean):
        lineno = _line_of_offset(clean, m.start())
        ws, we = _find_enclosing_window(clean_lines, lineno, lang, max_before=0, max_after=12)
        window = "\n".join(clean_lines[ws:we])
        if re.search(r"\bUseShellExecute\s*=\s*false\b", window) and re.search(r"\.ArgumentList\.Add\s*\(", window):
            continue
        is_shell = bool(re.search(r"""(?i)\b(?:FileName\s*=|ProcessStartInfo\s*\()\s*["'](?:cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|bash|sh)["']""", window))
        dyn_args = bool(re.search(r"""\bArguments\s*=\s*(?!["'][^"'{}]*["']\s*[;,}])""", window))
        if is_shell and dyn_args:
            _emit(
                out,
                seen,
                rule_id="sem-csharp-process-shell-injection",
                title="C# ProcessStartInfo executes shell with dynamic Arguments",
                title_zh="C# ProcessStartInfo 调用 shell 并使用动态 Arguments 存在命令注入风险",
                description="ProcessStartInfo spawns a shell interpreter with dynamically constructed arguments.",
                cwe_id="CWE-78",
                severity="critical",
                category="command_injection",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Set UseShellExecute = false, invoke the target binary directly, and add arguments via ArgumentList.Add().",
            )

    # 8. Html.Raw XSS
    for m in re.finditer(r"\bHtml\.Raw\s*\(", clean):
        args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
        if not args_str.strip() or _is_static_literal_expr(args_str, lang):
            continue
        if _CSHARP_HTML_SAFE_RE.search(args_str):
            continue
        lineno = _line_of_offset(clean, m.start())
        _emit(
            out,
            seen,
            rule_id="sem-csharp-html-raw-xss",
            title="ASP.NET Html.Raw renders unencoded dynamic content (XSS)",
            title_zh="ASP.NET Html.Raw 输出未编码动态内容存在 XSS 风险",
            description="Html.Raw bypasses Razor HTML encoding on a dynamic expression.",
            cwe_id="CWE-79",
            severity="high",
            category="xss",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation="Render values with default Razor encoding (@Model.Value) or sanitize HTML with an allowlist sanitizer.",
        )

    # 9. ServerCertificateCustomValidationCallback always returning true
    for m in _CSHARP_CERT_CALLBACK_RE.finditer(clean):
        lineno = _line_of_offset(clean, m.start())
        tail = clean[m.end() : min(len(clean), m.end() + 260)]
        stmt = tail.split(";", 1)[0]
        if _CSHARP_CERT_ALWAYS_TRUE_RE.search(stmt) and not _CSHARP_CERT_VALIDATED_RE.search(stmt):
            _emit(
                out,
                seen,
                rule_id="sem-csharp-tls-cert-bypass",
                title="C# TLS certificate validation callback unconditionally returns true",
                title_zh="C# TLS 证书校验回调恒返回 true 绕过证书验证",
                description="Custom certificate validation callback accepts invalid or untrusted TLS certificates.",
                cwe_id="CWE-295",
                severity="high",
                category="tls",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Remove unconditional acceptance and rely on OS trust validation or explicit certificate pinning.",
            )

    # 10. [AllowAnonymous] on sensitive admin/delete/role handlers
    for lineno, line_txt in enumerate(clean_lines, start=1):
        if "[AllowAnonymous]" not in line_txt:
            continue
        lookahead = "\n".join(clean_lines[lineno - 1 : min(len(clean_lines), lineno + 6)])
        m_sig = re.search(
            r"\b(?:public|internal|private|protected)\s+(?:async\s+)?[\w<>\[\],?\s]+\s+([A-Za-z_]\w*)\s*\(|\bclass\s+([A-Za-z_]\w*)",
            lookahead,
        )
        target_name = (m_sig.group(1) or m_sig.group(2)) if m_sig else ""
        if not target_name or _CSHARP_PUBLIC_ACTION_RE.search(target_name):
            continue
        if _CSHARP_SENSITIVE_ACTION_RE.search(target_name):
            _emit(
                out,
                seen,
                rule_id="sem-csharp-allow-anonymous-sensitive",
                title="[AllowAnonymous] applied to sensitive ASP.NET handler",
                title_zh="ASP.NET 敏感管理/删除/角色接口误标 [AllowAnonymous]",
                description=f"Handler '{target_name}' performs a sensitive operation yet bypasses authentication via [AllowAnonymous].",
                cwe_id="CWE-306",
                severity="high",
                category="auth",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Replace [AllowAnonymous] with [Authorize(Roles = ...)] or a strict authorization policy.",
            )


def _scan_graphql(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    if not _GRAPHQL_CTX_RE.search(clean):
        return

    # 1. Introspection enabled in non-dev config
    for m in re.finditer(r"""(?i)\bintrospection\s*[:=]\s*(?:true|True)\b|\bEnableIntrospection\s*\(""", clean):
        lineno = _line_of_offset(clean, m.start())
        ws, we = _find_enclosing_window(clean_lines, lineno, lang, max_before=5, max_after=3)
        window = "\n".join(clean_lines[ws:we])
        if _GRAPHQL_DEV_GATE_RE.search(window):
            continue
        _emit(
            out,
            seen,
            rule_id="sem-graphql-introspection-enabled",
            title="GraphQL introspection enabled unconditionally",
            title_zh="GraphQL 生产配置无条件开启 introspection 内省",
            description="GraphQL schema introspection is enabled without gating on a development environment flag.",
            cwe_id="CWE-200",
            severity="medium",
            category="graphql",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation="Disable GraphQL introspection in production or gate it strictly behind non-production configuration.",
        )

    # 2. Playground / GraphiQL enabled in non-dev config
    for m in re.finditer(
        r"""(?i)\b(?:playground|graphiql)\s*[:=]\s*(?:true|True)\b|\bApolloServerPluginLandingPageLocalDefault\s*\(""",
        clean,
    ):
        lineno = _line_of_offset(clean, m.start())
        ws, we = _find_enclosing_window(clean_lines, lineno, lang, max_before=5, max_after=3)
        window = "\n".join(clean_lines[ws:we])
        if _GRAPHQL_DEV_GATE_RE.search(window):
            continue
        _emit(
            out,
            seen,
            rule_id="sem-graphql-playground-prod",
            title="GraphQL Playground/GraphiQL enabled unconditionally",
            title_zh="GraphQL 生产配置无条件开启 Playground/GraphiQL",
            description="Interactive GraphQL IDE is enabled without checking development mode.",
            cwe_id="CWE-200",
            severity="low",
            category="graphql",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation="Disable Playground/GraphiQL in production environments.",
        )

    # 3. Missing query depth/cost limits on schema/server builder
    if not _GRAPHQL_LIMIT_RE.search(clean):
        for m in re.finditer(
            r"\b(?:new\s+ApolloServer|createYoga|strawberry\.Schema|graphene\.Schema|GraphQLHTTP|graphql\.NewSchema)\s*\(",
            clean,
        ):
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-graphql-missing-depth-limit",
                title="GraphQL server/schema missing query depth or cost limit",
                title_zh="GraphQL 服务/Schema 缺少查询深度或复杂度限制 (DoS)",
                description="GraphQL server or schema builder configures no query depth, cost, or complexity limit rule.",
                cwe_id="CWE-400",
                severity="medium",
                category="graphql",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Add query depth limiting (e.g. depthLimit/QueryDepthLimiter) and cost/complexity limits.",
            )

    # 4. Unauthenticated mutation resolvers
    for lineno, line_txt in enumerate(clean_lines, start=1):
        is_py_mut = lang == "python" and "@strawberry.mutation" in line_txt
        is_java_mut = lang in {"java", "kotlin"} and "@MutationMapping" in line_txt
        is_js_mut = lang in {"javascript", "typescript"} and bool(
            re.search(r"^\s*(?:async\s+)?([a-zA-Z_]\w*)\s*(?::\s*(?:async\s*)?\([^)]*\)\s*=>|\([^)]*\)\s*\{)", line_txt)
        )
        if is_js_mut:
            pre = "\n".join(clean_lines[max(0, lineno - 12) : lineno])
            if not re.search(r"\bMutation\s*:\s*\{", pre):
                is_js_mut = False
        if not (is_py_mut or is_java_mut or is_js_mut):
            continue
        dec_ctx = "\n".join(clean_lines[max(0, lineno - 3) : min(len(clean_lines), lineno + 14)])
        if _GRAPHQL_AUTH_GUARD_RE.search(dec_ctx):
            continue
        if not _GRAPHQL_MUTATION_WRITE_RE.search(dec_ctx):
            continue
        _emit(
            out,
            seen,
            rule_id="sem-graphql-unauthenticated-mutation",
            title="GraphQL mutation resolver lacks authentication/authorization check",
            title_zh="GraphQL Mutation 解析器缺少认证或鉴权校验",
            description="Mutation resolver performs a write/delete operation without verifying authenticated user context.",
            cwe_id="CWE-306",
            severity="high",
            category="graphql",
            language=lang,
            confidence="medium",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation="Enforce authentication and role/ownership checks at the start of every Mutation resolver.",
        )

    # 5. SQL/ORM interpolation inside GraphQL resolvers
    has_resolver_ctx = bool(
        re.search(
            r"(?:@strawberry\.(?:field|mutation)|@QueryMapping|@MutationMapping|\bdef\s+resolve_\w+|\bresolvers\s*[:=])",
            clean,
        )
    )
    if has_resolver_ctx:
        for m in re.finditer(
            r"\b(?:execute|executemany|query|raw|Query|QueryRow|FromSqlRaw)\s*\(",
            clean,
        ):
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            args = _split_top_level_args(args_str)
            if not args or _is_static_literal_expr(args[0], lang):
                continue
            if len(args) >= 2 and _SQL_PARAM_MARKER_RE.search(args[0]) and _is_static_literal_expr(args[0], lang):
                continue
            if re.search(
                r"""(?:f["']|`[^`]*\$\{|\$["']|["']\s*\+|\+\s*["']|\.format\s*\(|fmt\.Sprintf)""",
                args[0],
            ) and _SQL_VERB_RE.search(args[0]):
                lineno = _line_of_offset(clean, m.start())
                _emit(
                    out,
                    seen,
                    rule_id="sem-graphql-resolver-sqli",
                    title="SQL injection inside GraphQL resolver",
                    title_zh="GraphQL 解析器内拼接 SQL 存在注入风险",
                    description="GraphQL resolver interpolates dynamic arguments directly into a SQL query.",
                    cwe_id="CWE-89",
                    severity="critical",
                    category="sql_injection",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation="Use parameterized SQL statements or ORM query builders inside resolvers.",
                )


def _scan_mcp_and_llm(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    is_mcp_tool = bool(_MCP_TOOL_CTX_RE.search(clean))
    is_mcp_resource = bool(_MCP_RESOURCE_CTX_RE.search(clean))
    is_agent_fetch = bool(_AGENT_FETCH_CTX_RE.search(clean))

    # 1. MCP tool command injection & code execution
    if is_mcp_tool:
        for m in re.finditer(
            r"\b(?:os\.system|os\.popen|subprocess\.(?:run|Popen|call|check_output|check_call)|"
            r"child_process\.(?:exec|execSync)|exec\.Command|Process\.Start)\s*\(",
            clean,
        ):
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            if not args_str.strip() or _is_static_literal_expr(args_str, lang):
                continue
            lineno = _line_of_offset(clean, m.start())
            if "subprocess." in m.group(0) and re.search(r"shell\s*=\s*False", args_str):
                first_arg = _split_top_level_args(args_str)[0]
                if first_arg.startswith("[") and _is_static_literal_expr(
                    first_arg.strip("[] ").split(",", 1)[0], lang
                ):
                    continue
            _emit(
                out,
                seen,
                rule_id="sem-mcp-tool-command-injection",
                title="MCP tool handler executes OS command with dynamic input",
                title_zh="MCP 工具处理器使用动态参数执行系统命令 (RCE)",
                description="An MCP tool invokes a shell or subprocess with dynamic tool arguments.",
                cwe_id="CWE-78",
                severity="critical",
                category="ai_mcp",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Avoid invoking shells in MCP tools; allowlist permitted operations and pass argv arrays with shell=False.",
            )

        for m in re.finditer(r"(?<![.\w])(?:eval|exec)\s*\(|\bnew\s+Function\s*\(|\bvm\.runInNewContext\s*\(", clean):
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            if not args_str.strip() or _is_static_literal_expr(args_str, lang):
                continue
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-mcp-tool-code-exec",
                title="MCP tool handler executes dynamic code via eval/exec/vm",
                title_zh="MCP 工具处理器动态执行代码 (eval/exec/vm)",
                description="An MCP tool evaluates dynamic tool input as executable code.",
                cwe_id="CWE-94",
                severity="critical",
                category="ai_mcp",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Never eval/exec MCP tool arguments; parse structured data with json.loads or strict schemas.",
            )

    # 2. MCP resource URI path traversal without containment guard
    if is_mcp_resource:
        for m in re.finditer(
            r"\b(?:open|os\.path\.join|Path|readFile|readFileSync|path\.join|os\.ReadFile|File\.ReadAllText)\s*\(",
            clean,
        ):
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            if not args_str.strip() or _is_static_literal_expr(args_str, lang):
                continue
            lineno = _line_of_offset(clean, m.start())
            ws, we = _find_enclosing_window(clean_lines, lineno, lang, max_before=15, max_after=6)
            window = "\n".join(clean_lines[ws:we])
            if _PATH_ALLOWLIST_GUARD_RE.search(window) or re.search(
                r"\b(?:is_relative_to|commonpath|GetFullPath|ALLOWLIST|ALLOWED_RESOURCES)\b",
                window,
                re.IGNORECASE,
            ):
                continue
            _emit(
                out,
                seen,
                rule_id="sem-mcp-resource-path-traversal",
                title="MCP resource handler accesses filesystem path without containment guard",
                title_zh="MCP 资源处理器缺少路径边界校验存在目录遍历风险",
                description="MCP resource URI/path reaches a filesystem call without is_relative_to/commonpath/allowlist containment.",
                cwe_id="CWE-22",
                severity="critical",
                category="ai_mcp",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Resolve canonical paths and assert target.is_relative_to(BASE_DIR) or look up URIs in an explicit allowlist.",
            )

    # 3. LLM prompt injection (user input interpolated directly into system prompt)
    for lineno, line_txt in enumerate(clean_lines, start=1):
        is_sys_prompt = bool(
            re.search(
                r"""(?i)(?:["']role["']\s*:\s*["']system["']|\bsystem_?prompt\b|\bSYSTEM_PROMPT\b)""",
                line_txt,
            )
        )
        if not is_sys_prompt:
            continue
        ctx = "\n".join(clean_lines[max(0, lineno - 1) : min(len(clean_lines), lineno + 2)])
        if _LLM_PROMPT_SANITIZE_RE.search(ctx):
            continue
        has_interp = bool(
            re.search(
                r"""(?:f["']|`[^`]*\$\{|\$["']|["']\s*\+|\+\s*["']|\.format\s*\()""",
                ctx,
            )
        )
        if has_interp and _LLM_PROMPT_USER_VAR_RE.search(ctx):
            _emit(
                out,
                seen,
                rule_id="sem-llm-prompt-injection-system",
                title="LLM system prompt interpolates untrusted user input",
                title_zh="LLM system prompt 直接拼接不可信用户输入 (Prompt Injection)",
                description="Untrusted input is interpolated directly into a system/instruction prompt without role separation or delimiters.",
                cwe_id="CWE-77",
                severity="high",
                category="ai_llm",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Keep system prompts static, pass user text strictly in the user role message, and delimit untrusted context explicitly.",
            )

    # 4. LLM insecure output handling (OWASP LLM02/LLM05)
    llm_vars: set[str] = set()
    # Anchor each statement start after stripping leading whitespace to avoid O(n^2)
    # backtracking over long blank-comment stretches produced by _blank_comments().
    for raw_stmt in re.split(r"[\n;{]", clean):
        stmt = raw_stmt.lstrip()
        if not stmt:
            continue
        m = re.match(
            r"""(?:(?:const|let|var|final)[ \t]+)?([A-Za-z_]\w*)[ \t]*(?::=|=)(?!=)[ \t]*([^\n;]+)""",
            stmt,
        )
        if not m:
            continue
        lhs, rhs = m.group(1), m.group(2)
        if _LLM_SOURCE_EXPR_RE.search(rhs) or _LLM_VAR_NAME_RE.search(lhs):
            llm_vars.add(lhs)

    def _has_llm_data(expr: str) -> bool:
        if _LLM_VAR_NAME_RE.search(expr) or _LLM_SOURCE_EXPR_RE.search(expr):
            return True
        return any(re.search(rf"\b{re.escape(v)}\b", expr) for v in llm_vars)

    if llm_vars or _LLM_VAR_NAME_RE.search(clean) or _LLM_SOURCE_EXPR_RE.search(clean):
        for m in re.finditer(
            r"(?<![.\w])(?:eval|exec)\s*\(|\bnew\s+Function\s*\(|\bvm\.runInNewContext\s*\(",
            clean,
        ):
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            if not _has_llm_data(args_str):
                continue
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-llm-output-code-exec",
                title="LLM output passed directly to eval/exec/vm (OWASP LLM05)",
                title_zh="LLM 输出未经校验直接传入 eval/exec/vm 动态执行",
                description="Untrusted model output flows directly into dynamic code execution.",
                cwe_id="CWE-94",
                severity="critical",
                category="ai_llm",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Never execute raw LLM output; parse structured JSON outputs and validate against strict schemas.",
            )

        for m in re.finditer(
            r"\b(?:os\.system|os\.popen|subprocess\.(?:run|Popen|call|check_output)|"
            r"child_process\.(?:exec|execSync)|Process\.Start)\s*\(",
            clean,
        ):
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            if not _has_llm_data(args_str):
                continue
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-llm-output-shell-injection",
                title="LLM output passed directly to shell/command execution (OWASP LLM05)",
                title_zh="LLM 输出未经校验直接传入系统命令执行",
                description="Untrusted model output flows directly into OS command execution.",
                cwe_id="CWE-78",
                severity="critical",
                category="ai_llm",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Map LLM actions strictly to allowlisted function calls with validated arguments instead of running shell commands.",
            )

        for m in re.finditer(r"\b(?:execute|executemany|query|raw|FromSqlRaw)\s*\(", clean):
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            args = _split_top_level_args(args_str)
            if not args or not _has_llm_data(args[0]):
                continue
            if _is_static_literal_expr(args[0], lang):
                continue
            lineno = _line_of_offset(clean, m.start())
            ws, we = _find_enclosing_window(clean_lines, lineno, lang, max_before=5, max_after=1)
            if re.search(r"\b(?:sqlglot|sqlparse|validate_readonly_sql)\b", "\n".join(clean_lines[ws:we])):
                continue
            _emit(
                out,
                seen,
                rule_id="sem-llm-output-sqli",
                title="LLM output executed directly as SQL query (OWASP LLM05)",
                title_zh="LLM 输出未经校验直接作为 SQL 执行",
                description="Raw model output is passed as the SQL query string without parameterization or AST validation.",
                cwe_id="CWE-89",
                severity="critical",
                category="ai_llm",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Bind LLM output strictly as SQL query parameters or enforce read-only AST validation with least-privilege DB roles.",
            )

        for m in re.finditer(
            r"(?:\b(?:Markup|mark_safe|Html\.Raw|document\.write)\s*\(|\bdangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*([^}]+)\}\}|\.(?:innerHTML|outerHTML)\s*=\s*([^;\n]+))",
            clean,
        ):
            expr = m.group(1) or m.group(2)
            if expr is None:
                args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
                expr = args_str
            if not _has_llm_data(expr) or _LLM_HTML_SANITIZE_RE.search(expr):
                continue
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-llm-output-html-xss",
                title="LLM output rendered unescaped into HTML (OWASP LLM02/LLM05)",
                title_zh="LLM 输出未经转义直接渲染为 HTML (XSS)",
                description="Untrusted model output flows into an unsafe HTML sink without sanitization.",
                cwe_id="CWE-79",
                severity="high",
                category="ai_llm",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="HTML-escape or sanitize LLM output via DOMPurify/bleach/nh3 before rendering.",
            )

    # 5. Agent web-fetch SSRF without private-IP guard
    if is_agent_fetch:
        for m in re.finditer(
            r"\b(?:requests\.(?:get|post|request)|httpx\.(?:get|post|request)|client\.(?:get|post)|"
            r"axios\.(?:get|post)|fetch|http\.Get|HttpClient\.GetAsync)\s*\(",
            clean,
        ):
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            args = _split_top_level_args(args_str)
            if not args or _is_static_literal_expr(args[0], lang):
                continue
            lineno = _line_of_offset(clean, m.start())
            ws, we = _find_enclosing_window(clean_lines, lineno, lang, max_before=20, max_after=4)
            window = "\n".join(clean_lines[ws:we])
            if _SSRF_GUARD_RE.search(window):
                continue
            _emit(
                out,
                seen,
                rule_id="sem-agent-fetch-ssrf",
                title="AI agent/tool web-fetch lacks private-IP SSRF guard",
                title_zh="AI Agent/MCP 网页抓取工具缺少内网 IP 防护 (SSRF)",
                description="Agent web-fetch tool retrieves a dynamic URL without verifying scheme and blocking private/loopback/metadata IPs.",
                cwe_id="CWE-918",
                severity="high",
                category="ai_mcp",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Resolve DNS, reject private/loopback/link-local/metadata IPs, restrict schemes to http/https, and revalidate redirects.",
            )

    # 6. RAG cross-tenant retrieval without tenant_id filter
    if _TENANT_CONTEXT_RE.search(clean):
        for m in _RAG_VECTOR_CALL_RE.finditer(clean):
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            if _RAG_FILTER_RE.search(args_str):
                continue
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-rag-cross-tenant-retrieval",
                title="RAG vector retrieval missing tenant/org metadata filter",
                title_zh="RAG 向量检索缺少租户/组织过滤条件存在跨租户泄露风险",
                description="Vector store retrieval in a multi-tenant context omits a tenant_id/org_id metadata filter or namespace.",
                cwe_id="CWE-639",
                severity="high",
                category="ai_llm",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Enforce authenticated tenant_id/org_id metadata filters or isolated per-tenant namespaces on every RAG retrieval.",
            )


def _scan_deep_lang_sinks(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    if lang == "go":
        # 1. Go template.HTML unsanitized cast
        for m in re.finditer(r"\btemplate\.(?:HTML|JS|URL|CSS)\s*\(", clean):
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            if not args_str.strip() or _is_static_literal_expr(args_str, lang):
                continue
            if re.search(r"\b(?:EscapeString|bluemonday|Sanitize)\b", args_str):
                continue
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-go-template-html-xss",
                title="Go template.HTML/JS/URL cast bypasses auto-escaping (XSS)",
                title_zh="Go template.HTML/JS/URL 强转绕过自动转义存在 XSS 风险",
                description="Wrapping dynamic content in template.HTML/JS/URL disables Go html/template escaping.",
                cwe_id="CWE-79",
                severity="high",
                category="xss",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Pass plain strings to html/template or sanitize HTML with bluemonday before casting to template.HTML.",
            )

        # 2. Go filepath.Join traversal without prefix guard
        for m in re.finditer(r"\bfilepath\.Join\s*\(", clean):
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            args = _split_top_level_args(args_str)
            if len(args) < 2 or _is_static_literal_expr(args[1], lang):
                continue
            if re.search(r"\bfilepath\.Base\s*\(", args_str):
                continue
            lineno = _line_of_offset(clean, m.start())
            ws, we = _find_enclosing_window(clean_lines, lineno, lang, max_before=5, max_after=10)
            window = "\n".join(clean_lines[ws:we])
            has_io = bool(re.search(r"\b(?:os\.(?:Open|ReadFile|WriteFile|Create|Remove)|ioutil\.ReadFile|http\.ServeFile)\s*\(", window))
            if not has_io:
                continue
            has_guard = bool(
                re.search(r"\b(?:strings\.HasPrefix|filepath\.Rel|os\.Root)\b", window)
                and re.search(r"(?:filepath\.Separator|os\.PathSeparator|[\"']/[\"']|\"\.\.\")", window)
            )
            if has_guard:
                continue
            _emit(
                out,
                seen,
                rule_id="sem-go-filepath-join-traversal",
                title="Go filepath.Join used in file I/O without directory prefix guard",
                title_zh="Go filepath.Join 拼接路径缺少目录前缀校验 (Path Traversal)",
                description="filepath.Join output reaches filesystem I/O without verifying containment inside the base directory.",
                cwe_id="CWE-22",
                severity="high",
                category="path_traversal",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Clean both paths and assert strings.HasPrefix(target, base+string(os.PathSeparator)) or use os.Root.",
            )

        # 3. Go InsecureSkipVerify: true
        for m in re.finditer(r"\bInsecureSkipVerify\s*:\s*true\b", clean):
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-go-tls-insecure-skip-verify",
                title="Go TLS config sets InsecureSkipVerify: true",
                title_zh="Go TLS 配置设置 InsecureSkipVerify: true 跳过证书校验",
                description="Disabling TLS certificate verification enables man-in-the-middle attacks.",
                cwe_id="CWE-295",
                severity="high",
                category="tls",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Remove InsecureSkipVerify: true and configure trusted RootCAs instead.",
            )

    elif lang == "rust":
        # 1. Rust Command::new("sh").arg("-c") tainted shell
        for m in re.finditer(
            r"""\bCommand::new\s*\(\s*["'](?:sh|bash|cmd(?:\.exe)?|powershell|pwsh)["']\s*\)""",
            clean,
        ):
            lineno = _line_of_offset(clean, m.start())
            stmt_tail = clean[m.end() : min(len(clean), m.end() + 220)].split(";", 1)[0]
            if not re.search(r"""\.arg\s*\(\s*["'](?:-c|/c|/C|-Command)["']\s*\)""", stmt_tail):
                continue
            arg_calls = list(re.finditer(r"\.arg\s*\(", stmt_tail))
            if len(arg_calls) < 2:
                continue
            cmd_arg, _ = _extract_balanced_parens(stmt_tail, arg_calls[1].end() - 1)
            if _is_static_literal_expr(cmd_arg, lang):
                continue
            _emit(
                out,
                seen,
                rule_id="sem-rust-command-shell-injection",
                title="Rust Command spawns shell interpreter with dynamic command string",
                title_zh="Rust Command 调用 shell 并传入动态命令存在注入风险",
                description="Command::new(\"sh\").arg(\"-c\").arg(dynamic) passes non-static data to a shell interpreter.",
                cwe_id="CWE-78",
                severity="critical",
                category="command_injection",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Invoke the target binary directly via Command::new(bin).arg(arg) without a shell wrapper.",
            )

        # 2. Rust unchecked unsafe raw pointer dereference
        for m in re.finditer(r"\bunsafe\s*\{", clean):
            brace_open = m.end() - 1
            depth = 0
            end_idx = brace_open
            for idx in range(brace_open, len(clean)):
                if clean[idx] == "{":
                    depth += 1
                elif clean[idx] == "}":
                    depth -= 1
                    if depth == 0:
                        end_idx = idx
                        break
            block = clean[brace_open + 1 : end_idx]
            block_start_line = _line_of_offset(clean, m.start())
            ws, _ = _find_enclosing_window(clean_lines, block_start_line, lang, max_before=8, max_after=0)
            pre_ctx = "\n".join(clean_lines[ws : block_start_line])
            if _UNSAFE_RAW_PTR_GUARD_RE.search(pre_ctx + "\n" + block):
                continue
            deref_m = re.search(
                r"(?:(?:=\s*|return\s+|;\s*|\(\s*|^\s*)\*\s*(?!mut\b|const\b)[a-zA-Z_]\w*|\b(?:ptr::read|ptr::write|ptr::copy_nonoverlapping|slice::from_raw_parts(?:_mut)?)\s*\()",
                block,
                re.MULTILINE,
            )
            if not deref_m:
                continue
            lineno = _line_of_offset(clean, brace_open + 1 + deref_m.start())
            _emit(
                out,
                seen,
                rule_id="sem-rust-unsafe-raw-ptr-deref",
                title="Rust unsafe raw pointer dereference without null/bounds guard",
                title_zh="Rust unsafe 代码块未校验空指针直接解引用裸指针",
                description="Raw pointer is dereferenced inside an unsafe block without checking .is_null() or using NonNull/as_ref().",
                cwe_id="CWE-119",
                severity="high",
                category="memory_safety",
                language=lang,
                confidence="medium",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Verify !ptr.is_null() (and alignment/length invariants) or use NonNull / safe slice APIs before dereferencing.",
            )

    elif lang == "python":
        # 1. pickle / _pickle / cPickle / dill / cloudpickle
        has_restricted = "RestrictedUnpickler" in clean
        for m in re.finditer(r"\b(?:pickle|_pickle|cPickle|dill|cloudpickle)\.(?:loads|load)\s*\(", clean):
            if has_restricted:
                continue
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-python-pickle-deserialize",
                title="Python unsafe pickle/dill deserialization",
                title_zh="Python pickle/dill 不安全反序列化可导致 RCE",
                description="pickle/dill/cloudpickle deserialization can execute arbitrary code when processing untrusted bytes.",
                cwe_id="CWE-502",
                severity="critical",
                category="deserialization",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Replace pickle with JSON/MessagePack or strictly restrict classes via a custom RestrictedUnpickler.",
            )

        # 2. marshal / shelve
        for m in re.finditer(r"\b(?:marshal\.(?:loads|load)|shelve\.open)\s*\(", clean):
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-python-marshal-shelve-deserialize",
                title="Python unsafe marshal/shelve deserialization",
                title_zh="Python marshal/shelve 不安全反序列化风险",
                description="marshal and shelve are not safe against malicious or untrusted serialized data.",
                cwe_id="CWE-502",
                severity="high",
                category="deserialization",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Use safe data formats such as JSON, SQLite, or protobuf instead of marshal/shelve.",
            )

        # 3. torch.load without weights_only=True
        for m in re.finditer(r"\btorch\.load\s*\(", clean):
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            if re.search(r"\bweights_only\s*=\s*True\b", args_str):
                continue
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-python-torch-load-unsafe",
                title="PyTorch torch.load() missing weights_only=True",
                title_zh="PyTorch torch.load() 未设置 weights_only=True 存在反序列化 RCE 风险",
                description="torch.load() uses pickle by default unless weights_only=True is specified.",
                cwe_id="CWE-502",
                severity="high",
                category="deserialization",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Pass weights_only=True to torch.load() or migrate model weights to safetensors.",
            )

    elif lang in {"javascript", "typescript"}:
        # 1. JS/TS prototype pollution recursive merge / __proto__ / constructor.prototype
        for m in re.finditer(
            r"(?:(?:\[\s*[\"']__proto__[\"']\s*\]|\.__proto__\b|\.constructor\.prototype\b)\s*(?:\[|=)|\b(?:deepMerge|mergeDeep|recursiveMerge|merge)\s*\([^)]*\)\s*\{)",
            clean,
        ):
            lineno = _line_of_offset(clean, m.start())
            ws, we = _find_enclosing_window(clean_lines, lineno, lang, max_before=4, max_after=16)
            window = "\n".join(clean_lines[ws:we])
            if re.search(r"\b__proto__\b|\bconstructor\.prototype\b", m.group(0)):
                if _PROTO_GUARD_RE.search(clean_lines[lineno - 1]) or re.search(r"(?:===|!==|==|!=)\s*[\"']__proto__[\"']", clean_lines[lineno - 1]):
                    continue
            else:
                if not re.search(r"\b[A-Za-z_]\w*\s*\[\s*[A-Za-z_]\w*\s*\]\s*=", window):
                    continue
                if _PROTO_GUARD_RE.search(window):
                    continue
            _emit(
                out,
                seen,
                rule_id="sem-js-prototype-pollution-merge",
                title="JS/TS recursive merge or prototype assignment risks prototype pollution",
                title_zh="JS/TS 递归合并或原型链赋值存在原型污染风险",
                description="Dynamic object merge assigns keys without blocking __proto__, constructor, or prototype.",
                cwe_id="CWE-1321",
                severity="high",
                category="prototype_pollution",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Reject '__proto__', 'constructor', and 'prototype' keys during merges and prefer Object.create(null) or Map.",
            )

        # 2. JS/TS vm.runInNewContext / runInThisContext / vm.Script escape
        for m in re.finditer(r"\b(?:vm\.(?:runInNewContext|runInThisContext|runInContext)|new\s+vm\.Script)\s*\(", clean):
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            args = _split_top_level_args(args_str)
            if not args or _is_static_literal_expr(args[0], lang):
                continue
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-js-vm-sandbox-escape",
                title="Node.js vm module executes dynamic code (sandbox escape risk)",
                title_zh="Node.js vm 模块执行动态代码存在沙箱逃逸风险",
                description="Node.js vm contexts are not a security boundary and can be escaped by untrusted code.",
                cwe_id="CWE-94",
                severity="critical",
                category="code_injection",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Do not run untrusted code in node:vm; use isolated-vm, OS sandboxes, or structured expression evaluators.",
            )

        # 3. JS/TS child_process spawn/execFile with shell: true
        for m in re.finditer(r"\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(", clean):
            args_str, _ = _extract_balanced_parens(clean, m.end() - 1)
            if not re.search(r"\bshell\s*:\s*true\b", args_str):
                continue
            args = _split_top_level_args(args_str)
            if args and _is_static_literal_expr(args[0], lang) and (
                len(args) < 3 or _is_static_literal_expr(args[1].strip("[] "), lang)
            ):
                continue
            lineno = _line_of_offset(clean, m.start())
            _emit(
                out,
                seen,
                rule_id="sem-js-child-process-shell-true",
                title="Node.js child_process enables shell: true with dynamic input",
                title_zh="Node.js child_process 启用 shell: true 并传入动态参数 (命令注入)",
                description="Setting shell: true on spawn/execFile exposes dynamic arguments to shell metacharacter injection.",
                cwe_id="CWE-78",
                severity="critical",
                category="command_injection",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Set shell: false (default) and pass arguments strictly as an array.",
            )


def scan_semantic_rules(
    file_path: str,
    text: str,
    lang: str,
    *,
    skip_tests: bool = True,
) -> list[dict[str, Any]]:
    """Run high-precision semantic vulnerability rules against a single source file."""
    raw_lang = str(lang or "").lower()
    norm_lang = _LANG_ALIASES.get(raw_lang, raw_lang)
    if not norm_lang and file_path.lower().endswith(".cs"):
        norm_lang = "csharp"
    if not norm_lang and file_path.lower().endswith(".rs"):
        norm_lang = "rust"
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
    _scan_csharp(file_path, clean, clean_lines, orig_lines, norm_lang, out, seen)
    _scan_graphql(file_path, clean, clean_lines, orig_lines, norm_lang, out, seen)
    _scan_mcp_and_llm(file_path, clean, clean_lines, orig_lines, norm_lang, out, seen)
    _scan_deep_lang_sinks(file_path, clean, clean_lines, orig_lines, norm_lang, out, seen)

    return out
