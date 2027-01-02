"""OAuth, SAML, multi-tenant isolation, and mass-assignment semantic rules."""

from __future__ import annotations

import re
from bisect import bisect_right
from typing import Any

from . import (
    _FUNC_DECL_RE,
    _TENANT_CONTEXT_RE,
    _emit,
    _extract_balanced_parens,
    _find_enclosing_window,
    _line_of_offset,
    _split_top_level_args,
    _sr_attr,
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

def _scan_oauth(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    clean_lower = clean.lower()
    if not any(
        kw in clean_lower
        for kw in (
            "oauth",
            "authorize",
            "callback",
            "redirect",
            "state",
        )
    ):
        return
    has_oauth_ctx = bool(_sr_attr("_OAUTH_CTX_RE", _OAUTH_CTX_RE).search(clean))
    if not has_oauth_ctx:
        return

    # 1. Missing or unvalidated state in OAuth callback handler
    for lineno, line_txt in enumerate(clean_lines, start=1):
        decl_m = _sr_attr("_FUNC_DECL_RE", _FUNC_DECL_RE).match(line_txt)
        if not decl_m:
            continue
        func_name = decl_m.group(1) or decl_m.group(2) or ""
        if not _sr_attr("_OAUTH_CALLBACK_NAME_RE", _OAUTH_CALLBACK_NAME_RE).search(func_name):
            continue
        ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(clean_lines, lineno, lang, max_before=0, max_after=60)
        body = "\n".join(clean_lines[ws:we])
        if not _sr_attr("_OAUTH_EXCHANGE_RE", _OAUTH_EXCHANGE_RE).search(body):
            continue
        if _sr_attr("_OAUTH_STATE_VALIDATED_RE", _OAUTH_STATE_VALIDATED_RE).search(body):
            continue
        _sr_attr("_emit", _emit)(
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
    for m in _sr_attr("_OAUTH_AUTH_URL_RE", _OAUTH_AUTH_URL_RE).finditer(clean):
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
        ctx = "\n".join(clean_lines[max(0, lineno - 1) : min(len(clean_lines), lineno + 3)])
        if _sr_attr("re", re).search(r"""["']state["']\s*:|\bstate=""", ctx):
            continue
        _sr_attr("_emit", _emit)(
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
    for m in _sr_attr("_REDIRECT_URI_CHECK_RE", _REDIRECT_URI_CHECK_RE).finditer(clean):
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
        _sr_attr("_emit", _emit)(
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
    for m in _sr_attr("_DIRECT_REDIRECT_RE", _DIRECT_REDIRECT_RE).finditer(clean):
        args_str = m.group("args")
        if not _sr_attr("re", re).search(r"\b(?:redirect_?uri|redirectUri|callback_?url|callbackUrl)\b", args_str):
            continue
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
        ws, _ = _sr_attr("_find_enclosing_window", _find_enclosing_window)(clean_lines, lineno, lang, max_before=30, max_after=1)
        window = "\n".join(clean_lines[ws:lineno])
        if _sr_attr("_REDIRECT_ALLOWLIST_RE", _REDIRECT_ALLOWLIST_RE).search(window):
            continue
        _sr_attr("_emit", _emit)(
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
    clean_lower = clean.lower()
    if not any(
        kw in clean_lower
        for kw in (
            "saml",
            "assertion",
            "want_assertions",
            "wantassertions",
        )
    ):
        return
    if not _sr_attr("_SAML_CONTEXT_RE", _SAML_CONTEXT_RE).search(clean):
        return

    for m in _sr_attr("_SAML_DISABLED_RE", _SAML_DISABLED_RE).finditer(clean):
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
        _sr_attr("_emit", _emit)(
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

    for m in _sr_attr("_SAML_STRICT_FALSE_RE", _SAML_STRICT_FALSE_RE).finditer(clean):
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
        _sr_attr("_emit", _emit)(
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

    for m in _sr_attr("_SAML_STUB_VALIDATE_RE", _SAML_STUB_VALIDATE_RE).finditer(clean):
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
        _sr_attr("_emit", _emit)(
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
        for m in _sr_attr("re", re).finditer(
            r"\b(?:(?:xml\.etree\.)?ElementTree|ET|minidom|xml\.sax)\.(?:fromstring|parse)\s*\("
            r"|\blxml\.etree\.(?:fromstring|parse|XMLParser)\s*\(",
            clean,
        ):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            if "defusedxml" in clean:
                line_txt = clean_lines[lineno - 1]
                if "defusedxml" in line_txt:
                    continue
            if "lxml" in m.group(0):
                ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(clean_lines, lineno, lang, max_before=5, max_after=5)
                if _sr_attr("re", re).search(r"resolve_entities\s*=\s*False", "\n".join(clean_lines[ws:we])):
                    continue
            _sr_attr("_emit", _emit)(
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
        for m in _sr_attr("re", re).finditer(
            r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory)"
            r"\.newInstance\s*\(",
            clean,
        ):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(clean_lines, lineno, lang, max_before=2, max_after=25)
            window = "\n".join(clean_lines[ws:we])
            if _sr_attr("re", re).search(
                r"disallow-doctype-decl|SUPPORT_DTD|IS_SUPPORTING_EXTERNAL_ENTITIES", window
            ):
                continue
            _sr_attr("_emit", _emit)(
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
        for m in _sr_attr("re", re).finditer(r"\b(?:noent|dtdload)\s*:\s*true\b", clean):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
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
        for m in _sr_attr("re", re).finditer(r"\b(?:LIBXML_NOENT|LIBXML_DTDLOAD)\b", clean):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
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

def _scan_multi_tenant(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    if not _sr_attr("_TENANT_CONTEXT_RE", _TENANT_CONTEXT_RE).search(clean):
        return

    def _is_scoped(lineno: int, stmt_text: str, *, include_prev: bool = False) -> bool:
        if _sr_attr("_TENANT_SCOPE_FILTER_RE", _TENANT_SCOPE_FILTER_RE).search(stmt_text):
            return True
        if include_prev and lineno >= 2:
            prev_txt = "\n".join(clean_lines[max(0, lineno - 3) : lineno - 1])
            if _sr_attr("_TENANT_SCOPE_FILTER_RE", _TENANT_SCOPE_FILTER_RE).search(prev_txt):
                return True
        post_txt = "\n".join(clean_lines[lineno : min(len(clean_lines), lineno + 6)])
        return bool(_sr_attr("_POST_FETCH_TENANT_CHECK_RE", _POST_FETCH_TENANT_CHECK_RE).search(post_txt))

    def _flag_tenant(lineno: int, desc: str) -> None:
        _sr_attr("_emit", _emit)(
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
        for m in _sr_attr("re", re).finditer(
            r"\b(?P<model>[A-Za-z_]\w*)\.objects\.(?:get|filter)\s*\(", clean
        ):
            model = m.group("model")
            if _sr_attr("_TENANT_SELF_MODEL_RE", _TENANT_SELF_MODEL_RE).match(model):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            if not _sr_attr("re", re).search(r"\b(?:id|pk)\s*=", args_str):
                continue
            tail = "\n".join(clean_lines[lineno - 1 : min(len(clean_lines), lineno + 2)])
            if _is_scoped(lineno, args_str + " " + tail):
                continue
            _flag_tenant(
                lineno,
                f"ORM lookup on '{model}' filters by id/pk without tenant/org/owner scoping.",
            )
        for m in _sr_attr("re", re).finditer(
            r"\bsession\.query\s*\(\s*(?P<model>[A-Za-z_]\w*)\s*\)\s*\.filter(?:_by)?\s*\(",
            clean,
        ):
            model = m.group("model")
            if _sr_attr("_TENANT_SELF_MODEL_RE", _TENANT_SELF_MODEL_RE).match(model):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            args_str, close_idx = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            if not _sr_attr("re", re).search(r"\bid\b", args_str):
                continue
            chain = clean[close_idx : min(len(clean), close_idx + 120)].split("\n", 2)[0]
            if _is_scoped(lineno, args_str + " " + chain):
                continue
            _flag_tenant(
                lineno,
                f"SQLAlchemy query on '{model}' filters by id without tenant/org/owner scoping.",
            )

    elif lang in {"javascript", "typescript"}:
        for m in _sr_attr("re", re).finditer(
            r"\b(?P<model>[A-Za-z_]\w*)\.(?:findById|findByIdAndUpdate|findByIdAndDelete|findByIdAndRemove)\s*\(",
            clean,
        ):
            model = m.group("model")
            if _sr_attr("_TENANT_SELF_MODEL_RE", _TENANT_SELF_MODEL_RE).match(model):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            if _is_scoped(lineno, args_str):
                continue
            _flag_tenant(
                lineno,
                f"{model}.{m.group(0).split('.')[-1].rstrip('(')}() queries by ID alone in a "
                "multi-tenant file without tenant/org/owner scoping.",
            )
        for m in _sr_attr("re", re).finditer(
            r"\b(?P<model>[A-Za-z_]\w*)\.(?:update|delete|destroy|findUnique)\s*\(",
            clean,
        ):
            model = m.group("model")
            if _sr_attr("_TENANT_SELF_MODEL_RE", _TENANT_SELF_MODEL_RE).match(model):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            if not _sr_attr("re", re).search(r"\bwhere\s*:\s*\{[^}]*\bid\b", args_str):
                continue
            if _is_scoped(lineno, args_str):
                continue
            _flag_tenant(
                lineno,
                f"{model} query scopes 'where' by id without tenant/org/owner isolation.",
            )

    elif lang in {"java", "kotlin"}:
        for m in _sr_attr("re", re).finditer(
            r"\b(?P<repo>[A-Za-z_]\w*(?:Repository|Repo))\.(?:findById|deleteById)\s*\(",
            clean,
        ):
            repo = m.group("repo")
            base_name = _sr_attr("re", re).sub(r"(?:Repository|Repo)$", "", repo)
            if _sr_attr("_TENANT_SELF_MODEL_RE", _TENANT_SELF_MODEL_RE).match(base_name):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            if _is_scoped(lineno, args_str):
                continue
            _flag_tenant(
                lineno,
                f"{repo} invokes findById/deleteById in a multi-tenant file without tenant/org "
                "scoping.",
            )

    elif lang == "go":
        for m in _sr_attr("re", re).finditer(r"""\b(?:db|tx)\.Where\s*\(\s*["']\s*id\s*=""", clean):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            stmt = "\n".join(clean_lines[max(0, lineno - 1) : min(len(clean_lines), lineno + 2)])
            if _is_scoped(lineno, stmt, include_prev=True):
                continue
            _flag_tenant(
                lineno,
                "GORM query filters by id without tenant_id/org_id/owner_id scoping.",
            )

    # Raw SQL UPDATE/DELETE/SELECT ... WHERE id = ... across all languages
    for m in _sr_attr("_RAW_SQL_SCOPED_TARGET_RE", _RAW_SQL_SCOPED_TARGET_RE).finditer(clean):
        table = m.group(1)
        if _sr_attr("_TENANT_SELF_MODEL_RE", _TENANT_SELF_MODEL_RE).match(table):
            continue
        where_clause = m.group("where")
        if not _sr_attr("re", re).search(r"\bid\s*=", where_clause, _sr_attr("re", re).IGNORECASE):
            continue
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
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
        for m in _sr_attr("re", re).finditer(r"\bBeanUtils\.copyProperties\s*\(", clean):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            if len(args) >= 3 and _sr_attr("_SENSITIVE_FIELD_RE", _SENSITIVE_FIELD_RE).search(",".join(args[2:])):
                continue
            _sr_attr("_emit", _emit)(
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
        entity_classes = set(_sr_attr("_ENTITY_CLASS_RE", _ENTITY_CLASS_RE).findall(clean))
        for m in _sr_attr("re", re).finditer(r"@RequestBody\s+(?:@\w+(?:\([^)]*\))?\s+)*([A-Za-z_]\w*)\s+\w+", clean):
            param_type = m.group(1)
            if _sr_attr("_DTO_SUFFIX_RE", _DTO_SUFFIX_RE).search(param_type):
                continue
            if param_type not in entity_classes and not param_type.endswith("Entity"):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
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
        if not _sr_attr("re", re).search(r"\bsetAllowedFields\s*\(", clean):
            for m in _sr_attr("re", re).finditer(r"@ModelAttribute\b", clean):
                lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
                _sr_attr("_emit", _emit)(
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
        if _sr_attr("re", re).search(r"\b(?:ModelSerializer|HyperlinkedModelSerializer|serializers\.)", clean):
            for m in _sr_attr("_DRF_ALL_FIELDS_RE", _DRF_ALL_FIELDS_RE).finditer(clean):
                lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
                meta_window = "\n".join(
                    clean_lines[max(0, lineno - 3) : min(len(clean_lines), lineno + 6)]
                )
                ro_m = _sr_attr("re", re).search(r"\bread_only_fields\s*=\s*[\[(]([^\]\)]*)[\])]", meta_window)
                if ro_m and _sr_attr("_SENSITIVE_FIELD_RE", _SENSITIVE_FIELD_RE).search(ro_m.group(1)):
                    continue
                _sr_attr("_emit", _emit)(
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
        has_sensitive_ctx = bool(_sr_attr("_SENSITIVE_FIELD_RE", _SENSITIVE_FIELD_RE).search(clean))
        for m in _sr_attr("_JS_MASS_ASSIGN_RE", _JS_MASS_ASSIGN_RE).finditer(clean):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            line_txt = clean_lines[lineno - 1]
            model_or_target = m.group("model") or m.group("target") or m.group("spread_target") or ""
            is_model_call = bool(m.group("model"))
            if is_model_call:
                args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
                if not _sr_attr("re", re).search(r"\breq\.body\b", args_str):
                    continue
                if _sr_attr("re", re).search(r"\b(?:pick|_\.pick)\s*\(", args_str):
                    continue
                if not (has_sensitive_ctx or _sr_attr("_SENSITIVE_MODEL_RE", _SENSITIVE_MODEL_RE).search(model_or_target)):
                    continue
            else:
                if _sr_attr("re", re).search(r"\b(?:pick|_\.pick)\s*\(", line_txt):
                    continue
                if not (
                    has_sensitive_ctx
                    or _sr_attr("_SENSITIVE_MODEL_RE", _SENSITIVE_MODEL_RE).search(model_or_target)
                    or _sr_attr("re", re).search(
                        r"\.(?:user|account|member|profile|tenant|organization|wallet|subscription)\.",
                        line_txt,
                        _sr_attr("re", re).IGNORECASE,
                    )
                ):
                    continue
            _sr_attr("_emit", _emit)(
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
    _scan_auth_and_logic_expanded(file_path, clean, clean_lines, orig_lines, lang, out, seen)


# ---------------------------------------------------------------------------
# Wave 13 Expanded Authentication & Business-Logic Rules (v34-auth-* / v34-logic-*)
# ---------------------------------------------------------------------------

_JS_ARROW_FUNC_RE = re.compile(
    r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:async\s+)?\("
)

_ROUTE_HANDLER_RE = re.compile(
    r"""^\s*(?:app|router)\.(?:post|put|patch|delete|get)\s*\(\s*["']([^"']+)["']"""
)

_JWT_LOWERCASE_FALSE_RE = re.compile(
    r"""(?:["']verify_signature["']|\bverify_signature)\s*[:=]\s*false\b"""
)
_JWT_DECODE_GENERIC_RE = re.compile(r"\b(jwt|JWT)\.decode\s*\(")
_JWT_PY_DECODE_RE = re.compile(r"\bjwt\.decode\s*\(")
_JWT_JS_VERIFY_RE = re.compile(r"\bjwt\.verify\s*\(")
_JWT_UNVERIFIED_CLAIMS_RE = re.compile(r"\b(?:jwt\.)?get_unverified_claims\s*\(")

_CONST_TIME_SAFE_RE = re.compile(
    r"\b(?:compare_digest|timingSafeEqual|MessageDigest\.isEqual|hmac\.Equal|"
    r"ConstantTimeCompare|hash_equals|secure_compare|fixedTimeEquals)\b"
)
_CMP_OP_RE = re.compile(r"(?<![=!<>])(===|!==|==|!=)(?!=)")
_EQUALS_CALL_RE = re.compile(r"\b([A-Za-z_][\w.]{0,60})\.equals(?:IgnoreCase)?\s*\(")
_SIMPLE_LHS_RE = re.compile(r"\b([A-Za-z_][\w.]{0,64})\s*$")
_SIMPLE_RHS_RE = re.compile(
    r"""^\s*([A-Za-z_][\w.]{0,64}|"[^"\n\\]{0,80}"|'[^'\n\\]{0,80}')(?=\s|$|[;,?:)\]}])"""
)

_TIMING_STRONG_IDENT_RE = re.compile(
    r"\b(?:[a-z0-9_]{0,40}_)?(?:[Hh][Mm][Aa][Cc]|[Ss]ignature|"
    r"[Hh]mac_?[Dd]igest|[Ee]xpected_?[Dd]igest|[Cc]omputed_?[Dd]igest|"
    r"[Aa]pi_?[Kk]ey|[Ss]ecret|[Aa]uth_?[Tt]oken|[Rr]eset_?[Tt]oken|"
    r"[Cc]srf_?[Tt]oken|[Vv]erify_?[Tt]oken|[Ss]ession_?[Tt]oken|[Bb]earer_?[Tt]oken|"
    r"[Ww]ebhook_?[Ss]ecret|[Aa]ccess_?[Tt]oken|[Rr]efresh_?[Tt]oken|"
    r"[Oo]tp_?[Cc]ode|[Vv]erify_?[Cc]ode|[Pp]asscode|[Ee]xpected_?[Ss]ig|"
    r"[Ee]xpected_?[Mm]ac|[Cc]omputed_?[Hh]mac|[Cc]omputed_?[Ss]ig|"
    r"[Ss]tored_?[Kk]ey|[Ss]tored_?[Tt]oken|[Cc]lient_?[Ss]ecret|sig)"
    r"(?:_[A-Za-z0-9_]{1,40}|[A-Z][A-Za-z0-9_]{0,40})?\b"
)
_TIMING_SOFT_TOKEN_RE = re.compile(r"\b(?:token|sig|secret|digest|mac|hmac|api_?key|otp)\b", re.I)
_TIMING_PEER_RE = re.compile(
    r"\b(?:expected|stored|computed|actual|provided|received|valid|saved|header|"
    r"user|session|db|token|sig|secret|digest|mac|hmac|key)\w*\b",
    re.IGNORECASE,
)
_TIMING_NON_SECRET_RE = re.compile(
    r"\b(?:token_?type|token_?version|key_?id|kid|key_?name|token_?id|public_?key|"
    r"status|role|alg|algorithm|scheme|grant_?type|mode|kind|"
    r"progress_?sig|last_progress_signature)\b"
    r"|(?:_length|_len|_size|_count|_status|_used|_type|_version|_mode|_kind|_name|_id|"
    r"\.type|\.length|\.status|\.id)\b"
    r"|\.get\s*\(\s*[\"'](?:file_path|path|line|type|name|status|rule_id|cwe_id)[\"']\s*\)",
    re.IGNORECASE,
)
_NON_SECRET_EXPR_PREFIX_RE = re.compile(
    r"^(?:len\s*\(|typeof\s+|type\s*\(|isinstance\s*\(|redact_)|\.(?:length|size|count)\b"
)
_LITERAL_ONLY_RE = re.compile(
    r"""^(?:["'][^"']*["']|`[^`]*`|\d+(?:\.\d+)?|true|false|null|none|nil|undefined)$""",
    re.IGNORECASE,
)

_BACKDOOR_IDENT_RE = re.compile(
    r"\b(?:[A-Za-z0-9_]{0,40}(?:token|api[_-]?key|secret|password|passwd|passphrase|backdoor|bypass|"
    r"magic[_-]?key|master[_-]?key|admin[_-]?key|admin[_-]?token|auth[_-]?key|"
    r"debug[_-]?key)[A-Za-z0-9_]{0,40}|x[_-]api[_-]key)\b",
    re.IGNORECASE,
)
_BACKDOOR_SAFE_VALUES: frozenset[str] = frozenset(
    {
        "",
        "bearer",
        "basic",
        "none",
        "null",
        "undefined",
        "true",
        "false",
        "oauth2",
        "jwt",
        "hmac",
        "sha256",
        "hs256",
        "rs256",
        "es256",
        "dev",
        "test",
        "prod",
        "production",
        "development",
        "/dev/null",
        "<redacted>",
        "redacted",
        "placeholder",
        "your-api-key-here",
        "changeme",
        "unknown",
        "unset",
        "string",
        "number",
        "boolean",
        "object",
        "function",
        "symbol",
        "bigint",
        "heading",
        "paragraph",
    }
)

_PRIV_ASSIGN_RE = re.compile(
    r"""
    \b(?:is_admin|isAdmin|is_superuser|isSuperuser|is_staff|isStaff|
       bypass_auth|bypassAuth|skip_auth|skipAuth)\b
    \s*=\s*(?=\S)
    [^;\n]{0,120}
    \b(?:request\.(?:args|GET|POST|form|json|data|headers|cookies|params)|
       req\.(?:query|body|headers|cookies|params)|ctx\.query|params\[|
       c\.(?:Query|GetHeader)|\$_(?:GET|POST|REQUEST|COOKIE))
    """,
    re.VERBOSE,
)
_PRIV_IF_RE = re.compile(r"\b(?:if|elif)\b")
_PRIV_REQ_SRC_RE = re.compile(
    r"\b(?:request\.(?:args|GET|POST|form|json|data|headers|cookies|params)|"
    r"req\.(?:query|body|headers|cookies|params)|ctx\.query|params\[|"
    r"c\.(?:Query|GetHeader)|\$_(?:GET|POST|REQUEST|COOKIE))"
)
_PRIV_KW_RE = re.compile(
    r"\b(?:admin|superuser|staff|bypass|debug|override|role)\b", re.IGNORECASE
)
_PRIV_GRANT_RE = re.compile(
    r"""
    \b(?:is_admin|isAdmin|is_superuser|isSuperuser|is_staff|isStaff|
       bypass_auth|bypassAuth|skip_auth|skipAuth)\s*=\s*(?:True|true)\b
    | \b(?:user\.)?role\s*=\s*["']admin["']
    | \breturn\s+(?:True|true)\b
    """,
    re.VERBOSE,
)

_RESET_CTX_RE = re.compile(
    r"\b(?:reset|forgot|verify|verification|invite|magic|recovery|confirmation|otp)\b",
    re.IGNORECASE,
)
_RESET_LHS_TARGET_RE = re.compile(
    r"\b[A-Za-z0-9_]{0,40}(?:token|otp|code|nonce|link)[A-Za-z0-9_]{0,40}\b",
    re.IGNORECASE,
)
_RESET_TOKEN_STRICT_RE = re.compile(
    r"\b(?:reset_?token|password_?reset|forgot_?password|recovery_?token|"
    r"verification_?token|verify_?token|invite_?token|magic_?link|confirmation_?token)\b",
    re.IGNORECASE,
)
_CSPRNG_RE = re.compile(
    r"\b(?:secrets\.|os\.urandom|crypto\.randomBytes|crypto\.randomUUID|"
    r"crypto\.getRandomValues|SecureRandom|random_bytes|random_int|uuid4|crypto/rand)\b"
)
_WEAK_HASH_CALL_RE = re.compile(
    r"""
    \b(?:hashlib\.(?:md5|sha1)|crypto\.createHash\s*\(\s*["'](?:md5|sha1)["']|
       MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']|(?:md5|sha1))\s*\(
    """,
    re.VERBOSE,
)
_SHA256_CALL_RE = re.compile(
    r"""\b(?:hashlib\.sha256|crypto\.createHash\s*\(\s*["']sha256["'])\s*\("""
)
_PREDICTABLE_INPUT_RE = re.compile(
    r"\b(?:email|username|user_?id|userId|time\.time|Date\.now|timestamp|microtime|"
    r"currentTimeMillis)\b",
    re.IGNORECASE,
)
_PREDICTABLE_UUID_TS_RE = re.compile(
    r"\b(?:uuid\.uuid(?:1|3|5)|time\.time|Date\.now|System\.currentTimeMillis|"
    r"time\.Now\s*\(\s*\)\s*\.Unix)\s*\("
)
_EXPIRY_VAR_ASSIGN_RE = re.compile(
    r"\b(?:expires?_?at|expiresAt|expiry|expiration|ttl|exp|created_?at|issued_?at|now)\s*="
)
_TOKEN_HASH_LHS_RE = re.compile(
    r"\b(?:token_?hash|hashed_?token|hash_?token|key_?hash|digest|pw_?hash|password_?hash)\s*="
)

_RESET_FUNC_NAME_RE = re.compile(
    r"(?:reset_?password|forgot_?password|request_?(?:password_)?reset|create_?reset_?token|"
    r"generate_?reset|send_?reset|verify_?reset|confirm_?reset|complete_?reset|password_?reset|"
    r"resetPassword|forgotPassword|requestPasswordReset|confirmPasswordReset)",
    re.IGNORECASE,
)
_RESET_CONFIRM_NAME_RE = re.compile(
    r"(?:confirm_?(?:password_)?reset|complete_?(?:password_)?reset|reset_?password|"
    r"confirmPasswordReset|resetPassword)",
    re.IGNORECASE,
)
_RESET_EXPIRY_GUARD_RE = re.compile(
    r"(?:expires?_?at|expiresAt|expiry|expiration|expire_?at|valid_?until|validUntil|"
    r"timedelta|Duration|setex)|\b(?:ttl|max_?age|maxAge)\b|"
    r"\.expire\s*\(|\bEX\s*=|\bexp\s*[:=]|\b(?:created_?at|issued_?at)\s*[+\-<>]",
    re.IGNORECASE,
)
_PASSWORD_UPDATE_RE = re.compile(
    r"""
    \b(?:hashed_?password|password_?hash|user\.password|account\.password)\s*=
    | \.(?:set_password|setPassword)\s*\(
    | \bUPDATE\s+\w+\s+SET\b[^;\n]{0,200}\bpassword\b
    | \bdata\s*:\s*\{[^;\n]{0,200}\b(?:password|passwordHash|hashedPassword)\b
    """,
    re.IGNORECASE | re.VERBOSE,
)
_RESET_INVALIDATION_RE = re.compile(
    r"""
    \b(?:reset_?token|password_?reset_?token|recovery_?token|resetToken)\s*=\s*
      (?:None|null|nil|undefined|["']["'])
    | \.(?:delete|deleteOne|deleteMany|deleteById|destroy|remove|pop|del)\s*\(
    | \bDELETE\s+FROM\b
    | \b(?:used|consumed|revoked|invalidated)\s*[:=]\s*(?:True|true|1)\b
    | \b(?:used_at|usedAt)\s*[:=]
    | \b(?:invalidate|revoke)_?\w*\s*\(
    """,
    re.IGNORECASE | re.VERBOSE,
)

_LOGIN_NAME_RE = re.compile(
    r"(?:^|/)(?:login|signin|sign_in|handle_login|post_login|do_login|login_user|"
    r"authenticate_user|user_login|loginHandler|signIn|handleLogin|postLogin)$",
    re.IGNORECASE,
)
_LOGIN_EXCLUDE_RE = re.compile(
    r"(?:logout|signout|log_out|register|signup|forgot|reset|refresh|status)",
    re.IGNORECASE,
)
_SESSION_IDENTITY_WRITE_RE = re.compile(
    r"""
    \b(?:request\.)?session\s*\[\s*["'](?:user|user_id|uid|username|email|auth|
       logged_in|account_id|role)["']\s*\]\s*=
    | \breq\.session\.(?:user|userId|uid|username|email|auth|loggedIn|accountId|role)\s*=
    | \bsession\.setAttribute\s*\(\s*["'](?:user|userId|username|principal|auth|role)["']
    | \$_SESSION\s*\[\s*["'](?:user|user_id|uid|username|auth|logged_in)["']\s*\]\s*=
    | \bsession\.(?:Set|Put)\s*\(\s*["'](?:user|user_id|uid|auth)["']
    | \bsession\s*\[\s*:(?:user_id|user|current_user)\s*\]\s*=
    """,
    re.VERBOSE,
)
_SESSION_REGEN_RE = re.compile(
    r"""
    \b(?:regenerate|regenerate_id|session_regenerate_id|cycle_key|changeSessionId|
       reset_session|RenewToken|renew_token|rotate_session|SignInAsync|auth_login)\b
    | \bsession\.(?:invalidate|clear)\s*\(
    | \bgetSession\s*\(\s*true\s*\)
    | \bdjango\.contrib\.auth\.login\s*\(
    """,
    re.VERBOSE,
)

_API_MUTATION_CTX_RE = re.compile(
    r"""
    @(?:app|router)\.(?:put|patch|delete)\s*\(
    | \b(?:app|router)\.(?:put|patch|delete)\s*\(
    | @(?:Put|Patch|Delete)Mapping\b
    | @MutationMapping\b
    | @strawberry\.mutation\b
    | \bMutation\s*:\s*\{
    | \[Http(?:Put|Patch|Delete)\b
    | \b(?:current_user|req\.user|ctx\.user|get_current_user|auth_user)\b
    """,
    re.VERBOSE,
)
_OWNERSHIP_FILTER_RE = re.compile(
    r"\b(?:user_id|userId|owner_id|ownerId|author_id|authorId|created_by|createdBy|"
    r"account_id|accountId|member_id|memberId|tenant_id|tenantId|org_id|orgId|"
    r"workspace_id|workspaceId)\b"
)
_OWNERSHIP_GUARD_WINDOW_RE = re.compile(
    r"""
    \.\s*(?:user_id|userId|owner_id|ownerId|author_id|authorId|created_by|createdBy)\s*
      (?:!=|!==|==|===|\.equals\s*\()
    | \b(?:require_owner|check_owner|verify_ownership|assert_owner|authorize_owner|
         is_owner|require_admin|is_admin|is_superuser)\b
    | hasRole\s*\(\s*["']ADMIN["']
    """,
    re.VERBOSE,
)
_RAW_SQL_MUTATE_ID_RE = re.compile(
    r"""\b(?:UPDATE\s+[`"'\[]*([A-Za-z_]\w*)[`"'\]]*\s+SET|DELETE\s+FROM\s+[`"'\[]*([A-Za-z_]\w*)[`"'\]]*)\s+[^;\n]{0,240}?\bWHERE\b(?P<where>[^;\n]{1,240})""",
    re.IGNORECASE,
)

_COMMERCE_FUNC_CTX_RE = re.compile(
    r"\b(?:checkout|cart|order|purchase|buy|billing|invoice|payment|refund|transfer|"
    r"withdraw|deposit|debit|credit|line_item|add_item|calculate_total|create_order|"
    r"createOrder|place_order|placeOrder)\b",
    re.IGNORECASE,
)
_QTY_MULT_RE = re.compile(
    r"""
    \b(?:price|unit_?price|unitPrice|rate|cost|fee)\b\s*\*\s*(?:[A-Za-z_]\w*\.)?(?:qty|quantity|units|item_count)\b
    | \b(?:qty|quantity|units|item_count)\b\s*\*\s*(?:[A-Za-z_]\w*\.)?(?:price|unit_?price|unitPrice|rate|cost|fee)\b
    | \b(?:balance|credits|wallet|funds)\s*-=\s*(?:[A-Za-z_]\w*\.)?(?:amount|qty|quantity)\b
    """,
    re.IGNORECASE | re.VERBOSE,
)
_QTY_POSITIVE_GUARD_RE = re.compile(
    r"""
    \b(?:qty|quantity|units|item_count|amount)\b[^;\n]{0,40}(?:<=?\s*0|<\s*1|>=?\s*1|>\s*0)
    | (?:0\s*>=?\s*|1\s*<=?\s*)\b(?:qty|quantity|units|item_count|amount)\b
    | \b(?:PositiveInt|MinValueValidator\s*\(\s*1|@Min\s*\(\s*1|@Positive)\b
    | \bField\s*\([^)\n]*(?:\bgt\s*=\s*0|\bge\s*=\s*1)
    | \.(?:positive|min)\s*\(\s*1?\s*\)
    | \b(?:Math\.max|max)\s*\(\s*1\s*,
    """,
    re.VERBOSE,
)

_BILLING_PRICE_FUNC_RE = re.compile(
    r"\b(?:checkout|payment|charge|create_order|createOrder|place_order|placeOrder|"
    r"billing|invoice|stripe|pay_order|process_payment|subscribe)\b",
    re.IGNORECASE,
)
_CLIENT_PRICE_READ_RE = re.compile(
    r"""
    \b(?:req\.(?:body|query)|request\.(?:json|data|form|args|POST|GET)|payload|body|params)
    (?:
        \.(?:price|unit_?price|unitPrice|total|total_?amount|totalAmount|subtotal|discount|amount)\b
      | (?:\[\s*["']|\.get\s*\(\s*["'])
        (?:price|unit_?price|unitPrice|total|total_?amount|totalAmount|subtotal|discount|amount)
        ["']
    )
    | \b(?:const|let|var)\s*\{[^}\n]{1,80}\}\s*=\s*(?:req\.body|body|payload)\b
    """,
    re.IGNORECASE | re.VERBOSE,
)
_CLIENT_PRICE_FIELD_RE = re.compile(
    r"\b(?:price|unit_?price|unitPrice|total|total_?amount|totalAmount|subtotal|discount|amount)\b",
    re.IGNORECASE,
)
_PRICE_SINK_RE = re.compile(
    r"""
    \b(?:total|amount|charge_amount|final_total|subtotal)\s*=
    | \b(?:PaymentIntent|paymentIntents|Charge)\.create\s*\(
    | \bOrder(?:\.objects)?\.create\s*\(
    | \b(?:charge|createPayment|processPayment)\s*\(
    """,
    re.VERBOSE,
)
_SERVER_PRICE_LOOKUP_RE = re.compile(
    r"\b(?:Product\.(?:objects|findById|findUnique|findOne)|Plan\.(?:objects|findById)|"
    r"prisma\.(?:product|plan)|get_product|fetch_price|PRICE_MAP|PRICING|"
    r"product\.price|plan\.price|plan\.amount|sku\.price)\b"
)

_SPOOFABLE_IP_HEADER_RE = re.compile(
    r"""["'](?:X-Forwarded-For|x-forwarded-for|HTTP_X_FORWARDED_FOR|X-Real-IP|x-real-ip|"""
    r"""HTTP_X_REAL_IP|X-Client-IP|x-client-ip|True-Client-IP|true-client-ip|"""
    r"""CF-Connecting-IP|cf-connecting-ip)["']"""
)
_IP_SECURITY_CTX_RE = re.compile(
    r"\b(?:rate_?limit|ratelimit|limiter|throttle|allowlist|whitelist|allowed_?ips?|"
    r"trusted_?ips?|blocked_?ips?|blacklist|ban|block|brute|attempt|quota|incr|"
    r"admin|internal|is_internal|ip_address|ip_network|in_cidr|auth|login)\b"
    r"|\b(?:==|===|\.includes|\.has)\b",
    re.IGNORECASE,
)
_IP_TRUSTED_PROXY_RE = re.compile(
    r"\b(?:TRUSTED_PROXIES|trusted_proxies|trustedProxies|PROXY_ALLOWLIST|ProxyFix|"
    r"ForwardedHeadersOptions|KnownProxies|is_trusted_proxy|isTrustedProxy)\b"
    r"|\bremote_addr\s+in\b|\bremoteAddress\s+in\b|\btrust\s+proxy\b",
    re.IGNORECASE,
)

_COOKIE_SETTING_BAD_RE = re.compile(
    r"\b(?:SESSION_COOKIE_HTTPONLY|SESSION_COOKIE_SECURE|REMEMBER_COOKIE_HTTPONLY|"
    r"REMEMBER_COOKIE_SECURE)\s*=\s*False\b"
    r"|\bSESSION_COOKIE_SAMESITE\s*=\s*None\b"
)
_COOKIE_CALL_RE = re.compile(
    r"\b(?:set_cookie|res\.cookie|cookies\.set|setcookie|http\.SetCookie|"
    r"ResponseCookie\.from|new\s+Cookie)\s*\("
)
_AUTH_COOKIE_NAME_RE = re.compile(
    r"(?:session|sess|sid|auth|jwt|access_?token|refresh_?token|id_?token|remember_?me)",
    re.IGNORECASE,
)
_NON_AUTH_COOKIE_NAME_RE = re.compile(
    r"(?:csrf|xsrf|theme|lang|locale|consent|pref)",
    re.IGNORECASE,
)


def _split_camel_snake(text: str) -> str:
    return re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text).replace("_", " ")


def _iter_function_windows(
    clean_lines: list[str],
    lang: str,
) -> list[tuple[str, int, int, str]]:
    """Return bounded (name, start_lineno_1based, end_idx_0based, body) for functions/handlers."""
    windows: list[tuple[str, int, int, str]] = []
    n = len(clean_lines)
    is_python = lang == "python"

    for idx, line_txt in enumerate(clean_lines):
        lineno = idx + 1
        func_name = ""
        decl_m = _sr_attr("_FUNC_DECL_RE", _FUNC_DECL_RE).match(line_txt)
        if decl_m:
            func_name = decl_m.group(1) or decl_m.group(2) or ""
        else:
            arrow_m = _JS_ARROW_FUNC_RE.match(line_txt)
            if arrow_m:
                func_name = arrow_m.group(1)
            else:
                route_m = _ROUTE_HANDLER_RE.match(line_txt)
                if route_m:
                    func_name = route_m.group(1)
        if not func_name:
            continue

        if is_python:
            def_indent = len(line_txt) - len(line_txt.lstrip())
            end_idx = min(n, idx + 80)
            for j in range(idx + 1, end_idx):
                raw = clean_lines[j]
                stripped = raw.lstrip()
                if not stripped:
                    continue
                if (len(raw) - len(stripped)) <= def_indent and stripped.startswith(
                    ("def ", "async def ", "class ", "@")
                ):
                    end_idx = j
                    break
            windows.append((func_name, lineno, end_idx, "\n".join(clean_lines[idx:end_idx])))
            continue

        # Brace-delimited languages: track block depth starting from the declaration line.
        depth = 0
        seen_open = False
        end_idx = min(n, idx + 80)
        for j in range(idx, min(n, idx + 120)):
            ln = clean_lines[j]
            opens = ln.count("{")
            closes = ln.count("}")
            if opens > 0:
                seen_open = True
            depth += opens - closes
            if seen_open and depth <= 0:
                end_idx = j + 1
                break
        windows.append((func_name, lineno, end_idx, "\n".join(clean_lines[idx:end_idx])))

    return windows


def _build_line_locator(clean: str) -> list[int]:
    """Build 0-based line start offsets for O(log L) offset->line lookup."""
    starts: list[int] = [0]
    pos = clean.find("\n")
    while pos != -1:
        starts.append(pos + 1)
        pos = clean.find("\n", pos + 1)
    return starts


def _fast_line(line_starts: list[int], offset: int) -> int:
    return bisect_right(line_starts, max(0, offset))


def _extract_call_args(text: str, open_idx: int, max_scan: int = 600) -> tuple[str, int]:
    """Bounded balanced-paren extraction so unclosed-paren bombs remain O(1) per site."""
    end_limit = min(len(text), open_idx + max_scan)
    next_close = text.find(")", open_idx + 1, end_limit)
    if next_close == -1:
        return "", open_idx + 1
    if (
        text.find("(", open_idx + 1, next_close) == -1
        and text.find("'", open_idx + 1, next_close) == -1
        and text.find('"', open_idx + 1, next_close) == -1
        and text.find("`", open_idx + 1, next_close) == -1
    ):
        return text[open_idx + 1 : next_close], next_close
    args_str, rel_close = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
        text[open_idx:end_limit], 0
    )
    return str(args_str), open_idx + int(rel_close)


def _compute_quote_mask(text: str) -> list[bool]:
    """Mark character indices inside string literals using C-speed find/slice ops."""
    n = len(text)
    masked = [False] * n
    idx = 0
    while idx < n:
        q_s = text.find("'", idx)
        q_d = text.find('"', idx)
        q_b = text.find("`", idx)
        start = -1
        for pos in (q_s, q_d, q_b):
            if pos != -1 and (start == -1 or pos < start):
                start = pos
        if start == -1:
            break
        quote = text[start]
        if quote == "`":
            q_end = text.find("`", start + 1)
            end = n if q_end == -1 else q_end + 1
            masked[start:end] = [True] * (end - start)
            idx = end
            continue
        q_end = text.find(quote, start + 1)
        if q_end != -1 and "\\" not in text[start + 1 : q_end]:
            end = q_end + 1
            masked[start:end] = [True] * (end - start)
            idx = end
            continue
        masked[start] = True
        j = start + 1
        while j < n:
            ch = text[j]
            masked[j] = True
            if ch == "\\":
                if j + 1 < n:
                    masked[j + 1] = True
                j += 2
                continue
            if ch == quote:
                j += 1
                break
            j += 1
        idx = j
    return masked


def _extract_cmp_operands(
    line_txt: str,
    op_start: int,
    op_end: int,
    in_quote: list[bool],
) -> tuple[str, str]:
    """Extract balanced left and right operand expressions around an equality operator."""
    stop_chars = frozenset({";", ",", "?", ":"})
    max_operand_span = 256

    depth = 0
    i = op_start - 1
    lhs_limit = max(0, op_start - max_operand_span)
    lhs_start = lhs_limit
    while i >= lhs_limit:
        if in_quote[i]:
            i -= 1
            continue
        ch = line_txt[i]
        if ch in {")", "]", "}"}:
            depth += 1
        elif ch in {"(", "[", "{"}:
            if depth == 0:
                lhs_start = i + 1
                break
            depth -= 1
        elif depth == 0:
            if ch in stop_chars:
                lhs_start = i + 1
                break
            if ch == "=" and (i == 0 or line_txt[i - 1] not in {"=", "!", "<", ">"}):
                lhs_start = i + 1
                break
            if ch in {"&", "|"} and i > 0 and line_txt[i - 1] == ch:
                lhs_start = i + 1
                break
        i -= 1

    lhs = line_txt[lhs_start:op_start].strip()
    for kw in ("if ", "elif ", "while ", "return ", "assert ", "unless ", "not "):
        if lhs.startswith(kw):
            lhs = lhs[len(kw) :].lstrip()
            break
    for kw in ("and ", "or "):
        if lhs.startswith(kw):
            lhs = lhs[len(kw) :].lstrip()
            break
    if lhs.startswith("!"):
        lhs = lhs[1:].strip()

    depth = 0
    j = op_end
    rhs_limit = min(len(line_txt), op_end + max_operand_span)
    rhs_end = rhs_limit
    while j < rhs_limit:
        if in_quote[j]:
            j += 1
            continue
        ch = line_txt[j]
        if ch in {"(", "[", "{"}:
            depth += 1
        elif ch in {")", "]", "}"}:
            if depth == 0:
                rhs_end = j
                break
            depth -= 1
        elif depth == 0:
            if ch in stop_chars:
                rhs_end = j
                break
            if ch in {"&", "|"} and j + 1 < len(line_txt) and line_txt[j + 1] == ch:
                rhs_end = j
                break
        j += 1

    rhs = line_txt[op_end:rhs_end].strip()
    if rhs[:1] not in {"'", '"', "`"}:
        if " and " in rhs:
            rhs = rhs.split(" and ", 1)[0].strip()
        if " or " in rhs:
            rhs = rhs.split(" or ", 1)[0].strip()
    return lhs, rhs


def _has_priv_cond_req(line_txt: str) -> bool:
    """Linear-time check for if/elif inspecting a request param/header with privilege keyword."""
    if "if" not in line_txt and "elif" not in line_txt:
        return False
    m_if = _PRIV_IF_RE.search(line_txt)
    if not m_if:
        return False
    for m_req in _PRIV_REQ_SRC_RE.finditer(line_txt, m_if.end()):
        tail = line_txt[m_req.end() : min(len(line_txt), m_req.end() + 48)]
        tail = tail.split("=", 1)[0].split(";", 1)[0]
        if _PRIV_KW_RE.search(tail):
            return True
    return False


def _redact_single_literal(orig_lines: list[str], lineno: int, literal: str) -> list[str]:
    """Return a copy of orig_lines with a specific secret literal redacted on lineno."""
    if lineno < 1 or lineno > len(orig_lines):
        return orig_lines
    updated = list(orig_lines)
    updated[lineno - 1] = updated[lineno - 1].replace(literal, '"<redacted>"', 1)
    return updated


def _scan_jwt_auth_gaps(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
    line_starts: list[int],
) -> None:
    if "jwt" not in clean and "JWT" not in clean and "unverified_claims" not in clean:
        return

    # 1. Unverified JWT decoding gaps not covered by memory_and_crypto
    for m in _JWT_LOWERCASE_FALSE_RE.finditer(clean):
        lineno = _fast_line(line_starts, m.start())
        ctx_prose = "\n".join(clean_lines[max(0, lineno - 3) : lineno])
        if _sr_attr("re", re).search(
            r"\b(?:title|title_zh|description|remediation)\s*=", ctx_prose
        ):
            continue
        _sr_attr("_emit", _emit)(
            out,
            seen,
            rule_id="v34-auth-jwt-unverified-decode",
            title="JWT signature verification explicitly disabled (verify_signature: false)",
            title_zh="JWT 签名验证被显式禁用 (verify_signature: false)",
            description=(
                "JWT decoding disables cryptographic signature verification via "
                "verify_signature: false, allowing forged claims."
            ),
            cwe_id="CWE-347",
            severity="critical",
            category="auth",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation="Enable signature verification and enforce an explicit algorithms allowlist.",
        )

    for m in _JWT_DECODE_GENERIC_RE.finditer(clean):
        prefix = m.group(1)
        lineno = _fast_line(line_starts, m.start())
        args_str, _ = _extract_call_args(clean, m.end() - 1)
        if not args_str:
            continue
        args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
        is_unverified = False
        if prefix == "jwt" and _sr_attr("re", re).search(r"\bverify\s*=\s*false\b", args_str):
            is_unverified = True
        elif lang == "ruby" and len(args) >= 3 and args[2].strip() == "false":
            is_unverified = True
        elif prefix == "JWT" and lang in {"java", "kotlin"}:
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=10, max_after=15
            )
            window = "\n".join(clean_lines[ws:we])
            if not _sr_attr("re", re).search(r"\bJWT\.require\s*\(|\.verify\s*\(", window):
                is_unverified = True
        if is_unverified:
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="v34-auth-jwt-unverified-decode",
                title="JWT decoded without signature verification",
                title_zh="JWT 未校验签名即解析载荷",
                description=(
                    f"{prefix}.decode() parses JWT claims without verifying the token signature."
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
                    "Verify the JWT signature using a trusted key and strict algorithm allowlist "
                    "(e.g. JWT.require(...).build().verify(token) or verify=True)."
                ),
            )

    if lang == "python":
        for m in _JWT_UNVERIFIED_CLAIMS_RE.finditer(clean):
            lineno = _fast_line(line_starts, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=10, max_after=20
            )
            window = "\n".join(clean_lines[ws:we])
            if _sr_attr("re", re).search(r"\bjwt\.(?:decode|verify)\s*\(", window):
                continue
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="v34-auth-jwt-unverified-decode",
                title="JWT get_unverified_claims() used without verification",
                title_zh="直接读取未验签 JWT 声明 get_unverified_claims()",
                description=(
                    "get_unverified_claims() returns claims without verifying the JWT signature "
                    "and no jwt.decode()/jwt.verify() call appears in the enclosing function."
                ),
                cwe_id="CWE-347",
                severity="critical",
                category="auth",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Use jwt.decode(token, key, algorithms=[...]) to verify claims.",
            )

    # 2. jwt.decode / jwt.verify missing explicit algorithms allowlist
    call_re: re.Pattern[str] | None = None
    if lang == "python":
        call_re = _JWT_PY_DECODE_RE
    elif lang in {"javascript", "typescript"}:
        call_re = _JWT_JS_VERIFY_RE
    if call_re is None:
        return

    for m in call_re.finditer(clean):
        lineno = _fast_line(line_starts, m.start())
        args_str, _ = _extract_call_args(clean, m.end() - 1)
        if not args_str:
            continue
        if _sr_attr("re", re).search(
            r"verify_signature|\bverify\s*=\s*(?:False|false)\b|\balgorithms\b", args_str
        ):
            continue
        args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
        has_var_opts = "**" in args_str or (
            len(args) >= 3 and not args[2].lstrip().startswith("{") and "=" not in args[2]
        )
        if has_var_opts:
            ws, _ = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=12, max_after=1
            )
            if _sr_attr("re", re).search(r"\balgorithms\b", "\n".join(clean_lines[ws:lineno])):
                continue
        _sr_attr("_emit", _emit)(
            out,
            seen,
            rule_id="v34-auth-jwt-missing-algorithms",
            title="JWT verification call omits explicit algorithms allowlist",
            title_zh="JWT 验签调用缺少显式 algorithms 算法白名单",
            description=(
                "JWT verification omits an explicit algorithms allowlist, risking algorithm "
                "downgrade or key-type confusion attacks."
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
                "Pass an explicit algorithm allowlist, e.g. algorithms=['RS256'] or "
                "{ algorithms: ['HS256'] }."
            ),
        )


def _is_timing_unsafe_pair(lhs: str, rhs: str) -> bool:
    if not lhs or not rhs:
        return False
    if lhs[:1] in {"'", '"', "`"} or rhs[:1] in {"'", '"', "`"}:
        return False
    if _LITERAL_ONLY_RE.match(lhs) or _LITERAL_ONLY_RE.match(rhs):
        return False
    if _NON_SECRET_EXPR_PREFIX_RE.search(lhs) or _NON_SECRET_EXPR_PREFIX_RE.search(rhs):
        return False
    if _TIMING_NON_SECRET_RE.search(lhs) or _TIMING_NON_SECRET_RE.search(rhs):
        return False
    if _TIMING_STRONG_IDENT_RE.search(lhs) or _TIMING_STRONG_IDENT_RE.search(rhs):
        return True
    return (bool(_TIMING_SOFT_TOKEN_RE.search(lhs)) and bool(_TIMING_PEER_RE.search(rhs))) or (
        bool(_TIMING_SOFT_TOKEN_RE.search(rhs)) and bool(_TIMING_PEER_RE.search(lhs))
    )


def _scan_timing_and_backdoors(
    file_path: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    for lineno, line_txt in enumerate(clean_lines, start=1):
        # 3. Timing-unsafe comparison & 13. Hardcoded backdoor literal check
        emitted_backdoor = False
        has_cmp = any(op in line_txt for op in ("==", "!=", ".equals(", ".equalsIgnoreCase("))
        if (
            has_cmp
            and not _CONST_TIME_SAFE_RE.search(line_txt)
            and not _sr_attr("re", re).search(r"\.(?:where|filter)\s*\(", line_txt)
            and (
                _TIMING_STRONG_IDENT_RE.search(line_txt)
                or _TIMING_SOFT_TOKEN_RE.search(line_txt)
                or _BACKDOOR_IDENT_RE.search(line_txt)
            )
        ):
            in_quote = _compute_quote_mask(line_txt)
            emitted_timing = False
            pairs: list[tuple[str, str]] = []
            line_len = len(line_txt)
            for op_m in _CMP_OP_RE.finditer(line_txt):
                op_s, op_e = op_m.start(), op_m.end()
                if in_quote[op_s]:
                    continue
                lm = _SIMPLE_LHS_RE.search(line_txt[max(0, op_s - 68) : op_s])
                rm = _SIMPLE_RHS_RE.match(line_txt[op_e : min(line_len, op_e + 88)])
                if lm and rm:
                    pairs.append((lm.group(1), rm.group(1)))
                else:
                    pairs.append(_extract_cmp_operands(line_txt, op_s, op_e, in_quote))
            for eq_m in _EQUALS_CALL_RE.finditer(line_txt):
                arg_str, _ = _extract_call_args(line_txt, eq_m.end() - 1)
                if arg_str:
                    pairs.append((eq_m.group(1), arg_str.strip()))

            for lhs, rhs in pairs:
                if not emitted_timing and _is_timing_unsafe_pair(lhs, rhs):
                    _sr_attr("_emit", _emit)(
                        out,
                        seen,
                        rule_id="v34-auth-timing-unsafe-comparison",
                        title="Timing-unsafe comparison of secret, HMAC, or auth token",
                        title_zh="密钥/HMAC/认证令牌使用非恒定时间比较 (时序侧信道风险)",
                        description=(
                            "Comparing secrets, HMAC signatures, or tokens with ==/!=/.equals() "
                            "leaks prefix bytes via timing side channels."
                        ),
                        cwe_id="CWE-208",
                        severity="high",
                        category="crypto",
                        language=lang,
                        confidence="high",
                        file_path=file_path,
                        line=lineno,
                        orig_lines=orig_lines,
                        remediation=(
                            "Use constant-time comparison: hmac.compare_digest (Python), "
                            "crypto.timingSafeEqual (Node.js), MessageDigest.isEqual (Java), "
                            "hmac.Equal (Go), or hash_equals (PHP)."
                        ),
                    )
                    emitted_timing = True
                if not emitted_backdoor:
                    ident_side = ""
                    lit_side = ""
                    if rhs[:1] in {"'", '"', "`"} and len(rhs) >= 5 and _LITERAL_ONLY_RE.match(rhs):
                        ident_side, lit_side = lhs, rhs
                    elif (
                        lhs[:1] in {"'", '"', "`"} and len(lhs) >= 5 and _LITERAL_ONLY_RE.match(lhs)
                    ):
                        ident_side, lit_side = rhs, lhs
                    if ident_side and lit_side:
                        inner = lit_side[1:-1]
                        reject_ctx = "\n".join(
                            clean_lines[lineno - 1 : min(len(clean_lines), lineno + 2)]
                        )
                        is_reject_guard = bool(
                            _sr_attr("re", re).search(
                                r"\b(?:raise|throw)\b|\bstatus\s*\(\s*40[13]\s*\)",
                                reject_ctx,
                            )
                        )
                        if (
                            not is_reject_guard
                            and not _NON_SECRET_EXPR_PREFIX_RE.search(ident_side)
                            and inner.lower() not in _BACKDOOR_SAFE_VALUES
                            and not _TIMING_NON_SECRET_RE.search(ident_side)
                            and _BACKDOOR_IDENT_RE.search(ident_side)
                        ):
                            safe_lines = _redact_single_literal(orig_lines, lineno, lit_side)
                            _sr_attr("_emit", _emit)(
                                out,
                                seen,
                                rule_id="v34-auth-hardcoded-backdoor-bypass",
                                title="Hardcoded token or backdoor literal compared in auth check",
                                title_zh="认证逻辑存在硬编码密钥/后门令牌比对绕过风险",
                                description=(
                                    "Authentication or authorization check compares input against "
                                    "a hardcoded string literal, creating a static backdoor."
                                ),
                                cwe_id="CWE-798",
                                severity="critical",
                                category="auth",
                                language=lang,
                                confidence="high",
                                file_path=file_path,
                                line=lineno,
                                orig_lines=safe_lines,
                                remediation=(
                                    "Remove hardcoded bypass tokens and verify credentials "
                                    "against a secrets manager or cryptographic key store using "
                                    "constant-time comparison."
                                ),
                                redact_secret=True,
                            )
                            emitted_backdoor = True
                if emitted_timing and emitted_backdoor:
                    break

        # 14. Client-controlled admin/privilege flag from request parameter
        if emitted_backdoor:
            continue
        if _PRIV_ASSIGN_RE.search(line_txt):
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="v34-auth-client-controlled-privilege",
                title="Privilege or admin flag assigned directly from untrusted request input",
                title_zh="管理员/特权标志直接来源于不可信请求参数",
                description=(
                    "A privilege flag (e.g. is_admin, isAdmin, bypass_auth) is populated from "
                    "untrusted request parameters, headers, or body."
                ),
                cwe_id="CWE-807",
                severity="critical",
                category="authz",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation=(
                    "Derive privilege and role flags strictly from verified server-side user "
                    "records or signed session claims, never from request parameters."
                ),
            )
            continue

        if _has_priv_cond_req(line_txt):
            lookahead = "\n".join(clean_lines[lineno - 1 : min(len(clean_lines), lineno + 3)])
            if _PRIV_GRANT_RE.search(lookahead):
                _sr_attr("_emit", _emit)(
                    out,
                    seen,
                    rule_id="v34-auth-client-controlled-privilege",
                    title="Request parameter triggers admin/auth bypass privilege grant",
                    title_zh="请求参数或请求头可触发管理员权限/认证绕过",
                    description=(
                        "Condition inspects a client-controlled parameter or header to grant "
                        "admin privileges or bypass authentication."
                    ),
                    cwe_id="CWE-807",
                    severity="critical",
                    category="authz",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation=(
                        "Remove query/header debug admin overrides and enforce server-side RBAC."
                    ),
                )


def _scan_reset_and_session(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    # 4. Predictable password reset / verification token (md5/sha1/uuid1/timestamp)
    for lineno, line_txt in enumerate(clean_lines, start=1):
        if _CSPRNG_RE.search(line_txt) or _TOKEN_HASH_LHS_RE.search(line_txt):
            continue
        matched_weak = False
        if _WEAK_HASH_CALL_RE.search(line_txt):
            matched_weak = True
        elif _SHA256_CALL_RE.search(line_txt):
            m_sha = _SHA256_CALL_RE.search(line_txt)
            assert m_sha is not None
            args_str, _ = _extract_call_args(line_txt, m_sha.end() - 1)
            if _PREDICTABLE_INPUT_RE.search(args_str) and not _sr_attr("re", re).search(
                r"\b(?:raw_?token|token|secret|nonce|random|bytes|urandom)\b",
                args_str,
                _sr_attr("re", re).IGNORECASE,
            ):
                matched_weak = True
        elif _PREDICTABLE_UUID_TS_RE.search(line_txt):
            if not _EXPIRY_VAR_ASSIGN_RE.search(line_txt) and not _sr_attr("re", re).search(
                r"[<>]=?", line_txt
            ):
                matched_weak = True
        if not matched_weak:
            continue

        ws, _ = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
            clean_lines, lineno, lang, max_before=20, max_after=0
        )
        header = clean_lines[ws] if ws < len(clean_lines) else ""
        ctx_blob = _split_camel_snake(
            "\n".join(clean_lines[max(0, lineno - 3) : min(len(clean_lines), lineno + 2)])
            + "\n"
            + header
        )
        if not _RESET_LHS_TARGET_RE.search(line_txt) and not _RESET_TOKEN_STRICT_RE.search(
            ctx_blob
        ):
            continue
        if not _RESET_TOKEN_STRICT_RE.search(ctx_blob) and not _RESET_CTX_RE.search(ctx_blob):
            continue
        _sr_attr("_emit", _emit)(
            out,
            seen,
            rule_id="v34-auth-predictable-reset-token",
            title="Predictable hash or timestamp used for password reset/auth token",
            title_zh="使用可预测哈希或时间戳生成密码重置/认证令牌",
            description=(
                "Password reset or verification token is derived from MD5/SHA1, UUIDv1, or a "
                "timestamp instead of a cryptographically secure random generator."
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
                "Generate reset and verification tokens with a CSPRNG (e.g. secrets.token_urlsafe(32) "
                "or crypto.randomBytes(32)) and store only a SHA-256 digest."
            ),
        )

    # 5, 6, 7: Function-level reset token expiry/single-use and session fixation
    for func_name, start_lineno, end_idx, body in _iter_function_windows(clean_lines, lang):
        body_lines = clean_lines[start_lineno - 1 : end_idx]
        if len(body_lines) < 2:
            continue

        has_reset_token = bool(_RESET_TOKEN_STRICT_RE.search(body)) or (
            bool(_RESET_FUNC_NAME_RE.search(func_name))
            and bool(_sr_attr("re", re).search(r"\btoken\b", body, _sr_attr("re", re).I))
        )
        if has_reset_token:
            has_token_op = bool(
                _sr_attr("re", re).search(
                    r"(?:=|create|save|insert|set|update|filter|find|get|SELECT|UPDATE)",
                    body,
                    _sr_attr("re", re).IGNORECASE,
                )
            )
            if has_token_op and not _RESET_EXPIRY_GUARD_RE.search(body):
                emit_line = start_lineno
                for offset, ln in enumerate(body_lines):
                    if _RESET_TOKEN_STRICT_RE.search(ln) or "token" in ln.lower():
                        emit_line = start_lineno + offset
                        break
                _sr_attr("_emit", _emit)(
                    out,
                    seen,
                    rule_id="v34-auth-reset-token-no-expiry",
                    title="Password reset token lacks expiration or TTL enforcement",
                    title_zh="密码重置令牌缺少有效期或过期校验",
                    description=(
                        f"Password reset function '{func_name}' issues or consumes a reset token "
                        "without setting or checking an expiration timestamp or TTL."
                    ),
                    cwe_id="CWE-613",
                    severity="high",
                    category="auth",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=emit_line,
                    orig_lines=orig_lines,
                    remediation=(
                        "Bind every password reset token to a short TTL (e.g. 15 minutes) and "
                        "reject expired tokens before resetting credentials."
                    ),
                )

            pw_m = _PASSWORD_UPDATE_RE.search(body)
            is_confirm = bool(_RESET_CONFIRM_NAME_RE.search(func_name)) or bool(
                _RESET_TOKEN_STRICT_RE.search(body)
            )
            if pw_m and is_confirm and not _RESET_INVALIDATION_RE.search(body):
                pw_line = (
                    start_lineno
                    + _sr_attr("_line_of_offset", _line_of_offset)(body, pw_m.start())
                    - 1
                )
                _sr_attr("_emit", _emit)(
                    out,
                    seen,
                    rule_id="v34-auth-reset-token-reusable",
                    title="Password reset token not invalidated after password update",
                    title_zh="密码重置完成后未作废或删除重置令牌 (可重复使用)",
                    description=(
                        f"Function '{func_name}' updates the user password from a reset flow "
                        "without deleting or marking the reset token as used."
                    ),
                    cwe_id="CWE-640",
                    severity="high",
                    category="auth",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=pw_line,
                    orig_lines=orig_lines,
                    remediation=(
                        "Atomically delete or mark the reset token as used in the same "
                        "transaction when updating the password."
                    ),
                )

        # 7. Session fixation in login handler
        is_login_fn = bool(_LOGIN_NAME_RE.search(func_name)) and not bool(
            _LOGIN_EXCLUDE_RE.search(func_name)
        )
        if not is_login_fn and start_lineno >= 2:
            deco = "\n".join(clean_lines[max(0, start_lineno - 3) : start_lineno - 1])
            if _sr_attr("re", re).search(
                r"""["'][^"']*/(?:login|signin)["']""", deco, _sr_attr("re", re).I
            ):
                is_login_fn = True
        if is_login_fn:
            sess_m = _SESSION_IDENTITY_WRITE_RE.search(body)
            if sess_m and not _SESSION_REGEN_RE.search(body):
                sess_line = (
                    start_lineno
                    + _sr_attr("_line_of_offset", _line_of_offset)(body, sess_m.start())
                    - 1
                )
                _sr_attr("_emit", _emit)(
                    out,
                    seen,
                    rule_id="v34-auth-session-fixation",
                    title="Login handler binds session identity without regenerating session ID",
                    title_zh="登录处理器写入会话状态前未重置/轮换 Session ID (会话固定风险)",
                    description=(
                        f"Login handler '{func_name}' writes authenticated identity into an "
                        "existing session without calling regenerate/cycle_key/changeSessionId."
                    ),
                    cwe_id="CWE-384",
                    severity="high",
                    category="auth",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=sess_line,
                    orig_lines=orig_lines,
                    remediation=(
                        "Regenerate the session identifier upon authentication (e.g. "
                        "req.session.regenerate, request.session.cycle_key(), request.changeSessionId(), "
                        "or session_regenerate_id(true))."
                    ),
                )


def _scan_idor_mutations(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    if not _API_MUTATION_CTX_RE.search(clean):
        return

    def _has_ownership_guard(lineno: int, predicate: str) -> bool:
        if _OWNERSHIP_FILTER_RE.search(predicate):
            return True
        if _sr_attr("re", re).search(
            r"\b(?:current_user|req\.user|ctx\.user|principal|auth_user)\.id\b", predicate
        ):
            return True
        ws = max(0, lineno - 8)
        we = min(len(clean_lines), lineno + 6)
        return bool(_OWNERSHIP_GUARD_WINDOW_RE.search("\n".join(clean_lines[ws:we])))

    def _emit_idor(lineno: int, desc: str) -> None:
        _sr_attr("_emit", _emit)(
            out,
            seen,
            rule_id="v34-auth-idor-mutation-no-ownership",
            title="REST/GraphQL UPDATE or DELETE by ID missing ownership check",
            title_zh="REST/GraphQL 按 ID 执行更新或删除操作缺少所有权校验 (IDOR)",
            description=desc,
            cwe_id="CWE-639",
            severity="high",
            category="authz",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation=(
                "Scope the UPDATE/DELETE predicate with the authenticated user/owner ID "
                "(e.g. WHERE id = ? AND user_id = ?) or verify record ownership before mutating."
            ),
        )

    # Raw SQL UPDATE/DELETE ... WHERE id = ... across all languages
    line_starts = _build_line_locator(clean)
    for m in _RAW_SQL_MUTATE_ID_RE.finditer(clean):
        table = m.group(1) or m.group(2) or ""
        if _sr_attr("_TENANT_SELF_MODEL_RE", _TENANT_SELF_MODEL_RE).match(table):
            continue
        where_clause = m.group("where")
        if not _sr_attr("re", re).search(r"\bid\s*=", where_clause, _sr_attr("re", re).IGNORECASE):
            continue
        lineno = _fast_line(line_starts, m.start())
        if _has_ownership_guard(lineno, where_clause):
            continue
        _emit_idor(
            lineno,
            f"Raw SQL mutation on '{table}' filters by id without user/owner filter.",
        )

    if lang == "python":
        for m in _sr_attr("re", re).finditer(
            r"\b(?P<model>[A-Za-z_]\w*)\.objects\.filter\s*\(", clean
        ):
            model = m.group("model")
            args_str, close_idx = _extract_call_args(clean, m.end() - 1)
            if not args_str:
                continue
            chain = clean[close_idx : min(len(clean), close_idx + 80)].split("\n", 1)[0]
            if not _sr_attr("re", re).search(r"\.(?:update|delete)\s*\(", chain):
                continue
            if not _sr_attr("re", re).search(r"\b(?:id|pk)\s*=", args_str):
                continue
            lineno = _fast_line(line_starts, m.start())
            if _has_ownership_guard(lineno, args_str):
                continue
            _emit_idor(
                lineno,
                f"Django ORM '{model}.objects.filter(...)' mutates by id/pk without ownership filter.",
            )
        for m in _sr_attr("re", re).finditer(
            r"\bsession\.query\s*\(\s*(?P<model>[A-Za-z_]\w*)\s*\)\s*\.filter(?:_by)?\s*\(",
            clean,
        ):
            model = m.group("model")
            args_str, close_idx = _extract_call_args(clean, m.end() - 1)
            if not args_str:
                continue
            chain = clean[close_idx : min(len(clean), close_idx + 80)].split("\n", 1)[0]
            if not _sr_attr("re", re).search(r"\.(?:update|delete)\s*\(", chain):
                continue
            if not _sr_attr("re", re).search(r"\bid\b", args_str):
                continue
            lineno = _fast_line(line_starts, m.start())
            if _has_ownership_guard(lineno, args_str):
                continue
            _emit_idor(
                lineno,
                f"SQLAlchemy '{model}' mutation filters by id without user/owner filter.",
            )

    elif lang in {"javascript", "typescript"}:
        for m in _sr_attr("re", re).finditer(
            r"\b(?P<model>[A-Za-z_]\w*)\.(?:findByIdAndUpdate|findByIdAndDelete|findByIdAndRemove)\s*\(",
            clean,
        ):
            model = m.group("model")
            args_str, _ = _extract_call_args(clean, m.end() - 1)
            if not args_str:
                continue
            lineno = _fast_line(line_starts, m.start())
            if _has_ownership_guard(lineno, args_str):
                continue
            _emit_idor(
                lineno,
                f"{model}.{m.group(0).split('.')[-1].rstrip('(')}() mutates by ID without ownership check.",
            )
        for m in _sr_attr("re", re).finditer(
            r"\b(?P<model>[A-Za-z_]\w*)\.(?:update|updateOne|delete|deleteOne|destroy)\s*\(",
            clean,
        ):
            model = m.group("model")
            args_str, _ = _extract_call_args(clean, m.end() - 1)
            if not args_str:
                continue
            if not _sr_attr("re", re).search(
                r"\b(?:where\s*:\s*\{[^}]*\b_?id\b|\b_id\s*:)", args_str
            ):
                continue
            lineno = _fast_line(line_starts, m.start())
            if _has_ownership_guard(lineno, args_str):
                continue
            _emit_idor(
                lineno,
                f"{model} mutation filters by id without user/owner isolation.",
            )

    elif lang in {"java", "kotlin"}:
        for m in _sr_attr("re", re).finditer(
            r"\b(?P<repo>[A-Za-z_]\w*(?:Repository|Repo))\.deleteById\s*\(", clean
        ):
            repo = m.group("repo")
            args_str, _ = _extract_call_args(clean, m.end() - 1)
            if not args_str:
                continue
            lineno = _fast_line(line_starts, m.start())
            if _has_ownership_guard(lineno, args_str):
                continue
            _emit_idor(
                lineno,
                f"{repo}.deleteById() deletes record without verifying owner/user scope.",
            )


def _scan_billing_logic(
    file_path: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    for func_name, start_lineno, end_idx, body in _iter_function_windows(clean_lines, lang):
        body_lines = clean_lines[start_lineno - 1 : end_idx]
        norm_func = _split_camel_snake(func_name)

        # 9. Negative / unvalidated quantity or debit amount
        if _COMMERCE_FUNC_CTX_RE.search(norm_func) or _COMMERCE_FUNC_CTX_RE.search(body):
            qty_m = _QTY_MULT_RE.search(body)
            if qty_m and not _QTY_POSITIVE_GUARD_RE.search(body):
                qty_line = (
                    start_lineno
                    + _sr_attr("_line_of_offset", _line_of_offset)(body, qty_m.start())
                    - 1
                )
                _sr_attr("_emit", _emit)(
                    out,
                    seen,
                    rule_id="v34-logic-negative-quantity",
                    title="Checkout/billing uses quantity or amount without positive-bound check",
                    title_zh="结账或计费逻辑使用数量/金额未校验正数范围 (负数数量漏洞)",
                    description=(
                        f"Function '{func_name}' computes billing totals or balance debits "
                        "without asserting quantity/amount > 0, enabling negative quantity credit."
                    ),
                    cwe_id="CWE-840",
                    severity="high",
                    category="business_logic",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=qty_line,
                    orig_lines=orig_lines,
                    remediation=(
                        "Enforce quantity >= 1 (and integer bounds) server-side before "
                        "computing totals or mutating balances."
                    ),
                )

        # 10. Client-supplied price / total trusted in checkout or payment
        if _BILLING_PRICE_FUNC_RE.search(norm_func) or _BILLING_PRICE_FUNC_RE.search(body):
            if not _SERVER_PRICE_LOOKUP_RE.search(body) and _PRICE_SINK_RE.search(body):
                for offset, ln in enumerate(body_lines):
                    if _CLIENT_PRICE_READ_RE.search(ln) and _CLIENT_PRICE_FIELD_RE.search(ln):
                        _sr_attr("_emit", _emit)(
                            out,
                            seen,
                            rule_id="v34-logic-client-supplied-price",
                            title="Checkout or payment trusts client-supplied price/total",
                            title_zh="结账或支付逻辑直接信任客户端传入的价格或总金额",
                            description=(
                                f"Function '{func_name}' reads price, total, or discount from "
                                "client input for payment/order creation without server catalog lookup."
                            ),
                            cwe_id="CWE-602",
                            severity="critical",
                            category="business_logic",
                            language=lang,
                            confidence="high",
                            file_path=file_path,
                            line=start_lineno + offset,
                            orig_lines=orig_lines,
                            remediation=(
                                "Look up authoritative prices and tax/discount rules from server-side "
                                "catalog/database records and compute totals exclusively on the server."
                            ),
                        )
                        break


def _scan_ip_and_cookies(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
    line_starts: list[int],
) -> None:
    # 11. Spoofable X-Forwarded-For / X-Real-IP trusted directly
    for m in _SPOOFABLE_IP_HEADER_RE.finditer(clean):
        lineno = _fast_line(line_starts, m.start())
        line_txt = clean_lines[lineno - 1]
        if not _sr_attr("re", re).search(
            r"\b(?:headers|header|META|SERVER|request|req|ctx)\b|\.(?:get|Get)\s*\(|\[",
            line_txt,
        ):
            continue
        if _sr_attr("re", re).search(r"\b(?:logger|logging|console\.log|audit_log)\.", line_txt):
            ws_chk, we_chk = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=3, max_after=3
            )
            if not _IP_SECURITY_CTX_RE.search("\n".join(clean_lines[ws_chk:we_chk])):
                continue
        ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
            clean_lines, lineno, lang, max_before=12, max_after=18
        )
        window = "\n".join(clean_lines[ws:we])
        if not _IP_SECURITY_CTX_RE.search(window):
            continue
        if _IP_TRUSTED_PROXY_RE.search(window):
            continue
        _sr_attr("_emit", _emit)(
            out,
            seen,
            rule_id="v34-auth-spoofable-client-ip",
            title="Spoofable X-Forwarded-For/X-Real-IP trusted without proxy allowlist",
            title_zh="未校验可信代理直接信任 X-Forwarded-For/X-Real-IP 客户端 IP",
            description=(
                "Rate limiting, IP allowlisting, or auth logic reads a spoofable forwarding "
                "header directly without verifying the immediate peer against trusted proxies."
            ),
            cwe_id="CWE-290",
            severity="high",
            category="auth",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation=(
                "Only honor X-Forwarded-For/X-Real-IP when the direct socket peer IP is in an "
                "explicit TRUSTED_PROXIES allowlist, taking the rightmost untrusted hop."
            ),
        )

    # 12. Insecure session cookie flags (missing HttpOnly / Secure / SameSite)
    for m in _COOKIE_SETTING_BAD_RE.finditer(clean):
        lineno = _fast_line(line_starts, m.start())
        _sr_attr("_emit", _emit)(
            out,
            seen,
            rule_id="v34-auth-insecure-session-cookie",
            title="Session cookie security setting explicitly disabled",
            title_zh="会话 Cookie 安全属性 (HttpOnly/Secure/SameSite) 被显式关闭",
            description="Global session cookie configuration disables HttpOnly, Secure, or SameSite.",
            cwe_id="CWE-614",
            severity="high",
            category="auth",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation="Set SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=True, and SameSite='Lax'/'Strict'.",
        )

    if lang in {"javascript", "typescript"}:
        for m in _sr_attr("re", re).finditer(r"\bsession\s*\(", clean):
            args_str, _ = _extract_call_args(clean, m.end() - 1)
            if not args_str or not _sr_attr("re", re).search(r"\bcookie\s*:\s*\{", args_str):
                continue
            lineno = _fast_line(line_starts, m.start())
            has_httponly = bool(
                _sr_attr("re", re).search(
                    r"\bhttpOnly\s*:\s*true\b", args_str, _sr_attr("re", re).I
                )
            )
            has_secure = bool(
                _sr_attr("re", re).search(
                    r"\bsecure\s*:\s*(?:true|[^,\n}]*(?:prod|production|isProd))",
                    args_str,
                    _sr_attr("re", re).I,
                )
            )
            has_samesite = bool(
                _sr_attr("re", re).search(
                    r"""\bsameSite\s*:\s*(?:["'](?:lax|strict)["']|true\b)""",
                    args_str,
                    _sr_attr("re", re).I,
                )
            )
            if not (has_httponly and has_secure and has_samesite):
                _sr_attr("_emit", _emit)(
                    out,
                    seen,
                    rule_id="v34-auth-insecure-session-cookie",
                    title="Express session cookie missing HttpOnly, Secure, or SameSite",
                    title_zh="Express 会话 Cookie 缺少 HttpOnly、Secure 或 SameSite 安全属性",
                    description=(
                        "Session middleware cookie configuration omits or disables HttpOnly, "
                        "Secure, or SameSite protection."
                    ),
                    cwe_id="CWE-614",
                    severity="high",
                    category="auth",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation=(
                        "Configure cookie: { httpOnly: true, secure: true, sameSite: 'lax' }."
                    ),
                )

    for m in _COOKIE_CALL_RE.finditer(clean):
        lineno = _fast_line(line_starts, m.start())
        args_str, close_idx = _extract_call_args(clean, m.end() - 1)
        if not args_str:
            continue
        tail = clean[close_idx : min(len(clean), close_idx + 240)].split(";", 1)[0]
        full_spec = args_str + "\n" + tail
        if "http.SetCookie" in m.group(0) and "&http.Cookie" not in args_str:
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=8, max_after=2
            )
            full_spec = "\n".join(clean_lines[ws:we])
        elif "new" in m.group(0):
            full_spec = (
                args_str + "\n" + "\n".join(clean_lines[lineno : min(len(clean_lines), lineno + 6)])
            )

        first_arg = (_sr_attr("_split_top_level_args", _split_top_level_args)(args_str) or [""])[0]
        cookie_target = first_arg + " " + full_spec[:120]
        if _NON_AUTH_COOKIE_NAME_RE.search(first_arg):
            continue
        if not _AUTH_COOKIE_NAME_RE.search(cookie_target):
            continue

        has_httponly_bad = bool(
            _sr_attr("re", re).search(
                r"\bhttp_?only\s*[:=]\s*(?:False|false)\b|\.httpOnly\s*\(\s*false\s*\)|"
                r"\.setHttpOnly\s*\(\s*false\s*\)",
                full_spec,
                _sr_attr("re", re).IGNORECASE,
            )
        )
        has_secure_bad = bool(
            _sr_attr("re", re).search(
                r"\bsecure\s*[:=]\s*(?:False|false)\b|\.secure\s*\(\s*false\s*\)|"
                r"\.setSecure\s*\(\s*false\s*\)",
                full_spec,
                _sr_attr("re", re).IGNORECASE,
            )
        )
        has_httponly = bool(
            _sr_attr("re", re).search(
                r"\bhttp_?only\s*[:=]\s*(?:True|true)\b|\.httpOnly\s*\(\s*true\s*\)|"
                r"\.setHttpOnly\s*\(\s*true\s*\)",
                full_spec,
                _sr_attr("re", re).IGNORECASE,
            )
        )
        has_secure = bool(
            _sr_attr("re", re).search(
                r"\bsecure\s*[:=]\s*(?:True|true|[^,\n;}]*(?:prod|production|is_?prod|not\s+debug))|"
                r"\.secure\s*\(\s*true\s*\)|\.setSecure\s*\(\s*true\s*\)",
                full_spec,
                _sr_attr("re", re).IGNORECASE,
            )
        )
        has_samesite = bool(
            _sr_attr("re", re).search(
                r"\bsame_?site\s*[:=]\s*(?:[\"'](?:lax|strict)[\"']|http\.SameSite)|"
                r"\.sameSite\s*\(\s*[\"'](?:Lax|Strict)[\"']\s*\)",
                full_spec,
                _sr_attr("re", re).IGNORECASE,
            )
        )
        if lang == "php" and "setcookie" in m.group(0):
            php_args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            if (
                len(php_args) >= 7
                and php_args[5].strip().lower() == "true"
                and php_args[6].strip().lower() == "true"
            ):
                has_secure = True
                has_httponly = True
        if lang in {"java", "kotlin"} and "new" in m.group(0):
            # Standard Servlet Cookie has no built-in SameSite setter prior to Servlet 6.
            has_samesite = True

        if has_httponly_bad or has_secure_bad or not (has_httponly and has_secure and has_samesite):
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="v34-auth-insecure-session-cookie",
                title="Session cookie missing HttpOnly, Secure, or SameSite protection",
                title_zh="会话 Cookie 缺少 HttpOnly、Secure 或 SameSite 安全标志",
                description=(
                    "Authentication or session cookie omits or disables HttpOnly, Secure, or "
                    "SameSite attributes, exposing tokens to XSS theft or CSRF/plaintext leakage."
                ),
                cwe_id="CWE-614",
                severity="high",
                category="auth",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation=(
                    "Set HttpOnly=true, Secure=true, and SameSite='Lax' (or 'Strict') on all "
                    "session and authentication cookies."
                ),
            )


def _scan_auth_and_logic_expanded(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    line_starts = _build_line_locator(clean)
    _scan_jwt_auth_gaps(file_path, clean, clean_lines, orig_lines, lang, out, seen, line_starts)
    _scan_timing_and_backdoors(file_path, clean_lines, orig_lines, lang, out, seen)
    _scan_reset_and_session(file_path, clean, clean_lines, orig_lines, lang, out, seen)
    _scan_idor_mutations(file_path, clean, clean_lines, orig_lines, lang, out, seen)
    _scan_billing_logic(file_path, clean_lines, orig_lines, lang, out, seen)
    _scan_ip_and_cookies(file_path, clean, clean_lines, orig_lines, lang, out, seen, line_starts)
