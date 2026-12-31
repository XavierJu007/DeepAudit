"""OAuth, SAML, multi-tenant isolation, and mass-assignment semantic rules."""

from __future__ import annotations

import re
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
