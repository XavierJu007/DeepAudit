"""C#/ASP.NET, GraphQL, and web/data-layer injection semantic security rules."""

from __future__ import annotations

import re
from typing import Any

from . import (
    _PATH_ALLOWLIST_GUARD_RE,
    _SQL_PARAM_MARKER_RE,
    _SQL_VERB_RE,
    _emit,
    _extract_balanced_parens,
    _find_enclosing_window,
    _is_static_literal_expr,
    _line_of_offset,
    _split_top_level_args,
    _sr_attr,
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
    for m in _sr_attr("re", re).finditer(r"\bnew\s+(?:System\.Runtime\.Serialization\.Formatters\.Binary\.)?BinaryFormatter\s*\(", clean):
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
        _sr_attr("_emit", _emit)(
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
    for m in _sr_attr("re", re).finditer(
        r"\bnew\s+(?:LosFormatter|NetDataContractSerializer|SoapFormatter|ObjectStateFormatter)\s*\(",
        clean,
    ):
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
        _sr_attr("_emit", _emit)(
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
    for m in _sr_attr("re", re).finditer(r"\bTypeNameHandling\.(?:All|Auto|Objects|Arrays)\b", clean):
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
        ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(clean_lines, lineno, lang, max_before=6, max_after=6)
        window = "\n".join(clean_lines[ws:we])
        if "SerializationBinder" in window and "BindToType" in clean:
            continue
        _sr_attr("_emit", _emit)(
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
    for m in _sr_attr("re", re).finditer(r"\bnew\s+SqlCommand\s*\(", clean):
        args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
        args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
        if not args or _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args[0], lang):
            continue
        if _sr_attr("_CSHARP_SQL_DYN_RE", _CSHARP_SQL_DYN_RE).search(args[0]) and _sr_attr("_SQL_VERB_RE", _SQL_VERB_RE).search(args[0]):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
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
    for m in _sr_attr("re", re).finditer(r"\.CommandText\s*=\s*([^;\n]+);", clean):
        rhs = m.group(1).strip()
        if not _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(rhs, lang) and _sr_attr("_CSHARP_SQL_DYN_RE", _CSHARP_SQL_DYN_RE).search(rhs) and _sr_attr("_SQL_VERB_RE", _SQL_VERB_RE).search(rhs):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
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
    for m in _sr_attr("re", re).finditer(r"\.\s*(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync)\s*\(", clean):
        args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
        args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
        if not args or _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args[0], lang):
            continue
        if _sr_attr("_CSHARP_SQL_DYN_RE", _CSHARP_SQL_DYN_RE).search(args[0]):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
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
    for m in _sr_attr("re", re).finditer(r"\bnew\s+(XmlDocument|XmlTextReader)\s*(?:\(|(?=\{))", clean):
        cls = m.group(1)
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
        ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(clean_lines, lineno, lang, max_before=2, max_after=12)
        window = "\n".join(clean_lines[ws:we])
        if cls == "XmlDocument":
            # In modern .NET (4.5.2+ / .NET Core / .NET 5+), XmlDocument.XmlResolver defaults to null.
            # Require explicit non-null resolver assignment rather than flagging unconfigured constructors.
            has_unsafe_resolver = bool(
                _sr_attr("re", re).search(r"\bXmlResolver\s*=\s*(?!null\b)\S", window)
            )
            if not has_unsafe_resolver:
                continue
        else:
            has_prohibit = bool(_sr_attr("re", re).search(r"\bDtdProcessing\s*=\s*DtdProcessing\.Prohibit\b", window))
            has_null_resolver = bool(_sr_attr("re", re).search(r"\bXmlResolver\s*=\s*null\b", window))
            has_parse = bool(_sr_attr("re", re).search(r"\bDtdProcessing\s*=\s*DtdProcessing\.Parse\b", window))
            if has_prohibit and has_null_resolver and not has_parse:
                continue
        _sr_attr("_emit", _emit)(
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
    for m in _sr_attr("re", re).finditer(r"\bProcess\.Start\s*\(", clean):
        args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
        args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
        if not args or _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args_str, lang):
            continue
        is_shell = bool(_sr_attr("re", re).search(r"""(?i)["'](?:cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|bash|sh)["']""", args[0]))
        has_dynamic_arg = len(args) >= 2 and not _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args[1], lang)
        if is_shell and has_dynamic_arg:
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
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
    for m in _sr_attr("re", re).finditer(r"\bnew\s+ProcessStartInfo\b", clean):
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
        ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(clean_lines, lineno, lang, max_before=0, max_after=12)
        window = "\n".join(clean_lines[ws:we])
        if _sr_attr("re", re).search(r"\bUseShellExecute\s*=\s*false\b", window) and _sr_attr("re", re).search(r"\.ArgumentList\.Add\s*\(", window):
            continue
        is_shell = bool(_sr_attr("re", re).search(r"""(?i)\b(?:FileName\s*=|ProcessStartInfo\s*\()\s*["'](?:cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|bash|sh)["']""", window))
        dyn_args = bool(_sr_attr("re", re).search(r"""\bArguments\s*=\s*(?!["'][^"'{}]*["']\s*[;,}])""", window))
        if is_shell and dyn_args:
            _sr_attr("_emit", _emit)(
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
    for m in _sr_attr("re", re).finditer(r"\bHtml\.Raw\s*\(", clean):
        args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
        if not args_str.strip() or _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args_str, lang):
            continue
        if _sr_attr("_CSHARP_HTML_SAFE_RE", _CSHARP_HTML_SAFE_RE).search(args_str):
            continue
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
        _sr_attr("_emit", _emit)(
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
    for m in _sr_attr("_CSHARP_CERT_CALLBACK_RE", _CSHARP_CERT_CALLBACK_RE).finditer(clean):
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
        tail = clean[m.end() : min(len(clean), m.end() + 260)]
        stmt = tail.split(";", 1)[0]
        if _sr_attr("_CSHARP_CERT_ALWAYS_TRUE_RE", _CSHARP_CERT_ALWAYS_TRUE_RE).search(stmt) and not _sr_attr("_CSHARP_CERT_VALIDATED_RE", _CSHARP_CERT_VALIDATED_RE).search(stmt):
            _sr_attr("_emit", _emit)(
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
        m_sig = _sr_attr("re", re).search(
            r"\b(?:public|internal|private|protected)\s+(?:async\s+)?[\w<>\[\],?\s]+\s+([A-Za-z_]\w*)\s*\(|\bclass\s+([A-Za-z_]\w*)",
            lookahead,
        )
        target_name = (m_sig.group(1) or m_sig.group(2)) if m_sig else ""
        if not target_name or _sr_attr("_CSHARP_PUBLIC_ACTION_RE", _CSHARP_PUBLIC_ACTION_RE).search(target_name):
            continue
        if _sr_attr("_CSHARP_SENSITIVE_ACTION_RE", _CSHARP_SENSITIVE_ACTION_RE).search(target_name):
            _sr_attr("_emit", _emit)(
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
    _sr_attr("_scan_web_injection", _scan_web_injection)(
        file_path, clean, clean_lines, orig_lines, lang, out, seen
    )
    if not _sr_attr("_GRAPHQL_CTX_RE", _GRAPHQL_CTX_RE).search(clean):
        return

    # 1. Introspection enabled in non-dev config
    for m in _sr_attr("re", re).finditer(r"""(?i)\bintrospection\s*[:=]\s*(?:true|True)\b|\bEnableIntrospection\s*\(""", clean):
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
        ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(clean_lines, lineno, lang, max_before=5, max_after=3)
        window = "\n".join(clean_lines[ws:we])
        if _sr_attr("_GRAPHQL_DEV_GATE_RE", _GRAPHQL_DEV_GATE_RE).search(window):
            continue
        _sr_attr("_emit", _emit)(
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
    for m in _sr_attr("re", re).finditer(
        r"""(?i)\b(?:playground|graphiql)\s*[:=]\s*(?:true|True)\b|\bApolloServerPluginLandingPageLocalDefault\s*\(""",
        clean,
    ):
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
        ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(clean_lines, lineno, lang, max_before=5, max_after=3)
        window = "\n".join(clean_lines[ws:we])
        if _sr_attr("_GRAPHQL_DEV_GATE_RE", _GRAPHQL_DEV_GATE_RE).search(window):
            continue
        _sr_attr("_emit", _emit)(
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
    if not _sr_attr("_GRAPHQL_LIMIT_RE", _GRAPHQL_LIMIT_RE).search(clean):
        for m in _sr_attr("re", re).finditer(
            r"\b(?:new\s+ApolloServer|createYoga|strawberry\.Schema|graphene\.Schema|GraphQLHTTP|graphql\.NewSchema)\s*\(",
            clean,
        ):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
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
            _sr_attr("re", re).search(r"^\s*(?:async\s+)?([a-zA-Z_]\w*)\s*(?::\s*(?:async\s*)?\([^)]*\)\s*=>|\([^)]*\)\s*\{)", line_txt)
        )
        if is_js_mut:
            pre = "\n".join(clean_lines[max(0, lineno - 12) : lineno])
            if not _sr_attr("re", re).search(r"\bMutation\s*:\s*\{", pre):
                is_js_mut = False
        if not (is_py_mut or is_java_mut or is_js_mut):
            continue
        dec_ctx = "\n".join(clean_lines[max(0, lineno - 3) : min(len(clean_lines), lineno + 14)])
        if _sr_attr("_GRAPHQL_AUTH_GUARD_RE", _GRAPHQL_AUTH_GUARD_RE).search(dec_ctx):
            continue
        if not _sr_attr("_GRAPHQL_MUTATION_WRITE_RE", _GRAPHQL_MUTATION_WRITE_RE).search(dec_ctx):
            continue
        _sr_attr("_emit", _emit)(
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
        _sr_attr("re", re).search(
            r"(?:@strawberry\.(?:field|mutation)|@QueryMapping|@MutationMapping|\bdef\s+resolve_\w+|\bresolvers\s*[:=])",
            clean,
        )
    )
    if has_resolver_ctx:
        for m in _sr_attr("re", re).finditer(
            r"\b(?:execute|executemany|query|raw|Query|QueryRow|FromSqlRaw)\s*\(",
            clean,
        ):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            if not args or _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args[0], lang):
                continue
            if len(args) >= 2 and _sr_attr("_SQL_PARAM_MARKER_RE", _SQL_PARAM_MARKER_RE).search(args[0]) and _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args[0], lang):
                continue
            if _sr_attr("re", re).search(
                r"""(?:f["']|`[^`]*\$\{|\$["']|["']\s*\+|\+\s*["']|\.format\s*\(|fmt\.Sprintf)""",
                args[0],
            ) and _sr_attr("_SQL_VERB_RE", _SQL_VERB_RE).search(args[0]):
                lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
                _sr_attr("_emit", _emit)(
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


# ---------------------------------------------------------------------------
# Web, data-layer, archive, regex, SSRF, and cross-origin injection rules
# ---------------------------------------------------------------------------

_PY_STATIC_PREFIX_RE = re.compile(r"""^[rRuUbB]{1,2}(?=["'])""")
_DYN_INTERP_RE = re.compile(
    r"""(?:f["']|`[^`]*\$\{|\$["']|\$@"|@\$"|"""
    r"""["']\s*(?:\+|\.|%)\s*[A-Za-z_$(\[]|"""
    r"""[A-Za-z0-9_)\]]\s*(?:\+|\.)\s*["']|"""
    r"""\.format\s*\(|fmt\.Sprintf)"""
)
_USER_TAINT_EXPR_RE = re.compile(
    r"""(?:\breq\.(?:body|query|params|headers|cookies)|"""
    r"""\brequest\.(?:json|args|form|data|values|GET|POST|COOKIES|get_json|getParameter|Query|Form)|"""
    r"""\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b|"""
    r"""\bc\.(?:Query|Param|PostForm)\b|\bRequest\.(?:Query|Form)\b)"""
)

# 1 & 2. NoSQL MongoDB/Mongoose injection
_NOSQL_WHERE_KEY_RE = re.compile(r"""["']?\$where["']?\s*:""")
_NOSQL_REGEX_KEY_RE = re.compile(r"""["']?\$regex["']?\s*:""")
_NOSQL_OPERATOR_KEY_RE = re.compile(
    r"""["']?\$(?:ne|gt|gte|lt|lte|in|nin|nor|or|and|not)["']?\s*:"""
)
_MONGO_QUERY_CALL_RE = re.compile(
    r"""\.(?:find|findOne|find_one|findOneAndUpdate|findOneAndDelete|"""
    r"""find_one_and_update|find_one_and_delete|deleteMany|delete_many|"""
    r"""deleteOne|delete_one|updateMany|update_many|updateOne|update_one|"""
    r"""countDocuments|count_documents)\s*\("""
)
_MONGO_CTX_RE = re.compile(
    r"""\b(?:mongoose|pymongo|mongodb|MongoClient|motor|db\.\w+|"""
    r"""findOne|find_one|findOneAndUpdate|deleteMany|delete_many|"""
    r"""updateMany|countDocuments|count_documents)\b""",
    re.IGNORECASE,
)
_NOSQL_REGEX_SAFE_RE = re.compile(
    r"""\b(?:re\.escape|escapeRegExp|escapeRegex|escape_regex|quotemeta|Pattern\.quote|Regex\.Escape|regexp\.QuoteMeta)\s*\("""
)
_NOSQL_SCALAR_COERCE_RE = re.compile(
    r"""\b(?:String|str|int|float|bool|Number|Boolean|ObjectId|parseInt|parseFloat)\s*\("""
)
_NOSQL_SAFE_VALIDATOR_RE = re.compile(
    r"""\b(?:mongoSanitize|mongo_sanitize|sanitizeFilter|sanitize_filter|"""
    r"""z\.object|zod\.|Joi\.|yup\.|BaseModel|validate_schema|"""
    r"""isinstance\s*\([^,\n]+,\s*(?:str|int|float|bool)\)|"""
    r"""[A-Za-z_]\w*[Ss]chema\.(?:parse|safeParse|validate|model_validate)\s*\()\b"""
    r"""|\bmongoose\.set\s*\(\s*["']sanitizeFilter["']\s*,\s*true"""
)
_SAFE_COERCE_CALL_PREFIXES: tuple[str, ...] = (
    "String(",
    "str(",
    "int(",
    "float(",
    "bool(",
    "Number(",
    "Boolean(",
    "ObjectId(",
    "parseInt(",
    "parseFloat(",
    "re.escape(",
    "escapeRegExp(",
    "escapeRegex(",
    "escape_regex(",
)
_NOSQL_ASSIGN_TAINT_RE = re.compile(
    r"""\b([A-Za-z_]\w*)\s*=\s*(?:await\s+)?(?:req\.(?:body|query|params)|request\.(?:json|args|form|data|get_json))"""
)

# 3. LDAP filter injection
_LDAP_CTX_RE = re.compile(
    r"""\b(?:ldap3|ldap\b|ldapjs|ldapts|DirContext|InitialDirContext|"""
    r"""LdapTemplate|DirectorySearcher|ldap_search|ldap_list|ldap_read|"""
    r"""ldap_bind|SUBTREE|NewSearchRequest|search_s)\b|"""
    r"""\(\s*(?:uid|cn|sAMAccountName|objectClass|memberOf)\s*=""",
    re.IGNORECASE,
)
_LDAP_CALL_RE = re.compile(
    r"""\b(?:search|search_s|search_st|search_ext|search_ext_s|"""
    r"""ldap_search|ldap_list|ldap_read|NewSearchRequest)\s*\("""
)
_LDAP_REGEX_RECEIVER_RE = re.compile(
    r"""(?:^|[^\w.])(?:re|re_mod|regex|pattern|_re|rx|[A-Z0-9_]*_RE)\.\s*$"""
)
_LDAP_FILTER_ATTR_RE = re.compile(
    r"""\(\s*(?:uid|cn|sn|mail|sAMAccountName|userPrincipalName|objectClass|memberOf|dn|[|&!]\s*\()\s*="""
)
_LDAP_SAFE_RE = re.compile(
    r"""\b(?:escape_filter_chars|escape_rdn_chars|ldap_escape|EscapeFilter|"""
    r"""filterEncode|LdapQueryBuilder|escapeLDAPFilter|escapeFilter|"""
    r"""EqualityFilter|LdapFilterEncode)\b|"""
    r"""\bre\.fullmatch\s*\(\s*r?["']\^?\[[^\n"'\[\]]{1,60}\]"""
)
_CSHARP_LDAP_RE = re.compile(r"""(?:\bnew\s+DirectorySearcher\s*\(|\.\s*Filter\s*=\s*([^\n;]+))""")

# 4. XPath injection
_XPATH_CTX_RE = re.compile(
    r"""\b(?:xpath|XPath|DOMXPath|XPathFactory|XPathExpression|lxml|"""
    r"""SelectNodes|SelectSingleNode|XPathEvaluate|document\.evaluate)\b"""
)
_XPATH_CALL_RE = re.compile(
    r"""(?:\bxpath\.(?:select|select1|evaluate|compile)|->(?:xpath|query)|"""
    r"""\b(?!Pattern\b|re\b|regex\b)[A-Za-z_]\w*\.(?:evaluate|compile)|document\.evaluate|"""
    r"""\.(?:xpath|SelectNodes|SelectSingleNode|XPathEvaluate))\s*\("""
)
_XPATH_SAFE_RE = re.compile(
    r"""\b(?:XPathVariableResolver|setXPathVariableResolver|XsltArgumentList|"""
    r"""escape_xpath|escapeXPath)\b|"""
    r"""\b(?:re\.fullmatch|preg_match)\s*\(\s*r?["'/]\^?\[[^\n"'/\[\]]{1,60}\]"""
)

# 5. CRLF HTTP header injection
_HEADER_SET_CALL_RE = re.compile(
    r"""(?:\b(?:res|resp|response|reply|httpResp)\.(?:setHeader|addHeader|set_header|add_header|set|header)|"""
    r"""\b(?:response|resp|res|reply)\.headers\.(?:add|set|append)|"""
    r"""\b(?:setHeader|addHeader|set_header|add_header)|"""
    r"""\bw\.Header\(\)\.(?:Set|Add)|"""
    r"""(?<![.\w])header)\s*\("""
)
_HEADER_SUBSCRIPT_RE = re.compile(
    r"""\b(?:response|resp|res|reply)(?:\.headers)?\s*\[\s*["']([^"'\n]+)["']\s*\]\s*=\s*([^\n;]+)"""
    r"""|\bheaders\s*\[\s*["'](Set-Cookie|Location|Content-Disposition|Refresh|Access-Control-Allow-Origin)["']\s*\]\s*=\s*([^\n;]+)"""
)
_SENSITIVE_HEADER_NAME_RE = re.compile(
    r"""^(?:set-cookie|location|content-disposition|refresh|access-control-allow-origin)$""",
    re.IGNORECASE,
)
_CRLF_SAFE_RE = re.compile(
    r"""(?:\.replace(?:All)?\s*\([^)\n]*(?:\\r|\\n|[\r\n])|"""
    r"""["']\\?r["']\s+in\b|["']\\?n["']\s+in\b|"""
    r"""\b(?:strip_crlf|sanitize_header|sanitizeHeader|QueryEscape|encodeURIComponent|"""
    r"""urllib\.parse\.quote|splitlines)\b|"""
    r"""\b(?:int|Number|parseInt)\s*\()"""
)

# 6. CSV/Excel formula injection
_CSV_CTX_RE = re.compile(
    r"""\b(?:import\s+csv|csv\.writer|csv\.DictWriter|fputcsv|encoding/csv|"""
    r"""csv-stringify|fast-csv|csv-writer|CSVPrinter|CsvWriter)\b"""
)
_CSV_WRITE_CALL_RE = re.compile(
    r"""(?:\.(?:writerow|writerows|Write|WriteAll|printRecord|writeRecords|WriteField)|"""
    r"""\bfputcsv)\s*\("""
)
_CSV_SAFE_RE = re.compile(
    r"""(?:["']=[+\-@\\tr]+["']|["'][=+\-@]["']\s*,\s*["'][=+\-@]["']|"""
    r"""\[[^\n"'/\[\]]{0,40}=[+\-@][^\n"'/\[\]]{0,40}\]|"""
    r"""\b_?(?:sanitize|escape|neutralize|defuse)_(?:csv|cell|formula)\w*\b|"""
    r"""\b(?:csv_escape|csv_sanitize|escapeFormula|sanitizeCell)\b)"""
)

# 7. ReDoS user-supplied regex compilation
_REGEX_COMPILE_CALL_RE = re.compile(
    r"""(?:\bre\.(?:compile|search|match|fullmatch|findall|finditer|sub|split)|"""
    r"""\bnew\s+RegExp|(?<![.\w])RegExp|\bPattern\.compile|"""
    r"""\bregexp\.(?:Compile|MustCompile|MatchString)|"""
    r"""\bpreg_(?:match|match_all|replace)|"""
    r"""\bnew\s+Regex|\bRegex\.(?:IsMatch|Match|Matches))\s*\("""
)
_USER_REGEX_VAR_RE = re.compile(
    r"""\b(?:user_?(?:pattern|regex|re|expr|input|query)|"""
    r"""(?:pattern|regex)_?(?:input|param|query|str)|"""
    r"""search_?(?:pattern|regex)|"""
    r"""userPattern|userRegex|userInput|patternInput|regexInput|searchPattern)\b"""
)
_REDOS_SAFE_RE = re.compile(
    r"""\b(?:re\.escape|escapeRegExp|escapeRegex|escape_regex|Pattern\.quote|"""
    r"""regexp\.QuoteMeta|Regex\.Escape|preg_quote|re2\.|google_re2|new\s+RE2|"""
    r"""TimeSpan\.From|MatchTimeout|ALLOWED_PATTERNS|ALLOWED_REGEX\w*|ALLOWLIST)\b|"""
    r"""\.replace\s*\(\s*/\[(?:\\.|[^/\]\\\n]){4,60}\]/g|"""
    r"""\bre\.fullmatch\s*\(\s*r?["']\^?\[[^\n"'\[\]]{1,60}\]"""
)
_INTERP_INNER_EXPR_RE = re.compile(r"""\$?\{([^{}\n]{1,80})\}""")
_ALL_CAPS_CONST_RE = re.compile(r"""^[A-Z_][A-Z0-9_]{1,}$""")
_ENV_CONFIG_URL_RE = re.compile(r"""^(?:os\.environ|os\.getenv|process\.env\.|env\.)""")

# 8. SSRF outbound HTTP without host/IP validation (skips agent fetch context so existing agent SSRF rule keeps priority)
_AGENT_FETCH_SKIP_RE = re.compile(
    r"""(?:\b(?:mcp|server|fastmcp)\.tool\b|@tool\b|\b(?:fetch_url|web_fetch|browse_url|scrape_url|agent_fetch|AgentExecutor)\b)""",
    re.IGNORECASE,
)
_SSRF_HTTP_CALL_RE = re.compile(
    r"""\b(?:urllib\.request\.urlopen|urllib\.urlopen|(?<![.\w])urlopen|"""
    r"""requests\.(?:get|post|put|delete|head|request)|"""
    r"""httpx\.(?:get|post|put|delete|head|request)|"""
    r"""axios\.(?:get|post|put|delete|head|request)|"""
    r"""http\.(?:Get|Post|Head|NewRequest)|fetch)\s*\("""
)
_FIXED_ORIGIN_URL_RE = re.compile(
    r"""^(?:[rRuUbBfF]?["'`])(?:https?://[A-Za-z0-9.-]+(?::\d+)?/|/(?!/|[{$"'`]))"""
)
_SSRF_SAFE_GUARD_RE = re.compile(
    r"""\b(?:is_private|is_loopback|is_link_local|is_global|is_multicast|is_reserved|"""
    r"""ipaddress\.|ALLOWED_HOSTS|allowed_hosts|ALLOWED_DOMAINS|allowed_domains|"""
    r"""ALLOWED_ORIGINS|allowed_origins|ALLOWED_URLS|ALLOWLIST|"""
    r"""validate_url|validateUrl|ssrf_guard|ssrfGuard|is_safe_url|isSafeUrl|"""
    r"""169\.254|net\.ParseIP|IsPrivate|IsLoopback|IsLinkLocalUnicast|"""
    r"""isSiteLocalAddress|isLoopbackAddress)\b""",
    re.IGNORECASE,
)
_SSRF_URL_PARSE_GUARD_RE = re.compile(
    r"""\b(?:urlparse|urlsplit|new\s+URL|url\.Parse)\b[\s\S]{0,200}"""
    r"""\b(?:hostname|netloc|host|Host|origin)\b[^;\n]{0,40}"""
    r"""(?:==|===|!=|!==|\bin\b|\.has\(|\.includes\(|\.contains\()"""
)

# 9. ZIP-slip archive extraction
_PY_ARCHIVE_CTX_RE = re.compile(r"""\b(?:zipfile|tarfile|ZipFile|tarfile\.open)\b""")
_PY_EXTRACT_CALL_RE = re.compile(
    r"""(?:\.extractall|"""
    r"""\b(?:zf|z|zip_file|zipfile|archive|tar|tf|tar_file|zfile|tarball)\.extract)\s*\("""
)
_PY_ARCHIVE_MANUAL_RE = re.compile(
    r"""\b(?:os\.path\.join|Path)\s*\([^)\n]*\b(?:member|entry|info|zi|ti)\.(?:name|filename)\b"""
)
_PY_ZIP_SLIP_SAFE_RE = re.compile(
    r"""\b(?:is_relative_to|commonpath)\s*\(|\bfilter\s*=\s*["'](?:data|tar)["']"""
    r"""|\b(?:realpath|abspath|resolve)\b[\s\S]{0,160}\bstartswith\s*\([^)\n]*(?:os\.sep|os\.path\.sep|["']/["'])"""
)
_JVM_ARCHIVE_CTX_RE = re.compile(r"""\b(?:ZipEntry|TarArchiveEntry|ZipArchiveEntry)\b""")
_JVM_ENTRY_PATH_RE = re.compile(
    r"""\b(?:new\s+File|Paths\.get|Path\.of|\.resolve)\s*\([^)\n]*\.(?:getName|name)\b"""
)
_JVM_ZIP_SLIP_SAFE_RE = re.compile(
    r"""(?:\.getCanonical(?:Path|File)\s*\(\s*\)[^\n;]{0,80}\.startsWith\s*\([^\n;]{0,140}(?:File\.separator|separatorChar|getCanonical(?:Path|File))|"""
    r"""\.normalize\s*\(\s*\)[^\n;]{0,60}\.startsWith\s*\(|"""
    r"""\.toRealPath\s*\(\s*\)[^\n;]{0,60}\.startsWith\s*\()"""
)
_JS_ARCHIVE_CTX_RE = re.compile(
    r"""\b(?:adm-zip|AdmZip|unzipper|yauzl|tar\.extract|extractAllTo)\b"""
)
_JS_ARCHIVE_EXTRACT_RE = re.compile(
    r"""(?:\.extractAllTo\s*\(|\bpath\.(?:join|resolve)\s*\([^)\n]*\bentry\.(?:entryName|path)\b)"""
)
_JS_ZIP_SLIP_SAFE_RE = re.compile(
    r"""(?:\.startsWith\s*\([^)\n]*path\.sep|\bpath\.relative\b[^;\n]{0,80}\.\.)"""
)
_CSHARP_ARCHIVE_CTX_RE = re.compile(
    r"""\b(?:ZipArchiveEntry|ZipFile\.OpenRead|archive\.Entries)\b"""
)
_CSHARP_ARCHIVE_COMBINE_RE = re.compile(r"""\bPath\.Combine\s*\([^)\n]*\.(?:FullName|Name)\b""")
_CSHARP_ZIP_SLIP_SAFE_RE = re.compile(
    r"""\bGetFullPath\s*\([^)\n]*\)[^;\n]{0,80}\.StartsWith\s*\([^)\n]*DirectorySeparatorChar"""
)

# 10. Dynamic SQL ORDER BY / GROUP BY / LIMIT interpolation
_SQL_CLAUSE_INTERP_RE = re.compile(
    r"""\b(ORDER\s+BY|GROUP\s+BY|LIMIT|OFFSET)\b[^;\n]{0,40}"""
    r"""(?:\{[A-Za-z0-9_]*\}|\$\{[A-Za-z_][^}\n]*\}|%[sd]\b|\$[A-Za-z_]\w*|["']\s*(?:\+|\.)\s*[A-Za-z_(])""",
    re.IGNORECASE,
)
_SQL_QUERY_CTX_RE = re.compile(
    r"""\b(?:SELECT|FROM|UPDATE|DELETE|INSERT|WHERE|ORDER\s+BY|GROUP\s+BY|HAVING)\b""",
    re.IGNORECASE,
)
_ORM_ORDER_CALL_RE = re.compile(r"""\.(?:order_by|orderBy|Order|group_by|groupBy)\s*\(""")
_ORDER_VAR_NAME_RE = re.compile(
    r"""\b(?:sort|sort_by|sortBy|order|order_by|orderBy|sort_col|sortCol|sort_dir|sortDir|group_by|groupBy|limit|offset)\b"""
)
_ORDER_ALLOWLIST_RE = re.compile(
    r"""(?:\b(?:ALLOWED_SORT\w*|ALLOWED_ORDER\w*|ALLOWED_COL\w*|ALLOWED_FIELDS|"""
    r"""SORT_MAP|SORT_COLUMNS|ORDER_MAP|ORDER_BY_MAP|COLUMN_MAP|VALID_SORT\w*|"""
    r"""SORT_ALLOWLIST|ORDER_ALLOWLIST|WHITELIST|"""
    r"""allowedSort\w*|allowedOrder\w*|allowedCol\w*|sortMap|orderMap|columnMap)\b|"""
    r"""\b(?:SORT_MAP|ORDER_MAP|COLUMN_MAP|ALLOWED(?:_\w+)?|WHITELIST)\s*(?:\[|\.get\s*\(|\.has\s*\(|\.includes\s*\()|"""
    r"""\b(?:in|not\s+in)\s+(?:\{|\[|ALLOWED\b|WHITELIST\b|[A-Z_]{3,}))"""
)
_INT_COERCE_RE = re.compile(
    r"""\b(?:int|parseInt|Number|strconv\.Atoi|Integer\.parseInt|intval)\s*\("""
)

# 11 & 12. Browser postMessage wildcard targetOrigin & missing event.origin check
_POSTMESSAGE_CALL_RE = re.compile(r"""\.postMessage\s*\(""")
_MESSAGE_LISTENER_RE = re.compile(r"""\baddEventListener\s*\(\s*["']message["']|\.onmessage\s*=""")
_ORIGIN_COMPARE_RE = re.compile(
    r"""\borigin\b[^;\n]{0,40}(?:===|!==|==|!=|\.has\s*\(|\.includes\s*\(|\.indexOf\s*\(|"""
    r"""\b(?:ALLOWED_ORIGINS|allowedOrigins|trustedOrigin|expectedOrigin)\b)"""
    r"""|\b(?:ALLOWED_ORIGINS|allowedOrigins|trustedOrigin|expectedOrigin)\b[^;\n]{0,40}\borigin\b"""
)

# 13 & 14. Markdown raw HTML XSS & HTML email injection
_MD_UNSAFE_CONFIG_RE = re.compile(
    r"""(?:\b(?:MarkdownIt|markdownit)\s*\([^)\n]*\bhtml\s*:\s*true\b|"""
    r"""\bmarked\.(?:setOptions|use)\s*\([^)\n]*\bsanitize\s*:\s*false\b|"""
    r"""\ballowDangerousHtml\s*:\s*true\b|\brehypeRaw\b|"""
    r"""\bmistune\.create_markdown\s*\([^)\n]*\bescape\s*=\s*False\b)"""
)
_MD_RENDER_CALL_RE = re.compile(
    r"""\b(?:marked\.parse|marked|md\.render|converter\.makeHtml|"""
    r"""markdown\.markdown|markdown2\.markdown|mistune\.html)\s*\("""
)
_MD_CTX_RE = re.compile(
    r"""\b(?:markdown-it|MarkdownIt|markdownit|marked|showdown|markdown2|mistune|import\s+markdown)\b"""
)
_HTML_SANITIZE_SAFE_RE = re.compile(
    r"""\b(?:DOMPurify\.sanitize|isomorphic-dompurify|dompurify|sanitizeHtml|sanitize_html|"""
    r"""xss\s*\(|bleach\.clean|nh3\.clean|html\.escape|markupsafe\.escape|"""
    r"""escapeHtml|escape_html|he\.encode|validator\.escape|HtmlEncoder|HtmlUtils\.htmlEscape|"""
    r"""Encode\.forHtml|render_template|autoescape\s*=\s*True)\b"""
)
_PY_HTML_EMAIL_CALL_RE = re.compile(
    r"""\b(?:MIMEText|add_alternative|attach_alternative|send_mail)\s*\("""
)
_JS_SENDMAIL_CALL_RE = re.compile(r"""\b(?:sendMail|sgMail\.send|resend\.emails\.send)\s*\(""")
_JAVA_EMAIL_HTML_RE = re.compile(r"""\.setText\s*\(""")


def _emit_web(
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
    lang: str,
    confidence: str,
    file_path: str,
    line: int,
    orig_lines: list[str],
    remediation: str,
) -> None:
    _sr_attr("_emit", _emit)(
        out,
        seen,
        rule_id=rule_id,
        title=title,
        title_zh=title_zh,
        description=description,
        cwe_id=cwe_id,
        severity=severity,
        category=category,
        language=lang,
        confidence=confidence,
        file_path=file_path,
        line=line,
        orig_lines=orig_lines,
        remediation=remediation,
    )


def _split_args_safe(arg_str: str, lang: str) -> list[str]:
    """Split call argument text on top-level commas, respecting Python triple quotes."""
    if lang != "python" or ('"""' not in arg_str and "'''" not in arg_str):
        return list(_sr_attr("_split_top_level_args", _split_top_level_args)(arg_str))
    parts: list[str] = []
    depth = 0
    quote: str | None = None
    triple = False
    start = 0
    i = 0
    n = len(arg_str)
    while i < n:
        ch = arg_str[i]
        if quote is not None:
            if ch == "\\":
                i += 2
                continue
            if triple:
                if arg_str[i : i + 3] == quote * 3:
                    quote = None
                    triple = False
                    i += 3
                    continue
            elif ch == quote:
                quote = None
            i += 1
            continue
        if ch in {"'", '"'}:
            if arg_str[i : i + 3] == ch * 3:
                quote = ch
                triple = True
                i += 3
                continue
            quote = ch
            triple = False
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


def _extract_call_args_str(text: str, open_idx: int, lang: str) -> str:
    """Extract balanced (...) call arguments, handling Python triple-quoted strings cleanly."""
    if lang != "python":
        args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(text, open_idx)
        return str(args_str)
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != "(":
        return ""
    depth = 0
    quote: str | None = None
    triple = False
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if quote is not None:
            if ch == "\\":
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
        if ch in {"'", '"'}:
            if text[i : i + 3] == ch * 3:
                quote = ch
                triple = True
                i += 3
                continue
            quote = ch
            triple = False
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i]
        i += 1
    return text[open_idx + 1 :]


def _is_single_py_static_token(token: str) -> bool:
    """Return True if *token* is a single static Python string literal (single/triple/raw)."""
    s = token.strip()
    if not s:
        return False
    m = re.match(r"""^([rRuUbBfF]{0,2})('''|""" + '"""' + r"""|['"])""", s)
    if not m:
        return False
    prefix, delim = m.group(1), m.group(2)
    if len(s) < 2 * len(delim) + len(prefix) or not s.endswith(delim):
        return False
    if "f" in prefix.lower():
        inner = s[len(prefix) + len(delim) : -len(delim)]
        return "{" not in inner
    return True


def _is_static_expr(expr: str, lang: str) -> bool:
    """Extend shared literal checker to handle Python raw, triple-quoted, and adjacent strings."""
    s = expr.strip()
    if not s:
        return True
    if lang == "python":
        if _is_single_py_static_token(s):
            return True
        # Handle Python implicit adjacent string literal concatenation (e.g. r"a" "\n" r"b").
        tokens: list[str] = []
        i = 0
        n = len(s)
        valid_adj = True
        while i < n:
            while i < n and s[i] in {" ", "\t", "\r", "\n", "+"}:
                i += 1
            if i >= n:
                break
            m = re.match(r"""([rRuUbBfF]{0,2})('''|""" + '"""' + r"""|['"])""", s[i:])
            if not m:
                valid_adj = False
                break
            prefix, delim = m.group(1), m.group(2)
            j = i + len(prefix) + len(delim)
            closed = False
            while j < n:
                if s[j] == "\\":
                    j += 2
                    continue
                if len(delim) == 3:
                    if s[j : j + 3] == delim:
                        j += 3
                        closed = True
                        break
                elif s[j] == delim:
                    j += 1
                    closed = True
                    break
                j += 1
            if not closed:
                valid_adj = False
                break
            tok = s[i:j]
            if not _is_single_py_static_token(tok):
                valid_adj = False
                break
            tokens.append(tok)
            i = j
        if valid_adj and tokens:
            return True
    return bool(_sr_attr("_is_static_literal_expr", _is_static_literal_expr)(s, lang))


def _extract_value_expr(text: str, start_idx: int, *, max_len: int = 320) -> str:
    """Extract a single property/key value expression stopping at top-level comma/brace/newline."""
    n = min(len(text), start_idx + max_len)
    i = start_idx
    while i < n and text[i] in {" ", "\t"}:
        i += 1
    begin = i
    depth = 0
    quote: str | None = None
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
        elif ch in {"(", "[", "{"}:
            depth += 1
        elif ch in {")", "]", "}"}:
            if depth == 0:
                break
            depth -= 1
        elif ch in {",", ";", "\n"} and depth == 0:
            break
        i += 1
    return text[begin:i].strip()


def _extract_braced_body(text: str, open_idx: int, *, max_len: int = 2400) -> str:
    """Extract JS/TS function or object body enclosed in {...} starting at open_idx."""
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != "{":
        return ""
    n = min(len(text), open_idx + max_len)
    depth = 0
    quote: str | None = None
    i = open_idx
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
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx : i + 1]
        i += 1
    return text[open_idx:n]


def _strip_safe_wrappers(expr: str) -> str:
    """Remove balanced safe scalar/escape wrapper calls in O(N) before residual taint checks."""
    out: list[str] = []
    i = 0
    n = len(expr)
    while i < n:
        matched_prefix: str | None = None
        if i == 0 or not (expr[i - 1].isalnum() or expr[i - 1] == "_"):
            for prefix in _SAFE_COERCE_CALL_PREFIXES:
                if expr.startswith(prefix, i):
                    matched_prefix = prefix
                    break
        if matched_prefix is not None:
            open_idx = i + len(matched_prefix) - 1
            _, close_idx = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                expr, open_idx
            )
            i = close_idx + 1
            continue
        out.append(expr[i])
        i += 1
    return "".join(out)


def _scan_nosql_injection(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    if lang not in {"python", "javascript", "typescript", "php", "go", "java", "kotlin"}:
        return

    re_mod = _sr_attr("re", re)
    # Rule 1: $where and dynamic $regex operator injection
    if "$where" in clean:
        for m in _NOSQL_WHERE_KEY_RE.finditer(clean):
            rhs = _extract_value_expr(clean, m.end())
            if not rhs or _is_static_expr(rhs, lang):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _emit_web(
                out,
                seen,
                rule_id="v34-web-nosql-where-injection",
                title="MongoDB $where evaluates dynamic JavaScript expression (NoSQL injection)",
                title_zh="MongoDB $where 传入动态表达式存在 NoSQL 注入风险",
                description="Passing dynamic input into MongoDB $where allows server-side JavaScript injection and auth bypass.",
                cwe_id="CWE-943",
                severity="critical",
                category="nosql_injection",
                lang=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Eliminate $where and replace it with typed scalar equality or parameterized query operators.",
            )

    if "$regex" in clean:
        for m in _NOSQL_REGEX_KEY_RE.finditer(clean):
            rhs = _extract_value_expr(clean, m.end())
            if not rhs or _is_static_expr(rhs, lang):
                continue
            if _NOSQL_REGEX_SAFE_RE.search(rhs):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=12, max_after=2
            )
            window = "\n".join(clean_lines[ws:we])
            if _NOSQL_REGEX_SAFE_RE.search(window):
                continue
            _emit_web(
                out,
                seen,
                rule_id="v34-web-nosql-where-injection",
                title="MongoDB $regex accepts unescaped user regex pattern",
                title_zh="MongoDB $regex 使用未转义动态正则表达式 (NoSQL/ReDoS 注入)",
                description="Dynamic $regex query input without regex metacharacter escaping enables data exfiltration and ReDoS.",
                cwe_id="CWE-943",
                severity="high",
                category="nosql_injection",
                lang=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Escape user search strings with re.escape()/escapeRegExp() or use indexed prefix lookups.",
            )

    # Rule 2: Unvalidated dict/object query operator injection in MongoDB/Mongoose/PyMongo
    if not _MONGO_CTX_RE.search(clean):
        return
    tainted_vars = {m.group(1) for m in _NOSQL_ASSIGN_TAINT_RE.finditer(clean)}
    for m in _MONGO_QUERY_CALL_RE.finditer(clean):
        args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
            clean, m.end() - 1
        )
        args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
        if not args:
            continue
        q_arg = args[0].strip()
        if not q_arg or _is_static_expr(q_arg, lang):
            continue
        if re_mod.search(r"\bwhere\s*:", q_arg):
            continue
        has_req = bool(_USER_TAINT_EXPR_RE.search(q_arg))
        has_tainted_var = q_arg in tainted_vars or any(
            re_mod.search(rf"\b{re_mod.escape(v)}\b", q_arg) for v in tainted_vars
        )
        has_op_dyn = bool(_NOSQL_OPERATOR_KEY_RE.search(q_arg)) and not _is_static_expr(q_arg, lang)
        if not (has_req or has_tainted_var or has_op_dyn):
            continue
        if _NOSQL_SCALAR_COERCE_RE.search(q_arg) or _NOSQL_REGEX_SAFE_RE.search(q_arg):
            # If every request/tainted reference in the filter is wrapped in scalar coercion/escape, it's safe.
            stripped = _strip_safe_wrappers(q_arg)
            has_remaining_taint = bool(_USER_TAINT_EXPR_RE.search(stripped)) or any(
                re_mod.search(rf"\b{re_mod.escape(v)}\b", stripped) for v in tainted_vars
            )
            if not has_remaining_taint:
                continue
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
        ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
            clean_lines, lineno, lang, max_before=15, max_after=2
        )
        window = "\n".join(clean_lines[ws:we])
        if _NOSQL_SAFE_VALIDATOR_RE.search(window):
            continue
        _emit_web(
            out,
            seen,
            rule_id="v34-web-nosql-raw-dict-query",
            title="MongoDB query accepts unvalidated request object/operator (NoSQL injection)",
            title_zh="MongoDB 查询直接传入未校验请求对象或操作符 (NoSQL 注入)",
            description="Untrusted request dict/object or operator ($ne/$gt) passed to MongoDB query without scalar type coercion or schema validation.",
            cwe_id="CWE-943",
            severity="high",
            category="nosql_injection",
            lang=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation="Validate payloads against a strict schema (Pydantic/Zod/Joi) and coerce fields to scalar strings before querying.",
        )


def _scan_ldap_and_xpath(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    re_mod = _sr_attr("re", re)

    # Rule 3: LDAP filter injection
    if _LDAP_CTX_RE.search(clean):
        for m in _LDAP_CALL_RE.finditer(clean):
            call_name = m.group(0).rstrip("( ").lower()
            if call_name == "search":
                recv_ctx = clean[max(0, m.start() - 24) : m.start()]
                if _LDAP_REGEX_RECEIVER_RE.search(recv_ctx):
                    continue
            args_str = _extract_call_args_str(clean, m.end() - 1, lang)
            args = _split_args_safe(args_str, lang)
            if not args:
                continue
            dyn_filter = False
            for arg in args:
                if _is_static_expr(arg, lang):
                    continue
                if _LDAP_FILTER_ATTR_RE.search(arg) or (
                    _DYN_INTERP_RE.search(arg)
                    and (
                        call_name != "search"
                        and re_mod.search(r"""(?:uid|cn|mail|filter|sAMAccountName)""", arg, re.I)
                        or bool(
                            re_mod.search(
                                r"""\(\s*(?:uid|cn|mail|sAMAccountName|[A-Za-z_]+\s*=)""", arg, re.I
                            )
                        )
                    )
                ):
                    dyn_filter = True
                    break
            if not dyn_filter:
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=15, max_after=2
            )
            if _LDAP_SAFE_RE.search("\n".join(clean_lines[ws:we])):
                continue
            _emit_web(
                out,
                seen,
                rule_id="v34-web-ldap-filter-injection",
                title="LDAP search filter built via string interpolation/concatenation",
                title_zh="LDAP 查询过滤器通过字符串拼接/插值构造 (LDAP 注入)",
                description="Untrusted input is interpolated directly into an LDAP search filter without filter-character escaping.",
                cwe_id="CWE-90",
                severity="high",
                category="ldap_injection",
                lang=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Escape filter values with escape_filter_chars()/ldap_escape()/EscapeFilter() or use parameterized LDAP filters.",
            )

        # Also catch LDAP filter string assigned to a variable (e.g. f"(uid={user})") in LDAP files
        for lineno, line_txt in enumerate(clean_lines, start=1):
            if "re.compile" in line_txt or 'r"""' in line_txt or "r'''" in line_txt:
                continue
            if not _LDAP_FILTER_ATTR_RE.search(line_txt) or not _DYN_INTERP_RE.search(line_txt):
                continue
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=12, max_after=4
            )
            if _LDAP_SAFE_RE.search("\n".join(clean_lines[ws:we])):
                continue
            _emit_web(
                out,
                seen,
                rule_id="v34-web-ldap-filter-injection",
                title="LDAP filter expression interpolates dynamic user value",
                title_zh="LDAP 过滤器表达式拼接动态参数 (LDAP 注入)",
                description="Dynamic LDAP filter expression constructed without escaping special characters (*, (, ), \\, NUL).",
                cwe_id="CWE-90",
                severity="high",
                category="ldap_injection",
                lang=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Use ldap3.utils.conv.escape_filter_chars() or parameterized JNDI/Spring LDAP filters.",
            )

        # Also catch C# DirectorySearcher filter interpolation/concatenation
        if lang == "csharp":
            for m in _CSHARP_LDAP_RE.finditer(clean):
                if m.group(1) is not None:
                    rhs = m.group(1).strip()
                    if _is_static_expr(rhs, lang) or not (
                        _DYN_INTERP_RE.search(rhs) or _LDAP_FILTER_ATTR_RE.search(rhs)
                    ):
                        continue
                else:
                    args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                        clean, m.end() - 1
                    )
                    args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
                    if len(args) < 2 or _is_static_expr(args[1], lang):
                        continue
                lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
                ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                    clean_lines, lineno, lang, max_before=12, max_after=4
                )
                if _LDAP_SAFE_RE.search("\n".join(clean_lines[ws:we])):
                    continue
                _emit_web(
                    out,
                    seen,
                    rule_id="v34-web-ldap-filter-injection",
                    title="C# DirectorySearcher LDAP filter built dynamically",
                    title_zh="C# DirectorySearcher 动态构造 LDAP 过滤器 (LDAP 注入)",
                    description="DirectorySearcher receives an unescaped LDAP filter string.",
                    cwe_id="CWE-90",
                    severity="high",
                    category="ldap_injection",
                    lang=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation="Encode filter inputs with Encoder.LdapFilterEncode() or strict allowlists before building LDAP queries.",
                )

    # Rule 4: XPath expression injection
    has_xpath_ctx = bool(_XPATH_CTX_RE.search(clean))
    if has_xpath_ctx:
        xpath_dyn_vars: set[str] = set()
        for line_txt in clean_lines:
            vm = re_mod.match(
                r"""^\s*(?:(?:const|let|var|String|val)\s+)?([A-Za-z_]\w*)\s*=\s*(.+)$""",
                line_txt,
            )
            if vm and "//" in vm.group(2) and _DYN_INTERP_RE.search(vm.group(2)):
                xpath_dyn_vars.add(vm.group(1))

        for m in _XPATH_CALL_RE.finditer(clean):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                clean, m.end() - 1
            )
            args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            if not args:
                continue
            expr_arg = args[0].strip()
            if _is_static_expr(expr_arg, lang):
                continue
            is_generic_eval = (
                m.group(0).lstrip(".").startswith(("evaluate", "compile"))
                or (".evaluate(" in m.group(0) and "document.evaluate" not in m.group(0))
                or ".compile(" in m.group(0)
            )
            if is_generic_eval and (
                "/" not in expr_arg
                and expr_arg not in xpath_dyn_vars
                and "xpath" not in m.group(0).lower()
            ):
                continue
            is_dyn = bool(_DYN_INTERP_RE.search(expr_arg)) or expr_arg in xpath_dyn_vars
            if not is_dyn:
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=15, max_after=4
            )
            if _XPATH_SAFE_RE.search("\n".join(clean_lines[ws:we])):
                continue
            _emit_web(
                out,
                seen,
                rule_id="v34-web-xpath-injection",
                title="XPath expression built via dynamic string interpolation",
                title_zh="XPath 查询表达式通过动态拼接构造 (XPath 注入)",
                description="Dynamic input interpolated into an XPath expression enables predicate injection and XML node disclosure.",
                cwe_id="CWE-643",
                severity="high",
                category="xpath_injection",
                lang=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Use parameterized XPath variables (e.g. lxml $var bindings or Java XPathVariableResolver).",
            )


def _scan_crlf_and_csv(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    re_mod = _sr_attr("re", re)

    # Rule 5: CRLF HTTP header injection
    if "Header" in clean or "header" in clean or ".set(" in clean:
        for m in _HEADER_SET_CALL_RE.finditer(clean):
            call_head = clean[max(0, m.start() - 12) : m.start()]
            if re_mod.search(r"\b(?:req|request)\.$", call_head):
                continue
            args_str = _extract_call_args_str(clean, m.end() - 1, lang)
            args = _split_args_safe(args_str, lang)
            if not args:
                continue
            if len(args) == 1:
                val_arg = args[0]
                if _is_static_expr(val_arg, lang):
                    continue
                if not re_mod.search(
                    r"""(?:Set-Cookie|Location|Content-Disposition|X-)""", val_arg, re.I
                ):
                    continue
                if not (_DYN_INTERP_RE.search(val_arg) or _USER_TAINT_EXPR_RE.search(val_arg)):
                    continue
            else:
                hdr_name = args[0].strip(" \"'`")
                val_arg = args[1]
                if _is_static_expr(val_arg, lang):
                    continue
                is_sensitive_hdr = bool(_SENSITIVE_HEADER_NAME_RE.match(hdr_name))
                is_tainted_val = bool(
                    _DYN_INTERP_RE.search(val_arg) or _USER_TAINT_EXPR_RE.search(val_arg)
                )
                if not (is_sensitive_hdr or is_tainted_val):
                    continue
            if _CRLF_SAFE_RE.search(val_arg):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=12, max_after=2
            )
            if _CRLF_SAFE_RE.search("\n".join(clean_lines[ws:we])):
                continue
            _emit_web(
                out,
                seen,
                rule_id="v34-web-crlf-header-injection",
                title="HTTP response header set with unsanitized user value (CRLF injection)",
                title_zh="HTTP 响应头写入未过滤 CR/LF 的动态输入 (CRLF 注入)",
                description="Unsanitized dynamic values written to response headers (Set-Cookie/Location/etc.) enable CRLF header splitting.",
                cwe_id="CWE-113",
                severity="high",
                category="header_injection",
                lang=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Reject or strip \\r and \\n control characters before writing user-derived values into HTTP headers.",
            )

    if "[" in clean and "=" in clean:
        for m in _HEADER_SUBSCRIPT_RE.finditer(clean):
            hdr_name = m.group(1) or m.group(3) or ""
            rhs = (m.group(2) if m.group(1) else m.group(4) or "").strip()
            if _is_static_expr(rhs, lang):
                continue
            if not (
                _SENSITIVE_HEADER_NAME_RE.match(hdr_name)
                or _DYN_INTERP_RE.search(rhs)
                or _USER_TAINT_EXPR_RE.search(rhs)
            ):
                continue
            if _CRLF_SAFE_RE.search(rhs):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=12, max_after=2
            )
            if _CRLF_SAFE_RE.search("\n".join(clean_lines[ws:we])):
                continue
            _emit_web(
                out,
                seen,
                rule_id="v34-web-crlf-header-injection",
                title="HTTP response header dict assignment lacks CR/LF sanitization",
                title_zh="HTTP 响应头字典赋值缺少 CR/LF 校验 (CRLF 注入)",
                description=f"Response header '{hdr_name}' is assigned a dynamic value without rejecting CR/LF characters.",
                cwe_id="CWE-113",
                severity="high",
                category="header_injection",
                lang=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Validate that header values contain no CR (\\r) or LF (\\n) characters before assignment.",
            )

    # Rule 6: CSV/Excel formula export injection
    if _CSV_CTX_RE.search(clean):
        for m in _CSV_WRITE_CALL_RE.finditer(clean):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                clean, m.end() - 1
            )
            args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            if not args:
                continue
            target_arg = args[1] if "fputcsv" in m.group(0) and len(args) >= 2 else args[0]
            # Skip purely static constant header rows like writer.writerow(["ID", "Name"])
            stripped_list = target_arg.strip()
            if stripped_list.startswith("[") and stripped_list.endswith("]"):
                elems = _sr_attr("_split_top_level_args", _split_top_level_args)(
                    stripped_list[1:-1]
                )
                if elems and all(_is_static_expr(e, lang) for e in elems):
                    continue
            elif _is_static_expr(stripped_list, lang):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=20, max_after=8
            )
            window = "\n".join(clean_lines[ws:we])
            if _CSV_SAFE_RE.search(window):
                continue
            # Also treat a same-file CSV neutralization helper called from this window as safe.
            called_safe_helper = False
            for hm in re_mod.finditer(r"\bdef\s+([A-Za-z_]\w*)\s*\(", clean):
                fn_name = hm.group(1)
                if re_mod.search(rf"\b{re_mod.escape(fn_name)}\s*\(", window):
                    fn_lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, hm.start())
                    fws, fwe = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                        clean_lines, fn_lineno, lang, max_before=0, max_after=15
                    )
                    if _CSV_SAFE_RE.search("\n".join(clean_lines[fws:fwe])):
                        called_safe_helper = True
                        break
            if called_safe_helper:
                continue
            _emit_web(
                out,
                seen,
                rule_id="v34-web-csv-formula-injection",
                title="CSV export writes unescaped cells risking formula injection",
                title_zh="CSV 导出未转义以 =/+/-/@ 开头的单元格存在公式注入风险",
                description="CSV writer emits dynamic cells without neutralizing leading formula trigger characters (=, +, -, @, \\t, \\r).",
                cwe_id="CWE-1236",
                severity="medium",
                category="csv_injection",
                lang=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Prefix or strip cells starting with '=', '+', '-', '@', '\\t', or '\\r' before CSV serialization.",
            )


def _scan_redos_ssrf_zipslip(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    re_mod = _sr_attr("re", re)

    # Rule 7: ReDoS user-supplied regex compilation
    if (
        "re." in clean
        or "RegExp" in clean
        or "Pattern.compile" in clean
        or "regexp." in clean
        or "preg_" in clean
        or "Regex" in clean
    ):
        tainted_regex_vars = {
            m.group(1)
            for m in re_mod.finditer(
                r"""\b([A-Za-z_]\w*)\s*=\s*(?:req\.(?:body|query|params)|request\.(?:json|args|form|GET|POST)|r\.URL\.Query|Request\.Query|\$_(?:GET|POST|REQUEST))""",
                clean,
            )
        }
        for m in _REGEX_COMPILE_CALL_RE.finditer(clean):
            args_str = _extract_call_args_str(clean, m.end() - 1, lang)
            args = _split_args_safe(args_str, lang)
            if not args:
                continue
            is_cs_static_match = "Regex." in m.group(0) and len(args) >= 2
            pat_arg = args[1].strip() if is_cs_static_match else args[0].strip()
            if not pat_arg or _is_static_expr(pat_arg, lang):
                continue
            if _REDOS_SAFE_RE.search(args_str):
                continue
            has_direct_user = bool(
                _USER_TAINT_EXPR_RE.search(pat_arg)
                or _USER_REGEX_VAR_RE.search(pat_arg)
                or pat_arg in tainted_regex_vars
            )
            has_dyn_interp = bool(_DYN_INTERP_RE.search(pat_arg))
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=15, max_after=2
            )
            window = "\n".join(clean_lines[ws:we])
            if has_dyn_interp and not has_direct_user:
                check_expr = (
                    pat_arg.replace("{{", "").replace("}}", "") if lang == "python" else pat_arg
                )
                inner_exprs = _INTERP_INNER_EXPR_RE.findall(check_expr)
                if inner_exprs and all(
                    _ALL_CAPS_CONST_RE.match(ex.strip())
                    or "re.escape(" in ex
                    or "escapeRegExp(" in ex
                    or bool(re_mod.search(rf"\b{re_mod.escape(ex.strip())}\s*:\s*int\b", window))
                    for ex in inner_exprs
                ):
                    has_dyn_interp = False
                elif lang == "python" and inner_exprs and not _USER_TAINT_EXPR_RE.search(window):
                    if all(
                        "escape" in ex
                        or bool(
                            re_mod.search(
                                rf"\b{re_mod.escape(ex.strip())}\s*:\s*(?:str|int|tuple)\b",
                                window,
                            )
                        )
                        for ex in inner_exprs
                    ):
                        has_dyn_interp = False
            if not (has_direct_user or has_dyn_interp):
                continue
            if _REDOS_SAFE_RE.search(window):
                continue
            _emit_web(
                out,
                seen,
                rule_id="v34-web-redos-user-regex",
                title="User-supplied regex compiled/executed without escaping or allowlist (ReDoS)",
                title_zh="未转义或白名单校验的用户输入直接用于正则编译/匹配 (ReDoS)",
                description="Compiling untrusted regex patterns enables catastrophic backtracking denial-of-service (ReDoS).",
                cwe_id="CWE-1333",
                severity="high",
                category="dos",
                lang=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Escape literal inputs via re.escape()/escapeRegExp()/QuoteMeta() or use a linear-time regex engine (re2).",
            )

    # Rule 8: SSRF outbound HTTP request without host/IP validation
    if (
        "urlopen" in clean
        or "requests." in clean
        or "httpx." in clean
        or "axios." in clean
        or "http." in clean
        or "fetch(" in clean
    ) and not _AGENT_FETCH_SKIP_RE.search(clean):
        for m in _SSRF_HTTP_CALL_RE.finditer(clean):
            if m.group(0).startswith("urlopen") and "urllib" not in clean:
                continue
            if m.group(0).startswith("fetch"):
                if lang not in {"javascript", "typescript"}:
                    continue
                line_start = clean.rfind("\n", 0, m.start()) + 1
                if re_mod.search(r"\b(?:function|fn|def)\s+$", clean[line_start : m.start()]):
                    continue
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                clean, m.end() - 1
            )
            args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            if not args:
                continue
            url_arg = (
                args[1].strip()
                if "NewRequest" in m.group(0) and len(args) >= 2
                else args[0].strip()
            )
            if url_arg.startswith("{"):
                um = re_mod.search(r"\burl\s*:\s*([^,\n}]+)", url_arg)
                if not um:
                    continue
                url_arg = um.group(1).strip()
            if (
                not url_arg
                or _is_static_expr(url_arg, lang)
                or _FIXED_ORIGIN_URL_RE.match(url_arg)
                or _ENV_CONFIG_URL_RE.match(url_arg)
            ):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=20, max_after=4
            )
            window = "\n".join(clean_lines[ws:we])
            if _SSRF_SAFE_GUARD_RE.search(window) or _SSRF_URL_PARSE_GUARD_RE.search(window):
                continue
            _emit_web(
                out,
                seen,
                rule_id="v34-web-ssrf-unvalidated-url",
                title="Outbound HTTP request lacks host allowlist or private-IP SSRF validation",
                title_zh="出站 HTTP 请求缺少域名白名单或内网 IP 校验 (SSRF)",
                description="Outbound HTTP client fetches a dynamic URL without verifying allowed hosts or blocking loopback/private/metadata IPs.",
                cwe_id="CWE-918",
                severity="high",
                category="ssrf",
                lang=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Parse the URL, enforce an explicit host allowlist or reject private/loopback/link-local IPs before requesting.",
            )

    # Rule 9: ZIP-slip archive extraction
    if lang == "python" and _PY_ARCHIVE_CTX_RE.search(clean):
        for is_extract_call, rx in ((True, _PY_EXTRACT_CALL_RE), (False, _PY_ARCHIVE_MANUAL_RE)):
            for m in rx.finditer(clean):
                if is_extract_call:
                    args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                        clean, m.end() - 1
                    )
                    if re_mod.search(r"""\bfilter\s*=\s*["'](?:data|tar)["']""", args_str):
                        continue
                lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
                ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                    clean_lines, lineno, lang, max_before=15, max_after=5
                )
                window = "\n".join(clean_lines[ws:we])
                if _PY_ZIP_SLIP_SAFE_RE.search(window) or _sr_attr(
                    "_PATH_ALLOWLIST_GUARD_RE", _PATH_ALLOWLIST_GUARD_RE
                ).search(window):
                    continue
                _emit_web(
                    out,
                    seen,
                    rule_id="v34-web-zip-slip-archive",
                    title="Archive extraction lacks canonical Zip-Slip containment check",
                    title_zh="压缩包解压缺少规范路径边界校验 (Zip Slip 目录穿越)",
                    description="Archive extraction writes member paths without canonical is_relative_to()/commonpath() or tarfile filter='data' validation.",
                    cwe_id="CWE-22",
                    severity="high",
                    category="path_traversal",
                    lang=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation="Validate resolved member paths with is_relative_to()/commonpath() before extraction or pass filter='data' to tarfile.extractall().",
                )
    elif lang in {"java", "kotlin"} and _JVM_ARCHIVE_CTX_RE.search(clean):
        for m in _JVM_ENTRY_PATH_RE.finditer(clean):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=6, max_after=10
            )
            if _JVM_ZIP_SLIP_SAFE_RE.search("\n".join(clean_lines[ws:we])):
                continue
            _emit_web(
                out,
                seen,
                rule_id="v34-web-zip-slip-archive",
                title="JVM ZipEntry path constructed without canonical containment guard (Zip Slip)",
                title_zh="Java/Kotlin ZipEntry 路径构造缺少规范化边界校验 (Zip Slip)",
                description="Archive entry name is joined to a destination directory without verifying getCanonicalPath()/normalize().startsWith(dest).",
                cwe_id="CWE-22",
                severity="high",
                category="path_traversal",
                lang=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Verify target.getCanonicalPath().startsWith(destDir.getCanonicalPath() + File.separator) before writing archive entries.",
            )
    elif lang in {"javascript", "typescript"} and _JS_ARCHIVE_CTX_RE.search(clean):
        for m in _JS_ARCHIVE_EXTRACT_RE.finditer(clean):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=8, max_after=8
            )
            if _JS_ZIP_SLIP_SAFE_RE.search("\n".join(clean_lines[ws:we])):
                continue
            _emit_web(
                out,
                seen,
                rule_id="v34-web-zip-slip-archive",
                title="JS/TS archive extraction lacks canonical path containment check (Zip Slip)",
                title_zh="JS/TS 压缩包解压缺少规范路径包含校验 (Zip Slip)",
                description="Archive extraction or entry path join lacks path.resolve() + path.sep containment verification.",
                cwe_id="CWE-22",
                severity="high",
                category="path_traversal",
                lang=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Resolve each entry path and verify target.startsWith(path.resolve(dest) + path.sep).",
            )
    elif lang == "csharp" and _CSHARP_ARCHIVE_CTX_RE.search(clean):
        for m in _CSHARP_ARCHIVE_COMBINE_RE.finditer(clean):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=6, max_after=8
            )
            if _CSHARP_ZIP_SLIP_SAFE_RE.search("\n".join(clean_lines[ws:we])):
                continue
            _emit_web(
                out,
                seen,
                rule_id="v34-web-zip-slip-archive",
                title="C# ZipArchiveEntry Path.Combine lacks GetFullPath containment guard (Zip Slip)",
                title_zh="C# ZipArchiveEntry Path.Combine 缺少 GetFullPath 边界校验 (Zip Slip)",
                description="Zip entry FullName is combined with destination path without verifying GetFullPath containment.",
                cwe_id="CWE-22",
                severity="high",
                category="path_traversal",
                lang=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Verify Path.GetFullPath(destFile).StartsWith(Path.GetFullPath(destDir) + Path.DirectorySeparatorChar).",
            )


def _scan_sql_order_postmessage_markup(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    re_mod = _sr_attr("re", re)

    # Rule 10: Dynamic SQL ORDER BY / GROUP BY / LIMIT identifier interpolation
    clean_lower = clean.lower()
    if (
        "order" in clean_lower
        or "group" in clean_lower
        or "limit" in clean_lower
        or "offset" in clean_lower
    ):
        for m in _SQL_CLAUSE_INTERP_RE.finditer(clean):
            clause = m.group(1).upper()
            match_txt = m.group(0)
            if "{{" in match_txt:
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            line_txt = clean_lines[lineno - 1]
            if "{{" in line_txt and "}}" in line_txt:
                continue
            if re_mod.search(r"\{\s*\d*\s*\}|%[sd]\b", match_txt) and not re_mod.search(
                r"""(?:f["']|["']\s*%\s*[A-Za-z_(]|\.format\s*\(|fmt\.Sprintf|String\.format|\$["'])""",
                line_txt,
            ):
                continue
            stmt_ctx = "\n".join(
                clean_lines[max(0, lineno - 4) : min(len(clean_lines), lineno + 2)]
            )
            if clause in {"LIMIT", "OFFSET"}:
                if not re_mod.search(
                    r"\b(?:SELECT|FROM|UPDATE|DELETE|WHERE|ORDER\s+BY|GROUP\s+BY)\b",
                    stmt_ctx,
                    re.IGNORECASE,
                ):
                    continue
            elif m.group(1).islower() and not _SQL_QUERY_CTX_RE.search(stmt_ctx):
                continue
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=15, max_after=3
            )
            window = "\n".join(clean_lines[ws:we])
            if _ORDER_ALLOWLIST_RE.search(window):
                continue
            if clause in {"LIMIT", "OFFSET"} and _INT_COERCE_RE.search(match_txt + "\n" + window):
                continue
            _emit_web(
                out,
                seen,
                rule_id="v34-web-sql-order-by-injection",
                title=f"Dynamic SQL {clause} clause built via identifier interpolation",
                title_zh=f"SQL {clause} 子句动态插值拼接存在 SQL 注入风险",
                description=f"SQL {clause} identifier/value is interpolated dynamically without mapping through an explicit allowlist.",
                cwe_id="CWE-89",
                severity="high",
                category="sql_injection",
                lang=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Map user sort/group keys through an explicit allowlist dictionary or switch statement; cast LIMIT/OFFSET strictly to int.",
            )

    if ".order" in clean_lower or ".group" in clean_lower:
        for m in _ORM_ORDER_CALL_RE.finditer(clean):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                clean, m.end() - 1
            )
            args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            if not args:
                continue
            arg0 = args[0].strip()
            if not arg0 or _is_static_expr(arg0, lang):
                continue
            if not (
                _DYN_INTERP_RE.search(arg0)
                or _USER_TAINT_EXPR_RE.search(arg0)
                or _ORDER_VAR_NAME_RE.fullmatch(arg0)
            ):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=15, max_after=2
            )
            if _ORDER_ALLOWLIST_RE.search("\n".join(clean_lines[ws:we])):
                continue
            _emit_web(
                out,
                seen,
                rule_id="v34-web-sql-order-by-injection",
                title="ORM order_by/group_by accepts unvalidated dynamic sort identifier",
                title_zh="ORM order_by/group_by 传入未经白名单校验的动态排序字段",
                description="Dynamic sort/group column is passed directly to ORM ordering without an explicit allowlist map.",
                cwe_id="CWE-89",
                severity="high",
                category="sql_injection",
                lang=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Resolve sort columns via an explicit allowlist map (e.g. ALLOWED_SORT_COLS.get(col, 'created_at')).",
            )

    # Rules 11 & 12: Browser postMessage wildcard targetOrigin & missing event.origin check
    if lang in {"javascript", "typescript"}:
        if "postMessage" in clean:
            for m in _POSTMESSAGE_CALL_RE.finditer(clean):
                args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                    clean, m.end() - 1
                )
                args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
                has_wildcard = (
                    len(args) >= 2 and args[1].strip() in {'"*"', "'*'", "`*`"}
                ) or bool(re_mod.search(r"""\btargetOrigin\s*:\s*["'`]\*["'`]""", args_str))
                if not has_wildcard:
                    continue
                lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
                _emit_web(
                    out,
                    seen,
                    rule_id="v34-web-postmessage-wildcard-origin",
                    title="window.postMessage uses wildcard '*' targetOrigin",
                    title_zh="window.postMessage 使用通配符 targetOrigin '*' 存在跨源数据泄露风险",
                    description="Calling postMessage(..., '*') delivers messages to any embedded or opener origin.",
                    cwe_id="CWE-345",
                    severity="high",
                    category="cross_origin_messaging",
                    lang=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation="Specify an exact expected targetOrigin URL instead of '*' when calling postMessage().",
                )

        if "addEventListener" in clean or "onmessage" in clean:
            for m in _MESSAGE_LISTENER_RE.finditer(clean):
                lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
                body = ""
                if "addEventListener" in m.group(0):
                    paren_idx = clean.find("(", m.start())
                    if paren_idx == -1:
                        continue
                    args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                        clean, paren_idx
                    )
                    args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
                    if len(args) < 2:
                        continue
                    cb = args[1].strip()
                    if re_mod.fullmatch(r"[A-Za-z_]\w*", cb):
                        fn_m = re_mod.search(
                            rf"""\b(?:function\s+{re_mod.escape(cb)}|{re_mod.escape(cb)}\s*=\s*(?:async\s+)?\([^)]*\)\s*=>)""",
                            clean,
                        )
                        if fn_m:
                            brace_pos = clean.find("{", fn_m.end())
                            if brace_pos != -1 and brace_pos - fn_m.end() < 120:
                                body = _extract_braced_body(clean, brace_pos)
                    else:
                        body = cb
                else:
                    tail = clean[m.end() : min(len(clean), m.end() + 200)]
                    brace_rel = tail.find("{")
                    semi_rel = tail.find(";")
                    if brace_rel != -1 and (semi_rel == -1 or brace_rel < semi_rel):
                        body = _extract_braced_body(clean, m.end() + brace_rel)
                    else:
                        body = tail.split("\n", 1)[0]
                if _ORIGIN_COMPARE_RE.search(body):
                    continue
                _emit_web(
                    out,
                    seen,
                    rule_id="v34-web-postmessage-missing-origin-check",
                    title="postMessage listener lacks event.origin validation",
                    title_zh="postMessage 事件监听器缺少 event.origin 来源校验",
                    description="Message event handler processes cross-window messages without verifying event.origin against a trusted origin.",
                    cwe_id="CWE-346",
                    severity="high",
                    category="cross_origin_messaging",
                    lang=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation="Check event.origin === TRUSTED_ORIGIN (or ALLOWED_ORIGINS.has(event.origin)) at the start of the handler.",
                )

    # Rule 13: Markdown raw HTML XSS
    if lang in {"javascript", "typescript"}:
        for m in _MD_UNSAFE_CONFIG_RE.finditer(clean):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=8, max_after=15
            )
            window = "\n".join(clean_lines[ws:we])
            if _HTML_SANITIZE_SAFE_RE.search(window):
                continue
            _emit_web(
                out,
                seen,
                rule_id="v34-web-markdown-raw-html-xss",
                title="Markdown renderer permits raw HTML without DOMPurify/sanitization (XSS)",
                title_zh="Markdown 解析器开启原始 HTML 渲染且缺少 DOMPurify 净化 (XSS)",
                description="Markdown parser enables raw HTML (html: true / allowDangerousHtml / sanitize: false) without DOMPurify or sanitizeHtml.",
                cwe_id="CWE-79",
                severity="high",
                category="xss",
                lang=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Disable raw HTML (html: false) or sanitize the rendered HTML output with DOMPurify.sanitize().",
            )
        for m in _MD_RENDER_CALL_RE.finditer(clean):
            if "md.render" in m.group(0) and not _MD_CTX_RE.search(clean):
                continue
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                clean, m.end() - 1
            )
            args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            if not args or _is_static_expr(args[0], lang):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=10, max_after=6
            )
            if _HTML_SANITIZE_SAFE_RE.search("\n".join(clean_lines[ws:we])):
                continue
            _emit_web(
                out,
                seen,
                rule_id="v34-web-markdown-raw-html-xss",
                title="Markdown output rendered without DOMPurify/HTML sanitization (XSS)",
                title_zh="Markdown 渲染动态内容未经 DOMPurify 净化存在 XSS 风险",
                description="Dynamic Markdown input is rendered to HTML without DOMPurify/sanitizeHtml neutralization.",
                cwe_id="CWE-79",
                severity="high",
                category="xss",
                lang=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Sanitize rendered Markdown HTML strictly via DOMPurify.sanitize() or sanitizeHtml().",
            )
    elif lang == "python":
        for rx in (_MD_UNSAFE_CONFIG_RE, _MD_RENDER_CALL_RE):
            for m in rx.finditer(clean):
                if rx is _MD_RENDER_CALL_RE:
                    if "md.render" in m.group(0) or "marked" in m.group(0):
                        continue
                    args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                        clean, m.end() - 1
                    )
                    args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
                    if not args or _is_static_expr(args[0], lang):
                        continue
                lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
                ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                    clean_lines, lineno, lang, max_before=10, max_after=6
                )
                if _HTML_SANITIZE_SAFE_RE.search("\n".join(clean_lines[ws:we])):
                    continue
                _emit_web(
                    out,
                    seen,
                    rule_id="v34-web-markdown-raw-html-xss",
                    title="Python Markdown renderer emits unsanitized HTML (XSS)",
                    title_zh="Python Markdown 渲染动态 HTML 未经 bleach/nh3 净化 (XSS)",
                    description="Markdown content is rendered to HTML without bleach.clean()/nh3.clean() or html escaping.",
                    cwe_id="CWE-79",
                    severity="high",
                    category="xss",
                    lang=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation="Sanitize rendered Markdown HTML with nh3.clean() or bleach.clean() before rendering.",
                )

    # Rule 14: HTML email body injection
    if lang == "python":
        for m in _PY_HTML_EMAIL_CALL_RE.finditer(clean):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                clean, m.end() - 1
            )
            args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            if not args:
                continue
            if "send_mail" in m.group(0):
                hm = re_mod.search(r"\bhtml_message\s*=\s*([^,\n)]+)", args_str)
                if not hm:
                    continue
                body_arg = hm.group(1).strip()
            else:
                if not re_mod.search(r"""["'](?:text/)?html["']""", args_str):
                    continue
                body_arg = args[0].strip()
            if not body_arg or _is_static_expr(body_arg, lang):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=12, max_after=3
            )
            if _HTML_SANITIZE_SAFE_RE.search("\n".join(clean_lines[ws:we])):
                continue
            _emit_web(
                out,
                seen,
                rule_id="v34-web-html-email-injection",
                title="HTML email body interpolates unescaped dynamic content",
                title_zh="HTML 邮件正文拼接未转义动态内容 (HTML/XSS 注入)",
                description="Dynamic input is inserted into an HTML email body without html.escape() or HTML sanitization.",
                cwe_id="CWE-79",
                severity="high",
                category="xss",
                lang=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Escape dynamic fields with html.escape() or render emails via an autoescaping template.",
            )
    elif lang in {"javascript", "typescript"}:
        for m in _JS_SENDMAIL_CALL_RE.finditer(clean):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                clean, m.end() - 1
            )
            hm = re_mod.search(r"\bhtml\s*:\s*([^\n,}]+)", args_str)
            if not hm:
                continue
            body_arg = hm.group(1).strip()
            if _is_static_expr(body_arg, lang):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=12, max_after=3
            )
            if _HTML_SANITIZE_SAFE_RE.search("\n".join(clean_lines[ws:we])):
                continue
            _emit_web(
                out,
                seen,
                rule_id="v34-web-html-email-injection",
                title="HTML email payload sends unsanitized dynamic HTML",
                title_zh="HTML 邮件发送未转义或未净化的动态 HTML 内容",
                description="HTML email body uses unescaped/unsanitized dynamic content in sendMail()/send().",
                cwe_id="CWE-79",
                severity="high",
                category="xss",
                lang=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="HTML-escape interpolated values or sanitize email HTML with DOMPurify/sanitizeHtml.",
            )
    elif lang in {"java", "kotlin"} and "MimeMessageHelper" in clean:
        for m in _JAVA_EMAIL_HTML_RE.finditer(clean):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                clean, m.end() - 1
            )
            args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            if len(args) < 2 or args[1].strip() != "true" or _is_static_expr(args[0], lang):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=12, max_after=3
            )
            if _HTML_SANITIZE_SAFE_RE.search("\n".join(clean_lines[ws:we])):
                continue
            _emit_web(
                out,
                seen,
                rule_id="v34-web-html-email-injection",
                title="Java MimeMessageHelper HTML email uses unescaped dynamic content",
                title_zh="Java MimeMessageHelper 发送未转义动态 HTML 邮件内容",
                description="MimeMessageHelper.setText(..., true) renders dynamic HTML without HtmlUtils.htmlEscape() or OWASP encoding.",
                cwe_id="CWE-79",
                severity="high",
                category="xss",
                lang=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Encode interpolated parameters with HtmlUtils.htmlEscape() or use an autoescaping template.",
            )
    elif lang == "csharp" and "IsBodyHtml" in clean:
        for m in re_mod.finditer(r"\bIsBodyHtml\s*=\s*true\b", clean):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=8, max_after=8
            )
            window = "\n".join(clean_lines[ws:we])
            bm = re_mod.search(r"\bBody\s*=\s*([^\n;]+)", window)
            if not bm or _is_static_expr(bm.group(1), lang):
                continue
            if _HTML_SANITIZE_SAFE_RE.search(window) or "WebUtility.HtmlEncode" in window:
                continue
            _emit_web(
                out,
                seen,
                rule_id="v34-web-html-email-injection",
                title="C# MailMessage HTML email sets unencoded dynamic Body",
                title_zh="C# MailMessage HTML 邮件正文未编码存在注入风险",
                description="MailMessage with IsBodyHtml = true assigns dynamic content to Body without HtmlEncoder or WebUtility.HtmlEncode.",
                cwe_id="CWE-79",
                severity="high",
                category="xss",
                lang=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Encode untrusted fields with HtmlEncoder.Default.Encode() or WebUtility.HtmlEncode().",
            )


def _scan_web_injection(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    """Run expanded web, data-layer, archive, regex, SSRF, and cross-origin rules."""
    _scan_nosql_injection(file_path, clean, clean_lines, orig_lines, lang, out, seen)
    _scan_ldap_and_xpath(file_path, clean, clean_lines, orig_lines, lang, out, seen)
    _scan_crlf_and_csv(file_path, clean, clean_lines, orig_lines, lang, out, seen)
    _scan_redos_ssrf_zipslip(file_path, clean, clean_lines, orig_lines, lang, out, seen)
    _scan_sql_order_postmessage_markup(file_path, clean, clean_lines, orig_lines, lang, out, seen)
