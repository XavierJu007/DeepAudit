"""C#/ASP.NET and GraphQL semantic security rules."""

from __future__ import annotations

import re
from typing import Any

from . import (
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
