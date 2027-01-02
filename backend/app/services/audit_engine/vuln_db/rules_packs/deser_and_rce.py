"""Deserialization, SSTI/expression injection, MCP, and LLM/RAG security rules."""

from __future__ import annotations

import re
from typing import Any, NamedTuple

from . import (
    _PATH_ALLOWLIST_GUARD_RE,
    _TENANT_CONTEXT_RE,
    _emit,
    _extract_balanced_parens,
    _find_enclosing_window,
    _is_static_literal_expr,
    _line_of_offset,
    _split_top_level_args,
    _sr_attr,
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
        for m in _sr_attr("re", re).finditer(r"\b(?:enableDefaultTyping|activateDefaultTyping)\s*\(", clean):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            if "activateDefaultTyping" in m.group(0):
                args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
                ws, _ = _sr_attr("_find_enclosing_window", _find_enclosing_window)(clean_lines, lineno, lang, max_before=15, max_after=1)
                window = args_str + "\n" + "\n".join(clean_lines[ws:lineno])
                unsafe_ptv = bool(
                    _sr_attr("re", re).search(r"LaissezFaireSubTypeValidator|allowIfBaseType\s*\(\s*Object\.class", window)
                )
                safe_ptv = bool(
                    _sr_attr("re", re).search(
                        r"BasicPolymorphicTypeValidator|allowIfSubType\s*\(\s*[\"']",
                        window,
                    )
                )
                if safe_ptv and not unsafe_ptv:
                    continue
            _sr_attr("_emit", _emit)(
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

        for rule_id, title, title_zh, cwe_id, severity, category, rx in _sr_attr("_JAVA_DESER_RULES", _JAVA_DESER_RULES):
            for m in rx.finditer(clean):
                lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
                _sr_attr("_emit", _emit)(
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
        if not is_fastjson2_only and not _sr_attr("_FASTJSON_SAFE_RE", _FASTJSON_SAFE_RE).search(clean):
            for m in _sr_attr("re", re).finditer(r"\bJSON\.parse(?:Object|Array)?\s*\(", clean):
                args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
                args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
                if args and _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args[0], lang):
                    continue
                lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
                _sr_attr("_emit", _emit)(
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
        if _sr_attr("re", re).search(r"\b(?:SpelExpressionParser|ExpressionParser)\b", clean):
            for m in _sr_attr("re", re).finditer(r"\.parseExpression\s*\(", clean):
                args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
                args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
                if args and _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args[0], lang):
                    continue
                lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
                ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(clean_lines, lineno, lang, max_before=10, max_after=15)
                window = "\n".join(clean_lines[ws:we])
                if "SimpleEvaluationContext" in window and "StandardEvaluationContext" not in window:
                    continue
                _sr_attr("_emit", _emit)(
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
                _sr_attr("_OGNL_SINK_RE", _OGNL_SINK_RE),
            ),
            (
                "sem-java-mvel-injection",
                "MVEL dynamic expression evaluation (RCE risk)",
                "MVEL 动态表达式求值存在远程代码执行风险",
                _sr_attr("_MVEL_SINK_RE", _MVEL_SINK_RE),
            ),
        ):
            for m in rx.finditer(clean):
                args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
                args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
                if args and _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args[0], lang):
                    continue
                lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
                _sr_attr("_emit", _emit)(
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
        if _sr_attr("_FREEMARKER_CONTEXT_RE", _FREEMARKER_CONTEXT_RE).search(clean) and not _sr_attr("_FREEMARKER_SAFE_RESOLVER_RE", _FREEMARKER_SAFE_RESOLVER_RE).search(clean):
            found_dynamic_tpl = False
            for m in _sr_attr("re", re).finditer(r"\bnew\s+Template\s*\(", clean):
                args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
                sr_m = _sr_attr("re", re).search(r"\bnew\s+StringReader\s*\(", args_str)
                if not sr_m:
                    continue
                sr_args, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(args_str, sr_m.end() - 1)
                if _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(sr_args, lang):
                    continue
                found_dynamic_tpl = True
                lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
                _sr_attr("_emit", _emit)(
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
            if not found_dynamic_tpl and _sr_attr("re", re).search(r"\bfreemarker\b", clean):
                for m in _sr_attr("re", re).finditer(r"\bnew\s+Configuration\s*\(", clean):
                    lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
                    _sr_attr("_emit", _emit)(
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

    elif lang == "python" and _sr_attr("_JINJA_CONTEXT_RE", _JINJA_CONTEXT_RE).search(clean):
        sandbox_vars = set(
            _sr_attr("re", re).findall(
                r"\b([A-Za-z_]\w*)\s*=\s*(?:jinja2\.sandbox\.)?(?:Immutable)?SandboxedEnvironment\s*\(",
                clean,
            )
        )
        for m in _sr_attr("re", re).finditer(r"\b(?:jinja2\.)?Template\s*\(|\b([A-Za-z_]\w*)\.from_string\s*\(", clean):
            receiver = m.group(1) or ""
            if receiver and receiver in sandbox_vars:
                continue
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            if not args or _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args[0], lang):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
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

        for m in _sr_attr("re", re).finditer(r"\bautoescape\s*=\s*False\b", clean):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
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
        for m in _sr_attr("_JS_TPL_SINK_RE", _JS_TPL_SINK_RE).finditer(clean):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            if not args or _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args[0], lang):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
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
        if _sr_attr("re", re).search(r"\b(?:nunjucks|swig|twig)\b", clean):
            for m in _sr_attr("re", re).finditer(r"\bautoescape\s*:\s*false\b", clean):
                lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
                _sr_attr("_emit", _emit)(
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

    _scan_expanded_deser_rce(file_path, clean, clean_lines, orig_lines, lang, out, seen)

def _scan_mcp_and_llm(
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
            "mcp",
            "tool",
            "resource",
            "llm",
            "openai",
            "anthropic",
            "chat",
            "completion",
            "prompt",
            "similarity_search",
            "vector",
            "fetch_url",
            "web_fetch",
            "browse_url",
            "scrape_url",
            "agent",
            "model_output",
            "ai_response",
            "generated_code",
            "generated_sql",
        )
    ):
        return
    is_mcp_tool = bool(_sr_attr("_MCP_TOOL_CTX_RE", _MCP_TOOL_CTX_RE).search(clean))
    is_mcp_resource = bool(_sr_attr("_MCP_RESOURCE_CTX_RE", _MCP_RESOURCE_CTX_RE).search(clean))
    is_agent_fetch = bool(_sr_attr("_AGENT_FETCH_CTX_RE", _AGENT_FETCH_CTX_RE).search(clean))

    # 1. MCP tool command injection & code execution
    if is_mcp_tool:
        for m in _sr_attr("re", re).finditer(
            r"\b(?:os\.system|os\.popen|subprocess\.(?:run|Popen|call|check_output|check_call)|"
            r"child_process\.(?:exec|execSync)|exec\.Command|Process\.Start)\s*\(",
            clean,
        ):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            if not args_str.strip() or _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args_str, lang):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            if "subprocess." in m.group(0) and _sr_attr("re", re).search(r"shell\s*=\s*False", args_str):
                first_arg = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)[0]
                if first_arg.startswith("[") and _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(
                    first_arg.strip("[] ").split(",", 1)[0], lang
                ):
                    continue
            _sr_attr("_emit", _emit)(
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

        for m in _sr_attr("re", re).finditer(r"(?<![.\w])(?:eval|exec)\s*\(|\bnew\s+Function\s*\(|\bvm\.runInNewContext\s*\(", clean):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            if not args_str.strip() or _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args_str, lang):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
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
        for m in _sr_attr("re", re).finditer(
            r"\b(?:open|os\.path\.join|Path|readFile|readFileSync|path\.join|os\.ReadFile|File\.ReadAllText)\s*\(",
            clean,
        ):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            if not args_str.strip() or _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args_str, lang):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(clean_lines, lineno, lang, max_before=15, max_after=6)
            window = "\n".join(clean_lines[ws:we])
            if _sr_attr("_PATH_ALLOWLIST_GUARD_RE", _PATH_ALLOWLIST_GUARD_RE).search(window) or _sr_attr("re", re).search(
                r"\b(?:is_relative_to|commonpath|GetFullPath|ALLOWLIST|ALLOWED_RESOURCES)\b",
                window,
                _sr_attr("re", re).IGNORECASE,
            ):
                continue
            _sr_attr("_emit", _emit)(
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
            _sr_attr("re", re).search(
                r"""(?i)(?:["']role["']\s*:\s*["']system["']|\bsystem_?prompt\b|\bSYSTEM_PROMPT\b)""",
                line_txt,
            )
        )
        if not is_sys_prompt:
            continue
        ctx = "\n".join(clean_lines[max(0, lineno - 1) : min(len(clean_lines), lineno + 2)])
        if _sr_attr("_LLM_PROMPT_SANITIZE_RE", _LLM_PROMPT_SANITIZE_RE).search(ctx):
            continue
        has_interp = bool(
            _sr_attr("re", re).search(
                r"""(?:f["']|`[^`]*\$\{|\$["']|["']\s*\+|\+\s*["']|\.format\s*\()""",
                ctx,
            )
        )
        if has_interp and _sr_attr("_LLM_PROMPT_USER_VAR_RE", _LLM_PROMPT_USER_VAR_RE).search(ctx):
            _sr_attr("_emit", _emit)(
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
    for raw_stmt in _sr_attr("re", re).split(r"[\n;{]", clean):
        stmt = raw_stmt.lstrip()
        if not stmt:
            continue
        m = _sr_attr("re", re).match(
            r"""(?:(?:const|let|var|final)[ \t]+)?([A-Za-z_]\w*)[ \t]*(?::=|=)(?!=)[ \t]*([^\n;]+)""",
            stmt,
        )
        if not m:
            continue
        lhs, rhs = m.group(1), m.group(2)
        if _sr_attr("_LLM_SOURCE_EXPR_RE", _LLM_SOURCE_EXPR_RE).search(rhs) or _sr_attr("_LLM_VAR_NAME_RE", _LLM_VAR_NAME_RE).search(lhs):
            llm_vars.add(lhs)

    def _has_llm_data(expr: str) -> bool:
        if _sr_attr("_LLM_VAR_NAME_RE", _LLM_VAR_NAME_RE).search(expr) or _sr_attr("_LLM_SOURCE_EXPR_RE", _LLM_SOURCE_EXPR_RE).search(expr):
            return True
        return any(_sr_attr("re", re).search(rf"\b{_sr_attr('re', re).escape(v)}\b", expr) for v in llm_vars)

    if llm_vars or _sr_attr("_LLM_VAR_NAME_RE", _LLM_VAR_NAME_RE).search(clean) or _sr_attr("_LLM_SOURCE_EXPR_RE", _LLM_SOURCE_EXPR_RE).search(clean):
        for m in _sr_attr("re", re).finditer(
            r"(?<![.\w])(?:eval|exec)\s*\(|\bnew\s+Function\s*\(|\bvm\.runInNewContext\s*\(",
            clean,
        ):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            if not _has_llm_data(args_str):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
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

        for m in _sr_attr("re", re).finditer(
            r"\b(?:os\.system|os\.popen|subprocess\.(?:run|Popen|call|check_output)|"
            r"child_process\.(?:exec|execSync)|Process\.Start)\s*\(",
            clean,
        ):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            if not _has_llm_data(args_str):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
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

        for m in _sr_attr("re", re).finditer(r"\b(?:execute|executemany|query|raw|FromSqlRaw)\s*\(", clean):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            if not args or not _has_llm_data(args[0]):
                continue
            if _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args[0], lang):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(clean_lines, lineno, lang, max_before=5, max_after=1)
            if _sr_attr("re", re).search(r"\b(?:sqlglot|sqlparse|validate_readonly_sql)\b", "\n".join(clean_lines[ws:we])):
                continue
            _sr_attr("_emit", _emit)(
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

        for m in _sr_attr("re", re).finditer(
            r"(?:\b(?:Markup|mark_safe|Html\.Raw|document\.write)\s*\(|\bdangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*([^}]+)\}\}|\.(?:innerHTML|outerHTML)\s*=\s*([^;\n]+))",
            clean,
        ):
            expr = m.group(1) or m.group(2)
            if expr is None:
                args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
                expr = args_str
            if not _has_llm_data(expr) or _sr_attr("_LLM_HTML_SANITIZE_RE", _LLM_HTML_SANITIZE_RE).search(expr):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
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
        for m in _sr_attr("re", re).finditer(
            r"\b(?:requests\.(?:get|post|request)|httpx\.(?:get|post|request)|client\.(?:get|post)|"
            r"axios\.(?:get|post)|fetch|http\.Get|HttpClient\.GetAsync)\s*\(",
            clean,
        ):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            if not args or _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args[0], lang):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(clean_lines, lineno, lang, max_before=20, max_after=4)
            window = "\n".join(clean_lines[ws:we])
            if _sr_attr("_SSRF_GUARD_RE", _SSRF_GUARD_RE).search(window):
                continue
            _sr_attr("_emit", _emit)(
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
    if _sr_attr("_TENANT_CONTEXT_RE", _TENANT_CONTEXT_RE).search(clean):
        for m in _sr_attr("_RAG_VECTOR_CALL_RE", _RAG_VECTOR_CALL_RE).finditer(clean):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            if _sr_attr("_RAG_FILTER_RE", _RAG_FILTER_RE).search(args_str):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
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


class _RuleSpec(NamedTuple):
    rule_id: str
    title: str
    title_zh: str
    description: str
    cwe_id: str
    severity: str
    category: str
    remediation: str


class _ScanCtx(NamedTuple):
    file_path: str
    clean: str
    clean_lines: list[str]
    orig_lines: list[str]
    lang: str
    out: list[dict[str, Any]]
    seen: set[tuple[str, int, str]]


# Compact metadata table for expanded v34 deserialization / RCE / SSTI rules (15 rules).
_V34_RCE_RULES: dict[str, _RuleSpec] = {
    row[0]: _RuleSpec(*row)
    for row in (
        (
            "v34-rce-java-jndi-lookup",
            "Java JNDI lookup with dynamic name (RCE risk)",
            "Java JNDI InitialContext.lookup 动态名称注入风险",
            "JNDI lookup() receives a dynamic name without allowlist or java:comp/env/ restriction.",
            "CWE-502",
            "critical",
            "deserialization",
            "Restrict JNDI lookup names to static literals, an explicit allowlist, or java:comp/env/.",
        ),
        (
            "v34-rce-java-script-engine-eval",
            "Java ScriptEngine evaluates dynamic script expression",
            "Java ScriptEngineManager 执行动态脚本存在代码注入风险",
            "ScriptEngine.eval() executes a non-static script expression, allowing arbitrary JVM RCE.",
            "CWE-94",
            "critical",
            "code_injection",
            "Avoid passing untrusted input to ScriptEngine.eval(); use static scripts or data parsers.",
        ),
        (
            "v34-rce-java-runtime-process-shell",
            "Java Runtime.exec or ProcessBuilder executes dynamic shell command",
            "Java Runtime.exec / ProcessBuilder 动态命令执行存在命令注入风险",
            "Runtime.getRuntime().exec() or shell ProcessBuilder (-c / /c) runs a dynamic command.",
            "CWE-78",
            "critical",
            "command_injection",
            "Use ProcessBuilder with a fixed non-shell executable and discrete argv list without -c.",
        ),
        (
            "v34-rce-java-velocity-ssti",
            "Apache Velocity evaluates dynamic template string (SSTI)",
            "Apache Velocity.evaluate 编译动态模板存在 SSTI 风险",
            "Velocity.evaluate() renders a dynamic template without SecureUberspector restriction.",
            "CWE-1336",
            "critical",
            "ssti",
            "Render static .vm templates with context variables or enable SecureUberspector.",
        ),
        (
            "v34-rce-java-snakeyaml-load",
            "SnakeYAML Yaml.load() invoked without SafeConstructor",
            "SnakeYAML 未使用 SafeConstructor 反序列化存在 RCE 风险",
            "SnakeYAML loads dynamic YAML without SafeConstructor or TagInspector allowlist.",
            "CWE-502",
            "critical",
            "deserialization",
            "Instantiate Yaml with new SafeConstructor(new LoaderOptions()) or configure TagInspector.",
        ),
        (
            "v34-rce-java-xstream-deser",
            "XStream.fromXML() lacks NoTypePermission / allowTypes allowlist",
            "XStream.fromXML() 未配置 NoTypePermission/allowTypes 白名单",
            "XStream deserializes XML without NoTypePermission.NONE and explicit allowTypes allowlist.",
            "CWE-502",
            "critical",
            "deserialization",
            "Call xstream.addPermission(NoTypePermission.NONE) and allowlist DTOs via allowTypes().",
        ),
        (
            "v34-rce-java-kryo-deser",
            "Kryo deserialization allows unregistered arbitrary classes",
            "Kryo 未强制类注册或禁用 registrationRequired 存在反序列化风险",
            "Kryo disables registrationRequired or calls readClassAndObject() without mandatory registration.",
            "CWE-502",
            "critical",
            "deserialization",
            "Enable kryo.setRegistrationRequired(true) and explicitly register trusted DTO classes.",
        ),
        (
            "v34-rce-java-hessian-burlap-deser",
            "Hessian/Burlap deserialization without class whitelist",
            "HessianInput/BurlapInput 未启用类白名单存在反序列化 RCE 风险",
            "HessianInput/Hessian2Input/BurlapInput deserializes streams without ClassFactory whitelist.",
            "CWE-502",
            "critical",
            "deserialization",
            "Enable serializerFactory.getClassFactory().setWhitelist(true) with allow() or use JSON.",
        ),
        (
            "v34-rce-py-joblib-deser",
            "Python joblib.load() deserializes dynamic path via pickle",
            "Python joblib.load() 反序列化动态路径存在 RCE 风险",
            "joblib.load() uses pickle internally and can execute arbitrary code on untrusted artifacts.",
            "CWE-502",
            "critical",
            "deserialization",
            "Use safetensors, ONNX, or skops.io.load() with an explicit trusted type allowlist.",
        ),
        (
            "v34-rce-py-yaml-load",
            "Python PyYAML unsafe_load/load without SafeLoader",
            "Python PyYAML 未使用 SafeLoader 存在反序列化 RCE 风险",
            "yaml.unsafe_load/full_load or yaml.load() without SafeLoader can construct arbitrary objects.",
            "CWE-502",
            "critical",
            "deserialization",
            "Use yaml.safe_load() / yaml.safe_load_all() or pass Loader=yaml.SafeLoader explicitly.",
        ),
        (
            "v34-rce-py-subprocess-shell",
            "Python subprocess executes dynamic command with shell=True",
            "Python subprocess 启用 shell=True 执行动态命令存在注入风险",
            "subprocess with shell=True (or getoutput) on a dynamic command enables shell injection.",
            "CWE-78",
            "critical",
            "command_injection",
            "Pass an argv list with shell=False (the default) and avoid invoking a shell interpreter.",
        ),
        (
            "v34-rce-php-phar-deser",
            "PHP phar:// stream wrapper or unguarded file op triggers deserialization",
            "PHP phar:// 流封装或未校验文件操作可触发反序列化漏洞",
            "Passing a dynamic phar:// URI or unvalidated user input to PHP file ops deserializes Phar metadata.",
            "CWE-502",
            "critical",
            "deserialization",
            "Reject phar:// / stream wrappers, use basename() with a fixed base directory, or unregister phar.",
        ),
        (
            "v34-rce-php-unserialize",
            "PHP unserialize() called without allowed_classes => false",
            "PHP unserialize() 未设置 allowed_classes => false 存在反序列化风险",
            "unserialize() instantiates arbitrary PHP classes unless ['allowed_classes' => false] is passed.",
            "CWE-502",
            "critical",
            "deserialization",
            "Prefer json_decode() or pass ['allowed_classes' => false] to unserialize().",
        ),
        (
            "v34-rce-js-vm2-exec",
            "Node.js vm2 NodeVM/VM executes dynamic code (known sandbox escapes)",
            "Node.js vm2 NodeVM/VM 执行动态代码存在沙箱逃逸风险",
            "The discontinued vm2 package has critical sandbox escape vulnerabilities on untrusted code.",
            "CWE-94",
            "critical",
            "code_injection",
            "Remove vm2 and isolate untrusted code with isolated-vm, WebAssembly, or OS sandboxes.",
        ),
        (
            "v34-rce-js-new-function",
            "JavaScript new Function() compiles dynamic code string",
            "JavaScript new Function() 动态编译代码存在代码注入风险",
            "Constructing a Function with dynamic input evaluates attacker-controlled JavaScript code.",
            "CWE-94",
            "critical",
            "code_injection",
            "Eliminate new Function() on dynamic strings; use structured parsers or allowlisted dispatch.",
        ),
    )
}

_JNDI_CTX_RE = re.compile(
    r"\b(?:InitialContext|InitialDirContext|DirContext|javax\.naming|jakarta\.naming|JndiTemplate)\b"
)
_JNDI_GUARD_RE = re.compile(
    r"\b(?:ALLOWED_JNDI|JNDI_ALLOWLIST|allowedJndi|jndiAllowlist|validateJndi\w*|isSafeJndi\w*)\b"
    r"|\b(?:ALLOWED_\w+|ALLOWLIST)\.(?:contains|containsKey|get)\s*\("
    r"""|\.startsWith\s*\(\s*["']java:comp/env/["']\s*\)"""
)
_JNDI_LOOKUP_RE = re.compile(r"\.(?:doLookup|lookup)\s*\(")
_SCRIPT_ENGINE_CTX_RE = re.compile(r"\b(?:ScriptEngineManager|ScriptEngine|javax\.script)\b")
_DOT_EVAL_RE = re.compile(r"\.eval\s*\(")
_JAVA_RUNTIME_EXEC_RE = re.compile(r"\bRuntime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(")
_JAVA_RUNTIME_ASSIGN_RE = re.compile(r"\b([A-Za-z_]\w*)[ \t]*=[ \t]*Runtime\.getRuntime\s*\(\s*\)")
_JAVA_DOT_EXEC_RE = re.compile(r"\.exec\s*\(")
_JAVA_PB_NEW_RE = re.compile(r"\b(?:new\s+)?ProcessBuilder\s*\(")
_JAVA_PB_CMD_RE = re.compile(r"\.command\s*\(")
_JAVA_SHELL_BIN_RE = re.compile(
    r"""^["'](?:(?:/usr)?/bin/)?(?:sh|bash|zsh|dash|ksh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)["']$""",
    re.IGNORECASE,
)
_JAVA_SHELL_FLAG_RE = re.compile(r"""^["'](?:-c|/c|-command)["']$""", re.IGNORECASE)
_VELOCITY_CTX_RE = re.compile(
    r"\b(?:org\.apache\.velocity|VelocityEngine|VelocityContext|Velocity\.evaluate|Velocity\.init)\b"
)
_VELOCITY_EVAL_RE = re.compile(r"\.evaluate\s*\(")
_VELOCITY_SAFE_RE = re.compile(r"\bSecureUberspector\b")
_SNAKEYAML_CTX_RE = re.compile(r"\b(?:org\.yaml\.snakeyaml|new\s+Yaml\s*\(|Yaml[ \t]+[A-Za-z_]\w*)")
_SNAKEYAML_NEW_RE = re.compile(r"\bnew\s+Yaml\s*\(")
_SNAKEYAML_DECL_RE = re.compile(r"\bYaml[ \t]+([A-Za-z_]\w*)\b")
_SNAKEYAML_LOAD_RE = re.compile(r"\.load(?:All|As)?\s*\(")
_SNAKEYAML_SAFE_RE = re.compile(r"\b(?:SafeConstructor|setTagInspector)\b")
_XSTREAM_CTX_RE = re.compile(r"\b(?:XStream|com\.thoughtworks\.xstream)\b")
_XSTREAM_FROMXML_RE = re.compile(r"\.fromXML\s*\(")
_XSTREAM_SAFE_RE = re.compile(
    r"\b(?:NoTypePermission|allowTypes|allowTypesByWildcard|allowTypesByRegExp|allowTypeHierarchy)\b"
)
_KRYO_CTX_RE = re.compile(r"\b(?:com\.esotericsoftware\.kryo|Kryo)\b")
_KRYO_UNSAFE_REG_RE = re.compile(r"\bsetRegistrationRequired\s*\(\s*false\s*\)")
_KRYO_SAFE_REG_RE = re.compile(r"\bsetRegistrationRequired\s*\(\s*true\s*\)")
_KRYO_READ_OBJ_RE = re.compile(r"\.readClassAndObject\s*\(")
_HESSIAN_NEW_RE = re.compile(r"\bnew\s+(?:HessianInput|Hessian2Input|BurlapInput)\s*\(")
_HESSIAN_SAFE_RE = re.compile(r"\bsetWhitelist\s*\(\s*true\s*\)")
_PY_JOBLIB_LOAD_RE = re.compile(r"\bjoblib\.load\s*\(")
_PY_YAML_LOAD_RE = re.compile(
    r"\byaml\.(unsafe_load(?:_all)?|full_load(?:_all)?|load(?:_all)?)\s*\("
)
_PY_YAML_SAFE_LOADER_RE = re.compile(r"\b(?:yaml\.)?(?:C?SafeLoader|C?BaseLoader)\b")
_PY_SUBPROCESS_RE = re.compile(
    r"\bsubprocess\.(run|Popen|call|check_output|check_call|getoutput|getstatusoutput)\s*\("
)
_PY_SHELL_TRUE_RE = re.compile(r"\bshell\s*=\s*True\b")
_PHP_FILE_OP_RE = re.compile(
    r"\b(?:file_exists|is_file|is_dir|is_readable|is_writable|is_link|getimagesize|fopen|"
    r"file_get_contents|file_put_contents|filesize|filemtime|filetype|stat|lstat|"
    r"md5_file|sha1_file|copy|unlink|rename|readfile|exif_read_data|mime_content_type|"
    r"parse_ini_file)\s*\(|\bnew\s+SplFile(?:Info|Object)\s*\(",
    re.IGNORECASE,
)
_PHP_PHAR_SCHEME_RE = re.compile(r"phar://", re.IGNORECASE)
_PHP_SUPERGLOBAL_RE = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b")
_PHP_PHAR_GUARD_RE = re.compile(
    r"""\bstream_wrapper_unregister\s*\(\s*["']phar["']\s*\)"""
    r"|\b(?:basename|realpath)\s*\("
    r"|\b(?:stripos|strpos|str_starts_with|str_contains|preg_match)\s*\([^)\n]{0,160}(?:phar://|://)",
    re.IGNORECASE,
)
_PHP_SAFE_PREFIX_RE = re.compile(r"""^(?:["'][^"']*["']|__DIR__|[A-Z][A-Z0-9_]+)\s*\.""")
_PHP_UNSERIALIZE_RE = re.compile(r"(?<![\w>:])\\?unserialize\s*\(", re.IGNORECASE)
_PHP_ALLOWED_CLASSES_FALSE_RE = re.compile(
    r"""["']allowed_classes["']\s*=>\s*false\b""", re.IGNORECASE
)
_VM2_IMPORT_RE = re.compile(r"""(?:require\s*\(\s*["']vm2["']\s*\)|\bfrom\s+["']vm2["'])""")
_VM2_STATIC_CALL_RE = re.compile(r"\bNodeVM\.(?:code|file)\s*\(")
_VM2_NEW_RE = re.compile(r"\bnew\s+(NodeVM|VM)\s*\(")
_VM2_RUN_CALL_RE = re.compile(r"\.run(?:File)?\s*\(")
_JS_NEW_FUNCTION_RE = re.compile(
    r"\b(?:new\s+Function|(?:window|global|globalThis)\.Function)\s*\("
)


def _emit_v34(ctx: _ScanCtx, rule_id: str, lineno: int) -> None:
    spec = _V34_RCE_RULES[rule_id]
    _sr_attr("_emit", _emit)(
        ctx.out,
        ctx.seen,
        rule_id=spec.rule_id,
        title=spec.title,
        title_zh=spec.title_zh,
        description=spec.description,
        cwe_id=spec.cwe_id,
        severity=spec.severity,
        category=spec.category,
        language=ctx.lang,
        confidence="high",
        file_path=ctx.file_path,
        line=lineno,
        orig_lines=ctx.orig_lines,
        remediation=spec.remediation,
    )


def _bounded_parens(text: str, open_idx: int, limit: int = 512) -> tuple[str, int]:
    end_bound = min(len(text), open_idx + limit)
    close_hint = text.find(")", open_idx + 1, end_bound)
    if close_hint == -1:
        return "", open_idx
    extract_fn = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)
    if extract_fn is _extract_balanced_parens:
        seg = text[open_idx + 1 : close_hint]
        if "(" not in seg and "'" not in seg and '"' not in seg and "`" not in seg:
            return seg, close_hint
    inner, rel_end = extract_fn(text[open_idx:end_bound], 0)
    return str(inner), open_idx + int(rel_end)


def _extract_java_cmd_elements(expr: str) -> list[str] | None:
    s = expr.strip()
    arr_m = re.match(r"^new\s+String\s*\[\s*\]\s*\{", s)
    if arr_m and s.endswith("}"):
        return list(_sr_attr("_split_top_level_args", _split_top_level_args)(s[arr_m.end() : -1]))
    list_m = re.match(r"^(?:Arrays\.asList|List\.of|Collections\.singletonList)\s*\(", s)
    if list_m:
        inner, _ = _bounded_parens(s, list_m.end() - 1)
        return list(_sr_attr("_split_top_level_args", _split_top_level_args)(inner))
    return None


def _is_java_shell_cmd(elems: list[str], lang: str) -> bool:
    if len(elems) < 3 or not _JAVA_SHELL_BIN_RE.match(elems[0].strip()):
        return False
    if not _JAVA_SHELL_FLAG_RE.match(elems[1].strip()):
        return False
    is_static = _sr_attr("_is_static_literal_expr", _is_static_literal_expr)
    return any(not is_static(arg, lang) for arg in elems[2:])


def _is_java_runtime_exec_vuln(args: list[str], lang: str) -> bool:
    if not args:
        return False
    is_static = _sr_attr("_is_static_literal_expr", _is_static_literal_expr)
    elems = _extract_java_cmd_elements(args[0])
    if elems is not None:
        return bool(elems) and (_is_java_shell_cmd(elems, lang) or not is_static(elems[0], lang))
    return not bool(is_static(args[0], lang))


def _is_static_py_seq(expr: str) -> bool:
    s = expr.strip()
    if len(s) < 2 or not ((s[0] == "[" and s[-1] == "]") or (s[0] == "(" and s[-1] == ")")):
        return False
    items = _sr_attr("_split_top_level_args", _split_top_level_args)(s[1:-1])
    is_static = _sr_attr("_is_static_literal_expr", _is_static_literal_expr)
    return bool(items) and all(is_static(item, "python") for item in items)


def _is_static_php_expr(expr: str) -> bool:
    s = expr.strip()
    if not s or _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(s, "php"):
        return True
    if "$" in s or "(" in s:
        return False
    parts = [p.strip() for p in s.split(".") if p.strip()]
    is_static = _sr_attr("_is_static_literal_expr", _is_static_literal_expr)
    return bool(parts) and all(is_static(p, "php") for p in parts)


def _prev_ident(text: str, pos: int) -> str:
    m = re.search(r"([A-Za-z_$]\w*)[ \t]*$", text[max(0, pos - 40) : pos])
    return m.group(1) if m else ""


def _line_assigned_var(text: str, pos: int) -> str:
    line_start = max(text.rfind("\n", 0, pos) + 1, pos - 120)
    prefix = text[line_start:pos]
    m = re.search(r"\b([A-Za-z_$]\w*)(?:[ \t]*:[ \t]*[A-Za-z_$]\w*)?[ \t]*=[ \t]*$", prefix)
    return m.group(1) if m else ""


def _scan_java_deser_rce(ctx: _ScanCtx) -> None:
    clean, clean_lines, lang = ctx.clean, ctx.clean_lines, ctx.lang
    line_of = _sr_attr("_line_of_offset", _line_of_offset)
    split_args = _sr_attr("_split_top_level_args", _split_top_level_args)
    is_static = _sr_attr("_is_static_literal_expr", _is_static_literal_expr)
    enclosing = _sr_attr("_find_enclosing_window", _find_enclosing_window)

    if _JNDI_CTX_RE.search(clean):
        for m in _JNDI_LOOKUP_RE.finditer(clean):
            args = split_args(_bounded_parens(clean, m.end() - 1)[0])
            if not args or is_static(args[0], lang):
                continue
            lineno = line_of(clean, m.start())
            ws, we = enclosing(clean_lines, lineno, lang, max_before=15, max_after=2)
            if not _JNDI_GUARD_RE.search("\n".join(clean_lines[ws:we])):
                _emit_v34(ctx, "v34-rce-java-jndi-lookup", lineno)

    if _SCRIPT_ENGINE_CTX_RE.search(clean):
        for m in _DOT_EVAL_RE.finditer(clean):
            if _prev_ident(clean, m.start()) in {"MVEL", "Ognl"}:
                continue
            args = split_args(_bounded_parens(clean, m.end() - 1)[0])
            if args and not is_static(args[0], lang):
                _emit_v34(ctx, "v34-rce-java-script-engine-eval", line_of(clean, m.start()))

    if "Runtime.getRuntime" in clean:
        for m in _JAVA_RUNTIME_EXEC_RE.finditer(clean):
            if _is_java_runtime_exec_vuln(split_args(_bounded_parens(clean, m.end() - 1)[0]), lang):
                _emit_v34(ctx, "v34-rce-java-runtime-process-shell", line_of(clean, m.start()))
        rt_vars = set(_JAVA_RUNTIME_ASSIGN_RE.findall(clean))
        if rt_vars:
            for m in _JAVA_DOT_EXEC_RE.finditer(clean):
                if _prev_ident(clean, m.start()) in rt_vars and _is_java_runtime_exec_vuln(
                    split_args(_bounded_parens(clean, m.end() - 1)[0]), lang
                ):
                    _emit_v34(ctx, "v34-rce-java-runtime-process-shell", line_of(clean, m.start()))

    if "ProcessBuilder" in clean:
        for rx in (_JAVA_PB_NEW_RE, _JAVA_PB_CMD_RE):
            for m in rx.finditer(clean):
                args = split_args(_bounded_parens(clean, m.end() - 1)[0])
                if len(args) == 1:
                    unwrapped = _extract_java_cmd_elements(args[0])
                    if unwrapped is not None:
                        args = unwrapped
                if _is_java_shell_cmd(args, lang):
                    _emit_v34(ctx, "v34-rce-java-runtime-process-shell", line_of(clean, m.start()))

    if _VELOCITY_CTX_RE.search(clean) and not _VELOCITY_SAFE_RE.search(clean):
        for m in _VELOCITY_EVAL_RE.finditer(clean):
            args = split_args(_bounded_parens(clean, m.end() - 1)[0])
            if len(args) < 4:
                continue
            tpl_arg = args[3]
            sr_m = re.search(r"\bnew\s+StringReader\s*\(", tpl_arg)
            if sr_m:
                tpl_arg = _bounded_parens(tpl_arg, sr_m.end() - 1)[0]
            if not is_static(tpl_arg, lang):
                _emit_v34(ctx, "v34-rce-java-velocity-ssti", line_of(clean, m.start()))

    if _SNAKEYAML_CTX_RE.search(clean):
        safe_yaml_vars: set[str] = set()
        unsafe_yaml_vars: set[str] = set()
        for m in _SNAKEYAML_NEW_RE.finditer(clean):
            ctor_args, close_idx = _bounded_parens(clean, m.end() - 1)
            ctor_trimmed = ctor_args.strip()
            is_safe_ctor = "SafeConstructor" in ctor_trimmed
            if not is_safe_ctor and re.fullmatch(r"[A-Za-z_]\w*", ctor_trimmed):
                lineno = line_of(clean, m.start())
                ws, _ = enclosing(clean_lines, lineno, lang, max_before=12, max_after=0)
                pre_win = "\n".join(clean_lines[ws : max(ws, lineno - 1)])
                esc = re.escape(ctor_trimmed)
                is_safe_ctor = bool(
                    re.search(rf"\b{esc}\b[ \t]*=[ \t]*[^\n;]*\bSafeConstructor\b", pre_win)
                    or re.search(rf"\b{esc}\s*\.setTagInspector\s*\(", pre_win)
                )
            chained_m = (
                re.match(r"^\s*\.load(?:All|As)?\s*\(", clean[close_idx + 1 : close_idx + 40])
                if close_idx < len(clean) and clean[close_idx] == ")"
                else None
            )
            if chained_m:
                if not is_safe_ctor:
                    load_args = split_args(_bounded_parens(clean, close_idx + chained_m.end())[0])
                    if load_args and not is_static(load_args[0], lang):
                        _emit_v34(ctx, "v34-rce-java-snakeyaml-load", line_of(clean, m.start()))
            else:
                var = _line_assigned_var(clean, m.start())
                if var:
                    (safe_yaml_vars if is_safe_ctor else unsafe_yaml_vars).add(var)

        yaml_params = set(_SNAKEYAML_DECL_RE.findall(clean)) - safe_yaml_vars - unsafe_yaml_vars
        tracked_yaml = unsafe_yaml_vars | yaml_params
        if tracked_yaml:
            for m in _SNAKEYAML_LOAD_RE.finditer(clean):
                recv = _prev_ident(clean, m.start())
                if recv not in tracked_yaml:
                    continue
                args = split_args(_bounded_parens(clean, m.end() - 1)[0])
                if not args or is_static(args[0], lang):
                    continue
                if recv in yaml_params and _SNAKEYAML_SAFE_RE.search(clean):
                    continue
                _emit_v34(ctx, "v34-rce-java-snakeyaml-load", line_of(clean, m.start()))

    if _XSTREAM_CTX_RE.search(clean):
        for m in _XSTREAM_FROMXML_RE.finditer(clean):
            args = split_args(_bounded_parens(clean, m.end() - 1)[0])
            if not args or is_static(args[0], lang):
                continue
            lineno = line_of(clean, m.start())
            ws, we = enclosing(clean_lines, lineno, lang, max_before=25, max_after=5)
            window = "\n".join(clean_lines[ws:we])
            scope = window if "new XStream" in window else clean
            if not (_XSTREAM_SAFE_RE.search(scope) and "AnyTypePermission" not in scope):
                _emit_v34(ctx, "v34-rce-java-xstream-deser", lineno)

    if _KRYO_CTX_RE.search(clean):
        for m in _KRYO_UNSAFE_REG_RE.finditer(clean):
            _emit_v34(ctx, "v34-rce-java-kryo-deser", line_of(clean, m.start()))
        for m in _KRYO_READ_OBJ_RE.finditer(clean):
            lineno = line_of(clean, m.start())
            ws, we = enclosing(clean_lines, lineno, lang, max_before=20, max_after=4)
            window = "\n".join(clean_lines[ws:we])
            scope = window if "new Kryo" in window else clean
            if not (_KRYO_SAFE_REG_RE.search(scope) and not _KRYO_UNSAFE_REG_RE.search(scope)):
                _emit_v34(ctx, "v34-rce-java-kryo-deser", lineno)

    for m in _HESSIAN_NEW_RE.finditer(clean):
        lineno = line_of(clean, m.start())
        ws, we = enclosing(clean_lines, lineno, lang, max_before=20, max_after=8)
        window = "\n".join(clean_lines[ws:we])
        scope = window if "SerializerFactory" in window else clean
        if not _HESSIAN_SAFE_RE.search(scope):
            _emit_v34(ctx, "v34-rce-java-hessian-burlap-deser", lineno)


def _scan_python_deser_rce(ctx: _ScanCtx) -> None:
    clean, lang = ctx.clean, ctx.lang
    line_of = _sr_attr("_line_of_offset", _line_of_offset)
    split_args = _sr_attr("_split_top_level_args", _split_top_level_args)
    is_static = _sr_attr("_is_static_literal_expr", _is_static_literal_expr)

    for m in _PY_JOBLIB_LOAD_RE.finditer(clean):
        args = split_args(_bounded_parens(clean, m.end() - 1)[0])
        if args and not is_static(args[0], lang):
            _emit_v34(ctx, "v34-rce-py-joblib-deser", line_of(clean, m.start()))

    for m in _PY_YAML_LOAD_RE.finditer(clean):
        args = split_args(_bounded_parens(clean, m.end() - 1)[0])
        if not args or is_static(args[0], lang):
            continue
        if m.group(1) in {"load", "load_all"} and _PY_YAML_SAFE_LOADER_RE.search(
            " ".join(args[1:])
        ):
            continue
        _emit_v34(ctx, "v34-rce-py-yaml-load", line_of(clean, m.start()))

    if not _sr_attr("_MCP_TOOL_CTX_RE", _MCP_TOOL_CTX_RE).search(clean):
        llm_var_rx = _sr_attr("_LLM_VAR_NAME_RE", _LLM_VAR_NAME_RE)
        llm_src_rx = _sr_attr("_LLM_SOURCE_EXPR_RE", _LLM_SOURCE_EXPR_RE)
        for m in _PY_SUBPROCESS_RE.finditer(clean):
            args_str, _ = _bounded_parens(clean, m.end() - 1)
            args = split_args(args_str)
            if not args:
                continue
            if m.group(1) not in {"getoutput", "getstatusoutput"} and not _PY_SHELL_TRUE_RE.search(
                args_str
            ):
                continue
            if llm_var_rx.search(args_str) or llm_src_rx.search(args_str):
                continue
            cmd_arg = next(
                (a.split("=", 1)[1].strip() for a in args if re.match(r"^args\s*=", a)), args[0]
            )
            if not is_static(cmd_arg, lang) and not _is_static_py_seq(cmd_arg):
                _emit_v34(ctx, "v34-rce-py-subprocess-shell", line_of(clean, m.start()))


def _scan_php_deser_rce(ctx: _ScanCtx) -> None:
    clean, clean_lines, lang = ctx.clean, ctx.clean_lines, ctx.lang
    line_of = _sr_attr("_line_of_offset", _line_of_offset)
    split_args = _sr_attr("_split_top_level_args", _split_top_level_args)
    enclosing = _sr_attr("_find_enclosing_window", _find_enclosing_window)

    phar_vars: set[str] = set()
    if _PHP_PHAR_SCHEME_RE.search(clean):
        for raw_line in clean_lines:
            if "=" not in raw_line or not _PHP_PHAR_SCHEME_RE.search(raw_line):
                continue
            am = re.search(r"(\$[A-Za-z_]\w*)[ \t]*=[ \t]*([^;\n]+)", raw_line)
            if (
                am
                and not _is_static_php_expr(am.group(2))
                and not re.search(
                    r"\b(?:str_replace|preg_replace|stripos|strpos|str_starts_with|str_contains|preg_match)\s*\(",
                    am.group(2),
                    re.IGNORECASE,
                )
            ):
                phar_vars.add(am.group(1))

    for m in _PHP_FILE_OP_RE.finditer(clean):
        args = split_args(_bounded_parens(clean, m.end() - 1)[0])
        if not args or _is_static_php_expr(args[0]):
            continue
        arg0 = args[0]
        lineno = line_of(clean, m.start())
        if _PHP_PHAR_SCHEME_RE.search(arg0) or any(
            re.search(rf"{re.escape(v)}\b", arg0) for v in phar_vars
        ):
            _emit_v34(ctx, "v34-rce-php-phar-deser", lineno)
            continue
        if _PHP_SUPERGLOBAL_RE.search(arg0):
            if _PHP_SAFE_PREFIX_RE.match(arg0) or re.search(
                r"\b(?:basename|realpath)\s*\(", arg0, re.IGNORECASE
            ):
                continue
            ws, we = enclosing(clean_lines, lineno, lang, max_before=15, max_after=2)
            if not _PHP_PHAR_GUARD_RE.search("\n".join(clean_lines[ws:we])):
                _emit_v34(ctx, "v34-rce-php-phar-deser", lineno)

    for m in _PHP_UNSERIALIZE_RE.finditer(clean):
        args = split_args(_bounded_parens(clean, m.end() - 1)[0])
        if not args or _is_static_php_expr(args[0]):
            continue
        lineno = line_of(clean, m.start())
        if len(args) >= 2:
            if _PHP_ALLOWED_CLASSES_FALSE_RE.search(args[1]):
                continue
            if re.fullmatch(r"\$[A-Za-z_]\w*", args[1]):
                ws, we = enclosing(clean_lines, lineno, lang, max_before=12, max_after=1)
                var_rx = re.compile(
                    rf"{re.escape(args[1])}[ \t]*=[ \t]*[^;\n]*[\"']allowed_classes[\"']\s*=>\s*false\b",
                    re.IGNORECASE,
                )
                if var_rx.search("\n".join(clean_lines[ws:we])):
                    continue
        _emit_v34(ctx, "v34-rce-php-unserialize", lineno)


def _scan_js_deser_rce(ctx: _ScanCtx) -> None:
    clean, lang = ctx.clean, ctx.lang
    line_of = _sr_attr("_line_of_offset", _line_of_offset)
    split_args = _sr_attr("_split_top_level_args", _split_top_level_args)
    is_static = _sr_attr("_is_static_literal_expr", _is_static_literal_expr)

    has_vm2_import = bool(_VM2_IMPORT_RE.search(clean))
    for m in _VM2_STATIC_CALL_RE.finditer(clean):
        args = split_args(_bounded_parens(clean, m.end() - 1)[0])
        if args and not is_static(args[0], lang):
            _emit_v34(ctx, "v34-rce-js-vm2-exec", line_of(clean, m.start()))

    vm2_vars: set[str] = set()
    for m in _VM2_NEW_RE.finditer(clean):
        if m.group(1) == "VM" and not has_vm2_import:
            continue
        _, close_idx = _bounded_parens(clean, m.end() - 1)
        chained_m = (
            re.match(r"^\s*\.run(?:File)?\s*\(", clean[close_idx + 1 : close_idx + 40])
            if close_idx < len(clean) and clean[close_idx] == ")"
            else None
        )
        if chained_m:
            run_args = split_args(_bounded_parens(clean, close_idx + chained_m.end())[0])
            if run_args and not is_static(run_args[0], lang):
                _emit_v34(ctx, "v34-rce-js-vm2-exec", line_of(clean, m.start()))
        else:
            var = _line_assigned_var(clean, m.start())
            if var:
                vm2_vars.add(var)

    if vm2_vars:
        for m in _VM2_RUN_CALL_RE.finditer(clean):
            if _prev_ident(clean, m.start()) not in vm2_vars:
                continue
            args = split_args(_bounded_parens(clean, m.end() - 1)[0])
            if args and not is_static(args[0], lang):
                _emit_v34(ctx, "v34-rce-js-vm2-exec", line_of(clean, m.start()))

    if not _sr_attr("_MCP_TOOL_CTX_RE", _MCP_TOOL_CTX_RE).search(clean):
        llm_var_rx = _sr_attr("_LLM_VAR_NAME_RE", _LLM_VAR_NAME_RE)
        llm_src_rx = _sr_attr("_LLM_SOURCE_EXPR_RE", _LLM_SOURCE_EXPR_RE)
        for m in _JS_NEW_FUNCTION_RE.finditer(clean):
            args_str, _ = _bounded_parens(clean, m.end() - 1)
            args = split_args(args_str)
            if not args or all(is_static(a, lang) for a in args):
                continue
            if llm_var_rx.search(args_str) or llm_src_rx.search(args_str):
                continue
            _emit_v34(ctx, "v34-rce-js-new-function", line_of(clean, m.start()))


def _scan_expanded_deser_rce(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    ctx = _ScanCtx(file_path, clean, clean_lines, orig_lines, lang, out, seen)
    if lang in {"java", "kotlin"}:
        _scan_java_deser_rce(ctx)
    elif lang == "python":
        _scan_python_deser_rce(ctx)
    elif lang == "php":
        _scan_php_deser_rce(ctx)
    elif lang in {"javascript", "typescript"}:
        _scan_js_deser_rce(ctx)
