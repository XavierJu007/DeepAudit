"""Deserialization, SSTI/expression injection, MCP, and LLM/RAG security rules."""

from __future__ import annotations

import re
from typing import Any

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

def _scan_mcp_and_llm(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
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
