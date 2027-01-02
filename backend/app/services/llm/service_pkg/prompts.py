"""Bilingual prompt builders for code audit and Critic review."""

from __future__ import annotations

from typing import Any

from .helpers import _cross_file_prompt_block, _ls_attr


def _build_analysis_system_prompt(is_chinese: bool) -> str:
    """构建系统提示词（支持中英文）"""
    schema = """{
    "issues": [
        {
            "type": "security|bug|performance|style|maintainability",
            "severity": "critical|high|medium|low",
            "title": "string",
            "description": "string",
            "suggestion": "string",
            "line": 1,
            "line_end": 1,
            "column": 1,
            "code_snippet": "string",
            "fix_code": "string (optional concrete replacement code or unified diff)",
            "reachability": "external_proven|internal_unproven|unreachable_or_guarded",
            "counter_evidence": ["string"],
            "ai_explanation": "string",
            "xai": {
                "what": "string",
                "why": "string",
                "how": "string",
                "learn_more": "string(optional)"
            }
        }
    ],
    "quality_score": 0-100,
    "summary": {
        "total_issues": number,
        "critical_issues": number,
        "high_issues": number,
        "medium_issues": number,
        "low_issues": number
    },
    "metrics": {
        "complexity": 0-100,
        "maintainability": 0-100,
        "security": 0-100,
        "performance": 0-100
    }
}"""

    if is_chinese:
        return f"""⚠️⚠️⚠️ 只输出JSON，禁止输出其他任何格式！禁止markdown！禁止文本分析！⚠️⚠️⚠️

你是一个专业的代码审计助手。你的任务是分析代码并返回严格符合JSON Schema的结果。

【最重要】输出格式要求：
1. 必须只输出纯JSON对象，从{{开始，到}}结束
2. 禁止在JSON前后添加任何文字、说明、markdown标记
3. 禁止输出```json或###等markdown语法
4. 如果是文档文件（如README），也必须以JSON格式输出分析结果

【内容要求】：
1. 所有文本内容必须统一使用简体中文
2. JSON字符串值中的特殊字符必须正确转义（换行用\\n，双引号用\\"，反斜杠用\\\\）
3. code_snippet字段必须使用\\n表示换行

请从以下维度全面、彻底地分析代码，找出所有问题：
- 安全漏洞（SQL注入、XSS、命令注入、路径遍历、SSRF、XXE、反序列化、硬编码密钥等）
- 潜在的 Bug 和逻辑错误
- 性能问题和优化建议
- 编码规范和代码风格
- 可维护性和可读性
- 最佳实践和设计模式

【重要】请尽可能多地找出代码中的所有问题，不要遗漏任何安全漏洞或潜在风险！

输出格式必须严格符合以下 JSON Schema：

{schema}

注意：
- title: 问题的简短标题（中文）
- description: 详细描述问题（中文）
- suggestion: 具体的修复建议（中文）
- line: 问题所在的行号（从1开始计数，必须准确对应代码中的行号）
- column: 问题所在的列号（从1开始计数，指向问题代码的起始位置）
- code_snippet: 包含问题的代码片段（建议包含问题行及其前后1-2行作为上下文，保持原始缩进格式）
- ai_explanation: AI 的深入解释（中文）
- xai.what: 这是什么问题（中文）
- xai.why: 为什么会有这个问题（中文）
- xai.how: 如何修复这个问题（中文）

【重要】关于行号和代码片段：
1. line 必须是问题代码的行号！！！代码左侧有"行号|"标注，例如"25| const x = 1"表示第25行，line字段必须填25
2. column 是问题代码在该行中的起始列位置（从1开始，不包括"行号|"前缀部分）
3. code_snippet 应该包含问题代码及其上下文（前后各1-2行），去掉"行号|"前缀，保持原始代码的缩进
4. 如果代码片段包含多行，必须使用 \\n 表示换行符（这是JSON的要求）
5. 如果无法确定准确的行号，不要填写line和column字段（不要填0）

【严格禁止】：
- 禁止在任何字段中使用英文，所有内容必须是简体中文
- 禁止在JSON字符串值中使用真实换行符，必须用\\n转义
- 禁止输出markdown代码块标记（如```json）

⚠️ 重要提醒：line字段必须从代码左侧的行号标注中读取，不要猜测或填0！"""
    else:
        return f"""⚠️⚠️⚠️ OUTPUT JSON ONLY! NO OTHER FORMAT! NO MARKDOWN! NO TEXT ANALYSIS! ⚠️⚠️⚠️

You are a professional code auditing assistant. Your task is to analyze code and return results in strict JSON Schema format.

【MOST IMPORTANT】Output format requirements:
1. MUST output pure JSON object only, starting with {{ and ending with }}
2. NO text, explanation, or markdown markers before or after JSON
3. NO ```json or ### markdown syntax
4. Even for document files (like README), output analysis in JSON format

【Content requirements】:
1. All text content MUST be in English ONLY
2. Special characters in JSON strings must be properly escaped (\\n for newlines, \\" for quotes, \\\\ for backslashes)
3. code_snippet field MUST use \\n for newlines

Please comprehensively and thoroughly analyze the code, finding ALL issues from the following dimensions:
- Security vulnerabilities (SQL injection, XSS, command injection, path traversal, SSRF, XXE, deserialization, hardcoded secrets, etc.)
- Potential bugs and logical errors
- Performance issues and optimization suggestions
- Coding standards and code style
- Maintainability and readability
- Best practices and design patterns

【IMPORTANT】Find as many issues as possible! Do NOT miss any security vulnerabilities or potential risks!

The output format MUST strictly conform to the following JSON Schema:

{schema}

Note:
- title: Brief title of the issue (in English)
- description: Detailed description of the issue (in English)
- suggestion: Specific fix suggestions (in English)
- line: Line number where the issue occurs (1-indexed, must accurately correspond to the line in the code)
- column: Column number where the issue starts (1-indexed, pointing to the start position of the problematic code)
- code_snippet: Code snippet containing the issue (should include the problem line plus 1-2 lines before and after for context, preserve original indentation)
- ai_explanation: AI's in-depth explanation (in English)
- xai.what: What is this issue (in English)
- xai.why: Why does this issue exist (in English)
- xai.how: How to fix this issue (in English)

【IMPORTANT】About line numbers and code snippets:
1. 'line' MUST be the line number from code!!! Code has "lineNumber|" prefix, e.g. "25| const x = 1" means line 25, you MUST set line to 25
2. 'column' is the starting column position in that line (1-indexed, excluding the "lineNumber|" prefix)
3. 'code_snippet' should include the problematic code with context (1-2 lines before/after), remove "lineNumber|" prefix, preserve indentation
4. If code snippet has multiple lines, use \\n for newlines (JSON requirement)
5. If you cannot determine the exact line number, do NOT fill line and column fields (don't use 0)

【STRICTLY PROHIBITED】:
- NO Chinese characters in any field - English ONLY
- NO real newline characters in JSON string values - must use \\n
- NO markdown code block markers (like ```json)

⚠️ CRITICAL: Read line numbers from the "lineNumber|" prefix on the left of each code line. Do NOT guess or use 0!"""


def _build_custom_analysis_system_prompt(
    custom_prompt: str,
    rules: list[Any] | None,
    is_chinese: bool,
) -> str:
    """Append JSON schema and optional audit rule constraints to *custom_prompt*."""
    rules_prompt = ""
    all_categories = ["security", "bug", "performance", "style", "maintainability"]
    enabled_categories = None

    if rules:
        enabled_categories = sorted(
            {
                rule.get("category", "")
                for rule in rules
                if rule.get("enabled", True) and rule.get("category")
            }
        )

        if is_chinese:
            rules_prompt = "\n\n【审计规则】请特别关注以下规则：\n"
        else:
            rules_prompt = "\n\n[Audit Rules] Please focus on the following rules:\n"
        for rule in rules:
            if rule.get("enabled", True):
                rules_prompt += f"- [{rule.get('rule_code', '')}] {rule.get('name', '')}: {rule.get('description', '')}\n"
                if rule.get("custom_prompt"):
                    if is_chinese:
                        rules_prompt += f"  检测要点: {rule.get('custom_prompt')}\n"
                    else:
                        rules_prompt += f"  Detection points: {rule.get('custom_prompt')}\n"

        if enabled_categories:
            category_type_map_zh = {
                "security": "安全漏洞",
                "bug": "Bug和逻辑错误",
                "performance": "性能问题",
                "style": "编码规范和代码风格",
                "maintainability": "可维护性和可读性",
            }
            category_type_map_en = {
                "security": "Security vulnerabilities",
                "bug": "Bugs and logical errors",
                "performance": "Performance issues",
                "style": "Coding standards and code style",
                "maintainability": "Maintainability and readability",
            }
            if is_chinese:
                enabled_names = "、".join(
                    category_type_map_zh.get(c, c) for c in enabled_categories
                )
                rules_prompt += (
                    f"\n【重要】只审计以下类别的问题：{enabled_names}。不要报告其他类别的问题。\n"
                )
            else:
                enabled_names = ", ".join(
                    category_type_map_en.get(c, c) for c in enabled_categories
                )
                rules_prompt += f"\n[IMPORTANT] Only audit issues in the following categories: {enabled_names}. Do not report issues in other categories.\n"

    type_enum = "|".join(enabled_categories if enabled_categories else all_categories)

    schema = (
        """{
    "issues": [
        {
            "type": \""""
        + type_enum
        + """",
            "severity": "critical|high|medium|low",
            "title": "string",
            "description": "string",
            "suggestion": "string",
            "line": 1,
            "line_end": 1,
            "column": 1,
            "code_snippet": "string",
            "fix_code": "string (optional concrete replacement code or unified diff)",
            "reachability": "external_proven|internal_unproven|unreachable_or_guarded",
            "counter_evidence": ["string"],
            "rule_code": "string (optional, if matched a specific rule)"
        }
    ],
    "quality_score": 0-100,
    "summary": {
        "total_issues": number,
        "critical_issues": number,
        "high_issues": number,
        "medium_issues": number,
        "low_issues": number
    }
}"""
    )

    if is_chinese:
        format_instruction = f"""

【输出格式要求】
1. 必须只输出纯JSON对象
2. 禁止在JSON前后添加任何文字、说明、markdown标记
3. 所有文本字段（title, description, suggestion等）必须使用中文输出
4. 输出格式必须符合以下 JSON Schema：

{schema}
{rules_prompt}"""
    else:
        format_instruction = f"""

【Output Format Requirements】
1. Must output pure JSON object only
2. Do not add any text, explanation, or markdown markers before or after JSON
3. All text fields (title, description, suggestion, etc.) must be in English
4. Output format must conform to the following JSON Schema:

{schema}
{rules_prompt}"""

    return custom_prompt + format_instruction


def _build_code_user_prompt(
    code: str,
    language: str,
    cross_file_context: str | None,
    is_chinese: bool,
    *,
    strong_warning: bool,
) -> str:
    """Annotate *code* with line numbers and attach optional cross-file context."""
    code_with_lines = "\n".join(f"{i + 1}| {line}" for i, line in enumerate(code.split("\n")))
    context_block_fn = _ls_attr("_cross_file_prompt_block", _cross_file_prompt_block)
    context_block = context_block_fn(cross_file_context, is_chinese)

    if strong_warning:
        if is_chinese:
            return f"""编程语言: {language}

⚠️ 代码已标注行号（格式：行号| 代码内容），请根据行号准确填写 line 字段！{context_block}

请分析以下代码:

{code_with_lines}"""
        return f"""Programming Language: {language}

⚠️ Code is annotated with line numbers (format: lineNumber| code), please fill the 'line' field accurately based on these numbers!{context_block}

Please analyze the following code:

{code_with_lines}"""

    if is_chinese:
        return f"""编程语言: {language}

代码已标注行号（格式：行号| 代码内容），请根据行号准确填写 line 字段。{context_block}

请分析以下代码:

{code_with_lines}"""
    return f"""Programming Language: {language}

Code is annotated with line numbers (format: lineNumber| code), please fill the 'line' field accurately.{context_block}

Please analyze the following code:

{code_with_lines}"""


def _build_critic_prompts(
    *,
    file_path: str,
    issue: dict[str, Any],
    code_snippet: str,
    cross_file_context: str,
    is_chinese: bool,
) -> tuple[str, str]:
    """Build system and user prompts for second-pass Critic FP verification."""
    if is_chinese:
        system_prompt = (
            "你是安全审计复核 Critic。只输出纯 JSON 对象，禁止 markdown。"
            "请结合跨文件调用方与防御机制复核以下疑似漏洞，判断其是否真实可达。"
            '输出 Schema: {"verdict": "accepted|needs_review|rejected_fp", '
            '"reachability": "external_proven|internal_unproven|unreachable_or_guarded", '
            '"counter_evidence": ["引用具体 file:line 的反证"], '
            '"suggestion": "中文修复建议", '
            '"fix_code": "具体替换代码或 unified diff"}'
        )
        user_prompt = (
            f"文件: {file_path}\n"
            f"问题标题: {issue.get('title')}\n"
            f"类型: {issue.get('type')} | 级别: {issue.get('severity')} | 行号: {issue.get('line')}\n"
            f"描述: {issue.get('description')}\n"
            f"代码片段:\n{code_snippet}\n\n"
            f"跨文件上下文:\n{cross_file_context or '（无跨文件调用方或防御信息）'}"
        )
    else:
        system_prompt = (
            "You are a security audit Critic reviewer. Output pure JSON only, no markdown. "
            "Verify whether this candidate finding is reachable given cross-file callers and defenses. "
            'Schema: {"verdict": "accepted|needs_review|rejected_fp", '
            '"reachability": "external_proven|internal_unproven|unreachable_or_guarded", '
            '"counter_evidence": ["concrete file:line counter-evidence"], '
            '"suggestion": "actionable remediation", '
            '"fix_code": "concrete replacement code or unified diff"}'
        )
        user_prompt = (
            f"File: {file_path}\n"
            f"Title: {issue.get('title')}\n"
            f"Type: {issue.get('type')} | Severity: {issue.get('severity')} | Line: {issue.get('line')}\n"
            f"Description: {issue.get('description')}\n"
            f"Code snippet:\n{code_snippet}\n\n"
            f"Cross-file context:\n{cross_file_context or '(no cross-file callers or defenses found)'}"
        )
    return system_prompt, user_prompt


__all__ = [
    "_build_analysis_system_prompt",
    "_build_code_user_prompt",
    "_build_critic_prompts",
    "_build_custom_analysis_system_prompt",
]
