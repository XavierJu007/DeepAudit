"""Remediation guidance templates and unified diff synthesis."""

from __future__ import annotations

import difflib
import re
from pathlib import PurePosixPath

from ..agents.prompts import is_chinese_output
from .common import _split_lines

_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(,\d+)? \+(\d+)(,\d+)? @@(.*)$")

_REMEDIATION_HINTS: tuple[tuple[tuple[str, ...], str, str], ...] = (
    (
        (
            "ssti",
            "cwe-1336",
            "template injection",
            "jinja2",
            "ejs.render",
            "pug.render",
            "nunjucks",
            "handlebars",
            "freemarker",
            "velocity",
        ),
        "Never compile untrusted input as template source. Load static template files, pass user input strictly as template data variables with auto-escaping enabled, and add a defensive regression unit test asserting template expressions render literally or are rejected.",
        "TODO: Pass untrusted input as template data variables instead of compiling it as template source",
    ),
    (
        ("jndi", "spel", "ognl", "mvel", "cwe-917", "expression injection", "initialcontext"),
        "Eliminate dynamic expression evaluation over untrusted input (in Spring SpEL, replace StandardEvaluationContext with SimpleEvaluationContext or static lookups). Never pass untrusted strings to InitialContext.lookup or JDBC URLs, and add a unit test rejecting untrusted expressions/URLs.",
        "TODO: Replace dynamic expression/JNDI lookup with SimpleEvaluationContext or strict allowlist",
    ),
    (
        ("code_eval", "cwe-94", "code injection", "vm.run", "importlib", "call_user_func", "eval("),
        "Remove dynamic code evaluation and dynamic module/function dispatch on user-controlled strings; replace with a static allowlist dispatch map and add a unit test confirming unknown names are rejected.",
        "TODO: Replace dynamic eval/dispatch with a static allowlist lookup map",
    ),
    (
        ("archive_extract", "zip_slip", "zip slip", "tarfile", "extractall", "unpack_archive"),
        "Validate the resolved canonical destination path (realpath/commonpath) for every archive member before extraction, reject symlinks or '..' traversals, and add a unit test asserting traversal member paths are blocked.",
        "TODO: Validate canonical destination path for every archive member before extracting",
    ),
    (
        ("sql", "cwe-89", "sqli", "injection"),
        "Use parameterized queries / prepared statements with bind placeholders instead of string interpolation or concatenation, and allowlist any dynamic identifiers (e.g., ORDER BY columns).",
        "TODO: Replace dynamic SQL construction with parameterized query binding",
    ),
    (
        ("xss", "cwe-79", "cross-site scripting", "cross_site_scripting"),
        "Contextually encode or sanitize untrusted output before rendering in HTML/JS contexts, and avoid raw HTML sinks (innerHTML, v-html, dangerouslySetInnerHTML).",
        "TODO: Escape/sanitize untrusted value before rendering (e.g. html.escape / DOMPurify.sanitize)",
    ),
    (
        ("command", "cwe-78", "os command", "rce", "exec"),
        "Avoid invoking a shell with untrusted input. Pass an explicit argument list with shell=False and strictly allowlist permitted commands/arguments.",
        "TODO: Pass explicit argv list with shell=False and validate arguments against an allowlist",
    ),
    (
        ("path traversal", "path_traversal", "cwe-22", "lfi", "directory traversal"),
        "Resolve the target path with realpath/resolve and enforce containment inside the intended base directory using commonpath/is_relative_to before any file operation.",
        "TODO: Resolve path and verify it stays strictly within the allowed base directory",
    ),
    (
        ("ssrf", "cwe-918", "server-side request forgery"),
        "Restrict outbound requests to an explicit host/scheme allowlist, resolve DNS once and reject private/loopback/link-local/metadata IPs, and disable or re-validate redirects.",
        "TODO: Enforce URL scheme/host allowlist and block private/metadata IP ranges before requesting",
    ),
    (
        ("idor", "cwe-639", "cwe-862", "cwe-306", "auth", "authorization", "access control"),
        "Verify authenticated identity and enforce explicit object-level/role authorization checks on the server before reading or modifying the target resource.",
        "TODO: Enforce authentication and resource ownership/role authorization check",
    ),
    (
        ("deserial", "cwe-502", "pickle", "yaml.load", "unserialize"),
        "Replace unsafe deserialization with safe data formats (e.g., json.loads or yaml.safe_load) and validate parsed structures against a strict schema.",
        "TODO: Replace unsafe deserialization with safe parser (e.g. json.loads / yaml.safe_load)",
    ),
    (
        ("secret", "credential", "hardcoded", "cwe-798", "password", "token"),
        "Remove hardcoded secrets from source code, rotate any exposed credentials immediately, and load them from a secret manager or environment variables.",
        "TODO: Load secret from environment variable or secret manager instead of hardcoding",
    ),
    (
        ("crypto", "cwe-327", "cwe-328", "md5", "sha1", "weak hash"),
        "Replace weak or deprecated cryptographic primitives with modern algorithms (e.g., SHA-256+, AES-GCM, or Argon2/bcrypt for passwords).",
        "TODO: Replace weak cryptographic algorithm with modern standard primitive",
    ),
)

_REMEDIATION_HINTS_ZH: tuple[tuple[tuple[str, ...], str, str], ...] = (
    (
        (
            "ssti",
            "cwe-1336",
            "template injection",
            "jinja2",
            "ejs.render",
            "pug.render",
            "nunjucks",
            "handlebars",
            "freemarker",
            "velocity",
        ),
        "禁止将不可信输入直接作为模板源码编译或渲染。应加载静态模板文件并将用户输入仅作为模板数据变量传入（开启自动转义），同时补充防御性回归单测，断言模板语法片段仅按纯文本输出或被拒绝。",
        "TODO: 将不可信输入改为模板数据变量传入，禁止动态编译模板源码",
    ),
    (
        ("jndi", "spel", "ognl", "mvel", "cwe-917", "expression injection", "initialcontext"),
        "消除对不可信输入的动态表达式求值（Spring SpEL 应将 StandardEvaluationContext 替换为 SimpleEvaluationContext 或静态查找）。禁止将外部字符串传入 InitialContext.lookup 或 JDBC URL，并补充单元测试验证异常表达式/URL 被拒绝。",
        "TODO: 将动态表达式/JNDI 查找替换为 SimpleEvaluationContext 或严格白名单",
    ),
    (
        ("code_eval", "cwe-94", "code injection", "vm.run", "importlib", "call_user_func", "eval("),
        "移除基于用户输入字符串的动态代码执行与动态模块/函数分发；改为静态白名单映射表查找，并补充单元测试验证未知名称被拒绝。",
        "TODO: 将动态 eval/分发替换为静态白名单映射表",
    ),
    (
        ("archive_extract", "zip_slip", "zip slip", "tarfile", "extractall", "unpack_archive"),
        "解压归档时必须对每个成员的目标路径执行 canonical/realpath 与 commonpath 越界校验，拒绝符号链接及包含 '..' 的成员，并补充单元测试验证越界成员被拦截。",
        "TODO: 解压前逐项校验每个归档成员的归一化目标路径是否位于目标目录内",
    ),
    (
        ("sql", "cwe-89", "sqli", "injection"),
        "改用参数化查询 / PreparedStatement 并使用绑定占位符，禁止字符串拼接或插值；动态标识符（如 ORDER BY 列名）必须走白名单校验。",
        "TODO: 将动态 SQL 拼接改为参数化查询绑定",
    ),
    (
        ("xss", "cwe-79", "cross-site scripting", "cross_site_scripting"),
        "在输出到 HTML/JS 上下文前进行上下文转义或净化，避免直接写入危险 DOM Sink（如 innerHTML、v-html、dangerouslySetInnerHTML）。",
        "TODO: 渲染前对不可信输入进行转义或净化（如 html.escape / DOMPurify.sanitize）",
    ),
    (
        ("command", "cwe-78", "os command", "rce", "exec"),
        "避免将不可信输入传入 Shell 执行；改为显式参数列表且设置 shell=False，并对允许的命令及参数执行严格白名单校验。",
        "TODO: 改为 shell=False 的显式参数列表并校验命令/参数白名单",
    ),
    (
        ("path traversal", "path_traversal", "cwe-22", "lfi", "directory traversal"),
        "执行文件操作前先使用 realpath/resolve 归一化路径，并通过 commonpath/is_relative_to 强制约束在目标根目录内。",
        "TODO: 归一化路径并校验其严格位于允许的根目录内",
    ),
    (
        ("ssrf", "cwe-918", "server-side request forgery"),
        "将出站请求限制在显式 scheme/host 白名单内；执行一次 DNS 解析并拦截私网、回环、link-local 与云元数据 IP，且禁用或重新校验重定向。",
        "TODO: 对请求 URL 执行白名单校验并拦截私网/元数据 IP",
    ),
    (
        ("idor", "cwe-639", "cwe-862", "cwe-306", "auth", "authorization", "access control"),
        "在服务端严格校验当前已认证身份，并在读取或修改目标资源前强制执行对象级或角色级授权检查。",
        "TODO: 补充服务端认证与资源归属/角色授权校验",
    ),
    (
        ("deserial", "cwe-502", "pickle", "yaml.load", "unserialize"),
        "将不安全反序列化替换为安全的数据格式（如 json.loads 或 yaml.safe_load），并对解析结果执行严格 Schema 校验。",
        "TODO: 将不安全反序列化替换为安全解析器（如 json.loads / yaml.safe_load）",
    ),
    (
        ("secret", "credential", "hardcoded", "cwe-798", "password", "token"),
        "从源码中移除硬编码凭据，立即轮换已泄露的密钥，并改为从环境变量或密钥管理服务读取。",
        "TODO: 改为从环境变量或密钥管理服务读取凭据",
    ),
    (
        ("crypto", "cwe-327", "cwe-328", "md5", "sha1", "weak hash"),
        "将弱哈希或已弃用的密码学原语替换为现代标准算法（如 SHA-256+、AES-GCM，密码哈希使用 Argon2/bcrypt）。",
        "TODO: 将弱密码学算法替换为现代标准原语",
    ),
)

_COMMENT_PREFIX_BY_SUFFIX = {
    ".py": "#",
    ".rb": "#",
    ".sh": "#",
    ".yml": "#",
    ".yaml": "#",
    ".toml": "#",
    ".ini": "#",
    ".env": "#",
    ".html": "<!--",
    ".xml": "<!--",
    ".vue": "<!--",
    ".sql": "--",
}


def _comment_line(message: str, suffix: str) -> str:
    prefix = _COMMENT_PREFIX_BY_SUFFIX.get(suffix.lower(), "//")
    if prefix == "<!--":
        return f"<!-- {message} -->"
    return f"{prefix} {message}"


def _shift_hunk_headers(diff_lines: list[str], offset: int) -> list[str]:
    shifted: list[str] = []
    for line in diff_lines:
        match = _HUNK_HEADER_RE.match(line)
        if not match:
            shifted.append(line)
            continue
        old_start = int(match.group(1))
        old_count = match.group(2) or ",1"
        new_start = int(match.group(3))
        new_count = match.group(4) or ",1"
        tail = match.group(5)
        adj_old = max(0, old_start + offset) if old_start > 0 or old_count != ",0" else offset
        adj_new = max(1, new_start + offset)
        shifted.append(f"@@ -{adj_old}{old_count} +{adj_new}{new_count} @@{tail}")
    return shifted


def _pick_remediation_template(
    vulnerability_type: str | None,
    *,
    output_language: str | None = None,
) -> tuple[str, str]:
    key = (vulnerability_type or "").lower()
    zh = is_chinese_output(output_language)
    hints = _REMEDIATION_HINTS_ZH if zh else _REMEDIATION_HINTS
    for terms, guidance, todo in hints:
        if any(term in key for term in terms):
            return guidance, todo
    if zh:
        return (
            "在边界处校验并约束不可信输入，强制执行最小权限授权，并将不安全 Sink 替换为安全的库 API。",
            "TODO: 对标记代码应用安全的校验或 API 修复方案",
        )
    return (
        "Validate and constrain untrusted inputs at the boundary, enforce least-privilege authorization, and replace the unsafe sink with a safe library API.",
        "TODO: Apply safe validation/API remediation for the flagged code",
    )


def ensure_remediation_and_diff(
    file_path: str,
    line_start: int | None,
    line_end: int | None,
    vulnerable_snippet: str | None,
    suggestion: str | None,
    fix_code: str | None,
    vulnerability_type: str | None = None,
    *,
    output_language: str | None = None,
) -> tuple[str, str]:
    """Guarantee non-empty (remediation_text, unified_diff) per Decision D3."""
    rel = (file_path or "unknown").replace("\\", "/").removeprefix("/workspace/").lstrip(
        "./"
    ) or "unknown"
    start = max(1, line_start or 1)
    default_guidance, default_todo = _pick_remediation_template(
        vulnerability_type, output_language=output_language
    )
    remediation_text = suggestion.strip() if suggestion and suggestion.strip() else default_guidance

    raw_fix = (fix_code or "").replace("\r\n", "\n").replace("\r", "\n").strip("\n")
    if raw_fix.strip():
        stripped_fix = raw_fix.lstrip()
        if stripped_fix.startswith("```"):
            lines = stripped_fix.splitlines()
            if (
                len(lines) >= 2
                and re.match(r"^```(?:diff|patch|udiff|[a-zA-Z0-9_-]+)?\s*$", lines[0])
                and lines[-1].strip() == "```"
            ):
                raw_fix = "\n".join(lines[1:-1]).strip("\n")
                stripped_fix = raw_fix.lstrip()
        if stripped_fix.startswith(("diff --git ", "--- ")):
            return remediation_text, raw_fix
        if "@@ " in raw_fix:
            return remediation_text, f"--- a/{rel}\n+++ b/{rel}\n{raw_fix}"

        old_lines = (
            _split_lines(vulnerable_snippet or "") if (vulnerable_snippet or "").strip() else []
        )
        new_lines = _split_lines(raw_fix)
        diff_lines = list(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
                lineterm="",
            )
        )
        if diff_lines:
            return remediation_text, "\n".join(_shift_hunk_headers(diff_lines, start - 1))

    # Synthesize a contextual unified diff anchored to the vulnerable snippet lines.
    suffix = PurePosixPath(rel).suffix.lower()
    old_lines = _split_lines(vulnerable_snippet or "") if (vulnerable_snippet or "").strip() else []
    label = (
        f"{default_todo} ({vulnerability_type.strip()})"
        if vulnerability_type and vulnerability_type.strip()
        else default_todo
    )
    if old_lines:
        indent_match = re.match(r"^\s*", old_lines[0])
        indent = indent_match.group(0) if indent_match else ""
        todo_line = f"{indent}{_comment_line(label, suffix)}"
        new_lines = [todo_line, *old_lines]
    else:
        old_lines = [_comment_line(f"vulnerable code at {rel}:{start}", suffix)]
        new_lines = [_comment_line(label, suffix)]
    diff_lines = list(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile=f"a/{rel}",
            tofile=f"b/{rel}",
            lineterm="",
        )
    )
    if not diff_lines:
        diff_lines = [
            f"--- a/{rel}",
            f"+++ b/{rel}",
            f"@@ -{start},1 +{start},1 @@",
            f"-{old_lines[0]}",
            f"+{_comment_line(label, suffix)}",
        ]
        return remediation_text, "\n".join(diff_lines)
    return remediation_text, "\n".join(_shift_hunk_headers(diff_lines, start - 1))
