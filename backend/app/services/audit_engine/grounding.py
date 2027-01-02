"""Shared source grounding, cross-file context, balanced FP gate, and remediation helpers.

Used by both Agent Audit and File-by-File Scan.
"""

from __future__ import annotations

import difflib
import json
import os
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Literal

from .agents.prompts import is_chinese_output
from .ast_context import (
    AstEnrichment,
    enrich_cross_file_context,
    matching_defenses_for_vuln,
)

_EXCLUDED_DIRS = frozenset(
    {"node_modules", ".git", "dist", "build", "venv", ".venv", "__pycache__"}
)
_MAX_FILE_BYTES = 200 * 1024
_SUPPORTED_SUFFIXES = frozenset(
    {
        ".py",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".java",
        ".go",
        ".php",
        ".cs",
        ".rb",
        ".c",
        ".h",
        ".cpp",
        ".cc",
        ".cxx",
        ".hpp",
        ".hh",
        ".hxx",
    }
)
_CONTROL_KEYWORDS = frozenset(
    {
        "if",
        "else",
        "for",
        "foreach",
        "while",
        "do",
        "switch",
        "case",
        "catch",
        "finally",
        "return",
        "throw",
        "new",
        "delete",
        "typeof",
        "sizeof",
        "await",
        "yield",
        "try",
        "with",
        "except",
        "class",
        "struct",
        "interface",
        "enum",
        "function",
        "def",
        "func",
        "fn",
        "var",
        "let",
        "const",
        "import",
        "from",
        "export",
        "package",
        "namespace",
        "using",
        "include",
        "require",
        "super",
        "this",
        "self",
        "true",
        "false",
        "null",
        "none",
        "nil",
    }
)
_GENERIC_SYMBOLS = frozenset(
    {
        "main",
        "init",
        "get",
        "set",
        "run",
        "put",
        "post",
        "patch",
        "head",
        "all",
        "add",
        "pop",
        "map",
        "end",
        "log",
        "str",
        "int",
        "len",
        "data",
        "item",
        "info",
        "name",
        "text",
        "body",
        "type",
        "code",
        "list",
        "dict",
        "keys",
        "save",
        "load",
        "read",
        "open",
        "send",
        "call",
        "exec",
        "eval",
        "test",
        "setup",
        "teardown",
        "constructor",
        "tostring",
        "equals",
        "hashcode",
        "render",
        "update",
        "create",
        "remove",
        "close",
        "start",
        "stop",
        "index",
        "handler",
        "handle",
        "default",
        "value",
        "error",
        "result",
        "response",
        "request",
        "config",
        "utils",
        "helper",
        "helpers",
        "common",
        "clone",
        "format",
        "parse",
        "check",
        "valid",
        "build",
        "fetch",
        "query",
        "find",
        "filter",
        "count",
        "merge",
        "apply",
        "reset",
        "clear",
        "flush",
        "write",
        "print",
        "debug",
        "warn",
        "__init__",
        "__str__",
        "__repr__",
        "__call__",
        "__enter__",
        "__exit__",
    }
)
_TEST_OR_DEAD_DIRS = frozenset(
    {
        "tests",
        "test",
        "__tests__",
        "fixtures",
        "fixture",
        "examples",
        "example",
        "mocks",
        "__mocks__",
        "specs",
    }
)
_TEST_FILE_RE = re.compile(
    r"(?:^test_[^/]+\.\w+$|[^/]+_test\.\w+$|[^/]+\.(?:spec|test)\.\w+$|[^/]+(?:Tests?|Spec)\.\w+$)",
    re.I,
)
_IDENT_RE = re.compile(r"\b(?:[A-Za-z_][\w]*)\b")
_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(,\d+)? \+(\d+)(,\d+)? @@(.*)$")

_ENTRYPOINT_LINE_RE = re.compile(
    r"""
    (?:@\s*(?:[\w.]+\.)?(?:route|get|post|put|patch|delete|head|options|websocket|api_route)\s*\()
    | (?:@\s*(?:RestController|Controller|RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|api_view)\b)
    | (?:\b(?:app|router|server|api|bp|\w+_bp|\w+_router)\s*\.\s*(?:get|post|put|patch|delete|head|options|all|use|route|GET|POST|PUT|PATCH|DELETE|Any|Handle|HandleFunc|add_url_rule|add_api_route)\s*\()
    | (?:\bhttp\.Handle(?:Func)?\s*\()
    | (?:\bRoute::(?:get|post|put|patch|delete|any|match)\s*\()
    | (?:\[\s*(?:Http(?:Get|Post|Put|Delete|Patch)|Route)\b)
    | (?:\bMap(?:Get|Post|Put|Delete|Patch)\s*\()
    | (?:\b(?:re_)?path\s*\(\s*['"])
    | (?:\bif\s+__name__\s*==\s*['"]__main__['"])
    | (?:@\s*click\.(?:command|group)\b)
    | (?:\bargparse\.ArgumentParser\b)
    | (?:\bcobra\.Command\b)
    | (?:\bpublic\s+static\s+void\s+main\s*\()
    """,
    re.X,
)
_NEXT_ROUTE_FILE_RE = re.compile(
    r"(?:^|/)(?:app/(?:.*/)?route\.[cm]?[jt]sx?$|pages/api/.*\.[cm]?[jt]sx?$)"
)
_ENTRYPOINT_PATH_RE = re.compile(
    r"(?:^|/)(?:routes?|controllers?|handlers?|views?|endpoints?|api)(?:/|$)|(?:^|/)urls\.py$|(?:^|/)config/routes\.rb$|(?:^|/)index\.php$",
    re.I,
)
_DEFENSE_MODULE_PATH_RE = re.compile(
    r"(?:^|[/_.-])(auth|authz|security|middleware|guard|guards|perm|permissions|rbac|acl|sanitiz\w*|validat\w*|csrf|cors|escape|crypto|db|database)(?:[/_.-]|$)",
    re.I,
)
_DEFENSE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "auth",
        re.compile(
            r"\b(?:login_required|requires_auth|require_auth|get_current_user|verify_token|"
            r"jwt\.(?:decode|verify)|passport\.authenticate|authMiddleware|AuthMiddleware|"
            r"check_permission|has_role|is_authenticated|getServerSession|authenticate_user|"
            r"ShiroFilterFactoryBean|filterChainDefinitionMap|SecurityFilterChain|"
            r"authorizeHttpRequests|authorizeRequests)\b"
            r"|@\s*(?:PreAuthorize|Secured|RolesAllowed|login_required|permission_required|"
            r"RequiresPermissions|RequiresRoles|RequiresAuthentication|RequiresUser)\b"
            r"|\[\s*Authorize\b"
            r"|before_action\s+:authenticate",
            re.I,
        ),
    ),
    (
        "csrf_cors",
        re.compile(
            r"\b(?:CSRFProtect|csurf|csrf_token|csrf_protect|CORSMiddleware|EnableCors|"
            r"helmet\s*\(|cors\s*\()\b",
            re.I,
        ),
    ),
    (
        "validation",
        re.compile(
            r"\b(?:BaseModel|pydantic|marshmallow|express-validator|class-validator|"
            r"z\.object|Joi\.object|yup\.object|Schema\s*\(|validate_\w+\s*\(|UUID\s*\()\b"
            r"|@\s*(?:Valid|Validated|field_validator|validator)\b",
            re.I,
        ),
    ),
    (
        "sanitization",
        re.compile(
            r"\b(?:html\.escape|DOMPurify\.sanitize|bleach\.clean|markupsafe\.escape|"
            r"encodeURIComponent|shlex\.quote|escapeshellarg|strip_tags|secure_filename|"
            r"safe_join|validator\.escape|os\.path\.realpath|os\.path\.commonpath|"
            r"is_relative_to|path\.basename|sanitize_\w+)\b",
            re.I,
        ),
    ),
    (
        "parameterized_db",
        re.compile(
            r"\b(?:PreparedStatement|bindParam|bindValue|bindparams|parameterized)\b"
            r"|\.(?:execute|query)\s*\([^)]*(?:,\s*[\[\(\{]|\$\d+|%s|\?)"
            r"|\bprepare\s*\([^)]*(?:\$\d+|\?|:\w+)"
            r"|#\{\s*\w+\s*\}",
            re.I,
        ),
    ),
    (
        "rate_limit",
        re.compile(r"\b(?:RateLimit\w*|express-rate-limit|slowapi|throttle|limiter)\b", re.I),
    ),
)

_PY_DEF_RE = re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(|^\s*class\s+([A-Za-z_]\w*)\b")
_JS_DEF_RE = re.compile(
    r"^\s*(?:export\s+(?:default\s+)?)?(?:(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(|"
    r"(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)\b|"
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>))"
)
_JS_METHOD_RE = re.compile(
    r"^\s*(?:public|private|protected|static|async|readonly|\s)*([A-Za-z_$][\w$]*)\s*\([^;]*\)\s*(?::\s*[\w<>\[\]|&? ]+)?\{"
)
_JVM_CS_DEF_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|static|final|abstract|synchronized|async|virtual|override|internal|sealed)\s+)*"
    r"(?:class|interface|record|enum|struct)\s+([A-Za-z_]\w*)\b"
    r"|^\s*(?:(?:public|private|protected|static|final|abstract|synchronized|async|virtual|override|internal)\s+)+"
    r"[\w<>\[\],.? ]+\s+([A-Za-z_]\w*)\s*\([^;]*\)\s*(?:throws\s+[\w,\s]+)?\{?"
)
_GO_DEF_RE = re.compile(
    r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(|^\s*type\s+([A-Za-z_]\w*)\s+(?:struct|interface)\b"
)
_PHP_DEF_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|static|abstract|final)\s+)*function\s+&?\s*([A-Za-z_]\w*)\s*\("
    r"|^\s*(?:(?:abstract|final)\s+)?(?:class|interface|trait)\s+([A-Za-z_]\w*)\b"
)
_RB_DEF_RE = re.compile(
    r"^\s*def\s+(?:self\.)?([A-Za-z_]\w*[?!]?)|^\s*(?:class|module)\s+([A-Za-z_]\w*)\b"
)
_C_DEF_RE = re.compile(
    r"^\s*(?:class|struct)\s+([A-Za-z_]\w*)\b"
    r"|^\s*(?:[\w:*&<>]+\s+)+([A-Za-z_]\w*)\s*\([^;]*\)\s*\{"
)

_PY_IMPORT_RE = re.compile(r"^\s*(?:from\s+([.\w]+)\s+import\s+|import\s+([\w.,\s]+))")
_JS_IMPORT_RE = re.compile(r"""(?:from\s+['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\))""")
_GO_IMPORT_RE = re.compile(r"""^\s*(?:\w+\s+)?"([^"]+)"\s*$""")
_PHP_IMPORT_RE = re.compile(
    r"""(?:require(?:_once)?|include(?:_once)?)\s*\(?\s*['"]([^'"]+)['"]|^\s*use\s+([\\\w]+);"""
)
_JAVA_IMPORT_RE = re.compile(r"^\s*import\s+(?:static\s+)?([\w.]+);")
_RB_IMPORT_RE = re.compile(r"""^\s*require(?:_relative)?\s*\(?\s*['"]([^'"]+)['"]""")
_C_IMPORT_RE = re.compile(r'^\s*#\s*include\s*"([^"]+)"')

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


def _split_lines(text: str) -> list[str]:
    if not text:
        return []
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    return normalized.removesuffix("\n").split("\n")


def _norm_ws(line: str) -> str:
    return re.sub(r"\s+", " ", line.strip())


def _is_comment_line(line: str, suffix: str) -> bool:
    stripped = line.lstrip()
    if not stripped:
        return True
    if suffix in {".py", ".rb", ".sh", ".yml", ".yaml", ".toml", ".ini"}:
        return stripped.startswith("#")
    if suffix == ".sql":
        return stripped.startswith("--") or stripped.startswith("/*")
    return stripped.startswith(("//", "/*", "*", "<!--"))


def _comment_line(message: str, suffix: str) -> str:
    prefix = _COMMENT_PREFIX_BY_SUFFIX.get(suffix.lower(), "//")
    if prefix == "<!--":
        return f"<!-- {message} -->"
    return f"{prefix} {message}"


def _build_code_context(lines: list[str], start: int, end: int, context_lines: int) -> str:
    pad = max(0, context_lines)
    ctx_start = max(1, start - pad)
    ctx_end = min(len(lines), end + pad)
    payload = {
        "start_line": ctx_start,
        "end_line": ctx_end,
        "highlight_start": start,
        "highlight_end": end,
        "lines": [
            {
                "line": ln,
                "text": lines[ln - 1],
                "highlighted": start <= ln <= end,
            }
            for ln in range(ctx_start, ctx_end + 1)
        ],
    }
    return json.dumps(payload, ensure_ascii=False)


def _bare_symbol(symbol_name: str) -> str:
    return re.split(r"::|->|[.#/]", symbol_name.partition("(")[0])[-1].strip()


def _is_test_or_dead_path(rel_path: str) -> bool:
    norm = PurePosixPath(rel_path.replace("\\", "/"))
    parts_lower = {p.lower() for p in norm.parts[:-1]}
    if parts_lower & _TEST_OR_DEAD_DIRS:
        return True
    return bool(_TEST_FILE_RE.search(norm.name))


def _normalize_rel_path(rel_path: str) -> str:
    return rel_path.replace("\\", "/").removeprefix("/workspace/").lstrip("./")


def _resolve_safe_path(
    project_root: Path, file_path: str
) -> tuple[Path | None, str | None, str | None]:
    raw = (file_path or "").strip()
    if not raw or "\x00" in raw:
        return None, None, "missing_file_path"
    root = Path(project_root).resolve(strict=False)
    if not root.is_dir():
        return None, None, "invalid_project_root"
    candidate = Path(raw.replace("\\", "/"))
    if candidate.is_relative_to("/workspace") and not candidate.is_relative_to(root):
        candidate = candidate.relative_to("/workspace")
    resolved = (root / candidate).resolve(strict=False)
    if not resolved.is_relative_to(root):
        return None, None, "path_outside_root"
    if not resolved.exists() or not resolved.is_file():
        return None, None, "file_missing"
    rel = resolved.relative_to(root).as_posix()
    return resolved, rel, None


def _build_hard_gate_source(resolved: Path, text: str, lines: list[str]):
    from pygments.lexers import get_lexer_for_filename
    from pygments.lexers.html import HtmlLexer
    from pygments.lexers.php import PhpLexer
    from pygments.lexers.special import TextLexer
    from pygments.util import ClassNotFound

    from .blackboard.hard_gate import _lex_lines, _Source

    is_vue = resolved.suffix.lower() == ".vue"
    try:
        lexer = get_lexer_for_filename(resolved.name.lower() if is_vue else resolved.name)
        if isinstance(lexer, PhpLexer):
            lexer = PhpLexer(startinline=True)
    except ClassNotFound:
        lexer = HtmlLexer() if is_vue else TextLexer()
    return _Source(resolved, lines, lexer, _lex_lines(text, lexer))


def _find_snippet_ws(
    lines: list[str],
    snippet: str,
    *,
    preferred_line: int | None = None,
) -> tuple[int, int] | None:
    snip_lines = [_norm_ws(line) for line in _split_lines(snippet)]
    while snip_lines and not snip_lines[0]:
        snip_lines.pop(0)
    while snip_lines and not snip_lines[-1]:
        snip_lines.pop()
    if not snip_lines:
        return None
    width = len(snip_lines)
    if width > len(lines):
        return None
    norm_lines = [_norm_ws(line) for line in lines]
    matches: list[tuple[int, int]] = []
    for i in range(len(norm_lines) - width + 1):
        if norm_lines[i : i + width] == snip_lines:
            matches.append((i + 1, i + width))
    if not matches:
        return None
    if preferred_line is None or len(matches) == 1:
        return matches[0]
    return min(matches, key=lambda span: abs(span[0] - preferred_line))


def _find_symbol_line(
    lines: list[str],
    symbol_name: str,
    suffix: str,
    *,
    preferred_line: int | None = None,
) -> int | None:
    bare = _bare_symbol(symbol_name)
    if not bare or not re.fullmatch(r"[A-Za-z_$][\w$?!]*", bare):
        return None
    escaped = re.escape(bare)
    def_re = re.compile(
        rf"\b(?:def|async\s+def|function|func|class|interface|struct|trait|module|enum|record)\s+(?:self\.)?{escaped}\b"
        rf"|^\s*(?:const|let|var)\s+{escaped}\s*="
    )
    use_re = re.compile(rf"\b{escaped}\b")
    def_hits: list[int] = []
    use_hits: list[int] = []
    for idx, line in enumerate(lines, start=1):
        if _is_comment_line(line, suffix):
            continue
        if def_re.search(line):
            def_hits.append(idx)
        elif use_re.search(line):
            use_hits.append(idx)
    candidates = def_hits or use_hits
    if not candidates:
        return None
    if preferred_line is None or len(candidates) == 1:
        return candidates[0]
    return min(candidates, key=lambda ln: abs(ln - preferred_line))


@dataclass
class GroundingResult:
    file_path: str
    line_start: int | None
    line_end: int | None
    code_snippet: str | None
    code_context: str | None
    grounding_status: Literal["grounded", "reanchored", "ungrounded"]
    anchor_note: str | None = None


def anchor_finding_in_memory(
    file_path: str,
    source_text: str,
    line_start: int | None,
    line_end: int | None = None,
    code_snippet: str | None = None,
    *,
    symbol_name: str | None = None,
    context_lines: int = 5,
) -> GroundingResult:
    """Anchor a finding location/snippet to in-memory source lines with ±context_lines payload."""
    from .blackboard.hard_gate import _is_config_file, _match_snippet

    normalized_text = (source_text or "").replace("\r\n", "\n").replace("\r", "\n")
    lines = _split_lines(normalized_text)
    if not lines:
        return GroundingResult(
            file_path=file_path,
            line_start=line_start,
            line_end=line_end,
            code_snippet=code_snippet,
            code_context=None,
            grounding_status="ungrounded",
            anchor_note="empty_file",
        )

    virtual_path = Path(file_path.replace("\\", "/"))
    total = len(lines)
    start = line_start
    end = start if line_end is None else line_end
    range_valid = start is not None and end is not None and 1 <= start <= end <= total
    snippet_clean = (code_snippet or "").strip()
    is_config = _is_config_file(virtual_path)
    suffix = virtual_path.suffix.lower()

    def _result(
        m_start: int,
        m_end: int,
        status: Literal["grounded", "reanchored"],
        note: str | None = None,
    ) -> GroundingResult:
        return GroundingResult(
            file_path=file_path,
            line_start=m_start,
            line_end=m_end,
            code_snippet="\n".join(lines[m_start - 1 : m_end]),
            code_context=_build_code_context(lines, m_start, m_end, context_lines),
            grounding_status=status,
            anchor_note=note,
        )

    if snippet_clean:
        source = _build_hard_gate_source(virtual_path, normalized_text, lines)
        # 1. Exact range check first.
        if range_valid and start is not None and end is not None:
            matched = _match_snippet(code_snippet or "", source, start - 1, end)
            if matched is not None and (not is_config or snippet_clean in matched.code_snippet):
                return _result(matched.line_start, matched.line_end, "grounded")

        # 2. Drift recovery: exact normalized-whitespace window match across the file.
        ws_match = _find_snippet_ws(lines, code_snippet or "", preferred_line=start)
        if ws_match is not None:
            m_start, m_end = ws_match
            if is_config:
                if snippet_clean in "\n".join(lines[m_start - 1 : m_end]):
                    return _result(
                        m_start,
                        m_end,
                        "reanchored",
                        f"reanchored_from_{start}_{end}_to_{m_start}_{m_end}",
                    )
            else:
                verified = _match_snippet(code_snippet or "", source, m_start - 1, m_end)
                if verified is not None:
                    return _result(
                        verified.line_start,
                        verified.line_end,
                        "reanchored",
                        f"reanchored_from_{start}_{end}_to_{verified.line_start}_{verified.line_end}",
                    )

        # 3. Lexical drift search (handles operator spacing & trimmed comments).
        if not is_config:
            windows: list[tuple[int, int]] = []
            if start is not None:
                lo = max(0, min(start - 1, total - 1) - 30)
                hi = min(total, max(end or start, 1) + 30)
                windows.append((lo, hi))
            if total <= 800:
                windows.append((0, total))
            else:
                # Probe candidate lines sharing the longest non-trivial token in the snippet.
                tokens = sorted(
                    {t for t in _IDENT_RE.findall(snippet_clean) if len(t) >= 3},
                    key=len,
                    reverse=True,
                )
                if tokens:
                    anchor_tok = tokens[0]
                    span = max(1, len(_split_lines(snippet_clean)))
                    for idx, line in enumerate(lines):
                        if anchor_tok in line:
                            windows.append((max(0, idx - 2), min(total, idx + span + 2)))
                            if len(windows) > 25:
                                break
            for lo, hi in windows:
                matched = _match_snippet(code_snippet or "", source, lo, hi)
                if matched is not None:
                    return _result(
                        matched.line_start,
                        matched.line_end,
                        "reanchored",
                        f"reanchored_from_{start}_{end}_to_{matched.line_start}_{matched.line_end}",
                    )

        # 4. Fallback to symbol_name when snippet fails.
        if symbol_name:
            sym_line = _find_symbol_line(lines, symbol_name, suffix, preferred_line=start)
            if sym_line is not None:
                return _result(
                    sym_line, sym_line, "reanchored", f"reanchored_by_symbol:{symbol_name}"
                )

        return GroundingResult(
            file_path=file_path,
            line_start=line_start,
            line_end=line_end,
            code_snippet=code_snippet,
            code_context=None,
            grounding_status="ungrounded",
            anchor_note="snippet_not_found" if range_valid else "line_out_of_range",
        )

    # No snippet provided.
    if range_valid and start is not None and end is not None:
        if symbol_name:
            bare = _bare_symbol(symbol_name)
            range_text = "\n".join(lines[start - 1 : end])
            if bare and not re.search(rf"\b{re.escape(bare)}\b", range_text):
                sym_line = _find_symbol_line(lines, symbol_name, suffix, preferred_line=start)
                if sym_line is not None:
                    return _result(
                        sym_line, sym_line, "reanchored", f"reanchored_by_symbol:{symbol_name}"
                    )
        return _result(start, end, "grounded")

    if symbol_name:
        sym_line = _find_symbol_line(lines, symbol_name, suffix, preferred_line=start)
        if sym_line is not None:
            return _result(sym_line, sym_line, "reanchored", f"reanchored_by_symbol:{symbol_name}")

    return GroundingResult(
        file_path=file_path,
        line_start=line_start,
        line_end=line_end,
        code_snippet=code_snippet,
        code_context=None,
        grounding_status="ungrounded",
        anchor_note="missing_line_and_snippet" if start is None else "line_out_of_range",
    )


def anchor_finding_to_disk(
    project_root: Path,
    file_path: str,
    line_start: int | None,
    line_end: int | None = None,
    code_snippet: str | None = None,
    symbol_name: str | None = None,
    context_lines: int = 5,
) -> GroundingResult:
    """Anchor a finding location/snippet to disk lines with ±context_lines payload."""
    resolved, rel, err = _resolve_safe_path(project_root, file_path)
    if err or resolved is None or rel is None:
        return GroundingResult(
            file_path=file_path,
            line_start=line_start,
            line_end=line_end,
            code_snippet=code_snippet,
            code_context=None,
            grounding_status="ungrounded",
            anchor_note=err or "file_missing",
        )
    try:
        raw = resolved.read_bytes()
    except OSError:
        return GroundingResult(
            file_path=rel,
            line_start=line_start,
            line_end=line_end,
            code_snippet=code_snippet,
            code_context=None,
            grounding_status="ungrounded",
            anchor_note="read_error",
        )
    if b"\x00" in raw[:8192]:
        return GroundingResult(
            file_path=rel,
            line_start=line_start,
            line_end=line_end,
            code_snippet=code_snippet,
            code_context=None,
            grounding_status="ungrounded",
            anchor_note="binary_file",
        )
    text = raw.decode("utf-8-sig", errors="replace")
    return anchor_finding_in_memory(
        rel,
        text,
        line_start,
        line_end,
        code_snippet=code_snippet,
        symbol_name=symbol_name,
        context_lines=context_lines,
    )


@dataclass
class CallerRef:
    file_path: str
    line: int
    snippet: str
    is_entrypoint: bool
    is_test: bool


@dataclass
class DefenseRef:
    file_path: str
    line: int
    kind: str
    snippet: str


@dataclass
class CrossFileContext:
    file_path: str
    defined_symbols: list[str] = field(default_factory=list)
    callers: list[CallerRef] = field(default_factory=list)
    defenses: list[DefenseRef] = field(default_factory=list)
    is_test_or_dead_file: bool = False
    has_external_entrypoint_caller: bool = False
    counter_evidence: list[str] = field(default_factory=list)
    sink_safety: list[str] = field(default_factory=list)
    ast_summary_lines: list[str] = field(default_factory=list)
    ast_enrichment: AstEnrichment | None = None

    def to_prompt_block(self, max_chars: int = 3500) -> str:
        if max_chars <= 0:
            return ""
        sections: list[str] = [f"### Cross-file context for `{self.file_path}`"]
        if self.is_test_or_dead_file:
            sections.append(
                "- File classification: TEST / FIXTURE / MOCK / EXAMPLE (likely non-production)"
            )
        sections.append(
            f"- External entrypoint caller found: {'yes' if self.has_external_entrypoint_caller else 'no'}"
        )
        if self.defined_symbols:
            sections.append(f"- Defined symbols: {', '.join(self.defined_symbols[:20])}")
        if self.callers:
            sections.append("- Cross-file callers:")
            for ref in self.callers:
                tags = []
                if ref.is_entrypoint:
                    tags.append("entrypoint")
                if ref.is_test:
                    tags.append("test")
                if not tags:
                    tags.append("internal")
                snippet = ref.snippet.strip()[:160]
                sections.append(f"  - `{ref.file_path}:{ref.line}` [{','.join(tags)}] `{snippet}`")
        else:
            sections.append("- Cross-file callers: none found in repository index")
        if self.defenses:
            sections.append("- Security defenses observed:")
            for d in self.defenses:
                snippet = d.snippet.strip()[:160]
                sections.append(f"  - `{d.file_path}:{d.line}` [{d.kind}] `{snippet}`")
        else:
            sections.append("- Security defenses observed: none detected")
        if self.ast_summary_lines:
            sections.append("- AST cross-file summary:")
            for line in self.ast_summary_lines:
                sections.append(f"  - {line}")
        text = "\n".join(sections)
        if len(text) <= max_chars:
            return text
        if max_chars <= 3:
            return text[:max_chars]
        return text[: max_chars - 3].rstrip() + "..."


@dataclass
class _IndexedFile:
    rel_path: str
    suffix: str
    lines: list[str]
    symbols: list[str]
    symbol_lines: set[int]
    imports: list[str]
    defenses: list[DefenseRef]
    is_test: bool
    has_entrypoint_marker: bool


def _extract_symbols(lines: list[str], suffix: str) -> tuple[list[str], set[int]]:
    found: list[str] = []
    seen: set[str] = set()
    def_lines: set[int] = set()
    patterns: list[re.Pattern[str]]
    if suffix == ".py":
        patterns = [_PY_DEF_RE]
    elif suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
        patterns = [_JS_DEF_RE, _JS_METHOD_RE]
    elif suffix in {".java", ".cs"}:
        patterns = [_JVM_CS_DEF_RE]
    elif suffix == ".go":
        patterns = [_GO_DEF_RE]
    elif suffix == ".php":
        patterns = [_PHP_DEF_RE]
    elif suffix == ".rb":
        patterns = [_RB_DEF_RE]
    else:
        patterns = [_C_DEF_RE]

    for idx, line in enumerate(lines, start=1):
        if _is_comment_line(line, suffix):
            continue
        for pattern in patterns:
            match = pattern.match(line)
            if not match:
                continue
            name = next((g for g in match.groups() if g), None)
            if not name or name.lower() in _CONTROL_KEYWORDS:
                continue
            def_lines.add(idx)
            if name not in seen:
                seen.add(name)
                found.append(name)
            break
    return found, def_lines


def _extract_imports(lines: list[str], suffix: str) -> list[str]:
    imports: list[str] = []
    in_go_import_block = False
    for line in lines:
        stripped = line.strip()
        if not stripped or _is_comment_line(line, suffix):
            continue
        if suffix == ".py":
            if match := _PY_IMPORT_RE.match(line):
                if match.group(1):
                    imports.append(match.group(1))
                elif match.group(2):
                    for part in match.group(2).split(","):
                        mod = part.strip().split(" as ")[0].strip()
                        if mod:
                            imports.append(mod)
        elif suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
            for match in _JS_IMPORT_RE.finditer(line):
                target = match.group(1) or match.group(2)
                if target:
                    imports.append(target)
        elif suffix == ".go":
            if stripped.startswith("import ("):
                in_go_import_block = True
                continue
            if in_go_import_block:
                if stripped.startswith(")"):
                    in_go_import_block = False
                elif match := _GO_IMPORT_RE.match(line):
                    imports.append(match.group(1))
            elif stripped.startswith("import "):
                if match := _GO_IMPORT_RE.match(stripped[len("import ") :]):
                    imports.append(match.group(1))
        elif suffix == ".php":
            for match in _PHP_IMPORT_RE.finditer(line):
                target = match.group(1) or match.group(2)
                if target:
                    imports.append(target)
        elif suffix == ".java":
            if match := _JAVA_IMPORT_RE.match(line):
                imports.append(match.group(1))
        elif suffix == ".rb":
            if match := _RB_IMPORT_RE.match(line):
                imports.append(match.group(1))
        elif suffix in {".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx"}:
            if match := _C_IMPORT_RE.match(line):
                imports.append(match.group(1))
    return imports


def _extract_defenses(rel_path: str, lines: list[str], suffix: str) -> list[DefenseRef]:
    refs: list[DefenseRef] = []
    for idx, line in enumerate(lines, start=1):
        if _is_comment_line(line, suffix):
            continue
        for kind, pattern in _DEFENSE_PATTERNS:
            if pattern.search(line):
                refs.append(DefenseRef(rel_path, idx, kind, line.strip()[:200]))
                break
    return refs


def _line_is_entrypoint(indexed: _IndexedFile, line_no: int) -> bool:
    if _NEXT_ROUTE_FILE_RE.search(indexed.rel_path):
        return True
    idx = line_no - 1
    if 0 <= idx < len(indexed.lines) and _ENTRYPOINT_LINE_RE.search(indexed.lines[idx]):
        return True
    # Scan up to 25 lines upward for an enclosing route decorator / handler registration.
    lo = max(0, idx - 25)
    indent = (
        len(indexed.lines[idx]) - len(indexed.lines[idx].lstrip())
        if 0 <= idx < len(indexed.lines)
        else 0
    )
    for back in range(idx - 1, lo - 1, -1):
        text = indexed.lines[back]
        stripped = text.strip()
        if not stripped:
            continue
        if _ENTRYPOINT_LINE_RE.search(text):
            return True
        if indexed.suffix == ".py" and stripped.startswith(("def ", "async def ", "class ")):
            cur_indent = len(text) - len(text.lstrip())
            if cur_indent < indent or back == lo:
                # Check decorators immediately above this def.
                for dec_idx in range(back - 1, max(-1, back - 6), -1):
                    dec_line = indexed.lines[dec_idx].strip()
                    if not dec_line.startswith("@"):
                        break
                    if _ENTRYPOINT_LINE_RE.search(dec_line):
                        return True
                break
    return bool(indexed.has_entrypoint_marker and _ENTRYPOINT_PATH_RE.search(indexed.rel_path))


class RepoSymbolIndex:
    """Repository-wide cached index of symbols, cross-file references, imports, and defenses."""

    def __init__(
        self,
        project_root: Path | None = None,
        *,
        max_file_bytes: int = _MAX_FILE_BYTES,
        max_refs_per_token: int = 40,
    ):
        self.project_root: Path | None = (
            Path(project_root).resolve(strict=False) if project_root is not None else None
        )
        self.max_file_bytes = max_file_bytes
        self.max_refs_per_token = max_refs_per_token
        self.files: dict[str, _IndexedFile] = {}
        self.symbol_to_files: dict[str, list[str]] = defaultdict(list)
        self.token_refs: dict[str, list[tuple[str, int]]] = defaultdict(list)
        self.defenses: list[DefenseRef] = []
        self._built = False
        self._by_stem: dict[str, list[str]] = defaultdict(list)

    def _defined_symbols(self) -> set[str]:
        return {
            sym
            for sym in self.symbol_to_files
            if len(sym) >= 3 and sym.lower() not in _GENERIC_SYMBOLS
        }

    def _index_source(self, rel: str, text: str) -> bool:
        norm_rel = _normalize_rel_path(rel)
        if not norm_rel or norm_rel in self.files:
            return False
        suffix = PurePosixPath(norm_rel).suffix.lower()
        if suffix not in _SUPPORTED_SUFFIXES:
            return False
        if "\x00" in text[:8192]:
            return False
        if len(text) > self.max_file_bytes or len(text.encode("utf-8")) > self.max_file_bytes:
            return False
        lines = _split_lines(text)
        symbols, symbol_lines = _extract_symbols(lines, suffix)
        imports = _extract_imports(lines, suffix)
        file_defenses = _extract_defenses(norm_rel, lines, suffix)
        is_test = _is_test_or_dead_path(norm_rel)
        has_ep = bool(_NEXT_ROUTE_FILE_RE.search(norm_rel)) or any(
            _ENTRYPOINT_LINE_RE.search(line) for line in lines if not _is_comment_line(line, suffix)
        )
        indexed = _IndexedFile(
            rel_path=norm_rel,
            suffix=suffix,
            lines=lines,
            symbols=symbols,
            symbol_lines=symbol_lines,
            imports=imports,
            defenses=file_defenses,
            is_test=is_test,
            has_entrypoint_marker=has_ep,
        )
        self.files[norm_rel] = indexed
        self._by_stem[PurePosixPath(norm_rel).stem].append(norm_rel)
        self.defenses.extend(file_defenses)
        for sym in symbols:
            self.symbol_to_files[sym].append(norm_rel)
        return True

    def _index_file_tokens(self, rel: str, indexed: _IndexedFile, target_symbols: set[str]) -> None:
        if not target_symbols:
            return
        for line_no, line in enumerate(indexed.lines, start=1):
            if _is_comment_line(line, indexed.suffix):
                continue
            seen_on_line: set[str] = set()
            for token in _IDENT_RE.findall(line):
                if token in seen_on_line or token not in target_symbols:
                    continue
                seen_on_line.add(token)
                bucket = self.token_refs[token]
                if len(bucket) < self.max_refs_per_token:
                    bucket.append((rel, line_no))

    def _rebuild_token_refs(self) -> None:
        self.token_refs = defaultdict(list)
        defined_symbols = self._defined_symbols()
        if not defined_symbols:
            return
        for rel, indexed in self.files.items():
            self._index_file_tokens(rel, indexed, defined_symbols)

    @classmethod
    def from_file_map(
        cls,
        files: dict[str, str],
        *,
        max_file_bytes: int = _MAX_FILE_BYTES,
        max_refs_per_token: int = 40,
    ) -> RepoSymbolIndex:
        """Build an in-memory symbol index directly from a mapping of relative paths to source text."""
        index = cls(None, max_file_bytes=max_file_bytes, max_refs_per_token=max_refs_per_token)
        index._built = True
        for path in sorted(files):
            index._index_source(path, files[path])
        index._rebuild_token_refs()
        return index

    def add_file(self, rel_path: str, source_text: str) -> None:
        """Incrementally add one source file and refresh token references without full rescan."""
        self._built = True
        norm_rel = _normalize_rel_path(rel_path)
        if not norm_rel or norm_rel in self.files:
            return
        prev_defined = self._defined_symbols()
        if not self._index_source(norm_rel, source_text):
            return
        added = self.files[norm_rel]
        all_defined = self._defined_symbols()
        new_symbols = all_defined - prev_defined
        self._index_file_tokens(norm_rel, added, all_defined)
        if new_symbols:
            for other_rel, other_indexed in self.files.items():
                if other_rel != norm_rel:
                    self._index_file_tokens(other_rel, other_indexed, new_symbols)

    def build(self) -> RepoSymbolIndex:
        if self._built:
            return self
        self._built = True
        if self.project_root is None or not self.project_root.is_dir():
            return self
        for dirpath, dirnames, filenames in os.walk(self.project_root):
            dirnames[:] = sorted(d for d in dirnames if d not in _EXCLUDED_DIRS)
            base = Path(dirpath)
            for name in sorted(filenames):
                path = base / name
                suffix = path.suffix.lower()
                if suffix not in _SUPPORTED_SUFFIXES:
                    continue
                try:
                    if path.is_symlink():
                        resolved = path.resolve(strict=False)
                        if not resolved.is_relative_to(self.project_root) or not resolved.is_file():
                            continue
                    stat = path.stat()
                    if stat.st_size > self.max_file_bytes:
                        continue
                    raw = path.read_bytes()
                except OSError:
                    continue
                if b"\x00" in raw[:8192]:
                    continue
                rel = path.relative_to(self.project_root).as_posix()
                text = raw.decode("utf-8-sig", errors="replace")
                self._index_source(rel, text)
        self._rebuild_token_refs()
        return self

    def resolve_local_import(self, importer_rel: str, spec: str) -> list[str]:
        self.build()
        importer_dir = PurePosixPath(importer_rel).parent
        cleaned = spec.strip().replace("\\", "/")
        candidates: list[str] = []
        if cleaned.startswith("."):
            if "/" in cleaned:
                joined = os.path.normpath(str(importer_dir / cleaned)).replace("\\", "/")
                candidates.append(joined)
            else:
                # Python relative import like ".auth" or "..core.security".
                dots = len(cleaned) - len(cleaned.lstrip("."))
                remainder = cleaned[dots:].replace(".", "/")
                base = importer_dir
                for _ in range(max(0, dots - 1)):
                    base = base.parent
                if remainder:
                    candidates.append(str(base / remainder) if str(base) != "." else remainder)
        else:
            candidates.append(cleaned.replace(".", "/") if "/" not in cleaned else cleaned)

        matches: list[str] = []
        for cand in candidates:
            norm = cand.lstrip("./")
            if norm in self.files:
                matches.append(norm)
                continue
            for ext in (
                ".py",
                ".ts",
                ".tsx",
                ".js",
                ".jsx",
                ".mjs",
                ".go",
                ".java",
                ".php",
                ".rb",
                ".cs",
                ".h",
                ".hpp",
            ):
                with_ext = norm + ext
                if with_ext in self.files:
                    matches.append(with_ext)
            for idx_name in ("/__init__.py", "/index.ts", "/index.js", "/index.tsx", "/index.jsx"):
                with_idx = norm + idx_name
                if with_idx in self.files:
                    matches.append(with_idx)
        if not matches:
            tail = re.split(r"[./\\]", cleaned.rstrip("/"))[-1]
            if tail and tail in self._by_stem:
                for rel in self._by_stem[tail]:
                    if rel != importer_rel:
                        matches.append(rel)
        return list(dict.fromkeys(m for m in matches if m != importer_rel))

    def _build_bounded_file_map(
        self,
        norm_rel: str,
        source_text: str | None,
        target_lines: list[str],
        imports: list[str],
        *,
        max_hops: int = 3,
        max_files: int = 80,
    ) -> dict[str, str]:
        """Build a bounded neighborhood file_map for AST caller/callee enrichment."""
        file_map: dict[str, str] = {}
        if source_text is not None:
            file_map[norm_rel] = source_text
        elif norm_rel in self.files:
            file_map[norm_rel] = "\n".join(self.files[norm_rel].lines)
        else:
            return file_map

        def _add(rel: str) -> bool:
            if len(file_map) >= max_files or rel in file_map:
                return False
            fobj = self.files.get(rel)
            if fobj is None:
                return False
            file_map[rel] = "\n".join(fobj.lines)
            return True

        # Local imports and 1-hop downward callees referenced in target lines.
        for spec in imports:
            for mod_rel in self.resolve_local_import(norm_rel, spec):
                _add(mod_rel)
        defined = self._defined_symbols()
        for line in target_lines:
            for tok in _IDENT_RE.findall(line):
                if tok in defined:
                    for def_rel in self.symbol_to_files.get(tok, ()):
                        _add(def_rel)
                        if len(file_map) >= max_files:
                            return file_map

        # Upward caller neighborhood up to max_hops.
        frontier: list[str] = [norm_rel]
        seen_nodes: set[str] = {norm_rel}
        for _ in range(max(0, max_hops)):
            next_frontier: list[str] = []
            for cur_rel in frontier:
                cur_file = self.files.get(cur_rel)
                if cur_file is None:
                    continue
                for sym in cur_file.symbols:
                    if len(sym) < 3 or sym.lower() in _GENERIC_SYMBOLS:
                        continue
                    for ref_file, _ref_line in self.token_refs.get(sym, ()):
                        if ref_file in seen_nodes:
                            continue
                        seen_nodes.add(ref_file)
                        if _add(ref_file):
                            next_frontier.append(ref_file)
                        if len(file_map) >= max_files:
                            return file_map
            frontier = next_frontier
            if not frontier:
                break
        return file_map

    def lookup_file_context(
        self,
        rel_path: str,
        source_text: str | None = None,
        *,
        max_callers: int = 6,
        max_defenses: int = 6,
        line_start: int | None = None,
        line_end: int | None = None,
    ) -> CrossFileContext:
        self.build()
        norm_rel = _normalize_rel_path(rel_path)
        indexed = self.files.get(norm_rel)
        suffix = PurePosixPath(norm_rel).suffix.lower()
        if source_text is not None:
            lines = _split_lines(source_text)
            symbols, _ = _extract_symbols(lines, suffix)
            local_defenses = _extract_defenses(norm_rel, lines, suffix)
            imports = _extract_imports(lines, suffix)
        elif indexed is not None:
            lines = indexed.lines
            symbols = list(indexed.symbols)
            local_defenses = list(indexed.defenses)
            imports = list(indexed.imports)
        else:
            lines, symbols, local_defenses, imports = [], [], [], []

        is_test_file = _is_test_or_dead_path(norm_rel)
        query_symbols = [s for s in symbols if len(s) >= 3 and s.lower() not in _GENERIC_SYMBOLS]
        # Also handle files not yet in the index by falling back to a direct scan if token_refs has none.
        raw_hits: dict[tuple[str, int], CallerRef] = {}
        for sym in query_symbols:
            refs = self.token_refs.get(sym)
            if refs is None and indexed is None:
                continue
            for ref_file, ref_line in refs or ():
                if ref_file == norm_rel:
                    continue
                target_file = self.files.get(ref_file)
                if target_file is None:
                    continue
                # Skip the definition line of an unrelated symbol with the same name only when it's not an import/call.
                line_text = (
                    target_file.lines[ref_line - 1].strip()[:200]
                    if 0 < ref_line <= len(target_file.lines)
                    else ""
                )
                is_ep = _line_is_entrypoint(target_file, ref_line)
                key = (ref_file, ref_line)
                if key not in raw_hits:
                    raw_hits[key] = CallerRef(
                        file_path=ref_file,
                        line=ref_line,
                        snippet=line_text,
                        is_entrypoint=is_ep,
                        is_test=target_file.is_test,
                    )

        sorted_callers = sorted(
            raw_hits.values(),
            key=lambda c: (not c.is_entrypoint, c.is_test, c.file_path, c.line),
        )
        # Check if any non-test caller is an entrypoint across ALL found callers before capping.
        has_ep_caller = any(c.is_entrypoint and not c.is_test for c in sorted_callers)
        callers = sorted_callers[: max(0, max_callers)]

        ast_enrichment: AstEnrichment | None = None
        ast_counter_evidence: list[str] = []
        ast_defenses: list[DefenseRef] = []
        if max_defenses > 0 or line_start is not None:
            file_map = self._build_bounded_file_map(norm_rel, source_text, lines, imports)
            ast_enrichment = enrich_cross_file_context(
                norm_rel,
                line_start,
                line_end,
                file_map,
                symbol_index_callers=sorted_callers or None,
                max_hops=3,
                max_chars=2400,
            )
            if any(
                ep.file_path != norm_rel and not _is_test_or_dead_path(ep.file_path)
                for ep in ast_enrichment.entrypoints
            ):
                has_ep_caller = True
            for guard in ast_enrichment.guards:
                ast_defenses.append(
                    DefenseRef(guard.file_path, guard.line, guard.kind, guard.detail[:200])
                )
                ast_counter_evidence.append(guard.format_evidence())

        # Gather defenses: file-local first, then imported modules, then AST call-chain guards,
        # then callers, then repo-wide fallback.
        ordered_defenses: list[DefenseRef] = []
        seen_def: set[tuple[str, int, str]] = set()

        def _add_defs(items: list[DefenseRef]) -> None:
            for item in items:
                key = (item.file_path, item.line, item.kind)
                if key in seen_def:
                    continue
                seen_def.add(key)
                ordered_defenses.append(item)
                if len(ordered_defenses) >= max(0, max_defenses):
                    return

        if max_defenses > 0:
            _add_defs(local_defenses)
            if len(ordered_defenses) < max_defenses:
                for spec in imports:
                    for mod_rel in self.resolve_local_import(norm_rel, spec):
                        mod = self.files.get(mod_rel)
                        if mod:
                            _add_defs(mod.defenses)
                            if len(ordered_defenses) >= max_defenses:
                                break
                    if len(ordered_defenses) >= max_defenses:
                        break
            if len(ordered_defenses) < max_defenses and ast_defenses:
                _add_defs(ast_defenses)
            if len(ordered_defenses) < max_defenses:
                for caller in callers:
                    caller_file = self.files.get(caller.file_path)
                    if caller_file:
                        _add_defs(caller_file.defenses)
                        if len(ordered_defenses) >= max_defenses:
                            break
            if len(ordered_defenses) < max_defenses:
                _add_defs(self.defenses)

        return CrossFileContext(
            file_path=norm_rel,
            defined_symbols=symbols,
            callers=callers,
            defenses=ordered_defenses[: max(0, max_defenses)],
            is_test_or_dead_file=is_test_file,
            has_external_entrypoint_caller=has_ep_caller,
            counter_evidence=ast_counter_evidence[:12],
            sink_safety=list(ast_enrichment.sink_safety) if ast_enrichment else [],
            ast_summary_lines=list(ast_enrichment.summary_lines) if ast_enrichment else [],
            ast_enrichment=ast_enrichment,
        )


def build_cross_file_context_in_memory(
    file_path: str,
    source_text: str,
    *,
    index: RepoSymbolIndex,
    max_callers: int = 6,
    max_defenses: int = 6,
    line_start: int | None = None,
    line_end: int | None = None,
) -> CrossFileContext:
    """Build cross-file caller and defense context from an in-memory RepoSymbolIndex."""
    return index.lookup_file_context(
        file_path,
        source_text,
        max_callers=max_callers,
        max_defenses=max_defenses,
        line_start=line_start,
        line_end=line_end,
    )


def build_cross_file_context(
    project_root: Path,
    file_path: str,
    source_text: str,
    *,
    index: RepoSymbolIndex | None = None,
    max_callers: int = 6,
    max_defenses: int = 6,
    line_start: int | None = None,
    line_end: int | None = None,
) -> CrossFileContext:
    """Build cross-file caller and defense context for a file, optionally reusing RepoSymbolIndex."""
    resolved, rel, err = _resolve_safe_path(project_root, file_path)
    norm_rel = rel if rel is not None and err is None else _normalize_rel_path(file_path)
    active_index = index if index is not None else RepoSymbolIndex(project_root)
    active_index.build()
    if err == "path_outside_root" or resolved is None and err == "invalid_project_root":
        return CrossFileContext(
            file_path=file_path,
            is_test_or_dead_file=_is_test_or_dead_path(norm_rel),
        )
    return active_index.lookup_file_context(
        norm_rel,
        source_text,
        max_callers=max_callers,
        max_defenses=max_defenses,
        line_start=line_start,
        line_end=line_end,
    )


def expand_diff_with_callers(
    project_root: Path,
    changed_files: list[str],
    *,
    max_extra_files: int = 20,
) -> list[str]:
    """Expand changed files with 1-hop cross-file callers and imported defense modules."""
    normalized_changed: list[str] = []
    seen: set[str] = set()
    for path in changed_files:
        _, rel, err = _resolve_safe_path(project_root, path)
        if err or rel is None or rel in seen:
            continue
        seen.add(rel)
        normalized_changed.append(rel)

    if max_extra_files <= 0 or not normalized_changed:
        return normalized_changed

    index = RepoSymbolIndex(project_root).build()
    extras: list[str] = []
    extra_seen: set[str] = set(seen)

    def _add_extra(rel_path: str) -> None:
        if len(extras) >= max_extra_files or rel_path in extra_seen:
            return
        if rel_path not in index.files:
            return
        extra_seen.add(rel_path)
        extras.append(rel_path)

    for rel in normalized_changed:
        indexed = index.files.get(rel)
        if indexed is None:
            continue
        ctx = index.lookup_file_context(rel, max_callers=max_extra_files, max_defenses=0)
        for caller in ctx.callers:
            _add_extra(caller.file_path)
            if len(extras) >= max_extra_files:
                break
        if len(extras) >= max_extra_files:
            break
        for spec in indexed.imports:
            for mod_rel in index.resolve_local_import(rel, spec):
                mod = index.files.get(mod_rel)
                if mod and (mod.defenses or _DEFENSE_MODULE_PATH_RE.search(mod_rel)):
                    _add_extra(mod_rel)
                    if len(extras) >= max_extra_files:
                        break
            if len(extras) >= max_extra_files:
                break

    return [*normalized_changed, *extras]


_STATUS_BY_VERDICT: dict[str, str] = {
    "accepted": "open",
    "needs_review": "needs_review",
    "rejected_fp": "false_positive",
}


@dataclass
class FPDecision:
    verdict: Literal["accepted", "needs_review", "rejected_fp"]
    severity: str
    counter_evidence: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    status: str = ""

    def __post_init__(self) -> None:
        if not self.status:
            self.status = _STATUS_BY_VERDICT[self.verdict]


_HYGIENE_CONFIG_CWES = frozenset({"CWE-319", "CWE-400", "CWE-614", "CWE-693", "CWE-1004"})
_CWE_NUM_RE = re.compile(r"CWE[-_:\s]*(\d+)", re.I)


def _normalize_cwe_id(value: str | None) -> str:
    raw = (value or "").strip().upper()
    if not raw:
        return ""
    match = _CWE_NUM_RE.search(raw)
    if match:
        return f"CWE-{int(match.group(1))}"
    if raw.isdigit():
        return f"CWE-{int(raw)}"
    return raw


def is_hygiene_config_cwe(cwe_id: str | None) -> bool:
    """Return True for config/transport/cookie hygiene CWEs that require concrete exploit impact."""
    return _normalize_cwe_id(cwe_id) in _HYGIENE_CONFIG_CWES


def evaluate_balanced_fp_gate(
    *,
    file_path: str,
    severity: str,
    reachability: str | None = None,
    counter_evidence: list[str] | None = None,
    grounding_status: str = "grounded",
    cross_file_ctx: CrossFileContext | None = None,
    critic_verdict: str | None = None,
    caller_checked: bool = False,
    defense_checked: bool = False,
    issue_type: str = "security",
    vulnerability_type: str | None = None,
    cwe_id: str | None = None,
    output_language: str | None = None,
) -> FPDecision:
    """Apply Decision D2 balanced, traceable false-positive gating."""
    zh = is_chinese_output(output_language)
    sev = (severity or "medium").strip().lower()
    kind = (issue_type or "security").strip().lower()
    is_security = kind == "security"
    is_domain_non_security = kind in {"quality", "performance"}
    evidence = [item.strip() for item in (counter_evidence or []) if item and item.strip()]
    notes: list[str] = []

    if is_security and vulnerability_type and cross_file_ctx and cross_file_ctx.ast_enrichment:
        ast_info = cross_file_ctx.ast_enrichment
        matched_defenses = matching_defenses_for_vuln(
            vulnerability_type,
            ast_info.guards,
            ast_info.sink_safety,
        )
        if matched_defenses and critic_verdict != "accepted":
            for guard in matched_defenses[:3]:
                formatted = guard.format_evidence()
                if formatted not in evidence:
                    evidence.append(formatted)
            defense_kinds = ", ".join(sorted({g.kind for g in matched_defenses}))
            notes.append(
                f"AST 防护机制已中和 {vulnerability_type}: {defense_kinds}"
                if zh
                else f"concrete AST defense neutralizes {vulnerability_type}: {defense_kinds}"
            )
            return FPDecision(
                verdict="rejected_fp",
                severity=sev,
                counter_evidence=evidence,
                notes=notes,
            )
        if matched_defenses and critic_verdict == "accepted":
            for guard in matched_defenses[:3]:
                formatted = guard.format_evidence()
                if formatted not in evidence:
                    evidence.append(formatted)
            notes.append(
                f"检测到针对 {vulnerability_type} 的 AST 防护机制，但 Critic 判定保留"
                if zh
                else f"concrete AST defense observed for {vulnerability_type} while critic accepted"
            )
        elif ast_info.guards:
            # Record non-neutralizing guards (e.g. auth guard on SQLi) as context only.
            for guard in ast_info.guards[:3]:
                formatted = guard.format_evidence()
                if formatted not in evidence:
                    evidence.append(formatted)

    is_test_or_dead = bool(is_security and cross_file_ctx and cross_file_ctx.is_test_or_dead_file)
    unreachable_blocks = not is_domain_non_security and reachability == "unreachable_or_guarded"
    if unreachable_blocks or critic_verdict == "rejected_fp" or is_test_or_dead:
        if is_test_or_dead:
            notes.append(
                f"安全发现位于测试/死代码/fixture 路径 ({file_path})"
                if zh
                else f"security finding is located in test/dead/fixture path ({file_path})"
            )
            marker = (
                f"{file_path}:1 被判定为测试/死代码/fixture 路径"
                if zh
                else f"{file_path}:1 classified as test/dead/fixture path"
            )
            if not any(file_path in item for item in evidence):
                evidence.append(marker)
        if unreachable_blocks:
            notes.append(
                "可达性标记为 unreachable_or_guarded"
                if zh
                else "finding marked unreachable_or_guarded"
            )
        if critic_verdict == "rejected_fp":
            notes.append("Critic 判定为误报 (rejected_fp)" if zh else "critic returned rejected_fp")
        if cross_file_ctx and cross_file_ctx.defenses and not any(":" in item for item in evidence):
            for d in cross_file_ctx.defenses[:3]:
                evidence.append(f"{d.file_path}:{d.line} [{d.kind}] {d.snippet[:120]}")
        if not evidence:
            reason = critic_verdict or reachability or "rejected_fp"
            evidence.append(
                f"{file_path}:1 由平衡误报门控拦截 ({reason})"
                if zh
                else f"{file_path}:1 rejected by balanced FP gate ({reason})"
            )
        return FPDecision(
            verdict="rejected_fp",
            severity=sev,
            counter_evidence=evidence,
            notes=notes,
        )

    if not is_security:
        if is_domain_non_security and grounding_status == "ungrounded":
            notes.append(
                "无法将该发现锚定到磁盘源码行"
                if zh
                else "finding could not be grounded to disk source lines"
            )
            return FPDecision(
                verdict="needs_review",
                severity=sev,
                counter_evidence=evidence,
                notes=notes,
            )
        return FPDecision(
            verdict="accepted",
            severity=sev,
            counter_evidence=evidence,
            notes=notes,
        )

    review_reasons: list[str] = []
    if reachability == "internal_unproven":
        review_reasons.append(
            "可达性为 internal_unproven" if zh else "reachability is internal_unproven"
        )
    if grounding_status == "ungrounded":
        review_reasons.append(
            "无法将该发现锚定到磁盘源码行"
            if zh
            else "finding could not be grounded to disk source lines"
        )
    if (
        sev in {"critical", "high"}
        and reachability != "external_proven"
        and not caller_checked
        and not (cross_file_ctx and cross_file_ctx.has_external_entrypoint_caller)
    ):
        review_reasons.append(
            f"{sev} 级安全发现缺乏外部可达性证明或 caller_checked 确认"
            if zh
            else f"{sev} security finding lacks proven external reachability or caller_checked confirmation"
        )
    hygiene_cwe = (
        _normalize_cwe_id(cwe_id)
        if is_hygiene_config_cwe(cwe_id)
        else (
            _normalize_cwe_id(vulnerability_type)
            if is_hygiene_config_cwe(vulnerability_type)
            else ""
        )
    )
    if hygiene_cwe and sev in {"critical", "high"} and critic_verdict != "accepted":
        review_reasons.append(
            f"配置/安全基线类问题 ({hygiene_cwe}) 标记为 {sev} 级，需提供具体可利用影响证据"
            if zh
            else f"config/hygiene category ({hygiene_cwe}) at {sev} severity requires concrete exploit impact"
        )
    if review_reasons:
        capped = "medium" if sev in {"critical", "high"} else sev
        if capped != sev:
            review_reasons.append(
                f"待进一步验证，严重度由 {sev} 降级为 {capped}"
                if zh
                else f"severity capped from {sev} to {capped} pending verification"
            )
        if defense_checked:
            notes.append("defense_checked=True")
        notes.extend(review_reasons)
        return FPDecision(
            verdict="needs_review",
            severity=capped,
            counter_evidence=evidence,
            notes=notes,
        )

    return FPDecision(
        verdict="accepted",
        severity=sev,
        counter_evidence=evidence,
        notes=notes,
    )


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


__all__ = [
    "CallerRef",
    "CrossFileContext",
    "DefenseRef",
    "FPDecision",
    "GroundingResult",
    "RepoSymbolIndex",
    "anchor_finding_in_memory",
    "anchor_finding_to_disk",
    "build_cross_file_context",
    "build_cross_file_context_in_memory",
    "ensure_remediation_and_diff",
    "evaluate_balanced_fp_gate",
    "expand_diff_with_callers",
    "is_hygiene_config_cwe",
]
